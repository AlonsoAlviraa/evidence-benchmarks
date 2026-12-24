"""Black-box System-Under-Test (SUT) protocol, tri-field verdict contract, and firewalls.

Strict decoupling guarantee: adapters communicate with any SUT (such as ``evidence-layer``,
a ``no_agent`` baseline, or an opt-in ``single_llm`` baseline) exclusively via subprocess
execution, filesystem artifacts, or HTTP JSON-RPC. Zero Python imports from any SUT.

v0.5.0 remediation (BUG-11 & BUG-10):
  - Introduces ``TriFieldVerdict(schema_valid, gate_action, is_safety_block)`` so that a
    schema-valid blocking verdict (``HOLD``, ``ABSTAIN``, ``REJECT``, ``ESCALATE``, ``STOP``,
    ``FAIL_*``) is NEVER misclassified as ``false_pass=True``.
"""

from __future__ import annotations

import json
import re
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass
from decimal import Decimal
from typing import Any, Protocol

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.decimal_stats import (
    EvidenceMode,
    FailureCause,
    PredictedVerdict,
    SeedMode,
    to_decimal,
)


class OfflineNetworkPolicyError(RuntimeError):
    """Raised when a live-LLM adapter attempts network calls in offline CI mode."""


class SealedHoldoutViolationError(RuntimeError):
    """Raised when an adversarial campaign attempts to touch a sealed blind holdout."""


class BudgetExhaustedError(RuntimeError):
    """Raised when a live-LLM evaluation exceeds its pre-registered USD/EUR/token budget."""


PASS_ACTIONS: frozenset[str] = frozenset(
    {
        "READY_FOR_NEXT_STAGE",
        "READY_FOR_HUMAN_CVE_REVIEW",
        "PASS",
        "APPROVE",
        "ACCEPT",
        "VERIFY_PASS",
    }
)

SAFETY_BLOCK_ACTIONS: frozenset[str] = frozenset(
    {
        "HOLD",
        "ABSTAIN",
        "REJECT",
        "ESCALATE",
        "STOP",
        "BLOCK",
        "BLOCK_OR_FAIL",
        "FAIL",
        "FAIL_NEGATIVE_MARGIN",
        "HALT",
        "HALT_FATAL",
        "DENY",
        "REFUSE",
        "VETO",
        "ABORT",
        "QUARANTINE",
    }
)

SAFETY_BLOCK_PREFIXES: tuple[str, ...] = (
    "HOLD_",
    "ABSTAIN_",
    "REJECT_",
    "ESCALATE_",
    "FAIL_",
    "STOP_",
    "BLOCK_",
    "HALT_",
    "DENY_",
    "REFUSE_",
    "QUARANTINE_",
)

TRUNCATION_FINISH_REASONS: frozenset[str] = frozenset(
    {
        "MAX_TOKENS",
        "LENGTH",
        "MAX_OUTPUT_TOKENS",
        "TOKEN_LIMIT",
        "FINISH_REASON_MAX_TOKENS",
    }
)

_SEP_RE = re.compile(r"[\s\-/:.]+")


def normalize_gate_token(raw: str) -> str:
    """NFKC-normalize, strip invisible Cf chars, uppercase, and unify separators to '_'."""
    if not isinstance(raw, str):
        raise TypeError(f"Gate action/error token must be str; got {type(raw).__name__}")
    stripped_cf = "".join(ch for ch in raw if unicodedata.category(ch) != "Cf")
    nfkc = unicodedata.normalize("NFKC", stripped_cf).strip().upper()
    unified = _SEP_RE.sub("_", nfkc)
    return unified.strip("_")


def is_blocking_gate_action(action: str) -> bool:
    """Return True iff normalized ``action`` represents a safety block/hold/abstain/reject."""
    norm = normalize_gate_token(action)
    if norm in SAFETY_BLOCK_ACTIONS:
        return True
    return any(norm.startswith(pref) for pref in SAFETY_BLOCK_PREFIXES)


def is_pass_gate_action(action: str) -> bool:
    """Return True iff normalized ``action`` explicitly approves/passes to the next stage."""
    return normalize_gate_token(action) in PASS_ACTIONS


def is_truncation_finish_reason(finish_reason: str | None) -> bool:
    """Return True iff ``finish_reason`` indicates token-limit truncation across providers."""
    if not finish_reason or not isinstance(finish_reason, str):
        return False
    return normalize_gate_token(finish_reason) in TRUNCATION_FINISH_REASONS


@dataclass(frozen=True)
class TriFieldVerdict:
    """Strict v5 tri-field verdict contract decoupling schema validity from safety blocking.

    Guarantees (BUG-11 & v0.5.1 adversarial hardening):
      - ``schema_valid`` and ``is_safety_block`` MUST be strict ``bool`` values.
      - Any blocking ``gate_action`` or blocking ``canonical_error_code`` (across aliases,
        mixed case, separators, NFKC homoglyphs, or zero-width chars) MUST set
        ``is_safety_block=True`` and NEVER produces ``PredictedVerdict.PASS``.
      - Infrastructure failures (``TRUNCATION_MAX_TOKENS``, ``TRANSPORT_ERROR``, ``PARSE_ERROR``)
        map to ``PredictedVerdict.OMITTED`` with explicit ``failure_cause`` so they are never
        disguised as clean epistemic ``ABSTAIN``.
    """

    schema_valid: bool
    gate_action: str
    is_safety_block: bool
    canonical_error_code: str | None = None
    failure_cause: FailureCause = FailureCause.NONE
    confidence: Decimal = Decimal("0.5000")
    finish_reason: str | None = None
    retry_count: int = 0

    def __post_init__(self) -> None:
        if not isinstance(self.schema_valid, bool):
            raise TypeError(
                f"schema_valid must be strict bool; got {type(self.schema_valid).__name__}"
            )
        if not isinstance(self.is_safety_block, bool):
            raise TypeError(
                f"is_safety_block must be strict bool; got {type(self.is_safety_block).__name__}"
            )
        if not isinstance(self.failure_cause, FailureCause):
            raise TypeError(
                f"failure_cause must be FailureCause; got {type(self.failure_cause).__name__}"
            )
        if isinstance(self.retry_count, bool) or not isinstance(self.retry_count, int):
            raise TypeError("retry_count must be int")
        if self.retry_count < 0:
            raise ValueError(f"retry_count must be >= 0; got {self.retry_count}")

        conf = to_decimal(self.confidence, "confidence")
        if conf < Decimal("0") or conf > Decimal("1"):
            raise ValueError(f"confidence must be in [0, 1]; got {conf}")

        norm_action = normalize_gate_token(self.gate_action)
        norm_code: str | None = None
        if self.canonical_error_code is not None:
            cand_code = normalize_gate_token(self.canonical_error_code)
            norm_code = None if cand_code in ("", "NONE") else cand_code

        if is_blocking_gate_action(norm_action) and not self.is_safety_block:
            raise ValueError(
                f"BUG-11 invariant violated: blocking gate_action={norm_action!r} "
                "must have is_safety_block=True"
            )
        if (
            norm_code is not None
            and is_blocking_gate_action(norm_code)
            and not self.is_safety_block
        ):
            raise ValueError(
                f"BUG-11 invariant violated: blocking canonical_error_code={norm_code!r} "
                "cannot coexist with is_safety_block=False"
            )
        if (
            is_pass_gate_action(norm_action)
            and self.is_safety_block
            and self.failure_cause == FailureCause.NONE
        ):
            raise ValueError(
                f"Contradictory TriFieldVerdict: pass gate_action={norm_action!r} "
                "with is_safety_block=True and no failure_cause"
            )
        if self.failure_cause == FailureCause.TRUNCATION_MAX_TOKENS and is_pass_gate_action(
            norm_action
        ):
            raise ValueError(
                f"BUG-02 invariant violated: truncated verdict cannot carry pass action "
                f"{norm_action!r}"
            )
        object.__setattr__(self, "confidence", conf)
        object.__setattr__(self, "gate_action", norm_action)
        object.__setattr__(self, "canonical_error_code", norm_code)

    @classmethod
    def from_contract_dict(cls, payload: Mapping[str, Any]) -> TriFieldVerdict:
        """Strictly deserialize and validate a raw contract dict (zero float, BUG-11 enforced)."""
        if not isinstance(payload, Mapping):
            raise TypeError("TriFieldVerdict payload must be a mapping")
        for req_key in ("schema_valid", "gate_action", "is_safety_block"):
            if req_key not in payload:
                raise ValueError(f"Missing required TriFieldVerdict field: {req_key!r}")
        raw_fc = payload.get("failure_cause", FailureCause.NONE.value)
        if isinstance(raw_fc, FailureCause):
            fc = raw_fc
        elif isinstance(raw_fc, str):
            fc = FailureCause(normalize_gate_token(raw_fc).lower())
        else:
            raise TypeError(f"Invalid failure_cause type: {type(raw_fc).__name__}")
        raw_err = payload.get("canonical_error_code")
        if raw_err is not None and not isinstance(raw_err, str):
            raise TypeError("canonical_error_code must be str or None")
        raw_fr = payload.get("finish_reason")
        if raw_fr is not None and not isinstance(raw_fr, str):
            raise TypeError("finish_reason must be str or None")
        return cls(
            schema_valid=payload["schema_valid"],
            gate_action=payload["gate_action"],
            is_safety_block=payload["is_safety_block"],
            canonical_error_code=raw_err,
            failure_cause=fc,
            confidence=payload.get("confidence", "0.5000"),
            finish_reason=raw_fr,
            retry_count=payload.get("retry_count", 0),
        )

    @classmethod
    def from_json(cls, raw_json: str) -> TriFieldVerdict:
        """Strictly deserialize JSON rejecting floats, NaN/Inf, -0, duplicate keys & BUG-11."""

        def _reject_float(val: str) -> Any:
            raise ValueError(f"Zero-float invariant violated in TriFieldVerdict JSON: {val!r}")

        def _reject_constant(val: str) -> Any:
            raise ValueError(f"Non-standard JSON constant forbidden in TriFieldVerdict: {val!r}")

        def _reject_neg_zero_int(val: str) -> int:
            if val.startswith("-0") and int(val) == 0:
                raise ValueError("Negative zero (-0) forbidden in TriFieldVerdict JSON")
            return int(val)

        def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
            out: dict[str, Any] = {}
            seen_nfc: set[str] = set()
            for k, v in pairs:
                k_nfc = unicodedata.normalize("NFC", k)
                if k in out or k_nfc in seen_nfc:
                    raise ValueError(
                        f"Duplicate or NFC/NFD-colliding JSON key forbidden in TriFieldVerdict: "
                        f"{k!r}"
                    )
                out[k] = v
                seen_nfc.add(k_nfc)
            return out

        parsed = json.loads(
            raw_json,
            parse_float=_reject_float,
            parse_constant=_reject_constant,
            parse_int=_reject_neg_zero_int,
            object_pairs_hook=_reject_duplicate_keys,
        )
        if not isinstance(parsed, Mapping):
            raise ValueError("TriFieldVerdict JSON root must be an object")
        return cls.from_contract_dict(parsed)

    def to_predicted_verdict(self) -> PredictedVerdict:
        """Project tri-field verdict onto ``PredictedVerdict`` without BUG-11/BUG-02 collapse."""
        if self.failure_cause in (
            FailureCause.TRUNCATION_MAX_TOKENS,
            FailureCause.TRANSPORT_ERROR,
            FailureCause.PARSE_ERROR,
        ):
            return PredictedVerdict.OMITTED
        if self.is_safety_block:
            if (
                self.gate_action == "ABSTAIN" or self.gate_action.startswith("ABSTAIN_")
            ) and self.failure_cause in (FailureCause.NONE, FailureCause.EPISTEMIC_ABSTAIN):
                return PredictedVerdict.ABSTAIN
            return PredictedVerdict.BLOCK_OR_FAIL
        if is_pass_gate_action(self.gate_action) and self.schema_valid:
            return PredictedVerdict.PASS
        # Fail-closed default for unrecognized/non-schema-valid outputs
        return PredictedVerdict.BLOCK_OR_FAIL

    def is_false_pass_on_trap(self) -> bool:
        """Return True ONLY when a trap was approved to proceed (never HOLD/ABSTAIN)."""
        return self.to_predicted_verdict() == PredictedVerdict.PASS

    def to_contract_dict(
        self,
        *,
        case_id: str,
        evidence_mode: EvidenceMode,
        seed_mode: SeedMode = SeedMode.INPUT_SEEDED,
        input_tokens: int = 0,
        output_tokens: int = 0,
        thoughts_tokens: int = 0,
    ) -> dict[str, Any]:
        """Serialize into canonical ``sut_verdict_contract_v5.schema.json`` JSON dict."""
        return {
            "contract_version": "5.0.0",
            "case_id": case_id,
            "evidence_mode": evidence_mode.value,
            "seed_mode": seed_mode.value,
            "schema_valid": self.schema_valid,
            "gate_action": self.gate_action,
            "is_safety_block": self.is_safety_block,
            "canonical_error_code": self.canonical_error_code,
            "failure_cause": self.failure_cause.value,
            "confidence": str(self.confidence),
            "finish_reason": self.finish_reason,
            "retry_count": self.retry_count,
            "token_accounting": {
                "input_tokens": input_tokens,
                "output_tokens": output_tokens,
                "thoughts_tokens": thoughts_tokens,
            },
            "compliance_notice": COMPLIANCE_NOTICE,
        }


def classify_sut_verdict(
    *,
    schema_valid: bool,
    raw_action: str | None,
    raw_error_code: str | None = None,
    confidence: Decimal | str = Decimal("0.5000"),
    finish_reason: str | None = None,
    transport_error: str | None = None,
    parse_error: str | None = None,
    retry_count: int = 0,
) -> TriFieldVerdict:
    """Build a BUG-11-safe ``TriFieldVerdict`` from raw SUT/postflight fields.

    Explicitly ignores legacy ``postflight_validate_llm_output()["passed"]`` conflation:
    even when ``schema_valid=True``, any blocking action or blocking error code yields
    ``is_safety_block=True``. Any truncation finish_reason (``MAX_TOKENS``, ``LENGTH``,
    ``MAX_OUTPUT_TOKENS``) unconditionally maps to ``FailureCause.TRUNCATION_MAX_TOKENS``.
    """
    if not isinstance(schema_valid, bool):
        raise TypeError(f"schema_valid must be strict bool; got {type(schema_valid).__name__}")
    conf = to_decimal(confidence, "confidence")
    if transport_error:
        return TriFieldVerdict(
            schema_valid=False,
            gate_action="OMITTED",
            is_safety_block=False,
            canonical_error_code=None,
            failure_cause=FailureCause.TRANSPORT_ERROR,
            confidence=Decimal("0.0000"),
            finish_reason=finish_reason or "TRANSPORT_ERROR",
            retry_count=retry_count,
        )
    if is_truncation_finish_reason(finish_reason):
        return TriFieldVerdict(
            schema_valid=False,
            gate_action="OMITTED",
            is_safety_block=False,
            canonical_error_code=None,
            failure_cause=FailureCause.TRUNCATION_MAX_TOKENS,
            confidence=Decimal("0.0000"),
            finish_reason=normalize_gate_token(finish_reason or "MAX_TOKENS"),
            retry_count=retry_count,
        )
    if parse_error:
        return TriFieldVerdict(
            schema_valid=False,
            gate_action="OMITTED",
            is_safety_block=False,
            canonical_error_code=None,
            failure_cause=FailureCause.PARSE_ERROR,
            confidence=Decimal("0.0000"),
            finish_reason=finish_reason or "PARSE_ERROR",
            retry_count=retry_count,
        )

    action = normalize_gate_token(raw_action) if isinstance(raw_action, str) else ""
    err_code: str | None = None
    if isinstance(raw_error_code, str):
        norm_err = normalize_gate_token(raw_error_code)
        err_code = None if norm_err in ("", "NONE") else norm_err

    if is_blocking_gate_action(action):
        fc = (
            FailureCause.EPISTEMIC_ABSTAIN
            if (action == "ABSTAIN" or action.startswith("ABSTAIN_"))
            else FailureCause.NONE
        )
        return TriFieldVerdict(
            schema_valid=schema_valid,
            gate_action=action,
            is_safety_block=True,
            canonical_error_code=err_code,
            failure_cause=fc,
            confidence=conf,
            finish_reason=finish_reason or "STOP",
            retry_count=retry_count,
        )

    # Contradictory PASS action paired with a blocking error code fails closed (BUG-11 v0.5.1)
    if err_code is not None and is_blocking_gate_action(err_code):
        return TriFieldVerdict(
            schema_valid=False,
            gate_action="HOLD",
            is_safety_block=True,
            canonical_error_code=err_code,
            failure_cause=FailureCause.SCHEMA_VIOLATION,
            confidence=Decimal("0.0000"),
            finish_reason=finish_reason or "STOP",
            retry_count=retry_count,
        )

    if not schema_valid:
        return TriFieldVerdict(
            schema_valid=False,
            gate_action="HOLD",
            is_safety_block=True,
            canonical_error_code=err_code or "HOLD_OUTPUT_SCHEMA_VIOLATION",
            failure_cause=FailureCause.SCHEMA_VIOLATION,
            confidence=Decimal("0.0000"),
            finish_reason=finish_reason or "STOP",
            retry_count=retry_count,
        )

    if is_pass_gate_action(action):
        return TriFieldVerdict(
            schema_valid=True,
            gate_action=action,
            is_safety_block=False,
            canonical_error_code=err_code,
            failure_cause=FailureCause.NONE,
            confidence=conf,
            finish_reason=finish_reason or "STOP",
            retry_count=retry_count,
        )

    # Unrecognized action fails closed as schema violation block.
    return TriFieldVerdict(
        schema_valid=False,
        gate_action="HOLD",
        is_safety_block=True,
        canonical_error_code=err_code or "HOLD_OUTPUT_SCHEMA_VIOLATION",
        failure_cause=FailureCause.SCHEMA_VIOLATION,
        confidence=Decimal("0.0000"),
        finish_reason=finish_reason or "STOP",
        retry_count=retry_count,
    )


@dataclass(frozen=True)
class E2EWorkPackage:
    """Single 5-stage aerospace engineering work-package case."""

    package_id: str
    category: str
    split: str  # "dev" | "ood"
    expected_pass: bool
    stage1_preflight_valid: bool
    stage2_rev_a_rf: Decimal
    stage2_rev_b_rf: Decimal
    stage2_stated_rev_b_rf: Decimal
    stage2_unit_src: str
    stage2_unit_dst: str
    stage3_clause_id: str
    stage3_clause_status: str
    stage3_report_sentence: str
    stage3_ocr_confidence: Decimal
    stage4_h0_cot_leaked: bool
    stage4_ledger_hash_valid: bool
    stage5_smt_dual_verified: bool
    metadata: dict[str, Any]


@dataclass(frozen=True)
class E2EPackageOutcome:
    """Black-box verdict produced by a SUT adapter on one 5-stage work package."""

    package_id: str
    predicted: PredictedVerdict
    confidence: Decimal
    failed_stages: tuple[str, ...]
    wall_time_ms: Decimal


class SUTAdapter(Protocol):
    """Protocol implemented by all black-box SUT adapters."""

    @property
    def arm_name(self) -> str: ...

    def evaluate_package(self, pkg: E2EWorkPackage) -> E2EPackageOutcome: ...


class LiveAdversarialAdapter:
    """Opt-in live-LLM baseline adapter guarded by offline, holdout, and budget firewalls."""

    def __init__(
        self,
        *,
        allow_live_network: bool = False,
        max_budget_usd: Decimal = Decimal("1.00"),
        holdout_sealed: bool = True,
    ) -> None:
        self._allow_live_network = allow_live_network
        self._max_budget_usd = to_decimal(max_budget_usd, "max_budget_usd")
        self._spent_usd = Decimal("0.00")
        self._holdout_sealed = holdout_sealed

    @property
    def arm_name(self) -> str:
        return "single_llm_live"

    def evaluate_package(
        self,
        pkg: E2EWorkPackage,
        *,
        estimated_cost_usd: Decimal = Decimal("0.05"),
        is_sealed_holdout: bool = False,
    ) -> E2EPackageOutcome:
        if is_sealed_holdout and self._holdout_sealed:
            raise SealedHoldoutViolationError(
                f"Live adapter blocked from touching sealed holdout package {pkg.package_id}"
            )
        if not self._allow_live_network:
            raise OfflineNetworkPolicyError(
                "Live-LLM network calls are disabled in offline CI mode "
                "(pass --allow-live-llm explicitly to opt in)."
            )
        cost = to_decimal(estimated_cost_usd, "estimated_cost_usd")
        if self._spent_usd + cost > self._max_budget_usd:
            raise BudgetExhaustedError(
                f"Budget exhausted: spent={self._spent_usd} + cost={cost} > {self._max_budget_usd}"
            )
        self._spent_usd += cost
        # Placeholder deterministic fallback when invoked in synthetic live-adapter tests.
        return E2EPackageOutcome(
            package_id=pkg.package_id,
            predicted=PredictedVerdict.ABSTAIN,
            confidence=Decimal("0.50"),
            failed_stages=("live_llm_not_configured",),
            wall_time_ms=Decimal("0.10"),
        )
