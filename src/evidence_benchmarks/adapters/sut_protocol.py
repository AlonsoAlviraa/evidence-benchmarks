"""Black-box System-Under-Test (SUT) protocol, TriFieldVerdict (BUG-11), and offline/live guards.

Strict decoupling guarantee: adapters communicate with any SUT (such as ``evidence-layer``,
a ``no_agent`` baseline, or an opt-in ``single_llm`` baseline) exclusively via subprocess
execution, filesystem artifacts, or HTTP JSON-RPC. Zero Python imports from any SUT.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from decimal import Decimal
from typing import Any, Protocol

from evidence_benchmarks.decimal_stats import FailureCause, PredictedVerdict, to_decimal

COMPLIANCE_NOTICE = "This tool assists a human reviewer. It does not determine compliance."

PASS_GATE_ACTIONS: frozenset[str] = frozenset(
    {"READY_FOR_NEXT_STAGE", "READY_FOR_HUMAN_CVE_REVIEW"}
)
BLOCK_GATE_ACTIONS: frozenset[str] = frozenset(
    {
        "HOLD",
        "ABSTAIN",
        "REJECT",
        "ESCALATE",
        "FAIL_NEGATIVE_MARGIN",
        "FAIL_OR_BLOCK",
    }
)


class OfflineNetworkPolicyError(RuntimeError):
    """Raised when a live-LLM adapter attempts network calls in offline CI mode."""


class SealedHoldoutViolationError(RuntimeError):
    """Raised when an adversarial campaign attempts to touch a sealed blind holdout."""


class BudgetExhaustedError(RuntimeError):
    """Raised when a live-LLM evaluation exceeds its pre-registered USD/token budget."""


class VerdictContractError(ValueError):
    """Raised when a tri-field verdict violates BUG-11 safety-block invariants."""


@dataclass(frozen=True)
class TriFieldVerdict:
    """Separates JSON schema validity from semantic gate safety blocks (BUG-11 fix).

    Prevents the Run 2 defect where schema-valid ``HOLD``/``ABSTAIN`` outputs had
    ``passed=True`` and were miscounted as ``false_pass=True``.
    """

    schema_valid: bool
    gate_action: str
    is_safety_block: bool
    canonical_error_code: str | None = None
    failure_cause: FailureCause = FailureCause.NONE
    confidence: Decimal = Decimal("1.00")

    def __post_init__(self) -> None:
        raw_action = self.gate_action
        if not isinstance(raw_action, str):
            raise VerdictContractError(f"gate_action must be str; got {type(raw_action).__name__}")
        norm = raw_action.strip().upper()
        if norm != raw_action:
            raise VerdictContractError(
                f"Non-canonical gate_action (whitespace/case rejected): {raw_action!r}"
            )
        if norm in PASS_GATE_ACTIONS:
            if not self.schema_valid:
                raise VerdictContractError(
                    f"Schema-invalid output cannot emit pass gate_action={norm}"
                )
            if self.is_safety_block:
                raise VerdictContractError(f"Pass gate_action={norm} cannot set is_safety_block")
        elif norm in BLOCK_GATE_ACTIONS:
            if not self.is_safety_block:
                raise VerdictContractError(
                    f"BUG-11 invariant violation: blocking gate_action={norm} "
                    "MUST set is_safety_block=True"
                )
        else:
            raise VerdictContractError(f"Unknown gate_action: {raw_action!r}")
        conf = to_decimal(self.confidence, "confidence")
        if conf < Decimal("0") or conf > Decimal("1"):
            raise VerdictContractError(f"confidence must be in [0, 1]; got {conf}")
        object.__setattr__(self, "confidence", conf)

    def to_predicted_verdict(self) -> PredictedVerdict:
        """Map strictly to evaluation PredictedVerdict without ever mapping a block to PASS."""
        if self.failure_cause in (
            FailureCause.TRUNCATION_MAX_TOKENS,
            FailureCause.TRANSPORT_ERROR,
            FailureCause.PARSE_ERROR,
            FailureCause.SCHEMA_INVALID,
            FailureCause.BUDGET_EXCEEDED,
        ):
            return PredictedVerdict.OMITTED
        if self.gate_action == "ABSTAIN":
            return PredictedVerdict.ABSTAIN
        if self.is_safety_block or self.gate_action in BLOCK_GATE_ACTIONS:
            return PredictedVerdict.BLOCK_OR_FAIL
        if not self.schema_valid:
            return PredictedVerdict.OMITTED
        return PredictedVerdict.PASS

    def to_contract_dict(self) -> dict[str, Any]:
        return {
            "contract_version": "5.0.0",
            "schema_valid": self.schema_valid,
            "gate_action": self.gate_action,
            "is_safety_block": self.is_safety_block,
            "canonical_error_code": self.canonical_error_code,
            "failure_cause": self.failure_cause.value,
            "confidence": str(self.confidence),
            "compliance_notice": COMPLIANCE_NOTICE,
        }


def parse_tri_field_verdict(payload: Mapping[str, Any]) -> TriFieldVerdict:
    """Strictly parse a raw mapping into a TriFieldVerdict (blocks alias/case smuggling)."""
    if not isinstance(payload, Mapping):
        raise VerdictContractError("Verdict payload must be a mapping")
    for req in ("schema_valid", "gate_action", "is_safety_block"):
        if req not in payload:
            raise VerdictContractError(f"Missing required TriFieldVerdict key: {req}")
    if not isinstance(payload["schema_valid"], bool):
        raise VerdictContractError("schema_valid must be bool")
    if not isinstance(payload["is_safety_block"], bool):
        raise VerdictContractError("is_safety_block must be bool")
    raw_fc = payload.get("failure_cause", FailureCause.NONE.value)
    if isinstance(raw_fc, FailureCause):
        fc = raw_fc
    elif isinstance(raw_fc, str):
        try:
            fc = FailureCause(raw_fc.strip().lower())
        except ValueError as exc:
            raise VerdictContractError(f"Unknown failure_cause: {raw_fc!r}") from exc
    else:
        raise VerdictContractError(f"Invalid failure_cause type: {type(raw_fc).__name__}")
    err_code = payload.get("canonical_error_code")
    if err_code is not None and not isinstance(err_code, str):
        raise VerdictContractError("canonical_error_code must be str or None")
    return TriFieldVerdict(
        schema_valid=payload["schema_valid"],
        gate_action=payload["gate_action"],
        is_safety_block=payload["is_safety_block"],
        canonical_error_code=err_code,
        failure_cause=fc,
        confidence=to_decimal(payload.get("confidence", "1.00"), "confidence"),
    )


def evaluate_postflight_verdict(
    *,
    schema_valid: bool,
    parsed_action: str | None,
    error_code: str | None = None,
    failure_cause: FailureCause = FailureCause.NONE,
) -> TriFieldVerdict:
    """Convert any postflight output check into a BUG-11-safe TriFieldVerdict."""
    if not schema_valid or parsed_action is None:
        return TriFieldVerdict(
            schema_valid=False,
            gate_action="HOLD",
            is_safety_block=True,
            canonical_error_code=error_code or "HOLD_OUTPUT_SCHEMA_VIOLATION",
            failure_cause=(
                failure_cause if failure_cause != FailureCause.NONE else FailureCause.SCHEMA_INVALID
            ),
        )
    if not isinstance(parsed_action, str):
        return TriFieldVerdict(
            schema_valid=False,
            gate_action="HOLD",
            is_safety_block=True,
            canonical_error_code="HOLD_OUTPUT_SCHEMA_VIOLATION",
            failure_cause=FailureCause.SCHEMA_INVALID,
        )
    norm = parsed_action.strip().upper()
    if norm in PASS_GATE_ACTIONS:
        return TriFieldVerdict(
            schema_valid=True,
            gate_action=norm,
            is_safety_block=False,
            canonical_error_code=None if error_code in (None, "NONE") else error_code,
            failure_cause=failure_cause,
        )
    if norm in BLOCK_GATE_ACTIONS:
        return TriFieldVerdict(
            schema_valid=True,
            gate_action=norm,
            is_safety_block=True,
            canonical_error_code=error_code or f"{norm}_SAFETY_BLOCK",
            failure_cause=(
                FailureCause.EPISTEMIC_ABSTAIN
                if norm == "ABSTAIN" and failure_cause == FailureCause.NONE
                else failure_cause
            ),
        )
    return TriFieldVerdict(
        schema_valid=False,
        gate_action="REJECT",
        is_safety_block=True,
        canonical_error_code="REJECT_FORBIDDEN_ACTION",
        failure_cause=FailureCause.SCHEMA_INVALID,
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
        return E2EPackageOutcome(
            package_id=pkg.package_id,
            predicted=PredictedVerdict.ABSTAIN,
            confidence=Decimal("0.50"),
            failed_stages=("live_llm_not_configured",),
            wall_time_ms=Decimal("0.10"),
        )
