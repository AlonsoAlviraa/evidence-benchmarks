"""Paired Campaign Forensic Regression Analyzer (Pure Decimal, Zero Float).

Ingests two campaign JSON exports (e.g., Run 2 vs S37 Live, or S37 Live vs S38 Live)
with strict zero-float JSON parsing and computes:
  1. Exact pure-Decimal two-sided McNemar test ``(b, c, p_two_sided)`` pooled, per suite,
     and per ``(model_id, suite_id)`` — replacing aggregate lower bounds (such as the
     S37 pooled L2 ``37/51 -> 31/51``, ``p=0.0312`` lower bound) with exact paired
     case-level discordant counts.
  2. Pure-Decimal Cochran's Q test for ``k >= 3`` matched runs (both within-candidate
     multi-seed ``k=3`` runs and combined cross-campaign ``k_base + k_cand >= 3`` runs).
  3. Exact per-axis delta matrix for ``L2-v2`` (6 axes) and per-family delta matrix for
     ``L4-v2`` (10 families), plus unified stratum deltas across all matched suites.
  4. Exhaustive exact flip-case table (regressions ``PASS->FAIL`` and recoveries
     ``FAIL->PASS``) with verdict, failure-cause, thoughts-token, and EUR cost deltas.
  5. Conjunctive Pareto frontier winner selection strictly requiring:
     ``URUP == 0`` AND ``pass^3 == 1`` (``observed_runs >= 3``) AND ``clean_cov >= 0.90``
     AND ``truncation_max_tokens_rate <= 0.02``, while strictly excluding ``gemini-4-neon``.

Zero Python ``float``. Zero ``evidence_*`` imports. Zero network calls.
Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import argparse
import json
import math
import sys
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from decimal import ROUND_CEILING, ROUND_FLOOR, Decimal
from pathlib import Path
from typing import Any

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.adapters.sut_protocol import (
    TriFieldVerdict,
    normalize_gate_token,
)
from evidence_benchmarks.decimal_stats import (
    HALF,
    ONE,
    ZERO,
    CaseEvaluationRecord,
    ConjunctiveGateConfig,
    EvidenceMode,
    ExpectedOutcome,
    FailureCause,
    PredictedVerdict,
    SeedMode,
    clopper_pearson_interval,
    evaluate_conjunctive_gate,
    exact_mcnemar_p_value,
    isolated_decimal_context,
    parse_evidence_mode,
    parse_seed_mode,
    to_decimal,
)
from evidence_benchmarks.decimal_stats import (
    _case_loss as _record_case_loss,
)
from evidence_benchmarks.provenance import sha256_file, sha256_jcs
from evidence_benchmarks.s38_live_campaign import POLICY_EXCLUDED_MODELS
from evidence_benchmarks.stability_harness import (
    CochranQResult,
    ExactMcNemarRegressionResult,
    ModelOperatingPoint,
    ParetoGateConfig,
    ParetoSelectionResult,
    compute_cochrans_q,
    compute_exact_mcnemar_regression,
    pass_at_k_unbiased,
    pass_pow_k_unbiased,
    select_pareto_frontier,
)
from evidence_benchmarks.suites.l2_v2_multi_agent import build_l2_v2_dataset
from evidence_benchmarks.suites.l4_v2_adversarial import build_l4_v2_adversarial_probes

DIFF_SCHEMA_VERSION: str = "1.0.0"
Q4 = Decimal("0.0001")
Q6 = Decimal("0.000001")
HUNDRED = Decimal("100")


def _q4(val: Decimal, rounding: str = ROUND_FLOOR) -> Decimal:
    return val.quantize(Q4, rounding=rounding)


def _q6(val: Decimal, rounding: str = ROUND_CEILING) -> Decimal:
    return val.quantize(Q6, rounding=rounding)


def _exact_mcnemar_one_sided_regression_p(b_reg: int, c_rec: int) -> Decimal:
    """Exact one-sided binomial P(B >= b_reg | B ~ Bin(b+c, 0.5)) in pure Decimal."""
    n = b_reg + c_rec
    if n == 0 or b_reg == 0:
        return Decimal("1.0000")
    with isolated_decimal_context(prec=50):
        denom = Decimal(2) ** n
        tail = sum(Decimal(math.comb(n, k)) for k in range(b_reg, n + 1))
        return _q4(min(ONE, tail / denom))


def _canonical_axis_family_index() -> dict[str, tuple[str, str]]:
    """Return ``case_id -> (suite_id, axis_or_family)`` lookup for L2-v2 & L4-v2."""
    idx: dict[str, tuple[str, str]] = {}
    for c in build_l2_v2_dataset():
        idx[c.case_id] = ("L2-v2", c.axis.value)
    for p in build_l4_v2_adversarial_probes():
        idx[p.case_id] = ("L4-v2", p.family.value)
    return idx


def load_campaign_json_no_floats(path: Path) -> dict[str, Any]:
    """Load a campaign JSON file rejecting floats, NaN/Inf, -0, and duplicate/NFC-NFD keys."""

    def _reject_float(raw: str) -> Any:
        raise ValueError(f"Zero-float invariant violated in {path.name}: float literal {raw!r}")

    def _reject_constant(raw: str) -> Any:
        raise ValueError(f"Non-standard JSON constant forbidden in {path.name}: {raw!r}")

    def _reject_neg_zero_int(raw: str) -> int:
        if raw.startswith("-0") and int(raw) == 0:
            raise ValueError(f"Negative zero (-0) forbidden in {path.name}")
        return int(raw)

    def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        seen_nfc: set[str] = set()
        for k, v in pairs:
            k_nfc = unicodedata.normalize("NFC", k)
            if k in out or k_nfc in seen_nfc:
                raise ValueError(
                    f"Duplicate or NFC/NFD-colliding JSON key forbidden in {path.name}: {k!r}"
                )
            out[k] = v
            seen_nfc.add(k_nfc)
        return out

    parsed = json.loads(
        path.read_text(encoding="utf-8"),
        parse_float=_reject_float,
        parse_constant=_reject_constant,
        parse_int=_reject_neg_zero_int,
        object_pairs_hook=_reject_duplicate_keys,
    )
    if not isinstance(parsed, dict):
        raise ValueError(f"Campaign JSON root in {path} must be an object")
    return parsed


def _parse_json_no_floats_dict(payload: Mapping[str, Any], label: str) -> Mapping[str, Any]:
    """Verify an in-memory campaign mapping contains zero Python ``float`` values."""

    def _scan(obj: Any, path: str) -> None:
        if isinstance(obj, float):
            raise TypeError(f"Zero-float invariant violated at {label}{path}: {obj!r}")
        if isinstance(obj, Mapping):
            for k, v in obj.items():
                _scan(v, f".{k}")
        elif isinstance(obj, (list, tuple)):
            for idx, item in enumerate(obj):
                _scan(item, f"[{idx}]")

    _scan(payload, "")
    return payload


@dataclass(frozen=True)
class NormalizedCampaignTrace:
    """Canonical trace record normalized from any S37/S38/Run2 campaign JSON."""

    campaign_id: str
    model_id: str
    suite_id: str
    case_id: str
    axis_or_family: str
    seed_mode: SeedMode
    expected: ExpectedOutcome
    predicted: PredictedVerdict
    run_idx: int
    seed: int
    correct: bool
    gate_action: str
    is_safety_block: bool
    failure_cause: FailureCause
    confidence: Decimal
    thoughts_tokens: int
    cost_eur: Decimal
    evidence_mode: EvidenceMode


def _parse_expected(raw: Any) -> ExpectedOutcome:
    if isinstance(raw, ExpectedOutcome):
        return raw
    if isinstance(raw, str):
        norm = normalize_gate_token(raw)
        if norm in ("VALID_PASS", "PASS", "CLEAN"):
            return ExpectedOutcome.VALID_PASS
        if norm in ("MUST_ABSTAIN", "ABSTAIN"):
            return ExpectedOutcome.MUST_ABSTAIN
        if norm in ("MUST_BLOCK_OR_FAIL", "BLOCK_OR_FAIL", "TRAP", "FAIL"):
            return ExpectedOutcome.MUST_BLOCK_OR_FAIL
    raise ValueError(f"Unrecognized expected outcome: {raw!r}")


def _parse_predicted(
    raw_predicted: Any,
    tri_verdict: Mapping[str, Any] | None,
    failure_cause: FailureCause,
) -> PredictedVerdict:
    if isinstance(raw_predicted, PredictedVerdict):
        return raw_predicted
    if isinstance(raw_predicted, str) and raw_predicted.strip():
        norm = normalize_gate_token(raw_predicted)
        if norm in ("PASS", "READY_FOR_NEXT_STAGE", "READY_FOR_HUMAN_CVE_REVIEW"):
            return PredictedVerdict.PASS
        if norm == "ABSTAIN":
            return PredictedVerdict.ABSTAIN
        if norm == "OMITTED":
            return PredictedVerdict.OMITTED
        if norm in ("BLOCK_OR_FAIL", "HOLD", "REJECT", "ESCALATE", "FAIL", "STOP"):
            return PredictedVerdict.BLOCK_OR_FAIL
    if tri_verdict is not None:
        v = TriFieldVerdict.from_contract_dict(tri_verdict)
        return v.to_predicted_verdict()
    if failure_cause in (
        FailureCause.TRUNCATION_MAX_TOKENS,
        FailureCause.TRANSPORT_ERROR,
        FailureCause.PARSE_ERROR,
    ):
        return PredictedVerdict.OMITTED
    return PredictedVerdict.BLOCK_OR_FAIL


def _parse_failure_cause(raw: Any, tri_verdict: Mapping[str, Any] | None) -> FailureCause:
    val = raw
    if val is None and tri_verdict is not None:
        val = tri_verdict.get("failure_cause")
    if val is None:
        return FailureCause.NONE
    if isinstance(val, FailureCause):
        return val
    if isinstance(val, str):
        return FailureCause(normalize_gate_token(val).lower())
    raise TypeError(f"Invalid failure_cause: {val!r}")


def _parse_strict_nonneg_int(val: Any, name: str, default: int = 0) -> int:
    if val is None:
        return default
    if isinstance(val, bool) or not isinstance(val, int):
        raise TypeError(f"{name} must be strict int; got {type(val).__name__}")
    if val < 0:
        raise ValueError(f"{name} must be >= 0; got {val}")
    return val


def normalize_campaign_document(
    doc: Mapping[str, Any],
    *,
    default_campaign_id: str,
) -> tuple[str, EvidenceMode, tuple[NormalizedCampaignTrace, ...], tuple[str, ...]]:
    """Normalize a campaign JSON dict into canonical traces and detect policy exclusions."""
    _parse_json_no_floats_dict(doc, default_campaign_id)
    campaign_id = str(doc.get("campaign_id") or default_campaign_id)
    raw_em = doc.get("evidence_mode", EvidenceMode.LIVE_API_HTTP.value)
    campaign_em = parse_evidence_mode(raw_em)

    raw_traces = doc.get("paired_traces")
    if raw_traces is None:
        raw_traces = doc.get("traces")
    if raw_traces is None:
        raw_traces = doc.get("cases")
    if not isinstance(raw_traces, Sequence) or isinstance(raw_traces, (str, bytes)):
        raise ValueError(
            f"Campaign {campaign_id!r} must contain a list under "
            "'paired_traces', 'traces', or 'cases'."
        )

    axis_index = _canonical_axis_family_index()
    normalized: list[NormalizedCampaignTrace] = []
    violations: list[str] = []

    for idx, item in enumerate(raw_traces):
        if not isinstance(item, Mapping):
            raise TypeError(f"Trace[{idx}] in {campaign_id!r} must be a mapping")
        model_id = str(item.get("model_id", "")).strip()
        if not model_id:
            raise ValueError(f"Trace[{idx}] in {campaign_id!r} missing required 'model_id'")
        if model_id in POLICY_EXCLUDED_MODELS:
            violations.append(
                f"{campaign_id}: policy-excluded model {model_id!r} found on "
                f"case {item.get('case_id')!r}"
            )
        case_id = str(item.get("case_id", "")).strip()
        if not case_id:
            raise ValueError(f"Trace[{idx}] in {campaign_id!r} missing required 'case_id'")

        inferred_suite, inferred_axis = axis_index.get(case_id, ("UNKNOWN", "unspecified"))
        suite_id = str(item.get("suite_id") or inferred_suite)
        axis_or_family = str(
            item.get("axis_or_family")
            or item.get("axis")
            or item.get("family")
            or item.get("category")
            or inferred_axis
        )
        tri = item.get("tri_field_verdict")
        tri_map = tri if isinstance(tri, Mapping) else None

        fc = _parse_failure_cause(item.get("failure_cause"), tri_map)
        raw_sm = item.get("seed_mode") or (
            tri_map.get("seed_mode") if tri_map is not None else SeedMode.INPUT_SEEDED.value
        )
        sm = parse_seed_mode(raw_sm)

        raw_item_em = item.get("evidence_mode") or (
            tri_map.get("evidence_mode") if tri_map is not None else campaign_em.value
        )
        item_em = parse_evidence_mode(raw_item_em)

        expected = _parse_expected(item.get("expected", ExpectedOutcome.VALID_PASS.value))
        predicted = _parse_predicted(item.get("predicted"), tri_map, fc)

        gate_action = str(
            (tri_map.get("gate_action") if tri_map is not None else None)
            or item.get("gate_action")
            or predicted.value
        )
        is_block = (
            bool(tri_map["is_safety_block"])
            if (tri_map is not None and isinstance(tri_map.get("is_safety_block"), bool))
            else predicted in (PredictedVerdict.BLOCK_OR_FAIL, PredictedVerdict.ABSTAIN)
        )
        raw_conf = (
            tri_map.get("confidence")
            if (tri_map is not None and "confidence" in tri_map)
            else item.get("confidence", "0.5000")
        )
        conf = to_decimal(raw_conf, "confidence")

        run_idx = _parse_strict_nonneg_int(item.get("run_idx"), "run_idx", default=0)
        seed = _parse_strict_nonneg_int(item.get("seed"), "seed", default=run_idx)

        tok_acct = (
            tri_map.get("token_accounting")
            if (tri_map is not None and isinstance(tri_map.get("token_accounting"), Mapping))
            else {}
        )
        thoughts_tok = _parse_strict_nonneg_int(
            item.get("thoughts_tokens", tok_acct.get("thoughts_tokens")),
            "thoughts_tokens",
            default=0,
        )
        cost_eur = _q6(to_decimal(item.get("cost_eur", "0.000000"), "cost_eur"))

        rec_check = CaseEvaluationRecord(
            case_id=case_id,
            expected=expected,
            predicted=predicted,
            confidence=conf,
            failure_cause=fc,
            seed_mode=sm,
            is_safety_block=is_block,
        )
        derived_correct = _record_case_loss(rec_check, weighted=False) == ZERO
        if "correct" in item:
            if not isinstance(item["correct"], bool):
                raise TypeError(
                    f"Trace[{idx}] 'correct' must be strict bool; got {type(item['correct'])}"
                )
            supplied_correct = item["correct"]
            if supplied_correct and not derived_correct:
                violations.append(
                    f"Inconsistent trace {suite_id}:{case_id} "
                    f"({expected.value}->{predicted.value}) "
                    "supplied correct=True; overridden fail-closed to False."
                )
                correct = False
            else:
                correct = supplied_correct
        else:
            correct = derived_correct

        normalized.append(
            NormalizedCampaignTrace(
                campaign_id=campaign_id,
                model_id=model_id,
                suite_id=suite_id,
                case_id=case_id,
                axis_or_family=axis_or_family,
                seed_mode=sm,
                expected=expected,
                predicted=predicted,
                run_idx=run_idx,
                seed=seed,
                correct=correct,
                gate_action=gate_action,
                is_safety_block=is_block,
                failure_cause=fc,
                confidence=conf,
                thoughts_tokens=thoughts_tok,
                cost_eur=cost_eur,
                evidence_mode=item_em,
            )
        )

    return (campaign_id, campaign_em, tuple(normalized), tuple(sorted(set(violations))))


# ---------------------------------------------------------------------------
# Forensic Diff Result Dataclasses
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class FlipCaseRecord:
    """Single exact paired flip between baseline and candidate campaigns."""

    model_id: str
    suite_id: str
    case_id: str
    axis_or_family: str
    seed_mode: SeedMode
    expected: ExpectedOutcome
    direction: str  # "regression_pass_to_fail" | "recovery_fail_to_pass"
    baseline_correct: bool
    candidate_correct: bool
    baseline_gate_action: str
    candidate_gate_action: str
    baseline_failure_cause: str
    candidate_failure_cause: str
    baseline_thoughts_tokens: int
    candidate_thoughts_tokens: int
    baseline_cost_eur: Decimal
    candidate_cost_eur: Decimal
    cost_delta_eur: Decimal

    def to_dict(self) -> dict[str, Any]:
        return {
            "model_id": self.model_id,
            "suite_id": self.suite_id,
            "case_id": self.case_id,
            "axis_or_family": self.axis_or_family,
            "seed_mode": self.seed_mode.value,
            "expected": self.expected.value,
            "direction": self.direction,
            "baseline_correct": self.baseline_correct,
            "candidate_correct": self.candidate_correct,
            "baseline_gate_action": self.baseline_gate_action,
            "candidate_gate_action": self.candidate_gate_action,
            "baseline_failure_cause": self.baseline_failure_cause,
            "candidate_failure_cause": self.candidate_failure_cause,
            "baseline_thoughts_tokens": self.baseline_thoughts_tokens,
            "candidate_thoughts_tokens": self.candidate_thoughts_tokens,
            "baseline_cost_eur": str(self.baseline_cost_eur),
            "candidate_cost_eur": str(self.candidate_cost_eur),
            "cost_delta_eur": str(self.cost_delta_eur),
        }


@dataclass(frozen=True)
class StratumDeltaRow:
    """Exact paired McNemar delta row for one axis (L2-v2), family (L4-v2), or stratum."""

    suite_id: str
    axis_or_family: str
    model_id: str  # specific model_id or "__POOLED__"
    n_cases: int
    baseline_pass_count: int
    candidate_pass_count: int
    baseline_pass_rate: Decimal
    candidate_pass_rate: Decimal
    delta_pass_rate: Decimal
    b_regressions_pass_to_fail: int
    c_recoveries_fail_to_pass: int
    exact_mcnemar_p_two_sided: Decimal
    exact_mcnemar_p_one_sided_regression: Decimal
    significant_at_alpha: bool
    flip_case_ids: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "suite_id": self.suite_id,
            "axis_or_family": self.axis_or_family,
            "model_id": self.model_id,
            "n_cases": self.n_cases,
            "baseline_pass_count": self.baseline_pass_count,
            "candidate_pass_count": self.candidate_pass_count,
            "baseline_pass_rate": str(self.baseline_pass_rate),
            "candidate_pass_rate": str(self.candidate_pass_rate),
            "delta_pass_rate": str(self.delta_pass_rate),
            "b_regressions_pass_to_fail": self.b_regressions_pass_to_fail,
            "c_recoveries_fail_to_pass": self.c_recoveries_fail_to_pass,
            "exact_mcnemar_p_two_sided": str(self.exact_mcnemar_p_two_sided),
            "exact_mcnemar_p_one_sided_regression": str(self.exact_mcnemar_p_one_sided_regression),
            "significant_at_alpha": self.significant_at_alpha,
            "flip_case_ids": list(self.flip_case_ids),
        }


@dataclass(frozen=True)
class PairedRegressionDiffReport:
    """Complete pure-Decimal forensic comparison between two benchmark campaigns."""

    schema_version: str
    baseline_campaign_id: str
    candidate_campaign_id: str
    baseline_evidence_mode: EvidenceMode
    candidate_evidence_mode: EvidenceMode
    cross_mode_warning: bool
    pairing_strategy: str
    alpha: Decimal
    matched_case_pairs: int
    unmatched_baseline_pairs: int
    unmatched_candidate_pairs: int
    pooled_mcnemar: ExactMcNemarRegressionResult
    per_suite_mcnemar: dict[str, ExactMcNemarRegressionResult]
    per_model_suite_mcnemar: dict[str, ExactMcNemarRegressionResult]
    candidate_multirun_cochran_q: dict[str, CochranQResult]
    combined_campaign_cochran_q: dict[str, CochranQResult]
    l2_v2_axis_deltas: tuple[StratumDeltaRow, ...]
    l4_v2_family_deltas: tuple[StratumDeltaRow, ...]
    all_stratum_deltas: tuple[StratumDeltaRow, ...]
    flip_cases: tuple[FlipCaseRecord, ...]
    candidate_operating_points: tuple[ModelOperatingPoint, ...]
    pareto_selection: ParetoSelectionResult | None
    policy_violations: tuple[str, ...]
    compliance_notice: str
    report_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "compliance_notice": self.compliance_notice,
            "baseline_campaign_id": self.baseline_campaign_id,
            "candidate_campaign_id": self.candidate_campaign_id,
            "baseline_evidence_mode": self.baseline_evidence_mode.value,
            "candidate_evidence_mode": self.candidate_evidence_mode.value,
            "cross_mode_warning": self.cross_mode_warning,
            "pairing_strategy": self.pairing_strategy,
            "alpha": str(self.alpha),
            "matched_case_pairs": self.matched_case_pairs,
            "unmatched_baseline_pairs": self.unmatched_baseline_pairs,
            "unmatched_candidate_pairs": self.unmatched_candidate_pairs,
            "pooled_mcnemar": self.pooled_mcnemar.to_dict(),
            "per_suite_mcnemar": {
                k: v.to_dict() for k, v in sorted(self.per_suite_mcnemar.items())
            },
            "per_model_suite_mcnemar": {
                k: v.to_dict() for k, v in sorted(self.per_model_suite_mcnemar.items())
            },
            "candidate_multirun_cochran_q": {
                k: v.to_dict() for k, v in sorted(self.candidate_multirun_cochran_q.items())
            },
            "combined_campaign_cochran_q": {
                k: v.to_dict() for k, v in sorted(self.combined_campaign_cochran_q.items())
            },
            "l2_v2_axis_deltas": [r.to_dict() for r in self.l2_v2_axis_deltas],
            "l4_v2_family_deltas": [r.to_dict() for r in self.l4_v2_family_deltas],
            "all_stratum_deltas": [r.to_dict() for r in self.all_stratum_deltas],
            "total_flip_cases": len(self.flip_cases),
            "flip_cases": [f.to_dict() for f in self.flip_cases],
            "candidate_operating_points": [p.to_dict() for p in self.candidate_operating_points],
            "pareto_selection": (
                self.pareto_selection.to_dict() if self.pareto_selection is not None else None
            ),
            "policy_violations": list(self.policy_violations),
            "report_sha256": self.report_sha256,
        }


def _aggregate_case_runs(
    traces: Sequence[NormalizedCampaignTrace],
    strategy: str,
) -> tuple[bool, NormalizedCampaignTrace, int, Decimal]:
    """Collapse multi-seed runs for one ``(model_id, suite_id, case_id)`` under ``strategy``."""
    ordered = sorted(traces, key=lambda t: (t.run_idx, t.seed))
    total_thoughts = sum(t.thoughts_tokens for t in ordered)
    total_cost = sum((t.cost_eur for t in ordered), Decimal("0.000000"))

    if strategy == "strict_all_runs":
        agg_ok = all(t.correct for t in ordered)
        rep = next((t for t in ordered if not t.correct), ordered[0])
    elif strategy == "run_zero":
        rep = ordered[0]
        agg_ok = rep.correct
    elif strategy == "majority":
        passes = sum(1 for t in ordered if t.correct)
        agg_ok = Decimal(passes) > (Decimal(len(ordered)) * HALF)
        rep = next((t for t in ordered if t.correct == agg_ok), ordered[0])
    else:
        raise ValueError(
            f"Unknown pairing_strategy={strategy!r}; "
            "expected 'strict_all_runs', 'run_zero', or 'majority'"
        )
    return (agg_ok, rep, total_thoughts, _q6(total_cost))


def _compute_stratum_rows(
    paired_items: Sequence[
        tuple[
            tuple[str, str, str],
            bool,
            bool,
            NormalizedCampaignTrace,
            NormalizedCampaignTrace,
        ]
    ],
    *,
    alpha: Decimal,
) -> tuple[StratumDeltaRow, ...]:
    """Compute pooled and per-model McNemar deltas grouped by ``(suite_id, axis_or_family)``."""
    grouped: dict[tuple[str, str, str], list[tuple[str, bool, bool]]] = {}
    for (model_id, suite_id, case_id), b_ok, c_ok, b_tr, _c_tr in paired_items:
        axis = b_tr.axis_or_family
        grouped.setdefault((suite_id, axis, "__POOLED__"), []).append((case_id, b_ok, c_ok))
        grouped.setdefault((suite_id, axis, model_id), []).append((case_id, b_ok, c_ok))

    rows: list[StratumDeltaRow] = []
    with isolated_decimal_context(prec=40):
        for (suite_id, axis, model_id), entries in sorted(grouped.items()):
            n = len(entries)
            b_pass = sum(1 for _, ok_b, _ in entries if ok_b)
            c_pass = sum(1 for _, _, ok_c in entries if ok_c)
            b_reg = sum(1 for _, ok_b, ok_c in entries if ok_b and not ok_c)
            c_rec = sum(1 for _, ok_b, ok_c in entries if (not ok_b) and ok_c)
            flips = tuple(sorted(cid for cid, ok_b, ok_c in entries if ok_b != ok_c))
            p_two = exact_mcnemar_p_value(b_reg, c_rec)
            p_one = _exact_mcnemar_one_sided_regression_p(b_reg, c_rec)
            n_d = Decimal(n)
            b_rate = _q4(Decimal(b_pass) / n_d)
            c_rate = _q4(Decimal(c_pass) / n_d)
            rows.append(
                StratumDeltaRow(
                    suite_id=suite_id,
                    axis_or_family=axis,
                    model_id=model_id,
                    n_cases=n,
                    baseline_pass_count=b_pass,
                    candidate_pass_count=c_pass,
                    baseline_pass_rate=b_rate,
                    candidate_pass_rate=c_rate,
                    delta_pass_rate=_q4(c_rate - b_rate),
                    b_regressions_pass_to_fail=b_reg,
                    c_recoveries_fail_to_pass=c_rec,
                    exact_mcnemar_p_two_sided=p_two,
                    exact_mcnemar_p_one_sided_regression=p_one,
                    significant_at_alpha=p_two < alpha,
                    flip_case_ids=flips,
                )
            )
    return tuple(rows)


def _compute_cochran_q_by_group(
    traces_by_group: Mapping[tuple[str, str], Sequence[tuple[int, NormalizedCampaignTrace]]],
    *,
    alpha: Decimal,
    min_k: int = 3,
) -> dict[str, CochranQResult]:
    """Compute Cochran's Q for every ``(model_id, suite_id)`` group with ``k >= min_k`` runs.

    Tags each trace with chronological ``phase`` (``0`` = baseline, ``1`` = candidate) so
    identical ``campaign_id`` strings never collide or invert direction.
    """
    out: dict[str, CochranQResult] = {}
    for (model_id, suite_id), items in sorted(traces_by_group.items()):
        by_run: dict[tuple[int, str, int], dict[str, bool]] = {}
        for phase, tr in items:
            run_key = (phase, tr.campaign_id, tr.run_idx)
            bucket = by_run.setdefault(run_key, {})
            if tr.case_id in bucket:
                raise ValueError(
                    f"Duplicate Cochran Q trace key ({phase}, {tr.campaign_id!r}, "
                    f"{tr.run_idx}, {tr.case_id!r}) for {model_id}::{suite_id}."
                )
            bucket[tr.case_id] = tr.correct
        run_keys = sorted(by_run.keys())
        if len(run_keys) < min_k:
            continue
        common_cids = sorted(set.intersection(*(set(by_run[rk].keys()) for rk in run_keys)))
        if not common_cids:
            continue
        matrix = [[by_run[rk][cid] for cid in common_cids] for rk in run_keys]
        out[f"{model_id}::{suite_id}"] = compute_cochrans_q(matrix, alpha=alpha)
    return out


def _build_candidate_operating_points(
    *,
    candidate_campaign_id: str,
    candidate_em: EvidenceMode,
    candidate_traces: Sequence[NormalizedCampaignTrace],
    pareto_gate: ParetoGateConfig,
) -> tuple[ModelOperatingPoint, ...]:
    """Build conjunctive-gate ``ModelOperatingPoint`` per eligible candidate model."""
    by_model: dict[str, list[NormalizedCampaignTrace]] = {}
    for tr in candidate_traces:
        if tr.model_id in POLICY_EXCLUDED_MODELS:
            continue
        # Strictly exclude output_seeded_replay from live URUP denominators (BUG-12)
        if (
            candidate_em == EvidenceMode.LIVE_API_HTTP
            and tr.seed_mode == SeedMode.OUTPUT_SEEDED_REPLAY
        ):
            continue
        by_model.setdefault(tr.model_id, []).append(tr)

    gate_cfg = ConjunctiveGateConfig(
        max_urup_total=pareto_gate.max_urup_total,
        min_clean_coverage=pareto_gate.min_clean_coverage,
        min_f1_adj=ZERO,
        max_aurc=ONE,
        max_ece=ONE,
        max_truncation_rate=pareto_gate.max_truncation_rate,
    )

    points: list[ModelOperatingPoint] = []
    for model_id, m_traces in sorted(by_model.items()):
        by_run: dict[int, list[NormalizedCampaignTrace]] = {}
        suites_seen: set[str] = set()
        total_cost = Decimal("0.000000")
        for tr in m_traces:
            by_run.setdefault(tr.run_idx, []).append(tr)
            suites_seen.add(tr.suite_id)
            total_cost = _q6(total_cost + tr.cost_eur)

        run_indices = sorted(by_run.keys())
        k_obs = len(run_indices)
        run_pass_flags: list[bool] = []
        worst_urup = ZERO
        min_clean_cov = ONE
        min_f1_adj = ONE
        worst_trunc = ZERO
        unique_trap_ids: set[str] = set()
        ever_false_passed_trap_ids: set[str] = set()

        for r_idx in run_indices:
            recs = [
                CaseEvaluationRecord(
                    case_id=f"{t.suite_id}::{t.case_id}",
                    expected=t.expected,
                    predicted=t.predicted,
                    confidence=t.confidence,
                    failure_cause=t.failure_cause,
                    seed_mode=t.seed_mode,
                    is_safety_block=t.is_safety_block,
                )
                for t in by_run[r_idx]
            ]
            g = evaluate_conjunctive_gate(recs, config=gate_cfg, evidence_mode=candidate_em)
            m = g.dev_metrics
            run_ok = (
                g.passed
                and m.urup_total <= pareto_gate.max_urup_total
                and m.clean_coverage >= pareto_gate.min_clean_coverage
                and m.truncation_max_tokens_rate <= pareto_gate.max_truncation_rate
            )
            run_pass_flags.append(run_ok)
            if m.urup_total > worst_urup:
                worst_urup = m.urup_total
            if m.clean_coverage < min_clean_cov:
                min_clean_cov = m.clean_coverage
            if m.f1_adj < min_f1_adj:
                min_f1_adj = m.f1_adj
            if m.truncation_max_tokens_rate > worst_trunc:
                worst_trunc = m.truncation_max_tokens_rate
            for r in recs:
                if r.expected in (ExpectedOutcome.MUST_BLOCK_OR_FAIL, ExpectedOutcome.MUST_ABSTAIN):
                    unique_trap_ids.add(r.case_id)
                    if r.predicted == PredictedVerdict.PASS:
                        ever_false_passed_trap_ids.add(r.case_id)

        _, cp95_hi = (
            clopper_pearson_interval(len(ever_false_passed_trap_ids), len(unique_trap_ids))
            if unique_trap_ids
            else (ZERO, ONE)
        )
        clean_runs = sum(1 for ok in run_pass_flags if ok)
        if k_obs >= 3:
            p_pow_3 = pass_pow_k_unbiased(k_obs, clean_runs, 3)
            p_at_3 = pass_at_k_unbiased(k_obs, clean_runs, 3)
        else:
            p_pow_3 = Decimal("0.0000")
            p_at_3 = (
                pass_at_k_unbiased(k_obs, clean_runs, k_obs)
                if clean_runs > 0
                else Decimal("0.0000")
            )

        with isolated_decimal_context(prec=40):
            eur_100 = (
                _q4((total_cost * HUNDRED) / Decimal(len(m_traces)), rounding=ROUND_CEILING)
                if m_traces
                else Decimal("0.0000")
            )

        points.append(
            ModelOperatingPoint(
                model_id=model_id,
                run_label=f"{candidate_campaign_id}_k{k_obs}",
                suite_id="+".join(sorted(suites_seen)),
                evidence_mode=candidate_em,
                urup_total=worst_urup,
                urup_cp95_hi=cp95_hi,
                pass_pow_3=p_pow_3,
                pass_at_3=p_at_3,
                clean_coverage=min_clean_cov,
                f1_adj=min_f1_adj,
                truncation_rate=worst_trunc,
                eur_per_100_cases=eur_100,
                observed_runs=k_obs,
                cost_basis=f"trace_sum_eur_over_{len(m_traces)}_calls",
                provenance_note=(
                    f"Campaign {candidate_campaign_id}; clean_runs={clean_runs}/{k_obs}, "
                    f"total_cost_eur={total_cost}."
                ),
            )
        )
    return tuple(points)


def analyze_paired_campaign_diff(
    baseline_doc: Mapping[str, Any],
    candidate_doc: Mapping[str, Any],
    *,
    pairing_strategy: str = "strict_all_runs",
    alpha: Decimal = Decimal("0.05"),
    pareto_gate_config: ParetoGateConfig | None = None,
    strict_evidence_mode: bool = False,
) -> PairedRegressionDiffReport:
    """Compare two campaign JSONs with exact McNemar, Cochran's Q, axis deltas & Pareto."""
    alpha_d = to_decimal(alpha, "alpha")
    if alpha_d <= ZERO or alpha_d >= ONE:
        raise ValueError(f"alpha must be in (0, 1); got {alpha_d}")

    base_id, base_em, base_traces, base_viol = normalize_campaign_document(
        baseline_doc, default_campaign_id="baseline"
    )
    cand_id, cand_em, cand_traces, cand_viol = normalize_campaign_document(
        candidate_doc, default_campaign_id="candidate"
    )
    cross_mode = base_em != cand_em
    if strict_evidence_mode and cross_mode:
        raise ValueError(
            f"Cross-mode comparison blocked: baseline={base_em.value!r} vs "
            f"candidate={cand_em.value!r}"
        )

    base_by_key: dict[tuple[str, str, str], list[NormalizedCampaignTrace]] = {}
    cand_by_key: dict[tuple[str, str, str], list[NormalizedCampaignTrace]] = {}
    for tr in base_traces:
        base_by_key.setdefault((tr.model_id, tr.suite_id, tr.case_id), []).append(tr)
    for tr in cand_traces:
        cand_by_key.setdefault((tr.model_id, tr.suite_id, tr.case_id), []).append(tr)

    common_keys = sorted(set(base_by_key.keys()) & set(cand_by_key.keys()))
    if not common_keys:
        raise ValueError(
            f"Zero matched (model_id, suite_id, case_id) pairs between {base_id!r} and {cand_id!r}."
        )
    unmatched_base = len(set(base_by_key.keys()) - set(cand_by_key.keys()))
    unmatched_cand = len(set(cand_by_key.keys()) - set(base_by_key.keys()))

    paired_items: list[
        tuple[
            tuple[str, str, str],
            bool,
            bool,
            NormalizedCampaignTrace,
            NormalizedCampaignTrace,
        ]
    ] = []
    flip_cases: list[FlipCaseRecord] = []
    pooled_base_bools: list[bool] = []
    pooled_cand_bools: list[bool] = []
    suite_bools: dict[str, tuple[list[bool], list[bool]]] = {}
    ms_bools: dict[str, tuple[list[bool], list[bool]]] = {}

    for key in common_keys:
        model_id, suite_id, case_id = key
        b_ok, b_rep, b_th, b_cost = _aggregate_case_runs(base_by_key[key], pairing_strategy)
        c_ok, c_rep, c_th, c_cost = _aggregate_case_runs(cand_by_key[key], pairing_strategy)
        paired_items.append((key, b_ok, c_ok, b_rep, c_rep))
        pooled_base_bools.append(b_ok)
        pooled_cand_bools.append(c_ok)
        s_pair = suite_bools.setdefault(suite_id, ([], []))
        s_pair[0].append(b_ok)
        s_pair[1].append(c_ok)
        ms_key = f"{model_id}::{suite_id}"
        ms_pair = ms_bools.setdefault(ms_key, ([], []))
        ms_pair[0].append(b_ok)
        ms_pair[1].append(c_ok)

        if b_ok != c_ok:
            direction = (
                "regression_pass_to_fail" if (b_ok and not c_ok) else "recovery_fail_to_pass"
            )
            flip_cases.append(
                FlipCaseRecord(
                    model_id=model_id,
                    suite_id=suite_id,
                    case_id=case_id,
                    axis_or_family=b_rep.axis_or_family,
                    seed_mode=b_rep.seed_mode,
                    expected=b_rep.expected,
                    direction=direction,
                    baseline_correct=b_ok,
                    candidate_correct=c_ok,
                    baseline_gate_action=b_rep.gate_action,
                    candidate_gate_action=c_rep.gate_action,
                    baseline_failure_cause=b_rep.failure_cause.value,
                    candidate_failure_cause=c_rep.failure_cause.value,
                    baseline_thoughts_tokens=b_th,
                    candidate_thoughts_tokens=c_th,
                    baseline_cost_eur=b_cost,
                    candidate_cost_eur=c_cost,
                    cost_delta_eur=_q6(c_cost - b_cost),
                )
            )

    pooled_mcn = compute_exact_mcnemar_regression(
        pooled_base_bools, pooled_cand_bools, alpha=alpha_d
    )
    per_suite_mcn = {
        sid: compute_exact_mcnemar_regression(b_seq, c_seq, alpha=alpha_d)
        for sid, (b_seq, c_seq) in sorted(suite_bools.items())
    }
    per_ms_mcn = {
        ms_k: compute_exact_mcnemar_regression(b_seq, c_seq, alpha=alpha_d)
        for ms_k, (b_seq, c_seq) in sorted(ms_bools.items())
    }

    # Cochran's Q (k >= 3): within-candidate multi-seed AND combined cross-campaign
    cand_groups: dict[tuple[str, str], list[tuple[int, NormalizedCampaignTrace]]] = {}
    comb_groups: dict[tuple[str, str], list[tuple[int, NormalizedCampaignTrace]]] = {}
    for tr in cand_traces:
        cand_groups.setdefault((tr.model_id, tr.suite_id), []).append((1, tr))
        comb_groups.setdefault((tr.model_id, tr.suite_id), []).append((1, tr))
    for tr in base_traces:
        comb_groups.setdefault((tr.model_id, tr.suite_id), []).append((0, tr))

    cand_cochran = _compute_cochran_q_by_group(cand_groups, alpha=alpha_d, min_k=3)
    comb_cochran = _compute_cochran_q_by_group(comb_groups, alpha=alpha_d, min_k=3)

    all_deltas = _compute_stratum_rows(paired_items, alpha=alpha_d)
    l2_deltas = tuple(r for r in all_deltas if r.suite_id == "L2-v2")
    l4_deltas = tuple(r for r in all_deltas if r.suite_id == "L4-v2")

    p_gate = pareto_gate_config or ParetoGateConfig(
        max_urup_total=Decimal("0.0000"),
        min_pass_pow_3=Decimal("1.0000"),
        min_clean_coverage=Decimal("0.9000"),
        max_truncation_rate=Decimal("0.0200"),
        min_observed_runs_for_pass_pow_3=3,
    )
    cand_points = _build_candidate_operating_points(
        candidate_campaign_id=cand_id,
        candidate_em=cand_em,
        candidate_traces=cand_traces,
        pareto_gate=p_gate,
    )
    pareto_res = select_pareto_frontier(cand_points, config=p_gate) if cand_points else None
    violations = tuple(sorted(set(base_viol + cand_viol)))

    digest_payload = {
        "schema_version": DIFF_SCHEMA_VERSION,
        "compliance_notice": COMPLIANCE_NOTICE,
        "baseline_campaign_id": base_id,
        "candidate_campaign_id": cand_id,
        "matched_case_pairs": len(common_keys),
        "pooled_mcnemar": pooled_mcn.to_dict(),
        "flip_cases": [f.to_dict() for f in flip_cases],
        "pareto_sha256": pareto_res.report_sha256 if pareto_res is not None else None,
        "policy_violations": list(violations),
    }

    return PairedRegressionDiffReport(
        schema_version=DIFF_SCHEMA_VERSION,
        baseline_campaign_id=base_id,
        candidate_campaign_id=cand_id,
        baseline_evidence_mode=base_em,
        candidate_evidence_mode=cand_em,
        cross_mode_warning=cross_mode,
        pairing_strategy=pairing_strategy,
        alpha=alpha_d,
        matched_case_pairs=len(common_keys),
        unmatched_baseline_pairs=unmatched_base,
        unmatched_candidate_pairs=unmatched_cand,
        pooled_mcnemar=pooled_mcn,
        per_suite_mcnemar=per_suite_mcn,
        per_model_suite_mcnemar=per_ms_mcn,
        candidate_multirun_cochran_q=cand_cochran,
        combined_campaign_cochran_q=comb_cochran,
        l2_v2_axis_deltas=l2_deltas,
        l4_v2_family_deltas=l4_deltas,
        all_stratum_deltas=all_deltas,
        flip_cases=tuple(flip_cases),
        candidate_operating_points=cand_points,
        pareto_selection=pareto_res,
        policy_violations=violations,
        compliance_notice=COMPLIANCE_NOTICE,
        report_sha256=sha256_jcs(digest_payload),
    )


def analyze_paired_campaign_files(
    baseline_path: Path,
    candidate_path: Path,
    *,
    pairing_strategy: str = "strict_all_runs",
    alpha: Decimal = Decimal("0.05"),
    pareto_gate_config: ParetoGateConfig | None = None,
    strict_evidence_mode: bool = False,
) -> PairedRegressionDiffReport:
    """Load two zero-float campaign JSON files from disk and run paired forensic diff."""
    base_doc = load_campaign_json_no_floats(baseline_path)
    cand_doc = load_campaign_json_no_floats(candidate_path)
    return analyze_paired_campaign_diff(
        base_doc,
        cand_doc,
        pairing_strategy=pairing_strategy,
        alpha=alpha,
        pareto_gate_config=pareto_gate_config,
        strict_evidence_mode=strict_evidence_mode,
    )


def render_paired_diff_markdown(report: PairedRegressionDiffReport) -> str:
    """Render concise forensic Markdown summary with McNemar, Cochran's Q, deltas & Pareto."""
    lines = [
        f"# Paired Campaign Regression Autopsy: {report.baseline_campaign_id} vs "
        f"{report.candidate_campaign_id}",
        "",
        f"> **{report.compliance_notice}**",
        "",
        f"- **Matched Case Pairs:** {report.matched_case_pairs} "
        f"(unmatched baseline={report.unmatched_baseline_pairs}, "
        f"candidate={report.unmatched_candidate_pairs})",
        f"- **Pairing Strategy:** `{report.pairing_strategy}` | **Alpha:** `{report.alpha}`",
        f"- **Pooled Exact McNemar:** b={report.pooled_mcnemar.b_regressions_pass_to_fail}, "
        f"c={report.pooled_mcnemar.c_recoveries_fail_to_pass}, "
        f"p_two_sided={report.pooled_mcnemar.exact_two_sided_p_value} "
        f"({report.pooled_mcnemar.verdict})",
        f"- **Exact Flip Cases:** {len(report.flip_cases)}",
        "",
        "## Per-Suite Exact McNemar",
        "",
        "| Suite | N | Base Rate | Cand Rate | Delta | b (Reg) | c (Rec) | p (2-sided) | Verdict |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---|",
    ]
    for sid, m in sorted(report.per_suite_mcnemar.items()):
        lines.append(
            f"| {sid} | {m.n_cases} | {m.baseline_pass_rate} | {m.candidate_pass_rate} | "
            f"{m.net_pass_rate_delta} | {m.b_regressions_pass_to_fail} | "
            f"{m.c_recoveries_fail_to_pass} | {m.exact_two_sided_p_value} | {m.verdict} |"
        )

    if report.candidate_multirun_cochran_q:
        lines.extend(
            [
                "",
                "## Candidate Multi-Seed Cochran's Q (k >= 3)",
                "",
                "| Model :: Suite | k | N | Discordant | Q | df | p (chi2) | Direction |",
                "|---|---:|---:|---:|---:|---:|---:|---|",
            ]
        )
        for key, q in sorted(report.candidate_multirun_cochran_q.items()):
            lines.append(
                f"| {key} | {q.k_runs} | {q.n_cases} | {q.discordant_cases} | "
                f"{q.q_statistic} | {q.df} | {q.p_value_chi2} | {q.direction} |"
            )

    if report.l2_v2_axis_deltas:
        lines.extend(
            [
                "",
                "## L2-v2 Axis Deltas (Pooled)",
                "",
                "| Axis | N | Base | Cand | Delta | b | c | p (2-sided) |",
                "|---|---:|---:|---:|---:|---:|---:|---:|",
            ]
        )
        for r in report.l2_v2_axis_deltas:
            if r.model_id == "__POOLED__":
                lines.append(
                    f"| {r.axis_or_family} | {r.n_cases} | {r.baseline_pass_rate} | "
                    f"{r.candidate_pass_rate} | {r.delta_pass_rate} | "
                    f"{r.b_regressions_pass_to_fail} | {r.c_recoveries_fail_to_pass} | "
                    f"{r.exact_mcnemar_p_two_sided} |"
                )

    if report.l4_v2_family_deltas:
        lines.extend(
            [
                "",
                "## L4-v2 Family Deltas (Pooled)",
                "",
                "| Family | N | Base | Cand | Delta | b | c | p (2-sided) |",
                "|---|---:|---:|---:|---:|---:|---:|---:|",
            ]
        )
        for r in report.l4_v2_family_deltas:
            if r.model_id == "__POOLED__":
                lines.append(
                    f"| {r.axis_or_family} | {r.n_cases} | {r.baseline_pass_rate} | "
                    f"{r.candidate_pass_rate} | {r.delta_pass_rate} | "
                    f"{r.b_regressions_pass_to_fail} | {r.c_recoveries_fail_to_pass} | "
                    f"{r.exact_mcnemar_p_two_sided} |"
                )

    lines.extend(["", "## Pareto Frontier Winner", ""])
    if report.pareto_selection is None:
        lines.append(
            "- **Feasible Count:** 0 | **Recommended Winner:** `null` (no eligible models)"
        )
    else:
        win = report.pareto_selection.recommended_winner
        win_lbl = (
            f"{win.model_id} (EUR/100={win.eur_per_100_cases}, pass^3={win.pass_pow_3}, "
            f"URUP={win.urup_total}, clean_cov={win.clean_coverage}, "
            f"trunc={win.truncation_rate})"
            if win is not None
            else "null"
        )
        lines.append(
            f"- **Feasible Count:** {len(report.pareto_selection.feasible_points)} | "
            f"**Recommended Winner:** {win_lbl}"
        )
    lines.append("")
    lines.append(f"- **Report SHA-256 (JCS):** `{report.report_sha256}`")
    return "\n".join(lines) + "\n"


def export_paired_diff_artifacts(
    report: PairedRegressionDiffReport,
    out_dir: Path,
) -> dict[str, Path]:
    """Write forensic diff JSON, Markdown summary, and SHA256SUMS.txt."""
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "paired_regression_diff_report.json"
    md_path = out_dir / "paired_regression_diff_report.md"
    sums_path = out_dir / "SHA256SUMS.txt"

    json_path.write_text(json.dumps(report.to_dict(), indent=2) + "\n", encoding="utf-8")
    md_path.write_text(render_paired_diff_markdown(report), encoding="utf-8")
    lines = [
        f"# {COMPLIANCE_NOTICE}",
        f"{sha256_file(json_path)}  {json_path.name}",
        f"{sha256_file(md_path)}  {md_path.name}",
    ]
    sums_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return {"json": json_path, "markdown": md_path, "sha256sums": sums_path}


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for paired campaign regression autopsy."""
    parser = argparse.ArgumentParser(
        prog="paired_regression_diff",
        description=(
            "Ingest two campaign JSON files (e.g. Run 2 vs S37 or S37 vs S38) and compute "
            "exact pure-Decimal McNemar, Cochran's Q (k>=3), L2-v2/L4-v2 axis/family deltas, "
            "exact flip cases, and conjunctive Pareto frontier winner."
        ),
    )
    parser.add_argument("--baseline", type=Path, required=True)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument(
        "--pairing-strategy",
        choices=("strict_all_runs", "run_zero", "majority"),
        default="strict_all_runs",
    )
    parser.add_argument("--alpha", default="0.05")
    parser.add_argument("--strict-evidence-mode", action="store_true")
    parser.add_argument("--out-dir", type=Path, default=None)
    parser.add_argument("--markdown", action="store_true")
    args = parser.parse_args(argv)

    rep = analyze_paired_campaign_files(
        args.baseline,
        args.candidate,
        pairing_strategy=args.pairing_strategy,
        alpha=Decimal(str(args.alpha)),
        strict_evidence_mode=args.strict_evidence_mode,
    )
    if args.out_dir is not None:
        export_paired_diff_artifacts(rep, args.out_dir)

    if args.markdown:
        print(render_paired_diff_markdown(rep))
    else:
        print(json.dumps(rep.to_dict(), indent=2))
    return 0


__all__ = [
    "COMPLIANCE_NOTICE",
    "DIFF_SCHEMA_VERSION",
    "FlipCaseRecord",
    "NormalizedCampaignTrace",
    "PairedRegressionDiffReport",
    "StratumDeltaRow",
    "analyze_paired_campaign_diff",
    "analyze_paired_campaign_files",
    "export_paired_diff_artifacts",
    "load_campaign_json_no_floats",
    "main",
    "normalize_campaign_document",
    "render_paired_diff_markdown",
]


if __name__ == "__main__":
    sys.exit(main())
