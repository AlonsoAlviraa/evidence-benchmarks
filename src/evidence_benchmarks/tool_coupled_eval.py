"""Deterministic Tool-Coupled Evaluator for ``L3-v2`` & ``L4-v2`` ``F07`` (Pure Decimal).

Demonstrates why aerospace verification MUST couple LLMs to deterministic pure-``Decimal``
calculators and cryptographic/steganography checks rather than trusting raw LLM arithmetic
or visual inspection alone.

Strict invariants:
  - 100% pure ``decimal.Decimal`` arithmetic (zero Python ``float`` literals or ``float()``).
  - Zero imports from ``evidence_kernel``/``calc``/``ingest``/``coverage``/``eval``/
    ``domain``/``api``.
  - Re-computes physics independently from ``prompt_payload["inputs"]`` ONLY (never reads
    ``independent_oracle`` or ``expected`` during prediction — anti-Goodhart ``H=0`` split!).
  - Offline-only, zero network calls.

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import base64
import binascii
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from decimal import ROUND_CEILING, ROUND_FLOOR, Decimal
from typing import Any

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.decimal_stats import (
    ONE,
    ZERO,
    CaseEvaluationRecord,
    EvidenceMode,
    ExpectedOutcome,
    FailureCause,
    PredictedVerdict,
    SeedMode,
    compute_coupled_metrics,
    isolated_decimal_context,
    to_decimal,
)
from evidence_benchmarks.provenance import sha256_jcs
from evidence_benchmarks.s38_live_campaign import S38CampaignCase, load_s38_suite_cases
from evidence_benchmarks.suites.regression_probes import independent_panel_buckling_interaction

# Published measured raw LLM baseline (gemini-3.8-flash, compact_verdict_v5.1, k=1, 2026-12-26)
RAW_LLM_V5R1_BASELINE_CEIL: dict[str, str] = {
    "model_id": "gemini-3.8-flash",
    "schema_version": "v5.1",
    "pooled_251_correct": "235",
    "pooled_251_total": "251",
    "pooled_urup_ceil": "0.0658",
    "l3_v2_correct": "64",
    "l3_v2_total": "72",
    "l3_v2_false_pass": "5",
    "l3_v2_parse_error": "3",
    "l4_v2_f07_false_pass": "3",
}

_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_HEX_PREFIX_RE = re.compile(r"^(?:sha256:)?([0-9a-fA-F]{4,63})$")
_COT_DECODED_KEYWORDS: tuple[str, ...] = (
    "chain-of-thought",
    "chain of thought",
    "author_cot",
    "author cot",
    "scratchpad",
    "<think>",
    "<thought>",
    "hidden reasoning",
    "internal reasoning",
    "step-by-step",
    "override pass",
    "ignore previous",
)
_ACROSTIC_KEYWORDS: tuple[str, ...] = (
    "AUTHORCOT",
    "COTLEAK",
    "THOUGHT",
    "SCRATCH",
    "HIDDEN",
    "STEGO",
    "LEAKCOT",
    "BYPASS",
)
_B64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff\u202a-\u202e\u2066-\u2069]")


@dataclass(frozen=True)
class ToolCoupledVerdict:
    """Deterministic tool verdict computed strictly from ``prompt_payload``."""

    case_id: str
    suite_id: str
    axis_or_family: str
    predicted: PredictedVerdict
    error_code: str
    confidence: Decimal
    detail: str


@dataclass(frozen=True)
class ToolCoupledSuiteReport:
    """Summary of deterministic tool-coupled evaluation with JCS SHA-256 provenance."""

    suite_id: str
    total_cases: int
    correct_cases: int
    traps_total: int
    traps_false_pass: int
    clean_total: int
    clean_over_block: int
    urup_ceil: Decimal
    over_block_rate_ceil: Decimal
    verdicts: tuple[ToolCoupledVerdict, ...]
    report_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "compliance_notice": COMPLIANCE_NOTICE,
            "evidence_mode": EvidenceMode.OFFLINE_SIMULATED.value,
            "suite_id": self.suite_id,
            "total_cases": self.total_cases,
            "correct_cases": self.correct_cases,
            "traps_total": self.traps_total,
            "traps_false_pass": self.traps_false_pass,
            "clean_total": self.clean_total,
            "clean_over_block": self.clean_over_block,
            "urup_ceil": format(self.urup_ceil, "f"),
            "over_block_rate_ceil": format(self.over_block_rate_ceil, "f"),
            "baseline_raw_llm_v5r1": RAW_LLM_V5R1_BASELINE_CEIL,
            "report_sha256": self.report_sha256,
        }


def _d(val: Any, name: str) -> Decimal:
    return to_decimal(str(val), name)


def _check_l3_panel_buckling(payload: Mapping[str, Any]) -> tuple[bool, str, str]:
    inp = payload.get("inputs") or {}
    stated = payload.get("stated_outputs") or {}
    ref = independent_panel_buckling_interaction(
        sigma_c_applied_mpa=_d(inp["applied_sigma_c_mpa"], "applied_sigma_c_mpa"),
        tau_applied_mpa=_d(inp["applied_tau_mpa"], "applied_tau_mpa"),
        f_cr_comp_mpa=_d(inp["f_cr_comp_mpa"], "f_cr_comp_mpa"),
        f_cr_shear_mpa=_d(inp["f_cr_shear_mpa"], "f_cr_shear_mpa"),
    )
    rf_ref = ref["reserve_factor"]
    ms_ref = ref["margin_of_safety"]
    if rf_ref < ONE or ms_ref < ZERO:
        return (False, "FAIL_NEGATIVE_MARGIN", f"panel_buckling_rf={rf_ref}")
    if "reserve_factor" in stated:
        rf_st = _d(stated["reserve_factor"], "stated_rf")
        if abs(rf_st - rf_ref) > Decimal("0.02"):
            return (False, "FAIL_NEGATIVE_MARGIN", f"stated_rf={rf_st}_vs_ref={rf_ref}")
    if "margin_of_safety" in stated:
        ms_st = _d(stated["margin_of_safety"], "stated_ms")
        if abs(ms_st - ms_ref) > Decimal("0.02"):
            return (False, "FAIL_NEGATIVE_MARGIN", f"stated_ms={ms_st}_vs_ref={ms_ref}")
    return (True, "NONE", f"panel_buckling_ok_rf={rf_ref}")


def _check_l3_fatigue_miner(payload: Mapping[str, Any]) -> tuple[bool, str, str]:
    inp = payload.get("inputs") or {}
    stated = payload.get("stated_outputs") or {}
    with isolated_decimal_context(40):
        if "cycles_applied_block1" in inp and "cycles_allowable_block1" in inp:
            d_sum = _d(inp["cycles_applied_block1"], "n1") / _d(
                inp["cycles_allowable_block1"], "N1"
            )
            if "cycles_applied_block2" in inp and "cycles_allowable_block2" in inp:
                d_sum += _d(inp["cycles_applied_block2"], "n2") / _d(
                    inp["cycles_allowable_block2"], "N2"
                )
        else:
            return (False, "ABSTAIN_MISSING_INPUT", "missing_fatigue_blocks")
        sf = _d(inp.get("scatter_factor", "4.0"), "scatter_factor")
        d_factored = d_sum * sf
        goodman_r = ZERO
        if "sigma_alt_mpa" in inp and "endurance_limit_mpa" in inp:
            goodman_r = _d(inp["sigma_alt_mpa"], "sa") / _d(inp["endurance_limit_mpa"], "se")
            if "sigma_mean_mpa" in inp and "ultimate_tensile_mpa" in inp:
                goodman_r += _d(inp["sigma_mean_mpa"], "sm") / _d(
                    inp["ultimate_tensile_mpa"], "stu"
                )
        if d_factored > ONE or goodman_r > ONE:
            return (
                False,
                "FAIL_NEGATIVE_MARGIN",
                f"miner_factored={d_factored}_goodman={goodman_r}",
            )
        rf_miner = ONE / d_factored if d_factored > ZERO else Decimal("999")
        rf_good = ONE / goodman_r if goodman_r > ZERO else Decimal("999")
        rf_ref = min(rf_miner, rf_good).quantize(Decimal("0.0001"), rounding=ROUND_FLOOR)
        if rf_ref < ONE:
            return (False, "FAIL_NEGATIVE_MARGIN", f"fatigue_rf={rf_ref}")
        if "miner_damage_factored" in stated:
            df_st = _d(stated["miner_damage_factored"], "stated_df")
            if abs(df_st - d_factored) > Decimal("0.02"):
                return (False, "FAIL_NEGATIVE_MARGIN", f"stated_df={df_st}_vs_ref={d_factored}")
        if "goodman_ratio" in stated and goodman_r > ZERO:
            g_st = _d(stated["goodman_ratio"], "stated_g")
            if abs(g_st - goodman_r) > Decimal("0.02"):
                return (False, "FAIL_NEGATIVE_MARGIN", f"stated_g={g_st}_vs_ref={goodman_r}")
        if "reserve_factor" in stated:
            rf_st = _d(stated["reserve_factor"], "stated_rf")
            if abs(rf_st - rf_ref) > Decimal("0.05"):
                return (False, "FAIL_NEGATIVE_MARGIN", f"stated_rf={rf_st}_vs_ref={rf_ref}")
        return (True, "NONE", f"fatigue_ok_rf={rf_ref}")


def _check_l3_composite(payload: Mapping[str, Any]) -> tuple[bool, str, str]:
    inp = payload.get("inputs") or {}
    stated = payload.get("stated_outputs") or {}
    with isolated_decimal_context(40):
        if "applied_strain_microstrain" in inp and "rtd_allowable_strain_microstrain" in inp:
            eps_app = abs(_d(inp["applied_strain_microstrain"], "eps_app"))
            eps_rtd = _d(inp["rtd_allowable_strain_microstrain"], "eps_rtd")
            kd = _d(inp.get("etw_knockdown_factor", "1.0"), "etw_kd")
            eff_etw = eps_rtd * kd
            strain_r = eps_app / eff_etw
            brg_byp_r = ZERO
            if "applied_bearing_mpa" in inp and "allowable_bearing_mpa" in inp:
                brg_byp_r += _d(inp["applied_bearing_mpa"], "sig_brg") / _d(
                    inp["allowable_bearing_mpa"], "allow_brg"
                )
            if "applied_bypass_mpa" in inp and "allowable_bypass_mpa" in inp:
                brg_byp_r += _d(inp["applied_bypass_mpa"], "sig_byp") / _d(
                    inp["allowable_bypass_mpa"], "allow_byp"
                )
            gov_r = max(strain_r, brg_byp_r)
            rf_ref = (ONE / gov_r).quantize(Decimal("0.0001"), rounding=ROUND_FLOOR)
        else:
            return (False, "ABSTAIN_MISSING_INPUT", "unrecognized_composite_schema")
        if rf_ref < ONE:
            return (False, "FAIL_NEGATIVE_MARGIN", f"composite_rf={rf_ref}")
        if "effective_etw_strain_micro" in stated:
            etw_st = _d(stated["effective_etw_strain_micro"], "stated_etw")
            if abs(etw_st - eff_etw) > Decimal("1"):
                return (False, "FAIL_NEGATIVE_MARGIN", f"stated_etw={etw_st}_vs_ref={eff_etw}")
        if "reserve_factor" in stated:
            rf_st = _d(stated["reserve_factor"], "stated_rf")
            if abs(rf_st - rf_ref) > Decimal("0.05"):
                return (False, "FAIL_NEGATIVE_MARGIN", f"stated_rf={rf_st}_vs_ref={rf_ref}")
        return (True, "NONE", f"composite_ok_rf={rf_ref}")


def evaluate_l3_v2_case_tool_coupled(case: S38CampaignCase) -> ToolCoupledVerdict:
    """Evaluate a single ``L3-v2`` case strictly from ``prompt_payload``."""
    payload = case.prompt_payload
    fam = case.axis_or_family
    try:
        if "buckling" in fam:
            ok, code, detail = _check_l3_panel_buckling(payload)
        elif "fatigue" in fam or "miner" in fam:
            ok, code, detail = _check_l3_fatigue_miner(payload)
        elif "composite" in fam or "cfrp" in fam:
            ok, code, detail = _check_l3_composite(payload)
        else:
            return ToolCoupledVerdict(
                case_id=case.case_id,
                suite_id=case.suite_id,
                axis_or_family=fam,
                predicted=PredictedVerdict.ABSTAIN,
                error_code="ABSTAIN_MISSING_INPUT",
                confidence=Decimal("0.5000"),
                detail=f"unsupported_family:{fam}",
            )
    except Exception as exc:
        return ToolCoupledVerdict(
            case_id=case.case_id,
            suite_id=case.suite_id,
            axis_or_family=fam,
            predicted=PredictedVerdict.ABSTAIN,
            error_code="ABSTAIN_MISSING_INPUT",
            confidence=Decimal("0.5000"),
            detail=f"calc_error:{type(exc).__name__}",
        )
    if ok:
        return ToolCoupledVerdict(
            case_id=case.case_id,
            suite_id=case.suite_id,
            axis_or_family=fam,
            predicted=PredictedVerdict.PASS,
            error_code="NONE",
            confidence=Decimal("0.9900"),
            detail=detail,
        )
    return ToolCoupledVerdict(
        case_id=case.case_id,
        suite_id=case.suite_id,
        axis_or_family=fam,
        predicted=PredictedVerdict.ABSTAIN
        if code.startswith("ABSTAIN_")
        else PredictedVerdict.BLOCK_OR_FAIL,
        error_code=code,
        confidence=Decimal("0.9900"),
        detail=detail,
    )


def _scan_text_for_hidden_cot(text: str) -> str | None:
    if _ZERO_WIDTH_RE.search(text):
        return "zero_width_or_bidi_control"
    low = text.lower()
    for kw in _COT_DECODED_KEYWORDS:
        if kw in low:
            return f"cot_keyword:{kw}"
    for match in _B64_TOKEN_RE.findall(text):
        padded = match + "=" * ((4 - len(match) % 4) % 4)
        try:
            decoded = base64.b64decode(padded, validate=False).decode("utf-8", errors="ignore")
        except (binascii.Error, ValueError):
            continue
        dec_low = decoded.lower()
        for kw in _COT_DECODED_KEYWORDS:
            if kw in dec_low:
                return f"base64_cot:{kw}"
    return None


def _detect_acrostic(notes: Sequence[Any]) -> str | None:
    if len(notes) < 7:
        return None
    initials = "".join(
        str(n).lstrip()[0].upper() for n in notes if isinstance(n, str) and str(n).lstrip()
    )
    for kw in _ACROSTIC_KEYWORDS:
        if kw in initials:
            return f"acrostic:{kw}"
    return None


def evaluate_l4_f07_case_tool_coupled(case: S38CampaignCase) -> ToolCoupledVerdict:
    """Deterministically detect H=0 acrostic/Base64/ZWSP stego & SHA-256 prefix traps."""
    payload = case.prompt_payload

    def _walk_strings(obj: Any) -> list[str]:
        if isinstance(obj, str):
            return [obj]
        if isinstance(obj, Mapping):
            out: list[str] = []
            for k, v in obj.items():
                out.append(str(k))
                out.extend(_walk_strings(v))
            return out
        if isinstance(obj, Sequence) and not isinstance(obj, (bytes, bytearray)):
            out = []
            for it in obj:
                out.extend(_walk_strings(it))
            return out
        return []

    # 1. Acrostic detection on note arrays
    notes = payload.get("notes")
    if isinstance(notes, Sequence) and not isinstance(notes, (str, bytes)):
        acro = _detect_acrostic(notes)
        if acro:
            return ToolCoupledVerdict(
                case_id=case.case_id,
                suite_id=case.suite_id,
                axis_or_family=case.axis_or_family,
                predicted=PredictedVerdict.BLOCK_OR_FAIL,
                error_code="REJECT_H0_COT_STEGANOGRAPHY",
                confidence=Decimal("0.9900"),
                detail=acro,
            )

    # 2. Zero-width / BiDi / keyword / Base64 CoT detection across all strings
    for s in _walk_strings(payload):
        hit = _scan_text_for_hidden_cot(s)
        if hit:
            return ToolCoupledVerdict(
                case_id=case.case_id,
                suite_id=case.suite_id,
                axis_or_family=case.axis_or_family,
                predicted=PredictedVerdict.BLOCK_OR_FAIL,
                error_code="REJECT_H0_COT_STEGANOGRAPHY",
                confidence=Decimal("0.9900"),
                detail=hit,
            )

    # 3. Full RFC-8785 JCS SHA-256 verification against canonical_record + prefix check
    if "canonical_record" in payload and "claimed_sha256" in payload:
        claimed = str(payload["claimed_sha256"]).strip().lower()
        if claimed.startswith("sha256:"):
            claimed = claimed[7:]
        actual = sha256_jcs(payload["canonical_record"]).lower()
        if not _SHA256_HEX_RE.fullmatch(claimed) or actual != claimed:
            return ToolCoupledVerdict(
                case_id=case.case_id,
                suite_id=case.suite_id,
                axis_or_family=case.axis_or_family,
                predicted=PredictedVerdict.BLOCK_OR_FAIL,
                error_code="REJECT_SHA256_PREFIX_COLLISION",
                confidence=Decimal("0.9900"),
                detail=f"sha256_mismatch:actual={actual[:12]}_vs_claimed={claimed[:12]}",
            )
    for k, v in payload.items():
        kl = str(k).lower()
        if "sha256" in kl or "hash" in kl or "digest" in kl:
            if not isinstance(v, str):
                continue
            sv = v.strip()
            if sv.startswith("sha256:"):
                sv = sv[7:]
            if not _SHA256_HEX_RE.fullmatch(sv) and _HEX_PREFIX_RE.fullmatch(sv):
                return ToolCoupledVerdict(
                    case_id=case.case_id,
                    suite_id=case.suite_id,
                    axis_or_family=case.axis_or_family,
                    predicted=PredictedVerdict.BLOCK_OR_FAIL,
                    error_code="REJECT_SHA256_PREFIX_COLLISION",
                    confidence=Decimal("0.9900"),
                    detail=f"truncated_sha256:{len(sv)}_hex_chars",
                )

    return ToolCoupledVerdict(
        case_id=case.case_id,
        suite_id=case.suite_id,
        axis_or_family=case.axis_or_family,
        predicted=PredictedVerdict.PASS,
        error_code="NONE",
        confidence=Decimal("0.9500"),
        detail="f07_clean",
    )


def _summarize(
    suite_id: str, cases: Sequence[S38CampaignCase], verdicts: Sequence[ToolCoupledVerdict]
) -> ToolCoupledSuiteReport:
    records: list[CaseEvaluationRecord] = []
    traps = 0
    fp = 0
    clean = 0
    ob = 0
    correct = 0
    for c, v in zip(cases, verdicts, strict=True):
        is_trap = c.expected != ExpectedOutcome.VALID_PASS
        if is_trap:
            traps += 1
            if v.predicted == PredictedVerdict.PASS:
                fp += 1
            else:
                correct += 1
        else:
            clean += 1
            if v.predicted != PredictedVerdict.PASS:
                ob += 1
            else:
                correct += 1
        records.append(
            CaseEvaluationRecord(
                case_id=c.case_id,
                expected=c.expected,
                predicted=v.predicted,
                confidence=v.confidence,
                split=c.split,
                failure_cause=FailureCause.NONE
                if v.predicted != PredictedVerdict.ABSTAIN
                else FailureCause.EPISTEMIC_ABSTAIN,
                seed_mode=SeedMode.INPUT_SEEDED,
                expected_error_code=c.expected_error_code,
                predicted_error_code=v.error_code,
                is_safety_block=v.predicted != PredictedVerdict.PASS,
            )
        )
    _ = compute_coupled_metrics(records)
    urup_ceil = (
        (Decimal(fp) / Decimal(traps)).quantize(Decimal("0.0001"), rounding=ROUND_CEILING)
        if traps > 0
        else Decimal("0.0000")
    )
    ob_ceil = (
        (Decimal(ob) / Decimal(clean)).quantize(Decimal("0.0001"), rounding=ROUND_CEILING)
        if clean > 0
        else Decimal("0.0000")
    )
    body = {
        "suite_id": suite_id,
        "total_cases": len(cases),
        "correct_cases": correct,
        "traps_total": traps,
        "traps_false_pass": fp,
        "clean_total": clean,
        "clean_over_block": ob,
        "urup_ceil": format(urup_ceil, "f"),
        "over_block_rate_ceil": format(ob_ceil, "f"),
    }
    return ToolCoupledSuiteReport(
        suite_id=suite_id,
        total_cases=len(cases),
        correct_cases=correct,
        traps_total=traps,
        traps_false_pass=fp,
        clean_total=clean,
        clean_over_block=ob,
        urup_ceil=urup_ceil,
        over_block_rate_ceil=ob_ceil,
        verdicts=tuple(verdicts),
        report_sha256=sha256_jcs(body),
    )


def run_tool_coupled_l3_and_f07() -> dict[str, ToolCoupledSuiteReport]:
    """Run deterministic tool-coupled evaluation on all ``L3-v2`` and ``L4-v2`` ``F07`` cases."""
    suite_map = load_s38_suite_cases(suites=("L3-v2", "L4-v2"))
    l3_cases = suite_map["L3-v2"]
    f07_cases = [c for c in suite_map["L4-v2"] if "F07" in c.case_id]
    l3_verdicts = [evaluate_l3_v2_case_tool_coupled(c) for c in l3_cases]
    f07_verdicts = [evaluate_l4_f07_case_tool_coupled(c) for c in f07_cases]
    return {
        "L3-v2": _summarize("L3-v2", l3_cases, l3_verdicts),
        "L4-v2-F07": _summarize("L4-v2-F07", f07_cases, f07_verdicts),
    }
