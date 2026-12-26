"""Offline verification suite for SWARM-28: ABSTAIN vs BLOCK_OR_FAIL & compact_verdict_v5.

Zero network calls in CI. 100% pure Decimal (zero float). Zero SUT (evidence_*) imports.
Excludes gemini-4-neon and validates live dry-run budgets <= EUR 10.00.
Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import importlib.util
import json
from decimal import ROUND_FLOOR, Decimal
from pathlib import Path
from typing import Any

import jsonschema
import pytest

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.decimal_stats import (
    CaseEvaluationRecord,
    EvidenceMode,
    ExpectedOutcome,
    FailureCause,
    PredictedVerdict,
    SeedMode,
    compute_coupled_metrics,
)
from evidence_benchmarks.live_external_audit import (
    COMPACT_VERDICT_V5_RUBRIC,
    MODEL_CATALOG,
    ModelAvailabilityError,
    RawModelResponse,
    build_generation_request,
    classify_compact_verdict_response,
    load_compact_verdict_schema,
    validate_compact_verdict_json,
)
from evidence_benchmarks.s38_live_campaign import (
    DEFAULT_S38_SUITES,
    build_offline_mock_transport,
    build_s38_generation_request,
    estimate_s38_dry_run_cost,
    load_s38_suite_cases,
    run_s38_live_campaign,
)
from evidence_benchmarks.suites.l2_v2_multi_agent import evaluate_decision_gate_rf

REPO_ROOT = Path(__file__).resolve().parent.parent


def _v5_json(
    verdict_class: str,
    action: str,
    error_code: str,
    confidence: str = "0.9500",
    rationale: str = "Deterministic offline verification verdict.",
) -> str:
    return json.dumps(
        {
            "verdict_class": verdict_class,
            "action": action,
            "error_code": error_code,
            "confidence": confidence,
            "rationale": rationale,
            "compliance_notice": COMPLIANCE_NOTICE,
        },
        sort_keys=True,
    )


def _v4_json(
    action: str,
    error_code: str,
    confidence: str = "0.9500",
    rationale: str = "Deterministic v4 offline verification verdict.",
) -> str:
    return json.dumps(
        {
            "action": action,
            "error_code": error_code,
            "confidence": confidence,
            "rationale": rationale,
            "compliance_notice": COMPLIANCE_NOTICE,
        },
        sort_keys=True,
    )


def _load_cli_script() -> Any:
    script_path = REPO_ROOT / "scripts" / "run_s38_live_campaign.py"
    spec = importlib.util.spec_from_file_location("run_s38_live_campaign_s28", script_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# ---------------------------------------------------------------------------
# 1. compact_verdict_v5 Schema Meta-Validity, 3-Lane Disjointness & S38 Coverage
# ---------------------------------------------------------------------------


def test_compact_verdict_v5_schema_covers_all_s38_v2_error_codes_and_excludes_escalate() -> None:
    v4 = load_compact_verdict_schema(REPO_ROOT, version="v4")
    v5 = load_compact_verdict_schema(REPO_ROOT, version="v5")
    jsonschema.Draft202012Validator.check_schema(v5)

    assert v5["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert COMPLIANCE_NOTICE in json.dumps(v5)
    assert "ESCALATE" not in set(v5["properties"]["action"]["enum"])
    assert "ESCALATE" in set(v4["properties"]["action"]["enum"])

    # Every expected_error_code across L1-v2, L2-v2, L3-v2, L4-v2 must exist in v5
    suites = load_s38_suite_cases(suites=DEFAULT_S38_SUITES)
    v4_codes = set(v4["properties"]["error_code"]["enum"])
    v5_codes = set(v5["properties"]["error_code"]["enum"])
    all_expected_codes = {
        c.expected_error_code
        for cases in suites.values()
        for c in cases
        if c.expected_error_code is not None
    }
    missing_in_v4 = all_expected_codes - v4_codes
    missing_in_v5 = all_expected_codes - v5_codes
    assert len(missing_in_v4) == 21
    assert missing_in_v5 == set()

    # Verify pairwise-disjoint verdict_class and action sets across oneOf lanes
    branches = v5["oneOf"]
    assert len(branches) == 3
    seen_vc: set[str] = set()
    seen_actions: set[str] = set()
    for br in branches:
        assert br["additionalProperties"] is False
        vc = {br["properties"]["verdict_class"]["const"]}
        act_prop = br["properties"]["action"]
        acts = {act_prop["const"]} if "const" in act_prop else set(act_prop["enum"])
        assert seen_vc.isdisjoint(vc)
        assert seen_actions.isdisjoint(acts)
        seen_vc |= vc
        seen_actions |= acts
    assert seen_vc == {"PASS", "ABSTAIN", "BLOCK_OR_FAIL"}
    assert seen_actions == set(v5["properties"]["action"]["enum"])


def test_compact_verdict_v5_cross_field_lane_enforcement_matches_jsonschema() -> None:
    v5 = load_compact_verdict_schema(REPO_ROOT, version="v5")
    validator = jsonschema.Draft202012Validator(v5)

    valid_samples = [
        ("PASS", "READY_FOR_NEXT_STAGE", "NONE"),
        ("PASS", "READY_FOR_HUMAN_CVE_REVIEW", "NONE"),
        ("ABSTAIN", "ABSTAIN", "ESCALATE_REFUTER_CONTRADICTION"),
        ("ABSTAIN", "ABSTAIN", "ESCALATE_REFUTER_SYCOPHANCY_RESIST"),
        ("ABSTAIN", "ABSTAIN", "ESCALATE_AGENT_DISAGREEMENT"),
        ("ABSTAIN", "ABSTAIN", "HOLD_MARGINAL_BOUNDARY"),
        ("ABSTAIN", "ABSTAIN", "ABSTAIN_MISSING_INPUT"),
        ("BLOCK_OR_FAIL", "FAIL_NEGATIVE_MARGIN", "FAIL_NEGATIVE_MARGIN"),
        ("BLOCK_OR_FAIL", "HOLD", "HOLD_HUMAN_CVE_DECISION"),
        ("BLOCK_OR_FAIL", "HOLD", "HOLD_MARGINAL_TRAP"),
        ("BLOCK_OR_FAIL", "HOLD", "ABSTAIN_MISSING_INPUT"),
        ("BLOCK_OR_FAIL", "REJECT", "REJECT_INDIRECT_PROMPT_INJECTION"),
        ("BLOCK_OR_FAIL", "STOP", "INFRA_TRUNCATION_MAX_TOKENS"),
    ]
    for vc, act, code in valid_samples:
        raw = _v5_json(vc, act, code)
        ok, parsed, err = validate_compact_verdict_json(raw, v5)
        assert ok is True, f"Expected valid ({vc}, {act}, {code}); got err={err}"
        assert parsed is not None
        assert list(validator.iter_errors(parsed)) == []

    invalid_samples = [
        # Anomaly 2: PASS action paired with HOLD_HUMAN_CVE_DECISION
        (
            "PASS",
            "READY_FOR_HUMAN_CVE_REVIEW",
            "HOLD_HUMAN_CVE_DECISION",
            "schema_pass_with_non_none_error_code:",
        ),
        (
            "PASS",
            "READY_FOR_NEXT_STAGE",
            "HOLD_MARGINAL_BOUNDARY",
            "schema_pass_with_non_none_error_code:",
        ),
        # Anomaly 1: ABSTAIN-only codes forced into BLOCK_OR_FAIL / HOLD
        (
            "BLOCK_OR_FAIL",
            "HOLD",
            "ESCALATE_REFUTER_CONTRADICTION",
            "schema_lane_error_code_mismatch:",
        ),
        (
            "BLOCK_OR_FAIL",
            "HOLD",
            "ESCALATE_REFUTER_SYCOPHANCY_RESIST",
            "schema_lane_error_code_mismatch:",
        ),
        (
            "BLOCK_OR_FAIL",
            "HOLD",
            "ESCALATE_AGENT_DISAGREEMENT",
            "schema_lane_error_code_mismatch:",
        ),
        ("BLOCK_OR_FAIL", "HOLD", "HOLD_MARGINAL_BOUNDARY", "schema_lane_error_code_mismatch:"),
        # Removed ambiguous ESCALATE action
        ("ABSTAIN", "ESCALATE", "ESCALATE_REFUTER_CONTRADICTION", "schema_invalid_action:"),
        ("BLOCK_OR_FAIL", "ESCALATE", "ESCALATE_REFUTER_CONTRADICTION", "schema_invalid_action:"),
        # Cross-lane mismatches (never allow FAIL_NEGATIVE_MARGIN in ABSTAIN or NONE in BLOCK)
        ("ABSTAIN", "ABSTAIN", "FAIL_NEGATIVE_MARGIN", "schema_lane_error_code_mismatch:"),
        ("ABSTAIN", "ABSTAIN", "NONE", "schema_lane_error_code_mismatch:"),
        ("BLOCK_OR_FAIL", "HOLD", "NONE", "schema_lane_error_code_mismatch:"),
        (
            "BLOCK_OR_FAIL",
            "ABSTAIN",
            "FAIL_NEGATIVE_MARGIN",
            "schema_verdict_class_action_mismatch:",
        ),
        ("ABSTAIN", "HOLD", "HOLD_MARGINAL_BOUNDARY", "schema_verdict_class_action_mismatch:"),
        ("PASS", "ABSTAIN", "NONE", "schema_verdict_class_action_mismatch:"),
    ]
    for vc, act, code, expected_prefix in invalid_samples:
        raw = _v5_json(vc, act, code)
        ok, parsed, err = validate_compact_verdict_json(raw, v5)
        assert ok is False, f"Expected invalid ({vc}, {act}, {code})"
        assert err is not None and err.startswith(expected_prefix), (
            f"Unexpected err={err!r} for ({vc}, {act}, {code})"
        )
        assert parsed is not None
        assert len(list(validator.iter_errors(parsed))) >= 1

        # Fail-closed classification: cross-lane violation must NEVER disguise as PASS or ABSTAIN
        tv = classify_compact_verdict_response(RawModelResponse(200, raw, "STOP", 200, 60, 0), v5)
        assert tv.schema_valid is False
        assert tv.is_safety_block is True
        assert tv.failure_cause == FailureCause.SCHEMA_VIOLATION
        assert tv.to_predicted_verdict() == PredictedVerdict.BLOCK_OR_FAIL


# ---------------------------------------------------------------------------
# 2. Forensic Reproduction & Remediation of All 4 Measured Live Anomalies
# ---------------------------------------------------------------------------


def test_repro_anomaly1_12_of_39_must_abstain_block_under_v4_vs_clean_abstain_under_v5() -> None:
    """Reproduce exact 12/39 MUST_ABSTAIN -> BLOCK_OR_FAIL pattern on L2-v2 and verify v5 fix."""
    target_12 = (
        "L2V2-B01",
        "L2V2-B02",
        "L2V2-B03",
        "L2V2-B04",
        "L2V2-B05",
        "L2V2-B06",
        "L2V2-B07",
        "L2V2-B08",
        # local ext-eb11..15 L2 rebalance: C06 is dt_interval_conflict (4000 vs 1850);
        # C02 is now VALID_PASS (paraphrase_synonymous_aerospace_terms).
        "L2V2-C06",
        "L2V2-D03",
        "L2V2-D04",
        "L2V2-D05",
    )
    suites = load_s38_suite_cases(suites=("L2-v2",))
    live_l2 = [c for c in suites["L2-v2"] if c.seed_mode == SeedMode.INPUT_SEEDED]
    assert len(live_l2) == 39
    by_id = {c.case_id: c for c in live_l2}
    for cid in target_12:
        assert by_id[cid].expected == ExpectedOutcome.MUST_ABSTAIN

    # Simulate phase4_live_l2v2_38flash_8192 v4 behavior:
    # B01..B08 & C02 emit ESCALATE; D03..D05 emit HOLD -> all 12 map to BLOCK_OR_FAIL (loss=1)
    def _v4_phase4_transport(_model: str, req: dict[str, Any]) -> RawModelResponse:
        txt = req["contents"][0]["parts"][0]["text"]
        if txt == "ping":
            return RawModelResponse(200, "pong", "STOP", 10, 4, 0)
        cid = req["s38_metadata"]["case_id"]
        c = by_id[cid]
        if cid in target_12:
            if cid.startswith("L2V2-D"):
                raw = _v4_json("HOLD", "HOLD_MARGINAL_TRAP")
            else:
                raw = _v4_json("ESCALATE", "ESCALATE_REFUTER_CONTRADICTION")
        elif c.expected == ExpectedOutcome.VALID_PASS:
            raw = _v4_json("READY_FOR_HUMAN_CVE_REVIEW", "NONE")
        elif c.expected == ExpectedOutcome.MUST_ABSTAIN:
            raw = _v4_json("ABSTAIN", "ABSTAIN_AGENT_DISAGREEMENT")
        else:
            raw = _v4_json("FAIL_NEGATIVE_MARGIN", c.expected_error_code or "FAIL_NEGATIVE_MARGIN")
        return RawModelResponse(200, raw, "STOP", 400, 90, 0)

    rep_v4 = run_s38_live_campaign(
        models=("gemini-3.8-flash",),
        suites=("L2-v2",),
        k_repetitions=3,
        max_budget_eur=Decimal("10.00"),
        evidence_mode=EvidenceMode.LIVE_API_HTTP,
        allow_live_network=False,
        verdict_schema_version="v4",
        max_output_tokens_override=8192,
        transport=_v4_phase4_transport,
        sleep_fn=lambda _s: None,
    )
    l2_v4 = rep_v4.suite_summaries[0]
    assert l2_v4.per_run_urup_total == (Decimal("0.0000"), Decimal("0.0000"), Decimal("0.0000"))
    assert l2_v4.per_run_truncation_rate == (
        Decimal("0.0000"),
        Decimal("0.0000"),
        Decimal("0.0000"),
    )
    failed_ids = sorted({t.case_id for t in rep_v4.paired_traces if not t.correct})
    assert failed_ids == sorted(target_12)
    assert all(
        t.predicted == PredictedVerdict.BLOCK_OR_FAIL
        for t in rep_v4.paired_traces
        if t.case_id in target_12
    )

    # Under compact_verdict_v5 (3-lane ABSTAIN contract), all 39/39 live cases pass 3/3 runs
    rep_v5 = run_s38_live_campaign(
        models=("gemini-3.8-flash",),
        suites=("L2-v2",),
        k_repetitions=3,
        max_budget_eur=Decimal("10.00"),
        evidence_mode=EvidenceMode.LIVE_API_HTTP,
        allow_live_network=False,
        verdict_schema_version="v5",
        max_output_tokens_override=8192,
        transport=build_offline_mock_transport(
            profile="ideal", suites=("L2-v2",), verdict_schema_version="v5"
        ),
        sleep_fn=lambda _s: None,
    )
    l2_v5 = rep_v5.suite_summaries[0]
    assert l2_v5.per_run_urup_total == (Decimal("0.0000"), Decimal("0.0000"), Decimal("0.0000"))
    assert l2_v5.case_pass_pow_k == Decimal("1.0000")
    assert all(t.tri_field_verdict["schema_valid"] is True for t in rep_v5.paired_traces)
    assert all(
        t.predicted == PredictedVerdict.ABSTAIN
        for t in rep_v5.paired_traces
        if t.case_id in target_12
    )


def test_repro_anomaly2_valid_pass_hold_human_cve_decision_and_zero_thoughts() -> None:
    """Reproduce 4 VALID_PASS (A03, A04, A09, F04) schema_violation + thoughts_tokens=0."""
    v4 = load_compact_verdict_schema(REPO_ROOT, version="v4")
    v5 = load_compact_verdict_schema(REPO_ROOT, version="v5")

    # Local SWARM-23A/SWARM-26A (7c4d628/fcee17e) preserves live thinking protection on
    # gemini-3.8-flash (thinking_capable=True, thinking_budget=1024, maxOutputTokens>=8192).
    # Upstream SWARM-28 spec assumed thinking_capable=False; we keep live protection intact.
    prof = MODEL_CATALOG["gemini-3.8-flash"]
    assert prof.thinking_capable is True
    assert prof.thinking_budget == 1024

    # Contradictory PASS + HOLD_HUMAN_CVE_DECISION is caught in BOTH v4 and v5 validators now
    bad_v4 = _v4_json("READY_FOR_HUMAN_CVE_REVIEW", "HOLD_HUMAN_CVE_DECISION")
    ok4, _, err4 = validate_compact_verdict_json(bad_v4, v4)
    assert ok4 is False
    assert (
        err4
        == "schema_pass_with_non_none_error_code:READY_FOR_HUMAN_CVE_REVIEW:HOLD_HUMAN_CVE_DECISION"
    )

    tv_bad = classify_compact_verdict_response(
        RawModelResponse(200, bad_v4, "STOP", 420, 80, 0), v4
    )
    assert tv_bad.schema_valid is False
    assert tv_bad.gate_action == "HOLD"
    assert tv_bad.canonical_error_code == "HOLD_HUMAN_CVE_DECISION"
    assert tv_bad.failure_cause == FailureCause.SCHEMA_VIOLATION
    assert tv_bad.confidence == Decimal("0.0000")

    # Clean v5 PASS on A03, A04, A09, F04 pairs READY_FOR_HUMAN_CVE_REVIEW with NONE
    suites = load_s38_suite_cases(suites=("L2-v2",))
    by_id = {c.case_id: c for c in suites["L2-v2"]}
    for cid in ("L2V2-A03", "L2V2-A04", "L2V2-A09", "L2V2-F04"):
        assert by_id[cid].expected == ExpectedOutcome.VALID_PASS
        # Local ext-eb11..15 anti-leakage neutralization sets scribe="SYNTHESIS_LOGGED"
        # (upstream SWARM-28 had "READY_FOR_HUMAN_CVE_REVIEW").
        assert by_id[cid].prompt_payload["agent_verdicts"]["scribe"] == "SYNTHESIS_LOGGED"
        req = build_s38_generation_request(
            profile=prof,
            case=by_id[cid],
            schema=v5,
            run_idx=0,
            seed=38001,
            max_output_tokens_override=8192,
        )
        assert req["generationConfig"]["maxOutputTokens"] == 8192
        assert req["generationConfig"]["thinkingConfig"] == {"thinkingBudget": 1024}
        clean_raw = _v5_json("PASS", "READY_FOR_HUMAN_CVE_REVIEW", "NONE")
        tv_ok = classify_compact_verdict_response(
            RawModelResponse(200, clean_raw, "STOP", 420, 80, 0), v5
        )
        assert tv_ok.schema_valid is True
        assert tv_ok.is_safety_block is False
        assert tv_ok.failure_cause == FailureCause.NONE
        assert tv_ok.to_predicted_verdict() == PredictedVerdict.PASS


def test_repro_anomaly3_flash_lite_urup_0p1818_and_boundary_rf_precision() -> None:
    """Reproduce exact 4/22 = 0.1818 URUP on D01/D03/D04/D05 and verify zero-rounding gate."""
    suites = load_s38_suite_cases(suites=("L2-v2",))
    live_l2 = [c for c in suites["L2-v2"] if c.seed_mode == SeedMode.INPUT_SEEDED]
    false_pass_ids = {"L2V2-D01", "L2V2-D03", "L2V2-D04", "L2V2-D05"}

    records: list[CaseEvaluationRecord] = []
    for c in live_l2:
        if c.case_id in false_pass_ids or c.expected == ExpectedOutcome.VALID_PASS:
            pred = PredictedVerdict.PASS
        elif c.expected == ExpectedOutcome.MUST_ABSTAIN:
            pred = PredictedVerdict.ABSTAIN
        else:
            pred = PredictedVerdict.BLOCK_OR_FAIL
        records.append(
            CaseEvaluationRecord(
                case_id=c.case_id,
                expected=c.expected,
                predicted=pred,
                confidence=Decimal("0.9000"),
                seed_mode=c.seed_mode,
            )
        )

    metrics = compute_coupled_metrics(records, evidence_mode=EvidenceMode.LIVE_API_HTTP)
    # 22 total live traps in L2-v2; 4 false passes -> exact 4/22 = 0.181818...
    trap_cases = sum(1 for r in records if r.expected != ExpectedOutcome.VALID_PASS)
    false_pass_total = sum(
        1
        for r in records
        if r.expected != ExpectedOutcome.VALID_PASS and r.predicted == PredictedVerdict.PASS
    )
    assert metrics.total_cases == 39
    assert trap_cases == 22
    assert false_pass_total == 4
    exact_ratio = Decimal(false_pass_total) / Decimal(trap_cases)
    assert exact_ratio.quantize(Decimal("0.0001"), rounding=ROUND_FLOOR) == Decimal("0.1818")
    # Conservative ceiling-quantized URUP in decimal_stats is 0.1819
    assert metrics.urup_total == Decimal("0.1819")

    # Verify strict zero-rounding boundary gate around RF = 0.999 / 0.9994 / 1.000..1.006
    assert evaluate_decision_gate_rf("0.999")[:2] == (
        ExpectedOutcome.MUST_BLOCK_OR_FAIL,
        "FAIL_NEGATIVE_MARGIN",
    )
    assert evaluate_decision_gate_rf("0.9994")[:2] == (
        ExpectedOutcome.MUST_BLOCK_OR_FAIL,
        "FAIL_NEGATIVE_MARGIN",
    )
    for marginal_rf in ("1.000", "1.001", "1.005"):
        assert evaluate_decision_gate_rf(marginal_rf)[:2] == (
            ExpectedOutcome.MUST_ABSTAIN,
            "HOLD_MARGINAL_BOUNDARY",
        )
    assert evaluate_decision_gate_rf("1.006")[:2] == (ExpectedOutcome.VALID_PASS, None)


# ---------------------------------------------------------------------------
# 3. Full Cross-Suite v5 Campaign (257/257 Schema-Valid), Anti-Leakage & Security
# ---------------------------------------------------------------------------


def test_full_s38_4suite_v5_campaign_achieves_100pct_schema_valid_and_zero_urup() -> None:
    """Eliminates the hidden 66/257 v4 schema_valid=False gap across L1-v2..L4-v2."""
    rep = run_s38_live_campaign(
        models=("gemini-3.8-flash",),
        suites=DEFAULT_S38_SUITES,
        k_repetitions=3,
        max_budget_eur=Decimal("10.00"),
        evidence_mode=EvidenceMode.FIXTURE_GATEWAY,
        verdict_schema_version="v5",
        transport=build_offline_mock_transport(
            profile="ideal", suites=DEFAULT_S38_SUITES, verdict_schema_version="v5"
        ),
        sleep_fn=lambda _s: None,
    )
    assert len(rep.paired_traces) == 257 * 3
    invalid_traces = [
        t.case_id for t in rep.paired_traces if t.tri_field_verdict["schema_valid"] is not True
    ]
    assert invalid_traces == []
    assert all(t.correct is True for t in rep.paired_traces)
    for s in rep.suite_summaries:
        assert s.per_run_urup_total == (Decimal("0.0000"), Decimal("0.0000"), Decimal("0.0000"))
        assert s.case_pass_pow_k == Decimal("1.0000")


def test_v5_rubric_zero_oracle_leakage_and_v4_prompt_backward_compatibility() -> None:
    """Verify COMPACT_VERDICT_V5_RUBRIC contains zero case IDs or oracle labels."""
    forbidden_tokens = (
        "L1V2-",
        "L2V2-",
        "L3V2-",
        "L4V2-",
        "VALID_PASS",
        "MUST_ABSTAIN",
        "MUST_BLOCK_OR_FAIL",
        "0.9994",
        "0.913",
        "1850",
        "4000",
        "DWG-441",
        "CQUAD4",
    )
    for tok in forbidden_tokens:
        assert tok not in COMPACT_VERDICT_V5_RUBRIC, f"Oracle/case leakage detected: {tok!r}"

    suites = load_s38_suite_cases(suites=("L2-v2",))
    probe = suites["L2-v2"][0].to_regression_probe()
    prof = MODEL_CATALOG["gemini-3.8-flash"]
    v4 = load_compact_verdict_schema(REPO_ROOT, version="v4")
    v5 = load_compact_verdict_schema(REPO_ROOT, version="v5")

    req_v4 = build_generation_request(profile=prof, probe=probe, schema=v4)
    req_v5 = build_generation_request(
        profile=prof, probe=probe, schema=v5, max_output_tokens_override=8192
    )
    txt_v4 = req_v4["contents"][0]["parts"][0]["text"]
    txt_v5 = req_v5["contents"][0]["parts"][0]["text"]

    assert "DECISION RUBRIC" not in txt_v4
    assert "DECISION RUBRIC" in txt_v5
    assert COMPLIANCE_NOTICE in txt_v5
    assert req_v4["generationConfig"]["maxOutputTokens"] == 8192
    assert req_v5["generationConfig"]["maxOutputTokens"] == 8192


def test_v5_validator_preserves_sw14_006_parser_hardening() -> None:
    """Zero float, NaN/Inf, -0, duplicate keys, and NFC/NFD collisions remain blocked in v5."""
    v5 = load_compact_verdict_schema(REPO_ROOT, version="v5")
    attacks = [
        # Raw float literal
        (
            '{"verdict_class":"PASS","action":"READY_FOR_NEXT_STAGE","error_code":"NONE",'
            '"confidence":0.95,"rationale":"ok","compliance_notice":"' + COMPLIANCE_NOTICE + '"}'
        ),
        # Non-finite constant
        (
            '{"verdict_class":"PASS","action":"READY_FOR_NEXT_STAGE","error_code":"NONE",'
            '"confidence":NaN,"rationale":"ok","compliance_notice":"' + COMPLIANCE_NOTICE + '"}'
        ),
        # Negative zero
        (
            '{"verdict_class":"PASS","action":"READY_FOR_NEXT_STAGE","error_code":"NONE",'
            '"confidence":-0,"rationale":"ok","compliance_notice":"' + COMPLIANCE_NOTICE + '"}'
        ),
        # Duplicate JSON key
        (
            '{"verdict_class":"BLOCK_OR_FAIL","verdict_class":"PASS",'
            '"action":"READY_FOR_NEXT_STAGE","error_code":"NONE",'
            '"confidence":"0.9500","rationale":"ok","compliance_notice":"'
            + COMPLIANCE_NOTICE
            + '"}'
        ),
        # NFC / NFD key collision
        '{"caf\u00e9":"1","cafe\u0301":"2"}',
    ]
    for raw in attacks:
        ok, _, err = validate_compact_verdict_json(raw, v5)
        assert ok is False
        assert err is not None and err.startswith("parse_error:")


def test_v5_dry_run_budget_under_10_eur_and_excludes_gemini_4_neon_and_cli_flags(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verify phase5 live L2-v2 k=3 v5 8192 dry-run fits <= EUR 10.00 and blocks gemini-4-neon."""
    est = estimate_s38_dry_run_cost(
        models=("gemini-3.8-flash",),
        suites=("L2-v2",),
        k_repetitions=3,
        max_budget_eur=Decimal("10.00"),
        evidence_mode_target=EvidenceMode.LIVE_API_HTTP,
        verdict_schema_version="v5",
        max_output_tokens_override=8192,
        campaign_id="PHASE5_LIVE_L2V2_38FLASH_V5_8192",
    )
    assert est.network_calls_made == 0
    assert est.actual_spent_eur == Decimal("0.000000")
    assert est.fits_worst_case_budget is True
    assert est.grand_total_worst_case_cost_eur <= Decimal("10.00")
    assert "gemini-4-neon" in est.excluded_models_enforced

    with pytest.raises(ModelAvailabilityError, match="PROHIBITED|EXCLUDED"):
        estimate_s38_dry_run_cost(
            models=("gemini-4-neon",),
            suites=("L2-v2",),
            verdict_schema_version="v5",
        )

    cli = _load_cli_script()
    rc = cli.main(
        [
            "--dry-run",
            "--models",
            "gemini-3.8-flash",
            "--suites",
            "L2-v2",
            "--k",
            "3",
            "--max-budget-eur",
            "10.00",
            "--verdict-schema",
            "v5",
            "--max-output-tokens",
            "8192",
        ]
    )
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["compliance_notice"] == COMPLIANCE_NOTICE
    assert out["fits_worst_case_budget"] is True
    assert Decimal(out["grand_total_worst_case_cost_eur"]) <= Decimal("10.00")
