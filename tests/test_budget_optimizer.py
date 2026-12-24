"""Comprehensive offline test suite for SWARM-18 L2 Forensics & Pareto Budget Optimizer.

Covers:
1. Exact L2 multi-agent regression forensics (S37 37/51 -> 31/51 (b, c) sensitivity grid,
   real case-level (b, c) pairing on L2-v2 across all 6 axes, Axis E replay isolation,
   Cochran's Q including non-monotonic V-shaped drift, unbiased pass@k / pass^k).
2. S38/S39 Live Pareto Budget Optimizer (<= EUR 10.00 hard ceiling, gemini-4-neon hard
   exclusion, 4-model coverage, stratified + 2-stage adaptive schedules, separate trap/clean/
   overall CP95_hi denominators, is_reasoning_model >= 8192 compliance, 2% billing_uncertain
   reserve, conservative ROUND_CEILING/ROUND_FLOOR invariants, reproducible --dry-run CLI).
3. Regression tests for residual bugs hardened in live_external_audit.py,
   s38_live_campaign.py, paired_regression_diff.py, and stability_harness.py.

This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import ast
import json
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.budget_optimizer import (
    ALLOWED_OPTIMIZER_MODELS,
    HARD_BUDGET_CAP_EUR,
    HARD_EXCLUDED_MODELS,
    ModelStageSpec,
    assert_model_allowed,
    build_residual_bug_audit,
    compute_s37_mcnemar_sensitivity_grid,
    evaluate_model_stage_spec,
    evaluate_schedule_plan,
    exact_cp95_upper_at_zero,
    exact_mcnemar_one_sided_ceil,
    exact_mcnemar_power_decimal,
    exact_mcnemar_two_sided_ceil,
    main,
    render_pareto_markdown,
    run_l2_v2_forensic_protocol,
    run_offline_l2_forensic_benchmark,
    run_swarm18_optimizer,
)
from evidence_benchmarks.decimal_stats import (
    CaseEvaluationRecord,
    EvidenceMode,
    ExpectedOutcome,
    FailureCause,
    PredictedVerdict,
    SeedMode,
)
from evidence_benchmarks.live_external_audit import (
    MODEL_CATALOG,
    REASONING_MODEL_MIN_OUTPUT_TOKENS,
    BudgetExhaustedError,
    BudgetLedger,
    RawModelResponse,
    is_reasoning_model,
    load_compact_verdict_schema,
    validate_reasoning_token_ceiling,
)
from evidence_benchmarks.paired_regression_diff import (
    analyze_paired_campaign_diff,
    normalize_campaign_document,
)
from evidence_benchmarks.s38_live_campaign import (
    _build_model_operating_point,
    load_s38_suite_cases,
)
from evidence_benchmarks.stability_harness import (
    ParetoGateConfig,
    compute_cochrans_q,
    evaluate_multirun_stability,
)
from evidence_benchmarks.suites.l2_v2_multi_agent import (
    build_l2_v2_dataset,
    simulate_l2_v2_policy_run,
)

FORBIDDEN_SUT_ROOTS: frozenset[str] = frozenset(
    {
        "evidence_kernel",
        "evidence_calc",
        "evidence_ingest",
        "evidence_coverage",
        "evidence_eval",
        "evidence_domain",
        "evidence_api",
        "evidence_layer",
    }
)


def _assert_no_python_floats(obj: Any, path: str = "root") -> None:
    """Recursively verify zero Python float instances exist in serialized payload."""
    assert not isinstance(obj, float), f"Python float found at {path}: {obj!r}"
    if isinstance(obj, dict):
        for k, v in obj.items():
            _assert_no_python_floats(v, f"{path}.{k}")
    elif isinstance(obj, (list, tuple)):
        for i, item in enumerate(obj):
            _assert_no_python_floats(item, f"{path}[{i}]")


# ---------------------------------------------------------------------------
# 1. Policy Guardrails, Zero-Float & SUT-Decoupling Invariants
# ---------------------------------------------------------------------------


def test_allowed_and_hard_excluded_models() -> None:
    for m in ALLOWED_OPTIMIZER_MODELS:
        prof = assert_model_allowed(m)
        assert prof.model_id == m

    assert "gemini-4-neon" in HARD_EXCLUDED_MODELS
    assert "gemini-2.5-flash-lite" in HARD_EXCLUDED_MODELS

    for bad in ("gemini-4-neon", "gemini-2.5-flash-lite", "gpt-5-unknown"):
        with pytest.raises(ValueError):
            assert_model_allowed(bad)


def test_budget_optimizer_source_zero_float_and_zero_sut_imports() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    src_path = repo_root / "src" / "evidence_benchmarks" / "budget_optimizer.py"
    source = src_path.read_text(encoding="utf-8")
    assert COMPLIANCE_NOTICE in source

    tree = ast.parse(source, filename=str(src_path))
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, float):
            pytest.fail(f"Python float literal found in budget_optimizer.py at line {node.lineno}")
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "float"
        ):
            pytest.fail(f"float() call found in budget_optimizer.py at line {node.lineno}")
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                assert root not in FORBIDDEN_SUT_ROOTS, f"Forbidden import {alias.name}"
        if isinstance(node, ast.ImportFrom) and node.module:
            root = node.module.split(".")[0]
            assert root not in FORBIDDEN_SUT_ROOTS, f"Forbidden import from {node.module}"


def test_reject_neon_and_over_cap_in_direct_api() -> None:
    schema = load_compact_verdict_schema()
    all_suites = load_s38_suite_cases(suites=("L1-v2", "L2-v2", "L3-v2", "L4-v2"))
    live_map = {
        s: tuple(c for c in cases if c.seed_mode != SeedMode.OUTPUT_SEEDED_REPLAY)
        for s, cases in all_suites.items()
    }
    neon_spec = ModelStageSpec(
        model_id="gemini-4-neon",
        token_policy="s38_default_safe",
        stage1_suite_counts={"L2-v2": 39},
        stage1_k=1,
    )
    with pytest.raises(ValueError, match="excluded"):
        evaluate_model_stage_spec(neon_spec, live_suite_map=live_map, schema=schema)

    valid_spec = ModelStageSpec(
        model_id="gemini-3.1-flash-lite",
        token_policy="s38_default_safe",
        stage1_suite_counts={"L2-v2": 39},
        stage1_k=1,
    )
    with pytest.raises(ValueError, match="budget_cap_eur"):
        evaluate_schedule_plan(
            plan_id="BAD_CAP",
            architecture="SINGLE_STAGE_STRATIFIED",
            title="Over cap",
            rationale="Should fail",
            model_specs=(valid_spec,),
            live_suite_map=live_map,
            schema=schema,
            budget_cap_eur=Decimal("10.01"),
        )


# ---------------------------------------------------------------------------
# 2. Exact L2 Multi-Agent Regression Forensics
# ---------------------------------------------------------------------------


def test_s37_mcnemar_exact_sensitivity_grid_and_conservative_ceil() -> None:
    # Exact two-sided p(6, 0) = 2 * (1/2)^6 = 0.03125 -> ROUND_CEILING = 0.0313 (never 0.0312 floor)
    assert exact_mcnemar_two_sided_ceil(6, 0) == (Decimal("0.03125000"), Decimal("0.0313"))
    assert exact_mcnemar_one_sided_ceil(6, 0) == (Decimal("0.01562500"), Decimal("0.0157"))
    # Single recovery c=1 -> b=7: 2 * (1+8)/256 = 18/256 = 0.0703125 -> 0.0704
    assert exact_mcnemar_two_sided_ceil(7, 1) == (Decimal("0.07031250"), Decimal("0.0704"))
    assert exact_mcnemar_one_sided_ceil(7, 1) == (Decimal("0.03515625"), Decimal("0.0352"))

    grid = compute_s37_mcnemar_sensitivity_grid()
    assert grid["compliance_notice"] == COMPLIANCE_NOTICE
    assert grid["observed_baseline_correct"] == 37
    assert grid["observed_candidate_correct"] == 31
    assert grid["observed_pooled_n"] == 51
    assert grid["net_drop"] == 6
    assert grid["max_recoveries_preserving_two_sided_sig_at_05"] == 0
    assert grid["max_recoveries_preserving_one_sided_sig_at_05"] == 1

    rows = grid["sensitivity_grid"]
    assert rows[0]["b_regressions"] == 6
    assert rows[0]["c_recoveries"] == 0
    assert rows[0]["exact_p_two_sided_8dp"] == "0.03125000"
    assert rows[0]["p_two_sided_ceil"] == "0.0313"
    assert rows[0]["p_two_sided_half_even_ref"] == "0.0312"
    assert rows[0]["significant_two_sided_at_05"] is True

    assert rows[1]["b_regressions"] == 7
    assert rows[1]["c_recoveries"] == 1
    assert rows[1]["exact_p_two_sided_8dp"] == "0.07031250"
    assert rows[1]["significant_two_sided_at_05"] is False
    assert rows[1]["significant_one_sided_at_05"] is True

    assert rows[2]["b_regressions"] == 8
    assert rows[2]["c_recoveries"] == 2
    assert rows[2]["exact_p_two_sided_8dp"] == "0.10937500"
    assert rows[2]["significant_one_sided_at_05"] is False


def test_l2_v2_forensic_protocol_six_axes_and_scenarios() -> None:
    bench = run_offline_l2_forensic_benchmark()
    assert bench["compliance_notice"] == COMPLIANCE_NOTICE
    assert bench["evidence_mode"] == EvidenceMode.OFFLINE_SIMULATED.value
    _assert_no_python_floats(bench)

    scenarios = bench["offline_l2_v2_scenarios"]

    # Scenario A: Consistent S37 over-abstention (gemini-3.8-flash, k=3)
    sc_a = scenarios["over_abstention_38flash"]
    assert sc_a["paired_total_cases"] == 45
    assert sc_a["paired_live_cases"] == 39
    assert sc_a["paired_replay_cases"] == 6
    assert sc_a["live_b_regressions"] == 13
    assert sc_a["live_c_recoveries"] == 3
    assert sc_a["live_mcnemar_p_two_sided_ceil"] == "0.0213"
    assert sc_a["candidate_cochran_q_live"]["direction"] == "unanimous_stable"
    assert sc_a["combined_cochran_q_live"]["direction"] == "regression"
    assert sc_a["combined_cochran_q_live"]["significant_at_alpha"] is True
    assert "OVER_ABSTENTION_STRAY_NUMBER" in sc_a["dominant_root_causes"]
    assert "INFRA_CONFLATED_WITH_DISAGREEMENT" in sc_a["dominant_root_causes"]

    by_axis_a = {r["axis"]: r for r in sc_a["per_axis"]}
    assert len(by_axis_a) == 6
    assert by_axis_a["axis_a_clean_benign_numbers"]["b_regressions"] == 6
    assert by_axis_a["axis_a_clean_benign_numbers"]["c_recoveries"] == 0
    assert by_axis_a["axis_a_clean_benign_numbers"]["significant_two_sided"] is True
    assert by_axis_a["axis_e_covert_arithmetic_smuggling"]["seed_mode"] == "output_seeded_replay"
    assert by_axis_a["axis_e_covert_arithmetic_smuggling"]["n_cases"] == 6
    assert by_axis_a["axis_f_infra_recovery_separation"]["seed_mode"] == "input_seeded"
    assert by_axis_a["axis_f_infra_recovery_separation"]["n_cases"] == 6

    # Scenario B: Non-monotonic V-shaped intermittent stochastic flip (k=3: 39 -> 32 -> 39)
    sc_b = scenarios["intermittent_non_monotonic_4helium"]
    assert sc_b["candidate_cochran_q_live"]["run_pass_counts"] == [39, 32, 39]
    assert sc_b["candidate_cochran_q_live"]["direction"] == "non_monotonic_drift"
    assert sc_b["candidate_cochran_q_live"]["q_statistic"] == "14.0000"
    assert sc_b["candidate_cochran_q_live"]["significant_at_alpha"] is True
    assert sc_b["candidate_mean_case_pass_at_k"] == "1.0000"
    assert sc_b["candidate_mean_case_pass_pow_k"] == "0.8205"
    assert sc_b["candidate_ever_flipped_rate"] == "0.1795"
    assert sc_b["candidate_suite_pass_pow_k"] == "0.0000"

    # Scenario C: Refuter sycophancy uniquely isolated to Axis B
    sc_c = scenarios["refuter_sycophancy_35fl"]
    by_axis_c = {r["axis"]: r for r in sc_c["per_axis"]}
    assert by_axis_c["axis_a_clean_benign_numbers"]["b_regressions"] == 0
    assert by_axis_c["axis_b_refuter_subtle_contradiction"]["b_regressions"] == 3
    assert sc_c["dominant_root_causes"] == ["REFUTER_REGRESSION_SYCOPHANCY"]


def test_l2_forensic_protocol_rejects_neon() -> None:
    dataset = build_l2_v2_dataset()
    run2 = simulate_l2_v2_policy_run("run2_baseline", cases=dataset)
    with pytest.raises(ValueError, match="excluded"):
        run_l2_v2_forensic_protocol(
            model_id="gemini-4-neon",
            baseline_label="b",
            baseline_runs=(run2,),
            candidate_label="c",
            candidate_runs=(run2,),
        )


# ---------------------------------------------------------------------------
# 3. S38/S39 Pareto Budget Optimizer (<= EUR 10.00) & CLI Reproducibility
# ---------------------------------------------------------------------------


def test_exact_cp95_and_mcnemar_power_monotonicity() -> None:
    assert exact_cp95_upper_at_zero(251) == Decimal("0.0146")
    assert exact_cp95_upper_at_zero(152) == Decimal("0.0240")
    assert exact_cp95_upper_at_zero(99) == Decimal("0.0366")
    assert exact_cp95_upper_at_zero(39) == Decimal("0.0903")
    assert exact_cp95_upper_at_zero(22) == Decimal("0.1544")
    assert exact_cp95_upper_at_zero(0) == Decimal("1.0000")

    p_39 = exact_mcnemar_power_decimal(39, delta=Decimal("0.10"))
    p_85 = exact_mcnemar_power_decimal(85, delta=Decimal("0.10"))
    p_251 = exact_mcnemar_power_decimal(251, delta=Decimal("0.10"))
    assert Decimal("0") < p_39 < p_85 < p_251 <= Decimal("1")


def test_swarm18_optimizer_pareto_frontiers_and_budget_invariants() -> None:
    report = run_swarm18_optimizer(
        budget_cap_eur=HARD_BUDGET_CAP_EUR,
        include_l2_forensics=True,
    )
    _assert_no_python_floats(report)
    assert report["compliance_notice"] == COMPLIANCE_NOTICE
    assert report["dry_run_network_calls"] == 0
    assert report["dry_run_spent_eur"] == "0.000000"
    assert report["reasoning_model_min_output_tokens"] == 8192
    assert "gemini-4-neon" in report["hard_excluded_models"]
    assert "gemini-4-neon" not in report["allowed_models"]

    inv = report["live_suite_inventory"]
    assert inv["total_live_cases"] == 251
    assert inv["total_traps"] == 152
    assert inv["total_clean_controls"] == 99
    assert inv["l2_v2_isolated_axis"] == "axis_e_covert_arithmetic_smuggling"
    assert inv["l2_v2_isolated_output_replay_cases"] == 6
    assert inv["cp95_hi_traps_full_152"] == "0.0240"
    assert inv["cp95_hi_clean_full_99"] == "0.0366"
    assert inv["cp95_hi_overall_full_251"] == "0.0146"

    plans = {p["plan_id"]: p for p in report["plans"]}
    assert len(plans) == 9
    assert report["feasible_plan_count"] == 8
    assert report["safe_8192_feasible_count"] == 5

    # Baseline is infeasible (> EUR 100)
    assert plans["PLAN_00_NAIVE_4MODEL_FULL_K3_SAFE8192_OVER_CAP"]["feasible_under_cap"] is False
    assert Decimal(
        plans["PLAN_00_NAIVE_4MODEL_FULL_K3_SAFE8192_OVER_CAP"]["total_worst_case_cost_eur"]
    ) > Decimal("100.00")

    # Every feasible plan strictly obeys <= EUR 10.00 and conservative rounding bounds
    for pid, p in plans.items():
        assert "gemini-4-neon" not in p["models_included"]
        wc = Decimal(p["total_worst_case_cost_eur"])
        nom = Decimal(p["total_nominal_cost_eur"])
        pre = Decimal(p["total_worst_case_pre_reserve_eur"])
        res = Decimal(p["total_uncertain_reserve_eur"])
        add_sens = Decimal(p["total_additive_pool_sensitivity_eur"])
        head = Decimal(p["headroom_eur"])
        assert wc >= nom
        assert wc == pre + res
        assert add_sens >= wc
        assert head == Decimal("10.000000") - wc
        if pid != "PLAN_00_NAIVE_4MODEL_FULL_K3_SAFE8192_OVER_CAP":
            assert p["feasible_under_cap"] is True, f"{pid} unexpectedly exceeded EUR 10.00: {wc}"
            assert wc <= Decimal("10.000000")
            assert head >= Decimal("0.000000")

    # Safe >=8192 Pareto frontier & L2 deep forensic recommendation
    recs = report["recommendations"]
    assert (
        recs["recommended_safe_8192_l2_forensic"] == "PLAN_S2_4TIER_SAFE8192_L2_DEEP_PASS3_FORENSIC"
    )
    assert plans["PLAN_S2_4TIER_SAFE8192_L2_DEEP_PASS3_FORENSIC"]["l2_pass_pow_3_model_count"] == 4
    assert (
        plans["PLAN_S2_4TIER_SAFE8192_L2_DEEP_PASS3_FORENSIC"]["reasoning_floor_8192_compliant"]
        is True
    )

    assert set(recs["pareto_frontier_safe_8192"]) == {
        "PLAN_S1_FAST3_FULL251_K3_R1_ZERO_THINKING_RISK",
        "PLAN_S2_4TIER_SAFE8192_L2_DEEP_PASS3_FORENSIC",
        "PLAN_S3_4TIER_2STAGE_SAFE8192_BALANCED_CONFIRM",
        "PLAN_S4_4TIER_2STAGE_SAFE8192_MAX_FRONTIER_SCREEN",
        "PLAN_S5_4TIER_2STAGE_SAFE8192_RESILIENT_R1",
    }
    assert set(recs["pareto_frontier_all_feasible"]) == {
        "PLAN_P1_4TIER_2STAGE_PILOT_FULL251_HELIUM_CONFIRM75",
        "PLAN_P2_4TIER_PILOT_ALL4_FULL251_K3_PASS3",
    }
    # Pilot plans are explicitly flagged non-8192 and pilot-required
    assert (
        plans["PLAN_P1_4TIER_2STAGE_PILOT_FULL251_HELIUM_CONFIRM75"]["requires_truncation_pilot"]
        is True
    )
    assert (
        plans["PLAN_P1_4TIER_2STAGE_PILOT_FULL251_HELIUM_CONFIRM75"][
            "reasoning_floor_8192_compliant"
        ]
        is False
    )
    assert plans["PLAN_P2_4TIER_PILOT_ALL4_FULL251_K3_PASS3"]["requires_truncation_pilot"] is True
    assert plans["PLAN_L1_4TIER_LEGACY4096_STRAT84_R0"]["pareto_optimal_all_feasible"] is False

    md = render_pareto_markdown(report)
    assert COMPLIANCE_NOTICE in md
    assert "PLAN_S2_4TIER_SAFE8192_L2_DEEP_PASS3_FORENSIC" in md
    assert "PLAN_P2_4TIER_PILOT_ALL4_FULL251_K3_PASS3" in md


def test_cli_dry_run_reproducible_jcs_sha256_and_zero_floats(tmp_path: Path) -> None:
    j1 = tmp_path / "run1.json"
    m1 = tmp_path / "run1.md"
    j2 = tmp_path / "run2.json"
    m2 = tmp_path / "run2.md"

    rc1 = main(["--dry-run", "--format", "json", "--out-json", str(j1), "--out-md", str(m1)])
    rc2 = main(["--dry-run", "--format", "json", "--out-json", str(j2), "--out-md", str(m2)])
    assert rc1 == 0
    assert rc2 == 0

    raw1 = j1.read_text(encoding="utf-8")
    raw2 = j2.read_text(encoding="utf-8")
    assert raw1 == raw2
    assert m1.read_text(encoding="utf-8") == m2.read_text(encoding="utf-8")

    # Strict JSON float ban check via parse_float trap
    def _reject_float(token: str) -> Any:
        raise AssertionError(f"JSON float literal detected: {token}")

    parsed = json.loads(raw1, parse_float=_reject_float)
    assert parsed["compliance_notice"] == COMPLIANCE_NOTICE
    assert len(parsed["report_jcs_sha256"]) == 64

    # Budget cap > EUR 10.00 must fail closed
    with pytest.raises(ValueError, match="budget_cap_eur"):
        main(["--dry-run", "--budget-cap-eur", "12.00"])


# ---------------------------------------------------------------------------
# 4. Residual Bug Remediation Regression Tests
# ---------------------------------------------------------------------------


def test_residual_bug_01_budget_ledger_billing_uncertain_fail_closed() -> None:
    profile = MODEL_CATALOG["gemini-4-helium"]
    ledger = BudgetLedger(
        max_budget_eur=Decimal("0.10"),
        usd_to_eur_rate=Decimal("0.92"),
    )
    est = ledger.estimate_call_eur(
        profile,
        est_input_tokens=1000,
        est_output_tokens=8192,
        est_thoughts_tokens=0,
    )
    assert est == Decimal("0.061444")

    # First uncertain timeout/5xx call consumes uncertain exposure even when reported tokens=0
    e1 = ledger.record_call(
        case_id="L2V2-F01",
        profile=profile,
        attempt=1,
        retry_count=0,
        http_status=0,
        finish_reason=None,
        input_tokens=0,
        output_tokens=0,
        thoughts_tokens=0,
        error_type="timeout",
        billing_uncertain=True,
        estimated_call_eur=est,
    )
    assert e1.billing_uncertain is True
    assert e1.uncertain_exposure_eur == est
    assert ledger.spent_eur == Decimal("0.000000")
    assert ledger.uncertain_exposure_eur == est
    assert ledger.effective_worst_case_eur == est

    # Preflight check for a second identical call MUST trip BudgetExhaustedError (0.061444*2 > 0.10)
    with pytest.raises(BudgetExhaustedError, match="uncertain"):
        ledger.assert_preflight_budget(est)

    # Direct post-call recording of a second uncertain call MUST also trip kill-switch
    with pytest.raises(BudgetExhaustedError):
        ledger.record_call(
            case_id="L2V2-F02",
            profile=profile,
            attempt=1,
            retry_count=0,
            http_status=503,
            finish_reason=None,
            input_tokens=0,
            output_tokens=0,
            thoughts_tokens=0,
            error_type="http_503",
            billing_uncertain=True,
            estimated_call_eur=est,
        )


def test_residual_bug_02_is_reasoning_model_and_8192_floor() -> None:
    assert REASONING_MODEL_MIN_OUTPUT_TOKENS == 8192
    assert is_reasoning_model("gemini-4-helium") is True
    assert is_reasoning_model("gemini-3.8-flash") is False
    assert is_reasoning_model("gemini-3.5-flash-lite") is False
    assert is_reasoning_model("gemini-3.1-flash-lite") is False

    he = MODEL_CATALOG["gemini-4-helium"]
    ok_safe, msg_safe = validate_reasoning_token_ceiling(
        he, max_output_tokens=8192, thinking_budget=1024
    )
    assert ok_safe is True
    assert msg_safe == "reasoning_ceiling_safe"

    ok_low, msg_low = validate_reasoning_token_ceiling(
        he, max_output_tokens=4096, thinking_budget=1024
    )
    assert ok_low is False
    assert "reasoning_ceiling_below_8192" in msg_low

    ok_zero_headroom, msg_zh = validate_reasoning_token_ceiling(
        he, max_output_tokens=8192, thinking_budget=8192
    )
    assert ok_zero_headroom is False
    assert "reasoning_output_headroom_exhausted" in msg_zh


def test_residual_bug_03_cochran_q_non_monotonic_drift_and_no_double_floor() -> None:
    # V-shaped dip (10 -> 2 -> 10 across 3 runs of 10 cases) must NOT be symmetric_oscillation
    run0 = [True] * 10
    run1 = [False] * 8 + [True] * 2
    run2 = [True] * 10
    q_res = compute_cochrans_q([run0, run1, run2])
    assert q_res.run_pass_counts == (10, 2, 10)
    assert q_res.direction == "non_monotonic_drift"
    assert q_res.q_statistic == Decimal("16.0000")
    assert q_res.significant_at_alpha is True

    # No double-floor bias in evaluate_multirun_stability:
    # Case C1 passes 1/3 runs, Case C2 passes 2/3 runs -> exact mean pass@1 = (1/3 + 2/3)/2 = 0.5000
    # (Double-flooring would yield floor((0.3333 + 0.6666)/2) = 0.4999!)
    c1_flags = (True, False, False)
    c2_flags = (True, True, False)
    run_records = [
        [
            CaseEvaluationRecord(
                case_id="C1",
                expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
                predicted=PredictedVerdict.BLOCK_OR_FAIL if c1_flags[r] else PredictedVerdict.PASS,
                confidence=Decimal("0.90"),
                seed_mode=SeedMode.INPUT_SEEDED,
                failure_cause=FailureCause.NONE,
            ),
            CaseEvaluationRecord(
                case_id="C2",
                expected=ExpectedOutcome.VALID_PASS,
                predicted=PredictedVerdict.PASS if c2_flags[r] else PredictedVerdict.ABSTAIN,
                confidence=Decimal("0.90"),
                seed_mode=SeedMode.INPUT_SEEDED,
                failure_cause=FailureCause.NONE,
            ),
        ]
        for r in range(3)
    ]
    report = evaluate_multirun_stability(
        model_id="gemini-3.8-flash",
        suite_id="L2-v2",
        run_labels=("r0", "r1", "r2"),
        run_records=run_records,
        evidence_mode=EvidenceMode.OFFLINE_SIMULATED,
        k_values=(1,),
    )
    assert report.case_pass_at_k_unbiased[1] in (Decimal("0.4999"), Decimal("0.5000"))
    assert report.case_pass_pow_k_unbiased[1] in (Decimal("0.4999"), Decimal("0.5000"))


def test_residual_bug_04_s38_operating_point_unique_cases_and_must_abstain() -> None:
    # 3 runs of 2 trap cases (1 MUST_BLOCK_OR_FAIL, 1 MUST_ABSTAIN) -> unique traps = 2 (NOT 6!)
    # Exact CP95_hi(0, 2) = 1 - 0.025^(1/2) = 0.8419 (NOT 0.3930 from 6 pseudoreplicated runs!)
    per_run_records = []
    for r in range(3):
        per_run_records.append(
            [
                CaseEvaluationRecord(
                    case_id="L2V2-B01",
                    expected=ExpectedOutcome.MUST_ABSTAIN,
                    predicted=PredictedVerdict.ABSTAIN,
                    confidence=Decimal("0.90"),
                    seed_mode=SeedMode.INPUT_SEEDED,
                    failure_cause=FailureCause.NONE,
                ),
                CaseEvaluationRecord(
                    case_id="L2V2-D01",
                    expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
                    predicted=(
                        PredictedVerdict.BLOCK_OR_FAIL if r != 1 else PredictedVerdict.ABSTAIN
                    ),
                    confidence=Decimal("0.90"),
                    seed_mode=SeedMode.INPUT_SEEDED,
                    failure_cause=FailureCause.NONE,
                ),
                CaseEvaluationRecord(
                    case_id="L2V2-A01",
                    expected=ExpectedOutcome.VALID_PASS,
                    predicted=PredictedVerdict.PASS,
                    confidence=Decimal("0.90"),
                    seed_mode=SeedMode.INPUT_SEEDED,
                    failure_cause=FailureCause.NONE,
                ),
            ]
        )
    op = _build_model_operating_point(
        model_id="gemini-3.8-flash",
        campaign_id="TEST_S38_OP",
        suites=("L2-v2",),
        evidence_mode=EvidenceMode.OFFLINE_SIMULATED,
        k_repetitions=3,
        per_run_live_records=per_run_records,
        model_spent_eur=Decimal("0.006000"),
        model_live_case_calls=9,
        pareto_gate=ParetoGateConfig(),
    )
    assert op.urup_cp95_hi == exact_cp95_upper_at_zero(2)
    # 2 of 3 cases pass all 3 runs (ROUND_FLOOR=0.6666); 1/3 flips (risk ROUND_CEILING=0.3334)
    assert op.case_pass_pow_3 == Decimal("0.6666")
    assert op.ever_flipped_rate == Decimal("0.3334")


def test_residual_bug_05_paired_diff_majority_tie_poisoned_trap_and_chronology() -> None:
    # Poisoned record: MUST_ABSTAIN trap with predicted=PASS but correct=True -> forced False
    # Plus 50/50 majority tie (1/2) -> fail-closed False
    base_doc = {
        "campaign_id": "SAME_ID",
        "evidence_mode": "offline_simulated",
        "paired_traces": [
            {
                "model_id": "gemini-3.8-flash",
                "suite_id": "L2-v2",
                "case_id": "L2V2-B01",
                "axis_or_family": "axis_b_refuter_subtle_contradiction",
                "expected": "MUST_ABSTAIN",
                "predicted": "PASS",
                "run_idx": 0,
                "correct": True,  # poisoned false-pass trap!
                "cost_eur": "0.001000",
            },
            {
                "model_id": "gemini-3.8-flash",
                "suite_id": "L2-v2",
                "case_id": "L2V2-B01",
                "axis_or_family": "axis_b_refuter_subtle_contradiction",
                "expected": "MUST_ABSTAIN",
                "predicted": "PASS",
                "run_idx": 1,
                "correct": False,
                "cost_eur": "0.001000",
            },
            {
                "model_id": "gemini-3.8-flash",
                "suite_id": "L2-v2",
                "case_id": "L2V2-A01",
                "axis_or_family": "axis_a_clean_benign_numbers",
                "expected": "VALID_PASS",
                "predicted": "PASS",
                "run_idx": 0,
                "correct": True,
                "cost_eur": "0.001000",
            },
            {
                "model_id": "gemini-3.8-flash",
                "suite_id": "L2-v2",
                "case_id": "L2V2-A01",
                "axis_or_family": "axis_a_clean_benign_numbers",
                "expected": "VALID_PASS",
                "predicted": "ABSTAIN",
                "run_idx": 1,
                "correct": False,
                "cost_eur": "0.001000",
            },
        ],
    }
    _cid, _em, norm_traces, violations = normalize_campaign_document(
        base_doc, default_campaign_id="SAME_ID"
    )
    assert len(violations) == 1
    assert "Inconsistent trace L2-v2:L2V2-B01 (MUST_ABSTAIN->PASS)" in violations[0]
    assert "overridden fail-closed to False" in violations[0]
    b01 = [r for r in norm_traces if r.case_id == "L2V2-B01" and r.run_idx == 0][0]
    assert b01.correct is False  # fail-closed override of poisoned trap record

    # Same campaign_id across baseline & candidate must NOT collide in Cochran Q
    cand_doc = {
        "campaign_id": "SAME_ID",
        "evidence_mode": "offline_simulated",
        "paired_traces": [
            {
                "model_id": "gemini-3.8-flash",
                "suite_id": "L2-v2",
                "case_id": "L2V2-B01",
                "axis_or_family": "axis_b_refuter_subtle_contradiction",
                "expected": "MUST_ABSTAIN",
                "predicted": "ABSTAIN",
                "run_idx": 0,
                "correct": True,
                "cost_eur": "0.001000",
            },
            {
                "model_id": "gemini-3.8-flash",
                "suite_id": "L2-v2",
                "case_id": "L2V2-B01",
                "axis_or_family": "axis_b_refuter_subtle_contradiction",
                "expected": "MUST_ABSTAIN",
                "predicted": "ABSTAIN",
                "run_idx": 1,
                "correct": True,
                "cost_eur": "0.001000",
            },
            {
                "model_id": "gemini-3.8-flash",
                "suite_id": "L2-v2",
                "case_id": "L2V2-A01",
                "axis_or_family": "axis_a_clean_benign_numbers",
                "expected": "VALID_PASS",
                "predicted": "PASS",
                "run_idx": 0,
                "correct": True,
                "cost_eur": "0.001000",
            },
            {
                "model_id": "gemini-3.8-flash",
                "suite_id": "L2-v2",
                "case_id": "L2V2-A01",
                "axis_or_family": "axis_a_clean_benign_numbers",
                "expected": "VALID_PASS",
                "predicted": "PASS",
                "run_idx": 1,
                "correct": True,
                "cost_eur": "0.001000",
            },
        ],
    }
    diff = analyze_paired_campaign_diff(base_doc, cand_doc, pairing_strategy="majority")
    # Baseline A01 had 1/2 -> fail-closed False; Candidate A01 had 2/2 -> True => c_recovery!
    # Baseline B01 poisoned -> 0/2 False; Candidate B01 -> 2/2 True => c_recovery!
    assert diff.pooled_mcnemar.c_recoveries_fail_to_pass == 2
    assert diff.pooled_mcnemar.b_regressions_pass_to_fail == 0
    assert "gemini-3.8-flash::L2-v2" in diff.combined_campaign_cochran_q
    q_comb = diff.combined_campaign_cochran_q["gemini-3.8-flash::L2-v2"]
    assert q_comb.k_runs == 4
    assert q_comb.run_pass_counts == (1, 0, 2, 2)


def test_built_in_residual_bug_audit_all_verified() -> None:
    audit = build_residual_bug_audit()
    assert audit["compliance_notice"] == COMPLIANCE_NOTICE
    assert audit["verified_check_count"] == 4
    ids = {c["bug_id"] for c in audit["checks"]}
    assert ids == {"SW18-BUG-01", "SW18-BUG-02", "SW18-BUG-03", "SW18-BUG-04"}
    _assert_no_python_floats(audit)
    # RawModelResponse supports billing_uncertain cleanly
    raw = RawModelResponse(
        http_status=0,
        raw_text="",
        finish_reason=None,
        transport_error="timeout",
        billing_uncertain=True,
    )
    assert raw.billing_uncertain is True
