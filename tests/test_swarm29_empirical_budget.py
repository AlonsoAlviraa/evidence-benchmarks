"""SWARM-29 regression tests: empirical live calibration, 2-stage URUP==0 gate & exact CP power.

Verifies all SWARM-29 invariants on ``evidence_benchmarks.budget_optimizer``:
  - Exact reconstruction of 2026-12-24 live L2-v2 telemetry (separating output vs thoughts tokens,
    confirming ``gemini-3.8-flash`` thoughts billed at ``$2.50/1M``).
  - Hard exclusion of ``gemini-4-neon`` and deprecated ``gemini-2.5-flash-lite``.
  - Fail-closed 2-stage ``screen k=1 -> confirm k=3 iff URUP == 0`` gate semantics.
  - Exact pure-Decimal Clopper-Pearson certification power & minimum sample-size monotonicity and
    parity with ``clopper_pearson_interval``.
  - Conservative ``ROUND_CEILING`` cost bounds strictly within ``<= EUR 5.00`` target cap and
    ``<= EUR 10.00`` global ceiling, including ``traps_first`` 152-trap selection on Plan E3.
  - Zero Python ``float`` literals/values (AST + JSON recursive check) and zero SUT imports.
  - Deterministic ``--dry-run --mode swarm29`` CLI reproducibility & SWARM-18 backward compat.

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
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
    HARD_EXCLUDED_MODELS,
    SWARM29_EMPIRICAL_MEASUREMENTS,
    EmpiricalModelStageSpec,
    build_empirical_model_calibrations,
    evaluate_empirical_model_stage,
    evaluate_two_stage_urup_gate,
    exact_clopper_pearson_min_sample_size,
    exact_clopper_pearson_power_decimal,
    exact_stage1_defect_detection_power,
    main,
    render_swarm29_markdown,
    run_swarm29_empirical_optimizer,
)
from evidence_benchmarks.decimal_stats import clopper_pearson_interval
from evidence_benchmarks.live_external_audit import load_compact_verdict_schema

FORBIDDEN_SUT_PREFIXES: tuple[str, ...] = (
    "evidence_layer",
    "evidence_calc",
    "evidence_eval",
    "evidence_kernel",
    "evidence_coverage",
    "evidence_domain",
    "evidence_ingest",
    "evidence_api",
)


def _assert_no_python_floats(obj: Any, path: str = "$") -> None:
    if isinstance(obj, float):
        raise AssertionError(f"Found forbidden Python float at {path}: {obj!r}")
    if isinstance(obj, dict):
        for k, v in obj.items():
            _assert_no_python_floats(v, f"{path}.{k}")
    elif isinstance(obj, (list, tuple)):
        for i, item in enumerate(obj):
            _assert_no_python_floats(item, f"{path}[{i}]")


def test_empirical_2026_12_24_measurements_reconstruct_live_spend() -> None:
    m31 = SWARM29_EMPIRICAL_MEASUREMENTS["gemini-3.1-flash-lite"]
    assert m31.cases_n == 39
    assert m31.k_runs == 3
    assert m31.calls_n == 117
    assert m31.input_tokens_total == 95133
    assert m31.output_tokens_total == 16985
    assert m31.thoughts_tokens_total == 0
    assert m31.measured_cost_eur == Decimal("0.015105")
    assert m31.urup == Decimal("0.1818")
    assert m31.flip_rate == Decimal("0.0000")
    b31 = m31.reconstructed_cost_breakdown()
    assert b31["mean_input_tokens_per_call_ceil"] == 814
    assert b31["mean_output_tokens_per_call_ceil"] == 146
    assert b31["mean_thoughts_tokens_per_call_ceil"] == 0
    assert b31["reconstructed_thoughts_eur"] == "0.000000"
    assert Decimal(b31["reconstructed_raw_total_eur"]) <= m31.measured_cost_eur
    assert Decimal(b31["per_call_rounding_and_preflight_residual_eur"]) <= Decimal("0.000110")

    m38 = SWARM29_EMPIRICAL_MEASUREMENTS["gemini-3.8-flash"]
    assert m38.calls_n == 117
    assert m38.input_tokens_total == 95133
    assert m38.output_tokens_total == 13614
    assert m38.thoughts_tokens_total == 21167
    assert m38.measured_cost_eur == Decimal("0.106351")
    assert m38.urup == Decimal("0.0000")
    assert m38.truncation_rate == Decimal("0.0000")
    assert m38.flip_rate == Decimal("0.1539")
    assert m38.thoughts_billed_at_output_rate is True
    b38 = m38.reconstructed_cost_breakdown()
    assert b38["mean_output_tokens_per_call_ceil"] == 117
    assert b38["mean_thoughts_tokens_per_call_ceil"] == 181
    assert b38["effective_thinking_usd_per_1m"] == "2.50"
    assert b38["reconstructed_thoughts_eur"] == "0.048685"
    assert b38["reconstructed_raw_total_eur"] == "0.106254"
    assert Decimal(b38["per_call_rounding_and_preflight_residual_eur"]) <= Decimal("0.000100")
    assert Decimal(b38["thoughts_cost_share_ceil"]) >= Decimal("0.4500")
    assert Decimal(b38["thoughts_to_output_ratio_ceil"]) == Decimal("1.5548")


def test_output_vs_thoughts_explicit_separation_across_all_regimes() -> None:
    for regime in (
        "empirical_nominal",
        "conservative_1p5x",
        "conservative_2x_transfer",
        "hard_tb1024_wc",
    ):
        cals = build_empirical_model_calibrations(regime)
        assert tuple(cals.keys()) == ALLOWED_OPTIMIZER_MODELS
        assert "gemini-4-neon" not in cals
        assert cals["gemini-3.8-flash"].thinking_usd_per_1m == Decimal("2.50")
        assert cals["gemini-3.8-flash"].thoughts_tokens_per_call > 0
        assert cals["gemini-4-helium"].thinking_usd_per_1m == Decimal("8.00")
        assert cals["gemini-4-helium"].max_output_tokens == 8192
        assert cals["gemini-4-helium"].thinking_budget == 1024

    hard = build_empirical_model_calibrations("hard_tb1024_wc")
    assert hard["gemini-4-helium"].thoughts_tokens_per_call == 1024
    assert hard["gemini-4-helium"].output_tokens_per_call == 292
    assert hard["gemini-4-helium"].requires_helium_token_probe is False
    assert hard["gemini-3.5-flash-lite"].thoughts_tokens_per_call == 181
    assert hard["gemini-3.5-flash-lite"].thinking_usd_per_1m == Decimal("0.60")
    assert hard["gemini-3.1-flash-lite"].thoughts_tokens_per_call == 0

    with pytest.raises(ValueError, match="Unknown empirical calibration regime"):
        build_empirical_model_calibrations("nonexistent_regime")


def test_gemini_4_neon_and_deprecated_hard_excluded_in_swarm29() -> None:
    assert "gemini-4-neon" in HARD_EXCLUDED_MODELS
    assert "gemini-2.5-flash-lite" in HARD_EXCLUDED_MODELS
    for bad_model in ("gemini-4-neon", "gemini-2.5-flash-lite"):
        with pytest.raises(ValueError, match="Policy violation"):
            evaluate_two_stage_urup_gate(
                model_id=bad_model,
                stage1_n_traps=22,
                stage1_false_passes=0,
                stage1_cost_eur=Decimal("0.10"),
                stage2_conditional_cost_eur=Decimal("0.20"),
            )


def test_two_stage_urup_zero_gate_fail_closed_semantics() -> None:
    # Pending live screen -> reserves Stage 2 conservatively (fail-closed)
    pending = evaluate_two_stage_urup_gate(
        model_id="gemini-4-helium",
        stage1_n_traps=152,
        stage1_false_passes=None,
        stage1_cost_eur=Decimal("2.776714"),
        stage2_conditional_cost_eur=Decimal("0.443478"),
    )
    assert pending.gate_status == "PENDING_LIVE_SCREEN_RESERVE_STAGE2"
    assert pending.advance_to_stage2 is True
    assert pending.gated_total_cost_eur == Decimal("3.220192")
    assert pending.unconditional_total_cost_eur == Decimal("3.220192")
    assert pending.savings_when_pruned_eur == Decimal("0.443478")

    # URUP == 0 (0/22 traps on gemini-3.8-flash) -> advances to confirm k=3
    advance = evaluate_two_stage_urup_gate(
        model_id="gemini-3.8-flash",
        stage1_n_traps=22,
        stage1_false_passes=0,
        stage1_cost_eur=Decimal("0.420420"),
        stage2_conditional_cost_eur=Decimal("0.839045"),
    )
    assert advance.gate_status == "ADVANCE_TO_STAGE2_CONFIRM_K3"
    assert advance.advance_to_stage2 is True
    assert advance.stage1_urup_ceil == Decimal("0.0000")
    assert advance.gated_total_cost_eur == Decimal("1.259465")

    # URUP > 0 (4/22 traps on gemini-3.1-flash-lite) -> pruned at Stage 1
    pruned = evaluate_two_stage_urup_gate(
        model_id="gemini-3.1-flash-lite",
        stage1_n_traps=22,
        stage1_false_passes=4,
        stage1_cost_eur=Decimal("0.050588"),
        stage2_conditional_cost_eur=Decimal("0.101155"),
    )
    assert pruned.gate_status == "PRUNE_AT_STAGE1_URUP_BREACH"
    assert pruned.advance_to_stage2 is False
    assert pruned.stage1_urup_ceil == Decimal("0.1819")
    assert pruned.gated_total_cost_eur == Decimal("0.050588")
    assert pruned.unconditional_total_cost_eur == Decimal("0.151743")
    assert pruned.savings_when_pruned_eur == Decimal("0.101155")

    with pytest.raises(ValueError, match="stage1_false_passes"):
        evaluate_two_stage_urup_gate(
            model_id="gemini-3.8-flash",
            stage1_n_traps=22,
            stage1_false_passes=23,
            stage1_cost_eur=Decimal("0.10"),
            stage2_conditional_cost_eur=Decimal("0.20"),
        )


def test_exact_clopper_pearson_power_and_min_n_accuracy_and_monotonicity() -> None:
    # Individual suites (22, 36, 58 traps) cannot certify URUP <= 5% even at 0 failures
    for n_single in (22, 36, 58):
        res = exact_clopper_pearson_power_decimal(
            n_single, p0_upper_bound=Decimal("0.05"), p_true=Decimal("0.00")
        )
        assert res.k_max_accept == -1
        assert res.certification_power_floor == Decimal("0.0000")

    # Pooled 152 traps certifies p0=0.025 (k_max=0) and p0=0.05 (k_max=2)
    r_025 = exact_clopper_pearson_power_decimal(
        152, p0_upper_bound=Decimal("0.025"), p_true=Decimal("0.00")
    )
    assert r_025.k_max_accept == 0
    assert r_025.cp_hi_at_zero == Decimal("0.0240")
    assert r_025.certification_power_floor == Decimal("1.0000")

    r_05_005 = exact_clopper_pearson_power_decimal(
        152, p0_upper_bound=Decimal("0.05"), p_true=Decimal("0.005")
    )
    r_05_01 = exact_clopper_pearson_power_decimal(
        152, p0_upper_bound=Decimal("0.05"), p_true=Decimal("0.01")
    )
    r_05_02 = exact_clopper_pearson_power_decimal(
        152, p0_upper_bound=Decimal("0.05"), p_true=Decimal("0.02")
    )
    assert r_05_005.k_max_accept == 2
    assert r_05_005.certification_power_floor == Decimal("0.9585")
    assert r_05_01.certification_power_floor == Decimal("0.8044")
    assert r_05_02.certification_power_floor == Decimal("0.4119")
    assert (
        r_05_005.certification_power_floor
        > r_05_01.certification_power_floor
        > r_05_02.certification_power_floor
    )

    # Direct parity check against clopper_pearson_interval
    _, hi_accept = clopper_pearson_interval(r_05_01.k_max_accept, 152)
    _, hi_reject = clopper_pearson_interval(r_05_01.k_max_accept + 1, 152)
    assert hi_accept <= Decimal("0.05")
    assert hi_reject > Decimal("0.05")

    # Stage-1 defect detection power complementarity (floor + ceil == 1.0000)
    det_22, adv_22 = exact_stage1_defect_detection_power(22, Decimal("0.1818"))
    det_152, adv_152 = exact_stage1_defect_detection_power(152, Decimal("0.02"))
    assert det_22 + adv_22 == Decimal("1.0000")
    assert det_152 + adv_152 == Decimal("1.0000")
    assert det_22 >= Decimal("0.9800")
    assert det_152 == Decimal("0.9536")

    # Minimum sample size exactness: min_n passes target_power while min_n - 1 strictly fails
    for p0, pt, tp, expected_n in (
        (Decimal("0.05"), Decimal("0.00"), Decimal("0.80"), 72),
        (Decimal("0.05"), Decimal("0.005"), Decimal("0.80"), 110),
        (Decimal("0.05"), Decimal("0.01"), Decimal("0.80"), 142),
        (Decimal("0.025"), Decimal("0.00"), Decimal("0.80"), 146),
    ):
        ss = exact_clopper_pearson_min_sample_size(p0_upper_bound=p0, p_true=pt, target_power=tp)
        assert ss.min_n == expected_n
        assert ss.achieved_power_floor >= tp
        prev = exact_clopper_pearson_power_decimal(expected_n - 1, p0_upper_bound=p0, p_true=pt)
        assert prev.certification_power_floor < tp


def test_swarm29_campaign_plans_caps_traps_first_and_zero_float() -> None:
    report = run_swarm29_empirical_optimizer()
    _assert_no_python_floats(report)
    assert report["compliance_notice"] == COMPLIANCE_NOTICE
    assert (
        COMPLIANCE_NOTICE == "This tool assists a human reviewer. It does not determine compliance."
    )
    assert report["dry_run_network_calls"] == 0
    assert report["dry_run_spent_eur"] == "0.000000"
    assert report["target_budget_cap_eur"] == "5.000000"
    assert report["global_budget_cap_eur"] == "10.000000"
    assert tuple(report["allowed_models"]) == ALLOWED_OPTIMIZER_MODELS
    assert "gemini-4-neon" in report["hard_excluded_models"]

    plans = {p["plan_id"]: p for p in report["plans"]}
    assert len(plans) == 6

    # E0, E1, E2, E3 must fit <= EUR 5.00 BOTH gated and unconditionally
    for pid in (
        "SW29_PLAN_E0_EMPIRICAL_NOMINAL_ALL4_FULL251_K3",
        "SW29_PLAN_E1_CONSERVATIVE_1P5X_ALL4_FULL251_K3",
        "SW29_PLAN_E2_2STAGE_URUP0_HARD_TB1024_FULL251_SCREEN_UNDER_5EUR",
        "SW29_PLAN_E3_2STAGE_URUP0_HARD_TB1024_ALL152TRAPS_L2K3_UNDER_5EUR",
    ):
        p = plans[pid]
        assert p["feasible_under_target_cap_gated"] is True
        assert p["feasible_under_target_cap_unconditional"] is True
        assert Decimal(p["total_gated_worst_case_eur"]) <= Decimal("5.000000")
        assert Decimal(p["total_unconditional_worst_case_eur"]) <= Decimal("5.000000")
        assert p["frontier_cp95_hi_traps_0"] == "0.0240"

    # E2 & E3 require zero optimistic probe assumption on gemini-4-helium (hard tb=1024)
    assert (
        plans["SW29_PLAN_E2_2STAGE_URUP0_HARD_TB1024_FULL251_SCREEN_UNDER_5EUR"][
            "requires_helium_token_probe"
        ]
        is False
    )
    assert (
        plans["SW29_PLAN_E3_2STAGE_URUP0_HARD_TB1024_ALL152TRAPS_L2K3_UNDER_5EUR"][
            "requires_helium_token_probe"
        ]
        is False
    )

    # E3 traps_first selection on gemini-4-helium genuinely covers ALL 152 traps + 17 L2 clean
    e3_models = {
        m["model_id"]: m
        for m in plans["SW29_PLAN_E3_2STAGE_URUP0_HARD_TB1024_ALL152TRAPS_L2K3_UNDER_5EUR"][
            "model_evaluations"
        ]
    }
    assert e3_models["gemini-4-helium"]["stage1_trap_cases"] == 152
    assert e3_models["gemini-4-helium"]["stage1_clean_cases"] == 17
    assert e3_models["gemini-4-helium"]["cp95_hi_traps_0"] == "0.0240"
    assert (
        e3_models["gemini-3.1-flash-lite"]["urup_gate"]["gate_status"]
        == "PRUNE_AT_STAGE1_URUP_BREACH"
    )
    assert (
        e3_models["gemini-3.8-flash"]["urup_gate"]["gate_status"] == "ADVANCE_TO_STAGE2_CONFIRM_K3"
    )
    assert (
        plans["SW29_PLAN_E3_2STAGE_URUP0_HARD_TB1024_ALL152TRAPS_L2K3_UNDER_5EUR"][
            "models_with_full_l2_k3"
        ]
        == 3
    )

    # E4 <= EUR 5.00 gated, <= EUR 10.00 unconditional
    e4 = plans["SW29_PLAN_E4_2STAGE_URUP0_2X_TRANSFER_ALL152TRAPS_K3_UNDER_5EUR"]
    assert e4["feasible_under_target_cap_gated"] is True
    assert Decimal(e4["total_gated_worst_case_eur"]) <= Decimal("5.000000")
    assert e4["feasible_under_global_cap_unconditional"] is True

    # E5 fits <= EUR 10.00 gated with full 251 x k=3 on 3.5-fl, 3.8-f, 4-helium (hard tb=1024)
    e5 = plans["SW29_PLAN_E5_GLOBAL_10EUR_HARD_TB1024_2STAGE_FULL251_K3"]
    assert e5["feasible_under_global_cap_gated"] is True
    assert Decimal(e5["total_gated_worst_case_eur"]) <= Decimal("10.000000")

    # Conservative cost invariant on every plan: gated WC >= input + output + thoughts
    for p in plans.values():
        comp_sum = (
            Decimal(p["total_input_cost_eur_gated"])
            + Decimal(p["total_output_cost_eur_gated"])
            + Decimal(p["total_thoughts_cost_eur_gated"])
        )
        assert Decimal(p["total_gated_worst_case_eur"]) >= comp_sum

    md = render_swarm29_markdown(report)
    assert COMPLIANCE_NOTICE in md
    assert report["report_jcs_sha256"] in md


def test_swarm29_cli_deterministic_reproducibility_and_swarm18_default_compat(
    tmp_path: Path,
) -> None:
    j1 = tmp_path / "run1.json"
    m1 = tmp_path / "run1.md"
    j2 = tmp_path / "run2.json"
    m2 = tmp_path / "run2.md"

    rc1 = main(
        [
            "--dry-run",
            "--mode",
            "swarm29",
            "--format",
            "json",
            "--out-json",
            str(j1),
            "--out-md",
            str(m1),
        ]
    )
    rc2 = main(
        [
            "--dry-run",
            "--mode",
            "swarm29",
            "--format",
            "markdown",
            "--out-json",
            str(j2),
            "--out-md",
            str(m2),
        ]
    )
    assert rc1 == 0
    assert rc2 == 0
    assert j1.read_bytes() == j2.read_bytes()
    assert m1.read_bytes() == m2.read_bytes()
    parsed = json.loads(j1.read_text(encoding="utf-8"))
    _assert_no_python_floats(parsed)

    # Default mode remains SWARM-18 for strict backward compatibility
    j18 = tmp_path / "swarm18.json"
    rc18 = main(["--dry-run", "--no-l2-forensics", "--format", "json", "--out-json", str(j18)])
    assert rc18 == 0
    p18 = json.loads(j18.read_text(encoding="utf-8"))
    assert p18["budget_cap_eur"] == "10.000000"
    assert any(pl["plan_id"].startswith("PLAN_S1_") for pl in p18["plans"])


def test_cap_guardrails_reject_invalid_budgets_and_selection_modes() -> None:
    with pytest.raises(ValueError, match="global_budget_cap_eur"):
        run_swarm29_empirical_optimizer(global_budget_cap_eur=Decimal("10.01"))
    with pytest.raises(ValueError, match="target_budget_cap_eur"):
        run_swarm29_empirical_optimizer(
            target_budget_cap_eur=Decimal("6.00"), global_budget_cap_eur=Decimal("5.00")
        )

    schema = load_compact_verdict_schema()
    with pytest.raises(ValueError, match="selection_mode"):
        evaluate_empirical_model_stage(
            EmpiricalModelStageSpec(
                model_id="gemini-4-helium",
                calibration_regime="hard_tb1024_wc",
                stage1_suite_counts={"L1-v2": 10, "L2-v2": 10, "L3-v2": 10, "L4-v2": 10},
                selection_mode="random_invalid",
            ),
            live_suite_map={},
            schema=schema,
        )


def test_budget_optimizer_ast_zero_float_and_zero_sut_imports() -> None:
    src_path = (
        Path(__file__).resolve().parents[1] / "src" / "evidence_benchmarks" / "budget_optimizer.py"
    )
    tree = ast.parse(src_path.read_text(encoding="utf-8"), filename=str(src_path))
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, float):
            raise AssertionError(f"Float literal {node.value!r} at line {node.lineno}")
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "float"
        ):
            raise AssertionError(f"float() call at line {node.lineno}")
        if isinstance(node, ast.Import):
            for alias in node.names:
                for pref in FORBIDDEN_SUT_PREFIXES:
                    assert not alias.name.startswith(pref), f"Forbidden SUT import: {alias.name}"
        if isinstance(node, ast.ImportFrom) and node.module:
            for pref in FORBIDDEN_SUT_PREFIXES:
                assert not node.module.startswith(pref), f"Forbidden SUT import: {node.module}"
