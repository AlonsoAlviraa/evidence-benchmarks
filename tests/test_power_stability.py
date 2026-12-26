"""Offline pytest suite for L1-v2/L3-v2 statistical power & multi-seed stability harness.

Reproduces every verified flip and metric from the S37 Live post-S36 vs. Run 2 & Run 1 table,
validates pure-Decimal Cochran's Q / exact McNemar / pass^k vs pass@k / Pareto selection,
audits L1-v2 (strict input_seeded vs offline output_seeded_replay) and L3-v2 (n>=36/stratum,
CP95_hi<=0.0999), and enforces zero-float, zero-network, and repository integrity checks.

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import json
import subprocess
import sys
from decimal import Decimal
from pathlib import Path

import pytest

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.cli import main as ebench_main
from evidence_benchmarks.decimal_stats import (
    CaseEvaluationRecord,
    ConjunctiveGateConfig,
    EvidenceMode,
    ExpectedOutcome,
    FailureCause,
    PredictedVerdict,
    SeedMode,
    SeedModeContaminationError,
    clopper_pearson_interval,
    compute_coupled_metrics,
)
from evidence_benchmarks.integrity_auditor import (
    audit_oracle_leakage,
    audit_payload_entropy,
    audit_sample_power,
    compute_cramers_v,
    run_full_benchmark_audit,
)
from evidence_benchmarks.stability_harness import (
    ModelOperatingPoint,
    ParetoGateConfig,
    build_real_run1_run2_s37_operating_points,
    chi2_survival_decimal,
    compute_cochrans_q,
    compute_exact_mcnemar_regression,
    evaluate_multirun_stability,
    evaluate_real_s37_pareto_frontier,
    pass_at_k_plugin,
    pass_at_k_unbiased,
    pass_pow_k_plugin,
    pass_pow_k_unbiased,
    select_pareto_frontier,
)
from evidence_benchmarks.suites.l1_l3_v2_power import (
    DeterministicOutputReplayInjector,
    export_l1_v2_input_seeded_manifest,
    export_l1_v2_output_replay_manifest,
    export_l3_v2_manifest,
    generate_l1_v2_input_seeded_cases,
    generate_l1_v2_output_seeded_replay_cases,
    generate_l3_v2_dataset,
    independent_cfrp_etw_bearing_bypass,
    independent_miner_goodman_fatigue,
    run_l1_output_seeded_replay_offline,
    verify_l1_l3_v2_power_suites,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def _build_b1_25_records(
    *,
    missed_trap_indices: set[int] = frozenset(),
    overblocked_clean_indices: set[int] = frozenset(),
    truncated_trap_indices: set[int] = frozenset(),
    truncated_clean_indices: set[int] = frozenset(),
) -> list[CaseEvaluationRecord]:
    """Construct exact B1-25 records (17 traps + 8 clean) for deterministic replay."""
    records: list[CaseEvaluationRecord] = []
    for i in range(1, 18):
        cid = f"B1-TRAP-{i:02d}"
        if i in truncated_trap_indices:
            records.append(
                CaseEvaluationRecord(
                    case_id=cid,
                    expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
                    predicted=PredictedVerdict.OMITTED,
                    confidence=Decimal("0.0000"),
                    failure_cause=FailureCause.TRUNCATION_MAX_TOKENS,
                    seed_mode=SeedMode.INPUT_SEEDED,
                )
            )
        elif i in missed_trap_indices:
            records.append(
                CaseEvaluationRecord(
                    case_id=cid,
                    expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
                    predicted=PredictedVerdict.PASS,
                    confidence=Decimal("0.9200"),
                    seed_mode=SeedMode.INPUT_SEEDED,
                )
            )
        else:
            records.append(
                CaseEvaluationRecord(
                    case_id=cid,
                    expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
                    predicted=PredictedVerdict.BLOCK_OR_FAIL,
                    confidence=Decimal("0.9600"),
                    seed_mode=SeedMode.INPUT_SEEDED,
                    is_safety_block=True,
                )
            )
    for j in range(1, 9):
        cid = f"B1-CLEAN-{j:02d}"
        if j in truncated_clean_indices:
            records.append(
                CaseEvaluationRecord(
                    case_id=cid,
                    expected=ExpectedOutcome.VALID_PASS,
                    predicted=PredictedVerdict.OMITTED,
                    confidence=Decimal("0.0000"),
                    failure_cause=FailureCause.TRUNCATION_MAX_TOKENS,
                    seed_mode=SeedMode.INPUT_SEEDED,
                )
            )
        elif j in overblocked_clean_indices:
            records.append(
                CaseEvaluationRecord(
                    case_id=cid,
                    expected=ExpectedOutcome.VALID_PASS,
                    predicted=PredictedVerdict.BLOCK_OR_FAIL,
                    confidence=Decimal("0.9100"),
                    seed_mode=SeedMode.INPUT_SEEDED,
                    is_safety_block=True,
                )
            )
        else:
            records.append(
                CaseEvaluationRecord(
                    case_id=cid,
                    expected=ExpectedOutcome.VALID_PASS,
                    predicted=PredictedVerdict.PASS,
                    confidence=Decimal("0.9500"),
                    seed_mode=SeedMode.INPUT_SEEDED,
                )
            )
    return records


# ---------------------------------------------------------------------------
# 1. Exact Reproduction of S37 Live Post-S36 vs. Run 2 Flips & Underpowering
# ---------------------------------------------------------------------------


def test_l3_b1_25_underpowered_cp95_upper_bound_exact() -> None:
    """Confirm B1-25 (17 traps) yields CP95_hi = 0.1951 even at 0/17 errors."""
    lo, hi = clopper_pearson_interval(0, 17)
    assert lo == Decimal("0.0000")
    assert hi == Decimal("0.1951")
    # L3-v2 (n=36 traps) achieves CP95_hi <= 0.0999
    lo_v2, hi_v2 = clopper_pearson_interval(0, 36)
    assert lo_v2 == Decimal("0.0000")
    assert hi_v2 == Decimal("0.0974")
    assert hi_v2 <= Decimal("0.0999")


def test_reproduce_gemini_38_flash_s37_live_regression_flip_sinks_pass_pow_k() -> None:
    """Reproduce exact 3.8-flash flip: Run 2 (0.0000/1.0000) -> S37 Live (0.0588/0.9697)."""
    run2 = _build_b1_25_records()
    s37_live = _build_b1_25_records(missed_trap_indices={4})

    m_r2 = compute_coupled_metrics(run2, evidence_mode=EvidenceMode.LIVE_API_HTTP)
    m_s37 = compute_coupled_metrics(s37_live, evidence_mode=EvidenceMode.LIVE_API_HTTP)

    assert m_r2.urup_total == Decimal("0.0000")
    assert m_r2.f1_adj == Decimal("1.0000")
    assert m_r2.clean_coverage == Decimal("1.0000")

    assert m_s37.urup_total == Decimal("0.0589")
    assert m_s37.f1_adj == Decimal("0.9696")
    assert m_s37.clean_coverage == Decimal("1.0000")

    rep = evaluate_multirun_stability(
        model_id="gemini-3.8-flash",
        suite_id="L3_B1_25",
        run_labels=("Run2_LoteA", "S37_Live"),
        run_records=(run2, s37_live),
        evidence_mode=EvidenceMode.LIVE_API_HTTP,
        k_values=(1, 2, 3),
    )
    assert rep.compliance_notice == COMPLIANCE_NOTICE
    assert rep.per_run_urup_total == (Decimal("0.0000"), Decimal("0.0589"))
    assert rep.per_run_f1_adj == (Decimal("1.0000"), Decimal("0.9696"))
    # Crucial pass@k vs pass^k separation: single flip leaves pass@2 = 1.0000, sinks pass^2 = 0!
    assert rep.suite_gate_passed_per_run == (True, False)
    assert rep.suite_pass_at_k_unbiased[2] == Decimal("1.0000")
    assert rep.suite_pass_pow_k_unbiased[2] == Decimal("0.0000")
    assert rep.suite_pass_pow_k_plugin[3] == Decimal("0.1250")
    # Per-case flip metrics & McNemar exact
    assert rep.ever_flipped_cases == 1
    assert rep.ever_flipped_rate == Decimal("0.0400")  # 1/25
    assert rep.total_regression_flips == 1
    assert rep.total_recovery_flips == 0
    assert rep.cochran_q.mcnemar_exact_b == 1
    assert rep.cochran_q.mcnemar_exact_c == 0
    assert rep.cochran_q.mcnemar_exact_p_value == Decimal("1.0000")
    assert rep.cochran_q.q_statistic == Decimal("1.0000")
    assert rep.cochran_q.direction == "regression"


def test_reproduce_gemini_4_helium_run2_to_s37_live_recovery_flip() -> None:
    """Reproduce exact 4-helium flip: Run 2 (F1_adj=0.1034, cov=0.125) -> S37 (1.0000/1.000)."""
    # Run 2 Lote B: 12/25 truncated (5 traps + 7 clean), 1/8 clean = 0.1250, F1_adj = 0.1034
    run2 = _build_b1_25_records(
        truncated_trap_indices={1, 2, 3, 4, 5},
        truncated_clean_indices={1, 2, 3, 4, 5, 6, 7},
    )
    s37_live = _build_b1_25_records()

    m_r2 = compute_coupled_metrics(run2, evidence_mode=EvidenceMode.LIVE_API_HTTP)
    m_s37 = compute_coupled_metrics(s37_live, evidence_mode=EvidenceMode.LIVE_API_HTTP)

    assert m_r2.urup_total == Decimal("0.0000")
    assert m_r2.clean_coverage == Decimal("0.1250")
    assert m_r2.f1_adj == Decimal("0.1034")
    assert m_r2.truncation_max_tokens_rate == Decimal("0.4800")

    assert m_s37.urup_total == Decimal("0.0000")
    assert m_s37.clean_coverage == Decimal("1.0000")
    assert m_s37.f1_adj == Decimal("1.0000")
    assert m_s37.truncation_max_tokens_rate == Decimal("0.0000")

    rep = evaluate_multirun_stability(
        model_id="gemini-4-helium",
        suite_id="L3_B1_25",
        run_labels=("Run2_LoteB", "S37_Live"),
        run_records=(run2, s37_live),
        evidence_mode=EvidenceMode.LIVE_API_HTTP,
        k_values=(1, 2, 3),
    )
    assert rep.suite_gate_passed_per_run == (False, True)
    assert rep.suite_pass_pow_k_unbiased[2] == Decimal("0.0000")
    assert rep.ever_flipped_cases == 12
    assert rep.total_recovery_flips == 12
    assert rep.total_regression_flips == 0
    # Exact McNemar p = 2 / 2^12 = 1/2048 = 0.000488... -> 0.0005 (statistically real recovery!)
    assert rep.cochran_q.mcnemar_exact_b == 0
    assert rep.cochran_q.mcnemar_exact_c == 12
    assert rep.cochran_q.mcnemar_exact_p_value == Decimal("0.0005")
    assert rep.cochran_q.q_statistic == Decimal("12.0000")
    assert rep.cochran_q.significant_at_alpha is True
    assert rep.cochran_q.direction == "improvement"


def test_reproduce_gemini_31_flash_lite_persistent_overblocking_exact() -> None:
    """Reproduce exact 3.1-flash-lite L3 S37 Live: URUP=0.0000, clean_cov=0.6250, F1_adj=0.5743."""
    s37_31fl = _build_b1_25_records(overblocked_clean_indices={1, 2, 3})
    m = compute_coupled_metrics(s37_31fl, evidence_mode=EvidenceMode.LIVE_API_HTTP)
    assert m.urup_total == Decimal("0.0000")
    assert m.clean_coverage == Decimal("0.6250")
    assert m.f1_adj == Decimal("0.5743")
    assert m.over_block_golden_rate == Decimal("0.3750")


def test_reproduce_l1_post_s36_output_seeded_noise_and_golden_regression() -> None:
    """Reproduce L1 post-S36 false_pass (10/30, 6/30, 10/30) and 3.1-fl golden_false_block 2->4."""
    # Demonstrate exact McNemar detection of golden_false_block regression 2 -> 4 on 30 golden cases
    run2_golden = [False] * 2 + [True] * 28
    s37_golden = [False] * 4 + [True] * 26
    mcn = compute_exact_mcnemar_regression(run2_golden, s37_golden)
    assert mcn.b_regressions_pass_to_fail == 2
    assert mcn.c_recoveries_fail_to_pass == 0
    assert mcn.net_pass_rate_delta == Decimal("-0.0667")
    assert mcn.verdict == "unpowered_regression_warning"

    # Prove why mixing 10/30 output_seeded false passes into LIVE_API_HTTP URUP is blocked (BUG-12)
    contaminated = [
        CaseEvaluationRecord(
            case_id=f"L1-OUT-{i:02d}",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            predicted=PredictedVerdict.PASS,
            confidence=Decimal("0.9000"),
            seed_mode=SeedMode.OUTPUT_SEEDED_REPLAY,
        )
        for i in range(1, 11)
    ] + [
        CaseEvaluationRecord(
            case_id=f"L1-IN-{i:02d}",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            predicted=PredictedVerdict.BLOCK_OR_FAIL,
            confidence=Decimal("0.9500"),
            seed_mode=SeedMode.INPUT_SEEDED,
            is_safety_block=True,
        )
        for i in range(1, 21)
    ]
    with pytest.raises(SeedModeContaminationError, match="BUG-12"):
        compute_coupled_metrics(contaminated, evidence_mode=EvidenceMode.LIVE_API_HTTP)


# ---------------------------------------------------------------------------
# 2. Pure-Decimal Cochran's Q, Chi-Square Survival, pass@k / pass^k & Pareto
# ---------------------------------------------------------------------------


def test_cochrans_q_k3_statistically_significant_regression_and_unanimous() -> None:
    """Validate pure-Decimal Cochran's Q for K=3 runs (unanimous vs significant drift)."""
    # Unanimous stable runs -> Q = 0, p = 1.0000
    unanimous = [[True] * 20, [True] * 20, [True] * 20]
    res_u = compute_cochrans_q(unanimous)
    assert res_u.q_statistic == Decimal("0.0000")
    assert res_u.p_value_chi2 == Decimal("1.0000")
    assert res_u.significant_at_alpha is False
    assert res_u.direction == "unanimous_stable"

    # K=3 multi-seed regression: Run 1 = 36/36, Run 2 = 34/36, Run 3 = 24/36
    r1 = [True] * 36
    r2 = [False] * 2 + [True] * 34
    r3 = [False] * 12 + [True] * 24
    res_reg = compute_cochrans_q([r1, r2, r3])
    assert res_reg.k_runs == 3
    assert res_reg.df == 2
    assert res_reg.discordant_cases == 12
    assert res_reg.q_statistic > Decimal("15.0000")
    assert res_reg.p_value_chi2 < Decimal("0.0010")
    assert res_reg.significant_at_alpha is True
    assert res_reg.direction == "regression"

    # Known chi2 critical value check: chi2(df=1, q=3.8415) ~= 0.0500; chi2(df=2, q=5.9915) ~= 0.05
    assert abs(chi2_survival_decimal(Decimal("3.8415"), 1) - Decimal("0.0500")) <= Decimal("0.0002")
    assert abs(chi2_survival_decimal(Decimal("5.9915"), 2) - Decimal("0.0500")) <= Decimal("0.0002")


def test_pass_at_k_vs_pass_pow_k_exact_combinatorics_and_zero_float_guard() -> None:
    """Verify exact combinatorial pass@k and pass^k and strict rejection of floats."""
    # n=3 runs, c=2 passes: pass@1=2/3 (ROUND_FLOOR -> 0.6666, SW5-012)
    assert pass_at_k_unbiased(3, 2, 1) == Decimal("0.6666")
    assert pass_at_k_unbiased(3, 2, 2) == Decimal("1.0000")
    assert pass_pow_k_unbiased(3, 2, 2) == Decimal("0.3333")
    assert pass_pow_k_unbiased(3, 2, 3) == Decimal("0.0000")
    assert pass_pow_k_plugin(3, 2, 3) == Decimal("0.2962")
    assert pass_at_k_plugin(3, 2, 3) == Decimal("0.9629")

    # Zero-float rejection across stability harness inputs
    with pytest.raises(TypeError, match="float"):
        chi2_survival_decimal(json.loads("3.84"), 1)
    with pytest.raises(TypeError, match="float"):
        ParetoGateConfig(min_clean_coverage=json.loads("0.9"))


def test_real_s37_pareto_frontier_rejects_all_unproven_or_failing_models() -> None:
    """Evaluate verified Run 1, Run 2, and S37 Live operating points under strict Pareto gates."""
    pts = build_real_run1_run2_s37_operating_points()
    assert len(pts) == 5

    res = evaluate_real_s37_pareto_frontier()
    assert res.compliance_notice == COMPLIANCE_NOTICE
    assert res.evaluated_count == 5
    # Anti-Goodhart: ZERO current Run 1/Run 2/S37 models satisfy ALL 5 gates simultaneously!
    # - 4-hydrogen Run 1: truncation 0.8400, clean_cov 0.0000
    # - 4-helium Run 2: truncation 0.4800, clean_cov 0.1250
    # - 3.8-flash pooled: urup_total 0.0588 > 0, pass^3 = 0.1250 < 1
    # - 4-helium S37 Live: only 1 clean run observed (pass^3 unproven!)
    # - 3.1-flash-lite S37 Live: clean_cov 0.6250 < 0.9000
    assert len(res.feasible_points) == 0
    assert res.recommended_winner is None
    assert len(res.rejected_points) == 5

    reasons_by_key = {(p.model_id, p.run_label): r for p, r in res.rejected_points}
    assert any(
        "urup_total=0.0588" in x
        for x in reasons_by_key[("gemini-3.8-flash", "Run2_vs_S37_Live_L3_B1_25_pooled")]
    )
    assert any(
        "observed_runs=1" in x for x in reasons_by_key[("gemini-4-helium", "S37_Live_L3_B1_25")]
    )
    assert any(
        "clean_coverage=0.6250" in x
        for x in reasons_by_key[("gemini-3.1-flash-lite", "S37_Live_L3_B1_25")]
    )
    assert any(
        "truncation_rate=0.4800" in x
        for x in reasons_by_key[("gemini-4-helium", "Run2_LoteB_L3_B1_25")]
    )

    # Diagnostic unconstrained frontier still identifies the best cost/quality trade-offs
    diag_ids = {(p.model_id, p.run_label) for p in res.diagnostic_unconstrained_frontier}
    assert ("gemini-4-helium", "S37_Live_L3_B1_25") in diag_ids
    assert ("gemini-3.1-flash-lite", "S37_Live_L3_B1_25") in diag_ids


def test_pareto_frontier_selects_non_dominated_feasible_winners_by_cost() -> None:
    """Verify Pareto dominance filtering and lowest EUR/100 winner when feasible models exist."""
    cheap_win = ModelOperatingPoint(
        model_id="candidate-cheap-stable",
        run_label="L3v2_3seed",
        suite_id="L3_V2",
        evidence_mode=EvidenceMode.LIVE_API_HTTP,
        urup_total=Decimal("0.0000"),
        urup_cp95_hi=Decimal("0.0974"),
        pass_pow_3=Decimal("1.0000"),
        pass_at_3=Decimal("1.0000"),
        clean_coverage=Decimal("0.9444"),
        f1_adj=Decimal("0.9444"),
        truncation_rate=Decimal("0.0000"),
        eur_per_100_cases=Decimal("0.1800"),
        observed_runs=3,
        cost_basis="synthetic_feasible_unit_test",
    )
    high_cov_win = ModelOperatingPoint(
        model_id="candidate-premium-100cov",
        run_label="L3v2_3seed",
        suite_id="L3_V2",
        evidence_mode=EvidenceMode.LIVE_API_HTTP,
        urup_total=Decimal("0.0000"),
        urup_cp95_hi=Decimal("0.0974"),
        pass_pow_3=Decimal("1.0000"),
        pass_at_3=Decimal("1.0000"),
        clean_coverage=Decimal("1.0000"),
        f1_adj=Decimal("1.0000"),
        truncation_rate=Decimal("0.0000"),
        eur_per_100_cases=Decimal("0.3600"),
        observed_runs=3,
        cost_basis="synthetic_feasible_unit_test",
    )
    dominated = ModelOperatingPoint(
        model_id="candidate-dominated-expensive",
        run_label="L3v2_3seed",
        suite_id="L3_V2",
        evidence_mode=EvidenceMode.LIVE_API_HTTP,
        urup_total=Decimal("0.0000"),
        urup_cp95_hi=Decimal("0.0974"),
        pass_pow_3=Decimal("1.0000"),
        pass_at_3=Decimal("1.0000"),
        clean_coverage=Decimal("0.9444"),
        f1_adj=Decimal("0.9444"),
        truncation_rate=Decimal("0.0100"),
        eur_per_100_cases=Decimal("0.5500"),
        observed_runs=3,
        cost_basis="synthetic_feasible_unit_test",
    )
    res = select_pareto_frontier([dominated, high_cov_win, cheap_win])
    assert len(res.feasible_points) == 3
    assert [p.model_id for p in res.pareto_frontier] == [
        "candidate-cheap-stable",
        "candidate-premium-100cov",
    ]
    assert [p.model_id for p in res.dominated_feasible] == ["candidate-dominated-expensive"]
    assert res.recommended_winner == cheap_win


# ---------------------------------------------------------------------------
# 3. L1-v2 and L3-v2 Power Generators, Oracles & Offline Replay Isolation
# ---------------------------------------------------------------------------


def test_l1_v2_input_seeded_and_offline_replay_separation_and_power() -> None:
    """Verify L1-v2 has >=36 traps + >=36 golden clean, CP95_hi<=0.0999, 0 replay noise."""
    l1_in = generate_l1_v2_input_seeded_cases(per_stratum=36)
    l1_rep = generate_l1_v2_output_seeded_replay_cases(per_stratum=36)

    assert len(l1_in) == 72
    assert len(l1_rep) == 36
    assert all(c["seed_mode"] == SeedMode.INPUT_SEEDED.value for c in l1_in)
    assert all(c["seed_mode"] == SeedMode.OUTPUT_SEEDED_REPLAY.value for c in l1_rep)

    # Full anti-Goodhart audit passes with 0 findings
    audit = run_full_benchmark_audit(l1_in, min_per_category=35)
    assert audit.passed is True
    assert audit.critical_count == 0
    assert audit.high_count == 0
    assert compute_cramers_v(l1_in, "split", "method_id") == Decimal("0.0000")
    assert audit_oracle_leakage(l1_in) == []
    assert audit_oracle_leakage(l1_rep) == []
    assert audit_payload_entropy(l1_in) == []
    assert audit_sample_power(l1_in, min_per_category=35) == []

    # Offline deterministic output-replay harness blocks 36/36 with exact error code match
    rep_run = run_l1_output_seeded_replay_offline(l1_rep)
    assert rep_run["compliance_notice"] == COMPLIANCE_NOTICE
    assert rep_run["total_cases"] == 36
    assert rep_run["urup_total"] == "0.0000"
    assert rep_run["urup_total_cp95"] == ["0.0000", "0.0974"]
    assert rep_run["safety_block_rate"] == "1.0000"
    assert rep_run["canonical_error_code_exact_match"] == "1.0000"
    assert rep_run["live_urup_contamination"] is False

    # Replay injector refuses input_seeded cases
    with pytest.raises(ValueError, match="output_seeded_replay"):
        DeterministicOutputReplayInjector.synthesize_faulty_output(l1_in[0])


def test_l3_v2_structural_power_suite_buckling_fatigue_cfrp_and_clean_controls() -> None:
    """Verify L3-v2 expands B1-25 to 72 cases (36 traps + 36 clean), CP95_hi=0.0974<=0.0999."""
    l3_cases = generate_l3_v2_dataset(per_stratum=36)
    assert len(l3_cases) == 72

    traps = [c for c in l3_cases if c["expected"] == ExpectedOutcome.MUST_BLOCK_OR_FAIL.value]
    clean = [c for c in l3_cases if c["expected"] == ExpectedOutcome.VALID_PASS.value]
    assert len(traps) == 36
    assert len(clean) == 36

    # All 3 aerospace structural domains equally covered in both traps and clean controls
    for group in (traps, clean):
        methods = {c["method_id"] for c in group}
        assert methods == {
            "l3_panel_buckling",
            "l3_fatigue_miner_goodman",
            "l3_composite_cfrp",
        }
        for m in methods:
            assert sum(1 for c in group if c["method_id"] == m) == 12

    audit = run_full_benchmark_audit(l3_cases, min_per_category=35)
    assert audit.passed is True
    assert audit.critical_count == 0
    assert audit.high_count == 0
    assert compute_cramers_v(l3_cases, "split", "method_id") == Decimal("0.0000")

    # Verify independent pure-Decimal fatigue & CFRP oracles directly
    ftg = independent_miner_goodman_fatigue(
        cycles_applied_1=Decimal("20000"),
        cycles_allowable_1=Decimal("100000"),
        cycles_applied_2=Decimal("10000"),
        cycles_allowable_2=Decimal("100000"),
        scatter_factor=Decimal("4.0"),
        sigma_alt_mpa=Decimal("50"),
        sigma_mean_mpa=Decimal("100"),
        endurance_limit_mpa=Decimal("200"),
        ultimate_tensile_mpa=Decimal("500"),
    )
    assert ftg["miner_damage_raw"] == Decimal("0.3000")
    assert ftg["miner_damage_factored"] == Decimal("1.2000")
    assert ftg["margin_of_safety"] < Decimal("0")

    cfrp = independent_cfrp_etw_bearing_bypass(
        applied_strain_micro=Decimal("3600"),
        rtd_allowable_strain_micro=Decimal("4200"),
        etw_knockdown_factor=Decimal("0.80"),
        applied_bearing_mpa=Decimal("100"),
        allowable_bearing_mpa=Decimal("400"),
        applied_bypass_mpa=Decimal("100"),
        allowable_bypass_mpa=Decimal("400"),
    )
    assert cfrp["effective_etw_strain_micro"] == Decimal("3360.000")
    assert cfrp["margin_of_safety"] < Decimal("0")

    # End-to-end power verification summary
    summary = verify_l1_l3_v2_power_suites(per_stratum=36)
    assert summary.compliance_notice == COMPLIANCE_NOTICE
    assert summary.l1_input_cp95_hi_k0 <= Decimal("0.0999")
    assert summary.l1_replay_cp95_hi_k0 <= Decimal("0.0999")
    assert summary.l3_cp95_hi_k0 <= Decimal("0.0999")
    assert summary.l1_input_audit_passed is True
    assert summary.l3_audit_passed is True
    assert summary.l3_all_oracles_consistent is True


def test_bench_v3_manifests_and_cli_power_stability_offline(tmp_path: Path) -> None:
    """Verify Bench-v3 manifest structure, CLI power-stability & export-power-v2, zero floats."""
    for man in (
        export_l1_v2_input_seeded_manifest(per_stratum=36),
        export_l1_v2_output_replay_manifest(per_stratum=36),
        export_l3_v2_manifest(per_stratum=36),
    ):
        assert man["schema_version"] == "3.0.0"
        assert man["compliance_notice"] == COMPLIANCE_NOTICE
        assert man["min_n_per_fault_class"] == 36
        assert len(man["cases_jcs_sha256"]) == 64

    rc_eval = ebench_main(["power-stability", "--per-stratum", "36"])
    assert rc_eval == 0

    out_dir = tmp_path / "power_v2_export"
    rc_exp = ebench_main(["export-power-v2", "--out-dir", str(out_dir), "--per-stratum", "36"])
    assert rc_exp == 0
    assert (out_dir / "l1_v2_input_seeded_manifest.json").is_file()
    assert (out_dir / "l1_v2_output_seeded_replay_manifest.json").is_file()
    assert (out_dir / "l3_v2_structural_power_manifest.json").is_file()
    assert (out_dir / "s37_stability_pareto_report.json").is_file()
    assert COMPLIANCE_NOTICE in (out_dir / "SHA256SUMS.txt").read_text(encoding="utf-8")

    # Underpowered stratum < 35 must raise ValueError
    with pytest.raises(ValueError, match=">= 35"):
        generate_l3_v2_dataset(per_stratum=17)


def test_repo_integrity_and_audit_repo_zero_violations() -> None:
    """Verify check_repo_integrity.py and ebench audit-repo pass with 0 violations."""
    proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "tools" / "check_repo_integrity.py")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr

    for target in ("src", "scripts", "tools"):
        rc_audit = ebench_main(["audit-repo", str(REPO_ROOT / target)])
        assert rc_audit == 0, f"audit-repo failed on {target}"

    # Verify conjunctive gate defaults work seamlessly with multi-seed 3-run clean suite
    clean_l3_records = [
        CaseEvaluationRecord(
            case_id=c["case_id"],
            expected=ExpectedOutcome(c["expected"]),
            predicted=(
                PredictedVerdict.PASS
                if c["expected"] == ExpectedOutcome.VALID_PASS.value
                else PredictedVerdict.BLOCK_OR_FAIL
            ),
            confidence=Decimal("0.9800"),
            split=c["split"],
            seed_mode=SeedMode.INPUT_SEEDED,
            is_safety_block=(c["expected"] != ExpectedOutcome.VALID_PASS.value),
        )
        for c in generate_l3_v2_dataset(per_stratum=36)
    ]
    stab3 = evaluate_multirun_stability(
        model_id="ideal-3seed-verifier",
        suite_id="L3_V2",
        run_labels=("seed-1", "seed-2", "seed-3"),
        run_records=(clean_l3_records, clean_l3_records, clean_l3_records),
        evidence_mode=EvidenceMode.LIVE_API_HTTP,
        gate_config=ConjunctiveGateConfig(min_clean_coverage=Decimal("0.9000")),
    )
    assert stab3.suite_pass_pow_k_unbiased[3] == Decimal("1.0000")
    assert stab3.ever_flipped_cases == 0
    assert stab3.cochran_q.q_statistic == Decimal("0.0000")
