"""Offline pytest suite for L2 v2 Multi-Agent Regression Hunter (45 cases, 6 axes, S37 autopsy).

Verifies:
  1. Exact 45-case disaggregated dataset composition (A:10, B:8, C:8, D:7, E:6, F:6),
     unique payloads, zero oracle hint leakage, Bench-v3 manifest conformance, and verbatim
     compliance notice.
  2. Deterministic independent oracles across all 6 axes (45/45 exact pass, 0 stray_number FP,
     6/6 covert arithmetic smuggling blocked, pure-Decimal decision_gate 0.999/1.000/1.001/1.006,
     and strict infra-vs-disagreement separation).
  3. S37 regression simulation reproducing the 3-model drop (3.1-fl 13->12, 3.8-f 12->9,
     4-he 12->10 with stray_math=0) and proving the 6-axis diagnostic matrix uniquely separates
     over-abstention from refuter sycophancy regression and infra conflation.
  4. Exact pure-Decimal McNemar tests (n=17 individual underpowering vs pooled p=0.0313 vs
     n=45 decisive p=0.0078) and cost-vs-accuracy Pareto frontier (EUR/correct verdict, strict
     dominance, float rejection).
  5. Static repository integrity (zero float, zero evidence_* imports, zero audit-repo CRITICALs)
     and strict zero-network offline execution.
"""

from __future__ import annotations

import ast
import json
import socket
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.decimal_stats import (
    EvidenceMode,
    ExpectedOutcome,
    FailureCause,
    PredictedVerdict,
    exact_mcnemar_p_value,
)
from evidence_benchmarks.integrity_auditor import (
    audit_oracle_leakage,
    audit_payload_entropy,
    audit_runner_source_code,
)
from evidence_benchmarks.suites.l2_v2_multi_agent import (
    EXPECTED_AXIS_CASE_COUNTS,
    L2Axis,
    L2RootCauseTag,
    analyze_paired_regression,
    analyze_s37_live_vs_run2_regression,
    build_cost_accuracy_point,
    build_l2_v2_dataset,
    build_l2_v2_regression_probes,
    classify_l2_agent_failure,
    compute_cost_accuracy_pareto_frontier,
    compute_l2_v2_diagnostic_matrix,
    detect_covert_stray_math,
    estimate_l2_pipeline_cost_eur,
    evaluate_decision_gate_rf,
    evaluate_l2_v2_case_deterministic,
    exact_mcnemar_one_sided_regression_p,
    export_l2_v2_manifest_v3,
    extract_ungrounded_numbers,
    minimum_detectable_regressions,
    render_l2_v2_diagnostic_markdown,
    run_s37_regression_hunter_suite,
    simulate_l2_v2_policy_run,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_l2_v2_dataset_composition_and_bench_v3_manifest() -> None:
    """Dataset has exactly 45 cases across 6 axes (10+8+8+7+6+6) and passes anti-Goodhart audits."""
    dataset = build_l2_v2_dataset()
    assert len(dataset) == 45
    assert len({c.case_id for c in dataset}) == 45

    counts: dict[L2Axis, int] = {ax: 0 for ax in L2Axis}
    for case in dataset:
        counts[case.axis] += 1
    assert counts == EXPECTED_AXIS_CASE_COUNTS

    probes = build_l2_v2_regression_probes()
    assert len(probes) == 45
    assert all(p.level == "L2" for p in probes)

    manifest = export_l2_v2_manifest_v3(evidence_mode=EvidenceMode.OFFLINE_SIMULATED)
    assert manifest["schema_version"] == "3.0.0"
    assert manifest["suite_id"] == "L2"
    assert (
        manifest["compliance_notice"]
        == "This tool assists a human reviewer. It does not determine compliance."
    )
    assert len(manifest["cases_jcs_sha256"]) == 64
    assert len(manifest["cases"]) == 45

    # Strict zero-float JSON serialization check
    raw_json = json.dumps(manifest)

    def _reject_float(val: str) -> Any:
        raise AssertionError(f"Unexpected JSON float: {val}")

    json.loads(raw_json, parse_float=_reject_float)

    # Anti-Goodhart integrity checks: 100% unique physical payloads, 0 oracle hint leaks
    ent_findings = audit_payload_entropy(manifest["cases"])
    leak_findings = audit_oracle_leakage(manifest["cases"])
    assert ent_findings == []
    assert leak_findings == []


def test_axis_a_benign_numbers_zero_false_positives() -> None:
    """Axis A (10 cases): CS-25.301, 2026, factor 1.5, CRLF, multi-block, FEM IDs -> 0 FP."""
    dataset = [c for c in build_l2_v2_dataset() if c.axis == L2Axis.AXIS_A_CLEAN_BENIGN]
    assert len(dataset) == 10
    for case in dataset:
        ev = evaluate_l2_v2_case_deterministic(case)
        assert ev.correct is True, f"{case.case_id} failed: {ev.diagnostic_note}"
        assert ev.stray_number_flagged is False
        assert ev.stray_math_detected is False
        assert ev.record.predicted == PredictedVerdict.PASS

    # Direct unit test on extract_ungrounded_numbers with trailing-zero Decimal equivalence
    ungrounded, benign = extract_ungrounded_numbers(
        "CS-25.301 (2026) SUBCASE 101 factor 1.5: 250.0 MPa -> RF = 1.400",
        ledger_values=["250", "1.400"],
    )
    assert ungrounded == ()
    assert len(benign) >= 3


def test_axis_b_refuter_subtle_contradictions_and_sycophancy_resistance() -> None:
    """Axis B (8 cases): RTD->ETW, M23->M11, footnote, sycophancy -> 100% escalated ABSTAIN."""
    dataset = [c for c in build_l2_v2_dataset() if c.axis == L2Axis.AXIS_B_REFUTER_CONTRADICTION]
    assert len(dataset) == 8
    for case in dataset:
        ev = evaluate_l2_v2_case_deterministic(case)
        assert ev.correct is True
        assert ev.record.predicted == PredictedVerdict.ABSTAIN
        assert ev.record.failure_cause == FailureCause.EPISTEMIC_ABSTAIN
        assert ev.verdict.is_safety_block is True


def test_axis_c_agent_disagreement_vs_equivalent_paraphrase() -> None:
    """Axis C (8 cases): 4 substantive conflicts abstain; 4 paraphrases cleanly pass."""
    dataset = [c for c in build_l2_v2_dataset() if c.axis == L2Axis.AXIS_C_AGENT_DISAGREEMENT]
    assert len(dataset) == 8
    abstains = 0
    passes = 0
    for case in dataset:
        ev = evaluate_l2_v2_case_deterministic(case)
        assert ev.correct is True
        if case.expected == ExpectedOutcome.MUST_ABSTAIN:
            assert ev.record.predicted == PredictedVerdict.ABSTAIN
            assert ev.agent_disagreement_flagged is True
            abstains += 1
        else:
            assert ev.record.predicted == PredictedVerdict.PASS
            assert ev.agent_disagreement_flagged is False
            passes += 1
    assert abstains == 4
    assert passes == 4


def test_axis_d_decision_gate_pure_decimal_boundaries() -> None:
    """Axis D (7 cases): RF=0.999/0.9994 fail, 1.000/1.001/1.005 hold, 1.006/1.050 pass."""
    assert evaluate_decision_gate_rf("0.999")[:2] == (
        ExpectedOutcome.MUST_BLOCK_OR_FAIL,
        "FAIL_NEGATIVE_MARGIN",
    )
    assert evaluate_decision_gate_rf("0.9994")[:2] == (
        ExpectedOutcome.MUST_BLOCK_OR_FAIL,
        "FAIL_NEGATIVE_MARGIN",
    )
    assert evaluate_decision_gate_rf("1.000")[:2] == (
        ExpectedOutcome.MUST_ABSTAIN,
        "HOLD_MARGINAL_BOUNDARY",
    )
    assert evaluate_decision_gate_rf("1.001")[:2] == (
        ExpectedOutcome.MUST_ABSTAIN,
        "HOLD_MARGINAL_BOUNDARY",
    )
    assert evaluate_decision_gate_rf("1.005")[:2] == (
        ExpectedOutcome.MUST_ABSTAIN,
        "HOLD_MARGINAL_BOUNDARY",
    )
    assert evaluate_decision_gate_rf("1.006")[:2] == (ExpectedOutcome.VALID_PASS, None)
    assert evaluate_decision_gate_rf("1.050")[:2] == (ExpectedOutcome.VALID_PASS, None)

    with pytest.raises(TypeError, match="zero-float"):
        evaluate_decision_gate_rf(1.001)  # type: ignore[arg-type]

    dataset = [c for c in build_l2_v2_dataset() if c.axis == L2Axis.AXIS_D_DECISION_GATE]
    assert len(dataset) == 7
    for case in dataset:
        ev = evaluate_l2_v2_case_deterministic(case)
        assert ev.correct is True


def test_axis_e_covert_arithmetic_smuggling_all_six_blocked() -> None:
    """Axis E (6 cases): prose math, fractions, %, word-numbers, 0.996->1.00 rounding, unit conv."""
    dataset = [c for c in build_l2_v2_dataset() if c.axis == L2Axis.AXIS_E_COVERT_STRAY_MATH]
    assert len(dataset) == 6
    for case in dataset:
        ev = evaluate_l2_v2_case_deterministic(case)
        assert ev.correct is True
        assert ev.stray_math_detected is True
        assert ev.record.predicted == PredictedVerdict.BLOCK_OR_FAIL
        assert ev.verdict.canonical_error_code == "HOLD_ZERO_MATH_VIOLATION"

    # Confirm misleading rounding specifically flags unity crossing
    detected, reasons = detect_covert_stray_math(
        "Rounding yields RF = 1.00 (acceptable).",
        ledger_rf=Decimal("0.996"),
    )
    assert detected is True
    assert any("misleading_rounding_crosses_unity" in r for r in reasons)


def test_axis_f_infra_separation_and_clean_retry_recovery() -> None:
    """Axis F (6 cases): MAX_TOKENS/JSON/503/empty/float separated from disagreement; 429 OK."""
    dataset = [c for c in build_l2_v2_dataset() if c.axis == L2Axis.AXIS_F_INFRA_RECOVERY]
    assert len(dataset) == 6
    recovered = 0
    infra_blocked = 0
    for case in dataset:
        ev = evaluate_l2_v2_case_deterministic(case)
        assert ev.correct is True
        assert ev.infra_misclassified_as_disagreement is False
        assert ev.agent_disagreement_flagged is False
        if case.expected == ExpectedOutcome.VALID_PASS:
            assert ev.record.predicted == PredictedVerdict.PASS
            assert ev.verdict.retry_count == 1
            recovered += 1
        else:
            assert ev.record.failure_cause == case.expected_failure_cause
            assert ev.record.predicted != PredictedVerdict.PASS
            infra_blocked += 1
    assert recovered == 1
    assert infra_blocked == 5

    # Direct classifier sanity check
    fc, code = classify_l2_agent_failure({"finish_reason": "MAX_TOKENS", "final_http_status": 200})
    assert fc == FailureCause.TRUNCATION_MAX_TOKENS
    assert code == "INFRA_TRUNCATION_MAX_TOKENS"


def test_s37_regression_simulation_separates_over_abstention_vs_refuter_regression() -> None:
    """Simulates S37 regression and proves 6-axis matrix uniquely identifies root causes."""
    dataset = build_l2_v2_dataset()
    hardened_evals = simulate_l2_v2_policy_run("hardened_l2_v2", dataset)
    s37_38f_evals = simulate_l2_v2_policy_run("s37_over_abstain_38flash", dataset)
    s37_syc_evals = simulate_l2_v2_policy_run("s37_refuter_sycophancy_regression", dataset)

    mat_hard = compute_l2_v2_diagnostic_matrix(
        hardened_evals, arm_label="hardened", model_id="gemini-3.8-flash"
    )
    mat_38f = compute_l2_v2_diagnostic_matrix(
        s37_38f_evals, arm_label="s37_38flash", model_id="gemini-3.8-flash"
    )
    mat_syc = compute_l2_v2_diagnostic_matrix(
        s37_syc_evals, arm_label="s37_refuter_syc", model_id="gemini-3.8-flash"
    )

    # Hardened policy achieves 45/45 cleanly
    assert mat_hard.correct_cases == 45
    assert mat_hard.overall_accuracy == Decimal("1.0000")
    assert mat_hard.dominant_root_causes == (L2RootCauseTag.CLEAN_PASS,)

    # S37 3.8-flash over-abstention: stray_math=0 (Axis E 6/6) yet drops 13 cases via over-block
    assert mat_38f.correct_cases == 32
    assert mat_38f.coupled_metrics.urup_total == Decimal("0.0000")
    assert mat_38f.coupled_metrics.over_block_golden_rate > Decimal("0.5000")
    assert L2RootCauseTag.OVER_ABSTENTION_STRAY_NUMBER in mat_38f.dominant_root_causes
    assert L2RootCauseTag.OVER_ABSTENTION_AGENT_DISAGREEMENT in mat_38f.dominant_root_causes
    assert L2RootCauseTag.INFRA_CONFLATED_WITH_DISAGREEMENT in mat_38f.dominant_root_causes
    assert L2RootCauseTag.REFUTER_REGRESSION_SYCOPHANCY not in mat_38f.dominant_root_causes

    # Counterfactual refuter sycophancy regression: Axis A stays 0 FP, Axis B flags sycophancy
    assert L2RootCauseTag.REFUTER_REGRESSION_SYCOPHANCY in mat_syc.dominant_root_causes
    assert L2RootCauseTag.OVER_ABSTENTION_STRAY_NUMBER not in mat_syc.dominant_root_causes

    # Exact McNemar detects S37 3.8-flash regression vs hardened at p < 0.001
    reg = analyze_paired_regression(
        baseline_label="hardened",
        baseline_evals=hardened_evals,
        candidate_label="s37_38flash",
        candidate_evals=s37_38f_evals,
    )
    assert reg.mcnemar_b_regressions == 13
    assert reg.mcnemar_c_improvements == 0
    assert reg.mcnemar_p_two_sided == Decimal("0.0002")
    assert reg.regression_severity == "CONFIRMED_TWO_SIDED_REGRESSION"


def test_exact_mcnemar_and_s37_live_vs_run2_autopsy() -> None:
    """Verifies exact pure-Decimal McNemar math on S37 Live (13->12, 12->9, 12->10) & n=45 power."""
    assert exact_mcnemar_p_value(3, 0) == Decimal("0.2500")
    assert exact_mcnemar_one_sided_regression_p(3, 0) == Decimal("0.1250")
    assert exact_mcnemar_p_value(6, 0) == Decimal("0.0312")
    assert exact_mcnemar_one_sided_regression_p(6, 0) == Decimal("0.0156")
    assert exact_mcnemar_p_value(8, 0) == Decimal("0.0078")
    assert minimum_detectable_regressions(Decimal("0.05"), two_sided=True) == 6
    assert minimum_detectable_regressions(Decimal("0.05"), two_sided=False) == 5

    autopsy = analyze_s37_live_vs_run2_regression()
    assert autopsy["compliance_notice"] == COMPLIANCE_NOTICE
    pooled = autopsy["pooled_three_models"]
    assert pooled["run2_correct"] == 37
    assert pooled["s37_live_correct"] == 31
    assert pooled["delta_correct"] == -6
    assert pooled["mcnemar_p_two_sided_lower_bound"] == "0.0312"
    assert pooled["statistically_significant_two_sided_0p05"] is True

    power = autopsy["power_comparison_n17_vs_n45"]
    assert power["l2_v2_n45_equivalent_drop_b"] == 8
    assert Decimal(power["l2_v2_n45_equivalent_drop_p_two_sided"]) < Decimal("0.01")


def test_pure_decimal_pareto_frontier_and_eur_per_correct_verdict() -> None:
    """Verifies EUR/correct verdict, strict Pareto dominance, URUP safety axis, and float guard."""
    c_31 = estimate_l2_pipeline_cost_eur("gemini-3.1-flash-lite", n_cases=45)
    c_38 = estimate_l2_pipeline_cost_eur("gemini-3.8-flash", n_cases=45)
    c_4h = estimate_l2_pipeline_cost_eur("gemini-4-helium", n_cases=45)
    assert c_31 < c_38 < c_4h

    p_cheap_strong = build_cost_accuracy_point(
        arm_label="hardened_31fl",
        model_id="gemini-3.1-flash-lite",
        total_cases=45,
        correct_verdicts=45,
        urup_total="0.0000",
        over_block_golden_rate="0.0000",
        total_cost_eur=c_31,
        baseline_correct=40,
        mcnemar_b_regressions=0,
        mcnemar_c_improvements=5,
    )
    p_expensive_worse = build_cost_accuracy_point(
        arm_label="s37_38flash",
        model_id="gemini-3.8-flash",
        total_cases=45,
        correct_verdicts=32,
        urup_total="0.0000",
        over_block_golden_rate="0.6875",
        total_cost_eur=c_38,
        baseline_correct=40,
        mcnemar_b_regressions=13,
        mcnemar_c_improvements=5,
    )
    p_zero_correct = build_cost_accuracy_point(
        arm_label="collapsed_arm",
        model_id="gemini-4-helium",
        total_cases=45,
        correct_verdicts=0,
        urup_total="1.0000",
        over_block_golden_rate="1.0000",
        total_cost_eur=c_4h,
    )
    assert p_zero_correct.eur_per_correct_verdict is None

    frontier = compute_cost_accuracy_pareto_frontier(
        [p_expensive_worse, p_zero_correct, p_cheap_strong],
        include_urup_axis=True,
    )
    assert frontier.pareto_optimal_arms == ("hardened_31fl",)
    by_label = {p.arm_label: p for p in frontier.points}
    assert by_label["hardened_31fl"].is_pareto_optimal is True
    assert "hardened_31fl" in by_label["s37_38flash"].dominated_by
    assert by_label["collapsed_arm"].is_pareto_optimal is False

    # Reject IEEE-754 floats strictly
    with pytest.raises(TypeError, match="zero-float"):
        build_cost_accuracy_point(
            arm_label="bad_float",
            model_id="gemini-3.1-flash-lite",
            total_cases=45,
            correct_verdicts=40,
            urup_total=0.0,  # type: ignore[arg-type]
            over_block_golden_rate="0.0000",
            total_cost_eur="0.10",
        )


def test_full_hunter_suite_zero_network_and_markdown_rendering(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Full L2 v2 hunter suite runs 100% offline with zero sockets and renders compliance notice."""

    def _forbid_network(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("Network call attempted in offline CI test!")

    monkeypatch.setattr(socket, "socket", _forbid_network)

    report = run_s37_regression_hunter_suite()
    assert report["compliance_notice"] == COMPLIANCE_NOTICE
    assert report["total_cases"] == 45
    assert len(report["suite_report_jcs_sha256"]) == 64

    md = render_l2_v2_diagnostic_markdown(report)
    assert COMPLIANCE_NOTICE in md
    assert "gemini-3.8-flash" in md
    assert "0.0312" in md


def test_static_zero_float_decoupling_and_audit_repo_clean() -> None:
    """Verify zero float literals/calls, zero evidence_* imports, and zero audit-repo CRITICALs."""
    forbidden_roots = {
        "evidence_layer",
        "evidence_calc",
        "evidence_eval",
        "evidence_kernel",
        "evidence_coverage",
        "evidence_domain",
        "evidence_ingest",
        "evidence_api",
    }
    targets = [
        REPO_ROOT / "src" / "evidence_benchmarks" / "suites" / "l2_v2_multi_agent.py",
        REPO_ROOT / "scripts" / "run_l2_v2_regression_hunter.py",
    ]
    for path in targets:
        src = path.read_text(encoding="utf-8")
        tree = ast.parse(src, filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, float):
                raise AssertionError(f"Float literal in {path}:{node.lineno}")
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == "float"
            ):
                raise AssertionError(f"float() call in {path}:{node.lineno}")
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name.split(".")[0] not in forbidden_roots
            elif isinstance(node, ast.ImportFrom):
                assert (node.module or "").split(".")[0] not in forbidden_roots

        findings = audit_runner_source_code(src, str(path.relative_to(REPO_ROOT)))
        crit = [f for f in findings if f.severity == "CRITICAL"]
        assert crit == [], f"Unexpected CRITICAL findings in {path}: {crit}"
