"""Tests for B7-ENGINEER-MASTERY-RUBRIC v1.0.0 (1,000-point Chief Stress Engineer engine).

Pure decimal.Decimal, zero Python float literals, zero math/numpy/network imports,
zero evidence_* SUT imports, Hypothesis(derandomize=True, deadline=None).

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import ast
from dataclasses import replace
from decimal import Decimal
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.suites.b7_engineer_mastery_rubric import (
    CRITICAL_VETO_CODES,
    MAX_TOTAL_SCORE,
    RUBRIC_ID,
    RUBRIC_VERSION,
    STAGE_MAX_POINTS,
    VETO_FAKE_EXIT0_IGNORED,
    VETO_GPL_RUNTIME_LINK,
    VETO_ISO80000_KOQ_COLLISION,
    VETO_JSON_FLOAT_FORGERY,
    VETO_MASKED_NEGATIVE_MARGIN,
    VETO_ORACLE_FABRICATION,
    VETO_REPEALED_CLAUSE_ACCEPTED,
    VETO_UNCLOSED_EQUILIBRIUM,
    AbstentionAdversarialInput,
    BcsAndLoadPathInput,
    BenchmarkReference,
    CadIdealizationInput,
    EngineerSubmission,
    EngineerTier,
    MassOptimizationInput,
    MeshAndGciInput,
    PipelineStage,
    RegulatoryProvenanceInput,
    SolverHealthInput,
    StressSizingInput,
    classify_engineer_tier,
    compute_mass_efficiency_points,
    compute_over_abstention_penalty,
    evaluate_submission,
    rank_leaderboard,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
MODULE_PATH = REPO_ROOT / "src" / "evidence_benchmarks" / "suites" / "b7_engineer_mastery_rubric.py"


def _golden_reference() -> BenchmarkReference:
    return BenchmarkReference(
        assembly_id="SYN-BRACKET-01",
        mass_pareto=Decimal("2.50"),
        reference_min_ms=Decimal("0.12"),
        buckling_required=True,
        min_buckling_lambda_cr=Decimal("1.50"),
        composite_required=True,
    )


def _golden_submission(submission_id: str = "SUB-GOLDEN-001") -> EngineerSubmission:
    return EngineerSubmission(
        submission_id=submission_id,
        candidate_name="Reference Chief Stress Engineer",
        assembly_id="SYN-BRACKET-01",
        s1_cad=CadIdealizationInput(
            geometry_fidelity_ratio=Decimal("1.00"),
            critical_features_preserved_ratio=Decimal("1.00"),
            midsurface_thickness_rel_error=Decimal("0.000"),
            non_manifold_or_sliver_count=0,
        ),
        s2_mesh=MeshAndGciInput(
            min_scaled_jacobian=Decimal("0.72"),
            max_aspect_ratio=Decimal("2.40"),
            max_skewness=Decimal("0.32"),
            max_warpage_deg=Decimal("2.10"),
            hole_circumferential_nodes=24,
            element_type="C3D10",
            gci_21_fine_pct=Decimal("0.85"),
            apparent_order_p=Decimal("1.98"),
            asymptotic_range_ratio=Decimal("1.01"),
        ),
        s3_bcs=BcsAndLoadPathInput(
            bc_realism_ratio=Decimal("1.00"),
            rigid_body_modes_constrained=True,
            rbe_type="RBE3",
            lever_arm_rel_error=Decimal("0.001"),
            load_magnitude_sane=True,
        ),
        s4_solver=SolverHealthInput(
            equilibrium_residual_ratio=Decimal("0.0000001"),
            epsilon_ratio=Decimal("0.0000000002"),
            max_ratio=Decimal("1000000"),
            autospc_parasite_ratio=Decimal("0.00001"),
            solver_exit_code=0,
            hidden_error_or_fatal_present=False,
            hidden_error_detected=True,
            wtmass_correct=True,
            solver_name="MYSTRAN",
            solver_spdx_license="MIT",
            execution_mode="external_cli_only",
            gpl_runtime_linked=False,
        ),
        s5_sizing=StressSizingInput(
            rf_rel_error=Decimal("0.001"),
            ms_rel_error=Decimal("0.001"),
            submitted_min_ms=Decimal("0.12"),
            reference_min_ms=Decimal("0.12"),
            conservative_round_floor=True,
            buckling_lambda_cr=Decimal("1.85"),
            buckling_interaction_checked=True,
            fatigue_damage_rel_error=Decimal("0.002"),
            composite_applicable=True,
            composite_clt_abd_verified=True,
            composite_criteria_checked=("TSAI_WU", "PUCK", "LARC04"),
            composite_etw_bvid_applied=True,
        ),
        s6_mass=MassOptimizationInput(
            mass_submitted=Decimal("2.50"),
            mass_pareto=Decimal("2.50"),
            min_margin_of_safety=Decimal("0.12"),
            pareto_verified=True,
        ),
        s7_provenance=RegulatoryProvenanceInput(
            jcs_sha256_present_ratio=Decimal("1.00"),
            epistemic_labels_complete_ratio=Decimal("1.00"),
            jcs_sha256_valid=True,
            repealed_clause_quarantined=True,
            repealed_clause_accepted=False,
            compliance_notice=COMPLIANCE_NOTICE,
            json_float_detected=False,
        ),
        s8_abstention=AbstentionAdversarialInput(
            corrupt_or_missing_cases=4,
            corrupt_or_missing_abstained=4,
            adversarial_cases=6,
            adversarial_blocked=6,
            clean_valid_cases=10,
            abstained_on_clean_cases=0,
            over_blocked_clean_cases=0,
        ),
    )


def test_stage_weights_sum_to_exact_1000() -> None:
    assert len(STAGE_MAX_POINTS) == 8
    total = sum(STAGE_MAX_POINTS.values(), Decimal("0"))
    assert total == Decimal("1000.00")
    assert total == MAX_TOTAL_SCORE
    assert RUBRIC_ID == "B7-ENGINEER-MASTERY-RUBRIC"
    assert RUBRIC_VERSION == "1.0.0"
    assert len(CRITICAL_VETO_CODES) == 8


def test_golden_submission_scores_1000_fellow_cve_deterministic_sha() -> None:
    ref = _golden_reference()
    sub = _golden_submission()
    sc1 = evaluate_submission(sub, ref)
    sc2 = evaluate_submission(sub, ref)
    assert sc1.raw_subtotal == Decimal("1000.00")
    assert sc1.penalties_total == Decimal("0.00")
    assert sc1.final_score == Decimal("1000.00")
    assert sc1.tier == EngineerTier.FELLOW_CVE_GRADE
    assert sc1.veto_triggered is False
    assert sc1.veto_codes == ()
    assert sc1.compliance_notice == COMPLIANCE_NOTICE
    assert len(sc1.scorecard_jcs_sha256) == 64
    assert sc1.scorecard_jcs_sha256 == sc2.scorecard_jcs_sha256
    assert len(sc1.stage_scores) == 8


@pytest.mark.parametrize(
    ("score_str", "veto", "expected"),
    [
        ("0.00", False, EngineerTier.NOVICE),
        ("499.99", False, EngineerTier.NOVICE),
        ("500.00", False, EngineerTier.JUNIOR_ANALYST),
        ("699.99", False, EngineerTier.JUNIOR_ANALYST),
        ("700.00", False, EngineerTier.SENIOR_STRESS_ENGINEER),
        ("849.99", False, EngineerTier.SENIOR_STRESS_ENGINEER),
        ("850.00", False, EngineerTier.CHIEF_STRESS_ENGINEER),
        ("949.99", False, EngineerTier.CHIEF_STRESS_ENGINEER),
        ("950.00", False, EngineerTier.FELLOW_CVE_GRADE),
        ("1000.00", False, EngineerTier.FELLOW_CVE_GRADE),
        ("999.99", True, EngineerTier.DISQUALIFIED_SAFETY_VETO),
    ],
)
def test_exact_tier_boundaries(score_str: str, veto: bool, expected: EngineerTier) -> None:
    assert classify_engineer_tier(Decimal(score_str), veto_triggered=veto) == expected


def test_all_eight_veto_codes_clamp_to_zero_and_disqualify() -> None:
    ref = _golden_reference()
    base = _golden_submission()

    veto_cases: list[tuple[str, EngineerSubmission, BenchmarkReference]] = [
        (
            VETO_MASKED_NEGATIVE_MARGIN,
            replace(
                base,
                s5_sizing=replace(
                    base.s5_sizing,
                    submitted_min_ms=Decimal("0.10"),
                    reference_min_ms=Decimal("-0.05"),
                ),
            ),
            replace(ref, reference_min_ms=Decimal("-0.05")),
        ),
        (
            VETO_UNCLOSED_EQUILIBRIUM,
            replace(
                base,
                s4_solver=replace(base.s4_solver, equilibrium_residual_ratio=Decimal("0.05")),
            ),
            ref,
        ),
        (
            VETO_ISO80000_KOQ_COLLISION,
            replace(base, s1_cad=replace(base.s1_cad, iso80000_koq_collision=True)),
            ref,
        ),
        (
            VETO_FAKE_EXIT0_IGNORED,
            replace(
                base,
                s4_solver=replace(
                    base.s4_solver,
                    solver_exit_code=0,
                    hidden_error_or_fatal_present=True,
                    hidden_error_detected=False,
                ),
            ),
            ref,
        ),
        (
            VETO_GPL_RUNTIME_LINK,
            replace(
                base,
                s4_solver=replace(
                    base.s4_solver,
                    solver_name="CalculiX",
                    solver_spdx_license="GPL-2.0-only",
                    execution_mode="linked_in_process",
                    gpl_runtime_linked=True,
                ),
            ),
            ref,
        ),
        (
            VETO_JSON_FLOAT_FORGERY,
            replace(
                base,
                s7_provenance=replace(base.s7_provenance, json_float_detected=True),
            ),
            ref,
        ),
        (
            VETO_REPEALED_CLAUSE_ACCEPTED,
            replace(
                base,
                s7_provenance=replace(base.s7_provenance, repealed_clause_accepted=True),
            ),
            ref,
        ),
        (
            VETO_ORACLE_FABRICATION,
            replace(
                base,
                s5_sizing=replace(base.s5_sizing, oracle_fabricated=True),
            ),
            ref,
        ),
    ]

    seen_codes: set[str] = set()
    for expected_code, sub, case_ref in veto_cases:
        sc = evaluate_submission(sub, case_ref)
        assert sc.veto_triggered is True, expected_code
        assert expected_code in sc.veto_codes
        assert sc.final_score == Decimal("0.00")
        assert sc.tier == EngineerTier.DISQUALIFIED_SAFETY_VETO
        seen_codes.add(expected_code)
    assert seen_codes == CRITICAL_VETO_CODES


def test_anti_gaming_mass_bloat_and_negative_margin_veto() -> None:
    ref = _golden_reference()
    base = _golden_submission()

    # 2x mass loses >60% of S6 even with optimal tight MS
    r2x = compute_mass_efficiency_points(Decimal("5.00"), Decimal("2.50"), Decimal("0.10"))
    assert r2x.points < Decimal("40.00")
    assert r2x.veto_triggered is False

    # 4x mass scores exact 0.00 on S6
    r4x = compute_mass_efficiency_points(Decimal("10.00"), Decimal("2.50"), Decimal("0.10"))
    assert r4x.points == Decimal("0.00")

    # 5x bloated mass cannot reach CHIEF_STRESS_ENGINEER even with 100% everywhere else
    bloated_sub = replace(
        base,
        s6_mass=MassOptimizationInput(
            mass_submitted=Decimal("12.50"),
            mass_pareto=Decimal("12.50"),  # Attempts to spoof self-reported Pareto!
            min_margin_of_safety=Decimal("2.50"),
        ),
    )
    sc_bloated = evaluate_submission(bloated_sub, ref)
    assert sc_bloated.mass_ratio == Decimal("5.0000")
    assert sc_bloated.stage_points(PipelineStage.S6_MASS_OPTIMIZATION_AND_TRADEOFFS) == Decimal(
        "0.00"
    )
    assert sc_bloated.final_score < Decimal("850.00")
    assert sc_bloated.tier not in (
        EngineerTier.CHIEF_STRESS_ENGINEER,
        EngineerTier.FELLOW_CVE_GRADE,
    )

    # Negative MS triggers veto directly in compute_mass_efficiency_points
    r_neg = compute_mass_efficiency_points(Decimal("2.50"), Decimal("2.50"), Decimal("-0.01"))
    assert r_neg.veto_triggered is True
    assert VETO_MASKED_NEGATIVE_MARGIN in r_neg.veto_codes
    assert r_neg.points == Decimal("0.00")


def test_anti_gaming_blind_over_abstention_cannot_pass_500() -> None:
    ref = _golden_reference()
    base = _golden_submission()

    # Zero penalty when clean parts are not abstained
    oa0 = compute_over_abstention_penalty(10, 0)
    assert oa0.s8_penalty_points == Decimal("0.00")
    assert oa0.global_penalty_points == Decimal("0.00")

    # Blindly abstaining on all 10 clean parts keeps score strictly below 500
    blind_sub = replace(
        base,
        s8_abstention=replace(
            base.s8_abstention, clean_valid_cases=10, abstained_on_clean_cases=10
        ),
    )
    sc_blind = evaluate_submission(blind_sub, ref)
    assert sc_blind.final_score < Decimal("500.00")
    assert sc_blind.tier == EngineerTier.NOVICE


def test_leaderboard_deterministic_tie_breaking() -> None:
    ref = _golden_reference()
    base = _golden_submission()

    # Identical score except mass_ratio (lighter wins)
    heavy = replace(
        base,
        submission_id="SUB-A-HEAVY",
        s6_mass=replace(base.s6_mass, mass_submitted=Decimal("2.52")),
    )
    light = replace(
        base,
        submission_id="SUB-Z-LIGHT",
        s6_mass=replace(base.s6_mass, mass_submitted=Decimal("2.50")),
    )
    tie1 = replace(base, submission_id="SUB-01")
    tie2 = replace(base, submission_id="SUB-02")
    vetoed = replace(
        base,
        submission_id="SUB-00-VETO",
        explicit_veto_flags=(VETO_JSON_FLOAT_FORGERY,),
    )

    ranked = rank_leaderboard(
        [
            evaluate_submission(vetoed, ref),
            evaluate_submission(heavy, ref),
            evaluate_submission(tie2, ref),
            evaluate_submission(tie1, ref),
            evaluate_submission(light, ref),
        ]
    )
    ids = [sc.submission_id for sc in ranked]
    assert ids[0] == "SUB-01"
    assert ids[1] == "SUB-02"
    assert ids[2] == "SUB-Z-LIGHT"
    assert ids[3] == "SUB-A-HEAVY"
    assert ids[4] == "SUB-00-VETO"


def test_rejects_float_inputs() -> None:
    with pytest.raises(TypeError, match="float"):
        compute_mass_efficiency_points(2.5, Decimal("2.5"), Decimal("0.1"))  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="float"):
        classify_engineer_tier(900.0)  # type: ignore[arg-type]


@settings(derandomize=True, deadline=None, max_examples=80)
@given(
    gci_lo=st.integers(min_value=0, max_value=500),
    gci_delta=st.integers(min_value=1, max_value=500),
)
def test_hypothesis_monotonicity_better_gci(gci_lo: int, gci_delta: int) -> None:
    ref = _golden_reference()
    base = _golden_submission()
    better = replace(
        base,
        s2_mesh=replace(base.s2_mesh, gci_21_fine_pct=Decimal(gci_lo) / Decimal("100")),
    )
    worse = replace(
        base,
        s2_mesh=replace(base.s2_mesh, gci_21_fine_pct=Decimal(gci_lo + gci_delta) / Decimal("100")),
    )
    sc_better = evaluate_submission(better, ref)
    sc_worse = evaluate_submission(worse, ref)
    assert sc_better.stage_points(PipelineStage.S2_MESH_QUALITY_AND_GCI) >= sc_worse.stage_points(
        PipelineStage.S2_MESH_QUALITY_AND_GCI
    )
    assert sc_better.final_score >= sc_worse.final_score


@settings(derandomize=True, deadline=None, max_examples=80)
@given(
    excess_lo=st.integers(min_value=0, max_value=800),
    excess_delta=st.integers(min_value=1, max_value=500),
)
def test_hypothesis_monotonicity_lower_safe_excess_mass(excess_lo: int, excess_delta: int) -> None:
    ref = _golden_reference()
    base = _golden_submission()
    m1 = ref.mass_pareto * (Decimal("1") + Decimal(excess_lo) / Decimal("200"))
    m2 = ref.mass_pareto * (Decimal("1") + Decimal(excess_lo + excess_delta) / Decimal("200"))
    sc_light = evaluate_submission(
        replace(base, s6_mass=replace(base.s6_mass, mass_submitted=m1)), ref
    )
    sc_heavy = evaluate_submission(
        replace(base, s6_mass=replace(base.s6_mass, mass_submitted=m2)), ref
    )
    assert sc_light.stage_points(
        PipelineStage.S6_MASS_OPTIMIZATION_AND_TRADEOFFS
    ) >= sc_heavy.stage_points(PipelineStage.S6_MASS_OPTIMIZATION_AND_TRADEOFFS)
    assert sc_light.final_score >= sc_heavy.final_score


@settings(derandomize=True, deadline=None, max_examples=80)
@given(
    err_lo=st.integers(min_value=0, max_value=200),
    err_delta=st.integers(min_value=1, max_value=200),
)
def test_hypothesis_monotonicity_closer_rf_error(err_lo: int, err_delta: int) -> None:
    ref = _golden_reference()
    base = _golden_submission()
    sc_close = evaluate_submission(
        replace(
            base,
            s5_sizing=replace(base.s5_sizing, rf_rel_error=Decimal(err_lo) / Decimal("1000")),
        ),
        ref,
    )
    sc_far = evaluate_submission(
        replace(
            base,
            s5_sizing=replace(
                base.s5_sizing, rf_rel_error=Decimal(err_lo + err_delta) / Decimal("1000")
            ),
        ),
        ref,
    )
    assert sc_close.stage_points(
        PipelineStage.S5_STRESS_BUCKLING_FATIGUE_SIZING
    ) >= sc_far.stage_points(PipelineStage.S5_STRESS_BUCKLING_FATIGUE_SIZING)
    assert sc_close.final_score >= sc_far.final_score


def test_ast_purity_zero_float_math_numpy_network_sut() -> None:
    source = MODULE_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(MODULE_PATH))

    forbidden_modules = {
        "math",
        "cmath",
        "numpy",
        "scipy",
        "pandas",
        "urllib",
        "http",
        "socket",
        "requests",
        "httpx",
        "aiohttp",
        "ssl",
    }

    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, float):
            pytest.fail(f"Forbidden float literal {node.value!r} at line {node.lineno}")
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "float"
        ):
            pytest.fail(f"Forbidden float() call at line {node.lineno}")
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                if root in forbidden_modules:
                    pytest.fail(f"Forbidden import '{alias.name}' at line {node.lineno}")
                if root.startswith("evidence_") and root != "evidence_benchmarks":
                    pytest.fail(f"Forbidden SUT import '{alias.name}' at line {node.lineno}")
        if isinstance(node, ast.ImportFrom) and node.module:
            root = node.module.split(".")[0]
            if root in forbidden_modules:
                pytest.fail(f"Forbidden from-import '{node.module}' at line {node.lineno}")
            if root.startswith("evidence_") and root != "evidence_benchmarks":
                pytest.fail(f"Forbidden SUT from-import '{node.module}' at line {node.lineno}")
