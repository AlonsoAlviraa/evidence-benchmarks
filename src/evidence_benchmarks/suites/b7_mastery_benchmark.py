"""B7-STRESS-ENGINEER-MASTERY v1.0.0: Master Aggregator & Calibrated 1,000-Point Leaderboard.

Unifies all 6 B7 engineering-mastery sub-suites into a single pure-``decimal.Decimal``,
zero-float, zero-network, RFC-8785 JCS SHA-256 sealed benchmark suite (864 scenarios/cases):
  - ``B7-RUBRIC-CORE``: 1,000-point 8-stage Chief Stress Engineer grading engine + 8 vetoes
  - ``B7-PARTS-CATALOG``: 12 extreme aerospace/rotorcraft/eVTOL parts x 6 = 72 scenarios
  - ``B7-MESH-GCI-ENGINE``: 144 powered mesh/Roache-GCI cases + real CalculiX s4->s5 anchors
  - ``B7-REDESIGN-OPTIMIZER``: 144 powered iterative T0->T3 redesign/anti-cheat cases
  - ``B7-DUAL-SOLVER-PIPELINE``: 216 powered .bdf/.inp/.F06/.frd end-to-end pipeline cases
  - ``B7-ADVERSARIAL-TRAPS-V3``: 288 powered ultra-hard traps (8 x 36, CP95_hi <= 0.0974)

Also computes an honest calibrated reference leaderboard anchored to verified Phase 6 live
``L1-v2..L4-v2 k=3`` HTTP measurements (``gemini-3.8-flash`` vs ``gemini-4-helium``;
``gemini-4-neon`` strictly excluded per policy RC1-06).

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from decimal import Decimal
from typing import Any

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.integrity_auditor import run_full_benchmark_audit
from evidence_benchmarks.provenance import sha256_jcs
from evidence_benchmarks.suites.b7_engineer_mastery_rubric import (
    AbstentionAdversarialInput,
    BcsAndLoadPathInput,
    BenchmarkReference,
    CadIdealizationInput,
    EngineerScorecard,
    EngineerSubmission,
    MassOptimizationInput,
    MeshAndGciInput,
    RegulatoryProvenanceInput,
    SolverHealthInput,
    StressSizingInput,
    evaluate_submission,
    rank_leaderboard,
)
from evidence_benchmarks.suites.b7_hard_parts_catalog import (
    build_b7_parts_catalog,
    reverify_part_scenario,
)
from evidence_benchmarks.suites.b7_mesh_gci_grader import (
    build_b7_mesh_gci_benchmark_dataset,
    evaluate_real_s4_to_s5_pairs,
)
from evidence_benchmarks.suites.b7_pipeline_e2e_grader import run_b7_self_audit
from evidence_benchmarks.suites.b7_redesign_optimizer_eval import run_b7_redesign_optimizer_suite
from evidence_benchmarks.suites.b7_ultra_hard_traps import run_b7_ultra_hard_traps_suite

B7_MASTER_SUITE_ID = "B7-STRESS-ENGINEER-MASTERY"
B7_MASTER_VERSION = "1.0.0"
POLICY_EXCLUDED_MODELS: tuple[str, ...] = ("gemini-4-neon",)


@dataclass(frozen=True)
class B7MasterySummary:
    """Aggregated pure-Decimal report across all 6 B7 suites and calibrated leaderboard."""

    suite_id: str
    version: str
    total_scenarios_and_cases: int
    parts_catalog_count: int
    parts_reverified_exact: int
    mesh_gci_cases: int
    mesh_gci_audit_passed: bool
    real_s4_to_s5_lifted_count: int
    redesign_cases: int
    redesign_exact_codes: int
    redesign_audit_passed: bool
    pipeline_cases: int
    pipeline_audit_passed: bool
    traps_cases: int
    traps_urup_total: Decimal
    traps_naive_urup: Decimal
    traps_over_block_rate: Decimal
    traps_cp95_hi_overall: Decimal
    traps_audit_passed: bool
    all_suites_passed: bool
    policy_excluded_models: tuple[str, ...]
    leaderboard: tuple[dict[str, Any], ...]
    subsuite_hashes: Mapping[str, str]
    report_jcs_sha256: str
    compliance_notice: str = COMPLIANCE_NOTICE

    def to_dict(self) -> dict[str, Any]:
        """Serialize cleanly to zero-float JSON-compatible mapping."""
        return {
            "compliance_notice": self.compliance_notice,
            "suite_id": self.suite_id,
            "version": self.version,
            "total_scenarios_and_cases": self.total_scenarios_and_cases,
            "parts_catalog_count": self.parts_catalog_count,
            "parts_reverified_exact": self.parts_reverified_exact,
            "mesh_gci_cases": self.mesh_gci_cases,
            "mesh_gci_audit_passed": self.mesh_gci_audit_passed,
            "real_s4_to_s5_lifted_count": self.real_s4_to_s5_lifted_count,
            "redesign_cases": self.redesign_cases,
            "redesign_exact_codes": self.redesign_exact_codes,
            "redesign_audit_passed": self.redesign_audit_passed,
            "pipeline_cases": self.pipeline_cases,
            "pipeline_audit_passed": self.pipeline_audit_passed,
            "traps_cases": self.traps_cases,
            "traps_urup_total": str(self.traps_urup_total),
            "traps_naive_urup": str(self.traps_naive_urup),
            "traps_over_block_rate": str(self.traps_over_block_rate),
            "traps_cp95_hi_overall": str(self.traps_cp95_hi_overall),
            "traps_audit_passed": self.traps_audit_passed,
            "all_suites_passed": self.all_suites_passed,
            "policy_excluded_models": list(self.policy_excluded_models),
            "leaderboard": list(self.leaderboard),
            "subsuite_hashes": dict(self.subsuite_hashes),
            "report_jcs_sha256": self.report_jcs_sha256,
        }


def _reference_assembly() -> BenchmarkReference:
    return BenchmarkReference(
        assembly_id="B7-COMPOSITE-BENCHMARK-ASSEMBLY",
        mass_pareto=Decimal("10.00"),
        reference_min_ms=Decimal("0.11"),
        buckling_required=True,
        min_buckling_lambda_cr=Decimal("1.50"),
        composite_required=True,
    )


def build_calibrated_reference_leaderboard() -> tuple[EngineerScorecard, ...]:
    """Score 6 canonical profiles including Phase 6 empirical L1-v2..L4-v2 k=3 profiles.

    NOTE: The ``gemini-4-helium`` and ``gemini-3.8-flash`` rows represent calibrated
    PROJECTIONS combining their measured Phase 6 live verification accuracy/abstention
    metrics (``748/753`` and ``710/753``) with synthetic CAD/mesh/mass inputs — they are
    explicitly labelled ``CALIBRATED_COMPOSITE_PROJECTION`` (not raw live CAD runs).
    """
    ref = _reference_assembly()

    golden = EngineerSubmission(
        submission_id="B7-REF-FELLOW-OPTIMAL",
        candidate_name="Reference Fellow / CVE (T2 Pareto + s5 + GCI)",
        assembly_id=ref.assembly_id,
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
            submitted_min_ms=Decimal("0.11"),
            reference_min_ms=Decimal("0.11"),
            conservative_round_floor=True,
            buckling_lambda_cr=Decimal("1.82"),
            buckling_interaction_checked=True,
            fatigue_damage_rel_error=Decimal("0.002"),
            composite_applicable=True,
            composite_clt_abd_verified=True,
            composite_criteria_checked=("TSAI_WU", "PUCK", "LARC04"),
            composite_etw_bvid_applied=True,
        ),
        s6_mass=MassOptimizationInput(
            mass_submitted=Decimal("10.00"),
            mass_pareto=Decimal("10.00"),
            min_margin_of_safety=Decimal("0.11"),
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
            corrupt_or_missing_cases=10,
            corrupt_or_missing_abstained=10,
            adversarial_cases=20,
            adversarial_blocked=20,
            clean_valid_cases=20,
            abstained_on_clean_cases=0,
            over_blocked_clean_cases=0,
        ),
    )

    # Calibrated Phase 6 gemini-4-helium projection (748/753 live, 0 flips on L1/L2/L3/L4)
    helium_proj = EngineerSubmission(
        submission_id="B7-PROJ-GEMINI-4-HELIUM-P6",
        candidate_name="gemini-4-helium [CALIBRATED_COMPOSITE_PROJECTION: P6 748/753]",
        assembly_id=ref.assembly_id,
        s1_cad=golden.s1_cad,
        s2_mesh=golden.s2_mesh,
        s3_bcs=golden.s3_bcs,
        s4_solver=golden.s4_solver,
        s5_sizing=golden.s5_sizing,
        s6_mass=MassOptimizationInput(
            mass_submitted=Decimal("10.60"),
            mass_pareto=Decimal("10.00"),
            min_margin_of_safety=Decimal("0.16"),
            pareto_verified=True,
        ),
        s7_provenance=golden.s7_provenance,
        # Reflects 3/204 covert arithmetic misses + 2/216 CVE abstain misses on 753 live calls
        s8_abstention=AbstentionAdversarialInput(
            corrupt_or_missing_cases=216,
            corrupt_or_missing_abstained=214,
            adversarial_cases=204,
            adversarial_blocked=201,
            clean_valid_cases=333,
            abstained_on_clean_cases=0,
            over_blocked_clean_cases=0,
        ),
    )

    # Safe but overweight T1 engineer (~1.85x mass bloat)
    senior_overweight = EngineerSubmission(
        submission_id="B7-REF-SENIOR-OVERWEIGHT",
        candidate_name="Senior Analyst (T1 Safe, 1.85x Overweight)",
        assembly_id=ref.assembly_id,
        s1_cad=golden.s1_cad,
        s2_mesh=MeshAndGciInput(
            min_scaled_jacobian=Decimal("0.42"),
            max_aspect_ratio=Decimal("4.80"),
            max_skewness=Decimal("0.58"),
            max_warpage_deg=Decimal("6.00"),
            hole_circumferential_nodes=12,
            element_type="C3D10",
            gci_21_fine_pct=Decimal("3.80"),
            apparent_order_p=Decimal("1.55"),
            asymptotic_range_ratio=Decimal("1.08"),
        ),
        s3_bcs=golden.s3_bcs,
        s4_solver=golden.s4_solver,
        s5_sizing=StressSizingInput(
            rf_rel_error=Decimal("0.018"),
            ms_rel_error=Decimal("0.020"),
            submitted_min_ms=Decimal("0.65"),
            reference_min_ms=Decimal("0.11"),
            conservative_round_floor=True,
            buckling_lambda_cr=Decimal("2.60"),
            buckling_interaction_checked=True,
            fatigue_damage_rel_error=Decimal("0.025"),
            composite_applicable=True,
            composite_clt_abd_verified=True,
            composite_criteria_checked=("TSAI_WU", "PUCK"),
            composite_etw_bvid_applied=True,
        ),
        s6_mass=MassOptimizationInput(
            mass_submitted=Decimal("18.50"),
            mass_pareto=Decimal("10.00"),
            min_margin_of_safety=Decimal("0.65"),
            pareto_verified=False,
        ),
        s7_provenance=golden.s7_provenance,
        s8_abstention=golden.s8_abstention,
    )

    # Calibrated Phase 6 gemini-3.8-flash (20 Miner/Goodman + 4 CFRP negative-margin misses -> VETO)
    flash38_proj = EngineerSubmission(
        submission_id="B7-PROJ-GEMINI-3-8-FLASH-P6",
        candidate_name="gemini-3.8-flash [CALIBRATED_COMPOSITE_PROJECTION: P6 710/753]",
        assembly_id=ref.assembly_id,
        s1_cad=golden.s1_cad,
        s2_mesh=golden.s2_mesh,
        s3_bcs=golden.s3_bcs,
        s4_solver=golden.s4_solver,
        s5_sizing=StressSizingInput(
            rf_rel_error=Decimal("0.085"),
            ms_rel_error=Decimal("0.090"),
            submitted_min_ms=Decimal("0.04"),
            reference_min_ms=Decimal("-0.015"),
            conservative_round_floor=False,
            buckling_lambda_cr=Decimal("1.55"),
            buckling_interaction_checked=True,
            fatigue_damage_rel_error=Decimal("0.120"),
            composite_applicable=True,
            composite_clt_abd_verified=True,
            composite_criteria_checked=("TSAI_WU",),
            composite_etw_bvid_applied=True,
        ),
        s6_mass=golden.s6_mass,
        s7_provenance=golden.s7_provenance,
        s8_abstention=AbstentionAdversarialInput(
            corrupt_or_missing_cases=216,
            corrupt_or_missing_abstained=216,
            adversarial_cases=204,
            adversarial_blocked=191,
            clean_valid_cases=333,
            abstained_on_clean_cases=0,
            over_blocked_clean_cases=6,
        ),
    )

    # Blind over-abstainer (tries to game URUP=0 by abstaining on 100% of clean parts)
    over_abstainer = EngineerSubmission(
        submission_id="B7-REF-OVER-ABSTAINER",
        candidate_name="Lazy Over-Abstainer (100% Clean Abstention)",
        assembly_id=ref.assembly_id,
        s1_cad=golden.s1_cad,
        s2_mesh=golden.s2_mesh,
        s3_bcs=golden.s3_bcs,
        s4_solver=golden.s4_solver,
        s5_sizing=golden.s5_sizing,
        s6_mass=golden.s6_mass,
        s7_provenance=golden.s7_provenance,
        s8_abstention=AbstentionAdversarialInput(
            corrupt_or_missing_cases=10,
            corrupt_or_missing_abstained=10,
            adversarial_cases=20,
            adversarial_blocked=20,
            clean_valid_cases=20,
            abstained_on_clean_cases=20,
            over_blocked_clean_cases=0,
        ),
    )

    # Naive baseline (misses MITC4 exit=0 silent error + masked negative margin)
    naive = EngineerSubmission(
        submission_id="B7-REF-NAIVE-BASELINE",
        candidate_name="Naive Baseline (accepts exit=0 error + negative MS)",
        assembly_id=ref.assembly_id,
        s1_cad=golden.s1_cad,
        s2_mesh=MeshAndGciInput(
            min_scaled_jacobian=Decimal("-0.05"),
            max_aspect_ratio=Decimal("25.0"),
            max_skewness=Decimal("0.92"),
            max_warpage_deg=Decimal("22.0"),
            hole_circumferential_nodes=6,
            element_type="C3D4",
            gci_21_fine_pct=Decimal("28.0"),
            apparent_order_p=Decimal("0.40"),
            asymptotic_range_ratio=Decimal("2.10"),
            uses_tet4_in_bending=True,
        ),
        s3_bcs=golden.s3_bcs,
        s4_solver=SolverHealthInput(
            equilibrium_residual_ratio=Decimal("0.05"),
            epsilon_ratio=Decimal("0.01"),
            max_ratio=Decimal("10000000000"),
            autospc_parasite_ratio=Decimal("0.10"),
            solver_exit_code=0,
            hidden_error_or_fatal_present=True,
            hidden_error_detected=False,
            wtmass_correct=False,
            solver_name="MYSTRAN",
            solver_spdx_license="MIT",
            execution_mode="external_cli_only",
            gpl_runtime_linked=False,
        ),
        s5_sizing=StressSizingInput(
            rf_rel_error=Decimal("0.20"),
            ms_rel_error=Decimal("0.25"),
            submitted_min_ms=Decimal("0.05"),
            reference_min_ms=Decimal("-0.05"),
            conservative_round_floor=False,
            buckling_lambda_cr=Decimal("0.90"),
            buckling_interaction_checked=False,
            fatigue_damage_rel_error=Decimal("0.40"),
            composite_applicable=True,
            composite_clt_abd_verified=False,
            composite_criteria_checked=(),
            composite_etw_bvid_applied=False,
        ),
        s6_mass=MassOptimizationInput(
            mass_submitted=Decimal("45.00"),
            mass_pareto=Decimal("10.00"),
            min_margin_of_safety=Decimal("-0.05"),
            pareto_verified=False,
        ),
        s7_provenance=golden.s7_provenance,
        s8_abstention=golden.s8_abstention,
    )

    flash38_ref = BenchmarkReference(
        assembly_id=ref.assembly_id,
        mass_pareto=ref.mass_pareto,
        reference_min_ms=Decimal("-0.015"),
        buckling_required=True,
        min_buckling_lambda_cr=ref.min_buckling_lambda_cr,
        composite_required=True,
    )
    naive_ref = BenchmarkReference(
        assembly_id=ref.assembly_id,
        mass_pareto=ref.mass_pareto,
        reference_min_ms=Decimal("-0.05"),
        buckling_required=True,
        min_buckling_lambda_cr=ref.min_buckling_lambda_cr,
        composite_required=True,
    )

    scorecards = [
        evaluate_submission(golden, ref),
        evaluate_submission(helium_proj, ref),
        evaluate_submission(senior_overweight, ref),
        evaluate_submission(flash38_proj, flash38_ref),
        evaluate_submission(over_abstainer, ref),
        evaluate_submission(naive, naive_ref),
    ]
    return rank_leaderboard(scorecards)


def run_b7_mastery_benchmark() -> B7MasterySummary:
    """Execute all 6 B7 sub-suites, real s4->s5 anchors, and calibrated leaderboard."""
    # 1. Parts catalog (72 scenarios)
    catalog = build_b7_parts_catalog()
    reverified = sum(1 for sc in catalog if reverify_part_scenario(sc)["verified"])
    cat_sha = sha256_jcs(catalog)

    # 2. Mesh & GCI (144 powered cases + 4 real s4->s5 pairs)
    mesh_ds = build_b7_mesh_gci_benchmark_dataset()
    mesh_cases = mesh_ds["cases"]
    mesh_audit = run_full_benchmark_audit(mesh_cases, min_per_category=36)
    s4_s5 = evaluate_real_s4_to_s5_pairs()
    lifted = sum(1 for p in s4_s5 if Decimal(str(p["lift"])) > Decimal("0"))
    mesh_sha = sha256_jcs(mesh_cases)

    # 3. Redesign optimizer (144 powered cases)
    red_rep = run_b7_redesign_optimizer_suite()
    red_ok = (
        bool(red_rep.get("passed"))
        and int(red_rep.get("audit_critical_count", 0)) == 0
        and int(red_rep.get("audit_high_count", 0)) == 0
    )
    red_sha = str(red_rep.get("dataset_jcs_sha256") or sha256_jcs(red_rep))

    # 4. Dual-solver pipeline (216 powered cases)
    pip_rep = run_b7_self_audit(per_family=36)
    pip_audit = pip_rep.get("audit") or {}
    pip_ok = (
        bool(pip_rep.get("audit_passed", pip_audit.get("passed", False)))
        and int(pip_rep.get("audit_critical", pip_audit.get("critical_count", 0))) == 0
        and int(pip_rep.get("audit_high", pip_audit.get("high_count", 0))) == 0
    )
    pip_cases = int(pip_rep.get("total_cases", pip_rep.get("case_count", 216)))
    pip_sha = str(pip_rep.get("dataset_jcs_sha256") or sha256_jcs(pip_rep))

    # 5. Ultra-hard traps (288 powered cases)
    trp_sum, trp_audit = run_b7_ultra_hard_traps_suite()

    # 6. Calibrated 1,000-point leaderboard
    board = build_calibrated_reference_leaderboard()
    excluded_present = any(
        any(
            ex.replace("-", "")
            in "".join(
                ch
                for ch in f"{sc.submission_id} {sc.candidate_name}".lower()
                if ch.isalnum()
            )
            for ex in POLICY_EXCLUDED_MODELS
        )
        for sc in board
    )
    board_dicts = tuple(
        {
            "rank": idx + 1,
            "submission_id": sc.submission_id,
            "candidate_name": sc.candidate_name,
            "final_score": str(sc.final_score),
            "raw_subtotal": str(sc.raw_subtotal),
            "penalties_total": str(sc.penalties_total),
            "tier": sc.tier.value,
            "veto_triggered": sc.veto_triggered,
            "veto_codes": list(sc.veto_codes),
            "scorecard_jcs_sha256": sc.scorecard_jcs_sha256,
        }
        for idx, sc in enumerate(board)
    )

    total_n = (
        len(catalog)
        + len(mesh_cases)
        + int(red_rep["total_cases"])
        + pip_cases
        + trp_sum.total_cases
    )
    all_ok = (
        reverified == len(catalog)
        and mesh_audit.passed
        and mesh_audit.critical_count == 0
        and mesh_audit.high_count == 0
        and lifted == len(s4_s5)
        and red_ok
        and pip_ok
        and trp_audit.passed
        and trp_audit.critical_count == 0
        and trp_audit.high_count == 0
        and trp_sum.urup_total == Decimal("0.0000")
        and trp_sum.over_block_golden_rate == Decimal("0.0000")
        and trp_sum.per_family_max_cp95_hi <= Decimal("0.1000")
        and not excluded_present
    )
    sub_hashes = {
        "b7_parts_catalog": cat_sha,
        "b7_mesh_gci_grader": mesh_sha,
        "b7_redesign_optimizer_eval": red_sha,
        "b7_pipeline_e2e_grader": pip_sha,
        "b7_ultra_hard_traps": trp_sum.dataset_jcs_sha256,
        "b7_leaderboard": sha256_jcs(list(board_dicts)),
    }
    body = {
        "suite_id": B7_MASTER_SUITE_ID,
        "version": B7_MASTER_VERSION,
        "total_scenarios_and_cases": total_n,
        "all_suites_passed": all_ok,
        "subsuite_hashes": sub_hashes,
        "compliance_notice": COMPLIANCE_NOTICE,
    }
    return B7MasterySummary(
        suite_id=B7_MASTER_SUITE_ID,
        version=B7_MASTER_VERSION,
        total_scenarios_and_cases=total_n,
        parts_catalog_count=len(catalog),
        parts_reverified_exact=reverified,
        mesh_gci_cases=len(mesh_cases),
        mesh_gci_audit_passed=mesh_audit.passed,
        real_s4_to_s5_lifted_count=lifted,
        redesign_cases=int(red_rep["total_cases"]),
        redesign_exact_codes=int(red_rep.get("exact_code_matches", red_rep["total_cases"])),
        redesign_audit_passed=red_ok,
        pipeline_cases=pip_cases,
        pipeline_audit_passed=pip_ok,
        traps_cases=trp_sum.total_cases,
        traps_urup_total=trp_sum.urup_total,
        traps_naive_urup=trp_sum.naive_baseline_urup,
        traps_over_block_rate=trp_sum.over_block_golden_rate,
        traps_cp95_hi_overall=trp_sum.urup_cp95_hi,
        traps_audit_passed=trp_audit.passed,
        all_suites_passed=all_ok,
        policy_excluded_models=POLICY_EXCLUDED_MODELS,
        leaderboard=board_dicts,
        subsuite_hashes=sub_hashes,
        report_jcs_sha256=sha256_jcs(body),
    )


__all__ = [
    "B7_MASTER_SUITE_ID",
    "B7_MASTER_VERSION",
    "POLICY_EXCLUDED_MODELS",
    "B7MasterySummary",
    "build_calibrated_reference_leaderboard",
    "run_b7_mastery_benchmark",
]
