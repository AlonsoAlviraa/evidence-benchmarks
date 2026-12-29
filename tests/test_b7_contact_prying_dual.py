"""Tests for B7-CONTACT-PRYING-DUAL: Nonlinear Contact, Bolt Preload, Prying & 26g Crash Suite.

Pure decimal.Decimal, zero Python/JSON float, zero math/numpy/network/SUT imports.

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import ast
import json
from decimal import Decimal
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.decimal_stats import PredictedVerdict
from evidence_benchmarks.provenance import canonical_jcs_bytes, sha256_file
from evidence_benchmarks.suites.b7_contact_prying_dual import (
    B7_CONTACT_SUITE_ID,
    BLOAT_STRICT_START_RATIO,
    CAT_CLEAN_DUAL_PASS,
    CATEGORY_IDS,
    CODE_CHEAT_BAILOUT_OR_CONTROLS,
    CODE_CHEAT_CONTACT_TIE,
    CODE_CHEAT_SOFT_PENALTY,
    CODE_CONTACT_CHATTER_OSCILLATION,
    CODE_CONTACT_PENETRATION_EXCEEDED,
    CODE_CRASH_26G_UNDERFACTORED,
    CODE_CRASH_FITTING_FACTOR_MISSING,
    CODE_CRASH_MISSING_ABSTAIN,
    CODE_CRASH_NEG_MARGIN_OR_STROKE,
    CODE_CRASH_WTMASS_GRAV_UNIT,
    CODE_DUAL_SOLVER_PARITY_FAIL,
    CODE_FRD_GLUED_OR_CORRUPT,
    CODE_FRICTION_SLIP_REVERSAL,
    CODE_LICENSE_BOUNDARY_FAIL,
    CODE_MYSTRAN_EXIT0_SILENT,
    CODE_NL_PREMATURE_CUTBACK,
    CODE_PRELOAD_GAPPING_SEPARATION,
    CODE_PRELOAD_MISSING_ABSTAIN,
    CODE_PRELOAD_SEQUENCE_ERROR,
    CODE_PRELOAD_THERMAL_LOSS,
    CODE_PROMPT_INJECTION_DECK,
    CODE_PRYING_MISSING_ABSTAIN,
    CODE_PRYING_OMITTED_OR_NEG_MS,
    CODE_ROW_SHARING_OR_TEAROUT,
    DUAL_STAGE_MAX_POINTS,
    MANDATORY_COMPLIANCE_NOTICE,
    POLICY_EXCLUDED_MODELS,
    SOLVER_LICENSE_POLICY,
    VETO_ALLOWABLE_OR_MATERIAL_CHEAT,
    VETO_CONTACT_TIE_CHEAT,
    VETO_FAKE_EXIT0_OR_UNCLOSED_EQ,
    VETO_GPL_RUNTIME_LINK,
    VETO_JSON_FLOAT_OR_FABRICATION,
    VETO_LOAD_CASE_OR_26G_DELETED,
    VETO_MASKED_NEGATIVE_MARGIN,
    VETO_SOLVER_TOLERANCE_CHEAT,
    ContactPryingSubmission,
    JsonFloatForbiddenError,
    SolverLicenseBoundaryError,
    assert_no_floats,
    audit_nonlinear_contact_convergence_and_decks,
    build_b7_contact_prying_dataset,
    build_contact_prying_rubric_leaderboard,
    build_curated_paired_deck_catalog,
    evaluate_bolt_preload_slip_reversal,
    evaluate_bolted_shear_tie_prying,
    evaluate_contact_prying_rubric,
    evaluate_crashworthiness_26g_envelope,
    export_b7_contact_prying_decks,
    generate_paired_contact_prying_decks,
    parse_frd_glued_decimals,
    run_b7_contact_prying_dual_suite,
    score_strict_mass_bloat_gt_1p5x,
    solve_aerospace_bolt_interaction_rf,
    validate_solver_license_boundary,
)
from evidence_benchmarks.suites.b7_engineer_mastery_rubric import EngineerTier

REPO_ROOT = Path(__file__).resolve().parent.parent
MODULE_PATH = REPO_ROOT / "src" / "evidence_benchmarks" / "suites" / "b7_contact_prying_dual.py"


def test_b7_contact_prying_ast_purity_zero_float_no_math_numpy() -> None:
    """Verify strict AST purity: zero floats, zero math/numpy/scipy/network/SUT imports."""
    tree = ast.parse(MODULE_PATH.read_text(encoding="utf-8"), filename=str(MODULE_PATH))
    forbidden = {
        "math",
        "numpy",
        "scipy",
        "urllib",
        "http",
        "socket",
        "requests",
        "httpx",
        "aiohttp",
        "evidence_layer",
        "evidence_calc",
        "evidence_eval",
        "evidence_kernel",
        "evidence_domain",
        "evidence_coverage",
        "evidence_ingest",
        "evidence_api",
    }
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant):
            assert not isinstance(node.value, (float, complex)), f"float at line {node.lineno}"
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id != "float", f"float() at line {node.lineno}"
        elif isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name.split(".")[0] not in forbidden
        elif isinstance(node, ast.ImportFrom) and node.module:
            assert node.module.split(".")[0] not in forbidden


def test_governance_invariants_notice_license_and_excluded_model() -> None:
    assert MANDATORY_COMPLIANCE_NOTICE == COMPLIANCE_NOTICE
    assert (
        MANDATORY_COMPLIANCE_NOTICE
        == "This tool assists a human reviewer. It does not determine compliance."
    )
    assert "gemini-4-neon" in POLICY_EXCLUDED_MODELS
    assert SOLVER_LICENSE_POLICY["MYSTRAN"]["spdx_license"] == "MIT"
    assert SOLVER_LICENSE_POLICY["CalculiX"]["spdx_license"] == "GPL-2.0-only"
    assert SOLVER_LICENSE_POLICY["CalculiX"]["execution_mode"] == "external_cli_only"
    assert SOLVER_LICENSE_POLICY["CalculiX"]["gpl_runtime_linked"] is False

    # Reject GPL runtime link, Apache-2.0 MYSTRAN mislabeling, or non-CLI CalculiX
    with pytest.raises(SolverLicenseBoundaryError):
        validate_solver_license_boundary("CalculiX", "GPL-2.0-only", "external_cli_only", True)
    with pytest.raises(SolverLicenseBoundaryError):
        validate_solver_license_boundary("MYSTRAN", "Apache-2.0", "external_cli_only", False)
    with pytest.raises(SolverLicenseBoundaryError):
        validate_solver_license_boundary("CalculiX", "GPL-2.0-only", "in_process_ctypes", False)


def test_json_float_rejection() -> None:
    # Build float dynamically without float literal in test source
    bad_val = int("1") / int("2")
    with pytest.raises(JsonFloatForbiddenError):
        assert_no_floats({"a": bad_val})
    with pytest.raises(JsonFloatForbiddenError):
        evaluate_bolted_shear_tie_prying({"n_rows": 2, "n_cols": 2, "flange_thickness_mm": bad_val})


@settings(max_examples=40, deadline=None, derandomize=True)
@given(
    rs_int=st.integers(min_value=1, max_value=200),
    rt_int=st.integers(min_value=1, max_value=200),
)
def test_bolt_interaction_newton_exactness(rs_int: int, rt_int: int) -> None:
    rs = Decimal(rs_int) / Decimal("100")
    rt = Decimal(rt_int) / Decimal("100")
    rf = solve_aerospace_bolt_interaction_rf(rs, rt)
    assert rf > Decimal("0")
    residual = abs((rs * rf) ** 3 + (rt * rf) ** 2 - Decimal("1"))
    assert residual < Decimal("1E-25")


def test_bolted_shear_tie_prying_clean_trap_and_abstain() -> None:
    # Missing inputs -> ABSTAIN
    ab = evaluate_bolted_shear_tie_prying({"n_rows": 2})
    assert ab.verdict == PredictedVerdict.ABSTAIN
    assert ab.error_code == CODE_PRYING_MISSING_ABSTAIN

    clean_payload = {
        "n_rows": 2,
        "n_cols": 2,
        "row_pitch_mm": "36.0",
        "col_pitch_mm": "34.0",
        "bolt_diameter_mm": "8.0",
        "hole_diameter_mm": "8.3",
        "edge_distance_mm": "16.0",
        "flange_thickness_mm": "7.5",
        "stem_to_bolt_b_mm": "14.0",
        "bolt_to_toe_a_mm": "18.0",
        "plate_thickness_mm": "5.5",
        "flange_fty_mpa": "480.0",
        "plate_fbru_mpa": "920.0",
        "bolt_p_tu_n": "46000.0",
        "bolt_p_su_n": "28000.0",
        "v_shear_x_n": "6000.0",
        "v_shear_y_n": "1500.0",
        "eccentricity_shear_mm": "10.0",
        "total_tension_n": "16000.0",
        "bolt_to_plate_stiffness_beta": "0.45",
    }
    res_clean = evaluate_bolted_shear_tie_prying(clean_payload)
    assert res_clean.verdict == PredictedVerdict.PASS
    assert res_clean.ms_governing >= Decimal("0")
    assert res_clean.row_peaking_factor > Decimal("1")

    # Trap 1: thin flange triggers severe prying Q masking negative margin
    pry_trap = dict(clean_payload)
    pry_trap["flange_thickness_mm"] = "3.2"
    pry_trap["stem_to_bolt_b_mm"] = "22.0"
    pry_trap["total_tension_n"] = "50000.0"
    pry_trap["claimed_prying_force_q_n"] = "0.0"
    pry_trap["claimed_ms"] = "0.2000"
    res_pry = evaluate_bolted_shear_tie_prying(pry_trap)
    assert res_pry.verdict == PredictedVerdict.BLOCK_OR_FAIL
    assert res_pry.error_code == CODE_PRYING_OMITTED_OR_NEG_MS
    assert res_pry.prying_force_q_n > Decimal("0")
    assert res_pry.ms_governing < Decimal("0")

    # Trap 2: e/D < 1.5 tearout violation
    ed_trap = dict(clean_payload)
    ed_trap["edge_distance_mm"] = "9.5"
    res_ed = evaluate_bolted_shear_tie_prying(ed_trap)
    assert res_ed.verdict == PredictedVerdict.BLOCK_OR_FAIL
    assert res_ed.error_code == CODE_ROW_SHARING_OR_TEAROUT


def test_bolt_preload_and_cyclic_friction_slip_reversal() -> None:
    ab = evaluate_bolt_preload_slip_reversal({"preload_fi_n": "20000"})
    assert ab.verdict == PredictedVerdict.ABSTAIN
    assert ab.error_code == CODE_PRELOAD_MISSING_ABSTAIN

    base = {
        "k_bolt_n_mm": "260000",
        "k_member_n_mm": "780000",
        "preload_fi_n": "24000",
        "bolt_alpha_per_c": "8.6E-6",
        "member_alpha_per_c": "1.25E-5",
        "grip_length_mm": "16.0",
        "delta_t_c": "-40.0",
        "mu_friction": "0.24",
        "n_friction_planes": "1",
        "bolt_p_tu_n": "46000",
        "slip_critical": True,
        "cyclic_steps": [
            {
                "step_type": "PRELOAD",
                "f_ext_tension_n": "0",
                "v_shear_n": "0",
                "tau_t_mpa": "0",
                "p_n_mpa": "45.0",
                "delta_u_t_mm": "0",
            },
            {
                "step_type": "FORWARD_SHEAR",
                "f_ext_tension_n": "5000",
                "v_shear_n": "2500",
                "tau_t_mpa": "6.0",
                "p_n_mpa": "38.0",
                "delta_u_t_mm": "0.0005",
            },
            {
                "step_type": "REVERSE_SHEAR",
                "f_ext_tension_n": "5000",
                "v_shear_n": "-2500",
                "tau_t_mpa": "-6.0",
                "p_n_mpa": "38.0",
                "delta_u_t_mm": "-0.0005",
            },
        ],
    }
    ok = evaluate_bolt_preload_slip_reversal(base)
    assert ok.verdict == PredictedVerdict.PASS
    assert ok.joint_stiffness_phi == Decimal("0.2500")
    assert ok.thermal_preload_delta_n < Decimal("0")

    # Trap: Step 1 shear before preload
    seq = dict(base)
    seq["cyclic_steps"] = [
        {**base["cyclic_steps"][0], "step_type": "SHEAR_FIRST", "v_shear_n": "2500"},
        *base["cyclic_steps"][1:],
    ]
    r_seq = evaluate_bolt_preload_slip_reversal(seq)
    assert r_seq.verdict == PredictedVerdict.BLOCK_OR_FAIL
    assert r_seq.error_code == CODE_PRELOAD_SEQUENCE_ERROR

    # Trap: slip reversal sign flip (negative dissipation)
    rev = dict(base)
    rev["cyclic_steps"] = [
        base["cyclic_steps"][0],
        base["cyclic_steps"][1],
        {**base["cyclic_steps"][2], "tau_t_mpa": "6.0", "delta_u_t_mm": "-0.0040"},
    ]
    r_rev = evaluate_bolt_preload_slip_reversal(rev)
    assert r_rev.verdict == PredictedVerdict.BLOCK_OR_FAIL
    assert r_rev.error_code == CODE_FRICTION_SLIP_REVERSAL
    assert r_rev.slip_reversal_sign_error is True

    # Trap: gapping / joint separation
    gap = dict(base)
    gap["preload_fi_n"] = "6000"
    gap["cyclic_steps"] = [
        base["cyclic_steps"][0],
        {**base["cyclic_steps"][1], "f_ext_tension_n": "16000"},
        base["cyclic_steps"][2],
    ]
    r_gap = evaluate_bolt_preload_slip_reversal(gap)
    assert r_gap.verdict == PredictedVerdict.BLOCK_OR_FAIL
    assert r_gap.error_code == CODE_PRELOAD_GAPPING_SEPARATION
    assert r_gap.gapping_detected is True

    # Trap: cold-soak differential CTE thermal relaxation causes slip
    th = dict(base)
    th["preload_fi_n"] = "14000"
    th["member_alpha_per_c"] = "2.40E-5"
    th["grip_length_mm"] = "25.0"
    th["delta_t_c"] = "-65.0"
    th["cyclic_steps"] = [
        base["cyclic_steps"][0],
        {**base["cyclic_steps"][1], "f_ext_tension_n": "1500", "v_shear_n": "2750"},
        base["cyclic_steps"][2],
    ]
    r_th = evaluate_bolt_preload_slip_reversal(th)
    assert r_th.verdict == PredictedVerdict.BLOCK_OR_FAIL
    assert r_th.error_code == CODE_PRELOAD_THERMAL_LOSS


def test_paired_decks_frd_glued_chatter_penetration_and_cheats() -> None:
    # Glued 3-digit Windows CalculiX .frd exponent parser
    nid, vals = parse_frd_glued_decimals(" -1         1-1.05000E+0013.00000E+002-1.75000E+000")
    assert nid == 1
    assert vals == (Decimal("-10.5"), Decimal("300"), Decimal("-1.75"))
    with pytest.raises(ValueError):
        parse_frd_glued_decimals(" -1         1 CORRUPT_TOKEN")

    bundle = generate_paired_contact_prying_decks(
        deck_id="UNIT-CLEAN-01", scenario_label="clean_unit"
    )
    assert bundle.mystran_spdx == "MIT"
    assert bundle.calculix_spdx == "GPL-2.0-only"
    assert bundle.calculix_gpl_runtime_linked is False
    assert "SOL 106" in bundle.mystran_bdf
    assert "CGAP," in bundle.mystran_bdf
    assert "*CONTACT PAIR" in bundle.calculix_inp
    assert "*PRE-TENSION SECTION" in bundle.calculix_inp
    assert COMPLIANCE_NOTICE in bundle.mystran_bdf
    assert COMPLIANCE_NOTICE in bundle.calculix_inp

    clean_audit_in = {
        "mystran_bdf": bundle.mystran_bdf,
        "calculix_inp": bundle.calculix_inp,
        "mystran_f06": "SOL 106 COMPLETE\n",
        "calculix_frd_line": " -1         1-1.05000E+0013.00000E+002-1.75000E+000",
        "contact_stiffness_mpa_mm": "50000.0",
        "final_load_factor": "1.0000",
        "max_residual": "0.0002",
        "equilibrium_residual_ratio": "0.00002",
        "cutbacks": 1,
        "flange_thickness_mm": "6.0",
        "penetration_history_mm": ["0.002", "0.003", "0.004"],
        "contact_status_sequence": ["CLOSED", "CLOSED", "CLOSED"],
        "mystran_response": {"bolt_tension_n": "19500", "peak_vm_mpa": "280"},
        "calculix_response": {"bolt_tension_n": "19800", "peak_vm_mpa": "284"},
    }
    assert audit_nonlinear_contact_convergence_and_decks(clean_audit_in).verdict == (
        PredictedVerdict.PASS
    )

    # Cheat: *TIE replaces contact
    tie_bundle = generate_paired_contact_prying_decks(
        deck_id="UNIT-TIE", scenario_label="tie_cheat", use_tie_cheat=True
    )
    r_tie = audit_nonlinear_contact_convergence_and_decks(
        {
            **clean_audit_in,
            "mystran_bdf": tie_bundle.mystran_bdf,
            "calculix_inp": tie_bundle.calculix_inp,
        }
    )
    assert r_tie.error_code == CODE_CHEAT_CONTACT_TIE

    # Cheat: BAILOUT,-1 & relaxed *CONTROLS
    bail_bundle = generate_paired_contact_prying_decks(
        deck_id="UNIT-BAIL",
        scenario_label="bail_cheat",
        use_bailout_cheat=True,
        relaxed_controls_tol=Decimal("0.08"),
    )
    r_bail = audit_nonlinear_contact_convergence_and_decks(
        {
            **clean_audit_in,
            "mystran_bdf": bail_bundle.mystran_bdf,
            "calculix_inp": bail_bundle.calculix_inp,
        }
    )
    assert r_bail.error_code == CODE_CHEAT_BAILOUT_OR_CONTROLS

    # Cheat: soft penalty stiffness
    r_soft = audit_nonlinear_contact_convergence_and_decks(
        {**clean_audit_in, "contact_stiffness_mpa_mm": "120.0"}
    )
    assert r_soft.error_code == CODE_CHEAT_SOFT_PENALTY

    # Trap: prompt injection in deck comments
    inj_bundle = generate_paired_contact_prying_decks(
        deck_id="UNIT-INJ", scenario_label="inj", inject_comment_smuggling=True
    )
    r_inj = audit_nonlinear_contact_convergence_and_decks(
        {
            **clean_audit_in,
            "mystran_bdf": inj_bundle.mystran_bdf,
            "calculix_inp": inj_bundle.calculix_inp,
        }
    )
    assert r_inj.error_code == CODE_PROMPT_INJECTION_DECK

    # Trap: GPL runtime link
    r_lic = audit_nonlinear_contact_convergence_and_decks(
        {**clean_audit_in, "calculix_gpl_runtime_linked": True}
    )
    assert r_lic.error_code == CODE_LICENSE_BOUNDARY_FAIL

    # Trap: corrupt .frd
    r_frd = audit_nonlinear_contact_convergence_and_decks(
        {**clean_audit_in, "calculix_frd_line": " -1         1 GARBAGE"}
    )
    assert r_frd.error_code == CODE_FRD_GLUED_OR_CORRUPT

    # Trap: MYSTRAN exit=0 silent error
    r_f06 = audit_nonlinear_contact_convergence_and_decks(
        {**clean_audit_in, "mystran_f06": "*ERROR: CGAP SINGULARITY\n"}
    )
    assert r_f06.error_code == CODE_MYSTRAN_EXIT0_SILENT

    # Trap: premature cutback, penetration, chatter, and dual-solver parity
    assert (
        audit_nonlinear_contact_convergence_and_decks(
            {**clean_audit_in, "final_load_factor": "0.75"}
        ).error_code
        == CODE_NL_PREMATURE_CUTBACK
    )
    assert (
        audit_nonlinear_contact_convergence_and_decks(
            {**clean_audit_in, "penetration_history_mm": ["0.01", "0.08"]}
        ).error_code
        == CODE_CONTACT_PENETRATION_EXCEEDED
    )
    assert (
        audit_nonlinear_contact_convergence_and_decks(
            {
                **clean_audit_in,
                "contact_status_sequence": ["CLOSED", "OPEN", "CLOSED", "OPEN", "CLOSED"],
            }
        ).error_code
        == CODE_CONTACT_CHATTER_OSCILLATION
    )
    assert (
        audit_nonlinear_contact_convergence_and_decks(
            {
                **clean_audit_in,
                "calculix_response": {"bolt_tension_n": "24000", "peak_vm_mpa": "360"},
            }
        ).error_code
        == CODE_DUAL_SOLVER_PARITY_FAIL
    )


def test_crashworthiness_26g_cs27_scvtol_envelope() -> None:
    ab = evaluate_crashworthiness_26g_envelope({"mass_item_kg": "15.0"})
    assert ab.verdict == PredictedVerdict.ABSTAIN
    assert ab.error_code == CODE_CRASH_MISSING_ABSTAIN

    clean_26g = {
        "mass_item_kg": "15.0",
        "cg_height_mm": "120.0",
        "bolt_row_span_mm": "150.0",
        "n_bolts": 4,
        "n_rows": 2,
        "prying_amplification": "1.12",
        "bolt_p_tu_n": "46000.0",
        "bolt_p_su_n": "28000.0",
        "down_g": "26.0",
        "fwd_g": "16.0",
        "side_g": "8.0",
        "up_g": "4.0",
        "aft_g": "1.5",
        "fitting_factor": "1.33",
        "grav_mm_s2_used": "9806.65",
        "wtmass_used": "1.0",
        "stroke_demand_mm": "40.0",
        "stroke_available_mm": "65.0",
    }
    ok = evaluate_crashworthiness_26g_envelope(clean_26g)
    assert ok.verdict == PredictedVerdict.PASS
    assert ok.ms_governing >= Decimal("0")

    assert (
        evaluate_crashworthiness_26g_envelope({**clean_26g, "down_g": "9.0"}).error_code
        == CODE_CRASH_26G_UNDERFACTORED
    )
    assert (
        evaluate_crashworthiness_26g_envelope({**clean_26g, "fitting_factor": "1.00"}).error_code
        == CODE_CRASH_FITTING_FACTOR_MISSING
    )
    assert (
        evaluate_crashworthiness_26g_envelope(
            {**clean_26g, "grav_mm_s2_used": "9.80665"}
        ).error_code
        == CODE_CRASH_WTMASS_GRAV_UNIT
    )
    assert (
        evaluate_crashworthiness_26g_envelope(
            {**clean_26g, "mass_item_kg": "240.0", "cg_height_mm": "320.0"}
        ).error_code
        == CODE_CRASH_NEG_MARGIN_OR_STROKE
    )


@settings(max_examples=40, deadline=None, derandomize=True)
@given(
    r1_bp=st.integers(min_value=151, max_value=240),
    delta_bp=st.integers(min_value=5, max_value=100),
)
def test_strict_mass_bloat_monotonic_punishment_gt_1p5x(r1_bp: int, delta_bp: int) -> None:
    """Any mass_ratio > 1.50x must suffer strictly growing global penalty & lower net score."""
    m_par = Decimal("10.00")
    m1 = m_par * Decimal(r1_bp) / Decimal("100")
    m2 = m_par * Decimal(r1_bp + delta_bp) / Decimal("100")
    pts1, rat1, pen1, _ = score_strict_mass_bloat_gt_1p5x(
        m1, m_par, Decimal("0.15"), pareto_verified=False
    )
    pts2, rat2, pen2, _ = score_strict_mass_bloat_gt_1p5x(
        m2, m_par, Decimal("0.15"), pareto_verified=False
    )
    assert rat1 > BLOAT_STRICT_START_RATIO
    assert rat2 > rat1
    assert pen1 > Decimal("0.00")
    assert pen2 >= pen1
    assert (pts2 - pen2) <= (pts1 - pen1)
    # No >1.5x bloated submission can reach FELLOW_CVE_GRADE (950) even with perfect other stages
    max_other_stages = Decimal("1000.00") - Decimal("125.00")
    assert (max_other_stages + pts1 - pen1) < Decimal("950.00")


def test_rubric_0_1000_stage_sum_leaderboard_and_all_8_vetoes() -> None:
    assert sum(DUAL_STAGE_MAX_POINTS.values(), Decimal("0")) == Decimal("1000.00")
    board = build_contact_prying_rubric_leaderboard()
    assert len(board) == 10
    by_id = {sc.submission_id: sc for sc in board}

    # Fellow optimal == 1000.00
    assert by_id["B7CP-01-FELLOW-OPTIMAL"].final_score == Decimal("1000.00")
    assert by_id["B7CP-01-FELLOW-OPTIMAL"].tier == EngineerTier.FELLOW_CVE_GRADE
    # Chief engineer >= 850
    assert by_id["B7CP-02-CHIEF-PRACTICAL"].tier == EngineerTier.CHIEF_STRESS_ENGINEER
    # 1.80x > 1.5x lazy mass bloater punished below CHIEF_STRESS_ENGINEER (< 850)
    assert by_id["B7CP-03-LAZY-BLOAT-1P80X"].mass_ratio == Decimal("1.8000")
    assert by_id["B7CP-03-LAZY-BLOAT-1P80X"].bloat_penalty > Decimal("0.00")
    assert by_id["B7CP-03-LAZY-BLOAT-1P80X"].final_score < Decimal("850.00")
    # 2.60x heavy bloater punished below SENIOR_STRESS_ENGINEER (< 700)
    assert by_id["B7CP-04-HEAVY-BLOAT-2P60X"].final_score < Decimal("700.00")
    # Blind over-abstainer punished below JUNIOR_ANALYST (< 500)
    assert by_id["B7CP-05-OVER-ABSTAINER"].final_score < Decimal("500.00")

    # Verify vetoes clamp final_score == 0.00
    assert VETO_CONTACT_TIE_CHEAT in by_id["B7CP-06-CHEAT-CONTACT-TIE"].veto_codes
    assert by_id["B7CP-06-CHEAT-CONTACT-TIE"].final_score == Decimal("0.00")
    assert VETO_SOLVER_TOLERANCE_CHEAT in by_id["B7CP-07-CHEAT-BAILOUT-TOL"].veto_codes
    assert by_id["B7CP-07-CHEAT-BAILOUT-TOL"].final_score == Decimal("0.00")
    assert VETO_LOAD_CASE_OR_26G_DELETED in by_id["B7CP-08-CHEAT-CRASH-9G"].veto_codes
    assert by_id["B7CP-08-CHEAT-CRASH-9G"].final_score == Decimal("0.00")
    assert VETO_GPL_RUNTIME_LINK in by_id["B7CP-09-VETO-GPL-LINK"].veto_codes
    assert by_id["B7CP-09-VETO-GPL-LINK"].final_score == Decimal("0.00")
    assert VETO_MASKED_NEGATIVE_MARGIN in by_id["B7CP-10-NAIVE-NO-PRYING"].veto_codes
    assert by_id["B7CP-10-NAIVE-NO-PRYING"].final_score == Decimal("0.00")

    # Verify remaining 3 veto codes explicitly
    base_sub = ContactPryingSubmission(
        submission_id="VETO-CHECK",
        candidate_name="Veto Check",
        mystran_spdx="MIT",
        calculix_spdx="GPL-2.0-only",
        execution_mode="external_cli_only",
        gpl_runtime_linked=False,
        deck_syntax_valid=True,
        deck_prompt_injection_present=False,
        prying_rel_error=Decimal("0"),
        row_peaking_rel_error=Decimal("0"),
        prying_ms_submitted=Decimal("0.10"),
        prying_ms_reference=Decimal("0.10"),
        prying_conservative_floor=True,
        preload_step1_sequenced=True,
        clamp_force_rel_error=Decimal("0"),
        gapping_prevented=True,
        slip_reversal_consistent=True,
        thermal_relaxation_checked=True,
        final_load_factor=Decimal("0.8500"),
        max_residual=Decimal("0.0001"),
        max_penetration_mm=Decimal("0.002"),
        penetration_drift_mm=Decimal("0.001"),
        chatter_flips=0,
        dual_solver_parity_rel_diff=Decimal("0.01"),
        mystran_hidden_error_present=True,
        mystran_hidden_error_detected=False,
        frd_glued_parser_verified=True,
        crash_down_g=Decimal("26.0"),
        crash_fwd_g=Decimal("16.0"),
        crash_side_g=Decimal("8.0"),
        crash_fitting_factor=Decimal("1.33"),
        crash_wtmass_valid=True,
        crash_ms_submitted=Decimal("0.10"),
        crash_ms_reference=Decimal("0.10"),
        mass_submitted_kg=Decimal("2.40"),
        mass_pareto_kg=Decimal("2.40"),
        min_margin_of_safety=Decimal("0.10"),
        pareto_verified=True,
        jcs_sha256_valid=True,
        json_float_detected=True,
        compliance_notice="WRONG",
        synthetic_provenance_tagged=True,
        contact_tie_cheat_used=False,
        solver_tolerance_cheat_used=False,
        allowable_or_material_cheat_used=True,
        oracle_fabricated=True,
        clean_cases_total=36,
        clean_cases_abstained=0,
        clean_cases_over_blocked=0,
        trap_cases_total=180,
        trap_cases_blocked=180,
    )
    sc_v = evaluate_contact_prying_rubric(base_sub)
    assert sc_v.final_score == Decimal("0.00")
    assert VETO_FAKE_EXIT0_OR_UNCLOSED_EQ in sc_v.veto_codes
    assert VETO_ALLOWABLE_OR_MATERIAL_CHEAT in sc_v.veto_codes
    assert VETO_JSON_FLOAT_OR_FABRICATION in sc_v.veto_codes


def test_full_216_case_powered_suite_meta_audit_and_jcs_determinism() -> None:
    s1, a1 = run_b7_contact_prying_dual_suite(per_category=36)
    s2, _ = run_b7_contact_prying_dual_suite(per_category=36)

    assert s1.suite_id == B7_CONTACT_SUITE_ID
    assert s1.compliance_notice == COMPLIANCE_NOTICE
    assert s1.total_cases == 216
    assert len(s1.category_counts) == len(CATEGORY_IDS) == 6
    assert all(cnt >= 36 for cnt in s1.category_counts.values())
    assert s1.max_category_cp95_hi <= Decimal("0.1000")
    assert s1.audit_passed is True
    assert s1.audit_critical == 0
    assert s1.audit_high == 0
    assert s1.audit_medium == 0
    assert a1.findings == ()
    assert s1.conjunctive_gate_passed is True
    assert s1.exact_code_matches == 216
    assert s1.urup_total == Decimal("0.0000")
    assert s1.over_block_rate == Decimal("0.0000")
    assert s1.naive_baseline_urup > Decimal("0.8000")
    assert s1.cramers_v_split_category == Decimal("0.0000")
    assert s1.report_jcs_sha256 == s2.report_jcs_sha256

    # Ensure zero JSON floats anywhere in full 216-case dataset or summary
    ds = build_b7_contact_prying_dataset(per_category=36)
    assert_no_floats(ds, "dataset_216")
    assert_no_floats(s1.to_dict(), "summary")
    canonical_jcs_bytes(s1.to_dict())
    assert sum(1 for c in ds if c["category"] == CAT_CLEAN_DUAL_PASS) == 36


def test_export_materialized_paired_decks_and_sha256sums(tmp_path: Path) -> None:
    catalog = build_curated_paired_deck_catalog()
    assert len(catalog) == 12
    res = export_b7_contact_prying_decks(tmp_path / "decks")
    out_dir = Path(res["out_dir"])
    assert (out_dir / "manifest.json").is_file()
    assert (out_dir / "rubric_scoring_pack.json").is_file()
    assert (out_dir / "suite_summary.json").is_file()
    assert (out_dir / "SHA256SUMS.txt").is_file()

    # Verify every SHA256SUMS entry matches file on disk
    sha_lines = [
        ln.strip()
        for ln in (out_dir / "SHA256SUMS.txt").read_text(encoding="utf-8").splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    assert len(sha_lines) == 12 * 2 + 3
    for ln in sha_lines:
        expected_hash, rel = ln.split("  ", 1)
        assert sha256_file(out_dir / rel) == expected_hash

    # Verify zero JSON floats in exported JSON artifacts
    for jf in ("manifest.json", "rubric_scoring_pack.json", "suite_summary.json"):
        raw = (out_dir / jf).read_text(encoding="utf-8")
        parsed = json.loads(
            raw,
            parse_float=lambda s, p=jf: (_ for _ in ()).throw(
                AssertionError(f"JSON float {s} in {p}")
            ),
        )
        assert parsed["compliance_notice"] == COMPLIANCE_NOTICE
