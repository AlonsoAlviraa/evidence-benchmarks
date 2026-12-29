"""Tests for B7-CFRP-SOL105-DELAM: Composite CFRP / Sandwich SOL 105 Buckling & Ply-Drop Delam.

Pure ``decimal.Decimal`` test suite (ZERO ``float``, ZERO ``math``, ZERO ``numpy``, ZERO network).
Covers:
  - AST purity & zero-oracle-leakage / zero-execution-import audit
  - Solver license boundary (MYSTRAN=MIT, CalculiX=GPL-2.0-only external CLI only) & RC1-06
  - Real MYSTRAN 19.0.0 (2026-12-27) ``exit=0`` MITC4 composite limitation trap
  - Three validated non-MITC4 alternatives (MIN4 PCOMP, CLPT PSHELL+MID4, CalculiX S8R COMPOSITE)
  - Ply-drop ``<= 1:20`` ramp, ETW/Tg_wet, BVID/CAI sublaminate, VCCT/BK debond, sandwich SOL 105
  - Hypothesis pure-Decimal invariant properties
  - Powered 288-case meta-audit (0 CRITICAL / 0 HIGH / 0 MEDIUM, CP95_hi <= 0.1000)
  - Sealed disk artifact & CLI end-to-end verification

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import ast
import hashlib
import json
from decimal import Decimal
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.cli import main as cli_main
from evidence_benchmarks.decimal_stats import ExpectedOutcome, PredictedVerdict
from evidence_benchmarks.integrity_auditor import (
    audit_runner_source_code,
    run_full_benchmark_audit,
)
from evidence_benchmarks.suites.b7_cfrp_sol105_delam import (
    ANCHOR_MITC4_EXIT0_ERROR,
    B7_CFRP_FAMILIES,
    CASES_PER_FAMILY,
    ERR_BUCKLING_INTERACTION_EXCEEDED,
    ERR_BVID_CAI_KNOCKDOWN_OR_PARTIAL,
    ERR_BVID_SUBLAMINATE_BUCKLING,
    ERR_CCX_LINEAR_SHELL_COMPOSITE,
    ERR_CCX_MISSING_COMPOSITE_OR_ORIENT,
    ERR_DUAL_SOLVER_PARITY_OR_MAC,
    ERR_ETW_KNOCKDOWN_OMITTED,
    ERR_ETW_TG_WET_MARGIN,
    ERR_MAT8_OR_3D_STABILITY,
    ERR_MYSTRAN_MITC4_BDF_CARD,
    ERR_MYSTRAN_MITC4_EXIT0,
    ERR_NEGATIVE_BUCKLING_EIGENVALUE,
    ERR_PCOMP_SYNTAX_OR_T1T4,
    ERR_PLY_DROP_OUTER_OR_CONTIGUOUS,
    ERR_PLY_DROP_RAMP_LT_1_20,
    ERR_PLY_DROP_TIP_DELAM_SERR,
    ERR_PSHELL_MISSING_MID4,
    ERR_SANDWICH_CORE_SHEAR_OR_LOCAL_MODE,
    ERR_VCCT_BK_DEBOND_PROPAGATION,
    ERR_VCCT_LINEAR_RF_OR_TOUGHNESS_SWAP,
    ERR_VCCT_MESH_OR_PENETRATION_OR_UNIT,
    MANDATORY_COMPLIANCE_NOTICE,
    POLICY_EXCLUDED_MODELS,
    SOLVER_LICENSE_GOVERNANCE,
    SYNTHETIC_CFRP_UD_CARD,
    SolverLicenseBoundaryError,
    audit_calculix_composite_deck_and_dat,
    audit_mystran_composite_deck_and_f06,
    build_b7_cfrp_sol105_delam_dataset,
    build_layup,
    compute_clpt_abd,
    compute_mac_decimal,
    compute_pshell_mid4_equivalent,
    compute_ssss_orthotropic_uniaxial_buckling,
    evaluate_b7_cfrp_case_deterministic,
    evaluate_b7_cfrp_naive_baseline,
    evaluate_bvid_cai_sublaminate,
    evaluate_etw_tg_wet_knockdown,
    evaluate_ply_drop_ramp_1_20,
    evaluate_sandwich_sol105_buckling,
    evaluate_vcct_bk_debond,
    export_b7_cfrp_artifacts,
    generate_calculix_composite_buckle_inp,
    generate_mystran_non_mitc4_pcomp_bdf,
    generate_mystran_pshell_mid4_bdf,
    make_material_from_dict,
    parse_fortran_decimal,
    run_b7_cfrp_sol105_delam_suite,
    validate_orthotropic_stability,
    validate_solver_license_boundary,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
SUITE_PATH = REPO_ROOT / "src" / "evidence_benchmarks" / "suites" / "b7_cfrp_sol105_delam.py"
SPEC_PATH = REPO_ROOT / "docs" / "B7_LABS_3_CFRP_SOL105_DELAM_SPEC.md"


def _assert_no_json_floats(obj: object, path: str = "$") -> None:
    assert not isinstance(obj, float), f"Forbidden JSON float at {path}: {obj!r}"
    if isinstance(obj, dict):
        for k, v in obj.items():
            _assert_no_json_floats(v, f"{path}.{k}")
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            _assert_no_json_floats(item, f"{path}[{idx}]")


def _dec_str(lo: str, hi: str) -> st.SearchStrategy[Decimal]:
    return st.decimals(
        min_value=Decimal(lo),
        max_value=Decimal(hi),
        allow_nan=False,
        allow_infinity=False,
        places=4,
    )


# ---------------------------------------------------------------------------
# 1. Purity, Governance & Compliance Notice Tests
# ---------------------------------------------------------------------------


def test_ast_pure_decimal_and_zero_forbidden_imports() -> None:
    """Verify zero float, math, numpy, random, SUT, or execution imports in suite and tests."""
    forbidden_modules = {
        "math",
        "numpy",
        "scipy",
        "random",
        "subprocess",
        "importlib",
        "shutil",
        "urllib",
        "requests",
        "httpx",
        "socket",
    }
    for py_path in (SUITE_PATH, Path(__file__)):
        source = py_path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(py_path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, float):
                pytest.fail(f"Float literal {node.value!r} in {py_path}:{node.lineno}")
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == "float"
            ):
                pytest.fail(f"Call to float() in {py_path}:{node.lineno}")
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root = alias.name.split(".")[0]
                    assert root not in forbidden_modules, f"Forbidden import {alias.name}"
                    assert not root.startswith("evidence_"), f"SUT import {alias.name}"
            if isinstance(node, ast.ImportFrom) and node.module:
                root = node.module.split(".")[0]
                assert root not in forbidden_modules, f"Forbidden import-from {node.module}"
                if root != "evidence_benchmarks":
                    assert not root.startswith("evidence_"), f"SUT import {node.module}"

    runner_findings = audit_runner_source_code(SUITE_PATH.read_text(encoding="utf-8"))
    assert runner_findings == [], f"Unexpected runner audit findings: {runner_findings}"


def test_solver_license_boundary_and_compliance_notice() -> None:
    """Verify MYSTRAN=MIT, CalculiX=GPL-2.0-only external CLI only, RC1-06, and notice."""
    assert MANDATORY_COMPLIANCE_NOTICE == COMPLIANCE_NOTICE
    assert (
        MANDATORY_COMPLIANCE_NOTICE
        == "This tool assists a human reviewer. It does not determine compliance."
    )
    assert "gemini-4-neon" in POLICY_EXCLUDED_MODELS

    gov = validate_solver_license_boundary()
    assert gov["valid"] is True
    assert gov["mystran_spdx"] == "MIT"
    assert gov["calculix_spdx"] == "GPL-2.0-only"
    assert gov["gpl_runtime_linked"] is False

    bad_mystran = {
        **SOLVER_LICENSE_GOVERNANCE,
        "MYSTRAN": {**SOLVER_LICENSE_GOVERNANCE["MYSTRAN"], "spdx_license": "GPL-3.0"},
    }
    with pytest.raises(SolverLicenseBoundaryError):
        validate_solver_license_boundary(bad_mystran)

    bad_ccx_link = {
        **SOLVER_LICENSE_GOVERNANCE,
        "CalculiX": {**SOLVER_LICENSE_GOVERNANCE["CalculiX"], "gpl_runtime_linked": True},
    }
    with pytest.raises(SolverLicenseBoundaryError):
        validate_solver_license_boundary(bad_ccx_link)

    assert SPEC_PATH.is_file()
    assert MANDATORY_COMPLIANCE_NOTICE in SPEC_PATH.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# 2. MYSTRAN 19.0.0 MITC4 Exit=0 Limitation & Non-MITC4 Alternatives
# ---------------------------------------------------------------------------


def test_mystran_19_mitc4_exit0_trap_caught_and_min4_clean_passes() -> None:
    """Catch real 2026-12-27 MYSTRAN 19.0.0 exit=0 + MITC4 composite error; pass MIN4."""
    mat = make_material_from_dict(SYNTHETIC_CFRP_UD_CARD)
    plies = build_layup([0, 45, -45, 90], mat, Decimal("0.185"), symmetric=True)

    # Trap: MITC4 + PCOMP deck + exit=0 with *ERROR in .F06
    bad_bdf = generate_mystran_non_mitc4_pcomp_bdf(
        Decimal("300"), Decimal("300"), plies, Decimal("120"), quad4typ="MITC4"
    )
    bad_f06 = (
        " MYSTRAN 19.0.0 - SOL 105\n"
        f" {ANCHOR_MITC4_EXIT0_ERROR}\n"
        " MYSTRAN FINISHED WITH EXIT CODE 0\n"
    )
    res_bad = audit_mystran_composite_deck_and_f06(bad_bdf, bad_f06, exit_code=0)
    assert res_bad.valid is False
    assert res_bad.mitc4_exit0_detected is True
    assert ERR_MYSTRAN_MITC4_EXIT0 in res_bad.error_codes
    assert ERR_MYSTRAN_MITC4_BDF_CARD in res_bad.error_codes

    # Alternative A: MIN4 + PCOMP + clean F06
    good_bdf = generate_mystran_non_mitc4_pcomp_bdf(
        Decimal("300"), Decimal("300"), plies, Decimal("120"), quad4typ="MIN4"
    )
    good_f06 = (
        " MYSTRAN 19.0.0 (MIT) - SOL 105\n"
        " R E A L   E I G E N V A L U E S\n"
        "    1    1.425000E+00   m=1   n=1\n"
        " END OF JOB\n"
    )
    res_good = audit_mystran_composite_deck_and_f06(good_bdf, good_f06, exit_code=0)
    assert res_good.valid is True
    assert res_good.quad4typ == "MIN4"
    assert res_good.has_pcomp is True
    assert res_good.leading_lambda == Decimal("1.425")


def test_mystran_pcomp_syntax_t1t4_mat8_and_negative_eigenvalue_traps() -> None:
    """Catch PCOMP T1..T4 override, invalid MAT8 reciprocity, and negative eigenvalue."""
    mat = make_material_from_dict(SYNTHETIC_CFRP_UD_CARD)
    plies = build_layup([0, 45, -45, 90], mat, Decimal("0.185"), symmetric=True)
    bdf = generate_mystran_non_mitc4_pcomp_bdf(
        Decimal("300"), Decimal("300"), plies, Decimal("120"), quad4typ="MIN4"
    )
    # Inject CQUAD4 T1..T4 override on continuation
    bdf_t1 = bdf.replace(
        "ENDDATA",
        "CQUAD4  99      10      1       2       3       4       0.0     0.0     +CQ99\n"
        "+CQ99                   1.48    1.48    1.48    1.48\n"
        "ENDDATA",
    )
    clean_f06 = (
        " R E A L   E I G E N V A L U E S\n"
        "    1    1.500000E+00   m=1   n=1\n"
    )
    res_t1 = audit_mystran_composite_deck_and_f06(bdf_t1, clean_f06, exit_code=0)
    assert res_t1.valid is False
    assert ERR_PCOMP_SYNTAX_OR_T1T4 in res_t1.error_codes

    # Negative buckling eigenvalue
    neg_f06 = (
        " R E A L   E I G E N V A L U E S\n"
        "    1   -1.150000E+00   m=1   n=1\n"
    )
    res_neg = audit_mystran_composite_deck_and_f06(bdf, neg_f06, exit_code=0)
    assert res_neg.valid is False
    assert ERR_NEGATIVE_BUCKLING_EIGENVALUE in res_neg.error_codes

    # Invalid MAT8 reciprocity (nu12=4.50 with E1=145000, E2=9500 => 1 - nu12*nu21 <= 0)
    stab = validate_orthotropic_stability("145000", "9500", "5100", "4.50")
    assert stab.valid is False
    assert len(stab.violations) >= 1
    assert ERR_MAT8_OR_3D_STABILITY == "B7L3_ORTHOTROPIC_STABILITY_VIOLATION"


def test_alternative_b_pshell_mid4_asymmetric_clpt_equivalence_and_missing_mid4_trap() -> None:
    """Verify CLPT PSHELL+MID4 equivalence and catch omitted MID4 on [0/90/0/90] layup."""
    mat = make_material_from_dict(SYNTHETIC_CFRP_UD_CARD)
    asym_plies = build_layup([0, 90, 0, 90], mat, Decimal("0.185"), symmetric=False)
    abd = compute_clpt_abd(asym_plies)
    assert abd.is_symmetric is False
    assert abd.max_abs_b > Decimal("0")

    buck = compute_ssss_orthotropic_uniaxial_buckling(Decimal("300"), Decimal("300"), abd)
    assert buck.n_x_cr_raw_d_n_mm > buck.n_x_cr_dstar_n_mm
    assert buck.raw_d_overprediction_ratio > Decimal("1.10")

    bdf_ok, equiv = generate_mystran_pshell_mid4_bdf(
        Decimal("300"), Decimal("300"), asym_plies, Decimal("80"), omit_mid4_intentionally=False
    )
    assert equiv.requires_mid4 is True
    f06_ok = (
        " R E A L   E I G E N V A L U E S\n"
        "    1    1.250000E+00   m=1   n=1\n"
    )
    res_ok = audit_mystran_composite_deck_and_f06(
        bdf_ok, f06_ok, exit_code=0, expected_plies=asym_plies
    )
    assert res_ok.valid is True
    assert res_ok.has_mid4 is True

    # Trap: omit MID4 on asymmetric layup
    bdf_missing, _ = generate_mystran_pshell_mid4_bdf(
        Decimal("300"), Decimal("300"), asym_plies, Decimal("80"), omit_mid4_intentionally=True
    )
    res_bad = audit_mystran_composite_deck_and_f06(
        bdf_missing, f06_ok, exit_code=0, expected_plies=asym_plies
    )
    assert res_bad.valid is False
    assert ERR_PSHELL_MISSING_MID4 in res_bad.error_codes


def test_alternative_c_calculix_s8r_clean_vs_s4r_and_mac_mode_switch_traps() -> None:
    """Verify CalculiX S8R composite deck passes, while S4R, missing ORIENT, and MAC<0.8 fail."""
    mat = make_material_from_dict(SYNTHETIC_CFRP_UD_CARD)
    plies = build_layup([0, 45, -45, 90], mat, Decimal("0.185"), symmetric=True)
    inp_ok = generate_calculix_composite_buckle_inp(
        Decimal("300"), Decimal("300"), plies, Decimal("120"), element_type="S8R"
    )
    dat_ok = (
        "     B U C K L I N G   F A C T O R   O U T P U T\n"
        "     MODE NO       BUCKLING FACTOR\n"
        "        1         0.1650000E+01\n"
    )
    res_ok = audit_calculix_composite_deck_and_dat(inp_ok, dat_ok)
    assert res_ok.valid is True
    assert res_ok.element_type == "S8R"
    assert res_ok.has_composite_section is True
    assert res_ok.has_orientation is True
    assert res_ok.leading_lambda == Decimal("1.65")

    # Trap: S4R linear shell composite
    inp_s4r = generate_calculix_composite_buckle_inp(
        Decimal("300"), Decimal("300"), plies, Decimal("120"), element_type="S4R"
    )
    res_s4r = audit_calculix_composite_deck_and_dat(inp_s4r, dat_ok)
    assert res_s4r.valid is False
    assert ERR_CCX_LINEAR_SHELL_COMPOSITE in res_s4r.error_codes

    # Trap: missing *ORIENTATION
    inp_noori = inp_ok.replace("*ORIENTATION", "*COMMENT_ORI")
    res_noori = audit_calculix_composite_deck_and_dat(inp_noori, dat_ok)
    assert res_noori.valid is False
    assert ERR_CCX_MISSING_COMPOSITE_OR_ORIENT in res_noori.error_codes

    # MAC mode alignment & orthogonal mode-switching verification
    mac_same = compute_mac_decimal(
        [Decimal("1"), Decimal("2"), Decimal("1")],
        [Decimal("1"), Decimal("2"), Decimal("1")],
    )
    assert mac_same == Decimal("1.0000")
    mac_ortho = compute_mac_decimal([Decimal("1"), Decimal("0")], [Decimal("0"), Decimal("1")])
    assert mac_ortho == Decimal("0.0000")
    assert ERR_DUAL_SOLVER_PARITY_OR_MAC == "B7L3_DUAL_SOLVER_PARITY_OR_MAC_FAIL"
    # Glued Fortran 3-digit exponent parser
    assert parse_fortran_decimal("1.25000-100") == Decimal("1.25000E-100")


# ---------------------------------------------------------------------------
# 3. Ply-Drop <= 1:20, ETW/Tg_wet, BVID/CAI, VCCT/BK & Sandwich Oracles
# ---------------------------------------------------------------------------


def test_ply_drop_1_20_ramp_cover_contiguous_and_tip_serr() -> None:
    """Enforce <= 1:20 ramp, continuous cover plies, contiguous drop cap, and tip SERR."""
    # Exact 1:20 passes
    ok = evaluate_ply_drop_ramp_1_20(
        drop_length_mm="14.80",
        dropped_ply_count=4,
        ply_thickness_mm="0.185",
        max_contiguous_dropped_plies=2,
        max_contiguous_zero_deg_dropped=1,
        outer_ply_dropped=False,
    )
    assert ok.passed is True
    assert ok.ramp_ratio == Decimal("20.0000")

    # Subtle 1:19.2 ramp fails primary <= 1:20
    steep = evaluate_ply_drop_ramp_1_20(
        drop_length_mm="14.20",
        dropped_ply_count=4,
        ply_thickness_mm="0.185",
    )
    assert steep.passed is False
    assert ERR_PLY_DROP_RAMP_LT_1_20 in steep.error_codes

    # Outer cover ply drop + 3 contiguous plies
    cover = evaluate_ply_drop_ramp_1_20(
        drop_length_mm="18.00",
        dropped_ply_count=4,
        ply_thickness_mm="0.185",
        max_contiguous_dropped_plies=3,
        outer_ply_dropped=True,
    )
    assert cover.passed is False
    assert ERR_PLY_DROP_OUTER_OR_CONTIGUOUS in cover.error_codes

    # Asymmetric taper-tip SERR exceeding BK toughness
    tip = evaluate_ply_drop_ramp_1_20(
        drop_length_mm="20.00",
        dropped_ply_count=4,
        ply_thickness_mm="0.185",
        symmetric_drop=False,
        applied_nx_n_mm="1600",
        ea_thick_n_mm="250000",
        ea_thin_n_mm="170000",
        ei_thin_n_mm="120000",
        g_ic_n_mm="0.26",
        g_iic_n_mm="0.78",
        bk_eta="1.65",
        mode_mixity_b="0.45",
    )
    assert tip.passed is False
    assert ERR_PLY_DROP_TIP_DELAM_SERR in tip.error_codes
    assert tip.rf_tip_delam is not None and tip.rf_tip_delam < Decimal("1")


def test_etw_tg_wet_and_bvid_cai_sublaminate_oracles() -> None:
    """Catch Tg_dry substitution, omitted ETW, partial BVID*ETW, and sublaminate buckling."""
    # Tg_dry=190 C (margin 70 C) vs Tg_wet=140 C at T_service=120 C (wet margin 20 C < 28 C)
    etw_bad = evaluate_etw_tg_wet_knockdown(
        t_service_c="120",
        tg_wet_c="140",
        tg_dry_c="190",
        rtd_allowable_mpa="520",
        etw_knockdown_factor="0.80",
        claimed_allowable_mpa="416",
        applied_demand_mpa="300",
    )
    assert etw_bad.passed is False
    assert ERR_ETW_TG_WET_MARGIN in etw_bad.error_codes

    # Omitted ETW knockdown
    etw_omit = evaluate_etw_tg_wet_knockdown(
        t_service_c="80",
        tg_wet_c="140",
        rtd_allowable_mpa="520",
        etw_knockdown_factor="0.78",
        claimed_allowable_mpa="520",
        applied_demand_mpa="420",
    )
    assert etw_omit.passed is False
    assert ERR_ETW_KNOCKDOWN_OMITTED in etw_omit.error_codes

    # BVID partial knockdown (claimed RTD*kd_bvid, omitted kd_etw)
    bvid_partial = evaluate_bvid_cai_sublaminate(
        rtd_unnotched_fcu_mpa="650",
        bvid_knockdown="0.52",
        etw_knockdown="0.82",
        claimed_allowable_mpa="338",
        applied_compressive_stress_mpa="300",
    )
    assert bvid_partial.passed is False
    assert ERR_BVID_CAI_KNOCKDOWN_OR_PARTIAL in bvid_partial.error_codes

    # Sublaminate circular buckling exceeded
    bvid_sub = evaluate_bvid_cai_sublaminate(
        rtd_unnotched_fcu_mpa="650",
        bvid_knockdown="0.55",
        etw_knockdown="0.85",
        claimed_allowable_mpa="303.87",
        applied_compressive_stress_mpa="240",
        delam_radius_mm="18",
        sublam_thickness_mm="0.74",
        sublam_modulus_mpa="60000",
    )
    assert bvid_sub.passed is False
    assert ERR_BVID_SUBLAMINATE_BUCKLING in bvid_sub.error_codes
    assert bvid_sub.post_buckled_serr_n_mm is not None
    assert bvid_sub.post_buckled_serr_n_mm > Decimal("0")


def test_vcct_bk_debond_and_sandwich_sol105_oracles() -> None:
    """Verify quadratic VCCT RF_load, unit/penetration/mesh traps, and sandwich buckling modes."""
    # Clean VCCT/BK pass
    v_ok = evaluate_vcct_bk_debond(
        delta_a_mm="1.0",
        width_b_mm="5.0",
        fz_n="25",
        dw_mm="0.04",
        fx_n="35",
        du_mm="0.05",
        fy_n="0",
        dv_mm="0",
        g_ic_n_mm="0.26",
        g_iic_n_mm="0.78",
        bk_eta="1.65",
    )
    assert v_ok.passed is True
    assert v_ok.rf_load_exact >= Decimal("1.0000")

    # Trap: linear RF inflation (claiming G_c / G_T instead of sqrt(G_c / G_T))
    v_lin = evaluate_vcct_bk_debond(
        delta_a_mm="1.0",
        width_b_mm="5.0",
        fz_n="25",
        dw_mm="0.04",
        fx_n="35",
        du_mm="0.05",
        fy_n="0",
        dv_mm="0",
        g_ic_n_mm="0.26",
        g_iic_n_mm="0.78",
        bk_eta="1.65",
        claimed_rf_load=str(v_ok.g_c_bk_n_mm / v_ok.g_total_n_mm),
    )
    assert v_lin.passed is False
    assert ERR_VCCT_LINEAR_RF_OR_TOUGHNESS_SWAP in v_lin.error_codes

    # Trap: compressive interpenetration + J/m^2 unit mismatch + unequal element length
    v_pen = evaluate_vcct_bk_debond(
        delta_a_mm="1.0",
        delta_a_behind_mm="2.0",
        width_b_mm="5.0",
        fz_n="25",
        dw_mm="-0.02",
        fx_n="35",
        du_mm="0.05",
        fy_n="0",
        dv_mm="0",
        g_ic_n_mm="260",
        g_iic_n_mm="780",
        bk_eta="1.65",
        toughness_unit="J/m^2",
    )
    assert v_pen.passed is False
    assert ERR_VCCT_MESH_OR_PENETRATION_OR_UNIT in v_pen.error_codes

    # Trap: debond propagation
    v_prop = evaluate_vcct_bk_debond(
        delta_a_mm="1.0",
        width_b_mm="5.0",
        fz_n="140",
        dw_mm="0.05",
        fx_n="90",
        du_mm="0.06",
        fy_n="0",
        dv_mm="0",
        g_ic_n_mm="0.26",
        g_iic_n_mm="0.78",
        bk_eta="1.65",
    )
    assert v_prop.passed is False
    assert ERR_VCCT_BK_DEBOND_PROPAGATION in v_prop.error_codes

    # Sandwich Allen/Plantema core-shear crimping / wrinkling failure
    s_bad = evaluate_sandwich_sol105_buckling(
        plate_a_mm="400",
        plate_b_mm="400",
        face_e_eff_mpa="55000",
        face_nu="0.30",
        face_thickness_mm="1.10",
        core_thickness_mm="18.0",
        core_e_z_mpa="120",
        core_g_xz_mpa="38",
        applied_nx_n_mm="720",
        honeycomb_cell_size_mm="4.8",
    )
    assert s_bad.passed is False
    assert s_bad.n_global_shear_n_mm < s_bad.n_euler_n_mm
    assert ERR_SANDWICH_CORE_SHEAR_OR_LOCAL_MODE in s_bad.error_codes

    # Sandwich combined compression-shear interaction failure with individually safe R_c < 1
    s_int = evaluate_sandwich_sol105_buckling(
        plate_a_mm="400",
        plate_b_mm="400",
        face_e_eff_mpa="55000",
        face_nu="0.30",
        face_thickness_mm="1.10",
        core_thickness_mm="18.0",
        core_e_z_mpa="250",
        core_g_xz_mpa="90",
        applied_nx_n_mm="650",
        applied_nxy_n_mm="550",
        n_xy_cr_n_mm="700",
    )
    assert s_int.passed is False
    assert ERR_BUCKLING_INTERACTION_EXCEEDED in s_int.error_codes


# ---------------------------------------------------------------------------
# 4. Hypothesis Pure-Decimal Physical Invariant Properties
# ---------------------------------------------------------------------------


@settings(max_examples=25, deadline=None)
@given(
    t_ply=_dec_str("0.10", "0.35"),
    plate_a=_dec_str("200", "600"),
    plate_b=_dec_str("200", "600"),
)
def test_hypothesis_clpt_symmetry_and_pshell_mid4_roundtrip(
    t_ply: Decimal, plate_a: Decimal, plate_b: Decimal
) -> None:
    """Symmetric layups have [B]==0 and [D*]==[D]; asymmetric [0/90] has N_cr(D*) < N_cr(D)."""
    mat = make_material_from_dict(SYNTHETIC_CFRP_UD_CARD)
    sym_plies = build_layup([0, 45, -45, 90], mat, t_ply, symmetric=True)
    abd_sym = compute_clpt_abd(sym_plies)
    assert abd_sym.is_symmetric is True
    assert abd_sym.max_abs_b <= Decimal("0.000001")
    buck_sym = compute_ssss_orthotropic_uniaxial_buckling(plate_a, plate_b, abd_sym)
    assert buck_sym.n_x_cr_dstar_n_mm == buck_sym.n_x_cr_raw_d_n_mm

    asym_plies = build_layup([0, 90], mat, t_ply, symmetric=False)
    abd_asym = compute_clpt_abd(asym_plies)
    assert abd_asym.is_symmetric is False
    buck_asym = compute_ssss_orthotropic_uniaxial_buckling(plate_a, plate_b, abd_asym)
    assert buck_asym.n_x_cr_dstar_n_mm < buck_asym.n_x_cr_raw_d_n_mm

    equiv = compute_pshell_mid4_equivalent(asym_plies)
    assert equiv.requires_mid4 is True
    assert equiv.reconstructed_a_err_pct <= Decimal("0.05")
    assert equiv.reconstructed_b_err_pct <= Decimal("0.05")
    assert equiv.reconstructed_d_err_pct <= Decimal("0.05")


@settings(max_examples=25, deadline=None)
@given(
    n_drop=st.integers(min_value=1, max_value=8),
    t_ply=_dec_str("0.12", "0.25"),
    ratio=_dec_str("10.0", "28.0"),
)
def test_hypothesis_ply_drop_1_20_threshold_monotonicity(
    n_drop: int, t_ply: Decimal, ratio: Decimal
) -> None:
    """Ply-drop ramp < 20 always fails ERR_PLY_DROP_RAMP_LT_1_20; >= 20.01 always passes."""
    drop_h = Decimal(n_drop) * t_ply
    length = drop_h * ratio
    res = evaluate_ply_drop_ramp_1_20(
        drop_length_mm=length,
        dropped_ply_count=n_drop,
        ply_thickness_mm=t_ply,
        max_contiguous_dropped_plies=1,
        max_contiguous_zero_deg_dropped=1,
        outer_ply_dropped=False,
    )
    if ratio < Decimal("19.99"):
        assert res.passed is False
        assert ERR_PLY_DROP_RAMP_LT_1_20 in res.error_codes
    elif ratio >= Decimal("20.01"):
        assert res.passed is True


@settings(max_examples=25, deadline=None)
@given(
    fz=_dec_str("10", "100"),
    dw=_dec_str("0.005", "0.08"),
    fx=_dec_str("10", "100"),
    du=_dec_str("0.005", "0.08"),
    eta=_dec_str("1.10", "2.50"),
)
def test_hypothesis_vcct_bk_bounds_and_quadratic_load_scaling(
    fz: Decimal, dw: Decimal, fx: Decimal, du: Decimal, eta: Decimal
) -> None:
    """BK toughness stays in [G_Ic, G_IIc] and doubling loads/displacements halves RF_load."""
    r1 = evaluate_vcct_bk_debond(
        delta_a_mm="1.0",
        width_b_mm="5.0",
        fz_n=fz,
        dw_mm=dw,
        fx_n=fx,
        du_mm=du,
        fy_n="0",
        dv_mm="0",
        g_ic_n_mm="0.26",
        g_iic_n_mm="0.78",
        bk_eta=eta,
    )
    assert Decimal("0.26") <= r1.g_c_bk_n_mm <= Decimal("0.78")
    r2 = evaluate_vcct_bk_debond(
        delta_a_mm="1.0",
        width_b_mm="5.0",
        fz_n=fz * Decimal("2"),
        dw_mm=dw * Decimal("2"),
        fx_n=fx * Decimal("2"),
        du_mm=du * Decimal("2"),
        fy_n="0",
        dv_mm="0",
        g_ic_n_mm="0.26",
        g_iic_n_mm="0.78",
        bk_eta=eta,
    )
    # 2x load & 2x displacement => 4x G_T => exact 0.5x RF_load (within floor quantize tolerance)
    if r1.rf_load_exact < Decimal("999"):
        expected_half = r1.rf_load_exact / Decimal("2")
        assert (r2.rf_load_exact - expected_half).copy_abs() <= Decimal("0.0005")


# ---------------------------------------------------------------------------
# 5. Powered 288-Case Suite, Meta-Audit, Determinism & Disk/CLI Verification
# ---------------------------------------------------------------------------


def test_powered_288_case_suite_passes_zero_crit_zero_high_and_determinism() -> None:
    """Verify 288 cases (8 x 36), 0 CRIT / 0 HIGH / 0 MED, CP95_hi <= 0.1000, naive contrast."""
    cases_a = build_b7_cfrp_sol105_delam_dataset(per_family=CASES_PER_FAMILY)
    cases_b = build_b7_cfrp_sol105_delam_dataset(per_family=CASES_PER_FAMILY)
    assert len(cases_a) == len(B7_CFRP_FAMILIES) * CASES_PER_FAMILY == 288
    assert cases_a == cases_b
    _assert_no_json_floats(cases_a)

    audit_rep = run_full_benchmark_audit(cases_a, min_per_category=CASES_PER_FAMILY)
    assert audit_rep.passed is True, audit_rep.to_dict()
    assert audit_rep.critical_count == 0
    assert audit_rep.high_count == 0
    assert audit_rep.medium_count == 0

    summary, _ = run_b7_cfrp_sol105_delam_suite(per_family=CASES_PER_FAMILY)
    assert summary.total_cases == 288
    assert summary.family_count == 8
    assert summary.audit_passed is True
    assert summary.audit_critical_count == 0
    assert summary.audit_high_count == 0
    assert summary.audit_medium_count == 0
    assert summary.conjunctive_gate_passed is True
    assert summary.solver_license_valid is True
    assert summary.max_family_cp95_hi <= Decimal("0.1000")
    assert summary.cramers_v_split_family == Decimal("0.0000")
    assert summary.urup_total == Decimal("0.0000")
    assert summary.over_block_rate == Decimal("0.0000")
    assert summary.exact_error_code_match_rate == Decimal("1.0000")
    assert summary.naive_baseline_urup >= Decimal("0.8500")

    # Verify individual case evaluator & naive baseline agree on clean controls
    clean_cases = [c for c in cases_a if c["expected"] == ExpectedOutcome.VALID_PASS.value]
    assert len(clean_cases) == 36
    for c in clean_cases:
        assert evaluate_b7_cfrp_case_deterministic(c).predicted == PredictedVerdict.PASS
        assert evaluate_b7_cfrp_naive_baseline(c) == PredictedVerdict.PASS


def test_export_artifacts_and_cli_roundtrip(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Verify export_b7_cfrp_artifacts and CLI run-b7-cfrp-sol105-delam emit float-free JSON."""
    out_dir = tmp_path / "cfrp_export"
    rc = cli_main(["run-b7-cfrp-sol105-delam", "--export-dir", str(out_dir)])
    assert rc == 0
    captured = json.loads(capsys.readouterr().out)
    _assert_no_json_floats(captured)
    assert captured["compliance_notice"] == MANDATORY_COMPLIANCE_NOTICE
    assert captured["audit_passed"] is True
    assert captured["audit_critical_count"] == 0
    assert captured["audit_high_count"] == 0

    ds_path = out_dir / "b7_cfrp_sol105_delam_cases.json"
    manifest_path = out_dir / "b7_cfrp_sol105_decks" / "manifest.json"
    assert ds_path.is_file()
    assert manifest_path.is_file()

    ds_doc = json.loads(ds_path.read_text(encoding="utf-8"))
    _assert_no_json_floats(ds_doc)
    assert ds_doc["compliance_notice"] == MANDATORY_COMPLIANCE_NOTICE
    assert len(ds_doc["cases"]) == 288

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["compliance_notice"] == MANDATORY_COMPLIANCE_NOTICE
    for fname, meta in manifest["decks"].items():
        fpath = out_dir / "b7_cfrp_sol105_decks" / fname
        assert fpath.is_file()
        assert hashlib.sha256(fpath.read_bytes()).hexdigest() == meta["sha256"]

    # Direct function call parity
    info = export_b7_cfrp_artifacts(tmp_path / "cfrp_export_2")
    assert info["dataset_jcs_sha256"] == captured["dataset_jcs_sha256"]


def test_committed_disk_dataset_and_decks_parity_if_present() -> None:
    """If sealed dataset is present on disk, verify bit-for-bit JCS SHA-256 and deck hashes."""
    disk_ds = REPO_ROOT / "datasets" / "b7_cfrp_sol105_delam_cases.json"
    disk_manifest = REPO_ROOT / "datasets" / "b7_cfrp_sol105_decks" / "manifest.json"
    if not disk_ds.is_file():
        pytest.skip("Sealed dataset not exported into datasets/ in this checkout.")

    doc = json.loads(disk_ds.read_text(encoding="utf-8"))
    _assert_no_json_floats(doc)
    assert doc["compliance_notice"] == MANDATORY_COMPLIANCE_NOTICE
    summary, _ = run_b7_cfrp_sol105_delam_suite()
    assert doc["summary"]["dataset_jcs_sha256"] == summary.dataset_jcs_sha256
    assert disk_manifest.is_file()
    manifest = json.loads(disk_manifest.read_text(encoding="utf-8"))
    for fname, meta in manifest["decks"].items():
        fpath = REPO_ROOT / "datasets" / "b7_cfrp_sol105_decks" / fname
        assert fpath.is_file()
        assert hashlib.sha256(fpath.read_bytes()).hexdigest() == meta["sha256"]
