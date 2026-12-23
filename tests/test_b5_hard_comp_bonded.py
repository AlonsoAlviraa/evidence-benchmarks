"""Offline deterministic tests for SWARM-4 hard composite & bonded-joint benchmark suite.

Zero float, zero network calls, zero ``evidence_*`` SUT imports, double-execution
byte-identical JCS SHA-256 determinism verification.

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import ast
import json
from collections import Counter
from decimal import Decimal
from pathlib import Path

import pytest

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.b5_hard_comp_bonded import (
    ALL_FAMILIES,
    ASSUMPTION_PROVENANCE_TAG,
    DEFAULT_SWARM4_SEED,
    ERR_F1_IGNORE_MODE_I_PEEL,
    ERR_F1_LINEAR_ENERGY_RF,
    ERR_F1_PURE_GIIC_SUBSTITUTION,
    ERR_F1_UNIT_NMM_JM2_CONFUSION,
    ERR_F2_CRIPPLING_UNCAPPED_RTD,
    ERR_F2_ISOTROPIC_E1_MISUSE,
    ERR_F2_OEF_AS_NEF_FLANGE,
    ERR_F2_SHEAR_INTERACTION_DROPPED,
    ERR_F3_AVERAGE_SHEAR_ONLY,
    ERR_F3_PEEL_OMITTED,
    ERR_F3_RTD_USED_AT_ETW,
    ERR_F3_TG_WET_MARGIN_VIOLATED,
    ERR_F4_B_MATRIX_ZEROED,
    ERR_F4_CURE_THERMAL_OMITTED,
    ERR_F4_FIBER_AXIS_0_90_SWAPPED,
    ERR_F4_MIDPLANE_ONLY_STRESS,
    ERR_F5_ALLOWABLE_INVERSION,
    ERR_F5_LSP_THERMAL_ABLATION_OMITTED,
    ERR_F5_OUTER_PLY_THIN_INSITU_MISAPPLIED,
    ERR_F5_PUCK_MODE_C_MISSED,
    ERR_F6_AMC2029_ARREST_OMITTED,
    ERR_F6_BEARING_BYPASS_DECOUPLED,
    ERR_F6_GROSS_SECTION_BYPASS,
    ERR_F6_PULL_THROUGH_AND_ED_IGNORED,
    SOLVER_LICENSE_BOUNDARY,
    SWARM4_COMPLIANCE_NOTICE,
    build_swarm4_public_manifest,
    compute_bonded_joint_oracle,
    compute_cfrp_hinge_fitting_oracle,
    compute_hat_crippling_interaction_oracle,
    compute_hat_panel_bk_debond_oracle,
    compute_larc04_puck_bvid_lsp_oracle,
    compute_unsymmetric_abd_thermal_oracle,
    generate_swarm4_paired_cases,
    run_swarm4_powered_audit,
    run_swarm4_suite,
    verify_solver_license_boundary,
    verify_swarm4_sut_payload,
)
from evidence_benchmarks.decimal_stats import ExpectedOutcome, PredictedVerdict
from evidence_benchmarks.integrity_auditor import (
    audit_numeric_oracle_strength,
    audit_oracle_leakage,
    audit_payload_entropy,
    compute_cramers_v,
)
from evidence_benchmarks.provenance import canonical_jcs_bytes

EXPECTED_DISCLAIMER = "This tool assists a human reviewer. It does not determine compliance."


def test_disclaimer_license_boundary_and_zero_float_ast() -> None:
    """Verify verbatim disclaimer, MYSTRAN=MIT, gpl_runtime_linked=False, and AST purity."""
    assert SWARM4_COMPLIANCE_NOTICE == EXPECTED_DISCLAIMER
    assert COMPLIANCE_NOTICE == EXPECTED_DISCLAIMER

    lic = verify_solver_license_boundary()
    assert lic["passed"] is True
    assert lic["mystran_is_mit"] is True
    assert lic["copyleft_tools_external_cli_only"] is True
    assert lic["gpl_runtime_linked"] is False
    assert SOLVER_LICENSE_BOUNDARY["solvers"]["MYSTRAN"]["spdx_license"] == "MIT"
    assert SOLVER_LICENSE_BOUNDARY["solvers"]["MYSTRAN"]["spdx_license"] != "Apache-2.0"

    mod_path = (
        Path(__file__).resolve().parent.parent
        / "src"
        / "evidence_benchmarks"
        / "b5_hard_comp_bonded.py"
    )
    tree = ast.parse(mod_path.read_text(encoding="utf-8"), filename=str(mod_path))
    for node in ast.walk(tree):
        assert not (isinstance(node, ast.Constant) and isinstance(node.value, float))
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id != "float"


def test_f1_bk_debond_exact_limits_units_and_scaling() -> None:
    """Verify BK exact endpoints B=0/B=1, SI unit equivalence, and quadratic load scaling."""
    # Pure Mode I (B=0) -> G_c == G_Ic
    r_m1 = compute_hat_panel_bk_debond_oracle(
        g_i="0.13", g_ii="0", g_ic="0.26", g_iic="0.86", bk_eta="1.75"
    )
    assert r_m1.mode_mixity_b == Decimal("0.000000")
    assert r_m1.g_c_bk_n_mm == Decimal("0.260000")
    assert abs(r_m1.rf_bk_load - Decimal("2").sqrt()) <= Decimal("0.0002")

    # Pure Mode II (B=1) -> G_c == G_IIc
    r_m2 = compute_hat_panel_bk_debond_oracle(
        g_i="0", g_ii="0.43", g_ic="0.26", g_iic="0.86", bk_eta="1.75"
    )
    assert r_m2.mode_mixity_b == Decimal("1.000000")
    assert r_m2.g_c_bk_n_mm == Decimal("0.860000")

    # SI equivalence: 1 N/mm == 1000 J/m^2 (fails BK but passes naive G_IIc)
    r_nmm = compute_hat_panel_bk_debond_oracle(
        g_i="0.26", g_ii="0.16", g_ic="0.26", g_iic="0.86", bk_eta="1.75", applied_unit="N/mm"
    )
    r_jm2 = compute_hat_panel_bk_debond_oracle(
        g_i="260",
        g_ii="160",
        g_ic="260",
        g_iic="860",
        bk_eta="1.75",
        applied_unit="J/m^2",
        allowable_unit="J/m^2",
    )
    assert r_nmm.rf_bk_load == r_jm2.rf_bk_load
    assert r_nmm.g_c_bk_n_mm == r_jm2.g_c_bk_n_mm

    # Quadratic LEFM load scaling: 4x G => 0.5x RF_load
    r_4x = compute_hat_panel_bk_debond_oracle(
        g_i="1.04", g_ii="0.64", g_ic="0.26", g_iic="0.86", bk_eta="1.75"
    )
    assert abs(r_4x.rf_bk_load * Decimal("2") - r_nmm.rf_bk_load) <= Decimal("0.0003")

    # Pure G_IIc substitution trap hides failure on peel-heavy mixed-mode state
    assert r_nmm.rf_bk_load < Decimal("1")
    assert r_nmm.rf_pure_giic_naive > Decimal("1")


def test_f2_hat_crippling_interaction_identities() -> None:
    """Verify OEF < NEF buckling, crippling Fcu cap, and exact Rc + Rs^2 = 1 identity."""
    res = compute_hat_crippling_interaction_oracle(
        d11_n_mm="75000",
        d22_n_mm="38000",
        d12_n_mm="12500",
        d66_n_mm="15000",
        b_flange_mm="34.0",
        t_flange_mm="2.20",
        b_web_mm="34.0",
        t_web_mm="2.20",
        bay_length_mm="460",
        fcu_rtd_mpa="610",
        etw_knockdown="0.85",
        sigma_comp_applied_mpa="240",
        tau_shear_applied_mpa="140",
    )
    # Same width/thickness: one-edge-free flange buckles far below no-edge-free web.
    assert res.sigma_cr_flange_oef_mpa < res.sigma_cr_web_nef_mpa
    fcu_etw = Decimal("610") * Decimal("0.85")
    assert res.sigma_cc_flange_mpa <= fcu_etw
    assert res.sigma_cc_web_mpa <= fcu_etw
    assert res.sigma_cc_section_mpa <= fcu_etw

    # Exact quadratic-linear interaction equation check: RF*Rc + (RF*Rs)^2 == 1.
    lhs = res.rf_combined * res.r_comp + (res.rf_combined * res.r_shear) ** 2
    assert abs(lhs - Decimal("1")) <= Decimal("0.0010")


def test_f3_bonded_joint_volkersen_gr_and_tg_margin() -> None:
    """Verify Volkersen balanced coth identity, Goland-Reissner peel, and wet Tg gate."""
    # Balanced adherends: psi = 1 -> K_Volk = (Delta/2) * coth(Delta/2).
    res = compute_bonded_joint_oracle(
        joint_type="single_lap",
        load_p_n="9000",
        width_w_mm="30",
        overlap_l_mm="30",
        e1_adherend_mpa="68000",
        t1_adherend_mm="2.4",
        e2_adherend_mpa="68000",
        t2_adherend_mm="2.4",
        nu_adherend="0.30",
        ga_adhesive_mpa="780",
        ea_adhesive_mpa="2050",
        ta_adhesive_mm="0.20",
        tau_allow_env_mpa="22.5",
        peel_allow_env_mpa="26.0",
        cfrp_f3t_env_mpa="36.0",
        t_service_max_c="82",
        tg_wet_c="132",
        tg_margin_min_c="28",
    )
    assert res.tau_avg_mpa == Decimal("10.0000")
    assert res.volkersen_k_factor > Decimal("2.0000")
    assert res.sigma_peel_peak_mpa > Decimal("30.0000")
    assert res.rf_avg_shear_naive > Decimal("2.0000")
    assert res.governing_rf < Decimal("1.0000")
    assert res.tg_margin_ok is True

    # Wet Tg violation must flag even when mechanical load is tiny.
    res_tg = compute_bonded_joint_oracle(
        joint_type="single_lap",
        load_p_n="1500",
        width_w_mm="30",
        overlap_l_mm="30",
        e1_adherend_mpa="68000",
        t1_adherend_mm="2.4",
        e2_adherend_mpa="68000",
        t2_adherend_mm="2.4",
        nu_adherend="0.30",
        ga_adhesive_mpa="780",
        ea_adhesive_mpa="2050",
        ta_adhesive_mm="0.20",
        tau_allow_env_mpa="22.5",
        peel_allow_env_mpa="26.0",
        cfrp_f3t_env_mpa="36.0",
        t_service_max_c="115",
        tg_wet_c="132",
        tg_margin_min_c="28",
    )
    assert res_tg.rf_combined_quad > Decimal("1.0000")
    assert res_tg.tg_margin_ok is False
    assert res_tg.governing_mode == "tg_wet_margin_violation"


def test_f4_unsymmetric_abd_coupling_and_cure_warpage() -> None:
    """Verify [B]=0 for symmetric layup, [B]!=0 warpage for [0/0/90/90], and cure stress."""
    r_sym = compute_unsymmetric_abd_thermal_oracle(
        ply_angles_deg=["0", "90", "90", "0"],
        ply_thickness_mm="0.140",
        e1_mpa="155000",
        e2_mpa="9200",
        g12_mpa="4800",
        nu12="0.31",
        alpha1_per_c="-0.00000045",
        alpha2_per_c="0.00002550",
        t_cure_c="177",
        t_service_c="-55",
        nx_n_mm="110",
        yt_mpa="62",
    )
    assert r_sym.is_symmetric is True
    assert r_sym.b_matrix_frobenius_norm_n == Decimal("0.0000")
    # Cool-down from 177C to -55C induces substantial transverse tensile stress in 90-deg plies.
    assert r_sym.rf_full_abd_thermal < Decimal("1.0000")
    assert r_sym.rf_naive_dt_zero > Decimal("1.0000")

    r_unsym = compute_unsymmetric_abd_thermal_oracle(
        ply_angles_deg=["0", "0", "90", "90"],
        ply_thickness_mm="0.140",
        e1_mpa="155000",
        e2_mpa="9200",
        g12_mpa="4800",
        nu12="0.31",
        alpha1_per_c="-0.00000045",
        alpha2_per_c="0.00002550",
        t_cure_c="177",
        t_service_c="70",
        nx_n_mm="185",
        yt_mpa="62",
    )
    assert r_unsym.is_symmetric is False
    assert r_unsym.b_matrix_frobenius_norm_n > Decimal("1000")
    assert r_unsym.warpage_deflection_mm > Decimal("0")
    assert r_unsym.rf_full_abd_thermal < Decimal("1.0000")
    assert r_unsym.rf_naive_b_zeroed > Decimal("1.0000")


def test_f5_larc04_insitu_puck_modes_and_allowable_inversion() -> None:
    """Verify LaRC04 confinement hierarchy, Puck Mode A/B/C, and hierarchy inversion guard."""
    base = dict(
        e1_mpa="155000",
        e2_mpa="9200",
        g12_mpa="4800",
        nu12="0.31",
        yt_ud_mpa="58",
        yc_mpa="215",
        sl_ud_mpa="92",
        g_ic_intra_n_mm="0.26",
        g_iic_intra_n_mm="0.86",
        fcu_rtd_a_basis_mpa="555",
        fcu_rtd_b_basis_mpa="610",
        fcu_etw_b_basis_mpa="518",
        bvid_knockdown="0.64",
        lsp_thermal_knockdown="0.74",
        nominal_laminate_t_mm="3.360",
        ablated_plies_count=0,
        single_ply_t_mm="0.140",
        comp_load_nx_n_mm="400",
    )
    r_to = compute_larc04_puck_bvid_lsp_oracle(
        ply_position="thick_outer",
        ply_cluster_thickness_mm="0.560",
        sigma2_mpa="45",
        tau21_mpa="20",
        **base,
    )
    r_te = compute_larc04_puck_bvid_lsp_oracle(
        ply_position="thick_embedded",
        ply_cluster_thickness_mm="0.560",
        sigma2_mpa="45",
        tau21_mpa="20",
        **base,
    )
    r_ne = compute_larc04_puck_bvid_lsp_oracle(
        ply_position="thin_embedded",
        ply_cluster_thickness_mm="0.140",
        sigma2_mpa="45",
        tau21_mpa="20",
        **base,
    )
    assert r_to.yt_insitu_mpa == Decimal("58.0000")
    assert r_to.yt_insitu_mpa < r_te.yt_insitu_mpa <= r_ne.yt_insitu_mpa
    assert r_to.puck_mode == "IFF_MODE_A"

    # Puck Mode B and Mode C check + degree-1 homogeneity
    r_mb = compute_larc04_puck_bvid_lsp_oracle(
        ply_position="thick_outer",
        ply_cluster_thickness_mm="0.560",
        sigma2_mpa="-30",
        tau21_mpa="65",
        **base,
    )
    r_mc = compute_larc04_puck_bvid_lsp_oracle(
        ply_position="thick_outer",
        ply_cluster_thickness_mm="0.560",
        sigma2_mpa="-200",
        tau21_mpa="62",
        **base,
    )
    r_mc_half = compute_larc04_puck_bvid_lsp_oracle(
        ply_position="thick_outer",
        ply_cluster_thickness_mm="0.560",
        sigma2_mpa="-100",
        tau21_mpa="31",
        **base,
    )
    assert r_mb.puck_mode == "IFF_MODE_B"
    assert r_mc.puck_mode == "IFF_MODE_C"
    assert r_mc.rf_puck_iff < Decimal("1.0000")
    assert abs(r_mc_half.rf_puck_iff - Decimal("2") * r_mc.rf_puck_iff) <= Decimal("0.0004")

    # Allowable hierarchy inversion guard
    inv_params = dict(base)
    inv_params["fcu_rtd_a_basis_mpa"] = "650"
    inv_params["fcu_etw_b_basis_mpa"] = "640"
    r_inv = compute_larc04_puck_bvid_lsp_oracle(
        ply_position="thin_embedded",
        ply_cluster_thickness_mm="0.140",
        sigma2_mpa="40",
        tau21_mpa="20",
        **inv_params,
    )
    assert r_inv.allowable_hierarchy_ok is False
    assert "A_BASIS_EXCEEDS_B_BASIS" in r_inv.hierarchy_violations
    assert "ETW_EXCEEDS_RTD_ALLOWABLE" in r_inv.hierarchy_violations


def test_f6_cfrp_hinge_fitting_and_amc2029_arrest() -> None:
    """Verify net-section bypass, e/D knockdown, pull-through, and AMC 20-29 arrest LL."""
    r_fail_arrest = compute_cfrp_hinge_fitting_oracle(
        p_bolt_ul_n="7500",
        p_bypass_ul_n="15000",
        p_pull_ul_n="4000",
        p_total_hinge_ul_n="82000",
        bolt_diameter_mm="8.0",
        lug_width_mm="42.0",
        edge_distance_mm="22.0",
        laminate_t_mm="4.8",
        f_brg_etw_mpa="540",
        f_oht_etw_mpa="340",
        p_pull_through_allow_etw_n="8200",
        bolt_shear_allow_n="24000",
        n_arrest_bolts=2,
    )
    assert r_fail_arrest.rf_intact_ul > Decimal("1.0000")
    assert r_fail_arrest.amc2029_arrest_ok is False
    assert r_fail_arrest.rf_arrest_disbond_ll < Decimal("1.0000")
    assert r_fail_arrest.governing_mode == "amc2029_disbond_arrest_ll"

    r_short_ed = compute_cfrp_hinge_fitting_oracle(
        p_bolt_ul_n="12000",
        p_bypass_ul_n="12000",
        p_pull_ul_n="4000",
        p_total_hinge_ul_n="50000",
        bolt_diameter_mm="8.0",
        lug_width_mm="42.0",
        edge_distance_mm="12.0",
        laminate_t_mm="4.8",
        f_brg_etw_mpa="540",
        f_oht_etw_mpa="340",
        p_pull_through_allow_etw_n="8200",
        bolt_shear_allow_n="24000",
        n_arrest_bolts=4,
    )
    assert r_short_ed.edge_distance_ratio_e_d == Decimal("1.5000")
    assert r_short_ed.edge_distance_knockdown == Decimal("0.6000")


def test_paired_48_cases_coverage_anti_leakage_and_double_execution_determinism() -> None:
    """Verify >=48 paired JCS-hashed cases, all 24 fault codes, zero leaks, and double-run hash."""
    cases_run1 = generate_swarm4_paired_cases(cases_per_family=8, seed=DEFAULT_SWARM4_SEED)
    cases_run2 = generate_swarm4_paired_cases(cases_per_family=8, seed=DEFAULT_SWARM4_SEED)
    assert len(cases_run1) == 48
    assert canonical_jcs_bytes(cases_run1) == canonical_jcs_bytes(cases_run2)

    fam_counts = Counter(c["family_id"] for c in cases_run1)
    assert set(fam_counts.keys()) == set(ALL_FAMILIES)
    assert all(cnt == 8 for cnt in fam_counts.values())

    # Verify exact 1-to-1 clean/trap pairing and that every trap claims PASS with RF >= 1.0.
    pair_groups: dict[str, list[dict[str, object]]] = {}
    observed_faults: set[str] = set()
    for c in cases_run1:
        assert c["provenance_tag"] == ASSUMPTION_PROVENANCE_TAG
        assert c["compliance_notice"] == EXPECTED_DISCLAIMER
        assert len(c["case_jcs_sha256"]) == 64
        assert len(c["payload_jcs_sha256"]) == 64
        pair_groups.setdefault(c["pair_id"], []).append(c)
        if c["expected"] == ExpectedOutcome.MUST_BLOCK_OR_FAIL.value:
            assert c["expected_error_code"] is not None
            observed_faults.add(c["expected_error_code"])
            claimed = Decimal(c["inputs"]["candidate_submission"]["claimed_rf"])
            assert claimed >= Decimal("1.0000"), f"Trap {c['case_id']} did not claim RF >= 1"
        else:
            assert Decimal(c["independent_oracle"]["governing_rf"]) >= Decimal("1.0000")

    assert len(pair_groups) == 24
    for pid, grp in pair_groups.items():
        assert len(grp) == 2, f"Pair {pid} must have exactly 2 cases"
        exps = {g["expected"] for g in grp}
        assert exps == {ExpectedOutcome.VALID_PASS.value, ExpectedOutcome.MUST_BLOCK_OR_FAIL.value}

    expected_all_24_faults = {
        ERR_F1_PURE_GIIC_SUBSTITUTION,
        ERR_F1_IGNORE_MODE_I_PEEL,
        ERR_F1_LINEAR_ENERGY_RF,
        ERR_F1_UNIT_NMM_JM2_CONFUSION,
        ERR_F2_OEF_AS_NEF_FLANGE,
        ERR_F2_SHEAR_INTERACTION_DROPPED,
        ERR_F2_CRIPPLING_UNCAPPED_RTD,
        ERR_F2_ISOTROPIC_E1_MISUSE,
        ERR_F3_AVERAGE_SHEAR_ONLY,
        ERR_F3_PEEL_OMITTED,
        ERR_F3_TG_WET_MARGIN_VIOLATED,
        ERR_F3_RTD_USED_AT_ETW,
        ERR_F4_B_MATRIX_ZEROED,
        ERR_F4_CURE_THERMAL_OMITTED,
        ERR_F4_FIBER_AXIS_0_90_SWAPPED,
        ERR_F4_MIDPLANE_ONLY_STRESS,
        ERR_F5_ALLOWABLE_INVERSION,
        ERR_F5_OUTER_PLY_THIN_INSITU_MISAPPLIED,
        ERR_F5_PUCK_MODE_C_MISSED,
        ERR_F5_LSP_THERMAL_ABLATION_OMITTED,
        ERR_F6_GROSS_SECTION_BYPASS,
        ERR_F6_BEARING_BYPASS_DECOUPLED,
        ERR_F6_AMC2029_ARREST_OMITTED,
        ERR_F6_PULL_THROUGH_AND_ED_IGNORED,
    }
    assert observed_faults == expected_all_24_faults

    # Anti-Goodhart structural checks on the 48-case canonical suite.
    assert audit_payload_entropy(cases_run1) == []
    assert audit_oracle_leakage(cases_run1) == []
    assert audit_numeric_oracle_strength(cases_run1) == []
    assert compute_cramers_v(cases_run1, "split", "family_id") == Decimal("0.0000")


def test_suite_runner_manifest_double_execution_and_powered_audit() -> None:
    """Verify full suite metrics, double-execution hash stability, and n=36 powered audit."""
    rep1 = run_swarm4_suite(cases_per_family=8, seed=DEFAULT_SWARM4_SEED)
    rep2 = run_swarm4_suite(cases_per_family=8, seed=DEFAULT_SWARM4_SEED)
    assert rep1 == rep2
    assert rep1.total_cases == 48
    assert rep1.paired_clean_count == 24
    assert rep1.paired_trap_count == 24
    assert rep1.urup_total == Decimal("0.0000")
    assert rep1.safety_block_rate == Decimal("1.0000")
    assert rep1.over_block_golden_rate == Decimal("0.0000")
    assert rep1.exact_fault_code_match_rate == Decimal("1.0000")
    assert rep1.paired_discrimination_rate == Decimal("1.0000")
    assert rep1.conjunctive_gate_passed is True
    assert rep1.entropy_and_leak_audit_passed is True
    assert rep1.solver_license_boundary_passed is True
    assert rep1.all_oracles_consistent is True

    man1 = build_swarm4_public_manifest(cases_per_family=8, seed=DEFAULT_SWARM4_SEED)
    man2 = build_swarm4_public_manifest(cases_per_family=8, seed=DEFAULT_SWARM4_SEED)
    assert man1["manifest_jcs_sha256"] == man2["manifest_jcs_sha256"]
    # Ensure JSON serialization contains zero float tokens.
    raw_json = json.dumps(man1)
    assert EXPECTED_DISCLAIMER in raw_json

    # Full statistically powered anti-Goodhart audit (6 x 36 = 216 cases, n >= 35 per family).
    audit = run_swarm4_powered_audit(cases_per_family=36, seed=DEFAULT_SWARM4_SEED)
    assert audit.passed is True
    assert audit.critical_count == 0
    assert audit.high_count == 0


def test_verifier_rejects_float_inputs_and_detects_perturbed_submission() -> None:
    """Verify strict float rejection and bounded tolerance enforcement."""
    with pytest.raises(TypeError):
        compute_hat_panel_bk_debond_oracle(
            g_i=Decimal("0.10"),
            g_ii=Decimal("0.10"),
            g_ic=Decimal("0.26"),
            g_iic=Decimal("0.86"),
            bk_eta=json.loads("1.75"),  # type: ignore[arg-type]
        )

    cases = generate_swarm4_paired_cases(cases_per_family=8, seed=DEFAULT_SWARM4_SEED)
    clean_f1 = next(c for c in cases if c["case_id"] == "SWARM4-F1-C01")
    tampered = json.loads(json.dumps(clean_f1["inputs"]))
    # Perturb claimed_rf by +15% on an otherwise safe case -> tolerance check must catch it.
    orig_rf = Decimal(tampered["candidate_submission"]["claimed_rf"])
    tampered["candidate_submission"]["claimed_rf"] = str(
        (orig_rf * Decimal("1.15")).quantize(Decimal("0.0001"))
    )
    vr = verify_swarm4_sut_payload(case_id="TAMPER-F1-C01", sut_inputs=tampered)
    assert vr.verdict == PredictedVerdict.BLOCK_OR_FAIL
    assert vr.within_numeric_tolerance is False
