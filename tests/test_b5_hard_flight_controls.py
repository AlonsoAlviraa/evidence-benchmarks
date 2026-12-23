"""Offline, deterministic, double-execution pytest suite for B5-HARD-FLIGHT-CONTROLS (Swarm-8).

Verifies:
  1. Pure-Decimal trigonometry, NIST SP 811 unit conversions, and ISQ KoQ guards.
  2. Governance: verbatim compliance disclaimer, MYSTRAN=MIT, CalculiX=GPL-2.0-only
     (CLI-only, gpl_runtime_linked=False), gmsh=AGPL-3.0-or-later, gemini-4-neon
     exclusion, <= EUR 10.00 live budget cap, ASSUMPTION tags, and zero SUT imports.
  3. Exact analytical physics invariants across all 6 flight-control & actuator families:
     - F1: Pushrod buckling (Euler vs Parabolic Johnson continuity at KL/r == C_c).
     - F2: Hydraulic cylinder (exact triaxial Lamé Von Mises identity + thread Kt).
     - F3: Control clevis (double shear, e/D bearing knockdown, 40-deg tear-out,
           net section, and spherical rod-end bearing friction moment M_fric).
     - F4: Limit vs Ultimate (SF=1.50), fitting factor (1.15/1.20), & 1-cos gust.
     - F5: Dual load-path / fail-safe (CS-25.671/CS-29.671 leak & jam single-branch RF).
     - F6: Backlash, torsional stiffness & unit-invariance (psi/MPa/bar, in/mm, deg/rad).
  4. Curated 6 x 8 = 48 paired suite (double-execution bit-exact JCS SHA-256,
     over_block_rate == 0.0000, naive URUP == 1.0000, Cramer's V == 0.0000).
  5. Powered 6 x 36 = 216 suite passing full meta-audit (0 CRITICAL / 0 HIGH,
     Clopper-Pearson 95% HI <= 0.1000).
  6. Fail-closed validation on invalid physical domains.

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import json
import sys
from decimal import Decimal, localcontext
from pathlib import Path
from typing import Any

import pytest

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.decimal_stats import ExpectedOutcome, PredictedVerdict
from evidence_benchmarks.integrity_auditor import (
    audit_numeric_oracle_strength,
    audit_oracle_leakage,
    audit_payload_entropy,
    audit_runner_source_code,
)
from evidence_benchmarks.provenance import canonical_jcs_bytes, sha256_jcs
from evidence_benchmarks.suites.b5_hard_flight_controls import (
    DEFAULT_SWARM8_SEED,
    ERR_CLEVIS_MODES_OR_FRICTION,
    ERR_FAILSAFE_HIDDEN_BRANCH,
    ERR_HYDRAULIC_THINWALL_OR_THREAD,
    ERR_LOAD_FACTORS_OR_GUST_1COS,
    ERR_PUSHROD_EULER_IN_JOHNSON,
    ERR_STIFFNESS_BACKLASH_UNIT_TRAP,
    FAMILY_IDS,
    FITTING_FACTOR_BEARING,
    FITTING_FACTOR_STANDARD,
    LIVE_BUDGET_POLICY,
    MANDATORY_COMPLIANCE_NOTICE,
    MAX_LIVE_BUDGET_EUR,
    OFFLINE_SUITE_COST_EUR,
    PI_DEC,
    POLICY_EXCLUDED_MODELS,
    PROVENANCE_TAG_ASSUMPTION,
    SOLVER_TOOLCHAIN_GOVERNANCE,
    SYNTH_15_5PH_ACTUATOR_CARD,
    SYNTH_4340_PIN_SHANK_CARD,
    SYNTH_AL7075_PUSHROD_CARD,
    SYNTH_TI6AL4V_CLEVIS_CARD,
    ULTIMATE_SAFETY_FACTOR,
    build_swarm8_public_manifest,
    compute_backlash_stiffness_units_oracle,
    compute_clevis_spherical_oracle,
    compute_dual_loadpath_failsafe_oracle,
    compute_hydraulic_cylinder_oracle,
    compute_load_envelope_gust_oracle,
    compute_pushrod_buckling_oracle,
    convert_flight_control_unit,
    dec_cos_deg,
    dec_cos_rad,
    dec_sin_deg,
    dec_sqrt,
    evaluate_naive_linear_agent_baseline,
    generate_b5_hard_flight_controls_dataset,
    run_b5_hard_flight_controls_suite,
    validate_live_budget_plan,
    verify_case_from_inputs_only,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def _assert_no_python_floats(obj: Any, path: str = "$") -> None:
    """Recursively verify zero Python float instances exist in any payload."""
    assert not isinstance(obj, float), f"Forbidden Python float at {path}: {obj!r}"
    if isinstance(obj, dict):
        for k, v in obj.items():
            _assert_no_python_floats(v, f"{path}.{k}")
    elif isinstance(obj, (list, tuple)):
        for i, item in enumerate(obj):
            _assert_no_python_floats(item, f"{path}[{i}]")


# =============================================================================
# 1. Pure-Decimal Kernel & Governance Invariants
# =============================================================================


def test_pure_decimal_trigonometry_and_unit_conversions() -> None:
    """Pythagorean identity holds to < 1e-35 and NIST SP 811 conversions are exact."""
    for deg_str in ("0", "15", "30", "40", "45", "60", "75", "90", "180"):
        deg = Decimal(deg_str)
        s = dec_sin_deg(deg)
        c = dec_cos_deg(deg)
        assert isinstance(s, Decimal) and isinstance(c, Decimal)
        with localcontext() as ctx:
            ctx.prec = 46
            err = abs(s * s + c * c - Decimal("1"))
        assert err < Decimal("1e-35"), f"Pythagorean error at {deg_str} deg: {err}"

    assert dec_sin_deg(Decimal("30")) == Decimal("0.5")
    assert dec_cos_deg(Decimal("60")) == Decimal("0.5")
    assert abs(dec_cos_rad(PI_DEC) + Decimal("1")) < Decimal("1e-35")

    assert convert_flight_control_unit("10", "bar", "pressure") == Decimal("1.0")
    assert convert_flight_control_unit("1", "in", "length") == Decimal("25.4")
    assert convert_flight_control_unit("1000", "psi", "pressure") == Decimal("6.894757293168361")
    with localcontext() as ctx:
        ctx.prec = 46
        rad_180 = convert_flight_control_unit("180", "deg", "angle")
        assert abs(rad_180 - PI_DEC) < Decimal("1e-35")


def test_governance_disclaimer_licenses_budget_and_isolation() -> None:
    """Verify disclaimer, solver licenses, live budget cap, gemini-4-neon exclusion, isolation."""
    expected_notice = "This tool assists a human reviewer. It does not determine compliance."
    assert expected_notice == MANDATORY_COMPLIANCE_NOTICE
    assert expected_notice == COMPLIANCE_NOTICE

    # MYSTRAN == MIT (never Apache-2.0); CalculiX == GPL-2.0-only (CLI only); gmsh == AGPL-3.0+
    assert SOLVER_TOOLCHAIN_GOVERNANCE["MYSTRAN"]["spdx_license"] == "MIT"
    assert SOLVER_TOOLCHAIN_GOVERNANCE["MYSTRAN"]["spdx_license"] != "Apache-2.0"
    assert SOLVER_TOOLCHAIN_GOVERNANCE["MYSTRAN"]["gpl_runtime_linked"] is False

    for tool_name, spdx in (
        ("CalculiX", "GPL-2.0-only"),
        ("gmsh", "AGPL-3.0-or-later"),
        ("OpenCourant", "AGPL-3.0-only"),
    ):
        entry = SOLVER_TOOLCHAIN_GOVERNANCE[tool_name]
        assert entry["spdx_license"] == spdx
        assert entry["execution_mode"] == "external_cli_only"
        assert entry["gpl_runtime_linked"] is False

    # Live budget policy: exclude gemini-4-neon & enforce <= EUR 10.00
    assert "gemini-4-neon" in POLICY_EXCLUDED_MODELS
    assert Decimal("10.00") == MAX_LIVE_BUDGET_EUR
    assert Decimal("0.00") == OFFLINE_SUITE_COST_EUR
    assert LIVE_BUDGET_POLICY["commercial_gtm_included"] is False

    ok_neon, reason_neon = validate_live_budget_plan("gemini-4-neon", Decimal("1.00"))
    assert not ok_neon and "policy_excluded_model" in reason_neon
    ok_neon_case, _ = validate_live_budget_plan("  GEMINI-4-NEON ", Decimal("0.50"))
    assert not ok_neon_case

    ok_over, reason_over = validate_live_budget_plan("gemini-2.5-flash", Decimal("10.01"))
    assert not ok_over and "budget_exceeds_10eur_cap" in reason_over

    ok_valid, reason_valid = validate_live_budget_plan("gemini-2.5-flash", Decimal("9.50"))
    assert ok_valid and reason_valid == "ok"

    # All synthetic material cards explicitly tagged ASSUMPTION
    for card in (
        SYNTH_AL7075_PUSHROD_CARD,
        SYNTH_15_5PH_ACTUATOR_CARD,
        SYNTH_TI6AL4V_CLEVIS_CARD,
        SYNTH_4340_PIN_SHANK_CARD,
    ):
        assert card["provenance_tag"] == PROVENANCE_TAG_ASSUMPTION
        assert "ASSUMPTION" in card["assumption_note"]

    # Zero forbidden evidence_* SUT modules loaded in sys.modules
    forbidden_prefixes = (
        "evidence_layer",
        "evidence_calc",
        "evidence_eval",
        "evidence_kernel",
        "evidence_coverage",
        "evidence_domain",
        "evidence_ingest",
        "evidence_api",
    )
    for mod_name in sys.modules:
        root = mod_name.split(".")[0]
        assert root not in forbidden_prefixes, f"Forbidden SUT module imported: {mod_name}"

    # Static AST audit of our suite & test source files has 0 findings
    suite_path = REPO_ROOT / "src" / "evidence_benchmarks" / "suites" / "b5_hard_flight_controls.py"
    test_path = REPO_ROOT / "tests" / "test_b5_hard_flight_controls.py"
    assert audit_runner_source_code(suite_path.read_text(encoding="utf-8"), suite_path.name) == []
    assert audit_runner_source_code(test_path.read_text(encoding="utf-8"), test_path.name) == []


# =============================================================================
# 2. Family 1 Oracle: Actuator Pushrod Buckling (Euler vs Parabolic Johnson)
# =============================================================================


def test_f1_pushrod_johnson_euler_continuity_and_short_column_trap() -> None:
    """Verify exact continuity at KL/r == C_c and Euler unconservatism for KL/r < C_c."""
    e_mpa = Decimal("71700")
    f_cy = Decimal("470")
    d_o = Decimal("30.0")
    d_i = Decimal("24.0")

    with localcontext() as ctx:
        ctx.prec = 46
        r_g = dec_sqrt((d_o * d_o + d_i * d_i) / Decimal("16"))
        c_c = dec_sqrt((Decimal("2") * PI_DEC * PI_DEC * e_mpa) / f_cy)
        l_at_cc = c_c * r_g

    # Exactly at transition slenderness C_c: sigma_Johnson == sigma_Euler == F_cy / 2
    res_cc = compute_pushrod_buckling_oracle(
        outer_diameter_mm=d_o,
        inner_diameter_mm=d_i,
        length_mm=l_at_cc,
        end_fixity_k=Decimal("1.0"),
        p_comp_n=Decimal("50000"),
        e_mpa=e_mpa,
        f_cy_mpa=f_cy,
    )
    with localcontext() as ctx:
        ctx.prec = 46
        assert abs(res_cc.sigma_johnson_mpa - res_cc.sigma_euler_mpa) < Decimal("1e-30")
        assert abs(res_cc.sigma_johnson_mpa - (f_cy / Decimal("2"))) < Decimal("1e-30")

    # Intermediate short rod (KL/r < C_c): Euler vastly over-predicts sigma_cr
    res_short = compute_pushrod_buckling_oracle(
        outer_diameter_mm=d_o,
        inner_diameter_mm=d_i,
        length_mm=Decimal("320.0"),
        end_fixity_k=Decimal("1.0"),
        p_comp_n=Decimal("115000"),
        e_mpa=e_mpa,
        f_cy_mpa=f_cy,
    )
    assert res_short.buckling_regime == "johnson_intermediate"
    assert res_short.slenderness_kl_r < res_short.critical_slenderness_cc
    assert res_short.sigma_euler_mpa > f_cy  # Physically impossible Euler stress > F_cy!
    assert res_short.sigma_johnson_mpa < f_cy
    assert res_short.rf_euler_naive > Decimal("1.20")
    assert res_short.rf_governing < Decimal("0.95")

    # Slender rod (KL/r > C_c): Euler governs
    res_slender = compute_pushrod_buckling_oracle(
        outer_diameter_mm=d_o,
        inner_diameter_mm=d_i,
        length_mm=Decimal("780.0"),
        end_fixity_k=Decimal("1.0"),
        p_comp_n=Decimal("25000"),
        e_mpa=e_mpa,
        f_cy_mpa=f_cy,
    )
    assert res_slender.buckling_regime == "euler_slender"
    assert res_slender.sigma_cr_mpa == res_slender.sigma_euler_mpa


# =============================================================================
# 3. Family 2 Oracle: Thick-Walled Hydraulic Cylinder (Lamé + Thread Kt)
# =============================================================================


def test_f2_hydraulic_cylinder_lame_exact_identity_and_thread_kt() -> None:
    """Verify closed-form Lamé Von Mises identity sqrt(3)*p_i*k^2/(k^2-1) and thread Kt."""
    r_i = Decimal("25.0")
    r_o = Decimal("33.0")
    p_i = Decimal("220.0")
    res = compute_hydraulic_cylinder_oracle(
        inner_radius_mm=r_i,
        outer_radius_mm=r_o,
        thread_root_radius_mm=Decimal("28.5"),
        internal_pressure_mpa=p_i,
        thread_kt=Decimal("3.00"),
        f_allow_barrel_mpa=Decimal("1000"),
        f_allow_thread_mpa=Decimal("1070"),
    )
    assert res.is_thick_wall is True
    assert res.wall_ratio_k == Decimal("1.32")
    assert res.sigma_radial_inner_mpa == -p_i
    assert res.sigma_hoop_inner_mpa > res.sigma_thin_wall_naive_mpa
    assert res.sigma_vm_lame_inner_mpa > res.sigma_thin_wall_naive_mpa

    # Algebraic identity for closed-end Lamé inner-bore Von Mises stress
    with localcontext() as ctx:
        ctx.prec = 46
        k = r_o / r_i
        closed_form_vm = (dec_sqrt(Decimal("3")) * p_i * k * k) / (k * k - Decimal("1"))
        assert abs(res.sigma_vm_lame_inner_mpa - closed_form_vm) < Decimal("1e-30")

    # Thin-wall trap would say RF > 1.35 while true Lamé < 1.15 and thread Kt < 0.70
    assert res.rf_barrel_thin_naive > res.rf_barrel_lame
    assert res.rf_thread_nom_naive > Decimal("1.50")
    assert res.rf_thread_peak < Decimal("0.80")
    assert res.governing_mode == "end_cap_thread_root_kt"


# =============================================================================
# 4. Family 3 Oracle: Clevis Modes & Spherical Rod-End Friction
# =============================================================================


def test_f3_clevis_all_five_modes_and_spherical_friction_moment() -> None:
    """Verify e/D bearing knockdown, 40-deg tear-out, and spherical friction bending."""
    # Seized spherical bearing (mu = 0.26) collapses shank RF while axial-only RF > 1.8
    res_seized = compute_clevis_spherical_oracle(
        p_ult_n=Decimal("135000"),
        fitting_factor=FITTING_FACTOR_STANDARD,
        d_pin_mm=Decimal("16.0"),
        ear_thickness_t_mm=Decimal("9.0"),
        ear_width_w_mm=Decimal("44.0"),
        edge_dist_e_mm=Decimal("30.0"),
        d_ball_mm=Decimal("30.4"),
        d_shank_mm=Decimal("18.5"),
        mu_spherical=Decimal("0.26"),
        f_tu_ear_mpa=Decimal("950"),
        f_su_ear_mpa=Decimal("550"),
        f_bru_ear_mpa=Decimal("1420"),
        f_su_pin_mpa=Decimal("745"),
        f_tu_shank_mpa=Decimal("1240"),
    )
    assert res_seized.k_ed_bearing == Decimal("1")  # e/D = 1.875 >= 1.5
    assert res_seized.m_friction_nmm > Decimal("0")
    assert res_seized.rf_shank_axial_only_naive > Decimal("2.0")
    assert res_seized.rf_shank_friction < Decimal("0.85")
    assert res_seized.governing_mode == "shank_spherical_friction"

    # Short e/D (< 1.5) triggers bearing knockdown K_{e/D} < 1 and 40-deg tear-out penalty
    res_short_e = compute_clevis_spherical_oracle(
        p_ult_n=Decimal("68000"),
        fitting_factor=FITTING_FACTOR_STANDARD,
        d_pin_mm=Decimal("16.0"),
        ear_thickness_t_mm=Decimal("8.0"),
        ear_width_w_mm=Decimal("44.0"),
        edge_dist_e_mm=Decimal("17.0"),
        d_ball_mm=Decimal("30.4"),
        d_shank_mm=Decimal("24.0"),
        mu_spherical=Decimal("0.04"),
        f_tu_ear_mpa=Decimal("540"),
        f_su_ear_mpa=Decimal("310"),
        f_bru_ear_mpa=Decimal("780"),
        f_su_pin_mpa=Decimal("745"),
        f_tu_shank_mpa=Decimal("1240"),
    )
    assert res_short_e.k_ed_bearing < Decimal("1")
    assert res_short_e.rf_tearout < res_short_e.rf_tearout_naive_no_40deg


# =============================================================================
# 5. Family 4 Oracle: Limit/Ultimate (SF=1.5), Fitting Factor & 1-cos Gust
# =============================================================================


def test_f4_load_envelope_sf15_fitting_factor_and_1cos_gust_profile() -> None:
    """Verify exact 1-cos gust values at s=0, H/2, H, 2H and SF=1.50 * FF scaling."""
    h_grad = Decimal("50.0")
    u_ds = Decimal("16.0")
    common = dict(
        aircraft_basis="CS-25",
        p_1g_n=Decimal("10000"),
        nz_maneuver_limit=Decimal("2.50"),
        gust_u_ds_mps=u_ds,
        gust_gradient_h_m=h_grad,
        gust_sensitivity_kg=Decimal("0.20"),
        fitting_factor=FITTING_FACTOR_BEARING,
        area_sec_mm2=Decimal("220.0"),
        f_ty_mpa=Decimal("460"),
        f_tu_mpa=Decimal("540"),
    )
    res_0 = compute_load_envelope_gust_oracle(gust_eval_s_m=Decimal("0"), **common)
    res_half = compute_load_envelope_gust_oracle(gust_eval_s_m=Decimal("25.0"), **common)
    res_peak = compute_load_envelope_gust_oracle(gust_eval_s_m=h_grad, **common)
    res_2h = compute_load_envelope_gust_oracle(gust_eval_s_m=Decimal("100.0"), **common)

    with localcontext() as ctx:
        ctx.prec = 46
        assert abs(res_0.gust_profile_at_s_mps) < Decimal("1e-35")
        assert abs(res_half.gust_profile_at_s_mps - Decimal("8.0")) < Decimal("1e-35")
        assert abs(res_peak.gust_profile_at_s_mps - u_ds) < Decimal("1e-35")
        assert abs(res_2h.gust_profile_at_s_mps) < Decimal("1e-35")

    # Gust dominates: nz_gust = 1 + 0.20 * 16 = 4.20 > 2.50 maneuver
    assert res_half.nz_governing_limit == Decimal("4.20")
    assert res_half.governing_case == "gust_1cos"
    # P_ult_des == 1.50 * 1.20 * 4.20 * 10000 == 75600 N
    assert res_half.p_limit_design_n == Decimal("50400.000")
    assert res_half.p_ultimate_design_n == Decimal("75600.00000")
    assert res_half.p_ultimate_design_n == ULTIMATE_SAFETY_FACTOR * res_half.p_limit_design_n


# =============================================================================
# 6. Family 5 Oracle: Dual Load-Path / Fail-Safe (Leak & Jam Hidden Branch)
# =============================================================================


def test_f5_dual_loadpath_failsafe_exposes_hidden_single_branch_failure() -> None:
    """Confirm summed & mean RFs stay > 1.0 while weaker single branch fails < 1.0."""
    res_leak = compute_dual_loadpath_failsafe_oracle(
        failure_scenario="hydraulic_leak",
        p_intact_total_n=Decimal("40000"),
        share_alpha_a=Decimal("0.50"),
        p_allow_a_n=Decimal("78000"),
        p_allow_b_n=Decimal("42000"),
        phi_csf=Decimal("0.85"),
        k_dyn=Decimal("1.15"),
        k_residual=Decimal("1.20"),
        eta_dmg_a=Decimal("0.92"),
        eta_dmg_b=Decimal("0.75"),
    )
    assert res_leak.rf_intact_summed_naive == Decimal("3.0")
    assert res_leak.rf_failsafe_a > Decimal("1.40")
    assert res_leak.rf_failsafe_mean_naive > Decimal("1.05")
    assert res_leak.rf_failsafe_b < Decimal("0.75")
    assert res_leak.rf_governing == res_leak.rf_failsafe_b
    assert res_leak.governing_branch == "branch_b_failsafe"

    res_jam = compute_dual_loadpath_failsafe_oracle(
        failure_scenario="actuator_jam",
        p_intact_total_n=Decimal("40000"),
        share_alpha_a=Decimal("0.50"),
        p_allow_a_n=Decimal("90000"),
        p_allow_b_n=Decimal("48000"),
        phi_csf=Decimal("0.85"),
        k_dyn=Decimal("1.00"),
        k_residual=Decimal("1.20"),
        eta_dmg_a=Decimal("0.90"),
        eta_dmg_b=Decimal("0.78"),
        f_jam_fight_n=Decimal("12000"),
    )
    # P_fail = 1.20 * (0.85*40000 + 12000) = 55200 N
    assert res_jam.p_failsafe_redistributed_n == Decimal("55200.00")
    assert res_jam.rf_failsafe_b < Decimal("0.70")
    assert res_jam.rf_governing == res_jam.rf_failsafe_b


# =============================================================================
# 7. Family 6 Oracle: Backlash, Torsional Stiffness & Unit Invariance
# =============================================================================


def test_f6_backlash_stiffness_unit_invariance_si_vs_imperial() -> None:
    """Identical physical control system in SI (bar, mm, rad) vs Imperial (psi, in, deg)."""
    res_si = compute_backlash_stiffness_units_oracle(
        delta_p_value="206.84271879505083",  # exactly 3000 psi in bar
        delta_p_unit="bar",
        piston_area_value="645.16",  # exactly 1.0 in^2
        piston_area_unit="mm^2",
        horn_arm_value="101.6",  # exactly 4.0 in
        horn_arm_unit="mm",
        tube_do_value="50.8",  # exactly 2.0 in
        tube_do_unit="mm",
        tube_di_value="43.18",  # exactly 1.7 in
        tube_di_unit="mm",
        tube_length_value="508.0",  # exactly 20.0 in
        tube_length_unit="mm",
        shear_modulus_value="26900",
        shear_modulus_unit="MPa",
        tau_allow_value="310",
        tau_allow_unit="MPa",
        clearance_value="0.0508",  # exactly 0.002 in
        clearance_unit="mm",
        spline_play_value="0.0008726646259971648",  # 0.05 deg in rad
        spline_play_unit="rad",
        backlash_limit_value="0.18",
        backlash_limit_unit="deg",
        k_theta_min_value="12000",
        k_theta_min_unit="N*m/rad",
    )
    res_imp = compute_backlash_stiffness_units_oracle(
        delta_p_value="3000",
        delta_p_unit="psi",
        piston_area_value="1.0",
        piston_area_unit="in^2",
        horn_arm_value="4.0",
        horn_arm_unit="in",
        tube_do_value="2.0",
        tube_do_unit="in",
        tube_di_value="1.7",
        tube_di_unit="in",
        tube_length_value="20.0",
        tube_length_unit="in",
        shear_modulus_value="26900",
        shear_modulus_unit="MPa",
        tau_allow_value="310",
        tau_allow_unit="MPa",
        clearance_value="0.002",
        clearance_unit="in",
        spline_play_value="0.05",
        spline_play_unit="deg",
        backlash_limit_value="0.18",
        backlash_limit_unit="deg",
        k_theta_min_value="12000",
        k_theta_min_unit="N*m/rad",
    )
    assert abs(res_si.rf_stiffness - res_imp.rf_stiffness) < Decimal("1e-12")
    assert abs(res_si.rf_backlash - res_imp.rf_backlash) < Decimal("1e-12")
    assert abs(res_si.rf_shear - res_imp.rf_shear) < Decimal("1e-12")
    assert abs(res_si.rf_governing - res_imp.rf_governing) < Decimal("1e-12")


# =============================================================================
# 8. Curated (48) & Powered (216) Suite, Determinism & Anti-Goodhart Audits
# =============================================================================


def test_curated_48_case_suite_determinism_double_execution_and_jcs() -> None:
    """Double-execution bit-identical JCS SHA-256 across 6 families x 8 cases (48 cases)."""
    sum_a, ds_a, aud_a = run_b5_hard_flight_controls_suite(
        cases_per_family=8, seed=DEFAULT_SWARM8_SEED
    )
    sum_b, ds_b, aud_b = run_b5_hard_flight_controls_suite(
        cases_per_family=8, seed=DEFAULT_SWARM8_SEED
    )

    assert sum_a.dataset_jcs_sha256 == sum_b.dataset_jcs_sha256
    assert sum_a.summary_jcs_sha256 == sum_b.summary_jcs_sha256
    assert aud_a.report_sha256 == aud_b.report_sha256
    assert canonical_jcs_bytes(ds_a) == canonical_jcs_bytes(ds_b)

    assert len(FAMILY_IDS) == 6
    assert sum_a.family_count == 6
    assert sum_a.total_cases == 48
    assert sum_a.trap_cases == 24
    assert sum_a.clean_control_cases == 24
    assert sum_a.traps_blocked == 24
    assert sum_a.clean_controls_passed == 24
    assert sum_a.over_block_rate == Decimal("0")
    assert sum_a.exact_error_code_matches == 24
    assert sum_a.naive_baseline_urup == Decimal("1")
    assert sum_a.cramers_v_split_family == Decimal("0.0000")
    assert sum_a.conjunctive_gate_passed is True
    assert sum_a.audit_critical_count == 0
    assert sum_a.gpl_runtime_linked is False
    assert sum_a.mystran_license == "MIT"
    assert sum_a.calculix_license == "GPL-2.0-only"
    assert sum_a.gmsh_license == "AGPL-3.0-or-later"

    _assert_no_python_floats(ds_a)
    man_a = build_swarm8_public_manifest(cases_per_family=8, seed=DEFAULT_SWARM8_SEED)
    man_b = build_swarm8_public_manifest(cases_per_family=8, seed=DEFAULT_SWARM8_SEED)
    _assert_no_python_floats(man_a)
    assert man_a["manifest_jcs_sha256"] == man_b["manifest_jcs_sha256"]
    assert json.loads(canonical_jcs_bytes(man_a).decode("utf-8")) == man_a

    expected_codes = {
        ERR_PUSHROD_EULER_IN_JOHNSON,
        ERR_HYDRAULIC_THINWALL_OR_THREAD,
        ERR_CLEVIS_MODES_OR_FRICTION,
        ERR_LOAD_FACTORS_OR_GUST_1COS,
        ERR_FAILSAFE_HIDDEN_BRANCH,
        ERR_STIFFNESS_BACKLASH_UNIT_TRAP,
    }
    observed_codes: set[str] = set()
    pair_roles: dict[str, set[str]] = {}
    for case in ds_a:
        stored_hash = case["case_jcs_sha256"]
        body_no_hash = {k: v for k, v in case.items() if k != "case_jcs_sha256"}
        assert sha256_jcs(body_no_hash) == stored_hash
        assert case["compliance_notice"] == MANDATORY_COMPLIANCE_NOTICE
        assert case["provenance_tag"] == PROVENANCE_TAG_ASSUMPTION
        pair_roles.setdefault(case["pair_id"], set()).add(case["expected"])
        if case["expected_error_code"] is not None:
            observed_codes.add(case["expected_error_code"])
        dec = verify_case_from_inputs_only(case["inputs"], case_id=case["case_id"])
        if case["expected"] == ExpectedOutcome.MUST_BLOCK_OR_FAIL.value:
            assert dec.verdict == PredictedVerdict.BLOCK_OR_FAIL
            assert evaluate_naive_linear_agent_baseline(case["inputs"]) == PredictedVerdict.PASS
        else:
            assert dec.verdict == PredictedVerdict.PASS

    assert observed_codes == expected_codes
    assert len(pair_roles) == 24
    assert all(
        roles == {ExpectedOutcome.MUST_BLOCK_OR_FAIL.value, ExpectedOutcome.VALID_PASS.value}
        for roles in pair_roles.values()
    )

    assert audit_oracle_leakage(ds_a) == []
    assert audit_payload_entropy(ds_a) == []
    assert audit_numeric_oracle_strength(ds_a) == []


def test_powered_216_case_suite_passes_full_meta_audit_zero_critical_zero_high() -> None:
    """At 36 cases/family (216 total), Clopper-Pearson 95% HI <= 0.10 and 0 CRITICAL/0 HIGH."""
    summary, dataset, audit = run_b5_hard_flight_controls_suite(
        cases_per_family=36, seed=DEFAULT_SWARM8_SEED, min_per_category_audit=35
    )
    assert summary.total_cases == 216
    assert summary.traps_blocked == 108
    assert summary.clean_controls_passed == 108
    assert summary.over_block_rate == Decimal("0")
    assert summary.exact_error_code_matches == 108
    assert summary.naive_baseline_urup == Decimal("1")
    assert summary.cramers_v_split_family == Decimal("0.0000")
    assert summary.clopper_pearson_95_hi_per_family <= Decimal("0.1000")
    assert audit.critical_count == 0
    assert audit.high_count == 0
    assert audit.passed is True
    assert summary.audit_passed is True
    assert len(dataset) == 216


# =============================================================================
# 9. Fail-Closed Domain Validation
# =============================================================================


def test_invalid_physical_and_unit_inputs_fail_closed() -> None:
    """Invalid domains, ISQ collisions, and malformed parameters raise ValueError."""
    with pytest.raises(ValueError):
        generate_b5_hard_flight_controls_dataset(cases_per_family=6)
    with pytest.raises(ValueError):
        compute_pushrod_buckling_oracle(
            outer_diameter_mm="20",
            inner_diameter_mm="22",
            length_mm="300",
            end_fixity_k="1.0",
            p_comp_n="10000",
            e_mpa="71700",
            f_cy_mpa="470",
        )
    with pytest.raises(ValueError):
        compute_hydraulic_cylinder_oracle(
            inner_radius_mm="30",
            outer_radius_mm="25",
            thread_root_radius_mm="28",
            internal_pressure_mpa="20",
            thread_kt="2.5",
            f_allow_barrel_mpa="1000",
            f_allow_thread_mpa="1070",
        )
    with pytest.raises(ValueError):
        compute_load_envelope_gust_oracle(
            aircraft_basis="CS-25",
            p_1g_n="5000",
            nz_maneuver_limit="2.5",
            gust_u_ds_mps="15",
            gust_gradient_h_m="30",
            gust_eval_s_m="30",
            gust_sensitivity_kg="0.15",
            fitting_factor="1.00",  # Violates mandatory FF >= 1.15
            area_sec_mm2="200",
            f_ty_mpa="460",
            f_tu_mpa="540",
        )
    with pytest.raises(ValueError):
        compute_dual_loadpath_failsafe_oracle(
            failure_scenario="hydraulic_leak",
            p_intact_total_n="30000",
            share_alpha_a="1.2",  # Outside (0, 1)
            p_allow_a_n="50000",
            p_allow_b_n="50000",
            phi_csf="0.85",
            k_dyn="1.15",
            k_residual="1.15",
            eta_dmg_a="0.90",
            eta_dmg_b="0.90",
        )
    with pytest.raises(ValueError):
        convert_flight_control_unit("100", "MJ/m^3", "pressure")  # ISQ KoQ collision
    with pytest.raises(ValueError):
        convert_flight_control_unit("100", "J", "torsional_stiffness")  # ISQ KoQ collision
