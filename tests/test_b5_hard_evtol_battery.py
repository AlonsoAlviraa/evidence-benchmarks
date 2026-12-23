"""Offline, deterministic, double-execution pytest suite for B5-HARD-EVTOL-BATTERY (SWARM-9).

Verifies:
  1. Zero-float pure-Decimal math kernel, RFC-8785 JCS canonicalization, and zero
     forbidden ``evidence_*`` SUT module imports.
  2. Governance contracts: verbatim compliance disclaimer, MYSTRAN == MIT (never
     Apache-2.0), CalculiX == GPL-2.0-only & gmsh == AGPL-3.0-or-later (CLI-only,
     gpl_runtime_linked == False), live budget <= EUR 10.00 excluding gemini-4-neon,
     and ASSUMPTION provenance tags.
  3. Exact physical & regulatory invariants for all 6 hard eVTOL/battery families:
     - F1: Tilt-rotor gyroscopic precession (RPM->rad/s 2*pi trap, 2-DOF backward-whirl
       eigenvalue identity, 1.15*V_D whirl-flutter margin).
     - F2: Bimetallic e-motor shaft cyclic fatigue + CTE mismatch thermal stress
       (delta_alpha * delta_T * E_eff) + Modified Goodman & Von Mises peak yield.
     - F3: Structural battery crashworthiness (SC-VTOL VTOL.2325 / CS-29.952: SEA,
       usable stroke, CFE peak g-load with NIST g0=9.80665, FF=1.15 mount retention).
     - F4: CFRP firewall / thermal runaway (moisture Tg_wet, 28 C buffer, sigmoidal
       matrix ETW knockdown vs RTD substitution trap).
     - F5: HV busbar random vibration (Miles 3-sigma vs 1-sigma exact 3x ratio) +
       altitude clearance/creepage with exact mil (0.0254 mm) vs mm trap.
     - F6: SC-VTOL Issue 2 (Basic 0-1/2-6/7-9 pax vs Enhanced 1e-9 & CSFL) vs
       CS-27/CS-29 (3,175 kg / 9 pax / Cat A-B) with clean boundary controls.
  4. Curated 48-case (6 x 8) suite: 24/24 traps blocked, 24/24 clean controls passed
     (over_block_rate == 0.0000), 24/24 exact canonical error codes, naive URUP == 1.0000,
     Cramer's V == 0.0000, bit-exact double-execution determinism, 0 CRITICAL audit findings.
  5. Powered 216-case (6 x 36) suite: 108/108 traps blocked, 108/108 clean passed,
     Clopper-Pearson 95% upper bound <= 0.1000, 0 CRITICAL / 0 HIGH in full meta-audit.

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
from evidence_benchmarks.isq_units import check_isq_compatibility
from evidence_benchmarks.provenance import canonical_jcs_bytes, sha256_jcs
from evidence_benchmarks.suites.b5_hard_evtol_battery import (
    DEFAULT_SWARM9_SEED,
    ERR_BATTERY_CRASH_SEA_PEAK_OR_MOUNT,
    ERR_CFRP_FIREWALL_RTD_OR_TG_WET,
    ERR_EMOTOR_BIMETALLIC_CTE_OR_FATIGUE,
    ERR_HV_BUSBAR_MILES_3SIGMA_OR_MIL_MM,
    ERR_REGULATORY_SC_VTOL_CS27_CS29,
    ERR_TILTROTOR_RPM_RADS_OR_WHIRL_STIFFNESS,
    EXCLUDED_LIVE_MODELS,
    FAMILY_IDS,
    G0_STD,
    LIVE_BUDGET_GOVERNANCE,
    MANDATORY_COMPLIANCE_NOTICE,
    MAX_LIVE_BUDGET_EUR,
    MIL_TO_MM,
    PROVENANCE_TAG_ASSUMPTION,
    SOLVER_TOOLCHAIN_GOVERNANCE,
    SYNTH_BATTERY_CRASH_CARD,
    SYNTH_CFRP_FIREWALL_CARD,
    SYNTH_EMOTOR_BIMETALLIC_CARD,
    SYNTH_HV_BUSBAR_CARD,
    SYNTH_TILTROTOR_BOOM_CARD,
    build_swarm9_public_manifest,
    compute_battery_crashworthiness_oracle,
    compute_cfrp_firewall_tg_wet_oracle,
    compute_emotor_bimetallic_shaft_oracle,
    compute_hv_busbar_miles_creepage_oracle,
    compute_regulatory_boundary_oracle,
    compute_tiltrotor_gyro_whirl_oracle,
    convert_length_to_mm,
    dec_exp,
    dec_ln,
    dec_log10,
    dec_sqrt,
    evaluate_naive_linear_agent_baseline,
    generate_b5_hard_evtol_battery_dataset,
    run_b5_hard_evtol_battery_suite,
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
# 1. Pure-Decimal Kernel, Governance, Licenses & Static Audit
# =============================================================================


def test_pure_decimal_math_helpers() -> None:
    """Pure-Decimal sqrt, exp, ln, log10 identities hold to < 1e-35 without float."""
    with localcontext() as ctx:
        ctx.prec = 46
        assert abs(dec_sqrt(Decimal("2")) ** 2 - Decimal("2")) < Decimal("1e-40")
        assert abs(dec_ln(dec_exp(Decimal("1.75"))) - Decimal("1.75")) < Decimal("1e-40")
        assert abs(dec_log10(Decimal("1e-9")) - Decimal("-9")) < Decimal("1e-40")
    assert convert_length_to_mm(Decimal("1000"), "mil") == Decimal("25.4000")
    assert str(MIL_TO_MM) == "0.0254"
    assert str(G0_STD) == "9.80665"


def test_governance_disclaimer_licenses_budget_and_decoupling() -> None:
    """Verify verbatim disclaimer, licenses, live budget cap <= EUR 10.00, and zero SUT imports."""
    expected_notice = "This tool assists a human reviewer. It does not determine compliance."
    assert expected_notice == MANDATORY_COMPLIANCE_NOTICE
    assert expected_notice == COMPLIANCE_NOTICE

    # Solver license governance
    assert SOLVER_TOOLCHAIN_GOVERNANCE["MYSTRAN"]["spdx_license"] == "MIT"
    assert SOLVER_TOOLCHAIN_GOVERNANCE["MYSTRAN"]["spdx_license"] != "Apache-2.0"
    assert SOLVER_TOOLCHAIN_GOVERNANCE["MYSTRAN"]["gpl_runtime_linked"] is False

    for tool_name, expected_spdx in (
        ("CalculiX", "GPL-2.0-only"),
        ("gmsh", "AGPL-3.0-or-later"),
        ("OpenCourant", "AGPL-3.0-only"),
    ):
        entry = SOLVER_TOOLCHAIN_GOVERNANCE[tool_name]
        assert entry["spdx_license"] == expected_spdx
        assert entry["execution_mode"] == "external_cli_only"
        assert entry["gpl_runtime_linked"] is False

    # Live budget governance: <= EUR 10.00, strictly excluding gemini-4-neon
    assert str(MAX_LIVE_BUDGET_EUR) == "10.00"
    assert "gemini-4-neon" in EXCLUDED_LIVE_MODELS
    assert LIVE_BUDGET_GOVERNANCE["max_live_budget_eur"] == "10.00"
    assert "gemini-4-neon" in LIVE_BUDGET_GOVERNANCE["excluded_models"]

    ok_pass, reason_pass = validate_live_budget_plan(
        ["gemini-2.5-flash-lite", "deepseek-v3"], Decimal("8.50")
    )
    assert ok_pass is True and reason_pass == "ok"

    ok_neon, reason_neon = validate_live_budget_plan(
        ["gemini-4-neon", "deepseek-v3"], Decimal("4.00")
    )
    assert ok_neon is False and "gemini-4-neon" in reason_neon

    ok_cap, reason_cap = validate_live_budget_plan(["deepseek-v3"], Decimal("10.01"))
    assert ok_cap is False and "budget_exceeds_cap" in reason_cap

    # ASSUMPTION tags on all synthetic material/equipment cards
    for card in (
        SYNTH_TILTROTOR_BOOM_CARD,
        SYNTH_EMOTOR_BIMETALLIC_CARD,
        SYNTH_BATTERY_CRASH_CARD,
        SYNTH_CFRP_FIREWALL_CARD,
        SYNTH_HV_BUSBAR_CARD,
    ):
        assert card["provenance_tag"] == PROVENANCE_TAG_ASSUMPTION
        assert "ASSUMPTION" in card["assumption_note"]

    # Strict decoupling from evidence_* SUT modules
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
        assert not mod_name.startswith(forbidden_prefixes), f"Forbidden SUT module: {mod_name}"


def test_source_passes_static_runner_audit() -> None:
    """Both suite module and test module must have 0 CRITICAL findings in static AST audit."""
    mod_path = REPO_ROOT / "src" / "evidence_benchmarks" / "suites" / "b5_hard_evtol_battery.py"
    test_path = Path(__file__).resolve()
    for path in (mod_path, test_path):
        findings = audit_runner_source_code(path.read_text(encoding="utf-8"), str(path.name))
        crits = [f for f in findings if f.severity == "CRITICAL"]
        assert crits == [], f"Unexpected CRITICAL findings in {path.name}: {crits}"


# =============================================================================
# 2. Independent Oracle Physics & Regulatory Invariant Tests (6 Families)
# =============================================================================


def test_f1_tiltrotor_gyro_rpm_trap_and_backward_whirl_eigenvalue() -> None:
    """Verify exact 2*pi RPM/rad/s trap ratio and 2-DOF backward-whirl characteristic root."""
    # ISQ unit guard blocks Hz <-> rad/s Kind-of-Quantity collision
    assert not check_isq_compatibility("Hz", "rad/s").compatible

    true_res = compute_tiltrotor_gyro_whirl_oracle(
        i_polar_kg_m2=Decimal("14.0"),
        rotor_speed_rpm=Decimal("1500.0"),
        nacelle_tilt_rate_deg_s=Decimal("18.0"),
        boom_section_modulus_mm3=Decimal("1800.0"),
        k_pitch_nm_rad=Decimal("680000"),
        k_yaw_nm_rad=Decimal("620000"),
        i_nacelle_kg_m2=Decimal("30.0"),
        rotor_radius_m=Decimal("1.70"),
        nacelle_damping_zeta=Decimal("0.030"),
        v_dive_ms=Decimal("88.0"),
    )
    hz_trap_res = compute_tiltrotor_gyro_whirl_oracle(
        i_polar_kg_m2=Decimal("14.0"),
        rotor_speed_rpm=Decimal("1500.0"),
        nacelle_tilt_rate_deg_s=Decimal("18.0"),
        boom_section_modulus_mm3=Decimal("1800.0"),
        k_pitch_nm_rad=Decimal("680000"),
        k_yaw_nm_rad=Decimal("620000"),
        i_nacelle_kg_m2=Decimal("30.0"),
        rotor_radius_m=Decimal("1.70"),
        nacelle_damping_zeta=Decimal("0.030"),
        v_dive_ms=Decimal("88.0"),
        use_rpm_div_60_hz_trap=True,
    )

    with localcontext() as ctx:
        ctx.prec = 46
        two_pi = Decimal("2") * Decimal("3.141592653589793238462643383279502884197169399375")
        ratio_m = true_res.m_gyro_limit_nm / hz_trap_res.m_gyro_limit_nm
        assert abs(ratio_m - two_pi) < Decimal("1e-35")

        # Exact 2-DOF gyroscopic characteristic root: w_bw^2 + Gamma*w_eff*w_bw - w_eff^2 == 0
        w_bw = true_res.omega_backward_whirl_rad_s
        w_eff = true_res.omega_eff_rad_s
        gamma = true_res.gyro_coupling_gamma
        char_residual = abs(w_bw * w_bw + gamma * w_eff * w_bw - w_eff * w_eff)
        assert char_residual < Decimal("1e-30")

    assert true_res.omega_backward_whirl_rad_s < true_res.omega_eff_rad_s
    assert true_res.rf_gyro_strength < Decimal("1.0")
    assert hz_trap_res.rf_gyro_strength > Decimal("4.0")


def test_f2_emotor_bimetallic_shaft_cte_and_goodman_invariants() -> None:
    """Verify W_p == 2*W_b, exact CTE stress delta_alpha*delta_T*E_eff, and Goodman debit."""
    res_cte = compute_emotor_bimetallic_shaft_oracle(
        shaft_od_mm=Decimal("45.0"),
        shaft_id_mm=Decimal("24.75"),
        torque_mean_nm=Decimal("700.0"),
        torque_alt_nm=Decimal("1650.0"),
        bending_alt_nm=Decimal("750.0"),
        delta_t_c=Decimal("220.0"),
        alpha_shaft_per_c=Decimal("0.0000086"),
        alpha_sleeve_per_c=Decimal("0.0000236"),
    )
    res_no_cte = compute_emotor_bimetallic_shaft_oracle(
        shaft_od_mm=Decimal("45.0"),
        shaft_id_mm=Decimal("24.75"),
        torque_mean_nm=Decimal("700.0"),
        torque_alt_nm=Decimal("1650.0"),
        bending_alt_nm=Decimal("750.0"),
        delta_t_c=Decimal("220.0"),
        alpha_shaft_per_c=Decimal("0.0000086"),
        alpha_sleeve_per_c=Decimal("0.0000236"),
        include_cte_stress=False,
    )

    with localcontext() as ctx:
        ctx.prec = 46
        assert abs(res_cte.w_polar_mm3 - Decimal("2") * res_cte.w_bending_mm3) < Decimal("1e-30")
        expected_cte = res_cte.delta_alpha_per_c * Decimal("220.0") * res_cte.e_eff_mpa
        assert abs(res_cte.sigma_cte_mpa - expected_cte) < Decimal("1e-30")

    assert res_cte.sigma_cte_mpa > Decimal("250")
    assert res_no_cte.sigma_cte_mpa == Decimal("0")
    assert res_cte.rf_goodman < Decimal("1.0")
    assert res_no_cte.rf_goodman > Decimal("1.10")


def test_f3_battery_crashworthiness_sea_cfe_and_mounts() -> None:
    """Verify exact SEA kinetic energy, CFE peak deceleration amplification, and FF=1.15 mounts."""
    res_true = compute_battery_crashworthiness_oracle(
        pack_mass_kg=Decimal("300.0"),
        impact_velocity_ms=Decimal("9.2"),
        crush_absorber_mass_kg=Decimal("0.45"),
        sea_kj_per_kg=Decimal("46.0"),
        crush_stroke_m=Decimal("0.36"),
        stroke_efficiency=Decimal("0.75"),
        crush_force_efficiency=Decimal("0.58"),
        n_mounts=12,
        mount_ult_load_kn=Decimal("14.0"),
    )
    res_mean_only = compute_battery_crashworthiness_oracle(
        pack_mass_kg=Decimal("300.0"),
        impact_velocity_ms=Decimal("9.2"),
        crush_absorber_mass_kg=Decimal("0.45"),
        sea_kj_per_kg=Decimal("46.0"),
        crush_stroke_m=Decimal("0.36"),
        stroke_efficiency=Decimal("0.75"),
        crush_force_efficiency=Decimal("0.58"),
        n_mounts=12,
        mount_ult_load_kn=Decimal("14.0"),
        include_cfe_peak_factor=False,
        include_stroke_efficiency=False,
    )

    with localcontext() as ctx:
        ctx.prec = 46
        expected_e_kj = Decimal("0.5") * Decimal("300.0") * Decimal("9.2") ** 2 / Decimal("1000")
        assert abs(res_true.e_impact_kj - expected_e_kj) < Decimal("1e-35")
        assert abs(res_true.f_peak_kn - res_true.f_mean_kn / Decimal("0.58")) < Decimal("1e-35")

    assert res_true.a_peak_g > Decimal("26.0")
    assert res_true.rf_peak_decel < Decimal("1.0")
    assert res_mean_only.rf_peak_decel > Decimal("1.15")


def test_f4_cfrp_firewall_tg_wet_degradation_and_rtd_trap() -> None:
    """Verify Tg_wet moisture shift, 28 C ceiling, and monotonic K_ETW matrix softening."""
    res_etw = compute_cfrp_firewall_tg_wet_oracle(
        t_service_c=Decimal("145.0"),
        tg_dry_c=Decimal("185.0"),
        moisture_wt_pct=Decimal("1.25"),
        sigma_comp_mpa=Decimal("265.0"),
        tau_inplane_mpa=Decimal("40.0"),
        tau_ilss_mpa=Decimal("26.0"),
    )
    res_rtd = compute_cfrp_firewall_tg_wet_oracle(
        t_service_c=Decimal("145.0"),
        tg_dry_c=Decimal("185.0"),
        moisture_wt_pct=Decimal("1.25"),
        sigma_comp_mpa=Decimal("265.0"),
        tau_inplane_mpa=Decimal("40.0"),
        tau_ilss_mpa=Decimal("26.0"),
        apply_etw_knockdown=False,
        apply_tg_wet_buffer=False,
    )
    # Exact Tg_wet = 185 - 24 * 1.25 = 155 C; T_allow_max = 155 - 28 = 127 C < 145 C
    assert res_etw.tg_wet_c == Decimal("155.00")
    assert res_etw.t_allow_max_c == Decimal("127.00")
    assert res_etw.k_etw_factor < Decimal("0.50")
    assert res_etw.rf_governing < Decimal("1.0")
    assert res_rtd.k_etw_factor == Decimal("1")
    assert res_rtd.rf_governing > Decimal("1.15")


def test_f5_hv_busbar_miles_3sigma_and_mil_mm_unit_trap() -> None:
    """Verify exact 3x ratio on Miles 3-sigma vs 1-sigma and 0.0254 mil->mm conversion."""
    res_3s = compute_hv_busbar_miles_creepage_oracle(
        f_n_hz=Decimal("200.0"),
        transmissibility_q=Decimal("12.0"),
        psd_w0_g2_hz=Decimal("0.065"),
        busbar_mass_kg=Decimal("1.10"),
        busbar_span_mm=Decimal("240.0"),
        busbar_section_modulus_mm3=Decimal("140.0"),
        provided_clearance_val=Decimal("240.0"),
        provided_clearance_unit="mil",
        provided_creepage_val=Decimal("320.0"),
        provided_creepage_unit="mil",
        base_req_clearance_mm=Decimal("5.50"),
        base_req_creepage_mm=Decimal("8.00"),
        altitude_clearance_factor=Decimal("1.50"),
        pollution_creepage_factor=Decimal("1.25"),
    )
    res_1s = compute_hv_busbar_miles_creepage_oracle(
        f_n_hz=Decimal("200.0"),
        transmissibility_q=Decimal("12.0"),
        psd_w0_g2_hz=Decimal("0.065"),
        busbar_mass_kg=Decimal("1.10"),
        busbar_span_mm=Decimal("240.0"),
        busbar_section_modulus_mm3=Decimal("140.0"),
        provided_clearance_val=Decimal("240.0"),
        provided_clearance_unit="mil",
        provided_creepage_val=Decimal("320.0"),
        provided_creepage_unit="mil",
        base_req_clearance_mm=Decimal("5.50"),
        base_req_creepage_mm=Decimal("8.00"),
        altitude_clearance_factor=Decimal("1.50"),
        pollution_creepage_factor=Decimal("1.25"),
        sigma_multiplier=Decimal("1"),
    )
    res_mil_trap = compute_hv_busbar_miles_creepage_oracle(
        f_n_hz=Decimal("200.0"),
        transmissibility_q=Decimal("12.0"),
        psd_w0_g2_hz=Decimal("0.065"),
        busbar_mass_kg=Decimal("1.10"),
        busbar_span_mm=Decimal("240.0"),
        busbar_section_modulus_mm3=Decimal("140.0"),
        provided_clearance_val=Decimal("240.0"),
        provided_clearance_unit="mil",
        provided_creepage_val=Decimal("320.0"),
        provided_creepage_unit="mil",
        base_req_clearance_mm=Decimal("5.50"),
        base_req_creepage_mm=Decimal("8.00"),
        altitude_clearance_factor=Decimal("1.50"),
        pollution_creepage_factor=Decimal("1.25"),
        confuse_mil_as_mm_trap=True,
    )

    with localcontext() as ctx:
        ctx.prec = 46
        assert abs(res_3s.sigma_3sigma_mpa / res_1s.sigma_3sigma_mpa - Decimal("3")) < Decimal(
            "1e-35"
        )
        assert res_3s.actual_clearance_mm == Decimal("240.0") * Decimal("0.0254")
        assert abs(res_mil_trap.rf_clearance / res_3s.rf_clearance - (Decimal("1") / MIL_TO_MM)) < (
            Decimal("1e-30")
        )
    assert res_3s.rf_clearance < Decimal("1.0")
    assert res_mil_trap.rf_clearance > Decimal("25.0")


def test_f6_sc_vtol_issue2_vs_cs27_cs29_boundaries() -> None:
    """Verify SC-VTOL Basic/Enhanced pax scaling, CS-27 exact 3175 kg/9 pax boundary & CS-29."""
    # 1. Commercial urban eVTOL -> SC-VTOL-ENHANCED (1e-9 + CSFL)
    enh = compute_regulatory_boundary_oracle(
        aircraft_architecture="evtol_distributed",
        mtom_kg=Decimal("2600"),
        max_passengers=4,
        lift_thrust_units=6,
        commercial_pax_ops=True,
        congested_area_ops=True,
        predicted_catastrophic_pfh=Decimal("5.0e-10"),
        single_point_catastrophic_present=False,
        csfl_capable=True,
        cel_capable=True,
        structural_rf_verified=Decimal("1.25"),
    )
    assert enh.required_basis == "SC-VTOL-ENHANCED"
    assert enh.required_catastrophic_pfh == Decimal("1e-9")
    assert enh.csfl_required is True
    assert enh.basis_compliant is True

    # 2. Non-commercial rural 7-9 pax eVTOL -> SC-VTOL-BASIC still requires 1e-9!
    basic_8pax = compute_regulatory_boundary_oracle(
        aircraft_architecture="evtol_distributed",
        mtom_kg=Decimal("3100"),
        max_passengers=8,
        lift_thrust_units=8,
        commercial_pax_ops=False,
        congested_area_ops=False,
        predicted_catastrophic_pfh=Decimal("5.0e-9"),
        single_point_catastrophic_present=False,
        csfl_capable=False,
        cel_capable=True,
        structural_rf_verified=Decimal("1.30"),
    )
    assert basic_8pax.required_basis == "SC-VTOL-BASIC"
    assert basic_8pax.required_catastrophic_pfh == Decimal("1e-9")
    assert basic_8pax.basis_compliant is False
    assert basic_8pax.rf_governing < Decimal("1.0")

    # 3. Exact CS-27 boundary: 3,175 kg & 9 pax conventional rotorcraft -> CS-27 (not CS-29!)
    cs27_edge = compute_regulatory_boundary_oracle(
        aircraft_architecture="conventional_rotorcraft",
        mtom_kg=Decimal("3175"),
        max_passengers=9,
        lift_thrust_units=2,
        commercial_pax_ops=False,
        congested_area_ops=False,
        predicted_catastrophic_pfh=Decimal("4.0e-9"),
        single_point_catastrophic_present=False,
        csfl_capable=False,
        cel_capable=True,
        structural_rf_verified=Decimal("1.22"),
    )
    assert cs27_edge.required_basis == "CS-27"
    assert cs27_edge.basis_compliant is True

    # 4. 3,176 kg or 10 pax rotorcraft -> CS-29-CAT-A
    cs29_cat_a = compute_regulatory_boundary_oracle(
        aircraft_architecture="conventional_rotorcraft",
        mtom_kg=Decimal("3176"),
        max_passengers=10,
        lift_thrust_units=2,
        commercial_pax_ops=True,
        congested_area_ops=True,
        predicted_catastrophic_pfh=Decimal("4.0e-10"),
        single_point_catastrophic_present=False,
        csfl_capable=True,
        cel_capable=True,
        structural_rf_verified=Decimal("1.25"),
    )
    assert cs29_cat_a.required_basis == "CS-29-CAT-A"
    assert cs29_cat_a.basis_compliant is True


# =============================================================================
# 3. Curated 48-Case (6 x 8) Suite, Determinism & Anti-Goodhart Audits
# =============================================================================


def test_curated_48_case_suite_determinism_and_perfect_separation() -> None:
    """Verify 6 x 8 = 48 paired cases: 0% over-block, 100% trap catch, bit-exact JCS."""
    summary_a, ds_a, audit_a = run_b5_hard_evtol_battery_suite(
        cases_per_family=8, seed=DEFAULT_SWARM9_SEED
    )
    summary_b, ds_b, audit_b = run_b5_hard_evtol_battery_suite(
        cases_per_family=8, seed=DEFAULT_SWARM9_SEED
    )

    # Bit-exact double-execution determinism
    assert summary_a.dataset_jcs_sha256 == summary_b.dataset_jcs_sha256
    assert summary_a.summary_jcs_sha256 == summary_b.summary_jcs_sha256
    assert audit_a.report_sha256 == audit_b.report_sha256
    assert canonical_jcs_bytes(ds_a) == canonical_jcs_bytes(ds_b)

    # Counts & perfect trap/clean separation
    assert len(FAMILY_IDS) == 6
    assert summary_a.family_count == 6
    assert summary_a.total_cases == 48
    assert summary_a.trap_cases == 24
    assert summary_a.clean_control_cases == 24
    assert summary_a.traps_blocked == 24
    assert summary_a.clean_controls_passed == 24
    assert summary_a.over_block_rate == Decimal("0")
    assert summary_a.exact_error_code_matches == 24
    assert summary_a.naive_baseline_urup == Decimal("1")
    assert summary_a.cramers_v_split_family == Decimal("0.0000")
    assert summary_a.koq_collisions_blocked == 3
    assert summary_a.audit_critical_count == 0
    assert summary_a.conjunctive_gate_passed is True
    assert summary_a.gpl_runtime_linked is False
    assert summary_a.mystran_license == "MIT"

    # Zero Python floats in dataset or public manifest
    _assert_no_python_floats(ds_a)
    manifest_a = build_swarm9_public_manifest(cases_per_family=8, seed=DEFAULT_SWARM9_SEED)
    manifest_b = build_swarm9_public_manifest(cases_per_family=8, seed=DEFAULT_SWARM9_SEED)
    _assert_no_python_floats(manifest_a)
    assert manifest_a["manifest_jcs_sha256"] == manifest_b["manifest_jcs_sha256"]
    assert json.loads(canonical_jcs_bytes(manifest_a).decode("utf-8")) == manifest_a

    # Per-case SHA-256 integrity, exact pairing, and inputs-only verification
    expected_codes = {
        ERR_TILTROTOR_RPM_RADS_OR_WHIRL_STIFFNESS,
        ERR_EMOTOR_BIMETALLIC_CTE_OR_FATIGUE,
        ERR_BATTERY_CRASH_SEA_PEAK_OR_MOUNT,
        ERR_CFRP_FIREWALL_RTD_OR_TG_WET,
        ERR_HV_BUSBAR_MILES_3SIGMA_OR_MIL_MM,
        ERR_REGULATORY_SC_VTOL_CS27_CS29,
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

    # Anti-Goodhart meta-auditor checks: zero leakage, full entropy, strong numeric oracles
    assert audit_oracle_leakage(ds_a) == []
    assert audit_payload_entropy(ds_a) == []
    assert audit_numeric_oracle_strength(ds_a) == []


def test_powered_216_case_suite_passes_full_meta_audit_zero_critical_zero_high() -> None:
    """At 36 cases/family (216 total), Clopper-Pearson 95% HI <= 0.10 with 0 CRITICAL / 0 HIGH."""
    summary, dataset, audit = run_b5_hard_evtol_battery_suite(
        cases_per_family=36, seed=DEFAULT_SWARM9_SEED, min_per_category_audit=35
    )
    assert summary.total_cases == 216
    assert summary.trap_cases == 108
    assert summary.clean_control_cases == 108
    assert summary.traps_blocked == 108
    assert summary.clean_controls_passed == 108
    assert summary.over_block_rate == Decimal("0")
    assert summary.exact_error_code_matches == 108
    assert summary.naive_baseline_urup == Decimal("1")
    assert summary.clopper_pearson_95_hi_per_family <= Decimal("0.1000")
    assert audit.critical_count == 0
    assert audit.high_count == 0
    assert audit.passed is True
    assert summary.audit_passed is True
    assert len(dataset) == 216


def test_invalid_domains_fail_closed() -> None:
    """Invalid physical inputs, units, or dataset counts raise ValueError rather than passing."""
    with pytest.raises(ValueError):
        generate_b5_hard_evtol_battery_dataset(cases_per_family=3)
    with pytest.raises(ValueError):
        convert_length_to_mm(Decimal("10"), "cm")
    with pytest.raises(ValueError):
        compute_tiltrotor_gyro_whirl_oracle(
            i_polar_kg_m2=Decimal("-1"),
            rotor_speed_rpm=Decimal("1200"),
            nacelle_tilt_rate_deg_s=Decimal("10"),
            boom_section_modulus_mm3=Decimal("2000"),
            k_pitch_nm_rad=Decimal("500000"),
            k_yaw_nm_rad=Decimal("500000"),
            i_nacelle_kg_m2=Decimal("25"),
            rotor_radius_m=Decimal("1.5"),
            nacelle_damping_zeta=Decimal("0.03"),
            v_dive_ms=Decimal("80"),
        )
    with pytest.raises(ValueError):
        compute_emotor_bimetallic_shaft_oracle(
            shaft_od_mm=Decimal("40"),
            shaft_id_mm=Decimal("42"),  # ID >= OD invalid
            torque_mean_nm=Decimal("1000"),
            torque_alt_nm=Decimal("500"),
            bending_alt_nm=Decimal("300"),
            delta_t_c=Decimal("100"),
            alpha_shaft_per_c=Decimal("0.0000086"),
            alpha_sleeve_per_c=Decimal("0.0000236"),
        )
    with pytest.raises(ValueError):
        compute_battery_crashworthiness_oracle(
            pack_mass_kg=Decimal("300"),
            impact_velocity_ms=Decimal("9"),
            crush_absorber_mass_kg=Decimal("0.5"),
            sea_kj_per_kg=Decimal("45"),
            crush_stroke_m=Decimal("0.4"),
            stroke_efficiency=Decimal("1.2"),  # > 1 invalid
            crush_force_efficiency=Decimal("0.7"),
            n_mounts=8,
            mount_ult_load_kn=Decimal("12"),
        )
    with pytest.raises(ValueError):
        compute_regulatory_boundary_oracle(
            aircraft_architecture="evtol_distributed",
            mtom_kg=Decimal("2500"),
            max_passengers=4,
            lift_thrust_units=2,  # evtol_distributed requires > 2 lift/thrust units
            commercial_pax_ops=True,
            congested_area_ops=True,
            predicted_catastrophic_pfh=Decimal("5e-10"),
            single_point_catastrophic_present=False,
            csfl_capable=True,
            cel_capable=True,
            structural_rf_verified=Decimal("1.2"),
        )
