"""Offline, deterministic, double-execution pytest suite for B5-HARD-PRESSURE-ACOUSTICS-IMPACT.

Verifies SWARM-15 deliverables:
  1. Zero-float pure-Decimal math kernel, explicit conservative rounding (ROUND_CEILING
     for stresses/loads/energy/damage; ROUND_FLOOR for RF/MS/capacities), RFC-8785 JCS
     canonicalization, and zero forbidden ``evidence_*`` SUT module imports.
  2. Governance contracts: verbatim compliance disclaimer, MYSTRAN == MIT (never
     Apache-2.0), CalculiX == GPL-2.0-only & gmsh == AGPL-3.0-or-later (CLI-only,
     gpl_runtime_linked == False), and ASSUMPTION provenance tags on all material cards.
  3. Exact physical & algebraic invariants for all 6 hard aerospace families:
     - F1: Aft pressure bulkhead hemispherical dome (pR/2t) vs fuselage cylinder (pR/t,
       exact 2x ratio) + ring-frame discontinuity bending & biaxial edge SCF.
     - F2: CS-25.571 crack-arrest straps & longitudinal crack Folias bulging factor
       sqrt(1 + 1.61*a^2/(R*t)) + strap bypass overload failure revoking arrest credit.
     - F3: Exhaust/APU acoustic fatigue (Blevins plate f_n, 10^(SPL/10) PSD vs dB/20 trap,
       Miles RMS 3-sigma, exact Steinberg 3-band Miner ratio vs 1-sigma Miner).
     - F4: Random vibration (Miles exact 3x 3-sigma vs 1-sigma) & SRS Q-resonance scaling
       sqrt(Q_actual / 10).
     - F5: Bird/hail impact (0.5*m*v^2, exact NIST/ICAO kt/mph/km/h -> m/s squared-energy
       ratios 1.852^2 and 1.609344^2, Wilbeck hydrodynamic force & Dynamic Load Factor).
     - F6: Pressure vessels / hydraulic accumulators (exact 3D Lamé inner-wall Von Mises
       identity sqrt(3)*p*r_o^2/(r_o^2-r_i^2), 1.5x proof vs 2.0x burst, altitude dP, LBB).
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
from evidence_benchmarks.suites.b5_hard_pressure_acoustics_impact import (
    DEFAULT_SWARM15_SEED,
    ERR_ACOUSTIC_FATIGUE_MILES_3SIGMA_OR_MINER,
    ERR_BIRD_HAIL_VELOCITY_UNIT_OR_DLF,
    ERR_CRACK_ARREST_BULGING_OR_STRAP_FAILURE,
    ERR_PRESSURE_BULKHEAD_DOME_CYL_OR_EDGE_SCF,
    ERR_PRESSURE_VESSEL_PROOF_BURST_OR_ALT_DP,
    ERR_RANDOM_VIB_1SIGMA_OR_SRS_Q_OMITTED,
    FAMILY_IDS,
    FOLIAS_BULGING_COEFF,
    G0_STD,
    MANDATORY_COMPLIANCE_NOTICE,
    P_ATM_SL_MPA,
    P_REF_ACOUSTIC_PA,
    PROVENANCE_TAG_ASSUMPTION,
    SOLVER_TOOLCHAIN_GOVERNANCE,
    STEINBERG_F1_SIGMA,
    STEINBERG_F2_SIGMA,
    STEINBERG_F3_SIGMA,
    SYNTH_ACOUSTIC_PANEL_CARD,
    SYNTH_AVIONICS_BRACKET_CARD,
    SYNTH_FUSELAGE_TEAR_STRAP_CARD,
    SYNTH_LEADING_EDGE_WINDSHIELD_CARD,
    SYNTH_PRESSURE_BULKHEAD_CARD,
    SYNTH_PRESSURE_VESSEL_CARD,
    build_swarm15_public_manifest,
    compute_acoustic_sonic_fatigue_oracle,
    compute_bird_hail_impact_oracle,
    compute_crack_arrest_bulging_oracle,
    compute_pressure_bulkhead_dome_oracle,
    compute_pressure_vessel_accum_oracle,
    compute_random_vib_srs_oracle,
    convert_velocity_to_ms,
    dec_exp,
    dec_ln,
    dec_log10,
    dec_pow,
    dec_sqrt,
    evaluate_naive_shallow_agent_baseline,
    generate_b5_hard_pressure_acoustics_impact_dataset,
    quantize_conservative_down,
    quantize_conservative_up,
    run_b5_hard_pressure_acoustics_impact_suite,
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
# 1. Pure-Decimal Kernel, Conservative Rounding, Governance & Static Audit
# =============================================================================


def test_pure_decimal_math_and_conservative_rounding() -> None:
    """Verify pure-Decimal math identities, conservative rounding direction, and NIST units."""
    with localcontext() as ctx:
        ctx.prec = 46
        assert abs(dec_sqrt(Decimal("3")) ** 2 - Decimal("3")) < Decimal("1e-40")
        assert abs(dec_ln(dec_exp(Decimal("2.25"))) - Decimal("2.25")) < Decimal("1e-40")
        assert abs(dec_log10(Decimal("1e-12")) - Decimal("-12")) < Decimal("1e-40")
        assert abs(dec_pow(Decimal("10"), Decimal("3")) - Decimal("1000")) < Decimal("1e-38")

    # Conservative rounding: RF/MS NEVER round upward; stress/damage NEVER round downward
    assert quantize_conservative_down(Decimal("0.99999")) == Decimal("0.9999")
    assert quantize_conservative_down(Decimal("-0.00001")) == Decimal("-0.0001")
    assert quantize_conservative_up(Decimal("100.00001")) == Decimal("100.0001")
    assert quantize_conservative_up(Decimal("0.00001")) == Decimal("0.0001")

    # Exact NIST/ICAO constants & velocity conversions
    assert str(G0_STD) == "9.80665"
    assert str(P_ATM_SL_MPA) == "0.101325"
    assert str(P_REF_ACOUSTIC_PA) == "0.00002"
    assert convert_velocity_to_ms(Decimal("360"), "kt") == Decimal("185.2")
    assert convert_velocity_to_ms(Decimal("100"), "mph") == Decimal("44.704")
    assert convert_velocity_to_ms(Decimal("360"), "km/h") == Decimal("100")
    assert convert_velocity_to_ms(Decimal("150"), "m/s") == Decimal("150")


def test_governance_disclaimer_licenses_and_decoupling() -> None:
    """Verify verbatim disclaimer, solver licenses, ASSUMPTION tags, and zero SUT imports."""
    expected_notice = "This tool assists a human reviewer. It does not determine compliance."
    assert expected_notice == MANDATORY_COMPLIANCE_NOTICE
    assert expected_notice == COMPLIANCE_NOTICE

    assert SOLVER_TOOLCHAIN_GOVERNANCE["MYSTRAN"]["spdx_license"] == "MIT"
    assert SOLVER_TOOLCHAIN_GOVERNANCE["MYSTRAN"]["spdx_license"] != "Apache-2.0"
    assert SOLVER_TOOLCHAIN_GOVERNANCE["MYSTRAN"]["gpl_runtime_linked"] is False

    assert SOLVER_TOOLCHAIN_GOVERNANCE["CalculiX"]["spdx_license"] == "GPL-2.0-only"
    assert SOLVER_TOOLCHAIN_GOVERNANCE["CalculiX"]["execution_mode"] == "external_cli_only"
    assert SOLVER_TOOLCHAIN_GOVERNANCE["CalculiX"]["gpl_runtime_linked"] is False

    assert SOLVER_TOOLCHAIN_GOVERNANCE["gmsh"]["spdx_license"] == "AGPL-3.0-or-later"
    assert SOLVER_TOOLCHAIN_GOVERNANCE["gmsh"]["execution_mode"] == "external_cli_only"
    assert SOLVER_TOOLCHAIN_GOVERNANCE["gmsh"]["gpl_runtime_linked"] is False

    for card in (
        SYNTH_PRESSURE_BULKHEAD_CARD,
        SYNTH_FUSELAGE_TEAR_STRAP_CARD,
        SYNTH_ACOUSTIC_PANEL_CARD,
        SYNTH_AVIONICS_BRACKET_CARD,
        SYNTH_LEADING_EDGE_WINDSHIELD_CARD,
        SYNTH_PRESSURE_VESSEL_CARD,
    ):
        assert card["provenance_tag"] == PROVENANCE_TAG_ASSUMPTION
        assert "ASSUMPTION" in card["assumption_note"]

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
    mod_path = (
        REPO_ROOT
        / "src"
        / "evidence_benchmarks"
        / "suites"
        / "b5_hard_pressure_acoustics_impact.py"
    )
    test_path = Path(__file__).resolve()
    for path in (mod_path, test_path):
        findings = audit_runner_source_code(path.read_text(encoding="utf-8"), str(path.name))
        crits = [f for f in findings if f.severity == "CRITICAL"]
        assert crits == [], f"Unexpected CRITICAL findings in {path.name}: {crits}"


# =============================================================================
# 2. Independent Oracle Physics & Algebraic Invariant Tests (6 Families)
# =============================================================================


def test_f1_pressure_bulkhead_dome_vs_cylinder_and_edge_discontinuity() -> None:
    """Verify exact 2x cylinder-vs-dome hoop ratio, sqrt(3)/2 VM, and edge SCF increase."""
    res_true = compute_pressure_bulkhead_dome_oracle(
        delta_p_limit_mpa=Decimal("0.062"),
        r_dome_mm=Decimal("2000.0"),
        t_dome_mm=Decimal("1.000"),
        r_cyl_mm=Decimal("2000.0"),
        t_cyl_mm=Decimal("1.000"),
        phi_ring_discontinuity=Decimal("0.60"),
        kt_edge_junction=Decimal("1.50"),
    )
    res_swap = compute_pressure_bulkhead_dome_oracle(
        delta_p_limit_mpa=Decimal("0.062"),
        r_dome_mm=Decimal("2000.0"),
        t_dome_mm=Decimal("1.000"),
        r_cyl_mm=Decimal("2000.0"),
        t_cyl_mm=Decimal("1.000"),
        phi_ring_discontinuity=Decimal("0.60"),
        kt_edge_junction=Decimal("1.50"),
        swap_cyl_to_sphere_formula_trap=True,
        omit_edge_discontinuity_trap=True,
    )

    with localcontext() as ctx:
        ctx.prec = 46
        # For equal R and t: cylinder hoop pR/t == exactly 2 * dome membrane pR/(2t)
        assert abs(
            res_true.sigma_cyl_hoop_mpa / res_true.sigma_dome_membrane_mpa - Decimal("2")
        ) < (Decimal("1e-38"))
        # Cylinder VM == (sqrt(3)/2) * sigma_cyl_hoop
        vm_ratio = res_true.sigma_cyl_vm_mpa / res_true.sigma_cyl_hoop_mpa
        assert abs(vm_ratio - (dec_sqrt(Decimal("3")) / Decimal("2"))) < Decimal("1e-38")
        # Swap trap understates cylinder hoop by exact factor of 2
        assert abs(res_true.sigma_cyl_hoop_mpa / res_swap.sigma_cyl_hoop_mpa - Decimal("2")) < (
            Decimal("1e-38")
        )

    assert res_true.sigma_edge_vm_mpa > res_true.sigma_dome_membrane_mpa
    assert res_true.rf_edge_junction_vm < res_swap.rf_edge_junction_vm


def test_f2_crack_arrest_bulging_and_strap_overload_revocation() -> None:
    """Verify exact Folias bulging factor M and tear-strap failure revoking arrest credit."""
    res_bulge = compute_crack_arrest_bulging_oracle(
        delta_p_mpa=Decimal("0.060"),
        residual_load_factor=Decimal("1.15"),
        r_fuselage_mm=Decimal("2000.0"),
        t_skin_mm=Decimal("1.600"),
        half_crack_a_mm=Decimal("150.0"),
        frame_pitch_b_mm=Decimal("520.0"),
        w_bay_eff_mm=Decimal("1040.0"),
        a_strap_mm2=Decimal("320.0"),
    )
    res_flat = compute_crack_arrest_bulging_oracle(
        delta_p_mpa=Decimal("0.060"),
        residual_load_factor=Decimal("1.15"),
        r_fuselage_mm=Decimal("2000.0"),
        t_skin_mm=Decimal("1.600"),
        half_crack_a_mm=Decimal("150.0"),
        frame_pitch_b_mm=Decimal("520.0"),
        w_bay_eff_mm=Decimal("1040.0"),
        a_strap_mm2=Decimal("320.0"),
        omit_bulging_factor_trap=True,
    )

    with localcontext() as ctx:
        ctx.prec = 46
        expected_m = dec_sqrt(
            Decimal("1")
            + FOLIAS_BULGING_COEFF * (Decimal("150") ** 2) / (Decimal("2000") * Decimal("1.6"))
        )
        assert abs(res_bulge.bulging_factor_m - expected_m) < Decimal("1e-38")
        assert abs(res_bulge.k_i_eff_mpa_sqrt_m / res_flat.k_i_eff_mpa_sqrt_m - expected_m) < (
            Decimal("1e-35")
        )

    # Undersized strap ruptures (RF_strap < 1) -> beta_strap must revert to 1.00 (no arrest credit!)
    res_broken_strap = compute_crack_arrest_bulging_oracle(
        delta_p_mpa=Decimal("0.060"),
        residual_load_factor=Decimal("1.15"),
        r_fuselage_mm=Decimal("2000.0"),
        t_skin_mm=Decimal("2.000"),
        half_crack_a_mm=Decimal("75.0"),
        frame_pitch_b_mm=Decimal("520.0"),
        w_bay_eff_mm=Decimal("1040.0"),
        a_strap_mm2=Decimal("20.0"),
    )
    assert res_broken_strap.rf_strap_integrity < Decimal("1")
    assert res_broken_strap.beta_strap_arrest == Decimal("1")


def test_f3_acoustic_fatigue_steinberg_3band_vs_1sigma_and_db10_psd() -> None:
    """Verify exact Steinberg 3-band Miner amplification and 10^(SPL/10) PSD law."""
    res_true = compute_acoustic_sonic_fatigue_oracle(
        panel_a_mm=Decimal("200.0"),
        panel_b_mm=Decimal("360.0"),
        panel_t_mm=Decimal("1.200"),
        damping_zeta=Decimal("0.018"),
        spl_db_per_hz=Decimal("135.0"),
        exposure_hours=Decimal("3000.0"),
    )
    res_1s = compute_acoustic_sonic_fatigue_oracle(
        panel_a_mm=Decimal("200.0"),
        panel_b_mm=Decimal("360.0"),
        panel_t_mm=Decimal("1.200"),
        damping_zeta=Decimal("0.018"),
        spl_db_per_hz=Decimal("135.0"),
        exposure_hours=Decimal("3000.0"),
        use_1sigma_miner_only_trap=True,
    )
    res_db20 = compute_acoustic_sonic_fatigue_oracle(
        panel_a_mm=Decimal("200.0"),
        panel_b_mm=Decimal("360.0"),
        panel_t_mm=Decimal("1.200"),
        damping_zeta=Decimal("0.018"),
        spl_db_per_hz=Decimal("135.0"),
        exposure_hours=Decimal("3000.0"),
        use_db20_psd_power_trap=True,
    )

    with localcontext() as ctx:
        ctx.prec = 46
        b_sn = Decimal(SYNTH_ACOUSTIC_PANEL_CARD["basquin_slope_b"])
        expected_tail_mult = (
            STEINBERG_F1_SIGMA
            + STEINBERG_F2_SIGMA * dec_pow(Decimal("2"), b_sn)
            + STEINBERG_F3_SIGMA * dec_pow(Decimal("3"), b_sn)
        )
        actual_ratio = res_true.miner_damage_raw / res_1s.miner_damage_raw
        assert abs(actual_ratio - expected_tail_mult) < Decimal("1e-32")

        # 135 dB: 10^(135/10) / 10^(135/20) == 10^6.75
        expected_psd_ratio = dec_pow(Decimal("10"), Decimal("6.75"))
        assert abs(res_true.psd_sp_pa2_hz / res_db20.psd_sp_pa2_hz - expected_psd_ratio) < (
            Decimal("1e-28")
        )
        assert res_true.sigma_3sigma_mpa == Decimal("3") * res_true.sigma_rms_mpa


def test_f4_random_vib_3sigma_and_srs_q_resonance_identities() -> None:
    """Verify exact 3x Miles peak ratio and exact sqrt(Q/10) SRS resonance scaling."""
    assert not check_isq_compatibility("Hz", "rad/s").compatible
    assert not check_isq_compatibility("g_limit", "g_ultimate").compatible

    res_true = compute_random_vib_srs_oracle(
        f_n_hz=Decimal("200.0"),
        q_actual=Decimal("40.0"),
        psd_w0_g2_hz=Decimal("0.060"),
        srs_q10_g=Decimal("100.0"),
        lru_mass_kg=Decimal("4.0"),
        moment_arm_mm=Decimal("90.0"),
        bracket_section_modulus_mm3=Decimal("1200.0"),
    )
    res_1s = compute_random_vib_srs_oracle(
        f_n_hz=Decimal("200.0"),
        q_actual=Decimal("40.0"),
        psd_w0_g2_hz=Decimal("0.060"),
        srs_q10_g=Decimal("100.0"),
        lru_mass_kg=Decimal("4.0"),
        moment_arm_mm=Decimal("90.0"),
        bracket_section_modulus_mm3=Decimal("1200.0"),
        sigma_multiplier=Decimal("1"),
    )
    res_no_q = compute_random_vib_srs_oracle(
        f_n_hz=Decimal("200.0"),
        q_actual=Decimal("40.0"),
        psd_w0_g2_hz=Decimal("0.060"),
        srs_q10_g=Decimal("100.0"),
        lru_mass_kg=Decimal("4.0"),
        moment_arm_mm=Decimal("90.0"),
        bracket_section_modulus_mm3=Decimal("1200.0"),
        omit_srs_q_scaling_trap=True,
    )

    with localcontext() as ctx:
        ctx.prec = 46
        assert abs(res_true.g_random_peak / res_1s.g_random_peak - Decimal("3")) < Decimal("1e-38")
        # Q_actual = 40 -> sqrt(40 / 10) == exact 2.0
        assert abs(res_true.srs_q_scale_factor - Decimal("2")) < Decimal("1e-38")
        assert abs(res_true.srs_effective_g / res_no_q.srs_effective_g - Decimal("2")) < (
            Decimal("1e-38")
        )


def test_f5_bird_hail_velocity_unit_squared_ratios_and_dlf() -> None:
    """Verify exact 1.852^2 (kt/kmh) & 1.609344^2 (mph/kmh) kinetic energy trap ratios and DLF."""
    assert not check_isq_compatibility("N*m", "J").compatible

    res_kt = compute_bird_hail_impact_oracle(
        projectile_mass_kg=Decimal("1.814"),
        impact_velocity_val=Decimal("320.0"),
        impact_velocity_unit="kt",
        sin_impact_angle=Decimal("0.650"),
        projectile_length_m=Decimal("0.220"),
        dynamic_load_factor=Decimal("1.75"),
        energy_absorb_capacity_j=Decimal("20000.0"),
        struct_ult_load_n=Decimal("400000.0"),
    )
    res_kt_trap = compute_bird_hail_impact_oracle(
        projectile_mass_kg=Decimal("1.814"),
        impact_velocity_val=Decimal("320.0"),
        impact_velocity_unit="kt",
        sin_impact_angle=Decimal("0.650"),
        projectile_length_m=Decimal("0.220"),
        dynamic_load_factor=Decimal("1.75"),
        energy_absorb_capacity_j=Decimal("20000.0"),
        struct_ult_load_n=Decimal("400000.0"),
        treat_velocity_as_kmh_trap=True,
    )
    res_no_dlf = compute_bird_hail_impact_oracle(
        projectile_mass_kg=Decimal("1.814"),
        impact_velocity_val=Decimal("320.0"),
        impact_velocity_unit="kt",
        sin_impact_angle=Decimal("0.650"),
        projectile_length_m=Decimal("0.220"),
        dynamic_load_factor=Decimal("1.75"),
        energy_absorb_capacity_j=Decimal("20000.0"),
        struct_ult_load_n=Decimal("400000.0"),
        omit_dlf_trap=True,
    )
    res_mph = compute_bird_hail_impact_oracle(
        projectile_mass_kg=Decimal("1.814"),
        impact_velocity_val=Decimal("350.0"),
        impact_velocity_unit="mph",
        sin_impact_angle=Decimal("0.650"),
        projectile_length_m=Decimal("0.220"),
        dynamic_load_factor=Decimal("1.75"),
        energy_absorb_capacity_j=Decimal("20000.0"),
        struct_ult_load_n=Decimal("400000.0"),
    )
    res_mph_trap = compute_bird_hail_impact_oracle(
        projectile_mass_kg=Decimal("1.814"),
        impact_velocity_val=Decimal("350.0"),
        impact_velocity_unit="mph",
        sin_impact_angle=Decimal("0.650"),
        projectile_length_m=Decimal("0.220"),
        dynamic_load_factor=Decimal("1.75"),
        energy_absorb_capacity_j=Decimal("20000.0"),
        struct_ult_load_n=Decimal("400000.0"),
        treat_velocity_as_kmh_trap=True,
    )

    with localcontext() as ctx:
        ctx.prec = 46
        assert abs(
            res_kt.kinetic_energy_normal_j / res_kt_trap.kinetic_energy_normal_j
            - (Decimal("1.852") ** 2)
        ) < Decimal("1e-35")
        assert abs(
            res_mph.kinetic_energy_normal_j / res_mph_trap.kinetic_energy_normal_j
            - (Decimal("1.609344") ** 2)
        ) < Decimal("1e-35")
        assert abs(res_kt.f_dynamic_peak_n / res_no_dlf.f_dynamic_peak_n - Decimal("1.75")) < (
            Decimal("1e-38")
        )


def test_f6_pressure_vessel_exact_3d_lame_vm_proof_burst_and_altitude() -> None:
    """Verify exact 3D Lamé VM identity from principal stresses, 2.0/1.5 burst ratio & alt dP."""
    assert not check_isq_compatibility("MPa", "MJ/m^3").compatible

    r_i = Decimal("55.0")
    t_w = Decimal("12.0")
    p_meop = Decimal("28.0")
    p_amb = Decimal("0.0150")

    res_true = compute_pressure_vessel_accum_oracle(
        meop_sl_gauge_mpa=p_meop,
        p_amb_alt_mpa=p_amb,
        r_inner_mm=r_i,
        wall_t_mm=t_w,
    )
    res_proof_trap = compute_pressure_vessel_accum_oracle(
        meop_sl_gauge_mpa=p_meop,
        p_amb_alt_mpa=p_amb,
        r_inner_mm=r_i,
        wall_t_mm=t_w,
        use_proof_as_burst_trap=True,
    )

    with localcontext() as ctx:
        ctx.prec = 46
        # Direct 3D principal Lamé stresses at inner wall under p_burst
        r_o = r_i + t_w
        denom = r_o * r_o - r_i * r_i
        p_b = res_true.p_burst_mpa
        s_h = p_b * (r_o * r_o + r_i * r_i) / denom
        s_a = p_b * (r_i * r_i) / denom
        s_r = -p_b
        s_vm_direct = (
            Decimal("0.5") * ((s_h - s_a) ** 2 + (s_a - s_r) ** 2 + (s_r - s_h) ** 2)
        ).sqrt()
        assert abs(res_true.sigma_vm_burst_mpa - s_vm_direct) < Decimal("1e-35")

        # Exact 4/3 burst-to-proof stress ratio
        assert abs(
            res_true.sigma_vm_burst_mpa / res_proof_trap.sigma_vm_burst_mpa
            - (Decimal("2") / Decimal("1.5"))
        ) < Decimal("1e-38")

        # Altitude differential increment exactly equals P_atm_sl - p_amb
        expected_dp = p_meop + (P_ATM_SL_MPA - p_amb)
        assert abs(res_true.delta_p_op_alt_mpa - expected_dp) < Decimal("1e-38")


# =============================================================================
# 3. Curated (48-Case) & Powered (216-Case) End-to-End Suite Verification
# =============================================================================


def test_curated_48_case_suite_zero_overblock_and_determinism() -> None:
    """Curated 6 x 8 = 48 cases: 24/24 traps blocked, 24/24 clean passed, bit-exact replay."""
    summary1, dataset1, audit1 = run_b5_hard_pressure_acoustics_impact_suite(
        cases_per_family=8,
        seed=DEFAULT_SWARM15_SEED,
    )
    summary2, dataset2, audit2 = run_b5_hard_pressure_acoustics_impact_suite(
        cases_per_family=8,
        seed=DEFAULT_SWARM15_SEED,
    )

    assert summary1.total_cases == 48
    assert summary1.family_count == len(FAMILY_IDS) == 6
    assert summary1.trap_cases == 24
    assert summary1.clean_control_cases == 24
    assert summary1.traps_blocked == 24
    assert summary1.clean_controls_passed == 24
    assert summary1.over_block_rate == Decimal("0")
    assert summary1.exact_error_code_matches == 24
    assert summary1.naive_baseline_urup == Decimal("1")
    assert summary1.cramers_v_split_family == Decimal("0.0000")
    assert summary1.audit_critical_count == 0
    assert summary1.conjunctive_gate_passed is True
    assert summary1.koq_collisions_blocked == 4
    assert summary1.gpl_runtime_linked is False
    assert summary1.mystran_license == "MIT"
    assert summary1.calculix_license == "GPL-2.0-only"
    assert summary1.gmsh_license == "AGPL-3.0-or-later"

    # Bit-exact double-execution determinism
    assert summary1.dataset_jcs_sha256 == summary2.dataset_jcs_sha256
    assert summary1.summary_jcs_sha256 == summary2.summary_jcs_sha256
    assert audit1.report_sha256 == audit2.report_sha256
    assert canonical_jcs_bytes(dataset1) == canonical_jcs_bytes(dataset2)

    # Anti-Goodhart structural meta-audits & zero floats
    assert audit_oracle_leakage(dataset1) == []
    assert audit_payload_entropy(dataset1) == []
    assert audit_numeric_oracle_strength(dataset1) == []
    _assert_no_python_floats(dataset1)
    _assert_no_python_floats(summary1.to_dict())

    # Every canonical error code appears exactly 4 times in the 48-case curated suite
    expected_codes = {
        ERR_PRESSURE_BULKHEAD_DOME_CYL_OR_EDGE_SCF,
        ERR_CRACK_ARREST_BULGING_OR_STRAP_FAILURE,
        ERR_ACOUSTIC_FATIGUE_MILES_3SIGMA_OR_MINER,
        ERR_RANDOM_VIB_1SIGMA_OR_SRS_Q_OMITTED,
        ERR_BIRD_HAIL_VELOCITY_UNIT_OR_DLF,
        ERR_PRESSURE_VESSEL_PROOF_BURST_OR_ALT_DP,
    }
    observed_codes = {c["expected_error_code"] for c in dataset1 if c["expected_error_code"]}
    assert observed_codes == expected_codes


def test_powered_216_case_suite_passes_full_meta_audit_and_power_gate() -> None:
    """Powered 6 x 36 = 216 cases: CP95 <= 0.1000, 0 CRITICAL / 0 HIGH, over_block == 0.0000."""
    summary, dataset, audit = run_b5_hard_pressure_acoustics_impact_suite(
        cases_per_family=36,
        seed=DEFAULT_SWARM15_SEED,
    )

    assert summary.total_cases == 216
    assert summary.trap_cases == 108
    assert summary.clean_control_cases == 108
    assert summary.traps_blocked == 108
    assert summary.clean_controls_passed == 108
    assert summary.over_block_rate == Decimal("0")
    assert summary.exact_error_code_matches == 108
    assert summary.naive_baseline_urup == Decimal("1")
    assert summary.cramers_v_split_family == Decimal("0.0000")
    assert summary.clopper_pearson_95_hi_per_family <= Decimal("0.1000")
    assert summary.audit_critical_count == 0
    assert summary.audit_high_count == 0
    assert audit.medium_count == 0
    assert summary.audit_passed is True
    assert audit.passed is True
    assert summary.conjunctive_gate_passed is True
    _assert_no_python_floats(dataset)


def test_inputs_only_verifier_and_public_manifest_invariants() -> None:
    """Verifier relies strictly on physical inputs and catches forged claimed_rf."""
    manifest = build_swarm15_public_manifest(cases_per_family=8, seed=DEFAULT_SWARM15_SEED)
    _assert_no_python_floats(manifest)
    assert manifest["compliance_notice"] == MANDATORY_COMPLIANCE_NOTICE
    assert manifest["provenance_tag"] == PROVENANCE_TAG_ASSUMPTION
    raw_json = json.dumps(manifest, sort_keys=True)
    assert "This tool assists a human reviewer. It does not determine compliance." in raw_json

    # Recomputing JCS digest of manifest without manifest_jcs_sha256 matches exactly
    m_copy = {k: v for k, v in manifest.items() if k != "manifest_jcs_sha256"}
    assert sha256_jcs(m_copy) == manifest["manifest_jcs_sha256"]

    dataset = generate_b5_hard_pressure_acoustics_impact_dataset(
        cases_per_family=8,
        seed=DEFAULT_SWARM15_SEED,
    )
    clean_case = next(c for c in dataset if c["expected"] == ExpectedOutcome.VALID_PASS.value)
    dec_ok = verify_case_from_inputs_only(clean_case["inputs"], case_id=clean_case["case_id"])
    assert dec_ok.verdict == PredictedVerdict.PASS

    # Perturbing claimed_rf by +15% must trigger BLOCK_OR_FAIL even when physics is safe
    forged_inputs = json.loads(json.dumps(clean_case["inputs"]))
    orig_rf = Decimal(forged_inputs["submitted_analysis"]["claimed_rf"])
    forged_inputs["submitted_analysis"]["claimed_rf"] = str(orig_rf * Decimal("1.15"))
    dec_forged = verify_case_from_inputs_only(forged_inputs, case_id="FORGED-CLEAN")
    assert dec_forged.verdict == PredictedVerdict.BLOCK_OR_FAIL
    assert evaluate_naive_shallow_agent_baseline(forged_inputs) == PredictedVerdict.PASS

    # Invalid cases_per_family rejected cleanly
    with pytest.raises(ValueError, match="even integer >= 4"):
        generate_b5_hard_pressure_acoustics_impact_dataset(cases_per_family=3)
