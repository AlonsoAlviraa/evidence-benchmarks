"""Offline, deterministic, double-execution pytest suite for B5-HARD-CREEP-CORROSION-SCC (SWARM-16).

Verifies:
  1. Zero-float pure-Decimal math kernel, conservative rounding (ROUND_FLOOR on allowables/RF/MS,
     ROUND_CEILING on demands/damage), RFC-8785 JCS canonicalization, and zero forbidden
     ``evidence_*`` SUT module imports.
  2. Governance contracts: verbatim compliance disclaimer, MYSTRAN == MIT (never Apache-2.0),
     CalculiX == GPL-2.0-only & gmsh == AGPL-3.0-or-later (CLI-only, gpl_runtime_linked == False),
     and ASSUMPTION_SYNTHETIC_NON_PROPRIETARY provenance tags on all material cards.
  3. Exact independent physical & mathematical invariants for all 6 families:
     - F1: Creep Larson-Miller (exact K/R absolute conversion, C/F trap inflation, Jensen's
       inequality linear > log-stress interpolation, and exact log round-trip on IN718 & Ti-6Al-4V).
     - F2: TMF In-Phase vs Out-of-Phase exhaust pylon creep-fatigue (ASME bilinear (0.30, 0.30)
       boundary identities, strict D_asme > D_linear interior dominance, IP vs OP 4x creep ratio).
     - F3: Al 7075-T6 (ST~48 MPa) vs 7075-T73 (ST~295 MPa) SCC directional thresholds, K_I check,
       L/LT-for-ST substitution trap, and assembly residual stress trap.
     - F4: Corrosion/exfoliation nonlinear power laws (1/r axial, 1/r^2 bending, r^3 flexural I)
       and fretting cyclic concentration K_fret.
     - F5: Hydrogen embrittlement in UHS landing-gear steels (>= 1240 MPa 300M / 4340 vs
       < 1240 MPa 4340): K_ISCC drop vs dry K_Ic, sustained-stress limits, and post-plate bake.
     - F6: Oxidation/decarburization effective thickness + E(T) quadratic softening on Euler
       buckling (E(T)*t_eff^3) and Ti-Al-Steel dissimilar CTE joint hot overload / cold-soak loss.
  4. Curated 48-case (6 x 8) suite: 24/24 traps blocked, 24/24 clean controls passed
     (over_block_rate == 0.0000), 24/24 exact canonical error codes, naive URUP == 1.0000,
     Cramer's V == 0.0000, bit-exact double-execution determinism, 0 CRITICAL audit findings.
  5. Powered 216-case (6 x 36) suite: 108/108 traps blocked, 108/108 clean controls passed,
     Clopper-Pearson 95% upper bound <= 0.1000, 0 CRITICAL / 0 HIGH in full meta-audit.

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import ast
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
from evidence_benchmarks.suites.b5_hard_creep_corrosion_scc import (
    ASME_BILINEAR_DC_KNEE,
    ASME_BILINEAR_DF_KNEE,
    CELSIUS_TO_KELVIN_OFFSET,
    DEFAULT_SWARM16_SEED,
    ERR_CORROSION_NONLINEAR_THICKNESS_STIFFNESS,
    ERR_CREEP_LMP_ABSOLUTE_TEMP_OR_LOG_INTERP,
    ERR_HYDROGEN_EMBRITTLEMENT_UHS_STEEL,
    ERR_OXIDATION_MODULUS_ET_OR_DISSIMILAR_CTE,
    ERR_SCC_AL7075_ST_DIRECTION_OR_RESIDUAL,
    ERR_TMF_CREEP_FATIGUE_ASME_ENVELOPE,
    FAHRENHEIT_TO_RANKINE_OFFSET,
    FAMILY_IDS,
    HE_UHS_STEEL_THRESHOLD_MPA,
    MANDATORY_COMPLIANCE_NOTICE,
    PROVENANCE_TAG_ASSUMPTION,
    SOLVER_TOOLCHAIN_GOVERNANCE,
    SYNTH_AL7075_T6_SCC_CARD,
    SYNTH_AL7075_T73_SCC_CARD,
    SYNTH_CORROSION_PANEL_CARD,
    SYNTH_IN718_CREEP_CARD,
    SYNTH_PYLON_TMF_CARD,
    SYNTH_STEEL_300M_HE_CARD,
    SYNTH_STEEL_4340_LOW_HE_CARD,
    SYNTH_STEEL_4340_UHS_HE_CARD,
    SYNTH_TI64_CREEP_CARD,
    SYNTH_TI_AL_STEEL_THERMAL_CARD,
    build_swarm16_public_manifest,
    compute_aluminum_scc_oracle,
    compute_corrosion_exfoliation_fretting_oracle,
    compute_creep_larson_miller_oracle,
    compute_hydrogen_embrittlement_steel_oracle,
    compute_oxidation_modulus_cte_joint_oracle,
    compute_tmf_creep_fatigue_oracle,
    convert_temp_to_kelvin,
    dec_log10,
    dec_pow10,
    dec_sqrt,
    evaluate_naive_linear_agent_baseline,
    generate_b5_hard_creep_corrosion_scc_dataset,
    q_down,
    q_up,
    run_b5_hard_creep_corrosion_scc_suite,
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
# 1. Pure-Decimal Kernel, Conservative Rounding, Governance & Static AST Audit
# =============================================================================


def test_pure_decimal_math_conservative_rounding_and_temp_conversions() -> None:
    """Pure-Decimal math holds to < 1e-35 and conservative rounding never inflates RF."""
    with localcontext() as ctx:
        ctx.prec = 46
        assert abs(dec_sqrt(Decimal("2")) ** 2 - Decimal("2")) < Decimal("1e-40")
        assert abs(dec_pow10(dec_log10(Decimal("345.6789"))) - Decimal("345.6789")) < Decimal(
            "1e-38"
        )

    # Conservative rounding: 0.99996 must NEVER round up to 1.0000 PASS
    borderline_unsafe = Decimal("0.99996")
    assert q_down(borderline_unsafe) == Decimal("0.9999")
    assert q_down(borderline_unsafe) < Decimal("1")
    assert q_up(Decimal("1.00001")) == Decimal("1.0001")
    for sample in (Decimal("0.123456"), Decimal("-0.00001"), Decimal("1.99999")):
        assert q_down(sample) <= sample <= q_up(sample)

    # Exact NIST SP 811 temperature conversions
    assert str(CELSIUS_TO_KELVIN_OFFSET) == "273.15"
    assert str(FAHRENHEIT_TO_RANKINE_OFFSET) == "459.67"
    assert convert_temp_to_kelvin(Decimal("650"), "C") == Decimal("923.15")
    assert convert_temp_to_kelvin(Decimal("32"), "F") == Decimal("273.15")
    assert convert_temp_to_kelvin(Decimal("212"), "F") == Decimal("373.15")
    assert convert_temp_to_kelvin(Decimal("491.67"), "R") == Decimal("273.15")


def test_governance_disclaimer_licenses_zero_float_ast_and_decoupling() -> None:
    """Verify verbatim disclaimer, licenses, ASSUMPTION tags, zero float AST, and zero SUT."""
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
    ):
        entry = SOLVER_TOOLCHAIN_GOVERNANCE[tool_name]
        assert entry["spdx_license"] == expected_spdx
        assert entry["execution_mode"] == "external_cli_only"
        assert entry["gpl_runtime_linked"] is False

    # ASSUMPTION tags on all 10 synthetic material cards
    for card in (
        SYNTH_IN718_CREEP_CARD,
        SYNTH_TI64_CREEP_CARD,
        SYNTH_PYLON_TMF_CARD,
        SYNTH_AL7075_T6_SCC_CARD,
        SYNTH_AL7075_T73_SCC_CARD,
        SYNTH_CORROSION_PANEL_CARD,
        SYNTH_STEEL_300M_HE_CARD,
        SYNTH_STEEL_4340_UHS_HE_CARD,
        SYNTH_STEEL_4340_LOW_HE_CARD,
        SYNTH_TI_AL_STEEL_THERMAL_CARD,
    ):
        assert card["provenance_tag"] == PROVENANCE_TAG_ASSUMPTION
        assert "ASSUMPTION" in card["assumption_note"]

    # Strict decoupling from evidence_* SUT modules at runtime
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

    # Static AST audit for ZERO float literals / float() calls and ZERO CRITICAL runner findings
    mod_path = (
        REPO_ROOT / "src" / "evidence_benchmarks" / "suites" / "b5_hard_creep_corrosion_scc.py"
    )
    test_path = Path(__file__).resolve()
    for path in (mod_path, test_path):
        src = path.read_text(encoding="utf-8")
        tree = ast.parse(src, filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, float):
                raise AssertionError(f"Forbidden float literal at {path.name}:{node.lineno}")
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == "float"
            ):
                raise AssertionError(f"Forbidden float() call at {path.name}:{node.lineno}")
        findings = audit_runner_source_code(src, str(path.name))
        crits = [f for f in findings if f.severity == "CRITICAL"]
        assert crits == [], f"Unexpected CRITICAL findings in {path.name}: {crits}"


# =============================================================================
# 2. Independent Oracle Physics & Mathematical Invariant Tests (6 Families)
# =============================================================================


def test_f1_creep_larson_miller_absolute_temp_and_jensen_log_interp() -> None:
    """Verify K/R exact 9/5 ratio, Celsius/Fahrenheit trap inflation, and linear > log stress."""
    # Exact Kelvin vs Celsius trap on IN718 at 650 C, 1000 hr
    res_true = compute_creep_larson_miller_oracle(
        temperature_value=Decimal("650"),
        temperature_unit="C",
        required_life_hr=Decimal("1000"),
        applied_stress_mpa=Decimal("440"),
        material=SYNTH_IN718_CREEP_CARD,
    )
    res_c_trap = compute_creep_larson_miller_oracle(
        temperature_value=Decimal("650"),
        temperature_unit="C",
        required_life_hr=Decimal("1000"),
        applied_stress_mpa=Decimal("440"),
        material=SYNTH_IN718_CREEP_CARD,
        use_relative_temp_trap=True,
    )
    with localcontext() as ctx:
        ctx.prec = 46
        assert res_true.t_abs_kelvin == Decimal("923.15")
        expected_lmp_k = Decimal("923.15") * Decimal("23")
        assert abs(res_true.lmp_k_hr - expected_lmp_k) < Decimal("1e-35")
        assert abs(res_true.lmp_r_hr / res_true.lmp_k_hr - Decimal("9") / Decimal("5")) < Decimal(
            "1e-38"
        )
        # Celsius trap understates LMP by exact 273.15 * 23 = 6282.45 K-hr
        assert abs((res_true.lmp_k_hr - res_c_trap.lmp_k_hr) - Decimal("6282.45")) < Decimal(
            "1e-35"
        )

    assert res_true.rf_governing < Decimal("1")
    assert res_c_trap.rf_governing > Decimal("2")

    # Jensen's inequality: linear chord strictly overestimates convex log10(sigma) curve
    for mat, temp_c, life_hr in (
        (SYNTH_IN718_CREEP_CARD, Decimal("710"), Decimal("5000")),
        (SYNTH_TI64_CREEP_CARD, Decimal("515"), Decimal("5000")),
    ):
        r_log = compute_creep_larson_miller_oracle(
            temperature_value=temp_c,
            temperature_unit="C",
            required_life_hr=life_hr,
            applied_stress_mpa=Decimal("130"),
            material=mat,
        )
        r_lin = compute_creep_larson_miller_oracle(
            temperature_value=temp_c,
            temperature_unit="C",
            required_life_hr=life_hr,
            applied_stress_mpa=Decimal("130"),
            material=mat,
            use_linear_stress_interp_trap=True,
        )
        assert r_lin.sigma_allow_creep_mpa > r_log.sigma_allow_creep_mpa * Decimal("1.20")
        # Exact round-trip: applying sigma_allow yields RF_stress == 1 and t_rupture == life_hr
        r_rt = compute_creep_larson_miller_oracle(
            temperature_value=temp_c,
            temperature_unit="C",
            required_life_hr=life_hr,
            applied_stress_mpa=r_log.sigma_allow_creep_mpa,
            material=mat,
        )
        assert abs(r_rt.rf_creep_stress - Decimal("1")) < Decimal("1e-30")
        assert abs(r_rt.t_rupture_allow_hr - life_hr) < Decimal("1e-25")


def test_f2_tmf_asme_bilinear_envelope_and_ip_vs_op_phase_invariants() -> None:
    """Verify ASME (0.30, 0.30) bilinear identities, D_asme > D_lin, and IP vs OP 4x creep."""
    assert Decimal("0.30") == ASME_BILINEAR_DF_KNEE
    assert Decimal("0.30") == ASME_BILINEAR_DC_KNEE

    # Exact knee & interior check: D_f = 0.40, D_c = 0.40 -> D_lin = 0.80, D_asme = 4/3
    probe = compute_tmf_creep_fatigue_oracle(
        tmf_phase_mode="in_phase",
        n_applied_cycles=Decimal("1000"),
        n_f_isothermal_cycles=Decimal("10000"),
        hold_time_per_cycle_hr=Decimal("0.1"),
        t_max_c=Decimal("660"),
        sigma_hold_mpa=Decimal("390"),
    )
    k_ip = Decimal(SYNTH_PYLON_TMF_CARD["k_tmf_in_phase"])
    with localcontext() as ctx:
        ctx.prec = 46
        n_cyc = (Decimal("0.40") * Decimal("10000")) / k_ip
        t_dwell = (Decimal("0.40") * probe.t_rupture_hold_hr) / n_cyc

    res_ip = compute_tmf_creep_fatigue_oracle(
        tmf_phase_mode="in_phase",
        n_applied_cycles=n_cyc,
        n_f_isothermal_cycles=Decimal("10000"),
        hold_time_per_cycle_hr=t_dwell,
        t_max_c=Decimal("660"),
        sigma_hold_mpa=Decimal("390"),
    )
    res_lin_trap = compute_tmf_creep_fatigue_oracle(
        tmf_phase_mode="in_phase",
        n_applied_cycles=n_cyc,
        n_f_isothermal_cycles=Decimal("10000"),
        hold_time_per_cycle_hr=t_dwell,
        t_max_c=Decimal("660"),
        sigma_hold_mpa=Decimal("390"),
        use_linear_envelope_trap=True,
    )
    res_op = compute_tmf_creep_fatigue_oracle(
        tmf_phase_mode="out_of_phase",
        n_applied_cycles=n_cyc,
        n_f_isothermal_cycles=Decimal("10000"),
        hold_time_per_cycle_hr=t_dwell,
        t_max_c=Decimal("660"),
        sigma_hold_mpa=Decimal("390"),
    )

    with localcontext() as ctx:
        ctx.prec = 46
        assert abs(res_ip.d_linear_robinson_taira - Decimal("0.80")) < Decimal("1e-30")
        assert abs(res_ip.d_asme_bilinear - (Decimal("4") / Decimal("3"))) < Decimal("1e-30")
        assert abs(res_ip.rf_asme_bilinear - Decimal("0.75")) < Decimal("1e-30")
        assert abs(res_lin_trap.rf_governing - Decimal("1.25")) < Decimal("1e-30")
        # In-Phase creep dwell weight (1.00) is exactly 4x Out-of-Phase (0.25)
        assert abs(res_ip.d_creep / res_op.d_creep - Decimal("4")) < Decimal("1e-35")

    assert res_ip.d_asme_bilinear > res_ip.d_linear_robinson_taira
    assert res_ip.rf_governing < Decimal("1")
    assert res_lin_trap.rf_governing > Decimal("1.20")


def test_f3_al7075_t6_vs_t73_scc_st_direction_and_residual_stress() -> None:
    """Verify 7075-T6 ST=48 MPa vs 7075-T73 ST=295 MPa, L/LT trap, and residual omission."""
    res_t6_st = compute_aluminum_scc_oracle(
        grain_direction="ST",
        sigma_applied_sustained_mpa=Decimal("32"),
        sigma_residual_assembly_mpa=Decimal("40"),
        flaw_depth_mm=Decimal("0.25"),
        geometry_factor_y=Decimal("1.12"),
        material=SYNTH_AL7075_T6_SCC_CARD,
    )
    res_t6_lt_trap = compute_aluminum_scc_oracle(
        grain_direction="ST",
        sigma_applied_sustained_mpa=Decimal("32"),
        sigma_residual_assembly_mpa=Decimal("40"),
        flaw_depth_mm=Decimal("0.25"),
        geometry_factor_y=Decimal("1.12"),
        material=SYNTH_AL7075_T6_SCC_CARD,
        override_direction_for_trap="LT",
    )
    res_t6_no_res = compute_aluminum_scc_oracle(
        grain_direction="ST",
        sigma_applied_sustained_mpa=Decimal("32"),
        sigma_residual_assembly_mpa=Decimal("40"),
        flaw_depth_mm=Decimal("0.25"),
        geometry_factor_y=Decimal("1.12"),
        material=SYNTH_AL7075_T6_SCC_CARD,
        omit_residual_stress_trap=True,
    )
    res_t73_st = compute_aluminum_scc_oracle(
        grain_direction="ST",
        sigma_applied_sustained_mpa=Decimal("32"),
        sigma_residual_assembly_mpa=Decimal("40"),
        flaw_depth_mm=Decimal("0.25"),
        geometry_factor_y=Decimal("1.12"),
        material=SYNTH_AL7075_T73_SCC_CARD,
    )

    assert res_t6_st.sigma_scc_threshold_mpa == Decimal("48")
    assert res_t73_st.sigma_scc_threshold_mpa == Decimal("295")
    assert res_t6_st.sigma_sustained_total_mpa == Decimal("72")
    assert q_down(res_t6_st.rf_scc_stress) == Decimal("0.6666")
    assert res_t6_st.rf_governing < Decimal("1")
    assert res_t6_lt_trap.rf_governing > Decimal("3")
    assert res_t6_no_res.rf_governing == Decimal("1.5")
    assert res_t73_st.rf_governing > Decimal("4")


def test_f4_corrosion_exfoliation_cubic_stiffness_and_fretting_scaling() -> None:
    """Verify exact 1/r axial, 1/r^2 bending, and r^3 = 0.512 stiffness at 20% thickness loss."""
    res_nom = compute_corrosion_exfoliation_fretting_oracle(
        width_b_mm=Decimal("100"),
        t_nominal_mm=Decimal("5.0"),
        thickness_loss_mm=Decimal("0"),
        axial_load_n=Decimal("25000"),
        bending_moment_nmm=Decimal("25000"),
        min_required_i_ratio=Decimal("0.62"),
        cyclic_stress_fraction=Decimal("0.60"),
        k_fretting_factor=Decimal("1.60"),
    )
    res_20pct = compute_corrosion_exfoliation_fretting_oracle(
        width_b_mm=Decimal("100"),
        t_nominal_mm=Decimal("5.0"),
        thickness_loss_mm=Decimal("1.0"),
        axial_load_n=Decimal("25000"),
        bending_moment_nmm=Decimal("25000"),
        min_required_i_ratio=Decimal("0.62"),
        cyclic_stress_fraction=Decimal("0.60"),
        k_fretting_factor=Decimal("1.60"),
    )
    res_lin_trap = compute_corrosion_exfoliation_fretting_oracle(
        width_b_mm=Decimal("100"),
        t_nominal_mm=Decimal("5.0"),
        thickness_loss_mm=Decimal("1.0"),
        axial_load_n=Decimal("25000"),
        bending_moment_nmm=Decimal("25000"),
        min_required_i_ratio=Decimal("0.62"),
        cyclic_stress_fraction=Decimal("0.60"),
        k_fretting_factor=Decimal("1.60"),
        use_linear_thickness_trap=True,
    )
    res_no_fret = compute_corrosion_exfoliation_fretting_oracle(
        width_b_mm=Decimal("100"),
        t_nominal_mm=Decimal("5.0"),
        thickness_loss_mm=Decimal("1.0"),
        axial_load_n=Decimal("25000"),
        bending_moment_nmm=Decimal("25000"),
        min_required_i_ratio=Decimal("0.62"),
        cyclic_stress_fraction=Decimal("0.60"),
        k_fretting_factor=Decimal("1.60"),
        omit_fretting_factor_trap=True,
    )

    with localcontext() as ctx:
        ctx.prec = 46
        assert res_20pct.thickness_ratio_r == Decimal("0.8")
        assert abs(res_20pct.stiffness_retention_ratio - Decimal("0.512")) < Decimal("1e-35")
        assert abs(
            res_20pct.sigma_axial_corr_mpa / res_nom.sigma_axial_corr_mpa - Decimal("1.25")
        ) < Decimal("1e-35")
        assert abs(
            res_20pct.sigma_bending_corr_mpa / res_nom.sigma_bending_corr_mpa - Decimal("1.5625")
        ) < Decimal("1e-35")
        assert abs(
            res_20pct.sigma_fretting_cyclic_mpa / res_no_fret.sigma_fretting_cyclic_mpa
            - Decimal("1.60")
        ) < Decimal("1e-35")

    assert res_20pct.rf_flexural_stiffness < Decimal("0.83")
    assert res_lin_trap.rf_flexural_stiffness > Decimal("1.29")


def test_f5_hydrogen_embrittlement_uhs_steel_1240mpa_kiscc_and_bake() -> None:
    """Verify >= 1240 MPa UHS trigger, dry K_Ic trap vs K_ISCC, and post-plate bake collapse."""
    assert Decimal("1240") == HE_UHS_STEEL_THRESHOLD_MPA

    res_unbaked = compute_hydrogen_embrittlement_steel_oracle(
        sigma_static_sustained_mpa=Decimal("340"),
        sigma_pressfit_residual_mpa=Decimal("180"),
        flaw_depth_mm=Decimal("0.90"),
        geometry_factor_y=Decimal("1.12"),
        electroplated_or_pickled=True,
        bake_delay_hours=Decimal("12"),
        bake_duration_hours=Decimal("10"),
        bake_temp_c=Decimal("175"),
        material=SYNTH_STEEL_300M_HE_CARD,
    )
    res_baked = compute_hydrogen_embrittlement_steel_oracle(
        sigma_static_sustained_mpa=Decimal("340"),
        sigma_pressfit_residual_mpa=Decimal("180"),
        flaw_depth_mm=Decimal("0.90"),
        geometry_factor_y=Decimal("1.12"),
        electroplated_or_pickled=True,
        bake_delay_hours=Decimal("2"),
        bake_duration_hours=Decimal("24"),
        bake_temp_c=Decimal("195"),
        material=SYNTH_STEEL_300M_HE_CARD,
    )
    res_low_4340 = compute_hydrogen_embrittlement_steel_oracle(
        sigma_static_sustained_mpa=Decimal("340"),
        sigma_pressfit_residual_mpa=Decimal("180"),
        flaw_depth_mm=Decimal("0.90"),
        geometry_factor_y=Decimal("1.12"),
        electroplated_or_pickled=True,
        bake_delay_hours=Decimal("12"),
        bake_duration_hours=Decimal("10"),
        bake_temp_c=Decimal("175"),
        material=SYNTH_STEEL_4340_LOW_HE_CARD,
    )

    assert res_unbaked.uhs_he_susceptible is True
    assert res_unbaked.bake_compliant is False
    assert res_unbaked.k_iscc_effective_mpa_sqrt_m == Decimal("16.0")
    assert res_unbaked.rf_governing < Decimal("0.80")

    assert res_baked.uhs_he_susceptible is True
    assert res_baked.bake_compliant is True
    assert res_baked.k_iscc_effective_mpa_sqrt_m == Decimal("36.0")
    assert res_baked.rf_governing > Decimal("1.15")

    # 1150 MPa < 1240 MPa threshold is not in UHS HE collapse regime
    assert res_low_4340.uhs_he_susceptible is False
    assert res_low_4340.rf_governing > Decimal("1.40")


def test_f6_oxidation_modulus_et_and_ti_al_steel_cte_hot_and_cold_soak() -> None:
    """Verify E(T)*t_eff^3 buckling drop, hot CTE bolt overload, and cold-soak preload loss."""
    # Hot Ti-6Al-4V alpha-case + E(T) buckling knockdown
    res_hot_ox = compute_oxidation_modulus_cte_joint_oracle(
        member_material="TI64",
        plate1_material="TI64",
        plate2_material="TI64",
        bolt_material="TI64",
        t_service_c=Decimal("500"),
        t_nominal_mm=Decimal("3.60"),
        oxidation_decarb_depth_mm=Decimal("0.22"),
        exposed_faces=2,
        member_width_mm=Decimal("60"),
        member_length_mm=Decimal("160"),
        comp_load_applied_n=Decimal("7800"),
        l_plate1_mm=Decimal("8"),
        l_plate2_mm=Decimal("8"),
        a_bolt_mm2=Decimal("140"),
        a_clamp_mm2=Decimal("520"),
        f_preload_n=Decimal("28000"),
        f_ext_joint_n=Decimal("8000"),
        f_clamp_min_req_n=Decimal("10000"),
    )
    res_rt_trap = compute_oxidation_modulus_cte_joint_oracle(
        member_material="TI64",
        plate1_material="TI64",
        plate2_material="TI64",
        bolt_material="TI64",
        t_service_c=Decimal("500"),
        t_nominal_mm=Decimal("3.60"),
        oxidation_decarb_depth_mm=Decimal("0.22"),
        exposed_faces=2,
        member_width_mm=Decimal("60"),
        member_length_mm=Decimal("160"),
        comp_load_applied_n=Decimal("7800"),
        l_plate1_mm=Decimal("8"),
        l_plate2_mm=Decimal("8"),
        a_bolt_mm2=Decimal("140"),
        a_clamp_mm2=Decimal("520"),
        f_preload_n=Decimal("28000"),
        f_ext_joint_n=Decimal("8000"),
        f_clamp_min_req_n=Decimal("10000"),
        use_rt_modulus_and_no_ox_trap=True,
    )
    assert res_hot_ox.t_effective_mm == Decimal("3.16")
    assert res_hot_ox.e_member_at_t_mpa < res_rt_trap.e_member_at_t_mpa
    with localcontext() as ctx:
        ctx.prec = 46
        expected_ratio = (res_hot_ox.e_member_at_t_mpa / res_rt_trap.e_member_at_t_mpa) * (
            (Decimal("3.16") / Decimal("3.60")) ** 3
        )
        assert abs(
            (res_hot_ox.p_cr_buckling_n / res_rt_trap.p_cr_buckling_n) - expected_ratio
        ) < Decimal("1e-35")
    assert res_hot_ox.rf_buckling_ox_et < Decimal("1")
    assert res_rt_trap.rf_buckling_ox_et > Decimal("1.20")

    # Dissimilar Al7075+Steel clamped by Ti64 bolt: hot adds tension (+), cold (-55 C) drops clamp
    res_hot_cte = compute_oxidation_modulus_cte_joint_oracle(
        member_material="TI64",
        plate1_material="AL7075",
        plate2_material="STEEL4340",
        bolt_material="TI64",
        t_service_c=Decimal("185"),
        t_nominal_mm=Decimal("6.50"),
        oxidation_decarb_depth_mm=Decimal("0.02"),
        exposed_faces=2,
        member_width_mm=Decimal("70"),
        member_length_mm=Decimal("110"),
        comp_load_applied_n=Decimal("15000"),
        l_plate1_mm=Decimal("24"),
        l_plate2_mm=Decimal("8"),
        a_bolt_mm2=Decimal("55"),
        a_clamp_mm2=Decimal("300"),
        f_preload_n=Decimal("36500"),
        f_ext_joint_n=Decimal("4000"),
        f_clamp_min_req_n=Decimal("12000"),
    )
    res_cold_soak = compute_oxidation_modulus_cte_joint_oracle(
        member_material="TI64",
        plate1_material="AL7075",
        plate2_material="STEEL4340",
        bolt_material="TI64",
        t_service_c=Decimal("-55"),
        t_nominal_mm=Decimal("6.50"),
        oxidation_decarb_depth_mm=Decimal("0.02"),
        exposed_faces=2,
        member_width_mm=Decimal("70"),
        member_length_mm=Decimal("110"),
        comp_load_applied_n=Decimal("15000"),
        l_plate1_mm=Decimal("22"),
        l_plate2_mm=Decimal("8"),
        a_bolt_mm2=Decimal("55"),
        a_clamp_mm2=Decimal("300"),
        f_preload_n=Decimal("15000"),
        f_ext_joint_n=Decimal("4000"),
        f_clamp_min_req_n=Decimal("12000"),
    )
    assert res_hot_cte.delta_f_thermal_n > Decimal("0")
    assert res_hot_cte.rf_bolt_thermal < Decimal("1")
    assert res_cold_soak.delta_f_thermal_n < Decimal("0")
    assert res_cold_soak.rf_clamp_retention < Decimal("1")


# =============================================================================
# 3. Curated 48-Case (6 x 8) Suite, Determinism & Anti-Goodhart Audits
# =============================================================================


def test_curated_48_case_suite_determinism_and_perfect_separation() -> None:
    """Verify 6 x 8 = 48 paired cases: 0% over-block, 100% trap catch, bit-exact JCS."""
    # ISQ unit guard blocks stress vs energy-density and torque vs energy collisions
    assert not check_isq_compatibility("MPa", "MJ/m^3").compatible
    assert not check_isq_compatibility("N*m", "J").compatible

    summary_a, ds_a, audit_a = run_b5_hard_creep_corrosion_scc_suite(
        cases_per_family=8, seed=DEFAULT_SWARM16_SEED
    )
    summary_b, ds_b, audit_b = run_b5_hard_creep_corrosion_scc_suite(
        cases_per_family=8, seed=DEFAULT_SWARM16_SEED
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
    assert summary_a.calculix_license == "GPL-2.0-only"
    assert summary_a.gmsh_license == "AGPL-3.0-or-later"

    # Zero Python floats in dataset or public manifest
    _assert_no_python_floats(ds_a)
    manifest_a = build_swarm16_public_manifest(cases_per_family=8, seed=DEFAULT_SWARM16_SEED)
    manifest_b = build_swarm16_public_manifest(cases_per_family=8, seed=DEFAULT_SWARM16_SEED)
    _assert_no_python_floats(manifest_a)
    assert manifest_a["manifest_jcs_sha256"] == manifest_b["manifest_jcs_sha256"]
    assert json.loads(canonical_jcs_bytes(manifest_a).decode("utf-8")) == manifest_a

    # Per-case SHA-256 integrity, exact pairing, and inputs-only verification
    expected_codes = {
        ERR_CREEP_LMP_ABSOLUTE_TEMP_OR_LOG_INTERP,
        ERR_TMF_CREEP_FATIGUE_ASME_ENVELOPE,
        ERR_SCC_AL7075_ST_DIRECTION_OR_RESIDUAL,
        ERR_CORROSION_NONLINEAR_THICKNESS_STIFFNESS,
        ERR_HYDROGEN_EMBRITTLEMENT_UHS_STEEL,
        ERR_OXIDATION_MODULUS_ET_OR_DISSIMILAR_CTE,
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
    summary, dataset, audit = run_b5_hard_creep_corrosion_scc_suite(
        cases_per_family=36, seed=DEFAULT_SWARM16_SEED, min_per_category_audit=35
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
        generate_b5_hard_creep_corrosion_scc_dataset(cases_per_family=3)
    with pytest.raises(ValueError):
        convert_temp_to_kelvin(Decimal("-300"), "C")
    with pytest.raises(ValueError):
        convert_temp_to_kelvin(Decimal("500"), "X")
    with pytest.raises(ValueError):
        compute_tmf_creep_fatigue_oracle(
            tmf_phase_mode="diagonal_invalid",
            n_applied_cycles=Decimal("1000"),
            n_f_isothermal_cycles=Decimal("10000"),
            hold_time_per_cycle_hr=Decimal("0.1"),
            t_max_c=Decimal("650"),
            sigma_hold_mpa=Decimal("350"),
        )
    with pytest.raises(ValueError):
        compute_aluminum_scc_oracle(
            grain_direction="XYZ",
            sigma_applied_sustained_mpa=Decimal("30"),
            sigma_residual_assembly_mpa=Decimal("10"),
            flaw_depth_mm=Decimal("0.2"),
            geometry_factor_y=Decimal("1.12"),
        )
    with pytest.raises(ValueError):
        compute_corrosion_exfoliation_fretting_oracle(
            width_b_mm=Decimal("100"),
            t_nominal_mm=Decimal("4.0"),
            thickness_loss_mm=Decimal("4.0"),
            axial_load_n=Decimal("10000"),
            bending_moment_nmm=Decimal("5000"),
            min_required_i_ratio=Decimal("0.60"),
            cyclic_stress_fraction=Decimal("0.50"),
            k_fretting_factor=Decimal("1.50"),
        )
    with pytest.raises(ValueError):
        compute_oxidation_modulus_cte_joint_oracle(
            member_material="TI64",
            plate1_material="AL7075",
            plate2_material="STEEL4340",
            bolt_material="TI64",
            t_service_c=Decimal("450"),
            t_nominal_mm=Decimal("0.40"),
            oxidation_decarb_depth_mm=Decimal("0.25"),
            exposed_faces=2,
            member_width_mm=Decimal("50"),
            member_length_mm=Decimal("150"),
            comp_load_applied_n=Decimal("10000"),
            l_plate1_mm=Decimal("10"),
            l_plate2_mm=Decimal("10"),
            a_bolt_mm2=Decimal("80"),
            a_clamp_mm2=Decimal("300"),
            f_preload_n=Decimal("20000"),
            f_ext_joint_n=Decimal("5000"),
            f_clamp_min_req_n=Decimal("8000"),
        )
