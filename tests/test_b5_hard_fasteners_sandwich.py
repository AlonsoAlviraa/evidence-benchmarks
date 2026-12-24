"""Offline, deterministic, double-execution pytest suite for B5-HARD-FASTENERS-SANDWICH (SWARM-17).

Verifies:
  1. Zero-float pure-Decimal math kernel (sqrt, cbrt, exp, ln, sin, cos, tan),
     conservative rounding (ROUND_FLOOR on capacities/RF/MS, ROUND_CEILING on stresses/loads),
     RFC-8785 JCS canonicalization, and zero forbidden ``evidence_*`` SUT module imports.
  2. Governance contracts: verbatim compliance disclaimer, MYSTRAN == MIT (never Apache-2.0),
     CalculiX == GPL-2.0-only & gmsh == AGPL-3.0-or-later (external CLI only,
     gpl_runtime_linked == False), and ASSUMPTION provenance tags on all material cards.
  3. Exact physical & analytical invariants for all 6 hard fastener/insert/sandwich families:
     - F1: Potted inserts in honeycomb sandwich (ECSS-E-HB-32-22A cell-setback radius,
       blind vs through core shear, conservative W-direction shear, ETW Tg_wet 28 C buffer
       + sigmoidal resin knockdown, linear P+Q interaction + FF=1.15).
     - F2: Sandwich local buckling modes (shear crimping N_cr = G_c * t_c, intracell dimpling
       over cell size s, Hoff & Heath face wrinkling) vs global Euler-only trap.
     - F3: Countersunk fasteners in CFRP (countersink depth h_csk, cylindrical land loss t_cyl,
       knife-edge ratio t_cyl/t_lam >= 0.3333, pull-through knockdown & elliptical interaction).
     - F4: Bolt angular misalignment & eccentricity bending, Lamé interference-fit residual
       pressure & bore Von Mises yield, and stiffness load sharing C_bolt / C_total.
     - F5: Flange prying leverage (static equilibrium Q_pry) and composite thermal-cycle
       z-CTE shrinkage + viscoelastic creep preload loss (limit gapping + ultimate strength).
     - F6: Tightening torque T = K*F*d mixed units (in*lbf vs N*m / ft*lbf), dry vs lubricated
       K factor installation yield trap, and ISO Metric vs Unified UNF pitch/A_t + torsion.
  4. Curated 48-case (6 x 8) suite: 24/24 traps blocked, 24/24 clean controls passed
     (over_block_rate == 0.0000), 24/24 exact canonical error codes, naive URUP == 1.0000,
     Cramer's V == 0.0000, bit-exact double-execution determinism, 0 CRITICAL audit findings.
  5. Powered 216-case (6 x 36) suite: 108/108 traps blocked, 108/108 clean passed,
     Clopper-Pearson 95% upper bound <= 0.1000, 0 CRITICAL / 0 HIGH / 0 MEDIUM in meta-audit.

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
from evidence_benchmarks.suites.b5_hard_fasteners_sandwich import (
    DEFAULT_SWARM17_SEED,
    ERR_BOLT_MISALIGNMENT_INTERFERENCE_OR_STIFFNESS,
    ERR_COUNTERSUNK_CFRP_PULLTHROUGH_OR_KNIFE_EDGE,
    ERR_POTTED_INSERT_ECSS_CORE_OR_ETW,
    ERR_PRYING_ACTION_OR_COMPOSITE_PRELOAD_LOSS,
    ERR_SANDWICH_LOCAL_BUCKLING_OMITTED,
    ERR_TORQUE_UNITS_K_FACTOR_OR_THREAD_PITCH,
    FAMILY_IDS,
    FT_LBF_TO_NM,
    IN_LBF_TO_NM,
    IN_TO_MM,
    MANDATORY_COMPLIANCE_NOTICE,
    PROVENANCE_TAG_ASSUMPTION,
    SOLVER_TOOLCHAIN_GOVERNANCE,
    SYNTH_CFRP_COUNTERSUNK_CARD,
    SYNTH_HONEYCOMB_INSERT_CARD,
    SYNTH_INTERFERENCE_BOLT_CARD,
    SYNTH_PRYING_CREEP_CARD,
    SYNTH_SANDWICH_PANEL_CARD,
    SYNTH_TORQUE_BOLT_CARD,
    build_swarm17_public_manifest,
    compute_bolt_misalignment_interference_oracle,
    compute_countersunk_cfrp_oracle,
    compute_potted_insert_ecss_oracle,
    compute_prying_thermal_creep_oracle,
    compute_sandwich_local_buckling_oracle,
    compute_torque_tension_oracle,
    convert_length_to_mm,
    convert_torque_to_nm,
    dec_cbrt,
    dec_cos,
    dec_exp,
    dec_ln,
    dec_sin,
    dec_sqrt,
    dec_tan,
    evaluate_naive_linear_agent_baseline,
    generate_b5_hard_fasteners_sandwich_dataset,
    run_b5_hard_fasteners_sandwich_suite,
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
# 1. Pure-Decimal Kernel, Governance, Licenses & Static AST Audit
# =============================================================================


def test_pure_decimal_math_and_nist_conversions() -> None:
    """Pure-Decimal sqrt, cbrt, exp, ln, trig & NIST SP 811 conversions hold without float."""
    with localcontext() as ctx:
        ctx.prec = 46
        assert abs(dec_sqrt(Decimal("2")) ** 2 - Decimal("2")) < Decimal("1e-40")
        assert abs(dec_cbrt(Decimal("27")) - Decimal("3")) < Decimal("1e-40")
        assert abs(dec_cbrt(Decimal("2")) ** 3 - Decimal("2")) < Decimal("1e-40")
        assert abs(dec_ln(dec_exp(Decimal("1.75"))) - Decimal("1.75")) < Decimal("1e-40")
        s = dec_sin(Decimal("0.7"))
        c = dec_cos(Decimal("0.7"))
        assert abs(s * s + c * c - Decimal("1")) < Decimal("1e-40")
        assert abs(dec_tan(Decimal("0.7")) - s / c) < Decimal("1e-40")

    assert convert_length_to_mm(Decimal("1"), "in") == IN_TO_MM
    assert convert_torque_to_nm(Decimal("1"), "in*lbf") == IN_LBF_TO_NM
    assert convert_torque_to_nm(Decimal("1"), "ft*lbf") == FT_LBF_TO_NM
    assert abs(FT_LBF_TO_NM - Decimal("12") * IN_LBF_TO_NM) < Decimal("1e-15")


def test_governance_disclaimer_licenses_provenance_and_decoupling() -> None:
    """Verify verbatim disclaimer, solver licenses, ASSUMPTION tags, and zero SUT imports."""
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

    # ASSUMPTION provenance tags on all 6 synthetic material cards
    for card in (
        SYNTH_HONEYCOMB_INSERT_CARD,
        SYNTH_SANDWICH_PANEL_CARD,
        SYNTH_CFRP_COUNTERSUNK_CARD,
        SYNTH_INTERFERENCE_BOLT_CARD,
        SYNTH_PRYING_CREEP_CARD,
        SYNTH_TORQUE_BOLT_CARD,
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
    mod_path = (
        REPO_ROOT / "src" / "evidence_benchmarks" / "suites" / "b5_hard_fasteners_sandwich.py"
    )
    test_path = Path(__file__).resolve()
    for path in (mod_path, test_path):
        findings = audit_runner_source_code(path.read_text(encoding="utf-8"), str(path.name))
        crits = [f for f in findings if f.severity == "CRITICAL"]
        assert crits == [], f"Unexpected CRITICAL findings in {path.name}: {crits}"


# =============================================================================
# 2. Exact Physical & Analytical Oracle Invariants (Families F1..F6)
# =============================================================================


def test_f1_potted_insert_ecss_radius_setback_and_etw_invariants() -> None:
    """ECSS potted insert enforces cell setback, W-dir shear, blind factor, and ETW knockdown."""
    res_true = compute_potted_insert_ecss_oracle(
        r_insert_mm=Decimal("6.0"),
        r_potting_nom_mm=Decimal("11.0"),
        cell_size_mm=Decimal("6.35"),
        core_height_c_mm=Decimal("24.0"),
        potting_depth_h_p_mm=Decimal("16.0"),
        face_thickness_t_f_mm=Decimal("1.20"),
        insert_type="blind",
        p_pullout_ult_n=Decimal("1100.0"),
        q_shear_ult_n=Decimal("2600.0"),
        t_service_c=Decimal("108.0"),
        tg_dry_c=Decimal("155.0"),
        moisture_wt_pct=Decimal("1.50"),
    )
    # Exact cell setback: b_p_eff = 11.0 - 0.5 * 6.35 = 7.825 mm
    assert res_true.b_p_eff_mm == Decimal("7.825")
    # Moisture-depressed Tg_wet = 155 - 22*1.5 = 122 C; ceiling = 94 C; 108 > 94 => RF_tg < 1
    assert res_true.tg_wet_c == Decimal("122.0")
    assert res_true.t_ceiling_c == Decimal("94.0")
    assert res_true.rf_tg_margin == Decimal("14.0") / Decimal("28.0")
    assert res_true.k_etw_resin < Decimal("0.55")
    assert res_true.rf_governing < Decimal("1")

    res_rtd = compute_potted_insert_ecss_oracle(
        r_insert_mm=Decimal("6.0"),
        r_potting_nom_mm=Decimal("11.0"),
        cell_size_mm=Decimal("6.35"),
        core_height_c_mm=Decimal("24.0"),
        potting_depth_h_p_mm=Decimal("16.0"),
        face_thickness_t_f_mm=Decimal("1.20"),
        insert_type="blind",
        p_pullout_ult_n=Decimal("1100.0"),
        q_shear_ult_n=Decimal("2600.0"),
        t_service_c=Decimal("108.0"),
        tg_dry_c=Decimal("155.0"),
        moisture_wt_pct=Decimal("1.50"),
        omit_etw_degradation_trap=True,
    )
    assert res_rtd.k_etw_resin == Decimal("1")
    assert res_rtd.p_bond_allow_n > res_true.p_bond_allow_n
    assert res_rtd.q_face_allow_n > res_true.q_face_allow_n

    # Conservative rounding check: serialized RF never exceeds exact RF
    sdict = res_true.to_decimal_str_dict()
    assert Decimal(sdict["rf_governing"]) <= res_true.rf_governing


def test_f2_sandwich_local_buckling_all_three_modes_and_euler_trap() -> None:
    """Shear crimping (N_cr=G_c*t_c), intracell dimpling, and Hoff/Heath wrinkling beat Euler."""
    # 1. Shear crimping exact identity N_cr_crimp == G_c * t_c
    res_crimp = compute_sandwich_local_buckling_oracle(
        panel_length_mm=Decimal("350.0"),
        face_thickness_t_f_mm=Decimal("1.50"),
        core_thickness_t_c_mm=Decimal("18.0"),
        core_shear_modulus_g_c_mpa=Decimal("18.0"),
        core_comp_modulus_e_c_mpa=Decimal("260.0"),
        cell_size_s_mm=Decimal("3.175"),
        n_x_ult_n_mm=Decimal("420.0"),
    )
    assert res_crimp.n_cr_crimp_n_mm == Decimal("324.0")
    assert res_crimp.rf_crimp < Decimal("1")
    assert res_crimp.n_euler_pure_n_mm / Decimal("420.0") > Decimal("2.0")

    # 2. Intracell dimpling scales inversely as cell_size^2
    res_d1 = compute_sandwich_local_buckling_oracle(
        panel_length_mm=Decimal("350.0"),
        face_thickness_t_f_mm=Decimal("0.60"),
        core_thickness_t_c_mm=Decimal("22.0"),
        core_shear_modulus_g_c_mpa=Decimal("140.0"),
        core_comp_modulus_e_c_mpa=Decimal("400.0"),
        cell_size_s_mm=Decimal("6.35"),
        n_x_ult_n_mm=Decimal("300.0"),
    )
    res_d2 = compute_sandwich_local_buckling_oracle(
        panel_length_mm=Decimal("350.0"),
        face_thickness_t_f_mm=Decimal("0.60"),
        core_thickness_t_c_mm=Decimal("22.0"),
        core_shear_modulus_g_c_mpa=Decimal("140.0"),
        core_comp_modulus_e_c_mpa=Decimal("400.0"),
        cell_size_s_mm=Decimal("12.70"),
        n_x_ult_n_mm=Decimal("300.0"),
    )
    assert abs(res_d1.n_cr_dimple_n_mm / res_d2.n_cr_dimple_n_mm - Decimal("4")) < Decimal("1e-30")
    assert res_d2.governing_mode == "intracell_dimpling"

    # 3. Face wrinkling (Hoff / Heath) governs on soft low-E_c core
    res_wr = compute_sandwich_local_buckling_oracle(
        panel_length_mm=Decimal("350.0"),
        face_thickness_t_f_mm=Decimal("1.10"),
        core_thickness_t_c_mm=Decimal("26.0"),
        core_shear_modulus_g_c_mpa=Decimal("48.0"),
        core_comp_modulus_e_c_mpa=Decimal("20.0"),
        cell_size_s_mm=Decimal("3.175"),
        n_x_ult_n_mm=Decimal("550.0"),
    )
    assert res_wr.governing_mode == "face_wrinkling"
    assert res_wr.rf_governing < Decimal("1")

    # Verify all 3 local buckling modes appear in the curated F2 trap set
    ds = generate_b5_hard_fasteners_sandwich_dataset(cases_per_family=8)
    f2_modes = {
        c["independent_oracle"]["reference_outputs"]["governing_mode"]
        for c in ds
        if c["category"] == "F2_SANDWICH_LOCAL_BUCKLING_MODES"
        and c["expected"] == ExpectedOutcome.MUST_BLOCK_OR_FAIL.value
    }
    assert "intracell_dimpling" in f2_modes
    assert "face_wrinkling" in f2_modes


def test_f3_countersunk_cfrp_depth_knife_edge_and_pullthrough() -> None:
    """Countersunk CFRP oracle enforces h_csk geometry, knife-edge ratio, and pull-through."""
    res_knife = compute_countersunk_cfrp_oracle(
        d_shank_mm=Decimal("6.350"),
        d_head_mm=Decimal("12.400"),
        csk_angle_deg=Decimal("100.0"),
        t_laminate_mm=Decimal("3.000"),
        p_tension_ult_n=Decimal("1800.0"),
        p_bearing_ult_n=Decimal("3500.0"),
    )
    # h_csk = (12.40 - 6.35) / (2 * tan(50 deg)) ~ 2.538 mm -> t_cyl ~ 0.462 mm (15.4% < 33.3%)
    assert res_knife.h_csk_mm > Decimal("2.50")
    assert res_knife.t_cyl_mm < Decimal("0.50")
    assert res_knife.knife_edge_violation is True
    assert res_knife.rf_knife_edge < Decimal("0.50")
    assert res_knife.rf_governing < Decimal("1")

    res_protruding = compute_countersunk_cfrp_oracle(
        d_shank_mm=Decimal("6.350"),
        d_head_mm=Decimal("12.400"),
        csk_angle_deg=Decimal("100.0"),
        t_laminate_mm=Decimal("3.000"),
        p_tension_ult_n=Decimal("1800.0"),
        p_bearing_ult_n=Decimal("3500.0"),
        treat_as_protruding_head_trap=True,
    )
    assert res_protruding.p_pullout_allow_n > Decimal("2.5") * res_knife.p_pullout_allow_n
    assert res_protruding.p_bearing_allow_n > res_knife.p_bearing_allow_n


def test_f4_bolt_misalignment_lame_interference_and_stiffness_share() -> None:
    """Bolt oracle captures C_bolt/C_total share, misalignment bending, and Lamé bore hoop."""
    res_full = compute_bolt_misalignment_interference_oracle(
        d_bolt_mm=Decimal("10.0"),
        a_tensile_mm2=Decimal("58.0"),
        l_grip_mm=Decimal("25.0"),
        c_joint_n_mm=Decimal("800000"),
        f_preload_n=Decimal("28000"),
        f_ext_ult_n=Decimal("32000"),
        misalign_angle_deg=Decimal("1.80"),
        eccentricity_mm=Decimal("1.00"),
        diametral_interference_mm=Decimal("0.085"),
        plate_outer_radius_mm=Decimal("22.0"),
    )
    assert Decimal("0") < res_full.stiffness_share_phi < Decimal("1")
    with localcontext() as ctx:
        ctx.prec = 46
        assert abs(res_full.c_total_n_mm - (res_full.c_bolt_n_mm + Decimal("800000"))) < Decimal(
            "1e-35"
        )
    assert res_full.sigma_bend_ang_mpa > Decimal("600")
    assert res_full.p_fit_lame_mpa > Decimal("200")
    assert res_full.sigma_hoop_plate_mpa > res_full.p_fit_lame_mpa
    assert res_full.rf_bolt_ult < Decimal("1")
    assert res_full.rf_plate_fit < Decimal("1")

    # Conservative rounding check: stresses round UP, RFs round DOWN
    sdict = res_full.to_decimal_str_dict()
    assert Decimal(sdict["sigma_vm_bolt_mpa"]) >= res_full.sigma_vm_bolt_mpa
    assert Decimal(sdict["rf_governing"]) <= res_full.rf_governing


def test_f5_prying_equilibrium_and_composite_thermal_creep_loss() -> None:
    """Prying oracle obeys static lever equilibrium and composite cold-soak + creep loss."""
    # Flexible flange -> prying amplifies bolt demand
    res_pry = compute_prying_thermal_creep_oracle(
        a_arm_mm=Decimal("15.0"),
        b_arm_mm=Decimal("26.0"),
        t_flange_mm=Decimal("3.8"),
        w_flange_mm=Decimal("36.0"),
        t_ext_ult_n=Decimal("42000"),
        a_tensile_mm2=Decimal("58.0"),
        k_bolt_n_mm=Decimal("240000"),
        k_comp_n_mm=Decimal("540000"),
        l_comp_mm=Decimal("16.0"),
        f_preload_init_n=Decimal("38000"),
        delta_t_cold_c=Decimal("20.0"),
        thermal_cycles=50,
    )
    assert res_pry.q_prying_ult_n > Decimal("30000")
    assert res_pry.t_eff_ult_n == Decimal("42000") + res_pry.q_prying_ult_n
    assert res_pry.rf_bolt_ult < Decimal("1")

    # Cold-soak + high thermal cycles -> preload loss drops gapping RF below 1
    res_creep = compute_prying_thermal_creep_oracle(
        a_arm_mm=Decimal("20.0"),
        b_arm_mm=Decimal("20.0"),
        t_flange_mm=Decimal("24.0"),
        w_flange_mm=Decimal("36.0"),
        t_ext_ult_n=Decimal("36000"),
        a_tensile_mm2=Decimal("58.0"),
        k_bolt_n_mm=Decimal("240000"),
        k_comp_n_mm=Decimal("540000"),
        l_comp_mm=Decimal("18.0"),
        f_preload_init_n=Decimal("24000"),
        delta_t_cold_c=Decimal("80.0"),
        thermal_cycles=1500,
    )
    assert res_creep.q_prying_ult_n == Decimal("0")
    assert res_creep.delta_f_thermal_n > Decimal("7000")
    assert res_creep.delta_f_creep_n > Decimal("9000")
    assert res_creep.f_preload_retained_n < Decimal("8000")
    assert res_creep.rf_gapping_limit < Decimal("0.60")


def test_f6_torque_units_lubrication_k_and_metric_unf_pitch() -> None:
    """Torque oracle enforces exact in*lbf->N*m, dry vs moly K, and ISO/UNF A_t + torsion."""
    # Exact 1 N*m / 1 in*lbf = 8.85074579x preload ratio trap
    res_in_lbf = compute_torque_tension_oracle(
        torque_val=Decimal("50.0"),
        torque_unit="in*lbf",
        d_nom_val=Decimal("12.0"),
        d_nom_unit="mm",
        thread_system="METRIC",
        pitch_or_tpi=Decimal("1.25"),
        k_true=Decimal("0.18"),
        f_clamp_req_min_n=Decimal("12000.0"),
    )
    res_misread_nm = compute_torque_tension_oracle(
        torque_val=Decimal("50.0"),
        torque_unit="in*lbf",
        d_nom_val=Decimal("12.0"),
        d_nom_unit="mm",
        thread_system="METRIC",
        pitch_or_tpi=Decimal("1.25"),
        k_true=Decimal("0.18"),
        f_clamp_req_min_n=Decimal("12000.0"),
        treat_in_lbf_as_nm_trap=True,
    )
    ratio = res_misread_nm.f_preload_n / res_in_lbf.f_preload_n
    assert abs(ratio - Decimal("1") / IN_LBF_TO_NM) < Decimal("1e-12")
    assert res_in_lbf.rf_clamp_min < Decimal("0.30")
    assert res_misread_nm.rf_clamp_min > Decimal("1.80")

    # Lubricated K=0.11 bolt torqued on dry K=0.20 schedule -> 0.20/0.11x overload -> yields!
    res_lube_true = compute_torque_tension_oracle(
        torque_val=Decimal("68.0"),
        torque_unit="N*m",
        d_nom_val=Decimal("10.0"),
        d_nom_unit="mm",
        thread_system="METRIC",
        pitch_or_tpi=Decimal("1.50"),
        k_true=Decimal("0.11"),
        f_clamp_req_min_n=Decimal("22000.0"),
    )
    res_dry_assumed = compute_torque_tension_oracle(
        torque_val=Decimal("68.0"),
        torque_unit="N*m",
        d_nom_val=Decimal("10.0"),
        d_nom_unit="mm",
        thread_system="METRIC",
        pitch_or_tpi=Decimal("1.50"),
        k_true=Decimal("0.11"),
        f_clamp_req_min_n=Decimal("22000.0"),
        use_assumed_k_override=Decimal("0.20"),
    )
    assert res_lube_true.rf_install_yield < Decimal("0.90")
    assert res_dry_assumed.rf_install_yield > Decimal("1.20")

    # ISQ Kind-of-Quantity hazard: torque (N*m, lbf*in) vs energy (J) blocked
    assert not check_isq_compatibility("N*m", "J").compatible
    assert not check_isq_compatibility("lbf*in", "J").compatible
    assert check_isq_compatibility("N*m", "lbf*in").compatible


# =============================================================================
# 3. Curated (48) & Powered (216) End-to-End Suites, Determinism & Audits
# =============================================================================


def test_curated_48_case_suite_determinism_pairing_and_zero_overblock() -> None:
    """Curated 6x8=48 suite achieves 24/24 blocks, 0.0000 over-block, and bit-exact replay."""
    sum_a, ds_a, aud_a = run_b5_hard_fasteners_sandwich_suite(
        cases_per_family=8, seed=DEFAULT_SWARM17_SEED, min_per_category_audit=8
    )
    sum_b, ds_b, aud_b = run_b5_hard_fasteners_sandwich_suite(
        cases_per_family=8, seed=DEFAULT_SWARM17_SEED, min_per_category_audit=8
    )

    assert sum_a.total_cases == 48
    assert sum_a.family_count == len(FAMILY_IDS) == 6
    assert sum_a.trap_cases == 24
    assert sum_a.clean_control_cases == 24
    assert sum_a.traps_blocked == 24
    assert sum_a.clean_controls_passed == 24
    assert sum_a.over_block_rate == Decimal("0")
    assert sum_a.exact_error_code_matches == 24
    assert sum_a.naive_baseline_urup == Decimal("1")
    assert sum_a.cramers_v_split_family == Decimal("0.0000")
    assert sum_a.conjunctive_gate_passed is True
    assert sum_a.koq_collisions_blocked == 4
    assert sum_a.gpl_runtime_linked is False
    assert sum_a.mystran_license == "MIT"
    assert aud_a.critical_count == 0

    # Bit-exact double-execution determinism
    assert sum_a.dataset_jcs_sha256 == sum_b.dataset_jcs_sha256
    assert sum_a.summary_jcs_sha256 == sum_b.summary_jcs_sha256
    assert aud_a.report_sha256 == aud_b.report_sha256
    assert ds_a == ds_b

    # Zero Python floats & RFC-8785 JCS manifest roundtrip
    _assert_no_python_floats(ds_a)
    _assert_no_python_floats(sum_a.to_dict())
    manifest_a = build_swarm17_public_manifest(cases_per_family=8, seed=DEFAULT_SWARM17_SEED)
    manifest_b = build_swarm17_public_manifest(cases_per_family=8, seed=DEFAULT_SWARM17_SEED)
    _assert_no_python_floats(manifest_a)
    assert manifest_a["manifest_jcs_sha256"] == manifest_b["manifest_jcs_sha256"]
    assert json.loads(canonical_jcs_bytes(manifest_a).decode("utf-8")) == manifest_a

    # Per-case SHA-256 integrity, exact pairing, and inputs-only verification
    expected_codes = {
        ERR_POTTED_INSERT_ECSS_CORE_OR_ETW,
        ERR_SANDWICH_LOCAL_BUCKLING_OMITTED,
        ERR_COUNTERSUNK_CFRP_PULLTHROUGH_OR_KNIFE_EDGE,
        ERR_BOLT_MISALIGNMENT_INTERFERENCE_OR_STIFFNESS,
        ERR_PRYING_ACTION_OR_COMPOSITE_PRELOAD_LOSS,
        ERR_TORQUE_UNITS_K_FACTOR_OR_THREAD_PITCH,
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
    """At 36 cases/family (216 total), Clopper-Pearson 95% HI <= 0.10 with 0 CRIT / 0 HIGH."""
    summary, dataset, audit = run_b5_hard_fasteners_sandwich_suite(
        cases_per_family=36, seed=DEFAULT_SWARM17_SEED, min_per_category_audit=35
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
    assert audit.critical_count == 0
    assert audit.high_count == 0
    assert audit.medium_count == 0
    assert audit.passed is True
    assert summary.audit_passed is True
    assert len(dataset) == 216


def test_invalid_domains_fail_closed() -> None:
    """Invalid physical inputs, units, or dataset counts raise ValueError rather than passing."""
    with pytest.raises(ValueError):
        generate_b5_hard_fasteners_sandwich_dataset(cases_per_family=3)
    with pytest.raises(ValueError):
        convert_torque_to_nm(Decimal("10"), "J")
    with pytest.raises(ValueError):
        convert_length_to_mm(Decimal("10"), "cm")
    with pytest.raises(ValueError):
        compute_potted_insert_ecss_oracle(
            r_insert_mm=Decimal("10.0"),
            r_potting_nom_mm=Decimal("9.0"),  # r_p <= r_i invalid
            cell_size_mm=Decimal("4.7625"),
            core_height_c_mm=Decimal("20.0"),
            potting_depth_h_p_mm=Decimal("15.0"),
            face_thickness_t_f_mm=Decimal("1.2"),
            insert_type="blind",
            p_pullout_ult_n=Decimal("500"),
            q_shear_ult_n=Decimal("500"),
            t_service_c=Decimal("50"),
            tg_dry_c=Decimal("150"),
            moisture_wt_pct=Decimal("1.0"),
        )
    with pytest.raises(ValueError):
        compute_countersunk_cfrp_oracle(
            d_shank_mm=Decimal("6.35"),
            d_head_mm=Decimal("6.00"),  # d_head <= d_shank invalid
            csk_angle_deg=Decimal("100.0"),
            t_laminate_mm=Decimal("4.0"),
            p_tension_ult_n=Decimal("1000"),
            p_bearing_ult_n=Decimal("2000"),
        )
    with pytest.raises(ValueError):
        compute_bolt_misalignment_interference_oracle(
            d_bolt_mm=Decimal("10.0"),
            a_tensile_mm2=Decimal("58.0"),
            l_grip_mm=Decimal("25.0"),
            c_joint_n_mm=Decimal("800000"),
            f_preload_n=Decimal("20000"),
            f_ext_ult_n=Decimal("20000"),
            misalign_angle_deg=Decimal("0.5"),
            eccentricity_mm=Decimal("0.1"),
            diametral_interference_mm=Decimal("0.02"),
            plate_outer_radius_mm=Decimal("4.5"),  # R_outer <= d_bolt / 2 invalid
        )
    with pytest.raises(ValueError):
        verify_case_from_inputs_only(
            {
                "component_type": "unknown_fastener_type",
                "submitted_analysis": {"claimed_rf": "1.2", "method_assumptions": {}},
            }
        )
