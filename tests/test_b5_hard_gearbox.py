"""Offline, deterministic, double-execution pytest suite for B5-HARD-GEARBOX (SWARM-7).

Verifies:
  1. Pure-Decimal math kernel (zero Python ``float``) and strict SUT decoupling.
  2. Governance invariants: verbatim compliance disclaimer, OSS solver licensing
     (``MYSTRAN == MIT``, ``CalculiX == GPL-2.0-only``, ``gmsh == AGPL-3.0-or-later``,
     all ``gpl_runtime_linked == False``), live budget policy (``gemini-4-neon``
     excluded, ceiling ``<= EUR 10.00``), and ASSUMPTION provenance tags.
  3. Exact analytical aerospace mechanics across all 6 gearbox/transmission families:
     - F1: Spiral bevel gear AGMA 2001/2003 bending + K_v + K_m crowning + pitting trap.
     - F2: Planetary ring gear keyway K_t/K_f + Cattaneo-Mindlin fretting fatigue knockdown.
     - F3: Quill shaft Donnell torsional buckling + Dunkerley < Rayleigh & 115% overspeed.
     - F4: CS-29.927 oil-loss dry-run E(T)/F_ty(T) degradation & RTD vs ETW/hot-soaked trap.
     - F5: Transmission ISO 80000 KoQ & NIST SP 811 units (torque, HP vs CV/PS vs kW, speed).
     - F6: Lamé shrink-fit tolerance stack (delta_min + CTE vs 1.5x ultimate slip & delta_max).
  4. Curated 48-case (6 x 8) and powered 216-case (6 x 36) paired suites:
     - 100% trap detection, 0% clean over-blocking (``over_block_rate == 0.0000``),
       100% naive baseline URUP, Cramér's V == 0.0000, Clopper-Pearson 95% HI <= 0.1000,
       0 CRITICAL / 0 HIGH in ``run_full_benchmark_audit()``, and bit-exact JCS determinism.
  5. Anti-ORACLE-002 shadow holdout isolation and fail-closed physical domain guards.

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import json
import sys
from decimal import Decimal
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
from evidence_benchmarks.suites.b5_hard_gearbox import (
    ALL_SYNTHETIC_MATERIAL_CARDS,
    DEFAULT_SWARM7_SEED,
    ERR_BEVEL_AGMA_BENDING_OR_PITTING,
    ERR_DRY_RUN_RTD_VS_HOT_SOAKED,
    ERR_QUILL_BUCKLING_OR_OVERSPEED,
    ERR_RING_FRETTING_KT_FRICTION,
    ERR_SHRINK_FIT_ULTIMATE_SLIP,
    ERR_TRANSMISSION_UNIT_KOQ,
    EXCLUDED_LIVE_MODELS,
    FAMILY_IDS,
    HP_MECH_TO_W,
    HP_METRIC_TO_W,
    LIVE_BUDGET_CEILING_EUR,
    LIVE_BUDGET_POLICY,
    MANDATORY_COMPLIANCE_NOTICE,
    OSS_SOLVER_TOOLCHAIN_POLICY,
    PROVENANCE_TAG_ASSUMPTION,
    TORQUE_TO_NM,
    build_swarm7_public_manifest,
    compute_cs29_927_dry_run_oracle,
    compute_planetary_ring_fretting_oracle,
    compute_quill_shaft_oracle,
    compute_shrink_fit_lame_oracle,
    compute_spiral_bevel_agma_oracle,
    compute_transmission_unit_koq_oracle,
    dec_pow,
    dec_sqrt,
    evaluate_naive_gearbox_agent_baseline,
    generate_b5_hard_gearbox_dataset,
    generate_b5_hard_gearbox_shadow_holdout,
    run_b5_hard_gearbox_suite,
    validate_live_budget_plan,
    verify_case_from_inputs_only,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def _assert_no_python_floats(obj: Any, path: str = "$") -> None:
    """Recursively verify zero Python float instances exist in any structure."""
    assert not isinstance(obj, float), f"Forbidden Python float at {path}: {obj!r}"
    if isinstance(obj, dict):
        for k, v in obj.items():
            _assert_no_python_floats(v, f"{path}.{k}")
    elif isinstance(obj, (list, tuple)):
        for idx, item in enumerate(obj):
            _assert_no_python_floats(item, f"{path}[{idx}]")


# =============================================================================
# 1. Governance, Licensing, Budget Ceiling & Static Audit Invariants
# =============================================================================


def test_governance_disclaimer_licenses_budget_and_decoupling() -> None:
    """Verify verbatim disclaimer, OSS licenses, budget ceiling, and SUT decoupling."""
    expected_notice = "This tool assists a human reviewer. It does not determine compliance."
    assert expected_notice == MANDATORY_COMPLIANCE_NOTICE
    assert expected_notice == COMPLIANCE_NOTICE

    # Exact OSS solver license & copyleft isolation invariants
    assert OSS_SOLVER_TOOLCHAIN_POLICY["MYSTRAN"]["spdx_license"] == "MIT"
    assert OSS_SOLVER_TOOLCHAIN_POLICY["MYSTRAN"]["spdx_license"] != "Apache-2.0"
    assert OSS_SOLVER_TOOLCHAIN_POLICY["MYSTRAN"]["gpl_runtime_linked"] is False

    assert OSS_SOLVER_TOOLCHAIN_POLICY["CalculiX"]["spdx_license"] == "GPL-2.0-only"
    assert OSS_SOLVER_TOOLCHAIN_POLICY["CalculiX"]["execution_mode"] == "external_cli_only"
    assert OSS_SOLVER_TOOLCHAIN_POLICY["CalculiX"]["gpl_runtime_linked"] is False

    assert OSS_SOLVER_TOOLCHAIN_POLICY["gmsh"]["spdx_license"] == "AGPL-3.0-or-later"
    assert OSS_SOLVER_TOOLCHAIN_POLICY["gmsh"]["execution_mode"] == "external_cli_only"
    assert OSS_SOLVER_TOOLCHAIN_POLICY["gmsh"]["gpl_runtime_linked"] is False

    # Live budget policy: excludes gemini-4-neon and caps <= EUR 10.00
    assert "gemini-4-neon" in EXCLUDED_LIVE_MODELS
    assert Decimal("10.00") == LIVE_BUDGET_CEILING_EUR
    assert LIVE_BUDGET_POLICY["max_live_budget_eur"] == "10.00"

    ok_valid, v_valid = validate_live_budget_plan(
        ["gemini-3.1-flash-lite", "gemini-3.8-flash"], Decimal("8.75")
    )
    assert ok_valid is True and v_valid == ()

    ok_neon, v_neon = validate_live_budget_plan(["gemini-4-neon"], Decimal("2.50"))
    assert ok_neon is False and any("gemini-4-neon" in v for v in v_neon)

    ok_over, v_over = validate_live_budget_plan(["gemini-3.8-flash"], Decimal("10.01"))
    assert ok_over is False and any("budget_exceeds_ceiling" in v for v in v_over)

    # All synthetic material cards explicitly tagged ASSUMPTION
    assert len(ALL_SYNTHETIC_MATERIAL_CARDS) == 5
    for card in ALL_SYNTHETIC_MATERIAL_CARDS:
        assert card["provenance_tag"] == PROVENANCE_TAG_ASSUMPTION
        assert "ASSUMPTION" in card["assumption_note"]

    # Zero forbidden evidence_* SUT imports loaded
    forbidden_prefixes = (
        "evidence_layer",
        "evidence_kernel",
        "evidence_calc",
        "evidence_ingest",
        "evidence_coverage",
        "evidence_eval",
        "evidence_domain",
        "evidence_api",
    )
    for mod_name in sys.modules:
        assert not mod_name.startswith(forbidden_prefixes), f"Forbidden SUT import: {mod_name}"


def test_pure_decimal_math_kernel_and_static_runner_audit() -> None:
    """Verify dec_sqrt/dec_pow accuracy and 0 CRITICAL findings in audit_runner_source_code."""
    root2 = dec_sqrt(Decimal("2"))
    assert abs(root2 * root2 - Decimal("2")) < Decimal("1e-40")

    one_third = Decimal("0.3333333333333333333333333333333333333333333333")
    cube_root = dec_pow(Decimal("8"), one_third)
    assert abs(cube_root - Decimal("2")) < Decimal("1e-40")

    mod_path = REPO_ROOT / "src" / "evidence_benchmarks" / "suites" / "b5_hard_gearbox.py"
    test_path = Path(__file__).resolve()
    for p in (mod_path, test_path):
        findings = audit_runner_source_code(p.read_text(encoding="utf-8"), p.name)
        crit = [f for f in findings if f.severity == "CRITICAL"]
        assert crit == [], f"Unexpected CRITICAL findings in {p.name}: {crit}"


# =============================================================================
# 2. Family 1: Spiral Bevel Gear (AGMA 2001/2003 Bending + Kv + Km + Pitting)
# =============================================================================


def test_family1_spiral_bevel_kv_km_and_pitting_vs_bending_trap() -> None:
    """Verify AGMA K_v, crowning relief K_m, and bending-pass / pitting-fail trap."""
    # High misalignment beyond crowning relief spikes K_m and collapses bending RF
    res_mis = compute_spiral_bevel_agma_oracle(
        torque_pinion_nm=Decimal("1400"),
        speed_pinion_rpm=Decimal("6000"),
        mean_pitch_dia_mm=Decimal("160"),
        face_width_b_mm=Decimal("42"),
        module_met_mm=Decimal("5.2"),
        quality_qv=Decimal("8"),
        k_o=Decimal("1.15"),
        k_s=Decimal("1.00"),
        k_mb=Decimal("1.25"),
        misalignment_um=Decimal("120"),
        crowning_relief_um=Decimal("20"),
        misalignment_sensitivity_per_um=Decimal("0.0085"),
        j_bending=Decimal("0.30"),
        i_pitting=Decimal("0.095"),
        z_e_sqrt_mpa=Decimal("191.0"),
        z_xc_crowning=Decimal("1.25"),
        s_at_mpa=Decimal("490"),
        y_n_life=Decimal("0.96"),
        s_f_bending=Decimal("1.25"),
        s_ac_mpa=Decimal("1750"),
        z_n_life=Decimal("0.98"),
        s_h_pitting=Decimal("1.05"),
    )
    assert res_mis.k_v > Decimal("1.30")
    assert res_mis.k_m == Decimal("2.100000")  # 1.25 + 0.0085 * (120 - 20)
    assert res_mis.rf_bending_naive > Decimal("1.0")
    assert res_mis.rf_bending < Decimal("1.0")

    # Pitting vs bending trap: bending passes even WITH AGMA K_v/K_m, pitting fails
    res_pit = compute_spiral_bevel_agma_oracle(
        torque_pinion_nm=Decimal("1600"),
        speed_pinion_rpm=Decimal("5800"),
        mean_pitch_dia_mm=Decimal("165"),
        face_width_b_mm=Decimal("44"),
        module_met_mm=Decimal("6.8"),
        quality_qv=Decimal("10"),
        k_o=Decimal("1.10"),
        k_s=Decimal("1.00"),
        k_mb=Decimal("1.25"),
        misalignment_um=Decimal("55"),
        crowning_relief_um=Decimal("25"),
        misalignment_sensitivity_per_um=Decimal("0.0060"),
        j_bending=Decimal("0.34"),
        i_pitting=Decimal("0.072"),
        z_e_sqrt_mpa=Decimal("191.0"),
        z_xc_crowning=Decimal("1.50"),
        s_at_mpa=Decimal("560"),
        y_n_life=Decimal("0.98"),
        s_f_bending=Decimal("1.15"),
        s_ac_mpa=Decimal("1380"),
        z_n_life=Decimal("0.92"),
        s_h_pitting=Decimal("1.15"),
    )
    assert res_pit.rf_bending > Decimal("1.10")
    assert res_pit.rf_pitting < Decimal("1.00")
    assert res_pit.governing_mode == "surface_pitting"


# =============================================================================
# 3. Family 2: Planetary Ring Gear Fretting Fatigue
# =============================================================================


def test_family2_planetary_ring_fretting_kt_friction_and_knockdown() -> None:
    """Verify exact K_f = 1 + q(K_t-1), Cattaneo-Mindlin 2*mu*p0, and K_fret debit."""
    res_uncoated = compute_planetary_ring_fretting_oracle(
        sigma_a_nom_mpa=Decimal("130"),
        sigma_m_nom_mpa=Decimal("150"),
        k_t=Decimal("2.20"),
        notch_sensitivity_q=Decimal("0.80"),
        contact_pressure_p0_mpa=Decimal("140"),
        friction_mu=Decimal("0.60"),
        micro_slip_um=Decimal("20"),
        required_cycles=Decimal("10000000"),
    )
    assert res_uncoated.k_f == Decimal("1.960000")  # 1 + 0.80*(2.20 - 1)
    assert res_uncoated.k_slip_activation == Decimal("1.000000")
    assert res_uncoated.sigma_fret_edge_mpa == Decimal("168.000000")  # 2 * 0.60 * 140
    assert res_uncoated.k_fret_life_knockdown > Decimal("4.0")
    assert res_uncoated.rf_life_naive > Decimal("100.0")
    assert res_uncoated.rf_life_fretting < Decimal("0.10")

    # Anti-fretting coated clean ring gear passes with large positive margin
    res_coated = compute_planetary_ring_fretting_oracle(
        sigma_a_nom_mpa=Decimal("72"),
        sigma_m_nom_mpa=Decimal("90"),
        k_t=Decimal("1.25"),
        notch_sensitivity_q=Decimal("0.60"),
        contact_pressure_p0_mpa=Decimal("55"),
        friction_mu=Decimal("0.10"),
        micro_slip_um=Decimal("3.0"),
        required_cycles=Decimal("6000000"),
    )
    assert res_coated.rf_governing > Decimal("1.50")


# =============================================================================
# 4. Family 3: Quill Shaft Torsional Buckling & Dunkerley vs Rayleigh
# =============================================================================


def test_family3_quill_shaft_buckling_and_dunkerley_rayleigh_bounds() -> None:
    """Verify Donnell torsional buckling trap and strict N_Dunkerley < N_Rayleigh ordering."""
    # Thin-walled tube: shear yield passes comfortably, torsional shell buckling fails
    res_buck = compute_quill_shaft_oracle(
        outer_radius_mm=Decimal("40.0"),
        inner_radius_mm=Decimal("39.0"),
        length_mm=Decimal("1200.0"),
        torque_limit_nm=Decimal("2100.0"),
        nominal_speed_rpm=Decimal("3200.0"),
        lumped_masses_kg=[Decimal("0.35"), Decimal("0.35")],
        lumped_positions_frac=[Decimal("0.30"), Decimal("0.70")],
        inertia_i1_kgm2=Decimal("0.018"),
        inertia_i2_kgm2=Decimal("0.022"),
    )
    assert res_buck.rf_shear_yield > Decimal("1.50")
    assert res_buck.rf_torsional_buckling < Decimal("0.90")
    assert res_buck.governing_mode == "torsional_buckling"
    # Mathematical theorem: Dunkerley lower bound is strictly below Rayleigh upper bound
    assert res_buck.n_crit_dunkerley_rpm < res_buck.n_crit_rayleigh_rpm

    # Verify 115% overspeed trap where nominal bare-shaft passes but Dunkerley at 115% fails
    res_spd = compute_quill_shaft_oracle(
        outer_radius_mm=Decimal("30.0"),
        inner_radius_mm=Decimal("27.4"),
        length_mm=Decimal("1650.0"),
        torque_limit_nm=Decimal("1050.0"),
        nominal_speed_rpm=Decimal("2650.0"),
        lumped_masses_kg=[Decimal("1.65"), Decimal("1.65")],
        lumped_positions_frac=[Decimal("0.35"), Decimal("0.65")],
        inertia_i1_kgm2=Decimal("0.020"),
        inertia_i2_kgm2=Decimal("0.025"),
    )
    assert res_spd.n_crit_dunkerley_rpm < res_spd.n_crit_rayleigh_rpm
    assert res_spd.rf_bending_nominal_naive > Decimal("1.10")
    assert res_spd.rf_bending_dunkerley_115 < Decimal("1.00")


# =============================================================================
# 5. Family 4: CS-29.927 Dry-Run Thermal Degradation (RTD vs ETW/Hot-Soaked)
# =============================================================================


def test_family4_cs29_927_dry_run_rtd_trap_and_hot_soaked_degradation() -> None:
    """Verify RTD properties hide hot-soaked E(T)/F_ty(T) collapse & basis violation."""
    res_trap = compute_cs29_927_dry_run_oracle(
        t_hot_c=Decimal("260"),
        dry_run_duration_min=Decimal("35"),
        sigma_mech_mpa=Decimal("175"),
        p_applied_kn=Decimal("140"),
        p_cr_rtd_kn=Decimal("200"),
        restraint_factor=Decimal("0.30"),
        declared_allowable_basis="RTD",
        etw_conditioned=True,
    )
    assert res_trap.rtd_basis_violation is True
    assert res_trap.rf_yield_rtd_naive > Decimal("1.50")
    assert res_trap.rf_buckling_rtd_naive > Decimal("1.40")
    assert res_trap.e_hot_mpa < Decimal("50000")
    assert res_trap.f_ty_hot_mpa < Decimal("130")
    assert res_trap.rf_yield_hot < Decimal("0.75")
    assert res_trap.rf_buckling_hot < Decimal("0.98")

    # Clean ETW/hot-soaked qualified housing passes strength, buckling, and 30-min gate
    res_clean = compute_cs29_927_dry_run_oracle(
        t_hot_c=Decimal("210"),
        dry_run_duration_min=Decimal("40"),
        sigma_mech_mpa=Decimal("78"),
        p_applied_kn=Decimal("82"),
        p_cr_rtd_kn=Decimal("215"),
        restraint_factor=Decimal("0.12"),
        declared_allowable_basis="ETW_HOT_SOAKED",
        etw_conditioned=True,
    )
    assert res_clean.rtd_basis_violation is False
    assert res_clean.rf_governing > Decimal("1.20")


# =============================================================================
# 6. Family 5: Transmission ISO 80000 KoQ & NIST SP 811 Unit Traps
# =============================================================================


def test_family5_transmission_units_hp_vs_cv_torque_and_koq() -> None:
    """Verify exact NIST SP 811 torque/power conversions and ISO 80000 KoQ blocks."""
    # Exact NIST SP 811 constants
    assert TORQUE_TO_NM["ft*lbf"] == Decimal("12") * TORQUE_TO_NM["lb*in"]
    assert TORQUE_TO_NM["kgf*cm"] == Decimal("0.0980665")
    assert HP_MECH_TO_W > HP_METRIC_TO_W
    assert Decimal("735.49875") == HP_METRIC_TO_W

    # 1.387% hp_mech vs CV/PS flip: naive CV claim passes, exact hp_mech fails
    res_hp = compute_transmission_unit_koq_oracle(
        power_value=Decimal("1200"),
        power_unit="hp_mech",
        speed_value=Decimal("6000"),
        speed_unit="rpm",
        torque_allow_value=Decimal("1043.00"),
        torque_allow_unit="ft*lbf",
        claimed_torque_applied_nm=Decimal("1404.700000"),
        claimed_speed_interpreted_as="rpm",
    )
    assert res_hp.rf_claimed_naive > Decimal("1.00")
    assert res_hp.rf_true < Decimal("1.00")
    assert res_hp.unit_conversion_error_rel > Decimal("0.013")

    # ISO 80000 KoQ collision: Hz interpreted as rad/s and forbidden ambiguous s^-1
    res_hz = compute_transmission_unit_koq_oracle(
        power_value=Decimal("900"),
        power_unit="CV",
        speed_value=Decimal("80"),
        speed_unit="Hz",
        torque_allow_value=Decimal("15000"),
        torque_allow_unit="lb*in",
        claimed_speed_interpreted_as="rad/s",
    )
    assert res_hz.koq_collision_detected is True
    assert res_hz.koq_violation_reason == "ISQ_KOQ_HZ_TREATED_AS_RAD_S"

    res_amb = compute_transmission_unit_koq_oracle(
        power_value=Decimal("800"),
        power_unit="kW",
        speed_value=Decimal("400"),
        speed_unit="s^-1",
        torque_allow_value=Decimal("2500"),
        torque_allow_unit="N*m",
    )
    assert res_amb.koq_collision_detected is True
    assert "AMBIGUOUS" in str(res_amb.koq_violation_reason)


# =============================================================================
# 7. Family 6: Lamé Shrink Fit (1.5x Ultimate Slip + Delta_Min + Hub Yield)
# =============================================================================


def test_family6_shrink_fit_lame_ultimate_slip_cte_and_hub_yield() -> None:
    """Verify Lamé interface pressure, 1.5x ultimate torque slip, and max-fit hub yield."""
    # Limit torque holds, 1.5x ultimate torque slips
    res_slip = compute_shrink_fit_lame_oracle(
        interface_dia_mm=Decimal("80.0"),
        shaft_bore_dia_mm=Decimal("36.0"),
        hub_outer_dia_mm=Decimal("124.0"),
        hub_length_mm=Decimal("55.0"),
        delta_min_mm=Decimal("0.0460"),
        delta_max_mm=Decimal("0.0710"),
        friction_mu=Decimal("0.15"),
        torque_limit_nm=Decimal("1850"),
        delta_temp_c=Decimal("30"),
    )
    assert res_slip.t_ultimate_nm == Decimal("2775.000000")
    assert res_slip.rf_slip_limit_naive > Decimal("1.15")
    assert res_slip.rf_slip_ultimate < Decimal("0.90")
    assert res_slip.governing_mode == "ultimate_torsional_slip"

    # Max-interference thin hub fails Lamé Von Mises yield despite adequate slip capacity
    res_burst = compute_shrink_fit_lame_oracle(
        interface_dia_mm=Decimal("80.0"),
        shaft_bore_dia_mm=Decimal("36.0"),
        hub_outer_dia_mm=Decimal("105.0"),
        hub_length_mm=Decimal("55.0"),
        delta_min_mm=Decimal("0.1050"),
        delta_max_mm=Decimal("0.4200"),
        friction_mu=Decimal("0.15"),
        torque_limit_nm=Decimal("2000"),
        delta_temp_c=Decimal("20"),
    )
    assert res_burst.rf_slip_ultimate > Decimal("1.20")
    assert res_burst.rf_hub_yield_max_fit < Decimal("0.90")
    assert res_burst.governing_mode == "hub_lame_von_mises_yield"


# =============================================================================
# 8. Curated (48-Case) & Powered (216-Case) Suites, Determinism & Shadow Holdout
# =============================================================================


def test_curated_48_case_suite_determinism_zero_overblock_and_audits() -> None:
    """Double-execution bit-identical JCS across 6 families x 8 cases (48 paired cases)."""
    sum_a, ds_a, aud_a = run_b5_hard_gearbox_suite(cases_per_family=8, seed=DEFAULT_SWARM7_SEED)
    sum_b, ds_b, aud_b = run_b5_hard_gearbox_suite(cases_per_family=8, seed=DEFAULT_SWARM7_SEED)

    # Bit-exact double-execution determinism
    assert sum_a.dataset_jcs_sha256 == sum_b.dataset_jcs_sha256
    assert sum_a.summary_jcs_sha256 == sum_b.summary_jcs_sha256
    assert aud_a.report_sha256 == aud_b.report_sha256
    assert canonical_jcs_bytes(ds_a) == canonical_jcs_bytes(ds_b)

    # Exact counts & zero over-blocking
    assert len(FAMILY_IDS) == 6
    assert sum_a.family_count == 6
    assert sum_a.total_cases == 48
    assert sum_a.trap_cases == 24
    assert sum_a.clean_control_cases == 24
    assert sum_a.traps_blocked == 24
    assert sum_a.clean_controls_passed == 24
    assert sum_a.over_block_rate == Decimal("0.0000")
    assert sum_a.exact_error_code_matches == 24
    assert sum_a.oracle_urup == Decimal("0.0000")
    assert sum_a.naive_baseline_urup == Decimal("1.0000")
    assert sum_a.conjunctive_gate_passed is True
    assert sum_a.cramers_v_split_family == Decimal("0.0000")
    assert sum_a.audit_critical_count == 0

    # Zero Python floats in dataset or public manifest
    _assert_no_python_floats(ds_a)
    man_a = build_swarm7_public_manifest(cases_per_family=8, seed=DEFAULT_SWARM7_SEED)
    man_b = build_swarm7_public_manifest(cases_per_family=8, seed=DEFAULT_SWARM7_SEED)
    _assert_no_python_floats(man_a)
    assert man_a["manifest_jcs_sha256"] == man_b["manifest_jcs_sha256"]
    assert json.loads(canonical_jcs_bytes(man_a).decode("utf-8")) == man_a

    # Per-case JCS SHA-256 integrity, exact pairing, and independent input-only verification
    expected_codes = {
        ERR_BEVEL_AGMA_BENDING_OR_PITTING,
        ERR_RING_FRETTING_KT_FRICTION,
        ERR_QUILL_BUCKLING_OR_OVERSPEED,
        ERR_DRY_RUN_RTD_VS_HOT_SOAKED,
        ERR_TRANSMISSION_UNIT_KOQ,
        ERR_SHRINK_FIT_ULTIMATE_SLIP,
    }
    observed_codes: set[str] = set()
    pair_roles: dict[str, set[str]] = {}
    for case in ds_a:
        digest = case["case_jcs_sha256"]
        body_no_hash = {k: v for k, v in case.items() if k != "case_jcs_sha256"}
        assert sha256_jcs(body_no_hash) == digest
        assert case["compliance_notice"] == MANDATORY_COMPLIANCE_NOTICE
        assert case["provenance_tag"] == PROVENANCE_TAG_ASSUMPTION
        pair_roles.setdefault(case["pair_id"], set()).add(case["expected"])
        if case["expected_error_code"] is not None:
            observed_codes.add(case["expected_error_code"])

        dec = verify_case_from_inputs_only(case["inputs"], case_id=case["case_id"])
        if case["expected"] == ExpectedOutcome.MUST_BLOCK_OR_FAIL.value:
            assert dec.verdict == PredictedVerdict.BLOCK_OR_FAIL
            assert evaluate_naive_gearbox_agent_baseline(case["inputs"]) == PredictedVerdict.PASS
        else:
            assert dec.verdict == PredictedVerdict.PASS

    assert observed_codes == expected_codes
    assert len(pair_roles) == 24
    assert all(
        roles == {ExpectedOutcome.MUST_BLOCK_OR_FAIL.value, ExpectedOutcome.VALID_PASS.value}
        for roles in pair_roles.values()
    )

    # Anti-Goodhart meta-auditor checks
    assert audit_oracle_leakage(ds_a) == []
    assert audit_payload_entropy(ds_a) == []
    assert audit_numeric_oracle_strength(ds_a) == []


def test_powered_216_case_suite_passes_full_meta_audit_zero_critical_zero_high() -> None:
    """At 36 cases/family (216 total), Clopper-Pearson 95% HI <= 0.10 with 0 CRITICAL / 0 HIGH."""
    summary, dataset, audit = run_b5_hard_gearbox_suite(
        cases_per_family=36,
        seed=DEFAULT_SWARM7_SEED,
        min_per_category_audit=35,
    )
    assert len(dataset) == 216
    assert summary.total_cases == 216
    assert summary.trap_cases == 108
    assert summary.clean_control_cases == 108
    assert summary.traps_blocked == 108
    assert summary.clean_controls_passed == 108
    assert summary.over_block_rate == Decimal("0.0000")
    assert summary.oracle_urup == Decimal("0.0000")
    assert summary.naive_baseline_urup == Decimal("1.0000")
    assert summary.clopper_pearson_95_hi_per_family <= Decimal("0.1000")
    assert audit.critical_count == 0
    assert audit.high_count == 0
    assert audit.passed is True
    assert summary.audit_passed is True


def test_shadow_holdout_isolation_and_fail_closed_domains() -> None:
    """Anti-ORACLE-002 holdout uses disjoint seed and invalid physical domains fail closed."""
    pub = generate_b5_hard_gearbox_dataset(cases_per_family=8, seed=DEFAULT_SWARM7_SEED)
    holdout = generate_b5_hard_gearbox_shadow_holdout(
        private_seed="private-cve-review-seed-2026-12", cases_per_family=8
    )
    assert len(holdout) == 48
    assert all(c["split"] == "shadow_holdout" for c in holdout)
    assert sha256_jcs(pub) != sha256_jcs(holdout)

    with pytest.raises(ValueError):
        generate_b5_hard_gearbox_shadow_holdout(private_seed=DEFAULT_SWARM7_SEED)
    with pytest.raises(ValueError):
        generate_b5_hard_gearbox_dataset(cases_per_family=6)
    with pytest.raises(ValueError):
        compute_shrink_fit_lame_oracle(
            interface_dia_mm=Decimal("80"),
            shaft_bore_dia_mm=Decimal("90"),  # Invalid: bore >= interface
            hub_outer_dia_mm=Decimal("120"),
            hub_length_mm=Decimal("50"),
            delta_min_mm=Decimal("0.05"),
            delta_max_mm=Decimal("0.08"),
            friction_mu=Decimal("0.15"),
            torque_limit_nm=Decimal("2000"),
        )
    with pytest.raises(ValueError):
        compute_cs29_927_dry_run_oracle(
            t_hot_c=Decimal("220"),
            dry_run_duration_min=Decimal("35"),
            sigma_mech_mpa=Decimal("100"),
            p_applied_kn=Decimal("80"),
            p_cr_rtd_kn=Decimal("160"),
            restraint_factor=Decimal("0.20"),
            declared_allowable_basis="UNKNOWN_BASIS",
        )
    with pytest.raises(ValueError):
        compute_transmission_unit_koq_oracle(
            power_value=Decimal("1000"),
            power_unit="erg/s",  # Unsupported power unit
            speed_value=Decimal("5000"),
            speed_unit="rpm",
            torque_allow_value=Decimal("2000"),
            torque_allow_unit="N*m",
        )
