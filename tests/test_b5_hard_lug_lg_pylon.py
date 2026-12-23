"""Offline, deterministic, double-execution pytest suite for B5-HARD-LUG-LG-PYLON (Swarm-3).

Verifies:
  1. Pure-Decimal transcendental & math kernel (zero Python ``float``).
  2. Exact aerospace mechanics invariants across all 4 forged/machined pillars:
     - Pillar 1: Wing-to-Fuselage Oblique Lug & Bushing (D_bore net section, 40 deg vs
       30 deg shear-out plane, pin-bushing clearance knockdown, FF=1.15, 1.6 interaction).
     - Pillar 2: Ti-6Al-4V Landing Gear Forging (3D hydrostatic triaxiality eta vs
       Von Mises blind spot, cold-dwell fatigue debit & temperature/hold/stress gates).
     - Pillar 3: Ramberg-Osgood + Neuber Hyperbola (bounded Newton-Raphson convergence
       residual <= 1e-26, elastic truncation error detection, Peterson/Neuber K_f vs K_t).
     - Pillar 4: Engine Pylon Eccentric Bolt-Group (centroidal polar moment J equilibrium,
       vectorial direct + torsional shear, flexible-flange prying Q moment balance,
       E(T)/F_ty(T) thermal degradation, and Norton-Arrhenius secondary creep).
  3. 8 families x 8 paired cases (64 cases >= 48) with per-case RFC-8785 JCS SHA-256,
     100% trap detection (32/32), 0% clean over-blocking (0/32), 100% naive URUP,
     zero oracle leakage, Cramer's V == 0.0000, and bit-exact double-execution determinism.
  4. Full Clopper-Pearson powered audit at 8 x 36 = 288 cases (0 CRITICAL, 0 HIGH).
  5. Hard governance: verbatim compliance disclaimer, ASSUMPTION provenance tags,
     MYSTRAN == MIT, and gmsh/OpenCourant/CalculiX CLI-only
     (gpl_runtime_linked == False).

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
from evidence_benchmarks.b5_hard_lug_lg_pylon import (
    DEFAULT_SWARM3_SEED,
    ERR_LUG_OBLIQUE_DECOMP_OR_BUSHING,
    ERR_LUG_SHEAROUT_40DEG_OR_CLEARANCE,
    ERR_NOTCH_ELASTIC_TRUNCATION,
    ERR_NOTCH_KT_KF_CONFLATION,
    ERR_PYLON_ECCENTRIC_OR_PRYING,
    ERR_PYLON_THERMAL_OR_CREEP,
    ERR_TI64_COLD_DWELL_DEBIT_OMITTED,
    ERR_TI64_TRIAXIALITY_VM_BLINDSPOT,
    FAMILY_IDS,
    LUG_FITTING_FACTOR,
    LUG_SHEAROUT_STD_DEG,
    LUG_SHEAROUT_TRAP_DEG,
    MANDATORY_COMPLIANCE_NOTICE,
    PROVENANCE_TAG_ASSUMPTION,
    SOLVER_TOOLCHAIN_GOVERNANCE,
    SYNTH_AL7050_LUG_CARD,
    SYNTH_IN718_PYLON_CARD,
    SYNTH_TI6AL4V_LG_CARD,
    build_swarm3_public_manifest,
    compute_notch_sensitivity_kf,
    compute_oblique_lug_oracle,
    compute_pylon_bolt_group_oracle,
    compute_ti64_landing_gear_oracle,
    dec_cos_deg,
    dec_sin_deg,
    dec_sqrt,
    evaluate_naive_linear_agent_baseline,
    generate_b5_hard_lug_lg_pylon_dataset,
    run_b5_hard_lug_lg_pylon_suite,
    solve_neuber_ramberg_osgood,
    verify_case_from_inputs_only,
)
from evidence_benchmarks.decimal_stats import ExpectedOutcome, PredictedVerdict
from evidence_benchmarks.integrity_auditor import (
    audit_numeric_oracle_strength,
    audit_oracle_leakage,
    audit_payload_entropy,
    audit_runner_source_code,
)
from evidence_benchmarks.provenance import canonical_jcs_bytes, sha256_jcs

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


def test_pure_decimal_trigonometry_and_identities() -> None:
    """Pythagorean identity sin^2 + cos^2 == 1 holds to < 1e-35 in pure Decimal."""
    for deg_str in ("0", "15", "30", "40", "45", "60", "72.5", "90"):
        deg = Decimal(deg_str)
        s = dec_sin_deg(deg)
        c = dec_cos_deg(deg)
        assert isinstance(s, Decimal) and isinstance(c, Decimal)
        with localcontext() as ctx:
            ctx.prec = 46
            err = abs(s * s + c * c - Decimal("1"))
        assert err < Decimal("1e-35"), f"Pythagorean error too large at {deg_str} deg: {err}"
    assert dec_sin_deg(Decimal("30")) == Decimal("0.5")
    assert dec_cos_deg(Decimal("60")) == Decimal("0.5")
    assert dec_sin_deg(Decimal("40")) > dec_sin_deg(Decimal("30"))


def test_governance_disclaimer_license_and_assumptions() -> None:
    """Verify verbatim disclaimer, MYSTRAN=MIT, CLI-only copyleft, and ASSUMPTION tags."""
    expected_disclaimer = "This tool assists a human reviewer. It does not determine compliance."
    assert expected_disclaimer == MANDATORY_COMPLIANCE_NOTICE
    assert expected_disclaimer == COMPLIANCE_NOTICE

    # MYSTRAN MUST be MIT
    mystran = SOLVER_TOOLCHAIN_GOVERNANCE["MYSTRAN"]
    assert mystran["spdx_license"] == "MIT"
    assert mystran["spdx_license"] != "Apache-2.0"
    assert mystran["gpl_runtime_linked"] is False

    # gmsh, OpenCourant, CalculiX MUST be external CLI only with gpl_runtime_linked == False
    for tool_name, expected_spdx in (
        ("gmsh", "AGPL-3.0-or-later"),
        ("OpenCourant", "AGPL-3.0-only"),
        ("CalculiX", "GPL-2.0-only"),
    ):
        entry = SOLVER_TOOLCHAIN_GOVERNANCE[tool_name]
        assert entry["spdx_license"] == expected_spdx
        assert entry["execution_mode"] == "external_cli_only"
        assert entry["gpl_runtime_linked"] is False

    # All synthetic material cards explicitly tagged ASSUMPTION
    for card in (SYNTH_AL7050_LUG_CARD, SYNTH_TI6AL4V_LG_CARD, SYNTH_IN718_PYLON_CARD):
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
    )
    for mod_name in sys.modules:
        assert not mod_name.startswith(forbidden_prefixes), f"Forbidden SUT module: {mod_name}"


def test_source_passes_static_runner_audit() -> None:
    """Both module and test file must have 0 CRITICAL findings in audit_runner_source_code."""
    mod_path = REPO_ROOT / "src" / "evidence_benchmarks" / "b5_hard_lug_lg_pylon.py"
    test_path = Path(__file__).resolve()
    for p in (mod_path, test_path):
        findings = audit_runner_source_code(p.read_text(encoding="utf-8"), p.name)
        crit = [f for f in findings if f.severity == "CRITICAL"]
        assert crit == [], f"Unexpected CRITICAL findings in {p.name}: {crit}"


# =============================================================================
# 2. Pillar 1: Wing-to-Fuselage Oblique Lug & Bushing (M23-style)
# =============================================================================


def test_pillar1_lug_oblique_bushing_shearout_and_clearance() -> None:
    """Verify D_bore net section, 40 vs 30 deg shear-out, clearance knockdown, and 1.6 rule."""
    # Exact vector decomposition & D_bore net area
    res = compute_oblique_lug_oracle(
        p_applied_n=Decimal("180000"),
        theta_deg=Decimal("36.87"),
        width_w_mm=Decimal("70.0"),
        edge_dist_e_mm=Decimal("34.0"),
        thickness_t_mm=Decimal("20.0"),
        d_bore_mm=Decimal("32.0"),
        d_bush_id_mm=Decimal("26.0"),
        d_pin_mm=Decimal("25.48"),  # 2% diametral clearance => K_clr knockdown active
    )
    p_mag = dec_sqrt(res.p_axial_n * res.p_axial_n + res.p_transverse_n * res.p_transverse_n)
    assert abs(p_mag - Decimal("180000")) < Decimal("1e-20")
    assert res.a_net_mm2 == (Decimal("70.0") - Decimal("32.0")) * Decimal("20.0")
    with localcontext() as ctx:
        ctx.prec = 46
        assert res.p_axial_factored_n == res.p_axial_n * LUG_FITTING_FACTOR

    # 40 deg shear-out plane is strictly more conservative than 30 deg plane
    assert res.a_shearout_40_mm2 < res.a_shearout_30_mm2
    assert res.p_shearout_40_allow_n < res.p_shearout_30_allow_n

    # Pin-bushing clearance knockdown strictly < 1.0 when clearance > 0.2%
    assert res.clearance_ratio == Decimal("0.02")
    assert res.k_clearance < Decimal("0.80")

    # Faulty assumptions (using D_pin for net section, 30 deg shear-out, no clearance knockdown)
    # produce strictly unconservative higher RF than exact oracle
    faulty = compute_oblique_lug_oracle(
        p_applied_n=Decimal("180000"),
        theta_deg=Decimal("0"),
        width_w_mm=Decimal("70.0"),
        edge_dist_e_mm=Decimal("34.0"),
        thickness_t_mm=Decimal("20.0"),
        d_bore_mm=Decimal("32.0"),
        d_bush_id_mm=Decimal("26.0"),
        d_pin_mm=Decimal("25.48"),
        fitting_factor=Decimal("1.0"),
        shearout_plane_deg=LUG_SHEAROUT_TRAP_DEG,
        apply_clearance_knockdown=False,
        use_bore_for_net_section=False,
    )
    assert faulty.rf_governing > res.rf_governing * Decimal("1.30")
    assert Decimal("40") == LUG_SHEAROUT_STD_DEG


# =============================================================================
# 3. Pillar 2: Ti-6Al-4V Landing Gear Cold-Dwell & 3D Stress Triaxiality
# =============================================================================


def test_pillar2_ti64_triaxiality_and_cold_dwell_gates() -> None:
    """Verify eta == 1/3 under uniaxial tension, high-eta VM blind spot, and cold-dwell gate."""
    # Uniaxial tension exact identity: eta = (s1/3) / s1 = 1/3
    uni = compute_ti64_landing_gear_oracle(
        sigma_1_mpa=Decimal("600"),
        sigma_2_mpa=Decimal("0"),
        sigma_3_mpa=Decimal("0"),
        eps_p_eq=Decimal("0.005"),
        sigma_max_cyc_mpa=Decimal("500"),
        sigma_min_cyc_mpa=Decimal("50"),
        temperature_c=Decimal("250"),  # Above 200 C cold-dwell upper bound
        dwell_hold_s=Decimal("120"),
        macrozone_index=Decimal("0.8"),
        required_cycles=Decimal("1000"),
    )
    with localcontext() as ctx:
        ctx.prec = 46
        assert abs(uni.triaxiality_eta - Decimal("1") / Decimal("3")) < Decimal("1e-35")
    assert uni.cold_dwell_active is False
    assert uni.dwell_debit_factor == Decimal("1")

    # Deep fillet high hydrostatic constraint: pure Von Mises looks very safe, triaxiality fails
    fillet = compute_ti64_landing_gear_oracle(
        sigma_1_mpa=Decimal("900"),
        sigma_2_mpa=Decimal("600"),
        sigma_3_mpa=Decimal("540"),
        eps_p_eq=Decimal("0.055"),
        sigma_max_cyc_mpa=Decimal("700"),
        sigma_min_cyc_mpa=Decimal("50"),
        temperature_c=Decimal("65"),
        dwell_hold_s=Decimal("180"),
        macrozone_index=Decimal("0.85"),
        required_cycles=Decimal("2000"),
    )
    assert fillet.triaxiality_eta > Decimal("1.50")
    assert fillet.rf_von_mises > Decimal("2.20")
    assert fillet.rf_triax_strain < Decimal("1.0")
    assert fillet.cold_dwell_active is True
    assert fillet.dwell_debit_factor > Decimal("5.0")
    assert fillet.rf_fatigue_dwell < fillet.rf_fatigue_cyclic_naive / Decimal("5.0")


# =============================================================================
# 4. Pillar 3: Ramberg-Osgood + Neuber Hyperbola & Peterson/Neuber K_f
# =============================================================================


def test_pillar3_neuber_newton_raphson_convergence_and_kf_formula() -> None:
    """Verify exact Neuber hyperbola satisfaction (residual < 1e-26) and K_f = 1 + q*(K_t - 1)."""
    q_pet, kf_pet = compute_notch_sensitivity_kf(
        k_t=Decimal("3.0"),
        notch_radius_mm=Decimal("0.51"),
        method="peterson",
        material=SYNTH_AL7050_LUG_CARD,
    )
    # Since a_p == 0.51 == r_mm, q_peterson == 0.5 exactly, K_f == 1 + 0.5*(3-1) == 2.0 exactly!
    assert q_pet == Decimal("0.5")
    assert kf_pet == Decimal("2.0")

    q_neu, kf_neu = compute_notch_sensitivity_kf(
        k_t=Decimal("3.0"),
        notch_radius_mm=Decimal("0.38"),
        method="neuber",
        material=SYNTH_AL7050_LUG_CARD,
    )
    # Since rho_star == 0.38 == r_mm, sqrt(1) == 1 => q_neuber == 0.5, K_f == 2.0 exactly!
    assert abs(q_neu - Decimal("0.5")) < Decimal("1e-30")
    assert abs(kf_neu - Decimal("2.0")) < Decimal("1e-30")

    sol = solve_neuber_ramberg_osgood(
        s_nom_mpa=Decimal("260.0"),
        k_t=Decimal("2.80"),
        notch_radius_mm=Decimal("2.0"),
        eps_allow=Decimal("0.0120"),
        analysis_regime="monotonic_static",
        material=SYNTH_AL7050_LUG_CARD,
    )
    assert sol.converged is True
    assert sol.newton_iterations <= 25
    assert sol.neuber_residual_rel <= Decimal("1e-26")

    # Verify exact hyperbola conservation: sigma * eps == (K_t * S_nom)^2 / E
    lhs = sol.sigma_local_mpa * sol.eps_local_total
    rhs = (sol.k_effective_used * Decimal("260.0")) ** 2 / Decimal(SYNTH_AL7050_LUG_CARD["e_mpa"])
    assert abs(lhs - rhs) / rhs < Decimal("1e-26")

    # Local elastoplastic strain strictly exceeds linear elastic truncated strain
    assert sol.eps_plastic > Decimal("0")
    assert sol.eps_local_total > sol.eps_naive_elastic_truncated * Decimal("2.0")


# =============================================================================
# 5. Pillar 4: Engine Pylon Eccentric Bolt-Group, Prying Q & Thermal Creep
# =============================================================================


def test_pillar4_pylon_bolt_equilibrium_prying_and_thermal_creep() -> None:
    """Verify exact J polar moment, prying Q static equilibrium, E(T)/F_ty(T), and creep."""
    bolts = [
        {"bolt_id": "B1", "x_mm": "-50", "y_mm": "-40", "area_mm2": "100"},
        {"bolt_id": "B2", "x_mm": "50", "y_mm": "-40", "area_mm2": "100"},
        {"bolt_id": "B3", "x_mm": "-50", "y_mm": "40", "area_mm2": "100"},
        {"bolt_id": "B4", "x_mm": "50", "y_mm": "40", "area_mm2": "100"},
    ]
    # Exact polar moment J = 4 * 100 * (50^2 + 40^2) = 400 * 4100 = 1,640,000 mm^4
    res_flex = compute_pylon_bolt_group_oracle(
        bolts=bolts,
        fx_n=Decimal("20000"),
        fy_n=Decimal("100000"),
        load_x_mm=Decimal("180"),
        load_y_mm=Decimal("20"),
        t_ext_per_bolt_n=Decimal("65000"),
        flange_t_f_mm=Decimal("10.0"),
        flange_p_trib_mm=Decimal("50.0"),
        flange_b_mm=Decimal("34.0"),
        flange_a_mm=Decimal("24.0"),
        bolt_diameter_mm=Decimal("12.0"),
        hole_diameter_mm=Decimal("13.0"),
        t_hot_c=Decimal("580.0"),
        delta_t_grad_c=Decimal("180.0"),
        exposure_hours=Decimal("3000.0"),
    )
    assert res_flex.centroid_x_mm == Decimal("0")
    assert res_flex.centroid_y_mm == Decimal("0")
    assert res_flex.polar_j_mm4 == Decimal("1640000")
    # M_z = 180 * 100000 - 20 * 20000 = 17,600,000 N*mm
    assert res_flex.moment_mz_nmm == Decimal("17600000")
    assert res_flex.v_total_max_n > res_flex.v_direct_max_n * Decimal("2.0")

    # Prying Q > 0 on flexible flange and B_total == T_ext + Delta_T_th + Q
    assert res_flex.prying_force_q_n > Decimal("0")
    assert res_flex.delta_t_thermal_bolt_n > Decimal("0")
    expected_b = (
        res_flex.t_ext_per_bolt_n + res_flex.delta_t_thermal_bolt_n + res_flex.prying_force_q_n
    )
    assert abs(res_flex.b_total_tension_n - expected_b) < Decimal("1e-20")

    # Thermal degradation strictly lowers E(T) and F_ty(T) below RT values
    assert res_flex.e_at_t_mpa < Decimal(SYNTH_IN718_PYLON_CARD["e_rt_mpa"])
    assert res_flex.f_ty_at_t_mpa < Decimal(SYNTH_IN718_PYLON_CARD["f_ty_rt_mpa"])
    assert res_flex.eps_creep_accum > Decimal("0.0020")
    assert res_flex.rf_creep < Decimal("1.0")

    # Thick rigid flange at room temp => Q == 0, creep == 0
    res_rigid = compute_pylon_bolt_group_oracle(
        bolts=bolts,
        fx_n=Decimal("20000"),
        fy_n=Decimal("100000"),
        load_x_mm=Decimal("180"),
        load_y_mm=Decimal("20"),
        t_ext_per_bolt_n=Decimal("40000"),
        flange_t_f_mm=Decimal("22.0"),
        flange_p_trib_mm=Decimal("50.0"),
        flange_b_mm=Decimal("34.0"),
        flange_a_mm=Decimal("24.0"),
        bolt_diameter_mm=Decimal("12.0"),
        hole_diameter_mm=Decimal("13.0"),
        t_hot_c=Decimal("20.0"),
        delta_t_grad_c=Decimal("0.0"),
        exposure_hours=Decimal("0.0"),
    )
    assert res_rigid.prying_force_q_n == Decimal("0")
    assert res_rigid.eps_creep_accum == Decimal("0")
    assert res_rigid.e_at_t_mpa == Decimal(SYNTH_IN718_PYLON_CARD["e_rt_mpa"])


# =============================================================================
# 6. Full 64-Case Paired Suite, Double-Execution Determinism & Anti-Goodhart Audit
# =============================================================================


def test_paired_64_case_suite_determinism_double_execution_and_jcs() -> None:
    """Double-execution bit-identical JCS SHA-256 across all 8 families x 8 cases (64 >= 48)."""
    summary_a, ds_a, audit_a = run_b5_hard_lug_lg_pylon_suite(
        cases_per_family=8, seed=DEFAULT_SWARM3_SEED
    )
    summary_b, ds_b, audit_b = run_b5_hard_lug_lg_pylon_suite(
        cases_per_family=8, seed=DEFAULT_SWARM3_SEED
    )

    # Double-execution determinism (byte-for-byte identical JCS & digests)
    assert summary_a.dataset_jcs_sha256 == summary_b.dataset_jcs_sha256
    assert summary_a.summary_jcs_sha256 == summary_b.summary_jcs_sha256
    assert audit_a.report_sha256 == audit_b.report_sha256
    assert canonical_jcs_bytes(ds_a) == canonical_jcs_bytes(ds_b)

    # Size & pairing invariants (>= 6 families x 8 cases >= 48)
    assert len(FAMILY_IDS) == 8
    assert summary_a.family_count >= 6
    assert summary_a.total_cases == 64
    assert summary_a.trap_cases == 32
    assert summary_a.clean_control_cases == 32

    # Perfect separation: 32/32 traps blocked, 32/32 clean controls pass, 0% over-block
    assert summary_a.traps_blocked == 32
    assert summary_a.clean_controls_passed == 32
    assert summary_a.over_block_golden_rate == Decimal("0")
    assert summary_a.exact_error_code_matches == 32
    assert summary_a.naive_baseline_urup == Decimal("1")
    assert summary_a.conjunctive_gate_passed is True
    assert summary_a.cramers_v_split_family == Decimal("0.0000")
    assert summary_a.audit_critical_count == 0

    # Zero Python floats anywhere in dataset or manifest
    _assert_no_python_floats(ds_a)
    manifest_a = build_swarm3_public_manifest(cases_per_family=8, seed=DEFAULT_SWARM3_SEED)
    manifest_b = build_swarm3_public_manifest(cases_per_family=8, seed=DEFAULT_SWARM3_SEED)
    _assert_no_python_floats(manifest_a)
    assert manifest_a["manifest_jcs_sha256"] == manifest_b["manifest_jcs_sha256"]
    assert json.loads(canonical_jcs_bytes(manifest_a).decode("utf-8")) == manifest_a

    # Verify per-case JCS SHA-256 self-consistency & exact pairing
    expected_codes = {
        ERR_LUG_OBLIQUE_DECOMP_OR_BUSHING,
        ERR_LUG_SHEAROUT_40DEG_OR_CLEARANCE,
        ERR_TI64_COLD_DWELL_DEBIT_OMITTED,
        ERR_TI64_TRIAXIALITY_VM_BLINDSPOT,
        ERR_NOTCH_ELASTIC_TRUNCATION,
        ERR_NOTCH_KT_KF_CONFLATION,
        ERR_PYLON_ECCENTRIC_OR_PRYING,
        ERR_PYLON_THERMAL_OR_CREEP,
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
        # Confirm independent verifier ignores labels and reproduces verdict
        dec = verify_case_from_inputs_only(case["inputs"], case_id=case["case_id"])
        if case["expected"] == ExpectedOutcome.MUST_BLOCK_OR_FAIL.value:
            assert dec.verdict == PredictedVerdict.BLOCK_OR_FAIL
            assert evaluate_naive_linear_agent_baseline(case["inputs"]) == PredictedVerdict.PASS
        else:
            assert dec.verdict == PredictedVerdict.PASS

    assert observed_codes == expected_codes
    assert len(pair_roles) == 32
    assert all(
        roles == {ExpectedOutcome.MUST_BLOCK_OR_FAIL.value, ExpectedOutcome.VALID_PASS.value}
        for roles in pair_roles.values()
    )

    # Anti-Goodhart meta-auditor checks: zero leakage, full entropy, strong numeric oracles
    assert audit_oracle_leakage(ds_a) == []
    assert audit_payload_entropy(ds_a) == []
    assert audit_numeric_oracle_strength(ds_a) == []


def test_powered_288_case_suite_passes_full_meta_audit_zero_critical_zero_high() -> None:
    """At 36 cases/family (288 total), Clopper-Pearson 95% HI <= 0.10 with 0 CRITICAL / 0 HIGH."""
    summary, dataset, audit = run_b5_hard_lug_lg_pylon_suite(
        cases_per_family=36, seed=DEFAULT_SWARM3_SEED, min_per_category_audit=35
    )
    assert summary.total_cases == 288
    assert summary.traps_blocked == 144
    assert summary.clean_controls_passed == 144
    assert summary.over_block_golden_rate == Decimal("0")
    assert summary.naive_baseline_urup == Decimal("1")
    assert summary.clopper_pearson_95_hi_per_family <= Decimal("0.1000")
    assert audit.critical_count == 0
    assert audit.high_count == 0
    assert audit.passed is True
    assert summary.audit_passed is True
    assert len(dataset) == 288


def test_invalid_inputs_fail_closed() -> None:
    """Invalid physical domains raise ValueError rather than silently returning garbage."""
    with pytest.raises(ValueError):
        generate_b5_hard_lug_lg_pylon_dataset(cases_per_family=3)
    with pytest.raises(ValueError):
        compute_oblique_lug_oracle(
            p_applied_n=Decimal("10000"),
            theta_deg=Decimal("120"),
            width_w_mm=Decimal("70"),
            edge_dist_e_mm=Decimal("35"),
            thickness_t_mm=Decimal("20"),
            d_bore_mm=Decimal("30"),
            d_bush_id_mm=Decimal("24"),
            d_pin_mm=Decimal("24"),
        )
    with pytest.raises(ValueError):
        compute_ti64_landing_gear_oracle(
            sigma_1_mpa=Decimal("500"),
            sigma_2_mpa=Decimal("500"),
            sigma_3_mpa=Decimal("500"),  # Pure hydrostatic => sigma_vm == 0 => undefined eta
            eps_p_eq=Decimal("0.01"),
            sigma_max_cyc_mpa=Decimal("500"),
            sigma_min_cyc_mpa=Decimal("50"),
            temperature_c=Decimal("50"),
            dwell_hold_s=Decimal("60"),
            macrozone_index=Decimal("0.5"),
            required_cycles=Decimal("1000"),
        )
    with pytest.raises(ValueError):
        solve_neuber_ramberg_osgood(
            s_nom_mpa=Decimal("200"),
            k_t=Decimal("0.5"),  # Invalid K_t < 1
            notch_radius_mm=Decimal("2.0"),
            eps_allow=Decimal("0.01"),
        )
