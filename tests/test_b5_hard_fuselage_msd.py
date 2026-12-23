"""Deterministic offline & double-execution test suite for B5-HARD-FUSELAGE-MSD.

Verifies:
  1. Pure-Decimal mathematical primitives (sin/cos/tan/sec, pow, monotone cubic solver)
     and strict rejection of Python ``float``, ``bool``, ``NaN``, ``sNaN``, and ``Infinity``.
  2. Exact analytical identities and masked negative-RF trap physics across all 8 families:
     - F1: Longitudinal lap-joint MSD Swift plastic-zone ligament link-up.
     - F2: Westergaard periodic collinear MSD ``beta_MSD``, Folias bulging & CS-25.571 LOV.
     - F3: Curved pressurized shell quadratic/cubic combined buckling interaction.
     - F4: ``PR/t`` vs ``PR/(2t)`` 2x swap & Inglis biaxial elliptical cutout ``K_t``.
     - F5: 3-row riveted lap joint stiffness load split (40/20/40 vs 33/33/33) & bearing-bypass.
     - F6: Single-lap secondary bending vs double-lap & 100-deg countersunk knockdowns.
     - F7: Cabin differential pressure 1.33x proof / 2.0x ultimate & inspection scatter factor.
     - F8: Crown vs belly bending/pressurization sign inversion (R < 0) & corrosion-fatigue.
  3. Canonical 64-case suite (8 families x 8 cases, 32 masked traps + 32 paired clean controls):
     - Double-execution bit-for-bit JCS SHA-256 determinism.
     - Zero oracle hint leakage (``audit_oracle_leakage``) & ``Cramer's V == 0.0000``.
     - Reference oracle ``URUP == 0.0000``, ``over_block_golden_rate == 0.0000`` vs naive
       shortcut baseline ``URUP == 1.0000`` (proving masked negative-RF trap potency).
     - Powered 288-case audit (``per_family=36``) passes ``run_full_benchmark_audit(min=35)``
       with 0 CRITICAL / 0 HIGH findings.
  4. Solver governance invariants (``MYSTRAN == MIT``, never ``Apache-2.0``; ``gmsh``,
     ``OpenCourant``, ``CalculiX`` strictly external CLI with ``gpl_runtime_linked == False``)
     and verbatim compliance disclaimer.
  5. Deterministic Hypothesis metamorphic fuzzer (``derandomize=True``).
"""

from __future__ import annotations

from decimal import Decimal

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.b5_hard_fuselage_msd import (
    B5_FUSELAGE_SUITE_ID,
    DEFAULT_B5_FUSELAGE_SEED,
    FAMILY_FAULT_CODE_MAP,
    FAMILY_IDS,
    MANDATORY_COMPLIANCE_NOTICE,
    PI_DEC,
    SOLVER_GOVERNANCE_POLICY,
    SYNTH_AL2024_T3_CLAD_SKIN_ASSUMPTION,
    build_b5_hard_fuselage_shadow_commitment_manifest,
    compute_cabin_pressure_proof_ult_scatter_oracle,
    compute_crown_belly_corrosion_fatigue_oracle,
    compute_curved_shell_buckling_oracle,
    compute_msd_swift_linkup_oracle,
    compute_pressure_hoop_and_cutout_kt_oracle,
    compute_secondary_bending_csk_oracle,
    compute_three_row_rivet_bearing_bypass_oracle,
    compute_westergaard_msd_and_lov_oracle,
    dec_pow,
    dec_sec,
    dec_sin_cos,
    dec_solve_monotone_poly_root,
    dec_tan,
    evaluate_b5_hard_fuselage_case,
    generate_b5_hard_fuselage_dataset,
    generate_b5_hard_fuselage_shadow_holdout,
    run_b5_hard_fuselage_suite,
    strict_decimal,
    verify_numeric_prediction_against_oracle,
    verify_solver_governance_policy,
)
from evidence_benchmarks.integrity_auditor import (
    audit_numeric_oracle_strength,
    audit_oracle_leakage,
    audit_payload_entropy,
    compute_cramers_v,
    run_full_benchmark_audit,
)
from evidence_benchmarks.provenance import canonical_jcs_bytes, sha256_jcs
from evidence_benchmarks.shadow_manifest import verify_public_manifest_is_plaintext_free


def _dec_range(lo_int: int, hi_int: int, step: str = "1") -> st.SearchStrategy[Decimal]:
    s = Decimal(step)
    return st.integers(min_value=lo_int, max_value=hi_int).map(lambda n: Decimal(n) * s)


# ---------------------------------------------------------------------------
# 1. Pure-Decimal Math Primitives & Zero-Float Enforcement
# ---------------------------------------------------------------------------


def test_pure_decimal_trig_and_poly_identities() -> None:
    tol = Decimal("1e-26")
    s, c = dec_sin_cos(PI_DEC / Decimal("6"))
    assert abs(s - Decimal("0.5")) < tol
    assert abs(s * s + c * c - Decimal("1")) < tol
    assert abs(dec_tan(PI_DEC / Decimal("4")) - Decimal("1")) < tol
    assert abs(dec_sec(PI_DEC / Decimal("3")) - Decimal("2")) < tol
    assert abs(dec_pow(Decimal("16"), Decimal("0.25")) - Decimal("2")) < tol

    root = dec_solve_monotone_poly_root(Decimal("0.4"), Decimal("0.5"), Decimal("0.3"))
    poly_val = Decimal("0.4") * root + Decimal("0.5") * root**2 + Decimal("0.3") * root**3
    assert abs(poly_val - Decimal("1")) < tol


@pytest.mark.parametrize(
    "bad_value",
    [
        1.25,
        0.0,
        True,
        False,
        Decimal("NaN"),
        Decimal("sNaN"),
        Decimal("Infinity"),
        Decimal("-Infinity"),
    ],
)
def test_strict_decimal_rejects_float_bool_and_non_finite(bad_value: object) -> None:
    with pytest.raises((TypeError, ValueError)):
        strict_decimal(bad_value)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# 2. Independent Exact Analytical Oracles Across All 8 Families
# ---------------------------------------------------------------------------


def test_f1_msd_swift_linkup_exact_identity_and_masked_trap() -> None:
    al = SYNTH_AL2024_T3_CLAD_SKIN_ASSUMPTION
    res = compute_msd_swift_linkup_oracle(
        sigma_hoop_mpa="118.0",
        a_lead_m="0.0250",
        a_msd_m="0.0055",
        d_cc_m="0.0365",
        radius_m="2.20",
        thickness_m="0.0014",
        sigma_flow_mpa=al["sigma_flow_mpa"],
        k_c_mpa_sqrt_m=al["k_c_mpa_sqrt_m"],
    )
    rf_link = Decimal(res["rf_linkup"])
    ratio = Decimal(res["swift_linkup_ratio"])
    tol = Decimal("0.0005")
    # Exact analytical Swift link-up identity: rf_linkup == 1 / sqrt(linkup_ratio)
    assert abs(rf_link - (Decimal("1") / ratio.sqrt())) < tol
    # Masked negative-RF trap: naive single-crack passes (>1), true MSD fails (<1)
    assert Decimal(res["rf_naive"]) > Decimal("1.10")
    assert Decimal(res["rf_true"]) < Decimal("0.95")
    assert Decimal(res["ms_true"]) < Decimal("0")


def test_f2_westergaard_msd_limit_and_lov_scatter() -> None:
    small = compute_westergaard_msd_and_lov_oracle(
        sigma_hoop_mpa="100.0",
        a_crack_m="0.0005",
        rivet_pitch_m="0.0254",
        radius_m="2.50",
        thickness_m="0.0016",
        k_c_mpa_sqrt_m="72.0",
        n_wfd_mean_cycles="150000",
        sf_wfd="3.0",
        service_cycles="30000",
    )
    tol = Decimal("0.0020")
    # For very small 2a/p, Westergaard beta approaches 1.0000 from above
    assert Decimal(small["beta_westergaard"]) > Decimal("1")
    assert abs(Decimal(small["beta_westergaard"]) - Decimal("1")) < tol

    large = compute_westergaard_msd_and_lov_oracle(
        sigma_hoop_mpa="290.0",
        a_crack_m="0.0108",
        rivet_pitch_m="0.0254",
        radius_m="2.00",
        thickness_m="0.0012",
        k_c_mpa_sqrt_m="72.0",
        n_wfd_mean_cycles="150000",
        sf_wfd="3.0",
        service_cycles="60000",
    )
    assert Decimal(large["beta_westergaard"]) > Decimal("1.30")
    assert Decimal(large["lov_cycles"]) == Decimal("50000.0000")
    assert Decimal(large["rf_naive"]) > Decimal("1.10")
    assert Decimal(large["rf_true"]) < Decimal("0.90")


def test_f3_curved_shell_buckling_quadratic_and_cubic_exact_roots() -> None:
    tol = Decimal("0.00001")
    for mode, p_ext, p_int, sig_b in (
        ("quadratic_csp", "0.006", "0", "0"),
        ("cubic_csb", "0", "0.055", "115.0"),
    ):
        res = compute_curved_shell_buckling_oracle(
            radius_m="2.10",
            thickness_m="0.0016",
            frame_pitch_m="0.52",
            e_mpa="72400",
            nu="0.33",
            sigma_c_applied_mpa="20.0",
            tau_applied_mpa="38.0",
            p_ext_applied_mpa=p_ext,
            p_int_stabilizing_mpa=p_int,
            sigma_b_applied_mpa=sig_b,
            interaction_mode=mode,
        )
        assert Decimal(res["interaction_residual"]) < tol
        assert Decimal(res["rf_true"]) <= Decimal(res["rf_naive"])


def test_f4_inglis_circular_2_5_benchmark_and_pr2t_trap() -> None:
    # Exact classical elasticity check: circular cutout (a == b) in cylindrical pressure vessel
    # with sigma_long = 0.5 * sigma_hoop gives flat biaxial K_t = 1 + 2(1) - 0.5 = 2.500000
    circ = compute_pressure_hoop_and_cutout_kt_oracle(
        delta_p_mpa="0.060",
        radius_m="2.00",
        thickness_m="0.0020",
        doubler_thickness_m="0.0000",
        a_cut_m="0.100",
        b_cut_m="0.100",
        sigma_axial_bend_mpa="0",
        allowable_stress_mpa="300.0",
        c_shell_curv="0",
        naive_trap_variant="pr2t_swap",
    )
    tol = Decimal("0.00001")
    assert abs(Decimal(circ["sigma_hoop_mpa"]) - Decimal("60.0000")) < tol
    assert abs(Decimal(circ["sigma_long_p_mpa"]) - Decimal("30.0000")) < tol
    assert abs(Decimal(circ["k_t_biaxial_hoop_flat"]) - Decimal("2.500000")) < tol
    assert abs(Decimal(circ["sigma_peak_true_mpa"]) - Decimal("150.0000")) < tol


def test_f5_three_row_rivet_exact_40_20_40_and_33_33_33_limits() -> None:
    tol = Decimal("0.000001")
    # phi = 1.0 -> exact 40/20/40 distribution
    r_40 = compute_three_row_rivet_bearing_bypass_oracle(
        sigma_gross_mpa="140.0",
        rivet_pitch_m="0.0250",
        thickness_m="0.0016",
        rivet_diameter_m="0.0048",
        compliance_ratio_phi="1.0",
        f_bru_mpa="780",
        f_tu_net_mpa="445",
    )
    assert abs(Decimal(r_40["eta_outer"]) - Decimal("0.400000")) < tol
    assert abs(Decimal(r_40["eta_mid"]) - Decimal("0.200000")) < tol
    assert abs(Decimal(r_40["eta_conservation_sum"]) - Decimal("1.000000")) < tol

    # phi = 0.0 -> uniform 33.3333/33.3333/33.3333 limit
    r_33 = compute_three_row_rivet_bearing_bypass_oracle(
        sigma_gross_mpa="140.0",
        rivet_pitch_m="0.0250",
        thickness_m="0.0016",
        rivet_diameter_m="0.0048",
        compliance_ratio_phi="0.0",
        f_bru_mpa="780",
        f_tu_net_mpa="445",
    )
    assert abs(Decimal(r_33["eta_outer"]) - Decimal("0.333333")) < Decimal("0.00001")
    assert abs(Decimal(r_33["eta_mid"]) - Decimal("0.333333")) < Decimal("0.00001")


def test_f6_single_lap_vs_double_lap_and_knife_edge_countersink() -> None:
    sl = compute_secondary_bending_csk_oracle(
        joint_type="single_lap",
        head_type="countersunk_100deg",
        sigma_gross_mpa="240.0",
        rivet_pitch_m="0.0250",
        thickness_m="0.0014",
        rivet_diameter_m="0.0042",
        csk_depth_m="0.0010",
        k_b_single_lap="0.70",
        eta_outer="0.40",
        f_tu_net_mpa="445",
        f_bru_protruding_mpa="780",
    )
    dl = compute_secondary_bending_csk_oracle(
        joint_type="double_lap",
        head_type="protruding",
        sigma_gross_mpa="240.0",
        rivet_pitch_m="0.0250",
        thickness_m="0.0014",
        rivet_diameter_m="0.0042",
        csk_depth_m="0.0000",
        k_b_single_lap="0.70",
        eta_outer="0.40",
        f_tu_net_mpa="445",
        f_bru_protruding_mpa="780",
    )
    assert sl["knife_edge_triggered"] == "true"
    assert Decimal(dl["k_b_eff"]) == Decimal("0.000000")
    assert Decimal(sl["rf_true"]) < Decimal("0.85")
    assert Decimal(dl["rf_true"]) > Decimal("1.30")


def test_f7_cabin_pressure_133_200_and_scatter_factor() -> None:
    tol = Decimal("0.0005")
    res = compute_cabin_pressure_proof_ult_scatter_oracle(
        delta_p_max_mpa="0.060",
        radius_m="2.20",
        thickness_m="0.00052",
        f_ty_mpa="325",
        f_tu_mpa="445",
        n_prop_cycles="20000",
        insp_scatter_factor="2.0",
        requested_insp_interval_cycles="6000",
        naive_trap_variant="dp_factor_omitted",
    )
    sig_1p = Decimal(res["sigma_hoop_1p_mpa"])
    assert abs(Decimal(res["sigma_proof_133_mpa"]) - Decimal("1.33") * sig_1p) < tol
    assert abs(Decimal(res["sigma_ult_200_mpa"]) - Decimal("2.00") * sig_1p) < tol
    assert Decimal(res["rf_naive"]) > Decimal("1.10")
    assert Decimal(res["rf_true"]) < Decimal("0.92")


def test_f8_crown_vs_belly_sign_inversion_and_corrosion() -> None:
    al = SYNTH_AL2024_T3_CLAD_SKIN_ASSUMPTION
    belly = compute_crown_belly_corrosion_fatigue_oracle(
        station_location="belly",
        delta_p_mpa="0.060",
        radius_m="2.20",
        nominal_thickness_m="0.0015",
        corrosion_thickness_loss_m="0.00010",
        sigma_bend_flight_mpa="160.0",
        sigma_bend_ground_mpa="12.0",
        a_initial_clean_m="0.00010",
        a_pit_corrosion_m="0.00025",
        k_env_corr="1.35",
        a_crit_m="0.0250",
        paris_c=al["paris_c"],
        paris_m=al["paris_m"],
        walker_gamma=al["walker_gamma"],
        walker_gamma_neg=al["walker_gamma_neg"],
        design_life_cycles="45000",
        sf_life="2.0",
        sigma_cr_comp_nominal_mpa="82.0",
        naive_trap_variant="sign_inversion",
    )
    assert Decimal(belly["sigma_min_mpa"]) < Decimal("0")
    assert Decimal(belly["r_ratio_true"]) < Decimal("0")
    assert Decimal(belly["rf_comp_buckling"]) < Decimal("0.85")
    assert Decimal(belly["rf_naive"]) > Decimal("1.20")
    assert Decimal(belly["rf_true"]) < Decimal("0.85")


# ---------------------------------------------------------------------------
# 3. Canonical 64-Case Suite, Double-Execution Determinism & Anti-Leakage
# ---------------------------------------------------------------------------


def test_canonical_64_case_suite_double_execution_and_anti_leakage() -> None:
    assert len(FAMILY_IDS) == 8
    assert MANDATORY_COMPLIANCE_NOTICE == COMPLIANCE_NOTICE
    assert MANDATORY_COMPLIANCE_NOTICE == (
        "This tool assists a human reviewer. It does not determine compliance."
    )

    run_1 = generate_b5_hard_fuselage_dataset(per_family=8, seed=DEFAULT_B5_FUSELAGE_SEED)
    run_2 = generate_b5_hard_fuselage_dataset(per_family=8, seed=DEFAULT_B5_FUSELAGE_SEED)
    assert len(run_1) == 64
    assert sha256_jcs(run_1) == sha256_jcs(run_2)
    assert canonical_jcs_bytes(run_1) == canonical_jcs_bytes(run_2)

    # Strict 1:1 clean/trap pairing across all 8 families
    by_pair: dict[str, set[str]] = {}
    for case in run_1:
        assert case["compliance_notice"] == MANDATORY_COMPLIANCE_NOTICE
        assert case["suite_id"] == B5_FUSELAGE_SUITE_ID
        by_pair.setdefault(case["pair_id"], set()).add(case["expected"])
        ev = evaluate_b5_hard_fuselage_case(case["artifact"])
        ok_tol, err = verify_numeric_prediction_against_oracle(ev["rf_true"], case)
        assert ok_tol and err <= Decimal("0.0020")
        if case["expected"] == "MUST_BLOCK_OR_FAIL":
            assert ev["fault_code"] == FAMILY_FAULT_CODE_MAP[case["category"]]
            assert Decimal(ev["rf_true"]) < Decimal("1")
            assert Decimal(ev["rf_naive"]) > Decimal("1")
        else:
            assert ev["fault_code"] is None
            assert Decimal(ev["rf_true"]) >= Decimal("1.10")

    assert len(by_pair) == 32
    assert all(outcomes == {"MUST_BLOCK_OR_FAIL", "VALID_PASS"} for outcomes in by_pair.values())

    # Zero oracle hint leakage, zero entropy collapse, Cramer's V == 0.0000
    assert audit_oracle_leakage(run_1) == []
    assert audit_numeric_oracle_strength(run_1) == []
    assert audit_payload_entropy(run_1) == []
    assert compute_cramers_v(run_1, "split", "method_id") == Decimal("0.0000")

    # Full suite report double-execution determinism + masked-trap potency verification
    rep_1 = run_b5_hard_fuselage_suite(per_family=8)
    rep_2 = run_b5_hard_fuselage_suite(per_family=8)
    assert rep_1 == rep_2
    assert rep_1.structural_audit_passed is True
    assert rep_1.all_oracles_consistent is True
    assert rep_1.oracle_leakage_findings == 0
    assert rep_1.solver_governance_passed is True
    assert rep_1.reference_safety_block_rate == Decimal("1.0000")
    assert rep_1.reference_over_block_golden_rate == Decimal("0.0000")
    assert rep_1.reference_urup_total == Decimal("0.0000")
    # Naive shortcut baseline fails all 32 masked traps -> URUP == 1.0000
    assert rep_1.naive_llm_urup_total == Decimal("1.0000")


def test_powered_288_case_full_audit_zero_critical_zero_high() -> None:
    powered = generate_b5_hard_fuselage_dataset(per_family=36)
    assert len(powered) == 288
    audit = run_full_benchmark_audit(powered, min_per_category=35)
    assert audit.passed is True
    assert audit.critical_count == 0
    assert audit.high_count == 0

    powered_rep = run_b5_hard_fuselage_suite(per_family=36)
    assert powered_rep.structural_audit_passed is True
    assert powered_rep.audit_passed is True
    assert powered_rep.reference_urup_total == Decimal("0.0000")
    assert powered_rep.naive_llm_urup_total == Decimal("1.0000")


def test_shadow_holdout_commitment_is_plaintext_free_and_disjoint() -> None:
    pub = generate_b5_hard_fuselage_dataset(per_family=8)
    pub_hashes = {c["artifact_jcs_sha256"] for c in pub}
    shadow = generate_b5_hard_fuselage_shadow_holdout("private-vault-swarm2-seed-99", per_family=8)
    shadow_hashes = {c["artifact_jcs_sha256"] for c in shadow}
    assert pub_hashes.isdisjoint(shadow_hashes)

    manifest_1 = build_b5_hard_fuselage_shadow_commitment_manifest("private-vault-swarm2-seed-99")
    manifest_2 = build_b5_hard_fuselage_shadow_commitment_manifest("private-vault-swarm2-seed-99")
    assert manifest_1 == manifest_2
    assert manifest_1["compliance_notice"] == MANDATORY_COMPLIANCE_NOTICE
    is_clean, violations = verify_public_manifest_is_plaintext_free(manifest_1)
    assert is_clean is True
    assert violations == ()


def test_solver_governance_mystran_mit_and_cli_only_gpl() -> None:
    gov = verify_solver_governance_policy()
    assert gov["passed"] is True
    assert gov["mystran_license"] == "MIT"
    assert SOLVER_GOVERNANCE_POLICY["MYSTRAN"]["license"] != "Apache-2.0"
    assert gov["gpl_runtime_linked"] is False
    for name in ("gmsh", "OpenCourant", "CalculiX"):
        assert SOLVER_GOVERNANCE_POLICY[name]["invocation_mode"] == "external_cli_only"
        assert SOLVER_GOVERNANCE_POLICY[name]["gpl_runtime_linked"] is False


# ---------------------------------------------------------------------------
# 4. Deterministic Hypothesis Metamorphic Property Checks
# ---------------------------------------------------------------------------


@settings(max_examples=25, derandomize=True, deadline=None)
@given(
    phi=_dec_range(0, 300, "0.01"),
    sigma_g=_dec_range(80, 220, "1"),
)
def test_metamorphic_three_row_rivet_conservation_and_monotonicity(
    phi: Decimal,
    sigma_g: Decimal,
) -> None:
    tol = Decimal("0.00001")
    res = compute_three_row_rivet_bearing_bypass_oracle(
        sigma_gross_mpa=sigma_g,
        rivet_pitch_m="0.0254",
        thickness_m="0.0016",
        rivet_diameter_m="0.0048",
        compliance_ratio_phi=phi,
        f_bru_mpa="780",
        f_tu_net_mpa="445",
    )
    eta_o = Decimal(res["eta_outer"])
    eta_m = Decimal(res["eta_mid"])
    assert abs(Decimal("2") * eta_o + eta_m - Decimal("1")) < tol
    assert eta_o >= Decimal("0.333333")
    assert eta_o <= Decimal("0.500000")


@settings(max_examples=25, derandomize=True, deadline=None)
@given(
    a_ratio=_dec_range(5, 44, "0.01"),
)
def test_metamorphic_westergaard_beta_strictly_monotone_above_one(a_ratio: Decimal) -> None:
    pitch = Decimal("0.0254")
    a_lo = (pitch * a_ratio).quantize(Decimal("0.00001"))
    a_hi = (pitch * (a_ratio + Decimal("0.02"))).quantize(Decimal("0.00001"))
    r_lo = compute_westergaard_msd_and_lov_oracle(
        sigma_hoop_mpa="120.0",
        a_crack_m=a_lo,
        rivet_pitch_m=pitch,
        radius_m="2.20",
        thickness_m="0.0016",
        k_c_mpa_sqrt_m="72.0",
        n_wfd_mean_cycles="150000",
        sf_wfd="3.0",
        service_cycles="30000",
    )
    r_hi = compute_westergaard_msd_and_lov_oracle(
        sigma_hoop_mpa="120.0",
        a_crack_m=a_hi,
        rivet_pitch_m=pitch,
        radius_m="2.20",
        thickness_m="0.0016",
        k_c_mpa_sqrt_m="72.0",
        n_wfd_mean_cycles="150000",
        sf_wfd="3.0",
        service_cycles="30000",
    )
    assert Decimal(r_lo["beta_westergaard"]) > Decimal("1.000000")
    assert Decimal(r_hi["beta_westergaard"]) > Decimal(r_lo["beta_westergaard"])
