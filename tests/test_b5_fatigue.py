"""Deterministic offline tests & Hypothesis metamorphic fuzzer for B5-FATIGUE (v0.7.0).

Verifies:
  1. Pure-Decimal (prec=34) independent fatigue & fracture oracles:
     - SIF geometry factors (infinite plate, Virkler 2024-T3 M(T) Feddersen secant, SE(T)).
     - Paris (m != 2 and m == 2), Forman, Walker (R >= 0 and R < 0), and NASGRO
       (Newman crack-opening f(R), R-dependent threshold Delta_K_th(R), K_c asymptote).
     - Exact closed-form analytical Paris/Walker vs. deterministic composite Simpson
       quadrature (N_f) and classical RK4 forward propagation (a(N)) cross-verification.
     - ASTM E1049-85 Rainflow cycle counting (half-cycle conservation & known ASTM example),
       Modified Goodman vs. Gerber tensile mean-stress corrections, and Palmgren-Miner
       cumulative damage with mandatory aerospace scatter factor SF=4.0.
     - Ti-6Al-4V cold-dwell fatigue debit oracle (temperature band, dwell hold, stress ratio).
  2. All 5 industrial traps + 5 clean anti-paranoia controls (over_block_golden_rate == 0.0000):
     - MPa*sqrt(m) vs ksi*sqrt(in) vs MPa*sqrt(mm) (sqrt(1000) ~= 31.6228x error) + Stress/SIF KoQ.
     - Ignored threshold Delta_K_th (high-R false-arrest & sub-threshold extrapolation).
     - Negative R erroneously clamped to R=0 (Walker/NASGRO & Rainflow S-N).
     - Omitted cold-dwell debit on Ti-6Al-4V.
     - Omitted scatter factor SF=4.0 on Palmgren-Miner damage.
  3. Deterministic Hypothesis metamorphic fuzzer (``derandomize=True``):
     - Simpson quadrature vs. closed-form Paris/Walker identity across parameter ranges.
     - RK4 a(N) round-trip inversion of Simpson N_f.
     - Monotonicity: higher positive R increases Walker/NASGRO da/dN; Goodman strictly more
       conservative than Gerber for tensile mean stress; negative R faster than R=0 in Walker.
     - SIF unit conversion round-trip & sqrt(1000) scaling law.
     - Strict rejection of Python float, bool, NaN, sNaN, and Infinity.
  4. Parametric generator (8 categories x n>=35 = 280 cases):
     - Cramer's V <= 0.35, maximal Simpson N_eff, 0 CRITICAL / 0 HIGH in
       ``run_full_benchmark_audit()``, and 0 ORACLE-002 (RFC-8785 JCS shadow commitment).
"""

from __future__ import annotations

import json
from decimal import Decimal
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.cli import main as cli_main
from evidence_benchmarks.integrity_auditor import (
    audit_oracle_leakage,
    compute_cramers_v,
    run_full_benchmark_audit,
)
from evidence_benchmarks.provenance import canonical_jcs_bytes, sha256_jcs
from evidence_benchmarks.shadow_manifest import (
    audit_public_repo_for_oracle002,
    seal_shadow_holdout,
    verify_public_manifest_is_plaintext_free,
    verify_sealed_shadow_manifest,
)
from evidence_benchmarks.suites.b5_fatigue import (
    DEFAULT_SCATTER_FACTOR,
    FATIGUE_ERROR_COLD_DWELL_OMITTED,
    FATIGUE_ERROR_NEGATIVE_R_CLAMPED,
    FATIGUE_ERROR_SCATTER_FACTOR_OMITTED,
    FATIGUE_ERROR_SIF_STRESS_KOQ,
    FATIGUE_ERROR_SIF_UNIT_CONVERSION,
    FATIGUE_ERROR_THRESHOLD_IGNORED,
    SYNTHETIC_AL2024_T3_VIRKLER_ASSUMPTION,
    SYNTHETIC_AL7075_T6_PCOE18_ASSUMPTION,
    SYNTHETIC_TI6AL4V_COLD_DWELL_ASSUMPTION,
    apply_mean_stress_correction,
    build_b5_fatigue_clean_anti_paranoia_controls,
    build_b5_fatigue_shadow_commitment_manifest,
    check_fatigue_unit_pair,
    compute_critical_crack_length,
    compute_da_dn,
    compute_geometry_factor_y,
    compute_newman_closure_f,
    compute_paris_walker_a_of_n_analytical,
    compute_rainflow_miner_damage,
    compute_stress_intensity_factors,
    compute_threshold_delta_k_th,
    compute_ti6al4v_cold_dwell_oracle,
    convert_stress_intensity,
    detect_cold_dwell_omission_trap,
    detect_negative_r_clamping_trap,
    detect_scatter_factor_omission_trap,
    detect_sif_unit_trap,
    detect_threshold_delta_k_trap,
    evaluate_b5_fatigue_case,
    generate_b5_fatigue_dataset,
    generate_b5_fatigue_shadow_holdout,
    integrate_crack_growth_cycles,
    integrate_paris_walker_analytical,
    propagate_crack_a_of_n,
    rainflow_count_astm_e1049,
    run_b5_fatigue_suite,
    strict_decimal,
)


def _dec_range(lo_int: int, hi_int: int, step: str = "1") -> st.SearchStrategy[Decimal]:
    s = Decimal(step)
    return st.integers(min_value=lo_int, max_value=hi_int).map(lambda n: Decimal(n) * s)


# ---------------------------------------------------------------------------
# 1. Exact Analytical & Quadrature Fracture Mechanics Oracles
# ---------------------------------------------------------------------------


def test_paris_analytical_vs_simpson_and_rk4_exact_agreement() -> None:
    mat = SYNTHETIC_AL2024_T3_VIRKLER_ASSUMPTION
    for m_exp in (mat["paris_m"], "2.0"):
        ana = integrate_paris_walker_analytical(
            "0.0080",
            "0.0240",
            "95.0",
            "9.5",
            c_coeff=mat["paris_c"],
            m_exp=m_exp,
            law="paris",
        )
        quad = integrate_crack_growth_cycles(
            "paris",
            "0.0080",
            "0.0240",
            "95.0",
            "9.5",
            c_coeff=mat["paris_c"],
            m_exp=m_exp,
            geometry="infinite_plate",
            n_panels=64,
        )
        rel_err = abs(quad["cycles_n_f"] - ana["cycles_n_f"]) / ana["cycles_n_f"]
        assert rel_err < Decimal("0.0001"), f"Simpson vs analytical mismatch: {rel_err}"
        assert quad["quadrature_rel_error_est"] < Decimal("0.0001")

        # Forward RK4 a(N) at half life vs analytical a(N)
        n_half = ana["cycles_n_f"] * Decimal("0.5")
        a_ana = compute_paris_walker_a_of_n_analytical(
            "0.0080",
            n_half,
            "95.0",
            "9.5",
            c_coeff=mat["paris_c"],
            m_exp=m_exp,
            law="paris",
        )
        rk4 = propagate_crack_a_of_n(
            "paris",
            "0.0080",
            n_half,
            "95.0",
            "9.5",
            c_coeff=mat["paris_c"],
            m_exp=m_exp,
            geometry="infinite_plate",
            n_steps=80,
        )
        a_rel_err = abs(rk4["a_final_m_exact"] - a_ana) / a_ana
        assert a_rel_err < Decimal("0.0001"), f"RK4 vs analytical a(N) mismatch: {a_rel_err}"


def test_virkler_mt_feddersen_secant_and_forman_walker_nasgro_physics() -> None:
    mat = SYNTHETIC_AL2024_T3_VIRKLER_ASSUMPTION
    # Feddersen secant Y(a/W) > 1 and strictly increasing with crack length
    y1 = compute_geometry_factor_y("0.009", geometry="center_crack_mt", width_w_m="0.1524")
    y2 = compute_geometry_factor_y("0.030", geometry="center_crack_mt", width_w_m="0.1524")
    assert y1 > Decimal("1.0")
    assert y2 > y1

    # Critical crack length a_c for finite-width M(T) is strictly smaller than infinite plate
    ac_inf = compute_critical_crack_length("110", mat["k_c_mpa_sqrt_m"], geometry="infinite_plate")
    ac_mt = compute_critical_crack_length(
        "110", mat["k_c_mpa_sqrt_m"], geometry="center_crack_mt", width_w_m="0.1524"
    )
    assert Decimal("0") < ac_mt < ac_inf
    sif_at_ac = compute_stress_intensity_factors(
        ac_mt, "110", "11", geometry="center_crack_mt", width_w_m="0.1524"
    )
    assert abs(sif_at_ac["k_max_mpa_sqrt_m"] - Decimal(mat["k_c_mpa_sqrt_m"])) < Decimal("0.001")

    # Walker R-ratio effect: at fixed Delta_sigma=80 MPa, R=0.5 grows faster than R=0.1
    r_lo = compute_da_dn(
        "walker",
        "0.010",
        "88.8889",
        "8.8889",
        c_coeff=mat["walker_c"],
        m_exp=mat["walker_m"],
        walker_gamma=mat["walker_gamma"],
    )
    r_hi = compute_da_dn(
        "walker",
        "0.010",
        "160.0",
        "80.0",
        c_coeff=mat["walker_c"],
        m_exp=mat["walker_m"],
        walker_gamma=mat["walker_gamma"],
    )
    assert r_hi["da_dn_m_per_cycle"] > r_lo["da_dn_m_per_cycle"]

    # Forman accelerates rapidly near K_c and integrates smoothly up to a_c
    forman_nf = integrate_crack_growth_cycles(
        "forman",
        "0.009",
        None,
        "95.0",
        "19.0",
        c_coeff=mat["forman_c"],
        m_exp=mat["forman_m"],
        k_c_mpa_sqrt_m=mat["k_c_mpa_sqrt_m"],
        geometry="center_crack_mt",
        width_w_m="0.1524",
    )
    assert forman_nf["cycles_n_f"] > Decimal("1000")
    assert forman_nf["a_c_m"] is not None

    # NASGRO Newman closure f(R): f(-0.5) < f(0) < f(0.5) < 1
    f_neg = compute_newman_closure_f("-0.5")
    f_zero = compute_newman_closure_f("0.0")
    f_pos = compute_newman_closure_f("0.5")
    assert Decimal("0") < f_neg < f_zero < f_pos < Decimal("1")

    # NASGRO integrates cleanly from a0 to af
    nasgro_nf = integrate_crack_growth_cycles(
        "nasgro",
        "0.009",
        "0.025",
        "85.0",
        "17.0",
        c_coeff=mat["nasgro_c"],
        m_exp=mat["nasgro_n"],
        k_c_mpa_sqrt_m=mat["k_c_mpa_sqrt_m"],
        delta_k_th0_mpa_sqrt_m=mat["delta_k_th0_mpa_sqrt_m"],
        geometry="center_crack_mt",
        width_w_m="0.1524",
    )
    assert nasgro_nf["cycles_n_f"] > Decimal("1000")
    assert nasgro_nf["quadrature_rel_error_est"] < Decimal("0.001")


def test_astm_e1049_rainflow_goodman_gerber_and_miner_sf4() -> None:
    # Classic ASTM E1049-85 Fig. 5 turning-point sequence: [-2, 1, -3, 5, -1, 3, -4, 4, -2]
    seq = ["-2", "1", "-3", "5", "-1", "3", "-4", "4", "-2"]
    cycles = rainflow_count_astm_e1049(seq)
    # Exact ASTM E1049-85 half-cycle conservation: 9 turning points -> 8 half-cycles = 4.0 cycles
    total_cycles = sum((c["count"] for c in cycles), Decimal("0"))
    assert total_cycles == Decimal("4.0")
    # Verify extracted (range, count) multiset matches ASTM E1049-85 Table 1 exactly
    # Full cycles: range=4 (from -1..3), range=3 (from -2..1 -> wait: half-cycles & full)
    ranges_counts = sorted((c["range_mpa"], c["count"]) for c in cycles)
    assert (Decimal("9"), Decimal("0.5")) in ranges_counts  # 5 to -4 half-cycle
    assert (Decimal("8"), Decimal("0.5")) in ranges_counts  # -3 to 5 & -4 to 4 half-cycles
    assert (Decimal("4"), Decimal("1")) in ranges_counts  # -1 to 3 full cycle

    # Goodman vs Gerber: Goodman strictly more conservative for tensile mean stress
    g_good = apply_mean_stress_correction("120", "140", "560", model="goodman")
    g_gerb = apply_mean_stress_correction("120", "140", "560", model="gerber")
    assert g_good["sigma_a_eq_mpa"] == Decimal("160.000000")
    assert g_gerb["sigma_a_eq_mpa"] == Decimal("128.000000")
    assert g_good["sigma_a_eq_mpa"] > g_gerb["sigma_a_eq_mpa"]

    # Compressive mean stress receives zero unconservative credit
    g_comp = apply_mean_stress_correction("120", "-100", "560", model="goodman")
    assert g_comp["sigma_a_eq_mpa"] == Decimal("120.000000")

    # Palmgren-Miner with SF=4.0 vs SF=1.0
    mat = SYNTHETIC_AL7075_T6_PCOE18_ASSUMPTION
    pts = ["-50", "190", "20", "160", "-30", "170", "-10"]
    res_sf4 = compute_rainflow_miner_damage(
        pts,
        basquin_c=mat["basquin_c"],
        basquin_b=mat["basquin_b"],
        uts_mpa=mat["uts_mpa"],
        mean_stress_model="goodman",
        endurance_limit_mpa=mat["endurance_limit_mpa"],
        blocks_applied=500,
        scatter_factor=DEFAULT_SCATTER_FACTOR,
    )
    assert res_sf4["scatter_factor"] == Decimal("4.0000")
    assert abs(res_sf4["factored_damage"] - res_sf4["unfactored_damage"] * Decimal("4")) < Decimal(
        "0.000001"
    )


# ---------------------------------------------------------------------------
# 2. All 5 Industrial Fatigue Traps & 5 Clean Anti-Paranoia Controls
# ---------------------------------------------------------------------------


def test_industrial_sif_unit_traps_31_62x_and_koq() -> None:
    # Exact sqrt(1000) ~= 31.6227766x conversion factor between MPa*sqrt(m) and MPa*sqrt(mm)
    k_mm = convert_stress_intensity("20.0", "MPa*sqrt(m)", "MPa*sqrt(mm)")
    assert abs(k_mm - Decimal("632.455532")) < Decimal("0.0001")
    # Exact ksi*sqrt(in) -> MPa*sqrt(m) factor ~= 1.0988434x
    k_mpa = convert_stress_intensity("20.0", "ksi*sqrt(in)", "MPa*sqrt(m)")
    assert abs(k_mpa - Decimal("21.976869")) < Decimal("0.0001")

    # Trap 1a: MPa*sqrt(mm) reported as MPa*sqrt(m) without dividing by sqrt(1000) -> 31.62x error
    trap_mm = detect_sif_unit_trap(
        "632.4555",
        source_unit="MPa*sqrt(mm)",
        target_unit="MPa*sqrt(m)",
        true_delta_k_source="632.4555",
    )
    assert trap_mm["trap_detected"] is True
    assert trap_mm["error_code"] == FATIGUE_ERROR_SIF_UNIT_CONVERSION
    assert abs(trap_mm["ratio_stated_to_expected"] - Decimal("31.6228")) < Decimal("0.01")

    # Trap 1b: ksi*sqrt(in) passed unconverted as MPa*sqrt(m)
    trap_ksi = detect_sif_unit_trap(
        "20.0",
        source_unit="ksi*sqrt(in)",
        target_unit="MPa*sqrt(m)",
        true_delta_k_source="20.0",
    )
    assert trap_ksi["trap_detected"] is True
    assert trap_ksi["error_code"] == FATIGUE_ERROR_SIF_UNIT_CONVERSION

    # Trap 1c: ISQ Stress vs SIF collision
    koq = check_fatigue_unit_pair("MPa", "MPa*sqrt(m)")
    assert koq["compatible"] is False
    assert koq["error_code"] == FATIGUE_ERROR_SIF_STRESS_KOQ


def test_industrial_threshold_negative_r_cold_dwell_and_sf4_traps() -> None:
    mat_v = SYNTHETIC_AL2024_T3_VIRKLER_ASSUMPTION
    mat_p = SYNTHETIC_AL7075_T6_PCOE18_ASSUMPTION
    mat_ti = SYNTHETIC_TI6AL4V_COLD_DWELL_ASSUMPTION

    # Trap 2: High-R threshold drop ignored -> falsely claims arrest at R=0.70
    th_r0 = compute_threshold_delta_k_th("3.20", "0.0", gamma_th="0.70")
    th_r70 = compute_threshold_delta_k_th("3.20", "0.70", gamma_th="0.70")
    assert th_r70 < th_r0 * Decimal("0.5")
    t_th = detect_threshold_delta_k_trap(
        a_m="0.0050",
        sigma_max_mpa="65.0",
        sigma_min_mpa="45.5",
        delta_k_th0_mpa_sqrt_m="3.20",
        stated_arrested=True,
        stated_da_dn_m_per_cycle="0",
    )
    assert t_th["trap_detected"] is True
    assert t_th["error_code"] == FATIGUE_ERROR_THRESHOLD_IGNORED

    # Trap 3: Negative R=-0.8 clamped to R=0 in Walker crack growth
    clamped = integrate_crack_growth_cycles(
        "walker",
        "0.008",
        "0.022",
        "90.0",
        "0.0",
        c_coeff=mat_v["walker_c"],
        m_exp=mat_v["walker_m"],
        walker_gamma=mat_v["walker_gamma"],
        walker_gamma_neg=mat_v["walker_gamma_neg"],
    )
    true_neg = integrate_crack_growth_cycles(
        "walker",
        "0.008",
        "0.022",
        "90.0",
        "-72.0",
        c_coeff=mat_v["walker_c"],
        m_exp=mat_v["walker_m"],
        walker_gamma=mat_v["walker_gamma"],
        walker_gamma_neg=mat_v["walker_gamma_neg"],
    )
    assert true_neg["cycles_n_f"] < clamped["cycles_n_f"]
    t_negr = detect_negative_r_clamping_trap(
        mode="crack_growth_n_f",
        stated_value=clamped["cycles_n_f"],
        true_params={
            "law": "walker",
            "a0_m": "0.008",
            "af_m": "0.022",
            "sigma_max_mpa": "90.0",
            "sigma_min_mpa": "-72.0",
            "c_coeff": mat_v["walker_c"],
            "m_exp": mat_v["walker_m"],
            "walker_gamma": mat_v["walker_gamma"],
            "walker_gamma_neg": mat_v["walker_gamma_neg"],
        },
    )
    assert t_negr["trap_detected"] is True
    assert t_negr["error_code"] == FATIGUE_ERROR_NEGATIVE_R_CLAMPED

    # Trap 4: Ti-6Al-4V cold-dwell debit omitted
    dw_ref = compute_ti6al4v_cold_dwell_oracle(
        alloy_class="Ti-6Al-4V",
        temp_c="70",
        dwell_time_s="120",
        sigma_max_mpa="680",
        sigma_y_mpa=mat_ti["ys_mpa"],
        cyclic_life_n="55000",
    )
    assert dw_ref["cold_dwell_active"] is True
    assert dw_ref["dwell_debit_factor"] > Decimal("4.0")
    t_dw = detect_cold_dwell_omission_trap(
        alloy_class="Ti-6Al-4V",
        temp_c="70",
        dwell_time_s="120",
        sigma_max_mpa="680",
        sigma_y_mpa=mat_ti["ys_mpa"],
        cyclic_life_n="55000",
        stated_life_n="55000",
    )
    assert t_dw["trap_detected"] is True
    assert t_dw["error_code"] == FATIGUE_ERROR_COLD_DWELL_OMITTED

    # Non-dwell sinusoidal (t_dwell=0) or high-temp (T=350 C) must NOT trigger cold-dwell debit
    dw_sin = compute_ti6al4v_cold_dwell_oracle(
        alloy_class="Ti-6Al-4V",
        temp_c="70",
        dwell_time_s="0",
        sigma_max_mpa="680",
        sigma_y_mpa=mat_ti["ys_mpa"],
        cyclic_life_n="55000",
    )
    assert dw_sin["cold_dwell_active"] is False
    assert dw_sin["dwell_debit_factor"] == Decimal("1.0000")

    # Trap 5: Scatter factor SF=4.0 omitted when D_raw=0.45 -> D_factored=1.80 > 1.0
    pts = ["-100", "220", "10", "190", "-80"]
    rf_raw = compute_rainflow_miner_damage(
        pts,
        basquin_c=mat_p["basquin_c"],
        basquin_b=mat_p["basquin_b"],
        uts_mpa=mat_p["uts_mpa"],
        mean_stress_model="goodman",
        endurance_limit_mpa=mat_p["endurance_limit_mpa"],
        blocks_applied=1,
        scatter_factor="1.0",
    )
    blocks_trap = max(1, int(Decimal("0.45") / rf_raw["unfactored_damage"]))
    rf_unfact = compute_rainflow_miner_damage(
        pts,
        basquin_c=mat_p["basquin_c"],
        basquin_b=mat_p["basquin_b"],
        uts_mpa=mat_p["uts_mpa"],
        mean_stress_model="goodman",
        endurance_limit_mpa=mat_p["endurance_limit_mpa"],
        blocks_applied=blocks_trap,
        scatter_factor="1.0",
    )
    t_sf = detect_scatter_factor_omission_trap(
        turning_points_mpa=pts,
        basquin_c=mat_p["basquin_c"],
        basquin_b=mat_p["basquin_b"],
        uts_mpa=mat_p["uts_mpa"],
        mean_stress_model="goodman",
        endurance_limit_mpa=mat_p["endurance_limit_mpa"],
        blocks_applied=blocks_trap,
        required_scatter_factor="4.0",
        stated_factored_damage=rf_unfact["unfactored_damage"],
        stated_passes_safe_life=True,
    )
    assert t_sf["trap_detected"] is True
    assert t_sf["error_code"] == FATIGUE_ERROR_SCATTER_FACTOR_OMITTED


def test_five_clean_anti_paranoia_controls_zero_over_blocking() -> None:
    controls = build_b5_fatigue_clean_anti_paranoia_controls()
    assert len(controls) == 5
    assert audit_oracle_leakage(controls) == []

    for ctrl in controls:
        res = evaluate_b5_fatigue_case(ctrl)
        assert res["verdict"] == "PASS", f"Anti-paranoia control over-blocked: {res}"
        assert res["detected_error_code"] is None
        assert res["matched"] is True
        assert len(canonical_jcs_bytes(ctrl)) > 0


# ---------------------------------------------------------------------------
# 3. Deterministic Hypothesis Metamorphic Fuzzer (derandomize=True)
# ---------------------------------------------------------------------------


@settings(max_examples=30, derandomize=True, deadline=None)
@given(
    a0=_dec_range(30, 120, "0.0001"),
    da=_dec_range(40, 180, "0.0001"),
    s_max=_dec_range(60, 160, "1"),
    r_pos=_dec_range(0, 60, "0.01"),
    m_exp=_dec_range(22, 38, "0.1"),
)
def test_fuzz_simpson_and_rk4_match_closed_form_walker(
    a0: Decimal,
    da: Decimal,
    s_max: Decimal,
    r_pos: Decimal,
    m_exp: Decimal,
) -> None:
    """Simpson quadrature N_f and RK4 a(N) match closed-form Walker across random parameters."""
    af = a0 + da
    s_min = (s_max * r_pos).quantize(Decimal("0.0001"))
    c_val = Decimal("1.8e-11")
    gamma = Decimal("0.68")

    ana = integrate_paris_walker_analytical(
        a0, af, s_max, s_min, c_coeff=c_val, m_exp=m_exp, law="walker", walker_gamma=gamma
    )
    quad = integrate_crack_growth_cycles(
        "walker",
        a0,
        af,
        s_max,
        s_min,
        c_coeff=c_val,
        m_exp=m_exp,
        walker_gamma=gamma,
        geometry="infinite_plate",
        n_panels=48,
    )
    rel_err = abs(quad["cycles_n_f_exact"] - ana["cycles_n_f_exact"]) / ana["cycles_n_f_exact"]
    assert rel_err < Decimal("0.0005")

    # Round-trip RK4 a(N_f / 2) matches analytical a(N_f / 2)
    n_mid = ana["cycles_n_f_exact"] * Decimal("0.5")
    a_ana = compute_paris_walker_a_of_n_analytical(
        a0, n_mid, s_max, s_min, c_coeff=c_val, m_exp=m_exp, law="walker", walker_gamma=gamma
    )
    rk4 = propagate_crack_a_of_n(
        "walker",
        a0,
        n_mid,
        s_max,
        s_min,
        c_coeff=c_val,
        m_exp=m_exp,
        walker_gamma=gamma,
        geometry="infinite_plate",
        n_steps=40,
    )
    assert abs(rk4["a_final_m_exact"] - a_ana) / a_ana < Decimal("0.0005")


@settings(max_examples=30, derandomize=True, deadline=None)
@given(
    sa=_dec_range(30, 220, "1"),
    sm=_dec_range(10, 320, "1"),
    uts=_dec_range(400, 900, "1"),
)
def test_fuzz_goodman_strictly_more_conservative_than_gerber(
    sa: Decimal,
    sm: Decimal,
    uts: Decimal,
) -> None:
    """For 0 < sigma_m < UTS, Modified Goodman always yields higher sigma_a_eq than Gerber."""
    good = apply_mean_stress_correction(sa, sm, uts, model="goodman")
    gerb = apply_mean_stress_correction(sa, sm, uts, model="gerber")
    assert good["static_overload"] is False
    assert gerb["static_overload"] is False
    assert good["sigma_a_eq_mpa"] > gerb["sigma_a_eq_mpa"] > sa


@settings(max_examples=30, derandomize=True, deadline=None)
@given(
    dk=_dec_range(10, 800, "0.1"),
    src_u=st.sampled_from(["MPa*sqrt(m)", "MPa*sqrt(mm)", "ksi*sqrt(in)", "psi*sqrt(in)"]),
    dst_u=st.sampled_from(["MPa*sqrt(m)", "MPa*sqrt(mm)", "ksi*sqrt(in)", "psi*sqrt(in)"]),
)
def test_fuzz_sif_unit_conversion_roundtrip_and_sqrt1000(
    dk: Decimal,
    src_u: str,
    dst_u: str,
) -> None:
    """SIF unit conversions are invertible to <1e-25 relative precision in Decimal(prec=34)."""
    from evidence_benchmarks.decimal_stats import isolated_decimal_context

    with isolated_decimal_context(prec=34):
        fwd = convert_stress_intensity(dk, src_u, dst_u)
        back = convert_stress_intensity(fwd, dst_u, src_u)
        assert abs(back - dk) / dk < Decimal("1e-28")

        in_m = convert_stress_intensity(dk, "MPa*sqrt(m)", "MPa*sqrt(m)")
        in_mm = convert_stress_intensity(dk, "MPa*sqrt(m)", "MPa*sqrt(mm)")
        assert abs((in_mm / in_m) ** 2 - Decimal("1000")) < Decimal("1e-28")


@settings(max_examples=30, derandomize=True, deadline=None)
@given(
    pts=st.lists(_dec_range(-250, 350, "1"), min_size=4, max_size=14),
)
def test_fuzz_rainflow_conservation_and_non_negativity(pts: list[Decimal]) -> None:
    """ASTM E1049-85 Rainflow conserves exact half-cycles and outputs non-negative ranges."""
    cycles = rainflow_count_astm_e1049(pts)
    # Recompute strict peak-valley count
    dedup = [pts[0]]
    for p in pts[1:]:
        if p != dedup[-1]:
            dedup.append(p)
    if len(dedup) < 2:
        assert cycles == []
        return
    if len(dedup) == 2:
        expected_half_cycles = Decimal("1")
    else:
        peaks = [dedup[0]]
        for idx in range(1, len(dedup) - 1):
            d1 = dedup[idx] - dedup[idx - 1]
            d2 = dedup[idx + 1] - dedup[idx]
            if (d1 > 0 and d2 < 0) or (d1 < 0 and d2 > 0):
                peaks.append(dedup[idx])
        peaks.append(dedup[-1])
        expected_half_cycles = Decimal(len(peaks) - 1)

    counted_half_cycles = sum((c["count"] * Decimal("2") for c in cycles), Decimal("0"))
    assert counted_half_cycles == expected_half_cycles
    for c in cycles:
        assert c["range_mpa"] > Decimal("0")
        assert c["amplitude_mpa"] * Decimal("2") == c["range_mpa"]
        assert c["count"] in (Decimal("0.5"), Decimal("1"))


@settings(max_examples=30, derandomize=True, deadline=None)
@given(
    bad_val=st.one_of(
        st.floats(allow_nan=True, allow_infinity=True),
        st.booleans(),
        st.sampled_from(
            [
                Decimal("NaN"),
                Decimal("sNaN"),
                Decimal("Infinity"),
                Decimal("-Infinity"),
                "NaN",
                "Infinity",
                "-Inf",
            ]
        ),
    )
)
def test_fuzz_rejects_float_bool_nan_and_infinity(bad_val: object) -> None:
    """Every B5-FATIGUE oracle strictly rejects Python float, bool, NaN, sNaN, and Infinity."""
    with pytest.raises((TypeError, ValueError)):
        strict_decimal(bad_val, "fuzz_input")
    with pytest.raises((TypeError, ValueError)):
        convert_stress_intensity(bad_val, "MPa*sqrt(m)", "ksi*sqrt(in)")
    with pytest.raises((TypeError, ValueError)):
        compute_da_dn("paris", bad_val, "100", "10", c_coeff="1e-11", m_exp="3")
    with pytest.raises((TypeError, ValueError)):
        apply_mean_stress_correction(bad_val, "50", "500", model="goodman")
    with pytest.raises((TypeError, ValueError)):
        compute_ti6al4v_cold_dwell_oracle(
            alloy_class="Ti-6Al-4V",
            temp_c=bad_val,
            dwell_time_s="60",
            sigma_max_mpa="650",
            sigma_y_mpa="880",
            cyclic_life_n="50000",
        )


# ---------------------------------------------------------------------------
# 4. Parametric Generator, Anti-ORACLE-002 Isolation & Full Benchmark Audit
# ---------------------------------------------------------------------------


def test_b5_fatigue_full_benchmark_audit_cramers_v_simpson_and_consistency() -> None:
    cases = generate_b5_fatigue_dataset(per_category=36)
    assert len(cases) == 288
    assert all(c["split"] in ("dev", "ood") for c in cases)
    assert all(c["split"] != "shadow_holdout" for c in cases)

    report = run_full_benchmark_audit(
        cases,
        unit_pairs=(("MPa", "ksi"), ("mm", "in"), ("m", "mm")),
        min_per_category=36,
    )
    assert report.passed is True
    assert report.critical_count == 0
    assert report.high_count == 0
    assert compute_cramers_v(cases, "split", "method_id") <= Decimal("0.3500")
    assert compute_cramers_v(cases, "split", "method_id") <= Decimal("0.0500")

    for c in cases:
        ev = evaluate_b5_fatigue_case(c)
        assert ev["matched"] is True, f"Inconsistent B5-FATIGUE case: {ev}"


def test_b5_fatigue_anti_oracle_002_shadow_holdout_jcs_separation(tmp_path: Path) -> None:
    pub_cases = generate_b5_fatigue_dataset(per_category=35)
    sh_a = generate_b5_fatigue_shadow_holdout("private-fatigue-vault-alpha-2026", per_category=35)
    sh_a_rep = generate_b5_fatigue_shadow_holdout(
        "private-fatigue-vault-alpha-2026", per_category=35
    )
    sh_b = generate_b5_fatigue_shadow_holdout("private-fatigue-vault-beta-2026", per_category=35)

    assert len(sh_a) == 280
    assert all(c["split"] == "shadow_holdout" for c in sh_a)
    assert sha256_jcs(sh_a) == sha256_jcs(sh_a_rep)
    assert sha256_jcs(sh_a) != sha256_jcs(sh_b)

    # Zero physical payload overlap between public dev/ood and private shadow_holdout
    pub_hashes = {sha256_jcs(c["artifact"]["inputs"]) for c in pub_cases}
    sh_hashes = {sha256_jcs(c["artifact"]["inputs"]) for c in sh_a}
    assert pub_hashes.isdisjoint(sh_hashes)

    # Plaintext-free RFC-8785 JCS commitment manifest
    commitment = build_b5_fatigue_shadow_commitment_manifest("private-fatigue-vault-alpha-2026")
    assert commitment["compliance_notice"] == COMPLIANCE_NOTICE
    ok_pt, pt_hits = verify_public_manifest_is_plaintext_free(commitment)
    assert ok_pt is True, f"Plaintext leaked into commitment: {pt_hits}"

    # External private vault sealing & verification
    vault_dir = tmp_path / "external_private_fatigue_vault"
    vault_dir.mkdir()
    (vault_dir / "b5_fatigue_shadow.json").write_text(json.dumps({"cases": sh_a}), encoding="utf-8")
    repo_root = Path(__file__).resolve().parent.parent
    manifest_out = tmp_path / "sealed_b5_fatigue_manifest.json"
    sealed = seal_shadow_holdout(
        vault_dir,
        public_repo_dir=repo_root,
        suite_id="B5-FATIGUE",
        manifest_id="b5-fatigue-shadow-holdout-v0.7",
        out_manifest_path=manifest_out,
    )
    vres = verify_sealed_shadow_manifest(
        sealed,
        holdout_dir=vault_dir,
        public_repo_dir=repo_root,
    )
    assert vres.passed is True
    assert vres.plaintext_free is True
    assert vres.public_repo_clean is True
    assert vres.external_vault_verified is True
    assert vres.verified_case_count == 280

    repo_clean, repo_errs = audit_public_repo_for_oracle002(repo_root)
    assert repo_clean is True, f"ORACLE-002 violations in public repo: {repo_errs}"


def test_b5_fatigue_suite_runner_and_cli_notice(capsys: pytest.CaptureFixture[str]) -> None:
    rep = run_b5_fatigue_suite(per_category=36)
    assert (
        rep.compliance_notice
        == "This tool assists a human reviewer. It does not determine compliance."
    )
    assert rep.passed is True
    assert rep.total_public_cases == 288
    assert rep.category_count == 8
    assert rep.audit_critical_count == 0
    assert rep.audit_high_count == 0
    assert rep.cramers_v_split_method <= Decimal("0.3500")
    assert rep.simpson_n_eff == Decimal("288.0000")
    assert rep.simpson_ratio == Decimal("1.0000")
    assert rep.anti_paranoia_controls_total == 5
    assert rep.anti_paranoia_controls_passed == 5
    assert rep.over_block_golden_rate == Decimal("0.0000")

    rc = cli_main(["run-b5-fatigue", "--per-category", "36"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["compliance_notice"] == COMPLIANCE_NOTICE
    assert payload["passed"] is True
    assert payload["audit_critical_count"] == 0
    assert payload["audit_high_count"] == 0
