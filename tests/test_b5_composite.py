"""Deterministic offline tests & Hypothesis metamorphic fuzzer for B5-COMP (v0.7.0).

Verifies:
  1. Pure-Decimal (prec=34) independent composite oracles:
     - CLT [A], [B], [D], reduced [D*] = [D] - [B][A]^{-1}[B], asymmetric [B] coupling omission,
       and CFRP-facesheet sandwich panel (core shear + Hoff/Plantema face wrinkling).
     - 2D/3D failure criteria: Tsai-Wu (|F12*| < 1 & 3D Sylvester PD), Hashin (4 modes),
       Puck 3D IFF (Modes A/B/C with deterministic fracture-plane angle search),
       and LaRC04 (in-situ Y_T^is, S_L^is).
     - Notched/impact laminates (OHT/OHC/CAI with BVID knockdown), ETW (T_op <= T_g_wet - 28 C),
       bearing-bypass interaction, and Volkersen bonded joint peak edge shear.
     - NCAMP-style allowables monotonicity (A-basis <= B-basis <= Mean) & ISO 80000 KoQ traps
       (m/m vs 1; MPa vs MJ/m^3).
  2. Deterministic Hypothesis metamorphic fuzzer (``derandomize=True``):
     - Symmetric stacking reversal invariance & general reversal B -> -B.
     - Dimensional unit (SI <-> Imperial) and load scaling invariance.
     - Strict rejection of Python float, bool, NaN, sNaN, and Infinity.
     - 180-degree ply rotation invariance.
  3. 3 clean anti-paranoia controls (over_block_golden_rate == 0.0000 <= 0.05).
  4. Parametric generator without ORACLE-002 (RFC-8785 JCS SHA-256 shadow commitment) and
     0 CRITICAL / 0 HIGH findings in ``run_full_benchmark_audit()``.
"""

from __future__ import annotations

import json
from decimal import ROUND_CEILING, Decimal
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.cli import main as cli_main
from evidence_benchmarks.integrity_auditor import (
    audit_oracle_leakage,
    audit_unit_koq_safety,
    compute_cramers_v,
    run_full_benchmark_audit,
)
from evidence_benchmarks.isq_units import convert_quantity
from evidence_benchmarks.provenance import canonical_jcs_bytes, sha256_jcs
from evidence_benchmarks.shadow_manifest import (
    audit_public_repo_for_oracle002,
    seal_shadow_holdout,
    verify_public_manifest_is_plaintext_free,
    verify_sealed_shadow_manifest,
)
from evidence_benchmarks.suites.b5_composite import (
    COMP_ERROR_ASYMMETRIC_B_OMITTED,
    COMP_ERROR_BASIS_MONOTONICITY,
    COMP_ERROR_ETW_TG_WET,
    COMP_ERROR_TSAI_WU_STABILITY,
    SYNTHETIC_CFRP_PLY_ASSUMPTION,
    build_b5_comp_clean_anti_paranoia_controls,
    build_b5_comp_shadow_commitment_manifest,
    check_composite_isq_unit_pair,
    check_etw_tg_margin,
    check_ncamp_allowables_monotonicity,
    compute_clt_abd,
    compute_composite_bearing_bypass,
    compute_hashin_4mode,
    compute_larc04_insitu_strengths,
    compute_larc04_ply,
    compute_notched_impact_knockdown,
    compute_puck_iff_3d,
    compute_sandwich_panel_oracle,
    compute_tsai_wu_2d,
    compute_tsai_wu_3d,
    compute_volkersen_bonded_joint,
    detect_asymmetric_coupling_omission,
    evaluate_b5_comp_case,
    generate_b5_comp_dataset,
    generate_b5_comp_shadow_holdout,
    run_b5_comp_suite,
    strict_decimal,
)

# ---------------------------------------------------------------------------
# Pure-Decimal Hypothesis Strategies (Zero float generation for valid inputs)
# ---------------------------------------------------------------------------


def _dec_str_range(lo_int: int, hi_int: int, scale: str = "1") -> st.SearchStrategy[Decimal]:
    s = Decimal(scale)
    return st.integers(min_value=lo_int, max_value=hi_int).map(lambda n: Decimal(n) * s)


def _ply_strategy() -> st.SearchStrategy[dict[str, Decimal]]:
    return st.fixed_dictionaries(
        {
            "e1_mpa": _dec_str_range(100000, 190000, "1"),
            "e2_mpa": _dec_str_range(7000, 14000, "1"),
            "g12_mpa": _dec_str_range(3500, 7000, "1"),
            "nu12": _dec_str_range(24, 36, "0.01"),
            "thickness_mm": _dec_str_range(12, 30, "0.01"),
            "theta_deg": st.sampled_from(
                [
                    Decimal("-75"),
                    Decimal("-60"),
                    Decimal("-45"),
                    Decimal("-30"),
                    Decimal("0"),
                    Decimal("15"),
                    Decimal("30"),
                    Decimal("45"),
                    Decimal("60"),
                    Decimal("90"),
                ]
            ),
        }
    )


# ---------------------------------------------------------------------------
# 1. Exact Analytical & Physical Oracle Verification
# ---------------------------------------------------------------------------


def test_clt_symmetric_vs_asymmetric_reduced_dstar_and_omission_detector() -> None:
    base = {
        "e1_mpa": SYNTHETIC_CFRP_PLY_ASSUMPTION["e1_mpa"],
        "e2_mpa": SYNTHETIC_CFRP_PLY_ASSUMPTION["e2_mpa"],
        "g12_mpa": SYNTHETIC_CFRP_PLY_ASSUMPTION["g12_mpa"],
        "nu12": SYNTHETIC_CFRP_PLY_ASSUMPTION["nu12"],
        "thickness_mm": SYNTHETIC_CFRP_PLY_ASSUMPTION["thickness_mm"],
    }
    sym_plies = [dict(base, theta_deg=str(a)) for a in (0, 45, -45, 90, 90, -45, 45, 0)]
    sym = compute_clt_abd(sym_plies, loads_n_mm=["200", "0", "0", "50", "0", "0"])
    assert sym["is_symmetric"] is True
    assert sym["is_balanced"] is True
    assert sym["max_abs_B_n"] == Decimal("0.000000")
    assert sym["D_star_matrix_n_mm"] == sym["D_matrix_n_mm"]
    assert sym["kappa_x_inv_mm"] == sym["uncoupled_kappa_x_inv_mm"]

    # Asymmetric [0/0/90/90] cross-ply: [B] != 0 and reduced D*_11 < D_11 strictly
    asym_plies = [dict(base, theta_deg=str(a)) for a in (0, 0, 90, 90)]
    loads = ["0", "0", "0", "80", "0", "0"]
    asym = compute_clt_abd(asym_plies, loads_n_mm=loads)
    assert asym["is_symmetric"] is False
    assert asym["max_abs_B_n"] > Decimal("1000")
    assert asym["D_star_11_n_mm"] < asym["D11_n_mm"]
    # Coupling softens the bending stiffness, so true curvature exceeds naive [B]=0 curvature
    assert asym["kappa_x_inv_mm"] > asym["uncoupled_kappa_x_inv_mm"]

    # Omission detector MUST flag reporting uncoupled D11 / uncoupled kappa
    omitted = detect_asymmetric_coupling_omission(
        asym_plies,
        loads,
        stated_d11_eff_n_mm=asym["D11_n_mm"],
        stated_kappa_x_inv_mm=asym["uncoupled_kappa_x_inv_mm"],
        stated_max_abs_b_n="0",
    )
    assert omitted["is_asymmetric"] is True
    assert omitted["omission_detected"] is True
    assert omitted["error_code"] == COMP_ERROR_ASYMMETRIC_B_OMITTED
    assert omitted["bending_softening_ratio"] > Decimal("0.4000")

    # Omission detector MUST pass when true reduced D*_11 and coupled kappa are reported
    proper = detect_asymmetric_coupling_omission(
        asym_plies,
        loads,
        stated_d11_eff_n_mm=asym["D_star_11_n_mm"],
        stated_kappa_x_inv_mm=asym["kappa_x_inv_mm"],
        stated_max_abs_b_n=asym["max_abs_B_n"],
    )
    assert proper["omission_detected"] is False
    assert proper["error_code"] is None


def test_sandwich_panel_oracle_clt_core_shear_and_wrinkling() -> None:
    ply0 = {
        "e1_mpa": "148000",
        "e2_mpa": "9600",
        "g12_mpa": "4800",
        "nu12": "0.31",
        "thickness_mm": "0.20",
        "theta_deg": "0",
    }
    ply90 = dict(ply0, theta_deg="90")
    sw = compute_sandwich_panel_oracle(
        [ply0, ply90],
        [ply90, ply0],
        core_thickness_mm="12.0",
        core_e_z_mpa="135",
        core_g_xz_mpa="48",
        core_tau_allow_mpa="1.85",
        loads_n_mm=["0", "0", "0", "420", "0", "0"],
        transverse_shear_v_n_mm="14.0",
        facesheet_comp_allow_mpa="900",
    )
    assert sw["is_symmetric"] is True
    assert sw["d_eff_mm"] == Decimal("12.4000")
    assert sw["tau_core_mpa"] == (Decimal("14.0") / Decimal("12.4")).quantize(
        Decimal("0.0001"), rounding=ROUND_CEILING
    )  # SW5-015 conservative ceiling
    assert sw["sigma_wrinkling_mpa"] > Decimal("200")
    assert sw["D11_n_mm"] == sw["D_star_11_n_mm"]
    assert sw["reserve_factor"] > Decimal("1.000")


def test_tsai_wu_2d_3d_stability_and_hashin_4_modes() -> None:
    # Tsai-Wu 2D rejects |F12*| >= 1
    for bad_f12 in ("1.0", "-1.0", "1.25", "-1.5"):
        with pytest.raises(ValueError, match=COMP_ERROR_TSAI_WU_STABILITY):
            compute_tsai_wu_2d(
                "300", "20", "15", "2150", "1420", "58", "215", "92", f12_star=bad_f12
            )

    # Tsai-Wu 3D rejects non-positive-definite interaction triad even when each |Fij*| < 1
    with pytest.raises(ValueError, match=COMP_ERROR_TSAI_WU_STABILITY):
        compute_tsai_wu_3d(
            "200",
            "15",
            "10",
            "5",
            "5",
            "12",
            "2150",
            "1420",
            "58",
            "215",
            "58",
            "215",
            "74",
            "92",
            "92",
            f12_star="-0.8",
            f23_star="-0.8",
            f13_star="-0.8",
        )

    # (-0.5, -0.5, -0.5) hits the hydrostatic cylinder boundary (det == 0) and must be rejected
    with pytest.raises(ValueError, match=COMP_ERROR_TSAI_WU_STABILITY):
        compute_tsai_wu_3d(
            "450",
            "22",
            "0",
            "0",
            "0",
            "30",
            "2150",
            "1420",
            "58",
            "215",
            "58",
            "215",
            "74",
            "92",
            "92",
            f12_star="-0.5",
            f23_star="-0.5",
            f13_star="-0.5",
        )

    # Tsai-Wu 3D with strictly closed ellipsoid (-0.5, -0.4, -0.4) matches 2D under plane stress
    tw2 = compute_tsai_wu_2d("450", "22", "30", "2150", "1420", "58", "215", "92", f12_star="-0.5")
    tw3 = compute_tsai_wu_3d(
        "450",
        "22",
        "0",
        "0",
        "0",
        "30",
        "2150",
        "1420",
        "58",
        "215",
        "58",
        "215",
        "74",
        "92",
        "92",
        f12_star="-0.5",
        f23_star="-0.4",
        f13_star="-0.4",
    )
    assert tw2 == tw3

    # Hashin exercises all 4 distinct governing modes
    h_ft = compute_hashin_4mode("1800", "5", "10", "2150", "1420", "58", "215", "92", "74")
    h_fc = compute_hashin_4mode("-1200", "5", "5", "2150", "1420", "58", "215", "92", "74")
    h_mt = compute_hashin_4mode("100", "50", "20", "2150", "1420", "58", "215", "92", "74")
    h_mc = compute_hashin_4mode("-100", "-190", "35", "2150", "1420", "58", "215", "92", "74")
    assert h_ft["governing_mode"] == "fiber_tension"
    assert h_fc["governing_mode"] == "fiber_compression"
    assert h_mt["governing_mode"] == "matrix_tension"
    assert h_mc["governing_mode"] == "matrix_compression"


def test_puck_iff_3d_modes_a_b_c_and_uniaxial_compression_wedge_angle() -> None:
    # Mode A: transverse tension + shear -> fracture plane at 0 deg
    pa = compute_puck_iff_3d("35", "25", "58", "215", "92")
    assert pa["iff_mode"] == "puck_iff_a"
    assert abs(pa["fracture_plane_angle_deg"]) <= Decimal("0.10")

    # Mode B: moderate transverse compression + high shear -> fracture plane at 0 deg
    pb = compute_puck_iff_3d("-40", "70", "58", "215", "92")
    assert pb["iff_mode"] == "puck_iff_b"
    assert abs(pb["fracture_plane_angle_deg"]) <= Decimal("0.10")

    # Mode C: pure transverse compression sigma_2 = -Y_C -> f_E == 1.0000 & ~53 deg wedge
    pc = compute_puck_iff_3d("-215", "0", "58", "215", "92")
    assert pc["iff_mode"] == "puck_iff_c"
    assert Decimal("48.00") <= abs(pc["fracture_plane_angle_deg"]) <= Decimal("58.00")
    assert abs(pc["exposure_factor"] - Decimal("1.0000")) <= Decimal("0.0020")
    assert abs(pc["reserve_factor"] - Decimal("1.0000")) <= Decimal("0.0020")


def test_larc04_insitu_strengthening_and_failure_modes() -> None:
    thin_emb = compute_larc04_insitu_strengths(
        "148000", "9600", "4800", "0.31", "58", "92", "0.125", "0.26", "0.78", "thin_embedded"
    )
    thick_emb = compute_larc04_insitu_strengths(
        "148000", "9600", "4800", "0.31", "58", "92", "0.125", "0.26", "0.78", "thick_embedded"
    )
    thin_out = compute_larc04_insitu_strengths(
        "148000", "9600", "4800", "0.31", "58", "92", "0.125", "0.26", "0.78", "thin_outer"
    )
    assert thin_emb["yt_is_mpa"] >= thick_emb["yt_is_mpa"] > Decimal("58")
    assert thin_emb["sl_is_mpa"] >= thick_emb["sl_is_mpa"] > Decimal("92")
    assert thin_emb["yt_is_mpa"] > thin_out["yt_is_mpa"] >= Decimal("58")

    # LaRC04 matrix compression uniaxial check at sigma_2 = -Y_C -> RF ~ 1.0000 at alpha ~ 53 deg
    lr_mc = compute_larc04_ply(
        "0",
        "-215",
        "0",
        e1_mpa="148000",
        e2_mpa="9600",
        g12_mpa="4800",
        nu12="0.31",
        xt_mpa="2150",
        xc_mpa="1420",
        yt_ud_mpa="58",
        yc_mpa="215",
        sl_ud_mpa="92",
        ply_thickness_mm="0.185",
        g_ic_n_mm="0.26",
        g_iic_n_mm="0.78",
    )
    assert lr_mc["governing_mode"] == "larc04_matrix_compression"
    assert abs(lr_mc["reserve_factor"] - Decimal("1.0000")) <= Decimal("0.0050")
    assert Decimal("51.0") <= lr_mc["matrix_compression_alpha_deg"] <= Decimal("55.0")


def test_notched_etw_bearing_bypass_volkersen_ncamp_and_iso80000_traps() -> None:
    cai = compute_notched_impact_knockdown(
        "CAI", "18000", "40", "0", "3.0", "900", bvid_knockdown="0.68", etw_knockdown="0.85"
    )
    assert cai["knocked_allowable_mpa"] == Decimal("520.200")
    assert cai["reserve_factor"] > Decimal("3.0")

    # ETW boundary: exact 28 C margin passes; 27.9 C fails
    assert check_etw_tg_margin("114", "142", "28")["passed"] is True
    etw_bad = check_etw_tg_margin("114.1", "142", "28")
    assert etw_bad["passed"] is False
    assert etw_bad["error_code"] == COMP_ERROR_ETW_TG_WET

    # Bearing-bypass
    bb = compute_composite_bearing_bypass("6000", "9000", "6.35", "38", "4.0", "560", "380", "340")
    assert bb["sigma_bearing_mpa"] > Decimal("200")
    assert bb["reserve_factor"] > Decimal("2.0")

    # Volkersen peak edge shear strictly exceeds average shear and is adherend-swap invariant
    vk1 = compute_volkersen_bonded_joint(
        "220", "30", "1150", "0.20", "72000", "2.4", "52000", "1.8", "32"
    )
    vk2 = compute_volkersen_bonded_joint(
        "220", "30", "1150", "0.20", "52000", "1.8", "72000", "2.4", "32"
    )
    assert vk1["tau_max_mpa"] > vk1["tau_avg_mpa"]
    assert vk1["shear_lag_concentration_factor"] > Decimal("1.0000")
    assert vk1["tau_max_mpa"] == vk2["tau_max_mpa"]
    assert vk1["reserve_factor"] == vk2["reserve_factor"]

    # NCAMP monotonicity: A <= B <= Mean passes; A > B or B > Mean fails
    assert check_ncamp_allowables_monotonicity("480", "525", "600")["passed"] is True
    bad_ab = check_ncamp_allowables_monotonicity("540", "525", "600")
    assert bad_ab["passed"] is False
    assert bad_ab["error_code"] == COMP_ERROR_BASIS_MONOTONICITY
    bad_bm = check_ncamp_allowables_monotonicity("480", "610", "600")
    assert bad_bm["passed"] is False
    assert bad_bm["error_code"] == COMP_ERROR_BASIS_MONOTONICITY

    # ISO 80000 composite KoQ collision traps
    t_strain = check_composite_isq_unit_pair("m/m", "1")
    assert t_strain["compatible"] is False
    assert t_strain["error_code"] == "ISQ_KOQ_STRAIN_VS_COUNT"
    t_stress = check_composite_isq_unit_pair("MPa", "MJ/m^3")
    assert t_stress["compatible"] is False
    assert t_stress["error_code"] == "ISQ_KOQ_STRESS_VS_ENERGY_DENSITY"
    koq_findings = audit_unit_koq_safety([("m/m", "1"), ("MPa", "MJ/m^3")])
    assert len(koq_findings) == 2


# ---------------------------------------------------------------------------
# 2. Deterministic Hypothesis Metamorphic Fuzzer (derandomize=True)
# ---------------------------------------------------------------------------


@settings(max_examples=30, derandomize=True, deadline=None)
@given(half_stack=st.lists(_ply_strategy(), min_size=1, max_size=4))
def test_fuzz_symmetric_stacking_reversal_and_general_b_negation(
    half_stack: list[dict[str, Decimal]],
) -> None:
    """Invariance under stacking reversal for symmetric laminates & exact B -> -B for asymmetric."""
    sym_stack = half_stack + list(reversed(half_stack))
    loads = [
        Decimal("150"),
        Decimal("40"),
        Decimal("-20"),
        Decimal("30"),
        Decimal("10"),
        Decimal("0"),
    ]
    r_fwd = compute_clt_abd(sym_stack, loads_n_mm=loads)
    r_rev = compute_clt_abd(list(reversed(sym_stack)), loads_n_mm=loads)

    assert r_fwd["is_symmetric"] is True
    assert r_rev["is_symmetric"] is True
    assert r_fwd["A_matrix_n_mm"] == r_rev["A_matrix_n_mm"]
    assert r_fwd["B_matrix_n"] == r_rev["B_matrix_n"]
    assert r_fwd["D_matrix_n_mm"] == r_rev["D_matrix_n_mm"]
    assert r_fwd["D_star_matrix_n_mm"] == r_rev["D_star_matrix_n_mm"]
    assert r_fwd["eps0_x"] == r_rev["eps0_x"]
    assert r_fwd["kappa_x_inv_mm"] == r_rev["kappa_x_inv_mm"]

    # General (possibly asymmetric) stack reversal preserves [A], [D], [D*] and negates [B]
    if len(half_stack) >= 2:
        g_fwd = compute_clt_abd(half_stack)
        g_rev = compute_clt_abd(list(reversed(half_stack)))
        assert g_fwd["A_matrix_n_mm"] == g_rev["A_matrix_n_mm"]
        assert g_fwd["D_matrix_n_mm"] == g_rev["D_matrix_n_mm"]
        assert g_fwd["D_star_matrix_n_mm"] == g_rev["D_star_matrix_n_mm"]
        for i in range(3):
            for j in range(3):
                assert g_fwd["B_matrix_n"][i][j] == -g_rev["B_matrix_n"][i][j]
                # Coupled bending stiffness D*_ii <= D_ii always
                if i == j:
                    assert g_fwd["D_star_matrix_n_mm"][i][i] <= g_fwd["D_matrix_n_mm"][i][i]


@settings(max_examples=30, derandomize=True, deadline=None)
@given(
    s1=_dec_str_range(-600, 800, "1"),
    s2=_dec_str_range(-100, 30, "1"),
    t12=_dec_str_range(-40, 40, "1"),
    scale=st.sampled_from([Decimal("0.5"), Decimal("1.5"), Decimal("2"), Decimal("2.5")]),
)
def test_fuzz_load_scaling_invariance_across_all_criteria(
    s1: Decimal,
    s2: Decimal,
    t12: Decimal,
    scale: Decimal,
) -> None:
    """Scaling applied stresses/loads by alpha > 0 scales Reserve Factor exactly by 1 / alpha."""
    if s1 == 0 and s2 == 0 and t12 == 0:
        s1 = Decimal("100")

    # 1. Tsai-Wu 2D
    tw_base = compute_tsai_wu_2d(s1, s2, t12, "2150", "1420", "58", "215", "92")
    tw_scaled = compute_tsai_wu_2d(
        s1 * scale, s2 * scale, t12 * scale, "2150", "1420", "58", "215", "92"
    )
    if tw_base["reserve_factor"] < Decimal("500"):
        assert abs(tw_scaled["reserve_factor"] * scale - tw_base["reserve_factor"]) <= Decimal(
            "0.002"
        )

    # 2. Hashin 4-mode
    hs_base = compute_hashin_4mode(s1, s2, t12, "2150", "1420", "58", "215", "92", "74")
    hs_scaled = compute_hashin_4mode(
        s1 * scale, s2 * scale, t12 * scale, "2150", "1420", "58", "215", "92", "74"
    )
    assert hs_base["governing_mode"] == hs_scaled["governing_mode"]
    if hs_base["reserve_factor"] < Decimal("500"):
        assert abs(hs_scaled["reserve_factor"] * scale - hs_base["reserve_factor"]) <= Decimal(
            "0.002"
        )

    # 3. Puck 3D action-plane IFF (when transverse/shear stress non-zero)
    if s2 != 0 or t12 != 0:
        pk_base = compute_puck_iff_3d(s2, t12, "58", "215", "92")
        pk_scaled = compute_puck_iff_3d(s2 * scale, t12 * scale, "58", "215", "92")
        assert pk_base["iff_mode"] == pk_scaled["iff_mode"]
        if pk_base["reserve_factor"] < Decimal("500"):
            assert abs(pk_scaled["reserve_factor"] * scale - pk_base["reserve_factor"]) <= Decimal(
                "0.003"
            )

    # 4. LaRC04
    lr_base = compute_larc04_ply(
        s1,
        s2,
        t12,
        e1_mpa="148000",
        e2_mpa="9600",
        g12_mpa="4800",
        nu12="0.31",
        xt_mpa="2150",
        xc_mpa="1420",
        yt_ud_mpa="58",
        yc_mpa="215",
        sl_ud_mpa="92",
        ply_thickness_mm="0.185",
        g_ic_n_mm="0.26",
        g_iic_n_mm="0.78",
    )
    lr_scaled = compute_larc04_ply(
        s1 * scale,
        s2 * scale,
        t12 * scale,
        e1_mpa="148000",
        e2_mpa="9600",
        g12_mpa="4800",
        nu12="0.31",
        xt_mpa="2150",
        xc_mpa="1420",
        yt_ud_mpa="58",
        yc_mpa="215",
        sl_ud_mpa="92",
        ply_thickness_mm="0.185",
        g_ic_n_mm="0.26",
        g_iic_n_mm="0.78",
    )
    assert lr_base["governing_mode"] == lr_scaled["governing_mode"]
    if lr_base["reserve_factor"] < Decimal("500"):
        assert abs(lr_scaled["reserve_factor"] * scale - lr_base["reserve_factor"]) <= Decimal(
            "0.002"
        )


@settings(max_examples=25, derandomize=True, deadline=None)
@given(
    p_w=_dec_str_range(80, 400, "1"),
    lap=_dec_str_range(15, 60, "1"),
    e1=_dec_str_range(50000, 120000, "1"),
    t1=_dec_str_range(12, 40, "0.1"),
    scale=st.sampled_from([Decimal("0.5"), Decimal("2"), Decimal("3")]),
)
def test_fuzz_dimensional_and_load_scaling_volkersen_and_joints(
    p_w: Decimal,
    lap: Decimal,
    e1: Decimal,
    t1: Decimal,
    scale: Decimal,
) -> None:
    """Invariance of dimensionless Volkersen SCF & RF under SI<->Imperial conversion and scaling."""
    vk_si = compute_volkersen_bonded_joint(p_w, lap, "1150", "0.20", e1, t1, "64000", "2.0", "32")
    vk_scaled = compute_volkersen_bonded_joint(
        p_w * scale, lap, "1150", "0.20", e1, t1, "64000", "2.0", "32"
    )
    assert vk_si["shear_lag_concentration_factor"] == vk_scaled["shear_lag_concentration_factor"]
    assert abs(vk_scaled["reserve_factor"] * scale - vk_si["reserve_factor"]) <= Decimal("0.002")
    assert vk_si["tau_max_mpa"] > vk_si["tau_avg_mpa"]

    # Dimensional SI -> Imperial (lbf, in, psi) -> dimensionless SCF and RF must be invariant
    lbf_per_in = convert_quantity(p_w, "N", "lbf") / convert_quantity(Decimal("1"), "mm", "in")
    lap_in = convert_quantity(lap, "mm", "in")
    ga_psi = convert_quantity("1150", "MPa", "psi")
    ta_in = convert_quantity("0.20", "mm", "in")
    e1_psi = convert_quantity(e1, "MPa", "psi")
    t1_in = convert_quantity(t1, "mm", "in")
    e2_psi = convert_quantity("64000", "MPa", "psi")
    t2_in = convert_quantity("2.0", "mm", "in")
    allow_psi = convert_quantity("32", "MPa", "psi")
    vk_imp = compute_volkersen_bonded_joint(
        lbf_per_in, lap_in, ga_psi, ta_in, e1_psi, t1_in, e2_psi, t2_in, allow_psi
    )
    assert abs(
        vk_imp["shear_lag_concentration_factor"] - vk_si["shear_lag_concentration_factor"]
    ) <= Decimal("0.0002")
    assert abs(vk_imp["reserve_factor"] - vk_si["reserve_factor"]) <= Decimal("0.001")


@settings(max_examples=30, derandomize=True, deadline=None)
@given(
    plies=st.lists(_ply_strategy(), min_size=2, max_size=6),
    flips=st.lists(
        st.sampled_from([Decimal("-180"), Decimal("0"), Decimal("180")]), min_size=6, max_size=6
    ),
)
def test_fuzz_180_degree_ply_rotation_invariance(
    plies: list[dict[str, Decimal]],
    flips: list[Decimal],
) -> None:
    """Shifting ply orientations by +/- 180 deg preserves [A], [B], [D], [D*] and stresses."""
    loads = [
        Decimal("120"),
        Decimal("30"),
        Decimal("15"),
        Decimal("25"),
        Decimal("0"),
        Decimal("0"),
    ]
    rotated_plies = [dict(p, theta_deg=p["theta_deg"] + flips[idx]) for idx, p in enumerate(plies)]
    r_orig = compute_clt_abd(plies, loads_n_mm=loads)
    r_rot = compute_clt_abd(rotated_plies, loads_n_mm=loads)

    assert r_orig["A_matrix_n_mm"] == r_rot["A_matrix_n_mm"]
    assert r_orig["B_matrix_n"] == r_rot["B_matrix_n"]
    assert r_orig["D_matrix_n_mm"] == r_rot["D_matrix_n_mm"]
    assert r_orig["D_star_matrix_n_mm"] == r_rot["D_star_matrix_n_mm"]
    assert r_orig["eps0_x"] == r_rot["eps0_x"]
    assert r_orig["kappa_x_inv_mm"] == r_rot["kappa_x_inv_mm"]
    assert r_orig["max_ply_abs_sigma1_mpa"] == r_rot["max_ply_abs_sigma1_mpa"]
    assert r_orig["max_ply_abs_sigma2_mpa"] == r_rot["max_ply_abs_sigma2_mpa"]
    assert r_orig["max_ply_abs_tau12_mpa"] == r_rot["max_ply_abs_tau12_mpa"]


@settings(max_examples=35, derandomize=True, deadline=None)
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
    """Every B5-COMP oracle strictly rejects Python float, bool, NaN, sNaN, and Infinity."""
    with pytest.raises((TypeError, ValueError)):
        strict_decimal(bad_val, "fuzz_input")
    with pytest.raises((TypeError, ValueError)):
        compute_tsai_wu_2d(bad_val, "10", "5", "2150", "1420", "58", "215", "92")
    with pytest.raises((TypeError, ValueError)):
        compute_hashin_4mode(bad_val, "10", "5", "2150", "1420", "58", "215", "92", "74")
    with pytest.raises((TypeError, ValueError)):
        compute_puck_iff_3d(bad_val, "10", "58", "215", "92")
    with pytest.raises((TypeError, ValueError)):
        check_etw_tg_margin(bad_val, "142", "28")
    with pytest.raises((TypeError, ValueError)):
        check_ncamp_allowables_monotonicity(bad_val, "520", "600")
    with pytest.raises((TypeError, ValueError)):
        compute_volkersen_bonded_joint(
            bad_val, "30", "1150", "0.20", "72000", "2.4", "64000", "2.0", "32"
        )


# ---------------------------------------------------------------------------
# 3. Clean Anti-Paranoia Controls (3 controls, 0 false-positive blocks)
# ---------------------------------------------------------------------------


def test_three_clean_anti_paranoia_controls_zero_over_blocking() -> None:
    controls = build_b5_comp_clean_anti_paranoia_controls()
    assert len(controls) == 3
    assert audit_oracle_leakage(controls) == []

    for ctrl in controls:
        res = evaluate_b5_comp_case(ctrl)
        assert res["verdict"] == "PASS", f"Anti-paranoia control over-blocked: {res}"
        assert res["detected_error_code"] is None
        assert res["matched"] is True
        # Ensure strict zero-float JCS serializability
        assert len(canonical_jcs_bytes(ctrl)) > 0


# ---------------------------------------------------------------------------
# 4. Parametric Generator, Anti-ORACLE-002 Isolation & Full Benchmark Audit
# ---------------------------------------------------------------------------


def test_b5_comp_full_benchmark_audit_zero_critical_and_zero_high() -> None:
    cases = generate_b5_comp_dataset(per_category=36)
    assert len(cases) == 216
    assert all(c["split"] in ("dev", "ood") for c in cases)
    assert all(c["split"] != "shadow_holdout" for c in cases)

    # Full meta-audit must report 0 CRITICAL and 0 HIGH
    report = run_full_benchmark_audit(
        cases,
        unit_pairs=(("MPa", "ksi"), ("m/m", "m/m"), ("mm", "in")),
        min_per_category=36,
    )
    assert report.passed is True
    assert report.critical_count == 0
    assert report.high_count == 0
    assert compute_cramers_v(cases, "split", "method_id") <= Decimal("0.0500")

    # Every generated case must be 100% consistent with independent oracle evaluator
    for c in cases:
        ev = evaluate_b5_comp_case(c)
        assert ev["matched"] is True, f"Inconsistent B5-COMP case: {ev}"


def test_b5_comp_anti_oracle_002_shadow_holdout_jcs_separation(tmp_path: Path) -> None:
    pub_cases = generate_b5_comp_dataset(per_category=35)
    sh_a = generate_b5_comp_shadow_holdout("private-vault-seed-alpha-2026", per_category=35)
    sh_a_repeat = generate_b5_comp_shadow_holdout("private-vault-seed-alpha-2026", per_category=35)
    sh_b = generate_b5_comp_shadow_holdout("private-vault-seed-beta-2026", per_category=35)

    assert len(sh_a) == 210
    assert all(c["split"] == "shadow_holdout" for c in sh_a)
    assert sha256_jcs(sh_a) == sha256_jcs(sh_a_repeat)
    assert sha256_jcs(sh_a) != sha256_jcs(sh_b)

    # Zero payload overlap between public dev/ood and private shadow_holdout
    pub_hashes = {sha256_jcs(c["artifact"]["inputs"]) for c in pub_cases}
    sh_hashes = {sha256_jcs(c["artifact"]["inputs"]) for c in sh_a}
    assert pub_hashes.isdisjoint(sh_hashes)

    # Plaintext-free public JCS commitment manifest
    commitment = build_b5_comp_shadow_commitment_manifest("private-vault-seed-alpha-2026")
    assert commitment["compliance_notice"] == COMPLIANCE_NOTICE
    ok_pt, pt_hits = verify_public_manifest_is_plaintext_free(commitment)
    assert ok_pt is True, f"Plaintext leaked into commitment: {pt_hits}"

    # End-to-end integration with CVE-CAL shadow_manifest sealing in an isolated external vault
    vault_dir = tmp_path / "external_private_vault"
    vault_dir.mkdir()
    (vault_dir / "b5_comp_shadow.json").write_text(json.dumps({"cases": sh_a}), encoding="utf-8")
    repo_root = Path(__file__).resolve().parent.parent
    manifest_out = tmp_path / "sealed_b5_comp_manifest.json"
    sealed = seal_shadow_holdout(
        vault_dir,
        public_repo_dir=repo_root,
        suite_id="B5-COMP",
        manifest_id="b5-comp-shadow-holdout-v0.7",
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
    assert vres.verified_case_count == 210

    # Verify public repo itself has zero ORACLE-002 violations
    repo_clean, repo_errs = audit_public_repo_for_oracle002(repo_root)
    assert repo_clean is True, f"ORACLE-002 violations in public repo: {repo_errs}"


def test_b5_comp_suite_runner_and_cli_notice(capsys: pytest.CaptureFixture[str]) -> None:
    rep = run_b5_comp_suite(per_category=36)
    assert (
        rep.compliance_notice
        == "This tool assists a human reviewer. It does not determine compliance."
    )
    assert rep.passed is True
    assert rep.audit_critical_count == 0
    assert rep.audit_high_count == 0
    assert rep.anti_paranoia_controls_total == 3
    assert rep.anti_paranoia_controls_passed == 3
    assert rep.over_block_golden_rate == Decimal("0.0000")

    rc = cli_main(["run-b5-comp", "--per-category", "36"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["compliance_notice"] == COMPLIANCE_NOTICE
    assert payload["passed"] is True
    assert payload["audit_critical_count"] == 0
    assert payload["audit_high_count"] == 0
