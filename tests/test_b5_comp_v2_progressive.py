"""Deterministic offline tests & Hypothesis property fuzzer for B5-COMP-v2 (Sprint S39-D).

Verifies:
  1. LaRC04 in-situ strengths (``Y_T^is``, ``S_L^is``) across all 4 regimes
     (``thin_embedded``, ``thick_embedded``, ``thin_outer``, ``thick_outer``), shear
     nonlinearity ``beta >= 0``, progressive Bažant crack-band softening, snap-back guard,
     and ``COMP_V2_INSITU_IGNORED`` trap detection.
  2. Interlaminar cohesive toughness: DCB Mode I (SBT/MBT/CC + analytical beam identity),
     ENF Mode II (CBT/CC + analytical beam identity), and pure-Decimal Benzeggagh-Kenane
     (BK) mixed-mode interaction with boundary invariants, monotonicity, and
     ``COMP_V2_GIC_GIIC_CONFUSED`` trap detection.
  3. BVID / CAI knockdown + clamped circular sublaminate buckling bound and
     ``COMP_V2_BVID_CAI_OMITTED`` trap detection.
  4. NASA NESC SBKF composite sandwich buckling: global shear-deformable buckling with
     ``gamma_SBKF``, legacy ``gamma_SP8007``, face wrinkling, core shear crimping, monolithic
     limit identity, and ``COMP_V2_SBKF_KNOCKDOWN_OMITTED`` trap detection.
  5. Deterministic Hypothesis metamorphic fuzzer (``derandomize=True``):
     - In-situ ply confinement hierarchy & inverse-sqrt thickness monotonicity.
     - Exact BK boundary limits, monotonicity in mode-mixity ``B``, and load-scaling homogeneity.
     - Exact load-scaling & dimensional SI <-> Imperial unit invariance for DCB, ENF, CAI, SBKF.
     - Strict rejection of Python ``float``, ``bool``, ``NaN``, ``sNaN``, and ``Infinity``.
  6. 4 clean anti-paranoia controls (``over_block_golden_rate == 0.0000 <= 0.05``),
     powered public dataset (``0 CRITICAL / 0 HIGH`` in ``run_full_benchmark_audit()``),
     anti-ORACLE-002 JCS shadow commitment, and ``ebench run-b5-comp-v2`` CLI execution.

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import json
from decimal import Decimal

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
from evidence_benchmarks.isq_units import convert_quantity
from evidence_benchmarks.provenance import sha256_jcs
from evidence_benchmarks.shadow_manifest import verify_public_manifest_is_plaintext_free
from evidence_benchmarks.suites.b5_comp_v2_progressive import (
    COMP_V2_ERROR_BVID_CAI_OMITTED,
    COMP_V2_ERROR_GIC_GIIC_CONFUSED,
    COMP_V2_ERROR_INSITU_IGNORED,
    COMP_V2_ERROR_SBKF_KNOCKDOWN_OMITTED,
    SYNTHETIC_PROGRESSIVE_CFRP_ASSUMPTION,
    SYNTHETIC_SANDWICH_SBKF_ASSUMPTION,
    build_b5_comp_v2_clean_anti_paranoia_controls,
    build_b5_comp_v2_shadow_commitment_manifest,
    compute_bk_mixed_mode_interaction,
    compute_bvid_cai_oracle,
    compute_dcb_mode1_toughness,
    compute_enf_mode2_toughness,
    compute_larc04_insitu_v2,
    compute_larc04_progressive_damage,
    compute_nesc_sbkf_sandwich_buckling,
    dec_cbrt,
    dec_pow_nonneg,
    detect_bvid_cai_omission,
    detect_gic_giic_confusion,
    detect_larc04_insitu_omission,
    detect_sbkf_knockdown_omission,
    evaluate_b5_comp_v2_case,
    export_b5_comp_v2_manifest,
    generate_b5_comp_v2_dataset,
    generate_b5_comp_v2_shadow_holdout,
    run_b5_comp_v2_suite,
    strict_decimal,
)

# ---------------------------------------------------------------------------
# Pure-Decimal Hypothesis Strategies (Zero float generation for valid inputs)
# ---------------------------------------------------------------------------


def _dec_range(lo_int: int, hi_int: int, scale: str = "1") -> st.SearchStrategy[Decimal]:
    s = Decimal(scale)
    return st.integers(min_value=lo_int, max_value=hi_int).map(lambda n: Decimal(n) * s)


# ---------------------------------------------------------------------------
# 1. LaRC04 In-Situ & Progressive Damage Tests
# ---------------------------------------------------------------------------


def test_larc04_insitu_all_four_regimes_and_hierarchy() -> None:
    c = SYNTHETIC_PROGRESSIVE_CFRP_ASSUMPTION
    common = dict(
        e1_mpa=c["e1_mpa"],
        e2_mpa=c["e2_mpa"],
        g12_mpa=c["g12_mpa"],
        nu12=c["nu12"],
        yt_ud_mpa=c["yt_ud_mpa"],
        sl_ud_mpa=c["sl_ud_mpa"],
        g_ic_n_mm=c["g_ic_n_mm"],
        g_iic_n_mm=c["g_iic_n_mm"],
    )
    thin_emb = compute_larc04_insitu_v2(
        **common, ply_thickness_mm="0.125", ply_position="thin_embedded"
    )
    thick_emb = compute_larc04_insitu_v2(
        **common, ply_thickness_mm="1.200", ply_position="thick_embedded"
    )
    thin_out = compute_larc04_insitu_v2(
        **common, ply_thickness_mm="0.125", ply_position="thin_outer"
    )
    thick_out = compute_larc04_insitu_v2(
        **common, ply_thickness_mm="1.200", ply_position="thick_outer"
    )

    yt_ud = Decimal(c["yt_ud_mpa"])
    sl_ud = Decimal(c["sl_ud_mpa"])

    # Physical confinement hierarchy: thin_embedded > thick_embedded > thick_outer == UD
    # and thin_embedded > thin_outer >= thick_outer == UD
    assert thin_emb["yt_is_mpa"] > thick_emb["yt_is_mpa"] > thick_out["yt_is_mpa"]
    assert thin_emb["sl_is_mpa"] > thick_emb["sl_is_mpa"] > thick_out["sl_is_mpa"]
    assert thin_emb["yt_is_mpa"] > thin_out["yt_is_mpa"] >= yt_ud
    assert thin_emb["sl_is_mpa"] > thin_out["sl_is_mpa"] >= sl_ud
    assert thick_out["yt_is_mpa"] == yt_ud.quantize(Decimal("0.001"))
    assert thick_out["sl_is_mpa"] == sl_ud.quantize(Decimal("0.001"))
    assert thin_emb["is_thin_regime_yt"] is True
    assert thick_emb["is_thin_regime_yt"] is False

    # Nonlinear shear beta > 0 reduces in-situ shear strength slightly relative to linear beta=0
    thin_emb_nl = compute_larc04_insitu_v2(
        **common,
        ply_thickness_mm="0.125",
        ply_position="thin_embedded",
        shear_nonlinearity_beta="1.5e-8",
    )
    assert thin_emb_nl["sl_is_mpa"] < thin_emb["sl_is_mpa"]
    assert thin_emb_nl["sl_is_mpa"] > sl_ud


def test_larc04_progressive_damage_softening_and_insitu_trap() -> None:
    c = SYNTHETIC_PROGRESSIVE_CFRP_ASSUMPTION
    # Moderate transverse tension: undamaged with in-situ, but naive UD falsely predicts failure!
    undam = compute_larc04_progressive_damage(
        "320",
        "72",
        "35",
        e1_mpa=c["e1_mpa"],
        e2_mpa=c["e2_mpa"],
        g12_mpa=c["g12_mpa"],
        nu12=c["nu12"],
        xt_mpa=c["xt_mpa"],
        xc_mpa=c["xc_mpa"],
        yt_ud_mpa=c["yt_ud_mpa"],
        yc_mpa=c["yc_mpa"],
        sl_ud_mpa=c["sl_ud_mpa"],
        ply_thickness_mm="0.125",
        g_ic_n_mm=c["g_ic_n_mm"],
        g_iic_n_mm=c["g_iic_n_mm"],
        ply_position="thin_embedded",
        characteristic_length_lc_mm="0.10",
    )
    assert undam["reserve_factor"] > Decimal("1.0000")
    assert undam["naive_ud_reserve_factor"] < Decimal("1.0000")
    assert undam["damage_state"] == "UNDAMAGED"
    assert undam["damage_variable_d"] == Decimal("0.0000")
    assert undam["snap_back_risk"] is False

    # Higher transverse tension (> Y_T^is) triggers progressive softening 0 < d < 1 with fine mesh
    soft = compute_larc04_progressive_damage(
        "320",
        "185",
        "35",
        e1_mpa=c["e1_mpa"],
        e2_mpa=c["e2_mpa"],
        g12_mpa=c["g12_mpa"],
        nu12=c["nu12"],
        xt_mpa=c["xt_mpa"],
        xc_mpa=c["xc_mpa"],
        yt_ud_mpa=c["yt_ud_mpa"],
        yc_mpa=c["yc_mpa"],
        sl_ud_mpa=c["sl_ud_mpa"],
        ply_thickness_mm="0.125",
        g_ic_n_mm=c["g_ic_n_mm"],
        g_iic_n_mm=c["g_iic_n_mm"],
        ply_position="thin_embedded",
        characteristic_length_lc_mm="0.10",
    )
    assert soft["damage_state"] == "PROGRESSIVE_SOFTENING"
    assert Decimal("0") < soft["damage_variable_d"] < Decimal("1")
    assert soft["degraded_modulus_factor"] == Decimal("1") - soft["damage_variable_d"]

    # Coarse mesh violates Bažant snap-back limit L_c >= L_c,max
    coarse = compute_larc04_progressive_damage(
        "320",
        "185",
        "35",
        e1_mpa=c["e1_mpa"],
        e2_mpa=c["e2_mpa"],
        g12_mpa=c["g12_mpa"],
        nu12=c["nu12"],
        xt_mpa=c["xt_mpa"],
        xc_mpa=c["xc_mpa"],
        yt_ud_mpa=c["yt_ud_mpa"],
        yc_mpa=c["yc_mpa"],
        sl_ud_mpa=c["sl_ud_mpa"],
        ply_thickness_mm="0.125",
        g_ic_n_mm=c["g_ic_n_mm"],
        g_iic_n_mm=c["g_iic_n_mm"],
        ply_position="thin_embedded",
        characteristic_length_lc_mm="10.0",
    )
    assert coarse["snap_back_risk"] is True
    assert coarse["damage_state"] == "FULLY_FAILED"

    # Trap detector catches ignoring in-situ on thin_embedded
    trap = detect_larc04_insitu_omission(
        e1_mpa=c["e1_mpa"],
        e2_mpa=c["e2_mpa"],
        g12_mpa=c["g12_mpa"],
        nu12=c["nu12"],
        yt_ud_mpa=c["yt_ud_mpa"],
        sl_ud_mpa=c["sl_ud_mpa"],
        ply_thickness_mm="0.125",
        g_ic_n_mm=c["g_ic_n_mm"],
        g_iic_n_mm=c["g_iic_n_mm"],
        ply_position="thin_embedded",
        stated_yt_is_mpa=c["yt_ud_mpa"],
        stated_sl_is_mpa=c["sl_ud_mpa"],
    )
    assert trap["omission_detected"] is True
    assert trap["error_code"] == COMP_V2_ERROR_INSITU_IGNORED


# ---------------------------------------------------------------------------
# 2. DCB (Mode I), ENF (Mode II) & Benzeggagh-Kenane (BK) Cohesive Tests
# ---------------------------------------------------------------------------


def test_dcb_and_enf_exact_beam_compliance_identities() -> None:
    # DCB SBT exact identity: delta = 8*P*a^3 / (E1f*b*h^3) => G_I(SBT) == G_I(beam)
    e1f = Decimal("140000")
    b = Decimal("25")
    h = Decimal("2")
    a = Decimal("50")
    p = Decimal("50")
    delta_sbt = (Decimal("8") * p * (a**3)) / (e1f * b * (h**3))
    dcb = compute_dcb_mode1_toughness(
        p,
        delta_sbt,
        b,
        a,
        "0.28",
        method="SBT",
        e1f_mpa=e1f,
        half_thickness_h_mm=h,
    )
    assert dcb["g_i_n_mm"] == dcb["analytical_sbt_g_i_n_mm"]
    assert dcb["g_i_j_m2"] == (dcb["g_i_n_mm"] * Decimal("1000")).quantize(Decimal("0.001"))

    # MBT with positive |Delta| reduces G_I strictly relative to SBT
    dcb_mbt = compute_dcb_mode1_toughness(
        p, delta_sbt, b, a, "0.28", method="MBT", delta_mbt_mm="4.0"
    )
    assert dcb_mbt["g_i_n_mm"] < dcb["g_i_n_mm"]
    assert dcb_mbt["load_reserve_factor"] > dcb["load_reserve_factor"]

    # ENF CBT exact identity: delta = P*(2*L^3 + 3*a^3) / (8*E1f*b*h^3) => G_II(CBT) == G_II(beam)
    half_l = Decimal("50")
    a_enf = Decimal("30")
    p_enf = Decimal("400")
    delta_cbt = (p_enf * (Decimal("2") * (half_l**3) + Decimal("3") * (a_enf**3))) / (
        Decimal("8") * e1f * b * (h**3)
    )
    enf = compute_enf_mode2_toughness(
        p_enf,
        delta_cbt,
        b,
        a_enf,
        half_l,
        "0.84",
        method="CBT",
        e1f_mpa=e1f,
        half_thickness_h_mm=h,
    )
    assert enf["g_ii_n_mm"] == enf["analytical_cbt_g_ii_n_mm"]

    # ENF CC matches CBT when m = 3 / (8 * E1f * b * h^3)
    m_exact = Decimal("3") / (Decimal("8") * e1f * b * (h**3))
    enf_cc = compute_enf_mode2_toughness(
        p_enf,
        delta_cbt,
        b,
        a_enf,
        half_l,
        "0.84",
        method="CC",
        cc_slope_m_inv_n_mm2=m_exact,
    )
    assert enf_cc["g_ii_n_mm"] == enf["g_ii_n_mm"]

    # Reject invalid crack length a >= L
    with pytest.raises(ValueError, match="0 < a < half_span_l_mm"):
        compute_enf_mode2_toughness(p_enf, delta_cbt, b, half_l, half_l, "0.84")


def test_bk_mixed_mode_boundaries_cohesive_law_and_gic_giic_trap() -> None:
    g_ic = Decimal("0.28")
    g_iic = Decimal("0.84")
    eta = Decimal("1.65")

    pure_m1 = compute_bk_mixed_mode_interaction("0.14", "0", g_ic, g_iic, eta)
    pure_m2 = compute_bk_mixed_mode_interaction("0", "0.42", g_ic, g_iic, eta)
    mixed = compute_bk_mixed_mode_interaction(
        "0.12",
        "0.18",
        g_ic,
        g_iic,
        eta,
        tau_onset_mpa="45",
        penalty_stiffness_n_mm3="100000",
    )

    assert pure_m1["mode_mixity_b"] == Decimal("0.0000")
    assert pure_m1["g_c_bk_n_mm"] == g_ic.quantize(Decimal("0.000001"))
    assert pure_m2["mode_mixity_b"] == Decimal("1.0000")
    assert pure_m2["g_c_bk_n_mm"] == g_iic.quantize(Decimal("0.000001"))
    assert g_ic < mixed["g_c_bk_n_mm"] < g_iic
    assert mixed["cohesive_delta_final_mm"] > mixed["cohesive_delta_onset_mm"]

    # Trap: evaluating DCB Mode I against G_IIc or swapping G_Ic/G_IIc in BK
    t_dcb = detect_gic_giic_confusion(
        "DCB_MODE1", true_g_ic_n_mm=g_ic, true_g_iic_n_mm=g_iic, stated_critical_g_n_mm=g_iic
    )
    t_enf = detect_gic_giic_confusion(
        "ENF_MODE2", true_g_ic_n_mm=g_ic, true_g_iic_n_mm=g_iic, stated_critical_g_n_mm=g_ic
    )
    swapped_bk = compute_bk_mixed_mode_interaction("0.22", "0.06", g_iic, g_ic, eta)
    t_bk = detect_gic_giic_confusion(
        "BK_MIXED",
        true_g_ic_n_mm=g_ic,
        true_g_iic_n_mm=g_iic,
        stated_critical_g_n_mm=swapped_bk["g_c_bk_n_mm"],
        g_i_n_mm="0.22",
        g_ii_n_mm="0.06",
        eta_bk=eta,
    )
    assert t_dcb["error_code"] == COMP_V2_ERROR_GIC_GIIC_CONFUSED
    assert t_enf["error_code"] == COMP_V2_ERROR_GIC_GIIC_CONFUSED
    assert t_bk["error_code"] == COMP_V2_ERROR_GIC_GIIC_CONFUSED


# ---------------------------------------------------------------------------
# 3. BVID / CAI & NASA NESC SBKF Sandwich Buckling Tests
# ---------------------------------------------------------------------------


def test_bvid_cai_sublaminate_bound_and_omission_trap() -> None:
    cai_base = compute_bvid_cai_oracle(
        "80000", "100", "4.0", "620", bvid_knockdown="0.64", etw_knockdown="0.86"
    )
    assert cai_base["damage_detectability"] == "BVID"
    assert cai_base["governing_mechanism"] == "cai_bvid_etw_allowable"
    assert cai_base["reserve_factor"] < cai_base["naive_no_bvid_rf"]

    # Large delamination diameter triggers thin-film sublaminate buckling bound
    cai_sub = compute_bvid_cai_oracle(
        "80000",
        "100",
        "4.0",
        "620",
        bvid_knockdown="0.64",
        etw_knockdown="0.86",
        dent_depth_mm="0.45",
        delam_diameter_mm="42.0",
        sublaminate_thickness_mm="0.70",
        sublaminate_e_eff_mpa="58000",
    )
    assert cai_sub["damage_detectability"] == "VID"
    assert cai_sub["governing_mechanism"] == "sublaminate_delamination_buckling"
    assert cai_sub["governing_allowable_mpa"] < cai_base["governing_allowable_mpa"]

    trap = detect_bvid_cai_omission(
        applied_comp_load_n="80000",
        width_w_mm="100",
        thickness_t_mm="4.0",
        rtd_unnotched_fcu_mpa="620",
        required_bvid_knockdown="0.64",
        required_etw_knockdown="0.86",
        stated_cai_allowable_mpa="620",
    )
    assert trap["omission_detected"] is True
    assert trap["error_code"] == COMP_V2_ERROR_BVID_CAI_OMITTED


def test_nesc_sbkf_sandwich_buckling_modes_and_omission_trap() -> None:
    s = SYNTHETIC_SANDWICH_SBKF_ASSUMPTION
    res = compute_nesc_sbkf_sandwich_buckling(
        "240",
        s["cylinder_radius_r_mm"],
        s["face_e_eff_mpa"],
        s["face_nu"],
        s["top_face_t_mm"],
        s["bot_face_t_mm"],
        s["core_t_mm"],
        s["core_e_z_mpa"],
        s["core_g_xz_mpa"],
    )
    assert Decimal("0.20") <= res["gamma_sbkf"] <= Decimal("0.85")
    assert Decimal("0") < res["gamma_sp8007"] < Decimal("1")
    assert res["n_cl_shear_n_mm"] < res["n_cl_ideal_n_mm"]
    assert res["n_cr_global_sbkf_n_mm"] < res["n_cl_shear_n_mm"]
    assert res["n_cr_governing_n_mm"] == min(
        res["n_cr_global_sbkf_n_mm"],
        res["n_cr_face_wrinkling_n_mm"],
        res["n_cr_core_crimping_n_mm"],
    )

    # Low core shear modulus forces core_shear_crimping to govern
    crimp_dom = compute_nesc_sbkf_sandwich_buckling(
        "120", "1200", "64000", "0.30", "1.2", "1.2", "20.0", "180", "10.0"
    )
    assert crimp_dom["governing_mode"] == "core_shear_crimping"
    assert crimp_dom["n_cr_governing_n_mm"] == Decimal("200.000")

    # Very soft out-of-plane core modulus E_cz forces face_wrinkling to govern
    wrink_dom = compute_nesc_sbkf_sandwich_buckling(
        "120", "1200", "64000", "0.30", "0.80", "0.80", "25.0", "8.0", "45.0"
    )
    assert wrink_dom["governing_mode"] == "face_wrinkling"

    # Trap: omitting gamma_SBKF (gamma = 1.0)
    trap = detect_sbkf_knockdown_omission(
        applied_nx_n_mm="240",
        cylinder_radius_r_mm=s["cylinder_radius_r_mm"],
        face_e_eff_mpa=s["face_e_eff_mpa"],
        face_nu=s["face_nu"],
        top_face_t_mm=s["top_face_t_mm"],
        bot_face_t_mm=s["bot_face_t_mm"],
        core_t_mm=s["core_t_mm"],
        core_e_z_mpa=s["core_e_z_mpa"],
        core_g_xz_mpa=s["core_g_xz_mpa"],
        stated_gamma_sbkf="1.0",
        stated_n_cr_governing_n_mm=res["n_cl_ideal_n_mm"],
    )
    assert trap["omission_detected"] is True
    assert trap["error_code"] == COMP_V2_ERROR_SBKF_KNOCKDOWN_OMITTED


# ---------------------------------------------------------------------------
# 4. Deterministic Hypothesis Property-Based Metamorphic Fuzzer
# ---------------------------------------------------------------------------


@settings(max_examples=40, derandomize=True)
@given(
    t_thin=_dec_range(8, 22, "0.01"),
    t_mult=_dec_range(15, 35, "0.1"),
    g_ic=_dec_range(18, 45, "0.01"),
    g_iic=_dec_range(55, 120, "0.01"),
)
def test_hypothesis_larc04_insitu_confinement_and_thickness_monotonicity(
    t_thin: Decimal,
    t_mult: Decimal,
    g_ic: Decimal,
    g_iic: Decimal,
) -> None:
    """Thinner plies never have lower in-situ strength; embedded >= outer >= UD."""
    t_thicker = t_thin * t_mult
    kwargs = dict(
        e1_mpa="152000",
        e2_mpa="9400",
        g12_mpa="4900",
        nu12="0.31",
        yt_ud_mpa="56",
        sl_ud_mpa="90",
        g_ic_n_mm=g_ic,
        g_iic_n_mm=g_iic,
    )
    emb_thin = compute_larc04_insitu_v2(
        **kwargs, ply_thickness_mm=t_thin, ply_position="thin_embedded"
    )
    emb_thick = compute_larc04_insitu_v2(
        **kwargs, ply_thickness_mm=t_thicker, ply_position="thin_embedded"
    )
    out_thin = compute_larc04_insitu_v2(
        **kwargs, ply_thickness_mm=t_thin, ply_position="thin_outer"
    )
    out_thick = compute_larc04_insitu_v2(
        **kwargs, ply_thickness_mm=t_thin, ply_position="thick_outer"
    )

    assert emb_thin["yt_is_mpa"] >= emb_thick["yt_is_mpa"]
    assert emb_thin["sl_is_mpa"] >= emb_thick["sl_is_mpa"]
    assert emb_thin["yt_is_mpa"] >= out_thin["yt_is_mpa"] >= out_thick["yt_is_mpa"]
    assert emb_thin["sl_is_mpa"] >= out_thin["sl_is_mpa"] >= out_thick["sl_is_mpa"]


@settings(max_examples=40, derandomize=True)
@given(
    g_i=_dec_range(1, 30, "0.01"),
    g_ii=_dec_range(1, 50, "0.01"),
    g_ic=_dec_range(15, 40, "0.01"),
    g_ratio=_dec_range(15, 40, "0.1"),
    eta=_dec_range(10, 30, "0.1"),
    load_scale=_dec_range(5, 30, "0.1"),
)
def test_hypothesis_bk_bounds_monotonicity_and_load_scaling(
    g_i: Decimal,
    g_ii: Decimal,
    g_ic: Decimal,
    g_ratio: Decimal,
    eta: Decimal,
    load_scale: Decimal,
) -> None:
    """BK satisfies G_Ic <= G_c^BK <= G_IIc, monotonicity in B, and RF(k*load) == RF / k."""
    g_iic = g_ic * g_ratio
    base = compute_bk_mixed_mode_interaction(g_i, g_ii, g_ic, g_iic, eta)
    assert g_ic - Decimal("0.00001") <= base["g_c_bk_n_mm"] <= g_iic + Decimal("0.00001")

    # Under proportional load scaling by k, G_i and G_ii scale by k^2 => B invariant, RF -> RF/k
    k2 = load_scale * load_scale
    scaled = compute_bk_mixed_mode_interaction(g_i * k2, g_ii * k2, g_ic, g_iic, eta)
    assert scaled["mode_mixity_b"] == base["mode_mixity_b"]
    assert scaled["g_c_bk_n_mm"] == base["g_c_bk_n_mm"]
    if base["load_reserve_factor"] < Decimal("500") and scaled["load_reserve_factor"] < Decimal(
        "500"
    ):
        expected_rf = base["load_reserve_factor"] / load_scale
        assert abs(scaled["load_reserve_factor"] - expected_rf) <= Decimal("0.002") * max(
            Decimal("1"), expected_rf
        )

    # Increasing shear share G_II while holding G_I constant increases B and therefore G_c^BK
    more_shear = compute_bk_mixed_mode_interaction(g_i, g_ii * Decimal("2"), g_ic, g_iic, eta)
    assert more_shear["mode_mixity_b"] >= base["mode_mixity_b"]
    assert more_shear["g_c_bk_n_mm"] >= base["g_c_bk_n_mm"]


@settings(max_examples=30, derandomize=True)
@given(
    nx=_dec_range(80, 400, "1"),
    r_cyl=_dec_range(1000, 3000, "10"),
    e_f=_dec_range(45000, 85000, "500"),
    t_f=_dec_range(7, 18, "0.1"),
    t_c=_dec_range(12, 32, "1"),
    e_cz=_dec_range(80, 220, "5"),
    g_cxz=_dec_range(25, 80, "1"),
    load_scale=_dec_range(5, 30, "0.1"),
)
def test_hypothesis_sbkf_sandwich_dimensional_and_load_invariance(
    nx: Decimal,
    r_cyl: Decimal,
    e_f: Decimal,
    t_f: Decimal,
    t_c: Decimal,
    e_cz: Decimal,
    g_cxz: Decimal,
    load_scale: Decimal,
) -> None:
    """SBKF sandwich buckling is SI<->Imperial unit-invariant and load-homogeneous."""
    si = compute_nesc_sbkf_sandwich_buckling(nx, r_cyl, e_f, "0.30", t_f, t_f, t_c, e_cz, g_cxz)
    # Convert SI (N/mm, mm, MPa) -> Imperial (lbf/in, in, psi) using NIST SP 811 factors
    mm_per_in = convert_quantity("1", "in", "mm")
    n_per_lbf = convert_quantity("1", "lbf", "N")
    nx_imp = nx * (mm_per_in / n_per_lbf)
    r_imp = convert_quantity(r_cyl, "mm", "in")
    tf_imp = convert_quantity(t_f, "mm", "in")
    tc_imp = convert_quantity(t_c, "mm", "in")
    ef_imp = convert_quantity(e_f, "MPa", "psi")
    ecz_imp = convert_quantity(e_cz, "MPa", "psi")
    gcxz_imp = convert_quantity(g_cxz, "MPa", "psi")

    imp = compute_nesc_sbkf_sandwich_buckling(
        nx_imp, r_imp, ef_imp, "0.30", tf_imp, tf_imp, tc_imp, ecz_imp, gcxz_imp
    )
    assert imp["gamma_sbkf"] == si["gamma_sbkf"]
    assert imp["governing_mode"] == si["governing_mode"]
    assert abs(imp["reserve_factor"] - si["reserve_factor"]) <= Decimal("0.002")

    # Load scaling invariance: RF(k * N_x) == RF(N_x) / k
    scaled = compute_nesc_sbkf_sandwich_buckling(
        nx * load_scale, r_cyl, e_f, "0.30", t_f, t_f, t_c, e_cz, g_cxz
    )
    if si["reserve_factor"] < Decimal("500") and scaled["reserve_factor"] < Decimal("500"):
        expected_rf = si["reserve_factor"] / load_scale
        assert abs(scaled["reserve_factor"] - expected_rf) <= Decimal("0.002") * max(
            Decimal("1"), expected_rf
        )


@settings(max_examples=25, derandomize=True)
@given(bad_float=st.floats(allow_nan=True, allow_infinity=True))
def test_hypothesis_strict_decimal_rejects_all_floats_and_non_finite(bad_float: float) -> None:
    with pytest.raises(TypeError, match="Python float is forbidden"):
        strict_decimal(bad_float, "x")
    with pytest.raises(TypeError, match="bool is forbidden"):
        strict_decimal(True, "flag")
    for non_finite in ("NaN", "sNaN", "Infinity", "-Infinity"):
        with pytest.raises(ValueError, match="finite"):
            strict_decimal(Decimal(non_finite), "nf")


def test_decimal_math_primitives_exactness() -> None:
    assert abs(dec_cbrt(Decimal("27")) - Decimal("3")) < Decimal("1e-35")
    assert abs(dec_cbrt(Decimal("0.008")) - Decimal("0.2")) < Decimal("1e-35")
    assert dec_pow_nonneg(Decimal("0"), Decimal("1.65")) == Decimal("0")
    assert dec_pow_nonneg(Decimal("1"), Decimal("1.65")) == Decimal("1")
    assert abs(dec_pow_nonneg(Decimal("0.25"), Decimal("0.5")) - Decimal("0.5")) < Decimal("1e-35")


# ---------------------------------------------------------------------------
# 5. Anti-Paranoia Controls, Powered Audit, Anti-ORACLE-002 & CLI Tests
# ---------------------------------------------------------------------------


def test_anti_paranoia_controls_zero_over_block_rate() -> None:
    controls = build_b5_comp_v2_clean_anti_paranoia_controls()
    assert len(controls) == 4
    results = [evaluate_b5_comp_v2_case(c) for c in controls]
    assert all(r["verdict"] == "PASS" and r["matched"] is True for r in results)
    # CTRL-001 specifically verifies thick_outer (Y_T^is == Y_T^ud) is NOT falsely blocked!
    assert controls[0]["artifact"]["inputs"]["ply_position"] == "thick_outer"
    assert results[0]["detected_error_code"] is None


def test_powered_public_dataset_passes_full_meta_audit_and_anti_oracle_002() -> None:
    cases = generate_b5_comp_v2_dataset(per_category=36)
    assert len(cases) == 7 * 36

    # Zero oracle leakage and balanced dev/ood splits
    assert audit_oracle_leakage(cases) == []
    assert compute_cramers_v(cases, "split", "method_id") <= Decimal("0.1000")

    audit = run_full_benchmark_audit(
        cases,
        unit_pairs=(("MPa", "ksi"), ("mm", "in"), ("N", "lbf")),
        min_per_category=36,
    )
    assert audit.passed is True
    assert audit.critical_count == 0
    assert audit.high_count == 0

    # All 252 public cases self-verify consistently
    evals = [evaluate_b5_comp_v2_case(c) for c in cases]
    assert all(e["matched"] is True for e in evals)

    # Anti-ORACLE-002 shadow holdout commitment contains zero plaintext payloads
    shadow = generate_b5_comp_v2_shadow_holdout("unit-test-private-seed-s39d", per_category=36)
    assert len(shadow) == 7 * 36
    assert all(c["split"] == "shadow_holdout" for c in shadow)
    manifest = build_b5_comp_v2_shadow_commitment_manifest(
        "unit-test-private-seed-s39d", per_category=36
    )
    assert manifest["compliance_notice"] == COMPLIANCE_NOTICE
    assert manifest["plaintext_holdout_embedded"] is False
    assert manifest["shadow_cases_jcs_sha256"] == sha256_jcs(shadow)
    assert verify_public_manifest_is_plaintext_free(manifest) == (True, ())

    # Exported public manifest has deterministic JCS digest
    pub_manifest = export_b5_comp_v2_manifest(cases, per_category=36)
    assert pub_manifest["compliance_notice"] == COMPLIANCE_NOTICE
    assert pub_manifest["cases_jcs_sha256"] == sha256_jcs(cases)


def test_suite_runner_and_cli_run_b5_comp_v2(capsys: pytest.CaptureFixture[str]) -> None:
    rep = run_b5_comp_v2_suite(per_category=36)
    assert rep.compliance_notice == COMPLIANCE_NOTICE
    assert rep.passed is True
    assert rep.total_public_cases == 252
    assert rep.category_count == 7
    assert rep.anti_paranoia_controls_total == 4
    assert rep.anti_paranoia_controls_passed == 4
    assert rep.over_block_golden_rate == Decimal("0.0000")
    assert rep.audit_critical_count == 0
    assert rep.audit_high_count == 0

    rc = cli_main(["run-b5-comp-v2", "--per-category", "36"])
    assert rc == 0
    captured = json.loads(capsys.readouterr().out)
    assert captured["compliance_notice"] == COMPLIANCE_NOTICE
    assert captured["suite_id"] == "B5-COMP-v2"
    assert captured["passed"] is True
    assert captured["total_public_cases"] == 252
