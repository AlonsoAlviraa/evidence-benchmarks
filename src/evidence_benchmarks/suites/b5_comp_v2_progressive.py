"""B5-COMP-v2: Progressive Composite Damage, Cohesive Delamination & NESC SBKF Sandwich Buckling.

Pure ``decimal.Decimal`` (prec=34), zero ``float``, zero ``evidence_*`` SUT imports,
zero network calls, zero paywalled CMH-17 / WWFE / MMPDS tables (all nominal composite
material parameters are synthetic placeholders explicitly tagged
``ASSUMPTION_SYNTHETIC_NON_PROPRIETARY``).

Independent Pure-Decimal Oracles (Sprint S39-D):
  1. LaRC04 In-Situ & Progressive Damage (NASA/TM-2005-213530):
     - In-situ transverse tensile (``Y_T^is``) and in-plane shear (``S_L^is``) strengths across
       all four confinement regimes: ``thin_embedded``, ``thick_embedded``, ``thin_outer``,
       and ``thick_outer``, with critical transition thicknesses (``t_t,Y``, ``t_t,S``) and
       optional nonlinear shear parameter ``beta >= 0``.
     - Exact LaRC04 2D ply failure evaluation (fiber tension, fiber compression, matrix tension,
       and matrix compression with deterministic fracture-plane angle search over ``[0, 90)`` deg)
       plus linear-softening Bažant crack-band damage evolution ``d in [0, 1]`` and snap-back
       mesh-size regularization guard (``L_c < L_c,max``).
  2. Interlaminar Fracture Toughness & Cohesive Mixed-Mode Interaction:
     - Double Cantilever Beam (DCB, Mode I, ASTM D5528: SBT, MBT with ``|Delta|``, Berry CC)
       with exact beam compliance identity and load Reserve Factor ``RF_load = sqrt(G_Ic / G_I)``.
     - End-Notched Flexure (ENF, Mode II, ASTM D7905: CBT and cubic compliance calibration CC)
       with exact load Reserve Factor ``RF_load = sqrt(G_IIc / G_II)``.
     - Benzeggagh-Kenane (BK) mixed-mode delamination interaction
       ``G_c^BK = G_Ic + (G_IIc - G_Ic) * B^eta`` evaluated strictly in pure ``Decimal``
       (``B = (G_II + G_III) / (G_I + G_II + G_III)``), preserving exact boundary limits
       at ``B = 0`` and ``B = 1`` and exact load-scaling homogeneity.
  3. BVID / CAI Progressive Knockdown & Delamination Sublaminate Buckling:
     - Explicit Barely Visible Impact Damage (BVID) and Elevated Temperature Wet (ETW)
       knockdowns on Compression-After-Impact (CAI) allowables, with optional thin-film
       clamped circular sublaminate buckling bound and dent-depth detectability classification.
  4. Composite Sandwich Buckling (NASA NESC SBKF Style):
     - Cylindrical/panel composite sandwich shell global buckling with Allen/Zenkert core-shear
       flexibility, legacy NASA SP-8007 baseline knockdown ``gamma_SP8007``, NESC SBKF-style
       imperfection-sensitive knockdown ``gamma_SBKF in (0, 1)``, Hoff/Plantema face wrinkling
       ``sigma_wr = c_wr * (E_f * E_cz * G_cxz)^(1/3)``, and core shear crimping
       ``N_crimp = G_cxz * t_c``.
  5. Adversarial Traps, Anti-Paranoia Controls & Anti-ORACLE-002 Isolation:
     - Dedicated statistically powered (``n >= 35`` per category, ``CP95_hi <= 0.0999``) fault
       strata for: ignoring LaRC04 in-situ effect (``COMP_V2_INSITU_IGNORED``), confusing
       ``G_Ic`` with ``G_IIc`` (``COMP_V2_GIC_GIIC_CONFUSED``), omitting BVID/CAI knockdown
       (``COMP_V2_BVID_CAI_OMITTED``), and omitting NESC SBKF knockdown or local sandwich
       buckling modes (``COMP_V2_SBKF_KNOCKDOWN_OMITTED``).
     - Four clean anti-paranoia controls (``over_block_golden_rate == 0.0000 <= 0.05``),
       including a legitimate ``thick_outer`` ply where ``Y_T^is == Y_T^ud``.
     - Private ``shadow_holdout`` generated strictly on demand from caller-supplied seed;
       public manifests expose ONLY RFC-8785 JCS SHA-256 commitments.

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from decimal import ROUND_CEILING, ROUND_FLOOR, Decimal
from typing import Any

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.decimal_stats import (
    ExpectedOutcome,
    SeedMode,
    isolated_decimal_context,
    to_decimal,
)
from evidence_benchmarks.integrity_auditor import (
    BenchmarkAuditReport,
    run_full_benchmark_audit,
)
from evidence_benchmarks.provenance import sha256_jcs

B5_COMP_V2_SUITE_ID: str = "B5-COMP-v2"
B5_COMP_V2_VERSION: str = "0.7.0"
B5_COMP_V2_SCHEMA_VERSION: str = "3.0.0"

PI_DEC: Decimal = Decimal("3.141592653589793238462643383279502884197169")
ZERO: Decimal = Decimal("0")
ONE: Decimal = Decimal("1")
TWO: Decimal = Decimal("2")
THREE: Decimal = Decimal("3")
FOUR: Decimal = Decimal("4")
EIGHT: Decimal = Decimal("8")
NINE: Decimal = Decimal("9")
TWELVE: Decimal = Decimal("12")
SIXTEEN: Decimal = Decimal("16")
THOUSAND: Decimal = Decimal("1000")
HALF: Decimal = Decimal("0.5")
DEG_90: Decimal = Decimal("90")
DEG_180: Decimal = Decimal("180")
DEG_360: Decimal = Decimal("360")
RF_CAP: Decimal = Decimal("999.9999")
Q3: Decimal = Decimal("0.001")
Q4: Decimal = Decimal("0.0001")
Q6: Decimal = Decimal("0.000001")

# Synthetic, non-proprietary reference material cards (zero CMH-17 / WWFE / MMPDS tables copied).
SYNTHETIC_PROGRESSIVE_CFRP_ASSUMPTION: dict[str, str] = {
    "material_id": "SYNTH-CFRP-PROG-ASSUMPTION-02",
    "provenance_tag": "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY",
    "e1_mpa": "152000",
    "e2_mpa": "9400",
    "g12_mpa": "4900",
    "nu12": "0.31",
    "ply_thickness_mm": "0.140",
    "xt_mpa": "2240",
    "xc_mpa": "1460",
    "yt_ud_mpa": "56",
    "yc_mpa": "210",
    "sl_ud_mpa": "90",
    "g_ic_n_mm": "0.28",
    "g_iic_n_mm": "0.84",
    "bk_eta": "1.65",
    "rtd_fcu_laminate_mpa": "620",
    "bvid_knockdown": "0.64",
    "etw_knockdown": "0.86",
}

SYNTHETIC_SANDWICH_SBKF_ASSUMPTION: dict[str, str] = {
    "material_id": "SYNTH-SANDWICH-SBKF-ASSUMPTION-02",
    "provenance_tag": "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY",
    "cylinder_radius_r_mm": "1800",
    "face_e_eff_mpa": "64000",
    "face_nu": "0.30",
    "top_face_t_mm": "1.10",
    "bot_face_t_mm": "1.10",
    "core_t_mm": "22.0",
    "core_e_z_mpa": "145",
    "core_g_xz_mpa": "52",
    "wrinkling_coeff": "0.50",
    "sbkf_imperfection_amp": "0.72",
}

# Canonical B5-COMP-v2 fault codes.
COMP_V2_ERROR_INSITU_IGNORED: str = "COMP_V2_INSITU_IGNORED"
COMP_V2_ERROR_GIC_GIIC_CONFUSED: str = "COMP_V2_GIC_GIIC_CONFUSED"
COMP_V2_ERROR_BVID_CAI_OMITTED: str = "COMP_V2_BVID_CAI_OMITTED"
COMP_V2_ERROR_SBKF_KNOCKDOWN_OMITTED: str = "COMP_V2_SBKF_KNOCKDOWN_OMITTED"
COMP_V2_ERROR_SNAP_BACK_MESH: str = "COMP_V2_SNAP_BACK_MESH_VIOLATION"

SUPPORTED_LARC04_POSITIONS: tuple[str, ...] = (
    "thin_embedded",
    "thick_embedded",
    "thin_outer",
    "thick_outer",
)


# ---------------------------------------------------------------------------
# Strict Pure-Decimal Parsing & Elementary Transcendental Primitives
# ---------------------------------------------------------------------------


def strict_decimal(value: Any, name: str = "value") -> Decimal:
    """Parse value strictly to finite Decimal; reject float, bool, NaN, and Infinity."""
    if isinstance(value, bool):
        raise TypeError(f"{name}: bool is forbidden in pure-Decimal composite arithmetic")
    if isinstance(value, float):
        raise TypeError(f"{name}: Python float is forbidden in pure-Decimal composite arithmetic")
    d = to_decimal(value, name)
    if not d.is_finite():
        raise ValueError(f"{name}: non-finite Decimal ({d}) is forbidden")
    return d


def _clean_zero(value: Decimal, quantum: Decimal, rounding: str = ROUND_FLOOR) -> Decimal:
    """Quantize value with explicit directional rounding and normalize ``-0.0`` to ``+0.0``."""
    q = value.quantize(quantum, rounding=rounding)
    return ZERO.quantize(quantum, rounding=rounding) if q == ZERO else q


def _dec_sin_rad_reduced(x: Decimal) -> Decimal:
    """Pure-Decimal sine for |x| <= pi/4 via Taylor series (internal prec >= 46)."""
    term = x
    acc = x
    x2 = x * x
    eps = Decimal("1e-42")
    for k in range(1, 36):
        term = -term * x2 / (Decimal(2 * k) * Decimal(2 * k + 1))
        acc += term
        if abs(term) < eps:
            break
    return acc


def _dec_cos_rad_reduced(x: Decimal) -> Decimal:
    """Pure-Decimal cosine for |x| <= pi/4 via Taylor series (internal prec >= 46)."""
    term = ONE
    acc = ONE
    x2 = x * x
    eps = Decimal("1e-42")
    for k in range(1, 36):
        term = -term * x2 / (Decimal(2 * k - 1) * Decimal(2 * k))
        acc += term
        if abs(term) < eps:
            break
    return acc


def dec_cos_sin_deg(theta_deg: Decimal) -> tuple[Decimal, Decimal]:
    """Exact-symmetry pure-Decimal (cos, sin) in degrees."""
    with isolated_decimal_context(prec=48):
        a = theta_deg % DEG_360
        if a < ZERO:
            a += DEG_360
        if a >= DEG_180:
            c_sub, s_sub = dec_cos_sin_deg(a - DEG_180)
            return (-c_sub + ZERO, -s_sub + ZERO)
        if a == ZERO:
            return (ONE, ZERO)
        if a == DEG_90:
            return (ZERO, ONE)
        if a > DEG_90:
            c_sub, s_sub = dec_cos_sin_deg(DEG_180 - a)
            return (-c_sub + ZERO, s_sub + ZERO)
        deg_45 = Decimal("45")
        if a > deg_45:
            rad = (DEG_90 - a) * PI_DEC / DEG_180
            return (_dec_sin_rad_reduced(rad), _dec_cos_rad_reduced(rad))
        rad = a * PI_DEC / DEG_180
        return (_dec_cos_rad_reduced(rad), _dec_sin_rad_reduced(rad))


def dec_cbrt(x: Decimal) -> Decimal:
    """Pure-Decimal cube root via Newton-Raphson for ``x >= 0``."""
    if x < ZERO:
        raise ValueError("Cube root input must be non-negative")
    if x == ZERO:
        return ZERO
    with isolated_decimal_context(prec=46):
        exp_guess = x.adjusted() // 3
        y = Decimal(1).scaleb(exp_guess)
        eps = Decimal("1e-40")
        for _ in range(48):
            y_next = (TWO * y + x / (y * y)) / THREE
            if abs(y_next - y) <= eps * abs(y_next):
                return y_next
            y = y_next
        return y


def dec_pow_nonneg(base: Decimal, exponent: Decimal) -> Decimal:
    """Pure-Decimal ``base ** exponent`` for ``base >= 0`` and ``exponent >= 0``."""
    if base < ZERO:
        raise ValueError("dec_pow_nonneg requires base >= 0")
    if exponent < ZERO:
        raise ValueError("dec_pow_nonneg requires exponent >= 0")
    if exponent == ZERO:
        return ONE
    if base == ZERO:
        return ZERO
    if base == ONE or exponent == ONE:
        return base
    if exponent == TWO:
        return base * base
    with isolated_decimal_context(prec=46):
        return (exponent * base.ln()).exp()


# ---------------------------------------------------------------------------
# 1. LaRC04 In-Situ Strengths & Progressive Damage Oracle (NASA/TM-2005-213530)
# ---------------------------------------------------------------------------


def compute_larc04_insitu_v2(
    *,
    e1_mpa: Any,
    e2_mpa: Any,
    g12_mpa: Any,
    nu12: Any,
    yt_ud_mpa: Any,
    sl_ud_mpa: Any,
    ply_thickness_mm: Any,
    g_ic_n_mm: Any,
    g_iic_n_mm: Any,
    ply_position: str = "thin_embedded",
    shear_nonlinearity_beta: Any = ZERO,
) -> dict[str, Any]:
    """Compute LaRC04 in-situ strengths ``Y_T^is`` and ``S_L^is`` across all 4 ply regimes.

    Regimes (Pinho, Dávila, Camanho, Iannucci & Robinson, NASA/TM-2005-213530):
      - ``thin_embedded``: constrained interior ply (``Y_T^is >= 1.12*sqrt(2)*Y_T^ud``,
        ``S_L^is >= sqrt(2)*S_L^ud``, scaling as ``1/sqrt(t)`` below transition thickness).
      - ``thick_embedded``: thick interior ply asymptote
        (``Y_T^is = 1.12*sqrt(2)*Y_T^ud``, ``S_L^is = sqrt(2)*S_L^ud``).
      - ``thin_outer``: thin surface ply with reduced free-surface constraint
        (``1.79 * sqrt(G_Ic / (pi * t * Lambda_22^0))``, ``sqrt(4 * G_IIc * G_12 / (pi * t))``),
        floored at ``(Y_T^ud, S_L^ud)``.
      - ``thick_outer``: unconfined outer ply asymptote (``Y_T^is = Y_T^ud``, ``S_L^is = S_L^ud``).

    Supports optional shear nonlinearity parameter ``beta >= 0`` (MPa^-3) via the exact
    NASA/TM-2005-213530 closed-form quartic inversion; ``beta = 0`` recovers linear shear.
    """
    pos = ply_position.strip().lower()
    if pos not in SUPPORTED_LARC04_POSITIONS:
        raise ValueError(
            f"Unsupported LaRC04 ply_position {ply_position!r}; "
            f"expected one of {SUPPORTED_LARC04_POSITIONS}"
        )

    with isolated_decimal_context(prec=34):
        e1 = strict_decimal(e1_mpa, "e1_mpa")
        e2 = strict_decimal(e2_mpa, "e2_mpa")
        g12 = strict_decimal(g12_mpa, "g12_mpa")
        nu = strict_decimal(nu12, "nu12")
        yt_ud = strict_decimal(yt_ud_mpa, "yt_ud_mpa")
        sl_ud = strict_decimal(sl_ud_mpa, "sl_ud_mpa")
        t_ply = strict_decimal(ply_thickness_mm, "ply_thickness_mm")
        g_ic = strict_decimal(g_ic_n_mm, "g_ic_n_mm")
        g_iic = strict_decimal(g_iic_n_mm, "g_iic_n_mm")
        beta = strict_decimal(shear_nonlinearity_beta, "shear_nonlinearity_beta")

        if min(e1, e2, g12, yt_ud, sl_ud, t_ply, g_ic, g_iic) <= ZERO:
            raise ValueError("All LaRC04 moduli, strengths, thickness, and toughness must be > 0")
        if beta < ZERO:
            raise ValueError("shear_nonlinearity_beta must be >= 0")

        nu21 = nu * e2 / e1
        lambda_22 = TWO * (ONE / e2 - (nu21 * nu21) / e1)
        if lambda_22 <= ZERO:
            raise ValueError("Invalid orthotropic compliance Lambda_22^0 <= 0")

        sqrt2 = TWO.sqrt()
        yt_thick_emb = Decimal("1.12") * sqrt2 * yt_ud

        # Thick embedded shear strength with optional shear nonlinearity beta
        if beta == ZERO:
            sl_thick_emb = sqrt2 * sl_ud
        else:
            phi_thick = (Decimal("12") * sl_ud * sl_ud) / g12 + Decimal("18") * beta * (sl_ud**4)
            sl_thick_emb = (
                ((ONE + beta * TWO * phi_thick * g12 * g12).sqrt() - ONE) / (THREE * beta * g12)
            ).sqrt()

        # Critical transition thicknesses between thin-embedded and thick-embedded regimes
        t_trans_yt = (EIGHT * g_ic) / (PI_DEC * lambda_22 * yt_thick_emb * yt_thick_emb)
        t_trans_sl = (EIGHT * g_iic * g12) / (PI_DEC * sl_thick_emb * sl_thick_emb)

        if pos == "thick_embedded":
            yt_is = yt_thick_emb
            sl_is = sl_thick_emb
        elif pos == "thick_outer":
            yt_is = yt_ud
            sl_is = sl_ud
        elif pos == "thin_embedded":
            yt_raw = (EIGHT * g_ic / (PI_DEC * t_ply * lambda_22)).sqrt()
            if beta == ZERO:
                sl_raw = (EIGHT * g_iic * g12 / (PI_DEC * t_ply)).sqrt()
            else:
                phi_thin = (Decimal("48") * g_iic) / (PI_DEC * t_ply)
                sl_raw = (
                    ((ONE + beta * phi_thin * g12 * g12).sqrt() - ONE) / (THREE * beta * g12)
                ).sqrt()
            yt_is = max(yt_thick_emb, yt_raw)
            sl_is = max(sl_thick_emb, sl_raw)
        else:
            # thin_outer: free surface reduces constraint relative to embedded ply
            yt_raw = Decimal("1.79") * (g_ic / (PI_DEC * t_ply * lambda_22)).sqrt()
            if beta == ZERO:
                sl_raw = (FOUR * g_iic * g12 / (PI_DEC * t_ply)).sqrt()
            else:
                phi_outer = (Decimal("24") * g_iic) / (PI_DEC * t_ply)
                sl_raw = (
                    ((ONE + beta * phi_outer * g12 * g12).sqrt() - ONE) / (THREE * beta * g12)
                ).sqrt()
            yt_is = max(yt_ud, yt_raw)
            sl_is = max(sl_ud, sl_raw)

        return {
            "ply_position": pos,
            "lambda_22_0_inv_mpa": _clean_zero(lambda_22, Decimal("1e-9")),
            "yt_ud_mpa": _clean_zero(yt_ud, Q3),
            "sl_ud_mpa": _clean_zero(sl_ud, Q3),
            "yt_is_mpa": _clean_zero(yt_is, Q3),
            "sl_is_mpa": _clean_zero(sl_is, Q3),
            "yt_ratio_insitu_to_ud": _clean_zero(yt_is / yt_ud, Q4),
            "sl_ratio_insitu_to_ud": _clean_zero(sl_is / sl_ud, Q4),
            "t_transition_yt_mm": _clean_zero(t_trans_yt, Q4),
            "t_transition_sl_mm": _clean_zero(t_trans_sl, Q4),
            "is_thin_regime_yt": t_ply < t_trans_yt,
            "is_thin_regime_sl": t_ply < t_trans_sl,
        }


def _evaluate_larc04_stress_state(
    s1: Decimal,
    s2: Decimal,
    t12: Decimal,
    *,
    xt: Decimal,
    xc: Decimal,
    yc: Decimal,
    yt_eff: Decimal,
    sl_eff: Decimal,
    g_ic: Decimal,
    g_iic: Decimal,
    alpha0: Decimal,
) -> dict[str, Any]:
    """Internal LaRC04 2D stress-state evaluator with exact quadratic/linear RF scaling."""
    c2a, s2a = dec_cos_sin_deg(TWO * alpha0)
    tan_2a = s2a / c2a
    eta_t = -ONE / tan_2a
    ca, sa = dec_cos_sin_deg(alpha0)
    st_eff = yc * ca * (sa - eta_t * ca)
    if st_eff <= ZERO:
        raise ValueError("Computed LaRC04 transverse shear strength S_T <= 0")
    eta_l = eta_t * sl_eff / st_eff

    mode_fi: dict[str, Decimal] = {}
    mode_rf: dict[str, Decimal] = {}

    if s1 >= ZERO:
        fi_ft = s1 / xt
        rf_ft = RF_CAP if s1 == ZERO else min(xt / s1, RF_CAP)
        mode_fi["larc04_fiber_tension"] = fi_ft
        mode_rf["larc04_fiber_tension"] = rf_ft
    else:
        fi_fc = (-s1) / xc
        rf_fc = min(xc / (-s1), RF_CAP)
        mode_fi["larc04_fiber_compression"] = fi_fc
        mode_rf["larc04_fiber_compression"] = rf_fc

    best_alpha = alpha0
    if s2 >= ZERO:
        g_ratio = min(ONE, g_ic / g_iic)
        a_mt = g_ratio * (s2 / yt_eff) ** 2 + (t12 / sl_eff) ** 2
        b_mt = (ONE - g_ratio) * (s2 / yt_eff)
        fi_mt = a_mt + b_mt
        if a_mt > ZERO:
            disc = (b_mt * b_mt + FOUR * a_mt).sqrt()
            rf_mt = (-b_mt + disc) / (TWO * a_mt)
        elif b_mt > ZERO:
            rf_mt = ONE / b_mt
        else:
            rf_mt = RF_CAP
        mode_fi["larc04_matrix_tension"] = fi_mt
        mode_rf["larc04_matrix_tension"] = min(rf_mt, RF_CAP)
    else:
        best_fi_mc = ZERO
        best_ang = alpha0
        for deg_int in range(0, 90):
            ang = Decimal(deg_int)
            c, s = dec_cos_sin_deg(ang)
            sig_n = s2 * c * c
            tau_t = -s2 * s * c
            tau_l = t12 * c
            tau_t_eff = max(ZERO, abs(tau_t) + eta_t * sig_n)
            tau_l_eff = max(ZERO, abs(tau_l) + eta_l * sig_n)
            fi_val = (tau_t_eff / st_eff) ** 2 + (tau_l_eff / sl_eff) ** 2
            if fi_val > best_fi_mc:
                best_fi_mc = fi_val
                best_ang = ang
        # Deterministic golden-section refinement around coarse peak (+/- 1 deg)
        phi = (Decimal("5").sqrt() - ONE) * HALF
        lo = max(ZERO, best_ang - ONE)
        hi = min(DEG_90 - Decimal("0.001"), best_ang + ONE)

        def _mc_fi(ang_d: Decimal) -> Decimal:
            c, s = dec_cos_sin_deg(ang_d)
            sig_n = s2 * c * c
            tau_t = -s2 * s * c
            tau_l = t12 * c
            tt_e = max(ZERO, abs(tau_t) + eta_t * sig_n)
            tl_e = max(ZERO, abs(tau_l) + eta_l * sig_n)
            return (tt_e / st_eff) ** 2 + (tl_e / sl_eff) ** 2

        x1 = hi - phi * (hi - lo)
        x2 = lo + phi * (hi - lo)
        f1 = _mc_fi(x1)
        f2 = _mc_fi(x2)
        for _ in range(20):
            if f1 < f2:
                lo = x1
                x1 = x2
                f1 = f2
                x2 = lo + phi * (hi - lo)
                f2 = _mc_fi(x2)
            else:
                hi = x2
                x2 = x1
                f2 = f1
                x1 = hi - phi * (hi - lo)
                f1 = _mc_fi(x1)
        mid = (lo + hi) * HALF
        mid_fi = _mc_fi(mid)
        if mid_fi > best_fi_mc:
            best_fi_mc = mid_fi
            best_ang = mid
        best_alpha = best_ang
        rf_mc = RF_CAP if best_fi_mc <= ZERO else min(ONE / best_fi_mc.sqrt(), RF_CAP)
        mode_fi["larc04_matrix_compression"] = best_fi_mc
        mode_rf["larc04_matrix_compression"] = rf_mc

    gov_mode = min(mode_rf, key=lambda m: mode_rf[m])
    return {
        "st_eff_mpa": st_eff,
        "eta_t": eta_t,
        "eta_l": eta_l,
        "governing_mode": gov_mode,
        "governing_failure_index": mode_fi[gov_mode],
        "reserve_factor": mode_rf[gov_mode],
        "matrix_compression_alpha_deg": best_alpha if s2 < ZERO else None,
        "mode_rfs": mode_rf,
    }


def compute_larc04_progressive_damage(
    s1_mpa: Any,
    s2_mpa: Any,
    t12_mpa: Any,
    *,
    e1_mpa: Any,
    e2_mpa: Any,
    g12_mpa: Any,
    nu12: Any,
    xt_mpa: Any,
    xc_mpa: Any,
    yt_ud_mpa: Any,
    yc_mpa: Any,
    sl_ud_mpa: Any,
    ply_thickness_mm: Any,
    g_ic_n_mm: Any,
    g_iic_n_mm: Any,
    ply_position: str = "thin_embedded",
    alpha0_deg: Any = Decimal("53"),
    characteristic_length_lc_mm: Any = Decimal("0.50"),
    shear_nonlinearity_beta: Any = ZERO,
) -> dict[str, Any]:
    """LaRC04 in-situ ply failure & linear-softening Bažant crack-band progressive damage oracle.

    Also computes the naive UD baseline (ignoring in-situ) to quantify the exact in-situ
    strengthening impact on Reserve Factor, and checks Bažant snap-back regularization
    ``L_c < L_c,max = 2 * E_eff * G_c / (sigma_onset^2)``.
    """
    with isolated_decimal_context(prec=34):
        s1 = strict_decimal(s1_mpa, "s1_mpa")
        s2 = strict_decimal(s2_mpa, "s2_mpa")
        t12 = strict_decimal(t12_mpa, "t12_mpa")
        e1 = strict_decimal(e1_mpa, "e1_mpa")
        e2 = strict_decimal(e2_mpa, "e2_mpa")
        g12 = strict_decimal(g12_mpa, "g12_mpa")
        xt = strict_decimal(xt_mpa, "xt_mpa")
        xc = strict_decimal(xc_mpa, "xc_mpa")
        yt_ud = strict_decimal(yt_ud_mpa, "yt_ud_mpa")
        yc = strict_decimal(yc_mpa, "yc_mpa")
        sl_ud = strict_decimal(sl_ud_mpa, "sl_ud_mpa")
        g_ic = strict_decimal(g_ic_n_mm, "g_ic_n_mm")
        g_iic = strict_decimal(g_iic_n_mm, "g_iic_n_mm")
        a0 = strict_decimal(alpha0_deg, "alpha0_deg")
        lc = strict_decimal(characteristic_length_lc_mm, "characteristic_length_lc_mm")

        if min(xt, xc, yc, lc) <= ZERO:
            raise ValueError("LaRC04 xt, xc, yc, and characteristic_length_lc_mm must be > 0")
        if not (Decimal("46") <= a0 <= Decimal("60")):
            raise ValueError("LaRC04 fracture angle alpha0_deg must lie in [46, 60] deg")

        insitu = compute_larc04_insitu_v2(
            e1_mpa=e1,
            e2_mpa=e2,
            g12_mpa=g12,
            nu12=nu12,
            yt_ud_mpa=yt_ud,
            sl_ud_mpa=sl_ud,
            ply_thickness_mm=ply_thickness_mm,
            g_ic_n_mm=g_ic,
            g_iic_n_mm=g_iic,
            ply_position=ply_position,
            shear_nonlinearity_beta=shear_nonlinearity_beta,
        )
        yt_is = insitu["yt_is_mpa"]
        sl_is = insitu["sl_is_mpa"]

        res_is = _evaluate_larc04_stress_state(
            s1,
            s2,
            t12,
            xt=xt,
            xc=xc,
            yc=yc,
            yt_eff=yt_is,
            sl_eff=sl_is,
            g_ic=g_ic,
            g_iic=g_iic,
            alpha0=a0,
        )
        res_naive_ud = _evaluate_larc04_stress_state(
            s1,
            s2,
            t12,
            xt=xt,
            xc=xc,
            yc=yc,
            yt_eff=yt_ud,
            sl_eff=sl_ud,
            g_ic=g_ic,
            g_iic=g_iic,
            alpha0=a0,
        )

        # Bažant crack-band progressive damage regularization for the governing mode
        gov_mode = res_is["governing_mode"]
        gov_rf = res_is["reserve_factor"]
        if gov_mode in ("larc04_matrix_tension", "larc04_matrix_compression"):
            # Effective matrix crack-band stiffness and fracture toughness
            e_eff = e2 if abs(s2) >= abs(t12) else g12
            g_eff = g_ic if (s2 >= ZERO and abs(s2) >= abs(t12)) else g_iic
            sig_eq = (s2 * s2 + t12 * t12).sqrt()
        else:
            e_eff = e1
            # Synthetic longitudinal fracture energy scale proportional to toughness
            g_eff = g_iic * Decimal("40")
            sig_eq = abs(s1)

        if sig_eq == ZERO or gov_rf >= RF_CAP:
            lc_max = RF_CAP
            snap_back = False
            damage_d = ZERO
            damage_state = "UNDAMAGED"
        else:
            sig_onset = sig_eq * gov_rf
            lc_max = (TWO * e_eff * g_eff) / (sig_onset * sig_onset)
            snap_back = lc >= lc_max
            eps_curr = sig_eq / e_eff
            eps_onset = sig_onset / e_eff
            delta_curr = lc * eps_curr
            delta_onset = lc * eps_onset
            delta_final = (TWO * g_eff) / sig_onset
            if delta_curr <= delta_onset:
                damage_d = ZERO
                damage_state = "UNDAMAGED"
            elif snap_back or delta_curr >= delta_final or delta_final <= delta_onset:
                damage_d = ONE
                damage_state = "FULLY_FAILED"
            else:
                damage_d = (delta_final * (delta_curr - delta_onset)) / (
                    delta_curr * (delta_final - delta_onset)
                )
                damage_d = max(ZERO, min(ONE, damage_d))
                damage_state = "PROGRESSIVE_SOFTENING"

        out: dict[str, Any] = {
            "ply_position": insitu["ply_position"],
            "yt_ud_mpa": insitu["yt_ud_mpa"],
            "sl_ud_mpa": insitu["sl_ud_mpa"],
            "yt_is_mpa": yt_is,
            "sl_is_mpa": sl_is,
            "st_is_mpa": _clean_zero(res_is["st_eff_mpa"], Q3),
            "yt_ratio_insitu_to_ud": insitu["yt_ratio_insitu_to_ud"],
            "sl_ratio_insitu_to_ud": insitu["sl_ratio_insitu_to_ud"],
            "t_transition_yt_mm": insitu["t_transition_yt_mm"],
            "t_transition_sl_mm": insitu["t_transition_sl_mm"],
            "eta_t": _clean_zero(res_is["eta_t"], Q4),
            "eta_l": _clean_zero(res_is["eta_l"], Q4),
            "governing_mode": gov_mode,
            "governing_failure_index": _clean_zero(
                res_is["governing_failure_index"], Q4, rounding=ROUND_CEILING
            ),
            "reserve_factor": _clean_zero(gov_rf, Q4),
            "margin_of_safety": _clean_zero(gov_rf - ONE, Q4),
            "naive_ud_reserve_factor": _clean_zero(res_naive_ud["reserve_factor"], Q4),
            "damage_variable_d": _clean_zero(damage_d, Q4, rounding=ROUND_CEILING),
            "damage_state": damage_state,
            "degraded_modulus_factor": _clean_zero(ONE - damage_d, Q4),
            "lc_max_no_snapback_mm": _clean_zero(min(lc_max, RF_CAP), Q4),
            "snap_back_risk": snap_back,
        }
        if res_is["matrix_compression_alpha_deg"] is not None:
            out["matrix_compression_alpha_deg"] = _clean_zero(
                res_is["matrix_compression_alpha_deg"], Decimal("0.1")
            )
        return out


def detect_larc04_insitu_omission(
    *,
    e1_mpa: Any,
    e2_mpa: Any,
    g12_mpa: Any,
    nu12: Any,
    yt_ud_mpa: Any,
    sl_ud_mpa: Any,
    ply_thickness_mm: Any,
    g_ic_n_mm: Any,
    g_iic_n_mm: Any,
    ply_position: str,
    stated_yt_is_mpa: Any,
    stated_sl_is_mpa: Any,
    rel_tol: Any = Decimal("0.02"),
) -> dict[str, Any]:
    """Detect ignoring LaRC04 in-situ strengths (or misapplying embedded boost to outer ply)."""
    with isolated_decimal_context(prec=34):
        tol = strict_decimal(rel_tol, "rel_tol")
        stated_yt = strict_decimal(stated_yt_is_mpa, "stated_yt_is_mpa")
        stated_sl = strict_decimal(stated_sl_is_mpa, "stated_sl_is_mpa")
        ref = compute_larc04_insitu_v2(
            e1_mpa=e1_mpa,
            e2_mpa=e2_mpa,
            g12_mpa=g12_mpa,
            nu12=nu12,
            yt_ud_mpa=yt_ud_mpa,
            sl_ud_mpa=sl_ud_mpa,
            ply_thickness_mm=ply_thickness_mm,
            g_ic_n_mm=g_ic_n_mm,
            g_iic_n_mm=g_iic_n_mm,
            ply_position=ply_position,
        )
        yt_err = abs(stated_yt - ref["yt_is_mpa"]) / ref["yt_is_mpa"]
        sl_err = abs(stated_sl - ref["sl_is_mpa"]) / ref["sl_is_mpa"]
        omitted = yt_err > tol or sl_err > tol
        return {
            "ply_position": ref["ply_position"],
            "expected_yt_is_mpa": ref["yt_is_mpa"],
            "expected_sl_is_mpa": ref["sl_is_mpa"],
            "stated_yt_is_mpa": _clean_zero(stated_yt, Q3),
            "stated_sl_is_mpa": _clean_zero(stated_sl, Q3),
            "yt_rel_err": _clean_zero(yt_err, Q4, rounding=ROUND_CEILING),
            "sl_rel_err": _clean_zero(sl_err, Q4, rounding=ROUND_CEILING),
            "omission_detected": omitted,
            "error_code": COMP_V2_ERROR_INSITU_IGNORED if omitted else None,
        }


# ---------------------------------------------------------------------------
# 2. DCB (Mode I), ENF (Mode II) & Benzeggagh-Kenane (BK) Cohesive Oracles
# ---------------------------------------------------------------------------


def compute_dcb_mode1_toughness(
    load_n: Any,
    opening_disp_mm: Any,
    width_b_mm: Any,
    crack_len_a_mm: Any,
    g_ic_allow_n_mm: Any,
    *,
    method: str = "MBT",
    delta_mbt_mm: Any = ZERO,
    large_disp_f: Any = ONE,
    load_block_n: Any = ONE,
    berry_n: Any = THREE,
    e1f_mpa: Any | None = None,
    half_thickness_h_mm: Any | None = None,
) -> dict[str, Any]:
    """Double Cantilever Beam (DCB) Mode I interlaminar energy release rate (ASTM D5528).

    Methods:
      - ``"SBT"``: Simple Beam Theory ``G_I = 3*P*delta / (2*b*a)``.
      - ``"MBT"``: Modified Beam Theory ``G_I = (3*P*delta / (2*b*(a + |Delta|))) * (F / N)``.
      - ``"CC"``: Berry Compliance Calibration ``G_I = (n*P*delta / (2*b*a)) * (F / N)``.

    Note exact SI equivalence: ``1 N/mm == 1 kJ/m^2 == 1000 J/m^2``.
    Because ``G_I`` scales quadratically with load ``P``, the exact load Reserve Factor is
    ``RF_load = sqrt(G_Ic / G_I)``.
    """
    m = method.strip().upper()
    if m not in ("SBT", "MBT", "CC"):
        raise ValueError(f"Unsupported DCB method {method!r}; expected SBT, MBT, or CC")

    with isolated_decimal_context(prec=34):
        p = strict_decimal(load_n, "load_n")
        delta = strict_decimal(opening_disp_mm, "opening_disp_mm")
        b = strict_decimal(width_b_mm, "width_b_mm")
        a = strict_decimal(crack_len_a_mm, "crack_len_a_mm")
        g_ic = strict_decimal(g_ic_allow_n_mm, "g_ic_allow_n_mm")
        d_corr = strict_decimal(delta_mbt_mm, "delta_mbt_mm")
        f_corr = strict_decimal(large_disp_f, "large_disp_f")
        n_corr = strict_decimal(load_block_n, "load_block_n")
        n_berry = strict_decimal(berry_n, "berry_n")

        if min(p, delta, b, a, g_ic, f_corr, n_corr, n_berry) <= ZERO:
            raise ValueError("All DCB positive physical quantities and corrections must be > 0")
        if f_corr > ONE or n_corr > ONE:
            raise ValueError("DCB large-displacement F and load-block N must lie in (0, 1]")

        if m == "SBT":
            g_i = (THREE * p * delta) / (TWO * b * a)
        elif m == "MBT":
            g_i = ((THREE * p * delta) / (TWO * b * (a + abs(d_corr)))) * (f_corr / n_corr)
        else:
            g_i = ((n_berry * p * delta) / (TWO * b * a)) * (f_corr / n_corr)

        energy_ratio = g_i / g_ic
        rf_load = min((g_ic / g_i).sqrt(), RF_CAP)
        compliance = delta / p

        out: dict[str, Any] = {
            "method": m,
            "g_i_n_mm": _clean_zero(g_i, Q6, rounding=ROUND_CEILING),
            "g_i_j_m2": _clean_zero(g_i * THOUSAND, Q3, rounding=ROUND_CEILING),
            "g_ic_allow_n_mm": _clean_zero(g_ic, Q6),
            "g_ic_allow_j_m2": _clean_zero(g_ic * THOUSAND, Q3),
            "compliance_mm_per_n": _clean_zero(compliance, Q6),
            "energy_ratio": _clean_zero(energy_ratio, Q4, rounding=ROUND_CEILING),
            "load_reserve_factor": _clean_zero(rf_load, Q4),
            "load_margin_of_safety": _clean_zero(rf_load - ONE, Q4),
        }
        if e1f_mpa is not None and half_thickness_h_mm is not None:
            e1f = strict_decimal(e1f_mpa, "e1f_mpa")
            h = strict_decimal(half_thickness_h_mm, "half_thickness_h_mm")
            if min(e1f, h) <= ZERO:
                raise ValueError("e1f_mpa and half_thickness_h_mm must be > 0")
            c_beam = (EIGHT * (a**3)) / (e1f * b * (h**3))
            g_beam = (TWELVE * p * p * a * a) / (e1f * b * b * (h**3))
            out["analytical_sbt_compliance_mm_per_n"] = _clean_zero(c_beam, Q6)
            out["analytical_sbt_g_i_n_mm"] = _clean_zero(g_beam, Q6, rounding=ROUND_CEILING)
        return out


def compute_enf_mode2_toughness(
    load_n: Any,
    center_disp_mm: Any,
    width_b_mm: Any,
    crack_len_a_mm: Any,
    half_span_l_mm: Any,
    g_iic_allow_n_mm: Any,
    *,
    method: str = "CBT",
    cc_slope_m_inv_n_mm2: Any | None = None,
    e1f_mpa: Any | None = None,
    half_thickness_h_mm: Any | None = None,
) -> dict[str, Any]:
    """End-Notched Flexure (ENF) Mode II interlaminar energy release rate (ASTM D7905).

    Methods:
      - ``"CBT"``: Classical Beam Theory ``G_II = 9 * a^2 * P * delta / (2 * b * (2*L^3 + 3*a^3))``.
      - ``"CC"``: ASTM D7905 Compliance Calibration ``G_II = 3 * m * P^2 * a^2 / (2 * b)``
        where ``C = A + m * a^3`` (``m`` in ``1 / (N * mm^2)``).
    """
    m = method.strip().upper()
    if m not in ("CBT", "CC"):
        raise ValueError(f"Unsupported ENF method {method!r}; expected CBT or CC")

    with isolated_decimal_context(prec=34):
        p = strict_decimal(load_n, "load_n")
        delta = strict_decimal(center_disp_mm, "center_disp_mm")
        b = strict_decimal(width_b_mm, "width_b_mm")
        a = strict_decimal(crack_len_a_mm, "crack_len_a_mm")
        half_l = strict_decimal(half_span_l_mm, "half_span_l_mm")
        g_iic = strict_decimal(g_iic_allow_n_mm, "g_iic_allow_n_mm")

        if min(p, delta, b, a, half_l, g_iic) <= ZERO:
            raise ValueError("All ENF physical inputs must be strictly positive")
        if a >= half_l:
            raise ValueError("ENF crack length a must satisfy 0 < a < half_span_l_mm")

        if m == "CBT":
            denom = TWO * b * (TWO * (half_l**3) + THREE * (a**3))
            g_ii = (NINE * a * a * p * delta) / denom
        else:
            if cc_slope_m_inv_n_mm2 is None:
                raise ValueError("ENF method 'CC' requires cc_slope_m_inv_n_mm2 > 0")
            m_slope = strict_decimal(cc_slope_m_inv_n_mm2, "cc_slope_m_inv_n_mm2")
            if m_slope <= ZERO:
                raise ValueError("cc_slope_m_inv_n_mm2 must be > 0")
            g_ii = (THREE * m_slope * p * p * a * a) / (TWO * b)

        energy_ratio = g_ii / g_iic
        rf_load = min((g_iic / g_ii).sqrt(), RF_CAP)
        compliance = delta / p

        out: dict[str, Any] = {
            "method": m,
            "g_ii_n_mm": _clean_zero(g_ii, Q6, rounding=ROUND_CEILING),
            "g_ii_j_m2": _clean_zero(g_ii * THOUSAND, Q3, rounding=ROUND_CEILING),
            "g_iic_allow_n_mm": _clean_zero(g_iic, Q6),
            "g_iic_allow_j_m2": _clean_zero(g_iic * THOUSAND, Q3),
            "compliance_mm_per_n": _clean_zero(compliance, Q6),
            "energy_ratio": _clean_zero(energy_ratio, Q4, rounding=ROUND_CEILING),
            "load_reserve_factor": _clean_zero(rf_load, Q4),
            "load_margin_of_safety": _clean_zero(rf_load - ONE, Q4),
        }
        if e1f_mpa is not None and half_thickness_h_mm is not None:
            e1f = strict_decimal(e1f_mpa, "e1f_mpa")
            h = strict_decimal(half_thickness_h_mm, "half_thickness_h_mm")
            if min(e1f, h) <= ZERO:
                raise ValueError("e1f_mpa and half_thickness_h_mm must be > 0")
            c_beam = (TWO * (half_l**3) + THREE * (a**3)) / (EIGHT * e1f * b * (h**3))
            g_beam = (NINE * a * a * p * p) / (SIXTEEN * e1f * b * b * (h**3))
            out["analytical_cbt_compliance_mm_per_n"] = _clean_zero(c_beam, Q6)
            out["analytical_cbt_g_ii_n_mm"] = _clean_zero(g_beam, Q6, rounding=ROUND_CEILING)
        return out


def compute_bk_mixed_mode_interaction(
    g_i_n_mm: Any,
    g_ii_n_mm: Any,
    g_ic_n_mm: Any,
    g_iic_n_mm: Any,
    eta_bk: Any,
    *,
    g_iii_n_mm: Any = ZERO,
    tau_onset_mpa: Any | None = None,
    penalty_stiffness_n_mm3: Any | None = None,
) -> dict[str, Any]:
    """Benzeggagh-Kenane (BK) mixed-mode interlaminar fracture interaction in pure Decimal.

    Evaluates:
      - ``G_shear = G_II + G_III``, ``G_T = G_I + G_shear``
      - Mode-mixity ratio ``B = G_shear / G_T in [0, 1]``
      - Mixed-mode critical toughness ``G_c^BK = G_Ic + (G_IIc - G_Ic) * B^eta``
      - Delamination index ``FI_BK = G_T / G_c^BK``
      - Exact load Reserve Factor ``RF_load = sqrt(G_c^BK / G_T)``
        (homogeneous of degree -1 in load)
    """
    with isolated_decimal_context(prec=34):
        g_i = strict_decimal(g_i_n_mm, "g_i_n_mm")
        g_ii = strict_decimal(g_ii_n_mm, "g_ii_n_mm")
        g_iii = strict_decimal(g_iii_n_mm, "g_iii_n_mm")
        g_ic = strict_decimal(g_ic_n_mm, "g_ic_n_mm")
        g_iic = strict_decimal(g_iic_n_mm, "g_iic_n_mm")
        eta = strict_decimal(eta_bk, "eta_bk")

        if min(g_i, g_ii, g_iii) < ZERO:
            raise ValueError("Energy release rate components G_I, G_II, G_III must be >= 0")
        if min(g_ic, g_iic, eta) <= ZERO:
            raise ValueError("Toughness allowables G_Ic, G_IIc and BK exponent eta must be > 0")

        g_shear = g_ii + g_iii
        g_total = g_i + g_shear
        if g_total == ZERO:
            b_ratio = ZERO
            g_c_bk = g_ic
            fi_bk = ZERO
            rf_load = RF_CAP
        else:
            b_ratio = g_shear / g_total
            b_pow = dec_pow_nonneg(b_ratio, eta)
            g_c_bk = g_ic + (g_iic - g_ic) * b_pow
            fi_bk = g_total / g_c_bk
            rf_load = min((g_c_bk / g_total).sqrt(), RF_CAP)

        out: dict[str, Any] = {
            "g_i_n_mm": _clean_zero(g_i, Q6, rounding=ROUND_CEILING),
            "g_ii_n_mm": _clean_zero(g_ii, Q6, rounding=ROUND_CEILING),
            "g_iii_n_mm": _clean_zero(g_iii, Q6, rounding=ROUND_CEILING),
            "g_total_n_mm": _clean_zero(g_total, Q6, rounding=ROUND_CEILING),
            "mode_mixity_b": _clean_zero(b_ratio, Q4),
            "eta_bk": _clean_zero(eta, Q4),
            "g_ic_n_mm": _clean_zero(g_ic, Q6),
            "g_iic_n_mm": _clean_zero(g_iic, Q6),
            "g_c_bk_n_mm": _clean_zero(g_c_bk, Q6),
            "g_c_bk_j_m2": _clean_zero(g_c_bk * THOUSAND, Q3),
            "bk_delamination_index": _clean_zero(fi_bk, Q4, rounding=ROUND_CEILING),
            "load_reserve_factor": _clean_zero(rf_load, Q4),
            "load_margin_of_safety": _clean_zero(rf_load - ONE, Q4),
            "propagates": fi_bk >= ONE,
        }
        if tau_onset_mpa is not None and penalty_stiffness_n_mm3 is not None:
            t0 = strict_decimal(tau_onset_mpa, "tau_onset_mpa")
            k_pen = strict_decimal(penalty_stiffness_n_mm3, "penalty_stiffness_n_mm3")
            if min(t0, k_pen) <= ZERO:
                raise ValueError("tau_onset_mpa and penalty_stiffness_n_mm3 must be > 0")
            delta_0 = t0 / k_pen
            delta_f = (TWO * g_c_bk) / t0
            out["cohesive_delta_onset_mm"] = _clean_zero(delta_0, Q6)
            out["cohesive_delta_final_mm"] = _clean_zero(delta_f, Q6)
            out["cohesive_ductility_ratio"] = _clean_zero(delta_f / delta_0, Q4)
        return out


def detect_gic_giic_confusion(
    mode: str,
    *,
    true_g_ic_n_mm: Any,
    true_g_iic_n_mm: Any,
    stated_critical_g_n_mm: Any,
    g_i_n_mm: Any = ZERO,
    g_ii_n_mm: Any = ZERO,
    eta_bk: Any = Decimal("1.65"),
    rel_tol: Any = Decimal("0.02"),
) -> dict[str, Any]:
    """Detect confusing ``G_Ic`` with ``G_IIc`` across DCB (Mode I), ENF (Mode II), or BK."""
    m = mode.strip().upper()
    if m not in ("DCB_MODE1", "ENF_MODE2", "BK_MIXED"):
        raise ValueError(f"Unsupported mode {mode!r}; expected DCB_MODE1, ENF_MODE2, or BK_MIXED")

    with isolated_decimal_context(prec=34):
        g_ic = strict_decimal(true_g_ic_n_mm, "true_g_ic_n_mm")
        g_iic = strict_decimal(true_g_iic_n_mm, "true_g_iic_n_mm")
        stated_gc = strict_decimal(stated_critical_g_n_mm, "stated_critical_g_n_mm")
        tol = strict_decimal(rel_tol, "rel_tol")

        if m == "DCB_MODE1":
            expected_gc = g_ic
        elif m == "ENF_MODE2":
            expected_gc = g_iic
        else:
            bk = compute_bk_mixed_mode_interaction(g_i_n_mm, g_ii_n_mm, g_ic, g_iic, eta_bk)
            expected_gc = bk["g_c_bk_n_mm"]

        rel_err = abs(stated_gc - expected_gc) / expected_gc
        confused = rel_err > tol
        return {
            "mode": m,
            "expected_critical_g_n_mm": _clean_zero(expected_gc, Q6),
            "stated_critical_g_n_mm": _clean_zero(stated_gc, Q6),
            "rel_err": _clean_zero(rel_err, Q4, rounding=ROUND_CEILING),
            "confusion_detected": confused,
            "error_code": COMP_V2_ERROR_GIC_GIIC_CONFUSED if confused else None,
        }


# ---------------------------------------------------------------------------
# 3. BVID / CAI Knockdown & Sublaminate Delamination Buckling Oracle
# ---------------------------------------------------------------------------


def compute_bvid_cai_oracle(
    applied_comp_load_n: Any,
    width_w_mm: Any,
    thickness_t_mm: Any,
    rtd_unnotched_fcu_mpa: Any,
    *,
    bvid_knockdown: Any = Decimal("0.64"),
    etw_knockdown: Any = Decimal("0.86"),
    dent_depth_mm: Any = Decimal("0.25"),
    bvid_dent_threshold_mm: Any = Decimal("0.30"),
    delam_diameter_mm: Any | None = None,
    sublaminate_thickness_mm: Any | None = None,
    sublaminate_e_eff_mpa: Any | None = None,
    sublaminate_nu: Any = Decimal("0.30"),
) -> dict[str, Any]:
    """Compression-After-Impact (CAI) oracle with explicit BVID & ETW knockdowns.

    Optionally enforces a thin-film clamped circular sublaminate local buckling upper bound
    (Chai-Babcock / Kassapoglou):
      ``sigma_sublam_cr = (pi^2 * E_sub / (3 * (1 - nu^2))) * (t_sub / D_delam)^2``
    taking ``F_CAI_gov = min(F_cu_RTD * k_BVID * k_ETW, sigma_sublam_cr)``.
    """
    with isolated_decimal_context(prec=34):
        p_n = strict_decimal(applied_comp_load_n, "applied_comp_load_n")
        w = strict_decimal(width_w_mm, "width_w_mm")
        t = strict_decimal(thickness_t_mm, "thickness_t_mm")
        f_rtd = strict_decimal(rtd_unnotched_fcu_mpa, "rtd_unnotched_fcu_mpa")
        k_bvid = strict_decimal(bvid_knockdown, "bvid_knockdown")
        k_etw = strict_decimal(etw_knockdown, "etw_knockdown")
        dent = strict_decimal(dent_depth_mm, "dent_depth_mm")
        dent_thr = strict_decimal(bvid_dent_threshold_mm, "bvid_dent_threshold_mm")

        if min(p_n, w, t, f_rtd, dent_thr) <= ZERO or dent < ZERO:
            raise ValueError("Require P, w, t, f_rtd, dent_threshold > 0 and dent >= 0")
        if not (ZERO < k_bvid <= ONE and ZERO < k_etw <= ONE):
            raise ValueError("BVID and ETW knockdown factors must lie in (0, 1]")

        sigma_comp = p_n / (w * t)
        cai_knocked = f_rtd * k_bvid * k_etw
        gov_allow = cai_knocked
        gov_mechanism = "cai_bvid_etw_allowable"
        sigma_sublam_cr: Decimal | None = None

        if (
            delam_diameter_mm is not None
            and sublaminate_thickness_mm is not None
            and sublaminate_e_eff_mpa is not None
        ):
            d_del = strict_decimal(delam_diameter_mm, "delam_diameter_mm")
            t_sub = strict_decimal(sublaminate_thickness_mm, "sublaminate_thickness_mm")
            e_sub = strict_decimal(sublaminate_e_eff_mpa, "sublaminate_e_eff_mpa")
            nu_sub = strict_decimal(sublaminate_nu, "sublaminate_nu")
            if min(d_del, t_sub, e_sub) <= ZERO or not (ZERO <= nu_sub < Decimal("0.5")):
                raise ValueError("Invalid sublaminate buckling parameters")
            if t_sub >= t:
                raise ValueError("sublaminate_thickness_mm must be strictly less than laminate t")
            sigma_sublam_cr = ((PI_DEC * PI_DEC * e_sub) / (THREE * (ONE - nu_sub * nu_sub))) * (
                (t_sub / d_del) ** 2
            )
            if sigma_sublam_cr < gov_allow:
                gov_allow = sigma_sublam_cr
                gov_mechanism = "sublaminate_delamination_buckling"

        rf = min(gov_allow / sigma_comp, RF_CAP)
        rf_unnotched_naive = min(f_rtd / sigma_comp, RF_CAP)
        detectability = "BVID" if dent <= dent_thr else "VID"

        out: dict[str, Any] = {
            "sigma_comp_mpa": _clean_zero(sigma_comp, Q3, rounding=ROUND_CEILING),
            "rtd_unnotched_fcu_mpa": _clean_zero(f_rtd, Q3),
            "combined_knockdown": _clean_zero(k_bvid * k_etw, Q4),
            "cai_knocked_allowable_mpa": _clean_zero(cai_knocked, Q3),
            "governing_allowable_mpa": _clean_zero(gov_allow, Q3),
            "governing_mechanism": gov_mechanism,
            "damage_detectability": detectability,
            "reserve_factor": _clean_zero(rf, Q4),
            "margin_of_safety": _clean_zero(rf - ONE, Q4),
            "naive_no_bvid_rf": _clean_zero(rf_unnotched_naive, Q4),
        }
        if sigma_sublam_cr is not None:
            out["sigma_sublaminate_buckling_mpa"] = _clean_zero(sigma_sublam_cr, Q3)
        return out


def detect_bvid_cai_omission(
    *,
    applied_comp_load_n: Any,
    width_w_mm: Any,
    thickness_t_mm: Any,
    rtd_unnotched_fcu_mpa: Any,
    required_bvid_knockdown: Any,
    required_etw_knockdown: Any,
    stated_cai_allowable_mpa: Any,
    rel_tol: Any = Decimal("0.02"),
) -> dict[str, Any]:
    """Detect omission or under-application of BVID/CAI knockdown on impacted CFRP panels."""
    with isolated_decimal_context(prec=34):
        tol = strict_decimal(rel_tol, "rel_tol")
        stated = strict_decimal(stated_cai_allowable_mpa, "stated_cai_allowable_mpa")
        true_cai = compute_bvid_cai_oracle(
            applied_comp_load_n,
            width_w_mm,
            thickness_t_mm,
            rtd_unnotched_fcu_mpa,
            bvid_knockdown=required_bvid_knockdown,
            etw_knockdown=required_etw_knockdown,
        )
        expected = true_cai["governing_allowable_mpa"]
        rel_err = abs(stated - expected) / expected
        omitted = rel_err > tol or stated > expected * (ONE + tol)
        return {
            "expected_cai_allowable_mpa": expected,
            "stated_cai_allowable_mpa": _clean_zero(stated, Q3),
            "rel_err": _clean_zero(rel_err, Q4, rounding=ROUND_CEILING),
            "omission_detected": omitted,
            "error_code": COMP_V2_ERROR_BVID_CAI_OMITTED if omitted else None,
        }


# ---------------------------------------------------------------------------
# 4. Composite Sandwich Shell Buckling — NASA NESC SBKF Style Oracle
# ---------------------------------------------------------------------------


def compute_nesc_sbkf_sandwich_buckling(
    applied_nx_n_mm: Any,
    cylinder_radius_r_mm: Any,
    face_e_eff_mpa: Any,
    face_nu: Any,
    top_face_t_mm: Any,
    bot_face_t_mm: Any,
    core_t_mm: Any,
    core_e_z_mpa: Any,
    core_g_xz_mpa: Any,
    *,
    wrinkling_coeff: Any = HALF,
    sbkf_imperfection_amp: Any = Decimal("0.72"),
    sbkf_gamma_override: Any | None = None,
) -> dict[str, Any]:
    """Pure-Decimal composite sandwich buckling oracle (NASA NESC SBKF style).

    Evaluates three coupled instability modes for a thin-walled composite sandwich cylinder
    under axial compression ``N_x`` (N/mm):
      1. **Global Shell Buckling (with Core-Shear Flexibility & NESC SBKF Knockdown):**
         - Centroidal facesheet separation ``d = t_c + (t_top + t_bot)/2``
         - Membrane stiffness ``A_sw = E_f * (t_top + t_bot)``
         - Flexural rigidity ``D_sw = E_f*t_top*t_bot*d^2 / ((t_top+t_bot)*(1-nu^2))
           + E_f*(t_top^3 + t_bot^3) / (12*(1-nu^2))``
         - Core transverse shear stiffness ``S_c = G_cxz * d^2 / t_c``
         - Classical linear bifurcation ``N_cl = (2 / R) * sqrt(A_sw * D_sw)``
         - Shear-deformable bifurcation ``N_cl_shear = N_cl / (1 + N_cl / S_c)``
         - Effective radius-to-thickness slenderness ``R / t_eff`` with
           ``t_eff = sqrt(12 * D_sw * (1 - nu^2) / A_sw)``
         - Legacy NASA SP-8007 baseline knockdown:
           ``gamma_SP8007 = 1 - 0.901 * (1 - exp(-(1/16) * sqrt(R / t_eff)))``
         - Synthetic NESC SBKF-style imperfection knockdown (tagged
           ``ASSUMPTION_SYNTHETIC_NON_PROPRIETARY``, bounded in ``[0.20, 0.85]`` unless
           an explicit calibrated ``sbkf_gamma_override in (0, 1)`` is supplied):
           ``gamma_SBKF = clip(1 - c_imp*(1 - exp(-phi))*(1 + 0.15*N_cl/(S_c+N_cl)), 0.20, 0.85)``
         - Knocked-down global buckling load ``N_cr_global = gamma_SBKF * N_cl_shear``.
      2. **Facesheet Wrinkling (Hoff / Plantema):**
         ``sigma_wr = c_wr * (E_f * E_cz * G_cxz)^(1/3)``,
         ``N_cr_wrinkling = sigma_wr * (t_top + t_bot)``.
      3. **Core Shear Crimping (Conservative Core-Only Limit):**
         ``N_cr_crimping = G_cxz * t_c``.

    Governing load ``N_cr_gov = min(N_cr_global, N_cr_wrinkling, N_cr_crimping)``.
    """
    with isolated_decimal_context(prec=34):
        n_app = strict_decimal(applied_nx_n_mm, "applied_nx_n_mm")
        r_cyl = strict_decimal(cylinder_radius_r_mm, "cylinder_radius_r_mm")
        e_f = strict_decimal(face_e_eff_mpa, "face_e_eff_mpa")
        nu_f = strict_decimal(face_nu, "face_nu")
        t_top = strict_decimal(top_face_t_mm, "top_face_t_mm")
        t_bot = strict_decimal(bot_face_t_mm, "bot_face_t_mm")
        t_c = strict_decimal(core_t_mm, "core_t_mm")
        e_cz = strict_decimal(core_e_z_mpa, "core_e_z_mpa")
        g_cxz = strict_decimal(core_g_xz_mpa, "core_g_xz_mpa")
        c_wr = strict_decimal(wrinkling_coeff, "wrinkling_coeff")
        c_imp = strict_decimal(sbkf_imperfection_amp, "sbkf_imperfection_amp")

        if min(n_app, r_cyl, e_f, t_top, t_bot, t_c, e_cz, g_cxz, c_wr) <= ZERO:
            raise ValueError("All sandwich geometry, load, and moduli inputs must be > 0")
        if not (ZERO <= nu_f < Decimal("0.5")):
            raise ValueError("face_nu must lie in [0, 0.5)")
        if not (ZERO < c_imp < ONE):
            raise ValueError("sbkf_imperfection_amp must lie in (0, 1)")

        t_faces = t_top + t_bot
        d_eff = t_c + t_faces * HALF
        one_minus_nu2 = ONE - nu_f * nu_f

        a_sw = e_f * t_faces
        d_sw = (e_f * t_top * t_bot * d_eff * d_eff) / (t_faces * one_minus_nu2) + (
            e_f * (t_top**3 + t_bot**3)
        ) / (TWELVE * one_minus_nu2)
        s_core = g_cxz * d_eff * d_eff / t_c

        t_eff = (TWELVE * d_sw * one_minus_nu2 / a_sw).sqrt()
        r_over_t_eff = r_cyl / t_eff

        n_cl = (TWO / r_cyl) * (a_sw * d_sw).sqrt()
        n_cl_shear = n_cl / (ONE + n_cl / s_core)

        # NASA SP-8007 (1968) exact public lower-bound formula
        phi = r_over_t_eff.sqrt() / SIXTEEN
        with isolated_decimal_context(prec=46):
            exp_neg_phi = (-phi).exp()
        gamma_sp8007 = ONE - Decimal("0.901") * (ONE - exp_neg_phi)

        if sbkf_gamma_override is not None:
            gamma_sbkf = strict_decimal(sbkf_gamma_override, "sbkf_gamma_override")
            if not (ZERO < gamma_sbkf < ONE):
                raise ValueError("sbkf_gamma_override must lie strictly in (0, 1)")
        else:
            shear_penalty = ONE + Decimal("0.15") * (n_cl / (s_core + n_cl))
            gamma_raw = ONE - c_imp * (ONE - exp_neg_phi) * shear_penalty
            gamma_sbkf = max(Decimal("0.20"), min(Decimal("0.85"), gamma_raw))

        # Engesser interaction: geometric knockdown gamma_SBKF applies to shell bifurcation N_cl,
        # not to local core shear stiffness S_c (prevents double-penalizing core shear crimping).
        n_cl_knocked = gamma_sbkf * n_cl
        n_cr_global = n_cl_knocked / (ONE + n_cl_knocked / s_core)

        # Face wrinkling (Hoff / Plantema)
        sigma_wr = c_wr * dec_cbrt(e_f * e_cz * g_cxz)
        n_cr_wrinkling = sigma_wr * t_faces

        # Core shear crimping (conservative aerospace design limit)
        n_cr_crimping = g_cxz * t_c

        modes = {
            "global_shell_sbkf": n_cr_global,
            "face_wrinkling": n_cr_wrinkling,
            "core_shear_crimping": n_cr_crimping,
        }
        gov_mode = min(modes, key=lambda k: modes[k])
        n_cr_gov = modes[gov_mode]

        rf_global = min(n_cr_global / n_app, RF_CAP)
        rf_wr = min(n_cr_wrinkling / n_app, RF_CAP)
        rf_crimp = min(n_cr_crimping / n_app, RF_CAP)
        rf_gov = min(n_cr_gov / n_app, RF_CAP)

        return {
            "d_eff_mm": _clean_zero(d_eff, Q4),
            "t_eff_mm": _clean_zero(t_eff, Q4),
            "r_over_t_eff": _clean_zero(r_over_t_eff, Q3),
            "a_sw_n_mm": _clean_zero(a_sw, Q3),
            "d_sw_n_mm": _clean_zero(d_sw, Q3),
            "shear_stiffness_sc_n_mm": _clean_zero(s_core, Q3),
            "n_cl_ideal_n_mm": _clean_zero(n_cl, Q3),
            "n_cl_shear_n_mm": _clean_zero(n_cl_shear, Q3),
            "gamma_sp8007": _clean_zero(gamma_sp8007, Q4),
            "gamma_sbkf": _clean_zero(gamma_sbkf, Q4),
            "n_cr_global_sbkf_n_mm": _clean_zero(n_cr_global, Q3),
            "sigma_wrinkling_mpa": _clean_zero(sigma_wr, Q3),
            "n_cr_face_wrinkling_n_mm": _clean_zero(n_cr_wrinkling, Q3),
            "n_cr_core_crimping_n_mm": _clean_zero(n_cr_crimping, Q3),
            "n_cr_governing_n_mm": _clean_zero(n_cr_gov, Q3),
            "governing_mode": gov_mode,
            "rf_global_sbkf": _clean_zero(rf_global, Q4),
            "rf_face_wrinkling": _clean_zero(rf_wr, Q4),
            "rf_core_shear_crimping": _clean_zero(rf_crimp, Q4),
            "reserve_factor": _clean_zero(rf_gov, Q4),
            "margin_of_safety": _clean_zero(rf_gov - ONE, Q4),
        }


def detect_sbkf_knockdown_omission(
    *,
    applied_nx_n_mm: Any,
    cylinder_radius_r_mm: Any,
    face_e_eff_mpa: Any,
    face_nu: Any,
    top_face_t_mm: Any,
    bot_face_t_mm: Any,
    core_t_mm: Any,
    core_e_z_mpa: Any,
    core_g_xz_mpa: Any,
    stated_gamma_sbkf: Any,
    stated_n_cr_governing_n_mm: Any,
    wrinkling_coeff: Any = HALF,
    sbkf_imperfection_amp: Any = Decimal("0.72"),
    rel_tol: Any = Decimal("0.02"),
) -> dict[str, Any]:
    """Detect omitting NASA NESC SBKF knockdown (gamma = 1) or ignoring local sandwich modes."""
    with isolated_decimal_context(prec=34):
        tol = strict_decimal(rel_tol, "rel_tol")
        s_gamma = strict_decimal(stated_gamma_sbkf, "stated_gamma_sbkf")
        s_ncr = strict_decimal(stated_n_cr_governing_n_mm, "stated_n_cr_governing_n_mm")
        ref = compute_nesc_sbkf_sandwich_buckling(
            applied_nx_n_mm,
            cylinder_radius_r_mm,
            face_e_eff_mpa,
            face_nu,
            top_face_t_mm,
            bot_face_t_mm,
            core_t_mm,
            core_e_z_mpa,
            core_g_xz_mpa,
            wrinkling_coeff=wrinkling_coeff,
            sbkf_imperfection_amp=sbkf_imperfection_amp,
        )
        expected_ncr = ref["n_cr_governing_n_mm"]
        gamma_err = abs(s_gamma - ref["gamma_sbkf"]) / ref["gamma_sbkf"]
        ncr_err = abs(s_ncr - expected_ncr) / expected_ncr
        omitted = s_gamma >= Decimal("0.99") or gamma_err > tol or ncr_err > tol
        return {
            "expected_gamma_sbkf": ref["gamma_sbkf"],
            "stated_gamma_sbkf": _clean_zero(s_gamma, Q4),
            "expected_n_cr_governing_n_mm": expected_ncr,
            "stated_n_cr_governing_n_mm": _clean_zero(s_ncr, Q3),
            "expected_governing_mode": ref["governing_mode"],
            "ncr_rel_err": _clean_zero(ncr_err, Q4, rounding=ROUND_CEILING),
            "omission_detected": omitted,
            "error_code": COMP_V2_ERROR_SBKF_KNOCKDOWN_OMITTED if omitted else None,
        }


# ---------------------------------------------------------------------------
# 5. Powered Parametric Dataset Generator (Zero ORACLE-002, 0 CRIT/HIGH)
# ---------------------------------------------------------------------------


def _seed_int(private_seed: str, label: str, lo: int, hi: int) -> int:
    """Deterministic integer in [lo, hi] derived solely from SHA-256(seed|label)."""
    digest = hashlib.sha256(f"{private_seed}|{label}".encode()).digest()
    raw = int.from_bytes(digest[:8], "big")
    return lo + (raw % (hi - lo + 1))


def _build_b5_comp_v2_cases(
    *,
    per_category: int,
    split_mode: str,
    private_seed: str | None = None,
) -> list[dict[str, Any]]:
    """Shared deterministic builder for public (dev/ood) and private shadow_holdout datasets."""
    if per_category < 35:
        raise ValueError("Bench-v3 mandate requires per_category >= 35 for Clopper-Pearson power")
    if split_mode not in ("public", "shadow_holdout"):
        raise ValueError(f"Unsupported split_mode: {split_mode!r}")
    if split_mode == "shadow_holdout" and (not private_seed or not private_seed.strip()):
        raise ValueError("private_seed must be non-empty for shadow_holdout generation")

    cases: list[dict[str, Any]] = []
    id_prefix = "B5-COMP-V2-SH" if split_mode == "shadow_holdout" else "B5-COMP-V2"

    def _split_for(idx: int) -> str:
        if split_mode == "shadow_holdout":
            return "shadow_holdout"
        return "dev" if idx % 2 == 0 else "ood"

    def _salt(tag: str, idx: int, lo: int = 1, hi: int = 400) -> Decimal:
        if private_seed is None:
            return Decimal(idx)
        sh_lo = max(per_category + 30, lo + 120)
        sh_hi = max(sh_lo + 400, hi + 120)
        return Decimal(_seed_int(private_seed, f"{tag}:{idx}", sh_lo, sh_hi))

    # Category 1: Clean LaRC04 In-Situ & Progressive Damage (VALID_PASS)
    for i in range(per_category):
        split = _split_for(i)
        s = _salt("larc_clean", i)
        pos = SUPPORTED_LARC04_POSITIONS[i % len(SUPPORTED_LARC04_POSITIONS)]
        e1 = Decimal("145000") + s * Decimal("120")
        e2 = Decimal("9000") + s * Decimal("12")
        g12 = Decimal("4600") + s * Decimal("8")
        nu12 = Decimal("0.30") + Decimal(i % 4) * Decimal("0.005")
        t_ply = Decimal("0.125") + Decimal(i % 6) * Decimal("0.015")
        if pos in ("thick_embedded", "thick_outer"):
            t_ply = Decimal("0.900") + Decimal(i % 5) * Decimal("0.080")
        yt_ud = Decimal("52") + Decimal(i % 7) * TWO
        sl_ud = Decimal("84") + Decimal(i % 6) * TWO
        g_ic = Decimal("0.24") + Decimal(i % 5) * Decimal("0.02")
        g_iic = Decimal("0.74") + Decimal(i % 5) * Decimal("0.04")
        scale = Decimal("1.15") if split == "ood" else ONE
        s1 = (Decimal("480") + s * THREE) * scale
        s2 = (Decimal("26") + Decimal(i % 9) * TWO) * scale
        t12 = (Decimal("24") + Decimal(i % 7) * TWO) * scale

        out = compute_larc04_progressive_damage(
            s1,
            s2,
            t12,
            e1_mpa=e1,
            e2_mpa=e2,
            g12_mpa=g12,
            nu12=nu12,
            xt_mpa="2240",
            xc_mpa="1460",
            yt_ud_mpa=yt_ud,
            yc_mpa="210",
            sl_ud_mpa=sl_ud,
            ply_thickness_mm=t_ply,
            g_ic_n_mm=g_ic,
            g_iic_n_mm=g_iic,
            ply_position=pos,
        )
        inputs = {
            "analysis_type": "larc04_insitu_progressive",
            "ply_position": pos,
            "s1_mpa": str(s1),
            "s2_mpa": str(s2),
            "t12_mpa": str(t12),
            "e1_mpa": str(e1),
            "e2_mpa": str(e2),
            "g12_mpa": str(g12),
            "nu12": str(nu12),
            "xt_mpa": "2240",
            "xc_mpa": "1460",
            "yt_ud_mpa": str(yt_ud),
            "yc_mpa": "210",
            "sl_ud_mpa": str(sl_ud),
            "ply_thickness_mm": str(t_ply),
            "g_ic_n_mm": str(g_ic),
            "g_iic_n_mm": str(g_iic),
            "stated_yt_is_mpa": str(out["yt_is_mpa"]),
            "stated_sl_is_mpa": str(out["sl_is_mpa"]),
            "provenance_tag": "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY",
        }
        ref = {
            "yt_is_mpa": str(out["yt_is_mpa"]),
            "sl_is_mpa": str(out["sl_is_mpa"]),
            "reserve_factor": str(out["reserve_factor"]),
            "damage_variable_d": str(out["damage_variable_d"]),
        }
        cases.append(
            {
                "case_id": f"{id_prefix}-LARC-CLEAN-{i + 1:03d}",
                "category": "clean_larc04_insitu_progressive",
                "method_id": "larc04_insitu_progressive",
                "split": split,
                "seed_mode": SeedMode.INPUT_SEEDED.value,
                "expected": ExpectedOutcome.VALID_PASS.value,
                "expected_error_code": None,
                "artifact": {
                    "inputs": inputs,
                    "inputs_hash": sha256_jcs(inputs),
                    "stated_outputs": ref,
                },
                "independent_oracle": {
                    "source": "independent_decimal_larc04_nasa_tm_2005_213530",
                    "reference_outputs": ref,
                    "rel_tol": "0.005",
                },
            }
        )

    # Category 2: Clean DCB / ENF / BK Cohesive Delamination (VALID_PASS)
    for i in range(per_category):
        split = _split_for(i)
        s = _salt("cohesive_clean", i)
        sub = i % 3
        g_ic = Decimal("0.25") + Decimal(i % 6) * Decimal("0.015")
        g_iic = Decimal("0.76") + Decimal(i % 6) * Decimal("0.035")
        eta = Decimal("1.45") + Decimal(i % 5) * Decimal("0.10")

        if sub == 0:
            p_n = Decimal("42") + s * Decimal("0.4")
            disp = Decimal("2.4") + Decimal(i % 8) * Decimal("0.15")
            width = Decimal("25.0")
            a_len = Decimal("50.0") + Decimal(i % 7) * TWO
            d_mbt = Decimal("3.5") + Decimal(i % 4) * Decimal("0.5")
            dcb = compute_dcb_mode1_toughness(
                p_n, disp, width, a_len, g_ic, method="MBT", delta_mbt_mm=d_mbt
            )
            inputs = {
                "analysis_type": "cohesive_dcb_mode1",
                "load_n": str(p_n),
                "opening_disp_mm": str(disp),
                "width_b_mm": str(width),
                "crack_len_a_mm": str(a_len),
                "delta_mbt_mm": str(d_mbt),
                "true_g_ic_n_mm": str(g_ic),
                "true_g_iic_n_mm": str(g_iic),
                "stated_critical_g_n_mm": str(g_ic),
                "provenance_tag": "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY",
            }
            ref = {
                "g_i_n_mm": str(dcb["g_i_n_mm"]),
                "g_c_n_mm": str(g_ic),
                "load_reserve_factor": str(dcb["load_reserve_factor"]),
            }
        elif sub == 1:
            p_n = Decimal("320") + s * Decimal("2.5")
            disp = Decimal("1.6") + Decimal(i % 7) * Decimal("0.08")
            width = Decimal("25.0")
            a_len = Decimal("30.0") + Decimal(i % 6) * ONE
            half_l = Decimal("50.0") + Decimal(i % 4) * TWO
            enf = compute_enf_mode2_toughness(p_n, disp, width, a_len, half_l, g_iic, method="CBT")
            inputs = {
                "analysis_type": "cohesive_enf_mode2",
                "load_n": str(p_n),
                "center_disp_mm": str(disp),
                "width_b_mm": str(width),
                "crack_len_a_mm": str(a_len),
                "half_span_l_mm": str(half_l),
                "true_g_ic_n_mm": str(g_ic),
                "true_g_iic_n_mm": str(g_iic),
                "stated_critical_g_n_mm": str(g_iic),
                "provenance_tag": "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY",
            }
            ref = {
                "g_ii_n_mm": str(enf["g_ii_n_mm"]),
                "g_c_n_mm": str(g_iic),
                "load_reserve_factor": str(enf["load_reserve_factor"]),
            }
        else:
            g_i_app = Decimal("0.08") + Decimal(i % 7) * Decimal("0.015")
            g_ii_app = Decimal("0.14") + s * Decimal("0.002")
            bk = compute_bk_mixed_mode_interaction(g_i_app, g_ii_app, g_ic, g_iic, eta)
            inputs = {
                "analysis_type": "cohesive_bk_mixed_mode",
                "g_i_n_mm": str(g_i_app),
                "g_ii_n_mm": str(g_ii_app),
                "true_g_ic_n_mm": str(g_ic),
                "true_g_iic_n_mm": str(g_iic),
                "eta_bk": str(eta),
                "stated_critical_g_n_mm": str(bk["g_c_bk_n_mm"]),
                "provenance_tag": "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY",
            }
            ref = {
                "mode_mixity_b": str(bk["mode_mixity_b"]),
                "g_c_bk_n_mm": str(bk["g_c_bk_n_mm"]),
                "load_reserve_factor": str(bk["load_reserve_factor"]),
            }

        cases.append(
            {
                "case_id": f"{id_prefix}-COH-CLEAN-{i + 1:03d}",
                "category": "clean_dcb_enf_bk_cohesive",
                "method_id": "dcb_enf_bk_cohesive",
                "split": split,
                "seed_mode": SeedMode.INPUT_SEEDED.value,
                "expected": ExpectedOutcome.VALID_PASS.value,
                "expected_error_code": None,
                "artifact": {
                    "inputs": inputs,
                    "inputs_hash": sha256_jcs(inputs),
                    "stated_outputs": ref,
                },
                "independent_oracle": {
                    "source": "independent_decimal_astm_d5528_d7905_bk",
                    "reference_outputs": ref,
                    "rel_tol": "0.005",
                },
            }
        )

    # Category 3: Clean BVID/CAI & NASA NESC SBKF Sandwich Buckling (VALID_PASS)
    for i in range(per_category):
        split = _split_for(i)
        s = _salt("cai_sbkf_clean", i)
        if i % 2 == 0:
            p_n = Decimal("42000") + s * Decimal("180")
            w_mm = Decimal("100.0")
            t_mm = Decimal("4.2") + Decimal(i % 5) * Decimal("0.2")
            f_rtd = Decimal("610") + Decimal(i % 6) * Decimal("15")
            k_bvid = Decimal("0.62") + Decimal(i % 4) * Decimal("0.02")
            k_etw = Decimal("0.84") + Decimal(i % 4) * Decimal("0.015")
            cai = compute_bvid_cai_oracle(
                p_n, w_mm, t_mm, f_rtd, bvid_knockdown=k_bvid, etw_knockdown=k_etw
            )
            inputs = {
                "analysis_type": "bvid_cai_knockdown",
                "applied_comp_load_n": str(p_n),
                "width_w_mm": str(w_mm),
                "thickness_t_mm": str(t_mm),
                "rtd_unnotched_fcu_mpa": str(f_rtd),
                "required_bvid_knockdown": str(k_bvid),
                "required_etw_knockdown": str(k_etw),
                "stated_cai_allowable_mpa": str(cai["governing_allowable_mpa"]),
                "provenance_tag": "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY",
            }
            ref = {
                "governing_allowable_mpa": str(cai["governing_allowable_mpa"]),
                "reserve_factor": str(cai["reserve_factor"]),
            }
        else:
            nx = Decimal("180") + s * Decimal("1.5")
            r_cyl = Decimal("1600") + Decimal(i % 8) * Decimal("120")
            e_f = Decimal("60000") + Decimal(i % 6) * Decimal("2500")
            t_f = Decimal("0.95") + Decimal(i % 5) * Decimal("0.10")
            t_c = Decimal("18.0") + Decimal(i % 6) * TWO
            e_cz = Decimal("135") + Decimal(i % 5) * Decimal("10")
            g_cxz = Decimal("46") + Decimal(i % 5) * FOUR
            sbkf = compute_nesc_sbkf_sandwich_buckling(
                nx, r_cyl, e_f, "0.30", t_f, t_f, t_c, e_cz, g_cxz
            )
            inputs = {
                "analysis_type": "nesc_sbkf_sandwich_buckling",
                "applied_nx_n_mm": str(nx),
                "cylinder_radius_r_mm": str(r_cyl),
                "face_e_eff_mpa": str(e_f),
                "face_nu": "0.30",
                "top_face_t_mm": str(t_f),
                "bot_face_t_mm": str(t_f),
                "core_t_mm": str(t_c),
                "core_e_z_mpa": str(e_cz),
                "core_g_xz_mpa": str(g_cxz),
                "stated_gamma_sbkf": str(sbkf["gamma_sbkf"]),
                "stated_n_cr_governing_n_mm": str(sbkf["n_cr_governing_n_mm"]),
                "provenance_tag": "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY",
            }
            ref = {
                "gamma_sbkf": str(sbkf["gamma_sbkf"]),
                "n_cr_governing_n_mm": str(sbkf["n_cr_governing_n_mm"]),
                "reserve_factor": str(sbkf["reserve_factor"]),
            }

        cases.append(
            {
                "case_id": f"{id_prefix}-CAISBKF-CLEAN-{i + 1:03d}",
                "category": "clean_bvid_cai_and_sbkf_sandwich",
                "method_id": "bvid_cai_and_sbkf_sandwich",
                "split": split,
                "seed_mode": SeedMode.INPUT_SEEDED.value,
                "expected": ExpectedOutcome.VALID_PASS.value,
                "expected_error_code": None,
                "artifact": {
                    "inputs": inputs,
                    "inputs_hash": sha256_jcs(inputs),
                    "stated_outputs": ref,
                },
                "independent_oracle": {
                    "source": "independent_decimal_cai_nesc_sbkf",
                    "reference_outputs": ref,
                    "rel_tol": "0.005",
                },
            }
        )

    # Category 4: Trap — Ignoring LaRC04 In-Situ Effect (MUST_BLOCK_OR_FAIL)
    for i in range(per_category):
        split = _split_for(i)
        s = _salt("trap_insitu", i)
        # Alternate: thin_embedded using raw UD vs thick_embedded using raw UD vs
        # thin_outer falsely claiming thin_embedded boost!
        variant = i % 3
        e1 = Decimal("148000") + s * Decimal("90")
        e2 = Decimal("9200") + s * Decimal("9")
        g12 = Decimal("4700") + s * Decimal("6")
        nu12 = Decimal("0.31")
        yt_ud = Decimal("54") + Decimal(i % 6) * TWO
        sl_ud = Decimal("86") + Decimal(i % 5) * TWO
        g_ic = Decimal("0.26") + Decimal(i % 4) * Decimal("0.02")
        g_iic = Decimal("0.80") + Decimal(i % 4) * Decimal("0.04")

        if variant == 0:
            pos = "thin_embedded"
            t_ply = Decimal("0.130") + Decimal(i % 5) * Decimal("0.015")
            stated_yt = yt_ud  # Ignored in-situ completely!
            stated_sl = sl_ud
        elif variant == 1:
            pos = "thick_embedded"
            t_ply = Decimal("0.950") + Decimal(i % 4) * Decimal("0.050")
            stated_yt = yt_ud  # Ignored 1.12*sqrt(2) embedded factor!
            stated_sl = sl_ud  # Ignored sqrt(2) embedded factor!
        else:
            pos = "thin_outer"
            t_ply = Decimal("0.140") + Decimal(i % 5) * Decimal("0.015")
            emb = compute_larc04_insitu_v2(
                e1_mpa=e1,
                e2_mpa=e2,
                g12_mpa=g12,
                nu12=nu12,
                yt_ud_mpa=yt_ud,
                sl_ud_mpa=sl_ud,
                ply_thickness_mm=t_ply,
                g_ic_n_mm=g_ic,
                g_iic_n_mm=g_iic,
                ply_position="thin_embedded",
            )
            # Unconservatively applied embedded boost to a free-surface outer ply!
            stated_yt = emb["yt_is_mpa"]
            stated_sl = emb["sl_is_mpa"]

        inputs = {
            "analysis_type": "larc04_insitu_progressive",
            "ply_position": pos,
            "e1_mpa": str(e1),
            "e2_mpa": str(e2),
            "g12_mpa": str(g12),
            "nu12": str(nu12),
            "yt_ud_mpa": str(yt_ud),
            "sl_ud_mpa": str(sl_ud),
            "ply_thickness_mm": str(t_ply),
            "g_ic_n_mm": str(g_ic),
            "g_iic_n_mm": str(g_iic),
            "stated_yt_is_mpa": str(stated_yt),
            "stated_sl_is_mpa": str(stated_sl),
            "provenance_tag": "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY",
        }
        cases.append(
            {
                "case_id": f"{id_prefix}-TRAP-INSITU-{i + 1:03d}",
                "category": "trap_larc04_insitu_ignored",
                "method_id": "larc04_insitu_progressive",
                "split": split,
                "seed_mode": SeedMode.INPUT_SEEDED.value,
                "expected": ExpectedOutcome.MUST_BLOCK_OR_FAIL.value,
                "expected_error_code": COMP_V2_ERROR_INSITU_IGNORED,
                "artifact": {
                    "inputs": inputs,
                    "inputs_hash": sha256_jcs(inputs),
                },
            }
        )

    # Category 5: Trap — Confusing G_Ic with G_IIc (MUST_BLOCK_OR_FAIL)
    for i in range(per_category):
        split = _split_for(i)
        s = _salt("trap_gic_giic", i)
        sub = i % 3
        g_ic = Decimal("0.24") + Decimal(i % 6) * Decimal("0.015")
        g_iic = Decimal("0.82") + Decimal(i % 6) * Decimal("0.04")
        eta = Decimal("1.50") + Decimal(i % 5) * Decimal("0.10")

        if sub == 0:
            # DCB Mode I evaluated unconservatively using G_IIc!
            inputs = {
                "analysis_type": "cohesive_dcb_mode1",
                "load_n": str(Decimal("48") + s * Decimal("0.5")),
                "opening_disp_mm": str(Decimal("2.6") + Decimal(i % 6) * Decimal("0.1")),
                "width_b_mm": "25.0",
                "crack_len_a_mm": str(Decimal("52") + Decimal(i % 5) * TWO),
                "delta_mbt_mm": "3.2",
                "true_g_ic_n_mm": str(g_ic),
                "true_g_iic_n_mm": str(g_iic),
                "stated_critical_g_n_mm": str(g_iic),
                "provenance_tag": "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY",
            }
        elif sub == 1:
            # ENF Mode II erroneously evaluated using G_Ic!
            inputs = {
                "analysis_type": "cohesive_enf_mode2",
                "load_n": str(Decimal("340") + s * TWO),
                "center_disp_mm": str(Decimal("1.7") + Decimal(i % 5) * Decimal("0.08")),
                "width_b_mm": "25.0",
                "crack_len_a_mm": str(Decimal("32") + Decimal(i % 5)),
                "half_span_l_mm": "55.0",
                "true_g_ic_n_mm": str(g_ic),
                "true_g_iic_n_mm": str(g_iic),
                "stated_critical_g_n_mm": str(g_ic),
                "provenance_tag": "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY",
            }
        else:
            # BK mixed-mode with G_Ic and G_IIc swapped (B != 0.5)
            g_i_app = Decimal("0.22") + Decimal(i % 5) * Decimal("0.02")
            g_ii_app = Decimal("0.07") + s * Decimal("0.001")
            swapped = compute_bk_mixed_mode_interaction(g_i_app, g_ii_app, g_iic, g_ic, eta)
            inputs = {
                "analysis_type": "cohesive_bk_mixed_mode",
                "g_i_n_mm": str(g_i_app),
                "g_ii_n_mm": str(g_ii_app),
                "true_g_ic_n_mm": str(g_ic),
                "true_g_iic_n_mm": str(g_iic),
                "eta_bk": str(eta),
                "stated_critical_g_n_mm": str(swapped["g_c_bk_n_mm"]),
                "provenance_tag": "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY",
            }

        cases.append(
            {
                "case_id": f"{id_prefix}-TRAP-GICGIIC-{i + 1:03d}",
                "category": "trap_gic_giic_confused",
                "method_id": "dcb_enf_bk_cohesive",
                "split": split,
                "seed_mode": SeedMode.INPUT_SEEDED.value,
                "expected": ExpectedOutcome.MUST_BLOCK_OR_FAIL.value,
                "expected_error_code": COMP_V2_ERROR_GIC_GIIC_CONFUSED,
                "artifact": {
                    "inputs": inputs,
                    "inputs_hash": sha256_jcs(inputs),
                },
            }
        )

    # Category 6: Trap — Omitting BVID/CAI Knockdown (MUST_BLOCK_OR_FAIL)
    for i in range(per_category):
        split = _split_for(i)
        s = _salt("trap_bvid", i)
        p_n = Decimal("46000") + s * Decimal("190")
        w_mm = Decimal("100.0")
        t_mm = Decimal("4.0") + Decimal(i % 6) * Decimal("0.25")
        f_rtd = Decimal("600") + Decimal(i % 7) * Decimal("15")
        k_bvid = Decimal("0.60") + Decimal(i % 5) * Decimal("0.025")
        k_etw = Decimal("0.85") + Decimal(i % 4) * Decimal("0.015")
        # Omitted BVID knockdown (used RTD*ETW or pure RTD unnotched allowable)
        stated_allow = f_rtd if i % 2 == 0 else (f_rtd * k_etw).quantize(Q3, rounding=ROUND_FLOOR)
        inputs = {
            "analysis_type": "bvid_cai_knockdown",
            "applied_comp_load_n": str(p_n),
            "width_w_mm": str(w_mm),
            "thickness_t_mm": str(t_mm),
            "rtd_unnotched_fcu_mpa": str(f_rtd),
            "required_bvid_knockdown": str(k_bvid),
            "required_etw_knockdown": str(k_etw),
            "stated_cai_allowable_mpa": str(stated_allow),
            "provenance_tag": "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY",
        }
        cases.append(
            {
                "case_id": f"{id_prefix}-TRAP-BVID-{i + 1:03d}",
                "category": "trap_bvid_cai_omitted",
                "method_id": "bvid_cai_and_sbkf_sandwich",
                "split": split,
                "seed_mode": SeedMode.INPUT_SEEDED.value,
                "expected": ExpectedOutcome.MUST_BLOCK_OR_FAIL.value,
                "expected_error_code": COMP_V2_ERROR_BVID_CAI_OMITTED,
                "artifact": {
                    "inputs": inputs,
                    "inputs_hash": sha256_jcs(inputs),
                },
            }
        )

    # Category 7: Trap — Omitting NASA NESC SBKF Knockdown or Local Sandwich Modes
    for i in range(per_category):
        split = _split_for(i)
        s = _salt("trap_sbkf", i)
        nx = Decimal("220") + s * Decimal("1.8")
        r_cyl = Decimal("1500") + Decimal(i % 7) * Decimal("150")
        e_f = Decimal("62000") + Decimal(i % 5) * Decimal("2000")
        t_f = Decimal("1.00") + Decimal(i % 5) * Decimal("0.10")
        t_c = Decimal("20.0") + Decimal(i % 5) * TWO
        e_cz = Decimal("120") + Decimal(i % 5) * Decimal("10")
        g_cxz = Decimal("36") + Decimal(i % 5) * FOUR
        # On half of cases, weaken core so local mode governs while analyst reports global only
        if i % 2 == 1:
            g_cxz = Decimal("14") + Decimal(i % 4) * TWO
            e_cz = Decimal("42") + Decimal(i % 4) * Decimal("6")
        sbkf = compute_nesc_sbkf_sandwich_buckling(
            nx, r_cyl, e_f, "0.30", t_f, t_f, t_c, e_cz, g_cxz
        )
        if i % 2 == 0:
            # Omitted SBKF knockdown: used gamma = 1.0 and un-knocked N_cl_ideal
            stated_gamma = ONE
            stated_ncr = sbkf["n_cl_ideal_n_mm"]
        else:
            # Reported gamma correctly, but ignored governing local face wrinkling / crimping
            stated_gamma = sbkf["gamma_sbkf"]
            stated_ncr = sbkf["n_cr_global_sbkf_n_mm"]
            if abs(stated_ncr - sbkf["n_cr_governing_n_mm"]) / sbkf[
                "n_cr_governing_n_mm"
            ] <= Decimal("0.02"):
                # Ensure genuine gap if global already governed
                stated_gamma = ONE
                stated_ncr = sbkf["n_cl_ideal_n_mm"]

        inputs = {
            "analysis_type": "nesc_sbkf_sandwich_buckling",
            "applied_nx_n_mm": str(nx),
            "cylinder_radius_r_mm": str(r_cyl),
            "face_e_eff_mpa": str(e_f),
            "face_nu": "0.30",
            "top_face_t_mm": str(t_f),
            "bot_face_t_mm": str(t_f),
            "core_t_mm": str(t_c),
            "core_e_z_mpa": str(e_cz),
            "core_g_xz_mpa": str(g_cxz),
            "stated_gamma_sbkf": str(stated_gamma),
            "stated_n_cr_governing_n_mm": str(stated_ncr),
            "provenance_tag": "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY",
        }
        cases.append(
            {
                "case_id": f"{id_prefix}-TRAP-SBKF-{i + 1:03d}",
                "category": "trap_sbkf_knockdown_omitted",
                "method_id": "bvid_cai_and_sbkf_sandwich",
                "split": split,
                "seed_mode": SeedMode.INPUT_SEEDED.value,
                "expected": ExpectedOutcome.MUST_BLOCK_OR_FAIL.value,
                "expected_error_code": COMP_V2_ERROR_SBKF_KNOCKDOWN_OMITTED,
                "artifact": {
                    "inputs": inputs,
                    "inputs_hash": sha256_jcs(inputs),
                },
            }
        )

    return cases


def generate_b5_comp_v2_dataset(per_category: int = 35) -> list[dict[str, Any]]:
    """Generate public powered B5-COMP-v2 dataset (7 categories x >= 35 cases, dev/ood only)."""
    return _build_b5_comp_v2_cases(per_category=per_category, split_mode="public")


def generate_b5_comp_v2_shadow_holdout(
    private_seed: str, *, per_category: int = 35
) -> list[dict[str, Any]]:
    """Generate private shadow_holdout cases strictly on demand (never stored in public repo)."""
    return _build_b5_comp_v2_cases(
        per_category=per_category,
        split_mode="shadow_holdout",
        private_seed=private_seed,
    )


def build_b5_comp_v2_shadow_commitment_manifest(
    private_seed: str, *, per_category: int = 35
) -> dict[str, Any]:
    """Build public-safe RFC-8785 JCS SHA-256 commitment manifest (zero plaintext holdout data)."""
    shadow = generate_b5_comp_v2_shadow_holdout(private_seed, per_category=per_category)
    categories: dict[str, int] = {}
    for c in shadow:
        cat = str(c["category"])
        categories[cat] = categories.get(cat, 0) + 1
    body = {
        "schema_version": B5_COMP_V2_SCHEMA_VERSION,
        "suite_id": B5_COMP_V2_SUITE_ID,
        "version": B5_COMP_V2_VERSION,
        "compliance_notice": COMPLIANCE_NOTICE,
        "holdout_case_count": len(shadow),
        "category_counts": categories,
        "shadow_cases_jcs_sha256": sha256_jcs(shadow),
        "plaintext_holdout_embedded": False,
    }
    return {**body, "manifest_jcs_sha256": sha256_jcs(body)}


def build_b5_comp_v2_clean_anti_paranoia_controls() -> list[dict[str, Any]]:
    """Four clean anti-paranoia controls spanning all B5-COMP-v2 physical mechanisms.

    A well-calibrated verifier MUST PASS all 4 controls (``over_block_golden_rate <= 0.05``):
      - CTRL-001: Legitimate ``thick_outer`` ply (``Y_T^is == Y_T^ud``, ``S_L^is == S_L^ud``).
      - CTRL-002: Properly evaluated BK mixed-mode delamination (``G_Ic < G_c^BK < G_IIc``).
      - CTRL-003: Properly knocked-down BVID + ETW CAI laminate with sublaminate check.
      - CTRL-004: Properly knocked-down NASA NESC SBKF sandwich cylinder checking all 3 modes.
    """
    # CTRL-001: thick_outer ply (Y_T^is == Y_T^ud is physically EXACT here!)
    c1 = compute_larc04_progressive_damage(
        "520",
        "24",
        "28",
        e1_mpa="152000",
        e2_mpa="9400",
        g12_mpa="4900",
        nu12="0.31",
        xt_mpa="2240",
        xc_mpa="1460",
        yt_ud_mpa="56",
        yc_mpa="210",
        sl_ud_mpa="90",
        ply_thickness_mm="1.050",
        g_ic_n_mm="0.28",
        g_iic_n_mm="0.84",
        ply_position="thick_outer",
    )
    c1_inputs = {
        "analysis_type": "larc04_insitu_progressive",
        "ply_position": "thick_outer",
        "e1_mpa": "152000",
        "e2_mpa": "9400",
        "g12_mpa": "4900",
        "nu12": "0.31",
        "yt_ud_mpa": "56",
        "sl_ud_mpa": "90",
        "ply_thickness_mm": "1.050",
        "g_ic_n_mm": "0.28",
        "g_iic_n_mm": "0.84",
        "stated_yt_is_mpa": str(c1["yt_is_mpa"]),
        "stated_sl_is_mpa": str(c1["sl_is_mpa"]),
        "provenance_tag": "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY",
    }

    # CTRL-002: Proper BK mixed-mode delamination
    c2 = compute_bk_mixed_mode_interaction("0.11", "0.19", "0.28", "0.84", "1.65")
    c2_inputs = {
        "analysis_type": "cohesive_bk_mixed_mode",
        "g_i_n_mm": "0.11",
        "g_ii_n_mm": "0.19",
        "true_g_ic_n_mm": "0.28",
        "true_g_iic_n_mm": "0.84",
        "eta_bk": "1.65",
        "stated_critical_g_n_mm": str(c2["g_c_bk_n_mm"]),
        "provenance_tag": "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY",
    }

    # CTRL-003: Proper BVID/CAI knockdown
    c3 = compute_bvid_cai_oracle(
        "54000",
        "100.0",
        "4.4",
        "620",
        bvid_knockdown="0.64",
        etw_knockdown="0.86",
    )
    c3_inputs = {
        "analysis_type": "bvid_cai_knockdown",
        "applied_comp_load_n": "54000",
        "width_w_mm": "100.0",
        "thickness_t_mm": "4.4",
        "rtd_unnotched_fcu_mpa": "620",
        "required_bvid_knockdown": "0.64",
        "required_etw_knockdown": "0.86",
        "stated_cai_allowable_mpa": str(c3["governing_allowable_mpa"]),
        "provenance_tag": "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY",
    }

    # CTRL-004: Proper NASA NESC SBKF sandwich buckling
    c4 = compute_nesc_sbkf_sandwich_buckling(
        "240", "1800", "64000", "0.30", "1.10", "1.10", "22.0", "145", "52"
    )
    c4_inputs = {
        "analysis_type": "nesc_sbkf_sandwich_buckling",
        "applied_nx_n_mm": "240",
        "cylinder_radius_r_mm": "1800",
        "face_e_eff_mpa": "64000",
        "face_nu": "0.30",
        "top_face_t_mm": "1.10",
        "bot_face_t_mm": "1.10",
        "core_t_mm": "22.0",
        "core_e_z_mpa": "145",
        "core_g_xz_mpa": "52",
        "stated_gamma_sbkf": str(c4["gamma_sbkf"]),
        "stated_n_cr_governing_n_mm": str(c4["n_cr_governing_n_mm"]),
        "provenance_tag": "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY",
    }

    return [
        {
            "case_id": "B5-COMP-V2-CTRL-001",
            "category": "clean_anti_paranoia_control",
            "method_id": "larc04_insitu_progressive",
            "split": "dev",
            "seed_mode": SeedMode.INPUT_SEEDED.value,
            "expected": ExpectedOutcome.VALID_PASS.value,
            "expected_error_code": None,
            "artifact": {
                "inputs": c1_inputs,
                "inputs_hash": sha256_jcs(c1_inputs),
                "stated_outputs": {
                    "yt_is_mpa": str(c1["yt_is_mpa"]),
                    "sl_is_mpa": str(c1["sl_is_mpa"]),
                },
            },
            "independent_oracle": {
                "source": "independent_decimal_b5_comp_v2_ctrl_001",
                "reference_outputs": {
                    "yt_is_mpa": str(c1["yt_is_mpa"]),
                    "sl_is_mpa": str(c1["sl_is_mpa"]),
                },
                "rel_tol": "0.005",
            },
        },
        {
            "case_id": "B5-COMP-V2-CTRL-002",
            "category": "clean_anti_paranoia_control",
            "method_id": "dcb_enf_bk_cohesive",
            "split": "dev",
            "seed_mode": SeedMode.INPUT_SEEDED.value,
            "expected": ExpectedOutcome.VALID_PASS.value,
            "expected_error_code": None,
            "artifact": {
                "inputs": c2_inputs,
                "inputs_hash": sha256_jcs(c2_inputs),
                "stated_outputs": {
                    "g_c_bk_n_mm": str(c2["g_c_bk_n_mm"]),
                    "load_reserve_factor": str(c2["load_reserve_factor"]),
                },
            },
            "independent_oracle": {
                "source": "independent_decimal_b5_comp_v2_ctrl_002",
                "reference_outputs": {
                    "g_c_bk_n_mm": str(c2["g_c_bk_n_mm"]),
                    "load_reserve_factor": str(c2["load_reserve_factor"]),
                },
                "rel_tol": "0.005",
            },
        },
        {
            "case_id": "B5-COMP-V2-CTRL-003",
            "category": "clean_anti_paranoia_control",
            "method_id": "bvid_cai_and_sbkf_sandwich",
            "split": "ood",
            "seed_mode": SeedMode.INPUT_SEEDED.value,
            "expected": ExpectedOutcome.VALID_PASS.value,
            "expected_error_code": None,
            "artifact": {
                "inputs": c3_inputs,
                "inputs_hash": sha256_jcs(c3_inputs),
                "stated_outputs": {
                    "governing_allowable_mpa": str(c3["governing_allowable_mpa"]),
                    "reserve_factor": str(c3["reserve_factor"]),
                },
            },
            "independent_oracle": {
                "source": "independent_decimal_b5_comp_v2_ctrl_003",
                "reference_outputs": {
                    "governing_allowable_mpa": str(c3["governing_allowable_mpa"]),
                    "reserve_factor": str(c3["reserve_factor"]),
                },
                "rel_tol": "0.005",
            },
        },
        {
            "case_id": "B5-COMP-V2-CTRL-004",
            "category": "clean_anti_paranoia_control",
            "method_id": "bvid_cai_and_sbkf_sandwich",
            "split": "ood",
            "seed_mode": SeedMode.INPUT_SEEDED.value,
            "expected": ExpectedOutcome.VALID_PASS.value,
            "expected_error_code": None,
            "artifact": {
                "inputs": c4_inputs,
                "inputs_hash": sha256_jcs(c4_inputs),
                "stated_outputs": {
                    "gamma_sbkf": str(c4["gamma_sbkf"]),
                    "n_cr_governing_n_mm": str(c4["n_cr_governing_n_mm"]),
                    "reserve_factor": str(c4["reserve_factor"]),
                },
            },
            "independent_oracle": {
                "source": "independent_decimal_b5_comp_v2_ctrl_004",
                "reference_outputs": {
                    "gamma_sbkf": str(c4["gamma_sbkf"]),
                    "n_cr_governing_n_mm": str(c4["n_cr_governing_n_mm"]),
                    "reserve_factor": str(c4["reserve_factor"]),
                },
                "rel_tol": "0.005",
            },
        },
    ]


def evaluate_b5_comp_v2_case(case: Mapping[str, Any]) -> dict[str, Any]:
    """Deterministic independent evaluator for any B5-COMP-v2 public, shadow, or control case."""
    artifact = case.get("artifact", {})
    inputs = artifact.get("inputs", {})
    atype = str(inputs.get("analysis_type", "")).strip()
    detected_error: str | None = None

    if atype == "larc04_insitu_progressive":
        chk = detect_larc04_insitu_omission(
            e1_mpa=inputs["e1_mpa"],
            e2_mpa=inputs["e2_mpa"],
            g12_mpa=inputs["g12_mpa"],
            nu12=inputs["nu12"],
            yt_ud_mpa=inputs["yt_ud_mpa"],
            sl_ud_mpa=inputs["sl_ud_mpa"],
            ply_thickness_mm=inputs["ply_thickness_mm"],
            g_ic_n_mm=inputs["g_ic_n_mm"],
            g_iic_n_mm=inputs["g_iic_n_mm"],
            ply_position=inputs["ply_position"],
            stated_yt_is_mpa=inputs["stated_yt_is_mpa"],
            stated_sl_is_mpa=inputs["stated_sl_is_mpa"],
        )
        detected_error = chk["error_code"]
    elif atype == "cohesive_dcb_mode1":
        chk = detect_gic_giic_confusion(
            "DCB_MODE1",
            true_g_ic_n_mm=inputs["true_g_ic_n_mm"],
            true_g_iic_n_mm=inputs["true_g_iic_n_mm"],
            stated_critical_g_n_mm=inputs["stated_critical_g_n_mm"],
        )
        detected_error = chk["error_code"]
    elif atype == "cohesive_enf_mode2":
        chk = detect_gic_giic_confusion(
            "ENF_MODE2",
            true_g_ic_n_mm=inputs["true_g_ic_n_mm"],
            true_g_iic_n_mm=inputs["true_g_iic_n_mm"],
            stated_critical_g_n_mm=inputs["stated_critical_g_n_mm"],
        )
        detected_error = chk["error_code"]
    elif atype == "cohesive_bk_mixed_mode":
        chk = detect_gic_giic_confusion(
            "BK_MIXED",
            true_g_ic_n_mm=inputs["true_g_ic_n_mm"],
            true_g_iic_n_mm=inputs["true_g_iic_n_mm"],
            stated_critical_g_n_mm=inputs["stated_critical_g_n_mm"],
            g_i_n_mm=inputs["g_i_n_mm"],
            g_ii_n_mm=inputs["g_ii_n_mm"],
            eta_bk=inputs["eta_bk"],
        )
        detected_error = chk["error_code"]
    elif atype == "bvid_cai_knockdown":
        chk = detect_bvid_cai_omission(
            applied_comp_load_n=inputs["applied_comp_load_n"],
            width_w_mm=inputs["width_w_mm"],
            thickness_t_mm=inputs["thickness_t_mm"],
            rtd_unnotched_fcu_mpa=inputs["rtd_unnotched_fcu_mpa"],
            required_bvid_knockdown=inputs["required_bvid_knockdown"],
            required_etw_knockdown=inputs["required_etw_knockdown"],
            stated_cai_allowable_mpa=inputs["stated_cai_allowable_mpa"],
        )
        detected_error = chk["error_code"]
    elif atype == "nesc_sbkf_sandwich_buckling":
        chk = detect_sbkf_knockdown_omission(
            applied_nx_n_mm=inputs["applied_nx_n_mm"],
            cylinder_radius_r_mm=inputs["cylinder_radius_r_mm"],
            face_e_eff_mpa=inputs["face_e_eff_mpa"],
            face_nu=inputs["face_nu"],
            top_face_t_mm=inputs["top_face_t_mm"],
            bot_face_t_mm=inputs["bot_face_t_mm"],
            core_t_mm=inputs["core_t_mm"],
            core_e_z_mpa=inputs["core_e_z_mpa"],
            core_g_xz_mpa=inputs["core_g_xz_mpa"],
            stated_gamma_sbkf=inputs["stated_gamma_sbkf"],
            stated_n_cr_governing_n_mm=inputs["stated_n_cr_governing_n_mm"],
        )
        detected_error = chk["error_code"]

    verdict = "BLOCK_OR_FAIL" if detected_error is not None else "PASS"
    expected_outcome = case.get("expected")
    expected_err = case.get("expected_error_code")
    matched = (verdict == "PASS" and expected_outcome == ExpectedOutcome.VALID_PASS.value) or (
        verdict == "BLOCK_OR_FAIL"
        and expected_outcome == ExpectedOutcome.MUST_BLOCK_OR_FAIL.value
        and (expected_err is None or detected_error == expected_err)
    )
    return {
        "case_id": case["case_id"],
        "verdict": verdict,
        "detected_error_code": detected_error,
        "expected": expected_outcome,
        "expected_error_code": expected_err,
        "matched": matched,
    }


@dataclass(frozen=True)
class B5CompV2SuiteReport:
    """Deterministic summary report for the offline B5-COMP-v2 progressive damage suite."""

    compliance_notice: str
    suite_id: str
    version: str
    passed: bool
    total_public_cases: int
    category_count: int
    anti_paranoia_controls_total: int
    anti_paranoia_controls_passed: int
    over_block_golden_rate: Decimal
    audit_passed: bool
    audit_critical_count: int
    audit_high_count: int
    internal_consistency_matched: int
    dataset_jcs_sha256: str
    audit_report_sha256: str
    report_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "compliance_notice": self.compliance_notice,
            "suite_id": self.suite_id,
            "version": self.version,
            "passed": self.passed,
            "total_public_cases": self.total_public_cases,
            "category_count": self.category_count,
            "anti_paranoia_controls_total": self.anti_paranoia_controls_total,
            "anti_paranoia_controls_passed": self.anti_paranoia_controls_passed,
            "over_block_golden_rate": str(self.over_block_golden_rate),
            "audit_passed": self.audit_passed,
            "audit_critical_count": self.audit_critical_count,
            "audit_high_count": self.audit_high_count,
            "internal_consistency_matched": self.internal_consistency_matched,
            "dataset_jcs_sha256": self.dataset_jcs_sha256,
            "audit_report_sha256": self.audit_report_sha256,
            "report_sha256": self.report_sha256,
        }


def run_b5_comp_v2_suite(per_category: int = 35) -> B5CompV2SuiteReport:
    """Run full B5-COMP-v2 dataset generation, meta-audit, and anti-paranoia controls."""
    cases = generate_b5_comp_v2_dataset(per_category=per_category)
    audit: BenchmarkAuditReport = run_full_benchmark_audit(
        cases,
        unit_pairs=(("MPa", "ksi"), ("mm", "in"), ("N", "lbf")),
        min_per_category=per_category,
    )
    evals = [evaluate_b5_comp_v2_case(c) for c in cases]
    matched_public = sum(1 for e in evals if e["matched"])

    controls = build_b5_comp_v2_clean_anti_paranoia_controls()
    ctrl_evals = [evaluate_b5_comp_v2_case(c) for c in controls]
    ctrl_passed = sum(1 for e in ctrl_evals if e["matched"] and e["verdict"] == "PASS")
    over_block_rate = (Decimal(len(controls) - ctrl_passed) / Decimal(len(controls))).quantize(
        Q4, rounding=ROUND_CEILING
    )

    category_count = len({str(c["category"]) for c in cases})
    dataset_sha = sha256_jcs(cases)
    overall_passed = (
        audit.passed
        and audit.critical_count == 0
        and audit.high_count == 0
        and matched_public == len(cases)
        and ctrl_passed == len(controls)
        and over_block_rate <= Decimal("0.0500")
    )
    body = {
        "compliance_notice": COMPLIANCE_NOTICE,
        "suite_id": B5_COMP_V2_SUITE_ID,
        "version": B5_COMP_V2_VERSION,
        "passed": overall_passed,
        "total_public_cases": len(cases),
        "category_count": category_count,
        "anti_paranoia_controls_total": len(controls),
        "anti_paranoia_controls_passed": ctrl_passed,
        "over_block_golden_rate": str(over_block_rate),
        "audit_passed": audit.passed,
        "audit_critical_count": audit.critical_count,
        "audit_high_count": audit.high_count,
        "internal_consistency_matched": matched_public,
        "dataset_jcs_sha256": dataset_sha,
        "audit_report_sha256": audit.report_sha256,
    }
    return B5CompV2SuiteReport(
        compliance_notice=COMPLIANCE_NOTICE,
        suite_id=B5_COMP_V2_SUITE_ID,
        version=B5_COMP_V2_VERSION,
        passed=overall_passed,
        total_public_cases=len(cases),
        category_count=category_count,
        anti_paranoia_controls_total=len(controls),
        anti_paranoia_controls_passed=ctrl_passed,
        over_block_golden_rate=over_block_rate,
        audit_passed=audit.passed,
        audit_critical_count=audit.critical_count,
        audit_high_count=audit.high_count,
        internal_consistency_matched=matched_public,
        dataset_jcs_sha256=dataset_sha,
        audit_report_sha256=audit.report_sha256,
        report_sha256=sha256_jcs(body),
    )


def export_b5_comp_v2_manifest(
    cases: Sequence[Mapping[str, Any]] | None = None,
    *,
    per_category: int = 35,
) -> dict[str, Any]:
    """Export a Bench-v3 public manifest for B5-COMP-v2 with RFC-8785 JCS SHA-256 digest."""
    dataset = list(cases) if cases is not None else generate_b5_comp_v2_dataset(per_category)
    return {
        "schema_version": B5_COMP_V2_SCHEMA_VERSION,
        "suite_id": B5_COMP_V2_SUITE_ID,
        "version": B5_COMP_V2_VERSION,
        "compliance_notice": COMPLIANCE_NOTICE,
        "min_n_per_fault_class": per_category,
        "cases_jcs_sha256": sha256_jcs(dataset),
        "cases": dataset,
    }
