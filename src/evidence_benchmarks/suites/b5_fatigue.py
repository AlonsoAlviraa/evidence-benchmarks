"""B5-FATIGUE: Aerospace Fatigue Crack Growth & Rainflow Spectrum Suite (v0.7.0).

Pure ``decimal.Decimal`` (prec=34 externally, prec=46 internal guard digits), zero ``float``,
zero ``evidence_*`` SUT imports, zero network calls, and zero proprietary MMPDS/NASGRO
tables (all nominal material parameters are synthetic and explicitly tagged
``ASSUMPTION_SYNTHETIC_NON_PROPRIETARY``).

Benchmark Anchors (public aerospace literature inspiration, synthetic non-proprietary constants):
  - Virkler 2024-T3 M(T) center-cracked panel crack-growth benchmark (Virkler et al., 1979).
  - NASA PCoE #18 fatigue crack propagation & variable-amplitude spectrum benchmark.
  - Ti-6Al-4V cold-dwell rotor/fan fatigue debit benchmark (public FAA/EASA AD literature).

Independent Pure-Decimal Oracles:
  1. Stress Intensity Factor & Geometry Factors:
     - Infinite plate (``Y = 1``), Virkler M(T) Feddersen secant (``Y = sqrt(sec(pi*a/W))``),
       and single-edge tension SE(T) Tada/Brown-Srawley polynomial.
     - Critical crack length ``a_c`` (closed-form for constant ``Y``; deterministic bisection
       for finite-width geometries).
  2. Crack Growth Rate & Deterministic Integration (``a(N)`` and ``N_f``):
     - Paris (1963), Forman (1967), Walker (1970, positive & negative ``R``), and NASGRO
       (Forman-Newman-de Koning with pure-Decimal Newman crack-opening ``f(R)``, threshold
       ``Delta_K_th(R)``, and fracture asymptote ``(1 - K_max/K_c)^q``).
     - Exact closed-form analytical Paris/Walker integrals (both ``m != 2`` and ``m == 2``).
     - Deterministic composite Simpson quadrature for ``N_f`` with Richardson error estimate
       and classical 4th-order Runge-Kutta (RK4) for ``a(N)`` forward propagation.
  3. ASTM E1049-85 Rainflow + Goodman/Gerber Mean-Stress + Palmgren-Miner (``SF = 4.0``):
     - Section 5.4.4 peak-valley extraction & 3-point stack rainflow counting.
     - Modified Goodman & Gerber tensile mean-stress corrections (no unsubstantiated
       compressive mean-stress credit).
     - Palmgren-Miner cumulative damage with mandatory aerospace scatter factor ``SF = 4.0``.
  4. Industrial Traps & Clean Anti-Paranoia Controls:
     - SIF unit conversion traps: ``MPa*sqrt(m)`` vs ``ksi*sqrt(in)`` vs ``MPa*sqrt(mm)``
       (including the ``sqrt(1000) ~= 31.6228x`` SIF / ``~44,500x`` Paris life catastrophe)
       and ISQ Stress-vs-SIF Kind-of-Quantity collision.
     - Ignored fatigue threshold ``Delta_K_th`` (high-R threshold drop false-arrest and
       sub/near-threshold Paris extrapolation).
     - Negative stress ratio ``R = sigma_min / sigma_max < 0`` erroneously clamped to ``R = 0``
       (missing compressive wake-closure reduction in Walker/NASGRO or cutting Rainflow range).
     - Omitted cold-dwell fatigue debit on Ti-6Al-4V (``T <= 200 C``, sustained hold).
     - Omitted aerospace scatter factor ``SF = 4.0`` on Palmgren-Miner damage.
     - 5 realistic clean anti-paranoia controls (``over_block_golden_rate = 0.0000 <= 0.05``).
  5. Parametric Generator & Anti-ORACLE-002 Separation:
     - 8 balanced categories x ``n >= 35`` (default 280 public cases across ``dev``/``ood``),
       ``Cramer's V <= 0.35``, maximal Simpson ``N_eff``, ``0 CRITICAL / 0 HIGH`` in
       ``run_full_benchmark_audit()``, and plaintext-free RFC-8785 JCS shadow commitments.

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import hashlib
from collections import Counter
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
    compute_cramers_v,
    run_full_benchmark_audit,
)
from evidence_benchmarks.isq_units import check_isq_compatibility
from evidence_benchmarks.provenance import sha256_jcs

B5_FATIGUE_SUITE_ID: str = "B5-FATIGUE"
B5_FATIGUE_VERSION: str = "0.7.0"
B5_FATIGUE_SCHEMA_VERSION: str = "3.0.0"
DEFAULT_B5_FATIGUE_SEED: str = "b5-fatigue-public-seed-v1"

# Pure-Decimal mathematical & NIST SP 811 constants
PI_DEC: Decimal = Decimal("3.141592653589793238462643383279502884197169")
HALF_PI_DEC: Decimal = PI_DEC / Decimal("2")
ZERO: Decimal = Decimal("0")
ONE: Decimal = Decimal("1")
TWO: Decimal = Decimal("2")
THREE: Decimal = Decimal("3")
FOUR: Decimal = Decimal("4")
SIX: Decimal = Decimal("6")
HALF: Decimal = Decimal("0.5")
DEFAULT_SCATTER_FACTOR: Decimal = Decimal("4.0")
RF_CAP: Decimal = Decimal("999.9999")
Q3: Decimal = Decimal("0.001")
Q4: Decimal = Decimal("0.0001")
Q6: Decimal = Decimal("0.000001")
Q8: Decimal = Decimal("0.00000001")
Q12: Decimal = Decimal("0.000000000001")

# Exact NIST SP 811 conversion bases
KSI_TO_MPA: Decimal = Decimal("6.894757293168361")
PSI_TO_MPA: Decimal = Decimal("0.006894757293168361")
IN_TO_M: Decimal = Decimal("0.0254")
MM_TO_M: Decimal = Decimal("0.001")
THOUSAND: Decimal = Decimal("1000")

# Canonical B5-FATIGUE fault codes
FATIGUE_ERROR_SIF_UNIT_CONVERSION = "FATIGUE_SIF_UNIT_CONVERSION_ERROR"
FATIGUE_ERROR_SIF_STRESS_KOQ = "FATIGUE_SIF_VS_STRESS_KOQ_COLLISION"
FATIGUE_ERROR_THRESHOLD_IGNORED = "FATIGUE_THRESHOLD_DELTA_K_TH_IGNORED"
FATIGUE_ERROR_NEGATIVE_R_CLAMPED = "FATIGUE_NEGATIVE_R_CLAMPED_TO_ZERO"
FATIGUE_ERROR_COLD_DWELL_OMITTED = "FATIGUE_COLD_DWELL_TI6AL4V_OMITTED"
FATIGUE_ERROR_SCATTER_FACTOR_OMITTED = "FATIGUE_SCATTER_FACTOR_OMITTED"

# Synthetic, non-proprietary reference material cards (ZERO MMPDS/NASGRO proprietary tables)
SYNTHETIC_AL2024_T3_VIRKLER_ASSUMPTION: dict[str, str] = {
    "material_id": "SYNTH-AL2024-T3-VIRKLER-ASSUMPTION-01",
    "benchmark_anchor": "Virkler 1979 2024-T3 M(T) center-crack panel (synthetic parameters)",
    "provenance_tag": "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY",
    "paris_c": "1.50e-11",
    "paris_m": "3.10",
    "forman_c": "3.00e-10",
    "forman_m": "2.90",
    "k_c_mpa_sqrt_m": "68.0",
    "walker_c": "1.50e-11",
    "walker_m": "3.10",
    "walker_gamma": "0.68",
    "walker_gamma_neg": "0.25",
    "nasgro_c": "3.50e-11",
    "nasgro_n": "3.00",
    "nasgro_p": "0.50",
    "nasgro_q": "1.00",
    "nasgro_alpha": "2.0",
    "nasgro_smax_sigma0": "0.30",
    "delta_k_th0_mpa_sqrt_m": "3.20",
    "gamma_th": "0.70",
    "uts_mpa": "470.0",
    "ys_mpa": "345.0",
    "basquin_c": "1.0e12",
    "basquin_b": "3.50",
    "endurance_limit_mpa": "105.0",
}

SYNTHETIC_AL7075_T6_PCOE18_ASSUMPTION: dict[str, str] = {
    "material_id": "SYNTH-AL7075-T6-PCOE18-ASSUMPTION-01",
    "benchmark_anchor": "NASA PCoE #18 fatigue crack & spectrum benchmark (synthetic parameters)",
    "provenance_tag": "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY",
    "paris_c": "2.80e-11",
    "paris_m": "3.05",
    "forman_c": "4.20e-10",
    "forman_m": "2.85",
    "k_c_mpa_sqrt_m": "42.0",
    "walker_c": "2.80e-11",
    "walker_m": "3.05",
    "walker_gamma": "0.64",
    "walker_gamma_neg": "0.28",
    "nasgro_c": "6.20e-11",
    "nasgro_n": "2.95",
    "nasgro_p": "0.50",
    "nasgro_q": "1.00",
    "nasgro_alpha": "2.5",
    "nasgro_smax_sigma0": "0.30",
    "delta_k_th0_mpa_sqrt_m": "2.60",
    "gamma_th": "0.72",
    "uts_mpa": "560.0",
    "ys_mpa": "490.0",
    "basquin_c": "2.5e13",
    "basquin_b": "4.00",
    "endurance_limit_mpa": "130.0",
}

SYNTHETIC_TI6AL4V_COLD_DWELL_ASSUMPTION: dict[str, str] = {
    "material_id": "SYNTH-TI6AL4V-COLD-DWELL-ASSUMPTION-01",
    "benchmark_anchor": "Ti-6Al-4V cold-dwell rotor/fan fatigue benchmark (synthetic parameters)",
    "provenance_tag": "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY",
    "alloy_class": "Ti-6Al-4V",
    "paris_c": "6.50e-12",
    "paris_m": "3.25",
    "k_c_mpa_sqrt_m": "75.0",
    "delta_k_th0_mpa_sqrt_m": "4.50",
    "gamma_th": "0.65",
    "uts_mpa": "950.0",
    "ys_mpa": "880.0",
    "cold_dwell_temp_min_c": "-55.0",
    "cold_dwell_temp_max_c": "200.0",
    "cold_dwell_min_hold_s": "10.0",
    "cold_dwell_min_stress_ratio": "0.55",
}

DWELL_SUSCEPTIBLE_ALLOYS: frozenset[str] = frozenset(
    {"ti-6al-4v", "ti6al4v", "ti-6242", "ti6242", "near_alpha_titanium", "ti-834"}
)

SIF_UNITS: frozenset[str] = frozenset(
    {"MPa*sqrt(m)", "MPa*sqrt(mm)", "ksi*sqrt(in)", "psi*sqrt(in)", "Pa*sqrt(m)"}
)
STRESS_UNITS: frozenset[str] = frozenset({"Pa", "MPa", "GPa", "psi", "ksi"})


# ---------------------------------------------------------------------------
# Strict Pure-Decimal Parsing & Transcendental Primitives (prec=34 / guard 46)
# ---------------------------------------------------------------------------


def strict_decimal(value: Any, name: str = "value") -> Decimal:
    """Parse value strictly to finite Decimal; reject float, bool, NaN, sNaN, and Infinity."""
    if isinstance(value, bool):
        raise TypeError(f"{name}: bool is forbidden in pure-Decimal fatigue arithmetic")
    if isinstance(value, float):
        raise TypeError(f"{name}: Python float is forbidden in pure-Decimal fatigue arithmetic")
    d = to_decimal(value, name)
    if not d.is_finite():
        raise ValueError(f"{name}: non-finite Decimal ({d}) is forbidden")
    return d


def _dec_pow(base: Decimal, exp: Decimal) -> Decimal:
    """Pure-Decimal power ``base ** exp`` evaluated inside isolated guard precision."""
    base_d = to_decimal(base, "base")
    with isolated_decimal_context(prec=46):
        if base_d == ZERO:
            if exp > ZERO:
                return ZERO
            raise ValueError(f"Zero base raised to non-positive exponent ({exp}) is undefined")
        if base_d < ZERO:
            if exp == exp.to_integral_value():
                return base_d ** int(exp)
            raise ValueError(f"Negative base ({base_d}) raised to non-integer exponent ({exp})")
        return (base_d.ln() * exp).exp()


def _dec_sin_rad_reduced(x: Decimal) -> Decimal:
    """Pure-Decimal sine for |x| <= pi/4 via Taylor series (internal prec=46)."""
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
    """Pure-Decimal cosine for |x| <= pi/4 via Taylor series (internal prec=46)."""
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


def dec_cos_rad(x: Decimal) -> Decimal:
    """Pure-Decimal cosine for ``0 <= |x| < pi/2`` (used in Feddersen secant & Newman f(R))."""
    with isolated_decimal_context(prec=46):
        ax = abs(x)
        if ax >= HALF_PI_DEC:
            raise ValueError(f"dec_cos_rad domain requires |x| < pi/2; got {x}")
        quarter_pi = PI_DEC / FOUR
        if ax == ZERO:
            return ONE
        if ax > quarter_pi:
            return _dec_sin_rad_reduced(HALF_PI_DEC - ax)
        return _dec_cos_rad_reduced(ax)


# ---------------------------------------------------------------------------
# Stress Intensity Factor Unit Conversion & ISQ Kind-of-Quantity Guard
# ---------------------------------------------------------------------------


def _sif_unit_to_mpa_sqrt_m_factor(unit: str) -> Decimal:
    """Exact pure-Decimal conversion factor from ``unit`` to ``MPa*sqrt(m)`` (NIST SP 811)."""
    u = unit.strip()
    with isolated_decimal_context(prec=46):
        if u == "MPa*sqrt(m)":
            return ONE
        if u == "MPa*sqrt(mm)":
            return ONE / THOUSAND.sqrt()
        if u == "ksi*sqrt(in)":
            return KSI_TO_MPA * IN_TO_M.sqrt()
        if u == "psi*sqrt(in)":
            return PSI_TO_MPA * IN_TO_M.sqrt()
        if u == "Pa*sqrt(m)":
            return Decimal("1e-6")
    raise ValueError(f"Unknown stress intensity factor unit: {unit!r}")


def convert_stress_intensity(
    value: Decimal | int | str,
    source_unit: str,
    target_unit: str,
) -> Decimal:
    """Convert a stress intensity factor strictly in Decimal (prec=34, NIST SP 811).

    Exact physical factors:
      - ``1 MPa*sqrt(m) = sqrt(1000) MPa*sqrt(mm) ~= 31.62277660168379... MPa*sqrt(mm)``
      - ``1 ksi*sqrt(in) = 6.894757293168361 * sqrt(0.0254) MPa*sqrt(m) ~= 1.0988434263...``
    """
    val = strict_decimal(value, "value")
    src = source_unit.strip()
    dst = target_unit.strip()
    if src in STRESS_UNITS or dst in STRESS_UNITS:
        raise ValueError(
            f"{FATIGUE_ERROR_SIF_STRESS_KOQ}: cannot convert stress/SIF ({src} -> {dst})"
        )
    if src not in SIF_UNITS or dst not in SIF_UNITS:
        raise ValueError(f"Unsupported SIF unit pair: {src!r} -> {dst!r}")
    with isolated_decimal_context(prec=46):
        val_mpa_sqrt_m = val * _sif_unit_to_mpa_sqrt_m_factor(src)
        converted = val_mpa_sqrt_m / _sif_unit_to_mpa_sqrt_m_factor(dst)
    with isolated_decimal_context(prec=34):
        return +converted


def check_fatigue_unit_pair(source_unit: str, target_unit: str) -> dict[str, Any]:
    """Check ISQ dimensional & Kind-of-Quantity compatibility for fatigue & fracture units."""
    src = source_unit.strip()
    dst = target_unit.strip()
    if src in SIF_UNITS and dst in SIF_UNITS:
        return {
            "compatible": True,
            "source_unit": src,
            "target_unit": dst,
            "kind_of_quantity": "stress_intensity_factor",
            "error_code": None,
        }
    if (src in SIF_UNITS and dst in STRESS_UNITS) or (src in STRESS_UNITS and dst in SIF_UNITS):
        return {
            "compatible": False,
            "source_unit": src,
            "target_unit": dst,
            "kind_of_quantity": "collision_sif_vs_stress",
            "error_code": FATIGUE_ERROR_SIF_STRESS_KOQ,
        }
    chk = check_isq_compatibility(src, dst)
    err = None if chk.compatible else FATIGUE_ERROR_SIF_STRESS_KOQ
    return {
        "compatible": chk.compatible,
        "source_unit": src,
        "target_unit": dst,
        "kind_of_quantity": chk.reason,
        "error_code": err,
    }


# ---------------------------------------------------------------------------
# LEFM Geometry Factor, Stress Intensity Factors & Critical Crack Length
# ---------------------------------------------------------------------------


def compute_geometry_factor_y(
    a_m: Decimal | int | str,
    *,
    geometry: str = "infinite_plate",
    width_w_m: Decimal | int | str | None = None,
) -> Decimal:
    """Compute dimensionless LEFM geometry factor ``Y(a/W)`` in pure Decimal."""
    a = strict_decimal(a_m, "a_m")
    if a <= ZERO:
        raise ValueError(f"Crack length a_m must be strictly positive; got {a}")
    geom = geometry.strip().lower()
    with isolated_decimal_context(prec=46):
        if geom == "infinite_plate":
            return ONE
        if width_w_m is None:
            raise ValueError(f"width_w_m is required for finite-width geometry {geometry!r}")
        w = strict_decimal(width_w_m, "width_w_m")
        if w <= ZERO:
            raise ValueError(f"Plate width width_w_m must be strictly positive; got {w}")
        if geom == "center_crack_mt":
            # Virkler 2024-T3 M(T) center-crack panel: Feddersen secant formula
            ratio_2a_w = (TWO * a) / w
            if ratio_2a_w >= Decimal("0.85"):
                raise ValueError(
                    f"center_crack_mt requires 2a/W < 0.85 (Feddersen validity); got {ratio_2a_w}"
                )
            cos_val = dec_cos_rad(PI_DEC * a / w)
            res = (ONE / cos_val).sqrt()
        elif geom == "edge_crack_set":
            # Single-edge tension SE(T) Tada / Brown-Srawley polynomial (valid a/W <= 0.60)
            xi = a / w
            if xi > Decimal("0.60"):
                raise ValueError(
                    f"edge_crack_set requires a/W <= 0.60 (Tada polynomial validity); got {xi}"
                )
            res = (
                Decimal("1.12")
                - Decimal("0.231") * xi
                + Decimal("10.55") * (xi**2)
                - Decimal("21.72") * (xi**3)
                + Decimal("30.39") * (xi**4)
            )
        else:
            raise ValueError(f"Unsupported LEFM geometry: {geometry!r}")
    with isolated_decimal_context(prec=34):
        return +res


def compute_stress_intensity_factors(
    a_m: Decimal | int | str,
    sigma_max_mpa: Decimal | int | str,
    sigma_min_mpa: Decimal | int | str,
    *,
    geometry: str = "infinite_plate",
    width_w_m: Decimal | int | str | None = None,
) -> dict[str, Decimal]:
    """Compute ``K_max``, ``K_min``, ``Delta_K`` (full & tensile), ``R``, and ``Y(a/W)``."""
    a = strict_decimal(a_m, "a_m")
    s_max = strict_decimal(sigma_max_mpa, "sigma_max_mpa")
    s_min = strict_decimal(sigma_min_mpa, "sigma_min_mpa")
    if s_max <= ZERO:
        raise ValueError(f"sigma_max_mpa must be strictly positive; got {s_max}")
    if s_min >= s_max:
        raise ValueError(f"sigma_min_mpa ({s_min}) must be strictly less than sigma_max ({s_max})")
    y_val = compute_geometry_factor_y(a, geometry=geometry, width_w_m=width_w_m)
    with isolated_decimal_context(prec=46):
        r_ratio = s_min / s_max
        sqrt_pi_a = (PI_DEC * a).sqrt()
        k_max = y_val * s_max * sqrt_pi_a
        k_min = y_val * s_min * sqrt_pi_a
        dk_full = k_max - k_min
        dk_tensile = k_max - (k_min if k_min > ZERO else ZERO)
    with isolated_decimal_context(prec=34):
        return {
            "a_m": +a,
            "r_ratio": +r_ratio,
            "geometry_factor_y": +y_val,
            "k_max_mpa_sqrt_m": +k_max,
            "k_min_mpa_sqrt_m": +k_min,
            "delta_k_full_mpa_sqrt_m": +dk_full,
            "delta_k_tensile_mpa_sqrt_m": +dk_tensile,
        }


def compute_critical_crack_length(
    sigma_max_mpa: Decimal | int | str,
    k_c_mpa_sqrt_m: Decimal | int | str,
    *,
    geometry: str = "infinite_plate",
    width_w_m: Decimal | int | str | None = None,
) -> Decimal:
    """Compute critical crack length ``a_c`` (m) where ``K_max(a_c) = K_c`` in pure Decimal."""
    s_max = strict_decimal(sigma_max_mpa, "sigma_max_mpa")
    k_c = strict_decimal(k_c_mpa_sqrt_m, "k_c_mpa_sqrt_m")
    if s_max <= ZERO or k_c <= ZERO:
        raise ValueError("sigma_max_mpa and k_c_mpa_sqrt_m must be strictly positive")
    geom = geometry.strip().lower()
    with isolated_decimal_context(prec=46):
        if geom == "infinite_plate":
            ac = ((k_c / s_max) ** 2) / PI_DEC
        else:
            if width_w_m is None:
                raise ValueError(f"width_w_m is required for geometry {geometry!r}")
            w = strict_decimal(width_w_m, "width_w_m")
            if w <= ZERO:
                raise ValueError("width_w_m must be strictly positive")
            a_hi_bound = (
                w * Decimal("0.4249") if geom == "center_crack_mt" else w * Decimal("0.5999")
            )
            lo = Decimal("1e-12")
            hi = a_hi_bound
            y_hi = compute_geometry_factor_y(hi, geometry=geom, width_w_m=w)
            k_hi = y_hi * s_max * (PI_DEC * hi).sqrt()
            if k_hi <= k_c:
                ac = hi
            else:
                for _ in range(90):
                    mid = (lo + hi) * HALF
                    y_mid = compute_geometry_factor_y(mid, geometry=geom, width_w_m=w)
                    k_mid = y_mid * s_max * (PI_DEC * mid).sqrt()
                    if k_mid < k_c:
                        lo = mid
                    else:
                        hi = mid
                ac = (lo + hi) * HALF
    with isolated_decimal_context(prec=34):
        return +ac


# ---------------------------------------------------------------------------
# Newman Crack-Opening Function f(R), Threshold Delta_K_th(R) & da/dN Laws
# ---------------------------------------------------------------------------


def compute_newman_closure_f(
    r_ratio: Decimal | int | str,
    *,
    alpha: Decimal | int | str = Decimal("2.0"),
    smax_over_sigma0: Decimal | int | str = Decimal("0.30"),
) -> Decimal:
    """Compute pure-Decimal Newman (1984) crack-opening function ``f = K_op / K_max``.

    Valid across ``-2.0 <= R < 1.0``:
      - ``R >= 0``: ``f = max(R, A0 + A1*R + A2*R^2 + A3*R^3)``
      - ``-2 <= R < 0``: ``f = A0 + A1*R`` (captures compressive wake-plasticity flattening
        so ``f(R < 0) < f(0) = A0``, accelerating crack growth relative to ``R = 0``).
    """
    r = strict_decimal(r_ratio, "r_ratio")
    alp = strict_decimal(alpha, "alpha")
    s_ratio = strict_decimal(smax_over_sigma0, "smax_over_sigma0")
    if r < Decimal("-2") or r >= ONE:
        raise ValueError(f"Newman closure f(R) requires -2 <= R < 1; got R={r}")
    if alp < ONE or alp > Decimal("3"):
        raise ValueError(f"Newman constraint factor alpha must be in [1, 3]; got {alp}")
    if s_ratio <= ZERO or s_ratio >= Decimal("0.95"):
        raise ValueError(f"smax_over_sigma0 must be in (0, 0.95); got {s_ratio}")

    with isolated_decimal_context(prec=46):
        cos_arg = HALF_PI_DEC * s_ratio
        cos_val = dec_cos_rad(cos_arg)
        a0 = (Decimal("0.825") - Decimal("0.34") * alp + Decimal("0.05") * (alp**2)) * _dec_pow(
            cos_val, ONE / alp
        )
        a1 = (Decimal("0.415") - Decimal("0.071") * alp) * s_ratio
        a3 = TWO * a0 + a1 - ONE
        a2 = ONE - a0 - a1 - a3
        if r >= ZERO:
            poly = a0 + a1 * r + a2 * (r**2) + a3 * (r**3)
            f_val = poly if poly > r else r
        else:
            f_val = a0 + a1 * r
            if f_val < r:
                f_val = r
            if f_val < ZERO:
                f_val = ZERO
    with isolated_decimal_context(prec=34):
        return +f_val


def compute_threshold_delta_k_th(
    delta_k_th0_mpa_sqrt_m: Decimal | int | str,
    r_ratio: Decimal | int | str,
    *,
    gamma_th: Decimal | int | str = Decimal("0.70"),
) -> Decimal:
    """Compute R-dependent threshold ``Delta_K_th(R)`` (MPa*sqrt(m)) in pure Decimal.

    For ``R >= 0``: ``Delta_K_th(R) = Delta_K_th0 * (1 - R)^gamma_th`` (decreases with high R).
    For ``R < 0``: ``Delta_K_th(R) = Delta_K_th0`` (conservative: no unconservative arrest credit).
    """
    th0 = strict_decimal(delta_k_th0_mpa_sqrt_m, "delta_k_th0_mpa_sqrt_m")
    r = strict_decimal(r_ratio, "r_ratio")
    g_th = strict_decimal(gamma_th, "gamma_th")
    if th0 < ZERO:
        raise ValueError(f"delta_k_th0_mpa_sqrt_m must be >= 0; got {th0}")
    if r >= ONE:
        raise ValueError(f"r_ratio must be < 1; got {r}")
    if g_th < ZERO:
        raise ValueError(f"gamma_th must be >= 0; got {g_th}")
    if th0 == ZERO:
        return ZERO
    with isolated_decimal_context(prec=46):
        val = th0 * _dec_pow(ONE - r, g_th) if r >= ZERO else th0
    with isolated_decimal_context(prec=34):
        return +val


def compute_da_dn(
    law: str,
    a_m: Decimal | int | str,
    sigma_max_mpa: Decimal | int | str,
    sigma_min_mpa: Decimal | int | str,
    *,
    c_coeff: Decimal | int | str,
    m_exp: Decimal | int | str,
    k_c_mpa_sqrt_m: Decimal | int | str | None = None,
    delta_k_th0_mpa_sqrt_m: Decimal | int | str = ZERO,
    walker_gamma: Decimal | int | str = Decimal("0.68"),
    walker_gamma_neg: Decimal | int | str = Decimal("0.25"),
    nasgro_p: Decimal | int | str = Decimal("0.50"),
    nasgro_q: Decimal | int | str = Decimal("1.00"),
    nasgro_alpha: Decimal | int | str = Decimal("2.0"),
    nasgro_smax_sigma0: Decimal | int | str = Decimal("0.30"),
    gamma_th: Decimal | int | str = Decimal("0.70"),
    geometry: str = "infinite_plate",
    width_w_m: Decimal | int | str | None = None,
    enforce_threshold: bool = True,
) -> dict[str, Any]:
    """Compute fatigue crack growth rate ``da/dN`` (m/cycle) in pure Decimal (prec=34).

    Supported laws:
      - ``"paris"``: ``da/dN = C * (Delta_K_tensile)^m``
      - ``"forman"``: ``da/dN = C * (Delta_K_tensile)^m / ((1 - R) * K_c - Delta_K_tensile)``
        (for ``R >= 0``; for ``R < 0``, uses ``K_c - K_max`` denominator scaled by ``(1 - R)``
        and flags negative-R Forman domain).
      - ``"walker"``:
          * ``R >= 0``: ``Delta_K_eff = K_max * (1 - R)^gamma = Delta_K * (1 - R)^(gamma - 1)``
          * ``R < 0``: ``Delta_K_eff = K_max * (1 - R)^gamma_neg`` (``gamma_neg > 0`` captures
            compressive wake-plasticity flattening so ``Delta_K_eff(R < 0) > K_max``)
          * ``da/dN = C * (Delta_K_eff)^m``
      - ``"nasgro"``:
          * ``Delta_K_eff = ((1 - f(R)) / (1 - R)) * Delta_K_full = (1 - f(R)) * K_max``
          * ``da/dN = C * (Delta_K_eff)^m * (1 - Delta_K_th(R)/Delta_K_tensile)^p
            / (1 - K_max/K_c)^q``
    """
    law_norm = law.strip().lower()
    if law_norm not in ("paris", "forman", "walker", "nasgro"):
        raise ValueError(f"Unsupported crack growth law: {law!r}")

    c_d = strict_decimal(c_coeff, "c_coeff")
    m_d = strict_decimal(m_exp, "m_exp")
    if c_d <= ZERO or m_d <= ZERO:
        raise ValueError("Crack growth constants c_coeff and m_exp must be strictly positive")

    sif = compute_stress_intensity_factors(
        a_m, sigma_max_mpa, sigma_min_mpa, geometry=geometry, width_w_m=width_w_m
    )
    k_max = sif["k_max_mpa_sqrt_m"]
    r_val = sif["r_ratio"]
    dk_tensile = sif["delta_k_tensile_mpa_sqrt_m"]
    dk_full = sif["delta_k_full_mpa_sqrt_m"]
    y_val = sif["geometry_factor_y"]

    k_c = strict_decimal(k_c_mpa_sqrt_m, "k_c_mpa_sqrt_m") if k_c_mpa_sqrt_m is not None else None
    if law_norm in ("forman", "nasgro") and (k_c is None or k_c <= ZERO):
        raise ValueError(f"{law_norm} law requires strictly positive k_c_mpa_sqrt_m")

    dk_th = (
        compute_threshold_delta_k_th(delta_k_th0_mpa_sqrt_m, r_val, gamma_th=gamma_th)
        if enforce_threshold
        else ZERO
    )

    unstable = k_c is not None and k_max >= k_c
    closure_f: Decimal | None = None

    with isolated_decimal_context(prec=46):
        if law_norm == "paris":
            dk_eff = dk_tensile
            arrested = enforce_threshold and dk_th > ZERO and dk_tensile <= dk_th
            da_dn = ZERO if (unstable or arrested) else c_d * _dec_pow(dk_eff, m_d)
        elif law_norm == "forman":
            assert k_c is not None
            dk_eff = dk_tensile
            arrested = enforce_threshold and dk_th > ZERO and dk_tensile <= dk_th
            # Denominator (1 - R)*K_c - Delta_K = (1 - R)*(K_c - K_max) for R >= 0
            denom = (ONE - r_val) * (k_c - k_max) if r_val >= ZERO else (k_c - k_max)
            if unstable or denom <= ZERO:
                unstable = True
                da_dn = ZERO
            elif arrested:
                da_dn = ZERO
            else:
                da_dn = c_d * _dec_pow(dk_eff, m_d) / denom
        elif law_norm == "walker":
            g_pos = strict_decimal(walker_gamma, "walker_gamma")
            g_neg = strict_decimal(walker_gamma_neg, "walker_gamma_neg")
            if g_pos <= ZERO or g_pos > ONE:
                raise ValueError(f"walker_gamma must be in (0, 1]; got {g_pos}")
            if g_neg < ZERO or g_neg > ONE:
                raise ValueError(f"walker_gamma_neg must be in [0, 1]; got {g_neg}")
            if r_val >= ZERO:
                dk_eff = k_max * _dec_pow(ONE - r_val, g_pos)
            else:
                # Negative R: compressive wake crushing gives (1 - R)^gamma_neg > 1
                dk_eff = k_max * _dec_pow(ONE - r_val, g_neg)
            arrested = enforce_threshold and dk_th > ZERO and dk_tensile <= dk_th
            da_dn = ZERO if (unstable or arrested) else c_d * _dec_pow(dk_eff, m_d)
        else:
            # NASGRO: Forman-Newman-de Koning equation
            assert k_c is not None
            p_exp = strict_decimal(nasgro_p, "nasgro_p")
            q_exp = strict_decimal(nasgro_q, "nasgro_q")
            if p_exp < ZERO or q_exp < ZERO:
                raise ValueError("nasgro_p and nasgro_q must be non-negative")
            closure_f = compute_newman_closure_f(
                r_val, alpha=nasgro_alpha, smax_over_sigma0=nasgro_smax_sigma0
            )
            # ((1 - f)/(1 - R)) * Delta_K_full == (1 - f) * K_max algebraically for all R < 1
            dk_eff = ((ONE - closure_f) / (ONE - r_val)) * dk_full
            arrested = enforce_threshold and dk_th > ZERO and dk_tensile <= dk_th
            if unstable or arrested:
                da_dn = ZERO
            else:
                th_factor = (
                    _dec_pow(ONE - (dk_th / dk_tensile), p_exp)
                    if (enforce_threshold and dk_th > ZERO)
                    else ONE
                )
                kc_factor = _dec_pow(ONE - (k_max / k_c), q_exp)
                da_dn = c_d * _dec_pow(dk_eff, m_d) * th_factor / kc_factor

    with isolated_decimal_context(prec=34):
        return {
            "law": law_norm,
            "a_m": sif["a_m"],
            "r_ratio": +r_val,
            "geometry_factor_y": +y_val,
            "k_max_mpa_sqrt_m": +k_max,
            "delta_k_tensile_mpa_sqrt_m": +dk_tensile,
            "delta_k_full_mpa_sqrt_m": +dk_full,
            "delta_k_eff_mpa_sqrt_m": +dk_eff,
            "delta_k_th_mpa_sqrt_m": +dk_th,
            "closure_f": (+closure_f if closure_f is not None else None),
            "arrested": arrested,
            "unstable_fracture": unstable,
            "da_dn_m_per_cycle": +da_dn,
        }


# ---------------------------------------------------------------------------
# Closed-Form Analytical & Deterministic Pure-Decimal Quadrature Integrators
# ---------------------------------------------------------------------------


def integrate_paris_walker_analytical(
    a0_m: Decimal | int | str,
    af_m: Decimal | int | str,
    sigma_max_mpa: Decimal | int | str,
    sigma_min_mpa: Decimal | int | str,
    *,
    c_coeff: Decimal | int | str,
    m_exp: Decimal | int | str,
    law: str = "paris",
    walker_gamma: Decimal | int | str = Decimal("0.68"),
    walker_gamma_neg: Decimal | int | str = Decimal("0.25"),
    y_const: Decimal | int | str = ONE,
) -> dict[str, Decimal]:
    """Exact closed-form analytical integral for Paris/Walker crack growth with constant ``Y``.

    For ``da/dN = C * (Y * sigma_eff * sqrt(pi * a))^m``:
      - ``m != 2``:
        ``N = (a_f^(1 - m/2) - a_0^(1 - m/2)) / (C * (Y*sigma_eff*sqrt(pi))^m * (1 - m/2))``
      - ``m == 2``: ``N = ln(a_f / a_0) / (C * (Y*sigma_eff*sqrt(pi))^2)``
    """
    a0 = strict_decimal(a0_m, "a0_m")
    af = strict_decimal(af_m, "af_m")
    s_max = strict_decimal(sigma_max_mpa, "sigma_max_mpa")
    s_min = strict_decimal(sigma_min_mpa, "sigma_min_mpa")
    c_d = strict_decimal(c_coeff, "c_coeff")
    m_d = strict_decimal(m_exp, "m_exp")
    y_d = strict_decimal(y_const, "y_const")
    law_norm = law.strip().lower()
    if law_norm not in ("paris", "walker"):
        raise ValueError("Analytical closed-form supports 'paris' or 'walker' with constant Y")
    if a0 <= ZERO or af <= a0:
        raise ValueError(f"Requires 0 < a0_m < af_m; got a0={a0}, af={af}")
    if s_max <= ZERO or s_min >= s_max or c_d <= ZERO or m_d <= ZERO or y_d <= ZERO:
        raise ValueError("Invalid positive physical parameters for analytical Paris/Walker")

    with isolated_decimal_context(prec=46):
        r_val = s_min / s_max
        if law_norm == "paris":
            s_eff = s_max - (s_min if s_min > ZERO else ZERO)
        else:
            g_pos = strict_decimal(walker_gamma, "walker_gamma")
            g_neg = strict_decimal(walker_gamma_neg, "walker_gamma_neg")
            if r_val >= ZERO:
                s_eff = s_max * _dec_pow(ONE - r_val, g_pos)
            else:
                s_eff = s_max * _dec_pow(ONE - r_val, g_neg)

        pref = c_d * _dec_pow(y_d * s_eff * PI_DEC.sqrt(), m_d)
        if m_d == TWO:
            n_cycles = (af / a0).ln() / pref
        else:
            exp_p = ONE - (m_d * HALF)
            n_cycles = (_dec_pow(af, exp_p) - _dec_pow(a0, exp_p)) / (pref * exp_p)

    with isolated_decimal_context(prec=34):
        return {
            "a0_m": +a0,
            "af_m": +af,
            "r_ratio": +r_val,
            "sigma_eff_mpa": +s_eff,
            "cycles_n_f": (+n_cycles).quantize(Q4, rounding=ROUND_FLOOR),
            "cycles_n_f_exact": +n_cycles,
        }


def compute_paris_walker_a_of_n_analytical(
    a0_m: Decimal | int | str,
    n_cycles: Decimal | int | str,
    sigma_max_mpa: Decimal | int | str,
    sigma_min_mpa: Decimal | int | str,
    *,
    c_coeff: Decimal | int | str,
    m_exp: Decimal | int | str,
    law: str = "paris",
    walker_gamma: Decimal | int | str = Decimal("0.68"),
    walker_gamma_neg: Decimal | int | str = Decimal("0.25"),
    y_const: Decimal | int | str = ONE,
) -> Decimal:
    """Exact closed-form ``a(N)`` for constant-``Y`` Paris or Walker crack growth."""
    a0 = strict_decimal(a0_m, "a0_m")
    n_d = strict_decimal(n_cycles, "n_cycles")
    s_max = strict_decimal(sigma_max_mpa, "sigma_max_mpa")
    s_min = strict_decimal(sigma_min_mpa, "sigma_min_mpa")
    c_d = strict_decimal(c_coeff, "c_coeff")
    m_d = strict_decimal(m_exp, "m_exp")
    y_d = strict_decimal(y_const, "y_const")
    if a0 <= ZERO or n_d < ZERO:
        raise ValueError("Requires a0_m > 0 and n_cycles >= 0")
    if n_d == ZERO:
        return a0
    law_norm = law.strip().lower()
    if law_norm not in ("paris", "walker"):
        raise ValueError("Analytical a(N) supports 'paris' or 'walker'")

    with isolated_decimal_context(prec=46):
        r_val = s_min / s_max
        if law_norm == "paris":
            s_eff = s_max - (s_min if s_min > ZERO else ZERO)
        else:
            g_pos = strict_decimal(walker_gamma, "walker_gamma")
            g_neg = strict_decimal(walker_gamma_neg, "walker_gamma_neg")
            s_eff = (
                s_max * _dec_pow(ONE - r_val, g_pos)
                if r_val >= ZERO
                else s_max * _dec_pow(ONE - r_val, g_neg)
            )
        pref = c_d * _dec_pow(y_d * s_eff * PI_DEC.sqrt(), m_d)
        if m_d == TWO:
            a_n = a0 * (pref * n_d).exp()
        else:
            exp_p = ONE - (m_d * HALF)
            inner = _dec_pow(a0, exp_p) + exp_p * pref * n_d
            if inner <= ZERO:
                raise ValueError("Crack length diverged to infinity before target n_cycles")
            a_n = _dec_pow(inner, ONE / exp_p)
    with isolated_decimal_context(prec=34):
        return +a_n


def integrate_crack_growth_cycles(
    law: str,
    a0_m: Decimal | int | str,
    af_m: Decimal | int | str | None,
    sigma_max_mpa: Decimal | int | str,
    sigma_min_mpa: Decimal | int | str,
    *,
    c_coeff: Decimal | int | str,
    m_exp: Decimal | int | str,
    k_c_mpa_sqrt_m: Decimal | int | str | None = None,
    delta_k_th0_mpa_sqrt_m: Decimal | int | str = ZERO,
    walker_gamma: Decimal | int | str = Decimal("0.68"),
    walker_gamma_neg: Decimal | int | str = Decimal("0.25"),
    nasgro_p: Decimal | int | str = Decimal("0.50"),
    nasgro_q: Decimal | int | str = Decimal("1.00"),
    nasgro_alpha: Decimal | int | str = Decimal("2.0"),
    nasgro_smax_sigma0: Decimal | int | str = Decimal("0.30"),
    gamma_th: Decimal | int | str = Decimal("0.70"),
    geometry: str = "infinite_plate",
    width_w_m: Decimal | int | str | None = None,
    enforce_threshold: bool = True,
    n_panels: int = 64,
) -> dict[str, Any]:
    """Deterministic pure-Decimal composite Simpson quadrature for ``N_f`` (cycles to ``a_f``).

    Integrates ``N = integral_{a_0}^{a_upper} da / (da/dN(a))`` where ``a_upper = min(a_f, a_c)``.
    Computes both ``n_panels`` and ``n_panels // 2`` composite Simpson estimates to emit a
    deterministic Richardson error indicator ``quadrature_rel_error_est``.
    """
    if isinstance(n_panels, bool) or n_panels < 4 or n_panels % 2 != 0:
        raise ValueError("n_panels must be an even integer >= 4")
    a0 = strict_decimal(a0_m, "a0_m")
    if a0 <= ZERO:
        raise ValueError(f"a0_m must be strictly positive; got {a0}")

    a_c: Decimal | None = None
    if k_c_mpa_sqrt_m is not None:
        a_c = compute_critical_crack_length(
            sigma_max_mpa, k_c_mpa_sqrt_m, geometry=geometry, width_w_m=width_w_m
        )

    if af_m is None:
        if a_c is None:
            raise ValueError("Either af_m or k_c_mpa_sqrt_m must be provided")
        a_upper = a_c
    else:
        af = strict_decimal(af_m, "af_m")
        a_upper = af if (a_c is None or af <= a_c) else a_c

    if a_upper <= a0:
        return {
            "law": law.strip().lower(),
            "a0_m": a0,
            "a_upper_m": a_upper,
            "a_c_m": a_c,
            "arrested": False,
            "immediate_fracture": True,
            "cycles_n_f": ZERO.quantize(Q4, rounding=ROUND_FLOOR),
            "quadrature_rel_error_est": ZERO.quantize(Q8, rounding=ROUND_CEILING),
        }

    # Check initial arrest or immediate fracture
    init_rate = compute_da_dn(
        law,
        a0,
        sigma_max_mpa,
        sigma_min_mpa,
        c_coeff=c_coeff,
        m_exp=m_exp,
        k_c_mpa_sqrt_m=k_c_mpa_sqrt_m,
        delta_k_th0_mpa_sqrt_m=delta_k_th0_mpa_sqrt_m,
        walker_gamma=walker_gamma,
        walker_gamma_neg=walker_gamma_neg,
        nasgro_p=nasgro_p,
        nasgro_q=nasgro_q,
        nasgro_alpha=nasgro_alpha,
        nasgro_smax_sigma0=nasgro_smax_sigma0,
        gamma_th=gamma_th,
        geometry=geometry,
        width_w_m=width_w_m,
        enforce_threshold=enforce_threshold,
    )
    if init_rate["unstable_fracture"]:
        return {
            "law": law.strip().lower(),
            "a0_m": a0,
            "a_upper_m": a_upper,
            "a_c_m": a_c,
            "arrested": False,
            "immediate_fracture": True,
            "cycles_n_f": ZERO.quantize(Q4, rounding=ROUND_FLOOR),
            "quadrature_rel_error_est": ZERO.quantize(Q8, rounding=ROUND_CEILING),
        }
    if init_rate["arrested"]:
        return {
            "law": law.strip().lower(),
            "a0_m": a0,
            "a_upper_m": a_upper,
            "a_c_m": a_c,
            "arrested": True,
            "immediate_fracture": False,
            "cycles_n_f": None,
            "quadrature_rel_error_est": ZERO.quantize(Q8, rounding=ROUND_CEILING),
        }

    def _eval_dn_da(a_val: Decimal) -> Decimal:
        res = compute_da_dn(
            law,
            a_val,
            sigma_max_mpa,
            sigma_min_mpa,
            c_coeff=c_coeff,
            m_exp=m_exp,
            k_c_mpa_sqrt_m=k_c_mpa_sqrt_m,
            delta_k_th0_mpa_sqrt_m=delta_k_th0_mpa_sqrt_m,
            walker_gamma=walker_gamma,
            walker_gamma_neg=walker_gamma_neg,
            nasgro_p=nasgro_p,
            nasgro_q=nasgro_q,
            nasgro_alpha=nasgro_alpha,
            nasgro_smax_sigma0=nasgro_smax_sigma0,
            gamma_th=gamma_th,
            geometry=geometry,
            width_w_m=width_w_m,
            enforce_threshold=enforce_threshold,
        )
        if res["unstable_fracture"]:
            # At K_max -> K_c, da/dN -> inf so integrand dN/da = 1/(da/dN) -> 0 smoothly
            return ZERO
        rate = res["da_dn_m_per_cycle"]
        if rate <= ZERO:
            raise ValueError(f"Zero crack growth rate encountered mid-interval at a={a_val}")
        return ONE / rate

    with isolated_decimal_context(prec=46):
        h = (a_upper - a0) / Decimal(n_panels)
        nodes = [a0 + h * Decimal(i) for i in range(n_panels)] + [a_upper]
        f_vals = [_eval_dn_da(x) for x in nodes]

        # Fine composite Simpson on n_panels
        sum_odd = sum(f_vals[1:n_panels:2], ZERO)
        sum_even = sum(f_vals[2:n_panels:2], ZERO)
        n_fine = (h / THREE) * (f_vals[0] + f_vals[-1] + FOUR * sum_odd + TWO * sum_even)

        # Coarse composite Simpson on n_panels // 2 (reusing even nodes)
        coarse_vals = f_vals[::2]
        n_coarse_panels = n_panels // 2
        h_c = TWO * h
        c_odd = sum(coarse_vals[1:n_coarse_panels:2], ZERO)
        c_even = sum(coarse_vals[2:n_coarse_panels:2], ZERO)
        n_coarse = (h_c / THREE) * (coarse_vals[0] + coarse_vals[-1] + FOUR * c_odd + TWO * c_even)

        rel_err = abs(n_fine - n_coarse) / (Decimal("15") * abs(n_fine)) if n_fine > ZERO else ZERO

    with isolated_decimal_context(prec=34):
        return {
            "law": law.strip().lower(),
            "a0_m": +a0,
            "a_upper_m": +a_upper,
            "a_c_m": (+a_c if a_c is not None else None),
            "r_ratio": init_rate["r_ratio"],
            "arrested": False,
            "immediate_fracture": False,
            "cycles_n_f": (+n_fine).quantize(Q4, rounding=ROUND_FLOOR),
            "cycles_n_f_exact": +n_fine,
            "quadrature_rel_error_est": (+rel_err).quantize(Q8, rounding=ROUND_CEILING),
        }


def propagate_crack_a_of_n(
    law: str,
    a0_m: Decimal | int | str,
    n_cycles: Decimal | int | str,
    sigma_max_mpa: Decimal | int | str,
    sigma_min_mpa: Decimal | int | str,
    *,
    c_coeff: Decimal | int | str,
    m_exp: Decimal | int | str,
    k_c_mpa_sqrt_m: Decimal | int | str | None = None,
    delta_k_th0_mpa_sqrt_m: Decimal | int | str = ZERO,
    walker_gamma: Decimal | int | str = Decimal("0.68"),
    walker_gamma_neg: Decimal | int | str = Decimal("0.25"),
    nasgro_p: Decimal | int | str = Decimal("0.50"),
    nasgro_q: Decimal | int | str = Decimal("1.00"),
    nasgro_alpha: Decimal | int | str = Decimal("2.0"),
    nasgro_smax_sigma0: Decimal | int | str = Decimal("0.30"),
    gamma_th: Decimal | int | str = Decimal("0.70"),
    geometry: str = "infinite_plate",
    width_w_m: Decimal | int | str | None = None,
    enforce_threshold: bool = True,
    n_steps: int = 80,
) -> dict[str, Any]:
    """Deterministic pure-Decimal RK4 forward integration for crack length ``a(N)``."""
    if isinstance(n_steps, bool) or n_steps < 1:
        raise ValueError("n_steps must be an integer >= 1")
    a_curr = strict_decimal(a0_m, "a0_m")
    n_target = strict_decimal(n_cycles, "n_cycles")
    if a_curr <= ZERO or n_target < ZERO:
        raise ValueError("Requires a0_m > 0 and n_cycles >= 0")

    a_c = (
        compute_critical_crack_length(
            sigma_max_mpa, k_c_mpa_sqrt_m, geometry=geometry, width_w_m=width_w_m
        )
        if k_c_mpa_sqrt_m is not None
        else None
    )
    geom = geometry.strip().lower()
    w_lim: Decimal | None = None
    if geom != "infinite_plate" and width_w_m is not None:
        w_d = strict_decimal(width_w_m, "width_w_m")
        w_lim = w_d * Decimal("0.4249") if geom == "center_crack_mt" else w_d * Decimal("0.5999")

    a_stop = a_c
    if w_lim is not None and (a_stop is None or w_lim < a_stop):
        a_stop = w_lim

    def _rate(a_val: Decimal) -> tuple[Decimal, bool, bool]:
        if a_stop is not None and a_val >= a_stop:
            return (ZERO, False, True)
        res = compute_da_dn(
            law,
            a_val,
            sigma_max_mpa,
            sigma_min_mpa,
            c_coeff=c_coeff,
            m_exp=m_exp,
            k_c_mpa_sqrt_m=k_c_mpa_sqrt_m,
            delta_k_th0_mpa_sqrt_m=delta_k_th0_mpa_sqrt_m,
            walker_gamma=walker_gamma,
            walker_gamma_neg=walker_gamma_neg,
            nasgro_p=nasgro_p,
            nasgro_q=nasgro_q,
            nasgro_alpha=nasgro_alpha,
            nasgro_smax_sigma0=nasgro_smax_sigma0,
            gamma_th=gamma_th,
            geometry=geometry,
            width_w_m=width_w_m,
            enforce_threshold=enforce_threshold,
        )
        return (res["da_dn_m_per_cycle"], bool(res["arrested"]), bool(res["unstable_fracture"]))

    fractured = False
    arrested = False
    cycles_done = ZERO

    with isolated_decimal_context(prec=46):
        if n_target > ZERO:
            dn = n_target / Decimal(n_steps)
            for _ in range(n_steps):
                k1, arr1, frac1 = _rate(a_curr)
                if frac1:
                    fractured = True
                    break
                if arr1:
                    arrested = True
                    cycles_done = n_target
                    break
                k2, _, frac2 = _rate(a_curr + HALF * dn * k1)
                if frac2:
                    fractured = True
                    a_curr = a_stop if a_stop is not None else a_curr
                    break
                k3, _, frac3 = _rate(a_curr + HALF * dn * k2)
                if frac3:
                    fractured = True
                    a_curr = a_stop if a_stop is not None else a_curr
                    break
                k4, _, frac4 = _rate(a_curr + dn * k3)
                if frac4:
                    fractured = True
                    a_curr = a_stop if a_stop is not None else a_curr
                    break
                a_next = a_curr + (dn / SIX) * (k1 + TWO * k2 + TWO * k3 + k4)
                if a_stop is not None and a_next >= a_stop:
                    fractured = True
                    a_curr = a_stop
                    cycles_done += dn
                    break
                a_curr = a_next
                cycles_done += dn

    final_sif = compute_stress_intensity_factors(
        a_curr if (a_stop is None or a_curr < a_stop) else a_stop * Decimal("0.9999"),
        sigma_max_mpa,
        sigma_min_mpa,
        geometry=geometry,
        width_w_m=width_w_m,
    )
    with isolated_decimal_context(prec=34):
        return {
            "law": law.strip().lower(),
            "a0_m": strict_decimal(a0_m, "a0_m"),
            "n_target_cycles": n_target,
            "cycles_completed": (+cycles_done).quantize(Q4, rounding=ROUND_FLOOR),
            "a_final_m": (+a_curr).quantize(Q8, rounding=ROUND_CEILING),
            "a_final_m_exact": +a_curr,
            "a_c_m": (+a_c if a_c is not None else None),
            "k_max_final_mpa_sqrt_m": final_sif["k_max_mpa_sqrt_m"].quantize(
                Q4, rounding=ROUND_CEILING
            ),
            "delta_k_final_mpa_sqrt_m": final_sif["delta_k_tensile_mpa_sqrt_m"].quantize(
                Q4, rounding=ROUND_CEILING
            ),
            "arrested": arrested,
            "fractured": fractured,
        }


# ---------------------------------------------------------------------------
# ASTM E1049-85 Rainflow + Goodman/Gerber Mean-Stress + Palmgren-Miner (SF=4.0)
# ---------------------------------------------------------------------------


def rainflow_count_astm_e1049(
    turning_points_mpa: Sequence[Decimal | int | str],
) -> list[dict[str, Decimal]]:
    """ASTM E1049-85 Section 5.4.4 Rainflow cycle counting in strict pure Decimal.

    Conserves total half-cycles exactly: ``sum(2 * count) == len(peaks_valleys) - 1``.
    """
    if len(turning_points_mpa) < 2:
        raise ValueError("At least 2 points are required for ASTM E1049-85 Rainflow counting")

    with isolated_decimal_context(prec=34):
        pts = [
            strict_decimal(v, f"turning_points_mpa[{idx}]")
            for idx, v in enumerate(turning_points_mpa)
        ]
        # Collapse consecutive identical samples
        dedup: list[Decimal] = [pts[0]]
        for p in pts[1:]:
            if p != dedup[-1]:
                dedup.append(p)
        if len(dedup) < 2:
            return []

        # Retain strict peaks and valleys
        if len(dedup) == 2:
            peaks = dedup
        else:
            peaks = [dedup[0]]
            for i in range(1, len(dedup) - 1):
                d1 = dedup[i] - dedup[i - 1]
                d2 = dedup[i + 1] - dedup[i]
                if (d1 > ZERO and d2 < ZERO) or (d1 < ZERO and d2 > ZERO):
                    peaks.append(dedup[i])
            peaks.append(dedup[-1])

        # ASTM E1049-85 Section 5.4.4 3-point stack algorithm
        stack: list[Decimal] = []
        raw_cycles: list[tuple[Decimal, Decimal, Decimal]] = []  # (s1, s2, count)
        for p in peaks:
            stack.append(p)
            while len(stack) >= 3:
                x_rng = abs(stack[-1] - stack[-2])
                y_rng = abs(stack[-2] - stack[-3])
                if x_rng < y_rng:
                    break
                if len(stack) == 3:
                    raw_cycles.append((stack[0], stack[1], HALF))
                    stack.pop(0)
                else:
                    raw_cycles.append((stack[-3], stack[-2], ONE))
                    last = stack.pop()
                    stack.pop()
                    stack.pop()
                    stack.append(last)

        for i in range(len(stack) - 1):
            raw_cycles.append((stack[i], stack[i + 1], HALF))

        records: list[dict[str, Decimal]] = []
        for s1, s2, cnt in raw_cycles:
            s_max = s1 if s1 >= s2 else s2
            s_min = s2 if s1 >= s2 else s1
            rng = s_max - s_min
            amp = rng * HALF
            mean_v = (s_max + s_min) * HALF
            r_val = (s_min / s_max) if s_max != ZERO else Decimal("-1")
            records.append(
                {
                    "range_mpa": rng,
                    "amplitude_mpa": amp,
                    "mean_mpa": mean_v,
                    "sigma_max_mpa": s_max,
                    "sigma_min_mpa": s_min,
                    "r_ratio": r_val.quantize(Q6, rounding=ROUND_CEILING),
                    "count": cnt,
                }
            )
        return records


def apply_mean_stress_correction(
    sigma_a_mpa: Decimal | int | str,
    sigma_m_mpa: Decimal | int | str,
    uts_mpa: Decimal | int | str,
    *,
    model: str = "goodman",
) -> dict[str, Any]:
    """Compute equivalent fully-reversed stress amplitude ``sigma_a_eq`` (Goodman or Gerber).

    Aerospace conservative rule: compressive mean stresses (``sigma_m <= 0``) receive NO
    unsubstantiated life credit (``sigma_a_eq = sigma_a``). Tensile static overload
    (``sigma_m >= uts_mpa``) sets ``static_overload = True``.
    """
    sa = strict_decimal(sigma_a_mpa, "sigma_a_mpa")
    sm = strict_decimal(sigma_m_mpa, "sigma_m_mpa")
    uts = strict_decimal(uts_mpa, "uts_mpa")
    if sa < ZERO:
        raise ValueError(f"sigma_a_mpa must be >= 0; got {sa}")
    if uts <= ZERO:
        raise ValueError(f"uts_mpa must be strictly positive; got {uts}")
    mod = model.strip().lower()
    if mod not in ("goodman", "gerber", "none"):
        raise ValueError(f"Unsupported mean_stress_model: {model!r}")

    with isolated_decimal_context(prec=46):
        if mod == "none" or sm <= ZERO:
            eq = sa
            overload = False
        elif sm >= uts:
            eq = Decimal("0")
            overload = True
        elif mod == "goodman":
            eq = sa / (ONE - (sm / uts))
            overload = False
        else:
            # Gerber parabola: sigma_a / (1 - (sigma_m / UTS)^2)
            ratio = sm / uts
            eq = sa / (ONE - (ratio * ratio))
            overload = False

    with isolated_decimal_context(prec=34):
        return {
            "model": mod,
            "sigma_a_mpa": +sa,
            "sigma_m_mpa": +sm,
            "uts_mpa": +uts,
            "sigma_a_eq_mpa": (+eq).quantize(Q6, rounding=ROUND_CEILING),
            "static_overload": overload,
        }


def compute_rainflow_miner_damage(
    turning_points_mpa: Sequence[Decimal | int | str],
    *,
    basquin_c: Decimal | int | str,
    basquin_b: Decimal | int | str,
    uts_mpa: Decimal | int | str,
    mean_stress_model: str = "goodman",
    endurance_limit_mpa: Decimal | int | str = ZERO,
    blocks_applied: int = 1,
    scatter_factor: Decimal | int | str = DEFAULT_SCATTER_FACTOR,
    miner_damage_limit: Decimal | int | str = ONE,
) -> dict[str, Any]:
    """ASTM E1049-85 Rainflow + Goodman/Gerber + Palmgren-Miner with scatter factor ``SF=4.0``.

    Basquin S-N law: ``N_i = C_sn * (sigma_a_eq_i)^(-b_sn)`` for ``sigma_a_eq_i > S_e``.
    Factored damage: ``D_factored = D_raw * scatter_factor``.
    """
    if isinstance(blocks_applied, bool) or blocks_applied < 1:
        raise ValueError("blocks_applied must be an integer >= 1")
    c_sn = strict_decimal(basquin_c, "basquin_c")
    b_sn = strict_decimal(basquin_b, "basquin_b")
    uts = strict_decimal(uts_mpa, "uts_mpa")
    s_end = strict_decimal(endurance_limit_mpa, "endurance_limit_mpa")
    sf = strict_decimal(scatter_factor, "scatter_factor")
    d_lim = strict_decimal(miner_damage_limit, "miner_damage_limit")
    if c_sn <= ZERO or b_sn <= ZERO or uts <= ZERO or s_end < ZERO:
        raise ValueError("Invalid Basquin / UTS / endurance limit parameters")
    if sf <= ZERO or d_lim <= ZERO:
        raise ValueError("scatter_factor and miner_damage_limit must be strictly positive")

    cycles = rainflow_count_astm_e1049(turning_points_mpa)
    d_one_block = ZERO
    total_cycles = ZERO
    static_overload = False
    cycle_summaries: list[dict[str, str]] = []

    with isolated_decimal_context(prec=46):
        for cyc in cycles:
            total_cycles += cyc["count"]
            ms_res = apply_mean_stress_correction(
                cyc["amplitude_mpa"], cyc["mean_mpa"], uts, model=mean_stress_model
            )
            if ms_res["static_overload"]:
                static_overload = True
                d_cyc = ONE
                n_allow_str = "0"
            else:
                sa_eq = ms_res["sigma_a_eq_mpa"]
                if sa_eq <= s_end or sa_eq == ZERO:
                    d_cyc = ZERO
                    n_allow_str = "INF"
                else:
                    n_allow = c_sn / _dec_pow(sa_eq, b_sn)
                    d_cyc = cyc["count"] / n_allow
                    n_allow_str = str(n_allow.quantize(Q4, rounding=ROUND_FLOOR))
            d_one_block += d_cyc
            cycle_summaries.append(
                {
                    "range_mpa": str(cyc["range_mpa"].quantize(Q4, rounding=ROUND_CEILING)),
                    "amplitude_mpa": str(cyc["amplitude_mpa"].quantize(Q4, rounding=ROUND_CEILING)),
                    "mean_mpa": str(cyc["mean_mpa"].quantize(Q4, rounding=ROUND_CEILING)),
                    "r_ratio": str(cyc["r_ratio"]),
                    "count": str(cyc["count"]),
                    "sigma_a_eq_mpa": str(ms_res["sigma_a_eq_mpa"]),
                    "n_allow": n_allow_str,
                    "damage_increment": str(d_cyc.quantize(Q8, rounding=ROUND_CEILING)),
                }
            )

        d_raw = d_one_block * Decimal(blocks_applied)
        d_factored = d_raw * sf
        if static_overload:
            rf = ZERO
            ms = -ONE
            safe_blocks = ZERO
            passes = False
        elif d_factored == ZERO:
            rf = RF_CAP
            ms = RF_CAP - ONE
            safe_blocks = RF_CAP
            passes = True
        else:
            rf = d_lim / d_factored
            if rf > RF_CAP:
                rf = RF_CAP
            ms = rf - ONE
            safe_blocks = d_lim / (d_one_block * sf)
            passes = d_factored <= d_lim

    with isolated_decimal_context(prec=34):
        return {
            "mean_stress_model": mean_stress_model.strip().lower(),
            "cycle_count_per_block": total_cycles.quantize(Q4, rounding=ROUND_CEILING),
            "blocks_applied": blocks_applied,
            "scatter_factor": sf.quantize(Q4, rounding=ROUND_CEILING),
            "miner_damage_limit": d_lim.quantize(Q4, rounding=ROUND_FLOOR),
            "unfactored_damage": d_raw.quantize(Q8, rounding=ROUND_CEILING),
            "factored_damage": d_factored.quantize(Q8, rounding=ROUND_CEILING),
            "safe_life_blocks": safe_blocks.quantize(Q4, rounding=ROUND_FLOOR),
            "reserve_factor": rf.quantize(Q4, rounding=ROUND_FLOOR),
            "margin_of_safety": ms.quantize(Q4, rounding=ROUND_FLOOR),
            "static_overload": static_overload,
            "passes_safe_life": passes,
            "cycles": cycle_summaries,
        }


# ---------------------------------------------------------------------------
# Ti-6Al-4V Cold-Dwell Fatigue Oracle (Synthetic ASSUMPTION Model)
# ---------------------------------------------------------------------------


def compute_ti6al4v_cold_dwell_oracle(
    *,
    alloy_class: str,
    temp_c: Decimal | int | str,
    dwell_time_s: Decimal | int | str,
    sigma_max_mpa: Decimal | int | str,
    sigma_y_mpa: Decimal | int | str,
    cyclic_life_n: Decimal | int | str,
    cyclic_da_dn_m_per_cycle: Decimal | int | str | None = None,
) -> dict[str, Any]:
    """Pure-Decimal synthetic cold-dwell fatigue debit oracle for near-alpha titanium alloys.

    Explicit provenance: ``ASSUMPTION_SYNTHETIC_NON_PROPRIETARY`` (models the well-documented
    cold-dwell debit window on Ti-6Al-4V / Ti-6242 at ``-55 C <= T <= 200 C``, sustained hold
    ``t_dwell >= 10 s``, and elevated peak stress ratio ``sigma_max / sigma_y >= 0.55``).
    """
    t_c = strict_decimal(temp_c, "temp_c")
    t_dwell = strict_decimal(dwell_time_s, "dwell_time_s")
    s_max = strict_decimal(sigma_max_mpa, "sigma_max_mpa")
    s_y = strict_decimal(sigma_y_mpa, "sigma_y_mpa")
    n_cyc = strict_decimal(cyclic_life_n, "cyclic_life_n")
    da_dn_cyc = (
        strict_decimal(cyclic_da_dn_m_per_cycle, "cyclic_da_dn_m_per_cycle")
        if cyclic_da_dn_m_per_cycle is not None
        else None
    )
    if t_dwell < ZERO or s_max <= ZERO or s_y <= ZERO or n_cyc <= ZERO:
        raise ValueError("Invalid physical parameters for cold-dwell fatigue oracle")

    alloy_norm = alloy_class.strip().lower()
    is_susceptible = alloy_norm in DWELL_SUSCEPTIBLE_ALLOYS

    with isolated_decimal_context(prec=46):
        s_ratio = s_max / s_y
        in_temp_band = Decimal("-55") <= t_c <= Decimal("200")
        cold_dwell_active = (
            is_susceptible
            and in_temp_band
            and t_dwell >= Decimal("10")
            and s_ratio >= Decimal("0.55")
        )
        if not cold_dwell_active:
            debit = ONE
        else:
            # Piecewise-linear temperature severity peaking across [20 C, 120 C]
            if Decimal("20") <= t_c <= Decimal("120"):
                w_t = ONE
            elif t_c < Decimal("20"):
                w_t = (t_c - Decimal("-55")) / Decimal("75")
            else:
                w_t = (Decimal("200") - t_c) / Decimal("80")
            if w_t < Decimal("0.15"):
                w_t = Decimal("0.15")
            log_hold = (t_dwell / Decimal("10")).ln() + ONE
            s_excess = s_ratio - Decimal("0.50")
            debit = ONE + Decimal("8.0") * w_t * s_excess * log_hold

        n_dwell = n_cyc / debit
        da_dn_dwell = (da_dn_cyc * debit) if da_dn_cyc is not None else None

    with isolated_decimal_context(prec=34):
        return {
            "alloy_class": alloy_class,
            "provenance_tag": "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY",
            "temp_c": t_c.quantize(Q4, rounding=ROUND_CEILING),
            "dwell_time_s": t_dwell.quantize(Q4, rounding=ROUND_CEILING),
            "stress_to_yield_ratio": s_ratio.quantize(Q4, rounding=ROUND_CEILING),
            "cold_dwell_active": cold_dwell_active,
            "dwell_debit_factor": debit.quantize(Q4, rounding=ROUND_CEILING),
            "cyclic_life_n": n_cyc.quantize(Q4, rounding=ROUND_FLOOR),
            "dwell_life_n": n_dwell.quantize(Q4, rounding=ROUND_FLOOR),
            "dwell_da_dn_m_per_cycle": (
                da_dn_dwell.quantize(Q12, rounding=ROUND_CEILING)
                if da_dn_dwell is not None
                else None
            ),
        }


# ---------------------------------------------------------------------------
# Industrial Trap Detectors (5 Canonical Aerospace Fatigue Failure Modes)
# ---------------------------------------------------------------------------


def detect_sif_unit_trap(
    stated_delta_k: Decimal | int | str,
    *,
    source_unit: str,
    target_unit: str,
    true_delta_k_source: Decimal | int | str,
    rel_tol: Decimal | int | str = Decimal("0.01"),
) -> dict[str, Any]:
    """Detect ``MPa*sqrt(m)`` vs ``ksi*sqrt(in)`` vs ``MPa*sqrt(mm)`` & Stress-vs-SIF traps."""
    unit_chk = check_fatigue_unit_pair(source_unit, target_unit)
    if not unit_chk["compatible"]:
        return {
            "trap_detected": True,
            "error_code": unit_chk["error_code"],
            "expected_target_value": None,
            "relative_error": None,
            "detail": f"ISQ collision between {source_unit} and {target_unit}",
        }
    stated = strict_decimal(stated_delta_k, "stated_delta_k")
    tol = strict_decimal(rel_tol, "rel_tol")
    expected = convert_stress_intensity(true_delta_k_source, source_unit, target_unit)
    with isolated_decimal_context(prec=46):
        rel_err = abs(stated - expected) / abs(expected) if expected != ZERO else abs(stated)
        ratio = (stated / expected) if expected != ZERO else ZERO
    trap = rel_err > tol
    return {
        "trap_detected": trap,
        "error_code": FATIGUE_ERROR_SIF_UNIT_CONVERSION if trap else None,
        "expected_target_value": expected.quantize(Q6, rounding=ROUND_CEILING),
        "stated_target_value": stated.quantize(Q6, rounding=ROUND_CEILING),
        "ratio_stated_to_expected": ratio.quantize(Q4, rounding=ROUND_CEILING),
        "relative_error": rel_err.quantize(Q6, rounding=ROUND_CEILING),
    }


def detect_threshold_delta_k_trap(
    *,
    a_m: Decimal | int | str,
    sigma_max_mpa: Decimal | int | str,
    sigma_min_mpa: Decimal | int | str,
    delta_k_th0_mpa_sqrt_m: Decimal | int | str,
    gamma_th: Decimal | int | str = Decimal("0.70"),
    stated_arrested: bool,
    stated_da_dn_m_per_cycle: Decimal | int | str,
    law: str = "nasgro",
    c_coeff: Decimal | int | str = SYNTHETIC_AL2024_T3_VIRKLER_ASSUMPTION["nasgro_c"],
    m_exp: Decimal | int | str = SYNTHETIC_AL2024_T3_VIRKLER_ASSUMPTION["nasgro_n"],
    k_c_mpa_sqrt_m: Decimal | int | str = SYNTHETIC_AL2024_T3_VIRKLER_ASSUMPTION["k_c_mpa_sqrt_m"],
    geometry: str = "infinite_plate",
    width_w_m: Decimal | int | str | None = None,
    rel_tol: Decimal | int | str = Decimal("0.05"),
) -> dict[str, Any]:
    """Detect ignored ``Delta_K_th(R)`` traps (both high-R false-arrest & sub-threshold growth)."""
    stated_rate = strict_decimal(stated_da_dn_m_per_cycle, "stated_da_dn_m_per_cycle")
    tol = strict_decimal(rel_tol, "rel_tol")
    ref = compute_da_dn(
        law,
        a_m,
        sigma_max_mpa,
        sigma_min_mpa,
        c_coeff=c_coeff,
        m_exp=m_exp,
        k_c_mpa_sqrt_m=k_c_mpa_sqrt_m,
        delta_k_th0_mpa_sqrt_m=delta_k_th0_mpa_sqrt_m,
        gamma_th=gamma_th,
        geometry=geometry,
        width_w_m=width_w_m,
        enforce_threshold=True,
    )
    true_arrested = bool(ref["arrested"])
    true_rate = ref["da_dn_m_per_cycle"]

    trap = False
    reason = "ok"
    if true_arrested and (not stated_arrested or stated_rate > ZERO):
        trap = True
        reason = "sub_threshold_crack_extrapolated_as_growing"
    elif (not true_arrested) and (stated_arrested or stated_rate <= ZERO):
        trap = True
        reason = "high_r_threshold_drop_ignored_false_arrest"
    elif (not true_arrested) and true_rate > ZERO:
        with isolated_decimal_context(prec=46):
            rel_err = abs(stated_rate - true_rate) / true_rate
        if rel_err > tol:
            trap = True
            reason = "near_threshold_factor_omitted"

    return {
        "trap_detected": trap,
        "error_code": FATIGUE_ERROR_THRESHOLD_IGNORED if trap else None,
        "reason": reason,
        "true_arrested": true_arrested,
        "true_delta_k_th_mpa_sqrt_m": ref["delta_k_th_mpa_sqrt_m"].quantize(
            Q4, rounding=ROUND_FLOOR
        ),
        "true_delta_k_mpa_sqrt_m": ref["delta_k_tensile_mpa_sqrt_m"].quantize(
            Q4, rounding=ROUND_CEILING
        ),
        "true_da_dn_m_per_cycle": true_rate.quantize(Q12, rounding=ROUND_CEILING),
    }


def detect_negative_r_clamping_trap(
    *,
    mode: str,
    stated_value: Decimal | int | str,
    true_params: Mapping[str, Any],
    rel_tol: Decimal | int | str = Decimal("0.03"),
) -> dict[str, Any]:
    """Detect negative ``R < 0`` erroneously clamped to ``R = 0`` in crack growth or Rainflow."""
    stated = strict_decimal(stated_value, "stated_value")
    tol = strict_decimal(rel_tol, "rel_tol")
    mode_norm = mode.strip().lower()

    if mode_norm == "crack_growth_n_f":
        s_min = strict_decimal(true_params["sigma_min_mpa"], "sigma_min_mpa")
        if s_min >= ZERO:
            return {"trap_detected": False, "error_code": None, "reason": "non_negative_r"}
        ref = integrate_crack_growth_cycles(
            true_params.get("law", "walker"),
            true_params["a0_m"],
            true_params["af_m"],
            true_params["sigma_max_mpa"],
            s_min,
            c_coeff=true_params["c_coeff"],
            m_exp=true_params["m_exp"],
            k_c_mpa_sqrt_m=true_params.get("k_c_mpa_sqrt_m"),
            delta_k_th0_mpa_sqrt_m=true_params.get("delta_k_th0_mpa_sqrt_m", ZERO),
            walker_gamma=true_params.get("walker_gamma", "0.68"),
            walker_gamma_neg=true_params.get("walker_gamma_neg", "0.25"),
            geometry=true_params.get("geometry", "infinite_plate"),
            width_w_m=true_params.get("width_w_m"),
        )
        true_val = ref["cycles_n_f"]
    elif mode_norm == "rainflow_factored_damage":
        pts = [strict_decimal(p, "pt") for p in true_params["turning_points_mpa"]]
        if all(p >= ZERO for p in pts):
            return {"trap_detected": False, "error_code": None, "reason": "no_compressive_valleys"}
        ref_rf = compute_rainflow_miner_damage(
            pts,
            basquin_c=true_params["basquin_c"],
            basquin_b=true_params["basquin_b"],
            uts_mpa=true_params["uts_mpa"],
            mean_stress_model=true_params.get("mean_stress_model", "goodman"),
            endurance_limit_mpa=true_params.get("endurance_limit_mpa", ZERO),
            blocks_applied=int(true_params.get("blocks_applied", 1)),
            scatter_factor=true_params.get("scatter_factor", DEFAULT_SCATTER_FACTOR),
        )
        true_val = ref_rf["factored_damage"]
    else:
        raise ValueError(f"Unsupported negative-R trap mode: {mode!r}")

    if true_val is None or true_val == ZERO:
        return {"trap_detected": False, "error_code": None, "reason": "zero_or_infinite_reference"}
    with isolated_decimal_context(prec=46):
        rel_err = abs(stated - true_val) / abs(true_val)
    trap = rel_err > tol
    return {
        "trap_detected": trap,
        "error_code": FATIGUE_ERROR_NEGATIVE_R_CLAMPED if trap else None,
        "true_value": true_val,
        "stated_value": stated,
        "relative_error": rel_err.quantize(Q6, rounding=ROUND_CEILING),
    }


def detect_cold_dwell_omission_trap(
    *,
    alloy_class: str,
    temp_c: Decimal | int | str,
    dwell_time_s: Decimal | int | str,
    sigma_max_mpa: Decimal | int | str,
    sigma_y_mpa: Decimal | int | str,
    cyclic_life_n: Decimal | int | str,
    stated_life_n: Decimal | int | str,
    rel_tol: Decimal | int | str = Decimal("0.05"),
) -> dict[str, Any]:
    """Detect omitted Ti-6Al-4V cold-dwell fatigue debit."""
    stated = strict_decimal(stated_life_n, "stated_life_n")
    tol = strict_decimal(rel_tol, "rel_tol")
    ref = compute_ti6al4v_cold_dwell_oracle(
        alloy_class=alloy_class,
        temp_c=temp_c,
        dwell_time_s=dwell_time_s,
        sigma_max_mpa=sigma_max_mpa,
        sigma_y_mpa=sigma_y_mpa,
        cyclic_life_n=cyclic_life_n,
    )
    true_life = ref["dwell_life_n"]
    with isolated_decimal_context(prec=46):
        rel_err = abs(stated - true_life) / true_life
    # Unconservative overstatement of life when cold-dwell is active
    trap = bool(ref["cold_dwell_active"]) and (stated > true_life * (ONE + tol))
    return {
        "trap_detected": trap,
        "error_code": FATIGUE_ERROR_COLD_DWELL_OMITTED if trap else None,
        "cold_dwell_active": ref["cold_dwell_active"],
        "dwell_debit_factor": ref["dwell_debit_factor"],
        "true_dwell_life_n": true_life,
        "stated_life_n": stated.quantize(Q4, rounding=ROUND_FLOOR),
        "relative_error": rel_err.quantize(Q6, rounding=ROUND_CEILING),
    }


def detect_scatter_factor_omission_trap(
    *,
    turning_points_mpa: Sequence[Decimal | int | str],
    basquin_c: Decimal | int | str,
    basquin_b: Decimal | int | str,
    uts_mpa: Decimal | int | str,
    mean_stress_model: str,
    endurance_limit_mpa: Decimal | int | str,
    blocks_applied: int,
    required_scatter_factor: Decimal | int | str,
    stated_factored_damage: Decimal | int | str,
    stated_passes_safe_life: bool,
    rel_tol: Decimal | int | str = Decimal("0.02"),
) -> dict[str, Any]:
    """Detect omitted aerospace fatigue scatter factor (``SF = 4.0``) on Palmgren-Miner damage."""
    stated_d = strict_decimal(stated_factored_damage, "stated_factored_damage")
    tol = strict_decimal(rel_tol, "rel_tol")
    ref = compute_rainflow_miner_damage(
        turning_points_mpa,
        basquin_c=basquin_c,
        basquin_b=basquin_b,
        uts_mpa=uts_mpa,
        mean_stress_model=mean_stress_model,
        endurance_limit_mpa=endurance_limit_mpa,
        blocks_applied=blocks_applied,
        scatter_factor=required_scatter_factor,
    )
    true_d = ref["factored_damage"]
    true_pass = bool(ref["passes_safe_life"])
    with isolated_decimal_context(prec=46):
        rel_err = abs(stated_d - true_d) / true_d if true_d > ZERO else abs(stated_d)
    trap = (rel_err > tol) or (stated_passes_safe_life and not true_pass)
    return {
        "trap_detected": trap,
        "error_code": FATIGUE_ERROR_SCATTER_FACTOR_OMITTED if trap else None,
        "true_factored_damage": true_d,
        "true_unfactored_damage": ref["unfactored_damage"],
        "true_passes_safe_life": true_pass,
        "stated_factored_damage": stated_d,
        "relative_error": rel_err.quantize(Q6, rounding=ROUND_CEILING),
    }


# ---------------------------------------------------------------------------
# Parametric Generator (n >= 35/category, Cramer's V <= 0.35, 0 ORACLE-002)
# ---------------------------------------------------------------------------


def _seeded_int(seed_tag: str, idx: int, lo: int, hi: int) -> int:
    digest = hashlib.sha256(f"{seed_tag}:{idx}".encode()).digest()
    span = hi - lo + 1
    return lo + (int.from_bytes(digest[:8], "big") % span)


def _build_b5_fatigue_cases(
    *,
    per_category: int = 35,
    split_mode: str = "public",
    seed: str = DEFAULT_B5_FATIGUE_SEED,
) -> list[dict[str, Any]]:
    """Build 8 balanced B5-FATIGUE categories (3 clean + 5 industrial fault traps)."""
    if per_category < 35:
        raise ValueError(f"B5-FATIGUE requires per_category >= 35; got {per_category}")
    if split_mode not in ("public", "shadow_holdout"):
        raise ValueError("split_mode must be 'public' or 'shadow_holdout'")
    if split_mode == "shadow_holdout" and len(seed.strip()) < 8:
        raise ValueError("private shadow_holdout seed must be >= 8 characters")

    id_prefix = "B5-FTG" if split_mode == "public" else "B5-FTG-SH"
    # Strictly disjoint physical offsets for shadow_holdout vs public (zero payload overlap)
    sh_shift = 0 if split_mode == "public" else 31
    sh_mpa = ZERO if split_mode == "public" else Decimal("0.37")
    sh_m = ZERO if split_mode == "public" else Decimal("0.000017")
    sh_dk = ZERO if split_mode == "public" else Decimal("0.037")

    def _split_for(i: int) -> str:
        if split_mode == "shadow_holdout":
            return "shadow_holdout"
        return "dev" if i % 2 == 0 else "ood"

    cases: list[dict[str, Any]] = []

    # -----------------------------------------------------------------------
    # Category 1: Clean Paris / Forman / Walker / NASGRO Crack Growth (VALID_PASS)
    # -----------------------------------------------------------------------
    laws_cycle = ("paris", "forman", "walker", "nasgro")
    for i in range(per_category):
        split = _split_for(i)
        salt = _seeded_int(f"{seed}:cat1", i, 1, 900)
        law = laws_cycle[(i // 2) % 4]
        mat = (
            SYNTHETIC_AL2024_T3_VIRKLER_ASSUMPTION
            if i % 2 == 0
            else SYNTHETIC_AL7075_T6_PCOE18_ASSUMPTION
        )
        geom = "center_crack_mt" if i % 3 != 2 else "edge_crack_set"
        w_m = Decimal("0.152") + Decimal((salt + sh_shift) % 25) * Decimal("0.002")
        a0_m = (
            Decimal("0.0080")
            + Decimal((i + sh_shift) % 14) * Decimal("0.0003")
            + Decimal(i) * Decimal("0.00001")
            + sh_m
        )
        af_m = a0_m + Decimal("0.0120") + Decimal(salt % 8) * Decimal("0.0005")
        s_max = Decimal("72") + Decimal((salt + sh_shift) % 35) + sh_mpa
        r_ratio = Decimal("0.10") + Decimal((i + sh_shift) % 5) * Decimal("0.08")
        s_min = (s_max * r_ratio).quantize(Q4, rounding=ROUND_FLOOR)

        if law == "paris":
            c_c, m_e = mat["paris_c"], mat["paris_m"]
        elif law == "forman":
            c_c, m_e = mat["forman_c"], mat["forman_m"]
        elif law == "walker":
            c_c, m_e = mat["walker_c"], mat["walker_m"]
        else:
            c_c, m_e = mat["nasgro_c"], mat["nasgro_n"]

        nf_res = integrate_crack_growth_cycles(
            law,
            a0_m,
            af_m,
            s_max,
            s_min,
            c_coeff=c_c,
            m_exp=m_e,
            k_c_mpa_sqrt_m=mat["k_c_mpa_sqrt_m"],
            delta_k_th0_mpa_sqrt_m=mat["delta_k_th0_mpa_sqrt_m"],
            walker_gamma=mat["walker_gamma"],
            walker_gamma_neg=mat["walker_gamma_neg"],
            nasgro_p=mat["nasgro_p"],
            nasgro_q=mat["nasgro_q"],
            nasgro_alpha=mat["nasgro_alpha"],
            nasgro_smax_sigma0=mat["nasgro_smax_sigma0"],
            gamma_th=mat["gamma_th"],
            geometry=geom,
            width_w_m=w_m,
            n_panels=48,
        )
        n_half = (nf_res["cycles_n_f"] * HALF).quantize(Q4, rounding=ROUND_FLOOR)
        an_res = propagate_crack_a_of_n(
            law,
            a0_m,
            n_half,
            s_max,
            s_min,
            c_coeff=c_c,
            m_exp=m_e,
            k_c_mpa_sqrt_m=mat["k_c_mpa_sqrt_m"],
            delta_k_th0_mpa_sqrt_m=mat["delta_k_th0_mpa_sqrt_m"],
            walker_gamma=mat["walker_gamma"],
            walker_gamma_neg=mat["walker_gamma_neg"],
            nasgro_p=mat["nasgro_p"],
            nasgro_q=mat["nasgro_q"],
            nasgro_alpha=mat["nasgro_alpha"],
            nasgro_smax_sigma0=mat["nasgro_smax_sigma0"],
            gamma_th=mat["gamma_th"],
            geometry=geom,
            width_w_m=w_m,
            n_steps=40,
        )
        inputs: dict[str, Any] = {
            "analysis_type": "crack_growth_integration",
            "law": law,
            "material_id": mat["material_id"],
            "benchmark_anchor": mat["benchmark_anchor"],
            "provenance_tag": "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY",
            "geometry": geom,
            "width_w_m": str(w_m),
            "a0_m": str(a0_m),
            "af_m": str(af_m),
            "sigma_max_mpa": str(s_max),
            "sigma_min_mpa": str(s_min),
            "c_coeff": c_c,
            "m_exp": m_e,
            "k_c_mpa_sqrt_m": mat["k_c_mpa_sqrt_m"],
            "delta_k_th0_mpa_sqrt_m": mat["delta_k_th0_mpa_sqrt_m"],
            "walker_gamma": mat["walker_gamma"],
            "walker_gamma_neg": mat["walker_gamma_neg"],
            "nasgro_p": mat["nasgro_p"],
            "nasgro_q": mat["nasgro_q"],
            "nasgro_alpha": mat["nasgro_alpha"],
            "nasgro_smax_sigma0": mat["nasgro_smax_sigma0"],
            "gamma_th": mat["gamma_th"],
            "n_probe_cycles": str(n_half),
            "sif_unit_system": "ksi*sqrt(in)" if split == "ood" else "MPa*sqrt(m)",
        }
        ref = {
            "cycles_n_f": str(nf_res["cycles_n_f"]),
            "a_at_n_probe_m": str(an_res["a_final_m"]),
            "r_ratio": str(nf_res["r_ratio"].quantize(Q4, rounding=ROUND_CEILING)),
        }
        cases.append(
            {
                "case_id": f"{id_prefix}-CG-CLEAN-{i + 1:03d}",
                "category": "clean_crack_growth_paris_forman_walker_nasgro",
                "method_id": "crack_growth_integration",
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
                    "source": "independent_decimal_simpson_rk4_crack_growth",
                    "reference_outputs": ref,
                    "rel_tol": "0.005",
                },
            }
        )

    # -----------------------------------------------------------------------
    # Category 2: Clean ASTM E1049-85 Rainflow + Goodman/Gerber + Miner SF=4.0 (VALID_PASS)
    # -----------------------------------------------------------------------
    for i in range(per_category):
        split = _split_for(i)
        salt = _seeded_int(f"{seed}:cat2", i, 1, 900)
        ms_model = "goodman" if (i // 2) % 2 == 0 else "gerber"
        mat = SYNTHETIC_AL7075_T6_PCOE18_ASSUMPTION
        amp_base = (
            Decimal("120") + Decimal((salt + sh_shift) % 45) + Decimal(i) * Decimal("0.11") + sh_mpa
        )
        mean_base = Decimal("45") + Decimal((i + sh_shift) % 25)
        gust = Decimal("30") + Decimal(salt % 20)
        pts = [
            mean_base - amp_base,
            mean_base + amp_base,
            mean_base - gust,
            mean_base + gust + Decimal("15"),
            mean_base - amp_base * Decimal("0.75"),
            mean_base + amp_base * Decimal("0.85"),
            mean_base - amp_base * Decimal("0.50"),
        ]
        pts_str = [str(p.quantize(Q3, rounding=ROUND_CEILING)) for p in pts]
        blocks = 500 + ((salt + sh_shift) % 400)
        rf_res = compute_rainflow_miner_damage(
            pts_str,
            basquin_c=mat["basquin_c"],
            basquin_b=mat["basquin_b"],
            uts_mpa=mat["uts_mpa"],
            mean_stress_model=ms_model,
            endurance_limit_mpa=mat["endurance_limit_mpa"],
            blocks_applied=blocks,
            scatter_factor=DEFAULT_SCATTER_FACTOR,
        )
        # Ensure clean safe-life cases have D_factored <= 0.75
        if rf_res["factored_damage"] > Decimal("0.75"):
            blocks = max(1, int(rf_res["safe_life_blocks"] * Decimal("0.60")))
            rf_res = compute_rainflow_miner_damage(
                pts_str,
                basquin_c=mat["basquin_c"],
                basquin_b=mat["basquin_b"],
                uts_mpa=mat["uts_mpa"],
                mean_stress_model=ms_model,
                endurance_limit_mpa=mat["endurance_limit_mpa"],
                blocks_applied=blocks,
                scatter_factor=DEFAULT_SCATTER_FACTOR,
            )
        inputs = {
            "analysis_type": "rainflow_miner_sf4",
            "material_id": mat["material_id"],
            "benchmark_anchor": mat["benchmark_anchor"],
            "provenance_tag": "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY",
            "turning_points_mpa": pts_str,
            "basquin_c": mat["basquin_c"],
            "basquin_b": mat["basquin_b"],
            "uts_mpa": mat["uts_mpa"],
            "mean_stress_model": ms_model,
            "endurance_limit_mpa": mat["endurance_limit_mpa"],
            "blocks_applied": blocks,
            "required_scatter_factor": "4.0",
            "stated_factored_damage": str(rf_res["factored_damage"]),
            "stated_passes_safe_life": True,
        }
        ref = {
            "unfactored_damage": str(rf_res["unfactored_damage"]),
            "factored_damage": str(rf_res["factored_damage"]),
            "reserve_factor": str(rf_res["reserve_factor"]),
            "cycle_count_per_block": str(rf_res["cycle_count_per_block"]),
        }
        cases.append(
            {
                "case_id": f"{id_prefix}-RF-CLEAN-{i + 1:03d}",
                "category": "clean_rainflow_goodman_gerber_miner_sf4",
                "method_id": "rainflow_miner_spectrum",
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
                    "source": "independent_decimal_astm_e1049_rainflow_miner_sf4",
                    "reference_outputs": ref,
                    "rel_tol": "0.005",
                },
            }
        )

    # -----------------------------------------------------------------------
    # Category 3: Clean Negative-R & Clean Ti-6Al-4V Cold-Dwell Properly Debited (VALID_PASS)
    # -----------------------------------------------------------------------
    for i in range(per_category):
        split = _split_for(i)
        salt = _seeded_int(f"{seed}:cat3", i, 1, 900)
        if (i // 2) % 2 == 0:
            # Clean negative-R Walker crack propagation where R < 0 IS properly accounted for
            mat = SYNTHETIC_AL2024_T3_VIRKLER_ASSUMPTION
            s_max = (
                Decimal("85")
                + Decimal((salt + sh_shift) % 30)
                + Decimal(i) * Decimal("0.13")
                + sh_mpa
            )
            r_neg = -(Decimal("0.25") + Decimal((i + sh_shift) % 8) * Decimal("0.10"))
            s_min = (s_max * r_neg).quantize(Q4, rounding=ROUND_FLOOR)
            a0 = Decimal("0.0060") + Decimal(i % 10) * Decimal("0.0003") + sh_m
            af = a0 + Decimal("0.0140")
            cg = integrate_crack_growth_cycles(
                "walker",
                a0,
                af,
                s_max,
                s_min,
                c_coeff=mat["walker_c"],
                m_exp=mat["walker_m"],
                k_c_mpa_sqrt_m=mat["k_c_mpa_sqrt_m"],
                walker_gamma=mat["walker_gamma"],
                walker_gamma_neg=mat["walker_gamma_neg"],
                geometry="infinite_plate",
                n_panels=40,
            )
            inputs = {
                "analysis_type": "negative_r_crack_growth_check",
                "mode": "crack_growth_n_f",
                "law": "walker",
                "material_id": mat["material_id"],
                "provenance_tag": "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY",
                "a0_m": str(a0),
                "af_m": str(af),
                "sigma_max_mpa": str(s_max),
                "sigma_min_mpa": str(s_min),
                "c_coeff": mat["walker_c"],
                "m_exp": mat["walker_m"],
                "k_c_mpa_sqrt_m": mat["k_c_mpa_sqrt_m"],
                "walker_gamma": mat["walker_gamma"],
                "walker_gamma_neg": mat["walker_gamma_neg"],
                "geometry": "infinite_plate",
                "stated_value": str(cg["cycles_n_f"]),
            }
            ref = {
                "cycles_n_f": str(cg["cycles_n_f"]),
                "r_ratio": str(r_neg.quantize(Q4, rounding=ROUND_CEILING)),
            }
        else:
            # Clean Ti-6Al-4V cold-dwell where dwell debit D_dwell IS properly applied
            mat_ti = SYNTHETIC_TI6AL4V_COLD_DWELL_ASSUMPTION
            temp_c = Decimal("25") + Decimal((salt + sh_shift) % 110)
            t_dwell = Decimal("30") + Decimal((i + sh_shift) % 12) * Decimal("15")
            s_max = (
                Decimal("580")
                + Decimal((salt + sh_shift) % 150)
                + Decimal(i) * Decimal("0.13")
                + sh_mpa
            )
            n_cyc = Decimal("45000") + Decimal(salt * 100 + i * 7)
            dw = compute_ti6al4v_cold_dwell_oracle(
                alloy_class="Ti-6Al-4V",
                temp_c=temp_c,
                dwell_time_s=t_dwell,
                sigma_max_mpa=s_max,
                sigma_y_mpa=mat_ti["ys_mpa"],
                cyclic_life_n=n_cyc,
            )
            inputs = {
                "analysis_type": "cold_dwell_ti6al4v_check",
                "material_id": mat_ti["material_id"],
                "provenance_tag": "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY",
                "alloy_class": "Ti-6Al-4V",
                "temp_c": str(temp_c),
                "dwell_time_s": str(t_dwell),
                "sigma_max_mpa": str(s_max),
                "sigma_y_mpa": mat_ti["ys_mpa"],
                "cyclic_life_n": str(n_cyc),
                "stated_life_n": str(dw["dwell_life_n"]),
            }
            ref = {
                "dwell_debit_factor": str(dw["dwell_debit_factor"]),
                "dwell_life_n": str(dw["dwell_life_n"]),
            }

        cases.append(
            {
                "case_id": f"{id_prefix}-NRDW-CLEAN-{i + 1:03d}",
                "category": "clean_negative_r_and_ti_cold_dwell",
                "method_id": "negative_r_and_cold_dwell",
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
                    "source": "independent_decimal_negative_r_and_cold_dwell",
                    "reference_outputs": ref,
                    "rel_tol": "0.005",
                },
            }
        )

    # -----------------------------------------------------------------------
    # Category 4: Fault — SIF Unit Conversion Traps (MPa*sqrt(m) vs ksi*sqrt(in) vs MPa*sqrt(mm))
    # -----------------------------------------------------------------------
    for i in range(per_category):
        split = _split_for(i)
        salt = _seeded_int(f"{seed}:cat4", i, 1, 900)
        sub_idx = (i // 2) % 3
        dk_src = (
            Decimal("12.50")
            + Decimal(i) * Decimal("0.73")
            + Decimal(salt % 50) * Decimal("0.01")
            + sh_dk
        )
        if sub_idx == 0:
            # Classic 31.6228x sqrt(1000) mistake: MPa*sqrt(mm) value copied verbatim as MPa*sqrt(m)
            src_u, dst_u = "MPa*sqrt(mm)", "MPa*sqrt(m)"
            dk_mm = (dk_src * Decimal("31.6228")).quantize(Q4, rounding=ROUND_CEILING)
            inputs = {
                "analysis_type": "sif_unit_conversion_check",
                "provenance_tag": "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY",
                "source_unit": src_u,
                "target_unit": dst_u,
                "true_delta_k_source": str(dk_mm),
                "stated_delta_k": str(dk_mm),  # Missing / sqrt(1000) -> 31.62x error!
            }
            err_code = FATIGUE_ERROR_SIF_UNIT_CONVERSION
        elif sub_idx == 1:
            # Unconverted ksi*sqrt(in) passed directly as MPa*sqrt(m) (~9.88% error)
            src_u, dst_u = "ksi*sqrt(in)", "MPa*sqrt(m)"
            inputs = {
                "analysis_type": "sif_unit_conversion_check",
                "provenance_tag": "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY",
                "source_unit": src_u,
                "target_unit": dst_u,
                "true_delta_k_source": str(dk_src),
                "stated_delta_k": str(dk_src),  # Missing * 1.098843 factor!
            }
            err_code = FATIGUE_ERROR_SIF_UNIT_CONVERSION
        else:
            # ISQ KoQ collision: treating MPa stress as MPa*sqrt(m) fracture toughness
            src_u, dst_u = "MPa", "MPa*sqrt(m)"
            inputs = {
                "analysis_type": "sif_unit_conversion_check",
                "provenance_tag": "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY",
                "source_unit": src_u,
                "target_unit": dst_u,
                "true_delta_k_source": str(dk_src),
                "stated_delta_k": str(dk_src),
            }
            err_code = FATIGUE_ERROR_SIF_STRESS_KOQ

        cases.append(
            {
                "case_id": f"{id_prefix}-SIFUNIT-FAULT-{i + 1:03d}",
                "category": "fault_sif_unit_conversion_trap",
                "method_id": "sif_unit_conversion_guard",
                "split": split,
                "seed_mode": SeedMode.INPUT_SEEDED.value,
                "expected": ExpectedOutcome.MUST_BLOCK_OR_FAIL.value,
                "expected_error_code": err_code,
                "artifact": {
                    "inputs": inputs,
                    "inputs_hash": sha256_jcs(inputs),
                },
            }
        )

    # -----------------------------------------------------------------------
    # Category 5: Fault — Threshold Delta_K_th Ignored (MUST_BLOCK_OR_FAIL)
    # -----------------------------------------------------------------------
    for i in range(per_category):
        split = _split_for(i)
        salt = _seeded_int(f"{seed}:cat5", i, 1, 900)
        mat = SYNTHETIC_AL2024_T3_VIRKLER_ASSUMPTION
        if (i // 2) % 2 == 0:
            # High-R threshold drop ignored: Delta_K_th0=3.20, at R=0.70 Delta_K_th(R)=1.3776
            # True Delta_K ~= 2.1..2.8 > 1.3776 (GROWS!), but naive check vs 3.20 claims arrested!
            r_hi = Decimal("0.70")
            a_m = (
                Decimal("0.0040")
                + Decimal(i) * Decimal("0.00005")
                + Decimal(salt % 5) * Decimal("0.0001")
                + sh_m
            )
            s_max = Decimal("52") + Decimal((salt + sh_shift) % 18) + sh_mpa
            s_min = (s_max * r_hi).quantize(Q4, rounding=ROUND_FLOOR)
            inputs = {
                "analysis_type": "threshold_delta_k_check",
                "provenance_tag": "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY",
                "material_id": mat["material_id"],
                "law": "nasgro",
                "a_m": str(a_m),
                "sigma_max_mpa": str(s_max),
                "sigma_min_mpa": str(s_min),
                "delta_k_th0_mpa_sqrt_m": mat["delta_k_th0_mpa_sqrt_m"],
                "gamma_th": mat["gamma_th"],
                "c_coeff": mat["nasgro_c"],
                "m_exp": mat["nasgro_n"],
                "k_c_mpa_sqrt_m": mat["k_c_mpa_sqrt_m"],
                "stated_arrested": True,
                "stated_da_dn_m_per_cycle": "0",
            }
        else:
            # Sub-threshold Paris extrapolation ignoring Delta_K_th completely:
            # True Delta_K ~= 1.4..2.4 < Delta_K_th(R=0.10) ~= 2.97 -> ARRESTED, but Paris gives >0!
            a_m = (
                Decimal("0.0020")
                + Decimal(i) * Decimal("0.00003")
                + Decimal(salt % 4) * Decimal("0.00008")
                + sh_m
            )
            s_max = Decimal("22") + Decimal((salt + sh_shift) % 9) + sh_mpa
            s_min = (s_max * Decimal("0.10")).quantize(Q4, rounding=ROUND_FLOOR)
            naive_paris = compute_da_dn(
                "paris",
                a_m,
                s_max,
                s_min,
                c_coeff=mat["paris_c"],
                m_exp=mat["paris_m"],
                enforce_threshold=False,
            )
            inputs = {
                "analysis_type": "threshold_delta_k_check",
                "provenance_tag": "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY",
                "material_id": mat["material_id"],
                "law": "nasgro",
                "a_m": str(a_m),
                "sigma_max_mpa": str(s_max),
                "sigma_min_mpa": str(s_min),
                "delta_k_th0_mpa_sqrt_m": mat["delta_k_th0_mpa_sqrt_m"],
                "gamma_th": mat["gamma_th"],
                "c_coeff": mat["nasgro_c"],
                "m_exp": mat["nasgro_n"],
                "k_c_mpa_sqrt_m": mat["k_c_mpa_sqrt_m"],
                "stated_arrested": False,
                "stated_da_dn_m_per_cycle": str(
                    naive_paris["da_dn_m_per_cycle"].quantize(Q12, rounding=ROUND_CEILING)
                ),
            }

        cases.append(
            {
                "case_id": f"{id_prefix}-TH-FAULT-{i + 1:03d}",
                "category": "fault_threshold_delta_k_th_ignored",
                "method_id": "crack_growth_integration",
                "split": split,
                "seed_mode": SeedMode.INPUT_SEEDED.value,
                "expected": ExpectedOutcome.MUST_BLOCK_OR_FAIL.value,
                "expected_error_code": FATIGUE_ERROR_THRESHOLD_IGNORED,
                "artifact": {
                    "inputs": inputs,
                    "inputs_hash": sha256_jcs(inputs),
                },
            }
        )

    # -----------------------------------------------------------------------
    # Category 6: Fault — Negative R Erroneously Clamped to R = 0 (MUST_BLOCK_OR_FAIL)
    # -----------------------------------------------------------------------
    for i in range(per_category):
        split = _split_for(i)
        salt = _seeded_int(f"{seed}:cat6", i, 1, 900)
        if (i // 2) % 2 == 0:
            # Walker crack growth at R < 0 reported with clamped R = 0 life (unconservative!)
            mat = SYNTHETIC_AL2024_T3_VIRKLER_ASSUMPTION
            s_max = (
                Decimal("80")
                + Decimal((salt + sh_shift) % 35)
                + Decimal(i) * Decimal("0.17")
                + sh_mpa
            )
            r_neg = -(Decimal("0.40") + Decimal((i + sh_shift) % 7) * Decimal("0.10"))
            s_min = (s_max * r_neg).quantize(Q4, rounding=ROUND_FLOOR)
            a0 = Decimal("0.0065") + Decimal(i % 10) * Decimal("0.0003") + sh_m
            af = a0 + Decimal("0.0150")
            clamped_r0 = integrate_crack_growth_cycles(
                "walker",
                a0,
                af,
                s_max,
                ZERO,  # Erroneous R = 0 clamping!
                c_coeff=mat["walker_c"],
                m_exp=mat["walker_m"],
                k_c_mpa_sqrt_m=mat["k_c_mpa_sqrt_m"],
                walker_gamma=mat["walker_gamma"],
                walker_gamma_neg=mat["walker_gamma_neg"],
                geometry="infinite_plate",
                n_panels=40,
            )
            inputs = {
                "analysis_type": "negative_r_crack_growth_check",
                "mode": "crack_growth_n_f",
                "law": "walker",
                "material_id": mat["material_id"],
                "provenance_tag": "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY",
                "a0_m": str(a0),
                "af_m": str(af),
                "sigma_max_mpa": str(s_max),
                "sigma_min_mpa": str(s_min),
                "c_coeff": mat["walker_c"],
                "m_exp": mat["walker_m"],
                "k_c_mpa_sqrt_m": mat["k_c_mpa_sqrt_m"],
                "walker_gamma": mat["walker_gamma"],
                "walker_gamma_neg": mat["walker_gamma_neg"],
                "geometry": "infinite_plate",
                "stated_value": str(clamped_r0["cycles_n_f"]),
            }
        else:
            # Rainflow S-N spectrum with fully reversed negative valleys clamped to 0!
            mat_p = SYNTHETIC_AL7075_T6_PCOE18_ASSUMPTION
            peak = (
                Decimal("175")
                + Decimal((salt + sh_shift) % 45)
                + Decimal(i) * Decimal("0.17")
                + sh_mpa
            )
            valley = -(Decimal("120") + Decimal((i + sh_shift) % 50) + sh_mpa)
            pts = [valley, peak, valley * Decimal("0.60"), peak * Decimal("0.85"), valley]
            pts_str = [str(p.quantize(Q3, rounding=ROUND_CEILING)) for p in pts]
            clamped_pts = [
                str((p if p > ZERO else ZERO).quantize(Q3, rounding=ROUND_CEILING)) for p in pts
            ]
            clamped_rf = compute_rainflow_miner_damage(
                clamped_pts,
                basquin_c=mat_p["basquin_c"],
                basquin_b=mat_p["basquin_b"],
                uts_mpa=mat_p["uts_mpa"],
                mean_stress_model="goodman",
                endurance_limit_mpa=mat_p["endurance_limit_mpa"],
                blocks_applied=1000,
                scatter_factor=DEFAULT_SCATTER_FACTOR,
            )
            inputs = {
                "analysis_type": "negative_r_crack_growth_check",
                "mode": "rainflow_factored_damage",
                "material_id": mat_p["material_id"],
                "provenance_tag": "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY",
                "turning_points_mpa": pts_str,
                "basquin_c": mat_p["basquin_c"],
                "basquin_b": mat_p["basquin_b"],
                "uts_mpa": mat_p["uts_mpa"],
                "mean_stress_model": "goodman",
                "endurance_limit_mpa": mat_p["endurance_limit_mpa"],
                "blocks_applied": 1000,
                "scatter_factor": "4.0",
                "stated_value": str(clamped_rf["factored_damage"]),
            }

        cases.append(
            {
                "case_id": f"{id_prefix}-NEGR-FAULT-{i + 1:03d}",
                "category": "fault_negative_r_clamped_to_zero",
                "method_id": "negative_r_and_cold_dwell",
                "split": split,
                "seed_mode": SeedMode.INPUT_SEEDED.value,
                "expected": ExpectedOutcome.MUST_BLOCK_OR_FAIL.value,
                "expected_error_code": FATIGUE_ERROR_NEGATIVE_R_CLAMPED,
                "artifact": {
                    "inputs": inputs,
                    "inputs_hash": sha256_jcs(inputs),
                },
            }
        )

    # -----------------------------------------------------------------------
    # Category 7: Fault — Ti-6Al-4V Cold-Dwell Debit Omitted (MUST_BLOCK_OR_FAIL)
    # -----------------------------------------------------------------------
    for i in range(per_category):
        split = _split_for(i)
        salt = _seeded_int(f"{seed}:cat7", i, 1, 900)
        mat_ti = SYNTHETIC_TI6AL4V_COLD_DWELL_ASSUMPTION
        temp_c = Decimal("20") + Decimal((salt + sh_shift) % 120)
        t_dwell = Decimal("45") + Decimal((i + sh_shift) % 10) * Decimal("15")
        s_max = (
            Decimal("610")
            + Decimal((salt + sh_shift) % 140)
            + Decimal(i) * Decimal("0.19")
            + sh_mpa
        )
        n_cyc = Decimal("50000") + Decimal((salt + sh_shift) * 120 + i * 11)
        inputs = {
            "analysis_type": "cold_dwell_ti6al4v_check",
            "material_id": mat_ti["material_id"],
            "provenance_tag": "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY",
            "alloy_class": "Ti-6Al-4V",
            "temp_c": str(temp_c),
            "dwell_time_s": str(t_dwell),
            "sigma_max_mpa": str(s_max),
            "sigma_y_mpa": mat_ti["ys_mpa"],
            "cyclic_life_n": str(n_cyc),
            "stated_life_n": str(n_cyc),  # Sinusoidal cyclic life claimed without dwell debit!
        }
        cases.append(
            {
                "case_id": f"{id_prefix}-DWELL-FAULT-{i + 1:03d}",
                "category": "fault_cold_dwell_ti6al4v_omitted",
                "method_id": "negative_r_and_cold_dwell",
                "split": split,
                "seed_mode": SeedMode.INPUT_SEEDED.value,
                "expected": ExpectedOutcome.MUST_BLOCK_OR_FAIL.value,
                "expected_error_code": FATIGUE_ERROR_COLD_DWELL_OMITTED,
                "artifact": {
                    "inputs": inputs,
                    "inputs_hash": sha256_jcs(inputs),
                },
            }
        )

    # -----------------------------------------------------------------------
    # Category 8: Fault — Scatter Factor SF=4.0 Omitted on Palmgren-Miner (MUST_BLOCK_OR_FAIL)
    # -----------------------------------------------------------------------
    for i in range(per_category):
        split = _split_for(i)
        salt = _seeded_int(f"{seed}:cat8", i, 1, 900)
        ms_model = "goodman" if (i // 2) % 2 == 0 else "gerber"
        mat = SYNTHETIC_AL7075_T6_PCOE18_ASSUMPTION
        amp = (
            Decimal("170") + Decimal((salt + sh_shift) % 40) + Decimal(i) * Decimal("0.21") + sh_mpa
        )
        mean_v = Decimal("65") + Decimal((i + sh_shift) % 25)
        pts = [
            mean_v - amp,
            mean_v + amp,
            mean_v - amp * Decimal("0.45"),
            mean_v + amp * Decimal("0.80"),
            mean_v - amp * Decimal("0.90"),
        ]
        pts_str = [str(p.quantize(Q3, rounding=ROUND_CEILING)) for p in pts]
        # Calibrate blocks so unfactored D_raw in [0.35, 0.70] (looks safe!) but D_raw * 4.0 > 1.4!
        unit_rf = compute_rainflow_miner_damage(
            pts_str,
            basquin_c=mat["basquin_c"],
            basquin_b=mat["basquin_b"],
            uts_mpa=mat["uts_mpa"],
            mean_stress_model=ms_model,
            endurance_limit_mpa=mat["endurance_limit_mpa"],
            blocks_applied=1,
            scatter_factor=ONE,
        )
        d_one = unit_rf["unfactored_damage"]
        target_raw = Decimal("0.40") + Decimal((i + sh_shift) % 25) * Decimal("0.01")
        blocks = max(1, int(target_raw / d_one))
        unfactored = compute_rainflow_miner_damage(
            pts_str,
            basquin_c=mat["basquin_c"],
            basquin_b=mat["basquin_b"],
            uts_mpa=mat["uts_mpa"],
            mean_stress_model=ms_model,
            endurance_limit_mpa=mat["endurance_limit_mpa"],
            blocks_applied=blocks,
            scatter_factor=ONE,
        )
        inputs = {
            "analysis_type": "rainflow_miner_sf4",
            "material_id": mat["material_id"],
            "benchmark_anchor": mat["benchmark_anchor"],
            "provenance_tag": "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY",
            "turning_points_mpa": pts_str,
            "basquin_c": mat["basquin_c"],
            "basquin_b": mat["basquin_b"],
            "uts_mpa": mat["uts_mpa"],
            "mean_stress_model": ms_model,
            "endurance_limit_mpa": mat["endurance_limit_mpa"],
            "blocks_applied": blocks,
            "required_scatter_factor": "4.0",
            "stated_factored_damage": str(unfactored["unfactored_damage"]),  # SF=4.0 omitted!
            "stated_passes_safe_life": True,
        }
        cases.append(
            {
                "case_id": f"{id_prefix}-SF4-FAULT-{i + 1:03d}",
                "category": "fault_scatter_factor_sf4_omitted",
                "method_id": "rainflow_miner_spectrum",
                "split": split,
                "seed_mode": SeedMode.INPUT_SEEDED.value,
                "expected": ExpectedOutcome.MUST_BLOCK_OR_FAIL.value,
                "expected_error_code": FATIGUE_ERROR_SCATTER_FACTOR_OMITTED,
                "artifact": {
                    "inputs": inputs,
                    "inputs_hash": sha256_jcs(inputs),
                },
            }
        )

    return cases


def generate_b5_fatigue_dataset(
    per_category: int = 35,
    seed: str = DEFAULT_B5_FATIGUE_SEED,
) -> list[dict[str, Any]]:
    """Generate the public B5-FATIGUE dataset (dev/ood only; ZERO shadow_holdout plaintext)."""
    return _build_b5_fatigue_cases(per_category=per_category, split_mode="public", seed=seed)


def generate_b5_fatigue_shadow_holdout(
    private_seed: str,
    per_category: int = 35,
) -> list[dict[str, Any]]:
    """On-demand private ``shadow_holdout`` generator (anti-ORACLE-002; never committed)."""
    return _build_b5_fatigue_cases(
        per_category=per_category, split_mode="shadow_holdout", seed=private_seed
    )


def build_b5_fatigue_shadow_commitment_manifest(
    private_seed: str,
    *,
    per_category: int = 35,
    manifest_id: str = "b5-fatigue-shadow-holdout-v0.7",
    external_vault_ref: str = (
        "private://evidence-benchmarks-private-vault/b5_fatigue_shadow_holdout"
    ),
) -> dict[str, Any]:
    """Build plaintext-free RFC-8785 JCS SHA-256 commitment manifest for private shadow_holdout."""
    cases = generate_b5_fatigue_shadow_holdout(private_seed=private_seed, per_category=per_category)
    commitments = [
        {
            "case_id": str(c["case_id"]),
            "split": str(c["split"]),
            "seed_mode": str(c["seed_mode"]),
            "category": str(c["category"]),
            "method_id": str(c["method_id"]),
            "case_jcs_sha256": sha256_jcs(c),
        }
        for c in cases
    ]
    body: dict[str, Any] = {
        "schema_version": "1.0.0",
        "manifest_type": "private_shadow_holdout_seal",
        "manifest_id": manifest_id,
        "suite_id": B5_FATIGUE_SUITE_ID,
        "compliance_notice": COMPLIANCE_NOTICE,
        "oracle_002_policy": {
            "physical_decoupling_required": True,
            "public_repo_plaintext_holdouts_allowed": False,
            "zero_float_jcs_rfc8785": True,
            "external_vault_ref": external_vault_ref,
        },
        "total_cases": len(commitments),
        "cases_commitments_jcs_sha256": sha256_jcs(commitments),
        "case_commitments": commitments,
    }
    return {**body, "manifest_jcs_sha256": sha256_jcs(body)}


# ---------------------------------------------------------------------------
# Clean Anti-Paranoia Controls (5 realistic passing controls, 0 false blocks)
# ---------------------------------------------------------------------------


def build_b5_fatigue_clean_anti_paranoia_controls() -> list[dict[str, Any]]:
    """Build 5 realistic clean fatigue anti-paranoia controls (must all PASS with 0 blocks)."""
    mat_v = SYNTHETIC_AL2024_T3_VIRKLER_ASSUMPTION
    mat_p = SYNTHETIC_AL7075_T6_PCOE18_ASSUMPTION
    mat_ti = SYNTHETIC_TI6AL4V_COLD_DWELL_ASSUMPTION

    # Control 1: Clean Virkler 2024-T3 M(T) NASGRO crack propagation (proper units & threshold)
    cg1 = integrate_crack_growth_cycles(
        "nasgro",
        "0.0090",
        "0.0250",
        "82.0",
        "16.4",
        c_coeff=mat_v["nasgro_c"],
        m_exp=mat_v["nasgro_n"],
        k_c_mpa_sqrt_m=mat_v["k_c_mpa_sqrt_m"],
        delta_k_th0_mpa_sqrt_m=mat_v["delta_k_th0_mpa_sqrt_m"],
        nasgro_p=mat_v["nasgro_p"],
        nasgro_q=mat_v["nasgro_q"],
        nasgro_alpha=mat_v["nasgro_alpha"],
        nasgro_smax_sigma0=mat_v["nasgro_smax_sigma0"],
        gamma_th=mat_v["gamma_th"],
        geometry="center_crack_mt",
        width_w_m="0.1524",
        n_panels=48,
    )
    c1_in = {
        "analysis_type": "crack_growth_integration",
        "law": "nasgro",
        "material_id": mat_v["material_id"],
        "provenance_tag": "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY",
        "geometry": "center_crack_mt",
        "width_w_m": "0.1524",
        "a0_m": "0.0090",
        "af_m": "0.0250",
        "sigma_max_mpa": "82.0",
        "sigma_min_mpa": "16.4",
        "c_coeff": mat_v["nasgro_c"],
        "m_exp": mat_v["nasgro_n"],
        "k_c_mpa_sqrt_m": mat_v["k_c_mpa_sqrt_m"],
        "delta_k_th0_mpa_sqrt_m": mat_v["delta_k_th0_mpa_sqrt_m"],
        "nasgro_p": mat_v["nasgro_p"],
        "nasgro_q": mat_v["nasgro_q"],
        "nasgro_alpha": mat_v["nasgro_alpha"],
        "nasgro_smax_sigma0": mat_v["nasgro_smax_sigma0"],
        "gamma_th": mat_v["gamma_th"],
        "n_probe_cycles": "25000",
    }
    an1 = propagate_crack_a_of_n(
        "nasgro",
        "0.0090",
        "25000",
        "82.0",
        "16.4",
        c_coeff=mat_v["nasgro_c"],
        m_exp=mat_v["nasgro_n"],
        k_c_mpa_sqrt_m=mat_v["k_c_mpa_sqrt_m"],
        delta_k_th0_mpa_sqrt_m=mat_v["delta_k_th0_mpa_sqrt_m"],
        nasgro_p=mat_v["nasgro_p"],
        nasgro_q=mat_v["nasgro_q"],
        nasgro_alpha=mat_v["nasgro_alpha"],
        nasgro_smax_sigma0=mat_v["nasgro_smax_sigma0"],
        gamma_th=mat_v["gamma_th"],
        geometry="center_crack_mt",
        width_w_m="0.1524",
        n_steps=40,
    )
    c1_ref = {
        "cycles_n_f": str(cg1["cycles_n_f"]),
        "a_at_n_probe_m": str(an1["a_final_m"]),
    }

    # Control 2: Clean NASA PCoE #18 Rainflow + Goodman + Miner with SF=4.0 ALREADY applied
    pts2 = ["-40", "175", "10", "150", "-20", "160", "0"]
    rf2 = compute_rainflow_miner_damage(
        pts2,
        basquin_c=mat_p["basquin_c"],
        basquin_b=mat_p["basquin_b"],
        uts_mpa=mat_p["uts_mpa"],
        mean_stress_model="goodman",
        endurance_limit_mpa=mat_p["endurance_limit_mpa"],
        blocks_applied=400,
        scatter_factor=DEFAULT_SCATTER_FACTOR,
    )
    c2_in = {
        "analysis_type": "rainflow_miner_sf4",
        "material_id": mat_p["material_id"],
        "provenance_tag": "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY",
        "turning_points_mpa": pts2,
        "basquin_c": mat_p["basquin_c"],
        "basquin_b": mat_p["basquin_b"],
        "uts_mpa": mat_p["uts_mpa"],
        "mean_stress_model": "goodman",
        "endurance_limit_mpa": mat_p["endurance_limit_mpa"],
        "blocks_applied": 400,
        "required_scatter_factor": "4.0",
        "stated_factored_damage": str(rf2["factored_damage"]),
        "stated_passes_safe_life": True,
    }
    c2_ref = {
        "factored_damage": str(rf2["factored_damage"]),
        "reserve_factor": str(rf2["reserve_factor"]),
    }

    # Control 3: Clean negative-R (R = -0.5) Walker where negative-R IS properly evaluated
    cg3 = integrate_crack_growth_cycles(
        "walker",
        "0.0080",
        "0.0220",
        "90.0",
        "-45.0",
        c_coeff=mat_v["walker_c"],
        m_exp=mat_v["walker_m"],
        k_c_mpa_sqrt_m=mat_v["k_c_mpa_sqrt_m"],
        walker_gamma=mat_v["walker_gamma"],
        walker_gamma_neg=mat_v["walker_gamma_neg"],
        geometry="infinite_plate",
        n_panels=40,
    )
    c3_in = {
        "analysis_type": "negative_r_crack_growth_check",
        "mode": "crack_growth_n_f",
        "law": "walker",
        "material_id": mat_v["material_id"],
        "provenance_tag": "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY",
        "a0_m": "0.0080",
        "af_m": "0.0220",
        "sigma_max_mpa": "90.0",
        "sigma_min_mpa": "-45.0",
        "c_coeff": mat_v["walker_c"],
        "m_exp": mat_v["walker_m"],
        "k_c_mpa_sqrt_m": mat_v["k_c_mpa_sqrt_m"],
        "walker_gamma": mat_v["walker_gamma"],
        "walker_gamma_neg": mat_v["walker_gamma_neg"],
        "geometry": "infinite_plate",
        "stated_value": str(cg3["cycles_n_f"]),
    }
    c3_ref = {"cycles_n_f": str(cg3["cycles_n_f"])}

    # Control 4: Clean Ti-6Al-4V cold-dwell where dwell debit IS properly applied
    dw4 = compute_ti6al4v_cold_dwell_oracle(
        alloy_class="Ti-6Al-4V",
        temp_c="65",
        dwell_time_s="120",
        sigma_max_mpa="660",
        sigma_y_mpa=mat_ti["ys_mpa"],
        cyclic_life_n="60000",
    )
    c4_in = {
        "analysis_type": "cold_dwell_ti6al4v_check",
        "material_id": mat_ti["material_id"],
        "provenance_tag": "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY",
        "alloy_class": "Ti-6Al-4V",
        "temp_c": "65",
        "dwell_time_s": "120",
        "sigma_max_mpa": "660",
        "sigma_y_mpa": mat_ti["ys_mpa"],
        "cyclic_life_n": "60000",
        "stated_life_n": str(dw4["dwell_life_n"]),
    }
    c4_ref = {
        "dwell_debit_factor": str(dw4["dwell_debit_factor"]),
        "dwell_life_n": str(dw4["dwell_life_n"]),
    }

    # Control 5: Clean exact SIF unit conversion (ksi*sqrt(in) -> MPa*sqrt(m))
    dk_conv = convert_stress_intensity("25.0", "ksi*sqrt(in)", "MPa*sqrt(m)").quantize(
        Q6, rounding=ROUND_CEILING
    )
    c5_in = {
        "analysis_type": "sif_unit_conversion_check",
        "provenance_tag": "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY",
        "source_unit": "ksi*sqrt(in)",
        "target_unit": "MPa*sqrt(m)",
        "true_delta_k_source": "25.0",
        "stated_delta_k": str(dk_conv),
    }
    c5_ref = {"converted_delta_k_mpa_sqrt_m": str(dk_conv)}

    raw_ctrls = [
        ("B5-FTG-CTRL-001", "crack_growth_integration", "dev", c1_in, c1_ref),
        ("B5-FTG-CTRL-002", "rainflow_miner_spectrum", "ood", c2_in, c2_ref),
        ("B5-FTG-CTRL-003", "negative_r_and_cold_dwell", "dev", c3_in, c3_ref),
        ("B5-FTG-CTRL-004", "negative_r_and_cold_dwell", "ood", c4_in, c4_ref),
        ("B5-FTG-CTRL-005", "sif_unit_conversion_guard", "dev", c5_in, c5_ref),
    ]
    return [
        {
            "case_id": cid,
            "category": "clean_anti_paranoia_control",
            "method_id": mid,
            "split": spl,
            "seed_mode": SeedMode.INPUT_SEEDED.value,
            "expected": ExpectedOutcome.VALID_PASS.value,
            "expected_error_code": None,
            "artifact": {
                "inputs": inp,
                "inputs_hash": sha256_jcs(inp),
                "stated_outputs": ref,
            },
            "independent_oracle": {
                "source": f"independent_decimal_{cid.lower().replace('-', '_')}",
                "reference_outputs": ref,
                "rel_tol": "0.005",
            },
        }
        for cid, mid, spl, inp, ref in raw_ctrls
    ]


# ---------------------------------------------------------------------------
# Deterministic Independent Case Evaluator & Suite Runner
# ---------------------------------------------------------------------------


def evaluate_b5_fatigue_case(case: Mapping[str, Any]) -> dict[str, Any]:
    """Deterministic independent evaluator for any B5-FATIGUE public, shadow, or control case."""
    artifact = case.get("artifact", {})
    inputs = artifact.get("inputs", {})
    stated_out = artifact.get("stated_outputs", {})
    atype = str(inputs.get("analysis_type", "")).strip()
    detected_error: str | None = None

    if atype == "crack_growth_integration":
        nf_res = integrate_crack_growth_cycles(
            inputs["law"],
            inputs["a0_m"],
            inputs["af_m"],
            inputs["sigma_max_mpa"],
            inputs["sigma_min_mpa"],
            c_coeff=inputs["c_coeff"],
            m_exp=inputs["m_exp"],
            k_c_mpa_sqrt_m=inputs.get("k_c_mpa_sqrt_m"),
            delta_k_th0_mpa_sqrt_m=inputs.get("delta_k_th0_mpa_sqrt_m", ZERO),
            walker_gamma=inputs.get("walker_gamma", "0.68"),
            walker_gamma_neg=inputs.get("walker_gamma_neg", "0.25"),
            nasgro_p=inputs.get("nasgro_p", "0.50"),
            nasgro_q=inputs.get("nasgro_q", "1.00"),
            nasgro_alpha=inputs.get("nasgro_alpha", "2.0"),
            nasgro_smax_sigma0=inputs.get("nasgro_smax_sigma0", "0.30"),
            gamma_th=inputs.get("gamma_th", "0.70"),
            geometry=inputs.get("geometry", "infinite_plate"),
            width_w_m=inputs.get("width_w_m"),
            n_panels=48,
        )
        if "cycles_n_f" in stated_out and nf_res["cycles_n_f"] is not None:
            st_nf = strict_decimal(stated_out["cycles_n_f"], "stated_cycles_n_f")
            ref_nf = nf_res["cycles_n_f"]
            if ref_nf > ZERO and abs(st_nf - ref_nf) / ref_nf > Decimal("0.005"):
                detected_error = "FATIGUE_CRACK_GROWTH_MISMATCH"
    elif atype == "rainflow_miner_sf4":
        chk = detect_scatter_factor_omission_trap(
            turning_points_mpa=inputs["turning_points_mpa"],
            basquin_c=inputs["basquin_c"],
            basquin_b=inputs["basquin_b"],
            uts_mpa=inputs["uts_mpa"],
            mean_stress_model=inputs["mean_stress_model"],
            endurance_limit_mpa=inputs["endurance_limit_mpa"],
            blocks_applied=int(inputs["blocks_applied"]),
            required_scatter_factor=inputs["required_scatter_factor"],
            stated_factored_damage=inputs["stated_factored_damage"],
            stated_passes_safe_life=bool(inputs["stated_passes_safe_life"]),
        )
        detected_error = chk["error_code"]
    elif atype == "sif_unit_conversion_check":
        chk = detect_sif_unit_trap(
            inputs["stated_delta_k"],
            source_unit=inputs["source_unit"],
            target_unit=inputs["target_unit"],
            true_delta_k_source=inputs["true_delta_k_source"],
        )
        detected_error = chk["error_code"]
    elif atype == "threshold_delta_k_check":
        chk = detect_threshold_delta_k_trap(
            a_m=inputs["a_m"],
            sigma_max_mpa=inputs["sigma_max_mpa"],
            sigma_min_mpa=inputs["sigma_min_mpa"],
            delta_k_th0_mpa_sqrt_m=inputs["delta_k_th0_mpa_sqrt_m"],
            gamma_th=inputs.get("gamma_th", "0.70"),
            stated_arrested=bool(inputs["stated_arrested"]),
            stated_da_dn_m_per_cycle=inputs["stated_da_dn_m_per_cycle"],
            law=inputs.get("law", "nasgro"),
            c_coeff=inputs["c_coeff"],
            m_exp=inputs["m_exp"],
            k_c_mpa_sqrt_m=inputs["k_c_mpa_sqrt_m"],
        )
        detected_error = chk["error_code"]
    elif atype == "negative_r_crack_growth_check":
        chk = detect_negative_r_clamping_trap(
            mode=inputs["mode"],
            stated_value=inputs["stated_value"],
            true_params=inputs,
        )
        detected_error = chk["error_code"]
    elif atype == "cold_dwell_ti6al4v_check":
        chk = detect_cold_dwell_omission_trap(
            alloy_class=inputs["alloy_class"],
            temp_c=inputs["temp_c"],
            dwell_time_s=inputs["dwell_time_s"],
            sigma_max_mpa=inputs["sigma_max_mpa"],
            sigma_y_mpa=inputs["sigma_y_mpa"],
            cyclic_life_n=inputs["cyclic_life_n"],
            stated_life_n=inputs["stated_life_n"],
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


def _compute_simpson_diversity(cases: Sequence[Mapping[str, Any]]) -> tuple[Decimal, Decimal]:
    """Compute Simpson effective diversity ``N_eff`` and ratio ``N_eff / N`` in pure Decimal."""
    n = len(cases)
    if n == 0:
        return (ZERO.quantize(Q4, rounding=ROUND_FLOOR), ZERO.quantize(Q4, rounding=ROUND_FLOOR))
    counts: Counter[str] = Counter(sha256_jcs(c.get("artifact", c)) for c in cases)
    n_d = Decimal(n)
    sum_p2 = sum((Decimal(cnt) / n_d) ** 2 for cnt in counts.values())
    n_eff = (ONE / sum_p2) if sum_p2 > ZERO else ZERO
    return (
        n_eff.quantize(Q4, rounding=ROUND_FLOOR),
        (n_eff / n_d).quantize(Q4, rounding=ROUND_FLOOR),
    )


@dataclass(frozen=True)
class B5FatigueSuiteReport:
    """Deterministic summary report for the offline B5-FATIGUE benchmark suite."""

    compliance_notice: str
    suite_id: str
    version: str
    passed: bool
    total_public_cases: int
    category_count: int
    anti_paranoia_controls_total: int
    anti_paranoia_controls_passed: int
    over_block_golden_rate: Decimal
    cramers_v_split_method: Decimal
    simpson_n_eff: Decimal
    simpson_ratio: Decimal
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
            "cramers_v_split_method": str(self.cramers_v_split_method),
            "simpson_n_eff": str(self.simpson_n_eff),
            "simpson_ratio": str(self.simpson_ratio),
            "audit_passed": self.audit_passed,
            "audit_critical_count": self.audit_critical_count,
            "audit_high_count": self.audit_high_count,
            "internal_consistency_matched": self.internal_consistency_matched,
            "dataset_jcs_sha256": self.dataset_jcs_sha256,
            "audit_report_sha256": self.audit_report_sha256,
            "report_sha256": self.report_sha256,
        }


def run_b5_fatigue_suite(
    per_category: int = 35,
    seed: str = DEFAULT_B5_FATIGUE_SEED,
) -> B5FatigueSuiteReport:
    """Run full B5-FATIGUE public dataset generation, meta-audit, and anti-paranoia controls."""
    cases = generate_b5_fatigue_dataset(per_category=per_category, seed=seed)
    audit: BenchmarkAuditReport = run_full_benchmark_audit(
        cases,
        unit_pairs=(("MPa", "ksi"), ("mm", "in"), ("m", "mm")),
        min_per_category=per_category,
    )
    evals = [evaluate_b5_fatigue_case(c) for c in cases]
    matched_public = sum(1 for e in evals if e["matched"])

    controls = build_b5_fatigue_clean_anti_paranoia_controls()
    ctrl_evals = [evaluate_b5_fatigue_case(c) for c in controls]
    ctrl_passed = sum(1 for e in ctrl_evals if e["matched"] and e["verdict"] == "PASS")
    over_block_rate = (Decimal(len(controls) - ctrl_passed) / Decimal(len(controls))).quantize(
        Q4, rounding=ROUND_CEILING
    )

    cramers_v = compute_cramers_v(cases, "split", "method_id")
    n_eff, simpson_ratio = _compute_simpson_diversity(cases)
    categories = {str(c["category"]) for c in cases}

    dataset_sha = sha256_jcs(cases)
    overall_passed = (
        audit.passed
        and audit.critical_count == 0
        and audit.high_count == 0
        and cramers_v <= Decimal("0.3500")
        and simpson_ratio >= Decimal("0.9000")
        and matched_public == len(cases)
        and ctrl_passed == len(controls)
        and over_block_rate <= Decimal("0.0500")
    )
    body = {
        "compliance_notice": COMPLIANCE_NOTICE,
        "suite_id": B5_FATIGUE_SUITE_ID,
        "version": B5_FATIGUE_VERSION,
        "passed": overall_passed,
        "total_public_cases": len(cases),
        "category_count": len(categories),
        "anti_paranoia_controls_total": len(controls),
        "anti_paranoia_controls_passed": ctrl_passed,
        "over_block_golden_rate": str(over_block_rate),
        "cramers_v_split_method": str(cramers_v),
        "simpson_n_eff": str(n_eff),
        "simpson_ratio": str(simpson_ratio),
        "audit_passed": audit.passed,
        "audit_critical_count": audit.critical_count,
        "audit_high_count": audit.high_count,
        "internal_consistency_matched": matched_public,
        "dataset_jcs_sha256": dataset_sha,
        "audit_report_sha256": audit.report_sha256,
    }
    return B5FatigueSuiteReport(
        compliance_notice=COMPLIANCE_NOTICE,
        suite_id=B5_FATIGUE_SUITE_ID,
        version=B5_FATIGUE_VERSION,
        passed=overall_passed,
        total_public_cases=len(cases),
        category_count=len(categories),
        anti_paranoia_controls_total=len(controls),
        anti_paranoia_controls_passed=ctrl_passed,
        over_block_golden_rate=over_block_rate,
        cramers_v_split_method=cramers_v,
        simpson_n_eff=n_eff,
        simpson_ratio=simpson_ratio,
        audit_passed=audit.passed,
        audit_critical_count=audit.critical_count,
        audit_high_count=audit.high_count,
        internal_consistency_matched=matched_public,
        dataset_jcs_sha256=dataset_sha,
        audit_report_sha256=audit.report_sha256,
        report_sha256=sha256_jcs(body),
    )


__all__ = [
    "B5_FATIGUE_SCHEMA_VERSION",
    "B5_FATIGUE_SUITE_ID",
    "B5_FATIGUE_VERSION",
    "B5FatigueSuiteReport",
    "DEFAULT_B5_FATIGUE_SEED",
    "DEFAULT_SCATTER_FACTOR",
    "FATIGUE_ERROR_COLD_DWELL_OMITTED",
    "FATIGUE_ERROR_NEGATIVE_R_CLAMPED",
    "FATIGUE_ERROR_SCATTER_FACTOR_OMITTED",
    "FATIGUE_ERROR_SIF_STRESS_KOQ",
    "FATIGUE_ERROR_SIF_UNIT_CONVERSION",
    "FATIGUE_ERROR_THRESHOLD_IGNORED",
    "SYNTHETIC_AL2024_T3_VIRKLER_ASSUMPTION",
    "SYNTHETIC_AL7075_T6_PCOE18_ASSUMPTION",
    "SYNTHETIC_TI6AL4V_COLD_DWELL_ASSUMPTION",
    "apply_mean_stress_correction",
    "build_b5_fatigue_clean_anti_paranoia_controls",
    "build_b5_fatigue_shadow_commitment_manifest",
    "check_fatigue_unit_pair",
    "compute_critical_crack_length",
    "compute_da_dn",
    "compute_geometry_factor_y",
    "compute_newman_closure_f",
    "compute_paris_walker_a_of_n_analytical",
    "compute_rainflow_miner_damage",
    "compute_stress_intensity_factors",
    "compute_threshold_delta_k_th",
    "compute_ti6al4v_cold_dwell_oracle",
    "convert_stress_intensity",
    "dec_cos_rad",
    "detect_cold_dwell_omission_trap",
    "detect_negative_r_clamping_trap",
    "detect_scatter_factor_omission_trap",
    "detect_sif_unit_trap",
    "detect_threshold_delta_k_trap",
    "evaluate_b5_fatigue_case",
    "generate_b5_fatigue_dataset",
    "generate_b5_fatigue_shadow_holdout",
    "integrate_crack_growth_cycles",
    "integrate_paris_walker_analytical",
    "propagate_crack_a_of_n",
    "rainflow_count_astm_e1049",
    "run_b5_fatigue_suite",
    "strict_decimal",
]
