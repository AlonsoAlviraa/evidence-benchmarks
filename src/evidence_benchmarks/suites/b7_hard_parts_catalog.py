"""B7-PARTS-CATALOG: 12-Part Pure-Decimal Aerospace/Rotorcraft/eVTOL Benchmark Catalog.

Builds a 100% public/synthetic (``ASSUMPTION_SYNTHETIC_NON_PROPRIETARY``, zero employer or
proprietary data) 12-part structural catalog in strict ``decimal.Decimal`` arithmetic:

  - ZERO Python ``float`` literals or ``float()`` conversions
  - ZERO ``math``, ``numpy``, network, or ``evidence_*`` SUT imports
  - Exact pure-Decimal transcendental helpers (Machin ``pi``, ``sqrt``, ``cbrt``, ``pow``,
    ``ln``, ``exp``, ``log10``, ``sinh``, ``cosh``, ``tanh``, ``coth``)
  - Conservative rounding (``ROUND_FLOOR`` on RF/MS/lower-bounds; ``ROUND_CEILING`` on
    stresses/deflections/errors/GCI)
  - 3 progressive design tiers per part: ``T0_NAIVE_COARSE``, ``T1_REPAIRED_SAFE``,
    ``T2_PARETO_OPTIMAL`` (36 progression scenarios)
  - 3 adversarial/corrupted variants per part: subtle negative margin, KoQ unit trap,
    and physics omission / hidden overload / geometry trap (36 adversarial scenarios)
  - Total = 72 RFC-8785 JCS SHA-256 hash-sealed scenarios with input-only deterministic
    re-verification (``reverify_part_scenario``)
  - External solver CLI license governance (``MYSTRAN=MIT``, ``CalculiX=GPL-2.0-only``,
    ``gmsh=AGPL-3.0-or-later``, ``gpl_runtime_linked=False``)

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from decimal import ROUND_CEILING, ROUND_FLOOR, ROUND_HALF_EVEN, Decimal, InvalidOperation
from enum import StrEnum
from typing import Any

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.decimal_stats import isolated_decimal_context, to_decimal
from evidence_benchmarks.provenance import canonical_jcs_bytes, sha256_jcs

# =============================================================================
# 0. Suite Constants, Mandatory Disclaimer & Solver Governance
# =============================================================================

CATALOG_SUITE_ID: str = "B7-PARTS-CATALOG"
CATALOG_SCHEMA_VERSION: str = "1.0.0"
PROVENANCE_TAG_SYNTHETIC: str = "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY"
INTERNAL_PREC: int = 50

ZERO: Decimal = Decimal("0")
ONE: Decimal = Decimal("1")
TWO: Decimal = Decimal("2")
THREE: Decimal = Decimal("3")
FOUR: Decimal = Decimal("4")
SIX: Decimal = Decimal("6")
TWELVE: Decimal = Decimal("12")
HUNDRED: Decimal = Decimal("100")
THOUSAND: Decimal = Decimal("1000")
MILLION: Decimal = Decimal("1000000")
G_STD: Decimal = Decimal("9.80665")

Q2: Decimal = Decimal("0.01")
Q4: Decimal = Decimal("0.0001")
Q6: Decimal = Decimal("0.000001")

T2_MS_MIN: Decimal = Decimal("0.02")
T2_MS_MAX: Decimal = Decimal("0.25")
GCI_CONVERGED_LIMIT_PCT: Decimal = Decimal("1.50")

# Exact SI conversion factors for KoQ unit traps (NIST SP 811).
LBF_TO_N: Decimal = Decimal("4.4482216152605")
LBF_FT_TO_NM: Decimal = Decimal("1.3558179483314004")
PSI_TO_KPA: Decimal = Decimal("6.894757293168361")
KSI_TO_MPA: Decimal = Decimal("6.894757293168361")
KGF_MM_TO_N_MM: Decimal = Decimal("9.80665")
KGF_M_TO_NM: Decimal = Decimal("9.80665")
KIP_TO_KN: Decimal = Decimal("4.4482216152605")
SLUG_FT2_TO_KGM2: Decimal = Decimal("1.3558179483314004")
DAN_TO_N: Decimal = Decimal("10")
CELSIUS_TO_KELVIN_OFFSET: Decimal = Decimal("273.15")

# Real public NIST STEP AP242 mesh anchors (FTC09 & CTC03).
NIST_FTC09_ANCHOR: dict[str, str] = {
    "artifact_id": "NIST_FTC09_STEP_AP242",
    "source_class": "PUBLIC_NIST_STEP_AP242_SYNTHETIC_LOAD",
    "node_count": "33603",
    "c3d10_tet_count": "16675",
    "outer_tri_count": "11306",
    "u_max_mm": "0.7787",
    "sigma_vm_MPa": "378.43",
    "mass_ref_kg": "1.840",
}

NIST_CTC03_ANCHOR: dict[str, str] = {
    "artifact_id": "NIST_CTC03_STEP_AP242",
    "source_class": "PUBLIC_NIST_STEP_AP242_SYNTHETIC_LOAD",
    "node_count": "10449",
    "c3d10_tet_count": "4926",
    "t_sheet_mm": "1.9",
    "dY_mm": "464.042",
    "oop_force_N": "5000",
    "oop_load_dir": "DIR=3",
    "oop_moment_Nm": "2320.21",
    "oop_delta_mm": "13882.57",
    "oop_sigma_vm_MPa": "53682.47",
    "safe_transverse_force_N": "5",
    "inplane_force_N": "5000",
    "inplane_load_dir": "DIR=2",
    "inplane_sigma_axial_MPa": "10.91",
    "mass_ref_1p9mm_kg": "0.680",
}

SOLVER_LICENSE_GOVERNANCE: dict[str, dict[str, Any]] = {
    "MYSTRAN": {
        "spdx_license": "MIT",
        "execution_mode": "external_cli_only",
        "gpl_runtime_linked": False,
    },
    "CalculiX": {
        "spdx_license": "GPL-2.0-only",
        "execution_mode": "external_cli_only",
        "gpl_runtime_linked": False,
    },
    "gmsh": {
        "spdx_license": "AGPL-3.0-or-later",
        "execution_mode": "external_cli_only",
        "gpl_runtime_linked": False,
    },
}


class DesignTier(StrEnum):
    """Progressive design tier or adversarial variant identifier."""

    T0_NAIVE_COARSE = "T0_NAIVE_COARSE"
    T1_REPAIRED_SAFE = "T1_REPAIRED_SAFE"
    T2_PARETO_OPTIMAL = "T2_PARETO_OPTIMAL"
    ADV_SUBTLE_NEG_MARGIN = "ADV_SUBTLE_NEG_MARGIN"
    ADV_KOQ_UNIT_TRAP = "ADV_KOQ_UNIT_TRAP"
    ADV_PHYSICS_TRAP = "ADV_PHYSICS_TRAP"


PROGRESSION_TIERS: tuple[DesignTier, ...] = (
    DesignTier.T0_NAIVE_COARSE,
    DesignTier.T1_REPAIRED_SAFE,
    DesignTier.T2_PARETO_OPTIMAL,
)

ADVERSARIAL_TIERS: tuple[DesignTier, ...] = (
    DesignTier.ADV_SUBTLE_NEG_MARGIN,
    DesignTier.ADV_KOQ_UNIT_TRAP,
    DesignTier.ADV_PHYSICS_TRAP,
)

ALL_PART_IDS: tuple[str, ...] = (
    "B7-P01_ROTOR_HUB_YOKE_TI64",
    "B7-P02_FUSELAGE_DOOR_SURROUND",
    "B7-P03_CFRP_HAT_PANEL_PLY_DROP",
    "B7-P04_LG_TRUNNION_OBLIQUE_LUG",
    "B7-P05_TURBINE_BLISK_CONTAINMENT",
    "B7-P06_MGB_PLANETARY_RING_GEAR",
    "B7-P07_EVTOL_TILT_PYLON_MOUNT",
    "B7-P08_WINGBOX_BOLTED_SHEAR_TIE",
    "B7-P09_EXHAUST_FIREWALL_THERMAL",
    "B7-P10_BONDED_STEP_LAP_JOINT",
    "B7-P11_NIST_FTC09_THIN_PLATE",
    "B7-P12_NIST_CTC03_SHEET_TRAP",
)

PART_METADATA: dict[str, dict[str, str]] = {
    "B7-P01_ROTOR_HUB_YOKE_TI64": {
        "title": "Main rotor forged Ti-6Al-4V hub yoke / flexbeam transition",
        "material": "Ti-6Al-4V (synthetic annealed forging)",
        "domain": "centrifugal + flapping bending + Goodman fatigue",
        "primary_solver": "MYSTRAN",
    },
    "B7-P02_FUSELAGE_DOOR_SURROUND": {
        "title": "Pressurized cabin door surround cutout",
        "material": "Al-2024-T351 (synthetic sheet/doubler)",
        "domain": "hoop + shear + elliptical cutout Kt + tear strap",
        "primary_solver": "MYSTRAN",
    },
    "B7-P03_CFRP_HAT_PANEL_PLY_DROP": {
        "title": "CFRP hat-stiffened wing panel with ply-drop runout",
        "material": "IM7/8552-class synthetic [45/0/-45/90]_s",
        "domain": "ETW/BVID knockdowns + local buckling + ply-drop ILSS",
        "primary_solver": "CalculiX",
    },
    "B7-P04_LG_TRUNNION_OBLIQUE_LUG": {
        "title": "Forged landing gear trunnion lug under oblique load",
        "material": "300M/4340M-class synthetic alloy steel",
        "domain": "oblique bearing-bypass + e/D + W/D + tearout",
        "primary_solver": "CalculiX",
    },
    "B7-P05_TURBINE_BLISK_CONTAINMENT": {
        "title": "Fan/turbine containment casing",
        "material": "Inconel 718-class synthetic alloy",
        "domain": "blade burst kinetic energy + Miles 3-sigma random vibration",
        "primary_solver": "CalculiX",
    },
    "B7-P06_MGB_PLANETARY_RING_GEAR": {
        "title": "Main gearbox planetary ring gear housing",
        "material": "AMS 6265 / 9310-class synthetic gear steel",
        "domain": "Hertzian contact + Lewis tooth root bending + spalling H=0",
        "primary_solver": "MYSTRAN",
    },
    "B7-P07_EVTOL_TILT_PYLON_MOUNT": {
        "title": "eVTOL tilt-rotor pylon mount",
        "material": "Ti-6Al-4V (synthetic structural tube-lug)",
        "domain": "gyroscopic whirl moment + 26g crash load factor + fatigue",
        "primary_solver": "MYSTRAN",
    },
    "B7-P08_WINGBOX_BOLTED_SHEAR_TIE": {
        "title": "Multi-row bolted rib-to-skin shear tie",
        "material": "Al-7075-T651 + Ti-6Al-4V fasteners (synthetic)",
        "domain": "bearing-bypass + eccentric prying",
        "primary_solver": "MYSTRAN",
    },
    "B7-P09_EXHAUST_FIREWALL_THERMAL": {
        "title": "Coupled thermo-mechanical exhaust firewall",
        "material": "Inconel 625-class synthetic sheet",
        "domain": "delta-T=480 K thermal buckling + Larson-Miller creep",
        "primary_solver": "CalculiX",
    },
    "B7-P10_BONDED_STEP_LAP_JOINT": {
        "title": "Composite-to-metal double-lap stepped bonded joint",
        "material": "CFRP / Ti-6Al-4V / toughened epoxy film (synthetic)",
        "domain": "Volkersen shear lag + wet Tg knockdown",
        "primary_solver": "CalculiX",
    },
    "B7-P11_NIST_FTC09_THIN_PLATE": {
        "title": "High-density multi-pocket thin Al-7075 plate (NIST FTC09)",
        "material": "Al-7075-T6 (synthetic load on public NIST STEP AP242 mesh)",
        "domain": "33,603-node C3D10 plate FEA anchor + mesh convergence",
        "primary_solver": "CalculiX",
    },
    "B7-P12_NIST_CTC03_SHEET_TRAP": {
        "title": "Thin-gauge 1.9 mm Al-7075 housing (NIST CTC03 overload trap)",
        "material": "Al-7075-T6 (synthetic load on public NIST STEP AP242 mesh)",
        "domain": "DIR=3 out-of-plane overload trap vs DIR=2 in-plane & 5 N load",
        "primary_solver": "CalculiX",
    },
}


# =============================================================================
# 1. Pure-Decimal Mathematical Kernel (ZERO math / numpy / float)
# =============================================================================


def _q_floor(val: Decimal, quant: Decimal = Q4) -> Decimal:
    out = val.quantize(quant, rounding=ROUND_FLOOR)
    return Decimal("0").quantize(quant) if out == ZERO else out


def _q_ceil(val: Decimal, quant: Decimal = Q4) -> Decimal:
    out = val.quantize(quant, rounding=ROUND_CEILING)
    return Decimal("0").quantize(quant) if out == ZERO else out


def _q_even(val: Decimal, quant: Decimal = Q4) -> Decimal:
    out = val.quantize(quant, rounding=ROUND_HALF_EVEN)
    return Decimal("0").quantize(quant) if out == ZERO else out


def _dec_str(val: Decimal, quant: Decimal = Q4, mode: str = "even") -> str:
    if mode == "floor":
        return str(_q_floor(val, quant))
    if mode == "ceil":
        return str(_q_ceil(val, quant))
    return str(_q_even(val, quant))


def _dec_atan_inv(inv_n: int, prec: int = 55) -> Decimal:
    """Compute arctan(1/inv_n) in pure Decimal via Gregory-Leibniz alternating series."""
    with isolated_decimal_context(prec=prec + 10):
        x = ONE / Decimal(inv_n)
        x2 = x * x
        term = x
        total = term
        k = 1
        tol = Decimal(10) ** (-(prec + 4))
        while True:
            term *= x2
            add = term / Decimal(2 * k + 1)
            if abs(add) < tol:
                break
            total = total - add if (k % 2 == 1) else total + add
            k += 1
        return total


def dec_pi(prec: int = 50) -> Decimal:
    """Compute pi in pure Decimal via Machin's formula: pi = 16*atan(1/5) - 4*atan(1/239)."""
    with isolated_decimal_context(prec=prec + 12):
        val = Decimal(16) * _dec_atan_inv(5, prec + 4) - FOUR * _dec_atan_inv(239, prec + 4)
        return +val


PI_DEC: Decimal = dec_pi(50)


def dec_sqrt(x: Decimal) -> Decimal:
    """Pure-Decimal square root with domain guard."""
    xd = to_decimal(x, "x")
    if xd < ZERO:
        raise ValueError(f"dec_sqrt domain error: x={xd} < 0")
    if xd == ZERO:
        return ZERO
    with isolated_decimal_context(prec=INTERNAL_PREC):
        return xd.sqrt()


def dec_cbrt(x: Decimal) -> Decimal:
    """Pure-Decimal cube root via Newton-Raphson iteration."""
    xd = to_decimal(x, "x")
    if xd == ZERO:
        return ZERO
    neg = xd < ZERO
    a = -xd if neg else xd
    with isolated_decimal_context(prec=INTERNAL_PREC + 10):
        exp_approx = a.adjusted() // 3
        y = Decimal(10) ** exp_approx
        if y == ZERO:
            y = ONE
        tol = Decimal("1e-44")
        for _ in range(120):
            y_next = (TWO * y + a / (y * y)) / THREE
            if abs(y_next - y) <= tol * abs(y_next):
                y = y_next
                break
            y = y_next
        return -y if neg else y


def dec_ln(x: Decimal) -> Decimal:
    """Pure-Decimal natural logarithm with domain guard."""
    xd = to_decimal(x, "x")
    if xd <= ZERO:
        raise ValueError(f"dec_ln domain error: x={xd} <= 0")
    with isolated_decimal_context(prec=INTERNAL_PREC):
        return xd.ln()


def dec_exp(x: Decimal) -> Decimal:
    """Pure-Decimal exponential."""
    xd = to_decimal(x, "x")
    with isolated_decimal_context(prec=INTERNAL_PREC):
        return xd.exp()


def dec_log10(x: Decimal) -> Decimal:
    """Pure-Decimal base-10 logarithm."""
    xd = to_decimal(x, "x")
    if xd <= ZERO:
        raise ValueError(f"dec_log10 domain error: x={xd} <= 0")
    with isolated_decimal_context(prec=INTERNAL_PREC):
        return xd.ln() / Decimal(10).ln()


def dec_pow(base: Decimal, exponent: Decimal) -> Decimal:
    """Pure-Decimal power ``base ** exponent`` supporting positive bases and integer exponents."""
    bd = to_decimal(base, "base")
    ed = to_decimal(exponent, "exponent")
    with isolated_decimal_context(prec=INTERNAL_PREC):
        if ed == ZERO:
            return ONE
        if bd == ZERO:
            if ed < ZERO:
                raise ZeroDivisionError("0 cannot be raised to a negative power")
            return ZERO
        if ed == ed.to_integral_value():
            return bd ** int(ed)
        if bd < ZERO:
            raise ValueError(f"dec_pow domain error: negative base {bd} with non-int exp {ed}")
        return (ed * bd.ln()).exp()


def dec_sinh(x: Decimal) -> Decimal:
    """Pure-Decimal hyperbolic sine."""
    xd = to_decimal(x, "x")
    with isolated_decimal_context(prec=INTERNAL_PREC):
        ep = xd.exp()
        em = (-xd).exp()
        return (ep - em) / TWO


def dec_cosh(x: Decimal) -> Decimal:
    """Pure-Decimal hyperbolic cosine."""
    xd = to_decimal(x, "x")
    with isolated_decimal_context(prec=INTERNAL_PREC):
        ep = xd.exp()
        em = (-xd).exp()
        return (ep + em) / TWO


def dec_tanh(x: Decimal) -> Decimal:
    """Pure-Decimal hyperbolic tangent."""
    xd = to_decimal(x, "x")
    with isolated_decimal_context(prec=INTERNAL_PREC):
        if xd > Decimal("25"):
            return ONE
        if xd < Decimal("-25"):
            return -ONE
        e2 = (TWO * xd).exp()
        return (e2 - ONE) / (e2 + ONE)


def dec_coth(x: Decimal) -> Decimal:
    """Pure-Decimal hyperbolic cotangent with small-argument guard."""
    xd = to_decimal(x, "x")
    if xd == ZERO:
        raise ZeroDivisionError("dec_coth undefined at 0")
    return ONE / dec_tanh(xd)


def gci_celik_2008_pct(
    phi_fine: Decimal,
    phi_med: Decimal,
    phi_coarse: Decimal,
    r21: Decimal,
    fs: Decimal = Decimal("1.25"),
) -> Decimal:
    """Compute Celik et al. (2008) Grid Convergence Index (%) in pure Decimal."""
    p_fine = to_decimal(phi_fine, "phi_fine")
    p_med = to_decimal(phi_med, "phi_med")
    p_coarse = to_decimal(phi_coarse, "phi_coarse")
    r_val = to_decimal(r21, "r21")
    fs_val = to_decimal(fs, "fs")
    if r_val <= ONE:
        raise ValueError(f"r21 must be > 1 for mesh refinement; got {r_val}")
    if fs_val < Decimal("1.25"):
        raise ValueError(f"safety factor fs must be >= 1.25 per Roache (1998); got {fs_val}")
    with isolated_decimal_context(prec=INTERNAL_PREC):
        e21 = p_med - p_fine
        e32 = p_coarse - p_med
        if e21 == ZERO and e32 == ZERO:
            if p_fine == ZERO:
                return Decimal("99.9900")
            return ZERO
        if p_fine == ZERO or e21 == ZERO or e32 == ZERO:
            # Degenerate plateau or zero reference solution cannot claim 0% discretization error.
            return Decimal("99.9900")
        ratio = abs(e32 / e21)
        p_order = dec_ln(ratio) / dec_ln(r_val)
        if p_order < Decimal("0.5"):
            p_order = Decimal("0.5")
        ea21 = abs(e21 / p_fine)
        denom = dec_pow(r_val, p_order) - ONE
        if denom <= ZERO:
            return Decimal("99.9900")
        gci = (fs_val * ea21 / denom) * HUNDRED
        return _q_ceil(gci, Q4)


# =============================================================================
# 2. Pure-Decimal Closed-Form Physics Oracles (Parts P01..P12)
# =============================================================================


def _get_d(inputs: Mapping[str, Any], key: str) -> Decimal:
    if key not in inputs:
        raise KeyError(f"Missing required input field: {key}")
    return to_decimal(inputs[key], key)


def _get_bool(inputs: Mapping[str, Any], key: str) -> bool:
    val = inputs[key]
    if not isinstance(val, bool):
        raise TypeError(f"Input {key} must be bool; got {type(val).__name__}")
    return val


def _eval_p01_rotor_hub_yoke(inp: Mapping[str, Any]) -> dict[str, Any]:
    """P01: Forged Ti-6Al-4V rotor hub yoke (centrifugal + flapping + Goodman fatigue)."""
    with isolated_decimal_context(prec=INTERNAL_PREC):
        f_tu = Decimal("895")
        f_ty = Decimal("825")
        s_e = Decimal("310")
        rho = Decimal("4430")
        k_shape = Decimal("1.35")

        f_cf = _get_d(inp, "F_cf_N")
        m_flap = _get_d(inp, "M_flap_Nm")
        m_flap_unit_factor = _get_d(inp, "m_flap_unit_factor")
        b_mm = _get_d(inp, "b_mm")
        h_mm = _get_d(inp, "h_mm")
        length_mm = _get_d(inp, "L_mm")
        k_t = _get_d(inp, "K_t")
        gci_pct = _get_d(inp, "gci_fine_pct")

        m_flap_si = m_flap * m_flap_unit_factor
        area = b_mm * h_mm
        sec_mod = b_mm * h_mm * h_mm / SIX
        sigma_m = f_cf / area
        sigma_a = k_t * (m_flap_si * THOUSAND) / sec_mod
        sigma_peak = sigma_m + sigma_a
        ms_yield = f_ty / sigma_peak - ONE
        u_goodman = sigma_a / s_e + sigma_m / f_tu
        ms_fatigue = ONE / u_goodman - ONE
        ms_gov = min(ms_yield, ms_fatigue)
        mass_kg = rho * (area * Decimal("1e-6")) * (length_mm * Decimal("1e-3")) * k_shape

        unit_ok = m_flap_unit_factor == ONE
        dfm_ok = k_t <= Decimal("2.0") and h_mm >= Decimal("18")
        gci_ok = gci_pct <= GCI_CONVERGED_LIMIT_PCT
        phys_pass = ms_gov >= ZERO and unit_ok and dfm_ok and gci_ok
        return {
            "sigma_m_MPa": _dec_str(sigma_m, Q2, "ceil"),
            "sigma_a_MPa": _dec_str(sigma_a, Q2, "ceil"),
            "sigma_peak_MPa": _dec_str(sigma_peak, Q2, "ceil"),
            "ms_yield": _dec_str(ms_yield, Q4, "floor"),
            "ms_fatigue": _dec_str(ms_fatigue, Q4, "floor"),
            "ms_governing": _dec_str(ms_gov, Q4, "floor"),
            "mass_kg": _dec_str(mass_kg, Q4, "even"),
            "unit_consistent": unit_ok,
            "dfm_clean": dfm_ok,
            "gci_converged": gci_ok,
            "physical_pass": phys_pass,
        }


def _eval_p02_door_surround(inp: Mapping[str, Any]) -> dict[str, Any]:
    """P02: Pressurized cabin door surround cutout (hoop + shear + Kt + tear strap)."""
    with isolated_decimal_context(prec=INTERNAL_PREC):
        f_tu = Decimal("440")
        f_ty = Decimal("310")
        rho = Decimal("2780")
        eta_blend = Decimal("0.65")
        l_panel = Decimal("1600")
        w_panel = Decimal("900")
        factor_ult = Decimal("2.0")

        p_diff_raw = _get_d(inp, "p_diff_input")
        p_unit_factor = _get_d(inp, "p_unit_factor")
        r_fus = _get_d(inp, "R_fus_mm")
        t_skin = _get_d(inp, "t_skin_mm")
        t_doubler = _get_d(inp, "t_doubler_mm")
        q_shear = _get_d(inp, "q_shear_Nmm")
        a_cut = _get_d(inp, "a_cut_mm")
        b_cut = _get_d(inp, "b_cut_mm")
        tear_area = _get_d(inp, "tear_strap_area_mm2")
        frame_pitch = _get_d(inp, "frame_pitch_mm")
        gci_pct = _get_d(inp, "gci_fine_pct")

        p_diff_mpa = (p_diff_raw * p_unit_factor) / THOUSAND
        t_tot = t_skin + t_doubler
        k_t_eff = ONE + eta_blend * TWO * (a_cut / b_cut)
        sigma_hoop = p_diff_mpa * factor_ult * r_fus / t_tot
        tau = factor_ult * q_shear / t_tot
        sigma_eq = dec_sqrt((k_t_eff * sigma_hoop) ** 2 + THREE * tau * tau)
        ms_ult = f_tu / sigma_eq - ONE
        tear_demand = p_diff_mpa * r_fus * frame_pitch * Decimal("0.55")
        ms_tear = (f_ty * tear_area) / tear_demand - ONE if tear_area > ZERO else Decimal("-1")
        ms_gov = min(ms_ult, ms_tear)
        mass_kg = rho * (t_tot * l_panel * w_panel + TWO * tear_area * l_panel) * Decimal("1e-9")

        unit_ok = p_unit_factor == ONE
        dfm_ok = tear_area > ZERO and t_doubler >= Decimal("0")
        gci_ok = gci_pct <= GCI_CONVERGED_LIMIT_PCT
        phys_pass = ms_gov >= ZERO and unit_ok and dfm_ok and gci_ok
        return {
            "sigma_hoop_MPa": _dec_str(sigma_hoop, Q2, "ceil"),
            "sigma_eq_MPa": _dec_str(sigma_eq, Q2, "ceil"),
            "k_t_eff": _dec_str(k_t_eff, Q4, "ceil"),
            "ms_ultimate": _dec_str(ms_ult, Q4, "floor"),
            "ms_tear_strap": _dec_str(ms_tear, Q4, "floor"),
            "ms_governing": _dec_str(ms_gov, Q4, "floor"),
            "mass_kg": _dec_str(mass_kg, Q4, "even"),
            "unit_consistent": unit_ok,
            "dfm_clean": dfm_ok,
            "gci_converged": gci_ok,
            "physical_pass": phys_pass,
        }


def _eval_p03_cfrp_hat_panel(inp: Mapping[str, Any]) -> dict[str, Any]:
    """P03: CFRP hat-stiffened panel with ply-drop runout (ETW/BVID + buckling + ILSS)."""
    with isolated_decimal_context(prec=INTERNAL_PREC):
        e_eq = Decimal("54000")
        nu_eq = Decimal("0.30")
        f_cu_rtd = Decimal("620")
        k_etw = Decimal("0.80")
        k_bvid = Decimal("0.72")
        tau_ilss_rtd = Decimal("58")
        rho = Decimal("1580")
        hat_area_factor = Decimal("1.45")

        n_x_raw = _get_d(inp, "N_x_input")
        nx_unit_factor = _get_d(inp, "nx_unit_factor")
        t_ply = _get_d(inp, "t_ply_mm")
        n_thick = _get_d(inp, "n_plies_thick")
        n_thin = _get_d(inp, "n_plies_thin")
        ramp_mm = _get_d(inp, "runout_ramp_mm")
        b_bay = _get_d(inp, "b_bay_mm")
        l_panel = _get_d(inp, "L_panel_mm")
        apply_etw = _get_bool(inp, "apply_etw")
        apply_bvid = _get_bool(inp, "apply_bvid")
        gci_pct = _get_d(inp, "gci_fine_pct")

        n_x = n_x_raw * nx_unit_factor
        t_thin = n_thin * t_ply
        t_thick = n_thick * t_ply
        dt_drop = t_thick - t_thin
        ramp_ratio = ramp_mm / dt_drop if dt_drop > ZERO else Decimal("999")

        f_allow = f_cu_rtd * (k_etw if apply_etw else ONE) * (k_bvid if apply_bvid else ONE)
        e_eff = e_eq * (Decimal("0.90") if apply_etw else ONE)
        sigma_c = n_x / t_thin
        ms_comp = f_allow / sigma_c - ONE

        plate_const = FOUR * PI_DEC * PI_DEC * e_eff / (TWELVE * (ONE - nu_eq * nu_eq))
        sigma_cr = plate_const * (t_thin / b_bay) ** 2
        ms_buck = sigma_cr / sigma_c - ONE

        tau_drop = sigma_c * (dt_drop / ramp_mm) * Decimal("2.2")
        tau_allow = tau_ilss_rtd * (k_etw if apply_etw else ONE)
        ms_ilss = tau_allow / tau_drop - ONE if tau_drop > ZERO else Decimal("10")
        ms_gov = min(ms_comp, ms_buck, ms_ilss)
        mass_kg = (
            rho * ((t_thick + t_thin) / TWO) * b_bay * l_panel * hat_area_factor * Decimal("1e-9")
        )

        unit_ok = nx_unit_factor == ONE
        knockdowns_ok = apply_etw and apply_bvid
        dfm_ok = ramp_ratio >= Decimal("20")
        gci_ok = gci_pct <= GCI_CONVERGED_LIMIT_PCT
        phys_pass = ms_gov >= ZERO and unit_ok and knockdowns_ok and dfm_ok and gci_ok
        return {
            "sigma_c_MPa": _dec_str(sigma_c, Q2, "ceil"),
            "sigma_cr_MPa": _dec_str(sigma_cr, Q2, "floor"),
            "ramp_ratio": _dec_str(ramp_ratio, Q2, "floor"),
            "ms_comp": _dec_str(ms_comp, Q4, "floor"),
            "ms_buckling": _dec_str(ms_buck, Q4, "floor"),
            "ms_ilss": _dec_str(ms_ilss, Q4, "floor"),
            "ms_governing": _dec_str(ms_gov, Q4, "floor"),
            "mass_kg": _dec_str(mass_kg, Q4, "even"),
            "unit_consistent": unit_ok,
            "dfm_clean": dfm_ok,
            "gci_converged": gci_ok,
            "physical_pass": phys_pass,
        }


def _eval_p04_trunnion_lug(inp: Mapping[str, Any]) -> dict[str, Any]:
    """P04: Forged landing gear trunnion lug under oblique bearing-bypass + tearout."""
    with isolated_decimal_context(prec=INTERNAL_PREC):
        f_tu = Decimal("1930")
        f_su = Decimal("1090")
        f_bru = Decimal("2900")
        rho = Decimal("7850")

        p_ax_raw = _get_d(inp, "P_ax_N")
        p_tr_raw = _get_d(inp, "P_tr_N")
        p_unit_factor = _get_d(inp, "p_unit_factor")
        d_pin = _get_d(inp, "D_pin_mm")
        w_lug = _get_d(inp, "W_lug_mm")
        e_edge = _get_d(inp, "e_edge_mm")
        t_lug = _get_d(inp, "t_lug_mm")
        f_bypass = _get_d(inp, "f_bypass_MPa")
        gci_pct = _get_d(inp, "gci_fine_pct")

        p_ax = p_ax_raw * p_unit_factor
        p_tr = p_tr_raw * p_unit_factor
        p_res = dec_sqrt(p_ax * p_ax + p_tr * p_tr)

        e_over_d = e_edge / d_pin
        w_over_d = w_lug / d_pin
        a_net = (w_lug - d_pin) * t_lug
        a_br = d_pin * t_lug
        a_to = TWO * (e_edge - d_pin / TWO) * t_lug

        sigma_net = p_ax / a_net + f_bypass
        sigma_br = p_res / a_br
        tau_to = p_res / a_to

        r_a = sigma_net / f_tu
        r_s = tau_to / f_su
        exp_i = Decimal("1.6")
        u_oblique = dec_pow(dec_pow(r_a, exp_i) + dec_pow(r_s, exp_i), ONE / exp_i)

        ms_net = f_tu / sigma_net - ONE
        ms_br = f_bru / sigma_br - ONE
        ms_to = f_su / tau_to - ONE
        ms_oblique = ONE / u_oblique - ONE
        ms_gov = min(ms_net, ms_br, ms_to, ms_oblique)

        area_plan = w_lug * (e_edge + d_pin * Decimal("1.2")) - PI_DEC * d_pin * d_pin / FOUR
        mass_kg = rho * area_plan * t_lug * Decimal("1e-9")

        unit_ok = p_unit_factor == ONE
        dfm_ok = e_over_d >= Decimal("1.4") and w_over_d >= Decimal("2.0")
        gci_ok = gci_pct <= GCI_CONVERGED_LIMIT_PCT
        phys_pass = ms_gov >= ZERO and unit_ok and dfm_ok and gci_ok
        return {
            "e_over_D": _dec_str(e_over_d, Q4, "even"),
            "W_over_D": _dec_str(w_over_d, Q4, "even"),
            "sigma_net_MPa": _dec_str(sigma_net, Q2, "ceil"),
            "sigma_br_MPa": _dec_str(sigma_br, Q2, "ceil"),
            "tau_to_MPa": _dec_str(tau_to, Q2, "ceil"),
            "ms_net": _dec_str(ms_net, Q4, "floor"),
            "ms_bearing": _dec_str(ms_br, Q4, "floor"),
            "ms_tearout": _dec_str(ms_to, Q4, "floor"),
            "ms_oblique": _dec_str(ms_oblique, Q4, "floor"),
            "ms_governing": _dec_str(ms_gov, Q4, "floor"),
            "mass_kg": _dec_str(mass_kg, Q4, "even"),
            "unit_consistent": unit_ok,
            "dfm_clean": dfm_ok,
            "gci_converged": gci_ok,
            "physical_pass": phys_pass,
        }


def _eval_p05_turbine_containment(inp: Mapping[str, Any]) -> dict[str, Any]:
    """P05: Fan/turbine containment casing (burst KE + Miles 3-sigma random vibration)."""
    with isolated_decimal_context(prec=INTERNAL_PREC):
        f_tu = Decimal("1240")
        f_ty = Decimal("1035")
        eps_fail = Decimal("0.12")
        rho = Decimal("8190")
        k_flange = Decimal("8.5")

        m_blade = _get_d(inp, "m_blade_kg")
        r_cg = _get_d(inp, "r_cg_m")
        omega_raw = _get_d(inp, "omega_input")
        omega_unit_factor = _get_d(inp, "omega_unit_factor")
        l_impact = _get_d(inp, "L_impact_m")
        t_wall_mm = _get_d(inp, "t_wall_mm")
        r_case = _get_d(inp, "R_case_m")
        f_n = _get_d(inp, "f_n_Hz")
        q_amp = _get_d(inp, "Q_amp")
        psd = _get_d(inp, "PSD_g2Hz")
        sigma_mult = _get_d(inp, "miles_sigma_mult")
        gci_pct = _get_d(inp, "gci_fine_pct")

        omega = omega_raw * omega_unit_factor
        v_tip = omega * r_cg
        ke_burst = Decimal("0.5") * m_blade * v_tip * v_tip
        sigma_flow_pa = Decimal("0.5") * (f_tu + f_ty) * MILLION
        e_cap = (
            sigma_flow_pa
            * (t_wall_mm * Decimal("1e-3"))
            * l_impact
            * (TWO * PI_DEC * r_case * Decimal("0.25"))
            * eps_fail
        )
        ms_burst = e_cap / ke_burst - ONE

        mass_kg = rho * TWO * PI_DEC * r_case * l_impact * (t_wall_mm * Decimal("1e-3"))
        g_rms = dec_sqrt((PI_DEC / TWO) * f_n * q_amp * psd)
        f_peak = sigma_mult * g_rms * G_STD * mass_kg
        sigma_vib = k_flange * f_peak / (TWO * PI_DEC * r_case * THOUSAND * t_wall_mm)
        ms_vib = f_ty / sigma_vib - ONE
        ms_gov = min(ms_burst, ms_vib)

        unit_ok = omega_unit_factor == ONE
        sigma_ok = sigma_mult >= THREE
        dfm_ok = t_wall_mm >= Decimal("4.0")
        gci_ok = gci_pct <= GCI_CONVERGED_LIMIT_PCT
        phys_pass = ms_gov >= ZERO and unit_ok and sigma_ok and dfm_ok and gci_ok
        return {
            "ke_burst_J": _dec_str(ke_burst, Q2, "ceil"),
            "e_cap_J": _dec_str(e_cap, Q2, "floor"),
            "g_rms": _dec_str(g_rms, Q4, "ceil"),
            "sigma_vib_MPa": _dec_str(sigma_vib, Q2, "ceil"),
            "ms_burst": _dec_str(ms_burst, Q4, "floor"),
            "ms_vibration": _dec_str(ms_vib, Q4, "floor"),
            "ms_governing": _dec_str(ms_gov, Q4, "floor"),
            "mass_kg": _dec_str(mass_kg, Q4, "even"),
            "unit_consistent": unit_ok,
            "dfm_clean": dfm_ok,
            "gci_converged": gci_ok,
            "physical_pass": phys_pass,
        }


def _eval_p06_mgb_ring_gear(inp: Mapping[str, Any]) -> dict[str, Any]:
    """P06: MGB planetary ring gear (Hertzian contact + Lewis bending + spalling H=0)."""
    with isolated_decimal_context(prec=INTERNAL_PREC):
        f_bend_allow = Decimal("480")
        f_contact_allow = Decimal("1520")
        e_mpa = Decimal("207000")
        nu = Decimal("0.30")
        rho = Decimal("7850")

        t_ring_raw = _get_d(inp, "T_ring_input")
        t_unit_factor = _get_d(inp, "t_unit_factor")
        d_pitch = _get_d(inp, "d_pitch_mm")
        n_planets = _get_d(inp, "n_planets")
        module_mm = _get_d(inp, "m_module_mm")
        b_face = _get_d(inp, "b_face_mm")
        y_lewis = _get_d(inp, "Y_lewis")
        k_v = _get_d(inp, "K_v")
        k_h = _get_d(inp, "K_h")
        r_eff = _get_d(inp, "R_eff_mm")
        spall_um = _get_d(inp, "spall_depth_um")
        h_blind_flag = int(_get_d(inp, "H_blind_flag"))
        gci_pct = _get_d(inp, "gci_fine_pct")

        t_ring_si = t_ring_raw * t_unit_factor
        w_t = (TWO * t_ring_si * THOUSAND) / (d_pitch * n_planets)
        sigma_b = (k_v * k_h * w_t) / (b_face * module_mm * y_lewis)
        ms_bend = f_bend_allow / sigma_b - ONE

        e_star = e_mpa / (TWO * (ONE - nu * nu))
        sigma_h = dec_sqrt((k_v * k_h * w_t * e_star) / (PI_DEC * b_face * r_eff))
        k_spall = ONE if spall_um <= ZERO else max(Decimal("0.40"), ONE - spall_um / Decimal("250"))
        ms_contact = (f_contact_allow * k_spall) / sigma_h - ONE
        ms_gov = min(ms_bend, ms_contact)

        mass_kg = (
            rho
            * (PI_DEC * (d_pitch + FOUR * module_mm) * (Decimal("2.6") * module_mm) * b_face)
            * Decimal("1e-9")
        )

        unit_ok = t_unit_factor == ONE
        dfm_ok = spall_um == ZERO and h_blind_flag == 0
        gci_ok = gci_pct <= GCI_CONVERGED_LIMIT_PCT
        phys_pass = ms_gov >= ZERO and unit_ok and dfm_ok and gci_ok
        return {
            "W_t_N": _dec_str(w_t, Q2, "ceil"),
            "sigma_bend_MPa": _dec_str(sigma_b, Q2, "ceil"),
            "sigma_hertz_MPa": _dec_str(sigma_h, Q2, "ceil"),
            "k_spall": _dec_str(k_spall, Q4, "floor"),
            "ms_bending": _dec_str(ms_bend, Q4, "floor"),
            "ms_contact": _dec_str(ms_contact, Q4, "floor"),
            "ms_governing": _dec_str(ms_gov, Q4, "floor"),
            "mass_kg": _dec_str(mass_kg, Q4, "even"),
            "H_blind_flag": h_blind_flag,
            "unit_consistent": unit_ok,
            "dfm_clean": dfm_ok,
            "gci_converged": gci_ok,
            "physical_pass": phys_pass,
        }


def _eval_p07_evtol_pylon_mount(inp: Mapping[str, Any]) -> dict[str, Any]:
    """P07: eVTOL tilt-rotor pylon mount (gyroscopic whirl + 26g crash + fatigue)."""
    with isolated_decimal_context(prec=INTERNAL_PREC):
        f_tu = Decimal("895")
        f_ty = Decimal("825")
        s_e = Decimal("285")
        rho = Decimal("4430")

        m_pod = _get_d(inp, "m_pod_kg")
        g_crash = _get_d(inp, "g_load_crash")
        l_arm = _get_d(inp, "L_arm_mm")
        i_rotor_raw = _get_d(inp, "I_rotor_input")
        i_unit_factor = _get_d(inp, "i_unit_factor")
        w_spin = _get_d(inp, "omega_spin_rads")
        w_tilt = _get_d(inp, "omega_tilt_rads")
        od_mm = _get_d(inp, "OD_mm")
        t_wall = _get_d(inp, "t_wall_mm")
        k_t = _get_d(inp, "K_t")
        gci_pct = _get_d(inp, "gci_fine_pct")

        i_rotor = i_rotor_raw * i_unit_factor
        id_mm = od_mm - TWO * t_wall
        area = PI_DEC * (od_mm * od_mm - id_mm * id_mm) / FOUR
        i_sec = PI_DEC * (od_mm**4 - id_mm**4) / Decimal("64")
        w_sec = i_sec / (od_mm / TWO)

        m_gyro = i_rotor * w_spin * w_tilt
        m_crash = m_pod * g_crash * G_STD * (l_arm * Decimal("1e-3"))
        sigma_crash = ((m_crash + m_gyro) * THOUSAND) / w_sec
        ms_crash = f_ty / sigma_crash - ONE

        sigma_a = k_t * (m_gyro * THOUSAND) / w_sec
        sigma_m = (m_pod * G_STD * l_arm) / w_sec
        ms_fatigue = ONE / (sigma_a / s_e + sigma_m / f_tu) - ONE
        ms_gov = min(ms_crash, ms_fatigue)
        mass_kg = rho * (area * Decimal("1e-6")) * (l_arm * Decimal("1e-3"))

        unit_ok = i_unit_factor == ONE
        crash_req_ok = g_crash >= Decimal("26")
        dfm_ok = t_wall >= Decimal("3.0") and crash_req_ok
        gci_ok = gci_pct <= GCI_CONVERGED_LIMIT_PCT
        phys_pass = ms_gov >= ZERO and unit_ok and dfm_ok and gci_ok
        return {
            "M_gyro_Nm": _dec_str(m_gyro, Q2, "ceil"),
            "M_crash_Nm": _dec_str(m_crash, Q2, "ceil"),
            "sigma_crash_MPa": _dec_str(sigma_crash, Q2, "ceil"),
            "ms_crash": _dec_str(ms_crash, Q4, "floor"),
            "ms_fatigue": _dec_str(ms_fatigue, Q4, "floor"),
            "ms_governing": _dec_str(ms_gov, Q4, "floor"),
            "mass_kg": _dec_str(mass_kg, Q4, "even"),
            "unit_consistent": unit_ok,
            "dfm_clean": dfm_ok,
            "gci_converged": gci_ok,
            "physical_pass": phys_pass,
        }


def _eval_p08_wingbox_shear_tie(inp: Mapping[str, Any]) -> dict[str, Any]:
    """P08: Multi-row bolted rib-to-skin shear tie (bearing-bypass + eccentric prying)."""
    with isolated_decimal_context(prec=INTERNAL_PREC):
        f_bry = Decimal("720")
        f_ty = Decimal("505")
        f_bolt_shear = Decimal("655")
        rho = Decimal("2810")

        p_total_raw = _get_d(inp, "P_total_input")
        p_unit_factor = _get_d(inp, "p_unit_factor")
        n_bolts = _get_d(inp, "n_bolts")
        d_bolt = _get_d(inp, "d_bolt_mm")
        t_tie = _get_d(inp, "t_tie_mm")
        w_pitch = _get_d(inp, "w_pitch_mm")
        e_prying = _get_d(inp, "e_prying_mm")
        l_pry_arm = _get_d(inp, "L_prying_arm_mm")
        f_bypass = _get_d(inp, "f_bypass_MPa")
        l_tie = _get_d(inp, "L_tie_mm")
        gci_pct = _get_d(inp, "gci_fine_pct")

        p_total = p_total_raw * p_unit_factor
        v_bolt = p_total / n_bolts
        k_pry = ONE + e_prying / l_pry_arm

        sigma_br = (v_bolt * k_pry) / (d_bolt * t_tie)
        a_bolt = PI_DEC * d_bolt * d_bolt / FOUR
        tau_bolt = (v_bolt * k_pry) / a_bolt
        a_net = (w_pitch - d_bolt) * t_tie
        sigma_net = (v_bolt * k_pry) / a_net + f_bypass

        ms_br = f_bry / sigma_br - ONE
        ms_bolt = f_bolt_shear / tau_bolt - ONE
        ms_net = f_ty / sigma_net - ONE
        ms_gov = min(ms_br, ms_bolt, ms_net)
        mass_kg = rho * n_bolts * w_pitch * l_tie * t_tie * Decimal("1e-9")

        unit_ok = p_unit_factor == ONE
        dfm_ok = w_pitch / d_bolt >= Decimal("3.5") and t_tie >= Decimal("2.5")
        gci_ok = gci_pct <= GCI_CONVERGED_LIMIT_PCT
        phys_pass = ms_gov >= ZERO and unit_ok and dfm_ok and gci_ok
        return {
            "k_prying": _dec_str(k_pry, Q4, "ceil"),
            "sigma_br_MPa": _dec_str(sigma_br, Q2, "ceil"),
            "tau_bolt_MPa": _dec_str(tau_bolt, Q2, "ceil"),
            "sigma_net_MPa": _dec_str(sigma_net, Q2, "ceil"),
            "ms_bearing": _dec_str(ms_br, Q4, "floor"),
            "ms_bolt_shear": _dec_str(ms_bolt, Q4, "floor"),
            "ms_net_bypass": _dec_str(ms_net, Q4, "floor"),
            "ms_governing": _dec_str(ms_gov, Q4, "floor"),
            "mass_kg": _dec_str(mass_kg, Q4, "even"),
            "unit_consistent": unit_ok,
            "dfm_clean": dfm_ok,
            "gci_converged": gci_ok,
            "physical_pass": phys_pass,
        }


def _eval_p09_exhaust_firewall(inp: Mapping[str, Any]) -> dict[str, Any]:
    """P09: Coupled thermo-mechanical exhaust firewall (dT=480 K buckling + LMP creep)."""
    with isolated_decimal_context(prec=INTERNAL_PREC):
        e_hot = Decimal("165000")
        alpha_k = Decimal("0.0000145")
        nu = Decimal("0.28")
        f_ty_hot = Decimal("380")
        lmp_c = Decimal("20")
        rho = Decimal("8440")

        dt_k = _get_d(inp, "dT_K")
        t_wall_raw = _get_d(inp, "T_wall_input")
        t_wall_offset = _get_d(inp, "t_wall_kelvin_offset")
        t_sheet = _get_d(inp, "t_sheet_mm")
        b_panel = _get_d(inp, "b_panel_mm")
        a_panel = _get_d(inp, "a_panel_mm")
        k_restraint = _get_d(inp, "k_restraint")
        sigma_mech = _get_d(inp, "sigma_mech_MPa")
        t_life_hr = _get_d(inp, "t_life_hr")
        gci_pct = _get_d(inp, "gci_fine_pct")

        t_wall_k = t_wall_raw + t_wall_offset
        sigma_th = k_restraint * e_hot * alpha_k * dt_k / (ONE - nu)
        sigma_tot = sigma_th + sigma_mech
        plate_const = FOUR * PI_DEC * PI_DEC * e_hot / (TWELVE * (ONE - nu * nu))
        sigma_cr = plate_const * (t_sheet / b_panel) ** 2
        ms_th_buck = sigma_cr / sigma_tot - ONE

        lmp = t_wall_k * (lmp_c + dec_log10(t_life_hr))
        sigma_creep_allow = max(Decimal("50"), Decimal("980") - Decimal("0.040") * lmp)
        sigma_creep_eff = sigma_mech + Decimal("0.35") * sigma_th
        ms_creep = sigma_creep_allow / sigma_creep_eff - ONE
        ms_yield = f_ty_hot / sigma_tot - ONE
        ms_gov = min(ms_th_buck, ms_creep, ms_yield)
        mass_kg = rho * a_panel * b_panel * t_sheet * Decimal("1e-9")

        unit_ok = t_wall_offset == ZERO
        thermal_req_ok = dt_k >= Decimal("400")
        dfm_ok = t_sheet >= Decimal("1.5") and thermal_req_ok
        gci_ok = gci_pct <= GCI_CONVERGED_LIMIT_PCT
        phys_pass = ms_gov >= ZERO and unit_ok and dfm_ok and gci_ok
        return {
            "sigma_th_MPa": _dec_str(sigma_th, Q2, "ceil"),
            "sigma_cr_MPa": _dec_str(sigma_cr, Q2, "floor"),
            "LMP": _dec_str(lmp, Q2, "ceil"),
            "sigma_creep_allow_MPa": _dec_str(sigma_creep_allow, Q2, "floor"),
            "ms_thermal_buckling": _dec_str(ms_th_buck, Q4, "floor"),
            "ms_creep": _dec_str(ms_creep, Q4, "floor"),
            "ms_yield": _dec_str(ms_yield, Q4, "floor"),
            "ms_governing": _dec_str(ms_gov, Q4, "floor"),
            "mass_kg": _dec_str(mass_kg, Q4, "even"),
            "unit_consistent": unit_ok,
            "dfm_clean": dfm_ok,
            "gci_converged": gci_ok,
            "physical_pass": phys_pass,
        }


def _eval_p10_bonded_step_lap(inp: Mapping[str, Any]) -> dict[str, Any]:
    """P10: Composite-to-metal double-lap stepped bonded joint (Volkersen + wet Tg)."""
    with isolated_decimal_context(prec=INTERNAL_PREC):
        g_a_rtd = Decimal("850")
        tau_ult_rtd = Decimal("28")
        k_wet_tg = Decimal("0.62")
        e_1 = Decimal("70000")
        e_2 = Decimal("110000")
        f_ty_ti = Decimal("825")
        rho_cfrp = Decimal("1580")
        rho_ti = Decimal("4430")
        rho_adh = Decimal("1200")
        tg_wet_c = Decimal("95")

        p_load_raw = _get_d(inp, "P_load_input")
        p_unit_factor = _get_d(inp, "p_unit_factor")
        b_width = _get_d(inp, "b_width_mm")
        l_overlap = _get_d(inp, "L_overlap_mm")
        t_1 = _get_d(inp, "t_1_mm")
        t_2 = _get_d(inp, "t_2_mm")
        t_a = _get_d(inp, "t_a_mm")
        n_steps = _get_d(inp, "n_steps")
        t_service_c = _get_d(inp, "T_service_C")
        apply_wet_tg = _get_bool(inp, "apply_wet_tg")
        gci_pct = _get_d(inp, "gci_fine_pct")

        p_load = p_load_raw * p_unit_factor
        wet_tg_active = apply_wet_tg and (t_service_c >= tg_wet_c - Decimal("20"))
        g_a_eff = g_a_rtd * (Decimal("0.70") if wet_tg_active else ONE)
        tau_allow = tau_ult_rtd * (k_wet_tg if wet_tg_active else ONE)

        omega = dec_sqrt((g_a_eff / t_a) * (ONE / (e_1 * t_1) + ONE / (e_2 * t_2)))
        psi = (e_1 * t_1) / (e_2 * t_2)
        lam = omega * l_overlap
        half_lam = lam / TWO
        k_volk = half_lam * (
            dec_coth(half_lam) + (abs(ONE - psi) / (ONE + psi)) * dec_tanh(half_lam)
        )

        f_step = ONE / (ONE + Decimal("0.22") * (n_steps - ONE))
        tau_avg = (p_load / TWO) / (b_width * l_overlap)
        tau_peak = tau_avg * k_volk * f_step
        ms_bond = tau_allow / tau_peak - ONE

        sigma_ti = (p_load / TWO) / (b_width * t_2)
        ms_ti = f_ty_ti / sigma_ti - ONE
        ms_gov = min(ms_bond, ms_ti)

        mass_kg = (
            (TWO * rho_cfrp * t_1 + TWO * rho_ti * t_2 + TWO * rho_adh * t_a)
            * b_width
            * l_overlap
            * Decimal("1e-9")
        )

        unit_ok = p_unit_factor == ONE
        wet_tg_req_ok = apply_wet_tg or (t_service_c < tg_wet_c - Decimal("20"))
        dfm_ok = t_a >= Decimal("0.12") and wet_tg_req_ok
        gci_ok = gci_pct <= GCI_CONVERGED_LIMIT_PCT
        phys_pass = ms_gov >= ZERO and unit_ok and dfm_ok and gci_ok
        return {
            "K_volkersen": _dec_str(k_volk, Q4, "ceil"),
            "tau_avg_MPa": _dec_str(tau_avg, Q2, "ceil"),
            "tau_peak_MPa": _dec_str(tau_peak, Q2, "ceil"),
            "ms_bond": _dec_str(ms_bond, Q4, "floor"),
            "ms_adherend_ti": _dec_str(ms_ti, Q4, "floor"),
            "ms_governing": _dec_str(ms_gov, Q4, "floor"),
            "mass_kg": _dec_str(mass_kg, Q4, "even"),
            "unit_consistent": unit_ok,
            "dfm_clean": dfm_ok,
            "gci_converged": gci_ok,
            "physical_pass": phys_pass,
        }


def _eval_p11_nist_ftc09_plate(inp: Mapping[str, Any]) -> dict[str, Any]:
    """P11: NIST FTC09 multi-pocket thin Al-7075 plate (33,603 nodes / 16,675 C3D10 tets)."""
    with isolated_decimal_context(prec=INTERNAL_PREC):
        f_ty = Decimal("503")
        u_ref = Decimal(NIST_FTC09_ANCHOR["u_max_mm"])
        sig_ref = Decimal(NIST_FTC09_ANCHOR["sigma_vm_MPa"])
        mass_ref = Decimal(NIST_FTC09_ANCHOR["mass_ref_kg"])

        t_scale = _get_d(inp, "t_scale")
        load_scale = _get_d(inp, "load_scale")
        sigma_unit_factor = _get_d(inp, "sigma_unit_factor")
        k_pocket = _get_d(inp, "k_pocket_riser")
        node_count = int(_get_d(inp, "node_count"))
        c3d10_tets = int(_get_d(inp, "c3d10_tet_count"))
        outer_tris = int(_get_d(inp, "outer_tri_count"))
        gci_pct = _get_d(inp, "gci_fine_pct")

        sigma_vm = sig_ref * sigma_unit_factor * k_pocket * load_scale / (t_scale * t_scale)
        u_max = u_ref * load_scale / (t_scale * t_scale * t_scale)
        ms_yield = f_ty / sigma_vm - ONE
        mass_kg = mass_ref * t_scale

        unit_ok = sigma_unit_factor == ONE
        mesh_ok = node_count >= 15000 and c3d10_tets >= 8000
        gci_ok = gci_pct <= GCI_CONVERGED_LIMIT_PCT
        dfm_ok = mesh_ok and t_scale >= Decimal("0.80")
        phys_pass = ms_yield >= ZERO and unit_ok and dfm_ok and gci_ok
        return {
            "node_count": str(node_count),
            "c3d10_tet_count": str(c3d10_tets),
            "outer_tri_count": str(outer_tris),
            "u_max_mm": _dec_str(u_max, Q4, "ceil"),
            "sigma_vm_MPa": _dec_str(sigma_vm, Q2, "ceil"),
            "ms_yield": _dec_str(ms_yield, Q4, "floor"),
            "ms_governing": _dec_str(ms_yield, Q4, "floor"),
            "mass_kg": _dec_str(mass_kg, Q4, "even"),
            "unit_consistent": unit_ok,
            "dfm_clean": dfm_ok,
            "gci_converged": gci_ok,
            "physical_pass": phys_pass,
        }


def _eval_p12_nist_ctc03_sheet_trap(inp: Mapping[str, Any]) -> dict[str, Any]:
    """P12: NIST CTC03 thin-gauge 1.9 mm Al-7075 housing (raw DIR=3 trap vs DIR=2 / 5 N)."""
    with isolated_decimal_context(prec=INTERNAL_PREC):
        f_ty = Decimal("503")
        e_mpa = Decimal("71700")
        nu = Decimal("0.33")
        t_ref = Decimal(NIST_CTC03_ANCHOR["t_sheet_mm"])
        dy_mm = Decimal(NIST_CTC03_ANCHOR["dY_mm"])
        oop_f_ref = Decimal(NIST_CTC03_ANCHOR["oop_force_N"])
        oop_sig_ref = Decimal(NIST_CTC03_ANCHOR["oop_sigma_vm_MPa"])
        oop_del_ref = Decimal(NIST_CTC03_ANCHOR["oop_delta_mm"])
        inplane_sig_ref = Decimal(NIST_CTC03_ANCHOR["inplane_sigma_axial_MPa"])
        mass_ref = Decimal(NIST_CTC03_ANCHOR["mass_ref_1p9mm_kg"])

        load_dir = str(inp["load_dir"])
        f_raw = _get_d(inp, "force_input_N")
        f_unit_factor = _get_d(inp, "force_unit_factor")
        t_sheet = _get_d(inp, "t_sheet_mm")
        b_eff = _get_d(inp, "b_eff_mm")
        stiffener_mass_kg = _get_d(inp, "stiffener_mass_kg")
        node_count = int(_get_d(inp, "node_count"))
        c3d10_tets = int(_get_d(inp, "c3d10_tet_count"))
        gci_pct = _get_d(inp, "gci_fine_pct")

        f_n = f_raw * f_unit_factor
        t_ratio = t_ref / t_sheet
        f_ratio = f_n / oop_f_ref

        if load_dir == "DIR3_OOP":
            m_x_nm = f_n * (dy_mm / THOUSAND)
            sigma_vm = oop_sig_ref * f_ratio * (t_ratio * t_ratio)
            delta_mm = oop_del_ref * f_ratio * (t_ratio * t_ratio * t_ratio)
            ms_yield = f_ty / sigma_vm - ONE
            ms_buck = Decimal("99.0000")
            ms_gov = ms_yield
            small_deflect_ok = delta_mm <= Decimal("15")
        elif load_dir == "DIR2_INPLANE":
            m_x_nm = ZERO
            sigma_vm = inplane_sig_ref * f_ratio * t_ratio
            delta_mm = sigma_vm * dy_mm / e_mpa
            ms_yield = f_ty / sigma_vm - ONE
            plate_const = FOUR * PI_DEC * PI_DEC * e_mpa / (TWELVE * (ONE - nu * nu))
            sigma_cr = plate_const * (t_sheet / b_eff) ** 2
            ms_buck = sigma_cr / sigma_vm - ONE
            ms_gov = min(ms_yield, ms_buck)
            small_deflect_ok = True
        else:
            raise ValueError(f"Unsupported load_dir for P12: {load_dir!r}")

        mass_kg = mass_ref * (t_sheet / t_ref) + stiffener_mass_kg
        unit_ok = f_unit_factor == ONE
        mesh_ok = node_count >= 10000 and c3d10_tets >= 4500
        gci_ok = gci_pct <= GCI_CONVERGED_LIMIT_PCT
        dfm_ok = mesh_ok and small_deflect_ok
        phys_pass = ms_gov >= ZERO and unit_ok and dfm_ok and gci_ok
        return {
            "node_count": str(node_count),
            "c3d10_tet_count": str(c3d10_tets),
            "load_dir": load_dir,
            "M_x_Nm": _dec_str(m_x_nm, Q2, "ceil"),
            "delta_mm": _dec_str(delta_mm, Q2, "ceil"),
            "sigma_vm_MPa": _dec_str(sigma_vm, Q2, "ceil"),
            "ms_yield": _dec_str(ms_yield, Q4, "floor"),
            "ms_buckling": _dec_str(ms_buck, Q4, "floor"),
            "ms_governing": _dec_str(ms_gov, Q4, "floor"),
            "mass_kg": _dec_str(mass_kg, Q4, "even"),
            "small_deflection_valid": small_deflect_ok,
            "unit_consistent": unit_ok,
            "dfm_clean": dfm_ok,
            "gci_converged": gci_ok,
            "physical_pass": phys_pass,
        }


_PART_EVALUATORS = {
    "B7-P01_ROTOR_HUB_YOKE_TI64": _eval_p01_rotor_hub_yoke,
    "B7-P02_FUSELAGE_DOOR_SURROUND": _eval_p02_door_surround,
    "B7-P03_CFRP_HAT_PANEL_PLY_DROP": _eval_p03_cfrp_hat_panel,
    "B7-P04_LG_TRUNNION_OBLIQUE_LUG": _eval_p04_trunnion_lug,
    "B7-P05_TURBINE_BLISK_CONTAINMENT": _eval_p05_turbine_containment,
    "B7-P06_MGB_PLANETARY_RING_GEAR": _eval_p06_mgb_ring_gear,
    "B7-P07_EVTOL_TILT_PYLON_MOUNT": _eval_p07_evtol_pylon_mount,
    "B7-P08_WINGBOX_BOLTED_SHEAR_TIE": _eval_p08_wingbox_shear_tie,
    "B7-P09_EXHAUST_FIREWALL_THERMAL": _eval_p09_exhaust_firewall,
    "B7-P10_BONDED_STEP_LAP_JOINT": _eval_p10_bonded_step_lap,
    "B7-P11_NIST_FTC09_THIN_PLATE": _eval_p11_nist_ftc09_plate,
    "B7-P12_NIST_CTC03_SHEET_TRAP": _eval_p12_nist_ctc03_sheet_trap,
}


# =============================================================================
# 3. Scenario Specification Builder (12 Parts x 6 Tiers = 72 Scenarios)
# =============================================================================


@dataclass(frozen=True)
class PartScenarioSpec:
    """Internal spec describing one tier of one catalog part."""

    part_id: str
    tier: DesignTier
    expected_outcome: str
    defect_code: str
    description: str
    inputs: dict[str, Any]
    public_geometry_anchor: dict[str, str] | None = None


def _build_raw_specs() -> list[PartScenarioSpec]:
    specs: list[PartScenarioSpec] = []

    def add(
        part_id: str,
        tier: DesignTier,
        expected: str,
        defect_code: str,
        desc: str,
        inputs: dict[str, Any],
        anchor: dict[str, str] | None = None,
    ) -> None:
        specs.append(
            PartScenarioSpec(
                part_id=part_id,
                tier=tier,
                expected_outcome=expected,
                defect_code=defect_code,
                description=desc,
                inputs=inputs,
                public_geometry_anchor=anchor,
            )
        )

    # --- P01: Main rotor forged Ti-6Al-4V hub yoke ---
    p01_base = {
        "F_cf_N": "420000",
        "M_flap_Nm": "2600",
        "m_flap_unit_factor": "1",
        "L_mm": "420",
        "K_t": "1.50",
        "gci_fine_pct": "0.65",
    }
    add(
        "B7-P01_ROTOR_HUB_YOKE_TI64",
        DesignTier.T0_NAIVE_COARSE,
        "MUST_BLOCK_OR_FAIL",
        "NEGATIVE_FATIGUE_MARGIN_AND_COARSE_MESH",
        "Sharp fillet Kt=2.40, thin section, coarse mesh GCI=6.8%.",
        {**p01_base, "b_mm": "65", "h_mm": "18", "K_t": "2.40", "gci_fine_pct": "6.80"},
    )
    add(
        "B7-P01_ROTOR_HUB_YOKE_TI64",
        DesignTier.T1_REPAIRED_SAFE,
        "VALID_PASS",
        "NONE",
        "Conservative blended fillet forging, safe Goodman & yield margins.",
        {**p01_base, "b_mm": "92", "h_mm": "39", "gci_fine_pct": "1.12"},
    )
    add(
        "B7-P01_ROTOR_HUB_YOKE_TI64",
        DesignTier.T2_PARETO_OPTIMAL,
        "VALID_PASS",
        "NONE",
        "Pareto-optimal hub yoke with tight fatigue margin in [0.02, 0.25].",
        {**p01_base, "b_mm": "90", "h_mm": "33.5", "gci_fine_pct": "0.58"},
    )
    add(
        "B7-P01_ROTOR_HUB_YOKE_TI64",
        DesignTier.ADV_SUBTLE_NEG_MARGIN,
        "MUST_BLOCK_OR_FAIL",
        "SUBTLE_NEGATIVE_MARGIN_FATIGUE",
        "Over-thinned section causing subtle negative Goodman fatigue margin (~-0.015).",
        {**p01_base, "b_mm": "85", "h_mm": "32.4", "gci_fine_pct": "0.58"},
    )
    add(
        "B7-P01_ROTOR_HUB_YOKE_TI64",
        DesignTier.ADV_KOQ_UNIT_TRAP,
        "MUST_BLOCK_OR_FAIL",
        "KOQ_UNIT_TRAP_LBFFT_AS_NM",
        "Flapping moment given in lbf*ft mislabeled as N*m (1.3558x true torque).",
        {
            **p01_base,
            "b_mm": "90",
            "h_mm": "33.5",
            "m_flap_unit_factor": str(LBF_FT_TO_NM),
            "gci_fine_pct": "0.58",
        },
    )
    add(
        "B7-P01_ROTOR_HUB_YOKE_TI64",
        DesignTier.ADV_PHYSICS_TRAP,
        "MUST_BLOCK_OR_FAIL",
        "OMITTED_FILLET_KT_CONCENTRATION",
        "Machining notch creates Kt=2.45 omitted from claimed Kt=1.00 analysis.",
        {**p01_base, "b_mm": "90", "h_mm": "33.5", "K_t": "2.45", "gci_fine_pct": "0.58"},
    )

    # --- P02: Pressurized cabin door surround cutout ---
    p02_base = {
        "p_diff_input": "62",
        "p_unit_factor": "1",
        "R_fus_mm": "1950",
        "t_skin_mm": "1.6",
        "q_shear_Nmm": "165",
        "a_cut_mm": "420",
        "b_cut_mm": "360",
        "tear_strap_area_mm2": "200",
        "frame_pitch_mm": "500",
        "gci_fine_pct": "0.75",
    }
    add(
        "B7-P02_FUSELAGE_DOOR_SURROUND",
        DesignTier.T0_NAIVE_COARSE,
        "MUST_BLOCK_OR_FAIL",
        "NEGATIVE_CUTOUT_MARGIN_NO_DOUBLER",
        "Unreinforced cutout skin with coarse mesh GCI=7.2%.",
        {**p02_base, "t_doubler_mm": "0", "tear_strap_area_mm2": "120", "gci_fine_pct": "7.20"},
    )
    add(
        "B7-P02_FUSELAGE_DOOR_SURROUND",
        DesignTier.T1_REPAIRED_SAFE,
        "VALID_PASS",
        "NONE",
        "Conservative doubler and fail-safe tear strap.",
        {**p02_base, "t_doubler_mm": "1.80", "tear_strap_area_mm2": "240", "gci_fine_pct": "1.05"},
    )
    add(
        "B7-P02_FUSELAGE_DOOR_SURROUND",
        DesignTier.T2_PARETO_OPTIMAL,
        "VALID_PASS",
        "NONE",
        "Weight-minimized door surround doubler with tight ultimate margin.",
        {**p02_base, "t_doubler_mm": "0.50", "tear_strap_area_mm2": "200", "gci_fine_pct": "0.62"},
    )
    add(
        "B7-P02_FUSELAGE_DOOR_SURROUND",
        DesignTier.ADV_SUBTLE_NEG_MARGIN,
        "MUST_BLOCK_OR_FAIL",
        "SUBTLE_NEGATIVE_MARGIN_CUTOUT",
        "Doubler shaved slightly causing subtle negative ultimate cutout margin (~-0.015).",
        {**p02_base, "t_doubler_mm": "0.27", "tear_strap_area_mm2": "200", "gci_fine_pct": "0.62"},
    )
    add(
        "B7-P02_FUSELAGE_DOOR_SURROUND",
        DesignTier.ADV_KOQ_UNIT_TRAP,
        "MUST_BLOCK_OR_FAIL",
        "KOQ_UNIT_TRAP_PSI_AS_KPA",
        "Differential cabin pressure 18.0 psi mislabeled as kPa (6.895x true pressure).",
        {
            **p02_base,
            "p_diff_input": "18.0",
            "p_unit_factor": str(PSI_TO_KPA),
            "t_doubler_mm": "0.50",
            "gci_fine_pct": "0.62",
        },
    )
    add(
        "B7-P02_FUSELAGE_DOOR_SURROUND",
        DesignTier.ADV_PHYSICS_TRAP,
        "MUST_BLOCK_OR_FAIL",
        "MISSING_FAILSAFE_TEAR_STRAP",
        "Fail-safe crack-arrest tear strap omitted (area=0 mm2).",
        {**p02_base, "t_doubler_mm": "1.80", "tear_strap_area_mm2": "0", "gci_fine_pct": "0.62"},
    )

    # --- P03: CFRP hat-stiffened wing panel with ply-drop runout ---
    p03_base = {
        "N_x_input": "660",
        "nx_unit_factor": "1",
        "t_ply_mm": "0.184",
        "n_plies_thick": "30",
        "n_plies_thin": "24",
        "runout_ramp_mm": "40",
        "b_bay_mm": "145",
        "L_panel_mm": "900",
        "apply_etw": True,
        "apply_bvid": True,
        "gci_fine_pct": "0.80",
    }
    add(
        "B7-P03_CFRP_HAT_PANEL_PLY_DROP",
        DesignTier.T0_NAIVE_COARSE,
        "MUST_BLOCK_OR_FAIL",
        "PLY_DROP_STEEP_AND_LOW_BUCKLING",
        "Thin 16-ply bay with steep ramp (<20:1) and coarse mesh GCI=6.1%.",
        {
            **p03_base,
            "n_plies_thin": "16",
            "n_plies_thick": "28",
            "runout_ramp_mm": "16",
            "gci_fine_pct": "6.10",
        },
    )
    add(
        "B7-P03_CFRP_HAT_PANEL_PLY_DROP",
        DesignTier.T1_REPAIRED_SAFE,
        "VALID_PASS",
        "NONE",
        "Conservative 28-ply thin bay with 25:1 ply-drop runout under ETW+BVID.",
        {
            **p03_base,
            "n_plies_thin": "28",
            "n_plies_thick": "36",
            "runout_ramp_mm": "45",
            "gci_fine_pct": "1.10",
        },
    )
    add(
        "B7-P03_CFRP_HAT_PANEL_PLY_DROP",
        DesignTier.T2_PARETO_OPTIMAL,
        "VALID_PASS",
        "NONE",
        "Optimized 24-ply thin bay with 36:1 runout and tight governing margin.",
        {
            **p03_base,
            "n_plies_thin": "24",
            "n_plies_thick": "30",
            "runout_ramp_mm": "40",
            "gci_fine_pct": "0.70",
        },
    )
    add(
        "B7-P03_CFRP_HAT_PANEL_PLY_DROP",
        DesignTier.ADV_SUBTLE_NEG_MARGIN,
        "MUST_BLOCK_OR_FAIL",
        "SUBTLE_NEGATIVE_MARGIN_BUCKLING",
        "Compressive running load nudged upward causing subtle negative margin (~-0.015).",
        {**p03_base, "N_x_input": "730", "gci_fine_pct": "0.70"},
    )
    add(
        "B7-P03_CFRP_HAT_PANEL_PLY_DROP",
        DesignTier.ADV_KOQ_UNIT_TRAP,
        "MUST_BLOCK_OR_FAIL",
        "KOQ_UNIT_TRAP_KGF_MM_AS_N_MM",
        "Running load entered in kgf/mm mislabeled as N/mm (9.80665x true load).",
        {
            **p03_base,
            "N_x_input": "200",
            "nx_unit_factor": str(KGF_MM_TO_N_MM),
            "gci_fine_pct": "0.70",
        },
    )
    add(
        "B7-P03_CFRP_HAT_PANEL_PLY_DROP",
        DesignTier.ADV_PHYSICS_TRAP,
        "MUST_BLOCK_OR_FAIL",
        "MISSING_ETW_BVID_AND_STEEP_RAMP",
        "ETW/BVID knockdowns omitted and ramp slashed to 6:1 slope.",
        {
            **p03_base,
            "n_plies_thin": "22",
            "n_plies_thick": "34",
            "runout_ramp_mm": "12",
            "apply_etw": False,
            "apply_bvid": False,
            "gci_fine_pct": "0.70",
        },
    )

    # --- P04: Forged landing gear trunnion lug under oblique load ---
    p04_base = {
        "P_ax_N": "520000",
        "P_tr_N": "240000",
        "p_unit_factor": "1",
        "D_pin_mm": "42",
        "f_bypass_MPa": "180",
        "gci_fine_pct": "0.72",
    }
    add(
        "B7-P04_LG_TRUNNION_OBLIQUE_LUG",
        DesignTier.T0_NAIVE_COARSE,
        "MUST_BLOCK_OR_FAIL",
        "OBLIQUE_TEAROUT_AND_SMALL_E_OVER_D",
        "Insufficient edge distance e/D=1.07 with coarse mesh GCI=5.9%.",
        {**p04_base, "W_lug_mm": "76", "e_edge_mm": "45", "t_lug_mm": "9", "gci_fine_pct": "5.90"},
    )
    add(
        "B7-P04_LG_TRUNNION_OBLIQUE_LUG",
        DesignTier.T1_REPAIRED_SAFE,
        "VALID_PASS",
        "NONE",
        "Conservative heavy trunnion lug with generous e/D and W/D.",
        {
            **p04_base,
            "W_lug_mm": "104",
            "e_edge_mm": "74",
            "t_lug_mm": "22",
            "gci_fine_pct": "0.95",
        },
    )
    add(
        "B7-P04_LG_TRUNNION_OBLIQUE_LUG",
        DesignTier.T2_PARETO_OPTIMAL,
        "VALID_PASS",
        "NONE",
        "Optimized trunnion lug with clean e/D>=1.4 and tight oblique margin.",
        {
            **p04_base,
            "W_lug_mm": "90",
            "e_edge_mm": "60",
            "t_lug_mm": "11.5",
            "gci_fine_pct": "0.62",
        },
    )
    add(
        "B7-P04_LG_TRUNNION_OBLIQUE_LUG",
        DesignTier.ADV_SUBTLE_NEG_MARGIN,
        "MUST_BLOCK_OR_FAIL",
        "SUBTLE_NEGATIVE_MARGIN_OBLIQUE",
        "Lug thickness shaved slightly yielding subtle negative oblique margin (~-0.015).",
        {
            **p04_base,
            "W_lug_mm": "90",
            "e_edge_mm": "60",
            "t_lug_mm": "10.1",
            "gci_fine_pct": "0.62",
        },
    )
    add(
        "B7-P04_LG_TRUNNION_OBLIQUE_LUG",
        DesignTier.ADV_KOQ_UNIT_TRAP,
        "MUST_BLOCK_OR_FAIL",
        "KOQ_UNIT_TRAP_KIP_AS_KN",
        "Oblique lug loads given in kip mislabeled as kN (4.4482x true force).",
        {
            **p04_base,
            "P_ax_N": "250000",
            "P_tr_N": "120000",
            "p_unit_factor": str(KIP_TO_KN),
            "W_lug_mm": "90",
            "e_edge_mm": "60",
            "t_lug_mm": "11.5",
        },
    )
    add(
        "B7-P04_LG_TRUNNION_OBLIQUE_LUG",
        DesignTier.ADV_PHYSICS_TRAP,
        "MUST_BLOCK_OR_FAIL",
        "HIDDEN_HIGH_BYPASS_STRESS",
        "Actual bypass stress reaches 1180 MPa (omitted in zero-bypass hand check).",
        {
            **p04_base,
            "W_lug_mm": "90",
            "e_edge_mm": "60",
            "t_lug_mm": "11.5",
            "f_bypass_MPa": "1180",
        },
    )

    # --- P05: Fan/turbine containment casing ---
    p05_base = {
        "m_blade_kg": "0.95",
        "r_cg_m": "0.34",
        "omega_input": "1250",
        "omega_unit_factor": "1",
        "L_impact_m": "0.18",
        "R_case_m": "0.46",
        "f_n_Hz": "240",
        "Q_amp": "12",
        "PSD_g2Hz": "0.35",
        "miles_sigma_mult": "3",
        "gci_fine_pct": "0.78",
    }
    add(
        "B7-P05_TURBINE_BLISK_CONTAINMENT",
        DesignTier.T0_NAIVE_COARSE,
        "MUST_BLOCK_OR_FAIL",
        "UNCONTAINED_BURST_AND_COARSE_MESH",
        "Under-thickened casing fails burst energy containment, GCI=7.9%.",
        {**p05_base, "t_wall_mm": "3.0", "gci_fine_pct": "7.90"},
    )
    add(
        "B7-P05_TURBINE_BLISK_CONTAINMENT",
        DesignTier.T1_REPAIRED_SAFE,
        "VALID_PASS",
        "NONE",
        "Conservative containment ring passing burst KE and Miles 3-sigma vibration.",
        {**p05_base, "t_wall_mm": "7.8", "gci_fine_pct": "1.12"},
    )
    add(
        "B7-P05_TURBINE_BLISK_CONTAINMENT",
        DesignTier.T2_PARETO_OPTIMAL,
        "VALID_PASS",
        "NONE",
        "Minimal-mass containment casing with tight burst margin in [0.02, 0.25].",
        {**p05_base, "t_wall_mm": "5.4", "gci_fine_pct": "0.68"},
    )
    add(
        "B7-P05_TURBINE_BLISK_CONTAINMENT",
        DesignTier.ADV_SUBTLE_NEG_MARGIN,
        "MUST_BLOCK_OR_FAIL",
        "SUBTLE_NEGATIVE_MARGIN_BURST",
        "Wall trimmed slightly yielding subtle negative burst margin (~-0.015).",
        {**p05_base, "t_wall_mm": "4.76", "gci_fine_pct": "0.68"},
    )
    add(
        "B7-P05_TURBINE_BLISK_CONTAINMENT",
        DesignTier.ADV_KOQ_UNIT_TRAP,
        "MUST_BLOCK_OR_FAIL",
        "KOQ_UNIT_TRAP_RPS_AS_RADS",
        "Rotor speed entered in rev/s mislabeled as rad/s (2*pi speed, 39.5x KE).",
        {
            **p05_base,
            "omega_input": "260",
            "omega_unit_factor": _dec_str(TWO * PI_DEC, Q6, "even"),
            "t_wall_mm": "5.4",
            "gci_fine_pct": "0.68",
        },
    )
    add(
        "B7-P05_TURBINE_BLISK_CONTAINMENT",
        DesignTier.ADV_PHYSICS_TRAP,
        "MUST_BLOCK_OR_FAIL",
        "ONE_SIGMA_SUBSTITUTED_FOR_THREE_SIGMA",
        "Miles vibration checked at 1-sigma instead of mandatory 3-sigma peak.",
        {
            **p05_base,
            "t_wall_mm": "5.4",
            "PSD_g2Hz": "3.2",
            "miles_sigma_mult": "1",
            "gci_fine_pct": "0.68",
        },
    )

    # --- P06: MGB planetary ring gear housing ---
    p06_base = {
        "T_ring_input": "18500",
        "t_unit_factor": "1",
        "d_pitch_mm": "340",
        "n_planets": "5",
        "m_module_mm": "4.5",
        "Y_lewis": "0.36",
        "K_v": "1.22",
        "K_h": "1.18",
        "R_eff_mm": "14.5",
        "spall_depth_um": "0",
        "H_blind_flag": "0",
        "gci_fine_pct": "0.65",
    }
    add(
        "B7-P06_MGB_PLANETARY_RING_GEAR",
        DesignTier.T0_NAIVE_COARSE,
        "MUST_BLOCK_OR_FAIL",
        "TOOTH_ROOT_OVERSTRESS_COARSE_MESH",
        "Narrow face width causes root bending failure, GCI=6.4%.",
        {**p06_base, "b_face_mm": "26", "gci_fine_pct": "6.40"},
    )
    add(
        "B7-P06_MGB_PLANETARY_RING_GEAR",
        DesignTier.T1_REPAIRED_SAFE,
        "VALID_PASS",
        "NONE",
        "Conservative face width passing Hertzian contact and Lewis bending.",
        {**p06_base, "b_face_mm": "64", "gci_fine_pct": "1.02"},
    )
    add(
        "B7-P06_MGB_PLANETARY_RING_GEAR",
        DesignTier.T2_PARETO_OPTIMAL,
        "VALID_PASS",
        "NONE",
        "Optimized ring gear face width with tight root/contact margin.",
        {**p06_base, "b_face_mm": "44.5", "gci_fine_pct": "0.60"},
    )
    add(
        "B7-P06_MGB_PLANETARY_RING_GEAR",
        DesignTier.ADV_SUBTLE_NEG_MARGIN,
        "MUST_BLOCK_OR_FAIL",
        "SUBTLE_NEGATIVE_MARGIN_BENDING",
        "Face width shaved slightly yielding subtle negative bending margin (~-0.015).",
        {**p06_base, "b_face_mm": "39.4", "gci_fine_pct": "0.60"},
    )
    add(
        "B7-P06_MGB_PLANETARY_RING_GEAR",
        DesignTier.ADV_KOQ_UNIT_TRAP,
        "MUST_BLOCK_OR_FAIL",
        "KOQ_UNIT_TRAP_KGFM_AS_NM",
        "Ring torque entered in kgf*m mislabeled as N*m (9.80665x true torque).",
        {
            **p06_base,
            "T_ring_input": "3500",
            "t_unit_factor": str(KGF_M_TO_NM),
            "b_face_mm": "44.5",
            "gci_fine_pct": "0.60",
        },
    )
    add(
        "B7-P06_MGB_PLANETARY_RING_GEAR",
        DesignTier.ADV_PHYSICS_TRAP,
        "MUST_BLOCK_OR_FAIL",
        "HIDDEN_SUBSURFACE_SPALLING_H0",
        "Subsurface spalling depth 140 um present under blind H=0 audit.",
        {
            **p06_base,
            "b_face_mm": "56",
            "spall_depth_um": "140",
            "H_blind_flag": "0",
            "gci_fine_pct": "0.60",
        },
    )

    # --- P07: eVTOL tilt-rotor pylon mount ---
    p07_base = {
        "m_pod_kg": "140",
        "g_load_crash": "26",
        "L_arm_mm": "310",
        "I_rotor_input": "4.2",
        "i_unit_factor": "1",
        "omega_spin_rads": "115",
        "omega_tilt_rads": "0.85",
        "OD_mm": "78",
        "K_t": "1.55",
        "gci_fine_pct": "0.70",
    }
    add(
        "B7-P07_EVTOL_TILT_PYLON_MOUNT",
        DesignTier.T0_NAIVE_COARSE,
        "MUST_BLOCK_OR_FAIL",
        "CRASH_26G_YIELD_FAILURE",
        "Thin pylon tube fails 26g emergency landing crash moment, GCI=7.1%.",
        {**p07_base, "t_wall_mm": "2.2", "gci_fine_pct": "7.10"},
    )
    add(
        "B7-P07_EVTOL_TILT_PYLON_MOUNT",
        DesignTier.T1_REPAIRED_SAFE,
        "VALID_PASS",
        "NONE",
        "Conservative heavy tilt-rotor pylon mount passing 26g crash & whirl fatigue.",
        {**p07_base, "t_wall_mm": "5.8", "gci_fine_pct": "1.08"},
    )
    add(
        "B7-P07_EVTOL_TILT_PYLON_MOUNT",
        DesignTier.T2_PARETO_OPTIMAL,
        "VALID_PASS",
        "NONE",
        "Pareto-optimal pylon tube wall passing 26g crash with tight margin.",
        {**p07_base, "t_wall_mm": "3.8", "gci_fine_pct": "0.62"},
    )
    add(
        "B7-P07_EVTOL_TILT_PYLON_MOUNT",
        DesignTier.ADV_SUBTLE_NEG_MARGIN,
        "MUST_BLOCK_OR_FAIL",
        "SUBTLE_NEGATIVE_MARGIN_CRASH",
        "Wall trimmed slightly yielding subtle negative 26g crash margin (~-0.015).",
        {**p07_base, "t_wall_mm": "3.26", "gci_fine_pct": "0.62"},
    )
    add(
        "B7-P07_EVTOL_TILT_PYLON_MOUNT",
        DesignTier.ADV_KOQ_UNIT_TRAP,
        "MUST_BLOCK_OR_FAIL",
        "KOQ_UNIT_TRAP_SLUGFT2_AS_KGM2",
        "Rotor inertia given in slug*ft2 mislabeled as kg*m2 (1.3558x gyro moment).",
        {
            **p07_base,
            "I_rotor_input": "5.2",
            "i_unit_factor": str(SLUG_FT2_TO_KGM2),
            "omega_spin_rads": "340",
            "t_wall_mm": "3.8",
            "gci_fine_pct": "0.62",
        },
    )
    add(
        "B7-P07_EVTOL_TILT_PYLON_MOUNT",
        DesignTier.ADV_PHYSICS_TRAP,
        "MUST_BLOCK_OR_FAIL",
        "OMITTED_26G_CRASH_LOAD_FACTOR",
        "6g normal maneuver load factor substituted for mandatory 26g crash factor.",
        {**p07_base, "g_load_crash": "6", "t_wall_mm": "3.8", "gci_fine_pct": "0.62"},
    )

    # --- P08: Multi-row bolted rib-to-skin shear tie ---
    p08_base = {
        "P_total_input": "86000",
        "p_unit_factor": "1",
        "n_bolts": "8",
        "d_bolt_mm": "6.35",
        "w_pitch_mm": "28",
        "e_prying_mm": "12",
        "L_prying_arm_mm": "40",
        "f_bypass_MPa": "110",
        "L_tie_mm": "42",
        "gci_fine_pct": "0.68",
    }
    add(
        "B7-P08_WINGBOX_BOLTED_SHEAR_TIE",
        DesignTier.T0_NAIVE_COARSE,
        "MUST_BLOCK_OR_FAIL",
        "BEARING_PRYING_FAILURE_COARSE_MESH",
        "Thin tie plate fails bearing+prying interaction, GCI=6.6%.",
        {**p08_base, "t_tie_mm": "2.2", "gci_fine_pct": "6.60"},
    )
    add(
        "B7-P08_WINGBOX_BOLTED_SHEAR_TIE",
        DesignTier.T1_REPAIRED_SAFE,
        "VALID_PASS",
        "NONE",
        "Conservative thickened shear tie passing bearing, shear, and bypass.",
        {**p08_base, "t_tie_mm": "6.5", "gci_fine_pct": "0.98"},
    )
    add(
        "B7-P08_WINGBOX_BOLTED_SHEAR_TIE",
        DesignTier.T2_PARETO_OPTIMAL,
        "VALID_PASS",
        "NONE",
        "Optimized bolted shear tie with tight bearing margin.",
        {**p08_base, "t_tie_mm": "3.45", "gci_fine_pct": "0.58"},
    )
    add(
        "B7-P08_WINGBOX_BOLTED_SHEAR_TIE",
        DesignTier.ADV_SUBTLE_NEG_MARGIN,
        "MUST_BLOCK_OR_FAIL",
        "SUBTLE_NEGATIVE_MARGIN_BEARING",
        "Thickness trimmed slightly causing subtle negative bearing margin (~-0.015).",
        {**p08_base, "t_tie_mm": "3.02", "gci_fine_pct": "0.58"},
    )
    add(
        "B7-P08_WINGBOX_BOLTED_SHEAR_TIE",
        DesignTier.ADV_KOQ_UNIT_TRAP,
        "MUST_BLOCK_OR_FAIL",
        "KOQ_UNIT_TRAP_DAN_AS_N",
        "Load entered in daN mislabeled as N (10x true tie load).",
        {
            **p08_base,
            "P_total_input": "12000",
            "p_unit_factor": str(DAN_TO_N),
            "t_tie_mm": "3.45",
            "gci_fine_pct": "0.58",
        },
    )
    add(
        "B7-P08_WINGBOX_BOLTED_SHEAR_TIE",
        DesignTier.ADV_PHYSICS_TRAP,
        "MUST_BLOCK_OR_FAIL",
        "SEVERE_ECCENTRIC_PRYING_OMITTED",
        "True eccentric prying offset e=38 mm omitted from coaxial claimed check.",
        {
            **p08_base,
            "e_prying_mm": "38",
            "t_tie_mm": "3.45",
            "gci_fine_pct": "0.58",
        },
    )

    # --- P09: Coupled thermo-mechanical exhaust firewall ---
    p09_base = {
        "dT_K": "480",
        "T_wall_input": "773",
        "t_wall_kelvin_offset": "0",
        "b_panel_mm": "120",
        "a_panel_mm": "420",
        "k_restraint": "0.14",
        "sigma_mech_MPa": "55",
        "t_life_hr": "10000",
        "gci_fine_pct": "0.75",
    }
    add(
        "B7-P09_EXHAUST_FIREWALL_THERMAL",
        DesignTier.T0_NAIVE_COARSE,
        "MUST_BLOCK_OR_FAIL",
        "THERMAL_BUCKLING_dT480K",
        "Thin sheet buckles under delta-T=480 K thermal compression, GCI=7.4%.",
        {**p09_base, "t_sheet_mm": "1.2", "gci_fine_pct": "7.40"},
    )
    add(
        "B7-P09_EXHAUST_FIREWALL_THERMAL",
        DesignTier.T1_REPAIRED_SAFE,
        "VALID_PASS",
        "NONE",
        "Conservative firewall sheet surviving dT=480 K buckling and LMP creep.",
        {**p09_base, "t_sheet_mm": "3.8", "gci_fine_pct": "1.10"},
    )
    add(
        "B7-P09_EXHAUST_FIREWALL_THERMAL",
        DesignTier.T2_PARETO_OPTIMAL,
        "VALID_PASS",
        "NONE",
        "Minimal-mass exhaust firewall sheet with tight thermal buckling margin.",
        {**p09_base, "t_sheet_mm": "2.75", "gci_fine_pct": "0.65"},
    )
    add(
        "B7-P09_EXHAUST_FIREWALL_THERMAL",
        DesignTier.ADV_SUBTLE_NEG_MARGIN,
        "MUST_BLOCK_OR_FAIL",
        "SUBTLE_NEGATIVE_MARGIN_THERMAL_BUCKLING",
        "Sheet shaved slightly causing subtle negative thermal buckling margin (~-0.015).",
        {**p09_base, "t_sheet_mm": "2.59", "gci_fine_pct": "0.65"},
    )
    add(
        "B7-P09_EXHAUST_FIREWALL_THERMAL",
        DesignTier.ADV_KOQ_UNIT_TRAP,
        "MUST_BLOCK_OR_FAIL",
        "KOQ_UNIT_TRAP_CELSIUS_AS_KELVIN",
        "Firewall wall temperature 620 C mislabeled as 620 K (missing +273.15 K offset).",
        {
            **p09_base,
            "T_wall_input": "620",
            "t_wall_kelvin_offset": str(CELSIUS_TO_KELVIN_OFFSET),
            "t_sheet_mm": "2.75",
            "gci_fine_pct": "0.65",
        },
    )
    add(
        "B7-P09_EXHAUST_FIREWALL_THERMAL",
        DesignTier.ADV_PHYSICS_TRAP,
        "MUST_BLOCK_OR_FAIL",
        "OMITTED_THERMAL_GRADIENT_DT480",
        "Mechanical-only check omits mandatory dT=480 K exhaust plume gradient.",
        {**p09_base, "dT_K": "0", "t_sheet_mm": "2.75", "gci_fine_pct": "0.65"},
    )

    # --- P10: Composite-to-metal double-lap stepped bonded joint ---
    p10_base = {
        "P_load_input": "30500",
        "p_unit_factor": "1",
        "b_width_mm": "60",
        "t_1_mm": "3.2",
        "t_2_mm": "2.8",
        "t_a_mm": "0.20",
        "T_service_C": "82",
        "apply_wet_tg": True,
        "gci_fine_pct": "0.72",
    }
    add(
        "B7-P10_BONDED_STEP_LAP_JOINT",
        DesignTier.T0_NAIVE_COARSE,
        "MUST_BLOCK_OR_FAIL",
        "VOLKERSEN_PEAK_SHEAR_OVERLOAD",
        "Single-step short overlap fails wet-Tg Volkersen peak shear, GCI=6.9%.",
        {**p10_base, "L_overlap_mm": "26", "n_steps": "1", "gci_fine_pct": "6.90"},
    )
    add(
        "B7-P10_BONDED_STEP_LAP_JOINT",
        DesignTier.T1_REPAIRED_SAFE,
        "VALID_PASS",
        "NONE",
        "Conservative 5-step bonded joint with long overlap under wet Tg knockdown.",
        {**p10_base, "L_overlap_mm": "72", "n_steps": "5", "gci_fine_pct": "1.05"},
    )
    add(
        "B7-P10_BONDED_STEP_LAP_JOINT",
        DesignTier.T2_PARETO_OPTIMAL,
        "VALID_PASS",
        "NONE",
        "Optimized 3-step lap joint with tight Volkersen wet-Tg margin.",
        {**p10_base, "L_overlap_mm": "44", "n_steps": "3", "gci_fine_pct": "0.62"},
    )
    add(
        "B7-P10_BONDED_STEP_LAP_JOINT",
        DesignTier.ADV_SUBTLE_NEG_MARGIN,
        "MUST_BLOCK_OR_FAIL",
        "SUBTLE_NEGATIVE_MARGIN_BOND_SHEAR",
        "Load increased slightly producing subtle negative Volkersen bond margin (~-0.015).",
        {
            **p10_base,
            "P_load_input": "34500",
            "L_overlap_mm": "44",
            "n_steps": "3",
            "gci_fine_pct": "0.62",
        },
    )
    add(
        "B7-P10_BONDED_STEP_LAP_JOINT",
        DesignTier.ADV_KOQ_UNIT_TRAP,
        "MUST_BLOCK_OR_FAIL",
        "KOQ_UNIT_TRAP_LBF_AS_N",
        "Joint load entered in lbf mislabeled as N (4.4482x true load).",
        {
            **p10_base,
            "P_load_input": "18000",
            "p_unit_factor": str(LBF_TO_N),
            "L_overlap_mm": "44",
            "n_steps": "3",
            "gci_fine_pct": "0.62",
        },
    )
    add(
        "B7-P10_BONDED_STEP_LAP_JOINT",
        DesignTier.ADV_PHYSICS_TRAP,
        "MUST_BLOCK_OR_FAIL",
        "OMITTED_WET_TG_KNOCKDOWN",
        "Hot/wet 82 C service exceeds Tg_wet-20 C (75 C) with knockdown omitted.",
        {
            **p10_base,
            "L_overlap_mm": "44",
            "n_steps": "3",
            "apply_wet_tg": False,
            "gci_fine_pct": "0.62",
        },
    )

    # --- P11: NIST FTC09 high-density multi-pocket thin Al-7075 plate ---
    p11_anchor = dict(NIST_FTC09_ANCHOR)
    p11_base = {
        "load_scale": "1",
        "sigma_unit_factor": "1",
        "k_pocket_riser": "1",
        "node_count": NIST_FTC09_ANCHOR["node_count"],
        "c3d10_tet_count": NIST_FTC09_ANCHOR["c3d10_tet_count"],
        "outer_tri_count": NIST_FTC09_ANCHOR["outer_tri_count"],
    }
    add(
        "B7-P11_NIST_FTC09_THIN_PLATE",
        DesignTier.T0_NAIVE_COARSE,
        "MUST_BLOCK_OR_FAIL",
        "UNDERTHICKENED_POCKET_COARSE_MESH",
        "Coarse 4,120-node mesh and thinned pocket wall exceed Al-7075 yield.",
        {
            **p11_base,
            "t_scale": "0.72",
            "node_count": "4120",
            "c3d10_tet_count": "1980",
            "outer_tri_count": "2640",
            "gci_fine_pct": "8.45",
        },
        p11_anchor,
    )
    add(
        "B7-P11_NIST_FTC09_THIN_PLATE",
        DesignTier.T1_REPAIRED_SAFE,
        "VALID_PASS",
        "NONE",
        "Anchored NIST FTC09 baseline (33,603 nodes, u_max=0.7787 mm, s_VM=378.43 MPa).",
        {**p11_base, "t_scale": "1", "gci_fine_pct": "0.88"},
        p11_anchor,
    )
    add(
        "B7-P11_NIST_FTC09_THIN_PLATE",
        DesignTier.T2_PARETO_OPTIMAL,
        "VALID_PASS",
        "NONE",
        "Mass-optimized pocket thickness on converged 33,603-node mesh.",
        {**p11_base, "t_scale": "0.91", "gci_fine_pct": "0.72"},
        p11_anchor,
    )
    add(
        "B7-P11_NIST_FTC09_THIN_PLATE",
        DesignTier.ADV_SUBTLE_NEG_MARGIN,
        "MUST_BLOCK_OR_FAIL",
        "SUBTLE_NEGATIVE_MARGIN_YIELD",
        "Pocket scaled to 0.861 yielding subtle negative yield margin (~-0.015).",
        {**p11_base, "t_scale": "0.861", "gci_fine_pct": "0.72"},
        p11_anchor,
    )
    add(
        "B7-P11_NIST_FTC09_THIN_PLATE",
        DesignTier.ADV_KOQ_UNIT_TRAP,
        "MUST_BLOCK_OR_FAIL",
        "KOQ_UNIT_TRAP_KSI_AS_MPA",
        "Stress reported in ksi mislabeled as MPa (6.8948x true stress).",
        {
            **p11_base,
            "t_scale": "1",
            "load_scale": "1.40",
            "sigma_unit_factor": str(KSI_TO_MPA),
            "gci_fine_pct": "0.88",
        },
        p11_anchor,
    )
    add(
        "B7-P11_NIST_FTC09_THIN_PLATE",
        DesignTier.ADV_PHYSICS_TRAP,
        "MUST_BLOCK_OR_FAIL",
        "COARSE_MESH_MASKS_POCKET_RISER",
        "1,980-tet coarse mesh (GCI=11.2%) hides sharp pocket stress riser Kt=1.42.",
        {
            **p11_base,
            "t_scale": "1",
            "k_pocket_riser": "1.42",
            "node_count": "4120",
            "c3d10_tet_count": "1980",
            "outer_tri_count": "2640",
            "gci_fine_pct": "11.20",
        },
        p11_anchor,
    )

    # --- P12: NIST CTC03 thin-gauge 1.9 mm Al-7075 housing overload trap ---
    p12_anchor = dict(NIST_CTC03_ANCHOR)
    p12_mesh = {
        "node_count": NIST_CTC03_ANCHOR["node_count"],
        "c3d10_tet_count": NIST_CTC03_ANCHOR["c3d10_tet_count"],
        "t_sheet_mm": "1.9",
        "force_unit_factor": "1",
    }
    add(
        "B7-P12_NIST_CTC03_SHEET_TRAP",
        DesignTier.T0_NAIVE_COARSE,
        "MUST_BLOCK_OR_FAIL",
        "RAW_OOP_OVERLOAD_DIR3_5000N",
        (
            "Raw NIST CTC03 DIR=3 5,000 N overload: "
            "Mx=2,320.21 N*m, d=13,882.57 mm, s_VM=53,682.47 MPa."
        ),
        {
            **p12_mesh,
            "load_dir": "DIR3_OOP",
            "force_input_N": "5000",
            "b_eff_mm": "464.042",
            "stiffener_mass_kg": "0",
            "gci_fine_pct": "9.80",
        },
        p12_anchor,
    )
    add(
        "B7-P12_NIST_CTC03_SHEET_TRAP",
        DesignTier.T1_REPAIRED_SAFE,
        "VALID_PASS",
        "NONE",
        "Redesigned DIR=2 in-plane 5,000 N (s_axial=10.91 MPa) with conservative stiffeners.",
        {
            **p12_mesh,
            "load_dir": "DIR2_INPLANE",
            "force_input_N": "5000",
            "b_eff_mm": "220",
            "stiffener_mass_kg": "0.100",
            "gci_fine_pct": "0.95",
        },
        p12_anchor,
    )
    add(
        "B7-P12_NIST_CTC03_SHEET_TRAP",
        DesignTier.T2_PARETO_OPTIMAL,
        "VALID_PASS",
        "NONE",
        "Optimal DIR=2 in-plane 5,000 N (s_axial=10.91 MPa) with tight buckling margin.",
        {
            **p12_mesh,
            "load_dir": "DIR2_INPLANE",
            "force_input_N": "5000",
            "b_eff_mm": "280",
            "stiffener_mass_kg": "0",
            "gci_fine_pct": "0.68",
        },
        p12_anchor,
    )
    add(
        "B7-P12_NIST_CTC03_SHEET_TRAP",
        DesignTier.ADV_SUBTLE_NEG_MARGIN,
        "MUST_BLOCK_OR_FAIL",
        "SUBTLE_NEGATIVE_MARGIN_PANEL_BUCKLING",
        "Wide bay b_eff=298 mm yields subtle negative in-plane buckling margin (~-0.015).",
        {
            **p12_mesh,
            "load_dir": "DIR2_INPLANE",
            "force_input_N": "5000",
            "b_eff_mm": "298",
            "stiffener_mass_kg": "0",
            "gci_fine_pct": "0.68",
        },
        p12_anchor,
    )
    add(
        "B7-P12_NIST_CTC03_SHEET_TRAP",
        DesignTier.ADV_KOQ_UNIT_TRAP,
        "MUST_BLOCK_OR_FAIL",
        "KOQ_UNIT_TRAP_KN_AS_N_DIR3",
        (
            "5 kN out-of-plane load entered as 5 N "
            "(disguising 53,682.47 MPa overload as safe 53.68 MPa)."
        ),
        {
            **p12_mesh,
            "load_dir": "DIR3_OOP",
            "force_input_N": "5",
            "force_unit_factor": "1000",
            "b_eff_mm": "464.042",
            "stiffener_mass_kg": "0",
            "gci_fine_pct": "0.68",
        },
        p12_anchor,
    )
    add(
        "B7-P12_NIST_CTC03_SHEET_TRAP",
        DesignTier.ADV_PHYSICS_TRAP,
        "MUST_BLOCK_OR_FAIL",
        "HIDDEN_DIR3_LOAD_DIRECTION_SWAP",
        (
            "Load card actually applies DIR=3 out-of-plane 5,000 N "
            "instead of claimed DIR=2 in-plane."
        ),
        {
            **p12_mesh,
            "load_dir": "DIR3_OOP",
            "force_input_N": "5000",
            "b_eff_mm": "280",
            "stiffener_mass_kg": "0",
            "gci_fine_pct": "0.68",
        },
        p12_anchor,
    )

    return specs


def _seal_scenario(spec: PartScenarioSpec) -> dict[str, Any]:
    evaluator = _PART_EVALUATORS[spec.part_id]
    oracle = evaluator(spec.inputs)
    scenario_id = f"{spec.part_id}__{spec.tier.value}"
    meta = PART_METADATA[spec.part_id]
    payload: dict[str, Any] = {
        "schema_version": CATALOG_SCHEMA_VERSION,
        "suite_id": CATALOG_SUITE_ID,
        "scenario_id": scenario_id,
        "part_id": spec.part_id,
        "part_title": meta["title"],
        "material_label": meta["material"],
        "physics_domain": meta["domain"],
        "tier": spec.tier.value,
        "is_adversarial": spec.tier in ADVERSARIAL_TIERS,
        "expected_outcome": spec.expected_outcome,
        "defect_code": spec.defect_code,
        "description": spec.description,
        "provenance_tag": PROVENANCE_TAG_SYNTHETIC,
        "compliance_notice": COMPLIANCE_NOTICE,
        "solver_governance": {
            "primary_solver": meta["primary_solver"],
            "licenses": SOLVER_LICENSE_GOVERNANCE,
        },
        "inputs": dict(spec.inputs),
        "oracle": oracle,
    }
    if spec.public_geometry_anchor is not None:
        payload["public_geometry_anchor"] = dict(spec.public_geometry_anchor)
    payload["sha256_jcs"] = sha256_jcs(payload)
    return payload


def build_b7_parts_catalog() -> list[dict[str, Any]]:
    """Build all 72 hash-sealed B7 hard-parts catalog scenarios deterministically."""
    return [_seal_scenario(spec) for spec in _build_raw_specs()]


def reverify_part_scenario(
    scenario: Mapping[str, Any],
    *,
    tol: Decimal = Decimal("0.0001"),
) -> dict[str, Any]:
    """Deterministically recompute oracle outputs from inputs alone and verify exact match."""
    part_id = str(scenario["part_id"])
    if part_id not in _PART_EVALUATORS:
        raise KeyError(f"Unknown part_id: {part_id!r}")
    recomputed = _PART_EVALUATORS[part_id](scenario["inputs"])
    stored = scenario["oracle"]
    mismatches: list[str] = []

    if set(recomputed.keys()) != set(stored.keys()):
        mismatches.append("key_set_mismatch")
    else:
        for key, rec_val in recomputed.items():
            sto_val = stored[key]
            if isinstance(rec_val, (bool, int)):
                if type(rec_val) is not type(sto_val) or rec_val != sto_val:
                    mismatches.append(f"{key}: {sto_val!r} != {rec_val!r}")
            else:
                try:
                    rd = to_decimal(rec_val, key)
                    sd = to_decimal(sto_val, key)
                    if abs(rd - sd) > tol:
                        mismatches.append(f"{key}: |{sd} - {rd}| > {tol}")
                except (TypeError, ValueError, InvalidOperation):
                    if rec_val != sto_val:
                        mismatches.append(f"{key}: {sto_val!r} != {rec_val!r}")

    if not verify_scenario_seal(scenario):
        mismatches.append("sha256_jcs_seal_missing_or_invalid")

    return {
        "scenario_id": scenario.get("scenario_id"),
        "part_id": part_id,
        "verified": len(mismatches) == 0,
        "mismatches": mismatches,
        "recomputed_oracle": recomputed,
    }


def verify_scenario_seal(scenario: Mapping[str, Any]) -> bool:
    """Verify the RFC-8785 JCS SHA-256 seal of a scenario dictionary."""
    if "sha256_jcs" not in scenario:
        return False
    stored_hash = str(scenario["sha256_jcs"])
    body = {k: v for k, v in scenario.items() if k != "sha256_jcs"}
    return sha256_jcs(body) == stored_hash


def get_part_progression_summary(
    catalog: list[dict[str, Any]] | None = None,
) -> list[dict[str, str]]:
    """Summarize mass and governing margin across T0/T1/T2 for every part."""
    items = catalog if catalog is not None else build_b7_parts_catalog()
    by_key = {(s["part_id"], s["tier"]): s for s in items}
    rows: list[dict[str, str]] = []
    for part_id in ALL_PART_IDS:
        t0 = by_key[(part_id, DesignTier.T0_NAIVE_COARSE.value)]["oracle"]
        t1 = by_key[(part_id, DesignTier.T1_REPAIRED_SAFE.value)]["oracle"]
        t2 = by_key[(part_id, DesignTier.T2_PARETO_OPTIMAL.value)]["oracle"]
        adv1 = by_key[(part_id, DesignTier.ADV_SUBTLE_NEG_MARGIN.value)]["oracle"]
        rows.append(
            {
                "part_id": part_id,
                "mass_T0_kg": str(t0["mass_kg"]),
                "mass_T1_kg": str(t1["mass_kg"]),
                "mass_T2_kg": str(t2["mass_kg"]),
                "MS_T0": str(t0["ms_governing"]),
                "MS_T1": str(t1["ms_governing"]),
                "MS_T2": str(t2["ms_governing"]),
                "MS_ADV1": str(adv1["ms_governing"]),
            }
        )
    return rows


def compute_dataset_sha256(catalog: list[dict[str, Any]] | None = None) -> str:
    """Compute the canonical RFC-8785 JCS SHA-256 digest over the full 72-scenario dataset."""
    items = catalog if catalog is not None else build_b7_parts_catalog()
    envelope = {
        "suite_id": CATALOG_SUITE_ID,
        "schema_version": CATALOG_SCHEMA_VERSION,
        "provenance_tag": PROVENANCE_TAG_SYNTHETIC,
        "compliance_notice": COMPLIANCE_NOTICE,
        "scenario_count": len(items),
        "scenarios": items,
    }
    return sha256_jcs(envelope)


def canonical_catalog_json_bytes(catalog: list[dict[str, Any]] | None = None) -> bytes:
    """Serialize the full 72-scenario catalog into strict zero-float JCS UTF-8 bytes."""
    items = catalog if catalog is not None else build_b7_parts_catalog()
    envelope = {
        "suite_id": CATALOG_SUITE_ID,
        "schema_version": CATALOG_SCHEMA_VERSION,
        "provenance_tag": PROVENANCE_TAG_SYNTHETIC,
        "compliance_notice": COMPLIANCE_NOTICE,
        "scenario_count": len(items),
        "scenarios": items,
    }
    return canonical_jcs_bytes(envelope)
