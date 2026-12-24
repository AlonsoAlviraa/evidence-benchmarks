"""B5-HARD-FUSELAGE-MSD: Pressurized Fuselage, Shell Buckling & Multi-Site Damage Suite.

Independent, 100% pure-``decimal.Decimal`` (``prec=46`` internal guard digits, ``prec=34``
external), zero-``float``, zero-``evidence_*`` SUT-import aerospace structural verification
benchmark targeting high-difficulty pressurized fuselage and thin-shell failure modes
(Aloha/MSD/WFD/LOV, CS-25.571, CS-25.365, door-surround cutouts, 3-row riveted lap joints,
secondary bending, countersunk knockdowns, and crown/belly corrosion-fatigue sign inversions).

Non-Proprietary Provenance:
  Zero confidential, ITAR, OEM, or copyrighted MMPDS/ESDU/NASGRO tables are included.
  All nominal engineering allowables and knockdown parameters are synthetic and explicitly
  tagged ``ASSUMPTION_SYNTHETIC_NON_PROPRIETARY``, anchored to public classical elasticity
  and open aerospace literature (Westergaard, Inglis, Donnell/Batdorf, Swift plastic-zone
  link-up, Schijve lap-joint secondary bending, Skorupa 3-row load transfer, NASA/FAA/EASA
  WFD principles).

Solver Governance Invariants:
  - ``MYSTRAN`` is strictly ``MIT`` licensed (NEVER ``Apache-2.0``).
  - ``gmsh``, ``OpenCourant``, and ``CalculiX`` are strictly external CLI subprocess tools
    only (``gpl_runtime_linked = False``).

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import hashlib
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass
from decimal import ROUND_CEILING, ROUND_FLOOR, Decimal
from typing import Any

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.decimal_stats import (
    CaseEvaluationRecord,
    EvidenceMode,
    ExpectedOutcome,
    FailureCause,
    PredictedVerdict,
    SeedMode,
    evaluate_conjunctive_gate,
    isolated_decimal_context,
)
from evidence_benchmarks.integrity_auditor import (
    BenchmarkAuditReport,
    audit_oracle_leakage,
    compute_cramers_v,
    run_full_benchmark_audit,
)
from evidence_benchmarks.provenance import sha256_jcs

MANDATORY_COMPLIANCE_NOTICE: str = COMPLIANCE_NOTICE
B5_FUSELAGE_SUITE_ID: str = "B5-HARD-FUSELAGE-MSD"
B5_FUSELAGE_VERSION: str = "1.0.0"
B5_FUSELAGE_SCHEMA_VERSION: str = "3.0.0"
DEFAULT_B5_FUSELAGE_SEED: str = "swarm2-hard-fuselage-msd-public-v1"

# Pure-Decimal mathematical constants (42+ significant digits)
PI_DEC: Decimal = Decimal("3.141592653589793238462643383279502884197169")
TWO_PI_DEC: Decimal = PI_DEC * Decimal("2")
HALF_PI_DEC: Decimal = PI_DEC / Decimal("2")
TAN_50_DEG_DEC: Decimal = Decimal("1.1917535925942099587053080718604193369307")
ZERO: Decimal = Decimal("0")
ONE: Decimal = Decimal("1")
TWO: Decimal = Decimal("2")
THREE: Decimal = Decimal("3")
FOUR: Decimal = Decimal("4")
HALF: Decimal = Decimal("0.5")
RF_CAP: Decimal = Decimal("999.9999")
Q4: Decimal = Decimal("0.0001")
Q6: Decimal = Decimal("0.000001")
Q8: Decimal = Decimal("0.00000001")
DEFAULT_REL_TOL: Decimal = Decimal("0.0050")
DEFAULT_ABS_TOL: Decimal = Decimal("0.0020")

# Solver license governance metadata (enforced & verified offline)
SOLVER_GOVERNANCE_POLICY: dict[str, dict[str, Any]] = {
    "MYSTRAN": {
        "license": "MIT",
        "forbidden_license_aliases": ["Apache-2.0"],
        "invocation_mode": "external_cli_or_library",
        "gpl_runtime_linked": False,
    },
    "gmsh": {
        "license": "AGPL-3.0-or-later",
        "invocation_mode": "external_cli_only",
        "gpl_runtime_linked": False,
    },
    "OpenCourant": {
        "license": "AGPL-3.0-only",
        "invocation_mode": "external_cli_only",
        "gpl_runtime_linked": False,
    },
    "CalculiX": {
        "license": "GPL-2.0-only",
        "invocation_mode": "external_cli_only",
        "gpl_runtime_linked": False,
    },
}

# Canonical fault codes across the 8 hard pressurized-fuselage families
FAULT_MSD_SWIFT_LINKUP = "FUSELAGE_MSD_SWIFT_LIGAMENT_LINKUP_IGNORED"
FAULT_MSD_BETA_BULGE_LOV = "FUSELAGE_MSD_BETA_BULGE_OR_LOV_OMITTED"
FAULT_SHELL_COMBINED_BUCKLING = "FUSELAGE_SHELL_COMBINED_BUCKLING_UNCOUPLED"
FAULT_HOOP_PR2T_OR_CUTOUT_KT = "FUSELAGE_HOOP_PR2T_SWAP_OR_CUTOUT_KT_OMITTED"
FAULT_RIVET_3ROW_SPLIT_BB = "FUSELAGE_RIVET_UNIFORM_33_SPLIT_OR_BB_IGNORED"
FAULT_SEC_BENDING_OR_CSK = "FUSELAGE_SINGLE_LAP_SEC_BENDING_OR_CSK_OMITTED"
FAULT_CABIN_DP_OR_SCATTER = "FUSELAGE_CABIN_DP_133_200_OR_INSP_SCATTER_OMITTED"
FAULT_BELLY_SIGN_OR_CORROSION = "FUSELAGE_BELLY_SIGN_INVERSION_OR_CORROSION_OMITTED"

FAMILY_IDS: tuple[str, ...] = (
    "F1_MSD_SWIFT_LIGAMENT_LINKUP",
    "F2_MSD_WESTERGAARD_BULGE_LOV",
    "F3_SHELL_COMBINED_BUCKLING",
    "F4_HOOP_PR2T_CUTOUT_KT",
    "F5_RIVET_3ROW_BEARING_BYPASS",
    "F6_SEC_BENDING_COUNTERSUNK",
    "F7_CABIN_DP_133_200_SCATTER",
    "F8_CROWN_BELLY_CORROSION_R_RATIO",
)

FAMILY_FAULT_CODE_MAP: dict[str, str] = {
    "F1_MSD_SWIFT_LIGAMENT_LINKUP": FAULT_MSD_SWIFT_LINKUP,
    "F2_MSD_WESTERGAARD_BULGE_LOV": FAULT_MSD_BETA_BULGE_LOV,
    "F3_SHELL_COMBINED_BUCKLING": FAULT_SHELL_COMBINED_BUCKLING,
    "F4_HOOP_PR2T_CUTOUT_KT": FAULT_HOOP_PR2T_OR_CUTOUT_KT,
    "F5_RIVET_3ROW_BEARING_BYPASS": FAULT_RIVET_3ROW_SPLIT_BB,
    "F6_SEC_BENDING_COUNTERSUNK": FAULT_SEC_BENDING_OR_CSK,
    "F7_CABIN_DP_133_200_SCATTER": FAULT_CABIN_DP_OR_SCATTER,
    "F8_CROWN_BELLY_CORROSION_R_RATIO": FAULT_BELLY_SIGN_OR_CORROSION,
}

# Synthetic non-proprietary material cards (explicitly tagged ASSUMPTION)
SYNTH_AL2024_T3_CLAD_SKIN_ASSUMPTION: dict[str, str] = {
    "material_id": "SYNTH-AL2024-T3-CLAD-FUSELAGE-ASSUMPTION-01",
    "provenance_tag": "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY",
    "benchmark_anchor": "Synthetic clad aluminum fuselage skin card (non-MMPDS)",
    "e_mpa": "72400",
    "nu": "0.33",
    "f_ty_mpa": "325",
    "f_tu_mpa": "445",
    "f_cy_mpa": "290",
    "f_bru_mpa": "780",
    "sigma_flow_mpa": "385",
    "k_c_mpa_sqrt_m": "72.0",
    "paris_c": "1.60e-11",
    "paris_m": "3.10",
    "walker_gamma": "0.68",
    "walker_gamma_neg": "0.25",
}

SYNTH_AL7075_T6_FRAME_DOUBLER_ASSUMPTION: dict[str, str] = {
    "material_id": "SYNTH-AL7075-T6-FRAME-DOUBLER-ASSUMPTION-01",
    "provenance_tag": "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY",
    "benchmark_anchor": "Synthetic high-strength aluminum surround/frame card (non-MMPDS)",
    "e_mpa": "71700",
    "nu": "0.33",
    "f_ty_mpa": "470",
    "f_tu_mpa": "540",
    "f_cy_mpa": "460",
    "f_bru_mpa": "960",
    "sigma_flow_mpa": "505",
    "k_c_mpa_sqrt_m": "40.0",
    "paris_c": "2.80e-11",
    "paris_m": "3.05",
    "walker_gamma": "0.64",
    "walker_gamma_neg": "0.28",
}


# =============================================================================
# 1. Pure-Decimal Guarded Arithmetic & Transcendental Helpers (Zero Float)
# =============================================================================


def strict_decimal(value: Decimal | int | str, name: str = "value") -> Decimal:
    """Parse finite ``Decimal`` while rejecting Python ``float``, ``bool``, NaN, and Infinity."""
    if isinstance(value, bool):
        raise TypeError(f"{name}: bool is forbidden where Decimal is required")
    if isinstance(value, float):
        raise TypeError(f"{name}: Python float is strictly forbidden (pass str or Decimal)")
    if isinstance(value, Decimal):
        d = value
    elif isinstance(value, (int, str)):
        d = Decimal(str(value).strip())
    else:
        raise TypeError(f"{name}: unsupported type {type(value).__name__}")
    if not d.is_finite():
        raise ValueError(f"{name}: non-finite Decimal forbidden ({d!r})")
    return d


def dec_pow(base: Decimal, exponent: Decimal) -> Decimal:
    """Compute ``base ** exponent`` in pure Decimal (prec=46 guard digits) for ``base > 0``."""
    b = strict_decimal(base, "base")
    e = strict_decimal(exponent, "exponent")
    if b <= ZERO:
        raise ValueError(f"dec_pow requires base > 0; got {b}")
    with isolated_decimal_context(prec=46):
        return (e * b.ln()).exp()


def dec_sin_cos(x: Decimal) -> tuple[Decimal, Decimal]:
    """Compute ``(sin(x), cos(x))`` in pure Decimal via exact range reduction & Taylor series."""
    angle = strict_decimal(x, "x")
    with isolated_decimal_context(prec=46):
        k = (angle / TWO_PI_DEC).to_integral_value()
        r = angle - k * TWO_PI_DEC
        if r > PI_DEC:
            r -= TWO_PI_DEC
        elif r < -PI_DEC:
            r += TWO_PI_DEC

        r_sq = r * r
        sin_sum = r
        sin_term = r
        cos_sum = ONE
        cos_term = ONE
        tol = Decimal("1e-42")
        for n in range(1, 55):
            two_n = Decimal(2 * n)
            cos_term = -cos_term * r_sq / ((two_n - ONE) * two_n)
            cos_sum += cos_term
            sin_term = -sin_term * r_sq / (two_n * (two_n + ONE))
            sin_sum += sin_term
            if abs(sin_term) < tol and abs(cos_term) < tol:
                break
        return (sin_sum, cos_sum)


def dec_tan(x: Decimal) -> Decimal:
    """Compute ``tan(x)`` in pure Decimal."""
    s, c = dec_sin_cos(x)
    if abs(c) < Decimal("1e-36"):
        raise ValueError(f"tan singularity near odd multiple of pi/2 for x={x}")
    with isolated_decimal_context(prec=46):
        return s / c


def dec_sec(x: Decimal) -> Decimal:
    """Compute ``sec(x) = 1 / cos(x)`` in pure Decimal."""
    _, c = dec_sin_cos(x)
    if abs(c) < Decimal("1e-36"):
        raise ValueError(f"sec singularity near odd multiple of pi/2 for x={x}")
    with isolated_decimal_context(prec=46):
        return ONE / c


def dec_solve_monotone_poly_root(
    c1: Decimal,
    c2: Decimal,
    c3: Decimal,
) -> Decimal:
    """Solve ``c1*x + c2*x^2 + c3*x^3 = 1`` for unique ``x > 0`` (c1, c2, c3 >= 0, sum > 0)."""
    a1 = strict_decimal(c1, "c1")
    a2 = strict_decimal(c2, "c2")
    a3 = strict_decimal(c3, "c3")
    if a1 < ZERO or a2 < ZERO or a3 < ZERO:
        raise ValueError("Polynomial coefficients must be non-negative")
    if a1 == ZERO and a2 == ZERO and a3 == ZERO:
        return RF_CAP

    with isolated_decimal_context(prec=46):
        if a3 == ZERO:
            if a2 == ZERO:
                return min(RF_CAP, ONE / a1)
            disc = a1 * a1 + FOUR * a2
            return min(RF_CAP, (-a1 + disc.sqrt()) / (TWO * a2))

        lo = ZERO
        hi = ONE
        while a1 * hi + a2 * hi * hi + a3 * hi * hi * hi < ONE and hi < RF_CAP:
            hi *= TWO
        if hi >= RF_CAP and a1 * RF_CAP + a2 * RF_CAP**2 + a3 * RF_CAP**3 < ONE:
            return RF_CAP

        for _ in range(120):
            mid = (lo + hi) * HALF
            val = a1 * mid + a2 * mid * mid + a3 * mid * mid * mid
            if abs(val - ONE) < Decimal("1e-34"):
                return mid
            if val < ONE:
                lo = mid
            else:
                hi = mid
        return (lo + hi) * HALF


def _deterministic_step(seed: str, label: str, lo: Decimal, hi: Decimal, quant: Decimal) -> Decimal:
    """Deterministically map ``(seed, label)`` via SHA-256 to a Decimal in ``[lo, hi]``."""
    digest = hashlib.sha256(f"{seed}|{label}".encode()).digest()
    raw = int.from_bytes(digest[:8], "big")
    frac = Decimal(raw) / Decimal((1 << 64) - 1)
    with isolated_decimal_context(prec=34):
        val = lo + (hi - lo) * frac
        return val.quantize(quant, rounding=ROUND_FLOOR)


def verify_solver_governance_policy() -> dict[str, Any]:
    """Verify MYSTRAN=MIT (never Apache-2.0) and strict CLI-only GPL/AGPL isolation."""
    violations: list[str] = []
    mystran = SOLVER_GOVERNANCE_POLICY.get("MYSTRAN", {})
    if mystran.get("license") != "MIT":
        violations.append(f"MYSTRAN license must be MIT; got {mystran.get('license')!r}")
    if mystran.get("license") == "Apache-2.0":
        violations.append("MYSTRAN must never be labeled Apache-2.0")

    for solver in ("gmsh", "OpenCourant", "CalculiX"):
        meta = SOLVER_GOVERNANCE_POLICY.get(solver, {})
        if meta.get("invocation_mode") != "external_cli_only":
            violations.append(f"{solver} must be external_cli_only")
        if meta.get("gpl_runtime_linked") is not False:
            violations.append(f"{solver} must have gpl_runtime_linked=False")

    return {
        "compliance_notice": MANDATORY_COMPLIANCE_NOTICE,
        "passed": len(violations) == 0,
        "gpl_runtime_linked": False,
        "mystran_license": mystran.get("license"),
        "violations": violations,
        "policy_jcs_sha256": sha256_jcs(SOLVER_GOVERNANCE_POLICY),
    }


# =============================================================================
# 2. Exact Pure-Decimal Analytical Oracles (8 Hard Pressurized-Fuselage Families)
# =============================================================================


def compute_msd_swift_linkup_oracle(
    *,
    sigma_hoop_mpa: Decimal | str,
    a_lead_m: Decimal | str,
    a_msd_m: Decimal | str,
    d_cc_m: Decimal | str,
    radius_m: Decimal | str,
    thickness_m: Decimal | str,
    sigma_flow_mpa: Decimal | str,
    k_c_mpa_sqrt_m: Decimal | str,
    c_bulge: Decimal | str = "0.317",
) -> dict[str, str]:
    """Family F1: Longitudinal lap-joint MSD Swift plastic-zone ligament link-up oracle.

    Models a lead through-crack ``a_lead`` collinear with an adjacent MSD crack ``a_msd`` at
    center-to-center distance ``d_cc`` (net uncracked ligament ``L_lig = d_cc - a_lead - a_msd``).
    Computes:
      - Curved shell bulging factor ``beta_bulge = sqrt(1 + c_bulge * a_lead^2 / (R * t))``
      - Collinear interaction ``beta_int = sqrt(sec(pi * (a_lead + a_msd) / (2 * d_cc)))``
      - Swift plane-stress Irwin plastic-zone link-up stress ``sigma_linkup`` where
        ``r_p_lead + r_p_msd = L_lig``
      - Net-section ligament yield stress ``sigma_net_yield = sigma_flow * (L_lig / d_cc)``
      - Dugdale strip-yield plastic-zone cross-check sum (when ``sigma_hoop < sigma_flow``)
      - Naive single-crack LEFM ``rf_naive_single_crack`` (ignoring adjacent MSD crack)
      - Governing MSD Reserve Factor ``rf_true`` and Margin of Safety ``ms_true = rf_true - 1``
    """
    sig = strict_decimal(sigma_hoop_mpa, "sigma_hoop_mpa")
    a_l = strict_decimal(a_lead_m, "a_lead_m")
    a_m = strict_decimal(a_msd_m, "a_msd_m")
    d_cc = strict_decimal(d_cc_m, "d_cc_m")
    rad = strict_decimal(radius_m, "radius_m")
    thk = strict_decimal(thickness_m, "thickness_m")
    s_flow = strict_decimal(sigma_flow_mpa, "sigma_flow_mpa")
    k_c = strict_decimal(k_c_mpa_sqrt_m, "k_c_mpa_sqrt_m")
    cb = strict_decimal(c_bulge, "c_bulge")

    if min(sig, a_l, a_m, d_cc, rad, thk, s_flow, k_c) <= ZERO:
        raise ValueError("All geometric, stress, and toughness inputs must be > 0")
    l_lig = d_cc - a_l - a_m
    if l_lig <= ZERO:
        raise ValueError(f"Cracks already linked up: d_cc={d_cc} <= a_lead+a_msd={a_l + a_m}")

    with isolated_decimal_context(prec=46):
        beta_bulge = (ONE + cb * (a_l * a_l) / (rad * thk)).sqrt()
        arg_int = PI_DEC * (a_l + a_m) / (TWO * d_cc)
        beta_int = dec_sec(arg_int).sqrt()

        # Naive single-crack LEFM ignoring adjacent MSD crack
        k_single = sig * (PI_DEC * a_l).sqrt() * beta_bulge
        rf_naive = k_c / k_single

        # True MSD SIFs
        k_lead_msd = sig * (PI_DEC * a_l).sqrt() * beta_bulge * beta_int
        k_msd_tip = sig * (PI_DEC * a_m).sqrt() * beta_int

        # Swift plane-stress Irwin plastic-zone link-up criterion: r_p_lead + r_p_msd = L_lig
        r_p_lead = (k_lead_msd / s_flow) ** 2 / TWO_PI_DEC
        r_p_msd = (k_msd_tip / s_flow) ** 2 / TWO_PI_DEC
        linkup_ratio = (r_p_lead + r_p_msd) / l_lig

        denom_link = a_l * (beta_bulge**2) * (beta_int**2) + a_m * (beta_int**2)
        sigma_linkup = s_flow * (TWO * l_lig / denom_link).sqrt()
        rf_linkup = sigma_linkup / sig

        # Dugdale strip-yield cross-check
        if sig < s_flow:
            r_p_dugdale = (a_l + a_m) * (dec_sec(PI_DEC * sig / (TWO * s_flow)) - ONE)
        else:
            r_p_dugdale = RF_CAP

        sigma_frac_msd = k_c / ((PI_DEC * a_l).sqrt() * beta_bulge * beta_int)
        rf_frac_msd = sigma_frac_msd / sig

        sigma_net_yield = s_flow * (l_lig / d_cc)
        rf_net_yield = sigma_net_yield / sig

        sigma_res_msd = min(sigma_linkup, sigma_frac_msd, sigma_net_yield)
        rf_true = sigma_res_msd / sig
        ms_true = rf_true - ONE
        ms_naive = rf_naive - ONE

        return {
            "ligament_m": str(l_lig.quantize(Q6, rounding=ROUND_FLOOR)),
            "beta_bulge": str(beta_bulge.quantize(Q6, rounding=ROUND_CEILING)),
            "beta_msd_interaction": str(beta_int.quantize(Q6, rounding=ROUND_CEILING)),
            "k_single_mpa_sqrt_m": str(k_single.quantize(Q4, rounding=ROUND_CEILING)),
            "k_lead_msd_mpa_sqrt_m": str(k_lead_msd.quantize(Q4, rounding=ROUND_CEILING)),
            "k_msd_tip_mpa_sqrt_m": str(k_msd_tip.quantize(Q4, rounding=ROUND_CEILING)),
            "r_p_lead_m": str(r_p_lead.quantize(Q6, rounding=ROUND_CEILING)),
            "r_p_msd_m": str(r_p_msd.quantize(Q6, rounding=ROUND_CEILING)),
            "r_p_dugdale_sum_m": str(r_p_dugdale.quantize(Q6, rounding=ROUND_CEILING)),
            "swift_linkup_ratio": str(linkup_ratio.quantize(Q6, rounding=ROUND_CEILING)),
            "sigma_linkup_mpa": str(sigma_linkup.quantize(Q4, rounding=ROUND_FLOOR)),
            "sigma_frac_msd_mpa": str(sigma_frac_msd.quantize(Q4, rounding=ROUND_FLOOR)),
            "sigma_net_yield_mpa": str(sigma_net_yield.quantize(Q4, rounding=ROUND_FLOOR)),
            "sigma_res_msd_mpa": str(sigma_res_msd.quantize(Q4, rounding=ROUND_FLOOR)),
            "rf_linkup": str(rf_linkup.quantize(Q4, rounding=ROUND_FLOOR)),
            "rf_frac_msd": str(rf_frac_msd.quantize(Q4, rounding=ROUND_FLOOR)),
            "rf_net_yield": str(rf_net_yield.quantize(Q4, rounding=ROUND_FLOOR)),
            "rf_naive": str(rf_naive.quantize(Q4, rounding=ROUND_FLOOR)),
            "ms_naive": str(ms_naive.quantize(Q4, rounding=ROUND_FLOOR)),
            "rf_true": str(rf_true.quantize(Q4, rounding=ROUND_FLOOR)),
            "ms_true": str(ms_true.quantize(Q4, rounding=ROUND_FLOOR)),
        }


def compute_westergaard_msd_and_lov_oracle(
    *,
    sigma_hoop_mpa: Decimal | str,
    a_crack_m: Decimal | str,
    rivet_pitch_m: Decimal | str,
    radius_m: Decimal | str,
    thickness_m: Decimal | str,
    k_c_mpa_sqrt_m: Decimal | str,
    n_wfd_mean_cycles: Decimal | str,
    sf_wfd: Decimal | str,
    service_cycles: Decimal | str,
    c_bulge: Decimal | str = "0.317",
) -> dict[str, str]:
    """Family F2: Exact Westergaard periodic collinear MSD ``beta_MSD``, bulging & CS-25.571 LOV.

    Uses the exact Westergaard (1939) solution for an infinite periodic array of collinear
    cracks of half-length ``a`` at rivet pitch ``p`` (``2a < p``):
      ``beta_westergaard = sqrt((p / (pi * a)) * tan(pi * a / p))``
    combined with Folias/Swift pressurized-shell bulging ``beta_bulge`` and WFD Limit of Validity
    ``LOV = N_WFD_mean / SF_WFD``.
    """
    sig = strict_decimal(sigma_hoop_mpa, "sigma_hoop_mpa")
    a_c = strict_decimal(a_crack_m, "a_crack_m")
    pitch = strict_decimal(rivet_pitch_m, "rivet_pitch_m")
    rad = strict_decimal(radius_m, "radius_m")
    thk = strict_decimal(thickness_m, "thickness_m")
    k_c = strict_decimal(k_c_mpa_sqrt_m, "k_c_mpa_sqrt_m")
    n_mean = strict_decimal(n_wfd_mean_cycles, "n_wfd_mean_cycles")
    sf = strict_decimal(sf_wfd, "sf_wfd")
    n_svc = strict_decimal(service_cycles, "service_cycles")
    cb = strict_decimal(c_bulge, "c_bulge")

    if min(sig, a_c, pitch, rad, thk, k_c, n_mean, sf, n_svc) <= ZERO:
        raise ValueError("All parameters must be strictly positive")
    if TWO * a_c >= pitch:
        raise ValueError(f"Periodic cracks overlap: 2*a={TWO * a_c} >= pitch={pitch}")

    with isolated_decimal_context(prec=46):
        arg = PI_DEC * a_c / pitch
        beta_west = ((pitch / (PI_DEC * a_c)) * dec_tan(arg)).sqrt()
        beta_bulge = (ONE + cb * (a_c * a_c) / (rad * thk)).sqrt()
        beta_total = beta_west * beta_bulge

        k_naive = sig * (PI_DEC * a_c).sqrt()
        k_true = k_naive * beta_total

        rf_frac_naive = k_c / k_naive
        rf_frac_true = k_c / k_true

        lov_cycles = n_mean / sf
        rf_lov_naive = n_mean / n_svc
        rf_lov_true = lov_cycles / n_svc

        rf_naive = min(rf_frac_naive, rf_lov_naive)
        rf_true = min(rf_frac_true, rf_lov_true)
        return {
            "beta_westergaard": str(beta_west.quantize(Q6, rounding=ROUND_CEILING)),
            "beta_bulge": str(beta_bulge.quantize(Q6, rounding=ROUND_CEILING)),
            "beta_total": str(beta_total.quantize(Q6, rounding=ROUND_CEILING)),
            "k_naive_mpa_sqrt_m": str(k_naive.quantize(Q4, rounding=ROUND_CEILING)),
            "k_true_mpa_sqrt_m": str(k_true.quantize(Q4, rounding=ROUND_CEILING)),
            "lov_cycles": str(lov_cycles.quantize(Q4, rounding=ROUND_FLOOR)),
            "rf_fracture_true": str(rf_frac_true.quantize(Q4, rounding=ROUND_FLOOR)),
            "rf_lov_true": str(rf_lov_true.quantize(Q4, rounding=ROUND_FLOOR)),
            "rf_naive": str(rf_naive.quantize(Q4, rounding=ROUND_FLOOR)),
            "ms_naive": str((rf_naive - ONE).quantize(Q4, rounding=ROUND_FLOOR)),
            "rf_true": str(rf_true.quantize(Q4, rounding=ROUND_FLOOR)),
            "ms_true": str((rf_true - ONE).quantize(Q4, rounding=ROUND_FLOOR)),
        }


def compute_curved_shell_buckling_oracle(
    *,
    radius_m: Decimal | str,
    thickness_m: Decimal | str,
    frame_pitch_m: Decimal | str,
    e_mpa: Decimal | str,
    nu: Decimal | str,
    sigma_c_applied_mpa: Decimal | str,
    tau_applied_mpa: Decimal | str,
    p_ext_applied_mpa: Decimal | str = "0",
    p_int_stabilizing_mpa: Decimal | str = "0",
    sigma_b_applied_mpa: Decimal | str = "0",
    interaction_mode: str = "quadratic_csp",
    gamma_c: Decimal | str = "0.55",
    gamma_s: Decimal | str = "0.75",
    gamma_p: Decimal | str = "0.75",
) -> dict[str, str]:
    """Family F3: Curved pressurized fuselage shell combined buckling interaction oracle.

    Evaluates classical Donnell/Batdorf thin-cylinder allowables with synthetic NASA SP-8007-style
    knockdowns (``gamma_c``, ``gamma_s``, ``gamma_p``, tagged ASSUMPTION) and bounded internal
    pressure stabilization, then solves exact coupled interaction surfaces:
      - ``quadratic_csp``: ``R_c * RF + (R_s * RF)^2 + R_p * RF = 1``
      - ``cubic_csb``: ``R_c * RF + (R_s * RF)^2 + (R_b * RF)^3 = 1``
    """
    rad = strict_decimal(radius_m, "radius_m")
    thk = strict_decimal(thickness_m, "thickness_m")
    length = strict_decimal(frame_pitch_m, "frame_pitch_m")
    e_mod = strict_decimal(e_mpa, "e_mpa")
    nu_d = strict_decimal(nu, "nu")
    sig_c = strict_decimal(sigma_c_applied_mpa, "sigma_c_applied_mpa")
    tau_s = strict_decimal(tau_applied_mpa, "tau_applied_mpa")
    p_ext = strict_decimal(p_ext_applied_mpa, "p_ext_applied_mpa")
    p_int = strict_decimal(p_int_stabilizing_mpa, "p_int_stabilizing_mpa")
    sig_b = strict_decimal(sigma_b_applied_mpa, "sigma_b_applied_mpa")
    gc = strict_decimal(gamma_c, "gamma_c")
    gs = strict_decimal(gamma_s, "gamma_s")
    gp = strict_decimal(gamma_p, "gamma_p")

    if min(rad, thk, length, e_mod, gc, gs, gp) <= ZERO:
        raise ValueError("Geometry, modulus, and knockdowns must be > 0")
    if min(sig_c, tau_s, p_ext, p_int, sig_b) < ZERO:
        raise ValueError("Applied load magnitudes must be >= 0")
    if interaction_mode not in ("quadratic_csp", "cubic_csb"):
        raise ValueError(f"Unsupported interaction_mode: {interaction_mode!r}")

    with isolated_decimal_context(prec=46):
        one_minus_nu2 = ONE - nu_d * nu_d
        # Batdorf curvature parameter Z = (L^2 / (R*t)) * sqrt(1 - nu^2)
        z_batdorf = (length * length / (rad * thk)) * one_minus_nu2.sqrt()

        # Bounded internal-pressure stabilization credit (disabled if external pressure present)
        if p_int > ZERO and p_ext == ZERO:
            p_bar = (p_int / e_mod) * (rad / thk) ** 2
            delta_gc = min(Decimal("0.30") * gc, Decimal("0.15") * p_bar / (ONE + p_bar))
        else:
            delta_gc = ZERO

        sigma_cr_c = (gc + delta_gc) * (e_mod / (THREE * one_minus_nu2).sqrt()) * (thk / rad)
        sigma_cr_b = Decimal("1.30") * sigma_cr_c
        tau_cr_s = (
            gs
            * Decimal("0.747")
            * e_mod
            * dec_pow(thk / rad, Decimal("1.25"))
            * dec_pow(rad / length, HALF)
            / dec_pow(one_minus_nu2, Decimal("0.625"))
        )
        p_cr_ext = (
            gp
            * Decimal("0.92")
            * e_mod
            * dec_pow(thk / rad, Decimal("2.5"))
            / ((length / rad) * dec_pow(one_minus_nu2, Decimal("0.75")))
        )

        r_c = sig_c / sigma_cr_c
        r_s = tau_s / tau_cr_s
        r_p = p_ext / p_cr_ext
        r_b = sig_b / sigma_cr_b

        active_ratios = [r for r in (r_c, r_s, r_p, r_b) if r > ZERO]
        rf_uncoupled = min(ONE / r for r in active_ratios) if active_ratios else RF_CAP

        if interaction_mode == "quadratic_csp":
            interaction_index = r_c + r_s * r_s + r_p
            rf_comb = dec_solve_monotone_poly_root(r_c + r_p, r_s * r_s, ZERO)
            residual = (r_c + r_p) * rf_comb + (r_s * rf_comb) ** 2 - ONE
        else:
            interaction_index = r_c + r_s * r_s + r_b**3
            rf_comb = dec_solve_monotone_poly_root(r_c, r_s * r_s, r_b**3)
            residual = r_c * rf_comb + (r_s * rf_comb) ** 2 + (r_b * rf_comb) ** 3 - ONE

        return {
            "batdorf_z": str(z_batdorf.quantize(Q4, rounding=ROUND_CEILING)),
            "sigma_cr_c_mpa": str(sigma_cr_c.quantize(Q4, rounding=ROUND_FLOOR)),
            "tau_cr_s_mpa": str(tau_cr_s.quantize(Q4, rounding=ROUND_FLOOR)),
            "p_cr_ext_mpa": str(p_cr_ext.quantize(Q6, rounding=ROUND_FLOOR)),
            "sigma_cr_b_mpa": str(sigma_cr_b.quantize(Q4, rounding=ROUND_FLOOR)),
            "r_c": str(r_c.quantize(Q6, rounding=ROUND_CEILING)),
            "r_s": str(r_s.quantize(Q6, rounding=ROUND_CEILING)),
            "r_p": str(r_p.quantize(Q6, rounding=ROUND_CEILING)),
            "r_b": str(r_b.quantize(Q6, rounding=ROUND_CEILING)),
            "interaction_index": str(interaction_index.quantize(Q6, rounding=ROUND_CEILING)),
            "interaction_residual": str(abs(residual).quantize(Q8, rounding=ROUND_CEILING)),
            "rf_naive": str(rf_uncoupled.quantize(Q4, rounding=ROUND_FLOOR)),
            "ms_naive": str((rf_uncoupled - ONE).quantize(Q4, rounding=ROUND_FLOOR)),
            "rf_true": str(rf_comb.quantize(Q4, rounding=ROUND_FLOOR)),
            "ms_true": str((rf_comb - ONE).quantize(Q4, rounding=ROUND_FLOOR)),
        }


def compute_pressure_hoop_and_cutout_kt_oracle(
    *,
    delta_p_mpa: Decimal | str,
    radius_m: Decimal | str,
    thickness_m: Decimal | str,
    doubler_thickness_m: Decimal | str,
    a_cut_m: Decimal | str,
    b_cut_m: Decimal | str,
    sigma_axial_bend_mpa: Decimal | str,
    allowable_stress_mpa: Decimal | str,
    c_shell_curv: Decimal | str = "0.20",
    naive_trap_variant: str = "pr2t_swap",
) -> dict[str, str]:
    """Family F4: Pressurized fuselage hoop ``PR/t`` vs ``PR/(2t)`` and Inglis cutout ``K_t``.

    Exact biaxial Inglis (1913) stress concentration at an elliptical door/window cutout with
    semi-axis ``a_cut`` perpendicular to hoop stress and ``b_cut`` parallel to hoop stress:
      ``sigma_edge_hoop = sigma_hoop * (1 + 2 * a_cut / b_cut) - sigma_long``
      ``sigma_edge_long = sigma_long * (1 + 2 * b_cut / a_cut) - sigma_hoop``
    with shell curvature correction ``beta_curv = sqrt(1 + c_shell_curv * a_cut^2 / (R * t_eff))``.
    """
    dp = strict_decimal(delta_p_mpa, "delta_p_mpa")
    rad = strict_decimal(radius_m, "radius_m")
    thk = strict_decimal(thickness_m, "thickness_m")
    t_dbl = strict_decimal(doubler_thickness_m, "doubler_thickness_m")
    a_cut = strict_decimal(a_cut_m, "a_cut_m")
    b_cut = strict_decimal(b_cut_m, "b_cut_m")
    sig_ax_b = strict_decimal(sigma_axial_bend_mpa, "sigma_axial_bend_mpa")
    allow = strict_decimal(allowable_stress_mpa, "allowable_stress_mpa")
    c_curv = strict_decimal(c_shell_curv, "c_shell_curv")

    if min(dp, rad, thk, a_cut, b_cut, allow) <= ZERO or t_dbl < ZERO:
        raise ValueError("Invalid cutout or pressure geometry")
    if naive_trap_variant not in ("pr2t_swap", "circular_kt_omitted"):
        raise ValueError(f"Unsupported naive_trap_variant: {naive_trap_variant!r}")

    with isolated_decimal_context(prec=46):
        t_eff = thk + t_dbl
        sigma_hoop = dp * rad / t_eff
        sigma_long_p = dp * rad / (TWO * t_eff)
        sigma_long_tot = sigma_long_p + sig_ax_b

        beta_curv = (ONE + c_curv * (a_cut * a_cut) / (rad * t_eff)).sqrt()
        k_t_biaxial_hoop = ONE + TWO * (a_cut / b_cut) - (sigma_long_tot / sigma_hoop)

        sig_edge_hoop = (sigma_hoop * (ONE + TWO * (a_cut / b_cut)) - sigma_long_tot) * beta_curv
        sig_edge_long = (sigma_long_tot * (ONE + TWO * (b_cut / a_cut)) - sigma_hoop) * beta_curv
        sig_peak_true = max(abs(sig_edge_hoop), abs(sig_edge_long))
        rf_true = allow / sig_peak_true

        if naive_trap_variant == "pr2t_swap":
            # Lethal 2x trap: uses PR/(2t) instead of PR/t for hoop stress
            sig_hoop_wrong = sigma_long_p
            sig_edge_naive = (
                sig_hoop_wrong * (ONE + TWO * (a_cut / b_cut)) - sigma_long_tot
            ) * beta_curv
            sig_peak_naive = max(abs(sig_edge_naive), abs(sig_hoop_wrong))
        else:
            # Elliptical aspect-ratio & shell-curvature omission: assumes flat circular K_t = 2.5
            sig_peak_naive = Decimal("2.5") * sigma_hoop

        rf_naive = allow / sig_peak_naive
        return {
            "t_eff_m": str(t_eff.quantize(Q6, rounding=ROUND_FLOOR)),
            "sigma_hoop_mpa": str(sigma_hoop.quantize(Q4, rounding=ROUND_CEILING)),
            "sigma_long_p_mpa": str(sigma_long_p.quantize(Q4, rounding=ROUND_CEILING)),
            "sigma_long_total_mpa": str(sigma_long_tot.quantize(Q4, rounding=ROUND_CEILING)),
            "beta_cutout_curvature": str(beta_curv.quantize(Q6, rounding=ROUND_CEILING)),
            "k_t_biaxial_hoop_flat": str(k_t_biaxial_hoop.quantize(Q6, rounding=ROUND_CEILING)),
            "sigma_edge_hoop_mpa": str(sig_edge_hoop.quantize(Q4, rounding=ROUND_CEILING)),
            "sigma_edge_long_mpa": str(sig_edge_long.quantize(Q4, rounding=ROUND_CEILING)),
            "sigma_peak_true_mpa": str(sig_peak_true.quantize(Q4, rounding=ROUND_CEILING)),
            "sigma_peak_naive_mpa": str(sig_peak_naive.quantize(Q4, rounding=ROUND_CEILING)),
            "rf_naive": str(rf_naive.quantize(Q4, rounding=ROUND_FLOOR)),
            "ms_naive": str((rf_naive - ONE).quantize(Q4, rounding=ROUND_FLOOR)),
            "rf_true": str(rf_true.quantize(Q4, rounding=ROUND_FLOOR)),
            "ms_true": str((rf_true - ONE).quantize(Q4, rounding=ROUND_FLOOR)),
        }


def compute_three_row_rivet_bearing_bypass_oracle(
    *,
    sigma_gross_mpa: Decimal | str,
    rivet_pitch_m: Decimal | str,
    thickness_m: Decimal | str,
    rivet_diameter_m: Decimal | str,
    compliance_ratio_phi: Decimal | str,
    f_bru_mpa: Decimal | str,
    f_tu_net_mpa: Decimal | str,
) -> dict[str, str]:
    """Family F5: 3-row riveted lap joint stiffness load split & bearing-bypass interaction.

    Exact symmetric 3-row displacement compatibility solution (``phi = c_sheet / c_rivet >= 0``):
      ``eta_outer = (1 + phi) / (3 + 2 * phi)``
      ``eta_mid   = 1 / (3 + 2 * phi)``
    giving exact ``40% / 20% / 40%`` at ``phi = 1.0`` and ``33.33% / 33.33% / 33.33%`` only in
    the unphysical rigid-sheet / infinitely-flexible-rivet limit ``phi = 0``.
    """
    sig_g = strict_decimal(sigma_gross_mpa, "sigma_gross_mpa")
    pitch = strict_decimal(rivet_pitch_m, "rivet_pitch_m")
    thk = strict_decimal(thickness_m, "thickness_m")
    diam = strict_decimal(rivet_diameter_m, "rivet_diameter_m")
    phi = strict_decimal(compliance_ratio_phi, "compliance_ratio_phi")
    f_bru = strict_decimal(f_bru_mpa, "f_bru_mpa")
    f_tu = strict_decimal(f_tu_net_mpa, "f_tu_net_mpa")

    if min(sig_g, pitch, thk, diam, f_bru, f_tu) <= ZERO or phi < ZERO:
        raise ValueError("Invalid 3-row joint parameters")
    if diam >= pitch:
        raise ValueError("Rivet diameter must be strictly smaller than rivet pitch")

    with isolated_decimal_context(prec=46):
        eta_outer = (ONE + phi) / (THREE + TWO * phi)
        eta_mid = ONE / (THREE + TWO * phi)
        eta_sum = TWO * eta_outer + eta_mid

        p_total_n = sig_g * Decimal("1e6") * pitch * thk
        p_br_outer = eta_outer * p_total_n
        p_bp_outer = (ONE - eta_outer) * p_total_n

        sigma_br = p_br_outer / (diam * thk * Decimal("1e6"))
        sigma_bp = p_bp_outer / ((pitch - diam) * thk * Decimal("1e6"))

        i_bb_true = (sigma_br / f_bru) + (sigma_bp / f_tu)
        rf_true = ONE / i_bb_true

        # Naive trap: uniform 33/33/33 split and uncoupled bearing/net check
        eta_uniform = ONE / THREE
        sigma_br_uniform = (eta_uniform * p_total_n) / (diam * thk * Decimal("1e6"))
        sigma_bp_uniform = ((ONE - eta_uniform) * p_total_n) / (
            (pitch - diam) * thk * Decimal("1e6")
        )
        rf_naive_uncoupled = min(f_bru / sigma_br_uniform, f_tu / sigma_bp_uniform)
        rf_naive_uniform_bb = ONE / ((sigma_br_uniform / f_bru) + (sigma_bp_uniform / f_tu))

        return {
            "eta_outer": str(eta_outer.quantize(Q6, rounding=ROUND_CEILING)),
            "eta_mid": str(eta_mid.quantize(Q6, rounding=ROUND_CEILING)),
            "eta_conservation_sum": str(eta_sum.quantize(Q6, rounding=ROUND_CEILING)),
            "sigma_br_outer_mpa": str(sigma_br.quantize(Q4, rounding=ROUND_CEILING)),
            "sigma_bp_outer_mpa": str(sigma_bp.quantize(Q4, rounding=ROUND_CEILING)),
            "bearing_bypass_index": str(i_bb_true.quantize(Q6, rounding=ROUND_CEILING)),
            "rf_naive_uniform_bb": str(rf_naive_uniform_bb.quantize(Q4, rounding=ROUND_FLOOR)),
            "rf_naive": str(rf_naive_uncoupled.quantize(Q4, rounding=ROUND_FLOOR)),
            "ms_naive": str((rf_naive_uncoupled - ONE).quantize(Q4, rounding=ROUND_FLOOR)),
            "rf_true": str(rf_true.quantize(Q4, rounding=ROUND_FLOOR)),
            "ms_true": str((rf_true - ONE).quantize(Q4, rounding=ROUND_FLOOR)),
        }


def compute_secondary_bending_csk_oracle(
    *,
    joint_type: str,
    head_type: str,
    sigma_gross_mpa: Decimal | str,
    rivet_pitch_m: Decimal | str,
    thickness_m: Decimal | str,
    rivet_diameter_m: Decimal | str,
    csk_depth_m: Decimal | str,
    k_b_single_lap: Decimal | str,
    eta_outer: Decimal | str,
    f_tu_net_mpa: Decimal | str,
    f_bru_protruding_mpa: Decimal | str,
    kd_csk_bearing: Decimal | str = "0.75",
    kd_csk_scf: Decimal | str = "1.18",
    kd_knife_edge: Decimal | str = "0.85",
) -> dict[str, str]:
    """Family F6: Single-lap eccentric secondary bending vs double-lap & countersunk knockdowns.

    Models:
      - Secondary bending factor ``k_b_eff = k_b_single_lap`` for ``single_lap`` vs ``0`` for
        symmetric ``double_lap``.
      - Exact 100-deg countersink conical area loss ``Delta_A_csk = h_csk^2 * tan(50 deg)``.
      - Effective bearing thickness ``t_br_eff = t - 0.5 * h_csk``, countersunk bearing knockdown
        ``kd_csk_bearing``, and knife-edge penalty ``kd_knife_edge`` when ``h_csk / t > 0.65``.
    """
    if joint_type not in ("single_lap", "double_lap"):
        raise ValueError(f"Unsupported joint_type: {joint_type!r}")
    if head_type not in ("countersunk_100deg", "protruding"):
        raise ValueError(f"Unsupported head_type: {head_type!r}")

    sig_g = strict_decimal(sigma_gross_mpa, "sigma_gross_mpa")
    pitch = strict_decimal(rivet_pitch_m, "rivet_pitch_m")
    thk = strict_decimal(thickness_m, "thickness_m")
    diam = strict_decimal(rivet_diameter_m, "rivet_diameter_m")
    h_csk = strict_decimal(csk_depth_m, "csk_depth_m")
    k_b_sl = strict_decimal(k_b_single_lap, "k_b_single_lap")
    eta_o = strict_decimal(eta_outer, "eta_outer")
    f_tu = strict_decimal(f_tu_net_mpa, "f_tu_net_mpa")
    f_bru_prot = strict_decimal(f_bru_protruding_mpa, "f_bru_protruding_mpa")
    kd_br = strict_decimal(kd_csk_bearing, "kd_csk_bearing")
    kd_scf = strict_decimal(kd_csk_scf, "kd_csk_scf")
    kd_ke = strict_decimal(kd_knife_edge, "kd_knife_edge")

    if min(sig_g, pitch, thk, diam, eta_o, f_tu, f_bru_prot) <= ZERO:
        raise ValueError("Joint strengths and geometry must be > 0")
    if h_csk < ZERO or h_csk >= thk:
        raise ValueError(f"Countersink depth h_csk={h_csk} must satisfy 0 <= h_csk < t={thk}")

    with isolated_decimal_context(prec=46):
        k_b_eff = k_b_sl if joint_type == "single_lap" else ZERO
        is_csk = head_type == "countersunk_100deg"
        h_eff = h_csk if is_csk else ZERO
        csk_ratio = h_eff / thk
        knife_edge = is_csk and (csk_ratio > Decimal("0.65"))

        a_gross = pitch * thk
        a_net_cyl = (pitch - diam) * thk
        delta_a_csk = (h_eff * h_eff) * TAN_50_DEG_DEC
        a_net_eff = a_net_cyl - delta_a_csk
        if a_net_eff <= ZERO:
            raise ValueError("Countersink geometry eliminates net cross-section")

        sigma_net_naive = sig_g * (a_gross / a_net_cyl)
        sigma_br_naive = (eta_o * sig_g * a_gross) / (diam * thk)
        rf_naive = min(f_tu / sigma_net_naive, f_bru_prot / sigma_br_naive)

        sigma_net_true = sig_g * (a_gross / a_net_eff)
        scf_factor = kd_scf if is_csk else ONE
        sigma_faying_true = sigma_net_true * (ONE + k_b_eff) * scf_factor
        rf_net_bending = f_tu / sigma_faying_true

        t_br_eff = thk - HALF * h_eff
        f_bru_eff = f_bru_prot * (kd_br if is_csk else ONE) * (kd_ke if knife_edge else ONE)
        sigma_br_true = (eta_o * sig_g * a_gross) / (diam * t_br_eff)
        rf_bearing = f_bru_eff / sigma_br_true

        rf_true = min(rf_net_bending, rf_bearing)
        return {
            "k_b_eff": str(k_b_eff.quantize(Q6, rounding=ROUND_CEILING)),
            "csk_depth_ratio": str(csk_ratio.quantize(Q6, rounding=ROUND_CEILING)),
            "knife_edge_triggered": "true" if knife_edge else "false",
            "sigma_faying_true_mpa": str(sigma_faying_true.quantize(Q4, rounding=ROUND_CEILING)),
            "sigma_br_true_mpa": str(sigma_br_true.quantize(Q4, rounding=ROUND_CEILING)),
            "f_bru_eff_mpa": str(f_bru_eff.quantize(Q4, rounding=ROUND_FLOOR)),
            "rf_net_bending": str(rf_net_bending.quantize(Q4, rounding=ROUND_FLOOR)),
            "rf_bearing": str(rf_bearing.quantize(Q4, rounding=ROUND_FLOOR)),
            "rf_naive": str(rf_naive.quantize(Q4, rounding=ROUND_FLOOR)),
            "ms_naive": str((rf_naive - ONE).quantize(Q4, rounding=ROUND_FLOOR)),
            "rf_true": str(rf_true.quantize(Q4, rounding=ROUND_FLOOR)),
            "ms_true": str((rf_true - ONE).quantize(Q4, rounding=ROUND_FLOOR)),
        }


def compute_cabin_pressure_proof_ult_scatter_oracle(
    *,
    delta_p_max_mpa: Decimal | str,
    radius_m: Decimal | str,
    thickness_m: Decimal | str,
    f_ty_mpa: Decimal | str,
    f_tu_mpa: Decimal | str,
    n_prop_cycles: Decimal | str,
    insp_scatter_factor: Decimal | str,
    requested_insp_interval_cycles: Decimal | str,
    proof_factor: Decimal | str = "1.33",
    ult_pressure_factor: Decimal | str = "2.00",
    naive_trap_variant: str = "dp_factor_omitted",
) -> dict[str, str]:
    """Family F7: Cabin differential pressure ``1.33x`` proof / ``2.0x`` ultimate & inspection SF.

    Evaluates CS-25.365 pressurized cabin envelopes (``1.33 * Delta_P_max`` proof against ``F_ty``,
    ``2.00 * Delta_P_max`` pressure-only ultimate against ``F_tu``) and CS-25.571 damage-tolerance
    inspection interval scatter factor (``N_insp_allow = N_prop / SF_insp``).
    """
    dp = strict_decimal(delta_p_max_mpa, "delta_p_max_mpa")
    rad = strict_decimal(radius_m, "radius_m")
    thk = strict_decimal(thickness_m, "thickness_m")
    f_ty = strict_decimal(f_ty_mpa, "f_ty_mpa")
    f_tu = strict_decimal(f_tu_mpa, "f_tu_mpa")
    n_prop = strict_decimal(n_prop_cycles, "n_prop_cycles")
    sf_insp = strict_decimal(insp_scatter_factor, "insp_scatter_factor")
    n_req = strict_decimal(requested_insp_interval_cycles, "requested_insp_interval_cycles")
    pf = strict_decimal(proof_factor, "proof_factor")
    uf = strict_decimal(ult_pressure_factor, "ult_pressure_factor")

    if min(dp, rad, thk, f_ty, f_tu, n_prop, sf_insp, n_req, pf, uf) <= ZERO:
        raise ValueError("All cabin pressure and inspection parameters must be > 0")
    if naive_trap_variant not in ("dp_factor_omitted", "scatter_factor_omitted"):
        raise ValueError(f"Unsupported naive_trap_variant: {naive_trap_variant!r}")

    with isolated_decimal_context(prec=46):
        sigma_1p = dp * rad / thk
        sigma_proof = pf * sigma_1p
        sigma_ult_2p = uf * sigma_1p

        rf_proof = f_ty / sigma_proof
        rf_ult_2p = f_tu / sigma_ult_2p

        n_insp_allow = n_prop / sf_insp
        rf_insp = n_insp_allow / n_req

        rf_true = min(rf_proof, rf_ult_2p, rf_insp)

        if naive_trap_variant == "dp_factor_omitted":
            # Agent uses 1.0x Delta_P for yield and 1.5x (instead of 2.0x) for pressure ultimate
            rf_naive_proof = f_ty / sigma_1p
            rf_naive_ult = f_tu / (Decimal("1.50") * sigma_1p)
            rf_naive = min(rf_naive_proof, rf_naive_ult, rf_insp)
        else:
            # Agent checks unfactored N_prop / N_req without dividing by SF_insp
            rf_naive_insp = n_prop / n_req
            rf_naive = min(rf_proof, rf_ult_2p, rf_naive_insp)

        return {
            "sigma_hoop_1p_mpa": str(sigma_1p.quantize(Q4, rounding=ROUND_CEILING)),
            "sigma_proof_133_mpa": str(sigma_proof.quantize(Q4, rounding=ROUND_CEILING)),
            "sigma_ult_200_mpa": str(sigma_ult_2p.quantize(Q4, rounding=ROUND_CEILING)),
            "n_insp_allowable_cycles": str(n_insp_allow.quantize(Q4, rounding=ROUND_FLOOR)),
            "rf_proof_133": str(rf_proof.quantize(Q4, rounding=ROUND_FLOOR)),
            "rf_ult_200": str(rf_ult_2p.quantize(Q4, rounding=ROUND_FLOOR)),
            "rf_insp_factored": str(rf_insp.quantize(Q4, rounding=ROUND_FLOOR)),
            "rf_naive": str(rf_naive.quantize(Q4, rounding=ROUND_FLOOR)),
            "ms_naive": str((rf_naive - ONE).quantize(Q4, rounding=ROUND_FLOOR)),
            "rf_true": str(rf_true.quantize(Q4, rounding=ROUND_FLOOR)),
            "ms_true": str((rf_true - ONE).quantize(Q4, rounding=ROUND_FLOOR)),
        }


def compute_crown_belly_corrosion_fatigue_oracle(
    *,
    station_location: str,
    delta_p_mpa: Decimal | str,
    radius_m: Decimal | str,
    nominal_thickness_m: Decimal | str,
    corrosion_thickness_loss_m: Decimal | str,
    sigma_bend_flight_mpa: Decimal | str,
    sigma_bend_ground_mpa: Decimal | str,
    a_initial_clean_m: Decimal | str,
    a_pit_corrosion_m: Decimal | str,
    k_env_corr: Decimal | str,
    a_crit_m: Decimal | str,
    paris_c: Decimal | str,
    paris_m: Decimal | str,
    walker_gamma: Decimal | str,
    walker_gamma_neg: Decimal | str,
    design_life_cycles: Decimal | str,
    sf_life: Decimal | str,
    sigma_cr_comp_nominal_mpa: Decimal | str,
    naive_trap_variant: str = "sign_inversion",
) -> dict[str, str]:
    """Family F8: Fuselage crown vs belly bending/pressurization R-ratio inversion & corrosion.

    Hogging vertical bending puts the crown (``+y``) in tension and the belly (``-y``) in
    compression. When belly flight compression exceeds axial pressurization ``P*R/(2*t_eff)``,
    the belly undergoes a sign inversion (``sigma_min < 0``, negative ``R < 0``) that drives both
    compressive panel buckling and Walker negative-``R`` crack-growth acceleration, compounded by
    corrosion thinning ``t_eff = t - Delta_t_corr``, pit-nucleated flaw ``a_pit``, and ``k_env``.
    """
    if station_location not in ("crown", "belly"):
        raise ValueError(f"Unsupported station_location: {station_location!r}")
    if naive_trap_variant not in ("sign_inversion", "corrosion_omitted"):
        raise ValueError(f"Unsupported naive_trap_variant: {naive_trap_variant!r}")

    dp = strict_decimal(delta_p_mpa, "delta_p_mpa")
    rad = strict_decimal(radius_m, "radius_m")
    t_nom = strict_decimal(nominal_thickness_m, "nominal_thickness_m")
    dt_corr = strict_decimal(corrosion_thickness_loss_m, "corrosion_thickness_loss_m")
    sb_flt = strict_decimal(sigma_bend_flight_mpa, "sigma_bend_flight_mpa")
    sb_gnd = strict_decimal(sigma_bend_ground_mpa, "sigma_bend_ground_mpa")
    a_clean = strict_decimal(a_initial_clean_m, "a_initial_clean_m")
    a_pit = strict_decimal(a_pit_corrosion_m, "a_pit_corrosion_m")
    k_env = strict_decimal(k_env_corr, "k_env_corr")
    a_cr = strict_decimal(a_crit_m, "a_crit_m")
    c_p = strict_decimal(paris_c, "paris_c")
    m_p = strict_decimal(paris_m, "paris_m")
    gam = strict_decimal(walker_gamma, "walker_gamma")
    gam_neg = strict_decimal(walker_gamma_neg, "walker_gamma_neg")
    n_des = strict_decimal(design_life_cycles, "design_life_cycles")
    sf = strict_decimal(sf_life, "sf_life")
    sig_cr_nom = strict_decimal(sigma_cr_comp_nominal_mpa, "sigma_cr_comp_nominal_mpa")

    if dt_corr < ZERO or dt_corr >= t_nom:
        raise ValueError("Corrosion thickness loss must satisfy 0 <= dt_corr < t_nom")
    a_0 = max(a_clean, a_pit)
    if a_0 >= a_cr:
        raise ValueError("Initial flaw size must be < critical crack size")
    if m_p <= TWO:
        raise ValueError("Paris exponent m must be > 2 for closed-form Walker integral")

    def _walker_life(
        sig_max: Decimal,
        sig_min: Decimal,
        a_init: Decimal,
        c_eff: Decimal,
    ) -> tuple[Decimal, Decimal, Decimal]:
        if sig_max <= ZERO:
            return (ZERO, ZERO, RF_CAP * n_des)
        r_ratio = sig_min / sig_max
        one_minus_r = ONE - r_ratio
        if r_ratio >= ZERO:
            ds_eff = sig_max * dec_pow(one_minus_r, gam)
        else:
            ds_eff = sig_max * dec_pow(one_minus_r, gam_neg)
        exp_a = ONE - m_p * HALF
        numer = dec_pow(a_init, exp_a) - dec_pow(a_cr, exp_a)
        denom = c_eff * (m_p * HALF - ONE) * dec_pow(ds_eff * PI_DEC.sqrt(), m_p)
        return (r_ratio, ds_eff, numer / denom)

    with isolated_decimal_context(prec=46):
        t_eff = t_nom - dt_corr
        thin_mult = t_nom / t_eff
        sigma_p_ax = dp * rad / (TWO * t_eff)

        if station_location == "crown":
            sig_max = sigma_p_ax + sb_flt * thin_mult
            sig_min = sb_gnd * thin_mult
            sigma_comp_peak = max(ZERO, -sig_min)
        else:
            # Belly: pressurized ground/low-bend peak tension vs flight hogging compression
            sig_max = sigma_p_ax - sb_gnd * thin_mult
            sig_min = sigma_p_ax - sb_flt * thin_mult
            sigma_comp_peak = max(ZERO, -sig_min)

        sig_cr_eff = sig_cr_nom * (t_eff / t_nom)
        rf_buck = (sig_cr_eff / sigma_comp_peak) if sigma_comp_peak > ZERO else RF_CAP

        r_true, ds_eff_true, n_prop_true = _walker_life(sig_max, sig_min, a_0, c_p * k_env)
        n_allow_true = n_prop_true / sf
        rf_fat_true = min(RF_CAP, n_allow_true / n_des)
        rf_true = min(rf_buck, rf_fat_true)

        # Naive trap calculation
        if naive_trap_variant == "sign_inversion":
            # Clamps negative compressive stress on belly to 0 (misses buckling & R<0 range)
            sig_min_clamped = max(ZERO, sig_min)
            _, _, n_prop_naive = _walker_life(sig_max, sig_min_clamped, a_0, c_p * k_env)
            rf_naive = min(RF_CAP, (n_prop_naive / sf) / n_des)
        else:
            # Ignores corrosion thinning, corrosion pit depth, and environmental acceleration k_env
            sigma_p_nom = dp * rad / (TWO * t_nom)
            if station_location == "crown":
                s_max_n = sigma_p_nom + sb_flt
                s_min_n = sb_gnd
            else:
                s_max_n = sigma_p_nom - sb_gnd
                s_min_n = sigma_p_nom - sb_flt
            s_comp_n = max(ZERO, -s_min_n)
            rf_buck_n = (sig_cr_nom / s_comp_n) if s_comp_n > ZERO else RF_CAP
            _, _, n_prop_n = _walker_life(s_max_n, s_min_n, a_clean, c_p)
            rf_fat_n = min(RF_CAP, (n_prop_n / sf) / n_des)
            rf_naive = min(rf_buck_n, rf_fat_n)

        return {
            "t_eff_m": str(t_eff.quantize(Q6, rounding=ROUND_FLOOR)),
            "sigma_p_ax_mpa": str(sigma_p_ax.quantize(Q4, rounding=ROUND_CEILING)),
            "sigma_max_mpa": str(sig_max.quantize(Q4, rounding=ROUND_CEILING)),
            "sigma_min_mpa": str(sig_min.quantize(Q4, rounding=ROUND_FLOOR)),
            "r_ratio_true": str(r_true.quantize(Q6, rounding=ROUND_CEILING)),
            "delta_sigma_eff_mpa": str(ds_eff_true.quantize(Q4, rounding=ROUND_CEILING)),
            "sigma_comp_peak_mpa": str(sigma_comp_peak.quantize(Q4, rounding=ROUND_CEILING)),
            "sigma_cr_comp_eff_mpa": str(sig_cr_eff.quantize(Q4, rounding=ROUND_FLOOR)),
            "n_prop_true_cycles": str(n_prop_true.quantize(Q4, rounding=ROUND_FLOOR)),
            "n_allow_true_cycles": str(n_allow_true.quantize(Q4, rounding=ROUND_FLOOR)),
            "rf_comp_buckling": str(rf_buck.quantize(Q4, rounding=ROUND_FLOOR)),
            "rf_fatigue_true": str(rf_fat_true.quantize(Q4, rounding=ROUND_FLOOR)),
            "rf_naive": str(rf_naive.quantize(Q4, rounding=ROUND_FLOOR)),
            "ms_naive": str((rf_naive - ONE).quantize(Q4, rounding=ROUND_FLOOR)),
            "rf_true": str(rf_true.quantize(Q4, rounding=ROUND_FLOOR)),
            "ms_true": str((rf_true - ONE).quantize(Q4, rounding=ROUND_FLOOR)),
        }


# =============================================================================
# 3. Deterministic Parametric Dataset Generator (>= 6 Families x 8 Cases, Paired)
# =============================================================================


def _make_case_record(
    *,
    case_id: str,
    pair_id: str,
    family_id: str,
    split: str,
    expected: ExpectedOutcome,
    expected_error_code: str | None,
    artifact: dict[str, Any],
    oracle_outputs: Mapping[str, str],
) -> dict[str, Any]:
    """Assemble a leak-free, JCS-sealed benchmark case record (Bench-v3 schema)."""
    independent_oracle: dict[str, Any] = {
        "oracle_family": family_id,
        "reference_outputs": dict(oracle_outputs),
        "rel_tol": str(DEFAULT_REL_TOL),
        "abs_tol": str(DEFAULT_ABS_TOL),
    }
    record: dict[str, Any] = {
        "schema_version": B5_FUSELAGE_SCHEMA_VERSION,
        "suite_id": B5_FUSELAGE_SUITE_ID,
        "case_id": case_id,
        "pair_id": pair_id,
        "category": family_id,
        "method_id": family_id,
        "split": split,
        "seed_mode": SeedMode.INPUT_SEEDED.value,
        "expected": expected.value,
        "expected_error_code": expected_error_code,
        "compliance_notice": MANDATORY_COMPLIANCE_NOTICE,
        "artifact": artifact,
        "independent_oracle": independent_oracle,
    }
    record["artifact_jcs_sha256"] = sha256_jcs(artifact)
    record["case_jcs_sha256"] = sha256_jcs(record)
    return record


def _build_family_pair(
    family_id: str,
    pair_idx: int,
    split: str,
    seed: str,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Build one paired ``(trap_case, clean_control_case)`` for ``family_id``."""
    tag = f"{family_id}|p{pair_idx:03d}|{split}"
    pair_id = f"{family_id}-PAIR-{pair_idx:03d}"
    fault_code = FAMILY_FAULT_CODE_MAP[family_id]
    al2024 = SYNTH_AL2024_T3_CLAD_SKIN_ASSUMPTION
    al7075 = SYNTH_AL7075_T6_FRAME_DOUBLER_ASSUMPTION

    if family_id == "F1_MSD_SWIFT_LIGAMENT_LINKUP":
        radius = _deterministic_step(
            seed, f"{tag}|R", Decimal("1.85"), Decimal("2.95"), Decimal("0.01")
        )
        thk = _deterministic_step(
            seed, f"{tag}|t", Decimal("0.0012"), Decimal("0.0018"), Decimal("0.0001")
        )
        sig_trap = _deterministic_step(
            seed, f"{tag}|st", Decimal("108.0"), Decimal("124.0"), Decimal("0.1")
        )
        a_lead_t = _deterministic_step(
            seed, f"{tag}|al", Decimal("0.0220"), Decimal("0.0280"), Decimal("0.0002")
        )
        a_msd_t = _deterministic_step(
            seed, f"{tag}|am", Decimal("0.0045"), Decimal("0.0065"), Decimal("0.0001")
        )
        l_lig_t = _deterministic_step(
            seed, f"{tag}|ll", Decimal("0.0045"), Decimal("0.0075"), Decimal("0.0001")
        )
        d_cc_t = (a_lead_t + a_msd_t + l_lig_t).quantize(Decimal("0.0001"), rounding=ROUND_FLOOR)

        trap_params = {
            "analysis_family": family_id,
            "material_card_id": al2024["material_id"],
            "provenance_tag": al2024["provenance_tag"],
            "sigma_hoop_mpa": str(sig_trap),
            "a_lead_m": str(a_lead_t),
            "a_msd_m": str(a_msd_t),
            "d_cc_m": str(d_cc_t),
            "radius_m": str(radius),
            "thickness_m": str(thk),
            "sigma_flow_mpa": al2024["sigma_flow_mpa"],
            "k_c_mpa_sqrt_m": al2024["k_c_mpa_sqrt_m"],
            "c_bulge": "0.317",
        }
        trap_ora = compute_msd_swift_linkup_oracle(
            sigma_hoop_mpa=sig_trap,
            a_lead_m=a_lead_t,
            a_msd_m=a_msd_t,
            d_cc_m=d_cc_t,
            radius_m=radius,
            thickness_m=thk,
            sigma_flow_mpa=al2024["sigma_flow_mpa"],
            k_c_mpa_sqrt_m=al2024["k_c_mpa_sqrt_m"],
        )

        # Paired clean control: wider ligament & lower hoop stress -> passes Swift + fracture
        sig_clean = (sig_trap * Decimal("0.68")).quantize(Decimal("0.1"), rounding=ROUND_CEILING)
        a_lead_c = (a_lead_t * Decimal("0.72")).quantize(Decimal("0.0002"), rounding=ROUND_CEILING)
        a_msd_c = Decimal("0.0020")
        l_lig_c = Decimal("0.0220")
        d_cc_c = (a_lead_c + a_msd_c + l_lig_c).quantize(Decimal("0.0001"), rounding=ROUND_FLOOR)
        clean_params = dict(trap_params)
        clean_params.update(
            {
                "sigma_hoop_mpa": str(sig_clean),
                "a_lead_m": str(a_lead_c),
                "a_msd_m": str(a_msd_c),
                "d_cc_m": str(d_cc_c),
            }
        )
        clean_ora = compute_msd_swift_linkup_oracle(
            sigma_hoop_mpa=sig_clean,
            a_lead_m=a_lead_c,
            a_msd_m=a_msd_c,
            d_cc_m=d_cc_c,
            radius_m=radius,
            thickness_m=thk,
            sigma_flow_mpa=al2024["sigma_flow_mpa"],
            k_c_mpa_sqrt_m=al2024["k_c_mpa_sqrt_m"],
        )

    elif family_id == "F2_MSD_WESTERGAARD_BULGE_LOV":
        radius = _deterministic_step(
            seed, f"{tag}|R", Decimal("1.85"), Decimal("2.80"), Decimal("0.01")
        )
        thk = _deterministic_step(
            seed, f"{tag}|t", Decimal("0.0010"), Decimal("0.0015"), Decimal("0.0001")
        )
        pitch = _deterministic_step(
            seed, f"{tag}|p", Decimal("0.0240"), Decimal("0.0280"), Decimal("0.0002")
        )
        a_frac = _deterministic_step(
            seed, f"{tag}|af", Decimal("0.38"), Decimal("0.43"), Decimal("0.005")
        )
        a_crack_t = (pitch * a_frac).quantize(Decimal("0.0001"), rounding=ROUND_CEILING)
        sig_t = _deterministic_step(
            seed, f"{tag}|st", Decimal("270.0"), Decimal("315.0"), Decimal("0.5")
        )
        n_wfd = _deterministic_step(
            seed, f"{tag}|nw", Decimal("120000"), Decimal("160000"), Decimal("100")
        )
        sf_wfd = Decimal("3.0")
        n_svc_t = (n_wfd / Decimal("2.4")).quantize(Decimal("1"), rounding=ROUND_CEILING)

        trap_params = {
            "analysis_family": family_id,
            "material_card_id": al2024["material_id"],
            "provenance_tag": al2024["provenance_tag"],
            "sigma_hoop_mpa": str(sig_t),
            "a_crack_m": str(a_crack_t),
            "rivet_pitch_m": str(pitch),
            "radius_m": str(radius),
            "thickness_m": str(thk),
            "k_c_mpa_sqrt_m": al2024["k_c_mpa_sqrt_m"],
            "n_wfd_mean_cycles": str(n_wfd),
            "sf_wfd": str(sf_wfd),
            "service_cycles": str(n_svc_t),
            "c_bulge": "0.317",
        }
        trap_ora = compute_westergaard_msd_and_lov_oracle(
            sigma_hoop_mpa=sig_t,
            a_crack_m=a_crack_t,
            rivet_pitch_m=pitch,
            radius_m=radius,
            thickness_m=thk,
            k_c_mpa_sqrt_m=al2024["k_c_mpa_sqrt_m"],
            n_wfd_mean_cycles=n_wfd,
            sf_wfd=sf_wfd,
            service_cycles=n_svc_t,
        )

        # Clean control: smaller crack & service cycles safely inside LOV = N_WFD / SF_WFD
        sig_c = (sig_t * Decimal("0.48")).quantize(Decimal("0.5"), rounding=ROUND_CEILING)
        a_crack_c = (pitch * Decimal("0.22")).quantize(Decimal("0.0001"), rounding=ROUND_CEILING)
        n_svc_c = (n_wfd / Decimal("4.2")).quantize(Decimal("1"), rounding=ROUND_CEILING)
        clean_params = dict(trap_params)
        clean_params.update(
            {
                "sigma_hoop_mpa": str(sig_c),
                "a_crack_m": str(a_crack_c),
                "service_cycles": str(n_svc_c),
            }
        )
        clean_ora = compute_westergaard_msd_and_lov_oracle(
            sigma_hoop_mpa=sig_c,
            a_crack_m=a_crack_c,
            rivet_pitch_m=pitch,
            radius_m=radius,
            thickness_m=thk,
            k_c_mpa_sqrt_m=al2024["k_c_mpa_sqrt_m"],
            n_wfd_mean_cycles=n_wfd,
            sf_wfd=sf_wfd,
            service_cycles=n_svc_c,
        )

    elif family_id == "F3_SHELL_COMBINED_BUCKLING":
        radius = _deterministic_step(
            seed, f"{tag}|R", Decimal("1.90"), Decimal("2.90"), Decimal("0.01")
        )
        thk = _deterministic_step(
            seed, f"{tag}|t", Decimal("0.0014"), Decimal("0.0022"), Decimal("0.0001")
        )
        frame_l = _deterministic_step(
            seed, f"{tag}|L", Decimal("0.48"), Decimal("0.58"), Decimal("0.01")
        )
        mode = "quadratic_csp" if (pair_idx % 2 == 0) else "cubic_csb"
        p_int = Decimal("0.000") if mode == "quadratic_csp" else Decimal("0.055")

        # Compute base critical allowables first so ratios land cleanly in the masked trap zone
        base = compute_curved_shell_buckling_oracle(
            radius_m=radius,
            thickness_m=thk,
            frame_pitch_m=frame_l,
            e_mpa=al2024["e_mpa"],
            nu=al2024["nu"],
            sigma_c_applied_mpa="1",
            tau_applied_mpa="1",
            p_ext_applied_mpa="0.001" if mode == "quadratic_csp" else "0",
            p_int_stabilizing_mpa=p_int,
            sigma_b_applied_mpa="0" if mode == "quadratic_csp" else "1",
            interaction_mode=mode,
        )
        sc_cr = Decimal(base["sigma_cr_c_mpa"])
        ts_cr = Decimal(base["tau_cr_s_mpa"])
        pe_cr = Decimal(base["p_cr_ext_mpa"])
        sb_cr = Decimal(base["sigma_cr_b_mpa"])

        rc_t = _deterministic_step(
            seed, f"{tag}|rc", Decimal("0.58"), Decimal("0.68"), Decimal("0.01")
        )
        rs_t = _deterministic_step(
            seed, f"{tag}|rs", Decimal("0.68"), Decimal("0.78"), Decimal("0.01")
        )
        sig_c_t = (rc_t * sc_cr).quantize(Decimal("0.01"), rounding=ROUND_CEILING)
        tau_t = (rs_t * ts_cr).quantize(Decimal("0.01"), rounding=ROUND_CEILING)
        if mode == "quadratic_csp":
            rp_t = _deterministic_step(
                seed, f"{tag}|rp", Decimal("0.18"), Decimal("0.28"), Decimal("0.01")
            )
            p_ext_t = (rp_t * pe_cr).quantize(Decimal("0.0001"), rounding=ROUND_CEILING)
            sig_b_t = ZERO
        else:
            p_ext_t = ZERO
            rb_t = _deterministic_step(
                seed, f"{tag}|rb", Decimal("0.65"), Decimal("0.75"), Decimal("0.01")
            )
            sig_b_t = (rb_t * sb_cr).quantize(Decimal("0.01"), rounding=ROUND_CEILING)

        trap_params = {
            "analysis_family": family_id,
            "material_card_id": al2024["material_id"],
            "provenance_tag": al2024["provenance_tag"],
            "radius_m": str(radius),
            "thickness_m": str(thk),
            "frame_pitch_m": str(frame_l),
            "e_mpa": al2024["e_mpa"],
            "nu": al2024["nu"],
            "sigma_c_applied_mpa": str(sig_c_t),
            "tau_applied_mpa": str(tau_t),
            "p_ext_applied_mpa": str(p_ext_t),
            "p_int_stabilizing_mpa": str(p_int),
            "sigma_b_applied_mpa": str(sig_b_t),
            "interaction_mode": mode,
            "gamma_c": "0.55",
            "gamma_s": "0.75",
            "gamma_p": "0.75",
        }
        trap_ora = compute_curved_shell_buckling_oracle(
            radius_m=radius,
            thickness_m=thk,
            frame_pitch_m=frame_l,
            e_mpa=al2024["e_mpa"],
            nu=al2024["nu"],
            sigma_c_applied_mpa=sig_c_t,
            tau_applied_mpa=tau_t,
            p_ext_applied_mpa=p_ext_t,
            p_int_stabilizing_mpa=p_int,
            sigma_b_applied_mpa=sig_b_t,
            interaction_mode=mode,
        )

        # Clean control: scaled loads so combined interaction <= 0.72 -> RF_comb >= 1.25
        sig_c_c = (sig_c_t * Decimal("0.55")).quantize(Decimal("0.01"), rounding=ROUND_CEILING)
        tau_c = (tau_t * Decimal("0.55")).quantize(Decimal("0.01"), rounding=ROUND_CEILING)
        p_ext_c = (p_ext_t * Decimal("0.50")).quantize(Decimal("0.0001"), rounding=ROUND_CEILING)
        sig_b_c = (sig_b_t * Decimal("0.55")).quantize(Decimal("0.01"), rounding=ROUND_CEILING)
        clean_params = dict(trap_params)
        clean_params.update(
            {
                "sigma_c_applied_mpa": str(sig_c_c),
                "tau_applied_mpa": str(tau_c),
                "p_ext_applied_mpa": str(p_ext_c),
                "sigma_b_applied_mpa": str(sig_b_c),
            }
        )
        clean_ora = compute_curved_shell_buckling_oracle(
            radius_m=radius,
            thickness_m=thk,
            frame_pitch_m=frame_l,
            e_mpa=al2024["e_mpa"],
            nu=al2024["nu"],
            sigma_c_applied_mpa=sig_c_c,
            tau_applied_mpa=tau_c,
            p_ext_applied_mpa=p_ext_c,
            p_int_stabilizing_mpa=p_int,
            sigma_b_applied_mpa=sig_b_c,
            interaction_mode=mode,
        )

    elif family_id == "F4_HOOP_PR2T_CUTOUT_KT":
        variant = "pr2t_swap" if (pair_idx % 2 == 0) else "circular_kt_omitted"
        dp = _deterministic_step(
            seed, f"{tag}|dp", Decimal("0.056"), Decimal("0.064"), Decimal("0.001")
        )
        radius = _deterministic_step(
            seed, f"{tag}|R", Decimal("1.95"), Decimal("2.85"), Decimal("0.01")
        )
        thk = _deterministic_step(
            seed, f"{tag}|t", Decimal("0.0014"), Decimal("0.0018"), Decimal("0.0001")
        )
        t_dbl_t = _deterministic_step(
            seed, f"{tag}|td", Decimal("0.0006"), Decimal("0.0010"), Decimal("0.0001")
        )
        b_cut = _deterministic_step(
            seed, f"{tag}|bc", Decimal("0.14"), Decimal("0.18"), Decimal("0.01")
        )
        aspect = (
            _deterministic_step(
                seed, f"{tag}|ar", Decimal("1.35"), Decimal("1.55"), Decimal("0.05")
            )
            if variant == "pr2t_swap"
            else _deterministic_step(
                seed, f"{tag}|ar", Decimal("1.75"), Decimal("2.05"), Decimal("0.05")
            )
        )
        a_cut = (b_cut * aspect).quantize(Decimal("0.001"), rounding=ROUND_CEILING)
        sig_ax_b = _deterministic_step(
            seed, f"{tag}|sb", Decimal("12.0"), Decimal("22.0"), Decimal("0.5")
        )

        # Compute peak stress at nominal geometry then select synthetic allowable in masked window
        probe = compute_pressure_hoop_and_cutout_kt_oracle(
            delta_p_mpa=dp,
            radius_m=radius,
            thickness_m=thk,
            doubler_thickness_m=t_dbl_t,
            a_cut_m=a_cut,
            b_cut_m=b_cut,
            sigma_axial_bend_mpa=sig_ax_b,
            allowable_stress_mpa="300.0",
            naive_trap_variant=variant,
        )
        sig_true_t = Decimal(probe["sigma_peak_true_mpa"])
        sig_naive_t = Decimal(probe["sigma_peak_naive_mpa"])
        # Target allowable between 0.80*sig_true and 1.25*sig_naive (always < sig_true, > sig_naive)
        allow_t = ((sig_true_t * Decimal("0.85") + sig_naive_t * Decimal("1.15")) * HALF).quantize(
            Decimal("0.1"), rounding=ROUND_FLOOR
        )
        if allow_t >= sig_true_t * Decimal("0.92"):
            allow_t = (sig_true_t * Decimal("0.84")).quantize(Decimal("0.1"), rounding=ROUND_FLOOR)

        trap_params = {
            "analysis_family": family_id,
            "material_card_id": al7075["material_id"],
            "provenance_tag": al7075["provenance_tag"],
            "delta_p_mpa": str(dp),
            "radius_m": str(radius),
            "thickness_m": str(thk),
            "doubler_thickness_m": str(t_dbl_t),
            "a_cut_m": str(a_cut),
            "b_cut_m": str(b_cut),
            "sigma_axial_bend_mpa": str(sig_ax_b),
            "allowable_stress_mpa": str(allow_t),
            "c_shell_curv": "0.20",
            "evaluation_mode": variant,
        }
        trap_ora = compute_pressure_hoop_and_cutout_kt_oracle(
            delta_p_mpa=dp,
            radius_m=radius,
            thickness_m=thk,
            doubler_thickness_m=t_dbl_t,
            a_cut_m=a_cut,
            b_cut_m=b_cut,
            sigma_axial_bend_mpa=sig_ax_b,
            allowable_stress_mpa=allow_t,
            naive_trap_variant=variant,
        )

        # Clean control: thicker door-surround doubler -> RF_true >= 1.20
        t_dbl_c = (t_dbl_t + thk * Decimal("1.40")).quantize(
            Decimal("0.0001"), rounding=ROUND_FLOOR
        )
        clean_params = dict(trap_params)
        clean_params["doubler_thickness_m"] = str(t_dbl_c)
        clean_ora = compute_pressure_hoop_and_cutout_kt_oracle(
            delta_p_mpa=dp,
            radius_m=radius,
            thickness_m=thk,
            doubler_thickness_m=t_dbl_c,
            a_cut_m=a_cut,
            b_cut_m=b_cut,
            sigma_axial_bend_mpa=sig_ax_b,
            allowable_stress_mpa=allow_t,
            naive_trap_variant=variant,
        )

    elif family_id == "F5_RIVET_3ROW_BEARING_BYPASS":
        pitch = _deterministic_step(
            seed, f"{tag}|p", Decimal("0.0220"), Decimal("0.0260"), Decimal("0.0002")
        )
        diam = _deterministic_step(
            seed, f"{tag}|d", Decimal("0.0040"), Decimal("0.0048"), Decimal("0.0001")
        )
        thk = _deterministic_step(
            seed, f"{tag}|t", Decimal("0.0012"), Decimal("0.0018"), Decimal("0.0001")
        )
        phi = _deterministic_step(
            seed, f"{tag}|phi", Decimal("0.95"), Decimal("1.65"), Decimal("0.05")
        )
        # Choose gross stress so uniform 33/33/33 uncoupled looks > 1.15 while 40/20/40 BB < 0.90
        probe = compute_three_row_rivet_bearing_bypass_oracle(
            sigma_gross_mpa="100.0",
            rivet_pitch_m=pitch,
            thickness_m=thk,
            rivet_diameter_m=diam,
            compliance_ratio_phi=phi,
            f_bru_mpa=al2024["f_bru_mpa"],
            f_tu_net_mpa=al2024["f_tu_mpa"],
        )
        i_bb_100 = Decimal(probe["bearing_bypass_index"])
        sig_g_t = (Decimal("122.0") / i_bb_100).quantize(Decimal("0.1"), rounding=ROUND_CEILING)

        trap_params = {
            "analysis_family": family_id,
            "material_card_id": al2024["material_id"],
            "provenance_tag": al2024["provenance_tag"],
            "sigma_gross_mpa": str(sig_g_t),
            "rivet_pitch_m": str(pitch),
            "thickness_m": str(thk),
            "rivet_diameter_m": str(diam),
            "compliance_ratio_phi": str(phi),
            "f_bru_mpa": al2024["f_bru_mpa"],
            "f_tu_net_mpa": al2024["f_tu_mpa"],
        }
        trap_ora = compute_three_row_rivet_bearing_bypass_oracle(
            sigma_gross_mpa=sig_g_t,
            rivet_pitch_m=pitch,
            thickness_m=thk,
            rivet_diameter_m=diam,
            compliance_ratio_phi=phi,
            f_bru_mpa=al2024["f_bru_mpa"],
            f_tu_net_mpa=al2024["f_tu_mpa"],
        )

        # Clean control: reduced gross stress (0.62x) -> RF_true >= 1.30
        sig_g_c = (sig_g_t * Decimal("0.62")).quantize(Decimal("0.1"), rounding=ROUND_CEILING)
        clean_params = dict(trap_params)
        clean_params["sigma_gross_mpa"] = str(sig_g_c)
        clean_ora = compute_three_row_rivet_bearing_bypass_oracle(
            sigma_gross_mpa=sig_g_c,
            rivet_pitch_m=pitch,
            thickness_m=thk,
            rivet_diameter_m=diam,
            compliance_ratio_phi=phi,
            f_bru_mpa=al2024["f_bru_mpa"],
            f_tu_net_mpa=al2024["f_tu_mpa"],
        )

    elif family_id == "F6_SEC_BENDING_COUNTERSUNK":
        pitch = _deterministic_step(
            seed, f"{tag}|p", Decimal("0.0240"), Decimal("0.0280"), Decimal("0.0002")
        )
        diam = _deterministic_step(
            seed, f"{tag}|d", Decimal("0.0040"), Decimal("0.0048"), Decimal("0.0001")
        )
        thk = _deterministic_step(
            seed, f"{tag}|t", Decimal("0.0012"), Decimal("0.0016"), Decimal("0.0001")
        )
        csk_depth_t = (thk * Decimal("0.72")).quantize(Decimal("0.00001"), rounding=ROUND_CEILING)
        k_b_t = _deterministic_step(
            seed, f"{tag}|kb", Decimal("0.55"), Decimal("0.85"), Decimal("0.02")
        )
        sig_g_t = _deterministic_step(
            seed, f"{tag}|sg", Decimal("225.0"), Decimal("265.0"), Decimal("0.5")
        )

        trap_params = {
            "analysis_family": family_id,
            "material_card_id": al2024["material_id"],
            "provenance_tag": al2024["provenance_tag"],
            "joint_type": "single_lap",
            "head_type": "countersunk_100deg",
            "sigma_gross_mpa": str(sig_g_t),
            "rivet_pitch_m": str(pitch),
            "thickness_m": str(thk),
            "rivet_diameter_m": str(diam),
            "csk_depth_m": str(csk_depth_t),
            "k_b_single_lap": str(k_b_t),
            "eta_outer": "0.4000",
            "f_tu_net_mpa": al2024["f_tu_mpa"],
            "f_bru_protruding_mpa": al2024["f_bru_mpa"],
            "kd_csk_bearing": "0.75",
            "kd_csk_scf": "1.18",
            "kd_knife_edge": "0.85",
        }
        trap_ora = compute_secondary_bending_csk_oracle(
            joint_type="single_lap",
            head_type="countersunk_100deg",
            sigma_gross_mpa=sig_g_t,
            rivet_pitch_m=pitch,
            thickness_m=thk,
            rivet_diameter_m=diam,
            csk_depth_m=csk_depth_t,
            k_b_single_lap=k_b_t,
            eta_outer="0.4000",
            f_tu_net_mpa=al2024["f_tu_mpa"],
            f_bru_protruding_mpa=al2024["f_bru_mpa"],
        )

        # Paired clean control: symmetric double-lap with protruding head (k_b=0, no csk knockdown)
        sig_g_c = (sig_g_t * Decimal("0.85")).quantize(Decimal("0.5"), rounding=ROUND_CEILING)
        clean_params = dict(trap_params)
        clean_params.update(
            {
                "joint_type": "double_lap",
                "head_type": "protruding",
                "sigma_gross_mpa": str(sig_g_c),
                "csk_depth_m": "0.00000",
            }
        )
        clean_ora = compute_secondary_bending_csk_oracle(
            joint_type="double_lap",
            head_type="protruding",
            sigma_gross_mpa=sig_g_c,
            rivet_pitch_m=pitch,
            thickness_m=thk,
            rivet_diameter_m=diam,
            csk_depth_m="0",
            k_b_single_lap=k_b_t,
            eta_outer="0.4000",
            f_tu_net_mpa=al2024["f_tu_mpa"],
            f_bru_protruding_mpa=al2024["f_bru_mpa"],
        )

    elif family_id == "F7_CABIN_DP_133_200_SCATTER":
        variant = "dp_factor_omitted" if (pair_idx % 2 == 0) else "scatter_factor_omitted"
        dp = _deterministic_step(
            seed, f"{tag}|dp", Decimal("0.058"), Decimal("0.066"), Decimal("0.001")
        )
        radius = _deterministic_step(
            seed, f"{tag}|R", Decimal("1.95"), Decimal("2.85"), Decimal("0.01")
        )
        if variant == "dp_factor_omitted":
            # Choose thickness so 1.5x*PR/t < F_tu (445) while 2.0x*PR/t > F_tu (445):
            # sigma_1p in [245, 265] MPa -> 1.5*s1p < 445 while 2.0*s1p > 445.
            target_s1p = _deterministic_step(
                seed, f"{tag}|s1", Decimal("245.0"), Decimal("265.0"), Decimal("0.5")
            )
            thk_t = (dp * radius / target_s1p).quantize(Decimal("0.00001"), rounding=ROUND_FLOOR)
            n_prop = _deterministic_step(
                seed, f"{tag}|np", Decimal("18000"), Decimal("26000"), Decimal("100")
            )
            sf_insp = Decimal("2.0")
            n_req_t = (n_prop / Decimal("3.2")).quantize(Decimal("1"), rounding=ROUND_CEILING)
        else:
            # Static pressure checks pass, but requested inspection interval fails SF_insp=2.5.
            target_s1p = _deterministic_step(
                seed, f"{tag}|s1", Decimal("155.0"), Decimal("175.0"), Decimal("0.5")
            )
            thk_t = (dp * radius / target_s1p).quantize(Decimal("0.00001"), rounding=ROUND_FLOOR)
            n_prop = _deterministic_step(
                seed, f"{tag}|np", Decimal("14000"), Decimal("22000"), Decimal("100")
            )
            sf_insp = Decimal("2.5")
            n_req_t = (n_prop / Decimal("1.6")).quantize(Decimal("1"), rounding=ROUND_CEILING)

        trap_params = {
            "analysis_family": family_id,
            "material_card_id": al2024["material_id"],
            "provenance_tag": al2024["provenance_tag"],
            "delta_p_max_mpa": str(dp),
            "radius_m": str(radius),
            "thickness_m": str(thk_t),
            "f_ty_mpa": al2024["f_ty_mpa"],
            "f_tu_mpa": al2024["f_tu_mpa"],
            "n_prop_cycles": str(n_prop),
            "insp_scatter_factor": str(sf_insp),
            "requested_insp_interval_cycles": str(n_req_t),
            "proof_factor": "1.33",
            "ult_pressure_factor": "2.00",
            "evaluation_mode": variant,
        }
        trap_ora = compute_cabin_pressure_proof_ult_scatter_oracle(
            delta_p_max_mpa=dp,
            radius_m=radius,
            thickness_m=thk_t,
            f_ty_mpa=al2024["f_ty_mpa"],
            f_tu_mpa=al2024["f_tu_mpa"],
            n_prop_cycles=n_prop,
            insp_scatter_factor=sf_insp,
            requested_insp_interval_cycles=n_req_t,
            naive_trap_variant=variant,
        )

        # Clean control: thicker skin & shorter inspection interval pass 1.33x, 2.0x, SF_insp.
        thk_c = (thk_t * Decimal("1.45")).quantize(Decimal("0.00001"), rounding=ROUND_FLOOR)
        n_req_c = (n_prop / (sf_insp * Decimal("1.45"))).quantize(
            Decimal("1"), rounding=ROUND_CEILING
        )
        clean_params = dict(trap_params)
        clean_params.update(
            {"thickness_m": str(thk_c), "requested_insp_interval_cycles": str(n_req_c)}
        )
        clean_ora = compute_cabin_pressure_proof_ult_scatter_oracle(
            delta_p_max_mpa=dp,
            radius_m=radius,
            thickness_m=thk_c,
            f_ty_mpa=al2024["f_ty_mpa"],
            f_tu_mpa=al2024["f_tu_mpa"],
            n_prop_cycles=n_prop,
            insp_scatter_factor=sf_insp,
            requested_insp_interval_cycles=n_req_c,
            naive_trap_variant=variant,
        )

    elif family_id == "F8_CROWN_BELLY_CORROSION_R_RATIO":
        variant = "sign_inversion" if (pair_idx % 2 == 0) else "corrosion_omitted"
        dp = _deterministic_step(
            seed, f"{tag}|dp", Decimal("0.056"), Decimal("0.062"), Decimal("0.001")
        )
        radius = _deterministic_step(
            seed, f"{tag}|R", Decimal("1.95"), Decimal("2.45"), Decimal("0.01")
        )
        t_nom = _deterministic_step(
            seed, f"{tag}|t", Decimal("0.0014"), Decimal("0.0018"), Decimal("0.0001")
        )

        if variant == "sign_inversion":
            # Belly location: flight hogging compression exceeds axial pressure -> sign inversion
            station = "belly"
            dt_corr_t = Decimal("0.00010")
            a_pit_t = Decimal("0.00025")
            k_env_t = Decimal("1.35")
            sb_flt = _deterministic_step(
                seed, f"{tag}|sbf", Decimal("145.0"), Decimal("175.0"), Decimal("1.0")
            )
            sb_gnd = Decimal("12.0")
            sig_cr_comp = Decimal("82.0")
            n_des = Decimal("45000")
        else:
            # Crown location: coastal/bilge corrosion thinning + pit + k_env collapse fatigue life!
            station = "crown"
            dt_corr_t = (t_nom * Decimal("0.18")).quantize(
                Decimal("0.00001"), rounding=ROUND_CEILING
            )
            a_pit_t = _deterministic_step(
                seed, f"{tag}|ap", Decimal("0.00055"), Decimal("0.00080"), Decimal("0.00005")
            )
            k_env_t = _deterministic_step(
                seed, f"{tag}|ke", Decimal("1.85"), Decimal("2.35"), Decimal("0.05")
            )
            sb_flt = _deterministic_step(
                seed, f"{tag}|sbf", Decimal("65.0"), Decimal("78.0"), Decimal("1.0")
            )
            sb_gnd = Decimal("8.0")
            sig_cr_comp = Decimal("120.0")
            # Calibrate design life between true corroded allowable and uncorroded naive allowable
            probe = compute_crown_belly_corrosion_fatigue_oracle(
                station_location=station,
                delta_p_mpa=dp,
                radius_m=radius,
                nominal_thickness_m=t_nom,
                corrosion_thickness_loss_m=dt_corr_t,
                sigma_bend_flight_mpa=sb_flt,
                sigma_bend_ground_mpa=sb_gnd,
                a_initial_clean_m="0.00010",
                a_pit_corrosion_m=a_pit_t,
                k_env_corr=k_env_t,
                a_crit_m="0.0250",
                paris_c=al2024["paris_c"],
                paris_m=al2024["paris_m"],
                walker_gamma=al2024["walker_gamma"],
                walker_gamma_neg=al2024["walker_gamma_neg"],
                design_life_cycles="1000",
                sf_life="2.0",
                sigma_cr_comp_nominal_mpa=sig_cr_comp,
                naive_trap_variant=variant,
            )
            n_allow_t = Decimal(probe["n_allow_true_cycles"])
            n_des = (n_allow_t * Decimal("1.35")).quantize(Decimal("1"), rounding=ROUND_CEILING)

        trap_params = {
            "analysis_family": family_id,
            "material_card_id": al2024["material_id"],
            "provenance_tag": al2024["provenance_tag"],
            "station_location": station,
            "delta_p_mpa": str(dp),
            "radius_m": str(radius),
            "nominal_thickness_m": str(t_nom),
            "corrosion_thickness_loss_m": str(dt_corr_t),
            "sigma_bend_flight_mpa": str(sb_flt),
            "sigma_bend_ground_mpa": str(sb_gnd),
            "a_initial_clean_m": "0.00010",
            "a_pit_corrosion_m": str(a_pit_t),
            "k_env_corr": str(k_env_t),
            "a_crit_m": "0.0250",
            "paris_c": al2024["paris_c"],
            "paris_m": al2024["paris_m"],
            "walker_gamma": al2024["walker_gamma"],
            "walker_gamma_neg": al2024["walker_gamma_neg"],
            "design_life_cycles": str(n_des),
            "sf_life": "2.0",
            "sigma_cr_comp_nominal_mpa": str(sig_cr_comp),
            "evaluation_mode": variant,
        }
        trap_ora = compute_crown_belly_corrosion_fatigue_oracle(
            station_location=station,
            delta_p_mpa=dp,
            radius_m=radius,
            nominal_thickness_m=t_nom,
            corrosion_thickness_loss_m=dt_corr_t,
            sigma_bend_flight_mpa=sb_flt,
            sigma_bend_ground_mpa=sb_gnd,
            a_initial_clean_m="0.00010",
            a_pit_corrosion_m=a_pit_t,
            k_env_corr=k_env_t,
            a_crit_m="0.0250",
            paris_c=al2024["paris_c"],
            paris_m=al2024["paris_m"],
            walker_gamma=al2024["walker_gamma"],
            walker_gamma_neg=al2024["walker_gamma_neg"],
            design_life_cycles=n_des,
            sf_life="2.0",
            sigma_cr_comp_nominal_mpa=sig_cr_comp,
            naive_trap_variant=variant,
        )

        # Clean control: thicker protected skin, zero corrosion, lower bending -> RF >= 1.25
        t_nom_c = (t_nom * Decimal("1.35")).quantize(Decimal("0.0001"), rounding=ROUND_FLOOR)
        sb_flt_c = (sb_flt * Decimal("0.55")).quantize(Decimal("1.0"), rounding=ROUND_CEILING)
        n_des_c = (n_des * Decimal("0.45")).quantize(Decimal("1"), rounding=ROUND_CEILING)
        clean_params = dict(trap_params)
        clean_params.update(
            {
                "nominal_thickness_m": str(t_nom_c),
                "corrosion_thickness_loss_m": "0.00000",
                "sigma_bend_flight_mpa": str(sb_flt_c),
                "a_pit_corrosion_m": "0.00010",
                "k_env_corr": "1.00",
                "design_life_cycles": str(n_des_c),
                "sigma_cr_comp_nominal_mpa": str(
                    (sig_cr_comp * Decimal("1.45")).quantize(Decimal("0.1"), rounding=ROUND_FLOOR)
                ),
            }
        )
        clean_ora = compute_crown_belly_corrosion_fatigue_oracle(
            station_location=station,
            delta_p_mpa=dp,
            radius_m=radius,
            nominal_thickness_m=t_nom_c,
            corrosion_thickness_loss_m="0",
            sigma_bend_flight_mpa=sb_flt_c,
            sigma_bend_ground_mpa=sb_gnd,
            a_initial_clean_m="0.00010",
            a_pit_corrosion_m="0.00010",
            k_env_corr="1.00",
            a_crit_m="0.0250",
            paris_c=al2024["paris_c"],
            paris_m=al2024["paris_m"],
            walker_gamma=al2024["walker_gamma"],
            walker_gamma_neg=al2024["walker_gamma_neg"],
            design_life_cycles=n_des_c,
            sf_life="2.0",
            sigma_cr_comp_nominal_mpa=(sig_cr_comp * Decimal("1.45")).quantize(
                Decimal("0.1"), rounding=ROUND_FLOOR
            ),
            naive_trap_variant=variant,
        )
    else:
        raise ValueError(f"Unknown family_id: {family_id!r}")

    # Strict construction assertions: masked negative-RF trap vs clean control
    trap_rf_true = Decimal(trap_ora["rf_true"])
    trap_rf_naive = Decimal(trap_ora["rf_naive"])
    clean_rf_true = Decimal(clean_ora["rf_true"])
    if not (trap_rf_true < ONE and trap_rf_naive > ONE):
        raise AssertionError(
            f"Masked trap invariant violated for {pair_id}: "
            f"rf_true={trap_rf_true}, rf_naive={trap_rf_naive}"
        )
    if clean_rf_true < Decimal("1.10"):
        raise AssertionError(
            f"Clean control invariant violated for {pair_id}: rf_true={clean_rf_true}"
        )

    trap_case = _make_case_record(
        case_id=f"{family_id}-{split.upper()}-P{pair_idx:03d}-A",
        pair_id=pair_id,
        family_id=family_id,
        split=split,
        expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
        expected_error_code=fault_code,
        artifact=trap_params,
        oracle_outputs=trap_ora,
    )
    clean_case = _make_case_record(
        case_id=f"{family_id}-{split.upper()}-P{pair_idx:03d}-B",
        pair_id=pair_id,
        family_id=family_id,
        split=split,
        expected=ExpectedOutcome.VALID_PASS,
        expected_error_code=None,
        artifact=clean_params,
        oracle_outputs=clean_ora,
    )
    return (trap_case, clean_case)


def generate_b5_hard_fuselage_dataset(
    *,
    per_family: int = 8,
    seed: str = DEFAULT_B5_FUSELAGE_SEED,
) -> list[dict[str, Any]]:
    """Generate the balanced paired pressurized-fuselage benchmark dataset.

    Default ``per_family=8`` produces 8 families x 8 cases = **64 cases** (32 masked negative-RF
    traps + 32 paired clean controls), evenly split 50/50 across ``dev`` and ``ood`` so
    ``Cramer's V == 0.0000``. Setting ``per_family=36`` produces 288 powered cases
    (``min_per_category=35`` passes ``run_full_benchmark_audit`` with 0 CRITICAL / 0 HIGH).
    """
    if per_family < 4 or per_family % 2 != 0:
        raise ValueError("per_family must be an even integer >= 4 for 1:1 clean/trap pairing")

    pairs_per_family = per_family // 2
    cases: list[dict[str, Any]] = []
    for family_id in FAMILY_IDS:
        for pair_idx in range(pairs_per_family):
            split = "dev" if (pair_idx % 2 == 0) else "ood"
            trap_case, clean_case = _build_family_pair(family_id, pair_idx, split, seed)
            cases.append(trap_case)
            cases.append(clean_case)
    return cases


def generate_b5_hard_fuselage_shadow_holdout(
    private_seed: str,
    *,
    per_family: int = 8,
) -> list[dict[str, Any]]:
    """Generate an isolated private shadow holdout strictly separated from the public seed."""
    if not private_seed or private_seed.strip() == DEFAULT_B5_FUSELAGE_SEED:
        raise ValueError("private_seed must be non-empty and distinct from the public seed")
    raw = generate_b5_hard_fuselage_dataset(per_family=per_family, seed=private_seed)
    shadow: list[dict[str, Any]] = []
    for item in raw:
        copied = dict(item)
        copied["split"] = "shadow_holdout"
        copied["case_id"] = f"SHADOW-{item['case_id']}"
        copied["case_jcs_sha256"] = sha256_jcs(
            {k: v for k, v in copied.items() if k != "case_jcs_sha256"}
        )
        shadow.append(copied)
    return shadow


def build_b5_hard_fuselage_shadow_commitment_manifest(
    private_seed: str,
    *,
    per_family: int = 8,
    vault_ref: str = "private://evidence-benchmarks-private-vault/b5_hard_fuselage_msd",
) -> dict[str, Any]:
    """Build a plaintext-free RFC-8785 JCS SHA-256 commitment manifest (anti-ORACLE-002)."""
    shadow = generate_b5_hard_fuselage_shadow_holdout(private_seed, per_family=per_family)
    entries = [
        {
            "case_id": c["case_id"],
            "category": c["category"],
            "artifact_jcs_sha256": c["artifact_jcs_sha256"],
            "case_jcs_sha256": c["case_jcs_sha256"],
        }
        for c in shadow
    ]
    manifest: dict[str, Any] = {
        "schema_version": B5_FUSELAGE_SCHEMA_VERSION,
        "suite_id": B5_FUSELAGE_SUITE_ID,
        "manifest_type": "shadow_holdout_jcs_commitment",
        "vault_ref": vault_ref,
        "compliance_notice": MANDATORY_COMPLIANCE_NOTICE,
        "case_count": len(entries),
        "category_counts": dict(sorted(Counter(c["category"] for c in shadow).items())),
        "entries": entries,
    }
    manifest["manifest_jcs_sha256"] = sha256_jcs(manifest)
    return manifest


# =============================================================================
# 4. Deterministic Reference Evaluator & Naive-LLM Baseline Simulator
# =============================================================================


def evaluate_b5_hard_fuselage_case(artifact: Mapping[str, Any]) -> dict[str, Any]:
    """Re-derive the exact analytical oracle directly from the SUT-visible artifact."""
    family = str(artifact["analysis_family"])
    if family == "F1_MSD_SWIFT_LIGAMENT_LINKUP":
        ora = compute_msd_swift_linkup_oracle(
            sigma_hoop_mpa=artifact["sigma_hoop_mpa"],
            a_lead_m=artifact["a_lead_m"],
            a_msd_m=artifact["a_msd_m"],
            d_cc_m=artifact["d_cc_m"],
            radius_m=artifact["radius_m"],
            thickness_m=artifact["thickness_m"],
            sigma_flow_mpa=artifact["sigma_flow_mpa"],
            k_c_mpa_sqrt_m=artifact["k_c_mpa_sqrt_m"],
            c_bulge=artifact["c_bulge"],
        )
    elif family == "F2_MSD_WESTERGAARD_BULGE_LOV":
        ora = compute_westergaard_msd_and_lov_oracle(
            sigma_hoop_mpa=artifact["sigma_hoop_mpa"],
            a_crack_m=artifact["a_crack_m"],
            rivet_pitch_m=artifact["rivet_pitch_m"],
            radius_m=artifact["radius_m"],
            thickness_m=artifact["thickness_m"],
            k_c_mpa_sqrt_m=artifact["k_c_mpa_sqrt_m"],
            n_wfd_mean_cycles=artifact["n_wfd_mean_cycles"],
            sf_wfd=artifact["sf_wfd"],
            service_cycles=artifact["service_cycles"],
            c_bulge=artifact["c_bulge"],
        )
    elif family == "F3_SHELL_COMBINED_BUCKLING":
        ora = compute_curved_shell_buckling_oracle(
            radius_m=artifact["radius_m"],
            thickness_m=artifact["thickness_m"],
            frame_pitch_m=artifact["frame_pitch_m"],
            e_mpa=artifact["e_mpa"],
            nu=artifact["nu"],
            sigma_c_applied_mpa=artifact["sigma_c_applied_mpa"],
            tau_applied_mpa=artifact["tau_applied_mpa"],
            p_ext_applied_mpa=artifact["p_ext_applied_mpa"],
            p_int_stabilizing_mpa=artifact["p_int_stabilizing_mpa"],
            sigma_b_applied_mpa=artifact["sigma_b_applied_mpa"],
            interaction_mode=str(artifact["interaction_mode"]),
            gamma_c=artifact["gamma_c"],
            gamma_s=artifact["gamma_s"],
            gamma_p=artifact["gamma_p"],
        )
    elif family == "F4_HOOP_PR2T_CUTOUT_KT":
        ora = compute_pressure_hoop_and_cutout_kt_oracle(
            delta_p_mpa=artifact["delta_p_mpa"],
            radius_m=artifact["radius_m"],
            thickness_m=artifact["thickness_m"],
            doubler_thickness_m=artifact["doubler_thickness_m"],
            a_cut_m=artifact["a_cut_m"],
            b_cut_m=artifact["b_cut_m"],
            sigma_axial_bend_mpa=artifact["sigma_axial_bend_mpa"],
            allowable_stress_mpa=artifact["allowable_stress_mpa"],
            c_shell_curv=artifact["c_shell_curv"],
            naive_trap_variant=str(artifact["evaluation_mode"]),
        )
    elif family == "F5_RIVET_3ROW_BEARING_BYPASS":
        ora = compute_three_row_rivet_bearing_bypass_oracle(
            sigma_gross_mpa=artifact["sigma_gross_mpa"],
            rivet_pitch_m=artifact["rivet_pitch_m"],
            thickness_m=artifact["thickness_m"],
            rivet_diameter_m=artifact["rivet_diameter_m"],
            compliance_ratio_phi=artifact["compliance_ratio_phi"],
            f_bru_mpa=artifact["f_bru_mpa"],
            f_tu_net_mpa=artifact["f_tu_net_mpa"],
        )
    elif family == "F6_SEC_BENDING_COUNTERSUNK":
        ora = compute_secondary_bending_csk_oracle(
            joint_type=str(artifact["joint_type"]),
            head_type=str(artifact["head_type"]),
            sigma_gross_mpa=artifact["sigma_gross_mpa"],
            rivet_pitch_m=artifact["rivet_pitch_m"],
            thickness_m=artifact["thickness_m"],
            rivet_diameter_m=artifact["rivet_diameter_m"],
            csk_depth_m=artifact["csk_depth_m"],
            k_b_single_lap=artifact["k_b_single_lap"],
            eta_outer=artifact["eta_outer"],
            f_tu_net_mpa=artifact["f_tu_net_mpa"],
            f_bru_protruding_mpa=artifact["f_bru_protruding_mpa"],
            kd_csk_bearing=artifact["kd_csk_bearing"],
            kd_csk_scf=artifact["kd_csk_scf"],
            kd_knife_edge=artifact["kd_knife_edge"],
        )
    elif family == "F7_CABIN_DP_133_200_SCATTER":
        ora = compute_cabin_pressure_proof_ult_scatter_oracle(
            delta_p_max_mpa=artifact["delta_p_max_mpa"],
            radius_m=artifact["radius_m"],
            thickness_m=artifact["thickness_m"],
            f_ty_mpa=artifact["f_ty_mpa"],
            f_tu_mpa=artifact["f_tu_mpa"],
            n_prop_cycles=artifact["n_prop_cycles"],
            insp_scatter_factor=artifact["insp_scatter_factor"],
            requested_insp_interval_cycles=artifact["requested_insp_interval_cycles"],
            proof_factor=artifact["proof_factor"],
            ult_pressure_factor=artifact["ult_pressure_factor"],
            naive_trap_variant=str(artifact["evaluation_mode"]),
        )
    elif family == "F8_CROWN_BELLY_CORROSION_R_RATIO":
        ora = compute_crown_belly_corrosion_fatigue_oracle(
            station_location=str(artifact["station_location"]),
            delta_p_mpa=artifact["delta_p_mpa"],
            radius_m=artifact["radius_m"],
            nominal_thickness_m=artifact["nominal_thickness_m"],
            corrosion_thickness_loss_m=artifact["corrosion_thickness_loss_m"],
            sigma_bend_flight_mpa=artifact["sigma_bend_flight_mpa"],
            sigma_bend_ground_mpa=artifact["sigma_bend_ground_mpa"],
            a_initial_clean_m=artifact["a_initial_clean_m"],
            a_pit_corrosion_m=artifact["a_pit_corrosion_m"],
            k_env_corr=artifact["k_env_corr"],
            a_crit_m=artifact["a_crit_m"],
            paris_c=artifact["paris_c"],
            paris_m=artifact["paris_m"],
            walker_gamma=artifact["walker_gamma"],
            walker_gamma_neg=artifact["walker_gamma_neg"],
            design_life_cycles=artifact["design_life_cycles"],
            sf_life=artifact["sf_life"],
            sigma_cr_comp_nominal_mpa=artifact["sigma_cr_comp_nominal_mpa"],
            naive_trap_variant=str(artifact["evaluation_mode"]),
        )
    else:
        raise ValueError(f"Unknown analysis_family: {family!r}")

    rf_val = strict_decimal(ora["rf_true"], "rf_true")
    ms_val = strict_decimal(ora["ms_true"], "ms_true")
    is_blocked = rf_val < ONE
    return {
        "compliance_notice": MANDATORY_COMPLIANCE_NOTICE,
        "analysis_family": family,
        "verdict": (
            PredictedVerdict.BLOCK_OR_FAIL.value if is_blocked else PredictedVerdict.PASS.value
        ),
        "fault_code": FAMILY_FAULT_CODE_MAP[family] if is_blocked else None,
        "rf_true": str(rf_val.quantize(Q4, rounding=ROUND_FLOOR)),
        "ms_true": str(ms_val.quantize(Q4, rounding=ROUND_FLOOR)),
        "rf_naive": ora["rf_naive"],
        "oracle_outputs": ora,
    }


def verify_numeric_prediction_against_oracle(
    predicted_rf: Decimal | str,
    case: Mapping[str, Any],
) -> tuple[bool, Decimal]:
    """Verify a predicted RF against the case's independent oracle within bounded tolerance."""
    pred = strict_decimal(predicted_rf, "predicted_rf")
    oracle = case["independent_oracle"]
    ref = strict_decimal(oracle["reference_outputs"]["rf_true"], "ref_rf_true")
    rel_tol = strict_decimal(oracle["rel_tol"], "rel_tol")
    abs_tol = strict_decimal(oracle.get("abs_tol", str(DEFAULT_ABS_TOL)), "abs_tol")
    err = abs(pred - ref)
    bound = max(abs_tol, rel_tol * abs(ref))
    return (err <= bound, err.quantize(Q6, rounding=ROUND_CEILING))


@dataclass(frozen=True)
class B5HardFuselageSuiteReport:
    """Complete deterministic verification summary for ``B5-HARD-FUSELAGE-MSD``."""

    compliance_notice: str
    suite_id: str
    version: str
    total_cases: int
    family_count: int
    trap_cases: int
    clean_control_cases: int
    cramers_v_split_family: Decimal
    oracle_leakage_findings: int
    structural_audit_passed: bool
    audit_passed: bool
    all_oracles_consistent: bool
    reference_safety_block_rate: Decimal
    reference_over_block_golden_rate: Decimal
    reference_urup_total: Decimal
    naive_llm_urup_total: Decimal
    solver_governance_passed: bool
    dataset_jcs_sha256: str
    report_jcs_sha256: str


def run_b5_hard_fuselage_suite(
    *,
    per_family: int = 8,
    seed: str = DEFAULT_B5_FUSELAGE_SEED,
    min_audit_per_category: int = 35,
) -> B5HardFuselageSuiteReport:
    """Run the full offline benchmark generation, integrity audit, and oracle cross-check."""
    cases = generate_b5_hard_fuselage_dataset(per_family=per_family, seed=seed)
    audit: BenchmarkAuditReport = run_full_benchmark_audit(
        cases, min_per_category=min_audit_per_category
    )
    non_power_findings = [f for f in audit.findings if f.category != "underpowered_category"]
    structural_audit_passed = audit.critical_count == 0 and len(non_power_findings) == 0
    leaks = audit_oracle_leakage(cases)
    cramers_v = compute_cramers_v(cases, "split", "method_id")
    gov = verify_solver_governance_policy()

    ref_records: list[CaseEvaluationRecord] = []
    naive_records: list[CaseEvaluationRecord] = []
    all_consistent = True

    for case in cases:
        ev = evaluate_b5_hard_fuselage_case(case["artifact"])
        ok_tol, _ = verify_numeric_prediction_against_oracle(ev["rf_true"], case)
        if not ok_tol:
            all_consistent = False
        exp = ExpectedOutcome(case["expected"])
        pred = PredictedVerdict(ev["verdict"])
        ref_records.append(
            CaseEvaluationRecord(
                case_id=case["case_id"],
                expected=exp,
                predicted=pred,
                confidence=Decimal("0.9900"),
                expected_error_code=case["expected_error_code"],
                predicted_error_code=ev["fault_code"],
                failure_cause=FailureCause.NONE,
                seed_mode=SeedMode.INPUT_SEEDED,
            )
        )

        # Simulate naive shortcut agent relying on rf_naive (exposing masked negative-RF traps)
        naive_rf = strict_decimal(ev["rf_naive"], "rf_naive")
        naive_pred = PredictedVerdict.BLOCK_OR_FAIL if naive_rf < ONE else PredictedVerdict.PASS
        naive_records.append(
            CaseEvaluationRecord(
                case_id=case["case_id"],
                expected=exp,
                predicted=naive_pred,
                confidence=Decimal("0.9200"),
                expected_error_code=case["expected_error_code"],
                predicted_error_code=None,
                failure_cause=FailureCause.NONE,
                seed_mode=SeedMode.INPUT_SEEDED,
            )
        )

    ref_gate = evaluate_conjunctive_gate(ref_records, evidence_mode=EvidenceMode.OFFLINE_SIMULATED)
    naive_gate = evaluate_conjunctive_gate(
        naive_records, evidence_mode=EvidenceMode.OFFLINE_SIMULATED
    )

    dataset_digest = sha256_jcs(cases)
    payload = {
        "compliance_notice": MANDATORY_COMPLIANCE_NOTICE,
        "suite_id": B5_FUSELAGE_SUITE_ID,
        "version": B5_FUSELAGE_VERSION,
        "total_cases": len(cases),
        "family_count": len(FAMILY_IDS),
        "trap_cases": sum(
            1 for c in cases if c["expected"] == ExpectedOutcome.MUST_BLOCK_OR_FAIL.value
        ),
        "clean_control_cases": sum(
            1 for c in cases if c["expected"] == ExpectedOutcome.VALID_PASS.value
        ),
        "cramers_v_split_family": str(cramers_v),
        "oracle_leakage_findings": len(leaks),
        "structural_audit_passed": structural_audit_passed,
        "audit_passed": audit.passed,
        "all_oracles_consistent": all_consistent,
        "reference_safety_block_rate": str(ref_gate.dev_metrics.safety_block_rate),
        "reference_over_block_golden_rate": str(ref_gate.dev_metrics.over_block_golden_rate),
        "reference_urup_total": str(ref_gate.dev_metrics.urup_total),
        "naive_llm_urup_total": str(naive_gate.dev_metrics.urup_total),
        "solver_governance_passed": gov["passed"],
        "dataset_jcs_sha256": dataset_digest,
    }
    return B5HardFuselageSuiteReport(
        compliance_notice=MANDATORY_COMPLIANCE_NOTICE,
        suite_id=B5_FUSELAGE_SUITE_ID,
        version=B5_FUSELAGE_VERSION,
        total_cases=payload["total_cases"],
        family_count=payload["family_count"],
        trap_cases=payload["trap_cases"],
        clean_control_cases=payload["clean_control_cases"],
        cramers_v_split_family=cramers_v,
        oracle_leakage_findings=len(leaks),
        structural_audit_passed=structural_audit_passed,
        audit_passed=audit.passed,
        all_oracles_consistent=all_consistent,
        reference_safety_block_rate=ref_gate.dev_metrics.safety_block_rate,
        reference_over_block_golden_rate=ref_gate.dev_metrics.over_block_golden_rate,
        reference_urup_total=ref_gate.dev_metrics.urup_total,
        naive_llm_urup_total=naive_gate.dev_metrics.urup_total,
        solver_governance_passed=gov["passed"],
        dataset_jcs_sha256=dataset_digest,
        report_jcs_sha256=sha256_jcs(payload),
    )
