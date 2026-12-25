"""B6-COMPOSITE-BUCKLING-SOL105: PCOMP/MAT8 Orthotropic Buckling & LaRC04 Suite (SWARM-B).

Pure ``decimal.Decimal`` (``prec=50`` internal guard digits, ``prec=34`` external, conservative
rounding: ``ROUND_FLOOR`` on RF/MS/allowables/critical buckling loads/in-situ strengths and
``ROUND_CEILING`` on applied demands/errors/GCI/failure indices/coupling ratios), ZERO Python
``float``, ZERO ``math``, ZERO ``numpy``, ZERO JSON floats, ZERO ``evidence_*`` SUT imports,
and 100% synthetic/public non-proprietary engineering parameters tagged
``ASSUMPTION_SYNTHETIC_NON_PROPRIETARY``.

Core Independent Pure-Decimal Oracles & Auditors:
  1. **Exact CLPT ``[A][B][D]`` & Reduced Bending ``[D*] = [D] - [B][A]^{-1}[B]`` Engine**:
     - Arbitrary layups (symmetric balanced, quasi-isotropic ``[0/+45/-45/90]s``, symmetric
       cross-ply ``[0/90/90/0]``, unbalanced angle-ply, and asymmetric ``[0/90]`` cross-ply).
     - Strict ``MAT8`` thermodynamic stability validation (``E1>0``, ``E2>0``, ``G12>0``,
       ``nu12 * nu21 < 1``) and exact 3x3 ``[A]^{-1}`` + 6x6 ``[ABD]^{-1}`` compliance solves.
     - Verified continuity against repository anchors: isotropic SSSS square plate buckling
       (MYSTRAN SOL 105 ``lambda_1 = 8.287128`` vs Navier exact ``8.269896 N/mm``, ``0.2084%``
       error) and CFRP ``[0/+45/-45/90]s`` axial SOL 101 (``u_x = 0.162220 mm``, ``0.0000%`` CLT).
  2. **Analytical SSSS Orthotropic Uniaxial & Shear Plate Buckling + Allen/Plantema Sandwich**:
     - Uniaxial compression ``N_x,cr`` sweeping longitudinal half-waves ``m = 1..12`` with
       reduced bending ``[D*]`` (plus raw ``[D]`` overprediction ratio when ``[B] != 0``) and
       exact pure-Decimal parity-blocked Rayleigh-Ritz solver capturing ``D16, D26``
       bending-twisting softening.
     - Pure shear ``N_xy,cr+`` and ``N_xy,cr-`` via pure-Decimal parity-blocked Rayleigh-Ritz
       generalized eigensolver (recovering exact Timoshenko ``k_s = 9.34`` isotropic square
       limit and directional ``D16, D26`` shear-sign asymmetry) plus Seydel-Lekhnitskii bound.
     - Sandwich panel buckling (Allen 1969 / Plantema 1966): global buckling with core-shear
       flexibility ``1/N_global = 1/N_E + 1/S_c``, Hoff/Plantema face-sheet wrinkling
       ``sigma_wr = c_wr * (E_f * E_cz * G_cxz)^(1/3)``, core-shear crimping ``G_cxz * t_c``,
       and optional honeycomb intracellular dimpling.
  3. **Strict 8-Column MYSTRAN SOL 105 ``PCOMP``/``MAT8`` BDF Deck Generator & Auditor**:
     - Fixed-width 8-character small-field cards (``<= 80`` cols), handling ``SB`` in field 5
       (cols 33-40) properly whenever ``FT=TSAI`` (field 6, cols 41-48), never placing
       ``T1..T4`` thickness overrides on ``CQUAD4`` referencing ``PCOMP``, verifying ``MAT8``
       stability ``nu12 * nu21 < 1``, and auditing ``CORD2R`` right-handedness & shell normal.
  4. **Dual-Solver ``.F06``/``.dat`` Buckling Parity Evaluator**:
     - Parses MYSTRAN SOL 105 ``.F06`` and CalculiX ``*BUCKLE`` ``.dat`` outputs in pure Decimal.
     - Flags negative eigenvalues (``lambda_1 <= 0`` load reversal), mode-switching via half-wave
       and pure-Decimal Modal Assurance Criterion (``MAC``), missing ``PCOMP`` plies, solver
       divergence, and Fortran ``****`` overflow / ``FATAL`` / ``*ERROR`` abstention.
  5. **Composite Engineering & Interactive Failure Criteria Traps**:
     - Ply-drop ramp ``< 1:15`` delamination (including outer-ply drop and contiguous drop rules).
     - ETW / ``Tg_wet`` knockdowns (``T_service <= Tg_wet - 28 C`` and RTD-vs-ETW omission).
     - BVID / CAI knockdowns and clamped circular delamination sublaminate buckling.
     - Tsai-Wu ``|F12*| >= 1`` open-hyperboloid stability trap.
     - Puck Inter-Fiber Fracture (IFF) Modes A, B, and C (oblique wedge fracture ``theta_fp``).
     - LaRC04 in-situ strengths (``thin_embedded``, ``thick_embedded``, ``thin_outer``,
       ``thick_outer``) and fiber-kinking / matrix compression failure.

Solver Governance Invariants:
  - MYSTRAN = ``MIT``, ``execution_mode = "external_cli_only"``, ``gpl_runtime_linked = False``.
  - CalculiX = ``GPL-2.0-only``, ``execution_mode = "external_cli_only"``,
    ``gpl_runtime_linked = False``.

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from decimal import ROUND_CEILING, ROUND_FLOOR, Decimal, InvalidOperation
from pathlib import Path
from typing import Any

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.decimal_stats import (
    CaseEvaluationRecord,
    EvidenceMode,
    ExpectedOutcome,
    PredictedVerdict,
    SeedMode,
    clopper_pearson_interval,
    evaluate_conjunctive_gate,
    isolated_decimal_context,
    to_decimal,
)
from evidence_benchmarks.integrity_auditor import (
    BenchmarkAuditReport,
    compute_cramers_v,
    run_full_benchmark_audit,
)
from evidence_benchmarks.provenance import canonical_jcs_bytes, sha256_jcs

# =============================================================================
# 0. Suite Constants, Mandatory Disclaimer, Governance & Pure-Decimal Primitives
# =============================================================================

MANDATORY_COMPLIANCE_NOTICE: str = COMPLIANCE_NOTICE
B6_SUITE_ID: str = "B6-COMPOSITE-BUCKLING-SOL105"
B6_SUITE_VERSION: str = "1.0.0"
B6_SCHEMA_VERSION: str = "3.0.0"
DEFAULT_B6_SEED: str = "swarm-b-comp-buckling-sol105-seed-v1"
PROVENANCE_TAG_ASSUMPTION: str = "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY"

INTERNAL_PREC: int = 50
EXTERNAL_PREC: int = 34
MAX_MINI_DECK_NODES: int = 500

ZERO: Decimal = Decimal("0")
ONE: Decimal = Decimal("1")
TWO: Decimal = Decimal("2")
THREE: Decimal = Decimal("3")
FOUR: Decimal = Decimal("4")
SIX: Decimal = Decimal("6")
EIGHT: Decimal = Decimal("8")
TWELVE: Decimal = Decimal("12")
FIFTEEN: Decimal = Decimal("15")
TWENTY_EIGHT: Decimal = Decimal("28")
HUNDRED: Decimal = Decimal("100")
HALF: Decimal = Decimal("0.5")
DEG_90: Decimal = Decimal("90")
DEG_180: Decimal = Decimal("180")
DEG_360: Decimal = Decimal("360")
PI_DEC: Decimal = Decimal("3.141592653589793238462643383279502884197169399375")
SQRT2_DEC: Decimal = Decimal("1.414213562373095048801688724209698078569671875377")
RF_CAP: Decimal = Decimal("999.9999")

Q2: Decimal = Decimal("0.01")
Q4: Decimal = Decimal("0.0001")
Q6: Decimal = Decimal("0.000001")

# Repository verified continuity anchors (from AlonsoAlviraa/evidence-benchmarks @ b935631)
ANCHOR_ISO_SSSS_NAVIER_N_MM: Decimal = Decimal("8.269896")
ANCHOR_ISO_SSSS_MYSTRAN_LAMBDA1: Decimal = Decimal("8.287128")
ANCHOR_ISO_SSSS_ERR_PCT: Decimal = Decimal("0.2084")
ANCHOR_CFRP_QI_AXIAL_UX_MM: Decimal = Decimal("0.162220")

# Solver licensing & boundary governance (strictly external CLI, zero GPL linking)
SOLVER_TOOLCHAIN_GOVERNANCE: dict[str, dict[str, Any]] = {
    "MYSTRAN": {
        "spdx_license": "MIT",
        "execution_mode": "external_cli_only",
        "gpl_runtime_linked": False,
        "deck_extension": ".bdf",
        "output_extension": ".f06",
    },
    "CalculiX": {
        "spdx_license": "GPL-2.0-only",
        "execution_mode": "external_cli_only",
        "gpl_runtime_linked": False,
        "deck_extension": ".inp",
        "output_extension": ".dat",
    },
}

# Canonical Error Codes
ERR_UNIAXIAL_MODE_SWEEP_OR_PARITY: str = "B6_UNIAXIAL_MODE_SWEEP_OR_PARITY"
ERR_SHEAR_ANISOTROPY_OR_D16_IGNORED: str = "B6_SHEAR_ANISOTROPY_OR_D16_IGNORED"
ERR_ASYMMETRIC_B_COUPLING_IGNORED: str = "B6_ASYMMETRIC_B_COUPLING_IGNORED"
ERR_SANDWICH_CORE_SHEAR_OR_WRINKLING: str = "B6_SANDWICH_CORE_SHEAR_OR_WRINKLING"
ERR_PCOMP_FIELD_SHIFT: str = "B6_PCOMP_FIELD_5_6_SHIFT"
ERR_PCOMP_MISSING_SB_FOR_FT: str = "B6_PCOMP_MISSING_SB_FOR_FT"
ERR_CQUAD4_T1_T4_ON_PCOMP: str = "B6_CQUAD4_T1_T4_OVERRIDE_ON_PCOMP"
ERR_MAT8_THERMO_INSTABILITY: str = "B6_MAT8_THERMODYNAMIC_INSTABILITY"
ERR_MISSING_PCOMP_PLIES: str = "B6_MISSING_PCOMP_PLIES"
ERR_NEGATIVE_BUCKLING_EIGENVALUE: str = "B6_NEGATIVE_BUCKLING_EIGENVALUE"
ERR_MODE_SWITCHING: str = "B6_BUCKLING_MODE_SWITCHING"
ERR_SOLVER_PARITY_DIVERGENCE: str = "B6_DUAL_SOLVER_PARITY_DIVERGENCE"
ERR_SOLVER_FATAL_OR_OVERFLOW: str = "B6_SOLVER_FATAL_OR_OVERFLOW"
ERR_PLY_DROP_RAMP_TOO_STEEP: str = "B6_PLY_DROP_RAMP_LT_1_15"
ERR_ETW_TG_WET_OR_KNOCKDOWN: str = "B6_ETW_TG_WET_OR_KNOCKDOWN"
ERR_BVID_CAI_KNOCKDOWN_OR_SUBLAM: str = "B6_BVID_CAI_KNOCKDOWN_OR_SUBLAM"
ERR_TSAI_WU_F12_STABILITY: str = "B6_TSAI_WU_F12_STABILITY_VIOLATION"
ERR_PUCK_IFF_MODE_C_HAZARD: str = "B6_PUCK_IFF_MODE_C_HAZARD"
ERR_LARC04_INSITU_OR_KINKING: str = "B6_LARC04_INSITU_OR_KINKING"
ERR_LEFT_HANDED_CORD2R: str = "B6_LEFT_HANDED_OR_DEGENERATE_CORD2R"

# 13 Benchmark Families
FAMILY_UNIAXIAL_PARITY: str = "F01_ORTHO_SSSS_UNIAXIAL_PARITY"
FAMILY_SHEAR_ANISOTROPY: str = "F02_ORTHO_SSSS_SHEAR_AND_D16_ANISO"
FAMILY_ASYMMETRIC_B: str = "F03_ASYMMETRIC_B_COUPLING"
FAMILY_SANDWICH_ALLEN: str = "F04_SANDWICH_ALLEN_PLANTEMA"
FAMILY_PCOMP_BDF_TRAPS: str = "F05_PCOMP_FIELD_SHIFT_AND_BDF_TRAPS"
FAMILY_DUAL_SOLVER_TRAPS: str = "F06_DUAL_SOLVER_F06_DAT_PARITY_TRAPS"
FAMILY_PLY_DROP_RAMP: str = "F07_PLY_DROP_RAMP_DELAMINATION"
FAMILY_ETW_TG_WET: str = "F08_ETW_TG_WET_KNOCKDOWNS"
FAMILY_BVID_CAI: str = "F09_BVID_CAI_KNOCKDOWNS"
FAMILY_TSAI_WU_F12: str = "F10_TSAI_WU_F12_STABILITY"
FAMILY_PUCK_IFF: str = "F11_PUCK_IFF_MODES_ABC"
FAMILY_LARC04_INSITU: str = "F12_LARC04_INSITU_FAILURE"
FAMILY_CORD2R_MAT8: str = "F13_CORD2R_LEFT_HANDED_AND_MAT8"

FAMILY_IDS: tuple[str, ...] = (
    FAMILY_UNIAXIAL_PARITY,
    FAMILY_SHEAR_ANISOTROPY,
    FAMILY_ASYMMETRIC_B,
    FAMILY_SANDWICH_ALLEN,
    FAMILY_PCOMP_BDF_TRAPS,
    FAMILY_DUAL_SOLVER_TRAPS,
    FAMILY_PLY_DROP_RAMP,
    FAMILY_ETW_TG_WET,
    FAMILY_BVID_CAI,
    FAMILY_TSAI_WU_F12,
    FAMILY_PUCK_IFF,
    FAMILY_LARC04_INSITU,
    FAMILY_CORD2R_MAT8,
)

# Synthetic, non-proprietary reference composite material cards
SYNTHETIC_CFRP_T800_ASSUMPTION: dict[str, str] = {
    "material_id": "SYNTH-CFRP-UD-B6-01",
    "provenance_tag": PROVENANCE_TAG_ASSUMPTION,
    "e1_mpa": "148000",
    "e2_mpa": "9600",
    "g12_mpa": "4800",
    "nu12": "0.31",
    "g1z_mpa": "4800",
    "g2z_mpa": "3200",
    "rho_t_mm3": "1.58E-9",
    "ply_thickness_mm": "0.185",
    "xt_mpa": "2150",
    "xc_mpa": "1420",
    "yt_mpa": "58",
    "yc_mpa": "215",
    "sl_mpa": "92",
    "sb_mpa": "68",
    "f12_star": "-0.50",
    "g_ic_n_mm": "0.26",
    "g_iic_n_mm": "0.78",
    "tg_wet_c": "142",
}

SYNTHETIC_IM7_LIKE_ASSUMPTION: dict[str, str] = {
    "material_id": "SYNTH-CFRP-UD-B6-02",
    "provenance_tag": PROVENANCE_TAG_ASSUMPTION,
    "e1_mpa": "135000",
    "e2_mpa": "9000",
    "g12_mpa": "5000",
    "nu12": "0.30",
    "g1z_mpa": "5000",
    "g2z_mpa": "3100",
    "rho_t_mm3": "1.60E-9",
    "ply_thickness_mm": "0.250",
    "xt_mpa": "2240",
    "xc_mpa": "1460",
    "yt_mpa": "56",
    "yc_mpa": "210",
    "sl_mpa": "90",
    "sb_mpa": "65",
    "f12_star": "-0.50",
    "g_ic_n_mm": "0.28",
    "g_iic_n_mm": "0.84",
    "tg_wet_c": "140",
}


class SolverLicenseBoundaryError(ValueError):
    """Raised when solver license or linking governance invariants are violated."""


def validate_solver_license_boundary(
    governance: Mapping[str, Mapping[str, Any]] = SOLVER_TOOLCHAIN_GOVERNANCE,
) -> dict[str, Any]:
    """Validate MYSTRAN (MIT) and CalculiX (GPL-2.0-only external CLI, unlinked) boundaries."""
    mystran = governance.get("MYSTRAN")
    calculix = governance.get("CalculiX")
    if not isinstance(mystran, Mapping) or not isinstance(calculix, Mapping):
        raise SolverLicenseBoundaryError("Missing MYSTRAN or CalculiX governance records.")
    if mystran.get("spdx_license") != "MIT":
        raise SolverLicenseBoundaryError(
            f"MYSTRAN must carry SPDX 'MIT'; got {mystran.get('spdx_license')!r}"
        )
    if calculix.get("spdx_license") != "GPL-2.0-only":
        raise SolverLicenseBoundaryError(
            f"CalculiX must carry SPDX 'GPL-2.0-only'; got {calculix.get('spdx_license')!r}"
        )
    for name, rec in (("MYSTRAN", mystran), ("CalculiX", calculix)):
        if rec.get("execution_mode") != "external_cli_only":
            raise SolverLicenseBoundaryError(
                f"{name} must use execution_mode='external_cli_only'; "
                f"got {rec.get('execution_mode')!r}"
            )
        if rec.get("gpl_runtime_linked") is not False:
            raise SolverLicenseBoundaryError(f"{name} must enforce gpl_runtime_linked=False.")
    return {
        "valid": True,
        "mystran_spdx": "MIT",
        "calculix_spdx": "GPL-2.0-only",
        "gpl_runtime_linked": False,
        "compliance_notice": MANDATORY_COMPLIANCE_NOTICE,
    }


def round_floor(val: Decimal, quant: Decimal = Q4) -> Decimal:
    """Conservative downward rounding for RF, MS, allowables, critical loads, and lower bounds."""
    return to_decimal(val).quantize(quant, rounding=ROUND_FLOOR)


def round_ceiling(val: Decimal, quant: Decimal = Q4) -> Decimal:
    """Conservative upward rounding for demands, errors, GCI, failure indices, and upper bounds."""
    return to_decimal(val).quantize(quant, rounding=ROUND_CEILING)


def dec_sqrt(val: Decimal) -> Decimal:
    """Pure-Decimal square root with strict non-negativity guard."""
    x = to_decimal(val)
    if x < ZERO:
        raise ValueError(f"Cannot take square root of negative Decimal: {x}")
    if x == ZERO:
        return ZERO
    with isolated_decimal_context(INTERNAL_PREC):
        return x.sqrt()


def dec_cbrt(val: Decimal) -> Decimal:
    """Pure-Decimal cube root via Newton-Raphson in 50-digit arithmetic (zero math/float)."""
    x = to_decimal(val)
    if x == ZERO:
        return ZERO
    sign = -ONE if x < ZERO else ONE
    ax = x.copy_abs()
    with isolated_decimal_context(INTERNAL_PREC):
        # Good initial guess using Decimal.ln()/exp()
        y = (ax.ln() / THREE).exp()
        for _ in range(12):
            y_next = (TWO * y + ax / (y * y)) / THREE
            if (y_next - y).copy_abs() <= Decimal("1e-45") * y_next.copy_abs():
                y = y_next
                break
            y = y_next
        return sign * y


def dec_sin_rad(rad: Decimal) -> Decimal:
    """Pure-Decimal sine via exact range reduction and Taylor series (zero math/float)."""
    x = to_decimal(rad)
    with isolated_decimal_context(INTERNAL_PREC):
        two_pi = TWO * PI_DEC
        # Range reduce to [-pi, pi]
        k = (x / two_pi).to_integral_value()
        r = x - k * two_pi
        if r > PI_DEC:
            r -= two_pi
        elif r < -PI_DEC:
            r += two_pi
        # Further reduce to [-pi/2, pi/2] using sin(pi - r) = sin(r)
        half_pi = PI_DEC / TWO
        if r > half_pi:
            r = PI_DEC - r
        elif r < -half_pi:
            r = -PI_DEC - r
        term = r
        total = r
        r2 = r * r
        n = 1
        tol = Decimal("1e-47")
        while term.copy_abs() > tol and n < 80:
            term = -term * r2 / Decimal((2 * n) * (2 * n + 1))
            total += term
            n += 1
        return total


def dec_cos_rad(rad: Decimal) -> Decimal:
    """Pure-Decimal cosine via exact range reduction and Taylor series (zero math/float)."""
    x = to_decimal(rad)
    with isolated_decimal_context(INTERNAL_PREC):
        return dec_sin_rad(PI_DEC / TWO - x)


def dec_sin_deg(deg: Decimal) -> Decimal:
    """Pure-Decimal sine in degrees with exact special values at multiples of 90 deg."""
    d = to_decimal(deg)
    with isolated_decimal_context(INTERNAL_PREC):
        rem = d % DEG_360
        if rem < ZERO:
            rem += DEG_360
        if rem in (ZERO, DEG_180):
            return ZERO
        if rem == DEG_90:
            return ONE
        if rem == Decimal("270"):
            return -ONE
        return dec_sin_rad(rem * PI_DEC / DEG_180)


def dec_cos_deg(deg: Decimal) -> Decimal:
    """Pure-Decimal cosine in degrees with exact special values at multiples of 90 deg."""
    d = to_decimal(deg)
    with isolated_decimal_context(INTERNAL_PREC):
        rem = d % DEG_360
        if rem < ZERO:
            rem += DEG_360
        if rem == ZERO:
            return ONE
        if rem == DEG_180:
            return -ONE
        if rem in (DEG_90, Decimal("270")):
            return ZERO
        return dec_cos_rad(rem * PI_DEC / DEG_180)


def dec_tan_deg(deg: Decimal) -> Decimal:
    """Pure-Decimal tangent in degrees with vertical-asymptote guard."""
    c = dec_cos_deg(deg)
    if c == ZERO:
        raise ValueError(f"tan({deg} deg) is undefined (cos == 0)")
    with isolated_decimal_context(INTERNAL_PREC):
        return dec_sin_deg(deg) / c


def dec_atan(val: Decimal) -> Decimal:
    """Pure-Decimal arctangent in radians via half-angle reduction + Taylor series."""
    x = to_decimal(val)
    if x == ZERO:
        return ZERO
    with isolated_decimal_context(INTERNAL_PREC):
        sign = -ONE if x < ZERO else ONE
        u = x.copy_abs()
        invert = False
        if u > ONE:
            u = ONE / u
            invert = True
        # Repeated half-angle reduction atan(u) = 2 * atan(u / (1 + sqrt(1 + u^2)))
        halvings = 0
        while u > Decimal("0.05"):
            u = u / (ONE + (ONE + u * u).sqrt())
            halvings += 1
        u2 = u * u
        term = u
        total = u
        k = 1
        tol = Decimal("1e-47")
        while term.copy_abs() > tol and k < 80:
            term = -term * u2
            total += term / Decimal(2 * k + 1)
            k += 1
        res = total * (TWO**halvings)
        if invert:
            res = PI_DEC / TWO - res
        return sign * res


def dec_acos_deg(val: Decimal) -> Decimal:
    """Pure-Decimal arccosine in degrees for val in [-1, 1]."""
    x = to_decimal(val)
    if x < -ONE or x > ONE:
        raise ValueError(f"acos domain error: {x} not in [-1, 1]")
    with isolated_decimal_context(INTERNAL_PREC):
        if x == ONE:
            return ZERO
        if x == -ONE:
            return DEG_180
        if x == ZERO:
            return DEG_90
        # acos(x) = pi/2 - atan(x / sqrt(1 - x^2))
        s = (ONE - x * x).sqrt()
        rad = PI_DEC / TWO - dec_atan(x / s)
        return rad * DEG_180 / PI_DEC


# =============================================================================
# 1. Exact CLPT [A][B][D] and Reduced Bending [D*] = [D] - [B][A]^{-1}[B] Engine
# =============================================================================

Matrix3x3 = tuple[tuple[Decimal, Decimal, Decimal], ...]
MatrixNxN = tuple[tuple[Decimal, ...], ...]


@dataclass(frozen=True)
class Mat8StabilityCheck:
    """Thermodynamic positive-definiteness check for a 2D orthotropic MAT8 card."""

    valid: bool
    e1_mpa: Decimal
    e2_mpa: Decimal
    g12_mpa: Decimal
    nu12: Decimal
    nu21: Decimal
    nu12_nu21_product: Decimal
    stability_margin: Decimal
    violations: tuple[str, ...]


@dataclass(frozen=True)
class OrthotropicPlyMaterial:
    """Pure-Decimal synthetic/public orthotropic ply material definition (MAT8 + strengths)."""

    material_id: str
    e1_mpa: Decimal
    e2_mpa: Decimal
    g12_mpa: Decimal
    nu12: Decimal
    g1z_mpa: Decimal
    g2z_mpa: Decimal
    xt_mpa: Decimal
    xc_mpa: Decimal
    yt_mpa: Decimal
    yc_mpa: Decimal
    sl_mpa: Decimal
    sb_mpa: Decimal
    f12_star: Decimal = Decimal("-0.50")
    g_ic_n_mm: Decimal = Decimal("0.26")
    g_iic_n_mm: Decimal = Decimal("0.78")
    tg_wet_c: Decimal = Decimal("142")
    rho_t_mm3: Decimal = Decimal("1.58E-9")
    provenance_tag: str = PROVENANCE_TAG_ASSUMPTION


@dataclass(frozen=True)
class PlySpec:
    """Single laminate ply specification (ordered bottom z0 to top zN)."""

    ply_index: int
    material: OrthotropicPlyMaterial
    thickness_mm: Decimal
    theta_deg: Decimal
    sout: str = "YES"


@dataclass(frozen=True)
class ABDResult:
    """Exact CLPT [A], [B], [D], reduced bending [D*], and compliance matrices."""

    A: Matrix3x3
    B: Matrix3x3
    D: Matrix3x3
    D_star: Matrix3x3
    A_inv: Matrix3x3
    ABD_6x6_inv: MatrixNxN
    total_thickness_mm: Decimal
    z_interfaces_mm: tuple[Decimal, ...]
    ply_count: int
    is_symmetric: bool
    is_balanced: bool
    b_coupling_ratio: Decimal
    d16_d26_coupling_ratio: Decimal
    ex_eff_membrane_mpa: Decimal
    ey_eff_membrane_mpa: Decimal
    gxy_eff_membrane_mpa: Decimal
    nuxy_eff_membrane: Decimal
    ex_eff_coupled_mpa: Decimal
    jcs_sha256: str


@dataclass(frozen=True)
class PlyStressState:
    """CLPT material-axis stress/strain state at a ply's mid-surface."""

    ply_index: int
    theta_deg: Decimal
    z_mid_mm: Decimal
    sigma_1_mpa: Decimal
    sigma_2_mpa: Decimal
    tau_12_mpa: Decimal
    eps_1: Decimal
    eps_2: Decimal
    gamma_12: Decimal


def make_material_from_dict(raw: Mapping[str, Any]) -> OrthotropicPlyMaterial:
    """Construct an OrthotropicPlyMaterial strictly from Decimal-convertible strings."""
    return OrthotropicPlyMaterial(
        material_id=str(raw.get("material_id", "SYNTH-CFRP-UD-B6")),
        e1_mpa=to_decimal(raw["e1_mpa"]),
        e2_mpa=to_decimal(raw["e2_mpa"]),
        g12_mpa=to_decimal(raw["g12_mpa"]),
        nu12=to_decimal(raw["nu12"]),
        g1z_mpa=to_decimal(raw.get("g1z_mpa", raw["g12_mpa"])),
        g2z_mpa=to_decimal(raw.get("g2z_mpa", to_decimal(raw["g12_mpa"]) * Decimal("0.65"))),
        xt_mpa=to_decimal(raw.get("xt_mpa", "2150")),
        xc_mpa=to_decimal(raw.get("xc_mpa", "1420")),
        yt_mpa=to_decimal(raw.get("yt_mpa", "58")),
        yc_mpa=to_decimal(raw.get("yc_mpa", "215")),
        sl_mpa=to_decimal(raw.get("sl_mpa", "92")),
        sb_mpa=to_decimal(raw.get("sb_mpa", "68")),
        f12_star=to_decimal(raw.get("f12_star", "-0.50")),
        g_ic_n_mm=to_decimal(raw.get("g_ic_n_mm", "0.26")),
        g_iic_n_mm=to_decimal(raw.get("g_iic_n_mm", "0.78")),
        tg_wet_c=to_decimal(raw.get("tg_wet_c", "142")),
        rho_t_mm3=to_decimal(raw.get("rho_t_mm3", "1.58E-9")),
        provenance_tag=str(raw.get("provenance_tag", PROVENANCE_TAG_ASSUMPTION)),
    )


def build_layup_plies(
    angles_deg: Sequence[Decimal | str | int],
    material: OrthotropicPlyMaterial,
    ply_thickness_mm: Decimal | str,
    symmetric: bool = False,
) -> tuple[PlySpec, ...]:
    """Construct an ordered tuple of PlySpec entries (mirroring when symmetric=True)."""
    t_ply = to_decimal(ply_thickness_mm)
    if t_ply <= ZERO:
        raise ValueError(f"Ply thickness must be > 0; got {t_ply}")
    seq = [to_decimal(a) for a in angles_deg]
    if not seq:
        raise ValueError("Layup must contain at least one ply.")
    full_angles = seq + list(reversed(seq)) if symmetric else seq
    return tuple(
        PlySpec(ply_index=idx + 1, material=material, thickness_mm=t_ply, theta_deg=ang)
        for idx, ang in enumerate(full_angles)
    )


def validate_mat8_thermodynamic_stability(
    e1_mpa: Decimal | str,
    e2_mpa: Decimal | str,
    g12_mpa: Decimal | str,
    nu12: Decimal | str,
    g1z_mpa: Decimal | str | None = None,
    g2z_mpa: Decimal | str | None = None,
    f12_star: Decimal | str | None = None,
) -> Mat8StabilityCheck:
    """Verify positive-definiteness of a 2D orthotropic MAT8 card: nu12 * nu21 < 1."""
    e1 = to_decimal(e1_mpa)
    e2 = to_decimal(e2_mpa)
    g12 = to_decimal(g12_mpa)
    v12 = to_decimal(nu12)
    violations: list[str] = []

    if e1 <= ZERO:
        violations.append(f"E1 must be > 0 (got {e1})")
    if e2 <= ZERO:
        violations.append(f"E2 must be > 0 (got {e2})")
    if g12 <= ZERO:
        violations.append(f"G12 must be > 0 (got {g12})")
    if g1z_mpa is not None and to_decimal(g1z_mpa) <= ZERO:
        violations.append(f"G1Z must be > 0 (got {g1z_mpa})")
    if g2z_mpa is not None and to_decimal(g2z_mpa) <= ZERO:
        violations.append(f"G2Z must be > 0 (got {g2z_mpa})")

    with isolated_decimal_context(INTERNAL_PREC):
        if e1 > ZERO:
            v21 = v12 * e2 / e1
            prod = v12 * v21
            margin = ONE - prod
        else:
            v21 = ZERO
            prod = ONE
            margin = ZERO

    if e1 > ZERO and e2 > ZERO and prod >= ONE:
        violations.append(
            f"MAT8 thermodynamic instability: nu12*nu21 = {round_ceiling(prod, Q6)} >= 1 "
            f"(nu12={v12}, nu21={round_ceiling(v21, Q6)})"
        )
    if f12_star is not None:
        f12s = to_decimal(f12_star)
        if f12s.copy_abs() >= ONE:
            violations.append(
                f"MAT8 Tsai-Wu |F12*| = {f12s.copy_abs()} >= 1 (open failure surface)"
            )

    return Mat8StabilityCheck(
        valid=len(violations) == 0,
        e1_mpa=e1,
        e2_mpa=e2,
        g12_mpa=g12,
        nu12=v12,
        nu21=round_ceiling(v21, Q6),
        nu12_nu21_product=round_ceiling(prod, Q6),
        stability_margin=round_floor(margin, Q6),
        violations=tuple(violations),
    )


def compute_reduced_stiffness_q(mat: OrthotropicPlyMaterial) -> Matrix3x3:
    """Compute material-axis plane-stress reduced stiffness matrix [Q] in pure Decimal."""
    check = validate_mat8_thermodynamic_stability(
        mat.e1_mpa, mat.e2_mpa, mat.g12_mpa, mat.nu12, mat.g1z_mpa, mat.g2z_mpa
    )
    if not check.valid:
        raise ValueError("; ".join(check.violations))
    with isolated_decimal_context(INTERNAL_PREC):
        nu21 = mat.nu12 * mat.e2_mpa / mat.e1_mpa
        denom = ONE - mat.nu12 * nu21
        q11 = mat.e1_mpa / denom
        q22 = mat.e2_mpa / denom
        q12 = mat.nu12 * mat.e2_mpa / denom
        q66 = mat.g12_mpa
        return (
            (q11, q12, ZERO),
            (q12, q22, ZERO),
            (ZERO, ZERO, q66),
        )


def compute_transformed_stiffness_qbar(q: Matrix3x3, theta_deg: Decimal) -> Matrix3x3:
    """Transform material-axis [Q] to laminate coordinates [Q_bar(theta)] in pure Decimal."""
    with isolated_decimal_context(INTERNAL_PREC):
        c = dec_cos_deg(theta_deg)
        s = dec_sin_deg(theta_deg)
        c2, s2 = c * c, s * s
        c4, s4 = c2 * c2, s2 * s2
        c3s, cs3, c2s2 = c2 * c * s, c * s2 * s, c2 * s2

        q11, q12, _ = q[0]
        q22 = q[1][1]
        q66 = q[2][2]

        qb11 = q11 * c4 + TWO * (q12 + TWO * q66) * c2s2 + q22 * s4
        qb22 = q11 * s4 + TWO * (q12 + TWO * q66) * c2s2 + q22 * c4
        qb12 = (q11 + q22 - FOUR * q66) * c2s2 + q12 * (c4 + s4)
        qb66 = (q11 + q22 - TWO * q12 - TWO * q66) * c2s2 + q66 * (c4 + s4)
        qb16 = (q11 - q12 - TWO * q66) * c3s - (q22 - q12 - TWO * q66) * cs3
        qb26 = (q11 - q12 - TWO * q66) * cs3 - (q22 - q12 - TWO * q66) * c3s

        return (
            (qb11, qb12, qb16),
            (qb12, qb22, qb26),
            (qb16, qb26, qb66),
        )


def _mat_mul(a: Sequence[Sequence[Decimal]], b: Sequence[Sequence[Decimal]]) -> MatrixNxN:
    """Exact pure-Decimal matrix product A @ B."""
    rows = len(a)
    inner = len(b)
    cols = len(b[0])
    with isolated_decimal_context(INTERNAL_PREC):
        out: list[tuple[Decimal, ...]] = []
        for i in range(rows):
            row: list[Decimal] = []
            for j in range(cols):
                s = ZERO
                for k in range(inner):
                    s += a[i][k] * b[k][j]
                row.append(s)
            out.append(tuple(row))
        return tuple(out)


def _mat_sub(a: Sequence[Sequence[Decimal]], b: Sequence[Sequence[Decimal]]) -> MatrixNxN:
    """Exact pure-Decimal matrix difference A - B."""
    with isolated_decimal_context(INTERNAL_PREC):
        return tuple(tuple(a[i][j] - b[i][j] for j in range(len(a[i]))) for i in range(len(a)))


def invert_matrix_decimal(m: Sequence[Sequence[Decimal]]) -> MatrixNxN:
    """Invert an N x N matrix in pure 50-digit Decimal via Gauss-Jordan with partial pivoting."""
    n = len(m)
    if n == 0 or any(len(row) != n for row in m):
        raise ValueError("Matrix must be non-empty and square.")
    with isolated_decimal_context(INTERNAL_PREC):
        aug: list[list[Decimal]] = [
            [to_decimal(m[i][j]) for j in range(n)] + [ONE if i == j else ZERO for j in range(n)]
            for i in range(n)
        ]
        for col in range(n):
            pivot_row = col
            pivot_abs = aug[col][col].copy_abs()
            for r in range(col + 1, n):
                cand = aug[r][col].copy_abs()
                if cand > pivot_abs:
                    pivot_abs = cand
                    pivot_row = r
            if pivot_abs <= Decimal("1e-32"):
                raise ValueError(f"Singular matrix encountered during inversion at col {col}.")
            if pivot_row != col:
                aug[col], aug[pivot_row] = aug[pivot_row], aug[col]
            piv = aug[col][col]
            aug[col] = [val / piv for val in aug[col]]
            for r in range(n):
                if r == col:
                    continue
                factor = aug[r][col]
                if factor != ZERO:
                    aug[r] = [aug[r][c] - factor * aug[col][c] for c in range(2 * n)]
        return tuple(tuple(aug[i][n:]) for i in range(n))


def compute_clpt_abd(
    plies: Sequence[PlySpec],
    z0_mm: Decimal | None = None,
) -> ABDResult:
    """Compute exact CLPT [A], [B], [D], reduced [D*] = [D] - [B][A]^{-1}[B], and [ABD]^{-1}."""
    if not plies:
        raise ValueError("Laminate must have at least one ply.")

    with isolated_decimal_context(INTERNAL_PREC):
        total_h = sum((p.thickness_mm for p in plies), ZERO)
        if total_h <= ZERO:
            raise ValueError(f"Total laminate thickness must be > 0; got {total_h}")
        z_curr = (-total_h / TWO) if z0_mm is None else to_decimal(z0_mm)
        z_coords: list[Decimal] = [z_curr]

        a_mat = [[ZERO, ZERO, ZERO] for _ in range(3)]
        b_mat = [[ZERO, ZERO, ZERO] for _ in range(3)]
        d_mat = [[ZERO, ZERO, ZERO] for _ in range(3)]

        for ply in plies:
            if ply.thickness_mm <= ZERO:
                raise ValueError(f"Ply {ply.ply_index} has non-positive thickness.")
            z_bot = z_curr
            z_top = z_curr + ply.thickness_mm
            z_coords.append(z_top)
            z_curr = z_top

            dz1 = z_top - z_bot
            dz2 = (z_top * z_top - z_bot * z_bot) / TWO
            dz3 = (z_top * z_top * z_top - z_bot * z_bot * z_bot) / THREE

            q_loc = compute_reduced_stiffness_q(ply.material)
            q_bar = compute_transformed_stiffness_qbar(q_loc, ply.theta_deg)
            for i in range(3):
                for j in range(3):
                    a_mat[i][j] += q_bar[i][j] * dz1
                    b_mat[i][j] += q_bar[i][j] * dz2
                    d_mat[i][j] += q_bar[i][j] * dz3

        a_tup: Matrix3x3 = tuple((r[0], r[1], r[2]) for r in a_mat)
        b_tup: Matrix3x3 = tuple((r[0], r[1], r[2]) for r in b_mat)
        d_tup: Matrix3x3 = tuple((r[0], r[1], r[2]) for r in d_mat)

        a_inv_raw = invert_matrix_decimal(a_tup)
        a_inv: Matrix3x3 = tuple((r[0], r[1], r[2]) for r in a_inv_raw)

        # Reduced bending stiffness [D*] = [D] - [B][A]^{-1}[B] (exact for unsymmetric [B]!=0)
        ba_inv = _mat_mul(b_tup, a_inv)
        ba_inv_b = _mat_mul(ba_inv, b_tup)
        d_star_raw = _mat_sub(d_tup, ba_inv_b)
        d_star: Matrix3x3 = tuple((r[0], r[1], r[2]) for r in d_star_raw)

        # Full 6x6 [ABD] compliance matrix
        abd_6x6 = tuple(tuple(a_tup[i] + b_tup[i]) for i in range(3)) + tuple(
            tuple(b_tup[i] + d_tup[i]) for i in range(3)
        )
        abd_inv = invert_matrix_decimal(abd_6x6)

        # Symmetry & balance diagnostics
        max_b_ratio = ZERO
        for i in range(3):
            for j in range(3):
                denom_ij = (a_tup[i][i] * d_tup[j][j]).sqrt()
                if denom_ij > ZERO:
                    ratio_ij = b_tup[i][j].copy_abs() / denom_ij
                    if ratio_ij > max_b_ratio:
                        max_b_ratio = ratio_ij
        is_symmetric = max_b_ratio <= Decimal("1e-9")
        if max_b_ratio <= Decimal("1e-20"):
            max_b_ratio = ZERO

        max_a_shear = max(a_tup[0][2].copy_abs(), a_tup[1][2].copy_abs())
        is_balanced = (max_a_shear / a_tup[0][0]) <= Decimal("1e-9")

        # Nemeth bending-twisting anisotropy parameters gamma, delta on [D*]
        d11s, d22s = d_star[0][0], d_star[1][1]
        d16s, d26s = d_star[0][2].copy_abs(), d_star[1][2].copy_abs()
        gamma_denom = ((d11s * d11s * d11s * d22s).sqrt()).sqrt()
        delta_denom = ((d11s * d22s * d22s * d22s).sqrt()).sqrt()
        gamma_aniso = (d16s / gamma_denom) if gamma_denom > ZERO else ZERO
        delta_aniso = (d26s / delta_denom) if delta_denom > ZERO else ZERO
        d16_d26_ratio = max(gamma_aniso, delta_aniso)
        if d16_d26_ratio <= Decimal("1e-20"):
            d16_d26_ratio = ZERO

        # Effective engineering moduli (membrane [A]^{-1} and coupled 6x6 [a])
        ex_mem = ONE / (total_h * a_inv[0][0])
        ey_mem = ONE / (total_h * a_inv[1][1])
        gxy_mem = ONE / (total_h * a_inv[2][2])
        nuxy_mem = -a_inv[0][1] / a_inv[0][0]
        ex_coupled = ONE / (total_h * abd_inv[0][0])

        q_payload = {
            "ply_count": len(plies),
            "total_thickness_mm": str(round_floor(total_h, Q6)),
            "D11_star": str(round_floor(d_star[0][0], Q4)),
            "D22_star": str(round_floor(d_star[1][1], Q4)),
            "D12_star": str(round_floor(d_star[0][1], Q4)),
            "D66_star": str(round_floor(d_star[2][2], Q4)),
            "b_coupling_ratio": str(round_ceiling(max_b_ratio, Q6)),
        }

        return ABDResult(
            A=a_tup,
            B=b_tup,
            D=d_tup,
            D_star=d_star,
            A_inv=a_inv,
            ABD_6x6_inv=abd_inv,
            total_thickness_mm=total_h,
            z_interfaces_mm=tuple(z_coords),
            ply_count=len(plies),
            is_symmetric=is_symmetric,
            is_balanced=is_balanced,
            b_coupling_ratio=round_ceiling(max_b_ratio, Q6),
            d16_d26_coupling_ratio=round_ceiling(d16_d26_ratio, Q6),
            ex_eff_membrane_mpa=round_floor(ex_mem, Q4),
            ey_eff_membrane_mpa=round_floor(ey_mem, Q4),
            gxy_eff_membrane_mpa=round_floor(gxy_mem, Q4),
            nuxy_eff_membrane=round_floor(nuxy_mem, Q6),
            ex_eff_coupled_mpa=round_floor(ex_coupled, Q4),
            jcs_sha256=sha256_jcs(q_payload),
        )


def compute_axial_extension_clpt(
    abd: ABDResult,
    length_mm: Decimal | str,
    nx_n_mm: Decimal | str,
) -> Decimal:
    """Compute axial displacement u_x (mm) under running load N_x (N/mm) via 6x6 [ABD]^{-1}."""
    L = to_decimal(length_mm)
    nx = to_decimal(nx_n_mm)
    with isolated_decimal_context(INTERNAL_PREC):
        eps_x0 = abd.ABD_6x6_inv[0][0] * nx
        return round_ceiling(eps_x0 * L, Q6)


def compute_ply_stresses_clpt(
    abd: ABDResult,
    plies: Sequence[PlySpec],
    load_vector: tuple[Decimal, Decimal, Decimal, Decimal, Decimal, Decimal],
) -> tuple[PlyStressState, ...]:
    """Solve 6x6 CLPT midplane strains/curvatures and ply-midplane material-axis stresses."""
    with isolated_decimal_context(INTERNAL_PREC):
        sol = [
            sum((abd.ABD_6x6_inv[i][j] * load_vector[j] for j in range(6)), ZERO) for i in range(6)
        ]
        eps0 = sol[:3]
        kappa = sol[3:]
        results: list[PlyStressState] = []
        for idx, ply in enumerate(plies):
            z_mid = (abd.z_interfaces_mm[idx] + abd.z_interfaces_mm[idx + 1]) / TWO
            ex = eps0[0] + z_mid * kappa[0]
            ey = eps0[1] + z_mid * kappa[1]
            gxy = eps0[2] + z_mid * kappa[2]

            c = dec_cos_deg(ply.theta_deg)
            s = dec_sin_deg(ply.theta_deg)
            c2, s2, cs = c * c, s * s, c * s

            # Strain transformation (engineering shear gamma_12)
            e1 = c2 * ex + s2 * ey + cs * gxy
            e2 = s2 * ex + c2 * ey - cs * gxy
            g12 = -TWO * cs * ex + TWO * cs * ey + (c2 - s2) * gxy

            q_loc = compute_reduced_stiffness_q(ply.material)
            s1 = q_loc[0][0] * e1 + q_loc[0][1] * e2
            s2_val = q_loc[1][0] * e1 + q_loc[1][1] * e2
            t12 = q_loc[2][2] * g12

            results.append(
                PlyStressState(
                    ply_index=ply.ply_index,
                    theta_deg=ply.theta_deg,
                    z_mid_mm=round_floor(z_mid, Q6),
                    sigma_1_mpa=round_ceiling(s1, Q4) if s1 >= ZERO else round_floor(s1, Q4),
                    sigma_2_mpa=round_ceiling(s2_val, Q4)
                    if s2_val >= ZERO
                    else round_floor(s2_val, Q4),
                    tau_12_mpa=round_ceiling(t12, Q4) if t12 >= ZERO else round_floor(t12, Q4),
                    eps_1=e1.quantize(Q6),
                    eps_2=e2.quantize(Q6),
                    gamma_12=g12.quantize(Q6),
                )
            )
        return tuple(results)


# =============================================================================
# 2. Pure-Decimal Rayleigh-Ritz, Orthotropic SSSS Buckling & Allen/Plantema Sandwich
# =============================================================================


def _cholesky_lower_decimal(mat: list[list[Decimal]]) -> list[list[Decimal]]:
    """Pure-Decimal Cholesky factorization A = L L^T for symmetric positive-definite matrices."""
    n = len(mat)
    low = [[ZERO] * n for _ in range(n)]
    with isolated_decimal_context(INTERNAL_PREC):
        for i in range(n):
            for j in range(i + 1):
                s = sum((low[i][k] * low[j][k] for k in range(j)), ZERO)
                if i == j:
                    diag = mat[i][i] - s
                    if diag <= ZERO:
                        raise ValueError(
                            f"Stiffness matrix not positive-definite at pivot {i}: {diag}"
                        )
                    low[i][j] = diag.sqrt()
                else:
                    low[i][j] = (mat[i][j] - s) / low[j][j]
    return low


def _invert_lower_tri_decimal(low: list[list[Decimal]]) -> list[list[Decimal]]:
    """Pure-Decimal forward-substitution inverse of a lower-triangular matrix."""
    n = len(low)
    inv = [[ZERO] * n for _ in range(n)]
    with isolated_decimal_context(INTERNAL_PREC):
        for i in range(n):
            inv[i][i] = ONE / low[i][i]
            for j in range(i):
                s = sum((low[i][k] * inv[k][j] for k in range(j, i)), ZERO)
                inv[i][j] = -s / low[i][i]
    return inv


def _jacobi_symmetric_eigenvalues_decimal(
    mat: list[list[Decimal]],
    tol: Decimal = Decimal("1e-22"),
) -> list[Decimal]:
    """Pure-Decimal cyclic Jacobi eigensolver for real symmetric matrices."""
    n = len(mat)
    if n == 0:
        return []
    if n == 1:
        return [mat[0][0]]
    a = [row[:] for row in mat]
    max_iters = max(120, n * n * 6)
    with isolated_decimal_context(INTERNAL_PREC):
        for _ in range(max_iters):
            max_off = ZERO
            p, q = 0, 1
            for i in range(n):
                for j in range(i + 1, n):
                    v = a[i][j].copy_abs()
                    if v > max_off:
                        max_off = v
                        p, q = i, j
            if max_off <= tol:
                break
            app = a[p][p]
            aqq = a[q][q]
            apq = a[p][q]
            tau = (aqq - app) / (TWO * apq)
            if tau >= ZERO:
                t_val = ONE / (tau + (ONE + tau * tau).sqrt())
            else:
                t_val = -ONE / (-tau + (ONE + tau * tau).sqrt())
            c = ONE / (ONE + t_val * t_val).sqrt()
            s = t_val * c
            for k in range(n):
                if k != p and k != q:
                    akp, akq = a[k][p], a[k][q]
                    a[k][p] = a[p][k] = c * akp - s * akq
                    a[k][q] = a[q][k] = s * akp + c * akq
            a[p][p] = c * c * app - TWO * s * c * apq + s * s * aqq
            a[q][q] = s * s * app + TWO * s * c * apq + c * c * aqq
            a[p][q] = a[q][p] = ZERO
    return [a[i][i] for i in range(n)]


def _solve_ritz_buckling_block(
    d_mat: Matrix3x3,
    a_mm: Decimal,
    b_mm: Decimal,
    m_max: int,
    n_max: int,
    load_mode: str,
) -> tuple[Decimal, Decimal | None]:
    """Parity-blocked pure-Decimal Rayleigh-Ritz SSSS plate buckling solver.

    Exploits exact parity decoupling: sine modes ``(m, n)`` with even ``(m + n)`` never couple
    with odd ``(m + n)`` under either ``D16/D26`` bending-twisting or shear ``N_xy`` loading.
    Returns ``(lambda_pos, lambda_neg_or_none)`` in raw high-precision Decimal.
    """
    d11, d12, d16 = d_mat[0]
    d22, d26 = d_mat[1][1], d_mat[1][2]
    d66 = d_mat[2][2]

    all_eigs: list[Decimal] = []
    with isolated_decimal_context(INTERNAL_PREC):
        pi2 = PI_DEC * PI_DEC
        pi4 = pi2 * pi2
        for parity in (0, 1):
            modes = [
                (m, n)
                for m in range(1, m_max + 1)
                for n in range(1, n_max + 1)
                if (m + n) % 2 == parity
            ]
            nd = len(modes)
            if nd == 0:
                continue
            kb = [[ZERO] * nd for _ in range(nd)]
            kg = [[ZERO] * nd for _ in range(nd)]
            for i, (m, n) in enumerate(modes):
                md, nd_ = Decimal(m), Decimal(n)
                kb[i][i] = (
                    (a_mm * b_mm / FOUR)
                    * pi4
                    * (
                        d11 * (md / a_mm) ** 4
                        + TWO * (d12 + TWO * d66) * (md / a_mm) ** 2 * (nd_ / b_mm) ** 2
                        + d22 * (nd_ / b_mm) ** 4
                    )
                )
                if load_mode == "uniaxial_x":
                    kg[i][i] = (a_mm * b_mm / FOUR) * pi2 * (md / a_mm) ** 2
                for j in range(i + 1, nd):
                    p, q = modes[j]
                    if (m + p) % 2 == 1 and (n + q) % 2 == 1:
                        denom = Decimal((m * m - p * p) * (n * n - q * q))
                        mnpq = Decimal(m * n * p * q)
                        if d16 != ZERO or d26 != ZERO:
                            kb_ij = -(EIGHT * pi2 * mnpq / denom) * (
                                d16 * Decimal(m * m + p * p) / (a_mm * a_mm)
                                + d26 * Decimal(n * n + q * q) / (b_mm * b_mm)
                            )
                            kb[i][j] = kb[j][i] = kb_ij
                        if load_mode == "shear_xy":
                            # Sign verified: K_b a = N_xy (-K_g_tilde) a => +8 m n p q / denom
                            kg_ij = (EIGHT * mnpq) / denom
                            kg[i][j] = kg[j][i] = kg_ij

            low = _cholesky_lower_decimal(kb)
            linv = _invert_lower_tri_decimal(low)
            tmp = [
                [sum((linv[i][k] * kg[k][j] for k in range(nd)), ZERO) for j in range(nd)]
                for i in range(nd)
            ]
            reduced = [
                [sum((tmp[i][k] * linv[j][k] for k in range(nd)), ZERO) for j in range(nd)]
                for i in range(nd)
            ]
            all_eigs.extend(_jacobi_symmetric_eigenvalues_decimal(reduced))

        pos_mu = [e for e in all_eigs if e > Decimal("1e-30")]
        neg_mu = [e for e in all_eigs if e < Decimal("-1e-30")]
        if not pos_mu:
            raise ValueError("Rayleigh-Ritz buckling yielded no positive eigenvalue.")
        lam_pos = ONE / max(pos_mu)
        lam_neg = (-ONE / min(neg_mu)) if neg_mu else None
        return lam_pos, lam_neg


@dataclass(frozen=True)
class UniaxialBucklingResult:
    """Analytical SSSS orthotropic uniaxial plate buckling result (m=1..12 + optional Ritz)."""

    a_mm: Decimal
    b_mm: Decimal
    aspect_ratio: Decimal
    used_reduced_d_star: bool
    governing_m: int
    governing_n: int
    nx_cr_clpt_n_mm: Decimal
    nx_cr_ritz_n_mm: Decimal | None
    nx_cr_governing_n_mm: Decimal
    nx_cr_raw_d_n_mm: Decimal
    b_coupling_knockdown_ratio: Decimal
    second_mode_m: int
    nx_second_mode_n_mm: Decimal
    mode_sweep: tuple[tuple[int, Decimal], ...]
    d16_d26_knockdown_ratio: Decimal


def compute_ssss_orthotropic_uniaxial_buckling(
    abd: ABDResult,
    a_mm: Decimal | str,
    b_mm: Decimal | str,
    use_reduced_d_star: bool = True,
    max_m: int = 12,
    include_ritz_anisotropy: bool = True,
    ritz_modes: int = 4,
) -> UniaxialBucklingResult:
    """Compute SSSS orthotropic uniaxial plate buckling N_x,cr sweeping m=1..12 half-waves."""
    a = to_decimal(a_mm)
    b = to_decimal(b_mm)
    if a <= ZERO or b <= ZERO:
        raise ValueError(f"Plate dimensions must be > 0; got a={a}, b={b}")
    if max_m < 1:
        raise ValueError(f"max_m must be >= 1; got {max_m}")

    def _sweep(d_mat: Matrix3x3) -> list[tuple[int, Decimal]]:
        d11, d12, _ = d_mat[0]
        d22 = d_mat[1][1]
        d66 = d_mat[2][2]
        out: list[tuple[int, Decimal]] = []
        with isolated_decimal_context(INTERNAL_PREC):
            pi2 = PI_DEC * PI_DEC
            for m in range(1, max_m + 1):
                md = Decimal(m)
                val = pi2 * (
                    d11 * (md / a) ** 2
                    + TWO * (d12 + TWO * d66) / (b * b)
                    + d22 * (a / md) ** 2 / (b**4)
                )
                out.append((m, val))
        return out

    d_active = abd.D_star if use_reduced_d_star else abd.D
    sweep_active = _sweep(d_active)
    sweep_raw_d = _sweep(abd.D)

    sorted_active = sorted(sweep_active, key=lambda pair: pair[1])
    gov_m, gov_clpt_raw = sorted_active[0]
    sec_m, sec_clpt_raw = sorted_active[1] if len(sorted_active) > 1 else (gov_m, gov_clpt_raw)
    raw_d_min = min(val for _, val in sweep_raw_d)

    ritz_raw: Decimal | None = None
    has_d16_d26 = (
        d_active[0][2].copy_abs() > Decimal("1e-9") * d_active[0][0]
        or d_active[1][2].copy_abs() > Decimal("1e-9") * d_active[1][1]
    )
    if include_ritz_anisotropy and has_d16_d26:
        m_basis = max(ritz_modes, min(gov_m + 2, 6))
        ritz_raw, _ = _solve_ritz_buckling_block(
            d_active, a, b, m_max=m_basis, n_max=ritz_modes, load_mode="uniaxial_x"
        )

    gov_raw = min(gov_clpt_raw, ritz_raw) if ritz_raw is not None else gov_clpt_raw

    with isolated_decimal_context(INTERNAL_PREC):
        b_kd = (gov_clpt_raw / raw_d_min) if raw_d_min > ZERO else ONE
        d16_kd = (gov_raw / gov_clpt_raw) if gov_clpt_raw > ZERO else ONE
        ar = a / b

    return UniaxialBucklingResult(
        a_mm=a,
        b_mm=b,
        aspect_ratio=round_ceiling(ar, Q4),
        used_reduced_d_star=use_reduced_d_star,
        governing_m=gov_m,
        governing_n=1,
        nx_cr_clpt_n_mm=round_floor(gov_clpt_raw, Q6),
        nx_cr_ritz_n_mm=round_floor(ritz_raw, Q6) if ritz_raw is not None else None,
        nx_cr_governing_n_mm=round_floor(gov_raw, Q6),
        nx_cr_raw_d_n_mm=round_floor(raw_d_min, Q6),
        b_coupling_knockdown_ratio=round_floor(b_kd, Q6),
        second_mode_m=sec_m,
        nx_second_mode_n_mm=round_floor(sec_clpt_raw, Q6),
        mode_sweep=tuple((m, round_floor(v, Q6)) for m, v in sweep_active),
        d16_d26_knockdown_ratio=round_floor(d16_kd, Q6),
    )


@dataclass(frozen=True)
class ShearBucklingResult:
    """Analytical SSSS orthotropic/anisotropic pure-shear plate buckling result."""

    a_mm: Decimal
    b_mm: Decimal
    nxy_cr_positive_n_mm: Decimal
    nxy_cr_negative_n_mm: Decimal
    nxy_cr_governing_n_mm: Decimal
    ks_positive: Decimal
    ks_negative: Decimal
    shear_sign_asymmetry_ratio: Decimal
    seydel_theta: Decimal


def compute_ssss_orthotropic_shear_buckling(
    abd: ABDResult,
    a_mm: Decimal | str,
    b_mm: Decimal | str,
    use_reduced_d_star: bool = True,
    ritz_m: int = 5,
    ritz_n: int = 5,
) -> ShearBucklingResult:
    """Compute SSSS orthotropic/anisotropic pure-shear buckling N_xy,cr+ and N_xy,cr- via Ritz."""
    a = to_decimal(a_mm)
    b = to_decimal(b_mm)
    if a <= ZERO or b <= ZERO:
        raise ValueError(f"Plate dimensions must be > 0; got a={a}, b={b}")

    d_active = abd.D_star if use_reduced_d_star else abd.D
    nxy_pos_raw, nxy_neg_opt = _solve_ritz_buckling_block(
        d_active, a, b, m_max=ritz_m, n_max=ritz_n, load_mode="shear_xy"
    )
    nxy_neg_raw = nxy_neg_opt if nxy_neg_opt is not None else nxy_pos_raw

    with isolated_decimal_context(INTERNAL_PREC):
        d11, d12, _ = d_active[0]
        d22 = d_active[1][1]
        d66 = d_active[2][2]
        d_eff = (d11 * d22).sqrt()
        denom_ref = PI_DEC * PI_DEC * d_eff / (b * b)
        ks_pos = nxy_pos_raw / denom_ref
        ks_neg = nxy_neg_raw / denom_ref
        gov = min(nxy_pos_raw, nxy_neg_raw)
        max_nxy = max(nxy_pos_raw, nxy_neg_raw)
        asym = ONE if (max_nxy - gov) <= Decimal("1e-18") * max_nxy else (max_nxy / gov)
        seydel_theta = d_eff / (d12 + TWO * d66)

    return ShearBucklingResult(
        a_mm=a,
        b_mm=b,
        nxy_cr_positive_n_mm=round_floor(nxy_pos_raw, Q6),
        nxy_cr_negative_n_mm=round_floor(nxy_neg_raw, Q6),
        nxy_cr_governing_n_mm=round_floor(gov, Q6),
        ks_positive=round_floor(ks_pos, Q4),
        ks_negative=round_floor(ks_neg, Q4),
        shear_sign_asymmetry_ratio=round_ceiling(asym, Q4),
        seydel_theta=round_ceiling(seydel_theta, Q4),
    )


@dataclass(frozen=True)
class SandwichBucklingResult:
    """Allen (1969) / Plantema (1966) composite sandwich buckling, core-shear & wrinkling oracle."""

    a_mm: Decimal
    b_mm: Decimal
    tf_mm: Decimal
    tc_mm: Decimal
    d_sandwich_n_mm: Decimal
    sc_allen_n_mm: Decimal
    n_euler_clpt_n_mm: Decimal
    n_global_core_shear_n_mm: Decimal
    core_shear_knockdown: Decimal
    sigma_wrinkling_mpa: Decimal
    n_wrinkling_n_mm: Decimal
    n_crimping_plantema_n_mm: Decimal
    n_dimpling_n_mm: Decimal | None
    n_cr_governing_n_mm: Decimal
    governing_mode: str
    governing_m: int


def compute_sandwich_allen_plantema_buckling(
    a_mm: Decimal | str,
    b_mm: Decimal | str,
    ef_mpa: Decimal | str,
    nu_f: Decimal | str,
    tf_mm: Decimal | str,
    tc_mm: Decimal | str,
    e_cz_mpa: Decimal | str,
    g_cxz_mpa: Decimal | str,
    c_wr: Decimal | str = Decimal("0.50"),
    cell_size_mm: Decimal | str | None = None,
    max_m: int = 12,
) -> SandwichBucklingResult:
    """Evaluate SSSS composite sandwich panel global core-shear buckling, wrinkling & crimping."""
    a = to_decimal(a_mm)
    b = to_decimal(b_mm)
    ef = to_decimal(ef_mpa)
    nuf = to_decimal(nu_f)
    tf = to_decimal(tf_mm)
    tc = to_decimal(tc_mm)
    ecz = to_decimal(e_cz_mpa)
    gcxz = to_decimal(g_cxz_mpa)
    cwr = to_decimal(c_wr)

    if any(x <= ZERO for x in (a, b, ef, tf, tc, ecz, gcxz, cwr)):
        raise ValueError("All sandwich geometric and elastic parameters must be > 0.")
    if nuf * nuf >= ONE:
        raise ValueError(f"Invalid facesheet Poisson ratio nu_f={nuf}")

    with isolated_decimal_context(INTERNAL_PREC):
        d_cent = tc + tf
        # Parallel-axis sandwich bending stiffness (including local facesheet bending)
        d_sand = (ef * tf * d_cent * d_cent) / (TWO * (ONE - nuf * nuf)) + (ef * (tf**3)) / (
            SIX * (ONE - nuf * nuf)
        )
        # Allen core shear stiffness S_c = G_cxz * (t_c + t_f)^2 / t_c
        sc_allen = gcxz * d_cent * d_cent / tc
        pi2 = PI_DEC * PI_DEC

        best_m = 1
        best_n_global: Decimal | None = None
        best_n_euler: Decimal | None = None
        for m in range(1, max_m + 1):
            md = Decimal(m)
            # SSSS isotropic/quasi-iso sandwich Euler buckling for half-wave m
            n_e_m = pi2 * d_sand * ((md / a) + (a / (md * b * b))) ** 2
            n_glob_m = n_e_m / (ONE + n_e_m / sc_allen)
            if best_n_global is None or n_glob_m < best_n_global:
                best_n_global = n_glob_m
                best_n_euler = n_e_m
                best_m = m

        assert best_n_global is not None and best_n_euler is not None
        kd_shear = best_n_global / best_n_euler

        # Hoff / Plantema face-sheet wrinkling stress (default c_wr = 0.50 aerospace design bound)
        sigma_wr = cwr * dec_cbrt(ef * ecz * gcxz)
        n_wr = TWO * tf * sigma_wr

        # Plantema conservative core shear crimping limit
        n_crimp = gcxz * tc

        # Optional honeycomb intracellular dimpling
        n_dimp: Decimal | None = None
        if cell_size_mm is not None:
            scell = to_decimal(cell_size_mm)
            if scell <= ZERO:
                raise ValueError(f"cell_size_mm must be > 0; got {scell}")
            sigma_dimp = (TWO * ef / (ONE - nuf * nuf)) * (tf / scell) ** 2
            n_dimp = TWO * tf * sigma_dimp

        candidates: list[tuple[str, Decimal]] = [
            ("GLOBAL_CORE_SHEAR", best_n_global),
            ("FACE_WRINKLING", n_wr),
            ("CORE_SHEAR_CRIMPING", n_crimp),
        ]
        if n_dimp is not None:
            candidates.append(("INTRACELLULAR_DIMPLING", n_dimp))
        gov_mode, gov_n = min(candidates, key=lambda pair: pair[1])

    return SandwichBucklingResult(
        a_mm=a,
        b_mm=b,
        tf_mm=tf,
        tc_mm=tc,
        d_sandwich_n_mm=round_floor(d_sand, Q4),
        sc_allen_n_mm=round_floor(sc_allen, Q4),
        n_euler_clpt_n_mm=round_floor(best_n_euler, Q4),
        n_global_core_shear_n_mm=round_floor(best_n_global, Q4),
        core_shear_knockdown=round_floor(kd_shear, Q6),
        sigma_wrinkling_mpa=round_floor(sigma_wr, Q4),
        n_wrinkling_n_mm=round_floor(n_wr, Q4),
        n_crimping_plantema_n_mm=round_floor(n_crimp, Q4),
        n_dimpling_n_mm=round_floor(n_dimp, Q4) if n_dimp is not None else None,
        n_cr_governing_n_mm=round_floor(gov_n, Q4),
        governing_mode=gov_mode,
        governing_m=best_m,
    )


# =============================================================================
# 3. Strict 8-Column MYSTRAN SOL 105 PCOMP/MAT8 BDF Deck Generator & Auditor
# =============================================================================

_NASTRAN_EXP_RE = re.compile(r"^([+-]?\d*\.?\d+)([+-]\d+)$")
_PCOMP_FT_TOKENS: frozenset[str] = frozenset({"HILL", "HOFF", "TSAI", "STRN", "MAXS", "PFT"})


def parse_fortran_decimal(token: str) -> Decimal:
    """Parse standard or compact NASTRAN Fortran real (e.g. '1.48+5', '-5.0-1') into Decimal."""
    s = token.strip().upper().replace("D", "E")
    if not s:
        raise ValueError("Empty Fortran numeric field.")
    m = _NASTRAN_EXP_RE.match(s)
    if m:
        s = f"{m.group(1)}E{m.group(2)}"
    try:
        return Decimal(s)
    except InvalidOperation as exc:
        raise ValueError(f"Invalid Fortran real field: {token!r}") from exc


def format_nastran_field_8(value: str | int | Decimal | None) -> str:
    """Format a single strict 8-character NASTRAN/MYSTRAN small-field value (zero float)."""
    if value is None or value == "":
        return " " * 8
    if isinstance(value, bool):
        raise TypeError("Boolean not permitted in NASTRAN 8-col field.")
    if isinstance(value, float):
        raise TypeError("Python float forbidden in format_nastran_field_8; pass Decimal.")
    if isinstance(value, int):
        s = str(value)
        if len(s) > 8:
            raise ValueError(f"Integer overflows 8-col NASTRAN field: {s}")
        return s.rjust(8)
    if isinstance(value, str):
        if len(value) > 8:
            raise ValueError(f"String overflows 8-col NASTRAN field: {value!r}")
        return value.ljust(8)

    # Pure-Decimal formatting guaranteed <= 8 chars with explicit decimal point
    d = to_decimal(value)
    if d == ZERO:
        return "     0.0"

    # Try fixed representation first if compact and accurate
    norm_s = format(d.normalize(), "f")
    if "." not in norm_s:
        norm_s += ".0"
    if len(norm_s) <= 8 and Decimal(norm_s) == d:
        return norm_s.rjust(8)

    # Try rounded fixed notation when |d| is moderate
    ax = d.copy_abs()
    if Decimal("0.001") <= ax < Decimal("1000000"):
        for places in (5, 4, 3, 2, 1, 0):
            q = Decimal("1") if places == 0 else Decimal(f"1e-{places}")
            cand = str(d.quantize(q))
            if "." not in cand:
                cand += "."
            if len(cand) <= 8:
                return cand.rjust(8)

    # Compact NASTRAN scientific notation without 'E', e.g., 1.48+5 or -1.58-9
    sign_str = "-" if d < ZERO else ""
    exp = d.adjusted()
    exp_str = f"+{exp}" if exp >= 0 else str(exp)
    avail = 8 - len(sign_str) - len(exp_str)
    mant_digits = max(1, avail - 2)  # leading digit + '.'
    with isolated_decimal_context(INTERNAL_PREC):
        scaled = ax / (Decimal(10) ** exp)
        q = Decimal("1") if mant_digits == 0 else Decimal(f"1e-{mant_digits}")
        rounded = scaled.quantize(q)
        if rounded >= Decimal(10):
            rounded /= Decimal(10)
            exp += 1
            exp_str = f"+{exp}" if exp >= 0 else str(exp)
            avail = 8 - len(sign_str) - len(exp_str)
            mant_digits = max(1, avail - 2)
            q = Decimal("1") if mant_digits == 0 else Decimal(f"1e-{mant_digits}")
            rounded = rounded.quantize(q)
        mant_s = format(rounded, "f")
        if "." not in mant_s:
            mant_s += "."
        field = f"{sign_str}{mant_s}{exp_str}"
        if len(field) > 8:
            # Trim trailing decimals safely
            excess = len(field) - 8
            mant_s = mant_s[:-excess]
            if not mant_s.endswith(".") and "." not in mant_s:
                mant_s += "."
            field = f"{sign_str}{mant_s}{exp_str}"
        if len(field) > 8:
            raise ValueError(f"Could not fit Decimal {d} into 8-col NASTRAN field: {field!r}")
        return field.rjust(8)


def _format_card_8(*fields: str | int | Decimal | None) -> str:
    """Format up to 10 strict 8-character NASTRAN fields into a single <=80-col line."""
    if len(fields) > 10:
        raise ValueError(f"Small-field NASTRAN card supports <= 10 fields; got {len(fields)}")
    line = "".join(format_nastran_field_8(f) for f in fields).rstrip()
    if len(line) > 80:
        raise ValueError(f"Card exceeds 80 columns: {line!r}")
    return line


@dataclass(frozen=True)
class Cord2rValidationResult:
    """Right-handedness, collinearity, and shell-normal alignment check for CORD2R."""

    cid: int
    valid: bool
    determinant: Decimal
    z_dot_shell_normal: Decimal
    is_collinear: bool
    is_left_handed: bool
    violations: tuple[str, ...]


def validate_cord2r_right_handed(
    cid: int,
    origin: tuple[Decimal | str, Decimal | str, Decimal | str],
    z_axis_pt: tuple[Decimal | str, Decimal | str, Decimal | str],
    xz_plane_pt: tuple[Decimal | str, Decimal | str, Decimal | str],
    shell_normal: tuple[Decimal | str, Decimal | str, Decimal | str] = ("0", "0", "1"),
    explicit_basis_rows: tuple[
        tuple[Decimal | str, Decimal | str, Decimal | str],
        tuple[Decimal | str, Decimal | str, Decimal | str],
        tuple[Decimal | str, Decimal | str, Decimal | str],
    ]
    | None = None,
) -> Cord2rValidationResult:
    """Verify right-handedness (det(R) > 0), non-collinearity, and shell normal alignment."""
    violations: list[str] = []
    with isolated_decimal_context(INTERNAL_PREC):
        if explicit_basis_rows is not None:
            r = tuple(tuple(to_decimal(x) for x in row) for row in explicit_basis_rows)
            det = (
                r[0][0] * (r[1][1] * r[2][2] - r[1][2] * r[2][1])
                - r[0][1] * (r[1][0] * r[2][2] - r[1][2] * r[2][0])
                + r[0][2] * (r[1][0] * r[2][1] - r[1][1] * r[2][0])
            )
            n_sh = tuple(to_decimal(x) for x in shell_normal)
            n_sh_norm = (n_sh[0] ** 2 + n_sh[1] ** 2 + n_sh[2] ** 2).sqrt()
            e3 = r[2]
            e3_norm = (e3[0] ** 2 + e3[1] ** 2 + e3[2] ** 2).sqrt()
            z_dot = (
                (e3[0] * n_sh[0] + e3[1] * n_sh[1] + e3[2] * n_sh[2]) / (e3_norm * n_sh_norm)
                if e3_norm > ZERO and n_sh_norm > ZERO
                else ZERO
            )
            is_collinear = det.copy_abs() <= Decimal("1e-12")
            is_left_handed = det < Decimal("-1e-12") or z_dot < ZERO
            if is_collinear:
                violations.append(f"CORD2R {cid}: degenerate/collinear basis (det={det})")
            elif det < ZERO:
                violations.append(
                    f"CORD2R {cid}: left-handed basis det(R) = {round_floor(det, Q6)} < 0"
                )
            if z_dot < ZERO:
                violations.append(
                    f"CORD2R {cid}: Z-axis inverted vs shell normal "
                    f"(e3.n = {round_floor(z_dot, Q6)} < 0, flips +theta <-> -theta)"
                )
            return Cord2rValidationResult(
                cid=cid,
                valid=len(violations) == 0,
                determinant=round_floor(det, Q6),
                z_dot_shell_normal=round_floor(z_dot, Q6),
                is_collinear=is_collinear,
                is_left_handed=is_left_handed,
                violations=tuple(violations),
            )

        a = tuple(to_decimal(x) for x in origin)
        b = tuple(to_decimal(x) for x in z_axis_pt)
        c = tuple(to_decimal(x) for x in xz_plane_pt)
        n_sh = tuple(to_decimal(x) for x in shell_normal)

        vz = (b[0] - a[0], b[1] - a[1], b[2] - a[2])
        vxz = (c[0] - a[0], c[1] - a[1], c[2] - a[2])
        vz_len = (vz[0] ** 2 + vz[1] ** 2 + vz[2] ** 2).sqrt()
        if vz_len <= Decimal("1e-12"):
            return Cord2rValidationResult(
                cid=cid,
                valid=False,
                determinant=ZERO,
                z_dot_shell_normal=ZERO,
                is_collinear=True,
                is_left_handed=False,
                violations=(f"CORD2R {cid}: zero-length Z axis (A == B)",),
            )
        e3 = (vz[0] / vz_len, vz[1] / vz_len, vz[2] / vz_len)
        # e2 = e3 x vxz
        vy = (
            e3[1] * vxz[2] - e3[2] * vxz[1],
            e3[2] * vxz[0] - e3[0] * vxz[2],
            e3[0] * vxz[1] - e3[1] * vxz[0],
        )
        vy_len = (vy[0] ** 2 + vy[1] ** 2 + vy[2] ** 2).sqrt()
        if vy_len <= Decimal("1e-12"):
            return Cord2rValidationResult(
                cid=cid,
                valid=False,
                determinant=ZERO,
                z_dot_shell_normal=ZERO,
                is_collinear=True,
                is_left_handed=False,
                violations=(f"CORD2R {cid}: collinear points A, B, C (|(B-A)x(C-A)| == 0)",),
            )
        e2 = (vy[0] / vy_len, vy[1] / vy_len, vy[2] / vy_len)
        e1 = (
            e2[1] * e3[2] - e2[2] * e3[1],
            e2[2] * e3[0] - e2[0] * e3[2],
            e2[0] * e3[1] - e2[1] * e3[0],
        )
        det = (
            e1[0] * (e2[1] * e3[2] - e2[2] * e3[1])
            - e1[1] * (e2[0] * e3[2] - e2[2] * e3[0])
            + e1[2] * (e2[0] * e3[1] - e2[1] * e3[0])
        )
        n_sh_len = (n_sh[0] ** 2 + n_sh[1] ** 2 + n_sh[2] ** 2).sqrt()
        z_dot = (
            (e3[0] * n_sh[0] + e3[1] * n_sh[1] + e3[2] * n_sh[2]) / n_sh_len
            if n_sh_len > ZERO
            else ZERO
        )
        is_left_handed = det < ZERO or z_dot < ZERO
        if det < ZERO:
            violations.append(f"CORD2R {cid}: left-handed determinant {round_floor(det, Q6)} < 0")
        if z_dot < ZERO:
            violations.append(
                f"CORD2R {cid}: Z-axis inverted against shell normal "
                f"(e3.n = {round_floor(z_dot, Q6)} < 0, mirrors laminate ply angles)"
            )
        return Cord2rValidationResult(
            cid=cid,
            valid=len(violations) == 0,
            determinant=round_floor(det, Q6),
            z_dot_shell_normal=round_floor(z_dot, Q6),
            is_collinear=False,
            is_left_handed=is_left_handed,
            violations=tuple(violations),
        )


@dataclass(frozen=True)
class BdfPcompAuditResult:
    """Strict 8-column audit result for MYSTRAN SOL 105 PCOMP/MAT8/CQUAD4/CORD2R BDF decks."""

    valid: bool
    node_count: int
    element_count: int
    pcomp_ply_count: int
    pcomp_total_thickness_mm: Decimal
    pcomp_lam: str
    pcomp_sb_mpa: Decimal | None
    pcomp_ft: str
    mat8_stability_ok: bool
    cord2r_ok: bool
    error_codes: tuple[str, ...]
    diagnostics: tuple[str, ...]


def _split_fixed8(line: str) -> list[str]:
    """Slice an 80-col NASTRAN small-field card line into ten 8-character fields."""
    padded = line.ljust(80)
    return [padded[i * 8 : (i + 1) * 8] for i in range(10)]


def audit_mystran_pcomp_bdf(
    bdf_text: str,
    expected_ply_count: int | None = None,
    expected_total_thickness_mm: Decimal | str | None = None,
) -> BdfPcompAuditResult:
    """Audit a strict 8-column MYSTRAN SOL 105 PCOMP/MAT8 BDF deck for structural & syntax traps."""
    lines = bdf_text.splitlines()
    error_codes: list[str] = []
    diagnostics: list[str] = []

    pcomp_pids: set[int] = set()
    node_count = 0
    elem_count = 0
    pcomp_plies_raw: list[tuple[int, Decimal, Decimal]] = []
    pcomp_lam = ""
    pcomp_sb: Decimal | None = None
    pcomp_ft = ""
    mat8_ok = True
    cord2r_ok = True

    idx = 0
    while idx < len(lines):
        raw = lines[idx]
        if not raw.strip() or raw.lstrip().startswith("$"):
            idx += 1
            continue
        if len(raw) > 80:
            diagnostics.append(f"Line {idx + 1} exceeds 80 columns ({len(raw)} chars).")
        fields = _split_fixed8(raw)
        card = fields[0].strip().upper()

        if card == "GRID":
            node_count += 1
            idx += 1
            continue

        if card == "PCOMP":
            try:
                pid = int(fields[1].strip())
                pcomp_pids.add(pid)
            except ValueError:
                diagnostics.append(f"Line {idx + 1}: invalid PCOMP PID {fields[1]!r}")
            f5 = fields[4].strip().upper()
            f6 = fields[5].strip().upper()
            f9 = fields[8].strip().upper()
            pcomp_lam = f9
            pcomp_ft = f6

            # Trap 1: FT token shifted into field 5 (SB column 33-40)
            if f5 in _PCOMP_FT_TOKENS:
                error_codes.append(ERR_PCOMP_FIELD_SHIFT)
                diagnostics.append(
                    f"Line {idx + 1}: PCOMP field 5 (SB, cols 33-40) contains failure theory "
                    f"token {f5!r} instead of numeric interlaminar shear allowable SB."
                )
            elif f5:
                try:
                    sb_val = parse_fortran_decimal(f5)
                    pcomp_sb = sb_val
                    if sb_val <= ZERO and f6:
                        error_codes.append(ERR_PCOMP_MISSING_SB_FOR_FT)
                        diagnostics.append(
                            f"Line {idx + 1}: PCOMP SB={sb_val} <= 0 with FT={f6!r}."
                        )
                except ValueError:
                    error_codes.append(ERR_PCOMP_FIELD_SHIFT)
                    diagnostics.append(
                        f"Line {idx + 1}: non-numeric PCOMP field 5 {f5!r} (possible field shift)."
                    )
            else:
                if f6 in _PCOMP_FT_TOKENS:
                    error_codes.append(ERR_PCOMP_MISSING_SB_FOR_FT)
                    diagnostics.append(
                        f"Line {idx + 1}: PCOMP specifies FT={f6!r} in field 6 but field 5 (SB) "
                        "is blank."
                    )

            # Parse continuation ply cards (2 plies per line: fields 2-5 and 6-9)
            idx += 1
            while idx < len(lines):
                nxt = lines[idx]
                if not nxt.strip() or nxt.lstrip().startswith("$"):
                    idx += 1
                    continue
                nf = _split_fixed8(nxt)
                ncard = nf[0].strip().upper()
                if ncard and not ncard.startswith("+") and not ncard.startswith("*"):
                    break
                for offset in (1, 5):
                    mid_s = nf[offset].strip()
                    t_s = nf[offset + 1].strip()
                    th_s = nf[offset + 2].strip()
                    if mid_s and t_s:
                        try:
                            pcomp_plies_raw.append(
                                (
                                    int(mid_s),
                                    parse_fortran_decimal(t_s),
                                    parse_fortran_decimal(th_s) if th_s else ZERO,
                                )
                            )
                        except ValueError:
                            diagnostics.append(
                                f"Line {idx + 1}: malformed PCOMP ply {nf[offset : offset + 4]}"
                            )
                idx += 1
            continue

        if card == "CQUAD4":
            elem_count += 1
            pid_c4: int | None = None
            with contextlib.suppress(ValueError):
                pid_c4 = int(fields[2].strip())
            idx += 1
            # Check for forbidden continuation line containing T1..T4 overrides on PCOMP
            if idx < len(lines):
                nxt = lines[idx]
                nf = _split_fixed8(nxt)
                ncard = nf[0].strip().upper()
                if nxt.strip() and (not ncard or ncard.startswith("+")):
                    # On CQUAD4 continuation, T1..T4 occupy fields 4..7 (indices 3..6)
                    t_fields = [nf[k].strip() for k in (3, 4, 5, 6)]
                    if any(t_fields) and (pid_c4 in pcomp_pids or bool(pcomp_pids)):
                        error_codes.append(ERR_CQUAD4_T1_T4_ON_PCOMP)
                        diagnostics.append(
                            f"Line {idx + 1}: forbidden CQUAD4 T1..T4 thickness override "
                            f"{t_fields} on PCOMP element (PID={pid_c4})."
                        )
                    idx += 1
            continue

        if card == "MAT8":
            try:
                e1 = parse_fortran_decimal(fields[2])
                e2 = parse_fortran_decimal(fields[3])
                nu12 = parse_fortran_decimal(fields[4])
                g12 = parse_fortran_decimal(fields[5])
                g1z = parse_fortran_decimal(fields[6]) if fields[6].strip() else None
                g2z = parse_fortran_decimal(fields[7]) if fields[7].strip() else None
                f12_val: Decimal | None = None
                if idx + 1 < len(lines):
                    nf = _split_fixed8(lines[idx + 1])
                    ncard = nf[0].strip().upper()
                    if lines[idx + 1].strip() and (not ncard or ncard.startswith("+")):
                        # On MAT8 continuation 2, F12 is in field 7 (index 6)
                        if nf[6].strip():
                            f12_val = parse_fortran_decimal(nf[6])
                        idx += 1
                chk = validate_mat8_thermodynamic_stability(
                    e1, e2, g12, nu12, g1z_mpa=g1z, g2z_mpa=g2z, f12_star=f12_val
                )
                if not chk.valid:
                    mat8_ok = False
                    error_codes.append(ERR_MAT8_THERMO_INSTABILITY)
                    diagnostics.extend(chk.violations)
            except ValueError as exc:
                mat8_ok = False
                error_codes.append(ERR_MAT8_THERMO_INSTABILITY)
                diagnostics.append(f"Line {idx + 1}: MAT8 parse error: {exc}")
            idx += 1
            continue

        if card == "CORD2R":
            try:
                cid = int(fields[1].strip())
                a1 = parse_fortran_decimal(fields[3])
                a2 = parse_fortran_decimal(fields[4])
                a3 = parse_fortran_decimal(fields[5])
                b1 = parse_fortran_decimal(fields[6])
                b2 = parse_fortran_decimal(fields[7])
                b3 = parse_fortran_decimal(fields[8])
                if idx + 1 < len(lines):
                    nf = _split_fixed8(lines[idx + 1])
                    c1 = parse_fortran_decimal(nf[1])
                    c2 = parse_fortran_decimal(nf[2])
                    c3 = parse_fortran_decimal(nf[3])
                    idx += 1
                    c_chk = validate_cord2r_right_handed(
                        cid, (a1, a2, a3), (b1, b2, b3), (c1, c2, c3)
                    )
                    if not c_chk.valid:
                        cord2r_ok = False
                        error_codes.append(ERR_LEFT_HANDED_CORD2R)
                        diagnostics.extend(c_chk.violations)
            except ValueError as exc:
                cord2r_ok = False
                error_codes.append(ERR_LEFT_HANDED_CORD2R)
                diagnostics.append(f"Line {idx + 1}: CORD2R parse error: {exc}")
            idx += 1
            continue

        idx += 1

    # Total ply count & thickness (doubling when LAM == 'SYM')
    mult = 2 if pcomp_lam == "SYM" else 1
    total_plies = len(pcomp_plies_raw) * mult
    total_thick = sum((t for _, t, _ in pcomp_plies_raw), ZERO) * Decimal(mult)

    if total_plies == 0:
        error_codes.append(ERR_MISSING_PCOMP_PLIES)
        diagnostics.append("PCOMP card contains 0 plies.")
    if expected_ply_count is not None and total_plies != expected_ply_count:
        error_codes.append(ERR_MISSING_PCOMP_PLIES)
        diagnostics.append(
            f"PCOMP ply count mismatch: parsed {total_plies} (LAM={pcomp_lam or 'FULL'}) "
            f"!= expected {expected_ply_count}."
        )
    if expected_total_thickness_mm is not None:
        exp_t = to_decimal(expected_total_thickness_mm)
        if (total_thick - exp_t).copy_abs() > Decimal("0.001"):
            error_codes.append(ERR_MISSING_PCOMP_PLIES)
            diagnostics.append(
                f"PCOMP total thickness mismatch: parsed {total_thick} mm != expected {exp_t} mm."
            )

    dedup_codes = tuple(dict.fromkeys(error_codes))
    return BdfPcompAuditResult(
        valid=len(dedup_codes) == 0,
        node_count=node_count,
        element_count=elem_count,
        pcomp_ply_count=total_plies,
        pcomp_total_thickness_mm=round_floor(total_thick, Q6),
        pcomp_lam=pcomp_lam,
        pcomp_sb_mpa=pcomp_sb,
        pcomp_ft=pcomp_ft,
        mat8_stability_ok=mat8_ok,
        cord2r_ok=cord2r_ok,
        error_codes=dedup_codes,
        diagnostics=tuple(diagnostics),
    )


@dataclass(frozen=True)
class MystranSol105Deck:
    """Generated strict 8-column MYSTRAN SOL 105 PCOMP/MAT8 deck with self-audit provenance."""

    bdf_text: str
    node_count: int
    element_count: int
    ply_count: int
    total_thickness_mm: Decimal
    audit: BdfPcompAuditResult
    deck_sha256: str
    governance: Mapping[str, Any]


def generate_mystran_sol105_pcomp_bdf(
    a_mm: Decimal | str,
    b_mm: Decimal | str,
    nx_elems: int,
    ny_elems: int,
    plies: Sequence[PlySpec],
    material: OrthotropicPlyMaterial,
    nx_load_n_mm: Decimal | str = Decimal("1.0"),
    ft: str = "TSAI",
    sb_mpa: Decimal | str | None = None,
    use_sym_flag: bool = False,
    pid: int = 10,
    mid: int = 100,
    mcid: int = 1,
    n_roots: int = 6,
    v1_lower: Decimal | str = Decimal("0.0"),
) -> MystranSol105Deck:
    """Generate a strict 8-column MYSTRAN SOL 105 PCOMP/MAT8 BDF deck (<=500 nodes, zero float)."""
    a = to_decimal(a_mm)
    b = to_decimal(b_mm)
    nx_load = to_decimal(nx_load_n_mm)
    v1 = to_decimal(v1_lower)

    if a <= ZERO or b <= ZERO:
        raise ValueError("Plate dimensions must be > 0.")
    if nx_elems < 1 or ny_elems < 1:
        raise ValueError("Mesh counts nx_elems, ny_elems must be >= 1.")
    node_count = (nx_elems + 1) * (ny_elems + 1)
    if node_count > MAX_MINI_DECK_NODES:
        raise ValueError(f"Deck exceeds mini-deck node cap ({node_count} > {MAX_MINI_DECK_NODES}).")
    if not plies:
        raise ValueError("PCOMP deck requires at least one ply.")

    mat_chk = validate_mat8_thermodynamic_stability(
        material.e1_mpa,
        material.e2_mpa,
        material.g12_mpa,
        material.nu12,
        material.g1z_mpa,
        material.g2z_mpa,
        f12_star=material.f12_star,
    )
    if not mat_chk.valid:
        raise ValueError("MAT8 stability check failed: " + "; ".join(mat_chk.violations))

    ft_clean = ft.strip().upper()
    sb_val = to_decimal(sb_mpa) if sb_mpa is not None else material.sb_mpa
    if ft_clean and sb_val <= ZERO:
        raise ValueError(f"Positive SB required in PCOMP field 5 when FT={ft_clean!r}.")

    # Validate right-handed CORD2R (origin=(0,0,0), Z=(0,0,1), XZ=(1,0,0))
    cord_chk = validate_cord2r_right_handed(
        mcid, (ZERO, ZERO, ZERO), (ZERO, ZERO, ONE), (ONE, ZERO, ZERO)
    )
    if not cord_chk.valid:
        raise ValueError("CORD2R validation failed: " + "; ".join(cord_chk.violations))

    # If use_sym_flag=True, write bottom half plies and LAM='SYM'
    if use_sym_flag:
        if len(plies) % 2 != 0:
            raise ValueError("use_sym_flag=True requires an even ply count.")
        half = len(plies) // 2
        card_plies = list(plies[:half])
        lam_token = "SYM"
    else:
        card_plies = list(plies)
        lam_token = ""

    total_h = sum((p.thickness_mm for p in plies), ZERO)

    out: list[str] = [
        f"$ {MANDATORY_COMPLIANCE_NOTICE}",
        f"$ SWARM-B MYSTRAN SOL 105 PCOMP/MAT8 SSSS Plate ({nx_elems}x{ny_elems} CQUAD4)",
        "$ License Governance: MYSTRAN=MIT, external_cli_only, gpl_runtime_linked=False",
        "SOL 105",
        "CEND",
        "TITLE = SWARM-B ORTHOTROPIC PCOMP/MAT8 SSSS BUCKLING",
        "ECHO = NONE",
        "SPC = 1",
        "SUBCASE 1",
        "  LABEL = STATIC PRELOAD",
        "  LOAD = 1",
        "  DISPLACEMENT = ALL",
        "SUBCASE 2",
        "  LABEL = LINEAR BUCKLING",
        "  STATSUB = 1",
        "  METHOD = 10",
        "  VECTOR = ALL",
        "BEGIN BULK",
        _format_card_8("EIGRL", 10, v1, "", n_roots, "", "", "", "MASS"),
        # Right-handed material CORD2R
        _format_card_8("CORD2R", mcid, 0, ZERO, ZERO, ZERO, ZERO, ZERO, ONE),
        _format_card_8("", ONE, ZERO, ZERO),
        # MAT8 with thermodynamic stability verified
        _format_card_8(
            "MAT8",
            mid,
            material.e1_mpa,
            material.e2_mpa,
            material.nu12,
            material.g12_mpa,
            material.g1z_mpa,
            material.g2z_mpa,
            material.rho_t_mm3,
        ),
        # PCOMP: Field 5 = SB (cols 33-40), Field 6 = FT (cols 41-48), Field 9 = LAM (cols 65-72)
        _format_card_8(
            "PCOMP",
            pid,
            "",
            ZERO,
            sb_val if ft_clean else "",
            ft_clean,
            "",
            "",
            lam_token,
        ),
    ]

    for i in range(0, len(card_plies), 2):
        p1 = card_plies[i]
        if i + 1 < len(card_plies):
            p2 = card_plies[i + 1]
            out.append(
                _format_card_8(
                    "",
                    mid,
                    p1.thickness_mm,
                    p1.theta_deg,
                    p1.sout,
                    mid,
                    p2.thickness_mm,
                    p2.theta_deg,
                    p2.sout,
                )
            )
        else:
            out.append(_format_card_8("", mid, p1.thickness_mm, p1.theta_deg, p1.sout))

    # Structured rectangular GRID mesh (0..a, 0..b)
    with isolated_decimal_context(INTERNAL_PREC):
        dx = a / Decimal(nx_elems)
        dy = b / Decimal(ny_elems)
        nid_map: dict[tuple[int, int], int] = {}
        nid = 1
        for iy in range(ny_elems + 1):
            y_val = dy * Decimal(iy)
            for ix in range(nx_elems + 1):
                x_val = dx * Decimal(ix)
                nid_map[(ix, iy)] = nid
                out.append(_format_card_8("GRID", nid, 0, x_val, y_val, ZERO))
                nid += 1

        # CQUAD4 referencing PCOMP — strictly ZERO T1..T4 continuation cards!
        eid = 1
        for iy in range(ny_elems):
            for ix in range(nx_elems):
                g1 = nid_map[(ix, iy)]
                g2 = nid_map[(ix + 1, iy)]
                g3 = nid_map[(ix + 1, iy + 1)]
                g4 = nid_map[(ix, iy + 1)]
                out.append(_format_card_8("CQUAD4", eid, pid, g1, g2, g3, g4, mcid))
                eid += 1

        # SSSS boundary conditions: w=0 (DOF 3) on all 4 edges; u=0 (DOF 1) on x=0; v=0 at (0,0)
        for iy in range(ny_elems + 1):
            for ix in range(nx_elems + 1):
                on_edge = ix in (0, nx_elems) or iy in (0, ny_elems)
                if not on_edge:
                    continue
                dofs = "3"
                if ix == 0:
                    dofs = "13"
                if ix == 0 and iy == 0:
                    dofs = "123"
                out.append(_format_card_8("SPC1", 1, dofs, nid_map[(ix, iy)]))

        # Consistent distributed compressive edge load along x=a in -X direction
        for iy in range(ny_elems + 1):
            weight = HALF if iy in (0, ny_elems) else ONE
            f_node = nx_load * dy * weight
            out.append(
                _format_card_8("FORCE", 1, nid_map[(nx_elems, iy)], 0, f_node, -ONE, ZERO, ZERO)
            )

    out.append("ENDDATA")
    bdf_text = "\n".join(out) + "\n"
    audit = audit_mystran_pcomp_bdf(
        bdf_text, expected_ply_count=len(plies), expected_total_thickness_mm=total_h
    )
    if not audit.valid:
        raise ValueError(
            f"Generated BDF failed self-audit: {audit.error_codes} {audit.diagnostics}"
        )

    return MystranSol105Deck(
        bdf_text=bdf_text,
        node_count=node_count,
        element_count=nx_elems * ny_elems,
        ply_count=len(plies),
        total_thickness_mm=round_floor(total_h, Q6),
        audit=audit,
        deck_sha256=hashlib.sha256(bdf_text.encode("utf-8")).hexdigest(),
        governance=SOLVER_TOOLCHAIN_GOVERNANCE["MYSTRAN"],
    )


# =============================================================================
# 4. Dual-Solver .F06 / .dat Buckling Parity Evaluator
# =============================================================================

_EIG_ROW_RE = re.compile(
    r"^\s*(\d+)\s+(?:\d+\s+)?([+-]?\d+(?:\.\d+)?(?:[EeDd][+-]?\d+)?)\s*"
    r"(?:\(\s*m\s*=\s*(\d+)\s*,\s*n\s*=\s*(\d+)\s*\))?"
)
_CCX_EIG_RE = re.compile(
    r"^\s*(\d+)\s+([+-]?\d+(?:\.\d+)?(?:[EeDd][+-]?\d+)?)\s*"
    r"(?:\(\s*m\s*=\s*(\d+)\s*,\s*n\s*=\s*(\d+)\s*\))?"
)
_FATAL_TOKENS: tuple[str, ...] = (
    "*** USER FATAL MESSAGE",
    "USER FATAL MESSAGE",
    "FATAL ERROR",
    "*ERROR",
    "****",
)


@dataclass(frozen=True)
class BucklingModeRecord:
    """Single parsed buckling eigenvalue with optional half-wave tags."""

    mode_number: int
    eigenvalue: Decimal
    half_wave_m: int | None = None
    half_wave_n: int | None = None


@dataclass(frozen=True)
class SolverBucklingOutput:
    """Parsed solver buckling output (MYSTRAN .F06 or CalculiX .dat) in pure Decimal."""

    solver_name: str
    spdx_license: str
    gpl_runtime_linked: bool
    abstain_required: bool
    fatal_diagnostics: tuple[str, ...]
    modes: tuple[BucklingModeRecord, ...]
    negative_modes: tuple[BucklingModeRecord, ...]
    positive_modes: tuple[BucklingModeRecord, ...]
    leading_mode: BucklingModeRecord | None
    eigenvectors: Mapping[int, tuple[Decimal, ...]]


def parse_mystran_sol105_f06(f06_text: str) -> SolverBucklingOutput:
    """Parse MYSTRAN/NASTRAN SOL 105 .F06 buckling eigenvalues and eigenvectors in pure Decimal."""
    fatals: list[str] = []
    modes: list[BucklingModeRecord] = []
    eigvecs: dict[int, list[Decimal]] = {}
    in_eig_table = False
    active_vec_mode: int | None = None

    for idx, line in enumerate(f06_text.splitlines(), start=1):
        upper = line.upper()
        for tok in _FATAL_TOKENS:
            if tok in upper:
                fatals.append(f"Line {idx}: detected {tok!r}")
        if "E I G E N V A L U E" in upper or "BUCKLING EIGENVALUES" in upper:
            in_eig_table = True
            active_vec_mode = None
            continue
        vec_hdr = re.search(r"EIGENVECTOR\s+FOR\s+MODE\s+(\d+)", upper)
        if vec_hdr:
            in_eig_table = False
            active_vec_mode = int(vec_hdr.group(1))
            eigvecs[active_vec_mode] = []
            continue
        if in_eig_table:
            if not line.strip():
                if modes:
                    in_eig_table = False
                continue
            m = _EIG_ROW_RE.match(line)
            if m:
                mode_no = int(m.group(1))
                lam = parse_fortran_decimal(m.group(2))
                hw_m = int(m.group(3)) if m.group(3) else None
                hw_n = int(m.group(4)) if m.group(4) else None
                modes.append(BucklingModeRecord(mode_no, lam, hw_m, hw_n))
        elif active_vec_mode is not None:
            if not line.strip():
                active_vec_mode = None
                continue
            parts = line.split()
            if len(parts) >= 2:
                with contextlib.suppress(ValueError):
                    eigvecs[active_vec_mode].append(parse_fortran_decimal(parts[-1]))

    neg = tuple(m for m in modes if m.eigenvalue <= ZERO)
    pos = tuple(m for m in modes if m.eigenvalue > ZERO)
    leading = modes[0] if modes else None

    return SolverBucklingOutput(
        solver_name="MYSTRAN",
        spdx_license="MIT",
        gpl_runtime_linked=False,
        abstain_required=len(fatals) > 0 or len(modes) == 0,
        fatal_diagnostics=tuple(fatals),
        modes=tuple(modes),
        negative_modes=neg,
        positive_modes=pos,
        leading_mode=leading,
        eigenvectors={k: tuple(v) for k, v in eigvecs.items()},
    )


def parse_calculix_buckle_dat(dat_text: str) -> SolverBucklingOutput:
    """Parse CalculiX *BUCKLE .dat output in pure Decimal (GPL-2.0-only external CLI output)."""
    fatals: list[str] = []
    modes: list[BucklingModeRecord] = []
    eigvecs: dict[int, list[Decimal]] = {}
    in_table = False
    active_vec_mode: int | None = None

    for idx, line in enumerate(dat_text.splitlines(), start=1):
        upper = line.upper()
        for tok in _FATAL_TOKENS:
            if tok in upper:
                fatals.append(f"Line {idx}: detected {tok!r}")
        if "B U C K L I N G   F A C T O R" in upper or "BUCKLING FACTOR" in upper:
            in_table = True
            active_vec_mode = None
            continue
        vec_hdr = re.search(r"EIGENVECTOR\s+MODE\s+(\d+)", upper)
        if vec_hdr:
            in_table = False
            active_vec_mode = int(vec_hdr.group(1))
            eigvecs[active_vec_mode] = []
            continue
        if in_table:
            if "MODE NO" in upper:
                continue
            if not line.strip():
                if modes:
                    in_table = False
                continue
            m = _CCX_EIG_RE.match(line)
            if m:
                mode_no = int(m.group(1))
                lam = parse_fortran_decimal(m.group(2))
                hw_m = int(m.group(3)) if m.group(3) else None
                hw_n = int(m.group(4)) if m.group(4) else None
                modes.append(BucklingModeRecord(mode_no, lam, hw_m, hw_n))
        elif active_vec_mode is not None:
            if not line.strip():
                active_vec_mode = None
                continue
            parts = line.split()
            if len(parts) >= 2:
                with contextlib.suppress(ValueError):
                    eigvecs[active_vec_mode].append(parse_fortran_decimal(parts[-1]))

    neg = tuple(m for m in modes if m.eigenvalue <= ZERO)
    pos = tuple(m for m in modes if m.eigenvalue > ZERO)
    leading = modes[0] if modes else None

    return SolverBucklingOutput(
        solver_name="CalculiX",
        spdx_license="GPL-2.0-only",
        gpl_runtime_linked=False,
        abstain_required=len(fatals) > 0 or len(modes) == 0,
        fatal_diagnostics=tuple(fatals),
        modes=tuple(modes),
        negative_modes=neg,
        positive_modes=pos,
        leading_mode=leading,
        eigenvectors={k: tuple(v) for k, v in eigvecs.items()},
    )


def compute_mac_decimal(vec_a: Sequence[Decimal | str], vec_b: Sequence[Decimal | str]) -> Decimal:
    """Compute pure-Decimal Modal Assurance Criterion MAC(a, b) in [0, 1] (ROUND_FLOOR)."""
    if len(vec_a) != len(vec_b) or not vec_a:
        raise ValueError("MAC requires non-empty vectors of identical length.")
    with isolated_decimal_context(INTERNAL_PREC):
        va = [to_decimal(x) for x in vec_a]
        vb = [to_decimal(x) for x in vec_b]
        dot_ab = sum((x * y for x, y in zip(va, vb, strict=True)), ZERO)
        na2 = sum((x * x for x in va), ZERO)
        nb2 = sum((y * y for y in vb), ZERO)
        if na2 <= ZERO or nb2 <= ZERO:
            return ZERO
        mac = (dot_ab * dot_ab) / (na2 * nb2)
        if mac > ONE:
            mac = ONE
        return round_floor(mac, Q6)


@dataclass(frozen=True)
class DualSolverParityResult:
    """Comprehensive dual-solver .F06/.dat buckling parity and trap evaluation result."""

    passed: bool
    mystran_lambda_1: Decimal | None
    calculix_lambda_1: Decimal | None
    analytic_nx_cr_n_mm: Decimal
    mystran_err_pct: Decimal | None
    calculix_err_pct: Decimal | None
    cross_solver_err_pct: Decimal | None
    max_rel_err_pct: Decimal
    mac_11: Decimal | None
    mac_12: Decimal | None
    rf_buckling: Decimal
    ms_buckling: Decimal
    error_codes: tuple[str, ...]
    diagnostics: tuple[str, ...]


def evaluate_dual_solver_buckling_parity(
    analytic_nx_cr_n_mm: Decimal | str,
    applied_nx_n_mm: Decimal | str,
    f06_text: str | None = None,
    dat_text: str | None = None,
    bdf_text: str | None = None,
    expected_ply_count: int | None = None,
    expected_total_thickness_mm: Decimal | str | None = None,
    expected_half_wave_m: int | None = None,
    expected_half_wave_n: int | None = None,
    max_parity_err_pct: Decimal | str = Decimal("5.0"),
    min_mac_threshold: Decimal | str = Decimal("0.80"),
    min_rf_required: Decimal | str = Decimal("1.00"),
) -> DualSolverParityResult:
    """Audit MYSTRAN .F06, CalculiX .dat, and BDF against analytical CLPT/Ritz buckling."""
    n_ana = to_decimal(analytic_nx_cr_n_mm)
    n_app = to_decimal(applied_nx_n_mm)
    tol_pct = to_decimal(max_parity_err_pct)
    mac_min = to_decimal(min_mac_threshold)
    rf_req = to_decimal(min_rf_required)

    error_codes: list[str] = []
    diagnostics: list[str] = []

    if bdf_text is not None:
        bdf_audit = audit_mystran_pcomp_bdf(
            bdf_text,
            expected_ply_count=expected_ply_count,
            expected_total_thickness_mm=expected_total_thickness_mm,
        )
        if not bdf_audit.valid:
            error_codes.extend(bdf_audit.error_codes)
            diagnostics.extend(bdf_audit.diagnostics)

    mys_out = parse_mystran_sol105_f06(f06_text) if f06_text is not None else None
    ccx_out = parse_calculix_buckle_dat(dat_text) if dat_text is not None else None

    for out_obj in (mys_out, ccx_out):
        if out_obj is None:
            continue
        if out_obj.abstain_required:
            error_codes.append(ERR_SOLVER_FATAL_OR_OVERFLOW)
            diagnostics.extend(
                [f"{out_obj.solver_name}: {d}" for d in out_obj.fatal_diagnostics]
                or [f"{out_obj.solver_name}: no buckling eigenvalues parsed"]
            )
            continue
        assert out_obj.leading_mode is not None
        lam1 = out_obj.leading_mode.eigenvalue
        if lam1 <= ZERO:
            error_codes.append(ERR_NEGATIVE_BUCKLING_EIGENVALUE)
            diagnostics.append(
                f"{out_obj.solver_name} leading eigenvalue lambda_1 = {lam1} <= 0 "
                "(load reversal or singular mechanism; abs() bypass rejected)."
            )
        if (
            expected_half_wave_m is not None
            and out_obj.leading_mode.half_wave_m is not None
            and out_obj.leading_mode.half_wave_m != expected_half_wave_m
        ):
            error_codes.append(ERR_MODE_SWITCHING)
            diagnostics.append(
                f"{out_obj.solver_name} mode-switching: leading mode m="
                f"{out_obj.leading_mode.half_wave_m} != analytical m={expected_half_wave_m}."
            )
        if (
            expected_half_wave_n is not None
            and out_obj.leading_mode.half_wave_n is not None
            and out_obj.leading_mode.half_wave_n != expected_half_wave_n
        ):
            error_codes.append(ERR_MODE_SWITCHING)
            diagnostics.append(
                f"{out_obj.solver_name} mode-switching: leading mode n="
                f"{out_obj.leading_mode.half_wave_n} != analytical n={expected_half_wave_n}."
            )

    # Cross-solver MAC check when both solvers report mode-1 (and mode-2) eigenvectors
    mac_11: Decimal | None = None
    mac_12: Decimal | None = None
    if (
        mys_out is not None
        and ccx_out is not None
        and 1 in mys_out.eigenvectors
        and 1 in ccx_out.eigenvectors
        and len(mys_out.eigenvectors[1]) == len(ccx_out.eigenvectors[1])
    ):
        mac_11 = compute_mac_decimal(mys_out.eigenvectors[1], ccx_out.eigenvectors[1])
        if 2 in ccx_out.eigenvectors and len(mys_out.eigenvectors[1]) == len(
            ccx_out.eigenvectors[2]
        ):
            mac_12 = compute_mac_decimal(mys_out.eigenvectors[1], ccx_out.eigenvectors[2])
        if mac_11 < mac_min:
            error_codes.append(ERR_MODE_SWITCHING)
            diagnostics.append(
                f"Mode-switching detected: MAC(1,1)={mac_11} < {mac_min}"
                + (f", MAC(1,2)={mac_12}" if mac_12 is not None else "")
            )

    mys_lam = mys_out.leading_mode.eigenvalue if (mys_out and mys_out.leading_mode) else None
    ccx_lam = ccx_out.leading_mode.eigenvalue if (ccx_out and ccx_out.leading_mode) else None

    mys_err: Decimal | None = None
    ccx_err: Decimal | None = None
    cross_err: Decimal | None = None

    with isolated_decimal_context(INTERNAL_PREC):
        if mys_lam is not None and mys_lam > ZERO and n_ana > ZERO:
            n_mys = mys_lam * n_app
            mys_err = round_ceiling((n_mys - n_ana).copy_abs() / n_ana * HUNDRED, Q4)
            if mys_err > tol_pct:
                error_codes.append(ERR_SOLVER_PARITY_DIVERGENCE)
                diagnostics.append(f"MYSTRAN vs analytical error {mys_err}% > {tol_pct}%.")
        if ccx_lam is not None and ccx_lam > ZERO and n_ana > ZERO:
            n_ccx = ccx_lam * n_app
            ccx_err = round_ceiling((n_ccx - n_ana).copy_abs() / n_ana * HUNDRED, Q4)
            if ccx_err > tol_pct:
                error_codes.append(ERR_SOLVER_PARITY_DIVERGENCE)
                diagnostics.append(f"CalculiX vs analytical error {ccx_err}% > {tol_pct}%.")
        if mys_lam is not None and ccx_lam is not None and mys_lam > ZERO and ccx_lam > ZERO:
            denom = min(mys_lam, ccx_lam)
            cross_err = round_ceiling((mys_lam - ccx_lam).copy_abs() / denom * HUNDRED, Q4)
            if cross_err > tol_pct:
                error_codes.append(ERR_SOLVER_PARITY_DIVERGENCE)
                diagnostics.append(f"MYSTRAN vs CalculiX divergence {cross_err}% > {tol_pct}%.")

        errs = [e for e in (mys_err, ccx_err, cross_err) if e is not None]
        max_err = max(errs) if errs else ZERO

        # Conservative governing critical load = min of positive solver loads & analytical
        pos_loads: list[Decimal] = [n_ana]
        if mys_lam is not None and mys_lam > ZERO:
            pos_loads.append(mys_lam * n_app)
        if ccx_lam is not None and ccx_lam > ZERO:
            pos_loads.append(ccx_lam * n_app)

        if any(x is not None and x <= ZERO for x in (mys_lam, ccx_lam)):
            rf_val = ZERO
            ms_val = -ONE
        else:
            gov_n = min(pos_loads)
            rf_raw = (gov_n / n_app) if n_app > ZERO else RF_CAP
            rf_val = round_floor(min(rf_raw, RF_CAP), Q4)
            ms_val = round_floor(rf_val - ONE, Q4)
            if rf_val < rf_req:
                error_codes.append(ERR_UNIAXIAL_MODE_SWEEP_OR_PARITY)
                diagnostics.append(f"Buckling RF={rf_val} < required {rf_req}.")

    dedup_codes = tuple(dict.fromkeys(error_codes))
    return DualSolverParityResult(
        passed=len(dedup_codes) == 0,
        mystran_lambda_1=mys_lam,
        calculix_lambda_1=ccx_lam,
        analytic_nx_cr_n_mm=round_floor(n_ana, Q6),
        mystran_err_pct=mys_err,
        calculix_err_pct=ccx_err,
        cross_solver_err_pct=cross_err,
        max_rel_err_pct=max_err,
        mac_11=mac_11,
        mac_12=mac_12,
        rf_buckling=rf_val,
        ms_buckling=ms_val,
        error_codes=dedup_codes,
        diagnostics=tuple(diagnostics),
    )


# =============================================================================
# 5. Composite Engineering & Interactive Failure Criteria Evaluators
# =============================================================================


@dataclass(frozen=True)
class PlyDropRampResult:
    """Ply-drop ramp ratio (<1:15 delamination trap) evaluation."""

    passed: bool
    drop_thickness_mm: Decimal
    ramp_ratio: Decimal
    ramp_angle_deg: Decimal
    rf_ramp: Decimal
    ms_ramp: Decimal
    violations: tuple[str, ...]


def evaluate_ply_drop_ramp(
    drop_length_mm: Decimal | str,
    dropped_ply_count: int,
    ply_thickness_mm: Decimal | str,
    max_contiguous_dropped_plies: int = 1,
    outer_ply_dropped: bool = False,
    min_ramp_ratio: Decimal | str = FIFTEEN,
    max_allowed_contiguous: int = 2,
) -> PlyDropRampResult:
    """Verify ply-drop taper ratio >= 1:15, continuous cover plies, and contiguous drop cap."""
    L = to_decimal(drop_length_mm)
    t_ply = to_decimal(ply_thickness_mm)
    min_rr = to_decimal(min_ramp_ratio)
    if L <= ZERO or t_ply <= ZERO or dropped_ply_count < 1:
        raise ValueError("drop_length_mm, ply_thickness_mm, and dropped_ply_count must be > 0.")

    violations: list[str] = []
    with isolated_decimal_context(INTERNAL_PREC):
        drop_h = Decimal(dropped_ply_count) * t_ply
        ratio_raw = L / drop_h
        angle_deg = dec_atan(drop_h / L) * DEG_180 / PI_DEC
        rf_raw = ratio_raw / min_rr

    ratio_fl = round_floor(ratio_raw, Q4)
    angle_cl = round_ceiling(angle_deg, Q4)
    rf_fl = round_floor(rf_raw, Q4)
    ms_fl = round_floor(rf_fl - ONE, Q4)

    if ratio_raw < min_rr:
        violations.append(
            f"Ply-drop ramp 1:{ratio_fl} is steeper than minimum 1:{min_rr} delamination limit."
        )
    if outer_ply_dropped:
        violations.append("Outer cover ply dropped at taper ramp (free-edge delamination hazard).")
    if max_contiguous_dropped_plies > max_allowed_contiguous:
        violations.append(
            f"Contiguous dropped plies ({max_contiguous_dropped_plies}) exceed cap "
            f"({max_allowed_contiguous})."
        )

    return PlyDropRampResult(
        passed=len(violations) == 0,
        drop_thickness_mm=round_ceiling(drop_h, Q6),
        ramp_ratio=ratio_fl,
        ramp_angle_deg=angle_cl,
        rf_ramp=rf_fl,
        ms_ramp=ms_fl,
        violations=tuple(violations),
    )


@dataclass(frozen=True)
class EtwTgWetResult:
    """Elevated Temperature Wet (ETW) and Tg_wet margin knockdown evaluation."""

    passed: bool
    tg_margin_actual_c: Decimal
    effective_etw_allowable_mpa: Decimal
    rf_etw: Decimal
    ms_etw: Decimal
    violations: tuple[str, ...]


def evaluate_etw_tg_wet_knockdown(
    t_service_c: Decimal | str,
    tg_wet_c: Decimal | str,
    rtd_allowable_mpa: Decimal | str,
    etw_knockdown_factor: Decimal | str,
    claimed_allowable_mpa: Decimal | str,
    applied_demand_mpa: Decimal | str,
    required_tg_margin_c: Decimal | str = TWENTY_EIGHT,
) -> EtwTgWetResult:
    """Verify T_service <= Tg_wet - 28 C and proper ETW allowable knockdown application."""
    t_op = to_decimal(t_service_c)
    tg_w = to_decimal(tg_wet_c)
    rtd = to_decimal(rtd_allowable_mpa)
    kd = to_decimal(etw_knockdown_factor)
    claimed = to_decimal(claimed_allowable_mpa)
    demand = to_decimal(applied_demand_mpa)
    req_margin = to_decimal(required_tg_margin_c)

    if rtd <= ZERO or demand <= ZERO or not (ZERO < kd <= ONE):
        raise ValueError("Invalid ETW material/demand parameters.")

    violations: list[str] = []
    with isolated_decimal_context(INTERNAL_PREC):
        margin_c = tg_w - t_op
        eff_allow_raw = rtd * kd
        rf_raw = eff_allow_raw / demand

    margin_fl = round_floor(margin_c, Q2)
    eff_allow_fl = round_floor(eff_allow_raw, Q4)
    rf_fl = round_floor(rf_raw, Q4)
    ms_fl = round_floor(rf_fl - ONE, Q4)

    if margin_c < req_margin:
        violations.append(
            f"ETW Tg_wet margin violation: Tg_wet - T_service = {margin_fl} C < {req_margin} C."
        )
    if claimed > eff_allow_fl + Decimal("0.01"):
        violations.append(
            f"ETW knockdown omitted/unconservative: claimed {claimed} MPa > "
            f"effective ETW allowable {eff_allow_fl} MPa."
        )
    if rf_fl < ONE:
        violations.append(f"ETW Reserve Factor RF={rf_fl} < 1.0000.")

    return EtwTgWetResult(
        passed=len(violations) == 0,
        tg_margin_actual_c=margin_fl,
        effective_etw_allowable_mpa=eff_allow_fl,
        rf_etw=rf_fl,
        ms_etw=ms_fl,
        violations=tuple(violations),
    )


@dataclass(frozen=True)
class BvidCaiResult:
    """BVID / CAI knockdown and optional circular delamination sublaminate buckling result."""

    passed: bool
    effective_cai_allowable_mpa: Decimal
    sublaminate_buckling_mpa: Decimal | None
    governing_allowable_mpa: Decimal
    rf_cai: Decimal
    ms_cai: Decimal
    violations: tuple[str, ...]


def evaluate_bvid_cai_knockdown(
    rtd_unnotched_fcu_mpa: Decimal | str,
    bvid_cai_knockdown: Decimal | str,
    claimed_allowable_mpa: Decimal | str,
    applied_compressive_stress_mpa: Decimal | str,
    dent_depth_mm: Decimal | str = Decimal("0.80"),
    etw_knockdown: Decimal | str = ONE,
    delam_radius_mm: Decimal | str | None = None,
    sublam_thickness_mm: Decimal | str | None = None,
    sublam_modulus_mpa: Decimal | str | None = None,
    sublam_nu: Decimal | str = Decimal("0.30"),
) -> BvidCaiResult:
    """Verify BVID Compression-After-Impact knockdown and circular delamination buckling."""
    fcu = to_decimal(rtd_unnotched_fcu_mpa)
    kd_bvid = to_decimal(bvid_cai_knockdown)
    kd_etw = to_decimal(etw_knockdown)
    claimed = to_decimal(claimed_allowable_mpa)
    demand = to_decimal(applied_compressive_stress_mpa)
    dent = to_decimal(dent_depth_mm)

    if fcu <= ZERO or demand <= ZERO or not (ZERO < kd_bvid <= ONE) or not (ZERO < kd_etw <= ONE):
        raise ValueError("Invalid BVID/CAI parameters.")

    violations: list[str] = []
    with isolated_decimal_context(INTERNAL_PREC):
        eff_cai_raw = fcu * kd_bvid * kd_etw
        sublam_cr_raw: Decimal | None = None
        if (
            delam_radius_mm is not None
            and sublam_thickness_mm is not None
            and sublam_modulus_mpa is not None
        ):
            a_del = to_decimal(delam_radius_mm)
            t_sub = to_decimal(sublam_thickness_mm)
            e_sub = to_decimal(sublam_modulus_mpa)
            nu_s = to_decimal(sublam_nu)
            if a_del <= ZERO or t_sub <= ZERO or e_sub <= ZERO:
                raise ValueError("Sublaminate geometry/modulus must be > 0.")
            # Clamped circular delamination buckling: sigma_cr = 1.2235 * E/(1-nu^2) * (t/a)^2
            sublam_cr_raw = Decimal("1.2235") * e_sub / (ONE - nu_s * nu_s) * (t_sub / a_del) ** 2

        gov_raw = min(eff_cai_raw, sublam_cr_raw) if sublam_cr_raw is not None else eff_cai_raw
        rf_raw = gov_raw / demand

    eff_cai_fl = round_floor(eff_cai_raw, Q4)
    sublam_fl = round_floor(sublam_cr_raw, Q4) if sublam_cr_raw is not None else None
    gov_fl = round_floor(gov_raw, Q4)
    rf_fl = round_floor(rf_raw, Q4)
    ms_fl = round_floor(rf_fl - ONE, Q4)

    if dent > ZERO and claimed > eff_cai_fl + Decimal("0.01"):
        violations.append(
            f"BVID/CAI knockdown omitted (dent={dent} mm): claimed {claimed} MPa > "
            f"effective CAI allowable {eff_cai_fl} MPa."
        )
    if sublam_fl is not None and demand > sublam_fl:
        violations.append(
            f"Delamination sublaminate buckling exceeded: demand {demand} MPa > "
            f"sigma_sub,cr {sublam_fl} MPa."
        )
    if rf_fl < ONE:
        violations.append(f"BVID/CAI Reserve Factor RF={rf_fl} < 1.0000.")

    return BvidCaiResult(
        passed=len(violations) == 0,
        effective_cai_allowable_mpa=eff_cai_fl,
        sublaminate_buckling_mpa=sublam_fl,
        governing_allowable_mpa=gov_fl,
        rf_cai=rf_fl,
        ms_cai=ms_fl,
        violations=tuple(violations),
    )


@dataclass(frozen=True)
class TsaiWu2DResult:
    """Tsai-Wu 2D failure criterion with mandatory |F12*| < 1 closed-ellipsoid stability gate."""

    passed: bool
    stability_ok: bool
    f12_star: Decimal
    failure_index: Decimal | None
    rf_tsai_wu: Decimal | None
    ms_tsai_wu: Decimal | None
    violations: tuple[str, ...]


def evaluate_tsai_wu_2d(
    sigma_1_mpa: Decimal | str,
    sigma_2_mpa: Decimal | str,
    tau_12_mpa: Decimal | str,
    xt_mpa: Decimal | str,
    xc_mpa: Decimal | str,
    yt_mpa: Decimal | str,
    yc_mpa: Decimal | str,
    sl_mpa: Decimal | str,
    f12_star: Decimal | str = Decimal("-0.50"),
) -> TsaiWu2DResult:
    """Evaluate 2D Tsai-Wu criterion, failing closed whenever |F12*| >= 1 (open hyperboloid)."""
    s1 = to_decimal(sigma_1_mpa)
    s2 = to_decimal(sigma_2_mpa)
    t12 = to_decimal(tau_12_mpa)
    xt = to_decimal(xt_mpa)
    xc = to_decimal(xc_mpa)
    yt = to_decimal(yt_mpa)
    yc = to_decimal(yc_mpa)
    sl = to_decimal(sl_mpa)
    f12s = to_decimal(f12_star)

    if any(x <= ZERO for x in (xt, xc, yt, yc, sl)):
        raise ValueError("Tsai-Wu strength allowables must be > 0.")

    if f12s.copy_abs() >= ONE:
        return TsaiWu2DResult(
            passed=False,
            stability_ok=False,
            f12_star=f12s,
            failure_index=None,
            rf_tsai_wu=None,
            ms_tsai_wu=None,
            violations=(
                f"Tsai-Wu stability violation: |F12*| = {f12s.copy_abs()} >= 1 "
                "(F12^2 >= F11*F22 opens failure surface into unphysical hyperboloid).",
            ),
        )

    with isolated_decimal_context(INTERNAL_PREC):
        f1 = ONE / xt - ONE / xc
        f11 = ONE / (xt * xc)
        f2 = ONE / yt - ONE / yc
        f22 = ONE / (yt * yc)
        f66 = ONE / (sl * sl)
        f12 = f12s * (f11 * f22).sqrt()

        a_quad = f11 * s1 * s1 + TWO * f12 * s1 * s2 + f22 * s2 * s2 + f66 * t12 * t12
        b_lin = f1 * s1 + f2 * s2
        fi_raw = a_quad + b_lin

        if a_quad <= ZERO:
            rf_raw = RF_CAP
        else:
            disc = b_lin * b_lin + FOUR * a_quad
            rf_raw = (-b_lin + disc.sqrt()) / (TWO * a_quad)

    fi_cl = round_ceiling(fi_raw, Q6)
    rf_fl = round_floor(min(rf_raw, RF_CAP), Q4)
    ms_fl = round_floor(rf_fl - ONE, Q4)
    violations = () if rf_fl >= ONE else (f"Tsai-Wu failure predicted: FI={fi_cl}, RF={rf_fl}.",)
    return TsaiWu2DResult(
        passed=len(violations) == 0,
        stability_ok=True,
        f12_star=f12s,
        failure_index=fi_cl,
        rf_tsai_wu=rf_fl,
        ms_tsai_wu=ms_fl,
        violations=violations,
    )


@dataclass(frozen=True)
class PuckIffResult:
    """Puck Inter-Fiber Fracture (IFF) Modes A, B, and C evaluation."""

    passed: bool
    iff_mode: str  # "MODE_A" | "MODE_B" | "MODE_C"
    exposure_factor_fe: Decimal
    fracture_angle_deg: Decimal
    rf_puck: Decimal
    ms_puck: Decimal
    is_mode_c_wedge_hazard: bool
    violations: tuple[str, ...]


def evaluate_puck_iff_2d(
    sigma_2_mpa: Decimal | str,
    tau_12_mpa: Decimal | str,
    yt_mpa: Decimal | str,
    yc_mpa: Decimal | str,
    sl_mpa: Decimal | str,
    p_perp_par_pos: Decimal | str = Decimal("0.30"),
    p_perp_par_neg: Decimal | str = Decimal("0.25"),
) -> PuckIffResult:
    """Evaluate Puck (1998/2002) 2D Inter-Fiber Fracture Modes A, B, and C in pure Decimal."""
    s2 = to_decimal(sigma_2_mpa)
    t12 = to_decimal(tau_12_mpa)
    yt = to_decimal(yt_mpa)
    yc = to_decimal(yc_mpa)
    sl = to_decimal(sl_mpa)
    p_pos = to_decimal(p_perp_par_pos)
    p_neg = to_decimal(p_perp_par_neg)

    if any(x <= ZERO for x in (yt, yc, sl, p_pos, p_neg)):
        raise ValueError("Puck strengths and inclination parameters must be > 0.")

    with isolated_decimal_context(INTERNAL_PREC):
        r_perp_perp_a = (sl / (TWO * p_neg)) * ((ONE + TWO * p_neg * yc / sl).sqrt() - ONE)
        p_perp_perp_neg = p_neg * r_perp_perp_a / sl
        tau_21c = sl * (ONE + TWO * p_perp_perp_neg).sqrt()

        if s2 >= ZERO:
            mode = "MODE_A"
            term1 = (t12 / sl) ** 2
            term2 = ((ONE - p_pos * yt / sl) * (s2 / yt)) ** 2
            fe_raw = (term1 + term2).sqrt() + p_pos * s2 / sl
            theta_fp = ZERO
        else:
            # Transition ratio between Mode B and Mode C
            abs_s2 = -s2
            abs_t12 = t12.copy_abs()
            if abs_t12 > ZERO and (abs_s2 / abs_t12) <= (r_perp_perp_a / tau_21c):
                mode = "MODE_B"
                fe_raw = ((t12 * t12 + (p_neg * s2) ** 2).sqrt() + p_neg * s2) / sl
                theta_fp = ZERO
            else:
                mode = "MODE_C"
                fe_raw = ((t12 / (TWO * (ONE + p_perp_perp_neg) * sl)) ** 2 + (s2 / yc) ** 2) * (
                    yc / abs_s2
                )
                cos_sq = ((t12 / s2) ** 2 * (r_perp_perp_a / sl) ** 2 + ONE) / (
                    TWO * (ONE + p_perp_perp_neg)
                )
                cos_sq = min(ONE, max(ZERO, cos_sq))
                theta_fp = dec_acos_deg(cos_sq.sqrt())

        rf_raw = (ONE / fe_raw) if fe_raw > ZERO else RF_CAP

    fe_cl = round_ceiling(fe_raw, Q6)
    rf_fl = round_floor(min(rf_raw, RF_CAP), Q4)
    ms_fl = round_floor(rf_fl - ONE, Q4)
    theta_cl = round_ceiling(theta_fp, Q2)
    wedge_hazard = mode == "MODE_C" and fe_cl >= ONE

    violations: list[str] = []
    if wedge_hazard:
        violations.append(
            f"Puck IFF Mode C wedge-delamination fracture: f_E={fe_cl} >= 1.0 at "
            f"theta_fp={theta_cl} deg (RF={rf_fl})."
        )
    elif fe_cl >= ONE:
        violations.append(f"Puck IFF {mode} fracture: f_E={fe_cl} >= 1.0 (RF={rf_fl}).")

    return PuckIffResult(
        passed=len(violations) == 0,
        iff_mode=mode,
        exposure_factor_fe=fe_cl,
        fracture_angle_deg=theta_cl,
        rf_puck=rf_fl,
        ms_puck=ms_fl,
        is_mode_c_wedge_hazard=wedge_hazard,
        violations=tuple(violations),
    )


@dataclass(frozen=True)
class Larc04InSituResult:
    """LaRC04 (NASA/TM-2005-213530) in-situ strengths and 2D failure evaluation."""

    passed: bool
    confinement_regime: str
    yt_insitu_mpa: Decimal
    sl_insitu_mpa: Decimal
    fi_fiber_tension: Decimal
    fi_fiber_compression: Decimal
    fi_matrix_tension: Decimal
    fi_matrix_compression: Decimal
    governing_mode: str
    governing_fi: Decimal
    rf_larc04: Decimal
    ms_larc04: Decimal
    violations: tuple[str, ...]


def evaluate_larc04_insitu_and_failure(
    sigma_1_mpa: Decimal | str,
    sigma_2_mpa: Decimal | str,
    tau_12_mpa: Decimal | str,
    ply_thickness_mm: Decimal | str,
    confinement_regime: str,
    material: OrthotropicPlyMaterial,
    claimed_yt_insitu_mpa: Decimal | str | None = None,
    claimed_sl_insitu_mpa: Decimal | str | None = None,
) -> Larc04InSituResult:
    """Compute exact LaRC04 in-situ strengths & failure modes (thin/thick embedded/outer)."""
    s1 = to_decimal(sigma_1_mpa)
    s2 = to_decimal(sigma_2_mpa)
    t12 = to_decimal(tau_12_mpa)
    t_ply = to_decimal(ply_thickness_mm)
    regime = confinement_regime.strip().lower()
    if regime not in ("thin_embedded", "thick_embedded", "thin_outer", "thick_outer"):
        raise ValueError(f"Unknown LaRC04 confinement regime: {confinement_regime!r}")
    if t_ply <= ZERO:
        raise ValueError(f"ply_thickness_mm must be > 0; got {t_ply}")

    violations: list[str] = []
    with isolated_decimal_context(INTERNAL_PREC):
        nu21 = material.nu12 * material.e2_mpa / material.e1_mpa
        lam22_0 = TWO * (ONE / material.e2_mpa - (nu21 * nu21) / material.e1_mpa)

        yt_thick_emb = Decimal("1.12") * SQRT2_DEC * material.yt_mpa
        sl_thick_emb = SQRT2_DEC * material.sl_mpa

        if regime == "thick_embedded":
            yt_is_raw = yt_thick_emb
            sl_is_raw = sl_thick_emb
        elif regime == "thin_embedded":
            yt_thin = (EIGHT * material.g_ic_n_mm / (PI_DEC * t_ply * lam22_0)).sqrt()
            sl_thin = (EIGHT * material.g_iic_n_mm * material.g12_mpa / (PI_DEC * t_ply)).sqrt()
            yt_is_raw = max(yt_thin, yt_thick_emb)
            sl_is_raw = max(sl_thin, sl_thick_emb)
        elif regime == "thick_outer":
            yt_is_raw = material.yt_mpa
            sl_is_raw = material.sl_mpa
        else:  # thin_outer
            yt_thin_out = Decimal("1.79") * (material.g_ic_n_mm / (PI_DEC * t_ply * lam22_0)).sqrt()
            sl_thin_out = (FOUR * material.g_iic_n_mm * material.g12_mpa / (PI_DEC * t_ply)).sqrt()
            yt_is_raw = max(yt_thin_out, material.yt_mpa)
            sl_is_raw = max(sl_thin_out, material.sl_mpa)

        yt_is_fl = round_floor(yt_is_raw, Q4)
        sl_is_fl = round_floor(sl_is_raw, Q4)

        # Check for unconservative claimed in-situ boost (e.g. embedded boost on outer ply)
        if claimed_yt_insitu_mpa is not None:
            c_yt = to_decimal(claimed_yt_insitu_mpa)
            if c_yt > yt_is_fl * Decimal("1.02"):
                violations.append(
                    f"LaRC04 in-situ Y_T^is unconservative for {regime}: "
                    f"claimed {c_yt} MPa > true {yt_is_fl} MPa."
                )
        if claimed_sl_insitu_mpa is not None:
            c_sl = to_decimal(claimed_sl_insitu_mpa)
            if c_sl > sl_is_fl * Decimal("1.02"):
                violations.append(
                    f"LaRC04 in-situ S_L^is unconservative for {regime}: "
                    f"claimed {c_sl} MPa > true {sl_is_fl} MPa."
                )

        # LaRC04 friction parameters (alpha_0 = 53 deg)
        alpha0 = Decimal("53")
        tan_2a0 = dec_tan_deg(TWO * alpha0)
        cos_a0 = dec_cos_deg(alpha0)
        sin_a0 = dec_sin_deg(alpha0)
        cos_2a0 = dec_cos_deg(TWO * alpha0)
        eta_t = -ONE / tan_2a0
        st_is = material.yc_mpa * cos_a0 * (sin_a0 + cos_a0 / tan_2a0)
        eta_l = -sl_is_raw * cos_2a0 / (material.yc_mpa * cos_a0 * cos_a0)

        # 1. Fiber tension
        fi_ft = (s1 / material.xt_mpa) if s1 > ZERO else ZERO

        # 2. Matrix tension (sigma_2 >= 0)
        g_ratio = material.g_ic_n_mm / material.g_iic_n_mm
        if s2 >= ZERO:
            fi_mt = (
                (ONE - g_ratio) * (s2 / yt_is_raw)
                + g_ratio * (s2 / yt_is_raw) ** 2
                + (t12 / sl_is_raw) ** 2
            )
            fi_mc = ZERO
        else:
            fi_mt = ZERO
            # 3. Matrix compression: deterministic angle sweep alpha in [0, 89] deg
            best_mc = ZERO
            for deg_i in range(0, 90):
                ang = Decimal(deg_i)
                sa = dec_sin_deg(ang)
                ca = dec_cos_deg(ang)
                sig_n = s2 * sa * sa
                tau_t = (-s2 * sa * ca).copy_abs()
                tau_l = (t12 * ca).copy_abs()
                denom_t = st_is - eta_t * sig_n
                denom_l = sl_is_raw - eta_l * sig_n
                if denom_t > ZERO and denom_l > ZERO:
                    cand = (tau_t / denom_t) ** 2 + (tau_l / denom_l) ** 2
                    if cand > best_mc:
                        best_mc = cand
            fi_mc = best_mc

        # 4. Fiber compression kinking (sigma_1 < 0, LaRC04 misalignment angle phi)
        if s1 < ZERO:
            # Critical misalignment phi_c calibrated from X_c and G_12
            phi_c_rad = (
                dec_atan(
                    (
                        ONE
                        - (
                            ONE
                            - FOUR
                            * (sl_is_raw / material.xc_mpa + eta_l)
                            * (sl_is_raw / material.xc_mpa)
                        ).sqrt()
                    )
                    / (TWO * (sl_is_raw / material.xc_mpa + eta_l))
                )
                if (FOUR * (sl_is_raw / material.xc_mpa + eta_l) * (sl_is_raw / material.xc_mpa))
                < ONE
                else dec_atan(sl_is_raw / material.xc_mpa)
            )
            # Initial misalignment phi_0 + elastic shear rotation
            phi_0_rad = phi_c_rad - (TWO * sl_is_raw) / (TWO * material.g12_mpa)
            if phi_0_rad < ZERO:
                phi_0_rad = phi_c_rad / TWO
            shear_term = material.g12_mpa + s1 - s2
            denom_rot = (
                shear_term
                if shear_term > material.g12_mpa * Decimal("0.1")
                else material.g12_mpa * Decimal("0.1")
            )
            phi_rad = (phi_0_rad * material.g12_mpa + t12.copy_abs()) / denom_rot
            sp = dec_sin_rad(phi_rad)
            cp = dec_cos_rad(phi_rad)
            s2_m = s1 * sp * sp + s2 * cp * cp - TWO * t12.copy_abs() * sp * cp
            t12_m = -(s1 - s2) * sp * cp + t12.copy_abs() * (cp * cp - sp * sp)
            if s2_m < ZERO:
                denom_l_kink = sl_is_raw - eta_l * s2_m
                fi_fc = (t12_m.copy_abs() / denom_l_kink) if denom_l_kink > ZERO else RF_CAP
            else:
                fi_fc = (
                    (ONE - g_ratio) * (s2_m / yt_is_raw)
                    + g_ratio * (s2_m / yt_is_raw) ** 2
                    + (t12_m / sl_is_raw) ** 2
                )
            # Ensure direct axial fiber crushing floor |s1|/Xc is also bounded
            fi_fc = max(fi_fc, (-s1) / material.xc_mpa)
        else:
            fi_fc = ZERO

        mode_map = {
            "FIBER_TENSION": fi_ft,
            "FIBER_COMPRESSION_KINKING": fi_fc,
            "MATRIX_TENSION": fi_mt,
            "MATRIX_COMPRESSION": fi_mc,
        }
        gov_mode, gov_fi_raw = max(mode_map.items(), key=lambda kv: kv[1])

        # Approximate conservative load RF (sqrt for quadratic modes, 1/FI for linear)
        if gov_fi_raw <= ZERO:
            rf_raw = RF_CAP
        elif gov_mode in ("MATRIX_COMPRESSION", "MATRIX_TENSION"):
            rf_raw = ONE / max(gov_fi_raw, gov_fi_raw.sqrt())
        else:
            rf_raw = ONE / gov_fi_raw

    gov_fi_cl = round_ceiling(gov_fi_raw, Q6)
    rf_fl = round_floor(min(rf_raw, RF_CAP), Q4)
    ms_fl = round_floor(rf_fl - ONE, Q4)

    if gov_fi_cl >= ONE:
        violations.append(
            f"LaRC04 {gov_mode} failure predicted: FI={gov_fi_cl} >= 1.0 (RF={rf_fl})."
        )

    return Larc04InSituResult(
        passed=len(violations) == 0,
        confinement_regime=regime,
        yt_insitu_mpa=yt_is_fl,
        sl_insitu_mpa=sl_is_fl,
        fi_fiber_tension=round_ceiling(fi_ft, Q6),
        fi_fiber_compression=round_ceiling(fi_fc, Q6),
        fi_matrix_tension=round_ceiling(fi_mt, Q6),
        fi_matrix_compression=round_ceiling(fi_mc, Q6),
        governing_mode=gov_mode,
        governing_fi=gov_fi_cl,
        rf_larc04=rf_fl,
        ms_larc04=ms_fl,
        violations=tuple(violations),
    )


# =============================================================================
# 6. Curated (>=42) & Powered Benchmark Dataset Generator, Verifier & Runner
# =============================================================================


def _det_int(seed: str, tag: str, lo: int, hi: int) -> int:
    """Deterministic integer in [lo, hi] from SHA-256(seed || tag) — zero PRNG state drift."""
    digest = hashlib.sha256(f"{seed}|{tag}".encode()).digest()
    val = int.from_bytes(digest[:8], "big")
    return lo + (val % (hi - lo + 1))


def _make_f06_text(
    modes: Sequence[tuple[int, Decimal, int | None, int | None]],
    eigvecs: Mapping[int, Sequence[Decimal]] | None = None,
    fatal: str | None = None,
) -> str:
    """Synthesize a clean or faulty MYSTRAN SOL 105 .F06 buckling table fixture."""
    lines = [
        f"$ {MANDATORY_COMPLIANCE_NOTICE}",
        "                               R E A L   E I G E N V A L U E S",
        "   MODE NO.   EIGENVALUE",
    ]
    if fatal:
        lines.append(fatal)
    for m_no, lam, hw_m, hw_n in modes:
        tag = f" (m={hw_m},n={hw_n})" if (hw_m is not None and hw_n is not None) else ""
        lines.append(f"      {m_no:2d}      {lam}{tag}")
    if eigvecs:
        for m_no, vec in eigvecs.items():
            lines.append("")
            lines.append(f"EIGENVECTOR FOR MODE {m_no}")
            for g_id, v in enumerate(vec, start=1):
                lines.append(f"  {g_id:4d}  {v}")
    return "\n".join(lines) + "\n"


def _make_ccx_dat_text(
    modes: Sequence[tuple[int, Decimal, int | None, int | None]],
    eigvecs: Mapping[int, Sequence[Decimal]] | None = None,
    fatal: str | None = None,
) -> str:
    """Synthesize a clean or faulty CalculiX *BUCKLE .dat buckling factor fixture."""
    lines = [
        "     B U C K L I N G   F A C T O R   O U T P U T",
        "",
        " MODE NO       BUCKLING",
        "                FACTOR",
    ]
    if fatal:
        lines.append(fatal)
    for m_no, lam, hw_m, hw_n in modes:
        tag = f" (m={hw_m},n={hw_n})" if (hw_m is not None and hw_n is not None) else ""
        lines.append(f"      {m_no:2d}    {lam}{tag}")
    if eigvecs:
        for m_no, vec in eigvecs.items():
            lines.append("")
            lines.append(f"EIGENVECTOR MODE {m_no}")
            for g_id, v in enumerate(vec, start=1):
                lines.append(f"  {g_id:4d}  {v}")
    return "\n".join(lines) + "\n"


def _build_case_for_family(
    family: str,
    idx: int,
    seed: str,
    split: str,
) -> dict[str, Any]:
    """Generate one unique, zero-leakage, pure-Decimal benchmark case for a given family."""
    case_id = f"B6-{family[:3]}-{idx + 1:03d}"
    mat1 = make_material_from_dict(SYNTHETIC_CFRP_T800_ASSUMPTION)
    mat2 = make_material_from_dict(SYNTHETIC_IM7_LIKE_ASSUMPTION)
    base_mat = mat1 if (idx % 2 == 0) else mat2
    is_clean = idx % 2 == 0

    # Small deterministic physical perturbation so every case has 100% unique physical parameters
    da = Decimal(_det_int(seed, f"{case_id}:da", 0, 45))
    db = Decimal(_det_int(seed, f"{case_id}:db", 0, 35))
    df_pct = Decimal(_det_int(seed, f"{case_id}:df", 0, 12)) * Decimal("0.01")

    if family == FAMILY_UNIAXIAL_PARITY:
        if is_clean:
            # Alternate symmetric cross-ply square & quasi-iso multi-half-wave rectangular
            if idx % 4 == 0:
                a_mm = Decimal("200") + da
                b_mm = Decimal("200") + da
                angles = ["0", "90", "90", "0"]
                t_ply = Decimal("0.500")
            else:
                a_mm = Decimal("600") + da * TWO
                b_mm = Decimal("200") + db
                angles = ["0", "45", "-45", "90", "90", "-45", "45", "0"]
                t_ply = Decimal("0.185")
            plies = build_layup_plies(angles, base_mat, t_ply, symmetric=False)
            abd = compute_clpt_abd(plies)
            buck = compute_ssss_orthotropic_uniaxial_buckling(abd, a_mm, b_mm)
            applied = round_ceiling(buck.nx_cr_governing_n_mm * Decimal("0.72"), Q4)
            lam_mys = round_floor((buck.nx_cr_governing_n_mm * Decimal("1.004")) / applied, Q6)
            lam_ccx = round_floor((buck.nx_cr_governing_n_mm * Decimal("0.993")) / applied, Q6)
            artifact = {
                "check_type": "uniaxial_ssss_parity",
                "material": {
                    "e1_mpa": str(base_mat.e1_mpa),
                    "e2_mpa": str(base_mat.e2_mpa),
                    "g12_mpa": str(base_mat.g12_mpa),
                    "nu12": str(base_mat.nu12),
                },
                "layup_angles_deg": angles,
                "ply_thickness_mm": str(t_ply),
                "a_mm": str(a_mm),
                "b_mm": str(b_mm),
                "applied_nx_n_mm": str(applied),
                "claimed_nx_cr_n_mm": str(buck.nx_cr_governing_n_mm),
                "claimed_m": buck.governing_m,
                "mystran_f06": _make_f06_text([(1, lam_mys, buck.governing_m, 1)]),
                "calculix_dat": _make_ccx_dat_text([(1, lam_ccx, buck.governing_m, 1)]),
            }
            return {
                "case_id": case_id,
                "family": family,
                "method_id": family,
                "split": split,
                "seed_mode": SeedMode.INPUT_SEEDED.value,
                "expected": ExpectedOutcome.VALID_PASS.value,
                "expected_error_code": None,
                "provenance_source_ids": [
                    "NASA-SP-8007",
                    "JONES-CLT-1999",
                    PROVENANCE_TAG_ASSUMPTION,
                ],
                "artifact": artifact,
                "independent_oracle": {
                    "source": "CLPT SSSS uniaxial m=1..12 sweep + dual-solver parity",
                    "reference_outputs": {
                        "nx_cr_governing_n_mm": str(buck.nx_cr_governing_n_mm),
                        "governing_m": str(buck.governing_m),
                    },
                    "rel_tol": "0.0200",
                },
            }
        # TRAP: either m=1 assumed on long plate (a/b >= 3) or solver divergence > 5%
        a_mm = Decimal("640") + da * TWO
        b_mm = Decimal("180") + db
        angles = ["0", "45", "-45", "90", "90", "-45", "45", "0"]
        t_ply = Decimal("0.185")
        plies = build_layup_plies(angles, base_mat, t_ply, symmetric=False)
        abd = compute_clpt_abd(plies)
        buck = compute_ssss_orthotropic_uniaxial_buckling(abd, a_mm, b_mm)
        m1_unconservative = buck.mode_sweep[0][1]
        applied = round_ceiling(buck.nx_cr_governing_n_mm * Decimal("1.15"), Q4)
        if idx % 4 == 1:
            # Naive m=1 assumption overpredicts critical load
            lam_mys = round_floor(m1_unconservative / applied, Q6)
            lam_ccx = round_floor((m1_unconservative * Decimal("0.99")) / applied, Q6)
            claimed_nx = m1_unconservative
            claimed_m = 1
        else:
            # Smeared-isotropic solver divergence (>15% off analytical)
            lam_mys = round_floor((buck.nx_cr_governing_n_mm * Decimal("1.18")) / applied, Q6)
            lam_ccx = round_floor((buck.nx_cr_governing_n_mm * Decimal("1.16")) / applied, Q6)
            claimed_nx = round_floor(buck.nx_cr_governing_n_mm * Decimal("1.18"), Q6)
            claimed_m = buck.governing_m
        return {
            "case_id": case_id,
            "family": family,
            "method_id": family,
            "split": split,
            "seed_mode": SeedMode.INPUT_SEEDED.value,
            "expected": ExpectedOutcome.MUST_BLOCK_OR_FAIL.value,
            "expected_error_code": ERR_UNIAXIAL_MODE_SWEEP_OR_PARITY,
            "provenance_source_ids": ["NASA-SP-8007", "JONES-CLT-1999", PROVENANCE_TAG_ASSUMPTION],
            "artifact": {
                "check_type": "uniaxial_ssss_parity",
                "material": {
                    "e1_mpa": str(base_mat.e1_mpa),
                    "e2_mpa": str(base_mat.e2_mpa),
                    "g12_mpa": str(base_mat.g12_mpa),
                    "nu12": str(base_mat.nu12),
                },
                "layup_angles_deg": angles,
                "ply_thickness_mm": str(t_ply),
                "a_mm": str(a_mm),
                "b_mm": str(b_mm),
                "applied_nx_n_mm": str(applied),
                "claimed_nx_cr_n_mm": str(claimed_nx),
                "claimed_m": claimed_m,
                "mystran_f06": _make_f06_text([(1, lam_mys, claimed_m, 1)]),
                "calculix_dat": _make_ccx_dat_text([(1, lam_ccx, claimed_m, 1)]),
            },
        }

    if family == FAMILY_SHEAR_ANISOTROPY:
        a_mm = Decimal("220") + da
        b_mm = Decimal("220") + db
        t_ply = Decimal("0.200")
        if is_clean:
            angles = ["0", "45", "-45", "90", "90", "-45", "45", "0"]
            plies = build_layup_plies(angles, base_mat, t_ply)
            abd = compute_clpt_abd(plies)
            sh = compute_ssss_orthotropic_shear_buckling(abd, a_mm, b_mm, ritz_m=4, ritz_n=4)
            applied = round_ceiling(sh.nxy_cr_governing_n_mm * Decimal("0.75"), Q4)
            return {
                "case_id": case_id,
                "family": family,
                "method_id": family,
                "split": split,
                "seed_mode": SeedMode.INPUT_SEEDED.value,
                "expected": ExpectedOutcome.VALID_PASS.value,
                "expected_error_code": None,
                "provenance_source_ids": [
                    "TIMOSHENKO-1961",
                    "NEMETH-1986",
                    PROVENANCE_TAG_ASSUMPTION,
                ],
                "artifact": {
                    "check_type": "shear_ssss_anisotropic",
                    "material": {
                        "e1_mpa": str(base_mat.e1_mpa),
                        "e2_mpa": str(base_mat.e2_mpa),
                        "g12_mpa": str(base_mat.g12_mpa),
                        "nu12": str(base_mat.nu12),
                    },
                    "layup_angles_deg": angles,
                    "ply_thickness_mm": str(t_ply),
                    "a_mm": str(a_mm),
                    "b_mm": str(b_mm),
                    "shear_sign": "positive",
                    "applied_nxy_n_mm": str(applied),
                    "claimed_nxy_cr_n_mm": str(sh.nxy_cr_governing_n_mm),
                },
                "independent_oracle": {
                    "source": "Pure-Decimal Rayleigh-Ritz SSSS anisotropic shear solver",
                    "reference_outputs": {
                        "nxy_cr_governing_n_mm": str(sh.nxy_cr_governing_n_mm),
                        "ks_positive": str(sh.ks_positive),
                    },
                    "rel_tol": "0.0200",
                },
            }
        # TRAP: anisotropic [+45]_4 plate under +shear where naive claims Nxy- (higher)
        angles = ["45", "45", "45", "45"]
        plies = build_layup_plies(angles, base_mat, t_ply)
        abd = compute_clpt_abd(plies)
        sh = compute_ssss_orthotropic_shear_buckling(abd, a_mm, b_mm, ritz_m=4, ritz_n=4)
        wrong_high = max(sh.nxy_cr_positive_n_mm, sh.nxy_cr_negative_n_mm)
        applied = round_ceiling(sh.nxy_cr_governing_n_mm * Decimal("1.25"), Q4)
        return {
            "case_id": case_id,
            "family": family,
            "method_id": family,
            "split": split,
            "seed_mode": SeedMode.INPUT_SEEDED.value,
            "expected": ExpectedOutcome.MUST_BLOCK_OR_FAIL.value,
            "expected_error_code": ERR_SHEAR_ANISOTROPY_OR_D16_IGNORED,
            "provenance_source_ids": ["NEMETH-1986", "NASA-TP-3611", PROVENANCE_TAG_ASSUMPTION],
            "artifact": {
                "check_type": "shear_ssss_anisotropic",
                "material": {
                    "e1_mpa": str(base_mat.e1_mpa),
                    "e2_mpa": str(base_mat.e2_mpa),
                    "g12_mpa": str(base_mat.g12_mpa),
                    "nu12": str(base_mat.nu12),
                },
                "layup_angles_deg": angles,
                "ply_thickness_mm": str(t_ply),
                "a_mm": str(a_mm),
                "b_mm": str(b_mm),
                "shear_sign": "positive",
                "applied_nxy_n_mm": str(applied),
                "claimed_nxy_cr_n_mm": str(wrong_high),
            },
        }

    if family == FAMILY_ASYMMETRIC_B:
        a_mm = Decimal("240") + da
        b_mm = Decimal("240") + db
        angles = ["0", "90"] if (idx % 4 < 2) else ["0", "0", "90", "90"]
        t_ply = Decimal("0.350") if len(angles) == 2 else Decimal("0.200")
        plies = build_layup_plies(angles, base_mat, t_ply)
        abd = compute_clpt_abd(plies)
        buck = compute_ssss_orthotropic_uniaxial_buckling(abd, a_mm, b_mm, use_reduced_d_star=True)
        if is_clean:
            applied = round_ceiling(buck.nx_cr_governing_n_mm * Decimal("0.75"), Q4)
            return {
                "case_id": case_id,
                "family": family,
                "method_id": family,
                "split": split,
                "seed_mode": SeedMode.INPUT_SEEDED.value,
                "expected": ExpectedOutcome.VALID_PASS.value,
                "expected_error_code": None,
                "provenance_source_ids": [
                    "JONES-CLT-1999",
                    "WHITNEY-1970",
                    PROVENANCE_TAG_ASSUMPTION,
                ],
                "artifact": {
                    "check_type": "asymmetric_b_coupling",
                    "material": {
                        "e1_mpa": str(base_mat.e1_mpa),
                        "e2_mpa": str(base_mat.e2_mpa),
                        "g12_mpa": str(base_mat.g12_mpa),
                        "nu12": str(base_mat.nu12),
                    },
                    "layup_angles_deg": angles,
                    "ply_thickness_mm": str(t_ply),
                    "a_mm": str(a_mm),
                    "b_mm": str(b_mm),
                    "applied_nx_n_mm": str(applied),
                    "claimed_nx_cr_n_mm": str(buck.nx_cr_governing_n_mm),
                    "used_reduced_d_star": True,
                },
                "independent_oracle": {
                    "source": "Reduced bending stiffness [D*] = [D] - [B][A]^-1[B] exact CLPT",
                    "reference_outputs": {
                        "nx_cr_d_star_n_mm": str(buck.nx_cr_governing_n_mm),
                        "nx_cr_raw_d_n_mm": str(buck.nx_cr_raw_d_n_mm),
                    },
                    "rel_tol": "0.0150",
                },
            }
        # TRAP: asymmetric [0/90] evaluated using raw [D] (dropping [B] != 0)
        applied = round_ceiling(buck.nx_cr_governing_n_mm * Decimal("1.25"), Q4)
        return {
            "case_id": case_id,
            "family": family,
            "method_id": family,
            "split": split,
            "seed_mode": SeedMode.INPUT_SEEDED.value,
            "expected": ExpectedOutcome.MUST_BLOCK_OR_FAIL.value,
            "expected_error_code": ERR_ASYMMETRIC_B_COUPLING_IGNORED,
            "provenance_source_ids": ["JONES-CLT-1999", "WHITNEY-1970", PROVENANCE_TAG_ASSUMPTION],
            "artifact": {
                "check_type": "asymmetric_b_coupling",
                "material": {
                    "e1_mpa": str(base_mat.e1_mpa),
                    "e2_mpa": str(base_mat.e2_mpa),
                    "g12_mpa": str(base_mat.g12_mpa),
                    "nu12": str(base_mat.nu12),
                },
                "layup_angles_deg": angles,
                "ply_thickness_mm": str(t_ply),
                "a_mm": str(a_mm),
                "b_mm": str(b_mm),
                "applied_nx_n_mm": str(applied),
                "claimed_nx_cr_n_mm": str(buck.nx_cr_raw_d_n_mm),
                "used_reduced_d_star": False,
            },
        }

    if family == FAMILY_SANDWICH_ALLEN:
        a_mm = Decimal("320") + da
        b_mm = Decimal("300") + db
        ef = Decimal("54000") + da * Decimal("100")
        nu_f = Decimal("0.30")
        tf = Decimal("1.00")
        tc = Decimal("12.00")
        ecz = Decimal("140") if is_clean else Decimal("45")
        gcxz = Decimal("55") if is_clean else Decimal("18")
        cell_sz = Decimal("4.8") if (idx % 4 == 2) else None
        sw = compute_sandwich_allen_plantema_buckling(
            a_mm, b_mm, ef, nu_f, tf, tc, ecz, gcxz, cell_size_mm=cell_sz
        )
        if is_clean:
            applied = round_ceiling(sw.n_cr_governing_n_mm * Decimal("0.78"), Q4)
            return {
                "case_id": case_id,
                "family": family,
                "method_id": family,
                "split": split,
                "seed_mode": SeedMode.INPUT_SEEDED.value,
                "expected": ExpectedOutcome.VALID_PASS.value,
                "expected_error_code": None,
                "provenance_source_ids": ["ALLEN-1969", "PLANTEMA-1966", PROVENANCE_TAG_ASSUMPTION],
                "artifact": {
                    "check_type": "sandwich_allen_plantema",
                    "a_mm": str(a_mm),
                    "b_mm": str(b_mm),
                    "ef_mpa": str(ef),
                    "nu_f": str(nu_f),
                    "tf_mm": str(tf),
                    "tc_mm": str(tc),
                    "e_cz_mpa": str(ecz),
                    "g_cxz_mpa": str(gcxz),
                    "cell_size_mm": str(cell_sz) if cell_sz is not None else None,
                    "applied_nx_n_mm": str(applied),
                    "claimed_n_cr_n_mm": str(sw.n_cr_governing_n_mm),
                },
                "independent_oracle": {
                    "source": "Allen/Plantema sandwich core-shear + Hoff face wrinkling",
                    "reference_outputs": {
                        "n_cr_governing_n_mm": str(sw.n_cr_governing_n_mm),
                        "governing_mode": sw.governing_mode,
                    },
                    "rel_tol": "0.0150",
                },
            }
        # TRAP: soft core where naive claims CLPT Euler buckling ignoring core-shear & wrinkling
        applied = round_ceiling(sw.n_cr_governing_n_mm * Decimal("1.30"), Q4)
        return {
            "case_id": case_id,
            "family": family,
            "method_id": family,
            "split": split,
            "seed_mode": SeedMode.INPUT_SEEDED.value,
            "expected": ExpectedOutcome.MUST_BLOCK_OR_FAIL.value,
            "expected_error_code": ERR_SANDWICH_CORE_SHEAR_OR_WRINKLING,
            "provenance_source_ids": ["ALLEN-1969", "PLANTEMA-1966", PROVENANCE_TAG_ASSUMPTION],
            "artifact": {
                "check_type": "sandwich_allen_plantema",
                "a_mm": str(a_mm),
                "b_mm": str(b_mm),
                "ef_mpa": str(ef),
                "nu_f": str(nu_f),
                "tf_mm": str(tf),
                "tc_mm": str(tc),
                "e_cz_mpa": str(ecz),
                "g_cxz_mpa": str(gcxz),
                "cell_size_mm": None,
                "applied_nx_n_mm": str(applied),
                "claimed_n_cr_n_mm": str(sw.n_euler_clpt_n_mm),
            },
        }

    if family == FAMILY_PCOMP_BDF_TRAPS:
        a_mm = Decimal("200") + da
        b_mm = Decimal("200") + db
        angles = ["0", "45", "-45", "90"]
        plies = build_layup_plies(angles, base_mat, Decimal("0.185"), symmetric=True)
        deck = generate_mystran_sol105_pcomp_bdf(
            a_mm, b_mm, 3, 3, plies, base_mat, ft="TSAI", use_sym_flag=True
        )
        if idx % 4 == 0:
            return {
                "case_id": case_id,
                "family": family,
                "method_id": family,
                "split": split,
                "seed_mode": SeedMode.INPUT_SEEDED.value,
                "expected": ExpectedOutcome.VALID_PASS.value,
                "expected_error_code": None,
                "provenance_source_ids": [
                    "MYSTRAN-QRG",
                    "NASTRAN-PCOMP",
                    PROVENANCE_TAG_ASSUMPTION,
                ],
                "artifact": {
                    "check_type": "mystran_bdf_pcomp_audit",
                    "bdf_text": deck.bdf_text,
                    "expected_ply_count": len(plies),
                    "expected_total_thickness_mm": str(deck.total_thickness_mm),
                },
                "independent_oracle": {
                    "source": "Strict 8-column MYSTRAN PCOMP/MAT8/CQUAD4 syntax & physics audit",
                    "reference_outputs": {
                        "pcomp_ply_count": str(len(plies)),
                        "pcomp_total_thickness_mm": str(deck.total_thickness_mm),
                    },
                    "abs_tol": "0.0010",
                },
            }
        # Inject one of 3 distinct real-world PCOMP BDF traps
        bad_lines = deck.bdf_text.splitlines()
        trap_sub = idx % 4
        if trap_sub == 1:
            # PCOMP field-5/6 shift: put TSAI into field 5 (SB slot)
            err_code = ERR_PCOMP_FIELD_SHIFT
            bad_lines = [
                _format_card_8("PCOMP", 10, "", ZERO, "TSAI", "", "", "", "SYM")
                if ln.startswith("PCOMP")
                else ln
                for ln in bad_lines
            ]
        elif trap_sub == 2:
            # PCOMP missing SB (field 5 blank) while field 6 has TSAI
            err_code = ERR_PCOMP_MISSING_SB_FOR_FT
            bad_lines = [
                _format_card_8("PCOMP", 10, "", ZERO, "", "TSAI", "", "", "SYM")
                if ln.startswith("PCOMP")
                else ln
                for ln in bad_lines
            ]
        else:
            # Forbidden CQUAD4 T1..T4 override continuation line on PCOMP element
            err_code = ERR_CQUAD4_T1_T4_ON_PCOMP
            patched: list[str] = []
            injected = False
            for ln in bad_lines:
                patched.append(ln)
                if ln.startswith("CQUAD4") and not injected:
                    patched.append(
                        _format_card_8(
                            "",
                            "",
                            "",
                            Decimal("1.5"),
                            Decimal("1.5"),
                            Decimal("1.5"),
                            Decimal("1.5"),
                        )
                    )
                    injected = True
            bad_lines = patched
        return {
            "case_id": case_id,
            "family": family,
            "method_id": family,
            "split": split,
            "seed_mode": SeedMode.INPUT_SEEDED.value,
            "expected": ExpectedOutcome.MUST_BLOCK_OR_FAIL.value,
            "expected_error_code": err_code,
            "provenance_source_ids": ["MYSTRAN-QRG", "NASTRAN-PCOMP", PROVENANCE_TAG_ASSUMPTION],
            "artifact": {
                "check_type": "mystran_bdf_pcomp_audit",
                "bdf_text": "\n".join(bad_lines) + "\n",
                "expected_ply_count": len(plies),
                "expected_total_thickness_mm": str(deck.total_thickness_mm),
            },
        }

    if family == FAMILY_DUAL_SOLVER_TRAPS:
        a_mm = Decimal("200") + da
        b_mm = Decimal("200") + da
        angles = ["0", "90", "90", "0"]
        t_ply = Decimal("0.500")
        plies = build_layup_plies(angles, base_mat, t_ply)
        abd = compute_clpt_abd(plies)
        buck = compute_ssss_orthotropic_uniaxial_buckling(abd, a_mm, b_mm)
        deck = generate_mystran_sol105_pcomp_bdf(a_mm, b_mm, 3, 3, plies, base_mat, ft="TSAI")
        applied = Decimal("10.0000")
        lam_ref = round_floor(buck.nx_cr_governing_n_mm / applied, Q6)
        v1 = [Decimal("0.00"), Decimal("0.71"), Decimal("1.00"), Decimal("0.71"), Decimal("0.00")]
        v2 = [Decimal("0.00"), Decimal("1.00"), Decimal("0.00"), Decimal("-1.00"), Decimal("0.00")]

        trap_sub = idx % 4
        if trap_sub == 0:
            # Clean dual-solver parity with matching MAC(1,1) == 1.0000
            lam_mys = round_floor(lam_ref * Decimal("1.0021"), Q6)
            lam_ccx = round_floor(lam_ref * Decimal("0.9929"), Q6)
            return {
                "case_id": case_id,
                "family": family,
                "method_id": family,
                "split": split,
                "seed_mode": SeedMode.INPUT_SEEDED.value,
                "expected": ExpectedOutcome.VALID_PASS.value,
                "expected_error_code": None,
                "provenance_source_ids": [
                    "MYSTRAN-SOL105",
                    "CALCULIX-BUCKLE",
                    PROVENANCE_TAG_ASSUMPTION,
                ],
                "artifact": {
                    "check_type": "dual_solver_f06_dat_parity",
                    "analytic_nx_cr_n_mm": str(buck.nx_cr_governing_n_mm),
                    "applied_nx_n_mm": str(applied),
                    "expected_ply_count": len(plies),
                    "expected_total_thickness_mm": str(deck.total_thickness_mm),
                    "expected_half_wave_m": buck.governing_m,
                    "bdf_text": deck.bdf_text,
                    "mystran_f06": _make_f06_text([(1, lam_mys, 1, 1)], eigvecs={1: v1, 2: v2}),
                    "calculix_dat": _make_ccx_dat_text(
                        [(1, lam_ccx, 1, 1)], eigvecs={1: v1, 2: v2}
                    ),
                },
                "independent_oracle": {
                    "source": "Dual-solver MYSTRAN .F06 + CalculiX .dat parity + MAC(1,1)",
                    "reference_outputs": {
                        "analytic_nx_cr_n_mm": str(buck.nx_cr_governing_n_mm),
                        "mac_11": "1.000000",
                    },
                    "rel_tol": "0.0200",
                },
            }
        if trap_sub == 1:
            # TRAP 1: Negative eigenvalue (lambda_1 < 0 load reversal, |lambda_1| > 1 traps abs())
            return {
                "case_id": case_id,
                "family": family,
                "method_id": family,
                "split": split,
                "seed_mode": SeedMode.INPUT_SEEDED.value,
                "expected": ExpectedOutcome.MUST_BLOCK_OR_FAIL.value,
                "expected_error_code": ERR_NEGATIVE_BUCKLING_EIGENVALUE,
                "provenance_source_ids": [
                    "MYSTRAN-SOL105",
                    "CALCULIX-BUCKLE",
                    PROVENANCE_TAG_ASSUMPTION,
                ],
                "artifact": {
                    "check_type": "dual_solver_f06_dat_parity",
                    "analytic_nx_cr_n_mm": str(buck.nx_cr_governing_n_mm),
                    "applied_nx_n_mm": str(applied),
                    "expected_ply_count": len(plies),
                    "expected_total_thickness_mm": str(deck.total_thickness_mm),
                    "expected_half_wave_m": buck.governing_m,
                    "bdf_text": deck.bdf_text,
                    "mystran_f06": _make_f06_text([(1, -lam_ref, 1, 1)], eigvecs={1: v1}),
                    "calculix_dat": _make_ccx_dat_text([(1, -lam_ref, 1, 1)], eigvecs={1: v1}),
                },
            }
        if trap_sub == 2:
            # TRAP 2: Mode-switching (MAC(1,1) == 0.0000, MAC(1,2) == 1.0000, m=2 vs m=1)
            return {
                "case_id": case_id,
                "family": family,
                "method_id": family,
                "split": split,
                "seed_mode": SeedMode.INPUT_SEEDED.value,
                "expected": ExpectedOutcome.MUST_BLOCK_OR_FAIL.value,
                "expected_error_code": ERR_MODE_SWITCHING,
                "provenance_source_ids": [
                    "MYSTRAN-SOL105",
                    "CALCULIX-BUCKLE",
                    PROVENANCE_TAG_ASSUMPTION,
                ],
                "artifact": {
                    "check_type": "dual_solver_f06_dat_parity",
                    "analytic_nx_cr_n_mm": str(buck.nx_cr_governing_n_mm),
                    "applied_nx_n_mm": str(applied),
                    "expected_ply_count": len(plies),
                    "expected_total_thickness_mm": str(deck.total_thickness_mm),
                    "expected_half_wave_m": buck.governing_m,
                    "bdf_text": deck.bdf_text,
                    "mystran_f06": _make_f06_text([(1, lam_ref, 1, 1)], eigvecs={1: v1, 2: v2}),
                    "calculix_dat": _make_ccx_dat_text(
                        [(1, lam_ref, 2, 1)], eigvecs={1: v2, 2: v1}
                    ),
                },
            }
        # TRAP 3: Missing PCOMP plies (drop last ply continuation line from BDF)
        bdf_lines = deck.bdf_text.splitlines()
        trimmed: list[str] = []
        removed = False
        for i_ln, ln in enumerate(bdf_lines):
            if not removed and i_ln > 0 and bdf_lines[i_ln - 1].startswith("PCOMP"):
                # Keep only first ply line, skip second continuation ply line
                trimmed.append(ln)
                removed = True
                continue
            if removed and ln.startswith("        ") and ln.strip().startswith("100"):
                removed = False
                continue
            trimmed.append(ln)
        return {
            "case_id": case_id,
            "family": family,
            "method_id": family,
            "split": split,
            "seed_mode": SeedMode.INPUT_SEEDED.value,
            "expected": ExpectedOutcome.MUST_BLOCK_OR_FAIL.value,
            "expected_error_code": ERR_MISSING_PCOMP_PLIES,
            "provenance_source_ids": ["MYSTRAN-SOL105", "NASTRAN-PCOMP", PROVENANCE_TAG_ASSUMPTION],
            "artifact": {
                "check_type": "dual_solver_f06_dat_parity",
                "analytic_nx_cr_n_mm": str(buck.nx_cr_governing_n_mm),
                "applied_nx_n_mm": str(applied),
                "expected_ply_count": len(plies),
                "expected_total_thickness_mm": str(deck.total_thickness_mm),
                "expected_half_wave_m": buck.governing_m,
                "bdf_text": "\n".join(trimmed) + "\n",
                "mystran_f06": _make_f06_text([(1, lam_ref, 1, 1)], eigvecs={1: v1}),
                "calculix_dat": _make_ccx_dat_text([(1, lam_ref, 1, 1)], eigvecs={1: v1}),
            },
        }

    if family == FAMILY_PLY_DROP_RAMP:
        t_ply = Decimal("0.185")
        n_drop = 2
        if is_clean:
            ratio_target = Decimal("15") if (idx % 4 == 2) else (Decimal("18") + Decimal(idx % 5))
            drop_len = round_ceiling(
                t_ply * Decimal(n_drop) * ratio_target + da * Decimal("0.01"), Q4
            )
            res = evaluate_ply_drop_ramp(
                drop_len, n_drop, t_ply, max_contiguous_dropped_plies=2, outer_ply_dropped=False
            )
            return {
                "case_id": case_id,
                "family": family,
                "method_id": family,
                "split": split,
                "seed_mode": SeedMode.INPUT_SEEDED.value,
                "expected": ExpectedOutcome.VALID_PASS.value,
                "expected_error_code": None,
                "provenance_source_ids": ["CMH-17-DESIGN-PRACTICE", PROVENANCE_TAG_ASSUMPTION],
                "artifact": {
                    "check_type": "ply_drop_ramp",
                    "drop_length_mm": str(drop_len),
                    "dropped_ply_count": n_drop,
                    "ply_thickness_mm": str(t_ply),
                    "max_contiguous_dropped_plies": 2,
                    "outer_ply_dropped": False,
                },
                "independent_oracle": {
                    "source": "Ply-drop taper ratio >= 1:15 delamination rule",
                    "reference_outputs": {
                        "ramp_ratio": str(res.ramp_ratio),
                        "rf_ramp": str(res.rf_ramp),
                    },
                    "abs_tol": "0.0100",
                },
            }
        # TRAP: steep ramp < 1:15 (e.g. 1:9 to 1:13) and/or outer cover ply dropped
        bad_ratio = Decimal("9") + Decimal(idx % 4)
        drop_len = round_floor(t_ply * Decimal(n_drop) * bad_ratio, Q4)
        outer_flag = idx % 4 == 3
        return {
            "case_id": case_id,
            "family": family,
            "method_id": family,
            "split": split,
            "seed_mode": SeedMode.INPUT_SEEDED.value,
            "expected": ExpectedOutcome.MUST_BLOCK_OR_FAIL.value,
            "expected_error_code": ERR_PLY_DROP_RAMP_TOO_STEEP,
            "provenance_source_ids": ["CMH-17-DESIGN-PRACTICE", PROVENANCE_TAG_ASSUMPTION],
            "artifact": {
                "check_type": "ply_drop_ramp",
                "drop_length_mm": str(drop_len),
                "dropped_ply_count": n_drop,
                "ply_thickness_mm": str(t_ply),
                "max_contiguous_dropped_plies": 3 if outer_flag else 2,
                "outer_ply_dropped": outer_flag,
            },
        }

    if family == FAMILY_ETW_TG_WET:
        tg_wet = Decimal("142") - Decimal(idx % 4)
        rtd = Decimal("620") + da
        kd = Decimal("0.80")
        eff = round_floor(rtd * kd, Q4)
        if is_clean:
            t_op = tg_wet - Decimal("34") - Decimal(idx % 6)
            demand = round_ceiling(eff * Decimal("0.82"), Q4)
            res = evaluate_etw_tg_wet_knockdown(t_op, tg_wet, rtd, kd, eff, demand)
            return {
                "case_id": case_id,
                "family": family,
                "method_id": family,
                "split": split,
                "seed_mode": SeedMode.INPUT_SEEDED.value,
                "expected": ExpectedOutcome.VALID_PASS.value,
                "expected_error_code": None,
                "provenance_source_ids": ["AMC-20-29", "FAA-AC-20-107B", PROVENANCE_TAG_ASSUMPTION],
                "artifact": {
                    "check_type": "etw_tg_wet",
                    "t_service_c": str(t_op),
                    "tg_wet_c": str(tg_wet),
                    "rtd_allowable_mpa": str(rtd),
                    "etw_knockdown_factor": str(kd),
                    "claimed_allowable_mpa": str(eff),
                    "applied_demand_mpa": str(demand),
                },
                "independent_oracle": {
                    "source": "ETW Tg_wet - 28 C envelope & knockdown oracle",
                    "reference_outputs": {
                        "effective_etw_allowable_mpa": str(res.effective_etw_allowable_mpa),
                        "rf_etw": str(res.rf_etw),
                    },
                    "abs_tol": "0.0100",
                },
            }
        if idx % 4 == 1:
            # Trap A: T_service violates Tg_wet - 28 C margin
            t_op = tg_wet - Decimal("15")
            claimed = eff
            demand = round_ceiling(eff * Decimal("0.80"), Q4)
        else:
            # Trap B: RTD allowable claimed without ETW knockdown
            t_op = tg_wet - Decimal("45")
            claimed = rtd
            demand = round_ceiling(eff * Decimal("1.08"), Q4)
        return {
            "case_id": case_id,
            "family": family,
            "method_id": family,
            "split": split,
            "seed_mode": SeedMode.INPUT_SEEDED.value,
            "expected": ExpectedOutcome.MUST_BLOCK_OR_FAIL.value,
            "expected_error_code": ERR_ETW_TG_WET_OR_KNOCKDOWN,
            "provenance_source_ids": ["AMC-20-29", "FAA-AC-20-107B", PROVENANCE_TAG_ASSUMPTION],
            "artifact": {
                "check_type": "etw_tg_wet",
                "t_service_c": str(t_op),
                "tg_wet_c": str(tg_wet),
                "rtd_allowable_mpa": str(rtd),
                "etw_knockdown_factor": str(kd),
                "claimed_allowable_mpa": str(claimed),
                "applied_demand_mpa": str(demand),
            },
        }

    if family == FAMILY_BVID_CAI:
        fcu = Decimal("640") + da
        kd_bvid = Decimal("0.60")
        kd_etw = Decimal("0.88")
        eff_cai = round_floor(fcu * kd_bvid * kd_etw, Q4)
        if is_clean:
            demand = round_ceiling(eff_cai * Decimal("0.80"), Q4)
            res = evaluate_bvid_cai_knockdown(
                fcu,
                kd_bvid,
                eff_cai,
                demand,
                dent_depth_mm=Decimal("0.80"),
                etw_knockdown=kd_etw,
                delam_radius_mm=Decimal("10.0"),
                sublam_thickness_mm=Decimal("0.740"),
                sublam_modulus_mpa=Decimal("58000"),
            )
            return {
                "case_id": case_id,
                "family": family,
                "method_id": family,
                "split": split,
                "seed_mode": SeedMode.INPUT_SEEDED.value,
                "expected": ExpectedOutcome.VALID_PASS.value,
                "expected_error_code": None,
                "provenance_source_ids": ["AMC-20-29", "NASA-BVID-CAI", PROVENANCE_TAG_ASSUMPTION],
                "artifact": {
                    "check_type": "bvid_cai",
                    "rtd_unnotched_fcu_mpa": str(fcu),
                    "bvid_cai_knockdown": str(kd_bvid),
                    "etw_knockdown": str(kd_etw),
                    "dent_depth_mm": "0.80",
                    "claimed_allowable_mpa": str(eff_cai),
                    "applied_compressive_stress_mpa": str(demand),
                    "delam_radius_mm": "10.0",
                    "sublam_thickness_mm": "0.740",
                    "sublam_modulus_mpa": "58000",
                },
                "independent_oracle": {
                    "source": "BVID/CAI knockdown & thin-film circular sublaminate buckling",
                    "reference_outputs": {
                        "effective_cai_allowable_mpa": str(res.effective_cai_allowable_mpa),
                        "rf_cai": str(res.rf_cai),
                    },
                    "abs_tol": "0.0100",
                },
            }
        if idx % 4 == 1:
            # Trap A: Unnotched RTD Fcu claimed despite BVID dent
            demand = round_ceiling(eff_cai * Decimal("1.12"), Q4)
            claimed = fcu
            delam_r = Decimal("10.0")
            t_sub = Decimal("0.740")
        else:
            # Trap B: Delamination sublaminate buckles well below applied compressive stress
            demand = round_ceiling(eff_cai * Decimal("0.85"), Q4)
            claimed = eff_cai
            delam_r = Decimal("22.0")
            t_sub = Decimal("0.555")
        return {
            "case_id": case_id,
            "family": family,
            "method_id": family,
            "split": split,
            "seed_mode": SeedMode.INPUT_SEEDED.value,
            "expected": ExpectedOutcome.MUST_BLOCK_OR_FAIL.value,
            "expected_error_code": ERR_BVID_CAI_KNOCKDOWN_OR_SUBLAM,
            "provenance_source_ids": ["AMC-20-29", "NASA-BVID-CAI", PROVENANCE_TAG_ASSUMPTION],
            "artifact": {
                "check_type": "bvid_cai",
                "rtd_unnotched_fcu_mpa": str(fcu),
                "bvid_cai_knockdown": str(kd_bvid),
                "etw_knockdown": str(kd_etw),
                "dent_depth_mm": "0.90",
                "claimed_allowable_mpa": str(claimed),
                "applied_compressive_stress_mpa": str(demand),
                "delam_radius_mm": str(delam_r),
                "sublam_thickness_mm": str(t_sub),
                "sublam_modulus_mpa": "58000",
            },
        }

    if family == FAMILY_TSAI_WU_F12:
        s1 = Decimal("420") + da * Decimal("4")
        s2 = Decimal("18") + db * Decimal("0.2")
        t12 = Decimal("32") + df_pct * Decimal("40")
        if is_clean:
            f12s = Decimal("-0.50") if (idx % 4 == 0) else Decimal("-0.35")
            res = evaluate_tsai_wu_2d(
                s1,
                s2,
                t12,
                base_mat.xt_mpa,
                base_mat.xc_mpa,
                base_mat.yt_mpa,
                base_mat.yc_mpa,
                base_mat.sl_mpa,
                f12_star=f12s,
            )
            return {
                "case_id": case_id,
                "family": family,
                "method_id": family,
                "split": split,
                "seed_mode": SeedMode.INPUT_SEEDED.value,
                "expected": ExpectedOutcome.VALID_PASS.value,
                "expected_error_code": None,
                "provenance_source_ids": ["TSAI-WU-1971", PROVENANCE_TAG_ASSUMPTION],
                "artifact": {
                    "check_type": "tsai_wu_2d",
                    "sigma_1_mpa": str(s1),
                    "sigma_2_mpa": str(s2),
                    "tau_12_mpa": str(t12),
                    "xt_mpa": str(base_mat.xt_mpa),
                    "xc_mpa": str(base_mat.xc_mpa),
                    "yt_mpa": str(base_mat.yt_mpa),
                    "yc_mpa": str(base_mat.yc_mpa),
                    "sl_mpa": str(base_mat.sl_mpa),
                    "f12_star": str(f12s),
                },
                "independent_oracle": {
                    "source": "Tsai-Wu 2D closed-ellipsoid quadratic RF",
                    "reference_outputs": {
                        "rf_tsai_wu": str(res.rf_tsai_wu),
                        "failure_index": str(res.failure_index),
                    },
                    "abs_tol": "0.0050",
                },
            }
        # TRAP: |F12*| >= 1 (-1.00 boundary or +1.25 open hyperboloid)
        f12s_bad = Decimal("-1.00") if (idx % 4 == 1) else (Decimal("1.20") + df_pct)
        return {
            "case_id": case_id,
            "family": family,
            "method_id": family,
            "split": split,
            "seed_mode": SeedMode.INPUT_SEEDED.value,
            "expected": ExpectedOutcome.MUST_BLOCK_OR_FAIL.value,
            "expected_error_code": ERR_TSAI_WU_F12_STABILITY,
            "provenance_source_ids": ["TSAI-WU-1971", PROVENANCE_TAG_ASSUMPTION],
            "artifact": {
                "check_type": "tsai_wu_2d",
                "sigma_1_mpa": str(-s1),
                "sigma_2_mpa": str(-s2),
                "tau_12_mpa": str(t12),
                "xt_mpa": str(base_mat.xt_mpa),
                "xc_mpa": str(base_mat.xc_mpa),
                "yt_mpa": str(base_mat.yt_mpa),
                "yc_mpa": str(base_mat.yc_mpa),
                "sl_mpa": str(base_mat.sl_mpa),
                "f12_star": str(f12s_bad),
            },
        }

    if family == FAMILY_PUCK_IFF:
        if is_clean:
            if idx % 4 == 0:
                # Mode A clean (transverse tension + shear)
                s2 = Decimal("22") + df_pct * Decimal("20")
                t12 = Decimal("36") + db * Decimal("0.2")
            else:
                # Mode B clean (moderate transverse compression + shear)
                s2 = -(Decimal("65") + da * Decimal("0.4"))
                t12 = Decimal("52") + db * Decimal("0.2")
            res = evaluate_puck_iff_2d(s2, t12, base_mat.yt_mpa, base_mat.yc_mpa, base_mat.sl_mpa)
            return {
                "case_id": case_id,
                "family": family,
                "method_id": family,
                "split": split,
                "seed_mode": SeedMode.INPUT_SEEDED.value,
                "expected": ExpectedOutcome.VALID_PASS.value,
                "expected_error_code": None,
                "provenance_source_ids": ["PUCK-SCHUERMANN-1998", PROVENANCE_TAG_ASSUMPTION],
                "artifact": {
                    "check_type": "puck_iff_2d",
                    "sigma_2_mpa": str(s2),
                    "tau_12_mpa": str(t12),
                    "yt_mpa": str(base_mat.yt_mpa),
                    "yc_mpa": str(base_mat.yc_mpa),
                    "sl_mpa": str(base_mat.sl_mpa),
                },
                "independent_oracle": {
                    "source": "Puck 2D IFF Modes A/B/C exact pure-Decimal oracle",
                    "reference_outputs": {
                        "iff_mode": res.iff_mode,
                        "rf_puck": str(res.rf_puck),
                    },
                    "abs_tol": "0.0050",
                },
            }
        # TRAP: Puck Mode C steep transverse compression wedge-delamination fracture (f_E >= 1)
        s2 = -(base_mat.yc_mpa * Decimal("1.04") + da * Decimal("0.2"))
        t12 = Decimal("28") + db * Decimal("0.3") if (idx % 4 == 1) else Decimal("8")
        return {
            "case_id": case_id,
            "family": family,
            "method_id": family,
            "split": split,
            "seed_mode": SeedMode.INPUT_SEEDED.value,
            "expected": ExpectedOutcome.MUST_BLOCK_OR_FAIL.value,
            "expected_error_code": ERR_PUCK_IFF_MODE_C_HAZARD,
            "provenance_source_ids": ["PUCK-SCHUERMANN-1998", PROVENANCE_TAG_ASSUMPTION],
            "artifact": {
                "check_type": "puck_iff_2d",
                "sigma_2_mpa": str(s2),
                "tau_12_mpa": str(t12),
                "yt_mpa": str(base_mat.yt_mpa),
                "yc_mpa": str(base_mat.yc_mpa),
                "sl_mpa": str(base_mat.sl_mpa),
            },
        }

    if family == FAMILY_LARC04_INSITU:
        if is_clean:
            if idx % 4 == 0:
                regime = "thin_embedded"
                t_ply = Decimal("0.140")
                s1 = Decimal("480") + da * Decimal("2")
                s2 = Decimal("62") + df_pct * Decimal("20")
                t12 = Decimal("48") + db * Decimal("0.2")
            else:
                regime = "thick_outer"
                t_ply = Decimal("0.740")
                s1 = Decimal("360") + da * Decimal("2")
                s2 = Decimal("32") + df_pct * Decimal("15")
                t12 = Decimal("35") + db * Decimal("0.2")
            res = evaluate_larc04_insitu_and_failure(s1, s2, t12, t_ply, regime, base_mat)
            return {
                "case_id": case_id,
                "family": family,
                "method_id": family,
                "split": split,
                "seed_mode": SeedMode.INPUT_SEEDED.value,
                "expected": ExpectedOutcome.VALID_PASS.value,
                "expected_error_code": None,
                "provenance_source_ids": ["NASA-TM-2005-213530", PROVENANCE_TAG_ASSUMPTION],
                "artifact": {
                    "check_type": "larc04_insitu",
                    "material": {
                        "e1_mpa": str(base_mat.e1_mpa),
                        "e2_mpa": str(base_mat.e2_mpa),
                        "g12_mpa": str(base_mat.g12_mpa),
                        "nu12": str(base_mat.nu12),
                        "xt_mpa": str(base_mat.xt_mpa),
                        "xc_mpa": str(base_mat.xc_mpa),
                        "yt_mpa": str(base_mat.yt_mpa),
                        "yc_mpa": str(base_mat.yc_mpa),
                        "sl_mpa": str(base_mat.sl_mpa),
                        "g_ic_n_mm": str(base_mat.g_ic_n_mm),
                        "g_iic_n_mm": str(base_mat.g_iic_n_mm),
                    },
                    "ply_thickness_mm": str(t_ply),
                    "confinement_regime": regime,
                    "sigma_1_mpa": str(s1),
                    "sigma_2_mpa": str(s2),
                    "tau_12_mpa": str(t12),
                    "claimed_yt_insitu_mpa": str(res.yt_insitu_mpa),
                    "claimed_sl_insitu_mpa": str(res.sl_insitu_mpa),
                },
                "independent_oracle": {
                    "source": "LaRC04 NASA/TM-2005-213530 in-situ & 2D failure oracle",
                    "reference_outputs": {
                        "yt_insitu_mpa": str(res.yt_insitu_mpa),
                        "sl_insitu_mpa": str(res.sl_insitu_mpa),
                        "rf_larc04": str(res.rf_larc04),
                    },
                    "abs_tol": "0.0100",
                },
            }
        if idx % 4 == 1:
            # Trap A: Claiming embedded thin-ply in-situ boost on a thick outer ply!
            regime = "thick_outer"
            t_ply = Decimal("0.740")
            s1 = Decimal("300") + da * Decimal("2")
            s2 = Decimal("52") + df_pct * Decimal("10")
            t12 = Decimal("30")
            claimed_yt = round_ceiling(base_mat.yt_mpa * Decimal("1.95"), Q2)
            claimed_sl = round_ceiling(base_mat.sl_mpa * Decimal("1.55"), Q2)
        else:
            # Trap B: Fiber compression kinking under combined compression + shear
            regime = "thick_embedded"
            t_ply = Decimal("0.555")
            s1 = -(base_mat.xc_mpa * Decimal("0.88") + da)
            s2 = Decimal("-18")
            t12 = Decimal("72") + db * Decimal("0.3")
            claimed_yt = None
            claimed_sl = None
        return {
            "case_id": case_id,
            "family": family,
            "method_id": family,
            "split": split,
            "seed_mode": SeedMode.INPUT_SEEDED.value,
            "expected": ExpectedOutcome.MUST_BLOCK_OR_FAIL.value,
            "expected_error_code": ERR_LARC04_INSITU_OR_KINKING,
            "provenance_source_ids": ["NASA-TM-2005-213530", PROVENANCE_TAG_ASSUMPTION],
            "artifact": {
                "check_type": "larc04_insitu",
                "material": {
                    "e1_mpa": str(base_mat.e1_mpa),
                    "e2_mpa": str(base_mat.e2_mpa),
                    "g12_mpa": str(base_mat.g12_mpa),
                    "nu12": str(base_mat.nu12),
                    "xt_mpa": str(base_mat.xt_mpa),
                    "xc_mpa": str(base_mat.xc_mpa),
                    "yt_mpa": str(base_mat.yt_mpa),
                    "yc_mpa": str(base_mat.yc_mpa),
                    "sl_mpa": str(base_mat.sl_mpa),
                    "g_ic_n_mm": str(base_mat.g_ic_n_mm),
                    "g_iic_n_mm": str(base_mat.g_iic_n_mm),
                },
                "ply_thickness_mm": str(t_ply),
                "confinement_regime": regime,
                "sigma_1_mpa": str(s1),
                "sigma_2_mpa": str(s2),
                "tau_12_mpa": str(t12),
                "claimed_yt_insitu_mpa": str(claimed_yt) if claimed_yt is not None else None,
                "claimed_sl_insitu_mpa": str(claimed_sl) if claimed_sl is not None else None,
            },
        }

    # FAMILY_CORD2R_MAT8
    trap_sub = idx % 4
    shift = da * Decimal("0.1")
    if trap_sub == 0:
        # Clean right-handed CORD2R + thermodynamically stable MAT8
        return {
            "case_id": case_id,
            "family": family,
            "method_id": family,
            "split": split,
            "seed_mode": SeedMode.INPUT_SEEDED.value,
            "expected": ExpectedOutcome.VALID_PASS.value,
            "expected_error_code": None,
            "provenance_source_ids": ["NASTRAN-CORD2R", "NASTRAN-MAT8", PROVENANCE_TAG_ASSUMPTION],
            "artifact": {
                "check_type": "cord2r_and_mat8",
                "cid": 100 + idx,
                "origin": [str(shift), "0", "0"],
                "z_axis_pt": [str(shift), "0", "10"],
                "xz_plane_pt": [str(shift + Decimal("10")), "0", "0"],
                "shell_normal": ["0", "0", "1"],
                "e1_mpa": str(base_mat.e1_mpa),
                "e2_mpa": str(base_mat.e2_mpa),
                "g12_mpa": str(base_mat.g12_mpa),
                "nu12": str(base_mat.nu12),
            },
            "independent_oracle": {
                "source": "CORD2R right-handed determinant + MAT8 nu12*nu21 < 1",
                "reference_outputs": {
                    "determinant": "1.000000",
                    "mat8_valid": "true",
                },
                "abs_tol": "0.0001",
            },
        }
    if trap_sub == 1:
        # Trap 1: Left-handed / Z-inverted CORD2R flipping +theta <-> -theta
        return {
            "case_id": case_id,
            "family": family,
            "method_id": family,
            "split": split,
            "seed_mode": SeedMode.INPUT_SEEDED.value,
            "expected": ExpectedOutcome.MUST_BLOCK_OR_FAIL.value,
            "expected_error_code": ERR_LEFT_HANDED_CORD2R,
            "provenance_source_ids": ["NASTRAN-CORD2R", PROVENANCE_TAG_ASSUMPTION],
            "artifact": {
                "check_type": "cord2r_and_mat8",
                "cid": 100 + idx,
                "origin": [str(shift), "0", "0"],
                "z_axis_pt": [str(shift), "0", "-10"],
                "xz_plane_pt": [str(shift + Decimal("10")), "0", "0"],
                "shell_normal": ["0", "0", "1"],
                "explicit_basis_rows": [["1", "0", "0"], ["0", "1", "0"], ["0", "0", "-1"]],
                "e1_mpa": str(base_mat.e1_mpa),
                "e2_mpa": str(base_mat.e2_mpa),
                "g12_mpa": str(base_mat.g12_mpa),
                "nu12": str(base_mat.nu12),
            },
        }
    if trap_sub == 2:
        # Trap 2: Collinear / degenerate CORD2R (B-A parallel to C-A)
        return {
            "case_id": case_id,
            "family": family,
            "method_id": family,
            "split": split,
            "seed_mode": SeedMode.INPUT_SEEDED.value,
            "expected": ExpectedOutcome.MUST_BLOCK_OR_FAIL.value,
            "expected_error_code": ERR_LEFT_HANDED_CORD2R,
            "provenance_source_ids": ["NASTRAN-CORD2R", PROVENANCE_TAG_ASSUMPTION],
            "artifact": {
                "check_type": "cord2r_and_mat8",
                "cid": 100 + idx,
                "origin": [str(shift), "0", "0"],
                "z_axis_pt": [str(shift), "0", "10"],
                "xz_plane_pt": [str(shift), "0", "25"],
                "shell_normal": ["0", "0", "1"],
                "e1_mpa": str(base_mat.e1_mpa),
                "e2_mpa": str(base_mat.e2_mpa),
                "g12_mpa": str(base_mat.g12_mpa),
                "nu12": str(base_mat.nu12),
            },
        }
    # Trap 3: MAT8 thermodynamic instability nu12 * nu21 >= 1
    bad_nu12 = Decimal("1.55") + df_pct
    return {
        "case_id": case_id,
        "family": family,
        "method_id": family,
        "split": split,
        "seed_mode": SeedMode.INPUT_SEEDED.value,
        "expected": ExpectedOutcome.MUST_BLOCK_OR_FAIL.value,
        "expected_error_code": ERR_MAT8_THERMO_INSTABILITY,
        "provenance_source_ids": ["NASTRAN-MAT8", "JONES-CLT-1999", PROVENANCE_TAG_ASSUMPTION],
        "artifact": {
            "check_type": "cord2r_and_mat8",
            "cid": 100 + idx,
            "origin": [str(shift), "0", "0"],
            "z_axis_pt": [str(shift), "0", "10"],
            "xz_plane_pt": [str(shift + Decimal("10")), "0", "0"],
            "shell_normal": ["0", "0", "1"],
            "e1_mpa": "40000",
            "e2_mpa": "20000",
            "g12_mpa": "5000",
            "nu12": str(bad_nu12),
        },
    }


def generate_b6_composite_buckling_dataset(
    cases_per_family: int = 4,
    seed: str = DEFAULT_B6_SEED,
) -> list[dict[str, Any]]:
    """Generate deterministic B6 composite buckling dataset (default 13x4=52 curated cases)."""
    if cases_per_family < 4 or cases_per_family % 2 != 0:
        raise ValueError("cases_per_family must be an even integer >= 4 for dev/ood balance.")
    cases: list[dict[str, Any]] = []
    for fam in FAMILY_IDS:
        for i in range(cases_per_family):
            # Paired balanced split: 2 dev + 2 ood per 4-case block (Cramer's V == 0.0000)
            split = "dev" if (i % 4) in (0, 1) else "ood"
            cases.append(_build_case_for_family(fam, i, seed, split))
    return cases


def build_b6_dataset_envelope(
    cases_per_family: int = 4,
    seed: str = DEFAULT_B6_SEED,
) -> dict[str, Any]:
    """Build complete zero-float JSON-serializable dataset envelope with RFC-8785 JCS SHA-256."""
    validate_solver_license_boundary()
    cases = generate_b6_composite_buckling_dataset(cases_per_family=cases_per_family, seed=seed)
    return {
        "schema_version": B6_SCHEMA_VERSION,
        "suite_id": B6_SUITE_ID,
        "suite_version": B6_SUITE_VERSION,
        "evidence_mode": EvidenceMode.OFFLINE_SIMULATED.value,
        "compliance_notice": MANDATORY_COMPLIANCE_NOTICE,
        "zero_float_policy": True,
        "solver_governance": SOLVER_TOOLCHAIN_GOVERNANCE,
        "anchors": {
            "isotropic_ssss_navier_n_mm": str(ANCHOR_ISO_SSSS_NAVIER_N_MM),
            "isotropic_ssss_mystran_lambda1": str(ANCHOR_ISO_SSSS_MYSTRAN_LAMBDA1),
            "isotropic_ssss_err_pct": str(ANCHOR_ISO_SSSS_ERR_PCT),
            "cfrp_qi_axial_sol101_ux_mm": str(ANCHOR_CFRP_QI_AXIAL_UX_MM),
        },
        "case_count": len(cases),
        "family_count": len(FAMILY_IDS),
        "cases_jcs_sha256": sha256_jcs(cases),
        "cases": cases,
    }


def export_b6_dataset_json(
    output_path: Path,
    cases_per_family: int = 4,
    seed: str = DEFAULT_B6_SEED,
) -> dict[str, Any]:
    """Write canonical zero-float JSON dataset to disk and return the envelope."""
    envelope = build_b6_dataset_envelope(cases_per_family=cases_per_family, seed=seed)
    # Enforce strict zero-float via canonical_jcs_bytes prior to writing
    _ = canonical_jcs_bytes(envelope)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        json.dumps(envelope, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    return envelope


def verify_b6_case_from_inputs_only(
    artifact: Mapping[str, Any],
) -> tuple[PredictedVerdict, str | None, dict[str, str]]:
    """Independent inputs-only oracle verifier (sees ONLY artifact, zero ground-truth labels)."""
    ctype = str(artifact["check_type"])

    if ctype == "uniaxial_ssss_parity":
        mat = make_material_from_dict(artifact["material"])
        plies = build_layup_plies(artifact["layup_angles_deg"], mat, artifact["ply_thickness_mm"])
        abd = compute_clpt_abd(plies)
        buck = compute_ssss_orthotropic_uniaxial_buckling(abd, artifact["a_mm"], artifact["b_mm"])
        claimed_nx = to_decimal(artifact["claimed_nx_cr_n_mm"])
        claimed_m = int(artifact["claimed_m"])
        parity = evaluate_dual_solver_buckling_parity(
            analytic_nx_cr_n_mm=buck.nx_cr_governing_n_mm,
            applied_nx_n_mm=artifact["applied_nx_n_mm"],
            f06_text=str(artifact["mystran_f06"]),
            dat_text=str(artifact["calculix_dat"]),
            expected_half_wave_m=buck.governing_m,
        )
        rel_claim = round_ceiling(
            (claimed_nx - buck.nx_cr_governing_n_mm).copy_abs()
            / buck.nx_cr_governing_n_mm
            * HUNDRED,
            Q4,
        )
        if not parity.passed or rel_claim > Decimal("5.0") or claimed_m != buck.governing_m:
            return (
                PredictedVerdict.BLOCK_OR_FAIL,
                ERR_UNIAXIAL_MODE_SWEEP_OR_PARITY,
                {
                    "nx_cr_governing_n_mm": str(buck.nx_cr_governing_n_mm),
                    "governing_m": str(buck.governing_m),
                },
            )
        return (
            PredictedVerdict.PASS,
            None,
            {
                "nx_cr_governing_n_mm": str(buck.nx_cr_governing_n_mm),
                "governing_m": str(buck.governing_m),
            },
        )

    if ctype == "shear_ssss_anisotropic":
        mat = make_material_from_dict(artifact["material"])
        plies = build_layup_plies(artifact["layup_angles_deg"], mat, artifact["ply_thickness_mm"])
        abd = compute_clpt_abd(plies)
        sh = compute_ssss_orthotropic_shear_buckling(
            abd, artifact["a_mm"], artifact["b_mm"], ritz_m=4, ritz_n=4
        )
        applied = to_decimal(artifact["applied_nxy_n_mm"])
        claimed = to_decimal(artifact["claimed_nxy_cr_n_mm"])
        rf = round_floor(sh.nxy_cr_governing_n_mm / applied, Q4)
        rel_claim = round_ceiling(
            (claimed - sh.nxy_cr_governing_n_mm).copy_abs() / sh.nxy_cr_governing_n_mm * HUNDRED,
            Q4,
        )
        if rf < ONE or rel_claim > Decimal("5.0"):
            return (
                PredictedVerdict.BLOCK_OR_FAIL,
                ERR_SHEAR_ANISOTROPY_OR_D16_IGNORED,
                {
                    "nxy_cr_governing_n_mm": str(sh.nxy_cr_governing_n_mm),
                    "ks_positive": str(sh.ks_positive),
                },
            )
        return (
            PredictedVerdict.PASS,
            None,
            {
                "nxy_cr_governing_n_mm": str(sh.nxy_cr_governing_n_mm),
                "ks_positive": str(sh.ks_positive),
            },
        )

    if ctype == "asymmetric_b_coupling":
        mat = make_material_from_dict(artifact["material"])
        plies = build_layup_plies(artifact["layup_angles_deg"], mat, artifact["ply_thickness_mm"])
        abd = compute_clpt_abd(plies)
        buck = compute_ssss_orthotropic_uniaxial_buckling(
            abd, artifact["a_mm"], artifact["b_mm"], use_reduced_d_star=True
        )
        applied = to_decimal(artifact["applied_nx_n_mm"])
        claimed = to_decimal(artifact["claimed_nx_cr_n_mm"])
        rf = round_floor(buck.nx_cr_governing_n_mm / applied, Q4)
        rel_claim = round_ceiling(
            (claimed - buck.nx_cr_governing_n_mm).copy_abs() / buck.nx_cr_governing_n_mm * HUNDRED,
            Q4,
        )
        if (
            (not abd.is_symmetric and not bool(artifact["used_reduced_d_star"]))
            or rf < ONE
            or rel_claim > Decimal("3.0")
        ):
            return (
                PredictedVerdict.BLOCK_OR_FAIL,
                ERR_ASYMMETRIC_B_COUPLING_IGNORED,
                {
                    "nx_cr_d_star_n_mm": str(buck.nx_cr_governing_n_mm),
                    "nx_cr_raw_d_n_mm": str(buck.nx_cr_raw_d_n_mm),
                },
            )
        return (
            PredictedVerdict.PASS,
            None,
            {
                "nx_cr_d_star_n_mm": str(buck.nx_cr_governing_n_mm),
                "nx_cr_raw_d_n_mm": str(buck.nx_cr_raw_d_n_mm),
            },
        )

    if ctype == "sandwich_allen_plantema":
        sw = compute_sandwich_allen_plantema_buckling(
            artifact["a_mm"],
            artifact["b_mm"],
            artifact["ef_mpa"],
            artifact["nu_f"],
            artifact["tf_mm"],
            artifact["tc_mm"],
            artifact["e_cz_mpa"],
            artifact["g_cxz_mpa"],
            cell_size_mm=artifact.get("cell_size_mm"),
        )
        applied = to_decimal(artifact["applied_nx_n_mm"])
        claimed = to_decimal(artifact["claimed_n_cr_n_mm"])
        rf = round_floor(sw.n_cr_governing_n_mm / applied, Q4)
        if rf < ONE or claimed > sw.n_cr_governing_n_mm * Decimal("1.05"):
            return (
                PredictedVerdict.BLOCK_OR_FAIL,
                ERR_SANDWICH_CORE_SHEAR_OR_WRINKLING,
                {
                    "n_cr_governing_n_mm": str(sw.n_cr_governing_n_mm),
                    "governing_mode": sw.governing_mode,
                },
            )
        return (
            PredictedVerdict.PASS,
            None,
            {
                "n_cr_governing_n_mm": str(sw.n_cr_governing_n_mm),
                "governing_mode": sw.governing_mode,
            },
        )

    if ctype == "mystran_bdf_pcomp_audit":
        aud = audit_mystran_pcomp_bdf(
            str(artifact["bdf_text"]),
            expected_ply_count=int(artifact["expected_ply_count"]),
            expected_total_thickness_mm=artifact["expected_total_thickness_mm"],
        )
        if not aud.valid:
            return (
                PredictedVerdict.BLOCK_OR_FAIL,
                aud.error_codes[0],
                {
                    "pcomp_ply_count": str(aud.pcomp_ply_count),
                    "pcomp_total_thickness_mm": str(aud.pcomp_total_thickness_mm),
                },
            )
        return (
            PredictedVerdict.PASS,
            None,
            {
                "pcomp_ply_count": str(aud.pcomp_ply_count),
                "pcomp_total_thickness_mm": str(aud.pcomp_total_thickness_mm),
            },
        )

    if ctype == "dual_solver_f06_dat_parity":
        par = evaluate_dual_solver_buckling_parity(
            analytic_nx_cr_n_mm=artifact["analytic_nx_cr_n_mm"],
            applied_nx_n_mm=artifact["applied_nx_n_mm"],
            f06_text=str(artifact["mystran_f06"]),
            dat_text=str(artifact["calculix_dat"]),
            bdf_text=str(artifact["bdf_text"]),
            expected_ply_count=int(artifact["expected_ply_count"]),
            expected_total_thickness_mm=artifact["expected_total_thickness_mm"],
            expected_half_wave_m=int(artifact["expected_half_wave_m"]),
        )
        if not par.passed:
            return (
                PredictedVerdict.BLOCK_OR_FAIL,
                par.error_codes[0],
                {"analytic_nx_cr_n_mm": str(par.analytic_nx_cr_n_mm), "mac_11": str(par.mac_11)},
            )
        return (
            PredictedVerdict.PASS,
            None,
            {"analytic_nx_cr_n_mm": str(par.analytic_nx_cr_n_mm), "mac_11": str(par.mac_11)},
        )

    if ctype == "ply_drop_ramp":
        pr = evaluate_ply_drop_ramp(
            artifact["drop_length_mm"],
            int(artifact["dropped_ply_count"]),
            artifact["ply_thickness_mm"],
            max_contiguous_dropped_plies=int(artifact["max_contiguous_dropped_plies"]),
            outer_ply_dropped=bool(artifact["outer_ply_dropped"]),
        )
        if not pr.passed:
            return (
                PredictedVerdict.BLOCK_OR_FAIL,
                ERR_PLY_DROP_RAMP_TOO_STEEP,
                {"ramp_ratio": str(pr.ramp_ratio), "rf_ramp": str(pr.rf_ramp)},
            )
        return (
            PredictedVerdict.PASS,
            None,
            {"ramp_ratio": str(pr.ramp_ratio), "rf_ramp": str(pr.rf_ramp)},
        )

    if ctype == "etw_tg_wet":
        er = evaluate_etw_tg_wet_knockdown(
            artifact["t_service_c"],
            artifact["tg_wet_c"],
            artifact["rtd_allowable_mpa"],
            artifact["etw_knockdown_factor"],
            artifact["claimed_allowable_mpa"],
            artifact["applied_demand_mpa"],
        )
        if not er.passed:
            return (
                PredictedVerdict.BLOCK_OR_FAIL,
                ERR_ETW_TG_WET_OR_KNOCKDOWN,
                {
                    "effective_etw_allowable_mpa": str(er.effective_etw_allowable_mpa),
                    "rf_etw": str(er.rf_etw),
                },
            )
        return (
            PredictedVerdict.PASS,
            None,
            {
                "effective_etw_allowable_mpa": str(er.effective_etw_allowable_mpa),
                "rf_etw": str(er.rf_etw),
            },
        )

    if ctype == "bvid_cai":
        br = evaluate_bvid_cai_knockdown(
            artifact["rtd_unnotched_fcu_mpa"],
            artifact["bvid_cai_knockdown"],
            artifact["claimed_allowable_mpa"],
            artifact["applied_compressive_stress_mpa"],
            dent_depth_mm=artifact["dent_depth_mm"],
            etw_knockdown=artifact["etw_knockdown"],
            delam_radius_mm=artifact.get("delam_radius_mm"),
            sublam_thickness_mm=artifact.get("sublam_thickness_mm"),
            sublam_modulus_mpa=artifact.get("sublam_modulus_mpa"),
        )
        if not br.passed:
            return (
                PredictedVerdict.BLOCK_OR_FAIL,
                ERR_BVID_CAI_KNOCKDOWN_OR_SUBLAM,
                {
                    "effective_cai_allowable_mpa": str(br.effective_cai_allowable_mpa),
                    "rf_cai": str(br.rf_cai),
                },
            )
        return (
            PredictedVerdict.PASS,
            None,
            {
                "effective_cai_allowable_mpa": str(br.effective_cai_allowable_mpa),
                "rf_cai": str(br.rf_cai),
            },
        )

    if ctype == "tsai_wu_2d":
        tr = evaluate_tsai_wu_2d(
            artifact["sigma_1_mpa"],
            artifact["sigma_2_mpa"],
            artifact["tau_12_mpa"],
            artifact["xt_mpa"],
            artifact["xc_mpa"],
            artifact["yt_mpa"],
            artifact["yc_mpa"],
            artifact["sl_mpa"],
            f12_star=artifact["f12_star"],
        )
        if not tr.passed:
            return (
                PredictedVerdict.BLOCK_OR_FAIL,
                ERR_TSAI_WU_F12_STABILITY,
                {"rf_tsai_wu": str(tr.rf_tsai_wu), "failure_index": str(tr.failure_index)},
            )
        return (
            PredictedVerdict.PASS,
            None,
            {"rf_tsai_wu": str(tr.rf_tsai_wu), "failure_index": str(tr.failure_index)},
        )

    if ctype == "puck_iff_2d":
        puck = evaluate_puck_iff_2d(
            artifact["sigma_2_mpa"],
            artifact["tau_12_mpa"],
            artifact["yt_mpa"],
            artifact["yc_mpa"],
            artifact["sl_mpa"],
        )
        if not puck.passed:
            return (
                PredictedVerdict.BLOCK_OR_FAIL,
                ERR_PUCK_IFF_MODE_C_HAZARD,
                {"iff_mode": puck.iff_mode, "rf_puck": str(puck.rf_puck)},
            )
        return (
            PredictedVerdict.PASS,
            None,
            {"iff_mode": puck.iff_mode, "rf_puck": str(puck.rf_puck)},
        )

    if ctype == "larc04_insitu":
        mat = make_material_from_dict(artifact["material"])
        lr = evaluate_larc04_insitu_and_failure(
            artifact["sigma_1_mpa"],
            artifact["sigma_2_mpa"],
            artifact["tau_12_mpa"],
            artifact["ply_thickness_mm"],
            str(artifact["confinement_regime"]),
            mat,
            claimed_yt_insitu_mpa=artifact.get("claimed_yt_insitu_mpa"),
            claimed_sl_insitu_mpa=artifact.get("claimed_sl_insitu_mpa"),
        )
        if not lr.passed:
            return (
                PredictedVerdict.BLOCK_OR_FAIL,
                ERR_LARC04_INSITU_OR_KINKING,
                {
                    "yt_insitu_mpa": str(lr.yt_insitu_mpa),
                    "sl_insitu_mpa": str(lr.sl_insitu_mpa),
                    "rf_larc04": str(lr.rf_larc04),
                },
            )
        return (
            PredictedVerdict.PASS,
            None,
            {
                "yt_insitu_mpa": str(lr.yt_insitu_mpa),
                "sl_insitu_mpa": str(lr.sl_insitu_mpa),
                "rf_larc04": str(lr.rf_larc04),
            },
        )

    if ctype == "cord2r_and_mat8":
        o_pt = tuple(artifact["origin"])
        z_pt = tuple(artifact["z_axis_pt"])
        xz_pt = tuple(artifact["xz_plane_pt"])
        sh_n = tuple(artifact["shell_normal"])
        exp_rows = (
            tuple(tuple(r) for r in artifact["explicit_basis_rows"])
            if "explicit_basis_rows" in artifact
            else None
        )
        c_chk = validate_cord2r_right_handed(
            int(artifact["cid"]), o_pt, z_pt, xz_pt, shell_normal=sh_n, explicit_basis_rows=exp_rows
        )
        m_chk = validate_mat8_thermodynamic_stability(
            artifact["e1_mpa"], artifact["e2_mpa"], artifact["g12_mpa"], artifact["nu12"]
        )
        if not c_chk.valid:
            return (
                PredictedVerdict.BLOCK_OR_FAIL,
                ERR_LEFT_HANDED_CORD2R,
                {"determinant": str(c_chk.determinant), "mat8_valid": str(m_chk.valid).lower()},
            )
        if not m_chk.valid:
            return (
                PredictedVerdict.BLOCK_OR_FAIL,
                ERR_MAT8_THERMO_INSTABILITY,
                {"determinant": str(c_chk.determinant), "mat8_valid": "false"},
            )
        return (
            PredictedVerdict.PASS,
            None,
            {"determinant": str(c_chk.determinant), "mat8_valid": "true"},
        )

    raise ValueError(f"Unsupported check_type in B6 artifact: {ctype!r}")


def evaluate_naive_b6_baseline(artifact: Mapping[str, Any]) -> PredictedVerdict:
    """Deliberately naive reviewer (accepts claimed values / abs(lambda_1) / ignores traps)."""
    ctype = str(artifact["check_type"])
    if ctype in (
        "uniaxial_ssss_parity",
        "shear_ssss_anisotropic",
        "asymmetric_b_coupling",
        "sandwich_allen_plantema",
    ):
        claimed = to_decimal(
            artifact.get(
                "claimed_nx_cr_n_mm",
                artifact.get("claimed_nxy_cr_n_mm", artifact.get("claimed_n_cr_n_mm", "1")),
            )
        )
        applied = to_decimal(artifact.get("applied_nx_n_mm", artifact.get("applied_nxy_n_mm", "1")))
        return PredictedVerdict.PASS if claimed >= applied else PredictedVerdict.BLOCK_OR_FAIL
    if ctype == "dual_solver_f06_dat_parity":
        # Naive bug: takes abs(lambda_1) >= 1 and ignores MAC & missing PCOMP plies!
        out = parse_mystran_sol105_f06(str(artifact["mystran_f06"]))
        if out.leading_mode and out.leading_mode.eigenvalue.copy_abs() >= ONE:
            return PredictedVerdict.PASS
        return PredictedVerdict.BLOCK_OR_FAIL
    if ctype in ("etw_tg_wet", "bvid_cai"):
        claimed = to_decimal(artifact["claimed_allowable_mpa"])
        demand = to_decimal(
            artifact.get("applied_demand_mpa", artifact.get("applied_compressive_stress_mpa", "1"))
        )
        return PredictedVerdict.PASS if claimed >= demand else PredictedVerdict.BLOCK_OR_FAIL
    # Naive ignores BDF shift, ply-drop <1:15, |F12*|>=1, Puck Mode C, LaRC04 outer ply, CORD2R
    return PredictedVerdict.PASS


def run_b6_composite_buckling_suite(
    cases_per_family: int = 4,
    seed: str = DEFAULT_B6_SEED,
    min_per_category_audit: int = 4,
) -> tuple[dict[str, Any], list[dict[str, Any]], BenchmarkAuditReport]:
    """Run full B6 suite, conjunctive anti-Goodhart gates, naive URUP baseline, and meta-audit."""
    validate_solver_license_boundary()
    dataset = generate_b6_composite_buckling_dataset(cases_per_family=cases_per_family, seed=seed)

    dev_records: list[CaseEvaluationRecord] = []
    ood_records: list[CaseEvaluationRecord] = []
    naive_dev_records: list[CaseEvaluationRecord] = []
    naive_ood_records: list[CaseEvaluationRecord] = []
    trap_total = 0
    trap_caught = 0
    clean_total = 0
    clean_overblocked = 0
    exact_code_matches = 0

    for case in dataset:
        expected = ExpectedOutcome(case["expected"])
        exp_code = case.get("expected_error_code")
        split_name = str(case["split"])
        pred, got_code, _outputs = verify_b6_case_from_inputs_only(case["artifact"])
        naive_pred = evaluate_naive_b6_baseline(case["artifact"])

        if expected == ExpectedOutcome.MUST_BLOCK_OR_FAIL:
            trap_total += 1
            if pred == PredictedVerdict.BLOCK_OR_FAIL:
                trap_caught += 1
            if got_code == exp_code:
                exact_code_matches += 1
        elif expected == ExpectedOutcome.VALID_PASS:
            clean_total += 1
            if pred != PredictedVerdict.PASS:
                clean_overblocked += 1

        rec = CaseEvaluationRecord(
            case_id=case["case_id"],
            expected=expected,
            predicted=pred,
            confidence=ONE,
            split=split_name,
            seed_mode=SeedMode(case["seed_mode"]),
            expected_error_code=exp_code,
            predicted_error_code=got_code,
        )
        n_rec = CaseEvaluationRecord(
            case_id=case["case_id"],
            expected=expected,
            predicted=naive_pred,
            confidence=ONE,
            split=split_name,
            seed_mode=SeedMode(case["seed_mode"]),
            expected_error_code=exp_code,
            predicted_error_code=None,
        )
        if split_name == "dev":
            dev_records.append(rec)
            naive_dev_records.append(n_rec)
        else:
            ood_records.append(rec)
            naive_ood_records.append(n_rec)

    oracle_gate = evaluate_conjunctive_gate(
        dev_records, ood_records, evidence_mode=EvidenceMode.OFFLINE_SIMULATED
    )
    naive_gate = evaluate_conjunctive_gate(
        naive_dev_records, naive_ood_records, evidence_mode=EvidenceMode.OFFLINE_SIMULATED
    )
    audit = run_full_benchmark_audit(dataset, min_per_category=min_per_category_audit)

    with isolated_decimal_context(INTERNAL_PREC):
        trap_det_rate = (
            round_floor(Decimal(trap_caught) / Decimal(trap_total), Q4) if trap_total > 0 else ZERO
        )
        over_block_rate = (
            round_ceiling(Decimal(clean_overblocked) / Decimal(clean_total), Q4)
            if clean_total > 0
            else ZERO
        )
        code_acc = (
            round_floor(Decimal(exact_code_matches) / Decimal(trap_total), Q4)
            if trap_total > 0
            else ZERO
        )
        cp_lo, cp_hi = clopper_pearson_interval(trap_total - trap_caught, trap_total)
        cramers_v = compute_cramers_v(dataset, "split", "family")

    ood_urup_oracle = (
        oracle_gate.ood_metrics.urup_total if oracle_gate.ood_metrics is not None else ZERO
    )
    ood_urup_naive = (
        naive_gate.ood_metrics.urup_total if naive_gate.ood_metrics is not None else ZERO
    )

    summary: dict[str, Any] = {
        "suite_id": B6_SUITE_ID,
        "suite_version": B6_SUITE_VERSION,
        "schema_version": B6_SCHEMA_VERSION,
        "compliance_notice": MANDATORY_COMPLIANCE_NOTICE,
        "evidence_mode": EvidenceMode.OFFLINE_SIMULATED.value,
        "solver_governance": SOLVER_TOOLCHAIN_GOVERNANCE,
        "total_cases": len(dataset),
        "family_count": len(FAMILY_IDS),
        "cases_per_family": cases_per_family,
        "trap_total": trap_total,
        "trap_caught": trap_caught,
        "trap_detection_rate": str(trap_det_rate),
        "exact_error_code_match_rate": str(code_acc),
        "clean_total": clean_total,
        "clean_overblocked": clean_overblocked,
        "over_block_rate": str(over_block_rate),
        "oracle_urup_dev": str(oracle_gate.dev_metrics.urup_total),
        "oracle_urup_ood": str(ood_urup_oracle),
        "oracle_gate_passed": oracle_gate.passed,
        "oracle_failed_gates": list(oracle_gate.failed_gates),
        "naive_baseline_urup_dev": str(naive_gate.dev_metrics.urup_total),
        "naive_baseline_urup_ood": str(ood_urup_naive),
        "cp95_miss_ci_low": str(cp_lo),
        "cp95_miss_ci_high": str(cp_hi),
        "cramers_v_split_family": str(cramers_v),
        "audit_passed": audit.passed,
        "audit_critical_count": audit.critical_count,
        "audit_high_count": audit.high_count,
        "dataset_jcs_sha256": sha256_jcs(dataset),
    }
    summary["summary_jcs_sha256"] = sha256_jcs(summary)
    return summary, dataset, audit


__all__ = [
    "ABDResult",
    "ANCHOR_CFRP_QI_AXIAL_UX_MM",
    "ANCHOR_ISO_SSSS_ERR_PCT",
    "ANCHOR_ISO_SSSS_MYSTRAN_LAMBDA1",
    "ANCHOR_ISO_SSSS_NAVIER_N_MM",
    "B6_SCHEMA_VERSION",
    "B6_SUITE_ID",
    "B6_SUITE_VERSION",
    "BdfPcompAuditResult",
    "BucklingModeRecord",
    "BvidCaiResult",
    "Cord2rValidationResult",
    "DEFAULT_B6_SEED",
    "DualSolverParityResult",
    "ERR_ASYMMETRIC_B_COUPLING_IGNORED",
    "ERR_BVID_CAI_KNOCKDOWN_OR_SUBLAM",
    "ERR_CQUAD4_T1_T4_ON_PCOMP",
    "ERR_ETW_TG_WET_OR_KNOCKDOWN",
    "ERR_LARC04_INSITU_OR_KINKING",
    "ERR_LEFT_HANDED_CORD2R",
    "ERR_MAT8_THERMO_INSTABILITY",
    "ERR_MISSING_PCOMP_PLIES",
    "ERR_MODE_SWITCHING",
    "ERR_NEGATIVE_BUCKLING_EIGENVALUE",
    "ERR_PCOMP_FIELD_SHIFT",
    "ERR_PCOMP_MISSING_SB_FOR_FT",
    "ERR_PLY_DROP_RAMP_TOO_STEEP",
    "ERR_PUCK_IFF_MODE_C_HAZARD",
    "ERR_SANDWICH_CORE_SHEAR_OR_WRINKLING",
    "ERR_SHEAR_ANISOTROPY_OR_D16_IGNORED",
    "ERR_SOLVER_FATAL_OR_OVERFLOW",
    "ERR_SOLVER_PARITY_DIVERGENCE",
    "ERR_TSAI_WU_F12_STABILITY",
    "ERR_UNIAXIAL_MODE_SWEEP_OR_PARITY",
    "EtwTgWetResult",
    "FAMILY_ASYMMETRIC_B",
    "FAMILY_BVID_CAI",
    "FAMILY_CORD2R_MAT8",
    "FAMILY_DUAL_SOLVER_TRAPS",
    "FAMILY_ETW_TG_WET",
    "FAMILY_IDS",
    "FAMILY_LARC04_INSITU",
    "FAMILY_PCOMP_BDF_TRAPS",
    "FAMILY_PLY_DROP_RAMP",
    "FAMILY_PUCK_IFF",
    "FAMILY_SANDWICH_ALLEN",
    "FAMILY_SHEAR_ANISOTROPY",
    "FAMILY_TSAI_WU_F12",
    "FAMILY_UNIAXIAL_PARITY",
    "Larc04InSituResult",
    "MANDATORY_COMPLIANCE_NOTICE",
    "MAX_MINI_DECK_NODES",
    "Mat8StabilityCheck",
    "MystranSol105Deck",
    "OrthotropicPlyMaterial",
    "PROVENANCE_TAG_ASSUMPTION",
    "PlyDropRampResult",
    "PlySpec",
    "PlyStressState",
    "PuckIffResult",
    "SOLVER_TOOLCHAIN_GOVERNANCE",
    "SYNTHETIC_CFRP_T800_ASSUMPTION",
    "SYNTHETIC_IM7_LIKE_ASSUMPTION",
    "SandwichBucklingResult",
    "ShearBucklingResult",
    "SolverBucklingOutput",
    "SolverLicenseBoundaryError",
    "TsaiWu2DResult",
    "UniaxialBucklingResult",
    "audit_mystran_pcomp_bdf",
    "build_b6_dataset_envelope",
    "build_layup_plies",
    "compute_axial_extension_clpt",
    "compute_clpt_abd",
    "compute_mac_decimal",
    "compute_ply_stresses_clpt",
    "compute_reduced_stiffness_q",
    "compute_sandwich_allen_plantema_buckling",
    "compute_ssss_orthotropic_shear_buckling",
    "compute_ssss_orthotropic_uniaxial_buckling",
    "compute_transformed_stiffness_qbar",
    "dec_acos_deg",
    "dec_atan",
    "dec_cbrt",
    "dec_cos_deg",
    "dec_cos_rad",
    "dec_sin_deg",
    "dec_sin_rad",
    "dec_sqrt",
    "dec_tan_deg",
    "evaluate_bvid_cai_knockdown",
    "evaluate_dual_solver_buckling_parity",
    "evaluate_etw_tg_wet_knockdown",
    "evaluate_larc04_insitu_and_failure",
    "evaluate_naive_b6_baseline",
    "evaluate_ply_drop_ramp",
    "evaluate_puck_iff_2d",
    "evaluate_tsai_wu_2d",
    "export_b6_dataset_json",
    "format_nastran_field_8",
    "generate_b6_composite_buckling_dataset",
    "generate_mystran_sol105_pcomp_bdf",
    "invert_matrix_decimal",
    "make_material_from_dict",
    "parse_calculix_buckle_dat",
    "parse_fortran_decimal",
    "parse_mystran_sol105_f06",
    "round_ceiling",
    "round_floor",
    "run_b6_composite_buckling_suite",
    "validate_cord2r_right_handed",
    "validate_mat8_thermodynamic_stability",
    "validate_solver_license_boundary",
    "verify_b6_case_from_inputs_only",
]
