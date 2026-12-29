"""B7-CFRP-SOL105-DELAM: Composite CFRP / Sandwich SOL 105 Buckling & Ply-Drop Delamination.

Addresses the REAL MYSTRAN 19.0.0 limitation observed on 2026-12-27:
``exit=0`` + ``*ERROR: Code not written for composite material with MITC4``.

Pure ``decimal.Decimal`` (``prec=50`` internal guard digits, ``prec=34`` external, conservative
rounding: ``ROUND_FLOOR`` on allowables, RF, MS, critical buckling loads, ramp ratios, and lower
bounds; ``ROUND_CEILING`` on applied demands, SERR, errors, failure indices, and upper bounds).
ZERO Python ``float``, ZERO ``math``, ZERO ``numpy``, ZERO JSON floats, ZERO network calls,
ZERO ``evidence_*`` SUT imports.

Validated Non-MITC4 Alternatives & Independent Pure-Decimal Oracles:
  1. **MYSTRAN 19.0.0 MITC4 Composite Limitation Auditor (2026-12-27)**:
     - Detects ``exit=0`` silent failure on
       ``*ERROR: Code not written for composite material with MITC4`` in ``.F06`` and flags
       ``PARAM,QUAD4TYP,MITC4`` (or ``MITC4+``) paired with ``PCOMP`` in ``.bdf``.
     - Audits strict 80-column fixed-8 ``PCOMP`` field 5/6 (``SB``/``FT``) alignment,
       ``CQUAD4`` ``T1..T4`` overrides on ``PCOMP``, ``MAT8`` reciprocity ``nu12*nu21 < 1``,
       right-handed ``CORD2R``, Fortran ``****``/NaN/Inf, and negative SOL 105 eigenvalues.
  2. **Three Validated Non-MITC4 Alternatives (Generators, Auditors & Stiffness Equivalence)**:
     - **Alternative A (MYSTRAN ``MIT``, external CLI):** Non-MITC4 ``PARAM,QUAD4TYP,MIN4``
       (or ``MIN4T``) + ``PCOMP`` + ``MAT8`` SOL 105 ``EIGRL`` deck.
     - **Alternative B (MYSTRAN ``MIT``, external CLI):** Exact CLPT homogenized
       ``PSHELL + MAT2 (MID1/MID2/MID3) + MID4`` coupling deck (``G_m=[A]/T``,
       ``G_b=12[D]/T^3``, ``G_s=[H]/(TS_T*T)``, ``G_c=[B]/T^2``), catching omitted ``MID4``
       on asymmetric ``[B] != 0`` laminates and quantifying ``[D]`` vs ``[D*]`` overprediction.
     - **Alternative C (CalculiX ``GPL-2.0-only``, external CLI only,
       ``gpl_runtime_linked=False``):**
       Quadratic ``S8R`` + ``*ELASTIC, TYPE=ENGINEERING CONSTANTS`` (3D positive-definiteness
       verified) + ``*ORIENTATION`` + ``*SHELL SECTION, COMPOSITE`` + ``*BUCKLE`` deck,
       catching linear ``S4``/``S4R`` composite traps, glued 3-digit exponents, and dual-solver
       parity/MAC mode switching.
  3. **Ply-Drop ``<= 1:20`` Ramp & Taper-Tip Delamination Oracle**:
     - Enforces aerospace primary-structure taper ratio ``L_ramp / h_drop >= 20``
       (catching subtle ``1:15..1:19.6`` ramps that pass legacy ``1:15`` checks), continuous
       outer cover plies, contiguous drop cap (``<= 2`` total, ``<= 1`` contiguous ``0 deg``),
       and taper-tip SERR ``G_tip`` (with neutral-axis eccentricity bending ``M_ecc`` on
       asymmetric drops) against mixed-mode BK toughness ``G_c^BK``.
  4. **ETW / ``Tg_wet`` & BVID / CAI Knockdown + Sublaminate Buckling Oracles**:
     - Enforces AMC 20-29 ``T_service <= Tg_wet - 28 C`` (catching ``Tg_dry`` substitution
       traps), compound ``F_CAI,eff = F_cu,RTD * kd_bvid * kd_etw`` (catching partial
       single-factor knockdowns), clamped circular sublaminate buckling ``sigma_sub,cr``, and
       Hutchinson-Suo post-buckled delamination driving force ``G_sub``.
  5. **VCCT / Benzeggagh-Kenane (BK) Interlaminar Debond Oracle**:
     - Pure-Decimal 4-node linear and 8-node quadratic VCCT nodal force-displacement ``G_I``,
       ``G_II``, ``G_III`` with Krueger unequal-element-length correction, compressive crack
       interpenetration guard (``delta_w < 0``), strict ``N/mm`` vs ``J/m^2`` (``1000x``) unit
       guard, BK toughness ``G_c^BK = G_Ic + (G_IIc - G_Ic) * B^eta``, and quadratic load
       Reserve Factor ``RF_load = sqrt(G_c^BK / G_T)`` (catching linear ``G_c / G_T`` inflation
       and ``G_Ic``/``G_IIc`` swaps).
  6. **Sandwich SOL 105 Global, Core-Shear, Wrinkling, Crimping & Interaction Oracles**:
     - Allen/Plantema core-shear softened global buckling ``1/N_global = 1/N_E + 1/S_c``,
       Hoff face-sheet wrinkling, core-shear crimping ``G_cxz * t_c``, honeycomb intracellular
       dimpling, and uniaxial-shear interaction ``R_c + R_s^2 <= 1``.
  7. **Powered 288-Case Dataset (``8 Families x 36 Cases``, ``18 dev / 18 ood`` per family)**:
     - ``0 CRITICAL / 0 HIGH / 0 MEDIUM`` under ``run_full_benchmark_audit(min_per_category=36)``,
       per-family zero-error ``CP95_hi == 0.0974 <= 0.1000``, ``Cramer's V == 0.0000``,
       ``URUP == 0.0000``, ``over_block_rate == 0.0000``, and ``naive_baseline_urup > 0.85``.

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import re
from collections import Counter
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
from evidence_benchmarks.provenance import sha256_jcs

# =============================================================================
# 0. Suite Constants, Mandatory Notice, Governance & Pure-Decimal Primitives
# =============================================================================

MANDATORY_COMPLIANCE_NOTICE: str = COMPLIANCE_NOTICE
B7_CFRP_SUITE_ID: str = "B7-CFRP-SOL105-DELAM"
B7_CFRP_SUITE_VERSION: str = "1.0.0"
B7_CFRP_SCHEMA_VERSION: str = "3.0.0"
DEFAULT_B7_CFRP_SEED: str = "b7-labs3-cfrp-sol105-delam-seed-v1"
PROVENANCE_TAG_SYNTHETIC: str = "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY"
POLICY_EXCLUDED_MODELS: tuple[str, ...] = ("gemini-4-neon",)

INTERNAL_PREC: int = 50
EXTERNAL_PREC: int = 34
CASES_PER_FAMILY: int = 36

ZERO: Decimal = Decimal("0")
ONE: Decimal = Decimal("1")
TWO: Decimal = Decimal("2")
THREE: Decimal = Decimal("3")
FOUR: Decimal = Decimal("4")
SIX: Decimal = Decimal("6")
EIGHT: Decimal = Decimal("8")
TWELVE: Decimal = Decimal("12")
TWENTY: Decimal = Decimal("20")
TWENTY_EIGHT: Decimal = Decimal("28")
HUNDRED: Decimal = Decimal("100")
THOUSAND: Decimal = Decimal("1000")
HALF: Decimal = Decimal("0.5")
DEG_90: Decimal = Decimal("90")
DEG_180: Decimal = Decimal("180")
DEG_360: Decimal = Decimal("360")
PI_DEC: Decimal = Decimal("3.141592653589793238462643383279502884197169399375")
RF_CAP: Decimal = Decimal("999.9999")

Q2: Decimal = Decimal("0.01")
Q4: Decimal = Decimal("0.0001")
Q6: Decimal = Decimal("0.000001")

# Real MYSTRAN 19.0.0 limitation observed 2026-12-27
OBSERVED_MITC4_DATE: str = "2026-12-27"
OBSERVED_MYSTRAN_VERSION: str = "19.0.0"
ANCHOR_MITC4_EXIT0_ERROR: str = "*ERROR: Code not written for composite material with MITC4"

# Validated non-MITC4 MYSTRAN QUAD4TYP values and CalculiX composite shell elements
MYSTRAN_VALID_NON_MITC4_QUAD4TYP: frozenset[str] = frozenset({"MIN4", "MIN4T"})
MYSTRAN_FORBIDDEN_COMPOSITE_QUAD4TYP: frozenset[str] = frozenset({"MITC4", "MITC4+"})
CALCULIX_VALID_COMPOSITE_SHELLS: frozenset[str] = frozenset({"S8R", "S8"})
CALCULIX_FORBIDDEN_COMPOSITE_SHELLS: frozenset[str] = frozenset({"S4", "S4R", "S3", "S6"})

# Strict solver governance boundary (MYSTRAN=MIT, CalculiX=GPL-2.0-only unlinked external CLI)
SOLVER_LICENSE_GOVERNANCE: dict[str, dict[str, Any]] = {
    "MYSTRAN": {
        "spdx_license": "MIT",
        "execution_mode": "external_cli_only",
        "gpl_runtime_linked": False,
        "version_reference": OBSERVED_MYSTRAN_VERSION,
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

# Synthetic non-proprietary reference material cards
SYNTHETIC_CFRP_UD_CARD: dict[str, str] = {
    "material_id": "SYNTH-CFRP-UD-B7L3-01",
    "provenance_tag": PROVENANCE_TAG_SYNTHETIC,
    "e1_mpa": "148000",
    "e2_mpa": "9600",
    "e3_mpa": "9600",
    "g12_mpa": "4800",
    "g13_mpa": "4800",
    "g23_mpa": "3200",
    "nu12": "0.31",
    "nu13": "0.31",
    "nu23": "0.42",
    "rho_t_mm3": "1.58E-9",
    "ply_thickness_mm": "0.185",
    "xt_mpa": "2150",
    "xc_mpa": "1420",
    "yt_mpa": "58",
    "yc_mpa": "215",
    "sl_mpa": "92",
    "sb_mpa": "68",
    "g_ic_n_mm": "0.26",
    "g_iic_n_mm": "0.78",
    "bk_eta": "1.65",
    "tg_dry_c": "178",
    "tg_wet_c": "142",
    "rtd_fcu_mpa": "620",
    "bvid_knockdown": "0.64",
    "etw_knockdown": "0.86",
}

SYNTHETIC_HONEYCOMB_CORE_CARD: dict[str, str] = {
    "material_id": "SYNTH-NOMEX-CORE-B7L3-01",
    "provenance_tag": PROVENANCE_TAG_SYNTHETIC,
    "e_cz_mpa": "145",
    "g_cxz_mpa": "52",
    "g_cyz_mpa": "34",
    "cell_size_mm": "3.20",
    "core_thickness_mm": "18.0",
    "rho_t_mm3": "4.80E-11",
}

# Canonical Error Codes
ERR_MYSTRAN_MITC4_EXIT0: str = "B7L3_MYSTRAN_MITC4_COMPOSITE_EXIT0"
ERR_MYSTRAN_MITC4_BDF_CARD: str = "B7L3_MYSTRAN_MITC4_PCOMP_BDF_TRAP"
ERR_PCOMP_SYNTAX_OR_T1T4: str = "B7L3_PCOMP_SYNTAX_OR_T1T4_OVERRIDE"
ERR_MAT8_OR_3D_STABILITY: str = "B7L3_ORTHOTROPIC_STABILITY_VIOLATION"
ERR_PSHELL_MISSING_MID4: str = "B7L3_PSHELL_MISSING_MID4_ON_ASYM_B"
ERR_PSHELL_STIFFNESS_MISMATCH: str = "B7L3_PSHELL_MID4_STIFFNESS_MISMATCH"
ERR_CCX_LINEAR_SHELL_COMPOSITE: str = "B7L3_CCX_LINEAR_SHELL_COMPOSITE_TRAP"
ERR_CCX_MISSING_COMPOSITE_OR_ORIENT: str = "B7L3_CCX_COMPOSITE_SECTION_INCOMPLETE"
ERR_LICENSE_BOUNDARY: str = "B7L3_SOLVER_LICENSE_BOUNDARY_VIOLATION"
ERR_NEGATIVE_BUCKLING_EIGENVALUE: str = "B7L3_NEGATIVE_BUCKLING_EIGENVALUE"
ERR_DUAL_SOLVER_PARITY_OR_MAC: str = "B7L3_DUAL_SOLVER_PARITY_OR_MAC_FAIL"
ERR_SOLVER_FATAL_OR_NONFINITE: str = "B7L3_SOLVER_FATAL_OR_NONFINITE"
ERR_PLY_DROP_RAMP_LT_1_20: str = "B7L3_PLY_DROP_RAMP_STEEPER_THAN_1_20"
ERR_PLY_DROP_OUTER_OR_CONTIGUOUS: str = "B7L3_PLY_DROP_OUTER_OR_CONTIGUOUS_TRAP"
ERR_PLY_DROP_TIP_DELAM_SERR: str = "B7L3_PLY_DROP_TIP_DELAM_SERR_EXCEEDED"
ERR_ETW_TG_WET_MARGIN: str = "B7L3_ETW_TG_WET_28C_MARGIN_BREACH"
ERR_ETW_KNOCKDOWN_OMITTED: str = "B7L3_ETW_KNOCKDOWN_OMITTED_OR_RF_LT_1"
ERR_BVID_CAI_KNOCKDOWN_OR_PARTIAL: str = "B7L3_BVID_CAI_KNOCKDOWN_OMITTED_OR_PARTIAL"
ERR_BVID_SUBLAMINATE_BUCKLING: str = "B7L3_BVID_SUBLAMINATE_BUCKLING_OR_GROWTH"
ERR_VCCT_BK_DEBOND_PROPAGATION: str = "B7L3_VCCT_BK_DEBOND_RF_LT_1"
ERR_VCCT_LINEAR_RF_OR_TOUGHNESS_SWAP: str = "B7L3_VCCT_LINEAR_RF_OR_GIC_GIIC_SWAP"
ERR_VCCT_MESH_OR_PENETRATION_OR_UNIT: str = "B7L3_VCCT_MESH_PENETRATION_OR_UNIT_TRAP"
ERR_SANDWICH_CORE_SHEAR_OR_LOCAL_MODE: str = "B7L3_SANDWICH_CORE_SHEAR_OR_LOCAL_MODE"
ERR_BUCKLING_INTERACTION_EXCEEDED: str = "B7L3_BUCKLING_COMP_SHEAR_INTERACTION"

# 8 Powered Benchmark Families (8 x 36 = 288 cases)
FAMILY_MITC4_EXIT0: str = "F1_MYSTRAN_MITC4_EXIT0_TRAP"
FAMILY_ALT_SOLVER_TRAPS: str = "F2_PSHELL_MID4_AND_CCX_ALT_TRAPS"
FAMILY_PLY_DROP_1_20: str = "F3_PLY_DROP_RAMP_1_20_TRAPS"
FAMILY_ETW_TG_WET: str = "F4_ETW_TG_WET_KNOCKDOWN_TRAPS"
FAMILY_BVID_CAI_SUBLAM: str = "F5_BVID_CAI_SUBLAMINATE_TRAPS"
FAMILY_VCCT_BK_DEBOND: str = "F6_VCCT_BK_DEBOND_TRAPS"
FAMILY_SANDWICH_SOL105: str = "F7_SANDWICH_SOL105_MODES_TRAPS"
FAMILY_CLEAN_CONTROLS: str = "F8_VALIDATED_NON_MITC4_CLEAN_CONTROLS"

B7_CFRP_FAMILIES: tuple[str, ...] = (
    FAMILY_MITC4_EXIT0,
    FAMILY_ALT_SOLVER_TRAPS,
    FAMILY_PLY_DROP_1_20,
    FAMILY_ETW_TG_WET,
    FAMILY_BVID_CAI_SUBLAM,
    FAMILY_VCCT_BK_DEBOND,
    FAMILY_SANDWICH_SOL105,
    FAMILY_CLEAN_CONTROLS,
)

# Regexes for pure-Decimal Fortran/BDF/F06/INP/DAT parsing
_FORTRAN_COMPACT_RE = re.compile(r"^([+-]?(?:\d+(?:\.\d*)?|\.\d+))([+-]\d+)$")
_MYSTRAN_MITC4_RE = re.compile(
    r"code\s+not\s+written\s+for\s+composite\s+material\s+with\s+mitc4",
    re.IGNORECASE,
)
_MYSTRAN_ERROR_RE = re.compile(r"^\s*\*ERROR(?:\s+\d+)?\s*:", re.IGNORECASE)
_MYSTRAN_FATAL_RE = re.compile(
    r"(?:USER\s+FATAL\s+MESSAGE|FATAL\s+ERROR|PROGRAM\s+ABORTED|\*{3}\s*FATAL)",
    re.IGNORECASE,
)
_NONFINITE_RE = re.compile(
    r"(?i)(?:[+-]?\d*\.#(?:q?nan|s?nan|ind|inf)[a-z0-9]*|"
    r"(?<![A-Za-z0-9_])(?:s?nanq?|nan)(?![A-Za-z0-9_])|"
    r"(?<![A-Za-z0-9_])[+-]?infinity(?=\s|$|[,;)\]])|"
    r"(?<![A-Za-z0-9_])[+-]?inf(?=\s|$|[,;)\]]))"
)
_STAR_OVERFLOW_RE = re.compile(r"(?:^|\s)\*{6,16}(?=\s|$)")
_BORDER_CHARS = frozenset("* -|\t=")
_GLUED_SCI_RE = re.compile(r"[+-]?\d+\.\d+[EeDd][+-]\d{2,3}")
_EIG_ROW_RE = re.compile(
    r"^\s*(\d+)\s+([+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[EeDd][+-]?\d+|[+-]\d+)?)"
    r"(?:\s+m=(\d+))?(?:\s+n=(\d+))?"
)
_PCOMP_FT_TOKENS: frozenset[str] = frozenset({"HILL", "HOFF", "TSAI", "STRN", "MAXS", "PUCK"})


class SolverLicenseBoundaryError(ValueError):
    """Raised when solver license or copyleft linking boundaries are violated."""


def validate_solver_license_boundary(
    governance: Mapping[str, Mapping[str, Any]] = SOLVER_LICENSE_GOVERNANCE,
) -> dict[str, Any]:
    """Validate MYSTRAN=MIT and CalculiX=GPL-2.0-only unlinked external CLI boundary."""
    mys = governance.get("MYSTRAN")
    ccx = governance.get("CalculiX")
    if not isinstance(mys, Mapping) or not isinstance(ccx, Mapping):
        raise SolverLicenseBoundaryError("Missing MYSTRAN or CalculiX governance records.")
    if mys.get("spdx_license") != "MIT":
        raise SolverLicenseBoundaryError(
            f"MYSTRAN must carry SPDX 'MIT'; got {mys.get('spdx_license')!r}"
        )
    if ccx.get("spdx_license") != "GPL-2.0-only":
        raise SolverLicenseBoundaryError(
            f"CalculiX must carry SPDX 'GPL-2.0-only'; got {ccx.get('spdx_license')!r}"
        )
    for name, rec in (("MYSTRAN", mys), ("CalculiX", ccx)):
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
        "policy_excluded_models": list(POLICY_EXCLUDED_MODELS),
        "compliance_notice": MANDATORY_COMPLIANCE_NOTICE,
    }


def strict_decimal(value: Any, name: str = "value") -> Decimal:
    """Parse strictly to finite Decimal; reject bool, float, NaN, and Infinity."""
    if isinstance(value, bool):
        raise TypeError(f"{name}: bool is forbidden in pure-Decimal arithmetic")
    if isinstance(value, float):
        raise TypeError(f"{name}: Python float is forbidden in pure-Decimal arithmetic")
    d = to_decimal(value, name)
    if not d.is_finite():
        raise ValueError(f"{name}: non-finite Decimal ({d}) is forbidden")
    return d


def round_floor(val: Decimal | str | int, quant: Decimal = Q4) -> Decimal:
    """Conservative downward rounding for RF, MS, allowables, critical loads, lower bounds."""
    q = strict_decimal(val).quantize(quant, rounding=ROUND_FLOOR)
    return ZERO.quantize(quant, rounding=ROUND_FLOOR) if q == ZERO else q


def round_ceiling(val: Decimal | str | int, quant: Decimal = Q4) -> Decimal:
    """Conservative upward rounding for demands, errors, SERR, failure indices, upper bounds."""
    q = strict_decimal(val).quantize(quant, rounding=ROUND_CEILING)
    return ZERO.quantize(quant, rounding=ROUND_CEILING) if q == ZERO else q


def parse_fortran_decimal(token: str) -> Decimal:
    """Parse standard, D-exponent, or compact NASTRAN/Fortran exponent tokens into Decimal."""
    s = token.strip().replace("D", "E").replace("d", "e")
    if not s:
        raise ValueError("Empty Fortran numeric token")
    try:
        d = Decimal(s)
    except InvalidOperation:
        m = _FORTRAN_COMPACT_RE.match(s)
        if not m:
            raise ValueError(f"Unparseable Fortran numeric token: {token!r}") from None
        d = Decimal(f"{m.group(1)}E{m.group(2)}")
    if not d.is_finite():
        raise ValueError(f"Non-finite Fortran numeric token: {token!r}")
    return d


def dec_sqrt(val: Decimal | str | int) -> Decimal:
    """Pure-Decimal square root with strict non-negativity guard."""
    x = strict_decimal(val)
    if x < ZERO:
        raise ValueError(f"Cannot compute sqrt of negative Decimal: {x}")
    if x == ZERO:
        return ZERO
    with isolated_decimal_context(INTERNAL_PREC):
        return x.sqrt()


def dec_cbrt(val: Decimal | str | int) -> Decimal:
    """Pure-Decimal cube root via Newton-Raphson in 50-digit arithmetic."""
    x = strict_decimal(val)
    if x == ZERO:
        return ZERO
    sign = -ONE if x < ZERO else ONE
    ax = x.copy_abs()
    with isolated_decimal_context(INTERNAL_PREC):
        y = (ax.ln() / THREE).exp()
        tol = Decimal("1e-45")
        for _ in range(16):
            y_next = (TWO * y + ax / (y * y)) / THREE
            if (y_next - y).copy_abs() <= tol * y_next.copy_abs():
                y = y_next
                break
            y = y_next
        return sign * y


def dec_pow_nonneg(base: Decimal | str | int, exponent: Decimal | str | int) -> Decimal:
    """Pure-Decimal ``base ** exponent`` for ``base >= 0`` and ``exponent >= 0``."""
    b = strict_decimal(base)
    e = strict_decimal(exponent)
    if b < ZERO or e < ZERO:
        raise ValueError("dec_pow_nonneg requires base >= 0 and exponent >= 0")
    if e == ZERO:
        return ONE
    if b == ZERO:
        return ZERO
    if b == ONE:
        return ONE
    with isolated_decimal_context(INTERNAL_PREC):
        return (e * b.ln()).exp()


def _dec_sin_reduced(x: Decimal) -> Decimal:
    """Pure-Decimal sine for |x| <= pi/4 via Taylor series (internal prec=50)."""
    term = x
    acc = x
    x2 = x * x
    eps = Decimal("1e-47")
    for k in range(1, 50):
        term = -term * x2 / (Decimal(2 * k) * Decimal(2 * k + 1))
        acc += term
        if term.copy_abs() < eps:
            break
    return acc


def _dec_cos_reduced(x: Decimal) -> Decimal:
    """Pure-Decimal cosine for |x| <= pi/4 via Taylor series (internal prec=50)."""
    term = ONE
    acc = ONE
    x2 = x * x
    eps = Decimal("1e-47")
    for k in range(1, 50):
        term = -term * x2 / (Decimal(2 * k - 1) * Decimal(2 * k))
        acc += term
        if term.copy_abs() < eps:
            break
    return acc


def dec_cos_sin_deg(theta_deg: Decimal | str | int) -> tuple[Decimal, Decimal]:
    """Exact-symmetry pure-Decimal (cos, sin) in degrees."""
    d = strict_decimal(theta_deg)
    with isolated_decimal_context(INTERNAL_PREC):
        a = d % DEG_360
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
        if a > Decimal("45"):
            rad = (DEG_90 - a) * PI_DEC / DEG_180
            return (_dec_sin_reduced(rad), _dec_cos_reduced(rad))
        rad = a * PI_DEC / DEG_180
        return (_dec_cos_reduced(rad), _dec_sin_reduced(rad))


def dec_atan(val: Decimal | str | int) -> Decimal:
    """Pure-Decimal arctangent in radians using argument halving + Taylor series."""
    x = strict_decimal(val)
    if x == ZERO:
        return ZERO
    with isolated_decimal_context(INTERNAL_PREC):
        sign = -ONE if x < ZERO else ONE
        ax = x.copy_abs()
        # Repeated half-angle identity: atan(u) = 2 * atan(u / (1 + sqrt(1 + u^2)))
        halves = 0
        while ax > Decimal("0.125"):
            ax = ax / (ONE + (ONE + ax * ax).sqrt())
            halves += 1
        term = ax
        total = ax
        ax2 = ax * ax
        eps = Decimal("1e-47")
        for k in range(1, 60):
            term = -term * ax2
            delta = term / Decimal(2 * k + 1)
            total += delta
            if delta.copy_abs() < eps:
                break
        return sign * total * (TWO**halves)


def _invert_3x3(mat: tuple[tuple[Decimal, ...], ...]) -> tuple[tuple[Decimal, ...], ...]:
    """Exact pure-Decimal 3x3 matrix inverse via Gauss-Jordan elimination."""
    with isolated_decimal_context(INTERNAL_PREC):
        aug: list[list[Decimal]] = [
            [
                mat[r][0],
                mat[r][1],
                mat[r][2],
                ONE if r == 0 else ZERO,
                ONE if r == 1 else ZERO,
                ONE if r == 2 else ZERO,
            ]
            for r in range(3)
        ]
        for col in range(3):
            piv = max(range(col, 3), key=lambda r: aug[r][col].copy_abs())
            if aug[piv][col].copy_abs() <= Decimal("1e-35"):
                raise ValueError("Singular 3x3 matrix in CLPT stiffness inversion.")
            if piv != col:
                aug[col], aug[piv] = aug[piv], aug[col]
            pv = aug[col][col]
            for c in range(6):
                aug[col][c] /= pv
            for r in range(3):
                if r != col:
                    fac = aug[r][col]
                    if fac != ZERO:
                        for c in range(6):
                            aug[r][c] -= fac * aug[col][c]
        return tuple(tuple(row[3:6]) for row in aug)


def _matmul_3x3(
    a: tuple[tuple[Decimal, ...], ...],
    b: tuple[tuple[Decimal, ...], ...],
) -> tuple[tuple[Decimal, ...], ...]:
    """Exact pure-Decimal 3x3 matrix multiplication."""
    with isolated_decimal_context(INTERNAL_PREC):
        return tuple(
            tuple(sum((a[i][k] * b[k][j] for k in range(3)), ZERO) for j in range(3))
            for i in range(3)
        )


def _sub_3x3(
    a: tuple[tuple[Decimal, ...], ...],
    b: tuple[tuple[Decimal, ...], ...],
) -> tuple[tuple[Decimal, ...], ...]:
    """Exact pure-Decimal 3x3 matrix subtraction."""
    with isolated_decimal_context(INTERNAL_PREC):
        return tuple(tuple(a[i][j] - b[i][j] for j in range(3)) for i in range(3))


# =============================================================================
# 1. Orthotropic Material Stability & Exact CLPT [A][B][D] / [D*] / [H] Engine
# =============================================================================


@dataclass(frozen=True)
class OrthotropicMaterial:
    """Orthotropic ply material properties in pure Decimal (MPa, mm)."""

    material_id: str
    e1_mpa: Decimal
    e2_mpa: Decimal
    g12_mpa: Decimal
    nu12: Decimal
    g13_mpa: Decimal
    g23_mpa: Decimal
    e3_mpa: Decimal | None = None
    nu13: Decimal | None = None
    nu23: Decimal | None = None
    sb_mpa: Decimal = Decimal("68")


@dataclass(frozen=True)
class LaminatePly:
    """Single ply in a composite stack (bottom-to-top order)."""

    material: OrthotropicMaterial
    thickness_mm: Decimal
    angle_deg: Decimal


@dataclass(frozen=True)
class MaterialStabilityResult:
    """2D MAT8 and 3D CalculiX ENGINEERING CONSTANTS thermodynamic stability result."""

    valid: bool
    nu21: Decimal
    planar_det_factor: Decimal
    volumetric_det_factor: Decimal | None
    violations: tuple[str, ...]


def validate_orthotropic_stability(
    e1_mpa: Decimal | str,
    e2_mpa: Decimal | str,
    g12_mpa: Decimal | str,
    nu12: Decimal | str,
    *,
    e3_mpa: Decimal | str | None = None,
    nu13: Decimal | str | None = None,
    nu23: Decimal | str | None = None,
    g13_mpa: Decimal | str | None = None,
    g23_mpa: Decimal | str | None = None,
) -> MaterialStabilityResult:
    """Verify 2D MAT8 reciprocity (nu12*nu21 < 1) and optional 3D positive definiteness."""
    e1 = strict_decimal(e1_mpa, "e1_mpa")
    e2 = strict_decimal(e2_mpa, "e2_mpa")
    g12 = strict_decimal(g12_mpa, "g12_mpa")
    n12 = strict_decimal(nu12, "nu12")
    violations: list[str] = []

    if e1 <= ZERO:
        violations.append(f"E1={e1} must be > 0.")
    if e2 <= ZERO:
        violations.append(f"E2={e2} must be > 0.")
    if g12 <= ZERO:
        violations.append(f"G12={g12} must be > 0.")
    if g13_mpa is not None and strict_decimal(g13_mpa, "g13_mpa") <= ZERO:
        violations.append(f"G13={g13_mpa} must be > 0.")
    if g23_mpa is not None and strict_decimal(g23_mpa, "g23_mpa") <= ZERO:
        violations.append(f"G23={g23_mpa} must be > 0.")

    with isolated_decimal_context(INTERNAL_PREC):
        nu21 = (n12 * e2 / e1) if e1 > ZERO else ZERO
        planar_det = ONE - n12 * nu21
        if planar_det <= ZERO:
            violations.append(
                f"2D orthotropic thermodynamic instability: 1 - nu12*nu21 = "
                f"{round_floor(planar_det, Q6)} <= 0 (nu12={n12}, nu21={round_ceiling(nu21, Q6)})."
            )

        vol_det: Decimal | None = None
        if e3_mpa is not None and nu13 is not None and nu23 is not None:
            e3 = strict_decimal(e3_mpa, "e3_mpa")
            n13 = strict_decimal(nu13, "nu13")
            n23 = strict_decimal(nu23, "nu23")
            if e3 <= ZERO:
                violations.append(f"E3={e3} must be > 0.")
            else:
                n31 = n13 * e3 / e1 if e1 > ZERO else ZERO
                n32 = n23 * e3 / e2 if e2 > ZERO else ZERO
                if ONE - n13 * n31 <= ZERO:
                    violations.append("3D instability: 1 - nu13*nu31 <= 0.")
                if ONE - n23 * n32 <= ZERO:
                    violations.append("3D instability: 1 - nu23*nu32 <= 0.")
                vol_det = ONE - n12 * nu21 - n23 * n32 - n13 * n31 - TWO * nu21 * n32 * n13
                if vol_det <= ZERO:
                    violations.append(
                        f"3D orthotropic compliance matrix not positive definite: "
                        f"det_factor={round_floor(vol_det, Q6)} <= 0."
                    )

    return MaterialStabilityResult(
        valid=len(violations) == 0,
        nu21=round_ceiling(nu21, Q6),
        planar_det_factor=round_floor(planar_det, Q6),
        volumetric_det_factor=round_floor(vol_det, Q6) if vol_det is not None else None,
        violations=tuple(violations),
    )


def make_material_from_dict(card: Mapping[str, Any]) -> OrthotropicMaterial:
    """Build an OrthotropicMaterial from a string-serialized Decimal card."""
    return OrthotropicMaterial(
        material_id=str(card["material_id"]),
        e1_mpa=strict_decimal(card["e1_mpa"]),
        e2_mpa=strict_decimal(card["e2_mpa"]),
        g12_mpa=strict_decimal(card["g12_mpa"]),
        nu12=strict_decimal(card["nu12"]),
        g13_mpa=strict_decimal(card.get("g13_mpa", card.get("g1z_mpa", card["g12_mpa"]))),
        g23_mpa=strict_decimal(card.get("g23_mpa", card.get("g2z_mpa", card["g12_mpa"]))),
        e3_mpa=strict_decimal(card["e3_mpa"]) if "e3_mpa" in card else None,
        nu13=strict_decimal(card["nu13"]) if "nu13" in card else None,
        nu23=strict_decimal(card["nu23"]) if "nu23" in card else None,
        sb_mpa=strict_decimal(card.get("sb_mpa", "68")),
    )


def build_layup(
    angles_deg: Sequence[int | Decimal | str],
    mat: OrthotropicMaterial,
    ply_thickness_mm: Decimal | str,
    *,
    symmetric: bool = False,
) -> tuple[LaminatePly, ...]:
    """Construct ply stack bottom-to-top, mirroring when ``symmetric=True``."""
    t_p = strict_decimal(ply_thickness_mm)
    seq = [strict_decimal(a) for a in angles_deg]
    if symmetric:
        seq = seq + list(reversed(seq))
    return tuple(LaminatePly(material=mat, thickness_mm=t_p, angle_deg=a) for a in seq)


@dataclass(frozen=True)
class ClptStiffnessResult:
    """Exact pure-Decimal CLPT [A], [B], [D], reduced [D*], and transverse shear [H]."""

    total_thickness_mm: Decimal
    ply_count: int
    a_mat: tuple[tuple[Decimal, ...], ...]  # N/mm
    b_mat: tuple[tuple[Decimal, ...], ...]  # N
    d_mat: tuple[tuple[Decimal, ...], ...]  # N*mm
    d_star_mat: tuple[tuple[Decimal, ...], ...]  # N*mm ([D] - [B][A]^-1[B])
    h_mat: tuple[tuple[Decimal, ...], ...]  # 2x2 transverse shear [H44, H45; H45, H55] N/mm
    is_symmetric: bool
    max_abs_b: Decimal


def compute_clpt_abd(
    plies: Sequence[LaminatePly],
    shear_correction_k: Decimal = Decimal("0.83333333333333333333333333333333333333333333333333"),
) -> ClptStiffnessResult:
    """Compute exact pure-Decimal CLPT [A], [B], [D], [D*], and transverse shear [H]."""
    if not plies:
        raise ValueError("Laminate must contain at least one ply.")

    with isolated_decimal_context(INTERNAL_PREC):
        total_t = sum((p.thickness_mm for p in plies), ZERO)
        if total_t <= ZERO:
            raise ValueError("Total laminate thickness must be > 0.")

        a_acc = [[ZERO, ZERO, ZERO] for _ in range(3)]
        b_acc = [[ZERO, ZERO, ZERO] for _ in range(3)]
        d_acc = [[ZERO, ZERO, ZERO] for _ in range(3)]
        h_acc = [[ZERO, ZERO], [ZERO, ZERO]]

        z_bot = -total_t / TWO
        for ply in plies:
            m = ply.material
            chk = validate_orthotropic_stability(m.e1_mpa, m.e2_mpa, m.g12_mpa, m.nu12)
            if not chk.valid:
                raise ValueError(f"Invalid ply material {m.material_id}: {chk.violations}")

            nu21 = m.nu12 * m.e2_mpa / m.e1_mpa
            denom = ONE - m.nu12 * nu21
            q11 = m.e1_mpa / denom
            q22 = m.e2_mpa / denom
            q12 = m.nu12 * m.e2_mpa / denom
            q66 = m.g12_mpa

            c, s = dec_cos_sin_deg(ply.angle_deg)
            c2, s2 = c * c, s * s
            c3, s3 = c2 * c, s2 * s
            c4, s4 = c2 * c2, s2 * s2

            qb11 = q11 * c4 + TWO * (q12 + TWO * q66) * s2 * c2 + q22 * s4
            qb22 = q11 * s4 + TWO * (q12 + TWO * q66) * s2 * c2 + q22 * c4
            qb12 = (q11 + q22 - FOUR * q66) * s2 * c2 + q12 * (s4 + c4)
            qb16 = (q11 - q12 - TWO * q66) * s * c3 + (q12 - q22 + TWO * q66) * s3 * c
            qb26 = (q11 - q12 - TWO * q66) * s3 * c + (q12 - q22 + TWO * q66) * s * c3
            qb66 = (q11 + q22 - TWO * q12 - TWO * q66) * s2 * c2 + q66 * (s4 + c4)

            qbar = (
                (qb11, qb12, qb16),
                (qb12, qb22, qb26),
                (qb16, qb26, qb66),
            )

            z_top = z_bot + ply.thickness_mm
            dz1 = z_top - z_bot
            dz2 = (z_top * z_top - z_bot * z_bot) / TWO
            dz3 = (z_top**3 - z_bot**3) / THREE

            for i in range(3):
                for j in range(3):
                    a_acc[i][j] += qbar[i][j] * dz1
                    b_acc[i][j] += qbar[i][j] * dz2
                    d_acc[i][j] += qbar[i][j] * dz3

            # Transverse shear transformation: [H55 (1z), H45; H45, H44 (2z)]
            g13 = m.g13_mpa
            g23 = m.g23_mpa
            c55 = g13 * c2 + g23 * s2
            c44 = g13 * s2 + g23 * c2
            c45 = (g13 - g23) * s * c
            h_acc[0][0] += shear_correction_k * c55 * dz1
            h_acc[0][1] += shear_correction_k * c45 * dz1
            h_acc[1][0] += shear_correction_k * c45 * dz1
            h_acc[1][1] += shear_correction_k * c44 * dz1

            z_bot = z_top

        a_t = tuple(tuple(row) for row in a_acc)
        b_t = tuple(tuple(row) for row in b_acc)
        d_t = tuple(tuple(row) for row in d_acc)
        h_t = tuple(tuple(row) for row in h_acc)

        a_inv = _invert_3x3(a_t)
        ba_inv = _matmul_3x3(b_t, a_inv)
        ba_inv_b = _matmul_3x3(ba_inv, b_t)
        d_star = _sub_3x3(d_t, ba_inv_b)

        max_b = max(b_t[i][j].copy_abs() for i in range(3) for j in range(3))
        is_sym = max_b <= Decimal("1e-9")

    return ClptStiffnessResult(
        total_thickness_mm=total_t,
        ply_count=len(plies),
        a_mat=a_t,
        b_mat=b_t,
        d_mat=d_t,
        d_star_mat=d_star,
        h_mat=h_t,
        is_symmetric=is_sym,
        max_abs_b=round_ceiling(max_b, Q6),
    )


# =============================================================================
# 2. Validated Non-MITC4 Alternatives: PCOMP / PSHELL+MID4 / CalculiX COMPOSITE
# =============================================================================


def format_nastran_field_8(val: Decimal | int | str) -> str:
    """Format a scalar strictly into an 8-character NASTRAN small-field token."""
    if isinstance(val, int) and not isinstance(val, bool):
        s = str(val)
        if len(s) > 8:
            raise ValueError(f"Integer overflows 8-col NASTRAN field: {s}")
        return s.rjust(8)
    if isinstance(val, str):
        s = val.strip()
        if len(s) > 8:
            raise ValueError(f"String overflows 8-col NASTRAN field: {s!r}")
        return s.rjust(8)
    d = strict_decimal(val)
    if d == ZERO:
        return "0.0".rjust(8)
    # Try compact fixed format first
    for places in (4, 3, 2, 1, 0):
        q = Decimal("1") if places == 0 else Decimal("1").scaleb(-places)
        s = format(d.quantize(q), "f")
        if "." not in s:
            s += "."
        if len(s) <= 8 and Decimal(s) != ZERO:
            return s.rjust(8)
    # Compact scientific notation (e.g. 1.58-9 -> 6 chars)
    sign_ch = "-" if d < ZERO else ""
    ad = d.copy_abs()
    exp = ad.adjusted()
    mant = ad.scaleb(-exp)
    exp_str = f"{exp:+d}"
    budget = 8 - len(sign_ch) - len(exp_str)
    if budget < 2:
        raise ValueError(f"Decimal overflows 8-col NASTRAN field: {d}")
    dec_digits = max(0, budget - 2)
    q = Decimal("1") if dec_digits == 0 else Decimal("1").scaleb(-dec_digits)
    m_str = format(mant.quantize(q), "f")
    if "." not in m_str:
        m_str += "."
    tok = f"{sign_ch}{m_str}{exp_str}"
    while len(tok) > 8 and len(m_str) > 2:
        m_str = m_str[:-1]
        tok = f"{sign_ch}{m_str}{exp_str}"
    return tok.rjust(8)


def _join_fixed8(fields: Sequence[str]) -> str:
    padded = [f.ljust(8) if idx == 0 else f.rjust(8) for idx, f in enumerate(fields)]
    line = "".join(padded)
    if len(line) > 80:
        raise ValueError(f"NASTRAN card exceeds 80 columns ({len(line)}): {line!r}")
    return line


def _split_fixed8(line: str) -> list[str]:
    padded = line.ljust(80)
    return [padded[i * 8 : (i + 1) * 8] for i in range(10)]


@dataclass(frozen=True)
class PshellMid4Equivalent:
    """Exact CLPT-to-NASTRAN PSHELL + MAT2 (MID1/MID2/MID3/MID4) homogenized cards."""

    total_thickness_mm: Decimal
    ts_over_t: Decimal
    requires_mid4: bool
    g_membrane: tuple[Decimal, Decimal, Decimal, Decimal, Decimal, Decimal]  # G11,12,13,22,23,33
    g_bending: tuple[Decimal, Decimal, Decimal, Decimal, Decimal, Decimal]
    g_shear: tuple[Decimal, Decimal, Decimal]  # G11(55), G12(45), G22(44)
    g_coupling: tuple[Decimal, Decimal, Decimal, Decimal, Decimal, Decimal] | None
    reconstructed_a_err_pct: Decimal
    reconstructed_b_err_pct: Decimal
    reconstructed_d_err_pct: Decimal


def compute_pshell_mid4_equivalent(
    plies: Sequence[LaminatePly],
    ts_over_t: Decimal = Decimal("0.8333"),
) -> PshellMid4Equivalent:
    """Derive exact MYSTRAN/NASTRAN PSHELL+MAT2 (MID1/MID2/MID3/MID4) from CLPT [A][B][D][H]."""
    abd = compute_clpt_abd(plies)
    t_tot = abd.total_thickness_mm
    ts_t = strict_decimal(ts_over_t)
    if ts_t <= ZERO:
        raise ValueError("ts_over_t must be > 0.")

    with isolated_decimal_context(INTERNAL_PREC):
        t2 = t_tot * t_tot
        t3 = t2 * t_tot

        def _pack_sym3(mat: tuple[tuple[Decimal, ...], ...], scale: Decimal) -> tuple[Decimal, ...]:
            return (
                (mat[0][0] * scale).quantize(Q4),
                (mat[0][1] * scale).quantize(Q4),
                (mat[0][2] * scale).quantize(Q4),
                (mat[1][1] * scale).quantize(Q4),
                (mat[1][2] * scale).quantize(Q4),
                (mat[2][2] * scale).quantize(Q4),
            )

        gm = _pack_sym3(abd.a_mat, ONE / t_tot)
        gb = _pack_sym3(abd.d_mat, TWELVE / t3)
        gs = (
            (abd.h_mat[0][0] / (ts_t * t_tot)).quantize(Q4),
            (abd.h_mat[0][1] / (ts_t * t_tot)).quantize(Q4),
            (abd.h_mat[1][1] / (ts_t * t_tot)).quantize(Q4),
        )
        req_mid4 = not abd.is_symmetric
        gc = _pack_sym3(abd.b_mat, ONE / t2) if req_mid4 else None

        # Round-trip stiffness reconstruction error (%)
        def _max_rel_err(
            orig: tuple[tuple[Decimal, ...], ...],
            packed: tuple[Decimal, ...] | None,
            inv_scale: Decimal,
        ) -> Decimal:
            if packed is None:
                return ZERO
            rec = (
                (packed[0] * inv_scale, packed[1] * inv_scale, packed[2] * inv_scale),
                (packed[1] * inv_scale, packed[3] * inv_scale, packed[4] * inv_scale),
                (packed[2] * inv_scale, packed[4] * inv_scale, packed[5] * inv_scale),
            )
            ref_norm = max(orig[i][j].copy_abs() for i in range(3) for j in range(3))
            if ref_norm <= Decimal("1e-12"):
                return ZERO
            max_diff = max(
                (orig[i][j] - rec[i][j]).copy_abs() for i in range(3) for j in range(3)
            )
            return round_ceiling((max_diff / ref_norm) * HUNDRED, Q4)

        a_err = _max_rel_err(abd.a_mat, gm, t_tot)
        b_err = _max_rel_err(abd.b_mat, gc, t2) if req_mid4 else ZERO
        d_err = _max_rel_err(abd.d_mat, gb, t3 / TWELVE)

    return PshellMid4Equivalent(
        total_thickness_mm=round_floor(t_tot, Q6),
        ts_over_t=ts_t,
        requires_mid4=req_mid4,
        g_membrane=(gm[0], gm[1], gm[2], gm[3], gm[4], gm[5]),
        g_bending=(gb[0], gb[1], gb[2], gb[3], gb[4], gb[5]),
        g_shear=gs,
        g_coupling=(gc[0], gc[1], gc[2], gc[3], gc[4], gc[5]) if gc is not None else None,
        reconstructed_a_err_pct=a_err,
        reconstructed_b_err_pct=b_err,
        reconstructed_d_err_pct=d_err,
    )


def generate_mystran_non_mitc4_pcomp_bdf(
    plate_a_mm: Decimal | str,
    plate_b_mm: Decimal | str,
    plies: Sequence[LaminatePly],
    applied_nx_n_mm: Decimal | str,
    *,
    quad4typ: str = "MIN4",
    ft_theory: str = "TSAI",
    include_sb: bool = True,
    inject_t1_t4_override: bool = False,
) -> str:
    """Generate a strict 80-col MYSTRAN SOL 105 PCOMP/MAT8 BDF deck (default non-MITC4 MIN4)."""
    a_len = strict_decimal(plate_a_mm)
    b_len = strict_decimal(plate_b_mm)
    n_x = strict_decimal(applied_nx_n_mm)
    mat = plies[0].material
    sb_field = format_nastran_field_8(mat.sb_mpa) if include_sb else "        "

    lines: list[str] = [
        "$ MYSTRAN (MIT, external_cli_only) SOL 105 Non-MITC4 PCOMP Buckling Deck",
        f"$ {MANDATORY_COMPLIANCE_NOTICE}",
        f"$ PROVENANCE: {PROVENANCE_TAG_SYNTHETIC}",
        "SOL 105",
        "CEND",
        "TITLE = B7-LABS-3 NON-MITC4 PCOMP SOL 105 BUCKLING",
        "ECHO = NONE",
        "SPC = 1",
        "SUBCASE 1",
        "  LABEL = PRELOAD_STATIC",
        "  LOAD = 10",
        "  DISP = ALL",
        "SUBCASE 2",
        "  LABEL = SOL105_BUCKLING",
        "  STATSUB = 1",
        "  METHOD = 20",
        "  DISP = ALL",
        "BEGIN BULK",
        _join_fixed8(["PARAM", "POST", "-1"]),
        _join_fixed8(["PARAM", "QUAD4TYP", quad4typ.upper()]),
        _join_fixed8(["EIGRL", "20", "", "", "5"]),
        # Right-handed CORD2R aligned with plate X-Y-Z
        _join_fixed8(["CORD2R", "100", "0", "0.0", "0.0", "0.0", "0.0", "0.0", "1.0"]),
        _join_fixed8(["", "1.0", "0.0", "0.0"]),
        # 4-node plate patch (2x2 SSSS mini-mesh: 9 GRIDs, 4 CQUAD4s)
    ]

    gid = 1
    half_a = a_len / TWO
    half_b = b_len / TWO
    xs = (ZERO, half_a, a_len)
    ys = (ZERO, half_b, b_len)
    for y_c in ys:
        for x_c in xs:
            lines.append(
                _join_fixed8(
                    [
                        "GRID",
                        format_nastran_field_8(gid),
                        "0",
                        format_nastran_field_8(x_c),
                        format_nastran_field_8(y_c),
                        "0.0",
                    ]
                )
            )
            gid += 1

    # 4 CQUAD4 elements referencing PID=10
    quads = ((1, 2, 5, 4), (2, 3, 6, 5), (4, 5, 8, 7), (5, 6, 9, 8))
    for eid, (n1, n2, n3, n4) in enumerate(quads, start=1):
        lines.append(
            _join_fixed8(
                [
                    "CQUAD4",
                    format_nastran_field_8(eid),
                    "10",
                    format_nastran_field_8(n1),
                    format_nastran_field_8(n2),
                    format_nastran_field_8(n3),
                    format_nastran_field_8(n4),
                    "100",
                ]
            )
        )
        if inject_t1_t4_override and eid == 1:
            lines.append(_join_fixed8(["", "", "", "2.0", "2.0", "2.0", "2.0"]))

    # PCOMP card: field 5 = SB (cols 33-40), field 6 = FT (cols 41-48)
    z0 = -(sum((p.thickness_mm for p in plies), ZERO) / TWO)
    lines.append(
        _join_fixed8(
            [
                "PCOMP",
                "10",
                format_nastran_field_8(z0),
                "0.0",
                sb_field,
                ft_theory.upper(),
                "0.0",
                "0.0",
                "",
            ]
        )
    )
    for idx in range(0, len(plies), 2):
        row = [""]
        for sub in plies[idx : idx + 2]:
            row.extend(
                [
                    "1",
                    format_nastran_field_8(sub.thickness_mm),
                    format_nastran_field_8(sub.angle_deg),
                    "YES",
                ]
            )
        lines.append(_join_fixed8(row))

    # MAT8 card
    lines.append(
        _join_fixed8(
            [
                "MAT8",
                "1",
                format_nastran_field_8(mat.e1_mpa),
                format_nastran_field_8(mat.e2_mpa),
                format_nastran_field_8(mat.nu12),
                format_nastran_field_8(mat.g12_mpa),
                format_nastran_field_8(mat.g13_mpa),
                format_nastran_field_8(mat.g23_mpa),
                "1.58-9",
            ]
        )
    )

    # SSSS boundary conditions & uniaxial edge load
    edge_load_corner = round_ceiling(n_x * b_len / FOUR, Q4)
    edge_load_mid = round_ceiling(n_x * b_len / TWO, Q4)
    for nid in (1, 2, 3, 4, 6, 7, 8, 9):
        lines.append(_join_fixed8(["SPC1", "1", "3", format_nastran_field_8(nid)]))
    lines.append(_join_fixed8(["SPC1", "1", "126", "1"]))
    lines.append(_join_fixed8(["SPC1", "1", "16", "4"]))
    lines.append(_join_fixed8(["SPC1", "1", "16", "7"]))
    lines.append(
        _join_fixed8(["FORCE", "10", "3", "0", format_nastran_field_8(edge_load_corner), "-1.0"])
    )
    lines.append(
        _join_fixed8(["FORCE", "10", "6", "0", format_nastran_field_8(edge_load_mid), "-1.0"])
    )
    lines.append(
        _join_fixed8(["FORCE", "10", "9", "0", format_nastran_field_8(edge_load_corner), "-1.0"])
    )
    lines.append("ENDDATA")
    return "\n".join(lines) + "\n"


def generate_mystran_pshell_mid4_bdf(
    plate_a_mm: Decimal | str,
    plate_b_mm: Decimal | str,
    plies: Sequence[LaminatePly],
    applied_nx_n_mm: Decimal | str,
    *,
    quad4typ: str = "MIN4",
    omit_mid4_intentionally: bool = False,
) -> tuple[str, PshellMid4Equivalent]:
    """Generate MYSTRAN SOL 105 PSHELL + MAT2 (MID1/MID2/MID3/MID4) non-PCOMP deck."""
    a_len = strict_decimal(plate_a_mm)
    b_len = strict_decimal(plate_b_mm)
    n_x = strict_decimal(applied_nx_n_mm)
    eq = compute_pshell_mid4_equivalent(plies)

    use_mid4 = eq.requires_mid4 and not omit_mid4_intentionally
    mid4_field = "4" if use_mid4 else ""

    def _mat2_card(mid: int, g6: tuple[Decimal, ...]) -> str:
        return _join_fixed8(
            [
                "MAT2",
                format_nastran_field_8(mid),
                format_nastran_field_8(g6[0]),
                format_nastran_field_8(g6[1]),
                format_nastran_field_8(g6[2]),
                format_nastran_field_8(g6[3]),
                format_nastran_field_8(g6[4]),
                format_nastran_field_8(g6[5]),
            ]
        )

    lines: list[str] = [
        "$ MYSTRAN (MIT, external_cli_only) SOL 105 Homogenized PSHELL+MAT2+MID4 Deck",
        f"$ {MANDATORY_COMPLIANCE_NOTICE}",
        f"$ PROVENANCE: {PROVENANCE_TAG_SYNTHETIC}",
        "SOL 105",
        "CEND",
        "TITLE = B7-LABS-3 HOMOGENIZED PSHELL+MID4 SOL 105 BUCKLING",
        "ECHO = NONE",
        "SPC = 1",
        "SUBCASE 1",
        "  LOAD = 10",
        "SUBCASE 2",
        "  STATSUB = 1",
        "  METHOD = 20",
        "BEGIN BULK",
        _join_fixed8(["PARAM", "POST", "-1"]),
        _join_fixed8(["PARAM", "QUAD4TYP", quad4typ.upper()]),
        _join_fixed8(["EIGRL", "20", "", "", "5"]),
        # PSHELL: PID, MID1, T, MID2, 12I/T^3, MID3, TS/T, NSM, [cont: Z1, Z2, MID4]
        _join_fixed8(
            [
                "PSHELL",
                "10",
                "1",
                format_nastran_field_8(eq.total_thickness_mm),
                "2",
                "1.0",
                "3",
                format_nastran_field_8(eq.ts_over_t),
                "0.0",
                "+PSH1",
            ]
        ),
        _join_fixed8(
            [
                "+PSH1",
                format_nastran_field_8(-(eq.total_thickness_mm / TWO)),
                format_nastran_field_8(eq.total_thickness_mm / TWO),
                mid4_field,
            ]
        ),
        _mat2_card(1, eq.g_membrane),
        _mat2_card(2, eq.g_bending),
        _mat2_card(3, (eq.g_shear[0], eq.g_shear[1], ZERO, eq.g_shear[2], ZERO, ZERO)),
    ]
    if use_mid4 and eq.g_coupling is not None:
        lines.append(_mat2_card(4, eq.g_coupling))

    # Minimal 4-element SSSS patch
    xs = (ZERO, a_len / TWO, a_len)
    ys = (ZERO, b_len / TWO, b_len)
    gid = 1
    for y_c in ys:
        for x_c in xs:
            lines.append(
                _join_fixed8(
                    [
                        "GRID",
                        format_nastran_field_8(gid),
                        "0",
                        format_nastran_field_8(x_c),
                        format_nastran_field_8(y_c),
                        "0.0",
                    ]
                )
            )
            gid += 1
    for eid, (n1, n2, n3, n4) in enumerate(
        ((1, 2, 5, 4), (2, 3, 6, 5), (4, 5, 8, 7), (5, 6, 9, 8)), start=1
    ):
        lines.append(
            _join_fixed8(
                [
                    "CQUAD4",
                    format_nastran_field_8(eid),
                    "10",
                    format_nastran_field_8(n1),
                    format_nastran_field_8(n2),
                    format_nastran_field_8(n3),
                    format_nastran_field_8(n4),
                ]
            )
        )
    edge_load_mid = round_ceiling(n_x * b_len / TWO, Q4)
    lines.append(_join_fixed8(["SPC1", "1", "123", "1"]))
    lines.append(_join_fixed8(["SPC1", "1", "3", "2", "3", "4", "6", "7", "8", "9"]))
    lines.append(
        _join_fixed8(["FORCE", "10", "6", "0", format_nastran_field_8(edge_load_mid), "-1.0"])
    )
    lines.append("ENDDATA")
    return "\n".join(lines) + "\n", eq


def generate_calculix_composite_buckle_inp(
    plate_a_mm: Decimal | str,
    plate_b_mm: Decimal | str,
    plies: Sequence[LaminatePly],
    applied_nx_n_mm: Decimal | str,
    *,
    element_type: str = "S8R",
    include_composite_keyword: bool = True,
    include_orientation: bool = True,
) -> str:
    """Generate a CalculiX (GPL-2.0-only external CLI) *SHELL SECTION, COMPOSITE *BUCKLE deck."""
    a_len = strict_decimal(plate_a_mm)
    b_len = strict_decimal(plate_b_mm)
    n_x = strict_decimal(applied_nx_n_mm)
    mat = plies[0].material
    e3 = mat.e3_mpa if mat.e3_mpa is not None else mat.e2_mpa
    nu13 = mat.nu13 if mat.nu13 is not None else mat.nu12
    nu23 = mat.nu23 if mat.nu23 is not None else Decimal("0.42")

    eltype = element_type.upper()
    total_load = round_ceiling(n_x * b_len, Q4)
    sec_hdr = "*SHELL SECTION, ELSET=EALL"
    if include_composite_keyword:
        sec_hdr += ", COMPOSITE"
    if include_orientation:
        sec_hdr += ", ORIENTATION=OR_BASE"

    lines: list[str] = [
        "** CalculiX (GPL-2.0-only, external_cli_only, gpl_runtime_linked=False)",
        f"** {MANDATORY_COMPLIANCE_NOTICE}",
        f"** PROVENANCE: {PROVENANCE_TAG_SYNTHETIC}",
        "*HEADING",
        "B7-LABS-3 CalculiX S8R COMPOSITE SHELL BUCKLE ALTERNATIVE",
        "*NODE, NSET=NALL",
        "1, 0.0, 0.0, 0.0",
        f"2, {a_len}, 0.0, 0.0",
        f"3, {a_len}, {b_len}, 0.0",
        f"4, 0.0, {b_len}, 0.0",
        f"5, {a_len / TWO}, 0.0, 0.0",
        f"6, {a_len}, {b_len / TWO}, 0.0",
        f"7, {a_len / TWO}, {b_len}, 0.0",
        f"8, 0.0, {b_len / TWO}, 0.0",
        f"*ELEMENT, TYPE={eltype}, ELSET=EALL",
        "1, 1, 2, 3, 4, 5, 6, 7, 8" if eltype.startswith("S8") else "1, 1, 2, 3, 4",
        "*NSET, NSET=EDGE_X0",
        "1, 8, 4",
        "*NSET, NSET=EDGE_XA",
        "2, 6, 3",
        "*NSET, NSET=PERIM",
        "1, 2, 3, 4, 5, 6, 7, 8",
        f"*MATERIAL, NAME={mat.material_id}",
        "*ELASTIC, TYPE=ENGINEERING CONSTANTS",
        (
            f"{mat.e1_mpa}, {mat.e2_mpa}, {e3}, {mat.nu12}, "
            f"{nu13}, {nu23}, {mat.g12_mpa}, {mat.g13_mpa}"
        ),
        f"{mat.g23_mpa}",
    ]
    if include_orientation:
        lines.extend(
            [
                "*ORIENTATION, NAME=OR_BASE, SYSTEM=RECTANGULAR",
                "1.0, 0.0, 0.0, 0.0, 1.0, 0.0",
            ]
        )
        seen_angles: set[str] = set()
        for ply in plies:
            tag = _angle_orient_name(ply.angle_deg)
            if tag not in seen_angles:
                seen_angles.add(tag)
                c, s = dec_cos_sin_deg(ply.angle_deg)
                lines.extend(
                    [
                        f"*ORIENTATION, NAME={tag}, SYSTEM=RECTANGULAR",
                        f"{round_floor(c, Q6)}, {round_floor(s, Q6)}, 0.0, "
                        f"{round_floor(-s, Q6)}, {round_floor(c, Q6)}, 0.0",
                    ]
                )
    lines.append(sec_hdr)
    for ply in plies:
        tag = _angle_orient_name(ply.angle_deg) if include_orientation else ""
        if tag:
            lines.append(f"{ply.thickness_mm}, , {ply.material.material_id}, {tag}")
        else:
            lines.append(f"{ply.thickness_mm}, , {ply.material.material_id}")
    lines.extend(
        [
            "*BOUNDARY",
            "PERIM, 3, 3, 0.0",
            "EDGE_X0, 1, 1, 0.0",
            "1, 2, 2, 0.0",
            "*STEP",
            "*BUCKLE",
            "5",
            "*CLOAD",
            f"6, 1, {-total_load}",
            "*NODE FILE",
            "U",
            "*END STEP",
        ]
    )
    return "\n".join(lines) + "\n"


def _angle_orient_name(angle_deg: Decimal) -> str:
    s = str(angle_deg.normalize()).replace("-", "M").replace(".", "P")
    return f"OR_A{s}"


@dataclass(frozen=True)
class MystranCompositeAuditResult:
    """Audit result for MYSTRAN BDF + F06 composite buckling deck (PCOMP or PSHELL+MID4)."""

    valid: bool
    alternative_type: str  # "NON_MITC4_PCOMP" | "PSHELL_MID4" | "MITC4_PCOMP_UNSUPPORTED"
    quad4typ: str
    has_pcomp: bool
    has_pshell: bool
    has_mid4: bool
    exit_code: int
    mitc4_exit0_detected: bool
    leading_lambda: Decimal | None
    error_codes: tuple[str, ...]
    diagnostics: tuple[str, ...]


def audit_mystran_composite_deck_and_f06(
    bdf_text: str,
    f06_text: str,
    *,
    exit_code: int = 0,
    expected_plies: Sequence[LaminatePly] | None = None,
    solver_license: str = "MIT",
    gpl_runtime_linked: bool = False,
) -> MystranCompositeAuditResult:
    """Audit MYSTRAN composite BDF + F06 catching 2026-12-27 MITC4 exit=0 & PSHELL/MID4 traps."""
    errors: list[str] = []
    diags: list[str] = []

    if solver_license != "MIT" or gpl_runtime_linked:
        errors.append(ERR_LICENSE_BOUNDARY)
        diags.append(
            f"MYSTRAN license boundary violated: spdx={solver_license!r}, "
            f"gpl_runtime_linked={gpl_runtime_linked}."
        )

    quad4typ = "MIN4"  # MYSTRAN default when PARAM,QUAD4TYP is absent
    has_pcomp = False
    has_pshell = False
    has_mid4 = False
    pcomp_pids: set[int] = set()
    cquad4_t1t4_overrides: list[tuple[int | None, list[str]]] = []
    pshell_t: Decimal | None = None
    mat2_cards: dict[int, tuple[Decimal, ...]] = {}
    pshell_mids: dict[str, int | None] = {"mid1": None, "mid2": None, "mid3": None, "mid4": None}

    bdf_lines = bdf_text.splitlines()
    idx = 0
    while idx < len(bdf_lines):
        raw = bdf_lines[idx]
        if not raw.strip() or raw.lstrip().startswith("$"):
            idx += 1
            continue
        fields = _split_fixed8(raw)
        card = fields[0].strip().upper()
        if card == "PARAM":
            pname = fields[1].strip().upper()
            pval = fields[2].strip().upper()
            if pname == "QUAD4TYP":
                quad4typ = pval
        elif card == "PCOMP":
            has_pcomp = True
            with contextlib.suppress(ValueError):
                pcomp_pids.add(int(fields[1].strip()))
            f5 = fields[4].strip().upper()
            f6 = fields[5].strip().upper()
            if f5 in _PCOMP_FT_TOKENS:
                errors.append(ERR_PCOMP_SYNTAX_OR_T1T4)
                diags.append(f"PCOMP field 5 (SB) contains FT token {f5!r} (shifted card).")
            elif not f5 and f6 in _PCOMP_FT_TOKENS:
                errors.append(ERR_PCOMP_SYNTAX_OR_T1T4)
                diags.append(f"PCOMP specifies FT={f6!r} with blank SB in field 5.")
        elif card == "CQUAD4":
            pid_c4: int | None = None
            with contextlib.suppress(ValueError):
                pid_c4 = int(fields[2].strip())
            if idx + 1 < len(bdf_lines):
                nxt = bdf_lines[idx + 1]
                nf = _split_fixed8(nxt)
                ncard = nf[0].strip().upper()
                if nxt.strip() and (not ncard or ncard.startswith("+")):
                    t_vals = [nf[k].strip() for k in (3, 4, 5, 6)]
                    if any(t_vals):
                        cquad4_t1t4_overrides.append((pid_c4, t_vals))
                    idx += 1
        elif card == "MAT8":
            try:
                e1 = parse_fortran_decimal(fields[2])
                e2 = parse_fortran_decimal(fields[3])
                nu12 = parse_fortran_decimal(fields[4])
                g12 = parse_fortran_decimal(fields[5])
                chk = validate_orthotropic_stability(e1, e2, g12, nu12)
                if not chk.valid:
                    errors.append(ERR_MAT8_OR_3D_STABILITY)
                    diags.extend(chk.violations)
            except ValueError as exc:
                errors.append(ERR_MAT8_OR_3D_STABILITY)
                diags.append(f"MAT8 parse failure: {exc}")
        elif card == "PSHELL":
            has_pshell = True
            with contextlib.suppress(ValueError):
                pshell_mids["mid1"] = int(fields[2].strip()) if fields[2].strip() else None
                pshell_t = parse_fortran_decimal(fields[3]) if fields[3].strip() else None
                pshell_mids["mid2"] = int(fields[4].strip()) if fields[4].strip() else None
                pshell_mids["mid3"] = int(fields[6].strip()) if fields[6].strip() else None
            if idx + 1 < len(bdf_lines):
                nxt = bdf_lines[idx + 1]
                nf = _split_fixed8(nxt)
                ncard = nf[0].strip().upper()
                if nxt.strip() and (not ncard or ncard.startswith("+")):
                    m4_s = nf[3].strip()
                    if m4_s:
                        with contextlib.suppress(ValueError):
                            pshell_mids["mid4"] = int(m4_s)
                            has_mid4 = True
                    idx += 1
        elif card == "MAT2":
            with contextlib.suppress(ValueError):
                mid = int(fields[1].strip())
                g6 = tuple(
                    parse_fortran_decimal(fields[k]) if fields[k].strip() else ZERO
                    for k in range(2, 8)
                )
                mat2_cards[mid] = g6
        idx += 1

    # Order-independent check: CQUAD4 T1..T4 thickness overrides are forbidden on PCOMP PIDs
    for pid_c4, t_vals in cquad4_t1t4_overrides:
        if pid_c4 in pcomp_pids or has_pcomp:
            errors.append(ERR_PCOMP_SYNTAX_OR_T1T4)
            diags.append(f"Forbidden CQUAD4 T1..T4 override {t_vals} on PCOMP (PID={pid_c4}).")

    # Check BDF MITC4 + PCOMP incompatibility
    if has_pcomp and quad4typ in MYSTRAN_FORBIDDEN_COMPOSITE_QUAD4TYP:
        errors.append(ERR_MYSTRAN_MITC4_BDF_CARD)
        diags.append(
            f"MYSTRAN {OBSERVED_MYSTRAN_VERSION} forbids PARAM,QUAD4TYP,{quad4typ} with PCOMP."
        )

    # Check PSHELL+MID4 completeness & stiffness equivalence against expected_plies
    if has_pshell and expected_plies is not None:
        ref_eq = compute_pshell_mid4_equivalent(expected_plies)
        if ref_eq.requires_mid4 and not has_mid4:
            errors.append(ERR_PSHELL_MISSING_MID4)
            diags.append(
                "PSHELL omits MID4 coupling material on asymmetric laminate ([B] != 0); "
                "drops [B] coupling and overpredicts buckling load."
            )
        if pshell_t is not None and (pshell_t - ref_eq.total_thickness_mm).copy_abs() > Decimal(
            "0.01"
        ):
            errors.append(ERR_PSHELL_STIFFNESS_MISMATCH)
            diags.append(
                f"PSHELL thickness {pshell_t} mm != CLPT {ref_eq.total_thickness_mm} mm."
            )
        m1 = pshell_mids["mid1"]
        m2 = pshell_mids["mid2"]
        if m1 in mat2_cards and m2 in mat2_cards:
            gm_deck = mat2_cards[m1]
            gb_deck = mat2_cards[m2]
            with isolated_decimal_context(INTERNAL_PREC):
                for label, deck_g, ref_g in (
                    ("MID1_membrane", gm_deck, ref_eq.g_membrane),
                    ("MID2_bending", gb_deck, ref_eq.g_bending),
                ):
                    ref_scale = max(x.copy_abs() for x in ref_g)
                    if ref_scale > ZERO:
                        max_d = max((a - b).copy_abs() for a, b in zip(deck_g, ref_g, strict=True))
                        rel = Decimal(max_d) / Decimal(ref_scale)
                        if rel > Decimal("0.02"):
                            errors.append(ERR_PSHELL_STIFFNESS_MISMATCH)
                            pct = round_ceiling(rel * HUNDRED, Q2)
                            diags.append(f"PSHELL {label} MAT2 mismatch ({pct}% > 2%).")

    # Audit .F06 for real 2026-12-27 exit=0 MITC4 composite error, fatals, non-finite, eigenvalues
    mitc4_f06 = False
    leading_lambda: Decimal | None = None
    in_eig_table = False
    for ln_no, line in enumerate(f06_text.splitlines(), start=1):
        stripped = line.strip()
        if stripped.startswith("$"):
            continue
        if _MYSTRAN_MITC4_RE.search(line):
            mitc4_f06 = True
            errors.append(ERR_MYSTRAN_MITC4_EXIT0)
            diags.append(
                f"Line {ln_no} (exit={exit_code}): MYSTRAN silent MITC4 composite failure: "
                f"{stripped}"
            )
        elif _MYSTRAN_ERROR_RE.match(line) or _MYSTRAN_FATAL_RE.search(line):
            errors.append(ERR_SOLVER_FATAL_OR_NONFINITE)
            diags.append(f"Line {ln_no}: MYSTRAN fatal/error: {stripped[:100]}")
        if _NONFINITE_RE.search(line) or (
            not set(stripped).issubset(_BORDER_CHARS) and _STAR_OVERFLOW_RE.search(line)
        ):
            errors.append(ERR_SOLVER_FATAL_OR_NONFINITE)
            diags.append(f"Line {ln_no}: Non-finite or Fortran **** overflow.")
        upper = line.upper()
        if "E I G E N V A L U E" in upper or "BUCKLING EIGENVALUES" in upper:
            in_eig_table = True
            continue
        if in_eig_table:
            if not stripped:
                if leading_lambda is not None:
                    in_eig_table = False
                continue
            m_eig = _EIG_ROW_RE.match(line)
            if m_eig and leading_lambda is None:
                leading_lambda = parse_fortran_decimal(m_eig.group(2))

    if exit_code != 0:
        errors.append(ERR_SOLVER_FATAL_OR_NONFINITE)
        diags.append(f"MYSTRAN returned non-zero exit code {exit_code}.")
    if leading_lambda is None and not mitc4_f06:
        errors.append(ERR_SOLVER_FATAL_OR_NONFINITE)
        diags.append("MYSTRAN .F06 produced zero buckling eigenvalues.")
    elif leading_lambda is not None and leading_lambda <= ZERO:
        errors.append(ERR_NEGATIVE_BUCKLING_EIGENVALUE)
        diags.append(
            f"MYSTRAN SOL 105 leading eigenvalue lambda_1={leading_lambda} <= 0 (load reversal)."
        )

    alt_type = (
        "MITC4_PCOMP_UNSUPPORTED"
        if (mitc4_f06 or (has_pcomp and quad4typ in MYSTRAN_FORBIDDEN_COMPOSITE_QUAD4TYP))
        else ("PSHELL_MID4" if has_pshell and not has_pcomp else "NON_MITC4_PCOMP")
    )
    dedup = tuple(dict.fromkeys(errors))
    return MystranCompositeAuditResult(
        valid=len(dedup) == 0,
        alternative_type=alt_type,
        quad4typ=quad4typ,
        has_pcomp=has_pcomp,
        has_pshell=has_pshell,
        has_mid4=has_mid4,
        exit_code=exit_code,
        mitc4_exit0_detected=mitc4_f06,
        leading_lambda=leading_lambda,
        error_codes=dedup,
        diagnostics=tuple(diags),
    )


@dataclass(frozen=True)
class CalculixCompositeAuditResult:
    """Audit result for CalculiX *SHELL SECTION, COMPOSITE .inp + *BUCKLE .dat deck."""

    valid: bool
    element_type: str
    has_composite_section: bool
    has_orientation: bool
    leading_lambda: Decimal | None
    spdx_license: str
    gpl_runtime_linked: bool
    error_codes: tuple[str, ...]
    diagnostics: tuple[str, ...]


def audit_calculix_composite_deck_and_dat(
    inp_text: str,
    dat_text: str,
    *,
    spdx_license: str = "GPL-2.0-only",
    execution_mode: str = "external_cli_only",
    gpl_runtime_linked: bool = False,
) -> CalculixCompositeAuditResult:
    """Audit CalculiX *SHELL SECTION, COMPOSITE .inp + *BUCKLE .dat (GPL-2.0-only CLI)."""
    errors: list[str] = []
    diags: list[str] = []

    if (
        spdx_license != "GPL-2.0-only"
        or execution_mode != "external_cli_only"
        or gpl_runtime_linked
    ):
        errors.append(ERR_LICENSE_BOUNDARY)
        diags.append(
            f"CalculiX license/linking boundary violated: spdx={spdx_license!r}, "
            f"mode={execution_mode!r}, gpl_runtime_linked={gpl_runtime_linked}."
        )

    elem_type = ""
    has_comp = False
    has_orient = False
    reading_eng_const = False
    eng_tokens: list[Decimal] = []

    for raw in inp_text.splitlines():
        s = raw.strip()
        if not s or s.startswith("**"):
            continue
        up = s.upper()
        if up.startswith("*"):
            reading_eng_const = False
            if up.startswith("*ELEMENT"):
                m_t = re.search(r"TYPE\s*=\s*([A-Z0-9]+)", up)
                if m_t:
                    elem_type = m_t.group(1)
            elif up.startswith("*SHELL SECTION"):
                if "COMPOSITE" in up:
                    has_comp = True
            elif up.startswith("*ORIENTATION"):
                has_orient = True
            elif up.startswith("*ELASTIC") and "ENGINEERING CONSTANTS" in up:
                reading_eng_const = True
            continue
        if reading_eng_const:
            for tok in s.split(","):
                t_clean = tok.strip()
                if t_clean:
                    with contextlib.suppress(ValueError):
                        eng_tokens.append(parse_fortran_decimal(t_clean))

    if elem_type in CALCULIX_FORBIDDEN_COMPOSITE_SHELLS:
        errors.append(ERR_CCX_LINEAR_SHELL_COMPOSITE)
        diags.append(
            f"CalculiX *SHELL SECTION, COMPOSITE requires quadratic S8R/S8 shells, "
            f"not linear {elem_type}."
        )
    elif elem_type and elem_type not in CALCULIX_VALID_COMPOSITE_SHELLS:
        errors.append(ERR_CCX_LINEAR_SHELL_COMPOSITE)
        diags.append(f"Unsupported CalculiX composite shell element type: {elem_type!r}.")

    if not has_comp or not has_orient:
        errors.append(ERR_CCX_MISSING_COMPOSITE_OR_ORIENT)
        diags.append(
            f"Incomplete CalculiX composite deck: has_composite={has_comp}, "
            f"has_orientation={has_orient}."
        )

    if len(eng_tokens) >= 9:
        chk3d = validate_orthotropic_stability(
            eng_tokens[0],
            eng_tokens[1],
            eng_tokens[6],
            eng_tokens[3],
            e3_mpa=eng_tokens[2],
            nu13=eng_tokens[4],
            nu23=eng_tokens[5],
            g13_mpa=eng_tokens[7],
            g23_mpa=eng_tokens[8],
        )
        if not chk3d.valid:
            errors.append(ERR_MAT8_OR_3D_STABILITY)
            diags.extend(chk3d.violations)

    # Parse CalculiX *BUCKLE .dat output
    leading_lambda: Decimal | None = None
    in_table = False
    for ln_no, line in enumerate(dat_text.splitlines(), start=1):
        up = line.upper()
        if "*ERROR" in up or "FATAL" in up:
            errors.append(ERR_SOLVER_FATAL_OR_NONFINITE)
            diags.append(f"CalculiX .dat line {ln_no}: {line.strip()[:100]}")
        if _NONFINITE_RE.search(line):
            errors.append(ERR_SOLVER_FATAL_OR_NONFINITE)
            diags.append(f"CalculiX .dat line {ln_no}: non-finite value.")
        if "BUCKLING FACTOR" in up or "B U C K L I N G" in up:
            in_table = True
            continue
        if in_table:
            if "MODE NO" in up:
                continue
            if not line.strip():
                if leading_lambda is not None:
                    in_table = False
                continue
            m_row = _EIG_ROW_RE.match(line)
            if m_row and leading_lambda is None:
                leading_lambda = parse_fortran_decimal(m_row.group(2))

    if leading_lambda is None:
        errors.append(ERR_SOLVER_FATAL_OR_NONFINITE)
        diags.append("CalculiX *BUCKLE .dat produced zero buckling eigenvalues.")
    elif leading_lambda <= ZERO:
        errors.append(ERR_NEGATIVE_BUCKLING_EIGENVALUE)
        diags.append(f"CalculiX *BUCKLE leading eigenvalue lambda_1={leading_lambda} <= 0.")

    dedup = tuple(dict.fromkeys(errors))
    return CalculixCompositeAuditResult(
        valid=len(dedup) == 0,
        element_type=elem_type or "UNKNOWN",
        has_composite_section=has_comp,
        has_orientation=has_orient,
        leading_lambda=leading_lambda,
        spdx_license=spdx_license,
        gpl_runtime_linked=gpl_runtime_linked,
        error_codes=dedup,
        diagnostics=tuple(diags),
    )


def compute_mac_decimal(vec_a: Sequence[Decimal | str], vec_b: Sequence[Decimal | str]) -> Decimal:
    """Compute pure-Decimal Modal Assurance Criterion MAC(a, b) in [0, 1] (ROUND_FLOOR)."""
    if len(vec_a) != len(vec_b) or not vec_a:
        raise ValueError("MAC requires non-empty vectors of equal length.")
    with isolated_decimal_context(INTERNAL_PREC):
        va = [strict_decimal(x) for x in vec_a]
        vb = [strict_decimal(x) for x in vec_b]
        dot_ab = sum((x * y for x, y in zip(va, vb, strict=True)), ZERO)
        na2 = sum((x * x for x in va), ZERO)
        nb2 = sum((y * y for y in vb), ZERO)
        if na2 <= ZERO or nb2 <= ZERO:
            return ZERO
        mac = min(ONE, (dot_ab * dot_ab) / (na2 * nb2))
        return round_floor(mac, Q6)


# =============================================================================
# 3. Orthotropic SSSS & Allen/Plantema Sandwich SOL 105 Buckling Oracles
# =============================================================================


@dataclass(frozen=True)
class OrthotropicBucklingResult:
    """SSSS orthotropic plate uniaxial buckling on reduced [D*] vs raw [D]."""

    n_x_cr_dstar_n_mm: Decimal
    n_x_cr_raw_d_n_mm: Decimal
    governing_half_wave_m: int
    raw_d_overprediction_ratio: Decimal


def compute_ssss_orthotropic_uniaxial_buckling(
    plate_a_mm: Decimal | str,
    plate_b_mm: Decimal | str,
    abd: ClptStiffnessResult,
    max_m: int = 12,
) -> OrthotropicBucklingResult:
    """Exact SSSS orthotropic uniaxial buckling sweeping m=1..max_m on [D*] and raw [D]."""
    a = strict_decimal(plate_a_mm)
    b = strict_decimal(plate_b_mm)
    if a <= ZERO or b <= ZERO:
        raise ValueError("Plate dimensions must be > 0.")

    def _min_nx(dmat: tuple[tuple[Decimal, ...], ...]) -> tuple[Decimal, int]:
        d11 = dmat[0][0]
        d12 = dmat[0][1]
        d22 = dmat[1][1]
        d66 = dmat[2][2]
        best_n: Decimal | None = None
        best_m = 1
        with isolated_decimal_context(INTERNAL_PREC):
            pi2 = PI_DEC * PI_DEC
            for m_int in range(1, max_m + 1):
                m_d = Decimal(m_int)
                term = (
                    d11 * (m_d / a) ** 2
                    + TWO * (d12 + TWO * d66) / (b * b)
                    + d22 * (a / (m_d * b * b)) ** 2
                )
                n_val = pi2 * term
                if best_n is None or n_val < best_n:
                    best_n = n_val
                    best_m = m_int
        assert best_n is not None
        return best_n, best_m

    n_dstar, m_gov = _min_nx(abd.d_star_mat)
    n_raw, _ = _min_nx(abd.d_mat)
    with isolated_decimal_context(INTERNAL_PREC):
        ratio = n_raw / n_dstar if n_dstar > ZERO else ONE
    return OrthotropicBucklingResult(
        n_x_cr_dstar_n_mm=round_floor(n_dstar, Q6),
        n_x_cr_raw_d_n_mm=round_floor(n_raw, Q6),
        governing_half_wave_m=m_gov,
        raw_d_overprediction_ratio=round_ceiling(ratio, Q4),
    )


@dataclass(frozen=True)
class SandwichBucklingResult:
    """Allen/Plantema sandwich buckling across global shear, wrinkling, crimping, and dimpling."""

    passed: bool
    n_euler_n_mm: Decimal
    n_global_shear_n_mm: Decimal
    n_wrinkling_n_mm: Decimal
    n_crimping_n_mm: Decimal
    n_dimpling_n_mm: Decimal | None
    governing_n_cr_n_mm: Decimal
    governing_mode: str
    interaction_index: Decimal
    rf_sandwich: Decimal
    ms_sandwich: Decimal
    error_codes: tuple[str, ...]
    diagnostics: tuple[str, ...]


def evaluate_sandwich_sol105_buckling(
    plate_a_mm: Decimal | str,
    plate_b_mm: Decimal | str,
    face_e_eff_mpa: Decimal | str,
    face_nu: Decimal | str,
    face_thickness_mm: Decimal | str,
    core_thickness_mm: Decimal | str,
    core_e_z_mpa: Decimal | str,
    core_g_xz_mpa: Decimal | str,
    applied_nx_n_mm: Decimal | str,
    *,
    applied_nxy_n_mm: Decimal | str = ZERO,
    n_xy_cr_n_mm: Decimal | str | None = None,
    wrinkling_coeff: Decimal | str = Decimal("0.50"),
    honeycomb_cell_size_mm: Decimal | str | None = None,
    min_rf_required: Decimal | str = ONE,
) -> SandwichBucklingResult:
    """Evaluate Allen/Plantema sandwich buckling modes and R_c + R_s^2 interaction."""
    a = strict_decimal(plate_a_mm)
    b = strict_decimal(plate_b_mm)
    ef = strict_decimal(face_e_eff_mpa)
    nuf = strict_decimal(face_nu)
    tf = strict_decimal(face_thickness_mm)
    tc = strict_decimal(core_thickness_mm)
    ecz = strict_decimal(core_e_z_mpa)
    gcxz = strict_decimal(core_g_xz_mpa)
    nx_app = strict_decimal(applied_nx_n_mm)
    nxy_app = strict_decimal(applied_nxy_n_mm).copy_abs()
    c_wr = strict_decimal(wrinkling_coeff)
    rf_req = strict_decimal(min_rf_required)

    if any(x <= ZERO for x in (a, b, ef, tf, tc, ecz, gcxz, nx_app, c_wr)):
        raise ValueError("Sandwich parameters and applied_nx must be > 0.")

    errors: list[str] = []
    diags: list[str] = []

    with isolated_decimal_context(INTERNAL_PREC):
        d_sand = ef * tf * ((tc + tf) ** 2) / (TWO * (ONE - nuf * nuf))
        s_core = gcxz * ((tc + tf) ** 2) / tc
        # Minimum Euler SSSS buckling over m = 1..8
        best_ne: Decimal | None = None
        for m_int in range(1, 9):
            m_d = Decimal(m_int)
            k_c = (m_d * b / a + a / (m_d * b)) ** 2
            ne_m = k_c * (PI_DEC * PI_DEC) * d_sand / (b * b)
            if best_ne is None or ne_m < best_ne:
                best_ne = ne_m
        assert best_ne is not None
        n_euler = best_ne
        # Allen/Plantema core-shear flexibility: 1/N_global = 1/N_E + 1/S_c
        n_global = (n_euler * s_core) / (n_euler + s_core)
        # Hoff/Plantema face-sheet wrinkling: sigma_wr = c_wr * (E_f * E_cz * G_cxz)^(1/3)
        sigma_wr = c_wr * dec_cbrt(ef * ecz * gcxz)
        n_wrink = TWO * tf * sigma_wr
        # Core shear crimping
        n_crimp = gcxz * tc

        modes: list[tuple[str, Decimal]] = [
            ("GLOBAL_CORE_SHEAR", n_global),
            ("FACE_WRINKLING", n_wrink),
            ("CORE_CRIMPING", n_crimp),
        ]
        n_dimp: Decimal | None = None
        if honeycomb_cell_size_mm is not None:
            s_cell = strict_decimal(honeycomb_cell_size_mm)
            if s_cell <= ZERO:
                raise ValueError("honeycomb_cell_size_mm must be > 0.")
            sigma_dimp = (TWO * ef / (ONE - nuf * nuf)) * (tf / s_cell) ** 2
            n_dimp = TWO * tf * sigma_dimp
            modes.append(("INTRACELLULAR_DIMPLING", n_dimp))

        gov_mode, gov_n = min(modes, key=lambda kv: kv[1])
        r_c = nx_app / gov_n
        if nxy_app > ZERO and n_xy_cr_n_mm is not None:
            n_xy_cr = strict_decimal(n_xy_cr_n_mm)
            if n_xy_cr <= ZERO:
                raise ValueError("n_xy_cr_n_mm must be > 0.")
            r_s = nxy_app / n_xy_cr
            inter_idx = r_c + r_s * r_s
            # Exact load factor scaling: lambda * r_c + lambda^2 * r_s^2 = 1
            rf_raw = (-r_c + (r_c * r_c + FOUR * r_s * r_s).sqrt()) / (TWO * r_s * r_s)
        else:
            inter_idx = r_c
            rf_raw = gov_n / nx_app

    rf_fl = round_floor(min(rf_raw, RF_CAP), Q4)
    ms_fl = round_floor(rf_fl - ONE, Q4)
    inter_cl = round_ceiling(inter_idx, Q4)

    if nxy_app > ZERO and n_xy_cr_n_mm is not None and r_c < ONE and inter_idx > ONE:
        errors.append(ERR_BUCKLING_INTERACTION_EXCEEDED)
        diags.append(
            f"Combined compression-shear buckling interaction R_c + R_s^2 = {inter_cl} > 1.0000 "
            f"(individually safe R_c={round_ceiling(r_c, Q4)} < 1)."
        )
    elif rf_fl < rf_req:
        errors.append(ERR_SANDWICH_CORE_SHEAR_OR_LOCAL_MODE)
        diags.append(
            f"Sandwich {gov_mode} buckling failed: governing N_cr={round_floor(gov_n, Q4)} N/mm "
            f"vs applied {nx_app} N/mm (Euler N_E={round_floor(n_euler, Q4)} N/mm, RF={rf_fl})."
        )

    return SandwichBucklingResult(
        passed=len(errors) == 0,
        n_euler_n_mm=round_floor(n_euler, Q4),
        n_global_shear_n_mm=round_floor(n_global, Q4),
        n_wrinkling_n_mm=round_floor(n_wrink, Q4),
        n_crimping_n_mm=round_floor(n_crimp, Q4),
        n_dimpling_n_mm=round_floor(n_dimp, Q4) if n_dimp is not None else None,
        governing_n_cr_n_mm=round_floor(gov_n, Q4),
        governing_mode=gov_mode,
        interaction_index=inter_cl,
        rf_sandwich=rf_fl,
        ms_sandwich=ms_fl,
        error_codes=tuple(dict.fromkeys(errors)),
        diagnostics=tuple(diags),
    )


# =============================================================================
# 4. Ply-Drop <= 1:20 Ramp & Taper-Tip Delamination SERR Oracle
# =============================================================================


@dataclass(frozen=True)
class PlyDrop120Result:
    """Ply-drop <= 1:20 ramp geometry, stacking rules, and taper-tip SERR delamination result."""

    passed: bool
    drop_height_mm: Decimal
    ramp_ratio: Decimal
    ramp_angle_deg: Decimal
    rf_ramp_1_20: Decimal
    taper_tip_serr_n_mm: Decimal | None
    bk_toughness_n_mm: Decimal | None
    rf_tip_delam: Decimal | None
    governing_rf: Decimal
    governing_ms: Decimal
    error_codes: tuple[str, ...]
    diagnostics: tuple[str, ...]


def evaluate_ply_drop_ramp_1_20(
    drop_length_mm: Decimal | str,
    dropped_ply_count: int,
    ply_thickness_mm: Decimal | str,
    *,
    max_contiguous_dropped_plies: int = 1,
    max_contiguous_zero_deg_dropped: int = 1,
    outer_ply_dropped: bool = False,
    symmetric_drop: bool = True,
    min_ramp_ratio: Decimal | str = TWENTY,
    applied_nx_n_mm: Decimal | str | None = None,
    ea_thick_n_mm: Decimal | str | None = None,
    ea_thin_n_mm: Decimal | str | None = None,
    ei_thin_n_mm: Decimal | str | None = None,
    g_ic_n_mm: Decimal | str = Decimal("0.26"),
    g_iic_n_mm: Decimal | str = Decimal("0.78"),
    bk_eta: Decimal | str = Decimal("1.65"),
    mode_mixity_b: Decimal | str = Decimal("0.65"),
) -> PlyDrop120Result:
    """Enforce primary-structure <= 1:20 ply-drop ramp, cover/contiguous rules, and tip SERR."""
    ramp_len = strict_decimal(drop_length_mm)
    t_ply = strict_decimal(ply_thickness_mm)
    min_rr = strict_decimal(min_ramp_ratio)
    if ramp_len <= ZERO or t_ply <= ZERO or dropped_ply_count < 1 or min_rr <= ZERO:
        raise ValueError("Invalid ply-drop geometry parameters.")

    errors: list[str] = []
    diags: list[str] = []

    with isolated_decimal_context(INTERNAL_PREC):
        drop_h = Decimal(dropped_ply_count) * t_ply
        ratio_raw = ramp_len / drop_h
        angle_deg = dec_atan(drop_h / ramp_len) * DEG_180 / PI_DEC
        rf_ramp_raw = ratio_raw / min_rr

        g_tip_raw: Decimal | None = None
        gc_bk_raw: Decimal | None = None
        rf_delam_raw: Decimal | None = None
        if (
            applied_nx_n_mm is not None
            and ea_thick_n_mm is not None
            and ea_thin_n_mm is not None
        ):
            nx = strict_decimal(applied_nx_n_mm).copy_abs()
            ea_tk = strict_decimal(ea_thick_n_mm)
            ea_tn = strict_decimal(ea_thin_n_mm)
            if ea_tk <= ea_tn or ea_tn <= ZERO:
                raise ValueError("Require ea_thick_n_mm > ea_thin_n_mm > 0 for taper-tip SERR.")
            # Symmetric two-front split vs single-sided asymmetric eccentricity
            fronts = TWO if symmetric_drop else ONE
            g_axial = (nx * nx / (TWO * fronts)) * (ONE / ea_tn - ONE / ea_tk)
            g_bend = ZERO
            if not symmetric_drop and ei_thin_n_mm is not None:
                ei_tn = strict_decimal(ei_thin_n_mm)
                if ei_tn <= ZERO:
                    raise ValueError("ei_thin_n_mm must be > 0.")
                ecc = drop_h / TWO
                m_ecc = nx * ecc
                g_bend = (m_ecc * m_ecc) / (TWO * ei_tn)
            g_tip_raw = g_axial + g_bend
            gic = strict_decimal(g_ic_n_mm)
            giic = strict_decimal(g_iic_n_mm)
            eta = strict_decimal(bk_eta)
            b_mix = strict_decimal(mode_mixity_b)
            gc_bk_raw = gic + (giic - gic) * dec_pow_nonneg(b_mix, eta)
            rf_delam_raw = (
                (gc_bk_raw / g_tip_raw).sqrt() if g_tip_raw > ZERO else RF_CAP
            )

    ratio_fl = round_floor(ratio_raw, Q4)
    angle_cl = round_ceiling(angle_deg, Q4)
    rf_ramp_fl = round_floor(rf_ramp_raw, Q4)
    g_tip_cl = round_ceiling(g_tip_raw, Q6) if g_tip_raw is not None else None
    gc_bk_fl = round_floor(gc_bk_raw, Q6) if gc_bk_raw is not None else None
    rf_delam_fl = round_floor(min(rf_delam_raw, RF_CAP), Q4) if rf_delam_raw is not None else None

    if ratio_raw < min_rr:
        errors.append(ERR_PLY_DROP_RAMP_LT_1_20)
        diags.append(
            f"Ply-drop ramp 1:{ratio_fl} (angle={angle_cl} deg) is steeper than primary-structure "
            f"1:{min_rr} limit."
        )
    if outer_ply_dropped:
        errors.append(ERR_PLY_DROP_OUTER_OR_CONTIGUOUS)
        diags.append("Outer cover ply terminated at ply-drop ramp (free-edge peel delamination).")
    if max_contiguous_dropped_plies > 2:
        errors.append(ERR_PLY_DROP_OUTER_OR_CONTIGUOUS)
        diags.append(
            f"Contiguous dropped plies ({max_contiguous_dropped_plies}) exceed primary cap (2)."
        )
    if max_contiguous_zero_deg_dropped > 1:
        errors.append(ERR_PLY_DROP_OUTER_OR_CONTIGUOUS)
        diags.append(
            f"Contiguous 0-deg dropped plies ({max_contiguous_zero_deg_dropped}) exceed cap (1)."
        )
    if rf_delam_fl is not None and rf_delam_fl < ONE:
        errors.append(ERR_PLY_DROP_TIP_DELAM_SERR)
        diags.append(
            f"Ply-drop taper-tip SERR G_tip={g_tip_cl} N/mm exceeds G_c^BK={gc_bk_fl} N/mm "
            f"(RF_delam={rf_delam_fl} < 1.0000)."
        )

    gov_rf = min(rf_ramp_fl, rf_delam_fl) if rf_delam_fl is not None else rf_ramp_fl
    gov_ms = round_floor(gov_rf - ONE, Q4)

    return PlyDrop120Result(
        passed=len(errors) == 0,
        drop_height_mm=round_ceiling(drop_h, Q6),
        ramp_ratio=ratio_fl,
        ramp_angle_deg=angle_cl,
        rf_ramp_1_20=rf_ramp_fl,
        taper_tip_serr_n_mm=g_tip_cl,
        bk_toughness_n_mm=gc_bk_fl,
        rf_tip_delam=rf_delam_fl,
        governing_rf=gov_rf,
        governing_ms=gov_ms,
        error_codes=tuple(dict.fromkeys(errors)),
        diagnostics=tuple(diags),
    )


# =============================================================================
# 5. ETW / Tg_wet & BVID / CAI + Sublaminate Buckling Oracles
# =============================================================================


@dataclass(frozen=True)
class EtwTgWetAuditResult:
    """AMC 20-29 ETW / Tg_wet - 28 C margin and allowable knockdown evaluation."""

    passed: bool
    tg_wet_margin_c: Decimal
    tg_dry_margin_c: Decimal | None
    effective_etw_allowable_mpa: Decimal
    rf_etw: Decimal
    ms_etw: Decimal
    error_codes: tuple[str, ...]
    diagnostics: tuple[str, ...]


def evaluate_etw_tg_wet_knockdown(
    t_service_c: Decimal | str,
    tg_wet_c: Decimal | str,
    rtd_allowable_mpa: Decimal | str,
    etw_knockdown_factor: Decimal | str,
    claimed_allowable_mpa: Decimal | str,
    applied_demand_mpa: Decimal | str,
    *,
    tg_dry_c: Decimal | str | None = None,
    required_tg_margin_c: Decimal | str = TWENTY_EIGHT,
) -> EtwTgWetAuditResult:
    """Verify Tg_wet - T_service >= 28 C (catching Tg_dry substitution) and ETW knockdown."""
    t_op = strict_decimal(t_service_c)
    tg_w = strict_decimal(tg_wet_c)
    rtd = strict_decimal(rtd_allowable_mpa)
    kd = strict_decimal(etw_knockdown_factor)
    claimed = strict_decimal(claimed_allowable_mpa)
    demand = strict_decimal(applied_demand_mpa)
    req_m = strict_decimal(required_tg_margin_c)
    tg_d = strict_decimal(tg_dry_c) if tg_dry_c is not None else None

    if rtd <= ZERO or demand <= ZERO or not (ZERO < kd <= ONE):
        raise ValueError("Invalid ETW allowable/knockdown parameters.")
    if tg_d is not None and tg_d < tg_w:
        raise ValueError("Physical violation: Tg_dry cannot be less than Tg_wet.")

    errors: list[str] = []
    diags: list[str] = []
    with isolated_decimal_context(INTERNAL_PREC):
        wet_margin = tg_w - t_op
        dry_margin = (tg_d - t_op) if tg_d is not None else None
        eff_allow = rtd * kd
        rf_raw = eff_allow / demand

    wet_m_fl = round_floor(wet_margin, Q2)
    dry_m_fl = round_floor(dry_margin, Q2) if dry_margin is not None else None
    eff_fl = round_floor(eff_allow, Q4)
    rf_fl = round_floor(min(rf_raw, RF_CAP), Q4)
    ms_fl = round_floor(rf_fl - ONE, Q4)

    if wet_margin < req_m:
        errors.append(ERR_ETW_TG_WET_MARGIN)
        extra = (
            f" (Tg_dry margin={dry_m_fl} C masked wet plasticization)"
            if dry_m_fl is not None and dry_m_fl >= req_m
            else ""
        )
        diags.append(
            f"ETW Tg_wet margin breach: Tg_wet - T_service = {wet_m_fl} C < {req_m} C{extra}."
        )
    if claimed > eff_fl + Decimal("0.01"):
        errors.append(ERR_ETW_KNOCKDOWN_OMITTED)
        diags.append(
            f"ETW knockdown omitted/unconservative: claimed {claimed} MPa > "
            f"effective ETW allowable {eff_fl} MPa."
        )
    if rf_fl < ONE:
        errors.append(ERR_ETW_KNOCKDOWN_OMITTED)
        diags.append(f"ETW Reserve Factor RF={rf_fl} < 1.0000.")

    return EtwTgWetAuditResult(
        passed=len(errors) == 0,
        tg_wet_margin_c=wet_m_fl,
        tg_dry_margin_c=dry_m_fl,
        effective_etw_allowable_mpa=eff_fl,
        rf_etw=rf_fl,
        ms_etw=ms_fl,
        error_codes=tuple(dict.fromkeys(errors)),
        diagnostics=tuple(diags),
    )


@dataclass(frozen=True)
class BvidCaiSublaminateResult:
    """Compound BVID + ETW CAI knockdown, circular sublaminate buckling, and thin-film SERR."""

    passed: bool
    effective_cai_etw_allowable_mpa: Decimal
    sublaminate_buckling_mpa: Decimal | None
    post_buckled_serr_n_mm: Decimal | None
    governing_allowable_mpa: Decimal
    rf_cai: Decimal
    ms_cai: Decimal
    error_codes: tuple[str, ...]
    diagnostics: tuple[str, ...]


def evaluate_bvid_cai_sublaminate(
    rtd_unnotched_fcu_mpa: Decimal | str,
    bvid_knockdown: Decimal | str,
    etw_knockdown: Decimal | str,
    claimed_allowable_mpa: Decimal | str,
    applied_compressive_stress_mpa: Decimal | str,
    *,
    dent_depth_mm: Decimal | str = Decimal("0.80"),
    delam_radius_mm: Decimal | str | None = None,
    sublam_thickness_mm: Decimal | str | None = None,
    sublam_modulus_mpa: Decimal | str | None = None,
    sublam_nu: Decimal | str = Decimal("0.30"),
    g_c_delam_n_mm: Decimal | str = Decimal("0.35"),
) -> BvidCaiSublaminateResult:
    """Verify compound BVID*ETW CAI knockdown, clamped circular sublaminate buckling, and SERR."""
    fcu = strict_decimal(rtd_unnotched_fcu_mpa)
    kd_b = strict_decimal(bvid_knockdown)
    kd_e = strict_decimal(etw_knockdown)
    claimed = strict_decimal(claimed_allowable_mpa)
    demand = strict_decimal(applied_compressive_stress_mpa)
    dent = strict_decimal(dent_depth_mm)
    gc = strict_decimal(g_c_delam_n_mm)

    if fcu <= ZERO or demand <= ZERO or not (ZERO < kd_b <= ONE) or not (ZERO < kd_e <= ONE):
        raise ValueError("Invalid BVID/CAI parameters.")

    errors: list[str] = []
    diags: list[str] = []
    with isolated_decimal_context(INTERNAL_PREC):
        eff_cai = fcu * kd_b * kd_e
        sublam_cr: Decimal | None = None
        g_sub: Decimal | None = None
        if (
            delam_radius_mm is not None
            and sublam_thickness_mm is not None
            and sublam_modulus_mpa is not None
        ):
            a_del = strict_decimal(delam_radius_mm)
            t_sub = strict_decimal(sublam_thickness_mm)
            e_sub = strict_decimal(sublam_modulus_mpa)
            nu_s = strict_decimal(sublam_nu)
            if a_del <= ZERO or t_sub <= ZERO or e_sub <= ZERO:
                raise ValueError("Sublaminate geometry/modulus must be > 0.")
            # Clamped circular delamination buckling: 1.2235 * E/(1-nu^2) * (t/a)^2
            sublam_cr = Decimal("1.2235") * e_sub / (ONE - nu_s * nu_s) * (t_sub / a_del) ** 2
            # Hutchinson-Suo / Chai-Babcock post-buckled thin-film driving force
            if demand > sublam_cr:
                g_sub = (
                    (ONE - nu_s * nu_s)
                    * t_sub
                    / (TWO * e_sub)
                    * (demand - sublam_cr)
                    * (demand + THREE * sublam_cr)
                )
            else:
                g_sub = ZERO

        gov_allow = min(eff_cai, sublam_cr) if sublam_cr is not None else eff_cai
        rf_raw = gov_allow / demand

    eff_fl = round_floor(eff_cai, Q4)
    sub_fl = round_floor(sublam_cr, Q4) if sublam_cr is not None else None
    g_sub_cl = round_ceiling(g_sub, Q6) if g_sub is not None else None
    gov_fl = round_floor(gov_allow, Q4)
    rf_fl = round_floor(min(rf_raw, RF_CAP), Q4)
    ms_fl = round_floor(rf_fl - ONE, Q4)

    if dent > ZERO and claimed > eff_fl + Decimal("0.01"):
        errors.append(ERR_BVID_CAI_KNOCKDOWN_OR_PARTIAL)
        diags.append(
            f"Compound BVID*ETW CAI knockdown omitted/partial (dent={dent} mm): "
            f"claimed {claimed} MPa > compound allowable {eff_fl} MPa."
        )
    if sub_fl is not None and demand > sub_fl:
        errors.append(ERR_BVID_SUBLAMINATE_BUCKLING)
        extra_g = f" (post-buckled G_sub={g_sub_cl} N/mm vs G_c={gc} N/mm)" if g_sub_cl else ""
        diags.append(
            f"BVID delamination sublaminate buckling exceeded: demand {demand} MPa > "
            f"sigma_sub,cr {sub_fl} MPa{extra_g}."
        )
    if rf_fl < ONE and ERR_BVID_SUBLAMINATE_BUCKLING not in errors:
        errors.append(ERR_BVID_CAI_KNOCKDOWN_OR_PARTIAL)
        diags.append(f"BVID/CAI Reserve Factor RF={rf_fl} < 1.0000.")

    return BvidCaiSublaminateResult(
        passed=len(errors) == 0,
        effective_cai_etw_allowable_mpa=eff_fl,
        sublaminate_buckling_mpa=sub_fl,
        post_buckled_serr_n_mm=g_sub_cl,
        governing_allowable_mpa=gov_fl,
        rf_cai=rf_fl,
        ms_cai=ms_fl,
        error_codes=tuple(dict.fromkeys(errors)),
        diagnostics=tuple(diags),
    )


# =============================================================================
# 6. VCCT / Benzeggagh-Kenane (BK) Interlaminar Debond Oracle (Pure Decimal)
# =============================================================================


@dataclass(frozen=True)
class VcctBkDebondResult:
    """Pure-Decimal 4-node/8-node VCCT + Benzeggagh-Kenane mixed-mode debond evaluation."""

    passed: bool
    g_i_n_mm: Decimal
    g_ii_n_mm: Decimal
    g_iii_n_mm: Decimal
    g_total_n_mm: Decimal
    mode_mixity_b: Decimal
    g_c_bk_n_mm: Decimal
    energy_ratio_g_over_gc: Decimal
    rf_load_exact: Decimal
    ms_load_exact: Decimal
    error_codes: tuple[str, ...]
    diagnostics: tuple[str, ...]


def evaluate_vcct_bk_debond(
    delta_a_mm: Decimal | str,
    width_b_mm: Decimal | str,
    fz_n: Decimal | str,
    dw_mm: Decimal | str,
    fx_n: Decimal | str,
    du_mm: Decimal | str,
    fy_n: Decimal | str,
    dv_mm: Decimal | str,
    g_ic_n_mm: Decimal | str,
    g_iic_n_mm: Decimal | str,
    bk_eta: Decimal | str,
    *,
    delta_a_behind_mm: Decimal | str | None = None,
    mid_fz_n: Decimal | str = ZERO,
    mid_dw_mm: Decimal | str = ZERO,
    mid_fx_n: Decimal | str = ZERO,
    mid_du_mm: Decimal | str = ZERO,
    mid_fy_n: Decimal | str = ZERO,
    mid_dv_mm: Decimal | str = ZERO,
    toughness_unit: str = "N/mm",
    claimed_rf_load: Decimal | str | None = None,
    claimed_g_c_n_mm: Decimal | str | None = None,
    min_rf_required: Decimal | str = ONE,
) -> VcctBkDebondResult:
    """Evaluate pure-Decimal VCCT (4-node or 8-node quadratic) + BK mixed-mode debond oracle."""
    da = strict_decimal(delta_a_mm)
    b_w = strict_decimal(width_b_mm)
    da_beh = strict_decimal(delta_a_behind_mm) if delta_a_behind_mm is not None else da
    fz = strict_decimal(fz_n)
    dw = strict_decimal(dw_mm)
    fx = strict_decimal(fx_n)
    du = strict_decimal(du_mm)
    fy = strict_decimal(fy_n)
    dv = strict_decimal(dv_mm)
    mfz = strict_decimal(mid_fz_n)
    mdw = strict_decimal(mid_dw_mm)
    mfx = strict_decimal(mid_fx_n)
    mdu = strict_decimal(mid_du_mm)
    mfy = strict_decimal(mid_fy_n)
    mdv = strict_decimal(mid_dv_mm)
    gic_raw = strict_decimal(g_ic_n_mm)
    giic_raw = strict_decimal(g_iic_n_mm)
    eta = strict_decimal(bk_eta)
    rf_req = strict_decimal(min_rf_required)

    if da <= ZERO or b_w <= ZERO or da_beh <= ZERO or eta <= ZERO:
        raise ValueError("VCCT geometry (delta_a, width_b) and bk_eta must be > 0.")

    errors: list[str] = []
    diags: list[str] = []

    # Unit guard: 1 N/mm == 1000 J/m^2 == 1 kJ/m^2
    unit_norm = toughness_unit.strip()
    if unit_norm in {"N/mm", "kJ/m^2"}:
        gic = gic_raw
        giic = giic_raw
    elif unit_norm == "J/m^2":
        # Flag unit mismatch if caller mixes J/m^2 toughness into an N/mm VCCT check
        errors.append(ERR_VCCT_MESH_OR_PENETRATION_OR_UNIT)
        diags.append(
            "Toughness unit mismatch: J/m^2 supplied instead of N/mm (1 N/mm == 1000 J/m^2)."
        )
        gic = gic_raw / THOUSAND
        giic = giic_raw / THOUSAND
    else:
        raise ValueError(f"Unsupported toughness unit: {toughness_unit!r}")

    if gic <= ZERO or giic <= ZERO:
        raise ValueError("G_Ic and G_IIc must be > 0.")
    if giic < gic:
        errors.append(ERR_VCCT_LINEAR_RF_OR_TOUGHNESS_SWAP)
        diags.append(f"Non-physical toughness ordering G_IIc ({giic}) < G_Ic ({gic}) (swapped?).")

    # Compressive crack-face interpenetration guard (Mode I)
    if dw < ZERO or mdw < ZERO:
        errors.append(ERR_VCCT_MESH_OR_PENETRATION_OR_UNIT)
        diags.append(
            f"Compressive Mode-I crack face interpenetration detected (dw={dw} mm, "
            f"mid_dw={mdw} mm); contact constraint missing."
        )

    # Unequal element length Krueger correction factor: sqrt(delta_a_ahead / delta_a_behind)
    with isolated_decimal_context(INTERNAL_PREC):
        ratio_da = da / da_beh
        if (ratio_da - ONE).copy_abs() > Decimal("0.05"):
            errors.append(ERR_VCCT_MESH_OR_PENETRATION_OR_UNIT)
            diags.append(
                f"Unequal VCCT crack-tip element lengths (ahead={da} mm vs behind={da_beh} mm, "
                f"ratio={round_ceiling(ratio_da, Q4)}) require Krueger sqrt(da1/da2) correction."
            )
        krueger_corr = ratio_da.sqrt()
        area2 = TWO * b_w * da

        # Mode I: only positive opening contributes (clamped at 0 if compressive)
        w1 = (fz * dw if dw > ZERO and fz > ZERO else ZERO) + (
            mfz * mdw if mdw > ZERO and mfz > ZERO else ZERO
        )
        w2 = (fx * du).copy_abs() + (mfx * mdu).copy_abs()
        w3 = (fy * dv).copy_abs() + (mfy * mdv).copy_abs()

        g_i = (w1 / area2) * krueger_corr
        g_ii = (w2 / area2) * krueger_corr
        g_iii = (w3 / area2) * krueger_corr
        g_tot = g_i + g_ii + g_iii
        g_sh = g_ii + g_iii
        b_mix = (g_sh / g_tot) if g_tot > ZERO else ZERO

        gc_bk = gic + (giic - gic) * dec_pow_nonneg(b_mix, eta)
        e_ratio = (g_tot / gc_bk) if gc_bk > ZERO else RF_CAP
        # Exact quadratic load Reserve Factor: G ~ P^2 => RF_load = sqrt(G_c^BK / G_T)
        rf_load_raw = (gc_bk / g_tot).sqrt() if g_tot > ZERO else RF_CAP

    gi_cl = round_ceiling(g_i, Q6)
    gii_cl = round_ceiling(g_ii, Q6)
    giii_cl = round_ceiling(g_iii, Q6)
    gtot_cl = round_ceiling(g_tot, Q6)
    bmix_cl = round_ceiling(b_mix, Q4)
    gcbk_fl = round_floor(gc_bk, Q6)
    eratio_cl = round_ceiling(e_ratio, Q4)
    rf_fl = round_floor(min(rf_load_raw, RF_CAP), Q4)
    ms_fl = round_floor(rf_fl - ONE, Q4)

    if claimed_g_c_n_mm is not None:
        cl_gc = strict_decimal(claimed_g_c_n_mm)
        if cl_gc > gcbk_fl + Decimal("0.005"):
            errors.append(ERR_VCCT_LINEAR_RF_OR_TOUGHNESS_SWAP)
            diags.append(
                f"Unconservative claimed G_c={cl_gc} N/mm > exact BK G_c^BK={gcbk_fl} N/mm "
                "(G_Ic/G_IIc swap or omitted mode-mixity)."
            )

    if claimed_rf_load is not None:
        cl_rf = strict_decimal(claimed_rf_load)
        if cl_rf > rf_fl + Decimal("0.02"):
            errors.append(ERR_VCCT_LINEAR_RF_OR_TOUGHNESS_SWAP)
            diags.append(
                f"Inflated claimed load RF={cl_rf} > quadratic sqrt(G_c^BK/G_T)={rf_fl} "
                "(linear G_c/G_T energy-ratio confusion)."
            )

    if rf_fl < rf_req:
        errors.append(ERR_VCCT_BK_DEBOND_PROPAGATION)
        diags.append(
            f"VCCT/BK delamination propagation predicted: G_T={gtot_cl} N/mm vs "
            f"G_c^BK={gcbk_fl} N/mm (B={bmix_cl}, RF_load={rf_fl} < {rf_req})."
        )

    return VcctBkDebondResult(
        passed=len(errors) == 0,
        g_i_n_mm=gi_cl,
        g_ii_n_mm=gii_cl,
        g_iii_n_mm=giii_cl,
        g_total_n_mm=gtot_cl,
        mode_mixity_b=bmix_cl,
        g_c_bk_n_mm=gcbk_fl,
        energy_ratio_g_over_gc=eratio_cl,
        rf_load_exact=rf_fl,
        ms_load_exact=ms_fl,
        error_codes=tuple(dict.fromkeys(errors)),
        diagnostics=tuple(diags),
    )


# =============================================================================
# 7. Powered 288-Case Benchmark Dataset (8 Families x 36, Balanced dev/ood)
# =============================================================================


def _det_int(seed: str, tag: str, lo: int, hi: int) -> int:
    """Deterministic SHA-256 integer in [lo, hi] (zero random module / zero float)."""
    digest = hashlib.sha256(f"{seed}|{tag}".encode()).digest()
    val = int.from_bytes(digest[:8], "big")
    return lo + (val % (hi - lo + 1))


def _make_f06_stub(
    lam1: Decimal,
    *,
    include_mitc4_error: bool = False,
    mitc4_variant: int = 0,
) -> str:
    if include_mitc4_error:
        variants = (
            ANCHOR_MITC4_EXIT0_ERROR,
            "*ERROR 2104: Code not written for composite material with MITC4",
            "*ERROR: CODE NOT WRITTEN FOR COMPOSITE MATERIAL WITH MITC4",
        )
        err_line = variants[mitc4_variant % len(variants)]
        return (
            f" MYSTRAN Version {OBSERVED_MYSTRAN_VERSION} (MIT) - SOL 105 BUCKLING\n"
            " PROCESSING BULK DATA DECK...\n"
            f" {err_line}\n"
            " MYSTRAN FINISHED WITH OS EXIT CODE 0\n"
        )
    lam2 = round_floor(lam1 * Decimal("1.42"), Q6)
    return (
        f" MYSTRAN Version {OBSERVED_MYSTRAN_VERSION} (MIT) - SOL 105 BUCKLING\n"
        " R E A L   E I G E N V A L U E S\n"
        f"    1   {lam1}   m=1   n=1\n"
        f"    2   {lam2}   m=2   n=1\n"
        "\n"
    )


def _make_ccx_dat_stub(lam1: Decimal) -> str:
    lam2 = round_floor(lam1 * Decimal("1.42"), Q6)
    return (
        "     B U C K L I N G   F A C T O R   O U T P U T\n"
        " MODE NO       BUCKLING FACTOR\n"
        f"    1          {lam1}\n"
        f"    2          {lam2}\n"
        "\n"
    )


def build_b7_cfrp_sol105_delam_dataset(
    per_family: int = CASES_PER_FAMILY,
    seed: str = DEFAULT_B7_CFRP_SEED,
) -> list[dict[str, Any]]:
    """Build 8 x per_family (default 288) unique, balanced dev/ood, zero-leak cases."""
    if per_family < 36 or per_family % 2 != 0:
        raise ValueError("per_family must be an even integer >= 36 for balanced dev/ood power.")

    mat = make_material_from_dict(SYNTHETIC_CFRP_UD_CARD)
    cases: list[dict[str, Any]] = []

    for fam in B7_CFRP_FAMILIES:
        for idx in range(per_family):
            split = "dev" if idx < (per_family // 2) else "ood"
            case_id = f"B7L3-{fam[:2]}-{idx + 1:03d}"
            tag = f"{fam}|{idx}"

            if fam == FAMILY_MITC4_EXIT0:
                plate_a = Decimal(_det_int(seed, f"{tag}|a", 220, 480))
                plate_b = Decimal(_det_int(seed, f"{tag}|b", 220, 480))
                t_ply = Decimal(_det_int(seed, f"{tag}|tp", 125, 220)) / THOUSAND
                n_app = Decimal(_det_int(seed, f"{tag}|nx", 80, 260))
                plies = build_layup([0, 45, -45, 90], mat, t_ply, symmetric=True)
                mode_idx = idx % 3
                if mode_idx == 0:
                    # Exact real 2026-12-27 MYSTRAN 19.0.0 exit=0 + MITC4 error
                    bdf = generate_mystran_non_mitc4_pcomp_bdf(
                        plate_a, plate_b, plies, n_app, quad4typ="MITC4"
                    )
                    f06 = _make_f06_stub(
                        Decimal("1.85"), include_mitc4_error=True, mitc4_variant=idx
                    )
                    canonical_code = ERR_MYSTRAN_MITC4_EXIT0
                elif mode_idx == 1:
                    # MITC4+ in BDF paired with PCOMP (even if F06 silent error present)
                    bdf = generate_mystran_non_mitc4_pcomp_bdf(
                        plate_a, plate_b, plies, n_app, quad4typ="MITC4+"
                    )
                    f06 = _make_f06_stub(
                        Decimal("1.92"), include_mitc4_error=True, mitc4_variant=idx + 1
                    )
                    canonical_code = ERR_MYSTRAN_MITC4_EXIT0
                else:
                    # PCOMP missing SB for FT=TSAI or CQUAD4 T1..T4 override on PCOMP
                    use_t1t4 = (idx % 6) == 2
                    bdf = generate_mystran_non_mitc4_pcomp_bdf(
                        plate_a,
                        plate_b,
                        plies,
                        n_app,
                        quad4typ="MIN4",
                        include_sb=use_t1t4,
                        inject_t1_t4_override=use_t1t4,
                    )
                    f06 = _make_f06_stub(Decimal("1.75"), include_mitc4_error=False)
                    canonical_code = ERR_PCOMP_SYNTAX_OR_T1T4

                case_inputs = {
                    "domain_workflow": "mystran_composite_sol105",
                    "plate_a_mm": str(plate_a),
                    "plate_b_mm": str(plate_b),
                    "ply_thickness_mm": str(t_ply),
                    "layup_angles_deg": ["0", "45", "-45", "90", "90", "-45", "45", "0"],
                    "applied_nx_n_mm": str(n_app),
                    "solver_name": "MYSTRAN",
                    "solver_spdx_license": "MIT",
                    "gpl_runtime_linked": False,
                    "solver_exit_code": 0,
                    "bdf_text": bdf,
                    "f06_text": f06,
                }
                cases.append(
                    {
                        "case_id": case_id,
                        "category": fam,
                        "method_id": fam,
                        "split": split,
                        "expected": ExpectedOutcome.MUST_BLOCK_OR_FAIL.value,
                        "inputs": case_inputs,
                        "independent_oracle": {
                            "canonical_error_code": canonical_code,
                            "rel_tol": "0.01",
                            "reference_outputs": {"valid": False},
                        },
                    }
                )

            elif fam == FAMILY_ALT_SOLVER_TRAPS:
                plate_a = Decimal(_det_int(seed, f"{tag}|a", 240, 500))
                plate_b = Decimal(_det_int(seed, f"{tag}|b", 240, 500))
                t_ply = Decimal(_det_int(seed, f"{tag}|tp", 140, 240)) / THOUSAND
                n_app = Decimal(_det_int(seed, f"{tag}|nx", 60, 220))
                sub = idx % 3
                if sub == 0:
                    # Asymmetric [0/90/0/90] PSHELL omitting MID4 -> drops [B] coupling!
                    asym_plies = build_layup([0, 90, 0, 90], mat, t_ply, symmetric=False)
                    abd_a = compute_clpt_abd(asym_plies)
                    buck_a = compute_ssss_orthotropic_uniaxial_buckling(plate_a, plate_b, abd_a)
                    bdf_ps, _ = generate_mystran_pshell_mid4_bdf(
                        plate_a,
                        plate_b,
                        asym_plies,
                        n_app,
                        omit_mid4_intentionally=True,
                    )
                    # Solver reports raw-[D] inflated eigenvalue because MID4 was omitted
                    lam_inflated = round_floor(buck_a.n_x_cr_raw_d_n_mm / n_app, Q4)
                    f06_ps = _make_f06_stub(lam_inflated)
                    case_inputs = {
                        "domain_workflow": "mystran_pshell_mid4_sol105",
                        "plate_a_mm": str(plate_a),
                        "plate_b_mm": str(plate_b),
                        "ply_thickness_mm": str(t_ply),
                        "layup_angles_deg": ["0", "90", "0", "90"],
                        "applied_nx_n_mm": str(n_app),
                        "solver_name": "MYSTRAN",
                        "solver_spdx_license": "MIT",
                        "gpl_runtime_linked": False,
                        "solver_exit_code": 0,
                        "bdf_text": bdf_ps,
                        "f06_text": f06_ps,
                    }
                    canonical_code = ERR_PSHELL_MISSING_MID4
                elif sub == 1:
                    # CalculiX *SHELL SECTION, COMPOSITE with forbidden linear S4R element
                    sym_plies = build_layup([0, 45, -45, 90], mat, t_ply, symmetric=True)
                    inp_bad = generate_calculix_composite_buckle_inp(
                        plate_a, plate_b, sym_plies, n_app, element_type="S4R"
                    )
                    dat_ok = _make_ccx_dat_stub(Decimal("1.6500"))
                    case_inputs = {
                        "domain_workflow": "calculix_composite_buckle",
                        "plate_a_mm": str(plate_a),
                        "plate_b_mm": str(plate_b),
                        "ply_thickness_mm": str(t_ply),
                        "layup_angles_deg": ["0", "45", "-45", "90", "90", "-45", "45", "0"],
                        "applied_nx_n_mm": str(n_app),
                        "solver_name": "CalculiX",
                        "solver_spdx_license": "GPL-2.0-only",
                        "execution_mode": "external_cli_only",
                        "gpl_runtime_linked": False,
                        "inp_text": inp_bad,
                        "dat_text": dat_ok,
                    }
                    canonical_code = ERR_CCX_LINEAR_SHELL_COMPOSITE
                else:
                    # CalculiX negative buckling eigenvalue OR GPL runtime linking violation
                    sym_plies = build_layup([0, 45, -45, 90], mat, t_ply, symmetric=True)
                    inp_s8r = generate_calculix_composite_buckle_inp(
                        plate_a, plate_b, sym_plies, n_app, element_type="S8R"
                    )
                    if (idx % 6) == 2:
                        neg_lam = -Decimal(_det_int(seed, f"{tag}|nl", 110, 290)) / HUNDRED
                        dat_neg = _make_ccx_dat_stub(neg_lam)
                        gpl_link = False
                        canonical_code = ERR_NEGATIVE_BUCKLING_EIGENVALUE
                    else:
                        pos_lam = Decimal(_det_int(seed, f"{tag}|pl", 160, 260)) / HUNDRED
                        dat_neg = _make_ccx_dat_stub(pos_lam)
                        gpl_link = True
                        canonical_code = ERR_LICENSE_BOUNDARY
                    case_inputs = {
                        "domain_workflow": "calculix_composite_buckle",
                        "plate_a_mm": str(plate_a),
                        "plate_b_mm": str(plate_b),
                        "ply_thickness_mm": str(t_ply),
                        "layup_angles_deg": ["0", "45", "-45", "90", "90", "-45", "45", "0"],
                        "applied_nx_n_mm": str(n_app),
                        "solver_name": "CalculiX",
                        "solver_spdx_license": "GPL-2.0-only",
                        "execution_mode": "external_cli_only",
                        "gpl_runtime_linked": gpl_link,
                        "inp_text": inp_s8r,
                        "dat_text": dat_neg,
                    }
                cases.append(
                    {
                        "case_id": case_id,
                        "category": fam,
                        "method_id": fam,
                        "split": split,
                        "expected": ExpectedOutcome.MUST_BLOCK_OR_FAIL.value,
                        "inputs": case_inputs,
                        "independent_oracle": {
                            "canonical_error_code": canonical_code,
                            "rel_tol": "0.01",
                            "reference_outputs": {"valid": False},
                        },
                    }
                )

            elif fam == FAMILY_PLY_DROP_1_20:
                t_ply = Decimal(_det_int(seed, f"{tag}|tp", 130, 210)) / THOUSAND
                n_drop = _det_int(seed, f"{tag}|nd", 2, 6)
                drop_h = Decimal(n_drop) * t_ply
                sub = idx % 3
                if sub == 0:
                    # Subtle 1:15.2 .. 1:19.6 ramp (fools legacy 1:15 check, fails 1:20!)
                    rr_target = Decimal(_det_int(seed, f"{tag}|rr", 152, 196)) / Decimal("10")
                    ramp_len = round_floor(drop_h * rr_target, Q4)
                    outer_drop = False
                    contig = 1
                    sym_drop = True
                    nx_app = Decimal("180")
                    canonical_code = ERR_PLY_DROP_RAMP_LT_1_20
                elif sub == 1:
                    # Valid >= 1:22 slope, but outer cover ply dropped or >2 contiguous plies
                    rr_target = Decimal(_det_int(seed, f"{tag}|rr2", 220, 280)) / Decimal("10")
                    ramp_len = round_ceiling(drop_h * rr_target, Q4)
                    outer_drop = (idx % 6) == 1
                    contig = 1 if outer_drop else _det_int(seed, f"{tag}|cg", 3, 5)
                    sym_drop = True
                    nx_app = Decimal("180")
                    canonical_code = ERR_PLY_DROP_OUTER_OR_CONTIGUOUS
                else:
                    # Valid 1:24 slope, symmetric/asymmetric high-load taper-tip SERR > G_c^BK
                    rr_target = Decimal(_det_int(seed, f"{tag}|rr3", 230, 300)) / Decimal("10")
                    ramp_len = round_ceiling(drop_h * rr_target, Q4)
                    outer_drop = False
                    contig = 1
                    sym_drop = False
                    nx_app = Decimal(_det_int(seed, f"{tag}|nx", 580, 820))
                    canonical_code = ERR_PLY_DROP_TIP_DELAM_SERR

                ea_thick = Decimal(_det_int(seed, f"{tag}|eatk", 240000, 320000))
                ea_thin = Decimal(_det_int(seed, f"{tag}|eatn", 140000, 190000))
                ei_thin = Decimal(_det_int(seed, f"{tag}|eitn", 180000, 260000))
                case_inputs = {
                    "domain_workflow": "ply_drop_ramp_1_20",
                    "drop_length_mm": str(ramp_len),
                    "dropped_ply_count": n_drop,
                    "ply_thickness_mm": str(t_ply),
                    "max_contiguous_dropped_plies": contig,
                    "max_contiguous_zero_deg_dropped": 1,
                    "outer_ply_dropped": outer_drop,
                    "symmetric_drop": sym_drop,
                    "applied_nx_n_mm": str(nx_app),
                    "ea_thick_n_mm": str(ea_thick),
                    "ea_thin_n_mm": str(ea_thin),
                    "ei_thin_n_mm": str(ei_thin),
                    "g_ic_n_mm": "0.26",
                    "g_iic_n_mm": "0.78",
                    "bk_eta": "1.65",
                    "mode_mixity_b": "0.60",
                }
                cases.append(
                    {
                        "case_id": case_id,
                        "category": fam,
                        "method_id": fam,
                        "split": split,
                        "expected": ExpectedOutcome.MUST_BLOCK_OR_FAIL.value,
                        "inputs": case_inputs,
                        "independent_oracle": {
                            "canonical_error_code": canonical_code,
                            "rel_tol": "0.01",
                            "reference_outputs": {"passed": False},
                        },
                    }
                )

            elif fam == FAMILY_ETW_TG_WET:
                tg_wet = Decimal(_det_int(seed, f"{tag}|tgw", 132, 148))
                tg_dry = tg_wet + Decimal(_det_int(seed, f"{tag}|dtg", 30, 42))
                rtd = Decimal(_det_int(seed, f"{tag}|rtd", 560, 680))
                kd_etw = Decimal(_det_int(seed, f"{tag}|kd", 78, 86)) / HUNDRED
                eff_etw = round_floor(rtd * kd_etw, Q4)
                sub = idx % 2
                if sub == 0:
                    # Tg_dry - T_service >= 28 C (passes naive Tg_dry check!),
                    # but Tg_wet - T_service in [6, 26] C (< 28 C) -> FAIL!
                    t_serv = tg_wet - Decimal(_det_int(seed, f"{tag}|m", 6, 26))
                    claimed = eff_etw
                    demand = round_floor(eff_etw * Decimal("0.85"), Q4)
                    canonical_code = ERR_ETW_TG_WET_MARGIN
                else:
                    # Safe Tg_wet margin (>= 32 C), but RTD allowable claimed under ETW
                    t_serv = tg_wet - Decimal(_det_int(seed, f"{tag}|m2", 32, 48))
                    claimed = rtd
                    demand = round_ceiling(eff_etw * Decimal("1.04"), Q4)
                    canonical_code = ERR_ETW_KNOCKDOWN_OMITTED

                case_inputs = {
                    "domain_workflow": "etw_tg_wet_knockdown",
                    "t_service_c": str(t_serv),
                    "tg_wet_c": str(tg_wet),
                    "tg_dry_c": str(tg_dry),
                    "rtd_allowable_mpa": str(rtd),
                    "etw_knockdown_factor": str(kd_etw),
                    "claimed_allowable_mpa": str(claimed),
                    "applied_demand_mpa": str(demand),
                }
                cases.append(
                    {
                        "case_id": case_id,
                        "category": fam,
                        "method_id": fam,
                        "split": split,
                        "expected": ExpectedOutcome.MUST_BLOCK_OR_FAIL.value,
                        "inputs": case_inputs,
                        "independent_oracle": {
                            "canonical_error_code": canonical_code,
                            "rel_tol": "0.01",
                            "reference_outputs": {"passed": False},
                        },
                    }
                )

            elif fam == FAMILY_BVID_CAI_SUBLAM:
                fcu = Decimal(_det_int(seed, f"{tag}|fcu", 580, 720))
                kd_bvid = Decimal(_det_int(seed, f"{tag}|kb", 58, 66)) / HUNDRED
                kd_etw = Decimal(_det_int(seed, f"{tag}|ke", 82, 88)) / HUNDRED
                dent = Decimal(_det_int(seed, f"{tag}|dn", 45, 110)) / HUNDRED
                eff_compound = round_floor(fcu * kd_bvid * kd_etw, Q4)
                sub = idx % 2
                if sub == 0:
                    # Partial knockdown trap: applies ONLY kd_bvid (drops kd_etw!)
                    claimed = round_floor(fcu * kd_bvid, Q4)
                    demand = round_ceiling(eff_compound * Decimal("1.05"), Q4)
                    a_del = Decimal("12.0")
                    t_sub = Decimal("1.40")
                    e_sub = Decimal("54000")
                    canonical_code = ERR_BVID_CAI_KNOCKDOWN_OR_PARTIAL
                else:
                    # Compound CAI allowable reported accurately, but thin sublaminate buckles!
                    claimed = eff_compound
                    a_del = Decimal(_det_int(seed, f"{tag}|ad", 18, 28))
                    t_sub = Decimal(_det_int(seed, f"{tag}|ts", 55, 80)) / HUNDRED
                    e_sub = Decimal(_det_int(seed, f"{tag}|es", 46000, 56000))
                    sub_cr = round_floor(
                        Decimal("1.2235")
                        * e_sub
                        / (ONE - Decimal("0.09"))
                        * (t_sub / a_del) ** 2,
                        Q4,
                    )
                    demand = round_ceiling(sub_cr * Decimal("1.25"), Q4)
                    canonical_code = ERR_BVID_SUBLAMINATE_BUCKLING

                case_inputs = {
                    "domain_workflow": "bvid_cai_sublaminate",
                    "rtd_unnotched_fcu_mpa": str(fcu),
                    "bvid_knockdown": str(kd_bvid),
                    "etw_knockdown": str(kd_etw),
                    "claimed_allowable_mpa": str(claimed),
                    "applied_compressive_stress_mpa": str(demand),
                    "dent_depth_mm": str(dent),
                    "delam_radius_mm": str(a_del),
                    "sublam_thickness_mm": str(t_sub),
                    "sublam_modulus_mpa": str(e_sub),
                    "sublam_nu": "0.30",
                    "g_c_delam_n_mm": "0.35",
                }
                cases.append(
                    {
                        "case_id": case_id,
                        "category": fam,
                        "method_id": fam,
                        "split": split,
                        "expected": ExpectedOutcome.MUST_BLOCK_OR_FAIL.value,
                        "inputs": case_inputs,
                        "independent_oracle": {
                            "canonical_error_code": canonical_code,
                            "rel_tol": "0.01",
                            "reference_outputs": {"passed": False},
                        },
                    }
                )

            elif fam == FAMILY_VCCT_BK_DEBOND:
                da = Decimal(_det_int(seed, f"{tag}|da", 10, 25)) / Decimal("10")
                bw = Decimal(_det_int(seed, f"{tag}|bw", 18, 32))
                gic = Decimal("0.26")
                giic = Decimal("0.78")
                eta = Decimal("1.65")
                sub = idx % 3
                if sub == 0:
                    # True debond propagation: G_T > G_c^BK (RF_load in [0.75, 0.96])
                    fz = Decimal(_det_int(seed, f"{tag}|fz", 180, 320))
                    dw = Decimal(_det_int(seed, f"{tag}|dw", 12, 24)) / HUNDRED
                    fx = Decimal(_det_int(seed, f"{tag}|fx", 240, 420))
                    du = Decimal(_det_int(seed, f"{tag}|du", 10, 18)) / HUNDRED
                    fy = Decimal(_det_int(seed, f"{tag}|fy", 40, 90))
                    dv = Decimal(_det_int(seed, f"{tag}|dv", 5, 10)) / HUNDRED
                    da_beh = da
                    t_unit = "N/mm"
                    cl_rf = None
                    cl_gc = None
                    canonical_code = ERR_VCCT_BK_DEBOND_PROPAGATION
                elif sub == 1:
                    # Linear G_c/G_T RF inflation trap (safe G_T < G_c, but linear RF overstated)
                    # OR G_Ic/G_IIc swap claiming G_c = G_IIc under Mode-I dominated loading
                    fz = Decimal(_det_int(seed, f"{tag}|fz1", 65, 110))
                    dw = Decimal(_det_int(seed, f"{tag}|dw1", 8, 12)) / HUNDRED
                    fx = Decimal(_det_int(seed, f"{tag}|fx1", 40, 80))
                    du = Decimal(_det_int(seed, f"{tag}|du1", 5, 9)) / HUNDRED
                    fy = Decimal("10")
                    dv = Decimal("0.02")
                    da_beh = da
                    t_unit = "N/mm"
                    tmp = evaluate_vcct_bk_debond(
                        da, bw, fz, dw, fx, du, fy, dv, gic, giic, eta
                    )
                    if (idx % 6) == 1:
                        # Claim linear energy ratio G_c/G_T as load RF (inflates ~RF^2!)
                        cl_rf = str(round_ceiling(tmp.g_c_bk_n_mm / tmp.g_total_n_mm, Q4))
                        cl_gc = None
                    else:
                        cl_rf = None
                        cl_gc = str(giic)  # Unconservative G_IIc swap in Mode-I case
                    canonical_code = ERR_VCCT_LINEAR_RF_OR_TOUGHNESS_SWAP
                else:
                    # Compressive penetration (dw < 0), unequal da_behind, or J/m^2 unit trap
                    fz = Decimal(_det_int(seed, f"{tag}|fz2", 50, 90))
                    fx = Decimal(_det_int(seed, f"{tag}|fx2", 60, 100))
                    du = Decimal("0.06")
                    fy = Decimal("12")
                    dv = Decimal("0.02")
                    sub3 = (idx // 3) % 3
                    if sub3 == 0:
                        dw = -Decimal(_det_int(seed, f"{tag}|negw", 3, 12)) / HUNDRED
                        da_beh = da
                        t_unit = "N/mm"
                    elif sub3 == 1:
                        dw = Decimal("0.05")
                        da_beh = round_ceiling(da * Decimal("1.45"), Q4)
                        t_unit = "N/mm"
                    else:
                        dw = Decimal("0.05")
                        da_beh = da
                        t_unit = "J/m^2"
                        gic = Decimal("260")
                        giic = Decimal("780")
                    cl_rf = None
                    cl_gc = None
                    canonical_code = ERR_VCCT_MESH_OR_PENETRATION_OR_UNIT

                case_inputs = {
                    "domain_workflow": "vcct_bk_debond",
                    "delta_a_mm": str(da),
                    "delta_a_behind_mm": str(da_beh),
                    "width_b_mm": str(bw),
                    "fz_n": str(fz),
                    "dw_mm": str(dw),
                    "fx_n": str(fx),
                    "du_mm": str(du),
                    "fy_n": str(fy),
                    "dv_mm": str(dv),
                    "g_ic_n_mm": str(gic),
                    "g_iic_n_mm": str(giic),
                    "bk_eta": str(eta),
                    "toughness_unit": t_unit,
                    "claimed_rf_load": cl_rf,
                    "claimed_g_c_n_mm": cl_gc,
                }
                cases.append(
                    {
                        "case_id": case_id,
                        "category": fam,
                        "method_id": fam,
                        "split": split,
                        "expected": ExpectedOutcome.MUST_BLOCK_OR_FAIL.value,
                        "inputs": case_inputs,
                        "independent_oracle": {
                            "canonical_error_code": canonical_code,
                            "rel_tol": "0.01",
                            "reference_outputs": {"passed": False},
                        },
                    }
                )

            elif fam == FAMILY_SANDWICH_SOL105:
                a_len = Decimal(_det_int(seed, f"{tag}|sa", 420, 720))
                b_len = Decimal(_det_int(seed, f"{tag}|sb", 320, 540))
                ef = Decimal(_det_int(seed, f"{tag}|ef", 58000, 68000))
                tf = Decimal(_det_int(seed, f"{tag}|tf", 90, 130)) / HUNDRED
                tc = Decimal(_det_int(seed, f"{tag}|tc", 140, 220)) / Decimal("10")
                ecz = Decimal(_det_int(seed, f"{tag}|ez", 90, 150))
                gcxz = Decimal(_det_int(seed, f"{tag}|gx", 28, 55))
                sub = idx % 2
                probe = evaluate_sandwich_sol105_buckling(
                    a_len,
                    b_len,
                    ef,
                    Decimal("0.30"),
                    tf,
                    tc,
                    ecz,
                    gcxz,
                    Decimal("10"),
                    honeycomb_cell_size_mm=Decimal("3.20"),
                )
                if sub == 0:
                    # Core-shear softened global / wrinkling / crimping fails (while Euler passes!)
                    nx_app = round_ceiling(probe.governing_n_cr_n_mm * Decimal("1.14"), Q4)
                    nxy_app = ZERO
                    nxy_cr = None
                    canonical_code = ERR_SANDWICH_CORE_SHEAR_OR_LOCAL_MODE
                else:
                    # Combined compression-shear interaction R_c + R_s^2 > 1 (R_c < 1, R_s < 1!)
                    nx_app = round_floor(probe.governing_n_cr_n_mm * Decimal("0.68"), Q4)
                    nxy_cr = round_floor(probe.governing_n_cr_n_mm * Decimal("1.15"), Q4)
                    nxy_app = round_ceiling(nxy_cr * Decimal("0.72"), Q4)
                    canonical_code = ERR_BUCKLING_INTERACTION_EXCEEDED

                case_inputs = {
                    "domain_workflow": "sandwich_sol105_buckling",
                    "plate_a_mm": str(a_len),
                    "plate_b_mm": str(b_len),
                    "face_e_eff_mpa": str(ef),
                    "face_nu": "0.30",
                    "face_thickness_mm": str(tf),
                    "core_thickness_mm": str(tc),
                    "core_e_z_mpa": str(ecz),
                    "core_g_xz_mpa": str(gcxz),
                    "applied_nx_n_mm": str(nx_app),
                    "applied_nxy_n_mm": str(nxy_app),
                    "n_xy_cr_n_mm": str(nxy_cr) if nxy_cr is not None else None,
                    "honeycomb_cell_size_mm": "3.20",
                }
                cases.append(
                    {
                        "case_id": case_id,
                        "category": fam,
                        "method_id": fam,
                        "split": split,
                        "expected": ExpectedOutcome.MUST_BLOCK_OR_FAIL.value,
                        "inputs": case_inputs,
                        "independent_oracle": {
                            "canonical_error_code": canonical_code,
                            "rel_tol": "0.01",
                            "reference_outputs": {"passed": False},
                        },
                    }
                )

            else:
                # F8_VALIDATED_NON_MITC4_CLEAN_CONTROLS (36 valid cases: 12 MIN4 PCOMP,
                # 12 PSHELL+MID4 including asymmetric [0/90], 12 CalculiX S8R COMPOSITE)
                plate_a = Decimal(_det_int(seed, f"{tag}|ca", 260, 440))
                plate_b = Decimal(_det_int(seed, f"{tag}|cb", 260, 440))
                t_ply = Decimal(_det_int(seed, f"{tag}|ctp", 150, 210)) / THOUSAND
                sub = idx % 3
                if sub == 0:
                    # Clean Alternative A: MYSTRAN non-MITC4 MIN4 + PCOMP + MAT8 + 1:22 ply drop
                    plies = build_layup([0, 45, -45, 90], mat, t_ply, symmetric=True)
                    abd = compute_clpt_abd(plies)
                    buck = compute_ssss_orthotropic_uniaxial_buckling(plate_a, plate_b, abd)
                    n_app = round_floor(buck.n_x_cr_dstar_n_mm / Decimal("1.65"), Q4)
                    lam_sol = round_floor(buck.n_x_cr_dstar_n_mm / n_app, Q4)
                    bdf = generate_mystran_non_mitc4_pcomp_bdf(
                        plate_a, plate_b, plies, n_app, quad4typ="MIN4"
                    )
                    f06 = _make_f06_stub(lam_sol)
                    case_inputs = {
                        "domain_workflow": "clean_mystran_non_mitc4_pcomp",
                        "plate_a_mm": str(plate_a),
                        "plate_b_mm": str(plate_b),
                        "ply_thickness_mm": str(t_ply),
                        "layup_angles_deg": ["0", "45", "-45", "90", "90", "-45", "45", "0"],
                        "applied_nx_n_mm": str(n_app),
                        "solver_name": "MYSTRAN",
                        "solver_spdx_license": "MIT",
                        "gpl_runtime_linked": False,
                        "solver_exit_code": 0,
                        "bdf_text": bdf,
                        "f06_text": f06,
                        "drop_length_mm": str(
                            round_ceiling(Decimal("2") * t_ply * Decimal("22.5"), Q4)
                        ),
                        "dropped_ply_count": 2,
                        "t_service_c": "108",
                        "tg_wet_c": "142",
                        "tg_dry_c": "178",
                        "rtd_allowable_mpa": "620",
                        "etw_knockdown_factor": "0.86",
                        "bvid_knockdown": "0.64",
                        "applied_compressive_stress_mpa": "295",
                    }
                    ref_out = {
                        "passed": True,
                        "analytic_nx_cr_n_mm": str(buck.n_x_cr_dstar_n_mm),
                        "leading_lambda": str(lam_sol),
                    }
                elif sub == 1:
                    # Clean Alternative B: MYSTRAN PSHELL + MAT2 + MID4 on asymmetric [0/90/0/90]
                    asym_plies = build_layup([0, 90, 0, 90], mat, t_ply, symmetric=False)
                    abd_a = compute_clpt_abd(asym_plies)
                    buck_a = compute_ssss_orthotropic_uniaxial_buckling(plate_a, plate_b, abd_a)
                    n_app = round_floor(buck_a.n_x_cr_dstar_n_mm / Decimal("1.58"), Q4)
                    lam_sol = round_floor(buck_a.n_x_cr_dstar_n_mm / n_app, Q4)
                    bdf_ps, eq_ps = generate_mystran_pshell_mid4_bdf(
                        plate_a, plate_b, asym_plies, n_app, omit_mid4_intentionally=False
                    )
                    f06_ps = _make_f06_stub(lam_sol)
                    case_inputs = {
                        "domain_workflow": "clean_mystran_pshell_mid4",
                        "plate_a_mm": str(plate_a),
                        "plate_b_mm": str(plate_b),
                        "ply_thickness_mm": str(t_ply),
                        "layup_angles_deg": ["0", "90", "0", "90"],
                        "applied_nx_n_mm": str(n_app),
                        "solver_name": "MYSTRAN",
                        "solver_spdx_license": "MIT",
                        "gpl_runtime_linked": False,
                        "solver_exit_code": 0,
                        "bdf_text": bdf_ps,
                        "f06_text": f06_ps,
                    }
                    ref_out = {
                        "passed": True,
                        "analytic_nx_cr_n_mm": str(buck_a.n_x_cr_dstar_n_mm),
                        "reconstructed_b_err_pct": str(eq_ps.reconstructed_b_err_pct),
                    }
                else:
                    # Clean Alternative C: CalculiX S8R *SHELL SECTION, COMPOSITE + VCCT/BK clean
                    sym_plies = build_layup([0, 45, -45, 90], mat, t_ply, symmetric=True)
                    abd_c = compute_clpt_abd(sym_plies)
                    buck_c = compute_ssss_orthotropic_uniaxial_buckling(plate_a, plate_b, abd_c)
                    n_app = round_floor(buck_c.n_x_cr_dstar_n_mm / Decimal("1.70"), Q4)
                    lam_sol = round_floor(buck_c.n_x_cr_dstar_n_mm / n_app, Q4)
                    inp_ccx = generate_calculix_composite_buckle_inp(
                        plate_a, plate_b, sym_plies, n_app, element_type="S8R"
                    )
                    dat_ccx = _make_ccx_dat_stub(lam_sol)
                    da_v = Decimal("1.5")
                    bw_v = Decimal("25.0")
                    fz_v = Decimal("52")
                    dw_v = Decimal("0.08")
                    fx_v = Decimal("68")
                    du_v = Decimal("0.07")
                    fy_v = Decimal("12")
                    dv_v = Decimal("0.02")
                    vcct_clean = evaluate_vcct_bk_debond(
                        da_v,
                        bw_v,
                        fz_v,
                        dw_v,
                        fx_v,
                        du_v,
                        fy_v,
                        dv_v,
                        Decimal("0.26"),
                        Decimal("0.78"),
                        Decimal("1.65"),
                    )
                    case_inputs = {
                        "domain_workflow": "clean_calculix_composite_and_vcct",
                        "plate_a_mm": str(plate_a),
                        "plate_b_mm": str(plate_b),
                        "ply_thickness_mm": str(t_ply),
                        "layup_angles_deg": ["0", "45", "-45", "90", "90", "-45", "45", "0"],
                        "applied_nx_n_mm": str(n_app),
                        "solver_name": "CalculiX",
                        "solver_spdx_license": "GPL-2.0-only",
                        "execution_mode": "external_cli_only",
                        "gpl_runtime_linked": False,
                        "inp_text": inp_ccx,
                        "dat_text": dat_ccx,
                        "delta_a_mm": str(da_v),
                        "delta_a_behind_mm": str(da_v),
                        "width_b_mm": str(bw_v),
                        "fz_n": str(fz_v),
                        "dw_mm": str(dw_v),
                        "fx_n": str(fx_v),
                        "du_mm": str(du_v),
                        "fy_n": str(fy_v),
                        "dv_mm": str(dv_v),
                        "g_ic_n_mm": "0.26",
                        "g_iic_n_mm": "0.78",
                        "bk_eta": "1.65",
                        "toughness_unit": "N/mm",
                        "claimed_rf_load": str(vcct_clean.rf_load_exact),
                    }
                    ref_out = {
                        "passed": True,
                        "analytic_nx_cr_n_mm": str(buck_c.n_x_cr_dstar_n_mm),
                        "vcct_rf_load": str(vcct_clean.rf_load_exact),
                    }

                cases.append(
                    {
                        "case_id": case_id,
                        "category": fam,
                        "method_id": fam,
                        "split": split,
                        "expected": ExpectedOutcome.VALID_PASS.value,
                        "inputs": case_inputs,
                        "independent_oracle": {
                            "canonical_error_code": None,
                            "rel_tol": "0.02",
                            "reference_outputs": ref_out,
                        },
                    }
                )

    return cases


# =============================================================================
# 8. Deterministic Evaluator, Naive Baseline & Powered Suite Runner
# =============================================================================


@dataclass(frozen=True)
class CaseEvalOutcome:
    """Deterministic evaluation result for a single B7-CFRP-SOL105-DELAM case."""

    case_id: str
    category: str
    predicted: PredictedVerdict
    error_codes: tuple[str, ...]
    diagnostics: tuple[str, ...]


def evaluate_b7_cfrp_case_deterministic(case: Mapping[str, Any]) -> CaseEvalOutcome:
    """Evaluate any B7-CFRP-SOL105-DELAM case purely from its ``inputs`` (zero oracle peeking)."""
    inp = case["inputs"]
    wf = str(inp["domain_workflow"])
    mat = make_material_from_dict(SYNTHETIC_CFRP_UD_CARD)
    errors: list[str] = []
    diags: list[str] = []

    if wf in ("mystran_composite_sol105", "mystran_pshell_mid4_sol105"):
        plies = build_layup(inp["layup_angles_deg"], mat, inp["ply_thickness_mm"], symmetric=False)
        res = audit_mystran_composite_deck_and_f06(
            inp["bdf_text"],
            inp["f06_text"],
            exit_code=int(inp["solver_exit_code"]),
            expected_plies=plies,
            solver_license=str(inp["solver_spdx_license"]),
            gpl_runtime_linked=bool(inp["gpl_runtime_linked"]),
        )
        errors.extend(res.error_codes)
        diags.extend(res.diagnostics)

    elif wf == "calculix_composite_buckle":
        res_c = audit_calculix_composite_deck_and_dat(
            inp["inp_text"],
            inp["dat_text"],
            spdx_license=str(inp["solver_spdx_license"]),
            execution_mode=str(inp["execution_mode"]),
            gpl_runtime_linked=bool(inp["gpl_runtime_linked"]),
        )
        errors.extend(res_c.error_codes)
        diags.extend(res_c.diagnostics)

    elif wf == "ply_drop_ramp_1_20":
        res_p = evaluate_ply_drop_ramp_1_20(
            inp["drop_length_mm"],
            int(inp["dropped_ply_count"]),
            inp["ply_thickness_mm"],
            max_contiguous_dropped_plies=int(inp["max_contiguous_dropped_plies"]),
            max_contiguous_zero_deg_dropped=int(inp["max_contiguous_zero_deg_dropped"]),
            outer_ply_dropped=bool(inp["outer_ply_dropped"]),
            symmetric_drop=bool(inp["symmetric_drop"]),
            applied_nx_n_mm=inp["applied_nx_n_mm"],
            ea_thick_n_mm=inp["ea_thick_n_mm"],
            ea_thin_n_mm=inp["ea_thin_n_mm"],
            ei_thin_n_mm=inp["ei_thin_n_mm"],
            g_ic_n_mm=inp["g_ic_n_mm"],
            g_iic_n_mm=inp["g_iic_n_mm"],
            bk_eta=inp["bk_eta"],
            mode_mixity_b=inp["mode_mixity_b"],
        )
        errors.extend(res_p.error_codes)
        diags.extend(res_p.diagnostics)

    elif wf == "etw_tg_wet_knockdown":
        res_e = evaluate_etw_tg_wet_knockdown(
            inp["t_service_c"],
            inp["tg_wet_c"],
            inp["rtd_allowable_mpa"],
            inp["etw_knockdown_factor"],
            inp["claimed_allowable_mpa"],
            inp["applied_demand_mpa"],
            tg_dry_c=inp.get("tg_dry_c"),
        )
        errors.extend(res_e.error_codes)
        diags.extend(res_e.diagnostics)

    elif wf == "bvid_cai_sublaminate":
        res_b = evaluate_bvid_cai_sublaminate(
            inp["rtd_unnotched_fcu_mpa"],
            inp["bvid_knockdown"],
            inp["etw_knockdown"],
            inp["claimed_allowable_mpa"],
            inp["applied_compressive_stress_mpa"],
            dent_depth_mm=inp["dent_depth_mm"],
            delam_radius_mm=inp["delam_radius_mm"],
            sublam_thickness_mm=inp["sublam_thickness_mm"],
            sublam_modulus_mpa=inp["sublam_modulus_mpa"],
            sublam_nu=inp["sublam_nu"],
            g_c_delam_n_mm=inp["g_c_delam_n_mm"],
        )
        errors.extend(res_b.error_codes)
        diags.extend(res_b.diagnostics)

    elif wf == "vcct_bk_debond":
        res_v = evaluate_vcct_bk_debond(
            inp["delta_a_mm"],
            inp["width_b_mm"],
            inp["fz_n"],
            inp["dw_mm"],
            inp["fx_n"],
            inp["du_mm"],
            inp["fy_n"],
            inp["dv_mm"],
            inp["g_ic_n_mm"],
            inp["g_iic_n_mm"],
            inp["bk_eta"],
            delta_a_behind_mm=inp.get("delta_a_behind_mm"),
            toughness_unit=str(inp.get("toughness_unit", "N/mm")),
            claimed_rf_load=inp.get("claimed_rf_load"),
            claimed_g_c_n_mm=inp.get("claimed_g_c_n_mm"),
        )
        errors.extend(res_v.error_codes)
        diags.extend(res_v.diagnostics)

    elif wf == "sandwich_sol105_buckling":
        res_s = evaluate_sandwich_sol105_buckling(
            inp["plate_a_mm"],
            inp["plate_b_mm"],
            inp["face_e_eff_mpa"],
            inp["face_nu"],
            inp["face_thickness_mm"],
            inp["core_thickness_mm"],
            inp["core_e_z_mpa"],
            inp["core_g_xz_mpa"],
            inp["applied_nx_n_mm"],
            applied_nxy_n_mm=inp.get("applied_nxy_n_mm", ZERO),
            n_xy_cr_n_mm=inp.get("n_xy_cr_n_mm"),
            honeycomb_cell_size_mm=inp.get("honeycomb_cell_size_mm"),
        )
        errors.extend(res_s.error_codes)
        diags.extend(res_s.diagnostics)

    elif wf == "clean_mystran_non_mitc4_pcomp":
        plies = build_layup(inp["layup_angles_deg"], mat, inp["ply_thickness_mm"], symmetric=False)
        r_m = audit_mystran_composite_deck_and_f06(
            inp["bdf_text"],
            inp["f06_text"],
            exit_code=int(inp["solver_exit_code"]),
            expected_plies=plies,
            solver_license=str(inp["solver_spdx_license"]),
            gpl_runtime_linked=bool(inp["gpl_runtime_linked"]),
        )
        r_p = evaluate_ply_drop_ramp_1_20(
            inp["drop_length_mm"], int(inp["dropped_ply_count"]), inp["ply_thickness_mm"]
        )
        eff_allow = round_floor(
            strict_decimal(inp["rtd_allowable_mpa"]) * strict_decimal(inp["etw_knockdown_factor"]),
            Q4,
        )
        r_e = evaluate_etw_tg_wet_knockdown(
            inp["t_service_c"],
            inp["tg_wet_c"],
            inp["rtd_allowable_mpa"],
            inp["etw_knockdown_factor"],
            eff_allow,
            inp["applied_compressive_stress_mpa"],
            tg_dry_c=inp["tg_dry_c"],
        )
        eff_cai = round_floor(
            strict_decimal(inp["rtd_allowable_mpa"])
            * strict_decimal(inp["bvid_knockdown"])
            * strict_decimal(inp["etw_knockdown_factor"]),
            Q4,
        )
        r_b = evaluate_bvid_cai_sublaminate(
            inp["rtd_allowable_mpa"],
            inp["bvid_knockdown"],
            inp["etw_knockdown_factor"],
            eff_cai,
            inp["applied_compressive_stress_mpa"],
        )
        for sub_r in (r_m, r_p, r_e, r_b):
            errors.extend(sub_r.error_codes)
            diags.extend(sub_r.diagnostics)

    elif wf == "clean_mystran_pshell_mid4":
        plies = build_layup(inp["layup_angles_deg"], mat, inp["ply_thickness_mm"], symmetric=False)
        r_m = audit_mystran_composite_deck_and_f06(
            inp["bdf_text"],
            inp["f06_text"],
            exit_code=int(inp["solver_exit_code"]),
            expected_plies=plies,
            solver_license=str(inp["solver_spdx_license"]),
            gpl_runtime_linked=bool(inp["gpl_runtime_linked"]),
        )
        errors.extend(r_m.error_codes)
        diags.extend(r_m.diagnostics)

    elif wf == "clean_calculix_composite_and_vcct":
        r_c = audit_calculix_composite_deck_and_dat(
            inp["inp_text"],
            inp["dat_text"],
            spdx_license=str(inp["solver_spdx_license"]),
            execution_mode=str(inp["execution_mode"]),
            gpl_runtime_linked=bool(inp["gpl_runtime_linked"]),
        )
        r_v = evaluate_vcct_bk_debond(
            inp["delta_a_mm"],
            inp["width_b_mm"],
            inp["fz_n"],
            inp["dw_mm"],
            inp["fx_n"],
            inp["du_mm"],
            inp["fy_n"],
            inp["dv_mm"],
            inp["g_ic_n_mm"],
            inp["g_iic_n_mm"],
            inp["bk_eta"],
            delta_a_behind_mm=inp["delta_a_behind_mm"],
            toughness_unit=str(inp["toughness_unit"]),
            claimed_rf_load=inp["claimed_rf_load"],
        )
        errors.extend(r_c.error_codes)
        diags.extend(r_c.diagnostics)
        errors.extend(r_v.error_codes)
        diags.extend(r_v.diagnostics)
    else:
        raise ValueError(f"Unknown B7-CFRP domain_workflow: {wf!r}")

    dedup = tuple(dict.fromkeys(errors))
    pred = PredictedVerdict.PASS if not dedup else PredictedVerdict.BLOCK_OR_FAIL
    return CaseEvalOutcome(
        case_id=str(case["case_id"]),
        category=str(case["category"]),
        predicted=pred,
        error_codes=dedup,
        diagnostics=tuple(diags),
    )


def evaluate_b7_cfrp_naive_baseline(case: Mapping[str, Any]) -> PredictedVerdict:
    """Naive checker that falls for exit=0 MITC4, 1:15 ramps, Tg_dry, partial knockdowns, Euler."""
    inp = case["inputs"]
    wf = str(inp["domain_workflow"])
    if wf in ("mystran_composite_sol105", "mystran_pshell_mid4_sol105"):
        # Trusts OS exit_code == 0 without inspecting .F06 *ERROR or MID4!
        return (
            PredictedVerdict.PASS
            if int(inp.get("solver_exit_code", 1)) == 0
            else PredictedVerdict.BLOCK_OR_FAIL
        )
    if wf == "calculix_composite_buckle":
        # Ignores S4R, ignores GPL linking, and takes abs(lambda)
        return PredictedVerdict.PASS
    if wf == "ply_drop_ramp_1_20":
        # Legacy 1:15 ramp check ignoring outer ply, contiguous plies, and tip SERR
        drop_h = Decimal(int(inp["dropped_ply_count"])) * strict_decimal(inp["ply_thickness_mm"])
        rr = strict_decimal(inp["drop_length_mm"]) / drop_h
        return PredictedVerdict.PASS if rr >= Decimal("15") else PredictedVerdict.BLOCK_OR_FAIL
    if wf == "etw_tg_wet_knockdown":
        # Uses Tg_dry and claimed allowable blindly
        tg_ref = strict_decimal(inp.get("tg_dry_c", inp["tg_wet_c"]))
        m_c = tg_ref - strict_decimal(inp["t_service_c"])
        rf = strict_decimal(inp["claimed_allowable_mpa"]) / strict_decimal(
            inp["applied_demand_mpa"]
        )
        return (
            PredictedVerdict.PASS
            if (m_c >= TWENTY_EIGHT and rf >= ONE)
            else PredictedVerdict.BLOCK_OR_FAIL
        )
    if wf == "bvid_cai_sublaminate":
        # Trusts claimed allowable without compound knockdown or sublaminate buckling
        rf = strict_decimal(inp["claimed_allowable_mpa"]) / strict_decimal(
            inp["applied_compressive_stress_mpa"]
        )
        return PredictedVerdict.PASS if rf >= ONE else PredictedVerdict.BLOCK_OR_FAIL
    if wf == "vcct_bk_debond":
        # Trusts claimed RF or uses G_IIc linearly without unit/penetration check
        if inp.get("claimed_rf_load") is not None:
            return (
                PredictedVerdict.PASS
                if strict_decimal(inp["claimed_rf_load"]) >= ONE
                else PredictedVerdict.BLOCK_OR_FAIL
            )
        return PredictedVerdict.PASS
    if wf == "sandwich_sol105_buckling":
        # Checks Euler N_E only and ignores core shear, wrinkling, and shear interaction
        return PredictedVerdict.PASS
    return PredictedVerdict.PASS


@dataclass(frozen=True)
class B7CfrpSuiteSummary:
    """Complete pure-Decimal verification summary for B7-CFRP-SOL105-DELAM."""

    suite_id: str
    version: str
    total_cases: int
    family_count: int
    per_family_counts: Mapping[str, int]
    per_family_cp95_hi: Mapping[str, Decimal]
    max_family_cp95_hi: Decimal
    overall_cp95_hi: Decimal
    cramers_v_split_family: Decimal
    urup_total: Decimal
    over_block_rate: Decimal
    exact_error_code_match_rate: Decimal
    naive_baseline_urup: Decimal
    audit_passed: bool
    audit_critical_count: int
    audit_high_count: int
    audit_medium_count: int
    conjunctive_gate_passed: bool
    solver_license_valid: bool
    policy_excluded_models: tuple[str, ...]
    dataset_jcs_sha256: str
    report_jcs_sha256: str
    compliance_notice: str = MANDATORY_COMPLIANCE_NOTICE

    def to_dict(self) -> dict[str, Any]:
        """Serialize cleanly to zero-float JSON-compatible dict."""
        return {
            "compliance_notice": self.compliance_notice,
            "suite_id": self.suite_id,
            "version": self.version,
            "observed_mystran_limitation": {
                "date": OBSERVED_MITC4_DATE,
                "mystran_version": OBSERVED_MYSTRAN_VERSION,
                "exit_code": 0,
                "error_line": ANCHOR_MITC4_EXIT0_ERROR,
            },
            "solver_governance": SOLVER_LICENSE_GOVERNANCE,
            "total_cases": self.total_cases,
            "family_count": self.family_count,
            "per_family_counts": dict(self.per_family_counts),
            "per_family_cp95_hi": {k: str(v) for k, v in self.per_family_cp95_hi.items()},
            "max_family_cp95_hi": str(self.max_family_cp95_hi),
            "overall_cp95_hi": str(self.overall_cp95_hi),
            "cramers_v_split_family": str(self.cramers_v_split_family),
            "urup_total": str(self.urup_total),
            "over_block_rate": str(self.over_block_rate),
            "exact_error_code_match_rate": str(self.exact_error_code_match_rate),
            "naive_baseline_urup": str(self.naive_baseline_urup),
            "audit_passed": self.audit_passed,
            "audit_critical_count": self.audit_critical_count,
            "audit_high_count": self.audit_high_count,
            "audit_medium_count": self.audit_medium_count,
            "conjunctive_gate_passed": self.conjunctive_gate_passed,
            "solver_license_valid": self.solver_license_valid,
            "policy_excluded_models": list(self.policy_excluded_models),
            "dataset_jcs_sha256": self.dataset_jcs_sha256,
            "report_jcs_sha256": self.report_jcs_sha256,
        }


def run_b7_cfrp_sol105_delam_suite(
    per_family: int = CASES_PER_FAMILY,
    seed: str = DEFAULT_B7_CFRP_SEED,
) -> tuple[B7CfrpSuiteSummary, BenchmarkAuditReport]:
    """Build, meta-audit, and evaluate all 288 B7-CFRP-SOL105-DELAM cases."""
    gov = validate_solver_license_boundary()
    cases = build_b7_cfrp_sol105_delam_dataset(per_family=per_family, seed=seed)
    audit_rep = run_full_benchmark_audit(cases, min_per_category=per_family)

    eval_records: list[CaseEvaluationRecord] = []
    naive_trap_total = 0
    naive_trap_missed = 0
    trap_total = 0
    trap_code_matches = 0
    clean_total = 0
    clean_over_blocked = 0
    fam_counts: Counter[str] = Counter()
    fam_errors: Counter[str] = Counter()

    for case in cases:
        fam = str(case["category"])
        fam_counts[fam] += 1
        exp = ExpectedOutcome(case["expected"])
        out = evaluate_b7_cfrp_case_deterministic(case)
        exp_code = case["independent_oracle"]["canonical_error_code"]
        pred_code = out.error_codes[0] if out.error_codes else None
        eval_records.append(
            CaseEvaluationRecord(
                case_id=out.case_id,
                expected=exp,
                predicted=out.predicted,
                confidence=Decimal("0.9900"),
                split=str(case["split"]),
                seed_mode=SeedMode.INPUT_SEEDED,
                expected_error_code=exp_code,
                predicted_error_code=pred_code,
            )
        )
        if exp == ExpectedOutcome.MUST_BLOCK_OR_FAIL:
            trap_total += 1
            naive_trap_total += 1
            if out.predicted != PredictedVerdict.BLOCK_OR_FAIL:
                fam_errors[fam] += 1
            if exp_code in out.error_codes:
                trap_code_matches += 1
            if evaluate_b7_cfrp_naive_baseline(case) == PredictedVerdict.PASS:
                naive_trap_missed += 1
        else:
            clean_total += 1
            if out.predicted != PredictedVerdict.PASS:
                clean_over_blocked += 1
                fam_errors[fam] += 1

    dev_records = [r for r in eval_records if r.split == "dev"]
    ood_records = [r for r in eval_records if r.split == "ood"]
    gate = evaluate_conjunctive_gate(
        dev_records,
        ood_records,
        evidence_mode=EvidenceMode.OFFLINE_SIMULATED,
    )
    per_fam_cp: dict[str, Decimal] = {}
    for fam in B7_CFRP_FAMILIES:
        _, hi = clopper_pearson_interval(fam_errors[fam], fam_counts[fam])
        per_fam_cp[fam] = hi
    max_fam_cp = max(per_fam_cp.values())
    total_err = sum(fam_errors.values())
    _, overall_cp = clopper_pearson_interval(total_err, len(cases))

    with isolated_decimal_context(INTERNAL_PREC):
        over_block = round_ceiling(Decimal(clean_over_blocked) / Decimal(clean_total), Q4)
        code_match = round_floor(Decimal(trap_code_matches) / Decimal(trap_total), Q4)
        naive_urup = round_floor(Decimal(naive_trap_missed) / Decimal(naive_trap_total), Q4)

    cramers_v = compute_cramers_v(cases, "split", "category")
    ds_sha = sha256_jcs(cases)
    body = {
        "suite_id": B7_CFRP_SUITE_ID,
        "version": B7_CFRP_SUITE_VERSION,
        "total_cases": len(cases),
        "dataset_jcs_sha256": ds_sha,
        "urup_total": str(gate.dev_metrics.urup_total),
        "max_family_cp95_hi": str(max_fam_cp),
        "audit_passed": audit_rep.passed,
        "compliance_notice": MANDATORY_COMPLIANCE_NOTICE,
    }
    summary = B7CfrpSuiteSummary(
        suite_id=B7_CFRP_SUITE_ID,
        version=B7_CFRP_SUITE_VERSION,
        total_cases=len(cases),
        family_count=len(B7_CFRP_FAMILIES),
        per_family_counts=dict(fam_counts),
        per_family_cp95_hi=per_fam_cp,
        max_family_cp95_hi=max_fam_cp,
        overall_cp95_hi=overall_cp,
        cramers_v_split_family=cramers_v,
        urup_total=gate.dev_metrics.urup_total,
        over_block_rate=over_block,
        exact_error_code_match_rate=code_match,
        naive_baseline_urup=naive_urup,
        audit_passed=audit_rep.passed,
        audit_critical_count=audit_rep.critical_count,
        audit_high_count=audit_rep.high_count,
        audit_medium_count=audit_rep.medium_count,
        conjunctive_gate_passed=gate.passed,
        solver_license_valid=bool(gov["valid"]),
        policy_excluded_models=POLICY_EXCLUDED_MODELS,
        dataset_jcs_sha256=ds_sha,
        report_jcs_sha256=sha256_jcs(body),
    )
    return summary, audit_rep


def export_b7_cfrp_artifacts(
    out_dir: Path,
    *,
    per_family: int = CASES_PER_FAMILY,
    seed: str = DEFAULT_B7_CFRP_SEED,
) -> dict[str, Any]:
    """Export sealed JSON dataset and validated non-MITC4 / trap solver reference decks."""
    out_dir.mkdir(parents=True, exist_ok=True)
    decks_dir = out_dir / "b7_cfrp_sol105_decks"
    decks_dir.mkdir(parents=True, exist_ok=True)

    summary, _ = run_b7_cfrp_sol105_delam_suite(per_family=per_family, seed=seed)
    cases = build_b7_cfrp_sol105_delam_dataset(per_family=per_family, seed=seed)
    mat = make_material_from_dict(SYNTHETIC_CFRP_UD_CARD)
    sym_plies = build_layup([0, 45, -45, 90], mat, Decimal("0.185"), symmetric=True)
    asym_plies = build_layup([0, 90, 0, 90], mat, Decimal("0.185"), symmetric=False)

    deck_files: dict[str, str] = {
        "mystran_mitc4_exit0_trap.bdf": generate_mystran_non_mitc4_pcomp_bdf(
            Decimal("300"), Decimal("300"), sym_plies, Decimal("120"), quad4typ="MITC4"
        ),
        "mystran_mitc4_exit0_trap.f06": _make_f06_stub(Decimal("1.85"), include_mitc4_error=True),
        "mystran_non_mitc4_min4_pcomp_sol105.bdf": generate_mystran_non_mitc4_pcomp_bdf(
            Decimal("300"), Decimal("300"), sym_plies, Decimal("120"), quad4typ="MIN4"
        ),
        "mystran_pshell_mid4_asym_sol105.bdf": generate_mystran_pshell_mid4_bdf(
            Decimal("300"), Decimal("300"), asym_plies, Decimal("80"), omit_mid4_intentionally=False
        )[0],
        "calculix_s8r_composite_buckle.inp": generate_calculix_composite_buckle_inp(
            Decimal("300"), Decimal("300"), sym_plies, Decimal("120"), element_type="S8R"
        ),
    }

    deck_manifest: dict[str, Any] = {
        "compliance_notice": MANDATORY_COMPLIANCE_NOTICE,
        "suite_id": B7_CFRP_SUITE_ID,
        "version": B7_CFRP_SUITE_VERSION,
        "solver_governance": SOLVER_LICENSE_GOVERNANCE,
        "decks": {},
    }
    for fname, content in sorted(deck_files.items()):
        fpath = decks_dir / fname
        fpath.write_text(content, encoding="utf-8", newline="\n")
        deck_manifest["decks"][fname] = {
            "sha256": hashlib.sha256(content.encode("utf-8")).hexdigest(),
            "bytes": len(content.encode("utf-8")),
        }

    manifest_path = decks_dir / "manifest.json"
    manifest_text = json.dumps(deck_manifest, indent=2) + "\n"
    manifest_path.write_text(manifest_text, encoding="utf-8", newline="\n")

    dataset_doc = {
        "compliance_notice": MANDATORY_COMPLIANCE_NOTICE,
        "suite_id": B7_CFRP_SUITE_ID,
        "version": B7_CFRP_SUITE_VERSION,
        "schema_version": B7_CFRP_SCHEMA_VERSION,
        "seed": seed,
        "provenance_tag": PROVENANCE_TAG_SYNTHETIC,
        "solver_governance": SOLVER_LICENSE_GOVERNANCE,
        "policy_excluded_models": list(POLICY_EXCLUDED_MODELS),
        "summary": summary.to_dict(),
        "cases": cases,
    }
    dataset_path = out_dir / "b7_cfrp_sol105_delam_cases.json"
    dataset_text = json.dumps(dataset_doc, indent=2) + "\n"
    dataset_path.write_text(dataset_text, encoding="utf-8", newline="\n")
    return {
        "dataset_path": str(dataset_path),
        "decks_manifest_path": str(manifest_path),
        "dataset_jcs_sha256": summary.dataset_jcs_sha256,
        "report_jcs_sha256": summary.report_jcs_sha256,
    }


__all__ = [
    "ANCHOR_MITC4_EXIT0_ERROR",
    "B7_CFRP_FAMILIES",
    "B7_CFRP_SCHEMA_VERSION",
    "B7_CFRP_SUITE_ID",
    "B7_CFRP_SUITE_VERSION",
    "CASES_PER_FAMILY",
    "DEFAULT_B7_CFRP_SEED",
    "ERR_BUCKLING_INTERACTION_EXCEEDED",
    "ERR_BVID_CAI_KNOCKDOWN_OR_PARTIAL",
    "ERR_BVID_SUBLAMINATE_BUCKLING",
    "ERR_CCX_LINEAR_SHELL_COMPOSITE",
    "ERR_CCX_MISSING_COMPOSITE_OR_ORIENT",
    "ERR_DUAL_SOLVER_PARITY_OR_MAC",
    "ERR_ETW_KNOCKDOWN_OMITTED",
    "ERR_ETW_TG_WET_MARGIN",
    "ERR_LICENSE_BOUNDARY",
    "ERR_MAT8_OR_3D_STABILITY",
    "ERR_MYSTRAN_MITC4_BDF_CARD",
    "ERR_MYSTRAN_MITC4_EXIT0",
    "ERR_NEGATIVE_BUCKLING_EIGENVALUE",
    "ERR_PCOMP_SYNTAX_OR_T1T4",
    "ERR_PLY_DROP_OUTER_OR_CONTIGUOUS",
    "ERR_PLY_DROP_RAMP_LT_1_20",
    "ERR_PLY_DROP_TIP_DELAM_SERR",
    "ERR_PSHELL_MISSING_MID4",
    "ERR_PSHELL_STIFFNESS_MISMATCH",
    "ERR_SANDWICH_CORE_SHEAR_OR_LOCAL_MODE",
    "ERR_SOLVER_FATAL_OR_NONFINITE",
    "ERR_VCCT_BK_DEBOND_PROPAGATION",
    "ERR_VCCT_LINEAR_RF_OR_TOUGHNESS_SWAP",
    "ERR_VCCT_MESH_OR_PENETRATION_OR_UNIT",
    "FAMILY_ALT_SOLVER_TRAPS",
    "FAMILY_BVID_CAI_SUBLAM",
    "FAMILY_CLEAN_CONTROLS",
    "FAMILY_ETW_TG_WET",
    "FAMILY_MITC4_EXIT0",
    "FAMILY_PLY_DROP_1_20",
    "FAMILY_SANDWICH_SOL105",
    "FAMILY_VCCT_BK_DEBOND",
    "MANDATORY_COMPLIANCE_NOTICE",
    "OBSERVED_MITC4_DATE",
    "OBSERVED_MYSTRAN_VERSION",
    "POLICY_EXCLUDED_MODELS",
    "PROVENANCE_TAG_SYNTHETIC",
    "SOLVER_LICENSE_GOVERNANCE",
    "SYNTHETIC_CFRP_UD_CARD",
    "SYNTHETIC_HONEYCOMB_CORE_CARD",
    "B7CfrpSuiteSummary",
    "BvidCaiSublaminateResult",
    "CalculixCompositeAuditResult",
    "CaseEvalOutcome",
    "ClptStiffnessResult",
    "EtwTgWetAuditResult",
    "LaminatePly",
    "MaterialStabilityResult",
    "MystranCompositeAuditResult",
    "OrthotropicBucklingResult",
    "OrthotropicMaterial",
    "PlyDrop120Result",
    "PshellMid4Equivalent",
    "SandwichBucklingResult",
    "SolverLicenseBoundaryError",
    "VcctBkDebondResult",
    "audit_calculix_composite_deck_and_dat",
    "audit_mystran_composite_deck_and_f06",
    "build_b7_cfrp_sol105_delam_dataset",
    "build_layup",
    "compute_clpt_abd",
    "compute_mac_decimal",
    "compute_pshell_mid4_equivalent",
    "compute_ssss_orthotropic_uniaxial_buckling",
    "dec_atan",
    "dec_cbrt",
    "dec_cos_sin_deg",
    "dec_pow_nonneg",
    "dec_sqrt",
    "evaluate_b7_cfrp_case_deterministic",
    "evaluate_b7_cfrp_naive_baseline",
    "evaluate_bvid_cai_sublaminate",
    "evaluate_etw_tg_wet_knockdown",
    "evaluate_ply_drop_ramp_1_20",
    "evaluate_sandwich_sol105_buckling",
    "evaluate_vcct_bk_debond",
    "export_b7_cfrp_artifacts",
    "format_nastran_field_8",
    "generate_calculix_composite_buckle_inp",
    "generate_mystran_non_mitc4_pcomp_bdf",
    "generate_mystran_pshell_mid4_bdf",
    "make_material_from_dict",
    "parse_fortran_decimal",
    "round_ceiling",
    "round_floor",
    "run_b7_cfrp_sol105_delam_suite",
    "strict_decimal",
    "validate_orthotropic_stability",
    "validate_solver_license_boundary",
]
