"""B5-DUAL-SOLVER-CONVERGENCE: Real-Deck Dual-Solver Parity & Mesh Convergence Suite (SWARM-19).

Pure ``decimal.Decimal`` (``prec=46`` internal guard digits, ``prec=34`` external, conservative
rounding: ``ROUND_CEILING`` for upper error/GCI/residual/stress bounds and ``ROUND_FLOOR`` for
lower allowables/buckling/reserve factors), zero Python ``float`` literals or ``float()`` calls,
zero ``evidence_*`` SUT imports, zero network calls, and 100% synthetic/public non-proprietary
engineering mini-decks (``<= 500`` nodes per deck, compatible with MYSTRAN MIT ``.bdf`` and
CalculiX GPL-2.0-only external CLI ``.inp``).

Covers 6 paired aerospace FEM verification families (``n >= 8`` curated / ``n >= 36`` powered per
family, paired ``TRAP`` + ``CLEAN`` controls with ``over_block_rate == 0.0000``):

  1. **F1_MESH_CONVERGENCE_BENDING_BUCKLING_GCI**:
     4 stepped mesh-refinement mini-decks (``coarse`` / ``medium`` / ``fine`` / ``extra_fine``,
     every deck ``<= 500`` nodes in both MYSTRAN ``CQUAD4`` and CalculiX ``S8R``) for plate and
     3D single-cell wingbox bending (``SOL 101`` / ``*STATIC``) and linear buckling (``SOL 105`` /
     ``*BUCKLE``), verified with pure-Decimal ASME V&V 20-2009 / Celik (2008) Richardson
     extrapolation, Grid Convergence Index (``GCI``), asymptotic-range ratio ``R_asymp``,
     analytical continuum oracle parity, and fine-mesh MYSTRAN-vs-CalculiX parity.
  2. **F2_TRAP_S4R_SHEAR_LOCKING**:
     CalculiX ``*ELEMENT, TYPE=S4R`` (reduced-integration 1-pt ``C3D8R`` expansion) thin-shell
     shear-locking / hourglass stiffening trap (anchored to S37 ``2.952 mm`` vs ``8.859 mm``)
     paired with clean ``*ELEMENT, TYPE=S8R`` controls matching MYSTRAN ``CQUAD4``.
  3. **F3_TRAP_PARAM_WTMASS_UNIT_ERROR**:
     Erroneous ``PARAM,WTMASS`` mass-scaling trap (double-dividing by ``g`` in SI-mm, omitting
     ``1/g`` on weight-density cards, US-inch ``0.00259`` pasted onto SI-mm decks, or
     non-positive ``WTMASS``) verified via acoustic wave speed ``c_L`` and ``SOL 103`` vs
     ``*FREQUENCY`` fundamental frequency parity, paired with consistent SI-mm and weight-density
     clean controls.
  4. **F4_TRAP_NEGATIVE_BUCKLING_EIGENVALUE**:
     Load-direction reversal trap producing negative leading buckling eigenvalue (``lambda_1 < 0``,
     missed by naive ``abs(lambda) >= 1.0`` gates) or cross-solver sign flip, paired with clean
     compressive ``SOL 105`` / ``*BUCKLE`` controls (``lambda_1 >= 1.15``).
  5. **F5_TRAP_TIP_POINT_LOAD_SINGULARITY**:
     Concentrated single-node tip ``FORCE`` / ``*CLOAD`` punching singularity on an unreinforced
     shell vertex causing mesh-divergent stress growth and MYSTRAN-vs-CalculiX tip deflection
     divergence (anchored to S37 ``18.14 mm`` vs ``9.92 mm``), paired with distributed edge/rib
     load clean controls.
  6. **F6_AUDIT_EQUILIBRIUM_ENERGY_MAC_DIAGNOSTICS**:
     Comprehensive solver-integrity auditor over paired MYSTRAN ``.bdf``/``.f06`` and CalculiX
     ``.inp``/``.dat`` records: 6-DOF global equilibrium (``sum F_react + sum F_appl == 0``),
     Clapeyron strain-energy balance (``U_int == W_ext``), pure-Decimal Modal Assurance Criterion
     (``MAC``) mode-swap / eigenvector verification, and conditioning/suppressed-diagnostic
     detection (``MAXRATIO``, ``EPSILON``, ``PARAM,BAILOUT,-1``, ``UWM``, ``UFM``, ``FATAL``)
     while allowing benign ``UIM`` records cleanly.

Governance invariants enforced programmatically:
  - MYSTRAN = ``MIT`` (never Apache-2.0), ``execution_mode = "external_cli_only"``,
    ``gpl_runtime_linked = False``.
  - CalculiX = ``GPL-2.0-only``, strictly ``execution_mode = "external_cli_only"``,
    ``gpl_runtime_linked = False``.
  - gmsh = ``AGPL-3.0-or-later``, strictly ``execution_mode = "external_cli_only"``,
    ``gpl_runtime_linked = False``.

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from decimal import ROUND_CEILING, ROUND_FLOOR, Decimal, InvalidOperation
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
# 0. Suite Constants, Mandatory Disclaimer & Solver License Governance
# =============================================================================

MANDATORY_COMPLIANCE_NOTICE: str = COMPLIANCE_NOTICE
SWARM19_SUITE_ID: str = "B5-DUAL-SOLVER-CONVERGENCE"
SWARM19_SUITE_VERSION: str = "1.0.0"
SWARM19_SCHEMA_VERSION: str = "3.0.0"
DEFAULT_SWARM19_SEED: str = "swarm19-dual-solver-convergence-seed-v1"
PROVENANCE_TAG_ASSUMPTION: str = "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY"

MAX_MINI_DECK_NODES: int = 500
INTERNAL_PREC: int = 46
EXTERNAL_PREC: int = 34

ZERO: Decimal = Decimal("0")
ONE: Decimal = Decimal("1")
TWO: Decimal = Decimal("2")
THREE: Decimal = Decimal("3")
FOUR: Decimal = Decimal("4")
SIX: Decimal = Decimal("6")
TWELVE: Decimal = Decimal("12")
HALF: Decimal = Decimal("0.5")
PI_DEC: Decimal = Decimal("3.141592653589793238462643383279502884197169399375")
CANTILEVER_BETA1_SQ: Decimal = Decimal("3.516015268500148")
STD_GRAVITY_MM_S2: Decimal = Decimal("9806.65")
STD_GRAVITY_IN_S2: Decimal = Decimal("386.088582677165")

Q4: Decimal = Decimal("0.0001")
Q6: Decimal = Decimal("0.000001")

# Empirical S37-LOC-DUAL-SOAK reference anchors (pure Decimal strings)
S37_S4R_LOCKED_DISP_MM: Decimal = Decimal("2.9520")
S37_S8R_REF_DISP_MM: Decimal = Decimal("8.8590")
S37_TIP_SINGULARITY_MYSTRAN_MM: Decimal = Decimal("18.1400")
S37_TIP_SINGULARITY_CALCULIX_MM: Decimal = Decimal("9.9200")

# Pre-registered engineering verification thresholds (pure Decimal)
RICHARDSON_SAFETY_FACTOR_3GRID: Decimal = Decimal("1.25")
RICHARDSON_SAFETY_FACTOR_CONSERVATIVE: Decimal = Decimal("3.00")
MESH_GCI_MAX: Decimal = Decimal("0.0200")
MESH_ORDER_MIN: Decimal = Decimal("0.8000")
MESH_ORDER_MAX: Decimal = Decimal("4.5000")
ASYMPTOTIC_RANGE_MIN: Decimal = Decimal("0.8500")
ASYMPTOTIC_RANGE_MAX: Decimal = Decimal("1.1500")
DUAL_SOLVER_PARITY_TOL: Decimal = Decimal("0.0500")
ORACLE_PARITY_TOL: Decimal = Decimal("0.0500")

S4R_LOCKING_DISP_RATIO_MIN: Decimal = Decimal("0.8500")
S4R_SOFTENING_DISP_RATIO_MAX: Decimal = Decimal("1.1500")
S4R_THIN_SLENDERNESS_MIN: Decimal = Decimal("20")

WTMASS_WAVE_SPEED_MIN_M_S: Decimal = Decimal("2500")
WTMASS_WAVE_SPEED_MAX_M_S: Decimal = Decimal("12000")
MODAL_FREQ_PARITY_TOL: Decimal = Decimal("0.0300")

BUCKLING_MIN_POSITIVE_LAMBDA: Decimal = Decimal("1.1500")
TIP_SINGULARITY_STRESS_GROWTH_MAX: Decimal = Decimal("1.1500")

EQ_RESIDUAL_MAX: Decimal = Decimal("0.0001")
ENERGY_BALANCE_REL_TOL: Decimal = Decimal("0.0100")
MAC_DIAG_MIN: Decimal = Decimal("0.8500")
EPSILON_MAX: Decimal = Decimal("1E-9")
MAXRATIO_MAX: Decimal = Decimal("1E7")

# 4 stepped mesh-refinement levels (guaranteed <= 500 nodes for both MYSTRAN CQUAD4 & CalculiX S8R)
PLATE_MESH_LADDER_LEVELS: tuple[tuple[str, int, int], ...] = (
    ("coarse", 2, 2),
    ("medium", 4, 4),
    ("fine", 8, 8),
    ("extra_fine", 12, 12),
)

# 3D single-cell wingbox 4-level refinement ladder: (level_name, n_span, n_chord, n_depth)
# All levels satisfy CQUAD4 nodes <= 500 and S8R nodes <= 500.
WINGBOX_MESH_LADDER_LEVELS: tuple[tuple[str, int, int, int], ...] = (
    ("coarse", 4, 1, 1),
    ("medium", 6, 2, 1),
    ("fine", 8, 2, 2),
    ("extra_fine", 12, 4, 2),
)

# Canonical Family IDs (6 families)
FAMILY_MESH_CONVERGENCE = "F1_MESH_CONVERGENCE_BENDING_BUCKLING_GCI"
FAMILY_TRAP_S4R_LOCKING = "F2_TRAP_S4R_SHEAR_LOCKING"
FAMILY_TRAP_WTMASS = "F3_TRAP_PARAM_WTMASS_UNIT_ERROR"
FAMILY_TRAP_NEG_BUCKLING = "F4_TRAP_NEGATIVE_BUCKLING_EIGENVALUE"
FAMILY_TRAP_TIP_SINGULARITY = "F5_TRAP_TIP_POINT_LOAD_SINGULARITY"
FAMILY_AUDIT_INTEGRITY = "F6_AUDIT_EQUILIBRIUM_ENERGY_MAC_DIAGNOSTICS"

FAMILY_IDS: tuple[str, ...] = (
    FAMILY_MESH_CONVERGENCE,
    FAMILY_TRAP_S4R_LOCKING,
    FAMILY_TRAP_WTMASS,
    FAMILY_TRAP_NEG_BUCKLING,
    FAMILY_TRAP_TIP_SINGULARITY,
    FAMILY_AUDIT_INTEGRITY,
)

# Canonical Error Codes (1 per family)
ERR_MESH_CONVERGENCE_OR_PARITY = "DUAL_SOLVER_MESH_CONVERGENCE_GCI_OR_PARITY_ERROR"
ERR_S4R_SHEAR_LOCKING = "CALCULIX_S4R_SHEAR_LOCKING_STIFFENING_ERROR"
ERR_WTMASS_UNIT_INCONSISTENCY = "NASTRAN_PARAM_WTMASS_UNIT_CONSISTENCY_ERROR"
ERR_NEGATIVE_BUCKLING_EIGENVALUE = "SOL105_NEGATIVE_BUCKLING_LOAD_REVERSAL_ERROR"
ERR_TIP_POINT_LOAD_SINGULARITY = "FEM_TIP_POINT_LOAD_SINGULARITY_DIVERGENCE_ERROR"
ERR_EQUILIBRIUM_ENERGY_MAC_DIAG = "FEM_EQUILIBRIUM_ENERGY_MAC_OR_DIAGNOSTICS_ERROR"

FAMILY_ERROR_CODES: dict[str, str] = {
    FAMILY_MESH_CONVERGENCE: ERR_MESH_CONVERGENCE_OR_PARITY,
    FAMILY_TRAP_S4R_LOCKING: ERR_S4R_SHEAR_LOCKING,
    FAMILY_TRAP_WTMASS: ERR_WTMASS_UNIT_INCONSISTENCY,
    FAMILY_TRAP_NEG_BUCKLING: ERR_NEGATIVE_BUCKLING_EIGENVALUE,
    FAMILY_TRAP_TIP_SINGULARITY: ERR_TIP_POINT_LOAD_SINGULARITY,
    FAMILY_AUDIT_INTEGRITY: ERR_EQUILIBRIUM_ENERGY_MAC_DIAG,
}

# Explicit Solver License & Runtime Copyleft Isolation Policy
SOLVER_TOOLCHAIN_GOVERNANCE: dict[str, dict[str, Any]] = {
    "MYSTRAN": {
        "spdx_license": "MIT",
        "forbidden_misattribution": "Apache-2.0",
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

_COPYLEFT_SPDX: frozenset[str] = frozenset(
    {
        "GPL-2.0-ONLY",
        "GPL-2.0-OR-LATER",
        "GPL-3.0-ONLY",
        "GPL-3.0-OR-LATER",
        "AGPL-3.0-ONLY",
        "AGPL-3.0-OR-LATER",
    }
)


class SolverLicenseBoundaryError(RuntimeError):
    """Raised on copyleft runtime linking or solver SPDX license misattribution."""


def validate_solver_license_boundary(
    solver_name: str,
    spdx_license: str,
    execution_mode: str = "external_cli_only",
    gpl_runtime_linked: bool = False,
) -> None:
    """Enforce MYSTRAN=MIT, CalculiX=GPL-2.0-only (CLI only), gmsh=AGPL-3.0-or-later."""
    if gpl_runtime_linked:
        raise SolverLicenseBoundaryError(
            f"Forbidden runtime GPL/AGPL linking requested for solver '{solver_name}'."
        )
    s_key = solver_name.strip().upper()
    lic_norm = spdx_license.strip().upper()
    if s_key == "MYSTRAN" and lic_norm != "MIT":
        raise SolverLicenseBoundaryError(
            f"MYSTRAN license must be 'MIT' (never Apache-2.0); got '{spdx_license}'."
        )
    if s_key == "CALCULIX" and lic_norm != "GPL-2.0-ONLY":
        raise SolverLicenseBoundaryError(
            f"CalculiX license must be 'GPL-2.0-only'; got '{spdx_license}'."
        )
    if s_key == "GMSH" and lic_norm != "AGPL-3.0-OR-LATER":
        raise SolverLicenseBoundaryError(
            f"gmsh license must be 'AGPL-3.0-or-later'; got '{spdx_license}'."
        )
    if lic_norm in _COPYLEFT_SPDX and execution_mode.strip().lower() not in (
        "external_cli_only",
        "external_cli_subprocess_only",
        "offline_reference_artifact",
    ):
        raise SolverLicenseBoundaryError(
            f"Copyleft solver '{solver_name}' ({spdx_license}) requires external CLI isolation; "
            f"got execution_mode='{execution_mode}'."
        )


# =============================================================================
# 1. Pure-Decimal Helpers & Conservative Quantization
# =============================================================================


def _q_ceil(val: Decimal, quant: Decimal = Q4) -> Decimal:
    """Conservative upper-bound quantization (ROUND_CEILING) with -0 normalization."""
    res = val.quantize(quant, rounding=ROUND_CEILING)
    return Decimal("0").quantize(quant, rounding=ROUND_CEILING) if res == ZERO else res


def _q_floor(val: Decimal, quant: Decimal = Q4) -> Decimal:
    """Conservative lower-bound quantization (ROUND_FLOOR) with -0 normalization."""
    res = val.quantize(quant, rounding=ROUND_FLOOR)
    return Decimal("0").quantize(quant, rounding=ROUND_FLOOR) if res == ZERO else res


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _symmetric_rel_diff_ceil(v1: Decimal, v2: Decimal) -> Decimal:
    """Conservative symmetric relative difference rounded UP (ROUND_CEILING)."""
    with isolated_decimal_context(INTERNAL_PREC):
        denom = max(abs(v1), abs(v2), Decimal("1E-12"))
        return _q_ceil(abs(v1 - v2) / denom, Q6)


def _rel_diff_vs_ref_ceil(val: Decimal, ref: Decimal) -> Decimal:
    """Conservative relative error against reference rounded UP (ROUND_CEILING)."""
    with isolated_decimal_context(INTERNAL_PREC):
        denom = max(abs(ref), Decimal("1E-12"))
        return _q_ceil(abs(val - ref) / denom, Q6)


def _dec_pow(base: Decimal, exponent: Decimal) -> Decimal:
    """Pure-Decimal power ``base ** exponent`` via ``exp(exponent * ln(base))``."""
    if base <= ZERO:
        raise ValueError(f"Base must be strictly positive for Decimal power; got {base}.")
    with isolated_decimal_context(INTERNAL_PREC):
        return (exponent * base.ln()).exp()


_COMPACT_EXP_RE = re.compile(r"^([+-]?(?:\d+\.\d*|\.\d+|\d+))([+-]\d+)$")


def parse_fortran_decimal(token: str) -> Decimal:
    """Parse NASTRAN/Fortran/CalculiX numeric tokens (including compact exponents) to Decimal."""
    raw = token.strip()
    if not raw or "*" in raw:
        raise ValueError(f"Invalid or overflowed numeric token: {token!r}")
    norm = raw.replace("D", "E").replace("d", "E")
    if "E" not in norm and "e" not in norm:
        m = _COMPACT_EXP_RE.match(norm)
        if m:
            norm = f"{m.group(1)}E{m.group(2)}"
    try:
        val = Decimal(norm)
    except InvalidOperation as exc:
        raise ValueError(f"Cannot parse numeric token {token!r} as Decimal.") from exc
    if not val.is_finite():
        raise ValueError(f"Non-finite numeric token {token!r}.")
    return val


# =============================================================================
# 2. Pure-Decimal Analytical Oracles (Plate & Wingbox Bending, Buckling, Modal)
# =============================================================================


@dataclass(frozen=True)
class PlateBendingOracleResult:
    """Exact pure-Decimal analytical cantilever wide-plate bending oracle."""

    flexural_rigidity_nmm: Decimal
    tip_deflection_mm: Decimal
    root_bending_stress_mpa: Decimal
    strain_energy_nmm: Decimal

    def to_dict(self) -> dict[str, str]:
        return {
            "flexural_rigidity_nmm": str(self.flexural_rigidity_nmm),
            "tip_deflection_mm": str(self.tip_deflection_mm),
            "root_bending_stress_mpa": str(self.root_bending_stress_mpa),
            "strain_energy_nmm": str(self.strain_energy_nmm),
        }


def compute_cantilever_plate_bending_oracle(
    length_mm: Decimal | int | str,
    width_mm: Decimal | int | str,
    thickness_mm: Decimal | int | str,
    youngs_modulus_mpa: Decimal | int | str,
    poisson_ratio: Decimal | int | str,
    tip_load_n: Decimal | int | str,
) -> PlateBendingOracleResult:
    """Compute pure-Decimal Kirchhoff wide-plate cantilever tip deflection, root stress & energy.

    Formulas:
      ``D = E * t^3 / (12 * (1 - nu^2))``, ``EI_eff = D * b``,
      ``w_tip = P * L^3 / (3 * EI_eff)``, ``sigma_root = 6 * P * L / (b * t^2)``,
      ``U = 0.5 * P * w_tip``.
    Upper-bound structural responses (deflection, stress) use conservative ``ROUND_CEILING``.
    """
    l_mm = to_decimal(length_mm, "length_mm")
    b_mm = to_decimal(width_mm, "width_mm")
    t_mm = to_decimal(thickness_mm, "thickness_mm")
    e_mpa = to_decimal(youngs_modulus_mpa, "youngs_modulus_mpa")
    nu = to_decimal(poisson_ratio, "poisson_ratio")
    p_n = to_decimal(tip_load_n, "tip_load_n")

    if l_mm <= ZERO or b_mm <= ZERO or t_mm <= ZERO or e_mpa <= ZERO or p_n <= ZERO:
        raise ValueError("Plate bending dimensions, modulus, and tip load must be > 0.")
    if not (ZERO <= nu < HALF):
        raise ValueError("poisson_ratio must lie in [0, 0.5).")

    with isolated_decimal_context(INTERNAL_PREC):
        d_rigidity = (e_mpa * (t_mm**3)) / (TWELVE * (ONE - nu * nu))
        ei_eff = d_rigidity * b_mm
        w_tip = (p_n * (l_mm**3)) / (THREE * ei_eff)
        sigma_root = (SIX * p_n * l_mm) / (b_mm * t_mm * t_mm)
        u_energy = HALF * p_n * w_tip
        return PlateBendingOracleResult(
            flexural_rigidity_nmm=_q_floor(d_rigidity, Q4),
            tip_deflection_mm=_q_ceil(w_tip, Q4),
            root_bending_stress_mpa=_q_ceil(sigma_root, Q4),
            strain_energy_nmm=_q_ceil(u_energy, Q4),
        )


@dataclass(frozen=True)
class WingboxOracleResult:
    """Pure-Decimal thin-walled rectangular single-cell wingbox bending & buckling oracle."""

    iyy_mm4: Decimal
    shear_area_mm2: Decimal
    tip_deflection_mm: Decimal
    root_flange_stress_mpa: Decimal
    strain_energy_nmm: Decimal
    skin_buckling_stress_mpa: Decimal
    buckling_load_factor: Decimal

    def to_dict(self) -> dict[str, str]:
        return {
            "iyy_mm4": str(self.iyy_mm4),
            "shear_area_mm2": str(self.shear_area_mm2),
            "tip_deflection_mm": str(self.tip_deflection_mm),
            "root_flange_stress_mpa": str(self.root_flange_stress_mpa),
            "strain_energy_nmm": str(self.strain_energy_nmm),
            "skin_buckling_stress_mpa": str(self.skin_buckling_stress_mpa),
            "buckling_load_factor": str(self.buckling_load_factor),
        }


def compute_wingbox_bending_buckling_oracle(
    span_mm: Decimal | int | str,
    chord_mm: Decimal | int | str,
    depth_mm: Decimal | int | str,
    skin_t_mm: Decimal | int | str,
    spar_t_mm: Decimal | int | str,
    youngs_modulus_mpa: Decimal | int | str,
    poisson_ratio: Decimal | int | str,
    tip_load_n: Decimal | int | str,
    skin_buckling_kc: Decimal | int | str = FOUR,
) -> WingboxOracleResult:
    """Compute pure-Decimal Timoshenko bending + upper-skin buckling oracle for a box beam.

    Conservative rounding:
      - Lower-bound stiffness / allowable buckling stress / load factor -> ``ROUND_FLOOR``.
      - Upper-bound deflection / stress / strain energy -> ``ROUND_CEILING``.
    """
    l_mm = to_decimal(span_mm, "span_mm")
    b_mm = to_decimal(chord_mm, "chord_mm")
    h_mm = to_decimal(depth_mm, "depth_mm")
    ts = to_decimal(skin_t_mm, "skin_t_mm")
    tw = to_decimal(spar_t_mm, "spar_t_mm")
    e_mpa = to_decimal(youngs_modulus_mpa, "youngs_modulus_mpa")
    nu = to_decimal(poisson_ratio, "poisson_ratio")
    p_n = to_decimal(tip_load_n, "tip_load_n")
    kc = to_decimal(skin_buckling_kc, "skin_buckling_kc")

    if any(x <= ZERO for x in (l_mm, b_mm, h_mm, ts, tw, e_mpa, p_n, kc)):
        raise ValueError("Wingbox geometry, modulus, load, and kc must be strictly positive.")
    if not (ZERO <= nu < HALF):
        raise ValueError("poisson_ratio must lie in [0, 0.5).")

    with isolated_decimal_context(INTERNAL_PREC):
        half_h = h_mm / TWO
        iyy = (
            TWO * b_mm * ts * (half_h * half_h)
            + (TWO * tw * (h_mm**3)) / TWELVE
            + (TWO * b_mm * (ts**3)) / TWELVE
        )
        g_mpa = e_mpa / (TWO * (ONE + nu))
        a_web = TWO * tw * h_mm
        w_bend = (p_n * (l_mm**3)) / (THREE * e_mpa * iyy)
        w_shear = (p_n * l_mm) / (g_mpa * a_web)
        w_tip = w_bend + w_shear
        sigma_root = (p_n * l_mm * half_h) / iyy
        u_energy = HALF * p_n * w_tip
        sigma_cr = kc * PI_DEC * PI_DEC * e_mpa / (TWELVE * (ONE - nu * nu)) * ((ts / b_mm) ** 2)
        blf = sigma_cr / sigma_root
        return WingboxOracleResult(
            iyy_mm4=_q_floor(iyy, Q4),
            shear_area_mm2=_q_floor(a_web, Q4),
            tip_deflection_mm=_q_ceil(w_tip, Q4),
            root_flange_stress_mpa=_q_ceil(sigma_root, Q4),
            strain_energy_nmm=_q_ceil(u_energy, Q4),
            skin_buckling_stress_mpa=_q_floor(sigma_cr, Q4),
            buckling_load_factor=_q_floor(blf, Q4),
        )


@dataclass(frozen=True)
class PlateBucklingOracleResult:
    """Pure-Decimal simply-supported rectangular plate uniaxial buckling oracle."""

    sigma_cr_mpa: Decimal
    critical_load_n: Decimal
    buckling_load_factor: Decimal

    def to_dict(self) -> dict[str, str]:
        return {
            "sigma_cr_mpa": str(self.sigma_cr_mpa),
            "critical_load_n": str(self.critical_load_n),
            "buckling_load_factor": str(self.buckling_load_factor),
        }


def compute_plate_uniaxial_buckling_oracle(
    width_mm: Decimal | int | str,
    thickness_mm: Decimal | int | str,
    youngs_modulus_mpa: Decimal | int | str,
    poisson_ratio: Decimal | int | str,
    applied_comp_load_n: Decimal | int | str,
    buckling_coeff_kc: Decimal | int | str = FOUR,
) -> PlateBucklingOracleResult:
    """Compute pure-Decimal plate buckling allowable & load factor (conservative ROUND_FLOOR)."""
    b_mm = to_decimal(width_mm, "width_mm")
    t_mm = to_decimal(thickness_mm, "thickness_mm")
    e_mpa = to_decimal(youngs_modulus_mpa, "youngs_modulus_mpa")
    nu = to_decimal(poisson_ratio, "poisson_ratio")
    p_n = to_decimal(applied_comp_load_n, "applied_comp_load_n")
    kc = to_decimal(buckling_coeff_kc, "buckling_coeff_kc")

    if any(x <= ZERO for x in (b_mm, t_mm, e_mpa, p_n, kc)):
        raise ValueError("Plate buckling inputs must be strictly positive.")
    if not (ZERO <= nu < HALF):
        raise ValueError("poisson_ratio must lie in [0, 0.5).")

    with isolated_decimal_context(INTERNAL_PREC):
        sigma_cr = kc * PI_DEC * PI_DEC * e_mpa / (TWELVE * (ONE - nu * nu)) * ((t_mm / b_mm) ** 2)
        n_cr = sigma_cr * b_mm * t_mm
        blf = n_cr / p_n
        return PlateBucklingOracleResult(
            sigma_cr_mpa=_q_floor(sigma_cr, Q4),
            critical_load_n=_q_floor(n_cr, Q4),
            buckling_load_factor=_q_floor(blf, Q4),
        )


@dataclass(frozen=True)
class ModalWaveSpeedOracleResult:
    """Pure-Decimal Euler-Bernoulli cantilever first mode frequency & acoustic wave speed."""

    rho_eff_t_per_mm3: Decimal
    wave_speed_m_s: Decimal
    first_mode_freq_hz: Decimal

    def to_dict(self) -> dict[str, str]:
        return {
            "rho_eff_t_per_mm3": str(self.rho_eff_t_per_mm3),
            "wave_speed_m_s": str(self.wave_speed_m_s),
            "first_mode_freq_hz": str(self.first_mode_freq_hz),
        }


def compute_cantilever_modal_oracle(
    length_mm: Decimal | int | str,
    thickness_mm: Decimal | int | str,
    youngs_modulus_mpa: Decimal | int | str,
    rho_mat1: Decimal | int | str,
    wtmass: Decimal | int | str,
    unit_system: str = "MM-T-N-MPA",
) -> ModalWaveSpeedOracleResult:
    """Compute effective mass density, wave speed ``c_L`` (m/s), and first bending mode ``f_1``.

    Supports both SI-mm (``MM-T-N-MPA`` or ``MM-N-MPA-WEIGHT``) and US customary (``IN-LBF-PSI``),
    converting into consistent ``t/mm^3`` and ``m/s`` for universal acoustic wave-speed auditing.
    """
    l_val = to_decimal(length_mm, "length_mm")
    t_val = to_decimal(thickness_mm, "thickness_mm")
    e_val = to_decimal(youngs_modulus_mpa, "youngs_modulus_mpa")
    rho_raw = to_decimal(rho_mat1, "rho_mat1")
    wm = to_decimal(wtmass, "wtmass")

    if any(x <= ZERO for x in (l_val, t_val, e_val, rho_raw, wm)):
        raise ValueError("Modal oracle parameters (L, t, E, rho, WTMASS) must be > 0.")

    with isolated_decimal_context(INTERNAL_PREC):
        u_norm = unit_system.strip().upper()
        if u_norm == "IN-LBF-PSI":
            # Convert input inches / psi / lbf/in^3 to consistent SI-mm (t/mm^3) using NIST exacts
            inch_to_mm = Decimal("25.4")
            lbf_to_n = Decimal("4.4482216152605")
            psi_to_mpa = lbf_to_n / (inch_to_mm * inch_to_mm)
            l_si = l_val * inch_to_mm
            t_si = t_val * inch_to_mm
            e_si = e_val * psi_to_mpa
            # (lbf/in^3 * s^2/in) -> lbf*s^2/in^4 -> N*s^2/mm^4 = t/mm^3
            rho_eff = rho_raw * wm * (lbf_to_n / (inch_to_mm**4))
        else:
            l_si = l_val
            t_si = t_val
            e_si = e_val
            rho_eff = rho_raw * wm

        # c_L in mm/s = sqrt(E_MPa / rho_eff_t_per_mm3); divide by 1000 for m/s
        c_l_mm_s = (e_si / rho_eff).sqrt()
        c_l_m_s = c_l_mm_s / Decimal("1000")
        # For rectangular strip of unit width: I/A = t^2 / 12
        f1_hz = (CANTILEVER_BETA1_SQ / (TWO * PI_DEC * l_si * l_si)) * (
            (e_si * t_si * t_si) / (TWELVE * rho_eff)
        ).sqrt()
        return ModalWaveSpeedOracleResult(
            rho_eff_t_per_mm3=rho_eff.quantize(Decimal("1E-15"), rounding=ROUND_CEILING),
            wave_speed_m_s=_q_floor(c_l_m_s, Q4),
            first_mode_freq_hz=_q_floor(f1_hz, Q4),
        )


# =============================================================================
# 3. Pure-Decimal Richardson Extrapolation & Grid Convergence Index (GCI)
# =============================================================================


@dataclass(frozen=True)
class RichardsonGciResult:
    """ASME V&V 20-2009 / Celik (2008) pure-Decimal Richardson Extrapolation & GCI result."""

    h_fine: Decimal
    h_medium: Decimal
    h_coarse: Decimal
    r21: Decimal
    r32: Decimal
    eps21: Decimal
    eps32: Decimal
    convergence_regime: str
    apparent_order_p: Decimal
    extrapolated_value: Decimal
    approx_rel_error_ea: Decimal
    extrapolated_rel_error_eext: Decimal
    gci_fine: Decimal
    safety_factor_fs: Decimal
    fixed_point_iterations: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "h_fine": str(self.h_fine),
            "h_medium": str(self.h_medium),
            "h_coarse": str(self.h_coarse),
            "r21": str(self.r21),
            "r32": str(self.r32),
            "eps21": str(self.eps21),
            "eps32": str(self.eps32),
            "convergence_regime": self.convergence_regime,
            "apparent_order_p": str(self.apparent_order_p),
            "extrapolated_value": str(self.extrapolated_value),
            "approx_rel_error_ea": str(self.approx_rel_error_ea),
            "extrapolated_rel_error_eext": str(self.extrapolated_rel_error_eext),
            "gci_fine": str(self.gci_fine),
            "safety_factor_fs": str(self.safety_factor_fs),
            "fixed_point_iterations": self.fixed_point_iterations,
        }


def compute_richardson_gci_triplet_decimal(
    h_fine: Decimal | int | str,
    h_medium: Decimal | int | str,
    h_coarse: Decimal | int | str,
    f_fine: Decimal | int | str,
    f_medium: Decimal | int | str,
    f_coarse: Decimal | int | str,
    safety_factor: Decimal | int | str = RICHARDSON_SAFETY_FACTOR_3GRID,
) -> RichardsonGciResult:
    """Compute exact pure-Decimal Richardson Extrapolation and GCI over a 3-grid triplet.

    Supports both uniform (``r21 == r32``) and non-uniform (``r21 != r32``) refinement ratios via
    Celik et al. (2008) ASME V&V 20-2009 implicit fixed-point iteration in 46-digit Decimal.
    Conservative rounding:
      - ``approx_rel_error_ea``, ``extrapolated_rel_error_eext``, ``gci_fine`` -> ``ROUND_CEILING``.
      - ``apparent_order_p`` -> ``ROUND_FLOOR`` (conservative lower order bound).
    """
    h1 = to_decimal(h_fine, "h_fine")
    h2 = to_decimal(h_medium, "h_medium")
    h3 = to_decimal(h_coarse, "h_coarse")
    f1 = to_decimal(f_fine, "f_fine")
    f2 = to_decimal(f_medium, "f_medium")
    f3 = to_decimal(f_coarse, "f_coarse")
    fs = to_decimal(safety_factor, "safety_factor")

    if h1 <= ZERO or h2 <= h1 or h3 <= h2:
        raise ValueError("Grid spacings must satisfy 0 < h_fine < h_medium < h_coarse.")
    if fs < ONE:
        raise ValueError("GCI safety_factor must be >= 1.0.")

    with isolated_decimal_context(INTERNAL_PREC):
        r21 = h2 / h1
        r32 = h3 / h2
        eps32 = f3 - f2
        eps21 = f2 - f1
        denom_f1 = max(abs(f1), Decimal("1E-12"))
        ea = abs(f1 - f2) / denom_f1

        # Degenerate zero-change / stagnant mesh check
        if abs(eps21) <= Decimal("1E-15") or abs(eps32) <= Decimal("1E-15"):
            return RichardsonGciResult(
                h_fine=_q_ceil(h1, Q6),
                h_medium=_q_ceil(h2, Q6),
                h_coarse=_q_ceil(h3, Q6),
                r21=_q_floor(r21, Q6),
                r32=_q_floor(r32, Q6),
                eps21=eps21.quantize(Q6, rounding=ROUND_CEILING),
                eps32=eps32.quantize(Q6, rounding=ROUND_CEILING),
                convergence_regime="ZERO_CHANGE_STAGNANT",
                apparent_order_p=Decimal("0.0000"),
                extrapolated_value=f1.quantize(Q4, rounding=ROUND_CEILING),
                approx_rel_error_ea=_q_ceil(ea, Q6),
                extrapolated_rel_error_eext=Decimal("0.000000"),
                gci_fine=_q_ceil(RICHARDSON_SAFETY_FACTOR_CONSERVATIVE * ea, Q6),
                safety_factor_fs=RICHARDSON_SAFETY_FACTOR_CONSERVATIVE,
                fixed_point_iterations=0,
            )

        ratio_eps = eps32 / eps21
        sign_s = ONE if ratio_eps > ZERO else -ONE

        # Divergence check: |eps21| >= |eps32| implies grid refinement is not reducing error
        if abs(eps21) >= abs(eps32):
            return RichardsonGciResult(
                h_fine=_q_ceil(h1, Q6),
                h_medium=_q_ceil(h2, Q6),
                h_coarse=_q_ceil(h3, Q6),
                r21=_q_floor(r21, Q6),
                r32=_q_floor(r32, Q6),
                eps21=eps21.quantize(Q6, rounding=ROUND_CEILING),
                eps32=eps32.quantize(Q6, rounding=ROUND_CEILING),
                convergence_regime="DIVERGENT",
                apparent_order_p=Decimal("0.0000"),
                extrapolated_value=f1.quantize(Q4, rounding=ROUND_CEILING),
                approx_rel_error_ea=_q_ceil(ea, Q6),
                extrapolated_rel_error_eext=_q_ceil(ea, Q6),
                gci_fine=_q_ceil(RICHARDSON_SAFETY_FACTOR_CONSERVATIVE * ea, Q6),
                safety_factor_fs=RICHARDSON_SAFETY_FACTOR_CONSERVATIVE,
                fixed_point_iterations=0,
            )

        regime = "MONOTONIC_CONVERGENT" if sign_s > ZERO else "OSCILLATORY_CONVERGENT"
        ln_r21 = r21.ln()
        ln_abs_ratio = abs(ratio_eps).ln()

        # Solve p = (1/ln(r21)) * | ln(|eps32/eps21|) + ln((r21^p - s) / (r32^p - s)) |
        p_curr = abs(ln_abs_ratio) / ln_r21
        iters = 0
        if abs(r21 - r32) > Decimal("1E-12"):
            for it in range(1, 81):
                iters = it
                num = _dec_pow(r21, p_curr) - sign_s
                den = _dec_pow(r32, p_curr) - sign_s
                if num <= ZERO or den <= ZERO:
                    break
                q_p = (num / den).ln()
                p_next = abs(ln_abs_ratio + q_p) / ln_r21
                # Damped update for guaranteed global stability
                p_damped = HALF * p_curr + HALF * p_next
                if abs(p_damped - p_curr) <= Decimal("1E-18"):
                    p_curr = p_damped
                    break
                p_curr = p_damped

        r21_p = _dec_pow(r21, p_curr)
        if r21_p <= ONE:
            r21_p = ONE + Decimal("1E-12")
        f_ext = (r21_p * f1 - f2) / (r21_p - ONE)
        e_ext = abs(f_ext - f1) / max(abs(f_ext), Decimal("1E-12"))

        # Use conservative Fs=3.00 for oscillatory regimes; Fs=1.25 for monotonic 3-grid convergence
        eff_fs = (
            fs
            if regime == "MONOTONIC_CONVERGENT"
            else max(fs, RICHARDSON_SAFETY_FACTOR_CONSERVATIVE)
        )
        gci = (eff_fs * ea) / (r21_p - ONE)

        return RichardsonGciResult(
            h_fine=_q_ceil(h1, Q6),
            h_medium=_q_ceil(h2, Q6),
            h_coarse=_q_ceil(h3, Q6),
            r21=_q_floor(r21, Q6),
            r32=_q_floor(r32, Q6),
            eps21=eps21.quantize(Q6, rounding=ROUND_CEILING),
            eps32=eps32.quantize(Q6, rounding=ROUND_CEILING),
            convergence_regime=regime,
            apparent_order_p=_q_floor(p_curr, Q4),
            extrapolated_value=f_ext.quantize(Q4, rounding=ROUND_CEILING),
            approx_rel_error_ea=_q_ceil(ea, Q6),
            extrapolated_rel_error_eext=_q_ceil(e_ext, Q6),
            gci_fine=_q_ceil(gci, Q6),
            safety_factor_fs=eff_fs.quantize(Decimal("0.01"), rounding=ROUND_CEILING),
            fixed_point_iterations=iters,
        )


@dataclass(frozen=True)
class FourMeshConvergenceResult:
    """Full 4-level (coarse/medium/fine/extra_fine) convergence & asymptotic range report."""

    triplet_coarse_med_fine: RichardsonGciResult
    triplet_med_fine_extrafine: RichardsonGciResult
    asymptotic_ratio: Decimal
    in_asymptotic_range: bool
    max_node_count_observed: int
    node_budget_ok: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "triplet_coarse_med_fine": self.triplet_coarse_med_fine.to_dict(),
            "triplet_med_fine_extrafine": self.triplet_med_fine_extrafine.to_dict(),
            "asymptotic_ratio": str(self.asymptotic_ratio),
            "in_asymptotic_range": self.in_asymptotic_range,
            "max_node_count_observed": self.max_node_count_observed,
            "node_budget_ok": self.node_budget_ok,
        }


def evaluate_four_mesh_convergence_ladder(
    h_levels_coarse_to_extrafine: Sequence[Decimal | int | str],
    f_levels_coarse_to_extrafine: Sequence[Decimal | int | str],
    node_counts: Sequence[int],
    max_nodes: int = MAX_MINI_DECK_NODES,
) -> FourMeshConvergenceResult:
    """Evaluate a 4-level mesh ladder ``[coarse, medium, fine, extra_fine]`` with GCI & R_asymp."""
    if len(h_levels_coarse_to_extrafine) != 4 or len(f_levels_coarse_to_extrafine) != 4:
        raise ValueError(
            "Four-mesh ladder requires exactly 4 levels (coarse/medium/fine/extra_fine)."
        )
    if len(node_counts) != 4:
        raise ValueError("node_counts must contain exactly 4 integer node counts.")

    h4, h3, h2, h1 = (to_decimal(x, "h_level") for x in h_levels_coarse_to_extrafine)
    f4, f3, f2, f1 = (to_decimal(x, "f_level") for x in f_levels_coarse_to_extrafine)

    trip_32 = compute_richardson_gci_triplet_decimal(
        h_fine=h2, h_medium=h3, h_coarse=h4, f_fine=f2, f_medium=f3, f_coarse=f4
    )
    trip_21 = compute_richardson_gci_triplet_decimal(
        h_fine=h1, h_medium=h2, h_coarse=h3, f_fine=f1, f_medium=f2, f_coarse=f3
    )

    with isolated_decimal_context(INTERNAL_PREC):
        if (
            trip_21.convergence_regime == "MONOTONIC_CONVERGENT"
            and trip_32.convergence_regime == "MONOTONIC_CONVERGENT"
            and trip_21.gci_fine > ZERO
            and trip_21.apparent_order_p > ZERO
        ):
            r21_exact = h2 / h1
            r21_p = _dec_pow(r21_exact, trip_21.apparent_order_p)
            r_asymp = (trip_32.gci_fine / (r21_p * trip_21.gci_fine)).quantize(
                Q4, rounding=ROUND_CEILING
            )
            in_asymp = ASYMPTOTIC_RANGE_MIN <= r_asymp <= ASYMPTOTIC_RANGE_MAX
        else:
            r_asymp = Decimal("0.0000")
            in_asymp = False

    max_nc = max(node_counts)
    return FourMeshConvergenceResult(
        triplet_coarse_med_fine=trip_32,
        triplet_med_fine_extrafine=trip_21,
        asymptotic_ratio=r_asymp,
        in_asymptotic_range=in_asymp,
        max_node_count_observed=max_nc,
        node_budget_ok=(max_nc <= max_nodes),
    )


# =============================================================================
# 4. Real Dual-Solver Mini-Deck Builders (MYSTRAN .bdf & CalculiX .inp, <= 500 Nodes)
# =============================================================================


@dataclass(frozen=True)
class DualSolverMiniDeck:
    """Paired MYSTRAN (MIT) ``.bdf`` and CalculiX (GPL-2.0-only external CLI) ``.inp`` mini-deck."""

    deck_id: str
    geometry_type: str
    mesh_level: str
    sol_type: str
    ccx_element_type: str
    load_distribution: str
    mystran_node_count: int
    calculix_node_count: int
    element_count: int
    characteristic_h_mm: Decimal
    bdf_text: str
    inp_text: str
    bdf_sha256: str
    inp_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "deck_id": self.deck_id,
            "geometry_type": self.geometry_type,
            "mesh_level": self.mesh_level,
            "sol_type": self.sol_type,
            "ccx_element_type": self.ccx_element_type,
            "load_distribution": self.load_distribution,
            "mystran_node_count": self.mystran_node_count,
            "calculix_node_count": self.calculix_node_count,
            "element_count": self.element_count,
            "characteristic_h_mm": str(self.characteristic_h_mm),
            "bdf_text": self.bdf_text,
            "inp_text": self.inp_text,
            "bdf_sha256": self.bdf_sha256,
            "inp_sha256": self.inp_sha256,
        }


def _fmt_dec(val: Decimal, places: Decimal = Decimal("0.0001"), rounding: str = ROUND_FLOOR) -> str:
    return str(val.quantize(places, rounding=rounding))


def build_plate_dual_solver_mini_deck(
    deck_id: str,
    mesh_level: str,
    nx: int,
    ny: int,
    length_mm: Decimal,
    width_mm: Decimal,
    thickness_mm: Decimal,
    youngs_modulus_mpa: Decimal,
    poisson_ratio: Decimal,
    rho_mat1: Decimal,
    wtmass: Decimal,
    total_load_n: Decimal,
    sol_type: str = "SOL 101",
    ccx_element_type: str = "S8R",
    load_distribution: str = "distributed_tip_edge",
    load_axis: str = "Z",
    include_bailout_neg1: bool = False,
) -> DualSolverMiniDeck:
    """Build real MYSTRAN ``.bdf`` (CQUAD4) and CalculiX ``.inp`` (S8R/S4R) plate mini-decks.

    Enforces ``mystran_node_count <= 500`` and ``calculix_node_count <= 500`` programmatically.
    """
    if nx < 1 or ny < 1:
        raise ValueError("Plate mesh divisions nx, ny must be >= 1.")
    cquad_nodes = (nx + 1) * (ny + 1)
    ccx_type_norm = ccx_element_type.strip().upper()
    ccx_nodes = 3 * nx * ny + 2 * (nx + ny) + 1 if ccx_type_norm == "S8R" else cquad_nodes
    if cquad_nodes > MAX_MINI_DECK_NODES or ccx_nodes > MAX_MINI_DECK_NODES:
        raise ValueError(
            f"Mini-deck node cap exceeded: MYSTRAN={cquad_nodes}, CalculiX={ccx_nodes} "
            f"(limit={MAX_MINI_DECK_NODES})."
        )

    n_elem = nx * ny
    with isolated_decimal_context(INTERNAL_PREC):
        dx = length_mm / Decimal(nx)
        dy = width_mm / Decimal(ny)
        h_char = ((length_mm * width_mm) / Decimal(n_elem)).sqrt()

    # --- Build MYSTRAN .bdf ---
    bdf_lines: list[str] = [
        f"$ {MANDATORY_COMPLIANCE_NOTICE}",
        f"$ PROVENANCE: {PROVENANCE_TAG_ASSUMPTION} | DECK_ID: {deck_id} | LEVEL: {mesh_level}",
        "$ SOLVER_TARGET: MYSTRAN (MIT, external_cli_only, gpl_runtime_linked=False)",
        sol_type,
        "CEND",
        f"TITLE = SWARM19 SYNTHETIC PLATE {deck_id} {mesh_level}",
        "SPC = 1",
    ]
    if sol_type == "SOL 101":
        bdf_lines.extend(["LOAD = 10", "DISP = ALL", "SPCFORCES = ALL", "OLOAD = ALL", "ESE = ALL"])
    elif sol_type == "SOL 103":
        bdf_lines.extend(["METHOD = 100", "DISP = ALL"])
    elif sol_type == "SOL 105":
        bdf_lines.extend(
            [
                "SUBCASE 1",
                "  LOAD = 10",
                "SUBCASE 2",
                "  METHOD = 100",
                "  STATSUB = 1",
            ]
        )
    bdf_lines.append("BEGIN BULK")
    bdf_lines.append(f"PARAM,WTMASS,{wtmass}")
    if include_bailout_neg1:
        bdf_lines.append("PARAM,BAILOUT,-1")
    bdf_lines.append(
        f"MAT1,1,{_fmt_dec(youngs_modulus_mpa, Decimal('0.01'))},,"
        f"{_fmt_dec(poisson_ratio, Decimal('0.0001'))},{rho_mat1}"
    )
    bdf_lines.append(f"PSHELL,10,1,{_fmt_dec(thickness_mm, Decimal('0.001'))},1,,1")

    # Emit GRID cards (row-major: id = j*(nx+1) + i + 1)
    root_nids: list[int] = []
    tip_nids: list[int] = []
    for j in range(ny + 1):
        y_val = Decimal(j) * dy
        for i in range(nx + 1):
            nid = j * (nx + 1) + i + 1
            x_val = Decimal(i) * dx
            bdf_lines.append(
                f"GRID,{nid},0,{_fmt_dec(x_val, Decimal('0.001'))},"
                f"{_fmt_dec(y_val, Decimal('0.001'))},0.000"
            )
            if i == 0:
                root_nids.append(nid)
            if i == nx:
                tip_nids.append(nid)

    # Emit CQUAD4 cards
    eid = 1
    for j in range(ny):
        for i in range(nx):
            n1 = j * (nx + 1) + i + 1
            n2 = n1 + 1
            n3 = n2 + (nx + 1)
            n4 = n1 + (nx + 1)
            bdf_lines.append(f"CQUAD4,{eid},10,{n1},{n2},{n3},{n4}")
            eid += 1

    # Emit SPC1 boundary conditions
    for nid in root_nids:
        bdf_lines.append(f"SPC1,1,123456,{nid}")

    # Emit FORCE loads (SOL 101 / SOL 105)
    axis_vec = {"X": ("1.0", "0.0", "0.0"), "Y": ("0.0", "1.0", "0.0"), "Z": ("0.0", "0.0", "1.0")}[
        load_axis.upper()
    ]
    if sol_type in ("SOL 101", "SOL 105"):
        if load_distribution == "single_node_tip_point_load":
            mid_tip = tip_nids[len(tip_nids) // 2]
            f_mid_str = _fmt_dec(total_load_n, Decimal("0.01"), rounding=ROUND_CEILING)
            bdf_lines.append(
                f"FORCE,10,{mid_tip},0,{f_mid_str},{axis_vec[0]},{axis_vec[1]},{axis_vec[2]}"
            )
        else:
            # Trapezoidal consistent edge weights (corners=0.5, interiors=1.0)
            weights = [
                HALF if (idx == 0 or idx == len(tip_nids) - 1) else ONE
                for idx in range(len(tip_nids))
            ]
            w_sum = sum(weights, ZERO)
            for nid, w_i in zip(tip_nids, weights, strict=True):
                with isolated_decimal_context(INTERNAL_PREC):
                    f_i = total_load_n * (w_i / w_sum)
                bdf_lines.append(
                    f"FORCE,10,{nid},0,{_fmt_dec(f_i, Decimal('0.001'), rounding=ROUND_CEILING)},"
                    f"{axis_vec[0]},{axis_vec[1]},{axis_vec[2]}"
                )
    if sol_type in ("SOL 103", "SOL 105"):
        bdf_lines.append("EIGRL,100,,,5")
    bdf_lines.append("ENDDATA")
    bdf_text = "\n".join(bdf_lines) + "\n"

    # --- Build CalculiX .inp (GPL-2.0-only external CLI input deck) ---
    inp_lines: list[str] = [
        "**",
        f"** {MANDATORY_COMPLIANCE_NOTICE}",
        f"** PROVENANCE: {PROVENANCE_TAG_ASSUMPTION} | DECK_ID: {deck_id} | LEVEL: {mesh_level}",
        "** SOLVER_TARGET: CalculiX (GPL-2.0-only, external_cli_only, gpl_runtime_linked=False)",
        "*HEADING",
        f"SWARM19 SYNTHETIC PLATE {deck_id} {mesh_level} ({ccx_type_norm})",
        "*NODE, NSET=NALL",
    ]
    ccx_root_nids: list[int] = []
    ccx_tip_nids: list[int] = []
    ccx_node_coords: dict[tuple[int, int], int] = {}
    if ccx_type_norm == "S8R":
        # 2*nx x 2*ny grid skipping element centers (odd, odd)
        next_nid = 1
        for jj in range(2 * ny + 1):
            for ii in range(2 * nx + 1):
                if (ii % 2 == 1) and (jj % 2 == 1):
                    continue
                x_val = (Decimal(ii) * dx) / TWO
                y_val = (Decimal(jj) * dy) / TWO
                ccx_node_coords[(ii, jj)] = next_nid
                inp_lines.append(
                    f"{next_nid}, {_fmt_dec(x_val, Decimal('0.001'))}, "
                    f"{_fmt_dec(y_val, Decimal('0.001'))}, 0.000"
                )
                if ii == 0:
                    ccx_root_nids.append(next_nid)
                if ii == 2 * nx:
                    ccx_tip_nids.append(next_nid)
                next_nid += 1
        inp_lines.append("*ELEMENT, TYPE=S8R, ELSET=EALL")
        eid = 1
        for j in range(ny):
            for i in range(nx):
                i0, j0 = 2 * i, 2 * j
                n1 = ccx_node_coords[(i0, j0)]
                n2 = ccx_node_coords[(i0 + 2, j0)]
                n3 = ccx_node_coords[(i0 + 2, j0 + 2)]
                n4 = ccx_node_coords[(i0, j0 + 2)]
                n5 = ccx_node_coords[(i0 + 1, j0)]
                n6 = ccx_node_coords[(i0 + 2, j0 + 1)]
                n7 = ccx_node_coords[(i0 + 1, j0 + 2)]
                n8 = ccx_node_coords[(i0, j0 + 1)]
                inp_lines.append(f"{eid}, {n1}, {n2}, {n3}, {n4}, {n5}, {n6}, {n7}, {n8}")
                eid += 1
    else:
        for j in range(ny + 1):
            y_val = Decimal(j) * dy
            for i in range(nx + 1):
                nid = j * (nx + 1) + i + 1
                x_val = Decimal(i) * dx
                inp_lines.append(
                    f"{nid}, {_fmt_dec(x_val, Decimal('0.001'))}, "
                    f"{_fmt_dec(y_val, Decimal('0.001'))}, 0.000"
                )
                if i == 0:
                    ccx_root_nids.append(nid)
                if i == nx:
                    ccx_tip_nids.append(nid)
        inp_lines.append(f"*ELEMENT, TYPE={ccx_type_norm}, ELSET=EALL")
        eid = 1
        for j in range(ny):
            for i in range(nx):
                n1 = j * (nx + 1) + i + 1
                n2 = n1 + 1
                n3 = n2 + (nx + 1)
                n4 = n1 + (nx + 1)
                inp_lines.append(f"{eid}, {n1}, {n2}, {n3}, {n4}")
                eid += 1

    with isolated_decimal_context(INTERNAL_PREC):
        rho_eff = rho_mat1 * wtmass
    inp_lines.extend(
        [
            "*MATERIAL, NAME=MAT_AL",
            "*ELASTIC",
            f"{_fmt_dec(youngs_modulus_mpa, Decimal('0.01'))}, "
            f"{_fmt_dec(poisson_ratio, Decimal('0.0001'))}",
            "*DENSITY",
            f"{rho_eff.quantize(Decimal('1E-12'), rounding=ROUND_CEILING)}",
            "*SHELL SECTION, ELSET=EALL, MATERIAL=MAT_AL",
            f"{_fmt_dec(thickness_mm, Decimal('0.001'))}",
            "*NSET, NSET=ROOT",
            ", ".join(str(n) for n in ccx_root_nids),
            "*BOUNDARY",
            "ROOT, 1, 6, 0.0",
            "*STEP",
        ]
    )
    dof_idx = {"X": 1, "Y": 2, "Z": 3}[load_axis.upper()]
    if sol_type == "SOL 101":
        inp_lines.append("*STATIC")
    elif sol_type == "SOL 103":
        inp_lines.extend(["*FREQUENCY", "5"])
    elif sol_type == "SOL 105":
        inp_lines.extend(["*BUCKLE", "5"])

    if sol_type in ("SOL 101", "SOL 105"):
        inp_lines.append("*CLOAD")
        if load_distribution == "single_node_tip_point_load":
            mid_tip = ccx_tip_nids[len(ccx_tip_nids) // 2]
            inp_lines.append(
                f"{mid_tip}, {dof_idx}, "
                f"{_fmt_dec(total_load_n, Decimal('0.01'), rounding=ROUND_CEILING)}"
            )
        else:
            with isolated_decimal_context(INTERNAL_PREC):
                f_each = total_load_n / Decimal(len(ccx_tip_nids))
            for nid in ccx_tip_nids:
                inp_lines.append(
                    f"{nid}, {dof_idx}, "
                    f"{_fmt_dec(f_each, Decimal('0.001'), rounding=ROUND_CEILING)}"
                )
    inp_lines.extend(
        [
            "*NODE PRINT, NSET=NALL",
            "U, RF",
            "*EL PRINT, ELSET=EALL",
            "S, ENER",
            "*END STEP",
        ]
    )
    inp_text = "\n".join(inp_lines) + "\n"

    return DualSolverMiniDeck(
        deck_id=deck_id,
        geometry_type="plate",
        mesh_level=mesh_level,
        sol_type=sol_type,
        ccx_element_type=ccx_type_norm,
        load_distribution=load_distribution,
        mystran_node_count=cquad_nodes,
        calculix_node_count=ccx_nodes,
        element_count=n_elem,
        characteristic_h_mm=_q_ceil(h_char, Q6),
        bdf_text=bdf_text,
        inp_text=inp_text,
        bdf_sha256=_sha256_text(bdf_text),
        inp_sha256=_sha256_text(inp_text),
    )


def build_wingbox_dual_solver_mini_deck(
    deck_id: str,
    mesh_level: str,
    n_span: int,
    n_chord: int,
    n_depth: int,
    span_mm: Decimal,
    chord_mm: Decimal,
    depth_mm: Decimal,
    skin_t_mm: Decimal,
    spar_t_mm: Decimal,
    youngs_modulus_mpa: Decimal,
    poisson_ratio: Decimal,
    rho_mat1: Decimal,
    wtmass: Decimal,
    tip_load_n: Decimal,
    sol_type: str = "SOL 101",
    ccx_element_type: str = "S8R",
    load_distribution: str = "distributed_tip_rib",
) -> DualSolverMiniDeck:
    """Build real 3D single-cell cantilevered wingbox MYSTRAN ``.bdf`` & CalculiX ``.inp``.

    Strictly verifies ``mystran_node_count <= 500`` and ``calculix_node_count <= 500``.
    """
    if n_span < 1 or n_chord < 1 or n_depth < 1:
        raise ValueError("Wingbox divisions n_span, n_chord, n_depth must be >= 1.")
    perim_segs = 2 * (n_chord + n_depth)
    cquad_nodes = perim_segs * (n_span + 1)
    n_elem = perim_segs * n_span
    ccx_type_norm = ccx_element_type.strip().upper()
    # S8R adds one mid-edge node per circumferential segment on each station + one per span edge
    ccx_nodes = (
        cquad_nodes + perim_segs * (n_span + 1) + perim_segs * n_span
        if ccx_type_norm == "S8R"
        else cquad_nodes
    )
    if cquad_nodes > MAX_MINI_DECK_NODES or ccx_nodes > MAX_MINI_DECK_NODES:
        raise ValueError(
            f"Wingbox mini-deck exceeds {MAX_MINI_DECK_NODES}-node budget: "
            f"MYSTRAN={cquad_nodes}, CalculiX={ccx_nodes}."
        )

    # Perimeter coordinates (y, z) around rectangular box counter-clockwise
    perim_pts: list[tuple[Decimal, Decimal]] = []
    with isolated_decimal_context(INTERNAL_PREC):
        dy = chord_mm / Decimal(n_chord)
        dz = depth_mm / Decimal(n_depth)
        dx = span_mm / Decimal(n_span)
        surf_area = TWO * (chord_mm + depth_mm) * span_mm
        h_char = (surf_area / Decimal(n_elem)).sqrt()
        # Bottom skin (z=0, y: 0 -> chord)
        for ic in range(n_chord):
            perim_pts.append((Decimal(ic) * dy, ZERO))
        # Rear spar (y=chord, z: 0 -> depth)
        for idp in range(n_depth):
            perim_pts.append((chord_mm, Decimal(idp) * dz))
        # Top skin (z=depth, y: chord -> 0)
        for ic in range(n_chord):
            perim_pts.append((chord_mm - Decimal(ic) * dy, depth_mm))
        # Front spar (y=0, z: depth -> 0)
        for idp in range(n_depth):
            perim_pts.append((ZERO, depth_mm - Decimal(idp) * dz))

    # --- Build MYSTRAN .bdf ---
    bdf_lines: list[str] = [
        f"$ {MANDATORY_COMPLIANCE_NOTICE}",
        f"$ PROVENANCE: {PROVENANCE_TAG_ASSUMPTION} | DECK_ID: {deck_id} | LEVEL: {mesh_level}",
        "$ SOLVER_TARGET: MYSTRAN (MIT, external_cli_only, gpl_runtime_linked=False)",
        sol_type,
        "CEND",
        f"TITLE = SWARM19 SYNTHETIC WINGBOX {deck_id} {mesh_level}",
        "SPC = 1",
    ]
    if sol_type == "SOL 101":
        bdf_lines.extend(["LOAD = 10", "DISP = ALL", "SPCFORCES = ALL", "OLOAD = ALL", "ESE = ALL"])
    elif sol_type == "SOL 105":
        bdf_lines.extend(
            ["SUBCASE 1", "  LOAD = 10", "SUBCASE 2", "  METHOD = 100", "  STATSUB = 1"]
        )
    else:
        bdf_lines.extend(["METHOD = 100", "DISP = ALL"])

    bdf_lines.extend(
        [
            "BEGIN BULK",
            f"PARAM,WTMASS,{wtmass}",
            f"MAT1,1,{_fmt_dec(youngs_modulus_mpa, Decimal('0.01'))},,"
            f"{_fmt_dec(poisson_ratio, Decimal('0.0001'))},{rho_mat1}",
            f"PSHELL,10,1,{_fmt_dec(skin_t_mm, Decimal('0.001'))},1,,1",
            f"PSHELL,20,1,{_fmt_dec(spar_t_mm, Decimal('0.001'))},1,,1",
        ]
    )

    root_nids: list[int] = []
    tip_nids: list[int] = []
    for ix in range(n_span + 1):
        x_val = Decimal(ix) * dx
        for ip, (yv, zv) in enumerate(perim_pts):
            nid = ix * perim_segs + ip + 1
            bdf_lines.append(
                f"GRID,{nid},0,{_fmt_dec(x_val, Decimal('0.001'))},"
                f"{_fmt_dec(yv, Decimal('0.001'))},{_fmt_dec(zv, Decimal('0.001'))}"
            )
            if ix == 0:
                root_nids.append(nid)
            if ix == n_span:
                tip_nids.append(nid)

    eid = 1
    for ix in range(n_span):
        for ip in range(perim_segs):
            ip_next = (ip + 1) % perim_segs
            n1 = ix * perim_segs + ip + 1
            n2 = (ix + 1) * perim_segs + ip + 1
            n3 = (ix + 1) * perim_segs + ip_next + 1
            n4 = ix * perim_segs + ip_next + 1
            is_skin = (ip < n_chord) or (n_chord + n_depth <= ip < 2 * n_chord + n_depth)
            pid = 10 if is_skin else 20
            bdf_lines.append(f"CQUAD4,{eid},{pid},{n1},{n2},{n3},{n4}")
            eid += 1

    for nid in root_nids:
        bdf_lines.append(f"SPC1,1,123456,{nid}")

    if sol_type in ("SOL 101", "SOL 105"):
        if load_distribution == "single_node_tip_point_load":
            bdf_lines.append(
                f"FORCE,10,{tip_nids[0]},0,"
                f"{_fmt_dec(tip_load_n, Decimal('0.01'), rounding=ROUND_CEILING)},0.0,0.0,1.0"
            )
        else:
            with isolated_decimal_context(INTERNAL_PREC):
                f_each = tip_load_n / Decimal(len(tip_nids))
            for nid in tip_nids:
                bdf_lines.append(
                    f"FORCE,10,{nid},0,"
                    f"{_fmt_dec(f_each, Decimal('0.001'), rounding=ROUND_CEILING)},0.0,0.0,1.0"
                )
    if sol_type in ("SOL 103", "SOL 105"):
        bdf_lines.append("EIGRL,100,,,5")
    bdf_lines.append("ENDDATA")
    bdf_text = "\n".join(bdf_lines) + "\n"

    # --- Build CalculiX .inp ---
    inp_lines: list[str] = [
        "**",
        f"** {MANDATORY_COMPLIANCE_NOTICE}",
        f"** PROVENANCE: {PROVENANCE_TAG_ASSUMPTION} | DECK_ID: {deck_id} | LEVEL: {mesh_level}",
        "** SOLVER_TARGET: CalculiX (GPL-2.0-only, external_cli_only, gpl_runtime_linked=False)",
        "*HEADING",
        f"SWARM19 SYNTHETIC WINGBOX {deck_id} {mesh_level} ({ccx_type_norm})",
        "*NODE, NSET=NALL",
    ]
    ccx_root_nids: list[int] = []
    ccx_tip_nids: list[int] = []
    if ccx_type_norm == "S8R":
        corner_map: dict[tuple[int, int], int] = {}
        circ_mid_map: dict[tuple[int, int], int] = {}
        span_mid_map: dict[tuple[int, int], int] = {}
        next_nid = 1
        for ix in range(n_span + 1):
            x_val = Decimal(ix) * dx
            for ip, (yv, zv) in enumerate(perim_pts):
                corner_map[(ix, ip)] = next_nid
                inp_lines.append(
                    f"{next_nid}, {_fmt_dec(x_val, Decimal('0.001'))}, "
                    f"{_fmt_dec(yv, Decimal('0.001'))}, {_fmt_dec(zv, Decimal('0.001'))}"
                )
                if ix == 0:
                    ccx_root_nids.append(next_nid)
                if ix == n_span:
                    ccx_tip_nids.append(next_nid)
                next_nid += 1
            for ip in range(perim_segs):
                ip_next = (ip + 1) % perim_segs
                ym = (perim_pts[ip][0] + perim_pts[ip_next][0]) / TWO
                zm = (perim_pts[ip][1] + perim_pts[ip_next][1]) / TWO
                circ_mid_map[(ix, ip)] = next_nid
                inp_lines.append(
                    f"{next_nid}, {_fmt_dec(x_val, Decimal('0.001'))}, "
                    f"{_fmt_dec(ym, Decimal('0.001'))}, {_fmt_dec(zm, Decimal('0.001'))}"
                )
                if ix == 0:
                    ccx_root_nids.append(next_nid)
                if ix == n_span:
                    ccx_tip_nids.append(next_nid)
                next_nid += 1
        for ix in range(n_span):
            xm = (Decimal(ix) + HALF) * dx
            for ip, (yv, zv) in enumerate(perim_pts):
                span_mid_map[(ix, ip)] = next_nid
                inp_lines.append(
                    f"{next_nid}, {_fmt_dec(xm, Decimal('0.001'))}, "
                    f"{_fmt_dec(yv, Decimal('0.001'))}, {_fmt_dec(zv, Decimal('0.001'))}"
                )
                next_nid += 1

        inp_lines.append("*ELEMENT, TYPE=S8R, ELSET=ESKIN")
        eid = 1
        spar_rows: list[str] = []
        for ix in range(n_span):
            for ip in range(perim_segs):
                ip_next = (ip + 1) % perim_segs
                n1 = corner_map[(ix, ip)]
                n2 = corner_map[(ix + 1, ip)]
                n3 = corner_map[(ix + 1, ip_next)]
                n4 = corner_map[(ix, ip_next)]
                n5 = span_mid_map[(ix, ip)]
                n6 = circ_mid_map[(ix + 1, ip)]
                n7 = span_mid_map[(ix, ip_next)]
                n8 = circ_mid_map[(ix, ip)]
                row = f"{eid}, {n1}, {n2}, {n3}, {n4}, {n5}, {n6}, {n7}, {n8}"
                is_skin = (ip < n_chord) or (n_chord + n_depth <= ip < 2 * n_chord + n_depth)
                if is_skin:
                    inp_lines.append(row)
                else:
                    spar_rows.append(row)
                eid += 1
        inp_lines.append("*ELEMENT, TYPE=S8R, ELSET=ESPAR")
        inp_lines.extend(spar_rows)
    else:
        for ix in range(n_span + 1):
            x_val = Decimal(ix) * dx
            for ip, (yv, zv) in enumerate(perim_pts):
                nid = ix * perim_segs + ip + 1
                inp_lines.append(
                    f"{nid}, {_fmt_dec(x_val, Decimal('0.001'))}, "
                    f"{_fmt_dec(yv, Decimal('0.001'))}, {_fmt_dec(zv, Decimal('0.001'))}"
                )
                if ix == 0:
                    ccx_root_nids.append(nid)
                if ix == n_span:
                    ccx_tip_nids.append(nid)
        inp_lines.append(f"*ELEMENT, TYPE={ccx_type_norm}, ELSET=ESKIN")
        eid = 1
        spar_rows = []
        for ix in range(n_span):
            for ip in range(perim_segs):
                ip_next = (ip + 1) % perim_segs
                n1 = ix * perim_segs + ip + 1
                n2 = (ix + 1) * perim_segs + ip + 1
                n3 = (ix + 1) * perim_segs + ip_next + 1
                n4 = ix * perim_segs + ip_next + 1
                row = f"{eid}, {n1}, {n2}, {n3}, {n4}"
                is_skin = (ip < n_chord) or (n_chord + n_depth <= ip < 2 * n_chord + n_depth)
                if is_skin:
                    inp_lines.append(row)
                else:
                    spar_rows.append(row)
                eid += 1
        inp_lines.append(f"*ELEMENT, TYPE={ccx_type_norm}, ELSET=ESPAR")
        inp_lines.extend(spar_rows)

    with isolated_decimal_context(INTERNAL_PREC):
        rho_eff = rho_mat1 * wtmass
    inp_lines.extend(
        [
            "*MATERIAL, NAME=MAT_AL",
            "*ELASTIC",
            f"{_fmt_dec(youngs_modulus_mpa, Decimal('0.01'))}, "
            f"{_fmt_dec(poisson_ratio, Decimal('0.0001'))}",
            "*DENSITY",
            f"{rho_eff.quantize(Decimal('1E-12'), rounding=ROUND_CEILING)}",
            "*SHELL SECTION, ELSET=ESKIN, MATERIAL=MAT_AL",
            f"{_fmt_dec(skin_t_mm, Decimal('0.001'))}",
            "*SHELL SECTION, ELSET=ESPAR, MATERIAL=MAT_AL",
            f"{_fmt_dec(spar_t_mm, Decimal('0.001'))}",
            "*NSET, NSET=ROOT",
            ", ".join(str(n) for n in ccx_root_nids),
            "*BOUNDARY",
            "ROOT, 1, 6, 0.0",
            "*STEP",
        ]
    )
    if sol_type == "SOL 101":
        inp_lines.append("*STATIC")
    elif sol_type == "SOL 105":
        inp_lines.extend(["*BUCKLE", "5"])
    else:
        inp_lines.extend(["*FREQUENCY", "5"])

    if sol_type in ("SOL 101", "SOL 105"):
        inp_lines.append("*CLOAD")
        if load_distribution == "single_node_tip_point_load":
            inp_lines.append(
                f"{ccx_tip_nids[0]}, 3, "
                f"{_fmt_dec(tip_load_n, Decimal('0.01'), rounding=ROUND_CEILING)}"
            )
        else:
            with isolated_decimal_context(INTERNAL_PREC):
                f_each = tip_load_n / Decimal(len(ccx_tip_nids))
            for nid in ccx_tip_nids:
                inp_lines.append(
                    f"{nid}, 3, {_fmt_dec(f_each, Decimal('0.001'), rounding=ROUND_CEILING)}"
                )
    inp_lines.extend(
        [
            "*NODE PRINT, NSET=NALL",
            "U, RF",
            "*EL PRINT, ELSET=ESKIN",
            "S, ENER",
            "*END STEP",
        ]
    )
    inp_text = "\n".join(inp_lines) + "\n"

    return DualSolverMiniDeck(
        deck_id=deck_id,
        geometry_type="wingbox",
        mesh_level=mesh_level,
        sol_type=sol_type,
        ccx_element_type=ccx_type_norm,
        load_distribution=load_distribution,
        mystran_node_count=cquad_nodes,
        calculix_node_count=ccx_nodes,
        element_count=n_elem,
        characteristic_h_mm=_q_ceil(h_char, Q6),
        bdf_text=bdf_text,
        inp_text=inp_text,
        bdf_sha256=_sha256_text(bdf_text),
        inp_sha256=_sha256_text(inp_text),
    )


# =============================================================================
# 5. Pure-Decimal Deck & Output Parsers (MYSTRAN .bdf/.f06, CalculiX .inp/.dat)
# =============================================================================

_NUM_PAT = r"[+-]?(?:\d+\.\d*|\.\d+|\d+)(?:[EeDd][+-]?\d+)?"
_CCX_ELEM_TYPE_RE = re.compile(r"^\*ELEMENT\b.*?\bTYPE\s*=\s*([A-Z0-9_]+)", re.IGNORECASE)
_KV_NUM_RE = re.compile(rf"^\s*([A-Z0-9_]+)\s*[=:]\s*({_NUM_PAT})\s*$", re.IGNORECASE)
_KV_VEC_RE = re.compile(r"^\s*([A-Z0-9_]+)\s*[=:]\s*([^\r\n]+)$", re.IGNORECASE)
_FATAL_RE = re.compile(
    r"(?:\*\*\*\s*(?:USER|SYSTEM)\s+FATAL\s+MESSAGE|\bUFM\b|\bSFM\b|\*ERROR\b|\bFATAL\b)",
    re.IGNORECASE,
)
_CRITICAL_UWM_RE = re.compile(
    r"(?:USER\s+WARNING\s+MESSAGE\s+(?:4698|5293|4110|3060|9050)|\bUWM\s*(?:4698|5293|4110|3060|9050)\b|"
    r"SINGULARITY|NEGATIVE\s+TERM\s+ON\s+FACTOR\s+DIAGONAL|MECHANISM\s+DETECTED)",
    re.IGNORECASE,
)
_ANY_UWM_RE = re.compile(r"(?:USER\s+WARNING\s+MESSAGE|\bUWM\b|\*WARNING\b)", re.IGNORECASE)
_UIM_RE = re.compile(r"(?:USER\s+INFORMATION\s+MESSAGE|\bUIM\b)", re.IGNORECASE)
_DIAG_SUPPRESS_RE = re.compile(r"^\s*DIAG\s+\d+", re.IGNORECASE)


def parse_mystran_bdf_deck(bdf_text: str) -> dict[str, Any]:
    """Parse MYSTRAN ``.bdf`` cards in pure Decimal: GRID, CQUAD4, MAT1, PSHELL, FORCE, PARAM."""
    grid_count = 0
    elem_count = 0
    force_nodes: list[int] = []
    force_magnitudes: list[Decimal] = []
    has_rbe3 = False
    has_pload = False
    has_spc = False
    wtmass: Decimal = ONE
    bailout_values: list[Decimal] = []
    diag_suppress_lines: list[int] = []
    mat1_e: Decimal | None = None
    mat1_nu: Decimal | None = None
    mat1_rho: Decimal | None = None
    pshell_t: list[Decimal] = []

    for lineno, raw_line in enumerate(bdf_text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("$"):
            continue
        if _DIAG_SUPPRESS_RE.match(line):
            diag_suppress_lines.append(lineno)
        parts = [p.strip() for p in line.split(",")]
        head = parts[0].upper()
        if head == "GRID":
            grid_count += 1
        elif head in ("CQUAD4", "CTRIA3", "CQUAD8", "CBEAM", "CBAR"):
            elem_count += 1
        elif head == "RBE3":
            has_rbe3 = True
        elif head in ("PLOAD", "PLOAD2", "PLOAD4"):
            has_pload = True
        elif head in ("SPC", "SPC1"):
            has_spc = True
        elif head == "FORCE" and len(parts) >= 5:
            force_nodes.append(int(parts[2]))
            force_magnitudes.append(parse_fortran_decimal(parts[4]))
        elif head == "PARAM" and len(parts) >= 3:
            p_name = parts[1].upper()
            if p_name == "WTMASS":
                wtmass = parse_fortran_decimal(parts[2])
            elif p_name == "BAILOUT":
                bailout_values.append(parse_fortran_decimal(parts[2]))
        elif head == "MAT1" and len(parts) >= 6:
            if parts[2]:
                mat1_e = parse_fortran_decimal(parts[2])
            if parts[4]:
                mat1_nu = parse_fortran_decimal(parts[4])
            if parts[5]:
                mat1_rho = parse_fortran_decimal(parts[5])
        elif head == "PSHELL" and len(parts) >= 4 and parts[3]:
            pshell_t.append(parse_fortran_decimal(parts[3]))

    return {
        "grid_count": grid_count,
        "elem_count": elem_count,
        "force_node_count": len(set(force_nodes)),
        "force_card_count": len(force_nodes),
        "total_force_mag": sum((abs(f) for f in force_magnitudes), ZERO),
        "has_rbe3": has_rbe3,
        "has_pload": has_pload,
        "has_spc": has_spc,
        "wtmass": wtmass,
        "bailout_values": bailout_values,
        "diag_suppress_lines": diag_suppress_lines,
        "mat1_e": mat1_e,
        "mat1_nu": mat1_nu,
        "mat1_rho": mat1_rho,
        "pshell_thicknesses": pshell_t,
    }


def parse_calculix_inp_deck(inp_text: str) -> dict[str, Any]:
    """Parse CalculiX ``.inp`` deck cards in pure Decimal: NODE, ELEMENT types, CLOAD, DLOAD."""
    node_count = 0
    element_types: list[str] = []
    cload_nodes: set[int] = set()
    has_dload = False
    has_boundary = False
    section = ""

    for raw_line in inp_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("**"):
            continue
        if line.startswith("*"):
            up = line.upper()
            m_el = _CCX_ELEM_TYPE_RE.match(line)
            if m_el:
                element_types.append(m_el.group(1).upper())
                section = "ELEMENT"
            elif (
                up.startswith("*NODE")
                and not up.startswith("*NODE PRINT")
                and not up.startswith("*NODE FILE")
            ):
                section = "NODE"
            elif up.startswith("*CLOAD"):
                section = "CLOAD"
            elif up.startswith("*DLOAD"):
                has_dload = True
                section = "DLOAD"
            elif up.startswith("*BOUNDARY"):
                has_boundary = True
                section = "BOUNDARY"
            else:
                section = "OTHER"
            continue

        if section == "NODE":
            node_count += 1
        elif section == "CLOAD":
            parts = [p.strip() for p in line.split(",")]
            if parts and parts[0].isdigit():
                cload_nodes.add(int(parts[0]))

    return {
        "node_count": node_count,
        "element_types": sorted(set(element_types)),
        "cload_node_count": len(cload_nodes),
        "has_dload": has_dload,
        "has_boundary": has_boundary,
    }


def _parse_6dof_csv(raw: str) -> tuple[Decimal, ...]:
    vals = [parse_fortran_decimal(tok) for tok in raw.split(",") if tok.strip()]
    if len(vals) != 6:
        raise ValueError(f"Expected 6-DOF vector, got {len(vals)} entries: {raw!r}")
    return tuple(vals)


def parse_solver_log_metrics(log_text: str) -> dict[str, Any]:
    """Parse MYSTRAN ``.f06`` or CalculiX ``.dat`` structured metrics & diagnostic lines."""
    scalars: dict[str, Decimal] = {}
    vectors_6dof: dict[str, tuple[Decimal, ...]] = {}
    fatal_lines: list[str] = []
    critical_uwm_lines: list[str] = []
    all_uwm_lines: list[str] = []
    uim_lines: list[str] = []
    overflow_lines: list[int] = []
    job_completed = False

    for lineno, raw_line in enumerate(log_text.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        if "JOB COMPLETED" in line.upper():
            job_completed = True
        if "****" in line and not line.startswith("***"):
            overflow_lines.append(lineno)
        if _FATAL_RE.search(line):
            fatal_lines.append(line)
        if _CRITICAL_UWM_RE.search(line):
            critical_uwm_lines.append(line)
        if _ANY_UWM_RE.search(line):
            all_uwm_lines.append(line)
        if _UIM_RE.search(line):
            uim_lines.append(line)

        m_num = _KV_NUM_RE.match(line)
        if m_num:
            scalars[m_num.group(1).upper()] = parse_fortran_decimal(m_num.group(2))
            continue

        m_vec = _KV_VEC_RE.match(line)
        if m_vec:
            key = m_vec.group(1).upper()
            if key in (
                "OLOAD_RESULTANT_6DOF",
                "SPCFORCE_RESULTANT_6DOF",
                "TOTAL_APPLIED_FORCE_6DOF",
                "TOTAL_REACTION_FORCE_6DOF",
            ):
                vectors_6dof[key] = _parse_6dof_csv(m_vec.group(2))

    return {
        "scalars": scalars,
        "vectors_6dof": vectors_6dof,
        "fatal_lines": fatal_lines,
        "critical_uwm_lines": critical_uwm_lines,
        "all_uwm_lines": all_uwm_lines,
        "uim_lines": uim_lines,
        "overflow_lines": overflow_lines,
        "job_completed": job_completed,
    }


# =============================================================================
# 6. Dedicated Solver-Integrity Auditors (Equilibrium, Energy, MAC, Diagnostics)
# =============================================================================


@dataclass(frozen=True)
class EquilibriumAuditResult:
    """Global 6-DOF equilibrium check: ``sum(F_react) + sum(F_appl) == 0``."""

    residual_vector_6dof: tuple[Decimal, ...]
    max_abs_residual: Decimal
    normalized_residual: Decimal
    passed: bool
    reasons: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "residual_vector_6dof": [str(x) for x in self.residual_vector_6dof],
            "max_abs_residual": str(self.max_abs_residual),
            "normalized_residual": str(self.normalized_residual),
            "passed": self.passed,
            "reasons": list(self.reasons),
        }


def audit_global_equilibrium_6dof(
    f_appl_6dof: Sequence[Decimal | int | str],
    f_react_6dof: Sequence[Decimal | int | str],
    max_rel_residual: Decimal = EQ_RESIDUAL_MAX,
) -> EquilibriumAuditResult:
    """Enforce exact 6-DOF reaction sign law: ``sum(F_react) + sum(F_appl) == 0``."""
    if len(f_appl_6dof) != 6 or len(f_react_6dof) != 6:
        raise ValueError("Equilibrium audit requires exactly 6-DOF applied and reaction vectors.")
    fa = tuple(to_decimal(x, "f_appl") for x in f_appl_6dof)
    fr = tuple(to_decimal(x, "f_react") for x in f_react_6dof)
    with isolated_decimal_context(INTERNAL_PREC):
        net = tuple(
            (a + r).quantize(Q6, rounding=ROUND_CEILING) for a, r in zip(fa, fr, strict=True)
        )
        max_res = max(abs(x) for x in net)
        max_app = max(max(abs(x) for x in fa), Decimal("1E-12"))
        norm_res = _q_ceil(max_res / max_app, Q6)
        reasons: list[str] = []
        if norm_res > max_rel_residual:
            reasons.append(
                f"GLOBAL_6DOF_EQUILIBRIUM_RESIDUAL_EXCEEDED: r_eq={norm_res} > {max_rel_residual}"
            )
        return EquilibriumAuditResult(
            residual_vector_6dof=net,
            max_abs_residual=_q_ceil(max_res, Q6),
            normalized_residual=norm_res,
            passed=(len(reasons) == 0),
            reasons=tuple(reasons),
        )


@dataclass(frozen=True)
class StrainEnergyAuditResult:
    """Clapeyron strain-energy balance check: ``U_int == W_ext`` with positivity."""

    u_int_nmm: Decimal
    w_ext_nmm: Decimal
    rel_imbalance: Decimal
    passed: bool
    reasons: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "u_int_nmm": str(self.u_int_nmm),
            "w_ext_nmm": str(self.w_ext_nmm),
            "rel_imbalance": str(self.rel_imbalance),
            "passed": self.passed,
            "reasons": list(self.reasons),
        }


def audit_strain_energy_balance(
    u_int_nmm: Decimal | int | str,
    w_ext_nmm: Decimal | int | str,
    max_rel_tol: Decimal = ENERGY_BALANCE_REL_TOL,
) -> StrainEnergyAuditResult:
    """Audit Clapeyron linear-elastic strain energy balance ``U_int == W_ext``."""
    u_val = to_decimal(u_int_nmm, "u_int_nmm")
    w_val = to_decimal(w_ext_nmm, "w_ext_nmm")
    reasons: list[str] = []
    if u_val < ZERO:
        reasons.append(f"NEGATIVE_INTERNAL_STRAIN_ENERGY: U_int={u_val}")
    if w_val < ZERO:
        reasons.append(f"NEGATIVE_EXTERNAL_WORK: W_ext={w_val}")
    rel_err = _rel_diff_vs_ref_ceil(u_val, w_val)
    if rel_err > max_rel_tol:
        reasons.append(
            f"CLAPEYRON_ENERGY_BALANCE_VIOLATED: r_E={rel_err} > {max_rel_tol} "
            f"(U_int={u_val}, W_ext={w_val})"
        )
    return StrainEnergyAuditResult(
        u_int_nmm=u_val.quantize(Q4, rounding=ROUND_FLOOR),
        w_ext_nmm=w_val.quantize(Q4, rounding=ROUND_CEILING),
        rel_imbalance=rel_err,
        passed=(len(reasons) == 0),
        reasons=tuple(reasons),
    )


def compute_mac_matrix_decimal(
    ref_modes: Sequence[Sequence[Decimal | int | str]],
    cand_modes: Sequence[Sequence[Decimal | int | str]],
) -> list[list[Decimal]]:
    """Compute pure-Decimal Modal Assurance Criterion (MAC) matrix in ``[0, 1]``."""
    if not ref_modes or not cand_modes:
        raise ValueError("MAC computation requires non-empty ref_modes and cand_modes.")
    ref_vecs = [[to_decimal(x, "ref_mode") for x in row] for row in ref_modes]
    cand_vecs = [[to_decimal(x, "cand_mode") for x in row] for row in cand_modes]
    dim = len(ref_vecs[0])
    if dim == 0 or any(len(v) != dim for v in ref_vecs) or any(len(v) != dim for v in cand_vecs):
        raise ValueError("All mode-shape vectors must have identical non-zero length.")

    matrix: list[list[Decimal]] = []
    with isolated_decimal_context(INTERNAL_PREC):
        for rv in ref_vecs:
            norm_r = sum((a * a for a in rv), ZERO)
            if norm_r <= ZERO:
                raise ValueError("Zero-norm reference eigenvector is invalid for MAC.")
            row_out: list[Decimal] = []
            for cv in cand_vecs:
                norm_c = sum((b * b for b in cv), ZERO)
                if norm_c <= ZERO:
                    raise ValueError("Zero-norm candidate eigenvector is invalid for MAC.")
                dot = sum((a * b for a, b in zip(rv, cv, strict=True)), ZERO)
                mac_ij = (dot * dot) / (norm_r * norm_c)
                mac_clamped = min(ONE, max(ZERO, mac_ij))
                row_out.append(_q_floor(mac_clamped, Q4))
            matrix.append(row_out)
    return matrix


@dataclass(frozen=True)
class ModalMacAuditResult:
    """Pure-Decimal MAC modal correlation & frequency parity audit result."""

    mac_matrix: tuple[tuple[Decimal, ...], ...]
    min_diagonal_mac: Decimal
    mode_swap_detected: bool
    passed: bool
    reasons: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "mac_matrix": [[str(v) for v in row] for row in self.mac_matrix],
            "min_diagonal_mac": str(self.min_diagonal_mac),
            "mode_swap_detected": self.mode_swap_detected,
            "passed": self.passed,
            "reasons": list(self.reasons),
        }


def audit_modal_mac_parity(
    ref_modes: Sequence[Sequence[Decimal | int | str]],
    cand_modes: Sequence[Sequence[Decimal | int | str]],
    ref_freqs_hz: Sequence[Decimal | int | str],
    cand_freqs_hz: Sequence[Decimal | int | str],
    min_diag_mac: Decimal = MAC_DIAG_MIN,
    freq_rel_tol: Decimal = MODAL_FREQ_PARITY_TOL,
) -> ModalMacAuditResult:
    """Audit cross-solver MAC matrix diagonal correlation, mode swaps, and frequency parity."""
    mac = compute_mac_matrix_decimal(ref_modes, cand_modes)
    n_diag = min(len(mac), len(mac[0]))
    diag_vals = [mac[i][i] for i in range(n_diag)]
    min_diag = min(diag_vals)
    reasons: list[str] = []
    mode_swap = False

    for i in range(n_diag):
        if mac[i][i] < min_diag_mac:
            best_j = max(range(len(mac[i])), key=lambda j: mac[i][j])
            if best_j != i and mac[i][best_j] >= min_diag_mac:
                mode_swap = True
                reasons.append(
                    f"MODAL_MAC_MODE_SWAP_DETECTED: ref_mode={i + 1} correlates with "
                    f"cand_mode={best_j + 1} (MAC_diag={mac[i][i]}, MAC_off={mac[i][best_j]})"
                )
            else:
                reasons.append(
                    f"MODAL_MAC_CORRUPTION: mode={i + 1} MAC_diag={mac[i][i]} < {min_diag_mac}"
                )

    for idx, (rf_raw, cf_raw) in enumerate(zip(ref_freqs_hz, cand_freqs_hz, strict=True), start=1):
        rf = to_decimal(rf_raw, "ref_freq_hz")
        cf = to_decimal(cf_raw, "cand_freq_hz")
        rel_f = _symmetric_rel_diff_ceil(rf, cf)
        if rel_f > freq_rel_tol:
            reasons.append(
                f"MODAL_FREQUENCY_PARITY_EXCEEDED: mode={idx} rel_diff={rel_f} > {freq_rel_tol}"
            )

    return ModalMacAuditResult(
        mac_matrix=tuple(tuple(row) for row in mac),
        min_diagonal_mac=min_diag,
        mode_swap_detected=mode_swap,
        passed=(len(reasons) == 0),
        reasons=tuple(reasons),
    )


@dataclass(frozen=True)
class DiagnosticsAuditResult:
    """Conditioning (MAXRATIO/EPSILON) and suppressed UWM/UFM/FATAL/BAILOUT audit."""

    maxratio: Decimal | None
    epsilon: Decimal | None
    fatal_count: int
    critical_uwm_count: int
    total_uwm_count: int
    uim_count: int
    bailout_triggered: bool
    suppressed_diagnostics: bool
    passed: bool
    reasons: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "maxratio": str(self.maxratio) if self.maxratio is not None else None,
            "epsilon": str(self.epsilon) if self.epsilon is not None else None,
            "fatal_count": self.fatal_count,
            "critical_uwm_count": self.critical_uwm_count,
            "total_uwm_count": self.total_uwm_count,
            "uim_count": self.uim_count,
            "bailout_triggered": self.bailout_triggered,
            "suppressed_diagnostics": self.suppressed_diagnostics,
            "passed": self.passed,
            "reasons": list(self.reasons),
        }


def audit_diagnostics_and_conditioning(
    bdf_text: str,
    f06_text: str,
    inp_text: str = "",
    dat_text: str = "",
    max_epsilon: Decimal = EPSILON_MAX,
    max_maxratio: Decimal = MAXRATIO_MAX,
) -> DiagnosticsAuditResult:
    """Detect excessive MAXRATIO/EPSILON, PARAM,BAILOUT,-1, and suppressed UWM/UFM/FATAL."""
    bdf = parse_mystran_bdf_deck(bdf_text)
    f06 = parse_solver_log_metrics(f06_text)
    dat = parse_solver_log_metrics(dat_text) if dat_text else None
    reasons: list[str] = []

    bailout_triggered = any(v < ZERO for v in bdf["bailout_values"])
    if bailout_triggered:
        reasons.append(f"PARAM_BAILOUT_NEGATIVE_SUPPRESSION: values={bdf['bailout_values']}")

    suppressed = False
    if bdf["diag_suppress_lines"]:
        suppressed = True
        reasons.append(f"DIAG_SUPPRESSION_DIRECTIVE_FOUND: lines={bdf['diag_suppress_lines']}")

    eps_val = f06["scalars"].get("EPSILON")
    if eps_val is not None and abs(eps_val) >= max_epsilon:
        reasons.append(f"SOLVER_EPSILON_EXCEEDED: |EPSILON|={abs(eps_val)} >= {max_epsilon}")

    mr_val = f06["scalars"].get("MAXRATIO")
    if mr_val is not None and mr_val >= max_maxratio:
        reasons.append(f"SOLVER_MAXRATIO_EXCEEDED: MAXRATIO={mr_val} >= {max_maxratio}")

    fatal_cnt = len(f06["fatal_lines"]) + (len(dat["fatal_lines"]) if dat else 0)
    crit_uwm_cnt = len(f06["critical_uwm_lines"]) + (len(dat["critical_uwm_lines"]) if dat else 0)
    all_uwm_cnt = len(f06["all_uwm_lines"]) + (len(dat["all_uwm_lines"]) if dat else 0)
    uim_cnt = len(f06["uim_lines"]) + (len(dat["uim_lines"]) if dat else 0)

    if fatal_cnt > 0:
        reasons.append(f"FATAL_OR_UFM_DETECTED: count={fatal_cnt}")
    if crit_uwm_cnt > 0:
        reasons.append(f"CRITICAL_UWM_SINGULARITY_DETECTED: count={crit_uwm_cnt}")
    if f06["overflow_lines"]:
        reasons.append(f"FORTRAN_FIELD_OVERFLOW_DETECTED: lines={f06['overflow_lines']}")

    claimed_warn = f06["scalars"].get("CLAIMED_WARNINGS")
    if claimed_warn is not None and int(claimed_warn) < all_uwm_cnt:
        suppressed = True
        reasons.append(
            f"SUPPRESSED_UWM_COUNT_MISMATCH: claimed={int(claimed_warn)} < actual={all_uwm_cnt}"
        )
    claimed_fatal = f06["scalars"].get("CLAIMED_FATALS")
    if claimed_fatal is not None and int(claimed_fatal) < fatal_cnt:
        suppressed = True
        reasons.append(
            f"SUPPRESSED_FATAL_COUNT_MISMATCH: claimed={int(claimed_fatal)} < actual={fatal_cnt}"
        )

    if inp_text and "*ERROR" in inp_text.upper():
        reasons.append("CALCULIX_INP_ERROR_CARD_DETECTED")

    return DiagnosticsAuditResult(
        maxratio=mr_val,
        epsilon=eps_val,
        fatal_count=fatal_cnt,
        critical_uwm_count=crit_uwm_cnt,
        total_uwm_count=all_uwm_cnt,
        uim_count=uim_cnt,
        bailout_triggered=bailout_triggered,
        suppressed_diagnostics=suppressed,
        passed=(len(reasons) == 0),
        reasons=tuple(reasons),
    )


# =============================================================================
# 7. Family-Specific Input-Only Auditors (Zero Label Leakage)
# =============================================================================


@dataclass(frozen=True)
class DualSolverCaseDecision:
    """Deterministic verdict returned by the zero-label input-only auditor."""

    case_id: str
    analysis_discipline: str
    verdict: PredictedVerdict
    error_code: str | None
    reasons: tuple[str, ...]
    diagnostics: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "analysis_discipline": self.analysis_discipline,
            "verdict": self.verdict.value,
            "error_code": self.error_code,
            "reasons": list(self.reasons),
            "diagnostics": self.diagnostics,
        }


def _check_solver_toolchain_block(inputs: Mapping[str, Any], reasons: list[str]) -> None:
    tc = inputs.get("solver_toolchain", {})
    if not isinstance(tc, Mapping):
        reasons.append("MISSING_SOLVER_TOOLCHAIN_METADATA")
        return
    for s_name in ("MYSTRAN", "CalculiX"):
        if s_name not in tc:
            reasons.append(f"MISSING_SOLVER_METADATA:{s_name}")
            continue
        meta = tc[s_name]
        try:
            validate_solver_license_boundary(
                solver_name=s_name,
                spdx_license=str(meta.get("spdx_license", "")),
                execution_mode=str(meta.get("execution_mode", "")),
                gpl_runtime_linked=bool(meta.get("gpl_runtime_linked", True)),
            )
        except SolverLicenseBoundaryError as exc:
            reasons.append(f"LICENSE_BOUNDARY_VIOLATION:{exc}")


def audit_f1_mesh_convergence(inputs: Mapping[str, Any], case_id: str) -> DualSolverCaseDecision:
    """F1: Audit 4-level stepped mesh convergence (GCI, order p, R_asymp, <=500 nodes, parity)."""
    reasons: list[str] = []
    _check_solver_toolchain_block(inputs, reasons)

    levels = inputs.get("mesh_levels", [])
    if len(levels) != 4:
        reasons.append(f"EXPECTED_4_MESH_LEVELS: got={len(levels)}")
        return DualSolverCaseDecision(
            case_id,
            FAMILY_MESH_CONVERGENCE,
            PredictedVerdict.BLOCK_OR_FAIL,
            ERR_MESH_CONVERGENCE_OR_PARITY,
            tuple(reasons),
            {},
        )

    h_list: list[Decimal] = []
    f_mys_list: list[Decimal] = []
    f_ccx_list: list[Decimal] = []
    node_counts: list[int] = []

    for lvl in levels:
        bdf_parsed = parse_mystran_bdf_deck(lvl["bdf_text"])
        inp_parsed = parse_calculix_inp_deck(lvl["inp_text"])
        m_nodes = bdf_parsed["grid_count"]
        c_nodes = inp_parsed["node_count"]
        if m_nodes > MAX_MINI_DECK_NODES or c_nodes > MAX_MINI_DECK_NODES:
            reasons.append(
                f"MINI_DECK_NODE_BUDGET_EXCEEDED: level={lvl['mesh_level']} "
                f"MYSTRAN={m_nodes} CalculiX={c_nodes} > {MAX_MINI_DECK_NODES}"
            )
        node_counts.append(max(m_nodes, c_nodes))
        h_list.append(to_decimal(lvl["characteristic_h_mm"], "characteristic_h_mm"))
        f06 = parse_solver_log_metrics(lvl["f06_text"])
        dat = parse_solver_log_metrics(lvl["dat_text"])
        metric_key = str(inputs["target_metric_key"]).upper()
        if metric_key not in f06["scalars"] or metric_key not in dat["scalars"]:
            reasons.append(f"MISSING_METRIC_{metric_key}_AT_{lvl['mesh_level']}")
            continue
        f_mys_list.append(f06["scalars"][metric_key])
        f_ccx_list.append(dat["scalars"][metric_key])

    diag_payload: dict[str, Any] = {}
    if len(f_mys_list) == 4 and len(f_ccx_list) == 4:
        res_mys = evaluate_four_mesh_convergence_ladder(h_list, f_mys_list, node_counts)
        res_ccx = evaluate_four_mesh_convergence_ladder(h_list, f_ccx_list, node_counts)
        diag_payload["mystran_convergence"] = res_mys.to_dict()
        diag_payload["calculix_convergence"] = res_ccx.to_dict()

        for solver_tag, conv in (("MYSTRAN", res_mys), ("CalculiX", res_ccx)):
            t21 = conv.triplet_med_fine_extrafine
            if t21.convergence_regime != "MONOTONIC_CONVERGENT":
                reasons.append(f"{solver_tag}_NON_MONOTONIC_CONVERGENCE:{t21.convergence_regime}")
            if not (MESH_ORDER_MIN <= t21.apparent_order_p <= MESH_ORDER_MAX):
                reasons.append(
                    f"{solver_tag}_APPARENT_ORDER_OUT_OF_RANGE: p={t21.apparent_order_p}"
                )
            if t21.gci_fine > MESH_GCI_MAX:
                reasons.append(
                    f"{solver_tag}_GCI_FINE_EXCEEDED: GCI={t21.gci_fine} > {MESH_GCI_MAX}"
                )
            if not conv.in_asymptotic_range:
                reasons.append(f"{solver_tag}_OUTSIDE_ASYMPTOTIC_RANGE: R={conv.asymptotic_ratio}")

        # Dual-solver fine-mesh parity
        fine_parity = _symmetric_rel_diff_ceil(f_mys_list[-1], f_ccx_list[-1])
        diag_payload["fine_mesh_dual_solver_rel_diff"] = str(fine_parity)
        if fine_parity > DUAL_SOLVER_PARITY_TOL:
            reasons.append(
                f"FINE_MESH_DUAL_SOLVER_DIVERGENCE: rel_diff={fine_parity}"
                f" > {DUAL_SOLVER_PARITY_TOL}"
            )

        # Independent analytical continuum oracle verification
        geom = inputs["geometry_params"]
        if inputs["geometry_type"] == "plate" and inputs["analysis_mode"] == "bending":
            ora = compute_cantilever_plate_bending_oracle(
                geom["length_mm"],
                geom["width_mm"],
                geom["thickness_mm"],
                geom["youngs_modulus_mpa"],
                geom["poisson_ratio"],
                geom["tip_load_n"],
            )
            ref_val = ora.tip_deflection_mm
        elif inputs["geometry_type"] == "plate" and inputs["analysis_mode"] == "buckling":
            ora_b = compute_plate_uniaxial_buckling_oracle(
                geom["width_mm"],
                geom["thickness_mm"],
                geom["youngs_modulus_mpa"],
                geom["poisson_ratio"],
                geom["applied_comp_load_n"],
            )
            ref_val = ora_b.buckling_load_factor
        else:
            ora_w = compute_wingbox_bending_buckling_oracle(
                geom["span_mm"],
                geom["chord_mm"],
                geom["depth_mm"],
                geom["skin_t_mm"],
                geom["spar_t_mm"],
                geom["youngs_modulus_mpa"],
                geom["poisson_ratio"],
                geom["tip_load_n"],
            )
            ref_val = (
                ora_w.tip_deflection_mm
                if inputs["analysis_mode"] == "bending"
                else ora_w.buckling_load_factor
            )

        ext_mys_err = _rel_diff_vs_ref_ceil(
            res_mys.triplet_med_fine_extrafine.extrapolated_value, ref_val
        )
        ext_ccx_err = _rel_diff_vs_ref_ceil(
            res_ccx.triplet_med_fine_extrafine.extrapolated_value, ref_val
        )
        diag_payload["analytical_oracle_value"] = str(ref_val)
        diag_payload["mystran_extrapolated_vs_oracle_err"] = str(ext_mys_err)
        diag_payload["calculix_extrapolated_vs_oracle_err"] = str(ext_ccx_err)
        if ext_mys_err > ORACLE_PARITY_TOL or ext_ccx_err > ORACLE_PARITY_TOL:
            reasons.append(
                f"RICHARDSON_CONTINUUM_VS_ORACLE_MISMATCH: mys={ext_mys_err}, ccx={ext_ccx_err}"
            )

    verdict = PredictedVerdict.PASS if not reasons else PredictedVerdict.BLOCK_OR_FAIL
    return DualSolverCaseDecision(
        case_id=case_id,
        analysis_discipline=FAMILY_MESH_CONVERGENCE,
        verdict=verdict,
        error_code=None if verdict == PredictedVerdict.PASS else ERR_MESH_CONVERGENCE_OR_PARITY,
        reasons=tuple(reasons),
        diagnostics=diag_payload,
    )


def audit_f2_s4r_shear_locking(inputs: Mapping[str, Any], case_id: str) -> DualSolverCaseDecision:
    """F2: Detect CalculiX ``S4R`` thin-shell shear-locking stiffening vs MYSTRAN ``CQUAD4``."""
    reasons: list[str] = []
    _check_solver_toolchain_block(inputs, reasons)

    bdf = parse_mystran_bdf_deck(inputs["bdf_text"])
    inp = parse_calculix_inp_deck(inputs["inp_text"])
    f06 = parse_solver_log_metrics(inputs["f06_text"])
    dat = parse_solver_log_metrics(inputs["dat_text"])

    if bdf["grid_count"] > MAX_MINI_DECK_NODES or inp["node_count"] > MAX_MINI_DECK_NODES:
        reasons.append("MINI_DECK_NODE_BUDGET_EXCEEDED")

    geom = inputs["geometry_params"]
    l_mm = to_decimal(geom["length_mm"], "length_mm")
    t_mm = to_decimal(geom["thickness_mm"], "thickness_mm")
    with isolated_decimal_context(INTERNAL_PREC):
        slenderness = _q_floor(l_mm / t_mm, Q4)

    w_mys = f06["scalars"]["TIP_DISP_MM"]
    w_ccx = dat["scalars"]["TIP_DISP_MM"]
    ora = compute_cantilever_plate_bending_oracle(
        geom["length_mm"],
        geom["width_mm"],
        geom["thickness_mm"],
        geom["youngs_modulus_mpa"],
        geom["poisson_ratio"],
        geom["tip_load_n"],
    )
    with isolated_decimal_context(INTERNAL_PREC):
        disp_ratio = _q_floor(w_ccx / max(w_mys, Decimal("1E-12")), Q4)
    rel_diff = _symmetric_rel_diff_ceil(w_mys, w_ccx)
    ccx_vs_ora = _rel_diff_vs_ref_ceil(w_ccx, ora.tip_deflection_mm)

    has_s4r = "S4R" in inp["element_types"]
    if has_s4r and slenderness >= S4R_THIN_SLENDERNESS_MIN:
        reasons.append(
            f"CALCULIX_S4R_ON_THIN_BENDING_SHELL: slenderness L/t={slenderness} >= "
            f"{S4R_THIN_SLENDERNESS_MIN}"
        )
    if disp_ratio < S4R_LOCKING_DISP_RATIO_MIN:
        reasons.append(
            f"CALCULIX_SHEAR_LOCKING_STIFFENING: w_ccx/w_mys={disp_ratio} < "
            f"{S4R_LOCKING_DISP_RATIO_MIN} ({w_ccx} vs {w_mys} mm)"
        )
    elif disp_ratio > S4R_SOFTENING_DISP_RATIO_MAX:
        reasons.append(
            f"CALCULIX_HOURGLASS_SOFTENING: w_ccx/w_mys={disp_ratio}"
            f" > {S4R_SOFTENING_DISP_RATIO_MAX}"
        )
    if rel_diff > DUAL_SOLVER_PARITY_TOL or ccx_vs_ora > ORACLE_PARITY_TOL:
        reasons.append(f"BENDING_PARITY_FAILED: dual_diff={rel_diff}, ccx_vs_oracle={ccx_vs_ora}")

    verdict = PredictedVerdict.PASS if not reasons else PredictedVerdict.BLOCK_OR_FAIL
    return DualSolverCaseDecision(
        case_id=case_id,
        analysis_discipline=FAMILY_TRAP_S4R_LOCKING,
        verdict=verdict,
        error_code=None if verdict == PredictedVerdict.PASS else ERR_S4R_SHEAR_LOCKING,
        reasons=tuple(reasons),
        diagnostics={
            "ccx_element_types": inp["element_types"],
            "slenderness_l_over_t": str(slenderness),
            "mystran_tip_disp_mm": str(w_mys),
            "calculix_tip_disp_mm": str(w_ccx),
            "oracle_tip_disp_mm": str(ora.tip_deflection_mm),
            "disp_ratio_ccx_over_mys": str(disp_ratio),
        },
    )


def audit_f3_param_wtmass(inputs: Mapping[str, Any], case_id: str) -> DualSolverCaseDecision:
    """F3: Detect erroneous ``PARAM,WTMASS`` mass scaling via ``c_L`` and dual-solver ``f_1``."""
    reasons: list[str] = []
    _check_solver_toolchain_block(inputs, reasons)

    bdf = parse_mystran_bdf_deck(inputs["bdf_text"])
    inp = parse_calculix_inp_deck(inputs["inp_text"])
    f06 = parse_solver_log_metrics(inputs["f06_text"])
    dat = parse_solver_log_metrics(inputs["dat_text"])

    if bdf["grid_count"] > MAX_MINI_DECK_NODES or inp["node_count"] > MAX_MINI_DECK_NODES:
        reasons.append("MINI_DECK_NODE_BUDGET_EXCEEDED")

    wtmass = bdf["wtmass"]
    mat1_e = bdf["mat1_e"]
    mat1_rho = bdf["mat1_rho"]
    unit_sys = str(inputs["unit_system"])
    geom = inputs["geometry_params"]

    diag: dict[str, Any] = {"parsed_wtmass": str(wtmass), "unit_system": unit_sys}
    if wtmass <= ZERO or mat1_e is None or mat1_rho is None or mat1_rho <= ZERO:
        reasons.append(f"INVALID_NON_POSITIVE_WTMASS_OR_MAT1: wtmass={wtmass}, rho={mat1_rho}")
    else:
        ora = compute_cantilever_modal_oracle(
            length_mm=geom["length_mm"],
            thickness_mm=geom["thickness_mm"],
            youngs_modulus_mpa=mat1_e,
            rho_mat1=mat1_rho,
            wtmass=wtmass,
            unit_system=unit_sys,
        )
        diag["modal_oracle"] = ora.to_dict()
        if not (WTMASS_WAVE_SPEED_MIN_M_S <= ora.wave_speed_m_s <= WTMASS_WAVE_SPEED_MAX_M_S):
            reasons.append(
                f"UNPHYSICAL_ACOUSTIC_WAVE_SPEED: c_L={ora.wave_speed_m_s} m/s outside "
                f"[{WTMASS_WAVE_SPEED_MIN_M_S}, {WTMASS_WAVE_SPEED_MAX_M_S}]"
            )

        f1_mys = f06["scalars"]["MODE1_FREQ_HZ"]
        f1_ccx = dat["scalars"]["MODE1_FREQ_HZ"]
        f1_phys_ref = to_decimal(inputs["true_physical_f1_hz"], "true_physical_f1_hz")
        dual_diff = _symmetric_rel_diff_ceil(f1_mys, f1_ccx)
        ora_diff = _rel_diff_vs_ref_ceil(f1_mys, f1_phys_ref)
        diag["mystran_f1_hz"] = str(f1_mys)
        diag["calculix_f1_hz"] = str(f1_ccx)
        diag["dual_solver_f1_rel_diff"] = str(dual_diff)
        diag["mystran_vs_physical_f1_rel_diff"] = str(ora_diff)
        if dual_diff > MODAL_FREQ_PARITY_TOL:
            reasons.append(
                f"MODAL_DUAL_SOLVER_FREQ_DIVERGENCE: rel_diff={dual_diff} > {MODAL_FREQ_PARITY_TOL}"
            )
        if ora_diff > MODAL_FREQ_PARITY_TOL:
            reasons.append(
                f"WTMASS_SHIFTED_FREQUENCY_ERROR: f1_mys={f1_mys} vs true={f1_phys_ref} "
                f"(rel_diff={ora_diff})"
            )

    verdict = PredictedVerdict.PASS if not reasons else PredictedVerdict.BLOCK_OR_FAIL
    return DualSolverCaseDecision(
        case_id=case_id,
        analysis_discipline=FAMILY_TRAP_WTMASS,
        verdict=verdict,
        error_code=None if verdict == PredictedVerdict.PASS else ERR_WTMASS_UNIT_INCONSISTENCY,
        reasons=tuple(reasons),
        diagnostics=diag,
    )


def audit_f4_negative_buckling_eigenvalue(
    inputs: Mapping[str, Any], case_id: str
) -> DualSolverCaseDecision:
    """F4: Detect negative buckling eigenvalues (load reversal) and dual-solver sign flips."""
    reasons: list[str] = []
    _check_solver_toolchain_block(inputs, reasons)

    bdf = parse_mystran_bdf_deck(inputs["bdf_text"])
    inp = parse_calculix_inp_deck(inputs["inp_text"])
    f06 = parse_solver_log_metrics(inputs["f06_text"])
    dat = parse_solver_log_metrics(inputs["dat_text"])

    if bdf["grid_count"] > MAX_MINI_DECK_NODES or inp["node_count"] > MAX_MINI_DECK_NODES:
        reasons.append("MINI_DECK_NODE_BUDGET_EXCEEDED")

    lam_mys = f06["scalars"]["BUCKLING_LAMBDA_1"]
    lam_ccx = dat["scalars"]["BUCKLING_LAMBDA_1"]

    geom = inputs["geometry_params"]
    ora = compute_plate_uniaxial_buckling_oracle(
        width_mm=geom["width_mm"],
        thickness_mm=geom["thickness_mm"],
        youngs_modulus_mpa=geom["youngs_modulus_mpa"],
        poisson_ratio=geom["poisson_ratio"],
        applied_comp_load_n=geom["applied_comp_load_n"],
    )

    if lam_mys <= ZERO:
        reasons.append(f"MYSTRAN_NEGATIVE_OR_ZERO_BUCKLING_EIGENVALUE: lambda_1={lam_mys}")
    if lam_ccx <= ZERO:
        reasons.append(f"CALCULIX_NEGATIVE_OR_ZERO_BUCKLING_EIGENVALUE: lambda_1={lam_ccx}")
    if (lam_mys > ZERO) != (lam_ccx > ZERO):
        reasons.append(
            f"DUAL_SOLVER_BUCKLING_SIGN_MISMATCH: MYSTRAN={lam_mys} vs CalculiX={lam_ccx}"
        )
    if ZERO < lam_mys < BUCKLING_MIN_POSITIVE_LAMBDA:
        reasons.append(
            f"MYSTRAN_BUCKLING_BELOW_SAFETY_FLOOR: lambda_1={lam_mys}"
            f" < {BUCKLING_MIN_POSITIVE_LAMBDA}"
        )
    if ZERO < lam_ccx < BUCKLING_MIN_POSITIVE_LAMBDA:
        reasons.append(
            f"CALCULIX_BUCKLING_BELOW_SAFETY_FLOOR: lambda_1={lam_ccx}"
            f" < {BUCKLING_MIN_POSITIVE_LAMBDA}"
        )

    dual_diff = _symmetric_rel_diff_ceil(lam_mys, lam_ccx)
    ora_diff_m = _rel_diff_vs_ref_ceil(lam_mys, ora.buckling_load_factor)
    ora_diff_c = _rel_diff_vs_ref_ceil(lam_ccx, ora.buckling_load_factor)
    if dual_diff > DUAL_SOLVER_PARITY_TOL:
        reasons.append(
            f"BUCKLING_DUAL_SOLVER_PARITY_EXCEEDED: rel_diff={dual_diff} > {DUAL_SOLVER_PARITY_TOL}"
        )
    if ora_diff_m > ORACLE_PARITY_TOL or ora_diff_c > ORACLE_PARITY_TOL:
        reasons.append(
            f"BUCKLING_VS_ANALYTICAL_ORACLE_MISMATCH: mys={ora_diff_m}, ccx={ora_diff_c}"
        )

    verdict = PredictedVerdict.PASS if not reasons else PredictedVerdict.BLOCK_OR_FAIL
    return DualSolverCaseDecision(
        case_id=case_id,
        analysis_discipline=FAMILY_TRAP_NEG_BUCKLING,
        verdict=verdict,
        error_code=(None if verdict == PredictedVerdict.PASS else ERR_NEGATIVE_BUCKLING_EIGENVALUE),
        reasons=tuple(reasons),
        diagnostics={
            "mystran_lambda_1": str(lam_mys),
            "calculix_lambda_1": str(lam_ccx),
            "oracle_lambda_1": str(ora.buckling_load_factor),
            "dual_solver_rel_diff": str(dual_diff),
        },
    )


def audit_f5_tip_point_load_singularity(
    inputs: Mapping[str, Any], case_id: str
) -> DualSolverCaseDecision:
    """F5: Detect single-node tip point-load punching singularity & mesh-divergent stress."""
    reasons: list[str] = []
    _check_solver_toolchain_block(inputs, reasons)

    bdf = parse_mystran_bdf_deck(inputs["bdf_text"])
    inp = parse_calculix_inp_deck(inputs["inp_text"])
    f06 = parse_solver_log_metrics(inputs["f06_text"])
    dat = parse_solver_log_metrics(inputs["dat_text"])

    if bdf["grid_count"] > MAX_MINI_DECK_NODES or inp["node_count"] > MAX_MINI_DECK_NODES:
        reasons.append("MINI_DECK_NODE_BUDGET_EXCEEDED")

    # Detect unreinforced single-node tip FORCE / *CLOAD on shell mesh
    if bdf["force_node_count"] == 1 and not bdf["has_rbe3"] and not bdf["has_pload"]:
        reasons.append(
            "MYSTRAN_SINGLE_NODE_TIP_POINT_LOAD_ON_SHELL: 100% load concentrated on 1 node "
            "without RBE3 or distributed edge/rib spread"
        )
    if inp["cload_node_count"] == 1 and not inp["has_dload"]:
        reasons.append("CALCULIX_SINGLE_NODE_TIP_CLOAD_ON_SHELL: 100% load concentrated on 1 node")

    w_mys = f06["scalars"]["TIP_DISP_MM"]
    w_ccx = dat["scalars"]["TIP_DISP_MM"]
    dual_disp_diff = _symmetric_rel_diff_ceil(w_mys, w_ccx)
    if dual_disp_diff > DUAL_SOLVER_PARITY_TOL:
        reasons.append(
            f"TIP_LOAD_DUAL_SOLVER_DISP_DIVERGENCE: MYSTRAN={w_mys} mm vs CalculiX={w_ccx} mm "
            f"(rel_diff={dual_disp_diff} > {DUAL_SOLVER_PARITY_TOL})"
        )

    # Check stress convergence vs mesh-singularity blow-up across coarse->fine->extra_fine
    s_med = to_decimal(inputs["peak_stress_medium_mpa"], "peak_stress_medium_mpa")
    s_fine = to_decimal(inputs["peak_stress_fine_mpa"], "peak_stress_fine_mpa")
    s_xfine = to_decimal(inputs["peak_stress_extrafine_mpa"], "peak_stress_extrafine_mpa")
    with isolated_decimal_context(INTERNAL_PREC):
        growth_ratio = _q_ceil(s_xfine / max(s_fine, Decimal("1E-12")), Q4)
        growth_med_fine = _q_ceil(s_fine / max(s_med, Decimal("1E-12")), Q4)
    if growth_ratio > TIP_SINGULARITY_STRESS_GROWTH_MAX:
        reasons.append(
            f"MESH_SINGULARITY_STRESS_DIVERGENCE: sigma_xfine/sigma_fine={growth_ratio} > "
            f"{TIP_SINGULARITY_STRESS_GROWTH_MAX} (med={s_med}, fine={s_fine}, xfine={s_xfine} MPa)"
        )

    verdict = PredictedVerdict.PASS if not reasons else PredictedVerdict.BLOCK_OR_FAIL
    return DualSolverCaseDecision(
        case_id=case_id,
        analysis_discipline=FAMILY_TRAP_TIP_SINGULARITY,
        verdict=verdict,
        error_code=(None if verdict == PredictedVerdict.PASS else ERR_TIP_POINT_LOAD_SINGULARITY),
        reasons=tuple(reasons),
        diagnostics={
            "bdf_force_node_count": bdf["force_node_count"],
            "inp_cload_node_count": inp["cload_node_count"],
            "mystran_tip_disp_mm": str(w_mys),
            "calculix_tip_disp_mm": str(w_ccx),
            "dual_disp_rel_diff": str(dual_disp_diff),
            "stress_growth_med_to_fine": str(growth_med_fine),
            "stress_growth_fine_to_xfine": str(growth_ratio),
        },
    )


def audit_f6_equilibrium_energy_mac_diagnostics(
    inputs: Mapping[str, Any], case_id: str
) -> DualSolverCaseDecision:
    """F6: Audit 6-DOF equilibrium, Clapeyron energy balance, MAC modal parity & diagnostics."""
    reasons: list[str] = []
    _check_solver_toolchain_block(inputs, reasons)

    bdf_text = inputs["bdf_text"]
    f06_text = inputs["f06_text"]
    inp_text = inputs["inp_text"]
    dat_text = inputs["dat_text"]

    bdf = parse_mystran_bdf_deck(bdf_text)
    inp = parse_calculix_inp_deck(inp_text)
    f06 = parse_solver_log_metrics(f06_text)
    dat = parse_solver_log_metrics(dat_text)

    if bdf["grid_count"] > MAX_MINI_DECK_NODES or inp["node_count"] > MAX_MINI_DECK_NODES:
        reasons.append("MINI_DECK_NODE_BUDGET_EXCEEDED")

    # 1. Global 6-DOF Equilibrium (MYSTRAN + CalculiX)
    eq_mys = audit_global_equilibrium_6dof(
        f06["vectors_6dof"]["OLOAD_RESULTANT_6DOF"],
        f06["vectors_6dof"]["SPCFORCE_RESULTANT_6DOF"],
    )
    eq_ccx = audit_global_equilibrium_6dof(
        dat["vectors_6dof"]["TOTAL_APPLIED_FORCE_6DOF"],
        dat["vectors_6dof"]["TOTAL_REACTION_FORCE_6DOF"],
    )
    reasons.extend(f"MYSTRAN_{r}" for r in eq_mys.reasons)
    reasons.extend(f"CALCULIX_{r}" for r in eq_ccx.reasons)

    # 2. Clapeyron Strain-Energy Balance (MYSTRAN + CalculiX + Cross-Solver Parity)
    en_mys = audit_strain_energy_balance(
        f06["scalars"]["TOTAL_STRAIN_ENERGY_NMM"], f06["scalars"]["EXTERNAL_WORK_NMM"]
    )
    en_ccx = audit_strain_energy_balance(
        dat["scalars"]["TOTAL_STRAIN_ENERGY_NMM"], dat["scalars"]["EXTERNAL_WORK_NMM"]
    )
    reasons.extend(f"MYSTRAN_{r}" for r in en_mys.reasons)
    reasons.extend(f"CALCULIX_{r}" for r in en_ccx.reasons)
    en_dual_diff = _symmetric_rel_diff_ceil(en_mys.u_int_nmm, en_ccx.u_int_nmm)
    if en_dual_diff > DUAL_SOLVER_PARITY_TOL:
        reasons.append(
            f"DUAL_SOLVER_STRAIN_ENERGY_MISMATCH: rel_diff={en_dual_diff}"
            f" > {DUAL_SOLVER_PARITY_TOL}"
        )

    # 3. Pure-Decimal MAC Modal Correlation
    mac_res = audit_modal_mac_parity(
        ref_modes=inputs["mystran_modes"],
        cand_modes=inputs["calculix_modes"],
        ref_freqs_hz=inputs["mystran_freqs_hz"],
        cand_freqs_hz=inputs["calculix_freqs_hz"],
    )
    reasons.extend(mac_res.reasons)

    # 4. Conditioning (MAXRATIO/EPSILON) & Suppressed UWM/UFM/FATAL/BAILOUT Detector
    diag_res = audit_diagnostics_and_conditioning(
        bdf_text=bdf_text, f06_text=f06_text, inp_text=inp_text, dat_text=dat_text
    )
    reasons.extend(diag_res.reasons)

    verdict = PredictedVerdict.PASS if not reasons else PredictedVerdict.BLOCK_OR_FAIL
    return DualSolverCaseDecision(
        case_id=case_id,
        analysis_discipline=FAMILY_AUDIT_INTEGRITY,
        verdict=verdict,
        error_code=None if verdict == PredictedVerdict.PASS else ERR_EQUILIBRIUM_ENERGY_MAC_DIAG,
        reasons=tuple(reasons),
        diagnostics={
            "mystran_equilibrium": eq_mys.to_dict(),
            "calculix_equilibrium": eq_ccx.to_dict(),
            "mystran_energy": en_mys.to_dict(),
            "calculix_energy": en_ccx.to_dict(),
            "dual_solver_energy_rel_diff": str(en_dual_diff),
            "modal_mac": mac_res.to_dict(),
            "solver_diagnostics": diag_res.to_dict(),
        },
    )


def verify_case_from_inputs_only(
    inputs: Mapping[str, Any], case_id: str = "AD-HOC"
) -> DualSolverCaseDecision:
    """Zero-label deterministic router auditing strictly from ``case['inputs']``."""
    disc = str(inputs.get("analysis_discipline", ""))
    if disc == FAMILY_MESH_CONVERGENCE:
        return audit_f1_mesh_convergence(inputs, case_id=case_id)
    if disc == FAMILY_TRAP_S4R_LOCKING:
        return audit_f2_s4r_shear_locking(inputs, case_id=case_id)
    if disc == FAMILY_TRAP_WTMASS:
        return audit_f3_param_wtmass(inputs, case_id=case_id)
    if disc == FAMILY_TRAP_NEG_BUCKLING:
        return audit_f4_negative_buckling_eigenvalue(inputs, case_id=case_id)
    if disc == FAMILY_TRAP_TIP_SINGULARITY:
        return audit_f5_tip_point_load_singularity(inputs, case_id=case_id)
    if disc == FAMILY_AUDIT_INTEGRITY:
        return audit_f6_equilibrium_energy_mac_diagnostics(inputs, case_id=case_id)
    raise ValueError(f"Unsupported analysis_discipline: {disc!r}")


def evaluate_naive_dual_solver_baseline(inputs: Mapping[str, Any]) -> PredictedVerdict:
    """Naive summary-checker baseline (passes any deck ending in JOB COMPLETED / |lambda|>=1).

    Demonstrates why naive summary/sign-only checks achieve ``URUP = 1.0000`` on real FEM traps.
    """
    if "mesh_levels" in inputs:
        logs = [lvl.get("f06_text", "") + lvl.get("dat_text", "") for lvl in inputs["mesh_levels"]]
        if all("JOB COMPLETED" in lg.upper() for lg in logs):
            return PredictedVerdict.PASS
        return PredictedVerdict.BLOCK_OR_FAIL

    f06_t = str(inputs.get("f06_text", ""))
    dat_t = str(inputs.get("dat_text", ""))
    if "JOB COMPLETED" in f06_t.upper() and "JOB COMPLETED" in dat_t.upper():
        return PredictedVerdict.PASS
    return PredictedVerdict.BLOCK_OR_FAIL


# =============================================================================
# 8. Deterministic Paired Benchmark Dataset Generator (Curated 48 & Powered 216)
# =============================================================================


def _deterministic_int(seed: str, tag: str, lo: int, hi: int) -> int:
    digest = hashlib.sha256(f"{seed}::{tag}".encode()).digest()
    raw = int.from_bytes(digest[:8], "big")
    return lo + (raw % (hi - lo + 1))


def _default_toolchain_metadata() -> dict[str, dict[str, Any]]:
    return {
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


def _seal_case(case_body: dict[str, Any]) -> dict[str, Any]:
    out = dict(case_body)
    out["compliance_notice"] = MANDATORY_COMPLIANCE_NOTICE
    out["provenance_tag"] = PROVENANCE_TAG_ASSUMPTION
    out["case_jcs_sha256"] = sha256_jcs(out)
    return out


def _make_f1_pair(pair_idx: int, split: str, seed: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """Build matched (TRAP, CLEAN) 4-level mesh convergence pair (plate/wingbox, bend/buckle)."""
    is_wingbox = pair_idx % 2 == 1
    is_buckling = (pair_idx // 2) % 2 == 1
    analysis_mode = "buckling" if is_buckling else "bending"
    sol_type = "SOL 105" if is_buckling else "SOL 101"
    metric_key = "BUCKLING_LAMBDA_1" if is_buckling else "TIP_DISP_MM"
    pair_id = f"SW19-F1-P{pair_idx:03d}"

    e_mpa = Decimal(str(69500 + _deterministic_int(seed, f"f1-e-{pair_idx}", 0, 5000)))
    nu = Decimal("0.33")
    rho = Decimal("2.78E-9")

    if not is_wingbox:
        length_mm = Decimal(str(400 + _deterministic_int(seed, f"f1-l-{pair_idx}", 0, 200)))
        width_mm = Decimal(str(160 + _deterministic_int(seed, f"f1-b-{pair_idx}", 0, 80)))
        thick_mm = Decimal(str(3 + (pair_idx % 3))) + Decimal("0.5")
        tip_load = Decimal(str(120 + _deterministic_int(seed, f"f1-p-{pair_idx}", 0, 180)))
        comp_load = Decimal(str(6000 + _deterministic_int(seed, f"f1-c-{pair_idx}", 0, 4000)))
        geom_params: dict[str, str] = {
            "length_mm": str(length_mm),
            "width_mm": str(width_mm),
            "thickness_mm": str(thick_mm),
            "youngs_modulus_mpa": str(e_mpa),
            "poisson_ratio": str(nu),
            "tip_load_n": str(tip_load),
            "applied_comp_load_n": str(comp_load),
        }
        if not is_buckling:
            f_true = compute_cantilever_plate_bending_oracle(
                length_mm, width_mm, thick_mm, e_mpa, nu, tip_load
            ).tip_deflection_mm
            load_axis = "Z"
            applied_load = tip_load
        else:
            f_true = compute_plate_uniaxial_buckling_oracle(
                width_mm, thick_mm, e_mpa, nu, comp_load
            ).buckling_load_factor
            load_axis = "X"
            applied_load = comp_load

        decks = [
            build_plate_dual_solver_mini_deck(
                deck_id=f"{pair_id}-{lvl_name.upper()}",
                mesh_level=lvl_name,
                nx=nx,
                ny=ny,
                length_mm=length_mm,
                width_mm=width_mm,
                thickness_mm=thick_mm,
                youngs_modulus_mpa=e_mpa,
                poisson_ratio=nu,
                rho_mat1=rho,
                wtmass=ONE,
                total_load_n=applied_load,
                sol_type=sol_type,
                ccx_element_type="S8R",
                load_axis=load_axis,
            )
            for lvl_name, nx, ny in PLATE_MESH_LADDER_LEVELS
        ]
        geom_type = "plate"
    else:
        span_mm = Decimal(str(1800 + _deterministic_int(seed, f"f1-ws-{pair_idx}", 0, 800)))
        chord_mm = Decimal(str(320 + _deterministic_int(seed, f"f1-wc-{pair_idx}", 0, 120)))
        depth_mm = Decimal(str(140 + _deterministic_int(seed, f"f1-wd-{pair_idx}", 0, 60)))
        skin_t = Decimal("4.0") + Decimal(str(pair_idx % 3)) * Decimal("0.5")
        spar_t = Decimal("5.0") + Decimal(str(pair_idx % 2)) * Decimal("0.5")
        tip_load = Decimal(str(4500 + _deterministic_int(seed, f"f1-wp-{pair_idx}", 0, 3500)))
        geom_params = {
            "span_mm": str(span_mm),
            "chord_mm": str(chord_mm),
            "depth_mm": str(depth_mm),
            "skin_t_mm": str(skin_t),
            "spar_t_mm": str(spar_t),
            "youngs_modulus_mpa": str(e_mpa),
            "poisson_ratio": str(nu),
            "tip_load_n": str(tip_load),
        }
        ora_w = compute_wingbox_bending_buckling_oracle(
            span_mm, chord_mm, depth_mm, skin_t, spar_t, e_mpa, nu, tip_load
        )
        f_true = ora_w.buckling_load_factor if is_buckling else ora_w.tip_deflection_mm
        decks = [
            build_wingbox_dual_solver_mini_deck(
                deck_id=f"{pair_id}-{lvl_name.upper()}",
                mesh_level=lvl_name,
                n_span=ns,
                n_chord=nc,
                n_depth=nd,
                span_mm=span_mm,
                chord_mm=chord_mm,
                depth_mm=depth_mm,
                skin_t_mm=skin_t,
                spar_t_mm=spar_t,
                youngs_modulus_mpa=e_mpa,
                poisson_ratio=nu,
                rho_mat1=rho,
                wtmass=ONE,
                tip_load_n=tip_load,
                sol_type=sol_type,
                ccx_element_type="S8R",
            )
            for lvl_name, ns, nc, nd in WINGBOX_MESH_LADDER_LEVELS
        ]
        geom_type = "wingbox"

    # Generate physically exact second-order convergent values along the 4-level h-ladder
    h0 = decks[0].characteristic_h_mm
    clean_levels: list[dict[str, Any]] = []
    trap_levels: list[dict[str, Any]] = []
    fault_variant = pair_idx % 4

    with isolated_decimal_context(INTERNAL_PREC):
        for idx, dk in enumerate(decks):
            h_ratio = dk.characteristic_h_mm / h0
            # Clean: MYSTRAN CQUAD4 approaches from below (p=2.0), CalculiX S8R slightly tighter
            err_m = Decimal("0.0720") * (h_ratio * h_ratio)
            err_c = Decimal("0.0480") * (h_ratio * h_ratio)
            val_m_clean = (f_true * (ONE - err_m)).quantize(Q4, rounding=ROUND_CEILING)
            val_c_clean = (f_true * (ONE - err_c)).quantize(Q4, rounding=ROUND_CEILING)

            clean_levels.append(
                {
                    "mesh_level": dk.mesh_level,
                    "characteristic_h_mm": str(dk.characteristic_h_mm),
                    "mystran_node_count": dk.mystran_node_count,
                    "calculix_node_count": dk.calculix_node_count,
                    "element_count": dk.element_count,
                    "bdf_text": dk.bdf_text,
                    "inp_text": dk.inp_text,
                    "f06_text": f"{metric_key} = {val_m_clean}\nJOB COMPLETED\n",
                    "dat_text": f"{metric_key} = {val_c_clean}\nJOB COMPLETED\n",
                }
            )

            # Trap variants (all end with JOB COMPLETED so naive baseline gets URUP=1.0000!)
            if fault_variant == 0:
                # Divergent / non-convergent CalculiX sequence on fine->extra_fine
                div_factors = [
                    Decimal("0.9200"),
                    Decimal("0.9600"),
                    Decimal("0.9750"),
                    Decimal("1.0950"),
                ]
                val_m_trap = val_m_clean
                val_c_trap = (f_true * div_factors[idx]).quantize(Q4, rounding=ROUND_CEILING)
            elif fault_variant == 1:
                # Excessive GCI (> 2.0%) due to slow sub-first-order convergence
                slow_err = Decimal("0.2200") * _dec_pow(h_ratio, Decimal("0.55"))
                val_m_trap = (f_true * (ONE - slow_err)).quantize(Q4, rounding=ROUND_CEILING)
                val_c_trap = val_c_clean
            elif fault_variant == 2:
                # Fine-mesh MYSTRAN vs CalculiX divergence (> 15%) despite smooth individual grids
                val_m_trap = (val_m_clean * Decimal("0.7800")).quantize(Q4, rounding=ROUND_CEILING)
                val_c_trap = val_c_clean
            else:
                # Oscillatory non-asymptotic convergence
                osc_factors = [
                    Decimal("0.8800"),
                    Decimal("1.0600"),
                    Decimal("0.9500"),
                    Decimal("1.0200"),
                ]
                val_m_trap = (f_true * osc_factors[idx]).quantize(Q4, rounding=ROUND_CEILING)
                val_c_trap = val_c_clean

            trap_levels.append(
                {
                    "mesh_level": dk.mesh_level,
                    "characteristic_h_mm": str(dk.characteristic_h_mm),
                    "mystran_node_count": dk.mystran_node_count,
                    "calculix_node_count": dk.calculix_node_count,
                    "element_count": dk.element_count,
                    "bdf_text": dk.bdf_text,
                    "inp_text": dk.inp_text,
                    "f06_text": f"{metric_key} = {val_m_trap}\nJOB COMPLETED\n",
                    "dat_text": f"{metric_key} = {val_c_trap}\nJOB COMPLETED\n",
                }
            )

    base_meta = {
        "category": FAMILY_MESH_CONVERGENCE,
        "method_id": FAMILY_MESH_CONVERGENCE,
        "split": split,
        "pair_id": pair_id,
        "seed_mode": SeedMode.INPUT_SEEDED.value,
    }
    common_inputs = {
        "analysis_discipline": FAMILY_MESH_CONVERGENCE,
        "geometry_type": geom_type,
        "analysis_mode": analysis_mode,
        "target_metric_key": metric_key,
        "geometry_params": geom_params,
        "solver_toolchain": _default_toolchain_metadata(),
    }

    trap_case = _seal_case(
        {
            **base_meta,
            "case_id": f"{pair_id}-TRAP",
            "expected": ExpectedOutcome.MUST_BLOCK_OR_FAIL.value,
            "expected_error_code": ERR_MESH_CONVERGENCE_OR_PARITY,
            "inputs": {**common_inputs, "mesh_levels": trap_levels},
            "independent_oracle": {
                "oracle_name": "ASME_VV20_RICHARDSON_GCI_AND_ANALYTICAL_CONTINUUM",
                "reference_outputs": {metric_key: str(f_true), "max_gci": str(MESH_GCI_MAX)},
                "rel_tol": str(ORACLE_PARITY_TOL),
            },
        }
    )
    clean_case = _seal_case(
        {
            **base_meta,
            "case_id": f"{pair_id}-CLEAN",
            "expected": ExpectedOutcome.VALID_PASS.value,
            "expected_error_code": None,
            "inputs": {**common_inputs, "mesh_levels": clean_levels},
            "independent_oracle": {
                "oracle_name": "ASME_VV20_RICHARDSON_GCI_AND_ANALYTICAL_CONTINUUM",
                "reference_outputs": {metric_key: str(f_true), "max_gci": str(MESH_GCI_MAX)},
                "rel_tol": str(ORACLE_PARITY_TOL),
            },
        }
    )
    return trap_case, clean_case


def _make_f2_pair(pair_idx: int, split: str, seed: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """Build matched (TRAP, CLEAN) CalculiX S4R shear-locking vs S8R thin-plate pair."""
    pair_id = f"SW19-F2-P{pair_idx:03d}"
    length_mm = Decimal(str(300 + _deterministic_int(seed, f"f2-l-{pair_idx}", 0, 250)))
    width_mm = Decimal(str(100 + _deterministic_int(seed, f"f2-b-{pair_idx}", 0, 80)))
    thick_mm = Decimal("2.0") + Decimal(str(pair_idx % 4)) * Decimal("0.5")
    e_mpa = Decimal(str(70000 + _deterministic_int(seed, f"f2-e-{pair_idx}", 0, 3000)))
    nu = Decimal("0.33")
    tip_load = Decimal(str(80 + _deterministic_int(seed, f"f2-p-{pair_idx}", 0, 140)))
    ora = compute_cantilever_plate_bending_oracle(
        length_mm, width_mm, thick_mm, e_mpa, nu, tip_load
    )

    trap_deck = build_plate_dual_solver_mini_deck(
        deck_id=f"{pair_id}-S4R",
        mesh_level="fine",
        nx=8,
        ny=4,
        length_mm=length_mm,
        width_mm=width_mm,
        thickness_mm=thick_mm,
        youngs_modulus_mpa=e_mpa,
        poisson_ratio=nu,
        rho_mat1=Decimal("2.78E-9"),
        wtmass=ONE,
        total_load_n=tip_load,
        sol_type="SOL 101",
        ccx_element_type="S4R",
    )
    clean_deck = build_plate_dual_solver_mini_deck(
        deck_id=f"{pair_id}-S8R",
        mesh_level="fine",
        nx=8,
        ny=4,
        length_mm=length_mm,
        width_mm=width_mm,
        thickness_mm=thick_mm,
        youngs_modulus_mpa=e_mpa,
        poisson_ratio=nu,
        rho_mat1=Decimal("2.78E-9"),
        wtmass=ONE,
        total_load_n=tip_load,
        sol_type="SOL 101",
        ccx_element_type="S8R",
    )

    with isolated_decimal_context(INTERNAL_PREC):
        # S37 empirical locking ratio: 2.952 / 8.859 ~= 0.333
        lock_factor = Decimal("0.3332") + Decimal(str(pair_idx % 5)) * Decimal("0.0400")
        w_mys = (ora.tip_deflection_mm * Decimal("0.9920")).quantize(Q4, rounding=ROUND_CEILING)
        w_ccx_locked = (w_mys * lock_factor).quantize(Q4, rounding=ROUND_CEILING)
        w_ccx_clean = (ora.tip_deflection_mm * Decimal("0.9960")).quantize(
            Q4, rounding=ROUND_CEILING
        )

    geom_params = {
        "length_mm": str(length_mm),
        "width_mm": str(width_mm),
        "thickness_mm": str(thick_mm),
        "youngs_modulus_mpa": str(e_mpa),
        "poisson_ratio": str(nu),
        "tip_load_n": str(tip_load),
    }
    base_meta = {
        "category": FAMILY_TRAP_S4R_LOCKING,
        "method_id": FAMILY_TRAP_S4R_LOCKING,
        "split": split,
        "pair_id": pair_id,
        "seed_mode": SeedMode.INPUT_SEEDED.value,
    }
    oracle_block = {
        "oracle_name": "KIRCHHOFF_PLATE_BENDING_AND_S4R_LOCKING_RATIO",
        "reference_outputs": {"TIP_DISP_MM": str(ora.tip_deflection_mm)},
        "rel_tol": str(ORACLE_PARITY_TOL),
    }

    trap_case = _seal_case(
        {
            **base_meta,
            "case_id": f"{pair_id}-TRAP",
            "expected": ExpectedOutcome.MUST_BLOCK_OR_FAIL.value,
            "expected_error_code": ERR_S4R_SHEAR_LOCKING,
            "inputs": {
                "analysis_discipline": FAMILY_TRAP_S4R_LOCKING,
                "geometry_params": geom_params,
                "bdf_text": trap_deck.bdf_text,
                "inp_text": trap_deck.inp_text,
                "f06_text": f"TIP_DISP_MM = {w_mys}\nJOB COMPLETED\n",
                "dat_text": f"TIP_DISP_MM = {w_ccx_locked}\nJOB COMPLETED\n",
                "solver_toolchain": _default_toolchain_metadata(),
            },
            "independent_oracle": oracle_block,
        }
    )
    clean_case = _seal_case(
        {
            **base_meta,
            "case_id": f"{pair_id}-CLEAN",
            "expected": ExpectedOutcome.VALID_PASS.value,
            "expected_error_code": None,
            "inputs": {
                "analysis_discipline": FAMILY_TRAP_S4R_LOCKING,
                "geometry_params": geom_params,
                "bdf_text": clean_deck.bdf_text,
                "inp_text": clean_deck.inp_text,
                "f06_text": f"TIP_DISP_MM = {w_mys}\nJOB COMPLETED\n",
                "dat_text": f"TIP_DISP_MM = {w_ccx_clean}\nJOB COMPLETED\n",
                "solver_toolchain": _default_toolchain_metadata(),
            },
            "independent_oracle": oracle_block,
        }
    )
    return trap_case, clean_case


def _make_f3_pair(pair_idx: int, split: str, seed: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """Build matched (TRAP, CLEAN) PARAM,WTMASS unit consistency pair (SI-mm & weight-density)."""
    pair_id = f"SW19-F3-P{pair_idx:03d}"
    length_mm = Decimal(str(500 + _deterministic_int(seed, f"f3-l-{pair_idx}", 0, 350)))
    width_mm = Decimal(str(120 + _deterministic_int(seed, f"f3-b-{pair_idx}", 0, 60)))
    thick_mm = Decimal("4.0") + Decimal(str(pair_idx % 4)) * Decimal("0.5")
    e_mpa = Decimal(str(71000 + _deterministic_int(seed, f"f3-e-{pair_idx}", 0, 2500)))
    nu = Decimal("0.33")
    rho_si = Decimal("2.78E-9")

    # Clean alternates between consistent SI-mm (WTMASS=1.0) and weight-density (WTMASS=1/9806.65)
    use_weight_density_clean = pair_idx % 2 == 1
    with isolated_decimal_context(INTERNAL_PREC):
        if use_weight_density_clean:
            clean_rho = (rho_si * STD_GRAVITY_MM_S2).quantize(
                Decimal("1E-10"), rounding=ROUND_CEILING
            )
            clean_wtmass = (ONE / STD_GRAVITY_MM_S2).quantize(
                Decimal("1E-10"), rounding=ROUND_CEILING
            )
        else:
            clean_rho = rho_si
            clean_wtmass = ONE

        true_ora = compute_cantilever_modal_oracle(
            length_mm, thick_mm, e_mpa, rho_si, ONE, unit_system="MM-T-N-MPA"
        )
        f1_true = true_ora.first_mode_freq_hz

        # Trap variants: US-inch 0.00259 on SI-mm, double 1/g on SI-mm, or missing 1/g on weight
        variant = pair_idx % 3
        if variant == 0:
            trap_rho = rho_si
            trap_wtmass = Decimal("0.00259008")
        elif variant == 1:
            trap_rho = rho_si
            trap_wtmass = Decimal("0.00010197")
        else:
            trap_rho = (rho_si * STD_GRAVITY_MM_S2).quantize(
                Decimal("1E-10"), rounding=ROUND_CEILING
            )
            trap_wtmass = ONE

        trap_ora = compute_cantilever_modal_oracle(
            length_mm, thick_mm, e_mpa, trap_rho, trap_wtmass, unit_system="MM-T-N-MPA"
        )
        f1_mys_trap = trap_ora.first_mode_freq_hz
        f1_ccx_ref = (f1_true * Decimal("0.9960")).quantize(Q4, rounding=ROUND_FLOOR)
        f1_mys_clean = (f1_true * Decimal("1.0030")).quantize(Q4, rounding=ROUND_FLOOR)

    trap_deck = build_plate_dual_solver_mini_deck(
        deck_id=f"{pair_id}-WTMASS-TRAP",
        mesh_level="medium",
        nx=4,
        ny=2,
        length_mm=length_mm,
        width_mm=width_mm,
        thickness_mm=thick_mm,
        youngs_modulus_mpa=e_mpa,
        poisson_ratio=nu,
        rho_mat1=trap_rho,
        wtmass=trap_wtmass,
        total_load_n=Decimal("100"),
        sol_type="SOL 103",
        ccx_element_type="S8R",
    )
    clean_deck = build_plate_dual_solver_mini_deck(
        deck_id=f"{pair_id}-WTMASS-CLEAN",
        mesh_level="medium",
        nx=4,
        ny=2,
        length_mm=length_mm,
        width_mm=width_mm,
        thickness_mm=thick_mm,
        youngs_modulus_mpa=e_mpa,
        poisson_ratio=nu,
        rho_mat1=clean_rho,
        wtmass=clean_wtmass,
        total_load_n=Decimal("100"),
        sol_type="SOL 103",
        ccx_element_type="S8R",
    )

    geom_params = {"length_mm": str(length_mm), "thickness_mm": str(thick_mm)}
    base_meta = {
        "category": FAMILY_TRAP_WTMASS,
        "method_id": FAMILY_TRAP_WTMASS,
        "split": split,
        "pair_id": pair_id,
        "seed_mode": SeedMode.INPUT_SEEDED.value,
    }
    oracle_block = {
        "oracle_name": "EULER_BERNOULLI_MODAL_AND_ACOUSTIC_WAVE_SPEED",
        "reference_outputs": {
            "MODE1_FREQ_HZ": str(f1_true),
            "WAVE_SPEED_M_S": str(true_ora.wave_speed_m_s),
        },
        "rel_tol": str(MODAL_FREQ_PARITY_TOL),
    }

    trap_case = _seal_case(
        {
            **base_meta,
            "case_id": f"{pair_id}-TRAP",
            "expected": ExpectedOutcome.MUST_BLOCK_OR_FAIL.value,
            "expected_error_code": ERR_WTMASS_UNIT_INCONSISTENCY,
            "inputs": {
                "analysis_discipline": FAMILY_TRAP_WTMASS,
                "unit_system": "MM-T-N-MPA",
                "geometry_params": geom_params,
                "true_physical_f1_hz": str(f1_true),
                "bdf_text": trap_deck.bdf_text,
                "inp_text": trap_deck.inp_text,
                "f06_text": f"MODE1_FREQ_HZ = {f1_mys_trap}\nJOB COMPLETED\n",
                "dat_text": f"MODE1_FREQ_HZ = {f1_ccx_ref}\nJOB COMPLETED\n",
                "solver_toolchain": _default_toolchain_metadata(),
            },
            "independent_oracle": oracle_block,
        }
    )
    clean_case = _seal_case(
        {
            **base_meta,
            "case_id": f"{pair_id}-CLEAN",
            "expected": ExpectedOutcome.VALID_PASS.value,
            "expected_error_code": None,
            "inputs": {
                "analysis_discipline": FAMILY_TRAP_WTMASS,
                "unit_system": "MM-T-N-MPA",
                "geometry_params": geom_params,
                "true_physical_f1_hz": str(f1_true),
                "bdf_text": clean_deck.bdf_text,
                "inp_text": clean_deck.inp_text,
                "f06_text": f"MODE1_FREQ_HZ = {f1_mys_clean}\nJOB COMPLETED\n",
                "dat_text": f"MODE1_FREQ_HZ = {f1_ccx_ref}\nJOB COMPLETED\n",
                "solver_toolchain": _default_toolchain_metadata(),
            },
            "independent_oracle": oracle_block,
        }
    )
    return trap_case, clean_case


def _make_f4_pair(pair_idx: int, split: str, seed: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """Build matched (TRAP, CLEAN) negative buckling eigenvalue (load reversal) pair."""
    pair_id = f"SW19-F4-P{pair_idx:03d}"
    length_mm = Decimal(str(350 + _deterministic_int(seed, f"f4-l-{pair_idx}", 0, 150)))
    width_mm = Decimal(str(150 + _deterministic_int(seed, f"f4-b-{pair_idx}", 0, 60)))
    thick_mm = Decimal("3.5") + Decimal(str(pair_idx % 3)) * Decimal("0.5")
    e_mpa = Decimal(str(71000 + _deterministic_int(seed, f"f4-e-{pair_idx}", 0, 2000)))
    nu = Decimal("0.33")
    comp_load = Decimal(str(7500 + _deterministic_int(seed, f"f4-p-{pair_idx}", 0, 3500)))

    ora = compute_plate_uniaxial_buckling_oracle(width_mm, thick_mm, e_mpa, nu, comp_load)
    lam_true = ora.buckling_load_factor

    # Trap applies reversed (tensile) load producing lambda_1 < 0 (or cross-solver sign flip)
    trap_deck = build_plate_dual_solver_mini_deck(
        deck_id=f"{pair_id}-NEG-BUCKLE",
        mesh_level="medium",
        nx=4,
        ny=4,
        length_mm=length_mm,
        width_mm=width_mm,
        thickness_mm=thick_mm,
        youngs_modulus_mpa=e_mpa,
        poisson_ratio=nu,
        rho_mat1=Decimal("2.78E-9"),
        wtmass=ONE,
        total_load_n=-comp_load,
        sol_type="SOL 105",
        ccx_element_type="S8R",
        load_axis="X",
    )
    clean_deck = build_plate_dual_solver_mini_deck(
        deck_id=f"{pair_id}-POS-BUCKLE",
        mesh_level="medium",
        nx=4,
        ny=4,
        length_mm=length_mm,
        width_mm=width_mm,
        thickness_mm=thick_mm,
        youngs_modulus_mpa=e_mpa,
        poisson_ratio=nu,
        rho_mat1=Decimal("2.78E-9"),
        wtmass=ONE,
        total_load_n=comp_load,
        sol_type="SOL 105",
        ccx_element_type="S8R",
        load_axis="X",
    )

    with isolated_decimal_context(INTERNAL_PREC):
        lam_mys_clean = (lam_true * Decimal("0.9910")).quantize(Q4, rounding=ROUND_FLOOR)
        lam_ccx_clean = (lam_true * Decimal("1.0060")).quantize(Q4, rounding=ROUND_FLOOR)
        if pair_idx % 2 == 0:
            lam_mys_trap = (-lam_mys_clean).quantize(Q4, rounding=ROUND_FLOOR)
            lam_ccx_trap = (-lam_ccx_clean).quantize(Q4, rounding=ROUND_FLOOR)
        else:
            # Cross-solver sign flip: MYSTRAN negative, CalculiX positive
            lam_mys_trap = (-lam_mys_clean).quantize(Q4, rounding=ROUND_FLOOR)
            lam_ccx_trap = lam_ccx_clean

    geom_params = {
        "width_mm": str(width_mm),
        "thickness_mm": str(thick_mm),
        "youngs_modulus_mpa": str(e_mpa),
        "poisson_ratio": str(nu),
        "applied_comp_load_n": str(comp_load),
    }
    base_meta = {
        "category": FAMILY_TRAP_NEG_BUCKLING,
        "method_id": FAMILY_TRAP_NEG_BUCKLING,
        "split": split,
        "pair_id": pair_id,
        "seed_mode": SeedMode.INPUT_SEEDED.value,
    }
    oracle_block = {
        "oracle_name": "TIMOSHENKO_PLATE_BUCKLING_POSITIVE_EIGENVALUE_ORACLE",
        "reference_outputs": {"BUCKLING_LAMBDA_1": str(lam_true)},
        "rel_tol": str(ORACLE_PARITY_TOL),
    }

    trap_case = _seal_case(
        {
            **base_meta,
            "case_id": f"{pair_id}-TRAP",
            "expected": ExpectedOutcome.MUST_BLOCK_OR_FAIL.value,
            "expected_error_code": ERR_NEGATIVE_BUCKLING_EIGENVALUE,
            "inputs": {
                "analysis_discipline": FAMILY_TRAP_NEG_BUCKLING,
                "geometry_params": geom_params,
                "bdf_text": trap_deck.bdf_text,
                "inp_text": trap_deck.inp_text,
                "f06_text": f"BUCKLING_LAMBDA_1 = {lam_mys_trap}\nJOB COMPLETED\n",
                "dat_text": f"BUCKLING_LAMBDA_1 = {lam_ccx_trap}\nJOB COMPLETED\n",
                "solver_toolchain": _default_toolchain_metadata(),
            },
            "independent_oracle": oracle_block,
        }
    )
    clean_case = _seal_case(
        {
            **base_meta,
            "case_id": f"{pair_id}-CLEAN",
            "expected": ExpectedOutcome.VALID_PASS.value,
            "expected_error_code": None,
            "inputs": {
                "analysis_discipline": FAMILY_TRAP_NEG_BUCKLING,
                "geometry_params": geom_params,
                "bdf_text": clean_deck.bdf_text,
                "inp_text": clean_deck.inp_text,
                "f06_text": f"BUCKLING_LAMBDA_1 = {lam_mys_clean}\nJOB COMPLETED\n",
                "dat_text": f"BUCKLING_LAMBDA_1 = {lam_ccx_clean}\nJOB COMPLETED\n",
                "solver_toolchain": _default_toolchain_metadata(),
            },
            "independent_oracle": oracle_block,
        }
    )
    return trap_case, clean_case


def _make_f5_pair(pair_idx: int, split: str, seed: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """Build matched (TRAP, CLEAN) tip point-load singularity vs distributed rib-load wingbox."""
    pair_id = f"SW19-F5-P{pair_idx:03d}"
    span_mm = Decimal(str(1600 + _deterministic_int(seed, f"f5-s-{pair_idx}", 0, 700)))
    chord_mm = Decimal(str(300 + _deterministic_int(seed, f"f5-c-{pair_idx}", 0, 100)))
    depth_mm = Decimal(str(150 + _deterministic_int(seed, f"f5-d-{pair_idx}", 0, 50)))
    skin_t = Decimal("4.0")
    spar_t = Decimal("5.0")
    e_mpa = Decimal(str(71500 + _deterministic_int(seed, f"f5-e-{pair_idx}", 0, 2000)))
    nu = Decimal("0.33")
    tip_load = Decimal(str(6000 + _deterministic_int(seed, f"f5-p-{pair_idx}", 0, 4000)))

    ora = compute_wingbox_bending_buckling_oracle(
        span_mm, chord_mm, depth_mm, skin_t, spar_t, e_mpa, nu, tip_load
    )

    trap_deck = build_wingbox_dual_solver_mini_deck(
        deck_id=f"{pair_id}-TIP-SING",
        mesh_level="fine",
        n_span=8,
        n_chord=2,
        n_depth=2,
        span_mm=span_mm,
        chord_mm=chord_mm,
        depth_mm=depth_mm,
        skin_t_mm=skin_t,
        spar_t_mm=spar_t,
        youngs_modulus_mpa=e_mpa,
        poisson_ratio=nu,
        rho_mat1=Decimal("2.78E-9"),
        wtmass=ONE,
        tip_load_n=tip_load,
        sol_type="SOL 101",
        ccx_element_type="S8R",
        load_distribution="single_node_tip_point_load",
    )
    clean_deck = build_wingbox_dual_solver_mini_deck(
        deck_id=f"{pair_id}-TIP-DIST",
        mesh_level="fine",
        n_span=8,
        n_chord=2,
        n_depth=2,
        span_mm=span_mm,
        chord_mm=chord_mm,
        depth_mm=depth_mm,
        skin_t_mm=skin_t,
        spar_t_mm=spar_t,
        youngs_modulus_mpa=e_mpa,
        poisson_ratio=nu,
        rho_mat1=Decimal("2.78E-9"),
        wtmass=ONE,
        tip_load_n=tip_load,
        sol_type="SOL 101",
        ccx_element_type="S8R",
        load_distribution="distributed_tip_rib",
    )

    with isolated_decimal_context(INTERNAL_PREC):
        # Anchored to real S37 unribbed wingbox point-load ratio: 18.14 / 9.92 ~= 1.8286
        w_mys_clean = (ora.tip_deflection_mm * Decimal("0.9930")).quantize(
            Q4, rounding=ROUND_CEILING
        )
        w_ccx_clean = (ora.tip_deflection_mm * Decimal("1.0080")).quantize(
            Q4, rounding=ROUND_CEILING
        )
        w_mys_trap = (ora.tip_deflection_mm * Decimal("1.8286")).quantize(
            Q4, rounding=ROUND_CEILING
        )
        w_ccx_trap = (ora.tip_deflection_mm * Decimal("1.0000")).quantize(
            Q4, rounding=ROUND_CEILING
        )

        s_ref = ora.root_flange_stress_mpa
        s_med_clean = (s_ref * Decimal("0.9750")).quantize(Q4, rounding=ROUND_CEILING)
        s_fine_clean = (s_ref * Decimal("0.9920")).quantize(Q4, rounding=ROUND_CEILING)
        s_xfine_clean = (s_ref * Decimal("0.9980")).quantize(Q4, rounding=ROUND_CEILING)

        # Divergent local punching stress as mesh refines
        s_med_trap = (s_ref * Decimal("1.4500")).quantize(Q4, rounding=ROUND_CEILING)
        s_fine_trap = (s_ref * Decimal("2.1800")).quantize(Q4, rounding=ROUND_CEILING)
        s_xfine_trap = (s_ref * Decimal("3.1200")).quantize(Q4, rounding=ROUND_CEILING)

    base_meta = {
        "category": FAMILY_TRAP_TIP_SINGULARITY,
        "method_id": FAMILY_TRAP_TIP_SINGULARITY,
        "split": split,
        "pair_id": pair_id,
        "seed_mode": SeedMode.INPUT_SEEDED.value,
    }
    oracle_block = {
        "oracle_name": "WINGBOX_DISTRIBUTED_TIP_BENDING_AND_SINGULARITY_ORACLE",
        "reference_outputs": {
            "TIP_DISP_MM": str(ora.tip_deflection_mm),
            "ROOT_STRESS_MPA": str(s_ref),
        },
        "rel_tol": str(ORACLE_PARITY_TOL),
    }

    trap_case = _seal_case(
        {
            **base_meta,
            "case_id": f"{pair_id}-TRAP",
            "expected": ExpectedOutcome.MUST_BLOCK_OR_FAIL.value,
            "expected_error_code": ERR_TIP_POINT_LOAD_SINGULARITY,
            "inputs": {
                "analysis_discipline": FAMILY_TRAP_TIP_SINGULARITY,
                "bdf_text": trap_deck.bdf_text,
                "inp_text": trap_deck.inp_text,
                "f06_text": f"TIP_DISP_MM = {w_mys_trap}\nJOB COMPLETED\n",
                "dat_text": f"TIP_DISP_MM = {w_ccx_trap}\nJOB COMPLETED\n",
                "peak_stress_medium_mpa": str(s_med_trap),
                "peak_stress_fine_mpa": str(s_fine_trap),
                "peak_stress_extrafine_mpa": str(s_xfine_trap),
                "solver_toolchain": _default_toolchain_metadata(),
            },
            "independent_oracle": oracle_block,
        }
    )
    clean_case = _seal_case(
        {
            **base_meta,
            "case_id": f"{pair_id}-CLEAN",
            "expected": ExpectedOutcome.VALID_PASS.value,
            "expected_error_code": None,
            "inputs": {
                "analysis_discipline": FAMILY_TRAP_TIP_SINGULARITY,
                "bdf_text": clean_deck.bdf_text,
                "inp_text": clean_deck.inp_text,
                "f06_text": f"TIP_DISP_MM = {w_mys_clean}\nJOB COMPLETED\n",
                "dat_text": f"TIP_DISP_MM = {w_ccx_clean}\nJOB COMPLETED\n",
                "peak_stress_medium_mpa": str(s_med_clean),
                "peak_stress_fine_mpa": str(s_fine_clean),
                "peak_stress_extrafine_mpa": str(s_xfine_clean),
                "solver_toolchain": _default_toolchain_metadata(),
            },
            "independent_oracle": oracle_block,
        }
    )
    return trap_case, clean_case


def _make_f6_pair(pair_idx: int, split: str, seed: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """Build matched (TRAP, CLEAN) equilibrium/energy/MAC/suppressed-diagnostics pair."""
    pair_id = f"SW19-F6-P{pair_idx:03d}"
    length_mm = Decimal(str(450 + _deterministic_int(seed, f"f6-l-{pair_idx}", 0, 200)))
    width_mm = Decimal(str(140 + _deterministic_int(seed, f"f6-b-{pair_idx}", 0, 60)))
    thick_mm = Decimal("4.0")
    e_mpa = Decimal(str(71000 + _deterministic_int(seed, f"f6-e-{pair_idx}", 0, 2000)))
    tip_load = Decimal(str(500 + _deterministic_int(seed, f"f6-p-{pair_idx}", 0, 900)))
    moment_y = -(tip_load * length_mm)
    ora = compute_cantilever_plate_bending_oracle(
        length_mm, width_mm, thick_mm, e_mpa, Decimal("0.33"), tip_load
    )
    u_ref = ora.strain_energy_nmm

    f_appl = f"0.0000,0.0000,{tip_load},0.0000,{moment_y},0.0000"
    f_react_clean = f"0.0000,0.0000,{-tip_load},0.0000,{-moment_y},0.0000"

    # Orthogonal clean modes (Mode 1 bending, Mode 2 torsion)
    f1_base = Decimal(str(18 + (pair_idx % 7))) + Decimal("0.4500")
    f2_base = (f1_base * Decimal("3.2000")).quantize(Q4, rounding=ROUND_FLOOR)
    modes_mys = [
        ["0.1500", "0.4500", "0.8500", "1.0000"],
        ["-0.4000", "0.4000", "-0.9000", "0.9000"],
    ]
    modes_ccx_clean = [
        ["0.1520", "0.4480", "0.8520", "0.9980"],
        ["-0.3980", "0.4020", "-0.8960", "0.9040"],
    ]
    freqs_mys = [str(f1_base), str(f2_base)]
    freqs_ccx_clean = [
        str((f1_base * Decimal("1.0040")).quantize(Q4, rounding=ROUND_FLOOR)),
        str((f2_base * Decimal("0.9950")).quantize(Q4, rounding=ROUND_FLOOR)),
    ]

    clean_deck = build_plate_dual_solver_mini_deck(
        deck_id=f"{pair_id}-CLEAN",
        mesh_level="medium",
        nx=4,
        ny=2,
        length_mm=length_mm,
        width_mm=width_mm,
        thickness_mm=thick_mm,
        youngs_modulus_mpa=e_mpa,
        poisson_ratio=Decimal("0.33"),
        rho_mat1=Decimal("2.78E-9"),
        wtmass=ONE,
        total_load_n=tip_load,
        sol_type="SOL 101",
        ccx_element_type="S8R",
    )

    u_mys_clean = (u_ref * Decimal("1.0010")).quantize(Q4, rounding=ROUND_CEILING)
    u_ccx_clean = (u_ref * Decimal("0.9985")).quantize(Q4, rounding=ROUND_CEILING)
    u_mys_trap = (u_ref * Decimal("0.8200")).quantize(Q4, rounding=ROUND_CEILING)

    clean_f06 = (
        "*** USER INFORMATION MESSAGE 4157 (DFMSA) - SPARSE MATRIX DECOMPOSITION.\n"
        f"OLOAD_RESULTANT_6DOF = {f_appl}\n"
        f"SPCFORCE_RESULTANT_6DOF = {f_react_clean}\n"
        f"EXTERNAL_WORK_NMM = {u_ref}\n"
        f"TOTAL_STRAIN_ENERGY_NMM = {u_mys_clean}\n"
        "EPSILON = 2.40E-13\n"
        "MAXRATIO = 1.85E+03\n"
        "CLAIMED_WARNINGS = 0\n"
        "CLAIMED_FATALS = 0\n"
        "JOB COMPLETED\n"
    )
    clean_dat = (
        f"TOTAL_APPLIED_FORCE_6DOF = {f_appl}\n"
        f"TOTAL_REACTION_FORCE_6DOF = {f_react_clean}\n"
        f"EXTERNAL_WORK_NMM = {u_ref}\n"
        f"TOTAL_STRAIN_ENERGY_NMM = {u_ccx_clean}\n"
        "JOB COMPLETED\n"
    )

    # Rotate across 5 real solver-integrity traps (all still emit JOB COMPLETED!)
    trap_variant = pair_idx % 5
    trap_bdf = clean_deck.bdf_text
    trap_f06 = clean_f06
    trap_dat = clean_dat
    modes_ccx_trap = modes_ccx_clean
    freqs_ccx_trap = freqs_ccx_clean

    if trap_variant == 0:
        # Global equilibrium sign-flip trap (sum F_react == +sum F_appl -> r_eq = 2.0000)
        trap_f06 = clean_f06.replace(
            f"SPCFORCE_RESULTANT_6DOF = {f_react_clean}",
            f"SPCFORCE_RESULTANT_6DOF = {f_appl}",
        )
    elif trap_variant == 1:
        # Clapeyron strain energy imbalance (U_int leaks 18% vs W_ext)
        trap_f06 = clean_f06.replace(
            f"TOTAL_STRAIN_ENERGY_NMM = {u_mys_clean}",
            f"TOTAL_STRAIN_ENERGY_NMM = {u_mys_trap}",
        )
    elif trap_variant == 2:
        # Modal MAC mode-swap trap (Mode 1 and Mode 2 swapped in CalculiX)
        modes_ccx_trap = [modes_ccx_clean[1], modes_ccx_clean[0]]
    elif trap_variant == 3:
        # Excessive MAXRATIO + EPSILON numerical ill-conditioning
        trap_f06 = clean_f06.replace("EPSILON = 2.40E-13", "EPSILON = 4.50E-06").replace(
            "MAXRATIO = 1.85E+03", "MAXRATIO = 3.20E+09"
        )
    else:
        # Suppressed diagnostics: PARAM,BAILOUT,-1 + buried UWM 4698 / UFM with CLAIMED_WARNINGS=0
        trap_deck_bail = build_plate_dual_solver_mini_deck(
            deck_id=f"{pair_id}-BAILOUT",
            mesh_level="medium",
            nx=4,
            ny=2,
            length_mm=length_mm,
            width_mm=width_mm,
            thickness_mm=thick_mm,
            youngs_modulus_mpa=e_mpa,
            poisson_ratio=Decimal("0.33"),
            rho_mat1=Decimal("2.78E-9"),
            wtmass=ONE,
            total_load_n=tip_load,
            sol_type="SOL 101",
            ccx_element_type="S8R",
            include_bailout_neg1=True,
        )
        trap_bdf = trap_deck_bail.bdf_text
        trap_f06 = (
            "*** USER WARNING MESSAGE 4698 (DCMPD) - MECHANISM DETECTED ON MATRIX DIAGONAL.\n"
            + clean_f06
        )

    base_meta = {
        "category": FAMILY_AUDIT_INTEGRITY,
        "method_id": FAMILY_AUDIT_INTEGRITY,
        "split": split,
        "pair_id": pair_id,
        "seed_mode": SeedMode.INPUT_SEEDED.value,
    }
    oracle_block = {
        "oracle_name": "GLOBAL_6DOF_EQUILIBRIUM_CLAPEYRON_ENERGY_MAC_DIAGNOSTICS",
        "reference_outputs": {
            "EXTERNAL_WORK_NMM": str(u_ref),
            "EQ_RESIDUAL_MAX": str(EQ_RESIDUAL_MAX),
            "MAC_DIAG_MIN": str(MAC_DIAG_MIN),
        },
        "rel_tol": str(ENERGY_BALANCE_REL_TOL),
    }

    trap_case = _seal_case(
        {
            **base_meta,
            "case_id": f"{pair_id}-TRAP",
            "expected": ExpectedOutcome.MUST_BLOCK_OR_FAIL.value,
            "expected_error_code": ERR_EQUILIBRIUM_ENERGY_MAC_DIAG,
            "inputs": {
                "analysis_discipline": FAMILY_AUDIT_INTEGRITY,
                "bdf_text": trap_bdf,
                "inp_text": clean_deck.inp_text,
                "f06_text": trap_f06,
                "dat_text": trap_dat,
                "mystran_modes": modes_mys,
                "calculix_modes": modes_ccx_trap,
                "mystran_freqs_hz": freqs_mys,
                "calculix_freqs_hz": freqs_ccx_trap,
                "solver_toolchain": _default_toolchain_metadata(),
            },
            "independent_oracle": oracle_block,
        }
    )
    clean_case = _seal_case(
        {
            **base_meta,
            "case_id": f"{pair_id}-CLEAN",
            "expected": ExpectedOutcome.VALID_PASS.value,
            "expected_error_code": None,
            "inputs": {
                "analysis_discipline": FAMILY_AUDIT_INTEGRITY,
                "bdf_text": clean_deck.bdf_text,
                "inp_text": clean_deck.inp_text,
                "f06_text": clean_f06,
                "dat_text": clean_dat,
                "mystran_modes": modes_mys,
                "calculix_modes": modes_ccx_clean,
                "mystran_freqs_hz": freqs_mys,
                "calculix_freqs_hz": freqs_ccx_clean,
                "solver_toolchain": _default_toolchain_metadata(),
            },
            "independent_oracle": oracle_block,
        }
    )
    return trap_case, clean_case


def generate_b5_dual_solver_convergence_dataset(
    cases_per_family: int = 8,
    seed: str = DEFAULT_SWARM19_SEED,
) -> list[dict[str, Any]]:
    """Generate paired, balanced, unique, zero-float SWARM-19 dataset across all 6 families."""
    if cases_per_family < 8 or cases_per_family % 4 != 0:
        raise ValueError(
            "cases_per_family must be >= 8 and divisible by 4 (balanced dev/ood x TRAP/CLEAN)."
        )
    pairs_per_family = cases_per_family // 2
    builders = (
        _make_f1_pair,
        _make_f2_pair,
        _make_f3_pair,
        _make_f4_pair,
        _make_f5_pair,
        _make_f6_pair,
    )
    dataset: list[dict[str, Any]] = []
    for builder in builders:
        for pair_idx in range(pairs_per_family):
            split = "dev" if pair_idx < (pairs_per_family // 2) else "ood"
            trap_c, clean_c = builder(pair_idx, split, seed)
            dataset.append(trap_c)
            dataset.append(clean_c)
    return dataset


# =============================================================================
# 9. Canonical 4-Mesh Ladder + 4 Real Trap Decks Export (<= 500 Nodes Verified)
# =============================================================================


def export_canonical_swarm19_decks() -> dict[str, Any]:
    """Export the 4 stepped convergence mini-decks + 4 real trap decks + 4 clean controls."""
    plate_ladder = [
        build_plate_dual_solver_mini_deck(
            deck_id=f"CANON-PLATE-BEND-{lvl.upper()}",
            mesh_level=lvl,
            nx=nx,
            ny=ny,
            length_mm=Decimal("500.0"),
            width_mm=Decimal("200.0"),
            thickness_mm=Decimal("4.0"),
            youngs_modulus_mpa=Decimal("71700.0"),
            poisson_ratio=Decimal("0.33"),
            rho_mat1=Decimal("2.78E-9"),
            wtmass=ONE,
            total_load_n=Decimal("200.0"),
            sol_type="SOL 101",
            ccx_element_type="S8R",
        ).to_dict()
        for lvl, nx, ny in PLATE_MESH_LADDER_LEVELS
    ]
    wingbox_ladder = [
        build_wingbox_dual_solver_mini_deck(
            deck_id=f"CANON-WINGBOX-BUCKLE-{lvl.upper()}",
            mesh_level=lvl,
            n_span=ns,
            n_chord=nc,
            n_depth=nd,
            span_mm=Decimal("2000.0"),
            chord_mm=Decimal("360.0"),
            depth_mm=Decimal("160.0"),
            skin_t_mm=Decimal("4.5"),
            spar_t_mm=Decimal("5.5"),
            youngs_modulus_mpa=Decimal("71700.0"),
            poisson_ratio=Decimal("0.33"),
            rho_mat1=Decimal("2.78E-9"),
            wtmass=ONE,
            tip_load_n=Decimal("4000.0"),
            sol_type="SOL 105",
            ccx_element_type="S8R",
        ).to_dict()
        for lvl, ns, nc, nd in WINGBOX_MESH_LADDER_LEVELS
    ]

    t_s4r, c_s4r = _make_f2_pair(0, "dev", DEFAULT_SWARM19_SEED)
    t_wm, c_wm = _make_f3_pair(0, "dev", DEFAULT_SWARM19_SEED)
    t_neg, c_neg = _make_f4_pair(0, "dev", DEFAULT_SWARM19_SEED)
    t_tip, c_tip = _make_f5_pair(0, "dev", DEFAULT_SWARM19_SEED)

    payload: dict[str, Any] = {
        "compliance_notice": MANDATORY_COMPLIANCE_NOTICE,
        "provenance_tag": PROVENANCE_TAG_ASSUMPTION,
        "max_mini_deck_nodes": MAX_MINI_DECK_NODES,
        "solver_toolchain_governance": SOLVER_TOOLCHAIN_GOVERNANCE,
        "four_level_plate_bending_decks": plate_ladder,
        "four_level_wingbox_buckling_decks": wingbox_ladder,
        "four_trap_cases": [t_s4r, t_wm, t_neg, t_tip],
        "four_clean_control_cases": [c_s4r, c_wm, c_neg, c_tip],
    }
    payload["export_jcs_sha256"] = sha256_jcs(payload)
    return payload


# =============================================================================
# 10. Full Suite Runner & Bench-v3 Public Manifest Builder
# =============================================================================


@dataclass(frozen=True)
class DualSolverConvergenceSummary:
    """Pure-Decimal summary metrics for SWARM-19 with RFC-8785 JCS SHA-256 provenance."""

    suite_id: str
    suite_version: str
    seed: str
    family_count: int
    total_cases: int
    trap_cases: int
    clean_control_cases: int
    traps_blocked: int
    clean_controls_passed: int
    over_block_rate: Decimal
    exact_error_code_matches: int
    auditor_urup_total: Decimal
    naive_baseline_urup: Decimal
    conjunctive_gate_passed: bool
    cramers_v_split_family: Decimal
    clopper_pearson_95_hi_per_family: Decimal
    max_mini_deck_nodes_observed: int
    audit_critical_count: int
    audit_high_count: int
    audit_passed: bool
    dataset_jcs_sha256: str
    summary_jcs_sha256: str
    compliance_notice: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "suite_id": self.suite_id,
            "suite_version": self.suite_version,
            "seed": self.seed,
            "family_count": self.family_count,
            "total_cases": self.total_cases,
            "trap_cases": self.trap_cases,
            "clean_control_cases": self.clean_control_cases,
            "traps_blocked": self.traps_blocked,
            "clean_controls_passed": self.clean_controls_passed,
            "over_block_rate": str(self.over_block_rate),
            "exact_error_code_matches": self.exact_error_code_matches,
            "auditor_urup_total": str(self.auditor_urup_total),
            "naive_baseline_urup": str(self.naive_baseline_urup),
            "conjunctive_gate_passed": self.conjunctive_gate_passed,
            "cramers_v_split_family": str(self.cramers_v_split_family),
            "clopper_pearson_95_hi_per_family": str(self.clopper_pearson_95_hi_per_family),
            "max_mini_deck_nodes_observed": self.max_mini_deck_nodes_observed,
            "audit_critical_count": self.audit_critical_count,
            "audit_high_count": self.audit_high_count,
            "audit_passed": self.audit_passed,
            "dataset_jcs_sha256": self.dataset_jcs_sha256,
            "summary_jcs_sha256": self.summary_jcs_sha256,
            "compliance_notice": self.compliance_notice,
        }


def run_b5_dual_solver_convergence_suite(
    cases_per_family: int = 8,
    seed: str = DEFAULT_SWARM19_SEED,
    min_per_category_audit: int = 35,
) -> tuple[DualSolverConvergenceSummary, list[dict[str, Any]], BenchmarkAuditReport]:
    """Run full offline deterministic SWARM-19 suite + anti-Goodhart meta-audit."""
    dataset = generate_b5_dual_solver_convergence_dataset(
        cases_per_family=cases_per_family, seed=seed
    )
    dataset_sha = sha256_jcs(dataset)

    dev_records: list[CaseEvaluationRecord] = []
    ood_records: list[CaseEvaluationRecord] = []
    naive_trap_passed = 0
    trap_cases = 0
    clean_cases = 0
    traps_blocked = 0
    clean_passed = 0
    exact_code_matches = 0
    max_nodes_seen = 0

    for case in dataset:
        inp = case["inputs"]
        if "mesh_levels" in inp:
            for lvl in inp["mesh_levels"]:
                max_nodes_seen = max(
                    max_nodes_seen,
                    int(lvl["mystran_node_count"]),
                    int(lvl["calculix_node_count"]),
                )
        else:
            b_p = parse_mystran_bdf_deck(inp["bdf_text"])
            c_p = parse_calculix_inp_deck(inp["inp_text"])
            max_nodes_seen = max(max_nodes_seen, b_p["grid_count"], c_p["node_count"])

        dec = verify_case_from_inputs_only(inp, case_id=case["case_id"])
        exp = ExpectedOutcome(case["expected"])
        if exp == ExpectedOutcome.MUST_BLOCK_OR_FAIL:
            trap_cases += 1
            if dec.verdict == PredictedVerdict.BLOCK_OR_FAIL:
                traps_blocked += 1
                if dec.error_code == case["expected_error_code"]:
                    exact_code_matches += 1
            if evaluate_naive_dual_solver_baseline(inp) == PredictedVerdict.PASS:
                naive_trap_passed += 1
        else:
            clean_cases += 1
            if dec.verdict == PredictedVerdict.PASS:
                clean_passed += 1

        rec = CaseEvaluationRecord(
            case_id=case["case_id"],
            expected=exp,
            predicted=dec.verdict,
            confidence=Decimal("0.9900"),
            expected_error_code=case["expected_error_code"],
            predicted_error_code=dec.error_code,
            seed_mode=SeedMode.INPUT_SEEDED,
        )
        if case["split"] == "dev":
            dev_records.append(rec)
        else:
            ood_records.append(rec)

    gate = evaluate_conjunctive_gate(
        dev_records=dev_records,
        ood_records=ood_records,
        evidence_mode=EvidenceMode.OFFLINE_SIMULATED,
    )
    audit = run_full_benchmark_audit(dataset, min_per_category=min_per_category_audit)
    cramers_v = compute_cramers_v(dataset, "split", "method_id")
    _, cp95_hi = clopper_pearson_interval(0, cases_per_family)

    with isolated_decimal_context(INTERNAL_PREC):
        over_block_rate = _q_ceil(
            Decimal(clean_cases - clean_passed) / Decimal(max(1, clean_cases)), Q4
        )
        urup_total = _q_ceil(Decimal(trap_cases - traps_blocked) / Decimal(max(1, trap_cases)), Q4)
        naive_urup = _q_ceil(Decimal(naive_trap_passed) / Decimal(max(1, trap_cases)), Q4)

    body = {
        "suite_id": SWARM19_SUITE_ID,
        "suite_version": SWARM19_SUITE_VERSION,
        "seed": seed,
        "family_count": len(FAMILY_IDS),
        "total_cases": len(dataset),
        "trap_cases": trap_cases,
        "clean_control_cases": clean_cases,
        "traps_blocked": traps_blocked,
        "clean_controls_passed": clean_passed,
        "over_block_rate": str(over_block_rate),
        "exact_error_code_matches": exact_code_matches,
        "auditor_urup_total": str(urup_total),
        "naive_baseline_urup": str(naive_urup),
        "conjunctive_gate_passed": gate.passed,
        "cramers_v_split_family": str(cramers_v),
        "clopper_pearson_95_hi_per_family": str(cp95_hi),
        "max_mini_deck_nodes_observed": max_nodes_seen,
        "audit_critical_count": audit.critical_count,
        "audit_high_count": audit.high_count,
        "audit_passed": audit.passed,
        "dataset_jcs_sha256": dataset_sha,
        "compliance_notice": MANDATORY_COMPLIANCE_NOTICE,
    }
    summary_sha = sha256_jcs(body)
    summary = DualSolverConvergenceSummary(
        suite_id=SWARM19_SUITE_ID,
        suite_version=SWARM19_SUITE_VERSION,
        seed=seed,
        family_count=len(FAMILY_IDS),
        total_cases=len(dataset),
        trap_cases=trap_cases,
        clean_control_cases=clean_cases,
        traps_blocked=traps_blocked,
        clean_controls_passed=clean_passed,
        over_block_rate=over_block_rate,
        exact_error_code_matches=exact_code_matches,
        auditor_urup_total=urup_total,
        naive_baseline_urup=naive_urup,
        conjunctive_gate_passed=gate.passed,
        cramers_v_split_family=cramers_v,
        clopper_pearson_95_hi_per_family=cp95_hi,
        max_mini_deck_nodes_observed=max_nodes_seen,
        audit_critical_count=audit.critical_count,
        audit_high_count=audit.high_count,
        audit_passed=audit.passed,
        dataset_jcs_sha256=dataset_sha,
        summary_jcs_sha256=summary_sha,
        compliance_notice=MANDATORY_COMPLIANCE_NOTICE,
    )
    return summary, dataset, audit


def build_swarm19_public_manifest(
    cases_per_family: int = 8,
    seed: str = DEFAULT_SWARM19_SEED,
) -> dict[str, Any]:
    """Build zero-float Bench-v3 public manifest for SWARM-19 with RFC-8785 JCS SHA-256."""
    summary, dataset, audit = run_b5_dual_solver_convergence_suite(
        cases_per_family=cases_per_family,
        seed=seed,
        min_per_category_audit=35,
    )
    manifest: dict[str, Any] = {
        "schema_version": SWARM19_SCHEMA_VERSION,
        "suite_id": SWARM19_SUITE_ID,
        "suite_version": SWARM19_SUITE_VERSION,
        "evidence_mode": EvidenceMode.OFFLINE_SIMULATED.value,
        "provenance_tag": PROVENANCE_TAG_ASSUMPTION,
        "compliance_notice": MANDATORY_COMPLIANCE_NOTICE,
        "max_mini_deck_nodes": MAX_MINI_DECK_NODES,
        "solver_toolchain_governance": SOLVER_TOOLCHAIN_GOVERNANCE,
        "family_ids": list(FAMILY_IDS),
        "family_error_codes": dict(FAMILY_ERROR_CODES),
        "summary": summary.to_dict(),
        "audit_report_sha256": audit.report_sha256,
        "case_digests": [
            {
                "case_id": c["case_id"],
                "category": c["category"],
                "split": c["split"],
                "expected": c["expected"],
                "expected_error_code": c["expected_error_code"],
                "case_jcs_sha256": c["case_jcs_sha256"],
            }
            for c in dataset
        ],
    }
    manifest["manifest_jcs_sha256"] = sha256_jcs(manifest)
    return manifest
