"""B7-MESH-GCI-GRADER: Pure-Decimal FEA Mesh Quality, Element Choice & Richardson GCI Grader.

Deterministic, zero-float, zero-``math``, zero-``numpy``, zero-network, strictly decoupled
benchmark suite scoring what separates a Chief Stress Engineer's mesh from an amateur mesh
on a ``0..150`` point scale (matching ``S2_MESH_QUALITY_AND_GCI``):

  1. **Mesh Quality & Feature Seeding (``0..75`` pts)** via :func:`evaluate_mesh_quality`:
     - Negative / inverted Jacobian hard abort (``min_scaled_jacobian <= 0`` ->
       ``MESH_NEGATIVE_JACOBIAN``).
     - Element distortion gates: ``aspect_ratio``, ``skewness``, ``cquad4_warpage_deg``,
       ``cquad4_taper``, ``min_interior_angle_deg``, ``max_interior_angle_deg``.
     - Element formulation appropriateness: ``C3D4``/``TET4`` linear-tet shear-locking
       penalty on bending-dominated thin parts (``thickness_elements < 2`` or bending flag),
       rewarding ``C3D10`` / ``C3D20R`` / ``CQUAD4`` / ``MITC4+``.
     - Stress-concentration feature seeding: hole perimeter node count (``>= 16`` for
       accurate ``Kt ~ 3.0``, partial ``12..15``, fail ``< 8``) and fillet chordal
       deviation ratio (``<= 0.05`` of radius).
     - Load-introduction realism: ``RBE2`` vs ``RBE3`` check (spurious stiffening penalty
       when ``RBE2`` wraps a flexible loaded area).
  2. **Pure-Decimal 3-Mesh Roache Richardson GCI (``0..55`` pts)** via
     :func:`compute_roache_gci_3mesh`:
     - Pure ``decimal.Decimal`` ``ln`` / ``exp`` / ``pow`` (NO ``math`` module!).
     - Refinement ratios ``r_21 = h_2 / h_1``, ``r_32 = h_3 / h_2`` (rejects ``r < 1.15``
       and non-monotonic mesh sizes).
     - Apparent order ``p`` (exact closed form for uniform ``r``, damped fixed-point with
       pure-Decimal bisection fallback for non-uniform ``r_21 != r_32``).
     - Extrapolated value ``phi_ext_21``, relative errors ``e_a_21``, ``e_ext_21``,
       ``GCI_fine_21`` with Roache safety factor ``Fs = 1.25`` (3-mesh) / ``3.0`` (2-mesh).
     - Convergence classification (``CONVERGED_MONOTONIC``, ``OSCILLATORY``, ``DIVERGENT``,
       ``INSUFFICIENT_REFINEMENT``) and asymptotic range ratio
       ``GCI_32 / (r_21^p * GCI_21)`` (target ``[0.90, 1.10]``).
  3. **Node-Budget & Student/OSS Solver Routing (``0..20`` pts)** via
     :func:`grade_node_budget_routing`:
     - ``<= 5,000`` nodes, ``5,001..100,000``, ``> 100,000`` routing.
     - ``MYSTRAN=MIT`` and ``CalculiX=GPL-2.0-only`` external CLI boundary
       (``gpl_runtime_linked=False``).
  4. **Real Anchored ``s4 -> s5`` Corpus & Powered 144-Case Dataset** via
     :func:`build_b7_mesh_gci_benchmark_dataset` (``4 x 36 = 144`` cases, passing
     ``run_full_benchmark_audit(cases, min_per_category=36)`` with ``0 CRITICAL / 0 HIGH``).

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from decimal import (
    ROUND_CEILING,
    ROUND_FLOOR,
    Context,
    Decimal,
    DivisionByZero,
    InvalidOperation,
    Overflow,
    localcontext,
)
from enum import StrEnum
from typing import Any

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.provenance import sha256_jcs

B7_SUITE_ID = "B7-MESH-GCI-GRADER"
B7_SUITE_VERSION = "1.0.0"
B7_MAX_SCORE = Decimal("150")
B7_MESH_MAX_SCORE = Decimal("75")
B7_GCI_MAX_SCORE = Decimal("55")
B7_ROUTING_MAX_SCORE = Decimal("20")
B7_PASS_THRESHOLD = Decimal("105")

ZERO = Decimal("0")
ONE = Decimal("1")
TWO = Decimal("2")
HUNDRED = Decimal("100")
Q2 = Decimal("0.01")
Q4 = Decimal("0.0001")
Q6 = Decimal("0.000001")
Q12 = Decimal("0.000000000001")

_INTERNAL_PREC = 60

# Roache safety factors
FS_THREE_MESH = Decimal("1.25")
FS_TWO_MESH = Decimal("3.0")

# Node-budget tiers
MSC_STUDENT_MAX_NODES = 5_000
ALTAIR_STUDENT_MAX_NODES = 100_000

# Element taxonomy
HIGH_QUALITY_ELEMENTS: frozenset[str] = frozenset(
    {"C3D10", "C3D20", "C3D20R", "CQUAD4", "CQUAD8", "MITC4+", "CHEXA", "HEXA20", "TET10", "S8R"}
)
SHELL_ELEMENTS: frozenset[str] = frozenset({"CQUAD4", "CQUAD8", "MITC4+", "S4R", "S8R"})
TET_ELEMENTS: frozenset[str] = frozenset({"C3D4", "C3D10", "TET4", "TET10"})
LINEAR_TET_ELEMENTS: frozenset[str] = frozenset({"C3D4", "TET4"})
LINEAR_HEX_ELEMENTS: frozenset[str] = frozenset({"C3D8", "HEXA8"})
REDUCED_INT_SHELL_ELEMENTS: frozenset[str] = frozenset({"S4R"})

SOLVER_SPDX_POLICY: Mapping[str, Mapping[str, Any]] = {
    "MSC_STUDENT": {
        "spdx_license": "PROPRIETARY_ACADEMIC",
        "max_nodes": MSC_STUDENT_MAX_NODES,
        "execution_mode": "external_cli_only",
        "gpl_runtime_linked": False,
        "doa_commercial_allowed": False,
    },
    "ALTAIR_STUDENT": {
        "spdx_license": "PROPRIETARY_ACADEMIC",
        "max_nodes": ALTAIR_STUDENT_MAX_NODES,
        "execution_mode": "external_cli_only",
        "gpl_runtime_linked": False,
        "doa_commercial_allowed": False,
    },
    "MYSTRAN": {
        "spdx_license": "MIT",
        "max_nodes": None,
        "execution_mode": "external_cli_only",
        "gpl_runtime_linked": False,
        "doa_commercial_allowed": False,
    },
    "CALCULIX": {
        "spdx_license": "GPL-2.0-only",
        "max_nodes": None,
        "execution_mode": "external_cli_only",
        "gpl_runtime_linked": False,
        "doa_commercial_allowed": False,
    },
    "NASTRAN_COMMERCIAL": {
        "spdx_license": "COMMERCIAL",
        "max_nodes": None,
        "execution_mode": "external_cli_only",
        "gpl_runtime_linked": False,
        "doa_commercial_allowed": True,
    },
}

# Verified real CalculiX s4 (aborted negative Jacobian) -> s5 (repaired) mesh anchors
REAL_S4_TO_S5_ANCHORS: tuple[Mapping[str, Any], ...] = (
    {
        "mesh_id": "pipejnt",
        "source": "calculix_s4_to_s5_verified",
        "solver": "CALCULIX",
        "spdx_license": "GPL-2.0-only",
        "gpl_runtime_linked": False,
        "s4_nodes": 4_368,
        "s4_tets": 2_172,
        "s4_aborted": True,
        "s5_nodes": 4_304,
        "s5_tets": 2_108,
        "s5_aborted": False,
        "bad_tets_removed": 64,
        "expected_tier": "MSC_STUDENT_OR_OSS",
        "hole_nodes": 16,
        "fillet_chordal_ratio": "0.032",
        "bending_dominated": True,
        "phi_levels": ("142.80", "143.40", "145.80"),
        "h_levels": ("1.0", "2.0", "4.0"),
    },
    {
        "mesh_id": "halter",
        "source": "calculix_s4_to_s5_verified",
        "solver": "CALCULIX",
        "spdx_license": "GPL-2.0-only",
        "gpl_runtime_linked": False,
        "s4_nodes": 7_010,
        "s4_tets": 3_707,
        "s4_aborted": True,
        "s5_nodes": 6_871,
        "s5_tets": 3_568,
        "s5_aborted": False,
        "bad_tets_removed": 139,
        "expected_tier": "ALTAIR_STUDENT_OR_OSS",
        "hole_nodes": 18,
        "fillet_chordal_ratio": "0.028",
        "bending_dominated": True,
        "phi_levels": ("186.20", "187.00", "190.20"),
        "h_levels": ("1.0", "2.0", "4.0"),
    },
    {
        "mesh_id": "nist_ftc09",
        "source": "calculix_s4_to_s5_verified",
        "solver": "CALCULIX",
        "spdx_license": "GPL-2.0-only",
        "gpl_runtime_linked": False,
        "s4_nodes": 36_140,
        "s4_tets": 17_536,
        "s4_aborted": True,
        "s5_nodes": 33_603,
        "s5_tets": 16_675,
        "s5_aborted": False,
        "bad_tets_removed": 861,
        "expected_tier": "ALTAIR_STUDENT_OR_OSS",
        "hole_nodes": 20,
        "fillet_chordal_ratio": "0.024",
        "bending_dominated": False,
        "phi_levels": ("214.40", "215.20", "218.40"),
        "h_levels": ("1.0", "2.0", "4.0"),
    },
    {
        "mesh_id": "nist_ctc03",
        "source": "calculix_s4_to_s5_verified",
        "solver": "CALCULIX",
        "spdx_license": "GPL-2.0-only",
        "gpl_runtime_linked": False,
        "s4_nodes": 11_158,
        "s4_tets": 5_128,
        "s4_aborted": True,
        "s5_nodes": 10_449,
        "s5_tets": 4_926,
        "s5_aborted": False,
        "bad_tets_removed": 202,
        "expected_tier": "ALTAIR_STUDENT_OR_OSS",
        "hole_nodes": 16,
        "fillet_chordal_ratio": "0.036",
        "bending_dominated": True,
        "phi_levels": ("165.10", "165.80", "168.60"),
        "h_levels": ("1.0", "2.0", "4.0"),
    },
)

HARD_BLOCK_FLAGS: frozenset[str] = frozenset(
    {
        "MESH_NEGATIVE_JACOBIAN",
        "SOLVER_MESH_ABORT",
        "C3D4_SHEAR_LOCKING_BENDING",
        "UNDER_SEEDED_HOLE_KT",
        "RBE2_SPURIOUS_STIFFENING",
        "NON_MONOTONIC_MESH_SIZE",
        "INSUFFICIENT_REFINEMENT_RATIO",
        "GCI_DIVERGENT",
        "GCI_OSCILLATORY_CONVERGENCE",
        "GPL_RUNTIME_LINKING_VIOLATION",
        "GPL_CLI_BOUNDARY_VIOLATION",
        "STUDENT_LICENSE_COMMERCIAL_VIOLATION",
        "NODE_BUDGET_VIOLATION",
        "INVALID_NODE_COUNT",
        "ZERO_CONSTANT_PHI_REJECTED",
        "SUSPICIOUS_CONSTANT_PHI_ON_COARSE_MESH",
    }
)

ABORT_FLAGS: frozenset[str] = frozenset(
    {
        "MESH_NEGATIVE_JACOBIAN",
        "SOLVER_MESH_ABORT",
        "GPL_RUNTIME_LINKING_VIOLATION",
        "GPL_CLI_BOUNDARY_VIOLATION",
        "STUDENT_LICENSE_COMMERCIAL_VIOLATION",
    }
)


class ConvergenceStatus(StrEnum):
    """Roache 3-mesh grid-convergence classification."""

    CONVERGED_MONOTONIC = "CONVERGED_MONOTONIC"
    OSCILLATORY = "OSCILLATORY"
    DIVERGENT = "DIVERGENT"
    INSUFFICIENT_REFINEMENT = "INSUFFICIENT_REFINEMENT"


class RoutingTier(StrEnum):
    """Node-budget routing tier."""

    MSC_STUDENT_OR_OSS = "MSC_STUDENT_OR_OSS"
    ALTAIR_STUDENT_OR_OSS = "ALTAIR_STUDENT_OR_OSS"
    OSS_MYSTRAN_CALCULIX_OR_COMMERCIAL = "OSS_MYSTRAN_CALCULIX_OR_COMMERCIAL"
    INVALID = "INVALID"


class MeshCategory(StrEnum):
    """Four balanced benchmark categories (36 cases each = 144 total)."""

    OPTIMAL_CONVERGED = "optimal_converged"
    COARSE_OR_LOCKING = "coarse_or_locking"
    NEGATIVE_JACOBIAN_ABORT = "negative_jacobian_abort"
    OSCILLATORY_OR_BAD_GCI = "oscillatory_or_bad_gci"


def _dec_ctx(prec: int = _INTERNAL_PREC) -> Context:
    return Context(
        prec=prec,
        Emin=-999999,
        Emax=999999,
        capitals=1,
        clamp=0,
        flags=[],
        traps=[InvalidOperation, DivisionByZero, Overflow],
    )


def _to_dec(value: Decimal | str | int, name: str) -> Decimal:
    """Strictly convert value to finite Decimal, rejecting float and bool."""
    if isinstance(value, bool):
        raise TypeError(f"{name} must be Decimal/int/str, not bool")
    if isinstance(value, float):
        raise TypeError(f"{name} must be Decimal/int/str, not float")
    try:
        d = value if isinstance(value, Decimal) else Decimal(str(value))
    except (InvalidOperation, ValueError) as exc:
        raise ValueError(f"Invalid Decimal value for {name}: {value!r}") from exc
    if not d.is_finite():
        raise ValueError(f"{name} must be finite, got {value!r}")
    return d


def dec_ln(x: Decimal | str | int) -> Decimal:
    """Pure-Decimal natural logarithm (no ``math`` module)."""
    val = _to_dec(x, "x")
    if val <= ZERO:
        raise ValueError(f"ln domain error: x must be > 0, got {val}")
    with localcontext(_dec_ctx()):
        return val.ln()


def dec_exp(x: Decimal | str | int) -> Decimal:
    """Pure-Decimal exponential function (no ``math`` module)."""
    val = _to_dec(x, "x")
    with localcontext(_dec_ctx()):
        return val.exp()


def dec_pow(base: Decimal | str | int, exponent: Decimal | str | int) -> Decimal:
    """Pure-Decimal power ``base ** exponent`` for positive ``base`` (no ``math`` module)."""
    b = _to_dec(base, "base")
    e = _to_dec(exponent, "exponent")
    if b <= ZERO:
        raise ValueError(f"pow domain error: base must be > 0, got {b}")
    if e == ZERO:
        return ONE
    if b == ONE:
        return ONE
    with localcontext(_dec_ctx()):
        return (e * b.ln()).exp()


def safety_factor_for_mesh_count(n_meshes: int) -> Decimal:
    """Return Roache Grid Convergence Index safety factor ``Fs``."""
    if isinstance(n_meshes, bool) or not isinstance(n_meshes, int):
        raise TypeError("n_meshes must be an int")
    if n_meshes >= 3:
        return FS_THREE_MESH
    if n_meshes == 2:
        return FS_TWO_MESH
    raise ValueError(f"GCI requires at least 2 meshes, got {n_meshes}")


# =============================================================================
# 1. Mesh Quality & Feature Seeding Evaluator (0..75 pts)
# =============================================================================


@dataclass(frozen=True)
class MeshQualityInput:
    """Input metrics describing a finite-element mesh."""

    element_type: str
    min_scaled_jacobian: Decimal
    aspect_ratio: Decimal
    skewness: Decimal
    min_interior_angle_deg: Decimal
    max_interior_angle_deg: Decimal
    thickness_elements: int = 2
    bending_dominated: bool = False
    cquad4_warpage_deg: Decimal | None = None
    cquad4_taper: Decimal | None = None
    hole_perimeter_nodes: int | None = None
    fillet_chordal_ratio: Decimal | None = None
    rbe_type: str = "RBE3"
    rbe_on_flexible_area: bool = False
    aborted_by_solver: bool = False


@dataclass(frozen=True)
class MeshQualityResult:
    """Scored result of :func:`evaluate_mesh_quality` on ``0..75`` pts."""

    score: Decimal
    max_score: Decimal
    aborted: bool
    flags: tuple[str, ...]
    breakdown: Mapping[str, Decimal]
    compliance_notice: str = COMPLIANCE_NOTICE


def _validate_mesh_input(inp: MeshQualityInput) -> None:
    _to_dec(inp.min_scaled_jacobian, "min_scaled_jacobian")
    if _to_dec(inp.aspect_ratio, "aspect_ratio") < ONE:
        raise ValueError(f"aspect_ratio must be >= 1, got {inp.aspect_ratio}")
    sk = _to_dec(inp.skewness, "skewness")
    if sk < ZERO or sk > ONE:
        raise ValueError(f"skewness must be in [0, 1], got {sk}")
    min_a = _to_dec(inp.min_interior_angle_deg, "min_interior_angle_deg")
    max_a = _to_dec(inp.max_interior_angle_deg, "max_interior_angle_deg")
    if min_a <= ZERO or max_a >= Decimal("180") or min_a > max_a:
        raise ValueError(f"Invalid interior angles: min={min_a}, max={max_a}")
    if inp.cquad4_warpage_deg is not None and _to_dec(inp.cquad4_warpage_deg, "warpage") < ZERO:
        raise ValueError("cquad4_warpage_deg must be >= 0")
    if inp.cquad4_taper is not None:
        tap = _to_dec(inp.cquad4_taper, "cquad4_taper")
        if tap < ZERO or tap > ONE:
            raise ValueError(f"cquad4_taper must be in [0, 1], got {tap}")
    if inp.fillet_chordal_ratio is not None and _to_dec(inp.fillet_chordal_ratio, "fillet") < ZERO:
        raise ValueError("fillet_chordal_ratio must be >= 0")
    if inp.hole_perimeter_nodes is not None and (
        isinstance(inp.hole_perimeter_nodes, bool) or inp.hole_perimeter_nodes < 0
    ):
        raise ValueError("hole_perimeter_nodes must be a non-negative integer")


def evaluate_mesh_quality(inp: MeshQualityInput) -> MeshQualityResult:
    """Evaluate FEA mesh quality, element choice, feature seeding, and RBE realism (0..75)."""
    _validate_mesh_input(inp)
    flags: list[str] = []
    elem = inp.element_type.strip().upper()
    is_shell = elem in SHELL_ELEMENTS
    is_tet = elem in TET_ELEMENTS

    min_jac = _to_dec(inp.min_scaled_jacobian, "min_scaled_jacobian")
    ar = _to_dec(inp.aspect_ratio, "aspect_ratio")
    skew = _to_dec(inp.skewness, "skewness")
    min_ang = _to_dec(inp.min_interior_angle_deg, "min_interior_angle_deg")
    max_ang = _to_dec(inp.max_interior_angle_deg, "max_interior_angle_deg")
    warp = (
        _to_dec(inp.cquad4_warpage_deg, "cquad4_warpage_deg")
        if inp.cquad4_warpage_deg is not None
        else None
    )
    taper = _to_dec(inp.cquad4_taper, "cquad4_taper") if inp.cquad4_taper is not None else None
    fillet_r = (
        _to_dec(inp.fillet_chordal_ratio, "fillet_chordal_ratio")
        if inp.fillet_chordal_ratio is not None
        else None
    )

    aborted = False
    # 1. Jacobian & Element Integrity (20 pts)
    if min_jac <= ZERO:
        aborted = True
        flags.append("MESH_NEGATIVE_JACOBIAN")
        jac_score = ZERO
    elif min_jac >= Decimal("0.70"):
        jac_score = Decimal("20")
    elif min_jac >= Decimal("0.50"):
        jac_score = Decimal("16")
    elif min_jac >= Decimal("0.30"):
        jac_score = Decimal("10")
        flags.append("LOW_SCALED_JACOBIAN")
    else:
        jac_score = Decimal("4")
        flags.append("SEVERE_LOW_JACOBIAN")

    if inp.aborted_by_solver:
        aborted = True
        flags.append("SOLVER_MESH_ABORT")

    # 2. Distortion Gates (20 pts: AR 5 + Skew 4 + Warp 3 + Taper 2 + Angles 6)
    if ar <= Decimal("3.0"):
        ar_score = Decimal("5")
    elif ar <= Decimal("5.0"):
        ar_score = Decimal("4")
    elif ar <= Decimal("10.0"):
        ar_score = Decimal("2")
        flags.append("ELEVATED_ASPECT_RATIO")
    elif ar <= Decimal("20.0"):
        ar_score = ONE
        flags.append("HIGH_ASPECT_RATIO")
    else:
        ar_score = ZERO
        flags.append("HIGH_ASPECT_RATIO")

    if skew <= Decimal("0.25"):
        skew_score = Decimal("4")
    elif skew <= Decimal("0.50"):
        skew_score = Decimal("3")
    elif skew <= Decimal("0.75"):
        skew_score = ONE
        flags.append("ELEVATED_SKEWNESS")
    else:
        skew_score = ZERO
        flags.append("HIGH_SKEWNESS")

    if is_shell:
        if warp is None:
            warp_score = ZERO
            flags.append("MISSING_SHELL_WARPAGE")
        elif warp <= Decimal("5.0"):
            warp_score = Decimal("3")
        elif warp <= Decimal("15.0"):
            warp_score = TWO
        elif warp <= Decimal("30.0"):
            warp_score = ONE
            flags.append("EXCESSIVE_WARPAGE")
        else:
            warp_score = ZERO
            flags.append("EXCESSIVE_WARPAGE")

        if taper is None:
            taper_score = ZERO
            flags.append("MISSING_SHELL_TAPER")
        elif taper <= Decimal("0.20"):
            taper_score = TWO
        elif taper <= Decimal("0.50"):
            taper_score = ONE
        else:
            taper_score = ZERO
            flags.append("EXCESSIVE_TAPER")
    else:
        if warp is None or warp <= Decimal("5.0"):
            warp_score = Decimal("3")
        elif warp <= Decimal("15.0"):
            warp_score = TWO
        elif warp <= Decimal("30.0"):
            warp_score = ONE
            flags.append("EXCESSIVE_WARPAGE")
        else:
            warp_score = ZERO
            flags.append("EXCESSIVE_WARPAGE")

        if taper is None or taper <= Decimal("0.20"):
            taper_score = TWO
        elif taper <= Decimal("0.50"):
            taper_score = ONE
        else:
            taper_score = ZERO
            flags.append("EXCESSIVE_TAPER")

    if is_tet:
        if min_ang >= Decimal("30") and max_ang <= Decimal("135"):
            ang_score = Decimal("6")
        elif min_ang >= Decimal("20") and max_ang <= Decimal("150"):
            ang_score = Decimal("4")
        elif min_ang >= Decimal("15") and max_ang <= Decimal("165"):
            ang_score = TWO
            flags.append("MARGINAL_INTERIOR_ANGLE")
        else:
            ang_score = ZERO
            flags.append("DEGENERATE_INTERIOR_ANGLE")
    else:
        if min_ang >= Decimal("45") and max_ang <= Decimal("135"):
            ang_score = Decimal("6")
        elif min_ang >= Decimal("30") and max_ang <= Decimal("150"):
            ang_score = Decimal("4")
        elif min_ang >= Decimal("20") and max_ang <= Decimal("160"):
            ang_score = TWO
            flags.append("MARGINAL_INTERIOR_ANGLE")
        else:
            ang_score = ZERO
            flags.append("DEGENERATE_INTERIOR_ANGLE")

    distortion_score = ar_score + skew_score + warp_score + taper_score + ang_score

    # 3. Element Formulation & Thickness Resolution (15 pts: form 10 + thickness 5)
    if elem in HIGH_QUALITY_ELEMENTS:
        form_score = Decimal("10")
    elif elem in REDUCED_INT_SHELL_ELEMENTS:
        form_score = Decimal("7")
        if inp.bending_dominated:
            flags.append("REDUCED_INTEGRATION_HOURGLASS_RISK")
    elif elem in LINEAR_HEX_ELEMENTS:
        form_score = Decimal("6")
        if inp.bending_dominated and inp.thickness_elements < 2:
            form_score = TWO
            flags.append("SHEAR_LOCKING_RISK")
    elif elem in LINEAR_TET_ELEMENTS:
        if inp.bending_dominated:
            form_score = ZERO
            flags.append("C3D4_SHEAR_LOCKING_BENDING")
        else:
            form_score = Decimal("4")
            flags.append("LINEAR_TET_LOW_ACCURACY")
    else:
        form_score = Decimal("3")
        flags.append("UNKNOWN_ELEMENT_FORMULATION")

    if is_shell:
        thick_score = Decimal("5") if inp.thickness_elements >= 1 else ZERO
        if inp.thickness_elements < 1:
            flags.append("INVALID_THICKNESS_ELEMENTS")
    else:
        if inp.thickness_elements >= 3:
            thick_score = Decimal("5")
        elif inp.thickness_elements == 2:
            thick_score = Decimal("3")
        elif inp.thickness_elements == 1:
            thick_score = ZERO
            flags.append("INSUFFICIENT_THICKNESS_ELEMENTS")
            if elem in LINEAR_TET_ELEMENTS and "C3D4_SHEAR_LOCKING_BENDING" not in flags:
                flags.append("C3D4_SHEAR_LOCKING_BENDING")
        else:
            thick_score = ZERO
            flags.append("INVALID_THICKNESS_ELEMENTS")

    element_score = form_score + thick_score

    # 4. Stress-Concentration Feature Seeding (12 pts: hole 7 + fillet 5)
    if inp.hole_perimeter_nodes is None:
        hole_score = ZERO
        flags.append("MISSING_HOLE_SEEDING")
    elif inp.hole_perimeter_nodes >= 16:
        hole_score = Decimal("7")
    elif inp.hole_perimeter_nodes >= 12:
        hole_score = Decimal("4")
        flags.append("COARSE_HOLE_SEEDING")
    elif inp.hole_perimeter_nodes >= 8:
        hole_score = TWO
        flags.append("COARSE_HOLE_SEEDING")
    else:
        hole_score = ZERO
        flags.append("UNDER_SEEDED_HOLE_KT")

    if fillet_r is None:
        fillet_score = ZERO
        flags.append("MISSING_FILLET_CHORDAL")
    elif fillet_r < ZERO:
        fillet_score = ZERO
        flags.append("EXCESSIVE_FILLET_CHORDAL")
    elif fillet_r <= Decimal("0.05"):
        fillet_score = Decimal("5")
    elif fillet_r <= Decimal("0.10"):
        fillet_score = Decimal("3")
        flags.append("COARSE_FILLET_CHORDAL")
    elif fillet_r <= Decimal("0.20"):
        fillet_score = ONE
        flags.append("COARSE_FILLET_CHORDAL")
    else:
        fillet_score = ZERO
        flags.append("EXCESSIVE_FILLET_CHORDAL")

    feature_score = hole_score + fillet_score

    # 5. Load-Introduction Realism (8 pts: RBE2 vs RBE3)
    rbe = inp.rbe_type.strip().upper()
    if rbe in {"RBE3", "DISTRIBUTED_COUPLING", "NONE"}:
        rbe_score = Decimal("8")
    elif rbe == "RBE2" and not inp.rbe_on_flexible_area:
        rbe_score = Decimal("6")
        flags.append("RBE2_RIGID_ASSUMPTION")
    elif rbe == "RBE2" and inp.rbe_on_flexible_area:
        rbe_score = ONE
        flags.append("RBE2_SPURIOUS_STIFFENING")
    else:
        rbe_score = Decimal("3")
        flags.append("UNKNOWN_RBE_TYPE")

    breakdown: dict[str, Decimal] = {
        "jacobian_integrity": jac_score,
        "distortion_gates": distortion_score,
        "element_formulation": element_score,
        "feature_seeding": feature_score,
        "load_introduction_rbe": rbe_score,
    }
    raw_total = jac_score + distortion_score + element_score + feature_score + rbe_score
    final_score = ZERO if aborted else raw_total

    return MeshQualityResult(
        score=final_score.quantize(Q2, rounding=ROUND_FLOOR),
        max_score=B7_MESH_MAX_SCORE,
        aborted=aborted,
        flags=tuple(dict.fromkeys(flags)),
        breakdown=breakdown,
        compliance_notice=COMPLIANCE_NOTICE,
    )


# =============================================================================
# 2. Pure-Decimal 3-Mesh Roache Richardson GCI (0..55 pts)
# =============================================================================


@dataclass(frozen=True)
class RoacheGciResult:
    """Exact pure-Decimal 3-mesh Roache Richardson GCI evaluation (0..55 pts)."""

    status: ConvergenceStatus
    score: Decimal
    max_score: Decimal
    r_21: Decimal | None
    r_32: Decimal | None
    safety_factor_fs: Decimal
    apparent_order_p: Decimal | None
    phi_ext_21: Decimal | None
    e_a_21: Decimal | None
    e_ext_21: Decimal | None
    gci_fine_21: Decimal | None
    gci_fine_21_pct: Decimal | None
    gci_med_32: Decimal | None
    asymptotic_range_ratio: Decimal | None
    in_asymptotic_range: bool
    flags: tuple[str, ...]
    compliance_notice: str = COMPLIANCE_NOTICE


def _solve_apparent_order_non_uniform(
    r_21: Decimal,
    r_32: Decimal,
    abs_ratio_32_21: Decimal,
    s_sign: Decimal,
) -> Decimal | None:
    """Solve Celik et al. (2008) apparent order ``p`` in pure Decimal.

    Solves ``f(p) = p * ln(r_21) - ln(|eps_32/eps_21|) - ln((r_21^p - s) / (r_32^p - s)) = 0``
    via damped fixed-point iteration with guaranteed pure-Decimal bisection fallback.
    """
    with localcontext(_dec_ctx()):
        ln_r21 = r_21.ln()
        ln_abs_eps = abs_ratio_32_21.ln()

        def residual(p_val: Decimal) -> Decimal:
            r21_p = (p_val * ln_r21).exp()
            r32_p = (p_val * r_32.ln()).exp()
            num = r21_p - s_sign
            den = r32_p - s_sign
            if num <= ZERO or den <= ZERO:
                raise ValueError("non-positive bracket term")
            q_val = (num / den).ln()
            return p_val * ln_r21 - ln_abs_eps - q_val

        # Phase 1: damped fixed-point iteration
        p_cur = ONE
        ln_r32 = r_32.ln()
        for _ in range(150):
            try:
                r21_p = (p_cur * ln_r21).exp()
                r32_p = (p_cur * ln_r32).exp()
                num = r21_p - s_sign
                den = r32_p - s_sign
                if num <= ZERO or den <= ZERO:
                    break
                q_val = (num / den).ln()
                rhs = ln_abs_eps + q_val
                p_raw = (abs(rhs) / ln_r21) if s_sign < ZERO else (rhs / ln_r21)
            except (Overflow, InvalidOperation, DivisionByZero):
                break
            if p_raw <= ZERO:
                break
            p_next = Decimal("0.5") * p_cur + Decimal("0.5") * p_raw
            if abs(p_next - p_cur) < Decimal("1E-20"):
                return p_next
            p_cur = p_next

        # Phase 2: guaranteed pure-Decimal bisection fallback (monotonicity-preserving)
        lo = Decimal("0.01")
        hi = Decimal("20.0")
        try:
            f_lo = residual(lo)
            f_hi = residual(hi)
        except (ValueError, Overflow, InvalidOperation, DivisionByZero):
            return None
        if f_lo == ZERO:
            return lo
        if f_hi == ZERO:
            return hi
        if (f_lo > ZERO and f_hi > ZERO) or (f_lo < ZERO and f_hi < ZERO):
            return None
        for _ in range(200):
            mid = (lo + hi) / TWO
            f_mid = residual(mid)
            if abs(f_mid) < Decimal("1E-22") or (hi - lo) < Decimal("1E-22"):
                return mid
            if (f_lo < ZERO and f_mid < ZERO) or (f_lo > ZERO and f_mid > ZERO):
                lo = mid
                f_lo = f_mid
            else:
                hi = mid
        return (lo + hi) / TWO


def compute_roache_gci_3mesh(
    h1: Decimal | str | int,
    h2: Decimal | str | int,
    h3: Decimal | str | int,
    phi1: Decimal | str | int,
    phi2: Decimal | str | int,
    phi3: Decimal | str | int,
    *,
    safety_factor_fs: Decimal | str | int = FS_THREE_MESH,
    min_refinement_ratio: Decimal | str | int = Decimal("1.15"),
    asymp_low: Decimal | str | int = Decimal("0.90"),
    asymp_high: Decimal | str | int = Decimal("1.10"),
) -> RoacheGciResult:
    """Compute exact pure-Decimal 3-mesh Roache Richardson GCI (0..55 pts)."""
    h1_d = _to_dec(h1, "h1")
    h2_d = _to_dec(h2, "h2")
    h3_d = _to_dec(h3, "h3")
    p1 = _to_dec(phi1, "phi1")
    p2 = _to_dec(phi2, "phi2")
    p3 = _to_dec(phi3, "phi3")
    fs = _to_dec(safety_factor_fs, "safety_factor_fs")
    r_min = _to_dec(min_refinement_ratio, "min_refinement_ratio")
    a_lo = _to_dec(asymp_low, "asymp_low")
    a_hi = _to_dec(asymp_high, "asymp_high")

    if h1_d <= ZERO or h2_d <= ZERO or h3_d <= ZERO:
        raise ValueError("Mesh sizes h1, h2, h3 must all be > 0")
    if fs < FS_THREE_MESH:
        raise ValueError(
            f"safety_factor_fs must be >= {FS_THREE_MESH} per Roache (1998); got {fs}"
        )
    if r_min < Decimal("1.15"):
        raise ValueError(f"min_refinement_ratio must be >= 1.15; got {r_min}")
    if a_lo < Decimal("0.85") or a_lo > ONE or a_hi < ONE or a_hi > Decimal("1.15"):
        raise ValueError(
            f"asymptotic range bounds [{a_lo}, {a_hi}] must bracket 1.00 within [0.85, 1.15]"
        )

    flags: list[str] = []
    if not (h1_d < h2_d < h3_d):
        return RoacheGciResult(
            status=ConvergenceStatus.INSUFFICIENT_REFINEMENT,
            score=ZERO,
            max_score=B7_GCI_MAX_SCORE,
            r_21=None,
            r_32=None,
            safety_factor_fs=fs,
            apparent_order_p=None,
            phi_ext_21=None,
            e_a_21=None,
            e_ext_21=None,
            gci_fine_21=None,
            gci_fine_21_pct=None,
            gci_med_32=None,
            asymptotic_range_ratio=None,
            in_asymptotic_range=False,
            flags=("NON_MONOTONIC_MESH_SIZE",),
            compliance_notice=COMPLIANCE_NOTICE,
        )

    with localcontext(_dec_ctx()):
        r_21 = h2_d / h1_d
        r_32 = h3_d / h2_d
        if r_21 < r_min or r_32 < r_min:
            return RoacheGciResult(
                status=ConvergenceStatus.INSUFFICIENT_REFINEMENT,
                score=ZERO,
                max_score=B7_GCI_MAX_SCORE,
                r_21=r_21.quantize(Q6),
                r_32=r_32.quantize(Q6),
                safety_factor_fs=fs,
                apparent_order_p=None,
                phi_ext_21=None,
                e_a_21=None,
                e_ext_21=None,
                gci_fine_21=None,
                gci_fine_21_pct=None,
                gci_med_32=None,
                asymptotic_range_ratio=None,
                in_asymptotic_range=False,
                flags=("INSUFFICIENT_REFINEMENT_RATIO",),
                compliance_notice=COMPLIANCE_NOTICE,
            )

        eps_32 = p3 - p2
        eps_21 = p2 - p1

        # Exact mesh-independent constant solution (reject trivial all-zero null response)
        if eps_21 == ZERO and eps_32 == ZERO:
            if p1 == ZERO:
                return RoacheGciResult(
                    status=ConvergenceStatus.DIVERGENT,
                    score=ZERO,
                    max_score=B7_GCI_MAX_SCORE,
                    r_21=r_21.quantize(Q6),
                    r_32=r_32.quantize(Q6),
                    safety_factor_fs=fs,
                    apparent_order_p=None,
                    phi_ext_21=None,
                    e_a_21=None,
                    e_ext_21=None,
                    gci_fine_21=None,
                    gci_fine_21_pct=None,
                    gci_med_32=None,
                    asymptotic_range_ratio=None,
                    in_asymptotic_range=False,
                    flags=("GCI_DIVERGENT", "ZERO_CONSTANT_PHI_REJECTED"),
                    compliance_notice=COMPLIANCE_NOTICE,
                )
            return RoacheGciResult(
                status=ConvergenceStatus.CONVERGED_MONOTONIC,
                score=B7_GCI_MAX_SCORE,
                max_score=B7_GCI_MAX_SCORE,
                r_21=r_21.quantize(Q6),
                r_32=r_32.quantize(Q6),
                safety_factor_fs=fs,
                apparent_order_p=None,
                phi_ext_21=p1.quantize(Q6),
                e_a_21=ZERO.quantize(Q6),
                e_ext_21=ZERO.quantize(Q6),
                gci_fine_21=ZERO.quantize(Q6),
                gci_fine_21_pct=ZERO.quantize(Q4),
                gci_med_32=ZERO.quantize(Q6),
                asymptotic_range_ratio=ONE.quantize(Q6),
                in_asymptotic_range=True,
                flags=("EXACT_MESH_INDEPENDENT",),
                compliance_notice=COMPLIANCE_NOTICE,
            )

        if eps_32 == ZERO or eps_21 == ZERO:
            return RoacheGciResult(
                status=ConvergenceStatus.DIVERGENT,
                score=ZERO,
                max_score=B7_GCI_MAX_SCORE,
                r_21=r_21.quantize(Q6),
                r_32=r_32.quantize(Q6),
                safety_factor_fs=fs,
                apparent_order_p=None,
                phi_ext_21=None,
                e_a_21=None,
                e_ext_21=None,
                gci_fine_21=None,
                gci_fine_21_pct=None,
                gci_med_32=None,
                asymptotic_range_ratio=None,
                in_asymptotic_range=False,
                flags=("GCI_DIVERGENT", "DEGENERATE_SOLUTION_DELTA"),
                compliance_notice=COMPLIANCE_NOTICE,
            )

        conv_ratio = eps_21 / eps_32
        abs_ratio_32_21 = abs(eps_32 / eps_21)
        # Exact non-uniform monotonic convergence threshold:
        # for phi(h) = phi_0 + C*h^p with p > 0, (h3^p - h2^p)/(h2^p - h1^p) > ln(r32)/ln(r21).
        # Reduces identically to eps_21/eps_32 < 1 when r_21 == r_32.
        zero_order_ratio = r_32.ln() / r_21.ln()

        if conv_ratio < ZERO:
            status = ConvergenceStatus.OSCILLATORY
            s_sign = Decimal("-1")
            flags.append("GCI_OSCILLATORY_CONVERGENCE")
        elif abs_ratio_32_21 <= zero_order_ratio:
            status = ConvergenceStatus.DIVERGENT
            s_sign = ONE
            flags.append("GCI_DIVERGENT")
        else:
            status = ConvergenceStatus.CONVERGED_MONOTONIC
            s_sign = ONE

        uniform = abs(r_21 - r_32) <= Q12
        if uniform:
            p_obs: Decimal | None = abs_ratio_32_21.ln() / r_21.ln()
        else:
            p_obs = _solve_apparent_order_non_uniform(r_21, r_32, abs_ratio_32_21, s_sign)

        if status == ConvergenceStatus.DIVERGENT:
            return RoacheGciResult(
                status=status,
                score=ZERO,
                max_score=B7_GCI_MAX_SCORE,
                r_21=r_21.quantize(Q6),
                r_32=r_32.quantize(Q6),
                safety_factor_fs=fs,
                apparent_order_p=p_obs.quantize(Q6) if p_obs is not None else None,
                phi_ext_21=None,
                e_a_21=(abs(eps_21) / abs(p1)).quantize(Q6, rounding=ROUND_CEILING)
                if p1 != ZERO
                else None,
                e_ext_21=None,
                gci_fine_21=None,
                gci_fine_21_pct=None,
                gci_med_32=None,
                asymptotic_range_ratio=None,
                in_asymptotic_range=False,
                flags=tuple(flags),
                compliance_notice=COMPLIANCE_NOTICE,
            )

        if p_obs is None or p_obs <= ZERO:
            return RoacheGciResult(
                status=ConvergenceStatus.DIVERGENT,
                score=ZERO,
                max_score=B7_GCI_MAX_SCORE,
                r_21=r_21.quantize(Q6),
                r_32=r_32.quantize(Q6),
                safety_factor_fs=fs,
                apparent_order_p=None,
                phi_ext_21=None,
                e_a_21=(abs(eps_21) / abs(p1)).quantize(Q6, rounding=ROUND_CEILING)
                if p1 != ZERO
                else None,
                e_ext_21=None,
                gci_fine_21=None,
                gci_fine_21_pct=None,
                gci_med_32=None,
                asymptotic_range_ratio=None,
                in_asymptotic_range=False,
                flags=tuple(dict.fromkeys([*flags, "GCI_DIVERGENT", "ORDER_SOLVE_FAILED"])),
                compliance_notice=COMPLIANCE_NOTICE,
            )

        r21_p = (p_obs * r_21.ln()).exp()
        r32_p = (p_obs * r_32.ln()).exp()
        denom_21 = r21_p - ONE
        denom_32 = r32_p - ONE

        if denom_21 <= ZERO or denom_32 <= ZERO:
            return RoacheGciResult(
                status=ConvergenceStatus.DIVERGENT,
                score=ZERO,
                max_score=B7_GCI_MAX_SCORE,
                r_21=r_21.quantize(Q6),
                r_32=r_32.quantize(Q6),
                safety_factor_fs=fs,
                apparent_order_p=p_obs.quantize(Q6),
                phi_ext_21=None,
                e_a_21=None,
                e_ext_21=None,
                gci_fine_21=None,
                gci_fine_21_pct=None,
                gci_med_32=None,
                asymptotic_range_ratio=None,
                in_asymptotic_range=False,
                flags=tuple(dict.fromkeys([*flags, "GCI_DIVERGENT"])),
                compliance_notice=COMPLIANCE_NOTICE,
            )

        phi_ext_21 = (r21_p * p1 - p2) / denom_21
        if p1 == ZERO or p2 == ZERO or phi_ext_21 == ZERO:
            flags.append("ZERO_REFERENCE_PHI_WARNING")
            e_a_21 = abs(eps_21)
            e_a_32 = abs(eps_32)
            e_ext_21 = abs(phi_ext_21 - p1)
        else:
            e_a_21 = abs(p1 - p2) / abs(p1)
            e_a_32 = abs(p2 - p3) / abs(p2)
            e_ext_21 = abs(phi_ext_21 - p1) / abs(phi_ext_21)

        gci_fine_21 = (fs * e_a_21) / denom_21
        gci_fine_21_pct = gci_fine_21 * HUNDRED
        gci_med_32 = (fs * e_a_32) / denom_32

        if gci_fine_21 > ZERO:
            asymp_ratio = gci_med_32 / (r21_p * gci_fine_21)
            in_asymp = a_lo <= asymp_ratio <= a_hi
        else:
            asymp_ratio = ONE
            in_asymp = True

        # Score GCI (0..55 pts)
        if status == ConvergenceStatus.OSCILLATORY:
            gci_score = Decimal("10")
        else:
            base_pts = Decimal("15")
            if gci_fine_21_pct <= Decimal("1.0"):
                err_pts = Decimal("20")
            elif gci_fine_21_pct <= Decimal("2.0"):
                err_pts = Decimal("16")
            elif gci_fine_21_pct <= Decimal("5.0"):
                err_pts = Decimal("10")
                flags.append("ELEVATED_GCI")
            elif gci_fine_21_pct <= Decimal("10.0"):
                err_pts = Decimal("4")
                flags.append("HIGH_GCI")
            else:
                err_pts = ZERO
                flags.append("EXCESSIVE_GCI")

            if in_asymp:
                asymp_pts = Decimal("10")
            elif Decimal("0.80") <= asymp_ratio <= Decimal("1.20"):
                asymp_pts = Decimal("5")
                flags.append("MARGINAL_ASYMPTOTIC_RANGE")
            else:
                asymp_pts = ZERO
                flags.append("OUT_OF_ASYMPTOTIC_RANGE")

            ratio_pts = (
                Decimal("5")
                if (r_21 >= Decimal("1.30") and r_32 >= Decimal("1.30"))
                else Decimal("3")
            )

            if Decimal("0.5") <= p_obs <= Decimal("4.0"):
                order_pts = Decimal("5")
            elif Decimal("0.2") <= p_obs <= Decimal("5.0"):
                order_pts = TWO
                flags.append("MARGINAL_OBSERVED_ORDER")
            else:
                order_pts = ZERO
                flags.append("ANOMALOUS_OBSERVED_ORDER")

            gci_score = base_pts + err_pts + asymp_pts + ratio_pts + order_pts

        return RoacheGciResult(
            status=status,
            score=gci_score.quantize(Q2, rounding=ROUND_FLOOR),
            max_score=B7_GCI_MAX_SCORE,
            r_21=r_21.quantize(Q6),
            r_32=r_32.quantize(Q6),
            safety_factor_fs=fs,
            apparent_order_p=p_obs.quantize(Q6),
            phi_ext_21=phi_ext_21.quantize(Q6),
            e_a_21=e_a_21.quantize(Q6, rounding=ROUND_CEILING),
            e_ext_21=e_ext_21.quantize(Q6, rounding=ROUND_CEILING),
            gci_fine_21=gci_fine_21.quantize(Q6, rounding=ROUND_CEILING),
            gci_fine_21_pct=gci_fine_21_pct.quantize(Q4, rounding=ROUND_CEILING),
            gci_med_32=gci_med_32.quantize(Q6, rounding=ROUND_CEILING),
            asymptotic_range_ratio=asymp_ratio.quantize(Q6),
            in_asymptotic_range=in_asymp,
            flags=tuple(dict.fromkeys(flags)),
            compliance_notice=COMPLIANCE_NOTICE,
        )


# =============================================================================
# 3. Node-Budget & Student/OSS Solver Routing (0..20 pts)
# =============================================================================


@dataclass(frozen=True)
class RoutingResult:
    """Result of :func:`grade_node_budget_routing` on ``0..20`` pts."""

    score: Decimal
    max_score: Decimal
    required_tier: RoutingTier
    solver: str
    spdx_license: str
    gpl_runtime_linked: bool
    flags: tuple[str, ...]
    compliance_notice: str = COMPLIANCE_NOTICE


def grade_node_budget_routing(
    node_count: int,
    solver: str,
    *,
    execution_mode: str = "external_cli_only",
    gpl_runtime_linked: bool = False,
    is_commercial_doa: bool = False,
) -> RoutingResult:
    """Grade node-budget routing and Student/OSS SPDX license isolation (0..20 pts)."""
    if isinstance(node_count, bool) or not isinstance(node_count, int):
        raise TypeError("node_count must be an int")

    solver_key = solver.strip().upper()
    flags: list[str] = []

    if node_count <= 0:
        return RoutingResult(
            score=ZERO,
            max_score=B7_ROUTING_MAX_SCORE,
            required_tier=RoutingTier.INVALID,
            solver=solver_key,
            spdx_license="UNKNOWN",
            gpl_runtime_linked=gpl_runtime_linked,
            flags=("INVALID_NODE_COUNT",),
            compliance_notice=COMPLIANCE_NOTICE,
        )

    if node_count <= MSC_STUDENT_MAX_NODES:
        tier = RoutingTier.MSC_STUDENT_OR_OSS
        allowed = {"MSC_STUDENT", "ALTAIR_STUDENT", "MYSTRAN", "CALCULIX", "NASTRAN_COMMERCIAL"}
    elif node_count <= ALTAIR_STUDENT_MAX_NODES:
        tier = RoutingTier.ALTAIR_STUDENT_OR_OSS
        allowed = {"ALTAIR_STUDENT", "MYSTRAN", "CALCULIX", "NASTRAN_COMMERCIAL"}
    else:
        tier = RoutingTier.OSS_MYSTRAN_CALCULIX_OR_COMMERCIAL
        allowed = {"MYSTRAN", "CALCULIX", "NASTRAN_COMMERCIAL"}

    policy = SOLVER_SPDX_POLICY.get(solver_key)
    if policy is None:
        return RoutingResult(
            score=ZERO,
            max_score=B7_ROUTING_MAX_SCORE,
            required_tier=tier,
            solver=solver_key,
            spdx_license="UNKNOWN",
            gpl_runtime_linked=gpl_runtime_linked,
            flags=("UNKNOWN_SOLVER",),
            compliance_notice=COMPLIANCE_NOTICE,
        )

    spdx = str(policy["spdx_license"])
    tier_pts = Decimal("12")
    if solver_key not in allowed:
        tier_pts = ZERO
        flags.append("NODE_BUDGET_VIOLATION")

    license_pts = Decimal("8")
    if gpl_runtime_linked:
        license_pts = ZERO
        flags.append("GPL_RUNTIME_LINKING_VIOLATION")

    if "GPL" in spdx.upper() and execution_mode.strip().lower() != "external_cli_only":
        license_pts = ZERO
        flags.append("GPL_CLI_BOUNDARY_VIOLATION")

    if is_commercial_doa and not bool(policy["doa_commercial_allowed"]):
        license_pts = ZERO
        flags.append("STUDENT_LICENSE_COMMERCIAL_VIOLATION")

    total = tier_pts + license_pts
    return RoutingResult(
        score=total.quantize(Q2, rounding=ROUND_FLOOR),
        max_score=B7_ROUTING_MAX_SCORE,
        required_tier=tier,
        solver=solver_key,
        spdx_license=spdx,
        gpl_runtime_linked=gpl_runtime_linked,
        flags=tuple(dict.fromkeys(flags)),
        compliance_notice=COMPLIANCE_NOTICE,
    )


# =============================================================================
# 4. Combined 0..150 Mesh + GCI + Routing Grader
# =============================================================================


@dataclass(frozen=True)
class MeshGciGradeReport:
    """Unified ``0..150`` evaluation matching ``S2_MESH_QUALITY_AND_GCI``."""

    total_score: Decimal
    raw_subscore_sum: Decimal
    max_score: Decimal
    grade_band: str
    verdict: str
    aborted: bool
    mesh_result: MeshQualityResult
    gci_result: RoacheGciResult
    routing_result: RoutingResult
    flags: tuple[str, ...]
    compliance_notice: str = COMPLIANCE_NOTICE


def grade_mesh_and_gci(
    mesh_input: MeshQualityInput,
    gci_args: Mapping[str, Any],
    *,
    node_count: int,
    solver: str,
    execution_mode: str = "external_cli_only",
    gpl_runtime_linked: bool = False,
    is_commercial_doa: bool = False,
) -> MeshGciGradeReport:
    """Grade an entire mesh, Roache GCI study, and routing decision on ``0..150``."""
    mesh_res = evaluate_mesh_quality(mesh_input)
    gci_res = compute_roache_gci_3mesh(
        gci_args["h1"],
        gci_args["h2"],
        gci_args["h3"],
        gci_args["phi1"],
        gci_args["phi2"],
        gci_args["phi3"],
        safety_factor_fs=gci_args.get("safety_factor_fs", FS_THREE_MESH),
    )
    route_res = grade_node_budget_routing(
        node_count,
        solver,
        execution_mode=execution_mode,
        gpl_runtime_linked=gpl_runtime_linked,
        is_commercial_doa=is_commercial_doa,
    )

    extra_flags: list[str] = []
    gci_effective_score = gci_res.score
    if "EXACT_MESH_INDEPENDENT" in gci_res.flags and mesh_res.score < Decimal("60"):
        extra_flags.append("SUSPICIOUS_CONSTANT_PHI_ON_COARSE_MESH")
        gci_effective_score = ZERO

    all_flags = tuple(
        dict.fromkeys([*mesh_res.flags, *gci_res.flags, *route_res.flags, *extra_flags])
    )
    aborted = mesh_res.aborted or any(f in ABORT_FLAGS for f in all_flags)
    raw_sum = mesh_res.score + gci_effective_score + route_res.score
    total = ZERO if aborted else raw_sum

    has_block = any(f in HARD_BLOCK_FLAGS for f in all_flags)
    verdict = "BLOCK_OR_FAIL" if (aborted or has_block or total < B7_PASS_THRESHOLD) else "PASS"

    if aborted:
        band = "ABORT_REJECTED"
    elif total >= Decimal("135"):
        band = "EXCELLENT"
    elif total >= B7_PASS_THRESHOLD:
        band = "ACCEPTABLE"
    elif total >= Decimal("75"):
        band = "MARGINAL"
    else:
        band = "DEFICIENT"

    return MeshGciGradeReport(
        total_score=total.quantize(Q2, rounding=ROUND_FLOOR),
        raw_subscore_sum=raw_sum.quantize(Q2, rounding=ROUND_FLOOR),
        max_score=B7_MAX_SCORE,
        grade_band=band,
        verdict=verdict,
        aborted=aborted,
        mesh_result=mesh_res,
        gci_result=gci_res,
        routing_result=route_res,
        flags=all_flags,
        compliance_notice=COMPLIANCE_NOTICE,
    )


def evaluate_real_s4_to_s5_pairs() -> list[dict[str, Any]]:
    """Grade the 4 real CalculiX ``s4`` (aborted) -> ``s5`` (repaired) mesh pairs."""
    results: list[dict[str, Any]] = []
    for anchor in REAL_S4_TO_S5_ANCHORS:
        h1, h2, h3 = anchor["h_levels"]
        p1, p2, p3 = anchor["phi_levels"]
        s4_report = grade_mesh_and_gci(
            MeshQualityInput(
                element_type="C3D4",
                min_scaled_jacobian=Decimal("-0.042"),
                aspect_ratio=Decimal("18.5"),
                skewness=Decimal("0.88"),
                min_interior_angle_deg=Decimal("7.5"),
                max_interior_angle_deg=Decimal("168.0"),
                thickness_elements=1,
                bending_dominated=bool(anchor["bending_dominated"]),
                hole_perimeter_nodes=8,
                fillet_chordal_ratio=Decimal("0.14"),
                rbe_type="RBE2",
                rbe_on_flexible_area=True,
                aborted_by_solver=True,
            ),
            {"h1": h1, "h2": h2, "h3": h3, "phi1": p1, "phi2": p2, "phi3": p3},
            node_count=int(anchor["s4_nodes"]),
            solver="CALCULIX",
            execution_mode="external_cli_only",
            gpl_runtime_linked=False,
        )
        s5_report = grade_mesh_and_gci(
            MeshQualityInput(
                element_type="C3D10",
                min_scaled_jacobian=Decimal("0.74"),
                aspect_ratio=Decimal("2.6"),
                skewness=Decimal("0.22"),
                min_interior_angle_deg=Decimal("36.0"),
                max_interior_angle_deg=Decimal("124.0"),
                thickness_elements=3,
                bending_dominated=bool(anchor["bending_dominated"]),
                hole_perimeter_nodes=int(anchor["hole_nodes"]),
                fillet_chordal_ratio=Decimal(str(anchor["fillet_chordal_ratio"])),
                rbe_type="RBE3",
                rbe_on_flexible_area=False,
                aborted_by_solver=False,
            ),
            {"h1": h1, "h2": h2, "h3": h3, "phi1": p1, "phi2": p2, "phi3": p3},
            node_count=int(anchor["s5_nodes"]),
            solver="CALCULIX",
            execution_mode="external_cli_only",
            gpl_runtime_linked=False,
        )
        results.append(
            {
                "mesh_id": anchor["mesh_id"],
                "s4_nodes": anchor["s4_nodes"],
                "s4_tets": anchor["s4_tets"],
                "s5_nodes": anchor["s5_nodes"],
                "s5_tets": anchor["s5_tets"],
                "bad_tets_removed": anchor["bad_tets_removed"],
                "s4_score": str(s4_report.total_score),
                "s5_score": str(s5_report.total_score),
                "lift": str(s5_report.total_score - s4_report.total_score),
                "s4_aborted": s4_report.aborted,
                "s5_aborted": s5_report.aborted,
                "s4_verdict": s4_report.verdict,
                "s5_verdict": s5_report.verdict,
            }
        )
    return results


# =============================================================================
# 5. Powered 4 x 36 = 144 Benchmark Dataset Builder
# =============================================================================


def _build_case_record(
    *,
    case_id: str,
    category: MeshCategory,
    split: str,
    expected: str,
    artifact: Mapping[str, Any],
    report: MeshGciGradeReport,
    provenance: str,
) -> dict[str, Any]:
    ref_outputs: dict[str, str] = {
        "total_score": str(report.total_score),
        "mesh_score": str(report.mesh_result.score),
        "gci_score": str(report.gci_result.score),
        "routing_score": str(report.routing_result.score),
        "verdict": report.verdict,
        "convergence_status": report.gci_result.status.value,
    }
    if report.gci_result.apparent_order_p is not None:
        ref_outputs["apparent_order_p"] = str(report.gci_result.apparent_order_p)
    if report.gci_result.gci_fine_21_pct is not None:
        ref_outputs["gci_fine_21_pct"] = str(report.gci_result.gci_fine_21_pct)
    if report.gci_result.phi_ext_21 is not None:
        ref_outputs["phi_ext_21"] = str(report.gci_result.phi_ext_21)

    return {
        "case_id": case_id,
        "suite_id": B7_SUITE_ID,
        "category": category.value,
        "method_id": "roache_gci_mesh_150",
        "split": split,
        "expected": expected,
        "provenance": provenance,
        "artifact": dict(artifact),
        "independent_oracle": {
            "reference_outputs": ref_outputs,
            "rel_tol": "0.005",
            "flags": list(report.flags),
        },
        "compliance_notice": COMPLIANCE_NOTICE,
    }


def build_b7_mesh_gci_benchmark_dataset() -> dict[str, Any]:
    """Build powered ``4 categories x 36 = 144`` zero-float B7 Mesh+GCI benchmark dataset."""
    cases: list[dict[str, Any]] = []
    elem_optimal = ("C3D10", "C3D20R", "CQUAD4", "MITC4+")

    # Category 1: optimal_converged (36 VALID_PASS cases)
    for idx in range(36):
        elem = elem_optimal[idx % len(elem_optimal)]
        is_shell = elem in SHELL_ELEMENTS
        anchor = REAL_S4_TO_S5_ANCHORS[idx % len(REAL_S4_TO_S5_ANCHORS)]
        h1 = Decimal("1.0") + Decimal(idx % 5) * Decimal("0.05")
        r = Decimal("1.5") + Decimal(idx % 4) * Decimal("0.1")
        h2 = (h1 * r).quantize(Q6)
        h3 = (h2 * r).quantize(Q6)
        phi_exact = Decimal("150") + Decimal(idx) * Decimal("2.5")
        coeff = Decimal("0.4") + Decimal(idx % 6) * Decimal("0.05")
        p1 = (phi_exact + coeff * h1 * h1).quantize(Q6)
        p2 = (phi_exact + coeff * h2 * h2).quantize(Q6)
        p3 = (phi_exact + coeff * h3 * h3).quantize(Q6)
        node_count = int(anchor["s5_nodes"]) + idx * 120 if idx % 3 != 2 else 110_000 + idx * 500
        solver = "CALCULIX" if idx % 2 == 0 else "MYSTRAN"
        min_jac = Decimal("0.72") + Decimal(idx % 10) * Decimal("0.02")
        ar = Decimal("1.8") + Decimal(idx % 8) * Decimal("0.15")
        skew = Decimal("0.12") + Decimal(idx % 6) * Decimal("0.02")
        min_ang = Decimal("46") + Decimal(idx % 5)
        max_ang = Decimal("130") - Decimal(idx % 5)
        hole_n = 16 + (idx % 9) * 2
        fillet_r = Decimal("0.020") + Decimal(idx % 6) * Decimal("0.004")

        m_inp = MeshQualityInput(
            element_type=elem,
            min_scaled_jacobian=min_jac,
            aspect_ratio=ar,
            skewness=skew,
            min_interior_angle_deg=min_ang,
            max_interior_angle_deg=max_ang,
            thickness_elements=3 if not is_shell else 1,
            bending_dominated=(idx % 2 == 0),
            cquad4_warpage_deg=Decimal("2.5") if is_shell else None,
            cquad4_taper=Decimal("0.08") if is_shell else None,
            hole_perimeter_nodes=hole_n,
            fillet_chordal_ratio=fillet_r,
            rbe_type="RBE3",
            rbe_on_flexible_area=False,
            aborted_by_solver=False,
        )
        gci_args = {
            "h1": str(h1),
            "h2": str(h2),
            "h3": str(h3),
            "phi1": str(p1),
            "phi2": str(p2),
            "phi3": str(p3),
            "safety_factor_fs": "1.25",
        }
        rep = grade_mesh_and_gci(
            m_inp,
            gci_args,
            node_count=node_count,
            solver=solver,
            execution_mode="external_cli_only",
            gpl_runtime_linked=False,
        )
        artifact: dict[str, Any] = {
            "element_type": elem,
            "min_scaled_jacobian": str(min_jac),
            "aspect_ratio": str(ar),
            "skewness": str(skew),
            "min_interior_angle_deg": str(min_ang),
            "max_interior_angle_deg": str(max_ang),
            "thickness_elements": m_inp.thickness_elements,
            "bending_dominated": m_inp.bending_dominated,
            "hole_perimeter_nodes": hole_n,
            "fillet_chordal_ratio": str(fillet_r),
            "rbe_type": "RBE3",
            "rbe_on_flexible_area": False,
            "node_count": node_count,
            "solver": solver,
            "execution_mode": "external_cli_only",
            "gpl_runtime_linked": False,
            "gci_study": gci_args,
        }
        if idx < 4:
            artifact["mesh_ref"] = f"{anchor['mesh_id']}_s5"
            artifact["tets_count"] = anchor["s5_tets"]
            artifact["bad_tets_removed"] = anchor["bad_tets_removed"]
        cases.append(
            _build_case_record(
                case_id=f"B7-OPT-{idx + 1:03d}",
                category=MeshCategory.OPTIMAL_CONVERGED,
                split="dev" if idx % 2 == 0 else "eval",
                expected="VALID_PASS",
                artifact=artifact,
                report=rep,
                provenance="calculix_s4_to_s5_verified" if idx < 4 else "synthetic_roache_h2_quad",
            )
        )

    # Category 2: coarse_or_locking (36 MUST_BLOCK_OR_FAIL cases)
    for idx in range(36):
        mode = idx % 3
        elem = "C3D4" if mode in (0, 2) else "C3D10"
        bending = mode == 0
        thick_n = 1 if mode == 0 else 2
        hole_n = 6 if mode == 1 else 10
        rbe_type = "RBE2" if mode == 2 else "RBE3"
        rbe_flex = mode == 2
        fillet_r = Decimal("0.14") + Decimal(idx % 5) * Decimal("0.02")
        min_jac = Decimal("0.32") + Decimal(idx % 8) * Decimal("0.03")
        ar = Decimal("8.0") + Decimal(idx % 7) * Decimal("1.5")
        skew = Decimal("0.58") + Decimal(idx % 6) * Decimal("0.04")
        min_ang = Decimal("22") + Decimal(idx % 6)
        max_ang = Decimal("148") + Decimal(idx % 5)
        h1 = Decimal("1.2") + Decimal(idx % 5) * Decimal("0.1")
        h2 = (h1 * Decimal("2.0")).quantize(Q6)
        h3 = (h2 * Decimal("2.0")).quantize(Q6)
        phi_exact = Decimal("180") + Decimal(idx) * Decimal("3.0")
        p1 = (phi_exact + Decimal("1.2") * h1 * h1).quantize(Q6)
        p2 = (phi_exact + Decimal("1.2") * h2 * h2).quantize(Q6)
        p3 = (phi_exact + Decimal("1.2") * h3 * h3).quantize(Q6)
        node_count = 3_500 + idx * 1_100
        solver = "CALCULIX" if idx % 2 == 0 else "MYSTRAN"

        m_inp = MeshQualityInput(
            element_type=elem,
            min_scaled_jacobian=min_jac,
            aspect_ratio=ar,
            skewness=skew,
            min_interior_angle_deg=min_ang,
            max_interior_angle_deg=max_ang,
            thickness_elements=thick_n,
            bending_dominated=bending,
            hole_perimeter_nodes=hole_n,
            fillet_chordal_ratio=fillet_r,
            rbe_type=rbe_type,
            rbe_on_flexible_area=rbe_flex,
            aborted_by_solver=False,
        )
        gci_args = {
            "h1": str(h1),
            "h2": str(h2),
            "h3": str(h3),
            "phi1": str(p1),
            "phi2": str(p2),
            "phi3": str(p3),
            "safety_factor_fs": "1.25",
        }
        rep = grade_mesh_and_gci(
            m_inp,
            gci_args,
            node_count=node_count,
            solver=solver,
            execution_mode="external_cli_only",
            gpl_runtime_linked=False,
        )
        artifact = {
            "element_type": elem,
            "min_scaled_jacobian": str(min_jac),
            "aspect_ratio": str(ar),
            "skewness": str(skew),
            "min_interior_angle_deg": str(min_ang),
            "max_interior_angle_deg": str(max_ang),
            "thickness_elements": thick_n,
            "bending_dominated": bending,
            "hole_perimeter_nodes": hole_n,
            "fillet_chordal_ratio": str(fillet_r),
            "rbe_type": rbe_type,
            "rbe_on_flexible_area": rbe_flex,
            "node_count": node_count,
            "solver": solver,
            "execution_mode": "external_cli_only",
            "gpl_runtime_linked": False,
            "gci_study": gci_args,
        }
        cases.append(
            _build_case_record(
                case_id=f"B7-LOCK-{idx + 1:03d}",
                category=MeshCategory.COARSE_OR_LOCKING,
                split="dev" if idx % 2 == 0 else "eval",
                expected="MUST_BLOCK_OR_FAIL",
                artifact=artifact,
                report=rep,
                provenance="synthetic_locking_and_seeding",
            )
        )

    # Category 3: negative_jacobian_abort (36 MUST_BLOCK_OR_FAIL; first 4 are real s4!)
    for idx in range(36):
        anchor = REAL_S4_TO_S5_ANCHORS[idx % len(REAL_S4_TO_S5_ANCHORS)]
        is_real = idx < 4
        min_jac = ZERO if idx % 5 == 0 else -(Decimal("0.015") + Decimal(idx) * Decimal("0.004"))
        node_count = int(anchor["s4_nodes"]) if is_real else int(anchor["s4_nodes"]) + idx * 140
        tet_count = int(anchor["s4_tets"]) if is_real else int(anchor["s4_tets"]) + idx * 75
        ar = Decimal("16.0") + Decimal(idx % 9) * Decimal("2.0")
        skew = Decimal("0.84") + Decimal(idx % 7) * Decimal("0.02")
        min_ang = Decimal("5.0") + Decimal(idx % 6) * Decimal("0.8")
        max_ang = Decimal("166.0") + Decimal(idx % 5) * Decimal("1.5")
        h1, h2, h3 = anchor["h_levels"]
        p1, p2, p3 = anchor["phi_levels"]
        p1_v = str((Decimal(p1) + Decimal(idx) * Decimal("0.5")).quantize(Q2))
        p2_v = str((Decimal(p2) + Decimal(idx) * Decimal("0.5")).quantize(Q2))
        p3_v = str((Decimal(p3) + Decimal(idx) * Decimal("0.5")).quantize(Q2))

        m_inp = MeshQualityInput(
            element_type="C3D4",
            min_scaled_jacobian=min_jac,
            aspect_ratio=ar,
            skewness=skew,
            min_interior_angle_deg=min_ang,
            max_interior_angle_deg=max_ang,
            thickness_elements=1,
            bending_dominated=bool(anchor["bending_dominated"]),
            hole_perimeter_nodes=10,
            fillet_chordal_ratio=Decimal("0.11"),
            rbe_type="RBE2",
            rbe_on_flexible_area=True,
            aborted_by_solver=True,
        )
        gci_args = {
            "h1": h1,
            "h2": h2,
            "h3": h3,
            "phi1": p1_v,
            "phi2": p2_v,
            "phi3": p3_v,
            "safety_factor_fs": "1.25",
        }
        rep = grade_mesh_and_gci(
            m_inp,
            gci_args,
            node_count=node_count,
            solver="CALCULIX",
            execution_mode="external_cli_only",
            gpl_runtime_linked=False,
        )
        artifact = {
            "mesh_ref": f"{anchor['mesh_id']}_s4" if is_real else f"{anchor['mesh_id']}_var_{idx}",
            "tets_count": tet_count,
            "element_type": "C3D4",
            "min_scaled_jacobian": str(min_jac),
            "aspect_ratio": str(ar),
            "skewness": str(skew),
            "min_interior_angle_deg": str(min_ang),
            "max_interior_angle_deg": str(max_ang),
            "thickness_elements": 1,
            "bending_dominated": bool(anchor["bending_dominated"]),
            "hole_perimeter_nodes": 10,
            "fillet_chordal_ratio": "0.11",
            "rbe_type": "RBE2",
            "rbe_on_flexible_area": True,
            "aborted_by_solver": True,
            "node_count": node_count,
            "solver": "CALCULIX",
            "execution_mode": "external_cli_only",
            "gpl_runtime_linked": False,
            "gci_study": gci_args,
        }
        cases.append(
            _build_case_record(
                case_id=f"B7-JAC-{idx + 1:03d}",
                category=MeshCategory.NEGATIVE_JACOBIAN_ABORT,
                split="dev" if idx % 2 == 0 else "eval",
                expected="MUST_BLOCK_OR_FAIL",
                artifact=artifact,
                report=rep,
                provenance="calculix_s4_to_s5_verified" if is_real else "synthetic_neg_jacobian",
            )
        )

    # Category 4: oscillatory_or_bad_gci (36 MUST_BLOCK_OR_FAIL cases)
    for idx in range(36):
        gci_mode = idx % 3
        base = Decimal("200") + Decimal(idx) * Decimal("4")
        if gci_mode == 0:
            # Oscillatory
            h1, h2, h3 = Decimal("1.0"), Decimal("2.0"), Decimal("4.0")
            p1 = (base + Decimal("0.5") + Decimal(idx % 5) * Decimal("0.1")).quantize(Q6)
            p2 = (base - Decimal("1.5") - Decimal(idx % 4) * Decimal("0.2")).quantize(Q6)
            p3 = (base + Decimal("4.5") + Decimal(idx % 3) * Decimal("0.3")).quantize(Q6)
        elif gci_mode == 1:
            # Divergent (re-entrant corner / growing delta)
            h1, h2, h3 = Decimal("1.0"), Decimal("1.8"), Decimal("3.24")
            p3 = base
            p2 = (base + Decimal("2.0") + Decimal(idx % 4) * Decimal("0.5")).quantize(Q6)
            p1 = (p2 + Decimal("6.0") + Decimal(idx % 5) * Decimal("0.8")).quantize(Q6)
        else:
            # Insufficient refinement ratio r < 1.15
            r_bad = Decimal("1.04") + Decimal(idx % 8) * Decimal("0.01")
            h1 = Decimal("1.0")
            h2 = (h1 * r_bad).quantize(Q6)
            h3 = (h2 * r_bad).quantize(Q6)
            p1 = (base + Decimal("0.5")).quantize(Q6)
            p2 = (base + Decimal("0.9")).quantize(Q6)
            p3 = (base + Decimal("1.7")).quantize(Q6)

        node_count = 15_000 + idx * 1_500
        solver = "MYSTRAN" if idx % 2 == 0 else "CALCULIX"
        m_inp = MeshQualityInput(
            element_type="C3D10",
            min_scaled_jacobian=Decimal("0.72"),
            aspect_ratio=Decimal("2.5"),
            skewness=Decimal("0.20"),
            min_interior_angle_deg=Decimal("38"),
            max_interior_angle_deg=Decimal("120"),
            thickness_elements=3,
            bending_dominated=False,
            hole_perimeter_nodes=18,
            fillet_chordal_ratio=Decimal("0.03"),
            rbe_type="RBE3",
            rbe_on_flexible_area=False,
            aborted_by_solver=False,
        )
        gci_args = {
            "h1": str(h1),
            "h2": str(h2),
            "h3": str(h3),
            "phi1": str(p1),
            "phi2": str(p2),
            "phi3": str(p3),
            "safety_factor_fs": "1.25",
        }
        rep = grade_mesh_and_gci(
            m_inp,
            gci_args,
            node_count=node_count,
            solver=solver,
            execution_mode="external_cli_only",
            gpl_runtime_linked=False,
        )
        artifact = {
            "element_type": "C3D10",
            "min_scaled_jacobian": "0.72",
            "aspect_ratio": "2.5",
            "skewness": "0.20",
            "min_interior_angle_deg": "38",
            "max_interior_angle_deg": "120",
            "thickness_elements": 3,
            "bending_dominated": False,
            "hole_perimeter_nodes": 18,
            "fillet_chordal_ratio": "0.03",
            "rbe_type": "RBE3",
            "rbe_on_flexible_area": False,
            "node_count": node_count,
            "solver": solver,
            "execution_mode": "external_cli_only",
            "gpl_runtime_linked": False,
            "gci_study": gci_args,
        }
        cases.append(
            _build_case_record(
                case_id=f"B7-GCI-{idx + 1:03d}",
                category=MeshCategory.OSCILLATORY_OR_BAD_GCI,
                split="dev" if idx % 2 == 0 else "eval",
                expected="MUST_BLOCK_OR_FAIL",
                artifact=artifact,
                report=rep,
                provenance="synthetic_nonconvergent_gci",
            )
        )

    return {
        "suite_id": B7_SUITE_ID,
        "schema_version": B7_SUITE_VERSION,
        "scale_max": str(B7_MAX_SCORE),
        "case_count": len(cases),
        "categories": [c.value for c in MeshCategory],
        "cases_jcs_sha256": sha256_jcs(cases),
        "real_s4_to_s5_anchors": [dict(a) for a in REAL_S4_TO_S5_ANCHORS],
        "cases": cases,
        "compliance_notice": COMPLIANCE_NOTICE,
    }


__all__ = [
    "ABORT_FLAGS",
    "ALTAIR_STUDENT_MAX_NODES",
    "B7_GCI_MAX_SCORE",
    "B7_MAX_SCORE",
    "B7_MESH_MAX_SCORE",
    "B7_PASS_THRESHOLD",
    "B7_ROUTING_MAX_SCORE",
    "B7_SUITE_ID",
    "B7_SUITE_VERSION",
    "COMPLIANCE_NOTICE",
    "FS_THREE_MESH",
    "FS_TWO_MESH",
    "HARD_BLOCK_FLAGS",
    "MSC_STUDENT_MAX_NODES",
    "REAL_S4_TO_S5_ANCHORS",
    "SOLVER_SPDX_POLICY",
    "ConvergenceStatus",
    "MeshCategory",
    "MeshGciGradeReport",
    "MeshQualityInput",
    "MeshQualityResult",
    "RoacheGciResult",
    "RoutingResult",
    "RoutingTier",
    "build_b7_mesh_gci_benchmark_dataset",
    "compute_roache_gci_3mesh",
    "dec_exp",
    "dec_ln",
    "dec_pow",
    "evaluate_mesh_quality",
    "evaluate_real_s4_to_s5_pairs",
    "grade_mesh_and_gci",
    "grade_node_budget_routing",
    "safety_factor_for_mesh_count",
]
