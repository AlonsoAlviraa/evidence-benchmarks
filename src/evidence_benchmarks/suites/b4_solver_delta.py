"""B4: Independent solver/FEM .f06 & BDF regression benchmark with pre-registered gates.

Enforces pre-registered engineering acceptance thresholds in pure Decimal:
  - 6-DOF static equilibrium residual < 1e-4
  - Solver numerical epsilon (EPSILON) < 1e-9
  - Stiffness matrix MAXRATIO < 1e7
  - Dual-solver concordance (e.g. MYSTRAN vs. CalculiX) within pre-registered tolerance
  - Metamorphic invariance under node/element ID renumbering
"""

from __future__ import annotations

from dataclasses import dataclass
from decimal import ROUND_CEILING, Decimal

from evidence_benchmarks.decimal_stats import isolated_decimal_context, to_decimal

ZERO = Decimal("0")

# Public NAFEMS TNSB Rev. 3 structural benchmark reference targets (pure Decimal, MPa).
NAFEMS_PUBLIC_TARGETS_MPA: dict[str, Decimal] = {
    "LE1_elliptic_membrane_sy_D": Decimal("92.7"),
    "LE10_thick_plate_sy_D": Decimal("-5.38"),
    "LE11_solid_cylinder_sz_A": Decimal("-105.0"),
}


def verify_nafems_target(
    benchmark_id: str,
    computed_stress_mpa: Decimal,
    rel_tol: Decimal = Decimal("0.02"),
) -> tuple[bool, Decimal]:
    """Check a solver's computed stress against a public NAFEMS reference target."""
    if benchmark_id not in NAFEMS_PUBLIC_TARGETS_MPA:
        raise KeyError(f"Unknown NAFEMS public target: {benchmark_id}")
    ref = NAFEMS_PUBLIC_TARGETS_MPA[benchmark_id]
    got = to_decimal(computed_stress_mpa, "computed_stress_mpa")
    tol = to_decimal(rel_tol, "rel_tol")
    if tol < ZERO:
        raise ValueError(f"rel_tol must be >= 0; got {tol}")
    with isolated_decimal_context(prec=34):
        rel_err = (abs(got - ref) / abs(ref)).quantize(Decimal("0.0001"), rounding=ROUND_CEILING)
    return (rel_err <= tol, rel_err)


@dataclass(frozen=True)
class SolverAuditMetrics:
    """Pre-registered pure-Decimal FEM solver health & concordance metrics."""

    equilibrium_residual_6dof: Decimal
    solver_epsilon: Decimal
    maxratio: Decimal
    dual_solver_rel_diff: Decimal
    metamorphic_renumber_diff: Decimal
    gpl_runtime_linked: bool = False


@dataclass(frozen=True)
class B4GateResult:
    """Result of checking a solver run against pre-registered B4 acceptance thresholds."""

    passed: bool
    failed_checks: tuple[str, ...]


def evaluate_b4_solver_gates(
    metrics: SolverAuditMetrics,
    max_eq_residual: Decimal = Decimal("1e-4"),
    max_epsilon: Decimal = Decimal("1e-9"),
    max_maxratio: Decimal = Decimal("1e7"),
    max_dual_rel_diff: Decimal = Decimal("0.01"),
    max_renumber_diff: Decimal = Decimal("1e-6"),
) -> B4GateResult:
    """Evaluate solver metrics against pre-registered pure-Decimal B4 gates."""
    eq = to_decimal(metrics.equilibrium_residual_6dof, "equilibrium_residual_6dof")
    eps = to_decimal(metrics.solver_epsilon, "solver_epsilon")
    mr = to_decimal(metrics.maxratio, "maxratio")
    dual = to_decimal(metrics.dual_solver_rel_diff, "dual_solver_rel_diff")
    meta = to_decimal(metrics.metamorphic_renumber_diff, "metamorphic_renumber_diff")
    max_eq = to_decimal(max_eq_residual, "max_eq_residual")
    max_eps = to_decimal(max_epsilon, "max_epsilon")
    max_mr = to_decimal(max_maxratio, "max_maxratio")
    max_dual = to_decimal(max_dual_rel_diff, "max_dual_rel_diff")
    max_meta = to_decimal(max_renumber_diff, "max_renumber_diff")

    failed: list[str] = []
    if eq < ZERO:
        failed.append(f"equilibrium_residual_6dof={eq} < 0")
    elif abs(eq) >= max_eq:
        failed.append(f"equilibrium_residual_6dof={eq} (abs={abs(eq)}) >= {max_eq}")
    if abs(eps) >= max_eps:
        failed.append(f"solver_epsilon={eps} (abs={abs(eps)}) >= {max_eps}")
    if mr < ZERO:
        failed.append(f"maxratio={mr} < 0")
    elif abs(mr) >= max_mr:
        failed.append(f"maxratio={mr} (abs={abs(mr)}) >= {max_mr}")
    if dual < ZERO:
        failed.append(f"dual_solver_rel_diff={dual} < 0")
    elif abs(dual) > max_dual:
        failed.append(f"dual_solver_rel_diff={dual} (abs={abs(dual)}) > {max_dual}")
    if meta < ZERO:
        failed.append(f"metamorphic_renumber_diff={meta} < 0")
    elif abs(meta) > max_meta:
        failed.append(f"metamorphic_renumber_diff={meta} (abs={abs(meta)}) > {max_meta}")
    if metrics.gpl_runtime_linked:
        failed.append("gpl_runtime_linked=True")

    return B4GateResult(passed=(len(failed) == 0), failed_checks=tuple(failed))
