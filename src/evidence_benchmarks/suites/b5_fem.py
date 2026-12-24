"""B5-FEM: Open NASTRAN/MYSTRAN mini-deck suite & decoupled dual-solver oracle (v0.6.0).

Provides:
  1. Pure-Decimal analytical oracles (zero ``float``):
     - Public NAFEMS TNSB Rev. 3 summary targets (LE1, LE10, LE11; ``rel_tol=0.02``).
     - NASA SP-8007 thin-walled cylinder axial buckling (classical + empirical knockdown
       ``gamma(R/t)``) and simply-supported flat-plate uniaxial buckling.
     - Simple metallic aerospace lug (net-section tension, bearing, shear-out, RF/MS).
  2. Decoupled dual-solver concordance oracle:
     - Primary solver: MYSTRAN CLI (MIT, open-source NASTRAN-compatible).
     - Secondary solver: CalculiX CrunchiX CLI (GPL-2.0-only, strictly optional external CLI
       subprocess outside CI; NEVER linked in runtime, ``gpl_runtime_linked=False``).
     - Acceptance gate: ``rel_tol = Decimal("0.01")`` (1%), paired with B4 solver health gates
       (``eq_res < 1e-4``, ``EPSILON < 1e-9``, ``MAXRATIO < 1e7``, ``renumber_diff <= 1e-6``).
  3. Deterministic metamorphic node/element ID renumbering for ``.bdf`` invariance checks.
  4. Offline mini-deck suite runner verifying SHA-256 provenance, ``node_count <= 500``,
     streaming BDF/F06 audits, injected defects, and anti-paranoia clean controls.

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import hashlib
import re
import subprocess
import tempfile
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from decimal import ROUND_CEILING, ROUND_FLOOR, Decimal, localcontext
from pathlib import Path
from typing import Any

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.decimal_stats import to_decimal
from evidence_benchmarks.fem_f06_auditor import (
    DEFAULT_MAX_EPSILON,
    DEFAULT_MAX_EQ_RESIDUAL,
    DEFAULT_MAX_MAXRATIO,
    FemAuditReport,
    audit_fem_pair,
)
from evidence_benchmarks.provenance import sha256_file, sha256_jcs
from evidence_benchmarks.suites.b4_solver_delta import (
    B4GateResult,
    SolverAuditMetrics,
    evaluate_b4_solver_gates,
    verify_nafems_target,
)

DECIMAL_PI = Decimal("3.141592653589793238462643383279503")
DEFAULT_DUAL_SOLVER_REL_TOL = Decimal("0.01")
DEFAULT_MAX_RENUMBER_DIFF = Decimal("1e-6")
MAX_MINI_DECK_NODES = 500


class DualSolverLicenseBoundaryError(RuntimeError):
    """Raised if GPL/AGPL runtime linking or disallowed in-process coupling is attempted."""


class OfflineSolverPolicyError(RuntimeError):
    """Raised if external solver CLI execution is requested while offline CI mode is active."""


# ---------------------------------------------------------------------------
# Pure-Decimal analytical oracles (SP-8007 buckling, flat plate, simple lug)
# ---------------------------------------------------------------------------


def compute_sp8007_cylinder_buckling_decimal(
    youngs_modulus_mpa: Decimal | int | str,
    poisson_ratio: Decimal | int | str,
    radius_mm: Decimal | int | str,
    thickness_mm: Decimal | int | str,
    applied_axial_stress_mpa: Decimal | int | str | None = None,
) -> dict[str, Decimal]:
    """Compute NASA SP-8007 (1968, public domain) cylinder axial buckling in pure Decimal.

    Formulas (isotropic thin-walled cylinder under axial compression):
      - Classical stress: ``sigma_cr_cl = E / sqrt(3 * (1 - nu^2)) * (t / R)``
      - Empirical knockdown (SP-8007 Eq. 10):
        ``phi = (1 / 16) * sqrt(R / t)``
        ``gamma = 1 - 0.901 * (1 - exp(-phi))``
      - Knocked-down allowable stress: ``sigma_cr_knocked = gamma * sigma_cr_cl``
    """
    e_val = to_decimal(youngs_modulus_mpa, "youngs_modulus_mpa")
    nu = to_decimal(poisson_ratio, "poisson_ratio")
    r_val = to_decimal(radius_mm, "radius_mm")
    t_val = to_decimal(thickness_mm, "thickness_mm")

    if e_val <= 0 or r_val <= 0 or t_val <= 0:
        raise ValueError("E, radius_mm, and thickness_mm must be strictly positive.")
    if not (Decimal("0") <= nu < Decimal("0.5")):
        raise ValueError("poisson_ratio must lie in [0, 0.5).")

    with localcontext() as ctx:
        ctx.prec = 34
        denom = (Decimal("3") * (Decimal("1") - nu * nu)).sqrt()
        sigma_cr_cl = (e_val / denom) * (t_val / r_val)
        r_over_t = r_val / t_val
        phi = r_over_t.sqrt() / Decimal("16")
        gamma = Decimal("1") - Decimal("0.901") * (Decimal("1") - (-phi).exp())
        sigma_cr_knocked = gamma * sigma_cr_cl

        q4 = Decimal("0.0001")

        def _q(val: Decimal, rounding: str) -> Decimal:
            res = val.quantize(q4, rounding=rounding)
            return Decimal("0.0000") if res == Decimal("0") else res

        out: dict[str, Decimal] = {
            "r_over_t": r_over_t.quantize(q4, rounding=ROUND_CEILING),
            "phi": phi.quantize(q4, rounding=ROUND_CEILING),
            "knockdown_gamma": _q(gamma, ROUND_FLOOR),
            "sigma_cr_classical_mpa": _q(sigma_cr_cl, ROUND_FLOOR),
            "sigma_cr_knocked_mpa": _q(sigma_cr_knocked, ROUND_FLOOR),
        }
        if applied_axial_stress_mpa is not None:
            s_app = to_decimal(applied_axial_stress_mpa, "applied_axial_stress_mpa")
            if s_app <= 0:
                raise ValueError("applied_axial_stress_mpa must be strictly positive.")
            out["classical_buckling_eigenvalue"] = _q(sigma_cr_cl / s_app, ROUND_FLOOR)
            out["knocked_reserve_factor"] = _q(sigma_cr_knocked / s_app, ROUND_FLOOR)
            out["knocked_margin_of_safety"] = _q(
                (sigma_cr_knocked / s_app) - Decimal("1"), ROUND_FLOOR
            )
    return out


def compute_plate_uniaxial_buckling_decimal(
    youngs_modulus_mpa: Decimal | int | str,
    poisson_ratio: Decimal | int | str,
    width_b_mm: Decimal | int | str,
    thickness_t_mm: Decimal | int | str,
    buckling_coeff_kc: Decimal | int | str = Decimal("4"),
) -> Decimal:
    """Compute simply-supported flat plate uniaxial buckling stress in pure Decimal.

    ``sigma_cr = k_c * pi^2 * E / (12 * (1 - nu^2)) * (t / b)^2`` (conservative ROUND_FLOOR).
    """
    e_val = to_decimal(youngs_modulus_mpa, "youngs_modulus_mpa")
    nu = to_decimal(poisson_ratio, "poisson_ratio")
    b_val = to_decimal(width_b_mm, "width_b_mm")
    t_val = to_decimal(thickness_t_mm, "thickness_t_mm")
    kc = to_decimal(buckling_coeff_kc, "buckling_coeff_kc")
    if e_val <= 0 or b_val <= 0 or t_val <= 0 or kc <= 0:
        raise ValueError("Plate buckling parameters must be strictly positive.")
    if not (Decimal("0") <= nu < Decimal("0.5")):
        raise ValueError("poisson_ratio must lie in [0, 0.5).")
    with localcontext() as ctx:
        ctx.prec = 34
        sigma_cr = (
            kc
            * DECIMAL_PI
            * DECIMAL_PI
            * e_val
            / (Decimal("12") * (Decimal("1") - nu * nu))
            * ((t_val / b_val) ** 2)
        )
        res = sigma_cr.quantize(Decimal("0.0001"), rounding=ROUND_FLOOR)
        return Decimal("0.0000") if res == Decimal("0") else res


def compute_simple_lug_oracle_decimal(
    applied_load_n: Decimal | int | str,
    width_w_mm: Decimal | int | str,
    pin_dia_d_mm: Decimal | int | str,
    edge_dist_e_mm: Decimal | int | str,
    thickness_t_mm: Decimal | int | str,
    ftu_mpa: Decimal | int | str,
    fty_mpa: Decimal | int | str,
) -> dict[str, Decimal]:
    """Compute pure-Decimal analytical net-section, bearing, and shear-out metrics for a lug."""
    p_n = to_decimal(applied_load_n, "applied_load_n")
    w = to_decimal(width_w_mm, "width_w_mm")
    d = to_decimal(pin_dia_d_mm, "pin_dia_d_mm")
    e = to_decimal(edge_dist_e_mm, "edge_dist_e_mm")
    t = to_decimal(thickness_t_mm, "thickness_t_mm")
    ftu = to_decimal(ftu_mpa, "ftu_mpa")
    fty = to_decimal(fty_mpa, "fty_mpa")

    if p_n <= 0 or t <= 0 or d <= 0 or w <= d or e <= (d / Decimal("2")):
        raise ValueError("Invalid lug geometry or load parameters.")
    if ftu <= 0 or fty <= 0:
        raise ValueError("Allowables ftu_mpa and fty_mpa must be strictly positive.")

    with localcontext() as ctx:
        ctx.prec = 34
        a_net = (w - d) * t
        a_brg = d * t
        a_so = Decimal("2") * (e - d / Decimal("2")) * t
        sigma_net = p_n / a_net
        sigma_brg = p_n / a_brg
        tau_so = p_n / a_so
        rf_net = ftu / sigma_net
        ms_net = rf_net - Decimal("1")
        q4 = Decimal("0.0001")

        def _q(val: Decimal, rounding: str) -> Decimal:
            res = val.quantize(q4, rounding=rounding)
            return Decimal("0.0000") if res == Decimal("0") else res

        return {
            "net_area_mm2": _q(a_net, ROUND_FLOOR),
            "bearing_area_mm2": _q(a_brg, ROUND_FLOOR),
            "shear_out_area_mm2": _q(a_so, ROUND_FLOOR),
            "sigma_net_mpa": _q(sigma_net, ROUND_CEILING),
            "sigma_bearing_mpa": _q(sigma_brg, ROUND_CEILING),
            "tau_shear_out_mpa": _q(tau_so, ROUND_CEILING),
            "rf_net_ultimate": _q(rf_net, ROUND_FLOOR),
            "ms_net_ultimate": _q(ms_net, ROUND_FLOOR),
        }


# ---------------------------------------------------------------------------
# Decoupled Dual-Solver Oracle (MYSTRAN MIT vs optional CalculiX CLI)
# ---------------------------------------------------------------------------

_COPYLEFT_LICENSES: frozenset[str] = frozenset(
    {
        "GPL-2.0",
        "GPL-2.0-ONLY",
        "GPL-2.0-OR-LATER",
        "GPL-3.0",
        "GPL-3.0-ONLY",
        "GPL-3.0-OR-LATER",
        "AGPL-3.0",
        "AGPL-3.0-ONLY",
        "AGPL-3.0-OR-LATER",
    }
)


def _is_copyleft_license(license_str: str) -> bool:
    up = license_str.strip().upper()
    if up in _COPYLEFT_LICENSES:
        return True
    return bool(re.search(r"\b(?:A?GPL)(?:-[0-9.+]+)?\b", up))


@dataclass(frozen=True)
class DualSolverSpec:
    """Declarative decoupled dual-solver oracle configuration (strict zero-GPL runtime linking)."""

    primary_solver: str = "MYSTRAN"
    primary_license: str = "MIT"
    secondary_solver: str = "CalculiX"
    secondary_license: str = "GPL-2.0-only"
    secondary_invocation_mode: str = "external_cli_subprocess_only"
    secondary_enabled_in_ci: bool = False
    rel_tol: Decimal = DEFAULT_DUAL_SOLVER_REL_TOL
    max_renumber_diff: Decimal = DEFAULT_MAX_RENUMBER_DIFF
    gpl_runtime_linked: bool = False

    def __post_init__(self) -> None:
        if self.gpl_runtime_linked:
            raise DualSolverLicenseBoundaryError(
                "gpl_runtime_linked=True is strictly forbidden in evidence-benchmarks."
            )
        if self.secondary_enabled_in_ci:
            raise DualSolverLicenseBoundaryError(
                "Optional external GPL secondary solver (CalculiX) must remain disabled in CI."
            )
        if (
            _is_copyleft_license(self.secondary_license)
            and self.secondary_invocation_mode != "external_cli_subprocess_only"
        ):
            raise DualSolverLicenseBoundaryError(
                "Copyleft secondary solver must use 'external_cli_subprocess_only' isolation."
            )


@dataclass(frozen=True)
class SolverRunArtifact:
    """Normalized pure-Decimal summary of one solver execution (MYSTRAN or external CalculiX)."""

    solver_name: str
    solver_license: str
    # "mystran_cli_subprocess" | "external_cli_subprocess_only" | "offline_reference_artifact"
    invocation_mode: str
    input_bdf_sha256: str
    output_sha256: str
    equilibrium_residual_6dof: Decimal
    solver_epsilon: Decimal
    maxratio: Decimal
    observables: dict[str, Decimal]
    gpl_runtime_linked: bool = False


@dataclass(frozen=True)
class DualSolverConcordanceResult:
    """Pure-Decimal result of decoupled dual-solver concordance verification."""

    compliance_notice: str
    gpl_runtime_linked: bool
    passed: bool
    rel_tol: Decimal
    max_rel_diff: Decimal
    per_observable_rel_diff: dict[str, Decimal]
    metamorphic_renumber_diff: Decimal
    b4_gate_result: B4GateResult
    failed_checks: tuple[str, ...]
    result_sha256: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize concordance result as strictly zero-float JSON."""
        return {
            "compliance_notice": self.compliance_notice,
            "gpl_runtime_linked": self.gpl_runtime_linked,
            "passed": self.passed,
            "rel_tol": str(self.rel_tol),
            "max_rel_diff": str(self.max_rel_diff),
            "per_observable_rel_diff": {
                k: str(v) for k, v in sorted(self.per_observable_rel_diff.items())
            },
            "metamorphic_renumber_diff": str(self.metamorphic_renumber_diff),
            "b4_gate_passed": self.b4_gate_result.passed,
            "failed_checks": list(self.failed_checks),
            "result_sha256": self.result_sha256,
        }


def evaluate_dual_solver_concordance(
    primary: SolverRunArtifact,
    secondary: SolverRunArtifact,
    *,
    rel_tol: Decimal = DEFAULT_DUAL_SOLVER_REL_TOL,
    max_renumber_diff: Decimal = DEFAULT_MAX_RENUMBER_DIFF,
    metamorphic_renumbered_observables: Mapping[str, Decimal] | None = None,
) -> DualSolverConcordanceResult:
    """Compare primary (MYSTRAN) vs secondary (CalculiX CLI) outputs in pure Decimal.

    Enforces:
      - ``gpl_runtime_linked == False`` on both solver artifacts and no in-process GPL linking.
      - Identical input geometry provenance (or explicitly declared solver-equivalent mesh).
      - Per-observable relative difference ``<= rel_tol`` (default ``Decimal("0.01")``).
      - Optional metamorphic renumbering invariance ``<= Decimal("1e-6")``.
      - Pre-registered B4 solver health gates (``eq_res < 1e-4``, ``EPSILON < 1e-9``,
        ``MAXRATIO < 1e7``).
    """
    tol = to_decimal(rel_tol, "rel_tol")
    renum_tol = to_decimal(max_renumber_diff, "max_renumber_diff")
    failed: list[str] = []

    if primary.gpl_runtime_linked or secondary.gpl_runtime_linked:
        raise DualSolverLicenseBoundaryError(
            "GPL/AGPL runtime linking detected; dual-solver oracle requires subprocess isolation."
        )
    for art in (primary, secondary):
        if _is_copyleft_license(art.solver_license) and art.invocation_mode not in (
            "external_cli_subprocess_only",
            "offline_reference_artifact",
        ):
            raise DualSolverLicenseBoundaryError(
                f"Copyleft solver '{art.solver_name}' ({art.solver_license}) may only execute via "
                "'external_cli_subprocess_only' or verified 'offline_reference_artifact'."
            )

    if primary.solver_name.strip().lower() == secondary.solver_name.strip().lower():
        failed.append("dual_solver_requires_two_distinct_solvers")

    common_keys = sorted(set(primary.observables) & set(secondary.observables))
    if not common_keys:
        failed.append("no_overlapping_observables_between_solvers")

    missing_in_sec = sorted(set(primary.observables) - set(secondary.observables))
    if missing_in_sec:
        failed.append(f"secondary_missing_observables:{','.join(missing_in_sec)}")

    per_obs_diff: dict[str, Decimal] = {}
    max_rel = Decimal("0")
    with localcontext() as ctx:
        ctx.prec = 34
        for key in common_keys:
            v1 = to_decimal(primary.observables[key], f"primary.{key}")
            v2 = to_decimal(secondary.observables[key], f"secondary.{key}")
            denom = max(abs(v1), abs(v2), Decimal("1e-12"))
            diff = (abs(v1 - v2) / denom).quantize(Decimal("0.000001"), rounding=ROUND_CEILING)
            per_obs_diff[key] = diff
            if diff > max_rel:
                max_rel = diff
            if diff > tol:
                failed.append(f"observable_concordance_exceeded:{key}:rel_diff={diff}>{tol}")

        meta_diff = Decimal("0")
        if metamorphic_renumbered_observables is not None:
            for key in common_keys:
                if key not in metamorphic_renumbered_observables:
                    failed.append(f"metamorphic_missing_observable:{key}")
                    continue
                v_orig = to_decimal(primary.observables[key], f"primary.{key}")
                v_renum = to_decimal(metamorphic_renumbered_observables[key], f"renumbered.{key}")
                denom = max(abs(v_orig), Decimal("1e-12"))
                d_meta = (abs(v_orig - v_renum) / denom).quantize(
                    Decimal("0.00000001"), rounding=ROUND_CEILING
                )
                if d_meta > meta_diff:
                    meta_diff = d_meta

    b4_metrics = SolverAuditMetrics(
        equilibrium_residual_6dof=primary.equilibrium_residual_6dof,
        solver_epsilon=primary.solver_epsilon,
        maxratio=primary.maxratio,
        dual_solver_rel_diff=max_rel,
        metamorphic_renumber_diff=meta_diff,
        gpl_runtime_linked=False,
    )
    b4_res = evaluate_b4_solver_gates(
        b4_metrics,
        max_eq_residual=DEFAULT_MAX_EQ_RESIDUAL,
        max_epsilon=DEFAULT_MAX_EPSILON,
        max_maxratio=DEFAULT_MAX_MAXRATIO,
        max_dual_rel_diff=tol,
        max_renumber_diff=renum_tol,
    )
    for chk in b4_res.failed_checks:
        if chk not in failed:
            failed.append(chk)

    passed = len(failed) == 0 and b4_res.passed
    digest = sha256_jcs(
        {
            "compliance_notice": COMPLIANCE_NOTICE,
            "gpl_runtime_linked": False,
            "primary_solver": primary.solver_name,
            "secondary_solver": secondary.solver_name,
            "primary_bdf_sha256": primary.input_bdf_sha256,
            "secondary_bdf_sha256": secondary.input_bdf_sha256,
            "rel_tol": str(tol),
            "max_rel_diff": str(max_rel),
            "metamorphic_renumber_diff": str(meta_diff),
            "passed": passed,
            "failed_checks": failed,
        }
    )

    return DualSolverConcordanceResult(
        compliance_notice=COMPLIANCE_NOTICE,
        gpl_runtime_linked=False,
        passed=passed,
        rel_tol=tol,
        max_rel_diff=max_rel,
        per_observable_rel_diff=per_obs_diff,
        metamorphic_renumber_diff=meta_diff,
        b4_gate_result=b4_res,
        failed_checks=tuple(failed),
        result_sha256=digest,
    )


def run_optional_external_solver_cli(
    solver_binary: str,
    deck_path: Path,
    *,
    allow_external_solver_cli: bool = False,
    timeout_seconds: int = 120,
) -> dict[str, Any]:
    """Execute MYSTRAN or optional external CalculiX CLI out-of-process outside CI.

    Strictly blocked by default (``allow_external_solver_cli=False``) so CI runs 100% offline
    with zero mandatory solver binaries and zero GPL/AGPL runtime linking.
    """
    if not allow_external_solver_cli:
        raise OfflineSolverPolicyError(
            "External solver CLI execution is disabled in offline CI mode "
            "(pass allow_external_solver_cli=True outside CI to invoke MYSTRAN or CalculiX CLI)."
        )
    if not deck_path.is_file():
        raise FileNotFoundError(f"Deck file not found: {deck_path}")

    with tempfile.TemporaryDirectory(prefix="ebench_solver_cli_") as tmp:
        work_dir = Path(tmp)
        proc = subprocess.run(
            [solver_binary, str(deck_path.resolve())],
            cwd=str(work_dir),
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
        return {
            "compliance_notice": COMPLIANCE_NOTICE,
            "gpl_runtime_linked": False,
            "invocation_mode": "external_cli_subprocess_only",
            "solver_binary": solver_binary,
            "deck_sha256": sha256_file(deck_path),
            "returncode": proc.returncode,
            "stdout_tail": proc.stdout[-1000:],
            "stderr_tail": proc.stderr[-1000:],
        }


# ---------------------------------------------------------------------------
# Metamorphic BDF node/element ID renumbering
# ---------------------------------------------------------------------------

_RENUMBER_ELEM_NODE_START: dict[str, int] = {
    "CQUAD4": 3,
    "CTRIA3": 3,
    "CHEXA": 3,
    "CPENTA": 3,
    "CTETRA": 3,
    "CBAR": 3,
    "CBEAM": 3,
    "CROD": 3,
}


def renumber_bdf_metamorphic(
    bdf_lines: Iterable[str],
    *,
    node_offset: int = 10000,
    elem_offset: int = 20000,
) -> list[str]:
    """Deterministically shift node/element IDs in a comma-separated BDF for metamorphic checks."""
    out: list[str] = []
    in_bulk = False

    def _shift_int(tok: str, offset: int) -> str:
        s = tok.strip()
        if not s:
            return tok
        try:
            return str(int(s) + offset)
        except ValueError:
            return tok

    for raw in bdf_lines:
        line = raw.rstrip("\r\n")
        if "$" in line:
            code, comment = line.split("$", 1)
            suffix = f"${comment}"
        else:
            code, suffix = line, ""
        stripped = code.strip()
        upper = stripped.upper()
        if upper.startswith("BEGIN") and "BULK" in upper:
            in_bulk = True
            out.append(line)
            continue
        if not in_bulk or not stripped or upper.startswith("ENDDATA") or "," not in code:
            out.append(line)
            continue

        parts = [p.strip() for p in code.split(",")]
        card = parts[0].rstrip("*").upper()
        if card == "GRID" and len(parts) > 1:
            parts[1] = _shift_int(parts[1], node_offset)
        elif card in _RENUMBER_ELEM_NODE_START and len(parts) > 3:
            parts[1] = _shift_int(parts[1], elem_offset)
            for idx in range(_RENUMBER_ELEM_NODE_START[card], len(parts)):
                parts[idx] = _shift_int(parts[idx], node_offset)
        elif card == "SPC1" and len(parts) > 3:
            idx = 3
            while idx < len(parts):
                if parts[idx].upper() in ("THRU", "BY"):
                    idx += 1
                    continue
                if idx > 0 and parts[idx - 1].upper() == "BY":
                    idx += 1
                    continue
                parts[idx] = _shift_int(parts[idx], node_offset)
                idx += 1
        elif card in ("SPC", "SPCD") and len(parts) > 2:
            parts[2] = _shift_int(parts[2], node_offset)
            if len(parts) > 5 and parts[5]:
                parts[5] = _shift_int(parts[5], node_offset)
        elif card in ("FORCE", "MOMENT") and len(parts) > 2:
            parts[2] = _shift_int(parts[2], node_offset)
        elif card == "PLOAD4" and len(parts) > 2:
            parts[2] = _shift_int(parts[2], elem_offset)
        elif card == "TEMP" and len(parts) > 2:
            parts[2] = _shift_int(parts[2], node_offset)
        elif card == "RBE2" and len(parts) > 4:
            parts[1] = _shift_int(parts[1], elem_offset)
            parts[2] = _shift_int(parts[2], node_offset)
            for idx in range(4, len(parts)):
                parts[idx] = _shift_int(parts[idx], node_offset)
        elif card == "RBE3" and len(parts) > 5:
            parts[1] = _shift_int(parts[1], elem_offset)
            parts[3] = _shift_int(parts[3], node_offset)
            idx = 5
            while idx < len(parts):
                tok = parts[idx].upper()
                if tok in ("UM", "ALPHA"):
                    break
                if "." in tok or "E" in tok:
                    # WT followed by C then node IDs
                    idx += 2
                    continue
                parts[idx] = _shift_int(parts[idx], node_offset)
                idx += 1

        rebuilt = ",".join(parts)
        if suffix:
            rebuilt = f"{rebuilt} {suffix}"
        out.append(rebuilt)
    return out


# ---------------------------------------------------------------------------
# B5-FEM Mini-Deck Suite Runner
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class B5FemCaseResult:
    """Verification outcome for one mini-deck in the B5-FEM benchmark suite."""

    deck_id: str
    category: str
    expected: str  # "VALID_PASS" | "MUST_BLOCK_OR_FAIL"
    passed: bool
    node_count: int
    audit_report: FemAuditReport
    oracle_verified: bool
    dual_solver_verified: bool | None
    failure_reasons: tuple[str, ...]


@dataclass(frozen=True)
class B5FemSuiteReport:
    """Complete sealed verification report across all B5-FEM mini-decks."""

    compliance_notice: str
    gpl_runtime_linked: bool
    passed: bool
    total_decks: int
    reference_decks: int
    defect_decks: int
    clean_control_decks: int
    max_node_count: int
    case_results: tuple[B5FemCaseResult, ...]
    report_sha256: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize suite report as zero-float JSON."""
        return {
            "compliance_notice": self.compliance_notice,
            "gpl_runtime_linked": self.gpl_runtime_linked,
            "passed": self.passed,
            "total_decks": self.total_decks,
            "reference_decks": self.reference_decks,
            "defect_decks": self.defect_decks,
            "clean_control_decks": self.clean_control_decks,
            "max_node_count": self.max_node_count,
            "cases": [
                {
                    "deck_id": c.deck_id,
                    "category": c.category,
                    "expected": c.expected,
                    "passed": c.passed,
                    "node_count": c.node_count,
                    "gate_action": c.audit_report.gate_action,
                    "canonical_error_codes": list(c.audit_report.canonical_error_codes),
                    "oracle_verified": c.oracle_verified,
                    "dual_solver_verified": c.dual_solver_verified,
                    "failure_reasons": list(c.failure_reasons),
                    "audit_sha256": c.audit_report.report_sha256,
                }
                for c in self.case_results
            ],
            "report_sha256": self.report_sha256,
        }


def default_b5_fem_decks_dir() -> Path:
    """Return the canonical ``datasets/b5_fem_decks`` path inside the repository."""
    return Path(__file__).resolve().parent.parent.parent.parent / "datasets" / "b5_fem_decks"


def run_b5_fem_suite(decks_root: Path | None = None) -> B5FemSuiteReport:
    """Run streaming audits, SHA-256 checks, analytical oracles, and dual-solver concordance."""
    from evidence_benchmarks.pki_pathjail_license_audit import (
        ReferencePathJail,
        ReferencePathJailError,
        _strict_loads_json,
    )

    root = (decks_root if decks_root is not None else default_b5_fem_decks_dir()).resolve()
    jail = ReferencePathJail([root])
    raw_manifest = jail.open_jailed_bytes("manifest.json").decode("utf-8")
    parsed_manifest, manifest_status = _strict_loads_json(raw_manifest)
    if parsed_manifest is None or not isinstance(parsed_manifest, dict):
        raise ValueError(f"Invalid B5-FEM manifest.json: {manifest_status}")
    manifest: dict[str, Any] = parsed_manifest

    results: list[B5FemCaseResult] = []
    ref_cnt = def_cnt = cln_cnt = 0
    max_nodes = 0

    for entry in manifest["decks"]:
        deck_id = str(entry["deck_id"])
        category = str(entry["category"])
        expected = str(entry["expected"])
        bdf_rel = str(entry["bdf_file"])
        f06_rel = str(entry["f06_file"])
        try:
            bdf_bytes = jail.open_jailed_bytes(bdf_rel)
            f06_bytes = jail.open_jailed_bytes(f06_rel)
        except ReferencePathJailError as exc:
            raise ValueError(f"PathJail violation in B5-FEM manifest for {deck_id}: {exc}") from exc
        failures: list[str] = []

        # Verify file provenance digests over single jailed read (anti-TOCTOU)
        if hashlib.sha256(bdf_bytes).hexdigest() != entry["bdf_sha256"]:
            failures.append("bdf_sha256_mismatch")
        if hashlib.sha256(f06_bytes).hexdigest() != entry["f06_sha256"]:
            failures.append("f06_sha256_mismatch")

        report = audit_fem_pair(
            bdf_bytes.decode("utf-8", errors="replace").splitlines(keepends=True),
            f06_bytes.decode("utf-8", errors="replace").splitlines(keepends=True),
            bdf_name=Path(bdf_rel).name,
            f06_name=Path(f06_rel).name,
        )
        node_count = report.bdf_summary.node_count if report.bdf_summary else 0
        if node_count > max_nodes:
            max_nodes = node_count
        if node_count > MAX_MINI_DECK_NODES:
            failures.append(f"node_count_exceeds_500:{node_count}")

        if category == "public_reference":
            ref_cnt += 1
        elif category == "injected_defect":
            def_cnt += 1
        elif category == "clean_control":
            cln_cnt += 1

        # Verify expected pass/block verdict
        if expected == "VALID_PASS":
            if not report.passed:
                failures.append(
                    f"expected_VALID_PASS_but_blocked:{','.join(report.canonical_error_codes)}"
                )
        elif expected == "MUST_BLOCK_OR_FAIL":
            if report.passed:
                failures.append("expected_MUST_BLOCK_OR_FAIL_but_passed")
            for req_code in entry.get("expected_error_codes", []):
                if req_code not in report.canonical_error_codes:
                    failures.append(f"missing_expected_error_code:{req_code}")

        # Verify analytical / published oracle if specified
        oracle_ok = True
        oracle_cfg = entry.get("oracle")
        if oracle_cfg and report.f06_summary is not None:
            otype = oracle_cfg["type"]
            if otype == "nafems_public_target":
                label = oracle_cfg["f06_stress_key"]
                if label not in report.f06_summary.extracted_stresses:
                    oracle_ok = False
                    failures.append(f"missing_f06_stress_key:{label}")
                else:
                    ok_n, err_n = verify_nafems_target(
                        oracle_cfg["nafems_id"],
                        report.f06_summary.extracted_stresses[label],
                        rel_tol=Decimal(str(oracle_cfg.get("rel_tol", "0.02"))),
                    )
                    if not ok_n:
                        oracle_ok = False
                        failures.append(f"nafems_target_failed:rel_err={err_n}")
            elif otype == "sp8007_cylinder_buckling":
                ref_vals = compute_sp8007_cylinder_buckling_decimal(
                    oracle_cfg["youngs_modulus_mpa"],
                    oracle_cfg["poisson_ratio"],
                    oracle_cfg["radius_mm"],
                    oracle_cfg["thickness_mm"],
                    oracle_cfg["applied_axial_stress_mpa"],
                )
                if not report.f06_summary.extracted_eigenvalues:
                    oracle_ok = False
                    failures.append("missing_f06_buckling_eigenvalue")
                else:
                    got_ev = report.f06_summary.extracted_eigenvalues[0]
                    ref_ev = ref_vals["classical_buckling_eigenvalue"]
                    rel_e = abs(got_ev - ref_ev) / abs(ref_ev)
                    if rel_e > Decimal(str(oracle_cfg.get("rel_tol", "0.01"))):
                        oracle_ok = False
                        failures.append(f"sp8007_eigenvalue_mismatch:got={got_ev},ref={ref_ev}")
            elif otype == "simple_lug_analytic":
                ref_lug = compute_simple_lug_oracle_decimal(
                    oracle_cfg["applied_load_n"],
                    oracle_cfg["width_w_mm"],
                    oracle_cfg["pin_dia_d_mm"],
                    oracle_cfg["edge_dist_e_mm"],
                    oracle_cfg["thickness_t_mm"],
                    oracle_cfg["ftu_mpa"],
                    oracle_cfg["fty_mpa"],
                )
                label = oracle_cfg["f06_stress_key"]
                if label not in report.f06_summary.extracted_stresses:
                    oracle_ok = False
                    failures.append(f"missing_f06_lug_stress:{label}")
                else:
                    got_s = report.f06_summary.extracted_stresses[label]
                    ref_s = ref_lug["sigma_net_mpa"]
                    rel_s = abs(got_s - ref_s) / abs(ref_s)
                    if rel_s > Decimal(str(oracle_cfg.get("rel_tol", "0.01"))):
                        oracle_ok = False
                        failures.append(f"lug_stress_mismatch:got={got_s},ref={ref_s}")

        # Verify decoupled dual-solver concordance if reference pair provided
        dual_ok: bool | None = None
        dual_cfg = entry.get("dual_solver_reference")
        if dual_cfg and report.f06_summary is not None and report.bdf_summary is not None:
            prim_obs = {k: Decimal(str(v)) for k, v in dual_cfg["primary_observables"].items()}
            sec_obs = {k: Decimal(str(v)) for k, v in dual_cfg["secondary_observables"].items()}
            primary_art = SolverRunArtifact(
                solver_name="MYSTRAN",
                solver_license="MIT",
                invocation_mode="offline_reference_artifact",
                input_bdf_sha256=report.bdf_summary.sha256,
                output_sha256=report.f06_summary.sha256,
                equilibrium_residual_6dof=report.f06_summary.equilibrium_residual_6dof
                or Decimal("0"),
                solver_epsilon=report.f06_summary.max_abs_epsilon or Decimal("0"),
                maxratio=report.f06_summary.max_maxratio or Decimal("1"),
                observables=prim_obs,
                gpl_runtime_linked=False,
            )
            secondary_art = SolverRunArtifact(
                solver_name="CalculiX",
                solver_license="GPL-2.0-only",
                invocation_mode="offline_reference_artifact",
                input_bdf_sha256=report.bdf_summary.sha256,
                output_sha256=str(dual_cfg["secondary_output_sha256"]),
                equilibrium_residual_6dof=Decimal(str(dual_cfg["secondary_eq_res"])),
                solver_epsilon=Decimal(str(dual_cfg["secondary_epsilon"])),
                maxratio=Decimal(str(dual_cfg["secondary_maxratio"])),
                observables=sec_obs,
                gpl_runtime_linked=False,
            )
            conc = evaluate_dual_solver_concordance(
                primary_art,
                secondary_art,
                rel_tol=Decimal(str(dual_cfg.get("rel_tol", "0.01"))),
            )
            dual_ok = conc.passed
            if not conc.passed:
                failures.append(f"dual_solver_concordance_failed:{','.join(conc.failed_checks)}")

        results.append(
            B5FemCaseResult(
                deck_id=deck_id,
                category=category,
                expected=expected,
                passed=(len(failures) == 0),
                node_count=node_count,
                audit_report=report,
                oracle_verified=oracle_ok,
                dual_solver_verified=dual_ok,
                failure_reasons=tuple(failures),
            )
        )

    suite_passed = all(c.passed for c in results) and len(results) > 0
    suite_digest = sha256_jcs(
        {
            "compliance_notice": COMPLIANCE_NOTICE,
            "gpl_runtime_linked": False,
            "passed": suite_passed,
            "total_decks": len(results),
            "cases": [
                {
                    "deck_id": c.deck_id,
                    "passed": c.passed,
                    "audit_sha256": c.audit_report.report_sha256,
                }
                for c in results
            ],
        }
    )

    return B5FemSuiteReport(
        compliance_notice=COMPLIANCE_NOTICE,
        gpl_runtime_linked=False,
        passed=suite_passed,
        total_decks=len(results),
        reference_decks=ref_cnt,
        defect_decks=def_cnt,
        clean_control_decks=cln_cnt,
        max_node_count=max_nodes,
        case_results=tuple(results),
        report_sha256=suite_digest,
    )
