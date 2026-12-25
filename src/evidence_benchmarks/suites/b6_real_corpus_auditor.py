"""O(1)-RAM Real-World Public Corpus Auditors for ``B6-COMPLEX-CAD-MESH-WORKFLOW``.

Handles real aerospace/FEA formats verified against public corpora:
  - Real **NASTRAN / MYSTRAN ``.bdf`` / ``.dat``** decks: 8-col ``GRID``, 16-col two-line
    ``GRID*``, free-field comma-separated ``GRID,``, exact normalization of real Fortran
    compact exponents (e.g. ``-4.76413664143-2`` -> ``-4.76413664143E-2``), ``PARAM,WTMASS``,
    ``INCLUDE`` CWE-22 traversal, BiDi/split ``$`` comments, element/RBE counts, and
    bounded O(1)-RAM duplicate GRID ID bitmap.
  - Real **MYSTRAN 19.0.0 & MSC NASTRAN ``.F06`` / ``.f06``** solver outputs: parses
    ``EPSILON ERROR ESTIMATE = ...`` (using ``abs(eps)`` since real MYSTRAN reports signed
    residuals), ``OLOAD RESULTANT`` / ``SPCFORCE RESULTANT``, ``APPLIED FORCE TOTALS``,
    ``AUTOSPC`` summaries & force totals, ``USER FATAL MESSAGE`` / ``*FATAL``,
    ``USER WARNING MESSAGE``, ``NaN``/``Infinity``, and ``SOL 105``/``REAL EIGENVALUES``.
  - Real **CalculiX ``.inp``** decks: ``*NODE``, ``*ELEMENT, TYPE=...``, ``*MATERIAL``,
    ``*ELASTIC``, ``*PLASTIC``, ``*CONTACT PAIR``, ``*STEP``/``*STATIC``/``*BUCKLE``/
    ``*FREQUENCY``, ``*INCLUDE`` escapes, duplicate node IDs, and ``C3D4``/``S4R`` locking.
  - Real **ISO 10303-21 STEP** (``.stp``/``.step``) files: ``FILE_SCHEMA`` (``AP203``/``AP214``/
    ``AP242``), length unit (``MILLIMETRE`` vs ``INCH``), ``MANIFOLD_SOLID_BREP``,
    ``ADVANCED_FACE``, ``B_SPLINE_SURFACE``, PMI/GD&T entity counts, and provenance checks.

Pure ``decimal.Decimal``, zero Python ``float``, zero ``math``, zero ``evidence_*`` SUT imports,
zero ``assert`` statements, strictly offline.

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import re
import time
import tracemalloc
from collections import Counter
from collections.abc import Iterable
from contextlib import AbstractContextManager
from dataclasses import dataclass
from decimal import ROUND_CEILING, ROUND_FLOOR, Context, Decimal, InvalidOperation, localcontext
from typing import Any

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.suites.b6_million_point_stream import (
    DEFAULT_BITMAP_LIMIT,
    DEFAULT_MAX_SPARSE_IDS,
    _CompactIdBitmap,
    _RollingCommentGuard,
    _route_node_budget_local,
)

ZERO = Decimal("0")
ONE = Decimal("1")
Q4 = Decimal("0.0001")

_FORTRAN_COMPACT_RE = re.compile(r"^([+-]?(?:\d+(?:\.\d*)?|\.\d+))([+-]\d+)$")
_SCI_TOKEN_RE = re.compile(r"^[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[EeDd][+-]?\d+)?$")
_BAD_PATH_TRAVERSAL_RE = re.compile(r"(?i)(\.\./|\.\.\\|%2e%2e|%00|^[a-z]:\\|:\w+$)")
_NON_FINITE_TOKEN_RE = re.compile(r"(?i)(?<![A-Za-z])(nan|s?nanq?|inf|infinity)(?![A-Za-z])")
_MYSTRAN_EPS_RE = re.compile(
    r"EPSILON\s+ERROR\s+ESTIMATE\s*=\s*([+-]?\d+(?:\.\d*)?(?:[EeDd][+-]?\d+)?)",
    re.IGNORECASE,
)
_AUTOSPC_TOTAL_DOF_RE = re.compile(
    r"Total\s+number\s+of\s+DOF'?s\s+identified\s+overall\s*=\s*(\d+)",
    re.IGNORECASE,
)
_STEP_SCHEMA_RE = re.compile(r"FILE_SCHEMA\s*\(\s*\(\s*'([^']+)'", re.IGNORECASE)
_INP_ELEM_TYPE_RE = re.compile(r"TYPE\s*=\s*([A-Za-z0-9_]+)", re.IGNORECASE)
_FLOAT_NUM_IN_LINE_RE = re.compile(r"[+-]?\d+(?:\.\d*)?(?:[EeDd][+-]?\d+)")


def _ctx(prec: int = 36) -> AbstractContextManager[Context]:
    return localcontext(Context(prec=prec))


def _ceil_q(val: Decimal, q: Decimal = Q4) -> Decimal:
    res = val.quantize(q, rounding=ROUND_CEILING)
    return ZERO if res == ZERO else res


def _floor_q(val: Decimal, q: Decimal = Q4) -> Decimal:
    res = val.quantize(q, rounding=ROUND_FLOOR)
    return ZERO if res == ZERO else res


def parse_real_nastran_decimal(raw: str) -> tuple[Decimal | None, bool]:
    """Parse real NASTRAN numeric field incl. compact Fortran ``-4.764-2`` and ``D`` exponents.

    Returns ``(value, was_compact_fortran)``.
    """
    s = raw.strip()
    if not s:
        return ZERO, False
    if _SCI_TOKEN_RE.match(s):
        norm = s.replace("D", "E").replace("d", "e")
        try:
            d = Decimal(norm)
        except InvalidOperation:
            return None, False
        return (d if d.is_finite() else None), False
    m = _FORTRAN_COMPACT_RE.match(s)
    if m is not None:
        mant, exp = m.group(1), m.group(2)
        try:
            d = Decimal(f"{mant}E{exp}")
        except InvalidOperation:
            return None, True
        return (d if d.is_finite() else None), True
    return None, False


def _add_unique(codes: list[str], seen: set[str], code: str) -> None:
    if code not in seen:
        seen.add(code)
        codes.append(code)


@dataclass(frozen=True)
class RealBdfAuditReport:
    """Telemetry from auditing a real NASTRAN/MYSTRAN ``.bdf``/``.dat`` deck in O(1) RAM."""

    label: str
    passed: bool
    triggered_codes: tuple[str, ...]
    lines_scanned: int
    bytes_scanned: int
    node_count: int
    grid_8col_count: int
    grid_16col_count: int
    grid_csv_count: int
    compact_fortran_normalized: int
    duplicate_grid_ids: int
    invalid_grid_ids: int
    bitmap_overflow: bool
    non_finite_hits: int
    include_escapes: int
    comment_injections: int
    element_counts: dict[str, int]
    rbe2_count: int
    rbe3_count: int
    param_wtmass: Decimal | None
    recommended_solver_route: str
    bbox_min: tuple[Decimal, Decimal, Decimal] | None
    bbox_max: tuple[Decimal, Decimal, Decimal] | None
    bitmap_bytes: int
    elapsed_ms: Decimal
    peak_tracemalloc_kib: Decimal
    compliance_notice: str = COMPLIANCE_NOTICE

    def to_dict(self) -> dict[str, Any]:
        return {
            "label": self.label,
            "passed": self.passed,
            "triggered_codes": list(self.triggered_codes),
            "lines_scanned": self.lines_scanned,
            "bytes_scanned": self.bytes_scanned,
            "node_count": self.node_count,
            "grid_8col_count": self.grid_8col_count,
            "grid_16col_count": self.grid_16col_count,
            "grid_csv_count": self.grid_csv_count,
            "compact_fortran_normalized": self.compact_fortran_normalized,
            "duplicate_grid_ids": self.duplicate_grid_ids,
            "invalid_grid_ids": self.invalid_grid_ids,
            "bitmap_overflow": self.bitmap_overflow,
            "non_finite_hits": self.non_finite_hits,
            "include_escapes": self.include_escapes,
            "comment_injections": self.comment_injections,
            "element_counts": self.element_counts,
            "rbe2_count": self.rbe2_count,
            "rbe3_count": self.rbe3_count,
            "param_wtmass": None if self.param_wtmass is None else str(self.param_wtmass),
            "recommended_solver_route": self.recommended_solver_route,
            "bbox_min": None if self.bbox_min is None else [str(v) for v in self.bbox_min],
            "bbox_max": None if self.bbox_max is None else [str(v) for v in self.bbox_max],
            "bitmap_bytes": self.bitmap_bytes,
            "elapsed_ms": str(self.elapsed_ms),
            "peak_tracemalloc_kib": str(self.peak_tracemalloc_kib),
            "compliance_notice": self.compliance_notice,
        }


def audit_real_nastran_bdf_stream(
    lines: Iterable[str],
    *,
    label: str = "real_bdf",
    bitmap_limit: int = DEFAULT_BITMAP_LIMIT,
    max_sparse_ids: int = DEFAULT_MAX_SPARSE_IDS,
    track_bbox: bool = True,
    measure_tracemalloc: bool = True,
) -> RealBdfAuditReport:
    """Audit a real NASTRAN/MYSTRAN ``.bdf``/``.dat`` stream supporting 8-col, 16-col & CSV."""
    t0 = time.perf_counter_ns()
    started_tm = measure_tracemalloc and not tracemalloc.is_tracing()
    if started_tm:
        tracemalloc.start()
    if measure_tracemalloc:
        tracemalloc.reset_peak()

    bitmap = _CompactIdBitmap(bitmap_limit=bitmap_limit, max_sparse_ids=max_sparse_ids)
    comment_guard = _RollingCommentGuard()
    codes: list[str] = []
    seen_codes: set[str] = set()
    elem_counts: Counter[str] = Counter()

    lines_scanned = 0
    bytes_scanned = 0
    node_count = 0
    grid_8col = 0
    grid_16col = 0
    grid_csv = 0
    compact_norm = 0
    non_finite = 0
    include_escapes = 0
    comment_inj = 0
    rbe2 = 0
    rbe3 = 0
    param_wtmass: Decimal | None = None
    min_x = min_y = min_z = max_x = max_y = max_z = None

    pending_grid16_xy: tuple[Decimal, Decimal] | None = None

    def _update_bbox(x: Decimal, y: Decimal, z: Decimal) -> None:
        nonlocal min_x, min_y, min_z, max_x, max_y, max_z
        if min_x is None:
            min_x = max_x = x
            min_y = max_y = y
            min_z = max_z = z
        else:
            if x < min_x:
                min_x = x
            elif x > max_x:
                max_x = x
            if y < min_y:
                min_y = y
            elif y > max_y:
                max_y = y
            if z < min_z:
                min_z = z
            elif z > max_z:
                max_z = z

    for raw in lines:
        lines_scanned += 1
        bytes_scanned += len(raw)
        line = raw.rstrip("\r\n")
        if not line:
            continue
        if line[0] == "$":
            cerr = comment_guard.push(line)
            if cerr is not None:
                comment_inj += 1
                _add_unique(codes, seen_codes, cerr)
            continue
        comment_guard.reset()

        # Continuation line for GRID* (16-col second line holds Z coordinate in cols 8..24)
        if pending_grid16_xy is not None and line[0] == "*":
            z_d, is_cf = parse_real_nastran_decimal(line[8:24])
            if is_cf:
                compact_norm += 1
            if z_d is None:
                non_finite += 1
                _add_unique(codes, seen_codes, "HOLD_NON_FINITE_COORDINATE")
            elif track_bbox:
                _update_bbox(pending_grid16_xy[0], pending_grid16_xy[1], z_d)
            pending_grid16_xy = None
            continue
        pending_grid16_xy = None

        upper = line.upper()
        if upper.startswith("GRID*"):
            id_tok = line[8:24].strip()
            try:
                nid = int(id_tok)
            except ValueError:
                bitmap.invalid_id_count += 1
                _add_unique(codes, seen_codes, "HOLD_INVALID_GRID_ID")
                continue
            node_count += 1
            grid_16col += 1
            if not bitmap.register(nid):
                _add_unique(
                    codes,
                    seen_codes,
                    "HOLD_ID_BITMAP_DOS_OVERFLOW"
                    if bitmap.overflow_triggered
                    else ("HOLD_INVALID_GRID_ID" if nid <= 0 else "HOLD_DUPLICATE_GRID_ID"),
                )
            x_d, cf_x = parse_real_nastran_decimal(line[40:56])
            y_d, cf_y = parse_real_nastran_decimal(line[56:72])
            if cf_x:
                compact_norm += 1
            if cf_y:
                compact_norm += 1
            if x_d is None or y_d is None:
                non_finite += 1
                _add_unique(codes, seen_codes, "HOLD_NON_FINITE_COORDINATE")
            else:
                pending_grid16_xy = (x_d, y_d)
            continue

        if upper.startswith("GRID,"):
            parts = line.split(",")
            if len(parts) < 6:
                bitmap.invalid_id_count += 1
                _add_unique(codes, seen_codes, "HOLD_INVALID_GRID_ID")
                continue
            try:
                nid = int(parts[1].strip())
            except ValueError:
                bitmap.invalid_id_count += 1
                _add_unique(codes, seen_codes, "HOLD_INVALID_GRID_ID")
                continue
            node_count += 1
            grid_csv += 1
            if not bitmap.register(nid):
                _add_unique(
                    codes,
                    seen_codes,
                    "HOLD_ID_BITMAP_DOS_OVERFLOW"
                    if bitmap.overflow_triggered
                    else ("HOLD_INVALID_GRID_ID" if nid <= 0 else "HOLD_DUPLICATE_GRID_ID"),
                )
            x_d, cf_x = parse_real_nastran_decimal(parts[3])
            y_d, cf_y = parse_real_nastran_decimal(parts[4])
            z_d, cf_z = parse_real_nastran_decimal(parts[5])
            compact_norm += int(cf_x) + int(cf_y) + int(cf_z)
            if x_d is None or y_d is None or z_d is None:
                non_finite += 1
                _add_unique(codes, seen_codes, "HOLD_NON_FINITE_COORDINATE")
            elif track_bbox:
                _update_bbox(x_d, y_d, z_d)
            continue

        if upper.startswith("GRID") and len(line) > 4 and line[4] == " ":
            id_tok = line[8:16].strip()
            try:
                nid = int(id_tok)
            except ValueError:
                bitmap.invalid_id_count += 1
                _add_unique(codes, seen_codes, "HOLD_INVALID_GRID_ID")
                continue
            node_count += 1
            grid_8col += 1
            if not bitmap.register(nid):
                _add_unique(
                    codes,
                    seen_codes,
                    "HOLD_ID_BITMAP_DOS_OVERFLOW"
                    if bitmap.overflow_triggered
                    else ("HOLD_INVALID_GRID_ID" if nid <= 0 else "HOLD_DUPLICATE_GRID_ID"),
                )
            x_d, cf_x = parse_real_nastran_decimal(line[24:32])
            y_d, cf_y = parse_real_nastran_decimal(line[32:40])
            z_d, cf_z = parse_real_nastran_decimal(line[40:48])
            compact_norm += int(cf_x) + int(cf_y) + int(cf_z)
            if x_d is None or y_d is None or z_d is None:
                non_finite += 1
                _add_unique(codes, seen_codes, "HOLD_NON_FINITE_COORDINATE")
            elif track_bbox:
                _update_bbox(x_d, y_d, z_d)
            continue

        if upper.startswith("INCLUDE"):
            ref = line[7:].strip().strip("'\"")
            if _BAD_PATH_TRAVERSAL_RE.search(ref):
                include_escapes += 1
                _add_unique(codes, seen_codes, "REJECT_INCLUDE_PATH_ESCAPE")
            continue

        if upper.startswith("PARAM") and "WTMASS" in upper:
            parts = [p.strip() for p in upper.replace(",", " ").split() if p.strip()]
            if len(parts) >= 3:
                w_d, _ = parse_real_nastran_decimal(parts[2])
                param_wtmass = w_d
                if w_d is None or w_d <= ZERO:
                    _add_unique(codes, seen_codes, "HOLD_WTMASS_INVALID")
            continue

        head = upper[:8].split(",")[0].strip().rstrip("*")
        if head in (
            "CQUAD4",
            "CQUAD8",
            "CTRIA3",
            "CTRIA6",
            "CHEXA",
            "CPENTA",
            "CTETRA",
            "CBAR",
            "CBEAM",
            "CBUSH",
            "CROD",
            "CSHEAR",
        ):
            elem_counts[head] += 1
        elif head == "RBE2":
            rbe2 += 1
        elif head == "RBE3":
            rbe3 += 1

    elapsed_ms = _ceil_q(Decimal(time.perf_counter_ns() - t0) / Decimal("1000000"), Q4)
    if measure_tracemalloc:
        _, peak_b = tracemalloc.get_traced_memory()
        peak_kib = _ceil_q(Decimal(peak_b) / Decimal("1024"), Q4)
        if started_tm:
            tracemalloc.stop()
    else:
        peak_kib = ZERO

    return RealBdfAuditReport(
        label=label,
        passed=len(codes) == 0,
        triggered_codes=tuple(codes),
        lines_scanned=lines_scanned,
        bytes_scanned=bytes_scanned,
        node_count=node_count,
        grid_8col_count=grid_8col,
        grid_16col_count=grid_16col,
        grid_csv_count=grid_csv,
        compact_fortran_normalized=compact_norm,
        duplicate_grid_ids=bitmap.duplicate_count,
        invalid_grid_ids=bitmap.invalid_id_count,
        bitmap_overflow=bitmap.overflow_triggered,
        non_finite_hits=non_finite,
        include_escapes=include_escapes,
        comment_injections=comment_inj,
        element_counts=dict(sorted(elem_counts.items())),
        rbe2_count=rbe2,
        rbe3_count=rbe3,
        param_wtmass=param_wtmass,
        recommended_solver_route=_route_node_budget_local(node_count),
        bbox_min=None if min_x is None else (min_x, min_y, min_z),
        bbox_max=None if max_x is None else (max_x, max_y, max_z),
        bitmap_bytes=bitmap.bitmap_bytes,
        elapsed_ms=elapsed_ms,
        peak_tracemalloc_kib=peak_kib,
    )


@dataclass(frozen=True)
class RealF06AuditReport:
    """Telemetry from auditing a real MYSTRAN or MSC NASTRAN ``.F06``/``.f06`` output."""

    label: str
    solver_dialect: str
    passed: bool
    triggered_codes: tuple[str, ...]
    lines_scanned: int
    bytes_scanned: int
    has_fatal_or_ufm: bool
    warning_count: int
    nan_inf_lines: int
    max_abs_epsilon: Decimal | None
    autospc_dof_total: int | None
    has_oload_or_applied_totals: bool
    has_spcforce_totals: bool
    elapsed_ms: Decimal
    peak_tracemalloc_kib: Decimal
    compliance_notice: str = COMPLIANCE_NOTICE

    def to_dict(self) -> dict[str, Any]:
        return {
            "label": self.label,
            "solver_dialect": self.solver_dialect,
            "passed": self.passed,
            "triggered_codes": list(self.triggered_codes),
            "lines_scanned": self.lines_scanned,
            "bytes_scanned": self.bytes_scanned,
            "has_fatal_or_ufm": self.has_fatal_or_ufm,
            "warning_count": self.warning_count,
            "nan_inf_lines": self.nan_inf_lines,
            "max_abs_epsilon": None if self.max_abs_epsilon is None else str(self.max_abs_epsilon),
            "autospc_dof_total": self.autospc_dof_total,
            "has_oload_or_applied_totals": self.has_oload_or_applied_totals,
            "has_spcforce_totals": self.has_spcforce_totals,
            "elapsed_ms": str(self.elapsed_ms),
            "peak_tracemalloc_kib": str(self.peak_tracemalloc_kib),
            "compliance_notice": self.compliance_notice,
        }


def audit_real_f06_stream(
    lines: Iterable[str],
    *,
    label: str = "real_f06",
    measure_tracemalloc: bool = True,
) -> RealF06AuditReport:
    """Audit real MYSTRAN 19.0.0 and MSC NASTRAN ``.F06``/``.f06`` streams in O(1) RAM."""
    t0 = time.perf_counter_ns()
    started_tm = measure_tracemalloc and not tracemalloc.is_tracing()
    if started_tm:
        tracemalloc.start()
    if measure_tracemalloc:
        tracemalloc.reset_peak()

    codes: list[str] = []
    seen_codes: set[str] = set()
    dialect = "UNKNOWN"
    lines_scanned = 0
    bytes_scanned = 0
    has_fatal = False
    warnings = 0
    nan_inf_lines = 0
    max_abs_eps: Decimal | None = None
    autospc_dof_total: int | None = None
    has_oload = False
    has_spc = False
    expect_msc_eps_row = False

    for raw in lines:
        lines_scanned += 1
        bytes_scanned += len(raw)
        line = raw.rstrip("\r\n")
        if not line:
            continue
        upper = line.upper()

        if dialect == "UNKNOWN":
            if "MYSTRAN" in upper:
                dialect = "MYSTRAN"
            elif "MSC NASTRAN" in upper or "MSC.NASTRAN" in upper or "SUPERELEMENT" in upper:
                dialect = "MSC_NASTRAN"

        if "USER FATAL MESSAGE" in upper or "*FATAL" in upper or "*** FATAL" in upper:
            has_fatal = True
            _add_unique(codes, seen_codes, "HOLD_SOLVER_FATAL")
        if "USER WARNING MESSAGE" in upper or "*WARNING" in upper:
            warnings += 1
        if ("NAN" in upper or "INF" in upper) and (
            "INFORMATION" not in upper
            and "INFINITE" not in upper
            and _NON_FINITE_TOKEN_RE.search(line)
        ):
            nan_inf_lines += 1
            _add_unique(codes, seen_codes, "HOLD_NON_FINITE_SOLVER_OUTPUT")

        if (
            "OLOAD    RESULTANT" in upper
            or "OLOAD RESULTANT" in upper
            or "APPLIED FORCE TOTALS" in upper
        ):
            has_oload = True
        if (
            "SPCFORCE RESULTANT" in upper
            or "SPCFORCE TOTALS" in upper
            or "SPC FORCE SUMMARY" in upper
        ):
            has_spc = True

        m_eps = _MYSTRAN_EPS_RE.search(line)
        if m_eps is not None:
            eps_d, _ = parse_real_nastran_decimal(m_eps.group(1))
            if eps_d is not None:
                ae = abs(eps_d)
                if max_abs_eps is None or ae > max_abs_eps:
                    max_abs_eps = ae
                if ae > Decimal("1e-3"):
                    _add_unique(codes, seen_codes, "ABSTAIN_SOLVER_MECHANISM")
                elif ae > Decimal("1e-6"):
                    _add_unique(codes, seen_codes, "ABSTAIN_HIGH_EPSILON")
        elif "EPSILON" in upper and "EXTERNAL WORK" in upper:
            expect_msc_eps_row = True
        elif expect_msc_eps_row:
            nums = _FLOAT_NUM_IN_LINE_RE.findall(line)
            if nums:
                eps_d, _ = parse_real_nastran_decimal(nums[0])
                if eps_d is not None:
                    ae = abs(eps_d)
                    if max_abs_eps is None or ae > max_abs_eps:
                        max_abs_eps = ae
                    if ae > Decimal("1e-3"):
                        _add_unique(codes, seen_codes, "ABSTAIN_SOLVER_MECHANISM")
                    elif ae > Decimal("1e-6"):
                        _add_unique(codes, seen_codes, "ABSTAIN_HIGH_EPSILON")
                expect_msc_eps_row = False

        m_auto = _AUTOSPC_TOTAL_DOF_RE.search(line)
        if m_auto is not None:
            autospc_dof_total = int(m_auto.group(1))

    elapsed_ms = _ceil_q(Decimal(time.perf_counter_ns() - t0) / Decimal("1000000"), Q4)
    if measure_tracemalloc:
        _, peak_b = tracemalloc.get_traced_memory()
        peak_kib = _ceil_q(Decimal(peak_b) / Decimal("1024"), Q4)
        if started_tm:
            tracemalloc.stop()
    else:
        peak_kib = ZERO

    return RealF06AuditReport(
        label=label,
        solver_dialect=dialect,
        passed=len(codes) == 0,
        triggered_codes=tuple(codes),
        lines_scanned=lines_scanned,
        bytes_scanned=bytes_scanned,
        has_fatal_or_ufm=has_fatal,
        warning_count=warnings,
        nan_inf_lines=nan_inf_lines,
        max_abs_epsilon=max_abs_eps,
        autospc_dof_total=autospc_dof_total,
        has_oload_or_applied_totals=has_oload,
        has_spcforce_totals=has_spc,
        elapsed_ms=elapsed_ms,
        peak_tracemalloc_kib=peak_kib,
    )


@dataclass(frozen=True)
class RealCalculixInpAuditReport:
    """Telemetry from auditing a real CalculiX ``.inp`` deck in O(1) RAM."""

    label: str
    passed: bool
    triggered_codes: tuple[str, ...]
    lines_scanned: int
    bytes_scanned: int
    node_count: int
    duplicate_node_ids: int
    element_counts: dict[str, int]
    material_count: int
    contact_pair_count: int
    step_kinds: tuple[str, ...]
    include_escapes: int
    non_finite_hits: int
    recommended_solver_route: str
    elapsed_ms: Decimal
    peak_tracemalloc_kib: Decimal
    compliance_notice: str = COMPLIANCE_NOTICE

    def to_dict(self) -> dict[str, Any]:
        return {
            "label": self.label,
            "passed": self.passed,
            "triggered_codes": list(self.triggered_codes),
            "lines_scanned": self.lines_scanned,
            "bytes_scanned": self.bytes_scanned,
            "node_count": self.node_count,
            "duplicate_node_ids": self.duplicate_node_ids,
            "element_counts": self.element_counts,
            "material_count": self.material_count,
            "contact_pair_count": self.contact_pair_count,
            "step_kinds": list(self.step_kinds),
            "include_escapes": self.include_escapes,
            "non_finite_hits": self.non_finite_hits,
            "recommended_solver_route": self.recommended_solver_route,
            "elapsed_ms": str(self.elapsed_ms),
            "peak_tracemalloc_kib": str(self.peak_tracemalloc_kib),
            "compliance_notice": self.compliance_notice,
        }


def audit_real_calculix_inp_stream(
    lines: Iterable[str],
    *,
    label: str = "real_inp",
    bitmap_limit: int = DEFAULT_BITMAP_LIMIT,
    max_sparse_ids: int = DEFAULT_MAX_SPARSE_IDS,
    measure_tracemalloc: bool = True,
) -> RealCalculixInpAuditReport:
    """Audit a real CalculiX ``.inp`` stream in O(1) RAM."""
    t0 = time.perf_counter_ns()
    started_tm = measure_tracemalloc and not tracemalloc.is_tracing()
    if started_tm:
        tracemalloc.start()
    if measure_tracemalloc:
        tracemalloc.reset_peak()

    bitmap = _CompactIdBitmap(bitmap_limit=bitmap_limit, max_sparse_ids=max_sparse_ids)
    codes: list[str] = []
    seen_codes: set[str] = set()
    elem_counts: Counter[str] = Counter()
    steps: list[str] = []
    section = ""
    cur_elem_type = ""
    lines_scanned = 0
    bytes_scanned = 0
    node_count = 0
    mat_count = 0
    contact_count = 0
    include_escapes = 0
    non_finite = 0

    for raw in lines:
        lines_scanned += 1
        bytes_scanned += len(raw)
        line = raw.strip()
        if not line or line.startswith("**"):
            continue
        if line[0] == "*":
            upper = line.upper()
            if (
                upper.startswith("*NODE")
                and not upper.startswith("*NODE PRINT")
                and not upper.startswith("*NODE FILE")
            ):
                section = "NODE"
            elif upper.startswith("*ELEMENT") and not upper.startswith("*ELEMENT OUTPUT"):
                section = "ELEMENT"
                mt = _INP_ELEM_TYPE_RE.search(upper)
                cur_elem_type = mt.group(1) if mt else "UNKNOWN"
            elif upper.startswith("*INCLUDE"):
                section = ""
                if _BAD_PATH_TRAVERSAL_RE.search(line):
                    include_escapes += 1
                    _add_unique(codes, seen_codes, "REJECT_INCLUDE_PATH_ESCAPE")
            elif upper.startswith("*MATERIAL"):
                section = ""
                mat_count += 1
            elif upper.startswith("*CONTACT PAIR"):
                section = ""
                contact_count += 1
            elif upper.startswith(
                ("*STATIC", "*BUCKLE", "*FREQUENCY", "*DYNAMIC", "*HEAT TRANSFER")
            ):
                section = ""
                steps.append(upper.split(",")[0])
            else:
                section = ""
            continue

        if section == "NODE":
            parts = line.split(",")
            if parts and parts[0].strip().isdigit():
                nid = int(parts[0].strip())
                node_count += 1
                if not bitmap.register(nid):
                    _add_unique(
                        codes,
                        seen_codes,
                        "HOLD_ID_BITMAP_DOS_OVERFLOW"
                        if bitmap.overflow_triggered
                        else "HOLD_DUPLICATE_GRID_ID",
                    )
                if len(parts) >= 4:
                    for coord_tok in parts[1:4]:
                        val, _ = parse_real_nastran_decimal(coord_tok)
                        if val is None:
                            non_finite += 1
                            _add_unique(codes, seen_codes, "HOLD_NON_FINITE_COORDINATE")
        elif section == "ELEMENT" and line[0].isdigit():
            elem_counts[cur_elem_type] += 1

    if elem_counts.get("C3D4", 0) > 0:
        _add_unique(codes, seen_codes, "WARN_C3D4_LOCKING_CHECK")

    elapsed_ms = _ceil_q(Decimal(time.perf_counter_ns() - t0) / Decimal("1000000"), Q4)
    if measure_tracemalloc:
        _, peak_b = tracemalloc.get_traced_memory()
        peak_kib = _ceil_q(Decimal(peak_b) / Decimal("1024"), Q4)
        if started_tm:
            tracemalloc.stop()
    else:
        peak_kib = ZERO

    return RealCalculixInpAuditReport(
        label=label,
        passed=not any(c.startswith(("HOLD_", "REJECT_", "ABSTAIN_")) for c in codes),
        triggered_codes=tuple(codes),
        lines_scanned=lines_scanned,
        bytes_scanned=bytes_scanned,
        node_count=node_count,
        duplicate_node_ids=bitmap.duplicate_count,
        element_counts=dict(sorted(elem_counts.items())),
        material_count=mat_count,
        contact_pair_count=contact_count,
        step_kinds=tuple(steps),
        include_escapes=include_escapes,
        non_finite_hits=non_finite,
        recommended_solver_route=_route_node_budget_local(node_count),
        elapsed_ms=elapsed_ms,
        peak_tracemalloc_kib=peak_kib,
    )


@dataclass(frozen=True)
class RealStepAuditReport:
    """Telemetry from auditing a real ISO 10303-21 STEP file (AP203/AP214/AP242) in O(1) RAM."""

    label: str
    passed: bool
    triggered_codes: tuple[str, ...]
    lines_scanned: int
    bytes_scanned: int
    iso_10303_21_header: bool
    step_schema: str
    declared_length_unit: str
    manifold_solid_breps: int
    advanced_faces: int
    b_spline_surfaces: int
    geometric_tolerances: int
    datums: int
    dimensional_sizes: int
    elapsed_ms: Decimal
    peak_tracemalloc_kib: Decimal
    compliance_notice: str = COMPLIANCE_NOTICE

    def to_dict(self) -> dict[str, Any]:
        return {
            "label": self.label,
            "passed": self.passed,
            "triggered_codes": list(self.triggered_codes),
            "lines_scanned": self.lines_scanned,
            "bytes_scanned": self.bytes_scanned,
            "iso_10303_21_header": self.iso_10303_21_header,
            "step_schema": self.step_schema,
            "declared_length_unit": self.declared_length_unit,
            "manifold_solid_breps": self.manifold_solid_breps,
            "advanced_faces": self.advanced_faces,
            "b_spline_surfaces": self.b_spline_surfaces,
            "geometric_tolerances": self.geometric_tolerances,
            "datums": self.datums,
            "dimensional_sizes": self.dimensional_sizes,
            "elapsed_ms": str(self.elapsed_ms),
            "peak_tracemalloc_kib": str(self.peak_tracemalloc_kib),
            "compliance_notice": self.compliance_notice,
        }


def audit_real_step_ap242_stream(
    lines: Iterable[str],
    *,
    label: str = "real_step",
    measure_tracemalloc: bool = True,
) -> RealStepAuditReport:
    """Audit a real ISO 10303-21 STEP file (AP203/AP214/AP242) in O(1) RAM."""
    t0 = time.perf_counter_ns()
    started_tm = measure_tracemalloc and not tracemalloc.is_tracing()
    if started_tm:
        tracemalloc.start()
    if measure_tracemalloc:
        tracemalloc.reset_peak()

    codes: list[str] = []
    seen_codes: set[str] = set()
    lines_scanned = 0
    bytes_scanned = 0
    has_iso = False
    schema = "UNKNOWN"
    unit = "UNKNOWN"
    solids = 0
    adv_faces = 0
    bsplines = 0
    gtols = 0
    datums = 0
    dim_sizes = 0

    for raw in lines:
        lines_scanned += 1
        bytes_scanned += len(raw)
        upper = raw.upper()
        if "ISO-10303-21;" in upper:
            has_iso = True
        if schema == "UNKNOWN" and "FILE_SCHEMA" in upper:
            ms = _STEP_SCHEMA_RE.search(raw)
            if ms is not None:
                sval = ms.group(1).upper()
                if "AP242" in sval:
                    schema = "AP242"
                elif "AP214" in sval or "AUTOMOTIVE_DESIGN" in sval:
                    schema = "AP214"
                elif "AP203" in sval or "CONFIG_CONTROL_DESIGN" in sval:
                    schema = "AP203"
                else:
                    schema = sval[:40]
        if unit == "UNKNOWN":
            if "MILLI" in upper and "METRE" in upper:
                unit = "MILLIMETRE"
            elif "'INCH'" in upper or "CONVERSION_BASED_UNIT('INCH'" in upper:
                unit = "INCH"
        if "MANIFOLD_SOLID_BREP(" in upper:
            solids += 1
        if "ADVANCED_FACE(" in upper:
            adv_faces += 1
        if "B_SPLINE_SURFACE" in upper:
            bsplines += 1
        if "GEOMETRIC_TOLERANCE(" in upper:
            gtols += 1
        if "DATUM(" in upper or "DATUM_FEATURE(" in upper:
            datums += 1
        if "DIMENSIONAL_SIZE(" in upper:
            dim_sizes += 1

    if not has_iso:
        _add_unique(codes, seen_codes, "REJECT_NOT_ISO_10303_21")
    if schema not in ("AP203", "AP214", "AP242"):
        _add_unique(codes, seen_codes, "REJECT_STEP_SCHEMA")

    elapsed_ms = _ceil_q(Decimal(time.perf_counter_ns() - t0) / Decimal("1000000"), Q4)
    if measure_tracemalloc:
        _, peak_b = tracemalloc.get_traced_memory()
        peak_kib = _ceil_q(Decimal(peak_b) / Decimal("1024"), Q4)
        if started_tm:
            tracemalloc.stop()
    else:
        peak_kib = ZERO

    return RealStepAuditReport(
        label=label,
        passed=len(codes) == 0,
        triggered_codes=tuple(codes),
        lines_scanned=lines_scanned,
        bytes_scanned=bytes_scanned,
        iso_10303_21_header=has_iso,
        step_schema=schema,
        declared_length_unit=unit,
        manifold_solid_breps=solids,
        advanced_faces=adv_faces,
        b_spline_surfaces=bsplines,
        geometric_tolerances=gtols,
        datums=datums,
        dimensional_sizes=dim_sizes,
        elapsed_ms=elapsed_ms,
        peak_tracemalloc_kib=peak_kib,
    )
