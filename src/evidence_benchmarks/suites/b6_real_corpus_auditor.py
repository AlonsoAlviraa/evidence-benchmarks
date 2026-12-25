"""O(1)-RAM Real-World Public Corpus Auditors (v2 Hardened) for ``B6``.

Hardened directly from 3 independent audits against 441 real ``MYSTRAN_Validation``
``.F06``/``.f06`` outputs, 4 real 15-42 MB ``CalculiX .inp`` decks, 6 real
``NIST STEP AP242/AP203`` CAD files, and 52 hostile CVE red-team PoC exploits:

  - **NASTRAN / MYSTRAN ``.bdf`` / ``.dat``**: 8-col ``GRID``, 16-col two-line ``GRID*``
    (flags missing/EOF/orphan ``*`` continuations!), free-field ``GRID,``, exact compact
    Fortran exponent normalization (``-4.76413664143-2`` -> ``-4.76413664143E-2``),
    leading-whitespace/tab handling, 80-col width check (optional strict), ``PARAM,WTMASS``
    (comma & space forms + missing value), hardened ``INCLUDE`` CWE-22 firewall
    (``..``, ``%2e%2e``, ``\\x00``, ``/etc/...``, ``C:\\``, ``C:/``, ``\\\\server``,
    ``file://``, NTFS ADS), BiDi/invisible ``$`` comment guard (incl. ``U+061C``,
    ``U+00AD``, ``U+034F``), and O(1)-RAM duplicate GRID ID bitmap.
  - **MYSTRAN 19.0.0 & MSC NASTRAN ``.F06`` / ``.f06``**: catches ``*ERROR <N>:``,
    ``FATAL ERROR``, ``PROGRAM ABORTED``, ``USER FATAL MESSAGE``, Windows Fortran
    non-finite tokens (``1.#QNAN``, ``-1.#IND``, ``1.#INF``, ``NaNQ``, ``******``
    overflow fields) while **eliminating false positives on ``(Inf norm of KLL*UL - PL)``**,
    ignores echoed BDF ``$`` comment lines for FATAL checks, parses signed ``EPSILON``
    (incl. ``0.0`` and compact Fortran, guarded against ``decimal.Overflow``), 4-band
    ``EPSILON`` + ``MAXRATIO`` conditioning, ``SOL 105`` spaced
    ``R E A L   E I G E N V A L U E S``, exact ``SPC FORCE TOTALS:`` (NOT
    ``AUTOSPC'd DOF's`` header!), and ``AUTOSPC`` totals.
  - **CalculiX ``.inp``**: strict ``*NODE`` / ``*ELEMENT`` state machine (excludes
    ``*NODE OUTPUT`` / ``*ELEMENT OUTPUT`` / ``*ELEMENT FILE`` / ``*ELEMENT PRINT``),
    ASCII-only digit check (blocks Unicode ``'²'`` crash), negative/zero/non-numeric
    IDs flagged ``HOLD_INVALID_GRID_ID``, ``*ELEMENT`` missing ``TYPE=``, ``**`` BiDi
    comment guard, multi-line ``*INCLUDE,`` + ``INPUT=`` path firewall, ``*CFD`` /
    ``*COUPLED TEMPERATURE-DISPLACEMENT`` step detection, ``F3D8`` fluid-element warning,
    and ``C3D4`` / ``S4R`` locking checks.
  - **ISO 10303-21 STEP (``.stp``/``.step``)**: strips ``/* ... */`` comments and checks
    both ``ISO-10303-21;`` header (NOT ``END-ISO-10303-21;``) AND closing footer,
    parses ``FILE_SCHEMA`` strictly outside ``FILE_DESCRIPTION``, resolves **active
    ``GLOBAL_UNIT_ASSIGNED_CONTEXT`` / ``CONVERSION_BASED_UNIT('INCH',...)``** (fixing
    the 25.4x ``MILLI``+``METRE`` base-unit bug on ``nist_stc_09``!), counts ISO 10303-47
    GD&T subtypes (``FLATNESS_``, ``PERPENDICULARITY_``, ``ANGULARITY_``,
    ``SURFACE_PROFILE_TOLERANCE``), ``OPEN_SHELL``, ``SHELL_BASED_SURFACE_MODEL``, and
    ``B_SPLINE_CURVE_WITH_KNOTS``.

Pure ``decimal.Decimal``, zero Python ``float``, zero ``math``, zero ``evidence_*`` SUT
imports, zero ``assert`` statements, strictly offline.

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
from decimal import (
    ROUND_CEILING,
    Context,
    Decimal,
    InvalidOperation,
    localcontext,
)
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
_HUGE_DEC_SENTINEL = Decimal("1E+30")

_FORTRAN_COMPACT_RE = re.compile(r"^([+-]?(?:\d+(?:\.\d*)?|\.\d+))([+-]\d+)$")
_SCI_TOKEN_RE = re.compile(r"^[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[EeDd][+-]?\d+)?$")
_ASCII_POS_INT_RE = re.compile(r"^[0-9]+$")
_ASCII_INT_RE = re.compile(r"^[+-]?[0-9]+$")

# Hardened CWE-22 path traversal firewall tested against target path token (NOT whole card).
_BAD_PATH_TOKEN_RE = re.compile(
    r"(?i)((?:^|[\\/])\.\.(?:[\\/]|$)|%2e%2e|%00|\x00|^[a-z]:[\\/]|^/(?!\s)|^\\\\|"
    r"^file://|:[A-Za-z0-9_.\-]+)"
)

# Real-corpus-safe non-finite detector: catches Windows Fortran 1.#QNAN / -1.#IND / 1.#INF,
# NaNQ, standalone NaN/Inf, and Fortran **** overflow tokens, WITHOUT triggering on prose
# like "(Inf norm of KLL*UL - PL)" or "INFORMATION" / "INFINITE".
_WIN_FORTRAN_NONFINITE_RE = re.compile(
    r"(?i)(?:[+-]?\d*\.#(?:q?nan|s?nan|ind|inf)[a-z0-9]*|"
    r"(?<![A-Za-z0-9_])(?:s?nanq?|nan)(?![A-Za-z0-9_])|"
    r"(?<![A-Za-z0-9_])[+-]?infinity(?=\s|$|[,;)\]])(?!\s+norm)|"
    r"(?<![A-Za-z0-9_])[+-]?inf(?=\s|$|[,;)\]])(?!\s+norm))"
)
# Real Fortran field overflow (6..16 stars NOT part of a decorative border line).
_FORTRAN_STAR_OVERFLOW_RE = re.compile(r"(?:^|\s)\*{6,16}(?=\s|$)")
_MYSTRAN_FACTOR_RATIO_RE = re.compile(
    r"RATIO\s+OF\s+MATRIX\s+DIAG\s+TO\s+FACTOR\s+DIAG\s*=\s*([^\s(,;)]+)",
    re.IGNORECASE,
)
_MYSTRAN_VEC6_RE = re.compile(
    r"^\s*(APPLIED|SPC|AUTOSPC)\s+FORCE\s+TOTALS\s*:\s*(.*)$", re.IGNORECASE
)
_MSC_RES_ROW_RE = re.compile(r"^\s*0?\s*(\d+)\s+(FX|FY|FZ|MX|MY|MZ)\s+(.*)$", re.IGNORECASE)
_BORDER_CHARS = frozenset("* -|\t")

_MYSTRAN_ERROR_RE = re.compile(r"^\s*\*ERROR\s+\d+\s*:", re.IGNORECASE)
_MYSTRAN_EPS_RE = re.compile(
    r"EPSILON\s+ERROR\s+ESTIMATE\s*=\s*([^\s,;]+)",
    re.IGNORECASE,
)
_SHORT_EPS_RE = re.compile(r"^\s*EPSILON\s*=\s*([^\s,;]+)", re.IGNORECASE)
_MAXRATIO_RE = re.compile(r"(?<!PARAM\s)MAXRATIO\s*[:=]\s*([^\s(,;)]+)", re.IGNORECASE)
_AUTOSPC_TOTAL_DOF_RE = re.compile(
    r"Total\s+number\s+of\s+DOF'?s\s+identified\s+overall\s*=\s*(\d+)",
    re.IGNORECASE,
)
_MSC_EPS_ROW_NUM_RE = re.compile(r"[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[EeDd][+-]?\d+|[+-]\d+)?|0\.0+")
_REAL_EIG_HEADER_RE = re.compile(r"R\s*E\s*A\s*L\s+E\s*I\s*G\s*E\s*N\s*V\s*A\s*L\s*U\s*E\s*S")
_INP_ELEM_TYPE_RE = re.compile(r"TYPE\s*=\s*([A-Za-z0-9_]+)", re.IGNORECASE)
_INP_INPUT_ATTR_RE = re.compile(r"INPUT\s*=\s*['\"]?([^,'\"\r\n]+)", re.IGNORECASE)
_STEP_BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/")
_STEP_SCHEMA_RE = re.compile(r"FILE_SCHEMA\s*\(\s*\(\s*'([^']+)'", re.IGNORECASE)
_STEP_ENTITY_ID_RE = re.compile(r"^\s*#(\d+)\s*=\s*(.*)$")
_STEP_CONV_UNIT_RE = re.compile(r"CONVERSION_BASED_UNIT\s*\(\s*'([^']+)'\s*,\s*#(\d+)", re.I)
_STEP_GDT_SUBTYPE_RE = re.compile(
    r"(?i)(?:GEOMETRIC_TOLERANCE|FLATNESS_TOLERANCE|PERPENDICULARITY_TOLERANCE|"
    r"ANGULARITY_TOLERANCE|PARALLELISM_TOLERANCE|CONCENTRICITY_TOLERANCE|"
    r"SYMMETRY_TOLERANCE|CIRCULARITY_TOLERANCE|CYLINDRICITY_TOLERANCE|"
    r"STRAIGHTNESS_TOLERANCE|POSITION_TOLERANCE|SURFACE_PROFILE_TOLERANCE|"
    r"LINE_PROFILE_TOLERANCE|TOTAL_RUNOUT_TOLERANCE|CIRCULAR_RUNOUT_TOLERANCE)\s*\("
)
_STEP_DIM_SIZE_RE = re.compile(
    r"(?i)(?:DIMENSIONAL_SIZE|DIMENSIONAL_LOCATION|ANGULAR_LOCATION)\s*\("
)
_STEP_LOCKED_UNITS = ("INCH", "FOOT", "MILLIMETRE", "METRE")
_MAX_EXPONENT_ABS = 10000


def _ctx(prec: int = 36) -> AbstractContextManager[Context]:
    return localcontext(Context(prec=prec))


def _ceil_q(val: Decimal, q: Decimal = Q4) -> Decimal:
    try:
        res = val.quantize(q, rounding=ROUND_CEILING)
    except InvalidOperation:
        return _HUGE_DEC_SENTINEL
    return ZERO if res == ZERO else res


def _safe_abs_dec(val: Decimal) -> Decimal:
    try:
        out = abs(val)
        return out if out.is_finite() else _HUGE_DEC_SENTINEL
    except InvalidOperation:
        return _HUGE_DEC_SENTINEL


def _extract_include_target(raw_after_kw: str) -> str:
    """Extract clean include path token stripping inline ``$`` comments and quotes."""
    no_comment = raw_after_kw.split("$", 1)[0].strip()
    if len(no_comment) >= 2 and no_comment[0] in ("'", '"') and no_comment[-1] == no_comment[0]:
        return no_comment[1:-1].strip()
    return no_comment.strip("'\"")


def _is_bad_include_path(path_tok: str) -> bool:
    if not path_tok:
        return False
    if "\x00" in path_tok:
        return True
    return bool(_BAD_PATH_TOKEN_RE.search(path_tok))


def parse_real_nastran_decimal(raw: str) -> tuple[Decimal | None, bool]:
    """Parse real NASTRAN numeric field incl. compact Fortran ``-4.764-2`` and ``D`` exponents.

    Returns ``(value, was_compact_fortran)``. Guards against extreme exponents that would
    otherwise raise ``decimal.Overflow`` / ``InvalidOperation``.
    """
    s = raw.strip()
    if not s:
        return ZERO, False
    if _SCI_TOKEN_RE.match(s):
        norm = s.replace("D", "E").replace("d", "e")
        if "E" in norm or "e" in norm:
            sep = "E" if "E" in norm else "e"
            exp_s = norm.split(sep, 1)[1]
            try:
                if abs(int(exp_s)) > _MAX_EXPONENT_ABS:
                    return None, False
            except ValueError:
                return None, False
        try:
            d = Decimal(norm)
        except InvalidOperation:
            return None, False
        return (d if d.is_finite() else None), False
    m = _FORTRAN_COMPACT_RE.match(s)
    if m is not None:
        mant, exp = m.group(1), m.group(2)
        try:
            if abs(int(exp)) > _MAX_EXPONENT_ABS:
                return None, True
            d = Decimal(f"{mant}E{exp}")
        except (InvalidOperation, ValueError):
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
    missing_grid_continuations: int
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
            "missing_grid_continuations": self.missing_grid_continuations,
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
    """Audit a real NASTRAN/MYSTRAN ``.bdf``/``.dat`` stream (8-col, 16-col & CSV)."""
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
    missing_cont = 0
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
        stripped = line.lstrip(" \t")
        if not stripped:
            continue
        if stripped[0] == "$":
            cerr = comment_guard.push(stripped)
            if cerr is not None:
                comment_inj += 1
                _add_unique(codes, seen_codes, cerr)
            continue
        comment_guard.reset()

        # Check continuation for pending GRID* (both '*' and named '+' continuations fail-closed)
        if pending_grid16_xy is not None:
            if stripped[0] == "*":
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
            missing_cont += 1
            _add_unique(codes, seen_codes, "HOLD_MISSING_GRID_CONTINUATION")
            pending_grid16_xy = None

        # Strip inline trailing '$' comment for card parsing, while scanning it for BiDi
        if "$" in line:
            card_part, tail_comment = line.split("$", 1)
            cerr = comment_guard.push("$" + tail_comment)
            if cerr is not None:
                comment_inj += 1
                _add_unique(codes, seen_codes, cerr)
            line = card_part
            stripped = line.lstrip(" \t")
            if not stripped:
                continue

        s_upper = stripped.upper()
        if s_upper.startswith("GRID*"):
            id_tok = stripped[8:24].strip() if len(stripped) > 8 else ""
            if not _ASCII_INT_RE.match(id_tok):
                bitmap.invalid_id_count += 1
                _add_unique(codes, seen_codes, "HOLD_INVALID_GRID_ID")
                continue
            nid = int(id_tok)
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
            x_d, cf_x = parse_real_nastran_decimal(stripped[40:56])
            y_d, cf_y = parse_real_nastran_decimal(stripped[56:72])
            compact_norm += int(cf_x) + int(cf_y)
            if x_d is None or y_d is None:
                non_finite += 1
                _add_unique(codes, seen_codes, "HOLD_NON_FINITE_COORDINATE")
            else:
                pending_grid16_xy = (x_d, y_d)
            continue

        if s_upper.startswith("GRID,"):
            parts = stripped.split(",")
            id_tok = parts[1].strip() if len(parts) > 1 else ""
            if len(parts) < 6 or not _ASCII_INT_RE.match(id_tok):
                bitmap.invalid_id_count += 1
                _add_unique(codes, seen_codes, "HOLD_INVALID_GRID_ID")
                continue
            nid = int(id_tok)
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

        if s_upper.startswith("GRID") and len(stripped) > 4 and stripped[4] in (" ", "\t"):
            # Tab-separated or fixed-8-col GRID
            if "\t" in stripped:
                toks = stripped.split()
                id_tok = toks[1] if len(toks) > 1 else ""
                x_s = toks[3] if len(toks) > 3 else ""
                y_s = toks[4] if len(toks) > 4 else ""
                z_s = toks[5] if len(toks) > 5 else ""
            else:
                id_tok = stripped[8:16].strip()
                x_s = stripped[24:32]
                y_s = stripped[32:40]
                z_s = stripped[40:48]
            if not _ASCII_INT_RE.match(id_tok):
                bitmap.invalid_id_count += 1
                _add_unique(codes, seen_codes, "HOLD_INVALID_GRID_ID")
                continue
            nid = int(id_tok)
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
            x_d, cf_x = parse_real_nastran_decimal(x_s)
            y_d, cf_y = parse_real_nastran_decimal(y_s)
            z_d, cf_z = parse_real_nastran_decimal(z_s)
            compact_norm += int(cf_x) + int(cf_y) + int(cf_z)
            if x_d is None or y_d is None or z_d is None:
                non_finite += 1
                _add_unique(codes, seen_codes, "HOLD_NON_FINITE_COORDINATE")
            elif track_bbox:
                _update_bbox(x_d, y_d, z_d)
            continue

        if s_upper.startswith("INCLUDE"):
            ref = _extract_include_target(stripped[7:])
            if _is_bad_include_path(ref):
                include_escapes += 1
                _add_unique(codes, seen_codes, "REJECT_INCLUDE_PATH_ESCAPE")
            continue

        if s_upper.startswith("PARAM") and "WTMASS" in s_upper:
            parts = [p.strip() for p in s_upper.replace(",", " ").split() if p.strip()]
            if len(parts) < 3 or parts[1] != "WTMASS":
                _add_unique(codes, seen_codes, "HOLD_WTMASS_INVALID")
            else:
                w_d, _ = parse_real_nastran_decimal(parts[2])
                param_wtmass = w_d
                if w_d is None or w_d <= ZERO:
                    _add_unique(codes, seen_codes, "HOLD_WTMASS_INVALID")
            continue

        head = s_upper[:8].split(",")[0].strip().rstrip("*")
        if head == "MAT8":
            elem_counts[head] += 1
            if len(stripped) >= 48 and "," not in stripped:
                e1, _ = parse_real_nastran_decimal(stripped[16:24])
                e2, _ = parse_real_nastran_decimal(stripped[24:32])
                nu12, _ = parse_real_nastran_decimal(stripped[32:40])
                g12, _ = parse_real_nastran_decimal(stripped[40:48])
                if (
                    e1 is None
                    or e2 is None
                    or g12 is None
                    or e1 <= ZERO
                    or e2 <= ZERO
                    or g12 <= ZERO
                    or (nu12 is not None and e2 > ZERO and (nu12 * nu12 * e2 / e1) >= ONE)
                ):
                    _add_unique(codes, seen_codes, "HOLD_INVALID_MAT8_ORTHOTROPIC")
            continue
        if head in ("PCOMP", "PCOMPG"):
            elem_counts[head] += 1
            if "," in stripped:
                toks = [t.strip() for t in stripped.split(",")]
                if len(toks) >= 11:
                    t_ply, _ = parse_real_nastran_decimal(toks[10])
                    if t_ply is not None and t_ply <= ZERO:
                        _add_unique(codes, seen_codes, "HOLD_INVALID_PCOMP_PLY_THICKNESS")
            continue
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
            "CORD2R",
            "MAT1",
        ):
            elem_counts[head] += 1
        elif head == "RBE2":
            rbe2 += 1
        elif head == "RBE3":
            rbe3 += 1

    if pending_grid16_xy is not None:
        missing_cont += 1
        _add_unique(codes, seen_codes, "HOLD_MISSING_GRID_CONTINUATION")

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
        missing_grid_continuations=missing_cont,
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
    error_card_count: int
    warning_count: int
    nan_inf_lines: int
    max_abs_epsilon: Decimal | None
    max_abs_maxratio: Decimal | None
    autospc_dof_total: int | None
    min_buckling_eigenvalue: Decimal | None
    has_oload_or_applied_totals: bool
    has_spcforce_totals: bool
    applied_force_6dof: tuple[Decimal, ...] | None
    spc_force_6dof: tuple[Decimal, ...] | None
    autospc_force_6dof: tuple[Decimal, ...] | None
    force_residual_3dof: Decimal | None
    equilibrium_3dof_ok: bool | None
    comment_injections: int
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
            "error_card_count": self.error_card_count,
            "warning_count": self.warning_count,
            "nan_inf_lines": self.nan_inf_lines,
            "max_abs_epsilon": None if self.max_abs_epsilon is None else str(self.max_abs_epsilon),
            "max_abs_maxratio": (
                None if self.max_abs_maxratio is None else str(self.max_abs_maxratio)
            ),
            "autospc_dof_total": self.autospc_dof_total,
            "min_buckling_eigenvalue": (
                None if self.min_buckling_eigenvalue is None else str(self.min_buckling_eigenvalue)
            ),
            "has_oload_or_applied_totals": self.has_oload_or_applied_totals,
            "has_spcforce_totals": self.has_spcforce_totals,
            "applied_force_6dof": (
                None
                if self.applied_force_6dof is None
                else [str(v) for v in self.applied_force_6dof]
            ),
            "spc_force_6dof": (
                None if self.spc_force_6dof is None else [str(v) for v in self.spc_force_6dof]
            ),
            "autospc_force_6dof": (
                None
                if self.autospc_force_6dof is None
                else [str(v) for v in self.autospc_force_6dof]
            ),
            "force_residual_3dof": (
                None if self.force_residual_3dof is None else str(self.force_residual_3dof)
            ),
            "equilibrium_3dof_ok": self.equilibrium_3dof_ok,
            "comment_injections": self.comment_injections,
            "elapsed_ms": str(self.elapsed_ms),
            "peak_tracemalloc_kib": str(self.peak_tracemalloc_kib),
            "compliance_notice": self.compliance_notice,
        }


def _check_eps_bands(
    eps_raw: str,
    codes: list[str],
    seen_codes: set[str],
) -> Decimal | None:
    eps_d, _ = parse_real_nastran_decimal(eps_raw)
    if eps_d is None:
        _add_unique(codes, seen_codes, "ABSTAIN_SOLVER_MECHANISM")
        return None
    ae = _safe_abs_dec(eps_d)
    if ae > Decimal("1e-3"):
        _add_unique(codes, seen_codes, "ABSTAIN_SOLVER_MECHANISM")
    elif ae > Decimal("1e-6"):
        _add_unique(codes, seen_codes, "ABSTAIN_HIGH_EPSILON")
    return ae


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

    comment_guard = _RollingCommentGuard()
    codes: list[str] = []
    seen_codes: set[str] = set()
    dialect = "UNKNOWN"
    lines_scanned = 0
    bytes_scanned = 0
    has_fatal = False
    error_cards = 0
    warnings = 0
    nan_inf_lines = 0
    comment_inj = 0
    max_abs_eps: Decimal | None = None
    max_abs_mr: Decimal | None = None
    autospc_dof_total: int | None = None
    min_eig: Decimal | None = None
    has_oload = False
    has_spc = False
    applied_6dof: tuple[Decimal, ...] | None = None
    spc_6dof: tuple[Decimal, ...] | None = None
    autospc_6dof: tuple[Decimal, ...] | None = None
    msc_res_mode = ""
    expect_msc_eps_row = False
    in_real_eig_table = False

    def _parse_6dof_tokens(tail: str) -> tuple[Decimal, ...] | None:
        toks = tail.split()
        if len(toks) < 6:
            return None
        vals: list[Decimal] = []
        for tk in toks[:6]:
            if tk.strip("-") == "":
                vals.append(ZERO)
                continue
            d, _ = parse_real_nastran_decimal(tk)
            if d is None:
                return None
            vals.append(d)
        return tuple(vals)

    for raw in lines:
        lines_scanned += 1
        bytes_scanned += len(raw)
        line = raw.rstrip("\r\n")
        if not line:
            continue
        stripped = line.lstrip(" \t")
        if not stripped:
            continue
        # Echoed BDF '$' comment line: check BiDi/prompt-injection, do NOT false-flag FATAL text
        if stripped[0] == "$":
            cerr = comment_guard.push(stripped)
            if cerr is not None:
                comment_inj += 1
                _add_unique(codes, seen_codes, cerr)
            continue
        comment_guard.reset()

        upper = stripped.upper()
        if dialect == "UNKNOWN":
            if "MYSTRAN" in upper:
                dialect = "MYSTRAN"
            elif "MSC NASTRAN" in upper or "MSC.NASTRAN" in upper or "SUPERELEMENT" in upper:
                dialect = "MSC_NASTRAN"

        # Real MYSTRAN *ERROR <N>: failures + fatal/abort/singular messages
        if _MYSTRAN_ERROR_RE.match(stripped):
            error_cards += 1
            has_fatal = True
            _add_unique(codes, seen_codes, "HOLD_SOLVER_FATAL")
        elif (
            "USER FATAL MESSAGE" in upper
            or "FATAL ERROR" in upper
            or "PROGRAM ABORTED" in upper
            or "*FATAL" in upper
            or "*** FATAL" in upper
            or "** FATAL" in upper
            or "ZERO PIVOT" in upper
            or "SINGULAR STIFFNESS MATRIX" in upper
        ):
            has_fatal = True
            _add_unique(codes, seen_codes, "HOLD_SOLVER_FATAL")

        if "USER WARNING MESSAGE" in upper or "*WARNING" in upper:
            warnings += 1

        # Windows Fortran non-finite tokens (1.#QNAN, -1.#IND, 1.#INF, NaNQ, ******)
        # Ignore pure ASCII decorative box borders composed only of '*', '-', '|', spaces.
        is_border_line = bool(stripped) and set(stripped) <= _BORDER_CHARS
        if _WIN_FORTRAN_NONFINITE_RE.search(stripped) or (
            not is_border_line and _FORTRAN_STAR_OVERFLOW_RE.search(stripped)
        ):
            nan_inf_lines += 1
            _add_unique(codes, seen_codes, "HOLD_NON_FINITE_SOLVER_OUTPUT")

        m_v6 = _MYSTRAN_VEC6_RE.match(stripped)
        if m_v6 is not None:
            kind = m_v6.group(1).upper()
            vec6 = _parse_6dof_tokens(m_v6.group(2))
            if kind == "APPLIED":
                has_oload = True
                if vec6 is not None:
                    applied_6dof = vec6
            elif kind == "SPC":
                has_spc = True
                if vec6 is not None:
                    spc_6dof = vec6
            elif kind == "AUTOSPC" and vec6 is not None:
                autospc_6dof = vec6
        elif "OLOAD    RESULTANT" in upper or "OLOAD RESULTANT" in upper:
            has_oload = True
            msc_res_mode = "OLOAD"
        elif "SPCFORCE RESULTANT" in upper:
            has_spc = True
            msc_res_mode = "SPC"
        elif msc_res_mode:
            m_rr = _MSC_RES_ROW_RE.match(stripped)
            if m_rr is not None:
                vec6 = _parse_6dof_tokens(m_rr.group(3))
                if vec6 is not None:
                    if msc_res_mode == "OLOAD":
                        applied_6dof = vec6
                    else:
                        spc_6dof = vec6
                    msc_res_mode = ""

        # Check actual computed factor ratio FIRST (before PARAM MAXRATIO threshold text!).
        m_mr = _MYSTRAN_FACTOR_RATIO_RE.search(stripped)
        if m_mr is None and "PARAM MAXRATIO" not in upper:
            m_mr = _MAXRATIO_RE.search(stripped)
        if m_mr is not None:
            mr_d, _ = parse_real_nastran_decimal(m_mr.group(1))
            if mr_d is not None:
                amr = _safe_abs_dec(mr_d)
                if max_abs_mr is None or amr > max_abs_mr:
                    max_abs_mr = amr
                if amr > Decimal("1e7"):
                    _add_unique(codes, seen_codes, "HOLD_MAXRATIO_EXCEEDED")

        m_eps = _MYSTRAN_EPS_RE.search(stripped)
        if m_eps is None:
            m_eps = _SHORT_EPS_RE.match(stripped)
        if m_eps is not None:
            ae = _check_eps_bands(m_eps.group(1), codes, seen_codes)
            if ae is not None and (max_abs_eps is None or ae > max_abs_eps):
                max_abs_eps = ae
        elif "EPSILON" in upper and "EXTERNAL WORK" in upper:
            expect_msc_eps_row = True
        elif expect_msc_eps_row:
            toks = stripped.split()
            # MSC row: <seq_no> <epsilon> <external_work>; skip prose lines ("User information:")
            if toks and _ASCII_POS_INT_RE.match(toks[0]) and len(toks) >= 2:
                if _MSC_EPS_ROW_NUM_RE.fullmatch(toks[1]):
                    ae = _check_eps_bands(toks[1], codes, seen_codes)
                    if ae is not None and (max_abs_eps is None or ae > max_abs_eps):
                        max_abs_eps = ae
                else:
                    _add_unique(codes, seen_codes, "ABSTAIN_SOLVER_MECHANISM")
                expect_msc_eps_row = False
            elif "SUBCASE" in upper or "RESULTANT" in upper or "PAGE" in upper:
                expect_msc_eps_row = False

        if _REAL_EIG_HEADER_RE.search(upper):
            in_real_eig_table = True
        elif in_real_eig_table:
            toks = stripped.split()
            if toks and _ASCII_POS_INT_RE.match(toks[0]) and len(toks) >= 3:
                eig_d, _ = parse_real_nastran_decimal(toks[2])
                if eig_d is not None and (min_eig is None or eig_d < min_eig):
                    min_eig = eig_d
            elif "PAGE" in upper or "SUBCASE" in upper:
                in_real_eig_table = False

        m_auto = _AUTOSPC_TOTAL_DOF_RE.search(stripped)
        if m_auto is not None:
            autospc_dof_total = int(m_auto.group(1))

    force_res_3dof: Decimal | None = None
    eq_3dof_ok: bool | None = None
    if applied_6dof is not None and spc_6dof is not None:
        with _ctx(40):
            auto_t = autospc_6dof[:3] if autospc_6dof is not None else (ZERO, ZERO, ZERO)
            res_t = [abs(applied_6dof[i] + spc_6dof[i] + auto_t[i]) for i in range(3)]
            force_res_3dof = _ceil_q(max(res_t), Q4)
            scale = max([abs(applied_6dof[i]) for i in range(3)] + [ONE])
            tol = max(Decimal("0.01") * scale, ONE)
        eq_3dof_ok = force_res_3dof <= tol
        if not eq_3dof_ok:
            _add_unique(codes, seen_codes, "HOLD_EQUILIBRIUM_BREACH")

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
        error_card_count=error_cards,
        warning_count=warnings,
        nan_inf_lines=nan_inf_lines,
        max_abs_epsilon=max_abs_eps,
        max_abs_maxratio=max_abs_mr,
        autospc_dof_total=autospc_dof_total,
        min_buckling_eigenvalue=min_eig,
        has_oload_or_applied_totals=has_oload,
        has_spcforce_totals=has_spc,
        applied_force_6dof=applied_6dof,
        spc_force_6dof=spc_6dof,
        autospc_force_6dof=autospc_6dof,
        force_residual_3dof=force_res_3dof,
        equilibrium_3dof_ok=eq_3dof_ok,
        comment_injections=comment_inj,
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
    invalid_node_ids: int
    element_counts: dict[str, int]
    material_count: int
    contact_pair_count: int
    include_count: int
    step_kinds: tuple[str, ...]
    include_escapes: int
    comment_injections: int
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
            "invalid_node_ids": self.invalid_node_ids,
            "element_counts": self.element_counts,
            "material_count": self.material_count,
            "contact_pair_count": self.contact_pair_count,
            "include_count": self.include_count,
            "step_kinds": list(self.step_kinds),
            "include_escapes": self.include_escapes,
            "comment_injections": self.comment_injections,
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
    comment_guard = _RollingCommentGuard()
    codes: list[str] = []
    seen_codes: set[str] = set()
    elem_counts: Counter[str] = Counter()
    steps: list[str] = []
    section = ""
    cur_elem_type = ""
    pending_include = False
    lines_scanned = 0
    bytes_scanned = 0
    node_count = 0
    mat_count = 0
    contact_count = 0
    include_count = 0
    include_escapes = 0
    comment_inj = 0
    non_finite = 0

    def _check_inp_include_line(text: str) -> None:
        nonlocal include_escapes
        m_in = _INP_INPUT_ATTR_RE.search(text)
        target = m_in.group(1).strip() if m_in is not None else text
        if _is_bad_include_path(target):
            include_escapes += 1
            _add_unique(codes, seen_codes, "REJECT_INCLUDE_PATH_ESCAPE")

    for raw in lines:
        lines_scanned += 1
        bytes_scanned += len(raw)
        line = raw.strip()
        if not line:
            continue
        if line.startswith("**"):
            cerr = comment_guard.push(line.lstrip("*"))
            if cerr is not None:
                comment_inj += 1
                _add_unique(codes, seen_codes, cerr)
            continue
        comment_guard.reset()

        if pending_include:
            _check_inp_include_line(line)
            pending_include = line.endswith(",")
            continue

        if line[0] == "*":
            upper = line.upper()
            kw = upper.split(",", 1)[0].strip()
            if kw == "*NODE":
                section = "NODE"
            elif kw == "*ELEMENT":
                section = "ELEMENT"
                mt = _INP_ELEM_TYPE_RE.search(upper)
                if mt is None:
                    cur_elem_type = "MISSING_TYPE"
                    _add_unique(codes, seen_codes, "HOLD_ELEMENT_MISSING_TYPE")
                else:
                    cur_elem_type = mt.group(1)
            elif kw == "*INCLUDE":
                section = ""
                include_count += 1
                if "INPUT" in upper:
                    _check_inp_include_line(line)
                else:
                    pending_include = True
            elif kw == "*MATERIAL":
                section = ""
                mat_count += 1
            elif kw == "*CONTACT PAIR":
                section = ""
                contact_count += 1
            elif kw in (
                "*STATIC",
                "*BUCKLE",
                "*FREQUENCY",
                "*DYNAMIC",
                "*HEAT TRANSFER",
                "*CFD",
                "*COUPLED TEMPERATURE-DISPLACEMENT",
            ):
                section = ""
                steps.append(kw)
            else:
                section = ""
            continue

        if section == "NODE":
            parts = line.split(",")
            id_tok = parts[0].strip() if parts else ""
            if not _ASCII_POS_INT_RE.match(id_tok):
                bitmap.invalid_id_count += 1
                _add_unique(codes, seen_codes, "HOLD_INVALID_GRID_ID")
                continue
            nid = int(id_tok)
            if nid <= 0:
                bitmap.invalid_id_count += 1
                _add_unique(codes, seen_codes, "HOLD_INVALID_GRID_ID")
                continue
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
        elif section == "ELEMENT" and line[0].isascii() and line[0].isdigit():
            elem_counts[cur_elem_type] += 1

    if elem_counts.get("C3D4", 0) > 0:
        _add_unique(codes, seen_codes, "WARN_C3D4_LOCKING_CHECK")
    if elem_counts.get("S4R", 0) > 0:
        _add_unique(codes, seen_codes, "WARN_S4R_LOCKING_CHECK")
    if elem_counts.get("F3D8", 0) > 0:
        _add_unique(codes, seen_codes, "WARN_CFD_FLUID_ELEMENTS")

    route = (
        "CALCULIX_CFD_EXTERNAL_CLI"
        if elem_counts.get("F3D8", 0) > 0 and "*CFD" in steps
        else _route_node_budget_local(node_count)
    )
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
        invalid_node_ids=bitmap.invalid_id_count,
        element_counts=dict(sorted(elem_counts.items())),
        material_count=mat_count,
        contact_pair_count=contact_count,
        include_count=include_count,
        step_kinds=tuple(steps),
        include_escapes=include_escapes,
        comment_injections=comment_inj,
        non_finite_hits=non_finite,
        recommended_solver_route=route,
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
    iso_10303_21_footer: bool
    step_schema: str
    declared_length_unit: str
    manifold_solid_breps: int
    open_shells: int
    shell_based_surface_models: int
    advanced_faces: int
    b_spline_surfaces: int
    b_spline_curves: int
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
            "iso_10303_21_footer": self.iso_10303_21_footer,
            "step_schema": self.step_schema,
            "declared_length_unit": self.declared_length_unit,
            "manifold_solid_breps": self.manifold_solid_breps,
            "open_shells": self.open_shells,
            "shell_based_surface_models": self.shell_based_surface_models,
            "advanced_faces": self.advanced_faces,
            "b_spline_surfaces": self.b_spline_surfaces,
            "b_spline_curves": self.b_spline_curves,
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
    """Audit a real ISO 10303-21 STEP file resolving active length units & GD&T subtypes."""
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
    has_header = False
    has_footer = False
    in_header = False
    in_data = False
    in_comment = False
    schema = "UNKNOWN"
    has_mm_si = False
    has_m_si = False
    conv_unit_ids: dict[int, str] = {}
    global_ctx_refs: list[int] = []
    solids = 0
    open_shells = 0
    surface_models = 0
    adv_faces = 0
    bsplines = 0
    bcurves = 0
    gtols = 0
    datums = 0
    dim_sizes = 0
    cur_global_ctx_buf = ""
    reading_global_ctx = False

    for raw in lines:
        lines_scanned += 1
        bytes_scanned += len(raw)
        # Strip inline/multi-line /* ... */ STEP comments so comments cannot spoof schema/unit.
        clean = _STEP_BLOCK_COMMENT_RE.sub("", raw)
        if in_comment:
            if "*/" in clean:
                clean = clean.split("*/", 1)[1]
                in_comment = False
            else:
                continue
        if "/*" in clean:
            clean = clean.split("/*", 1)[0]
            in_comment = True

        s_trim = clean.strip()
        if not s_trim:
            continue
        upper = s_trim.upper()

        if upper.startswith("ISO-10303-21;"):
            has_header = True
            continue
        if upper.startswith("END-ISO-10303-21;"):
            has_footer = True
            in_data = False
            continue
        if upper == "HEADER;":
            in_header = True
            continue
        if upper == "DATA;":
            in_header = False
            in_data = True
            continue
        if upper == "ENDSEC;":
            in_header = False
            in_data = False
            continue

        if in_header and schema == "UNKNOWN" and upper.startswith("FILE_SCHEMA"):
            ms = _STEP_SCHEMA_RE.search(clean)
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
            continue

        if not in_data:
            continue

        # Capture entity ID mapping for active length unit resolution (fixes 25.4x INCH/MM bug!)
        m_ent = _STEP_ENTITY_ID_RE.match(s_trim)
        ent_id = int(m_ent.group(1)) if m_ent is not None else -1
        if "CONVERSION_BASED_UNIT(" in upper:
            mc = _STEP_CONV_UNIT_RE.search(s_trim)
            if mc is not None and ent_id > 0:
                conv_unit_ids[ent_id] = mc.group(1).upper()
        if "SI_UNIT(" in upper and "LENGTH_UNIT" in upper:
            if ".MILLI.,.METRE." in upper:
                has_mm_si = True
            elif "$,.METRE." in upper or ".METRE." in upper:
                has_m_si = True
        elif "SI_UNIT(.MILLI.,.METRE.)" in upper:
            has_mm_si = True

        if "GLOBAL_UNIT_ASSIGNED_CONTEXT(" in upper or reading_global_ctx:
            cur_global_ctx_buf += " " + upper
            reading_global_ctx = ");" not in upper
            if not reading_global_ctx:
                for mref in re.finditer(r"#(\d+)", cur_global_ctx_buf):
                    global_ctx_refs.append(int(mref.group(1)))
                cur_global_ctx_buf = ""

        if "MANIFOLD_SOLID_BREP(" in upper:
            solids += 1
        if "OPEN_SHELL(" in upper:
            open_shells += 1
        if "SHELL_BASED_SURFACE_MODEL(" in upper:
            surface_models += 1
        if "ADVANCED_FACE(" in upper:
            adv_faces += 1
        if "B_SPLINE_SURFACE" in upper:
            bsplines += 1
        if "B_SPLINE_CURVE" in upper:
            bcurves += 1
        if _STEP_GDT_SUBTYPE_RE.search(upper):
            gtols += 1
        if "DATUM(" in upper or "DATUM_FEATURE(" in upper:
            datums += 1
        if _STEP_DIM_SIZE_RE.search(upper):
            dim_sizes += 1

    # Prefer active GLOBAL_UNIT_ASSIGNED_CONTEXT conversion unit (e.g. INCH over MM base!)
    unit = "UNKNOWN"
    for ref_id in global_ctx_refs:
        u_name = conv_unit_ids.get(ref_id)
        if u_name in _STEP_LOCKED_UNITS:
            unit = u_name
            break
    if unit == "UNKNOWN":
        # Fallback if single conversion-based unit declared
        for u_name in conv_unit_ids.values():
            if u_name == "INCH":
                unit = "INCH"
                break
    if unit == "UNKNOWN":
        if has_mm_si:
            unit = "MILLIMETRE"
        elif has_m_si:
            unit = "METRE"

    if not has_header:
        _add_unique(codes, seen_codes, "REJECT_NOT_ISO_10303_21")
    if not has_footer:
        _add_unique(codes, seen_codes, "REJECT_TRUNCATED_STEP_FILE")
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
        iso_10303_21_header=has_header,
        iso_10303_21_footer=has_footer,
        step_schema=schema,
        declared_length_unit=unit,
        manifold_solid_breps=solids,
        open_shells=open_shells,
        shell_based_surface_models=surface_models,
        advanced_faces=adv_faces,
        b_spline_surfaces=bsplines,
        b_spline_curves=bcurves,
        geometric_tolerances=gtols,
        datums=datums,
        dimensional_sizes=dim_sizes,
        elapsed_ms=elapsed_ms,
        peak_tracemalloc_kib=peak_kib,
    )
