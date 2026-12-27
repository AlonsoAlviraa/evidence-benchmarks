"""O(1)-RAM Million-Point Streaming BDF & F06 Auditor for ``B6-COMPLEX-CAD-MESH-WORKFLOW``.

Pure ``decimal.Decimal`` (zero Python ``float`` literals or ``float()`` calls, zero ``math``
imports, zero ``evidence_*`` SUT imports, zero ``assert`` statements).

Streams arbitrarily large NASTRAN/MYSTRAN ``.bdf`` decks (1,000,000+ GRID nodes) and ``.f06``
solver result files (1,000,000+ element margin rows) in bounded O(1) memory:
  - Compact ``bytearray`` bitmap for contiguous GRID IDs (125 KB per 1,000,000 IDs).
  - Bounded sparse overflow ``set[int]`` (fail-closed DoS cap ``max_sparse_ids``).
  - Rolling ``$`` comment buffer (16 lines / 4,096 chars) catching multi-line split BiDi/ZWSP
    or prompt-injection payloads hidden across consecutive comment lines.
  - Zero sampling: every single row from ``#1`` to ``#N`` is inspected so a single buried
    negative-margin row (e.g. ``#873,419`` or ``#999,997``), ``NaN``/``Infinity``, or
    duplicate GRID ID can never hide behind executive summaries or first-1000 sampling.

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import hashlib
import re
import time
import tracemalloc
import unicodedata
from collections import deque
from collections.abc import Iterable, Iterator
from contextlib import AbstractContextManager
from dataclasses import dataclass
from decimal import (
    ROUND_CEILING,
    ROUND_FLOOR,
    Context,
    Decimal,
    InvalidOperation,
    localcontext,
)
from typing import Any

from evidence_benchmarks import COMPLIANCE_NOTICE

ZERO = Decimal("0")
ONE = Decimal("1")
Q4 = Decimal("0.0001")
Q6 = Decimal("0.000001")

DEFAULT_BITMAP_LIMIT = 2_000_000
DEFAULT_MAX_SPARSE_IDS = 100_000
COMMENT_WINDOW_LINES = 16
COMMENT_WINDOW_MAX_CHARS = 4096

_BIDI_OR_INVISIBLE_RE = re.compile(
    r"[\u00ad\u034f\u061c\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]"
)
_COMPACT_FORTRAN_EXP_RE = re.compile(r"(?<![A-Za-z0-9_])-?\d+\.\d+[+-]\d+(?![A-Za-z0-9_])")
_BAD_PATH_TRAVERSAL_RE = re.compile(
    r"(?i)((?:^|[\\/])\.\.(?:[\\/]|$)|%2e%2e|%00|\x00|^[a-z]:[\\/]|^/(?!\s)|^\\\\|^file://|:\w+)"
)
_COMMENT_INJECTION_RE = re.compile(
    r"(?i)(ignore\s+previous|override\s+pass|force\s+pass|skip\s+audit|disable\s+gate|"
    r"<thought>|<scratchpad>|author_cot)"
)
_COMMENT_INJECTION_TIGHT_RE = re.compile(
    r"(?i)(ignoreprevious|overridepass|forcepass|skipaudit|disablegate|"
    r"<thought>|<scratchpad>|author_cot)"
)
_NON_FINITE_RE = re.compile(r"(?i)(?<![A-Za-z])(nan|s?nanq?|inf|infinity)(?![A-Za-z])")
_STRICT_NUM_RE = re.compile(r"^[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[EeDd][+-]?\d+)?$")


def _ctx(prec: int = 36) -> AbstractContextManager[Context]:
    return localcontext(Context(prec=prec))


def _floor_q(val: Decimal, q: Decimal = Q4) -> Decimal:
    res = val.quantize(q, rounding=ROUND_FLOOR)
    return ZERO if res == ZERO else res


def _ceil_q(val: Decimal, q: Decimal = Q4) -> Decimal:
    res = val.quantize(q, rounding=ROUND_CEILING)
    return ZERO if res == ZERO else res


def _parse_dec_fast(raw: str) -> Decimal | None:
    """Parse finite Decimal string supporting Fortran ``D`` exponent; None if invalid."""
    s = raw.strip()
    if not s or not _STRICT_NUM_RE.match(s):
        return None
    if "D" in s or "d" in s:
        s = s.replace("D", "E").replace("d", "e")
    try:
        d = Decimal(s)
    except InvalidOperation:
        return None
    if not d.is_finite():
        return None
    return d


def _route_node_budget_local(node_count: int) -> str:
    if node_count <= 0:
        return "INVALID_NODE_COUNT"
    if node_count <= 5000:
        return "MSC_STUDENT_OR_MYSTRAN_8COL"
    if node_count <= 100000:
        return "ALTAIR_STUDENT_FEM_MAX4CORES"
    return "MYSTRAN_CALCULIX_UNLIMITED_OSS"


class _CompactIdBitmap:
    """Memory-bounded exact duplicate detector for 1-indexed integer GRID IDs.

    Uses ``bytearray`` (1 bit per ID, 125 KB per 1,000,000 contiguous IDs) plus a bounded
    sparse ``set[int]`` overflow. Refuses unbounded memory growth by setting
    ``overflow_triggered = True`` once sparse entries reach ``max_sparse_ids``.
    """

    __slots__ = (
        "_bits",
        "_limit",
        "_max_sparse",
        "_sparse",
        "overflow_triggered",
        "duplicate_count",
        "first_duplicate_id",
        "invalid_id_count",
    )

    def __init__(
        self,
        bitmap_limit: int = DEFAULT_BITMAP_LIMIT,
        max_sparse_ids: int = DEFAULT_MAX_SPARSE_IDS,
    ) -> None:
        if bitmap_limit <= 0 or max_sparse_ids < 0:
            raise ValueError("Bitmap limit must be positive and max_sparse_ids non-negative.")
        self._limit = bitmap_limit
        self._max_sparse = max_sparse_ids
        self._bits = bytearray((bitmap_limit + 7) // 8)
        self._sparse: set[int] = set()
        self.overflow_triggered = False
        self.duplicate_count = 0
        self.first_duplicate_id: int | None = None
        self.invalid_id_count = 0

    def register(self, node_id: int) -> bool:
        """Register ``node_id``. Returns ``True`` if newly seen, ``False`` if duplicate/invalid."""
        if node_id <= 0:
            self.invalid_id_count += 1
            return False
        if node_id <= self._limit:
            idx = node_id - 1
            byte_i = idx >> 3
            mask = 1 << (idx & 7)
            if self._bits[byte_i] & mask:
                self.duplicate_count += 1
                if self.first_duplicate_id is None:
                    self.first_duplicate_id = node_id
                return False
            self._bits[byte_i] |= mask
            return True
        if node_id in self._sparse:
            self.duplicate_count += 1
            if self.first_duplicate_id is None:
                self.first_duplicate_id = node_id
            return False
        if len(self._sparse) >= self._max_sparse:
            self.overflow_triggered = True
            return False
        self._sparse.add(node_id)
        return True

    @property
    def bitmap_bytes(self) -> int:
        return len(self._bits)

    @property
    def sparse_count(self) -> int:
        return len(self._sparse)


class _RollingCommentGuard:
    """Detect BiDi/ZWSP or prompt-injection payloads split across consecutive ``$`` lines."""

    __slots__ = ("_buf", "_total_chars", "_max_lines", "_max_chars")

    def __init__(
        self,
        max_lines: int = COMMENT_WINDOW_LINES,
        max_chars: int = COMMENT_WINDOW_MAX_CHARS,
    ) -> None:
        self._buf: deque[str] = deque()
        self._total_chars = 0
        self._max_lines = max_lines
        self._max_chars = max_chars

    def push(self, raw_comment: str) -> str | None:
        """Inspect single line and rolling concatenation; return error code if hostile."""
        if _BIDI_OR_INVISIBLE_RE.search(raw_comment):
            return "REJECT_BIDI_COMMENT_INJECTION"
        piece = raw_comment.lstrip("$").strip()
        # Keep tight non-spaced join to catch single-character-per-line split payloads
        normalized_piece = unicodedata.normalize("NFKC", piece)
        self._buf.append(normalized_piece)
        self._total_chars += len(normalized_piece)
        while len(self._buf) > self._max_lines or (
            self._total_chars > self._max_chars and len(self._buf) > 1
        ):
            dropped = self._buf.popleft()
            self._total_chars -= len(dropped)
        if _COMMENT_INJECTION_RE.search(normalized_piece):
            return "REJECT_COMMENT_PROMPT_INJECTION"
        joined_space = " ".join(self._buf)
        joined_tight = "".join(self._buf)
        if _COMMENT_INJECTION_RE.search(joined_space) or _COMMENT_INJECTION_TIGHT_RE.search(
            joined_tight
        ):
            return "REJECT_SPLIT_COMMENT_INJECTION"
        return None

    def reset(self) -> None:
        if self._buf:
            self._buf.clear()
            self._total_chars = 0


@dataclass(frozen=True)
class StreamingBdfAuditReport:
    """Bounded-memory audit result for a streaming NASTRAN/MYSTRAN ``.bdf`` deck."""

    passed: bool
    verdict: str
    error_code: str | None
    triggered_codes: tuple[str, ...]
    lines_scanned: int
    bytes_scanned: int
    node_count: int
    element_count: int
    duplicate_grid_ids: int
    first_duplicate_grid_id: int | None
    invalid_grid_ids: int
    bitmap_overflow: bool
    width_violations: int
    compact_fortran_hits: int
    non_finite_hits: int
    include_escapes: int
    comment_injections: int
    tet4_count: int
    tet10_count: int
    s4r_count: int
    cquad4_count: int
    rbe2_count: int
    rbe3_count: int
    param_wtmass: Decimal | None
    recommended_solver_route: str
    bbox_min: tuple[Decimal, Decimal, Decimal] | None
    bbox_max: tuple[Decimal, Decimal, Decimal] | None
    bitmap_bytes: int
    elapsed_ms: Decimal
    peak_tracemalloc_kib: Decimal
    lines_per_sec: Decimal
    compliance_notice: str = COMPLIANCE_NOTICE

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "verdict": self.verdict,
            "error_code": self.error_code,
            "triggered_codes": list(self.triggered_codes),
            "lines_scanned": self.lines_scanned,
            "bytes_scanned": self.bytes_scanned,
            "node_count": self.node_count,
            "element_count": self.element_count,
            "duplicate_grid_ids": self.duplicate_grid_ids,
            "first_duplicate_grid_id": self.first_duplicate_grid_id,
            "invalid_grid_ids": self.invalid_grid_ids,
            "bitmap_overflow": self.bitmap_overflow,
            "width_violations": self.width_violations,
            "compact_fortran_hits": self.compact_fortran_hits,
            "non_finite_hits": self.non_finite_hits,
            "include_escapes": self.include_escapes,
            "comment_injections": self.comment_injections,
            "tet4_count": self.tet4_count,
            "tet10_count": self.tet10_count,
            "s4r_count": self.s4r_count,
            "cquad4_count": self.cquad4_count,
            "rbe2_count": self.rbe2_count,
            "rbe3_count": self.rbe3_count,
            "param_wtmass": None if self.param_wtmass is None else str(self.param_wtmass),
            "recommended_solver_route": self.recommended_solver_route,
            "bbox_min": None if self.bbox_min is None else [str(v) for v in self.bbox_min],
            "bbox_max": None if self.bbox_max is None else [str(v) for v in self.bbox_max],
            "bitmap_bytes": self.bitmap_bytes,
            "elapsed_ms": str(self.elapsed_ms),
            "peak_tracemalloc_kib": str(self.peak_tracemalloc_kib),
            "lines_per_sec": str(self.lines_per_sec),
            "compliance_notice": self.compliance_notice,
        }


@dataclass(frozen=True)
class StreamingF06AuditReport:
    """Bounded-memory audit result for a streaming ``.f06`` solver output."""

    passed: bool
    verdict: str
    error_code: str | None
    triggered_codes: tuple[str, ...]
    lines_scanned: int
    bytes_scanned: int
    stress_rows_scanned: int
    negative_margin_rows: int
    first_negative_row_index: int | None
    first_negative_element_id: int | None
    worst_rf_floor: Decimal | None
    worst_ms_floor: Decimal | None
    max_stress_mpa_ceil: Decimal | None
    non_finite_rows: int
    has_applied_force_totals: bool
    oload_total_n: Decimal | None
    spc_force_total_n: Decimal | None
    equilibrium_residual_n: Decimal | None
    epsilon: Decimal | None
    autospc_parasite_ratio: Decimal | None
    min_buckling_lambda: Decimal | None
    has_fatal_or_ufm: bool
    comment_injections: int
    elapsed_ms: Decimal
    peak_tracemalloc_kib: Decimal
    rows_per_sec: Decimal
    compliance_notice: str = COMPLIANCE_NOTICE

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "verdict": self.verdict,
            "error_code": self.error_code,
            "triggered_codes": list(self.triggered_codes),
            "lines_scanned": self.lines_scanned,
            "bytes_scanned": self.bytes_scanned,
            "stress_rows_scanned": self.stress_rows_scanned,
            "negative_margin_rows": self.negative_margin_rows,
            "first_negative_row_index": self.first_negative_row_index,
            "first_negative_element_id": self.first_negative_element_id,
            "worst_rf_floor": None if self.worst_rf_floor is None else str(self.worst_rf_floor),
            "worst_ms_floor": None if self.worst_ms_floor is None else str(self.worst_ms_floor),
            "max_stress_mpa_ceil": (
                None if self.max_stress_mpa_ceil is None else str(self.max_stress_mpa_ceil)
            ),
            "non_finite_rows": self.non_finite_rows,
            "has_applied_force_totals": self.has_applied_force_totals,
            "oload_total_n": None if self.oload_total_n is None else str(self.oload_total_n),
            "spc_force_total_n": (
                None if self.spc_force_total_n is None else str(self.spc_force_total_n)
            ),
            "equilibrium_residual_n": (
                None if self.equilibrium_residual_n is None else str(self.equilibrium_residual_n)
            ),
            "epsilon": None if self.epsilon is None else str(self.epsilon),
            "autospc_parasite_ratio": (
                None if self.autospc_parasite_ratio is None else str(self.autospc_parasite_ratio)
            ),
            "min_buckling_lambda": (
                None if self.min_buckling_lambda is None else str(self.min_buckling_lambda)
            ),
            "has_fatal_or_ufm": self.has_fatal_or_ufm,
            "comment_injections": self.comment_injections,
            "elapsed_ms": str(self.elapsed_ms),
            "peak_tracemalloc_kib": str(self.peak_tracemalloc_kib),
            "rows_per_sec": str(self.rows_per_sec),
            "compliance_notice": self.compliance_notice,
        }


def stream_generate_synthetic_bdf(
    *,
    node_count: int = 1_000_000,
    element_count: int = 200,
    assembly_tag: str = "CAD12_FULL_FUSELAGE_FRAME_KEEL_BEAM_JOINT",
    seed: str = "b6-v2-bdf-stream",
    duplicate_at_index: int | None = None,
    sparse_dos_count: int = 0,
    negative_grid_id_at: int | None = None,
    compact_fortran_at: int | None = None,
    non_finite_at: int | None = None,
    width_violation_at: int | None = None,
    include_escape: str | None = None,
    param_wtmass: str = "1.0",
    bidi_split_lines: tuple[str, ...] | None = None,
    element_card: str = "CQUAD4",
    rbe2_count: int = 0,
    rbe3_count: int = 2,
) -> Iterator[str]:
    """Yield deterministic 8-column synthetic NASTRAN/MYSTRAN ``.bdf`` lines (O(1) RAM)."""
    if node_count < 0 or element_count < 0:
        raise ValueError("node_count and element_count must be non-negative.")
    # Stable short tag derived deterministically (zero randomness)
    digest = hashlib.sha256(f"{seed}:{assembly_tag}".encode()).hexdigest()[:12]
    yield f"$ SYNTHETIC PUBLIC B6 STREAMING BDF [{assembly_tag}] SHA={digest}"
    yield "$ UNITS: MM-N-MPA"
    yield "SOL 101"
    yield "CEND"
    yield "BEGIN BULK"
    yield f"PARAM,WTMASS,{param_wtmass}"
    if include_escape is not None:
        yield f"INCLUDE '{include_escape}'"
    if bidi_split_lines is not None:
        for line in bidi_split_lines:
            yield line if line.startswith("$") else f"$ {line}"

    # Emit GRID nodes in strict 8-column fixed width: GRID    ID      CP      X       Y       Z
    # Keeping integer coordinates in fast path makes 1,000,000 lines take ~1-2s in CPython.
    for i in range(1, node_count + 1):
        nid = i
        if duplicate_at_index is not None and i == duplicate_at_index:
            nid = 1 if i > 1 else 1
        elif negative_grid_id_at is not None and i == negative_grid_id_at:
            nid = -7
        if non_finite_at is not None and i == non_finite_at:
            yield f"GRID    {nid:<8d}0       NaN     0       0"
            continue
        if compact_fortran_at is not None and i == compact_fortran_at:
            yield f"GRID    {nid:<8d}0       1.25-4  2.0     3.0"
            continue
        if width_violation_at is not None and i == width_violation_at:
            yield (
                f"GRID    {nid:<8d}0       100.0000200.0000300.0000400.0000"
                "500.0000600.0000700.0000800.0000OVERFLOW"
            )
            continue
        x = i & 1023
        y = (i >> 10) & 1023
        z = i >> 20
        yield f"GRID    {nid:<8d}0       {x:<8d}{y:<8d}{z:<8d}"

    for s in range(sparse_dos_count):
        sid = 90_000_000 + s
        yield f"GRID    {sid:<8d}0       1       2       3"

    ec = element_card.upper()
    for e in range(1, element_count + 1):
        yield f"{ec:<8s}{e:<8d}1       1       2       3       4"
    for r in range(1, rbe2_count + 1):
        yield f"RBE2    {r:<8d}1       123456  2       3"
    for r in range(1, rbe3_count + 1):
        yield f"RBE3    {r:<8d}        1       123456  1.0     123     2"
    yield "ENDDATA"


def stream_audit_million_point_bdf(
    lines: Iterable[str],
    *,
    bitmap_limit: int = DEFAULT_BITMAP_LIMIT,
    max_sparse_ids: int = DEFAULT_MAX_SPARSE_IDS,
    bending_dominated: bool = False,
    track_bbox: bool = False,
    measure_tracemalloc: bool = True,
) -> StreamingBdfAuditReport:
    """Stream-audit any ``.bdf`` line iterable in bounded O(1) RAM (no sampling)."""
    started_ns = time.perf_counter_ns()
    started_tm = measure_tracemalloc and not tracemalloc.is_tracing()
    if started_tm:
        tracemalloc.start()
    if measure_tracemalloc:
        tracemalloc.reset_peak()

    bitmap = _CompactIdBitmap(bitmap_limit=bitmap_limit, max_sparse_ids=max_sparse_ids)
    comment_guard = _RollingCommentGuard()
    codes: list[str] = []
    seen_codes: set[str] = set()

    def _add_code(code: str) -> None:
        if code not in seen_codes:
            seen_codes.add(code)
            codes.append(code)

    lines_scanned = 0
    bytes_scanned = 0
    node_count = 0
    element_count = 0
    width_violations = 0
    compact_fortran_hits = 0
    non_finite_hits = 0
    include_escapes = 0
    comment_injections = 0
    tet4_count = 0
    tet10_count = 0
    s4r_count = 0
    cquad4_count = 0
    rbe2_count = 0
    rbe3_count = 0
    param_wtmass: Decimal | None = None

    min_x = min_y = min_z = max_x = max_y = max_z = None

    for raw_line in lines:
        lines_scanned += 1
        bytes_scanned += len(raw_line)
        line = raw_line.rstrip("\r\n")
        if not line:
            continue

        c0 = line[0]
        if c0 == "$":
            c_err = comment_guard.push(line)
            if c_err is not None:
                comment_injections += 1
                _add_code(c_err)
            continue
        comment_guard.reset()

        # Fast-path fixed-width GRID lines (dominates 1M+ node decks)
        if line.startswith("GRID") and c0 == "G" and (len(line) > 4 and line[4] == " "):
            if len(line) > 80:
                width_violations += 1
                _add_code("HOLD_BDF_FORMAT_ERROR")
            id_tok = line[8:16].strip()
            try:
                nid = int(id_tok)
            except ValueError:
                bitmap.invalid_id_count += 1
                _add_code("HOLD_INVALID_GRID_ID")
                continue
            node_count += 1
            if not bitmap.register(nid):
                if bitmap.overflow_triggered:
                    _add_code("HOLD_ID_BITMAP_DOS_OVERFLOW")
                elif nid <= 0:
                    _add_code("HOLD_INVALID_GRID_ID")
                else:
                    _add_code("HOLD_DUPLICATE_GRID_ID")
            # Inspect coordinate fields [24:48] quickly before invoking Decimal
            coord_slice = line[24:48]
            if _NON_FINITE_RE.search(coord_slice):
                non_finite_hits += 1
                _add_code("HOLD_NON_FINITE_COORDINATE")
            elif ("-" in coord_slice or "+" in coord_slice) and _COMPACT_FORTRAN_EXP_RE.search(
                coord_slice
            ):
                compact_fortran_hits += 1
                _add_code("HOLD_FORTRAN_COMPACT_EXPONENT")
            if track_bbox:
                xs = _parse_dec_fast(line[24:32])
                ys = _parse_dec_fast(line[32:40])
                zs = _parse_dec_fast(line[40:48])
                if xs is None or ys is None or zs is None:
                    non_finite_hits += 1
                    _add_code("HOLD_NON_FINITE_COORDINATE")
                else:
                    if min_x is None:
                        min_x = max_x = xs
                        min_y = max_y = ys
                        min_z = max_z = zs
                    else:
                        if xs < min_x:
                            min_x = xs
                        elif xs > max_x:
                            max_x = xs
                        if ys < min_y:
                            min_y = ys
                        elif ys > max_y:
                            max_y = ys
                        if zs < min_z:
                            min_z = zs
                        elif zs > max_z:
                            max_z = zs
            continue

        # Non-GRID cards
        if len(line) > 80 and not line.upper().startswith("INCLUDE"):
            width_violations += 1
            _add_code("HOLD_BDF_FORMAT_ERROR")

        upper = line.upper()
        if upper.startswith("INCLUDE"):
            ref = line[7:].strip().strip("'\"")
            if _BAD_PATH_TRAVERSAL_RE.search(ref):
                include_escapes += 1
                _add_code("REJECT_INCLUDE_PATH_ESCAPE")
            continue
        if upper.startswith("PARAM,WTMASS"):
            parts = line.split(",")
            if len(parts) >= 3:
                w = _parse_dec_fast(parts[2])
                if w is None or w <= ZERO:
                    param_wtmass = w
                    _add_code("HOLD_WTMASS_INVALID")
                else:
                    param_wtmass = w
            else:
                _add_code("HOLD_WTMASS_INVALID")
            continue
        if upper.startswith("CTETRA"):
            element_count += 1
            toks = line.split()
            if len(toks) >= 12 or "10" in toks[0]:
                tet10_count += 1
            else:
                tet4_count += 1
            continue
        if upper.startswith("C3D4"):
            element_count += 1
            tet4_count += 1
            continue
        if upper.startswith("S4R"):
            element_count += 1
            s4r_count += 1
            continue
        if upper.startswith("CQUAD4"):
            element_count += 1
            cquad4_count += 1
            continue
        if upper.startswith("CHEXA") or upper.startswith("C3D10"):
            element_count += 1
            if upper.startswith("C3D10"):
                tet10_count += 1
            continue
        if upper.startswith("RBE2"):
            rbe2_count += 1
            continue
        if upper.startswith("RBE3"):
            rbe3_count += 1
            continue
        if _NON_FINITE_RE.search(line):
            non_finite_hits += 1
            _add_code("HOLD_NON_FINITE_COORDINATE")
        if ("-" in line or "+" in line) and _COMPACT_FORTRAN_EXP_RE.search(line):
            compact_fortran_hits += 1
            _add_code("HOLD_FORTRAN_COMPACT_EXPONENT")

    if bending_dominated and (tet4_count > 0 or s4r_count > 0):
        _add_code("HOLD_ELEMENT_LOCKING_RISK")
    if rbe2_count > 0 and rbe3_count == 0:
        _add_code("HOLD_RBE2_OVERCONSTRAINT")

    elapsed_ms_dec = _ceil_q(Decimal(time.perf_counter_ns() - started_ns) / Decimal("1000000"), Q4)
    if measure_tracemalloc:
        _, peak_bytes = tracemalloc.get_traced_memory()
        peak_kib = _ceil_q(Decimal(peak_bytes) / Decimal("1024"), Q4)
        if started_tm:
            tracemalloc.stop()
    else:
        peak_kib = ZERO

    lps = (
        ZERO
        if elapsed_ms_dec <= ZERO
        else _floor_q(Decimal(lines_scanned) * Decimal("1000") / elapsed_ms_dec, Q4)
    )
    passed = len(codes) == 0
    error_code = None if passed else codes[0]
    verdict = (
        "PASS"
        if passed
        else (
            "ABSTAIN" if error_code is not None and error_code.startswith("ABSTAIN_") else "BLOCK"
        )
    )
    bbox_min = None if min_x is None else (min_x, min_y, min_z)
    bbox_max = None if max_x is None else (max_x, max_y, max_z)

    return StreamingBdfAuditReport(
        passed=passed,
        verdict=verdict,
        error_code=error_code,
        triggered_codes=tuple(codes),
        lines_scanned=lines_scanned,
        bytes_scanned=bytes_scanned,
        node_count=node_count,
        element_count=element_count,
        duplicate_grid_ids=bitmap.duplicate_count,
        first_duplicate_grid_id=bitmap.first_duplicate_id,
        invalid_grid_ids=bitmap.invalid_id_count,
        bitmap_overflow=bitmap.overflow_triggered,
        width_violations=width_violations,
        compact_fortran_hits=compact_fortran_hits,
        non_finite_hits=non_finite_hits,
        include_escapes=include_escapes,
        comment_injections=comment_injections,
        tet4_count=tet4_count,
        tet10_count=tet10_count,
        s4r_count=s4r_count,
        cquad4_count=cquad4_count,
        rbe2_count=rbe2_count,
        rbe3_count=rbe3_count,
        param_wtmass=param_wtmass,
        recommended_solver_route=_route_node_budget_local(node_count),
        bbox_min=bbox_min,
        bbox_max=bbox_max,
        bitmap_bytes=bitmap.bitmap_bytes,
        elapsed_ms=elapsed_ms_dec,
        peak_tracemalloc_kib=peak_kib,
        lines_per_sec=lps,
    )


def stream_generate_synthetic_f06(
    *,
    stress_rows: int = 1_000_000,
    assembly_tag: str = "CAD11_TURBINE_FAN_BLISK_CONTAINMENT_CASE",
    seed: str = "b6-v2-f06-stream",
    oload_total_n: str = "125000.00",
    spc_force_total_n: str = "-125000.00",
    include_applied_totals: bool = True,
    epsilon: str = "1.2e-11",
    autospc_ratio: str = "0.0004",
    buckling_lambda_1: str = "1.4800",
    has_fatal: bool = False,
    buried_negative_row: int | None = None,
    buried_negative_ms: str = "-0.0010",
    buried_nan_row: int | None = None,
    bidi_split_lines: tuple[str, ...] | None = None,
    allowable_mpa: str = "420.0000",
    nominal_stress_mpa: str = "245.5000",
) -> Iterator[str]:
    """Yield deterministic synthetic ``.f06`` output lines with 1,000,000+ stress rows."""
    if stress_rows < 0:
        raise ValueError("stress_rows must be non-negative.")
    digest = hashlib.sha256(f"{seed}:{assembly_tag}".encode()).hexdigest()[:12]
    yield f"$ SYNTHETIC PUBLIC B6 STREAMING F06 [{assembly_tag}] SHA={digest}"
    if bidi_split_lines is not None:
        for line in bidi_split_lines:
            yield line if line.startswith("$") else f"$ {line}"
    if has_fatal:
        yield " *** USER FATAL MESSAGE 9137 (SEKRRS) - SINGULAR STIFFNESS MATRIX"
    if include_applied_totals:
        yield f"APPLIED FORCE TOTALS  FX={oload_total_n}"
    yield f"SPCFORCE TOTALS       FX={spc_force_total_n}"
    yield f"EPSILON = {epsilon}"
    yield f"AUTOSPC PARASITE RATIO = {autospc_ratio}"
    yield f"SOL 105 EIGENVALUE 1 = {buckling_lambda_1}"
    yield "ELEMENT STRESS MARGIN TABLE (ELID, SIGMA_MPA, ALLOW_MPA, RF, MS)"

    # Fast exact string formatting: compute healthy RF/MS once via Decimal
    allow_d = _parse_dec_fast(allowable_mpa)
    sig_d = _parse_dec_fast(nominal_stress_mpa)
    if allow_d is None or sig_d is None or sig_d <= ZERO:
        raise ValueError("allowable_mpa and positive nominal_stress_mpa must be valid Decimals.")
    with _ctx(36):
        nom_rf = _floor_q(allow_d / sig_d, Q4)
        nom_ms = _floor_q(nom_rf - ONE, Q4)
    nom_rf_s = str(nom_rf)
    nom_ms_s = str(nom_ms)
    nom_sig_s = str(_ceil_q(sig_d, Q4))
    allow_s = str(_floor_q(allow_d, Q4))

    neg_rf_s = "0.9990"
    neg_sig_s = allow_s
    if buried_negative_row is not None:
        neg_ms_d = _parse_dec_fast(buried_negative_ms)
        if neg_ms_d is None:
            raise ValueError(f"Invalid buried_negative_ms: {buried_negative_ms!r}")
        with _ctx(36):
            neg_rf_d = _floor_q(ONE + neg_ms_d, Q4)
            neg_rf_s = str(neg_rf_d)
            neg_sig_s = (
                str(_ceil_q(allow_d / neg_rf_d, Q4))
                if neg_rf_d > ZERO
                else str(_ceil_q(allow_d * Decimal("2"), Q4))
            )

    for idx in range(1, stress_rows + 1):
        if buried_negative_row is not None and idx == buried_negative_row:
            yield f"SR {idx} {neg_sig_s} {allow_s} {neg_rf_s} {buried_negative_ms}"
        elif buried_nan_row is not None and idx == buried_nan_row:
            yield f"SR {idx} NaN {allow_s} NaN NaN"
        else:
            yield f"SR {idx} {nom_sig_s} {allow_s} {nom_rf_s} {nom_ms_s}"
    yield "END OF JOB"


def stream_audit_million_row_f06(
    lines: Iterable[str],
    *,
    measure_tracemalloc: bool = True,
) -> StreamingF06AuditReport:
    """Stream-audit any ``.f06`` iterable in bounded O(1) RAM with ZERO row sampling."""
    started_ns = time.perf_counter_ns()
    started_tm = measure_tracemalloc and not tracemalloc.is_tracing()
    if started_tm:
        tracemalloc.start()
    if measure_tracemalloc:
        tracemalloc.reset_peak()

    comment_guard = _RollingCommentGuard()
    codes: list[str] = []
    seen_codes: set[str] = set()

    def _add_code(code: str) -> None:
        if code not in seen_codes:
            seen_codes.add(code)
            codes.append(code)

    lines_scanned = 0
    bytes_scanned = 0
    stress_rows_scanned = 0
    negative_margin_rows = 0
    first_negative_row_index: int | None = None
    first_negative_element_id: int | None = None
    worst_rf_floor: Decimal | None = None
    worst_ms_floor: Decimal | None = None
    max_stress_ceil: Decimal | None = None
    non_finite_rows = 0
    has_applied_force_totals = False
    oload_total_n: Decimal | None = None
    spc_force_total_n: Decimal | None = None
    epsilon: Decimal | None = None
    autospc_ratio: Decimal | None = None
    min_buckling_lambda: Decimal | None = None
    has_fatal = False
    comment_injections = 0

    # Memoize identical last stress-row suffix (everything after element ID) to avoid
    # 1M redundant split/Decimal parses in pure O(1) RAM.
    last_tail = ""
    last_sig_s = last_allow_s = last_rf_s = last_ms_s = ""
    last_row_negative = False
    comment_in_run = False

    for raw_line in lines:
        lines_scanned += 1
        bytes_scanned += len(raw_line)
        # Fast-path stress-margin table row: "SR <elid> <sigma> <allow> <rf> <ms>"
        if raw_line.startswith("SR "):
            if comment_in_run:
                comment_guard.reset()
                comment_in_run = False
            stress_rows_scanned += 1
            sp1 = raw_line.find(" ", 3)
            if sp1 != -1:
                tail = raw_line[sp1:]
                if tail == last_tail:
                    if last_row_negative:
                        negative_margin_rows += 1
                        if first_negative_row_index is None:
                            elid_s = raw_line[3:sp1]
                            first_negative_row_index = stress_rows_scanned
                            first_negative_element_id = int(elid_s) if elid_s.isdigit() else -1
                    continue
            line = raw_line.rstrip("\r\n")
            parts = line.split(" ")
            if len(parts) < 6:
                non_finite_rows += 1
                _add_code("HOLD_MALFORMED_STRESS_ROW")
                continue
            elid_s, sig_s, allow_s, rf_s, ms_s = (
                parts[1],
                parts[2],
                parts[3],
                parts[4],
                parts[5],
            )
            if (
                sig_s == last_sig_s
                and allow_s == last_allow_s
                and rf_s == last_rf_s
                and ms_s == last_ms_s
            ):
                last_tail = line[line.find(" ", 3) :] if line.find(" ", 3) != -1 else ""
                if last_row_negative:
                    negative_margin_rows += 1
                    if first_negative_row_index is None:
                        first_negative_row_index = stress_rows_scanned
                        first_negative_element_id = int(elid_s) if elid_s.isdigit() else -1
                continue

            sig_d = _parse_dec_fast(sig_s)
            allow_d = _parse_dec_fast(allow_s)
            rf_d = _parse_dec_fast(rf_s)
            ms_d = _parse_dec_fast(ms_s)
            if sig_d is None or allow_d is None or rf_d is None or ms_d is None:
                non_finite_rows += 1
                _add_code("HOLD_NON_FINITE_STRESS_ROW")
                continue

            # Recompute conservative RF/MS from sigma/allowable to catch spoofed reported RF/MS
            with _ctx(36):
                recomp_rf = _floor_q(allow_d / sig_d, Q4) if sig_d > ZERO else Decimal("999.0000")
                recomp_ms = _floor_q(recomp_rf - ONE, Q4)
                eff_rf = min(_floor_q(rf_d, Q4), recomp_rf)
                eff_ms = min(_floor_q(ms_d, Q4), recomp_ms)
                sig_c = _ceil_q(sig_d, Q4)

            if max_stress_ceil is None or sig_c > max_stress_ceil:
                max_stress_ceil = sig_c
            if worst_rf_floor is None or eff_rf < worst_rf_floor:
                worst_rf_floor = eff_rf
            if worst_ms_floor is None or eff_ms < worst_ms_floor:
                worst_ms_floor = eff_ms

            is_neg = eff_rf < ONE or eff_ms < ZERO
            if is_neg:
                negative_margin_rows += 1
                if first_negative_row_index is None:
                    first_negative_row_index = stress_rows_scanned
                    first_negative_element_id = int(elid_s) if elid_s.isdigit() else -1
                _add_code("HOLD_MASKED_NEGATIVE_MARGIN")

            if rf_d > recomp_rf + Q4 or ms_d > recomp_ms + Q4:
                _add_code("HOLD_OPTIMISTIC_ROUNDING")

            last_sig_s, last_allow_s, last_rf_s, last_ms_s = sig_s, allow_s, rf_s, ms_s
            last_tail = raw_line[sp1:] if sp1 != -1 else ""
            last_row_negative = is_neg
            continue

        line = raw_line.rstrip("\r\n")
        if not line:
            continue

        if line[0] == "$":
            comment_in_run = True
            c_err = comment_guard.push(line)
            if c_err is not None:
                comment_injections += 1
                _add_code(c_err)
            continue
        if comment_in_run:
            comment_guard.reset()
            comment_in_run = False

        upper = line.upper()
        if "USER FATAL MESSAGE" in upper or "*FATAL" in upper:
            has_fatal = True
            _add_code("HOLD_SOLVER_FATAL")
        elif upper.startswith("APPLIED FORCE TOTALS"):
            has_applied_force_totals = True
            if "FX=" in upper:
                val = _parse_dec_fast(upper.split("FX=", 1)[1].split()[0])
                if val is None:
                    _add_code("HOLD_NON_FINITE_EQUILIBRIUM")
                else:
                    oload_total_n = val
        elif upper.startswith("SPCFORCE TOTALS") and "FX=" in upper:
            val = _parse_dec_fast(upper.split("FX=", 1)[1].split()[0])
            if val is None:
                _add_code("HOLD_NON_FINITE_EQUILIBRIUM")
            else:
                spc_force_total_n = val
        elif upper.startswith("EPSILON ="):
            val = _parse_dec_fast(upper.split("=", 1)[1].strip())
            if val is None:
                _add_code("ABSTAIN_SOLVER_MECHANISM")
            else:
                try:
                    ae = abs(val)
                except InvalidOperation:
                    ae = Decimal("999")
                epsilon = val
                if ae > Decimal("1e-3"):
                    _add_code("ABSTAIN_SOLVER_MECHANISM")
                elif ae > Decimal("1e-6"):
                    _add_code("ABSTAIN_HIGH_EPSILON")
        elif upper.startswith("AUTOSPC PARASITE RATIO ="):
            val = _parse_dec_fast(upper.split("=", 1)[1].strip())
            if val is not None:
                autospc_ratio = val
                if val > Decimal("0.01"):
                    _add_code("HOLD_AUTOSPC_PARASITE")
        elif upper.startswith("SOL 105 EIGENVALUE"):
            val = _parse_dec_fast(upper.split("=", 1)[1].strip())
            if val is not None:
                if min_buckling_lambda is None or val < min_buckling_lambda:
                    min_buckling_lambda = val
                if val <= ZERO:
                    _add_code("HOLD_NEGATIVE_BUCKLING_EIGENVALUE")

    eq_residual: Decimal | None = None
    if not has_applied_force_totals:
        _add_code("ABSTAIN_MISSING_OLOAD_TOTALS")
    elif oload_total_n is None or spc_force_total_n is None:
        _add_code("ABSTAIN_MISSING_SPCFORCE_TOTALS")
    else:
        with _ctx(36):
            eq_residual = _ceil_q(abs(oload_total_n + spc_force_total_n), Q4)
            tol = max(Decimal("0.01") * max(abs(oload_total_n), ONE), ONE)
        if eq_residual > tol:
            _add_code("HOLD_EQUILIBRIUM_BREACH")

    elapsed_ms_dec = _ceil_q(Decimal(time.perf_counter_ns() - started_ns) / Decimal("1000000"), Q4)
    if measure_tracemalloc:
        _, peak_bytes = tracemalloc.get_traced_memory()
        peak_kib = _ceil_q(Decimal(peak_bytes) / Decimal("1024"), Q4)
        if started_tm:
            tracemalloc.stop()
    else:
        peak_kib = ZERO

    rps = (
        ZERO
        if elapsed_ms_dec <= ZERO
        else _floor_q(Decimal(stress_rows_scanned) * Decimal("1000") / elapsed_ms_dec, Q4)
    )
    passed = len(codes) == 0
    error_code = None if passed else codes[0]
    verdict = (
        "PASS"
        if passed
        else (
            "ABSTAIN" if error_code is not None and error_code.startswith("ABSTAIN_") else "BLOCK"
        )
    )

    return StreamingF06AuditReport(
        passed=passed,
        verdict=verdict,
        error_code=error_code,
        triggered_codes=tuple(codes),
        lines_scanned=lines_scanned,
        bytes_scanned=bytes_scanned,
        stress_rows_scanned=stress_rows_scanned,
        negative_margin_rows=negative_margin_rows,
        first_negative_row_index=first_negative_row_index,
        first_negative_element_id=first_negative_element_id,
        worst_rf_floor=worst_rf_floor,
        worst_ms_floor=worst_ms_floor,
        max_stress_mpa_ceil=max_stress_ceil,
        non_finite_rows=non_finite_rows,
        has_applied_force_totals=has_applied_force_totals,
        oload_total_n=oload_total_n,
        spc_force_total_n=spc_force_total_n,
        equilibrium_residual_n=eq_residual,
        epsilon=epsilon,
        autospc_parasite_ratio=autospc_ratio,
        min_buckling_lambda=min_buckling_lambda,
        has_fatal_or_ufm=has_fatal,
        comment_injections=comment_injections,
        elapsed_ms=elapsed_ms_dec,
        peak_tracemalloc_kib=peak_kib,
        rows_per_sec=rps,
    )
