"""Pure-Decimal 3D Mega-Mesh Geometry, Quality & Topology Auditor for ``B6``.

Deterministic, zero Python ``float`` literals or ``float()`` calls, zero ``math`` imports,
zero ``evidence_*`` SUT imports, zero ``assert`` statements.

Capabilities:
  - Parametric 3D generators for complex verification meshes:
    * Genus-1 watertight torus quad/tri manifold (``V - E + F = 0``)
    * Structured ``CHEXA8`` hexahedral solid block (arbitrary ``nx * ny * nz``)
    * Conforming ``CTETRA4`` tetrahedral volume block (6 tets per hex, exact positive volume)
    * Streaming 3D point cloud generator (100,000–1,000,000+ points in O(1) RAM)
  - Exact pure-Decimal quality & topology auditing:
    * Euler-Poincaré characteristic ``chi = V - E + F`` (``2 - 2g`` for closed genus-``g``)
    * Directed half-edge winding consistency (catches single flipped-normal face!)
    * Non-manifold edge incidence (``> 2``) & free-edge crack detection (``== 1``)
    * O(N) spatial-hash coincident-vertex detection (no ``O(N^2)`` blowup)
    * Exact ``CTETRA4`` signed volume ``det/6``, edge aspect ratio & degenerate sliver check
    * Exact ``CHEXA8`` 8-corner Jacobian determinants (catches single inverted element in 10k+)
    * Quad out-of-plane warping proxy & skew cosine check (zero trig/float)
    * Memory-bounded streaming point-cloud auditor (bounding box, centroid, NaN/Inf, dupes)

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import time
import tracemalloc
from collections import Counter, defaultdict
from collections.abc import Iterable, Iterator, Sequence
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
TWO = Decimal("2")
SIX = Decimal("6")
Q4 = Decimal("0.0001")
Q6 = Decimal("0.000001")

# cos(60 deg) = 0.5000 exactly; inner-corner skew |cos(theta)| > cos(90 - max_skew)
# For max_skew_deg=60 deg, min interior angle=30 deg -> cos(30 deg) = sqrt(3)/2 = 0.8660254...
DEFAULT_MAX_ABS_COS_SKEW = Decimal("0.866025")
# Hexahedron local corner neighbor triples forming right-handed frame (xi, eta, zeta)
_HEX_CORNER_TRIPLES: tuple[tuple[int, int, int, int], ...] = (
    (0, 1, 3, 4),
    (1, 2, 0, 5),
    (2, 3, 1, 6),
    (3, 0, 2, 7),
    (4, 7, 5, 0),
    (5, 4, 6, 1),
    (6, 5, 7, 2),
    (7, 6, 4, 3),
)
# 6 positive-volume tets decomposing a right-handed hex [0..7] along main diagonal (0 -> 6)
_HEX_TO_6_TETS: tuple[tuple[int, int, int, int], ...] = (
    (0, 1, 2, 6),
    (0, 2, 3, 6),
    (0, 3, 7, 6),
    (0, 7, 4, 6),
    (0, 4, 5, 6),
    (0, 5, 1, 6),
)

Vec3 = tuple[Decimal, Decimal, Decimal]


def _ctx(prec: int = 40) -> AbstractContextManager[Context]:
    return localcontext(Context(prec=prec))


def _floor_q(val: Decimal, q: Decimal = Q4) -> Decimal:
    res = val.quantize(q, rounding=ROUND_FLOOR)
    return ZERO if res == ZERO else res


def _ceil_q(val: Decimal, q: Decimal = Q4) -> Decimal:
    res = val.quantize(q, rounding=ROUND_CEILING)
    return ZERO if res == ZERO else res


def _to_dec(value: Any, name: str) -> Decimal:
    if isinstance(value, (bool, float)):
        raise TypeError(f"'{name}' forbids {type(value).__name__}; use Decimal/int/str.")
    if isinstance(value, Decimal):
        out = value
    elif isinstance(value, (int, str)):
        try:
            out = Decimal(str(value).strip())
        except InvalidOperation as exc:
            raise ValueError(f"'{name}' invalid Decimal: {value!r}") from exc
    else:
        raise TypeError(f"'{name}' unsupported type {type(value).__name__}.")
    if not out.is_finite():
        raise ValueError(f"'{name}' must be finite; got {out!r}.")
    return out


def _sub(a: Vec3, b: Vec3) -> Vec3:
    return (a[0] - b[0], a[1] - b[1], a[2] - b[2])


def _cross(a: Vec3, b: Vec3) -> Vec3:
    return (
        a[1] * b[2] - a[2] * b[1],
        a[2] * b[0] - a[0] * b[2],
        a[0] * b[1] - a[1] * b[0],
    )


def _dot(a: Vec3, b: Vec3) -> Decimal:
    return a[0] * b[0] + a[1] * b[1] + a[2] * b[2]


def _norm_sq(a: Vec3) -> Decimal:
    return a[0] * a[0] + a[1] * a[1] + a[2] * a[2]


def _norm(a: Vec3) -> Decimal:
    nsq = _norm_sq(a)
    if nsq == ZERO:
        return ZERO
    with _ctx(44):
        return nsq.sqrt()


def _signed_tet_volume(p0: Vec3, p1: Vec3, p2: Vec3, p3: Vec3) -> Decimal:
    with _ctx(42):
        return _dot(_cross(_sub(p1, p0), _sub(p2, p0)), _sub(p3, p0)) / SIX


def _dec_cos_sin_table(n: int) -> tuple[list[Decimal], list[Decimal]]:
    """Compute exact-enough pure-Decimal (cos, sin) for angles 2*pi*k/n via Taylor series."""
    if n <= 0:
        raise ValueError("n must be positive.")
    with _ctx(46):
        # Chudnovsky-free Machin formula for pi to 40+ digits (exact in Decimal)
        def _arctan(x: Decimal) -> Decimal:
            x2 = x * x
            term = x
            total = x
            k = 1
            eps = Decimal("1e-40")
            while abs(term) > eps:
                term = -term * x2
                total += term / Decimal(2 * k + 1)
                k += 1
            return total

        pi = Decimal(4) * (Decimal(4) * _arctan(ONE / Decimal(5)) - _arctan(ONE / Decimal(239)))
        two_pi = TWO * pi
        cos_vals: list[Decimal] = []
        sin_vals: list[Decimal] = []
        for idx in range(n):
            theta = (two_pi * Decimal(idx)) / Decimal(n)
            # Reduce theta to [-pi, pi]
            if theta > pi:
                theta -= two_pi
            t2 = theta * theta
            c_term = ONE
            c_sum = ONE
            s_term = theta
            s_sum = theta
            eps = Decimal("1e-36")
            k = 1
            while abs(c_term) > eps or abs(s_term) > eps:
                c_term = -c_term * t2 / Decimal((2 * k - 1) * (2 * k))
                s_term = -s_term * t2 / Decimal((2 * k) * (2 * k + 1))
                c_sum += c_term
                s_sum += s_term
                k += 1
            cos_vals.append(_floor_q(c_sum, Decimal("1e-12")))
            sin_vals.append(_floor_q(s_sum, Decimal("1e-12")))
        return cos_vals, sin_vals


def _spatial_cell(p: Vec3, inv_tol: Decimal) -> tuple[int, int, int]:
    return (
        int((p[0] * inv_tol).to_integral_value(rounding=ROUND_FLOOR)),
        int((p[1] * inv_tol).to_integral_value(rounding=ROUND_FLOOR)),
        int((p[2] * inv_tol).to_integral_value(rounding=ROUND_FLOOR)),
    )


def find_coincident_vertices(
    vertices: Sequence[Vec3],
    *,
    tolerance: Decimal = Decimal("1e-6"),
) -> tuple[int, tuple[int, int] | None]:
    """O(N) spatial-hash coincident-vertex detector using 27-neighbor cell probing."""
    tol = _to_dec(tolerance, "tolerance")
    if tol <= ZERO:
        raise ValueError("tolerance must be strictly positive.")
    tol_sq = tol * tol
    with _ctx(40):
        inv_tol = ONE / tol
    buckets: dict[tuple[int, int, int], list[int]] = defaultdict(list)
    count = 0
    first_pair: tuple[int, int] | None = None
    for idx, p in enumerate(vertices):
        cx, cy, cz = _spatial_cell(p, inv_tol)
        matched = False
        for dx in (-1, 0, 1):
            for dy in (-1, 0, 1):
                for dz in (-1, 0, 1):
                    nbrs = buckets.get((cx + dx, cy + dy, cz + dz))
                    if not nbrs:
                        continue
                    for j in nbrs:
                        q = vertices[j]
                        ddx = p[0] - q[0]
                        ddy = p[1] - q[1]
                        ddz = p[2] - q[2]
                        if ddx * ddx + ddy * ddy + ddz * ddz <= tol_sq:
                            count += 1
                            if first_pair is None:
                                first_pair = (j, idx)
                            matched = True
                            break
                    if matched:
                        break
                if matched:
                    break
            if matched:
                break
        buckets[(cx, cy, cz)].append(idx)
    return count, first_pair


@dataclass(frozen=True)
class SurfaceMeshAuditReport:
    """Exact pure-Decimal quality & topology audit for a 3D surface mesh."""

    passed: bool
    error_code: str | None
    triggered_codes: tuple[str, ...]
    vertex_count: int
    edge_count: int
    face_count: int
    euler_characteristic: int
    expected_euler_characteristic: int | None
    non_manifold_edges: int
    free_boundary_edges: int
    inconsistent_winding_edges: int
    coincident_vertices: int
    first_coincident_pair: tuple[int, int] | None
    degenerate_faces: int
    high_aspect_faces: int
    high_skew_faces: int
    high_warp_faces: int
    max_aspect_ratio_ceil: Decimal
    max_warp_ratio_ceil: Decimal
    compliance_notice: str = COMPLIANCE_NOTICE


@dataclass(frozen=True)
class VolumeMeshAuditReport:
    """Exact pure-Decimal quality & inversion audit for ``CTETRA4`` / ``CHEXA8`` meshes."""

    passed: bool
    error_code: str | None
    triggered_codes: tuple[str, ...]
    element_type: str
    vertex_count: int
    element_count: int
    orphan_vertices: int
    duplicate_elements: int
    invalid_index_elements: int
    inverted_elements: int
    first_inverted_element_index: int | None
    min_signed_volume_floor: Decimal
    total_volume_floor: Decimal
    high_aspect_elements: int
    max_aspect_ratio_ceil: Decimal
    elapsed_ms: Decimal
    peak_tracemalloc_kib: Decimal
    compliance_notice: str = COMPLIANCE_NOTICE


@dataclass(frozen=True)
class PointCloudStreamReport:
    """Memory-bounded audit telemetry for 100k–1M+ 3D point clouds."""

    passed: bool
    error_code: str | None
    triggered_codes: tuple[str, ...]
    points_scanned: int
    non_finite_points: int
    duplicate_points: int
    hash_overflow: bool
    bbox_min: Vec3 | None
    bbox_max: Vec3 | None
    centroid: Vec3 | None
    elapsed_ms: Decimal
    peak_tracemalloc_kib: Decimal
    points_per_sec: Decimal
    compliance_notice: str = COMPLIANCE_NOTICE


def generate_torus_manifold_surface_mesh(
    *,
    nu: int = 24,
    nv: int = 12,
    major_radius_mm: Decimal = Decimal("120.0"),
    minor_radius_mm: Decimal = Decimal("30.0"),
    drop_face_index: int | None = None,
    flip_face_index: int | None = None,
    add_non_manifold_fin: bool = False,
    add_coincident_duplicate: bool = False,
) -> tuple[list[Vec3], list[tuple[int, ...]]]:
    """Generate a closed genus-1 watertight torus quad mesh (``V-E+F == 0``)."""
    if nu < 3 or nv < 3:
        raise ValueError("nu and nv must be >= 3.")
    r_maj = _to_dec(major_radius_mm, "major_radius_mm")
    r_min = _to_dec(minor_radius_mm, "minor_radius_mm")
    cos_u, sin_u = _dec_cos_sin_table(nu)
    cos_v, sin_v = _dec_cos_sin_table(nv)
    vertices: list[Vec3] = []
    with _ctx(40):
        for iu in range(nu):
            cu, su = cos_u[iu], sin_u[iu]
            for iv in range(nv):
                ring = r_maj + r_min * cos_v[iv]
                vertices.append(
                    (
                        _floor_q(ring * cu, Q6),
                        _floor_q(ring * su, Q6),
                        _floor_q(r_min * sin_v[iv], Q6),
                    )
                )
    faces: list[tuple[int, ...]] = []
    f_idx = 0
    for iu in range(nu):
        iu_n = (iu + 1) % nu
        for iv in range(nv):
            iv_n = (iv + 1) % nv
            a = iu * nv + iv
            b = iu_n * nv + iv
            c = iu_n * nv + iv_n
            d = iu * nv + iv_n
            if drop_face_index is not None and f_idx == drop_face_index:
                f_idx += 1
                continue
            face: tuple[int, ...] = (a, b, c, d)
            if flip_face_index is not None and f_idx == flip_face_index:
                face = (a, d, c, b)
            faces.append(face)
            f_idx += 1

    if add_non_manifold_fin and faces:
        # Attach a stray triangle sharing edge (0, nv) to make incidence == 3
        fin_v = len(vertices)
        p0 = vertices[0]
        vertices.append((p0[0] + ONE, p0[1] + ONE, p0[2] + Decimal("5.0")))
        faces.append((0, nv, fin_v))
    if add_coincident_duplicate and vertices:
        p0 = vertices[0]
        vertices.append((p0[0] + Decimal("0.0000001"), p0[1], p0[2]))
    return vertices, faces


def audit_surface_mesh_topology(
    vertices: Sequence[Vec3],
    faces: Sequence[tuple[int, ...]],
    *,
    expected_genus: int | None = None,
    allow_open_boundary: bool = False,
    coincident_tol: Decimal = Decimal("1e-6"),
    max_aspect_ratio: Decimal = Decimal("5.0"),
    max_abs_cos_skew: Decimal = DEFAULT_MAX_ABS_COS_SKEW,
    max_warp_ratio: Decimal = Decimal("0.15"),
) -> SurfaceMeshAuditReport:
    """Exact pure-Decimal topology, winding, Euler-Poincaré & shape-quality auditor."""
    codes: list[str] = []
    seen: set[str] = set()

    def _add(c: str) -> None:
        if c not in seen:
            seen.add(c)
            codes.append(c)

    for v in vertices:
        if len(v) != 3 or not (v[0].is_finite() and v[1].is_finite() and v[2].is_finite()):
            _add("HOLD_NON_FINITE_COORDINATE")

    coinc_count, first_pair = find_coincident_vertices(vertices, tolerance=coincident_tol)
    if coinc_count > 0:
        _add("HOLD_MESH_COINCIDENT_VERTICES")

    undirected_edges: Counter[tuple[int, int]] = Counter()
    directed_edges: Counter[tuple[int, int]] = Counter()
    degenerate_faces = 0
    high_aspect_faces = 0
    high_skew_faces = 0
    high_warp_faces = 0
    max_ar_seen = ZERO
    max_warp_seen = ZERO
    n_verts = len(vertices)

    for f in faces:
        k = len(f)
        if k < 3 or any(idx < 0 or idx >= n_verts for idx in f):
            degenerate_faces += 1
            _add("HOLD_INVALID_FACE_CONNECTIVITY")
            continue
        edge_lens: list[Decimal] = []
        vecs: list[Vec3] = []
        for i in range(k):
            u = f[i]
            w = f[(i + 1) % k]
            if u == w:
                degenerate_faces += 1
                _add("HOLD_DEGENERATE_FACE")
            e_key = (u, w) if u < w else (w, u)
            undirected_edges[e_key] += 1
            directed_edges[(u, w)] += 1
            vec = _sub(vertices[w], vertices[u])
            vecs.append(vec)
            edge_lens.append(_norm(vec))
        min_len = min(edge_lens)
        max_len = max(edge_lens)
        if min_len <= ZERO:
            degenerate_faces += 1
            _add("HOLD_DEGENERATE_FACE")
            continue
        with _ctx(40):
            ar = _ceil_q(max_len / min_len, Q4)
        if ar > max_ar_seen:
            max_ar_seen = ar
        if ar > max_aspect_ratio:
            high_aspect_faces += 1
            _add("HOLD_MESH_QUALITY_DEFECT")

        # Interior angle skew check via pure-Decimal cos(theta) = |u . v| / (|u||v|)
        for i in range(k):
            v_prev = (-vecs[(i - 1) % k][0], -vecs[(i - 1) % k][1], -vecs[(i - 1) % k][2])
            v_next = vecs[i]
            denom = edge_lens[(i - 1) % k] * edge_lens[i]
            if denom > ZERO:
                with _ctx(40):
                    abs_cos = abs(_dot(v_prev, v_next)) / denom
                if abs_cos > max_abs_cos_skew:
                    high_skew_faces += 1
                    _add("HOLD_MESH_QUALITY_DEFECT")
                    break

        # Area / sliver check
        n_vec = _cross(vecs[0], vecs[1])
        n_len = _norm(n_vec)
        if n_len <= Decimal("1e-12"):
            degenerate_faces += 1
            _add("HOLD_DEGENERATE_FACE")
        elif k == 4:
            # Quad warping proxy: |((p3-p0) . n_hat)| / max_diagonal
            diag1 = _norm(_sub(vertices[f[2]], vertices[f[0]]))
            diag2 = _norm(_sub(vertices[f[3]], vertices[f[1]]))
            max_diag = max(diag1, diag2, Decimal("1e-12"))
            with _ctx(40):
                plane_dist = abs(_dot(_sub(vertices[f[3]], vertices[f[0]]), n_vec)) / n_len
                warp_ratio = _ceil_q(plane_dist / max_diag, Q4)
            if warp_ratio > max_warp_seen:
                max_warp_seen = warp_ratio
            if warp_ratio > max_warp_ratio:
                high_warp_faces += 1
                _add("HOLD_MESH_QUALITY_DEFECT")

    non_manifold_edges = sum(1 for c in undirected_edges.values() if c > 2)
    free_edges = sum(1 for c in undirected_edges.values() if c == 1)
    # In a coherently oriented manifold, every interior undirected edge (a,b) appears once
    # as (a->b) and once as (b->a). Count edges where either direction appears >= 2 times.
    inconsistent_winding = sum(1 for c in directed_edges.values() if c > 1)

    if non_manifold_edges > 0:
        _add("HOLD_NON_MANIFOLD_EDGE")
    if free_edges > 0 and not allow_open_boundary:
        _add("HOLD_FREE_EDGE_CRACK")
    if inconsistent_winding > 0:
        _add("HOLD_INCONSISTENT_FACE_WINDING")

    n_edges = len(undirected_edges)
    n_faces = len(faces)
    chi = n_verts - n_edges + n_faces
    expected_chi: int | None = None
    if expected_genus is not None:
        expected_chi = 2 - 2 * expected_genus
        if chi != expected_chi:
            _add("HOLD_EULER_POINCARE_MISMATCH")

    passed = len(codes) == 0
    return SurfaceMeshAuditReport(
        passed=passed,
        error_code=None if passed else codes[0],
        triggered_codes=tuple(codes),
        vertex_count=n_verts,
        edge_count=n_edges,
        face_count=n_faces,
        euler_characteristic=chi,
        expected_euler_characteristic=expected_chi,
        non_manifold_edges=non_manifold_edges,
        free_boundary_edges=free_edges,
        inconsistent_winding_edges=inconsistent_winding,
        coincident_vertices=coinc_count,
        first_coincident_pair=first_pair,
        degenerate_faces=degenerate_faces,
        high_aspect_faces=high_aspect_faces,
        high_skew_faces=high_skew_faces,
        high_warp_faces=high_warp_faces,
        max_aspect_ratio_ceil=max_ar_seen,
        max_warp_ratio_ceil=max_warp_seen,
    )


def generate_hex_block_mesh(
    nx: int,
    ny: int,
    nz: int,
    *,
    cell_size_mm: Decimal = Decimal("10.0"),
    invert_hex_index: int | None = None,
) -> tuple[list[Vec3], list[tuple[int, ...]]]:
    """Generate structured right-handed ``CHEXA8`` solid block mesh."""
    if nx <= 0 or ny <= 0 or nz <= 0:
        raise ValueError("Grid dimensions must be positive.")
    h = _to_dec(cell_size_mm, "cell_size_mm")
    vertices: list[Vec3] = []
    for k in range(nz + 1):
        z = Decimal(k) * h
        for j in range(ny + 1):
            y = Decimal(j) * h
            for i in range(nx + 1):
                vertices.append((Decimal(i) * h, y, z))

    def _vid(i: int, j: int, k: int) -> int:
        return (k * (ny + 1) + j) * (nx + 1) + i

    elems: list[tuple[int, ...]] = []
    idx = 0
    for k in range(nz):
        for j in range(ny):
            for i in range(nx):
                conn: tuple[int, ...] = (
                    _vid(i, j, k),
                    _vid(i + 1, j, k),
                    _vid(i + 1, j + 1, k),
                    _vid(i, j + 1, k),
                    _vid(i, j, k + 1),
                    _vid(i + 1, j, k + 1),
                    _vid(i + 1, j + 1, k + 1),
                    _vid(i, j + 1, k + 1),
                )
                if invert_hex_index is not None and idx == invert_hex_index:
                    # Swap top & bottom faces -> negative Jacobian at all 8 corners
                    conn = conn[4:8] + conn[0:4]
                elems.append(conn)
                idx += 1
    return vertices, elems


def generate_tet_block_mesh(
    nx: int,
    ny: int,
    nz: int,
    *,
    cell_size_mm: Decimal = Decimal("10.0"),
    invert_tet_index: int | None = None,
) -> tuple[list[Vec3], list[tuple[int, ...]]]:
    """Generate conforming ``CTETRA4`` solid block (``6 * nx * ny * nz`` positive-volume tets)."""
    vertices, hexes = generate_hex_block_mesh(nx, ny, nz, cell_size_mm=cell_size_mm)
    tets: list[tuple[int, ...]] = []
    t_idx = 0
    for hx in hexes:
        for a, b, c, d in _HEX_TO_6_TETS:
            conn: tuple[int, ...] = (hx[a], hx[b], hx[c], hx[d])
            if invert_tet_index is not None and t_idx == invert_tet_index:
                conn = (conn[0], conn[2], conn[1], conn[3])
            tets.append(conn)
            t_idx += 1
    return vertices, tets


def audit_volume_mesh_quality(
    vertices: Sequence[Vec3],
    elements: Sequence[tuple[int, ...]],
    *,
    element_type: str = "CTETRA4",
    max_aspect_ratio: Decimal = Decimal("5.0"),
    measure_tracemalloc: bool = True,
) -> VolumeMeshAuditReport:
    """Audit ``CTETRA4`` / ``CHEXA8`` solid meshes for inverted volume, orphans, dupes & AR."""
    started_ns = time.perf_counter_ns()
    started_tm = measure_tracemalloc and not tracemalloc.is_tracing()
    if started_tm:
        tracemalloc.start()
    if measure_tracemalloc:
        tracemalloc.reset_peak()

    et = element_type.upper()
    if et not in ("CTETRA4", "CHEXA8"):
        raise ValueError(f"Unsupported solid element_type: {element_type!r}")
    expected_arity = 4 if et == "CTETRA4" else 8
    n_verts = len(vertices)

    codes: list[str] = []
    seen_codes: set[str] = set()

    def _add(c: str) -> None:
        if c not in seen_codes:
            seen_codes.add(c)
            codes.append(c)

    referenced = bytearray(n_verts)
    seen_elems: set[tuple[int, ...]] = set()
    duplicate_elements = 0
    invalid_index_elements = 0
    inverted_elements = 0
    first_inverted: int | None = None
    min_vol: Decimal | None = None
    total_det_sum = ZERO
    high_aspect = 0
    max_ar_seen = ZERO

    for idx, conn in enumerate(elements):
        if len(conn) != expected_arity or any(vid < 0 or vid >= n_verts for vid in conn):
            invalid_index_elements += 1
            _add("HOLD_INVALID_ELEMENT_CONNECTIVITY")
            continue
        canon = tuple(sorted(conn))
        if canon in seen_elems:
            duplicate_elements += 1
            _add("HOLD_DUPLICATE_ELEMENT")
        else:
            seen_elems.add(canon)
        for vid in conn:
            referenced[vid] = 1

        if et == "CTETRA4":
            p0, p1, p2, p3 = (
                vertices[conn[0]],
                vertices[conn[1]],
                vertices[conn[2]],
                vertices[conn[3]],
            )
            det_val = _dot(_cross(_sub(p1, p0), _sub(p2, p0)), _sub(p3, p0))
            vol = _signed_tet_volume(p0, p1, p2, p3)
            if min_vol is None or vol < min_vol:
                min_vol = vol
            total_det_sum += det_val
            if vol <= ZERO:
                inverted_elements += 1
                if first_inverted is None:
                    first_inverted = idx
                _add("HOLD_INVERTED_ELEMENT_VOLUME")
                continue
            # Edge length aspect ratio proxy (max_edge / min_edge)
            pts = (p0, p1, p2, p3)
            lens_sq = [_norm_sq(_sub(pts[b], pts[a])) for a in range(4) for b in range(a + 1, 4)]
            lo_sq = min(lens_sq)
            hi_sq = max(lens_sq)
            if lo_sq <= ZERO:
                inverted_elements += 1
                _add("HOLD_DEGENERATE_ELEMENT")
                continue
            with _ctx(36):
                ar = _ceil_q((hi_sq / lo_sq).sqrt(), Q4)
            if ar > max_ar_seen:
                max_ar_seen = ar
            if ar > max_aspect_ratio:
                high_aspect += 1
                _add("HOLD_MESH_QUALITY_DEFECT")
        else:
            # CHEXA8: check all 8 corner triple-product Jacobians in one pass (must all be > 0)
            pts8 = [vertices[vid] for vid in conn]
            corner_min: Decimal | None = None
            j_sum = ZERO
            for o, xi, eta, zeta in _HEX_CORNER_TRIPLES:
                j_det = _dot(
                    _cross(_sub(pts8[xi], pts8[o]), _sub(pts8[eta], pts8[o])),
                    _sub(pts8[zeta], pts8[o]),
                )
                j_sum += j_det
                if corner_min is None or j_det < corner_min:
                    corner_min = j_det
            if min_vol is None or (corner_min is not None and corner_min < min_vol):
                min_vol = corner_min
            total_det_sum += j_sum
            if corner_min is None or corner_min <= ZERO:
                inverted_elements += 1
                if first_inverted is None:
                    first_inverted = idx
                _add("HOLD_INVERTED_ELEMENT_VOLUME")
                continue
            # Hex edge AR proxy across 12 edges
            hex_edges = (
                (0, 1),
                (1, 2),
                (2, 3),
                (3, 0),
                (4, 5),
                (5, 6),
                (6, 7),
                (7, 4),
                (0, 4),
                (1, 5),
                (2, 6),
                (3, 7),
            )
            lens_sq = [_norm_sq(_sub(pts8[b], pts8[a])) for a, b in hex_edges]
            lo_sq = min(lens_sq)
            hi_sq = max(lens_sq)
            with _ctx(36):
                ar = _ceil_q((hi_sq / lo_sq).sqrt(), Q4)
            if ar > max_ar_seen:
                max_ar_seen = ar
            if ar > max_aspect_ratio:
                high_aspect += 1
                _add("HOLD_MESH_QUALITY_DEFECT")

    orphan_vertices = referenced.count(0)
    if orphan_vertices > 0:
        _add("HOLD_ORPHAN_VERTICES")

    elapsed_ms = _ceil_q(Decimal(time.perf_counter_ns() - started_ns) / Decimal("1000000"), Q4)
    if measure_tracemalloc:
        _, peak_bytes = tracemalloc.get_traced_memory()
        peak_kib = _ceil_q(Decimal(peak_bytes) / Decimal("1024"), Q4)
        if started_tm:
            tracemalloc.stop()
    else:
        peak_kib = ZERO

    with _ctx(48):
        total_vol = total_det_sum / (SIX if et == "CTETRA4" else Decimal("8"))
    passed = len(codes) == 0
    return VolumeMeshAuditReport(
        passed=passed,
        error_code=None if passed else codes[0],
        triggered_codes=tuple(codes),
        element_type=et,
        vertex_count=n_verts,
        element_count=len(elements),
        orphan_vertices=orphan_vertices,
        duplicate_elements=duplicate_elements,
        invalid_index_elements=invalid_index_elements,
        inverted_elements=inverted_elements,
        first_inverted_element_index=first_inverted,
        min_signed_volume_floor=ZERO if min_vol is None else _floor_q(min_vol, Q6),
        total_volume_floor=_floor_q(total_vol, Q6),
        high_aspect_elements=high_aspect,
        max_aspect_ratio_ceil=max_ar_seen,
        elapsed_ms=elapsed_ms,
        peak_tracemalloc_kib=peak_kib,
    )


def generate_streaming_point_cloud(
    count: int = 100_000,
    *,
    non_finite_at: int | None = None,
    duplicate_at: int | None = None,
) -> Iterator[Vec3]:
    """Yield deterministic integer/Decimal 3D points without allocating a full list."""
    for i in range(1, count + 1):
        if non_finite_at is not None and i == non_finite_at:
            yield (Decimal("NaN"), ZERO, ZERO)
        elif duplicate_at is not None and i == duplicate_at:
            yield (Decimal(1), ZERO, ZERO)
        else:
            x = Decimal(i & 1023)
            y = Decimal((i >> 10) & 1023)
            z = Decimal(i >> 20)
            yield (x, y, z)


def stream_audit_point_cloud_stats(
    points: Iterable[Vec3],
    *,
    check_duplicates: bool = False,
    dup_tol: Decimal = Decimal("1e-6"),
    max_hash_entries: int = 250_000,
    measure_tracemalloc: bool = True,
) -> PointCloudStreamReport:
    """Audit 100k–1M+ 3D point clouds in bounded memory (O(1) stats, bounded hash dupes)."""
    started_ns = time.perf_counter_ns()
    started_tm = measure_tracemalloc and not tracemalloc.is_tracing()
    if started_tm:
        tracemalloc.start()
    if measure_tracemalloc:
        tracemalloc.reset_peak()

    codes: list[str] = []
    seen_codes: set[str] = set()

    def _add(c: str) -> None:
        if c not in seen_codes:
            seen_codes.add(c)
            codes.append(c)

    min_x = min_y = min_z = max_x = max_y = max_z = ZERO
    sum_x = sum_y = sum_z = ZERO
    have_first = False
    scanned = 0
    non_finite = 0
    dupes = 0
    hash_overflow = False
    tol_d = _to_dec(dup_tol, "dup_tol")
    if tol_d <= ZERO:
        raise ValueError("dup_tol must be strictly positive.")
    with _ctx(40):
        inv_tol = ONE / tol_d
    seen_cells: set[tuple[int, int, int]] = set()

    for p in points:
        scanned += 1
        x, y, z = p
        if not (x.is_finite() and y.is_finite() and z.is_finite()):
            non_finite += 1
            _add("HOLD_NON_FINITE_COORDINATE")
            continue
        if not have_first:
            min_x = max_x = x
            min_y = max_y = y
            min_z = max_z = z
            have_first = True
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
        sum_x += x
        sum_y += y
        sum_z += z
        if check_duplicates:
            # Fast O(1)-per-point spatial-cell duplicate screening (use find_coincident_vertices
            # for exact 27-neighbor boundary-straddling checks on full meshes).
            cell = _spatial_cell(p, inv_tol)
            if cell in seen_cells:
                dupes += 1
                _add("HOLD_MESH_COINCIDENT_VERTICES")
            elif len(seen_cells) >= max_hash_entries:
                hash_overflow = True
                _add("HOLD_SPATIAL_HASH_OVERFLOW")
                check_duplicates = False
            else:
                seen_cells.add(cell)

    valid_n = scanned - non_finite
    centroid: Vec3 | None = None
    if valid_n > 0:
        d_n = Decimal(valid_n)
        with _ctx(40):
            centroid = (
                _floor_q(sum_x / d_n, Q4),
                _floor_q(sum_y / d_n, Q4),
                _floor_q(sum_z / d_n, Q4),
            )

    elapsed_ms = _ceil_q(Decimal(time.perf_counter_ns() - started_ns) / Decimal("1000000"), Q4)
    if measure_tracemalloc:
        _, peak_bytes = tracemalloc.get_traced_memory()
        peak_kib = _ceil_q(Decimal(peak_bytes) / Decimal("1024"), Q4)
        if started_tm:
            tracemalloc.stop()
    else:
        peak_kib = ZERO

    pps = (
        ZERO
        if elapsed_ms <= ZERO
        else _floor_q(Decimal(scanned) * Decimal("1000") / elapsed_ms, Q4)
    )
    passed = len(codes) == 0
    return PointCloudStreamReport(
        passed=passed,
        error_code=None if passed else codes[0],
        triggered_codes=tuple(codes),
        points_scanned=scanned,
        non_finite_points=non_finite,
        duplicate_points=dupes,
        hash_overflow=hash_overflow,
        bbox_min=(min_x, min_y, min_z) if have_first else None,
        bbox_max=(max_x, max_y, max_z) if have_first else None,
        centroid=centroid,
        elapsed_ms=elapsed_ms,
        peak_tracemalloc_kib=peak_kib,
        points_per_sec=pps,
    )
