"""Million-point streaming & 3D mega-mesh verification tests for B6 v2.0.0.

Executes REAL 1,000,000-node ``.bdf`` streams, REAL 1,000,000-row ``.f06`` streams,
100,000-point clouds, 12,000-tet volume meshes, and genus-1 torus manifolds with exact
``tracemalloc`` peak memory bounds (``< 32 MiB``).

Pure decimal.Decimal, zero Python float literals, Hypothesis(derandomize=True), offline.

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

from decimal import Decimal

from hypothesis import given, settings
from hypothesis import strategies as st

from evidence_benchmarks.suites.b6_complex_cad_mesh_workflow import (
    compute_modal_assurance_criterion,
)
from evidence_benchmarks.suites.b6_mega_mesh_geometry import (
    audit_surface_mesh_topology,
    audit_volume_mesh_quality,
    find_coincident_vertices,
    generate_hex_block_mesh,
    generate_streaming_point_cloud,
    generate_tet_block_mesh,
    generate_torus_manifold_surface_mesh,
    stream_audit_point_cloud_stats,
)
from evidence_benchmarks.suites.b6_million_point_stream import (
    stream_audit_million_point_bdf,
    stream_audit_million_row_f06,
    stream_generate_synthetic_bdf,
    stream_generate_synthetic_f06,
)

MAX_STREAM_PEAK_KIB = Decimal("32768")  # 32 MiB hard ceiling for 1M+ row streams


def test_million_node_bdf_stream_clean_and_bounded_memory() -> None:
    stream = stream_generate_synthetic_bdf(node_count=1_000_000, element_count=50)
    rep = stream_audit_million_point_bdf(stream, bitmap_limit=1_200_000, measure_tracemalloc=True)
    assert rep.passed is True
    assert rep.verdict == "PASS"
    assert rep.node_count == 1_000_000
    assert rep.element_count == 50
    assert rep.duplicate_grid_ids == 0
    assert rep.bitmap_overflow is False
    assert rep.recommended_solver_route == "MYSTRAN_CALCULIX_UNLIMITED_OSS"
    assert rep.peak_tracemalloc_kib < MAX_STREAM_PEAK_KIB
    assert rep.bitmap_bytes == 150_000  # 1,200,000 bits = 150 KB exact
    assert rep.lines_per_sec > Decimal("0")


def test_million_node_bdf_stream_catches_duplicate_at_873419() -> None:
    stream = stream_generate_synthetic_bdf(
        node_count=1_000_000,
        element_count=20,
        duplicate_at_index=873_419,
    )
    rep = stream_audit_million_point_bdf(stream, bitmap_limit=1_200_000, measure_tracemalloc=True)
    assert rep.passed is False
    assert rep.verdict == "BLOCK"
    assert rep.error_code == "HOLD_DUPLICATE_GRID_ID"
    assert rep.duplicate_grid_ids == 1
    assert rep.first_duplicate_grid_id == 1
    assert rep.peak_tracemalloc_kib < MAX_STREAM_PEAK_KIB


def test_million_row_f06_stream_clean_and_buried_negative_margin() -> None:
    clean_stream = stream_generate_synthetic_f06(stress_rows=1_000_000)
    rep_ok = stream_audit_million_row_f06(clean_stream, measure_tracemalloc=True)
    assert rep_ok.passed is True
    assert rep_ok.verdict == "PASS"
    assert rep_ok.stress_rows_scanned == 1_000_000
    assert rep_ok.negative_margin_rows == 0
    assert rep_ok.equilibrium_residual_n == Decimal("0")
    assert rep_ok.peak_tracemalloc_kib < MAX_STREAM_PEAK_KIB
    assert rep_ok.rows_per_sec > Decimal("0")

    bad_stream = stream_generate_synthetic_f06(
        stress_rows=1_000_000,
        buried_negative_row=999_997,
        buried_negative_ms="-0.0010",
    )
    rep_bad = stream_audit_million_row_f06(bad_stream, measure_tracemalloc=True)
    assert rep_bad.passed is False
    assert rep_bad.error_code == "HOLD_MASKED_NEGATIVE_MARGIN"
    assert rep_bad.negative_margin_rows == 1
    assert rep_bad.first_negative_row_index == 999_997
    assert rep_bad.first_negative_element_id == 999_997
    # Conservative recomputation: ceil(420/0.9990)=420.4205, floor(420/420.4205)-1=-0.0011
    assert rep_bad.worst_ms_floor <= Decimal("-0.0010")
    assert rep_bad.worst_ms_floor == Decimal("-0.0011")
    assert rep_bad.peak_tracemalloc_kib < MAX_STREAM_PEAK_KIB


def test_torus_manifold_euler_poincare_and_defects() -> None:
    verts, faces = generate_torus_manifold_surface_mesh(nu=24, nv=12)
    rep = audit_surface_mesh_topology(verts, faces, expected_genus=1, allow_open_boundary=False)
    assert rep.passed is True
    assert rep.euler_characteristic == 0
    assert rep.expected_euler_characteristic == 0
    assert rep.non_manifold_edges == 0
    assert rep.free_boundary_edges == 0
    assert rep.inconsistent_winding_edges == 0
    assert rep.coincident_vertices == 0

    # Drop one face -> crack + Euler mismatch
    v_cr, f_cr = generate_torus_manifold_surface_mesh(nu=16, nv=8, drop_face_index=42)
    r_cr = audit_surface_mesh_topology(v_cr, f_cr, expected_genus=1, allow_open_boundary=False)
    assert r_cr.passed is False
    assert "HOLD_FREE_EDGE_CRACK" in r_cr.triggered_codes
    assert "HOLD_EULER_POINCARE_MISMATCH" in r_cr.triggered_codes


def test_large_volume_tet_and_hex_meshes() -> None:
    # 10x10x10 = 1,000 CHEXA8 elements
    hv, he = generate_hex_block_mesh(10, 10, 10, cell_size_mm=Decimal("5.0"))
    hr = audit_volume_mesh_quality(hv, he, element_type="CHEXA8")
    assert hr.passed is True
    assert hr.element_count == 1000
    assert hr.inverted_elements == 0
    assert hr.orphan_vertices == 0
    assert hr.total_volume_floor == Decimal("125000.000000")

    # 10x10x20 * 6 = 12,000 CTETRA4 elements
    tv, te = generate_tet_block_mesh(10, 10, 20, cell_size_mm=Decimal("2.0"))
    tr = audit_volume_mesh_quality(tv, te, element_type="CTETRA4")
    assert tr.passed is True
    assert tr.element_count == 12_000
    assert tr.inverted_elements == 0
    assert tr.total_volume_floor == Decimal("16000.000000")


def test_streaming_point_cloud_100k_clean_and_nan() -> None:
    rep_ok = stream_audit_point_cloud_stats(
        generate_streaming_point_cloud(100_000),
        measure_tracemalloc=True,
    )
    assert rep_ok.passed is True
    assert rep_ok.points_scanned == 100_000
    assert rep_ok.non_finite_points == 0
    assert rep_ok.peak_tracemalloc_kib < MAX_STREAM_PEAK_KIB

    rep_nan = stream_audit_point_cloud_stats(
        generate_streaming_point_cloud(100_000, non_finite_at=88_123),
        measure_tracemalloc=True,
    )
    assert rep_nan.passed is False
    assert rep_nan.error_code == "HOLD_NON_FINITE_COORDINATE"
    assert rep_nan.non_finite_points == 1


@settings(max_examples=20, deadline=None, derandomize=True)
@given(
    dx=st.decimals(min_value="-100", max_value="100", places=3),
    dy=st.decimals(min_value="-100", max_value="100", places=3),
    dz=st.decimals(min_value="-100", max_value="100", places=3),
)
def test_spatial_hash_finds_sub_tolerance_coincident_pair(
    dx: Decimal, dy: Decimal, dz: Decimal
) -> None:
    pts = [
        (dx, dy, dz),
        (dx + Decimal("5.0"), dy, dz),
        (dx + Decimal("0.0000002"), dy, dz),
    ]
    cnt, pair = find_coincident_vertices(pts, tolerance=Decimal("0.000001"))
    assert cnt == 1
    assert pair == (0, 2)


@settings(max_examples=20, deadline=None, derandomize=True)
@given(
    a=st.lists(st.integers(min_value=-20, max_value=20), min_size=3, max_size=6),
    b=st.lists(st.integers(min_value=-20, max_value=20), min_size=3, max_size=6),
)
def test_mac_symmetric_and_bounded(a: list[int], b: list[int]) -> None:
    n = min(len(a), len(b))
    va, vb = a[:n], b[:n]
    m1 = compute_modal_assurance_criterion(va, vb)
    m2 = compute_modal_assurance_criterion(vb, va)
    assert m1 == m2
    assert Decimal("0") <= m1 <= Decimal("1")
