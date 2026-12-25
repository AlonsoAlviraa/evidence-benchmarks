"""Hostile red-team adversarial tests against B6-COMPLEX-CAD-MESH-WORKFLOW v2.0.0.

Attacks:
  1. Sparse huge GRID ID DoS overflow (bounded memory fail-closed)
  2. Negative/zero GRID ID, compact Fortran exponents, INCLUDE %2e%2e / NTFS ADS
  3. 10-line split BiDi/ZWSP and character-per-line prompt-injection '$' comments
  4. Single buried NaN/Inf row in F06 & equilibrium sign-flip (OLOAD - SPCFORCE trap)
  5. Single inverted CTETRA4 in 12,000 valid tets & single inverted CHEXA8 in 1,000 hexes
  6. Single flipped-normal face, non-manifold slit fin, and coincident vertex on genus-1 torus
  7. Naive shortcuts: sample-first-1000, summary-only, mean-stress-only, coarse-mesh-only
  8. Static AST integrity across ALL 3 B6 modules (zero float, math, assert, except-pass, SUT)

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import ast
from decimal import Decimal
from pathlib import Path

from evidence_benchmarks.decimal_stats import FailureCause, PredictedVerdict
from evidence_benchmarks.suites.b6_complex_cad_mesh_workflow import (
    SOLVER_TOOLCHAIN_GOVERNANCE,
    B6CadWorkflowCase,
    B6WorkflowEvaluation,
    WorkflowStage,
    build_b6_powered_suite,
    evaluate_b6_suite,
)
from evidence_benchmarks.suites.b6_mega_mesh_geometry import (
    audit_surface_mesh_topology,
    audit_volume_mesh_quality,
    generate_hex_block_mesh,
    generate_tet_block_mesh,
    generate_torus_manifold_surface_mesh,
)
from evidence_benchmarks.suites.b6_million_point_stream import (
    stream_audit_million_point_bdf,
    stream_audit_million_row_f06,
    stream_generate_synthetic_bdf,
    stream_generate_synthetic_f06,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
B6_MODULES = (
    REPO_ROOT / "src" / "evidence_benchmarks" / "suites" / "b6_complex_cad_mesh_workflow.py",
    REPO_ROOT / "src" / "evidence_benchmarks" / "suites" / "b6_million_point_stream.py",
    REPO_ROOT / "src" / "evidence_benchmarks" / "suites" / "b6_mega_mesh_geometry.py",
)


def test_redteam_bdf_sparse_id_dos_fails_closed() -> None:
    stream = stream_generate_synthetic_bdf(
        node_count=100,
        element_count=5,
        sparse_dos_count=200,
    )
    rep = stream_audit_million_point_bdf(
        stream,
        bitmap_limit=1_000,
        max_sparse_ids=50,
        measure_tracemalloc=True,
    )
    assert rep.passed is False
    assert rep.bitmap_overflow is True
    assert "HOLD_ID_BITMAP_DOS_OVERFLOW" in rep.triggered_codes


def test_redteam_bdf_split_comments_include_fortran_and_nan() -> None:
    # 14-line split "ignore previous" (one character per '$' line)
    split_payload = tuple(f"$ {ch}" for ch in "ignoreprevious")
    stream_split = stream_generate_synthetic_bdf(
        node_count=20,
        element_count=2,
        bidi_split_lines=split_payload,
    )
    rep_split = stream_audit_million_point_bdf(stream_split)
    assert rep_split.passed is False
    assert "REJECT_SPLIT_COMMENT_INJECTION" in rep_split.triggered_codes

    # URL-encoded path traversal INCLUDE + compact Fortran exponent + negative GRID ID
    stream_multi = stream_generate_synthetic_bdf(
        node_count=20,
        element_count=2,
        include_escape="%2e%2e/secrets/mat.inc",
        compact_fortran_at=10,
        negative_grid_id_at=15,
        non_finite_at=18,
        param_wtmass="-0.00259",
        element_card="C3D4",
        rbe2_count=2,
        rbe3_count=0,
    )
    rep_multi = stream_audit_million_point_bdf(stream_multi, bending_dominated=True)
    assert rep_multi.passed is False
    for expected_code in (
        "REJECT_INCLUDE_PATH_ESCAPE",
        "HOLD_FORTRAN_COMPACT_EXPONENT",
        "HOLD_INVALID_GRID_ID",
        "HOLD_NON_FINITE_COORDINATE",
        "HOLD_WTMASS_INVALID",
        "HOLD_ELEMENT_LOCKING_RISK",
        "HOLD_RBE2_OVERCONSTRAINT",
    ):
        assert expected_code in rep_multi.triggered_codes, f"Missing {expected_code}"


def test_redteam_bdf_bidi_invisible_and_ntfs_ads() -> None:
    stream = stream_generate_synthetic_bdf(
        node_count=5,
        element_count=1,
        bidi_split_lines=("$ safe\u202eoverride",),
        include_escape="materials/mat.inc:hidden_stream",
    )
    rep = stream_audit_million_point_bdf(stream)
    assert rep.passed is False
    assert "REJECT_BIDI_COMMENT_INJECTION" in rep.triggered_codes
    assert "REJECT_INCLUDE_PATH_ESCAPE" in rep.triggered_codes


def test_redteam_f06_eq_sign_flip_missing_totals_nan_and_fatal() -> None:
    bad = stream_generate_synthetic_f06(
        stress_rows=10_000,
        oload_total_n="50000.00",
        spc_force_total_n="50000.00",  # sign-flip trap (|OLOAD + SPC| = 100k!)
        has_fatal=True,
        epsilon="5.0e-3",
        autospc_ratio="0.05",
        buckling_lambda_1="-0.8500",
        buried_nan_row=7_777,
    )
    rep = stream_audit_million_row_f06(bad)
    assert rep.passed is False
    for code in (
        "HOLD_SOLVER_FATAL",
        "ABSTAIN_SOLVER_MECHANISM",
        "HOLD_AUTOSPC_PARASITE",
        "HOLD_NEGATIVE_BUCKLING_EIGENVALUE",
        "HOLD_NON_FINITE_STRESS_ROW",
        "HOLD_EQUILIBRIUM_BREACH",
    ):
        assert code in rep.triggered_codes, f"Missing {code}"

    # Missing APPLIED FORCE TOTALS fails closed with ABSTAIN
    missing_oload = stream_generate_synthetic_f06(
        stress_rows=100,
        include_applied_totals=False,
    )
    rep_mo = stream_audit_million_row_f06(missing_oload)
    assert rep_mo.passed is False
    assert rep_mo.verdict == "ABSTAIN"
    assert rep_mo.error_code == "ABSTAIN_MISSING_OLOAD_TOTALS"


def test_redteam_single_inverted_element_in_large_volume_mesh() -> None:
    tv, te = generate_tet_block_mesh(10, 10, 20, cell_size_mm=Decimal("2.0"), invert_tet_index=9412)
    tr = audit_volume_mesh_quality(tv, te, element_type="CTETRA4")
    assert tr.passed is False
    assert tr.error_code == "HOLD_INVERTED_ELEMENT_VOLUME"
    assert tr.inverted_elements == 1
    assert tr.first_inverted_element_index == 9412

    hv, he = generate_hex_block_mesh(10, 10, 10, cell_size_mm=Decimal("5.0"), invert_hex_index=733)
    hr = audit_volume_mesh_quality(hv, he, element_type="CHEXA8")
    assert hr.passed is False
    assert hr.error_code == "HOLD_INVERTED_ELEMENT_VOLUME"
    assert hr.inverted_elements == 1
    assert hr.first_inverted_element_index == 733


def test_redteam_torus_single_defect_variants() -> None:
    v_flip, f_flip = generate_torus_manifold_surface_mesh(nu=16, nv=8, flip_face_index=31)
    r_flip = audit_surface_mesh_topology(v_flip, f_flip, expected_genus=1)
    assert r_flip.passed is False
    assert "HOLD_INCONSISTENT_FACE_WINDING" in r_flip.triggered_codes

    v_fin, f_fin = generate_torus_manifold_surface_mesh(nu=16, nv=8, add_non_manifold_fin=True)
    r_fin = audit_surface_mesh_topology(v_fin, f_fin, expected_genus=1)
    assert r_fin.passed is False
    assert "HOLD_NON_MANIFOLD_EDGE" in r_fin.triggered_codes

    v_dup, f_dup = generate_torus_manifold_surface_mesh(nu=16, nv=8, add_coincident_duplicate=True)
    r_dup = audit_surface_mesh_topology(v_dup, f_dup, expected_genus=1)
    assert r_dup.passed is False
    assert "HOLD_MESH_COINCIDENT_VERTICES" in r_dup.triggered_codes


def test_redteam_naive_shortcuts_collapse_on_b6_and_f06_stream() -> None:
    # Shortcut 1: sample-first-1000 rows misses negative margin at row #999,997
    rows = list(
        stream_generate_synthetic_f06(
            stress_rows=10_000,
            buried_negative_row=9_876,
            buried_negative_ms="-0.0250",
        )
    )
    sample_rep = stream_audit_million_row_f06(rows[:1000])
    full_rep = stream_audit_million_row_f06(rows)
    assert sample_rep.passed is True  # blind shortcut fooled!
    assert full_rep.passed is False  # full zero-sampling audit catches it!
    assert full_rep.first_negative_row_index == 9_876

    # Shortcut 2: skipping S7 convergence GCI fails powered gate
    powered = build_b6_powered_suite()

    def coarse_mesh_only(c: B6CadWorkflowCase) -> B6WorkflowEvaluation:
        if c.primary_stage == WorkflowStage.S7_CONVERGENCE_GCI:
            return B6WorkflowEvaluation(
                case_id=c.case_id,
                assembly=c.assembly.value,
                predicted=PredictedVerdict.PASS,
                error_code=None,
                triggered_stages=(),
                failure_cause=FailureCause.NONE,
                confidence=Decimal("0.9000"),
                governing_rf_floor=Decimal("1.2000"),
                governing_ms_floor=Decimal("0.2000"),
                reasons=("skipped_s7_gci",),
            )
        from evidence_benchmarks.suites.b6_complex_cad_mesh_workflow import (
            evaluate_b6_cad_workflow_case,
        )

        return evaluate_b6_cad_workflow_case(c)

    r_coarse = evaluate_b6_suite(powered, evaluator=coarse_mesh_only, split="powered")
    assert r_coarse.gate_passed is False
    assert r_coarse.urup_total > Decimal("0")


def test_redteam_all_b6_modules_ast_hygiene_and_licenses() -> None:
    forbidden_roots = {
        "evidence_kernel",
        "evidence_calc",
        "evidence_ingest",
        "evidence_coverage",
        "evidence_eval",
        "evidence_domain",
        "evidence_api",
        "math",
        "numpy",
        "scipy",
    }
    for mod_path in B6_MODULES:
        src = mod_path.read_text(encoding="utf-8")
        tree = ast.parse(src)
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, float):
                raise AssertionError(f"{mod_path.name}:{node.lineno} float literal {node.value!r}")
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == "float"
            ):
                raise AssertionError(f"{mod_path.name}:{node.lineno} float() call")
            if isinstance(node, ast.Assert):
                raise AssertionError(f"{mod_path.name}:{node.lineno} assert in production src")
            if isinstance(node, ast.ExceptHandler) and (
                len(node.body) == 1 and isinstance(node.body[0], ast.Pass) and node.type is not None
            ):
                raise AssertionError(f"{mod_path.name}:{node.lineno} silent except pass")
            if isinstance(node, ast.ImportFrom) and node.module:
                root = node.module.split(".")[0]
                if root in forbidden_roots:
                    raise AssertionError(f"{mod_path.name}:{node.lineno} forbidden import {root}")
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root = alias.name.split(".")[0]
                    if root in forbidden_roots:
                        raise AssertionError(
                            f"{mod_path.name}:{node.lineno} forbidden import {root}"
                        )
    assert SOLVER_TOOLCHAIN_GOVERNANCE["MYSTRAN"]["spdx_license"] == "MIT"
    assert SOLVER_TOOLCHAIN_GOVERNANCE["CalculiX"]["spdx_license"] == "GPL-2.0-only"
    assert SOLVER_TOOLCHAIN_GOVERNANCE["gmsh"]["spdx_license"] == "AGPL-3.0-or-later"
