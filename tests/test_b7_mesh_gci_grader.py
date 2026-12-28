"""Tests for B7-MESH-GCI-GRADER v1.0.0 (0..150 FEA mesh quality, GCI & routing).

Verifies pure decimal.Decimal (zero float/math/numpy/network/SUT), exact Roache p=2.0
recovery (uniform & non-uniform), oscillatory/divergent/insufficient-refinement gates,
monotonicity of mesh scores, real CalculiX s4 -> s5 lift, and powered 4x36=144 dataset
audit (0 CRITICAL / 0 HIGH).

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import ast
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.integrity_auditor import run_full_benchmark_audit
from evidence_benchmarks.provenance import sha256_jcs
from evidence_benchmarks.suites.b7_mesh_gci_grader import (
    B7_GCI_MAX_SCORE,
    B7_MAX_SCORE,
    B7_MESH_MAX_SCORE,
    B7_ROUTING_MAX_SCORE,
    B7_SUITE_ID,
    B7_SUITE_VERSION,
    FS_THREE_MESH,
    FS_TWO_MESH,
    REAL_S4_TO_S5_ANCHORS,
    ConvergenceStatus,
    MeshCategory,
    MeshQualityInput,
    RoutingTier,
    build_b7_mesh_gci_benchmark_dataset,
    compute_roache_gci_3mesh,
    dec_exp,
    dec_ln,
    dec_pow,
    evaluate_mesh_quality,
    evaluate_real_s4_to_s5_pairs,
    grade_mesh_and_gci,
    grade_node_budget_routing,
    safety_factor_for_mesh_count,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
SUITE_PATH = REPO_ROOT / "src" / "evidence_benchmarks" / "suites" / "b7_mesh_gci_grader.py"
TEST_PATH = Path(__file__).resolve()

FORBIDDEN_IMPORTS: frozenset[str] = frozenset(
    {
        "math",
        "cmath",
        "numpy",
        "scipy",
        "statistics",
        "urllib",
        "http",
        "socket",
        "requests",
        "httpx",
        "aiohttp",
        "evidence_layer",
        "evidence_calc",
        "evidence_eval",
        "evidence_kernel",
        "evidence_coverage",
        "evidence_domain",
        "evidence_ingest",
        "evidence_api",
    }
)


def _check_ast_purity(path: Path) -> list[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    violations: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, float):
            violations.append(f"{path.name}:{node.lineno}: float literal {node.value!r}")
        elif (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "float"
        ):
            violations.append(f"{path.name}:{node.lineno}: float() call")
        elif isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                if root in FORBIDDEN_IMPORTS:
                    violations.append(f"{path.name}:{node.lineno}: forbidden import {alias.name}")
        elif isinstance(node, ast.ImportFrom) and node.module:
            root = node.module.split(".")[0]
            if root in FORBIDDEN_IMPORTS:
                violations.append(f"{path.name}:{node.lineno}: forbidden from-import {node.module}")
    return violations


def _assert_no_json_floats(payload: Any, path: str = "$") -> None:
    if isinstance(payload, float):
        raise AssertionError(f"JSON float at {path}: {payload!r}")
    if isinstance(payload, dict):
        for k, v in payload.items():
            _assert_no_json_floats(v, f"{path}.{k}")
    elif isinstance(payload, list):
        for idx, item in enumerate(payload):
            _assert_no_json_floats(item, f"{path}[{idx}]")


def _optimal_mesh_input(**overrides: Any) -> MeshQualityInput:
    kwargs: dict[str, Any] = {
        "element_type": "C3D10",
        "min_scaled_jacobian": Decimal("0.82"),
        "aspect_ratio": Decimal("1.8"),
        "skewness": Decimal("0.15"),
        "min_interior_angle_deg": Decimal("42"),
        "max_interior_angle_deg": Decimal("120"),
        "thickness_elements": 3,
        "bending_dominated": True,
        "cquad4_warpage_deg": Decimal("2.0"),
        "cquad4_taper": Decimal("0.08"),
        "hole_perimeter_nodes": 20,
        "fillet_chordal_ratio": Decimal("0.02"),
        "rbe_type": "RBE3",
        "rbe_on_flexible_area": False,
        "aborted_by_solver": False,
    }
    kwargs.update(overrides)
    return MeshQualityInput(**kwargs)


def test_ast_purity_and_compliance_notice() -> None:
    assert _check_ast_purity(SUITE_PATH) == []
    assert _check_ast_purity(TEST_PATH) == []
    assert (
        COMPLIANCE_NOTICE == "This tool assists a human reviewer. It does not determine compliance."
    )
    assert B7_SUITE_ID == "B7-MESH-GCI-GRADER"
    assert B7_SUITE_VERSION == "1.0.0"
    assert B7_MESH_MAX_SCORE + B7_GCI_MAX_SCORE + B7_ROUTING_MAX_SCORE == B7_MAX_SCORE
    assert Decimal("150") == B7_MAX_SCORE


def test_pure_decimal_transcendentals() -> None:
    assert dec_ln(Decimal("1")) == Decimal("0")
    assert abs(dec_exp(dec_ln(Decimal("2.5"))) - Decimal("2.5")) < Decimal("1E-50")
    assert abs(dec_pow(Decimal("2"), Decimal("3")) - Decimal("8")) < Decimal("1E-50")
    assert dec_pow(Decimal("5"), Decimal("0")) == Decimal("1")
    with pytest.raises(ValueError, match="domain error"):
        dec_ln(Decimal("0"))
    with pytest.raises(ValueError, match="domain error"):
        dec_pow(Decimal("-2"), Decimal("2"))
    with pytest.raises(TypeError, match="bool"):
        dec_ln(True)
    with pytest.raises(TypeError, match="float"):
        dec_exp(3 / 2)  # type: ignore[arg-type]


def test_mesh_quality_optimal_and_hard_aborts() -> None:
    best = evaluate_mesh_quality(_optimal_mesh_input())
    assert best.score == Decimal("75.00")
    assert best.aborted is False
    assert best.flags == ()
    assert best.compliance_notice == COMPLIANCE_NOTICE

    # Zero and negative Jacobian trigger hard MESH_NEGATIVE_JACOBIAN abort
    for bad_jac in (Decimal("0"), Decimal("-0.001"), Decimal("-0.45")):
        res = evaluate_mesh_quality(_optimal_mesh_input(min_scaled_jacobian=bad_jac))
        assert res.aborted is True
        assert res.score == Decimal("0.00")
        assert "MESH_NEGATIVE_JACOBIAN" in res.flags

    # Solver abort flag also zeroes score
    aborted = evaluate_mesh_quality(_optimal_mesh_input(aborted_by_solver=True))
    assert aborted.aborted is True
    assert aborted.score == Decimal("0.00")
    assert "SOLVER_MESH_ABORT" in aborted.flags


def test_mesh_quality_element_choice_seeding_and_rbe() -> None:
    c3d4_bend = evaluate_mesh_quality(
        _optimal_mesh_input(element_type="C3D4", bending_dominated=True, thickness_elements=1)
    )
    assert "C3D4_SHEAR_LOCKING_BENDING" in c3d4_bend.flags
    assert "INSUFFICIENT_THICKNESS_ELEMENTS" in c3d4_bend.flags
    assert c3d4_bend.score < Decimal("65.00")

    for good_elem in ("C3D10", "C3D20R", "CQUAD4", "MITC4+"):
        r = evaluate_mesh_quality(
            _optimal_mesh_input(
                element_type=good_elem,
                min_interior_angle_deg=Decimal("50"),
                max_interior_angle_deg=Decimal("130"),
            )
        )
        assert r.score == Decimal("75.00")

    # Hole seeding bands
    h16 = evaluate_mesh_quality(_optimal_mesh_input(hole_perimeter_nodes=16))
    h12 = evaluate_mesh_quality(_optimal_mesh_input(hole_perimeter_nodes=12))
    h8 = evaluate_mesh_quality(_optimal_mesh_input(hole_perimeter_nodes=8))
    h6 = evaluate_mesh_quality(_optimal_mesh_input(hole_perimeter_nodes=6))
    assert h16.score > h12.score > h8.score > h6.score
    assert "UNDER_SEEDED_HOLE_KT" in h6.flags

    # Fillet chordal ratio bands
    f_ok = evaluate_mesh_quality(_optimal_mesh_input(fillet_chordal_ratio=Decimal("0.05")))
    f_mid = evaluate_mesh_quality(_optimal_mesh_input(fillet_chordal_ratio=Decimal("0.08")))
    f_bad = evaluate_mesh_quality(_optimal_mesh_input(fillet_chordal_ratio=Decimal("0.25")))
    assert f_ok.score > f_mid.score > f_bad.score
    assert "EXCESSIVE_FILLET_CHORDAL" in f_bad.flags

    # RBE2 on flexible loaded area penalized vs RBE3
    rbe3 = evaluate_mesh_quality(_optimal_mesh_input(rbe_type="RBE3", rbe_on_flexible_area=True))
    rbe2_rigid = evaluate_mesh_quality(
        _optimal_mesh_input(rbe_type="RBE2", rbe_on_flexible_area=False)
    )
    rbe2_flex = evaluate_mesh_quality(
        _optimal_mesh_input(rbe_type="RBE2", rbe_on_flexible_area=True)
    )
    assert rbe3.score > rbe2_rigid.score > rbe2_flex.score
    assert "RBE2_SPURIOUS_STIFFENING" in rbe2_flex.flags


def test_mesh_quality_distortion_gates() -> None:
    bad = evaluate_mesh_quality(
        _optimal_mesh_input(
            element_type="CQUAD4",
            aspect_ratio=Decimal("25"),
            skewness=Decimal("0.85"),
            cquad4_warpage_deg=Decimal("35"),
            cquad4_taper=Decimal("0.65"),
            min_interior_angle_deg=Decimal("15"),
            max_interior_angle_deg=Decimal("165"),
        )
    )
    assert "HIGH_ASPECT_RATIO" in bad.flags
    assert "HIGH_SKEWNESS" in bad.flags
    assert "EXCESSIVE_WARPAGE" in bad.flags
    assert "EXCESSIVE_TAPER" in bad.flags
    assert "DEGENERATE_INTERIOR_ANGLE" in bad.flags
    assert bad.breakdown["distortion_gates"] == Decimal("0")


def test_roache_gci_exact_p2_uniform_and_non_uniform() -> None:
    # Uniform refinement r = 2.0 on phi(h) = 100 + 2*h^2
    res_u = compute_roache_gci_3mesh("1.0", "2.0", "4.0", "102.0", "108.0", "132.0")
    assert res_u.status == ConvergenceStatus.CONVERGED_MONOTONIC
    assert res_u.safety_factor_fs == FS_THREE_MESH
    assert res_u.apparent_order_p == Decimal("2.000000")
    assert res_u.phi_ext_21 == Decimal("100.000000")
    assert res_u.in_asymptotic_range is True
    assert res_u.asymptotic_range_ratio is not None
    assert Decimal("0.90") <= res_u.asymptotic_range_ratio <= Decimal("1.10")

    # Non-uniform refinement: h = [1, 1.5, 2.5], r21=1.5, r32=1.666667, phi(h) = 250 - 8*h^2
    res_nu = compute_roache_gci_3mesh("1.0", "1.5", "2.5", "242.0", "232.0", "200.0")
    assert res_nu.status == ConvergenceStatus.CONVERGED_MONOTONIC
    assert res_nu.apparent_order_p is not None
    assert abs(res_nu.apparent_order_p - Decimal("2.0")) < Decimal("0.000005")
    assert res_nu.phi_ext_21 is not None
    assert abs(res_nu.phi_ext_21 - Decimal("250.0")) < Decimal("0.0005")

    # 2-mesh vs 3-mesh safety factors
    assert safety_factor_for_mesh_count(2) == FS_TWO_MESH
    assert safety_factor_for_mesh_count(3) == FS_THREE_MESH
    with pytest.raises(ValueError):
        safety_factor_for_mesh_count(1)


def test_roache_gci_oscillatory_divergent_and_rejection() -> None:
    # Oscillatory
    osc = compute_roache_gci_3mesh("1.0", "2.0", "4.0", "100.2", "99.4", "101.0")
    assert osc.status == ConvergenceStatus.OSCILLATORY
    assert "GCI_OSCILLATORY_CONVERGENCE" in osc.flags
    assert osc.score < Decimal("20")

    # Divergent
    div = compute_roache_gci_3mesh("1.0", "2.0", "4.0", "110.0", "103.0", "100.0")
    assert div.status == ConvergenceStatus.DIVERGENT
    assert "GCI_DIVERGENT" in div.flags
    assert div.score == Decimal("0")

    # Non-monotonic h
    bad_h = compute_roache_gci_3mesh("2.0", "1.5", "4.0", "102.0", "104.0", "110.0")
    assert bad_h.status == ConvergenceStatus.INSUFFICIENT_REFINEMENT
    assert "NON_MONOTONIC_MESH_SIZE" in bad_h.flags
    assert bad_h.score == Decimal("0")

    # r < 1.15 rejected
    small_r = compute_roache_gci_3mesh("1.0", "1.10", "1.21", "102.0", "102.4", "103.0")
    assert small_r.status == ConvergenceStatus.INSUFFICIENT_REFINEMENT
    assert "INSUFFICIENT_REFINEMENT_RATIO" in small_r.flags
    assert small_r.score == Decimal("0")

    # Exact constant mesh-independent solution
    const = compute_roache_gci_3mesh("1.0", "2.0", "4.0", "150.0", "150.0", "150.0")
    assert const.status == ConvergenceStatus.CONVERGED_MONOTONIC
    assert const.gci_fine_21 == Decimal("0.000000")
    assert const.score == B7_GCI_MAX_SCORE


def test_node_budget_routing_and_spdx_isolation() -> None:
    r_small = grade_node_budget_routing(4_304, "MSC_STUDENT")
    assert r_small.required_tier == RoutingTier.MSC_STUDENT_OR_OSS
    assert r_small.score == Decimal("20.00")

    r_mid_bad = grade_node_budget_routing(7_010, "MSC_STUDENT")
    assert r_mid_bad.required_tier == RoutingTier.ALTAIR_STUDENT_OR_OSS
    assert "NODE_BUDGET_VIOLATION" in r_mid_bad.flags
    assert r_mid_bad.score < Decimal("20.00")

    r_mid_ok = grade_node_budget_routing(33_603, "ALTAIR_STUDENT")
    assert r_mid_ok.required_tier == RoutingTier.ALTAIR_STUDENT_OR_OSS
    assert r_mid_ok.score == Decimal("20.00")

    r_big_altair_bad = grade_node_budget_routing(150_000, "ALTAIR_STUDENT")
    assert r_big_altair_bad.required_tier == RoutingTier.OSS_MYSTRAN_CALCULIX_OR_COMMERCIAL
    assert "NODE_BUDGET_VIOLATION" in r_big_altair_bad.flags

    r_mystran = grade_node_budget_routing(150_000, "MYSTRAN")
    assert r_mystran.spdx_license == "MIT"
    assert r_mystran.gpl_runtime_linked is False
    assert r_mystran.score == Decimal("20.00")

    r_ccx_ok = grade_node_budget_routing(150_000, "CALCULIX", gpl_runtime_linked=False)
    assert r_ccx_ok.spdx_license == "GPL-2.0-only"
    assert r_ccx_ok.score == Decimal("20.00")

    r_ccx_linked = grade_node_budget_routing(150_000, "CALCULIX", gpl_runtime_linked=True)
    assert "GPL_RUNTIME_LINKING_VIOLATION" in r_ccx_linked.flags
    assert r_ccx_linked.score == Decimal("12.00")

    r_ccx_noncli = grade_node_budget_routing(150_000, "CALCULIX", execution_mode="in_process_ffi")
    assert "GPL_CLI_BOUNDARY_VIOLATION" in r_ccx_noncli.flags

    r_doa_bad = grade_node_budget_routing(4_000, "MSC_STUDENT", is_commercial_doa=True)
    assert "STUDENT_LICENSE_COMMERCIAL_VIOLATION" in r_doa_bad.flags


def test_real_s4_to_s5_anchors_and_scoring_lift() -> None:
    expected_real = {
        "pipejnt": (4_368, 2_172, 4_304, 2_108, 64),
        "halter": (7_010, 3_707, 6_871, 3_568, 139),
        "nist_ftc09": (36_140, 17_536, 33_603, 16_675, 861),
        "nist_ctc03": (11_158, 5_128, 10_449, 4_926, 202),
    }
    assert len(REAL_S4_TO_S5_ANCHORS) == 4
    pairs = evaluate_real_s4_to_s5_pairs()
    assert len(pairs) == 4
    for row in pairs:
        s4n, s4t, s5n, s5t, removed = expected_real[row["mesh_id"]]
        assert (
            row["s4_nodes"],
            row["s4_tets"],
            row["s5_nodes"],
            row["s5_tets"],
            row["bad_tets_removed"],
        ) == (s4n, s4t, s5n, s5t, removed)
        assert row["s4_aborted"] is True
        assert row["s5_aborted"] is False
        assert row["s4_verdict"] == "BLOCK_OR_FAIL"
        assert row["s5_verdict"] == "PASS"
        assert Decimal(row["s4_score"]) == Decimal("0.00")
        assert Decimal(row["s5_score"]) > Decimal("130.00")
        assert Decimal(row["lift"]) == Decimal(row["s5_score"]) - Decimal(row["s4_score"])


def test_powered_dataset_audit_and_determinism() -> None:
    ds1 = build_b7_mesh_gci_benchmark_dataset()
    ds2 = build_b7_mesh_gci_benchmark_dataset()
    _assert_no_json_floats(ds1)
    assert ds1["case_count"] == 144
    assert len(ds1["cases"]) == 144
    assert ds1["cases_jcs_sha256"] == ds2["cases_jcs_sha256"]
    assert ds1["cases_jcs_sha256"] == sha256_jcs(ds1["cases"])
    assert len(ds1["cases_jcs_sha256"]) == 64
    assert ds1["compliance_notice"] == COMPLIANCE_NOTICE

    # Check exact 4 x 36 balance and grading agreement on every single case
    cat_counts: dict[str, int] = {}
    for c in ds1["cases"]:
        cat = c["category"]
        cat_counts[cat] = cat_counts.get(cat, 0) + 1
        art = c["artifact"]
        m_inp = MeshQualityInput(
            element_type=art["element_type"],
            min_scaled_jacobian=Decimal(art["min_scaled_jacobian"]),
            aspect_ratio=Decimal(art["aspect_ratio"]),
            skewness=Decimal(art["skewness"]),
            min_interior_angle_deg=Decimal(art["min_interior_angle_deg"]),
            max_interior_angle_deg=Decimal(art["max_interior_angle_deg"]),
            thickness_elements=int(art["thickness_elements"]),
            bending_dominated=bool(art["bending_dominated"]),
            cquad4_warpage_deg=Decimal("2.5")
            if art["element_type"] in {"CQUAD4", "MITC4+"}
            else None,
            cquad4_taper=Decimal("0.08") if art["element_type"] in {"CQUAD4", "MITC4+"} else None,
            hole_perimeter_nodes=int(art["hole_perimeter_nodes"]),
            fillet_chordal_ratio=Decimal(art["fillet_chordal_ratio"]),
            rbe_type=art["rbe_type"],
            rbe_on_flexible_area=bool(art["rbe_on_flexible_area"]),
            aborted_by_solver=bool(art.get("aborted_by_solver", False)),
        )
        rep = grade_mesh_and_gci(
            m_inp,
            art["gci_study"],
            node_count=int(art["node_count"]),
            solver=art["solver"],
            execution_mode=art["execution_mode"],
            gpl_runtime_linked=bool(art["gpl_runtime_linked"]),
        )
        if c["expected"] == "VALID_PASS":
            assert rep.verdict == "PASS", c["case_id"]
        else:
            assert rep.verdict == "BLOCK_OR_FAIL", c["case_id"]

    assert cat_counts == {cat.value: 36 for cat in MeshCategory}

    audit = run_full_benchmark_audit(ds1["cases"], min_per_category=36)
    assert audit.passed is True, audit.findings
    assert audit.critical_count == 0
    assert audit.high_count == 0


@settings(derandomize=True, deadline=None, max_examples=50)
@given(
    phi_exact=st.integers(min_value=50, max_value=500),
    coeff_num=st.integers(min_value=1, max_value=20),
    r_21_tenths=st.integers(min_value=13, max_value=25),
    r_32_tenths=st.integers(min_value=13, max_value=25),
)
def test_hypothesis_roache_gci_recovers_p2_and_exact_phi(
    phi_exact: int,
    coeff_num: int,
    r_21_tenths: int,
    r_32_tenths: int,
) -> None:
    r21 = Decimal(r_21_tenths) / Decimal("10")
    r32 = Decimal(r_32_tenths) / Decimal("10")
    h1 = Decimal("1")
    h2 = h1 * r21
    h3 = h2 * r32
    c = Decimal(coeff_num) / Decimal("10")
    phi0 = Decimal(phi_exact)
    p1 = phi0 + c * h1 * h1
    p2 = phi0 + c * h2 * h2
    p3 = phi0 + c * h3 * h3

    res = compute_roache_gci_3mesh(h1, h2, h3, p1, p2, p3)
    assert res.status == ConvergenceStatus.CONVERGED_MONOTONIC
    assert res.apparent_order_p is not None
    assert abs(res.apparent_order_p - Decimal("2.0")) < Decimal("0.00001")
    assert res.phi_ext_21 is not None
    assert abs(res.phi_ext_21 - phi0) < Decimal("0.0001")


@settings(derandomize=True, deadline=None, max_examples=50)
@given(
    ar_lo=st.integers(min_value=1, max_value=15),
    ar_delta=st.integers(min_value=0, max_value=15),
    skew_lo=st.integers(min_value=0, max_value=60),
    skew_delta=st.integers(min_value=0, max_value=35),
    hole_hi=st.integers(min_value=6, max_value=24),
    hole_drop=st.integers(min_value=0, max_value=6),
)
def test_hypothesis_mesh_score_monotonicity(
    ar_lo: int,
    ar_delta: int,
    skew_lo: int,
    skew_delta: int,
    hole_hi: int,
    hole_drop: int,
) -> None:
    better = evaluate_mesh_quality(
        _optimal_mesh_input(
            aspect_ratio=Decimal(ar_lo),
            skewness=Decimal(skew_lo) / Decimal("100"),
            hole_perimeter_nodes=hole_hi,
        )
    )
    worse = evaluate_mesh_quality(
        _optimal_mesh_input(
            aspect_ratio=Decimal(ar_lo + ar_delta),
            skewness=Decimal(skew_lo + skew_delta) / Decimal("100"),
            hole_perimeter_nodes=hole_hi - hole_drop,
        )
    )
    assert better.score >= worse.score
