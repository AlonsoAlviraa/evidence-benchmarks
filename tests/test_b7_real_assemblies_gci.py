"""Tests for B7-REAL-ASSEMBLIES-GCI v1.0.0 ([B7-LABS-1]).

Verifies:
  1. Pure decimal.Decimal AST purity (zero float/complex/math/numpy/network/SUT imports).
  2. Verbatim compliance notice, gemini-4-neon exclusion, MYSTRAN=MIT, CalculiX=GPL-2.0-only CLI.
  3. All 6 real multi-body STEP AP242 files audited live through audit_real_step_ap242_stream.
  4. Real >=10k and >=100k node MYSTRAN (.bdf) & CalculiX (.inp) stream parity.
  5. Exact pure-Decimal 3D element Jacobians (C3D20R, C3D10, CQUAD4) and inversion detection.
  6. Automated CAD defeaturing rules (D1..D5) and structural-feature preservation.
  7. C3D10 vs C3D20R vs CQUAD4 element trade-off matrix (and C3D4 bending block).
  8. Multi-body physical BC validator (6-DOF RBM, RBE2 stiffening, NIST CTC03 OOP trap).
  9. Automated closed-loop 3-mesh Roache Richardson GCI across all 6 assemblies:
     0 negative Jacobians, 0 unphysical BCs, r >= 1.25, monotonic p, asymptotic range
     [0.90, 1.10], GCI_21_fine <= 2.0%, fine nodes >= 100k.
 10. Powered 6 x 36 = 216-case benchmark audit (0 CRITICAL / 0 HIGH, CP95_hi <= 0.1000).
 11. CLI ``run-b7-real-assemblies`` end-to-end execution.

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import ast
import json
from dataclasses import replace
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.cli import main as cli_main
from evidence_benchmarks.integrity_auditor import run_full_benchmark_audit
from evidence_benchmarks.provenance import canonical_jcs_bytes, sha256_jcs
from evidence_benchmarks.suites.b6_real_corpus_auditor import (
    audit_real_calculix_inp_stream,
    audit_real_nastran_bdf_stream,
    audit_real_step_ap242_stream,
)
from evidence_benchmarks.suites.b7_mesh_gci_grader import (
    ConvergenceStatus,
    compute_roache_gci_3mesh,
)
from evidence_benchmarks.suites.b7_real_assemblies_gci import (
    ASSEMBLIES_BY_ID,
    ASYMP_RANGE_HIGH,
    ASYMP_RANGE_LOW,
    B7_REAL_ASSEMBLIES_SUITE_ID,
    B7_REAL_ASSEMBLIES_VERSION,
    FINE_TARGET_NODES,
    MAX_CLEAN_GCI_FINE_PCT,
    MAX_CP95_UPPER_POWERED,
    MIN_CLEAN_NODES,
    MIN_REFINEMENT_RATIO,
    POLICY_EXCLUDED_MODELS,
    REAL_MULTIBODY_ASSEMBLIES,
    SOLVER_SPDX_GOVERNANCE,
    ElementApplicability,
    RealAssemblyCategory,
    audit_assembly_mesh_jacobians,
    auto_defeature_assembly,
    build_b7_real_assemblies_dataset,
    compare_element_formulations,
    evaluate_defeaturing_rules,
    evaluate_element_tradeoff,
    evaluate_real_assembly_case,
    generate_parametric_calculix_inp_lines,
    generate_parametric_mystran_bdf_lines,
    generate_step_ap242_lines,
    run_automated_3mesh_gci_loop,
    run_b7_real_assemblies_suite,
    validate_multibody_bcs,
    verify_hex20_cell_jacobian,
    verify_quad4_cell_jacobian,
    verify_tet10_cell_jacobian,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
SUITE_PATH = REPO_ROOT / "src" / "evidence_benchmarks" / "suites" / "b7_real_assemblies_gci.py"
SCRIPT_PATH = REPO_ROOT / "scripts" / "generate_b7_real_assemblies_corpus.py"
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
        if isinstance(node, ast.Constant) and isinstance(node.value, (float, complex)):
            violations.append(f"{path.name}:{node.lineno}: float/complex literal {node.value!r}")
        elif (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "float"
        ):
            violations.append(f"{path.name}:{node.lineno}: float() call")
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.split(".")[0] in FORBIDDEN_IMPORTS:
                    violations.append(f"{path.name}:{node.lineno}: forbidden import {alias.name}")
        elif (
            isinstance(node, ast.ImportFrom)
            and node.module
            and node.module.split(".")[0] in FORBIDDEN_IMPORTS
        ):
            violations.append(f"{path.name}:{node.lineno}: forbidden from-import {node.module}")
    return violations


def _assert_no_json_floats(payload: Any, path: str = "$") -> None:
    if isinstance(payload, float):
        raise AssertionError(f"JSON float forbidden at {path}: {payload!r}")
    if isinstance(payload, dict):
        for k, v in payload.items():
            _assert_no_json_floats(v, f"{path}.{k}")
    elif isinstance(payload, list):
        for idx, item in enumerate(payload):
            _assert_no_json_floats(item, f"{path}[{idx}]")


def test_ast_purity_governance_and_compliance_notice() -> None:
    assert _check_ast_purity(SUITE_PATH) == []
    assert _check_ast_purity(SCRIPT_PATH) == []
    assert _check_ast_purity(TEST_PATH) == []
    assert (
        COMPLIANCE_NOTICE == "This tool assists a human reviewer. It does not determine compliance."
    )
    assert B7_REAL_ASSEMBLIES_SUITE_ID == "B7-REAL-ASSEMBLIES-GCI"
    assert B7_REAL_ASSEMBLIES_VERSION == "1.0.0"
    assert "gemini-4-neon" in POLICY_EXCLUDED_MODELS
    assert SOLVER_SPDX_GOVERNANCE["MYSTRAN"]["spdx_license"] == "MIT"
    assert SOLVER_SPDX_GOVERNANCE["CALCULIX"]["spdx_license"] == "GPL-2.0-only"
    assert SOLVER_SPDX_GOVERNANCE["CALCULIX"]["execution_mode"] == "external_cli_only"
    assert SOLVER_SPDX_GOVERNANCE["CALCULIX"]["gpl_runtime_linked"] is False


def test_all_six_real_multibody_step_ap242_streams_pass_auditor() -> None:
    assert len(REAL_MULTIBODY_ASSEMBLIES) == 6
    for spec in REAL_MULTIBODY_ASSEMBLIES:
        assert len(spec.bodies) >= 3
        rep = audit_real_step_ap242_stream(
            generate_step_ap242_lines(spec),
            label=spec.assembly_id,
            measure_tracemalloc=False,
        )
        assert rep.passed is True, (spec.assembly_id, rep.triggered_codes)
        assert rep.iso_10303_21_header is True
        assert rep.iso_10303_21_footer is True
        assert rep.step_schema == "AP242"
        assert rep.declared_length_unit == "MILLIMETRE"
        assert rep.manifold_solid_breps == len(spec.bodies)
        assert rep.geometric_tolerances >= 3
        assert rep.datums >= 1


def test_parametric_10k_and_100k_node_mystran_and_calculix_streams() -> None:
    # 1. MYSTRAN >= 10k nodes (CQUAD4 thin-wall wing rib)
    rib = ASSEMBLIES_BY_ID["ASM04_NAFEMS_ZSECTION_WING_RIB"]
    bdf_12k = audit_real_nastran_bdf_stream(
        generate_parametric_mystran_bdf_lines(rib, target_nodes=12_000, element_type="CQUAD4"),
        label="ASM04_12K_BDF",
        measure_tracemalloc=False,
    )
    assert bdf_12k.passed is True, bdf_12k.triggered_codes
    assert bdf_12k.node_count >= 12_000
    assert bdf_12k.duplicate_grid_ids == 0
    assert bdf_12k.invalid_grid_ids == 0
    assert bdf_12k.rbe3_count >= 1
    assert bdf_12k.rbe2_count == 0

    # 2. CalculiX >= 100k nodes (C3D20R NAFEMS LE10 multi-body solid!)
    le10 = ASSEMBLIES_BY_ID["ASM01_NAFEMS_LE10_ELLIPTIC_PLATE"]
    inp_100k = audit_real_calculix_inp_stream(
        generate_parametric_calculix_inp_lines(le10, target_nodes=102_000, element_type="C3D20R"),
        label="ASM01_102K_INP",
        measure_tracemalloc=False,
    )
    assert inp_100k.passed is True, inp_100k.triggered_codes
    assert inp_100k.node_count >= 102_000
    assert inp_100k.duplicate_node_ids == 0
    assert inp_100k.invalid_node_ids == 0
    assert inp_100k.non_finite_hits == 0
    assert inp_100k.element_counts.get("C3D20R", 0) > 0

    # 3. CalculiX >= 14k nodes (C3D10 SimJEB cast bracket)
    simjeb = ASSEMBLIES_BY_ID["ASM02_SIMJEB_BRACKET_CLEVIS_BOLT"]
    inp_14k = audit_real_calculix_inp_stream(
        generate_parametric_calculix_inp_lines(simjeb, target_nodes=14_500, element_type="C3D10"),
        label="ASM02_14K_C3D10",
        measure_tracemalloc=False,
    )
    assert inp_14k.passed is True
    assert inp_14k.node_count >= 14_500
    assert inp_14k.element_counts.get("C3D10", 0) > 0


def test_exact_pure_decimal_3d_jacobians_and_inversion_detection() -> None:
    d0 = Decimal("0")
    d2 = Decimal("2")
    # Clean unit-scaled C3D20R cube -> Jacobian == 1.0
    cube = (
        (d0, d0, d0),
        (d2, d0, d0),
        (d2, d2, d0),
        (d0, d2, d0),
        (d0, d0, d2),
        (d2, d0, d2),
        (d2, d2, d2),
        (d0, d2, d2),
    )
    ok_hex = verify_hex20_cell_jacobian(cube)
    assert ok_hex.is_inverted is False
    assert ok_hex.min_scaled_jacobian == Decimal("1.000000")

    # Inverted C3D20R (swapped top/bottom z faces) -> negative Jacobian
    inv_cube = (*cube[4:], *cube[:4])
    bad_hex = verify_hex20_cell_jacobian(inv_cube)
    assert bad_hex.is_inverted is True
    assert bad_hex.min_scaled_jacobian < d0
    assert "MESH_NEGATIVE_JACOBIAN" in bad_hex.flags

    # Clean C3D10 vs curved mid-side node shift > 0.25 inverting Jacobian
    tet = ((d0, d0, d0), (d2, d0, d0), (d0, d2, d0), (d0, d0, d2))
    ok_tet = verify_tet10_cell_jacobian(tet, midside_shift_ratio=Decimal("0.02"))
    assert ok_tet.is_inverted is False
    assert ok_tet.min_scaled_jacobian > Decimal("0.50")

    bad_tet_mid = verify_tet10_cell_jacobian(tet, midside_shift_ratio=Decimal("0.30"))
    assert bad_tet_mid.is_inverted is True
    assert "MESH_NEGATIVE_JACOBIAN" in bad_tet_mid.flags

    # Clean planar CQUAD4 vs bowtie inverted CQUAD4
    quad = ((d0, d0, d0), (d2, d0, d0), (d2, d2, d0), (d0, d2, d0))
    ok_quad = verify_quad4_cell_jacobian(quad)
    assert ok_quad.is_inverted is False
    assert ok_quad.min_scaled_jacobian == Decimal("1.000000")
    assert ok_quad.warpage_deg == Decimal("0.00")

    bowtie = ((d0, d0, d0), (d2, d2, d0), (d2, d0, d0), (d0, d2, d0))
    bad_quad = verify_quad4_cell_jacobian(bowtie)
    assert bad_quad.is_inverted is True
    assert "MESH_NEGATIVE_JACOBIAN" in bad_quad.flags

    # Parametric assembly Jacobian audit detects injected inverted elements
    le10 = ASSEMBLIES_BY_ID["ASM01_NAFEMS_LE10_ELLIPTIC_PLATE"]
    clean_aud = audit_assembly_mesh_jacobians(le10, "C3D20R", target_nodes=12_000)
    assert clean_aud.passed is True
    assert clean_aud.negative_jacobian_count == 0
    assert clean_aud.node_count >= 12_000

    bad_aud = audit_assembly_mesh_jacobians(
        le10,
        "C3D20R",
        target_nodes=12_000,
        inject_inverted_count=3,
    )
    assert bad_aud.passed is False
    assert bad_aud.negative_jacobian_count == 3


def test_automated_defeaturing_rules_preserve_structural_and_remove_cosmetic() -> None:
    simjeb = ASSEMBLIES_BY_ID["ASM02_SIMJEB_BRACKET_CLEVIS_BOLT"]
    clean = auto_defeature_assembly(simjeb)
    assert clean.passed is True
    assert "F1_PART_NO_EMBOSS" in clean.removed_cosmetic_ids
    assert "F2_COSMETIC_BLEND" in clean.removed_cosmetic_ids
    assert "F3_DRAIN_VENT_HOLE" in clean.removed_cosmetic_ids
    assert "F4_ROOT_TRANSITION_FILLET" in clean.preserved_structural_ids
    assert "F5_MOUNT_BOLT_HOLES_4X" in clean.preserved_structural_ids
    assert clean.volume_drift_ratio <= Decimal("0.0200")

    # Removing structural root fillet MUST be blocked!
    bad_fillet = evaluate_defeaturing_rules(
        simjeb,
        removed_feature_ids=["F1_PART_NO_EMBOSS", "F2_COSMETIC_BLEND", "F4_ROOT_TRANSITION_FILLET"],
    )
    assert bad_fillet.passed is False
    assert "DEFEATURE_REMOVED_STRUCTURAL_FILLET" in bad_fillet.flags

    # Removing structural bolt holes MUST be blocked!
    bad_hole = evaluate_defeaturing_rules(
        simjeb,
        removed_feature_ids=["F1_PART_NO_EMBOSS", "F5_MOUNT_BOLT_HOLES_4X"],
    )
    assert bad_hole.passed is False
    assert "DEFEATURE_REMOVED_LOAD_BEARING_HOLE" in bad_hole.flags

    # Excessive volume drift (> 2%) MUST be blocked!
    bad_vol = evaluate_defeaturing_rules(
        simjeb,
        removed_feature_ids=list(clean.removed_cosmetic_ids),
        volume_drift_override=Decimal("0.0450"),
    )
    assert bad_vol.passed is False
    assert "DEFEATURE_EXCESSIVE_VOLUME_DRIFT" in bad_vol.flags


def test_element_tradeoff_c3d10_vs_c3d20r_vs_cquad4_and_c3d4_block() -> None:
    # Thick swept solid (NAFEMS LE11): C3D20R optimal, CQUAD4 blocked, C3D4 blocked
    le11 = ASSEMBLIES_BY_ID["ASM06_NAFEMS_LE11_SOLID_CYLINDER_FLANGE"]
    cmp_le11 = compare_element_formulations(le11)
    assert cmp_le11["recommended_element"] == "C3D20R"
    assert cmp_le11["candidates"]["CQUAD4"]["applicability"] == "BLOCKED"
    assert "CQUAD4_ON_THICK_3D_SOLID" in cmp_le11["candidates"]["CQUAD4"]["flags"]
    assert cmp_le11["candidates"]["C3D4"]["applicability"] == "BLOCKED"

    # Organic cast bracket (SimJEB): C3D10 optimal, C3D20R suboptimal (not swept hex-mappable)
    simjeb = ASSEMBLIES_BY_ID["ASM02_SIMJEB_BRACKET_CLEVIS_BOLT"]
    cmp_simjeb = compare_element_formulations(simjeb)
    assert cmp_simjeb["recommended_element"] == "C3D10"
    assert cmp_simjeb["candidates"]["C3D10"]["applicability"] == "OPTIMAL"
    assert "C3D20R_DEGENERATE_COLLAPSE" in cmp_simjeb["candidates"]["C3D20R"]["flags"]

    # Thin-walled Z-section wing rib: CQUAD4 optimal, C3D4 blocked
    rib = ASSEMBLIES_BY_ID["ASM04_NAFEMS_ZSECTION_WING_RIB"]
    cmp_rib = compare_element_formulations(rib)
    assert cmp_rib["recommended_element"] == "CQUAD4"
    assert cmp_rib["candidates"]["CQUAD4"]["applicability"] == "OPTIMAL"
    assert "C3D4_SHEAR_LOCKING_BENDING" in cmp_rib["candidates"]["C3D4"]["flags"]

    # C3D20R excessive hourglass energy blocked
    hg_bad = evaluate_element_tradeoff(
        le11,
        "C3D20R",
        hourglass_energy_ratio=Decimal("0.0900"),
    )
    assert hg_bad.applicability == ElementApplicability.BLOCKED
    assert "C3D20R_HOURGLASS_ENERGY_EXCESS" in hg_bad.flags


def test_multibody_bc_validator_catches_unphysical_traps() -> None:
    ctc03 = ASSEMBLIES_BY_ID["ASM05_NIST_CTC03_SHEET_FRAME_SPLICE"]
    ok_bc = validate_multibody_bcs(ctc03.assembly_id, ctc03.default_bc)
    assert ok_bc.passed is True
    assert ok_bc.unphysical_bc_count == 0

    # NIST CTC03 DIR=3 out-of-plane 5000 N overload trap
    oop_trap = replace(
        ctc03.default_bc,
        unphysical_thin_sheet_oop_trap=True,
        predicted_u_max_mm=Decimal("13882.57"),
        predicted_sigma_vm_mpa=Decimal("53682.47"),
    )
    bad_oop = validate_multibody_bcs(ctc03.assembly_id, oop_trap)
    assert bad_oop.passed is False
    assert "BC_UNPHYSICAL_LOAD_DIRECTION_OR_MAGNITUDE" in bad_oop.flags

    # Unconstrained RBM + disconnected body + RBE2 stiffening
    bad_multi = validate_multibody_bcs(
        ctc03.assembly_id,
        replace(
            ctc03.default_bc,
            constrained_rbm_dofs=(1, 2, 3),
            disconnected_body_count=1,
            rbe_type="RBE2",
            rbe_on_flexible_area=True,
        ),
    )
    assert bad_multi.passed is False
    assert bad_multi.unphysical_bc_count >= 3
    assert "BC_UNCONSTRAINED_RBM" in bad_multi.flags
    assert "BC_DISCONNECTED_MULTIBODY_MECHANISM" in bad_multi.flags
    assert "BC_RBE2_SPURIOUS_STIFFENING" in bad_multi.flags


def test_automated_3mesh_gci_loop_converges_clean_on_all_six_assemblies() -> None:
    for spec in REAL_MULTIBODY_ASSEMBLIES:
        rep = run_automated_3mesh_gci_loop(spec, require_100k_fine_nodes=True)
        _assert_no_json_floats(rep.to_dict())
        assert rep.converged is True, (spec.assembly_id, rep.flags)
        assert rep.step_audit_passed is True
        assert rep.defeaturing_passed is True
        assert rep.bc_validation_passed is True
        assert rep.unphysical_bc_count == 0
        assert rep.final_negative_jacobians == 0
        assert rep.gpl_runtime_linked is False
        assert rep.execution_mode == "external_cli_only"
        assert rep.final_node_triplet[0] >= FINE_TARGET_NODES
        assert rep.final_node_triplet[2] >= MIN_CLEAN_NODES
        gci = rep.final_gci_result
        assert gci.status == ConvergenceStatus.CONVERGED_MONOTONIC
        assert gci.r_21 is not None and gci.r_21 >= MIN_REFINEMENT_RATIO
        assert gci.r_32 is not None and gci.r_32 >= MIN_REFINEMENT_RATIO
        assert gci.apparent_order_p is not None
        assert Decimal("0.50") <= gci.apparent_order_p <= Decimal("4.00")
        assert gci.in_asymptotic_range is True
        assert gci.asymptotic_range_ratio is not None
        assert ASYMP_RANGE_LOW <= gci.asymptotic_range_ratio <= ASYMP_RANGE_HIGH
        assert gci.gci_fine_21_pct is not None
        assert gci.gci_fine_21_pct <= MAX_CLEAN_GCI_FINE_PCT

    # Verify fail-closed behavior when structural fillet is wrongly removed (singularity)
    simjeb = ASSEMBLIES_BY_ID["ASM02_SIMJEB_BRACKET_CLEVIS_BOLT"]
    bad_def = evaluate_defeaturing_rules(
        simjeb,
        removed_feature_ids=["F1_PART_NO_EMBOSS", "F4_ROOT_TRANSITION_FILLET"],
    )
    failed_loop = run_automated_3mesh_gci_loop(simjeb, defeature_override=bad_def)
    assert failed_loop.converged is False
    assert "DEFEATURE_REMOVED_STRUCTURAL_FILLET" in failed_loop.flags
    assert failed_loop.final_gci_result.status == ConvergenceStatus.DIVERGENT


def test_powered_216_case_dataset_zero_crit_zero_high_and_cp95_bounds() -> None:
    ds1 = build_b7_real_assemblies_dataset()
    ds2 = build_b7_real_assemblies_dataset()
    _assert_no_json_floats(ds1)
    assert ds1["case_count"] == 216
    assert len(ds1["cases"]) == 216
    assert ds1["cases_jcs_sha256"] == ds2["cases_jcs_sha256"]
    assert ds1["cases_jcs_sha256"] == sha256_jcs(ds1["cases"])
    assert ds1["compliance_notice"] == COMPLIANCE_NOTICE

    cat_counts: dict[str, int] = {}
    for rec in ds1["cases"]:
        cat = str(rec["category"])
        cat_counts[cat] = cat_counts.get(cat, 0) + 1
        ev = evaluate_real_assembly_case(rec["artifact"])
        if rec["expected"] == "VALID_PASS":
            assert ev.verdict == "PASS", (rec["case_id"], ev.triggered_flags)
            assert ev.gci_fine_21_pct is not None and ev.gci_fine_21_pct <= MAX_CLEAN_GCI_FINE_PCT
            assert ev.unphysical_bc_count == 0
        else:
            assert ev.verdict == "BLOCK_OR_FAIL", rec["case_id"]
    assert cat_counts == {c.value: 36 for c in RealAssemblyCategory}

    audit = run_full_benchmark_audit(
        ds1["cases"],
        unit_pairs=(("MPa", "N/mm^2"), ("mm", "mm")),
        min_per_category=36,
    )
    assert audit.passed is True, audit.findings
    assert audit.critical_count == 0
    assert audit.high_count == 0

    summary, _ = run_b7_real_assemblies_suite()
    _assert_no_json_floats(summary.to_dict())
    canonical_jcs_bytes(summary.to_dict())
    assert summary.all_gates_passed is True
    assert summary.assemblies_converged_clean == 6
    assert summary.max_clean_gci_fine_21_pct <= MAX_CLEAN_GCI_FINE_PCT
    assert summary.total_final_negative_jacobians == 0
    assert summary.total_final_unphysical_bcs == 0
    assert summary.exact_verdict_matches == 216
    assert summary.urup_total == Decimal("0.0000")
    assert summary.over_block_rate == Decimal("0.0000")
    assert summary.cp95_hi_overall_traps <= MAX_CP95_UPPER_POWERED
    for cat_hi in summary.per_category_cp95_hi.values():
        assert cat_hi <= MAX_CP95_UPPER_POWERED


def test_cli_run_b7_real_assemblies_returns_zero(capsys: pytest.CaptureFixture[str]) -> None:
    rc = cli_main(["run-b7-real-assemblies"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    _assert_no_json_floats(out)
    assert out["suite_id"] == B7_REAL_ASSEMBLIES_SUITE_ID
    assert out["all_gates_passed"] is True
    assert out["compliance_notice"] == COMPLIANCE_NOTICE


@settings(derandomize=True, deadline=None, max_examples=40)
@given(
    phi0_int=st.integers(min_value=50, max_value=600),
    r21_hundredths=st.integers(min_value=125, max_value=200),
    r32_hundredths=st.integers(min_value=125, max_value=200),
)
def test_hypothesis_strict_r125_roache_gci_monotonic_order_p(
    phi0_int: int,
    r21_hundredths: int,
    r32_hundredths: int,
) -> None:
    r21 = Decimal(r21_hundredths) / Decimal("100")
    r32 = Decimal(r32_hundredths) / Decimal("100")
    h1 = Decimal("1.0")
    h2 = h1 * r21
    h3 = h2 * r32
    phi0 = Decimal(phi0_int)
    c = phi0 * Decimal("0.0015")
    p1 = phi0 + c * h1 * h1
    p2 = phi0 + c * h2 * h2
    p3 = phi0 + c * h3 * h3

    res = compute_roache_gci_3mesh(
        h1,
        h2,
        h3,
        p1,
        p2,
        p3,
        min_refinement_ratio=MIN_REFINEMENT_RATIO,
        asymp_low=ASYMP_RANGE_LOW,
        asymp_high=ASYMP_RANGE_HIGH,
    )
    assert res.status == ConvergenceStatus.CONVERGED_MONOTONIC
    assert res.apparent_order_p is not None
    assert abs(res.apparent_order_p - Decimal("2.0")) < Decimal("0.0001")
    assert res.in_asymptotic_range is True
    assert res.gci_fine_21_pct is not None and res.gci_fine_21_pct <= MAX_CLEAN_GCI_FINE_PCT


def test_committed_disk_corpus_manifest_and_sha256_parity() -> None:
    import hashlib

    corpus_dir = REPO_ROOT / "datasets" / "b7_real_assemblies"
    manifest_path = corpus_dir / "manifest.json"
    assert manifest_path.is_file(), f"Missing generated corpus manifest: {manifest_path}"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    _assert_no_json_floats(manifest)
    assert manifest["compliance_notice"] == COMPLIANCE_NOTICE
    assert manifest["suite_id"] == B7_REAL_ASSEMBLIES_SUITE_ID
    assert len(manifest["step_ap242_files"]) == 6
    assert len(manifest["parametric_decks"]) == 4

    for rec in manifest["step_ap242_files"]:
        fpath = corpus_dir / rec["relpath"]
        assert fpath.is_file(), f"Missing STEP file: {fpath}"
        digest = hashlib.sha256(fpath.read_bytes()).hexdigest()
        assert digest == rec["sha256"]
        with fpath.open("r", encoding="utf-8") as fh:
            aud = audit_real_step_ap242_stream(
                (line.rstrip("\r\n") for line in fh),
                label=rec["assembly_id"],
                measure_tracemalloc=False,
            )
        assert aud.passed is True
        assert aud.step_schema == "AP242"
        assert aud.manifold_solid_breps == rec["manifold_solid_breps"]

    for rec in manifest["parametric_decks"]:
        fpath = corpus_dir / rec["relpath"]
        assert fpath.is_file(), f"Missing deck file: {fpath}"
        digest = hashlib.sha256(fpath.read_bytes()).hexdigest()
        assert digest == rec["sha256"]
        with fpath.open("r", encoding="utf-8") as fh:
            lines = (line.rstrip("\r\n") for line in fh)
            if rec["solver"] == "MYSTRAN":
                aud_bdf = audit_real_nastran_bdf_stream(
                    lines, label=rec["relpath"], measure_tracemalloc=False
                )
                assert aud_bdf.passed is True
                assert aud_bdf.node_count == rec["node_count"]
                assert aud_bdf.node_count >= 10_000
            else:
                aud_inp = audit_real_calculix_inp_stream(
                    lines, label=rec["relpath"], measure_tracemalloc=False
                )
                assert aud_inp.passed is True
                assert aud_inp.node_count == rec["node_count"]
                assert aud_inp.node_count >= 10_000
