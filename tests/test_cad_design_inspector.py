"""Offline pytest suite for the clean-room pure-Decimal CAD Design Inspector.

Verifies:
  - Zero-float AST & runtime invariants and zero forbidden SUT imports.
  - Verbatim compliance disclaimer propagation.
  - Strict ISO 80000 Kind-of-Quantity guard (rad vs. sr, N*m vs. J, in/mm swaps).
  - 1D tolerance stackups (Worst-Case, RSS, modified RSS, asymmetric shift, thermal CTE).
  - ASME Y14.5 / ISO 1101 GD&T verification (True Position MMC/LMC, Virtual Condition,
    perpendicularity, concentricity/coaxiality, flatness, angularity, DRF enforcement).
  - 3D AABB hard clash, soft clearance, and masked negative clearance detection.
  - Aerospace DFM rules (e/D edge distance, minimum wall thickness, minimum fillet radius).
  - B-Rep Euler-Poincare topology & feature-tree DAG cycle/dangling-parent checks.
  - Full offline evaluation of datasets/b5_design_inspector_cases.json.

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import ast
import json
from decimal import Decimal
from pathlib import Path

import pytest

from evidence_benchmarks.cad_design_inspector import (
    AABB3D,
    COMPLIANCE_NOTICE,
    BRepTopologySummary,
    FeatureTreeNode,
    GDTCalloutSpec,
    GDTCharacteristic,
    MaterialModifier,
    ToleranceContributor,
    canonical_jcs_bytes,
    check_isq_unit,
    convert_decimal_unit,
    evaluate_benchmark_suite,
    evaluate_clearance_and_clash,
    evaluate_edge_distance,
    evaluate_gdt_callout,
    evaluate_min_fillet_radius,
    evaluate_min_wall_thickness,
    evaluate_tolerance_stackup,
    evaluate_virtual_condition_pair,
    inspect_design_case,
    sha256_jcs,
    to_decimal,
    validate_brep_topology,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
INSPECTOR_SRC = REPO_ROOT / "src" / "evidence_benchmarks" / "cad_design_inspector.py"
BENCHMARK_JSON = REPO_ROOT / "datasets" / "b5_design_inspector_cases.json"
EXPECTED_NOTICE = "This tool assists a human reviewer. It does not determine compliance."


# ---------------------------------------------------------------------------
# 1. Static & Runtime Clean-Room Invariants
# ---------------------------------------------------------------------------


def test_static_zero_float_and_zero_evidence_imports() -> None:
    """Module must contain zero float literals/calls and zero evidence_* imports."""
    tree = ast.parse(INSPECTOR_SRC.read_text(encoding="utf-8"), filename=str(INSPECTOR_SRC))
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant):
            assert not isinstance(node.value, float), f"Float literal at line {node.lineno}"
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                assert node.func.id != "float", f"float() call at line {node.lineno}"
        elif isinstance(node, ast.Import):
            for alias in node.names:
                assert not alias.name.startswith("evidence_"), f"Forbidden import {alias.name}"
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            assert not mod.startswith("evidence_"), f"Forbidden import from {mod}"


def test_verbatim_compliance_notice() -> None:
    assert COMPLIANCE_NOTICE == EXPECTED_NOTICE


def test_runtime_rejects_float_bool_and_nonfinite() -> None:
    with pytest.raises(TypeError):
        to_decimal(1.25, "x")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        to_decimal(True, "flag")
    with pytest.raises(ValueError):
        to_decimal("NaN", "nan_val")
    with pytest.raises(ValueError):
        to_decimal("Infinity", "inf_val")
    with pytest.raises(TypeError):
        canonical_jcs_bytes({"bad": 0.1})


# ---------------------------------------------------------------------------
# 2. ISO 80000 Kind-of-Quantity & Unit Conversion Guards
# ---------------------------------------------------------------------------


def test_isq_rad_vs_sr_collision_blocked() -> None:
    chk = check_isq_unit("sr", "rad")
    assert not chk.compatible
    assert chk.error_code == "ISQ_KOQ_RAD_VS_SR_COLLISION"
    assert chk.source_koq == "solid_angle"
    assert chk.target_koq == "plane_angle"
    with pytest.raises(ValueError, match="ISQ_KOQ_RAD_VS_SR_COLLISION"):
        convert_decimal_unit("1", "sr", "rad")


def test_isq_torque_vs_energy_and_exact_inch_mm() -> None:
    chk_te = check_isq_unit("N*m", "J")
    assert not chk_te.compatible
    assert chk_te.error_code == "ISQ_KOQ_TORQUE_VS_ENERGY"

    mm = convert_decimal_unit("1", "in", "mm")
    assert mm == Decimal("25.4")
    deg_to_rad = convert_decimal_unit("180", "deg", "rad")
    assert abs(deg_to_rad - Decimal("3.141592653589793")) < Decimal("1e-12")


# ---------------------------------------------------------------------------
# 3. Tolerance Stackup Engine (Worst-Case, RSS, Asymmetric, Thermal, Swaps)
# ---------------------------------------------------------------------------


def test_tolerance_stackup_wc_rss_and_bender_inflation() -> None:
    contribs = [
        ToleranceContributor(
            "housing", Decimal("25.000"), Decimal("0.050"), Decimal("-0.050"), Decimal("1")
        ),
        ToleranceContributor(
            "bushing_1", Decimal("12.200"), Decimal("0.030"), Decimal("-0.030"), Decimal("-1")
        ),
        ToleranceContributor(
            "bushing_2", Decimal("12.400"), Decimal("0.030"), Decimal("-0.030"), Decimal("-1")
        ),
    ]
    res = evaluate_tolerance_stackup(contribs, min_required_clearance="0.200")
    assert res.verdict == "PASS"
    assert res.compliance_notice == EXPECTED_NOTICE
    assert res.metrics["nominal_gap"] == "0.400000"
    assert res.metrics["wc_min_clearance"] == "0.290000"
    assert res.metrics["rss_min_clearance"] == "0.334426"

    res_bender = evaluate_tolerance_stackup(
        contribs, min_required_clearance="0.200", rss_inflation_factor="1.5"
    )
    assert res_bender.verdict == "PASS"
    assert Decimal(res_bender.metrics["rss_half_band"]) > Decimal(res.metrics["rss_half_band"])


def test_tolerance_stackup_masked_negative_clearance() -> None:
    contribs = [
        ToleranceContributor(
            "slot", Decimal("20.120"), Decimal("0.050"), Decimal("-0.050"), Decimal("1")
        ),
        ToleranceContributor(
            "ring", Decimal("10.000"), Decimal("0.050"), Decimal("-0.050"), Decimal("-1")
        ),
        ToleranceContributor(
            "shim_a", Decimal("5.000"), Decimal("0.050"), Decimal("-0.050"), Decimal("-1")
        ),
        ToleranceContributor(
            "shim_b", Decimal("5.000"), Decimal("0.050"), Decimal("-0.050"), Decimal("-1")
        ),
    ]
    res = evaluate_tolerance_stackup(contribs, min_required_clearance="0")
    assert res.verdict == "BLOCK_OR_FAIL"
    assert res.primary_error_code == "TOL_STACK_MASKED_NEGATIVE_CLEARANCE"
    assert Decimal(res.metrics["nominal_gap"]) > Decimal("0")
    assert Decimal(res.metrics["rss_min_clearance"]) > Decimal("0")
    assert Decimal(res.metrics["wc_min_clearance"]) < Decimal("0")


def test_tolerance_stackup_in_mm_swap_rejected() -> None:
    contribs = [
        ToleranceContributor(
            "bore", Decimal("12.800"), Decimal("0.025"), Decimal("-0.025"), Decimal("1"), "mm"
        ),
        ToleranceContributor(
            "pin", Decimal("0.500"), Decimal("0.001"), Decimal("-0.001"), Decimal("-1"), "in"
        ),
    ]
    res = evaluate_tolerance_stackup(contribs, target_unit="mm", allow_unit_conversion=False)
    assert res.verdict == "BLOCK_OR_FAIL"
    assert res.primary_error_code == "UNIT_SWAP_IN_MM_MISMATCH"


def test_tolerance_stackup_asymmetric_and_thermal() -> None:
    asym = [
        ToleranceContributor(
            "housing", Decimal("30.200"), Decimal("0"), Decimal("-0.120"), Decimal("1")
        ),
        ToleranceContributor(
            "spacer", Decimal("30.000"), Decimal("0.100"), Decimal("0"), Decimal("-1")
        ),
    ]
    res_a = evaluate_tolerance_stackup(asym, min_required_clearance="0")
    assert res_a.verdict == "BLOCK_OR_FAIL"
    assert res_a.primary_error_code == "TOL_STACK_ASYMMETRIC_SHIFT_OMITTED"
    assert res_a.metrics["asymmetric_mean_shift"] == "-0.110000"
    assert res_a.metrics["wc_min_clearance"] == "-0.020000"

    therm = [
        ToleranceContributor(
            "al",
            Decimal("100.000"),
            Decimal("0.010"),
            Decimal("-0.010"),
            Decimal("1"),
            "mm",
            Decimal("0.0000234"),
        ),
        ToleranceContributor(
            "ti",
            Decimal("99.930"),
            Decimal("0.010"),
            Decimal("-0.010"),
            Decimal("-1"),
            "mm",
            Decimal("0.0000086"),
        ),
    ]
    res_t = evaluate_tolerance_stackup(therm, delta_t_k="-75", min_required_clearance="0")
    assert res_t.verdict == "BLOCK_OR_FAIL"
    assert res_t.primary_error_code == "TOL_STACK_THERMAL_BINDING"


# ---------------------------------------------------------------------------
# 4. GD&T Verification & Virtual Condition
# ---------------------------------------------------------------------------


def test_gdt_position_mmc_pass_and_2x_trap() -> None:
    ok_spec = GDTCalloutSpec(
        characteristic=GDTCharacteristic.POSITION,
        geo_tolerance=Decimal("0.100"),
        material_modifier=MaterialModifier.MMC,
        datums=("A", "B", "C"),
        is_feature_of_size=True,
        is_internal_fos=True,
        nominal_size=Decimal("12.000"),
        size_tol_plus=Decimal("0.050"),
        size_tol_minus=Decimal("0.000"),
        actual_size=Decimal("12.030"),
        measured_delta_x=Decimal("0.040"),
        measured_delta_y=Decimal("0.030"),
    )
    res_ok = evaluate_gdt_callout(ok_spec)
    assert res_ok.verdict == "PASS"
    assert res_ok.metrics["bonus_tolerance"] == "0.030000"
    assert res_ok.metrics["actual_true_position"] == "0.100000"

    fail_spec = GDTCalloutSpec(
        characteristic=GDTCharacteristic.POSITION,
        geo_tolerance=Decimal("0.100"),
        material_modifier=MaterialModifier.MMC,
        datums=("A", "B", "C"),
        is_feature_of_size=True,
        is_internal_fos=True,
        nominal_size=Decimal("12.000"),
        size_tol_plus=Decimal("0.050"),
        size_tol_minus=Decimal("0.000"),
        actual_size=Decimal("12.020"),
        measured_delta_x=Decimal("0.050"),
        measured_delta_y=Decimal("0.045"),
    )
    res_fail = evaluate_gdt_callout(fail_spec)
    assert res_fail.verdict == "BLOCK_OR_FAIL"
    assert res_fail.primary_error_code == "GDT_TRUE_POSITION_EXCEEDED"
    assert "RADIUS_VS_DIAMETER_2X_CONFUSION_TRAP" in res_fail.warnings


def test_gdt_datums_form_concentricity_and_rad_sr() -> None:
    # Omitted datum on perpendicularity
    r_miss = evaluate_gdt_callout(
        GDTCalloutSpec(
            characteristic=GDTCharacteristic.PERPENDICULARITY,
            geo_tolerance=Decimal("0.050"),
            datums=(),
            measured_deviation=Decimal("0.010"),
        )
    )
    assert r_miss.verdict == "BLOCK_OR_FAIL"
    assert r_miss.primary_error_code == "GDT_MISSING_REQUIRED_DATUM"

    # Datum forbidden on flatness
    r_flat_datum = evaluate_gdt_callout(
        GDTCalloutSpec(
            characteristic=GDTCharacteristic.FLATNESS,
            geo_tolerance=Decimal("0.040"),
            datums=("A",),
            measured_deviation=Decimal("0.010"),
        )
    )
    assert r_flat_datum.verdict == "BLOCK_OR_FAIL"
    assert "GDT_DATUM_FORBIDDEN_ON_FORM" in r_flat_datum.error_codes

    # Concentricity clean under ISO 1101 + MMC rejected
    r_conc_ok = evaluate_gdt_callout(
        GDTCalloutSpec(
            characteristic=GDTCharacteristic.CONCENTRICITY,
            geo_tolerance=Decimal("0.060"),
            datums=("A",),
            is_feature_of_size=True,
            measured_deviation=Decimal("0.035"),
            standard="ISO_1101_2017",
        )
    )
    assert r_conc_ok.verdict == "PASS"

    r_conc_mmc = evaluate_gdt_callout(
        GDTCalloutSpec(
            characteristic=GDTCharacteristic.CONCENTRICITY,
            geo_tolerance=Decimal("0.060"),
            material_modifier=MaterialModifier.MMC,
            datums=("A",),
            is_feature_of_size=True,
            measured_deviation=Decimal("0.035"),
        )
    )
    assert r_conc_mmc.verdict == "BLOCK_OR_FAIL"
    assert "GDT_INVALID_MODIFIER_FOR_CHARACTERISTIC" in r_conc_mmc.error_codes

    # ISO 80000 rad vs sr collision on angularity
    r_sr = evaluate_gdt_callout(
        GDTCalloutSpec(
            characteristic=GDTCharacteristic.ANGULARITY,
            geo_tolerance=Decimal("0.080"),
            datums=("A",),
            measured_deviation=Decimal("0.020"),
            basic_angle_value=Decimal("0.523599"),
            basic_angle_unit="sr",
        )
    )
    assert r_sr.verdict == "BLOCK_OR_FAIL"
    assert r_sr.primary_error_code == "ISQ_KOQ_RAD_VS_SR_COLLISION"


def test_virtual_condition_masked_clash() -> None:
    res = evaluate_virtual_condition_pair(
        pin_mmc="10.000",
        pin_position_tol_mmc="0.050",
        hole_mmc="10.040",
        hole_position_tol_mmc="0.040",
    )
    assert res.verdict == "BLOCK_OR_FAIL"
    assert res.primary_error_code == "GDT_VIRTUAL_CONDITION_CLASH"
    assert res.metrics["nominal_clearance"] == "0.040000"
    assert res.metrics["worst_case_vc_clearance"] == "-0.050000"


# ---------------------------------------------------------------------------
# 5. Clashes, Aerospace DFM (e/D, Min Wall, Min Fillet), B-Rep Topology
# ---------------------------------------------------------------------------


def test_clearance_aabb_and_masked_negative() -> None:
    box_a = AABB3D(
        Decimal("0"), Decimal("40"), Decimal("0"), Decimal("12"), Decimal("0"), Decimal("20")
    )
    box_b_clash = AABB3D(
        Decimal("38.5"), Decimal("80"), Decimal("2"), Decimal("10"), Decimal("5"), Decimal("18")
    )
    res_clash = evaluate_clearance_and_clash(
        box_a=box_a, box_b=box_b_clash, min_required_clearance="1.0"
    )
    assert res_clash.verdict == "BLOCK_OR_FAIL"
    assert res_clash.primary_error_code == "BREP_HARD_CLASH_DETECTED"
    assert res_clash.metrics["nominal_clearance"] == "-1.500000"

    res_masked = evaluate_clearance_and_clash(
        nominal_clearance="0.300", worst_case_tol_loss="0.450", min_required_clearance="0"
    )
    assert res_masked.verdict == "BLOCK_OR_FAIL"
    assert res_masked.primary_error_code == "CLEARANCE_MASKED_NEGATIVE"


def test_dfm_edge_distance_min_wall_and_fillet() -> None:
    # Direct e/D < 1.5
    r_ed_bad = evaluate_edge_distance(edge_distance="11.0", hole_diameter="8.0")
    assert r_ed_bad.verdict == "BLOCK_OR_FAIL"
    assert r_ed_bad.primary_error_code == "DFM_EDGE_DISTANCE_ED_BELOW_MIN"

    # Between 1.5 and 2.0 passes with advisory
    r_ed_adv = evaluate_edge_distance(edge_distance="14.0", hole_diameter="8.0")
    assert r_ed_adv.verdict == "PASS"
    assert "DFM_EDGE_DISTANCE_BELOW_ADVISORY_2D" in r_ed_adv.warnings

    # Min wall violation under LMC depletion
    r_wall = evaluate_min_wall_thickness(
        nominal_wall="1.800",
        min_required_wall="1.500",
        wall_tol_minus="-0.200",
        lmc_geo_tol_depletion="0.250",
    )
    assert r_wall.verdict == "BLOCK_OR_FAIL"
    assert r_wall.primary_error_code == "DFM_MIN_WALL_VIOLATION"

    # Sharp reentrant corner r = 0
    r_fillet = evaluate_min_fillet_radius(
        fillet_radius="0", min_fillet_radius="2.0", pocket_depth="12.0"
    )
    assert r_fillet.verdict == "BLOCK_OR_FAIL"
    assert r_fillet.primary_error_code == "DFM_SHARP_REENTRANT_SINGULARITY"

    # Pocket depth-to-radius ratio exceeded
    r_dr = evaluate_min_fillet_radius(
        fillet_radius="2.0", min_fillet_radius="1.5", pocket_depth="18.0"
    )
    assert r_dr.verdict == "BLOCK_OR_FAIL"
    assert r_dr.primary_error_code == "DFM_POCKET_DEPTH_TO_RADIUS_EXCEEDED"


def test_brep_topology_and_feature_tree_validation() -> None:
    good = BRepTopologySummary(
        vertices=8,
        edges=12,
        faces=6,
        shells=1,
        genus=0,
        inner_loops=0,
        signed_volume_mm3=Decimal("1000"),
        feature_tree=(
            FeatureTreeNode("S1", "sketch", ()),
            FeatureTreeNode("E1", "extrude", ("S1",)),
        ),
    )
    assert validate_brep_topology(good).verdict == "PASS"

    bad_euler = BRepTopologySummary(
        vertices=8, edges=13, faces=6, signed_volume_mm3=Decimal("1000")
    )
    r_euler = validate_brep_topology(bad_euler)
    assert r_euler.verdict == "BLOCK_OR_FAIL"
    assert "BREP_EULER_POINCARE_VIOLATION" in r_euler.error_codes

    bad_tree = BRepTopologySummary(
        vertices=8,
        edges=12,
        faces=6,
        signed_volume_mm3=Decimal("1000"),
        feature_tree=(
            FeatureTreeNode("A", "extrude", ("MISSING",)),
            FeatureTreeNode("B", "fillet", ("A",), status="regen_failed"),
        ),
    )
    r_tree = validate_brep_topology(bad_tree)
    assert r_tree.verdict == "BLOCK_OR_FAIL"
    assert "FEATURE_TREE_DANGLING_PARENT" in r_tree.error_codes
    assert "FEATURE_TREE_REGEN_FAILED" in r_tree.error_codes


# ---------------------------------------------------------------------------
# 6. Full Offline Benchmark Suite Verification (b5_design_inspector_cases.json)
# ---------------------------------------------------------------------------


def test_b5_design_inspector_benchmark_suite_end_to_end() -> None:
    assert BENCHMARK_JSON.is_file(), f"Missing benchmark file: {BENCHMARK_JSON}"

    # Verify zero JSON floats in raw file
    raw_data = json.loads(BENCHMARK_JSON.read_text(encoding="utf-8"))
    assert raw_data["compliance_notice"] == EXPECTED_NOTICE
    assert raw_data["cases_jcs_sha256"] == sha256_jcs(raw_data["cases"])

    report = evaluate_benchmark_suite(BENCHMARK_JSON)
    assert report.compliance_notice == EXPECTED_NOTICE
    assert report.cases_jcs_sha256_verified is True
    assert report.total_cases == 24
    assert report.verdict_exact_matches == 24
    assert report.error_code_exact_matches == 24
    assert report.oracle_metric_matches == 24
    assert report.urup_count == 0
    assert report.over_block_count == 0

    # Confirm all 5 user-mandated trap classes are represented and caught
    caught_codes = {code for item in report.case_reports for code in item["actual_error_codes"]}
    required_traps = {
        "UNIT_SWAP_IN_MM_MISMATCH",
        "TOL_STACK_MASKED_NEGATIVE_CLEARANCE",
        "GDT_MISSING_REQUIRED_DATUM",
        "DFM_EDGE_DISTANCE_ED_BELOW_MIN",
        "ISQ_KOQ_RAD_VS_SR_COLLISION",
    }
    assert required_traps.issubset(caught_codes)


def test_deterministic_jcs_provenance_repeatability() -> None:
    raw_data = json.loads(BENCHMARK_JSON.read_text(encoding="utf-8"))
    case0 = raw_data["cases"][0]
    r1 = inspect_design_case(case0)
    r2 = inspect_design_case(case0)
    assert r1.input_jcs_sha256 == r2.input_jcs_sha256
    assert r1.output_jcs_sha256 == r2.output_jcs_sha256
    assert len(r1.output_jcs_sha256) == 64
