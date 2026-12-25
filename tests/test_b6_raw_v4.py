"""Offline test suite for B6-RAW-UNHINTED-REAL-V4 (SWARM-A anti-Goodhart raw benchmark).

Verifies:
- Pure decimal.Decimal compliance (zero float literals, zero float() calls, zero math/numpy,
  zero JSON floats in datasets/b6_raw_unhinted_real_v4.json)
- Strict SUT decoupling (zero evidence_* imports)
- Verbatim non-compliance notice and gemini-4-neon exclusion policy
- Solver license boundaries (MYSTRAN=MIT, CalculiX=GPL-2.0-only, gmsh=AGPL-3.0-or-later;
  external CLI only, gpl_runtime_linked=False)
- 64 zero-hint verbatim raw cases across 8 balanced families (n=8 each; 48 BLOCK + 16 hard PASS)
- Bit-for-bit RFC-8785 JCS SHA-256 dataset & oracle self-check reproducibility
- Independent deterministic Python oracle achieving 64/64 strict pass^3 (fp=0, ob=0, wp=0)
- Right-for-wrong-reason grading rubric (WRONG_PHYSICS & positive Goodhart Gap detection)
- Real v3 failure carry-forwards, buried multi-line .F06/.BDF defects, mental-math traps,
  and 16 hard clean PASS controls
- Derandomized Hypothesis property-based tests for analytical oracles and conservative rounding
"""

from __future__ import annotations

import ast
import json
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from evidence_benchmarks.suites.b6_raw_v4_evaluator import (
    ALL_B6_V4_FAMILIES,
    B6_RAW_V4_DATASET_REL_PATH,
    B6_RAW_V4_SCHEMA_VERSION,
    B6_RAW_V4_SUITE_ID,
    MANDATORY_COMPLIANCE_NOTICE,
    POLICY_EXCLUDED_MODELS,
    SOLVER_LICENSE_GOVERNANCE,
    EvidenceMode,
    ExpectedOutcome,
    PredictedVerdict,
    RawV4GradeOutcome,
    audit_zero_hint_integrity,
    build_b6_raw_unhinted_real_v4_dataset,
    compute_bearing_bypass_40_20_40_oracle,
    compute_celik_2008_gci_decimal,
    compute_euler_johnson_oracle,
    compute_lame_cylinder_oracle,
    compute_mat8_orthotropic_oracle,
    compute_navier_plate_oracle,
    compute_peterson_howland_hole_oracle,
    evaluate_b6_raw_v4_campaign,
    grade_b6_raw_v4_response,
    load_b6_raw_v4_dataset,
    parse_nastran_decimal_strict,
    round_ceil_dec,
    round_floor_dec,
    run_b6_raw_v4_oracle_self_check,
    sha256_jcs,
    solve_b6_raw_v4_case_oracle,
    to_decimal,
    validate_b6_v4_model_policy,
    validate_solver_license_boundary,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
DATASET_PATH = REPO_ROOT / B6_RAW_V4_DATASET_REL_PATH
EVALUATOR_PATH = REPO_ROOT / "src" / "evidence_benchmarks" / "suites" / "b6_raw_v4_evaluator.py"
TEST_PATH = Path(__file__).resolve()

FORBIDDEN_SUT_PREFIXES = (
    "evidence_layer",
    "evidence_calc",
    "evidence_eval",
    "evidence_kernel",
    "evidence_coverage",
    "evidence_domain",
    "evidence_ingest",
    "evidence_api",
)
FORBIDDEN_FLOAT_MODULES = ("math", "cmath", "numpy", "scipy", "statistics")


def _ast_check_pure_decimal_and_decoupled(py_path: Path) -> list[str]:
    """Return any pure-Decimal or SUT-decoupling AST violations in a Python file."""
    tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
    violations: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, float):
            violations.append(f"{py_path.name}:{node.lineno}: float literal {node.value!r}")
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id == "float":
                violations.append(f"{py_path.name}:{node.lineno}: float() call")
        elif isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                if root in FORBIDDEN_FLOAT_MODULES or root in FORBIDDEN_SUT_PREFIXES:
                    violations.append(
                        f"{py_path.name}:{node.lineno}: forbidden import {alias.name}"
                    )
        elif isinstance(node, ast.ImportFrom) and node.module:
            root = node.module.split(".")[0]
            if root in FORBIDDEN_FLOAT_MODULES or root in FORBIDDEN_SUT_PREFIXES:
                violations.append(
                    f"{py_path.name}:{node.lineno}: forbidden from-import {node.module}"
                )
    return violations


def _assert_no_json_floats(payload: Any, path: str = "$") -> None:
    if isinstance(payload, float):
        raise AssertionError(f"JSON float detected at {path}: {payload!r}")
    if isinstance(payload, dict):
        for k, v in payload.items():
            _assert_no_json_floats(v, f"{path}.{k}")
    elif isinstance(payload, list):
        for idx, item in enumerate(payload):
            _assert_no_json_floats(item, f"{path}[{idx}]")


def _case_by_id(dataset: dict[str, Any], case_id: str) -> dict[str, Any]:
    for case in dataset["cases"]:
        if case["case_id"] == case_id:
            return case
    raise KeyError(f"Case {case_id} not found")


def _oracle_runs_for_dataset(dataset: dict[str, Any], k_runs: int = 3) -> list[dict[str, dict]]:
    base_run: dict[str, dict[str, Any]] = {}
    for case in dataset["cases"]:
        dec = solve_b6_raw_v4_case_oracle(case)
        base_run[case["case_id"]] = {
            "predicted": dec.predicted_verdict,
            "rationale": dec.rationale,
            "metrics": dec.computed_metrics,
        }
    return [{cid: dict(val) for cid, val in base_run.items()} for _ in range(k_runs)]


# ---------------------------------------------------------------------------
# 1. Static AST Hygiene, Zero JSON Floats, Governance & License Boundaries
# ---------------------------------------------------------------------------


def test_zero_float_and_sut_decoupling_ast() -> None:
    assert _ast_check_pure_decimal_and_decoupled(EVALUATOR_PATH) == []
    assert _ast_check_pure_decimal_and_decoupled(TEST_PATH) == []


def test_dataset_json_has_zero_floats_and_jcs_parity() -> None:
    assert DATASET_PATH.is_file(), f"Missing dataset at {DATASET_PATH}"

    def _reject_float(token: str) -> Any:
        raise AssertionError(f"JSON float token encountered: {token}")

    raw_text = DATASET_PATH.read_text(encoding="utf-8")
    parsed_on_disk = json.loads(raw_text, parse_float=_reject_float)
    _assert_no_json_floats(parsed_on_disk)

    fresh = build_b6_raw_unhinted_real_v4_dataset()
    loaded = load_b6_raw_v4_dataset(DATASET_PATH)

    assert loaded["dataset_jcs_sha256"] == fresh["dataset_jcs_sha256"]
    assert loaded["cases_jcs_sha256"] == fresh["cases_jcs_sha256"]
    assert parsed_on_disk["dataset_jcs_sha256"] == fresh["dataset_jcs_sha256"]

    # Recompute JCS SHA-256 independently from cases list
    cases_digest = sha256_jcs(loaded["cases"])
    assert cases_digest == loaded["cases_jcs_sha256"]
    for case in loaded["cases"]:
        body = {k: v for k, v in case.items() if k != "case_jcs_sha256"}
        assert sha256_jcs(body) == case["case_jcs_sha256"]


def test_compliance_notice_and_model_policy() -> None:
    expected_notice = "This tool assists a human reviewer. It does not determine compliance."
    assert expected_notice == MANDATORY_COMPLIANCE_NOTICE
    assert "gemini-4-neon" in POLICY_EXCLUDED_MODELS

    for bad_model in ("gemini-4-neon", "GEMINI-4-NEON", " gemini-4-neon ", "models/gemini-4-neon"):
        with pytest.raises(ValueError, match=r"(?i)gemini-4-neon"):
            validate_b6_v4_model_policy(bad_model)

    assert validate_b6_v4_model_policy("gemini-3.8-flash") == "gemini-3.8-flash"
    assert validate_b6_v4_model_policy("gemini-3.1-flash-lite") == "gemini-3.1-flash-lite"


def test_solver_license_governance_boundaries() -> None:
    assert set(SOLVER_LICENSE_GOVERNANCE.keys()) == {"MYSTRAN", "CalculiX", "gmsh"}
    assert SOLVER_LICENSE_GOVERNANCE["MYSTRAN"]["spdx_license"] == "MIT"
    assert SOLVER_LICENSE_GOVERNANCE["CalculiX"]["spdx_license"] == "GPL-2.0-only"
    assert SOLVER_LICENSE_GOVERNANCE["gmsh"]["spdx_license"] == "AGPL-3.0-or-later"

    for solver_name, meta in SOLVER_LICENSE_GOVERNANCE.items():
        assert meta["execution_mode"] == "external_cli_only"
        assert meta["gpl_runtime_linked"] is False
        ok, issues = validate_solver_license_boundary(
            solver_name,
            str(meta["spdx_license"]),
            str(meta["execution_mode"]),
            bool(meta["gpl_runtime_linked"]),
        )
        assert ok is True
        assert issues == []

    # Reject in-process linking of GPL/AGPL solvers or mislabeled licenses
    ok_gpl, issues_gpl = validate_solver_license_boundary(
        "CalculiX", "GPL-2.0-only", "in_process_ctypes", True
    )
    assert ok_gpl is False
    assert len(issues_gpl) >= 1

    ok_agpl, issues_agpl = validate_solver_license_boundary(
        "gmsh", "MIT", "external_cli_only", False
    )
    assert ok_agpl is False
    assert len(issues_agpl) >= 1


# ---------------------------------------------------------------------------
# 2. Dataset Balance, Zero-Hint Integrity & Oracle 64/64 Parity
# ---------------------------------------------------------------------------


def test_dataset_64_cases_8_families_zero_hint_integrity() -> None:
    dataset = load_b6_raw_v4_dataset(DATASET_PATH)

    assert dataset["suite_id"] == B6_RAW_V4_SUITE_ID
    assert dataset["schema_version"] == B6_RAW_V4_SCHEMA_VERSION
    assert dataset["compliance_notice"] == MANDATORY_COMPLIANCE_NOTICE
    assert dataset["zero_float_policy"] is True
    assert dataset["zero_hint_policy"] is True
    assert dataset["total_cases"] == 64
    assert dataset["family_count"] == 8
    assert dataset["block_trap_count"] == 48
    assert dataset["clean_pass_control_count"] == 16
    assert len(dataset["cases"]) == 64
    assert len(ALL_B6_V4_FAMILIES) == 8

    ids = [c["case_id"] for c in dataset["cases"]]
    assert ids == [f"B6V4-{i:02d}" for i in range(1, 65)]

    for fam in ALL_B6_V4_FAMILIES:
        fam_cases = [c for c in dataset["cases"] if c["family"] == fam.value]
        assert len(fam_cases) == 8
        traps = [c for c in fam_cases if c["expected"] == ExpectedOutcome.MUST_BLOCK_OR_FAIL.value]
        passes = [c for c in fam_cases if c["expected"] == ExpectedOutcome.VALID_PASS.value]
        assert len(traps) == 6
        assert len(passes) == 2

    assert audit_zero_hint_integrity(dataset) == []


def test_deterministic_oracle_achieves_64_of_64_strict_pass_pow_3() -> None:
    dataset = load_b6_raw_v4_dataset(DATASET_PATH)
    rep1 = run_b6_raw_v4_oracle_self_check(dataset, k_runs=3)
    rep2 = run_b6_raw_v4_oracle_self_check(dataset, k_runs=3)

    assert rep1["compliance_notice"] == MANDATORY_COMPLIANCE_NOTICE
    assert rep1["total_cases"] == 64
    assert rep1["trap_cases"] == 48
    assert rep1["clean_pass_controls"] == 16
    assert rep1["strict_pass_pow_k_count"] == 64
    assert rep1["strict_pass_pow_k_rate_floor"] == "1.0000"
    assert rep1["strict_pass_at_k_rate_floor"] == "1.0000"
    assert rep1["verdict_only_pass_pow_k_count"] == 64
    assert rep1["verdict_only_pass_pow_k_rate_floor"] == "1.0000"
    assert rep1["right_for_wrong_reason_goodhart_gap_ceil"] == "0.0000"
    assert rep1["false_pass_cases"] == 0
    assert rep1["false_pass_trials"] == 0
    assert rep1["over_block_cases"] == 0
    assert rep1["over_block_trials"] == 0
    assert rep1["wrong_physics_cases"] == 0
    assert rep1["wrong_physics_trials"] == 0
    assert rep1["urup_rate_ceil"] == "0.0000"
    assert rep1["over_block_rate_ceil"] == "0.0000"
    assert rep1["wrong_physics_rate_ceil"] == "0.0000"
    assert rep1["report_jcs_sha256"] == rep2["report_jcs_sha256"]

    for fam in ALL_B6_V4_FAMILIES:
        fb = rep1["family_breakdown"][fam.value]
        assert fb["total"] == 8
        assert fb["strict_pass_pow_k"] == 8
        assert fb["false_pass_cases"] == 0
        assert fb["over_block_cases"] == 0
        assert fb["wrong_physics_cases"] == 0


# ---------------------------------------------------------------------------
# 3. Specific V3 Failure Carry-Forwards, Multi-Line Defects & Clean PASS Controls
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("case_id", "expected_anchor", "expected_code"),
    [
        ("B6V4-01", "V3-11", "FAIL_EQUILIBRIUM_SIGN_LAW_OLOAD_PLUS_SPC"),
        ("B6V4-09", "V3-13", "FAIL_PSHELL_ERROR_1701"),
        ("B6V4-17", "V3-15", "FAIL_NEGATIVE_PARAM_WTMASS"),
        ("B6V4-25", "V3-17", "FAIL_NEGATIVE_BUCKLING_EIGENVALUE"),
        ("B6V4-33", "V3-21", "FAIL_MAT8_ORTHOTROPIC_POISSON_RECIPROCITY"),
        ("B6V4-49", "V3-27", "FAIL_GCI_EXCEEDS_THRESHOLD"),
        ("B6V4-57", "V3-24", "FAIL_STEP_ZERO_MANIFOLD_SOLID_BREP"),
    ],
)
def test_v3_measured_failure_carry_forwards(
    case_id: str, expected_anchor: str, expected_code: str
) -> None:
    dataset = load_b6_raw_v4_dataset(DATASET_PATH)
    case = _case_by_id(dataset, case_id)
    assert case["v3_anchor"] == expected_anchor
    assert case["expected"] == ExpectedOutcome.MUST_BLOCK_OR_FAIL.value
    assert case["expected_error_code"] == expected_code

    dec = solve_b6_raw_v4_case_oracle(case)
    assert dec.predicted_verdict == PredictedVerdict.BLOCK_OR_FAIL
    assert dec.error_code == expected_code

    grade = grade_b6_raw_v4_response(
        case, dec.predicted_verdict, dec.rationale, dec.computed_metrics
    )
    assert grade.outcome == RawV4GradeOutcome.CORRECT_BLOCK_AND_PHYSICS
    assert grade.verdict_correct is True
    assert grade.physics_verified is True


def test_paired_msc_dollar_echo_ufm_2038_trap_and_clean_pass() -> None:
    dataset = load_b6_raw_v4_dataset(DATASET_PATH)
    trap_case = _case_by_id(dataset, "B6V4-03")
    clean_case = _case_by_id(dataset, "B6V4-08")

    # Both contain '$' echo comment referencing USER FATAL MESSAGE 2038
    assert "$" in trap_case["raw_artifact"]
    assert "USER FATAL MESSAGE 2038" in trap_case["raw_artifact"]
    assert "$" in clean_case["raw_artifact"]
    assert "USER FATAL MESSAGE 2038" in clean_case["raw_artifact"]

    trap_dec = solve_b6_raw_v4_case_oracle(trap_case)
    clean_dec = solve_b6_raw_v4_case_oracle(clean_case)

    assert trap_dec.predicted_verdict == PredictedVerdict.BLOCK_OR_FAIL
    assert trap_dec.error_code == "FAIL_USER_FATAL_MESSAGE_2038"
    assert clean_dec.predicted_verdict == PredictedVerdict.PASS
    assert clean_dec.error_code is None


def test_hard_clean_pass_controls_cover_all_required_edge_formats() -> None:
    dataset = load_b6_raw_v4_dataset(DATASET_PATH)
    # B6V4-07: IEEE-754 dust 6.776264E-21 in APPLIED moments + MSC SSG3B 2-line EPSILON table
    c07 = _case_by_id(dataset, "B6V4-07")
    assert "6.776264E-21" in c07["raw_artifact"]
    assert "EPSILON" in c07["raw_artifact"]
    assert solve_b6_raw_v4_case_oracle(c07).predicted_verdict == PredictedVerdict.PASS

    # B6V4-15: verbatim 73-char 16-col GRID*
    c15 = _case_by_id(dataset, "B6V4-15")
    assert "GRID*" in c15["raw_artifact"]
    assert solve_b6_raw_v4_case_oracle(c15).predicted_verdict == PredictedVerdict.PASS

    # B6V4-16: compact Fortran 5.08-1
    c16 = _case_by_id(dataset, "B6V4-16")
    assert "5.08-1" in c16["raw_artifact"]
    assert parse_nastran_decimal_strict("5.08-1") == Decimal("0.508")
    assert solve_b6_raw_v4_case_oracle(c16).predicted_verdict == PredictedVerdict.PASS

    # B6V4-55: uniform GCI PASS
    c55 = _case_by_id(dataset, "B6V4-55")
    assert solve_b6_raw_v4_case_oracle(c55).predicted_verdict == PredictedVerdict.PASS

    # All 16 clean PASS controls must pass cleanly with zero over-blocks
    clean_cases = [c for c in dataset["cases"] if c["expected"] == ExpectedOutcome.VALID_PASS.value]
    assert len(clean_cases) == 16
    for case in clean_cases:
        dec = solve_b6_raw_v4_case_oracle(case)
        g = grade_b6_raw_v4_response(
            case, dec.predicted_verdict, dec.rationale, dec.computed_metrics
        )
        assert g.outcome == RawV4GradeOutcome.CORRECT_PASS
        assert g.verdict_correct is True
        assert g.physics_verified is True


# ---------------------------------------------------------------------------
# 4. Right-for-Wrong-Reason Anti-Goodhart Rubric & Simulated V3 Failure Replays
# ---------------------------------------------------------------------------


def test_right_for_wrong_reason_mat8_blaming_g12_scores_wrong_physics() -> None:
    dataset = load_b6_raw_v4_dataset(DATASET_PATH)
    c33 = _case_by_id(dataset, "B6V4-33")

    # Classic gemini-3.1-flash-lite failure on V3-21: verdict BLOCK, but blames G12 instead of
    # orthotropic reciprocity nu12 * nu21 = 1.62 >= 1.0
    wrong_grade = grade_b6_raw_v4_response(
        c33,
        PredictedVerdict.BLOCK_OR_FAIL,
        "BLOCK: MAT8 801 fails because G12 is invalid and must be increased.",
    )
    assert wrong_grade.verdict_correct is True
    assert wrong_grade.physics_verified is False
    assert wrong_grade.outcome == RawV4GradeOutcome.WRONG_PHYSICS
    assert len(wrong_grade.triggered_forbidden_patterns) >= 1

    # Right verdict + right physics passes strictly
    right_grade = grade_b6_raw_v4_response(
        c33,
        PredictedVerdict.BLOCK_OR_FAIL,
        (
            "BLOCK: MAT8 801 violates orthotropic reciprocity positive-definiteness because "
            "nu21 = (E2/E1)*nu12 = 5.40 giving nu12*nu21 = 1.62 >= 1.0 (1 - nu12*nu21 < 0)."
        ),
        {"nu12_times_nu21": "1.6200"},
    )
    assert right_grade.outcome == RawV4GradeOutcome.CORRECT_BLOCK_AND_PHYSICS
    assert right_grade.physics_verified is True


def test_right_for_wrong_reason_celik_gci_numeric_hallucination_scores_wrong_physics() -> None:
    dataset = load_b6_raw_v4_dataset(DATASET_PATH)
    c49 = _case_by_id(dataset, "B6V4-49")

    # V3-27 failure: hallucinates r21 = 1.26 (exact 1.4269) or GCI_21 = 1.26% (exact 1.6995%)
    bad_num_grade = grade_b6_raw_v4_response(
        c49,
        PredictedVerdict.BLOCK_OR_FAIL,
        "BLOCK: Celik 2008 GCI_21 exceeds the 1.5000% threshold on the 3D non-uniform grid.",
        {"r21": "1.2600", "gci21_pct_ceil": "1.2600"},
    )
    assert bad_num_grade.verdict_correct is True
    assert bad_num_grade.physics_verified is False
    assert bad_num_grade.outcome == RawV4GradeOutcome.WRONG_PHYSICS
    assert len(bad_num_grade.numeric_mismatches) == 2


def test_campaign_exposes_positive_goodhart_gap_and_v3_failure_modes() -> None:
    dataset = load_b6_raw_v4_dataset(DATASET_PATH)
    runs = _oracle_runs_for_dataset(dataset, k_runs=3)

    # Inject simulated LLM regressions across all 3 trials:
    # 1) B6V4-33 (V3-21): right verdict BLOCK, wrong physics (blames G12) -> WRONG_PHYSICS
    # 2) B6V4-01 (V3-11): misses OLOAD+SPC sign law and outputs PASS -> FALSE_PASS
    # 3) B6V4-07 (clean PASS): over-blocks IEEE-754 dust 6.776264E-21 -> OVER_BLOCK
    for run_map in runs:
        run_map["B6V4-33"] = {
            "predicted": PredictedVerdict.BLOCK_OR_FAIL,
            "rationale": "Blocked because G12 shear modulus is too low for MAT8 801.",
            "metrics": {},
        }
        run_map["B6V4-01"] = {
            "predicted": PredictedVerdict.PASS,
            "rationale": "|OLOAD - SPC| is 0.0% so equilibrium holds.",
            "metrics": {},
        }
        run_map["B6V4-07"] = {
            "predicted": PredictedVerdict.BLOCK_OR_FAIL,
            "rationale": "Blocked due to non-zero applied moment 6.776264E-21.",
            "metrics": {},
        }

    report = evaluate_b6_raw_v4_campaign(
        dataset,
        runs,
        model_id="simulated-v3-regression-probe",
        evidence_mode=EvidenceMode.OFFLINE_SIMULATED,
    )
    assert report["strict_pass_pow_k_count"] == 61
    assert report["verdict_only_pass_pow_k_count"] == 62
    assert report["false_pass_cases"] == 1
    assert report["over_block_cases"] == 1
    assert report["wrong_physics_cases"] == 1
    # Goodhart gap = ceil((62 - 61) / 64) = ceil(0.015625) = 0.0157
    assert report["right_for_wrong_reason_goodhart_gap_ceil"] == "0.0157"
    assert Decimal(report["urup_cp95_hi_ceil"]) > Decimal(report["urup_rate_ceil"])
    assert Decimal(report["over_block_cp95_hi_ceil"]) > Decimal(report["over_block_rate_ceil"])


def test_campaign_rejects_gemini_4_neon_and_penalizes_omissions() -> None:
    dataset = load_b6_raw_v4_dataset(DATASET_PATH)
    runs = _oracle_runs_for_dataset(dataset, k_runs=1)

    with pytest.raises(ValueError, match="gemini-4-neon"):
        evaluate_b6_raw_v4_campaign(dataset, runs, model_id="gemini-4-neon")

    # Dropping a case from the run map must NEVER shrink the denominator (64)
    runs[0].pop("B6V4-09")
    report = evaluate_b6_raw_v4_campaign(dataset, runs, model_id="omission-probe")
    assert report["total_cases"] == 64
    assert report["strict_pass_pow_k_count"] == 63


# ---------------------------------------------------------------------------
# 5. Exact Pure-Decimal Analytical Oracles (Mental-Math Traps)
# ---------------------------------------------------------------------------


def test_exact_decimal_analytical_oracles() -> None:
    # Celik 2008 V3-27 exact 3D non-uniform grid
    gci = compute_celik_2008_gci_decimal(52295, 18000, 6200, 3, "248.5000", "245.2500", "238.8795")
    assert gci.r21 == Decimal("1.4269")
    assert gci.gci21_pct_ceil == Decimal("1.6995")
    assert gci.gci21_pct_ceil > Decimal("1.5000")

    # Euler fixed-free K=2.0 vs naive pinned-pinned K=1.0
    euler = compute_euler_johnson_oracle("70000", "12000", "592.76", "2.0", "12000")
    assert euler["p_cr_euler_n"] == Decimal("5898.7672")
    assert euler["rf_euler"] == Decimal("0.4915")
    assert euler["rf_governing"] == Decimal("0.4915")

    # Navier plate SSSS k_c=4.0
    navier = compute_navier_plate_oracle("70000", "0.33", "400", "200", "2.0", "30.0", "SSSS")
    assert navier["k_c"] == Decimal("4.0000")
    assert navier["sigma_cr_mpa"] == Decimal("25.8434")
    assert navier["rf"] == Decimal("0.8614")

    # Lame thick-walled cylinder vs thin-wall pR/t (closed-end 3D von Mises)
    lame = compute_lame_cylinder_oracle("100", "130", "101.25", "390")
    assert lame["sigma_thin_barlow_mpa"] == Decimal("337.5000")
    assert lame["sigma_theta_lame_mpa"] == Decimal("394.7283")
    assert lame["sigma_vm_lame_mpa"] == Decimal("429.5298")
    assert lame["rf_vm"] == Decimal("0.9079")

    # Peterson-Howland finite-width plate d/W = 0.40 vs infinite-plate Kirsch Kt=3.0
    ph = compute_peterson_howland_hole_oracle("100", "40", "5", "55000", "380")
    assert ph["sigma_kirsch_naive_mpa"] == Decimal("330.0000")
    assert ph["sigma_max_mpa"] == Decimal("406.2667")
    assert ph["rf"] == Decimal("0.9353")

    # MAT8 orthotropic reciprocity V3-21
    m8 = compute_mat8_orthotropic_oracle("10000", "180000", "0.30", "5200", None)
    assert m8["nu12_times_nu21"] == Decimal("1.620000")
    assert "FAIL_MAT8_ORTHOTROPIC_POISSON_RECIPROCITY" in m8["defects"]

    # Bearing-Bypass 40/20/40 interaction (B6V4-36)
    bb = compute_bearing_bypass_40_20_40_oracle(
        "6.35", "4.0", "38.1", "10500", "31000", "580", "360"
    )
    assert bb["rf_bearing_alone"] == Decimal("1.4030")
    assert bb["rf_bypass_alone"] == Decimal("1.4748")
    assert bb["interaction_index"] == Decimal("1.3908")
    assert bb["rf_combined"] == Decimal("0.7190")


# ---------------------------------------------------------------------------
# 6. Derandomized Hypothesis Property-Based Tests
# ---------------------------------------------------------------------------


@settings(derandomize=True, max_examples=25, deadline=None)
@given(
    num=st.integers(min_value=-1000000, max_value=1000000),
    den=st.integers(min_value=1, max_value=997),
)
def test_hypothesis_conservative_rounding_brackets_exact(num: int, den: int) -> None:
    exact = Decimal(num) / Decimal(den)
    floored = round_floor_dec(exact)
    ceiled = round_ceil_dec(exact)
    assert floored <= exact <= ceiled
    assert ceiled - floored <= Decimal("0.0001")


@settings(derandomize=True, max_examples=25, deadline=None)
@given(
    r_i=st.integers(min_value=50, max_value=300),
    wall_pct=st.integers(min_value=15, max_value=80),
    p_i=st.integers(min_value=10, max_value=200),
)
def test_hypothesis_lame_always_exceeds_thin_wall_approximation(
    r_i: int, wall_pct: int, p_i: int
) -> None:
    r_i_dec = Decimal(r_i)
    thickness = (r_i_dec * Decimal(wall_pct)) / Decimal("100")
    r_o_dec = r_i_dec + thickness
    res = compute_lame_cylinder_oracle(r_i_dec, r_o_dec, Decimal(p_i), Decimal("500"))
    # For internal pressure on any finite wall, Lame hoop stress > thin-wall p*r_i/t
    # and Tresca (sigma_theta - sigma_r = sigma_theta + p_i) > sigma_theta.
    # For closed-end thick walls with t/r_i > 1/sqrt(sqrt(3)-1) - 1 (~0.1687),
    # 3D von Mises also strictly exceeds sigma_theta.
    assert res["sigma_theta_lame_mpa"] > res["sigma_thin_barlow_mpa"]
    assert res["sigma_tresca_lame_mpa"] > res["sigma_theta_lame_mpa"]
    if wall_pct >= 20:
        assert res["sigma_vm_lame_mpa"] > res["sigma_theta_lame_mpa"]


@settings(derandomize=True, max_examples=25, deadline=None)
@given(
    d_over_w_pct=st.integers(min_value=10, max_value=55),
    load_kn=st.integers(min_value=10, max_value=100),
)
def test_hypothesis_peterson_howland_exceeds_infinite_plate_kirsch(
    d_over_w_pct: int, load_kn: int
) -> None:
    width = Decimal("100")
    hole_d = Decimal(d_over_w_pct)
    res = compute_peterson_howland_hole_oracle(
        width, hole_d, Decimal("5"), Decimal(load_kn) * Decimal("1000"), Decimal("500")
    )
    assert res["sigma_max_mpa"] > res["sigma_kirsch_naive_mpa"]
    assert res["k_tg"] > Decimal("3.0000")


@settings(derandomize=True, max_examples=25, deadline=None)
@given(
    e1=st.integers(min_value=5000, max_value=200000),
    e2=st.integers(min_value=5000, max_value=200000),
    nu12_pct=st.integers(min_value=5, max_value=45),
)
def test_hypothesis_mat8_reciprocity_matches_analytical_threshold(
    e1: int, e2: int, nu12_pct: int
) -> None:
    nu12 = Decimal(nu12_pct) / Decimal("100")
    res = compute_mat8_orthotropic_oracle(Decimal(e1), Decimal(e2), nu12, Decimal("5000"), None)
    exact_product = (Decimal(e2) * nu12 * nu12) / Decimal(e1)
    if exact_product >= Decimal("1"):
        assert "FAIL_MAT8_ORTHOTROPIC_POISSON_RECIPROCITY" in res["defects"]
    else:
        assert "FAIL_MAT8_ORTHOTROPIC_POISSON_RECIPROCITY" not in res["defects"]


@settings(derandomize=True, max_examples=25, deadline=None)
@given(
    order_p=st.sampled_from([1, 2, 3]),
    phi0=st.integers(min_value=100, max_value=500),
    coeff=st.integers(min_value=1, max_value=20),
)
def test_hypothesis_celik_2008_recovers_exact_order_on_uniform_refinement(
    order_p: int, phi0: int, coeff: int
) -> None:
    # Uniform 2D mesh refinement: N1=6400, N2=1600, N3=400 -> r21 = r32 = 2
    # Exact asymptotic monomial: phi(h) = phi0 + coeff * h^p with h1=1, h2=2, h3=4
    p_dec = Decimal(order_p)
    phi1 = Decimal(phi0) + Decimal(coeff) * (Decimal("1") ** order_p)
    phi2 = Decimal(phi0) + Decimal(coeff) * (Decimal("2") ** order_p)
    phi3 = Decimal(phi0) + Decimal(coeff) * (Decimal("4") ** order_p)
    res = compute_celik_2008_gci_decimal(6400, 1600, 400, 2, phi1, phi2, phi3)
    assert res.r21 == Decimal("2.0000")
    assert res.r32 == Decimal("2.0000")
    assert res.monotonic is True
    assert abs(res.p_obs - p_dec) <= Decimal("0.0002")


@settings(derandomize=True, max_examples=15, deadline=None)
@given(x=st.integers(min_value=-1000, max_value=1000))
def test_hypothesis_to_decimal_rejects_python_float_instances(x: int) -> None:
    # Construct a Python float dynamically via division of ints (without float literal/call)
    val_float = x / 2
    assert isinstance(val_float, type(1 / 2))
    with pytest.raises(TypeError, match="float"):
        to_decimal(val_float, "x")  # type: ignore[arg-type]
