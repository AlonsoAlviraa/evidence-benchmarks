"""Offline pytest + Hypothesis suite for B5-FEM-v2 dual-solver parity (Sprint S39-A).

Covers:
  - Real S37-LOC-DUAL-SOAK anomalies (64.059% wingbox buckling divergence, 2.952 vs 8.859 mm
    S4R hourglass locking, 18.14 vs 9.92 mm unribbed tip load, 37.747% pCRM9 centroid vs
    Gauss-IP stress gap).
  - Exact pure-Decimal Gauss-IP -> PSHELL Z1/Z2 outer-fiber centroid extrapolation.
  - Strict zero-float, zero evidence_* import, and gpl_runtime_linked=False license boundaries.
  - Anti-paranoia clean controls + independent analytical Navier plate buckling oracle.
  - Fail-closed parser guards (negative BLFs, Fortran **** overflow, fatal messages, *BUCKLE
    missing in-step preload, *INCLUDE path traversal, *SHELL SECTION COMPOSITE non-S8R).

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import ast
import json
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.cli import main as cli_main
from evidence_benchmarks.integrity_auditor import audit_runner_source_code
from evidence_benchmarks.provenance import canonical_jcs_bytes
from evidence_benchmarks.suites.b5_fem import DualSolverLicenseBoundaryError
from evidence_benchmarks.suites.b5_fem_v2_parity import (
    CALCULIX_LICENSE,
    MYSTRAN_LICENSE,
    S37_PCRM9_STRESS_GAP_PCT,
    S37_S4R_LOCKED_DISP_MM,
    S37_S4R_REF_DISP_MM,
    S37_UNRIBBED_TIP_CALCULIX_MM,
    S37_UNRIBBED_TIP_MYSTRAN_MM,
    S37_WINGBOX_RIBBED_BLF_CALCULIX,
    S37_WINGBOX_RIBBED_BLF_MYSTRAN,
    CalculixOutputParitySummary,
    MystranF06ParitySummary,
    StressSamplingLocation,
    StressTensor3D,
    build_reproducible_b5_fem_v2_mini_decks,
    compute_von_mises_decimal,
    evaluate_dual_solver_parity_v2,
    extrapolate_gauss_ip_to_shell_centroid_decimal,
    parse_calculix_dat_parity,
    parse_calculix_inp_diagnostics,
    parse_mystran_f06_parity,
    run_b5_fem_v2_parity_suite,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
MODULE_PATH = REPO_ROOT / "src" / "evidence_benchmarks" / "suites" / "b5_fem_v2_parity.py"
SPEC_PATH = REPO_ROOT / "docs" / "S39A_DUAL_SOLVER_BUCKLING_PARITY_SPEC.md"


def _assert_no_python_floats(obj: Any, path: str = "$") -> None:
    if isinstance(obj, float):
        raise AssertionError(f"Forbidden JSON float at {path}: {obj!r}")
    if isinstance(obj, dict):
        for k, v in obj.items():
            _assert_no_python_floats(v, f"{path}.{k}")
    elif isinstance(obj, (list, tuple)):
        for idx, item in enumerate(obj):
            _assert_no_python_floats(item, f"{path}[{idx}]")


def test_static_invariants_zero_float_zero_sut_imports_and_verbatim_notice() -> None:
    src = MODULE_PATH.read_text(encoding="utf-8")
    spec = SPEC_PATH.read_text(encoding="utf-8")
    assert COMPLIANCE_NOTICE in src
    assert COMPLIANCE_NOTICE in spec

    tree = ast.parse(src, filename=str(MODULE_PATH))
    forbidden_roots = {
        "evidence_layer",
        "evidence_calc",
        "evidence_eval",
        "evidence_kernel",
        "evidence_coverage",
        "evidence_domain",
        "evidence_ingest",
        "evidence_api",
    }
    for node in ast.walk(tree):
        assert not (isinstance(node, ast.Constant) and isinstance(node.value, float)), (
            f"Float literal at line {node.lineno if hasattr(node, 'lineno') else '?'}"
        )
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id != "float", f"float() call at line {node.lineno}"
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name.split(".")[0] not in forbidden_roots
        elif isinstance(node, ast.ImportFrom):
            root = (node.module or "").split(".")[0]
            assert root not in forbidden_roots

    # Also verify audit_runner_source_code returns zero findings on the new module
    assert audit_runner_source_code(src, str(MODULE_PATH.name)) == []


def test_s37_evidence_wingbox_ribbed_buckling_64_059_pct_blocked() -> None:
    decks = {d.case_id: d for d in build_reproducible_b5_fem_v2_mini_decks()}
    deck = decks["wingbox_ribbed_buckling_s37_divergence_trap"]
    inp_diag = parse_calculix_inp_diagnostics(deck.inp_text)
    mystran = parse_mystran_f06_parity(deck.f06_text, bdf_text=deck.bdf_text)
    calculix = parse_calculix_dat_parity(deck.dat_text, inp_diagnostics=inp_diag)

    assert mystran.solver_license == MYSTRAN_LICENSE == "MIT"
    assert calculix.solver_license == CALCULIX_LICENSE == "GPL-2.0-only"
    assert mystran.critical_blf == S37_WINGBOX_RIBBED_BLF_MYSTRAN
    assert calculix.critical_blf == S37_WINGBOX_RIBBED_BLF_CALCULIX

    res = evaluate_dual_solver_parity_v2(
        deck.case_id, mystran, calculix, inp_diagnostics=inp_diag, require_buckling=True
    )
    assert not res.passed
    assert res.gate_action == "BLOCK_OR_FAIL"
    assert res.gpl_runtime_linked is False
    assert res.compliance_notice == COMPLIANCE_NOTICE
    assert res.buckling_rel_diff == Decimal("0.640595")
    exact_pct = (
        abs(S37_WINGBOX_RIBBED_BLF_MYSTRAN - S37_WINGBOX_RIBBED_BLF_CALCULIX)
        / max(S37_WINGBOX_RIBBED_BLF_MYSTRAN, S37_WINGBOX_RIBBED_BLF_CALCULIX)
        * Decimal("100")
    ).quantize(Decimal("0.001"))
    assert exact_pct == Decimal("64.059")
    assert "FEM_BUCKLING_PARITY_EXCEEDED" in res.canonical_error_codes
    assert "FEM_SOL105_SHELL_KG_DIVERGENCE" in res.canonical_error_codes


def test_s37_evidence_s4r_hourglass_locking_2_952_vs_8_859_blocked() -> None:
    decks = {d.case_id: d for d in build_reproducible_b5_fem_v2_mini_decks()}
    deck = decks["wingbox_s4r_hourglass_locking_trap"]
    inp_diag = parse_calculix_inp_diagnostics(deck.inp_text)
    mystran = parse_mystran_f06_parity(deck.f06_text, bdf_text=deck.bdf_text)
    calculix = parse_calculix_dat_parity(deck.dat_text, inp_diagnostics=inp_diag)

    assert inp_diag.uses_s4r is True
    assert mystran.max_displacement_mm == S37_S4R_REF_DISP_MM
    assert calculix.max_displacement_mm == S37_S4R_LOCKED_DISP_MM

    res = evaluate_dual_solver_parity_v2(deck.case_id, mystran, calculix, inp_diagnostics=inp_diag)
    assert not res.passed
    assert res.displacement_rel_diff == Decimal("0.666780")
    assert res.displacement_ratio_ccx_to_mystran == Decimal("0.333220")
    assert {
        "FEM_S4R_ELEMENT_FORBIDDEN_FOR_PARITY",
        "FEM_S4R_HOURGLASS_LOCKING",
        "FEM_DISPLACEMENT_PARITY_EXCEEDED",
    }.issubset(set(res.canonical_error_codes))


def test_s37_evidence_unribbed_tip_point_load_18_14_vs_9_92_blocked() -> None:
    decks = {d.case_id: d for d in build_reproducible_b5_fem_v2_mini_decks()}
    deck = decks["wingbox_unribbed_tip_load_trap"]
    inp_diag = parse_calculix_inp_diagnostics(deck.inp_text)
    mystran = parse_mystran_f06_parity(deck.f06_text, bdf_text=deck.bdf_text)
    calculix = parse_calculix_dat_parity(deck.dat_text, inp_diagnostics=inp_diag)

    assert inp_diag.has_ribs is False
    assert inp_diag.has_tip_concentrated_cload is True
    assert mystran.max_displacement_mm == S37_UNRIBBED_TIP_MYSTRAN_MM
    assert calculix.max_displacement_mm == S37_UNRIBBED_TIP_CALCULIX_MM

    res = evaluate_dual_solver_parity_v2(deck.case_id, mystran, calculix, inp_diagnostics=inp_diag)
    assert not res.passed
    assert res.displacement_rel_diff == Decimal("0.453142")
    assert {
        "FEM_UNRIBBED_TIP_POINT_LOAD_SINGULARITY",
        "FEM_DISPLACEMENT_PARITY_EXCEEDED",
    }.issubset(set(res.canonical_error_codes))


def test_s37_evidence_pcrm9_centroid_vs_gauss_ip_37_747_pct_and_extrapolation_fix() -> None:
    decks = {d.case_id: d for d in build_reproducible_b5_fem_v2_mini_decks()}

    # 1. Raw mixed CENTROID_FIBER vs GAUSS_IP MUST BLOCK at exact 37.747% gap
    trap = decks["pcrm9_centroid_vs_gauss_ip_trap"]
    inp_diag = parse_calculix_inp_diagnostics(trap.inp_text)
    m_trap = parse_mystran_f06_parity(trap.f06_text, bdf_text=trap.bdf_text)
    c_raw = parse_calculix_dat_parity(
        trap.dat_text, inp_diagnostics=inp_diag, apply_ip_extrapolation=False
    )
    res_trap = evaluate_dual_solver_parity_v2(trap.case_id, m_trap, c_raw, inp_diagnostics=inp_diag)
    assert not res_trap.passed
    assert res_trap.stress_rel_diff == Decimal("0.377470")
    assert (res_trap.stress_rel_diff * Decimal("100")).quantize(
        Decimal("0.001")
    ) == S37_PCRM9_STRESS_GAP_PCT
    assert {
        "FEM_STRESS_SAMPLING_LOCATION_MISMATCH",
        "FEM_STRESS_PARITY_EXCEEDED",
    }.issubset(set(res_trap.canonical_error_codes))

    # 2. Extrapolated GAUSS_IP -> Z1/Z2 centroid resolves the 37.747% artifact cleanly
    clean = decks["pcrm9_extrapolated_centroid_clean_control"]
    c_extrap = parse_calculix_dat_parity(
        clean.dat_text, inp_diagnostics=inp_diag, apply_ip_extrapolation=True
    )
    assert (
        c_extrap.stress_sampling_location == StressSamplingLocation.GAUSS_IP_EXTRAPOLATED_CENTROID
    )
    assert c_extrap.extrapolation_result is not None
    assert c_extrap.extrapolation_result.raw_ip_vs_outer_gap_pct == S37_PCRM9_STRESS_GAP_PCT
    assert c_extrap.peak_von_mises_mpa == Decimal("138.6400")

    res_clean = evaluate_dual_solver_parity_v2(
        clean.case_id, m_trap, c_extrap, inp_diagnostics=inp_diag
    )
    assert res_clean.passed
    assert res_clean.stress_rel_diff == Decimal("0.000000")


def test_gauss_ip_extrapolation_pure_membrane_and_pure_bending_exact_physics() -> None:
    # Pure membrane: top == bottom -> outer fiber equals membrane stress (0% gap)
    mem_t = StressTensor3D(
        Decimal("100"), Decimal("20"), Decimal("0"), Decimal("15"), Decimal("0"), Decimal("0")
    )
    res_mem = extrapolate_gauss_ip_to_shell_centroid_decimal([mem_t] * 4, [mem_t] * 4)
    assert res_mem.outer_fiber_z2_top.sxx == Decimal("100.0000")
    assert res_mem.outer_fiber_z1_bottom.sxx == Decimal("100.0000")
    assert res_mem.raw_ip_vs_outer_gap_pct == Decimal("0.000")

    # Pure bending: top == -bottom == +100 MPa at zeta=+/-1/sqrt(3) -> outer = +/-173.2051 MPa
    # Deficit = (1 - 1/sqrt(3)) = 42.265%
    top_b = StressTensor3D(
        Decimal("100"), Decimal("0"), Decimal("0"), Decimal("0"), Decimal("0"), Decimal("0")
    )
    bot_b = StressTensor3D(
        Decimal("-100"), Decimal("0"), Decimal("0"), Decimal("0"), Decimal("0"), Decimal("0")
    )
    res_bend = extrapolate_gauss_ip_to_shell_centroid_decimal([top_b] * 4, [bot_b] * 4)
    assert res_bend.extrapolation_factor_sqrt3 == Decimal("1.732051")
    assert res_bend.membrane_centroid.sxx == Decimal("0.0000")
    assert res_bend.outer_fiber_z2_top.sxx == Decimal("173.2051")
    assert res_bend.outer_fiber_z1_bottom.sxx == Decimal("-173.2051")
    assert res_bend.raw_ip_vs_outer_gap_pct == Decimal("42.265")


def test_license_boundary_blocks_gpl_runtime_linking_and_inprocess_copyleft() -> None:
    m = MystranF06ParitySummary(
        solver_name="MYSTRAN",
        solver_license="MIT",
        invocation_mode="offline_reference_artifact",
        element_types=("CQUAD4",),
        has_ribs=True,
        has_tip_point_load=False,
        has_tip_rbe3_distributor=False,
        positive_buckling_factors=(Decimal("5.0"),),
        negative_buckling_factors=(),
        critical_blf=Decimal("5.0"),
        max_displacement_mm=Decimal("5.0"),
        peak_von_mises_mpa=None,
        stress_sampling_location=StressSamplingLocation.CENTROID_FIBER,
        fatal_or_overflow_detected=False,
        sha256="a" * 64,
    )
    c_ok = CalculixOutputParitySummary(
        solver_name="CalculiX",
        solver_license="GPL-2.0-only",
        invocation_mode="external_cli_subprocess_only",
        element_types=("S8R",),
        positive_buckling_factors=(Decimal("5.01"),),
        negative_buckling_factors=(),
        critical_blf=Decimal("5.01"),
        max_displacement_mm=Decimal("5.01"),
        raw_gauss_ip_tensors=(),
        extrapolation_result=None,
        peak_von_mises_mpa=None,
        stress_sampling_location=StressSamplingLocation.UNKNOWN,
        fatal_or_overflow_detected=False,
        sha256="b" * 64,
    )
    with pytest.raises(DualSolverLicenseBoundaryError):
        evaluate_dual_solver_parity_v2("lic_flag", m, c_ok, gpl_runtime_linked=True)

    c_bad_mode = CalculixOutputParitySummary(
        solver_name="CalculiX",
        solver_license="GPL-2.0-only",
        invocation_mode="in_process_ctypes_link",
        element_types=("S8R",),
        positive_buckling_factors=(Decimal("5.01"),),
        negative_buckling_factors=(),
        critical_blf=Decimal("5.01"),
        max_displacement_mm=Decimal("5.01"),
        raw_gauss_ip_tensors=(),
        extrapolation_result=None,
        peak_von_mises_mpa=None,
        stress_sampling_location=StressSamplingLocation.UNKNOWN,
        fatal_or_overflow_detected=False,
        sha256="b" * 64,
    )
    with pytest.raises(DualSolverLicenseBoundaryError):
        evaluate_dual_solver_parity_v2("lic_mode", m, c_bad_mode)


def test_parser_guards_negative_blf_overflow_fatal_buckle_load_and_include_traversal() -> None:
    # Negative buckling mode filtered cleanly; smallest positive mode selected
    f06_neg = (
        "MODE 1  BUCKLING LOAD FACTOR = -2.4500\n"
        "MODE 2  BUCKLING LOAD FACTOR = 4.1200\n"
        "MAX_DISP_MM = 5.0000\n"
    )
    m_neg = parse_mystran_f06_parity(f06_neg)
    assert m_neg.negative_buckling_factors == (Decimal("-2.4500"),)
    assert m_neg.critical_blf == Decimal("4.1200")

    # Fortran **** overflow & *ERROR trigger FEM_SOLVER_FATAL_OR_OVERFLOW
    dat_bad = (
        "     B U C K L I N G   F A C T O R   O U T P U T\n"
        " MODE NO       BUCKLING FACTOR\n"
        "       1       4.1300\n"
        " *ERROR: NONPOSITIVE JACOBIAN\n"
        "  11  ****  0.0  0.0\n"
    )
    c_bad = parse_calculix_dat_parity(dat_bad)
    assert c_bad.fatal_or_overflow_detected is True

    # *INCLUDE traversal, *SHELL SECTION COMPOSITE on S4, *BUCKLE missing in-step load
    bad_inp = (
        "*INCLUDE, INPUT=../../etc/passwd\n"
        "*NODE\n1,0,0,0\n"
        "*ELEMENT, TYPE=S4, ELSET=E1\n1,1,1,1,1\n"
        "*SHELL SECTION, ELSET=E1, COMPOSITE\n"
        "*STEP\n*BUCKLE\n4\n*END STEP\n"
    )
    diag = parse_calculix_inp_diagnostics(bad_inp)
    assert diag.unsafe_include_path is True
    assert diag.composite_non_s8r_violation is True
    assert diag.buckle_missing_instep_load is True

    res = evaluate_dual_solver_parity_v2("guards", m_neg, c_bad, inp_diagnostics=diag)
    assert not res.passed
    assert {
        "FEM_SOLVER_FATAL_OR_OVERFLOW",
        "FEM_UNSAFE_INCLUDE_PATH",
        "FEM_CALCULIX_COMPOSITE_REQUIRES_S8R",
        "FEM_CALCULIX_BUCKLE_MISSING_INSTEP_LOAD",
    }.issubset(set(res.canonical_error_codes))


def test_full_b5_fem_v2_parity_suite_and_cli_offline_zero_float(
    capsys: pytest.CaptureFixture[str],
) -> None:
    report = run_b5_fem_v2_parity_suite()
    assert report.passed is True
    assert report.gpl_runtime_linked is False
    assert report.compliance_notice == COMPLIANCE_NOTICE
    assert report.total_cases == 7
    assert report.trap_cases == 4
    assert report.clean_control_cases == 2
    assert report.analytical_control_cases == 1
    assert report.max_node_count <= 500
    for outcome in report.case_outcomes:
        assert outcome.passed is True, f"{outcome.case_id}: {outcome.failure_reasons}"

    payload = report.to_dict()
    _assert_no_python_floats(payload)
    jcs_bytes = canonical_jcs_bytes(payload)
    assert len(jcs_bytes) > 100

    # CLI offline execution smoke test
    rc = cli_main(["run-b5-fem-v2"])
    assert rc == 0
    captured = json.loads(capsys.readouterr().out)
    assert captured["passed"] is True
    assert captured["gpl_runtime_linked"] is False
    assert captured["compliance_notice"] == COMPLIANCE_NOTICE
    _assert_no_python_floats(captured)


@pytest.mark.parametrize(
    ("mem", "bend", "scale"),
    [
        (Decimal("0.000"), Decimal("50.000"), Decimal("2.00")),
        (Decimal("14.820"), Decimal("71.488"), Decimal("1.50")),
        (Decimal("-120.500"), Decimal("85.250"), Decimal("3.25")),
        (Decimal("250.000"), Decimal("10.000"), Decimal("4.00")),
        (Decimal("-45.125"), Decimal("310.750"), Decimal("7.50")),
        (Decimal("500.000"), Decimal("500.000"), Decimal("10.00")),
    ],
)
def test_gauss_ip_extrapolation_exact_linearity_and_outer_fiber_bound(
    mem: Decimal,
    bend: Decimal,
    scale: Decimal,
) -> None:
    top_1 = StressTensor3D(
        mem + bend, Decimal("0"), Decimal("0"), Decimal("0"), Decimal("0"), Decimal("0")
    )
    bot_1 = StressTensor3D(
        mem - bend, Decimal("0"), Decimal("0"), Decimal("0"), Decimal("0"), Decimal("0")
    )
    r1 = extrapolate_gauss_ip_to_shell_centroid_decimal([top_1] * 4, [bot_1] * 4)

    top_s = StressTensor3D(
        (mem + bend) * scale, Decimal("0"), Decimal("0"), Decimal("0"), Decimal("0"), Decimal("0")
    )
    bot_s = StressTensor3D(
        (mem - bend) * scale, Decimal("0"), Decimal("0"), Decimal("0"), Decimal("0"), Decimal("0")
    )
    rs = extrapolate_gauss_ip_to_shell_centroid_decimal([top_s] * 4, [bot_s] * 4)

    # Outer fiber von Mises must always >= raw Gauss IP von Mises for uniaxial membrane+bending
    assert r1.peak_extrapolated_outer_von_mises_mpa >= r1.peak_raw_ip_von_mises_mpa
    # Linear scaling invariant: scaled outer fiber matches scale * base within 0.01 MPa quantization
    expected_scaled = (r1.peak_extrapolated_outer_von_mises_mpa * scale).quantize(Decimal("0.0001"))
    assert abs(rs.peak_extrapolated_outer_von_mises_mpa - expected_scaled) <= Decimal("0.01")
    # Pure-Decimal von Mises sanity
    assert compute_von_mises_decimal(
        mem, Decimal("0"), Decimal("0"), Decimal("0"), Decimal("0"), Decimal("0")
    ) == abs(mem).quantize(Decimal("0.0001"))
