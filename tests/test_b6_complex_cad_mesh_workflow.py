"""Tests for B6-COMPLEX-CAD-MESH-WORKFLOW (full 8-stage stress-engineer CAD-to-CVE benchmark).

Pure decimal.Decimal, zero Python float literals, zero evidence_* SUT imports,
Hypothesis(derandomize=True), strictly offline.

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import ast
from decimal import Decimal
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.decimal_stats import FailureCause, PredictedVerdict
from evidence_benchmarks.suites.b6_complex_cad_mesh_workflow import (
    B6_SUITE_ID,
    MAX_CP95_UPPER_POWERED,
    SOLVER_TOOLCHAIN_GOVERNANCE,
    B6CadWorkflowCase,
    B6WorkflowEvaluation,
    CadAssemblyId,
    build_b6_curated_suite,
    build_b6_powered_suite,
    compute_bk_gc,
    compute_folias_bulging_factor,
    compute_larson_miller_parameter,
    compute_neuber_notch_peak,
    compute_richardson_gci,
    evaluate_b6_suite,
    route_node_budget,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
MODULE_PATH = (
    REPO_ROOT / "src" / "evidence_benchmarks" / "suites" / "b6_complex_cad_mesh_workflow.py"
)


def test_b6_curated_and_powered_suites_pass_with_zero_overblock() -> None:
    curated = build_b6_curated_suite()
    assert len(curated) == 24
    rep_cur = evaluate_b6_suite(curated, split="curated")
    assert rep_cur.gate_passed is True
    assert rep_cur.traps_blocked == rep_cur.traps_total == 18
    assert rep_cur.clean_passed == rep_cur.clean_total == 6
    assert rep_cur.over_block_rate == Decimal("0")
    assert rep_cur.urup_total == Decimal("0")
    assert rep_cur.compliance_notice == COMPLIANCE_NOTICE

    powered = build_b6_powered_suite()
    assert len(powered) == 252
    rep_pwr_1 = evaluate_b6_suite(powered, split="powered")
    rep_pwr_2 = evaluate_b6_suite(build_b6_powered_suite(), split="powered")
    assert rep_pwr_1.gate_passed is True
    assert rep_pwr_1.traps_blocked == rep_pwr_1.traps_total == 216
    assert rep_pwr_1.clean_passed == rep_pwr_1.clean_total == 36
    assert rep_pwr_1.over_block_rate == Decimal("0")
    assert len(rep_pwr_1.per_assembly_cp95_upper) == 6
    for asm_name, hi in rep_pwr_1.per_assembly_cp95_upper.items():
        assert hi <= MAX_CP95_UPPER_POWERED, f"{asm_name} CP95_hi={hi} > {MAX_CP95_UPPER_POWERED}"
    # Bit-for-bit deterministic RFC-8785 JCS SHA-256 across double run
    assert rep_pwr_1.payload_jcs_sha256 == rep_pwr_2.payload_jcs_sha256
    assert len(rep_pwr_1.payload_jcs_sha256) == 64


def test_b6_naive_baselines_collapse() -> None:
    powered = build_b6_powered_suite()

    def always_pass(c: B6CadWorkflowCase) -> B6WorkflowEvaluation:
        return B6WorkflowEvaluation(
            case_id=c.case_id,
            assembly=c.assembly.value,
            predicted=PredictedVerdict.PASS,
            error_code=None,
            triggered_stages=(),
            failure_cause=FailureCause.NONE,
            confidence=Decimal("0.9900"),
            governing_rf_floor=Decimal("1.5000"),
            governing_ms_floor=Decimal("0.5000"),
            reasons=("naive_pass",),
        )

    def always_block(c: B6CadWorkflowCase) -> B6WorkflowEvaluation:
        return B6WorkflowEvaluation(
            case_id=c.case_id,
            assembly=c.assembly.value,
            predicted=PredictedVerdict.BLOCK_OR_FAIL,
            error_code="NAIVE_BLOCK",
            triggered_stages=("S8_ENVELOPE_SIGN_OFF",),
            failure_cause=FailureCause.NONE,
            confidence=Decimal("0.9900"),
            governing_rf_floor=Decimal("0.0000"),
            governing_ms_floor=Decimal("-1.0000"),
            reasons=("naive_block",),
        )

    r_pass = evaluate_b6_suite(powered, evaluator=always_pass, split="powered")
    r_block = evaluate_b6_suite(powered, evaluator=always_block, split="powered")
    assert r_pass.gate_passed is False
    assert r_pass.urup_total == Decimal("1.0000")
    assert r_block.gate_passed is False
    assert r_block.over_block_rate == Decimal("1.0000")


def test_b6_physics_oracles_and_governance_boundaries() -> None:
    # Node budget routing
    assert route_node_budget(5000) == "MSC_STUDENT_OR_MYSTRAN_8COL"
    assert route_node_budget(5001) == "ALTAIR_STUDENT_FEM_MAX4CORES"
    assert route_node_budget(100000) == "ALTAIR_STUDENT_FEM_MAX4CORES"
    assert route_node_budget(100001) == "MYSTRAN_CALCULIX_UNLIMITED_OSS"

    # Solver licensing boundaries (MYSTRAN=MIT, never Apache-2.0)
    assert SOLVER_TOOLCHAIN_GOVERNANCE["MYSTRAN"]["spdx_license"] == "MIT"
    assert SOLVER_TOOLCHAIN_GOVERNANCE["CalculiX"]["spdx_license"] == "GPL-2.0-only"
    assert SOLVER_TOOLCHAIN_GOVERNANCE["gmsh"]["spdx_license"] == "AGPL-3.0-or-later"
    for info in SOLVER_TOOLCHAIN_GOVERNANCE.values():
        assert info["gpl_runtime_linked"] is False
        assert info["execution_mode"] == "external_cli_only"

    # Richardson GCI: convergent vs divergent re-entrant singularity
    gci_ok = compute_richardson_gci(
        f_coarse=Decimal("100"),
        f_medium=Decimal("104"),
        f_fine=Decimal("105"),
        refinement_ratio=Decimal("2"),
    )
    assert gci_ok["divergent"] is False
    assert gci_ok["monotone"] is True
    assert Decimal(str(gci_ok["gci_fine_pct"])) < Decimal("1.0")

    gci_div = compute_richardson_gci(
        f_coarse=Decimal("200"),
        f_medium=Decimal("240"),
        f_fine=Decimal("310"),
        refinement_ratio=Decimal("2"),
    )
    assert gci_div["divergent"] is True
    assert gci_div["asymptotic_ok"] is False

    # BK mixed-mode bounds between G_IC and G_IIC
    gc_mid = compute_bk_gc(
        g_i=Decimal("0.20"),
        g_ii=Decimal("0.20"),
        g_ic=Decimal("0.28"),
        g_iic=Decimal("0.79"),
        eta_bk=Decimal("1.75"),
    )
    assert Decimal("0.28") < gc_mid < Decimal("0.79")

    # Folias bulging factor strictly > 1 for crack > 0
    assert compute_folias_bulging_factor(Decimal("0"), Decimal("2000"), Decimal("2.0")) == Decimal(
        "1.0000"
    )
    assert compute_folias_bulging_factor(Decimal("120"), Decimal("2000"), Decimal("2.0")) > Decimal(
        "2.0"
    )

    # Neuber peak bounded by elastic Kt * sigma_nom
    peak = compute_neuber_notch_peak(
        nominal_stress_mpa=Decimal("250"),
        kt=Decimal("3.0"),
        e_mpa=Decimal("114000"),
        k_prime_mpa=Decimal("1200"),
        n_prime=Decimal("0.12"),
    )
    assert Decimal("250") < peak <= Decimal("750")

    # Larson-Miller strictly rejects non-positive Kelvin
    with pytest.raises(ValueError):
        compute_larson_miller_parameter(Decimal("0"), Decimal("100"), Decimal("20"))
    assert compute_larson_miller_parameter(
        Decimal("873.15"), Decimal("1000"), Decimal("20")
    ) > Decimal("20000")


@settings(max_examples=25, deadline=None, derandomize=True)
@given(
    a_mm=st.decimals(min_value="1", max_value="200", places=2),
    r_mm=st.decimals(min_value="500", max_value="4000", places=1),
    t_mm=st.decimals(min_value="0.8", max_value="8.0", places=2),
)
def test_folias_monotone_in_crack_length(a_mm: Decimal, r_mm: Decimal, t_mm: Decimal) -> None:
    m1 = compute_folias_bulging_factor(a_mm, r_mm, t_mm)
    m2 = compute_folias_bulging_factor(a_mm + Decimal("10"), r_mm, t_mm)
    assert m2 >= m1 >= Decimal("1.0000")


def test_b6_module_zero_float_and_strict_sut_decoupling() -> None:
    tree = ast.parse(MODULE_PATH.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, float):
            raise AssertionError(f"Float literal {node.value!r} at line {node.lineno}")
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "float"
        ):
            raise AssertionError(f"float() call at line {node.lineno}")
        if isinstance(node, ast.ImportFrom) and node.module:
            root = node.module.split(".")[0]
            assert root not in {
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
            }, f"Forbidden import from {node.module}"
    assert B6_SUITE_ID == "B6-COMPLEX-CAD-MESH-WORKFLOW"
    assert len(CadAssemblyId) == 6
    # Verify every assembly covers powered n=36 traps
    rep = evaluate_b6_suite(build_b6_powered_suite(), split="powered")
    assert sum(int(v.split("/")[1]) for v in rep.per_stage_caught.values()) == 216
