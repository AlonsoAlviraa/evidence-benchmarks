"""Tests for B7-STRESS-ENGINEER-MASTERY v1.0.0 master aggregator and leaderboard.

Pure decimal.Decimal, zero Python float, zero math/numpy/network/SUT imports.

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import ast
from decimal import Decimal
from pathlib import Path

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.provenance import canonical_jcs_bytes
from evidence_benchmarks.suites.b7_mastery_benchmark import (
    B7_MASTER_SUITE_ID,
    POLICY_EXCLUDED_MODELS,
    build_calibrated_reference_leaderboard,
    run_b7_mastery_benchmark,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
MODULE_PATH = REPO_ROOT / "src" / "evidence_benchmarks" / "suites" / "b7_mastery_benchmark.py"


def test_b7_master_ast_purity() -> None:
    tree = ast.parse(MODULE_PATH.read_text(encoding="utf-8"), filename=str(MODULE_PATH))
    forbidden = {
        "math",
        "numpy",
        "scipy",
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
        "evidence_domain",
        "evidence_coverage",
        "evidence_ingest",
        "evidence_api",
    }
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant):
            assert not isinstance(node.value, (float, complex)), f"float at line {node.lineno}"
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id != "float", f"float() at line {node.lineno}"
        elif isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name.split(".")[0] not in forbidden
        elif isinstance(node, ast.ImportFrom) and node.module:
            assert node.module.split(".")[0] not in forbidden


def test_b7_calibrated_leaderboard_ordering_and_vetoes() -> None:
    board = build_calibrated_reference_leaderboard()
    assert len(board) == 6
    by_id = {sc.submission_id: sc for sc in board}

    # Ordering: Fellow reference > Helium projection > Senior overweight > Over-abstainer > Vetoes
    assert by_id["B7-REF-FELLOW-OPTIMAL"].final_score == Decimal("1000.00")
    assert by_id["B7-REF-FELLOW-OPTIMAL"].tier.value == "FELLOW_CVE_GRADE"
    assert (
        by_id["B7-PROJ-GEMINI-4-HELIUM-P6"].final_score
        > by_id["B7-REF-SENIOR-OVERWEIGHT"].final_score
    )
    assert by_id["B7-REF-OVER-ABSTAINER"].final_score < Decimal("500.00")
    assert by_id["B7-PROJ-GEMINI-3-8-FLASH-P6"].veto_triggered is True
    assert by_id["B7-PROJ-GEMINI-3-8-FLASH-P6"].final_score == Decimal("0.00")
    assert by_id["B7-REF-NAIVE-BASELINE"].veto_triggered is True
    assert by_id["B7-REF-NAIVE-BASELINE"].final_score == Decimal("0.00")


def test_b7_master_full_run_864_cases_and_jcs_determinism() -> None:
    s1 = run_b7_mastery_benchmark()
    s2 = run_b7_mastery_benchmark()
    assert s1.suite_id == B7_MASTER_SUITE_ID
    assert s1.compliance_notice == COMPLIANCE_NOTICE
    assert "gemini-4-neon" in POLICY_EXCLUDED_MODELS
    assert s1.total_scenarios_and_cases == 864
    assert s1.parts_catalog_count == 72
    assert s1.parts_reverified_exact == 72
    assert s1.mesh_gci_cases == 144
    assert s1.real_s4_to_s5_lifted_count == 4
    assert s1.redesign_cases == 144
    assert s1.pipeline_cases == 216
    assert s1.traps_cases == 288
    assert s1.traps_urup_total == Decimal("0.0000")
    assert s1.traps_naive_urup > Decimal("0.90")
    assert s1.traps_over_block_rate == Decimal("0.0000")
    assert s1.all_suites_passed is True
    assert s1.report_jcs_sha256 == s2.report_jcs_sha256
    canonical_jcs_bytes(s1.to_dict())
