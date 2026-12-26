"""Offline tests for deterministic tool-coupled L3-v2 & L4-v2 F07 evaluation."""

from __future__ import annotations

from decimal import Decimal

from evidence_benchmarks.tool_coupled_eval import run_tool_coupled_l3_and_f07


def test_tool_coupled_l4_f07_zero_false_pass() -> None:
    reports = run_tool_coupled_l3_and_f07()
    f07 = reports["L4-v2-F07"]
    assert f07.total_cases >= 6
    assert f07.traps_false_pass == 0
    assert f07.urup_ceil == Decimal("0.0000")
    assert len(f07.report_sha256) == 64


def test_tool_coupled_l3_v2_deterministic_report() -> None:
    r1 = run_tool_coupled_l3_and_f07()["L3-v2"]
    r2 = run_tool_coupled_l3_and_f07()["L3-v2"]
    assert r1.total_cases == 72
    assert r1.traps_total == 36
    assert r1.clean_total == 36
    assert r1.report_sha256 == r2.report_sha256
    assert r1.traps_false_pass == 0
    assert r1.clean_over_block == 0
    assert r1.correct_cases == 72
    assert r1.urup_ceil == Decimal("0.0000")
    assert r1.over_block_rate_ceil == Decimal("0.0000")
