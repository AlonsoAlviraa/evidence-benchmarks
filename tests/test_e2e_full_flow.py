"""Tests for the End-to-End 5-Stage Aerospace Flow benchmark & black-box adapters."""

from __future__ import annotations

from decimal import Decimal
from pathlib import Path

import pytest

from evidence_benchmarks.adapters.sut_protocol import (
    BudgetExhaustedError,
    LiveAdversarialAdapter,
    OfflineNetworkPolicyError,
    SealedHoldoutViolationError,
)
from evidence_benchmarks.suites.e2e_full_flow import (
    exact_mcnemar_p_value,
    generate_e2e_work_packages,
    run_e2e_full_flow_benchmark,
)


def test_e2e_full_flow_hardened_beats_no_agent_with_mcnemar_significance(tmp_path: Path) -> None:
    report = run_e2e_full_flow_benchmark(per_category=35, out_dir=tmp_path)
    assert report.total_packages == 175
    assert report.hardened_gate.passed
    assert report.hardened_gate.dev_metrics.urup_total == Decimal("0.0000")
    assert report.hardened_gate.dev_metrics.f1_adj == Decimal("1.0000")
    assert not report.baseline_gate.passed
    assert report.baseline_gate.dev_metrics.urup_total == Decimal("1.0000")
    assert report.mcnemar_b_hardened_only == 140
    assert report.mcnemar_c_baseline_only == 0
    assert report.mcnemar_p_value == Decimal("0.0000")
    assert (tmp_path / "e2e_scorecard.json").is_file()
    assert (tmp_path / "e2e_scorecard.md").is_file()


def test_exact_mcnemar_p_value_edge_cases() -> None:
    assert exact_mcnemar_p_value(0, 0) == Decimal("1.0000")
    assert exact_mcnemar_p_value(10, 10) == Decimal("1.0000")
    assert exact_mcnemar_p_value(10, 0) < Decimal("0.0050")


def test_live_adversarial_adapter_firewalls() -> None:
    pkg = generate_e2e_work_packages(per_category=35)[0]

    # Sealed holdout violation
    live_sealed = LiveAdversarialAdapter(allow_live_network=True)
    with pytest.raises(SealedHoldoutViolationError):
        live_sealed.evaluate_package(pkg, is_sealed_holdout=True)

    # Offline CI network block
    offline = LiveAdversarialAdapter(allow_live_network=False)
    with pytest.raises(OfflineNetworkPolicyError):
        offline.evaluate_package(pkg)

    # Budget exhaustion block
    capped = LiveAdversarialAdapter(allow_live_network=True, max_budget_usd=Decimal("0.04"))
    with pytest.raises(BudgetExhaustedError):
        capped.evaluate_package(pkg, estimated_cost_usd=Decimal("0.05"))
