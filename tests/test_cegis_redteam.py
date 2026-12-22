"""Tests for the Break-Your-Own-Eval CEGIS adversarial hardening loop."""

from __future__ import annotations

from decimal import Decimal

from evidence_benchmarks.cegis_redteam import run_cegis_hardening_loop


def test_cegis_loop_converges_monotonically_with_zero_clean_regressions() -> None:
    report = run_cegis_hardening_loop()
    assert report.converged
    assert len(report.iterations) == 9
    assert report.iterations[0].exploits_bypassed == 40
    assert report.iterations[0].exploitability_rate == Decimal("1.0000")
    assert report.iterations[-1].exploits_bypassed == 0
    assert report.iterations[-1].exploitability_rate == Decimal("0.0000")
    assert report.final_metrics.urup_total == Decimal("0.0000")
    assert report.final_metrics.urup_total_cp95 == (Decimal("0.0000"), Decimal("0.0881"))
    assert report.final_metrics.clean_coverage == Decimal("1.0000")
    assert report.final_metrics.f1_adj == Decimal("1.0000")
    assert report.final_metrics.aurc == Decimal("0.0000")
    assert report.gold_labels_mutated is False
    assert report.sealed_holdout_touched is False
    assert report.network_calls_made == 0
    assert len(report.quarantined_counterexamples) == 40

    # Verify strict monotonic decrease in bypassed exploits and 0 clean regressions every step
    prev = 41
    for snap in report.iterations:
        assert snap.exploits_bypassed < prev
        assert snap.clean_regressions == 0
        prev = snap.exploits_bypassed
