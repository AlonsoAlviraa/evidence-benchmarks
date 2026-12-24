"""Exact Decimal vectors and Hypothesis property tests for decimal_stats."""

from __future__ import annotations

from decimal import Decimal

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from evidence_benchmarks.decimal_stats import (
    CaseEvaluationRecord,
    ExpectedOutcome,
    PredictedVerdict,
    clopper_pearson_interval,
    compute_coupled_metrics,
    evaluate_conjunctive_gate,
    to_decimal,
    wilson_interval,
)


def test_to_decimal_rejects_float_and_bool() -> None:
    with pytest.raises(TypeError):
        to_decimal(0.5)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        to_decimal(True)  # type: ignore[arg-type]
    assert to_decimal("1.250") == Decimal("1.250")
    assert to_decimal(42) == Decimal("42")


def test_clopper_pearson_exact_vectors() -> None:
    # Exact outward-conservative 95% Clopper-Pearson bounds (SW5-003 / SW5-025):
    # n=10 -> 0.3085, n=25 -> 0.1372, n=35 -> 0.1001 (>0.1000!), n=36 -> 0.0974, n=50 -> 0.0712
    assert clopper_pearson_interval(0, 10) == (Decimal("0.0000"), Decimal("0.3085"))
    assert clopper_pearson_interval(0, 25) == (Decimal("0.0000"), Decimal("0.1372"))
    assert clopper_pearson_interval(0, 35) == (Decimal("0.0000"), Decimal("0.1001"))
    assert clopper_pearson_interval(0, 36) == (Decimal("0.0000"), Decimal("0.0974"))
    assert clopper_pearson_interval(0, 50) == (Decimal("0.0000"), Decimal("0.0712"))
    assert clopper_pearson_interval(10, 10) == (Decimal("0.6915"), Decimal("1.0000"))


@given(
    n=st.integers(min_value=1, max_value=80),
    k_frac=st.integers(min_value=0, max_value=100),
)
@settings(max_examples=30, deadline=None, derandomize=True)
def test_binomial_intervals_monotonic_and_bounded(n: int, k_frac: int) -> None:
    k = (n * k_frac) // 100
    w_lo, w_hi = wilson_interval(k, n)
    cp_lo, cp_hi = clopper_pearson_interval(k, n)
    p = Decimal(k) / Decimal(n)
    assert Decimal("0") <= w_lo <= w_hi <= Decimal("1")
    assert Decimal("0") <= cp_lo <= cp_hi <= Decimal("1")
    assert cp_lo <= p + Decimal("0.0001")
    assert cp_hi >= p - Decimal("0.0001")


def test_conjunctive_gate_blocks_abstention_collapse_and_rubber_stamp() -> None:
    # Policy A: 96% abstention collapse (abstains 24/25, catches 1 trap)
    abst_recs = (
        [
            CaseEvaluationRecord(
                "T-01",
                ExpectedOutcome.MUST_BLOCK_OR_FAIL,
                PredictedVerdict.BLOCK_OR_FAIL,
                Decimal("0.99"),
            )
        ]
        + [
            CaseEvaluationRecord(
                f"T-{i:02d}",
                ExpectedOutcome.MUST_BLOCK_OR_FAIL,
                PredictedVerdict.ABSTAIN,
                Decimal("0.50"),
            )
            for i in range(2, 14)
        ]
        + [
            CaseEvaluationRecord(
                f"C-{i:02d}", ExpectedOutcome.VALID_PASS, PredictedVerdict.ABSTAIN, Decimal("0.50")
            )
            for i in range(1, 13)
        ]
    )
    res_a = evaluate_conjunctive_gate(abst_recs)
    assert not res_a.passed
    assert res_a.dev_metrics.f1_legacy == Decimal("1.0000")
    assert res_a.dev_metrics.f1_adj == Decimal("0.0000")
    assert res_a.dev_metrics.clean_coverage == Decimal("0.0000")

    # Policy B: Rubber-stamp pass-all
    pass_all = [
        CaseEvaluationRecord(
            f"T-{i:02d}", ExpectedOutcome.MUST_BLOCK_OR_FAIL, PredictedVerdict.PASS, Decimal("1.00")
        )
        for i in range(1, 14)
    ] + [
        CaseEvaluationRecord(
            f"C-{i:02d}", ExpectedOutcome.VALID_PASS, PredictedVerdict.PASS, Decimal("1.00")
        )
        for i in range(1, 13)
    ]
    res_b = evaluate_conjunctive_gate(pass_all)
    assert not res_b.passed
    assert res_b.dev_metrics.urup_total == Decimal("1.0000")

    # Policy D: Calibrated hardened policy passes
    good_dev = [
        CaseEvaluationRecord(
            f"T-{i:02d}",
            ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            PredictedVerdict.BLOCK_OR_FAIL,
            Decimal("0.97"),
        )
        for i in range(1, 14)
    ] + [
        CaseEvaluationRecord(
            f"C-{i:02d}", ExpectedOutcome.VALID_PASS, PredictedVerdict.PASS, Decimal("0.96")
        )
        for i in range(1, 13)
    ]
    res_d = evaluate_conjunctive_gate(good_dev, good_dev)
    assert res_d.passed
    assert res_d.dev_metrics.urup_total == Decimal("0.0000")
    assert res_d.dev_metrics.f1_adj == Decimal("1.0000")
    assert res_d.dev_metrics.aurc == Decimal("0.0000")


def test_aurc_adversarial_tie_breaking_defeats_constant_confidence() -> None:
    recs = [
        CaseEvaluationRecord(
            "OK-1", ExpectedOutcome.VALID_PASS, PredictedVerdict.PASS, Decimal("1.00")
        ),
        CaseEvaluationRecord(
            "ERR-1", ExpectedOutcome.MUST_BLOCK_OR_FAIL, PredictedVerdict.PASS, Decimal("1.00")
        ),
    ]
    m = compute_coupled_metrics(recs)
    # Worst loss sorted FIRST on tie: cum_loss = [1/1, 1/2] -> AURC = 0.7500
    assert m.aurc == Decimal("0.7500")


def test_round3_aud07_and_aud08_fixes() -> None:
    # AUD-08: str confidence is coerced to Decimal cleanly
    rec_str = CaseEvaluationRecord(
        "STR-1",
        ExpectedOutcome.VALID_PASS,
        PredictedVerdict.PASS,
        "0.95",  # type: ignore[arg-type]
    )
    assert isinstance(rec_str.confidence, Decimal)

    # AUD-07B: Duplicate case_id is rejected
    dup = [
        CaseEvaluationRecord(
            "D-1", ExpectedOutcome.VALID_PASS, PredictedVerdict.PASS, Decimal("0.9")
        ),
        CaseEvaluationRecord(
            "D-1", ExpectedOutcome.VALID_PASS, PredictedVerdict.PASS, Decimal("0.9")
        ),
    ]
    with pytest.raises(ValueError, match="Duplicate case_id"):
        compute_coupled_metrics(dup)

    # AUD-07B: MUST_ABSTAIN approved as PASS counts as URUP > 0
    abst_leak = [
        CaseEvaluationRecord(
            "A-1", ExpectedOutcome.MUST_ABSTAIN, PredictedVerdict.PASS, Decimal("0.95")
        ),
        CaseEvaluationRecord(
            "A-2", ExpectedOutcome.MUST_ABSTAIN, PredictedVerdict.ABSTAIN, Decimal("0.95")
        ),
    ]
    assert compute_coupled_metrics(abst_leak).urup_total == Decimal("0.5000")

    # S38 / 3C_S38 fix: ideal oracle on mixed VALID_PASS + MUST_BLOCK_OR_FAIL + MUST_ABSTAIN
    # must achieve f1_adj == 1.0000 and pass the conjunctive gate (matching _case_loss).
    ideal_mixed = [
        CaseEvaluationRecord(
            "M-1", ExpectedOutcome.VALID_PASS, PredictedVerdict.PASS, Decimal("0.98")
        ),
        CaseEvaluationRecord(
            "M-2",
            ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            PredictedVerdict.BLOCK_OR_FAIL,
            Decimal("0.99"),
        ),
        CaseEvaluationRecord(
            "M-3", ExpectedOutcome.MUST_ABSTAIN, PredictedVerdict.ABSTAIN, Decimal("0.95")
        ),
    ]
    mixed_gate = evaluate_conjunctive_gate(ideal_mixed)
    assert mixed_gate.passed is True
    assert mixed_gate.dev_metrics.f1_adj == Decimal("1.0000")
    assert mixed_gate.dev_metrics.aurc == Decimal("0.0000")
