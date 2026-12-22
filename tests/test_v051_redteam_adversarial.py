"""Adversarial Red-Team regression suite for v0.5.1 (closes Labs Round-2 self-audit bypasses)."""

from __future__ import annotations

from decimal import Decimal

import pytest

from evidence_benchmarks.decimal_stats import (
    CaseEvaluationRecord,
    CrossModeComparisonError,
    EvidenceMode,
    ExpectedOutcome,
    FailureCause,
    PredictedVerdict,
    SeedMode,
    SeedModeContaminationError,
    compare_paired_arms,
)
from evidence_benchmarks.integrity_auditor import audit_runner_source_code
from evidence_benchmarks.live_external_audit import (
    NON_RETRYABLE_HTTP_STATUSES,
    BudgetLedger,
    classify_failure_cause,
    is_truncation_finish_reason,
)


def test_v051_budget_ledger_rejects_negative_and_bool_tokens() -> None:
    ledger = BudgetLedger(max_budget_eur=Decimal("1.00"))
    for bad in (-100, -1, True):
        with pytest.raises(ValueError):
            ledger.record_call(
                suite="L1",
                case_id="neg",
                model_id="gemini-3.8-flash",
                prompt_text="x",
                input_tokens=bad,
                output_tokens=10,
            )
        with pytest.raises(ValueError):
            ledger.record_call(
                suite="L1",
                case_id="neg",
                model_id="gemini-3.8-flash",
                prompt_text="x",
                input_tokens=10,
                output_tokens=bad,
            )
    with pytest.raises(ValueError):
        ledger.record_call(
            suite="L1",
            case_id="cached",
            model_id="gemini-3.8-flash",
            prompt_text="x",
            input_tokens=10,
            output_tokens=5,
            cached_tokens=50,
        )
    assert ledger.spent_eur == Decimal("0")


def test_v051_truncation_aliases_and_non_retryable_statuses() -> None:
    for fr in (
        "MAX_TOKENS",
        "length",
        "MAX_OUTPUT_TOKENS",
        "TOKEN_LIMIT",
        "FINISH_REASON_MAX_TOKENS",
    ):
        assert is_truncation_finish_reason(fr) is True
        assert classify_failure_cause(http_status=200, finish_reason=fr, error=None) == (
            FailureCause.TRUNCATION_MAX_TOKENS
        )
    assert {400, 401, 403, 404, 405, 422}.issubset(NON_RETRYABLE_HTTP_STATUSES)


def test_v051_gap02_blocks_all_covert_ast_and_reflection_bypasses() -> None:
    attacks = [
        "import ast\nt = ast.parse('1')\ngetattr(__builtins__, 'ev' + 'al')('1')",
        "import ast as A, subprocess as S\nA.parse('1')\nS.run(['ls'])",
        "# __subclasses__ __globals__\nimport ast, subprocess\nast.parse('1')",
        "import ast, builtins\nast.parse('1')\nbuiltins.__dict__['eval']('1')",
        "import ast\nast.parse('1')\nglobals()['__builtins__']['exec']('1')",
        "import ast\nfrom os import system\nast.parse('1')\nsystem('echo hi')",
    ]
    for i, src in enumerate(attacks):
        ids = {f.finding_id for f in audit_runner_source_code(src, f"atk_{i}.py")}
        assert ids & {"SANDBOX-001", "SANDBOX-002"}, f"v0.5.1 bypass #{i}: {src}"


def test_v051_compare_paired_arms_blocks_seed_mode_contamination_and_none() -> None:
    clean = [
        CaseEvaluationRecord(
            case_id="C1",
            expected=ExpectedOutcome.VALID_PASS,
            predicted=PredictedVerdict.PASS,
            confidence=Decimal("0.99"),
            evidence_mode=EvidenceMode.LIVE_API_HTTP,
        )
    ]
    poisoned = [
        CaseEvaluationRecord(
            case_id="C1",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            predicted=PredictedVerdict.PASS,
            confidence=Decimal("0.99"),
            seed_mode=SeedMode.OUTPUT_SEEDED_REPLAY,
            evidence_mode=EvidenceMode.LIVE_API_HTTP,
        )
    ]
    with pytest.raises(CrossModeComparisonError):
        compare_paired_arms(clean, clean, arm_a_mode=None, arm_b_mode=None)
    with pytest.raises(CrossModeComparisonError):
        compare_paired_arms(
            clean, clean, arm_a_mode=EvidenceMode.OFFLINE_SIMULATED, arm_b_mode=None
        )
    with pytest.raises(SeedModeContaminationError):
        compare_paired_arms(
            clean,
            poisoned,
            arm_a_mode=EvidenceMode.LIVE_API_HTTP,
            arm_b_mode=EvidenceMode.LIVE_API_HTTP,
        )
