"""Offline unit tests for BudgetLedger kill-switch, secret redaction, and Decimal accounting."""

from __future__ import annotations

from decimal import Decimal
from pathlib import Path

import pytest

from evidence_benchmarks.live_external_audit import (
    BudgetExceededError,
    BudgetLedger,
    get_model_rate_eur_per_1m,
    load_dotenv_in_memory,
    sanitize_secret,
)


def test_budget_ledger_aborts_before_exceeding_cap() -> None:
    ledger = BudgetLedger(max_budget_eur=Decimal("0.0005"))
    # First small call passes preflight and consumes budget
    ledger.check_preflight_or_raise(
        suite="L1",
        case_id="c1",
        model_id="gemini-2.5-flash-lite",
        prompt_text="hello world",
        max_output_tokens=512,
    )
    entry = ledger.record_call(
        suite="L1",
        case_id="c1",
        model_id="gemini-2.5-flash-lite",
        prompt_text="hello world",
        input_tokens=1000,
        output_tokens=500,
    )
    assert isinstance(entry.cost_eur, Decimal)
    assert ledger.spent_eur > Decimal("0")

    # Unknown expensive model hits preflight cap BEFORE HTTP call
    with pytest.raises(BudgetExceededError):
        ledger.check_preflight_or_raise(
            suite="L1",
            case_id="c2",
            model_id="unknown-huge-model",
            prompt_text="x" * 3000,
            max_output_tokens=1000,
        )
    assert ledger.aborted_for_budget is True
    summary = ledger.summary_dict()
    assert summary["total_calls"] == 1
    assert summary["pricing_basis"] == "ASSUMPTION"


def test_secret_sanitization_and_dotenv_loader(tmp_path: Path) -> None:
    fake_key = "AIzaSyFAKEKEY1234567890abcdefghij"
    msg = f"GET https://example.com?key={fake_key} failed"
    redacted = sanitize_secret(msg, fake_key)
    assert fake_key not in redacted
    assert "[REDACTED]" in redacted

    env_file = tmp_path / ".env"
    env_file.write_text(
        f'# comment\nGEMINI_API_KEY="{fake_key}"\nEVIDENCE_LLM_MODEL=gemini-2.5-flash-lite\n',
        encoding="utf-8",
    )
    parsed = load_dotenv_in_memory(env_file)
    assert parsed["GEMINI_API_KEY"] == fake_key
    assert parsed["EVIDENCE_LLM_MODEL"] == "gemini-2.5-flash-lite"


def test_unknown_model_uses_conservative_fallback_rate() -> None:
    in_r, out_r = get_model_rate_eur_per_1m("mystery-model-9000")
    assert in_r >= Decimal("2.50")
    assert out_r >= Decimal("15.00")
