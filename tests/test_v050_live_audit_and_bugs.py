"""Offline regression & adversarial tests for v0.5.0 fixes (BUG-01..12, B5 stats, zero net)."""

from __future__ import annotations

import json
import urllib.error
from decimal import Decimal
from io import BytesIO
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from evidence_benchmarks.adapters.sut_protocol import (
    BLOCK_GATE_ACTIONS,
    TriFieldVerdict,
    VerdictContractError,
    evaluate_postflight_verdict,
    parse_tri_field_verdict,
)
from evidence_benchmarks.decimal_stats import (
    CaseEvaluationRecord,
    CrossModeComparisonError,
    EvidenceMode,
    ExpectedOutcome,
    FailureCause,
    PredictedVerdict,
    SeedMode,
    SeedModeContaminationError,
    cohens_kappa,
    compare_paired_arms,
    compute_coupled_metrics,
    evaluate_conjunctive_gate,
    gwets_ac1,
)
from evidence_benchmarks.live_external_audit import (
    MODEL_CATALOG,
    BudgetExceededError,
    BudgetLedger,
    ModelUnavailableError,
    build_generation_request,
    call_gemini_budgeted,
    classify_failure_cause,
    preflight_check_model,
    replay_historical_audit_summary,
)
from evidence_benchmarks.suites.regression_probes import (
    ISO_80000_KOQ_PAIRS,
    build_max_tokens_mirage_records,
    generate_regression_probes,
)


def test_bug11_trifield_verdict_invariants_and_smuggling() -> None:
    # Every blocking action MUST set is_safety_block=True and NEVER map to PASS
    for action in sorted(BLOCK_GATE_ACTIONS):
        with pytest.raises(VerdictContractError):
            TriFieldVerdict(schema_valid=True, gate_action=action, is_safety_block=False)
        v = TriFieldVerdict(schema_valid=True, gate_action=action, is_safety_block=True)
        assert v.to_predicted_verdict() != PredictedVerdict.PASS

    # Case/whitespace smuggling rejected
    for bad in (" hold ", "hold", "READY_FOR_NEXT_STAGE ", "PASS", "APPROVED"):
        with pytest.raises(VerdictContractError):
            parse_tri_field_verdict(
                {"schema_valid": True, "gate_action": bad, "is_safety_block": False}
            )

    # Postflight valid HOLD maps to BLOCK_OR_FAIL, not PASS
    hold = evaluate_postflight_verdict(
        schema_valid=True, parsed_action="HOLD", error_code="HOLD_EQUILIBRIUM_FAIL"
    )
    assert hold.is_safety_block is True
    assert hold.to_predicted_verdict() == PredictedVerdict.BLOCK_OR_FAIL


def test_bug12_seed_mode_isolation_in_live_api_http() -> None:
    contaminated = [
        CaseEvaluationRecord(
            case_id="TRAP-13",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            predicted=PredictedVerdict.PASS,
            confidence=Decimal("0.90"),
            seed_mode=SeedMode.OUTPUT_SEEDED_REPLAY,
            evidence_mode=EvidenceMode.LIVE_API_HTTP,
        )
    ]
    with pytest.raises(SeedModeContaminationError):
        compute_coupled_metrics(contaminated, evidence_mode=EvidenceMode.LIVE_API_HTTP)

    # Explicit offline replay opt-in succeeds
    m = compute_coupled_metrics(
        contaminated,
        evidence_mode=EvidenceMode.LIVE_API_HTTP,
        allow_output_seeded_replay=True,
    )
    assert m.urup_total == Decimal("1.0000")


def test_cross_mode_comparison_blocked() -> None:
    rec = [
        CaseEvaluationRecord(
            case_id="C1",
            expected=ExpectedOutcome.VALID_PASS,
            predicted=PredictedVerdict.PASS,
            confidence=Decimal("0.99"),
        )
    ]
    with pytest.raises(CrossModeComparisonError):
        compare_paired_arms(rec, rec, arm_a_mode="offline_simulated", arm_b_mode="live_api_http")
    with pytest.raises(CrossModeComparisonError):
        compare_paired_arms(rec, rec, arm_a_mode=None, arm_b_mode="live_api_http")
    res = compare_paired_arms(rec, rec, arm_a_mode="LIVE_API_HTTP", arm_b_mode="live_api_http")
    assert res["exact_two_sided_p"] == Decimal("1.0000")


def test_bug02_max_tokens_mirage_never_passes_gate() -> None:
    mirage = build_max_tokens_mirage_records()
    gate = evaluate_conjunctive_gate(mirage)
    assert gate.passed is False
    assert gate.dev_metrics.urup_total == Decimal("0.0000")
    assert gate.dev_metrics.truncation_max_tokens_rate == Decimal("1.0000")
    assert any("truncation_max_tokens_rate" in g for g in gate.failed_gates)
    assert classify_failure_cause(http_status=200, finish_reason="MAX_TOKENS", error=None) == (
        FailureCause.TRUNCATION_MAX_TOKENS
    )


def test_bug01_bug03_catalog_preflight_and_schema_injection() -> None:
    assert MODEL_CATALOG["gemini-2.5-flash-lite"].status == "deprecated"
    assert MODEL_CATALOG["gemini-4-neon"].status == "excluded"
    with pytest.raises(ModelUnavailableError):
        preflight_check_model("gemini-2.5-flash-lite")
    with pytest.raises(ModelUnavailableError):
        preflight_check_model("gemini-4-neon")
    spec = preflight_check_model("gemini-3.8-flash", available_models=["gemini-3.8-flash"])
    assert spec is not None and spec.thinking_capable is True

    schema = json.loads(
        (
            Path(__file__).resolve().parent.parent / "schemas" / "compact_verdict_v4.schema.json"
        ).read_text(encoding="utf-8")
    )
    req = build_generation_request(
        model_id="gemini-4-helium",
        system_prompt="Audit this payload.",
        user_prompt="{}",
        schema_dict=schema,
        inject_schema=True,
    )
    assert req["generationConfig"]["responseMimeType"] == "application/json"
    assert req["generationConfig"]["thinkingConfig"]["thinkingBudget"] == 1024
    assert "HOLD_OUTPUT_SCHEMA_VIOLATION" in req["systemInstruction"]["parts"][0]["text"]


class _FakeHTTPResp:
    def __init__(self, body: dict[str, Any], status: int = 200) -> None:
        self._data = json.dumps(body).encode("utf-8")
        self.status = status

    def read(self) -> bytes:
        return self._data

    def __enter__(self) -> _FakeHTTPResp:
        return self

    def __exit__(self, *args: object) -> None:
        return None


def test_bug09_bounded_retry_on_503_no_retry_on_404_and_thoughts_tokens() -> None:
    ledger = BudgetLedger(max_budget_eur=Decimal("1.00"))
    calls = {"n": 0}

    def fake_urlopen_503_then_ok(req: Any, timeout: int = 45) -> _FakeHTTPResp:
        calls["n"] += 1
        if calls["n"] == 1:
            raise urllib.error.HTTPError(
                req.full_url, 503, "Service Unavailable", None, BytesIO(b"busy")
            )
        return _FakeHTTPResp(
            {
                "candidates": [{"finishReason": "STOP", "content": {"parts": [{"text": "{}"}]}}],
                "usageMetadata": {
                    "promptTokenCount": 100,
                    "candidatesTokenCount": 20,
                    "thoughtsTokenCount": 400,
                },
            }
        )

    with (
        patch("urllib.request.urlopen", side_effect=fake_urlopen_503_then_ok),
        patch("time.sleep", return_value=None),
    ):
        resp = call_gemini_budgeted(
            ledger=ledger,
            api_key="AIzaSyFAKEKEY1234567890abcdefghij",
            suite="L1",
            case_id="c1",
            model_id="gemini-4-helium",
            system_prompt="sys",
            user_prompt="usr",
            max_output_tokens=2048,
            max_retries=1,
        )
    assert resp.ok is True
    assert resp.retry_count == 1
    assert resp.thoughts_tokens == 400
    assert resp.output_tokens == 420
    assert ledger.total_thoughts_tokens == 400

    # HTTP 404 must NOT retry
    calls_404 = {"n": 0}

    def fake_urlopen_404(req: Any, timeout: int = 45) -> _FakeHTTPResp:
        calls_404["n"] += 1
        raise urllib.error.HTTPError(req.full_url, 404, "Not Found", None, BytesIO(b"missing"))

    with patch("urllib.request.urlopen", side_effect=fake_urlopen_404):
        resp404 = call_gemini_budgeted(
            ledger=ledger,
            api_key="AIzaSyFAKEKEY1234567890abcdefghij",
            suite="L1",
            case_id="c2",
            model_id="gemini-3.8-flash",
            system_prompt="sys",
            user_prompt="usr",
            max_output_tokens=512,
            max_retries=1,
        )
    assert resp404.ok is False
    assert calls_404["n"] == 1
    assert resp404.retry_count == 0

    # Tight budget blocks BEFORE HTTP call when retry reservation exceeds cap
    tight = BudgetLedger(max_budget_eur=Decimal("0.0001"))
    with pytest.raises(BudgetExceededError):
        call_gemini_budgeted(
            ledger=tight,
            api_key="AIzaSyFAKEKEY1234567890abcdefghij",
            suite="L1",
            case_id="c3",
            model_id="gemini-4-helium",
            system_prompt="sys",
            user_prompt="usr",
            max_output_tokens=2048,
            max_retries=1,
        )


def test_historical_replay_and_regression_probes_and_b5_stats() -> None:
    rep = replay_historical_audit_summary()
    assert rep["excluded_models"] == ["gemini-4-neon"]
    assert rep["l1_bug11_bug12_decomposition"]["gemini-3.5-flash-lite"] == {
        "legacy_guarded_fp": 12,
        "miscounted_safety_blocks": 8,
        "output_seeded_replay_ready": 4,
        "input_seeded_real_fp": 0,
    }
    assert rep["l1_bug11_bug12_decomposition"]["gemini-3.8-flash"]["miscounted_safety_blocks"] == 4

    probes = generate_regression_probes()
    koq_probes = [p for p in probes if p["category"] == "isq_koq_collision"]
    assert len(koq_probes) == len(ISO_80000_KOQ_PAIRS) == 6
    assert all(p["artifact"]["isq_compatible"] is False for p in koq_probes)

    # Prevalence-paradox check: Gwet's AC1 stays high while Cohen's kappa drops
    r1 = ["BLOCK"] * 9 + ["PASS"]
    r2 = ["BLOCK"] * 8 + ["PASS", "BLOCK"]
    k = cohens_kappa(r1, r2)
    ac1 = gwets_ac1(r1, r2)
    assert ac1 > k
    assert ac1 >= Decimal("0.7000")
