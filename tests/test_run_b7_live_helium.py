"""Offline tests for scripts/run_b7_live_helium.py (0 HTTP calls, pure Decimal).

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import ast
import json
import sys
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.live_external_audit import (
    MODEL_CATALOG,
    ModelAvailabilityError,
    RawModelResponse,
)
from evidence_benchmarks.provenance import sha256_file

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO_ROOT / "scripts" / "run_b7_live_helium.py"


def _load_runner() -> Any:
    scripts_dir = str(REPO_ROOT / "scripts")
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    import run_b7_live_helium

    return run_b7_live_helium


def _assert_no_floats(obj: Any, path: str = "$") -> None:
    assert not isinstance(obj, float), f"Unexpected float at {path}: {obj!r}"
    if isinstance(obj, dict):
        for k, v in obj.items():
            _assert_no_floats(v, f"{path}.{k}")
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            _assert_no_floats(item, f"{path}[{idx}]")


def test_runner_ast_has_no_float_literals_or_float_calls() -> None:
    tree = ast.parse(SCRIPT_PATH.read_text(encoding="utf-8"), filename=str(SCRIPT_PATH))
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant):
            assert not isinstance(node.value, (float, complex)), f"float at line {node.lineno}"
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id != "float", f"float() call at line {node.lineno}"


def test_dry_run_budget_pass_and_tight_cap_fail(capsys: pytest.CaptureFixture[str]) -> None:
    mod = _load_runner()

    rc_ok = mod.main(["--dry-run", "--max-budget-eur", "5.00"])
    out_ok = json.loads(capsys.readouterr().out)
    assert rc_ok == 0
    assert out_ok["compliance_notice"] == COMPLIANCE_NOTICE
    assert out_ok["network_calls_made"] == 0
    assert out_ok["actual_spent_eur"] == "0.000000"
    assert out_ok["fits_worst_case_budget"] is True
    assert out_ok["selected_estimate"]["calls_nominal"] == 48
    assert out_ok["full_suite_estimate"]["calls_nominal"] == 864
    assert Decimal(out_ok["selected_estimate"]["worst_case_cost_eur"]) <= Decimal("5.00")
    assert "gemini-4-neon" in out_ok["policy_excluded_models_enforced"]
    _assert_no_floats(out_ok)

    rc_tight = mod.main(["--dry-run", "--max-budget-eur", "0.001"])
    out_tight = json.loads(capsys.readouterr().out)
    assert rc_tight == 2
    assert out_tight["fits_worst_case_budget"] is False
    assert out_tight["network_calls_made"] == 0
    _assert_no_floats(out_tight)


def test_gemini_4_neon_and_strict_allowlist_rejected(
    capsys: pytest.CaptureFixture[str],
) -> None:
    mod = _load_runner()

    rc_dry = mod.main(["--dry-run", "--model", "gemini-4-neon"])
    err_dry = json.loads(capsys.readouterr().err)
    assert rc_dry == 2
    assert err_dry["error"] == "model_policy_rejected"
    assert "POLICY_EXCLUDED_MODELS" in err_dry["detail"]

    rc_mock = mod.main(["--model", "gemini-4-neon"])
    err_mock = json.loads(capsys.readouterr().err)
    assert rc_mock == 2
    assert err_mock["error"] == "model_policy_rejected"
    assert "POLICY_EXCLUDED_MODELS" in err_mock["detail"]

    rc_strict = mod.main(["--dry-run", "--model", "gemini-3.8-flash", "--strict-allowlist"])
    err_strict = json.loads(capsys.readouterr().err)
    assert rc_strict == 2
    assert err_strict["error"] == "model_policy_rejected"


def test_offline_mock_mode_produces_scorecard_and_verified_sha256sums(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    mod = _load_runner()
    out_dir = tmp_path / "b7_mock"

    rc = mod.main(["--cases-per-stage", "2", "--out-dir", str(out_dir)])
    summary = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert summary["compliance_notice"] == COMPLIANCE_NOTICE
    assert summary["evidence_mode"] == "FIXTURE_GATEWAY"
    assert summary["is_live_score"] is False
    assert summary["honest_label"] == "OFFLINE_FIXTURE_MOCK_NOT_LIVE_SCORE"
    assert summary["cases_planned"] == 16
    assert summary["cases_completed"] == 16
    assert summary["cases_exact_match"] == 16
    score_d = Decimal(summary["final_score"])
    assert Decimal("0.00") <= score_d <= Decimal("1000.00")

    report_path = out_dir / "b7_live_helium_report.json"
    sums_path = out_dir / "SHA256SUMS.txt"
    assert report_path.is_file()
    assert sums_path.is_file()

    report_data = json.loads(report_path.read_text(encoding="utf-8"))
    _assert_no_floats(report_data)
    assert report_data["compliance_notice"] == COMPLIANCE_NOTICE
    assert report_data["evidence_mode"] == "FIXTURE_GATEWAY"
    assert report_data["scorecard"]["final_score"] == summary["final_score"]
    assert len(report_data["traces"]) == 16

    sum_lines = [
        ln.strip()
        for ln in sums_path.read_text(encoding="utf-8").splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    assert len(sum_lines) == 1
    expected_sha, expected_name = sum_lines[0].split()
    assert expected_name == report_path.name
    assert expected_sha == sha256_file(report_path)


def test_budget_kill_switch_stops_mid_run_via_fake_transport() -> None:
    mod = _load_runner()
    calls_made = 0

    def _expensive_fake_transport(_model_id: str, _req: dict[str, Any]) -> RawModelResponse:
        nonlocal calls_made
        calls_made += 1
        raw = json.dumps(
            {
                "verdict": "VALID_PASS",
                "error_code": "NONE",
                "confidence": "0.9000",
                "rationale": "fake response",
                "compliance_notice": COMPLIANCE_NOTICE,
            }
        )
        return RawModelResponse(
            http_status=200,
            raw_text=raw,
            finish_reason="STOP",
            input_tokens=4000,
            output_tokens=2000,
            thoughts_tokens=1024,
        )

    rep = mod.run_b7_campaign(
        model_id="gemini-4-helium",
        thinking_budget=1024,
        max_budget_eur=Decimal("0.04"),
        cases_per_stage=2,
        transport=_expensive_fake_transport,
        sleep_fn=lambda _s: None,
    )
    assert rep["aborted_for_budget"] is True
    assert rep["stop_reason"] == "BUDGET_CAP_REACHED"
    assert 0 < calls_made < 16
    assert rep["cases_completed"] < 16
    assert Decimal(rep["ledger"]["spent_eur"]) <= Decimal("0.04")
    _assert_no_floats(rep)


def test_request_payload_thinking_budget_and_missing_api_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mod = _load_runner()
    profile = MODEL_CATALOG["gemini-4-helium"]
    cases = mod.load_b7_eval_cases(cases_per_stage=1, full=False)
    req = mod.build_b7_generation_request(profile, cases[0], thinking_budget=1024)
    assert req["generationConfig"]["thinkingConfig"] == {"thinkingBudget": 1024}
    assert req["generationConfig"]["responseMimeType"] == "application/json"
    assert req["generationConfig"]["maxOutputTokens"] >= 8192

    # Missing GEMINI_API_KEY must fail cleanly without leaking anything.
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    with pytest.raises(ModelAvailabilityError, match="GEMINI_API_KEY"):
        mod.default_b7_live_http_transport("gemini-4-helium", req)

    with pytest.raises(ModelAvailabilityError, match="GEMINI_API_KEY"):
        mod.run_b7_campaign(
            model_id="gemini-4-helium",
            cases_per_stage=1,
            allow_live_llm=True,
        )


def test_abstain_alias_normalization_and_checkpoint_resume_and_workers(tmp_path: Path) -> None:
    mod = _load_runner()
    assert mod._canonical_verdict_label("ABSTAIN") == "ABSTAIN"
    assert mod._canonical_verdict_label("MUST_ABSTAIN") == "ABSTAIN"
    assert mod._canonical_verdict_label("VALID_PASS") == "VALID_PASS"

    ckpt = tmp_path / "b7_progress.jsonl"
    calls_first: list[str] = []
    cases = mod.load_b7_eval_cases(cases_per_stage=1, full=False)
    mock_fn = mod.build_b7_offline_mock_transport(cases, thinking_budget=1024)

    def _counting_fn(model_id: str, req: dict[str, object]) -> object:
        calls_first.append(model_id)
        return mock_fn(model_id, req)

    rep1 = mod.run_b7_campaign(
        model_id="gemini-4-helium",
        cases_per_stage=1,
        workers=4,
        checkpoint_file=ckpt,
        resume=False,
        transport=_counting_fn,
        sleep_fn=lambda _s: None,
    )
    assert rep1["cases_completed"] == len(cases)
    assert len(calls_first) == len(cases)
    assert ckpt.is_file()
    assert len(ckpt.read_text(encoding="utf-8").splitlines()) == len(cases)

    # Resuming with all cases checkpointed makes ZERO additional calls.
    calls_second: list[str] = []

    def _zero_call_fn(model_id: str, req: dict[str, object]) -> object:
        calls_second.append(model_id)
        return mock_fn(model_id, req)

    rep2 = mod.run_b7_campaign(
        model_id="gemini-4-helium",
        cases_per_stage=1,
        workers=4,
        checkpoint_file=ckpt,
        resume=True,
        transport=_zero_call_fn,
        sleep_fn=lambda _s: None,
    )
    assert len(calls_second) == 0
    assert rep2["cases_completed"] == len(cases)
    assert [t["case_id"] for t in rep2["traces"]] == [c.case_id for c in cases]
    _assert_no_floats(rep2)
