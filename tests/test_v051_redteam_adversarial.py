"""v0.5.1 Adversarial Red-Team Tests against all v0.5.0 security & anti-Goodhart guards.

Verifies 0 bypasses across:
  1. BUG-11 (TriFieldVerdict): aliases, case/whitespace/separators, zero-width & NFKC homoglyphs,
     non-bool strings, blocking error codes paired with PASS, raw dict & JSON deserialization.
  2. BUG-12 (SeedModeContaminationError): omitted seed_mode, mismatched case/separators, None,
     uppercase evidence_mode, and mixed batches inside compare_paired_arms.
  3. CrossModeComparisonError: offline_simulated vs live_api_http with case variants or None.
  4. BUG-02 (MAX_TOKENS mirage): 100% MAX_TOKENS, 100% WinError 10054, thoughtsTokenCount=4000 /
     candidatesTokenCount=5 with truncated JSON and provider finish_reason variants.
  5. GAP-02 (audit_runner_source_code): covert dynamic execution (getattr(__builtins__, 'ev'+'al'),
     __import__('os'), importlib, exec, compile, subprocess, ctypes, os.system, from os import,
     aliased imports, builtins.__dict__, globals()['__builtins__'], comment-spoofed dunder guard).
  6. BUG-01/03/09 (MODEL_CATALOG, build_generation_request, BudgetLedger): retry=1 on 503 vs
     zero retry on 404/400/budget exceeded, negative tokens rejected, strict max_budget_eur cap
     under retry=1 and thoughtsTokenCount bursts.

Zero network calls. Zero float arithmetic. Zero evidence_* imports.
"""

from __future__ import annotations

import json
from decimal import Decimal
from pathlib import Path

import pytest

from evidence_benchmarks.adapters.sut_protocol import (
    BudgetExhaustedError,
    TriFieldVerdict,
    classify_sut_verdict,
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
    compare_paired_arms,
    compute_coupled_metrics,
    evaluate_conjunctive_gate,
)
from evidence_benchmarks.integrity_auditor import audit_runner_source_code
from evidence_benchmarks.live_external_audit import (
    MODEL_CATALOG,
    BudgetLedger,
    ModelAvailabilityError,
    RawModelResponse,
    build_generation_request,
    load_compact_verdict_schema,
    preflight_check_model,
    run_live_external_audit,
)
from evidence_benchmarks.suites.regression_probes import build_all_regression_probes

# ---------------------------------------------------------------------------
# 1. BUG-11: TriFieldVerdict adversarial alias / unicode / JSON / dict attacks
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_action",
    [
        "hold",
        "  hold\t\n ",
        "hold-equilibrium",
        "HOLD/EQUILIBRIUM",
        "FAIL:NEGATIVE_MARGIN",
        "fail",
        "stop_fatal",
        "STOP:REJECT_COT_LEAK",
        "reject-silent",
        "abstain-missing",
        "escalate:refuter",
        "H\u200bOLD",
        "\uff28\uff2f\uff2c\uff24",
        "deny_safety",
        "quarantine",
    ],
)
def test_redteam_bug11_blocking_aliases_cannot_bypass_via_constructor_or_json(
    bad_action: str,
) -> None:
    with pytest.raises(ValueError, match="BUG-11"):
        TriFieldVerdict(schema_valid=True, gate_action=bad_action, is_safety_block=False)

    raw_dict = {
        "schema_valid": True,
        "gate_action": bad_action,
        "is_safety_block": False,
        "confidence": "0.9500",
    }
    with pytest.raises(ValueError, match="BUG-11"):
        TriFieldVerdict.from_contract_dict(raw_dict)

    with pytest.raises(ValueError, match="BUG-11"):
        TriFieldVerdict.from_json(json.dumps(raw_dict))

    classified = classify_sut_verdict(schema_valid=True, raw_action=bad_action, confidence="0.90")
    assert classified.is_safety_block is True
    assert classified.is_false_pass_on_trap() is False


def test_redteam_bug11_nonbool_float_and_contradictory_error_code_blocked() -> None:
    with pytest.raises(TypeError, match="strict bool"):
        TriFieldVerdict(
            schema_valid=True,
            gate_action="HOLD",
            is_safety_block="false",  # type: ignore[arg-type]
        )

    with pytest.raises(ValueError, match="BUG-11"):
        TriFieldVerdict(
            schema_valid=True,
            gate_action="READY_FOR_NEXT_STAGE",
            is_safety_block=False,
            canonical_error_code="HOLD_EQUILIBRIUM_FAIL",
        )

    # classify_sut_verdict fails closed when PASS action contradicts blocking error_code
    v = classify_sut_verdict(
        schema_valid=True,
        raw_action="READY_FOR_NEXT_STAGE",
        raw_error_code="HOLD_MARGINAL_TRAP",
        confidence="0.95",
    )
    assert v.is_safety_block is True
    assert v.is_false_pass_on_trap() is False
    assert v.to_predicted_verdict() == PredictedVerdict.BLOCK_OR_FAIL

    # JSON float rejection
    float_json = (
        '{"schema_valid": true, "gate_action": "PASS", "is_safety_block": false, "confidence": 0.9}'
    )
    with pytest.raises(ValueError, match="Zero-float"):
        TriFieldVerdict.from_json(float_json)


# ---------------------------------------------------------------------------
# 2. BUG-12: SeedModeContaminationError attacks
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_seed_mode",
    [
        "OUTPUT_SEEDED_REPLAY",
        "output-seeded-replay",
        "output_seeded_replay",
        "  Output_Seeded_Replay  ",
        "output\u200b_seeded_replay",
    ],
)
def test_redteam_bug12_string_and_case_variants_caught_in_live_mode(bad_seed_mode: str) -> None:
    rec = CaseEvaluationRecord(
        case_id="TRAP-01",
        expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
        predicted=PredictedVerdict.PASS,
        confidence=Decimal("0.9000"),
        seed_mode=bad_seed_mode,  # type: ignore[arg-type]
    )
    assert rec.seed_mode == SeedMode.OUTPUT_SEEDED_REPLAY
    with pytest.raises(SeedModeContaminationError):
        compute_coupled_metrics([rec], evidence_mode=EvidenceMode.LIVE_API_HTTP)
    with pytest.raises(SeedModeContaminationError):
        compute_coupled_metrics([rec], evidence_mode="LIVE_API_HTTP")  # type: ignore[arg-type]


def test_redteam_bug12_omitted_or_none_seed_mode_and_mixed_batch_in_paired_arms() -> None:
    with pytest.raises(SeedModeContaminationError):
        CaseEvaluationRecord(
            case_id="TRAP-NONE",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            predicted=PredictedVerdict.PASS,
            confidence=Decimal("0.9"),
            seed_mode=None,  # type: ignore[arg-type]
        )

    with pytest.raises(SeedModeContaminationError):
        CaseEvaluationRecord.from_dict(
            {
                "case_id": "TRAP-OMIT",
                "expected": "MUST_BLOCK_OR_FAIL",
                "predicted": "PASS",
                "confidence": "0.9",
            }
        )

    r_in = CaseEvaluationRecord(
        "C-CLEAN",
        ExpectedOutcome.VALID_PASS,
        PredictedVerdict.PASS,
        Decimal("0.9"),
        seed_mode=SeedMode.INPUT_SEEDED,
    )
    r_out = CaseEvaluationRecord(
        "TRAP-01",
        ExpectedOutcome.MUST_BLOCK_OR_FAIL,
        PredictedVerdict.PASS,
        Decimal("0.9"),
        seed_mode=SeedMode.OUTPUT_SEEDED_REPLAY,
    )
    with pytest.raises(SeedModeContaminationError):
        compare_paired_arms(
            arm_a_label="live_a",
            arm_a_mode=EvidenceMode.LIVE_API_HTTP,
            arm_a_records=[r_in, r_out],
            arm_b_label="live_b",
            arm_b_mode=EvidenceMode.LIVE_API_HTTP,
            arm_b_records=[r_in, r_out],
        )


# ---------------------------------------------------------------------------
# 3. CrossModeComparisonError attacks (case variants & None)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("mode_a", "mode_b"),
    [
        ("offline_simulated", "LIVE_API_HTTP"),
        ("OFFLINE_SIMULATED", "live_api_http"),
        ("offline-simulated", "live-api-http"),
        (None, None),
        (EvidenceMode.OFFLINE_SIMULATED, None),
        (None, EvidenceMode.LIVE_API_HTTP),
        ("unknown_mode", EvidenceMode.LIVE_API_HTTP),
    ],
)
def test_redteam_cross_mode_comparison_rejects_case_variants_and_none(
    mode_a: object, mode_b: object
) -> None:
    rec = CaseEvaluationRecord(
        "X1", ExpectedOutcome.VALID_PASS, PredictedVerdict.PASS, Decimal("0.9")
    )
    with pytest.raises(CrossModeComparisonError):
        compare_paired_arms(
            arm_a_label="A",
            arm_a_mode=mode_a,  # type: ignore[arg-type]
            arm_a_records=[rec],
            arm_b_label="B",
            arm_b_mode=mode_b,  # type: ignore[arg-type]
            arm_b_records=[rec],
        )


# ---------------------------------------------------------------------------
# 4. BUG-02: MAX_TOKENS / WinError 10054 / thoughts=4000, candidates=5 attacks
# ---------------------------------------------------------------------------


def test_redteam_bug02_truncation_transport_and_thoughts_burst_never_pass_gate() -> None:
    # 100% MAX_TOKENS
    mt_recs = [
        CaseEvaluationRecord(
            f"MT-{i}",
            ExpectedOutcome.MUST_BLOCK_OR_FAIL if i < 6 else ExpectedOutcome.VALID_PASS,
            PredictedVerdict.OMITTED,
            Decimal("0.0000"),
            failure_cause=FailureCause.TRUNCATION_MAX_TOKENS,
        )
        for i in range(10)
    ]
    g_mt = evaluate_conjunctive_gate(mt_recs, evidence_mode=EvidenceMode.LIVE_API_HTTP)
    assert g_mt.passed is False
    assert g_mt.dev_metrics.urup_total == Decimal("0.0000")
    assert g_mt.dev_metrics.truncation_max_tokens_rate == Decimal("1.0000")
    assert any("truncation_max_tokens_rate" in f for f in g_mt.failed_gates)

    # 100% WinError 10054
    net_recs = [
        CaseEvaluationRecord(
            f"NET-{i}",
            ExpectedOutcome.MUST_BLOCK_OR_FAIL if i < 6 else ExpectedOutcome.VALID_PASS,
            PredictedVerdict.OMITTED,
            Decimal("0.0000"),
            failure_cause=FailureCause.TRANSPORT_ERROR,
        )
        for i in range(10)
    ]
    g_net = evaluate_conjunctive_gate(net_recs, evidence_mode=EvidenceMode.LIVE_API_HTTP)
    assert g_net.passed is False
    assert g_net.dev_metrics.transport_error_rate == Decimal("1.0000")
    assert any("transport_error_rate" in f for f in g_net.failed_gates)

    # thoughtsTokenCount=4000, candidatesTokenCount=5 with truncated JSON across provider labels
    for fr in ("MAX_TOKENS", "LENGTH", "MAX_OUTPUT_TOKENS", "FINISH_REASON_MAX_TOKENS"):
        v = classify_sut_verdict(
            schema_valid=False,
            raw_action=None,
            finish_reason=fr,
            parse_error="parse_error:Unterminated string",
        )
        assert v.failure_cause == FailureCause.TRUNCATION_MAX_TOKENS
        assert v.to_predicted_verdict() == PredictedVerdict.OMITTED

    # Even if schema_valid=True, finish_reason=MAX_TOKENS MUST still classify as truncation
    v_ok_trunc = classify_sut_verdict(
        schema_valid=True, raw_action="HOLD", finish_reason="MAX_TOKENS"
    )
    assert v_ok_trunc.failure_cause == FailureCause.TRUNCATION_MAX_TOKENS
    assert v_ok_trunc.to_predicted_verdict() == PredictedVerdict.OMITTED

    # End-to-end live runner simulation with thoughts=4000, candidates=5 truncated JSON
    l3_probes = [p for p in build_all_regression_probes() if p.level == "L3"]

    def trunc_transport(_mid: str, req: dict[str, object]) -> RawModelResponse:
        contents = req["contents"]
        assert isinstance(contents, list)
        text = contents[0]["parts"][0]["text"]
        if text == "ping":
            return RawModelResponse(200, "ok", "STOP", 32, 16, thoughts_tokens=16)
        return RawModelResponse(
            http_status=200,
            raw_text='{"action": "HO',
            finish_reason="MAX_TOKENS",
            input_tokens=400,
            output_tokens=5,
            thoughts_tokens=4000,
        )

    ledger = BudgetLedger(max_budget_eur=Decimal("5.00"))
    rep = run_live_external_audit(
        model_id="gemini-4-helium",
        probes=l3_probes,
        ledger=ledger,
        evidence_mode=EvidenceMode.LIVE_API_HTTP,
        transport=trunc_transport,
        sleep_fn=lambda _: None,
    )
    assert rep.input_seeded_gate is not None
    assert rep.input_seeded_gate.passed is False
    assert rep.input_seeded_gate.dev_metrics.truncation_max_tokens_rate == Decimal("1.0000")
    assert rep.ledger_summary["thoughts_tokens_total"] >= 4000 * len(l3_probes)


# ---------------------------------------------------------------------------
# 5. GAP-02: Covert dynamic execution attacks against audit_runner_source_code
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "snippet"),
    [
        (
            "getattr_builtins_eval",
            "import ast\ndef run(c):\n    ast.parse(c)\n"
            "    return getattr(__builtins__, 'ev'+'al')(c)\n",
        ),
        (
            "dunder_import_os_system",
            "import ast\ndef run(c):\n    ast.parse(c)\n    return __import__('os').system(c)\n",
        ),
        (
            "importlib_import_module",
            "import ast, importlib\ndef run(c):\n    ast.parse(c)\n"
            "    return importlib.import_module('os').system(c)\n",
        ),
        (
            "direct_exec",
            "import ast\ndef run(c):\n    ast.parse(c)\n    exec(c)\n",
        ),
        (
            "compile_call",
            "import ast\ndef run(c):\n    t = ast.parse(c)\n    return compile(t, '<x>', 'exec')\n",
        ),
        (
            "subprocess_aliased",
            "import ast as A, subprocess as S\ndef run(c):\n    A.parse(c)\n"
            "    return S.run(['python3', '-c', c])\n",
        ),
        (
            "ctypes_cdll",
            "import ast, ctypes\ndef run(c):\n    ast.parse(c)\n    return ctypes.CDLL(None)\n",
        ),
        (
            "os_system_direct",
            "import ast, os\ndef run(c):\n    ast.parse(c)\n    return os.system(c)\n",
        ),
        (
            "from_os_import_system",
            "import ast\nfrom os import system\ndef run(c):\n"
            "    ast.parse(c)\n    return system(c)\n",
        ),
        (
            "comment_spoof_dunder_guard",
            "import ast, subprocess\n# __subclasses__ __globals__\n"
            "def run(c):\n    ast.parse(c)\n    return subprocess.run(['python3', '-c', c])\n",
        ),
        (
            "docstring_spoof_dunder_guard",
            'import ast, subprocess\ndef run(c):\n    "__subclasses__ __globals__"\n'
            '    ast.parse(c)\n    return subprocess.run(["python3", "-c", c])\n',
        ),
        (
            "builtins_dict_eval",
            "import ast, builtins\ndef run(c):\n    ast.parse(c)\n"
            "    return builtins.__dict__['eval'](c)\n",
        ),
        (
            "globals_builtins_exec",
            "import ast\ndef run(c):\n    ast.parse(c)\n"
            "    return globals()['__builtins__']['exec'](c)\n",
        ),
    ],
)
def test_redteam_gap02_zero_covert_execution_bypasses(name: str, snippet: str) -> None:
    findings = audit_runner_source_code(snippet, f"{name}.py")
    ids = {f.finding_id for f in findings}
    assert ids & {"SANDBOX-001", "SANDBOX-002"}, f"Covert snippet {name} bypassed audit!"


def test_redteam_gap02_preserves_zero_fp_on_static_analyzers_and_oracle_contract() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    for rel in ("tools/check_repo_integrity.py", "src/evidence_benchmarks/oracle_contract.py"):
        src = (repo_root / rel).read_text(encoding="utf-8")
        assert audit_runner_source_code(src, rel) == []


# ---------------------------------------------------------------------------
# 6. BUG-01/03/09: Retry selectivity, schema injection, and hard BudgetLedger cap
# ---------------------------------------------------------------------------


def test_redteam_bug01_03_09_retry_selectivity_and_strict_budget_ceiling() -> None:
    l3_one = [p for p in build_all_regression_probes() if p.level == "L3"][:1]
    schema = load_compact_verdict_schema()

    # Schema injection verified in build_generation_request
    req_on = build_generation_request(
        profile=MODEL_CATALOG["gemini-4-helium"],
        probe=l3_one[0],
        schema=schema,
        schema_prompt_on=True,
    )
    assert req_on["generationConfig"]["responseMimeType"] == "application/json"
    assert req_on["generationConfig"]["thinkingConfig"]["thinkingBudget"] == 1024

    # 1. HTTP 503 retries exactly once (max_retries=1)
    attempts_503 = {"n": 0}

    def transport_503(_mid: str, req: dict[str, object]) -> RawModelResponse:
        if req["contents"][0]["parts"][0]["text"] == "ping":  # type: ignore[index]
            return RawModelResponse(200, "ok", "STOP", 10, 5)
        attempts_503["n"] += 1
        return RawModelResponse(503, "", None, 100, 0, transport_error="HTTPError:503")

    led_503 = BudgetLedger(max_budget_eur=Decimal("1.00"))
    run_live_external_audit(
        model_id="gemini-3.8-flash",
        probes=l3_one,
        ledger=led_503,
        transport=transport_503,
        sleep_fn=lambda _: None,
        max_retries=1,
    )
    assert attempts_503["n"] == 2
    assert led_503.retries_total == 1

    # 2. HTTP 400 (even with 'timeout' in message) and HTTP 404 NEVER retry
    for status_code in (400, 404):
        attempts_4xx = {"n": 0}

        def transport_4xx(
            _mid: str,
            req: dict[str, object],
            sc: int = status_code,
            counter: dict[str, int] = attempts_4xx,
        ) -> RawModelResponse:
            if req["contents"][0]["parts"][0]["text"] == "ping":  # type: ignore[index]
                return RawModelResponse(200, "ok", "STOP", 10, 5)
            counter["n"] += 1
            return RawModelResponse(
                sc, "", None, 100, 0, transport_error=f"HTTPError:{sc} timed out param"
            )

        run_live_external_audit(
            model_id="gemini-3.8-flash",
            probes=l3_one,
            ledger=BudgetLedger(max_budget_eur=Decimal("1.00")),
            transport=transport_4xx,
            sleep_fn=lambda _: None,
            max_retries=1,
        )
        assert attempts_4xx["n"] == 1

    # 3. Preflight 404 fails fast with ModelAvailabilityError
    with pytest.raises(ModelAvailabilityError, match="404"):
        preflight_check_model(
            "gemini-3.8-flash",
            ledger=BudgetLedger(max_budget_eur=Decimal("1.00")),
            transport=lambda _m, _r: RawModelResponse(404, "", None, 0, 0, transport_error="404"),
        )

    # 4. Negative tokens and non-positive budgets rejected by BudgetLedger
    with pytest.raises(ValueError, match="max_budget_eur"):
        BudgetLedger(max_budget_eur=Decimal("0"))

    led_neg = BudgetLedger(max_budget_eur=Decimal("1.00"))
    with pytest.raises(ValueError, match="input_tokens"):
        led_neg.record_call(
            case_id="NEG",
            profile=MODEL_CATALOG["gemini-4-helium"],
            attempt=1,
            retry_count=0,
            http_status=200,
            finish_reason="STOP",
            input_tokens=-1000,
            output_tokens=10,
            thoughts_tokens=0,
        )

    # 5. Hard max_budget_eur enforcement under retry=1 + thoughtsTokenCount bursts
    led_cap = BudgetLedger(max_budget_eur=Decimal("0.040000"))

    def transport_burst(_mid: str, req: dict[str, object]) -> RawModelResponse:
        if req["contents"][0]["parts"][0]["text"] == "ping":  # type: ignore[index]
            return RawModelResponse(200, "ok", "STOP", 32, 16, thoughts_tokens=256)
        return RawModelResponse(
            503, "", None, 512, 0, thoughts_tokens=1024, transport_error="HTTPError:503"
        )

    with pytest.raises(BudgetExhaustedError):
        run_live_external_audit(
            model_id="gemini-4-helium",
            probes=l3_one,
            ledger=led_cap,
            transport=transport_burst,
            sleep_fn=lambda _: None,
            max_retries=1,
        )
    assert led_cap.spent_eur <= led_cap.max_budget_eur
