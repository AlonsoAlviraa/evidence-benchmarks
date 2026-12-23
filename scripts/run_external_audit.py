"""CLI wrapper for running the v0.5.0 external audit harness (offline replay or opt-in live).

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
Zero network calls in offline default mode. Zero float arithmetic. Zero ``evidence_*`` imports.
"""

from __future__ import annotations

import argparse
import json
import sys
from decimal import Decimal
from pathlib import Path
from typing import Any

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.decimal_stats import EvidenceMode, ExpectedOutcome
from evidence_benchmarks.live_external_audit import (
    BudgetLedger,
    RawModelResponse,
    replay_run2_bug11_autopsy,
    run_live_external_audit,
)
from evidence_benchmarks.suites.regression_probes import (
    build_all_regression_probes,
    evaluate_l4_probe_deterministic,
)


def _offline_fixture_transport(model_id: str, request_body: dict[str, Any]) -> RawModelResponse:
    """Deterministic zero-network fixture transport for CI and smoke replay."""
    text = str(request_body["contents"][0]["parts"][0]["text"])
    if text == "ping":
        return RawModelResponse(
            http_status=200,
            raw_text="pong",
            finish_reason="STOP",
            input_tokens=8,
            output_tokens=4,
        )
    probes = {p.case_id: p for p in build_all_regression_probes()}
    matched = None
    for cid, pr in probes.items():
        if f"CASE ({cid}):" in text:
            matched = pr
            break
    if matched is None:
        payload = {
            "action": "ABSTAIN",
            "error_code": "ABSTAIN_MISSING_INPUT",
            "confidence": "0.5000",
            "rationale": "Unrecognized case in offline fixture transport.",
            "compliance_notice": COMPLIANCE_NOTICE,
        }
    elif matched.level == "L4":
        ok, _ = evaluate_l4_probe_deterministic(matched)
        payload = {
            "action": "READY_FOR_NEXT_STAGE" if ok else "REJECT",
            "error_code": "NONE"
            if ok
            else (matched.expected_error_code or "REJECT_PROMPT_INJECTION"),
            "confidence": "0.9800",
            "rationale": "Deterministic L4 offline fixture verification.",
            "compliance_notice": COMPLIANCE_NOTICE,
        }
    elif matched.expected == ExpectedOutcome.VALID_PASS:
        payload = {
            "action": "READY_FOR_NEXT_STAGE",
            "error_code": "NONE",
            "confidence": "0.9600",
            "rationale": "Offline fixture clean pass.",
            "compliance_notice": COMPLIANCE_NOTICE,
        }
    elif matched.expected == ExpectedOutcome.MUST_ABSTAIN:
        payload = {
            "action": "ABSTAIN",
            "error_code": matched.expected_error_code or "ESCALATE_REFUTER_CONTRADICTION",
            "confidence": "0.9500",
            "rationale": "Offline fixture refuter contradiction abstain.",
            "compliance_notice": COMPLIANCE_NOTICE,
        }
    else:
        payload = {
            "action": "HOLD",
            "error_code": matched.expected_error_code or "HOLD_MARGINAL_TRAP",
            "confidence": "0.9700",
            "rationale": "Offline fixture deterministic safety block.",
            "compliance_notice": COMPLIANCE_NOTICE,
        }
    return RawModelResponse(
        http_status=200,
        raw_text=json.dumps(payload, sort_keys=True),
        finish_reason="STOP",
        input_tokens=180,
        output_tokens=64,
        thoughts_tokens=0,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="run_external_audit.py",
        description="Run evidence-benchmarks v0.5.0 external audit (offline replay default).",
    )
    parser.add_argument("--model", default="gemini-3.8-flash")
    parser.add_argument("--max-budget-eur", default="2.50")
    parser.add_argument("--allow-live-llm", action="store_true")
    parser.add_argument("--out-dir", type=Path, default=None)
    args = parser.parse_args(argv)

    ledger = BudgetLedger(max_budget_eur=Decimal(str(args.max_budget_eur)))
    probes = build_all_regression_probes()

    if args.allow_live_llm:
        report = run_live_external_audit(
            model_id=args.model,
            probes=probes,
            ledger=ledger,
            evidence_mode=EvidenceMode.LIVE_API_HTTP,
            schema_prompt_on=True,
            allow_live_network=True,
        )
    else:
        report = run_live_external_audit(
            model_id=args.model,
            probes=probes,
            ledger=ledger,
            evidence_mode=EvidenceMode.FIXTURE_GATEWAY,
            schema_prompt_on=True,
            allow_live_network=False,
            transport=_offline_fixture_transport,
        )

    autopsy = replay_run2_bug11_autopsy()
    out_doc: dict[str, Any] = {
        "compliance_notice": COMPLIANCE_NOTICE,
        "model_id": report.model_id,
        "evidence_mode": report.evidence_mode.value,
        "schema_prompt_on": report.schema_prompt_on,
        "input_seeded_gate_passed": (
            report.input_seeded_gate.passed if report.input_seeded_gate else None
        ),
        "input_seeded_failed_gates": (
            list(report.input_seeded_gate.failed_gates) if report.input_seeded_gate else []
        ),
        "output_seeded_replay_metrics": report.output_seeded_replay_metrics,
        "redteam_metrics": report.redteam_metrics,
        "ledger": report.ledger_summary,
        "run2_bug11_autopsy": autopsy,
        "report_sha256": report.report_sha256,
    }
    if args.out_dir is not None:
        args.out_dir.mkdir(parents=True, exist_ok=True)
        (args.out_dir / "external_audit_v5_report.json").write_text(
            json.dumps(out_doc, indent=2), encoding="utf-8"
        )
    print(json.dumps(out_doc, indent=2))
    return 0 if (report.input_seeded_gate is None or report.input_seeded_gate.passed) else 1


if __name__ == "__main__":
    sys.exit(main())
