"""CLI wrapper for S38 Live Multi-Seed Campaign (pass^3 / pass@3, pure Decimal, zero float).

Supports:
  - ``--dry-run``: exact pure-Decimal worst-case EUR/USD cost estimate per model and suite
    (including ``thoughts_tokens`` and ``max_retries=1`` ceiling) with 0 HTTP calls before
    spending EUR 0.01.
  - Default offline mock execution (``FIXTURE_GATEWAY``, 0 network calls in CI).
  - Explicit opt-in live execution (``--allow-live-llm``) with hard preflight EUR budget
    kill-switch, ``SeedMode`` isolation, and political exclusion of ``gemini-4-neon``.
  - Optional paired forensic diff against a baseline campaign JSON (``--diff-baseline``).
  - Deterministic artifact export (campaign JSON, paired traces JSON, and ``SHA256SUMS.txt``).

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import argparse
import json
import sys
from decimal import Decimal
from pathlib import Path
from typing import Any

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.decimal_stats import EvidenceMode
from evidence_benchmarks.live_external_audit import (
    DEFAULT_USD_TO_EUR_RATE,
    ModelAvailabilityError,
)
from evidence_benchmarks.paired_regression_diff import (
    analyze_paired_campaign_diff,
    load_campaign_json_no_floats,
    render_paired_diff_markdown,
)
from evidence_benchmarks.provenance import sha256_file
from evidence_benchmarks.s38_live_campaign import (
    DEFAULT_BASE_SEED,
    DEFAULT_K_REPETITIONS,
    DEFAULT_S38_MODELS,
    DEFAULT_S38_SUITES,
    build_offline_mock_transport,
    estimate_s38_dry_run_cost,
    export_s38_campaign_artifacts,
    export_s38_dry_run_artifacts,
    run_s38_live_campaign,
)


def _parse_csv_arg(raw: str) -> tuple[str, ...]:
    items = tuple(tok.strip() for tok in raw.split(",") if tok.strip())
    if not items:
        raise ValueError("Comma-separated argument must contain at least one item")
    return items


def main(argv: list[str] | None = None) -> int:
    """Run S38 dry-run cost estimator or k=3 multi-seed campaign with paired trace export."""
    parser = argparse.ArgumentParser(
        prog="run_s38_live_campaign",
        description=(
            "S38 Live Multi-Seed Campaign Harness (L1-v2, L2-v2, L3-v2, L4-v2; k=3 pass^3/pass@3; "
            "pure Decimal; zero float; gemini-4-neon excluded)."
        ),
    )
    parser.add_argument(
        "--models",
        default=",".join(DEFAULT_S38_MODELS),
        help="Comma-separated active models (gemini-4-neon is strictly prohibited).",
    )
    parser.add_argument(
        "--suites",
        default=",".join(DEFAULT_S38_SUITES),
        help="Comma-separated suites (L1-v2,L2-v2,L3-v2,L4-v2).",
    )
    parser.add_argument("--k", type=int, default=DEFAULT_K_REPETITIONS)
    parser.add_argument("--base-seed", type=int, default=DEFAULT_BASE_SEED)
    parser.add_argument("--max-budget-eur", default="15.00")
    parser.add_argument("--usd-to-eur", default=str(DEFAULT_USD_TO_EUR_RATE))
    parser.add_argument("--max-retries", type=int, choices=(0, 1), default=1)
    parser.add_argument("--l1-per-stratum", type=int, default=36)
    parser.add_argument("--l3-per-stratum", type=int, default=36)
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Compute exact worst-case Decimal EUR estimate per model/suite with 0 HTTP calls.",
    )
    parser.add_argument(
        "--allow-live-llm",
        action="store_true",
        help="Explicit opt-in for live HTTP calls (disabled by default; uses offline mock in CI).",
    )
    parser.add_argument(
        "--allow-output-replay-harness",
        action="store_true",
        help="Opt-in deterministic output-replay harness for Axis F output_seeded_replay cases.",
    )
    parser.add_argument(
        "--mock-profile",
        choices=("ideal", "s37_repro"),
        default="ideal",
        help="Deterministic offline mock profile used when --allow-live-llm is not set.",
    )
    parser.add_argument(
        "--verdict-schema",
        choices=("v4", "v5"),
        default="v4",
        help="Compact verdict JSON schema version ('v4' default; 'v5' 3-lane rubric + schema).",
    )
    parser.add_argument(
        "--max-output-tokens",
        type=int,
        default=None,
        help="Optional explicit maxOutputTokens override (e.g. 8192 for non-truncating live runs).",
    )
    parser.add_argument(
        "--inter-call-delay-ms",
        type=int,
        default=0,
        help="Optional non-negative pacing delay in milliseconds between HTTP calls (BUG-EB-03).",
    )
    parser.add_argument("--campaign-id", default=None)
    parser.add_argument(
        "--diff-baseline",
        type=Path,
        default=None,
        help="Optional baseline campaign JSON path for automatic paired_regression_diff autopsy.",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=None,
        help="Directory to export JSON reports, paired traces, and SHA256SUMS.txt.",
    )
    args = parser.parse_args(argv)

    models = _parse_csv_arg(args.models)
    suites = _parse_csv_arg(args.suites)
    max_budget = Decimal(str(args.max_budget_eur))
    fx_rate = Decimal(str(args.usd_to_eur))
    campaign_id = args.campaign_id or (
        "S38_LIVE_PASS3" if args.allow_live_llm else "S38_OFFLINE_MOCK_PASS3"
    )

    try:
        if args.dry_run:
            target_em = EvidenceMode.LIVE_API_HTTP
            est = estimate_s38_dry_run_cost(
                models=models,
                suites=suites,
                k_repetitions=args.k,
                base_seed=args.base_seed,
                max_budget_eur=max_budget,
                usd_to_eur_rate=fx_rate,
                max_retries=args.max_retries,
                evidence_mode_target=target_em,
                allow_output_replay_harness=args.allow_output_replay_harness,
                verdict_schema_version=args.verdict_schema,
                max_output_tokens_override=args.max_output_tokens,
                l1_per_stratum=args.l1_per_stratum,
                l3_per_stratum=args.l3_per_stratum,
                inter_call_delay_ms=args.inter_call_delay_ms,
                campaign_id=campaign_id,
            )
            if args.out_dir is not None:
                export_s38_dry_run_artifacts(est, args.out_dir)
            print(json.dumps(est.to_dict(), indent=2))
            return 0 if est.fits_worst_case_budget else 2

        if args.allow_live_llm:
            report = run_s38_live_campaign(
                models=models,
                suites=suites,
                k_repetitions=args.k,
                base_seed=args.base_seed,
                max_budget_eur=max_budget,
                usd_to_eur_rate=fx_rate,
                max_retries=args.max_retries,
                evidence_mode=EvidenceMode.LIVE_API_HTTP,
                allow_live_network=True,
                allow_output_replay_harness=args.allow_output_replay_harness,
                verdict_schema_version=args.verdict_schema,
                max_output_tokens_override=args.max_output_tokens,
                l1_per_stratum=args.l1_per_stratum,
                l3_per_stratum=args.l3_per_stratum,
                inter_call_delay_ms=args.inter_call_delay_ms,
                campaign_id=campaign_id,
            )
        else:
            mock_transport = build_offline_mock_transport(
                profile=args.mock_profile,
                suites=suites,
                l1_per_stratum=args.l1_per_stratum,
                l3_per_stratum=args.l3_per_stratum,
                verdict_schema_version=args.verdict_schema,
            )
            report = run_s38_live_campaign(
                models=models,
                suites=suites,
                k_repetitions=args.k,
                base_seed=args.base_seed,
                max_budget_eur=max_budget,
                usd_to_eur_rate=fx_rate,
                max_retries=args.max_retries,
                evidence_mode=EvidenceMode.FIXTURE_GATEWAY,
                allow_live_network=False,
                allow_output_replay_harness=args.allow_output_replay_harness,
                verdict_schema_version=args.verdict_schema,
                max_output_tokens_override=args.max_output_tokens,
                l1_per_stratum=args.l1_per_stratum,
                l3_per_stratum=args.l3_per_stratum,
                campaign_id=campaign_id,
                transport=mock_transport,
                sleep_fn=lambda _s: None,
            )
    except ModelAvailabilityError as exc:
        print(
            json.dumps(
                {
                    "compliance_notice": COMPLIANCE_NOTICE,
                    "error": "model_policy_rejected",
                    "detail": str(exc),
                },
                indent=2,
            ),
            file=sys.stderr,
        )
        return 2

    diff_summary: dict[str, Any] | None = None
    diff_report = None
    if args.diff_baseline is not None:
        base_doc = load_campaign_json_no_floats(args.diff_baseline)
        diff_report = analyze_paired_campaign_diff(base_doc, report.to_dict())
        diff_summary = {
            "baseline_campaign_id": diff_report.baseline_campaign_id,
            "candidate_campaign_id": diff_report.candidate_campaign_id,
            "matched_case_pairs": diff_report.matched_case_pairs,
            "pooled_mcnemar_b": diff_report.pooled_mcnemar.b_regressions_pass_to_fail,
            "pooled_mcnemar_c": diff_report.pooled_mcnemar.c_recoveries_fail_to_pass,
            "pooled_mcnemar_p_two_sided": str(diff_report.pooled_mcnemar.exact_two_sided_p_value),
            "total_flip_cases": len(diff_report.flip_cases),
            "report_sha256": diff_report.report_sha256,
        }

    exported: dict[str, str] = {}
    if args.out_dir is not None:
        paths = export_s38_campaign_artifacts(report, args.out_dir)
        manifest_files = [paths["report"], paths["paired_traces"]]
        if diff_report is not None:
            diff_json_path = args.out_dir / "paired_regression_diff_report.json"
            diff_md_path = args.out_dir / "paired_regression_diff_report.md"
            diff_json_path.write_text(
                json.dumps(diff_report.to_dict(), indent=2) + "\n", encoding="utf-8"
            )
            diff_md_path.write_text(render_paired_diff_markdown(diff_report), encoding="utf-8")
            manifest_files.extend([diff_json_path, diff_md_path])
            lines = [f"# {COMPLIANCE_NOTICE}"] + [
                f"{sha256_file(p)}  {p.name}" for p in manifest_files
            ]
            paths["sha256sums"].write_text("\n".join(lines) + "\n", encoding="utf-8")
            exported["diff_json"] = str(diff_json_path)
            exported["diff_markdown"] = str(diff_md_path)
        exported["report"] = str(paths["report"])
        exported["paired_traces"] = str(paths["paired_traces"])
        exported["sha256sums"] = str(paths["sha256sums"])

    win = report.pareto_selection.recommended_winner
    summary_out: dict[str, Any] = {
        "compliance_notice": COMPLIANCE_NOTICE,
        "campaign_id": report.campaign_id,
        "evidence_mode": report.evidence_mode.value,
        "models": list(report.models),
        "suites": list(report.suites),
        "k_repetitions": report.k_repetitions,
        "seeds": list(report.seeds),
        "total_paired_traces": len(report.paired_traces),
        "feasible_count": len(report.pareto_selection.feasible_points),
        "recommended_winner": win.model_id if win is not None else None,
        "ledger": report.ledger_summary,
        "paired_diff": diff_summary,
        "exported": exported,
        "report_sha256": report.report_sha256,
    }
    print(json.dumps(summary_out, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
