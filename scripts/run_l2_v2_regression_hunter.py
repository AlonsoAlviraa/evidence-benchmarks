"""Offline CLI runner for the L2 v2 Multi-Agent Regression Hunter (pure Decimal, zero network).

Drop-in compatible with ``evidence-benchmarks`` v0.5.1 (``f6f1e46``) and newer without modifying
existing CLI entrypoints.

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.decimal_stats import EvidenceMode
from evidence_benchmarks.provenance import sha256_file
from evidence_benchmarks.suites.l2_v2_multi_agent import (
    export_l2_v2_manifest_v3,
    render_l2_v2_diagnostic_markdown,
    run_s37_regression_hunter_suite,
)


def main(argv: list[str] | None = None) -> int:
    """Run L2 v2 S37 regression hunter offline and optionally export Bench-v3 artifacts."""
    parser = argparse.ArgumentParser(
        prog="run_l2_v2_regression_hunter",
        description=(
            "Run the 45-case L2 v2 multi-agent regression hunter, 6-axis diagnostic matrix, "
            "exact pure-Decimal McNemar autopsy, and cost-vs-accuracy Pareto frontier."
        ),
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=None,
        help="Optional directory to write manifest JSON, report JSON, Markdown report, and hashes.",
    )
    parser.add_argument(
        "--markdown",
        action="store_true",
        help="Print the Markdown diagnostic matrix and Pareto table instead of JSON.",
    )
    args = parser.parse_args(argv)

    report = run_s37_regression_hunter_suite()
    manifest = export_l2_v2_manifest_v3(evidence_mode=EvidenceMode.OFFLINE_SIMULATED)
    md_text = render_l2_v2_diagnostic_markdown(report)

    if args.out_dir is not None:
        args.out_dir.mkdir(parents=True, exist_ok=True)
        manifest_path = args.out_dir / "l2_v2_multi_agent_manifest.json"
        report_path = args.out_dir / "l2_v2_s37_regression_report.json"
        md_path = args.out_dir / "l2_v2_s37_diagnostic_report.md"

        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        md_path.write_text(md_text, encoding="utf-8")

        sums = [f"{sha256_file(p)}  {p.name}" for p in (manifest_path, report_path, md_path)]
        (args.out_dir / "SHA256SUMS.txt").write_text("\n".join(sums) + "\n", encoding="utf-8")

    if args.markdown:
        print(md_text)
    else:
        print(
            json.dumps(
                {
                    "compliance_notice": COMPLIANCE_NOTICE,
                    "suite_id": report["suite_id"],
                    "total_cases": report["total_cases"],
                    "manifest_jcs_sha256": manifest["cases_jcs_sha256"],
                    "suite_report_jcs_sha256": report["suite_report_jcs_sha256"],
                    "s37_live_pooled_mcnemar_p_two_sided": report["s37_live_vs_run2_autopsy"][
                        "pooled_three_models"
                    ]["mcnemar_p_two_sided_lower_bound"],
                    "simulated_pareto_optimal_arms": report["simulated_pareto_frontier"][
                        "pareto_optimal_arms"
                    ],
                },
                indent=2,
            )
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
