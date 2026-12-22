"""CLI entrypoint for `evidence-benchmarks` (`ebench`)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from evidence_benchmarks.cegis_redteam import run_cegis_hardening_loop
from evidence_benchmarks.integrity_auditor import (
    audit_holdout_colocation,
    audit_runner_source_code,
    run_full_benchmark_audit,
)
from evidence_benchmarks.live_external_audit import replay_historical_audit_summary
from evidence_benchmarks.oracle_contract import run_eig_20_checklist
from evidence_benchmarks.provenance import hash_directory_tree, sha256_file, sha256_jcs
from evidence_benchmarks.suites.b1_structural import (
    generate_b1_dataset,
    verify_b1_dataset_internal_consistency,
)
from evidence_benchmarks.suites.b2_traceability import generate_b2_dataset
from evidence_benchmarks.suites.e2e_full_flow import run_e2e_full_flow_benchmark
from evidence_benchmarks.suites.regression_probes import (
    generate_regression_probes,
    regression_probes_digest,
)


def _cmd_audit_repo(target_dir: Path) -> int:
    """Read-only static audit of any external benchmark directory (dogfooding)."""
    if not target_dir.is_dir():
        print(json.dumps({"error": f"Directory not found: {target_dir}"}))
        return 2
    findings = []
    for py_file in sorted(target_dir.rglob("*.py")):
        src = py_file.read_text(encoding="utf-8", errors="ignore")
        for f in audit_runner_source_code(src, str(py_file.relative_to(target_dir))):
            findings.append(
                {
                    "finding_id": f.finding_id,
                    "severity": f.severity,
                    "category": f.category,
                    "detail": f.detail,
                }
            )
    for jf in sorted(target_dir.rglob("*holdout*.json")):
        for f in audit_holdout_colocation(jf):
            findings.append(
                {
                    "finding_id": f.finding_id,
                    "severity": f.severity,
                    "category": f.category,
                    "detail": f.detail,
                }
            )
    crit = sum(1 for f in findings if f["severity"] == "CRITICAL")
    print(
        json.dumps(
            {
                "target": str(target_dir),
                "critical_count": crit,
                "total_findings": len(findings),
                "findings": findings,
            },
            indent=2,
        )
    )
    return 0 if crit == 0 else 2


def _cmd_run_all() -> int:
    b1 = generate_b1_dataset(per_category=35)
    b1_sum = verify_b1_dataset_internal_consistency(b1)
    b1_audit = run_full_benchmark_audit(b1, min_per_category=35)

    b2 = generate_b2_dataset(per_category=35)
    b2_audit = run_full_benchmark_audit(b2, min_per_category=35)

    cegis = run_cegis_hardening_loop()
    probes = generate_regression_probes()

    summary = {
        "disclaimer": (
            "This tool assists evaluation of human-reviewed tools. "
            "It does not determine compliance."
        ),
        "b1": {
            "total_cases": b1_sum.total_cases,
            "valid_verified": b1_sum.valid_verified,
            "traps_verified": b1_sum.traps_verified,
            "audit_passed": b1_audit.passed,
            "dataset_sha256": b1_sum.dataset_sha256,
        },
        "b2": {
            "total_cases": len(b2),
            "audit_passed": b2_audit.passed,
            "audit_sha256": b2_audit.report_sha256,
        },
        "regression_probes": {
            "total_probes": len(probes),
            "digest_sha256": regression_probes_digest(),
        },
        "cegis": {
            "converged": cegis.converged,
            "iterations": len(cegis.iterations),
            "final_urup_total": str(cegis.final_metrics.urup_total),
            "final_clean_coverage": str(cegis.final_metrics.clean_coverage),
            "final_f1_adj": str(cegis.final_metrics.f1_adj),
            "final_aurc": str(cegis.final_metrics.aurc),
            "network_calls_made": cegis.network_calls_made,
            "report_sha256": cegis.report_sha256,
        },
    }
    print(json.dumps(summary, indent=2))
    ok = b1_audit.passed and b2_audit.passed and cegis.converged
    return 0 if ok else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="ebench",
        description="Independent anti-Goodhart aerospace & multi-agent benchmark CLI.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("run-all", help="Run B1/B2 integrity audits and offline CEGIS hardening loop.")
    sub.add_parser("cegis", help="Run the offline CEGIS adversarial hardening loop.")
    sub.add_parser("verify-eig", help="Run automatable EIG-01..EIG-20 Eval Integrity Gates.")
    sub.add_parser(
        "replay-audit",
        help="Offline deterministic replay/reconciliation of verified Run 1 & Run 2 audit traces.",
    )
    p_audit = sub.add_parser("audit-repo", help="Read-only static audit of a benchmark directory.")
    p_audit.add_argument("target", type=Path)
    p_exp = sub.add_parser("export-manifests", help="Export Bench-v2 manifests + SHA256SUMS.txt.")
    p_exp.add_argument("--out-dir", type=Path, required=True)
    p_e2e = sub.add_parser("run-e2e", help="Run End-to-End 5-stage flow benchmark & live probe.")
    p_e2e.add_argument("--sut-dir", type=Path, default=None)
    p_e2e.add_argument("--out-dir", type=Path, required=True)
    p_hash = sub.add_parser("hash-tree", help="Compute deterministic SHA-256 freeze digest.")
    p_hash.add_argument("path", type=Path)

    args = parser.parse_args(argv)
    if args.command == "run-all":
        return _cmd_run_all()
    if args.command == "verify-eig":
        res = run_eig_20_checklist(Path(__file__).resolve().parent.parent.parent)
        print(json.dumps(res, indent=2))
        return 0 if res["passed"] else 1
    if args.command == "replay-audit":
        print(json.dumps(replay_historical_audit_summary(), indent=2))
        return 0
    if args.command == "audit-repo":
        return _cmd_audit_repo(args.target)
    if args.command == "export-manifests":
        out_dir: Path = args.out_dir
        out_dir.mkdir(parents=True, exist_ok=True)
        b1_cases = generate_b1_dataset(per_category=35)
        b2_cases = generate_b2_dataset(per_category=35)
        manifests = {
            "b1_manifest.json": {
                "schema_version": "2.0.0",
                "suite_id": "B1",
                "compliance_notice": (
                    "This tool assists a human reviewer. It does not determine compliance."
                ),
                "min_n_per_fault_class": 35,
                "cases_jcs_sha256": sha256_jcs(b1_cases),
                "cases": b1_cases,
            },
            "b2_manifest.json": {
                "schema_version": "2.0.0",
                "suite_id": "B2",
                "compliance_notice": (
                    "This tool assists a human reviewer. It does not determine compliance."
                ),
                "min_n_per_fault_class": 35,
                "cases_jcs_sha256": sha256_jcs(b2_cases),
                "cases": b2_cases,
            },
        }
        sums: list[str] = []
        for fname, doc in manifests.items():
            fpath = out_dir / fname
            fpath.write_text(json.dumps(doc, indent=2), encoding="utf-8")
            sums.append(f"{sha256_file(fpath)}  {fname}")
        (out_dir / "SHA256SUMS.txt").write_text("\n".join(sums) + "\n", encoding="utf-8")
        print(json.dumps({"exported": list(manifests.keys()), "out_dir": str(out_dir)}, indent=2))
        return 0
    if args.command == "run-e2e":
        rep = run_e2e_full_flow_benchmark(
            per_category=35,
            sut_repo_dir=args.sut_dir,
            out_dir=args.out_dir,
        )
        summary = {
            "total_packages": rep.total_packages,
            "hardened_passed": rep.hardened_gate.passed,
            "baseline_passed": rep.baseline_gate.passed,
            "mcnemar_b": rep.mcnemar_b_hardened_only,
            "mcnemar_c": rep.mcnemar_c_baseline_only,
            "mcnemar_p": str(rep.mcnemar_p_value),
            "live_pilot_rc": rep.live_pilot_probe.returncode if rep.live_pilot_probe else None,
            "live_pilot_files": (
                rep.live_pilot_probe.generated_files if rep.live_pilot_probe else None
            ),
            "scorecard_sha256": rep.scorecard_sha256,
        }
        print(json.dumps(summary, indent=2))
        ok = rep.hardened_gate.passed and (
            rep.live_pilot_probe is None or rep.live_pilot_probe.returncode == 0
        )
        return 0 if ok else 1
    if args.command == "cegis":
        rep = run_cegis_hardening_loop()
        print(
            json.dumps(
                {
                    "converged": rep.converged,
                    "iterations": len(rep.iterations),
                    "urup_total": str(rep.final_metrics.urup_total),
                    "f1_adj": str(rep.final_metrics.f1_adj),
                    "report_sha256": rep.report_sha256,
                },
                indent=2,
            )
        )
        return 0 if rep.converged else 1
    if args.command == "hash-tree":
        print(json.dumps(hash_directory_tree(args.path), indent=2))
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
