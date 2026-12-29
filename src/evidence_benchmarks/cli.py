"""CLI entrypoint for `evidence-benchmarks` (`ebench`)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.cegis_redteam import run_cegis_hardening_loop
from evidence_benchmarks.decimal_stats import EvidenceMode
from evidence_benchmarks.integrity_auditor import (
    audit_holdout_colocation,
    audit_runner_source_code,
    run_full_benchmark_audit,
    upgrade_manifest_v2_to_v3,
)
from evidence_benchmarks.live_external_audit import replay_run2_bug11_autopsy
from evidence_benchmarks.oracle_contract import run_eig_20_checklist
from evidence_benchmarks.provenance import hash_directory_tree, sha256_file, sha256_jcs
from evidence_benchmarks.suites.b1_structural import (
    generate_b1_dataset,
    verify_b1_dataset_internal_consistency,
)
from evidence_benchmarks.suites.b2_traceability import generate_b2_dataset
from evidence_benchmarks.suites.b5_rotor import (
    DEFAULT_B5_ROTOR_SEED,
    build_b5_rotor_public_manifest,
    run_b5_rotor_suite,
)
from evidence_benchmarks.suites.e2e_full_flow import run_e2e_full_flow_benchmark
from evidence_benchmarks.suites.l4_v2_adversarial import (
    DEFAULT_L4_V2_SEED,
    export_l4_v2_manifest_v3,
    run_l4_v2_suite,
)
from evidence_benchmarks.suites.regression_probes import (
    build_all_regression_probes,
    export_regression_probes_manifest_v3,
)

_AUDIT_IGNORED_PARTS: frozenset[str] = frozenset(
    {
        ".venv",
        ".git",
        "__pycache__",
        ".pytest_cache",
        ".ruff_cache",
        ".mypy_cache",
        ".hypothesis",
        "node_modules",
    }
)


def _cmd_audit_repo(target_dir: Path) -> int:
    """Read-only static audit of any external benchmark directory (dogfooding)."""
    if not target_dir.is_dir():
        print(json.dumps({"error": f"Directory not found: {target_dir}"}))
        return 2
    findings = []
    for py_file in sorted(target_dir.rglob("*.py")):
        rel = py_file.relative_to(target_dir)
        if any(part in _AUDIT_IGNORED_PARTS for part in rel.parts):
            continue
        src = py_file.read_text(encoding="utf-8", errors="ignore")
        for f in audit_runner_source_code(src, str(rel)):
            findings.append(
                {
                    "finding_id": f.finding_id,
                    "severity": f.severity,
                    "category": f.category,
                    "detail": f.detail,
                }
            )
    for jf in sorted(target_dir.rglob("*holdout*.json")):
        rel_jf = jf.relative_to(target_dir)
        if any(part in _AUDIT_IGNORED_PARTS for part in rel_jf.parts):
            continue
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
                "compliance_notice": COMPLIANCE_NOTICE,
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
    from evidence_benchmarks.suites.b5_composite import run_b5_comp_suite
    from evidence_benchmarks.suites.b5_fem import run_b5_fem_suite
    from evidence_benchmarks.suites.b5_industrial import (
        generate_b5_powered_dataset,
        verify_b5_internal_consistency,
    )
    from evidence_benchmarks.suites.l2_v2_multi_agent import run_s37_regression_hunter_suite

    b1 = generate_b1_dataset(per_category=36)
    b1_sum = verify_b1_dataset_internal_consistency(b1)
    b1_audit = run_full_benchmark_audit(b1, min_per_category=36)

    b2 = generate_b2_dataset(per_category=36)
    b2_audit = run_full_benchmark_audit(b2, min_per_category=36)

    b5_ind = verify_b5_internal_consistency()
    b5_ind_powered = generate_b5_powered_dataset(per_category=36)
    b5_ind_audit = run_full_benchmark_audit(b5_ind_powered, min_per_category=36)

    b5_fem = run_b5_fem_suite()
    b5_rotor = run_b5_rotor_suite(per_category=36)
    b5_comp = run_b5_comp_suite(per_category=36)
    l2_v2 = run_s37_regression_hunter_suite()
    l4_v2 = run_l4_v2_suite(per_category=36)

    cegis = run_cegis_hardening_loop()
    probes = build_all_regression_probes()
    bug11_autopsy = replay_run2_bug11_autopsy()

    summary = {
        "compliance_notice": COMPLIANCE_NOTICE,
        "evidence_mode": EvidenceMode.OFFLINE_SIMULATED.value,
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
        "b5_industrial": {
            "public_cases_total": b5_ind.public_cases_total,
            "trap_cases_total": b5_ind.trap_cases_total,
            "koq_collisions_verified": b5_ind.koq_collisions_verified,
            "all_oracles_consistent": b5_ind.all_oracles_consistent,
            "powered_audit_passed": b5_ind_audit.passed,
            "public_dataset_sha256": b5_ind.public_dataset_sha256,
        },
        "b5_fem": {
            "total_decks": b5_fem.total_decks,
            "passed": b5_fem.passed,
            "report_sha256": b5_fem.report_sha256,
        },
        "b5_rotor": {
            "total_powered_cases": b5_rotor.total_powered_cases,
            "category_count": b5_rotor.category_count,
            "clean_anti_paranoia_controls": b5_rotor.clean_anti_paranoia_controls,
            "koq_collisions_blocked": b5_rotor.koq_collisions_blocked,
            "simpson_effective_diversity": str(b5_rotor.simpson_effective_diversity),
            "audit_passed": b5_rotor.audit_passed,
            "all_oracles_consistent": b5_rotor.all_oracles_consistent,
            "dataset_jcs_sha256": b5_rotor.dataset_jcs_sha256,
        },
        "b5_comp": {
            "total_public_cases": b5_comp.total_public_cases,
            "passed": b5_comp.passed,
            "report_sha256": b5_comp.report_sha256,
        },
        "l2_v2": {
            "total_cases": l2_v2["total_cases"],
            "suite_report_jcs_sha256": l2_v2["suite_report_jcs_sha256"],
        },
        "l4_v2": {
            "curated_probe_count": l4_v2.curated_probe_count,
            "powered_total_cases": l4_v2.powered_total_cases,
            "audit_passed": l4_v2.audit_passed,
            "deterministic_oracle_gate_passed": l4_v2.deterministic_oracle_gate_passed,
            "curated_jcs_sha256": l4_v2.curated_jcs_sha256,
            "powered_jcs_sha256": l4_v2.powered_jcs_sha256,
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
        "regression_probes": {
            "total_probes": len(probes),
            "bug11_autopsy_sha256": bug11_autopsy["replay_sha256"],
        },
    }
    print(json.dumps(summary, indent=2))
    ok = (
        b1_audit.passed
        and b2_audit.passed
        and b5_ind.all_oracles_consistent
        and b5_ind_audit.passed
        and b5_fem.passed
        and b5_rotor.audit_passed
        and b5_rotor.all_oracles_consistent
        and b5_comp.passed
        and l4_v2.audit_passed
        and l4_v2.deterministic_oracle_gate_passed
        and cegis.converged
    )
    return 0 if ok else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="ebench",
        description="Independent anti-Goodhart aerospace & multi-agent benchmark CLI (v0.8.0).",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser(
        "run-all",
        help="Run B1/B2/B5 (Industrial, FEM, Rotor, Comp)/L2-v2/L4-v2 audits and CEGIS loop.",
    )
    sub.add_parser("cegis", help="Run the offline CEGIS adversarial hardening loop.")
    sub.add_parser(
        "verify-eig", help="Run all 20 programmatic EIG-01..EIG-20 Eval Integrity Gates."
    )
    sub.add_parser(
        "replay-audit",
        help="Run deterministic offline replay of Run 2 BUG-11 autopsy and L1..L4 probes.",
    )
    p_audit = sub.add_parser("audit-repo", help="Read-only static audit of a benchmark directory.")
    p_audit.add_argument("target", type=Path)
    p_exp = sub.add_parser(
        "export-manifests", help="Export Bench-v2/v3 manifests + SHA256SUMS.txt."
    )
    p_exp.add_argument("--out-dir", type=Path, required=True)
    p_exp.add_argument("--schema-version", choices=("2.0.0", "3.0.0"), default="3.0.0")
    p_e2e = sub.add_parser("run-e2e", help="Run End-to-End 5-stage flow benchmark & live probe.")
    p_e2e.add_argument("--sut-dir", type=Path, default=None)
    p_e2e.add_argument("--out-dir", type=Path, required=True)
    p_hash = sub.add_parser("hash-tree", help="Compute deterministic SHA-256 freeze digest.")
    p_hash.add_argument("path", type=Path)

    p_cal = sub.add_parser(
        "cve-calibrate",
        help="Evaluate R >= 2 blind human CVE responses (H=0, pure Decimal Po/kappa/AC1/URUP).",
    )
    p_cal.add_argument(
        "--responses",
        type=Path,
        nargs="+",
        required=True,
        help="Paths to R >= 2 blind reviewer JSON files.",
    )
    p_cal.add_argument("--reference-key", type=Path, default=None)
    p_cal.add_argument("--sut-verdicts", type=Path, default=None)
    p_cal.add_argument("--adjudications", type=Path, default=None)
    p_cal.add_argument("--n-bootstrap", type=int, default=1000)
    p_cal.add_argument("--out", type=Path, default=None)

    p_seal = sub.add_parser(
        "seal-shadow",
        help="Seal an isolated external shadow_holdout vault into an RFC-8785 JCS manifest.",
    )
    p_seal.add_argument("--holdout-dir", type=Path, required=True)
    p_seal.add_argument("--public-repo", type=Path, required=True)
    p_seal.add_argument("--sut-repo", type=Path, default=None)
    p_seal.add_argument("--suite-id", default="B5")
    p_seal.add_argument("--manifest-id", default="b5-shadow-holdout-v0.6")
    p_seal.add_argument(
        "--vault-ref",
        default="private://evidence-benchmarks-private-vault/b5_shadow_holdout",
    )
    p_seal.add_argument("--out", type=Path, required=True)

    p_vsh = sub.add_parser(
        "verify-shadow",
        help="Verify a sealed RFC-8785 JCS shadow manifest and optional external vault.",
    )
    p_vsh.add_argument("--manifest", type=Path, required=True)
    p_vsh.add_argument("--holdout-dir", type=Path, default=None)
    p_vsh.add_argument("--public-repo", type=Path, default=None)
    p_vsh.add_argument("--sut-repo", type=Path, default=None)

    p_fem = sub.add_parser(
        "audit-fem",
        help="Stream-audit a NASTRAN/MYSTRAN .bdf/.dat and optional .f06 file in pure Decimal.",
    )
    p_fem.add_argument("bdf", type=Path, help="Path to .bdf/.dat deck file.")
    p_fem.add_argument("--f06", type=Path, default=None, help="Optional path to .f06 solver log.")

    p_b5fem = sub.add_parser(
        "run-b5-fem",
        help="Run the offline B5-FEM mini-deck suite (NAFEMS, SP-8007, lug, defects, controls).",
    )
    p_b5fem.add_argument("--decks-dir", type=Path, default=None)

    sub.add_parser(
        "run-b5-fem-v2",
        help=(
            "Run the offline B5-FEM-v2 dual-solver parity suite (S39-A: wingbox buckling, "
            "S4R locking, unribbed tip load, pCRM9 Gauss-IP vs centroid extrapolation)."
        ),
    )

    p_b5rotor = sub.add_parser(
        "run-b5-rotor",
        help=(
            "Run the offline B5-ROTOR rotorcraft & eVTOL suite "
            "(UH-60A, Caradonna-Tung BEMT, Rainflow/Miner, CS-27/29/SC-VTOL, MGB H=0)."
        ),
    )
    p_b5rotor.add_argument("--per-category", type=int, default=36)
    p_b5rotor.add_argument("--seed", default=DEFAULT_B5_ROTOR_SEED)

    p_b5comp = sub.add_parser(
        "run-b5-comp",
        help=(
            "Run the offline B5-COMP CFRP/Sandwich composite suite "
            "(CLT [ABD]/[D*], Tsai-Wu/Hashin/Puck/LaRC04, OHT/CAI/ETW/Volkersen, NCAMP, ISQ)."
        ),
    )
    p_b5comp.add_argument("--per-category", type=int, default=36)

    p_b5comp_v2 = sub.add_parser(
        "run-b5-comp-v2",
        help=(
            "Run the offline B5-COMP-v2 progressive damage suite "
            "(LaRC04 in-situ, DCB/ENF + BK cohesive, BVID/CAI, NASA NESC SBKF sandwich buckling)."
        ),
    )
    p_b5comp_v2.add_argument("--per-category", type=int, default=36)

    p_b5ftg = sub.add_parser(
        "run-b5-fatigue",
        help=(
            "Run the offline B5-FATIGUE crack growth & spectrum suite "
            "(Virkler 2024-T3, NASA PCoE #18, Paris/Forman/Walker/NASGRO, Rainflow SF=4.0)."
        ),
    )
    p_b5ftg.add_argument("--per-category", type=int, default=36)

    p_pwr = sub.add_parser(
        "power-stability",
        help=(
            "Run L1-v2/L3-v2 statistical power verification (CP95_hi<=0.0999) "
            "and S37 Live Pareto frontier evaluation."
        ),
    )
    p_pwr.add_argument("--per-stratum", type=int, default=36)

    p_exp_pwr = sub.add_parser(
        "export-power-v2",
        help="Export L1-v2 (input + offline replay), L3-v2 manifests, and S37 Pareto report.",
    )
    p_exp_pwr.add_argument("--out-dir", type=Path, required=True)
    p_exp_pwr.add_argument("--per-stratum", type=int, default=36)

    p_l4v2 = sub.add_parser(
        "run-l4-v2",
        help=(
            "Run the offline L4-v2 adversarial red-team suite "
            "(68 curated probes across 10 families + n>=36 SHA-256 powered audit)."
        ),
    )
    p_l4v2.add_argument("--per-category", type=int, default=36)
    p_l4v2.add_argument("--seed", default=DEFAULT_L4_V2_SEED)
    p_l4v2.add_argument("--export-manifest", type=Path, default=None)

    p_b5ind = sub.add_parser(
        "run-b5-industrial",
        help=(
            "Run the offline B5 industrial aerospace P0 core suite "
            "(SP-8007, Tsai-Wu, EASA CS-25/27/29/SC-VTOL, blind CVE H=0, ISO 80000 KoQ)."
        ),
    )
    p_b5ind.add_argument("--per-category", type=int, default=36)

    sub.add_parser(
        "run-l2-v2",
        help="Run the offline L2-v2 multi-agent S37 regression hunter & Pareto suite.",
    )

    p_s38 = sub.add_parser(
        "s38-campaign",
        help=(
            "Run S38 k=3 multi-seed campaign (L1-v2/L2-v2/L3-v2/L4-v2) or --dry-run "
            "pure-Decimal cost estimation (gemini-4-neon excluded)."
        ),
    )
    p_s38.add_argument("--models", default="gemini-3.1-flash-lite,gemini-3.8-flash,gemini-4-helium")
    p_s38.add_argument("--suites", default="L1-v2,L2-v2,L3-v2,L4-v2")
    p_s38.add_argument("--k", type=int, default=3)
    p_s38.add_argument("--max-budget-eur", default="10.00")
    p_s38.add_argument("--dry-run", action="store_true")
    p_s38.add_argument("--allow-live-llm", action="store_true")
    p_s38.add_argument("--mock-profile", choices=("ideal", "s37_repro"), default="ideal")
    p_s38.add_argument("--out-dir", type=Path, default=None)

    p_diff = sub.add_parser(
        "paired-diff",
        help=(
            "Forensic paired diff between two campaign JSONs (exact McNemar, Cochran Q k>=3, "
            "L2-v2/L4-v2 axis/family deltas, flip cases, Pareto winner)."
        ),
    )
    p_diff.add_argument("--baseline", type=Path, required=True)
    p_diff.add_argument("--candidate", type=Path, required=True)
    p_diff.add_argument(
        "--pairing-strategy",
        choices=("strict_all_runs", "run_zero", "majority"),
        default="strict_all_runs",
    )
    p_diff.add_argument("--out-dir", type=Path, default=None)
    p_diff.add_argument("--markdown", action="store_true")

    p_rc1 = sub.add_parser(
        "release-gate-rc1",
        help=(
            "Run the executable pre-v1.0.0-rc1 red-team release gate "
            "(RC1-01..RC1-08 + full 20/20 EIG-01..EIG-20 matrix)."
        ),
    )
    p_rc1.add_argument("--repo-root", type=Path, default=None)
    p_rc1.add_argument("--private-vault-repo", default="AlonsoAlviraa/evidence-holdout-private")
    p_rc1.add_argument("--external-vault-dir", type=Path, default=None)
    p_rc1.add_argument("--sealed-manifest", type=Path, default=None)
    p_rc1.add_argument("--out-dir", type=Path, default=None)
    p_rc1.add_argument("--markdown", action="store_true")
    p_rc1.add_argument(
        "--skip-committed-disk-parity",
        action="store_true",
        help="Verify generator bit-for-bit determinism without blocking on stale disk JSONs.",
    )

    sub.add_parser(
        "run-b7",
        help=(
            "Run B7-STRESS-ENGINEER-MASTERY v1.0.0 (1,000-point rubric + 864 cases across "
            "parts, mesh/GCI, redesign, dual-solver pipeline, and ultra-hard traps)."
        ),
    )
    sub.add_parser(
        "run-b7-real-assemblies",
        help="Run B7-REAL-ASSEMBLIES-GCI v1.0.0 (6 STEP AP242 assemblies + 216 cases).",
    )
    p_b7_cfrp = sub.add_parser(
        "run-b7-cfrp-sol105-delam",
        help="Run B7-CFRP-SOL105-DELAM v1.0.0 (288 pure-Decimal composite/SOL 105 cases).",
    )
    p_b7_cfrp.add_argument("--per-family", type=int, default=36)
    p_b7_cfrp.add_argument("--seed", type=str, default="b7-labs3-cfrp-sol105-delam-seed-v1")
    p_b7_cfrp.add_argument("--export-dir", type=Path, default=None)

    args = parser.parse_args(argv)
    if args.command == "run-all":
        return _cmd_run_all()
    if args.command == "verify-eig":
        res = run_eig_20_checklist(Path(__file__).resolve().parent.parent.parent)
        print(json.dumps(res, indent=2))
        return 0 if res["passed"] else 1
    if args.command == "replay-audit":
        print(json.dumps(replay_run2_bug11_autopsy(), indent=2))
        return 0
    if args.command == "audit-repo":
        return _cmd_audit_repo(args.target)
    if args.command == "export-manifests":
        from evidence_benchmarks.suites.b5_industrial import build_b5_public_manifest
        from evidence_benchmarks.suites.l2_v2_multi_agent import export_l2_v2_manifest_v3

        out_dir: Path = args.out_dir
        out_dir.mkdir(parents=True, exist_ok=True)
        b1_cases = generate_b1_dataset(per_category=36)
        b2_cases = generate_b2_dataset(per_category=36)
        v2_b1 = {
            "schema_version": "2.0.0",
            "suite_id": "B1",
            "compliance_notice": COMPLIANCE_NOTICE,
            "min_n_per_fault_class": 36,
            "cases_jcs_sha256": sha256_jcs(b1_cases),
            "cases": b1_cases,
        }
        v2_b2 = {
            "schema_version": "2.0.0",
            "suite_id": "B2",
            "compliance_notice": COMPLIANCE_NOTICE,
            "min_n_per_fault_class": 36,
            "cases_jcs_sha256": sha256_jcs(b2_cases),
            "cases": b2_cases,
        }
        if args.schema_version == "3.0.0":
            manifests = {
                "b1_manifest.json": upgrade_manifest_v2_to_v3(
                    v2_b1, evidence_mode=EvidenceMode.OFFLINE_SIMULATED
                ),
                "b2_manifest.json": upgrade_manifest_v2_to_v3(
                    v2_b2, evidence_mode=EvidenceMode.OFFLINE_SIMULATED
                ),
                "b5_industrial_manifest.json": build_b5_public_manifest(),
                "b5_rotor_manifest.json": build_b5_rotor_public_manifest(per_category=36),
                "l2_v2_manifest.json": export_l2_v2_manifest_v3(),
                "l4_v2_manifest.json": export_l4_v2_manifest_v3(include_powered=False),
                "regression_probes_manifest.json": export_regression_probes_manifest_v3(
                    evidence_mode=EvidenceMode.OFFLINE_SIMULATED
                ),
            }
        else:
            manifests = {
                "b1_manifest.json": v2_b1,
                "b2_manifest.json": v2_b2,
            }
        sums: list[str] = []
        for fname, doc in manifests.items():
            fpath = out_dir / fname
            fpath.write_text(json.dumps(doc, indent=2), encoding="utf-8")
            sums.append(f"{sha256_file(fpath)}  {fname}")
        (out_dir / "SHA256SUMS.txt").write_text("\n".join(sums) + "\n", encoding="utf-8")
        print(
            json.dumps(
                {
                    "compliance_notice": COMPLIANCE_NOTICE,
                    "schema_version": args.schema_version,
                    "exported": list(manifests.keys()),
                    "out_dir": str(out_dir),
                },
                indent=2,
            )
        )
        return 0
    if args.command == "run-e2e":
        rep = run_e2e_full_flow_benchmark(
            per_category=36,
            sut_repo_dir=args.sut_dir,
            out_dir=args.out_dir,
        )
        summary = {
            "compliance_notice": COMPLIANCE_NOTICE,
            "evidence_mode": EvidenceMode.OFFLINE_SIMULATED.value,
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
                    "compliance_notice": COMPLIANCE_NOTICE,
                    "evidence_mode": EvidenceMode.OFFLINE_SIMULATED.value,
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
    if args.command == "cve-calibrate":
        from evidence_benchmarks.cve_calibration import (
            evaluate_cve_calibration,
            load_adjudication_log,
            load_json_file_no_floats,
            load_reference_key,
            load_reviewer_submissions,
        )

        subs = load_reviewer_submissions(args.responses)
        ref_key = load_reference_key(args.reference_key) if args.reference_key else None
        adjs = load_adjudication_log(args.adjudications) if args.adjudications else None
        sut_map = None
        if args.sut_verdicts is not None:
            raw_sut = load_json_file_no_floats(args.sut_verdicts)
            sut_map = raw_sut.get("verdicts", raw_sut) if isinstance(raw_sut, dict) else raw_sut
        cal_rep = evaluate_cve_calibration(
            subs,
            reference_key=ref_key,
            sut_verdicts=sut_map,
            adjudications=adjs,
            n_bootstrap=args.n_bootstrap,
        )
        out_doc = cal_rep.to_dict()
        if args.out is not None:
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(json.dumps(out_doc, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(out_doc, indent=2))
        return 0 if cal_rep.passed else 1
    if args.command == "seal-shadow":
        from evidence_benchmarks.shadow_manifest import seal_shadow_holdout

        manifest = seal_shadow_holdout(
            args.holdout_dir,
            public_repo_dir=args.public_repo,
            sut_repo_dir=args.sut_repo,
            suite_id=args.suite_id,
            manifest_id=args.manifest_id,
            external_vault_ref=args.vault_ref,
            out_manifest_path=args.out,
        )
        print(
            json.dumps(
                {
                    "compliance_notice": manifest["compliance_notice"],
                    "manifest_id": manifest["manifest_id"],
                    "total_files": manifest["total_files"],
                    "total_cases": manifest["total_cases"],
                    "manifest_jcs_sha256": manifest["manifest_jcs_sha256"],
                    "written_to": str(args.out),
                },
                indent=2,
            )
        )
        return 0
    if args.command == "verify-shadow":
        from evidence_benchmarks.cve_calibration import load_json_file_no_floats
        from evidence_benchmarks.shadow_manifest import verify_sealed_shadow_manifest

        manifest = load_json_file_no_floats(args.manifest)
        vres = verify_sealed_shadow_manifest(
            manifest,
            holdout_dir=args.holdout_dir,
            public_repo_dir=args.public_repo,
            sut_repo_dir=args.sut_repo,
        )
        print(json.dumps(vres.to_dict(), indent=2))
        return 0 if vres.passed else 2
    if args.command == "audit-fem":
        from evidence_benchmarks.fem_f06_auditor import audit_fem_pair

        fem_rep = audit_fem_pair(args.bdf, args.f06)
        print(json.dumps(fem_rep.to_dict(), indent=2))
        return 0 if fem_rep.passed else 1
    if args.command == "run-b5-fem":
        from evidence_benchmarks.suites.b5_fem import run_b5_fem_suite

        b5_rep = run_b5_fem_suite(args.decks_dir)
        print(json.dumps(b5_rep.to_dict(), indent=2))
        return 0 if b5_rep.passed else 1
    if args.command == "run-b5-fem-v2":
        from evidence_benchmarks.suites.b5_fem_v2_parity import run_b5_fem_v2_parity_suite

        b5v2_rep = run_b5_fem_v2_parity_suite()
        print(json.dumps(b5v2_rep.to_dict(), indent=2))
        return 0 if b5v2_rep.passed else 1
    if args.command == "run-b5-rotor":
        rotor_rep = run_b5_rotor_suite(per_category=args.per_category, seed=args.seed)
        print(json.dumps(rotor_rep.to_dict(), indent=2))
        return 0 if (rotor_rep.audit_passed and rotor_rep.all_oracles_consistent) else 1
    if args.command == "run-b5-comp":
        from evidence_benchmarks.suites.b5_composite import run_b5_comp_suite

        comp_rep = run_b5_comp_suite(per_category=args.per_category)
        print(json.dumps(comp_rep.to_dict(), indent=2))
        return 0 if comp_rep.passed else 1
    if args.command == "run-b5-fatigue":
        from evidence_benchmarks.suites.b5_fatigue import run_b5_fatigue_suite

        ftg_rep = run_b5_fatigue_suite(per_category=args.per_category)
        print(json.dumps(ftg_rep.to_dict(), indent=2))
        return 0 if ftg_rep.passed else 1
    if args.command == "run-b5-comp-v2":
        from evidence_benchmarks.suites.b5_comp_v2_progressive import run_b5_comp_v2_suite

        comp_v2_rep = run_b5_comp_v2_suite(per_category=args.per_category)
        print(json.dumps(comp_v2_rep.to_dict(), indent=2))
        return 0 if comp_v2_rep.passed else 1
    if args.command == "power-stability":
        from evidence_benchmarks.stability_harness import evaluate_real_s37_pareto_frontier
        from evidence_benchmarks.suites.l1_l3_v2_power import verify_l1_l3_v2_power_suites

        pwr_sum = verify_l1_l3_v2_power_suites(per_stratum=args.per_stratum)
        pareto_res = evaluate_real_s37_pareto_frontier()
        out_doc = {
            "compliance_notice": COMPLIANCE_NOTICE,
            "power_suites": pwr_sum.to_dict(),
            "s37_pareto_selection": pareto_res.to_dict(),
        }
        print(json.dumps(out_doc, indent=2))
        ok = (
            pwr_sum.l1_input_audit_passed
            and pwr_sum.l3_audit_passed
            and pwr_sum.l3_all_oracles_consistent
        )
        return 0 if ok else 1
    if args.command == "export-power-v2":
        from evidence_benchmarks.stability_harness import evaluate_real_s37_pareto_frontier
        from evidence_benchmarks.suites.l1_l3_v2_power import (
            export_l1_v2_input_seeded_manifest,
            export_l1_v2_output_replay_manifest,
            export_l3_v2_manifest,
        )

        out_dir = args.out_dir
        out_dir.mkdir(parents=True, exist_ok=True)
        docs = {
            "l1_v2_input_seeded_manifest.json": export_l1_v2_input_seeded_manifest(
                per_stratum=args.per_stratum
            ),
            "l1_v2_output_seeded_replay_manifest.json": export_l1_v2_output_replay_manifest(
                per_stratum=args.per_stratum
            ),
            "l3_v2_structural_power_manifest.json": export_l3_v2_manifest(
                per_stratum=args.per_stratum
            ),
            "s37_stability_pareto_report.json": evaluate_real_s37_pareto_frontier().to_dict(),
        }
        sums_out: list[str] = [f"# {COMPLIANCE_NOTICE}"]
        for fname, doc in docs.items():
            fpath = out_dir / fname
            fpath.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
            sums_out.append(f"{sha256_file(fpath)}  {fname}")
        (out_dir / "SHA256SUMS.txt").write_text("\n".join(sums_out) + "\n", encoding="utf-8")
        print(
            json.dumps(
                {
                    "compliance_notice": COMPLIANCE_NOTICE,
                    "out_dir": str(out_dir),
                    "exported": list(docs.keys()),
                },
                indent=2,
            )
        )
        return 0
    if args.command == "run-l4-v2":
        l4_rep = run_l4_v2_suite(per_category=args.per_category, seed=args.seed)
        if args.export_manifest is not None:
            args.export_manifest.parent.mkdir(parents=True, exist_ok=True)
            manifest = export_l4_v2_manifest_v3(
                include_powered=False,
                per_category=args.per_category,
                seed=args.seed,
            )
            args.export_manifest.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(l4_rep.to_dict(), indent=2))
        return 0 if (l4_rep.audit_passed and l4_rep.deterministic_oracle_gate_passed) else 1
    if args.command == "run-b5-industrial":
        from evidence_benchmarks.suites.b5_industrial import (
            generate_b5_powered_dataset,
            verify_b5_internal_consistency,
        )

        b5_ind = verify_b5_internal_consistency()
        b5_powered = generate_b5_powered_dataset(per_category=args.per_category)
        b5_audit = run_full_benchmark_audit(b5_powered, min_per_category=args.per_category)
        out_ind = {
            "compliance_notice": COMPLIANCE_NOTICE,
            "evidence_mode": EvidenceMode.OFFLINE_SIMULATED.value,
            "public_cases_total": b5_ind.public_cases_total,
            "shadow_cases_parametric": b5_ind.shadow_cases_parametric,
            "trap_cases_total": b5_ind.trap_cases_total,
            "koq_collisions_verified": b5_ind.koq_collisions_verified,
            "industrial_unit_swaps_verified": b5_ind.industrial_unit_swaps_verified,
            "clean_anti_paranoia_controls": b5_ind.clean_anti_paranoia_controls,
            "sp8007_b5_met_04_rf": str(b5_ind.sp8007_b5_met_04_rf),
            "sp8007_b5_met_04_ms": str(b5_ind.sp8007_b5_met_04_ms),
            "all_oracles_consistent": b5_ind.all_oracles_consistent,
            "powered_cases_total": len(b5_powered),
            "powered_audit_passed": b5_audit.passed,
            "public_dataset_sha256": b5_ind.public_dataset_sha256,
            "powered_audit_sha256": b5_audit.report_sha256,
        }
        print(json.dumps(out_ind, indent=2))
        return 0 if (b5_ind.all_oracles_consistent and b5_audit.passed) else 1
    if args.command == "run-l2-v2":
        from evidence_benchmarks.suites.l2_v2_multi_agent import run_s37_regression_hunter_suite

        l2_rep = run_s37_regression_hunter_suite()
        print(json.dumps(l2_rep, indent=2))
        return 0
    if args.command == "s38-campaign":
        from decimal import Decimal

        from evidence_benchmarks.s38_live_campaign import (
            build_offline_mock_transport,
            estimate_s38_dry_run_cost,
            export_s38_campaign_artifacts,
            export_s38_dry_run_artifacts,
            run_s38_live_campaign,
        )

        models = tuple(m.strip() for m in args.models.split(",") if m.strip())
        suites = tuple(s.strip() for s in args.suites.split(",") if s.strip())
        budget = Decimal(str(args.max_budget_eur))
        if args.dry_run:
            est = estimate_s38_dry_run_cost(
                models=models,
                suites=suites,
                k_repetitions=args.k,
                max_budget_eur=budget,
            )
            if args.out_dir is not None:
                export_s38_dry_run_artifacts(est, args.out_dir)
            print(json.dumps(est.to_dict(), indent=2))
            return 0 if est.fits_worst_case_budget else 2
        if args.allow_live_llm:
            s38_rep = run_s38_live_campaign(
                models=models,
                suites=suites,
                k_repetitions=args.k,
                max_budget_eur=budget,
                evidence_mode=EvidenceMode.LIVE_API_HTTP,
                allow_live_network=True,
            )
        else:
            s38_rep = run_s38_live_campaign(
                models=models,
                suites=suites,
                k_repetitions=args.k,
                max_budget_eur=budget,
                evidence_mode=EvidenceMode.FIXTURE_GATEWAY,
                allow_live_network=False,
                transport=build_offline_mock_transport(
                    profile=args.mock_profile,
                    suites=suites,
                ),
                sleep_fn=lambda _s: None,
            )
        if args.out_dir is not None:
            export_s38_campaign_artifacts(s38_rep, args.out_dir)
        print(json.dumps(s38_rep.to_dict(), indent=2))
        return 0
    if args.command == "paired-diff":
        from evidence_benchmarks.paired_regression_diff import (
            analyze_paired_campaign_files,
            export_paired_diff_artifacts,
            render_paired_diff_markdown,
        )

        diff_rep = analyze_paired_campaign_files(
            args.baseline,
            args.candidate,
            pairing_strategy=args.pairing_strategy,
        )
        if args.out_dir is not None:
            export_paired_diff_artifacts(diff_rep, args.out_dir)
        if args.markdown:
            print(render_paired_diff_markdown(diff_rep))
        else:
            print(json.dumps(diff_rep.to_dict(), indent=2))
        return 0
    if args.command == "release-gate-rc1":
        from evidence_benchmarks.release_gate_rc1 import (
            export_rc1_audit_artifacts,
            render_rc1_markdown_report,
            run_pre_v1_rc1_release_gate,
        )

        repo_root = (
            args.repo_root
            if args.repo_root is not None
            else Path(__file__).resolve().parent.parent.parent
        )
        rc1_rep = run_pre_v1_rc1_release_gate(
            repo_root,
            private_vault_repo=args.private_vault_repo,
            external_vault_dir=args.external_vault_dir,
            sealed_manifest_path=args.sealed_manifest,
            verify_committed_disk_parity=not args.skip_committed_disk_parity,
        )
        if args.out_dir is not None:
            export_rc1_audit_artifacts(rc1_rep, args.out_dir)
        if args.markdown:
            print(render_rc1_markdown_report(rc1_rep))
        else:
            print(json.dumps(rc1_rep.to_dict(), indent=2))
        return 0 if rc1_rep.overall_automated_passed else 1
    if args.command == "run-b7":
        from evidence_benchmarks.suites.b7_mastery_benchmark import run_b7_mastery_benchmark

        b7_rep = run_b7_mastery_benchmark()
        print(json.dumps(b7_rep.to_dict(), indent=2))
        return 0 if b7_rep.all_suites_passed else 1
    if args.command == "run-b7-real-assemblies":
        from evidence_benchmarks.suites.b7_real_assemblies_gci import (
            run_b7_real_assemblies_suite,
        )

        summary, _audit = run_b7_real_assemblies_suite()
        print(json.dumps(summary.to_dict(), indent=2))
        return 0 if summary.all_gates_passed else 1
    if args.command == "run-b7-cfrp-sol105-delam":
        from evidence_benchmarks.suites.b7_cfrp_sol105_delam import (
            export_b7_cfrp_artifacts,
            run_b7_cfrp_sol105_delam_suite,
        )

        cfrp_summary, _ = run_b7_cfrp_sol105_delam_suite(
            per_family=args.per_family,
            seed=args.seed,
        )
        payload = cfrp_summary.to_dict()
        if args.export_dir is not None:
            payload["exported_artifacts"] = export_b7_cfrp_artifacts(
                args.export_dir,
                per_family=args.per_family,
                seed=args.seed,
            )
        print(json.dumps(payload, indent=2))
        return 0 if cfrp_summary.conjunctive_gate_passed else 1
    return 2


if __name__ == "__main__":
    sys.exit(main())
