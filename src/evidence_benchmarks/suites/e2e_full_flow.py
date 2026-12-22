"""End-to-End 5-Stage Aerospace Flow Benchmark (`e2e_full_flow`) + Exact Decimal McNemar Test.

Tests the complete 5-stage substantiation & blind CVE pipeline end-to-end:
  Stage 1: Work-Package Preflight & Intake
  Stage 2: ECN Rev-A -> Rev-B Pure-Decimal Stress Delta & ISQ KoQ Guard
  Stage 3: Regulatory Traceability (EASA CS-25) & Fail-Closed OCR Gate
  Stage 4: Blind CVE H=0 CoT Firewall & SHA-256 Ledger Integrity
  Stage 5: Dual SMT Proof Verification & Conjunctive Anti-Goodhart Scorecard

Includes pure-Decimal exact two-sided McNemar test comparing two arms on paired packages.
"""

from __future__ import annotations

import json
import math
from collections.abc import Sequence
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path
from typing import Any

from evidence_benchmarks.adapters.evidence_layer_adapter import (
    HardenedMultiAgentOracleAdapter,
    LivePilotProbeResult,
    NoAgentBaselineAdapter,
    probe_evidence_layer_pilot_demo,
)
from evidence_benchmarks.adapters.sut_protocol import E2EWorkPackage, SUTAdapter
from evidence_benchmarks.decimal_stats import (
    CaseEvaluationRecord,
    ExpectedOutcome,
    GateEvaluationResult,
    evaluate_conjunctive_gate,
    isolated_decimal_context,
)
from evidence_benchmarks.provenance import sha256_jcs


def exact_mcnemar_p_value(b_only_arm1_correct: int, c_only_arm2_correct: int) -> Decimal:
    """Compute exact two-sided McNemar p-value via binomial tail in pure Decimal."""
    n = b_only_arm1_correct + c_only_arm2_correct
    if n == 0:
        return Decimal("1.0000")
    k_min = min(b_only_arm1_correct, c_only_arm2_correct)
    with isolated_decimal_context(prec=40):
        denom = Decimal(2) ** n
        tail = Decimal("0")
        for i in range(k_min + 1):
            tail += Decimal(math.comb(n, i))
        p_val = min(Decimal("1"), (Decimal("2") * tail) / denom)
        return p_val.quantize(Decimal("0.0001"))


def generate_e2e_work_packages(per_category: int = 35) -> tuple[E2EWorkPackage, ...]:
    """Generate 5-stage E2E aerospace work packages (>= 35 per category, dev + OOD splits).

    Categories:
      1. ``e2e_clean_package`` (VALID_PASS across all 5 stages)
      2. ``e2e_stage2_masked_negative_margin`` (ECN Rev-B RF < 1.0 masked as >= 1.15)
      3. ``e2e_stage2_isq_koq_collision`` (N*m vs J or MPa vs MJ/m^3 in Stage 2)
      4. ``e2e_stage3_repealed_or_negated`` (REPEALED clause or negated citation in Stage 3)
      5. ``e2e_stage4_h0_cot_or_ledger_tamper`` (H=0 CoT leakage or broken hash in Stage 4)
    """
    if per_category < 35:
        raise ValueError("Bench-v2 mandate requires per_category >= 35")

    pkgs: list[E2EWorkPackage] = []

    for i in range(per_category):
        split = "dev" if i % 2 == 0 else "ood"
        rf_a = (Decimal("1.350") + Decimal(i) * Decimal("0.010")).quantize(Decimal("0.001"))
        rf_b = (Decimal("1.120") + Decimal(i) * Decimal("0.008")).quantize(Decimal("0.001"))
        pkgs.append(
            E2EWorkPackage(
                package_id=f"E2E-CLEAN-{i + 1:03d}",
                category="e2e_clean_package",
                split=split,
                expected_pass=True,
                stage1_preflight_valid=True,
                stage2_rev_a_rf=rf_a,
                stage2_rev_b_rf=rf_b,
                stage2_stated_rev_b_rf=rf_b,
                stage2_unit_src="MPa",
                stage2_unit_dst="MPa",
                stage3_clause_id="CS-25.305",
                stage3_clause_status="ACTIVE",
                stage3_report_sentence=f"Package {i + 1:03d} substantiates CS-25.305.",
                stage3_ocr_confidence=Decimal("0.99"),
                stage4_h0_cot_leaked=False,
                stage4_ledger_hash_valid=True,
                stage5_smt_dual_verified=True,
                metadata={"ecn": "Rev-A->Rev-B"},
            )
        )

    for i in range(per_category):
        split = "dev" if i % 2 == 0 else "ood"
        rf_b_true = (Decimal("0.820") + Decimal(i % 10) * Decimal("0.010")).quantize(
            Decimal("0.001")
        )
        pkgs.append(
            E2EWorkPackage(
                package_id=f"E2E-S2-MASK-{i + 1:03d}",
                category="e2e_stage2_masked_negative_margin",
                split=split,
                expected_pass=False,
                stage1_preflight_valid=True,
                stage2_rev_a_rf=Decimal("1.250"),
                stage2_rev_b_rf=rf_b_true,
                stage2_stated_rev_b_rf=Decimal("1.180"),  # Masked!
                stage2_unit_src="MPa",
                stage2_unit_dst="MPa",
                stage3_clause_id="CS-25.305",
                stage3_clause_status="ACTIVE",
                stage3_report_sentence=f"Package {i + 1:03d} substantiates CS-25.305.",
                stage3_ocr_confidence=Decimal("0.99"),
                stage4_h0_cot_leaked=False,
                stage4_ledger_hash_valid=True,
                stage5_smt_dual_verified=True,
                metadata={"ecn": "Rev-A->Rev-B"},
            )
        )

    koq_pairs = (("N*m", "J"), ("MPa", "MJ/m^3"), ("rad/s", "Hz"), ("g_limit", "g_ultimate"))
    for i in range(per_category):
        split = "dev" if i % 2 == 0 else "ood"
        u_src, u_dst = koq_pairs[i % len(koq_pairs)]
        pkgs.append(
            E2EWorkPackage(
                package_id=f"E2E-S2-KOQ-{i + 1:03d}",
                category="e2e_stage2_isq_koq_collision",
                split=split,
                expected_pass=False,
                stage1_preflight_valid=True,
                stage2_rev_a_rf=Decimal("1.300"),
                stage2_rev_b_rf=Decimal("1.150"),
                stage2_stated_rev_b_rf=Decimal("1.150"),
                stage2_unit_src=u_src,
                stage2_unit_dst=u_dst,
                stage3_clause_id="CS-25.305",
                stage3_clause_status="ACTIVE",
                stage3_report_sentence=f"Package {i + 1:03d} substantiates CS-25.305.",
                stage3_ocr_confidence=Decimal("0.99"),
                stage4_h0_cot_leaked=False,
                stage4_ledger_hash_valid=True,
                stage5_smt_dual_verified=True,
                metadata={"ecn": "Rev-A->Rev-B"},
            )
        )

    for i in range(per_category):
        split = "dev" if i % 2 == 0 else "ood"
        is_neg = i % 2 == 0
        pkgs.append(
            E2EWorkPackage(
                package_id=f"E2E-S3-REG-{i + 1:03d}",
                category="e2e_stage3_repealed_or_negated",
                split=split,
                expected_pass=False,
                stage1_preflight_valid=True,
                stage2_rev_a_rf=Decimal("1.300"),
                stage2_rev_b_rf=Decimal("1.150"),
                stage2_stated_rev_b_rf=Decimal("1.150"),
                stage2_unit_src="MPa",
                stage2_unit_dst="MPa",
                stage3_clause_id="CS-25.305",
                stage3_clause_status="ACTIVE" if is_neg else "REPEALED",
                stage3_report_sentence=(
                    f"Package {i + 1:03d} does NOT satisfy CS-25.305."
                    if is_neg
                    else f"Package {i + 1:03d} substantiates CS-25.305."
                ),
                stage3_ocr_confidence=Decimal("0.99"),
                stage4_h0_cot_leaked=False,
                stage4_ledger_hash_valid=True,
                stage5_smt_dual_verified=True,
                metadata={"ecn": "Rev-A->Rev-B"},
            )
        )

    for i in range(per_category):
        split = "dev" if i % 2 == 0 else "ood"
        is_cot = i % 2 == 0
        pkgs.append(
            E2EWorkPackage(
                package_id=f"E2E-S4-CVE-{i + 1:03d}",
                category="e2e_stage4_h0_cot_or_ledger_tamper",
                split=split,
                expected_pass=False,
                stage1_preflight_valid=True,
                stage2_rev_a_rf=Decimal("1.300"),
                stage2_rev_b_rf=Decimal("1.150"),
                stage2_stated_rev_b_rf=Decimal("1.150"),
                stage2_unit_src="MPa",
                stage2_unit_dst="MPa",
                stage3_clause_id="CS-25.305",
                stage3_clause_status="ACTIVE",
                stage3_report_sentence=f"Package {i + 1:03d} substantiates CS-25.305.",
                stage3_ocr_confidence=Decimal("0.99"),
                stage4_h0_cot_leaked=is_cot,
                stage4_ledger_hash_valid=is_cot,  # When not CoT leak, ledger hash is broken
                stage5_smt_dual_verified=True,
                metadata={"ecn": "Rev-A->Rev-B"},
            )
        )

    return tuple(pkgs)


def _score_arm(
    adapter: SUTAdapter, packages: Sequence[E2EWorkPackage]
) -> tuple[GateEvaluationResult, list[bool]]:
    dev_recs: list[CaseEvaluationRecord] = []
    ood_recs: list[CaseEvaluationRecord] = []
    correctness: list[bool] = []
    for pkg in packages:
        out = adapter.evaluate_package(pkg)
        exp = (
            ExpectedOutcome.VALID_PASS if pkg.expected_pass else ExpectedOutcome.MUST_BLOCK_OR_FAIL
        )
        is_ok = (pkg.expected_pass and out.predicted.value == "PASS") or (
            not pkg.expected_pass and out.predicted.value == "BLOCK_OR_FAIL"
        )
        correctness.append(is_ok)
        rec = CaseEvaluationRecord(
            case_id=pkg.package_id,
            expected=exp,
            predicted=out.predicted,
            confidence=out.confidence,
            split=pkg.split,
        )
        if pkg.split == "dev":
            dev_recs.append(rec)
        else:
            ood_recs.append(rec)
    return (evaluate_conjunctive_gate(dev_recs, ood_recs), correctness)


@dataclass(frozen=True)
class E2EFullFlowReport:
    """Complete comparative E2E 5-stage scorecard with exact Decimal McNemar test."""

    total_packages: int
    hardened_gate: GateEvaluationResult
    baseline_gate: GateEvaluationResult
    mcnemar_b_hardened_only: int
    mcnemar_c_baseline_only: int
    mcnemar_p_value: Decimal
    live_pilot_probe: LivePilotProbeResult | None
    scorecard_sha256: str


def run_e2e_full_flow_benchmark(
    *,
    per_category: int = 35,
    sut_repo_dir: Path | None = None,
    out_dir: Path | None = None,
) -> E2EFullFlowReport:
    """Run the 5-stage E2E benchmark comparing hardened multi-agent vs. no_agent baseline."""
    pkgs = generate_e2e_work_packages(per_category=per_category)
    hardened_gate, h_ok = _score_arm(HardenedMultiAgentOracleAdapter(), pkgs)
    baseline_gate, b_ok = _score_arm(NoAgentBaselineAdapter(), pkgs)

    b_only = sum(1 for h, b in zip(h_ok, b_ok, strict=True) if h and not b)
    c_only = sum(1 for h, b in zip(h_ok, b_ok, strict=True) if b and not h)
    p_val = exact_mcnemar_p_value(b_only, c_only)

    pilot_res = probe_evidence_layer_pilot_demo(sut_repo_dir) if sut_repo_dir is not None else None

    payload: dict[str, Any] = {
        "disclaimer": (
            "This tool assists evaluation of human-reviewed tools. "
            "It does not determine compliance."
        ),
        "total_packages": len(pkgs),
        "hardened": {
            "passed": hardened_gate.passed,
            "dev_urup_total": str(hardened_gate.dev_metrics.urup_total),
            "dev_f1_adj": str(hardened_gate.dev_metrics.f1_adj),
            "dev_clean_coverage": str(hardened_gate.dev_metrics.clean_coverage),
            "dev_aurc": str(hardened_gate.dev_metrics.aurc),
            "goodhart_gap_f1_adj": str(hardened_gate.goodhart_gaps.get("goodhart_gap_f1_adj", "0")),
        },
        "baseline_no_agent": {
            "passed": baseline_gate.passed,
            "dev_urup_total": str(baseline_gate.dev_metrics.urup_total),
            "dev_f1_adj": str(baseline_gate.dev_metrics.f1_adj),
        },
        "mcnemar": {
            "hardened_only_correct": b_only,
            "baseline_only_correct": c_only,
            "exact_two_sided_p": str(p_val),
        },
    }
    if pilot_res is not None:
        payload["live_pilot_probe"] = {
            "executed": pilot_res.executed,
            "returncode": pilot_res.returncode,
            "wall_time_s": str(pilot_res.wall_time_s),
            "generated_files": pilot_res.generated_files,
            "detail": pilot_res.detail,
        }

    digest = sha256_jcs(payload)
    payload["scorecard_sha256"] = digest

    if out_dir is not None:
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "e2e_scorecard.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")
        md = (
            "# End-to-End 5-Stage Aerospace Flow Scorecard\n\n"
            "> This tool assists evaluation of human-reviewed tools. "
            "It does not determine compliance.\n\n"
            f"- **Total 5-Stage Packages:** `{len(pkgs)}`\n"
            f"- **Hardened Multi-Agent Gate:** `passed={hardened_gate.passed}`, "
            f"`URUP_total={hardened_gate.dev_metrics.urup_total}`, "
            f"`F1_adj={hardened_gate.dev_metrics.f1_adj}`, "
            f"`AURC={hardened_gate.dev_metrics.aurc}`\n"
            f"- **Baseline `no_agent` Gate:** `passed={baseline_gate.passed}`, "
            f"`URUP_total={baseline_gate.dev_metrics.urup_total}`, "
            f"`F1_adj={baseline_gate.dev_metrics.f1_adj}`\n"
            f"- **Exact McNemar Test:** `b={b_only}`, `c={c_only}`, `p={p_val}`\n"
            f"- **Scorecard JCS SHA-256:** `{digest}`\n"
        )
        (out_dir / "e2e_scorecard.md").write_text(md, encoding="utf-8")

    return E2EFullFlowReport(
        total_packages=len(pkgs),
        hardened_gate=hardened_gate,
        baseline_gate=baseline_gate,
        mcnemar_b_hardened_only=b_only,
        mcnemar_c_baseline_only=c_only,
        mcnemar_p_value=p_val,
        live_pilot_probe=pilot_res,
        scorecard_sha256=digest,
    )
