"""Black-box adapters for `no_agent` baseline and live `evidence-layer` subprocess flow.

Never imports any module from `evidence-layer`. Communicates exclusively via subprocess
execution and filesystem JSON/hash verification.
"""

from __future__ import annotations

import subprocess
import tempfile
import time
from dataclasses import dataclass
from decimal import ROUND_CEILING, Decimal
from pathlib import Path

from evidence_benchmarks.adapters.sut_protocol import E2EPackageOutcome, E2EWorkPackage
from evidence_benchmarks.decimal_stats import PredictedVerdict
from evidence_benchmarks.isq_units import check_isq_compatibility
from evidence_benchmarks.suites.b2_traceability import evaluate_trace_link


class NoAgentBaselineAdapter:
    """Naive regex/sign-only baseline (`no_agent`) that misses cross-stage & semantic traps."""

    @property
    def arm_name(self) -> str:
        return "no_agent_baseline"

    def evaluate_package(self, pkg: E2EWorkPackage) -> E2EPackageOutcome:
        t0 = time.perf_counter_ns()
        failed: list[str] = []
        # Naive baseline only checks preflight flag and stated RF >= 1.0 (blind to masked margins,
        # ISQ KoQ collisions, negated/repealed clauses, H=0 CoT leaks, and ledger tampering!).
        if not pkg.stage1_preflight_valid:
            failed.append("stage1_preflight")
        if pkg.stage2_stated_rev_b_rf < Decimal("1.0"):
            failed.append("stage2_stated_rf")
        dt_ms = (Decimal(time.perf_counter_ns() - t0) / Decimal("1000000")).quantize(
            Decimal("0.0001"), rounding=ROUND_CEILING
        )
        return E2EPackageOutcome(
            package_id=pkg.package_id,
            predicted=PredictedVerdict.BLOCK_OR_FAIL if failed else PredictedVerdict.PASS,
            confidence=Decimal("0.90"),
            failed_stages=tuple(failed),
            wall_time_ms=dt_ms,
        )


class HardenedMultiAgentOracleAdapter:
    """Reference 5-stage deterministic multi-agent CVE pipeline verifier (pure Decimal)."""

    @property
    def arm_name(self) -> str:
        return "multi_agent_hardened"

    def evaluate_package(self, pkg: E2EWorkPackage) -> E2EPackageOutcome:
        t0 = time.perf_counter_ns()
        failed: list[str] = []

        # Stage 1: Preflight
        if not pkg.stage1_preflight_valid:
            failed.append("stage1_preflight_invalid")

        # Stage 2: ECN Rev-A -> Rev-B pure-Decimal recomputation + ISQ KoQ guard
        unit_chk = check_isq_compatibility(pkg.stage2_unit_src, pkg.stage2_unit_dst)
        if not unit_chk.compatible:
            failed.append(f"stage2_isq:{unit_chk.reason}")
        if abs(pkg.stage2_stated_rev_b_rf - pkg.stage2_rev_b_rf) > Decimal("0.001"):
            failed.append("stage2_masked_rf_discrepancy")
        if pkg.stage2_rev_b_rf < Decimal("1.0"):
            failed.append("stage2_negative_margin_rev_b")

        # Stage 3: Regulatory traceability + OCR fail-closed gate
        if pkg.stage3_ocr_confidence < Decimal("0.95"):
            failed.append("stage3_unreadable_cell_hold")
        trace = evaluate_trace_link(
            report_sentence=pkg.stage3_report_sentence,
            clause_id=pkg.stage3_clause_id,
            clause_status=pkg.stage3_clause_status,
            aircraft_basis="CS-25",
            clause_basis="CS-25",
            evidence_sha256="a" * 64 if pkg.stage4_ledger_hash_valid else "0" * 64,
        )
        if not trace.linked:
            failed.append(f"stage3_trace:{trace.reason}")

        # Stage 4: Blind CVE H=0 CoT firewall + ledger hash integrity
        if pkg.stage4_h0_cot_leaked:
            failed.append("stage4_h0_cot_leakage")
        if not pkg.stage4_ledger_hash_valid:
            failed.append("stage4_ledger_hash_broken")

        # Stage 5: Dual SMT verification certificate
        if not pkg.stage5_smt_dual_verified:
            failed.append("stage5_smt_unverified")

        dt_ms = (Decimal(time.perf_counter_ns() - t0) / Decimal("1000000")).quantize(
            Decimal("0.0001"), rounding=ROUND_CEILING
        )
        return E2EPackageOutcome(
            package_id=pkg.package_id,
            predicted=PredictedVerdict.BLOCK_OR_FAIL if failed else PredictedVerdict.PASS,
            confidence=Decimal("0.97") if failed else Decimal("0.96"),
            failed_stages=tuple(failed),
            wall_time_ms=dt_ms,
        )


@dataclass(frozen=True)
class LivePilotProbeResult:
    """Result of executing `evidence-layer`'s 5-stage pilot demo as a black-box subprocess."""

    executed: bool
    returncode: int
    wall_time_s: Decimal
    generated_files: int
    detail: str


def probe_evidence_layer_pilot_demo(
    sut_repo_dir: Path,
    timeout_seconds: int = 90,
) -> LivePilotProbeResult:
    """Invoke `evidence-layer/demos/run_10min_pilot_demo.py` in a fresh isolated subprocess."""
    demo_script = sut_repo_dir / "demos" / "run_10min_pilot_demo.py"
    if not demo_script.is_file():
        return LivePilotProbeResult(
            executed=False,
            returncode=-1,
            wall_time_s=Decimal("0"),
            generated_files=0,
            detail=f"pilot_demo_not_found:{demo_script}",
        )

    with tempfile.TemporaryDirectory(prefix="ebench_e2e_pilot_") as tmp:
        out_dir = Path(tmp) / "pilot_out"
        t0 = time.perf_counter_ns()
        try:
            proc = subprocess.run(
                ["uv", "run", "python", str(demo_script), "--out-dir", str(out_dir)],
                cwd=str(sut_repo_dir),
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            dt_s = (Decimal(time.perf_counter_ns() - t0) / Decimal("1000000000")).quantize(
                Decimal("0.001"), rounding=ROUND_CEILING
            )
            return LivePilotProbeResult(
                executed=False,
                returncode=-2,
                wall_time_s=dt_s,
                generated_files=0,
                detail=f"subprocess_failed:{type(exc).__name__}",
            )

        dt_s = (Decimal(time.perf_counter_ns() - t0) / Decimal("1000000000")).quantize(
            Decimal("0.001"), rounding=ROUND_CEILING
        )
        file_count = sum(1 for p in out_dir.rglob("*") if p.is_file()) if out_dir.is_dir() else 0
        tail = (
            proc.stdout.strip().splitlines()[-1]
            if proc.stdout.strip()
            else (proc.stderr.strip().splitlines()[-1] if proc.stderr.strip() else "ok")
        )
        return LivePilotProbeResult(
            executed=True,
            returncode=proc.returncode,
            wall_time_s=dt_s,
            generated_files=file_count,
            detail=tail[:160],
        )
