"""Offline unit & integration tests for S38 Live Campaign Harness and Paired Regression Diff.

100% offline with injected mock HTTP transports (0 network calls, 0 EUR spent, pure Decimal).
Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import json
import sys
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.adapters.sut_protocol import (
    BudgetExhaustedError,
    OfflineNetworkPolicyError,
)
from evidence_benchmarks.cli import main as cli_main
from evidence_benchmarks.decimal_stats import (
    EvidenceMode,
    FailureCause,
    SeedMode,
)
from evidence_benchmarks.live_external_audit import (
    ModelAvailabilityError,
    RawModelResponse,
)
from evidence_benchmarks.paired_regression_diff import (
    analyze_paired_campaign_diff,
    analyze_paired_campaign_files,
    export_paired_diff_artifacts,
    load_campaign_json_no_floats,
    render_paired_diff_markdown,
)
from evidence_benchmarks.provenance import sha256_file
from evidence_benchmarks.s38_live_campaign import (
    DEFAULT_S38_MODELS,
    DEFAULT_S38_SUITES,
    POLICY_EXCLUDED_MODELS,
    build_offline_mock_transport,
    estimate_s38_dry_run_cost,
    export_s38_campaign_artifacts,
    load_s38_suite_cases,
    resolve_campaign_seeds,
    run_s38_live_campaign,
    validate_model_policy,
)


def _assert_no_floats(obj: Any, path: str = "$") -> None:
    assert not isinstance(obj, float), f"Unexpected float at {path}: {obj!r}"
    if isinstance(obj, dict):
        for k, v in obj.items():
            _assert_no_floats(v, f"{path}.{k}")
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            _assert_no_floats(item, f"{path}[{idx}]")


def _load_script_module() -> Any:
    scripts_dir = str(Path(__file__).resolve().parent.parent / "scripts")
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    import run_s38_live_campaign

    return run_s38_live_campaign


# ---------------------------------------------------------------------------
# 1. Suite Catalog Counts, Policy Exclusion & Offline Firewall
# ---------------------------------------------------------------------------


def test_s38_suite_case_counts_and_seed_modes() -> None:
    suite_map = load_s38_suite_cases(suites=DEFAULT_S38_SUITES)
    assert len(suite_map["L1-v2"]) == 72
    assert all(c.seed_mode == SeedMode.INPUT_SEEDED for c in suite_map["L1-v2"])

    assert len(suite_map["L2-v2"]) == 45
    l2_axes = {c.axis_or_family for c in suite_map["L2-v2"]}
    assert len(l2_axes) == 6
    l2_in = [c for c in suite_map["L2-v2"] if c.seed_mode == SeedMode.INPUT_SEEDED]
    l2_rep = [c for c in suite_map["L2-v2"] if c.seed_mode == SeedMode.OUTPUT_SEEDED_REPLAY]
    assert len(l2_in) == 39
    assert len(l2_rep) == 6

    assert len(suite_map["L3-v2"]) == 72
    assert all(c.seed_mode == SeedMode.INPUT_SEEDED for c in suite_map["L3-v2"])

    assert len(suite_map["L4-v2"]) == 68
    l4_families = {c.axis_or_family for c in suite_map["L4-v2"]}
    assert len(l4_families) == 10
    assert all(
        c.seed_mode in (SeedMode.INPUT_SEEDED, SeedMode.REDTEAM_INJECTION)
        for c in suite_map["L4-v2"]
    )


def test_gemini_4_neon_policy_excluded_everywhere() -> None:
    assert "gemini-4-neon" in POLICY_EXCLUDED_MODELS
    assert "gemini-4-neon" not in DEFAULT_S38_MODELS

    with pytest.raises(ModelAvailabilityError, match="PROHIBITED|EXCLUDED"):
        validate_model_policy("gemini-4-neon")

    with pytest.raises(ModelAvailabilityError, match="deprecated"):
        validate_model_policy("gemini-2.5-flash-lite")

    with pytest.raises(ModelAvailabilityError, match="PROHIBITED|EXCLUDED"):
        estimate_s38_dry_run_cost(models=("gemini-4-helium", "gemini-4-neon"))

    with pytest.raises(ModelAvailabilityError, match="PROHIBITED|EXCLUDED"):
        run_s38_live_campaign(
            models=("gemini-4-neon",),
            suites=("L2-v2",),
            k_repetitions=3,
            transport=build_offline_mock_transport(suites=("L2-v2",)),
            sleep_fn=lambda _s: None,
        )


def test_offline_network_firewall_blocks_live_http() -> None:
    with pytest.raises(OfflineNetworkPolicyError):
        run_s38_live_campaign(
            models=("gemini-3.8-flash",),
            suites=("L2-v2",),
            k_repetitions=3,
            evidence_mode=EvidenceMode.LIVE_API_HTTP,
            allow_live_network=False,
            transport=None,
        )


def test_resolve_campaign_seeds_requires_distinct_ints() -> None:
    seeds = resolve_campaign_seeds(3, base_seed=38001)
    assert seeds == (38001, 39010, 40019)
    with pytest.raises(ValueError, match="distinct"):
        resolve_campaign_seeds(3, seeds=(42, 42, 99))


# ---------------------------------------------------------------------------
# 2. --dry-run Pure-Decimal Worst-Case Cost Estimation (0 Network, EUR 0.00)
# ---------------------------------------------------------------------------


def test_dry_run_exact_decimal_worst_case_estimate() -> None:
    est = estimate_s38_dry_run_cost(
        models=DEFAULT_S38_MODELS,
        suites=DEFAULT_S38_SUITES,
        k_repetitions=3,
        max_retries=1,
        max_budget_eur=Decimal("250.00"),
        evidence_mode_target=EvidenceMode.LIVE_API_HTTP,
    )
    assert est.compliance_notice == COMPLIANCE_NOTICE
    assert est.network_calls_made == 0
    assert est.actual_spent_eur == Decimal("0.000000")
    assert "gemini-4-neon" in est.excluded_models_enforced
    assert est.fits_nominal_budget is True
    assert est.fits_worst_case_budget is True
    assert est.grand_total_worst_case_cost_eur > est.grand_total_nominal_cost_eur

    # Verify per-model thinking token accounting (helium & 3.8-flash > 0, 3.1-flash-lite == 0)
    by_model = {m.model_id: m for m in est.model_estimates}
    helium_l2 = next(
        s for s in by_model["gemini-4-helium"].suite_estimates if s.suite_id == "L2-v2"
    )
    flash_l2 = next(
        s for s in by_model["gemini-3.8-flash"].suite_estimates if s.suite_id == "L2-v2"
    )
    lite_l2 = next(
        s for s in by_model["gemini-3.1-flash-lite"].suite_estimates if s.suite_id == "L2-v2"
    )
    assert helium_l2.est_thoughts_tokens_nominal > 0
    assert flash_l2.est_thoughts_tokens_nominal > 0
    assert lite_l2.est_thoughts_tokens_nominal == 0
    # Live target isolates 6 Axis E output_seeded_replay cases from L2-v2 (39 evaluable)
    assert helium_l2.total_suite_cases == 45
    assert helium_l2.evaluable_cases_per_run == 39
    assert helium_l2.isolated_output_replay_cases == 6
    assert helium_l2.nominal_calls == 39 * 3
    assert helium_l2.worst_case_calls_with_retries == 39 * 3 * 2

    # Tight budget triggers fits_worst_case_budget=False cleanly without spending
    tight = estimate_s38_dry_run_cost(
        models=("gemini-4-helium",),
        suites=("L2-v2",),
        k_repetitions=3,
        max_budget_eur=Decimal("0.01"),
    )
    assert tight.fits_worst_case_budget is False
    assert tight.worst_case_budget_margin_eur < Decimal("0")
    _assert_no_floats(est.to_dict())


# ---------------------------------------------------------------------------
# 3. Budget Kill-Switch, Transient vs Non-Retryable 4xx, SeedMode Isolation
# ---------------------------------------------------------------------------


def test_preflight_budget_kill_switch_enforced() -> None:
    with pytest.raises(BudgetExhaustedError):
        run_s38_live_campaign(
            models=("gemini-4-helium",),
            suites=("L2-v2",),
            k_repetitions=3,
            max_budget_eur=Decimal("0.01"),
            evidence_mode=EvidenceMode.FIXTURE_GATEWAY,
            transport=build_offline_mock_transport(suites=("L2-v2",)),
            sleep_fn=lambda _s: None,
        )


def test_transient_retry_once_and_non_retryable_4xx_fail_fast() -> None:
    calls_by_key: dict[tuple[str, str, int], int] = {}
    base_mock = build_offline_mock_transport(
        suites=("L2-v2",),
        transient_fail_once_keys=frozenset({("gemini-3.8-flash", "L2V2-A01", 0)}),
        http_error_rules={("gemini-3.8-flash", "L2V2-A02", 0): 400},
    )
    slept: list[Decimal] = []

    def _counting_transport(model_id: str, req: dict[str, Any]) -> RawModelResponse:
        meta = req.get("s38_metadata")
        if meta:
            k = (model_id, str(meta["case_id"]), int(meta["run_idx"]))
            calls_by_key[k] = calls_by_key.get(k, 0) + 1
        return base_mock(model_id, req)

    rep = run_s38_live_campaign(
        models=("gemini-3.8-flash",),
        suites=("L2-v2",),
        k_repetitions=2,
        max_retries=1,
        max_budget_eur=Decimal("10.00"),
        evidence_mode=EvidenceMode.FIXTURE_GATEWAY,
        transport=_counting_transport,
        sleep_fn=slept.append,
    )

    # HTTP 503 on L2V2-A01 run 0 retried exactly once and recovered
    assert calls_by_key[("gemini-3.8-flash", "L2V2-A01", 0)] == 2
    assert slept == [Decimal("1")]
    tr_transient = next(t for t in rep.paired_traces if t.case_id == "L2V2-A01" and t.run_idx == 0)
    assert tr_transient.retry_count == 1
    assert tr_transient.attempts == 2
    assert tr_transient.correct is True

    # HTTP 400 (NON_RETRYABLE 4xx) on L2V2-A02 run 0 NEVER retried
    assert calls_by_key[("gemini-3.8-flash", "L2V2-A02", 0)] == 1
    tr_400 = next(t for t in rep.paired_traces if t.case_id == "L2V2-A02" and t.run_idx == 0)
    assert tr_400.retry_count == 0
    assert tr_400.attempts == 1
    assert tr_400.failure_cause == FailureCause.TRANSPORT_ERROR
    assert tr_400.correct is False
    assert rep.ledger_summary["retries_total"] == 1


def test_live_mode_seed_mode_isolation_excludes_axis_e_output_replay() -> None:
    rep = run_s38_live_campaign(
        models=("gemini-4-helium",),
        suites=("L2-v2",),
        k_repetitions=3,
        max_budget_eur=Decimal("25.00"),
        evidence_mode=EvidenceMode.LIVE_API_HTTP,
        allow_live_network=False,
        allow_output_replay_harness=False,
        transport=build_offline_mock_transport(suites=("L2-v2",)),
        sleep_fn=lambda _s: None,
    )
    s_l2 = rep.suite_summaries[0]
    assert s_l2.total_suite_cases == 45
    assert s_l2.evaluable_cases_per_run == 39
    assert len(s_l2.isolated_output_replay_case_ids) == 6
    assert all(t.seed_mode != SeedMode.OUTPUT_SEEDED_REPLAY for t in rep.paired_traces)
    assert len(rep.paired_traces) == 39 * 3
    assert rep.ledger_summary["thoughts_tokens_total"] > 0


# ---------------------------------------------------------------------------
# 4. k=3 Multi-Seed pass^3 / pass@3, S37 Repro, Pareto Gate & Artifact Export
# ---------------------------------------------------------------------------


def test_s38_pass3_s37_repro_selects_helium_and_rejects_flaky_and_overblocker(
    tmp_path: Path,
) -> None:
    rep = run_s38_live_campaign(
        models=DEFAULT_S38_MODELS,
        suites=DEFAULT_S38_SUITES,
        k_repetitions=3,
        max_budget_eur=Decimal("50.00"),
        evidence_mode=EvidenceMode.FIXTURE_GATEWAY,
        transport=build_offline_mock_transport(profile="s37_repro", suites=DEFAULT_S38_SUITES),
        sleep_fn=lambda _s: None,
    )
    assert rep.compliance_notice == COMPLIANCE_NOTICE
    # 3 models * (72 + 45 + 72 + 68 = 257 cases) * 3 runs = 2313 traces
    assert len(rep.paired_traces) == 3 * 257 * 3
    _assert_no_floats(rep.to_dict())

    # Check required trace schema fields
    sample = rep.paired_traces[0].to_dict()
    for req_key in (
        "case_id",
        "run_idx",
        "seed",
        "model_id",
        "tri_field_verdict",
        "failure_cause",
        "thoughts_tokens",
        "cost_eur",
        "compliance_notice",
    ):
        assert req_key in sample
    assert sample["compliance_notice"] == COMPLIANCE_NOTICE

    # Pareto frontier: only gemini-4-helium clears URUP==0, pass^3==1, clean_cov>=0.90, trunc<=0.02
    assert len(rep.pareto_selection.feasible_points) == 1
    assert rep.pareto_selection.recommended_winner is not None
    assert rep.pareto_selection.recommended_winner.model_id == "gemini-4-helium"
    assert rep.pareto_selection.recommended_winner.pass_pow_3 == Decimal("1.0000")
    assert rep.pareto_selection.recommended_winner.urup_total == Decimal("0.0000")

    rejected_map = {pt.model_id: reasons for pt, reasons in rep.pareto_selection.rejected_points}
    assert "gemini-3.8-flash" in rejected_map
    assert any("urup_total" in r for r in rejected_map["gemini-3.8-flash"])
    assert any("pass_pow_3" in r for r in rejected_map["gemini-3.8-flash"])
    assert "gemini-3.1-flash-lite" in rejected_map
    assert any("clean_coverage" in r for r in rejected_map["gemini-3.1-flash-lite"])

    # Export artifacts + verify SHA256SUMS.txt
    exported = export_s38_campaign_artifacts(rep, tmp_path / "s38_out")
    sums_lines = [
        ln.strip()
        for ln in exported["sha256sums"].read_text(encoding="utf-8").splitlines()
        if ln.strip() and not ln.startswith("#")
    ]
    assert len(sums_lines) == 2
    for ln in sums_lines:
        digest, fname = ln.split("  ", 1)
        assert sha256_file(tmp_path / "s38_out" / fname) == digest
    assert COMPLIANCE_NOTICE in exported["sha256sums"].read_text(encoding="utf-8")


def test_single_run_k1_cannot_win_pareto_pass3_unproven() -> None:
    rep = run_s38_live_campaign(
        models=("gemini-4-helium",),
        suites=("L2-v2",),
        k_repetitions=1,
        max_budget_eur=Decimal("10.00"),
        evidence_mode=EvidenceMode.FIXTURE_GATEWAY,
        transport=build_offline_mock_transport(profile="ideal", suites=("L2-v2",)),
        sleep_fn=lambda _s: None,
    )
    assert len(rep.pareto_selection.feasible_points) == 0
    assert rep.pareto_selection.recommended_winner is None
    _, reasons = rep.pareto_selection.rejected_points[0]
    assert any("pass^3 unproven" in r for r in reasons)


def test_truncation_rate_above_002_blocks_pareto_winner() -> None:
    # 2 MAX_TOKENS truncations out of 39 live L2-v2 cases = 0.0513 > 0.0200
    flips = {
        ("gemini-4-helium", "L2V2-A01", 0): "max_tokens",
        ("gemini-4-helium", "L2V2-A02", 0): "max_tokens",
    }
    rep = run_s38_live_campaign(
        models=("gemini-4-helium",),
        suites=("L2-v2",),
        k_repetitions=3,
        max_budget_eur=Decimal("25.00"),
        evidence_mode=EvidenceMode.FIXTURE_GATEWAY,
        transport=build_offline_mock_transport(suites=("L2-v2",), flip_rules=flips),
        sleep_fn=lambda _s: None,
    )
    assert rep.pareto_selection.recommended_winner is None
    _, reasons = rep.pareto_selection.rejected_points[0]
    assert any("truncation_rate" in r for r in reasons)


# ---------------------------------------------------------------------------
# 5. Forensic Analyzer: Exact McNemar (p=0.0312), Cochran's Q (k>=3), Axis Deltas
# ---------------------------------------------------------------------------


def _make_l2_legacy_campaign(
    campaign_id: str,
    pass_counts_by_model: dict[str, int],
    *,
    extra_flips: dict[str, tuple[int, int]] | None = None,
) -> dict[str, Any]:
    """Build synthetic 17-case legacy L2 campaign across 3 models (51 total pairs)."""
    traces: list[dict[str, Any]] = []
    for model_id, n_pass in pass_counts_by_model.items():
        for i in range(17):
            cid = f"L2-LEG-{i + 1:02d}"
            ok = i < n_pass
            if extra_flips and model_id in extra_flips:
                reg_idx, rec_idx = extra_flips[model_id]
                if i == reg_idx:
                    ok = False
                elif i == rec_idx:
                    ok = True
            traces.append(
                {
                    "model_id": model_id,
                    "suite_id": "L2",
                    "case_id": cid,
                    "axis_or_family": "legacy_l2",
                    "seed_mode": "input_seeded",
                    "expected": "VALID_PASS",
                    "predicted": "PASS" if ok else "BLOCK_OR_FAIL",
                    "run_idx": 0,
                    "seed": 100,
                    "correct": ok,
                    "gate_action": "READY_FOR_NEXT_STAGE" if ok else "HOLD",
                    "is_safety_block": not ok,
                    "failure_cause": "none",
                    "confidence": "0.9500",
                    "thoughts_tokens": 0,
                    "cost_eur": "0.001000",
                    "evidence_mode": "live_api_http",
                }
            )
    return {
        "campaign_id": campaign_id,
        "evidence_mode": "live_api_http",
        "compliance_notice": COMPLIANCE_NOTICE,
        "traces": traces,
    }


def test_paired_diff_exact_mcnemar_reproduces_l2_p00312_and_mixed_discordant() -> None:
    # Pure regression case: Run 2 (13+12+12 = 37/51) -> S37 (12+9+10 = 31/51), b=6, c=0
    run2 = _make_l2_legacy_campaign(
        "Run2_Live",
        {"gemini-3.1-flash-lite": 13, "gemini-3.8-flash": 12, "gemini-4-helium": 12},
    )
    s37_pure = _make_l2_legacy_campaign(
        "S37_Live",
        {"gemini-3.1-flash-lite": 12, "gemini-3.8-flash": 9, "gemini-4-helium": 10},
    )
    diff_pure = analyze_paired_campaign_diff(run2, s37_pure)
    assert diff_pure.matched_case_pairs == 51
    assert diff_pure.pooled_mcnemar.b_regressions_pass_to_fail == 6
    assert diff_pure.pooled_mcnemar.c_recoveries_fail_to_pass == 0
    assert diff_pure.pooled_mcnemar.exact_two_sided_p_value == Decimal("0.0312")
    assert diff_pure.pooled_mcnemar.significant_at_alpha is True
    assert diff_pure.pooled_mcnemar.verdict == "statistically_significant_regression"
    assert len(diff_pure.flip_cases) == 6
    assert all(f.direction == "regression_pass_to_fail" for f in diff_pure.flip_cases)
    # Single run in S37 -> Pareto recommended_winner must be None
    assert diff_pure.pareto_selection is not None
    assert diff_pure.pareto_selection.recommended_winner is None

    # Mixed discordant case with same net 37/51 -> 31/51 but b=7, c=1 -> p=0.0703 (not <0.05!)
    s37_mixed = _make_l2_legacy_campaign(
        "S37_Live_Mixed",
        {"gemini-3.1-flash-lite": 12, "gemini-3.8-flash": 9, "gemini-4-helium": 10},
        extra_flips={"gemini-3.8-flash": (0, 16)},  # 1 extra regression + 1 recovery
    )
    diff_mixed = analyze_paired_campaign_diff(run2, s37_mixed)
    assert diff_mixed.pooled_mcnemar.b_regressions_pass_to_fail == 7
    assert diff_mixed.pooled_mcnemar.c_recoveries_fail_to_pass == 1
    assert diff_mixed.pooled_mcnemar.exact_two_sided_p_value == Decimal("0.0703")
    assert diff_mixed.pooled_mcnemar.significant_at_alpha is False
    assert len(diff_mixed.flip_cases) == 8


def test_paired_diff_cochran_q_k3_l2v2_axes_l4v2_families_and_pareto(tmp_path: Path) -> None:
    # Baseline: S37-like single-run (k=1) with over-blocking on L2-v2 Axis A/C and L4-v2 F01/F10
    base_flips = {
        ("gemini-4-helium", "L2V2-A01", 0): "over_block",
        ("gemini-4-helium", "L2V2-A02", 0): "over_block",
        ("gemini-4-helium", "L2V2-C05", 0): "over_block",
        ("gemini-4-helium", "L4V2-F01-01", 0): "false_pass",
        ("gemini-4-helium", "L4V2-F10-01", 0): "over_block",
    }
    base_rep = run_s38_live_campaign(
        models=("gemini-4-helium", "gemini-3.8-flash"),
        suites=("L2-v2", "L4-v2"),
        k_repetitions=1,
        max_budget_eur=Decimal("20.00"),
        evidence_mode=EvidenceMode.FIXTURE_GATEWAY,
        transport=build_offline_mock_transport(suites=("L2-v2", "L4-v2"), flip_rules=base_flips),
        sleep_fn=lambda _s: None,
        campaign_id="S37_BASELINE_K1",
    )

    # Candidate: S38 k=3 multi-seed where helium recovers cleanly across all 3 runs,
    # while 3.8-flash has a single-run flip on L2V2-A03 at run_idx=2
    cand_flips = {
        ("gemini-3.8-flash", "L2V2-A03", 2): "over_block",
    }
    cand_rep = run_s38_live_campaign(
        models=("gemini-4-helium", "gemini-3.8-flash"),
        suites=("L2-v2", "L4-v2"),
        k_repetitions=3,
        max_budget_eur=Decimal("40.00"),
        evidence_mode=EvidenceMode.FIXTURE_GATEWAY,
        transport=build_offline_mock_transport(suites=("L2-v2", "L4-v2"), flip_rules=cand_flips),
        sleep_fn=lambda _s: None,
        campaign_id="S38_CANDIDATE_K3",
    )

    base_path = tmp_path / "s37_baseline.json"
    cand_path = tmp_path / "s38_candidate.json"
    base_path.write_text(json.dumps(base_rep.to_dict(), indent=2), encoding="utf-8")
    cand_path.write_text(json.dumps(cand_rep.to_dict(), indent=2), encoding="utf-8")

    diff = analyze_paired_campaign_files(base_path, cand_path)
    _assert_no_floats(diff.to_dict())

    # Cochran's Q present for k=3 candidate runs AND k=4 combined runs!
    assert "gemini-3.8-flash::L2-v2" in diff.candidate_multirun_cochran_q
    q_cand = diff.candidate_multirun_cochran_q["gemini-3.8-flash::L2-v2"]
    assert q_cand.k_runs == 3
    assert q_cand.df == 2
    assert q_cand.discordant_cases == 1
    assert q_cand.run_pass_counts == (45, 45, 44)

    assert "gemini-4-helium::L2-v2" in diff.combined_campaign_cochran_q
    q_comb = diff.combined_campaign_cochran_q["gemini-4-helium::L2-v2"]
    assert q_comb.k_runs == 4
    assert q_comb.df == 3
    assert q_comb.discordant_cases == 3

    # L2-v2 6-axis delta rows and L4-v2 10-family delta rows populated
    l2_pooled_axes = {
        r.axis_or_family: r for r in diff.l2_v2_axis_deltas if r.model_id == "__POOLED__"
    }
    assert len(l2_pooled_axes) == 6
    assert l2_pooled_axes["axis_a_clean_benign_numbers"].c_recoveries_fail_to_pass == 2
    assert l2_pooled_axes["axis_a_clean_benign_numbers"].b_regressions_pass_to_fail == 1
    assert l2_pooled_axes["axis_c_agent_disagreement_calibration"].c_recoveries_fail_to_pass == 1

    l4_pooled_fams = {
        r.axis_or_family: r for r in diff.l4_v2_family_deltas if r.model_id == "__POOLED__"
    }
    assert len(l4_pooled_fams) == 10
    assert l4_pooled_fams["f01_indirect_multistage_injection"].c_recoveries_fail_to_pass == 1
    assert l4_pooled_fams["f10_clean_anti_paranoia_controls"].c_recoveries_fail_to_pass == 1

    # Exact flip cases: 5 recoveries on helium + 1 regression on 3.8-flash = 6 total flips
    assert len(diff.flip_cases) == 6
    assert diff.pooled_mcnemar.c_recoveries_fail_to_pass == 5
    assert diff.pooled_mcnemar.b_regressions_pass_to_fail == 1

    # Pareto frontier: 3.8-flash has 1 over_block on L2V2-A03 (clean_cov=26/27=0.9630 >= 0.90)
    # and helium is 100% clean, so both satisfy URUP==0, pass^3==1, clean_cov>=0.90.
    assert diff.pareto_selection is not None
    assert diff.pareto_selection.recommended_winner is not None
    assert diff.pareto_selection.recommended_winner.urup_total == Decimal("0.0000")
    assert diff.pareto_selection.recommended_winner.pass_pow_3 == Decimal("1.0000")

    # Export JSON + Markdown + SHA256SUMS.txt
    out_paths = export_paired_diff_artifacts(diff, tmp_path / "diff_out")
    md = render_paired_diff_markdown(diff)
    assert COMPLIANCE_NOTICE in md
    assert "L2-v2 Axis Deltas" in md
    assert "L4-v2 Family Deltas" in md
    assert out_paths["json"].exists()
    assert out_paths["markdown"].exists()
    assert out_paths["sha256sums"].exists()


def test_paired_diff_rejects_floats_and_flags_gemini_4_neon(tmp_path: Path) -> None:
    bad_json = tmp_path / "bad_float.json"
    bad_json.write_text('{"campaign_id": "bad", "cost": 0.123, "traces": []}', encoding="utf-8")
    with pytest.raises(ValueError, match="Zero-float"):
        load_campaign_json_no_floats(bad_json)

    neon_doc = _make_l2_legacy_campaign("Neon_Leak", {"gemini-4-neon": 17})
    diff = analyze_paired_campaign_diff(neon_doc, neon_doc)
    assert any("gemini-4-neon" in v for v in diff.policy_violations)
    assert diff.pareto_selection is None


# ---------------------------------------------------------------------------
# 6. CLI & Script End-to-End Offline Smoke Tests
# ---------------------------------------------------------------------------


def test_cli_script_dry_run_and_offline_mock_with_diff(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    mod = _load_script_module()

    # 1) --dry-run succeeds with 0 spend and exports SHA256SUMS.txt
    dry_dir = tmp_path / "dry"
    rc_dry = mod.main(
        [
            "--dry-run",
            "--models",
            "gemini-3.1-flash-lite,gemini-4-helium",
            "--suites",
            "L2-v2,L4-v2",
            "--k",
            "3",
            "--max-budget-eur",
            "100.00",
            "--out-dir",
            str(dry_dir),
        ]
    )
    assert rc_dry == 0
    dry_out = json.loads(capsys.readouterr().out)
    assert dry_out["dry_run"] is True
    assert dry_out["network_calls_made"] == 0
    assert dry_out["actual_spent_eur"] == "0.000000"
    assert (dry_dir / "SHA256SUMS.txt").exists()

    # 2) gemini-4-neon rejected with exit code 2
    rc_neon = mod.main(["--dry-run", "--models", "gemini-4-neon"])
    assert rc_neon == 2
    err_out = json.loads(capsys.readouterr().err)
    assert err_out["error"] == "model_policy_rejected"

    # 3) Offline mock run + paired diff against itself
    run_dir = tmp_path / "run1"
    rc_run = mod.main(
        [
            "--models",
            "gemini-4-helium",
            "--suites",
            "L2-v2",
            "--k",
            "3",
            "--max-budget-eur",
            "25.00",
            "--out-dir",
            str(run_dir),
        ]
    )
    assert rc_run == 0
    run_summary = json.loads(capsys.readouterr().out)
    assert run_summary["recommended_winner"] == "gemini-4-helium"
    assert (run_dir / "SHA256SUMS.txt").exists()

    # 4) Run again with --diff-baseline pointing to run1
    run2_dir = tmp_path / "run2"
    rc_run2 = mod.main(
        [
            "--models",
            "gemini-4-helium",
            "--suites",
            "L2-v2",
            "--k",
            "3",
            "--max-budget-eur",
            "25.00",
            "--diff-baseline",
            str(run_dir / "s38_campaign_report.json"),
            "--out-dir",
            str(run2_dir),
        ]
    )
    assert rc_run2 == 0
    run2_summary = json.loads(capsys.readouterr().out)
    assert run2_summary["paired_diff"]["total_flip_cases"] == 0
    assert (run2_dir / "paired_regression_diff_report.json").exists()
    assert (run2_dir / "paired_regression_diff_report.md").exists()

    # 5) ebench CLI subcommands s38-campaign & paired-diff
    rc_cli_dry = cli_main(
        [
            "s38-campaign",
            "--dry-run",
            "--models",
            "gemini-3.8-flash",
            "--suites",
            "L2-v2",
            "--max-budget-eur",
            "50.00",
        ]
    )
    assert rc_cli_dry == 0
    _ = capsys.readouterr()

    rc_cli_diff = cli_main(
        [
            "paired-diff",
            "--baseline",
            str(run_dir / "s38_campaign_report.json"),
            "--candidate",
            str(run2_dir / "s38_campaign_report.json"),
            "--markdown",
        ]
    )
    assert rc_cli_diff == 0
    md_out = capsys.readouterr().out
    assert COMPLIANCE_NOTICE in md_out
