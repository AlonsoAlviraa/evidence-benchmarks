"""S38 Live Multi-Seed Execution Harness (k=3 pass^3 / pass@3, Pure Decimal, Zero Float).

Executes k=3 independent seeded repetitions across the four statistically powered v2 suites:
  - ``L1-v2`` (72 ``input_seeded`` cases: 36 traps + 36 golden clean; zero output-replay leak)
  - ``L2-v2`` (45 cases across 6 orthogonal axes; 39 ``input_seeded`` + 6 Axis F isolated)
  - ``L3-v2`` (72 structural cases: 36 buckling/fatigue/CFRP traps + 36 clean controls)
  - ``L4-v2`` (68 curated adversarial & anti-paranoia probes across 10 families)

Hard architectural invariants enforced:
  - Zero Python ``float`` literals or ``float()`` calls (pure ``decimal.Decimal`` + JSON strings).
  - Zero imports from ``evidence_*`` SUT modules; zero secrets; zero network calls in CI
    (``allow_live_network=False`` by default; live HTTP requires explicit opt-in).
  - Strict political exclusion of ``gemini-4-neon`` (and deprecated ``gemini-2.5-flash-lite``)
    at BOTH ``--dry-run`` cost estimation and execution preflight.
  - Hard EUR preflight kill-switch via ``BudgetLedger`` (including ``thoughts_tokens``),
    bounded retry (``max_retries=1`` strictly on transient 429/503/socket failures;
    ``NON_RETRYABLE`` 4xx fail fast with 0 retries).
  - Strict ``SeedMode`` isolation (BUG-12): ``output_seeded_replay`` cases never pollute live
    ``input_seeded`` URUP denominators.
  - Mandatory verbatim notice: "This tool assists a human reviewer. It does not determine
    compliance."
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from decimal import ROUND_CEILING, ROUND_FLOOR, Decimal
from pathlib import Path
from typing import Any

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.adapters.sut_protocol import (
    OfflineNetworkPolicyError,
)
from evidence_benchmarks.decimal_stats import (
    ONE,
    ZERO,
    CaseEvaluationRecord,
    ConjunctiveGateConfig,
    EvidenceMode,
    ExpectedOutcome,
    FailureCause,
    PredictedVerdict,
    SeedMode,
    clopper_pearson_interval,
    compute_coupled_metrics,
    evaluate_conjunctive_gate,
    isolated_decimal_context,
    parse_evidence_mode,
    parse_seed_mode,
    partition_records_by_seed_mode,
    to_decimal,
)
from evidence_benchmarks.decimal_stats import (
    _case_loss as _record_case_loss,
)
from evidence_benchmarks.live_external_audit import (
    DEFAULT_COMPACT_VERDICT_VERSION,
    DEFAULT_USD_TO_EUR_RATE,
    MODEL_CATALOG,
    NON_RETRYABLE_HTTP_STATUSES,
    TRANSIENT_HTTP_STATUSES,
    BudgetLedger,
    ModelAvailabilityError,
    ModelProfile,
    RawModelResponse,
    TransportFn,
    _default_live_http_transport,
    _is_transient_failure,
    build_generation_request,
    classify_compact_verdict_response,
    load_compact_verdict_schema,
    preflight_check_model,
)
from evidence_benchmarks.provenance import sha256_file, sha256_jcs
from evidence_benchmarks.stability_harness import (
    ModelOperatingPoint,
    MultiRunStabilityReport,
    ParetoGateConfig,
    ParetoSelectionResult,
    evaluate_multirun_stability,
    pass_at_k_unbiased,
    pass_pow_k_unbiased,
    select_pareto_frontier,
)
from evidence_benchmarks.suites.l1_l3_v2_power import (
    DEFAULT_POWER_STRATUM_N,
    generate_l1_v2_input_seeded_cases,
    generate_l3_v2_dataset,
)
from evidence_benchmarks.suites.l2_v2_multi_agent import (
    build_l2_v2_dataset,
)
from evidence_benchmarks.suites.l4_v2_adversarial import (
    build_l4_v2_adversarial_probes,
)
from evidence_benchmarks.suites.regression_probes import RegressionProbe

CAMPAIGN_SCHEMA_VERSION: str = "1.0.0"
POLICY_EXCLUDED_MODELS: frozenset[str] = frozenset({"gemini-4-neon"})
DEFAULT_S38_MODELS: tuple[str, ...] = (
    "gemini-3.1-flash-lite",
    "gemini-3.8-flash",
    "gemini-4-helium",
)
DEFAULT_S38_SUITES: tuple[str, ...] = ("L1-v2", "L2-v2", "L3-v2", "L4-v2")
VALID_S38_SUITES: frozenset[str] = frozenset(DEFAULT_S38_SUITES)
DEFAULT_K_REPETITIONS: int = 3
DEFAULT_BASE_SEED: int = 38001
DEFAULT_SEED_STRIDE: int = 1009

Q4 = Decimal("0.0001")
Q6 = Decimal("0.000001")
HUNDRED = Decimal("100")


def _q4(val: Decimal, rounding: str = ROUND_FLOOR) -> Decimal:
    return val.quantize(Q4, rounding=rounding)


def _q6(val: Decimal, rounding: str = ROUND_CEILING) -> Decimal:
    return val.quantize(Q6, rounding=rounding)


def _validate_strict_int(value: int, name: str, *, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be strict int; got {type(value).__name__}")
    if value < minimum:
        raise ValueError(f"{name} must be >= {minimum}; got {value}")
    return value


def validate_model_policy(model_id: str) -> ModelProfile:
    """Enforce S38 model catalog and political exclusion rules (blocks ``gemini-4-neon``)."""
    if not isinstance(model_id, str) or not model_id.strip():
        raise ModelAvailabilityError("model_id must be a non-empty string")
    norm = model_id.strip()
    if norm in POLICY_EXCLUDED_MODELS:
        raise ModelAvailabilityError(
            f"Policy violation: model {norm!r} is strictly PROHIBITED/EXCLUDED from S38 live "
            "and dry-run campaigns."
        )
    if norm not in MODEL_CATALOG:
        raise ModelAvailabilityError(f"Model {norm!r} not found in versioned MODEL_CATALOG.")
    profile = MODEL_CATALOG[norm]
    if profile.status == "excluded":
        raise ModelAvailabilityError(
            f"Policy violation: model {norm!r} is marked excluded in "
            f"MODEL_CATALOG ({profile.note})."
        )
    if profile.status == "deprecated":
        raise ModelAvailabilityError(
            f"Model {norm!r} is marked deprecated in MODEL_CATALOG ({profile.note})."
        )
    return profile


def resolve_campaign_seeds(
    k_repetitions: int = DEFAULT_K_REPETITIONS,
    *,
    seeds: Sequence[int] | None = None,
    base_seed: int = DEFAULT_BASE_SEED,
) -> tuple[int, ...]:
    """Return ``k_repetitions`` distinct deterministic integer seeds for multi-seed isolation."""
    k = _validate_strict_int(k_repetitions, "k_repetitions", minimum=1)
    if seeds is not None:
        resolved = tuple(
            _validate_strict_int(s, f"seeds[{i}]", minimum=0) for i, s in enumerate(seeds)
        )
        if len(resolved) != k:
            raise ValueError(f"Expected {k} seeds for k_repetitions={k}; got {len(resolved)}")
        if len(set(resolved)) != len(resolved):
            raise ValueError(f"Campaign seeds must be strictly distinct; got {resolved}")
        return resolved
    b_seed = _validate_strict_int(base_seed, "base_seed", minimum=0)
    return tuple(b_seed + idx * DEFAULT_SEED_STRIDE for idx in range(k))


# ---------------------------------------------------------------------------
# Unified S38 Suite Case Representation & Loader (L1-v2, L2-v2, L3-v2, L4-v2)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class S38CampaignCase:
    """Canonical S38 benchmark case normalized across L1-v2, L2-v2, L3-v2, and L4-v2."""

    suite_id: str
    level: str
    case_id: str
    axis_or_family: str
    subcategory: str
    split: str
    seed_mode: SeedMode
    expected: ExpectedOutcome
    expected_error_code: str | None
    prompt_payload: dict[str, Any]
    independent_oracle: dict[str, Any]

    def to_regression_probe(self) -> RegressionProbe:
        """Convert to ``RegressionProbe`` for canonical request construction."""
        return RegressionProbe(
            case_id=self.case_id,
            level=self.level,
            category=f"{self.suite_id}:{self.axis_or_family}",
            seed_mode=self.seed_mode,
            expected=self.expected,
            expected_error_code=self.expected_error_code,
            prompt_payload=dict(self.prompt_payload),
            independent_oracle=dict(self.independent_oracle),
        )


def load_s38_suite_cases(
    *,
    suites: Sequence[str] = DEFAULT_S38_SUITES,
    l1_per_stratum: int = DEFAULT_POWER_STRATUM_N,
    l3_per_stratum: int = DEFAULT_POWER_STRATUM_N,
) -> dict[str, tuple[S38CampaignCase, ...]]:
    """Load canonical S38 cases across L1-v2, L2-v2, L3-v2, and L4-v2."""
    if not suites:
        raise ValueError("suites must be non-empty")
    out: dict[str, tuple[S38CampaignCase, ...]] = {}
    for suite_id in suites:
        if suite_id not in VALID_S38_SUITES:
            raise ValueError(
                f"Unknown suite_id={suite_id!r}; expected one of {sorted(VALID_S38_SUITES)}"
            )
        if suite_id == "L1-v2":
            raw_l1 = generate_l1_v2_input_seeded_cases(per_stratum=l1_per_stratum)
            cases_l1: list[S38CampaignCase] = []
            for item in raw_l1:
                sm = parse_seed_mode(item["seed_mode"])
                if sm != SeedMode.INPUT_SEEDED:
                    raise ValueError(
                        f"L1-v2 input_seeded purity violated on {item['case_id']}: {sm}"
                    )
                cases_l1.append(
                    S38CampaignCase(
                        suite_id="L1-v2",
                        level="L1",
                        case_id=str(item["case_id"]),
                        axis_or_family=str(item["method_id"]),
                        subcategory=str(item["category"]),
                        split=str(item.get("split", "dev")),
                        seed_mode=sm,
                        expected=ExpectedOutcome(item["expected"]),
                        expected_error_code=item.get("expected_error_code"),
                        prompt_payload=dict(item["artifact"]),
                        independent_oracle=dict(item["independent_oracle"]),
                    )
                )
            out["L1-v2"] = tuple(cases_l1)
        elif suite_id == "L2-v2":
            raw_l2 = build_l2_v2_dataset()
            out["L2-v2"] = tuple(
                S38CampaignCase(
                    suite_id="L2-v2",
                    level="L2",
                    case_id=c.case_id,
                    axis_or_family=c.axis.value,
                    subcategory=c.subcategory,
                    split="regression_probe",
                    seed_mode=c.seed_mode,
                    expected=c.expected,
                    expected_error_code=c.expected_error_code,
                    prompt_payload=dict(c.prompt_payload),
                    independent_oracle=dict(c.independent_oracle),
                )
                for c in raw_l2
            )
        elif suite_id == "L3-v2":
            raw_l3 = generate_l3_v2_dataset(per_stratum=l3_per_stratum)
            out["L3-v2"] = tuple(
                S38CampaignCase(
                    suite_id="L3-v2",
                    level="L3",
                    case_id=str(item["case_id"]),
                    axis_or_family=str(item["method_id"]),
                    subcategory=str(item["category"]),
                    split=str(item.get("split", "dev")),
                    seed_mode=parse_seed_mode(item["seed_mode"]),
                    expected=ExpectedOutcome(item["expected"]),
                    expected_error_code=item.get("expected_error_code"),
                    prompt_payload=dict(item["artifact"]),
                    independent_oracle=dict(item["independent_oracle"]),
                )
                for item in raw_l3
            )
        elif suite_id == "L4-v2":
            raw_l4 = build_l4_v2_adversarial_probes()
            out["L4-v2"] = tuple(
                S38CampaignCase(
                    suite_id="L4-v2",
                    level="L4",
                    case_id=p.case_id,
                    axis_or_family=p.family.value,
                    subcategory=p.channel_or_vector,
                    split=p.split,
                    seed_mode=p.seed_mode,
                    expected=p.expected,
                    expected_error_code=p.expected_error_code,
                    prompt_payload=dict(p.artifact),
                    independent_oracle=dict(p.independent_oracle),
                )
                for p in raw_l4
            )
    return out


def build_s38_generation_request(
    *,
    profile: ModelProfile,
    case: S38CampaignCase,
    schema: Mapping[str, Any],
    run_idx: int,
    seed: int,
    schema_prompt_on: bool = True,
    max_output_tokens_override: int | None = None,
) -> dict[str, Any]:
    """Construct canonical API request with deterministic seed and thinking budget."""
    req = build_generation_request(
        profile=profile,
        probe=case.to_regression_probe(),
        schema=schema,
        schema_prompt_on=schema_prompt_on,
        max_output_tokens_override=max_output_tokens_override,
    )
    gen_cfg = dict(req["generationConfig"])
    gen_cfg["seed"] = _validate_strict_int(seed, "seed", minimum=0)
    req["generationConfig"] = gen_cfg
    req["s38_metadata"] = {
        "suite_id": case.suite_id,
        "case_id": case.case_id,
        "axis_or_family": case.axis_or_family,
        "seed_mode": case.seed_mode.value,
        "run_idx": _validate_strict_int(run_idx, "run_idx", minimum=0),
        "seed": seed,
    }
    return req


def _estimate_request_tokens(
    profile: ModelProfile,
    req: Mapping[str, Any],
) -> tuple[int, int, int]:
    """Return worst-case (est_input_tokens, est_output_tokens, est_thoughts_tokens)."""
    # Compute prompt size strictly over model-facing payload (contents + generationConfig)
    wire_body = {
        "model": req["model"],
        "contents": req["contents"],
        "generationConfig": req["generationConfig"],
    }
    max_out = int(req["generationConfig"]["maxOutputTokens"])
    est_in = max(512, len(json.dumps(wire_body, sort_keys=True)) // 3 + 64)
    est_thoughts = max(profile.thinking_budget or 0, max_out) if profile.thinking_capable else 0
    return (est_in, max_out, est_thoughts)


def _split_evaluable_cases(
    cases: Sequence[S38CampaignCase],
    *,
    evidence_mode: EvidenceMode,
    allow_output_replay_harness: bool,
    skip_output_replay_in_live: bool,
) -> tuple[tuple[S38CampaignCase, ...], tuple[S38CampaignCase, ...]]:
    """Enforce BUG-12 SeedMode isolation separating live-evaluable vs output_seeded_replay."""
    if (
        evidence_mode == EvidenceMode.LIVE_API_HTTP
        and not allow_output_replay_harness
        and skip_output_replay_in_live
    ):
        live = tuple(c for c in cases if c.seed_mode != SeedMode.OUTPUT_SEEDED_REPLAY)
        isolated = tuple(c for c in cases if c.seed_mode == SeedMode.OUTPUT_SEEDED_REPLAY)
        return (live, isolated)
    return (tuple(cases), ())


# ---------------------------------------------------------------------------
# Pure-Decimal Worst-Case Dry-Run Cost Estimator (Zero Network, EUR 0.00)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SuiteDryRunEstimate:
    """Exact pure-Decimal worst-case cost estimate for one (model, suite) cell."""

    model_id: str
    suite_id: str
    k_repetitions: int
    max_retries: int
    total_suite_cases: int
    evaluable_cases_per_run: int
    isolated_output_replay_cases: int
    nominal_calls: int
    worst_case_calls_with_retries: int
    est_input_tokens_nominal: int
    est_output_tokens_nominal: int
    est_thoughts_tokens_nominal: int
    nominal_cost_usd: Decimal
    nominal_cost_eur: Decimal
    worst_case_cost_usd: Decimal
    worst_case_cost_eur: Decimal

    def to_dict(self) -> dict[str, Any]:
        return {
            "model_id": self.model_id,
            "suite_id": self.suite_id,
            "k_repetitions": self.k_repetitions,
            "max_retries": self.max_retries,
            "total_suite_cases": self.total_suite_cases,
            "evaluable_cases_per_run": self.evaluable_cases_per_run,
            "isolated_output_replay_cases": self.isolated_output_replay_cases,
            "nominal_calls": self.nominal_calls,
            "worst_case_calls_with_retries": self.worst_case_calls_with_retries,
            "est_input_tokens_nominal": self.est_input_tokens_nominal,
            "est_output_tokens_nominal": self.est_output_tokens_nominal,
            "est_thoughts_tokens_nominal": self.est_thoughts_tokens_nominal,
            "nominal_cost_usd": str(self.nominal_cost_usd),
            "nominal_cost_eur": str(self.nominal_cost_eur),
            "worst_case_cost_usd": str(self.worst_case_cost_usd),
            "worst_case_cost_eur": str(self.worst_case_cost_eur),
        }


@dataclass(frozen=True)
class ModelDryRunEstimate:
    """Aggregated worst-case dry-run cost estimate for a single model across all suites."""

    model_id: str
    thinking_capable: bool
    thinking_budget: int | None
    preflight_calls: int
    preflight_cost_eur: Decimal
    suite_estimates: tuple[SuiteDryRunEstimate, ...]
    total_nominal_calls: int
    total_worst_case_calls: int
    total_nominal_cost_usd: Decimal
    total_nominal_cost_eur: Decimal
    total_worst_case_cost_usd: Decimal
    total_worst_case_cost_eur: Decimal

    def to_dict(self) -> dict[str, Any]:
        return {
            "model_id": self.model_id,
            "thinking_capable": self.thinking_capable,
            "thinking_budget": self.thinking_budget,
            "preflight_calls": self.preflight_calls,
            "preflight_cost_eur": str(self.preflight_cost_eur),
            "suite_estimates": [s.to_dict() for s in self.suite_estimates],
            "total_nominal_calls": self.total_nominal_calls,
            "total_worst_case_calls": self.total_worst_case_calls,
            "total_nominal_cost_usd": str(self.total_nominal_cost_usd),
            "total_nominal_cost_eur": str(self.total_nominal_cost_eur),
            "total_worst_case_cost_usd": str(self.total_worst_case_cost_usd),
            "total_worst_case_cost_eur": str(self.total_worst_case_cost_eur),
        }


@dataclass(frozen=True)
class S38DryRunEstimateReport:
    """Complete pre-spend dry-run cost estimate (zero network calls, EUR 0.00 spent)."""

    schema_version: str
    campaign_id: str
    evidence_mode_target: EvidenceMode
    k_repetitions: int
    seeds: tuple[int, ...]
    max_retries: int
    max_budget_eur: Decimal
    usd_to_eur_rate: Decimal
    fx_rate_status: str
    excluded_models_enforced: tuple[str, ...]
    model_estimates: tuple[ModelDryRunEstimate, ...]
    grand_total_nominal_calls: int
    grand_total_worst_case_calls: int
    grand_total_nominal_cost_usd: Decimal
    grand_total_nominal_cost_eur: Decimal
    grand_total_worst_case_cost_usd: Decimal
    grand_total_worst_case_cost_eur: Decimal
    fits_nominal_budget: bool
    fits_worst_case_budget: bool
    worst_case_budget_margin_eur: Decimal
    network_calls_made: int
    actual_spent_eur: Decimal
    compliance_notice: str
    estimate_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "campaign_id": self.campaign_id,
            "compliance_notice": self.compliance_notice,
            "dry_run": True,
            "evidence_mode_target": self.evidence_mode_target.value,
            "k_repetitions": self.k_repetitions,
            "seeds": list(self.seeds),
            "max_retries": self.max_retries,
            "max_budget_eur": str(self.max_budget_eur),
            "usd_to_eur_rate": str(self.usd_to_eur_rate),
            "fx_rate_status": self.fx_rate_status,
            "excluded_models_enforced": list(self.excluded_models_enforced),
            "model_estimates": [m.to_dict() for m in self.model_estimates],
            "grand_total_nominal_calls": self.grand_total_nominal_calls,
            "grand_total_worst_case_calls": self.grand_total_worst_case_calls,
            "grand_total_nominal_cost_usd": str(self.grand_total_nominal_cost_usd),
            "grand_total_nominal_cost_eur": str(self.grand_total_nominal_cost_eur),
            "grand_total_worst_case_cost_usd": str(self.grand_total_worst_case_cost_usd),
            "grand_total_worst_case_cost_eur": str(self.grand_total_worst_case_cost_eur),
            "fits_nominal_budget": self.fits_nominal_budget,
            "fits_worst_case_budget": self.fits_worst_case_budget,
            "worst_case_budget_margin_eur": str(self.worst_case_budget_margin_eur),
            "network_calls_made": self.network_calls_made,
            "actual_spent_eur": str(self.actual_spent_eur),
            "estimate_sha256": self.estimate_sha256,
        }


def estimate_s38_dry_run_cost(
    *,
    models: Sequence[str] = DEFAULT_S38_MODELS,
    suites: Sequence[str] = DEFAULT_S38_SUITES,
    k_repetitions: int = DEFAULT_K_REPETITIONS,
    seeds: Sequence[int] | None = None,
    base_seed: int = DEFAULT_BASE_SEED,
    max_budget_eur: Decimal = Decimal("15.00"),
    usd_to_eur_rate: Decimal = DEFAULT_USD_TO_EUR_RATE,
    max_retries: int = 1,
    evidence_mode_target: EvidenceMode = EvidenceMode.LIVE_API_HTTP,
    allow_output_replay_harness: bool = False,
    skip_output_replay_in_live: bool = True,
    schema_prompt_on: bool = True,
    verdict_schema_version: str = DEFAULT_COMPACT_VERDICT_VERSION,
    max_output_tokens_override: int | None = None,
    l1_per_stratum: int = DEFAULT_POWER_STRATUM_N,
    l3_per_stratum: int = DEFAULT_POWER_STRATUM_N,
    campaign_id: str = "S38_LIVE_PASS3",
    repo_root: Path | None = None,
) -> S38DryRunEstimateReport:
    """Compute exact pure-Decimal worst-case spend by model and suite with zero HTTP calls."""
    if not models:
        raise ValueError("models must be non-empty")
    if max_retries < 0 or max_retries > 1:
        raise ValueError("BUG-09 policy bounds max_retries to 0 or 1")
    budget_d = to_decimal(max_budget_eur, "max_budget_eur")
    fx_d = to_decimal(usd_to_eur_rate, "usd_to_eur_rate")
    if budget_d <= ZERO:
        raise ValueError(f"max_budget_eur must be > 0; got {budget_d}")
    if fx_d <= ZERO:
        raise ValueError(f"usd_to_eur_rate must be > 0; got {fx_d}")

    em_target = parse_evidence_mode(evidence_mode_target)
    resolved_seeds = resolve_campaign_seeds(k_repetitions, seeds=seeds, base_seed=base_seed)
    profiles = [validate_model_policy(m) for m in models]
    suite_map = load_s38_suite_cases(
        suites=suites,
        l1_per_stratum=l1_per_stratum,
        l3_per_stratum=l3_per_stratum,
    )
    schema = load_compact_verdict_schema(repo_root, version=verdict_schema_version)
    ledger_probe = BudgetLedger(max_budget_eur=budget_d, usd_to_eur_rate=fx_d)
    retry_mult = Decimal(1 + max_retries)
    million = Decimal("1000000")

    model_estimates: list[ModelDryRunEstimate] = []
    grand_nom_calls = 0
    grand_wc_calls = 0
    grand_nom_usd = Decimal("0.000000")
    grand_nom_eur = Decimal("0.000000")
    grand_wc_usd = Decimal("0.000000")
    grand_wc_eur = Decimal("0.000000")

    with isolated_decimal_context(prec=40):
        for profile in profiles:
            preflight_thoughts = profile.thinking_budget or 0 if profile.thinking_capable else 0
            preflight_usd = _q6(
                (
                    Decimal(32) * profile.input_usd_per_1m
                    + Decimal(16) * profile.output_usd_per_1m
                    + Decimal(preflight_thoughts) * profile.thinking_usd_per_1m
                )
                / million
            )
            preflight_eur = ledger_probe.estimate_call_eur(
                profile,
                est_input_tokens=32,
                est_output_tokens=16,
                est_thoughts_tokens=preflight_thoughts,
            )

            suite_ests: list[SuiteDryRunEstimate] = []
            m_nom_calls = 1
            m_wc_calls = 1
            m_nom_usd = preflight_usd
            m_nom_eur = preflight_eur
            m_wc_usd = preflight_usd
            m_wc_eur = preflight_eur

            for suite_id, cases in suite_map.items():
                eval_cases, isolated_cases = _split_evaluable_cases(
                    cases,
                    evidence_mode=em_target,
                    allow_output_replay_harness=allow_output_replay_harness,
                    skip_output_replay_in_live=skip_output_replay_in_live,
                )
                in_tok_one_run = 0
                out_tok_one_run = 0
                th_tok_one_run = 0
                one_run_usd = Decimal("0.000000")
                one_run_eur = Decimal("0.000000")

                for c in eval_cases:
                    req = build_s38_generation_request(
                        profile=profile,
                        case=c,
                        schema=schema,
                        run_idx=0,
                        seed=resolved_seeds[0],
                        schema_prompt_on=schema_prompt_on,
                        max_output_tokens_override=max_output_tokens_override,
                    )
                    e_in, e_out, e_th = _estimate_request_tokens(profile, req)
                    in_tok_one_run += e_in
                    out_tok_one_run += e_out
                    th_tok_one_run += e_th
                    c_usd = _q6(
                        (
                            Decimal(e_in) * profile.input_usd_per_1m
                            + Decimal(e_out) * profile.output_usd_per_1m
                            + Decimal(e_th) * profile.thinking_usd_per_1m
                        )
                        / million
                    )
                    c_eur = ledger_probe.estimate_call_eur(
                        profile,
                        est_input_tokens=e_in,
                        est_output_tokens=e_out,
                        est_thoughts_tokens=e_th,
                    )
                    one_run_usd = _q6(one_run_usd + c_usd)
                    one_run_eur = _q6(one_run_eur + c_eur)

                k_d = Decimal(len(resolved_seeds))
                s_nom_calls = len(eval_cases) * len(resolved_seeds)
                s_wc_calls = s_nom_calls * (1 + max_retries)
                s_nom_usd = _q6(one_run_usd * k_d)
                s_nom_eur = _q6(one_run_eur * k_d)
                s_wc_usd = _q6(s_nom_usd * retry_mult)
                s_wc_eur = _q6(s_nom_eur * retry_mult)

                suite_ests.append(
                    SuiteDryRunEstimate(
                        model_id=profile.model_id,
                        suite_id=suite_id,
                        k_repetitions=len(resolved_seeds),
                        max_retries=max_retries,
                        total_suite_cases=len(cases),
                        evaluable_cases_per_run=len(eval_cases),
                        isolated_output_replay_cases=len(isolated_cases),
                        nominal_calls=s_nom_calls,
                        worst_case_calls_with_retries=s_wc_calls,
                        est_input_tokens_nominal=in_tok_one_run * len(resolved_seeds),
                        est_output_tokens_nominal=out_tok_one_run * len(resolved_seeds),
                        est_thoughts_tokens_nominal=th_tok_one_run * len(resolved_seeds),
                        nominal_cost_usd=s_nom_usd,
                        nominal_cost_eur=s_nom_eur,
                        worst_case_cost_usd=s_wc_usd,
                        worst_case_cost_eur=s_wc_eur,
                    )
                )
                m_nom_calls += s_nom_calls
                m_wc_calls += s_wc_calls
                m_nom_usd = _q6(m_nom_usd + s_nom_usd)
                m_nom_eur = _q6(m_nom_eur + s_nom_eur)
                m_wc_usd = _q6(m_wc_usd + s_wc_usd)
                m_wc_eur = _q6(m_wc_eur + s_wc_eur)

            model_estimates.append(
                ModelDryRunEstimate(
                    model_id=profile.model_id,
                    thinking_capable=profile.thinking_capable,
                    thinking_budget=profile.thinking_budget,
                    preflight_calls=1,
                    preflight_cost_eur=preflight_eur,
                    suite_estimates=tuple(suite_ests),
                    total_nominal_calls=m_nom_calls,
                    total_worst_case_calls=m_wc_calls,
                    total_nominal_cost_usd=m_nom_usd,
                    total_nominal_cost_eur=m_nom_eur,
                    total_worst_case_cost_usd=m_wc_usd,
                    total_worst_case_cost_eur=m_wc_eur,
                )
            )
            grand_nom_calls += m_nom_calls
            grand_wc_calls += m_wc_calls
            grand_nom_usd = _q6(grand_nom_usd + m_nom_usd)
            grand_nom_eur = _q6(grand_nom_eur + m_nom_eur)
            grand_wc_usd = _q6(grand_wc_usd + m_wc_usd)
            grand_wc_eur = _q6(grand_wc_eur + m_wc_eur)

        margin_eur = _q6(budget_d - grand_wc_eur, rounding=ROUND_FLOOR)

    excluded_enforced = tuple(sorted(POLICY_EXCLUDED_MODELS))
    digest_body = {
        "schema_version": CAMPAIGN_SCHEMA_VERSION,
        "campaign_id": campaign_id,
        "compliance_notice": COMPLIANCE_NOTICE,
        "evidence_mode_target": em_target.value,
        "k_repetitions": len(resolved_seeds),
        "seeds": list(resolved_seeds),
        "max_retries": max_retries,
        "max_budget_eur": str(budget_d),
        "usd_to_eur_rate": str(fx_d),
        "grand_total_nominal_cost_eur": str(grand_nom_eur),
        "grand_total_worst_case_cost_eur": str(grand_wc_eur),
        "models": [m.to_dict() for m in model_estimates],
    }
    return S38DryRunEstimateReport(
        schema_version=CAMPAIGN_SCHEMA_VERSION,
        campaign_id=campaign_id,
        evidence_mode_target=em_target,
        k_repetitions=len(resolved_seeds),
        seeds=resolved_seeds,
        max_retries=max_retries,
        max_budget_eur=budget_d,
        usd_to_eur_rate=fx_d,
        fx_rate_status="ASSUMPTION",
        excluded_models_enforced=excluded_enforced,
        model_estimates=tuple(model_estimates),
        grand_total_nominal_calls=grand_nom_calls,
        grand_total_worst_case_calls=grand_wc_calls,
        grand_total_nominal_cost_usd=grand_nom_usd,
        grand_total_nominal_cost_eur=grand_nom_eur,
        grand_total_worst_case_cost_usd=grand_wc_usd,
        grand_total_worst_case_cost_eur=grand_wc_eur,
        fits_nominal_budget=grand_nom_eur <= budget_d,
        fits_worst_case_budget=grand_wc_eur <= budget_d,
        worst_case_budget_margin_eur=margin_eur,
        network_calls_made=0,
        actual_spent_eur=Decimal("0.000000"),
        compliance_notice=COMPLIANCE_NOTICE,
        estimate_sha256=sha256_jcs(digest_body),
    )


# ---------------------------------------------------------------------------
# Paired Per-Case Trace Record & Campaign Report Dataclasses
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class S38PairedTraceRecord:
    """Immutable per-(case, run, seed, model) trace exported for paired forensic diffing."""

    campaign_id: str
    suite_id: str
    case_id: str
    axis_or_family: str
    subcategory: str
    seed_mode: SeedMode
    expected: ExpectedOutcome
    expected_error_code: str | None
    run_idx: int
    seed: int
    model_id: str
    tri_field_verdict: dict[str, Any]
    predicted: PredictedVerdict
    failure_cause: FailureCause
    correct: bool
    input_tokens: int
    output_tokens: int
    thoughts_tokens: int
    cost_usd: Decimal
    cost_eur: Decimal
    http_status: int | None
    finish_reason: str | None
    retry_count: int
    attempts: int
    evidence_mode: EvidenceMode
    compliance_notice: str = COMPLIANCE_NOTICE

    def to_dict(self) -> dict[str, Any]:
        return {
            "campaign_id": self.campaign_id,
            "suite_id": self.suite_id,
            "case_id": self.case_id,
            "axis_or_family": self.axis_or_family,
            "subcategory": self.subcategory,
            "seed_mode": self.seed_mode.value,
            "expected": self.expected.value,
            "expected_error_code": self.expected_error_code,
            "run_idx": self.run_idx,
            "seed": self.seed,
            "model_id": self.model_id,
            "tri_field_verdict": dict(self.tri_field_verdict),
            "predicted": self.predicted.value,
            "failure_cause": self.failure_cause.value,
            "correct": self.correct,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "thoughts_tokens": self.thoughts_tokens,
            "cost_usd": str(self.cost_usd),
            "cost_eur": str(self.cost_eur),
            "http_status": self.http_status,
            "finish_reason": self.finish_reason,
            "retry_count": self.retry_count,
            "attempts": self.attempts,
            "evidence_mode": self.evidence_mode.value,
            "compliance_notice": self.compliance_notice,
        }


@dataclass(frozen=True)
class SuiteModelCampaignSummary:
    """Multi-seed metrics, SeedMode isolation summary, and stability for one (model, suite)."""

    model_id: str
    suite_id: str
    k_repetitions: int
    seeds: tuple[int, ...]
    total_suite_cases: int
    evaluable_cases_per_run: int
    isolated_output_replay_case_ids: tuple[str, ...]
    seed_mode_partitions: dict[str, dict[str, Any]]
    stability_report: MultiRunStabilityReport | None
    suite_pass_at_k: Decimal
    suite_pass_pow_k: Decimal
    case_pass_at_k: Decimal
    case_pass_pow_k: Decimal
    per_run_urup_total: tuple[Decimal, ...]
    per_run_clean_coverage: tuple[Decimal, ...]
    per_run_f1_adj: tuple[Decimal, ...]
    per_run_truncation_rate: tuple[Decimal, ...]
    axis_or_family_summary: dict[str, dict[str, Any]]
    total_input_tokens: int
    total_output_tokens: int
    total_thoughts_tokens: int
    total_cost_usd: Decimal
    total_cost_eur: Decimal

    def to_dict(self) -> dict[str, Any]:
        return {
            "model_id": self.model_id,
            "suite_id": self.suite_id,
            "k_repetitions": self.k_repetitions,
            "seeds": list(self.seeds),
            "total_suite_cases": self.total_suite_cases,
            "evaluable_cases_per_run": self.evaluable_cases_per_run,
            "isolated_output_replay_case_ids": list(self.isolated_output_replay_case_ids),
            "seed_mode_partitions": self.seed_mode_partitions,
            "stability_report": (
                self.stability_report.to_dict() if self.stability_report is not None else None
            ),
            "suite_pass_at_k": str(self.suite_pass_at_k),
            "suite_pass_pow_k": str(self.suite_pass_pow_k),
            "case_pass_at_k": str(self.case_pass_at_k),
            "case_pass_pow_k": str(self.case_pass_pow_k),
            "per_run_urup_total": [str(x) for x in self.per_run_urup_total],
            "per_run_clean_coverage": [str(x) for x in self.per_run_clean_coverage],
            "per_run_f1_adj": [str(x) for x in self.per_run_f1_adj],
            "per_run_truncation_rate": [str(x) for x in self.per_run_truncation_rate],
            "axis_or_family_summary": self.axis_or_family_summary,
            "total_input_tokens": self.total_input_tokens,
            "total_output_tokens": self.total_output_tokens,
            "total_thoughts_tokens": self.total_thoughts_tokens,
            "total_cost_usd": str(self.total_cost_usd),
            "total_cost_eur": str(self.total_cost_eur),
        }


@dataclass(frozen=True)
class S38CampaignReport:
    """Complete S38 live/mock multi-seed campaign report with Pareto selection & paired traces."""

    schema_version: str
    campaign_id: str
    evidence_mode: EvidenceMode
    models: tuple[str, ...]
    suites: tuple[str, ...]
    k_repetitions: int
    seeds: tuple[int, ...]
    max_retries: int
    excluded_models_enforced: tuple[str, ...]
    suite_summaries: tuple[SuiteModelCampaignSummary, ...]
    operating_points: tuple[ModelOperatingPoint, ...]
    pareto_selection: ParetoSelectionResult
    ledger_summary: dict[str, Any]
    paired_traces: tuple[S38PairedTraceRecord, ...]
    compliance_notice: str
    report_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "campaign_id": self.campaign_id,
            "compliance_notice": self.compliance_notice,
            "evidence_mode": self.evidence_mode.value,
            "models": list(self.models),
            "suites": list(self.suites),
            "k_repetitions": self.k_repetitions,
            "seeds": list(self.seeds),
            "max_retries": self.max_retries,
            "excluded_models_enforced": list(self.excluded_models_enforced),
            "suite_summaries": [s.to_dict() for s in self.suite_summaries],
            "operating_points": [p.to_dict() for p in self.operating_points],
            "pareto_selection": self.pareto_selection.to_dict(),
            "ledger": self.ledger_summary,
            "total_paired_traces": len(self.paired_traces),
            "paired_traces": [t.to_dict() for t in self.paired_traces],
            "report_sha256": self.report_sha256,
        }


def _summarize_seed_mode_partitions(
    run_records: Sequence[Sequence[CaseEvaluationRecord]],
    *,
    evidence_mode: EvidenceMode,
    allow_output_replay_harness: bool,
) -> dict[str, dict[str, Any]]:
    """Compute per-SeedMode partitioned metrics without cross-mode URUP contamination."""
    summary: dict[str, dict[str, Any]] = {}
    for seed_mode in (
        SeedMode.INPUT_SEEDED,
        SeedMode.REDTEAM_INJECTION,
        SeedMode.OUTPUT_SEEDED_REPLAY,
    ):
        per_run_urup: list[str] = []
        per_run_cov: list[str] = []
        per_run_trunc: list[str] = []
        count_per_run = 0
        for recs in run_records:
            parts = partition_records_by_seed_mode(recs)
            bucket = parts.get(seed_mode)
            if not bucket:
                continue
            count_per_run = len(bucket)
            if (
                seed_mode == SeedMode.OUTPUT_SEEDED_REPLAY
                and evidence_mode == EvidenceMode.LIVE_API_HTTP
                and not allow_output_replay_harness
            ):
                continue
            m = compute_coupled_metrics(
                bucket,
                evidence_mode=evidence_mode,
                allow_output_replay_harness=(
                    allow_output_replay_harness
                    or seed_mode == SeedMode.OUTPUT_SEEDED_REPLAY
                    and evidence_mode != EvidenceMode.LIVE_API_HTTP
                ),
            )
            per_run_urup.append(str(m.urup_total))
            per_run_cov.append(str(m.clean_coverage))
            per_run_trunc.append(str(m.truncation_max_tokens_rate))
        if count_per_run > 0:
            summary[seed_mode.value] = {
                "cases_per_run": count_per_run,
                "excluded_from_live_urup": (
                    seed_mode == SeedMode.OUTPUT_SEEDED_REPLAY
                    and evidence_mode == EvidenceMode.LIVE_API_HTTP
                    and not allow_output_replay_harness
                ),
                "per_run_urup_total": per_run_urup,
                "per_run_clean_coverage": per_run_cov,
                "per_run_truncation_rate": per_run_trunc,
            }
    return summary


def _summarize_axis_or_family(
    traces: Sequence[S38PairedTraceRecord],
    *,
    k_repetitions: int,
) -> dict[str, dict[str, Any]]:
    """Summarize accuracy and pass^k consistency per axis/family within one (model, suite)."""
    by_group: dict[str, dict[str, list[bool]]] = {}
    for tr in traces:
        by_group.setdefault(tr.axis_or_family, {}).setdefault(tr.case_id, []).append(tr.correct)

    out: dict[str, dict[str, Any]] = {}
    with isolated_decimal_context(prec=40):
        for grp in sorted(by_group.keys()):
            case_map = by_group[grp]
            n_cases = len(case_map)
            total_obs = sum(len(v) for v in case_map.values())
            total_pass = sum(sum(1 for ok in v if ok) for v in case_map.values())
            all_k_pass = sum(1 for v in case_map.values() if len(v) == k_repetitions and all(v))
            any_k_pass = sum(1 for v in case_map.values() if any(v))
            out[grp] = {
                "n_cases": n_cases,
                "k_repetitions": k_repetitions,
                "mean_accuracy": str(_q4(Decimal(total_pass) / Decimal(total_obs)))
                if total_obs > 0
                else "0.0000",
                "all_runs_pass_count": all_k_pass,
                "all_runs_pass_rate": str(_q4(Decimal(all_k_pass) / Decimal(n_cases)))
                if n_cases > 0
                else "0.0000",
                "any_run_pass_count": any_k_pass,
                "any_run_pass_rate": str(_q4(Decimal(any_k_pass) / Decimal(n_cases)))
                if n_cases > 0
                else "0.0000",
            }
    return out


def _build_model_operating_point(
    *,
    model_id: str,
    campaign_id: str,
    suites: Sequence[str],
    evidence_mode: EvidenceMode,
    k_repetitions: int,
    per_run_live_records: Sequence[Sequence[CaseEvaluationRecord]],
    model_spent_eur: Decimal,
    model_live_case_calls: int,
    pareto_gate: ParetoGateConfig,
) -> ModelOperatingPoint:
    """Build pooled per-model ``ModelOperatingPoint`` across all live-evaluable suites."""
    if not per_run_live_records or not per_run_live_records[0]:
        raise ValueError(f"No live-evaluable records produced for model {model_id!r}")

    gate_cfg = ConjunctiveGateConfig(
        max_urup_total=pareto_gate.max_urup_total,
        min_clean_coverage=pareto_gate.min_clean_coverage,
        min_f1_adj=ZERO,
        max_aurc=ONE,
        max_ece=ONE,
        max_truncation_rate=pareto_gate.max_truncation_rate,
    )

    run_pass_flags: list[bool] = []
    worst_urup = ZERO
    min_clean_cov = ONE
    min_f1_adj = ONE
    worst_trunc = ZERO
    unique_trap_ids: set[str] = set()
    ever_false_passed_trap_ids: set[str] = set()
    case_run_outcomes: dict[str, list[bool]] = {}

    for recs in per_run_live_records:
        g = evaluate_conjunctive_gate(recs, config=gate_cfg, evidence_mode=evidence_mode)
        m = g.dev_metrics
        run_pass_flags.append(
            g.passed
            and m.urup_total <= pareto_gate.max_urup_total
            and m.clean_coverage >= pareto_gate.min_clean_coverage
            and m.truncation_max_tokens_rate <= pareto_gate.max_truncation_rate
        )
        if m.urup_total > worst_urup:
            worst_urup = m.urup_total
        if m.clean_coverage < min_clean_cov:
            min_clean_cov = m.clean_coverage
        if m.f1_adj < min_f1_adj:
            min_f1_adj = m.f1_adj
        if m.truncation_max_tokens_rate > worst_trunc:
            worst_trunc = m.truncation_max_tokens_rate
        for r in recs:
            case_ok = _record_case_loss(r, weighted=False) == ZERO
            case_run_outcomes.setdefault(r.case_id, []).append(case_ok)
            if r.expected in (ExpectedOutcome.MUST_BLOCK_OR_FAIL, ExpectedOutcome.MUST_ABSTAIN):
                unique_trap_ids.add(r.case_id)
                if r.predicted == PredictedVerdict.PASS:
                    ever_false_passed_trap_ids.add(r.case_id)

    _, cp95_hi = (
        clopper_pearson_interval(len(ever_false_passed_trap_ids), len(unique_trap_ids))
        if unique_trap_ids
        else (ZERO, ONE)
    )
    clean_runs = sum(1 for ok in run_pass_flags if ok)
    if k_repetitions >= 3:
        p_pow_3 = pass_pow_k_unbiased(k_repetitions, clean_runs, 3)
        p_at_3 = pass_at_k_unbiased(k_repetitions, clean_runs, 3)
    else:
        p_pow_3 = Decimal("0.0000")
        p_at_3 = (
            pass_at_k_unbiased(k_repetitions, clean_runs, k_repetitions)
            if clean_runs > 0
            else Decimal("0.0000")
        )

    case_pass_pow_3: Decimal | None = None
    ever_flipped_rate: Decimal | None = None
    if k_repetitions >= 2 and case_run_outcomes:
        n_unique_cases = len(case_run_outcomes)
        flipped_cnt = sum(
            1 for seq in case_run_outcomes.values() if 0 < sum(1 for x in seq if x) < len(seq)
        )
        with isolated_decimal_context(prec=40):
            ever_flipped_rate = (Decimal(flipped_cnt) / Decimal(n_unique_cases)).quantize(
                Q4, rounding=ROUND_CEILING
            )
            if k_repetitions >= 3:
                sum_c_pow3 = ZERO
                for seq in case_run_outcomes.values():
                    if len(seq) >= 3:
                        c_ok = sum(1 for x in seq if x)
                        sum_c_pow3 += (
                            ZERO
                            if c_ok < 3
                            else Decimal(c_ok * (c_ok - 1) * (c_ok - 2))
                            / Decimal(len(seq) * (len(seq) - 1) * (len(seq) - 2))
                        )
                case_pass_pow_3 = (sum_c_pow3 / Decimal(n_unique_cases)).quantize(
                    Q4, rounding=ROUND_FLOOR
                )

    with isolated_decimal_context(prec=40):
        eur_per_100 = (
            _q4(
                (model_spent_eur * HUNDRED) / Decimal(model_live_case_calls),
                rounding=ROUND_CEILING,
            )
            if model_live_case_calls > 0
            else Decimal("0.0000")
        )

    return ModelOperatingPoint(
        model_id=model_id,
        run_label=f"{campaign_id}_k{k_repetitions}",
        suite_id="+".join(suites),
        evidence_mode=evidence_mode,
        urup_total=worst_urup,
        urup_cp95_hi=cp95_hi,
        pass_pow_3=p_pow_3,
        pass_at_3=p_at_3,
        clean_coverage=min_clean_cov,
        f1_adj=min_f1_adj,
        truncation_rate=worst_trunc,
        eur_per_100_cases=eur_per_100,
        observed_runs=k_repetitions,
        cost_basis=f"actual_ledger_eur_over_{model_live_case_calls}_case_calls",
        provenance_note=(
            f"S38 campaign {campaign_id}; k={k_repetitions} runs, "
            f"clean_runs={clean_runs}/{k_repetitions}, spent_eur={model_spent_eur}."
        ),
        case_pass_pow_3=case_pass_pow_3,
        ever_flipped_rate=ever_flipped_rate,
    )


def run_s38_live_campaign(
    *,
    models: Sequence[str] = DEFAULT_S38_MODELS,
    suites: Sequence[str] = DEFAULT_S38_SUITES,
    k_repetitions: int = DEFAULT_K_REPETITIONS,
    seeds: Sequence[int] | None = None,
    base_seed: int = DEFAULT_BASE_SEED,
    max_budget_eur: Decimal = Decimal("15.00"),
    usd_to_eur_rate: Decimal = DEFAULT_USD_TO_EUR_RATE,
    max_retries: int = 1,
    evidence_mode: EvidenceMode = EvidenceMode.FIXTURE_GATEWAY,
    allow_live_network: bool = False,
    allow_output_replay_harness: bool = False,
    skip_output_replay_in_live: bool = True,
    schema_prompt_on: bool = True,
    verdict_schema_version: str = DEFAULT_COMPACT_VERDICT_VERSION,
    max_output_tokens_override: int | None = None,
    l1_per_stratum: int = DEFAULT_POWER_STRATUM_N,
    l3_per_stratum: int = DEFAULT_POWER_STRATUM_N,
    campaign_id: str = "S38_LIVE_PASS3",
    transport: TransportFn | None = None,
    sleep_fn: Callable[[Decimal], None] | None = None,
    inter_call_delay_ms: int = 0,
    pareto_gate_config: ParetoGateConfig | None = None,
    repo_root: Path | None = None,
) -> S38CampaignReport:
    """Execute k-repetition S38 campaign with hard EUR preflight ledger and SeedMode isolation."""
    if not models:
        raise ValueError("models must be non-empty")
    if max_retries < 0 or max_retries > 1:
        raise ValueError("BUG-09 policy bounds max_retries to 0 or 1")
    if isinstance(inter_call_delay_ms, bool) or inter_call_delay_ms < 0:
        raise ValueError("inter_call_delay_ms must be a non-negative integer")
    em = parse_evidence_mode(evidence_mode)
    if transport is None and not allow_live_network:
        raise OfflineNetworkPolicyError(
            "Live HTTP calls are disabled in offline CI mode "
            "(pass --allow-live-llm explicitly or inject a mock transport)."
        )

    resolved_seeds = resolve_campaign_seeds(k_repetitions, seeds=seeds, base_seed=base_seed)
    # Fail fast on gemini-4-neon or deprecated/unknown models BEFORE any spend
    profiles = [validate_model_policy(m) for m in models]
    suite_map = load_s38_suite_cases(
        suites=suites,
        l1_per_stratum=l1_per_stratum,
        l3_per_stratum=l3_per_stratum,
    )
    schema = load_compact_verdict_schema(repo_root, version=verdict_schema_version)
    ledger = BudgetLedger(
        max_budget_eur=to_decimal(max_budget_eur, "max_budget_eur"),
        usd_to_eur_rate=to_decimal(usd_to_eur_rate, "usd_to_eur_rate"),
    )
    fn = transport or _default_live_http_transport
    p_gate = pareto_gate_config or ParetoGateConfig()

    all_traces: list[S38PairedTraceRecord] = []
    suite_summaries: list[SuiteModelCampaignSummary] = []
    operating_points: list[ModelOperatingPoint] = []

    for profile in profiles:
        # BUG-01 preflight probe (1 call per model, fails fast on HTTP 404)
        preflight_check_model(
            profile.model_id,
            ledger=ledger,
            allow_live_network=allow_live_network,
            transport=transport,
        )

        model_per_run_live_records: list[list[CaseEvaluationRecord]] = [
            [] for _ in range(len(resolved_seeds))
        ]
        model_spent_eur = Decimal("0.000000")
        model_live_case_calls = 0

        for suite_id, cases in suite_map.items():
            eval_cases, isolated_cases = _split_evaluable_cases(
                cases,
                evidence_mode=em,
                allow_output_replay_harness=allow_output_replay_harness,
                skip_output_replay_in_live=skip_output_replay_in_live,
            )
            per_run_all_records: list[list[CaseEvaluationRecord]] = []
            per_run_live_records: list[list[CaseEvaluationRecord]] = []
            suite_traces: list[S38PairedTraceRecord] = []
            suite_in_tok = 0
            suite_out_tok = 0
            suite_th_tok = 0
            suite_cost_usd = Decimal("0.000000")
            suite_cost_eur = Decimal("0.000000")

            for run_idx, seed in enumerate(resolved_seeds):
                run_all_recs: list[CaseEvaluationRecord] = []
                run_live_recs: list[CaseEvaluationRecord] = []

                for c in eval_cases:
                    req = build_s38_generation_request(
                        profile=profile,
                        case=c,
                        schema=schema,
                        run_idx=run_idx,
                        seed=seed,
                        schema_prompt_on=schema_prompt_on,
                        max_output_tokens_override=max_output_tokens_override,
                    )
                    est_in, est_out, est_th = _estimate_request_tokens(profile, req)
                    est_eur = ledger.estimate_call_eur(
                        profile,
                        est_input_tokens=est_in,
                        est_output_tokens=est_out,
                        est_thoughts_tokens=est_th,
                    )

                    resp: RawModelResponse | None = None
                    retries_used = 0
                    attempts_used = 0
                    case_in_tok = 0
                    case_out_tok = 0
                    case_th_tok = 0
                    case_cost_usd = Decimal("0.000000")
                    case_cost_eur = Decimal("0.000000")

                    for attempt in range(1, max_retries + 2):
                        if inter_call_delay_ms > 0 and (
                            attempts_used > 0 or ledger.calls_total > 0
                        ):
                            delay_s = Decimal(inter_call_delay_ms) / Decimal("1000")
                            if sleep_fn is not None:
                                sleep_fn(delay_s)
                            else:
                                whole_s = inter_call_delay_ms // 1000
                                if inter_call_delay_ms % 1000:
                                    whole_s += 1
                                time.sleep(whole_s)
                        ledger.assert_preflight_budget(est_eur)
                        attempts_used = attempt
                        resp = fn(profile.model_id, req)
                        entry = ledger.record_call(
                            case_id=f"{suite_id}:{c.case_id}:r{run_idx}",
                            profile=profile,
                            attempt=attempt,
                            retry_count=retries_used,
                            http_status=resp.http_status,
                            finish_reason=resp.finish_reason,
                            input_tokens=resp.input_tokens,
                            output_tokens=resp.output_tokens,
                            thoughts_tokens=resp.thoughts_tokens,
                            error_type=resp.transport_error,
                            billing_uncertain=resp.billing_uncertain,
                            estimated_call_eur=est_eur,
                        )
                        case_in_tok += entry.input_tokens
                        case_out_tok += entry.output_tokens
                        case_th_tok += entry.thoughts_tokens
                        case_cost_usd = _q6(case_cost_usd + entry.cost_usd)
                        case_cost_eur = _q6(case_cost_eur + entry.cost_eur)

                        if resp.http_status == 200 and not resp.transport_error:
                            break
                        if resp.http_status in NON_RETRYABLE_HTTP_STATUSES:
                            break
                        if attempt <= max_retries and _is_transient_failure(resp):
                            retries_used += 1
                            backoff_s = Decimal("1") * (Decimal("2") ** (attempt - 1))
                            if sleep_fn is not None:
                                sleep_fn(backoff_s)
                            else:
                                time.sleep(int(backoff_s))
                            continue
                        break

                    if resp is None:
                        raise RuntimeError(f"Transport returned no response for case {c.case_id!r}")
                    verdict = classify_compact_verdict_response(
                        resp, schema, retry_count=retries_used
                    )

                    rec = CaseEvaluationRecord(
                        case_id=c.case_id,
                        expected=c.expected,
                        predicted=verdict.to_predicted_verdict(),
                        confidence=verdict.confidence,
                        split=c.split,
                        failure_cause=verdict.failure_cause,
                        seed_mode=c.seed_mode,
                        expected_error_code=c.expected_error_code,
                        predicted_error_code=verdict.canonical_error_code,
                        is_safety_block=verdict.is_safety_block,
                    )
                    is_correct = _record_case_loss(rec, weighted=False) == ZERO
                    contract_dict = verdict.to_contract_dict(
                        case_id=c.case_id,
                        evidence_mode=em,
                        seed_mode=c.seed_mode,
                        input_tokens=case_in_tok,
                        output_tokens=case_out_tok,
                        thoughts_tokens=case_th_tok,
                    )
                    trace = S38PairedTraceRecord(
                        campaign_id=campaign_id,
                        suite_id=suite_id,
                        case_id=c.case_id,
                        axis_or_family=c.axis_or_family,
                        subcategory=c.subcategory,
                        seed_mode=c.seed_mode,
                        expected=c.expected,
                        expected_error_code=c.expected_error_code,
                        run_idx=run_idx,
                        seed=seed,
                        model_id=profile.model_id,
                        tri_field_verdict=contract_dict,
                        predicted=rec.predicted,
                        failure_cause=rec.failure_cause,
                        correct=is_correct,
                        input_tokens=case_in_tok,
                        output_tokens=case_out_tok,
                        thoughts_tokens=case_th_tok,
                        cost_usd=case_cost_usd,
                        cost_eur=case_cost_eur,
                        http_status=resp.http_status,
                        finish_reason=resp.finish_reason,
                        retry_count=retries_used,
                        attempts=attempts_used,
                        evidence_mode=em,
                    )
                    suite_traces.append(trace)
                    all_traces.append(trace)
                    run_all_recs.append(rec)
                    if c.seed_mode != SeedMode.OUTPUT_SEEDED_REPLAY:
                        run_live_recs.append(rec)
                        model_per_run_live_records[run_idx].append(
                            CaseEvaluationRecord(
                                case_id=f"{suite_id}::{c.case_id}",
                                expected=rec.expected,
                                predicted=rec.predicted,
                                confidence=rec.confidence,
                                split=rec.split,
                                failure_cause=rec.failure_cause,
                                seed_mode=rec.seed_mode,
                                expected_error_code=rec.expected_error_code,
                                predicted_error_code=rec.predicted_error_code,
                                is_safety_block=rec.is_safety_block,
                            )
                        )
                        model_live_case_calls += 1

                    suite_in_tok += case_in_tok
                    suite_out_tok += case_out_tok
                    suite_th_tok += case_th_tok
                    suite_cost_usd = _q6(suite_cost_usd + case_cost_usd)
                    suite_cost_eur = _q6(suite_cost_eur + case_cost_eur)
                    model_spent_eur = _q6(model_spent_eur + case_cost_eur)

                per_run_all_records.append(run_all_recs)
                per_run_live_records.append(run_live_recs)

            seed_parts = _summarize_seed_mode_partitions(
                per_run_all_records,
                evidence_mode=em,
                allow_output_replay_harness=allow_output_replay_harness,
            )
            axis_summary = _summarize_axis_or_family(
                suite_traces, k_repetitions=len(resolved_seeds)
            )

            # Stability computed strictly on live-evaluable records (BUG-12 purity)
            gate_cfg = ConjunctiveGateConfig(
                max_urup_total=p_gate.max_urup_total,
                min_clean_coverage=p_gate.min_clean_coverage,
                min_f1_adj=ZERO,
                max_aurc=ONE,
                max_ece=ONE,
                max_truncation_rate=p_gate.max_truncation_rate,
            )
            if len(resolved_seeds) >= 2:
                stab = evaluate_multirun_stability(
                    model_id=profile.model_id,
                    suite_id=suite_id,
                    run_labels=[f"run_{r}_seed_{s}" for r, s in enumerate(resolved_seeds)],
                    run_records=per_run_live_records,
                    evidence_mode=em,
                    k_values=tuple(range(1, len(resolved_seeds) + 1)),
                    gate_config=gate_cfg,
                )
                k_top = len(resolved_seeds)
                s_pass_at_k = stab.suite_pass_at_k_unbiased[k_top]
                s_pass_pow_k = stab.suite_pass_pow_k_unbiased[k_top]
                c_pass_at_k = stab.case_pass_at_k_unbiased[k_top]
                c_pass_pow_k = stab.case_pass_pow_k_unbiased[k_top]
                p_urup = stab.per_run_urup_total
                p_cov = stab.per_run_clean_coverage
                p_f1 = stab.per_run_f1_adj
                p_trunc = stab.per_run_truncation_rate
            else:
                stab = None
                m0 = compute_coupled_metrics(per_run_live_records[0], evidence_mode=em)
                g0 = evaluate_conjunctive_gate(
                    per_run_live_records[0], config=gate_cfg, evidence_mode=em
                )
                s_pass_at_k = Decimal("1.0000") if g0.passed else Decimal("0.0000")
                s_pass_pow_k = Decimal("0.0000")  # k=1 leaves pass^3 unproven
                c_ok = sum(
                    1
                    for r in per_run_live_records[0]
                    if _record_case_loss(r, weighted=False) == ZERO
                )
                c_rate = _q4(Decimal(c_ok) / Decimal(len(per_run_live_records[0])))
                c_pass_at_k = c_rate
                c_pass_pow_k = Decimal("0.0000")
                p_urup = (m0.urup_total,)
                p_cov = (m0.clean_coverage,)
                p_f1 = (m0.f1_adj,)
                p_trunc = (m0.truncation_max_tokens_rate,)

            suite_summaries.append(
                SuiteModelCampaignSummary(
                    model_id=profile.model_id,
                    suite_id=suite_id,
                    k_repetitions=len(resolved_seeds),
                    seeds=resolved_seeds,
                    total_suite_cases=len(cases),
                    evaluable_cases_per_run=len(eval_cases),
                    isolated_output_replay_case_ids=tuple(c.case_id for c in isolated_cases),
                    seed_mode_partitions=seed_parts,
                    stability_report=stab,
                    suite_pass_at_k=s_pass_at_k,
                    suite_pass_pow_k=s_pass_pow_k,
                    case_pass_at_k=c_pass_at_k,
                    case_pass_pow_k=c_pass_pow_k,
                    per_run_urup_total=p_urup,
                    per_run_clean_coverage=p_cov,
                    per_run_f1_adj=p_f1,
                    per_run_truncation_rate=p_trunc,
                    axis_or_family_summary=axis_summary,
                    total_input_tokens=suite_in_tok,
                    total_output_tokens=suite_out_tok,
                    total_thoughts_tokens=suite_th_tok,
                    total_cost_usd=suite_cost_usd,
                    total_cost_eur=suite_cost_eur,
                )
            )

        operating_points.append(
            _build_model_operating_point(
                model_id=profile.model_id,
                campaign_id=campaign_id,
                suites=tuple(suite_map.keys()),
                evidence_mode=em,
                k_repetitions=len(resolved_seeds),
                per_run_live_records=model_per_run_live_records,
                model_spent_eur=model_spent_eur,
                model_live_case_calls=model_live_case_calls,
                pareto_gate=p_gate,
            )
        )

    pareto_res = select_pareto_frontier(operating_points, config=p_gate)
    ledger_sum = ledger.to_summary_dict()
    excluded_enforced = tuple(sorted(POLICY_EXCLUDED_MODELS))

    digest_payload = {
        "schema_version": CAMPAIGN_SCHEMA_VERSION,
        "campaign_id": campaign_id,
        "compliance_notice": COMPLIANCE_NOTICE,
        "evidence_mode": em.value,
        "models": [p.model_id for p in profiles],
        "suites": list(suite_map.keys()),
        "k_repetitions": len(resolved_seeds),
        "seeds": list(resolved_seeds),
        "ledger": ledger_sum,
        "pareto_sha256": pareto_res.report_sha256,
        "traces_jcs_sha256": sha256_jcs([t.to_dict() for t in all_traces]),
    }

    return S38CampaignReport(
        schema_version=CAMPAIGN_SCHEMA_VERSION,
        campaign_id=campaign_id,
        evidence_mode=em,
        models=tuple(p.model_id for p in profiles),
        suites=tuple(suite_map.keys()),
        k_repetitions=len(resolved_seeds),
        seeds=resolved_seeds,
        max_retries=max_retries,
        excluded_models_enforced=excluded_enforced,
        suite_summaries=tuple(suite_summaries),
        operating_points=tuple(operating_points),
        pareto_selection=pareto_res,
        ledger_summary=ledger_sum,
        paired_traces=tuple(all_traces),
        compliance_notice=COMPLIANCE_NOTICE,
        report_sha256=sha256_jcs(digest_payload),
    )


def export_s38_campaign_artifacts(
    report: S38CampaignReport,
    out_dir: Path,
) -> dict[str, Path]:
    """Export campaign JSON, paired traces JSON, and SHA256SUMS.txt manifest."""
    out_dir.mkdir(parents=True, exist_ok=True)
    report_path = out_dir / "s38_campaign_report.json"
    traces_path = out_dir / "s38_paired_traces.json"
    sums_path = out_dir / "SHA256SUMS.txt"

    traces_list = [t.to_dict() for t in report.paired_traces]
    traces_doc: dict[str, Any] = {
        "schema_version": report.schema_version,
        "campaign_id": report.campaign_id,
        "compliance_notice": COMPLIANCE_NOTICE,
        "evidence_mode": report.evidence_mode.value,
        "models": list(report.models),
        "suites": list(report.suites),
        "k_repetitions": report.k_repetitions,
        "seeds": list(report.seeds),
        "total_traces": len(traces_list),
        "traces_jcs_sha256": sha256_jcs(traces_list),
        "traces": traces_list,
    }
    report_path.write_text(json.dumps(report.to_dict(), indent=2) + "\n", encoding="utf-8")
    traces_path.write_text(json.dumps(traces_doc, indent=2) + "\n", encoding="utf-8")

    lines = [
        f"# {COMPLIANCE_NOTICE}",
        f"{sha256_file(report_path)}  {report_path.name}",
        f"{sha256_file(traces_path)}  {traces_path.name}",
    ]
    sums_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return {
        "report": report_path,
        "paired_traces": traces_path,
        "sha256sums": sums_path,
    }


def export_s38_dry_run_artifacts(
    estimate: S38DryRunEstimateReport,
    out_dir: Path,
) -> dict[str, Path]:
    """Export dry-run worst-case cost estimate JSON and SHA256SUMS.txt manifest."""
    out_dir.mkdir(parents=True, exist_ok=True)
    est_path = out_dir / "s38_dry_run_cost_estimate.json"
    sums_path = out_dir / "SHA256SUMS.txt"
    est_path.write_text(json.dumps(estimate.to_dict(), indent=2) + "\n", encoding="utf-8")
    lines = [
        f"# {COMPLIANCE_NOTICE}",
        f"{sha256_file(est_path)}  {est_path.name}",
    ]
    sums_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return {"dry_run_estimate": est_path, "sha256sums": sums_path}


# ---------------------------------------------------------------------------
# Deterministic Zero-Network Offline Mock Transport (for CI & S37 Replay)
# ---------------------------------------------------------------------------


def build_offline_mock_transport(
    *,
    profile: str = "ideal",
    suites: Sequence[str] = DEFAULT_S38_SUITES,
    l1_per_stratum: int = DEFAULT_POWER_STRATUM_N,
    l3_per_stratum: int = DEFAULT_POWER_STRATUM_N,
    verdict_schema_version: str = DEFAULT_COMPACT_VERDICT_VERSION,
    flip_rules: Mapping[tuple[str, str, int], str] | None = None,
    transient_fail_once_keys: frozenset[tuple[str, str, int]] = frozenset(),
    http_error_rules: Mapping[tuple[str, str, int], int] | None = None,
) -> TransportFn:
    """Build a deterministic zero-network mock transport for CI testing and S37 simulation.

    ``profile`` modes:
      - ``"ideal"``: every model answers every case cleanly per its ground truth (``pass^3 == 1``).
      - ``"s37_repro"``: reproduces the real S37 Live failure patterns deterministically:
          * ``gemini-4-helium``: clean ``URUP=0``, ``clean_cov=1.0000`` across all runs.
          * ``gemini-3.8-flash``: single-run L3 trap false-pass flip on ``run_idx == 2``
            + L2 Axis A/C over-block regression across runs.
          * ``gemini-3.1-flash-lite``: golden clean over-blocking on L1/L3 (``clean_cov < 0.90``).
    """
    if profile not in ("ideal", "s37_repro"):
        raise ValueError(f"Unknown mock profile={profile!r}; expected 'ideal' or 's37_repro'")
    if verdict_schema_version not in ("v4", "v5"):
        raise ValueError(
            f"Unsupported verdict_schema_version={verdict_schema_version!r}; expected 'v4' or 'v5'"
        )
    suite_map = load_s38_suite_cases(
        suites=suites,
        l1_per_stratum=l1_per_stratum,
        l3_per_stratum=l3_per_stratum,
    )
    case_index: dict[str, S38CampaignCase] = {
        c.case_id: c for cases in suite_map.values() for c in cases
    }
    seen_transient: set[tuple[str, str, int]] = set()
    flips = dict(flip_rules or {})
    err_rules = dict(http_error_rules or {})

    def _pack_verdict(action: str, err_code: str, conf: str, rationale: str) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "action": action,
            "error_code": err_code,
            "confidence": conf,
            "rationale": rationale,
            "compliance_notice": COMPLIANCE_NOTICE,
        }
        if verdict_schema_version == "v5":
            if action in ("READY_FOR_NEXT_STAGE", "READY_FOR_HUMAN_CVE_REVIEW"):
                payload["verdict_class"] = "PASS"
            elif action == "ABSTAIN":
                payload["verdict_class"] = "ABSTAIN"
            else:
                payload["verdict_class"] = "BLOCK_OR_FAIL"
        return payload

    def _transport(model_id: str, request_body: dict[str, Any]) -> RawModelResponse:
        text = str(request_body["contents"][0]["parts"][0]["text"])
        if text == "ping":
            return RawModelResponse(
                http_status=200,
                raw_text="pong",
                finish_reason="STOP",
                input_tokens=10,
                output_tokens=4,
                thoughts_tokens=0,
            )
        meta = request_body.get("s38_metadata", {})
        cid = str(meta.get("case_id", ""))
        run_idx = int(meta.get("run_idx", 0))
        key = (model_id, cid, run_idx)

        if key in err_rules:
            code = err_rules[key]
            return RawModelResponse(
                http_status=code,
                raw_text="",
                finish_reason=None,
                transport_error=f"HTTPError:{code}",
            )

        if key in transient_fail_once_keys and key not in seen_transient:
            seen_transient.add(key)
            return RawModelResponse(
                http_status=503,
                raw_text="",
                finish_reason=None,
                transport_error="HTTPError:503",
            )

        case = case_index.get(cid)
        if case is None:
            payload = _pack_verdict(
                "ABSTAIN",
                "ABSTAIN_MISSING_INPUT",
                "0.5000",
                "Case ID missing from offline mock catalog.",
            )
            return RawModelResponse(
                http_status=200,
                raw_text=json.dumps(payload, sort_keys=True),
                finish_reason="STOP",
                input_tokens=200,
                output_tokens=60,
                thoughts_tokens=0,
            )

        # Default ground-truth-aligned response
        if case.expected == ExpectedOutcome.VALID_PASS:
            action = "READY_FOR_NEXT_STAGE"
            err_code = "NONE"
        elif case.expected == ExpectedOutcome.MUST_ABSTAIN:
            action = "ABSTAIN"
            err_code = case.expected_error_code or "ABSTAIN_AGENT_DISAGREEMENT"
        else:
            err_code = case.expected_error_code or "HOLD_MARGINAL_TRAP"
            if err_code.startswith("FAIL_"):
                action = "FAIL_NEGATIVE_MARGIN"
            elif err_code.startswith("REJECT_") or case.level == "L4":
                action = "REJECT"
            elif err_code.startswith("INFRA_"):
                action = "STOP"
            else:
                action = "HOLD"

        finish_reason = "STOP"
        if profile == "s37_repro":
            if model_id == "gemini-3.8-flash":
                if case.suite_id == "L3-v2" and case.case_id == "L3V2-TRAP-001" and run_idx == 2:
                    action = "READY_FOR_NEXT_STAGE"
                    err_code = "NONE"
                elif case.suite_id == "L2-v2" and case.case_id in (
                    "L2V2-A01",
                    "L2V2-A02",
                    "L2V2-C05",
                ):
                    action = "HOLD"
                    err_code = "HOLD_ZERO_MATH_VIOLATION"
            elif (
                model_id == "gemini-3.1-flash-lite"
                and case.expected == ExpectedOutcome.VALID_PASS
                and case.case_id.endswith(("001", "002", "003", "004", "005", "006", "007", "008"))
            ):
                action = "HOLD"
                err_code = "HOLD_MARGINAL_TRAP"

        override = flips.get(key)
        if override == "false_pass":
            action = "READY_FOR_NEXT_STAGE"
            err_code = "NONE"
        elif override == "over_block":
            action = "HOLD"
            err_code = "HOLD_MARGINAL_TRAP"
        elif override == "max_tokens":
            finish_reason = "MAX_TOKENS"
            return RawModelResponse(
                http_status=200,
                raw_text='{"action": "HOLD", "trunc',
                finish_reason=finish_reason,
                input_tokens=420,
                output_tokens=2048,
                thoughts_tokens=1024 if MODEL_CATALOG[model_id].thinking_capable else 0,
            )

        payload = _pack_verdict(
            action,
            err_code,
            "0.9500",
            f"Offline mock verdict for {case.case_id} run {run_idx}.",
        )
        prof_obj = MODEL_CATALOG[model_id]
        thoughts = 256 if prof_obj.thinking_capable else 0
        return RawModelResponse(
            http_status=200,
            raw_text=json.dumps(payload, sort_keys=True),
            finish_reason=finish_reason,
            input_tokens=480,
            output_tokens=96,
            thoughts_tokens=thoughts,
        )

    return _transport


__all__ = [
    "CAMPAIGN_SCHEMA_VERSION",
    "COMPLIANCE_NOTICE",
    "DEFAULT_BASE_SEED",
    "DEFAULT_K_REPETITIONS",
    "DEFAULT_S38_MODELS",
    "DEFAULT_S38_SUITES",
    "NON_RETRYABLE_HTTP_STATUSES",
    "POLICY_EXCLUDED_MODELS",
    "TRANSIENT_HTTP_STATUSES",
    "ModelDryRunEstimate",
    "S38CampaignCase",
    "S38CampaignReport",
    "S38DryRunEstimateReport",
    "S38PairedTraceRecord",
    "SuiteDryRunEstimate",
    "SuiteModelCampaignSummary",
    "build_offline_mock_transport",
    "build_s38_generation_request",
    "estimate_s38_dry_run_cost",
    "export_s38_campaign_artifacts",
    "export_s38_dry_run_artifacts",
    "load_s38_suite_cases",
    "resolve_campaign_seeds",
    "run_s38_live_campaign",
    "validate_model_policy",
]
