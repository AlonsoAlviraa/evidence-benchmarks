"""Pure-Decimal S38-Live Budget Optimizer & Statistical Power Matrix (<= EUR 10.00 Ceiling).

Addresses the 3C_S38 dry-run budget overrun where ``gemini-4-helium`` at ``k=3``,
``max_retries=1``, ``thinking_budget=1024``, ``max_output_tokens=4096/2048`` reached
``EUR 40.108988`` nominal / ``EUR 80.210285`` worst-case (grand 3-model total
``EUR 43.934418`` nominal / ``EUR 87.861090`` worst-case), exceeding the strict
``EUR 10.00`` worst-case budget ceiling.

Constructs and evaluates an exact pure-Decimal matrix of S38-Live candidate plans
(strictly excluding ``gemini-4-neon`` and deprecated models) across three tracks:
  - **Track A (Zero-Code-Change Default Token Caps):** Unmodified ``s38_live_campaign``
    token ceilings (4096/2048 + max(tb, max_out)), tuning ``k``, ``max_retries``, and
    stratified frontier subsets.
  - **Track B (Compact-Verdict Bounded Output & Exact Thinking Cap):** Bounds
    ``maxOutputTokens=512`` (sufficient for ``compact_verdict_v4.schema.json``) and
    bills exact ``thinking_budget`` (512 or 1024) without double-counting ``max_out``
    as thoughts; requires a mandatory 10-case BUG-02 truncation pilot
    (``truncation_max_tokens_rate <= 0.02``) prior to full live launch.
  - **Track C (Zero-Thinking 3-Tier Baseline):** Unmodified ``s38_default`` across
    ``gemini-3.1-flash-lite``, ``gemini-3.5-flash-lite``, and ``gemini-3.8-flash``
    (``k=3``, ``max_retries=1``) with zero thinking-model truncation risk.

For every plan, computes in strict 40-digit ``decimal.Decimal`` arithmetic:
  1. Exact ``nominal_cost_eur`` and ``worst_case_cost_eur`` (parity with
     ``s38_live_campaign.py`` per-case prompt sizing and ``MODEL_CATALOG`` pricing).
  2. Exact Clopper-Pearson 95% upper bound at 0 errors (``clopper_pearson_interval``).
  3. Exact two-sided paired McNemar statistical power at target discordance
     ``delta_p in {0.05, 0.10, 0.15}`` (with realistic ``p_01 = 0.01`` reverse-flip
     rate) and exact minimum detectable one-sided gap ``min_detectable_delta_c0 = 6 / n``.
  4. Exact ``k``-stability discriminability (``pass^3`` / Cochran's Q capability and
     single-case discrepancy detection probability ``1 - p^k - (1-p)^k`` at ``p=0.10``).
  5. Transparent composite discriminative power score, power per worst-case EUR, and
     Pareto-optimal frontier under the strict ``<= EUR 10.00`` constraint.

Hard invariants:
  - Zero Python ``float`` literals or ``float()`` calls.
  - Zero ``evidence_*`` SUT imports; zero network calls in CI; zero secrets.
  - Unconditional exclusion of ``gemini-4-neon``.

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import json
import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from decimal import ROUND_CEILING, ROUND_FLOOR, Decimal
from functools import lru_cache
from pathlib import Path
from typing import Any

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.decimal_stats import (
    ONE,
    ZERO,
    EvidenceMode,
    clopper_pearson_interval,
    exact_mcnemar_p_value,
    isolated_decimal_context,
    to_decimal,
)
from evidence_benchmarks.live_external_audit import (
    DEFAULT_USD_TO_EUR_RATE,
    BudgetLedger,
    ModelAvailabilityError,
    ModelProfile,
    build_generation_request,
    load_compact_verdict_schema,
)
from evidence_benchmarks.provenance import sha256_jcs
from evidence_benchmarks.s38_live_campaign import (
    DEFAULT_BASE_SEED,
    DEFAULT_S38_SUITES,
    POLICY_EXCLUDED_MODELS,
    S38CampaignCase,
    _estimate_request_tokens,
    _split_evaluable_cases,
    build_s38_generation_request,
    load_s38_suite_cases,
    validate_model_policy,
)
from evidence_benchmarks.swarm6_new_traps import build_swarm6_curated_traps

OPTIMIZER_SCHEMA_VERSION: str = "1.0.0"
STRICT_S38_BUDGET_CAP_EUR: Decimal = Decimal("10.000000")
FULL_S38_LIVE_COUNTS: dict[str, int] = {
    "L1-v2": 72,
    "L2-v2": 39,
    "L3-v2": 72,
    "L4-v2": 68,
}
FULL_S38_LIVE_TOTAL: int = sum(FULL_S38_LIVE_COUNTS.values())  # 251
FULL_SWARM6_CURATED_TOTAL: int = 60

Q4 = Decimal("0.0001")
Q6 = Decimal("0.000001")
MILLION = Decimal("1000000")


def _q4_floor(val: Decimal) -> Decimal:
    return val.quantize(Q4, rounding=ROUND_FLOOR)


def _q4_ceil(val: Decimal) -> Decimal:
    return val.quantize(Q4, rounding=ROUND_CEILING)


def _q6_floor(val: Decimal) -> Decimal:
    return val.quantize(Q6, rounding=ROUND_FLOOR)


def _q6_ceil(val: Decimal) -> Decimal:
    return val.quantize(Q6, rounding=ROUND_CEILING)


def _validate_strict_int(value: int, name: str, *, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be strict int; got {type(value).__name__}")
    if value < minimum:
        raise ValueError(f"{name} must be >= {minimum}; got {value}")
    return value


@dataclass(frozen=True)
class ModelAllocationSpec:
    """Single-model allocation inside an S38-Live execution plan."""

    model_id: str
    suite_counts: Mapping[str, int]
    k_repetitions: int
    max_retries: int
    token_policy: str  # "s38_default" | "compact_verdict_bounded"
    max_output_tokens_l1_l3: int | None = None
    max_output_tokens_l4: int | None = None
    thinking_budget: int | None = None
    exact_thinking_cap: bool = False
    include_swarm6_cases: int = 0


@dataclass(frozen=True)
class ModelAllocationCostResult:
    """Exact pure-Decimal cost & statistical resolution for one model in a plan."""

    model_id: str
    thinking_capable: bool
    token_policy: str
    k_repetitions: int
    max_retries: int
    max_output_tokens_l1_l3: int
    max_output_tokens_l4: int
    thinking_budget: int | None
    exact_thinking_cap: bool
    suite_counts: dict[str, int]
    swarm6_cases: int
    total_unique_cases: int
    nominal_calls: int
    worst_case_calls: int
    est_input_tokens_nominal: int
    est_output_tokens_nominal: int
    est_thoughts_tokens_nominal: int
    preflight_cost_eur: Decimal
    nominal_cost_eur: Decimal
    worst_case_cost_eur: Decimal
    cp95_upper_at_0: Decimal
    flip_discrepancy_detect_p10: Decimal
    supports_pass_pow_3: bool
    supports_cochran_q: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "model_id": self.model_id,
            "thinking_capable": self.thinking_capable,
            "token_policy": self.token_policy,
            "k_repetitions": self.k_repetitions,
            "max_retries": self.max_retries,
            "max_output_tokens_l1_l3": self.max_output_tokens_l1_l3,
            "max_output_tokens_l4": self.max_output_tokens_l4,
            "thinking_budget": self.thinking_budget,
            "exact_thinking_cap": self.exact_thinking_cap,
            "suite_counts": dict(self.suite_counts),
            "swarm6_cases": self.swarm6_cases,
            "total_unique_cases": self.total_unique_cases,
            "nominal_calls": self.nominal_calls,
            "worst_case_calls": self.worst_case_calls,
            "est_input_tokens_nominal": self.est_input_tokens_nominal,
            "est_output_tokens_nominal": self.est_output_tokens_nominal,
            "est_thoughts_tokens_nominal": self.est_thoughts_tokens_nominal,
            "preflight_cost_eur": str(self.preflight_cost_eur),
            "nominal_cost_eur": str(self.nominal_cost_eur),
            "worst_case_cost_eur": str(self.worst_case_cost_eur),
            "cp95_upper_at_0": str(self.cp95_upper_at_0),
            "flip_discrepancy_detect_p10": str(self.flip_discrepancy_detect_p10),
            "supports_pass_pow_3": self.supports_pass_pow_3,
            "supports_cochran_q": self.supports_cochran_q,
        }


@dataclass(frozen=True)
class S38PlanEvaluation:
    """Complete pure-Decimal cost, power, stability, and Pareto audit of one S38 plan."""

    plan_id: str
    track: str
    title: str
    engineering_rationale: str
    requires_token_cap_update: bool
    truncation_pilot_required: bool
    model_allocations: tuple[ModelAllocationCostResult, ...]
    total_nominal_calls: int
    total_worst_case_calls: int
    total_nominal_cost_eur: Decimal
    total_worst_case_cost_eur: Decimal
    budget_cap_eur: Decimal
    feasible_under_cap: bool
    headroom_eur: Decimal
    paired_n_fast_models: int
    paired_n_frontier_vs_fast: int
    cp95_upper_0_fast: Decimal
    cp95_upper_0_frontier: Decimal
    mcnemar_min_detectable_delta_c0_fast: Decimal
    mcnemar_min_detectable_delta_c0_frontier: Decimal
    mcnemar_power_d05_fast: Decimal
    mcnemar_power_d10_fast: Decimal
    mcnemar_power_d15_fast: Decimal
    mcnemar_power_d05_frontier: Decimal
    mcnemar_power_d10_frontier: Decimal
    mcnemar_power_d15_frontier: Decimal
    k_stability_score: Decimal
    discriminative_power_score: Decimal
    power_per_worst_case_eur: Decimal
    pareto_optimal_under_cap: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "plan_id": self.plan_id,
            "track": self.track,
            "title": self.title,
            "engineering_rationale": self.engineering_rationale,
            "requires_token_cap_update": self.requires_token_cap_update,
            "truncation_pilot_required": self.truncation_pilot_required,
            "model_allocations": [m.to_dict() for m in self.model_allocations],
            "total_nominal_calls": self.total_nominal_calls,
            "total_worst_case_calls": self.total_worst_case_calls,
            "total_nominal_cost_eur": str(self.total_nominal_cost_eur),
            "total_worst_case_cost_eur": str(self.total_worst_case_cost_eur),
            "budget_cap_eur": str(self.budget_cap_eur),
            "feasible_under_cap": self.feasible_under_cap,
            "headroom_eur": str(self.headroom_eur),
            "paired_n_fast_models": self.paired_n_fast_models,
            "paired_n_frontier_vs_fast": self.paired_n_frontier_vs_fast,
            "cp95_upper_0_fast": str(self.cp95_upper_0_fast),
            "cp95_upper_0_frontier": str(self.cp95_upper_0_frontier),
            "mcnemar_min_detectable_delta_c0_fast": str(self.mcnemar_min_detectable_delta_c0_fast),
            "mcnemar_min_detectable_delta_c0_frontier": str(
                self.mcnemar_min_detectable_delta_c0_frontier
            ),
            "mcnemar_power_d05_fast": str(self.mcnemar_power_d05_fast),
            "mcnemar_power_d10_fast": str(self.mcnemar_power_d10_fast),
            "mcnemar_power_d15_fast": str(self.mcnemar_power_d15_fast),
            "mcnemar_power_d05_frontier": str(self.mcnemar_power_d05_frontier),
            "mcnemar_power_d10_frontier": str(self.mcnemar_power_d10_frontier),
            "mcnemar_power_d15_frontier": str(self.mcnemar_power_d15_frontier),
            "k_stability_score": str(self.k_stability_score),
            "discriminative_power_score": str(self.discriminative_power_score),
            "power_per_worst_case_eur": str(self.power_per_worst_case_eur),
            "pareto_optimal_under_cap": self.pareto_optimal_under_cap,
        }


# ---------------------------------------------------------------------------
# Pure-Decimal Exact Paired McNemar Power & k-Stability Math
# ---------------------------------------------------------------------------


@lru_cache(maxsize=256)
def _exact_mcnemar_k_crit(d: int, alpha_d: Decimal) -> int:
    """Exact largest k in [0, d // 2] with two-sided exact_mcnemar_p_value(k, d - k) <= alpha."""
    if d < 6:
        return -1
    lo, hi = 0, d // 2
    if exact_mcnemar_p_value(0, d) > alpha_d:
        return -1
    ans = 0
    while lo <= hi:
        mid = (lo + hi) // 2
        if exact_mcnemar_p_value(mid, d - mid) <= alpha_d:
            ans = mid
            lo = mid + 1
        else:
            hi = mid - 1
    return ans


@lru_cache(maxsize=256)
def _exact_paired_mcnemar_power_cached(
    n: int,
    dp: Decimal,
    p01: Decimal,
    alpha_d: Decimal,
) -> Decimal:
    p10 = dp + p01
    p_disc = p10 + p01
    if p_disc <= ZERO or p_disc >= ONE:
        raise ValueError(f"p_disc = p10 + p01 must be in (0, 1); got {p_disc}")

    with isolated_decimal_context(prec=40):
        q = p10 / p_disc
        one_minus_q = ONE - q
        one_minus_pd = ONE - p_disc
        power = ZERO

        mean_d = Decimal(n) * p_disc
        sd_d = (Decimal(n) * p_disc * one_minus_pd).sqrt()
        d_lo = max(6, int(mean_d - Decimal("8") * sd_d))
        d_hi = min(n, int(mean_d + Decimal("8") * sd_d) + 1)

        for d in range(d_lo, d_hi + 1):
            prob_d = Decimal(math.comb(n, d)) * (p_disc**d) * (one_minus_pd ** (n - d))
            if prob_d < Decimal("1e-15"):
                continue
            k_crit = _exact_mcnemar_k_crit(d, alpha_d)
            if k_crit < 0:
                continue
            cond_rej = ZERO
            for b in range(0, k_crit + 1):
                cond_rej += Decimal(math.comb(d, b)) * (q**b) * (one_minus_q ** (d - b))
            for b in range(d - k_crit, d + 1):
                if b > k_crit:
                    cond_rej += Decimal(math.comb(d, b)) * (q**b) * (one_minus_q ** (d - b))
            power += prob_d * cond_rej

        return _q4_floor(min(ONE, max(ZERO, power)))


def exact_paired_mcnemar_power(
    n_paired: int,
    delta_p: Decimal,
    *,
    p01_reverse: Decimal = Decimal("0.01"),
    alpha: Decimal = Decimal("0.05"),
) -> Decimal:
    """Compute exact two-sided paired McNemar power in pure Decimal.

    Models paired binary model outcomes over ``n_paired`` matched benchmark cases with
    discordant cell probabilities ``p_10 = delta_p + p01_reverse`` and
    ``p_01 = p01_reverse`` (net accuracy advantage ``p_10 - p_01 = delta_p``).
    Sums exact trinomial probabilities over all ``(d, b)`` pairs where
    ``exact_mcnemar_p_value(b, d - b) <= alpha``.
    """
    n = _validate_strict_int(n_paired, "n_paired", minimum=0)
    if n < 6:
        return Decimal("0.0000")
    dp = to_decimal(delta_p, "delta_p")
    p01 = to_decimal(p01_reverse, "p01_reverse")
    alpha_d = to_decimal(alpha, "alpha")
    return _exact_paired_mcnemar_power_cached(n, dp, p01, alpha_d)


def exact_flip_discrepancy_detection_prob(
    k_repetitions: int,
    *,
    instability_p: Decimal = Decimal("0.10"),
) -> Decimal:
    """Exact probability of observing at least one run-to-run flip across k seeds.

    For a single case with true per-run failure probability ``p``, observing a flip
    across ``k`` i.i.d. seeded runs requires neither all-pass nor all-fail:
    ``P(flip_observed | k, p) = 1 - p^k - (1 - p)^k``.
    Returns ``0.0000`` at ``k=1``, ``0.1800`` at ``k=2``, and ``0.2700`` at ``k=3`` (p=0.10).
    """
    k = _validate_strict_int(k_repetitions, "k_repetitions", minimum=1)
    p = to_decimal(instability_p, "instability_p")
    if p <= ZERO or p >= ONE:
        raise ValueError(f"instability_p must be in (0, 1); got {p}")
    with isolated_decimal_context(prec=40):
        prob = ONE - (p**k) - ((ONE - p) ** k)
        return _q4_floor(max(ZERO, min(ONE, prob)))


# ---------------------------------------------------------------------------
# Exact Per-Model & Per-Plan Pure-Decimal Cost Calculator
# ---------------------------------------------------------------------------


def _select_stratified_cases(
    cases: Sequence[S38CampaignCase],
    target_n: int,
) -> tuple[S38CampaignCase, ...]:
    """Deterministically select ``target_n`` cases balanced across axes/families."""
    if target_n <= 0:
        return ()
    if target_n >= len(cases):
        return tuple(cases)
    # Round-robin across sorted axis/family groups so every failure family is represented
    buckets: dict[str, list[S38CampaignCase]] = {}
    for c in cases:
        buckets.setdefault(c.axis_or_family, []).append(c)
    ordered_keys = sorted(buckets.keys())
    selected: list[S38CampaignCase] = []
    idx = 0
    while len(selected) < target_n:
        added_any = False
        for k in ordered_keys:
            if idx < len(buckets[k]):
                selected.append(buckets[k][idx])
                added_any = True
                if len(selected) == target_n:
                    break
        if not added_any:
            break
        idx += 1
    return tuple(selected)


def evaluate_model_allocation(
    spec: ModelAllocationSpec,
    *,
    live_suite_map: Mapping[str, tuple[S38CampaignCase, ...]],
    schema: Mapping[str, Any],
    usd_to_eur_rate: Decimal = DEFAULT_USD_TO_EUR_RATE,
) -> ModelAllocationCostResult:
    """Compute exact pure-Decimal cost & resolution for one model allocation."""
    # Strict policy gate: blocks gemini-4-neon & deprecated models unconditionally
    base = validate_model_policy(spec.model_id)
    if base.model_id in POLICY_EXCLUDED_MODELS:
        raise ModelAvailabilityError(f"Policy violation: {base.model_id!r} excluded.")

    k = _validate_strict_int(spec.k_repetitions, "k_repetitions", minimum=1)
    max_retries = _validate_strict_int(spec.max_retries, "max_retries", minimum=0)
    if max_retries > 1:
        raise ValueError("BUG-09 policy bounds max_retries to 0 or 1")

    m_l13 = (
        base.max_output_tokens_l1_l3
        if spec.max_output_tokens_l1_l3 is None
        else _validate_strict_int(
            spec.max_output_tokens_l1_l3, "max_output_tokens_l1_l3", minimum=64
        )
    )
    m_l4 = (
        base.max_output_tokens_l4
        if spec.max_output_tokens_l4 is None
        else _validate_strict_int(spec.max_output_tokens_l4, "max_output_tokens_l4", minimum=64)
    )
    tb = (
        base.thinking_budget
        if spec.thinking_budget is None
        else _validate_strict_int(spec.thinking_budget, "thinking_budget", minimum=0)
    )

    profile = ModelProfile(
        model_id=base.model_id,
        status=base.status,
        thinking_capable=base.thinking_capable,
        max_output_tokens_l1_l3=m_l13,
        max_output_tokens_l4=m_l4,
        thinking_budget=tb,
        input_usd_per_1m=base.input_usd_per_1m,
        output_usd_per_1m=base.output_usd_per_1m,
        thinking_usd_per_1m=base.thinking_usd_per_1m,
        input_eur_per_1m=base.input_eur_per_1m,
        output_eur_per_1m=base.output_eur_per_1m,
        note=base.note,
    )
    ledger = BudgetLedger(max_budget_eur=Decimal("1000.00"), usd_to_eur_rate=usd_to_eur_rate)
    retry_mult = Decimal(1 + max_retries)
    k_d = Decimal(k)

    with isolated_decimal_context(prec=40):
        pre_th = (profile.thinking_budget or 0) if profile.thinking_capable else 0
        pre_eur = ledger.estimate_call_eur(
            profile,
            est_input_tokens=32,
            est_output_tokens=16,
            est_thoughts_tokens=pre_th,
        )
        nom_eur = pre_eur
        wc_eur = pre_eur
        nom_calls = 1
        wc_calls = 1
        in_tok_nom = 32
        out_tok_nom = 16
        th_tok_nom = pre_th
        used_counts: dict[str, int] = {}

        for sid in DEFAULT_S38_SUITES:
            n_req = _validate_strict_int(int(spec.suite_counts.get(sid, 0)), f"count[{sid}]")
            avail = live_suite_map[sid]
            if n_req > len(avail):
                raise ValueError(f"Requested {n_req} cases for {sid}, only {len(avail)} live.")
            selected = _select_stratified_cases(avail, n_req)
            used_counts[sid] = len(selected)
            if not selected:
                continue

            one_run_eur = Decimal("0.000000")
            one_in = 0
            one_out = 0
            one_th = 0
            for c in selected:
                req = build_s38_generation_request(
                    profile=profile,
                    case=c,
                    schema=schema,
                    run_idx=0,
                    seed=DEFAULT_BASE_SEED,
                    schema_prompt_on=True,
                )
                ei, eo, et = _estimate_request_tokens(profile, req)
                if spec.token_policy == "compact_verdict_bounded":
                    eo = m_l4 if sid == "L4-v2" else m_l13
                if spec.exact_thinking_cap and profile.thinking_capable:
                    et = profile.thinking_budget or 0
                one_in += ei
                one_out += eo
                one_th += et
                one_run_eur = _q6_ceil(
                    one_run_eur
                    + ledger.estimate_call_eur(
                        profile,
                        est_input_tokens=ei,
                        est_output_tokens=eo,
                        est_thoughts_tokens=et,
                    )
                )

            s_nom_eur = _q6_ceil(one_run_eur * k_d)
            s_wc_eur = _q6_ceil(s_nom_eur * retry_mult)
            nom_eur = _q6_ceil(nom_eur + s_nom_eur)
            wc_eur = _q6_ceil(wc_eur + s_wc_eur)
            nom_calls += len(selected) * k
            wc_calls += len(selected) * k * (1 + max_retries)
            in_tok_nom += one_in * k
            out_tok_nom += one_out * k
            th_tok_nom += one_th * k

        # Optional Swarm-6 new traps add-on pricing (exact same request builder)
        s6_n = _validate_strict_int(spec.include_swarm6_cases, "include_swarm6_cases", minimum=0)
        if s6_n > 0:
            s6_all = build_swarm6_curated_traps()
            if s6_n > len(s6_all):
                raise ValueError(f"Requested {s6_n} Swarm-6 cases, max curated is {len(s6_all)}.")
            s6_sel = s6_all[:s6_n]
            one_run_eur = Decimal("0.000000")
            one_in = 0
            one_out = 0
            one_th = 0
            for trap in s6_sel:
                req = build_generation_request(
                    profile=profile,
                    probe=trap.to_regression_probe(),
                    schema=schema,
                    schema_prompt_on=True,
                )
                ei, eo, et = _estimate_request_tokens(profile, req)
                if spec.token_policy == "compact_verdict_bounded":
                    eo = m_l4
                if spec.exact_thinking_cap and profile.thinking_capable:
                    et = profile.thinking_budget or 0
                one_in += ei
                one_out += eo
                one_th += et
                one_run_eur = _q6_ceil(
                    one_run_eur
                    + ledger.estimate_call_eur(
                        profile,
                        est_input_tokens=ei,
                        est_output_tokens=eo,
                        est_thoughts_tokens=et,
                    )
                )
            s_nom_eur = _q6_ceil(one_run_eur * k_d)
            s_wc_eur = _q6_ceil(s_nom_eur * retry_mult)
            nom_eur = _q6_ceil(nom_eur + s_nom_eur)
            wc_eur = _q6_ceil(wc_eur + s_wc_eur)
            nom_calls += s6_n * k
            wc_calls += s6_n * k * (1 + max_retries)
            in_tok_nom += one_in * k
            out_tok_nom += one_out * k
            th_tok_nom += one_th * k

        total_unique = sum(used_counts.values()) + s6_n
        _, cp95_hi = clopper_pearson_interval(0, total_unique)
        flip_det = exact_flip_discrepancy_detection_prob(k)

    return ModelAllocationCostResult(
        model_id=profile.model_id,
        thinking_capable=profile.thinking_capable,
        token_policy=spec.token_policy,
        k_repetitions=k,
        max_retries=max_retries,
        max_output_tokens_l1_l3=m_l13,
        max_output_tokens_l4=m_l4,
        thinking_budget=tb,
        exact_thinking_cap=spec.exact_thinking_cap,
        suite_counts=used_counts,
        swarm6_cases=s6_n,
        total_unique_cases=total_unique,
        nominal_calls=nom_calls,
        worst_case_calls=wc_calls,
        est_input_tokens_nominal=in_tok_nom,
        est_output_tokens_nominal=out_tok_nom,
        est_thoughts_tokens_nominal=th_tok_nom,
        preflight_cost_eur=pre_eur,
        nominal_cost_eur=nom_eur,
        worst_case_cost_eur=wc_eur,
        cp95_upper_at_0=cp95_hi,
        flip_discrepancy_detect_p10=flip_det,
        supports_pass_pow_3=(k >= 3),
        supports_cochran_q=(k >= 3),
    )


def build_default_s38_candidate_specs() -> tuple[
    tuple[str, str, str, str, bool, bool, tuple[ModelAllocationSpec, ...]], ...
]:
    """Return 1 infeasible 3C_S38 baseline + 8 feasible under-EUR-10.00 S38-Live plans.

    Strictly excludes ``gemini-4-neon`` from every single candidate plan.
    """
    full = dict(FULL_S38_LIVE_COUNTS)
    strat40 = {"L1-v2": 10, "L2-v2": 8, "L3-v2": 10, "L4-v2": 12}
    strat116 = {"L1-v2": 24, "L2-v2": 20, "L3-v2": 24, "L4-v2": 48}
    l4_only = {"L1-v2": 0, "L2-v2": 0, "L3-v2": 0, "L4-v2": 68}

    return (
        (
            "PLAN_00_BASELINE_3C_S38_INFEASIBLE",
            "BASELINE_OVER_BUDGET",
            "Original 3C_S38 Baseline (3 models x 251 cases x k=3, r=1, default 8192 caps)",
            (
                "Reference baseline under the 8192 thinking ceiling on both gemini-3.8-flash "
                "and gemini-4-helium: s38_live_campaign._estimate_request_tokens reserves BOTH "
                "max_out=8192 AND est_thoughts=max(1024, 8192)=8192 (16384 billed tokens/call), "
                "doubled by max_retries=1 across 251x3 calls (~EUR 241.59 worst-case)."
            ),
            False,
            False,
            (
                ModelAllocationSpec("gemini-3.1-flash-lite", full, 3, 1, "s38_default"),
                ModelAllocationSpec("gemini-3.8-flash", full, 3, 1, "s38_default"),
                ModelAllocationSpec("gemini-4-helium", full, 3, 1, "s38_default"),
            ),
        ),
        (
            "PLAN_A1_DEFAULT_ZERO_CODE_L4_FRONTIER",
            "TRACK_A_ZERO_CODE_CHANGE",
            "Zero-Code-Change: 3.1-fl 251 k=3 + 3.8-f L4-24 + 4-helium L4-68 (k=1 r=0, 8192)",
            (
                "Requires ZERO changes to s38_live_campaign.py 8192 thinking ceilings. Delivers "
                "full pass^3 + Cochran Q on gemini-3.1-flash-lite, 24 L4-v2 probes on "
                "gemini-3.8-flash, and full 68-case L4-v2 adversarial probe on gemini-4-helium "
                "strictly under EUR 10.00 worst-case."
            ),
            False,
            False,
            (
                ModelAllocationSpec("gemini-3.1-flash-lite", full, 3, 0, "s38_default"),
                ModelAllocationSpec(
                    "gemini-3.8-flash",
                    {"L1-v2": 0, "L2-v2": 0, "L3-v2": 0, "L4-v2": 24},
                    1,
                    0,
                    "s38_default",
                ),
                ModelAllocationSpec("gemini-4-helium", l4_only, 1, 0, "s38_default"),
            ),
        ),
        (
            "PLAN_A2_DEFAULT_ZERO_CODE_STRAT40",
            "TRACK_A_ZERO_CODE_CHANGE",
            "Zero-Code-Change: 3.1-fl 251 k=3 r=1 + 3.8-f strat-40 + 4-helium strat-40 (8192)",
            (
                "Zero token-cap edits (full 8192 thinking ceilings); covers all four suites "
                "(L1=10, L2=8, L3=10, L4=12) on both gemini-3.8-flash and gemini-4-helium "
                "alongside full k=3 r=1 on gemini-3.1-flash-lite."
            ),
            False,
            False,
            (
                ModelAllocationSpec("gemini-3.1-flash-lite", full, 3, 1, "s38_default"),
                ModelAllocationSpec("gemini-3.8-flash", strat40, 1, 0, "s38_default"),
                ModelAllocationSpec("gemini-4-helium", strat40, 1, 0, "s38_default"),
            ),
        ),
        (
            "PLAN_A3_DEFAULT_R0_STRAT116",
            "TRACK_A_ZERO_CODE_CHANGE",
            "Zero-Cap-Change Fail-Fast (r=0): 3.1-fl 251 k=3 + 3.8-f strat-116 + 4-hel strat-40",
            (
                "Keeps unmodified 8192 default thinking ceilings while setting max_retries=0 "
                "(fail-fast) to unlock n=116 stratified coverage on gemini-3.8-flash and n=40 "
                "on gemini-4-helium alongside full 251 k=3 on gemini-3.1-flash-lite."
            ),
            False,
            False,
            (
                ModelAllocationSpec("gemini-3.1-flash-lite", full, 3, 0, "s38_default"),
                ModelAllocationSpec("gemini-3.8-flash", strat116, 1, 0, "s38_default"),
                ModelAllocationSpec("gemini-4-helium", strat40, 1, 0, "s38_default"),
            ),
        ),
        (
            "PLAN_B1_HYBRID_FULL_N_HELIUM_K1",
            "TRACK_B_BOUNDED_VERDICT",
            (
                "Hybrid Full-N: 3.1-fl default k=3 r=1 + 3.8-f k=3 r=1 (out=512, tb=512) + "
                "4-helium FULL 251 k=1 r=0 (out=512, tb=512)"
            ),
            (
                "Keeps full default caps + r=1 on gemini-3.1-flash-lite while bounding both "
                "thinking models to compact verdict out=512 + exact thinking_budget=512, "
                "achieving FULL n=251 paired McNemar across all 3 models under EUR 10.00."
            ),
            True,
            True,
            (
                ModelAllocationSpec("gemini-3.1-flash-lite", full, 3, 1, "s38_default"),
                ModelAllocationSpec(
                    "gemini-3.8-flash",
                    full,
                    3,
                    1,
                    "compact_verdict_bounded",
                    max_output_tokens_l1_l3=512,
                    max_output_tokens_l4=512,
                    thinking_budget=512,
                    exact_thinking_cap=True,
                ),
                ModelAllocationSpec(
                    "gemini-4-helium",
                    full,
                    1,
                    0,
                    "compact_verdict_bounded",
                    max_output_tokens_l1_l3=512,
                    max_output_tokens_l4=512,
                    thinking_budget=512,
                    exact_thinking_cap=True,
                ),
            ),
        ),
        (
            "PLAN_B2_ALL3_FULL_251_K3_PASS3_OPTIMAL",
            "TRACK_B_BOUNDED_VERDICT",
            (
                "Max Statistical Power: ALL 3 models FULL 251 x k=3 "
                "(pass^3 + Cochran Q; out=512, tb=512)"
            ),
            (
                "Highest total discriminative power under EUR 10.00 worst-case: full 251 cases "
                "at k=3 (pass^3 + Cochran Q + full n=251 McNemar) on ALL THREE models "
                "(3.1-fl r=1, 3.8-f r=0, 4-helium r=0). Requires 10-case BUG-02 truncation pilot."
            ),
            True,
            True,
            (
                ModelAllocationSpec(
                    "gemini-3.1-flash-lite",
                    full,
                    3,
                    1,
                    "compact_verdict_bounded",
                    max_output_tokens_l1_l3=512,
                    max_output_tokens_l4=512,
                ),
                ModelAllocationSpec(
                    "gemini-3.8-flash",
                    full,
                    3,
                    0,
                    "compact_verdict_bounded",
                    max_output_tokens_l1_l3=512,
                    max_output_tokens_l4=512,
                    thinking_budget=512,
                    exact_thinking_cap=True,
                ),
                ModelAllocationSpec(
                    "gemini-4-helium",
                    full,
                    3,
                    0,
                    "compact_verdict_bounded",
                    max_output_tokens_l1_l3=512,
                    max_output_tokens_l4=512,
                    thinking_budget=512,
                    exact_thinking_cap=True,
                ),
            ),
        ),
        (
            "PLAN_B3_HELIUM_TB1024_K2_TRUNCATION_SAFE",
            "TRACK_B_BOUNDED_VERDICT",
            (
                "Truncation-Safe Thinking: 3.1-fl k=3 r=1 + 3.8-f k=3 r=0 (tb=512) + "
                "4-helium FULL 251 k=2 r=0 (tb=1024)"
            ),
            (
                "Preserves original thinking_budget=1024 on gemini-4-helium (minimizing BUG-02 "
                "MAX_TOKENS collapse risk) while delivering full n=251 paired McNemar and k=2 "
                "pass^2 stability on frontier + full k=3 on both fast baselines under EUR 10.00."
            ),
            True,
            True,
            (
                ModelAllocationSpec(
                    "gemini-3.1-flash-lite",
                    full,
                    3,
                    1,
                    "compact_verdict_bounded",
                    max_output_tokens_l1_l3=512,
                    max_output_tokens_l4=512,
                ),
                ModelAllocationSpec(
                    "gemini-3.8-flash",
                    full,
                    3,
                    0,
                    "compact_verdict_bounded",
                    max_output_tokens_l1_l3=512,
                    max_output_tokens_l4=512,
                    thinking_budget=512,
                    exact_thinking_cap=True,
                ),
                ModelAllocationSpec(
                    "gemini-4-helium",
                    full,
                    2,
                    0,
                    "compact_verdict_bounded",
                    max_output_tokens_l1_l3=512,
                    max_output_tokens_l4=512,
                    thinking_budget=1024,
                    exact_thinking_cap=True,
                ),
            ),
        ),
        (
            "PLAN_B4_FULL_S38_PLUS_SWARM6_311_CASES",
            "TRACK_B_BOUNDED_VERDICT",
            (
                "S38 + Swarm-6 Extension (311 cases): 3.1-fl k=3 r=1 + 3.8-f k=3 r=0 + "
                "4-helium k=2 r=0 (out=512, tb=512)"
            ),
            (
                "Executes ALL 251 S38 cases PLUS ALL 60 Swarm-6 new traps (311 total cases) "
                "across all 3 models (k=3 r=1 on 3.1-fl; k=3 r=0 on 3.8-f; k=2 r=0 on 4-helium) "
                "strictly under EUR 10.00 worst-case (CP95_hi=0.0118 across 311 cases)."
            ),
            True,
            True,
            (
                ModelAllocationSpec(
                    "gemini-3.1-flash-lite",
                    full,
                    3,
                    1,
                    "compact_verdict_bounded",
                    max_output_tokens_l1_l3=512,
                    max_output_tokens_l4=512,
                    include_swarm6_cases=FULL_SWARM6_CURATED_TOTAL,
                ),
                ModelAllocationSpec(
                    "gemini-3.8-flash",
                    full,
                    3,
                    0,
                    "compact_verdict_bounded",
                    max_output_tokens_l1_l3=512,
                    max_output_tokens_l4=512,
                    thinking_budget=512,
                    exact_thinking_cap=True,
                    include_swarm6_cases=FULL_SWARM6_CURATED_TOTAL,
                ),
                ModelAllocationSpec(
                    "gemini-4-helium",
                    full,
                    2,
                    0,
                    "compact_verdict_bounded",
                    max_output_tokens_l1_l3=512,
                    max_output_tokens_l4=512,
                    thinking_budget=512,
                    exact_thinking_cap=True,
                    include_swarm6_cases=FULL_SWARM6_CURATED_TOTAL,
                ),
            ),
        ),
        (
            "PLAN_C1_THREE_TIER_NON_THINKING_DEFAULT_K3",
            "TRACK_C_ZERO_THINKING_RISK",
            "3-Tier Default Caps: 3.1-fl + 3.5-fl full 251 k=3 r=1 + 3.8-f strat-116 k=1 r=0",
            (
                "Evaluates both non-thinking model tiers with unmodified s38_default caps and "
                "full k=3 r=1 retry resilience plus n=116 stratified coverage on gemini-3.8-flash "
                "at its unmodified 8192 thinking ceiling."
            ),
            False,
            False,
            (
                ModelAllocationSpec("gemini-3.1-flash-lite", full, 3, 1, "s38_default"),
                ModelAllocationSpec("gemini-3.5-flash-lite", full, 3, 1, "s38_default"),
                ModelAllocationSpec("gemini-3.8-flash", strat116, 1, 0, "s38_default"),
            ),
        ),
    )


def evaluate_s38_budget_matrix(
    *,
    budget_cap_eur: Decimal = STRICT_S38_BUDGET_CAP_EUR,
    usd_to_eur_rate: Decimal = DEFAULT_USD_TO_EUR_RATE,
    repo_root: Path | None = None,
) -> dict[str, Any]:
    """Compute the full pure-Decimal S38-Live under-EUR-10.00 optimization matrix."""
    cap = to_decimal(budget_cap_eur, "budget_cap_eur")
    fx = to_decimal(usd_to_eur_rate, "usd_to_eur_rate")
    if cap <= ZERO:
        raise ValueError(f"budget_cap_eur must be > 0; got {cap}")

    raw_suites = load_s38_suite_cases()
    live_suite_map: dict[str, tuple[S38CampaignCase, ...]] = {}
    for sid, cases in raw_suites.items():
        live, _ = _split_evaluable_cases(
            cases,
            evidence_mode=EvidenceMode.LIVE_API_HTTP,
            allow_output_replay_harness=False,
            skip_output_replay_in_live=True,
        )
        live_suite_map[sid] = live
    schema = load_compact_verdict_schema(repo_root)

    raw_plans: list[S38PlanEvaluation] = []
    for (
        plan_id,
        track,
        title,
        rationale,
        req_cap_update,
        pilot_req,
        alloc_specs,
    ) in build_default_s38_candidate_specs():
        alloc_results = tuple(
            evaluate_model_allocation(
                sp,
                live_suite_map=live_suite_map,
                schema=schema,
                usd_to_eur_rate=fx,
            )
            for sp in alloc_specs
        )
        # Double-check hard policy exclusion of gemini-4-neon
        for ar in alloc_results:
            if ar.model_id in POLICY_EXCLUDED_MODELS:
                raise ModelAvailabilityError(f"Policy breach: {ar.model_id} in {plan_id}")

        with isolated_decimal_context(prec=40):
            tot_nom_calls = sum(a.nominal_calls for a in alloc_results)
            tot_wc_calls = sum(a.worst_case_calls for a in alloc_results)
            tot_nom_eur = _q6_ceil(sum((a.nominal_cost_eur for a in alloc_results), ZERO))
            tot_wc_eur = _q6_ceil(sum((a.worst_case_cost_eur for a in alloc_results), ZERO))
            feasible = tot_wc_eur <= cap
            headroom = _q6_floor(cap - tot_wc_eur)

            by_id = {a.model_id: a for a in alloc_results}
            fast_a = by_id.get("gemini-3.1-flash-lite")
            fast_b = by_id.get("gemini-3.8-flash")
            frontier = by_id.get("gemini-4-helium")

            n_fast_pair = (
                min(fast_a.total_unique_cases, fast_b.total_unique_cases)
                if (fast_a and fast_b)
                else 0
            )
            n_front_pair = (
                min(fast_b.total_unique_cases, frontier.total_unique_cases)
                if (fast_b and frontier)
                else 0
            )

            _, cp_fast = (
                clopper_pearson_interval(0, n_fast_pair)
                if n_fast_pair > 0
                else (ZERO, _q4_ceil(ONE))
            )
            _, cp_front = (
                clopper_pearson_interval(0, n_front_pair)
                if n_front_pair > 0
                else (ZERO, _q4_ceil(ONE))
            )
            min_d_fast = (
                _q4_ceil(Decimal(6) / Decimal(n_fast_pair)) if n_fast_pair >= 6 else _q4_ceil(ONE)
            )
            min_d_front = (
                _q4_ceil(Decimal(6) / Decimal(n_front_pair)) if n_front_pair >= 6 else _q4_ceil(ONE)
            )

            p05_fast = exact_paired_mcnemar_power(n_fast_pair, Decimal("0.05"))
            p10_fast = exact_paired_mcnemar_power(n_fast_pair, Decimal("0.10"))
            p15_fast = exact_paired_mcnemar_power(n_fast_pair, Decimal("0.15"))
            p05_front = exact_paired_mcnemar_power(n_front_pair, Decimal("0.05"))
            p10_front = exact_paired_mcnemar_power(n_front_pair, Decimal("0.10"))
            p15_front = exact_paired_mcnemar_power(n_front_pair, Decimal("0.15"))

            # Normalized k-stability score: mean(flip_detect(k) / flip_detect(3)) across models
            k3_ref = exact_flip_discrepancy_detection_prob(3)
            k_stab = _q4_floor(
                sum((a.flip_discrepancy_detect_p10 / k3_ref for a in alloc_results), ZERO)
                / Decimal(len(alloc_results))
            )

            # Transparent 4-component composite discriminative power score in [0, 1]
            # Weights: 0.30 CP95 resolution + 0.30 McNemar power (delta=0.10) +
            #          0.25 k-stability + 0.15 frontier & Swarm-6 breadth
            cp_res = (
                (ONE - cp_fast) * Decimal("0.50") + (ONE - cp_front) * Decimal("0.50")
                if frontier is not None
                else (ONE - cp_fast) * Decimal("0.50")
            )
            mcn_comp = (p10_fast + p10_front) * Decimal("0.50")
            has_frontier_d = ONE if frontier is not None else ZERO
            frontier_suite_frac = (
                Decimal(sum(1 for cnt in frontier.suite_counts.values() if cnt > 0))
                / Decimal(len(DEFAULT_S38_SUITES))
                if frontier is not None
                else ZERO
            )
            swarm6_bonus = (
                Decimal("0.20")
                if any(a.swarm6_cases >= FULL_SWARM6_CURATED_TOTAL for a in alloc_results)
                else ZERO
            )
            breadth = min(
                ONE,
                has_frontier_d * Decimal("0.40")
                + frontier_suite_frac * Decimal("0.40")
                + swarm6_bonus,
            )

            disc_power = _q4_floor(
                Decimal("0.30") * cp_res
                + Decimal("0.30") * mcn_comp
                + Decimal("0.25") * k_stab
                + Decimal("0.15") * breadth
            )
            power_per_eur = (
                _q4_floor(disc_power / tot_wc_eur) if tot_wc_eur > ZERO else Decimal("0.0000")
            )

        raw_plans.append(
            S38PlanEvaluation(
                plan_id=plan_id,
                track=track,
                title=title,
                engineering_rationale=rationale,
                requires_token_cap_update=req_cap_update,
                truncation_pilot_required=pilot_req,
                model_allocations=alloc_results,
                total_nominal_calls=tot_nom_calls,
                total_worst_case_calls=tot_wc_calls,
                total_nominal_cost_eur=tot_nom_eur,
                total_worst_case_cost_eur=tot_wc_eur,
                budget_cap_eur=_q6_floor(cap),
                feasible_under_cap=feasible,
                headroom_eur=headroom,
                paired_n_fast_models=n_fast_pair,
                paired_n_frontier_vs_fast=n_front_pair,
                cp95_upper_0_fast=cp_fast,
                cp95_upper_0_frontier=cp_front,
                mcnemar_min_detectable_delta_c0_fast=min_d_fast,
                mcnemar_min_detectable_delta_c0_frontier=min_d_front,
                mcnemar_power_d05_fast=p05_fast,
                mcnemar_power_d10_fast=p10_fast,
                mcnemar_power_d15_fast=p15_fast,
                mcnemar_power_d05_frontier=p05_front,
                mcnemar_power_d10_frontier=p10_front,
                mcnemar_power_d15_frontier=p15_front,
                k_stability_score=k_stab,
                discriminative_power_score=disc_power,
                power_per_worst_case_eur=power_per_eur,
                pareto_optimal_under_cap=False,
            )
        )

    # Compute Pareto-optimal frontier strictly among feasible plans
    # Objective: maximize discriminative_power_score AND minimize total_worst_case_cost_eur
    feasible_plans = [p for p in raw_plans if p.feasible_under_cap]
    pareto_ids: set[str] = set()
    for cand in feasible_plans:
        dominated = any(
            (
                other.plan_id != cand.plan_id
                and other.discriminative_power_score >= cand.discriminative_power_score
                and other.total_worst_case_cost_eur <= cand.total_worst_case_cost_eur
                and (
                    other.discriminative_power_score > cand.discriminative_power_score
                    or other.total_worst_case_cost_eur < cand.total_worst_case_cost_eur
                )
            )
            for other in feasible_plans
        )
        if not dominated:
            pareto_ids.add(cand.plan_id)

    final_plans = tuple(
        S38PlanEvaluation(
            **{
                **p.__dict__,
                "pareto_optimal_under_cap": (p.plan_id in pareto_ids),
            }
        )
        for p in raw_plans
    )

    feasible_final = [p for p in final_plans if p.feasible_under_cap]
    best_total_power = (
        max(
            feasible_final,
            key=lambda x: (x.discriminative_power_score, -x.total_worst_case_cost_eur),
        )
        if feasible_final
        else None
    )
    best_power_per_eur = (
        max(
            feasible_final,
            key=lambda x: (x.power_per_worst_case_eur, x.discriminative_power_score),
        )
        if feasible_final
        else None
    )
    zero_code_feasible = [p for p in feasible_final if not p.requires_token_cap_update]
    best_zero_code = (
        max(
            zero_code_feasible,
            key=lambda x: (x.discriminative_power_score, -x.total_worst_case_cost_eur),
        )
        if zero_code_feasible
        else None
    )

    payload: dict[str, Any] = {
        "schema_version": OPTIMIZER_SCHEMA_VERSION,
        "compliance_notice": COMPLIANCE_NOTICE,
        "budget_ceiling_eur": str(_q6_floor(cap)),
        "usd_to_eur_rate": str(fx),
        "fx_rate_status": "ASSUMPTION_PINNED_FROM_LIVE_EXTERNAL_AUDIT",
        "policy_excluded_models": sorted(POLICY_EXCLUDED_MODELS),
        "baseline_3c_s38_diagnosis": {
            "gemini_4_helium_k3_r1_nominal_eur": str(
                next(
                    m.nominal_cost_eur
                    for m in final_plans[0].model_allocations
                    if m.model_id == "gemini-4-helium"
                )
            ),
            "gemini_4_helium_k3_r1_worst_case_eur": str(
                next(
                    m.worst_case_cost_eur
                    for m in final_plans[0].model_allocations
                    if m.model_id == "gemini-4-helium"
                )
            ),
            "grand_3model_nominal_eur": str(final_plans[0].total_nominal_cost_eur),
            "grand_3model_worst_case_eur": str(final_plans[0].total_worst_case_cost_eur),
            "root_cause": (
                "s38_live_campaign._estimate_request_tokens reserves BOTH max_out (8192) "
                "AND est_thoughts = max(thinking_budget=1024, max_out) = 8192 for thinking "
                "models (gemini-3.8-flash and gemini-4-helium; 16384 billed tokens/call), "
                "doubled by max_retries=1 across 251x3 calls."
            ),
        },
        "scoring_methodology": {
            "formula": (
                "discriminative_power_score = 0.30 * cp95_resolution + "
                "0.30 * mean_mcnemar_power_delta10 + 0.25 * k_stability_score + "
                "0.15 * frontier_and_swarm6_breadth"
            ),
            "mcnemar_assumption": "Exact two-sided McNemar, alpha=0.05, reverse-flip p01=0.01",
            "k_stability_assumption": "Single-case flip-observation prob 1-p^k-(1-p)^k at p=0.10",
            "tie_breaking": (
                "Higher discriminative_power_score, then lower total_worst_case_cost_eur"
            ),
        },
        "recommendations": {
            "best_total_discriminative_power_under_10eur": (
                best_total_power.plan_id if best_total_power is not None else None
            ),
            "best_power_per_eur_under_10eur": (
                best_power_per_eur.plan_id if best_power_per_eur is not None else None
            ),
            "best_zero_code_change_under_10eur": (
                best_zero_code.plan_id if best_zero_code is not None else None
            ),
            "pareto_optimal_plan_ids": sorted(pareto_ids),
        },
        "feasible_plan_count": len(feasible_final),
        "total_plan_count": len(final_plans),
        "plans": [p.to_dict() for p in final_plans],
    }
    payload["matrix_jcs_sha256"] = sha256_jcs(payload)
    return payload


def export_s38_budget_matrix_json(
    output_path: Path,
    *,
    budget_cap_eur: Decimal = STRICT_S38_BUDGET_CAP_EUR,
    usd_to_eur_rate: Decimal = DEFAULT_USD_TO_EUR_RATE,
    repo_root: Path | None = None,
) -> dict[str, Any]:
    """Generate and persist the pure-Decimal S38 under-EUR-10.00 matrix JSON."""
    payload = evaluate_s38_budget_matrix(
        budget_cap_eur=budget_cap_eur,
        usd_to_eur_rate=usd_to_eur_rate,
        repo_root=repo_root,
    )
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return payload
