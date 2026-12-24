"""Pure-Decimal Multi-Seed Stability Harness, Cochran's Q / Exact McNemar & Pareto Selector.

Addresses the post-S37 Live statistical instability findings strictly inside
``evidence-benchmarks`` (zero ``float``, zero ``evidence_*`` imports, zero network in CI):

  - Separates optimistic ``pass@k`` (at least one clean run out of k) from strict
    safety-critical ``pass^k`` (total consistency across all k runs), demonstrating how a
    single regression flip (e.g., ``gemini-3.8-flash`` L3 B1-25 ``URUP 0.0000 -> 0.0588``)
    collapses suite-level ``pass^k`` to ``0.0000``.
  - Computes per-case flip rates (ever-flipped, adjacent transitions, pairwise disagreement,
    directional regression vs. recovery counts).
  - Implements exact pure-Decimal McNemar two-sided test (for K=2 matched runs) and
    Cochran's Q test with high-precision pure-Decimal chi-square survival probabilities
    (for K >= 2 matched binary runs) to distinguish real regressions/recoveries from noise.
  - Evaluates a conjunctive multi-objective Pareto frontier selector
    (``URUP_total == 0``, ``pass^3 == 1``, ``clean_cov >= 0.90``, ``truncation <= 0.02``,
    minimizing ``EUR / 100 cases``) over the verified Run 1, Run 2, and S37 Live records
    without ever promoting a failing candidate when zero models clear all gates.

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import math
from collections.abc import Sequence
from dataclasses import dataclass
from decimal import ROUND_CEILING, ROUND_FLOOR, Decimal
from typing import Any

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.decimal_stats import (
    HALF,
    ONE,
    TWO,
    ZERO,
    CaseEvaluationRecord,
    ConjunctiveGateConfig,
    EvidenceMode,
    clopper_pearson_interval,
    compute_coupled_metrics,
    evaluate_conjunctive_gate,
    exact_mcnemar_p_value,
    isolated_decimal_context,
    parse_evidence_mode,
    to_decimal,
)
from evidence_benchmarks.decimal_stats import (
    _case_loss as _record_case_loss,
)
from evidence_benchmarks.provenance import sha256_jcs

PI_DEC = Decimal("3.14159265358979323846264338327950288419716939937510")
FOUR = Decimal("4")
HUNDRED = Decimal("100")


def _clean_zero(val: Decimal) -> Decimal:
    return Decimal("0").quantize(val, rounding=ROUND_FLOOR) if val == ZERO else val


def _q4(val: Decimal, rounding: str = ROUND_FLOOR) -> Decimal:
    return _clean_zero(val.quantize(Decimal("0.0001"), rounding=rounding))


def _q4_floor(val: Decimal) -> Decimal:
    return _clean_zero(val.quantize(Decimal("0.0001"), rounding=ROUND_FLOOR))


def _q4_ceil(val: Decimal) -> Decimal:
    return _clean_zero(val.quantize(Decimal("0.0001"), rounding=ROUND_CEILING))


def _validate_strict_int(value: int, name: str, *, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be strict int; got {type(value).__name__}")
    if value < minimum:
        raise ValueError(f"{name} must be >= {minimum}; got {value}")
    return value


def _validate_strict_bool_seq(seq: Sequence[bool], name: str) -> tuple[bool, ...]:
    out: list[bool] = []
    for idx, item in enumerate(seq):
        if not isinstance(item, bool):
            raise TypeError(
                f"{name}[{idx}] must be strict bool; got {type(item).__name__} ({item!r})"
            )
        out.append(item)
    return tuple(out)


def _gamma_half_int(two_a: int) -> Decimal:
    """Compute exact Gamma(two_a / 2) in pure Decimal for positive integer ``two_a``."""
    _validate_strict_int(two_a, "two_a", minimum=1)
    if two_a % 2 == 0:
        m = two_a // 2
        acc = ONE
        for i in range(2, m):
            acc *= Decimal(i)
        return acc
    m = (two_a - 1) // 2
    num = ONE
    for i in range(1, 2 * m + 1):
        num *= Decimal(i)
    den = FOUR**m
    for i in range(2, m + 1):
        den *= Decimal(i)
    return (num / den) * PI_DEC.sqrt()


def chi2_survival_decimal(q_stat: Decimal, df: int) -> Decimal:
    """Compute upper-tail chi-square survival probability P(chi2_df >= q_stat) in pure Decimal.

    Uses the regularized incomplete gamma series for x < a + 1 and Lentz's continued fraction
    for x >= a + 1 inside an isolated 50-digit Decimal context (matches scipy.stats.chi2.sf
    to < 1e-12 before 4-decimal quantization).
    """
    _validate_strict_int(df, "df", minimum=1)
    q_d = to_decimal(q_stat, "q_stat")
    if q_d < ZERO:
        raise ValueError(f"q_stat must be >= 0; got {q_d}")
    if q_d == ZERO:
        return Decimal("1.0000")

    with isolated_decimal_context(prec=50):
        a = Decimal(df) / TWO
        x = q_d / TWO
        g_a = _gamma_half_int(df)
        log_pref = -x + a * x.ln() - g_a.ln()
        if x < a + ONE:
            ap = a
            term = ONE / a
            total = term
            for _ in range(600):
                ap += ONE
                term *= x / ap
                total += term
                if abs(term) < abs(total) * Decimal("1e-35"):
                    break
            p_lower = total * log_pref.exp()
            q_upper = max(ZERO, min(ONE, ONE - p_lower))
        else:
            fpmin = Decimal("1e-40")
            b = x + ONE - a
            c = ONE / fpmin
            d = ONE / b
            h = d
            for i in range(1, 600):
                i_d = Decimal(i)
                an = -i_d * (i_d - a)
                b += TWO
                d = an * d + b
                if abs(d) < fpmin:
                    d = fpmin
                c = b + an / c
                if abs(c) < fpmin:
                    c = fpmin
                d = ONE / d
                delta = d * c
                h *= delta
                if abs(delta - ONE) < Decimal("1e-35"):
                    break
            q_upper = max(ZERO, min(ONE, log_pref.exp() * h))
        return _q4(q_upper)


# ---------------------------------------------------------------------------
# pass@k vs pass^k estimators (pure Decimal, exact combinatorial + plug-in)
# ---------------------------------------------------------------------------


def pass_at_k_unbiased(n_runs: int, c_pass: int, k: int) -> Decimal:
    """Unbiased combinatorial estimator for pass@k = 1 - C(n - c, k) / C(n, k) in pure Decimal."""
    _validate_strict_int(n_runs, "n_runs", minimum=1)
    _validate_strict_int(c_pass, "c_pass", minimum=0)
    _validate_strict_int(k, "k", minimum=1)
    if c_pass > n_runs:
        raise ValueError(f"c_pass ({c_pass}) cannot exceed n_runs ({n_runs})")
    if k > n_runs:
        raise ValueError(f"Unbiased pass@k requires k <= n_runs; got k={k}, n_runs={n_runs}")
    if n_runs - c_pass < k:
        return Decimal("1.0000")
    with isolated_decimal_context(prec=40):
        fail_all_k = Decimal(math.comb(n_runs - c_pass, k)) / Decimal(math.comb(n_runs, k))
        return _q4_floor(ONE - fail_all_k)


def pass_pow_k_unbiased(n_runs: int, c_pass: int, k: int) -> Decimal:
    """Unbiased combinatorial estimator for pass^k = C(c, k) / C(n, k) in pure Decimal.

    Measures total consistency across k independent trials (tau-bench style):
    if k == n_runs, a single failing run drives pass^k straight to 0.0000.
    """
    _validate_strict_int(n_runs, "n_runs", minimum=1)
    _validate_strict_int(c_pass, "c_pass", minimum=0)
    _validate_strict_int(k, "k", minimum=1)
    if c_pass > n_runs:
        raise ValueError(f"c_pass ({c_pass}) cannot exceed n_runs ({n_runs})")
    if k > n_runs:
        raise ValueError(f"Unbiased pass^k requires k <= n_runs; got k={k}, n_runs={n_runs}")
    if c_pass < k:
        return Decimal("0.0000")
    with isolated_decimal_context(prec=40):
        all_k_pass = Decimal(math.comb(c_pass, k)) / Decimal(math.comb(n_runs, k))
        return _q4_floor(all_k_pass)


def pass_at_k_plugin(n_runs: int, c_pass: int, k: int) -> Decimal:
    """Plug-in estimator 1 - (1 - c/n)^k in pure Decimal (defined for any k >= 1)."""
    _validate_strict_int(n_runs, "n_runs", minimum=1)
    _validate_strict_int(c_pass, "c_pass", minimum=0)
    _validate_strict_int(k, "k", minimum=1)
    if c_pass > n_runs:
        raise ValueError(f"c_pass ({c_pass}) cannot exceed n_runs ({n_runs})")
    with isolated_decimal_context(prec=40):
        p = Decimal(c_pass) / Decimal(n_runs)
        return _q4_floor(ONE - (ONE - p) ** k)


def pass_pow_k_plugin(n_runs: int, c_pass: int, k: int) -> Decimal:
    """Plug-in total consistency estimator (c/n)^k in pure Decimal (defined for any k >= 1)."""
    _validate_strict_int(n_runs, "n_runs", minimum=1)
    _validate_strict_int(c_pass, "c_pass", minimum=0)
    _validate_strict_int(k, "k", minimum=1)
    if c_pass > n_runs:
        raise ValueError(f"c_pass ({c_pass}) cannot exceed n_runs ({n_runs})")
    with isolated_decimal_context(prec=40):
        p = Decimal(c_pass) / Decimal(n_runs)
        return _q4_floor(p**k)


# ---------------------------------------------------------------------------
# Exact McNemar & Cochran's Q (pure Decimal)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ExactMcNemarRegressionResult:
    """Paired 2-run exact McNemar regression detector in pure Decimal."""

    n_cases: int
    both_pass: int
    both_fail: int
    b_regressions_pass_to_fail: int
    c_recoveries_fail_to_pass: int
    discordant_total: int
    baseline_pass_rate: Decimal
    candidate_pass_rate: Decimal
    net_pass_rate_delta: Decimal
    exact_two_sided_p_value: Decimal
    cochran_q_equivalent: Decimal
    significant_at_alpha: bool
    alpha: Decimal
    verdict: str
    compliance_notice: str = COMPLIANCE_NOTICE

    def to_dict(self) -> dict[str, Any]:
        return {
            "compliance_notice": self.compliance_notice,
            "n_cases": self.n_cases,
            "both_pass": self.both_pass,
            "both_fail": self.both_fail,
            "b_regressions_pass_to_fail": self.b_regressions_pass_to_fail,
            "c_recoveries_fail_to_pass": self.c_recoveries_fail_to_pass,
            "discordant_total": self.discordant_total,
            "baseline_pass_rate": str(self.baseline_pass_rate),
            "candidate_pass_rate": str(self.candidate_pass_rate),
            "net_pass_rate_delta": str(self.net_pass_rate_delta),
            "exact_two_sided_p_value": str(self.exact_two_sided_p_value),
            "cochran_q_equivalent": str(self.cochran_q_equivalent),
            "significant_at_alpha": self.significant_at_alpha,
            "alpha": str(self.alpha),
            "verdict": self.verdict,
        }


def compute_exact_mcnemar_regression(
    baseline_outcomes: Sequence[bool],
    candidate_outcomes: Sequence[bool],
    *,
    alpha: Decimal = Decimal("0.05"),
) -> ExactMcNemarRegressionResult:
    """Detect regressions or recoveries across 2 matched runs via pure-Decimal McNemar."""
    base = _validate_strict_bool_seq(baseline_outcomes, "baseline_outcomes")
    cand = _validate_strict_bool_seq(candidate_outcomes, "candidate_outcomes")
    if len(base) != len(cand) or not base:
        raise ValueError("baseline_outcomes and candidate_outcomes must be non-empty equal length")
    alpha_d = to_decimal(alpha, "alpha")
    if alpha_d <= ZERO or alpha_d >= ONE:
        raise ValueError(f"alpha must be in (0, 1); got {alpha_d}")

    both_pass = both_fail = b_reg = c_rec = 0
    for b_ok, c_ok in zip(base, cand, strict=True):
        if b_ok and c_ok:
            both_pass += 1
        elif (not b_ok) and (not c_ok):
            both_fail += 1
        elif b_ok and (not c_ok):
            b_reg += 1
        else:
            c_rec += 1

    n = len(base)
    disc = b_reg + c_rec
    p_exact = exact_mcnemar_p_value(b_reg, c_rec)
    with isolated_decimal_context(prec=40):
        n_d = Decimal(n)
        base_rate = _q4(Decimal(both_pass + b_reg) / n_d)
        cand_rate = _q4(Decimal(both_pass + c_rec) / n_d)
        delta = _q4(Decimal(c_rec - b_reg) / n_d)
        q_eq = (
            _q4(Decimal((b_reg - c_rec) ** 2) / Decimal(disc), rounding=ROUND_CEILING)
            if disc > 0
            else Decimal("0.0000")
        )

    sig = p_exact < alpha_d
    if sig and b_reg > c_rec:
        verdict = "statistically_significant_regression"
    elif sig and c_rec > b_reg:
        verdict = "statistically_significant_improvement"
    elif b_reg > c_rec:
        verdict = "unpowered_regression_warning"
    elif c_rec > b_reg:
        verdict = "unpowered_improvement_signal"
    else:
        verdict = "no_directional_difference"

    return ExactMcNemarRegressionResult(
        n_cases=n,
        both_pass=both_pass,
        both_fail=both_fail,
        b_regressions_pass_to_fail=b_reg,
        c_recoveries_fail_to_pass=c_rec,
        discordant_total=disc,
        baseline_pass_rate=base_rate,
        candidate_pass_rate=cand_rate,
        net_pass_rate_delta=delta,
        exact_two_sided_p_value=p_exact,
        cochran_q_equivalent=q_eq,
        significant_at_alpha=sig,
        alpha=alpha_d,
        verdict=verdict,
    )


@dataclass(frozen=True)
class CochranQResult:
    """Pure-Decimal Cochran's Q test across K >= 2 matched binary runs over N cases."""

    k_runs: int
    n_cases: int
    discordant_cases: int
    run_pass_counts: tuple[int, ...]
    q_statistic: Decimal
    df: int
    p_value_chi2: Decimal
    significant_at_alpha: bool
    alpha: Decimal
    mcnemar_exact_b: int | None
    mcnemar_exact_c: int | None
    mcnemar_exact_p_value: Decimal | None
    direction: str
    compliance_notice: str = COMPLIANCE_NOTICE

    def to_dict(self) -> dict[str, Any]:
        return {
            "compliance_notice": self.compliance_notice,
            "k_runs": self.k_runs,
            "n_cases": self.n_cases,
            "discordant_cases": self.discordant_cases,
            "run_pass_counts": list(self.run_pass_counts),
            "q_statistic": str(self.q_statistic),
            "df": self.df,
            "p_value_chi2": str(self.p_value_chi2),
            "significant_at_alpha": self.significant_at_alpha,
            "alpha": str(self.alpha),
            "mcnemar_exact_b": self.mcnemar_exact_b,
            "mcnemar_exact_c": self.mcnemar_exact_c,
            "mcnemar_exact_p_value": (
                str(self.mcnemar_exact_p_value) if self.mcnemar_exact_p_value is not None else None
            ),
            "direction": self.direction,
        }


def compute_cochrans_q(
    run_outcomes: Sequence[Sequence[bool]],
    *,
    alpha: Decimal = Decimal("0.05"),
) -> CochranQResult:
    """Compute exact pure-Decimal Cochran's Q statistic and chi-square p-value for K >= 2 runs.

    ``run_outcomes`` is a K x N matrix where ``run_outcomes[j][i]`` is ``True`` iff case ``i``
    passed in run ``j``. For K == 2, also attaches exact two-sided McNemar counts and p-value.
    """
    k_runs = len(run_outcomes)
    if k_runs < 2:
        raise ValueError(f"Cochran's Q requires K >= 2 matched runs; got {k_runs}")
    alpha_d = to_decimal(alpha, "alpha")
    if alpha_d <= ZERO or alpha_d >= ONE:
        raise ValueError(f"alpha must be in (0, 1); got {alpha_d}")

    validated = [
        _validate_strict_bool_seq(seq, f"run_outcomes[{j}]") for j, seq in enumerate(run_outcomes)
    ]
    n_cases = len(validated[0])
    if n_cases == 0:
        raise ValueError("Cochran's Q requires N >= 1 cases")
    for j, seq in enumerate(validated):
        if len(seq) != n_cases:
            raise ValueError(f"Run {j} has {len(seq)} cases, expected {n_cases}")

    col_totals = [sum(1 for x in seq if x) for seq in validated]
    row_totals = [sum(1 for j in range(k_runs) if validated[j][i]) for i in range(n_cases)]
    discordant_cases = sum(1 for row_sum in row_totals if 0 < row_sum < k_runs)

    mcn_b: int | None = None
    mcn_c: int | None = None
    mcn_p: Decimal | None = None
    if k_runs == 2:
        mcn_b = sum(1 for i in range(n_cases) if validated[0][i] and not validated[1][i])
        mcn_c = sum(1 for i in range(n_cases) if (not validated[0][i]) and validated[1][i])
        mcn_p = exact_mcnemar_p_value(mcn_b, mcn_c)

    df = k_runs - 1
    with isolated_decimal_context(prec=40):
        k_d = Decimal(k_runs)
        sum_c = Decimal(sum(col_totals))
        sum_c_sq = Decimal(sum(c * c for c in col_totals))
        sum_l = Decimal(sum(row_totals))
        sum_l_sq = Decimal(sum(r * r for r in row_totals))
        denom = k_d * sum_l - sum_l_sq
        if denom == ZERO:
            q_stat = Decimal("0.0000")
            p_chi2 = Decimal("1.0000")
        else:
            numer = Decimal(k_runs - 1) * (k_d * sum_c_sq - sum_c * sum_c)
            q_raw = numer / denom
            q_stat = _q4(max(ZERO, q_raw), rounding=ROUND_CEILING)
            p_chi2 = chi2_survival_decimal(q_raw, df)

    effective_p = mcn_p if (k_runs == 2 and mcn_p is not None) else p_chi2
    sig = effective_p < alpha_d
    if discordant_cases == 0:
        direction = "unanimous_stable"
    elif col_totals[-1] < col_totals[0]:
        direction = "regression"
    elif col_totals[-1] > col_totals[0]:
        direction = "improvement"
    elif min(col_totals) < col_totals[0] or max(col_totals) > col_totals[0]:
        direction = "non_monotonic_drift"
    else:
        direction = "symmetric_oscillation"

    return CochranQResult(
        k_runs=k_runs,
        n_cases=n_cases,
        discordant_cases=discordant_cases,
        run_pass_counts=tuple(col_totals),
        q_statistic=q_stat,
        df=df,
        p_value_chi2=p_chi2,
        significant_at_alpha=sig,
        alpha=alpha_d,
        mcnemar_exact_b=mcn_b,
        mcnemar_exact_c=mcn_c,
        mcnemar_exact_p_value=mcn_p,
        direction=direction,
    )


# ---------------------------------------------------------------------------
# Multi-Run Stability Evaluation (pass@k vs pass^k + per-case flip rates)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CaseFlipSummary:
    """Per-case multi-run stability and flip summary in pure Decimal."""

    case_id: str
    n_runs: int
    pass_count: int
    fail_count: int
    ever_flipped: bool
    adjacent_flip_count: int
    adjacent_flip_rate: Decimal
    pairwise_disagreement_rate: Decimal
    regression_flips: int
    recovery_flips: int
    pass_at_k_unbiased: dict[int, Decimal]
    pass_pow_k_unbiased: dict[int, Decimal]
    pass_pow_k_plugin: dict[int, Decimal]

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "n_runs": self.n_runs,
            "pass_count": self.pass_count,
            "fail_count": self.fail_count,
            "ever_flipped": self.ever_flipped,
            "adjacent_flip_count": self.adjacent_flip_count,
            "adjacent_flip_rate": str(self.adjacent_flip_rate),
            "pairwise_disagreement_rate": str(self.pairwise_disagreement_rate),
            "regression_flips": self.regression_flips,
            "recovery_flips": self.recovery_flips,
            "pass_at_k_unbiased": {str(k): str(v) for k, v in self.pass_at_k_unbiased.items()},
            "pass_pow_k_unbiased": {str(k): str(v) for k, v in self.pass_pow_k_unbiased.items()},
            "pass_pow_k_plugin": {str(k): str(v) for k, v in self.pass_pow_k_plugin.items()},
        }


@dataclass(frozen=True)
class MultiRunStabilityReport:
    """Complete multi-seed stability report contrasting pass@k vs pass^k with Cochran's Q."""

    model_id: str
    suite_id: str
    evidence_mode: EvidenceMode
    run_labels: tuple[str, ...]
    n_runs: int
    n_cases: int
    k_values: tuple[int, ...]
    case_pass_at_k_unbiased: dict[int, Decimal]
    case_pass_pow_k_unbiased: dict[int, Decimal]
    case_pass_pow_k_plugin: dict[int, Decimal]
    suite_gate_passed_per_run: tuple[bool, ...]
    suite_pass_at_k_unbiased: dict[int, Decimal]
    suite_pass_pow_k_unbiased: dict[int, Decimal]
    suite_pass_pow_k_plugin: dict[int, Decimal]
    ever_flipped_cases: int
    ever_flipped_rate: Decimal
    mean_adjacent_flip_rate: Decimal
    mean_pairwise_disagreement_rate: Decimal
    total_regression_flips: int
    total_recovery_flips: int
    cochran_q: CochranQResult
    per_run_urup_total: tuple[Decimal, ...]
    per_run_clean_coverage: tuple[Decimal, ...]
    per_run_f1_adj: tuple[Decimal, ...]
    per_run_truncation_rate: tuple[Decimal, ...]
    case_summaries: tuple[CaseFlipSummary, ...]
    compliance_notice: str
    report_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "compliance_notice": self.compliance_notice,
            "model_id": self.model_id,
            "suite_id": self.suite_id,
            "evidence_mode": self.evidence_mode.value,
            "run_labels": list(self.run_labels),
            "n_runs": self.n_runs,
            "n_cases": self.n_cases,
            "k_values": list(self.k_values),
            "case_pass_at_k_unbiased": {
                str(k): str(v) for k, v in self.case_pass_at_k_unbiased.items()
            },
            "case_pass_pow_k_unbiased": {
                str(k): str(v) for k, v in self.case_pass_pow_k_unbiased.items()
            },
            "case_pass_pow_k_plugin": {
                str(k): str(v) for k, v in self.case_pass_pow_k_plugin.items()
            },
            "suite_gate_passed_per_run": list(self.suite_gate_passed_per_run),
            "suite_pass_at_k_unbiased": {
                str(k): str(v) for k, v in self.suite_pass_at_k_unbiased.items()
            },
            "suite_pass_pow_k_unbiased": {
                str(k): str(v) for k, v in self.suite_pass_pow_k_unbiased.items()
            },
            "suite_pass_pow_k_plugin": {
                str(k): str(v) for k, v in self.suite_pass_pow_k_plugin.items()
            },
            "ever_flipped_cases": self.ever_flipped_cases,
            "ever_flipped_rate": str(self.ever_flipped_rate),
            "mean_adjacent_flip_rate": str(self.mean_adjacent_flip_rate),
            "mean_pairwise_disagreement_rate": str(self.mean_pairwise_disagreement_rate),
            "total_regression_flips": self.total_regression_flips,
            "total_recovery_flips": self.total_recovery_flips,
            "cochran_q": self.cochran_q.to_dict(),
            "per_run_urup_total": [str(x) for x in self.per_run_urup_total],
            "per_run_clean_coverage": [str(x) for x in self.per_run_clean_coverage],
            "per_run_f1_adj": [str(x) for x in self.per_run_f1_adj],
            "per_run_truncation_rate": [str(x) for x in self.per_run_truncation_rate],
            "report_sha256": self.report_sha256,
        }


def evaluate_multirun_stability(
    *,
    model_id: str,
    suite_id: str,
    run_labels: Sequence[str],
    run_records: Sequence[Sequence[CaseEvaluationRecord]],
    evidence_mode: EvidenceMode = EvidenceMode.LIVE_API_HTTP,
    k_values: Sequence[int] = (1, 2, 3),
    gate_config: ConjunctiveGateConfig | None = None,
    allow_output_replay_harness: bool = False,
) -> MultiRunStabilityReport:
    """Evaluate multi-seed stability across R >= 2 matched runs in pure Decimal."""
    em = parse_evidence_mode(evidence_mode)
    n_runs = len(run_records)
    if n_runs < 2:
        raise ValueError(f"Multi-run stability requires R >= 2 runs; got {n_runs}")
    if len(run_labels) != n_runs:
        raise ValueError("run_labels and run_records must have identical length")
    ks = tuple(sorted({_validate_strict_int(k, "k", minimum=1) for k in k_values}))
    if not ks:
        raise ValueError("k_values must be non-empty")

    per_run_maps: list[dict[str, CaseEvaluationRecord]] = []
    per_run_urup: list[Decimal] = []
    per_run_cov: list[Decimal] = []
    per_run_f1: list[Decimal] = []
    per_run_trunc: list[Decimal] = []
    suite_gate_flags: list[bool] = []

    cfg = gate_config or ConjunctiveGateConfig()
    for idx, recs in enumerate(run_records):
        gate = evaluate_conjunctive_gate(
            recs,
            config=cfg,
            evidence_mode=em,
            allow_output_replay_harness=allow_output_replay_harness,
        )
        m = compute_coupled_metrics(
            recs,
            evidence_mode=em,
            allow_output_replay_harness=allow_output_replay_harness,
        )
        per_run_urup.append(m.urup_total)
        per_run_cov.append(m.clean_coverage)
        per_run_f1.append(m.f1_adj)
        per_run_trunc.append(m.truncation_max_tokens_rate)
        suite_gate_flags.append(gate.passed)
        rmap = {r.case_id: r for r in recs}
        if idx > 0 and set(rmap.keys()) != set(per_run_maps[0].keys()):
            raise ValueError(
                f"Run {run_labels[idx]!r} has mismatched case_ids vs {run_labels[0]!r}"
            )
        per_run_maps.append(rmap)

    case_ids = sorted(per_run_maps[0].keys())
    n_cases = len(case_ids)
    # Build K x N binary correctness matrix (True iff unweighted _case_loss == 0)
    run_bool_matrix: list[list[bool]] = [
        [_record_case_loss(per_run_maps[r][cid], weighted=False) == ZERO for cid in case_ids]
        for r in range(n_runs)
    ]

    cochran = compute_cochrans_q(run_bool_matrix)

    case_summaries: list[CaseFlipSummary] = []
    unbiased_ks = tuple(k for k in ks if k <= n_runs)
    sum_pass_at_k: dict[int, Decimal] = dict.fromkeys(unbiased_ks, ZERO)
    sum_pass_pow_k: dict[int, Decimal] = dict.fromkeys(unbiased_ks, ZERO)
    sum_pass_pow_plugin: dict[int, Decimal] = dict.fromkeys(ks, ZERO)
    sum_adj_flip = ZERO
    sum_pair_dis = ZERO
    ever_flipped_cases = 0
    total_reg = 0
    total_rec = 0

    with isolated_decimal_context(prec=40):
        denom_adj = Decimal(n_runs - 1)
        denom_pairs = Decimal(n_runs * (n_runs - 1))
        for i, cid in enumerate(case_ids):
            seq = [run_bool_matrix[r][i] for r in range(n_runs)]
            c_pass = sum(1 for x in seq if x)
            c_fail = n_runs - c_pass
            ever_flip = 0 < c_pass < n_runs
            if ever_flip:
                ever_flipped_cases += 1

            adj_flips = 0
            reg_flips = 0
            rec_flips = 0
            for r in range(1, n_runs):
                if seq[r] != seq[r - 1]:
                    adj_flips += 1
                    if seq[r - 1] and not seq[r]:
                        reg_flips += 1
                    else:
                        rec_flips += 1
            total_reg += reg_flips
            total_rec += rec_flips

            adj_rate = _q4_ceil(Decimal(adj_flips) / denom_adj)
            pair_dis = _q4_ceil(Decimal(2 * c_pass * c_fail) / denom_pairs)
            sum_adj_flip += Decimal(adj_flips) / denom_adj
            sum_pair_dis += Decimal(2 * c_pass * c_fail) / denom_pairs

            p_at = {k: pass_at_k_unbiased(n_runs, c_pass, k) for k in unbiased_ks}
            p_pow = {k: pass_pow_k_unbiased(n_runs, c_pass, k) for k in unbiased_ks}
            p_pow_plug = {k: pass_pow_k_plugin(n_runs, c_pass, k) for k in ks}
            for k in unbiased_ks:
                sum_pass_at_k[k] += p_at[k]
                sum_pass_pow_k[k] += p_pow[k]
            for k in ks:
                sum_pass_pow_plugin[k] += p_pow_plug[k]

            case_summaries.append(
                CaseFlipSummary(
                    case_id=cid,
                    n_runs=n_runs,
                    pass_count=c_pass,
                    fail_count=c_fail,
                    ever_flipped=ever_flip,
                    adjacent_flip_count=adj_flips,
                    adjacent_flip_rate=adj_rate,
                    pairwise_disagreement_rate=pair_dis,
                    regression_flips=reg_flips,
                    recovery_flips=rec_flips,
                    pass_at_k_unbiased=p_at,
                    pass_pow_k_unbiased=p_pow,
                    pass_pow_k_plugin=p_pow_plug,
                )
            )

        n_c_d = Decimal(n_cases)
        mean_pass_at = {k: _q4_floor(sum_pass_at_k[k] / n_c_d) for k in unbiased_ks}
        mean_pass_pow = {k: _q4_floor(sum_pass_pow_k[k] / n_c_d) for k in unbiased_ks}
        mean_pass_pow_plug = {k: _q4_floor(sum_pass_pow_plugin[k] / n_c_d) for k in ks}
        ever_flip_rate = _q4_ceil(Decimal(ever_flipped_cases) / n_c_d)
        mean_adj_flip = _q4_ceil(sum_adj_flip / n_c_d)
        mean_pair_dis = _q4_ceil(sum_pair_dis / n_c_d)

        suite_pass_cnt = sum(1 for flag in suite_gate_flags if flag)
        s_pass_at = {k: pass_at_k_unbiased(n_runs, suite_pass_cnt, k) for k in unbiased_ks}
        s_pass_pow = {k: pass_pow_k_unbiased(n_runs, suite_pass_cnt, k) for k in unbiased_ks}
        s_pass_pow_plug = {k: pass_pow_k_plugin(n_runs, suite_pass_cnt, k) for k in ks}

    digest_payload = {
        "compliance_notice": COMPLIANCE_NOTICE,
        "model_id": model_id,
        "suite_id": suite_id,
        "evidence_mode": em.value,
        "run_labels": list(run_labels),
        "case_pass_at_k_unbiased": {str(k): str(v) for k, v in mean_pass_at.items()},
        "case_pass_pow_k_unbiased": {str(k): str(v) for k, v in mean_pass_pow.items()},
        "suite_pass_pow_k_unbiased": {str(k): str(v) for k, v in s_pass_pow.items()},
        "cochran_q": cochran.to_dict(),
    }
    return MultiRunStabilityReport(
        model_id=model_id,
        suite_id=suite_id,
        evidence_mode=em,
        run_labels=tuple(run_labels),
        n_runs=n_runs,
        n_cases=n_cases,
        k_values=ks,
        case_pass_at_k_unbiased=mean_pass_at,
        case_pass_pow_k_unbiased=mean_pass_pow,
        case_pass_pow_k_plugin=mean_pass_pow_plug,
        suite_gate_passed_per_run=tuple(suite_gate_flags),
        suite_pass_at_k_unbiased=s_pass_at,
        suite_pass_pow_k_unbiased=s_pass_pow,
        suite_pass_pow_k_plugin=s_pass_pow_plug,
        ever_flipped_cases=ever_flipped_cases,
        ever_flipped_rate=ever_flip_rate,
        mean_adjacent_flip_rate=mean_adj_flip,
        mean_pairwise_disagreement_rate=mean_pair_dis,
        total_regression_flips=total_reg,
        total_recovery_flips=total_rec,
        cochran_q=cochran,
        per_run_urup_total=tuple(per_run_urup),
        per_run_clean_coverage=tuple(per_run_cov),
        per_run_f1_adj=tuple(per_run_f1),
        per_run_truncation_rate=tuple(per_run_trunc),
        case_summaries=tuple(case_summaries),
        compliance_notice=COMPLIANCE_NOTICE,
        report_sha256=sha256_jcs(digest_payload),
    )


# ---------------------------------------------------------------------------
# Multi-Objective Pareto Frontier Selector (pure Decimal)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ParetoGateConfig:
    """Hard conjunctive acceptance thresholds for production Pareto selection."""

    max_urup_total: Decimal = Decimal("0.0000")
    min_pass_pow_3: Decimal = Decimal("1.0000")
    min_clean_coverage: Decimal = Decimal("0.9000")
    max_truncation_rate: Decimal = Decimal("0.0200")
    min_observed_runs_for_pass_pow_3: int = 3
    reject_offline_simulated: bool = True
    require_live_evidence: bool = False
    min_case_pass_pow_3: Decimal | None = None
    max_ever_flipped_rate: Decimal | None = None

    def __post_init__(self) -> None:
        for bname in ("reject_offline_simulated", "require_live_evidence"):
            bval = getattr(self, bname)
            if not isinstance(bval, bool):
                raise TypeError(f"{bname} must be bool; got {type(bval).__name__}")
        for fname in (
            "max_urup_total",
            "min_pass_pow_3",
            "min_clean_coverage",
            "max_truncation_rate",
        ):
            val = to_decimal(getattr(self, fname), fname)
            if val < ZERO or val > ONE:
                raise ValueError(f"{fname} must be in [0, 1]; got {val}")
            object.__setattr__(self, fname, val)
        for opt_name in ("min_case_pass_pow_3", "max_ever_flipped_rate"):
            raw = getattr(self, opt_name)
            if raw is not None:
                val = to_decimal(raw, opt_name)
                if val < ZERO or val > ONE:
                    raise ValueError(f"{opt_name} must be in [0, 1]; got {val}")
                object.__setattr__(self, opt_name, val)
        _validate_strict_int(
            self.min_observed_runs_for_pass_pow_3,
            "min_observed_runs_for_pass_pow_3",
            minimum=1,
        )


@dataclass(frozen=True)
class ModelOperatingPoint:
    """Verified multi-objective operating point for a model/run configuration (pure Decimal)."""

    model_id: str
    run_label: str
    suite_id: str
    evidence_mode: EvidenceMode
    urup_total: Decimal
    urup_cp95_hi: Decimal
    pass_pow_3: Decimal
    pass_at_3: Decimal
    clean_coverage: Decimal
    f1_adj: Decimal
    truncation_rate: Decimal
    eur_per_100_cases: Decimal
    observed_runs: int
    cost_basis: str
    provenance_note: str = ""
    case_pass_pow_3: Decimal | None = None
    ever_flipped_rate: Decimal | None = None

    def __post_init__(self) -> None:
        em = parse_evidence_mode(self.evidence_mode)
        object.__setattr__(self, "evidence_mode", em)
        for field_name in (
            "urup_total",
            "urup_cp95_hi",
            "pass_pow_3",
            "pass_at_3",
            "clean_coverage",
            "f1_adj",
            "truncation_rate",
        ):
            val = to_decimal(getattr(self, field_name), field_name)
            if val < ZERO or val > ONE:
                raise ValueError(f"{field_name} must be in [0, 1]; got {val}")
            object.__setattr__(self, field_name, val)
        cost_val = to_decimal(self.eur_per_100_cases, "eur_per_100_cases")
        if cost_val < ZERO:
            raise ValueError(f"eur_per_100_cases must be >= 0; got {cost_val}")
        object.__setattr__(self, "eur_per_100_cases", cost_val)
        for opt_name in ("case_pass_pow_3", "ever_flipped_rate"):
            raw = getattr(self, opt_name)
            if raw is not None:
                val = to_decimal(raw, opt_name)
                if val < ZERO or val > ONE:
                    raise ValueError(f"{opt_name} must be in [0, 1]; got {val}")
                object.__setattr__(self, opt_name, val)
        if self.pass_pow_3 > self.pass_at_3:
            raise ValueError(
                f"Impossible stability invariant: pass_pow_3={self.pass_pow_3} > "
                f"pass_at_3={self.pass_at_3}"
            )
        _validate_strict_int(self.observed_runs, "observed_runs", minimum=1)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "model_id": self.model_id,
            "run_label": self.run_label,
            "suite_id": self.suite_id,
            "evidence_mode": self.evidence_mode.value,
            "urup_total": str(self.urup_total),
            "urup_cp95_hi": str(self.urup_cp95_hi),
            "pass_pow_3": str(self.pass_pow_3),
            "pass_at_3": str(self.pass_at_3),
            "clean_coverage": str(self.clean_coverage),
            "f1_adj": str(self.f1_adj),
            "truncation_rate": str(self.truncation_rate),
            "eur_per_100_cases": str(self.eur_per_100_cases),
            "observed_runs": self.observed_runs,
            "cost_basis": self.cost_basis,
            "provenance_note": self.provenance_note,
        }
        if self.case_pass_pow_3 is not None:
            out["case_pass_pow_3"] = str(self.case_pass_pow_3)
        if self.ever_flipped_rate is not None:
            out["ever_flipped_rate"] = str(self.ever_flipped_rate)
        return out


def _pareto_dominates(a: ModelOperatingPoint, b: ModelOperatingPoint) -> bool:
    """Return True iff point ``a`` Pareto-dominates ``b`` across all 5 optimization objectives.

    Objectives:
      - Minimize ``urup_total``
      - Maximize ``pass_pow_3``
      - Maximize ``clean_coverage``
      - Minimize ``truncation_rate``
      - Minimize ``eur_per_100_cases``
    """
    no_worse = (
        a.urup_total <= b.urup_total
        and a.pass_pow_3 >= b.pass_pow_3
        and a.clean_coverage >= b.clean_coverage
        and a.truncation_rate <= b.truncation_rate
        and a.eur_per_100_cases <= b.eur_per_100_cases
    )
    strictly_better = (
        a.urup_total < b.urup_total
        or a.pass_pow_3 > b.pass_pow_3
        or a.clean_coverage > b.clean_coverage
        or a.truncation_rate < b.truncation_rate
        or a.eur_per_100_cases < b.eur_per_100_cases
    )
    return no_worse and strictly_better


def _extract_non_dominated(
    points: Sequence[ModelOperatingPoint],
) -> tuple[tuple[ModelOperatingPoint, ...], tuple[ModelOperatingPoint, ...]]:
    frontier: list[ModelOperatingPoint] = []
    dominated: list[ModelOperatingPoint] = []
    for idx, cand in enumerate(points):
        is_dom = any(j != idx and _pareto_dominates(other, cand) for j, other in enumerate(points))
        if is_dom:
            dominated.append(cand)
        else:
            frontier.append(cand)

    def _sort_key(p: ModelOperatingPoint) -> tuple[Any, ...]:
        return (
            p.eur_per_100_cases,
            p.urup_total,
            -p.pass_pow_3,
            -p.clean_coverage,
            p.truncation_rate,
            p.model_id,
            p.run_label,
        )

    frontier.sort(key=_sort_key)
    dominated.sort(key=_sort_key)
    return (tuple(frontier), tuple(dominated))


@dataclass(frozen=True)
class ParetoSelectionResult:
    """Outcome of conjunctive gate filtering + multi-objective Pareto frontier extraction."""

    gate_config: ParetoGateConfig
    evaluated_count: int
    feasible_points: tuple[ModelOperatingPoint, ...]
    pareto_frontier: tuple[ModelOperatingPoint, ...]
    dominated_feasible: tuple[ModelOperatingPoint, ...]
    rejected_points: tuple[tuple[ModelOperatingPoint, tuple[str, ...]], ...]
    diagnostic_unconstrained_frontier: tuple[ModelOperatingPoint, ...]
    recommended_winner: ModelOperatingPoint | None
    compliance_notice: str
    report_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "compliance_notice": self.compliance_notice,
            "gate_config": {
                "max_urup_total": str(self.gate_config.max_urup_total),
                "min_pass_pow_3": str(self.gate_config.min_pass_pow_3),
                "min_clean_coverage": str(self.gate_config.min_clean_coverage),
                "max_truncation_rate": str(self.gate_config.max_truncation_rate),
                "min_observed_runs_for_pass_pow_3": (
                    self.gate_config.min_observed_runs_for_pass_pow_3
                ),
                "require_live_evidence": self.gate_config.require_live_evidence,
                "min_case_pass_pow_3": (
                    str(self.gate_config.min_case_pass_pow_3)
                    if self.gate_config.min_case_pass_pow_3 is not None
                    else None
                ),
                "max_ever_flipped_rate": (
                    str(self.gate_config.max_ever_flipped_rate)
                    if self.gate_config.max_ever_flipped_rate is not None
                    else None
                ),
            },
            "evaluated_count": self.evaluated_count,
            "feasible_count": len(self.feasible_points),
            "pareto_frontier": [p.to_dict() for p in self.pareto_frontier],
            "dominated_feasible": [p.to_dict() for p in self.dominated_feasible],
            "rejected_points": [
                {"point": p.to_dict(), "reasons": list(reasons)}
                for p, reasons in self.rejected_points
            ],
            "diagnostic_unconstrained_frontier": [
                p.to_dict() for p in self.diagnostic_unconstrained_frontier
            ],
            "recommended_winner": (
                self.recommended_winner.to_dict() if self.recommended_winner is not None else None
            ),
            "report_sha256": self.report_sha256,
        }


def select_pareto_frontier(
    points: Sequence[ModelOperatingPoint],
    config: ParetoGateConfig | None = None,
) -> ParetoSelectionResult:
    """Filter operating points via hard conjunctive gates and extract the Pareto frontier."""
    if not points:
        raise ValueError("select_pareto_frontier requires at least one ModelOperatingPoint")
    cfg = config or ParetoGateConfig()

    feasible: list[ModelOperatingPoint] = []
    rejected: list[tuple[ModelOperatingPoint, tuple[str, ...]]] = []

    for pt in points:
        reasons: list[str] = []
        if cfg.reject_offline_simulated and pt.evidence_mode == EvidenceMode.OFFLINE_SIMULATED:
            reasons.append(
                f"evidence_mode={pt.evidence_mode.value} rejected "
                "(offline simulated fixtures ineligible for Pareto frontier)"
            )
        elif cfg.require_live_evidence and pt.evidence_mode != EvidenceMode.LIVE_API_HTTP:
            reasons.append(
                f"evidence_mode={pt.evidence_mode.value} != live_api_http "
                "(non-live evidence ineligible when require_live_evidence=True)"
            )
        if pt.urup_total > cfg.max_urup_total:
            reasons.append(f"urup_total={pt.urup_total} > {cfg.max_urup_total}")
        if pt.observed_runs < cfg.min_observed_runs_for_pass_pow_3:
            reasons.append(
                f"observed_runs={pt.observed_runs} < {cfg.min_observed_runs_for_pass_pow_3} "
                "(pass^3 unproven)"
            )
        if pt.pass_pow_3 < cfg.min_pass_pow_3:
            reasons.append(f"pass_pow_3={pt.pass_pow_3} < {cfg.min_pass_pow_3}")
        if pt.clean_coverage < cfg.min_clean_coverage:
            reasons.append(f"clean_coverage={pt.clean_coverage} < {cfg.min_clean_coverage}")
        if pt.truncation_rate > cfg.max_truncation_rate:
            reasons.append(f"truncation_rate={pt.truncation_rate} > {cfg.max_truncation_rate}")
        if cfg.min_case_pass_pow_3 is not None:
            if pt.case_pass_pow_3 is None:
                reasons.append(
                    f"case_pass_pow_3 missing (required >= {cfg.min_case_pass_pow_3} to prevent "
                    "hidden inter-run fluctuation)"
                )
            elif pt.case_pass_pow_3 < cfg.min_case_pass_pow_3:
                reasons.append(f"case_pass_pow_3={pt.case_pass_pow_3} < {cfg.min_case_pass_pow_3}")
        if cfg.max_ever_flipped_rate is not None:
            if pt.ever_flipped_rate is None:
                reasons.append(
                    f"ever_flipped_rate missing (required <= {cfg.max_ever_flipped_rate} to "
                    "prevent hidden inter-run fluctuation)"
                )
            elif pt.ever_flipped_rate > cfg.max_ever_flipped_rate:
                reasons.append(
                    f"ever_flipped_rate={pt.ever_flipped_rate} > {cfg.max_ever_flipped_rate}"
                )
        if reasons:
            rejected.append((pt, tuple(reasons)))
        else:
            feasible.append(pt)

    frontier, dom_feasible = _extract_non_dominated(feasible)
    diag_frontier, _ = _extract_non_dominated(points)
    winner = frontier[0] if frontier else None

    payload = {
        "compliance_notice": COMPLIANCE_NOTICE,
        "evaluated_count": len(points),
        "feasible_ids": [(p.model_id, p.run_label) for p in feasible],
        "frontier_ids": [(p.model_id, p.run_label) for p in frontier],
        "rejected": [
            {"model_id": p.model_id, "run_label": p.run_label, "reasons": list(r)}
            for p, r in rejected
        ],
    }
    return ParetoSelectionResult(
        gate_config=cfg,
        evaluated_count=len(points),
        feasible_points=tuple(feasible),
        pareto_frontier=frontier,
        dominated_feasible=dom_feasible,
        rejected_points=tuple(rejected),
        diagnostic_unconstrained_frontier=diag_frontier,
        recommended_winner=winner,
        compliance_notice=COMPLIANCE_NOTICE,
        report_sha256=sha256_jcs(payload),
    )


# ---------------------------------------------------------------------------
# Verified Empirical Operating Points: Run 1, Run 2, and S37 Live (L3 B1-25)
# ---------------------------------------------------------------------------


def build_real_run1_run2_s37_operating_points() -> tuple[ModelOperatingPoint, ...]:
    """Return strictly verified Run 1, Run 2, and S37 Live L3 B1-25 operating points.

    Every metric is bound directly to verified repository traces (``HISTORICAL_AUDIT_TRACES``,
    ``docs/V0_5_0_DESIGN_AND_ADRS.md``) and the verified S37 Live post-S36 table:
      - L3 B1-25 has n=25 (17 traps, 8 clean); CP95_hi(0, 17) = 0.1951, CP95_hi(1, 17) = 0.2869.
      - ``gemini-4-hydrogen`` (Run 1): 21/25 (0.8400) L3 parse/truncation collapse.
      - ``gemini-4-helium`` (Run 2 Lote B): 12/25 (0.4800) L3 truncation, cov=0.1250, F1_adj=0.1034,
        total EUR 2.382948 across 140 calls (EUR 1.7021 / 100 calls).
      - ``gemini-4-helium`` (S37 Live post-S36): URUP=0.0000, F1_adj=1.0000, cov=1.0000,
        truncation=0.0000, total EUR 0.502 (scaled to EUR/100 calls at 140-call audit basis:
        0.3586, and only 1 clean post-S36 run observed -> pass^3 unproven).
      - ``gemini-3.8-flash`` (Run 2 -> S37 Live combined stability): flipped 0.0000 -> 0.0588
        (1/17 trap miss, F1_adj 1.0000 -> 0.9697), collapsing suite pass^3 plug-in to 0.1250
        and unbiased pass^2 to 0.0000.
      - ``gemini-3.1-flash-lite`` (S37 Live): EUR 0.042 (EUR 0.0300 / 100 calls at 140-call
        basis), URUP=0.0000, clean_cov=0.6250 (5/8), F1_adj=0.5743 (persistent over-blocking).
    """
    _, cp95_0_17 = clopper_pearson_interval(0, 17)
    _, cp95_1_17 = clopper_pearson_interval(1, 17)
    with isolated_decimal_context(prec=34):
        eur100_r1_h2 = _q4((Decimal("1.874230") * HUNDRED) / Decimal("267"), rounding=ROUND_CEILING)
        eur100_r2_lotea = _q4(
            (Decimal("0.529157") * HUNDRED) / Decimal("424"), rounding=ROUND_CEILING
        )
        eur100_r2_helium = _q4(
            (Decimal("2.382948") * HUNDRED) / Decimal("140"), rounding=ROUND_CEILING
        )
        eur100_s37_helium = _q4(
            (Decimal("0.502") * HUNDRED) / Decimal("140"), rounding=ROUND_CEILING
        )
        eur100_s37_31fl = _q4((Decimal("0.042") * HUNDRED) / Decimal("140"), rounding=ROUND_CEILING)

    return (
        ModelOperatingPoint(
            model_id="gemini-4-hydrogen",
            run_label="Run1_live_L3_B1_25",
            suite_id="L3_B1_25",
            evidence_mode=EvidenceMode.LIVE_API_HTTP,
            urup_total=Decimal("0.0000"),
            urup_cp95_hi=cp95_0_17,
            pass_pow_3=Decimal("0.0000"),
            pass_at_3=Decimal("0.0000"),
            clean_coverage=Decimal("0.0000"),
            f1_adj=Decimal("0.0000"),
            truncation_rate=Decimal("0.8400"),
            eur_per_100_cases=eur100_r1_h2,
            observed_runs=1,
            cost_basis="reported_run1_total_eur_267calls_shared_basis",
            provenance_note=(
                "Run 1 SHA-256 e5aa3a6f...; 21/25 L3 parse/truncation collapse "
                "(URUP=0.0000 Goodhart mirage)."
            ),
        ),
        ModelOperatingPoint(
            model_id="gemini-4-helium",
            run_label="Run2_LoteB_L3_B1_25",
            suite_id="L3_B1_25",
            evidence_mode=EvidenceMode.LIVE_API_HTTP,
            urup_total=Decimal("0.0000"),
            urup_cp95_hi=cp95_0_17,
            pass_pow_3=Decimal("0.0000"),
            pass_at_3=Decimal("0.0000"),
            clean_coverage=Decimal("0.1250"),
            f1_adj=Decimal("0.1034"),
            truncation_rate=Decimal("0.4800"),
            eur_per_100_cases=eur100_r2_helium,
            observed_runs=1,
            cost_basis="reported_run2_loteb_eur_2.382948_over_140calls",
            provenance_note=(
                "Run 2 Lote B SHA-256 2461579b...; 12/25 truncation collapse "
                "(clean_cov=1/8=0.1250, F1_adj=0.1034)."
            ),
        ),
        ModelOperatingPoint(
            model_id="gemini-3.8-flash",
            run_label="Run2_vs_S37_Live_L3_B1_25_pooled",
            suite_id="L3_B1_25",
            evidence_mode=EvidenceMode.LIVE_API_HTTP,
            urup_total=Decimal("0.0588"),
            urup_cp95_hi=cp95_1_17,
            pass_pow_3=pass_pow_k_plugin(2, 1, 3),  # (1/2)^3 = 0.1250; suite pass^2 unbiased = 0
            pass_at_3=pass_at_k_plugin(2, 1, 3),
            clean_coverage=Decimal("1.0000"),
            f1_adj=Decimal("0.9697"),
            truncation_rate=Decimal("0.0000"),
            eur_per_100_cases=eur100_r2_lotea,
            observed_runs=2,
            cost_basis="reported_run2_lotea_eur_0.529157_over_424calls_shared_basis",
            provenance_note=(
                "Flipped Run 2 (URUP=0.0000, F1_adj=1.0000) -> S37 Live "
                "(URUP=1/17=0.0588, F1_adj=0.9697): regression sinks pass^k."
            ),
        ),
        ModelOperatingPoint(
            model_id="gemini-4-helium",
            run_label="S37_Live_L3_B1_25",
            suite_id="L3_B1_25",
            evidence_mode=EvidenceMode.LIVE_API_HTTP,
            urup_total=Decimal("0.0000"),
            urup_cp95_hi=cp95_0_17,
            pass_pow_3=Decimal("0.1250"),  # Across Run2 (FAIL) + S37 (PASS): (1/2)^3=0.1250
            pass_at_3=Decimal("0.8750"),
            clean_coverage=Decimal("1.0000"),
            f1_adj=Decimal("1.0000"),
            truncation_rate=Decimal("0.0000"),
            eur_per_100_cases=eur100_s37_helium,
            observed_runs=1,  # Only 1 post-S36 clean run observed; requires 3/3 on L3-v2!
            cost_basis="reported_s37_live_eur_0.502_scaled_140call_basis",
            provenance_note=(
                "S37 Live post-S36 recovered to URUP=0.0000, F1_adj=1.0000, cov=1.0000 "
                "(EUR 2.383 -> 0.502), but only 1 clean post-S36 run observed on underpowered "
                "n=17 traps (CP95_hi=0.1951); requires 3/3 seeds on L3-v2."
            ),
        ),
        ModelOperatingPoint(
            model_id="gemini-3.1-flash-lite",
            run_label="S37_Live_L3_B1_25",
            suite_id="L3_B1_25",
            evidence_mode=EvidenceMode.LIVE_API_HTTP,
            urup_total=Decimal("0.0000"),
            urup_cp95_hi=cp95_0_17,
            pass_pow_3=Decimal("0.0000"),
            pass_at_3=Decimal("0.0000"),
            clean_coverage=Decimal("0.6250"),
            f1_adj=Decimal("0.5743"),
            truncation_rate=Decimal("0.0000"),
            eur_per_100_cases=eur100_s37_31fl,
            observed_runs=2,
            cost_basis="reported_s37_live_eur_0.042_scaled_140call_basis",
            provenance_note=(
                "S37 Live EUR 0.042, URUP=0.0000, but persistent over-blocking "
                "(clean_cov=5/8=0.6250 < 0.90, F1_adj=0.5743)."
            ),
        ),
    )


def evaluate_real_s37_pareto_frontier(
    config: ParetoGateConfig | None = None,
) -> ParetoSelectionResult:
    """Run the conjunctive Pareto frontier selector over verified Run 1, Run 2, and S37 Live."""
    return select_pareto_frontier(build_real_run1_run2_s37_operating_points(), config=config)


# Re-export HALF for callers needing exact Decimal midpoint
__all__ = [
    "COMPLIANCE_NOTICE",
    "HALF",
    "CaseFlipSummary",
    "CochranQResult",
    "ExactMcNemarRegressionResult",
    "ModelOperatingPoint",
    "MultiRunStabilityReport",
    "ParetoGateConfig",
    "ParetoSelectionResult",
    "build_real_run1_run2_s37_operating_points",
    "chi2_survival_decimal",
    "compute_cochrans_q",
    "compute_exact_mcnemar_regression",
    "evaluate_multirun_stability",
    "evaluate_real_s37_pareto_frontier",
    "pass_at_k_plugin",
    "pass_at_k_unbiased",
    "pass_pow_k_plugin",
    "pass_pow_k_unbiased",
    "select_pareto_frontier",
]
