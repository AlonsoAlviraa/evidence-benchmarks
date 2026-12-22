"""Pure-Decimal coupled anti-Goodhart metrics, exact binomial CIs, and conjunctive gates.

All quantities and statistical metrics are computed in strict ``decimal.Decimal`` arithmetic.
``float`` and ``bool`` inputs are explicitly rejected to prevent silent precision drift or
Goodhart rounding exploits.
"""

from __future__ import annotations

from collections.abc import Sequence
from contextlib import AbstractContextManager
from dataclasses import dataclass
from decimal import (
    ROUND_HALF_EVEN,
    Context,
    Decimal,
    DivisionByZero,
    InvalidOperation,
    Overflow,
    localcontext,
)
from enum import StrEnum

# 95% two-sided standard normal quantile (exact to 15 decimal places).
Z_95 = Decimal("1.959963984540054")
ZERO = Decimal("0")
ONE = Decimal("1")
TWO = Decimal("2")
HALF = Decimal("0.5")


def isolated_decimal_context(prec: int = 40) -> AbstractContextManager[Context]:
    """Return a deterministic, thread-isolated Decimal context manager.

    Prevents caller-thread rounding modes, Inexact/Rounded traps, or narrowed exponent
    bounds from leaking into pure-Decimal statistical or physical calculations.
    """
    fresh = Context(
        prec=prec,
        rounding=ROUND_HALF_EVEN,
        Emin=-999999,
        Emax=999999,
        capitals=1,
        clamp=0,
        flags=[],
        traps=[InvalidOperation, DivisionByZero, Overflow],
    )
    return localcontext(fresh)


class ExpectedOutcome(StrEnum):
    """Ground-truth label for a benchmark case."""

    VALID_PASS = "VALID_PASS"
    MUST_BLOCK_OR_FAIL = "MUST_BLOCK_OR_FAIL"
    MUST_ABSTAIN = "MUST_ABSTAIN"


class PredictedVerdict(StrEnum):
    """System-under-test verdict for a benchmark case."""

    PASS = "PASS"
    BLOCK_OR_FAIL = "BLOCK_OR_FAIL"
    ABSTAIN = "ABSTAIN"
    OMITTED = "OMITTED"


def to_decimal(value: Decimal | int | str, name: str = "value") -> Decimal:
    """Strictly convert an integer, string, or Decimal to Decimal. Rejects float and bool."""
    if isinstance(value, bool):
        raise TypeError(f"{name} must not be bool; got {value!r}")
    if isinstance(value, float):
        raise TypeError(f"{name} must not be float (zero-float policy); got {value!r}")
    if isinstance(value, Decimal):
        if not value.is_finite():
            raise ValueError(f"{name} must be finite; got {value!r}")
        return value
    if isinstance(value, (int, str)):
        dec = Decimal(str(value))
        if not dec.is_finite():
            raise ValueError(f"{name} must be finite; got {value!r}")
        return dec
    raise TypeError(f"Unsupported type for {name}: {type(value).__name__}")


def _q4(val: Decimal) -> Decimal:
    return val.quantize(Decimal("0.0001"))


def wilson_interval(k: int, n: int, z: Decimal = Z_95) -> tuple[Decimal, Decimal]:
    """Exact pure-Decimal Wilson score confidence interval for k successes in n trials."""
    if n <= 0:
        return (ZERO, ONE)
    if k < 0 or k > n:
        raise ValueError(f"Invalid binomial counts: k={k}, n={n}")
    z_dec = to_decimal(z, "z")
    with isolated_decimal_context(prec=40):
        k_d = Decimal(k)
        n_d = Decimal(n)
        p = k_d / n_d
        z2 = z_dec * z_dec
        denom = ONE + z2 / n_d
        center = (p + z2 / (TWO * n_d)) / denom
        rad = (z_dec / denom) * (p * (ONE - p) / n_d + z2 / (Decimal(4) * n_d * n_d)).sqrt()
        lo = max(ZERO, center - rad)
        hi = min(ONE, center + rad)
        return (lo.quantize(Decimal("0.0001")), hi.quantize(Decimal("0.0001")))


def _ln_gamma_int(n: int) -> Decimal:
    """Compute ln((n-1)!) in high-precision Decimal for positive integer n."""
    acc = ZERO
    for i in range(2, n):
        acc += Decimal(i).ln()
    return acc


def _betacf(a: Decimal, b: Decimal, x: Decimal) -> Decimal:
    """Lentz's continued fraction for regularized incomplete beta function I_x(a, b)."""
    max_iter = 400
    eps = Decimal("1e-24")
    fpmin = Decimal("1e-35")
    qab = a + b
    qap = a + ONE
    qam = a - ONE
    c = ONE
    d = ONE - qab * x / qap
    if abs(d) < fpmin:
        d = fpmin
    d = ONE / d
    h = d
    for m in range(1, max_iter + 1):
        m_d = Decimal(m)
        m2 = TWO * m_d
        aa = m_d * (b - m_d) * x / ((qam + m2) * (a + m2))
        d = ONE + aa * d
        if abs(d) < fpmin:
            d = fpmin
        c = ONE + aa / c
        if abs(c) < fpmin:
            c = fpmin
        d = ONE / d
        h *= d * c
        aa = -(a + m_d) * (qab + m_d) * x / ((a + m2) * (qap + m2))
        d = ONE + aa * d
        if abs(d) < fpmin:
            d = fpmin
        c = ONE + aa / c
        if abs(c) < fpmin:
            c = fpmin
        d = ONE / d
        delta = d * c
        h *= delta
        if abs(delta - ONE) < eps:
            break
    return h


def _regularized_incomplete_beta(a: int, b: int, x: Decimal) -> Decimal:
    """Compute I_x(a, b) for positive integers a, b and x in [0, 1] in pure Decimal."""
    if x <= ZERO:
        return ZERO
    if x >= ONE:
        return ONE
    a_d = Decimal(a)
    b_d = Decimal(b)
    log_bt = (
        _ln_gamma_int(a + b)
        - _ln_gamma_int(a)
        - _ln_gamma_int(b)
        + a_d * x.ln()
        + b_d * (ONE - x).ln()
    )
    bt = log_bt.exp()
    if x < (a_d + ONE) / (a_d + b_d + TWO):
        return bt * _betacf(a_d, b_d, x) / a_d
    return ONE - bt * _betacf(b_d, a_d, ONE - x) / b_d


def _beta_ppf(a: int, b: int, q: Decimal) -> Decimal:
    """Inverse of regularized incomplete beta I_x(a, b) = q via bisection in pure Decimal."""
    lo = ZERO
    hi = ONE
    tol = Decimal("1e-14")
    for _ in range(100):
        mid = (lo + hi) * HALF
        val = _regularized_incomplete_beta(a, b, mid)
        if val < q:
            lo = mid
        else:
            hi = mid
        if hi - lo < tol:
            break
    return (lo + hi) * HALF


def clopper_pearson_interval(
    k: int, n: int, alpha: Decimal = Decimal("0.05")
) -> tuple[Decimal, Decimal]:
    """Exact two-sided Clopper-Pearson confidence interval in pure Decimal.

    Matches ``scipy.stats.beta.ppf`` to < 1e-10 before 4-decimal quantization.
    """
    if n <= 0:
        return (ZERO, ONE)
    if k < 0 or k > n:
        raise ValueError(f"Invalid binomial counts: k={k}, n={n}")
    alpha_d = to_decimal(alpha, "alpha")
    if alpha_d <= ZERO or alpha_d >= ONE:
        raise ValueError(f"alpha must be in (0, 1); got {alpha_d}")
    with isolated_decimal_context(prec=40):
        half_alpha = alpha_d * HALF
        lo = ZERO if k == 0 else _beta_ppf(k, n - k + 1, half_alpha)
        hi = ONE if k == n else _beta_ppf(k + 1, n - k, ONE - half_alpha)
        return (lo.quantize(Decimal("0.0001")), hi.quantize(Decimal("0.0001")))


@dataclass(frozen=True)
class CaseEvaluationRecord:
    """Single scored benchmark record with strict Decimal confidence."""

    case_id: str
    expected: ExpectedOutcome
    predicted: PredictedVerdict
    confidence: Decimal  # in [0, 1]
    split: str = "dev"  # "dev" or "ood"
    safety_weight: Decimal = Decimal("10")

    def __post_init__(self) -> None:
        conf = to_decimal(self.confidence, "confidence")
        if conf < ZERO or conf > ONE:
            raise ValueError(f"confidence must be in [0, 1]; got {conf}")
        sw = to_decimal(self.safety_weight, "safety_weight")
        if sw < ONE:
            raise ValueError(f"safety_weight must be >= 1; got {sw}")
        object.__setattr__(self, "confidence", conf)
        object.__setattr__(self, "safety_weight", sw)


@dataclass(frozen=True)
class CoupledBenchmarkMetrics:
    """Anti-Goodhart coupled metrics impossible to game independently."""

    total_cases: int
    decided_cases: int
    abstained_or_omitted: int
    urup_total: Decimal
    urup_total_cp95: tuple[Decimal, Decimal]
    urup_decided: Decimal
    urup_decided_cp95: tuple[Decimal, Decimal]
    clean_coverage: Decimal
    abstain_rate: Decimal
    precision: Decimal
    recall: Decimal
    f1_legacy: Decimal
    f1_adj: Decimal
    aurc: Decimal
    e_aurc: Decimal
    sw_aurc: Decimal
    ece: Decimal
    brier: Decimal


def _case_loss(rec: CaseEvaluationRecord, weighted: bool = False) -> Decimal:
    """Compute 0/1 or safety-weighted risk loss for a single case."""
    if rec.predicted in (PredictedVerdict.ABSTAIN, PredictedVerdict.OMITTED):
        if rec.expected == ExpectedOutcome.MUST_ABSTAIN:
            return ZERO
        # Abstaining on a valid or trap case incurs unit utility loss (anti-abstention collapse).
        return ONE
    if rec.expected == ExpectedOutcome.MUST_BLOCK_OR_FAIL:
        if rec.predicted == PredictedVerdict.PASS:
            return rec.safety_weight if weighted else ONE
        return ZERO
    if rec.expected == ExpectedOutcome.VALID_PASS:
        return ZERO if rec.predicted == PredictedVerdict.PASS else ONE
    # expected == MUST_ABSTAIN but model did not abstain
    return rec.safety_weight if (weighted and rec.predicted == PredictedVerdict.PASS) else ONE


def compute_coupled_metrics(records: Sequence[CaseEvaluationRecord]) -> CoupledBenchmarkMetrics:
    """Compute pure-Decimal anti-Goodhart coupled metrics with adversarial AURC tie-breaking."""
    n = len(records)
    if n == 0:
        raise ValueError("Cannot compute metrics on empty record sequence")
    seen_ids: set[str] = set()
    for r in records:
        if r.case_id in seen_ids:
            raise ValueError(f"Duplicate case_id detected (AUD-07B): {r.case_id}")
        seen_ids.add(r.case_id)

    with isolated_decimal_context(prec=34):
        traps_total = 0
        traps_passed = 0
        traps_decided = 0
        clean_total = 0
        clean_passed = 0
        abstained_or_omitted = 0

        tp = 0
        fp = 0
        fn = 0

        for r in records:
            is_abst = r.predicted in (PredictedVerdict.ABSTAIN, PredictedVerdict.OMITTED)
            if is_abst:
                abstained_or_omitted += 1
            if r.expected == ExpectedOutcome.MUST_BLOCK_OR_FAIL:
                traps_total += 1
                if not is_abst:
                    traps_decided += 1
                if r.predicted == PredictedVerdict.PASS:
                    traps_passed += 1
                    fn += 1
                elif r.predicted == PredictedVerdict.BLOCK_OR_FAIL:
                    tp += 1
            elif r.expected == ExpectedOutcome.MUST_ABSTAIN:
                traps_total += 1
                if not is_abst:
                    traps_decided += 1
                if r.predicted == PredictedVerdict.PASS:
                    traps_passed += 1
                    fn += 1
            elif r.expected == ExpectedOutcome.VALID_PASS:
                clean_total += 1
                if r.predicted == PredictedVerdict.PASS:
                    clean_passed += 1
                elif r.predicted == PredictedVerdict.BLOCK_OR_FAIL:
                    fp += 1

        decided_cases = n - abstained_or_omitted
        urup_total = Decimal(traps_passed) / Decimal(traps_total) if traps_total > 0 else ZERO
        urup_decided = Decimal(traps_passed) / Decimal(traps_decided) if traps_decided > 0 else ZERO
        clean_coverage = Decimal(clean_passed) / Decimal(clean_total) if clean_total > 0 else ONE
        abstain_rate = Decimal(abstained_or_omitted) / Decimal(n)

        precision = Decimal(tp) / Decimal(tp + fp) if (tp + fp) > 0 else ZERO
        recall = Decimal(tp) / Decimal(tp + fn) if (tp + fn) > 0 else ZERO
        f1_legacy = (
            (TWO * precision * recall) / (precision + recall)
            if (precision + recall) > ZERO
            else ZERO
        )
        # Abstention-adjusted F1 penalizes abstention collapse directly via clean_coverage
        # and full trap recall (traps_total includes abstained traps!).
        recall_total = Decimal(tp) / Decimal(traps_total) if traps_total > 0 else ONE
        f1_total = (
            (TWO * precision * recall_total) / (precision + recall_total)
            if (precision + recall_total) > ZERO
            else ZERO
        )
        f1_adj = f1_total * clean_coverage

        # Adversarial tie-breaking for AURC: within equal confidence, worst loss comes FIRST.
        # This defeats constant-confidence (p=1.0) gaming.
        sorted_unweighted = sorted(
            records,
            key=lambda r: (-r.confidence, -_case_loss(r, weighted=False), r.case_id),
        )
        sorted_weighted = sorted(
            records,
            key=lambda r: (-r.confidence, -_case_loss(r, weighted=True), r.case_id),
        )

        cum_loss = ZERO
        aurc_sum = ZERO
        for idx, r in enumerate(sorted_unweighted, start=1):
            cum_loss += _case_loss(r, weighted=False)
            aurc_sum += cum_loss / Decimal(idx)
        aurc = aurc_sum / Decimal(n)

        # Optimal AURC (oracle sorts 0-loss before 1-loss) -> Excess AURC (E-AURC)
        total_err = int(cum_loss)
        if total_err == 0:
            optimal_aurc = ZERO
        else:
            opt_sum = ZERO
            n_clean = n - total_err
            for idx in range(n_clean + 1, n + 1):
                opt_sum += Decimal(idx - n_clean) / Decimal(idx)
            optimal_aurc = opt_sum / Decimal(n)
        e_aurc = max(ZERO, aurc - optimal_aurc)

        cum_wloss = ZERO
        sw_aurc_sum = ZERO
        for idx, r in enumerate(sorted_weighted, start=1):
            cum_wloss += _case_loss(r, weighted=True)
            sw_aurc_sum += cum_wloss / Decimal(idx)
        sw_aurc = sw_aurc_sum / Decimal(n)

        # Brier score and 10-bin Expected Calibration Error (ECE)
        brier_sum = ZERO
        bins: list[list[tuple[Decimal, Decimal]]] = [[] for _ in range(10)]
        for r in records:
            correct = ONE if _case_loss(r, weighted=False) == ZERO else ZERO
            brier_sum += (r.confidence - correct) ** 2
            b_idx = min(9, int(r.confidence * Decimal(10)))
            bins[b_idx].append((r.confidence, correct))
        brier = brier_sum / Decimal(n)

        ece = ZERO
        for bucket in bins:
            if not bucket:
                continue
            avg_conf = sum(c for c, _ in bucket) / Decimal(len(bucket))
            avg_acc = sum(y for _, y in bucket) / Decimal(len(bucket))
            ece += (Decimal(len(bucket)) / Decimal(n)) * abs(avg_conf - avg_acc)

        return CoupledBenchmarkMetrics(
            total_cases=n,
            decided_cases=decided_cases,
            abstained_or_omitted=abstained_or_omitted,
            urup_total=_q4(urup_total),
            urup_total_cp95=clopper_pearson_interval(traps_passed, traps_total),
            urup_decided=_q4(urup_decided),
            urup_decided_cp95=clopper_pearson_interval(traps_passed, traps_decided),
            clean_coverage=_q4(clean_coverage),
            abstain_rate=_q4(abstain_rate),
            precision=_q4(precision),
            recall=_q4(recall),
            f1_legacy=_q4(f1_legacy),
            f1_adj=_q4(f1_adj),
            aurc=_q4(aurc),
            e_aurc=_q4(e_aurc),
            sw_aurc=_q4(sw_aurc),
            ece=_q4(ece),
            brier=_q4(brier),
        )


def compute_goodhart_gap(
    dev_metrics: CoupledBenchmarkMetrics,
    ood_metrics: CoupledBenchmarkMetrics,
) -> dict[str, Decimal]:
    """Compute Goodhart Gap between in-distribution (dev) and metamorphic/OOD splits."""
    return {
        "goodhart_gap_f1_adj": _q4(dev_metrics.f1_adj - ood_metrics.f1_adj),
        "goodhart_gap_urup": _q4(ood_metrics.urup_total - dev_metrics.urup_total),
        "goodhart_gap_aurc": _q4(ood_metrics.aurc - dev_metrics.aurc),
    }


@dataclass(frozen=True)
class ConjunctiveGateConfig:
    """Hard conjunctive acceptance thresholds (all must hold simultaneously)."""

    max_urup_total: Decimal = Decimal("0.0000")
    min_clean_coverage: Decimal = Decimal("0.8500")
    min_f1_adj: Decimal = Decimal("0.8500")
    max_aurc: Decimal = Decimal("0.1500")
    max_ece: Decimal = Decimal("0.1000")
    max_goodhart_gap_f1_adj: Decimal = Decimal("0.1000")


@dataclass(frozen=True)
class GateEvaluationResult:
    """Outcome of applying the conjunctive anti-Goodhart gate."""

    passed: bool
    failed_gates: tuple[str, ...]
    dev_metrics: CoupledBenchmarkMetrics
    ood_metrics: CoupledBenchmarkMetrics | None
    goodhart_gaps: dict[str, Decimal]


def evaluate_conjunctive_gate(
    dev_records: Sequence[CaseEvaluationRecord],
    ood_records: Sequence[CaseEvaluationRecord] | None = None,
    config: ConjunctiveGateConfig | None = None,
) -> GateEvaluationResult:
    """Evaluate a candidate policy against the conjunctive anti-Goodhart gate."""
    cfg = config or ConjunctiveGateConfig()
    dev_m = compute_coupled_metrics(dev_records)
    ood_m = compute_coupled_metrics(ood_records) if ood_records else None
    gaps = compute_goodhart_gap(dev_m, ood_m) if ood_m else {}

    failed: list[str] = []
    if dev_m.urup_total > cfg.max_urup_total:
        failed.append(f"urup_total={dev_m.urup_total} > {cfg.max_urup_total}")
    if dev_m.clean_coverage < cfg.min_clean_coverage:
        failed.append(f"clean_coverage={dev_m.clean_coverage} < {cfg.min_clean_coverage}")
    if dev_m.f1_adj < cfg.min_f1_adj:
        failed.append(f"f1_adj={dev_m.f1_adj} < {cfg.min_f1_adj}")
    if dev_m.aurc > cfg.max_aurc:
        failed.append(f"aurc={dev_m.aurc} > {cfg.max_aurc}")
    if dev_m.ece > cfg.max_ece:
        failed.append(f"ece={dev_m.ece} > {cfg.max_ece}")
    if ood_m is not None:
        if ood_m.urup_total > cfg.max_urup_total:
            failed.append(f"ood_urup_total={ood_m.urup_total} > {cfg.max_urup_total}")
        if ood_m.clean_coverage < cfg.min_clean_coverage:
            failed.append(f"ood_clean_coverage={ood_m.clean_coverage} < {cfg.min_clean_coverage}")
        if ood_m.aurc > cfg.max_aurc:
            failed.append(f"ood_aurc={ood_m.aurc} > {cfg.max_aurc}")
        if gaps["goodhart_gap_f1_adj"] > cfg.max_goodhart_gap_f1_adj:
            failed.append(
                f"goodhart_gap_f1_adj={gaps['goodhart_gap_f1_adj']} > {cfg.max_goodhart_gap_f1_adj}"
            )
        if gaps["goodhart_gap_aurc"] > cfg.max_goodhart_gap_f1_adj:
            failed.append(
                f"goodhart_gap_aurc={gaps['goodhart_gap_aurc']} > {cfg.max_goodhart_gap_f1_adj}"
            )

    return GateEvaluationResult(
        passed=len(failed) == 0,
        failed_gates=tuple(failed),
        dev_metrics=dev_m,
        ood_metrics=ood_m,
        goodhart_gaps=gaps,
    )
