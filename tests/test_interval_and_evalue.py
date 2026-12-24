"""Property-based (Hypothesis) and deterministic tests for ``interval_and_evalue``.

Disclaimer: This tool assists a human reviewer. It does not determine compliance.

Zero Python ``float`` literals or ``float()`` calls appear in this test module; exact rational
``fractions.Fraction`` arithmetic serves as the mathematical oracle over R.
"""

from __future__ import annotations

import ast
import random
from decimal import Decimal
from fractions import Fraction
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.interval_and_evalue import (
    AffineDecimal,
    BettingStrategy,
    DecimalInterval,
    IntervalDecoration,
    IntervalDomainError,
    MarginStatus,
    SequentialDirection,
    SequentialEValueGate,
    anytime_confidence_sequence,
    margin_of_safety_interval,
    merge_e_values_mean,
    merge_e_values_product,
    min_decoration,
    reserve_factor_interval,
    stopped_e_bh,
)
from evidence_benchmarks.provenance import canonical_jcs_bytes, sha256_jcs

ZERO = Decimal("0")
ONE = Decimal("1")


def _dec_strategy(
    min_val: str = "-1000",
    max_val: str = "1000",
    places: int = 4,
) -> st.SearchStrategy[Decimal]:
    return st.decimals(
        min_value=Decimal(min_val),
        max_value=Decimal(max_val),
        allow_nan=False,
        allow_infinity=False,
        places=places,
    )


def _interval_and_point(
    min_val: str = "-500",
    max_val: str = "500",
) -> st.SearchStrategy[tuple[Decimal, Decimal, Decimal]]:
    """Generate ordered triple ``(lo, x, hi)`` with ``lo <= x <= hi``."""
    return st.tuples(
        _dec_strategy(min_val, max_val, places=4),
        _dec_strategy(min_val, max_val, places=4),
        _dec_strategy(min_val, max_val, places=4),
    ).map(lambda t: tuple(sorted(t)))  # type: ignore[return-value]


# ---------------------------------------------------------------------------
# 1. Fundamental Theorem of Interval Arithmetic (Exact Rational Oracle)
# ---------------------------------------------------------------------------


@settings(max_examples=120, derandomize=True, deadline=None)
@given(
    ix=_interval_and_point(),
    iy=_interval_and_point(),
    prec=st.sampled_from([6, 10, 34]),
)
def test_fundamental_theorem_add_sub_mul(
    ix: tuple[Decimal, Decimal, Decimal],
    iy: tuple[Decimal, Decimal, Decimal],
    prec: int,
) -> None:
    x_lo, x, x_hi = ix
    y_lo, y, y_hi = iy
    iv_x = DecimalInterval(x_lo, x_hi, prec=prec)
    iv_y = DecimalInterval(y_lo, y_hi, prec=prec)

    fx, fy = Fraction(x), Fraction(y)

    # Containment of exact input points after outward constructor rounding.
    assert Fraction(iv_x.lo) <= fx <= Fraction(iv_x.hi)
    assert Fraction(iv_y.lo) <= fy <= Fraction(iv_y.hi)

    s = iv_x + iv_y
    assert Fraction(s.lo) <= fx + fy <= Fraction(s.hi)

    d = iv_x - iv_y
    assert Fraction(d.lo) <= fx - fy <= Fraction(d.hi)

    p = iv_x * iv_y
    assert Fraction(p.lo) <= fx * fy <= Fraction(p.hi)


@settings(max_examples=120, derandomize=True, deadline=None)
@given(
    ix=_interval_and_point(),
    iy_pos=st.tuples(
        _dec_strategy("0.01", "500", places=4),
        _dec_strategy("0.01", "500", places=4),
        _dec_strategy("0.01", "500", places=4),
    ).map(lambda t: tuple(sorted(t))),
    negate_y=st.booleans(),
    prec=st.sampled_from([6, 10, 34]),
)
def test_fundamental_theorem_division(
    ix: tuple[Decimal, Decimal, Decimal],
    iy_pos: tuple[Decimal, Decimal, Decimal],
    negate_y: bool,
    prec: int,
) -> None:
    x_lo, x, x_hi = ix
    y_lo, y, y_hi = iy_pos
    if negate_y:
        y_lo, y, y_hi = -y_hi, -y, -y_lo

    iv_x = DecimalInterval(x_lo, x_hi, prec=prec)
    iv_y = DecimalInterval(y_lo, y_hi, prec=prec)
    # Guard against low-precision rounding pushing endpoint across zero.
    if iv_y.lo <= ZERO <= iv_y.hi:
        return

    q = iv_x / iv_y
    exact_q = Fraction(x) / Fraction(y)
    assert Fraction(q.lo) <= exact_q <= Fraction(q.hi)
    assert q.decoration == IntervalDecoration.COM


@settings(max_examples=120, derandomize=True, deadline=None)
@given(
    ix=st.tuples(
        _dec_strategy("0", "10000", places=4),
        _dec_strategy("0", "10000", places=4),
        _dec_strategy("0", "10000", places=4),
    ).map(lambda t: tuple(sorted(t))),
    prec=st.sampled_from([6, 10, 34]),
)
def test_certified_sqrt_outward_enclosure(
    ix: tuple[Decimal, Decimal, Decimal],
    prec: int,
) -> None:
    lo, x, hi = ix
    iv = DecimalInterval(lo, hi, prec=prec)
    root = iv.sqrt()
    assert root.lo >= ZERO
    assert Fraction(root.lo) ** 2 <= Fraction(lo)
    assert Fraction(root.hi) ** 2 >= Fraction(hi)
    assert Fraction(root.lo) ** 2 <= Fraction(x) <= Fraction(root.hi) ** 2


def test_sqrt_non_perfect_square_strict_outward_bracket() -> None:
    two = DecimalInterval.exact("2", prec=6)
    root = two.sqrt()
    assert root.lo < root.hi
    assert root.lo * root.lo < Decimal("2") < root.hi * root.hi
    assert root.lo == Decimal("1.41421")
    assert root.hi == Decimal("1.41422")


@settings(max_examples=100, derandomize=True, deadline=None)
@given(
    ix=_interval_and_point("-50", "50"),
    exp=st.integers(min_value=0, max_value=6),
    prec=st.sampled_from([6, 12, 34]),
)
def test_fundamental_theorem_integer_power(
    ix: tuple[Decimal, Decimal, Decimal],
    exp: int,
    prec: int,
) -> None:
    lo, x, hi = ix
    iv = DecimalInterval(lo, hi, prec=prec)
    res = iv**exp
    exact_val = Fraction(x) ** exp
    assert Fraction(res.lo) <= exact_val <= Fraction(res.hi)


def test_ieee1788_decorations_and_domain_guards() -> None:
    zero_crossing = DecimalInterval("-1", "2")
    num = DecimalInterval("10", "20")

    with pytest.raises(IntervalDomainError):
        _ = num / zero_crossing
    safe_div = num.div_safe(zero_crossing)
    assert safe_div.is_nai
    assert safe_div.decoration == IntervalDecoration.ILL

    with pytest.raises(IntervalDomainError):
        _ = zero_crossing.sqrt()
    safe_sqrt = zero_crossing.sqrt_safe()
    assert safe_sqrt.decoration == IntervalDecoration.TRV
    assert safe_sqrt.lo == ZERO
    assert safe_sqrt.hi * safe_sqrt.hi >= Decimal("2")

    neg_iv = DecimalInterval("-9", "-4")
    assert neg_iv.sqrt_safe().is_nai
    assert min_decoration(IntervalDecoration.COM, IntervalDecoration.TRV) == IntervalDecoration.TRV
    assert min_decoration(IntervalDecoration.DAC, IntervalDecoration.ILL) == IntervalDecoration.ILL


def test_aerospace_margin_of_safety_and_reserve_factor() -> None:
    # Nominal Al-7075-T6 F_tu = 510 MPa +/- 3% allowable scatter; stress = 310 MPa +/- 5%; SF = 1.5
    allowable = DecimalInterval.from_nominal_tolerance("510", rel_tol="0.03")
    stress_pass = DecimalInterval.from_nominal_tolerance("280", rel_tol="0.05")
    env_pass = margin_of_safety_interval(allowable, stress_pass, safety_factor="1.5")
    assert env_pass.status == MarginStatus.PASS_ALL_REALIZATIONS
    assert env_pass.margin_of_safety.lo >= ZERO
    assert env_pass.compliance_notice == COMPLIANCE_NOTICE

    # Borderline case where epistemic tolerance straddles MS = 0 -> fail-closed ABSTAIN
    stress_border = DecimalInterval.from_nominal_tolerance("340", rel_tol="0.05")
    env_border = margin_of_safety_interval(allowable, stress_border, safety_factor="1.5")
    assert env_border.status == MarginStatus.INDETERMINATE_ABSTAIN
    assert env_border.margin_of_safety.lo < ZERO <= env_border.margin_of_safety.hi

    # Clear failure across all realizations
    stress_fail = DecimalInterval.from_nominal_tolerance("420", rel_tol="0.05")
    env_fail = margin_of_safety_interval(allowable, stress_fail, safety_factor="1.5")
    assert env_fail.status == MarginStatus.FAIL_ALL_REALIZATIONS
    assert env_fail.margin_of_safety.hi < ZERO

    # Deterministic JCS provenance & zero-float serialization
    d1 = env_border.to_dict()
    d2 = env_border.to_dict()
    assert d1 == d2
    assert d1["compliance_notice"] == COMPLIANCE_NOTICE
    assert len(d1["canonical_sha256"]) == 64
    assert canonical_jcs_bytes(d1) == canonical_jcs_bytes(d2)

    # Zero-stress / negative-stress denominator fails closed
    with pytest.raises(IntervalDomainError):
        reserve_factor_interval(allowable, DecimalInterval("-5", "10"), "1.5")


# ---------------------------------------------------------------------------
# 2. First-Order Affine Arithmetic Soundness & Dependency Cancellation
# ---------------------------------------------------------------------------


@settings(max_examples=120, derandomize=True, deadline=None)
@given(
    x0=_dec_strategy("-100", "100", places=3),
    x1=_dec_strategy("-20", "20", places=3),
    x2=_dec_strategy("-20", "20", places=3),
    y0=_dec_strategy("-100", "100", places=3),
    y1=_dec_strategy("-20", "20", places=3),
    y2=_dec_strategy("-20", "20", places=3),
    e1=_dec_strategy("-1", "1", places=4),
    e2=_dec_strategy("-1", "1", places=4),
    prec=st.sampled_from([6, 12, 34]),
)
def test_affine_arithmetic_soundness_exact_oracle(
    x0: Decimal,
    x1: Decimal,
    x2: Decimal,
    y0: Decimal,
    y1: Decimal,
    y2: Decimal,
    e1: Decimal,
    e2: Decimal,
    prec: int,
) -> None:
    ax = AffineDecimal(center=x0, terms=(("e1", x1), ("e2", x2)), prec=prec)
    ay = AffineDecimal(center=y0, terms=(("e1", y1), ("e2", y2)), prec=prec)

    fe1, fe2 = Fraction(e1), Fraction(e2)
    vx = Fraction(x0) + Fraction(x1) * fe1 + Fraction(x2) * fe2
    vy = Fraction(y0) + Fraction(y1) * fe1 + Fraction(y2) * fe2

    for aff_res, exact_val in (
        (ax + ay, vx + vy),
        (ax - ay, vx - vy),
        (ax * ay, vx * vy),
        (ax - ax, Fraction(0)),
    ):
        iv = aff_res.to_interval()
        assert Fraction(iv.lo) <= exact_val <= Fraction(iv.hi)


def test_affine_defeats_dependency_explosion() -> None:
    # Shared load-factor uncertainty +/- 5% affecting both primary and backup load path
    iv_x = DecimalInterval.from_nominal_tolerance("200", rel_tol="0.05")
    naive_diff = iv_x - iv_x
    assert naive_diff.width() == Decimal("40.00")

    aff_x = AffineDecimal.from_nominal_tolerance("200", symbol="load_nz", rel_tol="0.05")
    aff_diff = (aff_x - aff_x).to_interval()
    assert aff_diff.lo == ZERO
    assert aff_diff.hi == ZERO
    assert aff_diff.width() == ZERO

    # Correlated linear stress combination: 3*sigma - 2*sigma == sigma
    combo_aff = (Decimal("3") * aff_x - Decimal("2") * aff_x).to_interval()
    combo_naive = Decimal("3") * iv_x - Decimal("2") * iv_x
    assert combo_aff.width() < combo_naive.width()
    assert combo_aff.lo == iv_x.lo
    assert combo_aff.hi == iv_x.hi


# ---------------------------------------------------------------------------
# 3. Sequential E-Value Gate: Martingale Invariants, Ville Control & Power
# ---------------------------------------------------------------------------


@settings(max_examples=120, derandomize=True, deadline=None)
@given(
    mu0=_dec_strategy("0.05", "0.95", places=3),
    prefix=st.lists(_dec_strategy("0", "1", places=3), min_size=0, max_size=12),
    direction=st.sampled_from(
        [SequentialDirection.GREATER_THAN_NULL, SequentialDirection.LESS_THAN_NULL]
    ),
    strategy=st.sampled_from([BettingStrategy.MIXTURE_GRID, BettingStrategy.PREDICTABLE_PLUG_IN]),
    prec=st.sampled_from([10, 34]),
)
def test_evalue_conditional_supermartingale_invariant(
    mu0: Decimal,
    prefix: list[Decimal],
    direction: SequentialDirection,
    strategy: BettingStrategy,
    prec: int,
) -> None:
    """Exact rational verification of E_{H0}[W_t | F_{t-1}] <= W_{t-1} under Bernoulli(mu0)."""
    gate_one = SequentialEValueGate(
        null_mean=mu0,
        alpha=Decimal("0.05"),
        direction=direction,
        strategy=strategy,
        prec=prec,
    )
    gate_zero = SequentialEValueGate(
        null_mean=mu0,
        alpha=Decimal("0.05"),
        direction=direction,
        strategy=strategy,
        prec=prec,
    )
    for x in prefix:
        r1 = gate_one.update(x)
        r0 = gate_zero.update(x)
        assert r1.step_e_value >= ZERO
        assert r1.wealth >= ZERO
        assert r1.wealth == r0.wealth

    prev_w = Fraction(gate_one.wealth)
    w_if_one = Fraction(gate_one.update(ONE).wealth)
    w_if_zero = Fraction(gate_zero.update(ZERO).wealth)

    f_mu0 = Fraction(mu0)
    expected_next_w = f_mu0 * w_if_one + (Fraction(1) - f_mu0) * w_if_zero
    assert expected_next_w <= prev_w
    assert gate_one.anytime_p_value <= ONE
    assert gate_zero.anytime_p_value <= ONE


def test_ville_type1_error_control_and_power_simulation() -> None:
    """Deterministic zero-float Monte Carlo check of Ville's bound under continuous peeking."""
    rng = random.Random(20260401)
    n_streams = 300
    horizon = 60
    alpha = Decimal("0.05")

    # Under H0: true URUP = 0.05, null_mean = 0.05 -> false-alarm rate must stay <= alpha
    false_alarms = 0
    for _ in range(n_streams):
        gate = SequentialEValueGate(
            null_mean=Decimal("0.05"),
            alpha=alpha,
            direction=SequentialDirection.GREATER_THAN_NULL,
            strategy=BettingStrategy.MIXTURE_GRID,
        )
        for _t in range(horizon):
            obs = ONE if rng.randrange(1000) < 50 else ZERO
            gate.update(obs)
        if gate.rejected:
            false_alarms += 1

    # Under exact H0 with conservative mixture + floor rounding, empirical FPR <= 0.05.
    assert Decimal(false_alarms) / Decimal(n_streams) <= alpha

    # Under H1: URUP degrades from 0.05 to 0.25 -> gate reliably triggers early rejection.
    detections = 0
    for _ in range(100):
        gate_h1 = SequentialEValueGate(
            null_mean=Decimal("0.05"),
            alpha=alpha,
            direction=SequentialDirection.GREATER_THAN_NULL,
            strategy=BettingStrategy.MIXTURE_GRID,
        )
        for _t in range(horizon):
            obs = ONE if rng.randrange(1000) < 250 else ZERO
            gate_h1.update(obs)
        if gate_h1.rejected:
            detections += 1
    assert detections >= 90

    # Lower-tail test: clean coverage drops from 0.90 to 0.60 -> triggers rejection cleanly.
    cov_gate = SequentialEValueGate(
        null_mean=Decimal("0.90"),
        alpha=Decimal("0.01"),
        direction=SequentialDirection.LESS_THAN_NULL,
        strategy=BettingStrategy.PREDICTABLE_PLUG_IN,
    )
    for _t in range(80):
        obs = ONE if rng.randrange(1000) < 600 else ZERO
        cov_gate.update(obs)
    assert cov_gate.rejected
    assert cov_gate.rejected_at_step is not None
    summary = cov_gate.summary()
    assert summary["compliance_notice"] == COMPLIANCE_NOTICE
    assert summary["rejected"] is True
    assert len(summary["canonical_sha256"]) == 64


# ---------------------------------------------------------------------------
# 4. E-Value Merging, Stopped e-BH, and Anytime Confidence Sequence
# ---------------------------------------------------------------------------


@settings(max_examples=100, derandomize=True, deadline=None)
@given(
    e_vals=st.lists(_dec_strategy("0", "200", places=3), min_size=1, max_size=12),
    alpha=_dec_strategy("0.01", "0.25", places=3),
    boost_idx=st.integers(min_value=0, max_value=11),
    boost_delta=_dec_strategy("0", "50", places=3),
)
def test_stopped_ebh_properties_and_monotonicity(
    e_vals: list[Decimal],
    alpha: Decimal,
    boost_idx: int,
    boost_delta: Decimal,
) -> None:
    mapping = {f"H{i:02d}": v for i, v in enumerate(e_vals)}
    res = stopped_e_bh(mapping, alpha=alpha)
    assert res.num_hypotheses == len(e_vals)
    assert len(res.rejected_ids) == res.k_star

    # Every rejected hypothesis satisfies e >= K / (alpha * k_star) in exact rational arithmetic.
    if res.k_star > 0:
        exact_thresh = Fraction(len(e_vals)) / (Fraction(alpha) * Fraction(res.k_star))
        for hid in res.rejected_ids:
            assert Fraction(mapping[hid]) >= exact_thresh

    # Monotonicity: increasing one e-value never shrinks the rejection set size.
    idx = boost_idx % len(e_vals)
    boosted = dict(mapping)
    boosted[f"H{idx:02d}"] = boosted[f"H{idx:02d}"] + boost_delta
    res_boosted = stopped_e_bh(boosted, alpha=alpha)
    assert res_boosted.k_star >= res.k_star

    # Canonical JCS provenance stability.
    d = res.to_dict()
    assert d["compliance_notice"] == COMPLIANCE_NOTICE
    assert (
        sha256_jcs({k: v for k, v in d.items() if k != "canonical_sha256"}) == d["canonical_sha256"]
    )


@settings(max_examples=80, derandomize=True, deadline=None)
@given(
    e_vals=st.lists(_dec_strategy("0", "50", places=3), min_size=1, max_size=8),
    prec=st.sampled_from([6, 12, 34]),
)
def test_merge_e_values_conservative_rounding(e_vals: list[Decimal], prec: int) -> None:
    mean_m = merge_e_values_mean(e_vals, prec=prec)
    exact_mean = sum(Fraction(e) for e in e_vals) / Fraction(len(e_vals))
    assert Fraction(mean_m) <= exact_mean

    prod_m = merge_e_values_product(e_vals, prec=prec)
    exact_prod = Fraction(1)
    for e in e_vals:
        exact_prod *= Fraction(e)
    assert Fraction(prod_m) <= exact_prod

    # Weighted average rejects weight sum > 1.
    with pytest.raises(ValueError):
        merge_e_values_mean([ONE, ONE], weights=[Decimal("0.6"), Decimal("0.5")])


def test_anytime_confidence_sequence_coverage_and_shrinkage() -> None:
    # Empty sequence returns full [0, 1].
    empty_cs = anytime_confidence_sequence([], alpha="0.05")
    assert empty_cs.lo == ZERO
    assert empty_cs.hi == ONE

    # Empirical anytime coverage over 120 streams of length 50 with true mean 0.30.
    rng = random.Random(20260402)
    true_mu = Decimal("0.30")
    miscoverages = 0
    n_streams = 120
    for _ in range(n_streams):
        stream: list[Decimal] = []
        ever_missed = False
        for t in range(1, 51):
            stream.append(ONE if rng.randrange(1000) < 300 else ZERO)
            if t in (10, 25, 50):
                cs = anytime_confidence_sequence(stream, alpha="0.05", bisection_steps=28)
                assert ZERO <= cs.lo <= cs.hi <= ONE
                if not cs.contains(true_mu):
                    ever_missed = True
                    break
        if ever_missed:
            miscoverages += 1

    # Anytime miscoverage rate must stay <= alpha = 0.05.
    assert Decimal(miscoverages) / Decimal(n_streams) <= Decimal("0.05")

    # Shrinkage check on deterministic stream of 200 alternating observations (mean 0.5).
    stream_20 = [ONE if i % 2 == 0 else ZERO for i in range(20)]
    stream_200 = [ONE if i % 2 == 0 else ZERO for i in range(200)]
    cs_20 = anytime_confidence_sequence(stream_20, alpha="0.05")
    cs_200 = anytime_confidence_sequence(stream_200, alpha="0.05")
    assert cs_20.contains(Decimal("0.5"))
    assert cs_200.contains(Decimal("0.5"))
    assert cs_200.width() < cs_20.width()


# ---------------------------------------------------------------------------
# 5. Zero-Float Policy & Static AST Hygiene
# ---------------------------------------------------------------------------


def test_runtime_rejects_float_and_bool_inputs() -> None:
    runtime_float = 1 / 2  # Produces a Python float without a float literal or float() call.
    assert isinstance(runtime_float, type(1 / 2))

    with pytest.raises(TypeError):
        DecimalInterval(runtime_float, ONE)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        DecimalInterval(True, ONE)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        AffineDecimal(center=runtime_float)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        SequentialEValueGate(null_mean=runtime_float)  # type: ignore[arg-type]

    gate = SequentialEValueGate(null_mean="0.1")
    with pytest.raises(TypeError):
        gate.update(runtime_float)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        gate.update(True)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        stopped_e_bh({"H1": runtime_float})  # type: ignore[dict-item]
    with pytest.raises(TypeError):
        anytime_confidence_sequence([runtime_float])  # type: ignore[list-item]


def test_zero_float_ast_in_module_and_tests() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    targets = [
        repo_root / "src" / "evidence_benchmarks" / "interval_and_evalue.py",
        Path(__file__).resolve(),
    ]
    for path in targets:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            assert not (isinstance(node, ast.Constant) and isinstance(node.value, float)), (
                f"Float literal found in {path}:{node.lineno}"
            )
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                assert node.func.id != "float", f"float() call found in {path}:{node.lineno}"
