"""Pure-Decimal outward-rounded interval/affine arithmetic and anytime-valid e-value gates.

Disclaimer: This tool assists a human reviewer. It does not determine compliance.

Implements two verification-grade pure-``Decimal`` primitives (zero Python ``float`` literals
or ``float()`` calls, zero third-party runtime dependencies):

1. **Outward-Rounded Interval & First-Order Affine Arithmetic** (``DecimalInterval``,
   ``AffineDecimal``):
   - IEEE 1788-2015–inspired decorations (``COM``, ``DAC``, ``DEF``, ``TRV``, ``ILL``).
   - Strict directional rounding via isolated ``Decimal`` contexts (``ROUND_FLOOR`` for lower
     bounds, ``ROUND_CEILING`` for upper bounds), eliminating binary radix-10 conversion error.
   - Certified outward-rounded square root (verified by exact square bracketing, since Python's
     ``Context.sqrt()`` ignores directed rounding modes and always uses ``ROUND_HALF_EVEN``).
   - First-order affine forms tracking shared epistemic uncertainty symbols (e.g., material
     allowable scatter and load-factor tolerances) to mitigate interval dependency overestimation
     in aerospace Margin-of-Safety (MoS) and Reserve-Factor (RF) expressions.

2. **Anytime-Valid Sequential E-Value Testing & Confidence Sequences**
   (``SequentialEValueGate``, ``stopped_e_bh``, ``anytime_confidence_sequence``):
   - Predictable betting-martingale e-processes (mixture-grid and empirical-Bernstein plug-in)
     for bounded outcomes ``X_t in [0, 1]`` with Ville's inequality Type-I error control
     ``P_{H0}(exists t >= 1: W_t >= 1/alpha) <= alpha`` under optional stopping and continuous
     benchmark iteration (anti-p-hacking).
   - Conservative directional rounding: step e-values and cumulative wealth are rounded downward
     (``ROUND_FLOOR``) while rejection thresholds ``1/alpha`` are rounded upward (``ROUND_CEILING``)
     so finite-precision rounding can never inflate an e-value into a false rejection.
   - Multi-suite e-value merging (arithmetic mean under arbitrary dependence; product under
     independence/filtration) and stopped e-BH anytime-valid FDR control.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from contextlib import AbstractContextManager
from dataclasses import dataclass
from decimal import (
    ROUND_CEILING,
    ROUND_FLOOR,
    ROUND_HALF_EVEN,
    Context,
    Decimal,
    DivisionByZero,
    InvalidOperation,
    Overflow,
    localcontext,
)
from enum import StrEnum
from typing import Any

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.decimal_stats import to_decimal
from evidence_benchmarks.provenance import sha256_jcs

ZERO = Decimal("0")
ONE = Decimal("1")
TWO = Decimal("2")
HALF = Decimal("0.5")
QUARTER = Decimal("0.25")
DEFAULT_PREC = 34
MIN_PREC = 4

# Default fixed betting fractions c_m in (0, 1) for mixture-grid e-processes.
DEFAULT_MIXTURE_GRID: tuple[Decimal, ...] = (
    Decimal("0.05"),
    Decimal("0.15"),
    Decimal("0.30"),
    Decimal("0.50"),
    Decimal("0.70"),
    Decimal("0.85"),
)

# Default fixed-lambda betting grid for strictly monotone confidence sequence inversion.
DEFAULT_CS_LAMBDA_GRID: tuple[Decimal, ...] = (
    Decimal("0.02"),
    Decimal("0.05"),
    Decimal("0.10"),
    Decimal("0.20"),
    Decimal("0.35"),
    Decimal("0.50"),
    Decimal("0.70"),
    Decimal("0.85"),
    Decimal("0.95"),
)


class IntervalDomainError(ValueError):
    """Raised when an interval operation violates a function's mathematical domain."""


class IntervalDecoration(StrEnum):
    """IEEE 1788-2015 inspired interval computation-history decorations."""

    COM = "com"  # Common: nonempty, bounded, defined and continuous everywhere
    DAC = "dac"  # Defined and continuous
    DEF = "def"  # Defined on all inputs
    TRV = "trv"  # Trivial: fallback after domain restriction or empty/partial projection
    ILL = "ill"  # Ill-formed (NaI): domain violation


_DECORATION_RANK: dict[IntervalDecoration, int] = {
    IntervalDecoration.ILL: 0,
    IntervalDecoration.TRV: 1,
    IntervalDecoration.DEF: 2,
    IntervalDecoration.DAC: 3,
    IntervalDecoration.COM: 4,
}


def min_decoration(a: IntervalDecoration, b: IntervalDecoration) -> IntervalDecoration:
    """Return the lattice meet (minimum) of two IEEE 1788 decorations."""
    return a if _DECORATION_RANK[a] <= _DECORATION_RANK[b] else b


class MarginStatus(StrEnum):
    """Fail-closed aerospace Margin-of-Safety interval verdict."""

    PASS_ALL_REALIZATIONS = "pass_all_realizations"
    FAIL_ALL_REALIZATIONS = "fail_all_realizations"
    INDETERMINATE_ABSTAIN = "indeterminate_abstain"


class SequentialDirection(StrEnum):
    """One-sided sequential hypothesis direction for bounded outcomes X_t in [0, 1]."""

    # H0: E[X_t | F_{t-1}] <= mu_0  vs  H1: mean > mu_0 (e.g., URUP / failure-rate alarm)
    GREATER_THAN_NULL = "greater_than_null"
    # H0: E[X_t | F_{t-1}] >= mu_0  vs  H1: mean < mu_0 (e.g., coverage / pass^k drop alarm)
    LESS_THAN_NULL = "less_than_null"


class BettingStrategy(StrEnum):
    """Predictable betting strategy for constructing bounded-mean e-processes."""

    MIXTURE_GRID = "mixture_grid"
    PREDICTABLE_PLUG_IN = "predictable_plug_in"


def _canon_zero(val: Decimal) -> Decimal:
    if val.is_zero() and val.is_signed():
        return -val
    return val


def _validate_prec(prec: int) -> int:
    if isinstance(prec, bool) or not isinstance(prec, int):
        raise TypeError(f"prec must be int; got {type(prec).__name__}")
    if prec < MIN_PREC:
        raise ValueError(f"prec must be >= {MIN_PREC}; got {prec}")
    return prec


def _directed_context(prec: int, rounding: str) -> AbstractContextManager[Context]:
    _validate_prec(prec)
    ctx = Context(
        prec=prec,
        rounding=rounding,
        Emin=-999999,
        Emax=999999,
        capitals=1,
        clamp=0,
        flags=[],
        traps=[InvalidOperation, DivisionByZero, Overflow],
    )
    return localcontext(ctx)


def _floor_ctx(prec: int) -> AbstractContextManager[Context]:
    return _directed_context(prec, ROUND_FLOOR)


def _ceil_ctx(prec: int) -> AbstractContextManager[Context]:
    return _directed_context(prec, ROUND_CEILING)


def _he_ctx(prec: int) -> AbstractContextManager[Context]:
    return _directed_context(prec, ROUND_HALF_EVEN)


def _round_floor(val: Decimal, prec: int) -> Decimal:
    with _floor_ctx(prec) as ctx:
        return _canon_zero(ctx.plus(val))


def _round_ceil(val: Decimal, prec: int) -> Decimal:
    with _ceil_ctx(prec) as ctx:
        return _canon_zero(ctx.plus(val))


def _exact_digits(val: Decimal) -> int:
    return len(val.as_tuple().digits)


def _certified_sqrt_bounds(val: Decimal, prec: int) -> tuple[Decimal, Decimal]:
    """Compute provably outward-rounded [lo, hi] enclosing sqrt(val) at precision ``prec``.

    Python's ``Context.sqrt()`` ignores directed rounding modes and always rounds with
    ``ROUND_HALF_EVEN``. This helper verifies ``lo * lo <= val <= hi * hi`` in an exact
    higher-precision context and adjusts by 1 ULP outward whenever required.
    """
    if val < ZERO:
        raise IntervalDomainError(f"sqrt domain violation: negative value {val}")
    if val == ZERO:
        return (ZERO, ZERO)

    with _he_ctx(prec) as ctx_he:
        root_he = _canon_zero(ctx_he.sqrt(val))

    exact_prec = max(2 * prec + 12, _exact_digits(val) + 12)
    with _he_ctx(exact_prec) as ctx_exact:
        sq = ctx_exact.multiply(root_he, root_he)

        lo = root_he
        if sq > val:
            with _floor_ctx(prec) as ctx_f:
                lo = _canon_zero(ctx_f.next_minus(lo))
            while lo > ZERO and ctx_exact.multiply(lo, lo) > val:
                with _floor_ctx(prec) as ctx_f:
                    lo = _canon_zero(ctx_f.next_minus(lo))
            if lo < ZERO:
                lo = ZERO

        hi = root_he
        if sq < val:
            with _ceil_ctx(prec) as ctx_c:
                hi = _canon_zero(ctx_c.next_plus(hi))
            while ctx_exact.multiply(hi, hi) < val:
                with _ceil_ctx(prec) as ctx_c:
                    hi = _canon_zero(ctx_c.next_plus(hi))

    return (lo, hi)


def _pow_nonneg_bounds(base: Decimal, exp: int, prec: int) -> tuple[Decimal, Decimal]:
    """Compute outward-rounded [lo, hi] for ``base ** exp`` with ``base >= 0`` and ``exp >= 0``."""
    if exp == 0:
        return (ONE, ONE)
    if base == ZERO:
        return (ZERO, ZERO)
    if exp == 1:
        return (_round_floor(base, prec), _round_ceil(base, prec))

    # Binary exponentiation with strict FLOOR for lower bound and CEILING for upper bound.
    lo_res = ONE
    hi_res = ONE
    lo_pow = _round_floor(base, prec)
    hi_pow = _round_ceil(base, prec)
    n = exp
    while n > 0:
        if n & 1:
            with _floor_ctx(prec) as ctx_f:
                lo_res = _canon_zero(ctx_f.multiply(lo_res, lo_pow))
            with _ceil_ctx(prec) as ctx_c:
                hi_res = _canon_zero(ctx_c.multiply(hi_res, hi_pow))
        n >>= 1
        if n > 0:
            with _floor_ctx(prec) as ctx_f:
                lo_pow = _canon_zero(ctx_f.multiply(lo_pow, lo_pow))
            with _ceil_ctx(prec) as ctx_c:
                hi_pow = _canon_zero(ctx_c.multiply(hi_pow, hi_pow))
    return (lo_res, hi_res)


@dataclass(frozen=True)
class DecimalInterval:
    """Outward-rounded closed decimal interval ``[lo, hi]`` with IEEE 1788 decoration.

    All arithmetic rounds ``lo`` toward ``-infinity`` (``ROUND_FLOOR``) and ``hi`` toward
    ``+infinity`` (``ROUND_CEILING``) at precision ``prec``, guaranteeing the Fundamental
    Theorem of Interval Arithmetic in pure base-10 arithmetic.
    """

    lo: Decimal
    hi: Decimal
    prec: int = DEFAULT_PREC
    decoration: IntervalDecoration = IntervalDecoration.COM

    def __post_init__(self) -> None:
        prec = _validate_prec(self.prec)
        if not isinstance(self.decoration, IntervalDecoration):
            raise TypeError(f"decoration must be IntervalDecoration; got {self.decoration!r}")

        if self.decoration == IntervalDecoration.ILL:
            object.__setattr__(self, "lo", ZERO)
            object.__setattr__(self, "hi", ZERO)
            object.__setattr__(self, "prec", prec)
            return

        lo_raw = to_decimal(self.lo, "lo")
        hi_raw = to_decimal(self.hi, "hi")
        if lo_raw > hi_raw:
            raise ValueError(f"Interval lower bound {lo_raw} exceeds upper bound {hi_raw}")

        lo_out = _round_floor(lo_raw, prec)
        hi_out = _round_ceil(hi_raw, prec)
        object.__setattr__(self, "lo", lo_out)
        object.__setattr__(self, "hi", hi_out)
        object.__setattr__(self, "prec", prec)

    @classmethod
    def exact(
        cls,
        value: Decimal | int | str,
        prec: int = DEFAULT_PREC,
    ) -> DecimalInterval:
        """Create a point interval enclosing a single finite value outward-rounded to ``prec``."""
        d = to_decimal(value, "value")
        return cls(lo=d, hi=d, prec=prec, decoration=IntervalDecoration.COM)

    @classmethod
    def nai(cls, prec: int = DEFAULT_PREC) -> DecimalInterval:
        """Return an IEEE 1788 ill-formed interval (NaI)."""
        return cls(lo=ZERO, hi=ZERO, prec=prec, decoration=IntervalDecoration.ILL)

    @classmethod
    def from_nominal_tolerance(
        cls,
        nominal: Decimal | int | str,
        *,
        rel_tol: Decimal | int | str | None = None,
        abs_tol: Decimal | int | str | None = None,
        prec: int = DEFAULT_PREC,
    ) -> DecimalInterval:
        """Construct an outward-rounded interval from a nominal value and epistemic tolerance.

        Supports relative tolerance (e.g., ``Decimal("0.03")`` for ±3% allowable scatter),
        absolute tolerance, or both combined additively (conservative envelope).
        """
        _validate_prec(prec)
        nom = to_decimal(nominal, "nominal")
        half_width = ZERO
        if rel_tol is not None:
            rt = to_decimal(rel_tol, "rel_tol")
            if rt < ZERO:
                raise ValueError(f"rel_tol must be >= 0; got {rt}")
            with _ceil_ctx(prec) as ctx_c:
                half_width = ctx_c.add(half_width, ctx_c.multiply(abs(nom), rt))
        if abs_tol is not None:
            at = to_decimal(abs_tol, "abs_tol")
            if at < ZERO:
                raise ValueError(f"abs_tol must be >= 0; got {at}")
            with _ceil_ctx(prec) as ctx_c:
                half_width = ctx_c.add(half_width, at)

        with _floor_ctx(prec) as ctx_f:
            lo = _canon_zero(ctx_f.subtract(nom, half_width))
        with _ceil_ctx(prec) as ctx_c:
            hi = _canon_zero(ctx_c.add(nom, half_width))
        return cls(lo=lo, hi=hi, prec=prec, decoration=IntervalDecoration.COM)

    @property
    def is_nai(self) -> bool:
        return self.decoration == IntervalDecoration.ILL

    def _require_valid(self, op_name: str) -> None:
        if self.is_nai:
            raise IntervalDomainError(f"Cannot perform '{op_name}' on NaI (ILL) interval")

    def _coerce_other(self, other: DecimalInterval | Decimal | int | str) -> DecimalInterval:
        if isinstance(other, DecimalInterval):
            return other
        return DecimalInterval.exact(other, prec=self.prec)

    def _op_prec(self, other: DecimalInterval) -> int:
        return min(self.prec, other.prec)

    def midpoint(self) -> Decimal:
        """Return midpoint ``(lo + hi) / 2`` in ``ROUND_HALF_EVEN`` context at ``prec``."""
        self._require_valid("midpoint")
        with _he_ctx(self.prec) as ctx:
            return _canon_zero(ctx.divide(ctx.add(self.lo, self.hi), TWO))

    def width(self) -> Decimal:
        """Return conservative upper bound on width ``hi - lo`` (rounded upward)."""
        self._require_valid("width")
        with _ceil_ctx(self.prec) as ctx_c:
            return _canon_zero(ctx_c.subtract(self.hi, self.lo))

    def radius(self) -> Decimal:
        """Return conservative upper bound on radius ``max(hi - mid, mid - lo)``."""
        self._require_valid("radius")
        mid = self.midpoint()
        with _ceil_ctx(self.prec) as ctx_c:
            r_hi = ctx_c.subtract(self.hi, mid)
            r_lo = ctx_c.subtract(mid, self.lo)
            return _canon_zero(max(r_hi, r_lo))

    def contains(self, value: Decimal | int | str) -> bool:
        """Return True iff finite scalar ``value`` lies inside ``[lo, hi]``."""
        if self.is_nai:
            return False
        d = to_decimal(value, "value")
        return self.lo <= d <= self.hi

    def is_subset_of(self, other: DecimalInterval) -> bool:
        """Return True iff ``self`` is enclosed inside ``other``."""
        if self.is_nai or other.is_nai:
            return False
        return other.lo <= self.lo and self.hi <= other.hi

    def hull(self, other: DecimalInterval) -> DecimalInterval:
        """Return the tightest interval enclosing ``self U other``."""
        self._require_valid("hull")
        other._require_valid("hull")
        p = self._op_prec(other)
        return DecimalInterval(
            lo=min(self.lo, other.lo),
            hi=max(self.hi, other.hi),
            prec=p,
            decoration=min_decoration(self.decoration, other.decoration),
        )

    def intersection(self, other: DecimalInterval) -> DecimalInterval | None:
        """Return ``self intersect other`` or ``None`` if disjoint."""
        self._require_valid("intersection")
        other._require_valid("intersection")
        lo = max(self.lo, other.lo)
        hi = min(self.hi, other.hi)
        if lo > hi:
            return None
        p = self._op_prec(other)
        return DecimalInterval(
            lo=lo,
            hi=hi,
            prec=p,
            decoration=IntervalDecoration.TRV,
        )

    def __neg__(self) -> DecimalInterval:
        if self.is_nai:
            return self
        return DecimalInterval(
            lo=-self.hi,
            hi=-self.lo,
            prec=self.prec,
            decoration=self.decoration,
        )

    def __abs__(self) -> DecimalInterval:
        if self.is_nai:
            return self
        if self.lo >= ZERO:
            return self
        if self.hi <= ZERO:
            return -self
        return DecimalInterval(
            lo=ZERO,
            hi=max(-self.lo, self.hi),
            prec=self.prec,
            decoration=self.decoration,
        )

    def __add__(self, other: DecimalInterval | Decimal | int | str) -> DecimalInterval:
        rhs = self._coerce_other(other)
        p = self._op_prec(rhs)
        if self.is_nai or rhs.is_nai:
            return DecimalInterval.nai(prec=p)
        with _floor_ctx(p) as ctx_f:
            lo = _canon_zero(ctx_f.add(self.lo, rhs.lo))
        with _ceil_ctx(p) as ctx_c:
            hi = _canon_zero(ctx_c.add(self.hi, rhs.hi))
        return DecimalInterval(
            lo=lo,
            hi=hi,
            prec=p,
            decoration=min_decoration(self.decoration, rhs.decoration),
        )

    def __radd__(self, other: Decimal | int | str) -> DecimalInterval:
        return self._coerce_other(other).__add__(self)

    def __sub__(self, other: DecimalInterval | Decimal | int | str) -> DecimalInterval:
        rhs = self._coerce_other(other)
        p = self._op_prec(rhs)
        if self.is_nai or rhs.is_nai:
            return DecimalInterval.nai(prec=p)
        with _floor_ctx(p) as ctx_f:
            lo = _canon_zero(ctx_f.subtract(self.lo, rhs.hi))
        with _ceil_ctx(p) as ctx_c:
            hi = _canon_zero(ctx_c.subtract(self.hi, rhs.lo))
        return DecimalInterval(
            lo=lo,
            hi=hi,
            prec=p,
            decoration=min_decoration(self.decoration, rhs.decoration),
        )

    def __rsub__(self, other: Decimal | int | str) -> DecimalInterval:
        return self._coerce_other(other).__sub__(self)

    def __mul__(self, other: DecimalInterval | Decimal | int | str) -> DecimalInterval:
        rhs = self._coerce_other(other)
        p = self._op_prec(rhs)
        if self.is_nai or rhs.is_nai:
            return DecimalInterval.nai(prec=p)
        corners = (
            (self.lo, rhs.lo),
            (self.lo, rhs.hi),
            (self.hi, rhs.lo),
            (self.hi, rhs.hi),
        )
        with _floor_ctx(p) as ctx_f:
            lo = _canon_zero(min(ctx_f.multiply(a, b) for a, b in corners))
        with _ceil_ctx(p) as ctx_c:
            hi = _canon_zero(max(ctx_c.multiply(a, b) for a, b in corners))
        return DecimalInterval(
            lo=lo,
            hi=hi,
            prec=p,
            decoration=min_decoration(self.decoration, rhs.decoration),
        )

    def __rmul__(self, other: Decimal | int | str) -> DecimalInterval:
        return self._coerce_other(other).__mul__(self)

    def div_safe(self, other: DecimalInterval | Decimal | int | str) -> DecimalInterval:
        """IEEE 1788 decorated division returning NaI (``ILL``) when divisor contains zero."""
        rhs = self._coerce_other(other)
        p = self._op_prec(rhs)
        if self.is_nai or rhs.is_nai:
            return DecimalInterval.nai(prec=p)
        if rhs.lo <= ZERO <= rhs.hi:
            return DecimalInterval.nai(prec=p)
        corners = (
            (self.lo, rhs.lo),
            (self.lo, rhs.hi),
            (self.hi, rhs.lo),
            (self.hi, rhs.hi),
        )
        with _floor_ctx(p) as ctx_f:
            lo = _canon_zero(min(ctx_f.divide(a, b) for a, b in corners))
        with _ceil_ctx(p) as ctx_c:
            hi = _canon_zero(max(ctx_c.divide(a, b) for a, b in corners))
        return DecimalInterval(
            lo=lo,
            hi=hi,
            prec=p,
            decoration=min_decoration(self.decoration, rhs.decoration),
        )

    def __truediv__(self, other: DecimalInterval | Decimal | int | str) -> DecimalInterval:
        rhs = self._coerce_other(other)
        if self.is_nai or rhs.is_nai:
            raise IntervalDomainError("Division involving NaI (ILL) interval")
        if rhs.lo <= ZERO <= rhs.hi:
            raise IntervalDomainError(
                f"Interval division by interval containing zero: [{rhs.lo}, {rhs.hi}]"
            )
        return self.div_safe(rhs)

    def __rtruediv__(self, other: Decimal | int | str) -> DecimalInterval:
        return self._coerce_other(other).__truediv__(self)

    def sqrt_safe(self) -> DecimalInterval:
        """IEEE 1788 decorated square root with certified outward rounding.

        - If ``hi < 0``: returns NaI (``ILL``).
        - If ``lo < 0 <= hi``: restricts domain to ``[0, hi]`` with ``TRV`` decoration.
        - If ``lo >= 0``: preserves decoration and certifies ``lo_out^2 <= lo`` and
          ``hi_out^2 >= hi``.
        """
        if self.is_nai or self.hi < ZERO:
            return DecimalInterval.nai(prec=self.prec)
        if self.lo < ZERO:
            _, hi_root = _certified_sqrt_bounds(self.hi, self.prec)
            return DecimalInterval(
                lo=ZERO,
                hi=hi_root,
                prec=self.prec,
                decoration=IntervalDecoration.TRV,
            )
        lo_root, _ = _certified_sqrt_bounds(self.lo, self.prec)
        _, hi_root = _certified_sqrt_bounds(self.hi, self.prec)
        return DecimalInterval(
            lo=lo_root,
            hi=hi_root,
            prec=self.prec,
            decoration=self.decoration,
        )

    def sqrt(self) -> DecimalInterval:
        """Fail-closed square root raising ``IntervalDomainError`` if ``lo < 0``."""
        self._require_valid("sqrt")
        if self.lo < ZERO:
            raise IntervalDomainError(
                f"Interval sqrt domain violation: [{self.lo}, {self.hi}] has negative values"
            )
        return self.sqrt_safe()

    def pow_int(self, exponent: int) -> DecimalInterval:
        """Outward-rounded integer power ``self ** exponent``."""
        if isinstance(exponent, bool) or not isinstance(exponent, int):
            raise TypeError(f"exponent must be strict int; got {type(exponent).__name__}")
        self._require_valid("pow_int")
        if exponent == 0:
            return DecimalInterval(lo=ONE, hi=ONE, prec=self.prec, decoration=self.decoration)
        if exponent < 0:
            if self.lo <= ZERO <= self.hi:
                raise IntervalDomainError(
                    f"Negative power {exponent} of interval containing zero: [{self.lo}, {self.hi}]"
                )
            pos = self.pow_int(-exponent)
            return DecimalInterval.exact(ONE, prec=self.prec) / pos

        if exponent % 2 == 0:
            if self.lo >= ZERO:
                lo_p, _ = _pow_nonneg_bounds(self.lo, exponent, self.prec)
                _, hi_p = _pow_nonneg_bounds(self.hi, exponent, self.prec)
                return DecimalInterval(lo=lo_p, hi=hi_p, prec=self.prec, decoration=self.decoration)
            if self.hi <= ZERO:
                lo_p, _ = _pow_nonneg_bounds(-self.hi, exponent, self.prec)
                _, hi_p = _pow_nonneg_bounds(-self.lo, exponent, self.prec)
                return DecimalInterval(lo=lo_p, hi=hi_p, prec=self.prec, decoration=self.decoration)
            max_abs = max(-self.lo, self.hi)
            _, hi_p = _pow_nonneg_bounds(max_abs, exponent, self.prec)
            return DecimalInterval(lo=ZERO, hi=hi_p, prec=self.prec, decoration=self.decoration)

        # Odd positive exponent: strictly monotone increasing on R.
        if self.lo >= ZERO:
            lo_p, _ = _pow_nonneg_bounds(self.lo, exponent, self.prec)
        else:
            _, mag_hi = _pow_nonneg_bounds(-self.lo, exponent, self.prec)
            lo_p = -mag_hi

        if self.hi >= ZERO:
            _, hi_p = _pow_nonneg_bounds(self.hi, exponent, self.prec)
        else:
            mag_lo, _ = _pow_nonneg_bounds(-self.hi, exponent, self.prec)
            hi_p = -mag_lo

        return DecimalInterval(lo=lo_p, hi=hi_p, prec=self.prec, decoration=self.decoration)

    def __pow__(self, exponent: int) -> DecimalInterval:
        return self.pow_int(exponent)

    def to_dict(self) -> dict[str, Any]:
        """Serialize to canonical zero-float JSON-compatible dictionary."""
        return {
            "lo": str(self.lo),
            "hi": str(self.hi),
            "prec": self.prec,
            "decoration": self.decoration.value,
        }


@dataclass(frozen=True)
class MarginOfSafetyEnvelope:
    """Verified aerospace Margin-of-Safety and Reserve-Factor interval evaluation."""

    reserve_factor: DecimalInterval
    margin_of_safety: DecimalInterval
    status: MarginStatus
    compliance_notice: str = COMPLIANCE_NOTICE

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "reserve_factor": self.reserve_factor.to_dict(),
            "margin_of_safety": self.margin_of_safety.to_dict(),
            "status": self.status.value,
            "compliance_notice": self.compliance_notice,
        }
        payload["canonical_sha256"] = sha256_jcs(payload)
        return payload


def reserve_factor_interval(
    allowable: DecimalInterval,
    applied_stress: DecimalInterval,
    safety_factor: DecimalInterval | Decimal | int | str = ONE,
) -> DecimalInterval:
    """Compute outward-rounded Reserve Factor ``RF = allowable / (SF * applied_stress)``.

    Requires strictly positive ``SF * applied_stress`` (fail-closed on zero/negative stress).
    """
    sf_iv = (
        safety_factor
        if isinstance(safety_factor, DecimalInterval)
        else DecimalInterval.exact(safety_factor, prec=min(allowable.prec, applied_stress.prec))
    )
    denom = sf_iv * applied_stress
    if denom.lo <= ZERO:
        raise IntervalDomainError(
            "Safety-factor * applied_stress must be strictly positive; "
            f"got [{denom.lo}, {denom.hi}]"
        )
    return allowable / denom


def margin_of_safety_interval(
    allowable: DecimalInterval,
    applied_stress: DecimalInterval,
    safety_factor: DecimalInterval | Decimal | int | str = ONE,
) -> MarginOfSafetyEnvelope:
    """Compute outward-rounded aerospace Margin of Safety ``MS = allowable / (SF * stress) - 1``.

    Classifies the resulting envelope into fail-closed reviewer states:
    - ``PASS_ALL_REALIZATIONS`` iff ``MS.lo >= 0``
    - ``FAIL_ALL_REALIZATIONS`` iff ``MS.hi < 0``
    - ``INDETERMINATE_ABSTAIN`` iff ``MS.lo < 0 <= MS.hi`` (straddles zero; requires reviewer)
    """
    rf = reserve_factor_interval(allowable, applied_stress, safety_factor)
    ms = rf - ONE
    if ms.lo >= ZERO:
        status = MarginStatus.PASS_ALL_REALIZATIONS
    elif ms.hi < ZERO:
        status = MarginStatus.FAIL_ALL_REALIZATIONS
    else:
        status = MarginStatus.INDETERMINATE_ABSTAIN
    return MarginOfSafetyEnvelope(reserve_factor=rf, margin_of_safety=ms, status=status)


def _scalar_op_with_error(
    op: str,
    a: Decimal,
    b: Decimal,
    prec: int,
) -> tuple[Decimal, Decimal]:
    """Perform a binary Decimal operation returning ``(rounded_value, upper_bound_abs_error)``."""
    with _floor_ctx(prec) as ctx_f:
        if op == "add":
            lo = ctx_f.add(a, b)
        elif op == "sub":
            lo = ctx_f.subtract(a, b)
        elif op == "mul":
            lo = ctx_f.multiply(a, b)
        else:
            raise ValueError(f"Unsupported scalar op: {op}")

    with _ceil_ctx(prec) as ctx_c:
        if op == "add":
            hi = ctx_c.add(a, b)
        elif op == "sub":
            hi = ctx_c.subtract(a, b)
        elif op == "mul":
            hi = ctx_c.multiply(a, b)
        else:
            raise ValueError(f"Unsupported scalar op: {op}")

    with _he_ctx(prec) as ctx_he:
        if op == "add":
            mid = _canon_zero(ctx_he.add(a, b))
        elif op == "sub":
            mid = _canon_zero(ctx_he.subtract(a, b))
        else:
            mid = _canon_zero(ctx_he.multiply(a, b))

    with _ceil_ctx(prec) as ctx_c:
        err = _canon_zero(max(ctx_c.subtract(hi, mid), ctx_c.subtract(mid, lo), ZERO))
    return (mid, err)


@dataclass(frozen=True)
class AffineDecimal:
    """First-order pure-Decimal affine form ``center + sum_k terms[k]*eps_k + error_radius*delta``.

    Each named noise symbol ``eps_k in [-1, 1]`` tracks shared epistemic uncertainty across
    correlated expressions (eliminating interval dependency explosion in linear combinations
    such as ``x - x`` or coupled load-factor terms). Every rounding error and nonlinear product
    remainder is conservatively accumulated into ``error_radius >= 0`` using ``ROUND_CEILING``.
    """

    center: Decimal
    terms: tuple[tuple[str, Decimal], ...] = ()
    error_radius: Decimal = ZERO
    prec: int = DEFAULT_PREC

    def __post_init__(self) -> None:
        prec = _validate_prec(self.prec)
        c_raw = to_decimal(self.center, "center")
        err_raw = to_decimal(self.error_radius, "error_radius")
        if err_raw < ZERO:
            raise ValueError(f"error_radius must be >= 0; got {err_raw}")

        # Outward-bound any rounding when normalizing center & terms to precision ``prec``.
        with _he_ctx(prec) as ctx_he:
            c_mid = _canon_zero(ctx_he.plus(c_raw))
        c_lo = _round_floor(c_raw, prec)
        c_hi = _round_ceil(c_raw, prec)
        with _ceil_ctx(prec) as ctx_c:
            extra_err = max(ctx_c.subtract(c_hi, c_mid), ctx_c.subtract(c_mid, c_lo), ZERO)
            total_err = ctx_c.add(ctx_c.plus(err_raw), extra_err)

        merged: dict[str, Decimal] = {}
        for sym, coeff_raw in self.terms:
            if not isinstance(sym, str) or not sym:
                raise ValueError(f"Noise symbol must be non-empty str; got {sym!r}")
            coeff = to_decimal(coeff_raw, f"terms[{sym}]")
            if sym in merged:
                new_c, r_err = _scalar_op_with_error("add", merged[sym], coeff, prec)
                merged[sym] = new_c
                with _ceil_ctx(prec) as ctx_c:
                    total_err = ctx_c.add(total_err, r_err)
            else:
                with _he_ctx(prec) as ctx_he:
                    cm = _canon_zero(ctx_he.plus(coeff))
                clo = _round_floor(coeff, prec)
                chi = _round_ceil(coeff, prec)
                with _ceil_ctx(prec) as ctx_c:
                    t_err = max(ctx_c.subtract(chi, cm), ctx_c.subtract(cm, clo), ZERO)
                    total_err = ctx_c.add(total_err, t_err)
                merged[sym] = cm

        cleaned = tuple((k, v) for k, v in sorted(merged.items()) if v != ZERO)
        object.__setattr__(self, "center", c_mid)
        object.__setattr__(self, "terms", cleaned)
        object.__setattr__(self, "error_radius", _canon_zero(total_err))
        object.__setattr__(self, "prec", prec)

    @classmethod
    def from_interval(
        cls,
        interval: DecimalInterval,
        symbol: str,
    ) -> AffineDecimal:
        """Convert a ``DecimalInterval`` into an ``AffineDecimal`` with noise symbol ``symbol``."""
        interval._require_valid("from_interval")
        p = interval.prec
        mid = interval.midpoint()
        rad = interval.radius()
        # Verify exact enclosure: [mid - rad, mid + rad] >= [lo, hi]; absorb residual.
        with _ceil_ctx(p) as ctx_c:
            err_lo = max(ctx_c.subtract(ctx_c.subtract(mid, rad), interval.lo), ZERO)
            err_hi = max(ctx_c.subtract(interval.hi, ctx_c.add(mid, rad)), ZERO)
            residual = max(err_lo, err_hi)
        return cls(
            center=mid,
            terms=((symbol, rad),) if rad != ZERO else (),
            error_radius=residual,
            prec=p,
        )

    @classmethod
    def from_nominal_tolerance(
        cls,
        nominal: Decimal | int | str,
        symbol: str,
        *,
        rel_tol: Decimal | int | str | None = None,
        abs_tol: Decimal | int | str | None = None,
        prec: int = DEFAULT_PREC,
    ) -> AffineDecimal:
        """Create an affine form from nominal value and tolerance tagged by ``symbol``."""
        iv = DecimalInterval.from_nominal_tolerance(
            nominal, rel_tol=rel_tol, abs_tol=abs_tol, prec=prec
        )
        return cls.from_interval(iv, symbol=symbol)

    def terms_map(self) -> dict[str, Decimal]:
        return dict(self.terms)

    def total_radius(self) -> Decimal:
        """Conservative upper bound on total deviation ``sum(|x_k|) + error_radius``."""
        with _ceil_ctx(self.prec) as ctx_c:
            acc = self.error_radius
            for _, coeff in self.terms:
                acc = ctx_c.add(acc, abs(coeff))
            return _canon_zero(acc)

    def to_interval(self) -> DecimalInterval:
        """Project affine form to a provably enclosing outward-rounded ``DecimalInterval``."""
        rad = self.total_radius()
        with _floor_ctx(self.prec) as ctx_f:
            lo = _canon_zero(ctx_f.subtract(self.center, rad))
        with _ceil_ctx(self.prec) as ctx_c:
            hi = _canon_zero(ctx_c.add(self.center, rad))
        return DecimalInterval(lo=lo, hi=hi, prec=self.prec, decoration=IntervalDecoration.COM)

    def _coerce(self, other: AffineDecimal | Decimal | int | str) -> AffineDecimal:
        if isinstance(other, AffineDecimal):
            return other
        return AffineDecimal(center=to_decimal(other, "other"), prec=self.prec)

    def __neg__(self) -> AffineDecimal:
        return AffineDecimal(
            center=-self.center,
            terms=tuple((k, -v) for k, v in self.terms),
            error_radius=self.error_radius,
            prec=self.prec,
        )

    def __add__(self, other: AffineDecimal | Decimal | int | str) -> AffineDecimal:
        rhs = self._coerce(other)
        p = min(self.prec, rhs.prec)
        c_new, c_err = _scalar_op_with_error("add", self.center, rhs.center, p)
        with _ceil_ctx(p) as ctx_c:
            err = ctx_c.add(ctx_c.add(self.error_radius, rhs.error_radius), c_err)

        left_map = self.terms_map()
        right_map = rhs.terms_map()
        keys = sorted(set(left_map) | set(right_map))
        new_terms: list[tuple[str, Decimal]] = []
        for k in keys:
            a = left_map.get(k, ZERO)
            b = right_map.get(k, ZERO)
            val, r_err = _scalar_op_with_error("add", a, b, p)
            with _ceil_ctx(p) as ctx_c:
                err = ctx_c.add(err, r_err)
            if val != ZERO:
                new_terms.append((k, val))
        return AffineDecimal(center=c_new, terms=tuple(new_terms), error_radius=err, prec=p)

    def __radd__(self, other: Decimal | int | str) -> AffineDecimal:
        return self._coerce(other).__add__(self)

    def __sub__(self, other: AffineDecimal | Decimal | int | str) -> AffineDecimal:
        return self.__add__(-self._coerce(other))

    def __rsub__(self, other: Decimal | int | str) -> AffineDecimal:
        return self._coerce(other).__sub__(self)

    def __mul__(self, other: AffineDecimal | Decimal | int | str) -> AffineDecimal:
        rhs = self._coerce(other)
        p = min(self.prec, rhs.prec)
        c_new, c_err = _scalar_op_with_error("mul", self.center, rhs.center, p)

        left_map = self.terms_map()
        right_map = rhs.terms_map()
        keys = sorted(set(left_map) | set(right_map))

        with _ceil_ctx(p) as ctx_c:
            err = c_err
            sx = ZERO
            for _, v in self.terms:
                sx = ctx_c.add(sx, abs(v))
            sy = ZERO
            for _, v in rhs.terms:
                sy = ctx_c.add(sy, abs(v))

            # Conservative upper bound on all quadratic + residual cross-terms:
            # (sx + rx)*(sy + ry) + |x0|*ry + |y0|*rx
            rx = self.error_radius
            ry = rhs.error_radius
            quad_bound = ctx_c.multiply(ctx_c.add(sx, rx), ctx_c.add(sy, ry))
            err = ctx_c.add(err, quad_bound)
            err = ctx_c.add(err, ctx_c.multiply(abs(self.center), ry))
            err = ctx_c.add(err, ctx_c.multiply(abs(rhs.center), rx))

        new_terms: list[tuple[str, Decimal]] = []
        for k in keys:
            xk = left_map.get(k, ZERO)
            yk = right_map.get(k, ZERO)
            t1, e1 = _scalar_op_with_error("mul", self.center, yk, p)
            t2, e2 = _scalar_op_with_error("mul", rhs.center, xk, p)
            val, e3 = _scalar_op_with_error("add", t1, t2, p)
            with _ceil_ctx(p) as ctx_c:
                err = ctx_c.add(err, ctx_c.add(ctx_c.add(e1, e2), e3))
            if val != ZERO:
                new_terms.append((k, val))

        return AffineDecimal(center=c_new, terms=tuple(new_terms), error_radius=err, prec=p)

    def __rmul__(self, other: Decimal | int | str) -> AffineDecimal:
        return self._coerce(other).__mul__(self)

    def to_dict(self) -> dict[str, Any]:
        return {
            "center": str(self.center),
            "terms": {k: str(v) for k, v in self.terms},
            "error_radius": str(self.error_radius),
            "prec": self.prec,
            "enclosure": self.to_interval().to_dict(),
        }


# ---------------------------------------------------------------------------
# Pillar 4: Anytime-Valid Sequential E-Value Gate & Stopped e-BH (Pure Decimal)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class EValueStepRecord:
    """Immutable audit record for one sequential observation update."""

    step: int
    observation: Decimal
    transformed_observation: Decimal
    step_e_value: Decimal
    wealth: Decimal
    running_max_wealth: Decimal
    rejected: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "step": self.step,
            "observation": str(self.observation),
            "transformed_observation": str(self.transformed_observation),
            "step_e_value": str(self.step_e_value),
            "wealth": str(self.wealth),
            "running_max_wealth": str(self.running_max_wealth),
            "rejected": self.rejected,
        }


class SequentialEValueGate:
    """Anytime-valid sequential hypothesis test for bounded benchmark metrics ``X_t in [0, 1]``.

    Constructs a nonnegative test supermartingale (e-process) ``W_t`` satisfying
    ``E_{H0}[W_t | F_{t-1}] <= W_{t-1}`` and ``W_0 = 1``. By Ville's inequality,
    ``P_{H0}(exists t >= 1: W_t >= 1/alpha) <= alpha`` under arbitrary optional stopping,
    data-dependent peeking, and continuous benchmark iteration.

    Rounding safety:
    - Step e-values and wealth are rounded **downward** (``ROUND_FLOOR``, floored at 0).
    - The rejection threshold ``1 / alpha`` is rounded **upward** (``ROUND_CEILING``).
    Thus finite-precision Decimal arithmetic is guaranteed never to inflate Type-I error.
    """

    def __init__(
        self,
        *,
        null_mean: Decimal | int | str,
        alpha: Decimal | int | str = Decimal("0.05"),
        direction: SequentialDirection = SequentialDirection.GREATER_THAN_NULL,
        strategy: BettingStrategy = BettingStrategy.MIXTURE_GRID,
        mixture_grid: Sequence[Decimal | int | str] = DEFAULT_MIXTURE_GRID,
        max_bet_fraction: Decimal | int | str = Decimal("0.75"),
        prec: int = DEFAULT_PREC,
    ) -> None:
        self._prec = _validate_prec(prec)
        self._null_mean = to_decimal(null_mean, "null_mean")
        if not (ZERO < self._null_mean < ONE):
            raise ValueError(f"null_mean must lie strictly in (0, 1); got {self._null_mean}")

        self._alpha = to_decimal(alpha, "alpha")
        if not (ZERO < self._alpha < ONE):
            raise ValueError(f"alpha must lie strictly in (0, 1); got {self._alpha}")

        if not isinstance(direction, SequentialDirection):
            raise TypeError(f"direction must be SequentialDirection; got {direction!r}")
        if not isinstance(strategy, BettingStrategy):
            raise TypeError(f"strategy must be BettingStrategy; got {strategy!r}")

        self._direction = direction
        self._strategy = strategy

        # Transform to canonical upper-tail test: H0: E[Y_t | F_{t-1}] <= nu_0.
        if direction == SequentialDirection.GREATER_THAN_NULL:
            self._nu0 = self._null_mean
        else:
            with _ceil_ctx(self._prec) as ctx_c:
                # Conservative upper bound on 1 - mu_0 makes H0 slightly harder to reject.
                self._nu0 = _canon_zero(ctx_c.subtract(ONE, self._null_mean))

        self._max_bet_fraction = to_decimal(max_bet_fraction, "max_bet_fraction")
        if not (ZERO < self._max_bet_fraction < ONE):
            raise ValueError(
                f"max_bet_fraction must lie strictly in (0, 1); got {self._max_bet_fraction}"
            )

        grid_vals = tuple(to_decimal(c, "mixture_grid") for c in mixture_grid)
        if not grid_vals:
            raise ValueError("mixture_grid must be non-empty")
        for c in grid_vals:
            if not (ZERO < c < ONE):
                raise ValueError(f"Each mixture_grid fraction must lie in (0, 1); got {c}")
        self._mixture_grid: tuple[Decimal, ...] = grid_vals

        # Precompute component lambdas (rounded DOWN so lambda * nu_0 <= c < 1 strictly).
        with _floor_ctx(self._prec) as ctx_f:
            self._component_lambdas: tuple[Decimal, ...] = tuple(
                _canon_zero(ctx_f.divide(c, self._nu0)) for c in self._mixture_grid
            )
            self._lambda_cap: Decimal = _canon_zero(ctx_f.divide(self._max_bet_fraction, self._nu0))

        # Conservative UPWARD-rounded rejection threshold 1 / alpha.
        with _ceil_ctx(self._prec) as ctx_c:
            self._threshold: Decimal = _canon_zero(ctx_c.divide(ONE, self._alpha))

        # Mutable sequential state.
        self._step: int = 0
        self._wealth: Decimal = ONE
        self._max_wealth: Decimal = ONE
        self._rejected_at_step: int | None = None
        self._component_wealths: list[Decimal] = [ONE for _ in self._component_lambdas]
        self._past_y: list[Decimal] = []
        self._history: list[EValueStepRecord] = []

    @property
    def null_mean(self) -> Decimal:
        return self._null_mean

    @property
    def alpha(self) -> Decimal:
        return self._alpha

    @property
    def threshold(self) -> Decimal:
        return self._threshold

    @property
    def direction(self) -> SequentialDirection:
        return self._direction

    @property
    def strategy(self) -> BettingStrategy:
        return self._strategy

    @property
    def step(self) -> int:
        return self._step

    @property
    def wealth(self) -> Decimal:
        return self._wealth

    @property
    def running_max_wealth(self) -> Decimal:
        return self._max_wealth

    @property
    def rejected(self) -> bool:
        return self._rejected_at_step is not None

    @property
    def rejected_at_step(self) -> int | None:
        return self._rejected_at_step

    @property
    def anytime_p_value(self) -> Decimal:
        """Anytime-valid p-value ``min(1, 1 / running_max_wealth)`` (rounded UP conservatively)."""
        if self._max_wealth <= ONE:
            return ONE
        with _ceil_ctx(self._prec) as ctx_c:
            return min(ONE, _canon_zero(ctx_c.divide(ONE, self._max_wealth)))

    @property
    def history(self) -> tuple[EValueStepRecord, ...]:
        return tuple(self._history)

    def _transform_obs(self, x: Decimal) -> Decimal:
        if not (ZERO <= x <= ONE):
            raise ValueError(f"Observation must lie in [0, 1]; got {x}")
        if self._direction == SequentialDirection.GREATER_THAN_NULL:
            return x
        # Round Y = 1 - X DOWNWARD so Y - nu_0 is never artificially inflated.
        with _floor_ctx(self._prec) as ctx_f:
            return max(ZERO, _canon_zero(ctx_f.subtract(ONE, x)))

    def _predictable_plugin_lambda(self) -> Decimal:
        """Compute F_{t-1}-predictable empirical-Bernstein / Kelly betting fraction in [0, cap]."""
        n = len(self._past_y)
        with _he_ctx(self._prec) as ctx_he:
            denom = Decimal(n + 1)
            sum_y = sum(self._past_y, ZERO)
            mu_hat = ctx_he.divide(ctx_he.add(HALF, sum_y), denom)
            diff = ctx_he.subtract(mu_hat, self._nu0)
            if diff <= ZERO:
                return ZERO
            sq_sum = QUARTER
            for y_i in self._past_y:
                d_i = ctx_he.subtract(y_i, mu_hat)
                sq_sum = ctx_he.add(sq_sum, ctx_he.multiply(d_i, d_i))
            var_hat = ctx_he.divide(sq_sum, denom)
            raw_lam = ctx_he.divide(diff, ctx_he.add(var_hat, ctx_he.multiply(diff, diff)))
        if raw_lam <= ZERO:
            return ZERO
        return min(raw_lam, self._lambda_cap)

    def _predictable_mixture_lambda(self) -> Decimal:
        """Compute F_{t-1}-predictable mixture-equivalent betting fraction ``bar_lambda_t``.

        By mixture-to-predictable equivalence (Ramdas & Wang 2024), the step multiplier
        equals ``1 + bar_lambda_t * (Y_t - nu_0)`` with
        ``bar_lambda_t = sum(w_m * lam_m) / sum(w_m)``. Evaluating ``step_e`` directly via
        ``ROUND_FLOOR`` guarantees strict finite-precision supermartingale invariance
        ``E_{H0}[W_t | F_{t-1}] <= W_{t-1}`` at every step and precision.
        """
        with _he_ctx(self._prec) as ctx_he:
            total_w = ZERO
            weighted_lam = ZERO
            for w_m, lam_m in zip(self._component_wealths, self._component_lambdas, strict=True):
                total_w = ctx_he.add(total_w, w_m)
                weighted_lam = ctx_he.add(weighted_lam, ctx_he.multiply(w_m, lam_m))
            if total_w <= ZERO:
                return ZERO
            bar_lam = _canon_zero(ctx_he.divide(weighted_lam, total_w))
        max_lam = max(self._component_lambdas)
        return min(max(ZERO, bar_lam), max_lam)

    def _safe_step_factor(self, lam: Decimal, y: Decimal) -> Decimal:
        """Evaluate ``1 + lam * (y - nu_0)`` conservatively rounded DOWNWARD and >= 0."""
        with _floor_ctx(self._prec) as ctx_f:
            delta = ctx_f.subtract(y, self._nu0)
            prod = ctx_f.multiply(lam, delta)
            factor = _canon_zero(ctx_f.add(ONE, prod))
        return max(ZERO, factor)

    def update(self, observation: Decimal | int | str) -> EValueStepRecord:
        """Ingest one bounded outcome ``X_t in [0, 1]`` and update the e-process state."""
        x = to_decimal(observation, "observation")
        y = self._transform_obs(x)
        prev_wealth = self._wealth

        if self._strategy == BettingStrategy.MIXTURE_GRID:
            lam_t = self._predictable_mixture_lambda()
            step_e = self._safe_step_factor(lam_t, y)
            with _floor_ctx(self._prec) as ctx_f:
                new_wealth = _canon_zero(ctx_f.multiply(prev_wealth, step_e))
            # Advance component weights for next step's F_t-measurable mixture weights.
            new_comp: list[Decimal] = []
            for w_m, lam_m in zip(self._component_wealths, self._component_lambdas, strict=True):
                e_m = self._safe_step_factor(lam_m, y)
                with _floor_ctx(self._prec) as ctx_f:
                    new_comp.append(_canon_zero(ctx_f.multiply(w_m, e_m)))
            self._component_wealths = new_comp
        else:
            lam_t = self._predictable_plugin_lambda()
            step_e = self._safe_step_factor(lam_t, y)
            with _floor_ctx(self._prec) as ctx_f:
                new_wealth = _canon_zero(ctx_f.multiply(prev_wealth, step_e))

        self._step += 1
        self._past_y.append(y)
        self._wealth = new_wealth
        if new_wealth > self._max_wealth:
            self._max_wealth = new_wealth
        if self._rejected_at_step is None and self._max_wealth >= self._threshold:
            self._rejected_at_step = self._step

        rec = EValueStepRecord(
            step=self._step,
            observation=x,
            transformed_observation=y,
            step_e_value=step_e,
            wealth=self._wealth,
            running_max_wealth=self._max_wealth,
            rejected=self.rejected,
        )
        self._history.append(rec)
        return rec

    def update_many(self, observations: Sequence[Decimal | int | str]) -> list[EValueStepRecord]:
        """Sequentially ingest a sequence of bounded observations."""
        return [self.update(obs) for obs in observations]

    def summary(self) -> dict[str, Any]:
        """Return canonical zero-float summary dictionary with JCS SHA-256 provenance."""
        payload: dict[str, Any] = {
            "null_mean": str(self._null_mean),
            "alpha": str(self._alpha),
            "threshold": str(self._threshold),
            "direction": self._direction.value,
            "strategy": self._strategy.value,
            "steps": self._step,
            "wealth": str(self._wealth),
            "running_max_wealth": str(self._max_wealth),
            "anytime_p_value": str(self.anytime_p_value),
            "rejected": self.rejected,
            "rejected_at_step": self._rejected_at_step,
            "compliance_notice": COMPLIANCE_NOTICE,
        }
        payload["canonical_sha256"] = sha256_jcs(payload)
        return payload


def merge_e_values_mean(
    e_values: Sequence[Decimal | int | str],
    weights: Sequence[Decimal | int | str] | None = None,
    *,
    prec: int = DEFAULT_PREC,
) -> Decimal:
    """Merge arbitrarily dependent e-values via (weighted) arithmetic mean (rounded DOWN).

    Valid under arbitrary dependence between benchmark suites or metrics (Ramdas & Wang 2024;
    Hartog & Lei 2025).
    """
    _validate_prec(prec)
    if not e_values:
        raise ValueError("e_values must be non-empty")
    es = [to_decimal(e, "e_value") for e in e_values]
    for e in es:
        if e < ZERO:
            raise ValueError(f"Every e-value must be >= 0; got {e}")

    if weights is None:
        with _floor_ctx(prec) as ctx_f:
            acc = ZERO
            for e in es:
                acc = ctx_f.add(acc, e)
            return _canon_zero(ctx_f.divide(acc, Decimal(len(es))))

    if len(weights) != len(es):
        raise ValueError(f"weights length {len(weights)} != e_values length {len(es)}")
    ws = [to_decimal(w, "weight") for w in weights]
    for w in ws:
        if w < ZERO:
            raise ValueError(f"weights must be >= 0; got {w}")
    # Verify sum(weights) <= 1 using upward rounding so weights cannot exceed 1.
    with _ceil_ctx(prec) as ctx_c:
        w_sum = ZERO
        for w in ws:
            w_sum = ctx_c.add(w_sum, w)
    if w_sum > ONE:
        raise ValueError(f"Sum of e-value merging weights must be <= 1; got {w_sum}")

    with _floor_ctx(prec) as ctx_f:
        acc = ZERO
        for w, e in zip(ws, es, strict=True):
            acc = ctx_f.add(acc, ctx_f.multiply(w, e))
        return _canon_zero(acc)


def merge_e_values_product(
    e_values: Sequence[Decimal | int | str],
    *,
    prec: int = DEFAULT_PREC,
) -> Decimal:
    """Merge independent or sequentially adapted e-values via product (rounded DOWN)."""
    _validate_prec(prec)
    if not e_values:
        raise ValueError("e_values must be non-empty")
    es = [to_decimal(e, "e_value") for e in e_values]
    for e in es:
        if e < ZERO:
            raise ValueError(f"Every e-value must be >= 0; got {e}")
    with _floor_ctx(prec) as ctx_f:
        acc = ONE
        for e in es:
            acc = ctx_f.multiply(acc, e)
        return _canon_zero(acc)


@dataclass(frozen=True)
class StoppedEBHResult:
    """Result of the anytime-valid stopped e-BH multiple-testing procedure."""

    alpha: Decimal
    num_hypotheses: int
    rejected_ids: tuple[str, ...]
    k_star: int
    thresholds_by_rank: tuple[Decimal, ...]
    compliance_notice: str = COMPLIANCE_NOTICE

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "alpha": str(self.alpha),
            "num_hypotheses": self.num_hypotheses,
            "rejected_ids": list(self.rejected_ids),
            "k_star": self.k_star,
            "thresholds_by_rank": [str(t) for t in self.thresholds_by_rank],
            "compliance_notice": self.compliance_notice,
        }
        payload["canonical_sha256"] = sha256_jcs(payload)
        return payload


def stopped_e_bh(
    e_values_by_id: Mapping[str, Decimal | int | str],
    *,
    alpha: Decimal | int | str = Decimal("0.05"),
    prec: int = DEFAULT_PREC,
) -> StoppedEBHResult:
    """Anytime-valid stopped e-BH procedure for FDR control across K benchmark hypotheses.

    Implements Wang, Dandapanthula & Ramdas (2025): given e-values ``e_1, ..., e_K`` (valid
    at arbitrary stopping times and under arbitrary dependence), sorts ``e_(1) >= ... >= e_(K)``
    and rejects the top ``k*`` hypotheses where ``k* = max{k : e_(k) >= K / (alpha * k)}``.
    Thresholds ``K / (alpha * k)`` are rounded UPWARD (``ROUND_CEILING``) for safety.
    """
    _validate_prec(prec)
    a = to_decimal(alpha, "alpha")
    if not (ZERO < a < ONE):
        raise ValueError(f"alpha must lie strictly in (0, 1); got {a}")
    if not e_values_by_id:
        return StoppedEBHResult(
            alpha=a, num_hypotheses=0, rejected_ids=(), k_star=0, thresholds_by_rank=()
        )

    items: list[tuple[str, Decimal]] = []
    for hid, raw_e in e_values_by_id.items():
        if not isinstance(hid, str) or not hid:
            raise ValueError(f"Hypothesis ID must be non-empty str; got {hid!r}")
        e_val = to_decimal(raw_e, f"e_values[{hid}]")
        if e_val < ZERO:
            raise ValueError(f"e-value for {hid} must be >= 0; got {e_val}")
        items.append((hid, e_val))

    # Deterministic descending sort by e-value, tie-broken lexicographically by hypothesis ID.
    items.sort(key=lambda kv: (-kv[1], kv[0]))
    k_total = len(items)
    k_total_dec = Decimal(k_total)

    thresholds: list[Decimal] = []
    k_star = 0
    for rank, (_, e_val) in enumerate(items, start=1):
        with _floor_ctx(prec) as ctx_f:
            denom = ctx_f.multiply(a, Decimal(rank))
        with _ceil_ctx(prec) as ctx_c:
            thresh = _canon_zero(ctx_c.divide(k_total_dec, denom))
        thresholds.append(thresh)
        if e_val >= thresh:
            k_star = rank

    rejected_ids = tuple(hid for hid, _ in items[:k_star])
    return StoppedEBHResult(
        alpha=a,
        num_hypotheses=k_total,
        rejected_ids=rejected_ids,
        k_star=k_star,
        thresholds_by_rank=tuple(thresholds),
    )


def _fixed_lambda_mixture_wealth(
    observations: Sequence[Decimal],
    mu: Decimal,
    *,
    upper_tail: bool,
    lambda_grid: Sequence[Decimal],
    prec: int,
) -> Decimal:
    """Evaluate strictly monotone fixed-lambda mixture martingale at candidate mean ``mu``.

    For ``upper_tail=True``: ``W^+(mu) = mean_m prod_t (1 + lam_m * (X_t - mu))``,
    which is strictly decreasing in ``mu`` on ``[0, 1]``.
    For ``upper_tail=False``: ``W^-(mu) = mean_m prod_t (1 - lam_m * (X_t - mu))``,
    which is strictly increasing in ``mu`` on ``[0, 1]``.
    All factors and products are rounded DOWNWARD (``ROUND_FLOOR``) to preserve Ville's bound.
    """
    m_dec = Decimal(len(lambda_grid))
    comp_sum = ZERO
    for lam in lambda_grid:
        w = ONE
        for x in observations:
            with _floor_ctx(prec) as ctx_f:
                diff = ctx_f.subtract(x, mu) if upper_tail else ctx_f.subtract(mu, x)
                factor = max(ZERO, _canon_zero(ctx_f.add(ONE, ctx_f.multiply(lam, diff))))
                w = _canon_zero(ctx_f.multiply(w, factor))
        with _floor_ctx(prec) as ctx_f:
            comp_sum = ctx_f.add(comp_sum, w)
    with _floor_ctx(prec) as ctx_f:
        return _canon_zero(ctx_f.divide(comp_sum, m_dec))


def anytime_confidence_sequence(
    observations: Sequence[Decimal | int | str],
    *,
    alpha: Decimal | int | str = Decimal("0.05"),
    lambda_grid: Sequence[Decimal | int | str] = DEFAULT_CS_LAMBDA_GRID,
    bisection_steps: int = 48,
    prec: int = DEFAULT_PREC,
) -> DecimalInterval:
    """Compute a pure-Decimal anytime-valid ``(1 - alpha)`` confidence sequence ``[L_t, U_t]``.

    Inverts two strictly monotone fixed-``lambda`` betting-martingale mixtures (Bonferroni
    split ``alpha / 2`` per tail) via exact bisection and returns an outward-rounded
    ``DecimalInterval`` enclosing the accepted mean set. Satisfies:
    ``P(exists t >= 1: mu* not in [L_t, U_t]) <= alpha`` for any bounded ``[0, 1]`` stream.
    """
    _validate_prec(prec)
    a = to_decimal(alpha, "alpha")
    if not (ZERO < a < ONE):
        raise ValueError(f"alpha must lie strictly in (0, 1); got {a}")
    if isinstance(bisection_steps, bool) or not isinstance(bisection_steps, int):
        raise TypeError("bisection_steps must be strict int")
    if bisection_steps < 8:
        raise ValueError(f"bisection_steps must be >= 8; got {bisection_steps}")

    obs = [to_decimal(x, "observation") for x in observations]
    for x in obs:
        if not (ZERO <= x <= ONE):
            raise ValueError(f"Observation must lie in [0, 1]; got {x}")
    if not obs:
        return DecimalInterval(lo=ZERO, hi=ONE, prec=prec, decoration=IntervalDecoration.COM)

    lams = tuple(to_decimal(lam, "lambda_grid") for lam in lambda_grid)
    if not lams:
        raise ValueError("lambda_grid must be non-empty")
    for lam in lams:
        if not (ZERO < lam < ONE):
            raise ValueError(f"Each lambda in lambda_grid must lie in (0, 1); got {lam}")

    # Conservative UPWARD-rounded two-sided threshold 2 / alpha.
    with _ceil_ctx(prec) as ctx_c:
        thresh = _canon_zero(ctx_c.divide(TWO, a))

    # Lower bound L_t = sup {mu in [0, 1] : W^+(mu) >= 2/alpha} (conservative left bracket).
    w_zero = _fixed_lambda_mixture_wealth(obs, ZERO, upper_tail=True, lambda_grid=lams, prec=prec)
    if w_zero < thresh:
        lower_bound = ZERO
    else:
        left, right = ZERO, ONE
        for _ in range(bisection_steps):
            with _he_ctx(prec) as ctx_he:
                mid = _canon_zero(ctx_he.divide(ctx_he.add(left, right), TWO))
            if (
                _fixed_lambda_mixture_wealth(obs, mid, upper_tail=True, lambda_grid=lams, prec=prec)
                >= thresh
            ):
                left = mid
            else:
                right = mid
        lower_bound = left

    # Upper bound U_t = inf {mu in [0, 1] : W^-(mu) >= 2/alpha} (conservative right bracket).
    w_one = _fixed_lambda_mixture_wealth(obs, ONE, upper_tail=False, lambda_grid=lams, prec=prec)
    if w_one < thresh:
        upper_bound = ONE
    else:
        left, right = ZERO, ONE
        for _ in range(bisection_steps):
            with _he_ctx(prec) as ctx_he:
                mid = _canon_zero(ctx_he.divide(ctx_he.add(left, right), TWO))
            if (
                _fixed_lambda_mixture_wealth(
                    obs, mid, upper_tail=False, lambda_grid=lams, prec=prec
                )
                >= thresh
            ):
                right = mid
            else:
                left = mid
        upper_bound = right

    if lower_bound > upper_bound:
        # Degenerate only if both tails simultaneously rejected (can occur under non-stationarity).
        return DecimalInterval(
            lo=min(lower_bound, upper_bound),
            hi=max(lower_bound, upper_bound),
            prec=prec,
            decoration=IntervalDecoration.TRV,
        )
    return DecimalInterval(
        lo=lower_bound,
        hi=upper_bound,
        prec=prec,
        decoration=IntervalDecoration.COM,
    )


__all__ = [
    "AffineDecimal",
    "BettingStrategy",
    "COMPLIANCE_NOTICE",
    "DEFAULT_CS_LAMBDA_GRID",
    "DEFAULT_MIXTURE_GRID",
    "DEFAULT_PREC",
    "DecimalInterval",
    "EValueStepRecord",
    "IntervalDecoration",
    "IntervalDomainError",
    "MarginOfSafetyEnvelope",
    "MarginStatus",
    "SequentialEValueGate",
    "StoppedEBHResult",
    "SequentialDirection",
    "anytime_confidence_sequence",
    "margin_of_safety_interval",
    "merge_e_values_mean",
    "merge_e_values_product",
    "min_decoration",
    "reserve_factor_interval",
    "stopped_e_bh",
]
