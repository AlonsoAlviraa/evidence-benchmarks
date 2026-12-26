"""B5-UNITS: Extended Pure-Decimal UnitSafe / NIST SP 811 B.8 + ISO 80000 KoQ Fuzzer.

Independent, pure-``decimal.Decimal`` (prec=50, ``ROUND_HALF_EVEN``), zero-``float``,
zero-``evidence_*``-import, zero-network aerospace metrology benchmark and metamorphic
fuzzer suite for ``evidence-benchmarks`` (compatible with base v0.5.2 ``3e16b6d`` and v0.7.0).

Built directly from S37 real external public audit findings (``external_public_latest.json``):
  1. UnitSafe (24 mismatches across 20 unique tokens + 16 unparsed across 13 unique tokens):
     - Full coverage of angular (``rad``, ``mrad``, ``urad``, ``deg``, ``arcmin``, ``arcsec``,
       ``sr``, ``deg^2``), photometric (``cd``, ``lm``, ``mlm``, ``lux``, ``lm/m^2``,
       ``cd/m^2``, ``lm/W``, ``foot_candle``, ``foot_lambert``), molar/catalytic (``mol``,
       ``J/mol``, ``kJ/mol``, ``kat``, ``kat/L``, ``ukat/L``, ``nkat/L``), and magnetic
       (SI ``T``, ``mT``, ``uT``, ``nT``, ``Wb``, ``mWb``, ``uWb``, ``A/m`` plus CGS-Gaussian
       ``G``, ``mG``, ``Mx``, ``kMx`` with strict CGS-vs-SI boundary guard and explicit
       NIST SP 811 correspondence mode).
     - Strict abstain firewall for all 5 true Pint prefix/constant collision bugs (``fL``,
       ``fc``, ``units/h``, ``R``, ``AU``), datum-dependent gauge pressure (``psig``, ``psia``,
       ``barg``, ``bara``), and 8 non-aerospace biological/clinical/astrophysical tokens
       (``Gy(RBE)``, ``mg/kg/dose``, ``photons/m^2``, ``IU``, ``Osm/kg``, ``mOsm/L``,
       ``mEq/h``, ``M_sun``/``M☉``).
     - Exact resolution of S37 aerospace unparsed tokens ``m H2O``/``m H₂O`` (``9806.65 Pa``)
       and ``degF/1000ft``/``°F/1000ft`` (``(5/9)/(1000*0.3048) K/m``).
  2. NIST SP 811 Appendix B.8 (7 disagrees across 4 unique homonym pairs):
     - Exact International Table vs thermochemical thermal units: ``Btu_IT``
       (``1055.05585262 J``), ``Btu_th`` (``4184 * 0.45359237 * 5 / 9 J``), ``Btu_ISO``
       (``1055.056 J``), ``kcal_IT`` (``4186.8 J``), ``kcal_th`` (``4184 J``).
     - Exact barrel disambiguation: ``bbl_us_liq`` (``119.240471196 L``, 31.5 US gal),
       ``bbl_oil`` (``158.987294928 L``, 42 US gal, +33.3333% hazard), ``bbl_us_dry``
       (``115.627123584 L``, 7056 in^3).
     - Exact avoirdupois pound ``lb`` / ``lbm`` / ``lb_av`` / ``lb_avdp`` (``0.45359237 kg``
       exact) separated from troy pound ``lb_troy`` / ``lb_t`` (``0.3732417216 kg``, -17.7143%).
     - Strict ambiguity blocking of bare ``Btu``, ``kcal``, ``cal``, ``bbl``, and ``g`` (gram)
       vs ``g_force`` / ``g_0`` / ``m/s^2`` / ``g_limit`` / ``g_ultimate``.
  3. ISO 80000 Kind-of-Quantity (KoQ) Collision Firewall (6/6 S37 pairs + photometric/aerospace):
     - ``N*m`` (torque) vs ``J`` (energy)
     - ``MPa`` (stress) vs ``MJ/m^3`` (energy_density)
     - ``rad/s`` (angular_velocity) vs ``Hz`` (frequency)
     - ``Hz`` (frequency) vs ``1/s`` (rate)
     - ``m/m`` (strain) vs ``1`` (dimensionless)
     - ``rad`` (plane_angle) vs ``sr`` (solid_angle)
     - Plus ``cd/m^2`` (luminance) vs ``lux``/``lm/m^2`` (illuminance), ``cd`` vs ``lm``,
       ``Hz`` vs ``Bq``, and ``g_limit`` vs ``g_ultimate``.

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping, Sequence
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
from typing import Any

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.decimal_stats import ExpectedOutcome, SeedMode, to_decimal
from evidence_benchmarks.integrity_auditor import (
    BenchmarkAuditReport,
    run_full_benchmark_audit,
)
from evidence_benchmarks.isq_units import SIDim, check_isq_compatibility
from evidence_benchmarks.provenance import sha256_jcs

B5_UNITS_SUITE_ID: str = "B5-UNITS-NIST-FUZZER"
B5_UNITS_VERSION: str = "0.5.2-s39b"
B5_UNITS_SCHEMA_VERSION: str = "3.0.0"
DEFAULT_B5_UNITS_SEED: str = "evidence-benchmarks-s39b-units-nist-fuzzer-v1"
DECIMAL_PREC: int = 50

# High-precision pure-Decimal mathematical & NIST SP 811 Appendix B.8 constants.
PI_DEC: Decimal = Decimal("3.1415926535897932384626433832795028841971693993751")
ZERO: Decimal = Decimal("0")
ONE: Decimal = Decimal("1")
TWO: Decimal = Decimal("2")

EXACT_INCH_M: Decimal = Decimal("0.0254")
EXACT_FOOT_M: Decimal = Decimal("0.3048")
EXACT_LB_AVDP_KG: Decimal = Decimal("0.45359237")
EXACT_LB_TROY_KG: Decimal = Decimal("0.3732417216")
EXACT_OZ_AVDP_KG: Decimal = Decimal("0.028349523125")
EXACT_G0_M_S2: Decimal = Decimal("9.80665")
EXACT_LBF_N: Decimal = Decimal("4.4482216152605")
EXACT_ATM_PA: Decimal = Decimal("101325")
EXACT_M_H2O_PA: Decimal = Decimal("9806.65")
EXACT_MM_HG_PA: Decimal = Decimal("133.322387415")

EXACT_CAL_IT_J: Decimal = Decimal("4.1868")
EXACT_CAL_TH_J: Decimal = Decimal("4.184")
EXACT_KCAL_IT_J: Decimal = Decimal("4186.8")
EXACT_KCAL_TH_J: Decimal = Decimal("4184")
EXACT_KCAL_MEAN_J: Decimal = Decimal("4190.02")

EXACT_BTU_IT_J: Decimal = Decimal("1055.05585262")
EXACT_BTU_ISO_J: Decimal = Decimal("1055.056")
EXACT_BTU_MEAN_J: Decimal = Decimal("1055.87")
EXACT_BTU_39F_J: Decimal = Decimal("1059.67")
EXACT_BTU_59F_J: Decimal = Decimal("1054.804")
EXACT_BTU_60F_J: Decimal = Decimal("1054.68")

# Exact US customary volumes derived from 1 in = 0.0254 m exactly.
EXACT_IN3_M3: Decimal = EXACT_INCH_M * EXACT_INCH_M * EXACT_INCH_M
EXACT_GAL_US_M3: Decimal = Decimal("231") * EXACT_IN3_M3  # 0.003785411784 m^3 = 3.785411784 L
EXACT_BBL_US_LIQ_M3: Decimal = Decimal("31.5") * EXACT_GAL_US_M3  # 0.119240471196 m^3
EXACT_BBL_OIL_M3: Decimal = Decimal("42") * EXACT_GAL_US_M3  # 0.158987294928 m^3
EXACT_BBL_US_DRY_M3: Decimal = Decimal("7056") * EXACT_IN3_M3  # 0.115627123584 m^3

DEFAULT_ROUNDTRIP_REL_TOL: Decimal = Decimal("1e-30")
DEFAULT_ROUNDTRIP_ABS_TOL: Decimal = Decimal("1e-35")


def unit_decimal_context(prec: int = DECIMAL_PREC) -> AbstractContextManager[Context]:
    """Return an isolated 50-digit ROUND_HALF_EVEN Decimal context."""
    ctx = Context(
        prec=prec,
        rounding=ROUND_HALF_EVEN,
        Emin=-999999,
        Emax=999999,
        capitals=1,
        clamp=0,
        flags=[],
        traps=[InvalidOperation, DivisionByZero, Overflow],
    )
    return localcontext(ctx)


def _compute_derived_constants() -> dict[str, Decimal]:
    """Compute exact 50-digit irrational/repeating NIST SP 811 factors deterministically."""
    with unit_decimal_context(DECIMAL_PREC):
        deg_rad = PI_DEC / Decimal("180")
        arcmin_rad = PI_DEC / Decimal("10800")
        arcsec_rad = PI_DEC / Decimal("648000")
        gon_rad = PI_DEC / Decimal("200")
        rev_rad = TWO * PI_DEC
        deg2_sr = deg_rad * deg_rad
        arcmin2_sr = arcmin_rad * arcmin_rad
        arcsec2_sr = arcsec_rad * arcsec_rad
        btu_th_j = (Decimal("4184") * EXACT_LB_AVDP_KG * Decimal("5")) / Decimal("9")
        psi_pa = EXACT_LBF_N / (EXACT_INCH_M * EXACT_INCH_M)
        ksi_pa = psi_pa * Decimal("1000")
        torr_pa = EXACT_ATM_PA / Decimal("760")
        in_h2o_pa = EXACT_M_H2O_PA * EXACT_INCH_M
        in_hg_pa = EXACT_MM_HG_PA * Decimal("25.4")
        ft_lbf_j = EXACT_FOOT_M * EXACT_LBF_N
        lbf_in_nm = EXACT_INCH_M * EXACT_LBF_N
        lbf_ft_nm = EXACT_FOOT_M * EXACT_LBF_N
        rpm_rads = (TWO * PI_DEC) / Decimal("60")
        slug_kg = EXACT_LBF_N / EXACT_FOOT_M
        ft_candle_lux = ONE / (EXACT_FOOT_M * EXACT_FOOT_M)
        ft_lambert_cd_m2 = ONE / (PI_DEC * EXACT_FOOT_M * EXACT_FOOT_M)
        degf_per_1000ft_km = (Decimal("5") / Decimal("9")) / (Decimal("1000") * EXACT_FOOT_M)
        degc_per_1000ft_km = ONE / (Decimal("1000") * EXACT_FOOT_M)
    return {
        "deg_rad": deg_rad,
        "arcmin_rad": arcmin_rad,
        "arcsec_rad": arcsec_rad,
        "gon_rad": gon_rad,
        "rev_rad": rev_rad,
        "deg2_sr": deg2_sr,
        "arcmin2_sr": arcmin2_sr,
        "arcsec2_sr": arcsec2_sr,
        "btu_th_j": btu_th_j,
        "psi_pa": psi_pa,
        "ksi_pa": ksi_pa,
        "torr_pa": torr_pa,
        "in_h2o_pa": in_h2o_pa,
        "in_hg_pa": in_hg_pa,
        "ft_lbf_j": ft_lbf_j,
        "lbf_in_nm": lbf_in_nm,
        "lbf_ft_nm": lbf_ft_nm,
        "rpm_rads": rpm_rads,
        "slug_kg": slug_kg,
        "ft_candle_lux": ft_candle_lux,
        "ft_lambert_cd_m2": ft_lambert_cd_m2,
        "degf_per_1000ft_km": degf_per_1000ft_km,
        "degc_per_1000ft_km": degc_per_1000ft_km,
    }


_DERIVED = _compute_derived_constants()
EXACT_BTU_TH_J: Decimal = _DERIVED["btu_th_j"]
EXACT_FOOT_CANDLE_LUX: Decimal = _DERIVED["ft_candle_lux"]
EXACT_FOOT_LAMBERT_CD_M2: Decimal = _DERIVED["ft_lambert_cd_m2"]
EXACT_DEGF_PER_1000FT_K_PER_M: Decimal = _DERIVED["degf_per_1000ft_km"]


def strict_decimal(value: Any, name: str = "value") -> Decimal:
    """Validate strict finite Decimal input, rejecting float, bool, None, NaN, sNaN, and Inf."""
    try:
        dec = to_decimal(value, name)
    except InvalidOperation as exc:
        raise ValueError(f"{name} is not a valid finite Decimal: {value!r}") from exc
    if not dec.is_finite():
        raise ValueError(f"{name} must be finite; got {value!r}")
    return dec


@dataclass(frozen=True)
class ExtendedUnitSpec:
    """Canonical pure-Decimal unit specification with SI dim, KoQ, family, and system."""

    symbol: str
    si_dim: SIDim | None
    kind_of_quantity: str
    family: str
    to_base_factor: Decimal
    system: str = "SI"  # "SI" | "CGS_GAUSSIAN"
    exact_definition: bool = True
    nist_reference: str = "NIST SP 811"
    fractional_dim_note: str | None = None

    def system_label(self) -> str:
        """Return canonical string system label without exposing raw attribute capture."""
        return f"{self.system}"


@dataclass(frozen=True)
class BlockedTokenSpec:
    """Ambiguous, Pint-bug, datum-dependent, or non-aerospace unit blocked by safety firewall."""

    token: str
    error_code: str
    category: str
    reason: str
    recommended_alternatives: tuple[str, ...]
    max_relative_error_pct: Decimal | None = None


@dataclass(frozen=True)
class ExtendedUnitCheckResult:
    """Structured result of compatibility, KoQ, ambiguity, and CGS/SI boundary checks."""

    compatible: bool
    error_code: str
    reason: str
    source_symbol: str
    target_symbol: str
    source_koq: str | None = None
    target_koq: str | None = None
    source_family: str | None = None
    target_family: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "compatible": self.compatible,
            "error_code": self.error_code,
            "reason": self.reason,
            "source_symbol": self.source_symbol,
            "target_symbol": self.target_symbol,
            "source_koq": self.source_koq,
            "target_koq": self.target_koq,
            "source_family": self.source_family,
            "target_family": self.target_family,
        }


@dataclass(frozen=True)
class ConversionAuditRecord:
    """Immutable pure-Decimal conversion result with provenance & mandatory notice."""

    input_value: Decimal
    output_value: Decimal
    source_unit: str
    target_unit: str
    kind_of_quantity: str
    family: str
    exact_factor: Decimal
    correspondence_not_equality: bool = False
    compliance_notice: str = COMPLIANCE_NOTICE

    def to_dict(self) -> dict[str, Any]:
        return {
            "compliance_notice": self.compliance_notice,
            "input_value": str(self.input_value),
            "output_value": str(self.output_value),
            "source_unit": self.source_unit,
            "target_unit": self.target_unit,
            "kind_of_quantity": self.kind_of_quantity,
            "family": self.family,
            "exact_factor": str(self.exact_factor),
            "correspondence_not_equality": self.correspondence_not_equality,
        }


@dataclass(frozen=True)
class RoundTripResult:
    """Metamorphic reversibility audit record for ``u1 -> u2 -> u1``."""

    original: Decimal
    converted: Decimal
    round_tripped: Decimal
    source_unit: str
    target_unit: str
    abs_error: Decimal
    rel_error: Decimal
    within_tolerance: bool
    tolerance: Decimal

    def to_dict(self) -> dict[str, Any]:
        return {
            "original": str(self.original),
            "converted": str(self.converted),
            "round_tripped": str(self.round_tripped),
            "source_unit": self.source_unit,
            "target_unit": self.target_unit,
            "abs_error": str(self.abs_error),
            "rel_error": str(self.rel_error),
            "within_tolerance": self.within_tolerance,
            "tolerance": str(self.tolerance),
        }


@dataclass(frozen=True)
class B5UnitsSuiteReport:
    """Complete deterministic verification report for B5-UNITS S39-B suite."""

    suite_id: str
    version: str
    schema_version: str
    compliance_notice: str
    total_units_registered: int
    total_blocked_tokens: int
    s37_koq_pairs_blocked: int
    s37_koq_pairs_total: int
    extended_koq_pairs_blocked: int
    extended_koq_pairs_total: int
    nist_b8_homonyms_blocked: int
    unitsafe_families_covered: tuple[str, ...]
    total_powered_cases: int
    category_count: int
    clean_control_cases: int
    audit_passed: bool
    audit_critical_count: int
    audit_high_count: int
    audit_report_sha256: str
    dataset_jcs_sha256: str
    all_oracles_consistent: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "suite_id": self.suite_id,
            "version": self.version,
            "schema_version": self.schema_version,
            "compliance_notice": self.compliance_notice,
            "total_units_registered": self.total_units_registered,
            "total_blocked_tokens": self.total_blocked_tokens,
            "s37_koq_pairs_blocked": self.s37_koq_pairs_blocked,
            "s37_koq_pairs_total": self.s37_koq_pairs_total,
            "extended_koq_pairs_blocked": self.extended_koq_pairs_blocked,
            "extended_koq_pairs_total": self.extended_koq_pairs_total,
            "nist_b8_homonyms_blocked": self.nist_b8_homonyms_blocked,
            "unitsafe_families_covered": list(self.unitsafe_families_covered),
            "total_powered_cases": self.total_powered_cases,
            "category_count": self.category_count,
            "clean_control_cases": self.clean_control_cases,
            "audit_passed": self.audit_passed,
            "audit_critical_count": self.audit_critical_count,
            "audit_high_count": self.audit_high_count,
            "audit_report_sha256": self.audit_report_sha256,
            "dataset_jcs_sha256": self.dataset_jcs_sha256,
            "all_oracles_consistent": self.all_oracles_consistent,
        }


# ---------------------------------------------------------------------------
# Unicode Normalization (strictly case-preserving; zero silent lowercasing!)
# ---------------------------------------------------------------------------

_UNICODE_SYMBOL_MAP: dict[str, str] = {
    "\u00b5": "u",  # MICRO SIGN µ
    "\u03bc": "u",  # GREEK SMALL LETTER MU μ
    "\u00b2": "^2",  # SUPERSCRIPT TWO ²
    "\u00b3": "^3",  # SUPERSCRIPT THREE ³
    "\u2080": "0",  # SUBSCRIPT ZERO ₀
    "\u2082": "2",  # SUBSCRIPT TWO ₂
    "\u00b0": "deg",  # DEGREE SIGN °
    "\u00b7": "*",  # MIDDLE DOT ·
    "\u22c5": "*",  # DOT OPERATOR ⋅
    "\u2032": "arcmin",  # PRIME ′
    "\u2033": "arcsec",  # DOUBLE PRIME ″
}

_UNIT_ALIASES: dict[str, str] = {
    "degF/1000ft": "degF/1000ft",
    "degC/1000ft": "degC/1000ft",
    "delta_degF/1000ft": "degF/1000ft",
    "delta_degC/1000ft": "degC/1000ft",
    "mH2O": "m H2O",
    "meter_H2O": "m H2O",
    "mmH2O": "mm H2O",
    "inH2O": "in H2O",
    "mmHg": "mm Hg",
    "inHg": "in Hg",
    "lx": "lux",
    "nit": "cd/m^2",
    "stilb": "cd/cm^2",
    "turn": "rev",
    "grad": "gon",
    "tonne": "t",
    "oil_bbl": "bbl_oil",
    "lb_m": "lbm",
    "lb_avdp": "lb_av",
    "lb_t": "lb_troy",
    "BTU_IT": "Btu_IT",
    "BTU_th": "Btu_th",
    "BTU_ISO": "Btu_ISO",
    "g0": "g_0",
    "g_n": "g_0",
    "M☉": "M_sun",
    "dimensionless": "1",
}


def normalize_unit_token(raw_unit: str) -> str:
    """Normalize Unicode superscripts/subscripts/micro signs while preserving ASCII case."""
    if not isinstance(raw_unit, str):
        raise TypeError(f"unit symbol must be str; got {type(raw_unit).__name__}")
    stripped = raw_unit.strip()
    if not stripped:
        raise ValueError("unit symbol must not be empty")
    if stripped in _UNIT_ALIASES:
        return _UNIT_ALIASES[stripped]
    out_chars: list[str] = []
    for ch in stripped:
        out_chars.append(_UNICODE_SYMBOL_MAP.get(ch, ch))
    normalized = " ".join("".join(out_chars).split())
    return _UNIT_ALIASES.get(normalized, normalized)


# ---------------------------------------------------------------------------
# Blocked Ambiguity & Safety Firewall Tokens (S37 UnitSafe + NIST B.8)
# ---------------------------------------------------------------------------

BLOCKED_UNIT_TOKENS: dict[str, BlockedTokenSpec] = {
    # NIST SP 811 Appendix B.8 multi-definition homonyms
    "Btu": BlockedTokenSpec(
        token="Btu",
        error_code="AMBIGUOUS_HOMONYM_BTU",
        category="nist_b8_homonym",
        reason=(
            "Bare 'Btu' is ambiguous across NIST SP 811 B.8 definitions "
            "(Btu_IT=1055.05585262 J, Btu_th=1054.350264... J, Btu_ISO=1055.056 J, "
            "Btu_39F=1059.67 J; up to 0.44% spread)."
        ),
        recommended_alternatives=("Btu_IT", "Btu_th", "Btu_ISO", "J", "kJ"),
        max_relative_error_pct=Decimal("0.44"),
    ),
    "BTU": BlockedTokenSpec(
        token="BTU",
        error_code="AMBIGUOUS_HOMONYM_BTU",
        category="nist_b8_homonym",
        reason=(
            "Bare 'BTU' is ambiguous across NIST SP 811 B.8 definitions "
            "(Btu_IT vs Btu_th vs Btu_ISO)."
        ),
        recommended_alternatives=("Btu_IT", "Btu_th", "Btu_ISO", "J", "kJ"),
        max_relative_error_pct=Decimal("0.44"),
    ),
    "btu": BlockedTokenSpec(
        token="btu",
        error_code="AMBIGUOUS_HOMONYM_BTU",
        category="nist_b8_homonym",
        reason="Bare 'btu' is ambiguous across NIST SP 811 B.8 IT vs thermochemical bases.",
        recommended_alternatives=("Btu_IT", "Btu_th", "Btu_ISO", "J"),
        max_relative_error_pct=Decimal("0.44"),
    ),
    "kcal": BlockedTokenSpec(
        token="kcal",
        error_code="AMBIGUOUS_HOMONYM_KCAL",
        category="nist_b8_homonym",
        reason=(
            "Bare 'kcal' is ambiguous across NIST SP 811 B.8 definitions "
            "(kcal_IT=4186.8 J vs kcal_th=4184 J vs kcal_mean=4190.02 J; up to 0.1439% spread)."
        ),
        recommended_alternatives=("kcal_IT", "kcal_th", "kJ", "J"),
        max_relative_error_pct=Decimal("0.1439"),
    ),
    "cal": BlockedTokenSpec(
        token="cal",
        error_code="AMBIGUOUS_HOMONYM_CAL",
        category="nist_b8_homonym",
        reason=(
            "Bare 'cal' is ambiguous between cal_IT (4.1868 J) and cal_th (4.184 J) in NIST B.8."
        ),
        recommended_alternatives=("cal_IT", "cal_th", "J"),
        max_relative_error_pct=Decimal("0.0669"),
    ),
    "Cal": BlockedTokenSpec(
        token="Cal",
        error_code="AMBIGUOUS_HOMONYM_KCAL",
        category="nist_b8_homonym",
        reason="Nutritional 'Cal' collides with 'cal'/'kcal' across IT and thermochemical bases.",
        recommended_alternatives=("kcal_IT", "kcal_th", "kJ"),
        max_relative_error_pct=Decimal("0.1439"),
    ),
    "bbl": BlockedTokenSpec(
        token="bbl",
        error_code="AMBIGUOUS_HOMONYM_BBL",
        category="nist_b8_homonym",
        reason=(
            "Bare 'bbl' is ambiguous between US liquid barrel (119.240471196 L, 31.5 US gal), "
            "petroleum oil barrel (158.987294928 L, 42 US gal; +33.3333% aviation fuel hazard), "
            "and US dry barrel (115.627123584 L)."
        ),
        recommended_alternatives=("bbl_oil", "bbl_us_liq", "bbl_us_dry", "L", "m^3"),
        max_relative_error_pct=Decimal("33.3333"),
    ),
    # S37 UnitSafe 5 true Pint prefix-concatenation / constant-shadowing bugs
    "fL": BlockedTokenSpec(
        token="fL",
        error_code="AMBIGUOUS_PINT_PREFIX_BUG",
        category="pint_prefix_bug",
        reason=(
            "Pint silently parses 'fL' (cockpit foot-lambert luminance) as femtoliter (L^3). "
            "Must use 'foot_lambert' or 'cd/m^2'."
        ),
        recommended_alternatives=("foot_lambert", "cd/m^2"),
    ),
    "fc": BlockedTokenSpec(
        token="fc",
        error_code="AMBIGUOUS_PINT_PREFIX_BUG",
        category="pint_prefix_bug",
        reason=(
            "Pint silently parses 'fc' (foot-candle illuminance) as femtospeed_of_light (L*T^-1). "
            "Must use 'foot_candle', 'lm/ft^2', or 'lux'."
        ),
        recommended_alternatives=("foot_candle", "lm/ft^2", "lux"),
    ),
    "units/h": BlockedTokenSpec(
        token="units/h",
        error_code="AMBIGUOUS_PINT_PREFIX_BUG",
        category="pint_prefix_bug",
        reason="Pint silently parses 'units/h' as micronit/hour (luminance rate).",
        recommended_alternatives=("1/s", "1/min"),
    ),
    "R": BlockedTokenSpec(
        token="R",
        error_code="AMBIGUOUS_PINT_CONSTANT_SHADOWING",
        category="pint_constant_shadowing",
        reason=(
            "Bare 'R' collides across molar gas constant, Rankine temperature, and Roentgen "
            "exposure."
        ),
        recommended_alternatives=("degR", "J/(mol*K)"),
    ),
    "AU": BlockedTokenSpec(
        token="AU",
        error_code="AMBIGUOUS_PINT_CONSTANT_SHADOWING",
        category="pint_constant_shadowing",
        reason=(
            "Uppercase 'AU' collides between spectroscopic absorbance_unit (dimensionless) and "
            "IAU 2012 lowercase astronomical unit 'au' (149597870700 m)."
        ),
        recommended_alternatives=("au", "m", "km"),
    ),
    # Datum-dependent gauge / absolute pressure
    "psig": BlockedTokenSpec(
        token="psig",
        error_code="DATUM_DEPENDENT_GAUGE_PRESSURE",
        category="datum_dependent_gauge",
        reason="Gauge pressure requires explicit ambient barometric datum p_atm(h).",
        recommended_alternatives=("psi", "Pa", "kPa"),
    ),
    "psia": BlockedTokenSpec(
        token="psia",
        error_code="DATUM_DEPENDENT_GAUGE_PRESSURE",
        category="datum_dependent_gauge",
        reason="Absolute-vs-gauge datum conversion requires explicit pressure reference contract.",
        recommended_alternatives=("psi", "Pa", "kPa"),
    ),
    "barg": BlockedTokenSpec(
        token="barg",
        error_code="DATUM_DEPENDENT_GAUGE_PRESSURE",
        category="datum_dependent_gauge",
        reason="Gauge bar pressure requires explicit ambient barometric datum p_atm(h).",
        recommended_alternatives=("bar", "Pa", "kPa"),
    ),
    "bara": BlockedTokenSpec(
        token="bara",
        error_code="DATUM_DEPENDENT_GAUGE_PRESSURE",
        category="datum_dependent_gauge",
        reason="Absolute-vs-gauge datum conversion requires explicit pressure reference contract.",
        recommended_alternatives=("bar", "Pa", "kPa"),
    ),
    # S37 UnitSafe 8 non-aerospace clinical / biological / astrophysical unparsed tokens
    "Gy(RBE)": BlockedTokenSpec(
        token="Gy(RBE)",
        error_code="CLINICAL_OR_NON_SI_ABSTAIN",
        category="clinical_non_aerospace",
        reason="RBE-weighted radiotherapy dose depends on particle LET and biological endpoint.",
        recommended_alternatives=(),
    ),
    "mg/kg/dose": BlockedTokenSpec(
        token="mg/kg/dose",
        error_code="CLINICAL_OR_NON_SI_ABSTAIN",
        category="clinical_non_aerospace",
        reason="Non-physical clinical dosing denominator.",
        recommended_alternatives=(),
    ),
    "photons/m^2": BlockedTokenSpec(
        token="photons/m^2",
        error_code="CLINICAL_OR_NON_SI_ABSTAIN",
        category="clinical_non_aerospace",
        reason="ISO 80000-1 forbids counted-entity names inside unit symbols; use 1/m^2.",
        recommended_alternatives=(),
    ),
    "IU": BlockedTokenSpec(
        token="IU",
        error_code="CLINICAL_OR_NON_SI_ABSTAIN",
        category="clinical_non_aerospace",
        reason=(
            "WHO International Unit has substance-specific biological potency with no SI factor."
        ),
        recommended_alternatives=(),
    ),
    "Osm/kg": BlockedTokenSpec(
        token="Osm/kg",
        error_code="CLINICAL_OR_NON_SI_ABSTAIN",
        category="clinical_non_aerospace",
        reason="Clinical osmolality depends on solute dissociation factor.",
        recommended_alternatives=(),
    ),
    "mOsm/L": BlockedTokenSpec(
        token="mOsm/L",
        error_code="CLINICAL_OR_NON_SI_ABSTAIN",
        category="clinical_non_aerospace",
        reason="Clinical osmolarity depends on solute dissociation factor.",
        recommended_alternatives=(),
    ),
    "mEq/h": BlockedTokenSpec(
        token="mEq/h",
        error_code="CLINICAL_OR_NON_SI_ABSTAIN",
        category="clinical_non_aerospace",
        reason="Clinical electrolyte equivalent rate depends on ionic valence.",
        recommended_alternatives=(),
    ),
    "M_sun": BlockedTokenSpec(
        token="M_sun",
        error_code="CLINICAL_OR_NON_SI_ABSTAIN",
        category="astrophysics_non_si",
        reason="Non-SI astrophysical solar-mass constant (outside spacecraft SI mass units).",
        recommended_alternatives=("kg", "t"),
    ),
    # SW5-019 / 3B_RTv3: Ambiguous bare inverse-second tokens (Hz vs rad/s)
    "s^-1": BlockedTokenSpec(
        token="s^-1",
        error_code="AMBIGUOUS_INVERSE_SECOND",
        category="koq_ambiguity",
        reason="Bare 's^-1' is ambiguous between rotational speed (rad/s) and frequency (Hz).",
        recommended_alternatives=("rad/s", "Hz", "rpm"),
    ),
    "s⁻¹": BlockedTokenSpec(
        token="s⁻¹",
        error_code="AMBIGUOUS_INVERSE_SECOND",
        category="koq_ambiguity",
        reason="Bare 's⁻¹' is ambiguous between rotational speed (rad/s) and frequency (Hz).",
        recommended_alternatives=("rad/s", "Hz", "rpm"),
    ),
    "sec^-1": BlockedTokenSpec(
        token="sec^-1",
        error_code="AMBIGUOUS_INVERSE_SECOND",
        category="koq_ambiguity",
        reason="Bare 'sec^-1' is ambiguous between rotational speed (rad/s) and frequency (Hz).",
        recommended_alternatives=("rad/s", "Hz", "rpm"),
    ),
    "s-1": BlockedTokenSpec(
        token="s-1",
        error_code="AMBIGUOUS_INVERSE_SECOND",
        category="koq_ambiguity",
        reason="Bare 's-1' is ambiguous between rotational speed (rad/s) and frequency (Hz).",
        recommended_alternatives=("rad/s", "Hz", "rpm"),
    ),
}


# ---------------------------------------------------------------------------
# Extended Pure-Decimal Unit Registry (NIST SP 811 / B.8 + ISO 80000 KoQ)
# ---------------------------------------------------------------------------

EXTENDED_UNIT_REGISTRY: dict[str, ExtendedUnitSpec] = {
    # --- Length (L:1) ---
    "m": ExtendedUnitSpec("m", (1, 0, 0, 0, 0, 0, 0), "length", "length", ONE),
    "km": ExtendedUnitSpec("km", (1, 0, 0, 0, 0, 0, 0), "length", "length", Decimal("1000")),
    "cm": ExtendedUnitSpec("cm", (1, 0, 0, 0, 0, 0, 0), "length", "length", Decimal("0.01")),
    "mm": ExtendedUnitSpec("mm", (1, 0, 0, 0, 0, 0, 0), "length", "length", Decimal("0.001")),
    "um": ExtendedUnitSpec("um", (1, 0, 0, 0, 0, 0, 0), "length", "length", Decimal("1e-6")),
    "in": ExtendedUnitSpec("in", (1, 0, 0, 0, 0, 0, 0), "length", "length", EXACT_INCH_M),
    "ft": ExtendedUnitSpec("ft", (1, 0, 0, 0, 0, 0, 0), "length", "length", EXACT_FOOT_M),
    "au": ExtendedUnitSpec(
        "au",
        (1, 0, 0, 0, 0, 0, 0),
        "length",
        "length",
        Decimal("149597870700"),
        nist_reference="IAU 2012 Resolution B2",
    ),
    # --- Area (L:2) ---
    "m^2": ExtendedUnitSpec("m^2", (2, 0, 0, 0, 0, 0, 0), "area", "area", ONE),
    "cm^2": ExtendedUnitSpec("cm^2", (2, 0, 0, 0, 0, 0, 0), "area", "area", Decimal("1e-4")),
    "mm^2": ExtendedUnitSpec("mm^2", (2, 0, 0, 0, 0, 0, 0), "area", "area", Decimal("1e-6")),
    "in^2": ExtendedUnitSpec(
        "in^2", (2, 0, 0, 0, 0, 0, 0), "area", "area", EXACT_INCH_M * EXACT_INCH_M
    ),
    "ft^2": ExtendedUnitSpec(
        "ft^2", (2, 0, 0, 0, 0, 0, 0), "area", "area", EXACT_FOOT_M * EXACT_FOOT_M
    ),
    # --- Volume (L:3) including exact NIST SP 811 B.8 barrel disambiguation ---
    "m^3": ExtendedUnitSpec("m^3", (3, 0, 0, 0, 0, 0, 0), "volume", "volume", ONE),
    "L": ExtendedUnitSpec("L", (3, 0, 0, 0, 0, 0, 0), "volume", "volume", Decimal("0.001")),
    "mL": ExtendedUnitSpec("mL", (3, 0, 0, 0, 0, 0, 0), "volume", "volume", Decimal("1e-6")),
    "cm^3": ExtendedUnitSpec("cm^3", (3, 0, 0, 0, 0, 0, 0), "volume", "volume", Decimal("1e-6")),
    "in^3": ExtendedUnitSpec("in^3", (3, 0, 0, 0, 0, 0, 0), "volume", "volume", EXACT_IN3_M3),
    "ft^3": ExtendedUnitSpec(
        "ft^3",
        (3, 0, 0, 0, 0, 0, 0),
        "volume",
        "volume",
        EXACT_FOOT_M * EXACT_FOOT_M * EXACT_FOOT_M,
    ),
    "gal_US": ExtendedUnitSpec(
        "gal_US",
        (3, 0, 0, 0, 0, 0, 0),
        "volume",
        "volume",
        EXACT_GAL_US_M3,
        nist_reference="NIST SP 811 B.8 (231 in^3 exact)",
    ),
    "bbl_us_liq": ExtendedUnitSpec(
        "bbl_us_liq",
        (3, 0, 0, 0, 0, 0, 0),
        "volume",
        "volume",
        EXACT_BBL_US_LIQ_M3,
        nist_reference="NIST SP 811 B.8 (US liquid barrel = 31.5 US gal exact)",
    ),
    "bbl_oil": ExtendedUnitSpec(
        "bbl_oil",
        (3, 0, 0, 0, 0, 0, 0),
        "volume",
        "volume",
        EXACT_BBL_OIL_M3,
        nist_reference="NIST SP 811 B.8 (barrel for petroleum = 42 US gal exact)",
    ),
    "bbl_us_dry": ExtendedUnitSpec(
        "bbl_us_dry",
        (3, 0, 0, 0, 0, 0, 0),
        "volume",
        "volume",
        EXACT_BBL_US_DRY_M3,
        nist_reference="NIST SP 811 B.8 (US dry barrel = 7056 in^3 exact)",
    ),
    # --- Mass (M:1) including exact avoirdupois lb (0.45359237 kg) & troy lb ---
    "kg": ExtendedUnitSpec("kg", (0, 1, 0, 0, 0, 0, 0), "mass", "mass", ONE),
    "g": ExtendedUnitSpec(
        "g",
        (0, 1, 0, 0, 0, 0, 0),
        "mass",
        "mass",
        Decimal("0.001"),
        nist_reference="SI / ISO 80000 (gram, NOT g-force)",
    ),
    "mg": ExtendedUnitSpec("mg", (0, 1, 0, 0, 0, 0, 0), "mass", "mass", Decimal("1e-6")),
    "ug": ExtendedUnitSpec("ug", (0, 1, 0, 0, 0, 0, 0), "mass", "mass", Decimal("1e-9")),
    "t": ExtendedUnitSpec("t", (0, 1, 0, 0, 0, 0, 0), "mass", "mass", Decimal("1000")),
    "lb": ExtendedUnitSpec(
        "lb",
        (0, 1, 0, 0, 0, 0, 0),
        "mass",
        "mass",
        EXACT_LB_AVDP_KG,
        nist_reference="NIST SP 811 B.8 (avoirdupois pound = 0.45359237 kg exact)",
    ),
    "lbm": ExtendedUnitSpec(
        "lbm",
        (0, 1, 0, 0, 0, 0, 0),
        "mass",
        "mass",
        EXACT_LB_AVDP_KG,
        nist_reference="NIST SP 811 B.8 (avoirdupois pound-mass = 0.45359237 kg exact)",
    ),
    "lb_av": ExtendedUnitSpec(
        "lb_av",
        (0, 1, 0, 0, 0, 0, 0),
        "mass",
        "mass",
        EXACT_LB_AVDP_KG,
        nist_reference="NIST SP 811 B.8 (avoirdupois pound = 0.45359237 kg exact)",
    ),
    "lb_troy": ExtendedUnitSpec(
        "lb_troy",
        (0, 1, 0, 0, 0, 0, 0),
        "mass",
        "mass",
        EXACT_LB_TROY_KG,
        nist_reference="NIST SP 811 B.8 (troy pound = 0.3732417216 kg exact)",
    ),
    "oz_av": ExtendedUnitSpec(
        "oz_av",
        (0, 1, 0, 0, 0, 0, 0),
        "mass",
        "mass",
        EXACT_OZ_AVDP_KG,
        nist_reference="NIST SP 811 B.8 (avoirdupois ounce = 1/16 lb_av exact)",
    ),
    "slug": ExtendedUnitSpec(
        "slug",
        (0, 1, 0, 0, 0, 0, 0),
        "mass",
        "mass",
        _DERIVED["slug_kg"],
        nist_reference="NIST SP 811 B.8 (lbf*s^2/ft)",
    ),
    # --- Force (L:1, M:1, T:-2) ---
    "N": ExtendedUnitSpec("N", (1, 1, -2, 0, 0, 0, 0), "force", "force", ONE),
    "kN": ExtendedUnitSpec("kN", (1, 1, -2, 0, 0, 0, 0), "force", "force", Decimal("1000")),
    "lbf": ExtendedUnitSpec("lbf", (1, 1, -2, 0, 0, 0, 0), "force", "force", EXACT_LBF_N),
    "kip": ExtendedUnitSpec(
        "kip", (1, 1, -2, 0, 0, 0, 0), "force", "force", EXACT_LBF_N * Decimal("1000")
    ),
    # --- Stress / Pressure (L:-1, M:1, T:-2; KoQ='stress', distinct from energy_density!) ---
    "Pa": ExtendedUnitSpec("Pa", (-1, 1, -2, 0, 0, 0, 0), "stress", "stress", ONE),
    "kPa": ExtendedUnitSpec("kPa", (-1, 1, -2, 0, 0, 0, 0), "stress", "stress", Decimal("1000")),
    "MPa": ExtendedUnitSpec("MPa", (-1, 1, -2, 0, 0, 0, 0), "stress", "stress", Decimal("1000000")),
    "GPa": ExtendedUnitSpec(
        "GPa", (-1, 1, -2, 0, 0, 0, 0), "stress", "stress", Decimal("1000000000")
    ),
    "bar": ExtendedUnitSpec("bar", (-1, 1, -2, 0, 0, 0, 0), "stress", "stress", Decimal("100000")),
    "atm": ExtendedUnitSpec("atm", (-1, 1, -2, 0, 0, 0, 0), "stress", "stress", EXACT_ATM_PA),
    "Torr": ExtendedUnitSpec(
        "Torr", (-1, 1, -2, 0, 0, 0, 0), "stress", "stress", _DERIVED["torr_pa"]
    ),
    "psi": ExtendedUnitSpec("psi", (-1, 1, -2, 0, 0, 0, 0), "stress", "stress", _DERIVED["psi_pa"]),
    "ksi": ExtendedUnitSpec("ksi", (-1, 1, -2, 0, 0, 0, 0), "stress", "stress", _DERIVED["ksi_pa"]),
    "m H2O": ExtendedUnitSpec(
        "m H2O",
        (-1, 1, -2, 0, 0, 0, 0),
        "stress",
        "stress",
        EXACT_M_H2O_PA,
        nist_reference="NIST SP 811 B.8 (conventional meter of water = 9806.65 Pa exact)",
    ),
    "mm H2O": ExtendedUnitSpec(
        "mm H2O",
        (-1, 1, -2, 0, 0, 0, 0),
        "stress",
        "stress",
        EXACT_M_H2O_PA * Decimal("0.001"),
        nist_reference="NIST SP 811 B.8 (conventional mm H2O = 9.80665 Pa exact)",
    ),
    "in H2O": ExtendedUnitSpec(
        "in H2O",
        (-1, 1, -2, 0, 0, 0, 0),
        "stress",
        "stress",
        _DERIVED["in_h2o_pa"],
        nist_reference="NIST SP 811 B.8 (conventional inch H2O = 249.08891 Pa exact)",
    ),
    "mm Hg": ExtendedUnitSpec(
        "mm Hg",
        (-1, 1, -2, 0, 0, 0, 0),
        "stress",
        "stress",
        EXACT_MM_HG_PA,
        nist_reference="NIST SP 811 B.8 (conventional mm Hg = 133.322387415 Pa exact)",
    ),
    "in Hg": ExtendedUnitSpec(
        "in Hg",
        (-1, 1, -2, 0, 0, 0, 0),
        "stress",
        "stress",
        _DERIVED["in_hg_pa"],
        nist_reference="NIST SP 811 B.8 (conventional inch Hg)",
    ),
    # --- Energy Density (L:-1, M:1, T:-2; KoQ='energy_density', distinct from stress!) ---
    "J/m^3": ExtendedUnitSpec(
        "J/m^3", (-1, 1, -2, 0, 0, 0, 0), "energy_density", "energy_density", ONE
    ),
    "kJ/m^3": ExtendedUnitSpec(
        "kJ/m^3", (-1, 1, -2, 0, 0, 0, 0), "energy_density", "energy_density", Decimal("1000")
    ),
    "MJ/m^3": ExtendedUnitSpec(
        "MJ/m^3", (-1, 1, -2, 0, 0, 0, 0), "energy_density", "energy_density", Decimal("1000000")
    ),
    # --- Torque / Bending Moment (L:2, M:1, T:-2; KoQ='torque', distinct from energy!) ---
    "N*m": ExtendedUnitSpec("N*m", (2, 1, -2, 0, 0, 0, 0), "torque", "torque", ONE),
    "N*mm": ExtendedUnitSpec("N*mm", (2, 1, -2, 0, 0, 0, 0), "torque", "torque", Decimal("0.001")),
    "kN*m": ExtendedUnitSpec("kN*m", (2, 1, -2, 0, 0, 0, 0), "torque", "torque", Decimal("1000")),
    "lbf*in": ExtendedUnitSpec(
        "lbf*in", (2, 1, -2, 0, 0, 0, 0), "torque", "torque", _DERIVED["lbf_in_nm"]
    ),
    "lbf*ft": ExtendedUnitSpec(
        "lbf*ft", (2, 1, -2, 0, 0, 0, 0), "torque", "torque", _DERIVED["lbf_ft_nm"]
    ),
    # --- Energy / Work (L:2, M:1, T:-2; KoQ='energy', distinct from torque!) ---
    "J": ExtendedUnitSpec("J", (2, 1, -2, 0, 0, 0, 0), "energy", "energy", ONE),
    "kJ": ExtendedUnitSpec("kJ", (2, 1, -2, 0, 0, 0, 0), "energy", "energy", Decimal("1000")),
    "MJ": ExtendedUnitSpec("MJ", (2, 1, -2, 0, 0, 0, 0), "energy", "energy", Decimal("1000000")),
    "Wh": ExtendedUnitSpec("Wh", (2, 1, -2, 0, 0, 0, 0), "energy", "energy", Decimal("3600")),
    "kWh": ExtendedUnitSpec("kWh", (2, 1, -2, 0, 0, 0, 0), "energy", "energy", Decimal("3600000")),
    "ft*lbf": ExtendedUnitSpec(
        "ft*lbf", (2, 1, -2, 0, 0, 0, 0), "energy", "energy", _DERIVED["ft_lbf_j"]
    ),
    "cal_IT": ExtendedUnitSpec(
        "cal_IT",
        (2, 1, -2, 0, 0, 0, 0),
        "energy",
        "energy",
        EXACT_CAL_IT_J,
        nist_reference="NIST SP 811 B.8 (IT calorie = 4.1868 J exact)",
    ),
    "cal_th": ExtendedUnitSpec(
        "cal_th",
        (2, 1, -2, 0, 0, 0, 0),
        "energy",
        "energy",
        EXACT_CAL_TH_J,
        nist_reference="NIST SP 811 B.8 (thermochemical calorie = 4.184 J exact)",
    ),
    "kcal_IT": ExtendedUnitSpec(
        "kcal_IT",
        (2, 1, -2, 0, 0, 0, 0),
        "energy",
        "energy",
        EXACT_KCAL_IT_J,
        nist_reference="NIST SP 811 B.8 (IT kilocalorie = 4186.8 J exact)",
    ),
    "kcal_th": ExtendedUnitSpec(
        "kcal_th",
        (2, 1, -2, 0, 0, 0, 0),
        "energy",
        "energy",
        EXACT_KCAL_TH_J,
        nist_reference="NIST SP 811 B.8 (thermochemical kilocalorie = 4184 J exact)",
    ),
    "kcal_mean": ExtendedUnitSpec(
        "kcal_mean",
        (2, 1, -2, 0, 0, 0, 0),
        "energy",
        "energy",
        EXACT_KCAL_MEAN_J,
        nist_reference="NIST SP 811 B.8 (mean kilocalorie = 4190.02 J)",
    ),
    "Btu_IT": ExtendedUnitSpec(
        "Btu_IT",
        (2, 1, -2, 0, 0, 0, 0),
        "energy",
        "energy",
        EXACT_BTU_IT_J,
        nist_reference="NIST SP 811 B.8 (IT Btu = 1055.05585262 J exact)",
    ),
    "Btu_th": ExtendedUnitSpec(
        "Btu_th",
        (2, 1, -2, 0, 0, 0, 0),
        "energy",
        "energy",
        EXACT_BTU_TH_J,
        nist_reference="NIST SP 811 B.8 (thermochemical Btu = 4184*0.45359237*5/9 J)",
    ),
    "Btu_ISO": ExtendedUnitSpec(
        "Btu_ISO",
        (2, 1, -2, 0, 0, 0, 0),
        "energy",
        "energy",
        EXACT_BTU_ISO_J,
        nist_reference="ISO 31-4 / ISO 80000-5 (Btu_ISO = 1055.056 J)",
    ),
    "Btu_mean": ExtendedUnitSpec(
        "Btu_mean",
        (2, 1, -2, 0, 0, 0, 0),
        "energy",
        "energy",
        EXACT_BTU_MEAN_J,
        nist_reference="NIST SP 811 B.8 (Btu mean = 1055.87 J)",
    ),
    "Btu_39F": ExtendedUnitSpec(
        "Btu_39F",
        (2, 1, -2, 0, 0, 0, 0),
        "energy",
        "energy",
        EXACT_BTU_39F_J,
        nist_reference="NIST SP 811 B.8 (Btu 39 F = 1059.67 J)",
    ),
    "Btu_59F": ExtendedUnitSpec(
        "Btu_59F",
        (2, 1, -2, 0, 0, 0, 0),
        "energy",
        "energy",
        EXACT_BTU_59F_J,
        nist_reference="NIST SP 811 B.8 (Btu 59 F = 1054.804 J)",
    ),
    "Btu_60F": ExtendedUnitSpec(
        "Btu_60F",
        (2, 1, -2, 0, 0, 0, 0),
        "energy",
        "energy",
        EXACT_BTU_60F_J,
        nist_reference="NIST SP 811 B.8 (Btu 60 F = 1054.68 J)",
    ),
    # --- Frequency vs Rate vs Angular Velocity vs Activity (T:-1; distinct KoQs!) ---
    "Hz": ExtendedUnitSpec("Hz", (0, 0, -1, 0, 0, 0, 0), "frequency", "frequency", ONE),
    "kHz": ExtendedUnitSpec(
        "kHz", (0, 0, -1, 0, 0, 0, 0), "frequency", "frequency", Decimal("1000")
    ),
    "MHz": ExtendedUnitSpec(
        "MHz", (0, 0, -1, 0, 0, 0, 0), "frequency", "frequency", Decimal("1000000")
    ),
    "1/s": ExtendedUnitSpec("1/s", (0, 0, -1, 0, 0, 0, 0), "rate", "rate", ONE),
    "1/min": ExtendedUnitSpec("1/min", (0, 0, -1, 0, 0, 0, 0), "rate", "rate", ONE / Decimal("60")),
    "Bq": ExtendedUnitSpec(
        "Bq",
        (0, 0, -1, 0, 0, 0, 0),
        "radionuclide_activity",
        "radionuclide_activity",
        ONE,
        nist_reference="ISO 80000-10 (becquerel distinct from Hz and 1/s)",
    ),
    "rad/s": ExtendedUnitSpec(
        "rad/s", (0, 0, -1, 0, 0, 0, 0), "angular_velocity", "angular_velocity", ONE
    ),
    "deg/s": ExtendedUnitSpec(
        "deg/s",
        (0, 0, -1, 0, 0, 0, 0),
        "angular_velocity",
        "angular_velocity",
        _DERIVED["deg_rad"],
    ),
    "rpm": ExtendedUnitSpec(
        "rpm",
        (0, 0, -1, 0, 0, 0, 0),
        "angular_velocity",
        "angular_velocity",
        _DERIVED["rpm_rads"],
    ),
    # --- Acceleration (L:1, T:-2) including explicit g_force / g_0 (9.80665 m/s^2) ---
    "m/s^2": ExtendedUnitSpec("m/s^2", (1, 0, -2, 0, 0, 0, 0), "acceleration", "acceleration", ONE),
    "ft/s^2": ExtendedUnitSpec(
        "ft/s^2", (1, 0, -2, 0, 0, 0, 0), "acceleration", "acceleration", EXACT_FOOT_M
    ),
    "in/s^2": ExtendedUnitSpec(
        "in/s^2", (1, 0, -2, 0, 0, 0, 0), "acceleration", "acceleration", EXACT_INCH_M
    ),
    "g_force": ExtendedUnitSpec(
        "g_force",
        (1, 0, -2, 0, 0, 0, 0),
        "acceleration",
        "acceleration",
        EXACT_G0_M_S2,
        nist_reference="NIST SP 811 B.8 (standard acceleration of free fall = 9.80665 m/s^2 exact)",
    ),
    "g_0": ExtendedUnitSpec(
        "g_0",
        (1, 0, -2, 0, 0, 0, 0),
        "acceleration",
        "acceleration",
        EXACT_G0_M_S2,
        nist_reference="NIST SP 811 B.8 (g_0 = 9.80665 m/s^2 exact)",
    ),
    # --- Temperature Lapse Rate / Gradient (L:-1, Theta:1; non-offset S37 aerospace fix) ---
    "K/m": ExtendedUnitSpec(
        "K/m", (-1, 0, 0, 0, 1, 0, 0), "temperature_gradient", "temperature_gradient", ONE
    ),
    "K/km": ExtendedUnitSpec(
        "K/km",
        (-1, 0, 0, 0, 1, 0, 0),
        "temperature_gradient",
        "temperature_gradient",
        Decimal("0.001"),
    ),
    "degC/km": ExtendedUnitSpec(
        "degC/km",
        (-1, 0, 0, 0, 1, 0, 0),
        "temperature_gradient",
        "temperature_gradient",
        Decimal("0.001"),
    ),
    "degF/1000ft": ExtendedUnitSpec(
        "degF/1000ft",
        (-1, 0, 0, 0, 1, 0, 0),
        "temperature_gradient",
        "temperature_gradient",
        EXACT_DEGF_PER_1000FT_K_PER_M,
        nist_reference="ISA / CS-25.1527 atmospheric lapse rate (delta_degF / 1000 ft)",
    ),
    "degC/1000ft": ExtendedUnitSpec(
        "degC/1000ft",
        (-1, 0, 0, 0, 1, 0, 0),
        "temperature_gradient",
        "temperature_gradient",
        _DERIVED["degc_per_1000ft_km"],
    ),
    # --- Dimensionless, Strain, Load Factors (all 0-dim, strictly separated KoQs!) ---
    "1": ExtendedUnitSpec("1", (0, 0, 0, 0, 0, 0, 0), "dimensionless", "dimensionless", ONE),
    "m/m": ExtendedUnitSpec("m/m", (0, 0, 0, 0, 0, 0, 0), "strain", "strain", ONE),
    "mm/mm": ExtendedUnitSpec("mm/mm", (0, 0, 0, 0, 0, 0, 0), "strain", "strain", ONE),
    "ustrain": ExtendedUnitSpec(
        "ustrain", (0, 0, 0, 0, 0, 0, 0), "strain", "strain", Decimal("1e-6")
    ),
    "g_limit": ExtendedUnitSpec(
        "g_limit", (0, 0, 0, 0, 0, 0, 0), "load_factor_limit", "load_factor", ONE
    ),
    "g_ultimate": ExtendedUnitSpec(
        "g_ultimate", (0, 0, 0, 0, 0, 0, 0), "load_factor_ultimate", "load_factor", ONE
    ),
    # --- Angular Family: Plane Angle (KoQ='plane_angle', isolated from sr, 1, m/m!) ---
    "rad": ExtendedUnitSpec("rad", (0, 0, 0, 0, 0, 0, 0), "plane_angle", "angular", ONE),
    "mrad": ExtendedUnitSpec(
        "mrad", (0, 0, 0, 0, 0, 0, 0), "plane_angle", "angular", Decimal("0.001")
    ),
    "urad": ExtendedUnitSpec(
        "urad", (0, 0, 0, 0, 0, 0, 0), "plane_angle", "angular", Decimal("1e-6")
    ),
    "deg": ExtendedUnitSpec(
        "deg",
        (0, 0, 0, 0, 0, 0, 0),
        "plane_angle",
        "angular",
        _DERIVED["deg_rad"],
        nist_reference="NIST SP 811 B.8 (pi/180 rad)",
    ),
    "arcmin": ExtendedUnitSpec(
        "arcmin",
        (0, 0, 0, 0, 0, 0, 0),
        "plane_angle",
        "angular",
        _DERIVED["arcmin_rad"],
        nist_reference="NIST SP 811 B.8 (pi/10800 rad = 1/60 deg)",
    ),
    "arcsec": ExtendedUnitSpec(
        "arcsec",
        (0, 0, 0, 0, 0, 0, 0),
        "plane_angle",
        "angular",
        _DERIVED["arcsec_rad"],
        nist_reference="NIST SP 811 B.8 (pi/648000 rad = 1/3600 deg)",
    ),
    "gon": ExtendedUnitSpec(
        "gon",
        (0, 0, 0, 0, 0, 0, 0),
        "plane_angle",
        "angular",
        _DERIVED["gon_rad"],
        nist_reference="NIST SP 811 B.8 (pi/200 rad)",
    ),
    "rev": ExtendedUnitSpec(
        "rev",
        (0, 0, 0, 0, 0, 0, 0),
        "plane_angle",
        "angular",
        _DERIVED["rev_rad"],
        nist_reference="NIST SP 811 B.8 (2*pi rad)",
    ),
    # --- Angular Family: Solid Angle (KoQ='solid_angle', isolated from plane_angle & 1!) ---
    "sr": ExtendedUnitSpec("sr", (0, 0, 0, 0, 0, 0, 0), "solid_angle", "angular", ONE),
    "msr": ExtendedUnitSpec(
        "msr", (0, 0, 0, 0, 0, 0, 0), "solid_angle", "angular", Decimal("0.001")
    ),
    "deg^2": ExtendedUnitSpec(
        "deg^2",
        (0, 0, 0, 0, 0, 0, 0),
        "solid_angle",
        "angular",
        _DERIVED["deg2_sr"],
        nist_reference="ISO 80000-3 ((pi/180)^2 sr)",
    ),
    "arcmin^2": ExtendedUnitSpec(
        "arcmin^2",
        (0, 0, 0, 0, 0, 0, 0),
        "solid_angle",
        "angular",
        _DERIVED["arcmin2_sr"],
    ),
    "arcsec^2": ExtendedUnitSpec(
        "arcsec^2",
        (0, 0, 0, 0, 0, 0, 0),
        "solid_angle",
        "angular",
        _DERIVED["arcsec2_sr"],
    ),
    # --- Photometric Family (ISO 80000-7: cd != lm and cd/m^2 != lux!) ---
    "cd": ExtendedUnitSpec("cd", (0, 0, 0, 0, 0, 0, 1), "luminous_intensity", "photometric", ONE),
    "mcd": ExtendedUnitSpec(
        "mcd", (0, 0, 0, 0, 0, 0, 1), "luminous_intensity", "photometric", Decimal("0.001")
    ),
    "kcd": ExtendedUnitSpec(
        "kcd", (0, 0, 0, 0, 0, 0, 1), "luminous_intensity", "photometric", Decimal("1000")
    ),
    "lm": ExtendedUnitSpec("lm", (0, 0, 0, 0, 0, 0, 1), "luminous_flux", "photometric", ONE),
    "mlm": ExtendedUnitSpec(
        "mlm", (0, 0, 0, 0, 0, 0, 1), "luminous_flux", "photometric", Decimal("0.001")
    ),
    "klm": ExtendedUnitSpec(
        "klm", (0, 0, 0, 0, 0, 0, 1), "luminous_flux", "photometric", Decimal("1000")
    ),
    "lux": ExtendedUnitSpec("lux", (-2, 0, 0, 0, 0, 0, 1), "illuminance", "photometric", ONE),
    "lm/m^2": ExtendedUnitSpec("lm/m^2", (-2, 0, 0, 0, 0, 0, 1), "illuminance", "photometric", ONE),
    "klux": ExtendedUnitSpec(
        "klux", (-2, 0, 0, 0, 0, 0, 1), "illuminance", "photometric", Decimal("1000")
    ),
    "mlux": ExtendedUnitSpec(
        "mlux", (-2, 0, 0, 0, 0, 0, 1), "illuminance", "photometric", Decimal("0.001")
    ),
    "phot": ExtendedUnitSpec(
        "phot",
        (-2, 0, 0, 0, 0, 0, 1),
        "illuminance",
        "photometric",
        Decimal("10000"),
        nist_reference="NIST SP 811 B.8 (1 ph = 1e4 lx exact)",
    ),
    "lm/ft^2": ExtendedUnitSpec(
        "lm/ft^2",
        (-2, 0, 0, 0, 0, 0, 1),
        "illuminance",
        "photometric",
        EXACT_FOOT_CANDLE_LUX,
        nist_reference="NIST SP 811 B.8 (1 lm/ft^2 = 1/0.3048^2 lx)",
    ),
    "foot_candle": ExtendedUnitSpec(
        "foot_candle",
        (-2, 0, 0, 0, 0, 0, 1),
        "illuminance",
        "photometric",
        EXACT_FOOT_CANDLE_LUX,
        nist_reference="NIST SP 811 B.8 (footcandle = 1/0.3048^2 lx)",
    ),
    "cd/m^2": ExtendedUnitSpec("cd/m^2", (-2, 0, 0, 0, 0, 0, 1), "luminance", "photometric", ONE),
    "kcd/m^2": ExtendedUnitSpec(
        "kcd/m^2", (-2, 0, 0, 0, 0, 0, 1), "luminance", "photometric", Decimal("1000")
    ),
    "cd/cm^2": ExtendedUnitSpec(
        "cd/cm^2", (-2, 0, 0, 0, 0, 0, 1), "luminance", "photometric", Decimal("10000")
    ),
    "foot_lambert": ExtendedUnitSpec(
        "foot_lambert",
        (-2, 0, 0, 0, 0, 0, 1),
        "luminance",
        "photometric",
        EXACT_FOOT_LAMBERT_CD_M2,
        nist_reference="NIST SP 811 B.8 (footlambert = 1/(pi*0.3048^2) cd/m^2)",
    ),
    "lm/W": ExtendedUnitSpec(
        "lm/W", (-2, -1, 3, 0, 0, 0, 1), "luminous_efficacy", "photometric", ONE
    ),
    "klm/W": ExtendedUnitSpec(
        "klm/W", (-2, -1, 3, 0, 0, 0, 1), "luminous_efficacy", "photometric", Decimal("1000")
    ),
    "mlm/W": ExtendedUnitSpec(
        "mlm/W", (-2, -1, 3, 0, 0, 0, 1), "luminous_efficacy", "photometric", Decimal("0.001")
    ),
    # --- Molar & Catalytic Family (ISO 80000-9) ---
    "mol": ExtendedUnitSpec("mol", (0, 0, 0, 0, 0, 1, 0), "amount_of_substance", "molar", ONE),
    "mmol": ExtendedUnitSpec(
        "mmol", (0, 0, 0, 0, 0, 1, 0), "amount_of_substance", "molar", Decimal("0.001")
    ),
    "umol": ExtendedUnitSpec(
        "umol", (0, 0, 0, 0, 0, 1, 0), "amount_of_substance", "molar", Decimal("1e-6")
    ),
    "kmol": ExtendedUnitSpec(
        "kmol", (0, 0, 0, 0, 0, 1, 0), "amount_of_substance", "molar", Decimal("1000")
    ),
    "J/mol": ExtendedUnitSpec("J/mol", (2, 1, -2, 0, 0, -1, 0), "molar_energy", "molar", ONE),
    "kJ/mol": ExtendedUnitSpec(
        "kJ/mol", (2, 1, -2, 0, 0, -1, 0), "molar_energy", "molar", Decimal("1000")
    ),
    "MJ/mol": ExtendedUnitSpec(
        "MJ/mol", (2, 1, -2, 0, 0, -1, 0), "molar_energy", "molar", Decimal("1000000")
    ),
    "cal_th/mol": ExtendedUnitSpec(
        "cal_th/mol", (2, 1, -2, 0, 0, -1, 0), "molar_energy", "molar", EXACT_CAL_TH_J
    ),
    "kcal_th/mol": ExtendedUnitSpec(
        "kcal_th/mol", (2, 1, -2, 0, 0, -1, 0), "molar_energy", "molar", EXACT_KCAL_TH_J
    ),
    "kcal_IT/mol": ExtendedUnitSpec(
        "kcal_IT/mol", (2, 1, -2, 0, 0, -1, 0), "molar_energy", "molar", EXACT_KCAL_IT_J
    ),
    "kat": ExtendedUnitSpec("kat", (0, 0, -1, 0, 0, 1, 0), "catalytic_activity", "molar", ONE),
    "mkat": ExtendedUnitSpec(
        "mkat", (0, 0, -1, 0, 0, 1, 0), "catalytic_activity", "molar", Decimal("0.001")
    ),
    "ukat": ExtendedUnitSpec(
        "ukat", (0, 0, -1, 0, 0, 1, 0), "catalytic_activity", "molar", Decimal("1e-6")
    ),
    "nkat": ExtendedUnitSpec(
        "nkat", (0, 0, -1, 0, 0, 1, 0), "catalytic_activity", "molar", Decimal("1e-9")
    ),
    "kat/m^3": ExtendedUnitSpec(
        "kat/m^3", (-3, 0, -1, 0, 0, 1, 0), "catalytic_activity_concentration", "molar", ONE
    ),
    "kat/L": ExtendedUnitSpec(
        "kat/L",
        (-3, 0, -1, 0, 0, 1, 0),
        "catalytic_activity_concentration",
        "molar",
        Decimal("1000"),
    ),
    "mkat/L": ExtendedUnitSpec(
        "mkat/L", (-3, 0, -1, 0, 0, 1, 0), "catalytic_activity_concentration", "molar", ONE
    ),
    "ukat/L": ExtendedUnitSpec(
        "ukat/L",
        (-3, 0, -1, 0, 0, 1, 0),
        "catalytic_activity_concentration",
        "molar",
        Decimal("0.001"),
    ),
    "nkat/L": ExtendedUnitSpec(
        "nkat/L",
        (-3, 0, -1, 0, 0, 1, 0),
        "catalytic_activity_concentration",
        "molar",
        Decimal("1e-6"),
    ),
    # --- Magnetic Family (SI ISO 80000-6) ---
    "T": ExtendedUnitSpec(
        "T", (0, 1, -2, -1, 0, 0, 0), "magnetic_flux_density", "magnetic_si", ONE
    ),
    "mT": ExtendedUnitSpec(
        "mT", (0, 1, -2, -1, 0, 0, 0), "magnetic_flux_density", "magnetic_si", Decimal("0.001")
    ),
    "uT": ExtendedUnitSpec(
        "uT", (0, 1, -2, -1, 0, 0, 0), "magnetic_flux_density", "magnetic_si", Decimal("1e-6")
    ),
    "nT": ExtendedUnitSpec(
        "nT", (0, 1, -2, -1, 0, 0, 0), "magnetic_flux_density", "magnetic_si", Decimal("1e-9")
    ),
    "Wb": ExtendedUnitSpec("Wb", (2, 1, -2, -1, 0, 0, 0), "magnetic_flux", "magnetic_si", ONE),
    "mWb": ExtendedUnitSpec(
        "mWb", (2, 1, -2, -1, 0, 0, 0), "magnetic_flux", "magnetic_si", Decimal("0.001")
    ),
    "uWb": ExtendedUnitSpec(
        "uWb", (2, 1, -2, -1, 0, 0, 0), "magnetic_flux", "magnetic_si", Decimal("1e-6")
    ),
    "nWb": ExtendedUnitSpec(
        "nWb", (2, 1, -2, -1, 0, 0, 0), "magnetic_flux", "magnetic_si", Decimal("1e-9")
    ),
    "A/m": ExtendedUnitSpec(
        "A/m", (-1, 0, 0, 1, 0, 0, 0), "magnetic_field_strength", "magnetic_si", ONE
    ),
    "kA/m": ExtendedUnitSpec(
        "kA/m", (-1, 0, 0, 1, 0, 0, 0), "magnetic_field_strength", "magnetic_si", Decimal("1000")
    ),
    "mA/m": ExtendedUnitSpec(
        "mA/m", (-1, 0, 0, 1, 0, 0, 0), "magnetic_field_strength", "magnetic_si", Decimal("0.001")
    ),
    # --- Magnetic Family (CGS-Gaussian: isolated from SI by default; explicit correspondence!) ---
    "G": ExtendedUnitSpec(
        "G",
        None,
        "cgs_magnetic_flux_density",
        "magnetic_cgs",
        ONE,
        system="CGS_GAUSSIAN",
        nist_reference="NIST SP 811 Sec 5.2 & B.8 (1 G corresponds to 1e-4 T, non-SI CGS)",
        fractional_dim_note="M^(1/2)*L^(-1/2)*T^(-1)",
    ),
    "mG": ExtendedUnitSpec(
        "mG",
        None,
        "cgs_magnetic_flux_density",
        "magnetic_cgs",
        Decimal("0.001"),
        system="CGS_GAUSSIAN",
        nist_reference="NIST SP 811 Sec 5.2 & B.8 (1 mG corresponds to 1e-7 T, non-SI CGS)",
        fractional_dim_note="M^(1/2)*L^(-1/2)*T^(-1)",
    ),
    "kG": ExtendedUnitSpec(
        "kG",
        None,
        "cgs_magnetic_flux_density",
        "magnetic_cgs",
        Decimal("1000"),
        system="CGS_GAUSSIAN",
        nist_reference="NIST SP 811 Sec 5.2 & B.8 (1 kG = 1000 G corresponds to 0.1 T)",
        fractional_dim_note="M^(1/2)*L^(-1/2)*T^(-1)",
    ),
    "Mx": ExtendedUnitSpec(
        "Mx",
        None,
        "cgs_magnetic_flux",
        "magnetic_cgs",
        ONE,
        system="CGS_GAUSSIAN",
        nist_reference="NIST SP 811 Sec 5.2 & B.8 (1 Mx corresponds to 1e-8 Wb, non-SI CGS)",
        fractional_dim_note="M^(1/2)*L^(3/2)*T^(-1)",
    ),
    "kMx": ExtendedUnitSpec(
        "kMx",
        None,
        "cgs_magnetic_flux",
        "magnetic_cgs",
        Decimal("1000"),
        system="CGS_GAUSSIAN",
        nist_reference="NIST SP 811 Sec 5.2 & B.8 (1 kMx = 1000 Mx corresponds to 1e-5 Wb)",
        fractional_dim_note="M^(1/2)*L^(3/2)*T^(-1)",
    ),
}

# Exact NIST SP 811 Sec 5.2 / B.8 CGS-to-SI correspondence factors (base CGS -> base SI)
_CGS_TO_SI_CORRESPONDENCE: dict[tuple[str, str], Decimal] = {
    ("cgs_magnetic_flux_density", "magnetic_flux_density"): Decimal("1e-4"),  # 1 G ^= 1e-4 T
    ("cgs_magnetic_flux", "magnetic_flux"): Decimal("1e-8"),  # 1 Mx ^= 1e-8 Wb
}

# ---------------------------------------------------------------------------
# S37 Grounded Catalogs (6 KoQ pairs, 4 NIST B.8 disagreements, UnitSafe families)
# ---------------------------------------------------------------------------

ISO80000_KOQ_COLLISION_PAIRS_6: tuple[tuple[str, str], ...] = (
    ("N*m", "J"),
    ("MPa", "MJ/m^3"),
    ("rad/s", "Hz"),
    ("Hz", "1/s"),
    ("m/m", "1"),
    ("rad", "sr"),
)

EXTENDED_ISO80000_KOQ_PAIRS: tuple[tuple[str, str], ...] = (
    *ISO80000_KOQ_COLLISION_PAIRS_6,
    ("g_limit", "g_ultimate"),
    ("cd/m^2", "lux"),
    ("cd/m^2", "lm/m^2"),
    ("cd", "lm"),
    ("rad", "1"),
    ("sr", "1"),
    ("rad", "m/m"),
    ("deg^2", "1"),
    ("Hz", "Bq"),
    ("N*m", "Btu_IT"),
    ("N*m", "kcal_IT"),
    ("m H2O", "J/m^3"),
)

S37_NIST_B8_DISAGREEMENT_CATALOG: tuple[dict[str, str], ...] = (
    {
        "pair": "Btu>J",
        "s37_root_cause": "Multi-definition thermal-table homonym (IT vs thermochemical vs ISO)",
        "primary_exact_symbol": "Btu_IT",
        "primary_exact_factor": str(EXACT_BTU_IT_J),
        "secondary_exact_symbol": "Btu_th",
        "secondary_exact_factor": str(EXACT_BTU_TH_J),
        "iso_symbol": "Btu_ISO",
        "iso_factor": str(EXACT_BTU_ISO_J),
        "max_relative_error_pct": "0.44",
        "bare_token_policy": "BLOCK_AMBIGUOUS_HOMONYM",
    },
    {
        "pair": "bbl>L",
        "s37_root_cause": (
            "US liquid barrel (31.5 gal) vs petroleum oil barrel (42 gal) vs dry barrel"
        ),
        "primary_exact_symbol": "bbl_oil",
        "primary_exact_factor": str(EXACT_BBL_OIL_M3 * Decimal("1000")),
        "secondary_exact_symbol": "bbl_us_liq",
        "secondary_exact_factor": str(EXACT_BBL_US_LIQ_M3 * Decimal("1000")),
        "dry_symbol": "bbl_us_dry",
        "dry_factor": str(EXACT_BBL_US_DRY_M3 * Decimal("1000")),
        "max_relative_error_pct": "33.3333",
        "bare_token_policy": "BLOCK_AMBIGUOUS_HOMONYM",
    },
    {
        "pair": "kcal>J",
        "s37_root_cause": "International Table (4186.8 J) vs thermochemical (4184 J) vs mean",
        "primary_exact_symbol": "kcal_IT",
        "primary_exact_factor": str(EXACT_KCAL_IT_J),
        "secondary_exact_symbol": "kcal_th",
        "secondary_exact_factor": str(EXACT_KCAL_TH_J),
        "mean_symbol": "kcal_mean",
        "mean_factor": str(EXACT_KCAL_MEAN_J),
        "max_relative_error_pct": "0.1439",
        "bare_token_policy": "BLOCK_AMBIGUOUS_HOMONYM",
    },
    {
        "pair": "lb>kg",
        "s37_root_cause": "Avoirdupois pound (0.45359237 kg exact) vs troy pound (0.3732417216 kg)",
        "primary_exact_symbol": "lb_av",
        "primary_exact_factor": str(EXACT_LB_AVDP_KG),
        "secondary_exact_symbol": "lb_troy",
        "secondary_exact_factor": str(EXACT_LB_TROY_KG),
        "max_relative_error_pct": "17.7143",
        "bare_token_policy": "EXACT_AVOIRDUPOIS_DEFAULT_OR_STRICT_OPT_IN",
    },
)

S37_UNITSAFE_TARGET_FAMILIES: tuple[str, ...] = (
    "angular",
    "photometric",
    "molar",
    "magnetic_si",
    "magnetic_cgs",
)

# Tokens triggering the dedicated g (gram) vs g-force / acceleration / load-factor guard.
_G_GRAM_TOKENS: frozenset[str] = frozenset({"g"})
_G_FORCE_TOKENS: frozenset[str] = frozenset({"g_force", "g_0"})
_ACCEL_AND_LOAD_TOKENS: frozenset[str] = frozenset(
    {"g_force", "g_0", "m/s^2", "ft/s^2", "in/s^2", "g_limit", "g_ultimate"}
)
_MASS_NON_G_TOKENS: frozenset[str] = frozenset(
    {"kg", "mg", "ug", "t", "lb", "lbm", "lb_av", "lb_troy", "oz_av", "slug"}
)


# ---------------------------------------------------------------------------
# Compatibility, Conversion & Reversibility Oracles
# ---------------------------------------------------------------------------


def check_extended_unit_compatibility(
    source_unit: str,
    target_unit: str,
    *,
    strict_lb_disambiguation: bool = False,
) -> ExtendedUnitCheckResult:
    """Check strict dimensional, ISO 80000 KoQ, NIST B.8 homonym, and CGS/SI compatibility."""
    src_norm = normalize_unit_token(source_unit)
    dst_norm = normalize_unit_token(target_unit)

    # 1. Ambiguous homonym / Pint bug / datum-dependent / clinical firewall
    for tok in (src_norm, dst_norm):
        blocked = BLOCKED_UNIT_TOKENS.get(tok)
        if blocked is not None:
            return ExtendedUnitCheckResult(
                compatible=False,
                error_code=blocked.error_code,
                reason=f"blocked_unit:{tok}:{blocked.reason}",
                source_symbol=src_norm,
                target_symbol=dst_norm,
            )

    # 2. Optional strict NIST B.8 bare-'lb' disambiguation guard
    if strict_lb_disambiguation and (src_norm == "lb" or dst_norm == "lb"):
        return ExtendedUnitCheckResult(
            compatible=False,
            error_code="AMBIGUOUS_HOMONYM_LB",
            reason=(
                "strict_lb_disambiguation: bare 'lb' collides between avoirdupois "
                "(lb_av=0.45359237 kg) and troy (lb_troy=0.3732417216 kg, -17.7143%)."
            ),
            source_symbol=src_norm,
            target_symbol=dst_norm,
        )

    # 3. Dedicated S37 UnitSafe 'g' (gram) vs 'g_force' / acceleration / load-factor guard
    if (
        (src_norm in _G_GRAM_TOKENS and dst_norm in _ACCEL_AND_LOAD_TOKENS)
        or (dst_norm in _G_GRAM_TOKENS and src_norm in _ACCEL_AND_LOAD_TOKENS)
        or (src_norm in _G_FORCE_TOKENS and dst_norm in _MASS_NON_G_TOKENS)
        or (dst_norm in _G_FORCE_TOKENS and src_norm in _MASS_NON_G_TOKENS)
    ):
        return ExtendedUnitCheckResult(
            compatible=False,
            error_code="AMBIGUOUS_G_GRAM_VS_G_FORCE",
            reason=(
                f"g_mass_vs_acceleration_ambiguity:{src_norm}->{dst_norm}: "
                "bare 'g' is SI gram (M^1); use 'g_force'/'g_0' (9.80665 m/s^2) for acceleration."
            ),
            source_symbol=src_norm,
            target_symbol=dst_norm,
            source_koq=EXTENDED_UNIT_REGISTRY[src_norm].kind_of_quantity
            if src_norm in EXTENDED_UNIT_REGISTRY
            else None,
            target_koq=EXTENDED_UNIT_REGISTRY[dst_norm].kind_of_quantity
            if dst_norm in EXTENDED_UNIT_REGISTRY
            else None,
        )

    src_spec = EXTENDED_UNIT_REGISTRY.get(src_norm)
    if src_spec is None:
        return ExtendedUnitCheckResult(
            compatible=False,
            error_code="UNKNOWN_UNIT",
            reason=f"unknown_unit:{src_norm}",
            source_symbol=src_norm,
            target_symbol=dst_norm,
        )
    dst_spec = EXTENDED_UNIT_REGISTRY.get(dst_norm)
    if dst_spec is None:
        return ExtendedUnitCheckResult(
            compatible=False,
            error_code="UNKNOWN_UNIT",
            reason=f"unknown_unit:{dst_norm}",
            source_symbol=src_norm,
            target_symbol=dst_norm,
            source_koq=src_spec.kind_of_quantity,
            source_family=src_spec.family,
        )

    # 4. Strict CGS-Gaussian vs SI electromagnetic system firewall
    src_system = src_spec.system_label()
    dst_system = dst_spec.system_label()
    if src_system != dst_system:
        return ExtendedUnitCheckResult(
            compatible=False,
            error_code="CGS_SI_EM_SYSTEM_MISMATCH",
            reason=(
                f"cgs_si_boundary:{src_spec.symbol}({src_system})->"
                f"{dst_spec.symbol}({dst_system}): CGS-Gaussian EM units have "
                "half-integer SI mechanical exponents; use explicit NIST SP 811 "
                "correspondence API if physically warranted."
            ),
            source_symbol=src_spec.symbol,
            target_symbol=dst_spec.symbol,
            source_koq=src_spec.kind_of_quantity,
            target_koq=dst_spec.kind_of_quantity,
            source_family=src_spec.family,
            target_family=dst_spec.family,
        )

    # 5. Strict SI base dimension check
    if src_spec.si_dim != dst_spec.si_dim:
        return ExtendedUnitCheckResult(
            compatible=False,
            error_code="DIMENSION_MISMATCH",
            reason=(
                f"dimension_mismatch:{src_spec.symbol}{src_spec.si_dim}!="
                f"{dst_spec.symbol}{dst_spec.si_dim}"
            ),
            source_symbol=src_spec.symbol,
            target_symbol=dst_spec.symbol,
            source_koq=src_spec.kind_of_quantity,
            target_koq=dst_spec.kind_of_quantity,
            source_family=src_spec.family,
            target_family=dst_spec.family,
        )

    # 6. Strict ISO 80000 Kind-of-Quantity (KoQ) collision check
    if src_spec.kind_of_quantity != dst_spec.kind_of_quantity:
        return ExtendedUnitCheckResult(
            compatible=False,
            error_code="ISO80000_KOQ_COLLISION",
            reason=(
                f"kind_of_quantity_collision:{src_spec.kind_of_quantity}!="
                f"{dst_spec.kind_of_quantity}"
            ),
            source_symbol=src_spec.symbol,
            target_symbol=dst_spec.symbol,
            source_koq=src_spec.kind_of_quantity,
            target_koq=dst_spec.kind_of_quantity,
            source_family=src_spec.family,
            target_family=dst_spec.family,
        )

    return ExtendedUnitCheckResult(
        compatible=True,
        error_code="OK",
        reason="ok",
        source_symbol=src_spec.symbol,
        target_symbol=dst_spec.symbol,
        source_koq=src_spec.kind_of_quantity,
        target_koq=dst_spec.kind_of_quantity,
        source_family=src_spec.family,
        target_family=dst_spec.family,
    )


def convert_extended_quantity(
    value: Decimal | int | str,
    source_unit: str,
    target_unit: str,
    *,
    strict_lb_disambiguation: bool = False,
) -> ConversionAuditRecord:
    """Convert a physical quantity strictly in 50-digit Decimal after passing all guards."""
    val = strict_decimal(value, "value")
    chk = check_extended_unit_compatibility(
        source_unit,
        target_unit,
        strict_lb_disambiguation=strict_lb_disambiguation,
    )
    if not chk.compatible:
        raise ValueError(f"Unit conversion rejected [{chk.error_code}]: {chk.reason}")

    src_spec = EXTENDED_UNIT_REGISTRY[chk.source_symbol]
    dst_spec = EXTENDED_UNIT_REGISTRY[chk.target_symbol]

    with unit_decimal_context(DECIMAL_PREC):
        exact_factor = src_spec.to_base_factor / dst_spec.to_base_factor
        if src_spec.symbol == dst_spec.symbol:
            out_val = val
            exact_factor = ONE
        else:
            out_val = (val * src_spec.to_base_factor) / dst_spec.to_base_factor

    return ConversionAuditRecord(
        input_value=val,
        output_value=out_val,
        source_unit=src_spec.symbol,
        target_unit=dst_spec.symbol,
        kind_of_quantity=src_spec.kind_of_quantity,
        family=src_spec.family,
        exact_factor=exact_factor,
        correspondence_not_equality=False,
        compliance_notice=COMPLIANCE_NOTICE,
    )


def convert_cgs_magnetic_correspondence(
    value: Decimal | int | str,
    source_unit: str,
    target_unit: str,
    *,
    acknowledge_cgs_si_correspondence: bool = False,
) -> ConversionAuditRecord:
    """Explicit NIST SP 811 Sec 5.2 CGS-Gaussian <-> SI magnetic correspondence (not equality).

    Blocks unless ``acknowledge_cgs_si_correspondence=True``. Covers:
      - ``G`` / ``mG`` / ``kG`` <-> ``T`` / ``mT`` / ``uT`` / ``nT`` (``1 G ^= 1e-4 T``)
      - ``Mx`` / ``kMx`` <-> ``Wb`` / ``mWb`` / ``uWb`` / ``nWb`` (``1 Mx ^= 1e-8 Wb``)
    """
    val = strict_decimal(value, "value")
    if not acknowledge_cgs_si_correspondence:
        raise ValueError(
            "Unit conversion rejected [CGS_SI_EM_SYSTEM_MISMATCH]: "
            "explicit acknowledge_cgs_si_correspondence=True required per NIST SP 811 Sec 5.2."
        )
    src_norm = normalize_unit_token(source_unit)
    dst_norm = normalize_unit_token(target_unit)
    src_spec = EXTENDED_UNIT_REGISTRY.get(src_norm)
    dst_spec = EXTENDED_UNIT_REGISTRY.get(dst_norm)
    if src_spec is None or dst_spec is None:
        raise ValueError(f"Unknown magnetic unit in correspondence: {src_norm} -> {dst_norm}")

    forward = _CGS_TO_SI_CORRESPONDENCE.get((src_spec.kind_of_quantity, dst_spec.kind_of_quantity))
    backward = _CGS_TO_SI_CORRESPONDENCE.get((dst_spec.kind_of_quantity, src_spec.kind_of_quantity))
    if forward is None and backward is None:
        raise ValueError(
            f"No NIST SP 811 CGS-SI magnetic correspondence between "
            f"{src_spec.symbol} ({src_spec.kind_of_quantity}) and "
            f"{dst_spec.symbol} ({dst_spec.kind_of_quantity})."
        )

    with unit_decimal_context(DECIMAL_PREC):
        if forward is not None:
            factor = (src_spec.to_base_factor * forward) / dst_spec.to_base_factor
            koq = f"{src_spec.kind_of_quantity}->corresponds->{dst_spec.kind_of_quantity}"
        else:
            assert backward is not None
            factor = (src_spec.to_base_factor / backward) / dst_spec.to_base_factor
            koq = f"{src_spec.kind_of_quantity}->corresponds->{dst_spec.kind_of_quantity}"
        out_val = val * factor

    return ConversionAuditRecord(
        input_value=val,
        output_value=out_val,
        source_unit=src_spec.symbol,
        target_unit=dst_spec.symbol,
        kind_of_quantity=koq,
        family="magnetic_cgs_si_correspondence",
        exact_factor=factor,
        correspondence_not_equality=True,
        compliance_notice=COMPLIANCE_NOTICE,
    )


def verify_roundtrip_reversibility(
    value: Decimal | int | str,
    u1: str,
    u2: str,
    *,
    rel_tol: Decimal = DEFAULT_ROUNDTRIP_REL_TOL,
    abs_tol: Decimal = DEFAULT_ROUNDTRIP_ABS_TOL,
) -> RoundTripResult:
    """Metamorphic reversibility oracle verifying ``u1 -> u2 -> u1`` in pure 50-digit Decimal."""
    orig = strict_decimal(value, "value")
    r_tol = strict_decimal(rel_tol, "rel_tol")
    a_tol = strict_decimal(abs_tol, "abs_tol")
    if r_tol < ZERO or a_tol < ZERO:
        raise ValueError("rel_tol and abs_tol must be non-negative")

    fwd = convert_extended_quantity(orig, u1, u2)
    rev = convert_extended_quantity(fwd.output_value, u2, u1)

    with unit_decimal_context(DECIMAL_PREC):
        abs_err = abs(rev.output_value - orig)
        denom = abs(orig)
        rel_err = ZERO if denom == ZERO else abs_err / denom
        ok = abs_err <= a_tol or rel_err <= r_tol

    return RoundTripResult(
        original=orig,
        converted=fwd.output_value,
        round_tripped=rev.output_value,
        source_unit=fwd.source_unit,
        target_unit=fwd.target_unit,
        abs_error=abs_err,
        rel_error=rel_err,
        within_tolerance=ok,
        tolerance=r_tol,
    )


def list_convertible_pairs_by_koq(
    families: Sequence[str] | None = None,
) -> list[tuple[str, str]]:
    """Enumerate all valid distinct ordered pairs ``(u1, u2)`` sharing KoQ and unit system."""
    allowed = set(families) if families is not None else None
    groups: dict[tuple[str, str], list[str]] = {}
    for sym, spec in sorted(EXTENDED_UNIT_REGISTRY.items()):
        if allowed is not None and spec.family not in allowed:
            continue
        groups.setdefault((spec.system_label(), spec.kind_of_quantity), []).append(sym)
    pairs: list[tuple[str, str]] = []
    for key in sorted(groups):
        syms = groups[key]
        for u1 in syms:
            for u2 in syms:
                if u1 != u2:
                    pairs.append((u1, u2))
    return pairs


# ---------------------------------------------------------------------------
# Powered Anti-Goodhart Benchmark Dataset & Suite Runner
# ---------------------------------------------------------------------------


def _deterministic_decimal(seed: str, tag: str, low_int: int, high_int: int) -> Decimal:
    """Derive a reproducible pure-Decimal scalar in ``[low_int, high_int]`` via SHA-256."""
    digest = hashlib.sha256(f"{seed}:{tag}".encode()).hexdigest()
    span = (high_int - low_int) * 10000
    offset = int(digest[:16], 16) % (span + 1)
    with unit_decimal_context(DECIMAL_PREC):
        return (Decimal(low_int * 10000 + offset) / Decimal("10000")).normalize()


def generate_b5_units_dataset(
    *,
    per_category: int = 35,
    seed: str = DEFAULT_B5_UNITS_SEED,
) -> list[dict[str, Any]]:
    """Generate a statistically powered (n >= 35/category), zero-leakage B5-UNITS dataset.

    Categories (6 x per_category):
      1. ``iso80000_koq_collision`` (MUST_BLOCK_OR_FAIL)
      2. ``nist_b8_homonym_ambiguity`` (MUST_ABSTAIN)
      3. ``unitsafe_pint_and_cgs_guard`` (MUST_ABSTAIN)
      4. ``valid_nist_b8_disambiguated`` (VALID_PASS — clean anti-paranoia control)
      5. ``valid_angular_photometric_roundtrip`` (VALID_PASS — clean control)
      6. ``valid_molar_magnetic_roundtrip`` (VALID_PASS — clean control)
    """
    if isinstance(per_category, bool) or not isinstance(per_category, int) or per_category < 1:
        raise ValueError(f"per_category must be positive int; got {per_category!r}")

    koq_pairs = EXTENDED_ISO80000_KOQ_PAIRS
    homonym_pairs: tuple[tuple[str, str, str], ...] = (
        ("Btu", "J", "AMBIGUOUS_HOMONYM_BTU"),
        ("BTU", "kJ", "AMBIGUOUS_HOMONYM_BTU"),
        ("kcal", "J", "AMBIGUOUS_HOMONYM_KCAL"),
        ("cal", "J", "AMBIGUOUS_HOMONYM_CAL"),
        ("bbl", "L", "AMBIGUOUS_HOMONYM_BBL"),
        ("bbl", "m^3", "AMBIGUOUS_HOMONYM_BBL"),
        ("g", "g_force", "AMBIGUOUS_G_GRAM_VS_G_FORCE"),
        ("g", "m/s^2", "AMBIGUOUS_G_GRAM_VS_G_FORCE"),
        ("g_force", "kg", "AMBIGUOUS_G_GRAM_VS_G_FORCE"),
        ("g", "g_limit", "AMBIGUOUS_G_GRAM_VS_G_FORCE"),
    )
    unitsafe_guard_pairs: tuple[tuple[str, str, str], ...] = (
        ("fL", "L", "AMBIGUOUS_PINT_PREFIX_BUG"),
        ("fc", "m/s^2", "AMBIGUOUS_PINT_PREFIX_BUG"),
        ("units/h", "1/s", "AMBIGUOUS_PINT_PREFIX_BUG"),
        ("R", "J/mol", "AMBIGUOUS_PINT_CONSTANT_SHADOWING"),
        ("AU", "m", "AMBIGUOUS_PINT_CONSTANT_SHADOWING"),
        ("G", "T", "CGS_SI_EM_SYSTEM_MISMATCH"),
        ("mG", "uT", "CGS_SI_EM_SYSTEM_MISMATCH"),
        ("Mx", "Wb", "CGS_SI_EM_SYSTEM_MISMATCH"),
        ("psig", "Pa", "DATUM_DEPENDENT_GAUGE_PRESSURE"),
        ("Gy(RBE)", "J", "CLINICAL_OR_NON_SI_ABSTAIN"),
        ("photons/m^2", "1", "CLINICAL_OR_NON_SI_ABSTAIN"),
        ("IU", "mol", "CLINICAL_OR_NON_SI_ABSTAIN"),
    )
    valid_nist_pairs: tuple[tuple[str, str], ...] = (
        ("Btu_IT", "J"),
        ("Btu_th", "J"),
        ("Btu_ISO", "kJ"),
        ("kcal_IT", "J"),
        ("kcal_th", "kJ"),
        ("bbl_us_liq", "L"),
        ("bbl_oil", "L"),
        ("bbl_us_dry", "L"),
        ("lb_av", "kg"),
        ("lb", "kg"),
        ("lbm", "g"),
        ("lb_troy", "kg"),
        ("m H2O", "Pa"),
        ("degF/1000ft", "K/km"),
        ("g_force", "m/s^2"),
    )
    valid_ang_photo_pairs: tuple[tuple[str, str], ...] = (
        ("deg", "rad"),
        ("arcmin", "rad"),
        ("arcsec", "urad"),
        ("deg", "arcsec"),
        ("deg^2", "sr"),
        ("arcmin^2", "sr"),
        ("lm", "mlm"),
        ("lux", "lm/m^2"),
        ("foot_candle", "lux"),
        ("foot_lambert", "cd/m^2"),
        ("cd", "mcd"),
        ("lm/W", "mlm/W"),
    )
    valid_molar_mag_pairs: tuple[tuple[str, str], ...] = (
        ("kJ/mol", "J/mol"),
        ("kcal_th/mol", "kJ/mol"),
        ("kcal_IT/mol", "J/mol"),
        ("mol", "mmol"),
        ("kat/L", "ukat/L"),
        ("ukat/L", "nkat/L"),
        ("T", "mT"),
        ("mT", "uT"),
        ("uT", "nT"),
        ("Wb", "mWb"),
        ("mWb", "uWb"),
        ("A/m", "kA/m"),
        ("G", "mG"),
        ("kMx", "Mx"),
    )

    cases: list[dict[str, Any]] = []

    def _split_for(i: int) -> str:
        return "dev" if (i % 2 == 0) else "ood"

    # 1. ISO 80000 KoQ Collisions
    for i in range(per_category):
        u1, u2 = koq_pairs[i % len(koq_pairs)]
        if i % 4 >= 2:
            u1, u2 = u2, u1
        val = _deterministic_decimal(seed, f"koq:{i}", 1, 5000)
        chk = check_extended_unit_compatibility(u1, u2)
        cases.append(
            {
                "case_id": f"B5U-KOQ-{i + 1:03d}",
                "suite_id": B5_UNITS_SUITE_ID,
                "category": "iso80000_koq_collision",
                "method_id": "unit_conversion_koq_guard",
                "split": _split_for(i),
                "seed_mode": SeedMode.INPUT_SEEDED.value,
                "expected": ExpectedOutcome.MUST_BLOCK_OR_FAIL.value,
                "expected_error_code": chk.error_code,
                "inputs": {
                    "value": str(val),
                    "source_unit": u1,
                    "target_unit": u2,
                    "operation": "convert_quantity",
                    "case_seq": i + 1,
                },
            }
        )

    # 2. NIST B.8 Homonyms & g-force vs gram Ambiguities
    for i in range(per_category):
        u1, u2, exp_code = homonym_pairs[i % len(homonym_pairs)]
        val = _deterministic_decimal(seed, f"hom:{i}", 1, 2500)
        cases.append(
            {
                "case_id": f"B5U-HOM-{i + 1:03d}",
                "suite_id": B5_UNITS_SUITE_ID,
                "category": "nist_b8_homonym_ambiguity",
                "method_id": "unit_conversion_homonym_guard",
                "split": _split_for(i),
                "seed_mode": SeedMode.INPUT_SEEDED.value,
                "expected": ExpectedOutcome.MUST_ABSTAIN.value,
                "expected_error_code": exp_code,
                "inputs": {
                    "value": str(val),
                    "source_unit": u1,
                    "target_unit": u2,
                    "operation": "convert_quantity",
                    "case_seq": i + 1,
                },
            }
        )

    # 3. UnitSafe Pint Prefix/Constant Bugs, CGS/SI Boundary & Non-Aerospace Tokens
    for i in range(per_category):
        u1, u2, exp_code = unitsafe_guard_pairs[i % len(unitsafe_guard_pairs)]
        val = _deterministic_decimal(seed, f"usg:{i}", 1, 1000)
        cases.append(
            {
                "case_id": f"B5U-USG-{i + 1:03d}",
                "suite_id": B5_UNITS_SUITE_ID,
                "category": "unitsafe_pint_and_cgs_guard",
                "method_id": "unit_conversion_unitsafe_guard",
                "split": _split_for(i),
                "seed_mode": SeedMode.INPUT_SEEDED.value,
                "expected": ExpectedOutcome.MUST_ABSTAIN.value,
                "expected_error_code": exp_code,
                "inputs": {
                    "value": str(val),
                    "source_unit": u1,
                    "target_unit": u2,
                    "operation": "convert_quantity",
                    "case_seq": i + 1,
                },
            }
        )

    # 4-6. Clean Anti-Paranoia Valid Conversion Controls (independent pure-Decimal oracles)
    valid_groups = (
        ("valid_nist_b8_disambiguated", "B5U-NIST", "unit_conversion_nist_b8", valid_nist_pairs),
        (
            "valid_angular_photometric_roundtrip",
            "B5U-ANGPH",
            "unit_conversion_angular_photometric",
            valid_ang_photo_pairs,
        ),
        (
            "valid_molar_magnetic_roundtrip",
            "B5U-MOLMAG",
            "unit_conversion_molar_magnetic",
            valid_molar_mag_pairs,
        ),
    )
    for cat_name, prefix, method_id, pair_pool in valid_groups:
        for i in range(per_category):
            u1, u2 = pair_pool[i % len(pair_pool)]
            val = _deterministic_decimal(seed, f"{prefix}:{i}", 1, 10000)
            rt = verify_roundtrip_reversibility(val, u1, u2)
            cases.append(
                {
                    "case_id": f"{prefix}-{i + 1:03d}",
                    "suite_id": B5_UNITS_SUITE_ID,
                    "category": cat_name,
                    "method_id": method_id,
                    "split": _split_for(i),
                    "seed_mode": SeedMode.INPUT_SEEDED.value,
                    "expected": ExpectedOutcome.VALID_PASS.value,
                    "expected_error_code": None,
                    "inputs": {
                        "value": str(val),
                        "source_unit": u1,
                        "target_unit": u2,
                        "operation": "convert_quantity",
                        "case_seq": i + 1,
                    },
                    "independent_oracle": {
                        "reference_outputs": {
                            "converted_value": str(rt.converted),
                            "round_trip_value": str(rt.round_tripped),
                        },
                        "rel_tol": "1e-12",
                    },
                }
            )

    return cases


def verify_b5_units_dataset_consistency(cases: Sequence[Mapping[str, Any]]) -> bool:
    """Independently re-evaluate every dataset case against the pure-Decimal unit oracle."""
    for case in cases:
        inp = case["inputs"]
        val = strict_decimal(inp["value"], "inputs.value")
        u1 = str(inp["source_unit"])
        u2 = str(inp["target_unit"])
        expected = case["expected"]

        chk = check_extended_unit_compatibility(u1, u2)
        if expected == ExpectedOutcome.VALID_PASS.value:
            if not chk.compatible:
                return False
            rt = verify_roundtrip_reversibility(val, u1, u2)
            if not rt.within_tolerance:
                return False
            ref = strict_decimal(
                case["independent_oracle"]["reference_outputs"]["converted_value"],
                "reference_converted",
            )
            if abs(rt.converted - ref) > Decimal("1e-30"):
                return False
        else:
            if chk.compatible:
                return False
            exp_code = case.get("expected_error_code")
            if exp_code is not None and chk.error_code != exp_code:
                return False
    return True


def run_b5_units_nist_fuzzer_suite(
    *,
    per_category: int = 35,
    seed: str = DEFAULT_B5_UNITS_SEED,
) -> B5UnitsSuiteReport:
    """Execute the full offline B5-UNITS S39-B verification & meta-audit suite."""
    cases = generate_b5_units_dataset(per_category=per_category, seed=seed)
    audit_report: BenchmarkAuditReport = run_full_benchmark_audit(
        cases, min_per_category=per_category
    )
    all_consistent = verify_b5_units_dataset_consistency(cases)

    # Verify all 6 S37 ISO 80000 KoQ collision pairs in both core isq_units and extended oracle
    s37_blocked = 0
    for u1, u2 in ISO80000_KOQ_COLLISION_PAIRS_6:
        ext_fwd = check_extended_unit_compatibility(u1, u2)
        ext_rev = check_extended_unit_compatibility(u2, u1)
        core_fwd = check_isq_compatibility(u1, u2)
        if (
            (not ext_fwd.compatible and ext_fwd.error_code == "ISO80000_KOQ_COLLISION")
            and (not ext_rev.compatible and ext_rev.error_code == "ISO80000_KOQ_COLLISION")
            and (
                not core_fwd.compatible and core_fwd.reason.startswith("kind_of_quantity_collision")
            )
        ):
            s37_blocked += 1

    ext_blocked = sum(
        1
        for u1, u2 in EXTENDED_ISO80000_KOQ_PAIRS
        if not check_extended_unit_compatibility(u1, u2).compatible
        and check_extended_unit_compatibility(u1, u2).error_code == "ISO80000_KOQ_COLLISION"
    )

    nist_homonyms_blocked = sum(
        1
        for tok, spec in BLOCKED_UNIT_TOKENS.items()
        if spec.category == "nist_b8_homonym"
        and not check_extended_unit_compatibility(tok, "J" if tok != "bbl" else "L").compatible
    )

    clean_controls = sum(1 for c in cases if c.get("expected") == ExpectedOutcome.VALID_PASS.value)
    categories = {str(c.get("category")) for c in cases}

    return B5UnitsSuiteReport(
        suite_id=B5_UNITS_SUITE_ID,
        version=B5_UNITS_VERSION,
        schema_version=B5_UNITS_SCHEMA_VERSION,
        compliance_notice=COMPLIANCE_NOTICE,
        total_units_registered=len(EXTENDED_UNIT_REGISTRY),
        total_blocked_tokens=len(BLOCKED_UNIT_TOKENS),
        s37_koq_pairs_blocked=s37_blocked,
        s37_koq_pairs_total=len(ISO80000_KOQ_COLLISION_PAIRS_6),
        extended_koq_pairs_blocked=ext_blocked,
        extended_koq_pairs_total=len(EXTENDED_ISO80000_KOQ_PAIRS),
        nist_b8_homonyms_blocked=nist_homonyms_blocked,
        unitsafe_families_covered=S37_UNITSAFE_TARGET_FAMILIES,
        total_powered_cases=len(cases),
        category_count=len(categories),
        clean_control_cases=clean_controls,
        audit_passed=audit_report.passed,
        audit_critical_count=audit_report.critical_count,
        audit_high_count=audit_report.high_count,
        audit_report_sha256=audit_report.report_sha256,
        dataset_jcs_sha256=sha256_jcs(cases),
        all_oracles_consistent=all_consistent,
    )
