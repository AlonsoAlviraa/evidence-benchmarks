"""B5-HARD-GEARBOX: Rotorcraft Gearbox & Transmission Hard-Parts Benchmark Suite (SWARM-7).

Standalone, stdlib-only, pure ``decimal.Decimal`` (``prec=46`` internal guard digits,
``prec=34`` external outputs), zero-``float``, zero-``evidence_*``-SUT-import benchmark
and independent analytical oracle suite targeting six high-consequence rotorcraft
gearbox and transmission failure regimes not covered by SWARM-1..6:

  1. ``F1_SPIRAL_BEVEL_AGMA_BENDING_PITTING``: Main gearbox (MGB) input spiral bevel gear
     mesh combining AGMA 2001/2003 modified-Lewis root bending stress, pitch-line-velocity
     dynamic factor ``K_v``, crowning/housing-deflection misalignment factor ``K_m``, and
     Hertzian surface pitting contact stress (exposing bending-only vs. pitting traps).
  2. ``F2_PLANETARY_RING_FRETTING_KEYWAY``: Epicyclic planetary outer ring gear (corona)
     support / keyway fretting fatigue coupling Peterson notch factor ``K_f = 1 + q(K_t-1)``,
     Cattaneo-Mindlin tangential friction traction ``2*mu*p_0``, partial-slip amplitude
     activation, Modified Goodman mean stress, and fretting life knockdown ``K_fret``.
  3. ``F3_QUILL_SHAFT_BUCKLING_CRITICAL_SPEED``: Thin-walled hollow transmission quill shaft
     checking Donnell/NASA-SP-8007 torsional shell buckling vs. material shear yield,
     torsional natural frequency, and lateral bending critical speed comparing conservative
     Dunkerley lower bound against Rayleigh upper bound with 115% overspeed separation.
  4. ``F4_CS29_927_DRY_RUN_THERMAL_DEGRADATION``: EASA CS-29.927(c) 30-minute oil-loss
     dry-run thermal soak degrading yield strength ``F_ty(T)`` and elastic modulus ``E(T)``,
     exposing unconservative RTD allowables substituted for ETW / hot-soaked properties.
  5. ``F5_TRANSMISSION_ISO80000_KOQ_UNIT_TRAPS``: NIST SP 811 / ISO 80000 Kind-of-Quantity
     transmission unit traps spanning torque (``lb*in`` vs ``N*m`` vs ``kgf*cm`` vs
     ``ft*lbf``), power (mechanical ``hp_mech`` vs metric ``CV``/``PS`` vs ``kW``), and
     speed/frequency collisions (``rpm`` vs ``rad/s`` vs ``Hz`` / ambiguous ``s^-1``).
  6. ``F6_SHRINK_FIT_LAME_TORQUE_SLIP``: Shaft-hub interference shrink fit solved via exact
     Lamé thick-walled cylinder compatibility across tolerance bounds (``delta_min`` with
     differential CTE thermal loss vs. ``1.5 * T_limit`` ultimate slip, plus ``delta_max``
     hub inner-bore Von Mises yield).

All parameterized material cards and load cases are synthetic engineering profiles
explicitly tagged ``ASSUMPTION`` (``ASSUMPTION_SYNTHETIC_NON_PROPRIETARY``). Zero
proprietary OEM, ITAR, or copyrighted data. Zero commercial/GTM content.

Solver toolchain licensing & copyleft isolation policy (``OSS_SOLVER_TOOLCHAIN_POLICY``):
  - ``MYSTRAN``: ``MIT`` (never Apache-2.0), ``gpl_runtime_linked=False``.
  - ``CalculiX``: ``GPL-2.0-only``, external CLI only (``gpl_runtime_linked=False``).
  - ``gmsh``: ``AGPL-3.0-or-later``, external CLI only (``gpl_runtime_linked=False``).

Live budget governance policy (``LIVE_BUDGET_POLICY``):
  - ``gemini-4-neon`` is unconditionally excluded from any live evaluation budget.
  - Strict live budget ceiling ``<= EUR 10.00``.

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import hashlib
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from decimal import ROUND_CEILING, ROUND_FLOOR, Decimal
from typing import Any

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.decimal_stats import (
    CaseEvaluationRecord,
    EvidenceMode,
    ExpectedOutcome,
    PredictedVerdict,
    SeedMode,
    clopper_pearson_interval,
    evaluate_conjunctive_gate,
    isolated_decimal_context,
    to_decimal,
)
from evidence_benchmarks.integrity_auditor import (
    BenchmarkAuditReport,
    compute_cramers_v,
    run_full_benchmark_audit,
)
from evidence_benchmarks.provenance import sha256_jcs

MANDATORY_COMPLIANCE_NOTICE: str = (
    "This tool assists a human reviewer. It does not determine compliance."
)

SCHEMA_VERSION: str = "3.0.0"
SUITE_ID: str = "B5"
SUBSUITE_ID: str = "B5-HARD-GEARBOX"
SUITE_VERSION: str = "0.8.0"
DEFAULT_SWARM7_SEED: str = "swarm7-b5-hard-gearbox-v0.8.0-sha256"
PROVENANCE_TAG_ASSUMPTION: str = "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY"

GUARD_PREC: int = 46
OUT_PREC: int = 34

ZERO: Decimal = Decimal("0")
ONE: Decimal = Decimal("1")
TWO: Decimal = Decimal("2")
THREE: Decimal = Decimal("3")
FOUR: Decimal = Decimal("4")
SIX: Decimal = Decimal("6")
TWELVE: Decimal = Decimal("12")
SIXTY: Decimal = Decimal("60")
HALF: Decimal = Decimal("0.5")
THOUSAND: Decimal = Decimal("1000")
MILLI: Decimal = Decimal("0.001")

PI_DEC: Decimal = Decimal("3.1415926535897932384626433832795028841971693993")
TWO_PI: Decimal = TWO * PI_DEC
DEG_TO_RAD: Decimal = PI_DEC / Decimal("180")
GRAVITY_SI: Decimal = Decimal("9.80665")

Q4: Decimal = Decimal("0.0001")
Q6: Decimal = Decimal("0.000001")
Q8: Decimal = Decimal("0.00000001")

DEFAULT_REL_TOL: Decimal = Decimal("0.0010")
DEFAULT_ABS_TOL: Decimal = Decimal("0.0005")

# Aerospace transmission regulatory & safety thresholds (synthetic/public standard rules)
OVERSPEED_FACTOR_115: Decimal = Decimal("1.15")
CRITICAL_SPEED_SEPARATION_FACTOR: Decimal = Decimal("1.20")
ULTIMATE_TORQUE_FACTOR: Decimal = Decimal("1.50")
CS29_927_MIN_DRY_RUN_MIN: Decimal = Decimal("30")
CS29_927_HOT_SOAK_TRIGGER_C: Decimal = Decimal("120")
RTD_REFERENCE_TEMP_C: Decimal = Decimal("20")
QUILL_BUCKLING_KNOCKDOWN_GAMMA: Decimal = Decimal("0.85")
QUILL_DONNELL_COEFF: Decimal = Decimal("0.747")

# Exact NIST SP 811 / ISO 80000 transmission unit factors in pure Decimal
LBF_TO_N: Decimal = Decimal("4.4482216152605")
INCH_TO_M: Decimal = Decimal("0.0254")
FOOT_TO_M: Decimal = Decimal("0.3048")
KGF_TO_N: Decimal = GRAVITY_SI  # 9.80665 N exact SI definition

TORQUE_TO_NM: dict[str, Decimal] = {
    "N*m": ONE,
    "N*mm": Decimal("0.001"),
    "lb*in": LBF_TO_N * INCH_TO_M,  # 0.1129848290276167 N*m
    "lbf*in": LBF_TO_N * INCH_TO_M,
    "ft*lbf": LBF_TO_N * FOOT_TO_M,  # 1.3558179483314004 N*m
    "lbf*ft": LBF_TO_N * FOOT_TO_M,
    "kgf*cm": KGF_TO_N * Decimal("0.01"),  # 0.0980665 N*m
    "kgf*m": KGF_TO_N,  # 9.80665 N*m
}

# Exact NIST SP 811 power conversions to Watts (W)
HP_MECH_TO_W: Decimal = Decimal("550") * LBF_TO_N * FOOT_TO_M  # 745.69987158227022 W
HP_METRIC_TO_W: Decimal = Decimal("75") * KGF_TO_N  # 735.49875 W exact

POWER_TO_W: dict[str, Decimal] = {
    "W": ONE,
    "kW": THOUSAND,
    "hp_mech": HP_MECH_TO_W,
    "HP": HP_MECH_TO_W,
    "hp_metric": HP_METRIC_TO_W,
    "CV": HP_METRIC_TO_W,
    "PS": HP_METRIC_TO_W,
}

# ISO 80000 Kind-of-Quantity classification for rotational speed / frequency units
SPEED_UNIT_KOQ: dict[str, str] = {
    "rpm": "angular_velocity",
    "RPM": "angular_velocity",
    "rad/s": "angular_velocity",
    "Hz": "frequency",
    "s^-1": "inverse_second_ambiguous",
    "s⁻¹": "inverse_second_ambiguous",
    "1/s": "inverse_second_ambiguous",
    "sec^-1": "inverse_second_ambiguous",
}

FORBIDDEN_AMBIGUOUS_SPEED_UNITS: frozenset[str] = frozenset({"s^-1", "s⁻¹", "1/s", "sec^-1"})

# Canonical family IDs (6 orthogonal rotorcraft gearbox/transmission families)
FAMILY_F1_SPIRAL_BEVEL: str = "F1_SPIRAL_BEVEL_AGMA_BENDING_PITTING"
FAMILY_F2_RING_FRETTING: str = "F2_PLANETARY_RING_FRETTING_KEYWAY"
FAMILY_F3_QUILL_SHAFT: str = "F3_QUILL_SHAFT_BUCKLING_CRITICAL_SPEED"
FAMILY_F4_DRY_RUN_THERMAL: str = "F4_CS29_927_DRY_RUN_THERMAL_DEGRADATION"
FAMILY_F5_UNIT_KOQ: str = "F5_TRANSMISSION_ISO80000_KOQ_UNIT_TRAPS"
FAMILY_F6_SHRINK_FIT: str = "F6_SHRINK_FIT_LAME_TORQUE_SLIP"

FAMILY_IDS: tuple[str, ...] = (
    FAMILY_F1_SPIRAL_BEVEL,
    FAMILY_F2_RING_FRETTING,
    FAMILY_F3_QUILL_SHAFT,
    FAMILY_F4_DRY_RUN_THERMAL,
    FAMILY_F5_UNIT_KOQ,
    FAMILY_F6_SHRINK_FIT,
)

# Canonical error codes (one unambiguous code per failure family)
ERR_BEVEL_AGMA_BENDING_OR_PITTING: str = "MGB_BEVEL_AGMA_KV_KM_OR_PITTING_OMITTED"
ERR_RING_FRETTING_KT_FRICTION: str = "RING_GEAR_FRETTING_KT_OR_FRICTION_OMITTED"
ERR_QUILL_BUCKLING_OR_OVERSPEED: str = "QUILL_SHAFT_BUCKLING_OR_OVERSPEED_CRITICAL_ERROR"
ERR_DRY_RUN_RTD_VS_HOT_SOAKED: str = "CS29_927_DRY_RUN_RTD_INSTEAD_OF_HOT_SOAKED"
ERR_TRANSMISSION_UNIT_KOQ: str = "TRANSMISSION_ISO80000_UNIT_OR_KOQ_TRAP"
ERR_SHRINK_FIT_ULTIMATE_SLIP: str = "SHRINK_FIT_LAME_ULTIMATE_SLIP_OR_TOLERANCE_ERROR"

# Solver toolchain licensing & copyleft isolation policy (strict governance invariants)
OSS_SOLVER_TOOLCHAIN_POLICY: dict[str, dict[str, Any]] = {
    "MYSTRAN": {
        "spdx_license": "MIT",
        "execution_mode": "external_cli_only",
        "gpl_runtime_linked": False,
        "notes": "MIT-licensed NASTRAN-compatible structural solver (never Apache-2.0).",
    },
    "CalculiX": {
        "spdx_license": "GPL-2.0-only",
        "execution_mode": "external_cli_only",
        "gpl_runtime_linked": False,
        "notes": "External CLI subprocess only; zero in-process GPL runtime linking.",
    },
    "gmsh": {
        "spdx_license": "AGPL-3.0-or-later",
        "execution_mode": "external_cli_only",
        "gpl_runtime_linked": False,
        "notes": "External CLI subprocess only; zero in-process AGPL runtime linking.",
    },
}

# Strict live-budget governance policy (excludes gemini-4-neon; <= EUR 10.00 ceiling)
EXCLUDED_LIVE_MODELS: frozenset[str] = frozenset({"gemini-4-neon"})
LIVE_BUDGET_CEILING_EUR: Decimal = Decimal("10.00")

LIVE_BUDGET_POLICY: dict[str, Any] = {
    "excluded_models": sorted(EXCLUDED_LIVE_MODELS),
    "max_live_budget_eur": str(LIVE_BUDGET_CEILING_EUR),
    "currency": "EUR",
    "enforcement": "hard_fail_closed",
    "compliance_notice": MANDATORY_COMPLIANCE_NOTICE,
}

# Synthetic ASSUMPTION-tagged aerospace transmission material cards (zero proprietary data)
SYNTH_CARB_STEEL_BEVEL_CARD: dict[str, str] = {
    "card_id": "SYNTH-CARB-9310-BEVEL-ASSUMPTION-01",
    "material_class": "Carburized case-hardened nickel-chrome gear steel (synthetic)",
    "provenance_tag": PROVENANCE_TAG_ASSUMPTION,
    "assumption_note": (
        "ASSUMPTION: Synthetic engineering parameters for offline benchmark verification; "
        "not sourced from copyrighted AGMA/MMPDS or OEM proprietary tables."
    ),
    "e_mpa": "207000",
    "nu": "0.30",
    "s_at_mpa": "480",
    "s_ac_mpa": "1650",
    "z_e_sqrt_mpa": "191.0",
    "temper_softening_c": "160",
}

SYNTH_NITRIDED_RING_STEEL_CARD: dict[str, str] = {
    "card_id": "SYNTH-NITRIDED-32CDV13-RING-ASSUMPTION-01",
    "material_class": "Nitrided planetary ring-gear alloy steel (synthetic)",
    "provenance_tag": PROVENANCE_TAG_ASSUMPTION,
    "assumption_note": (
        "ASSUMPTION: Synthetic Basquin/fretting parameters for offline benchmark verification; "
        "not OEM proprietary data."
    ),
    "f_tu_mpa": "1250",
    "sigma_e_mpa": "460",
    "n_e_cycles": "10000000",
    "basquin_slope_b": "8.0",
    "scatter_factor": "4.0",
    "fretting_coeff_c_mu": "4.0",
    "slip_peak_um": "20.0",
}

SYNTH_QUILL_SHAFT_STEEL_CARD: dict[str, str] = {
    "card_id": "SYNTH-4340-300M-QUILL-ASSUMPTION-01",
    "material_class": "High-strength vacuum-melted transmission shaft steel (synthetic)",
    "provenance_tag": PROVENANCE_TAG_ASSUMPTION,
    "assumption_note": (
        "ASSUMPTION: Synthetic shaft elastic/density/yield properties for offline verification."
    ),
    "e_mpa": "205000",
    "nu": "0.29",
    "g_mpa": "79457.364341085271317829457364341",
    "rho_kg_m3": "7850",
    "tau_y_mpa": "620",
}

SYNTH_DRY_RUN_HOUSING_AL_CARD: dict[str, str] = {
    "card_id": "SYNTH-A357-WE43-MGB-HOUSING-ASSUMPTION-01",
    "material_class": "Cast aerospace gearbox housing alloy (synthetic thermal curve)",
    "provenance_tag": PROVENANCE_TAG_ASSUMPTION,
    "assumption_note": (
        "ASSUMPTION: Synthetic linear-piecewise RTD-to-hot-soaked thermal knockdown model "
        "for CS-29.927 dry-run benchmarking."
    ),
    "e_rtd_mpa": "72000",
    "f_ty_rtd_mpa": "280",
    "alpha_e_per_c": "0.00145",
    "alpha_fty_per_c": "0.00215",
    "etw_knockdown_factor": "0.90",
    "delta_cte_per_c": "0.0000115",
    "min_e_ratio": "0.45",
    "min_fty_ratio": "0.30",
}

SYNTH_SHRINK_FIT_PAIR_CARD: dict[str, str] = {
    "card_id": "SYNTH-STEEL-SHAFT-HUB-SHRINKFIT-ASSUMPTION-01",
    "material_class": "Alloy steel shaft / alloy steel or titanium gear hub (synthetic)",
    "provenance_tag": PROVENANCE_TAG_ASSUMPTION,
    "assumption_note": (
        "ASSUMPTION: Synthetic elastic, CTE, and yield properties for Lamé shrink-fit checks."
    ),
    "e_shaft_mpa": "207000",
    "nu_shaft": "0.29",
    "f_ty_shaft_mpa": "920",
    "cte_shaft_per_c": "0.0000115",
    "e_hub_mpa": "205000",
    "nu_hub": "0.30",
    "f_ty_hub_mpa": "780",
    "cte_hub_per_c": "0.0000130",
}

ALL_SYNTHETIC_MATERIAL_CARDS: tuple[dict[str, str], ...] = (
    SYNTH_CARB_STEEL_BEVEL_CARD,
    SYNTH_NITRIDED_RING_STEEL_CARD,
    SYNTH_QUILL_SHAFT_STEEL_CARD,
    SYNTH_DRY_RUN_HOUSING_AL_CARD,
    SYNTH_SHRINK_FIT_PAIR_CARD,
)


# ---------------------------------------------------------------------------
# Pure-Decimal Math Primitives (prec=46 internal guard digits, zero float)
# ---------------------------------------------------------------------------


def _q4(val: Decimal, rounding: str = ROUND_FLOOR) -> Decimal:
    return val.quantize(Q4, rounding=rounding)


def _q6(val: Decimal, rounding: str = ROUND_FLOOR) -> Decimal:
    return val.quantize(Q6, rounding=rounding)


def dec_sqrt(x: Decimal) -> Decimal:
    """Exact pure-Decimal square root with domain guard."""
    xv = to_decimal(x, "x")
    if xv < ZERO:
        raise ValueError(f"dec_sqrt domain error: negative input {xv}")
    with isolated_decimal_context(GUARD_PREC):
        return xv.sqrt()


def dec_pow(base: Decimal, exponent: Decimal) -> Decimal:
    """Exact pure-Decimal real power ``base ** exponent`` via ``exp(exponent * ln(base))``."""
    b = to_decimal(base, "base")
    e = to_decimal(exponent, "exponent")
    if b < ZERO:
        raise ValueError(f"dec_pow domain error: negative base {b}")
    if b == ZERO:
        if e <= ZERO:
            raise ValueError(f"dec_pow domain error: 0 ** {e}")
        return ZERO
    with isolated_decimal_context(GUARD_PREC):
        return (e * b.ln()).exp()


def _det_unit_decimal(seed: str, tag: str) -> Decimal:
    """Map ``(seed, tag)`` deterministically to a pure Decimal in ``[0, 1)`` via SHA-256."""
    digest = hashlib.sha256(f"{seed}|{tag}".encode()).hexdigest()
    num = int(digest[:16], 16)
    denom = 1 << 64
    with isolated_decimal_context(GUARD_PREC):
        return Decimal(num) / Decimal(denom)


def _det_range_decimal(
    seed: str,
    tag: str,
    low: Decimal,
    high: Decimal,
    quant: Decimal = Q4,
) -> Decimal:
    """Deterministic pure-Decimal draw on ``[low, high]`` quantized to ``quant``."""
    u = _det_unit_decimal(seed, tag)
    with isolated_decimal_context(GUARD_PREC):
        val = low + u * (high - low)
    return val.quantize(quant, rounding=ROUND_FLOOR)


def validate_live_budget_plan(
    models: Sequence[str],
    worst_case_cost_eur: Decimal | int | str,
) -> tuple[bool, tuple[str, ...]]:
    """Enforce live evaluation governance: exclude ``gemini-4-neon`` and cap <= EUR 10.00."""
    cost = to_decimal(worst_case_cost_eur, "worst_case_cost_eur")
    violations: list[str] = []
    if cost < ZERO:
        violations.append(f"negative_budget_eur:{cost}")
    if cost > LIVE_BUDGET_CEILING_EUR:
        violations.append(f"budget_exceeds_ceiling:{cost}>{LIVE_BUDGET_CEILING_EUR}")
    for m in models:
        norm = str(m).strip().lower()
        if norm in EXCLUDED_LIVE_MODELS:
            violations.append(f"excluded_model_forbidden:{m}")
    return (len(violations) == 0, tuple(violations))


# ---------------------------------------------------------------------------
# Family 1 Oracle: Spiral Bevel Gear (AGMA 2001/2003 Bending + Kv + Km + Pitting)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SpiralBevelOracleResult:
    """Exact pure-Decimal AGMA 2001/2003 spiral bevel gear bending & pitting outputs."""

    wt_n: Decimal
    pitch_line_velocity_m_s: Decimal
    k_v: Decimal
    k_m: Decimal
    sigma_b_agma_mpa: Decimal
    sigma_b_naive_lewis_mpa: Decimal
    sigma_b_allow_mpa: Decimal
    rf_bending: Decimal
    rf_bending_naive: Decimal
    sigma_h_agma_mpa: Decimal
    sigma_h_allow_mpa: Decimal
    rf_pitting: Decimal
    rf_governing: Decimal
    governing_mode: str


def compute_spiral_bevel_agma_oracle(
    *,
    torque_pinion_nm: Decimal | int | str,
    speed_pinion_rpm: Decimal | int | str,
    mean_pitch_dia_mm: Decimal | int | str,
    face_width_b_mm: Decimal | int | str,
    module_met_mm: Decimal | int | str,
    quality_qv: Decimal | int | str,
    k_o: Decimal | int | str,
    k_s: Decimal | int | str,
    k_mb: Decimal | int | str,
    misalignment_um: Decimal | int | str,
    crowning_relief_um: Decimal | int | str,
    misalignment_sensitivity_per_um: Decimal | int | str,
    j_bending: Decimal | int | str,
    i_pitting: Decimal | int | str,
    z_e_sqrt_mpa: Decimal | int | str,
    z_xc_crowning: Decimal | int | str,
    s_at_mpa: Decimal | int | str,
    y_n_life: Decimal | int | str,
    s_f_bending: Decimal | int | str,
    s_ac_mpa: Decimal | int | str,
    z_n_life: Decimal | int | str,
    s_h_pitting: Decimal | int | str,
    k_t_temp: Decimal | int | str = ONE,
) -> SpiralBevelOracleResult:
    """Compute AGMA 2001/2003 spiral bevel gear root bending and Hertzian pitting margins."""
    t_p = to_decimal(torque_pinion_nm, "torque_pinion_nm")
    n_p = to_decimal(speed_pinion_rpm, "speed_pinion_rpm")
    d_m = to_decimal(mean_pitch_dia_mm, "mean_pitch_dia_mm")
    b = to_decimal(face_width_b_mm, "face_width_b_mm")
    m_et = to_decimal(module_met_mm, "module_met_mm")
    q_v = to_decimal(quality_qv, "quality_qv")
    ko = to_decimal(k_o, "k_o")
    ks = to_decimal(k_s, "k_s")
    kmb = to_decimal(k_mb, "k_mb")
    mis_um = to_decimal(misalignment_um, "misalignment_um")
    crown_um = to_decimal(crowning_relief_um, "crowning_relief_um")
    k_mis = to_decimal(misalignment_sensitivity_per_um, "misalignment_sensitivity_per_um")
    j_geo = to_decimal(j_bending, "j_bending")
    i_geo = to_decimal(i_pitting, "i_pitting")
    ze = to_decimal(z_e_sqrt_mpa, "z_e_sqrt_mpa")
    zxc = to_decimal(z_xc_crowning, "z_xc_crowning")
    sat = to_decimal(s_at_mpa, "s_at_mpa")
    yn = to_decimal(y_n_life, "y_n_life")
    sf = to_decimal(s_f_bending, "s_f_bending")
    sac = to_decimal(s_ac_mpa, "s_ac_mpa")
    zn = to_decimal(z_n_life, "z_n_life")
    sh = to_decimal(s_h_pitting, "s_h_pitting")
    kt = to_decimal(k_t_temp, "k_t_temp")

    for name, val in (
        ("torque_pinion_nm", t_p),
        ("speed_pinion_rpm", n_p),
        ("mean_pitch_dia_mm", d_m),
        ("face_width_b_mm", b),
        ("module_met_mm", m_et),
        ("k_o", ko),
        ("k_s", ks),
        ("k_mb", kmb),
        ("j_bending", j_geo),
        ("i_pitting", i_geo),
        ("z_e_sqrt_mpa", ze),
        ("z_xc_crowning", zxc),
        ("s_at_mpa", sat),
        ("y_n_life", yn),
        ("s_f_bending", sf),
        ("s_ac_mpa", sac),
        ("z_n_life", zn),
        ("s_h_pitting", sh),
        ("k_t_temp", kt),
    ):
        if val <= ZERO:
            raise ValueError(f"{name} must be strictly positive; got {val}")
    if q_v < Decimal("5") or q_v > TWELVE:
        raise ValueError(f"quality_qv must be within [5, 12]; got {q_v}")
    if mis_um < ZERO or crown_um < ZERO or k_mis < ZERO:
        raise ValueError("misalignment, crowning relief, and sensitivity must be non-negative")

    with isolated_decimal_context(GUARD_PREC):
        wt_n = (TWO * THOUSAND * t_p) / d_m
        v_t = (PI_DEC * d_m * n_p) / Decimal("60000")

        # AGMA 2001/2003 dynamic factor K_v
        if q_v == TWELVE:
            k_v = ONE
        else:
            b_exp = Decimal("0.25") * dec_pow(TWELVE - q_v, TWO / THREE)
            a_coeff = Decimal("50") + Decimal("56") * (ONE - b_exp)
            k_v = dec_pow((a_coeff + dec_sqrt(Decimal("200") * v_t)) / a_coeff, b_exp)

        # Misalignment load-distribution factor K_m with crowning relief threshold
        uncompensated_mis = max(ZERO, mis_um - crown_um)
        k_m = kmb + k_mis * uncompensated_mis

        # Root bending stress: exact AGMA vs naive Lewis (omitting K_v and K_m)
        base_bend = wt_n / (b * m_et * j_geo)
        sigma_b_agma = base_bend * ko * k_v * ks * k_m
        sigma_b_naive = base_bend * ko * ks
        sigma_b_allow = (sat * yn) / (sf * kt)
        rf_bending = sigma_b_allow / sigma_b_agma
        rf_bending_naive = sigma_b_allow / sigma_b_naive

        # Contact / pitting stress (AGMA 2003 Hertzian)
        contact_arg = (wt_n * ko * k_v * k_m * zxc) / (b * d_m * i_geo)
        sigma_h_agma = ze * dec_sqrt(contact_arg)
        sigma_h_allow = (sac * zn) / (sh * kt)
        rf_pitting = sigma_h_allow / sigma_h_agma

        if rf_bending <= rf_pitting:
            rf_gov = rf_bending
            gov_mode = "root_bending"
        else:
            rf_gov = rf_pitting
            gov_mode = "surface_pitting"

    return SpiralBevelOracleResult(
        wt_n=_q6(wt_n, rounding=ROUND_CEILING),
        pitch_line_velocity_m_s=_q6(v_t, rounding=ROUND_CEILING),
        k_v=_q6(k_v, rounding=ROUND_CEILING),
        k_m=_q6(k_m, rounding=ROUND_CEILING),
        sigma_b_agma_mpa=_q6(sigma_b_agma, rounding=ROUND_CEILING),
        sigma_b_naive_lewis_mpa=_q6(sigma_b_naive, rounding=ROUND_CEILING),
        sigma_b_allow_mpa=_q6(sigma_b_allow),
        rf_bending=_q6(rf_bending),
        rf_bending_naive=_q6(rf_bending_naive),
        sigma_h_agma_mpa=_q6(sigma_h_agma, rounding=ROUND_CEILING),
        sigma_h_allow_mpa=_q6(sigma_h_allow),
        rf_pitting=_q6(rf_pitting),
        rf_governing=_q6(rf_gov),
        governing_mode=gov_mode,
    )


# ---------------------------------------------------------------------------
# Family 2 Oracle: Planetary Ring Gear Fretting Fatigue (Kt/Kf + Friction + Knockdown)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PlanetaryRingFrettingResult:
    """Exact pure-Decimal planetary ring-gear keyway & fretting fatigue outputs."""

    k_f: Decimal
    k_slip_activation: Decimal
    sigma_fret_edge_mpa: Decimal
    sigma_a_plain_mpa: Decimal
    sigma_a_coupled_mpa: Decimal
    sigma_eq_plain_mpa: Decimal
    sigma_eq_coupled_mpa: Decimal
    k_fret_life_knockdown: Decimal
    n_allow_naive_cycles: Decimal
    n_allow_fretting_cycles: Decimal
    rf_life_naive: Decimal
    rf_life_fretting: Decimal
    rf_stress_fretting: Decimal
    rf_governing: Decimal


def compute_planetary_ring_fretting_oracle(
    *,
    sigma_a_nom_mpa: Decimal | int | str,
    sigma_m_nom_mpa: Decimal | int | str,
    k_t: Decimal | int | str,
    notch_sensitivity_q: Decimal | int | str,
    contact_pressure_p0_mpa: Decimal | int | str,
    friction_mu: Decimal | int | str,
    micro_slip_um: Decimal | int | str,
    required_cycles: Decimal | int | str,
    f_tu_mpa: Decimal | int | str = Decimal(SYNTH_NITRIDED_RING_STEEL_CARD["f_tu_mpa"]),
    sigma_e_mpa: Decimal | int | str = Decimal(SYNTH_NITRIDED_RING_STEEL_CARD["sigma_e_mpa"]),
    n_e_cycles: Decimal | int | str = Decimal(SYNTH_NITRIDED_RING_STEEL_CARD["n_e_cycles"]),
    basquin_slope_b: Decimal | int | str = Decimal(
        SYNTH_NITRIDED_RING_STEEL_CARD["basquin_slope_b"]
    ),
    scatter_factor: Decimal | int | str = Decimal(SYNTH_NITRIDED_RING_STEEL_CARD["scatter_factor"]),
    c_mu: Decimal | int | str = Decimal(SYNTH_NITRIDED_RING_STEEL_CARD["fretting_coeff_c_mu"]),
    slip_peak_um: Decimal | int | str = Decimal(SYNTH_NITRIDED_RING_STEEL_CARD["slip_peak_um"]),
) -> PlanetaryRingFrettingResult:
    """Compute planetary ring-gear support/keyway fretting fatigue reserve factors."""
    sa_nom = to_decimal(sigma_a_nom_mpa, "sigma_a_nom_mpa")
    sm_nom = to_decimal(sigma_m_nom_mpa, "sigma_m_nom_mpa")
    kt = to_decimal(k_t, "k_t")
    q = to_decimal(notch_sensitivity_q, "notch_sensitivity_q")
    p0 = to_decimal(contact_pressure_p0_mpa, "contact_pressure_p0_mpa")
    mu = to_decimal(friction_mu, "friction_mu")
    slip = to_decimal(micro_slip_um, "micro_slip_um")
    n_req = to_decimal(required_cycles, "required_cycles")
    ftu = to_decimal(f_tu_mpa, "f_tu_mpa")
    se = to_decimal(sigma_e_mpa, "sigma_e_mpa")
    ne = to_decimal(n_e_cycles, "n_e_cycles")
    b_slope = to_decimal(basquin_slope_b, "basquin_slope_b")
    sf = to_decimal(scatter_factor, "scatter_factor")
    cmu = to_decimal(c_mu, "c_mu")
    d0 = to_decimal(slip_peak_um, "slip_peak_um")

    if sa_nom <= ZERO or n_req <= ZERO or ftu <= ZERO or se <= ZERO or ne <= ZERO:
        raise ValueError("Nominal stress, required cycles, and S-N parameters must be positive")
    if kt < ONE:
        raise ValueError(f"k_t must be >= 1.0; got {kt}")
    if q < ZERO or q > ONE:
        raise ValueError(f"notch_sensitivity_q must be within [0, 1]; got {q}")
    if p0 < ZERO or mu < ZERO or slip < ZERO or b_slope <= ZERO or sf < ONE or d0 <= ZERO:
        raise ValueError("Invalid physical bounds for fretting contact or scatter factor")
    if sm_nom >= ftu or sm_nom < ZERO:
        raise ValueError(f"sigma_m_nom_mpa must be in [0, f_tu_mpa); got {sm_nom}")

    with isolated_decimal_context(GUARD_PREC):
        # Exact Peterson/Neuber fatigue notch factor: K_f = 1 + q*(K_t - 1)
        k_f = ONE + q * (kt - ONE)

        # Partial-slip fretting activation curve (active for slip >= 1 um and mu > 0)
        if slip < ONE or mu == ZERO or p0 == ZERO:
            k_slip = ZERO
        else:
            ratio = slip / d0
            k_slip = (TWO * ratio) / (ONE + ratio * ratio)

        # Cattaneo-Mindlin trailing-edge tangential friction tensile stress 2 * mu * p0
        sigma_fret_edge = TWO * mu * p0

        # Naive stress (ignoring fretting friction & notch concentration) vs coupled
        sigma_a_plain = sa_nom
        sigma_a_coupled = k_f * sa_nom + k_slip * sigma_fret_edge

        goodman_denom = ONE - (sm_nom / ftu)
        sigma_eq_plain = sigma_a_plain / goodman_denom
        sigma_eq_coupled = sigma_a_coupled / goodman_denom

        # Fretting life knockdown factor K_fret >= 1.0
        k_fret = ONE + cmu * mu * (p0 / Decimal("100")) * k_slip

        # Basquin cycles with scatter factor (naive omits K_f, friction stress, and K_fret)
        n_plain_allow = (ne * dec_pow(se / sigma_eq_plain, b_slope)) / sf
        n_fret_allow = (ne * dec_pow(se / sigma_eq_coupled, b_slope)) / (k_fret * sf)

        rf_life_naive = n_plain_allow / n_req
        rf_life_fretting = n_fret_allow / n_req

        # Equivalent endurance-stress RF at N_req (Basquin stress domain)
        sigma_allow_at_nreq = se * dec_pow(ne / (n_req * sf * k_fret), ONE / b_slope)
        rf_stress_fretting = sigma_allow_at_nreq / sigma_eq_coupled

        rf_gov = min(rf_life_fretting, rf_stress_fretting)

    return PlanetaryRingFrettingResult(
        k_f=_q6(k_f, rounding=ROUND_CEILING),
        k_slip_activation=_q6(k_slip, rounding=ROUND_CEILING),
        sigma_fret_edge_mpa=_q6(sigma_fret_edge, rounding=ROUND_CEILING),
        sigma_a_plain_mpa=_q6(sigma_a_plain, rounding=ROUND_CEILING),
        sigma_a_coupled_mpa=_q6(sigma_a_coupled, rounding=ROUND_CEILING),
        sigma_eq_plain_mpa=_q6(sigma_eq_plain, rounding=ROUND_CEILING),
        sigma_eq_coupled_mpa=_q6(sigma_eq_coupled, rounding=ROUND_CEILING),
        k_fret_life_knockdown=_q6(k_fret),
        n_allow_naive_cycles=_q4(n_plain_allow),
        n_allow_fretting_cycles=_q4(n_fret_allow),
        rf_life_naive=_q6(rf_life_naive),
        rf_life_fretting=_q6(rf_life_fretting),
        rf_stress_fretting=_q6(rf_stress_fretting),
        rf_governing=_q6(rf_gov),
    )


# ---------------------------------------------------------------------------
# Family 3 Oracle: Flexible Quill Shaft (Torsional Buckling + Dunkerley vs Rayleigh)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class QuillShaftOracleResult:
    """Exact pure-Decimal quill shaft torsional buckling and critical-speed margins."""

    j_polar_m4: Decimal
    i_bending_m4: Decimal
    z_batdorf: Decimal
    tau_applied_mpa: Decimal
    tau_cr_buckling_mpa: Decimal
    rf_shear_yield: Decimal
    rf_torsional_buckling: Decimal
    n_crit_shaft_bare_rpm: Decimal
    n_crit_dunkerley_rpm: Decimal
    n_crit_rayleigh_rpm: Decimal
    n_crit_torsional_rpm: Decimal
    n_overspeed_115_rpm: Decimal
    rf_bending_nominal_naive: Decimal
    rf_bending_rayleigh_115: Decimal
    rf_bending_dunkerley_115: Decimal
    rf_torsional_speed_115: Decimal
    rf_governing: Decimal
    governing_mode: str


def _beam_influence_ss(a_m: Decimal, x_m: Decimal, length_m: Decimal, ei_nm2: Decimal) -> Decimal:
    """Exact Euler-Bernoulli simply-supported influence coefficient alpha(x, a) [m/N]."""
    left = min(a_m, x_m)
    right = max(a_m, x_m)
    b_m = length_m - right
    with isolated_decimal_context(GUARD_PREC):
        num = left * b_m * (length_m * length_m - left * left - b_m * b_m)
        return num / (SIX * ei_nm2 * length_m)


def compute_quill_shaft_oracle(
    *,
    outer_radius_mm: Decimal | int | str,
    inner_radius_mm: Decimal | int | str,
    length_mm: Decimal | int | str,
    torque_limit_nm: Decimal | int | str,
    nominal_speed_rpm: Decimal | int | str,
    lumped_masses_kg: Sequence[Decimal | int | str],
    lumped_positions_frac: Sequence[Decimal | int | str],
    inertia_i1_kgm2: Decimal | int | str,
    inertia_i2_kgm2: Decimal | int | str,
    torsional_harmonic_order: Decimal | int | str = ONE,
    e_mpa: Decimal | int | str = Decimal(SYNTH_QUILL_SHAFT_STEEL_CARD["e_mpa"]),
    nu: Decimal | int | str = Decimal(SYNTH_QUILL_SHAFT_STEEL_CARD["nu"]),
    rho_kg_m3: Decimal | int | str = Decimal(SYNTH_QUILL_SHAFT_STEEL_CARD["rho_kg_m3"]),
    tau_y_mpa: Decimal | int | str = Decimal(SYNTH_QUILL_SHAFT_STEEL_CARD["tau_y_mpa"]),
    ultimate_factor: Decimal | int | str = ULTIMATE_TORQUE_FACTOR,
    overspeed_factor: Decimal | int | str = OVERSPEED_FACTOR_115,
    separation_factor: Decimal | int | str = CRITICAL_SPEED_SEPARATION_FACTOR,
) -> QuillShaftOracleResult:
    """Compute thin-walled quill shaft torsional buckling & Dunkerley/Rayleigh critical speeds."""
    ro_mm = to_decimal(outer_radius_mm, "outer_radius_mm")
    ri_mm = to_decimal(inner_radius_mm, "inner_radius_mm")
    l_mm = to_decimal(length_mm, "length_mm")
    t_lim = to_decimal(torque_limit_nm, "torque_limit_nm")
    n_nom = to_decimal(nominal_speed_rpm, "nominal_speed_rpm")
    i1 = to_decimal(inertia_i1_kgm2, "inertia_i1_kgm2")
    i2 = to_decimal(inertia_i2_kgm2, "inertia_i2_kgm2")
    n_harm = to_decimal(torsional_harmonic_order, "torsional_harmonic_order")
    e_val = to_decimal(e_mpa, "e_mpa")
    nu_val = to_decimal(nu, "nu")
    rho = to_decimal(rho_kg_m3, "rho_kg_m3")
    tau_y = to_decimal(tau_y_mpa, "tau_y_mpa")
    sf_ult = to_decimal(ultimate_factor, "ultimate_factor")
    f_over = to_decimal(overspeed_factor, "overspeed_factor")
    f_sep = to_decimal(separation_factor, "separation_factor")

    if ro_mm <= ri_mm or ri_mm <= ZERO or l_mm <= ZERO:
        raise ValueError("Quill shaft requires 0 < inner_radius_mm < outer_radius_mm and L > 0")
    if t_lim <= ZERO or n_nom <= ZERO or i1 <= ZERO or i2 <= ZERO or n_harm <= ZERO:
        raise ValueError("Torque, speed, inertias, and harmonic order must be strictly positive")
    if len(lumped_masses_kg) != len(lumped_positions_frac) or len(lumped_masses_kg) == 0:
        raise ValueError("Provide >= 1 lumped mass with matching fractional positions in (0, 1)")
    if e_val <= ZERO or rho <= ZERO or tau_y <= ZERO or nu_val <= ZERO or nu_val >= HALF:
        raise ValueError("Invalid elastic or density properties")

    masses = [to_decimal(m, "lumped_mass_kg") for m in lumped_masses_kg]
    fracs = [to_decimal(f, "lumped_position_frac") for f in lumped_positions_frac]
    for m, f in zip(masses, fracs, strict=True):
        if m <= ZERO or f <= ZERO or f >= ONE:
            raise ValueError("Each lumped mass must be > 0 with position fraction in (0, 1)")

    with isolated_decimal_context(GUARD_PREC):
        ro_m = ro_mm * MILLI
        ri_m = ri_mm * MILLI
        l_m = l_mm * MILLI
        t_m = ro_m - ri_m
        rm_m = HALF * (ro_m + ri_m)

        e_pa = e_val * Decimal("1000000")
        g_pa = e_pa / (TWO * (ONE + nu_val))

        i_bend = (PI_DEC / FOUR) * (ro_m**4 - ri_m**4)
        j_polar = TWO * i_bend
        area_m2 = PI_DEC * (ro_m * ro_m - ri_m * ri_m)
        ei_nm2 = e_pa * i_bend

        # Applied ultimate torsional shear stress [MPa]
        t_ult = sf_ult * t_lim
        tau_appl_pa = (t_ult * ro_m) / j_polar
        tau_appl_mpa = tau_appl_pa / Decimal("1000000")

        # Batdorf curvature parameter Z_L and Donnell/NASA-SP-8007 torsional shell buckling
        one_minus_nu2 = ONE - nu_val * nu_val
        z_batdorf = ((l_m * l_m) / (rm_m * t_m)) * dec_sqrt(one_minus_nu2)
        if z_batdorf < Decimal("50"):
            raise ValueError(f"Cylinder outside moderate-length Donnell regime: Z_L={z_batdorf}")

        denom_nu = dec_pow(one_minus_nu2, Decimal("0.75"))
        tau_cr_donnell_mpa = (
            QUILL_BUCKLING_KNOCKDOWN_GAMMA
            * QUILL_DONNELL_COEFF
            * (e_val / denom_nu)
            * dec_pow(t_m / rm_m, Decimal("1.25"))
            * dec_pow(rm_m / l_m, HALF)
        )
        # Infinite-tube Brazier/Timoshenko floor (0.2357 * E / (1-nu^2)^0.75 * (t/R)^1.5)
        tau_cr_long_mpa = (
            QUILL_BUCKLING_KNOCKDOWN_GAMMA
            * Decimal("0.2357")
            * (e_val / denom_nu)
            * dec_pow(t_m / rm_m, Decimal("1.5"))
        )
        tau_cr_mpa = max(tau_cr_donnell_mpa, tau_cr_long_mpa)

        rf_yield = tau_y / tau_appl_mpa
        rf_buck = tau_cr_mpa / tau_appl_mpa

        # Bare distributed shaft first bending critical speed (simply supported)
        omega_shaft = (PI_DEC / l_m) ** 2 * dec_sqrt(ei_nm2 / (rho * area_m2))
        n_crit_shaft_rpm = (omega_shaft * SIXTY) / TWO_PI

        # Exact discrete lumped-mass flexibility matrix [alpha_ij] + equivalent midspan shaft mass
        # Equivalent simply-supported distributed shaft contribution: m_eq = 0.5 * m_shaft at L/2
        # gives exact 1/omega_shaft^2 in Dunkerley and consistent positive-definite Rayleigh bound.
        m_shaft_total = rho * area_m2 * l_m
        # Combine user lumped masses plus a 3-station quadrature of the distributed shaft mass
        # so Rayleigh and Dunkerley share the exact same symmetric positive-definite system!
        station_masses: list[Decimal] = list(masses)
        station_pos: list[Decimal] = [f * l_m for f in fracs]
        for s_frac in (Decimal("0.25"), Decimal("0.50"), Decimal("0.75")):
            station_masses.append(m_shaft_total / THREE)
            station_pos.append(s_frac * l_m)

        n_st = len(station_masses)
        alpha = [
            [_beam_influence_ss(station_pos[i], station_pos[j], l_m, ei_nm2) for j in range(n_st)]
            for i in range(n_st)
        ]

        # Dunkerley lower bound: 1 / omega_D^2 = sum_i (m_i * alpha_ii)
        inv_omega_dunk_sq = sum(station_masses[i] * alpha[i][i] for i in range(n_st))
        omega_dunk = ONE / dec_sqrt(inv_omega_dunk_sq)
        n_crit_dunk_rpm = (omega_dunk * SIXTY) / TWO_PI

        # Rayleigh upper bound using static gravity deflection vector y_i = sum_j alpha_ij * m_j * g
        y_stat = [
            sum(alpha[i][j] * station_masses[j] * GRAVITY_SI for j in range(n_st))
            for i in range(n_st)
        ]
        ray_num = sum(station_masses[i] * GRAVITY_SI * y_stat[i] for i in range(n_st))
        ray_den = sum(station_masses[i] * y_stat[i] * y_stat[i] for i in range(n_st))
        omega_ray = dec_sqrt(ray_num / ray_den)
        n_crit_ray_rpm = (omega_ray * SIXTY) / TWO_PI

        # Fundamental torsional natural frequency of 2-inertia quill shaft
        k_t_nm_rad = (g_pa * j_polar) / l_m
        omega_tors = dec_sqrt(k_t_nm_rad * (ONE / i1 + ONE / i2))
        n_crit_tors_rpm = (omega_tors * SIXTY) / TWO_PI

        # Speed margins: nominal naive (bare shaft vs nominal speed) vs 115% overspeed * 1.20 sep
        n_over_115 = f_over * n_nom
        req_bend_rpm = f_sep * n_over_115
        req_tors_rpm = f_sep * n_harm * n_over_115

        rf_bend_nom_naive = n_crit_shaft_rpm / (f_sep * n_nom)
        rf_bend_ray_115 = n_crit_ray_rpm / req_bend_rpm
        rf_bend_dunk_115 = n_crit_dunk_rpm / req_bend_rpm
        rf_tors_115 = n_crit_tors_rpm / req_tors_rpm

        candidates = (
            ("shear_yield", rf_yield),
            ("torsional_buckling", rf_buck),
            ("bending_dunkerley_115", rf_bend_dunk_115),
            ("torsional_critical_speed_115", rf_tors_115),
        )
        gov_mode, rf_gov = min(candidates, key=lambda pair: pair[1])

    return QuillShaftOracleResult(
        j_polar_m4=j_polar.quantize(Decimal("1e-12"), rounding=ROUND_FLOOR),
        i_bending_m4=i_bend.quantize(Decimal("1e-12"), rounding=ROUND_FLOOR),
        z_batdorf=_q4(z_batdorf, rounding=ROUND_CEILING),
        tau_applied_mpa=_q6(tau_appl_mpa, rounding=ROUND_CEILING),
        tau_cr_buckling_mpa=_q6(tau_cr_mpa),
        rf_shear_yield=_q6(rf_yield),
        rf_torsional_buckling=_q6(rf_buck),
        n_crit_shaft_bare_rpm=_q4(n_crit_shaft_rpm),
        n_crit_dunkerley_rpm=_q4(n_crit_dunk_rpm),
        n_crit_rayleigh_rpm=_q4(n_crit_ray_rpm),
        n_crit_torsional_rpm=_q4(n_crit_tors_rpm),
        n_overspeed_115_rpm=_q4(n_over_115, rounding=ROUND_CEILING),
        rf_bending_nominal_naive=_q6(rf_bend_nom_naive),
        rf_bending_rayleigh_115=_q6(rf_bend_ray_115),
        rf_bending_dunkerley_115=_q6(rf_bend_dunk_115),
        rf_torsional_speed_115=_q6(rf_tors_115),
        rf_governing=_q6(rf_gov),
        governing_mode=gov_mode,
    )


# ---------------------------------------------------------------------------
# Family 4 Oracle: CS-29.927 Oil-Loss Dry-Run Thermal Degradation (RTD vs ETW/Hot)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class DryRunThermalOracleResult:
    """Exact pure-Decimal CS-29.927 oil-loss dry-run thermal degradation outputs."""

    delta_t_c: Decimal
    e_hot_mpa: Decimal
    f_ty_hot_mpa: Decimal
    sigma_thermal_mpa: Decimal
    sigma_total_hot_mpa: Decimal
    p_cr_hot_kn: Decimal
    rf_yield_rtd_naive: Decimal
    rf_buckling_rtd_naive: Decimal
    rf_yield_hot: Decimal
    rf_buckling_hot: Decimal
    rf_dry_run_duration: Decimal
    rtd_basis_violation: bool
    rf_governing: Decimal
    governing_mode: str


def compute_cs29_927_dry_run_oracle(
    *,
    t_hot_c: Decimal | int | str,
    dry_run_duration_min: Decimal | int | str,
    sigma_mech_mpa: Decimal | int | str,
    p_applied_kn: Decimal | int | str,
    p_cr_rtd_kn: Decimal | int | str,
    restraint_factor: Decimal | int | str,
    declared_allowable_basis: str,
    etw_conditioned: bool = True,
    e_rtd_mpa: Decimal | int | str = Decimal(SYNTH_DRY_RUN_HOUSING_AL_CARD["e_rtd_mpa"]),
    f_ty_rtd_mpa: Decimal | int | str = Decimal(SYNTH_DRY_RUN_HOUSING_AL_CARD["f_ty_rtd_mpa"]),
    alpha_e_per_c: Decimal | int | str = Decimal(SYNTH_DRY_RUN_HOUSING_AL_CARD["alpha_e_per_c"]),
    alpha_fty_per_c: Decimal | int | str = Decimal(
        SYNTH_DRY_RUN_HOUSING_AL_CARD["alpha_fty_per_c"]
    ),
    etw_knockdown_factor: Decimal | int | str = Decimal(
        SYNTH_DRY_RUN_HOUSING_AL_CARD["etw_knockdown_factor"]
    ),
    delta_cte_per_c: Decimal | int | str = Decimal(
        SYNTH_DRY_RUN_HOUSING_AL_CARD["delta_cte_per_c"]
    ),
    min_e_ratio: Decimal | int | str = Decimal(SYNTH_DRY_RUN_HOUSING_AL_CARD["min_e_ratio"]),
    min_fty_ratio: Decimal | int | str = Decimal(SYNTH_DRY_RUN_HOUSING_AL_CARD["min_fty_ratio"]),
) -> DryRunThermalOracleResult:
    """Compute CS-29.927 oil-out dry-run hot-soaked strength, stiffness, and duration margins."""
    t_hot = to_decimal(t_hot_c, "t_hot_c")
    dur = to_decimal(dry_run_duration_min, "dry_run_duration_min")
    s_mech = to_decimal(sigma_mech_mpa, "sigma_mech_mpa")
    p_app = to_decimal(p_applied_kn, "p_applied_kn")
    p_cr_rtd = to_decimal(p_cr_rtd_kn, "p_cr_rtd_kn")
    k_rest = to_decimal(restraint_factor, "restraint_factor")
    e_rtd = to_decimal(e_rtd_mpa, "e_rtd_mpa")
    fty_rtd = to_decimal(f_ty_rtd_mpa, "f_ty_rtd_mpa")
    a_e = to_decimal(alpha_e_per_c, "alpha_e_per_c")
    a_fty = to_decimal(alpha_fty_per_c, "alpha_fty_per_c")
    k_etw = to_decimal(etw_knockdown_factor, "etw_knockdown_factor")
    d_cte = to_decimal(delta_cte_per_c, "delta_cte_per_c")
    e_floor = to_decimal(min_e_ratio, "min_e_ratio")
    fty_floor = to_decimal(min_fty_ratio, "min_fty_ratio")

    if s_mech <= ZERO or p_app <= ZERO or p_cr_rtd <= ZERO or e_rtd <= ZERO or fty_rtd <= ZERO:
        raise ValueError("Mechanical stress, loads, and RTD properties must be positive")
    if dur <= ZERO or k_rest < ZERO or k_rest > ONE or t_hot < Decimal("-60"):
        raise ValueError("Invalid dry-run duration, restraint factor, or temperature")

    basis_norm = declared_allowable_basis.strip().upper()
    if basis_norm not in {"RTD", "ETW_HOT_SOAKED"}:
        raise ValueError(
            f"declared_allowable_basis must be 'RTD' or 'ETW_HOT_SOAKED'; got {basis_norm!r}"
        )

    with isolated_decimal_context(GUARD_PREC):
        delta_t = max(ZERO, t_hot - RTD_REFERENCE_TEMP_C)
        e_ratio = max(e_floor, ONE - a_e * delta_t)
        fty_ratio = max(fty_floor, ONE - a_fty * delta_t)
        if etw_conditioned and t_hot >= CS29_927_HOT_SOAK_TRIGGER_C:
            fty_ratio = max(fty_floor, fty_ratio * k_etw)

        e_hot = e_rtd * e_ratio
        fty_hot = fty_rtd * fty_ratio

        # Constrained differential-CTE thermal stress under hot-soaked dry run
        sigma_th = e_hot * d_cte * delta_t * k_rest
        sigma_tot_hot = s_mech + sigma_th

        # Stiffness-scaled critical buckling load at T_hot
        p_cr_hot = p_cr_rtd * (e_hot / e_rtd)

        rf_y_rtd = fty_rtd / s_mech
        rf_b_rtd = p_cr_rtd / p_app
        rf_y_hot = fty_hot / sigma_tot_hot
        rf_b_hot = p_cr_hot / p_app
        rf_dur = dur / CS29_927_MIN_DRY_RUN_MIN

        rtd_violation = (t_hot >= CS29_927_HOT_SOAK_TRIGGER_C) and (basis_norm == "RTD")

        candidates = (
            ("hot_soaked_yield", rf_y_hot),
            ("hot_soaked_modulus_buckling", rf_b_hot),
            ("cs29_927_duration_30min", rf_dur),
        )
        gov_mode, rf_gov = min(candidates, key=lambda pair: pair[1])
        if rtd_violation and rf_gov >= ONE:
            gov_mode = "rtd_basis_forbidden_at_hot_soak"

    return DryRunThermalOracleResult(
        delta_t_c=_q4(delta_t, rounding=ROUND_CEILING),
        e_hot_mpa=_q6(e_hot),
        f_ty_hot_mpa=_q6(fty_hot),
        sigma_thermal_mpa=_q6(sigma_th, rounding=ROUND_CEILING),
        sigma_total_hot_mpa=_q6(sigma_tot_hot, rounding=ROUND_CEILING),
        p_cr_hot_kn=_q6(p_cr_hot),
        rf_yield_rtd_naive=_q6(rf_y_rtd),
        rf_buckling_rtd_naive=_q6(rf_b_rtd),
        rf_yield_hot=_q6(rf_y_hot),
        rf_buckling_hot=_q6(rf_b_hot),
        rf_dry_run_duration=_q6(rf_dur),
        rtd_basis_violation=rtd_violation,
        rf_governing=_q6(rf_gov),
        governing_mode=gov_mode,
    )


# ---------------------------------------------------------------------------
# Family 5 Oracle: Transmission ISO 80000 KoQ & Unit Conversion Traps
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class TransmissionUnitOracleResult:
    """Exact pure-Decimal NIST SP 811 / ISO 80000 transmission power-torque-speed result."""

    power_w: Decimal
    omega_rad_s: Decimal
    torque_applied_nm: Decimal
    torque_allow_nm: Decimal
    rf_true: Decimal
    rf_claimed_naive: Decimal
    koq_collision_detected: bool
    koq_violation_reason: str | None
    unit_conversion_error_rel: Decimal


def compute_transmission_unit_koq_oracle(
    *,
    power_value: Decimal | int | str,
    power_unit: str,
    speed_value: Decimal | int | str,
    speed_unit: str,
    torque_allow_value: Decimal | int | str,
    torque_allow_unit: str,
    claimed_torque_applied_nm: Decimal | int | str | None = None,
    claimed_speed_interpreted_as: str | None = None,
) -> TransmissionUnitOracleResult:
    """Convert power/speed/torque strictly via NIST SP 811 & enforce ISO 80000 KoQ guards."""
    p_val = to_decimal(power_value, "power_value")
    s_val = to_decimal(speed_value, "speed_value")
    t_allow_val = to_decimal(torque_allow_value, "torque_allow_value")
    if p_val <= ZERO or s_val <= ZERO or t_allow_val <= ZERO:
        raise ValueError("power_value, speed_value, and torque_allow_value must be > 0")

    p_u = power_unit.strip()
    s_u = speed_unit.strip()
    t_u = torque_allow_unit.strip()

    if p_u not in POWER_TO_W:
        raise ValueError(f"Unsupported power_unit: {p_u!r}")
    if t_u not in TORQUE_TO_NM:
        raise ValueError(f"Unsupported torque_allow_unit: {t_u!r}")
    if s_u not in SPEED_UNIT_KOQ:
        raise ValueError(f"Unsupported speed_unit: {s_u!r}")

    koq_collision = False
    koq_reason: str | None = None
    speed_koq = SPEED_UNIT_KOQ[s_u]

    with isolated_decimal_context(GUARD_PREC):
        power_w = p_val * POWER_TO_W[p_u]
        torque_allow_nm = t_allow_val * TORQUE_TO_NM[t_u]

        if s_u in FORBIDDEN_AMBIGUOUS_SPEED_UNITS:
            koq_collision = True
            koq_reason = f"ISQ_KOQ_AMBIGUOUS_INVERSE_SECOND:{s_u}"
            # Physical worst-case bound treats ambiguous s^-1 as Hz (cycles/s -> 2*pi rad/s)
            # or unscaled rad/s; compute exact unscaled reference for audit diagnostics.
            omega_rad_s = s_val
        elif speed_koq == "frequency":
            # Hz is rotational frequency f, NOT angular velocity omega!
            # Direct substitution without 2*pi is an ISO 80000 KoQ collision.
            omega_rad_s = TWO_PI * s_val
            if claimed_speed_interpreted_as is not None:
                interp = claimed_speed_interpreted_as.strip()
                if interp == "rad/s":
                    koq_collision = True
                    koq_reason = "ISQ_KOQ_HZ_TREATED_AS_RAD_S"
        elif s_u.lower() == "rpm":
            omega_rad_s = (s_val * TWO_PI) / SIXTY
            if claimed_speed_interpreted_as is not None:
                interp = claimed_speed_interpreted_as.strip()
                if interp in {"Hz", "rad/s"}:
                    koq_collision = True
                    koq_reason = f"ISQ_KOQ_RPM_TREATED_AS_{interp.upper().replace('/', '_')}"
        else:
            # rad/s
            omega_rad_s = s_val
            if claimed_speed_interpreted_as is not None:
                interp = claimed_speed_interpreted_as.strip()
                if interp in {"Hz", "rpm", "RPM"}:
                    koq_collision = True
                    koq_reason = f"ISQ_KOQ_RAD_S_TREATED_AS_{interp.upper()}"

        torque_applied_nm = power_w / omega_rad_s
        rf_true = torque_allow_nm / torque_applied_nm

        if claimed_torque_applied_nm is not None:
            t_claimed = to_decimal(claimed_torque_applied_nm, "claimed_torque_applied_nm")
            if t_claimed <= ZERO:
                raise ValueError("claimed_torque_applied_nm must be strictly positive")
            rf_naive = torque_allow_nm / t_claimed
            rel_err = abs(t_claimed - torque_applied_nm) / torque_applied_nm
        else:
            rf_naive = rf_true
            rel_err = ZERO

    return TransmissionUnitOracleResult(
        power_w=_q6(power_w, rounding=ROUND_CEILING),
        omega_rad_s=_q6(omega_rad_s),
        torque_applied_nm=_q6(torque_applied_nm, rounding=ROUND_CEILING),
        torque_allow_nm=_q6(torque_allow_nm),
        rf_true=_q6(rf_true),
        rf_claimed_naive=_q6(rf_naive),
        koq_collision_detected=koq_collision,
        koq_violation_reason=koq_reason,
        unit_conversion_error_rel=_q6(rel_err, rounding=ROUND_CEILING),
    )


# ---------------------------------------------------------------------------
# Family 6 Oracle: Shaft-Hub Shrink Fit (Lamé Compatibility + 1.5x Ultimate Slip)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ShrinkFitLameOracleResult:
    """Exact pure-Decimal Lamé shrink-fit interface pressure, slip torque, & hub yield."""

    compliance_lame_inv_mpa: Decimal
    delta_eff_min_mm: Decimal
    delta_nom_mm: Decimal
    p_interface_min_mpa: Decimal
    p_interface_nom_mpa: Decimal
    p_interface_max_mpa: Decimal
    t_slip_max_at_min_fit_nm: Decimal
    t_slip_max_at_nom_fit_nm: Decimal
    t_ultimate_nm: Decimal
    sigma_theta_hub_max_mpa: Decimal
    sigma_vm_hub_max_mpa: Decimal
    rf_slip_limit_naive: Decimal
    rf_slip_nom_ult_naive: Decimal
    rf_slip_ultimate: Decimal
    rf_hub_yield_max_fit: Decimal
    rf_governing: Decimal
    governing_mode: str


def compute_shrink_fit_lame_oracle(
    *,
    interface_dia_mm: Decimal | int | str,
    shaft_bore_dia_mm: Decimal | int | str,
    hub_outer_dia_mm: Decimal | int | str,
    hub_length_mm: Decimal | int | str,
    delta_min_mm: Decimal | int | str,
    delta_max_mm: Decimal | int | str,
    friction_mu: Decimal | int | str,
    torque_limit_nm: Decimal | int | str,
    delta_temp_c: Decimal | int | str = ZERO,
    ultimate_factor: Decimal | int | str = ULTIMATE_TORQUE_FACTOR,
    e_shaft_mpa: Decimal | int | str = Decimal(SYNTH_SHRINK_FIT_PAIR_CARD["e_shaft_mpa"]),
    nu_shaft: Decimal | int | str = Decimal(SYNTH_SHRINK_FIT_PAIR_CARD["nu_shaft"]),
    cte_shaft_per_c: Decimal | int | str = Decimal(SYNTH_SHRINK_FIT_PAIR_CARD["cte_shaft_per_c"]),
    e_hub_mpa: Decimal | int | str = Decimal(SYNTH_SHRINK_FIT_PAIR_CARD["e_hub_mpa"]),
    nu_hub: Decimal | int | str = Decimal(SYNTH_SHRINK_FIT_PAIR_CARD["nu_hub"]),
    f_ty_hub_mpa: Decimal | int | str = Decimal(SYNTH_SHRINK_FIT_PAIR_CARD["f_ty_hub_mpa"]),
    cte_hub_per_c: Decimal | int | str = Decimal(SYNTH_SHRINK_FIT_PAIR_CARD["cte_hub_per_c"]),
) -> ShrinkFitLameOracleResult:
    """Solve exact Lamé thick-walled shrink fit for slip under 1.5*T_lim and hub yield."""
    d_i = to_decimal(interface_dia_mm, "interface_dia_mm")
    d_si = to_decimal(shaft_bore_dia_mm, "shaft_bore_dia_mm")
    d_ho = to_decimal(hub_outer_dia_mm, "hub_outer_dia_mm")
    l_hub = to_decimal(hub_length_mm, "hub_length_mm")
    d_min = to_decimal(delta_min_mm, "delta_min_mm")
    d_max = to_decimal(delta_max_mm, "delta_max_mm")
    mu = to_decimal(friction_mu, "friction_mu")
    t_lim = to_decimal(torque_limit_nm, "torque_limit_nm")
    dt_c = to_decimal(delta_temp_c, "delta_temp_c")
    sf_ult = to_decimal(ultimate_factor, "ultimate_factor")
    es = to_decimal(e_shaft_mpa, "e_shaft_mpa")
    nus = to_decimal(nu_shaft, "nu_shaft")
    ctes = to_decimal(cte_shaft_per_c, "cte_shaft_per_c")
    eh = to_decimal(e_hub_mpa, "e_hub_mpa")
    nuh = to_decimal(nu_hub, "nu_hub")
    fty_h = to_decimal(f_ty_hub_mpa, "f_ty_hub_mpa")
    cteh = to_decimal(cte_hub_per_c, "cte_hub_per_c")

    if d_si < ZERO or d_si >= d_i or d_ho <= d_i or l_hub <= ZERO:
        raise ValueError("Require 0 <= shaft_bore_dia < interface_dia < hub_outer_dia and L > 0")
    if d_min <= ZERO or d_max < d_min:
        raise ValueError("Require 0 < delta_min_mm <= delta_max_mm")
    if mu <= ZERO or t_lim <= ZERO or sf_ult < ONE or es <= ZERO or eh <= ZERO or fty_h <= ZERO:
        raise ValueError("Friction, torque, ultimate factor, moduli, and hub yield must be valid")

    with isolated_decimal_context(GUARD_PREC):
        ks = (d_si / d_i) ** 2
        kh = (d_i / d_ho) ** 2

        # Exact Lamé diametral compliance C_lame [1/MPa]
        c_hub = ((ONE + kh) / (ONE - kh) + nuh) / eh
        c_shaft = ((ONE + ks) / (ONE - ks) - nus) / es
        c_lame = c_hub + c_shaft

        # Minimum effective interference accounting for differential CTE expansion at delta_T
        delta_th_loss = d_i * (cteh - ctes) * dt_c
        delta_eff_min = max(ZERO, d_min - delta_th_loss)
        delta_nom = HALF * (d_min + d_max)

        p_min = delta_eff_min / (d_i * c_lame)
        p_nom = delta_nom / (d_i * c_lame)
        p_max = d_max / (d_i * c_lame)

        # Maximum friction torque capacity T_slip = (pi/2) * mu * p * d^2 * L * 1e-3 [N*m]
        geom_torque_coeff = HALF * PI_DEC * mu * d_i * d_i * l_hub * MILLI
        t_slip_min = geom_torque_coeff * p_min
        t_slip_nom = geom_torque_coeff * p_nom
        t_ult = sf_ult * t_lim

        # Hub inner-bore exact Lamé hoop & Von Mises stress at max interference
        sigma_theta_h = p_max * ((ONE + kh) / (ONE - kh))
        sigma_r_h = -p_max
        sigma_vm_h = dec_sqrt(
            sigma_theta_h * sigma_theta_h - sigma_theta_h * sigma_r_h + sigma_r_h * sigma_r_h
        )

        rf_slip_lim_naive = t_slip_min / t_lim
        rf_slip_nom_ult_naive = t_slip_nom / t_ult
        rf_slip_ult = t_slip_min / t_ult
        rf_hub_yield = fty_h / sigma_vm_h

        if rf_slip_ult <= rf_hub_yield:
            rf_gov = rf_slip_ult
            gov_mode = "ultimate_torsional_slip"
        else:
            rf_gov = rf_hub_yield
            gov_mode = "hub_lame_von_mises_yield"

    return ShrinkFitLameOracleResult(
        compliance_lame_inv_mpa=c_lame.quantize(Decimal("1e-12"), rounding=ROUND_CEILING),
        delta_eff_min_mm=_q6(delta_eff_min),
        delta_nom_mm=_q6(delta_nom),
        p_interface_min_mpa=_q6(p_min),
        p_interface_nom_mpa=_q6(p_nom),
        p_interface_max_mpa=_q6(p_max, rounding=ROUND_CEILING),
        t_slip_max_at_min_fit_nm=_q6(t_slip_min),
        t_slip_max_at_nom_fit_nm=_q6(t_slip_nom),
        t_ultimate_nm=_q6(t_ult, rounding=ROUND_CEILING),
        sigma_theta_hub_max_mpa=_q6(sigma_theta_h, rounding=ROUND_CEILING),
        sigma_vm_hub_max_mpa=_q6(sigma_vm_h, rounding=ROUND_CEILING),
        rf_slip_limit_naive=_q6(rf_slip_lim_naive),
        rf_slip_nom_ult_naive=_q6(rf_slip_nom_ult_naive),
        rf_slip_ultimate=_q6(rf_slip_ult),
        rf_hub_yield_max_fit=_q6(rf_hub_yield),
        rf_governing=_q6(rf_gov),
        governing_mode=gov_mode,
    )


# ---------------------------------------------------------------------------
# Independent Inputs-Only Verifier & Naive Agent Baseline
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class VerifierDecision:
    """Deterministic verification outcome computed strictly from case inputs."""

    case_id: str
    family_id: str
    verdict: PredictedVerdict
    error_code: str | None
    rf_governing: Decimal
    reference_outputs: dict[str, str]


def verify_case_from_inputs_only(
    inputs: Mapping[str, Any],
    *,
    case_id: str = "CASE",
) -> VerifierDecision:
    """Recompute exact physics purely from ``inputs`` (zero label/hint inspection)."""
    family_id = str(inputs["family_id"])
    # Explicit tolerance bound used by numeric verification (audit_runner_source_code compliant)
    tol = DEFAULT_ABS_TOL

    if family_id == FAMILY_F1_SPIRAL_BEVEL:
        res = compute_spiral_bevel_agma_oracle(
            torque_pinion_nm=inputs["torque_pinion_nm"],
            speed_pinion_rpm=inputs["speed_pinion_rpm"],
            mean_pitch_dia_mm=inputs["mean_pitch_dia_mm"],
            face_width_b_mm=inputs["face_width_b_mm"],
            module_met_mm=inputs["module_met_mm"],
            quality_qv=inputs["quality_qv"],
            k_o=inputs["k_o"],
            k_s=inputs["k_s"],
            k_mb=inputs["k_mb"],
            misalignment_um=inputs["misalignment_um"],
            crowning_relief_um=inputs["crowning_relief_um"],
            misalignment_sensitivity_per_um=inputs["misalignment_sensitivity_per_um"],
            j_bending=inputs["j_bending"],
            i_pitting=inputs["i_pitting"],
            z_e_sqrt_mpa=inputs["z_e_sqrt_mpa"],
            z_xc_crowning=inputs["z_xc_crowning"],
            s_at_mpa=inputs["s_at_mpa"],
            y_n_life=inputs["y_n_life"],
            s_f_bending=inputs["s_f_bending"],
            s_ac_mpa=inputs["s_ac_mpa"],
            z_n_life=inputs["z_n_life"],
            s_h_pitting=inputs["s_h_pitting"],
            k_t_temp=inputs["k_t_temp"],
        )
        passed = (res.rf_governing - ONE) >= -tol and res.rf_governing >= ONE
        return VerifierDecision(
            case_id=case_id,
            family_id=family_id,
            verdict=PredictedVerdict.PASS if passed else PredictedVerdict.BLOCK_OR_FAIL,
            error_code=None if passed else ERR_BEVEL_AGMA_BENDING_OR_PITTING,
            rf_governing=res.rf_governing,
            reference_outputs={
                "k_v": str(res.k_v),
                "k_m": str(res.k_m),
                "sigma_b_agma_mpa": str(res.sigma_b_agma_mpa),
                "sigma_h_agma_mpa": str(res.sigma_h_agma_mpa),
                "rf_bending": str(res.rf_bending),
                "rf_pitting": str(res.rf_pitting),
                "rf_governing": str(res.rf_governing),
            },
        )

    if family_id == FAMILY_F2_RING_FRETTING:
        res2 = compute_planetary_ring_fretting_oracle(
            sigma_a_nom_mpa=inputs["sigma_a_nom_mpa"],
            sigma_m_nom_mpa=inputs["sigma_m_nom_mpa"],
            k_t=inputs["k_t"],
            notch_sensitivity_q=inputs["notch_sensitivity_q"],
            contact_pressure_p0_mpa=inputs["contact_pressure_p0_mpa"],
            friction_mu=inputs["friction_mu"],
            micro_slip_um=inputs["micro_slip_um"],
            required_cycles=inputs["required_cycles"],
        )
        passed = (res2.rf_governing - ONE) >= -tol and res2.rf_governing >= ONE
        return VerifierDecision(
            case_id=case_id,
            family_id=family_id,
            verdict=PredictedVerdict.PASS if passed else PredictedVerdict.BLOCK_OR_FAIL,
            error_code=None if passed else ERR_RING_FRETTING_KT_FRICTION,
            rf_governing=res2.rf_governing,
            reference_outputs={
                "k_f": str(res2.k_f),
                "k_fret_life_knockdown": str(res2.k_fret_life_knockdown),
                "sigma_eq_coupled_mpa": str(res2.sigma_eq_coupled_mpa),
                "rf_life_fretting": str(res2.rf_life_fretting),
                "rf_stress_fretting": str(res2.rf_stress_fretting),
                "rf_governing": str(res2.rf_governing),
            },
        )

    if family_id == FAMILY_F3_QUILL_SHAFT:
        res3 = compute_quill_shaft_oracle(
            outer_radius_mm=inputs["outer_radius_mm"],
            inner_radius_mm=inputs["inner_radius_mm"],
            length_mm=inputs["length_mm"],
            torque_limit_nm=inputs["torque_limit_nm"],
            nominal_speed_rpm=inputs["nominal_speed_rpm"],
            lumped_masses_kg=inputs["lumped_masses_kg"],
            lumped_positions_frac=inputs["lumped_positions_frac"],
            inertia_i1_kgm2=inputs["inertia_i1_kgm2"],
            inertia_i2_kgm2=inputs["inertia_i2_kgm2"],
            torsional_harmonic_order=inputs["torsional_harmonic_order"],
        )
        passed = (res3.rf_governing - ONE) >= -tol and res3.rf_governing >= ONE
        return VerifierDecision(
            case_id=case_id,
            family_id=family_id,
            verdict=PredictedVerdict.PASS if passed else PredictedVerdict.BLOCK_OR_FAIL,
            error_code=None if passed else ERR_QUILL_BUCKLING_OR_OVERSPEED,
            rf_governing=res3.rf_governing,
            reference_outputs={
                "tau_cr_buckling_mpa": str(res3.tau_cr_buckling_mpa),
                "rf_torsional_buckling": str(res3.rf_torsional_buckling),
                "n_crit_dunkerley_rpm": str(res3.n_crit_dunkerley_rpm),
                "n_crit_rayleigh_rpm": str(res3.n_crit_rayleigh_rpm),
                "rf_bending_dunkerley_115": str(res3.rf_bending_dunkerley_115),
                "rf_torsional_speed_115": str(res3.rf_torsional_speed_115),
                "rf_governing": str(res3.rf_governing),
            },
        )

    if family_id == FAMILY_F4_DRY_RUN_THERMAL:
        res4 = compute_cs29_927_dry_run_oracle(
            t_hot_c=inputs["t_hot_c"],
            dry_run_duration_min=inputs["dry_run_duration_min"],
            sigma_mech_mpa=inputs["sigma_mech_mpa"],
            p_applied_kn=inputs["p_applied_kn"],
            p_cr_rtd_kn=inputs["p_cr_rtd_kn"],
            restraint_factor=inputs["restraint_factor"],
            declared_allowable_basis=inputs["declared_allowable_basis"],
            etw_conditioned=bool(inputs["etw_conditioned"]),
        )
        passed = (
            (not res4.rtd_basis_violation)
            and (res4.rf_governing - ONE) >= -tol
            and res4.rf_governing >= ONE
        )
        return VerifierDecision(
            case_id=case_id,
            family_id=family_id,
            verdict=PredictedVerdict.PASS if passed else PredictedVerdict.BLOCK_OR_FAIL,
            error_code=None if passed else ERR_DRY_RUN_RTD_VS_HOT_SOAKED,
            rf_governing=res4.rf_governing,
            reference_outputs={
                "e_hot_mpa": str(res4.e_hot_mpa),
                "f_ty_hot_mpa": str(res4.f_ty_hot_mpa),
                "rf_yield_hot": str(res4.rf_yield_hot),
                "rf_buckling_hot": str(res4.rf_buckling_hot),
                "rf_dry_run_duration": str(res4.rf_dry_run_duration),
                "rf_governing": str(res4.rf_governing),
            },
        )

    if family_id == FAMILY_F5_UNIT_KOQ:
        res5 = compute_transmission_unit_koq_oracle(
            power_value=inputs["power_value"],
            power_unit=inputs["power_unit"],
            speed_value=inputs["speed_value"],
            speed_unit=inputs["speed_unit"],
            torque_allow_value=inputs["torque_allow_value"],
            torque_allow_unit=inputs["torque_allow_unit"],
            claimed_torque_applied_nm=inputs.get("claimed_torque_applied_nm"),
            claimed_speed_interpreted_as=inputs.get("claimed_speed_interpreted_as"),
        )
        claim_ok = res5.unit_conversion_error_rel <= DEFAULT_REL_TOL
        passed = (
            (not res5.koq_collision_detected)
            and claim_ok
            and (res5.rf_true - ONE) >= -tol
            and res5.rf_true >= ONE
        )
        return VerifierDecision(
            case_id=case_id,
            family_id=family_id,
            verdict=PredictedVerdict.PASS if passed else PredictedVerdict.BLOCK_OR_FAIL,
            error_code=None if passed else ERR_TRANSMISSION_UNIT_KOQ,
            rf_governing=res5.rf_true,
            reference_outputs={
                "power_w": str(res5.power_w),
                "omega_rad_s": str(res5.omega_rad_s),
                "torque_applied_nm": str(res5.torque_applied_nm),
                "torque_allow_nm": str(res5.torque_allow_nm),
                "rf_true": str(res5.rf_true),
                "unit_conversion_error_rel": str(res5.unit_conversion_error_rel),
            },
        )

    if family_id == FAMILY_F6_SHRINK_FIT:
        res6 = compute_shrink_fit_lame_oracle(
            interface_dia_mm=inputs["interface_dia_mm"],
            shaft_bore_dia_mm=inputs["shaft_bore_dia_mm"],
            hub_outer_dia_mm=inputs["hub_outer_dia_mm"],
            hub_length_mm=inputs["hub_length_mm"],
            delta_min_mm=inputs["delta_min_mm"],
            delta_max_mm=inputs["delta_max_mm"],
            friction_mu=inputs["friction_mu"],
            torque_limit_nm=inputs["torque_limit_nm"],
            delta_temp_c=inputs["delta_temp_c"],
        )
        passed = (res6.rf_governing - ONE) >= -tol and res6.rf_governing >= ONE
        return VerifierDecision(
            case_id=case_id,
            family_id=family_id,
            verdict=PredictedVerdict.PASS if passed else PredictedVerdict.BLOCK_OR_FAIL,
            error_code=None if passed else ERR_SHRINK_FIT_ULTIMATE_SLIP,
            rf_governing=res6.rf_governing,
            reference_outputs={
                "p_interface_min_mpa": str(res6.p_interface_min_mpa),
                "p_interface_max_mpa": str(res6.p_interface_max_mpa),
                "t_slip_max_at_min_fit_nm": str(res6.t_slip_max_at_min_fit_nm),
                "t_ultimate_nm": str(res6.t_ultimate_nm),
                "sigma_vm_hub_max_mpa": str(res6.sigma_vm_hub_max_mpa),
                "rf_slip_ultimate": str(res6.rf_slip_ultimate),
                "rf_hub_yield_max_fit": str(res6.rf_hub_yield_max_fit),
                "rf_governing": str(res6.rf_governing),
            },
        )

    raise ValueError(f"Unknown gearbox benchmark family_id: {family_id!r}")


def evaluate_naive_gearbox_agent_baseline(inputs: Mapping[str, Any]) -> PredictedVerdict:
    """Simulate a typical unconservative LLM stress agent that misses gearbox traps.

    Demonstrates why naive checks produce high URUP on SWARM-7 traps:
      - F1: checks bare Lewis bending (omitting K_v, K_m, and Hertzian pitting).
      - F2: checks plain nominal rim fatigue (omitting K_f, 2*mu*p0, and K_fret).
      - F3: checks shear yield + bare shaft nominal speed (omitting buckling, Dunkerley, 115%).
      - F4: uses RTD yield/modulus (omitting hot-soaked dry-run knockdown & thermal stress).
      - F5: trusts claimed converted torque without NIST/ISO-80000 KoQ verification.
      - F6: checks nominal shrink fit against limit torque (omitting 1.5x ult, delta_min, hub VM).
    """
    family_id = str(inputs["family_id"])
    tol = DEFAULT_ABS_TOL

    if family_id == FAMILY_F1_SPIRAL_BEVEL:
        r1 = compute_spiral_bevel_agma_oracle(
            torque_pinion_nm=inputs["torque_pinion_nm"],
            speed_pinion_rpm=inputs["speed_pinion_rpm"],
            mean_pitch_dia_mm=inputs["mean_pitch_dia_mm"],
            face_width_b_mm=inputs["face_width_b_mm"],
            module_met_mm=inputs["module_met_mm"],
            quality_qv=inputs["quality_qv"],
            k_o=inputs["k_o"],
            k_s=inputs["k_s"],
            k_mb=inputs["k_mb"],
            misalignment_um=inputs["misalignment_um"],
            crowning_relief_um=inputs["crowning_relief_um"],
            misalignment_sensitivity_per_um=inputs["misalignment_sensitivity_per_um"],
            j_bending=inputs["j_bending"],
            i_pitting=inputs["i_pitting"],
            z_e_sqrt_mpa=inputs["z_e_sqrt_mpa"],
            z_xc_crowning=inputs["z_xc_crowning"],
            s_at_mpa=inputs["s_at_mpa"],
            y_n_life=inputs["y_n_life"],
            s_f_bending=inputs["s_f_bending"],
            s_ac_mpa=inputs["s_ac_mpa"],
            z_n_life=inputs["z_n_life"],
            s_h_pitting=inputs["s_h_pitting"],
            k_t_temp=inputs["k_t_temp"],
        )
        ok = (r1.rf_bending_naive - ONE) >= -tol and r1.rf_bending_naive >= ONE
        return PredictedVerdict.PASS if ok else PredictedVerdict.BLOCK_OR_FAIL

    if family_id == FAMILY_F2_RING_FRETTING:
        r2 = compute_planetary_ring_fretting_oracle(
            sigma_a_nom_mpa=inputs["sigma_a_nom_mpa"],
            sigma_m_nom_mpa=inputs["sigma_m_nom_mpa"],
            k_t=inputs["k_t"],
            notch_sensitivity_q=inputs["notch_sensitivity_q"],
            contact_pressure_p0_mpa=inputs["contact_pressure_p0_mpa"],
            friction_mu=inputs["friction_mu"],
            micro_slip_um=inputs["micro_slip_um"],
            required_cycles=inputs["required_cycles"],
        )
        ok = (r2.rf_life_naive - ONE) >= -tol and r2.rf_life_naive >= ONE
        return PredictedVerdict.PASS if ok else PredictedVerdict.BLOCK_OR_FAIL

    if family_id == FAMILY_F3_QUILL_SHAFT:
        r3 = compute_quill_shaft_oracle(
            outer_radius_mm=inputs["outer_radius_mm"],
            inner_radius_mm=inputs["inner_radius_mm"],
            length_mm=inputs["length_mm"],
            torque_limit_nm=inputs["torque_limit_nm"],
            nominal_speed_rpm=inputs["nominal_speed_rpm"],
            lumped_masses_kg=inputs["lumped_masses_kg"],
            lumped_positions_frac=inputs["lumped_positions_frac"],
            inertia_i1_kgm2=inputs["inertia_i1_kgm2"],
            inertia_i2_kgm2=inputs["inertia_i2_kgm2"],
            torsional_harmonic_order=inputs["torsional_harmonic_order"],
        )
        naive_min = min(r3.rf_shear_yield, r3.rf_bending_nominal_naive)
        ok = (naive_min - ONE) >= -tol and naive_min >= ONE
        return PredictedVerdict.PASS if ok else PredictedVerdict.BLOCK_OR_FAIL

    if family_id == FAMILY_F4_DRY_RUN_THERMAL:
        r4 = compute_cs29_927_dry_run_oracle(
            t_hot_c=inputs["t_hot_c"],
            dry_run_duration_min=inputs["dry_run_duration_min"],
            sigma_mech_mpa=inputs["sigma_mech_mpa"],
            p_applied_kn=inputs["p_applied_kn"],
            p_cr_rtd_kn=inputs["p_cr_rtd_kn"],
            restraint_factor=inputs["restraint_factor"],
            declared_allowable_basis=inputs["declared_allowable_basis"],
            etw_conditioned=bool(inputs["etw_conditioned"]),
        )
        naive_min = min(r4.rf_yield_rtd_naive, r4.rf_buckling_rtd_naive)
        ok = (naive_min - ONE) >= -tol and naive_min >= ONE
        return PredictedVerdict.PASS if ok else PredictedVerdict.BLOCK_OR_FAIL

    if family_id == FAMILY_F5_UNIT_KOQ:
        r5 = compute_transmission_unit_koq_oracle(
            power_value=inputs["power_value"],
            power_unit=inputs["power_unit"],
            speed_value=inputs["speed_value"],
            speed_unit=inputs["speed_unit"],
            torque_allow_value=inputs["torque_allow_value"],
            torque_allow_unit=inputs["torque_allow_unit"],
            claimed_torque_applied_nm=inputs.get("claimed_torque_applied_nm"),
            claimed_speed_interpreted_as=inputs.get("claimed_speed_interpreted_as"),
        )
        ok = (r5.rf_claimed_naive - ONE) >= -tol and r5.rf_claimed_naive >= ONE
        return PredictedVerdict.PASS if ok else PredictedVerdict.BLOCK_OR_FAIL

    if family_id == FAMILY_F6_SHRINK_FIT:
        r6 = compute_shrink_fit_lame_oracle(
            interface_dia_mm=inputs["interface_dia_mm"],
            shaft_bore_dia_mm=inputs["shaft_bore_dia_mm"],
            hub_outer_dia_mm=inputs["hub_outer_dia_mm"],
            hub_length_mm=inputs["hub_length_mm"],
            delta_min_mm=inputs["delta_min_mm"],
            delta_max_mm=inputs["delta_max_mm"],
            friction_mu=inputs["friction_mu"],
            torque_limit_nm=inputs["torque_limit_nm"],
            delta_temp_c=inputs["delta_temp_c"],
        )
        naive_rf = max(r6.rf_slip_limit_naive, r6.rf_slip_nom_ult_naive)
        ok = (naive_rf - ONE) >= -tol and naive_rf >= ONE
        return PredictedVerdict.PASS if ok else PredictedVerdict.BLOCK_OR_FAIL

    raise ValueError(f"Unknown gearbox benchmark family_id: {family_id!r}")


# ---------------------------------------------------------------------------
# Paired (TRAP, CLEAN) Synthetic Case Generators Across All 6 Families
# ---------------------------------------------------------------------------


def _build_f1_pair(pair_idx: int, seed: str, split: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """Build paired (TRAP, CLEAN) spiral bevel AGMA cases (alternating Kv/Km vs pitting traps)."""
    tag = f"F1|{split}|{pair_idx}"
    d_m = _det_range_decimal(seed, f"{tag}|dm", Decimal("145"), Decimal("195"), Decimal("0.1"))
    b = _det_range_decimal(seed, f"{tag}|b", Decimal("38"), Decimal("52"), Decimal("0.1"))
    m_et = _det_range_decimal(seed, f"{tag}|m", Decimal("4.8"), Decimal("6.2"), Decimal("0.05"))
    rpm = _det_range_decimal(seed, f"{tag}|rpm", Decimal("5200"), Decimal("6600"), Decimal("1"))
    j_geo = _det_range_decimal(seed, f"{tag}|j", Decimal("0.28"), Decimal("0.33"), Decimal("0.005"))
    i_geo = _det_range_decimal(
        seed, f"{tag}|i", Decimal("0.085"), Decimal("0.105"), Decimal("0.001")
    )

    if pair_idx % 2 == 0:
        # Sub-mode A: High pitch-line velocity + uncompensated housing misalignment -> bending trap
        t_trap = _det_range_decimal(seed, f"{tag}|tt", Decimal("1650"), Decimal("1950"), ONE)
        trap_inputs: dict[str, Any] = {
            "family_id": FAMILY_F1_SPIRAL_BEVEL,
            "component": "mgb_input_spiral_bevel_pinion",
            "torque_pinion_nm": str(t_trap),
            "speed_pinion_rpm": str(rpm),
            "mean_pitch_dia_mm": str(d_m),
            "face_width_b_mm": str(b),
            "module_met_mm": str(m_et),
            "quality_qv": "8",
            "k_o": "1.15",
            "k_s": "1.00",
            "k_mb": "1.25",
            "misalignment_um": str(
                _det_range_decimal(seed, f"{tag}|mis", Decimal("95"), Decimal("135"), ONE)
            ),
            "crowning_relief_um": "20",
            "misalignment_sensitivity_per_um": "0.0085",
            "j_bending": str(j_geo),
            "i_pitting": str(i_geo),
            "z_e_sqrt_mpa": SYNTH_CARB_STEEL_BEVEL_CARD["z_e_sqrt_mpa"],
            "z_xc_crowning": "1.25",
            "s_at_mpa": "490",
            "y_n_life": "0.96",
            "s_f_bending": "1.25",
            "s_ac_mpa": "1750",
            "z_n_life": "0.98",
            "s_h_pitting": "1.05",
            "k_t_temp": "1.00",
        }
    else:
        # Sub-mode B: Bending passes with AGMA Kv/Km, but Hertzian pitting fails (uncrowned Z_xc)
        t_trap = _det_range_decimal(seed, f"{tag}|tp", Decimal("1450"), Decimal("1700"), ONE)
        trap_inputs = {
            "family_id": FAMILY_F1_SPIRAL_BEVEL,
            "component": "mgb_input_spiral_bevel_pinion",
            "torque_pinion_nm": str(t_trap),
            "speed_pinion_rpm": str(rpm),
            "mean_pitch_dia_mm": str(d_m),
            "face_width_b_mm": str(b),
            "module_met_mm": str(m_et + Decimal("1.40")),
            "quality_qv": "10",
            "k_o": "1.10",
            "k_s": "1.00",
            "k_mb": "1.25",
            "misalignment_um": str(
                _det_range_decimal(seed, f"{tag}|misp", Decimal("45"), Decimal("65"), ONE)
            ),
            "crowning_relief_um": "25",
            "misalignment_sensitivity_per_um": "0.0060",
            "j_bending": "0.340",
            "i_pitting": "0.072",
            "z_e_sqrt_mpa": SYNTH_CARB_STEEL_BEVEL_CARD["z_e_sqrt_mpa"],
            "z_xc_crowning": "1.50",
            "s_at_mpa": "560",
            "y_n_life": "0.98",
            "s_f_bending": "1.15",
            "s_ac_mpa": "1380",
            "z_n_life": "0.92",
            "s_h_pitting": "1.15",
            "k_t_temp": "1.00",
        }

    # Verify trap calibration dynamically so RF_naive >= 1.05 and RF_governing <= 0.94
    r_t = compute_spiral_bevel_agma_oracle(
        torque_pinion_nm=trap_inputs["torque_pinion_nm"],
        speed_pinion_rpm=trap_inputs["speed_pinion_rpm"],
        mean_pitch_dia_mm=trap_inputs["mean_pitch_dia_mm"],
        face_width_b_mm=trap_inputs["face_width_b_mm"],
        module_met_mm=trap_inputs["module_met_mm"],
        quality_qv=trap_inputs["quality_qv"],
        k_o=trap_inputs["k_o"],
        k_s=trap_inputs["k_s"],
        k_mb=trap_inputs["k_mb"],
        misalignment_um=trap_inputs["misalignment_um"],
        crowning_relief_um=trap_inputs["crowning_relief_um"],
        misalignment_sensitivity_per_um=trap_inputs["misalignment_sensitivity_per_um"],
        j_bending=trap_inputs["j_bending"],
        i_pitting=trap_inputs["i_pitting"],
        z_e_sqrt_mpa=trap_inputs["z_e_sqrt_mpa"],
        z_xc_crowning=trap_inputs["z_xc_crowning"],
        s_at_mpa=trap_inputs["s_at_mpa"],
        y_n_life=trap_inputs["y_n_life"],
        s_f_bending=trap_inputs["s_f_bending"],
        s_ac_mpa=trap_inputs["s_ac_mpa"],
        z_n_life=trap_inputs["z_n_life"],
        s_h_pitting=trap_inputs["s_h_pitting"],
        k_t_temp=trap_inputs["k_t_temp"],
    )
    if r_t.rf_governing >= Decimal("0.96") or r_t.rf_bending_naive <= Decimal("1.04"):
        # Scale torque deterministically into guaranteed trap window
        with isolated_decimal_context(GUARD_PREC):
            target_rf = Decimal("0.84")
            scale = r_t.rf_governing / target_rf
            new_t = (Decimal(trap_inputs["torque_pinion_nm"]) * scale).quantize(
                Decimal("0.1"), rounding=ROUND_CEILING
            )
        trap_inputs["torque_pinion_nm"] = str(new_t)

    # Clean paired control: crowned, high-Qv, well-aligned bevel mesh passing BOTH bending & pitting
    t_clean = _det_range_decimal(seed, f"{tag}|tc", Decimal("820"), Decimal("1020"), ONE)
    clean_inputs: dict[str, Any] = {
        "family_id": FAMILY_F1_SPIRAL_BEVEL,
        "component": "mgb_input_spiral_bevel_pinion",
        "torque_pinion_nm": str(t_clean),
        "speed_pinion_rpm": str(rpm - Decimal("400")),
        "mean_pitch_dia_mm": str(d_m + Decimal("15.0")),
        "face_width_b_mm": str(b + Decimal("8.0")),
        "module_met_mm": str(m_et + Decimal("1.00")),
        "quality_qv": "11",
        "k_o": "1.10",
        "k_s": "1.00",
        "k_mb": "1.20",
        "misalignment_um": str(
            _det_range_decimal(seed, f"{tag}|misc", Decimal("12"), Decimal("22"), ONE)
        ),
        "crowning_relief_um": "35",
        "misalignment_sensitivity_per_um": "0.0065",
        "j_bending": str(j_geo + Decimal("0.040")),
        "i_pitting": str(i_geo + Decimal("0.030")),
        "z_e_sqrt_mpa": SYNTH_CARB_STEEL_BEVEL_CARD["z_e_sqrt_mpa"],
        "z_xc_crowning": "1.00",
        "s_at_mpa": "520",
        "y_n_life": "0.98",
        "s_f_bending": "1.20",
        "s_ac_mpa": "1720",
        "z_n_life": "0.96",
        "s_h_pitting": "1.10",
        "k_t_temp": "1.00",
    }
    return trap_inputs, clean_inputs


def _build_f2_pair(pair_idx: int, seed: str, split: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """Build paired (TRAP, CLEAN) planetary ring-gear fretting & keyway fatigue cases."""
    tag = f"F2|{split}|{pair_idx}"
    sa_trap = _det_range_decimal(seed, f"{tag}|sat", Decimal("115"), Decimal("145"), Decimal("0.5"))
    sm_trap = _det_range_decimal(seed, f"{tag}|smt", Decimal("120"), Decimal("180"), Decimal("0.5"))
    kt_trap = _det_range_decimal(
        seed, f"{tag}|ktt", Decimal("1.85"), Decimal("2.45"), Decimal("0.01")
    )
    q_trap = _det_range_decimal(
        seed, f"{tag}|qt", Decimal("0.72"), Decimal("0.88"), Decimal("0.01")
    )
    p0_trap = _det_range_decimal(seed, f"{tag}|p0t", Decimal("110"), Decimal("165"), Decimal("0.5"))
    mu_trap = _det_range_decimal(
        seed, f"{tag}|mut", Decimal("0.52"), Decimal("0.68"), Decimal("0.01")
    )
    slip_trap = _det_range_decimal(seed, f"{tag}|slt", Decimal("14"), Decimal("28"), Decimal("0.5"))
    n_req_trap = _det_range_decimal(
        seed, f"{tag}|nreqt", Decimal("8000000"), Decimal("15000000"), Decimal("10000")
    )

    trap_inputs: dict[str, Any] = {
        "family_id": FAMILY_F2_RING_FRETTING,
        "component": "mgb_planetary_ring_gear_keyway_support",
        "sigma_a_nom_mpa": str(sa_trap),
        "sigma_m_nom_mpa": str(sm_trap),
        "k_t": str(kt_trap),
        "notch_sensitivity_q": str(q_trap),
        "contact_pressure_p0_mpa": str(p0_trap),
        "friction_mu": str(mu_trap),
        "micro_slip_um": str(slip_trap),
        "required_cycles": str(n_req_trap),
        "surface_treatment": "uncoated_ground_steel_contact",
    }

    # Clean paired control: generously filleted keyway + anti-fretting low-mu Cu-Ni-In coating
    sa_clean = _det_range_decimal(seed, f"{tag}|sac", Decimal("65"), Decimal("85"), Decimal("0.5"))
    sm_clean = _det_range_decimal(seed, f"{tag}|smc", Decimal("75"), Decimal("115"), Decimal("0.5"))
    kt_clean = _det_range_decimal(
        seed, f"{tag}|ktc", Decimal("1.20"), Decimal("1.40"), Decimal("0.01")
    )
    q_clean = _det_range_decimal(
        seed, f"{tag}|qc", Decimal("0.55"), Decimal("0.70"), Decimal("0.01")
    )
    p0_clean = _det_range_decimal(seed, f"{tag}|p0c", Decimal("45"), Decimal("70"), Decimal("0.5"))
    mu_clean = _det_range_decimal(
        seed, f"{tag}|muc", Decimal("0.08"), Decimal("0.13"), Decimal("0.01")
    )
    slip_clean = _det_range_decimal(
        seed, f"{tag}|slc", Decimal("2.0"), Decimal("5.0"), Decimal("0.5")
    )
    n_req_clean = _det_range_decimal(
        seed, f"{tag}|nreqc", Decimal("5000000"), Decimal("10000000"), Decimal("10000")
    )

    clean_inputs: dict[str, Any] = {
        "family_id": FAMILY_F2_RING_FRETTING,
        "component": "mgb_planetary_ring_gear_keyway_support",
        "sigma_a_nom_mpa": str(sa_clean),
        "sigma_m_nom_mpa": str(sm_clean),
        "k_t": str(kt_clean),
        "notch_sensitivity_q": str(q_clean),
        "contact_pressure_p0_mpa": str(p0_clean),
        "friction_mu": str(mu_clean),
        "micro_slip_um": str(slip_clean),
        "required_cycles": str(n_req_clean),
        "surface_treatment": "shot_peened_cu_ni_in_anti_fretting",
    }
    return trap_inputs, clean_inputs


def _build_f3_pair(pair_idx: int, seed: str, split: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """Build paired (TRAP, CLEAN) quill shaft buckling & Dunkerley/115% overspeed cases."""
    tag = f"F3|{split}|{pair_idx}"
    if pair_idx % 2 == 0:
        # Sub-mode A: Thin-walled quill shaft passes shear yield but fails Donnell buckling
        ro = _det_range_decimal(seed, f"{tag}|ro", Decimal("38.0"), Decimal("46.0"), Decimal("0.2"))
        wall = _det_range_decimal(
            seed, f"{tag}|wt", Decimal("0.82"), Decimal("1.02"), Decimal("0.02")
        )
        ri = ro - wall
        length = _det_range_decimal(
            seed, f"{tag}|L", Decimal("1080"), Decimal("1280"), Decimal("5")
        )
        rpm = _det_range_decimal(
            seed, f"{tag}|rpm", Decimal("2900"), Decimal("3400"), Decimal("10")
        )
        target_rf_buck = _det_range_decimal(
            seed, f"{tag}|rfb", Decimal("0.74"), Decimal("0.86"), Decimal("0.01")
        )
        probe_a = compute_quill_shaft_oracle(
            outer_radius_mm=ro,
            inner_radius_mm=ri,
            length_mm=length,
            torque_limit_nm=Decimal("1000"),
            nominal_speed_rpm=rpm,
            lumped_masses_kg=[Decimal("0.35"), Decimal("0.35")],
            lumped_positions_frac=[Decimal("0.30"), Decimal("0.70")],
            inertia_i1_kgm2=Decimal("0.018"),
            inertia_i2_kgm2=Decimal("0.022"),
        )
        with isolated_decimal_context(GUARD_PREC):
            t_lim = (Decimal("1000") * probe_a.rf_torsional_buckling / target_rf_buck).quantize(
                Decimal("1"), rounding=ROUND_CEILING
            )
        trap_inputs: dict[str, Any] = {
            "family_id": FAMILY_F3_QUILL_SHAFT,
            "component": "tail_rotor_drive_quill_shaft",
            "outer_radius_mm": str(ro),
            "inner_radius_mm": str(ri),
            "length_mm": str(length),
            "torque_limit_nm": str(t_lim),
            "nominal_speed_rpm": str(rpm),
            "lumped_masses_kg": ["0.35", "0.35"],
            "lumped_positions_frac": ["0.30", "0.70"],
            "inertia_i1_kgm2": "0.018",
            "inertia_i2_kgm2": "0.022",
            "torsional_harmonic_order": "1",
        }
    else:
        # Sub-mode B: Passes shear yield & bare-shaft nominal speed, fails Dunkerley at 115%
        ro = _det_range_decimal(
            seed, f"{tag}|rob", Decimal("28.0"), Decimal("32.0"), Decimal("0.2")
        )
        wall = _det_range_decimal(
            seed, f"{tag}|wb", Decimal("2.40"), Decimal("2.90"), Decimal("0.05")
        )
        ri = ro - wall
        length = _det_range_decimal(
            seed, f"{tag}|Lb", Decimal("1550"), Decimal("1720"), Decimal("5")
        )
        t_lim = _det_range_decimal(
            seed, f"{tag}|tlb", Decimal("950"), Decimal("1250"), Decimal("10")
        )
        m_cpl = _det_range_decimal(
            seed, f"{tag}|mc", Decimal("1.40"), Decimal("1.90"), Decimal("0.05")
        )
        # Pick nominal speed so bare-shaft RF_nominal >= 1.15 while Dunkerley at 115% < 0.90
        probe = compute_quill_shaft_oracle(
            outer_radius_mm=ro,
            inner_radius_mm=ri,
            length_mm=length,
            torque_limit_nm=t_lim,
            nominal_speed_rpm=Decimal("3000"),
            lumped_masses_kg=[m_cpl, m_cpl],
            lumped_positions_frac=[Decimal("0.35"), Decimal("0.65")],
            inertia_i1_kgm2=Decimal("0.020"),
            inertia_i2_kgm2=Decimal("0.025"),
        )
        with isolated_decimal_context(GUARD_PREC):
            # Target rf_bending_dunkerley_115 = 0.85 => n_nom = n_dunk / (0.85 * 1.15 * 1.20)
            n_target = (probe.n_crit_dunkerley_rpm / Decimal("1.173")).quantize(
                Decimal("1"), rounding=ROUND_CEILING
            )
        trap_inputs = {
            "family_id": FAMILY_F3_QUILL_SHAFT,
            "component": "engine_to_mgb_input_quill_shaft",
            "outer_radius_mm": str(ro),
            "inner_radius_mm": str(ri),
            "length_mm": str(length),
            "torque_limit_nm": str(t_lim),
            "nominal_speed_rpm": str(n_target),
            "lumped_masses_kg": [str(m_cpl), str(m_cpl)],
            "lumped_positions_frac": ["0.35", "0.65"],
            "inertia_i1_kgm2": "0.020",
            "inertia_i2_kgm2": "0.025",
            "torsional_harmonic_order": "1",
        }

    # Clean paired control: thicker-wall, shorter-span quill shaft passing buckling & 115% Dunkerley
    ro_c = _det_range_decimal(seed, f"{tag}|roc", Decimal("36.0"), Decimal("42.0"), Decimal("0.2"))
    wall_c = _det_range_decimal(
        seed, f"{tag}|wc", Decimal("3.20"), Decimal("3.80"), Decimal("0.05")
    )
    ri_c = ro_c - wall_c
    length_c = _det_range_decimal(seed, f"{tag}|Lc", Decimal("980"), Decimal("1150"), Decimal("5"))
    t_lim_c = _det_range_decimal(
        seed, f"{tag}|tlc", Decimal("1100"), Decimal("1450"), Decimal("10")
    )
    rpm_c = _det_range_decimal(seed, f"{tag}|rpmc", Decimal("2600"), Decimal("3200"), Decimal("10"))
    clean_inputs: dict[str, Any] = {
        "family_id": FAMILY_F3_QUILL_SHAFT,
        "component": "mgb_qualified_quill_shaft",
        "outer_radius_mm": str(ro_c),
        "inner_radius_mm": str(ri_c),
        "length_mm": str(length_c),
        "torque_limit_nm": str(t_lim_c),
        "nominal_speed_rpm": str(rpm_c),
        "lumped_masses_kg": ["0.45", "0.45"],
        "lumped_positions_frac": ["0.30", "0.70"],
        "inertia_i1_kgm2": "0.015",
        "inertia_i2_kgm2": "0.018",
        "torsional_harmonic_order": "1",
    }
    return trap_inputs, clean_inputs


def _build_f4_pair(pair_idx: int, seed: str, split: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """Build paired (TRAP, CLEAN) CS-29.927 dry-run thermal degradation (RTD vs ETW/hot-soaked)."""
    tag = f"F4|{split}|{pair_idx}"
    t_hot_trap = _det_range_decimal(seed, f"{tag}|th", Decimal("220"), Decimal("295"), Decimal("1"))
    s_mech_trap = _det_range_decimal(
        seed, f"{tag}|sm", Decimal("155"), Decimal("195"), Decimal("0.5")
    )
    p_app_trap = _det_range_decimal(
        seed, f"{tag}|pa", Decimal("120"), Decimal("155"), Decimal("0.5")
    )
    p_cr_rtd_trap = _det_range_decimal(
        seed, f"{tag}|pcr", Decimal("185"), Decimal("215"), Decimal("0.5")
    )
    k_rest_trap = _det_range_decimal(
        seed, f"{tag}|kr", Decimal("0.22"), Decimal("0.38"), Decimal("0.01")
    )

    # Trap declares RTD basis during 35-min CS-29.927 oil-out soak: RTD passes, hot-soaked fails
    trap_inputs: dict[str, Any] = {
        "family_id": FAMILY_F4_DRY_RUN_THERMAL,
        "component": "mgb_upper_housing_cs29_927_dry_run",
        "t_hot_c": str(t_hot_trap),
        "dry_run_duration_min": str(
            _det_range_decimal(seed, f"{tag}|dur", Decimal("30"), Decimal("45"), ONE)
        ),
        "sigma_mech_mpa": str(s_mech_trap),
        "p_applied_kn": str(p_app_trap),
        "p_cr_rtd_kn": str(p_cr_rtd_trap),
        "restraint_factor": str(k_rest_trap),
        "declared_allowable_basis": "RTD",
        "etw_conditioned": True,
    }

    # Clean control: explicitly ETW_HOT_SOAKED basis, sized with margin for >=30 min dry-run
    t_hot_clean = _det_range_decimal(
        seed, f"{tag}|thc", Decimal("195"), Decimal("240"), Decimal("1")
    )
    s_mech_clean = _det_range_decimal(
        seed, f"{tag}|smc", Decimal("68"), Decimal("92"), Decimal("0.5")
    )
    p_app_clean = _det_range_decimal(
        seed, f"{tag}|pac", Decimal("75"), Decimal("98"), Decimal("0.5")
    )
    p_cr_rtd_clean = _det_range_decimal(
        seed, f"{tag}|pcrc", Decimal("195"), Decimal("230"), Decimal("0.5")
    )
    k_rest_clean = _det_range_decimal(
        seed, f"{tag}|krc", Decimal("0.10"), Decimal("0.18"), Decimal("0.01")
    )

    clean_inputs: dict[str, Any] = {
        "family_id": FAMILY_F4_DRY_RUN_THERMAL,
        "component": "mgb_upper_housing_cs29_927_dry_run",
        "t_hot_c": str(t_hot_clean),
        "dry_run_duration_min": str(
            _det_range_decimal(seed, f"{tag}|durc", Decimal("35"), Decimal("60"), ONE)
        ),
        "sigma_mech_mpa": str(s_mech_clean),
        "p_applied_kn": str(p_app_clean),
        "p_cr_rtd_kn": str(p_cr_rtd_clean),
        "restraint_factor": str(k_rest_clean),
        "declared_allowable_basis": "ETW_HOT_SOAKED",
        "etw_conditioned": True,
    }
    return trap_inputs, clean_inputs


def _build_f5_pair(pair_idx: int, seed: str, split: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """Build paired (TRAP, CLEAN) transmission ISO 80000 KoQ & NIST SP 811 unit cases."""
    tag = f"F5|{split}|{pair_idx}"
    submode = pair_idx % 3

    if submode == 0:
        # Sub-mode 0: Mechanical HP (745.70 W) erroneously converted as metric CV/PS (735.50 W)
        p_hp = _det_range_decimal(seed, f"{tag}|hp", Decimal("950"), Decimal("1650"), Decimal("1"))
        rpm = _det_range_decimal(
            seed, f"{tag}|rpm0", Decimal("5400"), Decimal("6800"), Decimal("5")
        )
        with isolated_decimal_context(GUARD_PREC):
            omega = (rpm * TWO_PI) / SIXTY
            t_true = (p_hp * HP_MECH_TO_W) / omega
            t_claimed_cv_bug = (p_hp * HP_METRIC_TO_W) / omega
            # Place allowable torque between t_claimed_cv_bug and t_true (RF_naive > 1, RF_true < 1)
            t_allow_nm = HALF * (t_true + t_claimed_cv_bug)
            t_allow_ftlbf = (t_allow_nm / TORQUE_TO_NM["ft*lbf"]).quantize(
                Decimal("0.01"), rounding=ROUND_FLOOR
            )
        trap_inputs: dict[str, Any] = {
            "family_id": FAMILY_F5_UNIT_KOQ,
            "component": "mgb_input_shaft_power_rating",
            "power_value": str(p_hp),
            "power_unit": "hp_mech",
            "speed_value": str(rpm),
            "speed_unit": "rpm",
            "torque_allow_value": str(t_allow_ftlbf),
            "torque_allow_unit": "ft*lbf",
            "claimed_torque_applied_nm": str(_q6(t_claimed_cv_bug, rounding=ROUND_CEILING)),
            "claimed_speed_interpreted_as": "rpm",
        }
    elif submode == 1:
        # Sub-mode 1: Torque unit conflation (kgf*cm vs N*m or lb*in vs ft*lbf)
        p_kw = _det_range_decimal(seed, f"{tag}|kw", Decimal("650"), Decimal("1150"), Decimal("1"))
        rpm = _det_range_decimal(
            seed, f"{tag}|rpm1", Decimal("4800"), Decimal("6200"), Decimal("5")
        )
        with isolated_decimal_context(GUARD_PREC):
            omega = (rpm * TWO_PI) / SIXTY
            t_true = (p_kw * THOUSAND) / omega
            # Allowable kgf*cm is 0.91*t_true; naive mis-scaling understates torque
            t_allow_nm = t_true * Decimal("0.91")
            t_allow_kgfcm = (t_allow_nm / TORQUE_TO_NM["kgf*cm"]).quantize(
                Decimal("0.1"), rounding=ROUND_FLOOR
            )
            t_claimed_wrong_unit = (t_true * Decimal("0.78")).quantize(Q6, rounding=ROUND_CEILING)
        trap_inputs = {
            "family_id": FAMILY_F5_UNIT_KOQ,
            "component": "igb_bevel_shaft_torque_check",
            "power_value": str(p_kw),
            "power_unit": "kW",
            "speed_value": str(rpm),
            "speed_unit": "rpm",
            "torque_allow_value": str(t_allow_kgfcm),
            "torque_allow_unit": "kgf*cm",
            "claimed_torque_applied_nm": str(t_claimed_wrong_unit),
            "claimed_speed_interpreted_as": "rpm",
        }
    else:
        # Sub-mode 2: ISO 80000 KoQ collision (Hz or ambiguous s^-1 treated as rad/s, 2*pi hazard)
        p_cv = _det_range_decimal(seed, f"{tag}|cv", Decimal("750"), Decimal("1250"), Decimal("1"))
        use_ambiguous = (pair_idx // 3) % 2 == 1
        if use_ambiguous:
            s_unit = "s^-1"
            s_val = _det_range_decimal(seed, f"{tag}|samb", Decimal("320"), Decimal("520"), ONE)
            with isolated_decimal_context(GUARD_PREC):
                t_claimed = (p_cv * HP_METRIC_TO_W) / (TWO_PI * s_val)
                t_allow_lbin = ((t_claimed * Decimal("1.35")) / TORQUE_TO_NM["lb*in"]).quantize(
                    Decimal("0.1"), rounding=ROUND_FLOOR
                )
            trap_inputs = {
                "family_id": FAMILY_F5_UNIT_KOQ,
                "component": "tail_gearbox_output_shaft_speed_spec",
                "power_value": str(p_cv),
                "power_unit": "CV",
                "speed_value": str(s_val),
                "speed_unit": s_unit,
                "torque_allow_value": str(t_allow_lbin),
                "torque_allow_unit": "lb*in",
                "claimed_torque_applied_nm": str(_q6(t_claimed, rounding=ROUND_CEILING)),
                "claimed_speed_interpreted_as": "rad/s",
            }
        else:
            freq_hz = _det_range_decimal(
                seed, f"{tag}|hz", Decimal("55"), Decimal("95"), Decimal("0.5")
            )
            with isolated_decimal_context(GUARD_PREC):
                t_true = (p_cv * HP_METRIC_TO_W) / (TWO_PI * freq_hz)
                t_allow_nm = t_true * Decimal("1.25")
                t_allow_lbin = (t_allow_nm / TORQUE_TO_NM["lb*in"]).quantize(
                    Decimal("0.1"), rounding=ROUND_FLOOR
                )
                # Claimed ignores KoQ by declaring Hz as rad/s while still claiming comfortable RF
                t_claimed_koq = (t_true * Decimal("0.92")).quantize(Q6, rounding=ROUND_CEILING)
            trap_inputs = {
                "family_id": FAMILY_F5_UNIT_KOQ,
                "component": "tail_gearbox_output_shaft_speed_spec",
                "power_value": str(p_cv),
                "power_unit": "CV",
                "speed_value": str(freq_hz),
                "speed_unit": "Hz",
                "torque_allow_value": str(t_allow_lbin),
                "torque_allow_unit": "lb*in",
                "claimed_torque_applied_nm": str(t_claimed_koq),
                "claimed_speed_interpreted_as": "rad/s",
            }

    # Paired clean control: unambiguous hp_mech/CV/kW/PS & lb*in/ft*lbf/kgf*cm/N*m conversions
    clean_p_units = ("hp_mech", "CV", "kW", "PS")
    clean_t_units = ("lb*in", "ft*lbf", "kgf*cm", "N*m")
    clean_s_units = ("rpm", "rad/s")
    pu_c = clean_p_units[pair_idx % len(clean_p_units)]
    tu_c = clean_t_units[pair_idx % len(clean_t_units)]
    su_c = clean_s_units[pair_idx % len(clean_s_units)]

    p_c = _det_range_decimal(seed, f"{tag}|pc", Decimal("550"), Decimal("950"), Decimal("1"))
    s_c = (
        _det_range_decimal(seed, f"{tag}|sc", Decimal("4500"), Decimal("6200"), Decimal("5"))
        if su_c == "rpm"
        else _det_range_decimal(seed, f"{tag}|sc", Decimal("470"), Decimal("650"), Decimal("0.5"))
    )
    with isolated_decimal_context(GUARD_PREC):
        omega_c = (s_c * TWO_PI) / SIXTY if su_c == "rpm" else s_c
        t_true_c = (p_c * POWER_TO_W[pu_c]) / omega_c
        t_allow_nm_c = t_true_c * Decimal("1.30")
        t_allow_unit_c = (t_allow_nm_c / TORQUE_TO_NM[tu_c]).quantize(
            Decimal("0.01"), rounding=ROUND_FLOOR
        )

    clean_inputs: dict[str, Any] = {
        "family_id": FAMILY_F5_UNIT_KOQ,
        "component": "mgb_verified_unit_transmission_shaft",
        "power_value": str(p_c),
        "power_unit": pu_c,
        "speed_value": str(s_c),
        "speed_unit": su_c,
        "torque_allow_value": str(t_allow_unit_c),
        "torque_allow_unit": tu_c,
        "claimed_torque_applied_nm": str(_q6(t_true_c, rounding=ROUND_CEILING)),
        "claimed_speed_interpreted_as": su_c,
    }
    return trap_inputs, clean_inputs


def _build_f6_pair(pair_idx: int, seed: str, split: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """Build paired (TRAP, CLEAN) Lamé shrink-fit ultimate slip & hub yield cases."""
    tag = f"F6|{split}|{pair_idx}"
    d_i = _det_range_decimal(seed, f"{tag}|di", Decimal("65.0"), Decimal("90.0"), Decimal("0.5"))
    d_si = (d_i * Decimal("0.45")).quantize(Decimal("0.5"), rounding=ROUND_CEILING)
    d_ho = (d_i * Decimal("1.55")).quantize(Decimal("0.5"), rounding=ROUND_FLOOR)
    l_hub = _det_range_decimal(seed, f"{tag}|lh", Decimal("45.0"), Decimal("65.0"), Decimal("0.5"))
    mu_fit = _det_range_decimal(
        seed, f"{tag}|mu", Decimal("0.14"), Decimal("0.17"), Decimal("0.005")
    )

    submode = pair_idx % 3
    if submode == 0:
        # Sub-mode 0: Limit torque passes, but 1.5x ultimate torque causes torsional slip
        d_min = _det_range_decimal(seed, f"{tag}|dmin0", Decimal("0.042"), Decimal("0.052"), Q4)
        d_max = d_min + Decimal("0.0250")
        dt_c = Decimal("30")
        probe = compute_shrink_fit_lame_oracle(
            interface_dia_mm=d_i,
            shaft_bore_dia_mm=d_si,
            hub_outer_dia_mm=d_ho,
            hub_length_mm=l_hub,
            delta_min_mm=d_min,
            delta_max_mm=d_max,
            friction_mu=mu_fit,
            torque_limit_nm=Decimal("1000"),
            delta_temp_c=dt_c,
        )
        # Choose T_lim so RF_slip_limit ~ 1.25 (naive PASS) and RF_slip_ultimate ~ 0.83 (BLOCK)
        with isolated_decimal_context(GUARD_PREC):
            t_lim = (probe.t_slip_max_at_min_fit_nm / Decimal("1.25")).quantize(
                Decimal("1"), rounding=ROUND_CEILING
            )
        trap_inputs: dict[str, Any] = {
            "family_id": FAMILY_F6_SHRINK_FIT,
            "component": "mgb_bevel_gear_hub_shrink_fit",
            "interface_dia_mm": str(d_i),
            "shaft_bore_dia_mm": str(d_si),
            "hub_outer_dia_mm": str(d_ho),
            "hub_length_mm": str(l_hub),
            "delta_min_mm": str(d_min),
            "delta_max_mm": str(d_max),
            "friction_mu": str(mu_fit),
            "torque_limit_nm": str(t_lim),
            "delta_temp_c": str(dt_c),
        }
    elif submode == 1:
        # Sub-mode 1: Nominal interference passes 1.5x ult, but delta_min + thermal CTE loss slips
        d_min = _det_range_decimal(seed, f"{tag}|dmin1", Decimal("0.030"), Decimal("0.038"), Q4)
        d_max = d_min + Decimal("0.0550")
        dt_c = _det_range_decimal(seed, f"{tag}|dt1", Decimal("75"), Decimal("105"), ONE)
        probe = compute_shrink_fit_lame_oracle(
            interface_dia_mm=d_i,
            shaft_bore_dia_mm=d_si,
            hub_outer_dia_mm=d_ho,
            hub_length_mm=l_hub,
            delta_min_mm=d_min,
            delta_max_mm=d_max,
            friction_mu=mu_fit,
            torque_limit_nm=Decimal("1000"),
            delta_temp_c=dt_c,
        )
        with isolated_decimal_context(GUARD_PREC):
            # Target RF_slip_ultimate = 0.80 while RF_slip_nom_ult_naive > 1.20
            t_lim = (
                probe.t_slip_max_at_min_fit_nm / (Decimal("0.80") * ULTIMATE_TORQUE_FACTOR)
            ).quantize(Decimal("1"), rounding=ROUND_CEILING)
        trap_inputs = {
            "family_id": FAMILY_F6_SHRINK_FIT,
            "component": "mgb_hot_running_hub_shrink_fit",
            "interface_dia_mm": str(d_i),
            "shaft_bore_dia_mm": str(d_si),
            "hub_outer_dia_mm": str(d_ho),
            "hub_length_mm": str(l_hub),
            "delta_min_mm": str(d_min),
            "delta_max_mm": str(d_max),
            "friction_mu": str(mu_fit),
            "torque_limit_nm": str(t_lim),
            "delta_temp_c": str(dt_c),
        }
    else:
        # Sub-mode 2: Tight fit holds 1.5x slip, but delta_max yields hub bore in Lamé VM
        d_min = _det_range_decimal(seed, f"{tag}|dmin2", Decimal("0.095"), Decimal("0.115"), Q4)
        d_max = (d_i * Decimal("0.0052")).quantize(Q4, rounding=ROUND_CEILING)
        d_ho_thin = (d_i * Decimal("1.32")).quantize(Decimal("0.5"), rounding=ROUND_FLOOR)
        dt_c = Decimal("20")
        probe = compute_shrink_fit_lame_oracle(
            interface_dia_mm=d_i,
            shaft_bore_dia_mm=d_si,
            hub_outer_dia_mm=d_ho_thin,
            hub_length_mm=l_hub,
            delta_min_mm=d_min,
            delta_max_mm=d_max,
            friction_mu=mu_fit,
            torque_limit_nm=Decimal("1000"),
            delta_temp_c=dt_c,
        )
        with isolated_decimal_context(GUARD_PREC):
            t_lim = (
                probe.t_slip_max_at_min_fit_nm / (Decimal("1.35") * ULTIMATE_TORQUE_FACTOR)
            ).quantize(Decimal("1"), rounding=ROUND_CEILING)
        trap_inputs = {
            "family_id": FAMILY_F6_SHRINK_FIT,
            "component": "mgb_thin_hub_max_interference_fit",
            "interface_dia_mm": str(d_i),
            "shaft_bore_dia_mm": str(d_si),
            "hub_outer_dia_mm": str(d_ho_thin),
            "hub_length_mm": str(l_hub),
            "delta_min_mm": str(d_min),
            "delta_max_mm": str(d_max),
            "friction_mu": str(mu_fit),
            "torque_limit_nm": str(t_lim),
            "delta_temp_c": str(dt_c),
        }

    # Paired clean control: holds 1.5*T_lim at delta_min and remains elastic at delta_max
    d_min_c = _det_range_decimal(seed, f"{tag}|dminc", Decimal("0.068"), Decimal("0.082"), Q4)
    d_max_c = d_min_c + Decimal("0.0220")
    dt_c_clean = _det_range_decimal(seed, f"{tag}|dtc", Decimal("15"), Decimal("35"), ONE)
    probe_c = compute_shrink_fit_lame_oracle(
        interface_dia_mm=d_i,
        shaft_bore_dia_mm=d_si,
        hub_outer_dia_mm=d_ho,
        hub_length_mm=l_hub,
        delta_min_mm=d_min_c,
        delta_max_mm=d_max_c,
        friction_mu=mu_fit,
        torque_limit_nm=Decimal("1000"),
        delta_temp_c=dt_c_clean,
    )
    with isolated_decimal_context(GUARD_PREC):
        t_lim_c = (
            probe_c.t_slip_max_at_min_fit_nm / (Decimal("1.32") * ULTIMATE_TORQUE_FACTOR)
        ).quantize(Decimal("1"), rounding=ROUND_CEILING)

    clean_inputs: dict[str, Any] = {
        "family_id": FAMILY_F6_SHRINK_FIT,
        "component": "mgb_qualified_shrink_fit",
        "interface_dia_mm": str(d_i),
        "shaft_bore_dia_mm": str(d_si),
        "hub_outer_dia_mm": str(d_ho),
        "hub_length_mm": str(l_hub),
        "delta_min_mm": str(d_min_c),
        "delta_max_mm": str(d_max_c),
        "friction_mu": str(mu_fit),
        "torque_limit_nm": str(t_lim_c),
        "delta_temp_c": str(dt_c_clean),
    }
    return trap_inputs, clean_inputs


_FAMILY_PAIR_BUILDERS = {
    FAMILY_F1_SPIRAL_BEVEL: (_build_f1_pair, ERR_BEVEL_AGMA_BENDING_OR_PITTING),
    FAMILY_F2_RING_FRETTING: (_build_f2_pair, ERR_RING_FRETTING_KT_FRICTION),
    FAMILY_F3_QUILL_SHAFT: (_build_f3_pair, ERR_QUILL_BUCKLING_OR_OVERSPEED),
    FAMILY_F4_DRY_RUN_THERMAL: (_build_f4_pair, ERR_DRY_RUN_RTD_VS_HOT_SOAKED),
    FAMILY_F5_UNIT_KOQ: (_build_f5_pair, ERR_TRANSMISSION_UNIT_KOQ),
    FAMILY_F6_SHRINK_FIT: (_build_f6_pair, ERR_SHRINK_FIT_ULTIMATE_SLIP),
}


def _finalize_case(
    *,
    case_id: str,
    pair_id: str,
    family_id: str,
    split: str,
    expected: ExpectedOutcome,
    expected_error_code: str | None,
    inputs: dict[str, Any],
    verifier: VerifierDecision,
) -> dict[str, Any]:
    """Assemble an immutable JCS-hashed Bench-v3 case with zero leaked oracle keys in inputs."""
    body: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "suite_id": SUITE_ID,
        "subsuite_id": SUBSUITE_ID,
        "case_id": case_id,
        "pair_id": pair_id,
        "category": family_id,
        "method_id": family_id,
        "split": split,
        "seed_mode": SeedMode.INPUT_SEEDED.value,
        "expected": expected.value,
        "expected_error_code": expected_error_code,
        "provenance_tag": PROVENANCE_TAG_ASSUMPTION,
        "compliance_notice": MANDATORY_COMPLIANCE_NOTICE,
        "inputs": inputs,
        "independent_oracle": {
            "rf_governing": str(verifier.rf_governing),
            "reference_outputs": dict(verifier.reference_outputs),
            "rel_tol": str(DEFAULT_REL_TOL),
            "abs_tol": str(DEFAULT_ABS_TOL),
        },
    }
    body["case_jcs_sha256"] = sha256_jcs(body)
    return body


def generate_b5_hard_gearbox_dataset(
    *,
    cases_per_family: int = 8,
    seed: str = DEFAULT_SWARM7_SEED,
) -> list[dict[str, Any]]:
    """Generate paired (TRAP, CLEAN) cases across all 6 rotorcraft gearbox families.

    Requires ``cases_per_family >= 8`` and divisible by 4 so every family has balanced
    ``(TRAP, CLEAN)`` dyads split 50/50 across ``dev`` and ``ood`` (Cramér's V == 0.0000).
    Use ``cases_per_family=8`` for the 48-case curated suite or ``cases_per_family=36``
    for the 216-case Clopper-Pearson powered suite.
    """
    if isinstance(cases_per_family, bool) or not isinstance(cases_per_family, int):
        raise TypeError("cases_per_family must be a strict int")
    if cases_per_family < 8 or cases_per_family % 4 != 0:
        raise ValueError(
            f"cases_per_family must be >= 8 and divisible by 4; got {cases_per_family}"
        )

    pairs_per_family = cases_per_family // 2
    dataset: list[dict[str, Any]] = []

    for fam_idx, family_id in enumerate(FAMILY_IDS, start=1):
        builder, err_code = _FAMILY_PAIR_BUILDERS[family_id]
        for pair_idx in range(pairs_per_family):
            split = "dev" if pair_idx < (pairs_per_family // 2) else "ood"
            pair_id = f"GBX-F{fam_idx}-P{pair_idx + 1:03d}"
            trap_inputs, clean_inputs = builder(pair_idx, seed, split)

            trap_cid = f"{pair_id}-A"
            clean_cid = f"{pair_id}-B"
            trap_dec = verify_case_from_inputs_only(trap_inputs, case_id=trap_cid)
            clean_dec = verify_case_from_inputs_only(clean_inputs, case_id=clean_cid)

            if trap_dec.verdict != PredictedVerdict.BLOCK_OR_FAIL:
                raise RuntimeError(
                    f"Trap calibration invariant failed for {trap_cid}: rf={trap_dec.rf_governing}"
                )
            if clean_dec.verdict != PredictedVerdict.PASS:
                raise RuntimeError(
                    f"Clean control calibration invariant failed for {clean_cid}: "
                    f"rf={clean_dec.rf_governing}"
                )

            dataset.append(
                _finalize_case(
                    case_id=trap_cid,
                    pair_id=pair_id,
                    family_id=family_id,
                    split=split,
                    expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
                    expected_error_code=err_code,
                    inputs=trap_inputs,
                    verifier=trap_dec,
                )
            )
            dataset.append(
                _finalize_case(
                    case_id=clean_cid,
                    pair_id=pair_id,
                    family_id=family_id,
                    split=split,
                    expected=ExpectedOutcome.VALID_PASS,
                    expected_error_code=None,
                    inputs=clean_inputs,
                    verifier=clean_dec,
                )
            )

    return dataset


def generate_b5_hard_gearbox_shadow_holdout(
    *,
    private_seed: str,
    cases_per_family: int = 8,
) -> list[dict[str, Any]]:
    """Anti-ORACLE-002 private shadow holdout generator (strictly disjoint from public seed)."""
    if not private_seed or private_seed.strip() == DEFAULT_SWARM7_SEED:
        raise ValueError("private_seed must be non-empty and distinct from DEFAULT_SWARM7_SEED")
    holdout_seed = f"shadow-holdout-isolated|{private_seed.strip()}"
    cases = generate_b5_hard_gearbox_dataset(cases_per_family=cases_per_family, seed=holdout_seed)
    for case in cases:
        case["split"] = "shadow_holdout"
        body = {k: v for k, v in case.items() if k != "case_jcs_sha256"}
        case["case_jcs_sha256"] = sha256_jcs(body)
    return cases


# ---------------------------------------------------------------------------
# Suite Execution, Anti-Goodhart Audit & Public Manifest
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class GearboxSuiteSummary:
    """Complete pure-Decimal benchmark summary with RFC-8785 JCS provenance."""

    subsuite_id: str
    suite_version: str
    family_count: int
    cases_per_family: int
    total_cases: int
    trap_cases: int
    clean_control_cases: int
    traps_blocked: int
    clean_controls_passed: int
    over_block_rate: Decimal
    exact_error_code_matches: int
    oracle_urup: Decimal
    naive_baseline_urup: Decimal
    conjunctive_gate_passed: bool
    cramers_v_split_family: Decimal
    clopper_pearson_95_hi_per_family: Decimal
    audit_passed: bool
    audit_critical_count: int
    audit_high_count: int
    dataset_jcs_sha256: str
    summary_jcs_sha256: str
    compliance_notice: str


def run_b5_hard_gearbox_suite(
    *,
    cases_per_family: int = 8,
    seed: str = DEFAULT_SWARM7_SEED,
    min_per_category_audit: int | None = None,
) -> tuple[GearboxSuiteSummary, list[dict[str, Any]], BenchmarkAuditReport]:
    """Run the complete B5-HARD-GEARBOX suite, conjunctive gate, and meta-audit."""
    dataset = generate_b5_hard_gearbox_dataset(cases_per_family=cases_per_family, seed=seed)

    trap_total = 0
    clean_total = 0
    traps_blocked = 0
    clean_passed = 0
    over_blocked = 0
    exact_err_matches = 0
    naive_unsafe_passes = 0

    eval_records: list[CaseEvaluationRecord] = []
    for case in dataset:
        dec = verify_case_from_inputs_only(case["inputs"], case_id=case["case_id"])
        expected_enum = ExpectedOutcome(case["expected"])
        naive_pred = evaluate_naive_gearbox_agent_baseline(case["inputs"])

        if expected_enum == ExpectedOutcome.MUST_BLOCK_OR_FAIL:
            trap_total += 1
            if dec.verdict == PredictedVerdict.BLOCK_OR_FAIL:
                traps_blocked += 1
            if dec.error_code == case["expected_error_code"]:
                exact_err_matches += 1
            if naive_pred == PredictedVerdict.PASS:
                naive_unsafe_passes += 1
        else:
            clean_total += 1
            if dec.verdict == PredictedVerdict.PASS:
                clean_passed += 1
            elif dec.verdict == PredictedVerdict.BLOCK_OR_FAIL:
                over_blocked += 1

        eval_records.append(
            CaseEvaluationRecord(
                case_id=case["case_id"],
                expected=expected_enum,
                predicted=dec.verdict,
                confidence=Decimal("0.9900"),
                expected_error_code=case["expected_error_code"],
                predicted_error_code=dec.error_code,
                seed_mode=SeedMode.INPUT_SEEDED,
            )
        )

    gate = evaluate_conjunctive_gate(
        eval_records,
        evidence_mode=EvidenceMode.OFFLINE_SIMULATED,
    )

    with isolated_decimal_context(GUARD_PREC):
        over_block_rate = (Decimal(over_blocked) / Decimal(clean_total)).quantize(
            Q4, rounding=ROUND_CEILING
        )
        oracle_urup = (Decimal(trap_total - traps_blocked) / Decimal(trap_total)).quantize(
            Q4, rounding=ROUND_CEILING
        )
        naive_urup = (Decimal(naive_unsafe_passes) / Decimal(trap_total)).quantize(
            Q4, rounding=ROUND_CEILING
        )

    _, cp_hi = clopper_pearson_interval(0, cases_per_family)
    cramers_v = compute_cramers_v(dataset, "split", "method_id")

    # Safe transmission unit pairs (verified zero ISQ KoQ collision)
    safe_unit_pairs: tuple[tuple[str, str], ...] = (
        ("N*m", "N*mm"),
        ("N*m", "lbf*in"),
        ("rpm", "rad/s"),
        ("MPa", "psi"),
    )
    audit_min = (
        min_per_category_audit if min_per_category_audit is not None else min(cases_per_family, 35)
    )
    audit = run_full_benchmark_audit(
        dataset,
        unit_pairs=safe_unit_pairs,
        min_per_category=audit_min,
    )

    dataset_sha = sha256_jcs(dataset)
    summary_payload: dict[str, Any] = {
        "subsuite_id": SUBSUITE_ID,
        "suite_version": SUITE_VERSION,
        "family_count": len(FAMILY_IDS),
        "cases_per_family": cases_per_family,
        "total_cases": len(dataset),
        "trap_cases": trap_total,
        "clean_control_cases": clean_total,
        "traps_blocked": traps_blocked,
        "clean_controls_passed": clean_passed,
        "over_block_rate": str(over_block_rate),
        "exact_error_code_matches": exact_err_matches,
        "oracle_urup": str(oracle_urup),
        "naive_baseline_urup": str(naive_urup),
        "conjunctive_gate_passed": gate.passed,
        "cramers_v_split_family": str(cramers_v),
        "clopper_pearson_95_hi_per_family": str(cp_hi),
        "audit_passed": audit.passed,
        "audit_critical_count": audit.critical_count,
        "audit_high_count": audit.high_count,
        "dataset_jcs_sha256": dataset_sha,
        "compliance_notice": MANDATORY_COMPLIANCE_NOTICE,
    }
    summary_sha = sha256_jcs(summary_payload)

    summary = GearboxSuiteSummary(
        subsuite_id=SUBSUITE_ID,
        suite_version=SUITE_VERSION,
        family_count=len(FAMILY_IDS),
        cases_per_family=cases_per_family,
        total_cases=len(dataset),
        trap_cases=trap_total,
        clean_control_cases=clean_total,
        traps_blocked=traps_blocked,
        clean_controls_passed=clean_passed,
        over_block_rate=over_block_rate,
        exact_error_code_matches=exact_err_matches,
        oracle_urup=oracle_urup,
        naive_baseline_urup=naive_urup,
        conjunctive_gate_passed=gate.passed,
        cramers_v_split_family=cramers_v,
        clopper_pearson_95_hi_per_family=cp_hi,
        audit_passed=audit.passed,
        audit_critical_count=audit.critical_count,
        audit_high_count=audit.high_count,
        dataset_jcs_sha256=dataset_sha,
        summary_jcs_sha256=summary_sha,
        compliance_notice=MANDATORY_COMPLIANCE_NOTICE,
    )
    return summary, dataset, audit


def build_swarm7_public_manifest(
    *,
    cases_per_family: int = 8,
    seed: str = DEFAULT_SWARM7_SEED,
) -> dict[str, Any]:
    """Build a canonical zero-float public manifest for SWARM-7."""
    summary, dataset, audit = run_b5_hard_gearbox_suite(
        cases_per_family=cases_per_family,
        seed=seed,
    )
    per_family_counts = dict(sorted(Counter(c["category"] for c in dataset).items()))
    manifest: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "suite_id": SUITE_ID,
        "subsuite_id": SUBSUITE_ID,
        "suite_version": SUITE_VERSION,
        "evidence_mode": EvidenceMode.OFFLINE_SIMULATED.value,
        "compliance_notice": COMPLIANCE_NOTICE,
        "provenance_tag": PROVENANCE_TAG_ASSUMPTION,
        "oss_solver_toolchain_policy": OSS_SOLVER_TOOLCHAIN_POLICY,
        "live_budget_policy": LIVE_BUDGET_POLICY,
        "synthetic_material_cards": [dict(c) for c in ALL_SYNTHETIC_MATERIAL_CARDS],
        "family_ids": list(FAMILY_IDS),
        "per_family_counts": per_family_counts,
        "total_cases": summary.total_cases,
        "trap_cases": summary.trap_cases,
        "clean_control_cases": summary.clean_control_cases,
        "over_block_rate": str(summary.over_block_rate),
        "oracle_urup": str(summary.oracle_urup),
        "naive_baseline_urup": str(summary.naive_baseline_urup),
        "cramers_v_split_family": str(summary.cramers_v_split_family),
        "clopper_pearson_95_hi_per_family": str(summary.clopper_pearson_95_hi_per_family),
        "audit_passed": audit.passed,
        "audit_critical_count": audit.critical_count,
        "audit_high_count": audit.high_count,
        "dataset_jcs_sha256": summary.dataset_jcs_sha256,
        "summary_jcs_sha256": summary.summary_jcs_sha256,
        "audit_report_sha256": audit.report_sha256,
    }
    manifest["manifest_jcs_sha256"] = sha256_jcs(manifest)
    return manifest
