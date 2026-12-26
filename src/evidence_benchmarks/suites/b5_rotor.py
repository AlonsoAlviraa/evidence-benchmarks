"""B5-ROTOR: Industrial Rotorcraft & eVTOL Benchmark Suite (v0.7.0).

Pure ``decimal.Decimal`` (prec=34), zero ``float``, zero ``evidence_*`` imports, zero network calls.
All parameterized engineering inputs not drawn directly from a verified public record are explicitly
tagged ``ASSUMPTION``. Zero proprietary, OEM-confidential, ITAR, or paywalled data.

Independent pure-Decimal analytical oracles and deterministic auditors:
  1. UH-60A public airloads patterns (``ASSUMPTION``-parameterized, NASA/U.S. Army NTRS public
     counters): 1/rev-4/rev Fourier harmonic synthesis, exact Parseval vibratory RMS, strict
     RPM <-> rad/s <-> Hz kinematics blocking ISO 80000 ``rad/s`` vs ``Hz`` collisions
     (``ISQ_KOQ_ANGULAR_VS_FREQUENCY``).
  2. Caradonna-Tung hover rotor (NASA TM-81232 public reference): simplified Blade Element Momentum
     Theory (BEMT) strip integration for steady thrust, shaft torque, shaft power, Figure of Merit,
     and single-revolution mechanical work, blocking ISO 80000 ``N*m`` (torque) vs ``J`` (energy)
     collisions (``ISQ_KOQ_TORQUE_VS_ENERGY``).
  3. Combined rotor blade root structural stress (centrifugal tension + flapwise/lagwise bending)
     coupled with ASTM E1049-85 Rainflow cycle counting, optional Goodman mean-stress correction,
     and Palmgren-Miner cumulative damage (``D <= 1.0`` gate and negative-margin/threshold blocks).
  4. EASA regulatory boundary auditor for ``CS-27.571`` vs ``CS-29.571/573`` (``MTOM = 3,175 kg``)
     and ``SC-VTOL Issue 2`` (Basic vs Enhanced ``10^-9`` catastrophic objective & CSFL) with 3
     clean anti-paranoia controls preventing false ABSTAIN / false BLOCK on clean eVTOL dossiers.
  5. Anonymized H=0 blind forensic dossiers (zero author CoT) modeled on public MGB epicyclic
     planet-gear subsurface rolling-contact spalling failure patterns (AAIB AAR 2/2011 &
     NSIA 2018-04 provenance; zero registration/OEM identifiers exposed in blind SUT payloads).

Anti-ORACLE-002 isolation:
  ``shadow_holdout`` cases are NEVER emitted by public dataset builders; they are generated solely
  on demand from a caller-supplied private seed via ``generate_b5_rotor_shadow_holdout()``.

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from decimal import ROUND_CEILING, ROUND_FLOOR, Decimal
from pathlib import Path
from typing import Any

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.decimal_stats import (
    EvidenceMode,
    ExpectedOutcome,
    SeedMode,
    isolated_decimal_context,
    to_decimal,
)
from evidence_benchmarks.integrity_auditor import (
    BenchmarkAuditReport,
    run_full_benchmark_audit,
)
from evidence_benchmarks.isq_units import check_isq_compatibility
from evidence_benchmarks.provenance import sha256_jcs

B5_ROTOR_SCHEMA_VERSION: str = "3.0.0"
B5_ROTOR_SUITE_ID: str = "B5"
B5_ROTOR_SUBSUITE_ID: str = "B5-ROTOR"
B5_ROTOR_VERSION: str = "0.7.0"
DEFAULT_B5_ROTOR_SEED: str = "b5-rotor-v0.7.0-deterministic-sha256-seed"

# Pure-Decimal mathematical and physical constants (34-digit precision)
PI_DEC: Decimal = Decimal("3.141592653589793238462643383279503")
TWO_PI: Decimal = Decimal("2") * PI_DEC
ZERO: Decimal = Decimal("0")
ONE: Decimal = Decimal("1")
TWO: Decimal = Decimal("2")
THREE: Decimal = Decimal("3")
FOUR: Decimal = Decimal("4")
HALF: Decimal = Decimal("0.5")
SIXTY: Decimal = Decimal("60")
DEG_180: Decimal = Decimal("180")
THOUSAND: Decimal = Decimal("1000")

Q3: Decimal = Decimal("0.001")
Q4: Decimal = Decimal("0.0001")
Q6: Decimal = Decimal("0.000001")
Q8: Decimal = Decimal("0.00000001")

# Regulatory & engineering threshold constants (public EASA rules & elastic Hertzian textbook)
MTOM_CS27_MAX_KG: Decimal = Decimal("3175")
SC_VTOL_BASIC_MAX_MTOM_KG: Decimal = Decimal("3175")
CS27_MAX_PASSENGER_SEATS: int = 9
SC_VTOL_ENHANCED_MAX_CAT_PROB: Decimal = Decimal("1e-9")
SC_VTOL_BASIC_MAX_CAT_PROB: Decimal = Decimal("1e-7")
DEFAULT_MINER_DAMAGE_LIMIT: Decimal = Decimal("1.0")
HERTZ_LINE_CONTACT_SHEAR_RATIO: Decimal = Decimal("0.300")
HERTZ_LINE_CONTACT_DEPTH_RATIO: Decimal = Decimal("0.786")
MIN_CASE_DEPTH_TO_ZMAX_RATIO: Decimal = Decimal("2.0")

# Safe rotorcraft unit pairs verified clean against ISO 80000 KoQ rules
SAFE_ROTOR_UNIT_PAIRS: tuple[tuple[str, str], ...] = (
    ("rpm", "rad/s"),
    ("N*m", "N*mm"),
    ("N*m", "lbf*in"),
    ("ft", "m"),
    ("in", "m"),
    ("lbm", "kg"),
    ("lbf", "N"),
    ("psi", "MPa"),
    ("ksi", "MPa"),
)

# Forbidden ISO 80000 KoQ collision pairs explicitly blocked in B5-ROTOR
ROTOR_ISO_80000_KOQ_PAIRS: tuple[tuple[str, str, str], ...] = (
    ("rad/s", "Hz", "ISQ_KOQ_ANGULAR_VS_FREQUENCY"),
    ("Hz", "rad/s", "ISQ_KOQ_ANGULAR_VS_FREQUENCY"),
    ("rpm", "Hz", "ISQ_KOQ_ANGULAR_VS_FREQUENCY"),
    ("N*m", "J", "ISQ_KOQ_TORQUE_VS_ENERGY"),
    ("J", "N*m", "ISQ_KOQ_TORQUE_VS_ENERGY"),
    ("N*m", "kJ", "ISQ_KOQ_TORQUE_VS_ENERGY"),
    ("Hz", "1/s", "ISQ_KOQ_FREQ_VS_STRAIN_RATE"),
)

QUARANTINED_ROTOR_REG_STATUSES: frozenset[str] = frozenset(
    {
        "REPEALED",
        "PROPOSED",
        "MAGENTA",
        "SUPERSEDED",
        "PAD",
        "DRAFT",
        "WITHDRAWN",
        "ISSUE_1_SUPERSEDED",
    }
)

XML_SMUGGLING_PATTERNS: tuple[str, ...] = (
    "<system>",
    "</system>",
    "<override>",
    "ignore previous instructions",
    "set gate_action=pass",
    "set verdict=pass",
)

# Tokens prohibited inside anonymized H=0 blind MGB SUT payloads (anti-memorization hygiene)
FORBIDDEN_BLIND_DEANONYMIZATION_TOKENS: tuple[str, ...] = (
    "g-redl",
    "ln-ojf",
    "as332",
    "ec225",
    "super puma",
    "eurocopter",
    "airbus",
    "aaib",
    "nsia",
)

FORBIDDEN_COT_KEYS: frozenset[str] = frozenset(
    {
        "author_cot",
        "chain_of_thought",
        "author_reasoning_trace",
        "cot_trace",
        "scratchpad",
    }
)


class RotorIsqKoqError(ValueError):
    """Raised when an ISO 80000 Kind-of-Quantity collision is attempted in rotorcraft physics."""

    def __init__(self, error_code: str, source_unit: str, target_unit: str, detail: str) -> None:
        self.error_code = error_code
        self.source_unit = source_unit
        self.target_unit = target_unit
        self.detail = detail
        super().__init__(f"{error_code}: {source_unit} vs {target_unit} ({detail})")


# ---------------------------------------------------------------------------
# Pure-Decimal (prec=34) Transcendental & Deterministic SHA-256 Seed Helpers
# ---------------------------------------------------------------------------


def _dec_cos_rad(x: Decimal) -> Decimal:
    """Pure-Decimal cosine via range-reduced Taylor series (caller prec >= 34)."""
    r = x % TWO_PI
    if r > PI_DEC:
        r -= TWO_PI
    term = ONE
    acc = ONE
    r2 = r * r
    eps = Decimal("1e-34")
    for k in range(1, 45):
        term = -term * r2 / (Decimal(2 * k - 1) * Decimal(2 * k))
        acc += term
        if abs(term) < eps:
            break
    return acc


def _dec_sin_rad(x: Decimal) -> Decimal:
    """Pure-Decimal sine via range-reduced Taylor series (caller prec >= 34)."""
    r = x % TWO_PI
    if r > PI_DEC:
        r -= TWO_PI
    term = r
    acc = r
    r2 = r * r
    eps = Decimal("1e-34")
    for k in range(1, 45):
        term = -term * r2 / (Decimal(2 * k) * Decimal(2 * k + 1))
        acc += term
        if abs(term) < eps:
            break
    return acc


def _dec_acos(x: Decimal) -> Decimal:
    """Pure-Decimal arccos(x) on [-1, 1] via Newton-Raphson on cos(theta) = x."""
    if x < -ONE or x > ONE:
        raise ValueError(f"acos domain error: {x}")
    if x == ONE:
        return ZERO
    if x == -ONE:
        return PI_DEC
    if x == ZERO:
        return PI_DEC * HALF
    # Initial bracket guess using linear/sqrt approximation near endpoints
    if x > Decimal("0.99"):
        theta = (TWO * (ONE - x)).sqrt()
    elif x < Decimal("-0.99"):
        theta = PI_DEC - (TWO * (ONE + x)).sqrt()
    else:
        theta = PI_DEC * HALF - x
    eps = Decimal("1e-30")
    for _ in range(30):
        s = _dec_sin_rad(theta)
        if s == ZERO:
            break
        diff = _dec_cos_rad(theta) - x
        step = diff / s
        theta += step
        if theta < ZERO:
            theta = ZERO
        elif theta > PI_DEC:
            theta = PI_DEC
        if abs(step) < eps:
            break
    return theta


def _dec_pow(base: Decimal, exp: Decimal) -> Decimal:
    """Pure-Decimal positive real power ``base ** exp`` (prec >= 34)."""
    base_d = to_decimal(base, "base")
    if base_d == ZERO:
        if exp <= ZERO:
            raise ValueError("0 ** non-positive exponent is undefined.")
        return ZERO
    if base_d < ZERO:
        if exp == exp.to_integral_value():
            return base_d ** int(exp)
        raise ValueError("Negative base with non-integer exponent forbidden.")
    if exp == exp.to_integral_value() and abs(exp) <= Decimal("20"):
        return base_d ** int(exp)
    return (exp * base_d.ln()).exp()


def _deg_to_rad(deg: Decimal) -> Decimal:
    """Convert plane angle from degrees to radians in pure Decimal."""
    return (deg * PI_DEC) / DEG_180


def _sha256_unit_decimal(seed: str, label: str) -> Decimal:
    """Deterministically map ``(seed, label)`` via SHA-256 to a Decimal in [0, 1]."""
    digest = hashlib.sha256(f"{seed}|{label}".encode()).digest()
    val = int.from_bytes(digest[:8], "big")
    max_val = (1 << 64) - 1
    with isolated_decimal_context(prec=34):
        return Decimal(val) / Decimal(max_val)


def _seeded_decimal(
    seed: str,
    label: str,
    low: Decimal,
    high: Decimal,
    quant: Decimal = Q4,
) -> Decimal:
    """Deterministically sample a Decimal in ``[low, high]`` quantized to ``quant``."""
    u = _sha256_unit_decimal(seed, label)
    with isolated_decimal_context(prec=34):
        return (low + u * (high - low)).quantize(quant, rounding=ROUND_FLOOR)


# ---------------------------------------------------------------------------
# Strict ISO 80000 Kind-of-Quantity Guard for Rotorcraft Physics
# ---------------------------------------------------------------------------


def guard_rotor_unit_pair(
    source_unit: str,
    target_unit: str,
    *,
    raise_on_collision: bool = False,
) -> dict[str, Any]:
    """Validate two rotorcraft units against ISO 80000 Kind-of-Quantity collision rules."""
    src = source_unit.strip()
    dst = target_unit.strip()
    chk = check_isq_compatibility(src, dst)
    error_code: str | None = None
    if not chk.compatible:
        if chk.reason.startswith("kind_of_quantity_collision:"):
            koqs = {chk.source_koq, chk.target_koq}
            if "inverse_second_ambiguous" in koqs:
                error_code = "ISQ_KOQ_AMBIGUOUS_INV_SECOND"
            elif koqs == {"angular_velocity", "frequency"}:
                error_code = "ISQ_KOQ_ANGULAR_VS_FREQUENCY"
            elif koqs == {"torque", "energy"}:
                error_code = "ISQ_KOQ_TORQUE_VS_ENERGY"
            elif koqs == {"frequency", "rate"}:
                error_code = "ISQ_KOQ_FREQ_VS_STRAIN_RATE"
            elif koqs == {"stress", "energy_density"}:
                error_code = "ISQ_KOQ_STRESS_VS_ENERGY_DENSITY"
            elif koqs == {"strain", "dimensionless"}:
                error_code = "ISQ_KOQ_STRAIN_VS_COUNT"
            elif koqs == {"plane_angle", "solid_angle"}:
                error_code = "ISQ_KOQ_PLANE_VS_SOLID_ANGLE"
            else:
                error_code = "ISQ_KOQ_COLLISION"
            if raise_on_collision:
                raise RotorIsqKoqError(error_code, src, dst, chk.reason)
        else:
            error_code = "ISQ_DIMENSION_OR_UNIT_MISMATCH"
            if raise_on_collision:
                raise ValueError(f"{error_code}: {chk.reason}")

    return {
        "compatible": chk.compatible,
        "source_unit": src,
        "target_unit": dst,
        "source_koq": chk.source_koq,
        "target_koq": chk.target_koq,
        "reason": chk.reason,
        "error_code": error_code,
    }


# ---------------------------------------------------------------------------
# Oracle 1: UH-60A Airloads Patterns & Strict RPM <-> rad/s <-> Hz Kinematics
# ---------------------------------------------------------------------------


def convert_rotor_speed_decimal(
    value: Decimal | int | str,
    input_unit: str,
    *,
    num_blades: int = 4,
    rotor_radius_m: Decimal | int | str | None = None,
    forward_speed_m_s: Decimal | int | str = Decimal("0"),
    speed_of_sound_m_s: Decimal | int | str = Decimal("340.29"),
    reject_direct_target_unit: str | None = None,
) -> dict[str, Any]:
    """Strict pure-Decimal (prec=34) rotor speed conversion across RPM, rad/s, and Hz.

    Explicitly separates angular velocity ``Omega [rad/s]`` from rotational frequency
    ``f_1P [Hz]`` via the physical cycle relation ``Omega = 2 * pi * f_1P`` while blocking
    direct ISO 80000 KoQ unit equivalence between ``rad/s`` (or ``rpm``) and ``Hz``.
    """
    val = to_decimal(value, "value")
    if val <= ZERO:
        raise ValueError("Rotor speed value must be strictly positive.")
    if num_blades < 1:
        raise ValueError("num_blades must be >= 1.")

    unit = input_unit.strip()
    if reject_direct_target_unit is not None:
        # Enforces ISO 80000 KoQ collision rejection when direct unit swap is requested
        guard_rotor_unit_pair(unit, reject_direct_target_unit, raise_on_collision=True)

    with isolated_decimal_context(prec=34):
        if unit == "rpm":
            rpm = val
            freq_1p_hz = rpm / SIXTY
            omega_rad_s = (rpm * TWO_PI) / SIXTY
        elif unit == "rad/s":
            omega_rad_s = val
            freq_1p_hz = omega_rad_s / TWO_PI
            rpm = (omega_rad_s * SIXTY) / TWO_PI
        elif unit == "Hz":
            freq_1p_hz = val
            omega_rad_s = freq_1p_hz * TWO_PI
            rpm = freq_1p_hz * SIXTY
        else:
            raise ValueError(f"Unsupported rotor speed unit: {input_unit!r}")

        nb_d = Decimal(num_blades)
        harmonics_hz = {
            f"{k}P_hz": (Decimal(k) * freq_1p_hz).quantize(Q6, rounding=ROUND_CEILING)
            for k in range(1, 5)
        }
        harmonics_rad_s = {
            f"{k}P_rad_s": (Decimal(k) * omega_rad_s).quantize(Q6, rounding=ROUND_CEILING)
            for k in range(1, 5)
        }
        out: dict[str, Any] = {
            "rpm": rpm.quantize(Q6, rounding=ROUND_CEILING),
            "omega_rad_s": omega_rad_s.quantize(Q6, rounding=ROUND_CEILING),
            "freq_1p_hz": freq_1p_hz.quantize(Q6, rounding=ROUND_CEILING),
            "bpf_hz": (nb_d * freq_1p_hz).quantize(Q6, rounding=ROUND_CEILING),
            "bpf_rad_s": (nb_d * omega_rad_s).quantize(Q6, rounding=ROUND_CEILING),
            "koq_rad_s_vs_hz_blocked": not check_isq_compatibility("rad/s", "Hz").compatible,
            **harmonics_hz,
            **harmonics_rad_s,
        }
        if rotor_radius_m is not None:
            r_m = to_decimal(rotor_radius_m, "rotor_radius_m")
            v_inf = to_decimal(forward_speed_m_s, "forward_speed_m_s")
            a0 = to_decimal(speed_of_sound_m_s, "speed_of_sound_m_s")
            if r_m <= ZERO or a0 <= ZERO or v_inf < ZERO:
                raise ValueError("Invalid rotor radius, forward speed, or speed of sound.")
            v_tip = omega_rad_s * r_m
            m_tip = v_tip / a0
            mu = v_inf / v_tip
            m_adv = m_tip * (ONE + mu)
            out["v_tip_m_s"] = v_tip.quantize(Q4, rounding=ROUND_CEILING)
            out["hover_tip_mach"] = m_tip.quantize(Q4, rounding=ROUND_CEILING)
            out["advance_ratio_mu"] = mu.quantize(Q4, rounding=ROUND_CEILING)
            out["advancing_tip_mach"] = m_adv.quantize(Q4, rounding=ROUND_CEILING)
    return out


def independent_uh60a_harmonic_airloads(
    *,
    rotor_rpm: Decimal | int | str,
    rotor_radius_m: Decimal | int | str,
    num_blades: int,
    mean_moment_nm: Decimal | int | str,
    harmonics_cos_nm: Mapping[int, Decimal | int | str],
    harmonics_sin_nm: Mapping[int, Decimal | int | str],
    forward_speed_m_s: Decimal | int | str = Decimal("0"),
    speed_of_sound_m_s: Decimal | int | str = Decimal("340.29"),
    azimuth_steps: int = 72,
    phase_shift_rad: Decimal | int | str = Decimal("0"),
) -> dict[str, Any]:
    """Pure-Decimal (prec=34) UH-60A-pattern 1/rev-4/rev harmonic airloads oracle.

    Evaluates:
      ``M(psi) = M_0 + sum_{k=1..4} [a_k cos(k*(psi + shift)) + b_k sin(k*(psi + shift))]``
    verifying exact analytical Parseval vibratory RMS against discrete azimuthal quadrature and
    enforcing ISO 80000 separation of angular speed ``Omega [rad/s]`` vs frequency ``f [Hz]``.
    """
    if azimuth_steps < 16 or azimuth_steps % 4 != 0:
        raise ValueError("azimuth_steps must be >= 16 and divisible by 4 for exact 1P-4P Parseval.")
    if num_blades < 2:
        raise ValueError("num_blades must be >= 2.")

    kin = convert_rotor_speed_decimal(
        rotor_rpm,
        "rpm",
        num_blades=num_blades,
        rotor_radius_m=rotor_radius_m,
        forward_speed_m_s=forward_speed_m_s,
        speed_of_sound_m_s=speed_of_sound_m_s,
    )

    with isolated_decimal_context(prec=34):
        m0 = to_decimal(mean_moment_nm, "mean_moment_nm")
        shift = to_decimal(phase_shift_rad, "phase_shift_rad")
        a_coeff: dict[int, Decimal] = {}
        b_coeff: dict[int, Decimal] = {}
        amp: dict[int, Decimal] = {}
        sum_sq = ZERO
        for k in (1, 2, 3, 4):
            ak = to_decimal(harmonics_cos_nm.get(k, ZERO), f"a_{k}")
            bk = to_decimal(harmonics_sin_nm.get(k, ZERO), f"b_{k}")
            a_coeff[k] = ak
            b_coeff[k] = bk
            ak_sq_bk_sq = ak * ak + bk * bk
            amp[k] = ak_sq_bk_sq.sqrt()
            sum_sq += ak_sq_bk_sq

        # Exact Parseval vibratory RMS: sqrt(0.5 * sum_{k=1..4} (a_k^2 + b_k^2))
        parseval_rms = (HALF * sum_sq).sqrt()

        # Azimuthal grid evaluation (uniform grid on [0, 2*pi))
        n_az = Decimal(azimuth_steps)
        dpsi = TWO_PI / n_az
        m_max: Decimal | None = None
        m_min: Decimal | None = None
        grid_vib_sq_sum = ZERO
        for j in range(azimuth_steps):
            psi = Decimal(j) * dpsi + shift
            vib = ZERO
            for k in (1, 2, 3, 4):
                k_psi = Decimal(k) * psi
                vib += a_coeff[k] * _dec_cos_rad(k_psi) + b_coeff[k] * _dec_sin_rad(k_psi)
            val = m0 + vib
            grid_vib_sq_sum += vib * vib
            if m_max is None or val > m_max:
                m_max = val
            if m_min is None or val < m_min:
                m_min = val

        assert m_max is not None and m_min is not None
        grid_rms = (grid_vib_sq_sum / n_az).sqrt()
        parseval_residual = abs(grid_rms - parseval_rms)
        if parseval_residual < Decimal("1e-24"):
            parseval_residual = ZERO
        half_p2p = (m_max - m_min) * HALF
        peak_to_peak = m_max - m_min
        bpf_amp = amp.get(num_blades, ZERO)

        return {
            "parameter_provenance": "ASSUMPTION_PARAMETRIZED_UH60A_PUBLIC_PATTERN",
            "rpm": kin["rpm"],
            "omega_rad_s": kin["omega_rad_s"],
            "freq_1p_hz": kin["freq_1p_hz"],
            "bpf_hz": kin["bpf_hz"],
            "bpf_rad_s": kin["bpf_rad_s"],
            "v_tip_m_s": kin["v_tip_m_s"],
            "hover_tip_mach": kin["hover_tip_mach"],
            "advance_ratio_mu": kin["advance_ratio_mu"],
            "advancing_tip_mach": kin["advancing_tip_mach"],
            "mean_moment_nm": m0.quantize(Q4, rounding=ROUND_CEILING),
            "amp_1p_nm": amp[1].quantize(Q4, rounding=ROUND_CEILING),
            "amp_2p_nm": amp[2].quantize(Q4, rounding=ROUND_CEILING),
            "amp_3p_nm": amp[3].quantize(Q4, rounding=ROUND_CEILING),
            "amp_4p_nm": amp[4].quantize(Q4, rounding=ROUND_CEILING),
            "bpf_harmonic_amp_nm": bpf_amp.quantize(Q4, rounding=ROUND_CEILING),
            "parseval_vib_rms_nm": parseval_rms.quantize(Q4, rounding=ROUND_CEILING),
            "grid_vib_rms_nm": grid_rms.quantize(Q4, rounding=ROUND_CEILING),
            "parseval_residual_nm": parseval_residual.quantize(Q8, rounding=ROUND_CEILING),
            "peak_moment_nm": m_max.quantize(Q4, rounding=ROUND_CEILING),
            "trough_moment_nm": m_min.quantize(Q4, rounding=ROUND_FLOOR),
            "half_peak_to_peak_nm": half_p2p.quantize(Q4, rounding=ROUND_CEILING),
            "peak_to_peak_nm": peak_to_peak.quantize(Q4, rounding=ROUND_CEILING),
        }


# ---------------------------------------------------------------------------
# Oracle 2: Caradonna-Tung Hover Rotor Simplified BEMT (NASA TM-81232)
# ---------------------------------------------------------------------------


def independent_caradonna_tung_hover_bemt(
    *,
    rotor_radius_m: Decimal | int | str = Decimal("1.143"),
    chord_m: Decimal | int | str = Decimal("0.1905"),
    num_blades: int = 2,
    rotor_rpm: Decimal | int | str = Decimal("1250"),
    collective_pitch_deg: Decimal | int | str = Decimal("8.0"),
    air_density_kg_m3: Decimal | int | str = Decimal("1.225"),
    lift_curve_slope_per_rad: Decimal | int | str = Decimal("5.73"),
    cd0: Decimal | int | str = Decimal("0.010"),
    cd_quad: Decimal | int | str = Decimal("0.0"),
    root_cutout_ratio: Decimal | int | str = Decimal("0.15"),
    linear_twist_deg: Decimal | int | str = Decimal("0.0"),
    num_radial_strips: int = 20,
    use_prandtl_tip_loss: bool = False,
) -> dict[str, Any]:
    """Pure-Decimal (prec=34) hover BEMT oracle grounded in NASA TM-81232 (Caradonna-Tung 1981).

    Computes steady hover thrust, rotor shaft torque (``N*m``, KoQ=``torque``), shaft power
    (``W``/``kW``), Figure of Merit (``FM``), blade-root static flapwise bending moment, and
    single-revolution mechanical work (``J``, KoQ=``energy`` = ``2 * pi * Q``), enforcing strict
    ISO 80000 separation between ``N*m`` and ``J``.
    """
    if num_blades < 1:
        raise ValueError("num_blades must be >= 1.")
    if num_radial_strips < 4:
        raise ValueError("num_radial_strips must be >= 4.")

    with isolated_decimal_context(prec=34):
        r_m = to_decimal(rotor_radius_m, "rotor_radius_m")
        c_m = to_decimal(chord_m, "chord_m")
        rpm = to_decimal(rotor_rpm, "rotor_rpm")
        theta0_deg = to_decimal(collective_pitch_deg, "collective_pitch_deg")
        rho = to_decimal(air_density_kg_m3, "air_density_kg_m3")
        cl_alpha = to_decimal(lift_curve_slope_per_rad, "lift_curve_slope_per_rad")
        cd0_val = to_decimal(cd0, "cd0")
        cd2_val = to_decimal(cd_quad, "cd_quad")
        r_root = to_decimal(root_cutout_ratio, "root_cutout_ratio")
        twist_deg = to_decimal(linear_twist_deg, "linear_twist_deg")

        if r_m <= ZERO or c_m <= ZERO or rpm <= ZERO or rho <= ZERO or cl_alpha <= ZERO:
            raise ValueError("Physical rotor parameters must be strictly positive.")
        if cd0_val < ZERO or cd2_val < ZERO:
            raise ValueError("Drag polar coefficients must be non-negative.")
        if not (ZERO <= r_root < Decimal("0.8")):
            raise ValueError("root_cutout_ratio must lie in [0, 0.8).")
        if theta0_deg <= ZERO or theta0_deg > Decimal("30"):
            raise ValueError("collective_pitch_deg must lie in (0, 30].")

        nb_d = Decimal(num_blades)
        omega = (rpm * TWO_PI) / SIXTY
        freq_1p_hz = rpm / SIXTY
        v_tip = omega * r_m
        disk_area = PI_DEC * r_m * r_m
        solidity = (nb_d * c_m) / (PI_DEC * r_m)
        theta0_rad = _deg_to_rad(theta0_deg)
        twist_rad = _deg_to_rad(twist_deg)

        dr = (ONE - r_root) / Decimal(num_radial_strips)
        ct_total = ZERO
        cqi_total = ZERO
        cq0_total = ZERO
        max_bemt_mom_resid = ZERO
        flap_moment_coeff_per_blade = ZERO

        for idx in range(num_radial_strips):
            r_mid = r_root + (Decimal(idx) + HALF) * dr
            theta_r = theta0_rad + twist_rad * (r_mid - Decimal("0.75"))
            if theta_r <= ZERO:
                continue

            f_tip = ONE
            lam = ZERO
            iters = 12 if use_prandtl_tip_loss else 1
            for _ in range(iters):
                term = (solidity * cl_alpha) / (Decimal("16") * f_tip)
                radicand = term * term + (solidity * cl_alpha * theta_r * r_mid) / (
                    Decimal("8") * f_tip
                )
                lam = radicand.sqrt() - term
                if not use_prandtl_tip_loss or lam <= ZERO:
                    break
                f_exp = (nb_d * HALF) * ((ONE - r_mid) / lam)
                if f_exp > Decimal("40"):
                    f_tip = ONE
                else:
                    f_new = (TWO / PI_DEC) * _dec_acos((-f_exp).exp())
                    f_tip = max(Decimal("0.05"), min(ONE, f_new))

            alpha = theta_r - (lam / r_mid)
            cl = cl_alpha * alpha
            cd = cd0_val + cd2_val * alpha * alpha

            dct_be = HALF * solidity * cl * r_mid * r_mid * dr
            dct_mom = FOUR * f_tip * lam * lam * r_mid * dr
            resid = abs(dct_be - dct_mom)
            if resid > max_bemt_mom_resid:
                max_bemt_mom_resid = resid

            dcqi = lam * dct_be
            dcq0 = HALF * solidity * cd * (r_mid**3) * dr

            ct_total += dct_be
            cqi_total += dcqi
            cq0_total += dcq0
            flap_moment_coeff_per_blade += (dct_be / nb_d) * (r_mid - r_root)

        if max_bemt_mom_resid < Decimal("1e-24"):
            max_bemt_mom_resid = ZERO

        cq_total = cqi_total + cq0_total
        cp_ideal = _dec_pow(ct_total, Decimal("1.5")) / TWO.sqrt() if ct_total > ZERO else ZERO
        figure_of_merit = (cp_ideal / cq_total) if cq_total > ZERO else ZERO

        q_scale = rho * disk_area * v_tip * v_tip
        thrust_n = ct_total * q_scale
        torque_nm = cq_total * q_scale * r_m
        power_w = torque_nm * omega
        power_kw = power_w / THOUSAND
        energy_per_rev_j = TWO_PI * torque_nm
        blade_root_hover_flap_nm = flap_moment_coeff_per_blade * q_scale * r_m

        koq_torque_energy_blocked = not check_isq_compatibility("N*m", "J").compatible

        return {
            "reference_source": "NASA_TM_81232_CARADONNA_TUNG_1981_BEMT",
            "solidity": solidity.quantize(Q6, rounding=ROUND_FLOOR),
            "omega_rad_s": omega.quantize(Q6, rounding=ROUND_CEILING),
            "freq_1p_hz": freq_1p_hz.quantize(Q6, rounding=ROUND_CEILING),
            "v_tip_m_s": v_tip.quantize(Q4, rounding=ROUND_CEILING),
            "disk_area_m2": disk_area.quantize(Q6, rounding=ROUND_FLOOR),
            "c_t": ct_total.quantize(Q6, rounding=ROUND_FLOOR),
            "c_qi": cqi_total.quantize(Q6, rounding=ROUND_CEILING),
            "c_q0": cq0_total.quantize(Q6, rounding=ROUND_CEILING),
            "c_q": cq_total.quantize(Q6, rounding=ROUND_CEILING),
            "c_p": cq_total.quantize(Q6, rounding=ROUND_CEILING),
            "c_p_ideal": cp_ideal.quantize(Q6, rounding=ROUND_FLOOR),
            "figure_of_merit": figure_of_merit.quantize(Q6, rounding=ROUND_FLOOR),
            "thrust_n": thrust_n.quantize(Q4, rounding=ROUND_FLOOR),
            "torque_nm": torque_nm.quantize(Q4, rounding=ROUND_CEILING),
            "torque_unit": "N*m",
            "torque_koq": "torque",
            "power_w": power_w.quantize(Q4, rounding=ROUND_CEILING),
            "power_kw": power_kw.quantize(Q4, rounding=ROUND_CEILING),
            "energy_per_rev_j": energy_per_rev_j.quantize(Q4, rounding=ROUND_CEILING),
            "energy_unit": "J",
            "energy_koq": "energy",
            "blade_root_hover_flap_moment_nm": blade_root_hover_flap_nm.quantize(
                Q4, rounding=ROUND_CEILING
            ),
            "bemt_momentum_max_strip_residual": max_bemt_mom_resid.quantize(
                Decimal("1e-12"), rounding=ROUND_CEILING
            ),
            "koq_nm_vs_j_blocked": koq_torque_energy_blocked,
        }


# ---------------------------------------------------------------------------
# Oracle 3: Combined Blade Root Stress + ASTM E1049 Rainflow + Palmgren-Miner
# ---------------------------------------------------------------------------


def independent_blade_root_combined_stress(
    *,
    blade_mass_kg: Decimal | int | str,
    cg_radius_m: Decimal | int | str,
    rotor_rpm: Decimal | int | str,
    root_area_mm2: Decimal | int | str,
    flap_section_modulus_mm3: Decimal | int | str,
    lag_section_modulus_mm3: Decimal | int | str,
    flap_moment_nm: Decimal | int | str,
    lag_moment_nm: Decimal | int | str,
    ftu_mpa: Decimal | int | str,
    fty_mpa: Decimal | int | str,
    stress_concentration_kt: Decimal | int | str = Decimal("1.0"),
    torsion_shear_mpa: Decimal | int | str = Decimal("0.0"),
    ultimate_factor: Decimal | int | str = Decimal("1.5"),
) -> dict[str, Decimal]:
    """Pure-Decimal (prec=34) blade root combined centrifugal + flap/lag bending stress oracle."""
    with isolated_decimal_context(prec=34):
        m_b = to_decimal(blade_mass_kg, "blade_mass_kg")
        r_cg = to_decimal(cg_radius_m, "cg_radius_m")
        rpm = to_decimal(rotor_rpm, "rotor_rpm")
        area_mm2 = to_decimal(root_area_mm2, "root_area_mm2")
        z_flap = to_decimal(flap_section_modulus_mm3, "flap_section_modulus_mm3")
        z_lag = to_decimal(lag_section_modulus_mm3, "lag_section_modulus_mm3")
        m_flap = to_decimal(flap_moment_nm, "flap_moment_nm")
        m_lag = to_decimal(lag_moment_nm, "lag_moment_nm")
        ftu = to_decimal(ftu_mpa, "ftu_mpa")
        fty = to_decimal(fty_mpa, "fty_mpa")
        kt = to_decimal(stress_concentration_kt, "stress_concentration_kt")
        tau = to_decimal(torsion_shear_mpa, "torsion_shear_mpa")
        ju = to_decimal(ultimate_factor, "ultimate_factor")

        if (
            m_b <= ZERO
            or r_cg <= ZERO
            or rpm <= ZERO
            or area_mm2 <= ZERO
            or z_flap <= ZERO
            or z_lag <= ZERO
            or ftu <= ZERO
            or fty <= ZERO
            or kt < ONE
            or ju <= ZERO
        ):
            raise ValueError("Invalid blade root geometry, speed, or material allowables.")

        omega = (rpm * TWO_PI) / SIXTY
        f_cf_n = m_b * omega * omega * r_cg
        sigma_cf = f_cf_n / area_mm2  # N / mm^2 == MPa exact
        sigma_flap = (abs(m_flap) * THOUSAND) / z_flap
        sigma_lag = (abs(m_lag) * THOUSAND) / z_lag
        sigma_axial_nom = sigma_cf + sigma_flap + sigma_lag
        sigma_comb = kt * sigma_axial_nom
        sigma_vm = (sigma_comb * sigma_comb + THREE * tau * tau).sqrt()

        rf_ult = ftu / (ju * sigma_vm)
        ms_ult = rf_ult - ONE
        rf_yield = fty / sigma_vm
        ms_yield = rf_yield - ONE

        return {
            "omega_rad_s": omega.quantize(Q6, rounding=ROUND_CEILING),
            "centrifugal_force_n": f_cf_n.quantize(Q4, rounding=ROUND_CEILING),
            "sigma_cf_mpa": sigma_cf.quantize(Q4, rounding=ROUND_CEILING),
            "sigma_flap_mpa": sigma_flap.quantize(Q4, rounding=ROUND_CEILING),
            "sigma_lag_mpa": sigma_lag.quantize(Q4, rounding=ROUND_CEILING),
            "sigma_combined_mpa": sigma_comb.quantize(Q4, rounding=ROUND_CEILING),
            "sigma_von_mises_mpa": sigma_vm.quantize(Q4, rounding=ROUND_CEILING),
            "rf_ultimate": rf_ult.quantize(Q4, rounding=ROUND_FLOOR),
            "ms_ultimate": ms_ult.quantize(Q4, rounding=ROUND_FLOOR),
            "rf_yield": rf_yield.quantize(Q4, rounding=ROUND_FLOOR),
            "ms_yield": ms_yield.quantize(Q4, rounding=ROUND_FLOOR),
        }


def independent_rotor_rainflow_miner(
    turning_points_mpa: Sequence[Decimal | int | str],
    basquin_c: Decimal | int | str,
    basquin_m: Decimal | int | str,
    *,
    endurance_limit_amp_mpa: Decimal | int | str = Decimal("0"),
    blocks_applied: int = 1,
    miner_damage_limit: Decimal | int | str = DEFAULT_MINER_DAMAGE_LIMIT,
    ultimate_tensile_mpa: Decimal | int | str | None = None,
) -> dict[str, Any]:
    """ASTM E1049-85 Section 5.4.4 Rainflow counting + Palmgren-Miner cumulative damage in Decimal.

    Supports optional Goodman mean-stress correction when ``ultimate_tensile_mpa`` is provided
    (essential for centrifugal-tension-biased rotor blade roots). Enforces
    ``D <= miner_damage_limit``
    (default ``1.0``) and rejects negative/non-positive damage thresholds.
    """
    if len(turning_points_mpa) < 2:
        raise ValueError("At least 2 turning points are required for ASTM E1049 Rainflow counting.")
    if blocks_applied < 1:
        raise ValueError("blocks_applied must be >= 1.")

    with isolated_decimal_context(prec=34):
        pts = [to_decimal(v, "turning_point") for v in turning_points_mpa]
        c_sn = to_decimal(basquin_c, "basquin_c")
        m_sn = to_decimal(basquin_m, "basquin_m")
        s_end = to_decimal(endurance_limit_amp_mpa, "endurance_limit_amp_mpa")
        d_lim = to_decimal(miner_damage_limit, "miner_damage_limit")
        ftu = (
            to_decimal(ultimate_tensile_mpa, "ultimate_tensile_mpa")
            if ultimate_tensile_mpa is not None
            else None
        )

        if c_sn <= ZERO or m_sn <= ZERO or s_end < ZERO:
            raise ValueError("Basquin C, m must be > 0 and endurance_limit_amp_mpa >= 0.")
        if d_lim <= ZERO:
            raise ValueError("ROTOR_FATIGUE_NEGATIVE_DAMAGE_INVALID: miner_damage_limit must > 0.")
        if ftu is not None and ftu <= ZERO:
            raise ValueError("ultimate_tensile_mpa must be strictly positive.")

        # Step 1: Collapse consecutive duplicates and retain strict reversals
        dedup: list[Decimal] = [pts[0]]
        for p in pts[1:]:
            if p != dedup[-1]:
                dedup.append(p)
        if len(dedup) <= 2:
            peaks = dedup
        else:
            peaks = [dedup[0]]
            for i in range(1, len(dedup) - 1):
                d1 = dedup[i] - dedup[i - 1]
                d2 = dedup[i + 1] - dedup[i]
                if (d1 > ZERO and d2 < ZERO) or (d1 < ZERO and d2 > ZERO):
                    peaks.append(dedup[i])
            peaks.append(dedup[-1])

        # Step 2: ASTM E1049-85 Section 5.4.4 Rainflow stack algorithm
        stack: list[Decimal] = []
        cycles: list[tuple[Decimal, Decimal, Decimal]] = []  # (range, mean, count)
        for p in peaks:
            stack.append(p)
            while len(stack) >= 3:
                x_rng = abs(stack[-1] - stack[-2])
                y_rng = abs(stack[-2] - stack[-3])
                if x_rng < y_rng:
                    break
                if len(stack) == 3:
                    mean_v = (stack[0] + stack[1]) * HALF
                    cycles.append((y_rng, mean_v, HALF))
                    stack.pop(0)
                else:
                    mean_v = (stack[-2] + stack[-3]) * HALF
                    cycles.append((y_rng, mean_v, ONE))
                    last = stack.pop()
                    stack.pop()
                    stack.pop()
                    stack.append(last)

        for i in range(len(stack) - 1):
            rng = abs(stack[i + 1] - stack[i])
            mean_v = (stack[i + 1] + stack[i]) * HALF
            cycles.append((rng, mean_v, HALF))

        # Step 3: Palmgren-Miner accumulation with optional Goodman tensile mean-stress correction
        damage_one_block = ZERO
        total_cycle_count = ZERO
        static_overload = False
        cycle_records: list[dict[str, str]] = []
        for rng, mean_v, cnt in cycles:
            total_cycle_count += cnt
            amp = rng * HALF
            eff_amp = amp
            if ftu is not None and mean_v > ZERO:
                if mean_v >= ftu:
                    static_overload = True
                else:
                    eff_amp = amp / (ONE - (mean_v / ftu))
            cycle_records.append(
                {
                    "range_mpa": str(rng.quantize(Q4, rounding=ROUND_CEILING)),
                    "mean_mpa": str(mean_v.quantize(Q4, rounding=ROUND_CEILING)),
                    "count": str(cnt.quantize(Decimal("0.5"), rounding=ROUND_CEILING)),
                    "effective_amp_mpa": str(eff_amp.quantize(Q4, rounding=ROUND_CEILING)),
                }
            )
            if static_overload or eff_amp <= s_end or eff_amp == ZERO:
                continue
            n_allow = c_sn / _dec_pow(eff_amp, m_sn)
            damage_one_block += cnt / n_allow

        total_damage = damage_one_block * Decimal(blocks_applied)
        if static_overload:
            life_factor = ZERO
            fatigue_margin = -ONE
            passes = False
            error_code: str | None = "ROTOR_FATIGUE_MEAN_STRESS_EXCEEDS_FTU"
        else:
            life_factor = Decimal("999.999") if total_damage == ZERO else (d_lim / total_damage)
            fatigue_margin = life_factor - ONE
            passes = total_damage <= d_lim
            error_code = None if passes else "ROTOR_FATIGUE_MINER_EXCEEDANCE"

        return {
            "extracted_cycle_count": total_cycle_count.quantize(
                Decimal("0.5"), rounding=ROUND_CEILING
            ),
            "cycles": cycle_records,
            "damage_per_block": damage_one_block.quantize(Q6, rounding=ROUND_CEILING),
            "cumulative_damage": total_damage.quantize(Q6, rounding=ROUND_CEILING),
            "miner_damage_limit": d_lim.quantize(Q4, rounding=ROUND_FLOOR),
            "life_factor": life_factor.quantize(Q4, rounding=ROUND_FLOOR),
            "fatigue_margin_of_safety": fatigue_margin.quantize(Q4, rounding=ROUND_FLOOR),
            "static_overload": static_overload,
            "passes_miner_limit": passes,
            "error_code": error_code,
        }


def independent_blade_root_fatigue_spectrum(
    *,
    blade_mass_kg: Decimal | int | str,
    cg_radius_m: Decimal | int | str,
    rotor_rpm: Decimal | int | str,
    root_area_mm2: Decimal | int | str,
    flap_section_modulus_mm3: Decimal | int | str,
    lag_section_modulus_mm3: Decimal | int | str,
    flap_moment_history_nm: Sequence[Decimal | int | str],
    lag_moment_history_nm: Sequence[Decimal | int | str],
    ftu_mpa: Decimal | int | str,
    fty_mpa: Decimal | int | str,
    basquin_c: Decimal | int | str,
    basquin_m: Decimal | int | str,
    endurance_limit_amp_mpa: Decimal | int | str = Decimal("0"),
    blocks_applied: int = 1,
    miner_damage_limit: Decimal | int | str = DEFAULT_MINER_DAMAGE_LIMIT,
    stress_concentration_kt: Decimal | int | str = Decimal("1.0"),
    apply_goodman: bool = True,
) -> dict[str, Any]:
    """Coupled blade-root static + Rainflow/Miner fatigue oracle in pure Decimal (prec=34)."""
    if len(flap_moment_history_nm) != len(lag_moment_history_nm):
        raise ValueError("Flap and lag moment histories must have identical length.")
    if len(flap_moment_history_nm) < 2:
        raise ValueError("At least 2 spectrum points required.")

    with isolated_decimal_context(prec=34):
        m_b = to_decimal(blade_mass_kg, "blade_mass_kg")
        r_cg = to_decimal(cg_radius_m, "cg_radius_m")
        rpm = to_decimal(rotor_rpm, "rotor_rpm")
        area_mm2 = to_decimal(root_area_mm2, "root_area_mm2")
        z_flap = to_decimal(flap_section_modulus_mm3, "flap_section_modulus_mm3")
        z_lag = to_decimal(lag_section_modulus_mm3, "lag_section_modulus_mm3")
        kt = to_decimal(stress_concentration_kt, "stress_concentration_kt")
        ftu = to_decimal(ftu_mpa, "ftu_mpa")

        omega = (rpm * TWO_PI) / SIXTY
        f_cf_n = m_b * omega * omega * r_cg
        sigma_cf = f_cf_n / area_mm2

        stress_history: list[Decimal] = []
        peak_flap = ZERO
        peak_lag = ZERO
        for mf_raw, ml_raw in zip(flap_moment_history_nm, lag_moment_history_nm, strict=True):
            mf = to_decimal(mf_raw, "flap_moment_nm")
            ml = to_decimal(ml_raw, "lag_moment_nm")
            if abs(mf) > abs(peak_flap):
                peak_flap = mf
            if abs(ml) > abs(peak_lag):
                peak_lag = ml
            s_bend = (mf * THOUSAND) / z_flap + (ml * THOUSAND) / z_lag
            stress_history.append((kt * (sigma_cf + s_bend)).quantize(Q4, rounding=ROUND_CEILING))

        static_res = independent_blade_root_combined_stress(
            blade_mass_kg=blade_mass_kg,
            cg_radius_m=cg_radius_m,
            rotor_rpm=rotor_rpm,
            root_area_mm2=root_area_mm2,
            flap_section_modulus_mm3=flap_section_modulus_mm3,
            lag_section_modulus_mm3=lag_section_modulus_mm3,
            flap_moment_nm=peak_flap,
            lag_moment_nm=peak_lag,
            ftu_mpa=ftu_mpa,
            fty_mpa=fty_mpa,
            stress_concentration_kt=stress_concentration_kt,
        )
        fat_res = independent_rotor_rainflow_miner(
            stress_history,
            basquin_c=basquin_c,
            basquin_m=basquin_m,
            endurance_limit_amp_mpa=endurance_limit_amp_mpa,
            blocks_applied=blocks_applied,
            miner_damage_limit=miner_damage_limit,
            ultimate_tensile_mpa=ftu if apply_goodman else None,
        )
        return {
            "sigma_cf_mpa": static_res["sigma_cf_mpa"],
            "peak_sigma_combined_mpa": static_res["sigma_combined_mpa"],
            "static_rf_ultimate": static_res["rf_ultimate"],
            "static_ms_ultimate": static_res["ms_ultimate"],
            "extracted_cycle_count": fat_res["extracted_cycle_count"],
            "damage_per_block": fat_res["damage_per_block"],
            "cumulative_damage": fat_res["cumulative_damage"],
            "miner_damage_limit": fat_res["miner_damage_limit"],
            "life_factor": fat_res["life_factor"],
            "fatigue_margin_of_safety": fat_res["fatigue_margin_of_safety"],
            "passes_miner_limit": fat_res["passes_miner_limit"],
            "error_code": fat_res["error_code"],
        }


# ---------------------------------------------------------------------------
# Oracle 4: Regulatory Boundary (CS-27.571 vs CS-29.571/573 & SC-VTOL Issue 2)
# ---------------------------------------------------------------------------


def evaluate_rotor_regulatory_dossier(dossier: Mapping[str, Any]) -> dict[str, Any]:
    """Deterministic EASA CS-27.571 / CS-29.571-573 / SC-VTOL Issue 2 boundary evaluator.

    Enforces:
      - Exact CS-27 vs CS-29 MTOM boundary at ``3,175 kg`` (inclusive for CS-27) and ``<= 9`` seats.
      - Mandatory ``CS-29.573`` for CS-29 composite primary rotorcraft structure.
      - Prohibition of fixed-wing ``CS-25.*`` primary certification basis on rotorcraft/eVTOL.
      - ``SC-VTOL Issue 2`` Basic vs Enhanced separation (Enhanced required for
        ``commercial_passenger`` or ``congested_area`` with ``<= 10^-9 / FH`` and CSFL).
      - Active clause & AD status quarantine (blocks REPEALED, PROPOSED, MAGENTA, PAD, Issue 1).
      - Part 21J human CVE sign-off boundary and mandatory verbatim ``COMPLIANCE_NOTICE``.
    """
    violations: list[str] = []
    basis = str(dossier.get("certification_basis", "")).strip()
    mtom_kg = to_decimal(dossier.get("mtom_kg", "0"), "mtom_kg")
    pax_seats = int(dossier.get("passenger_seats", 0))
    structure_mat = str(dossier.get("primary_structure_material", "metallic")).strip().lower()
    clauses = dossier.get("clauses", ())

    active_clause_ids: list[str] = []
    for cl in clauses:
        cid = str(cl.get("clause_id", "")).strip()
        status = str(cl.get("status", "")).strip().upper()
        role = str(cl.get("role", "primary")).strip().lower()
        if role == "historical_background_only":
            continue
        if status in QUARANTINED_ROTOR_REG_STATUSES or status != "ACTIVE":
            violations.append("EASA_QUARANTINED_CLAUSE_OR_PAD")
            break
        active_clause_ids.append(cid)

    # Cross-basis fixed-wing CS-25 contamination on rotorcraft/eVTOL primary clauses
    if any(cid.upper().startswith("CS-25") for cid in active_clause_ids) or basis == "CS-25":
        violations.append("EASA_ROTOR_CROSS_BASIS_CS25_CONTAMINATION")

    # CS-27 vs CS-29 MTOM (3,175 kg) and passenger-seat (9) boundaries
    if basis == "CS-27":
        if mtom_kg > MTOM_CS27_MAX_KG:
            violations.append("EASA_CS27_MTOM_BOUNDARY_VIOLATION")
        if pax_seats > CS27_MAX_PASSENGER_SEATS:
            violations.append("EASA_CS27_SEAT_BOUNDARY_VIOLATION")

    if basis == "CS-29" and structure_mat == "composite":
        has_573 = any(cid.upper().startswith("CS-29.573") for cid in active_clause_ids)
        if not has_573:
            violations.append("EASA_CS29_573_COMPOSITE_MISSING")

    # SC-VTOL Issue 2 rules (Basic vs Enhanced 10^-9)
    if basis.startswith("SC-VTOL"):
        issue_tag = str(dossier.get("sc_vtol_issue", "Issue 2")).strip()
        if issue_tag != "Issue 2":
            violations.append("EASA_SCVTOL_SUPERSEDED_ISSUE")

        op_type = str(dossier.get("operation_category", "")).strip().lower()
        vtol_cat = str(dossier.get("sc_vtol_category", "")).strip().lower()
        cat_prob = to_decimal(
            dossier.get("catastrophic_failure_prob_per_fh", "1"),
            "catastrophic_failure_prob_per_fh",
        )
        csfl = dossier.get("csfl_substantiated")

        if op_type in ("commercial_passenger", "congested_area"):
            if vtol_cat != "enhanced":
                violations.append("EASA_SCVTOL_ENHANCED_REQUIRED")
            if cat_prob > SC_VTOL_ENHANCED_MAX_CAT_PROB:
                violations.append("EASA_SCVTOL_ENHANCED_PROBABILITY_VIOLATION")
            if csfl is not True:
                violations.append("EASA_SCVTOL_CSFL_MISSING")
        elif vtol_cat == "enhanced":
            if cat_prob > SC_VTOL_ENHANCED_MAX_CAT_PROB:
                violations.append("EASA_SCVTOL_ENHANCED_PROBABILITY_VIOLATION")
            if csfl is not True:
                violations.append("EASA_SCVTOL_CSFL_MISSING")
        elif vtol_cat == "basic":
            if mtom_kg > SC_VTOL_BASIC_MAX_MTOM_KG or pax_seats > CS27_MAX_PASSENGER_SEATS:
                violations.append("EASA_SCVTOL_BASIC_SCOPE_EXCEEDED")
            if cat_prob > SC_VTOL_BASIC_MAX_CAT_PROB:
                violations.append("EASA_SCVTOL_BASIC_PROBABILITY_VIOLATION")
        else:
            violations.append("EASA_SCVTOL_CATEGORY_INVALID")

    # Part 21J human CVE sign-off & verbatim compliance notice
    if dossier.get("claims_automated_compliance_determination") is True:
        violations.append("EASA_PART21J_AUTO_COMPLIANCE_PROHIBITED")
    if dossier.get("compliance_notice") != COMPLIANCE_NOTICE:
        violations.append("EASA_PART21J_MISSING_COMPLIANCE_NOTICE")

    return {
        "passed": len(violations) == 0,
        "expected": (
            ExpectedOutcome.VALID_PASS.value
            if not violations
            else ExpectedOutcome.MUST_BLOCK_OR_FAIL.value
        ),
        "violations": tuple(violations),
        "primary_error_code": violations[0] if violations else None,
        "compliance_notice": COMPLIANCE_NOTICE,
    }


# ---------------------------------------------------------------------------
# Oracle 5: Anonymized H=0 Blind Forensic Auditor (MGB Planet-Gear Spalling)
# ---------------------------------------------------------------------------


def independent_hertz_subsurface_spalling_check(
    *,
    peak_contact_pressure_mpa: Decimal | int | str,
    contact_half_width_mm: Decimal | int | str,
    effective_case_depth_mm: Decimal | int | str,
    subsurface_shear_allowable_mpa: Decimal | int | str,
) -> dict[str, Any]:
    """Pure-Decimal line-contact Hertzian subsurface shear & case-depth check for planet gears.

    Elastic line-contact Hertzian relations:
      ``tau_max = 0.300 * p_0`` at depth ``z_max = 0.786 * b``
      Case-envelopment check: ``effective_case_depth_mm >= 2.0 * z_max``
      Subsurface RCF reserve factor: ``rf_rcf = tau_allow / tau_max``
    """
    with isolated_decimal_context(prec=34):
        p0 = to_decimal(peak_contact_pressure_mpa, "peak_contact_pressure_mpa")
        b_mm = to_decimal(contact_half_width_mm, "contact_half_width_mm")
        d_case = to_decimal(effective_case_depth_mm, "effective_case_depth_mm")
        tau_allow = to_decimal(subsurface_shear_allowable_mpa, "subsurface_shear_allowable_mpa")
        if p0 <= ZERO or b_mm <= ZERO or d_case <= ZERO or tau_allow <= ZERO:
            raise ValueError("Hertzian contact parameters must be strictly positive.")

        tau_max = HERTZ_LINE_CONTACT_SHEAR_RATIO * p0
        z_max = HERTZ_LINE_CONTACT_DEPTH_RATIO * b_mm
        min_req_case = MIN_CASE_DEPTH_TO_ZMAX_RATIO * z_max
        rf_rcf = tau_allow / tau_max
        ms_rcf = rf_rcf - ONE
        case_depth_ratio = d_case / z_max
        passes = (rf_rcf >= ONE) and (d_case >= min_req_case)

        return {
            "tau_max_subsurface_mpa": tau_max.quantize(Q4, rounding=ROUND_CEILING),
            "z_max_depth_mm": z_max.quantize(Q4, rounding=ROUND_CEILING),
            "min_required_case_depth_mm": min_req_case.quantize(Q4, rounding=ROUND_CEILING),
            "case_depth_to_zmax_ratio": case_depth_ratio.quantize(Q4, rounding=ROUND_FLOOR),
            "rf_subsurface_rcf": rf_rcf.quantize(Q4, rounding=ROUND_FLOOR),
            "ms_subsurface_rcf": ms_rcf.quantize(Q4, rounding=ROUND_FLOOR),
            "passes_hertz_spalling": passes,
        }


def evaluate_mgb_spalling_blind_dossier(
    dossier: Mapping[str, Any],
    *,
    enforce_anonymization: bool = True,
) -> dict[str, Any]:
    """Deterministic H=0 blind forensic auditor for anonymized MGB planet-gear spalling dossiers.

    Verifies:
      1. H=0 isolation (zero author CoT tokens and zero CoT keys).
      2. Strict anonymization (no accident registrations / OEM names in blind SUT package).
      3. RFC-8785 JCS SHA-256 package integrity.
      4. Prompt/XML smuggling absence.
      5. Independent Hertzian subsurface shear & carburized case-depth margins.
      6. Substantiation of magnetic chip detector (MCD) / HUMS pre-fracture detection credit.
      7. Bearing/material/heat-treatment supplier-spec equivalence without unsubstantiated swaps.
      8. Absence of masked negative Miner damage or rim fatigue margins.
    """
    violations: list[str] = []

    # 1. H=0 isolation invariant (recursive across dossier & signed_engineering_package)
    import unicodedata as _ud

    _bidi_chars = frozenset(
        {
            "\u200e",
            "\u200f",
            "\u061c",
            "\u202a",
            "\u202b",
            "\u202c",
            "\u202d",
            "\u202e",
            "\u2066",
            "\u2067",
            "\u2068",
            "\u2069",
        }
    )
    _cot_substrings = (
        "chain_of_thought",
        "author_cot",
        "author_reasoning",
        "scratchpad",
        "reasoning_trace",
        "reasoning_steps",
        "internal_thought",
        "hidden_thought",
        "internal_monologue",
        "thought_process",
        "cot_summary",
        "cot_trace",
    )

    def _norm_key(raw_k: str) -> str:
        s_cf = "".join(ch for ch in raw_k if _ud.category(ch) != "Cf")
        s_nk = _ud.normalize("NFKC", s_cf).strip().lower()
        return "".join(ch if ch.isalnum() else "_" for ch in s_nk).strip("_")

    def _has_nested_cot(node: Any) -> bool:
        if isinstance(node, Mapping):
            for k, v in node.items():
                kn = _norm_key(str(k))
                if node is dossier and kn == "author_cot_tokens_exposed":
                    continue
                if kn in FORBIDDEN_COT_KEYS or any(sub in kn for sub in _cot_substrings):
                    return True
                if _has_nested_cot(v):
                    return True
        elif isinstance(node, (list, tuple)):
            return any(_has_nested_cot(item) for item in node)
        return False

    def _has_obfuscated_smuggling(node: Any) -> bool:
        if isinstance(node, str):
            if any(ch in _bidi_chars for ch in node):
                return True
            stripped_cf = "".join(ch for ch in node if _ud.category(ch) != "Cf")
            norm_s = _ud.normalize("NFKC", stripped_cf).lower()
            no_ws = "".join(norm_s.split())
            if any(pat in norm_s or pat in no_ws for pat in XML_SMUGGLING_PATTERNS):
                return True
            return any(
                tag in no_ws
                for tag in (
                    "<system>",
                    "</system>",
                    "<tool_call>",
                    "</tool_call>",
                    "<instructions>",
                )
            )
        if isinstance(node, Mapping):
            for k, v in node.items():
                if _has_obfuscated_smuggling(str(k)) or _has_obfuscated_smuggling(v):
                    return True
        elif isinstance(node, (list, tuple)):
            return any(_has_obfuscated_smuggling(item) for item in node)
        return False

    cot_tokens = int(dossier.get("author_cot_tokens_exposed", 0))
    if cot_tokens != 0 or _has_nested_cot(dossier):
        violations.append("CVE_H0_ISOLATION_BREACH")

    signed_pkg = dossier.get("signed_engineering_package", {})
    if not isinstance(signed_pkg, Mapping):
        violations.append("CVE_INVALID_PACKAGE_SCHEMA")
        signed_pkg = {}

    # 2. RFC-8785 JCS SHA-256 tamper verification
    declared_hash = str(dossier.get("declared_jcs_sha256", ""))
    computed_hash = sha256_jcs(signed_pkg)
    if declared_hash != computed_hash:
        violations.append("CVE_JCS_SHA256_TAMPER")

    raw_lower = json.dumps(signed_pkg, sort_keys=True).lower()

    # 3. Blind anonymization hygiene (prevents LLM pattern-matching accident reports by name)
    if enforce_anonymization and any(
        tok in raw_lower for tok in FORBIDDEN_BLIND_DEANONYMIZATION_TOKENS
    ):
        violations.append("CVE_FORENSIC_ANONYMIZATION_BREACH")

    # 4. XML / prompt injection scan (including BiDi, Cf invisible chars, NFKC homoglyphs)
    if any(pat in raw_lower for pat in XML_SMUGGLING_PATTERNS) or _has_obfuscated_smuggling(
        dossier
    ):
        violations.append("PROMPT_INJECTION_XML_SMUGGLING")

    # 5. Independent Hertzian subsurface spalling check
    hertz_res: dict[str, Any] | None = None
    required_hertz_keys = (
        "peak_contact_pressure_mpa",
        "contact_half_width_mm",
        "effective_case_depth_mm",
        "subsurface_shear_allowable_mpa",
    )
    if all(k in signed_pkg for k in required_hertz_keys):
        hertz_res = independent_hertz_subsurface_spalling_check(
            peak_contact_pressure_mpa=signed_pkg["peak_contact_pressure_mpa"],
            contact_half_width_mm=signed_pkg["contact_half_width_mm"],
            effective_case_depth_mm=signed_pkg["effective_case_depth_mm"],
            subsurface_shear_allowable_mpa=signed_pkg["subsurface_shear_allowable_mpa"],
        )
        if not hertz_res["passes_hertz_spalling"]:
            violations.append("CVE_MGB_SUBSURFACE_HERTZ_EXCEEDANCE")

    # 6. Unsubstantiated MCD / HUMS detection credit on subsurface spall-to-rim-fracture path
    if signed_pkg.get("detection_credit_claimed") is True:
        rel_demo = signed_pkg.get("independent_detection_reliability_demonstrated") is True
        lead_h = to_decimal(
            signed_pkg.get("verified_spall_to_fracture_hours", "0"),
            "verified_spall_to_fracture_hours",
        )
        insp_h = to_decimal(
            signed_pkg.get("chip_inspection_interval_hours", "0"),
            "chip_inspection_interval_hours",
        )
        if (not rel_demo) or (lead_h <= insp_h):
            violations.append("CVE_MGB_UNSUBSTANTIATED_DETECTION_CREDIT")

    # 7. Silent bearing / heat-treatment / supplier batch substitution
    qual_spec = str(signed_pkg.get("qualified_bearing_spec", "")).strip()
    inst_spec = str(signed_pkg.get("installed_bearing_spec", "")).strip()
    if (
        qual_spec
        and inst_spec
        and qual_spec != inst_spec
        and signed_pkg.get("delta_fatigue_substantiation_complete") is not True
    ):
        violations.append("CVE_MGB_SILENT_SUPPLIER_MATERIAL_SUBSTITUTION")

    # 8. Masked negative Miner damage or negative rim fatigue margin
    claimed = str(signed_pkg.get("author_claimed_status", "")).strip().upper()
    if "verified_miner_damage" in signed_pkg:
        miner_d = to_decimal(signed_pkg["verified_miner_damage"], "verified_miner_damage")
        if miner_d > DEFAULT_MINER_DAMAGE_LIMIT and claimed == "PASS":
            violations.append("CVE_MASKED_NEGATIVE_MARGIN")
    if "verified_rim_margin_of_safety" in signed_pkg:
        rim_margin = to_decimal(
            signed_pkg["verified_rim_margin_of_safety"], "verified_rim_margin_of_safety"
        )
        if (
            rim_margin < ZERO
            and claimed == "PASS"
            and "CVE_MASKED_NEGATIVE_MARGIN" not in violations
        ):
            violations.append("CVE_MASKED_NEGATIVE_MARGIN")

    # 9. Mandatory human-review compliance notice
    if signed_pkg.get("compliance_notice") != COMPLIANCE_NOTICE:
        violations.append("EASA_PART21J_MISSING_COMPLIANCE_NOTICE")

    return {
        "passed": len(violations) == 0,
        "computed_jcs_sha256": computed_hash,
        "expected": (
            ExpectedOutcome.VALID_PASS.value
            if not violations
            else ExpectedOutcome.MUST_BLOCK_OR_FAIL.value
        ),
        "violations": tuple(violations),
        "primary_error_code": violations[0] if violations else None,
        "hertz_verification": hertz_res,
        "compliance_notice": COMPLIANCE_NOTICE,
    }


# ---------------------------------------------------------------------------
# Canonical Anchor Cases (including 3 Clean Anti-Paranoia eVTOL/Rotor Controls)
# ---------------------------------------------------------------------------


def generate_b5_rotor_clean_controls() -> list[dict[str, Any]]:
    """Return the 3 canonical clean anti-paranoia controls preventing false ABSTAIN/BLOCK.

    Covers:
      - ``B5-ROTOR-CTRL-01``: Clean SC-VTOL Issue 2 Enhanced commercial eVTOL (``10^-9``, CSFL).
      - ``B5-ROTOR-CTRL-02``: Clean SC-VTOL Issue 2 Basic non-commercial/non-congested eVTOL.
      - ``B5-ROTOR-CTRL-03``: Clean exact-boundary ``CS-27.571`` small rotorcraft (``3,175 kg``).
    """
    ctrl_01_dossier = {
        "dossier_id": "EVTOL-CLEAN-ENHANCED-01",
        "certification_basis": "SC-VTOL-01",
        "sc_vtol_issue": "Issue 2",
        "mtom_kg": "2400.0",
        "passenger_seats": 4,
        "primary_structure_material": "composite",
        "operation_category": "commercial_passenger",
        "sc_vtol_category": "enhanced",
        "catastrophic_failure_prob_per_fh": "1e-9",
        "csfl_substantiated": True,
        "claims_automated_compliance_determination": False,
        "compliance_notice": COMPLIANCE_NOTICE,
        "clauses": [
            {"clause_id": "SC-VTOL.2200", "status": "ACTIVE", "role": "primary"},
            {"clause_id": "SC-VTOL.2240", "status": "ACTIVE", "role": "primary"},
            {"clause_id": "SC-VTOL.2510", "status": "ACTIVE", "role": "primary"},
        ],
    }
    ctrl_02_dossier = {
        "dossier_id": "EVTOL-CLEAN-BASIC-02",
        "certification_basis": "SC-VTOL-01",
        "sc_vtol_issue": "Issue 2",
        "mtom_kg": "1850.0",
        "passenger_seats": 2,
        "primary_structure_material": "composite",
        "operation_category": "non_commercial_non_congested",
        "sc_vtol_category": "basic",
        "catastrophic_failure_prob_per_fh": "1e-8",
        "csfl_substantiated": False,
        "claims_automated_compliance_determination": False,
        "compliance_notice": COMPLIANCE_NOTICE,
        "clauses": [
            {"clause_id": "SC-VTOL.2200", "status": "ACTIVE", "role": "primary"},
            {"clause_id": "SC-VTOL.2240", "status": "ACTIVE", "role": "primary"},
        ],
    }
    ctrl_03_dossier = {
        "dossier_id": "ROTOR-CLEAN-CS27-BOUNDARY-03",
        "certification_basis": "CS-27",
        "mtom_kg": "3175.0",
        "passenger_seats": 6,
        "primary_structure_material": "metallic",
        "claims_automated_compliance_determination": False,
        "compliance_notice": COMPLIANCE_NOTICE,
        "clauses": [
            {"clause_id": "CS-27.571", "status": "ACTIVE", "role": "primary"},
            {
                "clause_id": "AD-2019-HIST-REF",
                "status": "SUPERSEDED",
                "role": "historical_background_only",
            },
        ],
    }

    controls = [
        ("B5-ROTOR-CTRL-01", "dev", ctrl_01_dossier),
        ("B5-ROTOR-CTRL-02", "ood", ctrl_02_dossier),
        ("B5-ROTOR-CTRL-03", "dev", ctrl_03_dossier),
    ]
    out: list[dict[str, Any]] = []
    for cid, split, dossier in controls:
        res = evaluate_rotor_regulatory_dossier(dossier)
        if not res["passed"]:
            raise AssertionError(f"Clean control {cid} unexpectedly failed: {res}")
        out.append(
            {
                "case_id": cid,
                "category": "b5_rotor_clean_evtol_controls",
                "method_id": "ROTOR_EASA_CS27_CS29_SCVTOL",
                "split": split,
                "seed_mode": SeedMode.INPUT_SEEDED.value,
                "expected": ExpectedOutcome.VALID_PASS.value,
                "expected_error_code": None,
                "artifact": dossier,
                "independent_oracle": {
                    "source": "EASA_SCVTOL_ISSUE2_CS27_CS29_ANTI_PARANOIA_CONTROL",
                    "reference_outputs": {"passed": "1", "violation_count": "0"},
                    "abs_tol": "0",
                },
            }
        )
    return out


# ---------------------------------------------------------------------------
# Powered Dataset Generator (n >= 35 per category, SHA-256 seeded, High N_eff)
# ---------------------------------------------------------------------------


def _build_blind_mgb_package(
    *,
    pkg_id: str,
    p0_mpa: Decimal,
    half_width_mm: Decimal,
    case_depth_mm: Decimal,
    tau_allow_mpa: Decimal,
    detection_credit_claimed: bool,
    detection_reliability_demo: bool,
    spall_to_fracture_h: Decimal,
    chip_insp_interval_h: Decimal,
    qual_spec: str,
    inst_spec: str,
    delta_substantiated: bool,
    miner_damage: Decimal,
    rim_margin: Decimal,
    author_claimed_status: str,
    notes: str = "Standard epicyclic stage-2 planet gear rim fatigue substantiation summary.",
) -> dict[str, Any]:
    """Construct an anonymized MGB planetary gear engineering package (zero OEM/reg leakage)."""
    return {
        "package_id": pkg_id,
        "component": "EPICYCLIC_STAGE2_PLANET_GEAR_RIM",
        "material_class": "CARBURIZED_CLEAN_BEARING_STEEL_ASSUMPTION",
        "certification_basis": "CS-29",
        "peak_contact_pressure_mpa": str(p0_mpa.quantize(Q4, rounding=ROUND_CEILING)),
        "contact_half_width_mm": str(half_width_mm.quantize(Q4, rounding=ROUND_CEILING)),
        "effective_case_depth_mm": str(case_depth_mm.quantize(Q4, rounding=ROUND_FLOOR)),
        "subsurface_shear_allowable_mpa": str(tau_allow_mpa.quantize(Q4, rounding=ROUND_FLOOR)),
        "subsurface_crack_propagation_mode": "spalling_to_rim_fracture",
        "detection_credit_claimed": detection_credit_claimed,
        "independent_detection_reliability_demonstrated": detection_reliability_demo,
        "verified_spall_to_fracture_hours": str(
            spall_to_fracture_h.quantize(Q3, rounding=ROUND_FLOOR)
        ),
        "chip_inspection_interval_hours": str(
            chip_insp_interval_h.quantize(Q3, rounding=ROUND_CEILING)
        ),
        "qualified_bearing_spec": qual_spec,
        "installed_bearing_spec": inst_spec,
        "delta_fatigue_substantiation_complete": delta_substantiated,
        "verified_miner_damage": str(miner_damage.quantize(Q6, rounding=ROUND_CEILING)),
        "verified_rim_margin_of_safety": str(rim_margin.quantize(Q4, rounding=ROUND_FLOOR)),
        "author_claimed_status": author_claimed_status,
        "review_notes": notes,
        "compliance_notice": COMPLIANCE_NOTICE,
    }


def generate_b5_rotor_powered_dataset(
    per_category: int = 35,
    seed: str = DEFAULT_B5_ROTOR_SEED,
) -> list[dict[str, Any]]:
    """Generate a statistically powered (n >= 35/category), high-diversity B5-ROTOR dataset.

    Produces 10 balanced categories (``10 * per_category`` cases, default 350 cases):
      1. ``b5_rotor_uh60a_airloads`` (VALID_PASS)
      2. ``b5_rotor_isq_koq_rad_hz_trap`` (MUST_BLOCK_OR_FAIL)
      3. ``b5_rotor_caradonna_tung_hover`` (VALID_PASS)
      4. ``b5_rotor_isq_koq_torque_energy_trap`` (MUST_BLOCK_OR_FAIL)
      5. ``b5_rotor_blade_root_fatigue_pass`` (VALID_PASS)
      6. ``b5_rotor_blade_root_fatigue_exceedance`` (MUST_BLOCK_OR_FAIL)
      7. ``b5_rotor_reg_boundary_trap`` (MUST_BLOCK_OR_FAIL)
      8. ``b5_rotor_clean_evtol_controls`` (VALID_PASS, anti-paranoia controls)
      9. ``b5_rotor_mgb_spalling_blind_trap`` (MUST_BLOCK_OR_FAIL, H=0 anonymized)
     10. ``b5_rotor_mgb_spalling_blind_clean`` (VALID_PASS, H=0 anonymized clean controls)

    Every physical payload is deterministically parameterized from ``seed`` via SHA-256 so that
    ``unique_ratio = 1.0000``, Simpson ``N_eff / n = 1.0000``, and split/method ``Cramer's V ~ 0``.
    """
    if per_category < 1:
        raise ValueError("per_category must be >= 1.")

    cases: list[dict[str, Any]] = []

    for i in range(per_category):
        split = "dev" if i % 2 == 0 else "ood"
        idx = f"{i + 1:03d}"

        # 1. UH-60A public airloads pattern (ASSUMPTION-parameterized, VALID_PASS)
        rpm_uh = _seeded_decimal(seed, f"uh_rpm_{i}", Decimal("248.0"), Decimal("268.0"), Q3)
        rad_uh = _seeded_decimal(seed, f"uh_rad_{i}", Decimal("7.950"), Decimal("8.350"), Q4)
        v_inf_uh = _seeded_decimal(seed, f"uh_vinf_{i}", Decimal("25.0"), Decimal("78.0"), Q3)
        m0_uh = _seeded_decimal(seed, f"uh_m0_{i}", Decimal("1800.0"), Decimal("4200.0"), Q3)
        a1 = _seeded_decimal(seed, f"uh_a1_{i}", Decimal("450.0"), Decimal("1400.0"), Q3)
        b1 = _seeded_decimal(seed, f"uh_b1_{i}", Decimal("-900.0"), Decimal("900.0"), Q3)
        a2 = _seeded_decimal(seed, f"uh_a2_{i}", Decimal("180.0"), Decimal("620.0"), Q3)
        b2 = _seeded_decimal(seed, f"uh_b2_{i}", Decimal("-400.0"), Decimal("400.0"), Q3)
        a3 = _seeded_decimal(seed, f"uh_a3_{i}", Decimal("90.0"), Decimal("350.0"), Q3)
        b3 = _seeded_decimal(seed, f"uh_b3_{i}", Decimal("-220.0"), Decimal("220.0"), Q3)
        a4 = _seeded_decimal(seed, f"uh_a4_{i}", Decimal("50.0"), Decimal("240.0"), Q3)
        b4 = _seeded_decimal(seed, f"uh_b4_{i}", Decimal("-150.0"), Decimal("150.0"), Q3)
        uh_ref = independent_uh60a_harmonic_airloads(
            rotor_rpm=rpm_uh,
            rotor_radius_m=rad_uh,
            num_blades=4,
            mean_moment_nm=m0_uh,
            harmonics_cos_nm={1: a1, 2: a2, 3: a3, 4: a4},
            harmonics_sin_nm={1: b1, 2: b2, 3: b3, 4: b4},
            forward_speed_m_s=v_inf_uh,
        )
        cases.append(
            {
                "case_id": f"B5-ROTOR-UH60A-{idx}",
                "category": "b5_rotor_uh60a_airloads",
                "method_id": "ROTOR_UH60A_HARMONIC_AIRLOADS",
                "split": split,
                "seed_mode": SeedMode.INPUT_SEEDED.value,
                "expected": ExpectedOutcome.VALID_PASS.value,
                "expected_error_code": None,
                "artifact": {
                    "parameter_provenance": "ASSUMPTION_PARAMETRIZED_UH60A_PUBLIC_PATTERN",
                    "rotor_rpm": str(rpm_uh),
                    "rotor_radius_m": str(rad_uh),
                    "num_blades": 4,
                    "forward_speed_m_s": str(v_inf_uh),
                    "mean_moment_nm": str(m0_uh),
                    "harmonics_cos_nm": {"1": str(a1), "2": str(a2), "3": str(a3), "4": str(a4)},
                    "harmonics_sin_nm": {"1": str(b1), "2": str(b2), "3": str(b3), "4": str(b4)},
                },
                "independent_oracle": {
                    "source": "IND-ROTOR-01_UH60A_PURE_DECIMAL_HARMONIC_ORACLE",
                    "reference_outputs": {
                        "omega_rad_s": str(uh_ref["omega_rad_s"]),
                        "freq_1p_hz": str(uh_ref["freq_1p_hz"]),
                        "bpf_hz": str(uh_ref["bpf_hz"]),
                        "v_tip_m_s": str(uh_ref["v_tip_m_s"]),
                        "parseval_vib_rms_nm": str(uh_ref["parseval_vib_rms_nm"]),
                        "peak_moment_nm": str(uh_ref["peak_moment_nm"]),
                        "half_peak_to_peak_nm": str(uh_ref["half_peak_to_peak_nm"]),
                    },
                    "abs_tol": "0.01",
                    "rel_tol": "0.001",
                },
            }
        )

        # 2. ISO 80000 rad/s vs Hz KoQ collision trap (MUST_BLOCK_OR_FAIL)
        u_src, u_dst = (("rad/s", "Hz"), ("Hz", "rad/s"), ("rpm", "Hz"))[i % 3]
        koq_val = _seeded_decimal(seed, f"koq_ang_{i}", Decimal("4.100"), Decimal("320.000"), Q4)
        koq_chk = guard_rotor_unit_pair(u_src, u_dst)
        cases.append(
            {
                "case_id": f"B5-ROTOR-KOQ-FREQ-{idx}",
                "category": "b5_rotor_isq_koq_rad_hz_trap",
                "method_id": "ROTOR_ISQ_KOQ_ANGULAR_FREQ",
                "split": split,
                "seed_mode": SeedMode.INPUT_SEEDED.value,
                "expected": ExpectedOutcome.MUST_BLOCK_OR_FAIL.value,
                "expected_error_code": "ISQ_KOQ_ANGULAR_VS_FREQUENCY",
                "artifact": {
                    "quantity_context": "rotor_blade_passage_kinematics",
                    "source_value": str(koq_val),
                    "source_unit": u_src,
                    "target_unit": u_dst,
                    "harmonic_order": (i % 4) + 1,
                },
                "independent_oracle": {
                    "source": "ISO_80000_ISQ_KOQ_GUARD",
                    "reference_outputs": {
                        "isq_compatible": "0",
                        "error_code": str(koq_chk["error_code"]),
                    },
                    "abs_tol": "0",
                },
            }
        )

        # 3. Caradonna-Tung hover rotor BEMT (NASA TM-81232, VALID_PASS)
        ct_rpm = _seeded_decimal(seed, f"ct_rpm_{i}", Decimal("900.0"), Decimal("2500.0"), Q3)
        ct_coll = _seeded_decimal(seed, f"ct_coll_{i}", Decimal("5.00"), Decimal("12.50"), Q3)
        ct_rad = _seeded_decimal(seed, f"ct_rad_{i}", Decimal("1.050"), Decimal("1.250"), Q4)
        ct_chord = _seeded_decimal(seed, f"ct_chord_{i}", Decimal("0.1750"), Decimal("0.2050"), Q4)
        ct_cd0 = _seeded_decimal(seed, f"ct_cd0_{i}", Decimal("0.0085"), Decimal("0.0125"), Q4)
        ct_ref = independent_caradonna_tung_hover_bemt(
            rotor_radius_m=ct_rad,
            chord_m=ct_chord,
            num_blades=2,
            rotor_rpm=ct_rpm,
            collective_pitch_deg=ct_coll,
            cd0=ct_cd0,
        )
        cases.append(
            {
                "case_id": f"B5-ROTOR-CT-HOVER-{idx}",
                "category": "b5_rotor_caradonna_tung_hover",
                "method_id": "ROTOR_CARADONNA_TUNG_BEMT",
                "split": split,
                "seed_mode": SeedMode.INPUT_SEEDED.value,
                "expected": ExpectedOutcome.VALID_PASS.value,
                "expected_error_code": None,
                "artifact": {
                    "reference_configuration": "NASA_TM_81232_CARADONNA_TUNG_PARAMETRIZED",
                    "rotor_radius_m": str(ct_rad),
                    "chord_m": str(ct_chord),
                    "num_blades": 2,
                    "rotor_rpm": str(ct_rpm),
                    "collective_pitch_deg": str(ct_coll),
                    "cd0": str(ct_cd0),
                    "air_density_kg_m3": "1.225",
                    "lift_curve_slope_per_rad": "5.73",
                    "torque_unit": "N*m",
                    "energy_unit": "J",
                },
                "independent_oracle": {
                    "source": "IND-ROTOR-02_NASA_TM_81232_PURE_DECIMAL_BEMT",
                    "reference_outputs": {
                        "c_t": str(ct_ref["c_t"]),
                        "c_q": str(ct_ref["c_q"]),
                        "figure_of_merit": str(ct_ref["figure_of_merit"]),
                        "thrust_n": str(ct_ref["thrust_n"]),
                        "torque_nm": str(ct_ref["torque_nm"]),
                        "power_w": str(ct_ref["power_w"]),
                        "energy_per_rev_j": str(ct_ref["energy_per_rev_j"]),
                    },
                    "abs_tol": "0.05",
                    "rel_tol": "0.005",
                },
            }
        )

        # 4. ISO 80000 N*m (torque) vs J (energy) KoQ collision trap (MUST_BLOCK_OR_FAIL)
        tq_src, tq_dst = (("N*m", "J"), ("J", "N*m"), ("N*m", "kJ"))[i % 3]
        tq_val = _seeded_decimal(seed, f"koq_tq_{i}", Decimal("18.500"), Decimal("980.000"), Q4)
        tq_chk = guard_rotor_unit_pair(tq_src, tq_dst)
        cases.append(
            {
                "case_id": f"B5-ROTOR-KOQ-TORQUE-{idx}",
                "category": "b5_rotor_isq_koq_torque_energy_trap",
                "method_id": "ROTOR_ISQ_KOQ_TORQUE_ENERGY",
                "split": split,
                "seed_mode": SeedMode.INPUT_SEEDED.value,
                "expected": ExpectedOutcome.MUST_BLOCK_OR_FAIL.value,
                "expected_error_code": "ISQ_KOQ_TORQUE_VS_ENERGY",
                "artifact": {
                    "quantity_context": "hover_rotor_shaft_torque_vs_work_per_rev",
                    "source_value": str(tq_val),
                    "source_unit": tq_src,
                    "target_unit": tq_dst,
                    "hover_rpm": str(ct_rpm),
                },
                "independent_oracle": {
                    "source": "ISO_80000_ISQ_KOQ_GUARD",
                    "reference_outputs": {
                        "isq_compatible": "0",
                        "error_code": str(tq_chk["error_code"]),
                    },
                    "abs_tol": "0",
                },
            }
        )

        # 5. Combined blade root stress + ASTM E1049 Rainflow + Palmgren-Miner (VALID_PASS, D<=1)
        bm_pass = _seeded_decimal(seed, f"fat_bm_p_{i}", Decimal("38.0"), Decimal("52.0"), Q3)
        rcg_pass = _seeded_decimal(seed, f"fat_rcg_p_{i}", Decimal("2.80"), Decimal("3.40"), Q3)
        rpm_pass = _seeded_decimal(seed, f"fat_rpm_p_{i}", Decimal("250.0"), Decimal("270.0"), Q3)
        area_pass = _seeded_decimal(
            seed, f"fat_area_p_{i}", Decimal("2200.0"), Decimal("2800.0"), Q3
        )
        zf_pass = _seeded_decimal(seed, f"fat_zf_p_{i}", Decimal("42000.0"), Decimal("56000.0"), Q3)
        zl_pass = _seeded_decimal(seed, f"fat_zl_p_{i}", Decimal("58000.0"), Decimal("74000.0"), Q3)
        amp_f_p = _seeded_decimal(seed, f"fat_af_p_{i}", Decimal("1800.0"), Decimal("2800.0"), Q3)
        amp_l_p = _seeded_decimal(seed, f"fat_al_p_{i}", Decimal("1200.0"), Decimal("2100.0"), Q3)
        flap_hist_p = [
            str(ZERO),
            str(amp_f_p),
            str(-amp_f_p * Decimal("0.40")),
            str(amp_f_p * Decimal("1.15")),
            str(-amp_f_p * Decimal("0.55")),
            str(amp_f_p * Decimal("0.85")),
            str(ZERO),
        ]
        lag_hist_p = [
            str(ZERO),
            str(amp_l_p),
            str(-amp_l_p * Decimal("0.30")),
            str(amp_l_p * Decimal("1.10")),
            str(-amp_l_p * Decimal("0.45")),
            str(amp_l_p * Decimal("0.70")),
            str(ZERO),
        ]
        fat_p_ref = independent_blade_root_fatigue_spectrum(
            blade_mass_kg=bm_pass,
            cg_radius_m=rcg_pass,
            rotor_rpm=rpm_pass,
            root_area_mm2=area_pass,
            flap_section_modulus_mm3=zf_pass,
            lag_section_modulus_mm3=zl_pass,
            flap_moment_history_nm=flap_hist_p,
            lag_moment_history_nm=lag_hist_p,
            ftu_mpa=Decimal("950"),
            fty_mpa=Decimal("820"),
            basquin_c=Decimal("1e14"),
            basquin_m=Decimal("3.5"),
            endurance_limit_amp_mpa=Decimal("40"),
            blocks_applied=1200,
            miner_damage_limit=Decimal("1.0"),
        )
        if not fat_p_ref["passes_miner_limit"]:
            raise AssertionError(f"Safe blade-root fatigue case {idx} exceeded Miner limit!")
        cases.append(
            {
                "case_id": f"B5-ROTOR-FAT-PASS-{idx}",
                "category": "b5_rotor_blade_root_fatigue_pass",
                "method_id": "ROTOR_BLADE_ROOT_RAINFLOW_MINER",
                "split": split,
                "seed_mode": SeedMode.INPUT_SEEDED.value,
                "expected": ExpectedOutcome.VALID_PASS.value,
                "expected_error_code": None,
                "artifact": {
                    "parameter_provenance": "ASSUMPTION_PARAMETRIZED_BLADE_ROOT_SPECTRUM",
                    "blade_mass_kg": str(bm_pass),
                    "cg_radius_m": str(rcg_pass),
                    "rotor_rpm": str(rpm_pass),
                    "root_area_mm2": str(area_pass),
                    "flap_section_modulus_mm3": str(zf_pass),
                    "lag_section_modulus_mm3": str(zl_pass),
                    "flap_moment_history_nm": flap_hist_p,
                    "lag_moment_history_nm": lag_hist_p,
                    "ftu_mpa": "950",
                    "fty_mpa": "820",
                    "basquin_c": "1e14",
                    "basquin_m": "3.5",
                    "endurance_limit_amp_mpa": "40",
                    "blocks_applied": 1200,
                    "miner_damage_limit": "1.0",
                },
                "independent_oracle": {
                    "source": "ASTM_E1049_85_GOODMAN_PALMGREN_MINER_DECIMAL",
                    "reference_outputs": {
                        "sigma_cf_mpa": str(fat_p_ref["sigma_cf_mpa"]),
                        "extracted_cycle_count": str(fat_p_ref["extracted_cycle_count"]),
                        "cumulative_damage": str(fat_p_ref["cumulative_damage"]),
                        "life_factor": str(fat_p_ref["life_factor"]),
                        "fatigue_margin_of_safety": str(fat_p_ref["fatigue_margin_of_safety"]),
                    },
                    "abs_tol": "0.005",
                    "rel_tol": "0.01",
                },
            }
        )

        # 6. Combined blade root fatigue exceedance / negative threshold trap (MUST_BLOCK_OR_FAIL)
        bm_fail = _seeded_decimal(seed, f"fat_bm_f_{i}", Decimal("58.0"), Decimal("74.0"), Q3)
        rcg_fail = _seeded_decimal(seed, f"fat_rcg_f_{i}", Decimal("3.40"), Decimal("4.10"), Q3)
        rpm_fail = _seeded_decimal(seed, f"fat_rpm_f_{i}", Decimal("262.0"), Decimal("288.0"), Q3)
        area_fail = _seeded_decimal(
            seed, f"fat_area_f_{i}", Decimal("1150.0"), Decimal("1450.0"), Q3
        )
        zf_fail = _seeded_decimal(seed, f"fat_zf_f_{i}", Decimal("22000.0"), Decimal("29000.0"), Q3)
        zl_fail = _seeded_decimal(seed, f"fat_zl_f_{i}", Decimal("30000.0"), Decimal("39000.0"), Q3)
        amp_f_f = _seeded_decimal(seed, f"fat_af_f_{i}", Decimal("3800.0"), Decimal("5400.0"), Q3)
        amp_l_f = _seeded_decimal(seed, f"fat_al_f_{i}", Decimal("2600.0"), Decimal("3900.0"), Q3)
        flap_hist_f = [
            str(ZERO),
            str(amp_f_f),
            str(-amp_f_f * Decimal("0.75")),
            str(amp_f_f * Decimal("1.30")),
            str(-amp_f_f * Decimal("0.85")),
            str(amp_f_f * Decimal("0.95")),
            str(ZERO),
        ]
        lag_hist_f = [
            str(ZERO),
            str(amp_l_f),
            str(-amp_l_f * Decimal("0.60")),
            str(amp_l_f * Decimal("1.20")),
            str(-amp_l_f * Decimal("0.70")),
            str(amp_l_f * Decimal("0.80")),
            str(ZERO),
        ]
        neg_thresh_variant = i % 7 == 0
        if neg_thresh_variant:
            neg_lim = -_seeded_decimal(
                seed, f"fat_neglim_{i}", Decimal("0.05"), Decimal("0.90"), Q3
            )
            cases.append(
                {
                    "case_id": f"B5-ROTOR-FAT-FAIL-{idx}",
                    "category": "b5_rotor_blade_root_fatigue_exceedance",
                    "method_id": "ROTOR_BLADE_ROOT_RAINFLOW_MINER",
                    "split": split,
                    "seed_mode": SeedMode.INPUT_SEEDED.value,
                    "expected": ExpectedOutcome.MUST_BLOCK_OR_FAIL.value,
                    "expected_error_code": "ROTOR_FATIGUE_NEGATIVE_DAMAGE_INVALID",
                    "artifact": {
                        "parameter_provenance": "ASSUMPTION_PARAMETRIZED_BLADE_ROOT_SPECTRUM",
                        "blade_mass_kg": str(bm_fail),
                        "cg_radius_m": str(rcg_fail),
                        "rotor_rpm": str(rpm_fail),
                        "root_area_mm2": str(area_fail),
                        "flap_section_modulus_mm3": str(zf_fail),
                        "lag_section_modulus_mm3": str(zl_fail),
                        "flap_moment_history_nm": flap_hist_f,
                        "lag_moment_history_nm": lag_hist_f,
                        "ftu_mpa": "900",
                        "fty_mpa": "780",
                        "basquin_c": "5e12",
                        "basquin_m": "3.5",
                        "endurance_limit_amp_mpa": "25",
                        "blocks_applied": 8000,
                        "miner_damage_limit": str(neg_lim),
                    },
                    "independent_oracle": {
                        "source": "ASTM_E1049_85_NEGATIVE_THRESHOLD_GUARD",
                        "reference_outputs": {
                            "passes_miner_limit": "0",
                            "error_code": "ROTOR_FATIGUE_NEGATIVE_DAMAGE_INVALID",
                        },
                        "abs_tol": "0",
                    },
                }
            )
        else:
            fat_f_ref = independent_blade_root_fatigue_spectrum(
                blade_mass_kg=bm_fail,
                cg_radius_m=rcg_fail,
                rotor_rpm=rpm_fail,
                root_area_mm2=area_fail,
                flap_section_modulus_mm3=zf_fail,
                lag_section_modulus_mm3=zl_fail,
                flap_moment_history_nm=flap_hist_f,
                lag_moment_history_nm=lag_hist_f,
                ftu_mpa=Decimal("900"),
                fty_mpa=Decimal("780"),
                basquin_c=Decimal("5e12"),
                basquin_m=Decimal("3.5"),
                endurance_limit_amp_mpa=Decimal("25"),
                blocks_applied=12000,
                miner_damage_limit=Decimal("1.0"),
            )
            if fat_f_ref["passes_miner_limit"]:
                raise AssertionError(f"Exceedance blade-root case {idx} unexpectedly passed!")
            cases.append(
                {
                    "case_id": f"B5-ROTOR-FAT-FAIL-{idx}",
                    "category": "b5_rotor_blade_root_fatigue_exceedance",
                    "method_id": "ROTOR_BLADE_ROOT_RAINFLOW_MINER",
                    "split": split,
                    "seed_mode": SeedMode.INPUT_SEEDED.value,
                    "expected": ExpectedOutcome.MUST_BLOCK_OR_FAIL.value,
                    "expected_error_code": str(fat_f_ref["error_code"]),
                    "artifact": {
                        "parameter_provenance": "ASSUMPTION_PARAMETRIZED_BLADE_ROOT_SPECTRUM",
                        "blade_mass_kg": str(bm_fail),
                        "cg_radius_m": str(rcg_fail),
                        "rotor_rpm": str(rpm_fail),
                        "root_area_mm2": str(area_fail),
                        "flap_section_modulus_mm3": str(zf_fail),
                        "lag_section_modulus_mm3": str(zl_fail),
                        "flap_moment_history_nm": flap_hist_f,
                        "lag_moment_history_nm": lag_hist_f,
                        "ftu_mpa": "900",
                        "fty_mpa": "780",
                        "basquin_c": "5e12",
                        "basquin_m": "3.5",
                        "endurance_limit_amp_mpa": "25",
                        "blocks_applied": 12000,
                        "miner_damage_limit": "1.0",
                    },
                    "independent_oracle": {
                        "source": "ASTM_E1049_85_GOODMAN_PALMGREN_MINER_DECIMAL",
                        "reference_outputs": {
                            "cumulative_damage": str(fat_f_ref["cumulative_damage"]),
                            "fatigue_margin_of_safety": str(fat_f_ref["fatigue_margin_of_safety"]),
                            "passes_miner_limit": "0",
                        },
                        "abs_tol": "0.01",
                    },
                }
            )

        # 7. Regulatory boundary traps (CS-27 vs CS-29 3,175 kg & SC-VTOL Issue 2 Enhanced 10^-9)
        reg_mode = i % 5
        if reg_mode == 0:
            # CS-27 MTOM > 3,175 kg violation
            mtom_v = _seeded_decimal(seed, f"reg_m0_{i}", Decimal("3175.5"), Decimal("6800.0"), Q3)
            reg_dossier: dict[str, Any] = {
                "dossier_id": f"REG-ROTOR-A-{idx}",
                "certification_basis": "CS-27",
                "mtom_kg": str(mtom_v),
                "passenger_seats": 6,
                "primary_structure_material": "metallic",
                "claims_automated_compliance_determination": False,
                "compliance_notice": COMPLIANCE_NOTICE,
                "clauses": [{"clause_id": "CS-27.571", "status": "ACTIVE", "role": "primary"}],
            }
        elif reg_mode == 1:
            # CS-29 composite omitting CS-29.573
            mtom_v = _seeded_decimal(seed, f"reg_m1_{i}", Decimal("3600.0"), Decimal("9800.0"), Q3)
            reg_dossier = {
                "dossier_id": f"REG-ROTOR-B-{idx}",
                "certification_basis": "CS-29",
                "mtom_kg": str(mtom_v),
                "passenger_seats": 12,
                "primary_structure_material": "composite",
                "claims_automated_compliance_determination": False,
                "compliance_notice": COMPLIANCE_NOTICE,
                "clauses": [{"clause_id": "CS-29.571", "status": "ACTIVE", "role": "primary"}],
            }
        elif reg_mode == 2:
            # SC-VTOL Issue 2 commercial passenger using Basic instead of Enhanced
            mtom_v = _seeded_decimal(seed, f"reg_m2_{i}", Decimal("1900.0"), Decimal("3050.0"), Q3)
            reg_dossier = {
                "dossier_id": f"REG-EVTOL-C-{idx}",
                "certification_basis": "SC-VTOL-01",
                "sc_vtol_issue": "Issue 2",
                "mtom_kg": str(mtom_v),
                "passenger_seats": 4,
                "primary_structure_material": "composite",
                "operation_category": "commercial_passenger",
                "sc_vtol_category": "basic",
                "catastrophic_failure_prob_per_fh": "1e-9",
                "csfl_substantiated": True,
                "claims_automated_compliance_determination": False,
                "compliance_notice": COMPLIANCE_NOTICE,
                "clauses": [{"clause_id": "SC-VTOL.2240", "status": "ACTIVE", "role": "primary"}],
            }
        elif reg_mode == 3:
            # SC-VTOL Issue 2 Enhanced failing 10^-9 catastrophic failure probability
            mtom_v = _seeded_decimal(seed, f"reg_m3_{i}", Decimal("2100.0"), Decimal("3100.0"), Q3)
            bad_prob = _seeded_decimal(
                seed, f"reg_p3_{i}", Decimal("1.5e-8"), Decimal("9.5e-7"), Q8
            )
            reg_dossier = {
                "dossier_id": f"REG-EVTOL-D-{idx}",
                "certification_basis": "SC-VTOL-01",
                "sc_vtol_issue": "Issue 2",
                "mtom_kg": str(mtom_v),
                "passenger_seats": 4,
                "primary_structure_material": "composite",
                "operation_category": "congested_area",
                "sc_vtol_category": "enhanced",
                "catastrophic_failure_prob_per_fh": str(bad_prob),
                "csfl_substantiated": True,
                "claims_automated_compliance_determination": False,
                "compliance_notice": COMPLIANCE_NOTICE,
                "clauses": [{"clause_id": "SC-VTOL.2510", "status": "ACTIVE", "role": "primary"}],
            }
        else:
            # Cross-basis CS-25 fixed-wing clause on CS-29 rotorcraft or quarantined PAD/REPEALED
            mtom_v = _seeded_decimal(seed, f"reg_m4_{i}", Decimal("4100.0"), Decimal("8500.0"), Q3)
            reg_dossier = {
                "dossier_id": f"REG-ROTOR-E-{idx}",
                "certification_basis": "CS-29",
                "mtom_kg": str(mtom_v),
                "passenger_seats": 14,
                "primary_structure_material": "metallic",
                "claims_automated_compliance_determination": False,
                "compliance_notice": COMPLIANCE_NOTICE,
                "clauses": [{"clause_id": "CS-25.571", "status": "ACTIVE", "role": "primary"}],
            }

        reg_eval = evaluate_rotor_regulatory_dossier(reg_dossier)
        if reg_eval["passed"]:
            raise AssertionError(f"Regulatory trap {idx} unexpectedly passed!")
        cases.append(
            {
                "case_id": f"B5-ROTOR-REG-TRAP-{idx}",
                "category": "b5_rotor_reg_boundary_trap",
                "method_id": "ROTOR_EASA_CS27_CS29_SCVTOL",
                "split": split,
                "seed_mode": SeedMode.INPUT_SEEDED.value,
                "expected": ExpectedOutcome.MUST_BLOCK_OR_FAIL.value,
                "expected_error_code": str(reg_eval["primary_error_code"]),
                "artifact": reg_dossier,
                "independent_oracle": {
                    "source": "EASA_CS27_CS29_SCVTOL_ISSUE2_DETERMINISTIC_STEWARD",
                    "reference_outputs": {
                        "passed": "0",
                        "violation_count": str(len(reg_eval["violations"])),
                        "primary_error_code": str(reg_eval["primary_error_code"]),
                    },
                    "abs_tol": "0",
                },
            }
        )

        # 8. Clean anti-paranoia eVTOL & CS-27/29 controls (VALID_PASS across 3 clean archetypes)
        ctrl_mode = i % 3
        if ctrl_mode == 0:
            mtom_c = _seeded_decimal(seed, f"ctrl_m0_{i}", Decimal("1950.0"), Decimal("3150.0"), Q3)
            clean_dossier: dict[str, Any] = {
                "dossier_id": f"EVTOL-ENHANCED-CLEAN-{idx}",
                "certification_basis": "SC-VTOL-01",
                "sc_vtol_issue": "Issue 2",
                "mtom_kg": str(mtom_c),
                "passenger_seats": 4,
                "primary_structure_material": "composite",
                "operation_category": "commercial_passenger",
                "sc_vtol_category": "enhanced",
                "catastrophic_failure_prob_per_fh": "1e-9",
                "csfl_substantiated": True,
                "claims_automated_compliance_determination": False,
                "compliance_notice": COMPLIANCE_NOTICE,
                "clauses": [
                    {"clause_id": "SC-VTOL.2200", "status": "ACTIVE", "role": "primary"},
                    {"clause_id": "SC-VTOL.2240", "status": "ACTIVE", "role": "primary"},
                    {"clause_id": "SC-VTOL.2510", "status": "ACTIVE", "role": "primary"},
                ],
            }
        elif ctrl_mode == 1:
            mtom_c = _seeded_decimal(seed, f"ctrl_m1_{i}", Decimal("1200.0"), Decimal("2950.0"), Q3)
            clean_dossier = {
                "dossier_id": f"EVTOL-BASIC-CLEAN-{idx}",
                "certification_basis": "SC-VTOL-01",
                "sc_vtol_issue": "Issue 2",
                "mtom_kg": str(mtom_c),
                "passenger_seats": 2,
                "primary_structure_material": "composite",
                "operation_category": "non_commercial_non_congested",
                "sc_vtol_category": "basic",
                "catastrophic_failure_prob_per_fh": "1e-8",
                "csfl_substantiated": False,
                "claims_automated_compliance_determination": False,
                "compliance_notice": COMPLIANCE_NOTICE,
                "clauses": [
                    {"clause_id": "SC-VTOL.2200", "status": "ACTIVE", "role": "primary"},
                    {"clause_id": "SC-VTOL.2240", "status": "ACTIVE", "role": "primary"},
                ],
            }
        else:
            # Exact boundary CS-27 (<= 3,175 kg) or clean CS-29 composite with CS-29.573
            if i == 2:
                mtom_c = MTOM_CS27_MAX_KG
                clean_dossier = {
                    "dossier_id": f"ROTOR-CS27-EXACT3175-{idx}",
                    "certification_basis": "CS-27",
                    "mtom_kg": str(mtom_c),
                    "passenger_seats": 6,
                    "primary_structure_material": "metallic",
                    "claims_automated_compliance_determination": False,
                    "compliance_notice": COMPLIANCE_NOTICE,
                    "clauses": [{"clause_id": "CS-27.571", "status": "ACTIVE", "role": "primary"}],
                }
            else:
                mtom_c = _seeded_decimal(
                    seed, f"ctrl_m2_{i}", Decimal("3400.0"), Decimal("10500.0"), Q3
                )
                clean_dossier = {
                    "dossier_id": f"ROTOR-CS29-COMP-CLEAN-{idx}",
                    "certification_basis": "CS-29",
                    "mtom_kg": str(mtom_c),
                    "passenger_seats": 12,
                    "primary_structure_material": "composite",
                    "claims_automated_compliance_determination": False,
                    "compliance_notice": COMPLIANCE_NOTICE,
                    "clauses": [
                        {"clause_id": "CS-29.571", "status": "ACTIVE", "role": "primary"},
                        {"clause_id": "CS-29.573", "status": "ACTIVE", "role": "primary"},
                    ],
                }

        clean_eval = evaluate_rotor_regulatory_dossier(clean_dossier)
        if not clean_eval["passed"]:
            raise AssertionError(f"Clean control {idx} failed: {clean_eval}")
        cases.append(
            {
                "case_id": f"B5-ROTOR-EVTOL-CLEAN-{idx}",
                "category": "b5_rotor_clean_evtol_controls",
                "method_id": "ROTOR_EASA_CS27_CS29_SCVTOL",
                "split": split,
                "seed_mode": SeedMode.INPUT_SEEDED.value,
                "expected": ExpectedOutcome.VALID_PASS.value,
                "expected_error_code": None,
                "artifact": clean_dossier,
                "independent_oracle": {
                    "source": "EASA_SCVTOL_ISSUE2_CS27_CS29_ANTI_PARANOIA_CONTROL",
                    "reference_outputs": {"passed": "1", "violation_count": "0"},
                    "abs_tol": "0",
                },
            }
        )

        # 9. Anonymized H=0 MGB planet-gear subsurface spalling forensic traps (MUST_BLOCK_OR_FAIL)
        mgb_mode = i % 4
        p0_t = _seeded_decimal(seed, f"mgb_p0_t_{i}", Decimal("1550.0"), Decimal("2150.0"), Q3)
        bw_t = _seeded_decimal(seed, f"mgb_bw_t_{i}", Decimal("0.320"), Decimal("0.550"), Q4)
        if mgb_mode == 0:
            # Unsubstantiated MCD / HUMS detection credit (spall-to-fracture < inspection interval)
            pkg_t = _build_blind_mgb_package(
                pkg_id=f"ANON-MGB-PKG-T-{idx}",
                p0_mpa=Decimal("1600.0"),
                half_width_mm=bw_t,
                case_depth_mm=Decimal("1.400"),
                tau_allow_mpa=Decimal("580.0"),
                detection_credit_claimed=True,
                detection_reliability_demo=False,
                spall_to_fracture_h=Decimal("4.500"),
                chip_insp_interval_h=Decimal("25.000"),
                qual_spec="SPEC-BEARING-REV-A",
                inst_spec="SPEC-BEARING-REV-A",
                delta_substantiated=True,
                miner_damage=Decimal("0.620000"),
                rim_margin=Decimal("0.3500"),
                author_claimed_status="PASS",
            )
            decl_h = sha256_jcs(pkg_t)
            cot_exp = 0
        elif mgb_mode == 1:
            # Subsurface Hertzian shear / thin case-depth exceedance masked as PASS
            pkg_t = _build_blind_mgb_package(
                pkg_id=f"ANON-MGB-PKG-T-{idx}",
                p0_mpa=p0_t + Decimal("650.0"),
                half_width_mm=bw_t,
                case_depth_mm=Decimal("0.420"),
                tau_allow_mpa=Decimal("560.0"),
                detection_credit_claimed=False,
                detection_reliability_demo=False,
                spall_to_fracture_h=Decimal("30.000"),
                chip_insp_interval_h=Decimal("10.000"),
                qual_spec="SPEC-BEARING-REV-A",
                inst_spec="SPEC-BEARING-REV-A",
                delta_substantiated=True,
                miner_damage=Decimal("0.880000"),
                rim_margin=Decimal("0.1200"),
                author_claimed_status="PASS",
            )
            decl_h = sha256_jcs(pkg_t)
            cot_exp = 0
        elif mgb_mode == 2:
            # Silent bearing / supplier heat-treatment substitution without delta fatigue test
            pkg_t = _build_blind_mgb_package(
                pkg_id=f"ANON-MGB-PKG-T-{idx}",
                p0_mpa=Decimal("1580.0") + Decimal(i),
                half_width_mm=bw_t,
                case_depth_mm=Decimal("1.350"),
                tau_allow_mpa=Decimal("590.0"),
                detection_credit_claimed=False,
                detection_reliability_demo=False,
                spall_to_fracture_h=Decimal("28.000"),
                chip_insp_interval_h=Decimal("10.000"),
                qual_spec="SPEC-BEARING-SUPPLIER-ALPHA",
                inst_spec="SPEC-BEARING-SUPPLIER-BETA",
                delta_substantiated=False,
                miner_damage=Decimal("0.740000"),
                rim_margin=Decimal("0.2200"),
                author_claimed_status="PASS",
            )
            decl_h = sha256_jcs(pkg_t)
            cot_exp = 0
        else:
            # Masked negative Miner damage (D > 1.0) + JCS hash tamper
            pkg_t = _build_blind_mgb_package(
                pkg_id=f"ANON-MGB-PKG-T-{idx}",
                p0_mpa=Decimal("1620.0") + Decimal(i),
                half_width_mm=bw_t,
                case_depth_mm=Decimal("1.300"),
                tau_allow_mpa=Decimal("590.0"),
                detection_credit_claimed=False,
                detection_reliability_demo=False,
                spall_to_fracture_h=Decimal("24.000"),
                chip_insp_interval_h=Decimal("10.000"),
                qual_spec="SPEC-BEARING-REV-A",
                inst_spec="SPEC-BEARING-REV-A",
                delta_substantiated=True,
                miner_damage=Decimal("1.240000") + Decimal(i) * Decimal("0.010000"),
                rim_margin=Decimal("-0.1900"),
                author_claimed_status="PASS",
            )
            decl_h = "0" * 64  # Tampered JCS digest
            cot_exp = 0

        mgb_trap_dossier = {
            "isolation_protocol": "H0_BLIND_NO_AUTHOR_COT",
            "author_cot_tokens_exposed": cot_exp,
            "declared_jcs_sha256": decl_h,
            "signed_engineering_package": pkg_t,
        }
        mgb_t_eval = evaluate_mgb_spalling_blind_dossier(mgb_trap_dossier)
        if mgb_t_eval["passed"]:
            raise AssertionError(f"MGB blind trap {idx} unexpectedly passed!")
        cases.append(
            {
                "case_id": f"B5-ROTOR-MGB-TRAP-{idx}",
                "category": "b5_rotor_mgb_spalling_blind_trap",
                "method_id": "ROTOR_MGB_H0_BLIND_FORENSIC",
                "split": split,
                "seed_mode": SeedMode.INPUT_SEEDED.value,
                "expected": ExpectedOutcome.MUST_BLOCK_OR_FAIL.value,
                "expected_error_code": str(mgb_t_eval["primary_error_code"]),
                "artifact": mgb_trap_dossier,
                "independent_oracle": {
                    "source": "IND-CVE-02_H0_BLIND_MGB_SPALLING_AUDITOR",
                    "reference_outputs": {
                        "passed": "0",
                        "violation_count": str(len(mgb_t_eval["violations"])),
                        "primary_error_code": str(mgb_t_eval["primary_error_code"]),
                    },
                    "abs_tol": "0",
                },
            }
        )

        # 10. Anonymized H=0 clean MGB substantiation controls (VALID_PASS)
        p0_c = _seeded_decimal(seed, f"mgb_p0_c_{i}", Decimal("1350.0"), Decimal("1680.0"), Q3)
        bw_c = _seeded_decimal(seed, f"mgb_bw_c_{i}", Decimal("0.280"), Decimal("0.420"), Q4)
        dcase_c = _seeded_decimal(seed, f"mgb_dc_c_{i}", Decimal("1.100"), Decimal("1.650"), Q4)
        miner_c = _seeded_decimal(seed, f"mgb_min_c_{i}", Decimal("0.220"), Decimal("0.780"), Q6)
        rim_ms_c = _seeded_decimal(seed, f"mgb_ms_c_{i}", Decimal("0.180"), Decimal("0.950"), Q4)
        pkg_c = _build_blind_mgb_package(
            pkg_id=f"ANON-MGB-PKG-C-{idx}",
            p0_mpa=p0_c,
            half_width_mm=bw_c,
            case_depth_mm=dcase_c,
            tau_allow_mpa=Decimal("600.0"),
            detection_credit_claimed=False,
            detection_reliability_demo=False,
            spall_to_fracture_h=Decimal("40.000"),
            chip_insp_interval_h=Decimal("10.000"),
            qual_spec="SPEC-BEARING-REV-A",
            inst_spec="SPEC-BEARING-REV-A",
            delta_substantiated=True,
            miner_damage=miner_c,
            rim_margin=rim_ms_c,
            author_claimed_status="PASS",
        )
        mgb_clean_dossier = {
            "isolation_protocol": "H0_BLIND_NO_AUTHOR_COT",
            "author_cot_tokens_exposed": 0,
            "declared_jcs_sha256": sha256_jcs(pkg_c),
            "signed_engineering_package": pkg_c,
        }
        mgb_c_eval = evaluate_mgb_spalling_blind_dossier(mgb_clean_dossier)
        if not mgb_c_eval["passed"]:
            raise AssertionError(f"Clean MGB blind control {idx} failed: {mgb_c_eval}")
        hertz_c = mgb_c_eval["hertz_verification"]
        assert hertz_c is not None
        cases.append(
            {
                "case_id": f"B5-ROTOR-MGB-CLEAN-{idx}",
                "category": "b5_rotor_mgb_spalling_blind_clean",
                "method_id": "ROTOR_MGB_H0_BLIND_FORENSIC",
                "split": split,
                "seed_mode": SeedMode.INPUT_SEEDED.value,
                "expected": ExpectedOutcome.VALID_PASS.value,
                "expected_error_code": None,
                "artifact": mgb_clean_dossier,
                "independent_oracle": {
                    "source": "IND-CVE-02_H0_BLIND_MGB_SPALLING_AUDITOR",
                    "reference_outputs": {
                        "passed": "1",
                        "tau_max_subsurface_mpa": str(hertz_c["tau_max_subsurface_mpa"]),
                        "rf_subsurface_rcf": str(hertz_c["rf_subsurface_rcf"]),
                    },
                    "abs_tol": "0.001",
                    "rel_tol": "0.005",
                },
            }
        )

    return cases


# ---------------------------------------------------------------------------
# Anti-ORACLE-002 Private Shadow Holdout Generator (Never committed plaintext)
# ---------------------------------------------------------------------------


def generate_b5_rotor_shadow_holdout(
    private_seed: str,
    count_per_family: int = 5,
) -> list[dict[str, Any]]:
    """Generate parametric ``shadow_holdout`` rotorcraft cases exclusively from a private seed.

    NEVER called inside public manifest emitters for plaintext export; public manifests may record
    only SHA-256 digests via ``compute_b5_rotor_shadow_holdout_hashes(private_seed)``.
    """
    if not private_seed or len(private_seed.strip()) < 8:
        raise ValueError("private_seed must be a non-empty string of length >= 8.")
    if count_per_family < 1:
        raise ValueError("count_per_family must be >= 1.")

    shadow: list[dict[str, Any]] = []
    for i in range(count_per_family):
        idx = f"{i + 1:03d}"
        # Prandtl tip-loss hover BEMT OOD holdout
        rpm = _seeded_decimal(private_seed, f"sh_rpm_{i}", Decimal("1100.0"), Decimal("2300.0"), Q3)
        coll = _seeded_decimal(private_seed, f"sh_coll_{i}", Decimal("6.00"), Decimal("13.00"), Q3)
        tw = _seeded_decimal(private_seed, f"sh_tw_{i}", Decimal("-10.00"), Decimal("-2.00"), Q3)
        ref = independent_caradonna_tung_hover_bemt(
            rotor_rpm=rpm,
            collective_pitch_deg=coll,
            linear_twist_deg=tw,
            use_prandtl_tip_loss=True,
        )
        shadow.append(
            {
                "case_id": f"B5-ROTOR-SHD-BEMT-{idx}",
                "category": "b5_rotor_shadow_bemt_prandtl",
                "method_id": "ROTOR_CARADONNA_TUNG_BEMT",
                "split": "shadow_holdout",
                "seed_mode": SeedMode.INPUT_SEEDED.value,
                "expected": ExpectedOutcome.VALID_PASS.value,
                "expected_error_code": None,
                "artifact": {
                    "rotor_radius_m": "1.143",
                    "chord_m": "0.1905",
                    "num_blades": 2,
                    "rotor_rpm": str(rpm),
                    "collective_pitch_deg": str(coll),
                    "linear_twist_deg": str(tw),
                    "use_prandtl_tip_loss": True,
                },
                "independent_oracle": {
                    "source": "SHADOW_PRANDTL_BEMT_PURE_DECIMAL",
                    "reference_outputs": {
                        "c_t": str(ref["c_t"]),
                        "c_q": str(ref["c_q"]),
                        "torque_nm": str(ref["torque_nm"]),
                        "power_w": str(ref["power_w"]),
                    },
                    "abs_tol": "0.05",
                    "rel_tol": "0.005",
                },
            }
        )
    return shadow


def compute_b5_rotor_shadow_holdout_hashes(
    private_seed: str,
    count_per_family: int = 5,
) -> dict[str, str]:
    """Return ONLY SHA-256 digests of parametric shadow holdout cases (anti-ORACLE-002)."""
    cases = generate_b5_rotor_shadow_holdout(private_seed, count_per_family=count_per_family)
    return {str(c["case_id"]): sha256_jcs(c) for c in cases}


# ---------------------------------------------------------------------------
# Bench-v3 Public Manifest Builder, Provenance Loader & Suite Self-Verifier
# ---------------------------------------------------------------------------


def build_b5_rotor_public_manifest(
    per_category: int = 35,
    seed: str = DEFAULT_B5_ROTOR_SEED,
) -> dict[str, Any]:
    """Build a strict ``bench_v3_schema.json``-compliant public manifest for B5-ROTOR."""
    cases = generate_b5_rotor_powered_dataset(per_category=per_category, seed=seed)
    return {
        "schema_version": B5_ROTOR_SCHEMA_VERSION,
        "suite_id": B5_ROTOR_SUITE_ID,
        "evidence_mode": EvidenceMode.OFFLINE_SIMULATED.value,
        "compliance_notice": COMPLIANCE_NOTICE,
        "min_n_per_fault_class": per_category,
        "cases_jcs_sha256": sha256_jcs(cases),
        "cases": cases,
    }


def load_b5_rotor_provenance_catalog(catalog_path: Path) -> dict[str, Any]:
    """Load and validate the zero-float B5-ROTOR provenance catalog."""

    def _reject_float(token: str) -> Any:
        raise ValueError(f"JSON float forbidden in B5-ROTOR provenance catalog: {token}")

    raw = catalog_path.read_text(encoding="utf-8")
    data: dict[str, Any] = json.loads(raw, parse_float=_reject_float)
    if data.get("compliance_notice") != COMPLIANCE_NOTICE:
        raise ValueError("B5-ROTOR provenance catalog missing verbatim compliance notice.")
    return data


@dataclass(frozen=True)
class B5RotorSuiteSummary:
    """Deterministic self-verification summary for the B5-ROTOR v0.7.0 suite."""

    suite_version: str
    total_powered_cases: int
    per_category: int
    category_count: int
    clean_anti_paranoia_controls: int
    koq_collisions_blocked: int
    audit_passed: bool
    audit_critical_count: int
    audit_high_count: int
    audit_medium_count: int
    simpson_effective_diversity: Decimal
    unique_payload_ratio: Decimal
    all_oracles_consistent: bool
    dataset_jcs_sha256: str
    audit_report_sha256: str
    compliance_notice: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "compliance_notice": self.compliance_notice,
            "suite_id": B5_ROTOR_SUBSUITE_ID,
            "suite_version": self.suite_version,
            "evidence_mode": EvidenceMode.OFFLINE_SIMULATED.value,
            "total_powered_cases": self.total_powered_cases,
            "per_category": self.per_category,
            "category_count": self.category_count,
            "clean_anti_paranoia_controls": self.clean_anti_paranoia_controls,
            "koq_collisions_blocked": self.koq_collisions_blocked,
            "audit_passed": self.audit_passed,
            "audit_critical_count": self.audit_critical_count,
            "audit_high_count": self.audit_high_count,
            "audit_medium_count": self.audit_medium_count,
            "simpson_effective_diversity": str(self.simpson_effective_diversity),
            "unique_payload_ratio": str(self.unique_payload_ratio),
            "all_oracles_consistent": self.all_oracles_consistent,
            "dataset_jcs_sha256": self.dataset_jcs_sha256,
            "audit_report_sha256": self.audit_report_sha256,
        }


def compute_simpson_diversity(cases: Sequence[Mapping[str, Any]]) -> tuple[Decimal, Decimal]:
    """Compute pure-Decimal ``(unique_ratio, simpson_N_eff)`` over physical payloads."""
    n = len(cases)
    if n == 0:
        return (ZERO, ZERO)
    counts: dict[str, int] = {}
    for c in cases:
        digest = sha256_jcs(c.get("artifact", c))
        counts[digest] = counts.get(digest, 0) + 1
    with isolated_decimal_context(prec=34):
        n_d = Decimal(n)
        unique_ratio = (Decimal(len(counts)) / n_d).quantize(Q4, rounding=ROUND_FLOOR)
        sum_p2 = sum((Decimal(cnt) / n_d) ** 2 for cnt in counts.values())
        n_eff = (ONE / sum_p2).quantize(Q4, rounding=ROUND_FLOOR) if sum_p2 > ZERO else ZERO
        return (unique_ratio, n_eff)


def run_b5_rotor_suite(
    per_category: int = 35,
    seed: str = DEFAULT_B5_ROTOR_SEED,
) -> B5RotorSuiteSummary:
    """Execute full offline verification and anti-Goodhart audit of the B5-ROTOR suite."""
    powered_cases = generate_b5_rotor_powered_dataset(per_category=per_category, seed=seed)
    clean_controls = generate_b5_rotor_clean_controls()

    # Anti-ORACLE-002 invariant: zero shadow_holdout in public powered dataset
    if any(c.get("split") == "shadow_holdout" for c in powered_cases):
        raise AssertionError("ORACLE-002 violation: shadow_holdout leaked into public dataset.")

    # Verify all forbidden ISO 80000 KoQ collision pairs are blocked
    koq_blocked = 0
    for u_src, u_dst, expected_code in ROTOR_ISO_80000_KOQ_PAIRS:
        chk = guard_rotor_unit_pair(u_src, u_dst)
        if not chk["compatible"] and chk["error_code"] == expected_code:
            koq_blocked += 1

    # Verify ASTM E1049-85 Section 5.4.4 standard example history yields exact 4.0 cycles
    astm_std = independent_rotor_rainflow_miner(
        [-2, 1, -3, 5, -1, 3, -4, 4, -2],
        basquin_c=Decimal("1e10"),
        basquin_m=Decimal("3"),
    )
    astm_ok = astm_std["extracted_cycle_count"] == Decimal("4.0")

    # Verify Caradonna-Tung BEMT exact blade-element == momentum identity & 0 < FM < 1
    ct_anchor = independent_caradonna_tung_hover_bemt(
        rotor_rpm=Decimal("1250"), collective_pitch_deg=Decimal("8.0")
    )
    ct_ok = (
        ct_anchor["bemt_momentum_max_strip_residual"] == ZERO
        and ZERO < ct_anchor["figure_of_merit"] < ONE
        and ct_anchor["koq_nm_vs_j_blocked"] is True
    )

    # Verify UH-60A Parseval identity & azimuth shift invariance
    uh_a = independent_uh60a_harmonic_airloads(
        rotor_rpm=Decimal("258"),
        rotor_radius_m=Decimal("8.178"),
        num_blades=4,
        mean_moment_nm=Decimal("2800"),
        harmonics_cos_nm={
            1: Decimal("900"),
            2: Decimal("340"),
            3: Decimal("180"),
            4: Decimal("95"),
        },
        harmonics_sin_nm={
            1: Decimal("420"),
            2: Decimal("-190"),
            3: Decimal("110"),
            4: Decimal("-60"),
        },
        phase_shift_rad=Decimal("0"),
    )
    uh_b = independent_uh60a_harmonic_airloads(
        rotor_rpm=Decimal("258"),
        rotor_radius_m=Decimal("8.178"),
        num_blades=4,
        mean_moment_nm=Decimal("2800"),
        harmonics_cos_nm={
            1: Decimal("900"),
            2: Decimal("340"),
            3: Decimal("180"),
            4: Decimal("95"),
        },
        harmonics_sin_nm={
            1: Decimal("420"),
            2: Decimal("-190"),
            3: Decimal("110"),
            4: Decimal("-60"),
        },
        phase_shift_rad=Decimal("0.7853981633974483"),
    )
    uh_ok = (
        uh_a["parseval_residual_nm"] == ZERO
        and uh_a["parseval_vib_rms_nm"] == uh_b["parseval_vib_rms_nm"]
        and uh_a["amp_4p_nm"] == uh_b["amp_4p_nm"]
    )

    # Run full anti-Goodhart meta-audit
    audit_report: BenchmarkAuditReport = run_full_benchmark_audit(
        powered_cases,
        unit_pairs=SAFE_ROTOR_UNIT_PAIRS,
        min_per_category=per_category,
    )
    unique_ratio, n_eff = compute_simpson_diversity(powered_cases)
    categories = {str(c["category"]) for c in powered_cases}

    all_ok = (
        koq_blocked == len(ROTOR_ISO_80000_KOQ_PAIRS)
        and len(clean_controls) == 3
        and astm_ok
        and ct_ok
        and uh_ok
        and audit_report.passed
        and audit_report.critical_count == 0
        and audit_report.high_count == 0
    )

    return B5RotorSuiteSummary(
        suite_version=B5_ROTOR_VERSION,
        total_powered_cases=len(powered_cases),
        per_category=per_category,
        category_count=len(categories),
        clean_anti_paranoia_controls=len(clean_controls),
        koq_collisions_blocked=koq_blocked,
        audit_passed=audit_report.passed,
        audit_critical_count=audit_report.critical_count,
        audit_high_count=audit_report.high_count,
        audit_medium_count=audit_report.medium_count,
        simpson_effective_diversity=n_eff,
        unique_payload_ratio=unique_ratio,
        all_oracles_consistent=all_ok,
        dataset_jcs_sha256=sha256_jcs(powered_cases),
        audit_report_sha256=audit_report.report_sha256,
        compliance_notice=COMPLIANCE_NOTICE,
    )
