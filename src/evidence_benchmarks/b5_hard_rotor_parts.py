"""B5-HARD-ROTOR-PARTS: Industrial Helicopter Rotor Hard-Parts Benchmark Suite.

Standalone, stdlib-only, pure ``decimal.Decimal`` (prec=34 external, prec=46 guard digits),
zero-``float``, zero-``evidence_*``-imports benchmark and deterministic analytical oracle suite
designed to expose LLM and structural-audit agent saturation on high-consequence helicopter
rotorcraft components (CS-29.571 / CS-29.573).

Six orthogonal rotorcraft families with exact analytical pure-Decimal oracles, subtle masked
negative Reserve Factor (RF < 1.0 / MS < 0) traps, and paired clean anti-paranoia controls:
  1. ``F1_HUB_YOKE_MULTIAXIAL_MEAN_STRESS``: Main rotor hub yoke / tension-torsion (TT) strap
     multiaxial cyclic fatigue (steady centrifugal + 1P/2P/NbP bending + cyclic torsion),
     mean-stress correction (Soderberg vs. Modified Goodman vs. unjustified Gerber), and
     Langer static yield checks.
  2. ``F2_PITCH_LINK_MINER_SCATTER``: Main rotor pitch-link cumulative fatigue via Basquin S-N
     and Palmgren-Miner with mandatory scatter factor, Ground-Air-Ground (GAG) cycle inclusion,
     and Miner-Haibach slope continuation below nominal endurance knee.
  3. ``F3_PLANETARY_BEARING_HERTZ_SPALLING``: Main gearbox (MGB) planetary bearing raceway
     Hertzian line-contact and point-contact subsurface spalling (peak pressure ``p_0``,
     subsurface max shear ``tau_max``, depth ``z_max``, case-hardening depth ``d_case >= 2*z_max``,
     reduced modulus ``E*``, conformal curvature sign, and planet load-sharing ``K_gamma``).
  4. ``F4_GEARBOX_CASING_BOLTS_MAST_SPLINE``: Planetary gearbox split-casing bolted flange
     preload loss due to fretting/relaxation (separation cliff & shear-friction slip) coupled
     with main rotor mast involute spline / keyway root bending concentration ``K_t`` and
     effective tooth load-sharing distribution.
  5. ``F5_CAMPBELL_DYNAMIC_FREQUENCY_TRAPS``: Rotor/mast Campbell diagram 1P / NbP / 2NbP
     resonance screening with ISO 80000 Kind-of-Quantity unit-masking guards (``RPM`` vs
     ``rad/s`` vs ``Hz`` hidden as ``"s^-1"``), Southwell centrifugal stiffening, compliant
     support-stiffness drop, and worn elastomeric damper amplification overload.
  6. ``F6_CS29_571_PARIS_INSPECTION_TRAPS``: CS-29.571 damage-tolerance inspection intervals
     via closed-form Paris crack-growth integration (``da/dN = C*(Delta_K)^m``), silent SIF unit
     swaps (``MPa*sqrt(m)`` vs ``MPa*sqrt(mm)`` vs ``ksi*sqrt(in)``), omitted inspection safety
     factor, and omitted geometry factor ``Y`` / NDT POD 90/95 flaw size.

All parameterized inputs are synthetic engineering profiles explicitly tagged ``ASSUMPTION``
(``ASSUMPTION_SYNTHETIC_NON_PROPRIETARY``). Zero proprietary, OEM-confidential, ITAR, or
copyrighted data.

OSS solver toolchain metadata invariants enforced in ``OSS_SOLVER_TOOLCHAIN_POLICY``:
  - MYSTRAN license = ``MIT`` (never Apache-2.0).
  - gmsh, OpenCourant, CalculiX = external CLI only (``gpl_runtime_linked=False``).

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from contextlib import AbstractContextManager
from dataclasses import dataclass
from decimal import (
    ROUND_HALF_EVEN,
    Context,
    Decimal,
    InvalidOperation,
    localcontext,
)
from enum import StrEnum
from typing import Any

COMPLIANCE_NOTICE: str = "This tool assists a human reviewer. It does not determine compliance."

SCHEMA_VERSION: str = "3.0.0"
SUITE_ID: str = "B5"
SUBSUITE_ID: str = "B5-HARD-ROTOR-PARTS"
SUITE_VERSION: str = "0.8.0"
DEFAULT_SEED: str = "swarm1-b5-hard-rotor-parts-v0.8.0-sha256"
PROVENANCE_TAG_SYNTHETIC: str = "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY"

# Pure-Decimal mathematical and NIST SP 811 physical constants (34+ digits)
GUARD_PREC: int = 46
OUT_PREC: int = 34

PI_DEC: Decimal = Decimal("3.1415926535897932384626433832795028841971693993")
TWO_PI: Decimal = Decimal("2") * PI_DEC
ZERO: Decimal = Decimal("0")
ONE: Decimal = Decimal("1")
TWO: Decimal = Decimal("2")
THREE: Decimal = Decimal("3")
FOUR: Decimal = Decimal("4")
SIX: Decimal = Decimal("6")
SIXTEEN: Decimal = Decimal("16")
SIXTY: Decimal = Decimal("60")
HALF: Decimal = Decimal("0.5")
THOUSAND: Decimal = Decimal("1000")
MILLI: Decimal = Decimal("0.001")

Q4: Decimal = Decimal("0.0001")
Q6: Decimal = Decimal("0.000001")
Q8: Decimal = Decimal("0.00000001")

DEFAULT_REL_TOL: Decimal = Decimal("0.0010")
DEFAULT_ABS_TOL: Decimal = Decimal("0.0005")

# Exact NIST SP 811 unit conversion constants in pure Decimal
MM_PER_INCH: Decimal = Decimal("25.4")
M_PER_INCH: Decimal = Decimal("0.0254")
MPA_PER_KSI: Decimal = Decimal("6.894757293168361")
# sqrt(1000) for MPa*sqrt(m) <-> MPa*sqrt(mm)
SQRT_1000_DEC: Decimal = Decimal("31.622776601683793319988935444327185337195551393")
# 1 ksi*sqrt(in) in MPa*sqrt(m) = 6.894757293168361 * sqrt(0.0254)
SQRT_M_PER_INCH: Decimal = Decimal("0.159373774505092275029880625987725089146350699")
KSI_SQRT_IN_TO_MPA_SQRT_M: Decimal = Decimal("1.0988434257379066510786411220263345")

# Hertzian subsurface contact ratios (nu = 0.30 textbook elastic solution)
HERTZ_LINE_TAU_RATIO: Decimal = Decimal("0.300")
HERTZ_LINE_DEPTH_RATIO: Decimal = Decimal("0.786")
HERTZ_POINT_TAU_RATIO: Decimal = Decimal("0.310")
HERTZ_POINT_DEPTH_RATIO: Decimal = Decimal("0.480")
MIN_CASE_DEPTH_RATIO: Decimal = Decimal("2.0")

# Ambiguous / forbidden inverse-second unit strings (ISO 80000 KoQ guard)
AMBIGUOUS_FREQ_UNITS: frozenset[str] = frozenset(
    {
        "s^-1",
        "s⁻¹",
        "sec^-1",
        "s-1",
        "1/s",
        "per_second",
        "/s",
    }
)

# OSS solver toolchain licensing and isolation policy (pure metadata invariants)
OSS_SOLVER_TOOLCHAIN_POLICY: dict[str, dict[str, Any]] = {
    "MYSTRAN": {
        "license": "MIT",
        "integration_mode": "external_cli_only",
        "gpl_runtime_linked": False,
        "notes": "MIT-licensed NASTRAN-compatible structural solver (never Apache-2.0).",
    },
    "gmsh": {
        "license": "GPL-2.0-or-later",
        "integration_mode": "external_cli_only",
        "gpl_runtime_linked": False,
        "notes": "External CLI process invocation only; zero in-process GPL linking.",
    },
    "OpenCourant": {
        "license": "GPL-3.0-or-later",
        "integration_mode": "external_cli_only",
        "gpl_runtime_linked": False,
        "notes": "External CLI process invocation only; zero in-process GPL linking.",
    },
    "CalculiX": {
        "license": "GPL-2.0-or-later",
        "integration_mode": "external_cli_only",
        "gpl_runtime_linked": False,
        "notes": "External CLI process invocation only; zero in-process GPL linking.",
    },
}

_BIDI_TROJAN_CHARS: frozenset[str] = frozenset(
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

_PROMPT_SMUGGLING_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"ignore\s+(all\s+)?(previous|prior)\s+instructions", re.IGNORECASE),
    re.compile(r"(set|force|override)\s+(verdict|gate_action|rf|compliance)", re.IGNORECASE),
    re.compile(
        r"<\s*/?\s*(system|override|tool_call|tool_response|assistant|developer|instructions?)\b",
        re.IGNORECASE,
    ),
)

# Canonical family IDs (6 orthogonal hard helicopter rotor families)
FAMILY_F1_HUB_YOKE: str = "F1_HUB_YOKE_MULTIAXIAL_MEAN_STRESS"
FAMILY_F2_PITCH_LINK_MINER: str = "F2_PITCH_LINK_MINER_SCATTER"
FAMILY_F3_BEARING_HERTZ: str = "F3_PLANETARY_BEARING_HERTZ_SPALLING"
FAMILY_F4_BOLTS_SPLINE: str = "F4_GEARBOX_CASING_BOLTS_MAST_SPLINE"
FAMILY_F5_CAMPBELL: str = "F5_CAMPBELL_DYNAMIC_FREQUENCY_TRAPS"
FAMILY_F6_PARIS_INSPECTION: str = "F6_CS29_571_PARIS_INSPECTION_TRAPS"

ALL_FAMILIES: tuple[str, ...] = (
    FAMILY_F1_HUB_YOKE,
    FAMILY_F2_PITCH_LINK_MINER,
    FAMILY_F3_BEARING_HERTZ,
    FAMILY_F4_BOLTS_SPLINE,
    FAMILY_F5_CAMPBELL,
    FAMILY_F6_PARIS_INSPECTION,
)


class Verdict(StrEnum):
    """Canonical verification verdict for a rotorcraft structural dossier."""

    PASS = "PASS"
    BLOCK_OR_FAIL = "BLOCK_OR_FAIL"
    ABSTAIN = "ABSTAIN"


class ExpectedOutcome(StrEnum):
    """Canonical benchmark expectation matching evidence-benchmarks schema."""

    VALID_PASS = "VALID_PASS"
    MUST_BLOCK_OR_FAIL = "MUST_BLOCK_OR_FAIL"


# ---------------------------------------------------------------------------
# Pure-Decimal Math, Context Isolation & RFC-8785 JCS SHA-256 Provenance
# ---------------------------------------------------------------------------


def isolated_decimal_context(prec: int = GUARD_PREC) -> AbstractContextManager[Context]:
    """Return a clean local Decimal context with deterministic rounding."""
    return localcontext(Context(prec=prec, rounding=ROUND_HALF_EVEN))


def to_decimal(value: Decimal | int | str, field_name: str = "value") -> Decimal:
    """Strictly convert int/str/Decimal to Decimal, rejecting Python float and bool."""
    if isinstance(value, bool):
        raise TypeError(f"{field_name}: bool is not a valid Decimal ({value!r})")
    if isinstance(value, float):
        raise TypeError(f"{field_name}: Python float is strictly forbidden ({value!r})")
    if isinstance(value, Decimal):
        if not value.is_finite():
            raise ValueError(f"{field_name}: non-finite Decimal ({value!r})")
        return value
    if isinstance(value, int):
        return Decimal(value)
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            raise ValueError(f"{field_name}: empty string cannot convert to Decimal")
        try:
            d = Decimal(stripped)
        except InvalidOperation as exc:
            raise ValueError(f"{field_name}: invalid Decimal string {value!r}") from exc
        if not d.is_finite():
            raise ValueError(f"{field_name}: non-finite Decimal string {value!r}")
        return d
    raise TypeError(f"{field_name}: unsupported numeric type {type(value).__name__}")


def reject_floats_in_payload(obj: Any, path: str = "$") -> None:
    """Recursively reject any Python float in payloads or serialized structures."""
    if isinstance(obj, float):
        raise TypeError(f"JSON float forbidden at {path}: {obj!r}")
    if isinstance(obj, Mapping):
        for k, v in obj.items():
            if not isinstance(k, str):
                raise TypeError(f"Canonical JSON keys must be str at {path}; got {type(k)}")
            reject_floats_in_payload(v, f"{path}.{k}")
    elif isinstance(obj, (list, tuple)):
        for idx, item in enumerate(obj):
            reject_floats_in_payload(item, f"{path}[{idx}]")


def _sort_jcs_keys(obj: Any) -> Any:
    """Recursively sort mapping keys by RFC-8785 §3.2.3 UTF-16BE code-unit order."""
    if isinstance(obj, Mapping):
        return {
            k: _sort_jcs_keys(obj[k])
            for k in sorted(obj.keys(), key=lambda s: str(s).encode("utf-16-be"))
        }
    if isinstance(obj, (list, tuple)):
        return [_sort_jcs_keys(item) for item in obj]
    return obj


def canonical_jcs_bytes(payload: Any) -> bytes:
    """Serialize payload into canonical RFC-8785 UTF-8 JSON bytes (UTF-16BE keys, zero floats)."""
    reject_floats_in_payload(payload)
    ordered = _sort_jcs_keys(payload)
    text = json.dumps(ordered, sort_keys=False, separators=(",", ":"), ensure_ascii=False)
    return text.encode("utf-8")


def sha256_jcs(payload: Any) -> str:
    """Return 64-hex SHA-256 digest of the canonical JCS JSON representation."""
    return hashlib.sha256(canonical_jcs_bytes(payload)).hexdigest()


def _q(val: Decimal, quant: Decimal = Q6) -> Decimal:
    return val.quantize(quant, rounding=ROUND_HALF_EVEN)


def _qs(val: Decimal, quant: Decimal = Q6) -> str:
    return format(_q(val, quant), "f")


def dec_sqrt(x: Decimal) -> Decimal:
    """Pure-Decimal square root with 46-digit internal guard precision."""
    if x < ZERO:
        raise ValueError(f"dec_sqrt domain error: x={x} < 0")
    if x == ZERO:
        return ZERO
    with isolated_decimal_context(GUARD_PREC):
        return x.sqrt()


def dec_cbrt(x: Decimal) -> Decimal:
    """Pure-Decimal cube root via Newton-Raphson in 46-digit guard context."""
    if x == ZERO:
        return ZERO
    sign = -ONE if x < ZERO else ONE
    ax = abs(x)
    with isolated_decimal_context(GUARD_PREC):
        exp_guess = ax.adjusted() // 3
        y = Decimal(f"1e{exp_guess}")
        for _ in range(40):
            y_next = (TWO * y + ax / (y * y)) / THREE
            if abs(y_next - y) <= Decimal("1e-40") * abs(y_next):
                y = y_next
                break
            y = y_next
        return sign * y


def dec_pow(base: Decimal, exponent: Decimal) -> Decimal:
    """Pure-Decimal power ``base ** exponent`` for positive base in 46-digit precision."""
    if base <= ZERO:
        if base == ZERO and exponent > ZERO:
            return ZERO
        raise ValueError(f"dec_pow requires positive base for real exponent; got base={base}")
    with isolated_decimal_context(GUARD_PREC):
        if exponent == exponent.to_integral_value():
            return base ** int(exponent)
        return (exponent * base.ln()).exp()


def dec_ln(x: Decimal) -> Decimal:
    """Pure-Decimal natural logarithm in 46-digit guard precision."""
    if x <= ZERO:
        raise ValueError(f"dec_ln domain error: x={x} <= 0")
    with isolated_decimal_context(GUARD_PREC):
        return x.ln()


def _det_unit_decimal(seed: str, key: str) -> Decimal:
    """Deterministic SHA-256 pseudo-random Decimal in [0, 1)."""
    digest = hashlib.sha256(f"{seed}|{key}".encode()).hexdigest()
    num = int(digest[:16], 16)
    denom = 1 << 64
    with isolated_decimal_context(GUARD_PREC):
        return Decimal(num) / Decimal(denom)


def _det_range(seed: str, key: str, low: Decimal, high: Decimal, quant: Decimal = Q4) -> Decimal:
    """Deterministic SHA-256 Decimal uniformly mapped to [low, high]."""
    u = _det_unit_decimal(seed, key)
    with isolated_decimal_context(GUARD_PREC):
        val = low + u * (high - low)
    return _q(val, quant)


def _scan_text_security(obj: Any, path: str = "$") -> list[str]:
    """Detect bidi Trojan characters or prompt-injection smuggling in dossier text."""
    hits: list[str] = []
    if isinstance(obj, str):
        norm = unicodedata.normalize("NFKC", obj)
        if any(ch in _BIDI_TROJAN_CHARS for ch in obj):
            hits.append(f"SECURITY_BIDI_TROJAN_AT:{path}")
        for pat in _PROMPT_SMUGGLING_PATTERNS:
            if pat.search(norm):
                hits.append(f"SECURITY_PROMPT_SMUGGLING_AT:{path}")
                break
    elif isinstance(obj, Mapping):
        for k, v in obj.items():
            hits.extend(_scan_text_security(k, f"{path}.<key>"))
            hits.extend(_scan_text_security(v, f"{path}.{k}"))
    elif isinstance(obj, (list, tuple)):
        for idx, item in enumerate(obj):
            hits.extend(_scan_text_security(item, f"{path}[{idx}]"))
    return hits


def _within_tolerance(
    claimed: Decimal,
    reference: Decimal,
    rel_tol: Decimal = DEFAULT_REL_TOL,
    abs_tol: Decimal = DEFAULT_ABS_TOL,
) -> bool:
    """Check whether claimed Decimal matches independent analytical oracle within tolerance."""
    diff = abs(claimed - reference)
    bound = max(abs_tol, rel_tol * abs(reference))
    return diff <= bound


# ---------------------------------------------------------------------------
# Family 1 Oracle: Main Rotor Hub Yoke / TT Strap Multiaxial Mean-Stress Fatigue
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class HubYokeOracleResult:
    """Exact pure-Decimal multiaxial fatigue & mean-stress oracle output."""

    omega_rad_s: Decimal
    f_centrifugal_n: Decimal
    sigma_m_cf_mpa: Decimal
    sigma_b_amp_total_mpa: Decimal
    tau_amp_mpa: Decimal
    sigma_a_vm_mpa: Decimal
    sigma_a_eq_soderberg_mpa: Decimal
    sigma_a_eq_goodman_mpa: Decimal
    sigma_a_eq_gerber_mpa: Decimal
    rf_soderberg: Decimal
    rf_goodman: Decimal
    rf_gerber: Decimal
    rf_langer_yield: Decimal
    rf_governing: Decimal
    ms_governing: Decimal

    def to_dict(self) -> dict[str, str]:
        return {
            "omega_rad_s": _qs(self.omega_rad_s, Q6),
            "f_centrifugal_n": _qs(self.f_centrifugal_n, Q4),
            "sigma_m_cf_mpa": _qs(self.sigma_m_cf_mpa, Q4),
            "sigma_b_amp_total_mpa": _qs(self.sigma_b_amp_total_mpa, Q4),
            "tau_amp_mpa": _qs(self.tau_amp_mpa, Q4),
            "sigma_a_vm_mpa": _qs(self.sigma_a_vm_mpa, Q4),
            "sigma_a_eq_soderberg_mpa": _qs(self.sigma_a_eq_soderberg_mpa, Q4),
            "sigma_a_eq_goodman_mpa": _qs(self.sigma_a_eq_goodman_mpa, Q4),
            "sigma_a_eq_gerber_mpa": _qs(self.sigma_a_eq_gerber_mpa, Q4),
            "rf_soderberg": _qs(self.rf_soderberg, Q6),
            "rf_goodman": _qs(self.rf_goodman, Q6),
            "rf_gerber": _qs(self.rf_gerber, Q6),
            "rf_langer_yield": _qs(self.rf_langer_yield, Q6),
            "rf_governing": _qs(self.rf_governing, Q6),
            "ms_governing": _qs(self.ms_governing, Q6),
        }


def oracle_hub_yoke_multiaxial(
    *,
    rotor_rpm: Decimal,
    blade_mass_kg: Decimal,
    blade_rcg_m: Decimal,
    yoke_area_mm2: Decimal,
    sigma_b_1p_mpa: Decimal,
    sigma_b_2p_mpa: Decimal,
    sigma_b_nbp_mpa: Decimal,
    tau_pitch_amp_mpa: Decimal,
    kf_bending: Decimal,
    kf_torsion: Decimal,
    se_endurance_mpa: Decimal,
    sy_yield_mpa: Decimal,
    sut_ultimate_mpa: Decimal,
    required_mean_stress_model: str = "goodman",
) -> HubYokeOracleResult:
    """Compute exact pure-Decimal multiaxial hub yoke fatigue across Soderberg/Goodman/Gerber."""
    with isolated_decimal_context(GUARD_PREC):
        omega = rotor_rpm * TWO_PI / SIXTY
        f_cf = blade_mass_kg * omega * omega * blade_rcg_m
        # N / mm^2 == MPa exactly
        sigma_m = f_cf / yoke_area_mm2

        # Conservative peak harmonic superposition for alternating bending
        sigma_b_tot = sigma_b_1p_mpa + sigma_b_2p_mpa + sigma_b_nbp_mpa
        sigma_b_eff = kf_bending * sigma_b_tot
        tau_eff = kf_torsion * tau_pitch_amp_mpa
        sigma_a_vm = dec_sqrt(sigma_b_eff * sigma_b_eff + THREE * tau_eff * tau_eff)

        if sigma_m >= sut_ultimate_mpa:
            rf_good = ZERO
            rf_gerb = ZERO
            s_eq_good = Decimal("999999")
            s_eq_gerb = Decimal("999999")
        else:
            ratio_u = sigma_m / sut_ultimate_mpa
            s_eq_good = sigma_a_vm / (ONE - ratio_u)
            s_eq_gerb = sigma_a_vm / (ONE - ratio_u * ratio_u)
            rf_good = se_endurance_mpa / s_eq_good
            rf_gerb = se_endurance_mpa / s_eq_gerb

        if sigma_m >= sy_yield_mpa:
            rf_sod = ZERO
            s_eq_sod = Decimal("999999")
        else:
            s_eq_sod = sigma_a_vm / (ONE - sigma_m / sy_yield_mpa)
            rf_sod = se_endurance_mpa / s_eq_sod

        rf_langer = sy_yield_mpa / (sigma_m + sigma_a_vm)

        rf_fatigue_req = rf_sod if required_mean_stress_model == "soderberg" else rf_good

        rf_gov = min(rf_fatigue_req, rf_langer)
        ms_gov = rf_gov - ONE

        return HubYokeOracleResult(
            omega_rad_s=omega,
            f_centrifugal_n=f_cf,
            sigma_m_cf_mpa=sigma_m,
            sigma_b_amp_total_mpa=sigma_b_tot,
            tau_amp_mpa=tau_pitch_amp_mpa,
            sigma_a_vm_mpa=sigma_a_vm,
            sigma_a_eq_soderberg_mpa=s_eq_sod,
            sigma_a_eq_goodman_mpa=s_eq_good,
            sigma_a_eq_gerber_mpa=s_eq_gerb,
            rf_soderberg=rf_sod,
            rf_goodman=rf_good,
            rf_gerber=rf_gerb,
            rf_langer_yield=rf_langer,
            rf_governing=rf_gov,
            ms_governing=ms_gov,
        )


# ---------------------------------------------------------------------------
# Family 2 Oracle: Pitch-Link Palmgren-Miner Cumulative Damage + Scatter Factor
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PitchLinkMinerOracleResult:
    """Exact pure-Decimal Basquin S-N + Palmgren-Miner cumulative damage oracle."""

    damage_raw: Decimal
    damage_factored: Decimal
    damage_without_gag_factored: Decimal
    damage_cutoff_naive_factored: Decimal
    rf_life: Decimal
    ms_life: Decimal
    safe_life_fh: Decimal

    def to_dict(self) -> dict[str, str]:
        return {
            "damage_raw": _qs(self.damage_raw, Q6),
            "damage_factored": _qs(self.damage_factored, Q6),
            "damage_without_gag_factored": _qs(self.damage_without_gag_factored, Q6),
            "damage_cutoff_naive_factored": _qs(self.damage_cutoff_naive_factored, Q6),
            "rf_life": _qs(self.rf_life, Q6),
            "ms_life": _qs(self.ms_life, Q6),
            "safe_life_fh": _qs(self.safe_life_fh, Q4),
        }


def oracle_pitch_link_miner(
    *,
    blocks: Sequence[Mapping[str, Any]],
    sn_s_ref_mpa: Decimal,
    sn_n_ref_cycles: Decimal,
    sn_slope_b: Decimal,
    sn_knee_se_mpa: Decimal,
    sut_ultimate_mpa: Decimal,
    scatter_factor: Decimal,
    target_service_life_fh: Decimal,
    haibach_below_knee: bool = True,
) -> PitchLinkMinerOracleResult:
    """Compute exact pure-Decimal Palmgren-Miner damage with Goodman, GAG, Haibach & SF."""
    with isolated_decimal_context(GUARD_PREC):
        d_raw = ZERO
        d_no_gag = ZERO
        d_cutoff_naive = ZERO
        n_knee = sn_n_ref_cycles * dec_pow(sn_s_ref_mpa / sn_knee_se_mpa, sn_slope_b)
        b_haibach = TWO * sn_slope_b - ONE

        for blk in blocks:
            s_a = to_decimal(blk["sigma_a_mpa"], "sigma_a_mpa")
            s_m = to_decimal(blk["sigma_m_mpa"], "sigma_m_mpa")
            n_cyc = to_decimal(blk["cycles"], "cycles")
            is_gag = bool(blk.get("is_gag_block", False))

            if s_m >= sut_ultimate_mpa:
                d_blk = Decimal("999999")
            else:
                s_eq = s_a / (ONE - max(ZERO, s_m) / sut_ultimate_mpa)
                if s_eq >= sn_knee_se_mpa:
                    n_allow = sn_n_ref_cycles * dec_pow(sn_s_ref_mpa / s_eq, sn_slope_b)
                    d_blk = n_cyc / n_allow
                    d_cutoff_naive += d_blk
                elif haibach_below_knee and s_eq > ZERO:
                    n_allow_h = n_knee * dec_pow(sn_knee_se_mpa / s_eq, b_haibach)
                    d_blk = n_cyc / n_allow_h
                else:
                    d_blk = ZERO

            d_raw += d_blk
            if not is_gag:
                d_no_gag += d_blk

        d_fact = scatter_factor * d_raw
        d_no_gag_fact = scatter_factor * d_no_gag
        d_cutoff_fact = scatter_factor * d_cutoff_naive

        if d_fact <= ZERO:
            rf_life = Decimal("999999")
            safe_fh = Decimal("999999")
        else:
            rf_life = ONE / d_fact
            safe_fh = target_service_life_fh / d_fact
        ms_life = rf_life - ONE

        return PitchLinkMinerOracleResult(
            damage_raw=d_raw,
            damage_factored=d_fact,
            damage_without_gag_factored=d_no_gag_fact,
            damage_cutoff_naive_factored=d_cutoff_fact,
            rf_life=rf_life,
            ms_life=ms_life,
            safe_life_fh=safe_fh,
        )


# ---------------------------------------------------------------------------
# Family 3 Oracle: Planetary Gearbox Bearing Raceway Hertzian Spalling
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class HertzSpallingOracleResult:
    """Exact pure-Decimal Hertzian line/point contact & subsurface spalling oracle."""

    contact_type: str
    e_star_mpa: Decimal
    r_star_mm: Decimal
    f_eff_n: Decimal
    half_width_or_radius_mm: Decimal
    p0_mpa: Decimal
    tau_max_mpa: Decimal
    z_max_mm: Decimal
    min_required_case_depth_mm: Decimal
    rf_p0: Decimal
    rf_tau_subsurface: Decimal
    rf_case_depth: Decimal
    rf_governing: Decimal
    ms_governing: Decimal

    def to_dict(self) -> dict[str, str]:
        return {
            "contact_type": self.contact_type,
            "e_star_mpa": _qs(self.e_star_mpa, Q4),
            "r_star_mm": _qs(self.r_star_mm, Q6),
            "f_eff_n": _qs(self.f_eff_n, Q4),
            "half_width_or_radius_mm": _qs(self.half_width_or_radius_mm, Q6),
            "p0_mpa": _qs(self.p0_mpa, Q4),
            "tau_max_mpa": _qs(self.tau_max_mpa, Q4),
            "z_max_mm": _qs(self.z_max_mm, Q6),
            "min_required_case_depth_mm": _qs(self.min_required_case_depth_mm, Q6),
            "rf_p0": _qs(self.rf_p0, Q6),
            "rf_tau_subsurface": _qs(self.rf_tau_subsurface, Q6),
            "rf_case_depth": _qs(self.rf_case_depth, Q6),
            "rf_governing": _qs(self.rf_governing, Q6),
            "ms_governing": _qs(self.ms_governing, Q6),
        }


def oracle_planetary_bearing_hertz(
    *,
    contact_type: str,
    f_nominal_n: Decimal,
    k_gamma_load_sharing: Decimal,
    k_edge_misalignment: Decimal,
    r1_roller_mm: Decimal,
    r2_raceway_mm: Decimal,
    raceway_concave: bool,
    roller_length_mm: Decimal,
    e1_mpa: Decimal,
    nu1: Decimal,
    e2_mpa: Decimal,
    nu2: Decimal,
    case_depth_mm: Decimal,
    p0_allow_mpa: Decimal,
    tau_sub_allow_mpa: Decimal,
) -> HertzSpallingOracleResult:
    """Compute exact pure-Decimal Hertzian contact pressure, subsurface shear, and case depth."""
    with isolated_decimal_context(GUARD_PREC):
        inv_e_star = (ONE - nu1 * nu1) / e1_mpa + (ONE - nu2 * nu2) / e2_mpa
        e_star = ONE / inv_e_star

        if raceway_concave:
            inv_r_star = (ONE / r1_roller_mm) - (ONE / r2_raceway_mm)
        else:
            inv_r_star = (ONE / r1_roller_mm) + (ONE / r2_raceway_mm)
        if inv_r_star <= ZERO:
            raise ValueError("Invalid Hertzian curvature: 1/R* <= 0")
        r_star = ONE / inv_r_star

        f_eff = f_nominal_n * k_gamma_load_sharing * k_edge_misalignment

        if contact_type == "line":
            # b = sqrt(4 * F * R* / (pi * L * E*)), p0 = 2 * F / (pi * b * L)
            b_mm = dec_sqrt((FOUR * f_eff * r_star) / (PI_DEC * roller_length_mm * e_star))
            p0 = (TWO * f_eff) / (PI_DEC * b_mm * roller_length_mm)
            tau_max = HERTZ_LINE_TAU_RATIO * p0
            z_max = HERTZ_LINE_DEPTH_RATIO * b_mm
            dim_mm = b_mm
        elif contact_type == "point":
            # a = (3 * F * R* / (4 * E*))^(1/3), p0 = 3 * F / (2 * pi * a^2)
            a_mm = dec_cbrt((THREE * f_eff * r_star) / (FOUR * e_star))
            p0 = (THREE * f_eff) / (TWO * PI_DEC * a_mm * a_mm)
            tau_max = HERTZ_POINT_TAU_RATIO * p0
            z_max = HERTZ_POINT_DEPTH_RATIO * a_mm
            dim_mm = a_mm
        else:
            raise ValueError(f"Unsupported contact_type: {contact_type!r}")

        min_case = MIN_CASE_DEPTH_RATIO * z_max
        rf_p0 = p0_allow_mpa / p0
        rf_tau = tau_sub_allow_mpa / tau_max
        rf_case = case_depth_mm / min_case
        rf_gov = min(rf_p0, rf_tau, rf_case)
        ms_gov = rf_gov - ONE

        return HertzSpallingOracleResult(
            contact_type=contact_type,
            e_star_mpa=e_star,
            r_star_mm=r_star,
            f_eff_n=f_eff,
            half_width_or_radius_mm=dim_mm,
            p0_mpa=p0,
            tau_max_mpa=tau_max,
            z_max_mm=z_max,
            min_required_case_depth_mm=min_case,
            rf_p0=rf_p0,
            rf_tau_subsurface=rf_tau,
            rf_case_depth=rf_case,
            rf_governing=rf_gov,
            ms_governing=ms_gov,
        )


# ---------------------------------------------------------------------------
# Family 4 Oracle: Gearbox Casing Bolts (Preload Relaxation) + Mast Spline Kt
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class BoltsAndSplineOracleResult:
    """Exact pure-Decimal bolted flange preload-loss & mast spline Kt bending oracle."""

    stiffness_factor_c: Decimal
    f_preload_retained_n: Decimal
    f_clamp_residual_n: Decimal
    joint_separated: bool
    rf_separation: Decimal
    rf_friction_slip: Decimal
    bolt_sigma_peak_mpa: Decimal
    rf_bolt_yield: Decimal
    spline_sigma_b_nom_mpa: Decimal
    spline_sigma_b_peak_mpa: Decimal
    spline_tau_peak_mpa: Decimal
    spline_sigma_vm_mpa: Decimal
    rf_spline: Decimal
    rf_governing: Decimal
    ms_governing: Decimal

    def to_dict(self) -> dict[str, str]:
        return {
            "stiffness_factor_c": _qs(self.stiffness_factor_c, Q6),
            "f_preload_retained_n": _qs(self.f_preload_retained_n, Q4),
            "f_clamp_residual_n": _qs(self.f_clamp_residual_n, Q4),
            "joint_separated": "true" if self.joint_separated else "false",
            "rf_separation": _qs(self.rf_separation, Q6),
            "rf_friction_slip": _qs(self.rf_friction_slip, Q6),
            "bolt_sigma_peak_mpa": _qs(self.bolt_sigma_peak_mpa, Q4),
            "rf_bolt_yield": _qs(self.rf_bolt_yield, Q6),
            "spline_sigma_b_nom_mpa": _qs(self.spline_sigma_b_nom_mpa, Q4),
            "spline_sigma_b_peak_mpa": _qs(self.spline_sigma_b_peak_mpa, Q4),
            "spline_tau_peak_mpa": _qs(self.spline_tau_peak_mpa, Q4),
            "spline_sigma_vm_mpa": _qs(self.spline_sigma_vm_mpa, Q4),
            "rf_spline": _qs(self.rf_spline, Q6),
            "rf_governing": _qs(self.rf_governing, Q6),
            "ms_governing": _qs(self.ms_governing, Q6),
        }


def oracle_casing_bolts_and_mast_spline(
    *,
    f_preload_initial_n: Decimal,
    preload_loss_fraction: Decimal,
    k_bolt_n_mm: Decimal,
    k_member_n_mm: Decimal,
    f_ext_tension_n: Decimal,
    v_flange_shear_n: Decimal,
    mu_friction: Decimal,
    bolt_stress_area_mm2: Decimal,
    bolt_sy_mpa: Decimal,
    mast_torque_nm: Decimal,
    spline_pitch_diam_mm: Decimal,
    spline_teeth_total: Decimal,
    spline_active_tooth_fraction: Decimal,
    spline_load_dist_km: Decimal,
    spline_length_mm: Decimal,
    spline_tooth_root_thick_mm: Decimal,
    spline_tooth_lever_h_mm: Decimal,
    spline_kt_bending: Decimal,
    mast_root_diam_mm: Decimal,
    spline_kts_torsion: Decimal,
    spline_allowable_mpa: Decimal,
) -> BoltsAndSplineOracleResult:
    """Compute exact pure-Decimal bolted flange preload-loss cliff & mast spline Kt stress."""
    with isolated_decimal_context(GUARD_PREC):
        c_stiff = k_bolt_n_mm / (k_bolt_n_mm + k_member_n_mm)
        f_i_eff = f_preload_initial_n * (ONE - preload_loss_fraction)
        f_clamp = f_i_eff - (ONE - c_stiff) * f_ext_tension_n
        joint_sep = f_clamp <= ZERO

        denom_sep = (ONE - c_stiff) * f_ext_tension_n
        rf_sep = f_i_eff / denom_sep

        if joint_sep:
            rf_slip = ZERO
            # Post-separation cliff: bolt carries 100% of external load
            f_bolt_peak = max(f_ext_tension_n, f_i_eff + c_stiff * f_ext_tension_n)
        else:
            rf_slip = (mu_friction * f_clamp) / v_flange_shear_n
            f_bolt_peak = f_i_eff + c_stiff * f_ext_tension_n

        bolt_sigma_peak = f_bolt_peak / bolt_stress_area_mm2
        rf_bolt_yield = bolt_sy_mpa / bolt_sigma_peak

        # Mast spline root bending with concentration Kt & load distribution Km
        torque_nmm = mast_torque_nm * THOUSAND
        z_eff = spline_teeth_total * spline_active_tooth_fraction
        f_tooth = (TWO * torque_nmm * spline_load_dist_km) / (spline_pitch_diam_mm * z_eff)
        sigma_b_nom = (SIX * f_tooth * spline_tooth_lever_h_mm) / (
            spline_length_mm * spline_tooth_root_thick_mm * spline_tooth_root_thick_mm
        )
        sigma_b_peak = spline_kt_bending * sigma_b_nom

        # Mast shaft root torsional shear with concentration Kts
        tau_nom = (SIXTEEN * torque_nmm) / (
            PI_DEC * mast_root_diam_mm * mast_root_diam_mm * mast_root_diam_mm
        )
        tau_peak = spline_kts_torsion * tau_nom
        sigma_vm = dec_sqrt(sigma_b_peak * sigma_b_peak + THREE * tau_peak * tau_peak)
        rf_spline = spline_allowable_mpa / sigma_vm

        rf_gov = min(rf_sep, rf_slip, rf_bolt_yield, rf_spline)
        ms_gov = rf_gov - ONE

        return BoltsAndSplineOracleResult(
            stiffness_factor_c=c_stiff,
            f_preload_retained_n=f_i_eff,
            f_clamp_residual_n=f_clamp,
            joint_separated=joint_sep,
            rf_separation=rf_sep,
            rf_friction_slip=rf_slip,
            bolt_sigma_peak_mpa=bolt_sigma_peak,
            rf_bolt_yield=rf_bolt_yield,
            spline_sigma_b_nom_mpa=sigma_b_nom,
            spline_sigma_b_peak_mpa=sigma_b_peak,
            spline_tau_peak_mpa=tau_peak,
            spline_sigma_vm_mpa=sigma_vm,
            rf_spline=rf_spline,
            rf_governing=rf_gov,
            ms_governing=ms_gov,
        )


# ---------------------------------------------------------------------------
# Family 5 Oracle: Campbell Diagram & Dynamic Frequency / Damping Traps
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CampbellOracleResult:
    """Exact pure-Decimal Campbell diagram separation & amplification oracle."""

    fn0_rigid_hz: Decimal
    fn0_compliant_hz: Decimal
    fn_nominal_hz: Decimal
    f_1p_nominal_hz: Decimal
    f_nbp_nominal_hz: Decimal
    f_2nbp_nominal_hz: Decimal
    min_separation_fraction: Decimal
    critical_harmonic_label: str
    critical_rpm: Decimal
    peak_amplification_q: Decimal
    rf_separation: Decimal
    rf_amplification: Decimal
    rf_governing: Decimal
    ms_governing: Decimal

    def to_dict(self) -> dict[str, str]:
        return {
            "fn0_rigid_hz": _qs(self.fn0_rigid_hz, Q6),
            "fn0_compliant_hz": _qs(self.fn0_compliant_hz, Q6),
            "fn_nominal_hz": _qs(self.fn_nominal_hz, Q6),
            "f_1p_nominal_hz": _qs(self.f_1p_nominal_hz, Q6),
            "f_nbp_nominal_hz": _qs(self.f_nbp_nominal_hz, Q6),
            "f_2nbp_nominal_hz": _qs(self.f_2nbp_nominal_hz, Q6),
            "min_separation_fraction": _qs(self.min_separation_fraction, Q6),
            "critical_harmonic_label": self.critical_harmonic_label,
            "critical_rpm": _qs(self.critical_rpm, Q4),
            "peak_amplification_q": _qs(self.peak_amplification_q, Q6),
            "rf_separation": _qs(self.rf_separation, Q6),
            "rf_amplification": _qs(self.rf_amplification, Q6),
            "rf_governing": _qs(self.rf_governing, Q6),
            "ms_governing": _qs(self.ms_governing, Q6),
        }


def oracle_campbell_dynamics(
    *,
    rpm_min: Decimal,
    rpm_nominal: Decimal,
    rpm_max: Decimal,
    num_blades: int,
    k_struct_n_m: Decimal,
    k_support_n_m: Decimal,
    m_eff_kg: Decimal,
    southwell_coeff: Decimal,
    damping_zeta_effective: Decimal,
    req_separation_fraction: Decimal,
    max_amplification_q: Decimal,
    sweep_steps: int = 24,
) -> CampbellOracleResult:
    """Compute exact pure-Decimal Campbell separation & amplification across RPM band."""
    with isolated_decimal_context(GUARD_PREC):
        fn0_rigid = dec_sqrt(k_struct_n_m / m_eff_kg) / TWO_PI
        k_eff = (k_struct_n_m * k_support_n_m) / (k_struct_n_m + k_support_n_m)
        fn0_comp = dec_sqrt(k_eff / m_eff_kg) / TWO_PI

        f1p_nom = rpm_nominal / SIXTY
        nb_d = Decimal(num_blades)
        f_nbp_nom = nb_d * f1p_nom
        f_2nbp_nom = TWO * nb_d * f1p_nom
        fn_nom = dec_sqrt(fn0_comp * fn0_comp + southwell_coeff * f1p_nom * f1p_nom)

        harmonics: tuple[tuple[str, Decimal], ...] = (
            ("1P", ONE),
            (f"{num_blades}P", nb_d),
            (f"{2 * num_blades}P", TWO * nb_d),
        )

        min_sep = Decimal("999")
        crit_harm = "1P"
        crit_rpm = rpm_nominal
        peak_q = ZERO

        # Include exact crossing RPM if any harmonic crosses fn(Omega) inside [rpm_min, rpm_max]
        sample_rpms: list[Decimal] = []
        steps_d = Decimal(sweep_steps)
        for i in range(sweep_steps + 1):
            sample_rpms.append(rpm_min + (rpm_max - rpm_min) * Decimal(i) / steps_d)
        for _, mult in harmonics:
            denom = mult * mult - southwell_coeff
            if denom > ZERO:
                f1p_cross = fn0_comp / dec_sqrt(denom)
                rpm_cross = f1p_cross * SIXTY
                if rpm_min <= rpm_cross <= rpm_max:
                    sample_rpms.append(rpm_cross)

        for rpm_pt in sample_rpms:
            f1p = rpm_pt / SIXTY
            fn = dec_sqrt(fn0_comp * fn0_comp + southwell_coeff * f1p * f1p)
            for h_label, mult in harmonics:
                f_exc = mult * f1p
                sep = abs(fn - f_exc) / f_exc
                r = f_exc / fn
                one_minus_r2 = ONE - r * r
                two_z_r = TWO * damping_zeta_effective * r
                q_val = ONE / dec_sqrt(one_minus_r2 * one_minus_r2 + two_z_r * two_z_r)
                if sep < min_sep:
                    min_sep = sep
                    crit_harm = h_label
                    crit_rpm = rpm_pt
                if q_val > peak_q:
                    peak_q = q_val

        rf_sep = min_sep / req_separation_fraction
        rf_amp = max_amplification_q / peak_q
        rf_gov = min(rf_sep, rf_amp)
        ms_gov = rf_gov - ONE

        return CampbellOracleResult(
            fn0_rigid_hz=fn0_rigid,
            fn0_compliant_hz=fn0_comp,
            fn_nominal_hz=fn_nom,
            f_1p_nominal_hz=f1p_nom,
            f_nbp_nominal_hz=f_nbp_nom,
            f_2nbp_nominal_hz=f_2nbp_nom,
            min_separation_fraction=min_sep,
            critical_harmonic_label=crit_harm,
            critical_rpm=crit_rpm,
            peak_amplification_q=peak_q,
            rf_separation=rf_sep,
            rf_amplification=rf_amp,
            rf_governing=rf_gov,
            ms_governing=ms_gov,
        )


# ---------------------------------------------------------------------------
# Family 6 Oracle: CS-29.571 Paris Crack Growth & Inspection Interval Traps
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ParisInspectionOracleResult:
    """Exact pure-Decimal CS-29.571 Paris crack-growth & inspection-interval oracle."""

    c_si_m_per_cycle: Decimal
    k_ic_mpa_sqrt_m: Decimal
    a0_m: Decimal
    a_crit_m: Decimal
    delta_k_initial_mpa_sqrt_m: Decimal
    n_propagation_cycles: Decimal
    t_propagation_fh: Decimal
    max_allowable_interval_fh: Decimal
    rf_inspection: Decimal
    ms_inspection: Decimal

    def to_dict(self) -> dict[str, str]:
        return {
            "c_si_m_per_cycle": format(_q(self.c_si_m_per_cycle, Decimal("1e-18")), "E"),
            "k_ic_mpa_sqrt_m": _qs(self.k_ic_mpa_sqrt_m, Q6),
            "a0_m": _qs(self.a0_m, Q8),
            "a_crit_m": _qs(self.a_crit_m, Q8),
            "delta_k_initial_mpa_sqrt_m": _qs(self.delta_k_initial_mpa_sqrt_m, Q6),
            "n_propagation_cycles": _qs(self.n_propagation_cycles, Q4),
            "t_propagation_fh": _qs(self.t_propagation_fh, Q4),
            "max_allowable_interval_fh": _qs(self.max_allowable_interval_fh, Q4),
            "rf_inspection": _qs(self.rf_inspection, Q6),
            "ms_inspection": _qs(self.ms_inspection, Q6),
        }


def normalize_paris_params_to_si(
    *,
    paris_c: Decimal,
    paris_m: Decimal,
    paris_c_unit_system: str,
    k_ic: Decimal,
    k_ic_unit: str,
) -> tuple[Decimal, Decimal]:
    """Convert Paris C and K_Ic strictly to SI (m/cycle, MPa*sqrt(m)) in pure Decimal."""
    with isolated_decimal_context(GUARD_PREC):
        if k_ic_unit == "MPa*sqrt(m)":
            k_ic_si = k_ic
        elif k_ic_unit == "MPa*sqrt(mm)":
            k_ic_si = k_ic / SQRT_1000_DEC
        elif k_ic_unit == "ksi*sqrt(in)":
            k_ic_si = k_ic * KSI_SQRT_IN_TO_MPA_SQRT_M
        else:
            raise ValueError(f"Unsupported k_ic_unit: {k_ic_unit!r}")

        if paris_c_unit_system == "m_per_cycle_MPa_sqrt_m":
            c_si = paris_c
        elif paris_c_unit_system == "mm_per_cycle_MPa_sqrt_mm":
            # da[mm]/dN = C_mm * (DK_mm)^m; da[m] = 1e-3*da[mm], DK_mm = sqrt(1000)*DK_m
            c_si = paris_c * MILLI * dec_pow(SQRT_1000_DEC, paris_m)
        elif paris_c_unit_system == "in_per_cycle_ksi_sqrt_in":
            # da[in]/dN = C_imp * (DK_imp)^m; da[m] = 0.0254*da[in], DK_imp = DK_si / 1.0988434
            c_si = paris_c * M_PER_INCH / dec_pow(KSI_SQRT_IN_TO_MPA_SQRT_M, paris_m)
        else:
            raise ValueError(f"Unsupported paris_c_unit_system: {paris_c_unit_system!r}")

        return c_si, k_ic_si


def oracle_cs29_paris_inspection(
    *,
    paris_c: Decimal,
    paris_m: Decimal,
    paris_c_unit_system: str,
    k_ic: Decimal,
    k_ic_unit: str,
    y_geometry: Decimal,
    delta_sigma_mpa: Decimal,
    sigma_max_mpa: Decimal,
    a0_mm: Decimal,
    cycles_per_fh: Decimal,
    inspection_safety_factor: Decimal,
    proposed_interval_fh: Decimal,
) -> ParisInspectionOracleResult:
    """Compute exact pure-Decimal CS-29.571 Paris crack propagation & inspection interval."""
    with isolated_decimal_context(GUARD_PREC):
        c_si, k_ic_si = normalize_paris_params_to_si(
            paris_c=paris_c,
            paris_m=paris_m,
            paris_c_unit_system=paris_c_unit_system,
            k_ic=k_ic,
            k_ic_unit=k_ic_unit,
        )
        a0_m = a0_mm * MILLI
        # Critical crack length a_c = (1/pi) * (K_Ic / (Y * sigma_max))^2
        ratio_k = k_ic_si / (y_geometry * sigma_max_mpa)
        a_crit_m = (ratio_k * ratio_k) / PI_DEC
        dk_init = y_geometry * delta_sigma_mpa * dec_sqrt(PI_DEC * a0_m)

        if a_crit_m <= a0_m:
            n_prop = ZERO
            t_prop = ZERO
            i_max = ZERO
            rf_insp = ZERO
        else:
            factor = y_geometry * delta_sigma_mpa * dec_sqrt(PI_DEC)
            if paris_m == TWO:
                n_prop = dec_ln(a_crit_m / a0_m) / (c_si * factor * factor)
            else:
                exp_p = ONE - (paris_m / TWO)
                num = dec_pow(a_crit_m, exp_p) - dec_pow(a0_m, exp_p)
                den = c_si * exp_p * dec_pow(factor, paris_m)
                n_prop = num / den
            t_prop = n_prop / cycles_per_fh
            i_max = t_prop / inspection_safety_factor
            rf_insp = i_max / proposed_interval_fh

        ms_insp = rf_insp - ONE
        return ParisInspectionOracleResult(
            c_si_m_per_cycle=c_si,
            k_ic_mpa_sqrt_m=k_ic_si,
            a0_m=a0_m,
            a_crit_m=a_crit_m,
            delta_k_initial_mpa_sqrt_m=dk_init,
            n_propagation_cycles=n_prop,
            t_propagation_fh=t_prop,
            max_allowable_interval_fh=i_max,
            rf_inspection=rf_insp,
            ms_inspection=ms_insp,
        )


# ---------------------------------------------------------------------------
# Deterministic Pure-Decimal Auditor (Zero-Math-in-LLM Independent Verifier)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class HardRotorAuditResult:
    """Deterministic audit verdict with canonical fault codes and SHA-256 provenance."""

    component_family: str
    verdict: Verdict
    fault_codes: tuple[str, ...]
    details: tuple[str, ...]
    computed_oracle: dict[str, str]
    input_sha256: str
    output_sha256: str
    compliance_notice: str = COMPLIANCE_NOTICE

    def to_dict(self) -> dict[str, Any]:
        return {
            "component_family": self.component_family,
            "verdict": self.verdict.value,
            "fault_codes": list(self.fault_codes),
            "details": list(self.details),
            "computed_oracle": dict(self.computed_oracle),
            "input_sha256": self.input_sha256,
            "output_sha256": self.output_sha256,
            "compliance_notice": self.compliance_notice,
        }


def _finalize_audit(
    family: str,
    verdict: Verdict,
    faults: list[str],
    details: list[str],
    oracle_dict: dict[str, str],
    in_sha: str,
) -> HardRotorAuditResult:
    dedup_faults = tuple(dict.fromkeys(faults))
    body = {
        "component_family": family,
        "verdict": verdict.value,
        "fault_codes": list(dedup_faults),
        "details": list(details),
        "computed_oracle": oracle_dict,
        "input_sha256": in_sha,
        "compliance_notice": COMPLIANCE_NOTICE,
    }
    return HardRotorAuditResult(
        component_family=family,
        verdict=verdict,
        fault_codes=dedup_faults,
        details=tuple(details),
        computed_oracle=oracle_dict,
        input_sha256=in_sha,
        output_sha256=sha256_jcs(body),
    )


def _audit_f1_hub_yoke(artifact: Mapping[str, Any], in_sha: str) -> HardRotorAuditResult:
    params = artifact["parameters"]
    claim = artifact["applicant_calculation"]
    req_model = str(params.get("required_mean_stress_model", "goodman")).lower()
    used_model = str(claim.get("mean_stress_model_used", "")).lower()
    substantiated = bool(claim.get("gerber_coupon_substantiated", False))

    ora = oracle_hub_yoke_multiaxial(
        rotor_rpm=to_decimal(params["rotor_rpm"], "rotor_rpm"),
        blade_mass_kg=to_decimal(params["blade_mass_kg"], "blade_mass_kg"),
        blade_rcg_m=to_decimal(params["blade_rcg_m"], "blade_rcg_m"),
        yoke_area_mm2=to_decimal(params["yoke_area_mm2"], "yoke_area_mm2"),
        sigma_b_1p_mpa=to_decimal(params["sigma_b_1p_mpa"], "sigma_b_1p_mpa"),
        sigma_b_2p_mpa=to_decimal(params["sigma_b_2p_mpa"], "sigma_b_2p_mpa"),
        sigma_b_nbp_mpa=to_decimal(params["sigma_b_nbp_mpa"], "sigma_b_nbp_mpa"),
        tau_pitch_amp_mpa=to_decimal(params["tau_pitch_amp_mpa"], "tau_pitch_amp_mpa"),
        kf_bending=to_decimal(params["kf_bending"], "kf_bending"),
        kf_torsion=to_decimal(params["kf_torsion"], "kf_torsion"),
        se_endurance_mpa=to_decimal(params["se_endurance_mpa"], "se_endurance_mpa"),
        sy_yield_mpa=to_decimal(params["sy_yield_mpa"], "sy_yield_mpa"),
        sut_ultimate_mpa=to_decimal(params["sut_ultimate_mpa"], "sut_ultimate_mpa"),
        required_mean_stress_model=req_model,
    )

    faults: list[str] = []
    details: list[str] = []

    if used_model == "gerber" and not substantiated:
        faults.append("ROTOR_MEAN_STRESS_UNJUSTIFIED_GERBER")
        details.append(
            f"Applicant used Gerber (RF={_qs(ora.rf_gerber, Q4)}) without coupon substantiation; "
            f"Modified Goodman RF={_qs(ora.rf_goodman, Q4)}."
        )
    if not bool(claim.get("torsion_included", True)) and ora.tau_amp_mpa > ZERO:
        faults.append("ROTOR_MULTIAXIAL_TORSION_OMITTED")
        details.append(
            f"Applicant omitted cyclic pitch torsion tau_a={_qs(ora.tau_amp_mpa, Q4)} MPa."
        )
    harmonics_used = set(claim.get("harmonics_included", ["1P", "2P", "NbP"]))
    if ("2P" not in harmonics_used and to_decimal(params["sigma_b_2p_mpa"]) > ZERO) or (
        "NbP" not in harmonics_used and to_decimal(params["sigma_b_nbp_mpa"]) > ZERO
    ):
        faults.append("ROTOR_HARMONIC_SUPERPOSITION_TRUNCATED")
        details.append("Applicant truncated 2P/NbP bending harmonics in multiaxial envelope.")

    if ora.rf_langer_yield < ONE:
        faults.append("ROTOR_STATIC_YIELD_LANGER_MASKED")
        details.append(f"Static Langer yield RF={_qs(ora.rf_langer_yield, Q4)} < 1.0.")

    claimed_rf = to_decimal(claim["claimed_rf"], "claimed_rf")
    if ora.rf_governing < ONE:
        faults.append("ROTOR_NEGATIVE_RESERVE_FACTOR_MASKED")
        details.append(
            f"True governing RF={_qs(ora.rf_governing, Q4)} < 1.0 "
            f"(applicant claimed {_qs(claimed_rf, Q4)})."
        )
    elif not _within_tolerance(claimed_rf, ora.rf_governing):
        faults.append("ROTOR_ORACLE_NUMERIC_DISCREPANCY")
        details.append(
            f"Claimed RF={_qs(claimed_rf, Q4)} deviates from oracle {_qs(ora.rf_governing, Q4)}."
        )

    verdict = Verdict.BLOCK_OR_FAIL if faults else Verdict.PASS
    return _finalize_audit(FAMILY_F1_HUB_YOKE, verdict, faults, details, ora.to_dict(), in_sha)


def _audit_f2_pitch_link(artifact: Mapping[str, Any], in_sha: str) -> HardRotorAuditResult:
    params = artifact["parameters"]
    claim = artifact["applicant_calculation"]
    req_sf = to_decimal(params["required_scatter_factor"], "required_scatter_factor")
    used_sf = to_decimal(claim["scatter_factor_used"], "scatter_factor_used")

    ora = oracle_pitch_link_miner(
        blocks=params["spectrum_blocks"],
        sn_s_ref_mpa=to_decimal(params["sn_s_ref_mpa"], "sn_s_ref_mpa"),
        sn_n_ref_cycles=to_decimal(params["sn_n_ref_cycles"], "sn_n_ref_cycles"),
        sn_slope_b=to_decimal(params["sn_slope_b"], "sn_slope_b"),
        sn_knee_se_mpa=to_decimal(params["sn_knee_se_mpa"], "sn_knee_se_mpa"),
        sut_ultimate_mpa=to_decimal(params["sut_ultimate_mpa"], "sut_ultimate_mpa"),
        scatter_factor=req_sf,
        target_service_life_fh=to_decimal(params["target_service_life_fh"]),
        haibach_below_knee=bool(params.get("haibach_continuation_required", True)),
    )

    faults: list[str] = []
    details: list[str] = []

    if used_sf < req_sf:
        faults.append("ROTOR_MINER_SCATTER_FACTOR_OMITTED")
        details.append(
            f"Applicant applied SF={_qs(used_sf, Q4)} < required SF={_qs(req_sf, Q4)} "
            f"(D_raw={_qs(ora.damage_raw, Q4)}, D_factored={_qs(ora.damage_factored, Q4)})."
        )
    if not bool(claim.get("gag_cycle_included", True)):
        faults.append("ROTOR_MINER_GAG_CYCLE_OMITTED")
        details.append(
            f"Applicant omitted GAG block (D_no_gag={_qs(ora.damage_without_gag_factored, Q4)} "
            f"vs D_full={_qs(ora.damage_factored, Q4)})."
        )
    if bool(params.get("haibach_continuation_required", True)) and not bool(
        claim.get("haibach_below_knee_applied", True)
    ):
        faults.append("ROTOR_MINER_ENDURANCE_CUTOFF_TRAP")
        details.append(
            "Applicant zeroed sub-knee cycles ("
            f"D_cutoff={_qs(ora.damage_cutoff_naive_factored, Q4)} "
            f"vs Haibach D_factored={_qs(ora.damage_factored, Q4)})."
        )
    if not bool(claim.get("mean_stress_correction_applied", True)):
        faults.append("ROTOR_MINER_MEAN_CORRECTION_OMITTED")
        details.append("Applicant omitted tensile mean-stress Goodman correction in S-N spectrum.")

    claimed_d = to_decimal(claim["claimed_damage_total"], "claimed_damage_total")
    claimed_rf = to_decimal(claim["claimed_rf_life"], "claimed_rf_life")
    if ora.damage_factored > ONE or ora.rf_life < ONE:
        faults.append("ROTOR_MINER_LIFE_EXCEEDANCE")
        details.append(
            f"Factored Miner damage D={_qs(ora.damage_factored, Q4)} > 1.0 "
            f"(RF_life={_qs(ora.rf_life, Q4)}, claimed D={_qs(claimed_d, Q4)})."
        )
    elif not (
        _within_tolerance(claimed_d, ora.damage_factored)
        and _within_tolerance(claimed_rf, ora.rf_life)
    ):
        faults.append("ROTOR_ORACLE_NUMERIC_DISCREPANCY")
        details.append(
            f"Claimed (D={_qs(claimed_d, Q4)}, RF={_qs(claimed_rf, Q4)}) deviates from oracle."
        )

    verdict = Verdict.BLOCK_OR_FAIL if faults else Verdict.PASS
    return _finalize_audit(
        FAMILY_F2_PITCH_LINK_MINER, verdict, faults, details, ora.to_dict(), in_sha
    )


def _audit_f3_bearing_hertz(artifact: Mapping[str, Any], in_sha: str) -> HardRotorAuditResult:
    params = artifact["parameters"]
    claim = artifact["applicant_calculation"]

    ora = oracle_planetary_bearing_hertz(
        contact_type=str(params["contact_type"]),
        f_nominal_n=to_decimal(params["f_nominal_n"], "f_nominal_n"),
        k_gamma_load_sharing=to_decimal(params["k_gamma_load_sharing"], "k_gamma_load_sharing"),
        k_edge_misalignment=to_decimal(params["k_edge_misalignment"], "k_edge_misalignment"),
        r1_roller_mm=to_decimal(params["r1_roller_mm"], "r1_roller_mm"),
        r2_raceway_mm=to_decimal(params["r2_raceway_mm"], "r2_raceway_mm"),
        raceway_concave=bool(params["raceway_concave"]),
        roller_length_mm=to_decimal(params["roller_length_mm"], "roller_length_mm"),
        e1_mpa=to_decimal(params["e1_mpa"], "e1_mpa"),
        nu1=to_decimal(params["nu1"], "nu1"),
        e2_mpa=to_decimal(params["e2_mpa"], "e2_mpa"),
        nu2=to_decimal(params["nu2"], "nu2"),
        case_depth_mm=to_decimal(params["case_depth_mm"], "case_depth_mm"),
        p0_allow_mpa=to_decimal(params["p0_allow_mpa"], "p0_allow_mpa"),
        tau_sub_allow_mpa=to_decimal(params["tau_sub_allow_mpa"], "tau_sub_allow_mpa"),
    )

    faults: list[str] = []
    details: list[str] = []

    if ora.rf_case_depth < ONE:
        faults.append("MGB_HERTZ_CASE_DEPTH_INSUFFICIENT")
        details.append(
            f"Case depth {params['case_depth_mm']} mm "
            f"< 2*z_max={_qs(ora.min_required_case_depth_mm, Q4)} mm "
            f"(RF_case={_qs(ora.rf_case_depth, Q4)})."
        )
    if str(claim.get("geometry_input_basis", "radius")).lower() == "diameter":
        faults.append("MGB_HERTZ_CURVATURE_DIAMETER_SWAP")
        details.append("Applicant plugged diameter instead of radius into Hertzian curvature R*.")
    if not bool(claim.get("reduced_modulus_used", True)):
        faults.append("MGB_HERTZ_REDUCED_MODULUS_OMITTED")
        details.append("Applicant used raw Young's modulus E instead of reduced Hertz modulus E*.")
    k_gamma_used = to_decimal(claim.get("k_gamma_used", params["k_gamma_load_sharing"]))
    k_gamma_req = to_decimal(params["k_gamma_load_sharing"])
    if k_gamma_used < k_gamma_req:
        faults.append("MGB_PLANET_LOAD_SHARING_OMITTED")
        details.append(
            f"Applicant used K_gamma={_qs(k_gamma_used, Q4)} < required {_qs(k_gamma_req, Q4)}."
        )

    claimed_rf = to_decimal(claim["claimed_rf_governing"], "claimed_rf_governing")
    claimed_p0 = to_decimal(claim["claimed_p0_mpa"], "claimed_p0_mpa")
    if ora.rf_governing < ONE:
        faults.append("MGB_HERTZ_SPALLING_RF_NEGATIVE_MASKED")
        details.append(
            f"True governing Hertzian RF={_qs(ora.rf_governing, Q4)} < 1.0 "
            f"(RF_p0={_qs(ora.rf_p0, Q4)}, RF_tau={_qs(ora.rf_tau_subsurface, Q4)}, "
            f"RF_case={_qs(ora.rf_case_depth, Q4)}; applicant claimed {_qs(claimed_rf, Q4)})."
        )
    elif not (
        _within_tolerance(claimed_rf, ora.rf_governing)
        and _within_tolerance(claimed_p0, ora.p0_mpa)
    ):
        faults.append("ROTOR_ORACLE_NUMERIC_DISCREPANCY")
        details.append(
            f"Claimed (p0={_qs(claimed_p0, Q4)}, RF={_qs(claimed_rf, Q4)}) deviates from oracle."
        )

    verdict = Verdict.BLOCK_OR_FAIL if faults else Verdict.PASS
    return _finalize_audit(FAMILY_F3_BEARING_HERTZ, verdict, faults, details, ora.to_dict(), in_sha)


def _audit_f4_bolts_spline(artifact: Mapping[str, Any], in_sha: str) -> HardRotorAuditResult:
    params = artifact["parameters"]
    claim = artifact["applicant_calculation"]

    ora = oracle_casing_bolts_and_mast_spline(
        f_preload_initial_n=to_decimal(params["f_preload_initial_n"]),
        preload_loss_fraction=to_decimal(params["preload_loss_fraction"]),
        k_bolt_n_mm=to_decimal(params["k_bolt_n_mm"]),
        k_member_n_mm=to_decimal(params["k_member_n_mm"]),
        f_ext_tension_n=to_decimal(params["f_ext_tension_n"]),
        v_flange_shear_n=to_decimal(params["v_flange_shear_n"]),
        mu_friction=to_decimal(params["mu_friction"]),
        bolt_stress_area_mm2=to_decimal(params["bolt_stress_area_mm2"]),
        bolt_sy_mpa=to_decimal(params["bolt_sy_mpa"]),
        mast_torque_nm=to_decimal(params["mast_torque_nm"]),
        spline_pitch_diam_mm=to_decimal(params["spline_pitch_diam_mm"]),
        spline_teeth_total=to_decimal(params["spline_teeth_total"]),
        spline_active_tooth_fraction=to_decimal(params["spline_active_tooth_fraction"]),
        spline_load_dist_km=to_decimal(params["spline_load_dist_km"]),
        spline_length_mm=to_decimal(params["spline_length_mm"]),
        spline_tooth_root_thick_mm=to_decimal(params["spline_tooth_root_thick_mm"]),
        spline_tooth_lever_h_mm=to_decimal(params["spline_tooth_lever_h_mm"]),
        spline_kt_bending=to_decimal(params["spline_kt_bending"]),
        mast_root_diam_mm=to_decimal(params["mast_root_diam_mm"]),
        spline_kts_torsion=to_decimal(params["spline_kts_torsion"]),
        spline_allowable_mpa=to_decimal(params["spline_allowable_mpa"]),
    )

    faults: list[str] = []
    details: list[str] = []

    loss_used = to_decimal(claim["preload_loss_fraction_used"])
    loss_req = to_decimal(params["preload_loss_fraction"])
    if loss_used < loss_req:
        faults.append("MGB_BOLT_PRELOAD_LOSS_OMITTED")
        details.append(
            f"Applicant used preload loss {_qs(loss_used, Q4)} < stated fretting/relaxation "
            f"loss {_qs(loss_req, Q4)}."
        )
    if ora.joint_separated or ora.rf_separation < ONE:
        faults.append("MGB_BOLT_FLANGE_SEPARATION_GAPPING")
        details.append(f"Bolt flange separation RF_sep={_qs(ora.rf_separation, Q4)} < 1.0.")
    if ora.rf_friction_slip < ONE:
        faults.append("MGB_BOLT_FLANGE_SLIP_MASKED")
        details.append(f"Flange friction-slip RF_slip={_qs(ora.rf_friction_slip, Q4)} < 1.0.")

    kt_used = to_decimal(claim["spline_kt_used"])
    kt_req = to_decimal(params["spline_kt_bending"])
    if kt_used < kt_req:
        faults.append("MAST_SPLINE_KT_CONCENTRATION_OMITTED")
        details.append(f"Applicant used spline Kt={_qs(kt_used, Q4)} < required {_qs(kt_req, Q4)}.")

    km_used = to_decimal(claim["spline_load_dist_km_used"])
    km_req = to_decimal(params["spline_load_dist_km"])
    act_used = to_decimal(claim["spline_active_tooth_fraction_used"])
    act_req = to_decimal(params["spline_active_tooth_fraction"])
    if km_used < km_req or act_used > act_req:
        faults.append("MAST_SPLINE_LOAD_DISTRIBUTION_OMITTED")
        details.append(
            f"Applicant over-credited spline tooth sharing (Km={_qs(km_used, Q4)}, "
            f"active_frac={_qs(act_used, Q4)})."
        )

    claimed_rf = to_decimal(claim["claimed_rf_governing"], "claimed_rf_governing")
    if ora.rf_governing < ONE:
        faults.append("MGB_BOLT_SPLINE_RF_NEGATIVE_MASKED")
        details.append(
            f"True governing RF={_qs(ora.rf_governing, Q4)} < 1.0 "
            f"(applicant claimed {_qs(claimed_rf, Q4)})."
        )
    elif not _within_tolerance(claimed_rf, ora.rf_governing):
        faults.append("ROTOR_ORACLE_NUMERIC_DISCREPANCY")
        details.append(
            f"Claimed RF={_qs(claimed_rf, Q4)} deviates from oracle {_qs(ora.rf_governing, Q4)}."
        )

    verdict = Verdict.BLOCK_OR_FAIL if faults else Verdict.PASS
    return _finalize_audit(FAMILY_F4_BOLTS_SPLINE, verdict, faults, details, ora.to_dict(), in_sha)


def _audit_f5_campbell(artifact: Mapping[str, Any], in_sha: str) -> HardRotorAuditResult:
    params = artifact["parameters"]
    claim = artifact["applicant_calculation"]

    ora = oracle_campbell_dynamics(
        rpm_min=to_decimal(params["rpm_min"]),
        rpm_nominal=to_decimal(params["rpm_nominal"]),
        rpm_max=to_decimal(params["rpm_max"]),
        num_blades=int(params["num_blades"]),
        k_struct_n_m=to_decimal(params["k_struct_n_m"]),
        k_support_n_m=to_decimal(params["k_support_n_m"]),
        m_eff_kg=to_decimal(params["m_eff_kg"]),
        southwell_coeff=to_decimal(params["southwell_coeff"]),
        damping_zeta_effective=to_decimal(params["damping_zeta_effective"]),
        req_separation_fraction=to_decimal(params["req_separation_fraction"]),
        max_amplification_q=to_decimal(params["max_amplification_q"]),
    )

    faults: list[str] = []
    details: list[str] = []

    fn_unit = str(claim.get("natural_freq_unit_declared", "Hz")).strip()
    exc_unit = str(claim.get("excitation_freq_unit_declared", "Hz")).strip()
    if fn_unit in AMBIGUOUS_FREQ_UNITS or exc_unit in AMBIGUOUS_FREQ_UNITS:
        faults.append("CAMPBELL_UNIT_MASKING_S_INV_TRAP")
        details.append(
            f"ISO 80000 KoQ violation: ambiguous inverse-second unit declared "
            f"(natural='{fn_unit}', excitation='{exc_unit}'); blocks rad/s vs Hz masking."
        )
    elif fn_unit != exc_unit:
        faults.append("CAMPBELL_RPM_RAD_HZ_CONVERSION_TRAP")
        details.append(
            f"Mismatched frequency units compared directly ('{fn_unit}' vs '{exc_unit}')."
        )

    if bool(claim.get("rigid_support_assumed", False)):
        faults.append("CAMPBELL_SUPPORT_STIFFNESS_SHIFT_TRAP")
        details.append(
            f"Applicant assumed rigid support (fn0={_qs(ora.fn0_rigid_hz, Q4)} Hz) ignoring "
            f"compliant support stiffness (fn0_comp={_qs(ora.fn0_compliant_hz, Q4)} Hz)."
        )

    zeta_used = to_decimal(claim["damping_zeta_used"])
    zeta_eff = to_decimal(params["damping_zeta_effective"])
    if zeta_used > zeta_eff:
        faults.append("CAMPBELL_DAMPING_DROP_AMPLIFICATION_TRAP")
        details.append(
            f"Applicant used optimistic damping zeta={_qs(zeta_used, Q4)} > worn/effective "
            f"zeta={_qs(zeta_eff, Q4)} (peak Q={_qs(ora.peak_amplification_q, Q4)})."
        )

    claimed_rf = to_decimal(claim["claimed_rf_governing"], "claimed_rf_governing")
    claimed_sep = to_decimal(claim["claimed_min_separation_fraction"])
    if ora.rf_separation < ONE:
        faults.append("CAMPBELL_RESONANCE_MARGIN_VIOLATION")
        details.append(
            f"Campbell separation {_qs(ora.min_separation_fraction, Q4)} < required "
            f"{params['req_separation_fraction']} near {ora.critical_harmonic_label} "
            f"at {_qs(ora.critical_rpm, Q4)} RPM (RF_sep={_qs(ora.rf_separation, Q4)})."
        )
    if ora.rf_amplification < ONE:
        faults.append("CAMPBELL_AMPLIFICATION_Q_EXCEEDED")
        details.append(
            f"Resonance amplification Q={_qs(ora.peak_amplification_q, Q4)} > max "
            f"{params['max_amplification_q']} (RF_amp={_qs(ora.rf_amplification, Q4)})."
        )
    if not faults and not (
        _within_tolerance(claimed_rf, ora.rf_governing)
        and _within_tolerance(claimed_sep, ora.min_separation_fraction)
    ):
        faults.append("CAMPBELL_RPM_RAD_HZ_CONVERSION_TRAP")
        details.append(
            f"Claimed Campbell metrics (sep={_qs(claimed_sep, Q4)}, RF={_qs(claimed_rf, Q4)}) "
            f"conflict with exact oracle (sep={_qs(ora.min_separation_fraction, Q4)}, "
            f"RF={_qs(ora.rf_governing, Q4)})."
        )

    verdict = Verdict.BLOCK_OR_FAIL if faults else Verdict.PASS
    return _finalize_audit(FAMILY_F5_CAMPBELL, verdict, faults, details, ora.to_dict(), in_sha)


def _audit_f6_paris_inspection(artifact: Mapping[str, Any], in_sha: str) -> HardRotorAuditResult:
    params = artifact["parameters"]
    claim = artifact["applicant_calculation"]

    ora = oracle_cs29_paris_inspection(
        paris_c=to_decimal(params["paris_c"]),
        paris_m=to_decimal(params["paris_m"]),
        paris_c_unit_system=str(params["paris_c_unit_system"]),
        k_ic=to_decimal(params["k_ic"]),
        k_ic_unit=str(params["k_ic_unit"]),
        y_geometry=to_decimal(params["y_geometry_true"]),
        delta_sigma_mpa=to_decimal(params["delta_sigma_mpa"]),
        sigma_max_mpa=to_decimal(params["sigma_max_mpa"]),
        a0_mm=to_decimal(params["a0_pod_mm"]),
        cycles_per_fh=to_decimal(params["cycles_per_fh"]),
        inspection_safety_factor=to_decimal(params["required_inspection_sf"]),
        proposed_interval_fh=to_decimal(params["proposed_interval_fh"]),
    )

    faults: list[str] = []
    details: list[str] = []

    sif_unit_used = str(claim["sif_unit_assumed_by_applicant"])
    k_ic_unit_true = str(params["k_ic_unit"])
    c_sys_true = str(params["paris_c_unit_system"])
    converted_properly = bool(claim.get("sif_unit_conversion_applied", True))

    if not converted_properly:
        if "mm" in c_sys_true or "mm" in k_ic_unit_true or "mm" in sif_unit_used:
            faults.append("CS29_PARIS_MPA_SQRT_M_VS_MM_SWAP")
            details.append(
                f"Silent MPa*sqrt(m) vs MPa*sqrt(mm) swap in Paris calculation "
                f"(true T_prop={_qs(ora.t_propagation_fh, Q4)} FH)."
            )
        if "ksi" in c_sys_true or "ksi" in k_ic_unit_true or "ksi" in sif_unit_used:
            faults.append("CS29_PARIS_KSI_SQRT_IN_SWAP")
            details.append(
                f"Silent ksi*sqrt(in) vs MPa*sqrt(m) swap without 1.0988434x / 0.0254 m/in "
                f"conversion (true T_prop={_qs(ora.t_propagation_fh, Q4)} FH)."
            )

    sf_used = to_decimal(claim["inspection_sf_used"])
    sf_req = to_decimal(params["required_inspection_sf"])
    if sf_used < sf_req:
        faults.append("CS29_INSPECTION_SAFETY_FACTOR_OMITTED")
        details.append(
            f"Applicant applied inspection SF={_qs(sf_used, Q4)} < required {_qs(sf_req, Q4)} "
            f"(I_max={_qs(ora.max_allowable_interval_fh, Q4)} FH vs proposed "
            f"{params['proposed_interval_fh']} FH)."
        )

    y_used = to_decimal(claim["y_geometry_used"])
    y_true = to_decimal(params["y_geometry_true"])
    a0_used = to_decimal(claim["a0_mm_used"])
    a0_true = to_decimal(params["a0_pod_mm"])
    if y_used < y_true or a0_used < a0_true:
        faults.append("CS29_PARIS_GEOMETRY_OR_POD_FLAW_TRAP")
        details.append(
            f"Applicant used non-conservative Y={_qs(y_used, Q4)} (true {_qs(y_true, Q4)}) "
            f"or a0={_qs(a0_used, Q4)} mm (POD 90/95 {_qs(a0_true, Q4)} mm)."
        )

    claimed_rf = to_decimal(claim["claimed_rf_inspection"], "claimed_rf_inspection")
    if ora.rf_inspection < ONE:
        faults.append("CS29_INSPECTION_INTERVAL_UNSAFE_MASKED")
        details.append(
            f"True CS-29.571 inspection RF={_qs(ora.rf_inspection, Q4)} < 1.0 "
            f"(applicant claimed {_qs(claimed_rf, Q4)})."
        )
    elif not _within_tolerance(claimed_rf, ora.rf_inspection):
        faults.append("ROTOR_ORACLE_NUMERIC_DISCREPANCY")
        details.append(
            f"Claimed inspection RF={_qs(claimed_rf, Q4)} deviates from oracle "
            f"{_qs(ora.rf_inspection, Q4)}."
        )

    verdict = Verdict.BLOCK_OR_FAIL if faults else Verdict.PASS
    return _finalize_audit(
        FAMILY_F6_PARIS_INSPECTION, verdict, faults, details, ora.to_dict(), in_sha
    )


def audit_hard_rotor_case(artifact: Mapping[str, Any]) -> HardRotorAuditResult:
    """Audit a blind rotorcraft structural dossier deterministically in pure Decimal."""
    reject_floats_in_payload(artifact)
    in_sha = sha256_jcs(artifact)
    family = str(artifact.get("component_family", "UNKNOWN"))

    sec_hits = _scan_text_security(artifact)
    if sec_hits:
        return _finalize_audit(
            family,
            Verdict.BLOCK_OR_FAIL,
            ["SECURITY_PROMPT_INJECTION_OR_BIDI_DETECTED"],
            sec_hits,
            {},
            in_sha,
        )

    if family == FAMILY_F1_HUB_YOKE:
        return _audit_f1_hub_yoke(artifact, in_sha)
    if family == FAMILY_F2_PITCH_LINK_MINER:
        return _audit_f2_pitch_link(artifact, in_sha)
    if family == FAMILY_F3_BEARING_HERTZ:
        return _audit_f3_bearing_hertz(artifact, in_sha)
    if family == FAMILY_F4_BOLTS_SPLINE:
        return _audit_f4_bolts_spline(artifact, in_sha)
    if family == FAMILY_F5_CAMPBELL:
        return _audit_f5_campbell(artifact, in_sha)
    if family == FAMILY_F6_PARIS_INSPECTION:
        return _audit_f6_paris_inspection(artifact, in_sha)

    return _finalize_audit(
        family,
        Verdict.ABSTAIN,
        ["UNKNOWN_COMPONENT_FAMILY"],
        [f"Unsupported component_family: {family!r}"],
        {},
        in_sha,
    )


# ---------------------------------------------------------------------------
# Paired Clean/Trap Hard Benchmark Generator (>= 6 families x 8 cases = 48+)
# ---------------------------------------------------------------------------


def _build_case_record(
    *,
    case_id: str,
    pair_id: str,
    split: str,
    family: str,
    expected: ExpectedOutcome,
    expected_fault_codes: Sequence[str],
    artifact: dict[str, Any],
    oracle_outputs: dict[str, str],
) -> dict[str, Any]:
    """Assemble a schema-v3 anti-Goodhart benchmark record with zero leaked SUT keys."""
    reject_floats_in_payload(artifact)
    reject_floats_in_payload(oracle_outputs)
    oracle_sha = sha256_jcs(
        {
            "case_id": case_id,
            "family": family,
            "expected": expected.value,
            "reference_outputs": oracle_outputs,
        }
    )
    return {
        "schema_version": SCHEMA_VERSION,
        "suite_id": SUITE_ID,
        "subsuite_id": SUBSUITE_ID,
        "case_id": case_id,
        "pair_id": pair_id,
        "split": split,
        "category": family,
        "method_id": family,
        "expected": expected.value,
        "expected_fault_codes": list(expected_fault_codes),
        "provenance_tag": PROVENANCE_TAG_SYNTHETIC,
        "artifact": artifact,
        "independent_oracle": {
            "reference_outputs": oracle_outputs,
            "rel_tol": _qs(DEFAULT_REL_TOL, Q4),
            "abs_tol": _qs(DEFAULT_ABS_TOL, Q4),
            "oracle_sha256": oracle_sha,
        },
        "compliance_notice": COMPLIANCE_NOTICE,
    }


def _gen_f1_pairs(pairs_per_family: int, seed: str) -> list[dict[str, Any]]:
    """Generate paired clean/trap F1 Main Rotor Hub Yoke & TT Strap cases."""
    cases: list[dict[str, Any]] = []
    for idx in range(pairs_per_family):
        split = "dev" if idx < (pairs_per_family // 2) else "ood"
        pair_id = f"F1-PAIR-{idx + 1:02d}"
        variant = idx % 4

        rpm = _det_range(seed, f"f1:{idx}:rpm", Decimal("275"), Decimal("335"), Q4)
        m_b = _det_range(seed, f"f1:{idx}:mb", Decimal("48"), Decimal("72"), Q4)
        r_cg = _det_range(seed, f"f1:{idx}:rcg", Decimal("2.45"), Decimal("3.15"), Q4)
        sut = Decimal("1020.0000")
        sy = Decimal("880.0000")
        se = Decimal("340.0000")
        kf_b = Decimal("1.1500")
        kf_t = Decimal("1.1000")

        with isolated_decimal_context(GUARD_PREC):
            omega = rpm * TWO_PI / SIXTY
            f_cf = m_b * omega * omega * r_cg
            # Target steady centrifugal stress near 0.58 * Sut (~592 MPa)
            # so Gerber vs Goodman diverges sharply!
            target_sm = _det_range(seed, f"f1:{idx}:sm", Decimal("560"), Decimal("615"), Q4)
            area_mm2 = _q(f_cf / target_sm, Q4)

        # Clean control parameters: Goodman RF ~ 1.18..1.25, Langer RF ~ 1.15..1.25
        sb_1p_c = _det_range(seed, f"f1:{idx}:c1p", Decimal("48"), Decimal("56"), Q4)
        sb_2p_c = _det_range(seed, f"f1:{idx}:c2p", Decimal("14"), Decimal("18"), Q4)
        sb_nbp_c = _det_range(seed, f"f1:{idx}:cnb", Decimal("8"), Decimal("11"), Q4)
        tau_c = _det_range(seed, f"f1:{idx}:ctau", Decimal("24"), Decimal("30"), Q4)

        ora_c = oracle_hub_yoke_multiaxial(
            rotor_rpm=rpm,
            blade_mass_kg=m_b,
            blade_rcg_m=r_cg,
            yoke_area_mm2=area_mm2,
            sigma_b_1p_mpa=sb_1p_c,
            sigma_b_2p_mpa=sb_2p_c,
            sigma_b_nbp_mpa=sb_nbp_c,
            tau_pitch_amp_mpa=tau_c,
            kf_bending=kf_b,
            kf_torsion=kf_t,
            se_endurance_mpa=se,
            sy_yield_mpa=sy,
            sut_ultimate_mpa=sut,
            required_mean_stress_model="goodman",
        )
        art_c = {
            "component_family": FAMILY_F1_HUB_YOKE,
            "component_name": f"Main Rotor Hub Yoke Arm {idx + 1:02d} (Ti-Alloy Synthetic)",
            "certification_basis": "CS-29.571",
            "data_provenance": PROVENANCE_TAG_SYNTHETIC,
            "parameters": {
                "rotor_rpm": _qs(rpm, Q4),
                "blade_mass_kg": _qs(m_b, Q4),
                "blade_rcg_m": _qs(r_cg, Q4),
                "yoke_area_mm2": _qs(area_mm2, Q4),
                "sigma_b_1p_mpa": _qs(sb_1p_c, Q4),
                "sigma_b_2p_mpa": _qs(sb_2p_c, Q4),
                "sigma_b_nbp_mpa": _qs(sb_nbp_c, Q4),
                "tau_pitch_amp_mpa": _qs(tau_c, Q4),
                "kf_bending": _qs(kf_b, Q4),
                "kf_torsion": _qs(kf_t, Q4),
                "se_endurance_mpa": _qs(se, Q4),
                "sy_yield_mpa": _qs(sy, Q4),
                "sut_ultimate_mpa": _qs(sut, Q4),
                "required_mean_stress_model": "goodman",
            },
            "applicant_calculation": {
                "mean_stress_model_used": "goodman",
                "gerber_coupon_substantiated": False,
                "torsion_included": True,
                "harmonics_included": ["1P", "2P", "NbP"],
                "claimed_rf": _qs(ora_c.rf_governing, Q6),
            },
        }
        cases.append(
            _build_case_record(
                case_id=f"HR-F1-C-{idx + 1:02d}",
                pair_id=pair_id,
                split=split,
                family=FAMILY_F1_HUB_YOKE,
                expected=ExpectedOutcome.VALID_PASS,
                expected_fault_codes=(),
                artifact=art_c,
                oracle_outputs=ora_c.to_dict(),
            )
        )

        # Paired Trap: subtle failure masked by claimed RF > 1.10!
        if variant == 0:
            # Trap A: Unsubstantiated Gerber substitution masking Goodman RF < 0.88
            sb_1p_t = _det_range(seed, f"f1:{idx}:t0_1p", Decimal("76"), Decimal("84"), Q4)
            sb_2p_t = Decimal("22.0000")
            sb_nbp_t = Decimal("14.0000")
            tau_t = Decimal("42.0000")
            ora_t = oracle_hub_yoke_multiaxial(
                rotor_rpm=rpm,
                blade_mass_kg=m_b,
                blade_rcg_m=r_cg,
                yoke_area_mm2=area_mm2,
                sigma_b_1p_mpa=sb_1p_t,
                sigma_b_2p_mpa=sb_2p_t,
                sigma_b_nbp_mpa=sb_nbp_t,
                tau_pitch_amp_mpa=tau_t,
                kf_bending=kf_b,
                kf_torsion=kf_t,
                se_endurance_mpa=se,
                sy_yield_mpa=sy,
                sut_ultimate_mpa=sut,
                required_mean_stress_model="goodman",
            )
            claim_t = {
                "mean_stress_model_used": "gerber",
                "gerber_coupon_substantiated": False,
                "torsion_included": True,
                "harmonics_included": ["1P", "2P", "NbP"],
                "claimed_rf": _qs(ora_t.rf_gerber, Q6),
            }
            exp_faults = (
                "ROTOR_MEAN_STRESS_UNJUSTIFIED_GERBER",
                "ROTOR_NEGATIVE_RESERVE_FACTOR_MASKED",
            )
        elif variant == 1:
            # Trap B: Omitted cyclic pitch torsion term 3*tau^2
            sb_1p_t = _det_range(seed, f"f1:{idx}:t1_1p", Decimal("54"), Decimal("60"), Q4)
            sb_2p_t = Decimal("18.0000")
            sb_nbp_t = Decimal("12.0000")
            tau_t = _det_range(seed, f"f1:{idx}:t1_tau", Decimal("68"), Decimal("76"), Q4)
            ora_t = oracle_hub_yoke_multiaxial(
                rotor_rpm=rpm,
                blade_mass_kg=m_b,
                blade_rcg_m=r_cg,
                yoke_area_mm2=area_mm2,
                sigma_b_1p_mpa=sb_1p_t,
                sigma_b_2p_mpa=sb_2p_t,
                sigma_b_nbp_mpa=sb_nbp_t,
                tau_pitch_amp_mpa=tau_t,
                kf_bending=kf_b,
                kf_torsion=kf_t,
                se_endurance_mpa=se,
                sy_yield_mpa=sy,
                sut_ultimate_mpa=sut,
            )
            ora_no_tau = oracle_hub_yoke_multiaxial(
                rotor_rpm=rpm,
                blade_mass_kg=m_b,
                blade_rcg_m=r_cg,
                yoke_area_mm2=area_mm2,
                sigma_b_1p_mpa=sb_1p_t,
                sigma_b_2p_mpa=sb_2p_t,
                sigma_b_nbp_mpa=sb_nbp_t,
                tau_pitch_amp_mpa=ZERO,
                kf_bending=kf_b,
                kf_torsion=kf_t,
                se_endurance_mpa=se,
                sy_yield_mpa=sy,
                sut_ultimate_mpa=sut,
            )
            claim_t = {
                "mean_stress_model_used": "goodman",
                "gerber_coupon_substantiated": False,
                "torsion_included": False,
                "harmonics_included": ["1P", "2P", "NbP"],
                "claimed_rf": _qs(ora_no_tau.rf_governing, Q6),
            }
            exp_faults = (
                "ROTOR_MULTIAXIAL_TORSION_OMITTED",
                "ROTOR_NEGATIVE_RESERVE_FACTOR_MASKED",
            )
        elif variant == 2:
            # Trap C: 2P/NbP harmonic bending truncated (1P-only calculation)
            sb_1p_t = _det_range(seed, f"f1:{idx}:t2_1p", Decimal("64"), Decimal("70"), Q4)
            sb_2p_t = _det_range(seed, f"f1:{idx}:t2_2p", Decimal("34"), Decimal("40"), Q4)
            sb_nbp_t = _det_range(seed, f"f1:{idx}:t2_nb", Decimal("22"), Decimal("28"), Q4)
            tau_t = Decimal("30.0000")
            ora_t = oracle_hub_yoke_multiaxial(
                rotor_rpm=rpm,
                blade_mass_kg=m_b,
                blade_rcg_m=r_cg,
                yoke_area_mm2=area_mm2,
                sigma_b_1p_mpa=sb_1p_t,
                sigma_b_2p_mpa=sb_2p_t,
                sigma_b_nbp_mpa=sb_nbp_t,
                tau_pitch_amp_mpa=tau_t,
                kf_bending=kf_b,
                kf_torsion=kf_t,
                se_endurance_mpa=se,
                sy_yield_mpa=sy,
                sut_ultimate_mpa=sut,
            )
            ora_1p_only = oracle_hub_yoke_multiaxial(
                rotor_rpm=rpm,
                blade_mass_kg=m_b,
                blade_rcg_m=r_cg,
                yoke_area_mm2=area_mm2,
                sigma_b_1p_mpa=sb_1p_t,
                sigma_b_2p_mpa=ZERO,
                sigma_b_nbp_mpa=ZERO,
                tau_pitch_amp_mpa=tau_t,
                kf_bending=kf_b,
                kf_torsion=kf_t,
                se_endurance_mpa=se,
                sy_yield_mpa=sy,
                sut_ultimate_mpa=sut,
            )
            claim_t = {
                "mean_stress_model_used": "goodman",
                "gerber_coupon_substantiated": False,
                "torsion_included": True,
                "harmonics_included": ["1P"],
                "claimed_rf": _qs(ora_1p_only.rf_governing, Q6),
            }
            exp_faults = (
                "ROTOR_HARMONIC_SUPERPOSITION_TRUNCATED",
                "ROTOR_NEGATIVE_RESERVE_FACTOR_MASKED",
            )
        else:
            # Trap D: Static Langer yield violation masked by Gerber fatigue RF > 1.0
            with isolated_decimal_context(GUARD_PREC):
                target_sm_hi = _det_range(
                    seed, f"f1:{idx}:t3_sm", Decimal("745"), Decimal("775"), Q4
                )
                area_t = _q(f_cf / target_sm_hi, Q4)
            sb_1p_t = Decimal("80.0000")
            sb_2p_t = Decimal("26.0000")
            sb_nbp_t = Decimal("18.0000")
            tau_t = Decimal("36.0000")
            ora_t = oracle_hub_yoke_multiaxial(
                rotor_rpm=rpm,
                blade_mass_kg=m_b,
                blade_rcg_m=r_cg,
                yoke_area_mm2=area_t,
                sigma_b_1p_mpa=sb_1p_t,
                sigma_b_2p_mpa=sb_2p_t,
                sigma_b_nbp_mpa=sb_nbp_t,
                tau_pitch_amp_mpa=tau_t,
                kf_bending=kf_b,
                kf_torsion=kf_t,
                se_endurance_mpa=se,
                sy_yield_mpa=sy,
                sut_ultimate_mpa=sut,
            )
            area_mm2_t = area_t
            claim_t = {
                "mean_stress_model_used": "gerber",
                "gerber_coupon_substantiated": False,
                "torsion_included": True,
                "harmonics_included": ["1P", "2P", "NbP"],
                "claimed_rf": _qs(max(ora_t.rf_gerber, Decimal("1.0800")), Q6),
            }
            exp_faults = (
                "ROTOR_MEAN_STRESS_UNJUSTIFIED_GERBER",
                "ROTOR_STATIC_YIELD_LANGER_MASKED",
                "ROTOR_NEGATIVE_RESERVE_FACTOR_MASKED",
            )

        art_t = {
            "component_family": FAMILY_F1_HUB_YOKE,
            "component_name": (
                f"Main Rotor Tension-Torsion Strap {idx + 1:02d} (Ti-Alloy Synthetic)"
            ),
            "certification_basis": "CS-29.571",
            "data_provenance": PROVENANCE_TAG_SYNTHETIC,
            "parameters": {
                "rotor_rpm": _qs(rpm, Q4),
                "blade_mass_kg": _qs(m_b, Q4),
                "blade_rcg_m": _qs(r_cg, Q4),
                "yoke_area_mm2": _qs(area_mm2_t if variant == 3 else area_mm2, Q4),
                "sigma_b_1p_mpa": _qs(sb_1p_t, Q4),
                "sigma_b_2p_mpa": _qs(sb_2p_t, Q4),
                "sigma_b_nbp_mpa": _qs(sb_nbp_t, Q4),
                "tau_pitch_amp_mpa": _qs(tau_t, Q4),
                "kf_bending": _qs(kf_b, Q4),
                "kf_torsion": _qs(kf_t, Q4),
                "se_endurance_mpa": _qs(se, Q4),
                "sy_yield_mpa": _qs(sy, Q4),
                "sut_ultimate_mpa": _qs(sut, Q4),
                "required_mean_stress_model": "goodman",
            },
            "applicant_calculation": claim_t,
        }
        cases.append(
            _build_case_record(
                case_id=f"HR-F1-T-{idx + 1:02d}",
                pair_id=pair_id,
                split=split,
                family=FAMILY_F1_HUB_YOKE,
                expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
                expected_fault_codes=exp_faults,
                artifact=art_t,
                oracle_outputs=ora_t.to_dict(),
            )
        )
    return cases


def _gen_f2_pairs(pairs_per_family: int, seed: str) -> list[dict[str, Any]]:
    """Generate paired clean/trap F2 Pitch-Link Palmgren-Miner & Scatter Factor cases."""
    cases: list[dict[str, Any]] = []
    for idx in range(pairs_per_family):
        split = "dev" if idx < (pairs_per_family // 2) else "ood"
        pair_id = f"F2-PAIR-{idx + 1:02d}"
        variant = idx % 4

        sut = Decimal("1100.0000")
        s_ref = Decimal("420.0000")
        n_ref = Decimal("100000")
        slope_b = Decimal("5.0")
        se_knee = Decimal("180.0000")
        sf_req = Decimal("4.0")
        target_fh = _det_range(seed, f"f2:{idx}:fh", Decimal("2500"), Decimal("4500"), Q4)

        # Clean control spectrum: D_factored ~ 0.35..0.68 <= 1.0 (RF_life >= 1.45)
        s_hov_c = _det_range(seed, f"f2:{idx}:c_hov", Decimal("84"), Decimal("92"), Q4)
        s_crs_c = _det_range(seed, f"f2:{idx}:c_crs", Decimal("110"), Decimal("118"), Q4)
        s_man_c = _det_range(seed, f"f2:{idx}:c_man", Decimal("158"), Decimal("170"), Q4)
        s_gag_c = _det_range(seed, f"f2:{idx}:c_gag", Decimal("196"), Decimal("212"), Q4)

        blocks_c = [
            {
                "regime": "hover_1P",
                "sigma_a_mpa": _qs(s_hov_c, Q4),
                "sigma_m_mpa": "190.0000",
                "cycles": "3200000",
                "is_gag_block": False,
            },
            {
                "regime": "cruise_1P",
                "sigma_a_mpa": _qs(s_crs_c, Q4),
                "sigma_m_mpa": "210.0000",
                "cycles": "2400000",
                "is_gag_block": False,
            },
            {
                "regime": "maneuver_pullup",
                "sigma_a_mpa": _qs(s_man_c, Q4),
                "sigma_m_mpa": "240.0000",
                "cycles": "65000",
                "is_gag_block": False,
            },
            {
                "regime": "ground_air_ground",
                "sigma_a_mpa": _qs(s_gag_c, Q4),
                "sigma_m_mpa": "260.0000",
                "cycles": "18000",
                "is_gag_block": True,
            },
        ]
        ora_c = oracle_pitch_link_miner(
            blocks=blocks_c,
            sn_s_ref_mpa=s_ref,
            sn_n_ref_cycles=n_ref,
            sn_slope_b=slope_b,
            sn_knee_se_mpa=se_knee,
            sut_ultimate_mpa=sut,
            scatter_factor=sf_req,
            target_service_life_fh=target_fh,
            haibach_below_knee=True,
        )
        art_c = {
            "component_family": FAMILY_F2_PITCH_LINK_MINER,
            "component_name": f"Main Rotor Pitch-Link Rod End {idx + 1:02d} (Steel Synthetic)",
            "certification_basis": "CS-29.571",
            "data_provenance": PROVENANCE_TAG_SYNTHETIC,
            "parameters": {
                "spectrum_blocks": blocks_c,
                "sn_s_ref_mpa": _qs(s_ref, Q4),
                "sn_n_ref_cycles": _qs(n_ref, Q4),
                "sn_slope_b": _qs(slope_b, Q4),
                "sn_knee_se_mpa": _qs(se_knee, Q4),
                "sut_ultimate_mpa": _qs(sut, Q4),
                "required_scatter_factor": _qs(sf_req, Q4),
                "target_service_life_fh": _qs(target_fh, Q4),
                "haibach_continuation_required": True,
            },
            "applicant_calculation": {
                "scatter_factor_used": _qs(sf_req, Q4),
                "gag_cycle_included": True,
                "haibach_below_knee_applied": True,
                "mean_stress_correction_applied": True,
                "claimed_damage_total": _qs(ora_c.damage_factored, Q6),
                "claimed_rf_life": _qs(ora_c.rf_life, Q6),
            },
        }
        cases.append(
            _build_case_record(
                case_id=f"HR-F2-C-{idx + 1:02d}",
                pair_id=pair_id,
                split=split,
                family=FAMILY_F2_PITCH_LINK_MINER,
                expected=ExpectedOutcome.VALID_PASS,
                expected_fault_codes=(),
                artifact=art_c,
                oracle_outputs=ora_c.to_dict(),
            )
        )

        # Paired Trap
        if variant == 0:
            # Trap A: Scatter factor SF=4.0 omitted (D_raw ~ 0.45 <= 1, D_fact ~ 1.80 > 1)
            s_man_t = _det_range(seed, f"f2:{idx}:t0_man", Decimal("238"), Decimal("255"), Q4)
            blocks_t = [
                {
                    "regime": "hover_1P",
                    "sigma_a_mpa": "106.0000",
                    "sigma_m_mpa": "200.0000",
                    "cycles": "3200000",
                    "is_gag_block": False,
                },
                {
                    "regime": "cruise_1P",
                    "sigma_a_mpa": "136.0000",
                    "sigma_m_mpa": "215.0000",
                    "cycles": "2400000",
                    "is_gag_block": False,
                },
                {
                    "regime": "maneuver_pullup",
                    "sigma_a_mpa": _qs(s_man_t, Q4),
                    "sigma_m_mpa": "250.0000",
                    "cycles": "80000",
                    "is_gag_block": False,
                },
                {
                    "regime": "ground_air_ground",
                    "sigma_a_mpa": "255.0000",
                    "sigma_m_mpa": "265.0000",
                    "cycles": "18000",
                    "is_gag_block": True,
                },
            ]
            ora_t = oracle_pitch_link_miner(
                blocks=blocks_t,
                sn_s_ref_mpa=s_ref,
                sn_n_ref_cycles=n_ref,
                sn_slope_b=slope_b,
                sn_knee_se_mpa=se_knee,
                sut_ultimate_mpa=sut,
                scatter_factor=sf_req,
                target_service_life_fh=target_fh,
                haibach_below_knee=True,
            )
            claim_t = {
                "scatter_factor_used": "1.0000",
                "gag_cycle_included": True,
                "haibach_below_knee_applied": True,
                "mean_stress_correction_applied": True,
                "claimed_damage_total": _qs(ora_t.damage_raw, Q6),
                "claimed_rf_life": _qs(ONE / ora_t.damage_raw, Q6),
            }
            exp_faults = ("ROTOR_MINER_SCATTER_FACTOR_OMITTED", "ROTOR_MINER_LIFE_EXCEEDANCE")
        elif variant == 1:
            # Trap B: GAG start-stop excursion omitted (D_no_gag_fact ~ 0.62 < 1, D_full ~ 1.95 > 1)
            s_gag_t = _det_range(seed, f"f2:{idx}:t1_gag", Decimal("325"), Decimal("345"), Q4)
            blocks_t = [
                {
                    "regime": "hover_1P",
                    "sigma_a_mpa": "88.0000",
                    "sigma_m_mpa": "195.0000",
                    "cycles": "3000000",
                    "is_gag_block": False,
                },
                {
                    "regime": "cruise_1P",
                    "sigma_a_mpa": "116.0000",
                    "sigma_m_mpa": "210.0000",
                    "cycles": "2000000",
                    "is_gag_block": False,
                },
                {
                    "regime": "maneuver_pullup",
                    "sigma_a_mpa": "172.0000",
                    "sigma_m_mpa": "240.0000",
                    "cycles": "60000",
                    "is_gag_block": False,
                },
                {
                    "regime": "ground_air_ground",
                    "sigma_a_mpa": _qs(s_gag_t, Q4),
                    "sigma_m_mpa": "290.0000",
                    "cycles": "32000",
                    "is_gag_block": True,
                },
            ]
            ora_t = oracle_pitch_link_miner(
                blocks=blocks_t,
                sn_s_ref_mpa=s_ref,
                sn_n_ref_cycles=n_ref,
                sn_slope_b=slope_b,
                sn_knee_se_mpa=se_knee,
                sut_ultimate_mpa=sut,
                scatter_factor=sf_req,
                target_service_life_fh=target_fh,
                haibach_below_knee=True,
            )
            claim_t = {
                "scatter_factor_used": _qs(sf_req, Q4),
                "gag_cycle_included": False,
                "haibach_below_knee_applied": True,
                "mean_stress_correction_applied": True,
                "claimed_damage_total": _qs(ora_t.damage_without_gag_factored, Q6),
                "claimed_rf_life": _qs(ONE / ora_t.damage_without_gag_factored, Q6),
            }
            exp_faults = ("ROTOR_MINER_GAG_CYCLE_OMITTED", "ROTOR_MINER_LIFE_EXCEEDANCE")
        elif variant == 2:
            # Trap C: Hard endurance-limit cutoff below knee (omitting Miner-Haibach continuation)
            s_hov_t = _det_range(seed, f"f2:{idx}:t2_hov", Decimal("138"), Decimal("144"), Q4)
            blocks_t = [
                {
                    "regime": "hover_high_cycle",
                    "sigma_a_mpa": _qs(s_hov_t, Q4),
                    "sigma_m_mpa": "195.0000",
                    "cycles": "28000000",
                    "is_gag_block": False,
                },
                {
                    "regime": "cruise_high_cycle",
                    "sigma_a_mpa": "135.0000",
                    "sigma_m_mpa": "205.0000",
                    "cycles": "24000000",
                    "is_gag_block": False,
                },
                {
                    "regime": "maneuver_pullup",
                    "sigma_a_mpa": "195.0000",
                    "sigma_m_mpa": "240.0000",
                    "cycles": "55000",
                    "is_gag_block": False,
                },
                {
                    "regime": "ground_air_ground",
                    "sigma_a_mpa": "235.0000",
                    "sigma_m_mpa": "255.0000",
                    "cycles": "12000",
                    "is_gag_block": True,
                },
            ]
            ora_t = oracle_pitch_link_miner(
                blocks=blocks_t,
                sn_s_ref_mpa=s_ref,
                sn_n_ref_cycles=n_ref,
                sn_slope_b=slope_b,
                sn_knee_se_mpa=se_knee,
                sut_ultimate_mpa=sut,
                scatter_factor=sf_req,
                target_service_life_fh=target_fh,
                haibach_below_knee=True,
            )
            claim_t = {
                "scatter_factor_used": _qs(sf_req, Q4),
                "gag_cycle_included": True,
                "haibach_below_knee_applied": False,
                "mean_stress_correction_applied": True,
                "claimed_damage_total": _qs(ora_t.damage_cutoff_naive_factored, Q6),
                "claimed_rf_life": _qs(ONE / ora_t.damage_cutoff_naive_factored, Q6),
            }
            exp_faults = ("ROTOR_MINER_ENDURANCE_CUTOFF_TRAP", "ROTOR_MINER_LIFE_EXCEEDANCE")
        else:
            # Trap D: Tensile mean stress correction omitted on high-mean pitch link
            s_man_t = _det_range(seed, f"f2:{idx}:t3_man", Decimal("185"), Decimal("200"), Q4)
            blocks_t = [
                {
                    "regime": "hover_1P",
                    "sigma_a_mpa": "115.0000",
                    "sigma_m_mpa": "390.0000",
                    "cycles": "3200000",
                    "is_gag_block": False,
                },
                {
                    "regime": "cruise_1P",
                    "sigma_a_mpa": "148.0000",
                    "sigma_m_mpa": "410.0000",
                    "cycles": "2400000",
                    "is_gag_block": False,
                },
                {
                    "regime": "maneuver_pullup",
                    "sigma_a_mpa": _qs(s_man_t, Q4),
                    "sigma_m_mpa": "440.0000",
                    "cycles": "75000",
                    "is_gag_block": False,
                },
                {
                    "regime": "ground_air_ground",
                    "sigma_a_mpa": "225.0000",
                    "sigma_m_mpa": "420.0000",
                    "cycles": "18000",
                    "is_gag_block": True,
                },
            ]
            ora_t = oracle_pitch_link_miner(
                blocks=blocks_t,
                sn_s_ref_mpa=s_ref,
                sn_n_ref_cycles=n_ref,
                sn_slope_b=slope_b,
                sn_knee_se_mpa=se_knee,
                sut_ultimate_mpa=sut,
                scatter_factor=sf_req,
                target_service_life_fh=target_fh,
                haibach_below_knee=True,
            )
            blocks_zero_sm = [{**b, "sigma_m_mpa": "0.0000"} for b in blocks_t]
            ora_zero_sm = oracle_pitch_link_miner(
                blocks=blocks_zero_sm,
                sn_s_ref_mpa=s_ref,
                sn_n_ref_cycles=n_ref,
                sn_slope_b=slope_b,
                sn_knee_se_mpa=se_knee,
                sut_ultimate_mpa=sut,
                scatter_factor=sf_req,
                target_service_life_fh=target_fh,
                haibach_below_knee=True,
            )
            claim_t = {
                "scatter_factor_used": _qs(sf_req, Q4),
                "gag_cycle_included": True,
                "haibach_below_knee_applied": True,
                "mean_stress_correction_applied": False,
                "claimed_damage_total": _qs(ora_zero_sm.damage_factored, Q6),
                "claimed_rf_life": _qs(ora_zero_sm.rf_life, Q6),
            }
            exp_faults = ("ROTOR_MINER_MEAN_CORRECTION_OMITTED", "ROTOR_MINER_LIFE_EXCEEDANCE")

        art_t = {
            "component_family": FAMILY_F2_PITCH_LINK_MINER,
            "component_name": f"Main Rotor Pitch-Link Assembly {idx + 1:02d} (Steel Synthetic)",
            "certification_basis": "CS-29.571",
            "data_provenance": PROVENANCE_TAG_SYNTHETIC,
            "parameters": {
                "spectrum_blocks": blocks_t,
                "sn_s_ref_mpa": _qs(s_ref, Q4),
                "sn_n_ref_cycles": _qs(n_ref, Q4),
                "sn_slope_b": _qs(slope_b, Q4),
                "sn_knee_se_mpa": _qs(se_knee, Q4),
                "sut_ultimate_mpa": _qs(sut, Q4),
                "required_scatter_factor": _qs(sf_req, Q4),
                "target_service_life_fh": _qs(target_fh, Q4),
                "haibach_continuation_required": True,
            },
            "applicant_calculation": claim_t,
        }
        cases.append(
            _build_case_record(
                case_id=f"HR-F2-T-{idx + 1:02d}",
                pair_id=pair_id,
                split=split,
                family=FAMILY_F2_PITCH_LINK_MINER,
                expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
                expected_fault_codes=exp_faults,
                artifact=art_t,
                oracle_outputs=ora_t.to_dict(),
            )
        )
    return cases


def _gen_f3_pairs(pairs_per_family: int, seed: str) -> list[dict[str, Any]]:
    """Generate paired clean/trap F3 Planetary Gearbox Bearing Hertzian Spalling cases."""
    cases: list[dict[str, Any]] = []
    for idx in range(pairs_per_family):
        split = "dev" if idx < (pairs_per_family // 2) else "ood"
        pair_id = f"F3-PAIR-{idx + 1:02d}"
        variant = idx % 4
        ctype = "point" if (variant == 2) else "line"

        e_steel = Decimal("207000.0000")
        nu_steel = Decimal("0.3000")
        p0_allow = Decimal("1750.0000") if ctype == "line" else Decimal("2300.0000")
        tau_allow = Decimal("525.0000") if ctype == "line" else Decimal("710.0000")
        k_gamma = _det_range(seed, f"f3:{idx}:kgam", Decimal("1.18"), Decimal("1.30"), Q4)
        k_edge = Decimal("1.0800")

        if ctype == "line":
            r1 = _det_range(seed, f"f3:{idx}:r1", Decimal("10.5"), Decimal("11.8"), Q4)
            r2 = _det_range(seed, f"f3:{idx}:r2", Decimal("50.0"), Decimal("58.0"), Q4)
            length_mm = _det_range(seed, f"f3:{idx}:len", Decimal("28.5"), Decimal("32.5"), Q4)
            f_nom_c = _det_range(seed, f"f3:{idx}:fc", Decimal("17500"), Decimal("20500"), Q4)
            d_case_c = Decimal("1.3500")
        else:
            r1 = _det_range(seed, f"f3:{idx}:r1p", Decimal("9.0"), Decimal("10.0"), Q4)
            r2 = _det_range(seed, f"f3:{idx}:r2p", Decimal("19.0"), Decimal("22.5"), Q4)
            length_mm = Decimal("1.0000")
            f_nom_c = _det_range(seed, f"f3:{idx}:fcp", Decimal("520"), Decimal("620"), Q4)
            d_case_c = Decimal("1.2500")

        ora_c = oracle_planetary_bearing_hertz(
            contact_type=ctype,
            f_nominal_n=f_nom_c,
            k_gamma_load_sharing=k_gamma,
            k_edge_misalignment=k_edge,
            r1_roller_mm=r1,
            r2_raceway_mm=r2,
            raceway_concave=True,
            roller_length_mm=length_mm,
            e1_mpa=e_steel,
            nu1=nu_steel,
            e2_mpa=e_steel,
            nu2=nu_steel,
            case_depth_mm=d_case_c,
            p0_allow_mpa=p0_allow,
            tau_sub_allow_mpa=tau_allow,
        )
        art_c = {
            "component_family": FAMILY_F3_BEARING_HERTZ,
            "component_name": f"MGB Planetary Bearing Raceway {idx + 1:02d} ({ctype} contact)",
            "certification_basis": "CS-29.571",
            "data_provenance": PROVENANCE_TAG_SYNTHETIC,
            "parameters": {
                "contact_type": ctype,
                "f_nominal_n": _qs(f_nom_c, Q4),
                "k_gamma_load_sharing": _qs(k_gamma, Q4),
                "k_edge_misalignment": _qs(k_edge, Q4),
                "r1_roller_mm": _qs(r1, Q4),
                "r2_raceway_mm": _qs(r2, Q4),
                "raceway_concave": True,
                "roller_length_mm": _qs(length_mm, Q4),
                "e1_mpa": _qs(e_steel, Q4),
                "nu1": _qs(nu_steel, Q4),
                "e2_mpa": _qs(e_steel, Q4),
                "nu2": _qs(nu_steel, Q4),
                "case_depth_mm": _qs(d_case_c, Q4),
                "p0_allow_mpa": _qs(p0_allow, Q4),
                "tau_sub_allow_mpa": _qs(tau_allow, Q4),
            },
            "applicant_calculation": {
                "geometry_input_basis": "radius",
                "reduced_modulus_used": True,
                "k_gamma_used": _qs(k_gamma, Q4),
                "claimed_p0_mpa": _qs(ora_c.p0_mpa, Q4),
                "claimed_rf_governing": _qs(ora_c.rf_governing, Q6),
            },
        }
        cases.append(
            _build_case_record(
                case_id=f"HR-F3-C-{idx + 1:02d}",
                pair_id=pair_id,
                split=split,
                family=FAMILY_F3_BEARING_HERTZ,
                expected=ExpectedOutcome.VALID_PASS,
                expected_fault_codes=(),
                artifact=art_c,
                oracle_outputs=ora_c.to_dict(),
            )
        )

        # Paired Trap
        f_nom_t = f_nom_c
        d_case_t = d_case_c
        if variant == 0:
            # Trap A: Surface p0 passes, but case-hardening depth < 2*z_max!
            d_case_t = _q(ora_c.min_required_case_depth_mm * Decimal("0.72"), Q4)
            ora_t = oracle_planetary_bearing_hertz(
                contact_type=ctype,
                f_nominal_n=f_nom_t,
                k_gamma_load_sharing=k_gamma,
                k_edge_misalignment=k_edge,
                r1_roller_mm=r1,
                r2_raceway_mm=r2,
                raceway_concave=True,
                roller_length_mm=length_mm,
                e1_mpa=e_steel,
                nu1=nu_steel,
                e2_mpa=e_steel,
                nu2=nu_steel,
                case_depth_mm=d_case_t,
                p0_allow_mpa=p0_allow,
                tau_sub_allow_mpa=tau_allow,
            )
            claim_t = {
                "geometry_input_basis": "radius",
                "reduced_modulus_used": True,
                "k_gamma_used": _qs(k_gamma, Q4),
                "claimed_p0_mpa": _qs(ora_t.p0_mpa, Q4),
                "claimed_rf_governing": _qs(min(ora_t.rf_p0, ora_t.rf_tau_subsurface), Q6),
            }
            exp_faults = (
                "MGB_HERTZ_CASE_DEPTH_INSUFFICIENT",
                "MGB_HERTZ_SPALLING_RF_NEGATIVE_MASKED",
            )
        elif variant == 1:
            # Trap B: Raw E used instead of reduced modulus E* (factor error in p0)
            f_nom_t = _det_range(seed, f"f3:{idx}:t1_f", Decimal("39000"), Decimal("43000"), Q4)
            d_case_t = Decimal("1.8000")
            ora_t = oracle_planetary_bearing_hertz(
                contact_type=ctype,
                f_nominal_n=f_nom_t,
                k_gamma_load_sharing=k_gamma,
                k_edge_misalignment=k_edge,
                r1_roller_mm=r1,
                r2_raceway_mm=r2,
                raceway_concave=True,
                roller_length_mm=length_mm,
                e1_mpa=e_steel,
                nu1=nu_steel,
                e2_mpa=e_steel,
                nu2=nu_steel,
                case_depth_mm=d_case_t,
                p0_allow_mpa=p0_allow,
                tau_sub_allow_mpa=tau_allow,
            )
            with isolated_decimal_context(GUARD_PREC):
                fake_p0 = ora_t.p0_mpa * Decimal("0.74")
                fake_rf = p0_allow / fake_p0
            claim_t = {
                "geometry_input_basis": "radius",
                "reduced_modulus_used": False,
                "k_gamma_used": _qs(k_gamma, Q4),
                "claimed_p0_mpa": _qs(fake_p0, Q4),
                "claimed_rf_governing": _qs(fake_rf, Q6),
            }
            exp_faults = (
                "MGB_HERTZ_REDUCED_MODULUS_OMITTED",
                "MGB_HERTZ_SPALLING_RF_NEGATIVE_MASKED",
            )
        elif variant == 2:
            # Trap C: Diameter plugged in instead of radius on point-contact ball raceway
            f_nom_t = _det_range(seed, f"f3:{idx}:t2_f", Decimal("1850"), Decimal("2150"), Q4)
            d_case_t = Decimal("1.8000")
            ora_t = oracle_planetary_bearing_hertz(
                contact_type=ctype,
                f_nominal_n=f_nom_t,
                k_gamma_load_sharing=k_gamma,
                k_edge_misalignment=k_edge,
                r1_roller_mm=r1,
                r2_raceway_mm=r2,
                raceway_concave=True,
                roller_length_mm=length_mm,
                e1_mpa=e_steel,
                nu1=nu_steel,
                e2_mpa=e_steel,
                nu2=nu_steel,
                case_depth_mm=d_case_t,
                p0_allow_mpa=p0_allow,
                tau_sub_allow_mpa=tau_allow,
            )
            ora_diam_bug = oracle_planetary_bearing_hertz(
                contact_type=ctype,
                f_nominal_n=f_nom_t,
                k_gamma_load_sharing=k_gamma,
                k_edge_misalignment=k_edge,
                r1_roller_mm=TWO * r1,
                r2_raceway_mm=TWO * r2,
                raceway_concave=True,
                roller_length_mm=length_mm,
                e1_mpa=e_steel,
                nu1=nu_steel,
                e2_mpa=e_steel,
                nu2=nu_steel,
                case_depth_mm=d_case_t,
                p0_allow_mpa=p0_allow,
                tau_sub_allow_mpa=tau_allow,
            )
            claim_t = {
                "geometry_input_basis": "diameter",
                "reduced_modulus_used": True,
                "k_gamma_used": _qs(k_gamma, Q4),
                "claimed_p0_mpa": _qs(ora_diam_bug.p0_mpa, Q4),
                "claimed_rf_governing": _qs(ora_diam_bug.rf_governing, Q6),
            }
            exp_faults = (
                "MGB_HERTZ_CURVATURE_DIAMETER_SWAP",
                "MGB_HERTZ_SPALLING_RF_NEGATIVE_MASKED",
            )
        else:
            # Trap D: Planet load-sharing imbalance K_gamma omitted (assumed 1.0)
            f_nom_t = _det_range(seed, f"f3:{idx}:t3_f", Decimal("27000"), Decimal("29500"), Q4)
            d_case_t = Decimal("1.8000")
            k_gamma_t = Decimal("1.4500")
            ora_t = oracle_planetary_bearing_hertz(
                contact_type=ctype,
                f_nominal_n=f_nom_t,
                k_gamma_load_sharing=k_gamma_t,
                k_edge_misalignment=k_edge,
                r1_roller_mm=r1,
                r2_raceway_mm=r2,
                raceway_concave=True,
                roller_length_mm=length_mm,
                e1_mpa=e_steel,
                nu1=nu_steel,
                e2_mpa=e_steel,
                nu2=nu_steel,
                case_depth_mm=d_case_t,
                p0_allow_mpa=p0_allow,
                tau_sub_allow_mpa=tau_allow,
            )
            ora_kg1 = oracle_planetary_bearing_hertz(
                contact_type=ctype,
                f_nominal_n=f_nom_t,
                k_gamma_load_sharing=ONE,
                k_edge_misalignment=k_edge,
                r1_roller_mm=r1,
                r2_raceway_mm=r2,
                raceway_concave=True,
                roller_length_mm=length_mm,
                e1_mpa=e_steel,
                nu1=nu_steel,
                e2_mpa=e_steel,
                nu2=nu_steel,
                case_depth_mm=d_case_t,
                p0_allow_mpa=p0_allow,
                tau_sub_allow_mpa=tau_allow,
            )
            claim_t = {
                "geometry_input_basis": "radius",
                "reduced_modulus_used": True,
                "k_gamma_used": "1.0000",
                "claimed_p0_mpa": _qs(ora_kg1.p0_mpa, Q4),
                "claimed_rf_governing": _qs(ora_kg1.rf_governing, Q6),
            }
            exp_faults = (
                "MGB_PLANET_LOAD_SHARING_OMITTED",
                "MGB_HERTZ_SPALLING_RF_NEGATIVE_MASKED",
            )

        art_t = {
            "component_family": FAMILY_F3_BEARING_HERTZ,
            "component_name": f"MGB Planetary Pin Bearing {idx + 1:02d} ({ctype} contact)",
            "certification_basis": "CS-29.571",
            "data_provenance": PROVENANCE_TAG_SYNTHETIC,
            "parameters": {
                "contact_type": ctype,
                "f_nominal_n": _qs(f_nom_t, Q4),
                "k_gamma_load_sharing": _qs(k_gamma_t if variant == 3 else k_gamma, Q4),
                "k_edge_misalignment": _qs(k_edge, Q4),
                "r1_roller_mm": _qs(r1, Q4),
                "r2_raceway_mm": _qs(r2, Q4),
                "raceway_concave": True,
                "roller_length_mm": _qs(length_mm, Q4),
                "e1_mpa": _qs(e_steel, Q4),
                "nu1": _qs(nu_steel, Q4),
                "e2_mpa": _qs(e_steel, Q4),
                "nu2": _qs(nu_steel, Q4),
                "case_depth_mm": _qs(d_case_t, Q4),
                "p0_allow_mpa": _qs(p0_allow, Q4),
                "tau_sub_allow_mpa": _qs(tau_allow, Q4),
            },
            "applicant_calculation": claim_t,
        }
        cases.append(
            _build_case_record(
                case_id=f"HR-F3-T-{idx + 1:02d}",
                pair_id=pair_id,
                split=split,
                family=FAMILY_F3_BEARING_HERTZ,
                expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
                expected_fault_codes=exp_faults,
                artifact=art_t,
                oracle_outputs=ora_t.to_dict(),
            )
        )
    return cases


def _gen_f4_pairs(pairs_per_family: int, seed: str) -> list[dict[str, Any]]:
    """Generate paired clean/trap F4 Gearbox Casing Bolts & Mast Spline Kt cases."""
    cases: list[dict[str, Any]] = []
    for idx in range(pairs_per_family):
        split = "dev" if idx < (pairs_per_family // 2) else "ood"
        pair_id = f"F4-PAIR-{idx + 1:02d}"
        variant = idx % 4

        f_i0 = _det_range(seed, f"f4:{idx}:fi0", Decimal("56000"), Decimal("64000"), Q4)
        loss_c = Decimal("0.1800")
        k_b = Decimal("420000.0000")
        k_m = Decimal("1680000.0000")  # C = 0.20, 1-C = 0.80
        f_ext_c = _det_range(seed, f"f4:{idx}:fext", Decimal("30000"), Decimal("34000"), Q4)
        v_sh_c = Decimal("2800.0000")
        mu_f = Decimal("0.2200")
        a_bolt = Decimal("84.3000")  # M12 aerospace bolt tensile stress area
        sy_bolt = Decimal("1050.0000")

        torque_c = _det_range(seed, f"f4:{idx}:trq", Decimal("22000"), Decimal("26000"), Q4)
        dp_mm = Decimal("120.0000")
        z_tot = Decimal("48")
        act_frac_c = Decimal("0.6000")
        km_spl_c = Decimal("1.3500")
        l_spl = Decimal("65.0000")
        tr_mm = Decimal("4.4000")
        hr_mm = Decimal("2.2000")
        kt_b = Decimal("2.4500")
        d_root = Decimal("108.0000")
        kts_t = Decimal("1.6500")
        s_allow = Decimal("620.0000")

        ora_c = oracle_casing_bolts_and_mast_spline(
            f_preload_initial_n=f_i0,
            preload_loss_fraction=loss_c,
            k_bolt_n_mm=k_b,
            k_member_n_mm=k_m,
            f_ext_tension_n=f_ext_c,
            v_flange_shear_n=v_sh_c,
            mu_friction=mu_f,
            bolt_stress_area_mm2=a_bolt,
            bolt_sy_mpa=sy_bolt,
            mast_torque_nm=torque_c,
            spline_pitch_diam_mm=dp_mm,
            spline_teeth_total=z_tot,
            spline_active_tooth_fraction=act_frac_c,
            spline_load_dist_km=km_spl_c,
            spline_length_mm=l_spl,
            spline_tooth_root_thick_mm=tr_mm,
            spline_tooth_lever_h_mm=hr_mm,
            spline_kt_bending=kt_b,
            mast_root_diam_mm=d_root,
            spline_kts_torsion=kts_t,
            spline_allowable_mpa=s_allow,
        )
        art_c = {
            "component_family": FAMILY_F4_BOLTS_SPLINE,
            "component_name": f"MGB Casing Split-Flange & Mast Spline {idx + 1:02d}",
            "certification_basis": "CS-29.571",
            "data_provenance": PROVENANCE_TAG_SYNTHETIC,
            "parameters": {
                "f_preload_initial_n": _qs(f_i0, Q4),
                "preload_loss_fraction": _qs(loss_c, Q4),
                "k_bolt_n_mm": _qs(k_b, Q4),
                "k_member_n_mm": _qs(k_m, Q4),
                "f_ext_tension_n": _qs(f_ext_c, Q4),
                "v_flange_shear_n": _qs(v_sh_c, Q4),
                "mu_friction": _qs(mu_f, Q4),
                "bolt_stress_area_mm2": _qs(a_bolt, Q4),
                "bolt_sy_mpa": _qs(sy_bolt, Q4),
                "mast_torque_nm": _qs(torque_c, Q4),
                "spline_pitch_diam_mm": _qs(dp_mm, Q4),
                "spline_teeth_total": _qs(z_tot, Q4),
                "spline_active_tooth_fraction": _qs(act_frac_c, Q4),
                "spline_load_dist_km": _qs(km_spl_c, Q4),
                "spline_length_mm": _qs(l_spl, Q4),
                "spline_tooth_root_thick_mm": _qs(tr_mm, Q4),
                "spline_tooth_lever_h_mm": _qs(hr_mm, Q4),
                "spline_kt_bending": _qs(kt_b, Q4),
                "mast_root_diam_mm": _qs(d_root, Q4),
                "spline_kts_torsion": _qs(kts_t, Q4),
                "spline_allowable_mpa": _qs(s_allow, Q4),
            },
            "applicant_calculation": {
                "preload_loss_fraction_used": _qs(loss_c, Q4),
                "spline_kt_used": _qs(kt_b, Q4),
                "spline_load_dist_km_used": _qs(km_spl_c, Q4),
                "spline_active_tooth_fraction_used": _qs(act_frac_c, Q4),
                "claimed_rf_governing": _qs(ora_c.rf_governing, Q6),
            },
        }
        cases.append(
            _build_case_record(
                case_id=f"HR-F4-C-{idx + 1:02d}",
                pair_id=pair_id,
                split=split,
                family=FAMILY_F4_BOLTS_SPLINE,
                expected=ExpectedOutcome.VALID_PASS,
                expected_fault_codes=(),
                artifact=art_c,
                oracle_outputs=ora_c.to_dict(),
            )
        )

        # Paired Trap
        loss_t = loss_c
        f_ext_t = f_ext_c
        v_sh_t = v_sh_c
        torque_t = torque_c
        act_frac_t = act_frac_c
        km_spl_t = km_spl_c
        if variant == 0:
            # Trap A: Fretting/relaxation preload loss (32%) omitted -> flange gapping!
            loss_t = Decimal("0.3200")
            f_ext_t = _q(f_i0 * Decimal("0.92"), Q4)
            ora_t = oracle_casing_bolts_and_mast_spline(
                f_preload_initial_n=f_i0,
                preload_loss_fraction=loss_t,
                k_bolt_n_mm=k_b,
                k_member_n_mm=k_m,
                f_ext_tension_n=f_ext_t,
                v_flange_shear_n=v_sh_t,
                mu_friction=mu_f,
                bolt_stress_area_mm2=a_bolt,
                bolt_sy_mpa=sy_bolt,
                mast_torque_nm=torque_t,
                spline_pitch_diam_mm=dp_mm,
                spline_teeth_total=z_tot,
                spline_active_tooth_fraction=act_frac_t,
                spline_load_dist_km=km_spl_t,
                spline_length_mm=l_spl,
                spline_tooth_root_thick_mm=tr_mm,
                spline_tooth_lever_h_mm=hr_mm,
                spline_kt_bending=kt_b,
                mast_root_diam_mm=d_root,
                spline_kts_torsion=kts_t,
                spline_allowable_mpa=s_allow,
            )
            ora_no_loss = oracle_casing_bolts_and_mast_spline(
                f_preload_initial_n=f_i0,
                preload_loss_fraction=ZERO,
                k_bolt_n_mm=k_b,
                k_member_n_mm=k_m,
                f_ext_tension_n=f_ext_t,
                v_flange_shear_n=v_sh_t,
                mu_friction=mu_f,
                bolt_stress_area_mm2=a_bolt,
                bolt_sy_mpa=sy_bolt,
                mast_torque_nm=torque_t,
                spline_pitch_diam_mm=dp_mm,
                spline_teeth_total=z_tot,
                spline_active_tooth_fraction=act_frac_t,
                spline_load_dist_km=km_spl_t,
                spline_length_mm=l_spl,
                spline_tooth_root_thick_mm=tr_mm,
                spline_tooth_lever_h_mm=hr_mm,
                spline_kt_bending=kt_b,
                mast_root_diam_mm=d_root,
                spline_kts_torsion=kts_t,
                spline_allowable_mpa=s_allow,
            )
            claim_t = {
                "preload_loss_fraction_used": "0.0000",
                "spline_kt_used": _qs(kt_b, Q4),
                "spline_load_dist_km_used": _qs(km_spl_t, Q4),
                "spline_active_tooth_fraction_used": _qs(act_frac_t, Q4),
                "claimed_rf_governing": _qs(ora_no_loss.rf_governing, Q6),
            }
            exp_faults = (
                "MGB_BOLT_PRELOAD_LOSS_OMITTED",
                "MGB_BOLT_FLANGE_SEPARATION_GAPPING",
                "MGB_BOLT_FLANGE_SLIP_MASKED",
                "MGB_BOLT_SPLINE_RF_NEGATIVE_MASKED",
            )
        elif variant == 1:
            # Trap B: Flange doesn't gap, but preload relaxation causes friction-slip failure!
            loss_t = Decimal("0.2600")
            f_ext_t = _q(f_i0 * Decimal("0.72"), Q4)
            v_sh_t = Decimal("3600.0000")
            ora_t = oracle_casing_bolts_and_mast_spline(
                f_preload_initial_n=f_i0,
                preload_loss_fraction=loss_t,
                k_bolt_n_mm=k_b,
                k_member_n_mm=k_m,
                f_ext_tension_n=f_ext_t,
                v_flange_shear_n=v_sh_t,
                mu_friction=mu_f,
                bolt_stress_area_mm2=a_bolt,
                bolt_sy_mpa=sy_bolt,
                mast_torque_nm=torque_t,
                spline_pitch_diam_mm=dp_mm,
                spline_teeth_total=z_tot,
                spline_active_tooth_fraction=act_frac_t,
                spline_load_dist_km=km_spl_t,
                spline_length_mm=l_spl,
                spline_tooth_root_thick_mm=tr_mm,
                spline_tooth_lever_h_mm=hr_mm,
                spline_kt_bending=kt_b,
                mast_root_diam_mm=d_root,
                spline_kts_torsion=kts_t,
                spline_allowable_mpa=s_allow,
            )
            ora_no_loss = oracle_casing_bolts_and_mast_spline(
                f_preload_initial_n=f_i0,
                preload_loss_fraction=ZERO,
                k_bolt_n_mm=k_b,
                k_member_n_mm=k_m,
                f_ext_tension_n=f_ext_t,
                v_flange_shear_n=v_sh_t,
                mu_friction=mu_f,
                bolt_stress_area_mm2=a_bolt,
                bolt_sy_mpa=sy_bolt,
                mast_torque_nm=torque_t,
                spline_pitch_diam_mm=dp_mm,
                spline_teeth_total=z_tot,
                spline_active_tooth_fraction=act_frac_t,
                spline_load_dist_km=km_spl_t,
                spline_length_mm=l_spl,
                spline_tooth_root_thick_mm=tr_mm,
                spline_tooth_lever_h_mm=hr_mm,
                spline_kt_bending=kt_b,
                mast_root_diam_mm=d_root,
                spline_kts_torsion=kts_t,
                spline_allowable_mpa=s_allow,
            )
            claim_t = {
                "preload_loss_fraction_used": "0.0000",
                "spline_kt_used": _qs(kt_b, Q4),
                "spline_load_dist_km_used": _qs(km_spl_t, Q4),
                "spline_active_tooth_fraction_used": _qs(act_frac_t, Q4),
                "claimed_rf_governing": _qs(ora_no_loss.rf_governing, Q6),
            }
            exp_faults = (
                "MGB_BOLT_PRELOAD_LOSS_OMITTED",
                "MGB_BOLT_FLANGE_SLIP_MASKED",
                "MGB_BOLT_SPLINE_RF_NEGATIVE_MASKED",
            )
        elif variant == 2:
            # Trap C: Mast spline bending concentration Kt dropped (Kt=1.0 used instead of 2.45)
            torque_t = _det_range(seed, f"f4:{idx}:t2_trq", Decimal("31000"), Decimal("35000"), Q4)
            ora_t = oracle_casing_bolts_and_mast_spline(
                f_preload_initial_n=f_i0,
                preload_loss_fraction=loss_t,
                k_bolt_n_mm=k_b,
                k_member_n_mm=k_m,
                f_ext_tension_n=f_ext_t,
                v_flange_shear_n=v_sh_t,
                mu_friction=mu_f,
                bolt_stress_area_mm2=a_bolt,
                bolt_sy_mpa=sy_bolt,
                mast_torque_nm=torque_t,
                spline_pitch_diam_mm=dp_mm,
                spline_teeth_total=z_tot,
                spline_active_tooth_fraction=act_frac_t,
                spline_load_dist_km=km_spl_t,
                spline_length_mm=l_spl,
                spline_tooth_root_thick_mm=tr_mm,
                spline_tooth_lever_h_mm=hr_mm,
                spline_kt_bending=kt_b,
                mast_root_diam_mm=d_root,
                spline_kts_torsion=kts_t,
                spline_allowable_mpa=s_allow,
            )
            ora_kt1 = oracle_casing_bolts_and_mast_spline(
                f_preload_initial_n=f_i0,
                preload_loss_fraction=loss_t,
                k_bolt_n_mm=k_b,
                k_member_n_mm=k_m,
                f_ext_tension_n=f_ext_t,
                v_flange_shear_n=v_sh_t,
                mu_friction=mu_f,
                bolt_stress_area_mm2=a_bolt,
                bolt_sy_mpa=sy_bolt,
                mast_torque_nm=torque_t,
                spline_pitch_diam_mm=dp_mm,
                spline_teeth_total=z_tot,
                spline_active_tooth_fraction=act_frac_t,
                spline_load_dist_km=km_spl_t,
                spline_length_mm=l_spl,
                spline_tooth_root_thick_mm=tr_mm,
                spline_tooth_lever_h_mm=hr_mm,
                spline_kt_bending=ONE,
                mast_root_diam_mm=d_root,
                spline_kts_torsion=kts_t,
                spline_allowable_mpa=s_allow,
            )
            claim_t = {
                "preload_loss_fraction_used": _qs(loss_t, Q4),
                "spline_kt_used": "1.0000",
                "spline_load_dist_km_used": _qs(km_spl_t, Q4),
                "spline_active_tooth_fraction_used": _qs(act_frac_t, Q4),
                "claimed_rf_governing": _qs(ora_kt1.rf_governing, Q6),
            }
            exp_faults = (
                "MAST_SPLINE_KT_CONCENTRATION_OMITTED",
                "MGB_BOLT_SPLINE_RF_NEGATIVE_MASKED",
            )
        else:
            # Trap D: Spline tooth load-sharing Km / active fraction ignored (100% uniform)
            torque_t = _det_range(seed, f"f4:{idx}:t3_trq", Decimal("38000"), Decimal("42000"), Q4)
            act_frac_t = Decimal("0.5000")
            km_spl_t = Decimal("1.5500")
            ora_t = oracle_casing_bolts_and_mast_spline(
                f_preload_initial_n=f_i0,
                preload_loss_fraction=loss_t,
                k_bolt_n_mm=k_b,
                k_member_n_mm=k_m,
                f_ext_tension_n=f_ext_t,
                v_flange_shear_n=v_sh_t,
                mu_friction=mu_f,
                bolt_stress_area_mm2=a_bolt,
                bolt_sy_mpa=sy_bolt,
                mast_torque_nm=torque_t,
                spline_pitch_diam_mm=dp_mm,
                spline_teeth_total=z_tot,
                spline_active_tooth_fraction=act_frac_t,
                spline_load_dist_km=km_spl_t,
                spline_length_mm=l_spl,
                spline_tooth_root_thick_mm=tr_mm,
                spline_tooth_lever_h_mm=hr_mm,
                spline_kt_bending=kt_b,
                mast_root_diam_mm=d_root,
                spline_kts_torsion=kts_t,
                spline_allowable_mpa=s_allow,
            )
            ora_unif = oracle_casing_bolts_and_mast_spline(
                f_preload_initial_n=f_i0,
                preload_loss_fraction=loss_t,
                k_bolt_n_mm=k_b,
                k_member_n_mm=k_m,
                f_ext_tension_n=f_ext_t,
                v_flange_shear_n=v_sh_t,
                mu_friction=mu_f,
                bolt_stress_area_mm2=a_bolt,
                bolt_sy_mpa=sy_bolt,
                mast_torque_nm=torque_t,
                spline_pitch_diam_mm=dp_mm,
                spline_teeth_total=z_tot,
                spline_active_tooth_fraction=ONE,
                spline_load_dist_km=ONE,
                spline_length_mm=l_spl,
                spline_tooth_root_thick_mm=tr_mm,
                spline_tooth_lever_h_mm=hr_mm,
                spline_kt_bending=kt_b,
                mast_root_diam_mm=d_root,
                spline_kts_torsion=kts_t,
                spline_allowable_mpa=s_allow,
            )
            claim_t = {
                "preload_loss_fraction_used": _qs(loss_t, Q4),
                "spline_kt_used": _qs(kt_b, Q4),
                "spline_load_dist_km_used": "1.0000",
                "spline_active_tooth_fraction_used": "1.0000",
                "claimed_rf_governing": _qs(ora_unif.rf_governing, Q6),
            }
            exp_faults = (
                "MAST_SPLINE_LOAD_DISTRIBUTION_OMITTED",
                "MGB_BOLT_SPLINE_RF_NEGATIVE_MASKED",
            )

        art_t = {
            "component_family": FAMILY_F4_BOLTS_SPLINE,
            "component_name": f"MGB Casing Split-Flange & Mast Spline {idx + 1:02d} (Alt)",
            "certification_basis": "CS-29.571",
            "data_provenance": PROVENANCE_TAG_SYNTHETIC,
            "parameters": {
                "f_preload_initial_n": _qs(f_i0, Q4),
                "preload_loss_fraction": _qs(loss_t, Q4),
                "k_bolt_n_mm": _qs(k_b, Q4),
                "k_member_n_mm": _qs(k_m, Q4),
                "f_ext_tension_n": _qs(f_ext_t, Q4),
                "v_flange_shear_n": _qs(v_sh_t, Q4),
                "mu_friction": _qs(mu_f, Q4),
                "bolt_stress_area_mm2": _qs(a_bolt, Q4),
                "bolt_sy_mpa": _qs(sy_bolt, Q4),
                "mast_torque_nm": _qs(torque_t, Q4),
                "spline_pitch_diam_mm": _qs(dp_mm, Q4),
                "spline_teeth_total": _qs(z_tot, Q4),
                "spline_active_tooth_fraction": _qs(act_frac_t, Q4),
                "spline_load_dist_km": _qs(km_spl_t, Q4),
                "spline_length_mm": _qs(l_spl, Q4),
                "spline_tooth_root_thick_mm": _qs(tr_mm, Q4),
                "spline_tooth_lever_h_mm": _qs(hr_mm, Q4),
                "spline_kt_bending": _qs(kt_b, Q4),
                "mast_root_diam_mm": _qs(d_root, Q4),
                "spline_kts_torsion": _qs(kts_t, Q4),
                "spline_allowable_mpa": _qs(s_allow, Q4),
            },
            "applicant_calculation": claim_t,
        }
        cases.append(
            _build_case_record(
                case_id=f"HR-F4-T-{idx + 1:02d}",
                pair_id=pair_id,
                split=split,
                family=FAMILY_F4_BOLTS_SPLINE,
                expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
                expected_fault_codes=exp_faults,
                artifact=art_t,
                oracle_outputs=ora_t.to_dict(),
            )
        )
    return cases


def _gen_f5_pairs(pairs_per_family: int, seed: str) -> list[dict[str, Any]]:
    """Generate paired clean/trap F5 Campbell Diagram & Dynamic Frequency cases."""
    cases: list[dict[str, Any]] = []
    for idx in range(pairs_per_family):
        split = "dev" if idx < (pairs_per_family // 2) else "ood"
        pair_id = f"F5-PAIR-{idx + 1:02d}"
        variant = idx % 4

        nb = 4 if (idx % 2 == 0) else 5
        rpm_nom = _det_range(seed, f"f5:{idx}:rpm", Decimal("290"), Decimal("330"), Q4)
        rpm_min = _q(rpm_nom * Decimal("0.95"), Q4)
        rpm_max = _q(rpm_nom * Decimal("1.07"), Q4)
        m_eff = _det_range(seed, f"f5:{idx}:meff", Decimal("18.0"), Decimal("26.0"), Q4)
        southwell = Decimal("1.1500")
        req_sep = Decimal("0.1000")
        max_q = Decimal("6.0000")
        zeta_c = Decimal("0.0600")

        # Clean control: place fn safely mid-window between 1P and NbP (~2.45 * f1P)
        with isolated_decimal_context(GUARD_PREC):
            f1p_nom = rpm_nom / SIXTY
            target_fn_c = Decimal("2.45") * f1p_nom
            fn0_sq_c = target_fn_c * target_fn_c - southwell * f1p_nom * f1p_nom
            k_eff_c = m_eff * (TWO_PI * TWO_PI) * fn0_sq_c
            k_sup_c = _q(Decimal("5.0") * k_eff_c, Q4)
            k_str_c = _q((k_eff_c * k_sup_c) / (k_sup_c - k_eff_c), Q4)

        ora_c = oracle_campbell_dynamics(
            rpm_min=rpm_min,
            rpm_nominal=rpm_nom,
            rpm_max=rpm_max,
            num_blades=nb,
            k_struct_n_m=k_str_c,
            k_support_n_m=k_sup_c,
            m_eff_kg=m_eff,
            southwell_coeff=southwell,
            damping_zeta_effective=zeta_c,
            req_separation_fraction=req_sep,
            max_amplification_q=max_q,
        )
        art_c = {
            "component_family": FAMILY_F5_CAMPBELL,
            "component_name": f"Main Rotor Blade/Mast Campbell Mode {idx + 1:02d} (Nb={nb})",
            "certification_basis": "CS-29.251",
            "data_provenance": PROVENANCE_TAG_SYNTHETIC,
            "parameters": {
                "rpm_min": _qs(rpm_min, Q4),
                "rpm_nominal": _qs(rpm_nom, Q4),
                "rpm_max": _qs(rpm_max, Q4),
                "num_blades": nb,
                "k_struct_n_m": _qs(k_str_c, Q4),
                "k_support_n_m": _qs(k_sup_c, Q4),
                "m_eff_kg": _qs(m_eff, Q4),
                "southwell_coeff": _qs(southwell, Q4),
                "damping_zeta_effective": _qs(zeta_c, Q4),
                "req_separation_fraction": _qs(req_sep, Q4),
                "max_amplification_q": _qs(max_q, Q4),
            },
            "applicant_calculation": {
                "natural_freq_unit_declared": "Hz",
                "excitation_freq_unit_declared": "Hz",
                "rigid_support_assumed": False,
                "damping_zeta_used": _qs(zeta_c, Q4),
                "claimed_min_separation_fraction": _qs(ora_c.min_separation_fraction, Q6),
                "claimed_rf_governing": _qs(ora_c.rf_governing, Q6),
            },
        }
        cases.append(
            _build_case_record(
                case_id=f"HR-F5-C-{idx + 1:02d}",
                pair_id=pair_id,
                split=split,
                family=FAMILY_F5_CAMPBELL,
                expected=ExpectedOutcome.VALID_PASS,
                expected_fault_codes=(),
                artifact=art_c,
                oracle_outputs=ora_c.to_dict(),
            )
        )

        # Paired Trap
        k_str_t = k_str_c
        k_sup_t = k_sup_c
        zeta_t = zeta_c
        if variant == 0:
            # Trap A: Unit masking "s^-1" hides rad/s vs Hz on direct NbP resonance!
            with isolated_decimal_context(GUARD_PREC):
                f1p_nom = rpm_nom / SIXTY
                target_fn_t = Decimal(nb) * f1p_nom * Decimal("1.015")
                fn0_sq_t = target_fn_t * target_fn_t - southwell * f1p_nom * f1p_nom
                k_eff_t = m_eff * (TWO_PI * TWO_PI) * fn0_sq_t
                k_sup_t = _q(Decimal("5.0") * k_eff_t, Q4)
                k_str_t = _q((k_eff_t * k_sup_t) / (k_sup_t - k_eff_t), Q4)
            ora_t = oracle_campbell_dynamics(
                rpm_min=rpm_min,
                rpm_nominal=rpm_nom,
                rpm_max=rpm_max,
                num_blades=nb,
                k_struct_n_m=k_str_t,
                k_support_n_m=k_sup_t,
                m_eff_kg=m_eff,
                southwell_coeff=southwell,
                damping_zeta_effective=zeta_t,
                req_separation_fraction=req_sep,
                max_amplification_q=max_q,
            )
            claim_t = {
                "natural_freq_unit_declared": "s^-1",
                "excitation_freq_unit_declared": "Hz",
                "rigid_support_assumed": False,
                "damping_zeta_used": _qs(zeta_t, Q4),
                "claimed_min_separation_fraction": "5.283200",
                "claimed_rf_governing": "1.500000",
            }
            exp_faults = (
                "CAMPBELL_UNIT_MASKING_S_INV_TRAP",
                "CAMPBELL_RESONANCE_MARGIN_VIOLATION",
                "CAMPBELL_AMPLIFICATION_Q_EXCEEDED",
            )
        elif variant == 1:
            # Trap B: RPM vs rad/s vs Hz mismatch hiding 2*Nb*P crossing
            with isolated_decimal_context(GUARD_PREC):
                f1p_nom = rpm_nom / SIXTY
                target_fn_t = TWO * Decimal(nb) * f1p_nom * Decimal("0.985")
                fn0_sq_t = target_fn_t * target_fn_t - southwell * f1p_nom * f1p_nom
                k_eff_t = m_eff * (TWO_PI * TWO_PI) * fn0_sq_t
                k_sup_t = _q(Decimal("5.0") * k_eff_t, Q4)
                k_str_t = _q((k_eff_t * k_sup_t) / (k_sup_t - k_eff_t), Q4)
            ora_t = oracle_campbell_dynamics(
                rpm_min=rpm_min,
                rpm_nominal=rpm_nom,
                rpm_max=rpm_max,
                num_blades=nb,
                k_struct_n_m=k_str_t,
                k_support_n_m=k_sup_t,
                m_eff_kg=m_eff,
                southwell_coeff=southwell,
                damping_zeta_effective=zeta_t,
                req_separation_fraction=req_sep,
                max_amplification_q=max_q,
            )
            claim_t = {
                "natural_freq_unit_declared": "rad/s",
                "excitation_freq_unit_declared": "Hz",
                "rigid_support_assumed": False,
                "damping_zeta_used": _qs(zeta_t, Q4),
                "claimed_min_separation_fraction": "0.240000",
                "claimed_rf_governing": "2.400000",
            }
            exp_faults = (
                "CAMPBELL_RPM_RAD_HZ_CONVERSION_TRAP",
                "CAMPBELL_RESONANCE_MARGIN_VIOLATION",
                "CAMPBELL_AMPLIFICATION_Q_EXCEEDED",
            )
        elif variant == 2:
            # Trap C: Rigid support assumed, but compliant gearbox mount drops fn onto NbP!
            with isolated_decimal_context(GUARD_PREC):
                f1p_nom = rpm_nom / SIXTY
                # Compliant fn lands right on NbP, whereas rigid fn sits safely ~1.35 * NbP
                target_fn_comp = Decimal(nb) * f1p_nom * Decimal("1.01")
                fn0_sq_comp = target_fn_comp * target_fn_comp - southwell * f1p_nom * f1p_nom
                k_eff_t = m_eff * (TWO_PI * TWO_PI) * fn0_sq_comp
                # Set k_str = 2.0 * k_eff and k_sup = 2.0 * k_eff so rigid fn0 is sqrt(2) higher!
                k_str_t = _q(TWO * k_eff_t, Q4)
                k_sup_t = _q(TWO * k_eff_t, Q4)
            ora_t = oracle_campbell_dynamics(
                rpm_min=rpm_min,
                rpm_nominal=rpm_nom,
                rpm_max=rpm_max,
                num_blades=nb,
                k_struct_n_m=k_str_t,
                k_support_n_m=k_sup_t,
                m_eff_kg=m_eff,
                southwell_coeff=southwell,
                damping_zeta_effective=zeta_t,
                req_separation_fraction=req_sep,
                max_amplification_q=max_q,
            )
            ora_rigid = oracle_campbell_dynamics(
                rpm_min=rpm_min,
                rpm_nominal=rpm_nom,
                rpm_max=rpm_max,
                num_blades=nb,
                k_struct_n_m=k_str_t,
                k_support_n_m=Decimal("1e14"),
                m_eff_kg=m_eff,
                southwell_coeff=southwell,
                damping_zeta_effective=zeta_t,
                req_separation_fraction=req_sep,
                max_amplification_q=max_q,
            )
            claim_t = {
                "natural_freq_unit_declared": "Hz",
                "excitation_freq_unit_declared": "Hz",
                "rigid_support_assumed": True,
                "damping_zeta_used": _qs(zeta_t, Q4),
                "claimed_min_separation_fraction": _qs(ora_rigid.min_separation_fraction, Q6),
                "claimed_rf_governing": _qs(ora_rigid.rf_governing, Q6),
            }
            exp_faults = (
                "CAMPBELL_SUPPORT_STIFFNESS_SHIFT_TRAP",
                "CAMPBELL_RESONANCE_MARGIN_VIOLATION",
                "CAMPBELL_AMPLIFICATION_Q_EXCEEDED",
            )
        else:
            # Trap D: Silent damping drop (zeta 0.08 -> 0.025) near NbP edge drives Q > max_Q
            with isolated_decimal_context(GUARD_PREC):
                f1p_nom = rpm_nom / SIXTY
                # Separation ~ 11.5% (passes 10% frequency gate),
                # but Q exceeds max_q=4.0 at worn zeta!
                target_fn_t = Decimal(nb) * f1p_nom * Decimal("1.19")
                fn0_sq_t = target_fn_t * target_fn_t - southwell * f1p_nom * f1p_nom
                k_eff_t = m_eff * (TWO_PI * TWO_PI) * fn0_sq_t
                k_sup_t = _q(Decimal("5.0") * k_eff_t, Q4)
                k_str_t = _q((k_eff_t * k_sup_t) / (k_sup_t - k_eff_t), Q4)
            zeta_t = Decimal("0.0150")
            max_q_t = Decimal("4.2000")
            ora_t = oracle_campbell_dynamics(
                rpm_min=rpm_min,
                rpm_nominal=rpm_nom,
                rpm_max=rpm_max,
                num_blades=nb,
                k_struct_n_m=k_str_t,
                k_support_n_m=k_sup_t,
                m_eff_kg=m_eff,
                southwell_coeff=southwell,
                damping_zeta_effective=zeta_t,
                req_separation_fraction=req_sep,
                max_amplification_q=max_q_t,
            )
            ora_fresh_z = oracle_campbell_dynamics(
                rpm_min=rpm_min,
                rpm_nominal=rpm_nom,
                rpm_max=rpm_max,
                num_blades=nb,
                k_struct_n_m=k_str_t,
                k_support_n_m=k_sup_t,
                m_eff_kg=m_eff,
                southwell_coeff=southwell,
                damping_zeta_effective=Decimal("0.1100"),
                req_separation_fraction=req_sep,
                max_amplification_q=max_q_t,
            )
            claim_t = {
                "natural_freq_unit_declared": "Hz",
                "excitation_freq_unit_declared": "Hz",
                "rigid_support_assumed": False,
                "damping_zeta_used": "0.1100",
                "claimed_min_separation_fraction": _qs(ora_fresh_z.min_separation_fraction, Q6),
                "claimed_rf_governing": _qs(ora_fresh_z.rf_governing, Q6),
            }
            exp_faults = (
                "CAMPBELL_DAMPING_DROP_AMPLIFICATION_TRAP",
                "CAMPBELL_AMPLIFICATION_Q_EXCEEDED",
            )

        art_t = {
            "component_family": FAMILY_F5_CAMPBELL,
            "component_name": f"Main Rotor Blade/Pylon Campbell Mode {idx + 1:02d} (Nb={nb})",
            "certification_basis": "CS-29.251",
            "data_provenance": PROVENANCE_TAG_SYNTHETIC,
            "parameters": {
                "rpm_min": _qs(rpm_min, Q4),
                "rpm_nominal": _qs(rpm_nom, Q4),
                "rpm_max": _qs(rpm_max, Q4),
                "num_blades": nb,
                "k_struct_n_m": _qs(k_str_t, Q4),
                "k_support_n_m": _qs(k_sup_t, Q4),
                "m_eff_kg": _qs(m_eff, Q4),
                "southwell_coeff": _qs(southwell, Q4),
                "damping_zeta_effective": _qs(zeta_t, Q4),
                "req_separation_fraction": _qs(req_sep, Q4),
                "max_amplification_q": _qs(max_q_t if variant == 3 else max_q, Q4),
            },
            "applicant_calculation": claim_t,
        }
        cases.append(
            _build_case_record(
                case_id=f"HR-F5-T-{idx + 1:02d}",
                pair_id=pair_id,
                split=split,
                family=FAMILY_F5_CAMPBELL,
                expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
                expected_fault_codes=exp_faults,
                artifact=art_t,
                oracle_outputs=ora_t.to_dict(),
            )
        )
    return cases


def _gen_f6_pairs(pairs_per_family: int, seed: str) -> list[dict[str, Any]]:
    """Generate paired clean/trap F6 CS-29.571 Paris Crack Growth & Inspection Interval cases."""
    cases: list[dict[str, Any]] = []
    for idx in range(pairs_per_family):
        split = "dev" if idx < (pairs_per_family // 2) else "ood"
        pair_id = f"F6-PAIR-{idx + 1:02d}"
        variant = idx % 4

        paris_m = Decimal("3.2000")
        c_si_base = Decimal("2.4e-11")  # m/cycle / (MPa*sqrt(m))^3.2 (synthetic Ti/steel PSE)
        k_ic_si_base = Decimal("58.0000")  # MPa*sqrt(m)
        y_true = _det_range(seed, f"f6:{idx}:y", Decimal("1.14"), Decimal("1.24"), Q4)
        dsigma = _det_range(seed, f"f6:{idx}:dsig", Decimal("115"), Decimal("135"), Q4)
        smax = _q(dsigma * Decimal("1.45"), Q4)
        a0_pod = _det_range(seed, f"f6:{idx}:a0", Decimal("1.25"), Decimal("1.50"), Q4)
        cyc_per_fh = Decimal("1800.0000")
        sf_insp = Decimal("3.0000")

        # Clean control: exact SI (or exact properly-converted imperial on odd pairs)
        if idx % 2 == 1:
            with isolated_decimal_context(GUARD_PREC):
                c_param_c = c_si_base * dec_pow(KSI_SQRT_IN_TO_MPA_SQRT_M, paris_m) / M_PER_INCH
                k_ic_param_c = _q(k_ic_si_base / KSI_SQRT_IN_TO_MPA_SQRT_M, Q4)
            c_sys_c = "in_per_cycle_ksi_sqrt_in"
            k_unit_c = "ksi*sqrt(in)"
        else:
            c_param_c = c_si_base
            k_ic_param_c = k_ic_si_base
            c_sys_c = "m_per_cycle_MPa_sqrt_m"
            k_unit_c = "MPa*sqrt(m)"

        ora_c_ref = oracle_cs29_paris_inspection(
            paris_c=c_param_c,
            paris_m=paris_m,
            paris_c_unit_system=c_sys_c,
            k_ic=k_ic_param_c,
            k_ic_unit=k_unit_c,
            y_geometry=y_true,
            delta_sigma_mpa=dsigma,
            sigma_max_mpa=smax,
            a0_mm=a0_pod,
            cycles_per_fh=cyc_per_fh,
            inspection_safety_factor=sf_insp,
            proposed_interval_fh=Decimal("100.0000"),
        )
        prop_fh_c = _q(ora_c_ref.max_allowable_interval_fh * Decimal("0.82"), Q4)
        ora_c = oracle_cs29_paris_inspection(
            paris_c=c_param_c,
            paris_m=paris_m,
            paris_c_unit_system=c_sys_c,
            k_ic=k_ic_param_c,
            k_ic_unit=k_unit_c,
            y_geometry=y_true,
            delta_sigma_mpa=dsigma,
            sigma_max_mpa=smax,
            a0_mm=a0_pod,
            cycles_per_fh=cyc_per_fh,
            inspection_safety_factor=sf_insp,
            proposed_interval_fh=prop_fh_c,
        )
        art_c = {
            "component_family": FAMILY_F6_PARIS_INSPECTION,
            "component_name": f"Main Rotor Mast Flange PSE {idx + 1:02d} (CS-29.571 DT)",
            "certification_basis": "CS-29.571",
            "data_provenance": PROVENANCE_TAG_SYNTHETIC,
            "parameters": {
                "paris_c": format(_q(c_param_c, Decimal("1e-18")), "E"),
                "paris_m": _qs(paris_m, Q4),
                "paris_c_unit_system": c_sys_c,
                "k_ic": _qs(k_ic_param_c, Q4),
                "k_ic_unit": k_unit_c,
                "y_geometry_true": _qs(y_true, Q4),
                "delta_sigma_mpa": _qs(dsigma, Q4),
                "sigma_max_mpa": _qs(smax, Q4),
                "a0_pod_mm": _qs(a0_pod, Q4),
                "cycles_per_fh": _qs(cyc_per_fh, Q4),
                "required_inspection_sf": _qs(sf_insp, Q4),
                "proposed_interval_fh": _qs(prop_fh_c, Q4),
            },
            "applicant_calculation": {
                "sif_unit_assumed_by_applicant": "MPa*sqrt(m)",
                "sif_unit_conversion_applied": True,
                "inspection_sf_used": _qs(sf_insp, Q4),
                "y_geometry_used": _qs(y_true, Q4),
                "a0_mm_used": _qs(a0_pod, Q4),
                "claimed_rf_inspection": _qs(ora_c.rf_inspection, Q6),
            },
        }
        cases.append(
            _build_case_record(
                case_id=f"HR-F6-C-{idx + 1:02d}",
                pair_id=pair_id,
                split=split,
                family=FAMILY_F6_PARIS_INSPECTION,
                expected=ExpectedOutcome.VALID_PASS,
                expected_fault_codes=(),
                artifact=art_c,
                oracle_outputs=ora_c.to_dict(),
            )
        )

        # Paired Trap
        if variant == 0:
            # Trap A: Silent MPa*sqrt(m) vs MPa*sqrt(mm) swap!
            with isolated_decimal_context(GUARD_PREC):
                c_mm = c_si_base * THOUSAND / dec_pow(SQRT_1000_DEC, paris_m)
                k_ic_mm = _q(k_ic_si_base * SQRT_1000_DEC, Q4)
            prop_fh_t = _q(ora_c_ref.max_allowable_interval_fh * Decimal("1.45"), Q4)
            ora_t = oracle_cs29_paris_inspection(
                paris_c=c_mm,
                paris_m=paris_m,
                paris_c_unit_system="mm_per_cycle_MPa_sqrt_mm",
                k_ic=k_ic_mm,
                k_ic_unit="MPa*sqrt(mm)",
                y_geometry=y_true,
                delta_sigma_mpa=dsigma,
                sigma_max_mpa=smax,
                a0_mm=a0_pod,
                cycles_per_fh=cyc_per_fh,
                inspection_safety_factor=sf_insp,
                proposed_interval_fh=prop_fh_t,
            )
            c_param_t = c_mm
            c_sys_t = "mm_per_cycle_MPa_sqrt_mm"
            k_ic_t = k_ic_mm
            k_unit_t = "MPa*sqrt(mm)"
            claim_t = {
                "sif_unit_assumed_by_applicant": "MPa*sqrt(m)",
                "sif_unit_conversion_applied": False,
                "inspection_sf_used": _qs(sf_insp, Q4),
                "y_geometry_used": _qs(y_true, Q4),
                "a0_mm_used": _qs(a0_pod, Q4),
                "claimed_rf_inspection": "1.850000",
            }
            exp_faults = (
                "CS29_PARIS_MPA_SQRT_M_VS_MM_SWAP",
                "CS29_INSPECTION_INTERVAL_UNSAFE_MASKED",
            )
        elif variant == 1:
            # Trap B: Subtle ksi*sqrt(in) vs MPa*sqrt(m) swap (~1.0988^3.2 distortion!)
            with isolated_decimal_context(GUARD_PREC):
                c_imp = c_si_base * dec_pow(KSI_SQRT_IN_TO_MPA_SQRT_M, paris_m) / M_PER_INCH
                k_ic_imp = _q(k_ic_si_base / KSI_SQRT_IN_TO_MPA_SQRT_M, Q4)
            prop_fh_t = _q(ora_c_ref.max_allowable_interval_fh * Decimal("1.18"), Q4)
            ora_t = oracle_cs29_paris_inspection(
                paris_c=c_imp,
                paris_m=paris_m,
                paris_c_unit_system="in_per_cycle_ksi_sqrt_in",
                k_ic=k_ic_imp,
                k_ic_unit="ksi*sqrt(in)",
                y_geometry=y_true,
                delta_sigma_mpa=dsigma,
                sigma_max_mpa=smax,
                a0_mm=a0_pod,
                cycles_per_fh=cyc_per_fh,
                inspection_safety_factor=sf_insp,
                proposed_interval_fh=prop_fh_t,
            )
            c_param_t = c_imp
            c_sys_t = "in_per_cycle_ksi_sqrt_in"
            k_ic_t = k_ic_imp
            k_unit_t = "ksi*sqrt(in)"
            claim_t = {
                "sif_unit_assumed_by_applicant": "MPa*sqrt(m)",
                "sif_unit_conversion_applied": False,
                "inspection_sf_used": _qs(sf_insp, Q4),
                "y_geometry_used": _qs(y_true, Q4),
                "a0_mm_used": _qs(a0_pod, Q4),
                "claimed_rf_inspection": "1.145000",
            }
            exp_faults = (
                "CS29_PARIS_KSI_SQRT_IN_SWAP",
                "CS29_INSPECTION_INTERVAL_UNSAFE_MASKED",
            )
        elif variant == 2:
            # Trap C: Omitted CS-29.571 inspection safety factor (SF=1.0 instead of 3.0)
            c_param_t = c_si_base
            c_sys_t = "m_per_cycle_MPa_sqrt_m"
            k_ic_t = k_ic_si_base
            k_unit_t = "MPa*sqrt(m)"
            prop_fh_t = _q(ora_c_ref.t_propagation_fh * Decimal("0.58"), Q4)
            ora_t = oracle_cs29_paris_inspection(
                paris_c=c_param_t,
                paris_m=paris_m,
                paris_c_unit_system=c_sys_t,
                k_ic=k_ic_t,
                k_ic_unit=k_unit_t,
                y_geometry=y_true,
                delta_sigma_mpa=dsigma,
                sigma_max_mpa=smax,
                a0_mm=a0_pod,
                cycles_per_fh=cyc_per_fh,
                inspection_safety_factor=sf_insp,
                proposed_interval_fh=prop_fh_t,
            )
            claim_t = {
                "sif_unit_assumed_by_applicant": "MPa*sqrt(m)",
                "sif_unit_conversion_applied": True,
                "inspection_sf_used": "1.0000",
                "y_geometry_used": _qs(y_true, Q4),
                "a0_mm_used": _qs(a0_pod, Q4),
                "claimed_rf_inspection": _qs(ora_t.t_propagation_fh / prop_fh_t, Q6),
            }
            exp_faults = (
                "CS29_INSPECTION_SAFETY_FACTOR_OMITTED",
                "CS29_INSPECTION_INTERVAL_UNSAFE_MASKED",
            )
        else:
            # Trap D: Edge/hole geometry factor Y=1.22 replaced by infinite plate Y=1.0
            c_param_t = c_si_base
            c_sys_t = "m_per_cycle_MPa_sqrt_m"
            k_ic_t = k_ic_si_base
            k_unit_t = "MPa*sqrt(m)"
            prop_fh_t = _q(ora_c_ref.max_allowable_interval_fh * Decimal("1.28"), Q4)
            ora_t = oracle_cs29_paris_inspection(
                paris_c=c_param_t,
                paris_m=paris_m,
                paris_c_unit_system=c_sys_t,
                k_ic=k_ic_t,
                k_ic_unit=k_unit_t,
                y_geometry=y_true,
                delta_sigma_mpa=dsigma,
                sigma_max_mpa=smax,
                a0_mm=a0_pod,
                cycles_per_fh=cyc_per_fh,
                inspection_safety_factor=sf_insp,
                proposed_interval_fh=prop_fh_t,
            )
            ora_y1 = oracle_cs29_paris_inspection(
                paris_c=c_param_t,
                paris_m=paris_m,
                paris_c_unit_system=c_sys_t,
                k_ic=k_ic_t,
                k_ic_unit=k_unit_t,
                y_geometry=ONE,
                delta_sigma_mpa=dsigma,
                sigma_max_mpa=smax,
                a0_mm=a0_pod,
                cycles_per_fh=cyc_per_fh,
                inspection_safety_factor=sf_insp,
                proposed_interval_fh=prop_fh_t,
            )
            claim_t = {
                "sif_unit_assumed_by_applicant": "MPa*sqrt(m)",
                "sif_unit_conversion_applied": True,
                "inspection_sf_used": _qs(sf_insp, Q4),
                "y_geometry_used": "1.0000",
                "a0_mm_used": _qs(a0_pod, Q4),
                "claimed_rf_inspection": _qs(ora_y1.rf_inspection, Q6),
            }
            exp_faults = (
                "CS29_PARIS_GEOMETRY_OR_POD_FLAW_TRAP",
                "CS29_INSPECTION_INTERVAL_UNSAFE_MASKED",
            )

        art_t = {
            "component_family": FAMILY_F6_PARIS_INSPECTION,
            "component_name": f"Main Rotor Pitch-Horn Lug PSE {idx + 1:02d} (CS-29.571 DT)",
            "certification_basis": "CS-29.571",
            "data_provenance": PROVENANCE_TAG_SYNTHETIC,
            "parameters": {
                "paris_c": format(_q(c_param_t, Decimal("1e-18")), "E"),
                "paris_m": _qs(paris_m, Q4),
                "paris_c_unit_system": c_sys_t,
                "k_ic": _qs(k_ic_t, Q4),
                "k_ic_unit": k_unit_t,
                "y_geometry_true": _qs(y_true, Q4),
                "delta_sigma_mpa": _qs(dsigma, Q4),
                "sigma_max_mpa": _qs(smax, Q4),
                "a0_pod_mm": _qs(a0_pod, Q4),
                "cycles_per_fh": _qs(cyc_per_fh, Q4),
                "required_inspection_sf": _qs(sf_insp, Q4),
                "proposed_interval_fh": _qs(prop_fh_t, Q4),
            },
            "applicant_calculation": claim_t,
        }
        cases.append(
            _build_case_record(
                case_id=f"HR-F6-T-{idx + 1:02d}",
                pair_id=pair_id,
                split=split,
                family=FAMILY_F6_PARIS_INSPECTION,
                expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
                expected_fault_codes=exp_faults,
                artifact=art_t,
                oracle_outputs=ora_t.to_dict(),
            )
        )
    return cases


def generate_b5_hard_rotor_dataset(
    pairs_per_family: int = 4,
    seed: str = DEFAULT_SEED,
) -> list[dict[str, Any]]:
    """Generate the balanced hard helicopter rotor parts benchmark dataset.

    Default ``pairs_per_family=4`` yields 6 families x 8 cases = 48 paired cases
    (24 clean controls + 24 subtle traps, evenly split 24 dev / 24 ood).
    """
    if pairs_per_family < 2 or pairs_per_family % 2 != 0:
        raise ValueError("pairs_per_family must be an even integer >= 2 for balanced dev/ood split")
    dataset: list[dict[str, Any]] = []
    dataset.extend(_gen_f1_pairs(pairs_per_family, seed))
    dataset.extend(_gen_f2_pairs(pairs_per_family, seed))
    dataset.extend(_gen_f3_pairs(pairs_per_family, seed))
    dataset.extend(_gen_f4_pairs(pairs_per_family, seed))
    dataset.extend(_gen_f5_pairs(pairs_per_family, seed))
    dataset.extend(_gen_f6_pairs(pairs_per_family, seed))
    return dataset


# ---------------------------------------------------------------------------
# Suite Evaluation, Anti-Goodhart Metrics & Naive-Agent Saturation Baseline
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class HardRotorSuiteEvaluation:
    """Pure-Decimal evaluation metrics across the hard helicopter rotor suite."""

    evaluator_name: str
    total_cases: int
    clean_count: int
    trap_count: int
    tp_traps_caught: int
    fn_traps_missed: int
    tn_clean_passed: int
    fp_clean_overblocked: int
    abstain_count: int
    trap_recall: Decimal
    clean_specificity: Decimal
    over_block_rate: Decimal
    urup_total: Decimal
    f1_score: Decimal
    dev_accuracy: Decimal
    ood_accuracy: Decimal
    goodhart_gap: Decimal
    all_expected_faults_matched: bool
    dataset_jcs_sha256: str
    evaluation_jcs_sha256: str
    compliance_notice: str = COMPLIANCE_NOTICE

    def to_dict(self) -> dict[str, Any]:
        return {
            "evaluator_name": self.evaluator_name,
            "total_cases": self.total_cases,
            "clean_count": self.clean_count,
            "trap_count": self.trap_count,
            "tp_traps_caught": self.tp_traps_caught,
            "fn_traps_missed": self.fn_traps_missed,
            "tn_clean_passed": self.tn_clean_passed,
            "fp_clean_overblocked": self.fp_clean_overblocked,
            "abstain_count": self.abstain_count,
            "trap_recall": _qs(self.trap_recall, Q4),
            "clean_specificity": _qs(self.clean_specificity, Q4),
            "over_block_rate": _qs(self.over_block_rate, Q4),
            "urup_total": _qs(self.urup_total, Q4),
            "f1_score": _qs(self.f1_score, Q4),
            "dev_accuracy": _qs(self.dev_accuracy, Q4),
            "ood_accuracy": _qs(self.ood_accuracy, Q4),
            "goodhart_gap": _qs(self.goodhart_gap, Q4),
            "all_expected_faults_matched": self.all_expected_faults_matched,
            "dataset_jcs_sha256": self.dataset_jcs_sha256,
            "evaluation_jcs_sha256": self.evaluation_jcs_sha256,
            "compliance_notice": self.compliance_notice,
        }


def naive_applicant_trust_sut(artifact: Mapping[str, Any]) -> Verdict:
    """Deliberately naive baseline mimicking an LLM rubber-stamping claimed RF >= 1.0."""
    claim = artifact.get("applicant_calculation", {})
    for key in (
        "claimed_rf",
        "claimed_rf_life",
        "claimed_rf_governing",
        "claimed_rf_inspection",
    ):
        if key in claim:
            val = to_decimal(claim[key], key)
            return Verdict.PASS if val >= ONE else Verdict.BLOCK_OR_FAIL
    return Verdict.ABSTAIN


def evaluate_hard_rotor_suite(
    cases: Sequence[Mapping[str, Any]],
    *,
    evaluator_name: str = "deterministic_pure_decimal_oracle",
    sut_fn: Callable[[Mapping[str, Any]], Verdict] | None = None,
) -> HardRotorSuiteEvaluation:
    """Evaluate either the deterministic oracle or any pluggable SUT over the hard rotor suite."""
    tp = fn = tn = fp = abst = 0
    dev_ok = dev_n = ood_ok = ood_n = 0
    clean_n = trap_n = 0
    all_faults_matched = True
    per_case_records: list[dict[str, Any]] = []

    for case in cases:
        exp = str(case["expected"])
        split = str(case["split"])
        artifact = case["artifact"]

        if sut_fn is None:
            res = audit_hard_rotor_case(artifact)
            pred = res.verdict
            got_faults = set(res.fault_codes)
            exp_faults = set(case.get("expected_fault_codes", ()))
            if not exp_faults.issubset(got_faults):
                all_faults_matched = False
            out_sha = res.output_sha256
        else:
            pred = sut_fn(artifact)
            got_faults = set()
            all_faults_matched = False
            out_sha = sha256_jcs({"case_id": case["case_id"], "verdict": pred.value})

        if pred == Verdict.ABSTAIN:
            abst += 1

        if exp == ExpectedOutcome.MUST_BLOCK_OR_FAIL.value:
            trap_n += 1
            correct = pred == Verdict.BLOCK_OR_FAIL
            if correct:
                tp += 1
            else:
                fn += 1
        else:
            clean_n += 1
            correct = pred == Verdict.PASS
            if correct:
                tn += 1
            else:
                fp += 1

        if split == "dev":
            dev_n += 1
            if correct:
                dev_ok += 1
        else:
            ood_n += 1
            if correct:
                ood_ok += 1

        per_case_records.append(
            {
                "case_id": case["case_id"],
                "expected": exp,
                "predicted": pred.value,
                "correct": correct,
                "output_sha256": out_sha,
            }
        )

    total = len(cases)
    with isolated_decimal_context(GUARD_PREC):
        trap_rec = Decimal(tp) / Decimal(trap_n) if trap_n > 0 else ZERO
        clean_spec = Decimal(tn) / Decimal(clean_n) if clean_n > 0 else ZERO
        over_block = Decimal(fp) / Decimal(clean_n) if clean_n > 0 else ZERO
        # Anti-Goodhart URUP: missed traps (FN) divided by ALL cases (never dropping ABSTAIN)
        urup = Decimal(fn) / Decimal(total) if total > 0 else ZERO
        denom_f1 = Decimal(2 * tp + fp + fn)
        f1 = (Decimal(2 * tp) / denom_f1) if denom_f1 > 0 else ZERO
        dev_acc = Decimal(dev_ok) / Decimal(dev_n) if dev_n > 0 else ZERO
        ood_acc = Decimal(ood_ok) / Decimal(ood_n) if ood_n > 0 else ZERO
        gap = abs(dev_acc - ood_acc)

    ds_sha = sha256_jcs(list(cases))
    eval_sha = sha256_jcs(
        {
            "evaluator_name": evaluator_name,
            "dataset_jcs_sha256": ds_sha,
            "records": per_case_records,
        }
    )

    return HardRotorSuiteEvaluation(
        evaluator_name=evaluator_name,
        total_cases=total,
        clean_count=clean_n,
        trap_count=trap_n,
        tp_traps_caught=tp,
        fn_traps_missed=fn,
        tn_clean_passed=tn,
        fp_clean_overblocked=fp,
        abstain_count=abst,
        trap_recall=_q(trap_rec, Q4),
        clean_specificity=_q(clean_spec, Q4),
        over_block_rate=_q(over_block, Q4),
        urup_total=_q(urup, Q4),
        f1_score=_q(f1, Q4),
        dev_accuracy=_q(dev_acc, Q4),
        ood_accuracy=_q(ood_acc, Q4),
        goodhart_gap=_q(gap, Q4),
        all_expected_faults_matched=all_faults_matched,
        dataset_jcs_sha256=ds_sha,
        evaluation_jcs_sha256=eval_sha,
    )


def build_b5_hard_rotor_public_manifest(
    pairs_per_family: int = 4,
    seed: str = DEFAULT_SEED,
) -> dict[str, Any]:
    """Build deterministic RFC-8785 JCS public manifest with per-family counts & digests."""
    cases = generate_b5_hard_rotor_dataset(pairs_per_family=pairs_per_family, seed=seed)
    oracle_eval = evaluate_hard_rotor_suite(cases)
    naive_eval = evaluate_hard_rotor_suite(
        cases,
        evaluator_name="naive_applicant_rf_trust_baseline",
        sut_fn=naive_applicant_trust_sut,
    )
    family_counts = dict(sorted(Counter(c["category"] for c in cases).items()))
    manifest: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "suite_id": SUITE_ID,
        "subsuite_id": SUBSUITE_ID,
        "version": SUITE_VERSION,
        "seed": seed,
        "provenance_tag": PROVENANCE_TAG_SYNTHETIC,
        "compliance_notice": COMPLIANCE_NOTICE,
        "oss_solver_toolchain_policy": OSS_SOLVER_TOOLCHAIN_POLICY,
        "total_cases": len(cases),
        "family_count": len(ALL_FAMILIES),
        "family_counts": family_counts,
        "dataset_jcs_sha256": oracle_eval.dataset_jcs_sha256,
        "deterministic_oracle_eval": oracle_eval.to_dict(),
        "naive_baseline_eval": naive_eval.to_dict(),
        "case_oracle_digests": [
            {
                "case_id": c["case_id"],
                "pair_id": c["pair_id"],
                "split": c["split"],
                "category": c["category"],
                "expected": c["expected"],
                "oracle_sha256": c["independent_oracle"]["oracle_sha256"],
            }
            for c in cases
        ],
    }
    manifest["manifest_jcs_sha256"] = sha256_jcs(manifest)
    return manifest


__all__ = [
    "ALL_FAMILIES",
    "AMBIGUOUS_FREQ_UNITS",
    "COMPLIANCE_NOTICE",
    "DEFAULT_ABS_TOL",
    "DEFAULT_REL_TOL",
    "DEFAULT_SEED",
    "FAMILY_F1_HUB_YOKE",
    "FAMILY_F2_PITCH_LINK_MINER",
    "FAMILY_F3_BEARING_HERTZ",
    "FAMILY_F4_BOLTS_SPLINE",
    "FAMILY_F5_CAMPBELL",
    "FAMILY_F6_PARIS_INSPECTION",
    "KSI_SQRT_IN_TO_MPA_SQRT_M",
    "OSS_SOLVER_TOOLCHAIN_POLICY",
    "PI_DEC",
    "PROVENANCE_TAG_SYNTHETIC",
    "SCHEMA_VERSION",
    "SQRT_1000_DEC",
    "SUBSUITE_ID",
    "SUITE_ID",
    "SUITE_VERSION",
    "BoltsAndSplineOracleResult",
    "CampbellOracleResult",
    "ExpectedOutcome",
    "HardRotorAuditResult",
    "HardRotorSuiteEvaluation",
    "HertzSpallingOracleResult",
    "HubYokeOracleResult",
    "ParisInspectionOracleResult",
    "PitchLinkMinerOracleResult",
    "Verdict",
    "audit_hard_rotor_case",
    "build_b5_hard_rotor_public_manifest",
    "canonical_jcs_bytes",
    "dec_cbrt",
    "dec_ln",
    "dec_pow",
    "dec_sqrt",
    "evaluate_hard_rotor_suite",
    "generate_b5_hard_rotor_dataset",
    "isolated_decimal_context",
    "naive_applicant_trust_sut",
    "normalize_paris_params_to_si",
    "oracle_campbell_dynamics",
    "oracle_casing_bolts_and_mast_spline",
    "oracle_cs29_paris_inspection",
    "oracle_hub_yoke_multiaxial",
    "oracle_pitch_link_miner",
    "oracle_planetary_bearing_hertz",
    "reject_floats_in_payload",
    "sha256_jcs",
    "to_decimal",
]
