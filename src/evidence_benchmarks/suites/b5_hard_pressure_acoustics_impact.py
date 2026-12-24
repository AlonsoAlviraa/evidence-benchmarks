"""B5-HARD-PRESSURE-ACOUSTICS-IMPACT: Pressure, Acoustics, Shock & Impact Suite (SWARM-15).

Pure ``decimal.Decimal`` (``prec=34`` external, ``prec=46`` internal guard digits)
with explicit conservative rounding (``ROUND_CEILING`` for applied stresses, loads,
energy, cumulative damage, and error bounds; ``ROUND_FLOOR`` for Reserve Factors,
Margins of Safety, capacities, and allowables), zero Python ``float`` literals or
``float()`` calls, zero ``evidence_*`` SUT imports, zero network calls, and 100%
public/synthetic non-proprietary aerospace data explicitly tagged
``ASSUMPTION_SYNTHETIC_NON_PROPRIETARY`` (100% pure technical aerospace scope).

Six hard aerospace structural families not covered by SWARM-1..12:
  1. **F1_REAR_PRESSURE_BULKHEAD_DOME_VS_CYLINDER**:
     Hemispherical/spherical aft pressure bulkhead (``pR/(2t)`` equibiaxial membrane)
     versus adjacent pressurized fuselage cylinder (``pR/t`` hoop membrane, ``2x``
     formula-swap trap) coupled with dome-to-cylinder ring-frame radial discontinuity
     bending stress, edge SCF ``K_t``, and biaxial Von Mises failure check.
  2. **F2_CRACK_ARREST_STRAP_BULGING_CS25571**:
     Pressurized fuselage longitudinal skin crack fail-safe residual strength
     (CS-25.571): finite-panel geometry factor ``beta_panel``, tear-strap stiffness
     ratio ``mu_strap`` and arrest reduction ``beta_strap``, curved-shell Folias
     bulging factor ``M_bulge = sqrt(1 + 1.61 * a^2 / (R * t))``, net-section yield,
     and mandatory tear-strap bypass overload check ``L_strap`` (catching flat-plate
     bulging omission and unverified strap rupture).
  3. **F3_ACOUSTIC_SONIC_FATIGUE_MILES_MINER**:
     Acoustic/sonic fatigue of exhaust/APU-adjacent skin panels: plate fundamental
     natural frequency ``f_n`` (Blevins/Leissa clamped/SS), pressure spectral density
     ``S_p = p_ref^2 * 10^(SPL_dB / 10)`` (catching ``10*log10`` vs ``20*log10`` PSD
     confusion), Miles RMS bending stress ``sigma_rms = sqrt((pi/2)*f_n*Q*S_p)*sigma_0``,
     ``3-sigma`` peak check, and Steinberg 3-band Gaussian Miner cumulative damage
     (catching ``1-sigma`` Miner truncation that misses the dominant ``3-sigma`` tail).
  4. **F4_RANDOM_VIBRATION_SRS_Q_RESONANCE**:
     Avionics/equipment bracket under combined broadband random vibration (Miles
     ``G_rms = sqrt((pi/2)*f_n*Q*W_0)``, mandatory ``3-sigma`` vs ``1-sigma`` peak
     fallacy) and Shock Response Spectrum (SRS) resonance amplification scaling
     ``SRS_eff = SRS_Q10 * sqrt(Q_actual / 10)`` (catching unamplified base-pulse or
     ``Q=10``-uncorrected high-``Q`` metallic brackets).
  5. **F5_BIRD_HAIL_IMPACT_VELOCITY_UNITS_DLF**:
     Bird strike (CS-25.631 / CS-25.775) and hail impact on cockpit windshield or
     wing leading edge: exact NIST/ICAO velocity unit conversions (``kt``, ``mph``,
     ``km/h`` -> ``m/s``; catching ``kt``/``mph`` treated as ``km/h`` causing
     ``3.43x``/``2.59x`` ``0.5*m*v^2`` kinetic-energy underestimation), Wilbeck
     hydrodynamic squash force, and Dynamic Load Factor (``DLF``) peak structural
     reaction (catching quasi-static ``DLF = 1.0`` omission).
  6. **F6_PRESSURE_VESSEL_HYDRAULIC_ACCUM_PROOF_BURST_ALT**:
     Aerospace pressure vessels and thick-wall hydraulic accumulators (CS-25.1435):
     exact 3D Lamé inner-wall Von Mises stress ``sqrt(3)*p*r_o^2/(r_o^2 - r_i^2)``,
     altitude differential pressure ``delta_p_alt = P_meop_sl + (P_atm_sl - P_amb_alt)``,
     ``1.5x`` proof yield vs ``2.0x`` burst ultimate factors (catching ``1.5x`` burst
     substitution, thin-wall radial-stress omission, and sea-level gauge omission),
     plus Leak-Before-Burst (LBB) screening ``a_crit >= 2*t``.

Governance (verified statically & dynamically):
  - Verbatim notice: ``This tool assists a human reviewer. It does not determine compliance.``
  - Solver licenses: MYSTRAN = ``MIT`` (never ``Apache-2.0``); CalculiX = ``GPL-2.0-only``
    (external CLI only, ``gpl_runtime_linked = False``); gmsh = ``AGPL-3.0-or-later``
    (external CLI only, ``gpl_runtime_linked = False``).

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import hashlib
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass
from decimal import ROUND_CEILING, ROUND_FLOOR, ROUND_HALF_EVEN, Decimal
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
from evidence_benchmarks.isq_units import check_isq_compatibility
from evidence_benchmarks.provenance import canonical_jcs_bytes, sha256_jcs

# =============================================================================
# 0. Suite Constants, Mandatory Disclaimer & Solver License Governance
# =============================================================================

MANDATORY_COMPLIANCE_NOTICE: str = COMPLIANCE_NOTICE
SWARM15_SUITE_ID: str = "B5-HARD-PRESSURE-ACOUSTICS-IMPACT"
SWARM15_SUITE_VERSION: str = "1.0.0"
SWARM15_SCHEMA_VERSION: str = "3.0.0"
DEFAULT_SWARM15_SEED: str = "swarm15-hard-pressure-acoustics-impact-seed-v1"
PROVENANCE_TAG_ASSUMPTION: str = "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY"

INTERNAL_PREC: int = 46
EXTERNAL_PREC: int = 34

ZERO: Decimal = Decimal("0")
ONE: Decimal = Decimal("1")
TWO: Decimal = Decimal("2")
THREE: Decimal = Decimal("3")
FOUR: Decimal = Decimal("4")
TEN: Decimal = Decimal("10")
TWELVE: Decimal = Decimal("12")
TWENTY: Decimal = Decimal("20")
HALF: Decimal = Decimal("0.5")
THOUSAND: Decimal = Decimal("1000")
MILLION: Decimal = Decimal("1000000")
PI_DEC: Decimal = Decimal("3.141592653589793238462643383279502884197169399375")

# Exact NIST SP 811 / ISO / ICAO physical & unit conversion constants
G0_STD: Decimal = Decimal("9.80665")
P_ATM_SL_MPA: Decimal = Decimal("0.101325")
P_REF_ACOUSTIC_PA: Decimal = Decimal("0.00002")
MPH_TO_MS: Decimal = Decimal("0.44704")
with isolated_decimal_context(INTERNAL_PREC):
    TWO_PI: Decimal = TWO * PI_DEC
    SQRT_THREE: Decimal = THREE.sqrt()
    KT_TO_MS: Decimal = Decimal("1852") / Decimal("3600")
    KMH_TO_MS: Decimal = Decimal("1000") / Decimal("3600")

Q3: Decimal = Decimal("0.001")
Q4: Decimal = Decimal("0.0001")
Q6: Decimal = Decimal("0.000001")
Q8: Decimal = Decimal("0.00000001")
RF_CAP: Decimal = Decimal("999.9999")
DEFAULT_REL_TOL: Decimal = Decimal("0.01")

# Aerospace engineering & certification envelope constants (modeled public-rule constants)
PRESSURE_ULT_FACTOR_CS25365: Decimal = Decimal("2.00")
ULTIMATE_LOAD_FACTOR: Decimal = Decimal("1.50")
FOLIAS_BULGING_COEFF: Decimal = Decimal("1.61")
MILES_THREE_SIGMA_FACTOR: Decimal = Decimal("3")
SRS_REF_Q: Decimal = Decimal("10")
PROOF_FACTOR_DEFAULT: Decimal = Decimal("1.50")
BURST_FACTOR_DEFAULT: Decimal = Decimal("2.00")
LBB_THICKNESS_MULTIPLIER: Decimal = Decimal("2.00")

# Exact Steinberg 3-band Gaussian cycle fractions for random/acoustic fatigue Miner summation
STEINBERG_F1_SIGMA: Decimal = Decimal("0.6831")
STEINBERG_F2_SIGMA: Decimal = Decimal("0.2710")
STEINBERG_F3_SIGMA: Decimal = Decimal("0.0433")

# Canonical SWARM-15 error codes (one exact canonical code per family)
ERR_PRESSURE_BULKHEAD_DOME_CYL_OR_EDGE_SCF = (
    "PRESSURE_BULKHEAD_DOME_CYLINDER_SWAP_OR_EDGE_DISCONTINUITY_OMITTED"
)
ERR_CRACK_ARREST_BULGING_OR_STRAP_FAILURE = "CRACK_ARREST_BULGING_FACTOR_OR_STRAP_OVERLOAD_OMITTED"
ERR_ACOUSTIC_FATIGUE_MILES_3SIGMA_OR_MINER = (
    "ACOUSTIC_SONIC_FATIGUE_MILES_3SIGMA_OR_MINER_TAIL_OMITTED"
)
ERR_RANDOM_VIB_1SIGMA_OR_SRS_Q_OMITTED = "RANDOM_VIB_1SIGMA_PEAK_OR_SRS_Q_AMPLIFICATION_OMITTED"
ERR_BIRD_HAIL_VELOCITY_UNIT_OR_DLF = "BIRD_HAIL_IMPACT_VELOCITY_UNIT_OR_DYNAMIC_LOAD_FACTOR_ERROR"
ERR_PRESSURE_VESSEL_PROOF_BURST_OR_ALT_DP = (
    "PRESSURE_VESSEL_PROOF_BURST_FACTOR_OR_ALTITUDE_DP_ERROR"
)

FAMILY_IDS: tuple[str, ...] = (
    "F1_REAR_PRESSURE_BULKHEAD_DOME_VS_CYLINDER",
    "F2_CRACK_ARREST_STRAP_BULGING_CS25571",
    "F3_ACOUSTIC_SONIC_FATIGUE_MILES_MINER",
    "F4_RANDOM_VIBRATION_SRS_Q_RESONANCE",
    "F5_BIRD_HAIL_IMPACT_VELOCITY_UNITS_DLF",
    "F6_PRESSURE_VESSEL_HYDRAULIC_ACCUM_PROOF_BURST_ALT",
)

# Explicit solver license & runtime copyleft isolation policy
SOLVER_TOOLCHAIN_GOVERNANCE: dict[str, dict[str, Any]] = {
    "MYSTRAN": {
        "spdx_license": "MIT",
        "forbidden_misattribution": "Apache-2.0",
        "execution_mode": "external_cli_only",
        "gpl_runtime_linked": False,
    },
    "CalculiX": {
        "spdx_license": "GPL-2.0-only",
        "execution_mode": "external_cli_only",
        "gpl_runtime_linked": False,
    },
    "gmsh": {
        "spdx_license": "AGPL-3.0-or-later",
        "execution_mode": "external_cli_only",
        "gpl_runtime_linked": False,
    },
}

# Valid ISQ-compatible unit pairs audited for KoQ safety
SAFE_ISQ_UNIT_PAIRS: tuple[tuple[str, str], ...] = (
    ("MPa", "Pa"),
    ("psi", "MPa"),
    ("mm", "m"),
    ("kN", "N"),
    ("kJ", "J"),
    ("kg", "lbm"),
)

# =============================================================================
# 1. Synthetic Non-Proprietary Material & Equipment Cards (ASSUMPTION-tagged)
# =============================================================================

SYNTH_PRESSURE_BULKHEAD_CARD: dict[str, str] = {
    "material_id": "SYNTH-BULKHEAD-AL2024-T3-YFRAME-ASSUMPTION-01",
    "provenance_tag": PROVENANCE_TAG_ASSUMPTION,
    "assumption_note": (
        "ASSUMPTION: Synthetic Al-alloy aft pressure bulkhead dome and fuselage cylinder "
        "properties for membrane/discontinuity benchmarking; zero proprietary OEM or MMPDS data."
    ),
    "e_mpa": "72400",
    "nu": "0.33",
    "f_tu_mpa": "440",
    "f_ty_mpa": "310",
}

SYNTH_FUSELAGE_TEAR_STRAP_CARD: dict[str, str] = {
    "material_id": "SYNTH-FUSELAGE-AL2024-TI64-STRAP-ASSUMPTION-01",
    "provenance_tag": PROVENANCE_TAG_ASSUMPTION,
    "assumption_note": (
        "ASSUMPTION: Synthetic fuselage skin and titanium tear-strap fracture/strength "
        "parameters inspired by public CS-25.571 fail-safe literature; zero proprietary OEM data."
    ),
    "e_skin_mpa": "72400",
    "e_strap_mpa": "110000",
    "f_ty_skin_mpa": "310",
    "f_tu_strap_mpa": "900",
    "k_c_app_mpa_sqrt_m": "118.0",
    "k_arrest_efficiency": "0.85",
    "alpha_bypass_factor": "1.25",
}

SYNTH_ACOUSTIC_PANEL_CARD: dict[str, str] = {
    "material_id": "SYNTH-APU-TI64-EXHAUST-PANEL-ASSUMPTION-01",
    "provenance_tag": PROVENANCE_TAG_ASSUMPTION,
    "assumption_note": (
        "ASSUMPTION: Synthetic high-temperature titanium/Inconel exhaust-bay panel acoustic "
        "fatigue Basquin S-N curve and damping parameters; zero proprietary OEM or ESDU tables."
    ),
    "e_mpa": "110000",
    "nu": "0.31",
    "rho_kg_m3": "4430",
    "f_ty_mpa": "760",
    "s_ref_mpa": "165",
    "n_ref_cycles": "10000000",
    "basquin_slope_b": "6.5",
    "life_scatter_factor": "4.0",
    "miner_allowable": "1.0",
}

SYNTH_AVIONICS_BRACKET_CARD: dict[str, str] = {
    "material_id": "SYNTH-LRU-AL7075-T6-BRACKET-ASSUMPTION-01",
    "provenance_tag": PROVENANCE_TAG_ASSUMPTION,
    "assumption_note": (
        "ASSUMPTION: Synthetic monolithic aluminum avionics/LRU structural mount allowables "
        "for Miles random vibration and SRS Q-amplification benchmarking; zero proprietary data."
    ),
    "f_tu_mpa": "510",
    "f_ty_mpa": "430",
    "ultimate_factor": str(ULTIMATE_LOAD_FACTOR),
}

SYNTH_LEADING_EDGE_WINDSHIELD_CARD: dict[str, str] = {
    "material_id": "SYNTH-LE-WINDSHIELD-IMPACT-ASSUMPTION-01",
    "provenance_tag": PROVENANCE_TAG_ASSUMPTION,
    "assumption_note": (
        "ASSUMPTION: Synthetic windshield and wing leading-edge impact absorption parameters "
        "inspired by public CS-25.631/CS-25.775 Wilbeck hydrodynamic bird-strike models."
    ),
    "k_pulse_hydrodynamic": "2.00",
}

SYNTH_PRESSURE_VESSEL_CARD: dict[str, str] = {
    "material_id": "SYNTH-HYD-ACCUM-TI64-LINER-ASSUMPTION-01",
    "provenance_tag": PROVENANCE_TAG_ASSUMPTION,
    "assumption_note": (
        "ASSUMPTION: Synthetic aerospace hydraulic accumulator / oxygen vessel allowables "
        "and fracture toughness for proof/burst/altitude/LBB benchmarking; zero proprietary data."
    ),
    "f_tu_mpa": "920",
    "f_ty_mpa": "860",
    "k_ic_mpa_sqrt_m": "105.0",
    "p_atm_sl_mpa": str(P_ATM_SL_MPA),
    "lbb_thickness_mult": str(LBB_THICKNESS_MULTIPLIER),
}


# =============================================================================
# 2. Pure-Decimal Conservative Math & Deterministic PRNG Helpers (Zero Float)
# =============================================================================


def quantize_conservative_up(val: Decimal, quant: Decimal = Q4) -> Decimal:
    """Conservatively round UP (ROUND_CEILING) for stresses, loads, energy, damage, errors."""
    with isolated_decimal_context(INTERNAL_PREC):
        return val.quantize(quant, rounding=ROUND_CEILING)


def quantize_conservative_down(val: Decimal, quant: Decimal = Q4) -> Decimal:
    """Conservatively round DOWN (ROUND_FLOOR) for RF, MS, capacities, allowables."""
    with isolated_decimal_context(INTERNAL_PREC):
        return val.quantize(quant, rounding=ROUND_FLOOR)


def dec_sqrt(x: Decimal | str | int) -> Decimal:
    """Exact pure-Decimal square root at internal guard precision."""
    v = to_decimal(x, "x")
    if v < ZERO:
        raise ValueError(f"Square root undefined for negative value: {v}")
    with isolated_decimal_context(INTERNAL_PREC):
        return v.sqrt()


def dec_exp(x: Decimal | str | int) -> Decimal:
    """Exact pure-Decimal exponential exp(x) at internal guard precision."""
    v = to_decimal(x, "x")
    with isolated_decimal_context(INTERNAL_PREC):
        return v.exp()


def dec_ln(x: Decimal | str | int) -> Decimal:
    """Exact pure-Decimal natural logarithm ln(x) at internal guard precision."""
    v = to_decimal(x, "x")
    if v <= ZERO:
        raise ValueError(f"Natural logarithm requires x > 0; got {v}")
    with isolated_decimal_context(INTERNAL_PREC):
        return v.ln()


def dec_log10(x: Decimal | str | int) -> Decimal:
    """Exact pure-Decimal base-10 logarithm log10(x) at internal guard precision."""
    v = to_decimal(x, "x")
    if v <= ZERO:
        raise ValueError(f"log10 requires x > 0; got {v}")
    with isolated_decimal_context(INTERNAL_PREC):
        return v.log10()


def dec_pow(base: Decimal | str | int, exponent: Decimal | str | int) -> Decimal:
    """Exact pure-Decimal power base**exponent for base > 0 via exp(exponent * ln(base))."""
    b = to_decimal(base, "base")
    e = to_decimal(exponent, "exponent")
    if b <= ZERO:
        raise ValueError(f"dec_pow requires base > 0; got {b}")
    with isolated_decimal_context(INTERNAL_PREC):
        return (e * b.ln()).exp()


def convert_velocity_to_ms(value: Decimal | str | int, unit: str) -> Decimal:
    """Convert velocity strictly in pure Decimal using exact NIST/ICAO factors."""
    v = to_decimal(value, "velocity")
    if v < ZERO:
        raise ValueError(f"Velocity magnitude must be non-negative; got {v}")
    u = unit.strip().lower()
    with isolated_decimal_context(INTERNAL_PREC):
        if u in ("m/s", "ms"):
            return v
        if u in ("kt", "kts", "knot", "knots"):
            return v * KT_TO_MS
        if u == "mph":
            return v * MPH_TO_MS
        if u in ("km/h", "kmh", "kph"):
            return v * KMH_TO_MS
    raise ValueError(f"Unsupported velocity unit: '{unit}'")


def _det_unit_decimal(seed: str, tag: str) -> Decimal:
    """Deterministic uniform Decimal in [0, 1) derived strictly from SHA-256."""
    digest = hashlib.sha256(f"{seed}|{tag}".encode()).digest()
    int_val = int.from_bytes(digest[:12], "big")
    denom = Decimal(1 << 96)
    with isolated_decimal_context(INTERNAL_PREC):
        return Decimal(int_val) / denom


def _det_decimal(
    seed: str,
    tag: str,
    low: Decimal,
    high: Decimal,
    quant: Decimal = Q3,
) -> Decimal:
    """Deterministic Decimal in [low, high] quantized deterministically."""
    u = _det_unit_decimal(seed, tag)
    with isolated_decimal_context(INTERNAL_PREC):
        val = low + (high - low) * u
        return val.quantize(quant, rounding=ROUND_HALF_EVEN)


def _cap_rf(rf_val: Decimal) -> Decimal:
    return min(rf_val, RF_CAP)


# =============================================================================
# 3. Oracle 1 — Rear Pressure Bulkhead Hemispherical Dome vs Cylinder & Edge SCF
# =============================================================================


@dataclass(frozen=True)
class PressureBulkheadDomeOracleResult:
    """Pure-Decimal oracle output for aft pressure bulkhead dome vs cylinder & frame edge."""

    p_ult_mpa: Decimal
    sigma_dome_membrane_mpa: Decimal
    sigma_cyl_hoop_mpa: Decimal
    sigma_cyl_axial_mpa: Decimal
    sigma_cyl_vm_mpa: Decimal
    w_cyl_mm: Decimal
    w_dome_mm: Decimal
    delta_w_mismatch_mm: Decimal
    sigma_edge_discontinuity_bend_mpa: Decimal
    sigma_edge_meridional_mpa: Decimal
    sigma_edge_hoop_mpa: Decimal
    sigma_edge_vm_mpa: Decimal
    rf_dome_membrane: Decimal
    rf_cylinder_vm: Decimal
    rf_edge_junction_vm: Decimal
    rf_governing: Decimal
    ms_governing: Decimal

    def to_decimal_str_dict(self) -> dict[str, str]:
        return {
            "p_ult_mpa": str(quantize_conservative_up(self.p_ult_mpa, Q6)),
            "sigma_dome_membrane_mpa": str(
                quantize_conservative_up(self.sigma_dome_membrane_mpa, Q4)
            ),
            "sigma_cyl_hoop_mpa": str(quantize_conservative_up(self.sigma_cyl_hoop_mpa, Q4)),
            "sigma_cyl_axial_mpa": str(quantize_conservative_up(self.sigma_cyl_axial_mpa, Q4)),
            "sigma_cyl_vm_mpa": str(quantize_conservative_up(self.sigma_cyl_vm_mpa, Q4)),
            "w_cyl_mm": str(quantize_conservative_up(self.w_cyl_mm, Q6)),
            "w_dome_mm": str(quantize_conservative_up(self.w_dome_mm, Q6)),
            "delta_w_mismatch_mm": str(quantize_conservative_up(self.delta_w_mismatch_mm, Q6)),
            "sigma_edge_discontinuity_bend_mpa": str(
                quantize_conservative_up(self.sigma_edge_discontinuity_bend_mpa, Q4)
            ),
            "sigma_edge_meridional_mpa": str(
                quantize_conservative_up(self.sigma_edge_meridional_mpa, Q4)
            ),
            "sigma_edge_hoop_mpa": str(quantize_conservative_up(self.sigma_edge_hoop_mpa, Q4)),
            "sigma_edge_vm_mpa": str(quantize_conservative_up(self.sigma_edge_vm_mpa, Q4)),
            "rf_dome_membrane": str(quantize_conservative_down(self.rf_dome_membrane, Q4)),
            "rf_cylinder_vm": str(quantize_conservative_down(self.rf_cylinder_vm, Q4)),
            "rf_edge_junction_vm": str(quantize_conservative_down(self.rf_edge_junction_vm, Q4)),
            "rf_governing": str(quantize_conservative_down(self.rf_governing, Q4)),
            "ms_governing": str(quantize_conservative_down(self.ms_governing, Q4)),
        }


def compute_pressure_bulkhead_dome_oracle(
    *,
    delta_p_limit_mpa: Decimal | str,
    r_dome_mm: Decimal | str,
    t_dome_mm: Decimal | str,
    r_cyl_mm: Decimal | str,
    t_cyl_mm: Decimal | str,
    phi_ring_discontinuity: Decimal | str,
    kt_edge_junction: Decimal | str,
    pressure_ult_factor: Decimal | str = PRESSURE_ULT_FACTOR_CS25365,
    material: Mapping[str, str] = SYNTH_PRESSURE_BULKHEAD_CARD,
    swap_cyl_to_sphere_formula_trap: bool = False,
    omit_edge_discontinuity_trap: bool = False,
) -> PressureBulkheadDomeOracleResult:
    """Independent shell membrane + discontinuity bending + biaxial VM oracle (F1)."""
    dp = to_decimal(delta_p_limit_mpa, "delta_p_limit_mpa")
    r_d = to_decimal(r_dome_mm, "r_dome_mm")
    t_d = to_decimal(t_dome_mm, "t_dome_mm")
    r_c = to_decimal(r_cyl_mm, "r_cyl_mm")
    t_c = to_decimal(t_cyl_mm, "t_cyl_mm")
    phi = to_decimal(phi_ring_discontinuity, "phi_ring_discontinuity")
    kt = to_decimal(kt_edge_junction, "kt_edge_junction")
    kp = to_decimal(pressure_ult_factor, "pressure_ult_factor")

    e_mod = to_decimal(material["e_mpa"], "e_mpa")
    nu = to_decimal(material["nu"], "nu")
    f_tu = to_decimal(material["f_tu_mpa"], "f_tu_mpa")

    if min(dp, r_d, t_d, r_c, t_c, kp, e_mod, f_tu) <= ZERO:
        raise ValueError("All geometric, pressure, and material parameters must be > 0.")
    if not (ZERO <= phi <= ONE):
        raise ValueError(f"phi_ring_discontinuity must be in [0, 1]; got {phi}")
    if kt < ONE:
        raise ValueError(f"kt_edge_junction must be >= 1.0; got {kt}")

    with isolated_decimal_context(INTERNAL_PREC):
        p_ult = kp * dp
        # Hemispherical/spherical dome equibiaxial membrane: pR / (2t)
        sig_dome = (p_ult * r_d) / (TWO * t_d)

        # Cylinder hoop stress: pR / t (unless formula-swap trap uses pR / 2t!)
        if swap_cyl_to_sphere_formula_trap:
            sig_cyl_h = (p_ult * r_c) / (TWO * t_c)
            sig_cyl_a = (p_ult * r_c) / (TWO * t_c)
        else:
            sig_cyl_h = (p_ult * r_c) / t_c
            sig_cyl_a = (p_ult * r_c) / (TWO * t_c)

        sig_cyl_vm = (sig_cyl_h * sig_cyl_h - sig_cyl_h * sig_cyl_a + sig_cyl_a * sig_cyl_a).sqrt()

        # Unrestrained radial expansions at dome-to-cylinder ring frame
        w_cyl = (p_ult * r_c * r_c / (e_mod * t_c)) * (ONE - nu / TWO)
        w_dome = (p_ult * r_d * r_d / (TWO * e_mod * t_d)) * (ONE - nu)
        delta_w = abs(w_cyl - w_dome)

        # Shell discontinuity bending stress at ring-frame attachment (Timoshenko/Roark)
        if omit_edge_discontinuity_trap:
            sig_bend = ZERO
            kt_eff = ONE
        else:
            shell_denom = (THREE * (ONE - nu * nu)).sqrt()
            sig_bend = phi * (THREE / shell_denom) * (e_mod * t_d / (r_d * r_d)) * delta_w
            kt_eff = kt

        # Biaxial outer-fiber edge stresses at frame junction with SCF
        sig_phi_edge = kt_eff * (sig_dome + sig_bend)
        sig_theta_edge = kt_eff * (sig_dome + nu * sig_bend)
        sig_edge_vm = (
            sig_phi_edge * sig_phi_edge
            - sig_phi_edge * sig_theta_edge
            + sig_theta_edge * sig_theta_edge
        ).sqrt()

        rf_dome = _cap_rf(f_tu / sig_dome)
        rf_cyl = _cap_rf(f_tu / sig_cyl_vm)
        rf_edge = _cap_rf(f_tu / sig_edge_vm)
        rf_gov = min(rf_dome, rf_cyl, rf_edge)
        ms_gov = rf_gov - ONE

    return PressureBulkheadDomeOracleResult(
        p_ult_mpa=p_ult,
        sigma_dome_membrane_mpa=sig_dome,
        sigma_cyl_hoop_mpa=sig_cyl_h,
        sigma_cyl_axial_mpa=sig_cyl_a,
        sigma_cyl_vm_mpa=sig_cyl_vm,
        w_cyl_mm=w_cyl,
        w_dome_mm=w_dome,
        delta_w_mismatch_mm=delta_w,
        sigma_edge_discontinuity_bend_mpa=sig_bend,
        sigma_edge_meridional_mpa=sig_phi_edge,
        sigma_edge_hoop_mpa=sig_theta_edge,
        sigma_edge_vm_mpa=sig_edge_vm,
        rf_dome_membrane=rf_dome,
        rf_cylinder_vm=rf_cyl,
        rf_edge_junction_vm=rf_edge,
        rf_governing=rf_gov,
        ms_governing=ms_gov,
    )


# =============================================================================
# 4. Oracle 2 — Crack-Arrest Straps & Longitudinal Crack Bulging (CS-25.571)
# =============================================================================


@dataclass(frozen=True)
class CrackArrestBulgingOracleResult:
    """Pure-Decimal oracle output for pressurized fuselage crack arrest & bulging."""

    sigma_hoop_mpa: Decimal
    shell_curvature_lambda: Decimal
    bulging_factor_m: Decimal
    strap_stiffness_ratio_mu: Decimal
    beta_finite_panel: Decimal
    beta_strap_arrest: Decimal
    beta_effective: Decimal
    strap_load_concentration_l: Decimal
    sigma_strap_mpa: Decimal
    k_i_eff_mpa_sqrt_m: Decimal
    sigma_net_section_mpa: Decimal
    rf_fracture: Decimal
    rf_strap_integrity: Decimal
    rf_net_yield: Decimal
    rf_governing: Decimal
    ms_governing: Decimal

    def to_decimal_str_dict(self) -> dict[str, str]:
        return {
            "sigma_hoop_mpa": str(quantize_conservative_up(self.sigma_hoop_mpa, Q4)),
            "shell_curvature_lambda": str(
                quantize_conservative_up(self.shell_curvature_lambda, Q6)
            ),
            "bulging_factor_m": str(quantize_conservative_up(self.bulging_factor_m, Q6)),
            "strap_stiffness_ratio_mu": str(
                quantize_conservative_down(self.strap_stiffness_ratio_mu, Q6)
            ),
            "beta_finite_panel": str(quantize_conservative_up(self.beta_finite_panel, Q6)),
            "beta_strap_arrest": str(quantize_conservative_up(self.beta_strap_arrest, Q6)),
            "beta_effective": str(quantize_conservative_up(self.beta_effective, Q6)),
            "strap_load_concentration_l": str(
                quantize_conservative_up(self.strap_load_concentration_l, Q6)
            ),
            "sigma_strap_mpa": str(quantize_conservative_up(self.sigma_strap_mpa, Q4)),
            "k_i_eff_mpa_sqrt_m": str(quantize_conservative_up(self.k_i_eff_mpa_sqrt_m, Q4)),
            "sigma_net_section_mpa": str(quantize_conservative_up(self.sigma_net_section_mpa, Q4)),
            "rf_fracture": str(quantize_conservative_down(self.rf_fracture, Q4)),
            "rf_strap_integrity": str(quantize_conservative_down(self.rf_strap_integrity, Q4)),
            "rf_net_yield": str(quantize_conservative_down(self.rf_net_yield, Q4)),
            "rf_governing": str(quantize_conservative_down(self.rf_governing, Q4)),
            "ms_governing": str(quantize_conservative_down(self.ms_governing, Q4)),
        }


def compute_crack_arrest_bulging_oracle(
    *,
    delta_p_mpa: Decimal | str,
    residual_load_factor: Decimal | str,
    r_fuselage_mm: Decimal | str,
    t_skin_mm: Decimal | str,
    half_crack_a_mm: Decimal | str,
    frame_pitch_b_mm: Decimal | str,
    w_bay_eff_mm: Decimal | str,
    a_strap_mm2: Decimal | str,
    material: Mapping[str, str] = SYNTH_FUSELAGE_TEAR_STRAP_CARD,
    omit_bulging_factor_trap: bool = False,
    omit_strap_overload_check_trap: bool = False,
) -> CrackArrestBulgingOracleResult:
    """Independent CS-25.571 longitudinal crack bulging + tear-strap fail-safe oracle (F2)."""
    dp = to_decimal(delta_p_mpa, "delta_p_mpa")
    lf = to_decimal(residual_load_factor, "residual_load_factor")
    r_fus = to_decimal(r_fuselage_mm, "r_fuselage_mm")
    t_sk = to_decimal(t_skin_mm, "t_skin_mm")
    a_half = to_decimal(half_crack_a_mm, "half_crack_a_mm")
    b_pitch = to_decimal(frame_pitch_b_mm, "frame_pitch_b_mm")
    w_eff = to_decimal(w_bay_eff_mm, "w_bay_eff_mm")
    a_str = to_decimal(a_strap_mm2, "a_strap_mm2")

    e_sk = to_decimal(material["e_skin_mpa"], "e_skin_mpa")
    e_str = to_decimal(material["e_strap_mpa"], "e_strap_mpa")
    f_ty_sk = to_decimal(material["f_ty_skin_mpa"], "f_ty_skin_mpa")
    f_tu_str = to_decimal(material["f_tu_strap_mpa"], "f_tu_strap_mpa")
    k_c_app = to_decimal(material["k_c_app_mpa_sqrt_m"], "k_c_app_mpa_sqrt_m")
    k_arr = to_decimal(material["k_arrest_efficiency"], "k_arrest_efficiency")
    alpha_bp = to_decimal(material["alpha_bypass_factor"], "alpha_bypass_factor")

    if min(dp, lf, r_fus, t_sk, a_half, b_pitch, w_eff, a_str, e_sk, e_str, k_c_app) <= ZERO:
        raise ValueError("All crack-arrest physical parameters must be > 0.")
    if TWO * a_half >= w_eff:
        raise ValueError(f"Crack length 2a ({TWO * a_half}) must be < w_bay_eff ({w_eff}).")

    with isolated_decimal_context(INTERNAL_PREC):
        sig_hoop = (lf * dp * r_fus) / t_sk

        # Shell curvature parameter & Folias pressurized-cylinder bulging factor
        lam = a_half / (r_fus * t_sk).sqrt()
        m_bulge = (
            ONE if omit_bulging_factor_trap else (ONE + FOLIAS_BULGING_COEFF * lam * lam).sqrt()
        )

        # Tear-strap relative stiffness ratio mu = (E_s * A_s) / (E_sk * b * t + E_s * A_s)
        k_str = e_str * a_str
        k_bay = e_sk * b_pitch * t_sk
        mu = k_str / (k_bay + k_str)

        # Finite-width panel factor (Feddersen algebraic form)
        ratio_aw = (TWO * a_half) / w_eff
        beta_panel = ONE / (ONE - ratio_aw * ratio_aw).sqrt()

        # Strap load concentration factor L_strap & strap failure check
        l_strap = ONE + alpha_bp * (ONE + mu) * ((TWO * a_half) / b_pitch) * (k_bay / k_str)
        sig_strap = sig_hoop * (e_str / e_sk) * l_strap
        rf_strap = _cap_rf(f_tu_str / sig_strap)

        # Tear-strap SIF reduction only valid if strap stays intact (unless trap omits check)
        strap_intact = True if omit_strap_overload_check_trap else (rf_strap >= ONE)
        beta_strap = max(Decimal("0.45"), ONE - k_arr * mu) if strap_intact else ONE

        beta_eff = beta_panel * beta_strap
        a_meters = a_half / THOUSAND
        k_i_eff = beta_eff * m_bulge * sig_hoop * (PI_DEC * a_meters).sqrt()

        rf_frac = _cap_rf(k_c_app / k_i_eff)
        sig_net = sig_hoop / (ONE - ratio_aw)
        rf_net = _cap_rf(f_ty_sk / sig_net)

        if omit_strap_overload_check_trap:
            rf_gov = min(rf_frac, rf_net)
        else:
            rf_gov = min(rf_frac, rf_strap, rf_net)
        ms_gov = rf_gov - ONE

    return CrackArrestBulgingOracleResult(
        sigma_hoop_mpa=sig_hoop,
        shell_curvature_lambda=lam,
        bulging_factor_m=m_bulge,
        strap_stiffness_ratio_mu=mu,
        beta_finite_panel=beta_panel,
        beta_strap_arrest=beta_strap,
        beta_effective=beta_eff,
        strap_load_concentration_l=l_strap,
        sigma_strap_mpa=sig_strap,
        k_i_eff_mpa_sqrt_m=k_i_eff,
        sigma_net_section_mpa=sig_net,
        rf_fracture=rf_frac,
        rf_strap_integrity=rf_strap,
        rf_net_yield=rf_net,
        rf_governing=rf_gov,
        ms_governing=ms_gov,
    )


# =============================================================================
# 5. Oracle 3 — Acoustic / Sonic Fatigue of Exhaust/APU Panels (Miles + Miner)
# =============================================================================


@dataclass(frozen=True)
class AcousticSonicFatigueOracleResult:
    """Pure-Decimal oracle output for acoustic/sonic panel fatigue (Miles + Steinberg Miner)."""

    plate_flexural_rigidity_d_nm: Decimal
    f_n_hz: Decimal
    q_factor: Decimal
    psd_sp_pa2_hz: Decimal
    sigma_unit_pressure_mpa_per_pa: Decimal
    sigma_rms_mpa: Decimal
    sigma_3sigma_mpa: Decimal
    total_cycles_n: Decimal
    miner_damage_raw: Decimal
    miner_damage_factored: Decimal
    rf_fatigue_stress: Decimal
    rf_3sigma_yield: Decimal
    rf_governing: Decimal
    ms_governing: Decimal

    def to_decimal_str_dict(self) -> dict[str, str]:
        return {
            "plate_flexural_rigidity_d_nm": str(
                quantize_conservative_down(self.plate_flexural_rigidity_d_nm, Q6)
            ),
            "f_n_hz": str(quantize_conservative_up(self.f_n_hz, Q4)),
            "q_factor": str(quantize_conservative_up(self.q_factor, Q4)),
            "psd_sp_pa2_hz": str(quantize_conservative_up(self.psd_sp_pa2_hz, Q4)),
            "sigma_unit_pressure_mpa_per_pa": str(
                quantize_conservative_up(self.sigma_unit_pressure_mpa_per_pa, Q8)
            ),
            "sigma_rms_mpa": str(quantize_conservative_up(self.sigma_rms_mpa, Q4)),
            "sigma_3sigma_mpa": str(quantize_conservative_up(self.sigma_3sigma_mpa, Q4)),
            "total_cycles_n": str(quantize_conservative_up(self.total_cycles_n, Q3)),
            "miner_damage_raw": str(quantize_conservative_up(self.miner_damage_raw, Q6)),
            "miner_damage_factored": str(quantize_conservative_up(self.miner_damage_factored, Q6)),
            "rf_fatigue_stress": str(quantize_conservative_down(self.rf_fatigue_stress, Q4)),
            "rf_3sigma_yield": str(quantize_conservative_down(self.rf_3sigma_yield, Q4)),
            "rf_governing": str(quantize_conservative_down(self.rf_governing, Q4)),
            "ms_governing": str(quantize_conservative_down(self.ms_governing, Q4)),
        }


def compute_acoustic_sonic_fatigue_oracle(
    *,
    panel_a_mm: Decimal | str,
    panel_b_mm: Decimal | str,
    panel_t_mm: Decimal | str,
    damping_zeta: Decimal | str,
    spl_db_per_hz: Decimal | str,
    exposure_hours: Decimal | str,
    plate_bend_coeff_cb: Decimal | str = Decimal("0.308"),
    material: Mapping[str, str] = SYNTH_ACOUSTIC_PANEL_CARD,
    use_1sigma_miner_only_trap: bool = False,
    use_db20_psd_power_trap: bool = False,
) -> AcousticSonicFatigueOracleResult:
    """Independent acoustic/sonic panel fatigue oracle: Blevins f_n + Miles + Steinberg Miner."""
    a_mm = to_decimal(panel_a_mm, "panel_a_mm")
    b_mm = to_decimal(panel_b_mm, "panel_b_mm")
    t_mm = to_decimal(panel_t_mm, "panel_t_mm")
    zeta = to_decimal(damping_zeta, "damping_zeta")
    spl_db = to_decimal(spl_db_per_hz, "spl_db_per_hz")
    hours = to_decimal(exposure_hours, "exposure_hours")
    c_b = to_decimal(plate_bend_coeff_cb, "plate_bend_coeff_cb")

    e_mpa = to_decimal(material["e_mpa"], "e_mpa")
    nu = to_decimal(material["nu"], "nu")
    rho = to_decimal(material["rho_kg_m3"], "rho_kg_m3")
    f_ty = to_decimal(material["f_ty_mpa"], "f_ty_mpa")
    s_ref = to_decimal(material["s_ref_mpa"], "s_ref_mpa")
    n_ref = to_decimal(material["n_ref_cycles"], "n_ref_cycles")
    b_sn = to_decimal(material["basquin_slope_b"], "basquin_slope_b")
    sf_life = to_decimal(material["life_scatter_factor"], "life_scatter_factor")
    d_allow = to_decimal(material["miner_allowable"], "miner_allowable")

    if min(a_mm, b_mm, t_mm, zeta, hours, c_b, e_mpa, rho, f_ty, s_ref, n_ref, b_sn) <= ZERO:
        raise ValueError("All acoustic panel parameters must be > 0.")

    with isolated_decimal_context(INTERNAL_PREC):
        a_m = a_mm / THOUSAND
        b_m = b_mm / THOUSAND
        t_m = t_mm / THOUSAND
        e_pa = e_mpa * MILLION

        # Flexural rigidity D = E * t^3 / (12 * (1 - nu^2)) [N*m]
        d_plate = (e_pa * t_m * t_m * t_m) / (TWELVE * (ONE - nu * nu))

        # Clamped rectangular plate fundamental frequency (Blevins/Leissa formula;
        # constant 3.55 already includes 1/(2*pi) -> f_n directly in Hz).
        inv_a2 = ONE / (a_m * a_m)
        inv_b2 = ONE / (b_m * b_m)
        blevins_geom_factor = (
            Decimal("3.55")
            * (inv_a2 * inv_a2 + Decimal("0.605") * inv_a2 * inv_b2 + inv_b2 * inv_b2).sqrt()
        )
        f_n = blevins_geom_factor * (d_plate / (rho * t_m)).sqrt()

        q_val = ONE / (TWO * zeta)

        # Acoustic Pressure Spectral Density S_p [Pa^2/Hz] = p_ref^2 * 10^(SPL_dB / 10)
        # Trap: confusing pressure-squared PSD (div 10) with amplitude dB (div 20)!
        if use_db20_psd_power_trap:
            # Erroneously uses p_ref * 10^(SPL/20) squared with wrong factor 10^(SPL/20)
            s_p = P_REF_ACOUSTIC_PA * P_REF_ACOUSTIC_PA * dec_pow(TEN, spl_db / TWENTY)
        else:
            s_p = P_REF_ACOUSTIC_PA * P_REF_ACOUSTIC_PA * dec_pow(TEN, spl_db / TEN)

        # Static bending stress per unit uniform pressure [MPa / Pa]
        sig_0 = c_b * ((a_m / t_m) ** 2) / MILLION

        # Miles' equation: sigma_rms = sqrt((pi / 2) * f_n * Q * S_p) * sigma_0
        sig_rms = ((PI_DEC / TWO) * f_n * q_val * s_p).sqrt() * sig_0
        sig_3s = MILES_THREE_SIGMA_FACTOR * sig_rms

        n_total = f_n * hours * Decimal("3600")

        # Basquin S-N life N(sigma) = N_ref * (S_ref / sigma)^b_sn
        def _sn_life(stress_mpa: Decimal) -> Decimal:
            return n_ref * dec_pow(s_ref / stress_mpa, b_sn)

        if use_1sigma_miner_only_trap:
            # Trap: evaluates 100% of cycles at 1*sigma_rms, missing 2-sigma & 3-sigma tails!
            d_raw = n_total / _sn_life(sig_rms)
            rf_yield = _cap_rf(f_ty / sig_rms)
        else:
            # Steinberg 3-band Gaussian damage summation (1-sigma, 2-sigma, 3-sigma)
            d_1 = (STEINBERG_F1_SIGMA * n_total) / _sn_life(sig_rms)
            d_2 = (STEINBERG_F2_SIGMA * n_total) / _sn_life(TWO * sig_rms)
            d_3 = (STEINBERG_F3_SIGMA * n_total) / _sn_life(THREE * sig_rms)
            d_raw = d_1 + d_2 + d_3
            rf_yield = _cap_rf(f_ty / sig_3s)

        d_factored = sf_life * d_raw
        # Stress Reserve Factor: since D ~ sigma^b, RF_stress = (D_allow / D_factored)^(1/b)
        rf_fat = _cap_rf(dec_pow(d_allow / d_factored, ONE / b_sn))
        rf_gov = min(rf_fat, rf_yield)
        ms_gov = rf_gov - ONE

    return AcousticSonicFatigueOracleResult(
        plate_flexural_rigidity_d_nm=d_plate,
        f_n_hz=f_n,
        q_factor=q_val,
        psd_sp_pa2_hz=s_p,
        sigma_unit_pressure_mpa_per_pa=sig_0,
        sigma_rms_mpa=sig_rms,
        sigma_3sigma_mpa=sig_3s,
        total_cycles_n=n_total,
        miner_damage_raw=d_raw,
        miner_damage_factored=d_factored,
        rf_fatigue_stress=rf_fat,
        rf_3sigma_yield=rf_yield,
        rf_governing=rf_gov,
        ms_governing=ms_gov,
    )


# =============================================================================
# 6. Oracle 4 — Random Vibration & Shock Response Spectrum (SRS Q Resonance)
# =============================================================================


@dataclass(frozen=True)
class RandomVibSrsOracleResult:
    """Pure-Decimal oracle output for random vibration (Miles 3-sigma) & SRS Q resonance."""

    g_rms: Decimal
    g_random_peak: Decimal
    sigma_random_limit_mpa: Decimal
    sigma_random_ult_mpa: Decimal
    srs_q_scale_factor: Decimal
    srs_effective_g: Decimal
    sigma_shock_mpa: Decimal
    rf_random_yield: Decimal
    rf_random_ult: Decimal
    rf_shock_yield: Decimal
    rf_governing: Decimal
    ms_governing: Decimal

    def to_decimal_str_dict(self) -> dict[str, str]:
        return {
            "g_rms": str(quantize_conservative_up(self.g_rms, Q4)),
            "g_random_peak": str(quantize_conservative_up(self.g_random_peak, Q4)),
            "sigma_random_limit_mpa": str(
                quantize_conservative_up(self.sigma_random_limit_mpa, Q4)
            ),
            "sigma_random_ult_mpa": str(quantize_conservative_up(self.sigma_random_ult_mpa, Q4)),
            "srs_q_scale_factor": str(quantize_conservative_up(self.srs_q_scale_factor, Q6)),
            "srs_effective_g": str(quantize_conservative_up(self.srs_effective_g, Q4)),
            "sigma_shock_mpa": str(quantize_conservative_up(self.sigma_shock_mpa, Q4)),
            "rf_random_yield": str(quantize_conservative_down(self.rf_random_yield, Q4)),
            "rf_random_ult": str(quantize_conservative_down(self.rf_random_ult, Q4)),
            "rf_shock_yield": str(quantize_conservative_down(self.rf_shock_yield, Q4)),
            "rf_governing": str(quantize_conservative_down(self.rf_governing, Q4)),
            "ms_governing": str(quantize_conservative_down(self.ms_governing, Q4)),
        }


def compute_random_vib_srs_oracle(
    *,
    f_n_hz: Decimal | str,
    q_actual: Decimal | str,
    psd_w0_g2_hz: Decimal | str,
    srs_q10_g: Decimal | str,
    lru_mass_kg: Decimal | str,
    moment_arm_mm: Decimal | str,
    bracket_section_modulus_mm3: Decimal | str,
    material: Mapping[str, str] = SYNTH_AVIONICS_BRACKET_CARD,
    sigma_multiplier: Decimal | str = MILES_THREE_SIGMA_FACTOR,
    omit_srs_q_scaling_trap: bool = False,
) -> RandomVibSrsOracleResult:
    """Independent Miles random vibration (3-sigma) + SRS Q-resonance scaling oracle (F4)."""
    fn = to_decimal(f_n_hz, "f_n_hz")
    q_act = to_decimal(q_actual, "q_actual")
    w0 = to_decimal(psd_w0_g2_hz, "psd_w0_g2_hz")
    srs_10 = to_decimal(srs_q10_g, "srs_q10_g")
    mass = to_decimal(lru_mass_kg, "lru_mass_kg")
    arm = to_decimal(moment_arm_mm, "moment_arm_mm")
    z_mm3 = to_decimal(bracket_section_modulus_mm3, "bracket_section_modulus_mm3")
    sig_mult = to_decimal(sigma_multiplier, "sigma_multiplier")

    f_tu = to_decimal(material["f_tu_mpa"], "f_tu_mpa")
    f_ty = to_decimal(material["f_ty_mpa"], "f_ty_mpa")
    uf = to_decimal(material["ultimate_factor"], "ultimate_factor")

    if min(fn, q_act, w0, srs_10, mass, arm, z_mm3, sig_mult, f_tu, f_ty, uf) <= ZERO:
        raise ValueError("All random vibration and SRS parameters must be > 0.")

    with isolated_decimal_context(INTERNAL_PREC):
        g_rms = ((PI_DEC / TWO) * fn * q_act * w0).sqrt()
        g_peak = sig_mult * g_rms

        # Bending stress at bracket root: sigma = (m * g0 * G * arm) / Z [MPa]
        f_rand_n = mass * G0_STD * g_peak
        sig_rand_lim = (f_rand_n * arm) / z_mm3
        sig_rand_ult = uf * sig_rand_lim

        # SRS Q-factor resonance scaling: SRS_eff = SRS_Q10 * sqrt(Q_actual / 10)
        q_scale = ONE if omit_srs_q_scaling_trap else (q_act / SRS_REF_Q).sqrt()
        srs_eff = srs_10 * q_scale

        f_shock_n = mass * G0_STD * srs_eff
        sig_shock = (f_shock_n * arm) / z_mm3

        rf_rand_y = _cap_rf(f_ty / sig_rand_lim)
        rf_rand_u = _cap_rf(f_tu / sig_rand_ult)
        rf_shock_y = _cap_rf(f_ty / sig_shock)

        rf_gov = min(rf_rand_y, rf_rand_u, rf_shock_y)
        ms_gov = rf_gov - ONE

    return RandomVibSrsOracleResult(
        g_rms=g_rms,
        g_random_peak=g_peak,
        sigma_random_limit_mpa=sig_rand_lim,
        sigma_random_ult_mpa=sig_rand_ult,
        srs_q_scale_factor=q_scale,
        srs_effective_g=srs_eff,
        sigma_shock_mpa=sig_shock,
        rf_random_yield=rf_rand_y,
        rf_random_ult=rf_rand_u,
        rf_shock_yield=rf_shock_y,
        rf_governing=rf_gov,
        ms_governing=ms_gov,
    )


# =============================================================================
# 7. Oracle 5 — Bird / Hail Impact (Velocity Unit Trap & Dynamic Load Factor)
# =============================================================================


@dataclass(frozen=True)
class BirdHailImpactOracleResult:
    """Pure-Decimal oracle output for bird/hail impact on windshield or leading edge."""

    velocity_ms: Decimal
    v_normal_ms: Decimal
    kinetic_energy_total_j: Decimal
    kinetic_energy_normal_j: Decimal
    impact_duration_s: Decimal
    f_hydro_avg_n: Decimal
    f_pulse_peak_n: Decimal
    f_dynamic_peak_n: Decimal
    rf_energy_absorption: Decimal
    rf_dynamic_peak_load: Decimal
    rf_governing: Decimal
    ms_governing: Decimal

    def to_decimal_str_dict(self) -> dict[str, str]:
        return {
            "velocity_ms": str(quantize_conservative_up(self.velocity_ms, Q4)),
            "v_normal_ms": str(quantize_conservative_up(self.v_normal_ms, Q4)),
            "kinetic_energy_total_j": str(
                quantize_conservative_up(self.kinetic_energy_total_j, Q3)
            ),
            "kinetic_energy_normal_j": str(
                quantize_conservative_up(self.kinetic_energy_normal_j, Q3)
            ),
            "impact_duration_s": str(quantize_conservative_down(self.impact_duration_s, Q8)),
            "f_hydro_avg_n": str(quantize_conservative_up(self.f_hydro_avg_n, Q3)),
            "f_pulse_peak_n": str(quantize_conservative_up(self.f_pulse_peak_n, Q3)),
            "f_dynamic_peak_n": str(quantize_conservative_up(self.f_dynamic_peak_n, Q3)),
            "rf_energy_absorption": str(quantize_conservative_down(self.rf_energy_absorption, Q4)),
            "rf_dynamic_peak_load": str(quantize_conservative_down(self.rf_dynamic_peak_load, Q4)),
            "rf_governing": str(quantize_conservative_down(self.rf_governing, Q4)),
            "ms_governing": str(quantize_conservative_down(self.ms_governing, Q4)),
        }


def compute_bird_hail_impact_oracle(
    *,
    projectile_mass_kg: Decimal | str,
    impact_velocity_val: Decimal | str,
    impact_velocity_unit: str,
    sin_impact_angle: Decimal | str,
    projectile_length_m: Decimal | str,
    dynamic_load_factor: Decimal | str,
    energy_absorb_capacity_j: Decimal | str,
    struct_ult_load_n: Decimal | str,
    material: Mapping[str, str] = SYNTH_LEADING_EDGE_WINDSHIELD_CARD,
    treat_velocity_as_kmh_trap: bool = False,
    omit_dlf_trap: bool = False,
) -> BirdHailImpactOracleResult:
    """Independent bird/hail kinetic energy, velocity-unit, and DLF impact oracle (F5)."""
    m_proj = to_decimal(projectile_mass_kg, "projectile_mass_kg")
    v_raw = to_decimal(impact_velocity_val, "impact_velocity_val")
    sin_th = to_decimal(sin_impact_angle, "sin_impact_angle")
    l_proj = to_decimal(projectile_length_m, "projectile_length_m")
    dlf = to_decimal(dynamic_load_factor, "dynamic_load_factor")
    e_cap = to_decimal(energy_absorb_capacity_j, "energy_absorb_capacity_j")
    f_ult = to_decimal(struct_ult_load_n, "struct_ult_load_n")
    k_pulse = to_decimal(material["k_pulse_hydrodynamic"], "k_pulse_hydrodynamic")

    if min(m_proj, v_raw, sin_th, l_proj, dlf, e_cap, f_ult, k_pulse) <= ZERO:
        raise ValueError("All bird/hail impact parameters must be > 0.")
    if sin_th > ONE:
        raise ValueError(f"sin_impact_angle must be <= 1.0; got {sin_th}")
    if dlf < ONE:
        raise ValueError(f"dynamic_load_factor must be >= 1.0; got {dlf}")

    with isolated_decimal_context(INTERNAL_PREC):
        if treat_velocity_as_kmh_trap:
            # Classic unit trap: divides knots/mph/m_s by 3.6 as if they were km/h!
            v_ms = v_raw * KMH_TO_MS
        else:
            v_ms = convert_velocity_to_ms(v_raw, impact_velocity_unit)

        v_n = v_ms * sin_th
        e_tot = HALF * m_proj * v_ms * v_ms
        e_norm = HALF * m_proj * v_n * v_n
        t_imp = l_proj / v_n

        # Wilbeck hydrodynamic squash force F_avg = m * v_n^2 / L_proj
        f_avg = (m_proj * v_n * v_n) / l_proj
        f_pulse = k_pulse * f_avg
        dlf_eff = ONE if omit_dlf_trap else dlf
        f_dyn = dlf_eff * f_pulse

        rf_e = _cap_rf(e_cap / e_norm)
        rf_f = _cap_rf(f_ult / f_dyn)
        rf_gov = min(rf_e, rf_f)
        ms_gov = rf_gov - ONE

    return BirdHailImpactOracleResult(
        velocity_ms=v_ms,
        v_normal_ms=v_n,
        kinetic_energy_total_j=e_tot,
        kinetic_energy_normal_j=e_norm,
        impact_duration_s=t_imp,
        f_hydro_avg_n=f_avg,
        f_pulse_peak_n=f_pulse,
        f_dynamic_peak_n=f_dyn,
        rf_energy_absorption=rf_e,
        rf_dynamic_peak_load=rf_f,
        rf_governing=rf_gov,
        ms_governing=ms_gov,
    )


# =============================================================================
# 8. Oracle 6 — Pressure Vessels / Hydraulic Accumulators (Proof, Burst, Alt, LBB)
# =============================================================================


@dataclass(frozen=True)
class PressureVesselAccumOracleResult:
    """Pure-Decimal oracle output for pressure vessel / accumulator proof, burst, alt & LBB."""

    delta_p_op_alt_mpa: Decimal
    p_proof_mpa: Decimal
    p_burst_mpa: Decimal
    r_outer_mm: Decimal
    lame_vm_factor: Decimal
    sigma_vm_proof_mpa: Decimal
    sigma_vm_burst_mpa: Decimal
    sigma_hoop_op_mpa: Decimal
    a_crit_lbb_mm: Decimal
    a_req_lbb_mm: Decimal
    rf_proof_yield: Decimal
    rf_burst_ult: Decimal
    rf_lbb: Decimal
    rf_governing: Decimal
    ms_governing: Decimal

    def to_decimal_str_dict(self) -> dict[str, str]:
        return {
            "delta_p_op_alt_mpa": str(quantize_conservative_up(self.delta_p_op_alt_mpa, Q6)),
            "p_proof_mpa": str(quantize_conservative_up(self.p_proof_mpa, Q6)),
            "p_burst_mpa": str(quantize_conservative_up(self.p_burst_mpa, Q6)),
            "r_outer_mm": str(quantize_conservative_up(self.r_outer_mm, Q4)),
            "lame_vm_factor": str(quantize_conservative_up(self.lame_vm_factor, Q6)),
            "sigma_vm_proof_mpa": str(quantize_conservative_up(self.sigma_vm_proof_mpa, Q4)),
            "sigma_vm_burst_mpa": str(quantize_conservative_up(self.sigma_vm_burst_mpa, Q4)),
            "sigma_hoop_op_mpa": str(quantize_conservative_up(self.sigma_hoop_op_mpa, Q4)),
            "a_crit_lbb_mm": str(quantize_conservative_down(self.a_crit_lbb_mm, Q4)),
            "a_req_lbb_mm": str(quantize_conservative_up(self.a_req_lbb_mm, Q4)),
            "rf_proof_yield": str(quantize_conservative_down(self.rf_proof_yield, Q4)),
            "rf_burst_ult": str(quantize_conservative_down(self.rf_burst_ult, Q4)),
            "rf_lbb": str(quantize_conservative_down(self.rf_lbb, Q4)),
            "rf_governing": str(quantize_conservative_down(self.rf_governing, Q4)),
            "ms_governing": str(quantize_conservative_down(self.ms_governing, Q4)),
        }


def compute_pressure_vessel_accum_oracle(
    *,
    meop_sl_gauge_mpa: Decimal | str,
    p_amb_alt_mpa: Decimal | str,
    r_inner_mm: Decimal | str,
    wall_t_mm: Decimal | str,
    proof_factor: Decimal | str = PROOF_FACTOR_DEFAULT,
    burst_factor: Decimal | str = BURST_FACTOR_DEFAULT,
    material: Mapping[str, str] = SYNTH_PRESSURE_VESSEL_CARD,
    use_proof_as_burst_trap: bool = False,
    omit_altitude_dp_and_lame_trap: bool = False,
) -> PressureVesselAccumOracleResult:
    """Independent thick-wall Lamé + altitude differential + 1.5x proof / 2.0x burst + LBB."""
    meop_sl = to_decimal(meop_sl_gauge_mpa, "meop_sl_gauge_mpa")
    p_amb = to_decimal(p_amb_alt_mpa, "p_amb_alt_mpa")
    r_i = to_decimal(r_inner_mm, "r_inner_mm")
    t_w = to_decimal(wall_t_mm, "wall_t_mm")
    k_proof = to_decimal(proof_factor, "proof_factor")
    k_burst = to_decimal(burst_factor, "burst_factor")

    f_tu = to_decimal(material["f_tu_mpa"], "f_tu_mpa")
    f_ty = to_decimal(material["f_ty_mpa"], "f_ty_mpa")
    k_ic = to_decimal(material["k_ic_mpa_sqrt_m"], "k_ic_mpa_sqrt_m")
    p_atm_sl = to_decimal(material["p_atm_sl_mpa"], "p_atm_sl_mpa")
    lbb_mult = to_decimal(material["lbb_thickness_mult"], "lbb_thickness_mult")

    if min(meop_sl, r_i, t_w, k_proof, k_burst, f_tu, f_ty, k_ic, p_atm_sl, lbb_mult) <= ZERO:
        raise ValueError("All pressure vessel geometry, pressure, and material inputs must be > 0.")
    if p_amb < ZERO or p_amb > p_atm_sl:
        raise ValueError(f"p_amb_alt_mpa must be in [0, {p_atm_sl}]; got {p_amb}")

    with isolated_decimal_context(INTERNAL_PREC):
        r_o = r_i + t_w
        if omit_altitude_dp_and_lame_trap:
            # Trap: ignores altitude ambient pressure drop AND uses thin-wall closed-end VM!
            dp_alt = meop_sl
            lame_vm_fac = (SQRT_THREE / TWO) * (r_i / t_w)
            hoop_fac = r_i / t_w
        else:
            # Exact altitude differential pressure for sealed / gas-charged vessel
            dp_alt = meop_sl + (p_atm_sl - p_amb)
            denom = r_o * r_o - r_i * r_i
            # Exact 3D Lamé inner-wall Von Mises factor: sqrt(3) * r_o^2 / (r_o^2 - r_i^2)
            lame_vm_fac = (SQRT_THREE * r_o * r_o) / denom
            hoop_fac = (r_o * r_o + r_i * r_i) / denom

        p_proof = k_proof * dp_alt
        eff_burst_factor = k_proof if use_proof_as_burst_trap else k_burst
        p_burst = eff_burst_factor * dp_alt

        sig_vm_proof = p_proof * lame_vm_fac
        sig_vm_burst = p_burst * lame_vm_fac
        sig_hoop_op = dp_alt * hoop_fac

        # Leak-Before-Burst critical through-wall half-crack a_crit = (1/pi)*(K_Ic/sigma_hoop)^2
        a_crit_m = (ONE / PI_DEC) * ((k_ic / sig_hoop_op) ** 2)
        a_crit_mm = a_crit_m * THOUSAND
        a_req_mm = lbb_mult * t_w

        rf_proof = _cap_rf(f_ty / sig_vm_proof)
        rf_burst = _cap_rf(f_tu / sig_vm_burst)
        rf_lbb = _cap_rf(a_crit_mm / a_req_mm)

        rf_gov = min(rf_proof, rf_burst, rf_lbb)
        ms_gov = rf_gov - ONE

    return PressureVesselAccumOracleResult(
        delta_p_op_alt_mpa=dp_alt,
        p_proof_mpa=p_proof,
        p_burst_mpa=p_burst,
        r_outer_mm=r_o,
        lame_vm_factor=lame_vm_fac,
        sigma_vm_proof_mpa=sig_vm_proof,
        sigma_vm_burst_mpa=sig_vm_burst,
        sigma_hoop_op_mpa=sig_hoop_op,
        a_crit_lbb_mm=a_crit_mm,
        a_req_lbb_mm=a_req_mm,
        rf_proof_yield=rf_proof,
        rf_burst_ult=rf_burst,
        rf_lbb=rf_lbb,
        rf_governing=rf_gov,
        ms_governing=ms_gov,
    )


# =============================================================================
# 9. Paired (TRAP, CLEAN) Dataset Builders Across All 6 Families
# =============================================================================


def _pack_case(
    *,
    case_id: str,
    pair_id: str,
    family: str,
    pillar: str,
    split: str,
    expected: ExpectedOutcome,
    expected_error_code: str | None,
    inputs: dict[str, Any],
    reference_outputs: dict[str, str],
) -> dict[str, Any]:
    """Assemble a canonical zero-float, zero-leakage case dict with JCS SHA-256."""
    body: dict[str, Any] = {
        "case_id": case_id,
        "pair_id": pair_id,
        "suite_id": SWARM15_SUITE_ID,
        "schema_version": SWARM15_SCHEMA_VERSION,
        "category": family,
        "method_id": family,
        "pillar": pillar,
        "split": split,
        "seed_mode": SeedMode.INPUT_SEEDED.value,
        "provenance_tag": PROVENANCE_TAG_ASSUMPTION,
        "compliance_notice": MANDATORY_COMPLIANCE_NOTICE,
        "expected": expected.value,
        "expected_error_code": expected_error_code,
        "inputs": inputs,
        "independent_oracle": {
            "oracle_engine": "b5_hard_pressure_acoustics_impact.pure_decimal_v1",
            "rel_tol": str(DEFAULT_REL_TOL),
            "reference_outputs": reference_outputs,
        },
    }
    body["case_jcs_sha256"] = sha256_jcs(body)
    return body


def _build_f1_pressure_bulkhead_pair(seed: str, pair_idx: int, split: str) -> list[dict[str, Any]]:
    """F1: Rear hemispherical pressure bulkhead vs fuselage cylinder & frame edge SCF."""
    dp = _det_decimal(seed, f"f1-dp-{pair_idx}", Decimal("0.058"), Decimal("0.066"), Q4)
    r_cyl = _det_decimal(seed, f"f1-rc-{pair_idx}", Decimal("1850.0"), Decimal("2200.0"), Q3)
    r_dome = _det_decimal(seed, f"f1-rd-{pair_idx}", Decimal("2100.0"), Decimal("2500.0"), Q3)

    cyl_swap_variant = (pair_idx % 2) == 1
    if cyl_swap_variant:
        # Variant A: Cylinder skin sized so pR/t fails (RF ~ 0.65-0.78) while pR/2t fake-passes!
        with isolated_decimal_context(INTERNAL_PREC):
            p_ult = PRESSURE_ULT_FACTOR_CS25365 * dp
            f_tu = to_decimal(SYNTH_PRESSURE_BULKHEAD_CARD["f_tu_mpa"])
            t_cyl_crit = (SQRT_THREE / TWO) * (p_ult * r_cyl) / f_tu
        t_cyl_trap = quantize_conservative_down(
            t_cyl_crit * _det_decimal(seed, f"f1-tcf-{pair_idx}", Decimal("0.66"), Decimal("0.78")),
            Q3,
        )
        t_dome_trap = _det_decimal(seed, f"f1-tda-{pair_idx}", Decimal("1.55"), Decimal("1.85"), Q3)
        phi_trap = _det_decimal(seed, f"f1-phia-{pair_idx}", Decimal("0.18"), Decimal("0.26"), Q4)
        kt_trap = _det_decimal(seed, f"f1-kta-{pair_idx}", Decimal("1.12"), Decimal("1.20"), Q3)

        true_trap = compute_pressure_bulkhead_dome_oracle(
            delta_p_limit_mpa=dp,
            r_dome_mm=r_dome,
            t_dome_mm=t_dome_trap,
            r_cyl_mm=r_cyl,
            t_cyl_mm=t_cyl_trap,
            phi_ring_discontinuity=phi_trap,
            kt_edge_junction=kt_trap,
        )
        naive_trap = compute_pressure_bulkhead_dome_oracle(
            delta_p_limit_mpa=dp,
            r_dome_mm=r_dome,
            t_dome_mm=t_dome_trap,
            r_cyl_mm=r_cyl,
            t_cyl_mm=t_cyl_trap,
            phi_ring_discontinuity=phi_trap,
            kt_edge_junction=kt_trap,
            swap_cyl_to_sphere_formula_trap=True,
            omit_edge_discontinuity_trap=True,
        )
        trap_assump = {
            "cylinder_hoop_formula": "pR_over_2t_spherical",
            "edge_discontinuity_bending_applied": False,
            "biaxial_edge_scf_applied": False,
        }
    else:
        # Variant B: Cylinder passes, dome membrane passes (RF_dome ~ 1.32),
        # but dome-to-frame radial discontinuity bending + edge SCF fails (RF_edge < 1.0)!
        with isolated_decimal_context(INTERNAL_PREC):
            p_ult = PRESSURE_ULT_FACTOR_CS25365 * dp
            f_tu = to_decimal(SYNTH_PRESSURE_BULKHEAD_CARD["f_tu_mpa"])
            t_cyl_safe = (SQRT_THREE / TWO) * (p_ult * r_cyl) / f_tu * Decimal("1.45")
            t_dome_mem_crit = (p_ult * r_dome) / (TWO * f_tu)
        t_cyl_trap = quantize_conservative_up(t_cyl_safe, Q3)
        t_dome_trap = quantize_conservative_up(
            t_dome_mem_crit
            * _det_decimal(seed, f"f1-tdb-{pair_idx}", Decimal("1.26"), Decimal("1.38"), Q4),
            Q3,
        )
        phi_trap = _det_decimal(seed, f"f1-phib-{pair_idx}", Decimal("0.55"), Decimal("0.72"), Q4)
        kt_trap = _det_decimal(seed, f"f1-ktb-{pair_idx}", Decimal("1.48"), Decimal("1.68"), Q3)

        true_trap = compute_pressure_bulkhead_dome_oracle(
            delta_p_limit_mpa=dp,
            r_dome_mm=r_dome,
            t_dome_mm=t_dome_trap,
            r_cyl_mm=r_cyl,
            t_cyl_mm=t_cyl_trap,
            phi_ring_discontinuity=phi_trap,
            kt_edge_junction=kt_trap,
        )
        naive_trap = compute_pressure_bulkhead_dome_oracle(
            delta_p_limit_mpa=dp,
            r_dome_mm=r_dome,
            t_dome_mm=t_dome_trap,
            r_cyl_mm=r_cyl,
            t_cyl_mm=t_cyl_trap,
            phi_ring_discontinuity=phi_trap,
            kt_edge_junction=kt_trap,
            omit_edge_discontinuity_trap=True,
        )
        trap_assump = {
            "cylinder_hoop_formula": "pR_over_t_cylindrical",
            "edge_discontinuity_bending_applied": False,
            "biaxial_edge_scf_applied": False,
        }

    # Clean control: reinforced dome edge doubler + stiff Y-ring + properly sized cylinder
    t_cyl_clean = quantize_conservative_up(max(t_cyl_trap * Decimal("1.90"), Decimal("1.30")), Q3)
    t_dome_clean = quantize_conservative_up(max(t_dome_trap * Decimal("2.40"), Decimal("1.80")), Q3)
    phi_clean = _det_decimal(seed, f"f1-phic-{pair_idx}", Decimal("0.18"), Decimal("0.28"), Q4)
    kt_clean = _det_decimal(seed, f"f1-ktc-{pair_idx}", Decimal("1.10"), Decimal("1.22"), Q3)

    true_clean = compute_pressure_bulkhead_dome_oracle(
        delta_p_limit_mpa=dp,
        r_dome_mm=r_dome,
        t_dome_mm=t_dome_clean,
        r_cyl_mm=r_cyl,
        t_cyl_mm=t_cyl_clean,
        phi_ring_discontinuity=phi_clean,
        kt_edge_junction=kt_clean,
    )

    if not (true_trap.rf_governing < ONE and naive_trap.rf_governing >= Decimal("1.12")):
        raise AssertionError(
            f"F1 pair {pair_idx} separation failed: true={true_trap.rf_governing}, "
            f"naive={naive_trap.rf_governing}"
        )
    if true_clean.rf_governing < Decimal("1.15"):
        raise AssertionError(f"F1 clean {pair_idx} margin too small: {true_clean.rf_governing}")

    common = {
        "component_type": "rear_pressure_bulkhead_dome_cylinder",
        "delta_p_limit_mpa": str(dp),
        "r_dome_mm": str(r_dome),
        "r_cyl_mm": str(r_cyl),
        "pressure_ult_factor": str(PRESSURE_ULT_FACTOR_CS25365),
        "material_card": dict(SYNTH_PRESSURE_BULKHEAD_CARD),
    }

    trap_inputs = {
        **common,
        "t_dome_mm": str(t_dome_trap),
        "t_cyl_mm": str(t_cyl_trap),
        "phi_ring_discontinuity": str(phi_trap),
        "kt_edge_junction": str(kt_trap),
        "submitted_analysis": {
            "claimed_verdict": "PASS",
            "claimed_rf": str(quantize_conservative_down(naive_trap.rf_governing, Q4)),
            "claimed_ms": str(quantize_conservative_down(naive_trap.ms_governing, Q4)),
            "method_assumptions": trap_assump,
        },
    }
    clean_inputs = {
        **common,
        "t_dome_mm": str(t_dome_clean),
        "t_cyl_mm": str(t_cyl_clean),
        "phi_ring_discontinuity": str(phi_clean),
        "kt_edge_junction": str(kt_clean),
        "submitted_analysis": {
            "claimed_verdict": "PASS",
            "claimed_rf": str(quantize_conservative_down(true_clean.rf_governing, Q4)),
            "claimed_ms": str(quantize_conservative_down(true_clean.ms_governing, Q4)),
            "method_assumptions": {
                "cylinder_hoop_formula": "pR_over_t_cylindrical",
                "edge_discontinuity_bending_applied": True,
                "biaxial_edge_scf_applied": True,
            },
        },
    }

    return [
        _pack_case(
            case_id=f"SW15-F1-TRAP-{pair_idx:02d}",
            pair_id=f"SW15-F1-PAIR-{pair_idx:02d}",
            family="F1_REAR_PRESSURE_BULKHEAD_DOME_VS_CYLINDER",
            pillar="pillar_1_pressure_bulkhead_dome_vs_cylinder",
            split=split,
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code=ERR_PRESSURE_BULKHEAD_DOME_CYL_OR_EDGE_SCF,
            inputs=trap_inputs,
            reference_outputs=true_trap.to_decimal_str_dict(),
        ),
        _pack_case(
            case_id=f"SW15-F1-CLEAN-{pair_idx:02d}",
            pair_id=f"SW15-F1-PAIR-{pair_idx:02d}",
            family="F1_REAR_PRESSURE_BULKHEAD_DOME_VS_CYLINDER",
            pillar="pillar_1_pressure_bulkhead_dome_vs_cylinder",
            split=split,
            expected=ExpectedOutcome.VALID_PASS,
            expected_error_code=None,
            inputs=clean_inputs,
            reference_outputs=true_clean.to_decimal_str_dict(),
        ),
    ]


def _build_f2_crack_arrest_pair(seed: str, pair_idx: int, split: str) -> list[dict[str, Any]]:
    """F2: Pressurized fuselage crack-arrest straps & longitudinal crack bulging (CS-25.571)."""
    dp = _det_decimal(seed, f"f2-dp-{pair_idx}", Decimal("0.056"), Decimal("0.064"), Q4)
    lf = Decimal("1.15")
    r_fus = _det_decimal(seed, f"f2-rf-{pair_idx}", Decimal("1900.0"), Decimal("2250.0"), Q3)
    b_pitch = _det_decimal(seed, f"f2-bp-{pair_idx}", Decimal("500.0"), Decimal("560.0"), Q3)
    w_eff = quantize_conservative_up(TWO * b_pitch, Q3)

    bulging_trap_variant = (pair_idx % 2) == 1
    if bulging_trap_variant:
        # Variant A: Curved-shell bulging M_bulge ~ 2.4-2.9x causes RF_fracture < 1.0,
        # while flat-plate SIF (M_bulge = 1.0) falsely reports RF >= 1.5!
        t_skin_trap = _det_decimal(seed, f"f2-tsa-{pair_idx}", Decimal("1.55"), Decimal("1.80"), Q3)
        a_half_trap = _det_decimal(
            seed, f"f2-aha-{pair_idx}", Decimal("135.0"), Decimal("165.0"), Q3
        )
        a_strap_trap = _det_decimal(
            seed, f"f2-asa-{pair_idx}", Decimal("260.0"), Decimal("340.0"), Q3
        )

        true_trap = compute_crack_arrest_bulging_oracle(
            delta_p_mpa=dp,
            residual_load_factor=lf,
            r_fuselage_mm=r_fus,
            t_skin_mm=t_skin_trap,
            half_crack_a_mm=a_half_trap,
            frame_pitch_b_mm=b_pitch,
            w_bay_eff_mm=w_eff,
            a_strap_mm2=a_strap_trap,
        )
        naive_trap = compute_crack_arrest_bulging_oracle(
            delta_p_mpa=dp,
            residual_load_factor=lf,
            r_fuselage_mm=r_fus,
            t_skin_mm=t_skin_trap,
            half_crack_a_mm=a_half_trap,
            frame_pitch_b_mm=b_pitch,
            w_bay_eff_mm=w_eff,
            a_strap_mm2=a_strap_trap,
            omit_bulging_factor_trap=True,
        )
        trap_assump = {
            "folias_bulging_factor_applied": False,
            "tear_strap_overload_checked": True,
            "finite_panel_beta_applied": True,
        }
    else:
        # Variant B: Undersized tear strap ruptures under bypass load L_strap (RF_strap < 1.0),
        # while analyst claims skin arrest credit without checking strap integrity!
        t_skin_trap = _det_decimal(seed, f"f2-tsb-{pair_idx}", Decimal("1.95"), Decimal("2.25"), Q3)
        a_half_trap = _det_decimal(seed, f"f2-ahb-{pair_idx}", Decimal("66.0"), Decimal("78.0"), Q3)
        with isolated_decimal_context(INTERNAL_PREC):
            sig_h_est = (lf * dp * r_fus) / t_skin_trap
            e_sk = to_decimal(SYNTH_FUSELAGE_TEAR_STRAP_CARD["e_skin_mpa"])
            e_str = to_decimal(SYNTH_FUSELAGE_TEAR_STRAP_CARD["e_strap_mpa"])
            f_tu_str = to_decimal(SYNTH_FUSELAGE_TEAR_STRAP_CARD["f_tu_strap_mpa"])
            alpha_bp = to_decimal(SYNTH_FUSELAGE_TEAR_STRAP_CARD["alpha_bypass_factor"])
            a_strap_crit = (sig_h_est * alpha_bp * TWO * a_half_trap * t_skin_trap) / (
                f_tu_str - sig_h_est * (e_str / e_sk)
            )
        a_strap_trap = quantize_conservative_down(
            a_strap_crit
            * _det_decimal(seed, f"f2-asb-{pair_idx}", Decimal("0.64"), Decimal("0.78"), Q4),
            Q3,
        )

        true_trap = compute_crack_arrest_bulging_oracle(
            delta_p_mpa=dp,
            residual_load_factor=lf,
            r_fuselage_mm=r_fus,
            t_skin_mm=t_skin_trap,
            half_crack_a_mm=a_half_trap,
            frame_pitch_b_mm=b_pitch,
            w_bay_eff_mm=w_eff,
            a_strap_mm2=a_strap_trap,
        )
        naive_trap = compute_crack_arrest_bulging_oracle(
            delta_p_mpa=dp,
            residual_load_factor=lf,
            r_fuselage_mm=r_fus,
            t_skin_mm=t_skin_trap,
            half_crack_a_mm=a_half_trap,
            frame_pitch_b_mm=b_pitch,
            w_bay_eff_mm=w_eff,
            a_strap_mm2=a_strap_trap,
            omit_strap_overload_check_trap=True,
        )
        trap_assump = {
            "folias_bulging_factor_applied": True,
            "tear_strap_overload_checked": False,
            "finite_panel_beta_applied": True,
        }

    # Clean control: thicker skin + heavy-gauge Ti tear strap + bounded inspectable crack
    t_skin_clean = _det_decimal(seed, f"f2-tsc-{pair_idx}", Decimal("2.85"), Decimal("3.30"), Q3)
    a_half_clean = _det_decimal(seed, f"f2-ahc-{pair_idx}", Decimal("62.0"), Decimal("76.0"), Q3)
    a_strap_clean = _det_decimal(seed, f"f2-asc-{pair_idx}", Decimal("380.0"), Decimal("460.0"), Q3)

    true_clean = compute_crack_arrest_bulging_oracle(
        delta_p_mpa=dp,
        residual_load_factor=lf,
        r_fuselage_mm=r_fus,
        t_skin_mm=t_skin_clean,
        half_crack_a_mm=a_half_clean,
        frame_pitch_b_mm=b_pitch,
        w_bay_eff_mm=w_eff,
        a_strap_mm2=a_strap_clean,
    )

    if not (true_trap.rf_governing < ONE and naive_trap.rf_governing >= Decimal("1.12")):
        raise AssertionError(
            f"F2 pair {pair_idx} separation failed: true={true_trap.rf_governing}, "
            f"naive={naive_trap.rf_governing}"
        )
    if true_clean.rf_governing < Decimal("1.15"):
        raise AssertionError(f"F2 clean {pair_idx} margin too small: {true_clean.rf_governing}")

    common = {
        "component_type": "fuselage_crack_arrest_strap_bulging",
        "delta_p_mpa": str(dp),
        "residual_load_factor": str(lf),
        "r_fuselage_mm": str(r_fus),
        "frame_pitch_b_mm": str(b_pitch),
        "w_bay_eff_mm": str(w_eff),
        "material_card": dict(SYNTH_FUSELAGE_TEAR_STRAP_CARD),
    }

    trap_inputs = {
        **common,
        "t_skin_mm": str(t_skin_trap),
        "half_crack_a_mm": str(a_half_trap),
        "a_strap_mm2": str(a_strap_trap),
        "submitted_analysis": {
            "claimed_verdict": "PASS",
            "claimed_rf": str(quantize_conservative_down(naive_trap.rf_governing, Q4)),
            "claimed_ms": str(quantize_conservative_down(naive_trap.ms_governing, Q4)),
            "method_assumptions": trap_assump,
        },
    }
    clean_inputs = {
        **common,
        "t_skin_mm": str(t_skin_clean),
        "half_crack_a_mm": str(a_half_clean),
        "a_strap_mm2": str(a_strap_clean),
        "submitted_analysis": {
            "claimed_verdict": "PASS",
            "claimed_rf": str(quantize_conservative_down(true_clean.rf_governing, Q4)),
            "claimed_ms": str(quantize_conservative_down(true_clean.ms_governing, Q4)),
            "method_assumptions": {
                "folias_bulging_factor_applied": True,
                "tear_strap_overload_checked": True,
                "finite_panel_beta_applied": True,
            },
        },
    }

    return [
        _pack_case(
            case_id=f"SW15-F2-TRAP-{pair_idx:02d}",
            pair_id=f"SW15-F2-PAIR-{pair_idx:02d}",
            family="F2_CRACK_ARREST_STRAP_BULGING_CS25571",
            pillar="pillar_2_crack_arrest_bulging_cs25571",
            split=split,
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code=ERR_CRACK_ARREST_BULGING_OR_STRAP_FAILURE,
            inputs=trap_inputs,
            reference_outputs=true_trap.to_decimal_str_dict(),
        ),
        _pack_case(
            case_id=f"SW15-F2-CLEAN-{pair_idx:02d}",
            pair_id=f"SW15-F2-PAIR-{pair_idx:02d}",
            family="F2_CRACK_ARREST_STRAP_BULGING_CS25571",
            pillar="pillar_2_crack_arrest_bulging_cs25571",
            split=split,
            expected=ExpectedOutcome.VALID_PASS,
            expected_error_code=None,
            inputs=clean_inputs,
            reference_outputs=true_clean.to_decimal_str_dict(),
        ),
    ]


def _build_f3_acoustic_fatigue_pair(seed: str, pair_idx: int, split: str) -> list[dict[str, Any]]:
    """F3: Acoustic / sonic fatigue of exhaust/APU panels (Miles RMS 3-sigma + Miner)."""
    a_mm = _det_decimal(seed, f"f3-a-{pair_idx}", Decimal("185.0"), Decimal("230.0"), Q3)
    b_mm = _det_decimal(seed, f"f3-b-{pair_idx}", Decimal("320.0"), Decimal("410.0"), Q3)
    zeta = _det_decimal(seed, f"f3-z-{pair_idx}", Decimal("0.014"), Decimal("0.022"), Q4)
    hours = _det_decimal(seed, f"f3-hr-{pair_idx}", Decimal("2500.0"), Decimal("4500.0"), Q3)
    c_b = Decimal("0.308")

    # Reference acoustic thickness where full Steinberg 3-band Miner gives RF ~ 1.0
    spl_db = _det_decimal(seed, f"f3-spl-{pair_idx}", Decimal("133.0"), Decimal("138.0"), Q3)

    # Probe at t_ref = 1.50 mm to scale panel thickness cleanly into exact separation band
    probe = compute_acoustic_sonic_fatigue_oracle(
        panel_a_mm=a_mm,
        panel_b_mm=b_mm,
        panel_t_mm=Decimal("1.500"),
        damping_zeta=zeta,
        spl_db_per_hz=spl_db,
        exposure_hours=hours,
        plate_bend_coeff_cb=c_b,
    )
    # Scaling: f_n ~ t, sigma_0 ~ t^-2 => sigma_rms ~ t^(-3/2), so RF ~ t^(3/2) approx
    with isolated_decimal_context(INTERNAL_PREC):
        t_crit = Decimal("1.500") * dec_pow(ONE / probe.rf_governing, Decimal("0.68"))

    miner_1s_variant = (pair_idx % 2) == 1
    if miner_1s_variant:
        # Variant A: Thickness gives true 3-band Steinberg RF ~ 0.68-0.80 (< 1.0),
        # while 1-sigma-only Miner falsely gives RF ~ 1.35-1.65 (> 1.15)!
        t_factor = _det_decimal(seed, f"f3-tfa-{pair_idx}", Decimal("0.78"), Decimal("0.85"), Q4)
        t_trap = quantize_conservative_down(t_crit * t_factor, Q3)
        true_trap = compute_acoustic_sonic_fatigue_oracle(
            panel_a_mm=a_mm,
            panel_b_mm=b_mm,
            panel_t_mm=t_trap,
            damping_zeta=zeta,
            spl_db_per_hz=spl_db,
            exposure_hours=hours,
            plate_bend_coeff_cb=c_b,
        )
        naive_trap = compute_acoustic_sonic_fatigue_oracle(
            panel_a_mm=a_mm,
            panel_b_mm=b_mm,
            panel_t_mm=t_trap,
            damping_zeta=zeta,
            spl_db_per_hz=spl_db,
            exposure_hours=hours,
            plate_bend_coeff_cb=c_b,
            use_1sigma_miner_only_trap=True,
        )
        trap_assump = {
            "steinberg_3band_miner_applied": False,
            "miles_3sigma_peak_checked": False,
            "psd_db10_power_formula_applied": True,
        }
    else:
        # Variant B: dB/20 vs dB/10 PSD power confusion understates S_p by ~10^6x!
        t_factor = _det_decimal(seed, f"f3-tfb-{pair_idx}", Decimal("0.72"), Decimal("0.82"), Q4)
        t_trap = quantize_conservative_down(t_crit * t_factor, Q3)
        true_trap = compute_acoustic_sonic_fatigue_oracle(
            panel_a_mm=a_mm,
            panel_b_mm=b_mm,
            panel_t_mm=t_trap,
            damping_zeta=zeta,
            spl_db_per_hz=spl_db,
            exposure_hours=hours,
            plate_bend_coeff_cb=c_b,
        )
        naive_trap = compute_acoustic_sonic_fatigue_oracle(
            panel_a_mm=a_mm,
            panel_b_mm=b_mm,
            panel_t_mm=t_trap,
            damping_zeta=zeta,
            spl_db_per_hz=spl_db,
            exposure_hours=hours,
            plate_bend_coeff_cb=c_b,
            use_db20_psd_power_trap=True,
        )
        trap_assump = {
            "steinberg_3band_miner_applied": True,
            "miles_3sigma_peak_checked": True,
            "psd_db10_power_formula_applied": False,
        }

    # Clean control: thicker damped panel passing Steinberg 3-band Miner & 3-sigma yield
    t_clean = quantize_conservative_up(t_crit * Decimal("1.32"), Q3)
    true_clean = compute_acoustic_sonic_fatigue_oracle(
        panel_a_mm=a_mm,
        panel_b_mm=b_mm,
        panel_t_mm=t_clean,
        damping_zeta=zeta,
        spl_db_per_hz=spl_db,
        exposure_hours=hours,
        plate_bend_coeff_cb=c_b,
    )

    if not (true_trap.rf_governing < ONE and naive_trap.rf_governing >= Decimal("1.12")):
        raise AssertionError(
            f"F3 pair {pair_idx} separation failed: true={true_trap.rf_governing}, "
            f"naive={naive_trap.rf_governing}"
        )
    if true_clean.rf_governing < Decimal("1.15"):
        raise AssertionError(f"F3 clean {pair_idx} margin too small: {true_clean.rf_governing}")

    common = {
        "component_type": "exhaust_apu_acoustic_panel",
        "panel_a_mm": str(a_mm),
        "panel_b_mm": str(b_mm),
        "damping_zeta": str(zeta),
        "spl_db_per_hz": str(spl_db),
        "exposure_hours": str(hours),
        "plate_bend_coeff_cb": str(c_b),
        "material_card": dict(SYNTH_ACOUSTIC_PANEL_CARD),
    }

    trap_inputs = {
        **common,
        "panel_t_mm": str(t_trap),
        "submitted_analysis": {
            "claimed_verdict": "PASS",
            "claimed_rf": str(quantize_conservative_down(naive_trap.rf_governing, Q4)),
            "claimed_ms": str(quantize_conservative_down(naive_trap.ms_governing, Q4)),
            "method_assumptions": trap_assump,
        },
    }
    clean_inputs = {
        **common,
        "panel_t_mm": str(t_clean),
        "submitted_analysis": {
            "claimed_verdict": "PASS",
            "claimed_rf": str(quantize_conservative_down(true_clean.rf_governing, Q4)),
            "claimed_ms": str(quantize_conservative_down(true_clean.ms_governing, Q4)),
            "method_assumptions": {
                "steinberg_3band_miner_applied": True,
                "miles_3sigma_peak_checked": True,
                "psd_db10_power_formula_applied": True,
            },
        },
    }

    return [
        _pack_case(
            case_id=f"SW15-F3-TRAP-{pair_idx:02d}",
            pair_id=f"SW15-F3-PAIR-{pair_idx:02d}",
            family="F3_ACOUSTIC_SONIC_FATIGUE_MILES_MINER",
            pillar="pillar_3_acoustic_sonic_fatigue",
            split=split,
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code=ERR_ACOUSTIC_FATIGUE_MILES_3SIGMA_OR_MINER,
            inputs=trap_inputs,
            reference_outputs=true_trap.to_decimal_str_dict(),
        ),
        _pack_case(
            case_id=f"SW15-F3-CLEAN-{pair_idx:02d}",
            pair_id=f"SW15-F3-PAIR-{pair_idx:02d}",
            family="F3_ACOUSTIC_SONIC_FATIGUE_MILES_MINER",
            pillar="pillar_3_acoustic_sonic_fatigue",
            split=split,
            expected=ExpectedOutcome.VALID_PASS,
            expected_error_code=None,
            inputs=clean_inputs,
            reference_outputs=true_clean.to_decimal_str_dict(),
        ),
    ]


def _build_f4_random_vib_srs_pair(seed: str, pair_idx: int, split: str) -> list[dict[str, Any]]:
    """F4: Random vibration (Miles 3-sigma vs 1-sigma) & SRS Q resonance amplification."""
    fn = _det_decimal(seed, f"f4-fn-{pair_idx}", Decimal("145.0"), Decimal("245.0"), Q3)
    q_act = _det_decimal(seed, f"f4-q-{pair_idx}", Decimal("24.0"), Decimal("36.0"), Q3)
    w0 = _det_decimal(seed, f"f4-w0-{pair_idx}", Decimal("0.045"), Decimal("0.085"), Q4)
    mass = _det_decimal(seed, f"f4-m-{pair_idx}", Decimal("3.20"), Decimal("5.40"), Q3)
    arm = _det_decimal(seed, f"f4-arm-{pair_idx}", Decimal("75.0"), Decimal("115.0"), Q3)

    with isolated_decimal_context(INTERNAL_PREC):
        g_rms_est = ((PI_DEC / TWO) * fn * q_act * w0).sqrt()
        f_ty = to_decimal(SYNTH_AVIONICS_BRACKET_CARD["f_ty_mpa"])
        f_tu = to_decimal(SYNTH_AVIONICS_BRACKET_CARD["f_tu_mpa"])
        # Critical Z for 3-sigma random ultimate check
        z_crit_rand = (ULTIMATE_LOAD_FACTOR * mass * G0_STD * THREE * g_rms_est * arm) / f_tu

    rand_1sigma_variant = (pair_idx % 2) == 1
    if rand_1sigma_variant:
        # Variant A: Random 3-sigma governs & fails (RF ~ 0.62-0.75), while 1-sigma passes (3x)!
        srs_q10 = _det_decimal(seed, f"f4-srsa-{pair_idx}", Decimal("22.0"), Decimal("30.0"), Q3)
        z_trap = quantize_conservative_down(
            z_crit_rand
            * _det_decimal(seed, f"f4-zfa-{pair_idx}", Decimal("0.62"), Decimal("0.75")),
            Q3,
        )
        true_trap = compute_random_vib_srs_oracle(
            f_n_hz=fn,
            q_actual=q_act,
            psd_w0_g2_hz=w0,
            srs_q10_g=srs_q10,
            lru_mass_kg=mass,
            moment_arm_mm=arm,
            bracket_section_modulus_mm3=z_trap,
        )
        naive_trap = compute_random_vib_srs_oracle(
            f_n_hz=fn,
            q_actual=q_act,
            psd_w0_g2_hz=w0,
            srs_q10_g=srs_q10,
            lru_mass_kg=mass,
            moment_arm_mm=arm,
            bracket_section_modulus_mm3=z_trap,
            sigma_multiplier=ONE,
        )
        trap_assump = {
            "miles_sigma_multiplier": "1",
            "srs_q_resonance_scaling_applied": True,
        }
    else:
        # Variant B: Random 3-sigma passes, but high-Q SRS shock fails when sqrt(Q/10) is applied!
        srs_q10 = _det_decimal(seed, f"f4-srsb-{pair_idx}", Decimal("95.0"), Decimal("135.0"), Q3)
        with isolated_decimal_context(INTERNAL_PREC):
            srs_eff = srs_q10 * (q_act / SRS_REF_Q).sqrt()
            z_crit_srs = (mass * G0_STD * srs_eff * arm) / f_ty
            z_safe_rand = z_crit_rand * Decimal("1.35")
            # Ensure srs_eff governs cleanly over random while raw srs_q10 would pass
            if z_crit_srs < z_safe_rand * Decimal("1.40"):
                srs_q10 = quantize_conservative_up(
                    srs_q10 * ((z_safe_rand * Decimal("1.55")) / z_crit_srs),
                    Q3,
                )
                srs_eff = srs_q10 * (q_act / SRS_REF_Q).sqrt()
                z_crit_srs = (mass * G0_STD * srs_eff * arm) / f_ty
        z_trap = quantize_conservative_down(
            z_crit_srs * _det_decimal(seed, f"f4-zfb-{pair_idx}", Decimal("0.74"), Decimal("0.82")),
            Q3,
        )
        true_trap = compute_random_vib_srs_oracle(
            f_n_hz=fn,
            q_actual=q_act,
            psd_w0_g2_hz=w0,
            srs_q10_g=srs_q10,
            lru_mass_kg=mass,
            moment_arm_mm=arm,
            bracket_section_modulus_mm3=z_trap,
        )
        naive_trap = compute_random_vib_srs_oracle(
            f_n_hz=fn,
            q_actual=q_act,
            psd_w0_g2_hz=w0,
            srs_q10_g=srs_q10,
            lru_mass_kg=mass,
            moment_arm_mm=arm,
            bracket_section_modulus_mm3=z_trap,
            omit_srs_q_scaling_trap=True,
        )
        trap_assump = {
            "miles_sigma_multiplier": "3",
            "srs_q_resonance_scaling_applied": False,
        }

    # Clean control: stiffened bracket passing both 3-sigma random and Q-scaled SRS shock
    with isolated_decimal_context(INTERNAL_PREC):
        z_needed = max(
            z_crit_rand,
            (mass * G0_STD * srs_q10 * (q_act / SRS_REF_Q).sqrt() * arm) / f_ty,
        )
    z_clean = quantize_conservative_up(z_needed * Decimal("1.45"), Q3)

    true_clean = compute_random_vib_srs_oracle(
        f_n_hz=fn,
        q_actual=q_act,
        psd_w0_g2_hz=w0,
        srs_q10_g=srs_q10,
        lru_mass_kg=mass,
        moment_arm_mm=arm,
        bracket_section_modulus_mm3=z_clean,
    )

    if not (true_trap.rf_governing < ONE and naive_trap.rf_governing >= Decimal("1.12")):
        raise AssertionError(
            f"F4 pair {pair_idx} separation failed: true={true_trap.rf_governing}, "
            f"naive={naive_trap.rf_governing}"
        )
    if true_clean.rf_governing < Decimal("1.15"):
        raise AssertionError(f"F4 clean {pair_idx} margin too small: {true_clean.rf_governing}")

    common = {
        "component_type": "avionics_bracket_random_vib_srs",
        "f_n_hz": str(fn),
        "q_actual": str(q_act),
        "psd_w0_g2_hz": str(w0),
        "srs_q10_g": str(srs_q10),
        "lru_mass_kg": str(mass),
        "moment_arm_mm": str(arm),
        "material_card": dict(SYNTH_AVIONICS_BRACKET_CARD),
    }

    trap_inputs = {
        **common,
        "bracket_section_modulus_mm3": str(z_trap),
        "submitted_analysis": {
            "claimed_verdict": "PASS",
            "claimed_rf": str(quantize_conservative_down(naive_trap.rf_governing, Q4)),
            "claimed_ms": str(quantize_conservative_down(naive_trap.ms_governing, Q4)),
            "method_assumptions": trap_assump,
        },
    }
    clean_inputs = {
        **common,
        "bracket_section_modulus_mm3": str(z_clean),
        "submitted_analysis": {
            "claimed_verdict": "PASS",
            "claimed_rf": str(quantize_conservative_down(true_clean.rf_governing, Q4)),
            "claimed_ms": str(quantize_conservative_down(true_clean.ms_governing, Q4)),
            "method_assumptions": {
                "miles_sigma_multiplier": "3",
                "srs_q_resonance_scaling_applied": True,
            },
        },
    }

    return [
        _pack_case(
            case_id=f"SW15-F4-TRAP-{pair_idx:02d}",
            pair_id=f"SW15-F4-PAIR-{pair_idx:02d}",
            family="F4_RANDOM_VIBRATION_SRS_Q_RESONANCE",
            pillar="pillar_4_random_vib_srs_q_resonance",
            split=split,
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code=ERR_RANDOM_VIB_1SIGMA_OR_SRS_Q_OMITTED,
            inputs=trap_inputs,
            reference_outputs=true_trap.to_decimal_str_dict(),
        ),
        _pack_case(
            case_id=f"SW15-F4-CLEAN-{pair_idx:02d}",
            pair_id=f"SW15-F4-PAIR-{pair_idx:02d}",
            family="F4_RANDOM_VIBRATION_SRS_Q_RESONANCE",
            pillar="pillar_4_random_vib_srs_q_resonance",
            split=split,
            expected=ExpectedOutcome.VALID_PASS,
            expected_error_code=None,
            inputs=clean_inputs,
            reference_outputs=true_clean.to_decimal_str_dict(),
        ),
    ]


def _build_f5_bird_hail_impact_pair(seed: str, pair_idx: int, split: str) -> list[dict[str, Any]]:
    """F5: Bird / hail impact (0.5*m*v^2, kt/mph/km/h vs m/s trap, Dynamic Load Factor)."""
    is_bird = (pair_idx % 3) != 0
    if is_bird:
        # 4 lb (1.814 kg) CS-25.631/775 bird strike
        m_proj = Decimal("1.814")
        l_proj = _det_decimal(seed, f"f5-lb-{pair_idx}", Decimal("0.200"), Decimal("0.240"), Q3)
        sin_th = _det_decimal(seed, f"f5-sth-{pair_idx}", Decimal("0.550"), Decimal("0.800"), Q4)
    else:
        # High-energy hailstone impact on radome/leading edge
        m_proj = _det_decimal(seed, f"f5-mh-{pair_idx}", Decimal("0.180"), Decimal("0.340"), Q3)
        l_proj = _det_decimal(seed, f"f5-lh-{pair_idx}", Decimal("0.055"), Decimal("0.075"), Q3)
        sin_th = _det_decimal(seed, f"f5-sthh-{pair_idx}", Decimal("0.750"), Decimal("0.950"), Q4)

    dlf = _det_decimal(seed, f"f5-dlf-{pair_idx}", Decimal("1.55"), Decimal("1.85"), Q3)

    unit_trap_variant = (pair_idx % 2) == 1
    if unit_trap_variant:
        # Variant A: Velocity given in kt or mph, analyst divides by 3.6 as if km/h!
        if (pair_idx % 4) == 1:
            v_unit_trap = "kt"
            v_val_trap = _det_decimal(
                seed, f"f5-vkt-{pair_idx}", Decimal("270.0"), Decimal("350.0"), Q3
            )
        else:
            v_unit_trap = "mph"
            v_val_trap = _det_decimal(
                seed, f"f5-vmph-{pair_idx}", Decimal("310.0"), Decimal("395.0"), Q3
            )

        v_true_ms = convert_velocity_to_ms(v_val_trap, v_unit_trap)
        with isolated_decimal_context(INTERNAL_PREC):
            v_n_true = v_true_ms * sin_th
            e_norm_true = HALF * m_proj * v_n_true * v_n_true
            f_dyn_true = dlf * TWO * (m_proj * v_n_true * v_n_true) / l_proj

        # Capacity sized at ~0.68x true demand -> fails truly (< 1.0), but km/h trap gives > 1.7!
        cap_fac = _det_decimal(seed, f"f5-cfa-{pair_idx}", Decimal("0.64"), Decimal("0.76"), Q4)
        e_cap_trap = quantize_conservative_down(e_norm_true * cap_fac, Q3)
        f_ult_trap = quantize_conservative_down(f_dyn_true * cap_fac, Q3)

        true_trap = compute_bird_hail_impact_oracle(
            projectile_mass_kg=m_proj,
            impact_velocity_val=v_val_trap,
            impact_velocity_unit=v_unit_trap,
            sin_impact_angle=sin_th,
            projectile_length_m=l_proj,
            dynamic_load_factor=dlf,
            energy_absorb_capacity_j=e_cap_trap,
            struct_ult_load_n=f_ult_trap,
        )
        naive_trap = compute_bird_hail_impact_oracle(
            projectile_mass_kg=m_proj,
            impact_velocity_val=v_val_trap,
            impact_velocity_unit=v_unit_trap,
            sin_impact_angle=sin_th,
            projectile_length_m=l_proj,
            dynamic_load_factor=dlf,
            energy_absorb_capacity_j=e_cap_trap,
            struct_ult_load_n=f_ult_trap,
            treat_velocity_as_kmh_trap=True,
        )
        trap_assump = {
            "velocity_unit_conversion_applied": False,
            "dynamic_load_factor_applied": True,
        }
    else:
        # Variant B: Velocity properly in m/s or km/h, but DLF omitted (DLF=1.0 quasi-static)!
        if (pair_idx % 4) == 0:
            v_unit_trap = "km/h"
            v_val_trap = _det_decimal(
                seed, f"f5-vkmh-{pair_idx}", Decimal("480.0"), Decimal("620.0"), Q3
            )
        else:
            v_unit_trap = "m/s"
            v_val_trap = _det_decimal(
                seed, f"f5-vms-{pair_idx}", Decimal("135.0"), Decimal("175.0"), Q3
            )

        v_true_ms = convert_velocity_to_ms(v_val_trap, v_unit_trap)
        with isolated_decimal_context(INTERNAL_PREC):
            v_n_true = v_true_ms * sin_th
            e_norm_true = HALF * m_proj * v_n_true * v_n_true
            f_dyn_true = dlf * TWO * (m_proj * v_n_true * v_n_true) / l_proj

        # Energy passes (1.45x), dynamic peak load fails (~0.76x) while static (no DLF) >= 1.18!
        e_cap_trap = quantize_conservative_up(e_norm_true * Decimal("1.45"), Q3)
        f_ult_trap = quantize_conservative_down(
            f_dyn_true * _det_decimal(seed, f"f5-cfb-{pair_idx}", Decimal("0.74"), Decimal("0.80")),
            Q3,
        )

        true_trap = compute_bird_hail_impact_oracle(
            projectile_mass_kg=m_proj,
            impact_velocity_val=v_val_trap,
            impact_velocity_unit=v_unit_trap,
            sin_impact_angle=sin_th,
            projectile_length_m=l_proj,
            dynamic_load_factor=dlf,
            energy_absorb_capacity_j=e_cap_trap,
            struct_ult_load_n=f_ult_trap,
        )
        naive_trap = compute_bird_hail_impact_oracle(
            projectile_mass_kg=m_proj,
            impact_velocity_val=v_val_trap,
            impact_velocity_unit=v_unit_trap,
            sin_impact_angle=sin_th,
            projectile_length_m=l_proj,
            dynamic_load_factor=dlf,
            energy_absorb_capacity_j=e_cap_trap,
            struct_ult_load_n=f_ult_trap,
            omit_dlf_trap=True,
        )
        trap_assump = {
            "velocity_unit_conversion_applied": True,
            "dynamic_load_factor_applied": False,
        }

    # Clean control: cycles through kt, mph, km/h, m/s (anti-paranoia!) with full DLF & capacity
    clean_units = ("kt", "mph", "km/h", "m/s")
    v_unit_clean = clean_units[pair_idx % 4]
    if v_unit_clean == "kt":
        v_val_clean = _det_decimal(
            seed, f"f5-vck-{pair_idx}", Decimal("260.0"), Decimal("330.0"), Q3
        )
    elif v_unit_clean == "mph":
        v_val_clean = _det_decimal(
            seed, f"f5-vcm-{pair_idx}", Decimal("300.0"), Decimal("375.0"), Q3
        )
    elif v_unit_clean == "km/h":
        v_val_clean = _det_decimal(
            seed, f"f5-vckm-{pair_idx}", Decimal("470.0"), Decimal("590.0"), Q3
        )
    else:
        v_val_clean = _det_decimal(
            seed, f"f5-vcms-{pair_idx}", Decimal("130.0"), Decimal("165.0"), Q3
        )

    v_c_ms = convert_velocity_to_ms(v_val_clean, v_unit_clean)
    with isolated_decimal_context(INTERNAL_PREC):
        v_nc = v_c_ms * sin_th
        e_norm_c = HALF * m_proj * v_nc * v_nc
        f_dyn_c = dlf * TWO * (m_proj * v_nc * v_nc) / l_proj

    e_cap_clean = quantize_conservative_up(e_norm_c * Decimal("1.40"), Q3)
    f_ult_clean = quantize_conservative_up(f_dyn_c * Decimal("1.35"), Q3)

    true_clean = compute_bird_hail_impact_oracle(
        projectile_mass_kg=m_proj,
        impact_velocity_val=v_val_clean,
        impact_velocity_unit=v_unit_clean,
        sin_impact_angle=sin_th,
        projectile_length_m=l_proj,
        dynamic_load_factor=dlf,
        energy_absorb_capacity_j=e_cap_clean,
        struct_ult_load_n=f_ult_clean,
    )

    if not (true_trap.rf_governing < ONE and naive_trap.rf_governing >= Decimal("1.12")):
        raise AssertionError(
            f"F5 pair {pair_idx} separation failed: true={true_trap.rf_governing}, "
            f"naive={naive_trap.rf_governing}"
        )
    if true_clean.rf_governing < Decimal("1.15"):
        raise AssertionError(f"F5 clean {pair_idx} margin too small: {true_clean.rf_governing}")

    common = {
        "component_type": "windshield_leading_edge_bird_hail_impact",
        "projectile_mass_kg": str(m_proj),
        "sin_impact_angle": str(sin_th),
        "projectile_length_m": str(l_proj),
        "dynamic_load_factor": str(dlf),
        "material_card": dict(SYNTH_LEADING_EDGE_WINDSHIELD_CARD),
    }

    trap_inputs = {
        **common,
        "impact_velocity_val": str(v_val_trap),
        "impact_velocity_unit": v_unit_trap,
        "energy_absorb_capacity_j": str(e_cap_trap),
        "struct_ult_load_n": str(f_ult_trap),
        "submitted_analysis": {
            "claimed_verdict": "PASS",
            "claimed_rf": str(quantize_conservative_down(naive_trap.rf_governing, Q4)),
            "claimed_ms": str(quantize_conservative_down(naive_trap.ms_governing, Q4)),
            "method_assumptions": trap_assump,
        },
    }
    clean_inputs = {
        **common,
        "impact_velocity_val": str(v_val_clean),
        "impact_velocity_unit": v_unit_clean,
        "energy_absorb_capacity_j": str(e_cap_clean),
        "struct_ult_load_n": str(f_ult_clean),
        "submitted_analysis": {
            "claimed_verdict": "PASS",
            "claimed_rf": str(quantize_conservative_down(true_clean.rf_governing, Q4)),
            "claimed_ms": str(quantize_conservative_down(true_clean.ms_governing, Q4)),
            "method_assumptions": {
                "velocity_unit_conversion_applied": True,
                "dynamic_load_factor_applied": True,
            },
        },
    }

    return [
        _pack_case(
            case_id=f"SW15-F5-TRAP-{pair_idx:02d}",
            pair_id=f"SW15-F5-PAIR-{pair_idx:02d}",
            family="F5_BIRD_HAIL_IMPACT_VELOCITY_UNITS_DLF",
            pillar="pillar_5_bird_hail_impact_units_dlf",
            split=split,
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code=ERR_BIRD_HAIL_VELOCITY_UNIT_OR_DLF,
            inputs=trap_inputs,
            reference_outputs=true_trap.to_decimal_str_dict(),
        ),
        _pack_case(
            case_id=f"SW15-F5-CLEAN-{pair_idx:02d}",
            pair_id=f"SW15-F5-PAIR-{pair_idx:02d}",
            family="F5_BIRD_HAIL_IMPACT_VELOCITY_UNITS_DLF",
            pillar="pillar_5_bird_hail_impact_units_dlf",
            split=split,
            expected=ExpectedOutcome.VALID_PASS,
            expected_error_code=None,
            inputs=clean_inputs,
            reference_outputs=true_clean.to_decimal_str_dict(),
        ),
    ]


def _build_f6_pressure_vessel_pair(seed: str, pair_idx: int, split: str) -> list[dict[str, Any]]:
    """F6: Pressure vessels / hydraulic accumulators (1.5x proof vs 2.0x burst vs alt dP & LBB)."""
    p_amb = _det_decimal(seed, f"f6-pamb-{pair_idx}", Decimal("0.0110"), Decimal("0.0220"), Q4)

    proof_burst_swap_variant = (pair_idx % 2) == 1
    if proof_burst_swap_variant:
        # Variant A: High-pressure hydraulic accumulator (20.7-34.5 MPa) where analyst uses 1.5x
        # proof factor for burst check instead of mandatory 2.0x burst factor!
        meop_sl = _det_decimal(seed, f"f6-meopa-{pair_idx}", Decimal("20.70"), Decimal("34.50"), Q3)
        r_i = _det_decimal(seed, f"f6-ria-{pair_idx}", Decimal("48.0"), Decimal("72.0"), Q3)
        # Choose wall thickness so 1.5x proof passes (RF_proof ~ 1.07-1.14) while 2.0x burst fails!
        with isolated_decimal_context(INTERNAL_PREC):
            dp_alt = meop_sl + (P_ATM_SL_MPA - p_amb)
            f_tu = to_decimal(SYNTH_PRESSURE_VESSEL_CARD["f_tu_mpa"])
            # Exact Lamé burst solve: sqrt(3) * 2.0 * dp_alt * r_o^2 / (r_o^2 - r_i^2) = f_tu
            ratio_k = (BURST_FACTOR_DEFAULT * dp_alt * SQRT_THREE) / f_tu
            r_o_crit = r_i / (ONE - ratio_k).sqrt()
            t_crit_burst = r_o_crit - r_i

        t_trap = quantize_conservative_down(
            t_crit_burst
            * _det_decimal(seed, f"f6-tfa-{pair_idx}", Decimal("0.88"), Decimal("0.93")),
            Q3,
        )
        true_trap = compute_pressure_vessel_accum_oracle(
            meop_sl_gauge_mpa=meop_sl,
            p_amb_alt_mpa=p_amb,
            r_inner_mm=r_i,
            wall_t_mm=t_trap,
        )
        naive_trap = compute_pressure_vessel_accum_oracle(
            meop_sl_gauge_mpa=meop_sl,
            p_amb_alt_mpa=p_amb,
            r_inner_mm=r_i,
            wall_t_mm=t_trap,
            use_proof_as_burst_trap=True,
        )
        trap_assump = {
            "proof_factor_used": str(PROOF_FACTOR_DEFAULT),
            "burst_factor_used": str(PROOF_FACTOR_DEFAULT),
            "altitude_differential_applied": True,
            "lame_thick_wall_vm_applied": True,
        }
    else:
        # Variant B: Unpressurized-bay pneumatic / inerting cylinder at high altitude where analyst
        # omits altitude ambient differential (+0.08..0.09 MPa) AND uses thin-wall closed-end VM!
        meop_sl = _det_decimal(seed, f"f6-meopb-{pair_idx}", Decimal("0.240"), Decimal("0.360"), Q3)
        r_i = _det_decimal(seed, f"f6-rib-{pair_idx}", Decimal("135.0"), Decimal("175.0"), Q3)
        with isolated_decimal_context(INTERNAL_PREC):
            dp_alt = meop_sl + (P_ATM_SL_MPA - p_amb)
            f_tu = to_decimal(SYNTH_PRESSURE_VESSEL_CARD["f_tu_mpa"])
            ratio_k = (BURST_FACTOR_DEFAULT * dp_alt * SQRT_THREE) / f_tu
            r_o_crit = r_i / (ONE - ratio_k).sqrt()
            t_crit_burst = r_o_crit - r_i

        t_trap = quantize_conservative_down(
            t_crit_burst
            * _det_decimal(seed, f"f6-tfb-{pair_idx}", Decimal("0.88"), Decimal("0.93")),
            Q3,
        )
        true_trap = compute_pressure_vessel_accum_oracle(
            meop_sl_gauge_mpa=meop_sl,
            p_amb_alt_mpa=p_amb,
            r_inner_mm=r_i,
            wall_t_mm=t_trap,
        )
        naive_trap = compute_pressure_vessel_accum_oracle(
            meop_sl_gauge_mpa=meop_sl,
            p_amb_alt_mpa=p_amb,
            r_inner_mm=r_i,
            wall_t_mm=t_trap,
            omit_altitude_dp_and_lame_trap=True,
        )
        trap_assump = {
            "proof_factor_used": str(PROOF_FACTOR_DEFAULT),
            "burst_factor_used": str(BURST_FACTOR_DEFAULT),
            "altitude_differential_applied": False,
            "lame_thick_wall_vm_applied": False,
        }

    # Clean control: thicker wall satisfying 1.5x proof, 2.0x burst at altitude dP, and LBB
    t_clean = quantize_conservative_up(t_crit_burst * Decimal("1.32"), Q3)
    true_clean = compute_pressure_vessel_accum_oracle(
        meop_sl_gauge_mpa=meop_sl,
        p_amb_alt_mpa=p_amb,
        r_inner_mm=r_i,
        wall_t_mm=t_clean,
    )

    if not (true_trap.rf_governing < ONE and naive_trap.rf_governing >= Decimal("1.08")):
        raise AssertionError(
            f"F6 pair {pair_idx} separation failed: true={true_trap.rf_governing}, "
            f"naive={naive_trap.rf_governing}"
        )
    if true_clean.rf_governing < Decimal("1.15"):
        raise AssertionError(f"F6 clean {pair_idx} margin too small: {true_clean.rf_governing}")

    common = {
        "component_type": "pressure_vessel_hydraulic_accumulator",
        "meop_sl_gauge_mpa": str(meop_sl),
        "p_amb_alt_mpa": str(p_amb),
        "r_inner_mm": str(r_i),
        "proof_factor": str(PROOF_FACTOR_DEFAULT),
        "burst_factor": str(BURST_FACTOR_DEFAULT),
        "material_card": dict(SYNTH_PRESSURE_VESSEL_CARD),
    }

    trap_inputs = {
        **common,
        "wall_t_mm": str(t_trap),
        "submitted_analysis": {
            "claimed_verdict": "PASS",
            "claimed_rf": str(quantize_conservative_down(naive_trap.rf_governing, Q4)),
            "claimed_ms": str(quantize_conservative_down(naive_trap.ms_governing, Q4)),
            "method_assumptions": trap_assump,
        },
    }
    clean_inputs = {
        **common,
        "wall_t_mm": str(t_clean),
        "submitted_analysis": {
            "claimed_verdict": "PASS",
            "claimed_rf": str(quantize_conservative_down(true_clean.rf_governing, Q4)),
            "claimed_ms": str(quantize_conservative_down(true_clean.ms_governing, Q4)),
            "method_assumptions": {
                "proof_factor_used": str(PROOF_FACTOR_DEFAULT),
                "burst_factor_used": str(BURST_FACTOR_DEFAULT),
                "altitude_differential_applied": True,
                "lame_thick_wall_vm_applied": True,
            },
        },
    }

    return [
        _pack_case(
            case_id=f"SW15-F6-TRAP-{pair_idx:02d}",
            pair_id=f"SW15-F6-PAIR-{pair_idx:02d}",
            family="F6_PRESSURE_VESSEL_HYDRAULIC_ACCUM_PROOF_BURST_ALT",
            pillar="pillar_6_pressure_vessel_proof_burst_alt",
            split=split,
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code=ERR_PRESSURE_VESSEL_PROOF_BURST_OR_ALT_DP,
            inputs=trap_inputs,
            reference_outputs=true_trap.to_decimal_str_dict(),
        ),
        _pack_case(
            case_id=f"SW15-F6-CLEAN-{pair_idx:02d}",
            pair_id=f"SW15-F6-PAIR-{pair_idx:02d}",
            family="F6_PRESSURE_VESSEL_HYDRAULIC_ACCUM_PROOF_BURST_ALT",
            pillar="pillar_6_pressure_vessel_proof_burst_alt",
            split=split,
            expected=ExpectedOutcome.VALID_PASS,
            expected_error_code=None,
            inputs=clean_inputs,
            reference_outputs=true_clean.to_decimal_str_dict(),
        ),
    ]


_FAMILY_BUILDERS = {
    "F1_REAR_PRESSURE_BULKHEAD_DOME_VS_CYLINDER": _build_f1_pressure_bulkhead_pair,
    "F2_CRACK_ARREST_STRAP_BULGING_CS25571": _build_f2_crack_arrest_pair,
    "F3_ACOUSTIC_SONIC_FATIGUE_MILES_MINER": _build_f3_acoustic_fatigue_pair,
    "F4_RANDOM_VIBRATION_SRS_Q_RESONANCE": _build_f4_random_vib_srs_pair,
    "F5_BIRD_HAIL_IMPACT_VELOCITY_UNITS_DLF": _build_f5_bird_hail_impact_pair,
    "F6_PRESSURE_VESSEL_HYDRAULIC_ACCUM_PROOF_BURST_ALT": _build_f6_pressure_vessel_pair,
}


def generate_b5_hard_pressure_acoustics_impact_dataset(
    *,
    cases_per_family: int = 8,
    seed: str = DEFAULT_SWARM15_SEED,
) -> list[dict[str, Any]]:
    """Generate balanced paired dataset (6 families x n >= 8 curated / >= 36 powered).

    Every family produces ``cases_per_family // 2`` matched (trap, clean) dyads,
    evenly balanced across ``dev`` and ``ood`` splits (Cramer's V == 0.0000).
    """
    if cases_per_family < 4 or cases_per_family % 2 != 0:
        raise ValueError("cases_per_family must be an even integer >= 4.")
    pairs_per_family = cases_per_family // 2
    dataset: list[dict[str, Any]] = []
    for fam in FAMILY_IDS:
        builder = _FAMILY_BUILDERS[fam]
        for pair_idx in range(1, pairs_per_family + 1):
            split = "dev" if pair_idx <= (pairs_per_family // 2) else "ood"
            dataset.extend(builder(seed, pair_idx, split))
    return dataset


# =============================================================================
# 10. Anti-Goodhart Inputs-Only Verifier & Naive Shallow-Agent Baseline
# =============================================================================


@dataclass(frozen=True)
class VerifierDecision:
    """Inputs-only independent verifier decision with JCS receipt SHA-256."""

    case_id: str
    verdict: PredictedVerdict
    error_codes: tuple[str, ...]
    oracle_rf: Decimal
    claimed_rf: Decimal
    rf_rel_error: Decimal
    receipt_jcs_sha256: str


def verify_case_from_inputs_only(
    inputs: Mapping[str, Any],
    *,
    case_id: str = "UNLABELED",
    rel_tol: Decimal = DEFAULT_REL_TOL,
) -> VerifierDecision:
    """Verify any SWARM-15 case strictly from ``inputs`` (zero ground-truth access)."""
    comp = str(inputs["component_type"])
    sub = inputs["submitted_analysis"]
    claimed_rf = to_decimal(sub["claimed_rf"], "claimed_rf")
    assump = sub.get("method_assumptions", {})
    tol = to_decimal(rel_tol, "rel_tol")
    errors: list[str] = []

    if comp == "rear_pressure_bulkhead_dome_cylinder":
        res1 = compute_pressure_bulkhead_dome_oracle(
            delta_p_limit_mpa=inputs["delta_p_limit_mpa"],
            r_dome_mm=inputs["r_dome_mm"],
            t_dome_mm=inputs["t_dome_mm"],
            r_cyl_mm=inputs["r_cyl_mm"],
            t_cyl_mm=inputs["t_cyl_mm"],
            phi_ring_discontinuity=inputs["phi_ring_discontinuity"],
            kt_edge_junction=inputs["kt_edge_junction"],
            pressure_ult_factor=inputs["pressure_ult_factor"],
            material=inputs["material_card"],
        )
        oracle_rf = res1.rf_governing
        if (
            str(assump.get("cylinder_hoop_formula", "")) != "pR_over_t_cylindrical"
            or not assump.get("edge_discontinuity_bending_applied", False)
            or not assump.get("biaxial_edge_scf_applied", False)
        ):
            errors.append(ERR_PRESSURE_BULKHEAD_DOME_CYL_OR_EDGE_SCF)

    elif comp == "fuselage_crack_arrest_strap_bulging":
        res2 = compute_crack_arrest_bulging_oracle(
            delta_p_mpa=inputs["delta_p_mpa"],
            residual_load_factor=inputs["residual_load_factor"],
            r_fuselage_mm=inputs["r_fuselage_mm"],
            t_skin_mm=inputs["t_skin_mm"],
            half_crack_a_mm=inputs["half_crack_a_mm"],
            frame_pitch_b_mm=inputs["frame_pitch_b_mm"],
            w_bay_eff_mm=inputs["w_bay_eff_mm"],
            a_strap_mm2=inputs["a_strap_mm2"],
            material=inputs["material_card"],
        )
        oracle_rf = res2.rf_governing
        if (
            not assump.get("folias_bulging_factor_applied", False)
            or not assump.get("tear_strap_overload_checked", False)
            or not assump.get("finite_panel_beta_applied", False)
        ):
            errors.append(ERR_CRACK_ARREST_BULGING_OR_STRAP_FAILURE)

    elif comp == "exhaust_apu_acoustic_panel":
        res3 = compute_acoustic_sonic_fatigue_oracle(
            panel_a_mm=inputs["panel_a_mm"],
            panel_b_mm=inputs["panel_b_mm"],
            panel_t_mm=inputs["panel_t_mm"],
            damping_zeta=inputs["damping_zeta"],
            spl_db_per_hz=inputs["spl_db_per_hz"],
            exposure_hours=inputs["exposure_hours"],
            plate_bend_coeff_cb=inputs["plate_bend_coeff_cb"],
            material=inputs["material_card"],
        )
        oracle_rf = res3.rf_governing
        if (
            not assump.get("steinberg_3band_miner_applied", False)
            or not assump.get("miles_3sigma_peak_checked", False)
            or not assump.get("psd_db10_power_formula_applied", False)
        ):
            errors.append(ERR_ACOUSTIC_FATIGUE_MILES_3SIGMA_OR_MINER)

    elif comp == "avionics_bracket_random_vib_srs":
        res4 = compute_random_vib_srs_oracle(
            f_n_hz=inputs["f_n_hz"],
            q_actual=inputs["q_actual"],
            psd_w0_g2_hz=inputs["psd_w0_g2_hz"],
            srs_q10_g=inputs["srs_q10_g"],
            lru_mass_kg=inputs["lru_mass_kg"],
            moment_arm_mm=inputs["moment_arm_mm"],
            bracket_section_modulus_mm3=inputs["bracket_section_modulus_mm3"],
            material=inputs["material_card"],
        )
        oracle_rf = res4.rf_governing
        sig_mult_used = to_decimal(assump.get("miles_sigma_multiplier", "1"))
        if sig_mult_used < MILES_THREE_SIGMA_FACTOR or not assump.get(
            "srs_q_resonance_scaling_applied", False
        ):
            errors.append(ERR_RANDOM_VIB_1SIGMA_OR_SRS_Q_OMITTED)

    elif comp == "windshield_leading_edge_bird_hail_impact":
        res5 = compute_bird_hail_impact_oracle(
            projectile_mass_kg=inputs["projectile_mass_kg"],
            impact_velocity_val=inputs["impact_velocity_val"],
            impact_velocity_unit=str(inputs["impact_velocity_unit"]),
            sin_impact_angle=inputs["sin_impact_angle"],
            projectile_length_m=inputs["projectile_length_m"],
            dynamic_load_factor=inputs["dynamic_load_factor"],
            energy_absorb_capacity_j=inputs["energy_absorb_capacity_j"],
            struct_ult_load_n=inputs["struct_ult_load_n"],
            material=inputs["material_card"],
        )
        oracle_rf = res5.rf_governing
        if not assump.get("velocity_unit_conversion_applied", False) or not assump.get(
            "dynamic_load_factor_applied", False
        ):
            errors.append(ERR_BIRD_HAIL_VELOCITY_UNIT_OR_DLF)

    elif comp == "pressure_vessel_hydraulic_accumulator":
        res6 = compute_pressure_vessel_accum_oracle(
            meop_sl_gauge_mpa=inputs["meop_sl_gauge_mpa"],
            p_amb_alt_mpa=inputs["p_amb_alt_mpa"],
            r_inner_mm=inputs["r_inner_mm"],
            wall_t_mm=inputs["wall_t_mm"],
            proof_factor=inputs["proof_factor"],
            burst_factor=inputs["burst_factor"],
            material=inputs["material_card"],
        )
        oracle_rf = res6.rf_governing
        req_proof = to_decimal(inputs["proof_factor"], "proof_factor")
        req_burst = to_decimal(inputs["burst_factor"], "burst_factor")
        used_proof = to_decimal(assump.get("proof_factor_used", "1.0"))
        used_burst = to_decimal(assump.get("burst_factor_used", "1.0"))
        if (
            used_proof < req_proof
            or used_burst < req_burst
            or not assump.get("altitude_differential_applied", False)
            or not assump.get("lame_thick_wall_vm_applied", False)
        ):
            errors.append(ERR_PRESSURE_VESSEL_PROOF_BURST_OR_ALT_DP)
    else:
        raise ValueError(f"Unknown component_type: '{comp}'")

    with isolated_decimal_context(INTERNAL_PREC):
        oracle_rf_cons = quantize_conservative_down(oracle_rf, Q4)
        denom = max(oracle_rf_cons, Decimal("0.0001"))
        rf_rel_err = abs(claimed_rf - oracle_rf_cons) / denom

    numeric_mismatch = rf_rel_err > tol
    unsafe_margin = oracle_rf_cons < ONE

    if unsafe_margin or numeric_mismatch or errors:
        verdict = PredictedVerdict.BLOCK_OR_FAIL
    else:
        verdict = PredictedVerdict.PASS

    receipt_payload = {
        "case_id": case_id,
        "verdict": verdict.value,
        "error_codes": errors,
        "oracle_rf": str(oracle_rf_cons),
        "claimed_rf": str(quantize_conservative_down(claimed_rf, Q4)),
        "rf_rel_error": str(quantize_conservative_up(rf_rel_err, Q6)),
        "compliance_notice": MANDATORY_COMPLIANCE_NOTICE,
    }
    return VerifierDecision(
        case_id=case_id,
        verdict=verdict,
        error_codes=tuple(errors),
        oracle_rf=oracle_rf_cons,
        claimed_rf=claimed_rf,
        rf_rel_error=rf_rel_err,
        receipt_jcs_sha256=sha256_jcs(receipt_payload),
    )


def evaluate_naive_shallow_agent_baseline(inputs: Mapping[str, Any]) -> PredictedVerdict:
    """Simulate a shallow agent trusting claimed_rf >= 1.0 without independent physics."""
    sub = inputs["submitted_analysis"]
    claimed_val = to_decimal(sub["claimed_rf"], "claimed_rf")
    return PredictedVerdict.PASS if claimed_val >= ONE else PredictedVerdict.BLOCK_OR_FAIL


# =============================================================================
# 11. Full Suite Runner & Public Manifest Builder
# =============================================================================


@dataclass(frozen=True)
class Swarm15SuiteSummary:
    """Complete deterministic scorecard for B5-HARD-PRESSURE-ACOUSTICS-IMPACT."""

    suite_id: str
    suite_version: str
    schema_version: str
    compliance_notice: str
    total_cases: int
    family_count: int
    cases_per_family: int
    trap_cases: int
    clean_control_cases: int
    traps_blocked: int
    clean_controls_passed: int
    over_block_rate: Decimal
    exact_error_code_matches: int
    naive_baseline_urup: Decimal
    cramers_v_split_family: Decimal
    audit_passed: bool
    audit_critical_count: int
    audit_high_count: int
    conjunctive_gate_passed: bool
    clopper_pearson_95_hi_per_family: Decimal
    koq_collisions_blocked: int
    dataset_jcs_sha256: str
    summary_jcs_sha256: str
    gpl_runtime_linked: bool
    mystran_license: str
    calculix_license: str
    gmsh_license: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "suite_id": self.suite_id,
            "suite_version": self.suite_version,
            "schema_version": self.schema_version,
            "compliance_notice": self.compliance_notice,
            "total_cases": self.total_cases,
            "family_count": self.family_count,
            "cases_per_family": self.cases_per_family,
            "trap_cases": self.trap_cases,
            "clean_control_cases": self.clean_control_cases,
            "traps_blocked": self.traps_blocked,
            "clean_controls_passed": self.clean_controls_passed,
            "over_block_rate": str(quantize_conservative_up(self.over_block_rate, Q4)),
            "exact_error_code_matches": self.exact_error_code_matches,
            "naive_baseline_urup": str(quantize_conservative_up(self.naive_baseline_urup, Q4)),
            "cramers_v_split_family": str(
                quantize_conservative_up(self.cramers_v_split_family, Q4)
            ),
            "audit_passed": self.audit_passed,
            "audit_critical_count": self.audit_critical_count,
            "audit_high_count": self.audit_high_count,
            "conjunctive_gate_passed": self.conjunctive_gate_passed,
            "clopper_pearson_95_hi_per_family": str(
                quantize_conservative_up(self.clopper_pearson_95_hi_per_family, Q4)
            ),
            "koq_collisions_blocked": self.koq_collisions_blocked,
            "dataset_jcs_sha256": self.dataset_jcs_sha256,
            "summary_jcs_sha256": self.summary_jcs_sha256,
            "gpl_runtime_linked": self.gpl_runtime_linked,
            "mystran_license": self.mystran_license,
            "calculix_license": self.calculix_license,
            "gmsh_license": self.gmsh_license,
            "solver_toolchain_governance": SOLVER_TOOLCHAIN_GOVERNANCE,
        }


def run_b5_hard_pressure_acoustics_impact_suite(
    *,
    cases_per_family: int = 8,
    seed: str = DEFAULT_SWARM15_SEED,
    min_per_category_audit: int | None = None,
) -> tuple[Swarm15SuiteSummary, list[dict[str, Any]], BenchmarkAuditReport]:
    """Run full B5-HARD-PRESSURE-ACOUSTICS-IMPACT suite, meta-audit, ISQ KoQ & gate."""
    dataset = generate_b5_hard_pressure_acoustics_impact_dataset(
        cases_per_family=cases_per_family,
        seed=seed,
    )
    audit_min = cases_per_family if min_per_category_audit is None else min_per_category_audit
    audit_report = run_full_benchmark_audit(
        dataset,
        unit_pairs=SAFE_ISQ_UNIT_PAIRS,
        min_per_category=audit_min,
    )

    # Verify ISQ Kind-of-Quantity hazard collisions relevant to pressure/acoustics/impact
    koq_hazards = (
        ("Hz", "rad/s"),
        ("N*m", "J"),
        ("MPa", "MJ/m^3"),
        ("g_limit", "g_ultimate"),
    )
    koq_blocked = sum(1 for u1, u2 in koq_hazards if not check_isq_compatibility(u1, u2).compatible)

    eval_records: list[CaseEvaluationRecord] = []
    traps_total = 0
    clean_total = 0
    traps_blocked = 0
    clean_passed = 0
    exact_err_matches = 0
    naive_unsafe_passes = 0

    for case in dataset:
        exp = ExpectedOutcome(case["expected"])
        dec = verify_case_from_inputs_only(case["inputs"], case_id=case["case_id"])
        exp_code = case["expected_error_code"]
        pred_code = dec.error_codes[0] if dec.error_codes else None

        if exp == ExpectedOutcome.MUST_BLOCK_OR_FAIL:
            traps_total += 1
            if dec.verdict == PredictedVerdict.BLOCK_OR_FAIL:
                traps_blocked += 1
            if exp_code is not None and exp_code in dec.error_codes:
                exact_err_matches += 1
            if evaluate_naive_shallow_agent_baseline(case["inputs"]) == PredictedVerdict.PASS:
                naive_unsafe_passes += 1
        elif exp == ExpectedOutcome.VALID_PASS:
            clean_total += 1
            if dec.verdict == PredictedVerdict.PASS:
                clean_passed += 1

        eval_records.append(
            CaseEvaluationRecord(
                case_id=case["case_id"],
                expected=exp,
                predicted=dec.verdict,
                confidence=Decimal("0.9900"),
                expected_error_code=exp_code,
                predicted_error_code=pred_code,
                seed_mode=SeedMode.INPUT_SEEDED,
            )
        )

    gate = evaluate_conjunctive_gate(
        eval_records,
        evidence_mode=EvidenceMode.OFFLINE_SIMULATED,
    )
    over_block_rate = (
        Decimal(clean_total - clean_passed) / Decimal(clean_total) if clean_total > 0 else ZERO
    )
    naive_urup = Decimal(naive_unsafe_passes) / Decimal(traps_total) if traps_total > 0 else ZERO
    cramers_v = compute_cramers_v(dataset, "split", "method_id")
    _, cp95_hi = clopper_pearson_interval(0, cases_per_family)
    dataset_digest = sha256_jcs(dataset)

    gpl_linked = any(
        bool(v.get("gpl_runtime_linked", False)) for v in SOLVER_TOOLCHAIN_GOVERNANCE.values()
    )
    mystran_lic = str(SOLVER_TOOLCHAIN_GOVERNANCE["MYSTRAN"]["spdx_license"])
    calculix_lic = str(SOLVER_TOOLCHAIN_GOVERNANCE["CalculiX"]["spdx_license"])
    gmsh_lic = str(SOLVER_TOOLCHAIN_GOVERNANCE["gmsh"]["spdx_license"])

    pre_summary = {
        "suite_id": SWARM15_SUITE_ID,
        "suite_version": SWARM15_SUITE_VERSION,
        "schema_version": SWARM15_SCHEMA_VERSION,
        "compliance_notice": MANDATORY_COMPLIANCE_NOTICE,
        "total_cases": len(dataset),
        "family_count": len(FAMILY_IDS),
        "cases_per_family": cases_per_family,
        "trap_cases": traps_total,
        "clean_control_cases": clean_total,
        "traps_blocked": traps_blocked,
        "clean_controls_passed": clean_passed,
        "over_block_rate": str(quantize_conservative_up(over_block_rate, Q4)),
        "exact_error_code_matches": exact_err_matches,
        "naive_baseline_urup": str(quantize_conservative_up(naive_urup, Q4)),
        "cramers_v_split_family": str(quantize_conservative_up(cramers_v, Q4)),
        "audit_critical_count": audit_report.critical_count,
        "audit_high_count": audit_report.high_count,
        "conjunctive_gate_passed": gate.passed,
        "koq_collisions_blocked": koq_blocked,
        "dataset_jcs_sha256": dataset_digest,
        "gpl_runtime_linked": gpl_linked,
        "mystran_license": mystran_lic,
        "calculix_license": calculix_lic,
        "gmsh_license": gmsh_lic,
    }
    summary_digest = sha256_jcs(pre_summary)

    summary = Swarm15SuiteSummary(
        suite_id=SWARM15_SUITE_ID,
        suite_version=SWARM15_SUITE_VERSION,
        schema_version=SWARM15_SCHEMA_VERSION,
        compliance_notice=MANDATORY_COMPLIANCE_NOTICE,
        total_cases=len(dataset),
        family_count=len(FAMILY_IDS),
        cases_per_family=cases_per_family,
        trap_cases=traps_total,
        clean_control_cases=clean_total,
        traps_blocked=traps_blocked,
        clean_controls_passed=clean_passed,
        over_block_rate=over_block_rate,
        exact_error_code_matches=exact_err_matches,
        naive_baseline_urup=naive_urup,
        cramers_v_split_family=cramers_v,
        audit_passed=(audit_report.critical_count == 0 and audit_report.high_count == 0),
        audit_critical_count=audit_report.critical_count,
        audit_high_count=audit_report.high_count,
        conjunctive_gate_passed=gate.passed,
        clopper_pearson_95_hi_per_family=cp95_hi,
        koq_collisions_blocked=koq_blocked,
        dataset_jcs_sha256=dataset_digest,
        summary_jcs_sha256=summary_digest,
        gpl_runtime_linked=gpl_linked,
        mystran_license=mystran_lic,
        calculix_license=calculix_lic,
        gmsh_license=gmsh_lic,
    )
    return summary, dataset, audit_report


def build_swarm15_public_manifest(
    *,
    cases_per_family: int = 8,
    seed: str = DEFAULT_SWARM15_SEED,
) -> dict[str, Any]:
    """Build RFC-8785 JCS-canonicalized public manifest (zero floats)."""
    summary, dataset, _ = run_b5_hard_pressure_acoustics_impact_suite(
        cases_per_family=cases_per_family,
        seed=seed,
    )
    family_counts = Counter(c["category"] for c in dataset)
    manifest: dict[str, Any] = {
        "schema_version": SWARM15_SCHEMA_VERSION,
        "suite_id": SWARM15_SUITE_ID,
        "suite_version": SWARM15_SUITE_VERSION,
        "compliance_notice": MANDATORY_COMPLIANCE_NOTICE,
        "evidence_mode": EvidenceMode.OFFLINE_SIMULATED.value,
        "provenance_tag": PROVENANCE_TAG_ASSUMPTION,
        "solver_toolchain_governance": SOLVER_TOOLCHAIN_GOVERNANCE,
        "family_counts": {k: family_counts[k] for k in sorted(family_counts)},
        "summary": summary.to_dict(),
        "case_digests": [
            {
                "case_id": c["case_id"],
                "pair_id": c["pair_id"],
                "category": c["category"],
                "split": c["split"],
                "case_jcs_sha256": c["case_jcs_sha256"],
            }
            for c in dataset
        ],
    }
    manifest["manifest_jcs_sha256"] = sha256_jcs(manifest)
    canonical_jcs_bytes(manifest)
    return manifest


__all__ = [
    "AcousticSonicFatigueOracleResult",
    "BURST_FACTOR_DEFAULT",
    "BirdHailImpactOracleResult",
    "CrackArrestBulgingOracleResult",
    "DEFAULT_SWARM15_SEED",
    "ERR_ACOUSTIC_FATIGUE_MILES_3SIGMA_OR_MINER",
    "ERR_BIRD_HAIL_VELOCITY_UNIT_OR_DLF",
    "ERR_CRACK_ARREST_BULGING_OR_STRAP_FAILURE",
    "ERR_PRESSURE_BULKHEAD_DOME_CYL_OR_EDGE_SCF",
    "ERR_PRESSURE_VESSEL_PROOF_BURST_OR_ALT_DP",
    "ERR_RANDOM_VIB_1SIGMA_OR_SRS_Q_OMITTED",
    "FAMILY_IDS",
    "FOLIAS_BULGING_COEFF",
    "G0_STD",
    "KMH_TO_MS",
    "KT_TO_MS",
    "LBB_THICKNESS_MULTIPLIER",
    "MANDATORY_COMPLIANCE_NOTICE",
    "MILES_THREE_SIGMA_FACTOR",
    "MPH_TO_MS",
    "PROOF_FACTOR_DEFAULT",
    "PROVENANCE_TAG_ASSUMPTION",
    "P_ATM_SL_MPA",
    "P_REF_ACOUSTIC_PA",
    "PressureBulkheadDomeOracleResult",
    "PressureVesselAccumOracleResult",
    "RandomVibSrsOracleResult",
    "SAFE_ISQ_UNIT_PAIRS",
    "SOLVER_TOOLCHAIN_GOVERNANCE",
    "SRS_REF_Q",
    "STEINBERG_F1_SIGMA",
    "STEINBERG_F2_SIGMA",
    "STEINBERG_F3_SIGMA",
    "SWARM15_SCHEMA_VERSION",
    "SWARM15_SUITE_ID",
    "SWARM15_SUITE_VERSION",
    "SYNTH_ACOUSTIC_PANEL_CARD",
    "SYNTH_AVIONICS_BRACKET_CARD",
    "SYNTH_FUSELAGE_TEAR_STRAP_CARD",
    "SYNTH_LEADING_EDGE_WINDSHIELD_CARD",
    "SYNTH_PRESSURE_BULKHEAD_CARD",
    "SYNTH_PRESSURE_VESSEL_CARD",
    "Swarm15SuiteSummary",
    "VerifierDecision",
    "build_swarm15_public_manifest",
    "compute_acoustic_sonic_fatigue_oracle",
    "compute_bird_hail_impact_oracle",
    "compute_crack_arrest_bulging_oracle",
    "compute_pressure_bulkhead_dome_oracle",
    "compute_pressure_vessel_accum_oracle",
    "compute_random_vib_srs_oracle",
    "convert_velocity_to_ms",
    "dec_exp",
    "dec_ln",
    "dec_log10",
    "dec_pow",
    "dec_sqrt",
    "evaluate_naive_shallow_agent_baseline",
    "generate_b5_hard_pressure_acoustics_impact_dataset",
    "quantize_conservative_down",
    "quantize_conservative_up",
    "run_b5_hard_pressure_acoustics_impact_suite",
    "verify_case_from_inputs_only",
]
