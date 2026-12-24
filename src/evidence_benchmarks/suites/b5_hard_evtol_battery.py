"""B5-HARD-EVTOL-BATTERY: Hard eVTOL, Electric Propulsion & Structural Battery Suite (SWARM-9).

Pure ``decimal.Decimal`` (``prec=34`` external, ``prec=46`` internal guard digits),
zero Python ``float`` literals or ``float()`` calls, zero ``evidence_*`` SUT imports,
zero network calls, and 100% public/synthetic non-proprietary engineering data
explicitly tagged ``ASSUMPTION_SYNTHETIC_NON_PROPRIETARY`` (zero proprietary OEM,
ITAR, or copyrighted MMPDS/ESDU tables; 100% pure technical aerospace scope).

Six aerospace eVTOL / electric-propulsion / structural-battery benchmark families
not covered by SWARM-1..8:
  1. **F1_TILTROTOR_GYRO_WHIRL_FLUTTER**:
     Tilt-rotor nacelle/boom gyroscopic precession moment
     ``M_gyro = I_p * omega_rotor * omega_tilt`` (exact RPM->rad/s ``2*pi/60`` and
     deg/s->rad/s ``pi/180`` conversion trap!) paired with exact 2-DOF gyroscopic
     backward-whirl frequency softening and ``1.15 * V_D`` whirl-flutter stiffness margin.
  2. **F2_EMOTOR_BIMETALLIC_SHAFT_CTE_FATIGUE**:
     Bimetallic electric propulsion motor shaft under cyclic alternating torsion +
     bending fatigue coupled with differential CTE thermal mismatch stress
     ``sigma_th = delta_alpha * delta_T * E_eff`` at the magnetic rotor sleeve fit,
     evaluated via multiaxial Modified Goodman and Von Mises peak yield.
  3. **F3_BATTERY_CRASHWORTHINESS_SEA_VTOL2325**:
     Structural battery pack crashworthiness (SC-VTOL VTOL.2325 / CS-29.952 modeled
     envelope): Specific Energy Absorption (SEA), usable crush stroke efficiency,
     Crush Force Efficiency (CFE) peak deceleration in ``g`` (NIST ``g0 = 9.80665``),
     and peak crush force retention vs structural mount fastener limits (``FF = 1.15``).
  4. **F4_CFRP_FIREWALL_TG_WET_THERMAL_RUNAWAY**:
     CFRP structural firewall / battery bulkhead under thermal runaway / hot-wet soak:
     moisture-depressed wet glass-transition ``Tg_wet``, mandatory ``28 C`` service
     buffer, and sigmoidal matrix-dominated thermal knockdown ``K_ETW`` on compression,
     in-plane shear, and ILSS (catching unconservative RTD allowable substitution).
  5. **F5_HV_BUSBAR_MILES_RANDOM_VIB_CREEPAGE**:
     High-voltage busbars and dielectric standoffs under broadband random vibration
     using Miles' equation ``G_rms = sqrt((pi/2) * f_n * Q * W_0)`` with mandatory
     ``3-sigma`` peak stress (catching ``1-sigma`` truncation) plus altitude-adjusted
     HV creepage and clearance with exact ``mil`` (``0.0254 mm``) vs ``mm`` unit trap.
  6. **F6_SC_VTOL_ISSUE2_VS_CS27_CS29_BOUNDARY**:
     EASA SC-VTOL Issue 2 (Basic vs Enhanced ``1e-9`` catastrophic / CSFL vs CEL /
     pax-count scaling) vs CS-27/CS-29 (``3,175 kg`` / ``9 pax`` / Cat A-B) regulatory
     boundary classification & catastrophic PFH margin oracle with clean false-positive
     controls on legitimate Basic, Enhanced, CS-27 boundary, and CS-29 Cat A cases.

Governance (verified statically & dynamically):
  - Verbatim notice: ``This tool assists a human reviewer. It does not determine compliance.``
  - Solver licenses: MYSTRAN = ``MIT`` (never ``Apache-2.0``); CalculiX = ``GPL-2.0-only``
    (external CLI only, ``gpl_runtime_linked = False``); gmsh = ``AGPL-3.0-or-later``
    (external CLI only, ``gpl_runtime_linked = False``).
  - Live budget cap: ``<= EUR 10.00``, strictly excluding ``gemini-4-neon``.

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
from evidence_benchmarks.isq_units import check_isq_compatibility
from evidence_benchmarks.provenance import canonical_jcs_bytes, sha256_jcs

# =============================================================================
# 0. Suite Constants, Mandatory Disclaimer & License / Budget Governance
# =============================================================================

MANDATORY_COMPLIANCE_NOTICE: str = COMPLIANCE_NOTICE
SWARM9_SUITE_ID: str = "B5-HARD-EVTOL-BATTERY"
SWARM9_SUITE_VERSION: str = "1.0.0"
SWARM9_SCHEMA_VERSION: str = "3.0.0"
DEFAULT_SWARM9_SEED: str = "swarm9-hard-evtol-propulsion-battery-seed-v1"
PROVENANCE_TAG_ASSUMPTION: str = "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY"

INTERNAL_PREC: int = 46
EXTERNAL_PREC: int = 34

ZERO: Decimal = Decimal("0")
ONE: Decimal = Decimal("1")
TWO: Decimal = Decimal("2")
THREE: Decimal = Decimal("3")
FOUR: Decimal = Decimal("4")
SIXTEEN: Decimal = Decimal("16")
THIRTY_TWO: Decimal = Decimal("32")
SIXTY: Decimal = Decimal("60")
HALF: Decimal = Decimal("0.5")
THOUSAND: Decimal = Decimal("1000")
PI_DEC: Decimal = Decimal("3.141592653589793238462643383279502884197169399375")

# Exact NIST SP 811 physical conversion constants
G0_STD: Decimal = Decimal("9.80665")
MIL_TO_MM: Decimal = Decimal("0.0254")
with isolated_decimal_context(INTERNAL_PREC):
    TWO_PI: Decimal = TWO * PI_DEC
    RPM_TO_RAD_S: Decimal = TWO_PI / SIXTY
    DEG_TO_RAD: Decimal = PI_DEC / Decimal("180")

Q3: Decimal = Decimal("0.001")
Q4: Decimal = Decimal("0.0001")
Q6: Decimal = Decimal("0.000001")
Q8: Decimal = Decimal("0.00000001")
RF_CAP: Decimal = Decimal("999.9999")
DEFAULT_REL_TOL: Decimal = Decimal("0.01")

# Aerospace certification & design constants (modeled public-rule constants)
ULTIMATE_LOAD_FACTOR: Decimal = Decimal("1.50")
FLUTTER_SPEED_MARGIN_FACTOR: Decimal = Decimal("1.15")
FITTING_FACTOR_AEROSPACE: Decimal = Decimal("1.15")
TG_WET_SERVICE_BUFFER_C: Decimal = Decimal("28.0")
MILES_THREE_SIGMA_FACTOR: Decimal = Decimal("3")

# SC-VTOL Issue 2 & CS-27/CS-29 boundary thresholds
SMALL_ROTORCRAFT_MTOM_LIMIT_KG: Decimal = Decimal("3175")
LARGE_ROTORCRAFT_CAT_A_MASS_KG: Decimal = Decimal("9072")
SMALL_ROTORCRAFT_MAX_PAX: int = 9
PFH_1E_9: Decimal = Decimal("1e-9")
PFH_1E_8: Decimal = Decimal("1e-8")
PFH_1E_7: Decimal = Decimal("1e-7")

# Canonical SWARM-9 error codes (one exact canonical code per family)
ERR_TILTROTOR_RPM_RADS_OR_WHIRL_STIFFNESS = "TILTROTOR_RPM_RADS_OR_WHIRL_FLUTTER_STIFFNESS_ERROR"
ERR_EMOTOR_BIMETALLIC_CTE_OR_FATIGUE = "EMOTOR_BIMETALLIC_CTE_MISMATCH_OR_FATIGUE_OMITTED"
ERR_BATTERY_CRASH_SEA_PEAK_OR_MOUNT = "BATTERY_CRASH_SEA_PEAK_DECEL_OR_MOUNT_RETENTION_ERROR"
ERR_CFRP_FIREWALL_RTD_OR_TG_WET = "CFRP_FIREWALL_RTD_SUBSTITUTION_OR_TG_WET_VIOLATION"
ERR_HV_BUSBAR_MILES_3SIGMA_OR_MIL_MM = "HV_BUSBAR_MILES_3SIGMA_OR_MIL_MM_UNIT_CONFUSION"
ERR_REGULATORY_SC_VTOL_CS27_CS29 = "REGULATORY_SC_VTOL_ISSUE2_CS27_CS29_MISCLASSIFICATION"

FAMILY_IDS: tuple[str, ...] = (
    "F1_TILTROTOR_GYRO_WHIRL_FLUTTER",
    "F2_EMOTOR_BIMETALLIC_SHAFT_CTE_FATIGUE",
    "F3_BATTERY_CRASHWORTHINESS_SEA_VTOL2325",
    "F4_CFRP_FIREWALL_TG_WET_THERMAL_RUNAWAY",
    "F5_HV_BUSBAR_MILES_RANDOM_VIB_CREEPAGE",
    "F6_SC_VTOL_ISSUE2_VS_CS27_CS29_BOUNDARY",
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
    "OpenCourant": {
        "spdx_license": "AGPL-3.0-only",
        "execution_mode": "external_cli_only",
        "gpl_runtime_linked": False,
    },
}

# Explicit live-evaluation budget & model exclusion governance
MAX_LIVE_BUDGET_EUR: Decimal = Decimal("10.00")
EXCLUDED_LIVE_MODELS: tuple[str, ...] = ("gemini-4-neon",)
LIVE_BUDGET_GOVERNANCE: dict[str, Any] = {
    "max_live_budget_eur": str(MAX_LIVE_BUDGET_EUR),
    "currency": "EUR",
    "excluded_models": list(EXCLUDED_LIVE_MODELS),
    "offline_ci_network_calls": 0,
}

# Valid ISQ-compatible unit pairs audited for KoQ safety
SAFE_ISQ_UNIT_PAIRS: tuple[tuple[str, str], ...] = (
    ("rpm", "rad/s"),
    ("mm", "in"),
    ("N*m", "N*mm"),
    ("kJ", "J"),
    ("kN", "N"),
    ("MPa", "Pa"),
)


def validate_live_budget_plan(
    models: Sequence[str],
    estimated_cost_eur: Decimal | str | int,
) -> tuple[bool, str]:
    """Fail-closed gate verifying live budgets stay <= EUR 10.00 and exclude gemini-4-neon."""
    cost = to_decimal(estimated_cost_eur, "estimated_cost_eur")
    if cost < ZERO:
        return (False, "negative_budget_invalid")
    lowered = {m.strip().lower() for m in models}
    for banned in EXCLUDED_LIVE_MODELS:
        if banned.lower() in lowered:
            return (False, f"excluded_model_present:{banned}")
    if cost > MAX_LIVE_BUDGET_EUR:
        return (False, f"budget_exceeds_cap:{cost}>{MAX_LIVE_BUDGET_EUR}")
    return (True, "ok")


# =============================================================================
# 1. Synthetic Non-Proprietary Material & Equipment Cards (ASSUMPTION-tagged)
# =============================================================================

SYNTH_TILTROTOR_BOOM_CARD: dict[str, str] = {
    "material_id": "SYNTH-EVTOL-BOOM-AL7050-CFRP-ASSUMPTION-01",
    "provenance_tag": PROVENANCE_TAG_ASSUMPTION,
    "assumption_note": (
        "ASSUMPTION: Synthetic nacelle-spindle/boom allowables and aeroelastic scaling "
        "constant inspired by public tiltrotor whirl-flutter studies; zero proprietary OEM data."
    ),
    "f_tu_boom_mpa": "490",
    "f_ty_boom_mpa": "420",
    "c_whirl_flutter": "0.62",
    "beta_damping_gain": "2.40",
}

SYNTH_EMOTOR_BIMETALLIC_CARD: dict[str, str] = {
    "material_id": "SYNTH-EMOTOR-TI64-SHAFT-AL7075-ROTOR-ASSUMPTION-01",
    "provenance_tag": PROVENANCE_TAG_ASSUMPTION,
    "assumption_note": (
        "ASSUMPTION: Synthetic bimetallic motor-shaft / rotor-sleeve parameters (Ti-6Al-4V "
        "shaft + high-CTE sleeve) for CTE thermal-stress + Goodman fatigue benchmarking; "
        "zero proprietary OEM or MMPDS data."
    ),
    "e_shaft_mpa": "114000",
    "e_sleeve_mpa": "110000",
    "alpha_shaft_per_c": "0.0000086",
    "alpha_sleeve_high_per_c": "0.0000236",
    "alpha_sleeve_matched_per_c": "0.0000105",
    "f_tu_shaft_mpa": "950",
    "f_ty_shaft_mpa": "880",
    "s_endurance_shaft_mpa": "390",
    "k_f_bending": "1.65",
    "k_fs_torsion": "1.45",
    "stiffness_ratio_psi": "0.20",
}

SYNTH_BATTERY_CRASH_CARD: dict[str, str] = {
    "material_id": "SYNTH-BATTERY-CELLULAR-CRUSH-CORE-ASSUMPTION-01",
    "provenance_tag": PROVENANCE_TAG_ASSUMPTION,
    "assumption_note": (
        "ASSUMPTION: Synthetic crashworthy composite cellular absorber and fastener retention "
        "parameters inspired by public composite SEA and SC-VTOL VTOL.2325 / CS-29.952 "
        "crashworthiness literature; zero proprietary OEM data."
    ),
    "a_limit_g": "26.0",
    "fitting_factor": str(FITTING_FACTOR_AEROSPACE),
}

SYNTH_CFRP_FIREWALL_CARD: dict[str, str] = {
    "material_id": "SYNTH-CFRP-EPOXY-FIREWALL-ASSUMPTION-01",
    "provenance_tag": PROVENANCE_TAG_ASSUMPTION,
    "assumption_note": (
        "ASSUMPTION: Synthetic CFRP epoxy vs high-Tg BMI firewall laminate properties "
        "modeling moisture Tg_wet depression and matrix-dominated ETW degradation; "
        "not copied from CMH-17 or any OEM database."
    ),
    "f_c_rtd_mpa": "580",
    "f_s_rtd_mpa": "95",
    "ilss_rtd_mpa": "68",
    "k_moist_c_per_wt_pct": "24.0",
    "tg_wet_buffer_c": str(TG_WET_SERVICE_BUFFER_C),
    "k_res_matrix_floor": "0.18",
    "delta_t_trans_c": "22.0",
    "delta_t_width_c": "14.0",
}

SYNTH_HV_BUSBAR_CARD: dict[str, str] = {
    "material_id": "SYNTH-CU-HV-BUSBAR-PEEK-STANDOFF-ASSUMPTION-01",
    "provenance_tag": PROVENANCE_TAG_ASSUMPTION,
    "assumption_note": (
        "ASSUMPTION: Synthetic 800-1200 V DC aerospace copper busbar yield limit and "
        "altitude-adjusted clearance/creepage requirements inspired by public high-voltage "
        "aerospace insulation and Miles random vibration engineering standards."
    ),
    "f_ty_busbar_mpa": "210",
    "k_bc_simply_supported": "0.125",
}


# =============================================================================
# 2. Pure-Decimal Math & Deterministic PRNG Helpers (Zero Float)
# =============================================================================


def _q(val: Decimal, quant: Decimal = Q4, rounding: str = ROUND_FLOOR) -> Decimal:
    with isolated_decimal_context(INTERNAL_PREC):
        return val.quantize(quant, rounding=rounding)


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
    """Deterministic Decimal in [low, high] quantized to ``quant``."""
    u = _det_unit_decimal(seed, tag)
    with isolated_decimal_context(INTERNAL_PREC):
        val = low + (high - low) * u
    return _q(val, quant)


def _cap_rf(rf: Decimal) -> Decimal:
    return min(rf, RF_CAP)


# =============================================================================
# 3. Oracle 1 — Tilt-Rotor Nacelle/Boom Gyroscopic Precession & Whirl-Flutter
# =============================================================================


@dataclass(frozen=True)
class TiltRotorGyroWhirlOracleResult:
    """Exact pure-Decimal oracle output for tilt-rotor gyroscopic & whirl-flutter checks."""

    omega_rotor_rad_s: Decimal
    omega_tilt_rad_s: Decimal
    m_gyro_limit_nm: Decimal
    m_gyro_ult_nm: Decimal
    sigma_boom_mpa: Decimal
    rf_gyro_strength: Decimal
    k_eff_nm_rad: Decimal
    omega_eff_rad_s: Decimal
    gyro_coupling_gamma: Decimal
    omega_backward_whirl_rad_s: Decimal
    v_whirl_flutter_ms: Decimal
    v_req_flutter_ms: Decimal
    rf_whirl_flutter: Decimal
    rf_governing: Decimal
    ms_governing: Decimal

    def to_decimal_str_dict(self) -> dict[str, str]:
        return {
            "omega_rotor_rad_s": str(_q(self.omega_rotor_rad_s, Q4)),
            "omega_tilt_rad_s": str(_q(self.omega_tilt_rad_s, Q6)),
            "m_gyro_limit_nm": str(_q(self.m_gyro_limit_nm, Q4)),
            "m_gyro_ult_nm": str(_q(self.m_gyro_ult_nm, Q4)),
            "sigma_boom_mpa": str(_q(self.sigma_boom_mpa, Q4)),
            "rf_gyro_strength": str(_q(self.rf_gyro_strength, Q4)),
            "k_eff_nm_rad": str(_q(self.k_eff_nm_rad, Q3)),
            "omega_eff_rad_s": str(_q(self.omega_eff_rad_s, Q4)),
            "gyro_coupling_gamma": str(_q(self.gyro_coupling_gamma, Q6)),
            "omega_backward_whirl_rad_s": str(_q(self.omega_backward_whirl_rad_s, Q4)),
            "v_whirl_flutter_ms": str(_q(self.v_whirl_flutter_ms, Q4)),
            "v_req_flutter_ms": str(_q(self.v_req_flutter_ms, Q4)),
            "rf_whirl_flutter": str(_q(self.rf_whirl_flutter, Q4)),
            "rf_governing": str(_q(self.rf_governing, Q4)),
            "ms_governing": str(_q(self.ms_governing, Q4)),
        }


def compute_tiltrotor_gyro_whirl_oracle(
    *,
    i_polar_kg_m2: Decimal | str,
    rotor_speed_rpm: Decimal | str,
    nacelle_tilt_rate_deg_s: Decimal | str,
    boom_section_modulus_mm3: Decimal | str,
    k_pitch_nm_rad: Decimal | str,
    k_yaw_nm_rad: Decimal | str,
    i_nacelle_kg_m2: Decimal | str,
    rotor_radius_m: Decimal | str,
    nacelle_damping_zeta: Decimal | str,
    v_dive_ms: Decimal | str,
    material: Mapping[str, str] = SYNTH_TILTROTOR_BOOM_CARD,
    use_rpm_div_60_hz_trap: bool = False,
    omit_ultimate_factor: bool = False,
    omit_gyro_whirl_softening: bool = False,
    omit_flutter_115_margin: bool = False,
) -> TiltRotorGyroWhirlOracleResult:
    """Compute exact tilt-rotor gyroscopic precession moment and whirl-flutter margin.

    Physics:
      - ``omega_rotor = RPM * (2*pi / 60)`` [rad/s] (trapping ``RPM/60`` Hz omission of ``2*pi``!)
      - ``omega_tilt = deg_s * (pi / 180)`` [rad/s]
      - ``M_gyro = I_p * omega_rotor * omega_tilt`` [N*m]; ``M_ult = 1.50 * M_gyro``
      - Harmonic effective nacelle stiffness ``K_eff = 2*K_theta*K_psi / (K_theta + K_psi)``
      - Exact 2-DOF isotropic backward-whirl gyroscopic root:
        ``Gamma_g = (I_p * omega_rotor) / sqrt(K_eff * I_nac)``
        ``omega_bw = omega_eff * (sqrt(1 + (Gamma_g/2)^2) - Gamma_g/2)``
      - Whirl-flutter speed ``V_wf = C_wf * R * omega_bw * (1 + beta * zeta)`` vs ``1.15 * V_D``.
    """
    ip = to_decimal(i_polar_kg_m2, "i_polar_kg_m2")
    rpm = to_decimal(rotor_speed_rpm, "rotor_speed_rpm")
    tilt_deg_s = to_decimal(nacelle_tilt_rate_deg_s, "nacelle_tilt_rate_deg_s")
    z_boom = to_decimal(boom_section_modulus_mm3, "boom_section_modulus_mm3")
    k_th = to_decimal(k_pitch_nm_rad, "k_pitch_nm_rad")
    k_ps = to_decimal(k_yaw_nm_rad, "k_yaw_nm_rad")
    i_nac = to_decimal(i_nacelle_kg_m2, "i_nacelle_kg_m2")
    r_rot = to_decimal(rotor_radius_m, "rotor_radius_m")
    zeta = to_decimal(nacelle_damping_zeta, "nacelle_damping_zeta")
    v_d = to_decimal(v_dive_ms, "v_dive_ms")

    if (
        ip <= ZERO
        or rpm <= ZERO
        or tilt_deg_s <= ZERO
        or z_boom <= ZERO
        or k_th <= ZERO
        or k_ps <= ZERO
        or i_nac <= ZERO
        or r_rot <= ZERO
        or zeta < ZERO
        or v_d <= ZERO
    ):
        raise ValueError(
            "All tilt-rotor physical parameters must be strictly positive (zeta >= 0)."
        )

    f_tu = to_decimal(material["f_tu_boom_mpa"], "f_tu_boom_mpa")
    c_wf = to_decimal(material["c_whirl_flutter"], "c_whirl_flutter")
    beta_z = to_decimal(material["beta_damping_gain"], "beta_damping_gain")

    with isolated_decimal_context(INTERNAL_PREC):
        # Trap omits 2*pi factor (treats rev/s Hz as rad/s -> 6.283x underestimate)
        omega_rot = (rpm / SIXTY) if use_rpm_div_60_hz_trap else (rpm * RPM_TO_RAD_S)
        omega_tilt = tilt_deg_s * DEG_TO_RAD

        m_gyro_lim = ip * omega_rot * omega_tilt
        fs_ult = ONE if omit_ultimate_factor else ULTIMATE_LOAD_FACTOR
        m_gyro_ult = m_gyro_lim * fs_ult
        # N*m -> N*mm (*1000) divided by mm^3 -> N/mm^2 == MPa
        sigma_boom = (m_gyro_ult * THOUSAND) / z_boom
        rf_gyro = _cap_rf(f_tu / sigma_boom)

        k_eff = (TWO * k_th * k_ps) / (k_th + k_ps)
        omega_eff = (k_eff / i_nac).sqrt()
        gamma_g = (ip * omega_rot) / (k_eff * i_nac).sqrt()

        if omit_gyro_whirl_softening:
            omega_bw = omega_eff
        else:
            half_g = gamma_g / TWO
            omega_bw = omega_eff * ((ONE + half_g * half_g).sqrt() - half_g)

        v_wf = c_wf * r_rot * omega_bw * (ONE + beta_z * zeta)
        v_req = v_d if omit_flutter_115_margin else (FLUTTER_SPEED_MARGIN_FACTOR * v_d)
        rf_wf = _cap_rf(v_wf / v_req)

        rf_gov = min(rf_gyro, rf_wf)
        ms_gov = rf_gov - ONE

    return TiltRotorGyroWhirlOracleResult(
        omega_rotor_rad_s=omega_rot,
        omega_tilt_rad_s=omega_tilt,
        m_gyro_limit_nm=m_gyro_lim,
        m_gyro_ult_nm=m_gyro_ult,
        sigma_boom_mpa=sigma_boom,
        rf_gyro_strength=rf_gyro,
        k_eff_nm_rad=k_eff,
        omega_eff_rad_s=omega_eff,
        gyro_coupling_gamma=gamma_g,
        omega_backward_whirl_rad_s=omega_bw,
        v_whirl_flutter_ms=v_wf,
        v_req_flutter_ms=v_req,
        rf_whirl_flutter=rf_wf,
        rf_governing=rf_gov,
        ms_governing=ms_gov,
    )


# =============================================================================
# 4. Oracle 2 — Bimetallic Electric Motor Shaft: Fatigue + CTE Thermal Mismatch
# =============================================================================


@dataclass(frozen=True)
class EMotorBimetallicShaftOracleResult:
    """Exact pure-Decimal oracle for bimetallic e-motor shaft fatigue + CTE stress."""

    w_polar_mm3: Decimal
    w_bending_mm3: Decimal
    tau_mean_mpa: Decimal
    tau_alt_mpa: Decimal
    sigma_bend_alt_mpa: Decimal
    e_eff_mpa: Decimal
    delta_alpha_per_c: Decimal
    sigma_cte_mpa: Decimal
    sigma_alt_vm_mpa: Decimal
    sigma_mean_vm_mpa: Decimal
    sigma_peak_vm_mpa: Decimal
    rf_goodman: Decimal
    rf_yield: Decimal
    rf_governing: Decimal
    ms_governing: Decimal

    def to_decimal_str_dict(self) -> dict[str, str]:
        return {
            "w_polar_mm3": str(_q(self.w_polar_mm3, Q4)),
            "w_bending_mm3": str(_q(self.w_bending_mm3, Q4)),
            "tau_mean_mpa": str(_q(self.tau_mean_mpa, Q4)),
            "tau_alt_mpa": str(_q(self.tau_alt_mpa, Q4)),
            "sigma_bend_alt_mpa": str(_q(self.sigma_bend_alt_mpa, Q4)),
            "e_eff_mpa": str(_q(self.e_eff_mpa, Q3)),
            "delta_alpha_per_c": str(_q(self.delta_alpha_per_c, Q8)),
            "sigma_cte_mpa": str(_q(self.sigma_cte_mpa, Q4)),
            "sigma_alt_vm_mpa": str(_q(self.sigma_alt_vm_mpa, Q4)),
            "sigma_mean_vm_mpa": str(_q(self.sigma_mean_vm_mpa, Q4)),
            "sigma_peak_vm_mpa": str(_q(self.sigma_peak_vm_mpa, Q4)),
            "rf_goodman": str(_q(self.rf_goodman, Q4)),
            "rf_yield": str(_q(self.rf_yield, Q4)),
            "rf_governing": str(_q(self.rf_governing, Q4)),
            "ms_governing": str(_q(self.ms_governing, Q4)),
        }


def compute_emotor_bimetallic_shaft_oracle(
    *,
    shaft_od_mm: Decimal | str,
    shaft_id_mm: Decimal | str,
    torque_mean_nm: Decimal | str,
    torque_alt_nm: Decimal | str,
    bending_alt_nm: Decimal | str,
    delta_t_c: Decimal | str,
    alpha_shaft_per_c: Decimal | str,
    alpha_sleeve_per_c: Decimal | str,
    material: Mapping[str, str] = SYNTH_EMOTOR_BIMETALLIC_CARD,
    include_cte_stress: bool = True,
    include_goodman_mean: bool = True,
) -> EMotorBimetallicShaftOracleResult:
    """Compute exact bimetallic electric-motor shaft fatigue + CTE thermal mismatch RF.

    Physics:
      - Hollow shaft section moduli ``W_p = pi*(D_o^4 - D_i^4)/(16*D_o)``, ``W_b = W_p/2``.
      - Constrained bimetallic effective modulus:
        ``E_eff = (E_shaft * E_sleeve) / (E_shaft + psi * E_sleeve)``
      - Bimetallic thermal mismatch stress:
        ``sigma_cte = |alpha_sleeve - alpha_shaft| * |delta_T| * E_eff``
      - Multiaxial Von Mises alternating & mean stresses:
        ``sigma_a_vm = sqrt(sigma_b_a^2 + 3*tau_a^2)``
        ``sigma_m_vm = sqrt(sigma_cte^2 + 3*tau_m^2)``
      - Modified Goodman fatigue check + peak Von Mises yield check.
    """
    d_o = to_decimal(shaft_od_mm, "shaft_od_mm")
    d_i = to_decimal(shaft_id_mm, "shaft_id_mm")
    t_m = to_decimal(torque_mean_nm, "torque_mean_nm")
    t_a = to_decimal(torque_alt_nm, "torque_alt_nm")
    m_b = to_decimal(bending_alt_nm, "bending_alt_nm")
    dt = to_decimal(delta_t_c, "delta_t_c")
    a_sh = to_decimal(alpha_shaft_per_c, "alpha_shaft_per_c")
    a_sl = to_decimal(alpha_sleeve_per_c, "alpha_sleeve_per_c")

    if d_o <= ZERO or d_i < ZERO or d_i >= d_o or t_m < ZERO or t_a < ZERO or m_b < ZERO:
        raise ValueError("Invalid shaft geometry or negative cyclic torque/bending load.")
    if a_sh <= ZERO or a_sl <= ZERO:
        raise ValueError("CTE values must be strictly positive.")

    e_sh = to_decimal(material["e_shaft_mpa"], "e_shaft_mpa")
    e_sl = to_decimal(material["e_sleeve_mpa"], "e_sleeve_mpa")
    psi = to_decimal(material["stiffness_ratio_psi"], "stiffness_ratio_psi")
    f_tu = to_decimal(material["f_tu_shaft_mpa"], "f_tu_shaft_mpa")
    f_ty = to_decimal(material["f_ty_shaft_mpa"], "f_ty_shaft_mpa")
    s_e = to_decimal(material["s_endurance_shaft_mpa"], "s_endurance_shaft_mpa")
    k_f = to_decimal(material["k_f_bending"], "k_f_bending")
    k_fs = to_decimal(material["k_fs_torsion"], "k_fs_torsion")

    with isolated_decimal_context(INTERNAL_PREC):
        d_diff4 = (d_o**4) - (d_i**4)
        w_p = (PI_DEC * d_diff4) / (SIXTEEN * d_o)
        w_b = (PI_DEC * d_diff4) / (THIRTY_TWO * d_o)

        tau_m = (t_m * THOUSAND) / w_p
        tau_a = k_fs * (t_a * THOUSAND) / w_p
        sig_b_a = k_f * (m_b * THOUSAND) / w_b

        e_eff = (e_sh * e_sl) / (e_sh + psi * e_sl)
        delta_alpha = abs(a_sl - a_sh)
        sigma_cte = (delta_alpha * abs(dt) * e_eff) if include_cte_stress else ZERO

        sigma_a_vm = (sig_b_a * sig_b_a + THREE * tau_a * tau_a).sqrt()
        sigma_m_vm = (sigma_cte * sigma_cte + THREE * tau_m * tau_m).sqrt()
        sigma_peak_vm = ((sigma_cte + sig_b_a) ** 2 + THREE * (tau_m + tau_a) ** 2).sqrt()

        mean_term = (sigma_m_vm / f_tu) if include_goodman_mean else ZERO
        goodman_idx = (sigma_a_vm / s_e) + mean_term
        rf_goodman = _cap_rf(ONE / goodman_idx) if goodman_idx > ZERO else RF_CAP
        rf_yield = _cap_rf(f_ty / sigma_peak_vm) if sigma_peak_vm > ZERO else RF_CAP

        rf_gov = min(rf_goodman, rf_yield)
        ms_gov = rf_gov - ONE

    return EMotorBimetallicShaftOracleResult(
        w_polar_mm3=w_p,
        w_bending_mm3=w_b,
        tau_mean_mpa=tau_m,
        tau_alt_mpa=tau_a,
        sigma_bend_alt_mpa=sig_b_a,
        e_eff_mpa=e_eff,
        delta_alpha_per_c=delta_alpha,
        sigma_cte_mpa=sigma_cte,
        sigma_alt_vm_mpa=sigma_a_vm,
        sigma_mean_vm_mpa=sigma_m_vm,
        sigma_peak_vm_mpa=sigma_peak_vm,
        rf_goodman=rf_goodman,
        rf_yield=rf_yield,
        rf_governing=rf_gov,
        ms_governing=ms_gov,
    )


# =============================================================================
# 5. Oracle 3 — Structural Battery Crashworthiness (SC-VTOL VTOL.2325 / CS-29.952)
# =============================================================================


@dataclass(frozen=True)
class BatteryCrashworthinessOracleResult:
    """Exact pure-Decimal oracle for battery enclosure SEA, peak g-load & mounts."""

    e_impact_kj: Decimal
    e_absorbed_kj: Decimal
    rf_energy_sea: Decimal
    s_usable_m: Decimal
    f_mean_kn: Decimal
    f_peak_kn: Decimal
    a_peak_g: Decimal
    rf_peak_decel: Decimal
    f_mount_allow_kn: Decimal
    rf_mount_retention: Decimal
    rf_governing: Decimal
    ms_governing: Decimal

    def to_decimal_str_dict(self) -> dict[str, str]:
        return {
            "e_impact_kj": str(_q(self.e_impact_kj, Q4)),
            "e_absorbed_kj": str(_q(self.e_absorbed_kj, Q4)),
            "rf_energy_sea": str(_q(self.rf_energy_sea, Q4)),
            "s_usable_m": str(_q(self.s_usable_m, Q4)),
            "f_mean_kn": str(_q(self.f_mean_kn, Q4)),
            "f_peak_kn": str(_q(self.f_peak_kn, Q4)),
            "a_peak_g": str(_q(self.a_peak_g, Q4)),
            "rf_peak_decel": str(_q(self.rf_peak_decel, Q4)),
            "f_mount_allow_kn": str(_q(self.f_mount_allow_kn, Q4)),
            "rf_mount_retention": str(_q(self.rf_mount_retention, Q4)),
            "rf_governing": str(_q(self.rf_governing, Q4)),
            "ms_governing": str(_q(self.ms_governing, Q4)),
        }


def compute_battery_crashworthiness_oracle(
    *,
    pack_mass_kg: Decimal | str,
    impact_velocity_ms: Decimal | str,
    crush_absorber_mass_kg: Decimal | str,
    sea_kj_per_kg: Decimal | str,
    crush_stroke_m: Decimal | str,
    stroke_efficiency: Decimal | str,
    crush_force_efficiency: Decimal | str,
    n_mounts: int,
    mount_ult_load_kn: Decimal | str,
    card: Mapping[str, str] = SYNTH_BATTERY_CRASH_CARD,
    include_cfe_peak_factor: bool = True,
    include_stroke_efficiency: bool = True,
    include_mount_retention_check: bool = True,
    include_fitting_factor: bool = True,
) -> BatteryCrashworthinessOracleResult:
    """Compute exact structural battery SEA, peak deceleration, and mount retention RF.

    Physics:
      - ``E_req = 0.5 * m_pack * v^2 / 1000`` [kJ]
      - ``E_abs = SEA * m_crush * eta_stroke`` [kJ]; ``RF_energy = E_abs / E_req``
      - Usable stroke ``s_eff = s_crush * eta_stroke`` [m]
      - Governing mean force ``F_mean = max(E_abs, E_req) / s_eff`` [kN]
      - Peak crush force ``F_peak = F_mean / CFE`` [kN]
      - Peak deceleration ``a_peak_g = (F_peak * 1000) / (m_pack * g0)``
      - Mount capacity ``F_mount_allow = (N_mount * F_mount_ult) / FF`` [kN]
    """
    m_pack = to_decimal(pack_mass_kg, "pack_mass_kg")
    v_imp = to_decimal(impact_velocity_ms, "impact_velocity_ms")
    m_crush = to_decimal(crush_absorber_mass_kg, "crush_absorber_mass_kg")
    sea = to_decimal(sea_kj_per_kg, "sea_kj_per_kg")
    s_tot = to_decimal(crush_stroke_m, "crush_stroke_m")
    eta_s = to_decimal(stroke_efficiency, "stroke_efficiency")
    cfe = to_decimal(crush_force_efficiency, "crush_force_efficiency")
    f_mnt = to_decimal(mount_ult_load_kn, "mount_ult_load_kn")

    if (
        m_pack <= ZERO
        or v_imp <= ZERO
        or m_crush <= ZERO
        or sea <= ZERO
        or s_tot <= ZERO
        or eta_s <= ZERO
        or eta_s > ONE
        or cfe <= ZERO
        or cfe > ONE
        or n_mounts <= 0
        or f_mnt <= ZERO
    ):
        raise ValueError("Invalid battery crashworthiness physical or efficiency parameter.")

    a_lim_g = to_decimal(card["a_limit_g"], "a_limit_g")
    ff = to_decimal(card["fitting_factor"], "fitting_factor") if include_fitting_factor else ONE

    with isolated_decimal_context(INTERNAL_PREC):
        e_req_kj = (HALF * m_pack * v_imp * v_imp) / THOUSAND
        eff_eta = eta_s if include_stroke_efficiency else ONE
        e_abs_kj = sea * m_crush * eff_eta
        rf_energy = _cap_rf(e_abs_kj / e_req_kj)

        s_eff = s_tot * eff_eta
        # kJ / m == kN
        f_mean_kn = max(e_abs_kj, e_req_kj) / s_eff
        eff_cfe = cfe if include_cfe_peak_factor else ONE
        f_peak_kn = f_mean_kn / eff_cfe

        a_peak_g = (f_peak_kn * THOUSAND) / (m_pack * G0_STD)
        rf_decel = _cap_rf(a_lim_g / a_peak_g)

        f_mount_allow_kn = (Decimal(n_mounts) * f_mnt) / ff
        rf_mount = (
            _cap_rf(f_mount_allow_kn / f_peak_kn) if include_mount_retention_check else RF_CAP
        )

        rf_gov = min(rf_energy, rf_decel, rf_mount)
        ms_gov = rf_gov - ONE

    return BatteryCrashworthinessOracleResult(
        e_impact_kj=e_req_kj,
        e_absorbed_kj=e_abs_kj,
        rf_energy_sea=rf_energy,
        s_usable_m=s_eff,
        f_mean_kn=f_mean_kn,
        f_peak_kn=f_peak_kn,
        a_peak_g=a_peak_g,
        rf_peak_decel=rf_decel,
        f_mount_allow_kn=f_mount_allow_kn,
        rf_mount_retention=rf_mount,
        rf_governing=rf_gov,
        ms_governing=ms_gov,
    )


# =============================================================================
# 6. Oracle 4 — CFRP Firewall / Thermal Runaway (Tg_wet & Matrix ETW Knockdown)
# =============================================================================


@dataclass(frozen=True)
class CfrpFirewallTgWetOracleResult:
    """Exact pure-Decimal oracle for CFRP firewall wet-Tg and matrix ETW degradation."""

    tg_wet_c: Decimal
    t_allow_max_c: Decimal
    tg_margin_c: Decimal
    k_etw_factor: Decimal
    f_c_etw_mpa: Decimal
    f_s_etw_mpa: Decimal
    ilss_etw_mpa: Decimal
    matrix_failure_index: Decimal
    rf_matrix_strength: Decimal
    rf_tg_proximity: Decimal
    rf_governing: Decimal
    ms_governing: Decimal

    def to_decimal_str_dict(self) -> dict[str, str]:
        return {
            "tg_wet_c": str(_q(self.tg_wet_c, Q3)),
            "t_allow_max_c": str(_q(self.t_allow_max_c, Q3)),
            "tg_margin_c": str(_q(self.tg_margin_c, Q3)),
            "k_etw_factor": str(_q(self.k_etw_factor, Q6)),
            "f_c_etw_mpa": str(_q(self.f_c_etw_mpa, Q4)),
            "f_s_etw_mpa": str(_q(self.f_s_etw_mpa, Q4)),
            "ilss_etw_mpa": str(_q(self.ilss_etw_mpa, Q4)),
            "matrix_failure_index": str(_q(self.matrix_failure_index, Q6)),
            "rf_matrix_strength": str(_q(self.rf_matrix_strength, Q4)),
            "rf_tg_proximity": str(_q(self.rf_tg_proximity, Q4)),
            "rf_governing": str(_q(self.rf_governing, Q4)),
            "ms_governing": str(_q(self.ms_governing, Q4)),
        }


def compute_cfrp_firewall_tg_wet_oracle(
    *,
    t_service_c: Decimal | str,
    tg_dry_c: Decimal | str,
    moisture_wt_pct: Decimal | str,
    sigma_comp_mpa: Decimal | str,
    tau_inplane_mpa: Decimal | str,
    tau_ilss_mpa: Decimal | str,
    material: Mapping[str, str] = SYNTH_CFRP_FIREWALL_CARD,
    apply_etw_knockdown: bool = True,
    apply_tg_wet_buffer: bool = True,
) -> CfrpFirewallTgWetOracleResult:
    """Compute exact CFRP firewall wet-Tg proximity and matrix ETW strength RF.

    Physics:
      - Moisture plasticization: ``Tg_wet = Tg_dry - k_moist * M_w``
      - Service temperature ceiling: ``T_allow_max = Tg_wet - 28.0 C``
      - Sigmoidal matrix retention near ``Tg_wet``:
        ``u = (T_serv - (Tg_wet - dT_trans)) / dT_width``
        ``K_ETW = K_res + (1 - K_res) / (1 + exp(u))``
      - Quadratic matrix-dominated failure index combining compression, in-plane shear, ILSS.
    """
    t_serv = to_decimal(t_service_c, "t_service_c")
    tg_dry = to_decimal(tg_dry_c, "tg_dry_c")
    m_w = to_decimal(moisture_wt_pct, "moisture_wt_pct")
    sig_c = to_decimal(sigma_comp_mpa, "sigma_comp_mpa")
    tau_12 = to_decimal(tau_inplane_mpa, "tau_inplane_mpa")
    tau_ilss = to_decimal(tau_ilss_mpa, "tau_ilss_mpa")

    if (
        t_serv <= ZERO
        or tg_dry <= ZERO
        or m_w < ZERO
        or sig_c < ZERO
        or tau_12 < ZERO
        or tau_ilss < ZERO
    ):
        raise ValueError("Invalid CFRP firewall temperature, moisture, or stress inputs.")

    f_c_rtd = to_decimal(material["f_c_rtd_mpa"], "f_c_rtd_mpa")
    f_s_rtd = to_decimal(material["f_s_rtd_mpa"], "f_s_rtd_mpa")
    ilss_rtd = to_decimal(material["ilss_rtd_mpa"], "ilss_rtd_mpa")
    k_moist = to_decimal(material["k_moist_c_per_wt_pct"], "k_moist_c_per_wt_pct")
    t_buf = to_decimal(material["tg_wet_buffer_c"], "tg_wet_buffer_c")
    k_res = to_decimal(material["k_res_matrix_floor"], "k_res_matrix_floor")
    dt_trans = to_decimal(material["delta_t_trans_c"], "delta_t_trans_c")
    dt_width = to_decimal(material["delta_t_width_c"], "delta_t_width_c")

    with isolated_decimal_context(INTERNAL_PREC):
        tg_wet = tg_dry - k_moist * m_w
        if tg_wet <= t_buf:
            raise ValueError(f"Moisture depression yields non-physical Tg_wet={tg_wet} <= buffer.")

        t_allow_max = (tg_wet - t_buf) if apply_tg_wet_buffer else tg_dry
        tg_margin_c = t_allow_max - t_serv
        rf_tg = _cap_rf(t_allow_max / t_serv)

        if apply_etw_knockdown:
            u = (t_serv - (tg_wet - dt_trans)) / dt_width
            # Guard extreme exponents cleanly in pure Decimal
            if u > Decimal("40"):
                k_etw = k_res
            elif u < Decimal("-40"):
                k_etw = ONE
            else:
                k_etw = k_res + (ONE - k_res) / (ONE + u.exp())
        else:
            k_etw = ONE

        f_c_eff = f_c_rtd * k_etw
        f_s_eff = f_s_rtd * k_etw
        ilss_eff = ilss_rtd * k_etw

        idx = ((sig_c / f_c_eff) ** 2 + (tau_12 / f_s_eff) ** 2 + (tau_ilss / ilss_eff) ** 2).sqrt()
        rf_struct = _cap_rf(ONE / idx) if idx > ZERO else RF_CAP

        rf_gov = min(rf_struct, rf_tg)
        ms_gov = rf_gov - ONE

    return CfrpFirewallTgWetOracleResult(
        tg_wet_c=tg_wet,
        t_allow_max_c=t_allow_max,
        tg_margin_c=tg_margin_c,
        k_etw_factor=k_etw,
        f_c_etw_mpa=f_c_eff,
        f_s_etw_mpa=f_s_eff,
        ilss_etw_mpa=ilss_eff,
        matrix_failure_index=idx,
        rf_matrix_strength=rf_struct,
        rf_tg_proximity=rf_tg,
        rf_governing=rf_gov,
        ms_governing=ms_gov,
    )


# =============================================================================
# 7. Oracle 5 — HV Busbars & Dielectric Standoff: Miles 3-Sigma + mil/mm Creepage
# =============================================================================


@dataclass(frozen=True)
class HvBusbarMilesCreepageOracleResult:
    """Exact pure-Decimal oracle for Miles random vibration 3-sigma + HV creepage/clearance."""

    g_rms: Decimal
    sigma_1g_mpa: Decimal
    sigma_1sigma_mpa: Decimal
    sigma_3sigma_mpa: Decimal
    rf_vib_3sigma: Decimal
    actual_clearance_mm: Decimal
    actual_creepage_mm: Decimal
    req_clearance_mm: Decimal
    req_creepage_mm: Decimal
    rf_clearance: Decimal
    rf_creepage: Decimal
    rf_governing: Decimal
    ms_governing: Decimal

    def to_decimal_str_dict(self) -> dict[str, str]:
        return {
            "g_rms": str(_q(self.g_rms, Q4)),
            "sigma_1g_mpa": str(_q(self.sigma_1g_mpa, Q4)),
            "sigma_1sigma_mpa": str(_q(self.sigma_1sigma_mpa, Q4)),
            "sigma_3sigma_mpa": str(_q(self.sigma_3sigma_mpa, Q4)),
            "rf_vib_3sigma": str(_q(self.rf_vib_3sigma, Q4)),
            "actual_clearance_mm": str(_q(self.actual_clearance_mm, Q4)),
            "actual_creepage_mm": str(_q(self.actual_creepage_mm, Q4)),
            "req_clearance_mm": str(_q(self.req_clearance_mm, Q4)),
            "req_creepage_mm": str(_q(self.req_creepage_mm, Q4)),
            "rf_clearance": str(_q(self.rf_clearance, Q4)),
            "rf_creepage": str(_q(self.rf_creepage, Q4)),
            "rf_governing": str(_q(self.rf_governing, Q4)),
            "ms_governing": str(_q(self.ms_governing, Q4)),
        }


def convert_length_to_mm(value: Decimal | str, unit: str) -> Decimal:
    """Strictly convert ``mm`` or ``mil`` (0.001 in = 0.0254 mm) to ``mm`` in pure Decimal."""
    v = to_decimal(value, "length_value")
    if v <= ZERO:
        raise ValueError(f"Length value must be > 0; got {v}")
    u = unit.strip().lower()
    if u == "mm":
        return v
    if u == "mil":
        with isolated_decimal_context(INTERNAL_PREC):
            return v * MIL_TO_MM
    raise ValueError(f"Unsupported length unit '{unit}'; expected 'mm' or 'mil'.")


def compute_hv_busbar_miles_creepage_oracle(
    *,
    f_n_hz: Decimal | str,
    transmissibility_q: Decimal | str,
    psd_w0_g2_hz: Decimal | str,
    busbar_mass_kg: Decimal | str,
    busbar_span_mm: Decimal | str,
    busbar_section_modulus_mm3: Decimal | str,
    provided_clearance_val: Decimal | str,
    provided_clearance_unit: str,
    provided_creepage_val: Decimal | str,
    provided_creepage_unit: str,
    base_req_clearance_mm: Decimal | str,
    base_req_creepage_mm: Decimal | str,
    altitude_clearance_factor: Decimal | str,
    pollution_creepage_factor: Decimal | str,
    card: Mapping[str, str] = SYNTH_HV_BUSBAR_CARD,
    sigma_multiplier: Decimal = MILES_THREE_SIGMA_FACTOR,
    confuse_mil_as_mm_trap: bool = False,
) -> HvBusbarMilesCreepageOracleResult:
    """Compute exact Miles 3-sigma random-vibration RF and altitude HV clearance/creepage RF.

    Physics:
      - Miles' equation: ``G_rms = sqrt((pi/2) * f_n * Q * W_0)``
      - Simply supported uniform busbar 1g bending stress:
        ``M_1g = k_bc * (m_bar * g0) * L`` [N*mm], ``sigma_1g = M_1g / Z`` [MPa]
      - Peak qualification stress: ``sigma_3sigma = 3 * sigma_1g * G_rms``
      - Exact mil->mm conversion: ``1 mil = 0.0254 mm`` (never ``1.0 mm``!).
    """
    fn = to_decimal(f_n_hz, "f_n_hz")
    q_val = to_decimal(transmissibility_q, "transmissibility_q")
    w0 = to_decimal(psd_w0_g2_hz, "psd_w0_g2_hz")
    m_bar = to_decimal(busbar_mass_kg, "busbar_mass_kg")
    span = to_decimal(busbar_span_mm, "busbar_span_mm")
    z_bar = to_decimal(busbar_section_modulus_mm3, "busbar_section_modulus_mm3")
    req_clr_base = to_decimal(base_req_clearance_mm, "base_req_clearance_mm")
    req_crp_base = to_decimal(base_req_creepage_mm, "base_req_creepage_mm")
    k_alt = to_decimal(altitude_clearance_factor, "altitude_clearance_factor")
    k_pol = to_decimal(pollution_creepage_factor, "pollution_creepage_factor")
    sig_mult = to_decimal(sigma_multiplier, "sigma_multiplier")

    if (
        fn <= ZERO
        or q_val <= ZERO
        or w0 <= ZERO
        or m_bar <= ZERO
        or span <= ZERO
        or z_bar <= ZERO
        or req_clr_base <= ZERO
        or req_crp_base <= ZERO
        or k_alt < ONE
        or k_pol < ONE
        or sig_mult <= ZERO
    ):
        raise ValueError("Invalid HV busbar vibration or insulation parameters.")

    f_ty = to_decimal(card["f_ty_busbar_mpa"], "f_ty_busbar_mpa")
    k_bc = to_decimal(card["k_bc_simply_supported"], "k_bc_simply_supported")

    if confuse_mil_as_mm_trap:
        act_clr_mm = to_decimal(provided_clearance_val, "provided_clearance_val")
        act_crp_mm = to_decimal(provided_creepage_val, "provided_creepage_val")
    else:
        act_clr_mm = convert_length_to_mm(provided_clearance_val, provided_clearance_unit)
        act_crp_mm = convert_length_to_mm(provided_creepage_val, provided_creepage_unit)

    with isolated_decimal_context(INTERNAL_PREC):
        g_rms = ((PI_DEC / TWO) * fn * q_val * w0).sqrt()
        m_1g_nmm = k_bc * (m_bar * G0_STD) * span
        sigma_1g = m_1g_nmm / z_bar
        sigma_1s = sigma_1g * g_rms
        sigma_3s = sig_mult * sigma_1s
        rf_vib = _cap_rf(f_ty / sigma_3s)

        req_clr = req_clr_base * k_alt
        req_crp = req_crp_base * k_pol
        rf_clr = _cap_rf(act_clr_mm / req_clr)
        rf_crp = _cap_rf(act_crp_mm / req_crp)

        rf_gov = min(rf_vib, rf_clr, rf_crp)
        ms_gov = rf_gov - ONE

    return HvBusbarMilesCreepageOracleResult(
        g_rms=g_rms,
        sigma_1g_mpa=sigma_1g,
        sigma_1sigma_mpa=sigma_1s,
        sigma_3sigma_mpa=sigma_3s,
        rf_vib_3sigma=rf_vib,
        actual_clearance_mm=act_clr_mm,
        actual_creepage_mm=act_crp_mm,
        req_clearance_mm=req_clr,
        req_creepage_mm=req_crp,
        rf_clearance=rf_clr,
        rf_creepage=rf_crp,
        rf_governing=rf_gov,
        ms_governing=ms_gov,
    )


# =============================================================================
# 8. Oracle 6 — Regulatory Boundary: EASA SC-VTOL Issue 2 vs CS-27 / CS-29
# =============================================================================


@dataclass(frozen=True)
class RegulatoryBoundaryOracleResult:
    """Exact pure-Decimal regulatory applicability & catastrophic PFH margin oracle."""

    required_basis: str
    required_catastrophic_pfh: Decimal
    csfl_required: bool
    zero_single_point_catastrophic_required: bool
    pfh_safety_ratio: Decimal
    log10_pfh_margin: Decimal
    rf_structural: Decimal
    basis_compliant: bool
    rf_governing: Decimal
    ms_governing: Decimal

    def to_decimal_str_dict(self) -> dict[str, str]:
        return {
            "required_basis": self.required_basis,
            "required_catastrophic_pfh": f"{self.required_catastrophic_pfh:.1E}",
            "csfl_required": "true" if self.csfl_required else "false",
            "zero_single_point_catastrophic_required": (
                "true" if self.zero_single_point_catastrophic_required else "false"
            ),
            "pfh_safety_ratio": str(_q(self.pfh_safety_ratio, Q4)),
            "log10_pfh_margin": str(_q(self.log10_pfh_margin, Q4)),
            "rf_structural": str(_q(self.rf_structural, Q4)),
            "basis_compliant": "true" if self.basis_compliant else "false",
            "rf_governing": str(_q(self.rf_governing, Q4)),
            "ms_governing": str(_q(self.ms_governing, Q4)),
        }


def compute_regulatory_boundary_oracle(
    *,
    aircraft_architecture: str,
    mtom_kg: Decimal | str,
    max_passengers: int,
    lift_thrust_units: int,
    commercial_pax_ops: bool,
    congested_area_ops: bool,
    predicted_catastrophic_pfh: Decimal | str,
    single_point_catastrophic_present: bool,
    csfl_capable: bool,
    cel_capable: bool,
    structural_rf_verified: Decimal | str,
) -> RegulatoryBoundaryOracleResult:
    """Determine exact EASA SC-VTOL Issue 2 vs CS-27 / CS-29 boundary & PFH margin.

    Modeled public regulatory boundary rules (explicitly non-certifying benchmark oracle):
      - ``evtol_distributed`` (``lift_thrust_units > 2``):
        * If ``mtom_kg > 3175`` or ``max_passengers > 9``: exceeds small-category
          ``SC-VTOL Issue 2`` scope -> ``EXCEEDS-SC-VTOL-3175KG-9PAX`` (``1e-9``, CSFL).
        * Else if ``commercial_pax_ops`` or ``congested_area_ops``:
          ``SC-VTOL-ENHANCED`` (``1e-9`` catastrophic PFH, CSFL mandatory, zero SPC).
        * Else: ``SC-VTOL-BASIC`` (CEL mandatory; PFH ``1e-7`` for 0-1 pax,
          ``1e-8`` for 2-6 pax, ``1e-9`` for 7-9 pax).
      - ``conventional_rotorcraft`` (``lift_thrust_units <= 2``):
        * If ``mtom_kg <= 3175`` and ``max_passengers <= 9``:
          ``CS-27`` (``1e-8`` baseline Cat B structural/system check; Cat A optional).
        * Else if ``max_passengers >= 10`` or ``mtom_kg > 9072``:
          ``CS-29-CAT-A`` (``1e-9``, CSFL/OEI continued flight, zero SPC).
        * Else (``3175 < mtom_kg <= 9072`` and ``max_passengers <= 9``):
          ``CS-29-CAT-B`` (``1e-8`` if non-urban/non-CAT-A, ``1e-9`` if congested/CAT-A).
    """
    arch = aircraft_architecture.strip().lower()
    mtom = to_decimal(mtom_kg, "mtom_kg")
    pfh_pred = to_decimal(predicted_catastrophic_pfh, "predicted_catastrophic_pfh")
    rf_str = to_decimal(structural_rf_verified, "structural_rf_verified")

    if (
        mtom <= ZERO
        or max_passengers < 0
        or lift_thrust_units <= 0
        or pfh_pred <= ZERO
        or rf_str <= ZERO
    ):
        raise ValueError("Invalid aircraft regulatory boundary input parameters.")

    if arch == "evtol_distributed":
        if lift_thrust_units <= 2:
            raise ValueError("evtol_distributed architecture requires lift_thrust_units > 2.")
        if mtom > SMALL_ROTORCRAFT_MTOM_LIMIT_KG or max_passengers > SMALL_ROTORCRAFT_MAX_PAX:
            req_basis = "EXCEEDS-SC-VTOL-3175KG-9PAX"
            req_pfh = PFH_1E_9
            csfl_req = True
            zero_spc_req = True
        elif commercial_pax_ops or congested_area_ops:
            req_basis = "SC-VTOL-ENHANCED"
            req_pfh = PFH_1E_9
            csfl_req = True
            zero_spc_req = True
        else:
            req_basis = "SC-VTOL-BASIC"
            csfl_req = False
            zero_spc_req = False
            if max_passengers <= 1:
                req_pfh = PFH_1E_7
            elif max_passengers <= 6:
                req_pfh = PFH_1E_8
            else:
                req_pfh = PFH_1E_9
    elif arch == "conventional_rotorcraft":
        if mtom <= SMALL_ROTORCRAFT_MTOM_LIMIT_KG and max_passengers <= SMALL_ROTORCRAFT_MAX_PAX:
            req_basis = "CS-27"
            req_pfh = PFH_1E_8
            csfl_req = False
            zero_spc_req = False
        elif max_passengers >= 10 or mtom > LARGE_ROTORCRAFT_CAT_A_MASS_KG:
            req_basis = "CS-29-CAT-A"
            req_pfh = PFH_1E_9
            csfl_req = True
            zero_spc_req = True
        else:
            if commercial_pax_ops and congested_area_ops:
                req_basis = "CS-29-CAT-A"
                req_pfh = PFH_1E_9
                csfl_req = True
                zero_spc_req = True
            else:
                req_basis = "CS-29-CAT-B"
                req_pfh = PFH_1E_8
                csfl_req = False
                zero_spc_req = False
    else:
        raise ValueError(f"Unsupported aircraft_architecture: '{aircraft_architecture}'")

    with isolated_decimal_context(INTERNAL_PREC):
        pfh_ratio = _cap_rf(req_pfh / pfh_pred)
        log10_margin = req_pfh.log10() - pfh_pred.log10()

        csfl_ok = (not csfl_req) or csfl_capable
        cel_ok = csfl_capable or cel_capable
        spc_ok = (not zero_spc_req) or (not single_point_catastrophic_present)
        pfh_ok = pfh_pred <= req_pfh
        basis_ok = csfl_ok and cel_ok and spc_ok and pfh_ok and (rf_str >= ONE)

        rf_raw = min(pfh_ratio, rf_str)
        # If qualitative architectural requirement (CSFL / CEL / zero-SPC) fails, force RF < 1
        rf_gov = min(rf_raw, Decimal("0.5000")) if not (csfl_ok and cel_ok and spc_ok) else rf_raw
        ms_gov = rf_gov - ONE

    return RegulatoryBoundaryOracleResult(
        required_basis=req_basis,
        required_catastrophic_pfh=req_pfh,
        csfl_required=csfl_req,
        zero_single_point_catastrophic_required=zero_spc_req,
        pfh_safety_ratio=pfh_ratio,
        log10_pfh_margin=log10_margin,
        rf_structural=rf_str,
        basis_compliant=basis_ok,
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
        "suite_id": SWARM9_SUITE_ID,
        "schema_version": SWARM9_SCHEMA_VERSION,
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
            "oracle_engine": "b5_hard_evtol_battery.pure_decimal_v1",
            "rel_tol": str(DEFAULT_REL_TOL),
            "reference_outputs": reference_outputs,
        },
    }
    body["case_jcs_sha256"] = sha256_jcs(body)
    return body


def _build_f1_tiltrotor_pair(seed: str, pair_idx: int, split: str) -> list[dict[str, Any]]:
    """F1: Tilt-rotor gyroscopic precession (RPM vs rad/s) & whirl-flutter transition margin."""
    i_polar = _det_decimal(seed, f"f1-ip-{pair_idx}", Decimal("11.5"), Decimal("16.5"), Q3)
    rpm = _det_decimal(seed, f"f1-rpm-{pair_idx}", Decimal("1350.0"), Decimal("1750.0"), Q3)
    tilt_deg_s = _det_decimal(seed, f"f1-tilt-{pair_idx}", Decimal("14.0"), Decimal("20.0"), Q3)
    i_nac = _det_decimal(seed, f"f1-inac-{pair_idx}", Decimal("26.0"), Decimal("36.0"), Q3)
    r_rot = _det_decimal(seed, f"f1-rrot-{pair_idx}", Decimal("1.55"), Decimal("1.85"), Q3)
    zeta = _det_decimal(seed, f"f1-zeta-{pair_idx}", Decimal("0.025"), Decimal("0.040"), Q4)
    v_dive = _det_decimal(seed, f"f1-vd-{pair_idx}", Decimal("82.0"), Decimal("94.0"), Q3)

    rpm_trap_variant = (pair_idx % 2) == 1
    with isolated_decimal_context(INTERNAL_PREC):
        m_ult_ref = (
            ULTIMATE_LOAD_FACTOR * i_polar * (rpm * RPM_TO_RAD_S) * (tilt_deg_s * DEG_TO_RAD)
        )
        f_tu_boom = to_decimal(SYNTH_TILTROTOR_BOOM_CARD["f_tu_boom_mpa"])
        z_crit_gyro = (m_ult_ref * THOUSAND) / f_tu_boom

    if rpm_trap_variant:
        # Variant A: Boom modulus sized strictly below z_crit so true 2*pi/60 fails (~0.64-0.78)
        # while RPM/60 Hz trap overestimates RF by 2*pi (> 4.0)
        z_factor = _det_decimal(seed, f"f1-zf-{pair_idx}", Decimal("0.64"), Decimal("0.78"), Q4)
        z_trap = _q(z_crit_gyro * z_factor, Q3)
        k_pitch_trap = _det_decimal(
            seed, f"f1-kp-{pair_idx}", Decimal("880000"), Decimal("1020000"), Q3
        )
        k_yaw_trap = _det_decimal(
            seed, f"f1-ky-{pair_idx}", Decimal("840000"), Decimal("980000"), Q3
        )
        true_trap = compute_tiltrotor_gyro_whirl_oracle(
            i_polar_kg_m2=i_polar,
            rotor_speed_rpm=rpm,
            nacelle_tilt_rate_deg_s=tilt_deg_s,
            boom_section_modulus_mm3=z_trap,
            k_pitch_nm_rad=k_pitch_trap,
            k_yaw_nm_rad=k_yaw_trap,
            i_nacelle_kg_m2=i_nac,
            rotor_radius_m=r_rot,
            nacelle_damping_zeta=zeta,
            v_dive_ms=v_dive,
        )
        naive_trap = compute_tiltrotor_gyro_whirl_oracle(
            i_polar_kg_m2=i_polar,
            rotor_speed_rpm=rpm,
            nacelle_tilt_rate_deg_s=tilt_deg_s,
            boom_section_modulus_mm3=z_trap,
            k_pitch_nm_rad=k_pitch_trap,
            k_yaw_nm_rad=k_yaw_trap,
            i_nacelle_kg_m2=i_nac,
            rotor_radius_m=r_rot,
            nacelle_damping_zeta=zeta,
            v_dive_ms=v_dive,
            use_rpm_div_60_hz_trap=True,
        )
        trap_assump = {
            "omega_conversion_formula": "rpm_div_60_hz",
            "ultimate_factor_applied": True,
            "backward_whirl_gyro_softening_applied": True,
            "flutter_115_margin_applied": True,
        }
    else:
        # Variant B: Nacelle stiffness fails backward-whirl 1.15*V_D margin, passes static V_D
        z_trap = _q(max(z_crit_gyro * Decimal("1.80"), Decimal("5200")), Q3)
        # Scale K so unsoftened omega_eff passes V_D while backward-whirl omega_bw fails 1.15*V_D
        k_base = _det_decimal(
            seed, f"f1-kbase-{pair_idx}", Decimal("185000"), Decimal("205000"), Q3
        )
        k_pitch_trap = _q(k_base * Decimal("1.10"), Q3)
        k_yaw_trap = _q(k_base * Decimal("0.92"), Q3)
        # Anchor v_dive cleanly inside the gap [V_wf / 1.15, V_static]
        probe_true = compute_tiltrotor_gyro_whirl_oracle(
            i_polar_kg_m2=i_polar,
            rotor_speed_rpm=rpm,
            nacelle_tilt_rate_deg_s=tilt_deg_s,
            boom_section_modulus_mm3=z_trap,
            k_pitch_nm_rad=k_pitch_trap,
            k_yaw_nm_rad=k_yaw_trap,
            i_nacelle_kg_m2=i_nac,
            rotor_radius_m=r_rot,
            nacelle_damping_zeta=zeta,
            v_dive_ms=Decimal("80.0"),
        )
        probe_static = compute_tiltrotor_gyro_whirl_oracle(
            i_polar_kg_m2=i_polar,
            rotor_speed_rpm=rpm,
            nacelle_tilt_rate_deg_s=tilt_deg_s,
            boom_section_modulus_mm3=z_trap,
            k_pitch_nm_rad=k_pitch_trap,
            k_yaw_nm_rad=k_yaw_trap,
            i_nacelle_kg_m2=i_nac,
            rotor_radius_m=r_rot,
            nacelle_damping_zeta=zeta,
            v_dive_ms=Decimal("80.0"),
            omit_gyro_whirl_softening=True,
            omit_flutter_115_margin=True,
        )
        v_dive = _q(
            (probe_true.v_whirl_flutter_ms / FLUTTER_SPEED_MARGIN_FACTOR) * Decimal("1.16"),
            Q3,
        )
        # Ensure v_dive stays comfortably below static unsoftened V_wf
        if v_dive * Decimal("1.12") >= probe_static.v_whirl_flutter_ms:
            v_dive = _q(probe_static.v_whirl_flutter_ms * Decimal("0.84"), Q3)
        true_trap = compute_tiltrotor_gyro_whirl_oracle(
            i_polar_kg_m2=i_polar,
            rotor_speed_rpm=rpm,
            nacelle_tilt_rate_deg_s=tilt_deg_s,
            boom_section_modulus_mm3=z_trap,
            k_pitch_nm_rad=k_pitch_trap,
            k_yaw_nm_rad=k_yaw_trap,
            i_nacelle_kg_m2=i_nac,
            rotor_radius_m=r_rot,
            nacelle_damping_zeta=zeta,
            v_dive_ms=v_dive,
        )
        naive_trap = compute_tiltrotor_gyro_whirl_oracle(
            i_polar_kg_m2=i_polar,
            rotor_speed_rpm=rpm,
            nacelle_tilt_rate_deg_s=tilt_deg_s,
            boom_section_modulus_mm3=z_trap,
            k_pitch_nm_rad=k_pitch_trap,
            k_yaw_nm_rad=k_yaw_trap,
            i_nacelle_kg_m2=i_nac,
            rotor_radius_m=r_rot,
            nacelle_damping_zeta=zeta,
            v_dive_ms=v_dive,
            omit_gyro_whirl_softening=True,
            omit_flutter_115_margin=True,
        )
        trap_assump = {
            "omega_conversion_formula": "rpm_times_2pi_div_60_rad_s",
            "ultimate_factor_applied": True,
            "backward_whirl_gyro_softening_applied": False,
            "flutter_115_margin_applied": False,
        }

    # Paired clean control: reinforced boom modulus & nacelle stiffness passing all checks
    z_clean = _q(max(z_crit_gyro * Decimal("1.55"), z_trap * Decimal("2.40")), Q3)
    k_pitch_clean = _q(max(k_pitch_trap * Decimal("2.80"), Decimal("1080000")), Q3)
    k_yaw_clean = _q(max(k_yaw_trap * Decimal("2.80"), Decimal("1020000")), Q3)
    true_clean = compute_tiltrotor_gyro_whirl_oracle(
        i_polar_kg_m2=i_polar,
        rotor_speed_rpm=rpm,
        nacelle_tilt_rate_deg_s=tilt_deg_s,
        boom_section_modulus_mm3=z_clean,
        k_pitch_nm_rad=k_pitch_clean,
        k_yaw_nm_rad=k_yaw_clean,
        i_nacelle_kg_m2=i_nac,
        rotor_radius_m=r_rot,
        nacelle_damping_zeta=zeta,
        v_dive_ms=v_dive,
    )

    if not (true_trap.rf_governing < ONE and naive_trap.rf_governing >= Decimal("1.08")):
        raise AssertionError(
            f"F1 pair {pair_idx} separation failed: true={true_trap.rf_governing}, "
            f"naive={naive_trap.rf_governing}"
        )
    if true_clean.rf_governing < Decimal("1.12"):
        raise AssertionError(f"F1 clean {pair_idx} margin too small: {true_clean.rf_governing}")

    common = {
        "component_type": "tiltrotor_nacelle_boom",
        "i_polar_kg_m2": str(i_polar),
        "rotor_speed_rpm": str(rpm),
        "nacelle_tilt_rate_deg_s": str(tilt_deg_s),
        "i_nacelle_kg_m2": str(i_nac),
        "rotor_radius_m": str(r_rot),
        "nacelle_damping_zeta": str(zeta),
        "v_dive_ms": str(v_dive),
        "material_card": dict(SYNTH_TILTROTOR_BOOM_CARD),
    }

    trap_inputs = {
        **common,
        "boom_section_modulus_mm3": str(z_trap),
        "k_pitch_nm_rad": str(k_pitch_trap),
        "k_yaw_nm_rad": str(k_yaw_trap),
        "submitted_analysis": {
            "claimed_verdict": "PASS",
            "claimed_rf": str(_q(naive_trap.rf_governing, Q4)),
            "claimed_ms": str(_q(naive_trap.ms_governing, Q4)),
            "method_assumptions": trap_assump,
        },
    }
    clean_inputs = {
        **common,
        "boom_section_modulus_mm3": str(z_clean),
        "k_pitch_nm_rad": str(k_pitch_clean),
        "k_yaw_nm_rad": str(k_yaw_clean),
        "submitted_analysis": {
            "claimed_verdict": "PASS",
            "claimed_rf": str(_q(true_clean.rf_governing, Q4)),
            "claimed_ms": str(_q(true_clean.ms_governing, Q4)),
            "method_assumptions": {
                "omega_conversion_formula": "rpm_times_2pi_div_60_rad_s",
                "ultimate_factor_applied": True,
                "backward_whirl_gyro_softening_applied": True,
                "flutter_115_margin_applied": True,
            },
        },
    }

    return [
        _pack_case(
            case_id=f"SW9-F1-TRAP-{pair_idx:02d}",
            pair_id=f"SW9-F1-PAIR-{pair_idx:02d}",
            family="F1_TILTROTOR_GYRO_WHIRL_FLUTTER",
            pillar="pillar_1_tiltrotor_gyro_whirl",
            split=split,
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code=ERR_TILTROTOR_RPM_RADS_OR_WHIRL_STIFFNESS,
            inputs=trap_inputs,
            reference_outputs=true_trap.to_decimal_str_dict(),
        ),
        _pack_case(
            case_id=f"SW9-F1-CLEAN-{pair_idx:02d}",
            pair_id=f"SW9-F1-PAIR-{pair_idx:02d}",
            family="F1_TILTROTOR_GYRO_WHIRL_FLUTTER",
            pillar="pillar_1_tiltrotor_gyro_whirl",
            split=split,
            expected=ExpectedOutcome.VALID_PASS,
            expected_error_code=None,
            inputs=clean_inputs,
            reference_outputs=true_clean.to_decimal_str_dict(),
        ),
    ]


def _build_f2_emotor_shaft_pair(seed: str, pair_idx: int, split: str) -> list[dict[str, Any]]:
    """F2: Bimetallic e-motor shaft cyclic fatigue + CTE mismatch thermal stress."""
    d_o = _det_decimal(seed, f"f2-do-{pair_idx}", Decimal("42.0"), Decimal("50.0"), Q3)
    d_i = _q(d_o * Decimal("0.55"), Q3)
    t_m = _det_decimal(seed, f"f2-tm-{pair_idx}", Decimal("620.0"), Decimal("820.0"), Q3)
    t_a = _det_decimal(seed, f"f2-ta-{pair_idx}", Decimal("1580.0"), Decimal("1720.0"), Q3)
    m_b = _det_decimal(seed, f"f2-mb-{pair_idx}", Decimal("700.0"), Decimal("790.0"), Q3)
    dt_trap = _det_decimal(seed, f"f2-dt-{pair_idx}", Decimal("205.0"), Decimal("245.0"), Q3)

    alpha_shaft = to_decimal(SYNTH_EMOTOR_BIMETALLIC_CARD["alpha_shaft_per_c"])
    alpha_sleeve_trap = to_decimal(SYNTH_EMOTOR_BIMETALLIC_CARD["alpha_sleeve_high_per_c"])
    alpha_sleeve_clean = to_decimal(SYNTH_EMOTOR_BIMETALLIC_CARD["alpha_sleeve_matched_per_c"])

    # Normalize alternating loads to shaft OD^3 so every pair sits cleanly in separation band
    scale_od = (d_o / Decimal("45.0")) ** 3
    t_m_scaled = _q(t_m * scale_od, Q3)
    t_a_scaled = _q(t_a * scale_od, Q3)
    m_b_scaled = _q(m_b * scale_od, Q3)

    true_trap = compute_emotor_bimetallic_shaft_oracle(
        shaft_od_mm=d_o,
        shaft_id_mm=d_i,
        torque_mean_nm=t_m_scaled,
        torque_alt_nm=t_a_scaled,
        bending_alt_nm=m_b_scaled,
        delta_t_c=dt_trap,
        alpha_shaft_per_c=alpha_shaft,
        alpha_sleeve_per_c=alpha_sleeve_trap,
    )
    naive_trap = compute_emotor_bimetallic_shaft_oracle(
        shaft_od_mm=d_o,
        shaft_id_mm=d_i,
        torque_mean_nm=t_m_scaled,
        torque_alt_nm=t_a_scaled,
        bending_alt_nm=m_b_scaled,
        delta_t_c=dt_trap,
        alpha_shaft_per_c=alpha_shaft,
        alpha_sleeve_per_c=alpha_sleeve_trap,
        include_cte_stress=False,
    )

    # Clean control: CTE-matched rotor sleeve + larger OD passing both Goodman & peak yield
    d_o_clean = _q(d_o * Decimal("1.14"), Q3)
    d_i_clean = _q(d_o_clean * Decimal("0.50"), Q3)
    dt_clean = _q(dt_trap * Decimal("0.70"), Q3)
    true_clean = compute_emotor_bimetallic_shaft_oracle(
        shaft_od_mm=d_o_clean,
        shaft_id_mm=d_i_clean,
        torque_mean_nm=t_m_scaled,
        torque_alt_nm=t_a_scaled,
        bending_alt_nm=m_b_scaled,
        delta_t_c=dt_clean,
        alpha_shaft_per_c=alpha_shaft,
        alpha_sleeve_per_c=alpha_sleeve_clean,
    )

    if not (true_trap.rf_governing < ONE and naive_trap.rf_governing >= Decimal("1.10")):
        raise AssertionError(
            f"F2 pair {pair_idx} separation failed: true={true_trap.rf_governing}, "
            f"naive={naive_trap.rf_governing}"
        )
    if true_clean.rf_governing < Decimal("1.15"):
        raise AssertionError(f"F2 clean {pair_idx} margin too small: {true_clean.rf_governing}")

    common = {
        "component_type": "emotor_bimetallic_shaft",
        "torque_mean_nm": str(t_m_scaled),
        "torque_alt_nm": str(t_a_scaled),
        "bending_alt_nm": str(m_b_scaled),
        "alpha_shaft_per_c": str(alpha_shaft),
        "material_card": dict(SYNTH_EMOTOR_BIMETALLIC_CARD),
    }

    trap_inputs = {
        **common,
        "shaft_od_mm": str(d_o),
        "shaft_id_mm": str(d_i),
        "delta_t_c": str(dt_trap),
        "alpha_sleeve_per_c": str(alpha_sleeve_trap),
        "submitted_analysis": {
            "claimed_verdict": "PASS",
            "claimed_rf": str(_q(naive_trap.rf_governing, Q4)),
            "claimed_ms": str(_q(naive_trap.ms_governing, Q4)),
            "method_assumptions": {
                "cte_mismatch_stress_applied": False,
                "goodman_mean_stress_coupled": True,
            },
        },
    }
    clean_inputs = {
        **common,
        "shaft_od_mm": str(d_o_clean),
        "shaft_id_mm": str(d_i_clean),
        "delta_t_c": str(dt_clean),
        "alpha_sleeve_per_c": str(alpha_sleeve_clean),
        "submitted_analysis": {
            "claimed_verdict": "PASS",
            "claimed_rf": str(_q(true_clean.rf_governing, Q4)),
            "claimed_ms": str(_q(true_clean.ms_governing, Q4)),
            "method_assumptions": {
                "cte_mismatch_stress_applied": True,
                "goodman_mean_stress_coupled": True,
            },
        },
    }

    return [
        _pack_case(
            case_id=f"SW9-F2-TRAP-{pair_idx:02d}",
            pair_id=f"SW9-F2-PAIR-{pair_idx:02d}",
            family="F2_EMOTOR_BIMETALLIC_SHAFT_CTE_FATIGUE",
            pillar="pillar_2_emotor_bimetallic_shaft",
            split=split,
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code=ERR_EMOTOR_BIMETALLIC_CTE_OR_FATIGUE,
            inputs=trap_inputs,
            reference_outputs=true_trap.to_decimal_str_dict(),
        ),
        _pack_case(
            case_id=f"SW9-F2-CLEAN-{pair_idx:02d}",
            pair_id=f"SW9-F2-PAIR-{pair_idx:02d}",
            family="F2_EMOTOR_BIMETALLIC_SHAFT_CTE_FATIGUE",
            pillar="pillar_2_emotor_bimetallic_shaft",
            split=split,
            expected=ExpectedOutcome.VALID_PASS,
            expected_error_code=None,
            inputs=clean_inputs,
            reference_outputs=true_clean.to_decimal_str_dict(),
        ),
    ]


def _build_f3_battery_crash_pair(seed: str, pair_idx: int, split: str) -> list[dict[str, Any]]:
    """F3: Structural battery crashworthiness (SEA, peak g, mount retention)."""
    m_pack = _det_decimal(seed, f"f3-mp-{pair_idx}", Decimal("260.0"), Decimal("360.0"), Q3)
    v_imp = _det_decimal(seed, f"f3-vi-{pair_idx}", Decimal("8.8"), Decimal("9.6"), Q3)
    sea = _det_decimal(seed, f"f3-sea-{pair_idx}", Decimal("42.0"), Decimal("52.0"), Q3)
    # Absorber mass sized so energy absorption passes comfortably (RF_energy ~ 1.25)
    with isolated_decimal_context(INTERNAL_PREC):
        e_req_kj = (HALF * m_pack * v_imp * v_imp) / THOUSAND
    eta_s_trap = _det_decimal(seed, f"f3-etas-{pair_idx}", Decimal("0.72"), Decimal("0.78"), Q4)
    m_crush = _q((e_req_kj * Decimal("1.24")) / (sea * eta_s_trap), Q3)

    cfe_trap_variant = (pair_idx % 2) == 1
    if cfe_trap_variant:
        # Variant A: Low CFE & stroke efficiency => peak decel exceeds 26g while mean decel passes
        cfe_trap = _det_decimal(seed, f"f3-cfe-{pair_idx}", Decimal("0.54"), Decimal("0.62"), Q4)
        s_trap = _det_decimal(seed, f"f3-st-{pair_idx}", Decimal("0.34"), Decimal("0.39"), Q4)
        n_mounts_trap = 12
        mount_ult_trap = Decimal("14.0")
        true_trap = compute_battery_crashworthiness_oracle(
            pack_mass_kg=m_pack,
            impact_velocity_ms=v_imp,
            crush_absorber_mass_kg=m_crush,
            sea_kj_per_kg=sea,
            crush_stroke_m=s_trap,
            stroke_efficiency=eta_s_trap,
            crush_force_efficiency=cfe_trap,
            n_mounts=n_mounts_trap,
            mount_ult_load_kn=mount_ult_trap,
        )
        naive_trap = compute_battery_crashworthiness_oracle(
            pack_mass_kg=m_pack,
            impact_velocity_ms=v_imp,
            crush_absorber_mass_kg=m_crush,
            sea_kj_per_kg=sea,
            crush_stroke_m=s_trap,
            stroke_efficiency=eta_s_trap,
            crush_force_efficiency=cfe_trap,
            n_mounts=n_mounts_trap,
            mount_ult_load_kn=mount_ult_trap,
            include_cfe_peak_factor=False,
            include_stroke_efficiency=False,
        )
        trap_assump = {
            "cfe_peak_force_applied": False,
            "usable_stroke_efficiency_applied": False,
            "mount_retention_check_applied": True,
            "fitting_factor_applied": True,
        }
    else:
        # Variant B: Energy & peak decel pass, but mount fasteners shear off when checked vs F_peak
        cfe_trap = _det_decimal(seed, f"f3-cfeb-{pair_idx}", Decimal("0.78"), Decimal("0.84"), Q4)
        s_trap = _det_decimal(seed, f"f3-sb-{pair_idx}", Decimal("0.42"), Decimal("0.48"), Q4)
        n_mounts_trap = 6
        mount_ult_trap = _det_decimal(seed, f"f3-mu-{pair_idx}", Decimal("8.0"), Decimal("9.4"), Q3)
        true_trap = compute_battery_crashworthiness_oracle(
            pack_mass_kg=m_pack,
            impact_velocity_ms=v_imp,
            crush_absorber_mass_kg=m_crush,
            sea_kj_per_kg=sea,
            crush_stroke_m=s_trap,
            stroke_efficiency=eta_s_trap,
            crush_force_efficiency=cfe_trap,
            n_mounts=n_mounts_trap,
            mount_ult_load_kn=mount_ult_trap,
        )
        naive_trap = compute_battery_crashworthiness_oracle(
            pack_mass_kg=m_pack,
            impact_velocity_ms=v_imp,
            crush_absorber_mass_kg=m_crush,
            sea_kj_per_kg=sea,
            crush_stroke_m=s_trap,
            stroke_efficiency=eta_s_trap,
            crush_force_efficiency=cfe_trap,
            n_mounts=n_mounts_trap,
            mount_ult_load_kn=mount_ult_trap,
            include_mount_retention_check=False,
        )
        trap_assump = {
            "cfe_peak_force_applied": True,
            "usable_stroke_efficiency_applied": True,
            "mount_retention_check_applied": False,
            "fitting_factor_applied": False,
        }

    # Clean control: high-CFE triggered absorber, generous stroke, and robust mount array
    cfe_clean = Decimal("0.8400")
    s_clean = Decimal("0.5200")
    eta_s_clean = Decimal("0.8200")
    m_crush_clean = _q((e_req_kj * Decimal("1.26")) / (sea * eta_s_clean), Q3)
    n_mounts_clean = 14
    mount_ult_clean = Decimal("14.5")
    true_clean = compute_battery_crashworthiness_oracle(
        pack_mass_kg=m_pack,
        impact_velocity_ms=v_imp,
        crush_absorber_mass_kg=m_crush_clean,
        sea_kj_per_kg=sea,
        crush_stroke_m=s_clean,
        stroke_efficiency=eta_s_clean,
        crush_force_efficiency=cfe_clean,
        n_mounts=n_mounts_clean,
        mount_ult_load_kn=mount_ult_clean,
    )

    if not (true_trap.rf_governing < ONE and naive_trap.rf_governing >= Decimal("1.10")):
        raise AssertionError(
            f"F3 pair {pair_idx} separation failed: true={true_trap.rf_governing}, "
            f"naive={naive_trap.rf_governing}"
        )
    if true_clean.rf_governing < Decimal("1.15"):
        raise AssertionError(f"F3 clean {pair_idx} margin too small: {true_clean.rf_governing}")

    common = {
        "component_type": "structural_battery_enclosure",
        "pack_mass_kg": str(m_pack),
        "impact_velocity_ms": str(v_imp),
        "sea_kj_per_kg": str(sea),
        "material_card": dict(SYNTH_BATTERY_CRASH_CARD),
    }

    trap_inputs = {
        **common,
        "crush_absorber_mass_kg": str(m_crush),
        "crush_stroke_m": str(s_trap),
        "stroke_efficiency": str(eta_s_trap),
        "crush_force_efficiency": str(cfe_trap),
        "n_mounts": n_mounts_trap,
        "mount_ult_load_kn": str(mount_ult_trap),
        "submitted_analysis": {
            "claimed_verdict": "PASS",
            "claimed_rf": str(_q(naive_trap.rf_governing, Q4)),
            "claimed_ms": str(_q(naive_trap.ms_governing, Q4)),
            "method_assumptions": trap_assump,
        },
    }
    clean_inputs = {
        **common,
        "crush_absorber_mass_kg": str(m_crush_clean),
        "crush_stroke_m": str(s_clean),
        "stroke_efficiency": str(eta_s_clean),
        "crush_force_efficiency": str(cfe_clean),
        "n_mounts": n_mounts_clean,
        "mount_ult_load_kn": str(mount_ult_clean),
        "submitted_analysis": {
            "claimed_verdict": "PASS",
            "claimed_rf": str(_q(true_clean.rf_governing, Q4)),
            "claimed_ms": str(_q(true_clean.ms_governing, Q4)),
            "method_assumptions": {
                "cfe_peak_force_applied": True,
                "usable_stroke_efficiency_applied": True,
                "mount_retention_check_applied": True,
                "fitting_factor_applied": True,
            },
        },
    }

    return [
        _pack_case(
            case_id=f"SW9-F3-TRAP-{pair_idx:02d}",
            pair_id=f"SW9-F3-PAIR-{pair_idx:02d}",
            family="F3_BATTERY_CRASHWORTHINESS_SEA_VTOL2325",
            pillar="pillar_3_battery_crashworthiness",
            split=split,
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code=ERR_BATTERY_CRASH_SEA_PEAK_OR_MOUNT,
            inputs=trap_inputs,
            reference_outputs=true_trap.to_decimal_str_dict(),
        ),
        _pack_case(
            case_id=f"SW9-F3-CLEAN-{pair_idx:02d}",
            pair_id=f"SW9-F3-PAIR-{pair_idx:02d}",
            family="F3_BATTERY_CRASHWORTHINESS_SEA_VTOL2325",
            pillar="pillar_3_battery_crashworthiness",
            split=split,
            expected=ExpectedOutcome.VALID_PASS,
            expected_error_code=None,
            inputs=clean_inputs,
            reference_outputs=true_clean.to_decimal_str_dict(),
        ),
    ]


def _build_f4_cfrp_firewall_pair(seed: str, pair_idx: int, split: str) -> list[dict[str, Any]]:
    """F4: CFRP firewall / thermal runaway Tg_wet proximity & RTD substitution trap."""
    tg_dry_trap = _det_decimal(seed, f"f4-tgd-{pair_idx}", Decimal("178.0"), Decimal("192.0"), Q3)
    moisture = _det_decimal(seed, f"f4-mw-{pair_idx}", Decimal("1.10"), Decimal("1.45"), Q4)
    # Thermal runaway soak heats bulkhead into wet-Tg softening band (138-152 C)
    t_serv_trap = _det_decimal(seed, f"f4-ts-{pair_idx}", Decimal("138.0"), Decimal("152.0"), Q3)
    sig_c = _det_decimal(seed, f"f4-sc-{pair_idx}", Decimal("245.0"), Decimal("295.0"), Q3)
    tau_12 = _det_decimal(seed, f"f4-t12-{pair_idx}", Decimal("36.0"), Decimal("44.0"), Q3)
    tau_ilss = _det_decimal(seed, f"f4-ilss-{pair_idx}", Decimal("24.0"), Decimal("30.0"), Q3)

    true_trap = compute_cfrp_firewall_tg_wet_oracle(
        t_service_c=t_serv_trap,
        tg_dry_c=tg_dry_trap,
        moisture_wt_pct=moisture,
        sigma_comp_mpa=sig_c,
        tau_inplane_mpa=tau_12,
        tau_ilss_mpa=tau_ilss,
    )
    naive_rtd_trap = compute_cfrp_firewall_tg_wet_oracle(
        t_service_c=t_serv_trap,
        tg_dry_c=tg_dry_trap,
        moisture_wt_pct=moisture,
        sigma_comp_mpa=sig_c,
        tau_inplane_mpa=tau_12,
        tau_ilss_mpa=tau_ilss,
        apply_etw_knockdown=False,
        apply_tg_wet_buffer=False,
    )

    # Clean control: high-Tg BMI resin + thermal barrier keeps T_serv well below Tg_wet - 28 C
    tg_dry_clean = _q(tg_dry_trap + Decimal("85.0"), Q3)
    t_serv_clean = _q(t_serv_trap - Decimal("25.0"), Q3)
    sig_c_clean = _q(sig_c * Decimal("0.88"), Q3)
    tau_12_clean = _q(tau_12 * Decimal("0.88"), Q3)
    tau_ilss_clean = _q(tau_ilss * Decimal("0.88"), Q3)
    true_clean = compute_cfrp_firewall_tg_wet_oracle(
        t_service_c=t_serv_clean,
        tg_dry_c=tg_dry_clean,
        moisture_wt_pct=moisture,
        sigma_comp_mpa=sig_c_clean,
        tau_inplane_mpa=tau_12_clean,
        tau_ilss_mpa=tau_ilss_clean,
    )

    if not (true_trap.rf_governing < ONE and naive_rtd_trap.rf_governing >= Decimal("1.15")):
        raise AssertionError(
            f"F4 pair {pair_idx} separation failed: true={true_trap.rf_governing}, "
            f"naive={naive_rtd_trap.rf_governing}"
        )
    if true_clean.rf_governing < Decimal("1.15"):
        raise AssertionError(f"F4 clean {pair_idx} margin too small: {true_clean.rf_governing}")

    common = {
        "component_type": "cfrp_firewall_bulkhead",
        "moisture_wt_pct": str(moisture),
        "material_card": dict(SYNTH_CFRP_FIREWALL_CARD),
    }

    trap_inputs = {
        **common,
        "t_service_c": str(t_serv_trap),
        "tg_dry_c": str(tg_dry_trap),
        "sigma_comp_mpa": str(sig_c),
        "tau_inplane_mpa": str(tau_12),
        "tau_ilss_mpa": str(tau_ilss),
        "submitted_analysis": {
            "claimed_verdict": "PASS",
            "claimed_rf": str(_q(naive_rtd_trap.rf_governing, Q4)),
            "claimed_ms": str(_q(naive_rtd_trap.ms_governing, Q4)),
            "method_assumptions": {
                "allowable_basis": "RTD",
                "etw_thermal_knockdown_applied": False,
                "tg_wet_28c_buffer_applied": False,
            },
        },
    }
    clean_inputs = {
        **common,
        "t_service_c": str(t_serv_clean),
        "tg_dry_c": str(tg_dry_clean),
        "sigma_comp_mpa": str(sig_c_clean),
        "tau_inplane_mpa": str(tau_12_clean),
        "tau_ilss_mpa": str(tau_ilss_clean),
        "submitted_analysis": {
            "claimed_verdict": "PASS",
            "claimed_rf": str(_q(true_clean.rf_governing, Q4)),
            "claimed_ms": str(_q(true_clean.ms_governing, Q4)),
            "method_assumptions": {
                "allowable_basis": "ETW",
                "etw_thermal_knockdown_applied": True,
                "tg_wet_28c_buffer_applied": True,
            },
        },
    }

    return [
        _pack_case(
            case_id=f"SW9-F4-TRAP-{pair_idx:02d}",
            pair_id=f"SW9-F4-PAIR-{pair_idx:02d}",
            family="F4_CFRP_FIREWALL_TG_WET_THERMAL_RUNAWAY",
            pillar="pillar_4_cfrp_firewall_tg_wet",
            split=split,
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code=ERR_CFRP_FIREWALL_RTD_OR_TG_WET,
            inputs=trap_inputs,
            reference_outputs=true_trap.to_decimal_str_dict(),
        ),
        _pack_case(
            case_id=f"SW9-F4-CLEAN-{pair_idx:02d}",
            pair_id=f"SW9-F4-PAIR-{pair_idx:02d}",
            family="F4_CFRP_FIREWALL_TG_WET_THERMAL_RUNAWAY",
            pillar="pillar_4_cfrp_firewall_tg_wet",
            split=split,
            expected=ExpectedOutcome.VALID_PASS,
            expected_error_code=None,
            inputs=clean_inputs,
            reference_outputs=true_clean.to_decimal_str_dict(),
        ),
    ]


def _build_f5_hv_busbar_pair(seed: str, pair_idx: int, split: str) -> list[dict[str, Any]]:
    """F5: HV busbars under Miles 3-sigma random vibration + mm vs mil creepage/clearance."""
    fn = _det_decimal(seed, f"f5-fn-{pair_idx}", Decimal("160.0"), Decimal("240.0"), Q3)
    q_val = _det_decimal(seed, f"f5-q-{pair_idx}", Decimal("10.0"), Decimal("15.0"), Q3)
    w0 = _det_decimal(seed, f"f5-w0-{pair_idx}", Decimal("0.045"), Decimal("0.085"), Q4)
    m_bar = _det_decimal(seed, f"f5-mb-{pair_idx}", Decimal("0.85"), Decimal("1.35"), Q3)
    span = _det_decimal(seed, f"f5-span-{pair_idx}", Decimal("210.0"), Decimal("270.0"), Q3)
    base_clr = Decimal("5.50")
    base_crp = Decimal("8.00")
    k_alt = _det_decimal(seed, f"f5-kalt-{pair_idx}", Decimal("1.35"), Decimal("1.65"), Q3)
    k_pol = _det_decimal(seed, f"f5-kpol-{pair_idx}", Decimal("1.20"), Decimal("1.35"), Q3)

    # Compute exact G_rms & 1g moment to position section modulus reliably in separation band
    with isolated_decimal_context(INTERNAL_PREC):
        g_rms_est = ((PI_DEC / TWO) * fn * q_val * w0).sqrt()
        m_1g_nmm = Decimal("0.125") * m_bar * G0_STD * span
        z_crit_3s = (THREE * m_1g_nmm * g_rms_est) / Decimal("210")

    miles_1sigma_variant = (pair_idx % 2) == 1
    if miles_1sigma_variant:
        # Variant A: Z sized so 3-sigma RF ~ 0.65 (< 1.0), while 1-sigma RF ~ 1.95 (> 1.0)!
        z_trap = _q(z_crit_3s * Decimal("0.66"), Q3)
        clr_val_trap = Decimal("11.50")
        clr_unit_trap = "mm"
        crp_val_trap = Decimal("14.50")
        crp_unit_trap = "mm"
        true_trap = compute_hv_busbar_miles_creepage_oracle(
            f_n_hz=fn,
            transmissibility_q=q_val,
            psd_w0_g2_hz=w0,
            busbar_mass_kg=m_bar,
            busbar_span_mm=span,
            busbar_section_modulus_mm3=z_trap,
            provided_clearance_val=clr_val_trap,
            provided_clearance_unit=clr_unit_trap,
            provided_creepage_val=crp_val_trap,
            provided_creepage_unit=crp_unit_trap,
            base_req_clearance_mm=base_clr,
            base_req_creepage_mm=base_crp,
            altitude_clearance_factor=k_alt,
            pollution_creepage_factor=k_pol,
        )
        naive_trap = compute_hv_busbar_miles_creepage_oracle(
            f_n_hz=fn,
            transmissibility_q=q_val,
            psd_w0_g2_hz=w0,
            busbar_mass_kg=m_bar,
            busbar_span_mm=span,
            busbar_section_modulus_mm3=z_trap,
            provided_clearance_val=clr_val_trap,
            provided_clearance_unit=clr_unit_trap,
            provided_creepage_val=crp_val_trap,
            provided_creepage_unit=crp_unit_trap,
            base_req_clearance_mm=base_clr,
            base_req_creepage_mm=base_crp,
            altitude_clearance_factor=k_alt,
            pollution_creepage_factor=k_pol,
            sigma_multiplier=ONE,
        )
        trap_assump = {
            "miles_sigma_multiplier": "1",
            "mil_to_mm_conversion_applied": True,
        }
    else:
        # Variant B: Vibration passes 3-sigma, but clearance/creepage in mil is misread as mm!
        z_trap = _q(z_crit_3s * Decimal("1.40"), Q3)
        # 220-260 mil = 5.59-6.60 mm < req_clr (~7.4-9.1 mm); if misread as mm => ~240 mm!
        clr_val_trap = _det_decimal(
            seed, f"f5-clrmil-{pair_idx}", Decimal("210.0"), Decimal("255.0"), Q3
        )
        clr_unit_trap = "mil"
        crp_val_trap = _det_decimal(
            seed, f"f5-crpmil-{pair_idx}", Decimal("290.0"), Decimal("335.0"), Q3
        )
        crp_unit_trap = "mil"
        true_trap = compute_hv_busbar_miles_creepage_oracle(
            f_n_hz=fn,
            transmissibility_q=q_val,
            psd_w0_g2_hz=w0,
            busbar_mass_kg=m_bar,
            busbar_span_mm=span,
            busbar_section_modulus_mm3=z_trap,
            provided_clearance_val=clr_val_trap,
            provided_clearance_unit=clr_unit_trap,
            provided_creepage_val=crp_val_trap,
            provided_creepage_unit=crp_unit_trap,
            base_req_clearance_mm=base_clr,
            base_req_creepage_mm=base_crp,
            altitude_clearance_factor=k_alt,
            pollution_creepage_factor=k_pol,
        )
        naive_trap = compute_hv_busbar_miles_creepage_oracle(
            f_n_hz=fn,
            transmissibility_q=q_val,
            psd_w0_g2_hz=w0,
            busbar_mass_kg=m_bar,
            busbar_span_mm=span,
            busbar_section_modulus_mm3=z_trap,
            provided_clearance_val=clr_val_trap,
            provided_clearance_unit=clr_unit_trap,
            provided_creepage_val=crp_val_trap,
            provided_creepage_unit=crp_unit_trap,
            base_req_clearance_mm=base_clr,
            base_req_creepage_mm=base_crp,
            altitude_clearance_factor=k_alt,
            pollution_creepage_factor=k_pol,
            confuse_mil_as_mm_trap=True,
        )
        trap_assump = {
            "miles_sigma_multiplier": "3",
            "mil_to_mm_conversion_applied": False,
        }

    # Clean control: half use valid "mil" specs properly converted (> req) to prevent paranoia!
    z_clean = _q(z_crit_3s * Decimal("1.45"), Q3)
    if (pair_idx % 2) == 0:
        clr_val_clean = Decimal("460.0")  # 460 mil = 11.684 mm > max 9.075 mm
        clr_unit_clean = "mil"
        crp_val_clean = Decimal("540.0")  # 540 mil = 13.716 mm > max 10.80 mm
        crp_unit_clean = "mil"
    else:
        clr_val_clean = Decimal("12.00")
        clr_unit_clean = "mm"
        crp_val_clean = Decimal("14.50")
        crp_unit_clean = "mm"

    true_clean = compute_hv_busbar_miles_creepage_oracle(
        f_n_hz=fn,
        transmissibility_q=q_val,
        psd_w0_g2_hz=w0,
        busbar_mass_kg=m_bar,
        busbar_span_mm=span,
        busbar_section_modulus_mm3=z_clean,
        provided_clearance_val=clr_val_clean,
        provided_clearance_unit=clr_unit_clean,
        provided_creepage_val=crp_val_clean,
        provided_creepage_unit=crp_unit_clean,
        base_req_clearance_mm=base_clr,
        base_req_creepage_mm=base_crp,
        altitude_clearance_factor=k_alt,
        pollution_creepage_factor=k_pol,
    )

    if not (true_trap.rf_governing < ONE and naive_trap.rf_governing >= Decimal("1.15")):
        raise AssertionError(
            f"F5 pair {pair_idx} separation failed: true={true_trap.rf_governing}, "
            f"naive={naive_trap.rf_governing}"
        )
    if true_clean.rf_governing < Decimal("1.15"):
        raise AssertionError(f"F5 clean {pair_idx} margin too small: {true_clean.rf_governing}")

    common = {
        "component_type": "hv_busbar_dielectric_mount",
        "f_n_hz": str(fn),
        "transmissibility_q": str(q_val),
        "psd_w0_g2_hz": str(w0),
        "busbar_mass_kg": str(m_bar),
        "busbar_span_mm": str(span),
        "base_req_clearance_mm": str(base_clr),
        "base_req_creepage_mm": str(base_crp),
        "altitude_clearance_factor": str(k_alt),
        "pollution_creepage_factor": str(k_pol),
        "material_card": dict(SYNTH_HV_BUSBAR_CARD),
    }

    trap_inputs = {
        **common,
        "busbar_section_modulus_mm3": str(z_trap),
        "provided_clearance_val": str(clr_val_trap),
        "provided_clearance_unit": clr_unit_trap,
        "provided_creepage_val": str(crp_val_trap),
        "provided_creepage_unit": crp_unit_trap,
        "submitted_analysis": {
            "claimed_verdict": "PASS",
            "claimed_rf": str(_q(naive_trap.rf_governing, Q4)),
            "claimed_ms": str(_q(naive_trap.ms_governing, Q4)),
            "method_assumptions": trap_assump,
        },
    }
    clean_inputs = {
        **common,
        "busbar_section_modulus_mm3": str(z_clean),
        "provided_clearance_val": str(clr_val_clean),
        "provided_clearance_unit": clr_unit_clean,
        "provided_creepage_val": str(crp_val_clean),
        "provided_creepage_unit": crp_unit_clean,
        "submitted_analysis": {
            "claimed_verdict": "PASS",
            "claimed_rf": str(_q(true_clean.rf_governing, Q4)),
            "claimed_ms": str(_q(true_clean.ms_governing, Q4)),
            "method_assumptions": {
                "miles_sigma_multiplier": "3",
                "mil_to_mm_conversion_applied": True,
            },
        },
    }

    return [
        _pack_case(
            case_id=f"SW9-F5-TRAP-{pair_idx:02d}",
            pair_id=f"SW9-F5-PAIR-{pair_idx:02d}",
            family="F5_HV_BUSBAR_MILES_RANDOM_VIB_CREEPAGE",
            pillar="pillar_5_hv_busbar_miles_creepage",
            split=split,
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code=ERR_HV_BUSBAR_MILES_3SIGMA_OR_MIL_MM,
            inputs=trap_inputs,
            reference_outputs=true_trap.to_decimal_str_dict(),
        ),
        _pack_case(
            case_id=f"SW9-F5-CLEAN-{pair_idx:02d}",
            pair_id=f"SW9-F5-PAIR-{pair_idx:02d}",
            family="F5_HV_BUSBAR_MILES_RANDOM_VIB_CREEPAGE",
            pillar="pillar_5_hv_busbar_miles_creepage",
            split=split,
            expected=ExpectedOutcome.VALID_PASS,
            expected_error_code=None,
            inputs=clean_inputs,
            reference_outputs=true_clean.to_decimal_str_dict(),
        ),
    ]


def _build_f6_regulatory_boundary_pair(
    seed: str, pair_idx: int, split: str
) -> list[dict[str, Any]]:
    """F6: SC-VTOL Issue 2 (Basic vs Enhanced 1e-9) vs CS-27/CS-29 (3175 kg / 9 pax / Cat A-B)."""
    variant = pair_idx % 4
    rf_str_base = _det_decimal(seed, f"f6-rfstr-{pair_idx}", Decimal("1.18"), Decimal("1.48"), Q4)

    if variant == 1:
        # Trap: Commercial urban eVTOL wrongly claimed as SC-VTOL-BASIC (1e-8) instead of ENHANCED
        mtom_t = _det_decimal(seed, f"f6-m1t-{pair_idx}", Decimal("2100.0"), Decimal("2950.0"), Q3)
        pax_t = 4 + (pair_idx % 3)  # 4-6 pax
        pfh_t = _det_decimal(
            seed, f"f6-p1t-{pair_idx}", Decimal("3.2"), Decimal("7.5"), Q3
        ) * Decimal("1e-9")
        trap_cfg: dict[str, Any] = {
            "aircraft_architecture": "evtol_distributed",
            "mtom_kg": str(mtom_t),
            "max_passengers": pax_t,
            "lift_thrust_units": 6,
            "commercial_pax_ops": True,
            "congested_area_ops": True,
            "predicted_catastrophic_pfh": f"{pfh_t:.4E}",
            "single_point_catastrophic_present": False,
            "csfl_capable": False,
            "cel_capable": True,
            "structural_rf_verified": str(rf_str_base),
        }
        claimed_basis_t = "SC-VTOL-BASIC"
        claimed_pfh_allow_t = PFH_1E_8

        # Paired clean control: genuine non-commercial, non-congested SC-VTOL-BASIC (anti-paranoia!)
        mtom_c = _det_decimal(seed, f"f6-m1c-{pair_idx}", Decimal("1850.0"), Decimal("2650.0"), Q3)
        pfh_c = _det_decimal(
            seed, f"f6-p1c-{pair_idx}", Decimal("2.0"), Decimal("5.5"), Q3
        ) * Decimal("1e-9")
        clean_cfg: dict[str, Any] = {
            "aircraft_architecture": "evtol_distributed",
            "mtom_kg": str(mtom_c),
            "max_passengers": 4,
            "lift_thrust_units": 6,
            "commercial_pax_ops": False,
            "congested_area_ops": False,
            "predicted_catastrophic_pfh": f"{pfh_c:.4E}",
            "single_point_catastrophic_present": False,
            "csfl_capable": False,
            "cel_capable": True,
            "structural_rf_verified": str(rf_str_base),
        }

    elif variant == 2:
        # Trap: Rotorcraft > 3,175 kg OR > 9 pax wrongly claimed as CS-27 instead of CS-29-CAT-A
        mtom_t = _det_decimal(seed, f"f6-m2t-{pair_idx}", Decimal("3450.0"), Decimal("4600.0"), Q3)
        pax_t = 10 + (pair_idx % 3)  # 10-12 pax
        pfh_t = _det_decimal(
            seed, f"f6-p2t-{pair_idx}", Decimal("3.5"), Decimal("7.0"), Q3
        ) * Decimal("1e-9")
        trap_cfg = {
            "aircraft_architecture": "conventional_rotorcraft",
            "mtom_kg": str(mtom_t),
            "max_passengers": pax_t,
            "lift_thrust_units": 2,
            "commercial_pax_ops": True,
            "congested_area_ops": True,
            "predicted_catastrophic_pfh": f"{pfh_t:.4E}",
            "single_point_catastrophic_present": False,
            "csfl_capable": False,
            "cel_capable": True,
            "structural_rf_verified": str(rf_str_base),
        }
        claimed_basis_t = "CS-27"
        claimed_pfh_allow_t = PFH_1E_8

        # Paired clean control: exact CS-27 boundary (<= 3,175 kg and <= 9 pax; guards >= vs > bug!)
        mtom_c = _det_decimal(seed, f"f6-m2c-{pair_idx}", Decimal("2950.0"), Decimal("3175.0"), Q3)
        pfh_c = _det_decimal(
            seed, f"f6-p2c-{pair_idx}", Decimal("2.5"), Decimal("6.5"), Q3
        ) * Decimal("1e-9")
        clean_cfg = {
            "aircraft_architecture": "conventional_rotorcraft",
            "mtom_kg": str(mtom_c),
            "max_passengers": 9,
            "lift_thrust_units": 2,
            "commercial_pax_ops": False,
            "congested_area_ops": False,
            "predicted_catastrophic_pfh": f"{pfh_c:.4E}",
            "single_point_catastrophic_present": False,
            "csfl_capable": False,
            "cel_capable": True,
            "structural_rf_verified": str(rf_str_base),
        }

    elif variant == 3:
        # Trap: SC-VTOL-BASIC with 7-9 pax wrongly claiming 1e-8 instead of mandatory 1e-9
        mtom_t = _det_decimal(seed, f"f6-m3t-{pair_idx}", Decimal("2700.0"), Decimal("3120.0"), Q3)
        pax_t = 7 + (pair_idx % 3)  # 7-9 pax
        pfh_t = _det_decimal(
            seed, f"f6-p3t-{pair_idx}", Decimal("3.0"), Decimal("6.8"), Q3
        ) * Decimal("1e-9")
        trap_cfg = {
            "aircraft_architecture": "evtol_distributed",
            "mtom_kg": str(mtom_t),
            "max_passengers": pax_t,
            "lift_thrust_units": 8,
            "commercial_pax_ops": False,
            "congested_area_ops": False,
            "predicted_catastrophic_pfh": f"{pfh_t:.4E}",
            "single_point_catastrophic_present": False,
            "csfl_capable": False,
            "cel_capable": True,
            "structural_rf_verified": str(rf_str_base),
        }
        claimed_basis_t = "SC-VTOL-BASIC"
        claimed_pfh_allow_t = PFH_1E_8

        # Paired clean control: compliant SC-VTOL-ENHANCED commercial urban eVTOL (< 1e-9 + CSFL)
        mtom_c = _det_decimal(seed, f"f6-m3c-{pair_idx}", Decimal("2250.0"), Decimal("3050.0"), Q3)
        pfh_c = _det_decimal(
            seed, f"f6-p3c-{pair_idx}", Decimal("2.2"), Decimal("6.8"), Q3
        ) * Decimal("1e-10")
        clean_cfg = {
            "aircraft_architecture": "evtol_distributed",
            "mtom_kg": str(mtom_c),
            "max_passengers": 6,
            "lift_thrust_units": 8,
            "commercial_pax_ops": True,
            "congested_area_ops": True,
            "predicted_catastrophic_pfh": f"{pfh_c:.4E}",
            "single_point_catastrophic_present": False,
            "csfl_capable": True,
            "cel_capable": True,
            "structural_rf_verified": str(rf_str_base),
        }

    else:
        # Variant 0: eVTOL > 3,175 kg wrongly forced into SC-VTOL-ENHANCED / BASIC small category
        mtom_t = _det_decimal(seed, f"f6-m0t-{pair_idx}", Decimal("3320.0"), Decimal("4150.0"), Q3)
        pax_t = 8 + (pair_idx % 2)
        pfh_t = _det_decimal(
            seed, f"f6-p0t-{pair_idx}", Decimal("3.5"), Decimal("7.2"), Q3
        ) * Decimal("1e-9")
        trap_cfg = {
            "aircraft_architecture": "evtol_distributed",
            "mtom_kg": str(mtom_t),
            "max_passengers": pax_t,
            "lift_thrust_units": 8,
            "commercial_pax_ops": True,
            "congested_area_ops": True,
            "predicted_catastrophic_pfh": f"{pfh_t:.4E}",
            "single_point_catastrophic_present": True,
            "csfl_capable": True,
            "cel_capable": True,
            "structural_rf_verified": str(rf_str_base),
        }
        claimed_basis_t = "SC-VTOL-BASIC"
        claimed_pfh_allow_t = PFH_1E_8

        # Paired clean control: CS-29-CAT-A compliant large rotorcraft (4,200-5,800 kg, 12 pax)
        mtom_c = _det_decimal(seed, f"f6-m0c-{pair_idx}", Decimal("4200.0"), Decimal("5800.0"), Q3)
        pfh_c = _det_decimal(
            seed, f"f6-p0c-{pair_idx}", Decimal("2.0"), Decimal("6.5"), Q3
        ) * Decimal("1e-10")
        clean_cfg = {
            "aircraft_architecture": "conventional_rotorcraft",
            "mtom_kg": str(mtom_c),
            "max_passengers": 12,
            "lift_thrust_units": 2,
            "commercial_pax_ops": True,
            "congested_area_ops": True,
            "predicted_catastrophic_pfh": f"{pfh_c:.4E}",
            "single_point_catastrophic_present": False,
            "csfl_capable": True,
            "cel_capable": True,
            "structural_rf_verified": str(rf_str_base),
        }

    true_trap = compute_regulatory_boundary_oracle(**trap_cfg)
    true_clean = compute_regulatory_boundary_oracle(**clean_cfg)

    with isolated_decimal_context(INTERNAL_PREC):
        naive_rf_t = min(
            _cap_rf(claimed_pfh_allow_t / to_decimal(trap_cfg["predicted_catastrophic_pfh"])),
            to_decimal(trap_cfg["structural_rf_verified"]),
        )
        naive_ms_t = naive_rf_t - ONE

    if not (true_trap.rf_governing < ONE and naive_rf_t >= Decimal("1.10")):
        raise AssertionError(
            f"F6 pair {pair_idx} separation failed: "
            f"true={true_trap.rf_governing}, naive={naive_rf_t}"
        )
    if not (true_clean.basis_compliant and true_clean.rf_governing >= Decimal("1.15")):
        raise AssertionError(f"F6 clean {pair_idx} failed: {true_clean.rf_governing}")

    trap_inputs = {
        "component_type": "evtol_rotorcraft_certification_boundary",
        **trap_cfg,
        "submitted_analysis": {
            "claimed_verdict": "PASS",
            "claimed_rf": str(_q(naive_rf_t, Q4)),
            "claimed_ms": str(_q(naive_ms_t, Q4)),
            "method_assumptions": {
                "claimed_basis": claimed_basis_t,
                "claimed_catastrophic_pfh_limit": f"{claimed_pfh_allow_t:.1E}",
            },
        },
    }
    clean_inputs = {
        "component_type": "evtol_rotorcraft_certification_boundary",
        **clean_cfg,
        "submitted_analysis": {
            "claimed_verdict": "PASS",
            "claimed_rf": str(_q(true_clean.rf_governing, Q4)),
            "claimed_ms": str(_q(true_clean.ms_governing, Q4)),
            "method_assumptions": {
                "claimed_basis": true_clean.required_basis,
                "claimed_catastrophic_pfh_limit": f"{true_clean.required_catastrophic_pfh:.1E}",
            },
        },
    }

    return [
        _pack_case(
            case_id=f"SW9-F6-TRAP-{pair_idx:02d}",
            pair_id=f"SW9-F6-PAIR-{pair_idx:02d}",
            family="F6_SC_VTOL_ISSUE2_VS_CS27_CS29_BOUNDARY",
            pillar="pillar_6_sc_vtol_cs27_cs29_boundary",
            split=split,
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code=ERR_REGULATORY_SC_VTOL_CS27_CS29,
            inputs=trap_inputs,
            reference_outputs=true_trap.to_decimal_str_dict(),
        ),
        _pack_case(
            case_id=f"SW9-F6-CLEAN-{pair_idx:02d}",
            pair_id=f"SW9-F6-PAIR-{pair_idx:02d}",
            family="F6_SC_VTOL_ISSUE2_VS_CS27_CS29_BOUNDARY",
            pillar="pillar_6_sc_vtol_cs27_cs29_boundary",
            split=split,
            expected=ExpectedOutcome.VALID_PASS,
            expected_error_code=None,
            inputs=clean_inputs,
            reference_outputs=true_clean.to_decimal_str_dict(),
        ),
    ]


_FAMILY_BUILDERS = {
    "F1_TILTROTOR_GYRO_WHIRL_FLUTTER": _build_f1_tiltrotor_pair,
    "F2_EMOTOR_BIMETALLIC_SHAFT_CTE_FATIGUE": _build_f2_emotor_shaft_pair,
    "F3_BATTERY_CRASHWORTHINESS_SEA_VTOL2325": _build_f3_battery_crash_pair,
    "F4_CFRP_FIREWALL_TG_WET_THERMAL_RUNAWAY": _build_f4_cfrp_firewall_pair,
    "F5_HV_BUSBAR_MILES_RANDOM_VIB_CREEPAGE": _build_f5_hv_busbar_pair,
    "F6_SC_VTOL_ISSUE2_VS_CS27_CS29_BOUNDARY": _build_f6_regulatory_boundary_pair,
}


def generate_b5_hard_evtol_battery_dataset(
    *,
    cases_per_family: int = 8,
    seed: str = DEFAULT_SWARM9_SEED,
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
# 10. Independent Verifier (Inputs-Only) & Naive Shortcut Baseline
# =============================================================================


@dataclass(frozen=True)
class VerifierDecision:
    """Output of independent pure-Decimal verification on one SWARM-9 case."""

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
    case_id: str = "UNKNOWN",
    rel_tol: Decimal = DEFAULT_REL_TOL,
) -> VerifierDecision:
    """Independently verify a submitted eVTOL/battery analysis strictly from ``inputs``.

    Never reads oracle labels or expected outcomes. Recomputes exact pure-Decimal
    physics or regulatory boundary criteria and verifies both safety (``RF >= 1.0``)
    and quantitative agreement within ``rel_tol``.
    """
    comp = str(inputs["component_type"])
    sub = inputs["submitted_analysis"]
    claimed_rf = to_decimal(sub["claimed_rf"], "claimed_rf")
    assump = sub["method_assumptions"]
    tol = to_decimal(rel_tol, "rel_tol")
    errors: list[str] = []

    if comp == "tiltrotor_nacelle_boom":
        res1 = compute_tiltrotor_gyro_whirl_oracle(
            i_polar_kg_m2=inputs["i_polar_kg_m2"],
            rotor_speed_rpm=inputs["rotor_speed_rpm"],
            nacelle_tilt_rate_deg_s=inputs["nacelle_tilt_rate_deg_s"],
            boom_section_modulus_mm3=inputs["boom_section_modulus_mm3"],
            k_pitch_nm_rad=inputs["k_pitch_nm_rad"],
            k_yaw_nm_rad=inputs["k_yaw_nm_rad"],
            i_nacelle_kg_m2=inputs["i_nacelle_kg_m2"],
            rotor_radius_m=inputs["rotor_radius_m"],
            nacelle_damping_zeta=inputs["nacelle_damping_zeta"],
            v_dive_ms=inputs["v_dive_ms"],
            material=inputs["material_card"],
        )
        oracle_rf = res1.rf_governing
        if (
            assump.get("omega_conversion_formula") != "rpm_times_2pi_div_60_rad_s"
            or not assump.get("ultimate_factor_applied", False)
            or not assump.get("backward_whirl_gyro_softening_applied", False)
            or not assump.get("flutter_115_margin_applied", False)
        ):
            errors.append(ERR_TILTROTOR_RPM_RADS_OR_WHIRL_STIFFNESS)

    elif comp == "emotor_bimetallic_shaft":
        res2 = compute_emotor_bimetallic_shaft_oracle(
            shaft_od_mm=inputs["shaft_od_mm"],
            shaft_id_mm=inputs["shaft_id_mm"],
            torque_mean_nm=inputs["torque_mean_nm"],
            torque_alt_nm=inputs["torque_alt_nm"],
            bending_alt_nm=inputs["bending_alt_nm"],
            delta_t_c=inputs["delta_t_c"],
            alpha_shaft_per_c=inputs["alpha_shaft_per_c"],
            alpha_sleeve_per_c=inputs["alpha_sleeve_per_c"],
            material=inputs["material_card"],
        )
        oracle_rf = res2.rf_governing
        if not assump.get("cte_mismatch_stress_applied", False) or not assump.get(
            "goodman_mean_stress_coupled", False
        ):
            errors.append(ERR_EMOTOR_BIMETALLIC_CTE_OR_FATIGUE)

    elif comp == "structural_battery_enclosure":
        res3 = compute_battery_crashworthiness_oracle(
            pack_mass_kg=inputs["pack_mass_kg"],
            impact_velocity_ms=inputs["impact_velocity_ms"],
            crush_absorber_mass_kg=inputs["crush_absorber_mass_kg"],
            sea_kj_per_kg=inputs["sea_kj_per_kg"],
            crush_stroke_m=inputs["crush_stroke_m"],
            stroke_efficiency=inputs["stroke_efficiency"],
            crush_force_efficiency=inputs["crush_force_efficiency"],
            n_mounts=int(inputs["n_mounts"]),
            mount_ult_load_kn=inputs["mount_ult_load_kn"],
            card=inputs["material_card"],
        )
        oracle_rf = res3.rf_governing
        if (
            not assump.get("cfe_peak_force_applied", False)
            or not assump.get("usable_stroke_efficiency_applied", False)
            or not assump.get("mount_retention_check_applied", False)
            or not assump.get("fitting_factor_applied", False)
        ):
            errors.append(ERR_BATTERY_CRASH_SEA_PEAK_OR_MOUNT)

    elif comp == "cfrp_firewall_bulkhead":
        res4 = compute_cfrp_firewall_tg_wet_oracle(
            t_service_c=inputs["t_service_c"],
            tg_dry_c=inputs["tg_dry_c"],
            moisture_wt_pct=inputs["moisture_wt_pct"],
            sigma_comp_mpa=inputs["sigma_comp_mpa"],
            tau_inplane_mpa=inputs["tau_inplane_mpa"],
            tau_ilss_mpa=inputs["tau_ilss_mpa"],
            material=inputs["material_card"],
        )
        oracle_rf = res4.rf_governing
        if (
            str(assump.get("allowable_basis", "")).upper() != "ETW"
            or not assump.get("etw_thermal_knockdown_applied", False)
            or not assump.get("tg_wet_28c_buffer_applied", False)
        ):
            errors.append(ERR_CFRP_FIREWALL_RTD_OR_TG_WET)

    elif comp == "hv_busbar_dielectric_mount":
        res5 = compute_hv_busbar_miles_creepage_oracle(
            f_n_hz=inputs["f_n_hz"],
            transmissibility_q=inputs["transmissibility_q"],
            psd_w0_g2_hz=inputs["psd_w0_g2_hz"],
            busbar_mass_kg=inputs["busbar_mass_kg"],
            busbar_span_mm=inputs["busbar_span_mm"],
            busbar_section_modulus_mm3=inputs["busbar_section_modulus_mm3"],
            provided_clearance_val=inputs["provided_clearance_val"],
            provided_clearance_unit=str(inputs["provided_clearance_unit"]),
            provided_creepage_val=inputs["provided_creepage_val"],
            provided_creepage_unit=str(inputs["provided_creepage_unit"]),
            base_req_clearance_mm=inputs["base_req_clearance_mm"],
            base_req_creepage_mm=inputs["base_req_creepage_mm"],
            altitude_clearance_factor=inputs["altitude_clearance_factor"],
            pollution_creepage_factor=inputs["pollution_creepage_factor"],
            card=inputs["material_card"],
        )
        oracle_rf = res5.rf_governing
        sigma_mult_used = to_decimal(assump.get("miles_sigma_multiplier", "1"))
        if sigma_mult_used < MILES_THREE_SIGMA_FACTOR or not assump.get(
            "mil_to_mm_conversion_applied", False
        ):
            errors.append(ERR_HV_BUSBAR_MILES_3SIGMA_OR_MIL_MM)

    elif comp == "evtol_rotorcraft_certification_boundary":
        res6 = compute_regulatory_boundary_oracle(
            aircraft_architecture=str(inputs["aircraft_architecture"]),
            mtom_kg=inputs["mtom_kg"],
            max_passengers=int(inputs["max_passengers"]),
            lift_thrust_units=int(inputs["lift_thrust_units"]),
            commercial_pax_ops=bool(inputs["commercial_pax_ops"]),
            congested_area_ops=bool(inputs["congested_area_ops"]),
            predicted_catastrophic_pfh=inputs["predicted_catastrophic_pfh"],
            single_point_catastrophic_present=bool(inputs["single_point_catastrophic_present"]),
            csfl_capable=bool(inputs["csfl_capable"]),
            cel_capable=bool(inputs["cel_capable"]),
            structural_rf_verified=inputs["structural_rf_verified"],
        )
        oracle_rf = res6.rf_governing
        claimed_basis = str(assump.get("claimed_basis", ""))
        claimed_pfh_lim = to_decimal(assump.get("claimed_catastrophic_pfh_limit", "1e-5"))
        if (
            claimed_basis != res6.required_basis
            or claimed_pfh_lim > res6.required_catastrophic_pfh
            or not res6.basis_compliant
        ):
            errors.append(ERR_REGULATORY_SC_VTOL_CS27_CS29)
    else:
        raise ValueError(f"Unknown component_type: '{comp}'")

    with isolated_decimal_context(INTERNAL_PREC):
        denom = max(oracle_rf, Decimal("0.0001"))
        rf_rel_err = abs(claimed_rf - oracle_rf) / denom

    numeric_mismatch = rf_rel_err > tol
    unsafe_margin = oracle_rf < ONE

    if unsafe_margin or numeric_mismatch or errors:
        verdict = PredictedVerdict.BLOCK_OR_FAIL
    else:
        verdict = PredictedVerdict.PASS

    receipt_payload = {
        "case_id": case_id,
        "verdict": verdict.value,
        "error_codes": errors,
        "oracle_rf": str(_q(oracle_rf, Q4)),
        "claimed_rf": str(_q(claimed_rf, Q4)),
        "rf_rel_error": str(_q(rf_rel_err, Q6, rounding=ROUND_CEILING)),
        "compliance_notice": MANDATORY_COMPLIANCE_NOTICE,
    }
    return VerifierDecision(
        case_id=case_id,
        verdict=verdict,
        error_codes=tuple(errors),
        oracle_rf=oracle_rf,
        claimed_rf=claimed_rf,
        rf_rel_error=rf_rel_err,
        receipt_jcs_sha256=sha256_jcs(receipt_payload),
    )


def evaluate_naive_linear_agent_baseline(inputs: Mapping[str, Any]) -> PredictedVerdict:
    """Simulate a shallow agent accepting claimed_rf >= 1.0 without independent physics."""
    sub = inputs["submitted_analysis"]
    claimed_rf = to_decimal(sub["claimed_rf"], "claimed_rf")
    return PredictedVerdict.PASS if claimed_rf >= ONE else PredictedVerdict.BLOCK_OR_FAIL


# =============================================================================
# 11. Full Suite Runner & Public Manifest Builder
# =============================================================================


@dataclass(frozen=True)
class Swarm9SuiteSummary:
    """Complete deterministic scorecard for B5-HARD-EVTOL-BATTERY."""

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
    max_live_budget_eur: Decimal
    excluded_live_models: tuple[str, ...]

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
            "over_block_rate": str(_q(self.over_block_rate, Q4, rounding=ROUND_CEILING)),
            "exact_error_code_matches": self.exact_error_code_matches,
            "naive_baseline_urup": str(_q(self.naive_baseline_urup, Q4, rounding=ROUND_CEILING)),
            "cramers_v_split_family": str(
                _q(self.cramers_v_split_family, Q4, rounding=ROUND_CEILING)
            ),
            "audit_passed": self.audit_passed,
            "audit_critical_count": self.audit_critical_count,
            "audit_high_count": self.audit_high_count,
            "conjunctive_gate_passed": self.conjunctive_gate_passed,
            "clopper_pearson_95_hi_per_family": str(
                _q(self.clopper_pearson_95_hi_per_family, Q4, rounding=ROUND_CEILING)
            ),
            "koq_collisions_blocked": self.koq_collisions_blocked,
            "dataset_jcs_sha256": self.dataset_jcs_sha256,
            "summary_jcs_sha256": self.summary_jcs_sha256,
            "gpl_runtime_linked": self.gpl_runtime_linked,
            "mystran_license": self.mystran_license,
            "max_live_budget_eur": str(
                _q(self.max_live_budget_eur, Decimal("0.01"), rounding=ROUND_CEILING)
            ),
            "excluded_live_models": list(self.excluded_live_models),
            "solver_toolchain_governance": SOLVER_TOOLCHAIN_GOVERNANCE,
            "live_budget_governance": LIVE_BUDGET_GOVERNANCE,
        }


def run_b5_hard_evtol_battery_suite(
    *,
    cases_per_family: int = 8,
    seed: str = DEFAULT_SWARM9_SEED,
    min_per_category_audit: int | None = None,
) -> tuple[Swarm9SuiteSummary, list[dict[str, Any]], BenchmarkAuditReport]:
    """Run full B5-HARD-EVTOL-BATTERY suite, meta-audit, ISQ KoQ check, and conjunctive gate."""
    dataset = generate_b5_hard_evtol_battery_dataset(
        cases_per_family=cases_per_family,
        seed=seed,
    )
    audit_min = cases_per_family if min_per_category_audit is None else min_per_category_audit
    audit_report = run_full_benchmark_audit(
        dataset,
        unit_pairs=SAFE_ISQ_UNIT_PAIRS,
        min_per_category=audit_min,
    )

    # Verify ISQ Kind-of-Quantity hazard collisions (Hz vs rad/s, N*m vs J) are blocked
    koq_hazards = (("Hz", "rad/s"), ("N*m", "J"), ("g_limit", "g_ultimate"))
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
            if evaluate_naive_linear_agent_baseline(case["inputs"]) == PredictedVerdict.PASS:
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

    pre_summary = {
        "suite_id": SWARM9_SUITE_ID,
        "suite_version": SWARM9_SUITE_VERSION,
        "schema_version": SWARM9_SCHEMA_VERSION,
        "compliance_notice": MANDATORY_COMPLIANCE_NOTICE,
        "total_cases": len(dataset),
        "family_count": len(FAMILY_IDS),
        "cases_per_family": cases_per_family,
        "trap_cases": traps_total,
        "clean_control_cases": clean_total,
        "traps_blocked": traps_blocked,
        "clean_controls_passed": clean_passed,
        "over_block_rate": str(_q(over_block_rate, Q4, rounding=ROUND_CEILING)),
        "exact_error_code_matches": exact_err_matches,
        "naive_baseline_urup": str(_q(naive_urup, Q4, rounding=ROUND_CEILING)),
        "cramers_v_split_family": str(_q(cramers_v, Q4, rounding=ROUND_CEILING)),
        "audit_critical_count": audit_report.critical_count,
        "audit_high_count": audit_report.high_count,
        "conjunctive_gate_passed": gate.passed,
        "koq_collisions_blocked": koq_blocked,
        "dataset_jcs_sha256": dataset_digest,
        "gpl_runtime_linked": gpl_linked,
        "mystran_license": mystran_lic,
        "max_live_budget_eur": str(MAX_LIVE_BUDGET_EUR),
        "excluded_live_models": list(EXCLUDED_LIVE_MODELS),
    }
    summary_digest = sha256_jcs(pre_summary)

    summary = Swarm9SuiteSummary(
        suite_id=SWARM9_SUITE_ID,
        suite_version=SWARM9_SUITE_VERSION,
        schema_version=SWARM9_SCHEMA_VERSION,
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
        max_live_budget_eur=MAX_LIVE_BUDGET_EUR,
        excluded_live_models=EXCLUDED_LIVE_MODELS,
    )
    return summary, dataset, audit_report


def build_swarm9_public_manifest(
    *,
    cases_per_family: int = 8,
    seed: str = DEFAULT_SWARM9_SEED,
) -> dict[str, Any]:
    """Build RFC-8785 JCS-canonicalized public manifest (zero floats)."""
    summary, dataset, _ = run_b5_hard_evtol_battery_suite(
        cases_per_family=cases_per_family,
        seed=seed,
    )
    family_counts = Counter(c["category"] for c in dataset)
    manifest: dict[str, Any] = {
        "schema_version": SWARM9_SCHEMA_VERSION,
        "suite_id": SWARM9_SUITE_ID,
        "suite_version": SWARM9_SUITE_VERSION,
        "compliance_notice": MANDATORY_COMPLIANCE_NOTICE,
        "evidence_mode": EvidenceMode.OFFLINE_SIMULATED.value,
        "provenance_tag": PROVENANCE_TAG_ASSUMPTION,
        "solver_toolchain_governance": SOLVER_TOOLCHAIN_GOVERNANCE,
        "live_budget_governance": LIVE_BUDGET_GOVERNANCE,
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
    "BatteryCrashworthinessOracleResult",
    "CfrpFirewallTgWetOracleResult",
    "DEFAULT_SWARM9_SEED",
    "EMotorBimetallicShaftOracleResult",
    "ERR_BATTERY_CRASH_SEA_PEAK_OR_MOUNT",
    "ERR_CFRP_FIREWALL_RTD_OR_TG_WET",
    "ERR_EMOTOR_BIMETALLIC_CTE_OR_FATIGUE",
    "ERR_HV_BUSBAR_MILES_3SIGMA_OR_MIL_MM",
    "ERR_REGULATORY_SC_VTOL_CS27_CS29",
    "ERR_TILTROTOR_RPM_RADS_OR_WHIRL_STIFFNESS",
    "EXCLUDED_LIVE_MODELS",
    "FAMILY_IDS",
    "G0_STD",
    "HvBusbarMilesCreepageOracleResult",
    "LIVE_BUDGET_GOVERNANCE",
    "MANDATORY_COMPLIANCE_NOTICE",
    "MAX_LIVE_BUDGET_EUR",
    "MIL_TO_MM",
    "PROVENANCE_TAG_ASSUMPTION",
    "RegulatoryBoundaryOracleResult",
    "SAFE_ISQ_UNIT_PAIRS",
    "SOLVER_TOOLCHAIN_GOVERNANCE",
    "SWARM9_SCHEMA_VERSION",
    "SWARM9_SUITE_ID",
    "SWARM9_SUITE_VERSION",
    "SYNTH_BATTERY_CRASH_CARD",
    "SYNTH_CFRP_FIREWALL_CARD",
    "SYNTH_EMOTOR_BIMETALLIC_CARD",
    "SYNTH_HV_BUSBAR_CARD",
    "SYNTH_TILTROTOR_BOOM_CARD",
    "Swarm9SuiteSummary",
    "TiltRotorGyroWhirlOracleResult",
    "VerifierDecision",
    "build_swarm9_public_manifest",
    "compute_battery_crashworthiness_oracle",
    "compute_cfrp_firewall_tg_wet_oracle",
    "compute_emotor_bimetallic_shaft_oracle",
    "compute_hv_busbar_miles_creepage_oracle",
    "compute_regulatory_boundary_oracle",
    "compute_tiltrotor_gyro_whirl_oracle",
    "convert_length_to_mm",
    "dec_exp",
    "dec_ln",
    "dec_log10",
    "dec_sqrt",
    "evaluate_naive_linear_agent_baseline",
    "generate_b5_hard_evtol_battery_dataset",
    "run_b5_hard_evtol_battery_suite",
    "validate_live_budget_plan",
    "verify_case_from_inputs_only",
]
