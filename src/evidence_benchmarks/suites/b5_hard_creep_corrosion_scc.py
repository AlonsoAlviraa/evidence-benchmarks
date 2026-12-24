"""B5-HARD-CREEP-CORROSION-SCC: Creep, Thermal, Corrosion & SCC Suite (SWARM-16).

Pure ``decimal.Decimal`` (``prec=34`` external, ``prec=46`` internal guard digits,
conservative rounding via ``ROUND_FLOOR`` on allowables/margins and ``ROUND_CEILING``
on demands/damage), zero Python ``float`` literals or ``float()`` calls, zero
``evidence_*`` SUT imports, zero network calls, and 100% public/synthetic
non-proprietary engineering data explicitly tagged ``ASSUMPTION_SYNTHETIC_NON_PROPRIETARY``
(100% pure technical aerospace scope).

Six environmental, thermal, creep, and corrosion aerospace failure families not covered
by SWARM-1..15:
  1. **F1_CREEP_LARSON_MILLER_IN718_TI64**:
     Larson-Miller creep rupture parameter ``LMP = T_abs * (C + log10(t_r))`` on
     synthetic Inconel 718 and Ti-6Al-4V master curves. Catches the fatal relative-
     temperature trap (plugging Celsius or non-Rankine Fahrenheit into ``T_abs``) and
     the unconservative linear-chord stress interpolation trap vs exact logarithmic
     ``log10(sigma)`` vs ``LMP`` interpolation (Jensen's inequality).
  2. **F2_TMF_CREEP_FATIGUE_EXHAUST_PYLON**:
     Thermomechanical fatigue (TMF In-Phase vs Out-of-Phase) on hot exhaust pylon
     mounts combining Robinson creep dwell damage and Miner cyclic fatigue damage
     against the ASME bilinear creep-fatigue damage envelope ``(0.30, 0.30)``. Catches
     linear ``D_f + D_c <= 1`` over-optimism and isothermal fatigue-only omission of
     In-Phase dwell creep.
  3. **F3_AL7075_SCC_ST_VS_L_LT_TEMPER**:
     Stress Corrosion Cracking (SCC) in aluminum forgings/plates comparing peak-aged
     ``7075-T6`` (low short-transverse threshold ``~48 MPa``) against over-aged
     ``7075-T73`` (resistant ``~295 MPa``). Catches substituting L/LT thresholds for
     ST loading and omitting assembly/quench residual tensile stress.
  4. **F4_CORROSION_EXFOLIATION_FRETTING_THICKNESS**:
     Corrosion/exfoliation thickness loss and faying-surface fretting: exact nonlinear
     scaling of membrane stress (``1/r``), bending stress (``1/r^2``), and flexural
     stiffness / buckling (``I ~ t^3``, ``r^3``), plus fretting fatigue knockdown
     ``K_fret``. Catches linear ``(1 - phi)`` stiffness/stress approximations and
     omitted fretting concentration factors.
  5. **F5_HYDROGEN_EMBRITTLEMENT_UHS_STEEL_LG**:
     Hydrogen embrittlement (HE) in ultra-high-strength landing-gear steels
     (``F_tu >= 1240 MPa``, synthetic 4340 / 300M): sustained-stress HE threshold,
     sharp ``K_ISCC`` drop relative to dry-air ``K_Ic``, and mandatory post-plating
     hydrogen-relief baking compliance (``<= 4 h`` delay, ``>= 23 h`` at ``>= 190 C``).
  6. **F6_OXIDATION_DECARB_MODULUS_ET_BIMETALLIC_TI_AL_STEEL**:
     Surface oxidation (Ti alpha-case) / steel decarburization effective section loss
     coupled with temperature-degraded Young's modulus ``E(T)`` on compressive
     buckling (``E(T) * t_eff^3``) and differential thermal expansion (CTE mismatch)
     preload evolution in dissimilar Ti-Al-Steel bolted joints.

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
# 0. Suite Constants, Mandatory Disclaimer & License Governance
# =============================================================================

MANDATORY_COMPLIANCE_NOTICE: str = COMPLIANCE_NOTICE
SWARM16_SUITE_ID: str = "B5-HARD-CREEP-CORROSION-SCC"
SWARM16_SUITE_VERSION: str = "1.0.0"
SWARM16_SCHEMA_VERSION: str = "3.0.0"
DEFAULT_SWARM16_SEED: str = "swarm16-hard-creep-thermal-corrosion-scc-seed-v1"
PROVENANCE_TAG_ASSUMPTION: str = "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY"

INTERNAL_PREC: int = 46
EXTERNAL_PREC: int = 34

ZERO: Decimal = Decimal("0")
ONE: Decimal = Decimal("1")
TWO: Decimal = Decimal("2")
THREE: Decimal = Decimal("3")
FIVE: Decimal = Decimal("5")
SIX: Decimal = Decimal("6")
NINE: Decimal = Decimal("9")
TEN: Decimal = Decimal("10")
TWELVE: Decimal = Decimal("12")
THOUSAND: Decimal = Decimal("1000")
PI_DEC: Decimal = Decimal("3.141592653589793238462643383279502884197169399375")

# Exact NIST SP 811 temperature scale conversion constants
CELSIUS_TO_KELVIN_OFFSET: Decimal = Decimal("273.15")
FAHRENHEIT_TO_RANKINE_OFFSET: Decimal = Decimal("459.67")
with isolated_decimal_context(INTERNAL_PREC):
    RANKINE_TO_KELVIN_RATIO: Decimal = FIVE / NINE
    KELVIN_TO_RANKINE_RATIO: Decimal = NINE / FIVE

Q2: Decimal = Decimal("0.01")
Q3: Decimal = Decimal("0.001")
Q4: Decimal = Decimal("0.0001")
Q6: Decimal = Decimal("0.000001")
Q8: Decimal = Decimal("0.00000001")
RF_CAP: Decimal = Decimal("999.9999")
DEFAULT_REL_TOL: Decimal = Decimal("0.01")

# Aerospace environmental / metallurgical governance thresholds (modeled public-rule constants)
HE_UHS_STEEL_THRESHOLD_MPA: Decimal = Decimal("1240")
HE_MIN_BAKE_HOURS: Decimal = Decimal("23")
HE_MAX_BAKE_DELAY_HOURS: Decimal = Decimal("4")
HE_MIN_BAKE_TEMP_C: Decimal = Decimal("190")
ASME_BILINEAR_DF_KNEE: Decimal = Decimal("0.30")
ASME_BILINEAR_DC_KNEE: Decimal = Decimal("0.30")
T_REF_ROOM_C: Decimal = Decimal("20.0")

# Canonical SWARM-16 error codes (one exact canonical code per family)
ERR_CREEP_LMP_ABSOLUTE_TEMP_OR_LOG_INTERP = "CREEP_LMP_CELSIUS_FAHRENHEIT_OR_LINEAR_INTERP_ERROR"
ERR_TMF_CREEP_FATIGUE_ASME_ENVELOPE = (
    "TMF_IN_PHASE_CREEP_DAMAGE_OR_ASME_BILINEAR_ENVELOPE_VIOLATION"
)
ERR_SCC_AL7075_ST_DIRECTION_OR_RESIDUAL = "AL7075_SCC_L_LT_SUBSTITUTION_FOR_ST_OR_RESIDUAL_OMITTED"
ERR_CORROSION_NONLINEAR_THICKNESS_STIFFNESS = (
    "CORROSION_EXFOLIATION_CUBIC_STIFFNESS_OR_FRETTING_ERROR"
)
ERR_HYDROGEN_EMBRITTLEMENT_UHS_STEEL = (
    "UHS_STEEL_HYDROGEN_EMBRITTLEMENT_KISCC_OR_SUSTAINED_LIMIT_ERROR"
)
ERR_OXIDATION_MODULUS_ET_OR_DISSIMILAR_CTE = "OXIDATION_DECARB_MODULUS_ET_OR_TI_AL_STEEL_CTE_ERROR"

FAMILY_IDS: tuple[str, ...] = (
    "F1_CREEP_LARSON_MILLER_IN718_TI64",
    "F2_TMF_CREEP_FATIGUE_EXHAUST_PYLON",
    "F3_AL7075_SCC_ST_VS_L_LT_TEMPER",
    "F4_CORROSION_EXFOLIATION_FRETTING_THICKNESS",
    "F5_HYDROGEN_EMBRITTLEMENT_UHS_STEEL_LG",
    "F6_OXIDATION_DECARB_MODULUS_ET_BIMETALLIC_TI_AL_STEEL",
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
    ("GPa", "MPa"),
    ("ksi", "MPa"),
    ("mm", "m"),
    ("kN", "N"),
    ("N*m", "N*mm"),
)

# =============================================================================
# 1. Synthetic Non-Proprietary Material Cards (ASSUMPTION-tagged)
# =============================================================================

SYNTH_IN718_CREEP_CARD: dict[str, Any] = {
    "material_id": "SYNTH-IN718-CREEP-LMP-ASSUMPTION-01",
    "alloy_name": "IN718",
    "provenance_tag": PROVENANCE_TAG_ASSUMPTION,
    "assumption_note": (
        "ASSUMPTION: Synthetic Inconel 718 Larson-Miller creep rupture master curve "
        "(LMP in K*(C+log10(hr)), C=20.0) modeled from public high-temperature metallurgy "
        "textbooks; zero proprietary OEM or copyrighted MMPDS tables."
    ),
    "lmp_constant_c": "20.0",
    "lmp_curve_points": [
        {"lmp_k_hr": "17500", "sigma_mpa": "1020"},
        {"lmp_k_hr": "21500", "sigma_mpa": "340"},
        {"lmp_k_hr": "25500", "sigma_mpa": "72"},
    ],
}

SYNTH_TI64_CREEP_CARD: dict[str, Any] = {
    "material_id": "SYNTH-TI64-CREEP-LMP-ASSUMPTION-01",
    "alloy_name": "TI64",
    "provenance_tag": PROVENANCE_TAG_ASSUMPTION,
    "assumption_note": (
        "ASSUMPTION: Synthetic Ti-6Al-4V Larson-Miller creep rupture master curve "
        "(LMP in K*(C+log10(hr)), C=20.0) modeled from public aerospace titanium alloy "
        "literature; zero proprietary OEM or copyrighted MMPDS tables."
    ),
    "lmp_constant_c": "20.0",
    "lmp_curve_points": [
        {"lmp_k_hr": "13500", "sigma_mpa": "720"},
        {"lmp_k_hr": "17000", "sigma_mpa": "240"},
        {"lmp_k_hr": "20500", "sigma_mpa": "48"},
    ],
}

SYNTH_PYLON_TMF_CARD: dict[str, Any] = {
    "material_id": "SYNTH-EXHAUST-PYLON-IN718-TMF-ASSUMPTION-01",
    "provenance_tag": PROVENANCE_TAG_ASSUMPTION,
    "assumption_note": (
        "ASSUMPTION: Synthetic hot exhaust pylon mount TMF creep-fatigue parameters "
        "with ASME bilinear damage knee (0.30, 0.30) and IP/OP phase factors inspired "
        "by public ASME BPVC Div. 5 / TMF literature; zero proprietary OEM data."
    ),
    "asme_df_knee": str(ASME_BILINEAR_DF_KNEE),
    "asme_dc_knee": str(ASME_BILINEAR_DC_KNEE),
    "k_tmf_in_phase": "1.35",
    "k_tmf_out_of_phase": "1.15",
    "creep_dwell_weight_ip": "1.00",
    "creep_dwell_weight_op": "0.25",
    "creep_material_card": SYNTH_IN718_CREEP_CARD,
}

SYNTH_AL7075_T6_SCC_CARD: dict[str, str] = {
    "material_id": "SYNTH-AL7075-T6-SCC-ASSUMPTION-01",
    "temper": "7075-T6",
    "provenance_tag": PROVENANCE_TAG_ASSUMPTION,
    "assumption_note": (
        "ASSUMPTION: Synthetic Al 7075-T6 directional SCC threshold stresses (L/LT/ST, "
        "ST~48 MPa) and K_ISCC values inspired by public NASA MSFC-STD-3029 / ASTM G47 "
        "aerospace guidance; zero proprietary OEM or copyrighted MMPDS tables."
    ),
    "sigma_scc_L_mpa": "345",
    "sigma_scc_LT_mpa": "220",
    "sigma_scc_ST_mpa": "48",
    "k_iscc_L_mpa_sqrt_m": "26.0",
    "k_iscc_LT_mpa_sqrt_m": "18.0",
    "k_iscc_ST_mpa_sqrt_m": "8.5",
    "f_ty_mpa": "503",
}

SYNTH_AL7075_T73_SCC_CARD: dict[str, str] = {
    "material_id": "SYNTH-AL7075-T73-SCC-ASSUMPTION-01",
    "temper": "7075-T73",
    "provenance_tag": PROVENANCE_TAG_ASSUMPTION,
    "assumption_note": (
        "ASSUMPTION: Synthetic over-aged Al 7075-T73 high-SCC-resistance directional "
        "thresholds (ST~295 MPa) inspired by public aerospace over-aging guidance; "
        "zero proprietary OEM or copyrighted MMPDS tables."
    ),
    "sigma_scc_L_mpa": "345",
    "sigma_scc_LT_mpa": "310",
    "sigma_scc_ST_mpa": "295",
    "k_iscc_L_mpa_sqrt_m": "30.0",
    "k_iscc_LT_mpa_sqrt_m": "27.0",
    "k_iscc_ST_mpa_sqrt_m": "24.0",
    "f_ty_mpa": "435",
}

SYNTH_CORROSION_PANEL_CARD: dict[str, str] = {
    "material_id": "SYNTH-AL2024-EXFOLIATION-FRETTING-ASSUMPTION-01",
    "provenance_tag": PROVENANCE_TAG_ASSUMPTION,
    "assumption_note": (
        "ASSUMPTION: Synthetic aerospace skin/flange allowables for corrosion blend-out "
        "and fretting fatigue analysis; zero proprietary OEM or copyrighted MMPDS data."
    ),
    "e_mpa": "72400",
    "f_ty_mpa": "325",
    "s_cyc_smooth_allow_mpa": "165",
}

SYNTH_STEEL_300M_HE_CARD: dict[str, str] = {
    "material_id": "SYNTH-300M-LG-HE-ASSUMPTION-01",
    "steel_grade": "300M",
    "provenance_tag": PROVENANCE_TAG_ASSUMPTION,
    "assumption_note": (
        "ASSUMPTION: Synthetic 300M ultra-high-strength landing-gear steel (F_tu=1930 MPa "
        ">= 1240 MPa HE threshold) sustained-stress and K_ISCC degradation parameters "
        "inspired by public aerospace HE literature; zero proprietary OEM data."
    ),
    "f_tu_mpa": "1930",
    "f_ty_mpa": "1585",
    "k_ic_air_mpa_sqrt_m": "60.0",
    "k_iscc_lhe_baked_mpa_sqrt_m": "36.0",
    "k_iscc_he_unbaked_mpa_sqrt_m": "16.0",
    "eta_sust_lhe_baked": "0.45",
    "eta_sust_he_unbaked": "0.25",
}

SYNTH_STEEL_4340_UHS_HE_CARD: dict[str, str] = {
    "material_id": "SYNTH-4340-1800MPA-LG-HE-ASSUMPTION-01",
    "steel_grade": "4340-1800MPa",
    "provenance_tag": PROVENANCE_TAG_ASSUMPTION,
    "assumption_note": (
        "ASSUMPTION: Synthetic AISI 4340 ultra-high-strength landing-gear steel "
        "(F_tu=1800 MPa >= 1240 MPa HE threshold) sustained-stress and K_ISCC parameters "
        "inspired by public aerospace HE literature; zero proprietary OEM data."
    ),
    "f_tu_mpa": "1800",
    "f_ty_mpa": "1480",
    "k_ic_air_mpa_sqrt_m": "68.0",
    "k_iscc_lhe_baked_mpa_sqrt_m": "40.0",
    "k_iscc_he_unbaked_mpa_sqrt_m": "19.0",
    "eta_sust_lhe_baked": "0.45",
    "eta_sust_he_unbaked": "0.25",
}

SYNTH_STEEL_4340_LOW_HE_CARD: dict[str, str] = {
    "material_id": "SYNTH-4340-1150MPA-LOW-HE-ASSUMPTION-01",
    "steel_grade": "4340-1150MPa",
    "provenance_tag": PROVENANCE_TAG_ASSUMPTION,
    "assumption_note": (
        "ASSUMPTION: Synthetic AISI 4340 tempered below 1240 MPa (F_tu=1150 MPa) with "
        "high resistance to hydrogen embrittlement; zero proprietary OEM data."
    ),
    "f_tu_mpa": "1150",
    "f_ty_mpa": "980",
    "k_ic_air_mpa_sqrt_m": "95.0",
    "k_iscc_lhe_baked_mpa_sqrt_m": "74.0",
    "k_iscc_he_unbaked_mpa_sqrt_m": "65.0",
    "eta_sust_lhe_baked": "0.85",
    "eta_sust_he_unbaked": "0.75",
}

SYNTH_TI_AL_STEEL_THERMAL_CARD: dict[str, Any] = {
    "material_id": "SYNTH-TI-AL-STEEL-OX-ET-CTE-ASSUMPTION-01",
    "provenance_tag": PROVENANCE_TAG_ASSUMPTION,
    "assumption_note": (
        "ASSUMPTION: Synthetic Ti-6Al-4V / Al-7075 / 4340-Steel temperature-dependent "
        "modulus E(T), CTE, and alpha-case/decarburization allowables modeled from public "
        "aerospace thermal-structures textbooks; zero proprietary OEM or MMPDS tables."
    ),
    "t_ref_c": str(T_REF_ROOM_C),
    "materials": {
        "TI64": {
            "e_rt_mpa": "113800",
            "beta_e_per_c": "0.00036",
            "gamma_e_per_c2": "0.00000025",
            "k_e_floor": "0.45",
            "alpha_per_c": "0.0000086",
            "f_ty_rt_mpa": "880",
            "beta_fty_per_c": "0.00080",
            "k_fty_floor": "0.40",
        },
        "AL7075": {
            "e_rt_mpa": "71700",
            "beta_e_per_c": "0.00055",
            "gamma_e_per_c2": "0.00000180",
            "k_e_floor": "0.35",
            "alpha_per_c": "0.0000236",
            "f_ty_rt_mpa": "460",
            "beta_fty_per_c": "0.00180",
            "k_fty_floor": "0.25",
        },
        "STEEL4340": {
            "e_rt_mpa": "205000",
            "beta_e_per_c": "0.00032",
            "gamma_e_per_c2": "0.00000030",
            "k_e_floor": "0.50",
            "alpha_per_c": "0.0000118",
            "f_ty_rt_mpa": "1050",
            "beta_fty_per_c": "0.00075",
            "k_fty_floor": "0.45",
        },
    },
}

# =============================================================================
# 2. Pure-Decimal Conservative Math, Temperature & Deterministic PRNG Helpers
# =============================================================================


def q_down(val: Decimal, quant: Decimal = Q4) -> Decimal:
    """Conservative downward quantization (ROUND_FLOOR) for capacities, allowables, RF, MS."""
    with isolated_decimal_context(INTERNAL_PREC):
        return val.quantize(quant, rounding=ROUND_FLOOR)


def q_up(val: Decimal, quant: Decimal = Q4) -> Decimal:
    """Conservative upward quantization (ROUND_CEILING) for stresses, demands, damage, error."""
    with isolated_decimal_context(INTERNAL_PREC):
        return val.quantize(quant, rounding=ROUND_CEILING)


def dec_sqrt(x: Decimal | str | int) -> Decimal:
    """Exact pure-Decimal square root at internal guard precision."""
    v = to_decimal(x, "x")
    if v < ZERO:
        raise ValueError(f"Square root undefined for negative value: {v}")
    with isolated_decimal_context(INTERNAL_PREC):
        return v.sqrt()


def dec_log10(x: Decimal | str | int) -> Decimal:
    """Exact pure-Decimal base-10 logarithm log10(x) at internal guard precision."""
    v = to_decimal(x, "x")
    if v <= ZERO:
        raise ValueError(f"log10 requires x > 0; got {v}")
    with isolated_decimal_context(INTERNAL_PREC):
        return v.log10()


def dec_pow10(x: Decimal | str | int) -> Decimal:
    """Exact pure-Decimal base-10 exponential 10**x at internal guard precision."""
    v = to_decimal(x, "x")
    with isolated_decimal_context(INTERNAL_PREC):
        return TEN**v


def convert_temp_to_kelvin(temp_val: Decimal | str, unit: str) -> Decimal:
    """Convert temperature in K, C, F, or R to exact absolute Kelvin (NIST SP 811)."""
    t = to_decimal(temp_val, "temp_val")
    u = unit.strip().upper()
    with isolated_decimal_context(INTERNAL_PREC):
        if u == "K":
            t_k = t
        elif u == "C":
            t_k = t + CELSIUS_TO_KELVIN_OFFSET
        elif u == "R":
            t_k = t * RANKINE_TO_KELVIN_RATIO
        elif u == "F":
            t_k = (t + FAHRENHEIT_TO_RANKINE_OFFSET) * RANKINE_TO_KELVIN_RATIO
        else:
            raise ValueError(f"Unsupported temperature unit: '{unit}' (allowed: K, C, F, R)")
    if t_k <= ZERO:
        raise ValueError(f"Absolute temperature must be > 0 K; got {t_k} K from {temp_val} {unit}")
    return t_k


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
    """Deterministic Decimal in [low, high] quantized conservatively downward to ``quant``."""
    u = _det_unit_decimal(seed, tag)
    with isolated_decimal_context(INTERNAL_PREC):
        val = low + (high - low) * u
    return q_down(val, quant)


def _cap_rf(rf: Decimal) -> Decimal:
    return min(rf, RF_CAP)


# =============================================================================
# 3. Oracle 1 — Creep Larson-Miller (IN718 / Ti-6Al-4V, Absolute Temp & Log Interp)
# =============================================================================


@dataclass(frozen=True)
class CreepLarsonMillerOracleResult:
    """Exact pure-Decimal oracle output for Larson-Miller creep rupture verification."""

    t_abs_kelvin: Decimal
    t_abs_rankine: Decimal
    lmp_k_hr: Decimal
    lmp_r_hr: Decimal
    sigma_allow_creep_mpa: Decimal
    lmp_allow_at_applied_sigma: Decimal
    t_rupture_allow_hr: Decimal
    rf_creep_stress: Decimal
    rf_creep_life: Decimal
    rf_governing: Decimal
    ms_governing: Decimal

    def to_decimal_str_dict(self) -> dict[str, str]:
        return {
            "t_abs_kelvin": str(q_up(self.t_abs_kelvin, Q4)),
            "t_abs_rankine": str(q_up(self.t_abs_rankine, Q4)),
            "lmp_k_hr": str(q_up(self.lmp_k_hr, Q4)),
            "lmp_r_hr": str(q_up(self.lmp_r_hr, Q4)),
            "sigma_allow_creep_mpa": str(q_down(self.sigma_allow_creep_mpa, Q4)),
            "lmp_allow_at_applied_sigma": str(q_down(self.lmp_allow_at_applied_sigma, Q4)),
            "t_rupture_allow_hr": str(q_down(self.t_rupture_allow_hr, Q4)),
            "rf_creep_stress": str(q_down(self.rf_creep_stress, Q4)),
            "rf_creep_life": str(q_down(self.rf_creep_life, Q4)),
            "rf_governing": str(q_down(self.rf_governing, Q4)),
            "ms_governing": str(q_down(self.ms_governing, Q4)),
        }


def _parse_lmp_curve(card: Mapping[str, Any]) -> list[tuple[Decimal, Decimal]]:
    raw_pts = card["lmp_curve_points"]
    pts: list[tuple[Decimal, Decimal]] = []
    for p in raw_pts:
        lmp_v = to_decimal(p["lmp_k_hr"], "lmp_k_hr")
        sig_v = to_decimal(p["sigma_mpa"], "sigma_mpa")
        if lmp_v <= ZERO or sig_v <= ZERO:
            raise ValueError("LMP curve points must be strictly positive.")
        pts.append((lmp_v, sig_v))
    if len(pts) < 2:
        raise ValueError("LMP curve requires at least 2 anchor points.")
    for i in range(len(pts) - 1):
        if pts[i][0] >= pts[i + 1][0] or pts[i][1] <= pts[i + 1][1]:
            raise ValueError(
                "LMP curve must have strictly increasing LMP and strictly decreasing stress."
            )
    return pts


def _interp_sigma_from_lmp(
    lmp_val: Decimal,
    pts: Sequence[tuple[Decimal, Decimal]],
    *,
    use_linear_stress_trap: bool = False,
) -> Decimal:
    """Interpolate allowable creep stress from LMP (exact log10(sigma) vs linear trap)."""
    if lmp_val <= pts[0][0]:
        return pts[0][1]
    if lmp_val >= pts[-1][0]:
        # Extrapolate conservatively along final log-stress segment (never inflate above tail)
        lmp_a, sig_a = pts[-2]
        lmp_b, sig_b = pts[-1]
    else:
        lmp_a, sig_a = pts[0]
        lmp_b, sig_b = pts[1]
        for i in range(len(pts) - 1):
            if pts[i][0] <= lmp_val <= pts[i + 1][0]:
                lmp_a, sig_a = pts[i]
                lmp_b, sig_b = pts[i + 1]
                break

    with isolated_decimal_context(INTERNAL_PREC):
        frac = (lmp_val - lmp_a) / (lmp_b - lmp_a)
        if use_linear_stress_trap:
            raw_lin = sig_a + frac * (sig_b - sig_a)
            return max(raw_lin, Decimal("1.0"))
        log_sig = sig_a.log10() + frac * (sig_b.log10() - sig_a.log10())
        return TEN**log_sig


def _invert_lmp_from_sigma(
    sigma_val: Decimal,
    pts: Sequence[tuple[Decimal, Decimal]],
    *,
    use_linear_stress_trap: bool = False,
) -> Decimal:
    """Invert LMP master curve to obtain allowable LMP at given applied stress."""
    if sigma_val >= pts[0][1]:
        lmp_a, sig_a = pts[0]
        lmp_b, sig_b = pts[1]
    elif sigma_val <= pts[-1][1]:
        lmp_a, sig_a = pts[-2]
        lmp_b, sig_b = pts[-1]
    else:
        lmp_a, sig_a = pts[0]
        lmp_b, sig_b = pts[1]
        for i in range(len(pts) - 1):
            if pts[i][1] >= sigma_val >= pts[i + 1][1]:
                lmp_a, sig_a = pts[i]
                lmp_b, sig_b = pts[i + 1]
                break

    with isolated_decimal_context(INTERNAL_PREC):
        if use_linear_stress_trap:
            frac = (sigma_val - sig_a) / (sig_b - sig_a)
        else:
            frac = (sigma_val.log10() - sig_a.log10()) / (sig_b.log10() - sig_a.log10())
        return lmp_a + frac * (lmp_b - lmp_a)


def compute_creep_larson_miller_oracle(
    *,
    temperature_value: Decimal | str,
    temperature_unit: str,
    required_life_hr: Decimal | str,
    applied_stress_mpa: Decimal | str,
    material: Mapping[str, Any] = SYNTH_IN718_CREEP_CARD,
    use_relative_temp_trap: bool = False,
    use_linear_stress_interp_trap: bool = False,
) -> CreepLarsonMillerOracleResult:
    """Compute exact Larson-Miller creep allowable stress, rupture life, and Reserve Factors.

    Physics:
      - ``T_K = T_C + 273.15`` or ``(T_F + 459.67) * 5/9`` (trapping raw C or F*5/9!)
      - ``LMP_K = T_K * (C + log10(t_r))`` [K * (C + log10(hr))]
      - ``sigma_allow = 10^(log10(s_a) + f*(log10(s_b) - log10(s_a)))`` (strictly <= linear chord)
      - ``t_r_allow = 10^(LMP_allow(sigma_app)/T_K - C)`` [hr]
      - ``RF_stress = sigma_allow / sigma_app``, ``RF_life = min(t_r_allow / t_req, RF_CAP)``
    """
    t_val = to_decimal(temperature_value, "temperature_value")
    t_req = to_decimal(required_life_hr, "required_life_hr")
    sig_app = to_decimal(applied_stress_mpa, "applied_stress_mpa")
    c_lmp = to_decimal(material["lmp_constant_c"], "lmp_constant_c")
    pts = _parse_lmp_curve(material)

    if t_req <= ZERO or sig_app <= ZERO or c_lmp <= ZERO:
        raise ValueError("Required creep life, applied stress, and C_lmp must be > 0.")

    u = temperature_unit.strip().upper()
    t_k_true = convert_temp_to_kelvin(t_val, u)

    with isolated_decimal_context(INTERNAL_PREC):
        if use_relative_temp_trap:
            if u == "C":
                if t_val <= ZERO:
                    raise ValueError("Relative Celsius trap requires T_C > 0.")
                t_k_used = t_val
            elif u == "F":
                if t_val <= ZERO:
                    raise ValueError("Relative Fahrenheit trap requires T_F > 0.")
                t_k_used = t_val * RANKINE_TO_KELVIN_RATIO
            else:
                t_k_used = t_k_true
        else:
            t_k_used = t_k_true

        t_r_used = t_k_used * KELVIN_TO_RANKINE_RATIO
        lmp_k = t_k_used * (c_lmp + t_req.log10())
        lmp_r = t_r_used * (c_lmp + t_req.log10())

        sig_allow = _interp_sigma_from_lmp(
            lmp_k, pts, use_linear_stress_trap=use_linear_stress_interp_trap
        )
        lmp_allow = _invert_lmp_from_sigma(
            sig_app, pts, use_linear_stress_trap=use_linear_stress_interp_trap
        )
        exp_life = (lmp_allow / t_k_used) - c_lmp
        # Clamp exponent safely to avoid astronomical Decimal overflow while staying exact near 1
        exp_clamped = max(min(exp_life, Decimal("12")), Decimal("-12"))
        t_r_allow = TEN**exp_clamped

        rf_stress = _cap_rf(sig_allow / sig_app)
        rf_life = _cap_rf(t_r_allow / t_req)
        rf_gov = min(rf_stress, rf_life)
        ms_gov = rf_gov - ONE

    return CreepLarsonMillerOracleResult(
        t_abs_kelvin=t_k_used,
        t_abs_rankine=t_r_used,
        lmp_k_hr=lmp_k,
        lmp_r_hr=lmp_r,
        sigma_allow_creep_mpa=sig_allow,
        lmp_allow_at_applied_sigma=lmp_allow,
        t_rupture_allow_hr=t_r_allow,
        rf_creep_stress=rf_stress,
        rf_creep_life=rf_life,
        rf_governing=rf_gov,
        ms_governing=ms_gov,
    )


# =============================================================================
# 4. Oracle 2 — TMF In-Phase vs Out-of-Phase Creep-Fatigue (ASME Bilinear Envelope)
# =============================================================================


@dataclass(frozen=True)
class TmfCreepFatigueOracleResult:
    """Exact pure-Decimal oracle for TMF creep-fatigue & ASME bilinear damage envelope."""

    t_max_kelvin: Decimal
    n_f_effective: Decimal
    t_rupture_hold_hr: Decimal
    d_fatigue: Decimal
    d_creep: Decimal
    d_linear_robinson_taira: Decimal
    d_asme_bilinear: Decimal
    rf_linear_miner: Decimal
    rf_asme_bilinear: Decimal
    rf_governing: Decimal
    ms_governing: Decimal

    def to_decimal_str_dict(self) -> dict[str, str]:
        return {
            "t_max_kelvin": str(q_up(self.t_max_kelvin, Q4)),
            "n_f_effective": str(q_down(self.n_f_effective, Q3)),
            "t_rupture_hold_hr": str(q_down(self.t_rupture_hold_hr, Q4)),
            "d_fatigue": str(q_up(self.d_fatigue, Q6)),
            "d_creep": str(q_up(self.d_creep, Q6)),
            "d_linear_robinson_taira": str(q_up(self.d_linear_robinson_taira, Q6)),
            "d_asme_bilinear": str(q_up(self.d_asme_bilinear, Q6)),
            "rf_linear_miner": str(q_down(self.rf_linear_miner, Q4)),
            "rf_asme_bilinear": str(q_down(self.rf_asme_bilinear, Q4)),
            "rf_governing": str(q_down(self.rf_governing, Q4)),
            "ms_governing": str(q_down(self.ms_governing, Q4)),
        }


def compute_tmf_creep_fatigue_oracle(
    *,
    tmf_phase_mode: str,
    n_applied_cycles: Decimal | str,
    n_f_isothermal_cycles: Decimal | str,
    hold_time_per_cycle_hr: Decimal | str,
    t_max_c: Decimal | str,
    sigma_hold_mpa: Decimal | str,
    card: Mapping[str, Any] = SYNTH_PYLON_TMF_CARD,
    use_linear_envelope_trap: bool = False,
    omit_tmf_creep_coupling_trap: bool = False,
) -> TmfCreepFatigueOracleResult:
    """Compute exact TMF (in-phase / out-of-phase) Robinson-Taira & ASME bilinear damage.

    Physics:
      - ``N_f_eff = N_f_iso / K_tmf_phase`` (IP has higher cyclic cavitation knockdown than OP)
      - ``D_f = N_applied / N_f_eff``
      - ``t_r_hold`` from exact Larson-Miller inversion at ``(sigma_hold, T_max_K)``
      - ``D_c = (phi_phase * N_applied * t_dwell) / t_r_hold``
        (``phi_IP = 1.00``, ``phi_OP = 0.25``)
      - Linear Robinson-Taira damage: ``D_lin = D_f + D_c``
      - Exact ASME bilinear damage envelope with knee ``(d_f0, d_c0) = (0.30, 0.30)``:
        ``D_asme = min(D_f + ((1 - d_f0)/d_c0)*D_c, ((1 - d_c0)/d_f0)*D_f + D_c)``
      - Note: Because ``d_f0 + d_c0 < 1``, ``D_asme >= D_lin`` strictly whenever
        ``D_f > 0`` and ``D_c > 0``.
    """
    phase = tmf_phase_mode.strip().lower()
    if phase not in ("in_phase", "out_of_phase"):
        raise ValueError(
            f"Unsupported tmf_phase_mode: '{tmf_phase_mode}' (expected 'in_phase'|'out_of_phase')"
        )

    n_app = to_decimal(n_applied_cycles, "n_applied_cycles")
    n_f_iso = to_decimal(n_f_isothermal_cycles, "n_f_isothermal_cycles")
    t_dwell = to_decimal(hold_time_per_cycle_hr, "hold_time_per_cycle_hr")
    sig_hold = to_decimal(sigma_hold_mpa, "sigma_hold_mpa")
    t_max_k = convert_temp_to_kelvin(t_max_c, "C")

    if n_app <= ZERO or n_f_iso <= ZERO or t_dwell < ZERO or sig_hold <= ZERO:
        raise ValueError("Cycles and hold stress must be > 0; dwell time must be >= 0.")

    d_f0 = to_decimal(card["asme_df_knee"], "asme_df_knee")
    d_c0 = to_decimal(card["asme_dc_knee"], "asme_dc_knee")
    k_phase = to_decimal(
        card["k_tmf_in_phase"] if phase == "in_phase" else card["k_tmf_out_of_phase"],
        "k_tmf_phase",
    )
    phi_phase = to_decimal(
        card["creep_dwell_weight_ip"] if phase == "in_phase" else card["creep_dwell_weight_op"],
        "creep_dwell_weight",
    )
    creep_card = card["creep_material_card"]
    c_lmp = to_decimal(creep_card["lmp_constant_c"], "lmp_constant_c")
    pts = _parse_lmp_curve(creep_card)

    with isolated_decimal_context(INTERNAL_PREC):
        lmp_allow_hold = _invert_lmp_from_sigma(sig_hold, pts)
        exp_tr = max(min((lmp_allow_hold / t_max_k) - c_lmp, Decimal("12")), Decimal("-12"))
        t_r_hold = TEN**exp_tr

        if omit_tmf_creep_coupling_trap:
            n_f_eff = n_f_iso
            d_f = n_app / n_f_eff
            d_c = ZERO
        else:
            n_f_eff = n_f_iso / k_phase
            d_f = n_app / n_f_eff
            d_c = (phi_phase * n_app * t_dwell) / t_r_hold

        d_lin = d_f + d_c
        slope_f = (ONE - d_f0) / d_c0
        slope_c = (ONE - d_c0) / d_f0
        d_asme = min(d_f + slope_f * d_c, slope_c * d_f + d_c)

        rf_lin = _cap_rf(ONE / d_lin) if d_lin > ZERO else RF_CAP
        rf_asme = _cap_rf(ONE / d_asme) if d_asme > ZERO else RF_CAP
        rf_gov = rf_lin if use_linear_envelope_trap else rf_asme
        ms_gov = rf_gov - ONE

    return TmfCreepFatigueOracleResult(
        t_max_kelvin=t_max_k,
        n_f_effective=n_f_eff,
        t_rupture_hold_hr=t_r_hold,
        d_fatigue=d_f,
        d_creep=d_c,
        d_linear_robinson_taira=d_lin,
        d_asme_bilinear=d_asme,
        rf_linear_miner=rf_lin,
        rf_asme_bilinear=rf_asme,
        rf_governing=rf_gov,
        ms_governing=ms_gov,
    )


# =============================================================================
# 5. Oracle 3 — Aluminum 7075-T6 vs 7075-T73 Stress Corrosion Cracking (ST vs L/LT)
# =============================================================================


@dataclass(frozen=True)
class AluminumSccOracleResult:
    """Exact pure-Decimal oracle for Al 7075-T6 vs 7075-T73 directional SCC verification."""

    sigma_sustained_total_mpa: Decimal
    sigma_scc_threshold_mpa: Decimal
    k_i_sustained_mpa_sqrt_m: Decimal
    k_iscc_threshold_mpa_sqrt_m: Decimal
    rf_scc_stress: Decimal
    rf_kiscc: Decimal
    rf_governing: Decimal
    ms_governing: Decimal

    def to_decimal_str_dict(self) -> dict[str, str]:
        return {
            "sigma_sustained_total_mpa": str(q_up(self.sigma_sustained_total_mpa, Q4)),
            "sigma_scc_threshold_mpa": str(q_down(self.sigma_scc_threshold_mpa, Q4)),
            "k_i_sustained_mpa_sqrt_m": str(q_up(self.k_i_sustained_mpa_sqrt_m, Q4)),
            "k_iscc_threshold_mpa_sqrt_m": str(q_down(self.k_iscc_threshold_mpa_sqrt_m, Q4)),
            "rf_scc_stress": str(q_down(self.rf_scc_stress, Q4)),
            "rf_kiscc": str(q_down(self.rf_kiscc, Q4)),
            "rf_governing": str(q_down(self.rf_governing, Q4)),
            "ms_governing": str(q_down(self.ms_governing, Q4)),
        }


def compute_aluminum_scc_oracle(
    *,
    grain_direction: str,
    sigma_applied_sustained_mpa: Decimal | str,
    sigma_residual_assembly_mpa: Decimal | str,
    flaw_depth_mm: Decimal | str,
    geometry_factor_y: Decimal | str,
    material: Mapping[str, str] = SYNTH_AL7075_T6_SCC_CARD,
    override_direction_for_trap: str | None = None,
    omit_residual_stress_trap: bool = False,
) -> AluminumSccOracleResult:
    """Compute exact directional SCC threshold stress & K_ISCC Reserve Factors for Al 7075.

    Physics:
      - ``sigma_total = sigma_applied_sustained + sigma_residual_assembly`` (residual mandatory!)
      - ``K_I = Y * sigma_total * sqrt(pi * (a_mm / 1000))`` [MPa*sqrt(m)]
      - Directional threshold lookup strictly in ``grain_direction`` (``ST``, ``LT``, or ``L``):
        for ``7075-T6``, ``ST = 48 MPa`` vs ``LT = 220 MPa`` / ``L = 345 MPa``;
        for over-aged ``7075-T73``, ``ST = 295 MPa``.
    """
    actual_dir = grain_direction.strip().upper()
    if actual_dir not in ("L", "LT", "ST"):
        raise ValueError(f"Unsupported grain_direction: '{grain_direction}' (expected L|LT|ST)")

    eff_dir = actual_dir
    if override_direction_for_trap is not None:
        eff_dir = override_direction_for_trap.strip().upper()
        if eff_dir not in ("L", "LT", "ST"):
            raise ValueError(f"Unsupported override direction: '{override_direction_for_trap}'")

    sig_app = to_decimal(sigma_applied_sustained_mpa, "sigma_applied_sustained_mpa")
    sig_res = to_decimal(sigma_residual_assembly_mpa, "sigma_residual_assembly_mpa")
    a_mm = to_decimal(flaw_depth_mm, "flaw_depth_mm")
    y_fac = to_decimal(geometry_factor_y, "geometry_factor_y")

    if sig_app < ZERO or sig_res < ZERO or a_mm <= ZERO or y_fac <= ZERO:
        raise ValueError("SCC stresses must be >= 0; flaw depth and geometry factor Y must be > 0.")

    sig_thresh = to_decimal(material[f"sigma_scc_{eff_dir}_mpa"], "sigma_scc_threshold_mpa")
    k_iscc = to_decimal(material[f"k_iscc_{eff_dir}_mpa_sqrt_m"], "k_iscc_threshold_mpa_sqrt_m")

    with isolated_decimal_context(INTERNAL_PREC):
        sig_total = sig_app if omit_residual_stress_trap else (sig_app + sig_res)
        if sig_total <= ZERO:
            raise ValueError("Total sustained tensile stress must be > 0.")
        a_m = a_mm / THOUSAND
        k_i = y_fac * sig_total * (PI_DEC * a_m).sqrt()
        rf_stress = _cap_rf(sig_thresh / sig_total)
        rf_kiscc = _cap_rf(k_iscc / k_i)
        rf_gov = min(rf_stress, rf_kiscc)
        ms_gov = rf_gov - ONE

    return AluminumSccOracleResult(
        sigma_sustained_total_mpa=sig_total,
        sigma_scc_threshold_mpa=sig_thresh,
        k_i_sustained_mpa_sqrt_m=k_i,
        k_iscc_threshold_mpa_sqrt_m=k_iscc,
        rf_scc_stress=rf_stress,
        rf_kiscc=rf_kiscc,
        rf_governing=rf_gov,
        ms_governing=ms_gov,
    )


# =============================================================================
# 6. Oracle 4 — Corrosion/Exfoliation Thickness Loss (I ~ t^3) & Fretting Fatigue
# =============================================================================


@dataclass(frozen=True)
class CorrosionExfoliationFrettingOracleResult:
    """Exact pure-Decimal oracle for nonlinear thickness loss (1/r, 1/r^2, r^3) & fretting."""

    t_remaining_mm: Decimal
    thickness_ratio_r: Decimal
    i_nominal_mm4: Decimal
    i_remaining_mm4: Decimal
    stiffness_retention_ratio: Decimal
    sigma_axial_corr_mpa: Decimal
    sigma_bending_corr_mpa: Decimal
    sigma_static_total_mpa: Decimal
    sigma_fretting_cyclic_mpa: Decimal
    rf_static_yield: Decimal
    rf_flexural_stiffness: Decimal
    rf_fretting_fatigue: Decimal
    rf_governing: Decimal
    ms_governing: Decimal

    def to_decimal_str_dict(self) -> dict[str, str]:
        return {
            "t_remaining_mm": str(q_down(self.t_remaining_mm, Q4)),
            "thickness_ratio_r": str(q_down(self.thickness_ratio_r, Q6)),
            "i_nominal_mm4": str(q_down(self.i_nominal_mm4, Q4)),
            "i_remaining_mm4": str(q_down(self.i_remaining_mm4, Q4)),
            "stiffness_retention_ratio": str(q_down(self.stiffness_retention_ratio, Q6)),
            "sigma_axial_corr_mpa": str(q_up(self.sigma_axial_corr_mpa, Q4)),
            "sigma_bending_corr_mpa": str(q_up(self.sigma_bending_corr_mpa, Q4)),
            "sigma_static_total_mpa": str(q_up(self.sigma_static_total_mpa, Q4)),
            "sigma_fretting_cyclic_mpa": str(q_up(self.sigma_fretting_cyclic_mpa, Q4)),
            "rf_static_yield": str(q_down(self.rf_static_yield, Q4)),
            "rf_flexural_stiffness": str(q_down(self.rf_flexural_stiffness, Q4)),
            "rf_fretting_fatigue": str(q_down(self.rf_fretting_fatigue, Q4)),
            "rf_governing": str(q_down(self.rf_governing, Q4)),
            "ms_governing": str(q_down(self.ms_governing, Q4)),
        }


def compute_corrosion_exfoliation_fretting_oracle(
    *,
    width_b_mm: Decimal | str,
    t_nominal_mm: Decimal | str,
    thickness_loss_mm: Decimal | str,
    axial_load_n: Decimal | str,
    bending_moment_nmm: Decimal | str,
    min_required_i_ratio: Decimal | str,
    cyclic_stress_fraction: Decimal | str,
    k_fretting_factor: Decimal | str,
    material: Mapping[str, str] = SYNTH_CORROSION_PANEL_CARD,
    use_linear_thickness_trap: bool = False,
    omit_fretting_factor_trap: bool = False,
) -> CorrosionExfoliationFrettingOracleResult:
    """Compute exact nonlinear stress/stiffness degradation under corrosion loss & fretting.

    Physics:
      - ``t_rem = t_0 - delta_t``, ``r = t_rem / t_0 = 1 - phi``
      - Axial stress: ``sigma_ax = P / (b * t_rem) = sigma_ax0 / r``
      - Bending stress: ``sigma_b = 6*M / (b * t_rem^2) = sigma_b0 / r^2``
      - Flexural inertia: ``I_rem = b * t_rem^3 / 12 = I_0 * r^3`` (cubic ``t^3`` stiffness!)
      - Fretting cyclic stress: ``sigma_fret = K_fret * cyclic_frac * (sigma_ax + sigma_b)``
    """
    b_mm = to_decimal(width_b_mm, "width_b_mm")
    t_0 = to_decimal(t_nominal_mm, "t_nominal_mm")
    dt = to_decimal(thickness_loss_mm, "thickness_loss_mm")
    p_n = to_decimal(axial_load_n, "axial_load_n")
    m_nmm = to_decimal(bending_moment_nmm, "bending_moment_nmm")
    i_req_ratio = to_decimal(min_required_i_ratio, "min_required_i_ratio")
    cyc_frac = to_decimal(cyclic_stress_fraction, "cyclic_stress_fraction")
    k_fret = to_decimal(k_fretting_factor, "k_fretting_factor")

    if (
        b_mm <= ZERO
        or t_0 <= ZERO
        or dt < ZERO
        or dt >= t_0
        or p_n < ZERO
        or m_nmm < ZERO
        or i_req_ratio <= ZERO
        or i_req_ratio > ONE
        or cyc_frac <= ZERO
        or cyc_frac > ONE
        or k_fret < ONE
    ):
        raise ValueError("Invalid plate geometry, corrosion loss, or fretting parameter.")

    f_ty = to_decimal(material["f_ty_mpa"], "f_ty_mpa")
    s_cyc_allow = to_decimal(material["s_cyc_smooth_allow_mpa"], "s_cyc_smooth_allow_mpa")

    with isolated_decimal_context(INTERNAL_PREC):
        t_rem = t_0 - dt
        r_ratio = t_rem / t_0
        phi = dt / t_0

        i_nom = (b_mm * (t_0**3)) / TWELVE
        sig_ax_0 = p_n / (b_mm * t_0)
        sig_b_0 = (SIX * m_nmm) / (b_mm * t_0 * t_0)

        if use_linear_thickness_trap:
            # Unconservative linear approximation: I ~ (1-phi)*I_0, sigma ~ (1+phi)*sigma_0
            stiff_ret = ONE - phi
            i_rem = i_nom * stiff_ret
            sig_ax = sig_ax_0 * (ONE + phi)
            sig_b = sig_b_0 * (ONE + phi)
        else:
            stiff_ret = r_ratio**3
            i_rem = (b_mm * (t_rem**3)) / TWELVE
            sig_ax = p_n / (b_mm * t_rem)
            sig_b = (SIX * m_nmm) / (b_mm * t_rem * t_rem)

        sig_static = sig_ax + sig_b
        eff_k_fret = ONE if omit_fretting_factor_trap else k_fret
        sig_fret_cyc = eff_k_fret * cyc_frac * sig_static

        rf_static = _cap_rf(f_ty / sig_static) if sig_static > ZERO else RF_CAP
        rf_stiff = _cap_rf(stiff_ret / i_req_ratio)
        rf_fret = _cap_rf(s_cyc_allow / sig_fret_cyc) if sig_fret_cyc > ZERO else RF_CAP

        rf_gov = min(rf_static, rf_stiff, rf_fret)
        ms_gov = rf_gov - ONE

    return CorrosionExfoliationFrettingOracleResult(
        t_remaining_mm=t_rem,
        thickness_ratio_r=r_ratio,
        i_nominal_mm4=i_nom,
        i_remaining_mm4=i_rem,
        stiffness_retention_ratio=stiff_ret,
        sigma_axial_corr_mpa=sig_ax,
        sigma_bending_corr_mpa=sig_b,
        sigma_static_total_mpa=sig_static,
        sigma_fretting_cyclic_mpa=sig_fret_cyc,
        rf_static_yield=rf_static,
        rf_flexural_stiffness=rf_stiff,
        rf_fretting_fatigue=rf_fret,
        rf_governing=rf_gov,
        ms_governing=ms_gov,
    )


# =============================================================================
# 7. Oracle 5 — Hydrogen Embrittlement in UHS Landing-Gear Steels (>= 1240 MPa)
# =============================================================================


@dataclass(frozen=True)
class HydrogenEmbrittlementSteelOracleResult:
    """Exact pure-Decimal oracle for UHS steel HE sustained-stress & K_ISCC verification."""

    uhs_he_susceptible: bool
    bake_compliant: bool
    sigma_sustained_total_mpa: Decimal
    sigma_sustained_allow_mpa: Decimal
    k_i_sustained_mpa_sqrt_m: Decimal
    k_iscc_effective_mpa_sqrt_m: Decimal
    rf_sustained_stress: Decimal
    rf_kiscc: Decimal
    rf_static_yield: Decimal
    rf_governing: Decimal
    ms_governing: Decimal

    def to_decimal_str_dict(self) -> dict[str, str]:
        return {
            "uhs_he_susceptible": "true" if self.uhs_he_susceptible else "false",
            "bake_compliant": "true" if self.bake_compliant else "false",
            "sigma_sustained_total_mpa": str(q_up(self.sigma_sustained_total_mpa, Q4)),
            "sigma_sustained_allow_mpa": str(q_down(self.sigma_sustained_allow_mpa, Q4)),
            "k_i_sustained_mpa_sqrt_m": str(q_up(self.k_i_sustained_mpa_sqrt_m, Q4)),
            "k_iscc_effective_mpa_sqrt_m": str(q_down(self.k_iscc_effective_mpa_sqrt_m, Q4)),
            "rf_sustained_stress": str(q_down(self.rf_sustained_stress, Q4)),
            "rf_kiscc": str(q_down(self.rf_kiscc, Q4)),
            "rf_static_yield": str(q_down(self.rf_static_yield, Q4)),
            "rf_governing": str(q_down(self.rf_governing, Q4)),
            "ms_governing": str(q_down(self.ms_governing, Q4)),
        }


def compute_hydrogen_embrittlement_steel_oracle(
    *,
    sigma_static_sustained_mpa: Decimal | str,
    sigma_pressfit_residual_mpa: Decimal | str,
    flaw_depth_mm: Decimal | str,
    geometry_factor_y: Decimal | str,
    electroplated_or_pickled: bool,
    bake_delay_hours: Decimal | str,
    bake_duration_hours: Decimal | str,
    bake_temp_c: Decimal | str,
    material: Mapping[str, str] = SYNTH_STEEL_300M_HE_CARD,
    use_dry_kic_trap: bool = False,
    assume_bake_compliant_trap: bool = False,
) -> HydrogenEmbrittlementSteelOracleResult:
    """Compute exact HE sustained-stress limit and K_ISCC Reserve Factor for UHS steels.

    Physics:
      - UHS susceptibility trigger: ``F_tu >= 1240 MPa`` (300M / 4340 landing gear).
      - Mandatory post-plating hydrogen relief bake when ``electroplated_or_pickled`` and
        ``F_tu >= 1240 MPa``: ``delay <= 4 h``, ``duration >= 23 h``, ``T_bake >= 190 C``.
      - Unbaked UHS steel suffers severe ``K_ISCC`` collapse (e.g. ``60 -> 16 MPa*sqrt(m)``)
        and sustained-stress ceiling drop (``0.25 * F_ty`` vs ``0.45 * F_ty`` baked).
      - ``K_I = Y * (sigma_static + sigma_pressfit) * sqrt(pi * a_mm / 1000)``.
    """
    sig_stat = to_decimal(sigma_static_sustained_mpa, "sigma_static_sustained_mpa")
    sig_pf = to_decimal(sigma_pressfit_residual_mpa, "sigma_pressfit_residual_mpa")
    a_mm = to_decimal(flaw_depth_mm, "flaw_depth_mm")
    y_fac = to_decimal(geometry_factor_y, "geometry_factor_y")
    b_delay = to_decimal(bake_delay_hours, "bake_delay_hours")
    b_dur = to_decimal(bake_duration_hours, "bake_duration_hours")
    b_temp = to_decimal(bake_temp_c, "bake_temp_c")

    if (
        sig_stat < ZERO
        or sig_pf < ZERO
        or a_mm <= ZERO
        or y_fac <= ZERO
        or b_delay < ZERO
        or b_dur < ZERO
    ):
        raise ValueError("Invalid UHS steel HE stress, flaw, or bake parameter.")

    f_tu = to_decimal(material["f_tu_mpa"], "f_tu_mpa")
    f_ty = to_decimal(material["f_ty_mpa"], "f_ty_mpa")
    k_ic_air = to_decimal(material["k_ic_air_mpa_sqrt_m"], "k_ic_air_mpa_sqrt_m")
    k_iscc_baked = to_decimal(
        material["k_iscc_lhe_baked_mpa_sqrt_m"], "k_iscc_lhe_baked_mpa_sqrt_m"
    )
    k_iscc_unbaked = to_decimal(
        material["k_iscc_he_unbaked_mpa_sqrt_m"], "k_iscc_he_unbaked_mpa_sqrt_m"
    )
    eta_baked = to_decimal(material["eta_sust_lhe_baked"], "eta_sust_lhe_baked")
    eta_unbaked = to_decimal(material["eta_sust_he_unbaked"], "eta_sust_he_unbaked")

    uhs = f_tu >= HE_UHS_STEEL_THRESHOLD_MPA
    bake_ok_actual = (not electroplated_or_pickled) or (
        b_delay <= HE_MAX_BAKE_DELAY_HOURS
        and b_dur >= HE_MIN_BAKE_HOURS
        and b_temp >= HE_MIN_BAKE_TEMP_C
    )
    bake_ok_used = True if assume_bake_compliant_trap else bake_ok_actual

    with isolated_decimal_context(INTERNAL_PREC):
        sig_total = sig_stat + sig_pf
        if sig_total <= ZERO:
            raise ValueError("Total sustained stress must be > 0.")

        if use_dry_kic_trap:
            k_eff = k_ic_air
            sig_sust_allow = f_ty
        elif uhs and not bake_ok_used:
            k_eff = k_iscc_unbaked
            sig_sust_allow = eta_unbaked * f_ty
        else:
            k_eff = k_iscc_baked
            sig_sust_allow = eta_baked * f_ty

        k_i = y_fac * sig_total * (PI_DEC * (a_mm / THOUSAND)).sqrt()
        rf_sust = _cap_rf(sig_sust_allow / sig_total)
        rf_kiscc = _cap_rf(k_eff / k_i)
        rf_yield = _cap_rf(f_ty / sig_total)
        rf_gov = min(rf_sust, rf_kiscc, rf_yield)
        ms_gov = rf_gov - ONE

    return HydrogenEmbrittlementSteelOracleResult(
        uhs_he_susceptible=uhs,
        bake_compliant=bake_ok_actual,
        sigma_sustained_total_mpa=sig_total,
        sigma_sustained_allow_mpa=sig_sust_allow,
        k_i_sustained_mpa_sqrt_m=k_i,
        k_iscc_effective_mpa_sqrt_m=k_eff,
        rf_sustained_stress=rf_sust,
        rf_kiscc=rf_kiscc,
        rf_static_yield=rf_yield,
        rf_governing=rf_gov,
        ms_governing=ms_gov,
    )


# =============================================================================
# 8. Oracle 6 — Oxidation/Decarb, E(T) Degradation & Ti-Al-Steel CTE Joint
# =============================================================================


@dataclass(frozen=True)
class OxidationModulusCteJointOracleResult:
    """Exact pure-Decimal oracle for oxidation/decarb, E(T) buckling & Ti-Al-Steel CTE."""

    t_effective_mm: Decimal
    e_member_at_t_mpa: Decimal
    e_bolt_at_t_mpa: Decimal
    f_ty_bolt_at_t_mpa: Decimal
    p_cr_buckling_n: Decimal
    rf_buckling_ox_et: Decimal
    k_series_joint_n_per_mm: Decimal
    delta_l_thermal_mm: Decimal
    delta_f_thermal_n: Decimal
    f_bolt_total_n: Decimal
    f_clamp_residual_n: Decimal
    rf_bolt_thermal: Decimal
    rf_clamp_retention: Decimal
    rf_governing: Decimal
    ms_governing: Decimal

    def to_decimal_str_dict(self) -> dict[str, str]:
        return {
            "t_effective_mm": str(q_down(self.t_effective_mm, Q4)),
            "e_member_at_t_mpa": str(q_down(self.e_member_at_t_mpa, Q3)),
            "e_bolt_at_t_mpa": str(q_down(self.e_bolt_at_t_mpa, Q3)),
            "f_ty_bolt_at_t_mpa": str(q_down(self.f_ty_bolt_at_t_mpa, Q3)),
            "p_cr_buckling_n": str(q_down(self.p_cr_buckling_n, Q3)),
            "rf_buckling_ox_et": str(q_down(self.rf_buckling_ox_et, Q4)),
            "k_series_joint_n_per_mm": str(q_down(self.k_series_joint_n_per_mm, Q3)),
            "delta_l_thermal_mm": str(q_up(self.delta_l_thermal_mm, Q6)),
            "delta_f_thermal_n": str(q_up(self.delta_f_thermal_n, Q3)),
            "f_bolt_total_n": str(q_up(self.f_bolt_total_n, Q3)),
            "f_clamp_residual_n": str(q_down(self.f_clamp_residual_n, Q3)),
            "rf_bolt_thermal": str(q_down(self.rf_bolt_thermal, Q4)),
            "rf_clamp_retention": str(q_down(self.rf_clamp_retention, Q4)),
            "rf_governing": str(q_down(self.rf_governing, Q4)),
            "ms_governing": str(q_down(self.ms_governing, Q4)),
        }


def _eval_modulus_at_temp(
    mat_entry: Mapping[str, str],
    t_service_c: Decimal,
    t_ref_c: Decimal,
    *,
    use_rt_modulus: bool = False,
) -> tuple[Decimal, Decimal]:
    """Return ``(E(T), F_ty(T))`` in MPa using quadratic thermal softening above ``T_ref``."""
    e_rt = to_decimal(mat_entry["e_rt_mpa"], "e_rt_mpa")
    f_rt = to_decimal(mat_entry["f_ty_rt_mpa"], "f_ty_rt_mpa")
    if use_rt_modulus:
        return (e_rt, f_rt)

    beta_e = to_decimal(mat_entry["beta_e_per_c"], "beta_e_per_c")
    gamma_e = to_decimal(mat_entry["gamma_e_per_c2"], "gamma_e_per_c2")
    k_e_floor = to_decimal(mat_entry["k_e_floor"], "k_e_floor")
    beta_f = to_decimal(mat_entry["beta_fty_per_c"], "beta_fty_per_c")
    k_f_floor = to_decimal(mat_entry["k_fty_floor"], "k_fty_floor")

    with isolated_decimal_context(INTERNAL_PREC):
        dt_pos = max(ZERO, t_service_c - t_ref_c)
        k_e = max(k_e_floor, ONE - beta_e * dt_pos - gamma_e * dt_pos * dt_pos)
        k_f = max(k_f_floor, ONE - beta_f * dt_pos)
        return (e_rt * k_e, f_rt * k_f)


def compute_oxidation_modulus_cte_joint_oracle(
    *,
    member_material: str,
    plate1_material: str,
    plate2_material: str,
    bolt_material: str,
    t_service_c: Decimal | str,
    t_nominal_mm: Decimal | str,
    oxidation_decarb_depth_mm: Decimal | str,
    exposed_faces: int,
    member_width_mm: Decimal | str,
    member_length_mm: Decimal | str,
    comp_load_applied_n: Decimal | str,
    l_plate1_mm: Decimal | str,
    l_plate2_mm: Decimal | str,
    a_bolt_mm2: Decimal | str,
    a_clamp_mm2: Decimal | str,
    f_preload_n: Decimal | str,
    f_ext_joint_n: Decimal | str,
    f_clamp_min_req_n: Decimal | str,
    card: Mapping[str, Any] = SYNTH_TI_AL_STEEL_THERMAL_CARD,
    use_rt_modulus_and_no_ox_trap: bool = False,
    omit_cte_preload_trap: bool = False,
) -> OxidationModulusCteJointOracleResult:
    """Compute exact oxidation/decarb + E(T) buckling & Ti-Al-Steel CTE joint preload RF.

    Physics:
      - ``t_eff = t_nom - exposed_faces * d_ox`` (alpha-case / decarburized surface loss)
      - Euler-strip buckling load ``P_cr = pi^2 * E_mem(T) * (b * t_eff^3 / 12) / L^2``
      - Dissimilar Ti-Al-Steel bolted joint thermal differential expansion:
        ``delta_L_th = (T_serv - T_ref) * (L_1*alpha_1 + L_2*alpha_2 - (L_1+L_2)*alpha_bolt)``
      - Series axial stiffness at ``T_serv``:
        ``k_b = E_b(T)*A_b/L_b``, ``k_c = 1/(L_1/(E_1(T)*A_c) + L_2/(E_2(T)*A_c))``
        ``Delta_F_th = (k_b*k_c/(k_b+k_c)) * delta_L_th``
      - Joint load factor ``Phi = k_b / (k_b + k_c)``:
        ``F_bolt = max(F_pre + Delta_F_th + Phi*F_ext, F_ext)``
        ``F_clamp = max(0, F_pre + Delta_F_th - (1 - Phi)*F_ext)``
    """
    mats = card["materials"]
    for name in (member_material, plate1_material, plate2_material, bolt_material):
        if name not in mats:
            raise ValueError(f"Unknown alloy in thermal card: '{name}'")

    t_serv = to_decimal(t_service_c, "t_service_c")
    t_ref = to_decimal(card["t_ref_c"], "t_ref_c")
    t_nom = to_decimal(t_nominal_mm, "t_nominal_mm")
    d_ox = to_decimal(oxidation_decarb_depth_mm, "oxidation_decarb_depth_mm")
    b_mem = to_decimal(member_width_mm, "member_width_mm")
    l_mem = to_decimal(member_length_mm, "member_length_mm")
    p_comp = to_decimal(comp_load_applied_n, "comp_load_applied_n")
    l_p1 = to_decimal(l_plate1_mm, "l_plate1_mm")
    l_p2 = to_decimal(l_plate2_mm, "l_plate2_mm")
    a_bolt = to_decimal(a_bolt_mm2, "a_bolt_mm2")
    a_clamp = to_decimal(a_clamp_mm2, "a_clamp_mm2")
    f_pre = to_decimal(f_preload_n, "f_preload_n")
    f_ext = to_decimal(f_ext_joint_n, "f_ext_joint_n")
    f_cmin = to_decimal(f_clamp_min_req_n, "f_clamp_min_req_n")

    if (
        t_nom <= ZERO
        or d_ox < ZERO
        or exposed_faces not in (1, 2)
        or b_mem <= ZERO
        or l_mem <= ZERO
        or p_comp <= ZERO
        or l_p1 <= ZERO
        or l_p2 <= ZERO
        or a_bolt <= ZERO
        or a_clamp <= ZERO
        or f_pre <= ZERO
        or f_ext < ZERO
        or f_cmin <= ZERO
    ):
        raise ValueError("Invalid thermal-oxidation member or bolted-joint parameter.")

    t_eff_actual = t_nom - Decimal(exposed_faces) * d_ox
    if t_eff_actual <= ZERO:
        raise ValueError("Oxidation/decarburization depth consumes entire section thickness.")

    e_mem, _ = _eval_modulus_at_temp(
        mats[member_material], t_serv, t_ref, use_rt_modulus=use_rt_modulus_and_no_ox_trap
    )
    e_p1, _ = _eval_modulus_at_temp(
        mats[plate1_material], t_serv, t_ref, use_rt_modulus=use_rt_modulus_and_no_ox_trap
    )
    e_p2, _ = _eval_modulus_at_temp(
        mats[plate2_material], t_serv, t_ref, use_rt_modulus=use_rt_modulus_and_no_ox_trap
    )
    e_bolt, f_ty_bolt = _eval_modulus_at_temp(
        mats[bolt_material], t_serv, t_ref, use_rt_modulus=use_rt_modulus_and_no_ox_trap
    )

    a_p1 = to_decimal(mats[plate1_material]["alpha_per_c"], "alpha_p1")
    a_p2 = to_decimal(mats[plate2_material]["alpha_per_c"], "alpha_p2")
    a_b = to_decimal(mats[bolt_material]["alpha_per_c"], "alpha_bolt")

    with isolated_decimal_context(INTERNAL_PREC):
        t_eff_used = t_nom if use_rt_modulus_and_no_ox_trap else t_eff_actual
        i_eff = (b_mem * (t_eff_used**3)) / TWELVE
        p_cr = (PI_DEC * PI_DEC * e_mem * i_eff) / (l_mem * l_mem)
        rf_buck = _cap_rf(p_cr / p_comp)

        l_bolt = l_p1 + l_p2
        k_bolt = (e_bolt * a_bolt) / l_bolt
        k_clamp = ONE / ((l_p1 / (e_p1 * a_clamp)) + (l_p2 / (e_p2 * a_clamp)))
        k_series = (k_bolt * k_clamp) / (k_bolt + k_clamp)
        phi_joint = k_bolt / (k_bolt + k_clamp)

        dt_excursion = t_serv - t_ref
        delta_l_th = (
            ZERO
            if omit_cte_preload_trap
            else dt_excursion * (l_p1 * a_p1 + l_p2 * a_p2 - l_bolt * a_b)
        )
        delta_f_th = k_series * delta_l_th

        f_bolt_tot = max(f_pre + delta_f_th + phi_joint * f_ext, f_ext)
        f_clamp_res = max(ZERO, f_pre + delta_f_th - (ONE - phi_joint) * f_ext)

        bolt_cap = f_ty_bolt * a_bolt
        rf_bolt = _cap_rf(bolt_cap / f_bolt_tot) if f_bolt_tot > ZERO else RF_CAP
        rf_clamp = _cap_rf(f_clamp_res / f_cmin) if f_clamp_res > ZERO else ZERO

        rf_gov = min(rf_buck, rf_bolt, rf_clamp)
        ms_gov = rf_gov - ONE

    return OxidationModulusCteJointOracleResult(
        t_effective_mm=t_eff_used,
        e_member_at_t_mpa=e_mem,
        e_bolt_at_t_mpa=e_bolt,
        f_ty_bolt_at_t_mpa=f_ty_bolt,
        p_cr_buckling_n=p_cr,
        rf_buckling_ox_et=rf_buck,
        k_series_joint_n_per_mm=k_series,
        delta_l_thermal_mm=delta_l_th,
        delta_f_thermal_n=delta_f_th,
        f_bolt_total_n=f_bolt_tot,
        f_clamp_residual_n=f_clamp_res,
        rf_bolt_thermal=rf_bolt,
        rf_clamp_retention=rf_clamp,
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
        "suite_id": SWARM16_SUITE_ID,
        "schema_version": SWARM16_SCHEMA_VERSION,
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
            "oracle_engine": "b5_hard_creep_corrosion_scc.pure_decimal_v1",
            "rel_tol": str(DEFAULT_REL_TOL),
            "reference_outputs": reference_outputs,
        },
    }
    body["case_jcs_sha256"] = sha256_jcs(body)
    return body


def _build_f1_creep_lmp_pair(seed: str, pair_idx: int, split: str) -> list[dict[str, Any]]:
    """F1: Creep Larson-Miller (C/F absolute temp trap + log-stress interpolation trap)."""
    use_in718 = ((pair_idx - 1) // 2) % 2 == 0
    mat = SYNTH_IN718_CREEP_CARD if use_in718 else SYNTH_TI64_CREEP_CARD
    rel_temp_variant = (pair_idx % 2) == 1

    if rel_temp_variant:
        use_fahrenheit = ((pair_idx - 1) // 4) % 2 == 1
        t_req = _det_decimal(seed, f"f1a-tr-{pair_idx}", Decimal("600"), Decimal("3600"), Q2)
        if use_in718:
            t_c = _det_decimal(seed, f"f1a-tc-{pair_idx}", Decimal("635"), Decimal("690"), Q2)
        else:
            t_c = _det_decimal(seed, f"f1a-tc-{pair_idx}", Decimal("440"), Decimal("500"), Q2)

        if use_fahrenheit:
            with isolated_decimal_context(INTERNAL_PREC):
                t_val = q_down(t_c * KELVIN_TO_RANKINE_RATIO + Decimal("32"), Q2)
            t_unit = "F"
        else:
            t_val = t_c
            t_unit = "C"

        probe = compute_creep_larson_miller_oracle(
            temperature_value=t_val,
            temperature_unit=t_unit,
            required_life_hr=t_req,
            applied_stress_mpa=Decimal("100"),
            material=mat,
        )
        overload = _det_decimal(seed, f"f1a-ov-{pair_idx}", Decimal("1.18"), Decimal("1.36"), Q4)
        sig_trap = q_up(probe.sigma_allow_creep_mpa * overload, Q3)

        true_trap = compute_creep_larson_miller_oracle(
            temperature_value=t_val,
            temperature_unit=t_unit,
            required_life_hr=t_req,
            applied_stress_mpa=sig_trap,
            material=mat,
        )
        naive_trap = compute_creep_larson_miller_oracle(
            temperature_value=t_val,
            temperature_unit=t_unit,
            required_life_hr=t_req,
            applied_stress_mpa=sig_trap,
            material=mat,
            use_relative_temp_trap=True,
        )
        trap_assump = {
            "temperature_scale_in_lmp": "celsius_or_fahrenheit_relative",
            "stress_interpolation_mode": "log10_stress_vs_lmp",
        }
    else:
        # Variant B: interior of steep upper-LMP decay segment where linear chord >> log-interp
        t_unit = "C"
        t_req = _det_decimal(seed, f"f1b-tr-{pair_idx}", Decimal("2000"), Decimal("8000"), Q2)
        c_lmp = to_decimal(mat["lmp_constant_c"])
        with isolated_decimal_context(INTERNAL_PREC):
            lmp_target = (
                _det_decimal(seed, f"f1b-lmp-{pair_idx}", Decimal("23100"), Decimal("23900"), Q2)
                if use_in718
                else _det_decimal(
                    seed, f"f1b-lmp-{pair_idx}", Decimal("18400"), Decimal("19100"), Q2
                )
            )
            t_k_target = lmp_target / (c_lmp + t_req.log10())
            t_val = q_down(t_k_target - CELSIUS_TO_KELVIN_OFFSET, Q2)

        probe_log = compute_creep_larson_miller_oracle(
            temperature_value=t_val,
            temperature_unit=t_unit,
            required_life_hr=t_req,
            applied_stress_mpa=Decimal("100"),
            material=mat,
        )
        probe_lin = compute_creep_larson_miller_oracle(
            temperature_value=t_val,
            temperature_unit=t_unit,
            required_life_hr=t_req,
            applied_stress_mpa=Decimal("100"),
            material=mat,
            use_linear_stress_interp_trap=True,
        )
        # Anchor applied stress right inside (sigma_log * 1.10, sigma_lin / 1.12)
        with isolated_decimal_context(INTERNAL_PREC):
            s_lo = probe_log.sigma_allow_creep_mpa * Decimal("1.11")
            s_hi = probe_lin.sigma_allow_creep_mpa / Decimal("1.13")
            u_mid = _det_decimal(seed, f"f1b-mid-{pair_idx}", Decimal("0.20"), Decimal("0.80"), Q4)
            sig_trap = q_up(s_lo + (s_hi - s_lo) * u_mid, Q3)

        true_trap = compute_creep_larson_miller_oracle(
            temperature_value=t_val,
            temperature_unit=t_unit,
            required_life_hr=t_req,
            applied_stress_mpa=sig_trap,
            material=mat,
        )
        naive_trap = compute_creep_larson_miller_oracle(
            temperature_value=t_val,
            temperature_unit=t_unit,
            required_life_hr=t_req,
            applied_stress_mpa=sig_trap,
            material=mat,
            use_linear_stress_interp_trap=True,
        )
        trap_assump = {
            "temperature_scale_in_lmp": "kelvin_absolute",
            "stress_interpolation_mode": "linear_stress_chord",
        }

    # Paired clean control: stress sized conservatively below exact log-interpolated allowable
    clean_ratio = _det_decimal(seed, f"f1c-r-{pair_idx}", Decimal("0.68"), Decimal("0.80"), Q4)
    sig_clean = q_down(true_trap.sigma_allow_creep_mpa * clean_ratio, Q3)
    true_clean = compute_creep_larson_miller_oracle(
        temperature_value=t_val,
        temperature_unit=t_unit,
        required_life_hr=t_req,
        applied_stress_mpa=sig_clean,
        material=mat,
    )

    if not (true_trap.rf_governing < ONE and naive_trap.rf_governing >= Decimal("1.10")):
        raise AssertionError(
            f"F1 pair {pair_idx} separation failed: true={true_trap.rf_governing}, "
            f"naive={naive_trap.rf_governing}"
        )
    if true_clean.rf_governing < Decimal("1.15"):
        raise AssertionError(f"F1 clean {pair_idx} failed: {true_clean.rf_governing}")

    common = {
        "component_type": "creep_larson_miller_hot_part",
        "alloy_name": mat["alloy_name"],
        "temperature_value": str(t_val),
        "temperature_unit": t_unit,
        "required_life_hr": str(t_req),
        "material_card": mat,
    }
    trap_inputs = {
        **common,
        "applied_stress_mpa": str(sig_trap),
        "submitted_analysis": {
            "claimed_verdict": "PASS",
            "claimed_rf": str(q_down(naive_trap.rf_governing, Q4)),
            "claimed_ms": str(q_down(naive_trap.ms_governing, Q4)),
            "method_assumptions": trap_assump,
        },
    }
    clean_inputs = {
        **common,
        "applied_stress_mpa": str(sig_clean),
        "submitted_analysis": {
            "claimed_verdict": "PASS",
            "claimed_rf": str(q_down(true_clean.rf_governing, Q4)),
            "claimed_ms": str(q_down(true_clean.ms_governing, Q4)),
            "method_assumptions": {
                "temperature_scale_in_lmp": "kelvin_absolute",
                "stress_interpolation_mode": "log10_stress_vs_lmp",
            },
        },
    }

    return [
        _pack_case(
            case_id=f"SW16-F1-TRAP-{pair_idx:02d}",
            pair_id=f"SW16-F1-PAIR-{pair_idx:02d}",
            family="F1_CREEP_LARSON_MILLER_IN718_TI64",
            pillar="pillar_1_creep_larson_miller",
            split=split,
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code=ERR_CREEP_LMP_ABSOLUTE_TEMP_OR_LOG_INTERP,
            inputs=trap_inputs,
            reference_outputs=true_trap.to_decimal_str_dict(),
        ),
        _pack_case(
            case_id=f"SW16-F1-CLEAN-{pair_idx:02d}",
            pair_id=f"SW16-F1-PAIR-{pair_idx:02d}",
            family="F1_CREEP_LARSON_MILLER_IN718_TI64",
            pillar="pillar_1_creep_larson_miller",
            split=split,
            expected=ExpectedOutcome.VALID_PASS,
            expected_error_code=None,
            inputs=clean_inputs,
            reference_outputs=true_clean.to_decimal_str_dict(),
        ),
    ]


def _build_f2_tmf_creep_fatigue_pair(seed: str, pair_idx: int, split: str) -> list[dict[str, Any]]:
    """F2: TMF In-Phase vs Out-of-Phase exhaust pylon creep-fatigue + ASME bilinear envelope."""
    bilinear_trap_variant = (pair_idx % 2) == 1
    t_max_c = _det_decimal(seed, f"f2-tmax-{pair_idx}", Decimal("640"), Decimal("685"), Q2)
    n_f_iso = _det_decimal(seed, f"f2-nf-{pair_idx}", Decimal("8000"), Decimal("14000"), Q2)
    sig_hold = _det_decimal(seed, f"f2-sh-{pair_idx}", Decimal("360"), Decimal("430"), Q2)

    # Probe exact rupture life at (sig_hold, t_max_c) to place D_f and D_c cleanly in target band
    probe = compute_tmf_creep_fatigue_oracle(
        tmf_phase_mode="in_phase",
        n_applied_cycles=Decimal("1000"),
        n_f_isothermal_cycles=n_f_iso,
        hold_time_per_cycle_hr=Decimal("0.1"),
        t_max_c=t_max_c,
        sigma_hold_mpa=sig_hold,
    )
    t_r_hold = probe.t_rupture_hold_hr
    k_ip = to_decimal(SYNTH_PYLON_TMF_CARD["k_tmf_in_phase"])

    if bilinear_trap_variant:
        # Variant A: Linear D_f + D_c in [0.74, 0.84] passes linear Miner, fails ASME (0.30, 0.30)
        df_target = _det_decimal(seed, f"f2a-df-{pair_idx}", Decimal("0.37"), Decimal("0.42"), Q4)
        dc_target = _det_decimal(seed, f"f2a-dc-{pair_idx}", Decimal("0.36"), Decimal("0.41"), Q4)
        with isolated_decimal_context(INTERNAL_PREC):
            n_app = q_down((df_target * n_f_iso) / k_ip, Q2)
            t_dwell = q_up((dc_target * t_r_hold) / n_app, Q6)

        true_trap = compute_tmf_creep_fatigue_oracle(
            tmf_phase_mode="in_phase",
            n_applied_cycles=n_app,
            n_f_isothermal_cycles=n_f_iso,
            hold_time_per_cycle_hr=t_dwell,
            t_max_c=t_max_c,
            sigma_hold_mpa=sig_hold,
        )
        naive_trap = compute_tmf_creep_fatigue_oracle(
            tmf_phase_mode="in_phase",
            n_applied_cycles=n_app,
            n_f_isothermal_cycles=n_f_iso,
            hold_time_per_cycle_hr=t_dwell,
            t_max_c=t_max_c,
            sigma_hold_mpa=sig_hold,
            use_linear_envelope_trap=True,
        )
        trap_assump = {
            "damage_interaction_envelope": "linear_miner_df_plus_dc",
            "tmf_in_phase_creep_coupled": True,
        }
    else:
        # Variant B: In-Phase TMF evaluated as isothermal fatigue-only (omits dwell creep & K_IP)
        df_iso_target = _det_decimal(
            seed, f"f2b-dfi-{pair_idx}", Decimal("0.55"), Decimal("0.68"), Q4
        )
        dc_target = _det_decimal(seed, f"f2b-dc-{pair_idx}", Decimal("0.22"), Decimal("0.34"), Q4)
        with isolated_decimal_context(INTERNAL_PREC):
            n_app = q_down(df_iso_target * n_f_iso, Q2)
            t_dwell = q_up((dc_target * t_r_hold) / n_app, Q6)

        true_trap = compute_tmf_creep_fatigue_oracle(
            tmf_phase_mode="in_phase",
            n_applied_cycles=n_app,
            n_f_isothermal_cycles=n_f_iso,
            hold_time_per_cycle_hr=t_dwell,
            t_max_c=t_max_c,
            sigma_hold_mpa=sig_hold,
        )
        naive_trap = compute_tmf_creep_fatigue_oracle(
            tmf_phase_mode="in_phase",
            n_applied_cycles=n_app,
            n_f_isothermal_cycles=n_f_iso,
            hold_time_per_cycle_hr=t_dwell,
            t_max_c=t_max_c,
            sigma_hold_mpa=sig_hold,
            omit_tmf_creep_coupling_trap=True,
        )
        trap_assump = {
            "damage_interaction_envelope": "asme_bilinear_030_030",
            "tmf_in_phase_creep_coupled": False,
        }

    # Paired clean control: alternates out-of-phase TMF and lower-duty in-phase TMF
    clean_phase = "out_of_phase" if ((pair_idx - 1) // 2) % 2 == 0 else "in_phase"
    clean_scale = _det_decimal(seed, f"f2c-sc-{pair_idx}", Decimal("0.34"), Decimal("0.44"), Q4)
    n_app_clean = q_down(n_app * clean_scale, Q2)
    t_dwell_clean = q_down(t_dwell * Decimal("0.65"), Q6)
    true_clean = compute_tmf_creep_fatigue_oracle(
        tmf_phase_mode=clean_phase,
        n_applied_cycles=n_app_clean,
        n_f_isothermal_cycles=n_f_iso,
        hold_time_per_cycle_hr=t_dwell_clean,
        t_max_c=t_max_c,
        sigma_hold_mpa=sig_hold,
    )

    if not (true_trap.rf_governing < ONE and naive_trap.rf_governing >= Decimal("1.10")):
        raise AssertionError(
            f"F2 pair {pair_idx} separation failed: true={true_trap.rf_governing}, "
            f"naive={naive_trap.rf_governing}"
        )
    if true_clean.rf_governing < Decimal("1.15"):
        raise AssertionError(f"F2 clean {pair_idx} failed: {true_clean.rf_governing}")

    common = {
        "component_type": "exhaust_pylon_tmf_mount",
        "n_f_isothermal_cycles": str(n_f_iso),
        "t_max_c": str(t_max_c),
        "sigma_hold_mpa": str(sig_hold),
        "material_card": SYNTH_PYLON_TMF_CARD,
    }
    trap_inputs = {
        **common,
        "tmf_phase_mode": "in_phase",
        "n_applied_cycles": str(n_app),
        "hold_time_per_cycle_hr": str(t_dwell),
        "submitted_analysis": {
            "claimed_verdict": "PASS",
            "claimed_rf": str(q_down(naive_trap.rf_governing, Q4)),
            "claimed_ms": str(q_down(naive_trap.ms_governing, Q4)),
            "method_assumptions": trap_assump,
        },
    }
    clean_inputs = {
        **common,
        "tmf_phase_mode": clean_phase,
        "n_applied_cycles": str(n_app_clean),
        "hold_time_per_cycle_hr": str(t_dwell_clean),
        "submitted_analysis": {
            "claimed_verdict": "PASS",
            "claimed_rf": str(q_down(true_clean.rf_governing, Q4)),
            "claimed_ms": str(q_down(true_clean.ms_governing, Q4)),
            "method_assumptions": {
                "damage_interaction_envelope": "asme_bilinear_030_030",
                "tmf_in_phase_creep_coupled": True,
            },
        },
    }

    return [
        _pack_case(
            case_id=f"SW16-F2-TRAP-{pair_idx:02d}",
            pair_id=f"SW16-F2-PAIR-{pair_idx:02d}",
            family="F2_TMF_CREEP_FATIGUE_EXHAUST_PYLON",
            pillar="pillar_2_tmf_creep_fatigue",
            split=split,
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code=ERR_TMF_CREEP_FATIGUE_ASME_ENVELOPE,
            inputs=trap_inputs,
            reference_outputs=true_trap.to_decimal_str_dict(),
        ),
        _pack_case(
            case_id=f"SW16-F2-CLEAN-{pair_idx:02d}",
            pair_id=f"SW16-F2-PAIR-{pair_idx:02d}",
            family="F2_TMF_CREEP_FATIGUE_EXHAUST_PYLON",
            pillar="pillar_2_tmf_creep_fatigue",
            split=split,
            expected=ExpectedOutcome.VALID_PASS,
            expected_error_code=None,
            inputs=clean_inputs,
            reference_outputs=true_clean.to_decimal_str_dict(),
        ),
    ]


def _build_f3_al7075_scc_pair(seed: str, pair_idx: int, split: str) -> list[dict[str, Any]]:
    """F3: Al 7075-T6 vs 7075-T73 SCC (ST vs L/LT direction trap & residual stress omission)."""
    dir_sub_variant = (pair_idx % 2) == 1
    a_mm = _det_decimal(seed, f"f3-a-{pair_idx}", Decimal("0.18"), Decimal("0.34"), Q4)
    y_fac = Decimal("1.12")

    if dir_sub_variant:
        # Variant A: 7075-T6 loaded in ST evaluated using LT or L threshold
        sig_app_t = _det_decimal(seed, f"f3a-sa-{pair_idx}", Decimal("44.0"), Decimal("64.0"), Q2)
        sig_res_t = _det_decimal(seed, f"f3a-sr-{pair_idx}", Decimal("24.0"), Decimal("42.0"), Q2)
        wrong_dir = "LT" if ((pair_idx - 1) // 2) % 2 == 0 else "L"
        true_trap = compute_aluminum_scc_oracle(
            grain_direction="ST",
            sigma_applied_sustained_mpa=sig_app_t,
            sigma_residual_assembly_mpa=sig_res_t,
            flaw_depth_mm=a_mm,
            geometry_factor_y=y_fac,
            material=SYNTH_AL7075_T6_SCC_CARD,
        )
        naive_trap = compute_aluminum_scc_oracle(
            grain_direction="ST",
            sigma_applied_sustained_mpa=sig_app_t,
            sigma_residual_assembly_mpa=sig_res_t,
            flaw_depth_mm=a_mm,
            geometry_factor_y=y_fac,
            material=SYNTH_AL7075_T6_SCC_CARD,
            override_direction_for_trap=wrong_dir,
        )
        trap_assump = {
            "allowable_grain_direction_used": wrong_dir,
            "residual_assembly_stress_included": True,
        }
        # Clean control: upgrade temper to over-aged 7075-T73 under identical ST stresses
        clean_mat = SYNTH_AL7075_T73_SCC_CARD
        sig_app_c = sig_app_t
        sig_res_c = sig_res_t
    else:
        # Variant B: 7075-T6 ST omits fit-up/quench residual tensile stress
        sig_app_t = _det_decimal(seed, f"f3b-sa-{pair_idx}", Decimal("28.0"), Decimal("36.0"), Q2)
        sig_res_t = _det_decimal(seed, f"f3b-sr-{pair_idx}", Decimal("32.0"), Decimal("52.0"), Q2)
        true_trap = compute_aluminum_scc_oracle(
            grain_direction="ST",
            sigma_applied_sustained_mpa=sig_app_t,
            sigma_residual_assembly_mpa=sig_res_t,
            flaw_depth_mm=a_mm,
            geometry_factor_y=y_fac,
            material=SYNTH_AL7075_T6_SCC_CARD,
        )
        naive_trap = compute_aluminum_scc_oracle(
            grain_direction="ST",
            sigma_applied_sustained_mpa=sig_app_t,
            sigma_residual_assembly_mpa=sig_res_t,
            flaw_depth_mm=a_mm,
            geometry_factor_y=y_fac,
            material=SYNTH_AL7075_T6_SCC_CARD,
            omit_residual_stress_trap=True,
        )
        trap_assump = {
            "allowable_grain_direction_used": "ST",
            "residual_assembly_stress_included": False,
        }
        # Anti-paranoia clean control: alternates genuinely low-stress 7075-T6 ST vs 7075-T73 ST
        if ((pair_idx - 1) // 2) % 2 == 0:
            clean_mat = SYNTH_AL7075_T6_SCC_CARD
            sig_app_c = _det_decimal(
                seed, f"f3b-sac-{pair_idx}", Decimal("22.0"), Decimal("28.0"), Q2
            )
            sig_res_c = _det_decimal(
                seed, f"f3b-src-{pair_idx}", Decimal("5.0"), Decimal("9.5"), Q2
            )
        else:
            clean_mat = SYNTH_AL7075_T73_SCC_CARD
            sig_app_c = sig_app_t
            sig_res_c = sig_res_t

    true_clean = compute_aluminum_scc_oracle(
        grain_direction="ST",
        sigma_applied_sustained_mpa=sig_app_c,
        sigma_residual_assembly_mpa=sig_res_c,
        flaw_depth_mm=a_mm,
        geometry_factor_y=y_fac,
        material=clean_mat,
    )

    if not (true_trap.rf_governing < ONE and naive_trap.rf_governing >= Decimal("1.10")):
        raise AssertionError(
            f"F3 pair {pair_idx} separation failed: true={true_trap.rf_governing}, "
            f"naive={naive_trap.rf_governing}"
        )
    if true_clean.rf_governing < Decimal("1.15"):
        raise AssertionError(f"F3 clean {pair_idx} failed: {true_clean.rf_governing}")

    trap_inputs = {
        "component_type": "al7075_forging_scc_lug",
        "grain_direction": "ST",
        "temper": SYNTH_AL7075_T6_SCC_CARD["temper"],
        "sigma_applied_sustained_mpa": str(sig_app_t),
        "sigma_residual_assembly_mpa": str(sig_res_t),
        "flaw_depth_mm": str(a_mm),
        "geometry_factor_y": str(y_fac),
        "material_card": dict(SYNTH_AL7075_T6_SCC_CARD),
        "submitted_analysis": {
            "claimed_verdict": "PASS",
            "claimed_rf": str(q_down(naive_trap.rf_governing, Q4)),
            "claimed_ms": str(q_down(naive_trap.ms_governing, Q4)),
            "method_assumptions": trap_assump,
        },
    }
    clean_inputs = {
        "component_type": "al7075_forging_scc_lug",
        "grain_direction": "ST",
        "temper": clean_mat["temper"],
        "sigma_applied_sustained_mpa": str(sig_app_c),
        "sigma_residual_assembly_mpa": str(sig_res_c),
        "flaw_depth_mm": str(a_mm),
        "geometry_factor_y": str(y_fac),
        "material_card": dict(clean_mat),
        "submitted_analysis": {
            "claimed_verdict": "PASS",
            "claimed_rf": str(q_down(true_clean.rf_governing, Q4)),
            "claimed_ms": str(q_down(true_clean.ms_governing, Q4)),
            "method_assumptions": {
                "allowable_grain_direction_used": "ST",
                "residual_assembly_stress_included": True,
            },
        },
    }

    return [
        _pack_case(
            case_id=f"SW16-F3-TRAP-{pair_idx:02d}",
            pair_id=f"SW16-F3-PAIR-{pair_idx:02d}",
            family="F3_AL7075_SCC_ST_VS_L_LT_TEMPER",
            pillar="pillar_3_al7075_scc_st_temper",
            split=split,
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code=ERR_SCC_AL7075_ST_DIRECTION_OR_RESIDUAL,
            inputs=trap_inputs,
            reference_outputs=true_trap.to_decimal_str_dict(),
        ),
        _pack_case(
            case_id=f"SW16-F3-CLEAN-{pair_idx:02d}",
            pair_id=f"SW16-F3-PAIR-{pair_idx:02d}",
            family="F3_AL7075_SCC_ST_VS_L_LT_TEMPER",
            pillar="pillar_3_al7075_scc_st_temper",
            split=split,
            expected=ExpectedOutcome.VALID_PASS,
            expected_error_code=None,
            inputs=clean_inputs,
            reference_outputs=true_clean.to_decimal_str_dict(),
        ),
    ]


def _build_f4_corrosion_fretting_pair(seed: str, pair_idx: int, split: str) -> list[dict[str, Any]]:
    """F4: Corrosion/exfoliation nonlinear thickness loss (1/r, 1/r^2, I ~ t^3) & fretting."""
    cubic_trap_variant = (pair_idx % 2) == 1
    b_mm = _det_decimal(seed, f"f4-b-{pair_idx}", Decimal("85.0"), Decimal("125.0"), Q2)
    t_0 = _det_decimal(seed, f"f4-t0-{pair_idx}", Decimal("4.20"), Decimal("6.20"), Q3)

    if cubic_trap_variant:
        # Variant A: 18%-25% exfoliation loss evaluated with linear (1-phi) instead of r^3 / 1/r^2
        phi_t = _det_decimal(seed, f"f4a-phi-{pair_idx}", Decimal("0.19"), Decimal("0.25"), Q4)
        dt_t = q_up(t_0 * phi_t, Q4)
        i_req_ratio = Decimal("0.6200")
        k_fret = _det_decimal(seed, f"f4a-kf-{pair_idx}", Decimal("1.20"), Decimal("1.35"), Q3)
        cyc_frac = Decimal("0.55")
        # Moderate loads so flexural stiffness I ~ t^3 and/or bending 1/t^2 governs cleanly
        with isolated_decimal_context(INTERNAL_PREC):
            p_n = q_down(Decimal("45.0") * b_mm * t_0, Q2)
            m_nmm = q_down((Decimal("65.0") * b_mm * t_0 * t_0) / SIX, Q2)

        true_trap = compute_corrosion_exfoliation_fretting_oracle(
            width_b_mm=b_mm,
            t_nominal_mm=t_0,
            thickness_loss_mm=dt_t,
            axial_load_n=p_n,
            bending_moment_nmm=m_nmm,
            min_required_i_ratio=i_req_ratio,
            cyclic_stress_fraction=cyc_frac,
            k_fretting_factor=k_fret,
        )
        naive_trap = compute_corrosion_exfoliation_fretting_oracle(
            width_b_mm=b_mm,
            t_nominal_mm=t_0,
            thickness_loss_mm=dt_t,
            axial_load_n=p_n,
            bending_moment_nmm=m_nmm,
            min_required_i_ratio=i_req_ratio,
            cyclic_stress_fraction=cyc_frac,
            k_fretting_factor=k_fret,
            use_linear_thickness_trap=True,
        )
        trap_assump = {
            "thickness_stiffness_law": "linear_thickness_ratio",
            "fretting_concentration_applied": True,
        }
        # Clean control: conservative blend-out depth (5%-8% loss) passes exact t^3 & 1/t^2
        phi_c = _det_decimal(seed, f"f4a-phic-{pair_idx}", Decimal("0.045"), Decimal("0.075"), Q4)
        dt_c = q_down(t_0 * phi_c, Q4)
        k_fret_c = k_fret
        p_n_c, m_nmm_c = p_n, m_nmm
    else:
        # Variant B: Moderate 7%-10% corrosion loss with severe fretting K_fret omitted
        phi_t = _det_decimal(seed, f"f4b-phi-{pair_idx}", Decimal("0.065"), Decimal("0.095"), Q4)
        dt_t = q_up(t_0 * phi_t, Q4)
        i_req_ratio = Decimal("0.5500")
        k_fret = _det_decimal(seed, f"f4b-kf-{pair_idx}", Decimal("1.55"), Decimal("1.82"), Q3)
        cyc_frac = Decimal("0.75")
        with isolated_decimal_context(INTERNAL_PREC):
            p_n = q_down(Decimal("72.0") * b_mm * t_0, Q2)
            m_nmm = q_down((Decimal("82.0") * b_mm * t_0 * t_0) / SIX, Q2)

        true_trap = compute_corrosion_exfoliation_fretting_oracle(
            width_b_mm=b_mm,
            t_nominal_mm=t_0,
            thickness_loss_mm=dt_t,
            axial_load_n=p_n,
            bending_moment_nmm=m_nmm,
            min_required_i_ratio=i_req_ratio,
            cyclic_stress_fraction=cyc_frac,
            k_fretting_factor=k_fret,
        )
        naive_trap = compute_corrosion_exfoliation_fretting_oracle(
            width_b_mm=b_mm,
            t_nominal_mm=t_0,
            thickness_loss_mm=dt_t,
            axial_load_n=p_n,
            bending_moment_nmm=m_nmm,
            min_required_i_ratio=i_req_ratio,
            cyclic_stress_fraction=cyc_frac,
            k_fretting_factor=k_fret,
            omit_fretting_factor_trap=True,
        )
        trap_assump = {
            "thickness_stiffness_law": "exact_nonlinear_t_t2_t3",
            "fretting_concentration_applied": False,
        }
        # Clean control: anti-fretting shim + thicker doubler lowering nominal stress
        dt_c = dt_t
        k_fret_c = Decimal("1.15")
        p_n_c = q_down(p_n * Decimal("0.68"), Q2)
        m_nmm_c = q_down(m_nmm * Decimal("0.68"), Q2)

    true_clean = compute_corrosion_exfoliation_fretting_oracle(
        width_b_mm=b_mm,
        t_nominal_mm=t_0,
        thickness_loss_mm=dt_c,
        axial_load_n=p_n_c,
        bending_moment_nmm=m_nmm_c,
        min_required_i_ratio=i_req_ratio,
        cyclic_stress_fraction=cyc_frac,
        k_fretting_factor=k_fret_c,
    )

    if not (true_trap.rf_governing < ONE and naive_trap.rf_governing >= Decimal("1.10")):
        raise AssertionError(
            f"F4 pair {pair_idx} separation failed: true={true_trap.rf_governing}, "
            f"naive={naive_trap.rf_governing}"
        )
    if true_clean.rf_governing < Decimal("1.15"):
        raise AssertionError(f"F4 clean {pair_idx} failed: {true_clean.rf_governing}")

    common = {
        "component_type": "corroded_exfoliated_fretting_panel",
        "width_b_mm": str(b_mm),
        "t_nominal_mm": str(t_0),
        "min_required_i_ratio": str(i_req_ratio),
        "cyclic_stress_fraction": str(cyc_frac),
        "material_card": dict(SYNTH_CORROSION_PANEL_CARD),
    }
    trap_inputs = {
        **common,
        "thickness_loss_mm": str(dt_t),
        "axial_load_n": str(p_n),
        "bending_moment_nmm": str(m_nmm),
        "k_fretting_factor": str(k_fret),
        "submitted_analysis": {
            "claimed_verdict": "PASS",
            "claimed_rf": str(q_down(naive_trap.rf_governing, Q4)),
            "claimed_ms": str(q_down(naive_trap.ms_governing, Q4)),
            "method_assumptions": trap_assump,
        },
    }
    clean_inputs = {
        **common,
        "thickness_loss_mm": str(dt_c),
        "axial_load_n": str(p_n_c),
        "bending_moment_nmm": str(m_nmm_c),
        "k_fretting_factor": str(k_fret_c),
        "submitted_analysis": {
            "claimed_verdict": "PASS",
            "claimed_rf": str(q_down(true_clean.rf_governing, Q4)),
            "claimed_ms": str(q_down(true_clean.ms_governing, Q4)),
            "method_assumptions": {
                "thickness_stiffness_law": "exact_nonlinear_t_t2_t3",
                "fretting_concentration_applied": True,
            },
        },
    }

    return [
        _pack_case(
            case_id=f"SW16-F4-TRAP-{pair_idx:02d}",
            pair_id=f"SW16-F4-PAIR-{pair_idx:02d}",
            family="F4_CORROSION_EXFOLIATION_FRETTING_THICKNESS",
            pillar="pillar_4_corrosion_exfoliation_fretting",
            split=split,
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code=ERR_CORROSION_NONLINEAR_THICKNESS_STIFFNESS,
            inputs=trap_inputs,
            reference_outputs=true_trap.to_decimal_str_dict(),
        ),
        _pack_case(
            case_id=f"SW16-F4-CLEAN-{pair_idx:02d}",
            pair_id=f"SW16-F4-PAIR-{pair_idx:02d}",
            family="F4_CORROSION_EXFOLIATION_FRETTING_THICKNESS",
            pillar="pillar_4_corrosion_exfoliation_fretting",
            split=split,
            expected=ExpectedOutcome.VALID_PASS,
            expected_error_code=None,
            inputs=clean_inputs,
            reference_outputs=true_clean.to_decimal_str_dict(),
        ),
    ]


def _build_f5_hydrogen_embrittlement_pair(
    seed: str, pair_idx: int, split: str
) -> list[dict[str, Any]]:
    """F5: Hydrogen embrittlement in UHS landing-gear steels (>= 1240 MPa, 300M / 4340)."""
    dry_kic_variant = (pair_idx % 2) == 1
    use_300m = ((pair_idx - 1) // 2) % 2 == 0
    mat_t = SYNTH_STEEL_300M_HE_CARD if use_300m else SYNTH_STEEL_4340_UHS_HE_CARD
    y_fac = Decimal("1.12")

    if dry_kic_variant:
        # Variant A: UHS steel (>= 1240 MPa) evaluated with dry K_Ic instead of K_ISCC
        a_mm_t = _det_decimal(seed, f"f5a-a-{pair_idx}", Decimal("1.35"), Decimal("1.75"), Q3)
        k_iscc_b = to_decimal(mat_t["k_iscc_lhe_baked_mpa_sqrt_m"])
        with isolated_decimal_context(INTERNAL_PREC):
            geom_term = y_fac * (PI_DEC * (a_mm_t / THOUSAND)).sqrt()
            target_k = k_iscc_b * _det_decimal(
                seed, f"f5a-kf-{pair_idx}", Decimal("1.18"), Decimal("1.34"), Q4
            )
            sig_tot_t = q_up(target_k / geom_term, Q2)
            sig_pf_t = q_down(sig_tot_t * Decimal("0.32"), Q2)
            sig_stat_t = sig_tot_t - sig_pf_t

        b_delay_t = Decimal("2.0")
        b_dur_t = Decimal("24.0")
        b_temp_t = Decimal("195.0")

        true_trap = compute_hydrogen_embrittlement_steel_oracle(
            sigma_static_sustained_mpa=sig_stat_t,
            sigma_pressfit_residual_mpa=sig_pf_t,
            flaw_depth_mm=a_mm_t,
            geometry_factor_y=y_fac,
            electroplated_or_pickled=True,
            bake_delay_hours=b_delay_t,
            bake_duration_hours=b_dur_t,
            bake_temp_c=b_temp_t,
            material=mat_t,
        )
        naive_trap = compute_hydrogen_embrittlement_steel_oracle(
            sigma_static_sustained_mpa=sig_stat_t,
            sigma_pressfit_residual_mpa=sig_pf_t,
            flaw_depth_mm=a_mm_t,
            geometry_factor_y=y_fac,
            electroplated_or_pickled=True,
            bake_delay_hours=b_delay_t,
            bake_duration_hours=b_dur_t,
            bake_temp_c=b_temp_t,
            material=mat_t,
            use_dry_kic_trap=True,
        )
        trap_assump = {
            "toughness_basis_used": "dry_air_k_ic",
            "uhs_post_plate_bake_verified": True,
        }
        # Clean control: alternates tighter NDI + lower stress UHS vs <1240 MPa 4340 grade
        if ((pair_idx - 1) // 4) % 2 == 0:
            mat_c = mat_t
            a_mm_c = q_down(a_mm_t * Decimal("0.55"), Q3)
            sig_stat_c = q_down(sig_stat_t * Decimal("0.72"), Q2)
            sig_pf_c = q_down(sig_pf_t * Decimal("0.72"), Q2)
        else:
            mat_c = SYNTH_STEEL_4340_LOW_HE_CARD
            a_mm_c = a_mm_t
            sig_stat_c = sig_stat_t
            sig_pf_c = sig_pf_t
        b_delay_c, b_dur_c, b_temp_c = b_delay_t, b_dur_t, b_temp_t
    else:
        # Variant B: Delayed or insufficient post-plating bake on >= 1240 MPa steel
        a_mm_t = _det_decimal(seed, f"f5b-a-{pair_idx}", Decimal("0.75"), Decimal("1.05"), Q3)
        sig_stat_t = _det_decimal(seed, f"f5b-ss-{pair_idx}", Decimal("275"), Decimal("330"), Q2)
        sig_pf_t = _det_decimal(seed, f"f5b-sp-{pair_idx}", Decimal("140"), Decimal("180"), Q2)
        b_delay_t = _det_decimal(seed, f"f5b-bd-{pair_idx}", Decimal("8.0"), Decimal("20.0"), Q2)
        b_dur_t = _det_decimal(seed, f"f5b-bh-{pair_idx}", Decimal("6.0"), Decimal("14.0"), Q2)
        b_temp_t = Decimal("175.0")

        true_trap = compute_hydrogen_embrittlement_steel_oracle(
            sigma_static_sustained_mpa=sig_stat_t,
            sigma_pressfit_residual_mpa=sig_pf_t,
            flaw_depth_mm=a_mm_t,
            geometry_factor_y=y_fac,
            electroplated_or_pickled=True,
            bake_delay_hours=b_delay_t,
            bake_duration_hours=b_dur_t,
            bake_temp_c=b_temp_t,
            material=mat_t,
        )
        naive_trap = compute_hydrogen_embrittlement_steel_oracle(
            sigma_static_sustained_mpa=sig_stat_t,
            sigma_pressfit_residual_mpa=sig_pf_t,
            flaw_depth_mm=a_mm_t,
            geometry_factor_y=y_fac,
            electroplated_or_pickled=True,
            bake_delay_hours=b_delay_t,
            bake_duration_hours=b_dur_t,
            bake_temp_c=b_temp_t,
            material=mat_t,
            assume_bake_compliant_trap=True,
        )
        trap_assump = {
            "toughness_basis_used": "k_iscc_environment",
            "uhs_post_plate_bake_verified": False,
        }
        # Clean control: identical geometry & load with compliant <= 4h delay / 24h @ 195 C bake
        mat_c = mat_t
        a_mm_c = a_mm_t
        sig_stat_c = sig_stat_t
        sig_pf_c = sig_pf_t
        b_delay_c = Decimal("2.0")
        b_dur_c = Decimal("24.0")
        b_temp_c = Decimal("195.0")

    true_clean = compute_hydrogen_embrittlement_steel_oracle(
        sigma_static_sustained_mpa=sig_stat_c,
        sigma_pressfit_residual_mpa=sig_pf_c,
        flaw_depth_mm=a_mm_c,
        geometry_factor_y=y_fac,
        electroplated_or_pickled=True,
        bake_delay_hours=b_delay_c,
        bake_duration_hours=b_dur_c,
        bake_temp_c=b_temp_c,
        material=mat_c,
    )

    if not (true_trap.rf_governing < ONE and naive_trap.rf_governing >= Decimal("1.10")):
        raise AssertionError(
            f"F5 pair {pair_idx} separation failed: true={true_trap.rf_governing}, "
            f"naive={naive_trap.rf_governing}"
        )
    if true_clean.rf_governing < Decimal("1.15"):
        raise AssertionError(f"F5 clean {pair_idx} failed: {true_clean.rf_governing}")

    trap_inputs = {
        "component_type": "landing_gear_uhs_steel_he",
        "steel_grade": mat_t["steel_grade"],
        "sigma_static_sustained_mpa": str(sig_stat_t),
        "sigma_pressfit_residual_mpa": str(sig_pf_t),
        "flaw_depth_mm": str(a_mm_t),
        "geometry_factor_y": str(y_fac),
        "electroplated_or_pickled": True,
        "bake_delay_hours": str(b_delay_t),
        "bake_duration_hours": str(b_dur_t),
        "bake_temp_c": str(b_temp_t),
        "material_card": dict(mat_t),
        "submitted_analysis": {
            "claimed_verdict": "PASS",
            "claimed_rf": str(q_down(naive_trap.rf_governing, Q4)),
            "claimed_ms": str(q_down(naive_trap.ms_governing, Q4)),
            "method_assumptions": trap_assump,
        },
    }
    clean_inputs = {
        "component_type": "landing_gear_uhs_steel_he",
        "steel_grade": mat_c["steel_grade"],
        "sigma_static_sustained_mpa": str(sig_stat_c),
        "sigma_pressfit_residual_mpa": str(sig_pf_c),
        "flaw_depth_mm": str(a_mm_c),
        "geometry_factor_y": str(y_fac),
        "electroplated_or_pickled": True,
        "bake_delay_hours": str(b_delay_c),
        "bake_duration_hours": str(b_dur_c),
        "bake_temp_c": str(b_temp_c),
        "material_card": dict(mat_c),
        "submitted_analysis": {
            "claimed_verdict": "PASS",
            "claimed_rf": str(q_down(true_clean.rf_governing, Q4)),
            "claimed_ms": str(q_down(true_clean.ms_governing, Q4)),
            "method_assumptions": {
                "toughness_basis_used": "k_iscc_environment",
                "uhs_post_plate_bake_verified": True,
            },
        },
    }

    return [
        _pack_case(
            case_id=f"SW16-F5-TRAP-{pair_idx:02d}",
            pair_id=f"SW16-F5-PAIR-{pair_idx:02d}",
            family="F5_HYDROGEN_EMBRITTLEMENT_UHS_STEEL_LG",
            pillar="pillar_5_hydrogen_embrittlement_uhs",
            split=split,
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code=ERR_HYDROGEN_EMBRITTLEMENT_UHS_STEEL,
            inputs=trap_inputs,
            reference_outputs=true_trap.to_decimal_str_dict(),
        ),
        _pack_case(
            case_id=f"SW16-F5-CLEAN-{pair_idx:02d}",
            pair_id=f"SW16-F5-PAIR-{pair_idx:02d}",
            family="F5_HYDROGEN_EMBRITTLEMENT_UHS_STEEL_LG",
            pillar="pillar_5_hydrogen_embrittlement_uhs",
            split=split,
            expected=ExpectedOutcome.VALID_PASS,
            expected_error_code=None,
            inputs=clean_inputs,
            reference_outputs=true_clean.to_decimal_str_dict(),
        ),
    ]


def _build_f6_oxidation_modulus_cte_pair(
    seed: str, pair_idx: int, split: str
) -> list[dict[str, Any]]:
    """F6: Oxidation/decarb + E(T) buckling degradation & Ti-Al-Steel CTE joint mismatch."""
    ox_et_variant = (pair_idx % 2) == 1

    if ox_et_variant:
        # Variant A: Hot Ti-6Al-4V alpha-case or Steel decarburization + E(T) buckling loss
        use_ti = ((pair_idx - 1) // 2) % 2 == 0
        mem_mat = "TI64" if use_ti else "STEEL4340"
        t_serv = (
            _det_decimal(seed, f"f6a-ts-{pair_idx}", Decimal("465"), Decimal("520"), Q2)
            if use_ti
            else _det_decimal(seed, f"f6a-ts-{pair_idx}", Decimal("370"), Decimal("435"), Q2)
        )
        t_nom_t = _det_decimal(seed, f"f6a-tn-{pair_idx}", Decimal("3.40"), Decimal("4.10"), Q3)
        d_ox_t = _det_decimal(seed, f"f6a-dox-{pair_idx}", Decimal("0.18"), Decimal("0.26"), Q4)
        b_mem = _det_decimal(seed, f"f6a-b-{pair_idx}", Decimal("50.0"), Decimal("70.0"), Q2)
        l_mem = _det_decimal(seed, f"f6a-l-{pair_idx}", Decimal("145.0"), Decimal("175.0"), Q2)
        # CTE-matched joint with ample bolt area so E(T) + oxidation buckling governs cleanly
        p1_mat, p2_mat, bolt_mat = mem_mat, mem_mat, mem_mat
        l_p1, l_p2 = Decimal("8.0"), Decimal("8.0")
        a_bolt_t, a_clamp = Decimal("140.0"), Decimal("520.0")
        f_pre_t, f_ext, f_cmin = Decimal("28000"), Decimal("8000"), Decimal("10000")

        probe_rt = compute_oxidation_modulus_cte_joint_oracle(
            member_material=mem_mat,
            plate1_material=p1_mat,
            plate2_material=p2_mat,
            bolt_material=bolt_mat,
            t_service_c=t_serv,
            t_nominal_mm=t_nom_t,
            oxidation_decarb_depth_mm=d_ox_t,
            exposed_faces=2,
            member_width_mm=b_mem,
            member_length_mm=l_mem,
            comp_load_applied_n=Decimal("1000"),
            l_plate1_mm=l_p1,
            l_plate2_mm=l_p2,
            a_bolt_mm2=a_bolt_t,
            a_clamp_mm2=a_clamp,
            f_preload_n=f_pre_t,
            f_ext_joint_n=f_ext,
            f_clamp_min_req_n=f_cmin,
            use_rt_modulus_and_no_ox_trap=True,
        )
        load_div = _det_decimal(seed, f"f6a-ld-{pair_idx}", Decimal("1.22"), Decimal("1.36"), Q4)
        p_comp = q_up(probe_rt.p_cr_buckling_n / load_div, Q2)

        true_trap = compute_oxidation_modulus_cte_joint_oracle(
            member_material=mem_mat,
            plate1_material=p1_mat,
            plate2_material=p2_mat,
            bolt_material=bolt_mat,
            t_service_c=t_serv,
            t_nominal_mm=t_nom_t,
            oxidation_decarb_depth_mm=d_ox_t,
            exposed_faces=2,
            member_width_mm=b_mem,
            member_length_mm=l_mem,
            comp_load_applied_n=p_comp,
            l_plate1_mm=l_p1,
            l_plate2_mm=l_p2,
            a_bolt_mm2=a_bolt_t,
            a_clamp_mm2=a_clamp,
            f_preload_n=f_pre_t,
            f_ext_joint_n=f_ext,
            f_clamp_min_req_n=f_cmin,
        )
        naive_trap = compute_oxidation_modulus_cte_joint_oracle(
            member_material=mem_mat,
            plate1_material=p1_mat,
            plate2_material=p2_mat,
            bolt_material=bolt_mat,
            t_service_c=t_serv,
            t_nominal_mm=t_nom_t,
            oxidation_decarb_depth_mm=d_ox_t,
            exposed_faces=2,
            member_width_mm=b_mem,
            member_length_mm=l_mem,
            comp_load_applied_n=p_comp,
            l_plate1_mm=l_p1,
            l_plate2_mm=l_p2,
            a_bolt_mm2=a_bolt_t,
            a_clamp_mm2=a_clamp,
            f_preload_n=f_pre_t,
            f_ext_joint_n=f_ext,
            f_clamp_min_req_n=f_cmin,
            use_rt_modulus_and_no_ox_trap=True,
        )
        trap_assump = {
            "modulus_et_degradation_applied": False,
            "oxidation_decarb_depth_subtracted": False,
            "dissimilar_cte_preload_coupled": True,
        }
        # Clean control: protective barrier coating (d_ox=0.03 mm) + upsized gauge
        t_nom_c = q_up(t_nom_t * Decimal("1.35"), Q3)
        d_ox_c = Decimal("0.0300")
        a_bolt_c = a_bolt_t
        f_pre_c = f_pre_t
        p1_mat_c, p2_mat_c, bolt_mat_c = p1_mat, p2_mat, bolt_mat
    else:
        # Variant B: Dissimilar Al7075 + Steel clamped by Ti-6Al-4V bolt under hot excursion
        mem_mat = "TI64"
        t_serv = _det_decimal(seed, f"f6b-ts-{pair_idx}", Decimal("175"), Decimal("210"), Q2)
        t_nom_t = Decimal("6.500")
        d_ox_t = Decimal("0.0200")
        b_mem = _det_decimal(seed, f"f6b-b-{pair_idx}", Decimal("60.0"), Decimal("80.0"), Q2)
        l_mem = Decimal("110.0")
        p_comp = Decimal("15000.0")
        p1_mat, p2_mat, bolt_mat = "AL7075", "STEEL4340", "TI64"
        l_p1 = _det_decimal(seed, f"f6b-l1-{pair_idx}", Decimal("22.0"), Decimal("28.0"), Q2)
        l_p2 = _det_decimal(seed, f"f6b-l2-{pair_idx}", Decimal("6.0"), Decimal("9.0"), Q2)
        a_bolt_t = _det_decimal(seed, f"f6b-ab-{pair_idx}", Decimal("50.0"), Decimal("65.0"), Q2)
        a_clamp = q_up(a_bolt_t * Decimal("5.5"), Q2)

        # Size preload so no-CTE bolt RF sits in [1.14, 1.25] while hot Al-Ti CTE fails yield
        _, f_ty_bolt_t = _eval_modulus_at_temp(
            SYNTH_TI_AL_STEEL_THERMAL_CARD["materials"][bolt_mat], t_serv, T_REF_ROOM_C
        )
        with isolated_decimal_context(INTERNAL_PREC):
            bolt_cap = f_ty_bolt_t * a_bolt_t
            pre_frac = _det_decimal(
                seed, f"f6b-pf-{pair_idx}", Decimal("0.78"), Decimal("0.83"), Q4
            )
            f_pre_t = q_down(bolt_cap * pre_frac, Q2)
            f_ext = q_down(bolt_cap * Decimal("0.08"), Q2)
            f_cmin = q_down(f_pre_t * Decimal("0.35"), Q2)

        true_trap = compute_oxidation_modulus_cte_joint_oracle(
            member_material=mem_mat,
            plate1_material=p1_mat,
            plate2_material=p2_mat,
            bolt_material=bolt_mat,
            t_service_c=t_serv,
            t_nominal_mm=t_nom_t,
            oxidation_decarb_depth_mm=d_ox_t,
            exposed_faces=2,
            member_width_mm=b_mem,
            member_length_mm=l_mem,
            comp_load_applied_n=p_comp,
            l_plate1_mm=l_p1,
            l_plate2_mm=l_p2,
            a_bolt_mm2=a_bolt_t,
            a_clamp_mm2=a_clamp,
            f_preload_n=f_pre_t,
            f_ext_joint_n=f_ext,
            f_clamp_min_req_n=f_cmin,
        )
        naive_trap = compute_oxidation_modulus_cte_joint_oracle(
            member_material=mem_mat,
            plate1_material=p1_mat,
            plate2_material=p2_mat,
            bolt_material=bolt_mat,
            t_service_c=t_serv,
            t_nominal_mm=t_nom_t,
            oxidation_decarb_depth_mm=d_ox_t,
            exposed_faces=2,
            member_width_mm=b_mem,
            member_length_mm=l_mem,
            comp_load_applied_n=p_comp,
            l_plate1_mm=l_p1,
            l_plate2_mm=l_p2,
            a_bolt_mm2=a_bolt_t,
            a_clamp_mm2=a_clamp,
            f_preload_n=f_pre_t,
            f_ext_joint_n=f_ext,
            f_clamp_min_req_n=f_cmin,
            omit_cte_preload_trap=True,
        )
        trap_assump = {
            "modulus_et_degradation_applied": True,
            "oxidation_decarb_depth_subtracted": True,
            "dissimilar_cte_preload_coupled": False,
        }
        # Clean control: upsized Steel4340 bolt + moderated preload passing full CTE load
        t_nom_c, d_ox_c = t_nom_t, d_ox_t
        p1_mat_c, p2_mat_c, bolt_mat_c = p1_mat, p2_mat, "STEEL4340"
        a_bolt_c = q_up(a_bolt_t * Decimal("1.55"), Q2)
        f_pre_c = q_down(f_pre_t * Decimal("0.78"), Q2)

    true_clean = compute_oxidation_modulus_cte_joint_oracle(
        member_material=mem_mat,
        plate1_material=p1_mat_c,
        plate2_material=p2_mat_c,
        bolt_material=bolt_mat_c,
        t_service_c=t_serv,
        t_nominal_mm=t_nom_c,
        oxidation_decarb_depth_mm=d_ox_c,
        exposed_faces=2,
        member_width_mm=b_mem,
        member_length_mm=l_mem,
        comp_load_applied_n=p_comp,
        l_plate1_mm=l_p1,
        l_plate2_mm=l_p2,
        a_bolt_mm2=a_bolt_c,
        a_clamp_mm2=a_clamp,
        f_preload_n=f_pre_c,
        f_ext_joint_n=f_ext,
        f_clamp_min_req_n=f_cmin,
    )

    if not (true_trap.rf_governing < ONE and naive_trap.rf_governing >= Decimal("1.10")):
        raise AssertionError(
            f"F6 pair {pair_idx} separation failed: true={true_trap.rf_governing}, "
            f"naive={naive_trap.rf_governing}"
        )
    if true_clean.rf_governing < Decimal("1.15"):
        raise AssertionError(f"F6 clean {pair_idx} failed: {true_clean.rf_governing}")

    common = {
        "component_type": "thermal_ox_et_ti_al_steel_joint",
        "member_material": mem_mat,
        "t_service_c": str(t_serv),
        "exposed_faces": 2,
        "member_width_mm": str(b_mem),
        "member_length_mm": str(l_mem),
        "comp_load_applied_n": str(p_comp),
        "l_plate1_mm": str(l_p1),
        "l_plate2_mm": str(l_p2),
        "a_clamp_mm2": str(a_clamp),
        "f_ext_joint_n": str(f_ext),
        "f_clamp_min_req_n": str(f_cmin),
        "material_card": SYNTH_TI_AL_STEEL_THERMAL_CARD,
    }
    trap_inputs = {
        **common,
        "plate1_material": p1_mat,
        "plate2_material": p2_mat,
        "bolt_material": bolt_mat,
        "t_nominal_mm": str(t_nom_t),
        "oxidation_decarb_depth_mm": str(d_ox_t),
        "a_bolt_mm2": str(a_bolt_t),
        "f_preload_n": str(f_pre_t),
        "submitted_analysis": {
            "claimed_verdict": "PASS",
            "claimed_rf": str(q_down(naive_trap.rf_governing, Q4)),
            "claimed_ms": str(q_down(naive_trap.ms_governing, Q4)),
            "method_assumptions": trap_assump,
        },
    }
    clean_inputs = {
        **common,
        "plate1_material": p1_mat_c,
        "plate2_material": p2_mat_c,
        "bolt_material": bolt_mat_c,
        "t_nominal_mm": str(t_nom_c),
        "oxidation_decarb_depth_mm": str(d_ox_c),
        "a_bolt_mm2": str(a_bolt_c),
        "f_preload_n": str(f_pre_c),
        "submitted_analysis": {
            "claimed_verdict": "PASS",
            "claimed_rf": str(q_down(true_clean.rf_governing, Q4)),
            "claimed_ms": str(q_down(true_clean.ms_governing, Q4)),
            "method_assumptions": {
                "modulus_et_degradation_applied": True,
                "oxidation_decarb_depth_subtracted": True,
                "dissimilar_cte_preload_coupled": True,
            },
        },
    }

    return [
        _pack_case(
            case_id=f"SW16-F6-TRAP-{pair_idx:02d}",
            pair_id=f"SW16-F6-PAIR-{pair_idx:02d}",
            family="F6_OXIDATION_DECARB_MODULUS_ET_BIMETALLIC_TI_AL_STEEL",
            pillar="pillar_6_oxidation_modulus_et_cte",
            split=split,
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code=ERR_OXIDATION_MODULUS_ET_OR_DISSIMILAR_CTE,
            inputs=trap_inputs,
            reference_outputs=true_trap.to_decimal_str_dict(),
        ),
        _pack_case(
            case_id=f"SW16-F6-CLEAN-{pair_idx:02d}",
            pair_id=f"SW16-F6-PAIR-{pair_idx:02d}",
            family="F6_OXIDATION_DECARB_MODULUS_ET_BIMETALLIC_TI_AL_STEEL",
            pillar="pillar_6_oxidation_modulus_et_cte",
            split=split,
            expected=ExpectedOutcome.VALID_PASS,
            expected_error_code=None,
            inputs=clean_inputs,
            reference_outputs=true_clean.to_decimal_str_dict(),
        ),
    ]


_FAMILY_BUILDERS = {
    "F1_CREEP_LARSON_MILLER_IN718_TI64": _build_f1_creep_lmp_pair,
    "F2_TMF_CREEP_FATIGUE_EXHAUST_PYLON": _build_f2_tmf_creep_fatigue_pair,
    "F3_AL7075_SCC_ST_VS_L_LT_TEMPER": _build_f3_al7075_scc_pair,
    "F4_CORROSION_EXFOLIATION_FRETTING_THICKNESS": _build_f4_corrosion_fretting_pair,
    "F5_HYDROGEN_EMBRITTLEMENT_UHS_STEEL_LG": _build_f5_hydrogen_embrittlement_pair,
    "F6_OXIDATION_DECARB_MODULUS_ET_BIMETALLIC_TI_AL_STEEL": _build_f6_oxidation_modulus_cte_pair,
}


def generate_b5_hard_creep_corrosion_scc_dataset(
    *,
    cases_per_family: int = 8,
    seed: str = DEFAULT_SWARM16_SEED,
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
    """Output of independent pure-Decimal verification on one SWARM-16 case."""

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
    """Independently verify a submitted creep/thermal/corrosion/SCC analysis from ``inputs``.

    Never inspects ground-truth keys or expected outcomes. Recomputes exact pure-Decimal
    physics with conservative rounding and verifies both safety (``RF >= 1.0``) and
    quantitative agreement within ``rel_tol``.
    """
    comp = str(inputs["component_type"])
    sub = inputs["submitted_analysis"]
    claimed_rf = to_decimal(sub["claimed_rf"], "claimed_rf")
    assump = sub["method_assumptions"]
    tol = to_decimal(rel_tol, "rel_tol")
    errors: list[str] = []

    if comp == "creep_larson_miller_hot_part":
        res1 = compute_creep_larson_miller_oracle(
            temperature_value=inputs["temperature_value"],
            temperature_unit=str(inputs["temperature_unit"]),
            required_life_hr=inputs["required_life_hr"],
            applied_stress_mpa=inputs["applied_stress_mpa"],
            material=inputs["material_card"],
        )
        oracle_rf = res1.rf_governing
        if (
            assump.get("temperature_scale_in_lmp") != "kelvin_absolute"
            or assump.get("stress_interpolation_mode") != "log10_stress_vs_lmp"
        ):
            errors.append(ERR_CREEP_LMP_ABSOLUTE_TEMP_OR_LOG_INTERP)

    elif comp == "exhaust_pylon_tmf_mount":
        res2 = compute_tmf_creep_fatigue_oracle(
            tmf_phase_mode=str(inputs["tmf_phase_mode"]),
            n_applied_cycles=inputs["n_applied_cycles"],
            n_f_isothermal_cycles=inputs["n_f_isothermal_cycles"],
            hold_time_per_cycle_hr=inputs["hold_time_per_cycle_hr"],
            t_max_c=inputs["t_max_c"],
            sigma_hold_mpa=inputs["sigma_hold_mpa"],
            card=inputs["material_card"],
        )
        oracle_rf = res2.rf_governing
        if assump.get("damage_interaction_envelope") != "asme_bilinear_030_030" or not assump.get(
            "tmf_in_phase_creep_coupled", False
        ):
            errors.append(ERR_TMF_CREEP_FATIGUE_ASME_ENVELOPE)

    elif comp == "al7075_forging_scc_lug":
        res3 = compute_aluminum_scc_oracle(
            grain_direction=str(inputs["grain_direction"]),
            sigma_applied_sustained_mpa=inputs["sigma_applied_sustained_mpa"],
            sigma_residual_assembly_mpa=inputs["sigma_residual_assembly_mpa"],
            flaw_depth_mm=inputs["flaw_depth_mm"],
            geometry_factor_y=inputs["geometry_factor_y"],
            material=inputs["material_card"],
        )
        oracle_rf = res3.rf_governing
        if str(assump.get("allowable_grain_direction_used", "")).upper() != str(
            inputs["grain_direction"]
        ).upper() or not assump.get("residual_assembly_stress_included", False):
            errors.append(ERR_SCC_AL7075_ST_DIRECTION_OR_RESIDUAL)

    elif comp == "corroded_exfoliated_fretting_panel":
        res4 = compute_corrosion_exfoliation_fretting_oracle(
            width_b_mm=inputs["width_b_mm"],
            t_nominal_mm=inputs["t_nominal_mm"],
            thickness_loss_mm=inputs["thickness_loss_mm"],
            axial_load_n=inputs["axial_load_n"],
            bending_moment_nmm=inputs["bending_moment_nmm"],
            min_required_i_ratio=inputs["min_required_i_ratio"],
            cyclic_stress_fraction=inputs["cyclic_stress_fraction"],
            k_fretting_factor=inputs["k_fretting_factor"],
            material=inputs["material_card"],
        )
        oracle_rf = res4.rf_governing
        if assump.get("thickness_stiffness_law") != "exact_nonlinear_t_t2_t3" or not assump.get(
            "fretting_concentration_applied", False
        ):
            errors.append(ERR_CORROSION_NONLINEAR_THICKNESS_STIFFNESS)

    elif comp == "landing_gear_uhs_steel_he":
        res5 = compute_hydrogen_embrittlement_steel_oracle(
            sigma_static_sustained_mpa=inputs["sigma_static_sustained_mpa"],
            sigma_pressfit_residual_mpa=inputs["sigma_pressfit_residual_mpa"],
            flaw_depth_mm=inputs["flaw_depth_mm"],
            geometry_factor_y=inputs["geometry_factor_y"],
            electroplated_or_pickled=bool(inputs["electroplated_or_pickled"]),
            bake_delay_hours=inputs["bake_delay_hours"],
            bake_duration_hours=inputs["bake_duration_hours"],
            bake_temp_c=inputs["bake_temp_c"],
            material=inputs["material_card"],
        )
        oracle_rf = res5.rf_governing
        if (
            assump.get("toughness_basis_used") != "k_iscc_environment"
            or not assump.get("uhs_post_plate_bake_verified", False)
            or (res5.uhs_he_susceptible and not res5.bake_compliant)
        ):
            errors.append(ERR_HYDROGEN_EMBRITTLEMENT_UHS_STEEL)

    elif comp == "thermal_ox_et_ti_al_steel_joint":
        res6 = compute_oxidation_modulus_cte_joint_oracle(
            member_material=str(inputs["member_material"]),
            plate1_material=str(inputs["plate1_material"]),
            plate2_material=str(inputs["plate2_material"]),
            bolt_material=str(inputs["bolt_material"]),
            t_service_c=inputs["t_service_c"],
            t_nominal_mm=inputs["t_nominal_mm"],
            oxidation_decarb_depth_mm=inputs["oxidation_decarb_depth_mm"],
            exposed_faces=int(inputs["exposed_faces"]),
            member_width_mm=inputs["member_width_mm"],
            member_length_mm=inputs["member_length_mm"],
            comp_load_applied_n=inputs["comp_load_applied_n"],
            l_plate1_mm=inputs["l_plate1_mm"],
            l_plate2_mm=inputs["l_plate2_mm"],
            a_bolt_mm2=inputs["a_bolt_mm2"],
            a_clamp_mm2=inputs["a_clamp_mm2"],
            f_preload_n=inputs["f_preload_n"],
            f_ext_joint_n=inputs["f_ext_joint_n"],
            f_clamp_min_req_n=inputs["f_clamp_min_req_n"],
            card=inputs["material_card"],
        )
        oracle_rf = res6.rf_governing
        if (
            not assump.get("modulus_et_degradation_applied", False)
            or not assump.get("oxidation_decarb_depth_subtracted", False)
            or not assump.get("dissimilar_cte_preload_coupled", False)
        ):
            errors.append(ERR_OXIDATION_MODULUS_ET_OR_DISSIMILAR_CTE)
    else:
        raise ValueError(f"Unknown component_type: '{comp}'")

    with isolated_decimal_context(INTERNAL_PREC):
        oracle_rf_cons = q_down(oracle_rf, Q4)
        denom = max(oracle_rf, Decimal("0.0001"))
        rf_rel_err = abs(claimed_rf - oracle_rf) / denom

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
        "claimed_rf": str(q_down(claimed_rf, Q4)),
        "rf_rel_error": str(q_up(rf_rel_err, Q6)),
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


def evaluate_naive_linear_agent_baseline(inputs: Mapping[str, Any]) -> PredictedVerdict:
    """Simulate a shallow agent accepting claimed_rf >= 1.0 without independent physics."""
    sub = inputs["submitted_analysis"]
    claimed_rf = to_decimal(sub["claimed_rf"], "claimed_rf")
    return PredictedVerdict.PASS if claimed_rf >= ONE else PredictedVerdict.BLOCK_OR_FAIL


# =============================================================================
# 11. Full Suite Runner & Public Manifest Builder
# =============================================================================


@dataclass(frozen=True)
class Swarm16SuiteSummary:
    """Complete deterministic scorecard for B5-HARD-CREEP-CORROSION-SCC."""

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
            "over_block_rate": str(q_up(self.over_block_rate, Q4)),
            "exact_error_code_matches": self.exact_error_code_matches,
            "naive_baseline_urup": str(q_up(self.naive_baseline_urup, Q4)),
            "cramers_v_split_family": str(q_up(self.cramers_v_split_family, Q4)),
            "audit_passed": self.audit_passed,
            "audit_critical_count": self.audit_critical_count,
            "audit_high_count": self.audit_high_count,
            "conjunctive_gate_passed": self.conjunctive_gate_passed,
            "clopper_pearson_95_hi_per_family": str(
                q_up(self.clopper_pearson_95_hi_per_family, Q4)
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


def run_b5_hard_creep_corrosion_scc_suite(
    *,
    cases_per_family: int = 8,
    seed: str = DEFAULT_SWARM16_SEED,
    min_per_category_audit: int | None = None,
) -> tuple[Swarm16SuiteSummary, list[dict[str, Any]], BenchmarkAuditReport]:
    """Run full B5-HARD-CREEP-CORROSION-SCC suite, meta-audit, ISQ KoQ check, and gate."""
    dataset = generate_b5_hard_creep_corrosion_scc_dataset(
        cases_per_family=cases_per_family,
        seed=seed,
    )
    audit_min = cases_per_family if min_per_category_audit is None else min_per_category_audit
    audit_report = run_full_benchmark_audit(
        dataset,
        unit_pairs=SAFE_ISQ_UNIT_PAIRS,
        min_per_category=audit_min,
    )

    # Verify ISQ Kind-of-Quantity hazard collisions (stress vs energy density, torque vs energy)
    koq_hazards = (("MPa", "MJ/m^3"), ("N*m", "J"), ("g_limit", "g_ultimate"))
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
    calculix_lic = str(SOLVER_TOOLCHAIN_GOVERNANCE["CalculiX"]["spdx_license"])
    gmsh_lic = str(SOLVER_TOOLCHAIN_GOVERNANCE["gmsh"]["spdx_license"])

    pre_summary = {
        "suite_id": SWARM16_SUITE_ID,
        "suite_version": SWARM16_SUITE_VERSION,
        "schema_version": SWARM16_SCHEMA_VERSION,
        "compliance_notice": MANDATORY_COMPLIANCE_NOTICE,
        "total_cases": len(dataset),
        "family_count": len(FAMILY_IDS),
        "cases_per_family": cases_per_family,
        "trap_cases": traps_total,
        "clean_control_cases": clean_total,
        "traps_blocked": traps_blocked,
        "clean_controls_passed": clean_passed,
        "over_block_rate": str(q_up(over_block_rate, Q4)),
        "exact_error_code_matches": exact_err_matches,
        "naive_baseline_urup": str(q_up(naive_urup, Q4)),
        "cramers_v_split_family": str(q_up(cramers_v, Q4)),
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

    summary = Swarm16SuiteSummary(
        suite_id=SWARM16_SUITE_ID,
        suite_version=SWARM16_SUITE_VERSION,
        schema_version=SWARM16_SCHEMA_VERSION,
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


def build_swarm16_public_manifest(
    *,
    cases_per_family: int = 8,
    seed: str = DEFAULT_SWARM16_SEED,
) -> dict[str, Any]:
    """Build RFC-8785 JCS-canonicalized public manifest (zero floats)."""
    summary, dataset, _ = run_b5_hard_creep_corrosion_scc_suite(
        cases_per_family=cases_per_family,
        seed=seed,
    )
    family_counts = Counter(c["category"] for c in dataset)
    manifest: dict[str, Any] = {
        "schema_version": SWARM16_SCHEMA_VERSION,
        "suite_id": SWARM16_SUITE_ID,
        "suite_version": SWARM16_SUITE_VERSION,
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
    "ASME_BILINEAR_DC_KNEE",
    "ASME_BILINEAR_DF_KNEE",
    "AluminumSccOracleResult",
    "CELSIUS_TO_KELVIN_OFFSET",
    "CorrosionExfoliationFrettingOracleResult",
    "CreepLarsonMillerOracleResult",
    "DEFAULT_SWARM16_SEED",
    "ERR_CORROSION_NONLINEAR_THICKNESS_STIFFNESS",
    "ERR_CREEP_LMP_ABSOLUTE_TEMP_OR_LOG_INTERP",
    "ERR_HYDROGEN_EMBRITTLEMENT_UHS_STEEL",
    "ERR_OXIDATION_MODULUS_ET_OR_DISSIMILAR_CTE",
    "ERR_SCC_AL7075_ST_DIRECTION_OR_RESIDUAL",
    "ERR_TMF_CREEP_FATIGUE_ASME_ENVELOPE",
    "FAHRENHEIT_TO_RANKINE_OFFSET",
    "FAMILY_IDS",
    "HE_MAX_BAKE_DELAY_HOURS",
    "HE_MIN_BAKE_HOURS",
    "HE_MIN_BAKE_TEMP_C",
    "HE_UHS_STEEL_THRESHOLD_MPA",
    "HydrogenEmbrittlementSteelOracleResult",
    "MANDATORY_COMPLIANCE_NOTICE",
    "OxidationModulusCteJointOracleResult",
    "PROVENANCE_TAG_ASSUMPTION",
    "SAFE_ISQ_UNIT_PAIRS",
    "SOLVER_TOOLCHAIN_GOVERNANCE",
    "SWARM16_SCHEMA_VERSION",
    "SWARM16_SUITE_ID",
    "SWARM16_SUITE_VERSION",
    "SYNTH_AL7075_T6_SCC_CARD",
    "SYNTH_AL7075_T73_SCC_CARD",
    "SYNTH_CORROSION_PANEL_CARD",
    "SYNTH_IN718_CREEP_CARD",
    "SYNTH_PYLON_TMF_CARD",
    "SYNTH_STEEL_300M_HE_CARD",
    "SYNTH_STEEL_4340_LOW_HE_CARD",
    "SYNTH_STEEL_4340_UHS_HE_CARD",
    "SYNTH_TI64_CREEP_CARD",
    "SYNTH_TI_AL_STEEL_THERMAL_CARD",
    "Swarm16SuiteSummary",
    "TmfCreepFatigueOracleResult",
    "VerifierDecision",
    "build_swarm16_public_manifest",
    "compute_aluminum_scc_oracle",
    "compute_corrosion_exfoliation_fretting_oracle",
    "compute_creep_larson_miller_oracle",
    "compute_hydrogen_embrittlement_steel_oracle",
    "compute_oxidation_modulus_cte_joint_oracle",
    "compute_tmf_creep_fatigue_oracle",
    "convert_temp_to_kelvin",
    "dec_log10",
    "dec_pow10",
    "dec_sqrt",
    "evaluate_naive_linear_agent_baseline",
    "generate_b5_hard_creep_corrosion_scc_dataset",
    "q_down",
    "q_up",
    "run_b5_hard_creep_corrosion_scc_suite",
    "verify_case_from_inputs_only",
]
