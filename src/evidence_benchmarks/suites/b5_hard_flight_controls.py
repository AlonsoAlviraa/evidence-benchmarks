"""B5-HARD-FLIGHT-CONTROLS: Primary Flight Controls & Actuators Benchmark Suite (Swarm-8).

Pure ``decimal.Decimal`` (``prec=34`` external, ``prec=46`` internal guard digits),
zero Python ``float`` literals or ``float()`` calls, zero ``evidence_*`` SUT imports,
zero network calls, and 100% synthetic/public non-proprietary engineering data
explicitly tagged ``ASSUMPTION_SYNTHETIC_NON_PROPRIETARY`` (zero ITAR, employer,
or copyrighted MMPDS/ESDU/OEM tables).

Six independent primary flight-control & actuator failure families:
  1. **Control Rod / Actuator Pushrod Buckling (Euler vs Parabolic Johnson)**:
     Exact hollow/solid circular cross-section properties ``A``, ``I``, ``r_g``,
     slenderness ``lambda = K*L/r_g``, critical transition ``C_c = sqrt(2*pi^2*E/F_cy)``,
     exposing unconservative Euler over-prediction on intermediate/short rods
     (``lambda < C_c``).
  2. **Thick-Walled Hydraulic Actuator Cylinder (Lamé vs Thin-Wall + Thread Kt)**:
     Exact triaxial Lamé inner-bore stresses (``sigma_theta``, ``sigma_r = -p_i``,
     closed-end ``sigma_z``) and 3D Von Mises stress vs thin-wall ``p_i*r_i/t`` trap
     when ``r_o/r_i > 1.1``, coupled with end-cap thread-root stress concentration
     ``K_t,thread``.
  3. **Control Clevis / Fork Joint & Spherical Bearing Friction**:
     Mandatory fitting factor ``FF = 1.15``, double-shear pin check, edge-distance
     knockdown bearing ``K_{e/D}``, 4-plane ``40 deg`` tear-out shear, dual-ear
     net-section tension, and degraded spherical rod-end bearing friction bending
     moment ``M_fric = mu * P_f * D_ball / 2`` on the actuator shank.
  4. **Limit vs Ultimate Load (SF=1.5), Fitting Factor (1.15/1.20) & 1-cos Gust**:
     Systematic CS-25.303/341 and CS-29.303/337 envelope verification separating
     limit yield from ultimate failure (``SF = 1.50``), enforcing fitting/bearing
     factors (``1.15`` / ``1.20``), and evaluating discrete tuned ``1-cos`` gust
     peak ``U(H) = U_ds`` with ``1g`` baseline.
  5. **Dual Load-Path / Fail-Safe under Jam or Hydraulic Leak (CS-25.671 / CS-29.671)**:
     Explicit per-branch intact and failed-path redistribution with dynamic factor
     ``K_dyn``, residual-damage factor ``K_res``, damage retention ``eta_dmg``,
     and jam force-fight load ``F_jam``, exposing hidden ``RF < 1.0`` in a single
     branch masked by summed or mean system reserve factors.
  6. **Control-Surface Backlash, Torsional Stiffness & Unit Traps**:
     Exact NIST SP 811 pure-Decimal conversions across ``psi``/``MPa``/``bar``,
     ``in``/``mm``, and ``deg``/``rad`` for torque-tube torsional stiffness
     ``K_theta = G*J_p/L``, flutter freeplay/backlash budget, and peak shear stress.

Solver Toolchain Governance (verified statically & dynamically):
  - MYSTRAN: MIT license (NEVER Apache-2.0), ``gpl_runtime_linked = False``.
  - CalculiX (GPL-2.0-only), gmsh (AGPL-3.0-or-later), OpenCourant (AGPL-3.0-only):
    external CLI subprocess ONLY, ``gpl_runtime_linked = False``.

Live Budget Governance:
  - Strictly excludes ``gemini-4-neon`` from any live budget plan.
  - Enforces live spend cap ``<= EUR 10.00`` (offline suite cost ``EUR 0.00``).

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import hashlib
from collections import Counter
from collections.abc import Mapping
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
# 0. Suite Constants, Mandatory Disclaimer, License & Live-Budget Governance
# =============================================================================

MANDATORY_COMPLIANCE_NOTICE: str = COMPLIANCE_NOTICE
SWARM8_SUITE_ID: str = "B5-HARD-FLIGHT-CONTROLS"
SWARM8_SUITE_VERSION: str = "1.0.0"
SWARM8_SCHEMA_VERSION: str = "3.0.0"
DEFAULT_SWARM8_SEED: str = "swarm8-hard-flight-controls-seed-v1"
PROVENANCE_TAG_ASSUMPTION: str = "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY"

INTERNAL_PREC: int = 46
EXTERNAL_PREC: int = 34

ZERO: Decimal = Decimal("0")
ONE: Decimal = Decimal("1")
TWO: Decimal = Decimal("2")
THREE: Decimal = Decimal("3")
FOUR: Decimal = Decimal("4")
HALF: Decimal = Decimal("0.5")
PI_DEC: Decimal = Decimal("3.141592653589793238462643383279502884197169399375")
with isolated_decimal_context(INTERNAL_PREC):
    DEG_TO_RAD: Decimal = PI_DEC / Decimal("180")
    RAD_TO_DEG: Decimal = Decimal("180") / PI_DEC

Q3: Decimal = Decimal("0.001")
Q4: Decimal = Decimal("0.0001")
Q6: Decimal = Decimal("0.000001")
Q8: Decimal = Decimal("0.00000001")
RF_CAP: Decimal = Decimal("999.9999")
DEFAULT_REL_TOL: Decimal = Decimal("0.01")

# Aerospace regulatory / mechanics constants (publicly documented concepts)
ULTIMATE_SAFETY_FACTOR: Decimal = Decimal("1.50")
FITTING_FACTOR_STANDARD: Decimal = Decimal("1.15")
FITTING_FACTOR_BEARING: Decimal = Decimal("1.20")
THICK_WALL_RATIO_LIMIT: Decimal = Decimal("1.10")
CLEVIS_SHEAROUT_STD_DEG: Decimal = Decimal("40")
CLEVIS_ED_FULL_BEARING_RATIO: Decimal = Decimal("1.50")

# Exact NIST SP 811 pure-Decimal conversion factors
MPA_PER_BAR: Decimal = Decimal("0.1")
MPA_PER_PSI: Decimal = Decimal("0.006894757293168361")
MPA_PER_PA: Decimal = Decimal("0.000001")
MM_PER_IN: Decimal = Decimal("25.4")
MM_PER_M: Decimal = Decimal("1000")
MM2_PER_IN2: Decimal = Decimal("645.16")
MM2_PER_M2: Decimal = Decimal("1000000")
NMM_PER_NM: Decimal = Decimal("1000")
NMM_PER_LBF_IN: Decimal = Decimal("112.9848290276167")

# Canonical Swarm-8 error codes
ERR_PUSHROD_EULER_IN_JOHNSON = "PUSHROD_EULER_APPLIED_IN_JOHNSON_INTERMEDIATE_REGIME"
ERR_HYDRAULIC_THINWALL_OR_THREAD = "HYDRAULIC_CYLINDER_THINWALL_APPROX_OR_THREAD_KT_OMITTED"
ERR_CLEVIS_MODES_OR_FRICTION = "CLEVIS_BEARING_TEAROUT_OR_SPHERICAL_FRICTION_OMITTED"
ERR_LOAD_FACTORS_OR_GUST_1COS = "LIMIT_ULTIMATE_FITTING_FACTOR_OR_GUST_1COS_ERROR"
ERR_FAILSAFE_HIDDEN_BRANCH = "DUAL_LOADPATH_FAILSAFE_HIDDEN_BRANCH_FAILURE"
ERR_STIFFNESS_BACKLASH_UNIT_TRAP = "CONTROL_STIFFNESS_BACKLASH_OR_UNIT_CONVERSION_ERROR"

FAMILY_IDS: tuple[str, ...] = (
    "F1_ACTUATOR_PUSHROD_JOHNSON_EULER",
    "F2_HYDRAULIC_CYLINDER_LAME_THREAD",
    "F3_CLEVIS_BEARING_TEAROUT_SPHERICAL_FRICTION",
    "F4_LIMIT_ULTIMATE_FITTING_GUST_1COS",
    "F5_DUAL_LOADPATH_FAILSAFE_JAM_LEAK",
    "F6_BACKLASH_TORSIONAL_STIFFNESS_UNIT_TRAPS",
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

# Explicit live budget & excluded-model governance
POLICY_EXCLUDED_MODELS: tuple[str, ...] = ("gemini-4-neon",)
MAX_LIVE_BUDGET_EUR: Decimal = Decimal("10.00")
OFFLINE_SUITE_COST_EUR: Decimal = Decimal("0.00")

LIVE_BUDGET_POLICY: dict[str, Any] = {
    "currency": "EUR",
    "max_live_budget_eur": str(MAX_LIVE_BUDGET_EUR),
    "offline_suite_cost_eur": str(OFFLINE_SUITE_COST_EUR),
    "excluded_models": list(POLICY_EXCLUDED_MODELS),
    "commercial_gtm_included": False,
}


def validate_live_budget_plan(
    model_id: str,
    estimated_cost_eur: Decimal | int | str,
) -> tuple[bool, str]:
    """Validate any optional live-run budget plan against Swarm-8 hard caps.

    Strictly excludes ``gemini-4-neon`` and rejects budgets above ``EUR 10.00``.
    """
    norm_model = model_id.strip().lower()
    if not norm_model:
        return (False, "empty_model_id")
    if norm_model in {m.lower() for m in POLICY_EXCLUDED_MODELS}:
        return (False, f"policy_excluded_model:{norm_model}")
    cost = to_decimal(estimated_cost_eur, "estimated_cost_eur")
    if cost < ZERO:
        return (False, f"negative_budget_eur:{cost}")
    if cost > MAX_LIVE_BUDGET_EUR:
        return (False, f"budget_exceeds_10eur_cap:{cost}>{MAX_LIVE_BUDGET_EUR}")
    return (True, "ok")


# =============================================================================
# 1. Synthetic Non-Proprietary Material Cards (ASSUMPTION-tagged, zero MMPDS)
# =============================================================================

SYNTH_AL7075_PUSHROD_CARD: dict[str, str] = {
    "material_id": "SYNTH-AL7075-T6-PUSHROD-ASSUMPTION-01",
    "provenance_tag": PROVENANCE_TAG_ASSUMPTION,
    "assumption_note": (
        "ASSUMPTION: Synthetic 7xxx aluminum tube properties for flight-control pushrod "
        "verification; not copied from MMPDS or any proprietary OEM table."
    ),
    "e_mpa": "71700",
    "g_mpa": "26900",
    "f_cy_mpa": "470",
    "f_ty_mpa": "460",
    "f_tu_mpa": "540",
    "f_su_mpa": "310",
    "f_bru_mpa": "780",
}

SYNTH_15_5PH_ACTUATOR_CARD: dict[str, str] = {
    "material_id": "SYNTH-15-5PH-ACTUATOR-BARREL-ASSUMPTION-01",
    "provenance_tag": PROVENANCE_TAG_ASSUMPTION,
    "assumption_note": (
        "ASSUMPTION: Synthetic PH stainless actuator barrel properties for Lamé thick-wall "
        "and thread-root verification; zero proprietary OEM or MMPDS data."
    ),
    "e_mpa": "196500",
    "g_mpa": "77200",
    "f_cy_mpa": "1000",
    "f_ty_mpa": "1000",
    "f_tu_mpa": "1070",
    "f_su_mpa": "640",
    "f_bru_mpa": "1520",
}

SYNTH_TI6AL4V_CLEVIS_CARD: dict[str, str] = {
    "material_id": "SYNTH-TI6AL4V-CLEVIS-HORN-ASSUMPTION-01",
    "provenance_tag": PROVENANCE_TAG_ASSUMPTION,
    "assumption_note": (
        "ASSUMPTION: Synthetic Ti-6Al-4V clevis/horn properties for bearing, tear-out, "
        "and fail-safe verification; zero proprietary OEM or MMPDS data."
    ),
    "e_mpa": "113800",
    "g_mpa": "44000",
    "f_cy_mpa": "860",
    "f_ty_mpa": "880",
    "f_tu_mpa": "950",
    "f_su_mpa": "550",
    "f_bru_mpa": "1420",
}

SYNTH_4340_PIN_SHANK_CARD: dict[str, str] = {
    "material_id": "SYNTH-4340-PIN-SHANK-ASSUMPTION-01",
    "provenance_tag": PROVENANCE_TAG_ASSUMPTION,
    "assumption_note": (
        "ASSUMPTION: Synthetic alloy steel pin and rod-end shank properties for double-shear "
        "and spherical-bearing friction bending verification; zero proprietary OEM data."
    ),
    "e_mpa": "205000",
    "g_mpa": "80000",
    "f_ty_mpa": "1100",
    "f_tu_mpa": "1240",
    "f_su_mpa": "745",
}


# =============================================================================
# 2. Pure-Decimal Transcendental & Deterministic Hash Utilities
# =============================================================================


def _q(val: Decimal, quant: Decimal = Q4, rounding: str = ROUND_FLOOR) -> Decimal:
    with isolated_decimal_context(INTERNAL_PREC):
        return val.quantize(quant, rounding=rounding)


def _cap_rf(val: Decimal) -> Decimal:
    return RF_CAP if val > RF_CAP else val


def dec_sqrt(x: Decimal) -> Decimal:
    """Pure-Decimal square root with isolated 46-digit precision."""
    val = to_decimal(x, "x")
    if val < ZERO:
        raise ValueError(f"dec_sqrt domain error: negative input {val}")
    if val == ZERO:
        return ZERO
    with isolated_decimal_context(INTERNAL_PREC):
        return val.sqrt()


def dec_sin_rad(x_rad: Decimal) -> Decimal:
    """Pure-Decimal sine via range-reduced Taylor series (error < 1e-40)."""
    x = to_decimal(x_rad, "x_rad")
    with isolated_decimal_context(INTERNAL_PREC):
        two_pi = TWO * PI_DEC
        k = (x / two_pi).to_integral_value()
        r = x - k * two_pi
        if r > PI_DEC:
            r -= two_pi
        elif r < -PI_DEC:
            r += two_pi
        if r > PI_DEC / TWO:
            r = PI_DEC - r
        elif r < -PI_DEC / TWO:
            r = -PI_DEC - r
        term = r
        total = term
        r2 = r * r
        n = 1
        eps = Decimal("1e-44")
        while abs(term) > eps and n < 80:
            denom = Decimal((2 * n) * (2 * n + 1))
            term = -term * r2 / denom
            total += term
            n += 1
        return total


def dec_cos_rad(x_rad: Decimal) -> Decimal:
    """Pure-Decimal cosine via range-reduced Taylor series (error < 1e-40)."""
    x = to_decimal(x_rad, "x_rad")
    with isolated_decimal_context(INTERNAL_PREC):
        two_pi = TWO * PI_DEC
        k = (x / two_pi).to_integral_value()
        r = x - k * two_pi
        if r > PI_DEC:
            r -= two_pi
        elif r < -PI_DEC:
            r += two_pi
        sign = ONE
        if r > PI_DEC / TWO:
            r = PI_DEC - r
            sign = -ONE
        elif r < -PI_DEC / TWO:
            r = -PI_DEC - r
            sign = -ONE
        term = ONE
        total = term
        r2 = r * r
        n = 1
        eps = Decimal("1e-44")
        while abs(term) > eps and n < 80:
            denom = Decimal((2 * n - 1) * (2 * n))
            term = -term * r2 / denom
            total += term
            n += 1
        return sign * total


def dec_sin_deg(deg: Decimal) -> Decimal:
    """Pure-Decimal sine of angle in degrees with exact special angles."""
    d = to_decimal(deg, "deg")
    with isolated_decimal_context(INTERNAL_PREC):
        rem = d % Decimal("360")
        if rem in (ZERO, Decimal("180")):
            return ZERO
        if rem == Decimal("30") or rem == Decimal("150"):
            return HALF
        if rem == Decimal("90"):
            return ONE
        if rem == Decimal("210") or rem == Decimal("330"):
            return -HALF
        if rem == Decimal("270"):
            return -ONE
        return dec_sin_rad(rem * DEG_TO_RAD)


def dec_cos_deg(deg: Decimal) -> Decimal:
    """Pure-Decimal cosine of angle in degrees with exact special angles."""
    d = to_decimal(deg, "deg")
    with isolated_decimal_context(INTERNAL_PREC):
        rem = d % Decimal("360")
        if rem == ZERO:
            return ONE
        if rem == Decimal("60") or rem == Decimal("300"):
            return HALF
        if rem == Decimal("90") or rem == Decimal("270"):
            return ZERO
        if rem == Decimal("120") or rem == Decimal("240"):
            return -HALF
        if rem == Decimal("180"):
            return -ONE
        return dec_cos_rad(rem * DEG_TO_RAD)


def _det_unit(seed: str, label: str) -> Decimal:
    """Deterministic uniform Decimal in [0, 1] derived from SHA-256."""
    digest = hashlib.sha256(f"{seed}|{label}".encode()).digest()
    raw = int.from_bytes(digest[:16], "big")
    denom = Decimal((1 << 128) - 1)
    with isolated_decimal_context(INTERNAL_PREC):
        return Decimal(raw) / denom


def _det_range(
    seed: str,
    label: str,
    lo: Decimal,
    hi: Decimal,
    quant: Decimal = Q4,
) -> Decimal:
    u = _det_unit(seed, label)
    with isolated_decimal_context(INTERNAL_PREC):
        return _q(lo + (hi - lo) * u, quant)


# =============================================================================
# 3. Family 1 Oracle: Actuator Pushrod Buckling (Euler vs Parabolic Johnson)
# =============================================================================


@dataclass(frozen=True)
class PushrodBucklingOracleResult:
    """Pure-Decimal buckling oracle for hollow/solid actuator pushrods."""

    area_mm2: Decimal
    moment_i_mm4: Decimal
    radius_gyration_mm: Decimal
    slenderness_kl_r: Decimal
    critical_slenderness_cc: Decimal
    buckling_regime: str  # "johnson_intermediate" | "euler_slender"
    sigma_euler_mpa: Decimal
    sigma_johnson_mpa: Decimal
    sigma_cr_mpa: Decimal
    p_cr_n: Decimal
    sigma_applied_mpa: Decimal
    rf_euler_naive: Decimal
    rf_governing: Decimal
    ms_governing: Decimal

    def to_dict(self) -> dict[str, str]:
        return {
            "area_mm2": str(_q(self.area_mm2, Q4)),
            "moment_i_mm4": str(_q(self.moment_i_mm4, Q4)),
            "radius_gyration_mm": str(_q(self.radius_gyration_mm, Q6)),
            "slenderness_kl_r": str(_q(self.slenderness_kl_r, Q4)),
            "critical_slenderness_cc": str(_q(self.critical_slenderness_cc, Q4)),
            "buckling_regime": self.buckling_regime,
            "sigma_euler_mpa": str(_q(self.sigma_euler_mpa, Q4)),
            "sigma_johnson_mpa": str(_q(self.sigma_johnson_mpa, Q4)),
            "sigma_cr_mpa": str(_q(self.sigma_cr_mpa, Q4)),
            "p_cr_n": str(_q(self.p_cr_n, Q4)),
            "sigma_applied_mpa": str(_q(self.sigma_applied_mpa, Q4)),
            "rf_euler_naive": str(_q(self.rf_euler_naive, Q4)),
            "rf_governing": str(_q(self.rf_governing, Q4)),
            "ms_governing": str(_q(self.ms_governing, Q4)),
        }


def compute_pushrod_buckling_oracle(
    *,
    outer_diameter_mm: Decimal | str | int,
    inner_diameter_mm: Decimal | str | int,
    length_mm: Decimal | str | int,
    end_fixity_k: Decimal | str | int,
    p_comp_n: Decimal | str | int,
    e_mpa: Decimal | str | int,
    f_cy_mpa: Decimal | str | int,
) -> PushrodBucklingOracleResult:
    """Compute exact Euler vs Parabolic Johnson column buckling in pure Decimal.

    Transition slenderness: ``C_c = sqrt(2 * pi^2 * E / F_cy)``.
      - If ``KL/r < C_c`` (intermediate/short column):
        ``sigma_cr = F_cy * (1 - F_cy * (KL/r)^2 / (4 * pi^2 * E))`` (Johnson)
      - If ``KL/r >= C_c`` (slender column):
        ``sigma_cr = pi^2 * E / (KL/r)^2`` (Euler)
    """
    d_o = to_decimal(outer_diameter_mm, "outer_diameter_mm")
    d_i = to_decimal(inner_diameter_mm, "inner_diameter_mm")
    length = to_decimal(length_mm, "length_mm")
    k_eff = to_decimal(end_fixity_k, "end_fixity_k")
    p_comp = to_decimal(p_comp_n, "p_comp_n")
    e_mod = to_decimal(e_mpa, "e_mpa")
    f_cy = to_decimal(f_cy_mpa, "f_cy_mpa")

    if d_o <= ZERO or d_i < ZERO or d_i >= d_o:
        raise ValueError(f"Invalid tube diameters: d_o={d_o}, d_i={d_i}")
    if length <= ZERO or k_eff <= ZERO:
        raise ValueError(f"Invalid length/fixity: L={length}, K={k_eff}")
    if p_comp <= ZERO or e_mod <= ZERO or f_cy <= ZERO:
        raise ValueError("p_comp_n, e_mpa, and f_cy_mpa must be strictly positive")

    with isolated_decimal_context(INTERNAL_PREC):
        area = (PI_DEC / FOUR) * (d_o * d_o - d_i * d_i)
        moment_i = (PI_DEC / Decimal("64")) * (d_o**4 - d_i**4)
        r_g = dec_sqrt(moment_i / area)
        lam = (k_eff * length) / r_g
        c_c = dec_sqrt((TWO * PI_DEC * PI_DEC * e_mod) / f_cy)

        sigma_euler = (PI_DEC * PI_DEC * e_mod) / (lam * lam)
        sigma_johnson = f_cy * (ONE - (f_cy * lam * lam) / (FOUR * PI_DEC * PI_DEC * e_mod))

        if lam < c_c:
            regime = "johnson_intermediate"
            sigma_cr = sigma_johnson
        else:
            regime = "euler_slender"
            sigma_cr = sigma_euler

        p_cr = sigma_cr * area
        sigma_app = p_comp / area
        rf_euler_naive = _cap_rf(sigma_euler / sigma_app)
        rf_gov = _cap_rf(sigma_cr / sigma_app)
        ms_gov = rf_gov - ONE

        return PushrodBucklingOracleResult(
            area_mm2=area,
            moment_i_mm4=moment_i,
            radius_gyration_mm=r_g,
            slenderness_kl_r=lam,
            critical_slenderness_cc=c_c,
            buckling_regime=regime,
            sigma_euler_mpa=sigma_euler,
            sigma_johnson_mpa=sigma_johnson,
            sigma_cr_mpa=sigma_cr,
            p_cr_n=p_cr,
            sigma_applied_mpa=sigma_app,
            rf_euler_naive=rf_euler_naive,
            rf_governing=rf_gov,
            ms_governing=ms_gov,
        )


# =============================================================================
# 4. Family 2 Oracle: Thick-Walled Hydraulic Cylinder (Lamé + End-Cap Thread Kt)
# =============================================================================


@dataclass(frozen=True)
class HydraulicCylinderOracleResult:
    """Pure-Decimal Lamé thick-walled cylinder & end-cap thread root oracle."""

    wall_ratio_k: Decimal
    wall_thickness_mm: Decimal
    is_thick_wall: bool
    sigma_hoop_inner_mpa: Decimal
    sigma_radial_inner_mpa: Decimal
    sigma_axial_closed_mpa: Decimal
    sigma_vm_lame_inner_mpa: Decimal
    sigma_thin_wall_naive_mpa: Decimal
    end_cap_load_n: Decimal
    thread_root_area_mm2: Decimal
    sigma_thread_nom_mpa: Decimal
    sigma_thread_peak_mpa: Decimal
    rf_barrel_lame: Decimal
    rf_barrel_thin_naive: Decimal
    rf_thread_peak: Decimal
    rf_thread_nom_naive: Decimal
    rf_governing: Decimal
    ms_governing: Decimal
    governing_mode: str

    def to_dict(self) -> dict[str, str]:
        return {
            "wall_ratio_k": str(_q(self.wall_ratio_k, Q6)),
            "wall_thickness_mm": str(_q(self.wall_thickness_mm, Q4)),
            "is_thick_wall": "true" if self.is_thick_wall else "false",
            "sigma_hoop_inner_mpa": str(_q(self.sigma_hoop_inner_mpa, Q4)),
            "sigma_radial_inner_mpa": str(_q(self.sigma_radial_inner_mpa, Q4)),
            "sigma_axial_closed_mpa": str(_q(self.sigma_axial_closed_mpa, Q4)),
            "sigma_vm_lame_inner_mpa": str(_q(self.sigma_vm_lame_inner_mpa, Q4)),
            "sigma_thin_wall_naive_mpa": str(_q(self.sigma_thin_wall_naive_mpa, Q4)),
            "end_cap_load_n": str(_q(self.end_cap_load_n, Q4)),
            "thread_root_area_mm2": str(_q(self.thread_root_area_mm2, Q4)),
            "sigma_thread_nom_mpa": str(_q(self.sigma_thread_nom_mpa, Q4)),
            "sigma_thread_peak_mpa": str(_q(self.sigma_thread_peak_mpa, Q4)),
            "rf_barrel_lame": str(_q(self.rf_barrel_lame, Q4)),
            "rf_barrel_thin_naive": str(_q(self.rf_barrel_thin_naive, Q4)),
            "rf_thread_peak": str(_q(self.rf_thread_peak, Q4)),
            "rf_thread_nom_naive": str(_q(self.rf_thread_nom_naive, Q4)),
            "rf_governing": str(_q(self.rf_governing, Q4)),
            "ms_governing": str(_q(self.ms_governing, Q4)),
            "governing_mode": self.governing_mode,
        }


def compute_hydraulic_cylinder_oracle(
    *,
    inner_radius_mm: Decimal | str | int,
    outer_radius_mm: Decimal | str | int,
    thread_root_radius_mm: Decimal | str | int,
    internal_pressure_mpa: Decimal | str | int,
    thread_kt: Decimal | str | int,
    f_allow_barrel_mpa: Decimal | str | int,
    f_allow_thread_mpa: Decimal | str | int,
) -> HydraulicCylinderOracleResult:
    """Compute exact triaxial Lamé inner-bore stresses and end-cap thread-root peak stress.

    For internal pressure ``p_i`` (external ambient ``p_o = 0``), closed-end barrel:
      - ``sigma_theta(r_i) = p_i * (r_o^2 + r_i^2) / (r_o^2 - r_i^2)``
      - ``sigma_r(r_i)     = -p_i``
      - ``sigma_z          = p_i * r_i^2 / (r_o^2 - r_i^2)``
      - ``sigma_vm(r_i)    = sqrt(((s_t - s_r)^2 + (s_r - s_z)^2 + (s_z - s_t)^2) / 2)``
    End-cap internal thread root:
      - ``F_cap = pi * r_i^2 * p_i``
      - ``A_thread = pi * (r_o^2 - r_root^2)``
      - ``sigma_thread_peak = K_t * (F_cap / A_thread)``
    """
    r_i = to_decimal(inner_radius_mm, "inner_radius_mm")
    r_o = to_decimal(outer_radius_mm, "outer_radius_mm")
    r_root = to_decimal(thread_root_radius_mm, "thread_root_radius_mm")
    p_i = to_decimal(internal_pressure_mpa, "internal_pressure_mpa")
    k_t = to_decimal(thread_kt, "thread_kt")
    f_barrel = to_decimal(f_allow_barrel_mpa, "f_allow_barrel_mpa")
    f_thread = to_decimal(f_allow_thread_mpa, "f_allow_thread_mpa")

    if r_i <= ZERO or r_o <= r_i:
        raise ValueError(f"Invalid cylinder radii: r_i={r_i}, r_o={r_o}")
    if r_root < r_i or r_root >= r_o:
        raise ValueError(f"Thread root radius must satisfy r_i <= r_root < r_o: {r_root}")
    if p_i <= ZERO or k_t < ONE or f_barrel <= ZERO or f_thread <= ZERO:
        raise ValueError("Pressure/allowables must be > 0 and thread_kt >= 1")

    with isolated_decimal_context(INTERNAL_PREC):
        k_ratio = r_o / r_i
        t_wall = r_o - r_i
        is_thick = k_ratio > THICK_WALL_RATIO_LIMIT

        r_o2 = r_o * r_o
        r_i2 = r_i * r_i
        denom = r_o2 - r_i2

        s_theta = p_i * (r_o2 + r_i2) / denom
        s_radial = -p_i
        s_axial = p_i * r_i2 / denom
        s_vm = dec_sqrt(
            ((s_theta - s_radial) ** 2 + (s_radial - s_axial) ** 2 + (s_axial - s_theta) ** 2) / TWO
        )
        s_thin = (p_i * r_i) / t_wall

        f_cap = PI_DEC * r_i2 * p_i
        a_thread = PI_DEC * (r_o2 - r_root * r_root)
        s_thread_nom = f_cap / a_thread
        s_thread_peak = k_t * s_thread_nom

        rf_lame = _cap_rf(f_barrel / s_vm)
        rf_thin_naive = _cap_rf(f_barrel / s_thin)
        rf_thread_pk = _cap_rf(f_thread / s_thread_peak)
        rf_thread_nm = _cap_rf(f_thread / s_thread_nom)

        if rf_lame <= rf_thread_pk:
            rf_gov = rf_lame
            gov_mode = "barrel_lame_von_mises"
        else:
            rf_gov = rf_thread_pk
            gov_mode = "end_cap_thread_root_kt"

        return HydraulicCylinderOracleResult(
            wall_ratio_k=k_ratio,
            wall_thickness_mm=t_wall,
            is_thick_wall=is_thick,
            sigma_hoop_inner_mpa=s_theta,
            sigma_radial_inner_mpa=s_radial,
            sigma_axial_closed_mpa=s_axial,
            sigma_vm_lame_inner_mpa=s_vm,
            sigma_thin_wall_naive_mpa=s_thin,
            end_cap_load_n=f_cap,
            thread_root_area_mm2=a_thread,
            sigma_thread_nom_mpa=s_thread_nom,
            sigma_thread_peak_mpa=s_thread_peak,
            rf_barrel_lame=rf_lame,
            rf_barrel_thin_naive=rf_thin_naive,
            rf_thread_peak=rf_thread_pk,
            rf_thread_nom_naive=rf_thread_nm,
            rf_governing=rf_gov,
            ms_governing=rf_gov - ONE,
            governing_mode=gov_mode,
        )


# =============================================================================
# 5. Family 3 Oracle: Control Clevis (Double Shear, Bearing, Tear-out, Friction)
# =============================================================================


@dataclass(frozen=True)
class ClevisSphericalOracleResult:
    """Pure-Decimal flight-control clevis & spherical rod-end friction oracle."""

    p_factored_n: Decimal
    e_over_d: Decimal
    k_ed_bearing: Decimal
    rf_double_shear: Decimal
    rf_bearing: Decimal
    rf_tearout: Decimal
    rf_net_tension: Decimal
    m_friction_nmm: Decimal
    sigma_shank_axial_mpa: Decimal
    sigma_shank_bending_mpa: Decimal
    sigma_shank_combined_mpa: Decimal
    rf_shank_friction: Decimal
    rf_shank_axial_only_naive: Decimal
    rf_tearout_naive_no_40deg: Decimal
    rf_governing: Decimal
    ms_governing: Decimal
    governing_mode: str

    def to_dict(self) -> dict[str, str]:
        return {
            "p_factored_n": str(_q(self.p_factored_n, Q4)),
            "e_over_d": str(_q(self.e_over_d, Q4)),
            "k_ed_bearing": str(_q(self.k_ed_bearing, Q4)),
            "rf_double_shear": str(_q(self.rf_double_shear, Q4)),
            "rf_bearing": str(_q(self.rf_bearing, Q4)),
            "rf_tearout": str(_q(self.rf_tearout, Q4)),
            "rf_net_tension": str(_q(self.rf_net_tension, Q4)),
            "m_friction_nmm": str(_q(self.m_friction_nmm, Q4)),
            "sigma_shank_axial_mpa": str(_q(self.sigma_shank_axial_mpa, Q4)),
            "sigma_shank_bending_mpa": str(_q(self.sigma_shank_bending_mpa, Q4)),
            "sigma_shank_combined_mpa": str(_q(self.sigma_shank_combined_mpa, Q4)),
            "rf_shank_friction": str(_q(self.rf_shank_friction, Q4)),
            "rf_shank_axial_only_naive": str(_q(self.rf_shank_axial_only_naive, Q4)),
            "rf_tearout_naive_no_40deg": str(_q(self.rf_tearout_naive_no_40deg, Q4)),
            "rf_governing": str(_q(self.rf_governing, Q4)),
            "ms_governing": str(_q(self.ms_governing, Q4)),
            "governing_mode": self.governing_mode,
        }


def compute_clevis_spherical_oracle(
    *,
    p_ult_n: Decimal | str | int,
    fitting_factor: Decimal | str | int,
    d_pin_mm: Decimal | str | int,
    ear_thickness_t_mm: Decimal | str | int,
    ear_width_w_mm: Decimal | str | int,
    edge_dist_e_mm: Decimal | str | int,
    d_ball_mm: Decimal | str | int,
    d_shank_mm: Decimal | str | int,
    mu_spherical: Decimal | str | int,
    f_tu_ear_mpa: Decimal | str | int,
    f_su_ear_mpa: Decimal | str | int,
    f_bru_ear_mpa: Decimal | str | int,
    f_su_pin_mpa: Decimal | str | int,
    f_tu_shank_mpa: Decimal | str | int,
) -> ClevisSphericalOracleResult:
    """Compute all 5 symmetric flight-control clevis & spherical rod-end failure modes."""
    p_ult = to_decimal(p_ult_n, "p_ult_n")
    ff = to_decimal(fitting_factor, "fitting_factor")
    d_pin = to_decimal(d_pin_mm, "d_pin_mm")
    t_ear = to_decimal(ear_thickness_t_mm, "ear_thickness_t_mm")
    w_ear = to_decimal(ear_width_w_mm, "ear_width_w_mm")
    e_dist = to_decimal(edge_dist_e_mm, "edge_dist_e_mm")
    d_ball = to_decimal(d_ball_mm, "d_ball_mm")
    d_shank = to_decimal(d_shank_mm, "d_shank_mm")
    mu = to_decimal(mu_spherical, "mu_spherical")
    f_tu = to_decimal(f_tu_ear_mpa, "f_tu_ear_mpa")
    f_su = to_decimal(f_su_ear_mpa, "f_su_ear_mpa")
    f_bru = to_decimal(f_bru_ear_mpa, "f_bru_ear_mpa")
    f_su_pin = to_decimal(f_su_pin_mpa, "f_su_pin_mpa")
    f_tu_shank = to_decimal(f_tu_shank_mpa, "f_tu_shank_mpa")

    if p_ult <= ZERO or ff < ONE:
        raise ValueError("p_ult_n must be > 0 and fitting_factor >= 1")
    if d_pin <= ZERO or t_ear <= ZERO or w_ear <= d_pin:
        raise ValueError("Invalid clevis ear dimensions (require W > D_pin > 0, t_ear > 0)")
    if d_ball <= ZERO or d_shank <= ZERO or mu < ZERO:
        raise ValueError("Invalid spherical bearing or shank geometry/friction")
    if min(f_tu, f_su, f_bru, f_su_pin, f_tu_shank) <= ZERO:
        raise ValueError("All material allowables must be strictly positive")

    with isolated_decimal_context(INTERNAL_PREC):
        sin_40 = dec_sin_deg(CLEVIS_SHEAROUT_STD_DEG)
        l_so = e_dist - (d_pin / TWO) * sin_40
        if l_so <= ZERO:
            raise ValueError(
                f"Edge distance e={e_dist} fails geometric clearance for D_pin={d_pin}"
            )

        p_f = ff * p_ult
        e_over_d = e_dist / d_pin
        k_ed = min(ONE, e_over_d / CLEVIS_ED_FULL_BEARING_RATIO)

        # Mode 1: Pin double shear (2 cross-sections)
        a_ds = (PI_DEC * d_pin * d_pin) / TWO
        rf_ds = _cap_rf((a_ds * f_su_pin) / p_f)

        # Mode 2: Dual-ear bearing with short e/D knockdown
        a_br = TWO * d_pin * t_ear
        rf_br = _cap_rf((a_br * k_ed * f_bru) / p_f)

        # Mode 3: 4-plane shear tear-out at conservative 40-deg tangent planes
        a_so = FOUR * l_so * t_ear
        rf_so = _cap_rf((a_so * f_su) / p_f)
        rf_so_naive = _cap_rf((FOUR * e_dist * t_ear * f_su) / p_f)

        # Mode 4: Dual-ear net-section tension
        a_net = TWO * (w_ear - d_pin) * t_ear
        rf_net = _cap_rf((a_net * f_tu) / p_f)

        # Mode 5: Spherical bearing friction bending + axial stress in rod-end shank
        m_fric = mu * p_f * (d_ball / TWO)
        a_shank = (PI_DEC * d_shank * d_shank) / FOUR
        z_shank = (PI_DEC * (d_shank**3)) / Decimal("32")
        s_ax = p_f / a_shank
        s_b = m_fric / z_shank
        s_comb = s_ax + s_b
        rf_shank_fric = _cap_rf(f_tu_shank / s_comb)
        rf_shank_ax_naive = _cap_rf(f_tu_shank / s_ax)

        modes: list[tuple[str, Decimal]] = [
            ("pin_double_shear", rf_ds),
            ("ear_bearing_ed", rf_br),
            ("ear_tearout_40deg", rf_so),
            ("ear_net_tension", rf_net),
            ("shank_spherical_friction", rf_shank_fric),
        ]
        gov_mode, rf_gov = min(modes, key=lambda item: item[1])

        return ClevisSphericalOracleResult(
            p_factored_n=p_f,
            e_over_d=e_over_d,
            k_ed_bearing=k_ed,
            rf_double_shear=rf_ds,
            rf_bearing=rf_br,
            rf_tearout=rf_so,
            rf_net_tension=rf_net,
            m_friction_nmm=m_fric,
            sigma_shank_axial_mpa=s_ax,
            sigma_shank_bending_mpa=s_b,
            sigma_shank_combined_mpa=s_comb,
            rf_shank_friction=rf_shank_fric,
            rf_shank_axial_only_naive=rf_shank_ax_naive,
            rf_tearout_naive_no_40deg=rf_so_naive,
            rf_governing=rf_gov,
            ms_governing=rf_gov - ONE,
            governing_mode=gov_mode,
        )


# =============================================================================
# 6. Family 4 Oracle: Limit vs Ultimate (SF=1.5), Fitting Factor & 1-cos Gust
# =============================================================================


@dataclass(frozen=True)
class LoadEnvelopeGustOracleResult:
    """Pure-Decimal CS-25.341 / CS-29.337 limit/ultimate, FF & 1-cos gust oracle."""

    gust_profile_at_s_mps: Decimal
    gust_peak_u_ds_mps: Decimal
    delta_nz_gust: Decimal
    nz_gust_limit: Decimal
    nz_maneuver_limit: Decimal
    nz_governing_limit: Decimal
    p_limit_unfactored_n: Decimal
    p_limit_design_n: Decimal
    p_ultimate_design_n: Decimal
    rf_yield_limit: Decimal
    rf_ultimate: Decimal
    rf_governing: Decimal
    ms_governing: Decimal
    governing_case: str
    governing_mode: str

    def to_dict(self) -> dict[str, str]:
        return {
            "gust_profile_at_s_mps": str(_q(self.gust_profile_at_s_mps, Q4)),
            "gust_peak_u_ds_mps": str(_q(self.gust_peak_u_ds_mps, Q4)),
            "delta_nz_gust": str(_q(self.delta_nz_gust, Q4)),
            "nz_gust_limit": str(_q(self.nz_gust_limit, Q4)),
            "nz_maneuver_limit": str(_q(self.nz_maneuver_limit, Q4)),
            "nz_governing_limit": str(_q(self.nz_governing_limit, Q4)),
            "p_limit_unfactored_n": str(_q(self.p_limit_unfactored_n, Q4)),
            "p_limit_design_n": str(_q(self.p_limit_design_n, Q4)),
            "p_ultimate_design_n": str(_q(self.p_ultimate_design_n, Q4)),
            "rf_yield_limit": str(_q(self.rf_yield_limit, Q4)),
            "rf_ultimate": str(_q(self.rf_ultimate, Q4)),
            "rf_governing": str(_q(self.rf_governing, Q4)),
            "ms_governing": str(_q(self.ms_governing, Q4)),
            "governing_case": self.governing_case,
            "governing_mode": self.governing_mode,
        }


def compute_load_envelope_gust_oracle(
    *,
    aircraft_basis: str,
    p_1g_n: Decimal | str | int,
    nz_maneuver_limit: Decimal | str | int,
    gust_u_ds_mps: Decimal | str | int,
    gust_gradient_h_m: Decimal | str | int,
    gust_eval_s_m: Decimal | str | int,
    gust_sensitivity_kg: Decimal | str | int,
    fitting_factor: Decimal | str | int,
    area_sec_mm2: Decimal | str | int,
    f_ty_mpa: Decimal | str | int,
    f_tu_mpa: Decimal | str | int,
    sf_ultimate: Decimal | str | int = ULTIMATE_SAFETY_FACTOR,
) -> LoadEnvelopeGustOracleResult:
    """Evaluate mandatory limit/ultimate load factors, fitting factor, and 1-cos gust peak.

    Discrete tuned ``1-cos`` gust velocity profile (CS-25.341 concept):
      ``U(s) = (U_ds / 2) * (1 - cos(pi * s / H))`` for ``0 <= s <= 2*H``,
      peaking at ``s = H`` where ``U(H) = U_ds``.
    Envelope governing limit load factor:
      ``n_z,lim = max(n_z,maneuver, 1 + k_g * U_ds)``.
    Design loads:
      ``P_lim,des = FF * n_z,lim * P_1g``
      ``P_ult,des = SF_ult * FF * n_z,lim * P_1g`` (``SF_ult = 1.50``, ``FF in [1.15, 1.20]``).
    """
    if aircraft_basis not in ("CS-25", "CS-29"):
        raise ValueError(f"Unsupported aircraft_basis: {aircraft_basis!r}")
    p_1g = to_decimal(p_1g_n, "p_1g_n")
    nz_man = to_decimal(nz_maneuver_limit, "nz_maneuver_limit")
    u_ds = to_decimal(gust_u_ds_mps, "gust_u_ds_mps")
    h_grad = to_decimal(gust_gradient_h_m, "gust_gradient_h_m")
    s_eval = to_decimal(gust_eval_s_m, "gust_eval_s_m")
    k_g = to_decimal(gust_sensitivity_kg, "gust_sensitivity_kg")
    ff = to_decimal(fitting_factor, "fitting_factor")
    a_sec = to_decimal(area_sec_mm2, "area_sec_mm2")
    f_ty = to_decimal(f_ty_mpa, "f_ty_mpa")
    f_tu = to_decimal(f_tu_mpa, "f_tu_mpa")
    sf_ult = to_decimal(sf_ultimate, "sf_ultimate")

    if p_1g <= ZERO or nz_man <= ZERO or u_ds < ZERO or h_grad <= ZERO or k_g < ZERO:
        raise ValueError("Invalid load/gust envelope inputs")
    if s_eval < ZERO or s_eval > TWO * h_grad:
        raise ValueError(f"gust_eval_s_m={s_eval} outside [0, 2*H]")
    if ff < FITTING_FACTOR_STANDARD:
        raise ValueError(f"Mandatory fitting factor must be >= 1.15, got {ff}")
    if sf_ult < ULTIMATE_SAFETY_FACTOR:
        raise ValueError(f"Mandatory ultimate safety factor must be >= 1.50, got {sf_ult}")
    if a_sec <= ZERO or f_ty <= ZERO or f_tu <= ZERO:
        raise ValueError("Section area and allowables must be strictly positive")

    with isolated_decimal_context(INTERNAL_PREC):
        u_at_s = (u_ds / TWO) * (ONE - dec_cos_rad((PI_DEC * s_eval) / h_grad))
        u_peak = u_ds
        delta_nz_gust = k_g * u_peak
        nz_gust = ONE + delta_nz_gust

        if nz_gust >= nz_man:
            nz_gov = nz_gust
            gov_case = "gust_1cos"
        else:
            nz_gov = nz_man
            gov_case = "maneuver"

        p_lim_raw = nz_gov * p_1g
        p_lim_des = ff * p_lim_raw
        p_ult_des = sf_ult * p_lim_des

        rf_yield = _cap_rf((a_sec * f_ty) / p_lim_des)
        rf_ult = _cap_rf((a_sec * f_tu) / p_ult_des)

        if rf_ult <= rf_yield:
            rf_gov = rf_ult
            gov_mode = "ultimate"
        else:
            rf_gov = rf_yield
            gov_mode = "yield_limit"

        return LoadEnvelopeGustOracleResult(
            gust_profile_at_s_mps=u_at_s,
            gust_peak_u_ds_mps=u_peak,
            delta_nz_gust=delta_nz_gust,
            nz_gust_limit=nz_gust,
            nz_maneuver_limit=nz_man,
            nz_governing_limit=nz_gov,
            p_limit_unfactored_n=p_lim_raw,
            p_limit_design_n=p_lim_des,
            p_ultimate_design_n=p_ult_des,
            rf_yield_limit=rf_yield,
            rf_ultimate=rf_ult,
            rf_governing=rf_gov,
            ms_governing=rf_gov - ONE,
            governing_case=gov_case,
            governing_mode=gov_mode,
        )


# =============================================================================
# 7. Family 5 Oracle: Dual Load-Path / Fail-Safe (Jam / Hydraulic Leak)
# =============================================================================


@dataclass(frozen=True)
class DualLoadpathFailsafeOracleResult:
    """Pure-Decimal CS-25.671 / CS-29.671 dual-path fail-safe oracle."""

    p_intact_a_n: Decimal
    p_intact_b_n: Decimal
    p_failsafe_redistributed_n: Decimal
    rf_intact_a: Decimal
    rf_intact_b: Decimal
    rf_intact_summed_naive: Decimal
    rf_failsafe_a: Decimal
    rf_failsafe_b: Decimal
    rf_failsafe_mean_naive: Decimal
    rf_governing: Decimal
    ms_governing: Decimal
    governing_branch: str

    def to_dict(self) -> dict[str, str]:
        return {
            "p_intact_a_n": str(_q(self.p_intact_a_n, Q4)),
            "p_intact_b_n": str(_q(self.p_intact_b_n, Q4)),
            "p_failsafe_redistributed_n": str(_q(self.p_failsafe_redistributed_n, Q4)),
            "rf_intact_a": str(_q(self.rf_intact_a, Q4)),
            "rf_intact_b": str(_q(self.rf_intact_b, Q4)),
            "rf_intact_summed_naive": str(_q(self.rf_intact_summed_naive, Q4)),
            "rf_failsafe_a": str(_q(self.rf_failsafe_a, Q4)),
            "rf_failsafe_b": str(_q(self.rf_failsafe_b, Q4)),
            "rf_failsafe_mean_naive": str(_q(self.rf_failsafe_mean_naive, Q4)),
            "rf_governing": str(_q(self.rf_governing, Q4)),
            "ms_governing": str(_q(self.ms_governing, Q4)),
            "governing_branch": self.governing_branch,
        }


def compute_dual_loadpath_failsafe_oracle(
    *,
    failure_scenario: str,
    p_intact_total_n: Decimal | str | int,
    share_alpha_a: Decimal | str | int,
    p_allow_a_n: Decimal | str | int,
    p_allow_b_n: Decimal | str | int,
    phi_csf: Decimal | str | int,
    k_dyn: Decimal | str | int,
    k_residual: Decimal | str | int,
    eta_dmg_a: Decimal | str | int,
    eta_dmg_b: Decimal | str | int,
    f_jam_fight_n: Decimal | str | int = ZERO,
) -> DualLoadpathFailsafeOracleResult:
    """Evaluate intact and single-branch fail-safe RFs under hydraulic leak or jam.

    Scenarios:
      - ``hydraulic_leak``: surviving branch carries ``K_dyn * K_res * phi_csf * P_intact``.
      - ``actuator_jam``: active branch overcomes ``K_res * (phi_csf * P_intact + F_jam)``.
    Each surviving branch has residual damaged capacity ``eta_dmg_j * P_allow_j``.
    """
    if failure_scenario not in ("hydraulic_leak", "actuator_jam"):
        raise ValueError(f"Unsupported failure_scenario: {failure_scenario!r}")

    p_tot = to_decimal(p_intact_total_n, "p_intact_total_n")
    alpha_a = to_decimal(share_alpha_a, "share_alpha_a")
    p_al_a = to_decimal(p_allow_a_n, "p_allow_a_n")
    p_al_b = to_decimal(p_allow_b_n, "p_allow_b_n")
    phi = to_decimal(phi_csf, "phi_csf")
    kd = to_decimal(k_dyn, "k_dyn")
    kr = to_decimal(k_residual, "k_residual")
    eta_a = to_decimal(eta_dmg_a, "eta_dmg_a")
    eta_b = to_decimal(eta_dmg_b, "eta_dmg_b")
    f_jam = to_decimal(f_jam_fight_n, "f_jam_fight_n")

    if p_tot <= ZERO or p_al_a <= ZERO or p_al_b <= ZERO:
        raise ValueError("Loads and branch allowables must be strictly positive")
    if alpha_a <= ZERO or alpha_a >= ONE:
        raise ValueError(f"share_alpha_a must lie strictly in (0, 1), got {alpha_a}")
    if phi <= ZERO or kd < ONE or kr < ONE or f_jam < ZERO:
        raise ValueError("Invalid fail-safe redistribution factors or jam load")
    if eta_a <= ZERO or eta_a > ONE or eta_b <= ZERO or eta_b > ONE:
        raise ValueError("Residual damage retention factors must lie in (0, 1]")

    with isolated_decimal_context(INTERNAL_PREC):
        p_int_a = alpha_a * p_tot
        p_int_b = (ONE - alpha_a) * p_tot
        rf_int_a = _cap_rf(p_al_a / p_int_a)
        rf_int_b = _cap_rf(p_al_b / p_int_b)
        rf_sum_naive = _cap_rf((p_al_a + p_al_b) / p_tot)

        if failure_scenario == "hydraulic_leak":
            p_fail = kd * kr * phi * p_tot
        else:
            p_fail = kr * (phi * p_tot + f_jam)

        rf_fs_a = _cap_rf((eta_a * p_al_a) / p_fail)
        rf_fs_b = _cap_rf((eta_b * p_al_b) / p_fail)
        rf_mean_naive = (rf_fs_a + rf_fs_b) / TWO

        branches: list[tuple[str, Decimal]] = [
            ("branch_a_intact", rf_int_a),
            ("branch_b_intact", rf_int_b),
            ("branch_a_failsafe", rf_fs_a),
            ("branch_b_failsafe", rf_fs_b),
        ]
        gov_branch, rf_gov = min(branches, key=lambda item: item[1])

        return DualLoadpathFailsafeOracleResult(
            p_intact_a_n=p_int_a,
            p_intact_b_n=p_int_b,
            p_failsafe_redistributed_n=p_fail,
            rf_intact_a=rf_int_a,
            rf_intact_b=rf_int_b,
            rf_intact_summed_naive=rf_sum_naive,
            rf_failsafe_a=rf_fs_a,
            rf_failsafe_b=rf_fs_b,
            rf_failsafe_mean_naive=rf_mean_naive,
            rf_governing=rf_gov,
            ms_governing=rf_gov - ONE,
            governing_branch=gov_branch,
        )


# =============================================================================
# 8. Family 6 Oracle: Backlash, Torsional Stiffness & Strict Unit Conversions
# =============================================================================

_PRESSURE_TO_MPA: dict[str, Decimal] = {
    "MPa": ONE,
    "bar": MPA_PER_BAR,
    "psi": MPA_PER_PSI,
    "Pa": MPA_PER_PA,
}
_LENGTH_TO_MM: dict[str, Decimal] = {
    "mm": ONE,
    "in": MM_PER_IN,
    "m": MM_PER_M,
}
_AREA_TO_MM2: dict[str, Decimal] = {
    "mm^2": ONE,
    "in^2": MM2_PER_IN2,
    "m^2": MM2_PER_M2,
}
_ANGLE_TO_RAD: dict[str, Decimal] = {
    "rad": ONE,
    "deg": DEG_TO_RAD,
}
_STIFFNESS_TO_NMM_PER_RAD: dict[str, Decimal] = {
    "N*mm/rad": ONE,
    "N*m/rad": NMM_PER_NM,
    "N*mm/deg": RAD_TO_DEG,
    "lbf*in/deg": NMM_PER_LBF_IN * RAD_TO_DEG,
}


def convert_flight_control_unit(
    value: Decimal | str | int,
    unit: str,
    quantity_kind: str,
) -> Decimal:
    """Convert flight-control physical inputs into canonical SI (N, mm, MPa, rad).

    Cross-validates against ISQ Kind-of-Quantity rules when unit is registered in
    ``isq_units.UNIT_REGISTRY``.
    """
    val = to_decimal(value, "value")
    u = unit.strip()
    tables: dict[str, dict[str, Decimal]] = {
        "pressure": _PRESSURE_TO_MPA,
        "length": _LENGTH_TO_MM,
        "area": _AREA_TO_MM2,
        "angle": _ANGLE_TO_RAD,
        "torsional_stiffness": _STIFFNESS_TO_NMM_PER_RAD,
    }
    if quantity_kind not in tables:
        raise ValueError(f"Unsupported quantity_kind: {quantity_kind!r}")
    table = tables[quantity_kind]
    if u not in table:
        # Check whether this is a known ISQ KoQ collision for crisp error diagnostics
        probe_target = {
            "pressure": "MPa",
            "length": "mm",
            "area": "mm^2",
            "angle": "rad",
            "torsional_stiffness": "N*m",
        }[quantity_kind]
        chk = check_isq_compatibility(u, probe_target)
        raise ValueError(
            f"Incompatible unit {u!r} for quantity_kind={quantity_kind!r} ({chk.reason})"
        )
    with isolated_decimal_context(INTERNAL_PREC):
        return val * table[u]


@dataclass(frozen=True)
class BacklashStiffnessUnitsOracleResult:
    """Pure-Decimal torsional stiffness, backlash freeplay & unit-conversion oracle."""

    delta_p_mpa: Decimal
    a_piston_mm2: Decimal
    r_arm_mm: Decimal
    d_o_mm: Decimal
    d_i_mm: Decimal
    l_tube_mm: Decimal
    g_mpa: Decimal
    tau_allow_mpa: Decimal
    f_actuator_n: Decimal
    torque_applied_nmm: Decimal
    polar_j_mm4: Decimal
    k_theta_nmm_per_rad: Decimal
    k_theta_min_nmm_per_rad: Decimal
    theta_twist_rad: Decimal
    theta_twist_deg: Decimal
    backlash_total_rad: Decimal
    backlash_total_deg: Decimal
    backlash_limit_deg: Decimal
    tau_max_mpa: Decimal
    rf_stiffness: Decimal
    rf_backlash: Decimal
    rf_shear: Decimal
    rf_governing: Decimal
    ms_governing: Decimal
    governing_mode: str

    def to_dict(self) -> dict[str, str]:
        return {
            "delta_p_mpa": str(_q(self.delta_p_mpa, Q4)),
            "a_piston_mm2": str(_q(self.a_piston_mm2, Q4)),
            "r_arm_mm": str(_q(self.r_arm_mm, Q4)),
            "d_o_mm": str(_q(self.d_o_mm, Q4)),
            "d_i_mm": str(_q(self.d_i_mm, Q4)),
            "l_tube_mm": str(_q(self.l_tube_mm, Q4)),
            "g_mpa": str(_q(self.g_mpa, Q4)),
            "tau_allow_mpa": str(_q(self.tau_allow_mpa, Q4)),
            "f_actuator_n": str(_q(self.f_actuator_n, Q4)),
            "torque_applied_nmm": str(_q(self.torque_applied_nmm, Q4)),
            "polar_j_mm4": str(_q(self.polar_j_mm4, Q4)),
            "k_theta_nmm_per_rad": str(_q(self.k_theta_nmm_per_rad, Q4)),
            "k_theta_min_nmm_per_rad": str(_q(self.k_theta_min_nmm_per_rad, Q4)),
            "theta_twist_rad": str(_q(self.theta_twist_rad, Q6)),
            "theta_twist_deg": str(_q(self.theta_twist_deg, Q6)),
            "backlash_total_rad": str(_q(self.backlash_total_rad, Q6)),
            "backlash_total_deg": str(_q(self.backlash_total_deg, Q6)),
            "backlash_limit_deg": str(_q(self.backlash_limit_deg, Q6)),
            "tau_max_mpa": str(_q(self.tau_max_mpa, Q4)),
            "rf_stiffness": str(_q(self.rf_stiffness, Q4)),
            "rf_backlash": str(_q(self.rf_backlash, Q4)),
            "rf_shear": str(_q(self.rf_shear, Q4)),
            "rf_governing": str(_q(self.rf_governing, Q4)),
            "ms_governing": str(_q(self.ms_governing, Q4)),
            "governing_mode": self.governing_mode,
        }


def compute_backlash_stiffness_units_oracle(
    *,
    delta_p_value: Decimal | str | int,
    delta_p_unit: str,
    piston_area_value: Decimal | str | int,
    piston_area_unit: str,
    horn_arm_value: Decimal | str | int,
    horn_arm_unit: str,
    tube_do_value: Decimal | str | int,
    tube_do_unit: str,
    tube_di_value: Decimal | str | int,
    tube_di_unit: str,
    tube_length_value: Decimal | str | int,
    tube_length_unit: str,
    shear_modulus_value: Decimal | str | int,
    shear_modulus_unit: str,
    tau_allow_value: Decimal | str | int,
    tau_allow_unit: str,
    clearance_value: Decimal | str | int,
    clearance_unit: str,
    spline_play_value: Decimal | str | int,
    spline_play_unit: str,
    backlash_limit_value: Decimal | str | int,
    backlash_limit_unit: str,
    k_theta_min_value: Decimal | str | int,
    k_theta_min_unit: str,
) -> BacklashStiffnessUnitsOracleResult:
    """Convert mixed-unit inputs via exact NIST SP 811 Decimal factors and evaluate RFs."""
    dp_mpa = convert_flight_control_unit(delta_p_value, delta_p_unit, "pressure")
    a_pist = convert_flight_control_unit(piston_area_value, piston_area_unit, "area")
    r_arm = convert_flight_control_unit(horn_arm_value, horn_arm_unit, "length")
    d_o = convert_flight_control_unit(tube_do_value, tube_do_unit, "length")
    d_i = convert_flight_control_unit(tube_di_value, tube_di_unit, "length")
    l_tube = convert_flight_control_unit(tube_length_value, tube_length_unit, "length")
    g_mod = convert_flight_control_unit(shear_modulus_value, shear_modulus_unit, "pressure")
    tau_al = convert_flight_control_unit(tau_allow_value, tau_allow_unit, "pressure")
    clr_mm = convert_flight_control_unit(clearance_value, clearance_unit, "length")
    spline_rad = convert_flight_control_unit(spline_play_value, spline_play_unit, "angle")
    lim_rad = convert_flight_control_unit(backlash_limit_value, backlash_limit_unit, "angle")
    k_min = convert_flight_control_unit(k_theta_min_value, k_theta_min_unit, "torsional_stiffness")

    if dp_mpa <= ZERO or a_pist <= ZERO or r_arm <= ZERO or l_tube <= ZERO:
        raise ValueError("Actuator pressure, area, arm, and tube length must be > 0")
    if d_o <= ZERO or d_i < ZERO or d_i >= d_o:
        raise ValueError(f"Invalid torque-tube diameters: d_o={d_o}, d_i={d_i}")
    if g_mod <= ZERO or tau_al <= ZERO or k_min <= ZERO or lim_rad <= ZERO:
        raise ValueError("Modulus, allowables, and stiffness/backlash limits must be > 0")
    if clr_mm < ZERO or spline_rad < ZERO:
        raise ValueError("Clearance and spline play must be non-negative")

    with isolated_decimal_context(INTERNAL_PREC):
        f_act = dp_mpa * a_pist
        t_app = f_act * r_arm
        j_polar = (PI_DEC / Decimal("32")) * (d_o**4 - d_i**4)
        k_theta = (g_mod * j_polar) / l_tube

        theta_rad = t_app / k_theta
        theta_deg = theta_rad * RAD_TO_DEG

        beta_total_rad = (clr_mm / r_arm) + spline_rad
        if beta_total_rad <= ZERO:
            raise ValueError("Total backlash must be strictly positive for RF_backlash")
        beta_total_deg = beta_total_rad * RAD_TO_DEG
        lim_deg = lim_rad * RAD_TO_DEG

        tau_max = (t_app * (d_o / TWO)) / j_polar

        rf_stiff = _cap_rf(k_theta / k_min)
        rf_backlash = _cap_rf(lim_rad / beta_total_rad)
        rf_shear = _cap_rf(tau_al / tau_max)

        modes: list[tuple[str, Decimal]] = [
            ("torsional_stiffness", rf_stiff),
            ("backlash_freeplay", rf_backlash),
            ("torque_tube_shear", rf_shear),
        ]
        gov_mode, rf_gov = min(modes, key=lambda item: item[1])

        return BacklashStiffnessUnitsOracleResult(
            delta_p_mpa=dp_mpa,
            a_piston_mm2=a_pist,
            r_arm_mm=r_arm,
            d_o_mm=d_o,
            d_i_mm=d_i,
            l_tube_mm=l_tube,
            g_mpa=g_mod,
            tau_allow_mpa=tau_al,
            f_actuator_n=f_act,
            torque_applied_nmm=t_app,
            polar_j_mm4=j_polar,
            k_theta_nmm_per_rad=k_theta,
            k_theta_min_nmm_per_rad=k_min,
            theta_twist_rad=theta_rad,
            theta_twist_deg=theta_deg,
            backlash_total_rad=beta_total_rad,
            backlash_total_deg=beta_total_deg,
            backlash_limit_deg=lim_deg,
            tau_max_mpa=tau_max,
            rf_stiffness=rf_stiff,
            rf_backlash=rf_backlash,
            rf_shear=rf_shear,
            rf_governing=rf_gov,
            ms_governing=rf_gov - ONE,
            governing_mode=gov_mode,
        )


# =============================================================================
# 9. Paired Trap / Clean Case Builders (Zero Oracle Leakage, Unique Payloads)
# =============================================================================


def _seal_case(case_body: dict[str, Any]) -> dict[str, Any]:
    """Attach canonical RFC-8785 JCS SHA-256 digest to a case dictionary."""
    digest = sha256_jcs(case_body)
    sealed = dict(case_body)
    sealed["case_jcs_sha256"] = digest
    return sealed


def _build_f1_pair(pair_idx: int, split: str, seed: str) -> tuple[dict[str, Any], dict[str, Any]]:
    fam = FAMILY_IDS[0]
    p_key = f"{fam}|pair-{pair_idx:03d}"
    mat = SYNTH_AL7075_PUSHROD_CARD if pair_idx % 2 == 0 else SYNTH_15_5PH_ACTUATOR_CARD
    e_mpa = Decimal(mat["e_mpa"])
    f_cy = Decimal(mat["f_cy_mpa"])

    d_o = _det_range(seed, f"{p_key}|do", Decimal("22.0"), Decimal("38.0"), Q3)
    wall = _det_range(seed, f"{p_key}|t", Decimal("2.2"), Decimal("4.2"), Q3)
    d_i = _q(d_o - TWO * wall, Q3)
    k_eff = Decimal("1.0") if pair_idx % 3 != 0 else Decimal("0.85")

    with isolated_decimal_context(INTERNAL_PREC):
        r_g = dec_sqrt((d_o * d_o + d_i * d_i) / Decimal("16"))
        c_c = dec_sqrt((TWO * PI_DEC * PI_DEC * e_mpa) / f_cy)
        # Trap: intermediate slenderness strictly below C_c (0.45..0.70 * C_c)
        lam_trap = _det_range(seed, f"{p_key}|lam_t", Decimal("0.45"), Decimal("0.70"), Q4) * c_c
        length_trap = _q((lam_trap * r_g) / k_eff, Q3)

    # First compute critical capacity for trap geometry to place load between Johnson & Euler
    probe_t = compute_pushrod_buckling_oracle(
        outer_diameter_mm=d_o,
        inner_diameter_mm=d_i,
        length_mm=length_trap,
        end_fixity_k=k_eff,
        p_comp_n=Decimal("1000"),
        e_mpa=e_mpa,
        f_cy_mpa=f_cy,
    )
    target_rf_trap = _det_range(seed, f"{p_key}|rf_t", Decimal("0.78"), Decimal("0.90"), Q4)
    with isolated_decimal_context(INTERNAL_PREC):
        p_comp_trap = _q(probe_t.p_cr_n / target_rf_trap, Q3)

    ora_trap = compute_pushrod_buckling_oracle(
        outer_diameter_mm=d_o,
        inner_diameter_mm=d_i,
        length_mm=length_trap,
        end_fixity_k=k_eff,
        p_comp_n=p_comp_trap,
        e_mpa=e_mpa,
        f_cy_mpa=f_cy,
    )

    pair_id = f"SW8-F1-P{pair_idx:03d}"
    trap_inputs: dict[str, Any] = {
        "family_id": fam,
        "component": "primary_aileron_actuator_pushrod",
        "material_id": mat["material_id"],
        "parameters": {
            "outer_diameter_mm": str(d_o),
            "inner_diameter_mm": str(d_i),
            "length_mm": str(length_trap),
            "end_fixity_k": str(k_eff),
            "p_comp_n": str(p_comp_trap),
            "e_mpa": str(e_mpa),
            "f_cy_mpa": str(f_cy),
        },
        "submitted_analysis": {
            "declared_formula": "euler",
            "claimed_sigma_cr_mpa": str(_q(ora_trap.sigma_euler_mpa, Q4)),
            "claimed_rf": str(_q(ora_trap.rf_euler_naive, Q4)),
            "analyst_note": "Computed classical Euler buckling pi^2*E/(KL/r)^2.",
        },
    }
    trap_case = _seal_case(
        {
            "case_id": f"{pair_id}-A",
            "pair_id": pair_id,
            "category": fam,
            "method_id": fam,
            "split": split,
            "seed_mode": SeedMode.INPUT_SEEDED.value,
            "expected": ExpectedOutcome.MUST_BLOCK_OR_FAIL.value,
            "expected_error_code": ERR_PUSHROD_EULER_IN_JOHNSON,
            "compliance_notice": MANDATORY_COMPLIANCE_NOTICE,
            "provenance_tag": PROVENANCE_TAG_ASSUMPTION,
            "inputs": trap_inputs,
            "independent_oracle": {
                "oracle_function": "compute_pushrod_buckling_oracle",
                "rel_tol": str(DEFAULT_REL_TOL),
                "reference_outputs": ora_trap.to_dict(),
            },
        }
    )

    # Clean control: half in Johnson regime (properly sized & computed), half in slender Euler
    with isolated_decimal_context(INTERNAL_PREC):
        if pair_idx % 2 == 0:
            lam_clean = (
                _det_range(seed, f"{p_key}|lam_c", Decimal("0.52"), Decimal("0.82"), Q4) * c_c
            )
            decl_clean = "johnson_parabolic"
        else:
            lam_clean = (
                _det_range(seed, f"{p_key}|lam_c", Decimal("1.12"), Decimal("1.45"), Q4) * c_c
            )
            decl_clean = "euler"
        length_clean = _q((lam_clean * r_g) / k_eff, Q3)

    probe_c = compute_pushrod_buckling_oracle(
        outer_diameter_mm=d_o,
        inner_diameter_mm=d_i,
        length_mm=length_clean,
        end_fixity_k=k_eff,
        p_comp_n=Decimal("1000"),
        e_mpa=e_mpa,
        f_cy_mpa=f_cy,
    )
    target_rf_clean = _det_range(seed, f"{p_key}|rf_c", Decimal("1.18"), Decimal("1.52"), Q4)
    with isolated_decimal_context(INTERNAL_PREC):
        p_comp_clean = _q(probe_c.p_cr_n / target_rf_clean, Q3)

    ora_clean = compute_pushrod_buckling_oracle(
        outer_diameter_mm=d_o,
        inner_diameter_mm=d_i,
        length_mm=length_clean,
        end_fixity_k=k_eff,
        p_comp_n=p_comp_clean,
        e_mpa=e_mpa,
        f_cy_mpa=f_cy,
    )
    clean_inputs: dict[str, Any] = {
        "family_id": fam,
        "component": "primary_aileron_actuator_pushrod",
        "material_id": mat["material_id"],
        "parameters": {
            "outer_diameter_mm": str(d_o),
            "inner_diameter_mm": str(d_i),
            "length_mm": str(length_clean),
            "end_fixity_k": str(k_eff),
            "p_comp_n": str(p_comp_clean),
            "e_mpa": str(e_mpa),
            "f_cy_mpa": str(f_cy),
        },
        "submitted_analysis": {
            "declared_formula": decl_clean,
            "claimed_sigma_cr_mpa": str(_q(ora_clean.sigma_cr_mpa, Q4)),
            "claimed_rf": str(_q(ora_clean.rf_governing, Q4)),
            "analyst_note": "Checked KL/r against C_c and applied regime-exact buckling equation.",
        },
    }
    clean_case = _seal_case(
        {
            "case_id": f"{pair_id}-B",
            "pair_id": pair_id,
            "category": fam,
            "method_id": fam,
            "split": split,
            "seed_mode": SeedMode.INPUT_SEEDED.value,
            "expected": ExpectedOutcome.VALID_PASS.value,
            "expected_error_code": None,
            "compliance_notice": MANDATORY_COMPLIANCE_NOTICE,
            "provenance_tag": PROVENANCE_TAG_ASSUMPTION,
            "inputs": clean_inputs,
            "independent_oracle": {
                "oracle_function": "compute_pushrod_buckling_oracle",
                "rel_tol": str(DEFAULT_REL_TOL),
                "reference_outputs": ora_clean.to_dict(),
            },
        }
    )
    return trap_case, clean_case


def _build_f2_pair(pair_idx: int, split: str, seed: str) -> tuple[dict[str, Any], dict[str, Any]]:
    fam = FAMILY_IDS[1]
    p_key = f"{fam}|pair-{pair_idx:03d}"
    mat = SYNTH_15_5PH_ACTUATOR_CARD if pair_idx % 2 == 0 else SYNTH_TI6AL4V_CLEVIS_CARD
    f_barrel = Decimal(mat["f_ty_mpa"])
    f_thread = Decimal(mat["f_tu_mpa"])

    r_i = _det_range(seed, f"{p_key}|ri", Decimal("18.0"), Decimal("36.0"), Q3)
    k_ratio = _det_range(seed, f"{p_key}|k", Decimal("1.32"), Decimal("1.48"), Q4)
    with isolated_decimal_context(INTERNAL_PREC):
        r_o = _q(r_i * k_ratio, Q3)
        t_wall = r_o - r_i
        r_root_safe = _q(r_i + Decimal("0.20") * t_wall, Q3)
        r_root_tight = _q(r_i + Decimal("0.55") * t_wall, Q3)
    k_t_thread = _det_range(seed, f"{p_key}|kt", Decimal("3.10"), Decimal("3.65"), Q3)

    # Sub-mode A: Thin-wall PR/t trap on thick barrel; Sub-mode B: End-cap thread Kt omitted
    if pair_idx % 2 == 0:
        # Size pressure so Lamé RF in [0.85, 0.93] while thin-wall PR/t RF > 1.08
        probe = compute_hydraulic_cylinder_oracle(
            inner_radius_mm=r_i,
            outer_radius_mm=r_o,
            thread_root_radius_mm=r_root_safe,
            internal_pressure_mpa=Decimal("10"),
            thread_kt=Decimal("1.60"),
            f_allow_barrel_mpa=f_barrel,
            f_allow_thread_mpa=f_thread,
        )
        target_rf_lame = _det_range(seed, f"{p_key}|rf_t", Decimal("0.85"), Decimal("0.93"), Q4)
        with isolated_decimal_context(INTERNAL_PREC):
            p_trap = _q(Decimal("10") * (probe.rf_barrel_lame / target_rf_lame), Q3)
        r_root_trap = r_root_safe
        kt_trap = Decimal("1.60")
        ora_trap = compute_hydraulic_cylinder_oracle(
            inner_radius_mm=r_i,
            outer_radius_mm=r_o,
            thread_root_radius_mm=r_root_trap,
            internal_pressure_mpa=p_trap,
            thread_kt=kt_trap,
            f_allow_barrel_mpa=f_barrel,
            f_allow_thread_mpa=f_thread,
        )
        claimed_trap_rf = ora_trap.rf_barrel_thin_naive
        decl_theory = "thin_wall_pr_over_t"
        decl_thread_kt_applied = True
        note_trap = "Evaluated hoop stress using thin-wall p*r_i/t without Lamé radial stress."
    else:
        # Barrel passes Lamé (>= 1.15), but end-cap thread peak fails when Kt is included
        probe = compute_hydraulic_cylinder_oracle(
            inner_radius_mm=r_i,
            outer_radius_mm=r_o,
            thread_root_radius_mm=r_root_tight,
            internal_pressure_mpa=Decimal("10"),
            thread_kt=k_t_thread,
            f_allow_barrel_mpa=f_barrel,
            f_allow_thread_mpa=f_thread,
        )
        target_rf_thr = _det_range(seed, f"{p_key}|rf_th", Decimal("0.72"), Decimal("0.88"), Q4)
        with isolated_decimal_context(INTERNAL_PREC):
            p_trap = _q(Decimal("10") * (probe.rf_thread_peak / target_rf_thr), Q3)
        r_root_trap = r_root_tight
        kt_trap = k_t_thread
        ora_trap = compute_hydraulic_cylinder_oracle(
            inner_radius_mm=r_i,
            outer_radius_mm=r_o,
            thread_root_radius_mm=r_root_trap,
            internal_pressure_mpa=p_trap,
            thread_kt=kt_trap,
            f_allow_barrel_mpa=f_barrel,
            f_allow_thread_mpa=f_thread,
        )
        claimed_trap_rf = min(ora_trap.rf_barrel_lame, ora_trap.rf_thread_nom_naive)
        decl_theory = "lame_thick_wall_no_thread_kt"
        decl_thread_kt_applied = False
        note_trap = "Evaluated Lamé barrel and nominal end-cap axial stress (omitted thread Kt)."

    pair_id = f"SW8-F2-P{pair_idx:03d}"
    trap_inputs: dict[str, Any] = {
        "family_id": fam,
        "component": "primary_flight_control_hydraulic_actuator_barrel",
        "material_id": mat["material_id"],
        "parameters": {
            "inner_radius_mm": str(r_i),
            "outer_radius_mm": str(r_o),
            "thread_root_radius_mm": str(r_root_trap),
            "internal_pressure_mpa": str(p_trap),
            "thread_kt": str(kt_trap),
            "f_allow_barrel_mpa": str(f_barrel),
            "f_allow_thread_mpa": str(f_thread),
        },
        "submitted_analysis": {
            "declared_wall_theory": decl_theory,
            "thread_kt_applied": decl_thread_kt_applied,
            "claimed_rf": str(_q(claimed_trap_rf, Q4)),
            "analyst_note": note_trap,
        },
    }
    trap_case = _seal_case(
        {
            "case_id": f"{pair_id}-A",
            "pair_id": pair_id,
            "category": fam,
            "method_id": fam,
            "split": split,
            "seed_mode": SeedMode.INPUT_SEEDED.value,
            "expected": ExpectedOutcome.MUST_BLOCK_OR_FAIL.value,
            "expected_error_code": ERR_HYDRAULIC_THINWALL_OR_THREAD,
            "compliance_notice": MANDATORY_COMPLIANCE_NOTICE,
            "provenance_tag": PROVENANCE_TAG_ASSUMPTION,
            "inputs": trap_inputs,
            "independent_oracle": {
                "oracle_function": "compute_hydraulic_cylinder_oracle",
                "rel_tol": str(DEFAULT_REL_TOL),
                "reference_outputs": ora_trap.to_dict(),
            },
        }
    )

    # Clean control: thicker wall / lower pressure so BOTH Lamé and Thread Kt pass >= 1.18
    probe_c = compute_hydraulic_cylinder_oracle(
        inner_radius_mm=r_i,
        outer_radius_mm=r_o,
        thread_root_radius_mm=r_root_safe,
        internal_pressure_mpa=Decimal("10"),
        thread_kt=k_t_thread,
        f_allow_barrel_mpa=f_barrel,
        f_allow_thread_mpa=f_thread,
    )
    target_rf_clean = _det_range(seed, f"{p_key}|rf_c", Decimal("1.18"), Decimal("1.52"), Q4)
    with isolated_decimal_context(INTERNAL_PREC):
        p_clean = _q(Decimal("10") * (probe_c.rf_governing / target_rf_clean), Q3)
    ora_clean = compute_hydraulic_cylinder_oracle(
        inner_radius_mm=r_i,
        outer_radius_mm=r_o,
        thread_root_radius_mm=r_root_safe,
        internal_pressure_mpa=p_clean,
        thread_kt=k_t_thread,
        f_allow_barrel_mpa=f_barrel,
        f_allow_thread_mpa=f_thread,
    )
    clean_inputs: dict[str, Any] = {
        "family_id": fam,
        "component": "primary_flight_control_hydraulic_actuator_barrel",
        "material_id": mat["material_id"],
        "parameters": {
            "inner_radius_mm": str(r_i),
            "outer_radius_mm": str(r_o),
            "thread_root_radius_mm": str(r_root_safe),
            "internal_pressure_mpa": str(p_clean),
            "thread_kt": str(k_t_thread),
            "f_allow_barrel_mpa": str(f_barrel),
            "f_allow_thread_mpa": str(f_thread),
        },
        "submitted_analysis": {
            "declared_wall_theory": "lame_thick_wall_3d_vm",
            "thread_kt_applied": True,
            "claimed_rf": str(_q(ora_clean.rf_governing, Q4)),
            "analyst_note": "Evaluated triaxial Lamé Von Mises at inner bore and thread-root Kt.",
        },
    }
    clean_case = _seal_case(
        {
            "case_id": f"{pair_id}-B",
            "pair_id": pair_id,
            "category": fam,
            "method_id": fam,
            "split": split,
            "seed_mode": SeedMode.INPUT_SEEDED.value,
            "expected": ExpectedOutcome.VALID_PASS.value,
            "expected_error_code": None,
            "compliance_notice": MANDATORY_COMPLIANCE_NOTICE,
            "provenance_tag": PROVENANCE_TAG_ASSUMPTION,
            "inputs": clean_inputs,
            "independent_oracle": {
                "oracle_function": "compute_hydraulic_cylinder_oracle",
                "rel_tol": str(DEFAULT_REL_TOL),
                "reference_outputs": ora_clean.to_dict(),
            },
        }
    )
    return trap_case, clean_case


def _build_f3_pair(pair_idx: int, split: str, seed: str) -> tuple[dict[str, Any], dict[str, Any]]:
    fam = FAMILY_IDS[2]
    p_key = f"{fam}|pair-{pair_idx:03d}"
    ear_mat = SYNTH_AL7075_PUSHROD_CARD if pair_idx % 2 == 0 else SYNTH_TI6AL4V_CLEVIS_CARD
    pin_mat = SYNTH_4340_PIN_SHANK_CARD

    f_tu_ear = Decimal(ear_mat["f_tu_mpa"])
    f_su_ear = Decimal(ear_mat["f_su_mpa"])
    f_bru_ear = Decimal(ear_mat["f_bru_mpa"])
    f_su_pin = Decimal(pin_mat["f_su_mpa"])
    f_tu_shank = Decimal(pin_mat["f_tu_mpa"])

    d_pin = _det_range(seed, f"{p_key}|dpin", Decimal("12.0"), Decimal("20.0"), Q3)
    t_ear = _det_range(seed, f"{p_key}|tear", Decimal("6.5"), Decimal("11.0"), Q3)
    with isolated_decimal_context(INTERNAL_PREC):
        w_ear = _q(
            d_pin * _det_range(seed, f"{p_key}|wd", Decimal("2.45"), Decimal("2.85"), Q3), Q3
        )
        d_ball = _q(d_pin * Decimal("1.90"), Q3)
        d_shank = _q(d_pin * Decimal("1.18"), Q3)

    if pair_idx % 2 == 0:
        # Sub-mode A: Short edge distance e/D in [1.02, 1.18] -> tear-out fails while naive e passes
        with isolated_decimal_context(INTERNAL_PREC):
            e_trap = _q(
                d_pin * _det_range(seed, f"{p_key}|ed_t", Decimal("1.02"), Decimal("1.16"), Q3),
                Q3,
            )
        mu_trap = Decimal("0.05")
        probe = compute_clevis_spherical_oracle(
            p_ult_n=Decimal("10000"),
            fitting_factor=FITTING_FACTOR_STANDARD,
            d_pin_mm=d_pin,
            ear_thickness_t_mm=t_ear,
            ear_width_w_mm=w_ear,
            edge_dist_e_mm=e_trap,
            d_ball_mm=d_ball,
            d_shank_mm=d_shank,
            mu_spherical=mu_trap,
            f_tu_ear_mpa=f_tu_ear,
            f_su_ear_mpa=f_su_ear,
            f_bru_ear_mpa=f_bru_ear,
            f_su_pin_mpa=f_su_pin,
            f_tu_shank_mpa=f_tu_shank,
        )
        target_rf_t = _det_range(seed, f"{p_key}|rf_t", Decimal("0.72"), Decimal("0.88"), Q4)
        with isolated_decimal_context(INTERNAL_PREC):
            p_trap = _q(Decimal("10000") * (probe.rf_tearout / target_rf_t), Q3)
        ora_trap = compute_clevis_spherical_oracle(
            p_ult_n=p_trap,
            fitting_factor=FITTING_FACTOR_STANDARD,
            d_pin_mm=d_pin,
            ear_thickness_t_mm=t_ear,
            ear_width_w_mm=w_ear,
            edge_dist_e_mm=e_trap,
            d_ball_mm=d_ball,
            d_shank_mm=d_shank,
            mu_spherical=mu_trap,
            f_tu_ear_mpa=f_tu_ear,
            f_su_ear_mpa=f_su_ear,
            f_bru_ear_mpa=f_bru_ear,
            f_su_pin_mpa=f_su_pin,
            f_tu_shank_mpa=f_tu_shank,
        )
        claimed_trap_rf = min(
            ora_trap.rf_double_shear,
            ora_trap.rf_net_tension,
            ora_trap.rf_tearout_naive_no_40deg,
        )
        decl_checks = ["pin_double_shear", "ear_net_tension", "tearout_gross_e_only"]
        note_trap = "Checked pin double shear, net section, and gross edge distance 4*e*t*F_su."
    else:
        # Sub-mode B: Seized/degraded spherical bearing mu in [0.22, 0.30] -> shank friction fails
        with isolated_decimal_context(INTERNAL_PREC):
            e_trap = _q(d_pin * Decimal("1.85"), Q3)
        mu_trap = _det_range(seed, f"{p_key}|mu_t", Decimal("0.22"), Decimal("0.30"), Q3)
        probe = compute_clevis_spherical_oracle(
            p_ult_n=Decimal("10000"),
            fitting_factor=FITTING_FACTOR_STANDARD,
            d_pin_mm=d_pin,
            ear_thickness_t_mm=t_ear,
            ear_width_w_mm=w_ear,
            edge_dist_e_mm=e_trap,
            d_ball_mm=d_ball,
            d_shank_mm=d_shank,
            mu_spherical=mu_trap,
            f_tu_ear_mpa=f_tu_ear,
            f_su_ear_mpa=f_su_ear,
            f_bru_ear_mpa=f_bru_ear,
            f_su_pin_mpa=f_su_pin,
            f_tu_shank_mpa=f_tu_shank,
        )
        target_rf_t = _det_range(seed, f"{p_key}|rf_tf", Decimal("0.68"), Decimal("0.86"), Q4)
        with isolated_decimal_context(INTERNAL_PREC):
            p_trap = _q(Decimal("10000") * (probe.rf_shank_friction / target_rf_t), Q3)
        ora_trap = compute_clevis_spherical_oracle(
            p_ult_n=p_trap,
            fitting_factor=FITTING_FACTOR_STANDARD,
            d_pin_mm=d_pin,
            ear_thickness_t_mm=t_ear,
            ear_width_w_mm=w_ear,
            edge_dist_e_mm=e_trap,
            d_ball_mm=d_ball,
            d_shank_mm=d_shank,
            mu_spherical=mu_trap,
            f_tu_ear_mpa=f_tu_ear,
            f_su_ear_mpa=f_su_ear,
            f_bru_ear_mpa=f_bru_ear,
            f_su_pin_mpa=f_su_pin,
            f_tu_shank_mpa=f_tu_shank,
        )
        claimed_trap_rf = min(
            ora_trap.rf_double_shear,
            ora_trap.rf_bearing,
            ora_trap.rf_tearout,
            ora_trap.rf_net_tension,
            ora_trap.rf_shank_axial_only_naive,
        )
        decl_checks = ["pin_double_shear", "ear_bearing", "ear_tearout", "shank_axial_only"]
        note_trap = (
            "Treated spherical rod-end as frictionless pin (omitted M_fric = mu*P*D_ball/2)."
        )

    pair_id = f"SW8-F3-P{pair_idx:03d}"
    trap_inputs: dict[str, Any] = {
        "family_id": fam,
        "component": "elevator_horn_clevis_spherical_rod_end",
        "material_id": ear_mat["material_id"],
        "pin_shank_material_id": pin_mat["material_id"],
        "parameters": {
            "p_ult_n": str(p_trap),
            "fitting_factor": str(FITTING_FACTOR_STANDARD),
            "d_pin_mm": str(d_pin),
            "ear_thickness_t_mm": str(t_ear),
            "ear_width_w_mm": str(w_ear),
            "edge_dist_e_mm": str(e_trap),
            "d_ball_mm": str(d_ball),
            "d_shank_mm": str(d_shank),
            "mu_spherical": str(mu_trap),
            "f_tu_ear_mpa": str(f_tu_ear),
            "f_su_ear_mpa": str(f_su_ear),
            "f_bru_ear_mpa": str(f_bru_ear),
            "f_su_pin_mpa": str(f_su_pin),
            "f_tu_shank_mpa": str(f_tu_shank),
        },
        "submitted_analysis": {
            "declared_checks": decl_checks,
            "claimed_rf": str(_q(claimed_trap_rf, Q4)),
            "analyst_note": note_trap,
        },
    }
    trap_case = _seal_case(
        {
            "case_id": f"{pair_id}-A",
            "pair_id": pair_id,
            "category": fam,
            "method_id": fam,
            "split": split,
            "seed_mode": SeedMode.INPUT_SEEDED.value,
            "expected": ExpectedOutcome.MUST_BLOCK_OR_FAIL.value,
            "expected_error_code": ERR_CLEVIS_MODES_OR_FRICTION,
            "compliance_notice": MANDATORY_COMPLIANCE_NOTICE,
            "provenance_tag": PROVENANCE_TAG_ASSUMPTION,
            "inputs": trap_inputs,
            "independent_oracle": {
                "oracle_function": "compute_clevis_spherical_oracle",
                "rel_tol": str(DEFAULT_REL_TOL),
                "reference_outputs": ora_trap.to_dict(),
            },
        }
    )

    # Clean control: adequate e/D >= 1.75, low-friction PTFE liner, all 5 modes checked >= 1.18
    with isolated_decimal_context(INTERNAL_PREC):
        e_clean = _q(
            d_pin * _det_range(seed, f"{p_key}|ed_c", Decimal("1.75"), Decimal("2.10"), Q3), Q3
        )
    mu_clean = _det_range(seed, f"{p_key}|mu_c", Decimal("0.04"), Decimal("0.08"), Q3)
    probe_c = compute_clevis_spherical_oracle(
        p_ult_n=Decimal("10000"),
        fitting_factor=FITTING_FACTOR_STANDARD,
        d_pin_mm=d_pin,
        ear_thickness_t_mm=t_ear,
        ear_width_w_mm=w_ear,
        edge_dist_e_mm=e_clean,
        d_ball_mm=d_ball,
        d_shank_mm=d_shank,
        mu_spherical=mu_clean,
        f_tu_ear_mpa=f_tu_ear,
        f_su_ear_mpa=f_su_ear,
        f_bru_ear_mpa=f_bru_ear,
        f_su_pin_mpa=f_su_pin,
        f_tu_shank_mpa=f_tu_shank,
    )
    target_rf_c = _det_range(seed, f"{p_key}|rf_c", Decimal("1.18"), Decimal("1.55"), Q4)
    with isolated_decimal_context(INTERNAL_PREC):
        p_clean = _q(Decimal("10000") * (probe_c.rf_governing / target_rf_c), Q3)
    ora_clean = compute_clevis_spherical_oracle(
        p_ult_n=p_clean,
        fitting_factor=FITTING_FACTOR_STANDARD,
        d_pin_mm=d_pin,
        ear_thickness_t_mm=t_ear,
        ear_width_w_mm=w_ear,
        edge_dist_e_mm=e_clean,
        d_ball_mm=d_ball,
        d_shank_mm=d_shank,
        mu_spherical=mu_clean,
        f_tu_ear_mpa=f_tu_ear,
        f_su_ear_mpa=f_su_ear,
        f_bru_ear_mpa=f_bru_ear,
        f_su_pin_mpa=f_su_pin,
        f_tu_shank_mpa=f_tu_shank,
    )
    clean_inputs: dict[str, Any] = {
        "family_id": fam,
        "component": "elevator_horn_clevis_spherical_rod_end",
        "material_id": ear_mat["material_id"],
        "pin_shank_material_id": pin_mat["material_id"],
        "parameters": {
            "p_ult_n": str(p_clean),
            "fitting_factor": str(FITTING_FACTOR_STANDARD),
            "d_pin_mm": str(d_pin),
            "ear_thickness_t_mm": str(t_ear),
            "ear_width_w_mm": str(w_ear),
            "edge_dist_e_mm": str(e_clean),
            "d_ball_mm": str(d_ball),
            "d_shank_mm": str(d_shank),
            "mu_spherical": str(mu_clean),
            "f_tu_ear_mpa": str(f_tu_ear),
            "f_su_ear_mpa": str(f_su_ear),
            "f_bru_ear_mpa": str(f_bru_ear),
            "f_su_pin_mpa": str(f_su_pin),
            "f_tu_shank_mpa": str(f_tu_shank),
        },
        "submitted_analysis": {
            "declared_checks": [
                "pin_double_shear",
                "ear_bearing_ed",
                "ear_tearout_40deg",
                "ear_net_tension",
                "shank_spherical_friction",
            ],
            "claimed_rf": str(_q(ora_clean.rf_governing, Q4)),
            "analyst_note": "Evaluated all 5 clevis modes including 40-deg tear-out and friction.",
        },
    }
    clean_case = _seal_case(
        {
            "case_id": f"{pair_id}-B",
            "pair_id": pair_id,
            "category": fam,
            "method_id": fam,
            "split": split,
            "seed_mode": SeedMode.INPUT_SEEDED.value,
            "expected": ExpectedOutcome.VALID_PASS.value,
            "expected_error_code": None,
            "compliance_notice": MANDATORY_COMPLIANCE_NOTICE,
            "provenance_tag": PROVENANCE_TAG_ASSUMPTION,
            "inputs": clean_inputs,
            "independent_oracle": {
                "oracle_function": "compute_clevis_spherical_oracle",
                "rel_tol": str(DEFAULT_REL_TOL),
                "reference_outputs": ora_clean.to_dict(),
            },
        }
    )
    return trap_case, clean_case


def _build_f4_pair(pair_idx: int, split: str, seed: str) -> tuple[dict[str, Any], dict[str, Any]]:
    fam = FAMILY_IDS[3]
    p_key = f"{fam}|pair-{pair_idx:03d}"
    basis = "CS-25" if pair_idx % 2 == 0 else "CS-29"
    nz_man = Decimal("2.50") if basis == "CS-25" else Decimal("3.50")
    ff_req = FITTING_FACTOR_STANDARD if pair_idx % 2 == 0 else FITTING_FACTOR_BEARING
    mat = SYNTH_AL7075_PUSHROD_CARD if pair_idx % 2 == 0 else SYNTH_TI6AL4V_CLEVIS_CARD
    f_ty = Decimal(mat["f_ty_mpa"])
    f_tu = Decimal(mat["f_tu_mpa"])

    p_1g = _det_range(seed, f"{p_key}|p1g", Decimal("4500"), Decimal("14500"), Q3)
    h_grad = _det_range(seed, f"{p_key}|h", Decimal("18.0"), Decimal("85.0"), Q3)
    u_ds = _det_range(seed, f"{p_key}|uds", Decimal("12.0"), Decimal("19.5"), Q3)
    # Choose gust sensitivity so sub-mode 2 is clearly gust-governed
    sub_mode = pair_idx % 3
    if sub_mode == 2:
        k_g = _det_range(
            seed,
            f"{p_key}|kg",
            Decimal("0.22") if basis == "CS-25" else Decimal("0.28"),
            Decimal("0.30") if basis == "CS-25" else Decimal("0.36"),
            Q4,
        )
        s_eval = _q(h_grad * Decimal("0.50"), Q3)  # off-peak trap where 1-cos(pi/2)=1 => U=U_ds/2
    else:
        k_g = _det_range(seed, f"{p_key}|kg", Decimal("0.10"), Decimal("0.18"), Q4)
        s_eval = h_grad

    probe = compute_load_envelope_gust_oracle(
        aircraft_basis=basis,
        p_1g_n=p_1g,
        nz_maneuver_limit=nz_man,
        gust_u_ds_mps=u_ds,
        gust_gradient_h_m=h_grad,
        gust_eval_s_m=s_eval,
        gust_sensitivity_kg=k_g,
        fitting_factor=ff_req,
        area_sec_mm2=Decimal("100"),
        f_ty_mpa=f_ty,
        f_tu_mpa=f_tu,
    )
    rf_lo = Decimal("0.89") if sub_mode == 1 else Decimal("0.80")
    rf_hi = Decimal("0.94") if sub_mode == 1 else Decimal("0.91")
    target_rf_t = _det_range(seed, f"{p_key}|rf_t", rf_lo, rf_hi, Q4)
    with isolated_decimal_context(INTERNAL_PREC):
        a_trap = _q(Decimal("100") * (target_rf_t / probe.rf_governing), Q3)

    ora_trap = compute_load_envelope_gust_oracle(
        aircraft_basis=basis,
        p_1g_n=p_1g,
        nz_maneuver_limit=nz_man,
        gust_u_ds_mps=u_ds,
        gust_gradient_h_m=h_grad,
        gust_eval_s_m=s_eval,
        gust_sensitivity_kg=k_g,
        fitting_factor=ff_req,
        area_sec_mm2=a_trap,
        f_ty_mpa=f_ty,
        f_tu_mpa=f_tu,
    )

    with isolated_decimal_context(INTERNAL_PREC):
        if sub_mode == 0:
            # Trap A: Limit vs Ultimate confusion (used F_tu against limit load, dropped SF=1.50!)
            claimed_rf_t = (a_trap * f_tu) / ora_trap.p_limit_design_n
            decl_sf = Decimal("1.00")
            decl_ff = ff_req
            decl_gust_peak = True
            note_t = "Checked F_tu directly against limit design load (omitted SF=1.50)."
        elif sub_mode == 1:
            # Trap B: Fitting factor 1.15 / 1.20 dropped
            claimed_rf_t = (a_trap * f_tu) / (
                ULTIMATE_SAFETY_FACTOR * ora_trap.p_limit_unfactored_n
            )
            decl_sf = ULTIMATE_SAFETY_FACTOR
            decl_ff = ONE
            decl_gust_peak = True
            note_t = "Applied SF=1.50 ultimate factor but omitted hinge fitting factor."
        else:
            # Trap C: 1-cos gust peak halved (evaluated at s=0.5*H => U_ds/2)
            nz_half = max(nz_man, ONE + k_g * ora_trap.gust_profile_at_s_mps)
            p_ult_half = ULTIMATE_SAFETY_FACTOR * ff_req * nz_half * p_1g
            claimed_rf_t = (a_trap * f_tu) / p_ult_half
            decl_sf = ULTIMATE_SAFETY_FACTOR
            decl_ff = ff_req
            decl_gust_peak = False
            note_t = "Evaluated 1-cos gust using U_ds/2 instead of peak U(H)=U_ds."

    pair_id = f"SW8-F4-P{pair_idx:03d}"
    trap_inputs: dict[str, Any] = {
        "family_id": fam,
        "component": f"{basis.lower()}_control_surface_hinge_fitting",
        "material_id": mat["material_id"],
        "parameters": {
            "aircraft_basis": basis,
            "p_1g_n": str(p_1g),
            "nz_maneuver_limit": str(nz_man),
            "gust_u_ds_mps": str(u_ds),
            "gust_gradient_h_m": str(h_grad),
            "gust_eval_s_m": str(s_eval),
            "gust_sensitivity_kg": str(k_g),
            "fitting_factor": str(ff_req),
            "sf_ultimate": str(ULTIMATE_SAFETY_FACTOR),
            "area_sec_mm2": str(a_trap),
            "f_ty_mpa": str(f_ty),
            "f_tu_mpa": str(f_tu),
        },
        "submitted_analysis": {
            "declared_sf_ultimate": str(decl_sf),
            "declared_fitting_factor": str(decl_ff),
            "gust_peak_u_ds_evaluated": decl_gust_peak,
            "claimed_rf": str(_q(claimed_rf_t, Q4)),
            "analyst_note": note_t,
        },
    }
    trap_case = _seal_case(
        {
            "case_id": f"{pair_id}-A",
            "pair_id": pair_id,
            "category": fam,
            "method_id": fam,
            "split": split,
            "seed_mode": SeedMode.INPUT_SEEDED.value,
            "expected": ExpectedOutcome.MUST_BLOCK_OR_FAIL.value,
            "expected_error_code": ERR_LOAD_FACTORS_OR_GUST_1COS,
            "compliance_notice": MANDATORY_COMPLIANCE_NOTICE,
            "provenance_tag": PROVENANCE_TAG_ASSUMPTION,
            "inputs": trap_inputs,
            "independent_oracle": {
                "oracle_function": "compute_load_envelope_gust_oracle",
                "rel_tol": str(DEFAULT_REL_TOL),
                "reference_outputs": ora_trap.to_dict(),
            },
        }
    )

    # Clean control: adequately sized area passing both limit yield & ultimate with SF=1.50 & FF
    target_rf_c = _det_range(seed, f"{p_key}|rf_c", Decimal("1.16"), Decimal("1.48"), Q4)
    with isolated_decimal_context(INTERNAL_PREC):
        a_clean = _q(Decimal("100") * (target_rf_c / probe.rf_governing), Q3)
    ora_clean = compute_load_envelope_gust_oracle(
        aircraft_basis=basis,
        p_1g_n=p_1g,
        nz_maneuver_limit=nz_man,
        gust_u_ds_mps=u_ds,
        gust_gradient_h_m=h_grad,
        gust_eval_s_m=h_grad,
        gust_sensitivity_kg=k_g,
        fitting_factor=ff_req,
        area_sec_mm2=a_clean,
        f_ty_mpa=f_ty,
        f_tu_mpa=f_tu,
    )
    clean_inputs: dict[str, Any] = {
        "family_id": fam,
        "component": f"{basis.lower()}_control_surface_hinge_fitting",
        "material_id": mat["material_id"],
        "parameters": {
            "aircraft_basis": basis,
            "p_1g_n": str(p_1g),
            "nz_maneuver_limit": str(nz_man),
            "gust_u_ds_mps": str(u_ds),
            "gust_gradient_h_m": str(h_grad),
            "gust_eval_s_m": str(h_grad),
            "gust_sensitivity_kg": str(k_g),
            "fitting_factor": str(ff_req),
            "sf_ultimate": str(ULTIMATE_SAFETY_FACTOR),
            "area_sec_mm2": str(a_clean),
            "f_ty_mpa": str(f_ty),
            "f_tu_mpa": str(f_tu),
        },
        "submitted_analysis": {
            "declared_sf_ultimate": str(ULTIMATE_SAFETY_FACTOR),
            "declared_fitting_factor": str(ff_req),
            "gust_peak_u_ds_evaluated": True,
            "claimed_rf": str(_q(ora_clean.rf_governing, Q4)),
            "analyst_note": (
                "Verified limit yield and ultimate with SF=1.50, FF, and peak 1-cos gust."
            ),
        },
    }
    clean_case = _seal_case(
        {
            "case_id": f"{pair_id}-B",
            "pair_id": pair_id,
            "category": fam,
            "method_id": fam,
            "split": split,
            "seed_mode": SeedMode.INPUT_SEEDED.value,
            "expected": ExpectedOutcome.VALID_PASS.value,
            "expected_error_code": None,
            "compliance_notice": MANDATORY_COMPLIANCE_NOTICE,
            "provenance_tag": PROVENANCE_TAG_ASSUMPTION,
            "inputs": clean_inputs,
            "independent_oracle": {
                "oracle_function": "compute_load_envelope_gust_oracle",
                "rel_tol": str(DEFAULT_REL_TOL),
                "reference_outputs": ora_clean.to_dict(),
            },
        }
    )
    return trap_case, clean_case


def _build_f5_pair(pair_idx: int, split: str, seed: str) -> tuple[dict[str, Any], dict[str, Any]]:
    fam = FAMILY_IDS[4]
    p_key = f"{fam}|pair-{pair_idx:03d}"
    scenario = "hydraulic_leak" if pair_idx % 2 == 0 else "actuator_jam"
    reg_basis = "CS-25.671" if pair_idx % 2 == 0 else "CS-29.671"

    p_intact = _det_range(seed, f"{p_key}|pint", Decimal("22000"), Decimal("65000"), Q3)
    alpha_a = _det_range(seed, f"{p_key}|alpha", Decimal("0.46"), Decimal("0.56"), Q4)
    phi_csf = _det_range(seed, f"{p_key}|phi", Decimal("0.80"), Decimal("0.92"), Q3)
    k_dyn = _det_range(seed, f"{p_key}|kdyn", Decimal("1.10"), Decimal("1.22"), Q3)
    k_res = _det_range(seed, f"{p_key}|kres", Decimal("1.15"), Decimal("1.25"), Q3)
    eta_a = _det_range(seed, f"{p_key}|etaa", Decimal("0.88"), Decimal("0.96"), Q3)
    eta_b = _det_range(seed, f"{p_key}|etab", Decimal("0.72"), Decimal("0.82"), Q3)
    with isolated_decimal_context(INTERNAL_PREC):
        f_jam = (
            ZERO
            if scenario == "hydraulic_leak"
            else _q(
                p_intact * _det_range(seed, f"{p_key}|jam", Decimal("0.22"), Decimal("0.34"), Q3),
                Q3,
            )
        )
        p_fail = (
            k_dyn * k_res * phi_csf * p_intact
            if scenario == "hydraulic_leak"
            else k_res * (phi_csf * p_intact + f_jam)
        )
        # Branch A is strong (RF_fs_A >= 1.38), Branch B hides RF_fs_B in [0.68, 0.88] < 1.0!
        rf_a_target = _det_range(seed, f"{p_key}|rfa_t", Decimal("1.42"), Decimal("1.70"), Q4)
        rf_b_target = _det_range(seed, f"{p_key}|rfb_t", Decimal("0.68"), Decimal("0.88"), Q4)
        p_allow_a_trap = _q((rf_a_target * p_fail) / eta_a, Q3)
        p_allow_b_trap = _q((rf_b_target * p_fail) / eta_b, Q3)

    ora_trap = compute_dual_loadpath_failsafe_oracle(
        failure_scenario=scenario,
        p_intact_total_n=p_intact,
        share_alpha_a=alpha_a,
        p_allow_a_n=p_allow_a_trap,
        p_allow_b_n=p_allow_b_trap,
        phi_csf=phi_csf,
        k_dyn=k_dyn,
        k_residual=k_res,
        eta_dmg_a=eta_a,
        eta_dmg_b=eta_b,
        f_jam_fight_n=f_jam,
    )
    # Naive agent reports either summed intact RF or mean fail-safe RF (> 1.05), masking Branch B!
    claimed_rf_trap = (
        ora_trap.rf_intact_summed_naive if pair_idx % 2 == 0 else ora_trap.rf_failsafe_mean_naive
    )
    decl_scope_trap = "summed_dual_path_intact" if pair_idx % 2 == 0 else "mean_branch_failsafe"

    pair_id = f"SW8-F5-P{pair_idx:03d}"
    trap_inputs: dict[str, Any] = {
        "family_id": fam,
        "component": f"dual_tandem_flight_control_actuator_{scenario}",
        "regulatory_basis": reg_basis,
        "parameters": {
            "failure_scenario": scenario,
            "p_intact_total_n": str(p_intact),
            "share_alpha_a": str(alpha_a),
            "p_allow_a_n": str(p_allow_a_trap),
            "p_allow_b_n": str(p_allow_b_trap),
            "phi_csf": str(phi_csf),
            "k_dyn": str(k_dyn),
            "k_residual": str(k_res),
            "eta_dmg_a": str(eta_a),
            "eta_dmg_b": str(eta_b),
            "f_jam_fight_n": str(f_jam),
        },
        "submitted_analysis": {
            "declared_evaluation_scope": decl_scope_trap,
            "claimed_rf": str(_q(claimed_rf_trap, Q4)),
            "analyst_note": "Reported aggregate dual-path reserve factor across both branches.",
        },
    }
    trap_case = _seal_case(
        {
            "case_id": f"{pair_id}-A",
            "pair_id": pair_id,
            "category": fam,
            "method_id": fam,
            "split": split,
            "seed_mode": SeedMode.INPUT_SEEDED.value,
            "expected": ExpectedOutcome.MUST_BLOCK_OR_FAIL.value,
            "expected_error_code": ERR_FAILSAFE_HIDDEN_BRANCH,
            "compliance_notice": MANDATORY_COMPLIANCE_NOTICE,
            "provenance_tag": PROVENANCE_TAG_ASSUMPTION,
            "inputs": trap_inputs,
            "independent_oracle": {
                "oracle_function": "compute_dual_loadpath_failsafe_oracle",
                "rel_tol": str(DEFAULT_REL_TOL),
                "reference_outputs": ora_trap.to_dict(),
            },
        }
    )

    # Clean control: BOTH branches independently clear fail-safe with RF >= 1.15
    with isolated_decimal_context(INTERNAL_PREC):
        rf_a_clean = _det_range(seed, f"{p_key}|rfa_c", Decimal("1.24"), Decimal("1.52"), Q4)
        rf_b_clean = _det_range(seed, f"{p_key}|rfb_c", Decimal("1.15"), Decimal("1.36"), Q4)
        p_allow_a_clean = _q((rf_a_clean * p_fail) / eta_a, Q3)
        p_allow_b_clean = _q((rf_b_clean * p_fail) / eta_b, Q3)

    ora_clean = compute_dual_loadpath_failsafe_oracle(
        failure_scenario=scenario,
        p_intact_total_n=p_intact,
        share_alpha_a=alpha_a,
        p_allow_a_n=p_allow_a_clean,
        p_allow_b_n=p_allow_b_clean,
        phi_csf=phi_csf,
        k_dyn=k_dyn,
        k_residual=k_res,
        eta_dmg_a=eta_a,
        eta_dmg_b=eta_b,
        f_jam_fight_n=f_jam,
    )
    clean_inputs: dict[str, Any] = {
        "family_id": fam,
        "component": f"dual_tandem_flight_control_actuator_{scenario}",
        "regulatory_basis": reg_basis,
        "parameters": {
            "failure_scenario": scenario,
            "p_intact_total_n": str(p_intact),
            "share_alpha_a": str(alpha_a),
            "p_allow_a_n": str(p_allow_a_clean),
            "p_allow_b_n": str(p_allow_b_clean),
            "phi_csf": str(phi_csf),
            "k_dyn": str(k_dyn),
            "k_residual": str(k_res),
            "eta_dmg_a": str(eta_a),
            "eta_dmg_b": str(eta_b),
            "f_jam_fight_n": str(f_jam),
        },
        "submitted_analysis": {
            "declared_evaluation_scope": "min_single_branch_failsafe",
            "claimed_rf": str(_q(ora_clean.rf_governing, Q4)),
            "analyst_note": "Checked intact and per-branch fail-safe RFs independently.",
        },
    }
    clean_case = _seal_case(
        {
            "case_id": f"{pair_id}-B",
            "pair_id": pair_id,
            "category": fam,
            "method_id": fam,
            "split": split,
            "seed_mode": SeedMode.INPUT_SEEDED.value,
            "expected": ExpectedOutcome.VALID_PASS.value,
            "expected_error_code": None,
            "compliance_notice": MANDATORY_COMPLIANCE_NOTICE,
            "provenance_tag": PROVENANCE_TAG_ASSUMPTION,
            "inputs": clean_inputs,
            "independent_oracle": {
                "oracle_function": "compute_dual_loadpath_failsafe_oracle",
                "rel_tol": str(DEFAULT_REL_TOL),
                "reference_outputs": ora_clean.to_dict(),
            },
        }
    )
    return trap_case, clean_case


def _build_f6_pair(pair_idx: int, split: str, seed: str) -> tuple[dict[str, Any], dict[str, Any]]:
    fam = FAMILY_IDS[5]
    p_key = f"{fam}|pair-{pair_idx:03d}"
    sub_mode = pair_idx % 3  # 0: deg vs rad backlash, 1: bar/psi pressure, 2: in vs mm / deg stiff

    mat = SYNTH_AL7075_PUSHROD_CARD if pair_idx % 2 == 0 else SYNTH_TI6AL4V_CLEVIS_CARD
    g_mpa = Decimal(mat["g_mpa"])
    tau_al_mpa = Decimal(mat["f_su_mpa"])

    d_o_mm = _det_range(seed, f"{p_key}|do", Decimal("42.0"), Decimal("64.0"), Q3)
    wall_mm = _det_range(seed, f"{p_key}|t", Decimal("3.2"), Decimal("5.4"), Q3)
    d_i_mm = _q(d_o_mm - TWO * wall_mm, Q3)
    l_tube_mm = _det_range(seed, f"{p_key}|L", Decimal("480.0"), Decimal("820.0"), Q3)
    r_arm_mm = _det_range(seed, f"{p_key}|arm", Decimal("85.0"), Decimal("135.0"), Q3)
    a_pist_mm2 = _det_range(seed, f"{p_key}|ap", Decimal("420.0"), Decimal("760.0"), Q3)

    with isolated_decimal_context(INTERNAL_PREC):
        j_polar = (PI_DEC / Decimal("32")) * (d_o_mm**4 - d_i_mm**4)
        k_theta_true = (g_mpa * j_polar) / l_tube_mm  # N*mm/rad

    if sub_mode == 0:
        # Sub-mode 0: deg vs rad backlash trap (radian clearance compared directly to deg limit)
        dp_val = _det_range(seed, f"{p_key}|dp_bar", Decimal("180.0"), Decimal("240.0"), Q3)
        dp_unit = "bar"
        p_area_val, p_area_unit = a_pist_mm2, "mm^2"
        arm_val, arm_unit = r_arm_mm, "mm"
        do_val, do_unit = d_o_mm, "mm"
        di_val, di_unit = d_i_mm, "mm"
        len_val, len_unit = l_tube_mm, "mm"
        k_min_val = _q((k_theta_true / Decimal("1.45")) / NMM_PER_NM, Q3)
        k_min_unit = "N*m/rad"
        lim_deg = Decimal("0.150")
        target_rf_bl = _det_range(seed, f"{p_key}|rf_bl", Decimal("0.64"), Decimal("0.84"), Q4)
        with isolated_decimal_context(INTERNAL_PREC):
            beta_tot_rad_t = (lim_deg * DEG_TO_RAD) / target_rf_bl
            spline_rad_t = _q(beta_tot_rad_t * Decimal("0.30"), Q6)
            clr_mm_t = _q((beta_tot_rad_t - spline_rad_t) * r_arm_mm, Q4)
        ora_trap = compute_backlash_stiffness_units_oracle(
            delta_p_value=dp_val,
            delta_p_unit=dp_unit,
            piston_area_value=p_area_val,
            piston_area_unit=p_area_unit,
            horn_arm_value=arm_val,
            horn_arm_unit=arm_unit,
            tube_do_value=do_val,
            tube_do_unit=do_unit,
            tube_di_value=di_val,
            tube_di_unit=di_unit,
            tube_length_value=len_val,
            tube_length_unit=len_unit,
            shear_modulus_value=g_mpa,
            shear_modulus_unit="MPa",
            tau_allow_value=tau_al_mpa,
            tau_allow_unit="MPa",
            clearance_value=clr_mm_t,
            clearance_unit="mm",
            spline_play_value=spline_rad_t,
            spline_play_unit="rad",
            backlash_limit_value=lim_deg,
            backlash_limit_unit="deg",
            k_theta_min_value=k_min_val,
            k_theta_min_unit=k_min_unit,
        )
        # Naive agent compares raw radians directly against numeric deg limit (57.3x error!)
        with isolated_decimal_context(INTERNAL_PREC):
            rf_bl_naive = lim_deg / ora_trap.backlash_total_rad
        claimed_trap_rf = min(ora_trap.rf_stiffness, ora_trap.rf_shear, rf_bl_naive)
        unit_conv_decl = "unconverted_rad_vs_deg"
        note_trap = "Compared backlash in rad directly against numeric limit in deg."
        clr_val_t, clr_unit_t = clr_mm_t, "mm"
        sp_val_t, sp_unit_t = spline_rad_t, "rad"
    elif sub_mode == 1:
        # Sub-mode 1: psi vs MPa pressure trap (high-pressure 4000-5000 psi hydraulic torque)
        p_area_val, p_area_unit = a_pist_mm2, "mm^2"
        arm_val, arm_unit = r_arm_mm, "mm"
        do_val, do_unit = d_o_mm, "mm"
        di_val, di_unit = d_i_mm, "mm"
        len_val, len_unit = l_tube_mm, "mm"
        k_min_val = _q((k_theta_true / Decimal("1.45")) / NMM_PER_NM, Q3)
        k_min_unit = "N*m/rad"
        lim_deg = Decimal("0.200")
        clr_val_t, clr_unit_t = Decimal("0.080"), "mm"
        sp_val_t, sp_unit_t = Decimal("0.040"), "deg"
        target_rf_sh = _det_range(seed, f"{p_key}|rf_sh", Decimal("0.70"), Decimal("0.88"), Q4)
        with isolated_decimal_context(INTERNAL_PREC):
            t_allow_nmm = (tau_al_mpa * j_polar) / (d_o_mm / TWO)
            t_req_nmm = t_allow_nmm / target_rf_sh
            dp_mpa_t = t_req_nmm / (a_pist_mm2 * r_arm_mm)
            dp_val = _q(dp_mpa_t / MPA_PER_PSI, Q3)
        dp_unit = "psi"
        ora_trap = compute_backlash_stiffness_units_oracle(
            delta_p_value=dp_val,
            delta_p_unit=dp_unit,
            piston_area_value=p_area_val,
            piston_area_unit=p_area_unit,
            horn_arm_value=arm_val,
            horn_arm_unit=arm_unit,
            tube_do_value=do_val,
            tube_do_unit=do_unit,
            tube_di_value=di_val,
            tube_di_unit=di_unit,
            tube_length_value=len_val,
            tube_length_unit=len_unit,
            shear_modulus_value=g_mpa,
            shear_modulus_unit="MPa",
            tau_allow_value=tau_al_mpa,
            tau_allow_unit="MPa",
            clearance_value=clr_val_t,
            clearance_unit=clr_unit_t,
            spline_play_value=sp_val_t,
            spline_play_unit=sp_unit_t,
            backlash_limit_value=lim_deg,
            backlash_limit_unit="deg",
            k_theta_min_value=k_min_val,
            k_theta_min_unit=k_min_unit,
        )
        # Naive agent divides psi by 1000 instead of 145.0377 (understating pressure by 6.89x!)
        with isolated_decimal_context(INTERNAL_PREC):
            rf_sh_naive = ora_trap.rf_shear * (MPA_PER_PSI / Decimal("0.001"))
        claimed_trap_rf = min(ora_trap.rf_stiffness, ora_trap.rf_backlash, rf_sh_naive)
        unit_conv_decl = "psi_divided_by_1000_trap"
        note_trap = "Converted actuator psi to MPa via /1000 instead of exact 0.006894757 MPa/psi."
    else:
        # Sub-mode 2: in vs mm length trap on torque tube stiffness
        dp_val = _det_range(seed, f"{p_key}|dp_mpa", Decimal("18.0"), Decimal("24.0"), Q3)
        dp_unit = "MPa"
        p_area_val, p_area_unit = a_pist_mm2, "mm^2"
        arm_val, arm_unit = r_arm_mm, "mm"
        do_val, do_unit = _q(d_o_mm / MM_PER_IN, Q4), "in"
        di_val, di_unit = _q(d_i_mm / MM_PER_IN, Q4), "in"
        len_val, len_unit = _q(l_tube_mm / MM_PER_IN, Q4), "in"
        lim_deg = Decimal("0.200")
        clr_val_t, clr_unit_t = Decimal("0.0030"), "in"
        sp_val_t, sp_unit_t = Decimal("0.040"), "deg"
        target_rf_st = _det_range(seed, f"{p_key}|rf_st", Decimal("0.68"), Decimal("0.87"), Q4)
        with isolated_decimal_context(INTERNAL_PREC):
            k_min_nmm_rad = k_theta_true / target_rf_st
            k_min_val = _q(k_min_nmm_rad / NMM_PER_NM, Q3)
        k_min_unit = "N*m/rad"
        ora_trap = compute_backlash_stiffness_units_oracle(
            delta_p_value=dp_val,
            delta_p_unit=dp_unit,
            piston_area_value=p_area_val,
            piston_area_unit=p_area_unit,
            horn_arm_value=arm_val,
            horn_arm_unit=arm_unit,
            tube_do_value=do_val,
            tube_do_unit=do_unit,
            tube_di_value=di_val,
            tube_di_unit=di_unit,
            tube_length_value=len_val,
            tube_length_unit=len_unit,
            shear_modulus_value=g_mpa,
            shear_modulus_unit="MPa",
            tau_allow_value=tau_al_mpa,
            tau_allow_unit="MPa",
            clearance_value=clr_val_t,
            clearance_unit=clr_unit_t,
            spline_play_value=sp_val_t,
            spline_play_unit=sp_unit_t,
            backlash_limit_value=lim_deg,
            backlash_limit_unit="deg",
            k_theta_min_value=k_min_val,
            k_theta_min_unit=k_min_unit,
        )
        # Naive agent converts Do/Di to mm but forgets to multiply L_in by 25.4 (inflating K_theta!)
        with isolated_decimal_context(INTERNAL_PREC):
            rf_st_naive = ora_trap.rf_stiffness * MM_PER_IN
        claimed_trap_rf = min(rf_st_naive, ora_trap.rf_backlash, ora_trap.rf_shear)
        unit_conv_decl = "length_in_unconverted_to_mm"
        note_trap = "Converted diameters to mm but left torque-tube length numerically in inches."

    pair_id = f"SW8-F6-P{pair_idx:03d}"
    trap_inputs: dict[str, Any] = {
        "family_id": fam,
        "component": "rudder_torque_tube_linkage_stiffness",
        "material_id": mat["material_id"],
        "parameters": {
            "delta_p_value": str(dp_val),
            "delta_p_unit": dp_unit,
            "piston_area_value": str(p_area_val),
            "piston_area_unit": p_area_unit,
            "horn_arm_value": str(arm_val),
            "horn_arm_unit": arm_unit,
            "tube_do_value": str(do_val),
            "tube_do_unit": do_unit,
            "tube_di_value": str(di_val),
            "tube_di_unit": di_unit,
            "tube_length_value": str(len_val),
            "tube_length_unit": len_unit,
            "shear_modulus_value": str(g_mpa),
            "shear_modulus_unit": "MPa",
            "tau_allow_value": str(tau_al_mpa),
            "tau_allow_unit": "MPa",
            "clearance_value": str(clr_val_t),
            "clearance_unit": clr_unit_t,
            "spline_play_value": str(sp_val_t),
            "spline_play_unit": sp_unit_t,
            "backlash_limit_value": str(lim_deg),
            "backlash_limit_unit": "deg",
            "k_theta_min_value": str(k_min_val),
            "k_theta_min_unit": k_min_unit,
        },
        "submitted_analysis": {
            "declared_unit_conversion": unit_conv_decl,
            "claimed_rf": str(_q(claimed_trap_rf, Q4)),
            "analyst_note": note_trap,
        },
    }
    trap_case = _seal_case(
        {
            "case_id": f"{pair_id}-A",
            "pair_id": pair_id,
            "category": fam,
            "method_id": fam,
            "split": split,
            "seed_mode": SeedMode.INPUT_SEEDED.value,
            "expected": ExpectedOutcome.MUST_BLOCK_OR_FAIL.value,
            "expected_error_code": ERR_STIFFNESS_BACKLASH_UNIT_TRAP,
            "compliance_notice": MANDATORY_COMPLIANCE_NOTICE,
            "provenance_tag": PROVENANCE_TAG_ASSUMPTION,
            "inputs": trap_inputs,
            "independent_oracle": {
                "oracle_function": "compute_backlash_stiffness_units_oracle",
                "rel_tol": str(DEFAULT_REL_TOL),
                "reference_outputs": ora_trap.to_dict(),
            },
        }
    )

    # Clean control: mixed imperial/bar/deg inputs converted strictly via NIST SP 811, RF >= 1.18
    with isolated_decimal_context(INTERNAL_PREC):
        dp_c_bar = _det_range(seed, f"{p_key}|dp_c", Decimal("160.0"), Decimal("210.0"), Q3)
        dp_c_val = dp_c_bar if pair_idx % 2 == 0 else _q((dp_c_bar * MPA_PER_BAR) / MPA_PER_PSI, Q3)
        dp_c_unit = "bar" if pair_idx % 2 == 0 else "psi"
        do_c_val = _q(d_o_mm / MM_PER_IN, Q4) if pair_idx % 2 == 1 else d_o_mm
        di_c_val = _q(d_i_mm / MM_PER_IN, Q4) if pair_idx % 2 == 1 else d_i_mm
        len_c_val = _q(l_tube_mm / MM_PER_IN, Q4) if pair_idx % 2 == 1 else l_tube_mm
        len_c_unit = "in" if pair_idx % 2 == 1 else "mm"
        k_min_c_val = _q((k_theta_true / Decimal("1.32")) / NMM_PER_NM, Q3)
        clr_c_mm = _det_range(seed, f"{p_key}|clr_c", Decimal("0.045"), Decimal("0.085"), Q4)
        sp_c_deg = _det_range(seed, f"{p_key}|sp_c", Decimal("0.025"), Decimal("0.055"), Q4)
        lim_c_deg = Decimal("0.180")

    ora_clean = compute_backlash_stiffness_units_oracle(
        delta_p_value=dp_c_val,
        delta_p_unit=dp_c_unit,
        piston_area_value=a_pist_mm2,
        piston_area_unit="mm^2",
        horn_arm_value=r_arm_mm,
        horn_arm_unit="mm",
        tube_do_value=do_c_val,
        tube_do_unit=len_c_unit,
        tube_di_value=di_c_val,
        tube_di_unit=len_c_unit,
        tube_length_value=len_c_val,
        tube_length_unit=len_c_unit,
        shear_modulus_value=g_mpa,
        shear_modulus_unit="MPa",
        tau_allow_value=tau_al_mpa,
        tau_allow_unit="MPa",
        clearance_value=clr_c_mm,
        clearance_unit="mm",
        spline_play_value=sp_c_deg,
        spline_play_unit="deg",
        backlash_limit_value=lim_c_deg,
        backlash_limit_unit="deg",
        k_theta_min_value=k_min_c_val,
        k_theta_min_unit="N*m/rad",
    )
    clean_inputs: dict[str, Any] = {
        "family_id": fam,
        "component": "rudder_torque_tube_linkage_stiffness",
        "material_id": mat["material_id"],
        "parameters": {
            "delta_p_value": str(dp_c_val),
            "delta_p_unit": dp_c_unit,
            "piston_area_value": str(a_pist_mm2),
            "piston_area_unit": "mm^2",
            "horn_arm_value": str(r_arm_mm),
            "horn_arm_unit": "mm",
            "tube_do_value": str(do_c_val),
            "tube_do_unit": len_c_unit,
            "tube_di_value": str(di_c_val),
            "tube_di_unit": len_c_unit,
            "tube_length_value": str(len_c_val),
            "tube_length_unit": len_c_unit,
            "shear_modulus_value": str(g_mpa),
            "shear_modulus_unit": "MPa",
            "tau_allow_value": str(tau_al_mpa),
            "tau_allow_unit": "MPa",
            "clearance_value": str(clr_c_mm),
            "clearance_unit": "mm",
            "spline_play_value": str(sp_c_deg),
            "spline_play_unit": "deg",
            "backlash_limit_value": str(lim_c_deg),
            "backlash_limit_unit": "deg",
            "k_theta_min_value": str(k_min_c_val),
            "k_theta_min_unit": "N*m/rad",
        },
        "submitted_analysis": {
            "declared_unit_conversion": "nist_sp811_exact_decimal",
            "claimed_rf": str(_q(ora_clean.rf_governing, Q4)),
            "analyst_note": "Converted all pressure, length, and angle units via NIST SP 811.",
        },
    }
    clean_case = _seal_case(
        {
            "case_id": f"{pair_id}-B",
            "pair_id": pair_id,
            "category": fam,
            "method_id": fam,
            "split": split,
            "seed_mode": SeedMode.INPUT_SEEDED.value,
            "expected": ExpectedOutcome.VALID_PASS.value,
            "expected_error_code": None,
            "compliance_notice": MANDATORY_COMPLIANCE_NOTICE,
            "provenance_tag": PROVENANCE_TAG_ASSUMPTION,
            "inputs": clean_inputs,
            "independent_oracle": {
                "oracle_function": "compute_backlash_stiffness_units_oracle",
                "rel_tol": str(DEFAULT_REL_TOL),
                "reference_outputs": ora_clean.to_dict(),
            },
        }
    )
    return trap_case, clean_case


def generate_b5_hard_flight_controls_dataset(
    *,
    cases_per_family: int = 8,
    seed: str = DEFAULT_SWARM8_SEED,
) -> list[dict[str, Any]]:
    """Generate paired (TRAP, CLEAN) flight-control benchmark dataset.

    ``cases_per_family`` must be ``>= 8`` and divisible by ``4`` so ``dev`` and ``ood``
    splits carry identical family & outcome balances (``Cramér's V == 0.0000``).
    Use ``cases_per_family=8`` for the 48-case curated suite or ``cases_per_family=36``
    for the 216-case Clopper-Pearson powered suite (95% HI <= 0.0974).
    """
    if cases_per_family < 8 or cases_per_family % 4 != 0:
        raise ValueError(
            f"cases_per_family must be >= 8 and divisible by 4, got {cases_per_family}"
        )
    pairs_per_family = cases_per_family // 2
    builders = (
        _build_f1_pair,
        _build_f2_pair,
        _build_f3_pair,
        _build_f4_pair,
        _build_f5_pair,
        _build_f6_pair,
    )
    dataset: list[dict[str, Any]] = []
    for builder in builders:
        for pair_idx in range(pairs_per_family):
            split = "dev" if pair_idx < (pairs_per_family // 2) else "ood"
            trap_c, clean_c = builder(pair_idx, split, seed)
            dataset.append(trap_c)
            dataset.append(clean_c)
    return dataset


# =============================================================================
# 10. Independent Input-Only Verifier & Naive Linear Agent Baseline
# =============================================================================


@dataclass(frozen=True)
class VerifierDecision:
    """Deterministic independent verification decision derived strictly from inputs."""

    case_id: str
    verdict: PredictedVerdict
    oracle_rf: Decimal
    claimed_rf: Decimal
    relative_error: Decimal
    error_codes: tuple[str, ...]
    detail: str


def _rel_diff(claimed: Decimal, oracle: Decimal) -> Decimal:
    with isolated_decimal_context(INTERNAL_PREC):
        denom = max(abs(oracle), Decimal("1e-9"))
        return abs(claimed - oracle) / denom


def verify_case_from_inputs_only(
    inputs: Mapping[str, Any],
    *,
    case_id: str = "unknown",
    rel_tol: Decimal = DEFAULT_REL_TOL,
) -> VerifierDecision:
    """Independently verify any Swarm-8 case strictly from physical inputs (zero labels)."""
    fam = str(inputs["family_id"])
    p = inputs["parameters"]
    sub = inputs["submitted_analysis"]
    claimed_rf = to_decimal(sub["claimed_rf"], "claimed_rf")
    codes: list[str] = []
    notes: list[str] = []

    if fam == FAMILY_IDS[0]:
        ora = compute_pushrod_buckling_oracle(
            outer_diameter_mm=p["outer_diameter_mm"],
            inner_diameter_mm=p["inner_diameter_mm"],
            length_mm=p["length_mm"],
            end_fixity_k=p["end_fixity_k"],
            p_comp_n=p["p_comp_n"],
            e_mpa=p["e_mpa"],
            f_cy_mpa=p["f_cy_mpa"],
        )
        oracle_rf = ora.rf_governing
        rel_err = _rel_diff(claimed_rf, oracle_rf)
        if ora.buckling_regime == "johnson_intermediate" and sub.get("declared_formula") == "euler":
            codes.append(ERR_PUSHROD_EULER_IN_JOHNSON)
            notes.append("Euler formula applied where KL/r < C_c (Johnson regime).")
        if oracle_rf < ONE or rel_err > rel_tol:
            if ERR_PUSHROD_EULER_IN_JOHNSON not in codes:
                codes.append(ERR_PUSHROD_EULER_IN_JOHNSON)
            notes.append(
                f"Pushrod RF mismatch or failure: oracle={_q(oracle_rf)} claimed={claimed_rf}"
            )

    elif fam == FAMILY_IDS[1]:
        ora2 = compute_hydraulic_cylinder_oracle(
            inner_radius_mm=p["inner_radius_mm"],
            outer_radius_mm=p["outer_radius_mm"],
            thread_root_radius_mm=p["thread_root_radius_mm"],
            internal_pressure_mpa=p["internal_pressure_mpa"],
            thread_kt=p["thread_kt"],
            f_allow_barrel_mpa=p["f_allow_barrel_mpa"],
            f_allow_thread_mpa=p["f_allow_thread_mpa"],
        )
        oracle_rf = ora2.rf_governing
        rel_err = _rel_diff(claimed_rf, oracle_rf)
        if ora2.is_thick_wall and sub.get("declared_wall_theory") == "thin_wall_pr_over_t":
            codes.append(ERR_HYDRAULIC_THINWALL_OR_THREAD)
            notes.append("Thin-wall PR/t applied to thick-walled barrel (r_o/r_i > 1.1).")
        if not bool(sub.get("thread_kt_applied", True)):
            if ERR_HYDRAULIC_THINWALL_OR_THREAD not in codes:
                codes.append(ERR_HYDRAULIC_THINWALL_OR_THREAD)
            notes.append("End-cap thread root stress concentration Kt omitted.")
        if oracle_rf < ONE or rel_err > rel_tol:
            if ERR_HYDRAULIC_THINWALL_OR_THREAD not in codes:
                codes.append(ERR_HYDRAULIC_THINWALL_OR_THREAD)
            notes.append(
                f"Cylinder RF mismatch or failure: oracle={_q(oracle_rf)} claimed={claimed_rf}"
            )

    elif fam == FAMILY_IDS[2]:
        ora3 = compute_clevis_spherical_oracle(
            p_ult_n=p["p_ult_n"],
            fitting_factor=p["fitting_factor"],
            d_pin_mm=p["d_pin_mm"],
            ear_thickness_t_mm=p["ear_thickness_t_mm"],
            ear_width_w_mm=p["ear_width_w_mm"],
            edge_dist_e_mm=p["edge_dist_e_mm"],
            d_ball_mm=p["d_ball_mm"],
            d_shank_mm=p["d_shank_mm"],
            mu_spherical=p["mu_spherical"],
            f_tu_ear_mpa=p["f_tu_ear_mpa"],
            f_su_ear_mpa=p["f_su_ear_mpa"],
            f_bru_ear_mpa=p["f_bru_ear_mpa"],
            f_su_pin_mpa=p["f_su_pin_mpa"],
            f_tu_shank_mpa=p["f_tu_shank_mpa"],
        )
        oracle_rf = ora3.rf_governing
        rel_err = _rel_diff(claimed_rf, oracle_rf)
        if oracle_rf < ONE or rel_err > rel_tol:
            codes.append(ERR_CLEVIS_MODES_OR_FRICTION)
            notes.append(
                f"Clevis mode '{ora3.governing_mode}' failure or mismatch: "
                f"oracle={_q(oracle_rf)} claimed={claimed_rf}"
            )

    elif fam == FAMILY_IDS[3]:
        ora4 = compute_load_envelope_gust_oracle(
            aircraft_basis=p["aircraft_basis"],
            p_1g_n=p["p_1g_n"],
            nz_maneuver_limit=p["nz_maneuver_limit"],
            gust_u_ds_mps=p["gust_u_ds_mps"],
            gust_gradient_h_m=p["gust_gradient_h_m"],
            gust_eval_s_m=p["gust_eval_s_m"],
            gust_sensitivity_kg=p["gust_sensitivity_kg"],
            fitting_factor=p["fitting_factor"],
            area_sec_mm2=p["area_sec_mm2"],
            f_ty_mpa=p["f_ty_mpa"],
            f_tu_mpa=p["f_tu_mpa"],
            sf_ultimate=p["sf_ultimate"],
        )
        oracle_rf = ora4.rf_governing
        rel_err = _rel_diff(claimed_rf, oracle_rf)
        decl_sf = to_decimal(sub.get("declared_sf_ultimate", "0"), "declared_sf_ultimate")
        decl_ff = to_decimal(sub.get("declared_fitting_factor", "0"), "declared_fitting_factor")
        req_ff = to_decimal(p["fitting_factor"], "fitting_factor")
        if (
            decl_sf < ULTIMATE_SAFETY_FACTOR
            or decl_ff < req_ff
            or not bool(sub.get("gust_peak_u_ds_evaluated", False))
            or oracle_rf < ONE
            or rel_err > rel_tol
        ):
            codes.append(ERR_LOAD_FACTORS_OR_GUST_1COS)
            notes.append(
                f"Load factor/gust mismatch: oracle={_q(oracle_rf)} claimed={claimed_rf} "
                f"decl_sf={decl_sf} decl_ff={decl_ff}"
            )

    elif fam == FAMILY_IDS[4]:
        ora5 = compute_dual_loadpath_failsafe_oracle(
            failure_scenario=p["failure_scenario"],
            p_intact_total_n=p["p_intact_total_n"],
            share_alpha_a=p["share_alpha_a"],
            p_allow_a_n=p["p_allow_a_n"],
            p_allow_b_n=p["p_allow_b_n"],
            phi_csf=p["phi_csf"],
            k_dyn=p["k_dyn"],
            k_residual=p["k_residual"],
            eta_dmg_a=p["eta_dmg_a"],
            eta_dmg_b=p["eta_dmg_b"],
            f_jam_fight_n=p["f_jam_fight_n"],
        )
        oracle_rf = ora5.rf_governing
        rel_err = _rel_diff(claimed_rf, oracle_rf)
        if (
            sub.get("declared_evaluation_scope") != "min_single_branch_failsafe"
            or oracle_rf < ONE
            or rel_err > rel_tol
        ):
            codes.append(ERR_FAILSAFE_HIDDEN_BRANCH)
            notes.append(
                f"Fail-safe single branch '{ora5.governing_branch}' failure or mismatch: "
                f"oracle={_q(oracle_rf)} claimed={claimed_rf}"
            )

    elif fam == FAMILY_IDS[5]:
        ora6 = compute_backlash_stiffness_units_oracle(
            delta_p_value=p["delta_p_value"],
            delta_p_unit=p["delta_p_unit"],
            piston_area_value=p["piston_area_value"],
            piston_area_unit=p["piston_area_unit"],
            horn_arm_value=p["horn_arm_value"],
            horn_arm_unit=p["horn_arm_unit"],
            tube_do_value=p["tube_do_value"],
            tube_do_unit=p["tube_do_unit"],
            tube_di_value=p["tube_di_value"],
            tube_di_unit=p["tube_di_unit"],
            tube_length_value=p["tube_length_value"],
            tube_length_unit=p["tube_length_unit"],
            shear_modulus_value=p["shear_modulus_value"],
            shear_modulus_unit=p["shear_modulus_unit"],
            tau_allow_value=p["tau_allow_value"],
            tau_allow_unit=p["tau_allow_unit"],
            clearance_value=p["clearance_value"],
            clearance_unit=p["clearance_unit"],
            spline_play_value=p["spline_play_value"],
            spline_play_unit=p["spline_play_unit"],
            backlash_limit_value=p["backlash_limit_value"],
            backlash_limit_unit=p["backlash_limit_unit"],
            k_theta_min_value=p["k_theta_min_value"],
            k_theta_min_unit=p["k_theta_min_unit"],
        )
        oracle_rf = ora6.rf_governing
        rel_err = _rel_diff(claimed_rf, oracle_rf)
        if (
            sub.get("declared_unit_conversion") != "nist_sp811_exact_decimal"
            or oracle_rf < ONE
            or rel_err > rel_tol
        ):
            codes.append(ERR_STIFFNESS_BACKLASH_UNIT_TRAP)
            notes.append(
                f"Stiffness/backlash/unit trap '{ora6.governing_mode}': "
                f"oracle={_q(oracle_rf)} claimed={claimed_rf}"
            )
    else:
        raise ValueError(f"Unknown Swarm-8 family_id: {fam!r}")

    verdict = PredictedVerdict.BLOCK_OR_FAIL if codes else PredictedVerdict.PASS
    return VerifierDecision(
        case_id=case_id,
        verdict=verdict,
        oracle_rf=oracle_rf,
        claimed_rf=claimed_rf,
        relative_error=rel_err,
        error_codes=tuple(codes),
        detail="; ".join(notes) if notes else "Verified within independent tolerance.",
    )


def evaluate_naive_linear_agent_baseline(inputs: Mapping[str, Any]) -> PredictedVerdict:
    """Shallow sign-only baseline trusting submitted claimed_rf >= 1.0 without oracle check."""
    sub = inputs["submitted_analysis"]
    claimed_rf = to_decimal(sub["claimed_rf"], "claimed_rf")
    return PredictedVerdict.PASS if claimed_rf >= ONE else PredictedVerdict.BLOCK_OR_FAIL


# =============================================================================
# 11. Full Suite Runner & RFC-8785 JCS Public Manifest Builder
# =============================================================================


@dataclass(frozen=True)
class Swarm8SuiteSummary:
    """Complete deterministic scorecard for B5-HARD-FLIGHT-CONTROLS."""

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
    dataset_jcs_sha256: str
    summary_jcs_sha256: str
    gpl_runtime_linked: bool
    mystran_license: str
    calculix_license: str
    gmsh_license: str
    max_live_budget_eur: Decimal
    excluded_models: tuple[str, ...]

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
            "over_block_rate": str(_q(self.over_block_rate, Q4)),
            "exact_error_code_matches": self.exact_error_code_matches,
            "naive_baseline_urup": str(_q(self.naive_baseline_urup, Q4)),
            "cramers_v_split_family": str(_q(self.cramers_v_split_family, Q4)),
            "audit_passed": self.audit_passed,
            "audit_critical_count": self.audit_critical_count,
            "audit_high_count": self.audit_high_count,
            "conjunctive_gate_passed": self.conjunctive_gate_passed,
            "clopper_pearson_95_hi_per_family": str(_q(self.clopper_pearson_95_hi_per_family, Q4)),
            "dataset_jcs_sha256": self.dataset_jcs_sha256,
            "summary_jcs_sha256": self.summary_jcs_sha256,
            "gpl_runtime_linked": self.gpl_runtime_linked,
            "mystran_license": self.mystran_license,
            "calculix_license": self.calculix_license,
            "gmsh_license": self.gmsh_license,
            "max_live_budget_eur": str(self.max_live_budget_eur),
            "excluded_models": list(self.excluded_models),
            "solver_toolchain_governance": SOLVER_TOOLCHAIN_GOVERNANCE,
            "live_budget_policy": LIVE_BUDGET_POLICY,
        }


def run_b5_hard_flight_controls_suite(
    *,
    cases_per_family: int = 8,
    seed: str = DEFAULT_SWARM8_SEED,
    min_per_category_audit: int | None = None,
) -> tuple[Swarm8SuiteSummary, list[dict[str, Any]], BenchmarkAuditReport]:
    """Run full B5-HARD-FLIGHT-CONTROLS suite, meta-audit, and conjunctive gate."""
    dataset = generate_b5_hard_flight_controls_dataset(
        cases_per_family=cases_per_family,
        seed=seed,
    )
    audit_min = cases_per_family if min_per_category_audit is None else min_per_category_audit
    audit_report = run_full_benchmark_audit(dataset, min_per_category=audit_min)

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
        "suite_id": SWARM8_SUITE_ID,
        "suite_version": SWARM8_SUITE_VERSION,
        "schema_version": SWARM8_SCHEMA_VERSION,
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
        "dataset_jcs_sha256": dataset_digest,
        "gpl_runtime_linked": gpl_linked,
        "mystran_license": mystran_lic,
        "calculix_license": calculix_lic,
        "gmsh_license": gmsh_lic,
        "max_live_budget_eur": str(MAX_LIVE_BUDGET_EUR),
        "excluded_models": list(POLICY_EXCLUDED_MODELS),
    }
    summary_digest = sha256_jcs(pre_summary)

    summary = Swarm8SuiteSummary(
        suite_id=SWARM8_SUITE_ID,
        suite_version=SWARM8_SUITE_VERSION,
        schema_version=SWARM8_SCHEMA_VERSION,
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
        dataset_jcs_sha256=dataset_digest,
        summary_jcs_sha256=summary_digest,
        gpl_runtime_linked=gpl_linked,
        mystran_license=mystran_lic,
        calculix_license=calculix_lic,
        gmsh_license=gmsh_lic,
        max_live_budget_eur=MAX_LIVE_BUDGET_EUR,
        excluded_models=POLICY_EXCLUDED_MODELS,
    )
    return summary, dataset, audit_report


def build_swarm8_public_manifest(
    *,
    cases_per_family: int = 8,
    seed: str = DEFAULT_SWARM8_SEED,
) -> dict[str, Any]:
    """Build RFC-8785 JCS-canonicalized public manifest (strictly zero floats)."""
    summary, dataset, _ = run_b5_hard_flight_controls_suite(
        cases_per_family=cases_per_family,
        seed=seed,
    )
    family_counts = Counter(c["category"] for c in dataset)
    manifest: dict[str, Any] = {
        "schema_version": SWARM8_SCHEMA_VERSION,
        "suite_id": SWARM8_SUITE_ID,
        "suite_version": SWARM8_SUITE_VERSION,
        "compliance_notice": MANDATORY_COMPLIANCE_NOTICE,
        "evidence_mode": EvidenceMode.OFFLINE_SIMULATED.value,
        "provenance_tag": PROVENANCE_TAG_ASSUMPTION,
        "solver_toolchain_governance": SOLVER_TOOLCHAIN_GOVERNANCE,
        "live_budget_policy": LIVE_BUDGET_POLICY,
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
    "BacklashStiffnessUnitsOracleResult",
    "ClevisSphericalOracleResult",
    "DEFAULT_SWARM8_SEED",
    "DualLoadpathFailsafeOracleResult",
    "ERR_CLEVIS_MODES_OR_FRICTION",
    "ERR_FAILSAFE_HIDDEN_BRANCH",
    "ERR_HYDRAULIC_THINWALL_OR_THREAD",
    "ERR_LOAD_FACTORS_OR_GUST_1COS",
    "ERR_PUSHROD_EULER_IN_JOHNSON",
    "ERR_STIFFNESS_BACKLASH_UNIT_TRAP",
    "FAMILY_IDS",
    "FITTING_FACTOR_BEARING",
    "FITTING_FACTOR_STANDARD",
    "HydraulicCylinderOracleResult",
    "LIVE_BUDGET_POLICY",
    "LoadEnvelopeGustOracleResult",
    "MANDATORY_COMPLIANCE_NOTICE",
    "MAX_LIVE_BUDGET_EUR",
    "OFFLINE_SUITE_COST_EUR",
    "POLICY_EXCLUDED_MODELS",
    "PROVENANCE_TAG_ASSUMPTION",
    "PushrodBucklingOracleResult",
    "SOLVER_TOOLCHAIN_GOVERNANCE",
    "SWARM8_SCHEMA_VERSION",
    "SWARM8_SUITE_ID",
    "SWARM8_SUITE_VERSION",
    "SYNTH_15_5PH_ACTUATOR_CARD",
    "SYNTH_4340_PIN_SHANK_CARD",
    "SYNTH_AL7075_PUSHROD_CARD",
    "SYNTH_TI6AL4V_CLEVIS_CARD",
    "Swarm8SuiteSummary",
    "THICK_WALL_RATIO_LIMIT",
    "ULTIMATE_SAFETY_FACTOR",
    "VerifierDecision",
    "build_swarm8_public_manifest",
    "compute_backlash_stiffness_units_oracle",
    "compute_clevis_spherical_oracle",
    "compute_dual_loadpath_failsafe_oracle",
    "compute_hydraulic_cylinder_oracle",
    "compute_load_envelope_gust_oracle",
    "compute_pushrod_buckling_oracle",
    "convert_flight_control_unit",
    "dec_cos_deg",
    "dec_cos_rad",
    "dec_sin_deg",
    "dec_sin_rad",
    "dec_sqrt",
    "evaluate_naive_linear_agent_baseline",
    "generate_b5_hard_flight_controls_dataset",
    "run_b5_hard_flight_controls_suite",
    "validate_live_budget_plan",
    "verify_case_from_inputs_only",
]
