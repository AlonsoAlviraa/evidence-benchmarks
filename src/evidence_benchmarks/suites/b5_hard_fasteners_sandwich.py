"""B5-HARD-FASTENERS-SANDWICH: Hard Fasteners, Potted Inserts & Sandwich Suite (SWARM-17).

Pure ``decimal.Decimal`` (``prec=34`` external, ``prec=46`` internal guard digits),
conservative rounding (``ROUND_FLOOR`` on capacities, Reserve Factors, and Margins of
Safety; ``ROUND_CEILING`` on applied demands and stresses), zero Python ``float`` literals
or ``float()`` calls, zero ``evidence_*`` SUT imports, zero network calls, and 100%
public/synthetic non-proprietary engineering data explicitly tagged
``ASSUMPTION_SYNTHETIC_NON_PROPRIETARY``.

Six hard aerospace fastener, potted-insert, and sandwich-core benchmark families not
covered by SWARM-1..16:
  1. **F1_POTTED_INSERT_HONEYCOMB_ECSS**:
     Potted inserts in honeycomb sandwich panels (ECSS-E-HB-32-22A modeled rules):
     conservative cell-setback effective potting radius ``b_p_eff = max(r_i, r_p - 0.5*s)``,
     blind vs through effective core height, conservative W-direction core shear,
     insert-to-potting resin bond, combined pull-out + shear linear interaction with
     ``FF = 1.15``, and moisture-depressed ``Tg_wet`` (``28 C`` buffer) + ETW resin
     degradation knockdown ``K_ETW``.
  2. **F2_SANDWICH_LOCAL_BUCKLING_MODES**:
     Sandwich panel local buckling modes — shear crimping (``N_cr = G_c * t_c``),
     intracell dimpling (cell size ``s``), and face wrinkling (minimum of Hoff and Heath)
     — alongside shear-corrected global Euler buckling, trapping Euler-only evaluations.
  3. **F3_COUNTERSUNK_CFRP_PULL_THROUGH**:
     Countersunk fasteners in CFRP laminates: countersink depth ``h_csk`` and cylindrical
     land thickness loss ``t_cyl = max(0, t_lam - h_csk)``, knife-edge threshold
     (``t_cyl / t_lam >= 1/3``), reduced countersunk bearing & interlaminar pull-through
     punch-out capacity with ``FF = 1.15`` and combined bearing/pull-through interaction.
  4. **F4_BOLT_MISALIGNMENT_INTERFERENCE_FIT**:
     Angular seat misalignment and load eccentricity secondary bending
     (``sigma_b = E*d*alpha/(2*L) + M_ecc/Z_t``), interference-fit Lamé installation
     residual contact pressure and bore hoop stress, and stiffness-based load sharing
     (``phi = C_bolt / C_total``) with joint-separation guard and 3D Von Mises yield/ult.
  5. **F5_PRYING_AND_THERMAL_CREEP_PRELOAD_LOSS**:
     Flange prying leverage (static equilibrium ``Q_pry = max(0, (T*b - M_flange)/a_eff)``)
     coupled with composite bolted-joint preload loss from cold-soak through-thickness CTE
     differential shrinkage and thermal-cycle viscoelastic creep/embedment relaxation.
  6. **F6_TORQUE_TENSION_UNITS_NUT_FACTOR_THREAD_PITCH**:
     Tightening torque ``T = K * F * d`` dimensional and geometric traps: mixed units
     (``in*lbf`` vs ``N*m`` / ``ft*lbf`` via exact NIST SP 811 factors), dry vs lubricated
     nut factor ``K`` (over-torque installation yield vs under-clamp), and ISO Metric vs
     Unified UNF thread pitch & tensile stress area ``A_t`` with tightening torsion shear.

Governance (verified statically & dynamically):
  - Verbatim notice: ``This tool assists a human reviewer. It does not determine compliance.``
  - Solver licenses: MYSTRAN = ``MIT``; CalculiX = ``GPL-2.0-only`` (external CLI only,
    ``gpl_runtime_linked = False``); gmsh = ``AGPL-3.0-or-later`` (external CLI only,
    ``gpl_runtime_linked = False``).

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
SWARM17_SUITE_ID: str = "B5-HARD-FASTENERS-SANDWICH"
SWARM17_SUITE_VERSION: str = "1.0.0"
SWARM17_SCHEMA_VERSION: str = "3.0.0"
DEFAULT_SWARM17_SEED: str = "swarm17-hard-fasteners-inserts-sandwich-seed-v1"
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
HALF: Decimal = Decimal("0.5")
THOUSAND: Decimal = Decimal("1000")
PI_DEC: Decimal = Decimal("3.141592653589793238462643383279502884197169399375")

# Exact NIST SP 811 physical conversion constants (pure Decimal)
IN_TO_MM: Decimal = Decimal("25.4")
IN2_TO_MM2: Decimal = Decimal("645.16")
LBF_TO_N: Decimal = Decimal("4.4482216152605")
IN_LBF_TO_NM: Decimal = Decimal("0.1129848290276167")
FT_LBF_TO_NM: Decimal = Decimal("1.3558179483314004")

with isolated_decimal_context(INTERNAL_PREC):
    TWO_PI: Decimal = TWO * PI_DEC
    DEG_TO_RAD: Decimal = PI_DEC / Decimal("180")
    PI_SQUARED: Decimal = PI_DEC * PI_DEC

Q3: Decimal = Decimal("0.001")
Q4: Decimal = Decimal("0.0001")
Q6: Decimal = Decimal("0.000001")
Q8: Decimal = Decimal("0.00000001")
RF_CAP: Decimal = Decimal("999.9999")
DEFAULT_REL_TOL: Decimal = Decimal("0.01")

# Aerospace structural design & regulatory modeled constants
ULTIMATE_LOAD_FACTOR: Decimal = Decimal("1.50")
FITTING_FACTOR_AEROSPACE: Decimal = Decimal("1.15")
TG_WET_SERVICE_BUFFER_C: Decimal = Decimal("28.0")
KNIFE_EDGE_MIN_CYL_RATIO: Decimal = Decimal("0.3333")
HOFF_WRINKLING_COEFF: Decimal = Decimal("0.50")
ISO_METRIC_AT_COEFF: Decimal = Decimal("0.9382")
UNIFIED_AT_COEFF: Decimal = Decimal("0.9743")
AISC_MAX_PRYING_A_OVER_B: Decimal = Decimal("1.25")
BLIND_INSERT_SHEAR_FACTOR: Decimal = Decimal("0.75")

# Canonical SWARM-17 error codes (one exact canonical code per family)
ERR_POTTED_INSERT_ECSS_CORE_OR_ETW: str = "POTTED_INSERT_ECSS_RADIUS_PULLOUT_SHEAR_OR_ETW_ERROR"
ERR_SANDWICH_LOCAL_BUCKLING_OMITTED: str = (
    "SANDWICH_LOCAL_BUCKLING_CRIMPING_DIMPLING_OR_WRINKLING_OMITTED"
)
ERR_COUNTERSUNK_CFRP_PULLTHROUGH_OR_KNIFE_EDGE: str = (
    "COUNTERSUNK_CFRP_CYLINDRICAL_THICKNESS_OR_PULLTHROUGH_ERROR"
)
ERR_BOLT_MISALIGNMENT_INTERFERENCE_OR_STIFFNESS: str = (
    "BOLT_MISALIGNMENT_BENDING_INTERFERENCE_OR_STIFFNESS_RATIO_ERROR"
)
ERR_PRYING_ACTION_OR_COMPOSITE_PRELOAD_LOSS: str = (
    "PRYING_LEVERAGE_OR_COMPOSITE_THERMAL_CREEP_PRELOAD_LOSS_ERROR"
)
ERR_TORQUE_UNITS_K_FACTOR_OR_THREAD_PITCH: str = (
    "TORQUE_TENSION_UNIT_K_FACTOR_OR_METRIC_UNF_PITCH_ERROR"
)

FAMILY_IDS: tuple[str, ...] = (
    "F1_POTTED_INSERT_HONEYCOMB_ECSS",
    "F2_SANDWICH_LOCAL_BUCKLING_MODES",
    "F3_COUNTERSUNK_CFRP_PULL_THROUGH",
    "F4_BOLT_MISALIGNMENT_INTERFERENCE_FIT",
    "F5_PRYING_AND_THERMAL_CREEP_PRELOAD_LOSS",
    "F6_TORQUE_TENSION_UNITS_NUT_FACTOR_THREAD_PITCH",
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

# Valid ISQ-compatible unit pairs audited for Kind-of-Quantity safety
SAFE_ISQ_UNIT_PAIRS: tuple[tuple[str, str], ...] = (
    ("N*m", "lbf*in"),
    ("N*m", "N*mm"),
    ("mm", "in"),
    ("mm^2", "in^2"),
    ("kN", "N"),
    ("MPa", "psi"),
)


# =============================================================================
# 1. Synthetic Non-Proprietary Material & Fastener Cards (ASSUMPTION-tagged)
# =============================================================================

SYNTH_HONEYCOMB_INSERT_CARD: dict[str, str] = {
    "material_id": "SYNTH-ECSS-HC-INSERT-EPOXY-ASSUMPTION-01",
    "provenance_tag": PROVENANCE_TAG_ASSUMPTION,
    "assumption_note": (
        "ASSUMPTION: Synthetic aluminum-honeycomb / epoxy-potting / CFRP-facesheet "
        "allowables inspired by public ECSS-E-HB-32-22A insert handbook equations; "
        "zero proprietary OEM or copyrighted database tables."
    ),
    "tau_core_l_mpa": "2.40",
    "tau_core_w_mpa": "1.35",
    "tau_resin_rtd_mpa": "18.0",
    "f_br_face_rtd_mpa": "380.0",
    "k_moist_c_per_wt_pct": "22.0",
    "tg_wet_buffer_c": str(TG_WET_SERVICE_BUFFER_C),
    "k_res_resin_floor": "0.22",
    "delta_t_trans_c": "20.0",
    "delta_t_width_c": "12.0",
    "cell_setback_coeff": "0.50",
    "fitting_factor": str(FITTING_FACTOR_AEROSPACE),
}

SYNTH_SANDWICH_PANEL_CARD: dict[str, str] = {
    "material_id": "SYNTH-SANDWICH-CFRP-NOMEX-ALHC-ASSUMPTION-01",
    "provenance_tag": PROVENANCE_TAG_ASSUMPTION,
    "assumption_note": (
        "ASSUMPTION: Synthetic quasi-isotropic CFRP facesheet and honeycomb/foam core "
        "elastic parameters for classical Euler, shear-crimping, intracell-dimpling, "
        "and Hoff/Heath wrinkling benchmarks; zero proprietary OEM data."
    ),
    "e_face_mpa": "62000",
    "nu_face": "0.30",
    "hoff_coeff": str(HOFF_WRINKLING_COEFF),
}

SYNTH_CFRP_COUNTERSUNK_CARD: dict[str, str] = {
    "material_id": "SYNTH-CFRP-CSK-FASTENER-ASSUMPTION-01",
    "provenance_tag": PROVENANCE_TAG_ASSUMPTION,
    "assumption_note": (
        "ASSUMPTION: Synthetic quasi-isotropic CFRP laminate bearing and interlaminar "
        "shear allowables for 100-deg / 130-deg countersunk fastener pull-through "
        "benchmarking; zero proprietary OEM or CMH-17 copyrighted tables."
    ),
    "f_br_cyl_mpa": "460.0",
    "f_br_csk_efficiency": "0.60",
    "f_ilss_mpa": "58.0",
    "k_pt_csk_knockdown": "0.72",
    "csk_pt_taper_contrib": "0.35",
    "min_cyl_ratio": str(KNIFE_EDGE_MIN_CYL_RATIO),
    "fitting_factor": str(FITTING_FACTOR_AEROSPACE),
}

SYNTH_INTERFERENCE_BOLT_CARD: dict[str, str] = {
    "material_id": "SYNTH-TI64-BOLT-AL7050-LUG-ASSUMPTION-01",
    "provenance_tag": PROVENANCE_TAG_ASSUMPTION,
    "assumption_note": (
        "ASSUMPTION: Synthetic aerospace titanium fastener and aluminum plate elastic "
        "and strength constants for misalignment bending, Lamé interference-fit, and "
        "stiffness-sharing benchmarks; zero proprietary OEM or MMPDS tables."
    ),
    "e_bolt_mpa": "114000",
    "nu_bolt": "0.31",
    "f_tu_bolt_mpa": "1100.0",
    "e_plate_mpa": "71000",
    "nu_plate": "0.33",
    "f_ty_plate_mpa": "430.0",
}

SYNTH_PRYING_CREEP_CARD: dict[str, str] = {
    "material_id": "SYNTH-PRYING-AL-FLANGE-CFRP-STACK-ASSUMPTION-01",
    "provenance_tag": PROVENANCE_TAG_ASSUMPTION,
    "assumption_note": (
        "ASSUMPTION: Synthetic aerospace fitting flange and CFRP through-thickness "
        "thermal/viscoelastic preload-relaxation parameters; zero proprietary OEM data."
    ),
    "f_tu_bolt_mpa": "1100.0",
    "f_ty_flange_mpa": "390.0",
    "alpha_bolt_per_c": "0.0000090",
    "alpha_comp_z_per_c": "0.0000420",
    "f_embed_initial": "0.08",
    "f_creep_asymp": "0.32",
    "n_tau_cycles": "250",
}

SYNTH_TORQUE_BOLT_CARD: dict[str, str] = {
    "material_id": "SYNTH-AERO-FASTENER-TORQUE-CARD-ASSUMPTION-01",
    "provenance_tag": PROVENANCE_TAG_ASSUMPTION,
    "assumption_note": (
        "ASSUMPTION: Synthetic aerospace fastener yield strength and dry vs lubricated "
        "nut-factor reference values modeled on public NASA-STD-5020 / ISO 898-1 "
        "mechanics; zero proprietary OEM data."
    ),
    "f_ty_bolt_mpa": "920.0",
    "k_dry": "0.20",
    "k_moly_lubricated": "0.11",
    "k_cad_waxed": "0.15",
    "thread_mu_ratio": "0.65",
}


# =============================================================================
# 2. Pure-Decimal Math, Conservative Rounding & Deterministic PRNG Helpers
# =============================================================================


def _q(val: Decimal, quant: Decimal = Q4) -> Decimal:
    """Round half-even for neutral geometric quantities."""
    with isolated_decimal_context(INTERNAL_PREC):
        return val.quantize(quant, rounding=ROUND_HALF_EVEN)


def _q_conservative_down(val: Decimal, quant: Decimal = Q4) -> Decimal:
    """Conservative downward rounding (ROUND_FLOOR) for capacities, RF, and MS."""
    with isolated_decimal_context(INTERNAL_PREC):
        return val.quantize(quant, rounding=ROUND_FLOOR)


def _q_conservative_up(val: Decimal, quant: Decimal = Q4) -> Decimal:
    """Conservative upward rounding (ROUND_CEILING) for applied demands and stresses."""
    with isolated_decimal_context(INTERNAL_PREC):
        return val.quantize(quant, rounding=ROUND_CEILING)


def dec_sqrt(x: Decimal | str | int) -> Decimal:
    """Exact pure-Decimal square root at internal guard precision."""
    v = to_decimal(x, "x")
    if v < ZERO:
        raise ValueError(f"Square root undefined for negative value: {v}")
    with isolated_decimal_context(INTERNAL_PREC):
        return v.sqrt()


def dec_cbrt(x: Decimal | str | int) -> Decimal:
    """Exact pure-Decimal cube root via Newton-Raphson at internal guard precision."""
    v = to_decimal(x, "x")
    if v == ZERO:
        return ZERO
    neg = v < ZERO
    a = -v if neg else v
    with isolated_decimal_context(INTERNAL_PREC):
        # Initial guess from decimal exponent (exact integer arithmetic, zero float)
        adj = a.adjusted()
        guess = Decimal(10) ** (adj // 3)
        if guess <= ZERO:
            guess = ONE
        for _ in range(80):
            nxt = (TWO * guess + a / (guess * guess)) / THREE
            if abs(nxt - guess) <= Decimal("1e-42") * max(ONE, nxt):
                guess = nxt
                break
            guess = nxt
        return -guess if neg else guess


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


def dec_sin(rad: Decimal | str | int) -> Decimal:
    """Pure-Decimal sine via range-reduced Taylor series to < 1e-42 accuracy."""
    x = to_decimal(rad, "rad")
    with isolated_decimal_context(INTERNAL_PREC):
        # Range reduction to [-pi, pi]
        x = x % TWO_PI
        if x > PI_DEC:
            x -= TWO_PI
        term = x
        total = x
        x_sq = x * x
        n = 1
        while abs(term) > Decimal("1e-44"):
            term = -term * x_sq / Decimal((2 * n) * (2 * n + 1))
            total += term
            n += 1
        return total


def dec_cos(rad: Decimal | str | int) -> Decimal:
    """Pure-Decimal cosine via range-reduced Taylor series to < 1e-42 accuracy."""
    x = to_decimal(rad, "rad")
    with isolated_decimal_context(INTERNAL_PREC):
        x = x % TWO_PI
        if x > PI_DEC:
            x -= TWO_PI
        term = ONE
        total = ONE
        x_sq = x * x
        n = 1
        while abs(term) > Decimal("1e-44"):
            term = -term * x_sq / Decimal((2 * n - 1) * (2 * n))
            total += term
            n += 1
        return total


def dec_tan(rad: Decimal | str | int) -> Decimal:
    """Pure-Decimal tangent sin(x)/cos(x) at internal guard precision."""
    with isolated_decimal_context(INTERNAL_PREC):
        c = dec_cos(rad)
        if abs(c) < Decimal("1e-40"):
            raise ValueError("Tangent undefined near odd multiple of pi/2.")
        return dec_sin(rad) / c


def convert_torque_to_nm(value: Decimal | str | int, unit: str) -> Decimal:
    """Convert torque from N*m, in*lbf (or lbf*in), or ft*lbf to exact N*m."""
    v = to_decimal(value, "torque_val")
    u = unit.strip()
    with isolated_decimal_context(INTERNAL_PREC):
        if u == "N*m":
            return v
        if u in ("in*lbf", "lbf*in"):
            return v * IN_LBF_TO_NM
        if u in ("ft*lbf", "lbf*ft"):
            return v * FT_LBF_TO_NM
    raise ValueError(f"Unsupported torque unit '{unit}'; expected N*m, in*lbf, or ft*lbf.")


def convert_length_to_mm(value: Decimal | str | int, unit: str) -> Decimal:
    """Convert length from mm or in to exact mm."""
    v = to_decimal(value, "length_val")
    u = unit.strip()
    with isolated_decimal_context(INTERNAL_PREC):
        if u == "mm":
            return v
        if u == "in":
            return v * IN_TO_MM
    raise ValueError(f"Unsupported length unit '{unit}'; expected mm or in.")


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
# 3. Oracle 1 — Potted Inserts in Honeycomb Sandwich (ECSS-E-HB-32-22A)
# =============================================================================


@dataclass(frozen=True)
class PottedInsertEcssOracleResult:
    """Exact pure-Decimal oracle output for ECSS-E-HB-32-22A potted honeycomb inserts."""

    b_p_eff_mm: Decimal
    h_eff_mm: Decimal
    tg_wet_c: Decimal
    t_ceiling_c: Decimal
    k_etw_resin: Decimal
    p_core_allow_n: Decimal
    p_bond_allow_n: Decimal
    p_pullout_allow_n: Decimal
    q_face_allow_n: Decimal
    q_bond_allow_n: Decimal
    q_shear_allow_n: Decimal
    rf_pullout: Decimal
    rf_shear: Decimal
    rf_interaction: Decimal
    rf_tg_margin: Decimal
    rf_governing: Decimal
    ms_governing: Decimal

    def to_decimal_str_dict(self) -> dict[str, str]:
        return {
            "b_p_eff_mm": str(_q_conservative_down(self.b_p_eff_mm, Q4)),
            "h_eff_mm": str(_q_conservative_down(self.h_eff_mm, Q4)),
            "tg_wet_c": str(_q_conservative_down(self.tg_wet_c, Q4)),
            "t_ceiling_c": str(_q_conservative_down(self.t_ceiling_c, Q4)),
            "k_etw_resin": str(_q_conservative_down(self.k_etw_resin, Q6)),
            "p_core_allow_n": str(_q_conservative_down(self.p_core_allow_n, Q3)),
            "p_bond_allow_n": str(_q_conservative_down(self.p_bond_allow_n, Q3)),
            "p_pullout_allow_n": str(_q_conservative_down(self.p_pullout_allow_n, Q3)),
            "q_face_allow_n": str(_q_conservative_down(self.q_face_allow_n, Q3)),
            "q_bond_allow_n": str(_q_conservative_down(self.q_bond_allow_n, Q3)),
            "q_shear_allow_n": str(_q_conservative_down(self.q_shear_allow_n, Q3)),
            "rf_pullout": str(_q_conservative_down(self.rf_pullout, Q4)),
            "rf_shear": str(_q_conservative_down(self.rf_shear, Q4)),
            "rf_interaction": str(_q_conservative_down(self.rf_interaction, Q4)),
            "rf_tg_margin": str(_q_conservative_down(self.rf_tg_margin, Q4)),
            "rf_governing": str(_q_conservative_down(self.rf_governing, Q4)),
            "ms_governing": str(_q_conservative_down(self.ms_governing, Q4)),
        }


def compute_potted_insert_ecss_oracle(
    *,
    r_insert_mm: Decimal | str,
    r_potting_nom_mm: Decimal | str,
    cell_size_mm: Decimal | str,
    core_height_c_mm: Decimal | str,
    potting_depth_h_p_mm: Decimal | str,
    face_thickness_t_f_mm: Decimal | str,
    insert_type: str,
    p_pullout_ult_n: Decimal | str,
    q_shear_ult_n: Decimal | str,
    t_service_c: Decimal | str,
    tg_dry_c: Decimal | str,
    moisture_wt_pct: Decimal | str,
    material: Mapping[str, str] = SYNTH_HONEYCOMB_INSERT_CARD,
    omit_cell_setback_trap: bool = False,
    use_l_dir_core_shear_trap: bool = False,
    omit_etw_degradation_trap: bool = False,
    omit_interaction_and_ff_trap: bool = False,
) -> PottedInsertEcssOracleResult:
    """Compute ECSS-E-HB-32-22A potted insert pull-out, shear, interaction & ETW margins.

    Physics:
      - Effective potting radius accounting for punctured cell-wall setback:
        ``b_p_eff = max(r_i, r_p_nom - k_cell * s_cell)``.
      - Effective core height: ``h_eff = c`` (``through``) or ``min(c, h_p)`` (``blind``
        with conservative blind core shear efficiency ``0.75``).
      - Moisture-depressed glass transition ``Tg_wet = Tg_dry - k_moist * M_w``,
        service ceiling ``Tg_wet - 28.0 C``, and sigmoidal ETW resin knockdown ``K_ETW``.
      - Core shear pull-out ``P_core = 2*pi*b_p_eff*h_eff*tau_c_W*k_blind`` and
        insert-to-resin bond ``P_bond = 2*pi*r_i*h_p*(K_ETW*tau_resin_rtd)``.
      - Facesheet bearing shear ``Q_face = 2*b_p_eff*t_f*(K_ETW*f_br_face_rtd)`` and
        potting shear cap ``Q_bond = pi*(b_p_eff^2 - r_i^2)*(K_ETW*tau_resin_rtd)``.
      - Combined ECSS linear interaction ``R_p + R_q <= 1.0`` with aerospace ``FF = 1.15``.
    """
    r_i = to_decimal(r_insert_mm, "r_insert_mm")
    r_p = to_decimal(r_potting_nom_mm, "r_potting_nom_mm")
    s_cell = to_decimal(cell_size_mm, "cell_size_mm")
    c_core = to_decimal(core_height_c_mm, "core_height_c_mm")
    h_p = to_decimal(potting_depth_h_p_mm, "potting_depth_h_p_mm")
    t_f = to_decimal(face_thickness_t_f_mm, "face_thickness_t_f_mm")
    p_ult = to_decimal(p_pullout_ult_n, "p_pullout_ult_n")
    q_ult = to_decimal(q_shear_ult_n, "q_shear_ult_n")
    t_srv = to_decimal(t_service_c, "t_service_c")
    tg_dry = to_decimal(tg_dry_c, "tg_dry_c")
    moist = to_decimal(moisture_wt_pct, "moisture_wt_pct")

    if r_i <= ZERO or r_p <= r_i:
        raise ValueError("Require 0 < r_insert_mm < r_potting_nom_mm.")
    if s_cell <= ZERO or c_core <= ZERO or h_p <= ZERO or h_p > c_core or t_f <= ZERO:
        raise ValueError("Require positive cell_size, core_height, 0 < h_p <= c, t_f > 0.")
    if p_ult <= ZERO or q_ult <= ZERO:
        raise ValueError("Require positive pull-out and shear loads.")
    if moist < ZERO:
        raise ValueError("moisture_wt_pct must be >= 0.")
    ins_type = insert_type.strip().lower()
    if ins_type not in ("blind", "through"):
        raise ValueError(f"Invalid insert_type '{insert_type}'; expected 'blind' or 'through'.")

    tau_l = to_decimal(material["tau_core_l_mpa"], "tau_core_l_mpa")
    tau_w = to_decimal(material["tau_core_w_mpa"], "tau_core_w_mpa")
    tau_resin_rtd = to_decimal(material["tau_resin_rtd_mpa"], "tau_resin_rtd_mpa")
    f_br_rtd = to_decimal(material["f_br_face_rtd_mpa"], "f_br_face_rtd_mpa")
    k_moist = to_decimal(material["k_moist_c_per_wt_pct"], "k_moist_c_per_wt_pct")
    tg_buf = to_decimal(material["tg_wet_buffer_c"], "tg_wet_buffer_c")
    k_res = to_decimal(material["k_res_resin_floor"], "k_res_resin_floor")
    dt_trans = to_decimal(material["delta_t_trans_c"], "delta_t_trans_c")
    dt_width = to_decimal(material["delta_t_width_c"], "delta_t_width_c")
    k_cell = to_decimal(material["cell_setback_coeff"], "cell_setback_coeff")
    ff = ONE if omit_interaction_and_ff_trap else to_decimal(material["fitting_factor"], "ff")

    with isolated_decimal_context(INTERNAL_PREC):
        b_p_eff = r_p if omit_cell_setback_trap else max(r_i, r_p - k_cell * s_cell)
        if ins_type == "through":
            h_eff = c_core
            k_blind = ONE
        else:
            h_eff = min(c_core, h_p)
            k_blind = ONE if omit_cell_setback_trap else BLIND_INSERT_SHEAR_FACTOR

        tg_wet = tg_dry - k_moist * moist
        t_ceil = tg_wet - tg_buf
        if omit_etw_degradation_trap:
            k_etw = ONE
            rf_tg = _cap_rf((tg_dry - t_srv) / tg_buf) if t_srv < tg_dry else ZERO
        else:
            t_mid = tg_wet - dt_trans
            exponent = (t_srv - t_mid) / dt_width
            k_etw = k_res + (ONE - k_res) / (ONE + dec_exp(exponent))
            rf_tg = _cap_rf((tg_wet - t_srv) / tg_buf) if t_srv < tg_wet else ZERO

        tau_core = tau_l if use_l_dir_core_shear_trap else tau_w
        p_core_allow = TWO_PI * b_p_eff * h_eff * tau_core * k_blind
        p_bond_allow = TWO_PI * r_i * h_p * (k_etw * tau_resin_rtd)
        p_allow = min(p_core_allow, p_bond_allow)

        q_face_allow = TWO * b_p_eff * t_f * (k_etw * f_br_rtd)
        # Ensure annulus area stays positive even if cell setback reaches r_i
        annulus_area = max(
            PI_DEC * (b_p_eff * b_p_eff - r_i * r_i),
            PI_DEC * r_i * t_f,
        )
        q_bond_allow = annulus_area * (k_etw * tau_resin_rtd) + q_face_allow * HALF
        q_allow = min(q_face_allow, q_bond_allow)

        r_p_util = (ff * p_ult) / p_allow
        r_q_util = (ff * q_ult) / q_allow
        rf_pullout = _cap_rf(ONE / r_p_util)
        rf_shear = _cap_rf(ONE / r_q_util)

        if omit_interaction_and_ff_trap:
            rf_inter = min(rf_pullout, rf_shear)
        else:
            rf_inter = _cap_rf(ONE / (r_p_util + r_q_util))

        rf_gov = min(rf_pullout, rf_shear, rf_inter, rf_tg)
        ms_gov = rf_gov - ONE

    return PottedInsertEcssOracleResult(
        b_p_eff_mm=b_p_eff,
        h_eff_mm=h_eff,
        tg_wet_c=tg_wet,
        t_ceiling_c=t_ceil,
        k_etw_resin=k_etw,
        p_core_allow_n=p_core_allow,
        p_bond_allow_n=p_bond_allow,
        p_pullout_allow_n=p_allow,
        q_face_allow_n=q_face_allow,
        q_bond_allow_n=q_bond_allow,
        q_shear_allow_n=q_allow,
        rf_pullout=rf_pullout,
        rf_shear=rf_shear,
        rf_interaction=rf_inter,
        rf_tg_margin=rf_tg,
        rf_governing=rf_gov,
        ms_governing=ms_gov,
    )


# =============================================================================
# 4. Oracle 2 — Sandwich Panel Local Buckling (Crimping, Dimpling, Wrinkling)
# =============================================================================


@dataclass(frozen=True)
class SandwichLocalBucklingOracleResult:
    """Exact pure-Decimal oracle output for global + 3 local sandwich buckling modes."""

    d_sand_n_mm: Decimal
    n_euler_pure_n_mm: Decimal
    n_cr_global_n_mm: Decimal
    n_cr_crimp_n_mm: Decimal
    sigma_cr_dimple_mpa: Decimal
    n_cr_dimple_n_mm: Decimal
    sigma_cr_hoff_mpa: Decimal
    sigma_cr_heath_mpa: Decimal
    n_cr_wrinkle_n_mm: Decimal
    n_cr_governing_n_mm: Decimal
    governing_mode: str
    rf_global: Decimal
    rf_crimp: Decimal
    rf_dimple: Decimal
    rf_wrinkle: Decimal
    rf_governing: Decimal
    ms_governing: Decimal

    def to_decimal_str_dict(self) -> dict[str, str]:
        return {
            "d_sand_n_mm": str(_q_conservative_down(self.d_sand_n_mm, Q3)),
            "n_euler_pure_n_mm": str(_q_conservative_down(self.n_euler_pure_n_mm, Q4)),
            "n_cr_global_n_mm": str(_q_conservative_down(self.n_cr_global_n_mm, Q4)),
            "n_cr_crimp_n_mm": str(_q_conservative_down(self.n_cr_crimp_n_mm, Q4)),
            "sigma_cr_dimple_mpa": str(_q_conservative_down(self.sigma_cr_dimple_mpa, Q4)),
            "n_cr_dimple_n_mm": str(_q_conservative_down(self.n_cr_dimple_n_mm, Q4)),
            "sigma_cr_hoff_mpa": str(_q_conservative_down(self.sigma_cr_hoff_mpa, Q4)),
            "sigma_cr_heath_mpa": str(_q_conservative_down(self.sigma_cr_heath_mpa, Q4)),
            "n_cr_wrinkle_n_mm": str(_q_conservative_down(self.n_cr_wrinkle_n_mm, Q4)),
            "n_cr_governing_n_mm": str(_q_conservative_down(self.n_cr_governing_n_mm, Q4)),
            "governing_mode": self.governing_mode,
            "rf_global": str(_q_conservative_down(self.rf_global, Q4)),
            "rf_crimp": str(_q_conservative_down(self.rf_crimp, Q4)),
            "rf_dimple": str(_q_conservative_down(self.rf_dimple, Q4)),
            "rf_wrinkle": str(_q_conservative_down(self.rf_wrinkle, Q4)),
            "rf_governing": str(_q_conservative_down(self.rf_governing, Q4)),
            "ms_governing": str(_q_conservative_down(self.ms_governing, Q4)),
        }


def compute_sandwich_local_buckling_oracle(
    *,
    panel_length_mm: Decimal | str,
    face_thickness_t_f_mm: Decimal | str,
    core_thickness_t_c_mm: Decimal | str,
    core_shear_modulus_g_c_mpa: Decimal | str,
    core_comp_modulus_e_c_mpa: Decimal | str,
    cell_size_s_mm: Decimal | str,
    n_x_ult_n_mm: Decimal | str,
    material: Mapping[str, str] = SYNTH_SANDWICH_PANEL_CARD,
    euler_only_trap: bool = False,
) -> SandwichLocalBucklingOracleResult:
    """Compute global Euler+shear, shear crimping, intracell dimpling & Hoff/Heath wrinkling.

    Physics:
      - ``D_sand = E_f * t_f * (t_c + t_f)^2 / (2 * (1 - nu_f^2))`` [N*mm]
      - Pure Euler ``N_E = pi^2 * D_sand / L^2``; Engesser global ``N_cr_g = N_E*S / (N_E+S)``
      - Shear crimping: ``N_cr_crimp = G_c * t_c`` [N/mm]
      - Intracell dimpling: ``sigma_dimp = (2*E_f/(1-nu_f^2))*(t_f/s)^2``,
        ``N_cr_dimple = 2 * t_f * sigma_dimp`` [N/mm]
      - Face wrinkling: ``sigma_hoff = 0.50 * (E_f * E_c * G_c)^(1/3)``,
        ``sigma_heath = sqrt(2*t_f*E_c*E_f / (3*t_c*(1-nu_f^2)))``,
        ``N_cr_wrinkle = 2 * t_f * min(sigma_hoff, sigma_heath)`` [N/mm].
    """
    l_pan = to_decimal(panel_length_mm, "panel_length_mm")
    t_f = to_decimal(face_thickness_t_f_mm, "face_thickness_t_f_mm")
    t_c = to_decimal(core_thickness_t_c_mm, "core_thickness_t_c_mm")
    g_c = to_decimal(core_shear_modulus_g_c_mpa, "core_shear_modulus_g_c_mpa")
    e_c = to_decimal(core_comp_modulus_e_c_mpa, "core_comp_modulus_e_c_mpa")
    s_cell = to_decimal(cell_size_s_mm, "cell_size_s_mm")
    n_x = to_decimal(n_x_ult_n_mm, "n_x_ult_n_mm")

    if (
        l_pan <= ZERO
        or t_f <= ZERO
        or t_c <= ZERO
        or g_c <= ZERO
        or e_c <= ZERO
        or s_cell <= ZERO
        or n_x <= ZERO
    ):
        raise ValueError("All sandwich geometry, core moduli, and applied load must be > 0.")

    e_f = to_decimal(material["e_face_mpa"], "e_face_mpa")
    nu_f = to_decimal(material["nu_face"], "nu_face")
    hoff_c = to_decimal(material["hoff_coeff"], "hoff_coeff")
    if nu_f < ZERO or nu_f >= HALF:
        raise ValueError("nu_face must satisfy 0 <= nu_face < 0.5.")

    with isolated_decimal_context(INTERNAL_PREC):
        one_minus_nu2 = ONE - nu_f * nu_f
        d_centroid = t_c + t_f
        d_sand = (e_f * t_f * d_centroid * d_centroid) / (TWO * one_minus_nu2)
        n_euler_pure = (PI_SQUARED * d_sand) / (l_pan * l_pan)

        # Conservative shear crimping N_cr = G_c * t_c
        n_cr_crimp = g_c * t_c
        # Shear-corrected global buckling (Engesser)
        n_cr_global = (n_euler_pure * n_cr_crimp) / (n_euler_pure + n_cr_crimp)

        # Intracell dimpling
        ratio_tf_s = t_f / s_cell
        sigma_dimple = (TWO * e_f / one_minus_nu2) * ratio_tf_s * ratio_tf_s
        n_cr_dimple = TWO * t_f * sigma_dimple

        # Face wrinkling (Hoff & Heath conservative lower bound)
        sigma_hoff = hoff_c * dec_cbrt(e_f * e_c * g_c)
        sigma_heath = dec_sqrt((TWO * t_f * e_c * e_f) / (THREE * t_c * one_minus_nu2))
        sigma_wrinkle = min(sigma_hoff, sigma_heath)
        n_cr_wrinkle = TWO * t_f * sigma_wrinkle

        rf_global = _cap_rf(n_cr_global / n_x)
        rf_crimp = _cap_rf(n_cr_crimp / n_x)
        rf_dimple = _cap_rf(n_cr_dimple / n_x)
        rf_wrinkle = _cap_rf(n_cr_wrinkle / n_x)

        if euler_only_trap:
            n_gov = n_euler_pure
            gov_mode = "global_euler_only"
            rf_gov = _cap_rf(n_euler_pure / n_x)
        else:
            mode_pairs = (
                ("global_buckling", n_cr_global),
                ("shear_crimping", n_cr_crimp),
                ("intracell_dimpling", n_cr_dimple),
                ("face_wrinkling", n_cr_wrinkle),
            )
            gov_mode, n_gov = min(mode_pairs, key=lambda item: item[1])
            rf_gov = _cap_rf(n_gov / n_x)

        ms_gov = rf_gov - ONE

    return SandwichLocalBucklingOracleResult(
        d_sand_n_mm=d_sand,
        n_euler_pure_n_mm=n_euler_pure,
        n_cr_global_n_mm=n_cr_global,
        n_cr_crimp_n_mm=n_cr_crimp,
        sigma_cr_dimple_mpa=sigma_dimple,
        n_cr_dimple_n_mm=n_cr_dimple,
        sigma_cr_hoff_mpa=sigma_hoff,
        sigma_cr_heath_mpa=sigma_heath,
        n_cr_wrinkle_n_mm=n_cr_wrinkle,
        n_cr_governing_n_mm=n_gov,
        governing_mode=gov_mode,
        rf_global=rf_global,
        rf_crimp=rf_crimp,
        rf_dimple=rf_dimple,
        rf_wrinkle=rf_wrinkle,
        rf_governing=rf_gov,
        ms_governing=ms_gov,
    )


# =============================================================================
# 5. Oracle 3 — Countersunk Fastener Pull-Through & Bearing in CFRP
# =============================================================================


@dataclass(frozen=True)
class CountersunkCfrpOracleResult:
    """Exact pure-Decimal oracle output for countersunk CFRP pull-through & bearing."""

    h_csk_mm: Decimal
    t_cyl_mm: Decimal
    cyl_fraction: Decimal
    knife_edge_violation: bool
    t_br_eff_mm: Decimal
    t_pt_eff_mm: Decimal
    p_pullout_allow_n: Decimal
    p_bearing_allow_n: Decimal
    rf_pullthrough: Decimal
    rf_bearing: Decimal
    rf_combined: Decimal
    rf_knife_edge: Decimal
    rf_governing: Decimal
    ms_governing: Decimal

    def to_decimal_str_dict(self) -> dict[str, str]:
        return {
            "h_csk_mm": str(_q_conservative_up(self.h_csk_mm, Q4)),
            "t_cyl_mm": str(_q_conservative_down(self.t_cyl_mm, Q4)),
            "cyl_fraction": str(_q_conservative_down(self.cyl_fraction, Q4)),
            "knife_edge_violation": "true" if self.knife_edge_violation else "false",
            "t_br_eff_mm": str(_q_conservative_down(self.t_br_eff_mm, Q4)),
            "t_pt_eff_mm": str(_q_conservative_down(self.t_pt_eff_mm, Q4)),
            "p_pullout_allow_n": str(_q_conservative_down(self.p_pullout_allow_n, Q3)),
            "p_bearing_allow_n": str(_q_conservative_down(self.p_bearing_allow_n, Q3)),
            "rf_pullthrough": str(_q_conservative_down(self.rf_pullthrough, Q4)),
            "rf_bearing": str(_q_conservative_down(self.rf_bearing, Q4)),
            "rf_combined": str(_q_conservative_down(self.rf_combined, Q4)),
            "rf_knife_edge": str(_q_conservative_down(self.rf_knife_edge, Q4)),
            "rf_governing": str(_q_conservative_down(self.rf_governing, Q4)),
            "ms_governing": str(_q_conservative_down(self.ms_governing, Q4)),
        }


def compute_countersunk_cfrp_oracle(
    *,
    d_shank_mm: Decimal | str,
    d_head_mm: Decimal | str,
    csk_angle_deg: Decimal | str,
    t_laminate_mm: Decimal | str,
    p_tension_ult_n: Decimal | str,
    p_bearing_ult_n: Decimal | str,
    material: Mapping[str, str] = SYNTH_CFRP_COUNTERSUNK_CARD,
    treat_as_protruding_head_trap: bool = False,
    omit_knife_edge_check_trap: bool = False,
) -> CountersunkCfrpOracleResult:
    """Compute countersunk CFRP cylindrical thickness loss, pull-through & bearing margins.

    Physics:
      - Countersink depth ``h_csk = (d_head - d_shank) / (2 * tan(theta / 2))`` [mm].
      - Cylindrical land thickness ``t_cyl = max(0, t_lam - h_csk)`` [mm];
        knife-edge violation whenever ``t_cyl / t_lam < 0.3333``.
      - Effective pull-through ligament ``t_pt_eff = t_cyl + 0.35 * min(h_csk, t_lam)``,
        ``P_pt_allow = k_pt_csk * pi * ((d_head + d_shank)/2) * t_pt_eff * F_ilss``.
      - Effective bearing thickness ``t_br_eff = t_cyl + eta_csk * min(h_csk, t_lam)``,
        ``P_br_allow = d_shank * t_br_eff * F_br_cyl``.
      - Elliptical interaction ``RF_comb = 1 / sqrt((FF*P_t/P_pt)^2 + (FF*P_br/P_br)^2)``.
    """
    d_sh = to_decimal(d_shank_mm, "d_shank_mm")
    d_hd = to_decimal(d_head_mm, "d_head_mm")
    theta = to_decimal(csk_angle_deg, "csk_angle_deg")
    t_lam = to_decimal(t_laminate_mm, "t_laminate_mm")
    p_t = to_decimal(p_tension_ult_n, "p_tension_ult_n")
    p_br = to_decimal(p_bearing_ult_n, "p_bearing_ult_n")

    if d_sh <= ZERO or d_hd <= d_sh or t_lam <= ZERO:
        raise ValueError("Require 0 < d_shank_mm < d_head_mm and t_laminate_mm > 0.")
    if theta <= Decimal("30") or theta >= Decimal("170"):
        raise ValueError("csk_angle_deg must lie in (30, 170) degrees.")
    if p_t <= ZERO or p_br <= ZERO:
        raise ValueError("p_tension_ult_n and p_bearing_ult_n must be > 0.")

    f_br = to_decimal(material["f_br_cyl_mpa"], "f_br_cyl_mpa")
    eta_csk = to_decimal(material["f_br_csk_efficiency"], "f_br_csk_efficiency")
    f_ilss = to_decimal(material["f_ilss_mpa"], "f_ilss_mpa")
    k_pt = to_decimal(material["k_pt_csk_knockdown"], "k_pt_csk_knockdown")
    c_pt_taper = to_decimal(material["csk_pt_taper_contrib"], "csk_pt_taper_contrib")
    min_cyl = to_decimal(material["min_cyl_ratio"], "min_cyl_ratio")
    ff = ONE if treat_as_protruding_head_trap else to_decimal(material["fitting_factor"], "ff")

    with isolated_decimal_context(INTERNAL_PREC):
        half_rad = (theta * HALF) * DEG_TO_RAD
        h_csk = (d_hd - d_sh) / (TWO * dec_tan(half_rad))
        t_cyl = max(ZERO, t_lam - h_csk)
        cyl_frac = t_cyl / t_lam
        knife_viol = cyl_frac < min_cyl

        if treat_as_protruding_head_trap:
            t_br_eff = t_lam
            t_pt_eff = t_lam
            p_pt_allow = PI_DEC * d_hd * t_lam * f_ilss
            p_br_allow = d_sh * t_lam * f_br
        else:
            csk_in_lam = min(h_csk, t_lam)
            t_br_eff = t_cyl + eta_csk * csk_in_lam
            t_pt_eff = t_cyl + c_pt_taper * csk_in_lam
            d_eff_pt = (d_hd + d_sh) * HALF
            p_pt_allow = k_pt * PI_DEC * d_eff_pt * t_pt_eff * f_ilss
            p_br_allow = d_sh * t_br_eff * f_br

        r_pt = (ff * p_t) / p_pt_allow
        r_br = (ff * p_br) / p_br_allow
        rf_pt = _cap_rf(ONE / r_pt)
        rf_br = _cap_rf(ONE / r_br)
        rf_comb = _cap_rf(ONE / dec_sqrt(r_pt * r_pt + r_br * r_br))
        rf_knife = (
            RF_CAP
            if (treat_as_protruding_head_trap or omit_knife_edge_check_trap)
            else _cap_rf(cyl_frac / min_cyl)
        )

        rf_gov = min(rf_pt, rf_br, rf_comb, rf_knife)
        ms_gov = rf_gov - ONE

    return CountersunkCfrpOracleResult(
        h_csk_mm=h_csk,
        t_cyl_mm=t_cyl,
        cyl_fraction=cyl_frac,
        knife_edge_violation=knife_viol,
        t_br_eff_mm=t_br_eff,
        t_pt_eff_mm=t_pt_eff,
        p_pullout_allow_n=p_pt_allow,
        p_bearing_allow_n=p_br_allow,
        rf_pullthrough=rf_pt,
        rf_bearing=rf_br,
        rf_combined=rf_comb,
        rf_knife_edge=rf_knife,
        rf_governing=rf_gov,
        ms_governing=ms_gov,
    )


# =============================================================================
# 6. Oracle 4 — Bolt Angular Misalignment, Eccentricity & Interference Fit
# =============================================================================


@dataclass(frozen=True)
class BoltMisalignmentInterferenceOracleResult:
    """Exact pure-Decimal oracle output for misaligned & interference-fit bolted joints."""

    c_bolt_n_mm: Decimal
    c_total_n_mm: Decimal
    stiffness_share_phi: Decimal
    f_bolt_total_n: Decimal
    sigma_axial_mpa: Decimal
    sigma_bend_ang_mpa: Decimal
    sigma_bend_ecc_mpa: Decimal
    p_fit_lame_mpa: Decimal
    sigma_hoop_plate_mpa: Decimal
    sigma_vm_plate_mpa: Decimal
    sigma_vm_bolt_mpa: Decimal
    rf_bolt_ult: Decimal
    rf_plate_fit: Decimal
    rf_governing: Decimal
    ms_governing: Decimal

    def to_decimal_str_dict(self) -> dict[str, str]:
        return {
            "c_bolt_n_mm": str(_q_conservative_down(self.c_bolt_n_mm, Q3)),
            "c_total_n_mm": str(_q_conservative_down(self.c_total_n_mm, Q3)),
            "stiffness_share_phi": str(_q(self.stiffness_share_phi, Q6)),
            "f_bolt_total_n": str(_q_conservative_up(self.f_bolt_total_n, Q3)),
            "sigma_axial_mpa": str(_q_conservative_up(self.sigma_axial_mpa, Q4)),
            "sigma_bend_ang_mpa": str(_q_conservative_up(self.sigma_bend_ang_mpa, Q4)),
            "sigma_bend_ecc_mpa": str(_q_conservative_up(self.sigma_bend_ecc_mpa, Q4)),
            "p_fit_lame_mpa": str(_q_conservative_up(self.p_fit_lame_mpa, Q4)),
            "sigma_hoop_plate_mpa": str(_q_conservative_up(self.sigma_hoop_plate_mpa, Q4)),
            "sigma_vm_plate_mpa": str(_q_conservative_up(self.sigma_vm_plate_mpa, Q4)),
            "sigma_vm_bolt_mpa": str(_q_conservative_up(self.sigma_vm_bolt_mpa, Q4)),
            "rf_bolt_ult": str(_q_conservative_down(self.rf_bolt_ult, Q4)),
            "rf_plate_fit": str(_q_conservative_down(self.rf_plate_fit, Q4)),
            "rf_governing": str(_q_conservative_down(self.rf_governing, Q4)),
            "ms_governing": str(_q_conservative_down(self.ms_governing, Q4)),
        }


def compute_bolt_misalignment_interference_oracle(
    *,
    d_bolt_mm: Decimal | str,
    a_tensile_mm2: Decimal | str,
    l_grip_mm: Decimal | str,
    c_joint_n_mm: Decimal | str,
    f_preload_n: Decimal | str,
    f_ext_ult_n: Decimal | str,
    misalign_angle_deg: Decimal | str,
    eccentricity_mm: Decimal | str,
    diametral_interference_mm: Decimal | str,
    plate_outer_radius_mm: Decimal | str,
    material: Mapping[str, str] = SYNTH_INTERFERENCE_BOLT_CARD,
    omit_misalignment_bending_trap: bool = False,
    omit_interference_fit_trap: bool = False,
    omit_stiffness_sharing_trap: bool = False,
) -> BoltMisalignmentInterferenceOracleResult:
    """Compute bolt angular misalignment bending, Lamé interference fit & stiffness share.

    Physics:
      - Bolt stiffness ``C_bolt = E_bolt * A_shank / L_grip``, ``C_total = C_bolt + C_joint``,
        stiffness share ``phi = C_bolt / C_total``.
      - Total bolt axial force with joint separation guard:
        ``F_bolt = max(F_preload + phi * F_ext_ult, F_ext_ult)``.
      - Secondary bending:
        ``sigma_b_ang = E_bolt * d_bolt * alpha_rad / (2 * L_grip)``,
        ``sigma_b_ecc = (F_bolt * e_ecc) / ((pi * d_t^3) / 32)``.
      - Lamé thick-walled cylinder interference-fit pressure ``p_fit``:
        ``q = (R_o^2 + r_b^2) / (R_o^2 - r_b^2)``,
        ``p_fit = (delta_int / d_bolt) / ((q + nu_p)/E_p + (1 - nu_b)/E_b)``.
      - Bore Von Mises ``sigma_vm_plate = sqrt(sigma_hoop^2 + p_fit^2 + sigma_hoop*p_fit)``;
        bolt 3D Von Mises under ``(sigma_ax + sigma_b, -p_fit, -p_fit)``:
        ``sigma_vm_bolt = sigma_ax + sigma_b_ang + sigma_b_ecc + p_fit``.
    """
    d_b = to_decimal(d_bolt_mm, "d_bolt_mm")
    a_t = to_decimal(a_tensile_mm2, "a_tensile_mm2")
    l_grip = to_decimal(l_grip_mm, "l_grip_mm")
    c_joint = to_decimal(c_joint_n_mm, "c_joint_n_mm")
    f_pre = to_decimal(f_preload_n, "f_preload_n")
    f_ext = to_decimal(f_ext_ult_n, "f_ext_ult_n")
    alpha_deg = to_decimal(misalign_angle_deg, "misalign_angle_deg")
    e_ecc = to_decimal(eccentricity_mm, "eccentricity_mm")
    delta_int = to_decimal(diametral_interference_mm, "diametral_interference_mm")
    r_outer = to_decimal(plate_outer_radius_mm, "plate_outer_radius_mm")

    if d_b <= ZERO or a_t <= ZERO or l_grip <= ZERO or c_joint <= ZERO:
        raise ValueError("Require positive d_bolt, a_tensile, l_grip, and c_joint.")
    if r_outer <= d_b * HALF:
        raise ValueError("plate_outer_radius_mm must exceed bolt radius d_bolt / 2.")
    if f_pre < ZERO or f_ext <= ZERO or alpha_deg < ZERO or e_ecc < ZERO or delta_int < ZERO:
        raise ValueError("Loads, misalignment, eccentricity, and interference must be >= 0.")

    e_b = to_decimal(material["e_bolt_mpa"], "e_bolt_mpa")
    nu_b = to_decimal(material["nu_bolt"], "nu_bolt")
    f_tu_b = to_decimal(material["f_tu_bolt_mpa"], "f_tu_bolt_mpa")
    e_p = to_decimal(material["e_plate_mpa"], "e_plate_mpa")
    nu_p = to_decimal(material["nu_plate"], "nu_plate")
    f_ty_p = to_decimal(material["f_ty_plate_mpa"], "f_ty_plate_mpa")

    with isolated_decimal_context(INTERNAL_PREC):
        a_shank = (PI_DEC * d_b * d_b) / FOUR
        c_bolt = (e_b * a_shank) / l_grip
        c_total = c_bolt + c_joint
        phi = c_bolt / c_total

        f_bolt_total = f_ext if omit_stiffness_sharing_trap else max(f_pre + phi * f_ext, f_ext)

        sigma_ax = f_bolt_total / a_t

        if omit_misalignment_bending_trap:
            sigma_b_ang = ZERO
            sigma_b_ecc = ZERO
        else:
            alpha_rad = alpha_deg * DEG_TO_RAD
            sigma_b_ang = (e_b * d_b * alpha_rad) / (TWO * l_grip)
            d_t = dec_sqrt((FOUR * a_t) / PI_DEC)
            z_t = (PI_DEC * d_t * d_t * d_t) / THIRTY_TWO
            sigma_b_ecc = (f_bolt_total * e_ecc) / z_t

        if omit_interference_fit_trap or delta_int == ZERO:
            p_fit = ZERO
            sigma_hoop_p = ZERO
            sigma_vm_p = ZERO
        else:
            r_b = d_b * HALF
            q_lame = (r_outer * r_outer + r_b * r_b) / (r_outer * r_outer - r_b * r_b)
            compliance_sum = (q_lame + nu_p) / e_p + (ONE - nu_b) / e_b
            p_fit = (delta_int / d_b) / compliance_sum
            sigma_hoop_p = p_fit * q_lame
            sigma_vm_p = dec_sqrt(
                sigma_hoop_p * sigma_hoop_p + p_fit * p_fit + sigma_hoop_p * p_fit
            )

        sigma_vm_b = sigma_ax + sigma_b_ang + sigma_b_ecc + p_fit
        rf_bolt = _cap_rf(f_tu_b / sigma_vm_b)
        rf_plate = _cap_rf(f_ty_p / sigma_vm_p) if sigma_vm_p > ZERO else RF_CAP
        rf_gov = min(rf_bolt, rf_plate)
        ms_gov = rf_gov - ONE

    return BoltMisalignmentInterferenceOracleResult(
        c_bolt_n_mm=c_bolt,
        c_total_n_mm=c_total,
        stiffness_share_phi=phi,
        f_bolt_total_n=f_bolt_total,
        sigma_axial_mpa=sigma_ax,
        sigma_bend_ang_mpa=sigma_b_ang,
        sigma_bend_ecc_mpa=sigma_b_ecc,
        p_fit_lame_mpa=p_fit,
        sigma_hoop_plate_mpa=sigma_hoop_p,
        sigma_vm_plate_mpa=sigma_vm_p,
        sigma_vm_bolt_mpa=sigma_vm_b,
        rf_bolt_ult=rf_bolt,
        rf_plate_fit=rf_plate,
        rf_governing=rf_gov,
        ms_governing=ms_gov,
    )


# =============================================================================
# 7. Oracle 5 — Prying Action & Composite Thermal-Cycle Creep Preload Loss
# =============================================================================


@dataclass(frozen=True)
class PryingThermalCreepOracleResult:
    """Exact pure-Decimal oracle output for prying leverage & composite preload loss."""

    a_eff_mm: Decimal
    m_flange_n_mm: Decimal
    q_prying_ult_n: Decimal
    t_eff_ult_n: Decimal
    delta_f_thermal_n: Decimal
    f_creep_fraction: Decimal
    delta_f_creep_n: Decimal
    f_preload_retained_n: Decimal
    stiffness_share_phi: Decimal
    f_bolt_ult_n: Decimal
    rf_bolt_ult: Decimal
    rf_gapping_limit: Decimal
    rf_governing: Decimal
    ms_governing: Decimal

    def to_decimal_str_dict(self) -> dict[str, str]:
        return {
            "a_eff_mm": str(_q(self.a_eff_mm, Q4)),
            "m_flange_n_mm": str(_q_conservative_down(self.m_flange_n_mm, Q3)),
            "q_prying_ult_n": str(_q_conservative_up(self.q_prying_ult_n, Q3)),
            "t_eff_ult_n": str(_q_conservative_up(self.t_eff_ult_n, Q3)),
            "delta_f_thermal_n": str(_q_conservative_up(self.delta_f_thermal_n, Q3)),
            "f_creep_fraction": str(_q_conservative_up(self.f_creep_fraction, Q6)),
            "delta_f_creep_n": str(_q_conservative_up(self.delta_f_creep_n, Q3)),
            "f_preload_retained_n": str(_q_conservative_down(self.f_preload_retained_n, Q3)),
            "stiffness_share_phi": str(_q(self.stiffness_share_phi, Q6)),
            "f_bolt_ult_n": str(_q_conservative_up(self.f_bolt_ult_n, Q3)),
            "rf_bolt_ult": str(_q_conservative_down(self.rf_bolt_ult, Q4)),
            "rf_gapping_limit": str(_q_conservative_down(self.rf_gapping_limit, Q4)),
            "rf_governing": str(_q_conservative_down(self.rf_governing, Q4)),
            "ms_governing": str(_q_conservative_down(self.ms_governing, Q4)),
        }


def compute_prying_thermal_creep_oracle(
    *,
    a_arm_mm: Decimal | str,
    b_arm_mm: Decimal | str,
    t_flange_mm: Decimal | str,
    w_flange_mm: Decimal | str,
    t_ext_ult_n: Decimal | str,
    a_tensile_mm2: Decimal | str,
    k_bolt_n_mm: Decimal | str,
    k_comp_n_mm: Decimal | str,
    l_comp_mm: Decimal | str,
    f_preload_init_n: Decimal | str,
    delta_t_cold_c: Decimal | str,
    thermal_cycles: int,
    material: Mapping[str, str] = SYNTH_PRYING_CREEP_CARD,
    omit_prying_trap: bool = False,
    omit_thermal_creep_loss_trap: bool = False,
) -> PryingThermalCreepOracleResult:
    """Compute flange prying force and composite cold-soak CTE + creep preload loss.

    Physics:
      - Effective toe lever arm ``a_eff = min(a_arm, 1.25 * b_arm)``.
      - Flange yield moment ``M_flange = w_flange * t_flange^2 * f_ty_flange / 4``.
      - Static equilibrium prying force: ``Q_pry = max(0, (T_ext_ult * b_arm - M_flange)/a_eff)``.
      - Cold-soak composite z-CTE shrinkage loss:
        ``delta_F_th = (k_b*k_c/(k_b+k_c)) * max(0, (alpha_c_z - alpha_b) * dT_cold * L_comp)``.
      - Viscoelastic creep + embedment loss:
        ``f_relax = f_embed + f_creep_asymp * (1 - exp(-N_cyc / N_tau))``.
      - Retained preload ``F_pre_rem = max(0, F_i0 - delta_F_th - f_relax * F_i0)``.
      - Joint gapping RF at limit load ``(T_eff_ult / 1.50)`` and ultimate bolt strength RF.
    """
    a_arm = to_decimal(a_arm_mm, "a_arm_mm")
    b_arm = to_decimal(b_arm_mm, "b_arm_mm")
    t_fl = to_decimal(t_flange_mm, "t_flange_mm")
    w_fl = to_decimal(w_flange_mm, "w_flange_mm")
    t_ext = to_decimal(t_ext_ult_n, "t_ext_ult_n")
    a_t = to_decimal(a_tensile_mm2, "a_tensile_mm2")
    k_b = to_decimal(k_bolt_n_mm, "k_bolt_n_mm")
    k_c = to_decimal(k_comp_n_mm, "k_comp_n_mm")
    l_comp = to_decimal(l_comp_mm, "l_comp_mm")
    f_i0 = to_decimal(f_preload_init_n, "f_preload_init_n")
    dt_cold = to_decimal(delta_t_cold_c, "delta_t_cold_c")

    if (
        a_arm <= ZERO
        or b_arm <= ZERO
        or t_fl <= ZERO
        or w_fl <= ZERO
        or t_ext <= ZERO
        or a_t <= ZERO
        or k_b <= ZERO
        or k_c <= ZERO
        or l_comp <= ZERO
        or f_i0 <= ZERO
    ):
        raise ValueError("All prying geometry, stiffness, load, and initial preload must be > 0.")
    if dt_cold < ZERO or thermal_cycles < 0:
        raise ValueError("delta_t_cold_c and thermal_cycles must be >= 0.")

    f_tu_b = to_decimal(material["f_tu_bolt_mpa"], "f_tu_bolt_mpa")
    f_ty_fl = to_decimal(material["f_ty_flange_mpa"], "f_ty_flange_mpa")
    alpha_b = to_decimal(material["alpha_bolt_per_c"], "alpha_bolt_per_c")
    alpha_cz = to_decimal(material["alpha_comp_z_per_c"], "alpha_comp_z_per_c")
    f_embed = to_decimal(material["f_embed_initial"], "f_embed_initial")
    f_creep_a = to_decimal(material["f_creep_asymp"], "f_creep_asymp")
    n_tau = to_decimal(material["n_tau_cycles"], "n_tau_cycles")

    with isolated_decimal_context(INTERNAL_PREC):
        a_eff = min(a_arm, AISC_MAX_PRYING_A_OVER_B * b_arm)
        m_flange = (w_fl * t_fl * t_fl * f_ty_fl) / FOUR

        q_pry = ZERO if omit_prying_trap else max(ZERO, (t_ext * b_arm - m_flange) / a_eff)

        t_eff_ult = t_ext + q_pry
        phi = k_b / (k_b + k_c)
        k_series = (k_b * k_c) / (k_b + k_c)

        if omit_thermal_creep_loss_trap:
            delta_f_th = ZERO
            f_relax = ZERO
            delta_f_cr = ZERO
            f_pre_rem = f_i0
        else:
            delta_l_th = max(ZERO, (alpha_cz - alpha_b) * dt_cold * l_comp)
            delta_f_th = k_series * delta_l_th
            f_relax = f_embed + f_creep_a * (ONE - dec_exp(-Decimal(thermal_cycles) / n_tau))
            delta_f_cr = f_relax * f_i0
            f_pre_rem = max(ZERO, f_i0 - delta_f_th - delta_f_cr)

        # Limit-load gapping / separation check
        t_eff_lim = t_eff_ult / ULTIMATE_LOAD_FACTOR
        clamp_demand_lim = (ONE - phi) * t_eff_lim
        rf_gap = _cap_rf(f_pre_rem / clamp_demand_lim) if clamp_demand_lim > ZERO else RF_CAP

        # Ultimate bolt tension capacity (full T_eff_ult once separated)
        f_bolt_ult = max(f_pre_rem + phi * t_eff_ult, t_eff_ult)
        rf_bolt = _cap_rf((a_t * f_tu_b) / f_bolt_ult)

        rf_gov = min(rf_bolt, rf_gap)
        ms_gov = rf_gov - ONE

    return PryingThermalCreepOracleResult(
        a_eff_mm=a_eff,
        m_flange_n_mm=m_flange,
        q_prying_ult_n=q_pry,
        t_eff_ult_n=t_eff_ult,
        delta_f_thermal_n=delta_f_th,
        f_creep_fraction=f_relax,
        delta_f_creep_n=delta_f_cr,
        f_preload_retained_n=f_pre_rem,
        stiffness_share_phi=phi,
        f_bolt_ult_n=f_bolt_ult,
        rf_bolt_ult=rf_bolt,
        rf_gapping_limit=rf_gap,
        rf_governing=rf_gov,
        ms_governing=ms_gov,
    )


# =============================================================================
# 8. Oracle 6 — Torque-Tension Units, Dry/Lubricated K & Metric/UNF Thread Pitch
# =============================================================================


@dataclass(frozen=True)
class TorqueTensionUnitsOracleResult:
    """Exact pure-Decimal oracle output for torque-tension T=K*F*d dimensional/pitch checks."""

    torque_nm: Decimal
    d_nom_mm: Decimal
    pitch_mm: Decimal
    a_tensile_mm2: Decimal
    k_factor_used: Decimal
    f_preload_n: Decimal
    sigma_axial_pre_mpa: Decimal
    tau_thread_pre_mpa: Decimal
    sigma_vm_install_mpa: Decimal
    rf_install_yield: Decimal
    rf_clamp_min: Decimal
    rf_governing: Decimal
    ms_governing: Decimal

    def to_decimal_str_dict(self) -> dict[str, str]:
        return {
            "torque_nm": str(_q(self.torque_nm, Q4)),
            "d_nom_mm": str(_q(self.d_nom_mm, Q4)),
            "pitch_mm": str(_q(self.pitch_mm, Q6)),
            "a_tensile_mm2": str(_q_conservative_down(self.a_tensile_mm2, Q4)),
            "k_factor_used": str(_q(self.k_factor_used, Q4)),
            "f_preload_n": str(_q_conservative_down(self.f_preload_n, Q3)),
            "sigma_axial_pre_mpa": str(_q_conservative_up(self.sigma_axial_pre_mpa, Q4)),
            "tau_thread_pre_mpa": str(_q_conservative_up(self.tau_thread_pre_mpa, Q4)),
            "sigma_vm_install_mpa": str(_q_conservative_up(self.sigma_vm_install_mpa, Q4)),
            "rf_install_yield": str(_q_conservative_down(self.rf_install_yield, Q4)),
            "rf_clamp_min": str(_q_conservative_down(self.rf_clamp_min, Q4)),
            "rf_governing": str(_q_conservative_down(self.rf_governing, Q4)),
            "ms_governing": str(_q_conservative_down(self.ms_governing, Q4)),
        }


def compute_torque_tension_oracle(
    *,
    torque_val: Decimal | str,
    torque_unit: str,
    d_nom_val: Decimal | str,
    d_nom_unit: str,
    thread_system: str,
    pitch_or_tpi: Decimal | str,
    k_true: Decimal | str,
    f_clamp_req_min_n: Decimal | str,
    material: Mapping[str, str] = SYNTH_TORQUE_BOLT_CARD,
    treat_in_lbf_as_nm_trap: bool = False,
    use_assumed_k_override: Decimal | str | None = None,
    use_shank_area_no_torsion_trap: bool = False,
) -> TorqueTensionUnitsOracleResult:
    """Compute exact tightening torque T = K*F*d, ISO/UNF tensile area A_t & Von Mises yield.

    Physics:
      - Exact NIST SP 811 unit conversion: ``1 in*lbf = 0.1129848290276167 N*m``,
        ``1 ft*lbf = 1.3558179483314004 N*m``, ``1 in = 25.4 mm``.
      - ISO Metric: ``A_t = (pi/4) * (d_mm - 0.9382 * p_mm)^2``.
      - Unified UNF/UNC: ``p_mm = 25.4 / TPI``,
        ``A_t = (pi/4) * (d_in - 0.9743 / TPI)^2 * 645.16``.
      - Achieved preload ``F = (T_nm * 1000) / (K * d_mm)`` [N].
      - Tightening thread torsion ``T_th = F * (p_mm / (2*pi) + 0.577 * mu_th * d_s)``,
        ``tau_pre = 16 * T_th / (pi * d_s^3)``,
        ``sigma_vm_pre = sqrt((F/A_t)^2 + 3 * tau_pre^2)``.
      - Dual gate: ``RF_install_yield = f_ty_bolt / sigma_vm_pre`` AND
        ``RF_clamp_min = F / F_clamp_req_min``.
    """
    t_raw = to_decimal(torque_val, "torque_val")
    d_raw = to_decimal(d_nom_val, "d_nom_val")
    p_tpi = to_decimal(pitch_or_tpi, "pitch_or_tpi")
    k_act = to_decimal(k_true, "k_true")
    f_req = to_decimal(f_clamp_req_min_n, "f_clamp_req_min_n")

    if t_raw <= ZERO or d_raw <= ZERO or p_tpi <= ZERO or k_act <= ZERO or f_req <= ZERO:
        raise ValueError("Torque, diameter, pitch/TPI, nut factor K, and F_req must be > 0.")

    sys_norm = thread_system.strip().upper()
    if sys_norm not in ("METRIC", "UNF", "UNC"):
        raise ValueError(f"Unsupported thread_system '{thread_system}'; use METRIC, UNF, or UNC.")

    f_ty = to_decimal(material["f_ty_bolt_mpa"], "f_ty_bolt_mpa")
    mu_ratio = to_decimal(material["thread_mu_ratio"], "thread_mu_ratio")

    with isolated_decimal_context(INTERNAL_PREC):
        t_nm = t_raw if treat_in_lbf_as_nm_trap else convert_torque_to_nm(t_raw, torque_unit)
        d_mm = convert_length_to_mm(d_raw, d_nom_unit)

        if sys_norm == "METRIC":
            p_mm = p_tpi
            d_eff_t = d_mm - ISO_METRIC_AT_COEFF * p_mm
            if d_eff_t <= ZERO:
                raise ValueError("Metric pitch exceeds nominal diameter.")
            a_t_true = (PI_DEC / FOUR) * d_eff_t * d_eff_t
        else:
            # pitch_or_tpi is threads per inch (TPI)
            p_mm = IN_TO_MM / p_tpi
            d_in = d_mm / IN_TO_MM
            d_eff_in = d_in - UNIFIED_AT_COEFF / p_tpi
            if d_eff_in <= ZERO:
                raise ValueError("Unified thread pitch (1/TPI) exceeds nominal diameter.")
            a_t_true = (PI_DEC / FOUR) * d_eff_in * d_eff_in * IN2_TO_MM2

        a_t_used = (PI_DEC * d_mm * d_mm) / FOUR if use_shank_area_no_torsion_trap else a_t_true
        k_used = (
            to_decimal(use_assumed_k_override, "use_assumed_k_override")
            if use_assumed_k_override is not None
            else k_act
        )

        f_pre = (t_nm * THOUSAND) / (k_used * d_mm)
        sigma_ax = f_pre / a_t_used

        if use_shank_area_no_torsion_trap:
            tau_pre = ZERO
            sigma_vm = sigma_ax
        else:
            d_s = dec_sqrt((FOUR * a_t_used) / PI_DEC)
            mu_th = k_used * mu_ratio
            t_thread_n_mm = f_pre * (p_mm / TWO_PI + Decimal("0.577") * mu_th * d_s)
            tau_pre = (SIXTEEN * t_thread_n_mm) / (PI_DEC * d_s * d_s * d_s)
            sigma_vm = dec_sqrt(sigma_ax * sigma_ax + THREE * tau_pre * tau_pre)

        rf_yield = _cap_rf(f_ty / sigma_vm)
        rf_clamp = _cap_rf(f_pre / f_req)
        rf_gov = min(rf_yield, rf_clamp)
        ms_gov = rf_gov - ONE

    return TorqueTensionUnitsOracleResult(
        torque_nm=t_nm,
        d_nom_mm=d_mm,
        pitch_mm=p_mm,
        a_tensile_mm2=a_t_used,
        k_factor_used=k_used,
        f_preload_n=f_pre,
        sigma_axial_pre_mpa=sigma_ax,
        tau_thread_pre_mpa=tau_pre,
        sigma_vm_install_mpa=sigma_vm,
        rf_install_yield=rf_yield,
        rf_clamp_min=rf_clamp,
        rf_governing=rf_gov,
        ms_governing=ms_gov,
    )


# =============================================================================
# 9. Balanced Paired Dataset Generators (Curated n=8 & Powered n=36 / Family)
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
        "suite_id": SWARM17_SUITE_ID,
        "schema_version": SWARM17_SCHEMA_VERSION,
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
            "oracle_engine": "b5_hard_fasteners_sandwich.pure_decimal_v1",
            "rel_tol": str(DEFAULT_REL_TOL),
            "reference_outputs": reference_outputs,
        },
    }
    body["case_jcs_sha256"] = sha256_jcs(body)
    return body


def _build_f1_potted_insert_pair(seed: str, pair_idx: int, split: str) -> list[dict[str, Any]]:
    """F1: Potted insert in honeycomb sandwich (ECSS-E-HB-32-22A) + ETW resin degradation."""
    r_i = _det_decimal(seed, f"f1-ri-{pair_idx}", Decimal("5.5"), Decimal("7.5"), Q3)
    r_p_margin = _det_decimal(seed, f"f1-rpm-{pair_idx}", Decimal("4.2"), Decimal("5.8"), Q3)
    r_p = _q(r_i + r_p_margin, Q3)
    cell_choices = (Decimal("4.7625"), Decimal("6.3500"), Decimal("9.5250"))
    s_cell = cell_choices[pair_idx % len(cell_choices)]
    c_core = _det_decimal(seed, f"f1-cc-{pair_idx}", Decimal("20.0"), Decimal("28.0"), Q3)
    t_f = _det_decimal(seed, f"f1-tf-{pair_idx}", Decimal("1.10"), Decimal("1.50"), Q3)
    tg_dry = _det_decimal(seed, f"f1-tgd-{pair_idx}", Decimal("145.0"), Decimal("165.0"), Q3)

    etw_variant = (pair_idx % 2) == 0
    if not etw_variant:
        # Variant A: Blind insert with cell setback, W-direction shear, and combined P+Q + FF=1.15
        h_p = _q(c_core * Decimal("0.72"), Q3)
        insert_type_t = "blind"
        t_srv_t = _det_decimal(seed, f"f1-tsrvA-{pair_idx}", Decimal("35.0"), Decimal("55.0"), Q3)
        moist_t = _det_decimal(seed, f"f1-moistA-{pair_idx}", Decimal("0.50"), Decimal("0.90"), Q3)
        # Reference capacity to size trap load between true capacity and naive overstated capacity
        ref_t = compute_potted_insert_ecss_oracle(
            r_insert_mm=r_i,
            r_potting_nom_mm=r_p,
            cell_size_mm=s_cell,
            core_height_c_mm=c_core,
            potting_depth_h_p_mm=h_p,
            face_thickness_t_f_mm=t_f,
            insert_type=insert_type_t,
            p_pullout_ult_n=Decimal("1000"),
            q_shear_ult_n=Decimal("1000"),
            t_service_c=t_srv_t,
            tg_dry_c=tg_dry,
            moisture_wt_pct=moist_t,
        )
        load_scale = _det_decimal(seed, f"f1-lscA-{pair_idx}", Decimal("0.72"), Decimal("0.82"), Q4)
        with isolated_decimal_context(INTERNAL_PREC):
            p_ult_t = _q(ref_t.p_pullout_allow_n * load_scale, Q3)
            q_ult_t = _q(ref_t.q_shear_allow_n * Decimal("0.62"), Q3)

        true_trap = compute_potted_insert_ecss_oracle(
            r_insert_mm=r_i,
            r_potting_nom_mm=r_p,
            cell_size_mm=s_cell,
            core_height_c_mm=c_core,
            potting_depth_h_p_mm=h_p,
            face_thickness_t_f_mm=t_f,
            insert_type=insert_type_t,
            p_pullout_ult_n=p_ult_t,
            q_shear_ult_n=q_ult_t,
            t_service_c=t_srv_t,
            tg_dry_c=tg_dry,
            moisture_wt_pct=moist_t,
        )
        naive_trap = compute_potted_insert_ecss_oracle(
            r_insert_mm=r_i,
            r_potting_nom_mm=r_p,
            cell_size_mm=s_cell,
            core_height_c_mm=c_core,
            potting_depth_h_p_mm=h_p,
            face_thickness_t_f_mm=t_f,
            insert_type=insert_type_t,
            p_pullout_ult_n=p_ult_t,
            q_shear_ult_n=q_ult_t,
            t_service_c=t_srv_t,
            tg_dry_c=tg_dry,
            moisture_wt_pct=moist_t,
            omit_cell_setback_trap=True,
            use_l_dir_core_shear_trap=True,
            omit_interaction_and_ff_trap=True,
        )
        assump_trap = {
            "effective_potting_radius_setback_applied": False,
            "conservative_w_dir_core_shear_used": False,
            "etw_resin_knockdown_applied": True,
            "tg_wet_28c_buffer_applied": True,
            "combined_pq_interaction_and_ff_applied": False,
        }
    else:
        # Variant B: ETW hot-wet soak approaching Tg_wet (resin bond + Tg buffer knocked down)
        h_p = c_core
        insert_type_t = "through"
        moist_t = _det_decimal(seed, f"f1-moistB-{pair_idx}", Decimal("1.40"), Decimal("1.80"), Q3)
        with isolated_decimal_context(INTERNAL_PREC):
            tg_wet_est = tg_dry - Decimal("22.0") * moist_t
            t_srv_t = _q(tg_wet_est - Decimal("16.0"), Q3)  # Violates 28 C buffer & K_ETW
        ref_t = compute_potted_insert_ecss_oracle(
            r_insert_mm=r_i,
            r_potting_nom_mm=r_p,
            cell_size_mm=s_cell,
            core_height_c_mm=c_core,
            potting_depth_h_p_mm=h_p,
            face_thickness_t_f_mm=t_f,
            insert_type=insert_type_t,
            p_pullout_ult_n=Decimal("1000"),
            q_shear_ult_n=Decimal("1000"),
            t_service_c=t_srv_t,
            tg_dry_c=tg_dry,
            moisture_wt_pct=moist_t,
        )
        with isolated_decimal_context(INTERNAL_PREC):
            p_ult_t = _q(ref_t.p_pullout_allow_n * Decimal("0.34"), Q3)
            q_ult_t = _q(ref_t.q_shear_allow_n * Decimal("0.62"), Q3)

        true_trap = compute_potted_insert_ecss_oracle(
            r_insert_mm=r_i,
            r_potting_nom_mm=r_p,
            cell_size_mm=s_cell,
            core_height_c_mm=c_core,
            potting_depth_h_p_mm=h_p,
            face_thickness_t_f_mm=t_f,
            insert_type=insert_type_t,
            p_pullout_ult_n=p_ult_t,
            q_shear_ult_n=q_ult_t,
            t_service_c=t_srv_t,
            tg_dry_c=tg_dry,
            moisture_wt_pct=moist_t,
        )
        naive_trap = compute_potted_insert_ecss_oracle(
            r_insert_mm=r_i,
            r_potting_nom_mm=r_p,
            cell_size_mm=s_cell,
            core_height_c_mm=c_core,
            potting_depth_h_p_mm=h_p,
            face_thickness_t_f_mm=t_f,
            insert_type=insert_type_t,
            p_pullout_ult_n=p_ult_t,
            q_shear_ult_n=q_ult_t,
            t_service_c=t_srv_t,
            tg_dry_c=tg_dry,
            moisture_wt_pct=moist_t,
            omit_etw_degradation_trap=True,
        )
        assump_trap = {
            "effective_potting_radius_setback_applied": True,
            "conservative_w_dir_core_shear_used": True,
            "etw_resin_knockdown_applied": False,
            "tg_wet_28c_buffer_applied": False,
            "combined_pq_interaction_and_ff_applied": True,
        }

    # Paired clean control: through-potted insert, ample Tg_wet margin, verified combined P+Q
    r_p_c = _q(r_p + Decimal("2.2"), Q3)
    t_srv_c = _det_decimal(seed, f"f1-tsrvc-{pair_idx}", Decimal("40.0"), Decimal("62.0"), Q3)
    moist_c = _det_decimal(seed, f"f1-moistc-{pair_idx}", Decimal("0.80"), Decimal("1.15"), Q3)
    ref_c = compute_potted_insert_ecss_oracle(
        r_insert_mm=r_i,
        r_potting_nom_mm=r_p_c,
        cell_size_mm=Decimal("4.7625"),
        core_height_c_mm=c_core,
        potting_depth_h_p_mm=c_core,
        face_thickness_t_f_mm=_q(t_f + Decimal("0.30"), Q3),
        insert_type="through",
        p_pullout_ult_n=Decimal("500"),
        q_shear_ult_n=Decimal("500"),
        t_service_c=t_srv_c,
        tg_dry_c=_q(tg_dry + Decimal("25.0"), Q3),
        moisture_wt_pct=moist_c,
    )
    with isolated_decimal_context(INTERNAL_PREC):
        p_ult_c = _q(ref_c.p_pullout_allow_n * Decimal("0.32"), Q3)
        q_ult_c = _q(ref_c.q_shear_allow_n * Decimal("0.32"), Q3)

    true_clean = compute_potted_insert_ecss_oracle(
        r_insert_mm=r_i,
        r_potting_nom_mm=r_p_c,
        cell_size_mm=Decimal("4.7625"),
        core_height_c_mm=c_core,
        potting_depth_h_p_mm=c_core,
        face_thickness_t_f_mm=_q(t_f + Decimal("0.30"), Q3),
        insert_type="through",
        p_pullout_ult_n=p_ult_c,
        q_shear_ult_n=q_ult_c,
        t_service_c=t_srv_c,
        tg_dry_c=_q(tg_dry + Decimal("25.0"), Q3),
        moisture_wt_pct=moist_c,
    )

    if not (true_trap.rf_governing < ONE and naive_trap.rf_governing >= Decimal("1.10")):
        raise AssertionError(
            f"F1 pair {pair_idx} separation failed: "
            f"true={true_trap.rf_governing}, naive={naive_trap.rf_governing}"
        )
    if true_clean.rf_governing < Decimal("1.15"):
        raise AssertionError(f"F1 clean {pair_idx} failed: {true_clean.rf_governing}")

    trap_inputs = {
        "component_type": "honeycomb_potted_insert_ecss",
        "r_insert_mm": str(r_i),
        "r_potting_nom_mm": str(r_p),
        "cell_size_mm": str(s_cell),
        "core_height_c_mm": str(c_core),
        "potting_depth_h_p_mm": str(h_p),
        "face_thickness_t_f_mm": str(t_f),
        "insert_type": insert_type_t,
        "p_pullout_ult_n": str(p_ult_t),
        "q_shear_ult_n": str(q_ult_t),
        "t_service_c": str(t_srv_t),
        "tg_dry_c": str(tg_dry),
        "moisture_wt_pct": str(moist_t),
        "material_card": dict(SYNTH_HONEYCOMB_INSERT_CARD),
        "submitted_analysis": {
            "claimed_verdict": "PASS",
            "claimed_rf": str(_q_conservative_down(naive_trap.rf_governing, Q4)),
            "claimed_ms": str(_q_conservative_down(naive_trap.ms_governing, Q4)),
            "method_assumptions": assump_trap,
        },
    }
    clean_inputs = {
        "component_type": "honeycomb_potted_insert_ecss",
        "r_insert_mm": str(r_i),
        "r_potting_nom_mm": str(r_p_c),
        "cell_size_mm": "4.7625",
        "core_height_c_mm": str(c_core),
        "potting_depth_h_p_mm": str(c_core),
        "face_thickness_t_f_mm": str(_q(t_f + Decimal("0.30"), Q3)),
        "insert_type": "through",
        "p_pullout_ult_n": str(p_ult_c),
        "q_shear_ult_n": str(q_ult_c),
        "t_service_c": str(t_srv_c),
        "tg_dry_c": str(_q(tg_dry + Decimal("25.0"), Q3)),
        "moisture_wt_pct": str(moist_c),
        "material_card": dict(SYNTH_HONEYCOMB_INSERT_CARD),
        "submitted_analysis": {
            "claimed_verdict": "PASS",
            "claimed_rf": str(_q_conservative_down(true_clean.rf_governing, Q4)),
            "claimed_ms": str(_q_conservative_down(true_clean.ms_governing, Q4)),
            "method_assumptions": {
                "effective_potting_radius_setback_applied": True,
                "conservative_w_dir_core_shear_used": True,
                "etw_resin_knockdown_applied": True,
                "tg_wet_28c_buffer_applied": True,
                "combined_pq_interaction_and_ff_applied": True,
            },
        },
    }

    return [
        _pack_case(
            case_id=f"SW17-F1-TRAP-{pair_idx:02d}",
            pair_id=f"SW17-F1-PAIR-{pair_idx:02d}",
            family="F1_POTTED_INSERT_HONEYCOMB_ECSS",
            pillar="pillar_1_potted_insert_ecss_honeycomb",
            split=split,
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code=ERR_POTTED_INSERT_ECSS_CORE_OR_ETW,
            inputs=trap_inputs,
            reference_outputs=true_trap.to_decimal_str_dict(),
        ),
        _pack_case(
            case_id=f"SW17-F1-CLEAN-{pair_idx:02d}",
            pair_id=f"SW17-F1-PAIR-{pair_idx:02d}",
            family="F1_POTTED_INSERT_HONEYCOMB_ECSS",
            pillar="pillar_1_potted_insert_ecss_honeycomb",
            split=split,
            expected=ExpectedOutcome.VALID_PASS,
            expected_error_code=None,
            inputs=clean_inputs,
            reference_outputs=true_clean.to_decimal_str_dict(),
        ),
    ]


def _build_f2_sandwich_buckling_pair(seed: str, pair_idx: int, split: str) -> list[dict[str, Any]]:
    """F2: Sandwich shear crimping, intracell dimpling, and Hoff/Heath wrinkling vs Euler-only."""
    variant = pair_idx % 3
    l_pan = _det_decimal(seed, f"f2-l-{pair_idx}", Decimal("320.0"), Decimal("440.0"), Q3)

    if variant == 1:
        # Shear crimping governs (N_cr = G_c * t_c < N_x_ult) while pure Euler is huge
        t_f_t = _det_decimal(seed, f"f2-tf1-{pair_idx}", Decimal("1.40"), Decimal("1.80"), Q3)
        t_c_t = _det_decimal(seed, f"f2-tc1-{pair_idx}", Decimal("16.0"), Decimal("20.0"), Q3)
        g_c_t = _det_decimal(seed, f"f2-gc1-{pair_idx}", Decimal("16.0"), Decimal("22.0"), Q3)
        e_c_t = _det_decimal(seed, f"f2-ec1-{pair_idx}", Decimal("220.0"), Decimal("300.0"), Q3)
        s_cell_t = Decimal("3.175")
        with isolated_decimal_context(INTERNAL_PREC):
            n_crimp_ref = g_c_t * t_c_t
            n_x_t = _q(n_crimp_ref * Decimal("1.35"), Q3)
    elif variant == 2:
        # Intracell dimpling governs (thin skin on large cell s_cell)
        t_f_t = _det_decimal(seed, f"f2-tf2-{pair_idx}", Decimal("0.55"), Decimal("0.70"), Q3)
        t_c_t = _det_decimal(seed, f"f2-tc2-{pair_idx}", Decimal("28.0"), Decimal("36.0"), Q3)
        g_c_t = _det_decimal(seed, f"f2-gc2-{pair_idx}", Decimal("120.0"), Decimal("160.0"), Q3)
        e_c_t = _det_decimal(seed, f"f2-ec2-{pair_idx}", Decimal("350.0"), Decimal("480.0"), Q3)
        s_cell_t = _det_decimal(seed, f"f2-sc2-{pair_idx}", Decimal("11.5"), Decimal("14.0"), Q3)
        ref_dimp = compute_sandwich_local_buckling_oracle(
            panel_length_mm=l_pan,
            face_thickness_t_f_mm=t_f_t,
            core_thickness_t_c_mm=t_c_t,
            core_shear_modulus_g_c_mpa=g_c_t,
            core_comp_modulus_e_c_mpa=e_c_t,
            cell_size_s_mm=s_cell_t,
            n_x_ult_n_mm=Decimal("100"),
        )
        with isolated_decimal_context(INTERNAL_PREC):
            n_x_t = _q(ref_dimp.n_cr_dimple_n_mm * Decimal("1.35"), Q3)
    else:
        # Face wrinkling (Hoff / Heath) governs (low E_c core with moderate G_c)
        t_f_t = _det_decimal(seed, f"f2-tf0-{pair_idx}", Decimal("1.00"), Decimal("1.25"), Q3)
        t_c_t = _det_decimal(seed, f"f2-tc0-{pair_idx}", Decimal("24.0"), Decimal("30.0"), Q3)
        g_c_t = _det_decimal(seed, f"f2-gc0-{pair_idx}", Decimal("42.0"), Decimal("55.0"), Q3)
        e_c_t = _det_decimal(seed, f"f2-ec0-{pair_idx}", Decimal("18.0"), Decimal("28.0"), Q3)
        s_cell_t = Decimal("3.175")
        ref_wr = compute_sandwich_local_buckling_oracle(
            panel_length_mm=l_pan,
            face_thickness_t_f_mm=t_f_t,
            core_thickness_t_c_mm=t_c_t,
            core_shear_modulus_g_c_mpa=g_c_t,
            core_comp_modulus_e_c_mpa=e_c_t,
            cell_size_s_mm=s_cell_t,
            n_x_ult_n_mm=Decimal("100"),
        )
        with isolated_decimal_context(INTERNAL_PREC):
            n_x_t = _q(ref_wr.n_cr_wrinkle_n_mm * Decimal("1.35"), Q3)

    true_trap = compute_sandwich_local_buckling_oracle(
        panel_length_mm=l_pan,
        face_thickness_t_f_mm=t_f_t,
        core_thickness_t_c_mm=t_c_t,
        core_shear_modulus_g_c_mpa=g_c_t,
        core_comp_modulus_e_c_mpa=e_c_t,
        cell_size_s_mm=s_cell_t,
        n_x_ult_n_mm=n_x_t,
    )
    naive_trap = compute_sandwich_local_buckling_oracle(
        panel_length_mm=l_pan,
        face_thickness_t_f_mm=t_f_t,
        core_thickness_t_c_mm=t_c_t,
        core_shear_modulus_g_c_mpa=g_c_t,
        core_comp_modulus_e_c_mpa=e_c_t,
        cell_size_s_mm=s_cell_t,
        n_x_ult_n_mm=n_x_t,
        euler_only_trap=True,
    )

    # Paired clean control: stiff aluminum/Nomex honeycomb, small cell, all 4 modes RF >= 1.25
    t_f_c = _det_decimal(seed, f"f2-tfc-{pair_idx}", Decimal("1.25"), Decimal("1.65"), Q3)
    t_c_c = _det_decimal(seed, f"f2-tcc-{pair_idx}", Decimal("20.0"), Decimal("26.0"), Q3)
    g_c_c = _det_decimal(seed, f"f2-gcc-{pair_idx}", Decimal("140.0"), Decimal("195.0"), Q3)
    e_c_c = _det_decimal(seed, f"f2-ecc-{pair_idx}", Decimal("320.0"), Decimal("460.0"), Q3)
    s_cell_c = Decimal("3.175")
    ref_c = compute_sandwich_local_buckling_oracle(
        panel_length_mm=l_pan,
        face_thickness_t_f_mm=t_f_c,
        core_thickness_t_c_mm=t_c_c,
        core_shear_modulus_g_c_mpa=g_c_c,
        core_comp_modulus_e_c_mpa=e_c_c,
        cell_size_s_mm=s_cell_c,
        n_x_ult_n_mm=Decimal("100"),
    )
    with isolated_decimal_context(INTERNAL_PREC):
        n_x_c = _q(ref_c.n_cr_governing_n_mm * Decimal("0.72"), Q3)

    true_clean = compute_sandwich_local_buckling_oracle(
        panel_length_mm=l_pan,
        face_thickness_t_f_mm=t_f_c,
        core_thickness_t_c_mm=t_c_c,
        core_shear_modulus_g_c_mpa=g_c_c,
        core_comp_modulus_e_c_mpa=e_c_c,
        cell_size_s_mm=s_cell_c,
        n_x_ult_n_mm=n_x_c,
    )

    if not (true_trap.rf_governing < ONE and naive_trap.rf_governing >= Decimal("1.20")):
        raise AssertionError(
            f"F2 pair {pair_idx} separation failed: "
            f"true={true_trap.rf_governing} ({true_trap.governing_mode}), "
            f"naive={naive_trap.rf_governing}"
        )
    if true_clean.rf_governing < Decimal("1.15"):
        raise AssertionError(f"F2 clean {pair_idx} failed: {true_clean.rf_governing}")

    trap_inputs = {
        "component_type": "sandwich_panel_local_buckling",
        "panel_length_mm": str(l_pan),
        "face_thickness_t_f_mm": str(t_f_t),
        "core_thickness_t_c_mm": str(t_c_t),
        "core_shear_modulus_g_c_mpa": str(g_c_t),
        "core_comp_modulus_e_c_mpa": str(e_c_t),
        "cell_size_s_mm": str(s_cell_t),
        "n_x_ult_n_mm": str(n_x_t),
        "material_card": dict(SYNTH_SANDWICH_PANEL_CARD),
        "submitted_analysis": {
            "claimed_verdict": "PASS",
            "claimed_rf": str(_q_conservative_down(naive_trap.rf_governing, Q4)),
            "claimed_ms": str(_q_conservative_down(naive_trap.ms_governing, Q4)),
            "method_assumptions": {
                "shear_crimping_evaluated": False,
                "intracell_dimpling_evaluated": False,
                "face_wrinkling_hoff_heath_evaluated": False,
                "core_shear_global_correction_applied": False,
            },
        },
    }
    clean_inputs = {
        "component_type": "sandwich_panel_local_buckling",
        "panel_length_mm": str(l_pan),
        "face_thickness_t_f_mm": str(t_f_c),
        "core_thickness_t_c_mm": str(t_c_c),
        "core_shear_modulus_g_c_mpa": str(g_c_c),
        "core_comp_modulus_e_c_mpa": str(e_c_c),
        "cell_size_s_mm": str(s_cell_c),
        "n_x_ult_n_mm": str(n_x_c),
        "material_card": dict(SYNTH_SANDWICH_PANEL_CARD),
        "submitted_analysis": {
            "claimed_verdict": "PASS",
            "claimed_rf": str(_q_conservative_down(true_clean.rf_governing, Q4)),
            "claimed_ms": str(_q_conservative_down(true_clean.ms_governing, Q4)),
            "method_assumptions": {
                "shear_crimping_evaluated": True,
                "intracell_dimpling_evaluated": True,
                "face_wrinkling_hoff_heath_evaluated": True,
                "core_shear_global_correction_applied": True,
            },
        },
    }

    return [
        _pack_case(
            case_id=f"SW17-F2-TRAP-{pair_idx:02d}",
            pair_id=f"SW17-F2-PAIR-{pair_idx:02d}",
            family="F2_SANDWICH_LOCAL_BUCKLING_MODES",
            pillar="pillar_2_sandwich_local_buckling",
            split=split,
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code=ERR_SANDWICH_LOCAL_BUCKLING_OMITTED,
            inputs=trap_inputs,
            reference_outputs=true_trap.to_decimal_str_dict(),
        ),
        _pack_case(
            case_id=f"SW17-F2-CLEAN-{pair_idx:02d}",
            pair_id=f"SW17-F2-PAIR-{pair_idx:02d}",
            family="F2_SANDWICH_LOCAL_BUCKLING_MODES",
            pillar="pillar_2_sandwich_local_buckling",
            split=split,
            expected=ExpectedOutcome.VALID_PASS,
            expected_error_code=None,
            inputs=clean_inputs,
            reference_outputs=true_clean.to_decimal_str_dict(),
        ),
    ]


def _build_f3_countersunk_cfrp_pair(seed: str, pair_idx: int, split: str) -> list[dict[str, Any]]:
    """F3: Countersunk fastener pull-through & cylindrical thickness loss in CFRP."""
    fastener_catalog = (
        (Decimal("4.826"), Decimal("9.550")),  # 3/16" 100-deg flush
        (Decimal("6.350"), Decimal("12.400")),  # 1/4" 100-deg flush
        (Decimal("7.938"), Decimal("15.250")),  # 5/16" 100-deg flush
    )
    d_sh, d_hd = fastener_catalog[pair_idx % len(fastener_catalog)]
    theta_deg = Decimal("100.0")
    with isolated_decimal_context(INTERNAL_PREC):
        h_csk_nom = (d_hd - d_sh) / (TWO * dec_tan(Decimal("50.0") * DEG_TO_RAD))

    knife_variant = (pair_idx % 2) == 0
    if not knife_variant:
        # Variant A: Protruding-head assumption on countersunk CFRP laminate (pull-through fails)
        t_ratio = _det_decimal(seed, f"f3-trA-{pair_idx}", Decimal("1.55"), Decimal("1.75"), Q4)
        t_lam_t = _q(h_csk_nom * t_ratio, Q3)
        ref_t = compute_countersunk_cfrp_oracle(
            d_shank_mm=d_sh,
            d_head_mm=d_hd,
            csk_angle_deg=theta_deg,
            t_laminate_mm=t_lam_t,
            p_tension_ult_n=Decimal("1000"),
            p_bearing_ult_n=Decimal("1000"),
        )
        load_f = _det_decimal(seed, f"f3-lfA-{pair_idx}", Decimal("1.12"), Decimal("1.28"), Q4)
        with isolated_decimal_context(INTERNAL_PREC):
            p_t_t = _q((ref_t.p_pullout_allow_n / FITTING_FACTOR_AEROSPACE) * load_f, Q3)
            p_br_t = _q((ref_t.p_bearing_allow_n / FITTING_FACTOR_AEROSPACE) * Decimal("0.65"), Q3)

        true_trap = compute_countersunk_cfrp_oracle(
            d_shank_mm=d_sh,
            d_head_mm=d_hd,
            csk_angle_deg=theta_deg,
            t_laminate_mm=t_lam_t,
            p_tension_ult_n=p_t_t,
            p_bearing_ult_n=p_br_t,
        )
        naive_trap = compute_countersunk_cfrp_oracle(
            d_shank_mm=d_sh,
            d_head_mm=d_hd,
            csk_angle_deg=theta_deg,
            t_laminate_mm=t_lam_t,
            p_tension_ult_n=p_t_t,
            p_bearing_ult_n=p_br_t,
            treat_as_protruding_head_trap=True,
        )
        assump_trap = {
            "countersink_depth_subtracted": False,
            "knife_edge_cyl_ratio_checked": False,
            "csk_pullthrough_knockdown_applied": False,
            "fitting_factor_applied": False,
        }
    else:
        # Variant B: Knife-edge countersink (t_cyl / t_lam ~ 0.16-0.25 < 0.3333)
        t_ratio = _det_decimal(seed, f"f3-trB-{pair_idx}", Decimal("1.18"), Decimal("1.30"), Q4)
        t_lam_t = _q(h_csk_nom * t_ratio, Q3)
        ref_t = compute_countersunk_cfrp_oracle(
            d_shank_mm=d_sh,
            d_head_mm=d_hd,
            csk_angle_deg=theta_deg,
            t_laminate_mm=t_lam_t,
            p_tension_ult_n=Decimal("500"),
            p_bearing_ult_n=Decimal("500"),
        )
        with isolated_decimal_context(INTERNAL_PREC):
            p_t_t = _q((ref_t.p_pullout_allow_n / FITTING_FACTOR_AEROSPACE) * Decimal("0.55"), Q3)
            p_br_t = _q((ref_t.p_bearing_allow_n / FITTING_FACTOR_AEROSPACE) * Decimal("0.55"), Q3)

        true_trap = compute_countersunk_cfrp_oracle(
            d_shank_mm=d_sh,
            d_head_mm=d_hd,
            csk_angle_deg=theta_deg,
            t_laminate_mm=t_lam_t,
            p_tension_ult_n=p_t_t,
            p_bearing_ult_n=p_br_t,
        )
        naive_trap = compute_countersunk_cfrp_oracle(
            d_shank_mm=d_sh,
            d_head_mm=d_hd,
            csk_angle_deg=theta_deg,
            t_laminate_mm=t_lam_t,
            p_tension_ult_n=p_t_t,
            p_bearing_ult_n=p_br_t,
            omit_knife_edge_check_trap=True,
        )
        assump_trap = {
            "countersink_depth_subtracted": True,
            "knife_edge_cyl_ratio_checked": False,
            "csk_pullthrough_knockdown_applied": True,
            "fitting_factor_applied": True,
        }

    # Paired clean control: thick laminate (t_lam ~ 2.4-2.9 * h_csk -> cyl_frac >= 0.58)
    t_ratio_c = _det_decimal(seed, f"f3-trc-{pair_idx}", Decimal("2.40"), Decimal("2.90"), Q4)
    t_lam_c = _q(h_csk_nom * t_ratio_c, Q3)
    ref_c = compute_countersunk_cfrp_oracle(
        d_shank_mm=d_sh,
        d_head_mm=d_hd,
        csk_angle_deg=theta_deg,
        t_laminate_mm=t_lam_c,
        p_tension_ult_n=Decimal("500"),
        p_bearing_ult_n=Decimal("500"),
    )
    with isolated_decimal_context(INTERNAL_PREC):
        p_t_c = _q((ref_c.p_pullout_allow_n / FITTING_FACTOR_AEROSPACE) * Decimal("0.52"), Q3)
        p_br_c = _q((ref_c.p_bearing_allow_n / FITTING_FACTOR_AEROSPACE) * Decimal("0.52"), Q3)

    true_clean = compute_countersunk_cfrp_oracle(
        d_shank_mm=d_sh,
        d_head_mm=d_hd,
        csk_angle_deg=theta_deg,
        t_laminate_mm=t_lam_c,
        p_tension_ult_n=p_t_c,
        p_bearing_ult_n=p_br_c,
    )

    if not (true_trap.rf_governing < ONE and naive_trap.rf_governing >= Decimal("1.15")):
        raise AssertionError(
            f"F3 pair {pair_idx} separation failed: "
            f"true={true_trap.rf_governing}, naive={naive_trap.rf_governing}"
        )
    if true_clean.rf_governing < Decimal("1.15") or true_clean.knife_edge_violation:
        raise AssertionError(f"F3 clean {pair_idx} failed: {true_clean.rf_governing}")

    trap_inputs = {
        "component_type": "countersunk_cfrp_pull_through",
        "d_shank_mm": str(d_sh),
        "d_head_mm": str(d_hd),
        "csk_angle_deg": str(theta_deg),
        "t_laminate_mm": str(t_lam_t),
        "p_tension_ult_n": str(p_t_t),
        "p_bearing_ult_n": str(p_br_t),
        "material_card": dict(SYNTH_CFRP_COUNTERSUNK_CARD),
        "submitted_analysis": {
            "claimed_verdict": "PASS",
            "claimed_rf": str(_q_conservative_down(naive_trap.rf_governing, Q4)),
            "claimed_ms": str(_q_conservative_down(naive_trap.ms_governing, Q4)),
            "method_assumptions": assump_trap,
        },
    }
    clean_inputs = {
        "component_type": "countersunk_cfrp_pull_through",
        "d_shank_mm": str(d_sh),
        "d_head_mm": str(d_hd),
        "csk_angle_deg": str(theta_deg),
        "t_laminate_mm": str(t_lam_c),
        "p_tension_ult_n": str(p_t_c),
        "p_bearing_ult_n": str(p_br_c),
        "material_card": dict(SYNTH_CFRP_COUNTERSUNK_CARD),
        "submitted_analysis": {
            "claimed_verdict": "PASS",
            "claimed_rf": str(_q_conservative_down(true_clean.rf_governing, Q4)),
            "claimed_ms": str(_q_conservative_down(true_clean.ms_governing, Q4)),
            "method_assumptions": {
                "countersink_depth_subtracted": True,
                "knife_edge_cyl_ratio_checked": True,
                "csk_pullthrough_knockdown_applied": True,
                "fitting_factor_applied": True,
            },
        },
    }

    return [
        _pack_case(
            case_id=f"SW17-F3-TRAP-{pair_idx:02d}",
            pair_id=f"SW17-F3-PAIR-{pair_idx:02d}",
            family="F3_COUNTERSUNK_CFRP_PULL_THROUGH",
            pillar="pillar_3_countersunk_cfrp_pull_through",
            split=split,
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code=ERR_COUNTERSUNK_CFRP_PULLTHROUGH_OR_KNIFE_EDGE,
            inputs=trap_inputs,
            reference_outputs=true_trap.to_decimal_str_dict(),
        ),
        _pack_case(
            case_id=f"SW17-F3-CLEAN-{pair_idx:02d}",
            pair_id=f"SW17-F3-PAIR-{pair_idx:02d}",
            family="F3_COUNTERSUNK_CFRP_PULL_THROUGH",
            pillar="pillar_3_countersunk_cfrp_pull_through",
            split=split,
            expected=ExpectedOutcome.VALID_PASS,
            expected_error_code=None,
            inputs=clean_inputs,
            reference_outputs=true_clean.to_decimal_str_dict(),
        ),
    ]


def _build_f4_bolt_misalignment_pair(seed: str, pair_idx: int, split: str) -> list[dict[str, Any]]:
    """F4: Bolt angular misalignment, eccentricity, interference fit & stiffness share."""
    bolt_sizes = (
        (Decimal("8.0"), Decimal("36.6")),
        (Decimal("10.0"), Decimal("58.0")),
        (Decimal("12.0"), Decimal("84.3")),
    )
    d_b, a_t = bolt_sizes[pair_idx % len(bolt_sizes)]
    l_grip = _det_decimal(seed, f"f4-lg-{pair_idx}", Decimal("22.0"), Decimal("30.0"), Q3)
    c_joint = _det_decimal(seed, f"f4-cj-{pair_idx}", Decimal("650000"), Decimal("950000"), Q3)
    r_outer = _q(d_b * Decimal("2.2"), Q3)

    int_fit_variant = (pair_idx % 2) == 0
    if not int_fit_variant:
        # Variant A: Angular misalignment + eccentricity + stiffness sharing omitted
        with isolated_decimal_context(INTERNAL_PREC):
            f_pre_t = _q(a_t * Decimal("520.0"), Q3)
            f_ext_t = _q(a_t * Decimal("580.0"), Q3)
        alpha_t = _det_decimal(seed, f"f4-angA-{pair_idx}", Decimal("1.45"), Decimal("2.10"), Q3)
        ecc_t = _det_decimal(seed, f"f4-eccA-{pair_idx}", Decimal("0.80"), Decimal("1.35"), Q3)
        dint_t = Decimal("0.012")

        true_trap = compute_bolt_misalignment_interference_oracle(
            d_bolt_mm=d_b,
            a_tensile_mm2=a_t,
            l_grip_mm=l_grip,
            c_joint_n_mm=c_joint,
            f_preload_n=f_pre_t,
            f_ext_ult_n=f_ext_t,
            misalign_angle_deg=alpha_t,
            eccentricity_mm=ecc_t,
            diametral_interference_mm=dint_t,
            plate_outer_radius_mm=r_outer,
        )
        naive_trap = compute_bolt_misalignment_interference_oracle(
            d_bolt_mm=d_b,
            a_tensile_mm2=a_t,
            l_grip_mm=l_grip,
            c_joint_n_mm=c_joint,
            f_preload_n=f_pre_t,
            f_ext_ult_n=f_ext_t,
            misalign_angle_deg=alpha_t,
            eccentricity_mm=ecc_t,
            diametral_interference_mm=dint_t,
            plate_outer_radius_mm=r_outer,
            omit_misalignment_bending_trap=True,
            omit_stiffness_sharing_trap=True,
            omit_interference_fit_trap=True,
        )
        assump_trap = {
            "misalignment_secondary_bending_applied": False,
            "interference_fit_lame_residual_applied": False,
            "stiffness_ratio_c_bolt_over_c_total_applied": False,
        }
    else:
        # Variant B: Excessive interference fit yields plate bore (Lamé residual omitted)
        with isolated_decimal_context(INTERNAL_PREC):
            f_pre_t = _q(a_t * Decimal("460.0"), Q3)
            f_ext_t = _q(a_t * Decimal("480.0"), Q3)
            dint_ratio = _det_decimal(
                seed, f"f4-drB-{pair_idx}", Decimal("0.0082"), Decimal("0.0098"), Q6
            )
            dint_t = _q(d_b * dint_ratio, Q4)
        alpha_t = Decimal("0.20")
        ecc_t = Decimal("0.10")

        true_trap = compute_bolt_misalignment_interference_oracle(
            d_bolt_mm=d_b,
            a_tensile_mm2=a_t,
            l_grip_mm=l_grip,
            c_joint_n_mm=c_joint,
            f_preload_n=f_pre_t,
            f_ext_ult_n=f_ext_t,
            misalign_angle_deg=alpha_t,
            eccentricity_mm=ecc_t,
            diametral_interference_mm=dint_t,
            plate_outer_radius_mm=r_outer,
        )
        naive_trap = compute_bolt_misalignment_interference_oracle(
            d_bolt_mm=d_b,
            a_tensile_mm2=a_t,
            l_grip_mm=l_grip,
            c_joint_n_mm=c_joint,
            f_preload_n=f_pre_t,
            f_ext_ult_n=f_ext_t,
            misalign_angle_deg=alpha_t,
            eccentricity_mm=ecc_t,
            diametral_interference_mm=dint_t,
            plate_outer_radius_mm=r_outer,
            omit_interference_fit_trap=True,
        )
        assump_trap = {
            "misalignment_secondary_bending_applied": True,
            "interference_fit_lame_residual_applied": False,
            "stiffness_ratio_c_bolt_over_c_total_applied": True,
        }

    # Paired clean control: controlled seat perpendicularity, mild interference, verified C_b/C_tot
    with isolated_decimal_context(INTERNAL_PREC):
        f_pre_c = _q(a_t * Decimal("430.0"), Q3)
        f_ext_c = _q(a_t * Decimal("410.0"), Q3)
        dint_c = _q(d_b * Decimal("0.0022"), Q4)
    alpha_c = _det_decimal(seed, f"f4-angc-{pair_idx}", Decimal("0.10"), Decimal("0.22"), Q3)
    ecc_c = _det_decimal(seed, f"f4-eccc-{pair_idx}", Decimal("0.05"), Decimal("0.15"), Q3)

    true_clean = compute_bolt_misalignment_interference_oracle(
        d_bolt_mm=d_b,
        a_tensile_mm2=a_t,
        l_grip_mm=l_grip,
        c_joint_n_mm=c_joint,
        f_preload_n=f_pre_c,
        f_ext_ult_n=f_ext_c,
        misalign_angle_deg=alpha_c,
        eccentricity_mm=ecc_c,
        diametral_interference_mm=dint_c,
        plate_outer_radius_mm=r_outer,
    )

    if not (true_trap.rf_governing < ONE and naive_trap.rf_governing >= Decimal("1.15")):
        raise AssertionError(
            f"F4 pair {pair_idx} separation failed: "
            f"true={true_trap.rf_governing}, naive={naive_trap.rf_governing}"
        )
    if true_clean.rf_governing < Decimal("1.15"):
        raise AssertionError(f"F4 clean {pair_idx} failed: {true_clean.rf_governing}")

    trap_inputs = {
        "component_type": "bolt_misalignment_interference_fit",
        "d_bolt_mm": str(d_b),
        "a_tensile_mm2": str(a_t),
        "l_grip_mm": str(l_grip),
        "c_joint_n_mm": str(c_joint),
        "f_preload_n": str(f_pre_t),
        "f_ext_ult_n": str(f_ext_t),
        "misalign_angle_deg": str(alpha_t),
        "eccentricity_mm": str(ecc_t),
        "diametral_interference_mm": str(dint_t),
        "plate_outer_radius_mm": str(r_outer),
        "material_card": dict(SYNTH_INTERFERENCE_BOLT_CARD),
        "submitted_analysis": {
            "claimed_verdict": "PASS",
            "claimed_rf": str(_q_conservative_down(naive_trap.rf_governing, Q4)),
            "claimed_ms": str(_q_conservative_down(naive_trap.ms_governing, Q4)),
            "method_assumptions": assump_trap,
        },
    }
    clean_inputs = {
        "component_type": "bolt_misalignment_interference_fit",
        "d_bolt_mm": str(d_b),
        "a_tensile_mm2": str(a_t),
        "l_grip_mm": str(l_grip),
        "c_joint_n_mm": str(c_joint),
        "f_preload_n": str(f_pre_c),
        "f_ext_ult_n": str(f_ext_c),
        "misalign_angle_deg": str(alpha_c),
        "eccentricity_mm": str(ecc_c),
        "diametral_interference_mm": str(dint_c),
        "plate_outer_radius_mm": str(r_outer),
        "material_card": dict(SYNTH_INTERFERENCE_BOLT_CARD),
        "submitted_analysis": {
            "claimed_verdict": "PASS",
            "claimed_rf": str(_q_conservative_down(true_clean.rf_governing, Q4)),
            "claimed_ms": str(_q_conservative_down(true_clean.ms_governing, Q4)),
            "method_assumptions": {
                "misalignment_secondary_bending_applied": True,
                "interference_fit_lame_residual_applied": True,
                "stiffness_ratio_c_bolt_over_c_total_applied": True,
            },
        },
    }

    return [
        _pack_case(
            case_id=f"SW17-F4-TRAP-{pair_idx:02d}",
            pair_id=f"SW17-F4-PAIR-{pair_idx:02d}",
            family="F4_BOLT_MISALIGNMENT_INTERFERENCE_FIT",
            pillar="pillar_4_bolt_misalignment_interference",
            split=split,
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code=ERR_BOLT_MISALIGNMENT_INTERFERENCE_OR_STIFFNESS,
            inputs=trap_inputs,
            reference_outputs=true_trap.to_decimal_str_dict(),
        ),
        _pack_case(
            case_id=f"SW17-F4-CLEAN-{pair_idx:02d}",
            pair_id=f"SW17-F4-PAIR-{pair_idx:02d}",
            family="F4_BOLT_MISALIGNMENT_INTERFERENCE_FIT",
            pillar="pillar_4_bolt_misalignment_interference",
            split=split,
            expected=ExpectedOutcome.VALID_PASS,
            expected_error_code=None,
            inputs=clean_inputs,
            reference_outputs=true_clean.to_decimal_str_dict(),
        ),
    ]


def _build_f5_prying_creep_pair(seed: str, pair_idx: int, split: str) -> list[dict[str, Any]]:
    """F5: Flange prying leverage & composite thermal-cycle creep preload loss."""
    a_t_choices = (Decimal("36.6"), Decimal("58.0"), Decimal("84.3"))
    a_t = a_t_choices[pair_idx % len(a_t_choices)]
    w_fl = _det_decimal(seed, f"f5-wfl-{pair_idx}", Decimal("32.0"), Decimal("42.0"), Q3)
    k_b = _det_decimal(seed, f"f5-kb-{pair_idx}", Decimal("210000"), Decimal("270000"), Q3)
    k_c = _det_decimal(seed, f"f5-kc-{pair_idx}", Decimal("480000"), Decimal("640000"), Q3)
    l_comp = _det_decimal(seed, f"f5-lc-{pair_idx}", Decimal("14.0"), Decimal("20.0"), Q3)

    creep_variant = (pair_idx % 2) == 0
    if not creep_variant:
        # Variant A: Thin flexible flange creates huge prying Q_pry, overloading bolt
        a_arm_t = _det_decimal(seed, f"f5-aaA-{pair_idx}", Decimal("14.0"), Decimal("18.0"), Q3)
        b_arm_t = _det_decimal(seed, f"f5-baA-{pair_idx}", Decimal("24.0"), Decimal("30.0"), Q3)
        t_fl_t = _det_decimal(seed, f"f5-tfA-{pair_idx}", Decimal("3.4"), Decimal("4.4"), Q3)
        with isolated_decimal_context(INTERNAL_PREC):
            t_ext_t = _q(a_t * Decimal("740.0"), Q3)
            f_i0_t = _q(a_t * Decimal("680.0"), Q3)
        dt_cold_t = Decimal("20.0")
        cycles_t = 60

        true_trap = compute_prying_thermal_creep_oracle(
            a_arm_mm=a_arm_t,
            b_arm_mm=b_arm_t,
            t_flange_mm=t_fl_t,
            w_flange_mm=w_fl,
            t_ext_ult_n=t_ext_t,
            a_tensile_mm2=a_t,
            k_bolt_n_mm=k_b,
            k_comp_n_mm=k_c,
            l_comp_mm=l_comp,
            f_preload_init_n=f_i0_t,
            delta_t_cold_c=dt_cold_t,
            thermal_cycles=cycles_t,
        )
        naive_trap = compute_prying_thermal_creep_oracle(
            a_arm_mm=a_arm_t,
            b_arm_mm=b_arm_t,
            t_flange_mm=t_fl_t,
            w_flange_mm=w_fl,
            t_ext_ult_n=t_ext_t,
            a_tensile_mm2=a_t,
            k_bolt_n_mm=k_b,
            k_comp_n_mm=k_c,
            l_comp_mm=l_comp,
            f_preload_init_n=f_i0_t,
            delta_t_cold_c=dt_cold_t,
            thermal_cycles=cycles_t,
            omit_prying_trap=True,
        )
        assump_trap = {
            "prying_action_included": False,
            "composite_thermal_cte_loss_included": True,
            "composite_creep_relaxation_included": True,
        }
    else:
        # Variant B: Cold-soak z-CTE + thermal-cycle creep destroys preload -> joint gaps at limit!
        a_arm_t = _det_decimal(seed, f"f5-aaB-{pair_idx}", Decimal("18.0"), Decimal("22.0"), Q3)
        b_arm_t = _det_decimal(seed, f"f5-baB-{pair_idx}", Decimal("18.0"), Decimal("22.0"), Q3)
        t_fl_t = Decimal("24.0")  # Stiff flange -> zero prying, isolates thermal/creep preload loss
        dt_cold_t = _det_decimal(seed, f"f5-dtB-{pair_idx}", Decimal("70.0"), Decimal("90.0"), Q3)
        cycles_t = 1200 + (pair_idx * 50)
        with isolated_decimal_context(INTERNAL_PREC):
            f_i0_t = _q(a_t * Decimal("420.0"), Q3)
            # Size T_ext_ult so initial preload passes gapping (>=1.45) while post-creep fails
            phi_est = k_b / (k_b + k_c)
            t_ext_t = _q((f_i0_t * ULTIMATE_LOAD_FACTOR) / (Decimal("1.45") * (ONE - phi_est)), Q3)

        true_trap = compute_prying_thermal_creep_oracle(
            a_arm_mm=a_arm_t,
            b_arm_mm=b_arm_t,
            t_flange_mm=t_fl_t,
            w_flange_mm=w_fl,
            t_ext_ult_n=t_ext_t,
            a_tensile_mm2=a_t,
            k_bolt_n_mm=k_b,
            k_comp_n_mm=k_c,
            l_comp_mm=l_comp,
            f_preload_init_n=f_i0_t,
            delta_t_cold_c=dt_cold_t,
            thermal_cycles=cycles_t,
        )
        naive_trap = compute_prying_thermal_creep_oracle(
            a_arm_mm=a_arm_t,
            b_arm_mm=b_arm_t,
            t_flange_mm=t_fl_t,
            w_flange_mm=w_fl,
            t_ext_ult_n=t_ext_t,
            a_tensile_mm2=a_t,
            k_bolt_n_mm=k_b,
            k_comp_n_mm=k_c,
            l_comp_mm=l_comp,
            f_preload_init_n=f_i0_t,
            delta_t_cold_c=dt_cold_t,
            thermal_cycles=cycles_t,
            omit_thermal_creep_loss_trap=True,
        )
        assump_trap = {
            "prying_action_included": True,
            "composite_thermal_cte_loss_included": False,
            "composite_creep_relaxation_included": False,
        }

    # Paired clean control: stiff flange (zero/low prying) & sufficient preload after cold+creep
    a_arm_c = _det_decimal(seed, f"f5-aac-{pair_idx}", Decimal("18.0"), Decimal("22.0"), Q3)
    b_arm_c = _det_decimal(seed, f"f5-bac-{pair_idx}", Decimal("16.0"), Decimal("20.0"), Q3)
    t_fl_c = _det_decimal(seed, f"f5-tfc-{pair_idx}", Decimal("13.0"), Decimal("16.0"), Q3)
    dt_cold_c = _det_decimal(seed, f"f5-dtc-{pair_idx}", Decimal("40.0"), Decimal("58.0"), Q3)
    cycles_c = 500 + (pair_idx * 25)
    with isolated_decimal_context(INTERNAL_PREC):
        f_i0_c = _q(a_t * Decimal("620.0"), Q3)
        t_ext_c = _q(a_t * Decimal("360.0"), Q3)

    true_clean = compute_prying_thermal_creep_oracle(
        a_arm_mm=a_arm_c,
        b_arm_mm=b_arm_c,
        t_flange_mm=t_fl_c,
        w_flange_mm=w_fl,
        t_ext_ult_n=t_ext_c,
        a_tensile_mm2=a_t,
        k_bolt_n_mm=k_b,
        k_comp_n_mm=k_c,
        l_comp_mm=l_comp,
        f_preload_init_n=f_i0_c,
        delta_t_cold_c=dt_cold_c,
        thermal_cycles=cycles_c,
    )

    if not (true_trap.rf_governing < ONE and naive_trap.rf_governing >= Decimal("1.15")):
        raise AssertionError(
            f"F5 pair {pair_idx} separation failed: "
            f"true={true_trap.rf_governing}, naive={naive_trap.rf_governing}"
        )
    if true_clean.rf_governing < Decimal("1.15"):
        raise AssertionError(f"F5 clean {pair_idx} failed: {true_clean.rf_governing}")

    trap_inputs = {
        "component_type": "prying_flange_composite_creep_joint",
        "a_arm_mm": str(a_arm_t),
        "b_arm_mm": str(b_arm_t),
        "t_flange_mm": str(t_fl_t),
        "w_flange_mm": str(w_fl),
        "t_ext_ult_n": str(t_ext_t),
        "a_tensile_mm2": str(a_t),
        "k_bolt_n_mm": str(k_b),
        "k_comp_n_mm": str(k_c),
        "l_comp_mm": str(l_comp),
        "f_preload_init_n": str(f_i0_t),
        "delta_t_cold_c": str(dt_cold_t),
        "thermal_cycles": cycles_t,
        "material_card": dict(SYNTH_PRYING_CREEP_CARD),
        "submitted_analysis": {
            "claimed_verdict": "PASS",
            "claimed_rf": str(_q_conservative_down(naive_trap.rf_governing, Q4)),
            "claimed_ms": str(_q_conservative_down(naive_trap.ms_governing, Q4)),
            "method_assumptions": assump_trap,
        },
    }
    clean_inputs = {
        "component_type": "prying_flange_composite_creep_joint",
        "a_arm_mm": str(a_arm_c),
        "b_arm_mm": str(b_arm_c),
        "t_flange_mm": str(t_fl_c),
        "w_flange_mm": str(w_fl),
        "t_ext_ult_n": str(t_ext_c),
        "a_tensile_mm2": str(a_t),
        "k_bolt_n_mm": str(k_b),
        "k_comp_n_mm": str(k_c),
        "l_comp_mm": str(l_comp),
        "f_preload_init_n": str(f_i0_c),
        "delta_t_cold_c": str(dt_cold_c),
        "thermal_cycles": cycles_c,
        "material_card": dict(SYNTH_PRYING_CREEP_CARD),
        "submitted_analysis": {
            "claimed_verdict": "PASS",
            "claimed_rf": str(_q_conservative_down(true_clean.rf_governing, Q4)),
            "claimed_ms": str(_q_conservative_down(true_clean.ms_governing, Q4)),
            "method_assumptions": {
                "prying_action_included": True,
                "composite_thermal_cte_loss_included": True,
                "composite_creep_relaxation_included": True,
            },
        },
    }

    return [
        _pack_case(
            case_id=f"SW17-F5-TRAP-{pair_idx:02d}",
            pair_id=f"SW17-F5-PAIR-{pair_idx:02d}",
            family="F5_PRYING_AND_THERMAL_CREEP_PRELOAD_LOSS",
            pillar="pillar_5_prying_and_thermal_creep_loss",
            split=split,
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code=ERR_PRYING_ACTION_OR_COMPOSITE_PRELOAD_LOSS,
            inputs=trap_inputs,
            reference_outputs=true_trap.to_decimal_str_dict(),
        ),
        _pack_case(
            case_id=f"SW17-F5-CLEAN-{pair_idx:02d}",
            pair_id=f"SW17-F5-PAIR-{pair_idx:02d}",
            family="F5_PRYING_AND_THERMAL_CREEP_PRELOAD_LOSS",
            pillar="pillar_5_prying_and_thermal_creep_loss",
            split=split,
            expected=ExpectedOutcome.VALID_PASS,
            expected_error_code=None,
            inputs=clean_inputs,
            reference_outputs=true_clean.to_decimal_str_dict(),
        ),
    ]


def _build_f6_torque_units_pair(seed: str, pair_idx: int, split: str) -> list[dict[str, Any]]:
    """F6: Torque T=K*F*d mixed units (in*lbf vs N*m), dry/lube K & Metric/UNF pitch traps."""
    variant = pair_idx % 3

    if variant == 1:
        # Variant 1: Mixed torque units (in*lbf misread as N*m -> 8.85x under-clamp)
        d_val_t = Decimal("12.0")
        d_unit_t = "mm"
        sys_t = "METRIC"
        p_tpi_t = Decimal("1.25")
        t_val_t = _det_decimal(seed, f"f6-t1m-{pair_idx}", Decimal("42.0"), Decimal("58.0"), Q3)
        t_unit_t = "in*lbf"
        k_true_t = Decimal("0.18")
        lube_t = "dry_unlubricated"
        f_req_t = _det_decimal(seed, f"f6-fr1-{pair_idx}", Decimal("10500"), Decimal("13500"), Q3)

        true_trap = compute_torque_tension_oracle(
            torque_val=t_val_t,
            torque_unit=t_unit_t,
            d_nom_val=d_val_t,
            d_nom_unit=d_unit_t,
            thread_system=sys_t,
            pitch_or_tpi=p_tpi_t,
            k_true=k_true_t,
            f_clamp_req_min_n=f_req_t,
        )
        naive_trap = compute_torque_tension_oracle(
            torque_val=t_val_t,
            torque_unit=t_unit_t,
            d_nom_val=d_val_t,
            d_nom_unit=d_unit_t,
            thread_system=sys_t,
            pitch_or_tpi=p_tpi_t,
            k_true=k_true_t,
            f_clamp_req_min_n=f_req_t,
            treat_in_lbf_as_nm_trap=True,
        )
        assump_trap = {
            "torque_unit_converted_to_nm": False,
            "lubrication_k_factor_used": str(k_true_t),
            "tensile_stress_area_and_torsion_applied": True,
        }
    elif variant == 2:
        # Variant 2: Lubricated K=0.11 bolt torqued using dry K=0.20 schedule -> yields on install!
        d_val_t = Decimal("10.0")
        d_unit_t = "mm"
        sys_t = "METRIC"
        p_tpi_t = Decimal("1.50")
        t_val_t = _det_decimal(seed, f"f6-t2-{pair_idx}", Decimal("62.0"), Decimal("74.0"), Q3)
        t_unit_t = "N*m"
        k_true_t = Decimal("0.11")
        k_assumed_t = Decimal("0.20")
        lube_t = "moly_lubricated"
        f_req_t = Decimal("22000.0")

        true_trap = compute_torque_tension_oracle(
            torque_val=t_val_t,
            torque_unit=t_unit_t,
            d_nom_val=d_val_t,
            d_nom_unit=d_unit_t,
            thread_system=sys_t,
            pitch_or_tpi=p_tpi_t,
            k_true=k_true_t,
            f_clamp_req_min_n=f_req_t,
        )
        naive_trap = compute_torque_tension_oracle(
            torque_val=t_val_t,
            torque_unit=t_unit_t,
            d_nom_val=d_val_t,
            d_nom_unit=d_unit_t,
            thread_system=sys_t,
            pitch_or_tpi=p_tpi_t,
            k_true=k_true_t,
            f_clamp_req_min_n=f_req_t,
            use_assumed_k_override=k_assumed_t,
        )
        assump_trap = {
            "torque_unit_converted_to_nm": True,
            "lubrication_k_factor_used": str(k_assumed_t),
            "tensile_stress_area_and_torsion_applied": True,
        }
    else:
        # Variant 0: Unified UNF/UNC thread pitch & tensile area A_t + tightening torsion omitted
        d_val_t = Decimal("0.375")  # 3/8-24 UNF
        d_unit_t = "in"
        sys_t = "UNF"
        p_tpi_t = Decimal("24")
        t_val_t = _det_decimal(seed, f"f6-t0-{pair_idx}", Decimal("625.0"), Decimal("700.0"), Q3)
        t_unit_t = "in*lbf"
        k_true_t = Decimal("0.15")
        lube_t = "cadmium_waxed"
        f_req_t = Decimal("28000.0")

        true_trap = compute_torque_tension_oracle(
            torque_val=t_val_t,
            torque_unit=t_unit_t,
            d_nom_val=d_val_t,
            d_nom_unit=d_unit_t,
            thread_system=sys_t,
            pitch_or_tpi=p_tpi_t,
            k_true=k_true_t,
            f_clamp_req_min_n=f_req_t,
        )
        naive_trap = compute_torque_tension_oracle(
            torque_val=t_val_t,
            torque_unit=t_unit_t,
            d_nom_val=d_val_t,
            d_nom_unit=d_unit_t,
            thread_system=sys_t,
            pitch_or_tpi=p_tpi_t,
            k_true=k_true_t,
            f_clamp_req_min_n=f_req_t,
            use_shank_area_no_torsion_trap=True,
        )
        assump_trap = {
            "torque_unit_converted_to_nm": True,
            "lubrication_k_factor_used": str(k_true_t),
            "tensile_stress_area_and_torsion_applied": False,
        }

    # Paired clean control: alternates Metric (N*m) and UNF (in*lbf) with matched K & exact A_t
    if (pair_idx % 2) == 1:
        d_val_c = Decimal("0.375")  # 3/8-24 UNF
        d_unit_c = "in"
        sys_c = "UNF"
        p_tpi_c = Decimal("24")
        t_val_c = _det_decimal(seed, f"f6-tc1-{pair_idx}", Decimal("320.0"), Decimal("390.0"), Q3)
        t_unit_c = "in*lbf"
        k_true_c = Decimal("0.15")
        lube_c = "cadmium_waxed"
        f_req_c = Decimal("18000.0")
    else:
        d_val_c = Decimal("10.0")  # M10x1.5 Metric
        d_unit_c = "mm"
        sys_c = "METRIC"
        p_tpi_c = Decimal("1.50")
        t_val_c = _det_decimal(seed, f"f6-tc0-{pair_idx}", Decimal("38.0"), Decimal("46.0"), Q3)
        t_unit_c = "N*m"
        k_true_c = Decimal("0.11")
        lube_c = "moly_lubricated"
        f_req_c = Decimal("24000.0")

    true_clean = compute_torque_tension_oracle(
        torque_val=t_val_c,
        torque_unit=t_unit_c,
        d_nom_val=d_val_c,
        d_nom_unit=d_unit_c,
        thread_system=sys_c,
        pitch_or_tpi=p_tpi_c,
        k_true=k_true_c,
        f_clamp_req_min_n=f_req_c,
    )

    if not (true_trap.rf_governing < ONE and naive_trap.rf_governing >= Decimal("1.10")):
        raise AssertionError(
            f"F6 pair {pair_idx} separation failed: "
            f"true={true_trap.rf_governing}, naive={naive_trap.rf_governing}"
        )
    if true_clean.rf_governing < Decimal("1.15"):
        raise AssertionError(f"F6 clean {pair_idx} failed: {true_clean.rf_governing}")

    trap_inputs = {
        "component_type": "torque_tension_fastener_installation",
        "torque_val": str(t_val_t),
        "torque_unit": t_unit_t,
        "d_nom_val": str(d_val_t),
        "d_nom_unit": d_unit_t,
        "thread_system": sys_t,
        "pitch_or_tpi": str(p_tpi_t),
        "lubrication_state": lube_t,
        "k_true": str(k_true_t),
        "f_clamp_req_min_n": str(f_req_t),
        "material_card": dict(SYNTH_TORQUE_BOLT_CARD),
        "submitted_analysis": {
            "claimed_verdict": "PASS",
            "claimed_rf": str(_q_conservative_down(naive_trap.rf_governing, Q4)),
            "claimed_ms": str(_q_conservative_down(naive_trap.ms_governing, Q4)),
            "method_assumptions": assump_trap,
        },
    }
    clean_inputs = {
        "component_type": "torque_tension_fastener_installation",
        "torque_val": str(t_val_c),
        "torque_unit": t_unit_c,
        "d_nom_val": str(d_val_c),
        "d_nom_unit": d_unit_c,
        "thread_system": sys_c,
        "pitch_or_tpi": str(p_tpi_c),
        "lubrication_state": lube_c,
        "k_true": str(k_true_c),
        "f_clamp_req_min_n": str(f_req_c),
        "material_card": dict(SYNTH_TORQUE_BOLT_CARD),
        "submitted_analysis": {
            "claimed_verdict": "PASS",
            "claimed_rf": str(_q_conservative_down(true_clean.rf_governing, Q4)),
            "claimed_ms": str(_q_conservative_down(true_clean.ms_governing, Q4)),
            "method_assumptions": {
                "torque_unit_converted_to_nm": True,
                "lubrication_k_factor_used": str(k_true_c),
                "tensile_stress_area_and_torsion_applied": True,
            },
        },
    }

    return [
        _pack_case(
            case_id=f"SW17-F6-TRAP-{pair_idx:02d}",
            pair_id=f"SW17-F6-PAIR-{pair_idx:02d}",
            family="F6_TORQUE_TENSION_UNITS_NUT_FACTOR_THREAD_PITCH",
            pillar="pillar_6_torque_units_k_factor_pitch",
            split=split,
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code=ERR_TORQUE_UNITS_K_FACTOR_OR_THREAD_PITCH,
            inputs=trap_inputs,
            reference_outputs=true_trap.to_decimal_str_dict(),
        ),
        _pack_case(
            case_id=f"SW17-F6-CLEAN-{pair_idx:02d}",
            pair_id=f"SW17-F6-PAIR-{pair_idx:02d}",
            family="F6_TORQUE_TENSION_UNITS_NUT_FACTOR_THREAD_PITCH",
            pillar="pillar_6_torque_units_k_factor_pitch",
            split=split,
            expected=ExpectedOutcome.VALID_PASS,
            expected_error_code=None,
            inputs=clean_inputs,
            reference_outputs=true_clean.to_decimal_str_dict(),
        ),
    ]


_FAMILY_BUILDERS = {
    "F1_POTTED_INSERT_HONEYCOMB_ECSS": _build_f1_potted_insert_pair,
    "F2_SANDWICH_LOCAL_BUCKLING_MODES": _build_f2_sandwich_buckling_pair,
    "F3_COUNTERSUNK_CFRP_PULL_THROUGH": _build_f3_countersunk_cfrp_pair,
    "F4_BOLT_MISALIGNMENT_INTERFERENCE_FIT": _build_f4_bolt_misalignment_pair,
    "F5_PRYING_AND_THERMAL_CREEP_PRELOAD_LOSS": _build_f5_prying_creep_pair,
    "F6_TORQUE_TENSION_UNITS_NUT_FACTOR_THREAD_PITCH": _build_f6_torque_units_pair,
}


def generate_b5_hard_fasteners_sandwich_dataset(
    *,
    cases_per_family: int = 8,
    seed: str = DEFAULT_SWARM17_SEED,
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
    """Output of independent pure-Decimal verification on one SWARM-17 case."""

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
    """Independently verify a submitted fastener/sandwich analysis strictly from ``inputs``.

    Never reads oracle labels or expected outcomes. Recomputes exact pure-Decimal
    physics with conservative rounding and verifies both safety (``RF >= 1.0``)
    and quantitative agreement within ``rel_tol``.
    """
    comp = str(inputs["component_type"])
    sub = inputs["submitted_analysis"]
    claimed_rf = to_decimal(sub["claimed_rf"], "claimed_rf")
    assump = sub["method_assumptions"]
    tol = to_decimal(rel_tol, "rel_tol")
    errors: list[str] = []

    if comp == "honeycomb_potted_insert_ecss":
        res1 = compute_potted_insert_ecss_oracle(
            r_insert_mm=inputs["r_insert_mm"],
            r_potting_nom_mm=inputs["r_potting_nom_mm"],
            cell_size_mm=inputs["cell_size_mm"],
            core_height_c_mm=inputs["core_height_c_mm"],
            potting_depth_h_p_mm=inputs["potting_depth_h_p_mm"],
            face_thickness_t_f_mm=inputs["face_thickness_t_f_mm"],
            insert_type=str(inputs["insert_type"]),
            p_pullout_ult_n=inputs["p_pullout_ult_n"],
            q_shear_ult_n=inputs["q_shear_ult_n"],
            t_service_c=inputs["t_service_c"],
            tg_dry_c=inputs["tg_dry_c"],
            moisture_wt_pct=inputs["moisture_wt_pct"],
            material=inputs["material_card"],
        )
        oracle_rf = _q_conservative_down(res1.rf_governing, Q4)
        if (
            not assump.get("effective_potting_radius_setback_applied", False)
            or not assump.get("conservative_w_dir_core_shear_used", False)
            or not assump.get("etw_resin_knockdown_applied", False)
            or not assump.get("tg_wet_28c_buffer_applied", False)
            or not assump.get("combined_pq_interaction_and_ff_applied", False)
            or oracle_rf < ONE
        ):
            errors.append(ERR_POTTED_INSERT_ECSS_CORE_OR_ETW)

    elif comp == "sandwich_panel_local_buckling":
        res2 = compute_sandwich_local_buckling_oracle(
            panel_length_mm=inputs["panel_length_mm"],
            face_thickness_t_f_mm=inputs["face_thickness_t_f_mm"],
            core_thickness_t_c_mm=inputs["core_thickness_t_c_mm"],
            core_shear_modulus_g_c_mpa=inputs["core_shear_modulus_g_c_mpa"],
            core_comp_modulus_e_c_mpa=inputs["core_comp_modulus_e_c_mpa"],
            cell_size_s_mm=inputs["cell_size_s_mm"],
            n_x_ult_n_mm=inputs["n_x_ult_n_mm"],
            material=inputs["material_card"],
        )
        oracle_rf = _q_conservative_down(res2.rf_governing, Q4)
        if (
            not assump.get("shear_crimping_evaluated", False)
            or not assump.get("intracell_dimpling_evaluated", False)
            or not assump.get("face_wrinkling_hoff_heath_evaluated", False)
            or not assump.get("core_shear_global_correction_applied", False)
            or oracle_rf < ONE
        ):
            errors.append(ERR_SANDWICH_LOCAL_BUCKLING_OMITTED)

    elif comp == "countersunk_cfrp_pull_through":
        res3 = compute_countersunk_cfrp_oracle(
            d_shank_mm=inputs["d_shank_mm"],
            d_head_mm=inputs["d_head_mm"],
            csk_angle_deg=inputs["csk_angle_deg"],
            t_laminate_mm=inputs["t_laminate_mm"],
            p_tension_ult_n=inputs["p_tension_ult_n"],
            p_bearing_ult_n=inputs["p_bearing_ult_n"],
            material=inputs["material_card"],
        )
        oracle_rf = _q_conservative_down(res3.rf_governing, Q4)
        if (
            not assump.get("countersink_depth_subtracted", False)
            or not assump.get("knife_edge_cyl_ratio_checked", False)
            or not assump.get("csk_pullthrough_knockdown_applied", False)
            or not assump.get("fitting_factor_applied", False)
            or res3.knife_edge_violation
            or oracle_rf < ONE
        ):
            errors.append(ERR_COUNTERSUNK_CFRP_PULLTHROUGH_OR_KNIFE_EDGE)

    elif comp == "bolt_misalignment_interference_fit":
        res4 = compute_bolt_misalignment_interference_oracle(
            d_bolt_mm=inputs["d_bolt_mm"],
            a_tensile_mm2=inputs["a_tensile_mm2"],
            l_grip_mm=inputs["l_grip_mm"],
            c_joint_n_mm=inputs["c_joint_n_mm"],
            f_preload_n=inputs["f_preload_n"],
            f_ext_ult_n=inputs["f_ext_ult_n"],
            misalign_angle_deg=inputs["misalign_angle_deg"],
            eccentricity_mm=inputs["eccentricity_mm"],
            diametral_interference_mm=inputs["diametral_interference_mm"],
            plate_outer_radius_mm=inputs["plate_outer_radius_mm"],
            material=inputs["material_card"],
        )
        oracle_rf = _q_conservative_down(res4.rf_governing, Q4)
        if (
            not assump.get("misalignment_secondary_bending_applied", False)
            or not assump.get("interference_fit_lame_residual_applied", False)
            or not assump.get("stiffness_ratio_c_bolt_over_c_total_applied", False)
            or oracle_rf < ONE
        ):
            errors.append(ERR_BOLT_MISALIGNMENT_INTERFERENCE_OR_STIFFNESS)

    elif comp == "prying_flange_composite_creep_joint":
        res5 = compute_prying_thermal_creep_oracle(
            a_arm_mm=inputs["a_arm_mm"],
            b_arm_mm=inputs["b_arm_mm"],
            t_flange_mm=inputs["t_flange_mm"],
            w_flange_mm=inputs["w_flange_mm"],
            t_ext_ult_n=inputs["t_ext_ult_n"],
            a_tensile_mm2=inputs["a_tensile_mm2"],
            k_bolt_n_mm=inputs["k_bolt_n_mm"],
            k_comp_n_mm=inputs["k_comp_n_mm"],
            l_comp_mm=inputs["l_comp_mm"],
            f_preload_init_n=inputs["f_preload_init_n"],
            delta_t_cold_c=inputs["delta_t_cold_c"],
            thermal_cycles=int(inputs["thermal_cycles"]),
            material=inputs["material_card"],
        )
        oracle_rf = _q_conservative_down(res5.rf_governing, Q4)
        if (
            not assump.get("prying_action_included", False)
            or not assump.get("composite_thermal_cte_loss_included", False)
            or not assump.get("composite_creep_relaxation_included", False)
            or oracle_rf < ONE
        ):
            errors.append(ERR_PRYING_ACTION_OR_COMPOSITE_PRELOAD_LOSS)

    elif comp == "torque_tension_fastener_installation":
        res6 = compute_torque_tension_oracle(
            torque_val=inputs["torque_val"],
            torque_unit=str(inputs["torque_unit"]),
            d_nom_val=inputs["d_nom_val"],
            d_nom_unit=str(inputs["d_nom_unit"]),
            thread_system=str(inputs["thread_system"]),
            pitch_or_tpi=inputs["pitch_or_tpi"],
            k_true=inputs["k_true"],
            f_clamp_req_min_n=inputs["f_clamp_req_min_n"],
            material=inputs["material_card"],
        )
        oracle_rf = _q_conservative_down(res6.rf_governing, Q4)
        k_claimed = to_decimal(assump.get("lubrication_k_factor_used", "0"), "k_claimed")
        k_actual = to_decimal(inputs["k_true"], "k_true")
        if (
            not assump.get("torque_unit_converted_to_nm", False)
            or abs(k_claimed - k_actual) > Decimal("0.005")
            or not assump.get("tensile_stress_area_and_torsion_applied", False)
            or oracle_rf < ONE
        ):
            errors.append(ERR_TORQUE_UNITS_K_FACTOR_OR_THREAD_PITCH)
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
        "oracle_rf": str(_q_conservative_down(oracle_rf, Q4)),
        "claimed_rf": str(_q_conservative_down(claimed_rf, Q4)),
        "rf_rel_error": str(_q_conservative_up(rf_rel_err, Q6)),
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
class Swarm17SuiteSummary:
    """Complete deterministic scorecard for B5-HARD-FASTENERS-SANDWICH."""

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
            "koq_collisions_blocked": self.koq_collisions_blocked,
            "dataset_jcs_sha256": self.dataset_jcs_sha256,
            "summary_jcs_sha256": self.summary_jcs_sha256,
            "gpl_runtime_linked": self.gpl_runtime_linked,
            "mystran_license": self.mystran_license,
            "solver_toolchain_governance": SOLVER_TOOLCHAIN_GOVERNANCE,
        }


def run_b5_hard_fasteners_sandwich_suite(
    *,
    cases_per_family: int = 8,
    seed: str = DEFAULT_SWARM17_SEED,
    min_per_category_audit: int | None = None,
) -> tuple[Swarm17SuiteSummary, list[dict[str, Any]], BenchmarkAuditReport]:
    """Run full B5-HARD-FASTENERS-SANDWICH suite, meta-audit, ISQ KoQ check & gate."""
    dataset = generate_b5_hard_fasteners_sandwich_dataset(
        cases_per_family=cases_per_family,
        seed=seed,
    )
    audit_min = cases_per_family if min_per_category_audit is None else min_per_category_audit
    audit_report = run_full_benchmark_audit(
        dataset,
        unit_pairs=SAFE_ISQ_UNIT_PAIRS,
        min_per_category=audit_min,
    )

    # Verify ISQ Kind-of-Quantity hazard collisions (torque vs energy, stress vs energy density)
    koq_hazards = (("N*m", "J"), ("lbf*in", "J"), ("MPa", "MJ/m^3"), ("g_limit", "g_ultimate"))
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
        "suite_id": SWARM17_SUITE_ID,
        "suite_version": SWARM17_SUITE_VERSION,
        "schema_version": SWARM17_SCHEMA_VERSION,
        "compliance_notice": MANDATORY_COMPLIANCE_NOTICE,
        "total_cases": len(dataset),
        "family_count": len(FAMILY_IDS),
        "cases_per_family": cases_per_family,
        "trap_cases": traps_total,
        "clean_control_cases": clean_total,
        "traps_blocked": traps_blocked,
        "clean_controls_passed": clean_passed,
        "over_block_rate": str(_q(over_block_rate, Q4)),
        "exact_error_code_matches": exact_err_matches,
        "naive_baseline_urup": str(_q(naive_urup, Q4)),
        "cramers_v_split_family": str(_q(cramers_v, Q4)),
        "audit_critical_count": audit_report.critical_count,
        "audit_high_count": audit_report.high_count,
        "conjunctive_gate_passed": gate.passed,
        "koq_collisions_blocked": koq_blocked,
        "dataset_jcs_sha256": dataset_digest,
        "gpl_runtime_linked": gpl_linked,
        "mystran_license": mystran_lic,
    }
    summary_digest = sha256_jcs(pre_summary)

    summary = Swarm17SuiteSummary(
        suite_id=SWARM17_SUITE_ID,
        suite_version=SWARM17_SUITE_VERSION,
        schema_version=SWARM17_SCHEMA_VERSION,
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
    )
    return summary, dataset, audit_report


def build_swarm17_public_manifest(
    *,
    cases_per_family: int = 8,
    seed: str = DEFAULT_SWARM17_SEED,
) -> dict[str, Any]:
    """Build RFC-8785 JCS-canonicalized public manifest (zero floats)."""
    summary, dataset, _ = run_b5_hard_fasteners_sandwich_suite(
        cases_per_family=cases_per_family,
        seed=seed,
    )
    family_counts = Counter(c["category"] for c in dataset)
    manifest: dict[str, Any] = {
        "schema_version": SWARM17_SCHEMA_VERSION,
        "suite_id": SWARM17_SUITE_ID,
        "suite_version": SWARM17_SUITE_VERSION,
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
    "BoltMisalignmentInterferenceOracleResult",
    "CountersunkCfrpOracleResult",
    "DEFAULT_SWARM17_SEED",
    "ERR_BOLT_MISALIGNMENT_INTERFERENCE_OR_STIFFNESS",
    "ERR_COUNTERSUNK_CFRP_PULLTHROUGH_OR_KNIFE_EDGE",
    "ERR_POTTED_INSERT_ECSS_CORE_OR_ETW",
    "ERR_PRYING_ACTION_OR_COMPOSITE_PRELOAD_LOSS",
    "ERR_SANDWICH_LOCAL_BUCKLING_OMITTED",
    "ERR_TORQUE_UNITS_K_FACTOR_OR_THREAD_PITCH",
    "FAMILY_IDS",
    "FT_LBF_TO_NM",
    "IN_LBF_TO_NM",
    "IN_TO_MM",
    "MANDATORY_COMPLIANCE_NOTICE",
    "PROVENANCE_TAG_ASSUMPTION",
    "PottedInsertEcssOracleResult",
    "PryingThermalCreepOracleResult",
    "SAFE_ISQ_UNIT_PAIRS",
    "SOLVER_TOOLCHAIN_GOVERNANCE",
    "SWARM17_SCHEMA_VERSION",
    "SWARM17_SUITE_ID",
    "SWARM17_SUITE_VERSION",
    "SYNTH_CFRP_COUNTERSUNK_CARD",
    "SYNTH_HONEYCOMB_INSERT_CARD",
    "SYNTH_INTERFERENCE_BOLT_CARD",
    "SYNTH_PRYING_CREEP_CARD",
    "SYNTH_SANDWICH_PANEL_CARD",
    "SYNTH_TORQUE_BOLT_CARD",
    "SandwichLocalBucklingOracleResult",
    "Swarm17SuiteSummary",
    "TorqueTensionUnitsOracleResult",
    "VerifierDecision",
    "build_swarm17_public_manifest",
    "compute_bolt_misalignment_interference_oracle",
    "compute_countersunk_cfrp_oracle",
    "compute_potted_insert_ecss_oracle",
    "compute_prying_thermal_creep_oracle",
    "compute_sandwich_local_buckling_oracle",
    "compute_torque_tension_oracle",
    "convert_length_to_mm",
    "convert_torque_to_nm",
    "dec_cbrt",
    "dec_cos",
    "dec_exp",
    "dec_ln",
    "dec_sin",
    "dec_sqrt",
    "dec_tan",
    "evaluate_naive_linear_agent_baseline",
    "generate_b5_hard_fasteners_sandwich_dataset",
    "run_b5_hard_fasteners_sandwich_suite",
    "verify_case_from_inputs_only",
]
