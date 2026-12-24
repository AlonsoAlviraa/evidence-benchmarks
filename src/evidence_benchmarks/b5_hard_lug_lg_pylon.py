"""B5-HARD-LUG-LG-PYLON: Hard Forged/Machined Aerospace Parts Benchmark Suite (Swarm-3).

Pure ``decimal.Decimal`` (``prec=34`` external, ``prec=46`` internal guard digits),
zero Python ``float`` literals or ``float()`` calls, zero ``evidence_*`` SUT imports,
zero network calls, and 100% synthetic/public non-proprietary engineering data
explicitly tagged ``ASSUMPTION_SYNTHETIC_NON_PROPRIETARY`` (zero ITAR, employer,
or copyrighted MMPDS/ESDU/OEM tables).

Four nonlinear, 3D, and thermal aerospace structural pillars:
  1. **Wing-to-Fuselage Oblique Lug & Bushing (M23-style)**:
     Net-section tension using ``D_bore`` (not ``D_pin``), 40 deg vs 30 deg
     shear-out tear-out plane, pin-bushing diametral clearance bearing knockdown
     ``K_clr``, Bruhn/Niu 4-area transverse lug capacity, mandatory fitting
     factor ``FF = 1.15``, and oblique vector decomposition with ``1.6``
     interaction exponent.
  2. **Ti-6Al-4V Landing Gear Forging -- Cold-Dwell Fatigue & 3D Triaxiality**:
     3D principal-stress hydrostatic mean stress ``sigma_m``, Von Mises
     equivalent stress ``sigma_vm``, stress triaxiality ``eta = sigma_m / sigma_vm``,
     triaxiality-driven ductility collapse ``eps_f(eta)`` and maximum-principal
     cleavage/voiding limit (exposing pure Von Mises blind spots in deep fillets),
     plus Ti-6Al-4V cold-dwell fatigue life debit ``D_dwell`` (ambient/moderate
     temperature hold) combined with aerospace scatter factor ``SF = 4.0``.
  3. **Elastoplastic Notch Analysis (Ramberg-Osgood + Neuber Hyperbola)**:
     Exact bounded Newton-Raphson solver in pure ``Decimal`` for
     ``sigma * (sigma / E + (sigma / K_ro)**(1/n_ro)) = (K_eff * S_nom)**2 / E``
     with verified quadratic convergence residual, paired with Peterson and
     Neuber notch sensitivity ``K_f = 1 + q * (K_t - 1)`` to catch truncated
     linear-elastic strain errors and ``K_t`` vs ``K_f`` conflation / algebra bugs.
  4. **Eccentric Bolt-Group & Prying Action on Engine Pylon Mount**:
     Centroidal polar moment ``J = sum(A_i * (x_i**2 + y_i**2))``, vectorial
     direct + torsional shear, flexible-flange prying equilibrium ``Q`` and
     flange plastic bending check, combined bolt shear-tension interaction,
     temperature degradation ``E(T)`` / ``F_ty(T)`` / ``F_su(T)``, differential
     CTE thermal bolt load shift, and Norton-Arrhenius secondary creep strain.

Solver Toolchain Governance (verified statically & dynamically):
  - MYSTRAN: MIT license, ``gpl_runtime_linked = False``.
  - gmsh (AGPL-3.0-or-later), OpenCourant (AGPL-3.0-only), CalculiX (GPL-2.0-only):
    external CLI subprocess ONLY, ``gpl_runtime_linked = False``.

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
from evidence_benchmarks.provenance import canonical_jcs_bytes, sha256_jcs

# =============================================================================
# 0. Suite Constants, Mandatory Disclaimer & Solver License Governance
# =============================================================================

MANDATORY_COMPLIANCE_NOTICE: str = COMPLIANCE_NOTICE
SWARM3_SUITE_ID: str = "B5-HARD-LUG-LG-PYLON"
SWARM3_SUITE_VERSION: str = "1.0.0"
SWARM3_SCHEMA_VERSION: str = "3.0.0"
DEFAULT_SWARM3_SEED: str = "swarm3-hard-lug-lg-pylon-seed-v1"
PROVENANCE_TAG_ASSUMPTION: str = "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY"

INTERNAL_PREC: int = 46
EXTERNAL_PREC: int = 34

ZERO: Decimal = Decimal("0")
ONE: Decimal = Decimal("1")
TWO: Decimal = Decimal("2")
THREE: Decimal = Decimal("3")
FOUR: Decimal = Decimal("4")
SIX: Decimal = Decimal("6")
HALF: Decimal = Decimal("0.5")
PI_DEC: Decimal = Decimal("3.141592653589793238462643383279502884197169399375")
with isolated_decimal_context(INTERNAL_PREC):
    DEG_TO_RAD: Decimal = PI_DEC / Decimal("180")

Q3: Decimal = Decimal("0.001")
Q4: Decimal = Decimal("0.0001")
Q6: Decimal = Decimal("0.000001")
Q8: Decimal = Decimal("0.00000001")
RF_CAP: Decimal = Decimal("999.9999")
DEFAULT_REL_TOL: Decimal = Decimal("0.01")

# Mandatory fitting factor & fatigue scatter factor
LUG_FITTING_FACTOR: Decimal = Decimal("1.15")
LUG_OBLIQUE_EXPONENT: Decimal = Decimal("1.6")
LUG_SHEAROUT_STD_DEG: Decimal = Decimal("40")
LUG_SHEAROUT_TRAP_DEG: Decimal = Decimal("30")
FATIGUE_SCATTER_FACTOR: Decimal = Decimal("4.0")
KELVIN_OFFSET: Decimal = Decimal("273.15")

# Canonical Swarm-3 error codes
ERR_LUG_OBLIQUE_DECOMP_OR_BUSHING = "LUG_OBLIQUE_VECTOR_OR_BUSHING_NET_OMITTED"
ERR_LUG_SHEAROUT_40DEG_OR_CLEARANCE = "LUG_SHEAROUT_40DEG_OR_CLEARANCE_KNOCKDOWN_OMITTED"
ERR_TI64_COLD_DWELL_DEBIT_OMITTED = "TI6AL4V_COLD_DWELL_DEBIT_OMITTED"
ERR_TI64_TRIAXIALITY_VM_BLINDSPOT = "TI6AL4V_3D_TRIAXIALITY_VON_MISES_BLINDSPOT"
ERR_NOTCH_ELASTIC_TRUNCATION = "NOTCH_NEUBER_ELASTIC_TRUNCATION_ERROR"
ERR_NOTCH_KT_KF_CONFLATION = "NOTCH_KT_KF_SENSITIVITY_CONFLATION_ERROR"
ERR_PYLON_ECCENTRIC_OR_PRYING = "PYLON_ECCENTRIC_TORSION_OR_PRYING_OMITTED"
ERR_PYLON_THERMAL_OR_CREEP = "PYLON_THERMAL_DEGRADATION_OR_CREEP_OMITTED"

FAMILY_IDS: tuple[str, ...] = (
    "F1_LUG_OBLIQUE_VECTOR_BUSHING",
    "F2_LUG_SHEAROUT_40DEG_CLEARANCE",
    "F3_TI6AL4V_COLD_DWELL_DEBIT",
    "F4_TI6AL4V_3D_TRIAXIALITY_FILLET",
    "F5_NEUBER_ELASTOPLASTIC_NOTCH",
    "F6_NOTCH_KT_KF_SENSITIVITY",
    "F7_PYLON_ECCENTRIC_BOLT_PRYING",
    "F8_PYLON_THERMAL_DEGRADATION_CREEP",
)

# Explicit solver license & runtime copyleft isolation policy
SOLVER_TOOLCHAIN_GOVERNANCE: dict[str, dict[str, Any]] = {
    "MYSTRAN": {
        "spdx_license": "MIT",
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
    "CalculiX": {
        "spdx_license": "GPL-2.0-only",
        "execution_mode": "external_cli_only",
        "gpl_runtime_linked": False,
    },
}

# =============================================================================
# 1. Synthetic Non-Proprietary Material Cards (ASSUMPTION-tagged, zero MMPDS)
# =============================================================================

SYNTH_AL7050_LUG_CARD: dict[str, str] = {
    "material_id": "SYNTH-AL7050-T7451-FORGING-ASSUMPTION-01",
    "provenance_tag": PROVENANCE_TAG_ASSUMPTION,
    "assumption_note": (
        "ASSUMPTION: Synthetic engineering parameters inspired by public 7xxx Al forging "
        "literature; not copied from MMPDS or any proprietary OEM table."
    ),
    "e_mpa": "71700",
    "f_tu_mpa": "510",
    "f_ty_mpa": "440",
    "f_su_mpa": "300",
    "f_bru_base_mpa": "760",
    "bushing_f_bru_mpa": "690",
    "clearance_free_ratio": "0.0020",
    "clearance_knockdown_slope": "22.0",
    "clearance_knockdown_floor": "0.55",
    "k_ro_mpa": "620",
    "n_ro": "0.085",
    "peterson_a_mm": "0.51",
    "neuber_rho_star_mm": "0.38",
}

SYNTH_TI6AL4V_LG_CARD: dict[str, str] = {
    "material_id": "SYNTH-TI6AL4V-LG-FORGING-ASSUMPTION-01",
    "provenance_tag": PROVENANCE_TAG_ASSUMPTION,
    "assumption_note": (
        "ASSUMPTION: Synthetic Ti-6Al-4V forging parameters inspired by public cold-dwell "
        "and triaxiality fracture literature; zero proprietary OEM or MMPDS data."
    ),
    "e_mpa": "113800",
    "nu": "0.342",
    "f_tu_mpa": "950",
    "f_ty_mpa": "880",
    "k_ro_mpa": "1120",
    "n_ro": "0.068",
    "peterson_a_mm": "0.25",
    "neuber_rho_star_mm": "0.20",
    "basquin_sigma_f_prime_mpa": "1480",
    "basquin_b": "-0.095",
    "cold_dwell_temp_min_c": "-55",
    "cold_dwell_temp_max_c": "200",
    "cold_dwell_min_hold_s": "10",
    "cold_dwell_stress_ratio_thresh": "0.55",
    "cold_dwell_k_base": "14.0",
    "cold_dwell_k_macrozone": "2.20",
    "triax_d1": "0.015",
    "triax_d2": "0.220",
    "triax_d3": "-1.65",
    "triax_cleavage_slope": "0.38",
    "triax_eta_uniaxial": "0.333333333333",
}

SYNTH_IN718_PYLON_CARD: dict[str, str] = {
    "material_id": "SYNTH-IN718-PYLON-MOUNT-ASSUMPTION-01",
    "provenance_tag": PROVENANCE_TAG_ASSUMPTION,
    "assumption_note": (
        "ASSUMPTION: Synthetic Ni-superalloy pylon forging & bolt parameters inspired by "
        "public high-temperature bolted-flange literature; zero proprietary OEM data."
    ),
    "e_rt_mpa": "200000",
    "f_ty_rt_mpa": "1035",
    "f_tu_rt_mpa": "1240",
    "f_su_bolt_rt_mpa": "720",
    "f_tu_bolt_rt_mpa": "1240",
    "t_ref_c": "20",
    "alpha_e_per_c": "0.00032",
    "alpha_sy_per_c": "0.00048",
    "e_retention_floor": "0.45",
    "sy_retention_floor": "0.35",
    "t_creep_onset_c": "450",
    "creep_a_per_hr": "1.8e-7",
    "creep_n": "4.8",
    "creep_q_over_r_k": "24500",
    "eps_creep_allow": "0.0020",
    "delta_alpha_cte_per_c": "0.0000025",
    "thermal_stiffness_factor": "0.35",
}


# =============================================================================
# 2. Pure-Decimal Transcendental & Numerical Math Kernel (Zero float)
# =============================================================================


def _q(val: Decimal, quantum: Decimal = Q4, rounding: str = ROUND_FLOOR) -> Decimal:
    with isolated_decimal_context(EXTERNAL_PREC):
        return val.quantize(quantum, rounding=rounding)


def dec_sqrt(x: Decimal) -> Decimal:
    """Pure-Decimal square root under isolated 46-digit guard precision."""
    x_d = to_decimal(x)
    if x_d < ZERO:
        raise ValueError(f"dec_sqrt domain error: negative argument {x_d}")
    if x_d == ZERO:
        return ZERO
    with isolated_decimal_context(INTERNAL_PREC):
        return x_d.sqrt()


def dec_exp(x: Decimal) -> Decimal:
    """Pure-Decimal exponential exp(x) under isolated 46-digit guard precision."""
    x_d = to_decimal(x)
    with isolated_decimal_context(INTERNAL_PREC):
        return x_d.exp()


def dec_ln(x: Decimal) -> Decimal:
    """Pure-Decimal natural logarithm ln(x) under isolated 46-digit guard precision."""
    x_d = to_decimal(x)
    if x_d <= ZERO:
        raise ValueError(f"dec_ln domain error: non-positive argument {x_d}")
    with isolated_decimal_context(INTERNAL_PREC):
        return x_d.ln()


def dec_pow(base: Decimal, exponent: Decimal) -> Decimal:
    """Pure-Decimal power base**exponent for base >= 0 without Python float."""
    b_d = to_decimal(base)
    e_d = to_decimal(exponent)
    if e_d == ZERO:
        return ONE
    if b_d == ZERO:
        if e_d < ZERO:
            raise ValueError("0**negative is undefined")
        return ZERO
    if b_d < ZERO:
        raise ValueError(f"dec_pow requires non-negative base, got {b_d}")
    with isolated_decimal_context(INTERNAL_PREC):
        if e_d == e_d.to_integral_value():
            return b_d ** int(e_d)
        return (e_d * b_d.ln()).exp()


def _reduce_angle_deg(theta_deg: Decimal) -> Decimal:
    with isolated_decimal_context(INTERNAL_PREC):
        rem = theta_deg % Decimal("360")
        if rem > Decimal("180"):
            rem -= Decimal("360")
        return rem


def dec_sin_deg(theta_deg: Decimal) -> Decimal:
    """Pure-Decimal sine for angle in degrees via range-reduced Taylor series."""
    ang = _reduce_angle_deg(to_decimal(theta_deg))
    if ang in (ZERO, Decimal("180"), Decimal("-180")):
        return ZERO
    if ang == Decimal("90"):
        return ONE
    if ang == Decimal("-90"):
        return -ONE
    if ang == Decimal("30") or ang == Decimal("150"):
        return HALF
    if ang == Decimal("-30") or ang == Decimal("-150"):
        return -HALF
    with isolated_decimal_context(INTERNAL_PREC):
        x = ang * DEG_TO_RAD
        x2 = x * x
        term = x
        total = x
        k = 1
        tol = Decimal("1e-42")
        while abs(term) > tol and k < 80:
            denom = Decimal((2 * k) * (2 * k + 1))
            term = -term * x2 / denom
            total += term
            k += 1
        return total


def dec_cos_deg(theta_deg: Decimal) -> Decimal:
    """Pure-Decimal cosine for angle in degrees via range-reduced Taylor series."""
    ang = _reduce_angle_deg(to_decimal(theta_deg))
    if ang == ZERO:
        return ONE
    if ang in (Decimal("90"), Decimal("-90")):
        return ZERO
    if ang in (Decimal("180"), Decimal("-180")):
        return -ONE
    if ang in (Decimal("60"), Decimal("-60")):
        return HALF
    with isolated_decimal_context(INTERNAL_PREC):
        x = ang * DEG_TO_RAD
        x2 = x * x
        term = ONE
        total = ONE
        k = 1
        tol = Decimal("1e-42")
        while abs(term) > tol and k < 80:
            denom = Decimal((2 * k - 1) * (2 * k))
            term = -term * x2 / denom
            total += term
            k += 1
        return total


def _cap_rf(rf: Decimal) -> Decimal:
    if rf > RF_CAP:
        return RF_CAP
    return rf


# =============================================================================
# 3. Pillar 1 Oracle: Wing-to-Fuselage Oblique Lug & Bushing (M23-style)
# =============================================================================


@dataclass(frozen=True)
class ObliqueLugOracleResult:
    """Exact pure-Decimal output for Pillar 1 (Wing-to-Fuselage Oblique Lug & Bushing)."""

    p_axial_n: Decimal
    p_transverse_n: Decimal
    p_axial_factored_n: Decimal
    p_transverse_factored_n: Decimal
    a_net_mm2: Decimal
    a_shearout_40_mm2: Decimal
    a_shearout_30_mm2: Decimal
    a_bearing_pin_mm2: Decimal
    a_bearing_lug_mm2: Decimal
    clearance_ratio: Decimal
    k_clearance: Decimal
    p_net_allow_n: Decimal
    p_shearout_40_allow_n: Decimal
    p_shearout_30_allow_n: Decimal
    p_bearing_allow_n: Decimal
    p_axial_allow_n: Decimal
    p_transverse_allow_n: Decimal
    r_axial: Decimal
    r_transverse: Decimal
    interaction_index: Decimal
    rf_net: Decimal
    rf_shearout_40: Decimal
    rf_bearing: Decimal
    rf_transverse: Decimal
    rf_governing: Decimal
    ms_governing: Decimal
    governing_mode: str

    def to_decimal_str_dict(self) -> dict[str, str]:
        return {
            "p_axial_n": str(_q(self.p_axial_n, Q3)),
            "p_transverse_n": str(_q(self.p_transverse_n, Q3)),
            "p_axial_factored_n": str(_q(self.p_axial_factored_n, Q3)),
            "p_transverse_factored_n": str(_q(self.p_transverse_factored_n, Q3)),
            "a_net_mm2": str(_q(self.a_net_mm2, Q4)),
            "a_shearout_40_mm2": str(_q(self.a_shearout_40_mm2, Q4)),
            "a_shearout_30_mm2": str(_q(self.a_shearout_30_mm2, Q4)),
            "a_bearing_pin_mm2": str(_q(self.a_bearing_pin_mm2, Q4)),
            "a_bearing_lug_mm2": str(_q(self.a_bearing_lug_mm2, Q4)),
            "clearance_ratio": str(_q(self.clearance_ratio, Q6)),
            "k_clearance": str(_q(self.k_clearance, Q6)),
            "p_net_allow_n": str(_q(self.p_net_allow_n, Q3)),
            "p_shearout_40_allow_n": str(_q(self.p_shearout_40_allow_n, Q3)),
            "p_shearout_30_allow_n": str(_q(self.p_shearout_30_allow_n, Q3)),
            "p_bearing_allow_n": str(_q(self.p_bearing_allow_n, Q3)),
            "p_axial_allow_n": str(_q(self.p_axial_allow_n, Q3)),
            "p_transverse_allow_n": str(_q(self.p_transverse_allow_n, Q3)),
            "r_axial": str(_q(self.r_axial, Q6)),
            "r_transverse": str(_q(self.r_transverse, Q6)),
            "interaction_index": str(_q(self.interaction_index, Q6)),
            "rf_net": str(_q(self.rf_net, Q4)),
            "rf_shearout_40": str(_q(self.rf_shearout_40, Q4)),
            "rf_bearing": str(_q(self.rf_bearing, Q4)),
            "rf_transverse": str(_q(self.rf_transverse, Q4)),
            "rf_governing": str(_q(self.rf_governing, Q4)),
            "ms_governing": str(_q(self.ms_governing, Q4)),
            "governing_mode": self.governing_mode,
        }


def compute_oblique_lug_oracle(
    *,
    p_applied_n: Decimal,
    theta_deg: Decimal,
    width_w_mm: Decimal,
    edge_dist_e_mm: Decimal,
    thickness_t_mm: Decimal,
    d_bore_mm: Decimal,
    d_bush_id_mm: Decimal,
    d_pin_mm: Decimal,
    material: Mapping[str, str] = SYNTH_AL7050_LUG_CARD,
    fitting_factor: Decimal = LUG_FITTING_FACTOR,
    shearout_plane_deg: Decimal = LUG_SHEAROUT_STD_DEG,
    apply_clearance_knockdown: bool = True,
    use_bore_for_net_section: bool = True,
) -> ObliqueLugOracleResult:
    """Compute exact pure-Decimal Wing-to-Fuselage Oblique Lug & Bushing reserve factors.

    Geometry and mechanics conventions (synthetic non-proprietary M23-style oracle):
      - Net-section tension area uses ``D_bore`` (never ``D_pin``) so bushing wall
        thickness is properly subtracted: ``A_net = (W - D_bore) * t``.
      - Shear-out along tangent tear-out planes inclined at ``alpha`` to load axis:
        ``L_so(alpha) = e - (D_bore / 2) * sin(alpha)``,
        ``A_so(alpha) = 2 * L_so(alpha) * t``.
        Standard conservative aerospace plane is ``40 deg`` (``sin(40) ~= 0.6428``);
        using ``30 deg`` (``sin(30) = 0.5000``) overestimates shear-out ligament.
      - Pin-to-bushing clearance knockdown:
        ``c_ratio = max(0, (D_bush_id - D_pin) / D_bush_id)``,
        ``K_clr = max(floor, 1 / (1 + slope * max(0, c_ratio - c_free)))``.
      - Transverse lug allowable via 4-section Bruhn/Niu-style harmonic mean area
        ``A_av = 6 / (3/A_1 + 1/A_2 + 1/A_3 + 1/A_4)`` and ``K_tru`` efficiency.
      - Oblique interaction:
        ``I = (R_a**1.6 + R_t**1.6)**(1/1.6)``, ``RF = 1 / I``.
    """
    p_app = to_decimal(p_applied_n)
    theta = to_decimal(theta_deg)
    w_mm = to_decimal(width_w_mm)
    e_mm = to_decimal(edge_dist_e_mm)
    t_mm = to_decimal(thickness_t_mm)
    d_bore = to_decimal(d_bore_mm)
    d_bush_id = to_decimal(d_bush_id_mm)
    d_pin = to_decimal(d_pin_mm)
    ff = to_decimal(fitting_factor)
    alpha = to_decimal(shearout_plane_deg)

    if p_app <= ZERO or w_mm <= d_bore or e_mm <= d_bore / TWO or t_mm <= ZERO:
        raise ValueError("Invalid lug dimensions or non-positive load.")
    if d_pin <= ZERO or d_bush_id < d_pin or d_bore <= d_bush_id:
        raise ValueError("Lug bushing diameters must satisfy 0 < D_pin <= D_bush_id < D_bore.")
    if theta < ZERO or theta > Decimal("90"):
        raise ValueError("Oblique angle theta_deg must be in [0, 90].")

    f_tu = to_decimal(material["f_tu_mpa"])
    f_su = to_decimal(material["f_su_mpa"])
    f_bru_lug = to_decimal(material["f_bru_base_mpa"])
    f_bru_bush = to_decimal(material["bushing_f_bru_mpa"])
    c_free = to_decimal(material["clearance_free_ratio"])
    c_slope = to_decimal(material["clearance_knockdown_slope"])
    c_floor = to_decimal(material["clearance_knockdown_floor"])

    with isolated_decimal_context(INTERNAL_PREC):
        p_ax = p_app * dec_cos_deg(theta)
        p_tr = p_app * dec_sin_deg(theta)
        p_ax_fac = p_ax * ff
        p_tr_fac = p_tr * ff

        d_net_hole = d_bore if use_bore_for_net_section else d_pin
        a_net = (w_mm - d_net_hole) * t_mm

        # Net-section efficiency factor K_nt (synthetic notch-ductility curve)
        d_over_w = d_net_hole / w_mm
        k_nt = max(Decimal("0.72"), ONE - Decimal("0.22") * d_over_w)
        p_net_allow = k_nt * a_net * f_tu

        # Shear-out 40 deg (standard) and 30 deg (comparison) planes
        r_bore = d_bore / TWO
        l_so_40 = e_mm - r_bore * dec_sin_deg(LUG_SHEAROUT_STD_DEG)
        l_so_30 = e_mm - r_bore * dec_sin_deg(LUG_SHEAROUT_TRAP_DEG)
        l_so_used = e_mm - r_bore * dec_sin_deg(alpha)
        if l_so_40 <= ZERO or l_so_used <= ZERO:
            raise ValueError("Insufficient edge distance e for lug shear-out plane.")
        a_so_40 = TWO * l_so_40 * t_mm
        a_so_30 = TWO * l_so_30 * t_mm
        a_so_used = TWO * l_so_used * t_mm
        p_so_40_allow = a_so_40 * f_su
        p_so_30_allow = a_so_30 * f_su
        p_so_used_allow = a_so_used * f_su

        # Pin-bushing clearance bearing knockdown
        c_ratio = (d_bush_id - d_pin) / d_bush_id
        excess_c = max(ZERO, c_ratio - c_free)
        k_clr = max(c_floor, ONE / (ONE + c_slope * excess_c)) if apply_clearance_knockdown else ONE

        a_br_pin = d_pin * t_mm
        a_br_lug = d_bore * t_mm
        p_br_pin_allow = k_clr * a_br_pin * f_bru_bush
        p_br_lug_allow = k_clr * a_br_lug * f_bru_lug
        p_br_allow = min(p_br_pin_allow, p_br_lug_allow)

        p_ax_allow = min(p_net_allow, p_so_used_allow, p_br_allow)

        # Transverse lug capacity (4-area harmonic mean A_av, Bruhn/Niu style)
        # A_1, A_4: 45-deg edge sections; A_2: end section; A_3: side section
        h_side = (w_mm - d_bore) / TWO
        h_end = e_mm - r_bore
        h_45 = (h_side + h_end) * Decimal("0.55")
        a_1 = h_45 * t_mm
        a_2 = h_end * t_mm
        a_3 = h_side * t_mm
        a_4 = h_45 * t_mm
        a_av = SIX / (THREE / a_1 + ONE / a_2 + ONE / a_3 + ONE / a_4)
        av_over_abr = a_av / a_br_lug
        # Synthetic monotone K_tru curve bounded in [0.45, 1.35]
        k_tru = min(Decimal("1.35"), max(Decimal("0.45"), Decimal("0.88") * av_over_abr))
        p_tr_allow = k_tru * k_clr * a_br_lug * f_tu

        r_a = p_ax_fac / p_ax_allow if p_ax_fac > ZERO else ZERO
        r_t = p_tr_fac / p_tr_allow if p_tr_fac > ZERO else ZERO

        if r_a == ZERO and r_t == ZERO:
            inter_idx = ZERO
        elif r_t == ZERO:
            inter_idx = r_a
        elif r_a == ZERO:
            inter_idx = r_t
        else:
            inv_exp = ONE / LUG_OBLIQUE_EXPONENT
            inter_idx = dec_pow(
                dec_pow(r_a, LUG_OBLIQUE_EXPONENT) + dec_pow(r_t, LUG_OBLIQUE_EXPONENT),
                inv_exp,
            )

        rf_net = _cap_rf(p_net_allow / p_ax_fac) if p_ax_fac > ZERO else RF_CAP
        rf_so_40 = _cap_rf(p_so_40_allow / p_ax_fac) if p_ax_fac > ZERO else RF_CAP
        rf_br = _cap_rf(p_br_allow / p_ax_fac) if p_ax_fac > ZERO else RF_CAP
        rf_tr = _cap_rf(p_tr_allow / p_tr_fac) if p_tr_fac > ZERO else RF_CAP
        rf_gov = _cap_rf(ONE / inter_idx) if inter_idx > ZERO else RF_CAP
        ms_gov = rf_gov - ONE

        if r_t > ZERO and r_a > ZERO:
            gov_mode = "oblique_interaction"
        elif p_ax_allow == p_so_used_allow:
            gov_mode = "axial_shearout_40deg"
        elif p_ax_allow == p_br_allow:
            gov_mode = "pin_bushing_bearing_clearance"
        elif p_ax_allow == p_net_allow:
            gov_mode = "axial_net_tension"
        else:
            gov_mode = "transverse_lug"

        return ObliqueLugOracleResult(
            p_axial_n=p_ax,
            p_transverse_n=p_tr,
            p_axial_factored_n=p_ax_fac,
            p_transverse_factored_n=p_tr_fac,
            a_net_mm2=a_net,
            a_shearout_40_mm2=a_so_40,
            a_shearout_30_mm2=a_so_30,
            a_bearing_pin_mm2=a_br_pin,
            a_bearing_lug_mm2=a_br_lug,
            clearance_ratio=c_ratio,
            k_clearance=k_clr,
            p_net_allow_n=p_net_allow,
            p_shearout_40_allow_n=p_so_40_allow,
            p_shearout_30_allow_n=p_so_30_allow,
            p_bearing_allow_n=p_br_allow,
            p_axial_allow_n=p_ax_allow,
            p_transverse_allow_n=p_tr_allow,
            r_axial=r_a,
            r_transverse=r_t,
            interaction_index=inter_idx,
            rf_net=rf_net,
            rf_shearout_40=rf_so_40,
            rf_bearing=rf_br,
            rf_transverse=rf_tr,
            rf_governing=rf_gov,
            ms_governing=ms_gov,
            governing_mode=gov_mode,
        )


# =============================================================================
# 4. Pillar 2 Oracle: Ti-6Al-4V Landing Gear Cold-Dwell & 3D Triaxiality
# =============================================================================


@dataclass(frozen=True)
class Ti64LandingGearOracleResult:
    """Exact pure-Decimal output for Pillar 2 (Ti-6Al-4V Cold-Dwell & 3D Triaxiality)."""

    sigma_mean_mpa: Decimal
    sigma_vm_mpa: Decimal
    triaxiality_eta: Decimal
    eps_f_triax: Decimal
    k_triax_cleavage: Decimal
    rf_von_mises: Decimal
    rf_triax_strain: Decimal
    rf_triax_cleavage: Decimal
    cold_dwell_active: bool
    dwell_debit_factor: Decimal
    n_cyclic_unfactored: Decimal
    n_allow_dwell_factored: Decimal
    rf_fatigue_cyclic_naive: Decimal
    rf_fatigue_dwell: Decimal
    rf_governing: Decimal
    ms_governing: Decimal
    governing_mode: str

    def to_decimal_str_dict(self) -> dict[str, str]:
        return {
            "sigma_mean_mpa": str(_q(self.sigma_mean_mpa, Q4)),
            "sigma_vm_mpa": str(_q(self.sigma_vm_mpa, Q4)),
            "triaxiality_eta": str(_q(self.triaxiality_eta, Q6)),
            "eps_f_triax": str(_q(self.eps_f_triax, Q6)),
            "k_triax_cleavage": str(_q(self.k_triax_cleavage, Q6)),
            "rf_von_mises": str(_q(self.rf_von_mises, Q4)),
            "rf_triax_strain": str(_q(self.rf_triax_strain, Q4)),
            "rf_triax_cleavage": str(_q(self.rf_triax_cleavage, Q4)),
            "cold_dwell_active": "true" if self.cold_dwell_active else "false",
            "dwell_debit_factor": str(_q(self.dwell_debit_factor, Q4)),
            "n_cyclic_unfactored": str(_q(self.n_cyclic_unfactored, Q3)),
            "n_allow_dwell_factored": str(_q(self.n_allow_dwell_factored, Q3)),
            "rf_fatigue_cyclic_naive": str(_q(self.rf_fatigue_cyclic_naive, Q4)),
            "rf_fatigue_dwell": str(_q(self.rf_fatigue_dwell, Q4)),
            "rf_governing": str(_q(self.rf_governing, Q4)),
            "ms_governing": str(_q(self.ms_governing, Q4)),
            "governing_mode": self.governing_mode,
        }


def compute_ti64_landing_gear_oracle(
    *,
    sigma_1_mpa: Decimal,
    sigma_2_mpa: Decimal,
    sigma_3_mpa: Decimal,
    eps_p_eq: Decimal,
    sigma_max_cyc_mpa: Decimal,
    sigma_min_cyc_mpa: Decimal,
    temperature_c: Decimal,
    dwell_hold_s: Decimal,
    macrozone_index: Decimal,
    required_cycles: Decimal,
    material: Mapping[str, str] = SYNTH_TI6AL4V_LG_CARD,
    scatter_factor: Decimal = FATIGUE_SCATTER_FACTOR,
) -> Ti64LandingGearOracleResult:
    """Compute exact Ti-6Al-4V 3D stress triaxiality + cold-dwell fatigue margins.

    Captures two nonlinear/3D failure mechanisms missed by standard agents:
      1. High 3D hydrostatic constraint ``eta = sigma_m / sigma_vm >> 1/3`` in deep
         forging fillets: pure Von Mises ``sigma_vm`` can remain well below ``F_ty``
         while triaxiality-accelerated microvoid growth collapses fracture strain
         ``eps_f(eta) = d1 + d2 * exp(d3 * eta)`` and lowers maximum principal
         cleavage resistance ``F_tu / (1 + c * max(0, eta - 1/3))``.
      2. Ti-6Al-4V cold-dwell fatigue debit (``-55 C <= T <= 200 C``, ``t_dwell >= 10 s``,
         ``sigma_max / F_ty >= 0.55``): sustained tensile load hold triggers soft-to-hard
         grain load shedding and quasi-cleavage facet initiation, imposing a severe
         life debit factor ``D_dwell`` on top of aerospace scatter factor ``SF = 4.0``.
    """
    s1 = to_decimal(sigma_1_mpa)
    s2 = to_decimal(sigma_2_mpa)
    s3 = to_decimal(sigma_3_mpa)
    ep = to_decimal(eps_p_eq)
    s_max_c = to_decimal(sigma_max_cyc_mpa)
    s_min_c = to_decimal(sigma_min_cyc_mpa)
    temp_c = to_decimal(temperature_c)
    t_dwell = to_decimal(dwell_hold_s)
    mz = to_decimal(macrozone_index)
    n_req = to_decimal(required_cycles)
    sf = to_decimal(scatter_factor)

    if ep < ZERO or n_req <= ZERO or s_max_c <= s_min_c or t_dwell < ZERO or mz < ZERO:
        raise ValueError("Invalid Ti-6Al-4V loading or strain parameters.")

    f_tu = to_decimal(material["f_tu_mpa"])
    f_ty = to_decimal(material["f_ty_mpa"])
    sig_fp = to_decimal(material["basquin_sigma_f_prime_mpa"])
    b_exp = to_decimal(material["basquin_b"])
    t_min_cd = to_decimal(material["cold_dwell_temp_min_c"])
    t_max_cd = to_decimal(material["cold_dwell_temp_max_c"])
    hold_min_cd = to_decimal(material["cold_dwell_min_hold_s"])
    ratio_thresh = to_decimal(material["cold_dwell_stress_ratio_thresh"])
    k_base = to_decimal(material["cold_dwell_k_base"])
    k_mz = to_decimal(material["cold_dwell_k_macrozone"])
    d1 = to_decimal(material["triax_d1"])
    d2 = to_decimal(material["triax_d2"])
    d3 = to_decimal(material["triax_d3"])
    c_cleav = to_decimal(material["triax_cleavage_slope"])

    with isolated_decimal_context(INTERNAL_PREC):
        eta_uni = ONE / THREE
        sigma_m = (s1 + s2 + s3) / THREE
        vm_sq = ((s1 - s2) ** 2 + (s2 - s3) ** 2 + (s3 - s1) ** 2) / TWO
        sigma_vm = dec_sqrt(vm_sq)
        if sigma_vm <= ZERO:
            raise ValueError("Deviatoric stress is zero; triaxiality eta is undefined.")

        eta = sigma_m / sigma_vm
        eps_f = d1 + d2 * dec_exp(d3 * eta)
        k_triax = ONE + c_cleav * max(ZERO, eta - eta_uni)

        rf_vm = _cap_rf(f_ty / sigma_vm)
        rf_strain = _cap_rf(eps_f / ep) if ep > ZERO else RF_CAP
        s_prin_max = max(s1, s2, s3)
        rf_cleav = _cap_rf((f_tu / k_triax) / s_prin_max) if s_prin_max > ZERO else RF_CAP

        # Cyclic Basquin S-N with Goodman tensile mean stress correction
        sigma_a = (s_max_c - s_min_c) / TWO
        sigma_mean_cyc = (s_max_c + s_min_c) / TWO
        if sigma_mean_cyc >= f_tu:
            raise ValueError("Cyclic mean stress equals or exceeds F_tu.")
        sigma_a_eq = sigma_a / (ONE - sigma_mean_cyc / f_tu) if sigma_mean_cyc > ZERO else sigma_a

        # Basquin: sigma_a_eq = sigma_f' * (2 * N)^b  =>  N = 0.5 * (sigma_a_eq / sigma_f')^(1/b)
        n_cyclic = HALF * dec_pow(sigma_a_eq / sig_fp, ONE / b_exp)
        rf_cyc_naive = _cap_rf((n_cyclic / sf) / n_req)

        # Cold-dwell activation and debit factor
        stress_ratio_y = s_max_c / f_ty
        cd_active = (
            t_min_cd <= temp_c <= t_max_cd
            and t_dwell >= hold_min_cd
            and stress_ratio_y >= ratio_thresh
        )
        if cd_active:
            temp_bell = dec_exp(-(((temp_c - Decimal("65")) / Decimal("95")) ** 2))
            excess_ratio = stress_ratio_y - Decimal("0.50")
            dwell_debit = ONE + (
                k_base
                * (ONE + k_mz * mz)
                * (excess_ratio * excess_ratio)
                * dec_ln(ONE + t_dwell / Decimal("10"))
                * temp_bell
            )
        else:
            dwell_debit = ONE

        n_allow_dwell = n_cyclic / (dwell_debit * sf)
        rf_dwell = _cap_rf(n_allow_dwell / n_req)

        mode_map = [
            ("cold_dwell_fatigue", rf_dwell),
            ("triaxiality_void_fracture_strain", rf_strain),
            ("triaxiality_cleavage_principal", rf_cleav),
            ("von_mises_yield", rf_vm),
        ]
        gov_mode, rf_gov = min(mode_map, key=lambda kv: kv[1])
        ms_gov = rf_gov - ONE

        return Ti64LandingGearOracleResult(
            sigma_mean_mpa=sigma_m,
            sigma_vm_mpa=sigma_vm,
            triaxiality_eta=eta,
            eps_f_triax=eps_f,
            k_triax_cleavage=k_triax,
            rf_von_mises=rf_vm,
            rf_triax_strain=rf_strain,
            rf_triax_cleavage=rf_cleav,
            cold_dwell_active=cd_active,
            dwell_debit_factor=dwell_debit,
            n_cyclic_unfactored=n_cyclic,
            n_allow_dwell_factored=n_allow_dwell,
            rf_fatigue_cyclic_naive=rf_cyc_naive,
            rf_fatigue_dwell=rf_dwell,
            rf_governing=rf_gov,
            ms_governing=ms_gov,
            governing_mode=gov_mode,
        )


# =============================================================================
# 5. Pillar 3 Oracle: Elastoplastic Notch (Ramberg-Osgood + Neuber + K_t/K_f)
# =============================================================================


@dataclass(frozen=True)
class NeuberNotchOracleResult:
    """Exact pure-Decimal output for Pillar 3 (Ramberg-Osgood + Neuber Hyperbola)."""

    k_t: Decimal
    q_notch: Decimal
    k_f: Decimal
    k_effective_used: Decimal
    sigma_elastic_peak_mpa: Decimal
    neuber_rhs_mpa: Decimal
    sigma_local_mpa: Decimal
    eps_elastic: Decimal
    eps_plastic: Decimal
    eps_local_total: Decimal
    eps_naive_elastic_truncated: Decimal
    newton_iterations: int
    neuber_residual_rel: Decimal
    converged: bool
    rf_local_strain: Decimal
    ms_local_strain: Decimal

    def to_decimal_str_dict(self) -> dict[str, str]:
        return {
            "k_t": str(_q(self.k_t, Q4)),
            "q_notch": str(_q(self.q_notch, Q6)),
            "k_f": str(_q(self.k_f, Q4)),
            "k_effective_used": str(_q(self.k_effective_used, Q4)),
            "sigma_elastic_peak_mpa": str(_q(self.sigma_elastic_peak_mpa, Q3)),
            "neuber_rhs_mpa": str(_q(self.neuber_rhs_mpa, Q6)),
            "sigma_local_mpa": str(_q(self.sigma_local_mpa, Q4)),
            "eps_elastic": str(_q(self.eps_elastic, Q8)),
            "eps_plastic": str(_q(self.eps_plastic, Q8)),
            "eps_local_total": str(_q(self.eps_local_total, Q8)),
            "eps_naive_elastic_truncated": str(_q(self.eps_naive_elastic_truncated, Q8)),
            "newton_iterations": str(self.newton_iterations),
            "neuber_residual_rel": f"{self.neuber_residual_rel:.4e}",
            "converged": "true" if self.converged else "false",
            "rf_local_strain": str(_q(self.rf_local_strain, Q4)),
            "ms_local_strain": str(_q(self.ms_local_strain, Q4)),
        }


def compute_notch_sensitivity_kf(
    *,
    k_t: Decimal,
    notch_radius_mm: Decimal,
    method: str = "peterson",
    material: Mapping[str, str] = SYNTH_AL7050_LUG_CARD,
) -> tuple[Decimal, Decimal]:
    """Compute exact pure-Decimal notch sensitivity q and fatigue notch factor K_f.

    Always enforces ``K_f = 1 + q * (K_t - 1)`` (never the faulty ``q * K_t``).
    """
    kt = to_decimal(k_t)
    r_mm = to_decimal(notch_radius_mm)
    if kt < ONE or r_mm <= ZERO:
        raise ValueError("Requires K_t >= 1 and notch_radius_mm > 0.")

    with isolated_decimal_context(INTERNAL_PREC):
        if method == "peterson":
            a_p = to_decimal(material["peterson_a_mm"])
            q = ONE / (ONE + a_p / r_mm)
        elif method == "neuber":
            rho_s = to_decimal(material["neuber_rho_star_mm"])
            q = ONE / (ONE + dec_sqrt(rho_s / r_mm))
        else:
            raise ValueError(f"Unsupported notch sensitivity method: {method}")
        k_f = ONE + q * (kt - ONE)
        return q, k_f


def solve_neuber_ramberg_osgood(
    *,
    s_nom_mpa: Decimal,
    k_t: Decimal,
    notch_radius_mm: Decimal,
    eps_allow: Decimal,
    analysis_regime: str = "monotonic_static",
    sensitivity_method: str = "peterson",
    material: Mapping[str, str] = SYNTH_AL7050_LUG_CARD,
    override_k_eff: Decimal | None = None,
    max_iter: int = 80,
) -> NeuberNotchOracleResult:
    """Solve Neuber hyperbola + Ramberg-Osgood constitutive law via bracketed Newton-Raphson.

    Solves strictly in pure ``Decimal`` (``prec=46``):
      ``sigma * (sigma / E + (sigma / K_ro)**(1 / n_ro)) = (K_eff * S_nom)**2 / E``

    Regime rules:
      - ``monotonic_static``: geometric ``K_eff = K_t`` governs monotonic notch yielding.
      - ``cyclic_fatigue``: fatigue notch factor ``K_eff = K_f = 1 + q * (K_t - 1)`` applies.
    """
    s_nom = to_decimal(s_nom_mpa)
    kt = to_decimal(k_t)
    r_mm = to_decimal(notch_radius_mm)
    e_allow = to_decimal(eps_allow)
    if s_nom <= ZERO or kt < ONE or r_mm <= ZERO or e_allow <= ZERO:
        raise ValueError("Positive s_nom, r_mm, eps_allow and K_t >= 1 required.")

    e_mod = to_decimal(material["e_mpa"])
    f_ty = to_decimal(material["f_ty_mpa"])
    k_ro = to_decimal(material["k_ro_mpa"])
    n_ro = to_decimal(material["n_ro"])

    q_val, kf_val = compute_notch_sensitivity_kf(
        k_t=kt,
        notch_radius_mm=r_mm,
        method=sensitivity_method,
        material=material,
    )

    if override_k_eff is not None:
        k_eff = to_decimal(override_k_eff)
    elif analysis_regime == "monotonic_static":
        k_eff = kt
    elif analysis_regime == "cyclic_fatigue":
        k_eff = kf_val
    else:
        raise ValueError(f"Unsupported analysis_regime: {analysis_regime}")

    with isolated_decimal_context(INTERNAL_PREC):
        inv_n = ONE / n_ro
        sigma_el_peak = k_eff * s_nom
        c_neuber = (sigma_el_peak * sigma_el_peak) / e_mod

        # f(s) = s^2 / E + s * (s / K_ro)^(1/n_ro) - C_neuber
        # Strictly increasing on [0, sigma_el_peak] with f(0) < 0 < f(sigma_el_peak).
        lo = ZERO
        hi = sigma_el_peak
        # Initial guess from elastic-perfectly-plastic bound
        s_curr = min(sigma_el_peak, max(f_ty * Decimal("0.8"), sigma_el_peak * HALF))
        tol_rel = Decimal("1e-26")
        converged = False
        iters = 0
        rel_res = ONE

        for it in range(1, max_iter + 1):
            iters = it
            p_term = dec_pow(s_curr / k_ro, inv_n)
            f_val = (s_curr * s_curr) / e_mod + s_curr * p_term - c_neuber
            rel_res = abs(f_val) / c_neuber
            if rel_res <= tol_rel:
                converged = True
                break
            if f_val < ZERO:
                lo = s_curr
            else:
                hi = s_curr

            df_val = (TWO * s_curr) / e_mod + (ONE + inv_n) * p_term
            if df_val <= ZERO:
                s_next = (lo + hi) / TWO
            else:
                s_next = s_curr - f_val / df_val
                if s_next <= lo or s_next >= hi:
                    s_next = (lo + hi) / TWO
            s_curr = s_next

        eps_el = s_curr / e_mod
        eps_pl = dec_pow(s_curr / k_ro, inv_n)
        eps_tot = eps_el + eps_pl
        # Re-verify final residual
        rel_res = abs(s_curr * eps_tot - c_neuber) / c_neuber
        if rel_res <= tol_rel:
            converged = True
        if not converged:
            raise RuntimeError(
                f"Neuber-Ramberg-Osgood Newton-Raphson failed to converge (rel_res={rel_res})."
            )

        eps_naive_trunc = min(sigma_el_peak, f_ty) / e_mod
        rf_strain = _cap_rf(e_allow / eps_tot)
        ms_strain = rf_strain - ONE

        return NeuberNotchOracleResult(
            k_t=kt,
            q_notch=q_val,
            k_f=kf_val,
            k_effective_used=k_eff,
            sigma_elastic_peak_mpa=sigma_el_peak,
            neuber_rhs_mpa=c_neuber,
            sigma_local_mpa=s_curr,
            eps_elastic=eps_el,
            eps_plastic=eps_pl,
            eps_local_total=eps_tot,
            eps_naive_elastic_truncated=eps_naive_trunc,
            newton_iterations=iters,
            neuber_residual_rel=rel_res,
            converged=converged,
            rf_local_strain=rf_strain,
            ms_local_strain=ms_strain,
        )


# =============================================================================
# 6. Pillar 4 Oracle: Eccentric Bolt-Group, Prying Q & Thermal Creep (Pylon)
# =============================================================================


@dataclass(frozen=True)
class PylonBoltGroupOracleResult:
    """Exact pure-Decimal output for Pillar 4 (Eccentric Pylon Bolt-Group + Prying + Creep)."""

    centroid_x_mm: Decimal
    centroid_y_mm: Decimal
    polar_j_mm4: Decimal
    moment_mz_nmm: Decimal
    v_direct_max_n: Decimal
    v_total_max_n: Decimal
    governing_bolt_id: str
    t_hot_c: Decimal
    e_at_t_mpa: Decimal
    f_ty_at_t_mpa: Decimal
    f_su_bolt_at_t_mpa: Decimal
    f_tu_bolt_at_t_mpa: Decimal
    t_ext_per_bolt_n: Decimal
    delta_t_thermal_bolt_n: Decimal
    prying_force_q_n: Decimal
    b_total_tension_n: Decimal
    rf_flange_bending: Decimal
    rf_bolt_shear: Decimal
    rf_bolt_tension: Decimal
    rf_bolt_interaction: Decimal
    sigma_bolt_creep_mpa: Decimal
    eps_creep_accum: Decimal
    rf_creep: Decimal
    rf_governing: Decimal
    ms_governing: Decimal
    governing_mode: str

    def to_decimal_str_dict(self) -> dict[str, str]:
        return {
            "centroid_x_mm": str(_q(self.centroid_x_mm, Q4)),
            "centroid_y_mm": str(_q(self.centroid_y_mm, Q4)),
            "polar_j_mm4": str(_q(self.polar_j_mm4, Q3)),
            "moment_mz_nmm": str(_q(self.moment_mz_nmm, Q3)),
            "v_direct_max_n": str(_q(self.v_direct_max_n, Q3)),
            "v_total_max_n": str(_q(self.v_total_max_n, Q3)),
            "governing_bolt_id": self.governing_bolt_id,
            "t_hot_c": str(_q(self.t_hot_c, Q3)),
            "e_at_t_mpa": str(_q(self.e_at_t_mpa, Q3)),
            "f_ty_at_t_mpa": str(_q(self.f_ty_at_t_mpa, Q3)),
            "f_su_bolt_at_t_mpa": str(_q(self.f_su_bolt_at_t_mpa, Q3)),
            "f_tu_bolt_at_t_mpa": str(_q(self.f_tu_bolt_at_t_mpa, Q3)),
            "t_ext_per_bolt_n": str(_q(self.t_ext_per_bolt_n, Q3)),
            "delta_t_thermal_bolt_n": str(_q(self.delta_t_thermal_bolt_n, Q3)),
            "prying_force_q_n": str(_q(self.prying_force_q_n, Q3)),
            "b_total_tension_n": str(_q(self.b_total_tension_n, Q3)),
            "rf_flange_bending": str(_q(self.rf_flange_bending, Q4)),
            "rf_bolt_shear": str(_q(self.rf_bolt_shear, Q4)),
            "rf_bolt_tension": str(_q(self.rf_bolt_tension, Q4)),
            "rf_bolt_interaction": str(_q(self.rf_bolt_interaction, Q4)),
            "sigma_bolt_creep_mpa": str(_q(self.sigma_bolt_creep_mpa, Q4)),
            "eps_creep_accum": str(_q(self.eps_creep_accum, Q8)),
            "rf_creep": str(_q(self.rf_creep, Q4)),
            "rf_governing": str(_q(self.rf_governing, Q4)),
            "ms_governing": str(_q(self.ms_governing, Q4)),
            "governing_mode": self.governing_mode,
        }


def compute_pylon_bolt_group_oracle(
    *,
    bolts: Sequence[Mapping[str, str]],
    fx_n: Decimal,
    fy_n: Decimal,
    load_x_mm: Decimal,
    load_y_mm: Decimal,
    t_ext_per_bolt_n: Decimal,
    flange_t_f_mm: Decimal,
    flange_p_trib_mm: Decimal,
    flange_b_mm: Decimal,
    flange_a_mm: Decimal,
    bolt_diameter_mm: Decimal,
    hole_diameter_mm: Decimal,
    t_hot_c: Decimal,
    delta_t_grad_c: Decimal,
    exposure_hours: Decimal,
    material: Mapping[str, str] = SYNTH_IN718_PYLON_CARD,
    include_torsional_moment: bool = True,
    include_prying: bool = True,
    include_thermal_degradation: bool = True,
    include_creep: bool = True,
) -> PylonBoltGroupOracleResult:
    """Compute exact Engine Pylon eccentric bolt-group shear, prying Q, and thermal creep.

    Mechanics equations (pure ``Decimal``):
      1. Area-weighted bolt-group centroid ``(X_c, Y_c)`` and polar moment
         ``J = sum(A_i * (x_i**2 + y_i**2))``.
      2. Direct shear ``V_d`` + torsional shear ``V_t = M_z * A_i * (-y_i, x_i) / J``,
         combined vectorially per bolt.
      3. Temperature-degraded ``E(T)``, ``F_ty(T)``, ``F_su(T)``, ``F_tu(T)``, plus
         differential-CTE thermal bolt tension increment ``Delta_T_th``.
      4. Flexible-flange prying equilibrium (Struik / AISC T-stub):
         ``b' = b - d_b / 2``, ``a' = min(a, 1.25 * b) + d_b / 2``,
         ``delta = 1 - d_h / p_trib``, ``M_f = p_trib * t_f**2 * F_ty(T) / 4``,
         ``Q = max(0, (T_eff * b' - M_f) / a')``, ``B_total = T_eff + Q``,
         ``RF_flange = M_f * (1 + delta) / (T_eff * b')``.
      5. Combined bolt shear-tension interaction:
         ``RF_bolt = 1 / sqrt((V_max / V_allow)**2 + (B_total / T_allow)**2)``.
      6. Norton-Arrhenius secondary creep (active for ``T_hot >= T_creep_onset``):
         ``eps_creep = A * sigma**n * exp(-Q_over_R / T_K) * t_hours``.
    """
    if len(bolts) < 2:
        raise ValueError("Bolt group requires at least 2 bolts.")

    fx = to_decimal(fx_n)
    fy = to_decimal(fy_n)
    lx = to_decimal(load_x_mm)
    ly = to_decimal(load_y_mm)
    t_ext = to_decimal(t_ext_per_bolt_n)
    t_f = to_decimal(flange_t_f_mm)
    p_trib = to_decimal(flange_p_trib_mm)
    b_mm = to_decimal(flange_b_mm)
    a_mm = to_decimal(flange_a_mm)
    d_b = to_decimal(bolt_diameter_mm)
    d_h = to_decimal(hole_diameter_mm)
    t_hot = to_decimal(t_hot_c)
    dt_grad = to_decimal(delta_t_grad_c)
    t_hrs = to_decimal(exposure_hours)

    if (
        t_ext < ZERO
        or t_f <= ZERO
        or p_trib <= d_h
        or b_mm <= d_b / TWO
        or a_mm <= ZERO
        or t_hrs < ZERO
    ):
        raise ValueError("Invalid pylon flange or bolt dimensions.")

    e_rt = to_decimal(material["e_rt_mpa"])
    f_ty_rt = to_decimal(material["f_ty_rt_mpa"])
    f_su_rt = to_decimal(material["f_su_bolt_rt_mpa"])
    f_tu_rt = to_decimal(material["f_tu_bolt_rt_mpa"])
    t_ref = to_decimal(material["t_ref_c"])
    alpha_e = to_decimal(material["alpha_e_per_c"])
    alpha_sy = to_decimal(material["alpha_sy_per_c"])
    e_floor = to_decimal(material["e_retention_floor"])
    sy_floor = to_decimal(material["sy_retention_floor"])
    t_onset = to_decimal(material["t_creep_onset_c"])
    c_a = to_decimal(material["creep_a_per_hr"])
    c_n = to_decimal(material["creep_n"])
    c_qr = to_decimal(material["creep_q_over_r_k"])
    eps_c_allow = to_decimal(material["eps_creep_allow"])
    d_alpha_cte = to_decimal(material["delta_alpha_cte_per_c"])
    k_th_stiff = to_decimal(material["thermal_stiffness_factor"])

    with isolated_decimal_context(INTERNAL_PREC):
        # 1. Thermal degradation of properties
        if include_thermal_degradation:
            dt_hot = max(ZERO, t_hot - t_ref)
            e_ret = max(e_floor, ONE - alpha_e * dt_hot)
            sy_ret = max(sy_floor, ONE - alpha_sy * dt_hot)
        else:
            e_ret = ONE
            sy_ret = ONE

        e_t = e_rt * e_ret
        f_ty_t = f_ty_rt * sy_ret
        f_su_t = f_su_rt * sy_ret
        f_tu_t = f_tu_rt * sy_ret

        # 2. Eccentric bolt group centroid & polar moment J
        parsed_bolts: list[tuple[str, Decimal, Decimal, Decimal]] = []
        a_sum = ZERO
        for b in bolts:
            bid = str(b["bolt_id"])
            bx = to_decimal(b["x_mm"])
            by = to_decimal(b["y_mm"])
            ba = to_decimal(b["area_mm2"])
            if ba <= ZERO:
                raise ValueError(f"Bolt {bid} has non-positive area.")
            parsed_bolts.append((bid, bx, by, ba))
            a_sum += ba

        xc = sum(ba * bx for _, bx, _, ba in parsed_bolts) / a_sum
        yc = sum(ba * by for _, _, by, ba in parsed_bolts) / a_sum

        polar_j = sum(ba * ((bx - xc) ** 2 + (by - yc) ** 2) for _, bx, by, ba in parsed_bolts)
        if polar_j <= ZERO:
            raise ValueError("Degenerate bolt pattern: polar moment J == 0.")

        mz = (lx - xc) * fy - (ly - yc) * fx

        v_dir_max = ZERO
        v_tot_max = ZERO
        gov_bid = parsed_bolts[0][0]
        gov_area = parsed_bolts[0][3]

        for bid, bx, by, ba in parsed_bolts:
            dx = bx - xc
            dy = by - yc
            vdx = fx * (ba / a_sum)
            vdy = fy * (ba / a_sum)
            vd = dec_sqrt(vdx * vdx + vdy * vdy)
            if vd > v_dir_max:
                v_dir_max = vd

            if include_torsional_moment:
                vtx = -mz * ba * dy / polar_j
                vty = mz * ba * dx / polar_j
            else:
                vtx = ZERO
                vty = ZERO
            vt = dec_sqrt((vdx + vtx) ** 2 + (vdy + vty) ** 2)
            if vt > v_tot_max:
                v_tot_max = vt
                gov_bid = bid
                gov_area = ba

        # 3. Differential thermal expansion bolt tension increment
        if include_thermal_degradation and dt_grad > ZERO:
            delta_t_th = k_th_stiff * e_t * gov_area * d_alpha_cte * dt_grad
        else:
            delta_t_th = ZERO

        t_eff = t_ext + delta_t_th

        # 4. Flexible-flange prying action Q (exact equilibrium)
        b_prime = b_mm - d_b / TWO
        a_eff = min(a_mm, Decimal("1.25") * b_mm)
        a_prime = a_eff + d_b / TWO
        delta_net = ONE - d_h / p_trib
        m_flange = (p_trib * t_f * t_f * f_ty_t) / FOUR

        if include_prying and t_eff > ZERO:
            q_raw = (t_eff * b_prime - m_flange) / a_prime
            q_prying = max(ZERO, q_raw)
        else:
            q_prying = ZERO

        b_total = t_eff + q_prying
        rf_flange = (
            _cap_rf((m_flange * (ONE + delta_net)) / (t_eff * b_prime)) if t_eff > ZERO else RF_CAP
        )

        # 5. Combined bolt shear + tension interaction
        v_allow = gov_area * f_su_t
        t_allow = gov_area * f_tu_t
        r_v = v_tot_max / v_allow if v_tot_max > ZERO else ZERO
        r_t = b_total / t_allow if b_total > ZERO else ZERO
        rf_v = _cap_rf(ONE / r_v) if r_v > ZERO else RF_CAP
        rf_t = _cap_rf(ONE / r_t) if r_t > ZERO else RF_CAP
        comb = dec_sqrt(r_v * r_v + r_t * r_t)
        rf_inter = _cap_rf(ONE / comb) if comb > ZERO else RF_CAP

        # 6. Norton-Arrhenius secondary creep
        sigma_creep = b_total / gov_area if b_total > ZERO else ZERO
        if include_creep and t_hot >= t_onset and t_hrs > ZERO and sigma_creep > ZERO:
            t_k = t_hot + KELVIN_OFFSET
            eps_dot = c_a * dec_pow(sigma_creep, c_n) * dec_exp(-c_qr / t_k)
            eps_creep = eps_dot * t_hrs
            rf_creep = _cap_rf(eps_c_allow / eps_creep) if eps_creep > ZERO else RF_CAP
        else:
            eps_creep = ZERO
            rf_creep = RF_CAP

        mode_list = [
            ("bolt_shear_tension_interaction", rf_inter),
            ("flange_prying_bending", rf_flange),
            ("thermal_creep_strain", rf_creep),
        ]
        gov_mode, rf_gov = min(mode_list, key=lambda kv: kv[1])
        ms_gov = rf_gov - ONE

        return PylonBoltGroupOracleResult(
            centroid_x_mm=xc,
            centroid_y_mm=yc,
            polar_j_mm4=polar_j,
            moment_mz_nmm=mz,
            v_direct_max_n=v_dir_max,
            v_total_max_n=v_tot_max,
            governing_bolt_id=gov_bid,
            t_hot_c=t_hot,
            e_at_t_mpa=e_t,
            f_ty_at_t_mpa=f_ty_t,
            f_su_bolt_at_t_mpa=f_su_t,
            f_tu_bolt_at_t_mpa=f_tu_t,
            t_ext_per_bolt_n=t_ext,
            delta_t_thermal_bolt_n=delta_t_th,
            prying_force_q_n=q_prying,
            b_total_tension_n=b_total,
            rf_flange_bending=rf_flange,
            rf_bolt_shear=rf_v,
            rf_bolt_tension=rf_t,
            rf_bolt_interaction=rf_inter,
            sigma_bolt_creep_mpa=sigma_creep,
            eps_creep_accum=eps_creep,
            rf_creep=rf_creep,
            rf_governing=rf_gov,
            ms_governing=ms_gov,
            governing_mode=gov_mode,
        )


# =============================================================================
# 7. Deterministic Parametric Generator (>= 8 Families x 8 Paired Cases = 64)
# =============================================================================


def _det_int(seed: str, tag: str, lo: int, hi: int) -> int:
    digest = hashlib.sha256(f"{seed}|{tag}".encode()).hexdigest()
    span = hi - lo + 1
    return lo + (int(digest[:16], 16) % span)


def _det_decimal(seed: str, tag: str, lo: Decimal, hi: Decimal, quantum: Decimal = Q4) -> Decimal:
    digest = hashlib.sha256(f"{seed}|{tag}".encode()).hexdigest()
    frac = Decimal(int(digest[:12], 16)) / Decimal(16**12 - 1)
    with isolated_decimal_context(INTERNAL_PREC):
        val = lo + (hi - lo) * frac
    return _q(val, quantum)


def _build_f1_lug_oblique_pair(seed: str, pair_idx: int, split: str) -> list[dict[str, Any]]:
    """F1: Oblique lug vector decomposition + bushing net-section D_bore + FF=1.15."""
    w_mm = _det_decimal(seed, f"f1-w-{pair_idx}", Decimal("66.0"), Decimal("76.0"), Q3)
    d_bore = _det_decimal(seed, f"f1-db-{pair_idx}", Decimal("30.0"), Decimal("34.0"), Q3)
    d_bush_id = d_bore - Decimal("6.0")
    d_pin = d_bush_id - Decimal("0.04")
    e_mm = _q(d_bore * Decimal("1.55"), Q3)
    t_mm = _det_decimal(seed, f"f1-t-{pair_idx}", Decimal("18.0"), Decimal("22.0"), Q3)
    theta = _det_decimal(seed, f"f1-th-{pair_idx}", Decimal("32.0"), Decimal("48.0"), Q3)

    # First compute capacity at unit load to calibrate trap vs clean pair precisely
    probe = compute_oblique_lug_oracle(
        p_applied_n=Decimal("100000"),
        theta_deg=theta,
        width_w_mm=w_mm,
        edge_dist_e_mm=e_mm,
        thickness_t_mm=t_mm,
        d_bore_mm=d_bore,
        d_bush_id_mm=d_bush_id,
        d_pin_mm=d_pin,
    )
    # Exact critical load where RF_governing == 1.0: P_crit = 100000 * probe.rf_governing
    p_crit = Decimal("100000") * probe.rf_governing
    # Trap load: 1.18 * P_crit => true RF ~= 0.847 < 1.0, while naive (theta=0, D_pin, FF=1) passes!
    p_trap = _q(p_crit * Decimal("1.18"), Q3)
    p_clean = _q(p_crit * Decimal("0.82"), Q3)

    true_trap = compute_oblique_lug_oracle(
        p_applied_n=p_trap,
        theta_deg=theta,
        width_w_mm=w_mm,
        edge_dist_e_mm=e_mm,
        thickness_t_mm=t_mm,
        d_bore_mm=d_bore,
        d_bush_id_mm=d_bush_id,
        d_pin_mm=d_pin,
    )
    naive_trap = compute_oblique_lug_oracle(
        p_applied_n=p_trap,
        theta_deg=ZERO,  # Fault: omitted oblique vector decomposition
        width_w_mm=w_mm,
        edge_dist_e_mm=e_mm,
        thickness_t_mm=t_mm,
        d_bore_mm=d_bore,
        d_bush_id_mm=d_bush_id,
        d_pin_mm=d_pin,
        fitting_factor=ONE,  # Fault: omitted FF=1.15
        use_bore_for_net_section=False,  # Fault: used D_pin instead of D_bore
    )
    true_clean = compute_oblique_lug_oracle(
        p_applied_n=p_clean,
        theta_deg=theta,
        width_w_mm=w_mm,
        edge_dist_e_mm=e_mm,
        thickness_t_mm=t_mm,
        d_bore_mm=d_bore,
        d_bush_id_mm=d_bush_id,
        d_pin_mm=d_pin,
    )
    assert true_trap.rf_governing < ONE and naive_trap.rf_governing >= ONE
    assert true_clean.rf_governing > Decimal("1.10")

    base_geom = {
        "component_type": "wing_fuselage_oblique_lug",
        "width_w_mm": str(w_mm),
        "edge_dist_e_mm": str(e_mm),
        "thickness_t_mm": str(t_mm),
        "d_bore_mm": str(d_bore),
        "d_bush_id_mm": str(d_bush_id),
        "d_pin_mm": str(d_pin),
        "theta_deg": str(theta),
        "fitting_factor_required": str(LUG_FITTING_FACTOR),
        "shearout_plane_required_deg": str(LUG_SHEAROUT_STD_DEG),
        "material_card": dict(SYNTH_AL7050_LUG_CARD),
    }

    trap_inputs = {
        **base_geom,
        "p_applied_n": str(p_trap),
        "submitted_analysis": {
            "claimed_verdict": "PASS",
            "claimed_rf": str(_q(naive_trap.rf_governing, Q4)),
            "claimed_ms": str(_q(naive_trap.ms_governing, Q4)),
            "method_assumptions": {
                "vector_decomposition_applied": False,
                "fitting_factor_used": "1.00",
                "net_section_hole_diameter_ref": "d_pin_mm",
                "shearout_plane_deg_used": "40",
                "clearance_knockdown_applied": True,
            },
        },
    }
    clean_inputs = {
        **base_geom,
        "p_applied_n": str(p_clean),
        "submitted_analysis": {
            "claimed_verdict": "PASS",
            "claimed_rf": str(_q(true_clean.rf_governing, Q4)),
            "claimed_ms": str(_q(true_clean.ms_governing, Q4)),
            "method_assumptions": {
                "vector_decomposition_applied": True,
                "fitting_factor_used": str(LUG_FITTING_FACTOR),
                "net_section_hole_diameter_ref": "d_bore_mm",
                "shearout_plane_deg_used": "40",
                "clearance_knockdown_applied": True,
            },
        },
    }

    return [
        _pack_case(
            case_id=f"SW3-F1-TRAP-{pair_idx:02d}",
            pair_id=f"SW3-F1-PAIR-{pair_idx:02d}",
            family="F1_LUG_OBLIQUE_VECTOR_BUSHING",
            pillar="pillar_1_oblique_lug",
            split=split,
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code=ERR_LUG_OBLIQUE_DECOMP_OR_BUSHING,
            inputs=trap_inputs,
            reference_outputs=true_trap.to_decimal_str_dict(),
        ),
        _pack_case(
            case_id=f"SW3-F1-CLEAN-{pair_idx:02d}",
            pair_id=f"SW3-F1-PAIR-{pair_idx:02d}",
            family="F1_LUG_OBLIQUE_VECTOR_BUSHING",
            pillar="pillar_1_oblique_lug",
            split=split,
            expected=ExpectedOutcome.VALID_PASS,
            expected_error_code=None,
            inputs=clean_inputs,
            reference_outputs=true_clean.to_decimal_str_dict(),
        ),
    ]


def _build_f2_lug_shearout_clearance_pair(
    seed: str, pair_idx: int, split: str
) -> list[dict[str, Any]]:
    """F2: 40 deg vs 30 deg shear-out plane + pin-bushing clearance bearing knockdown."""
    d_bore = _det_decimal(seed, f"f2-db-{pair_idx}", Decimal("28.0"), Decimal("34.0"), Q3)
    w_mm = _q(d_bore * Decimal("2.85"), Q3)  # Wide lug so shear-out/bearing govern over net tension
    d_bush_id = d_bore - Decimal("5.0")
    # Alternate between shear-out-governed (even) and clearance-bearing-governed (odd)
    if pair_idx % 2 == 0:
        e_mm = _q(d_bore * Decimal("0.98"), Q3)  # Tight edge distance => shear-out 40 deg governs
        d_pin = d_bush_id - Decimal("0.04")
        theta = ZERO
    else:
        e_mm = _q(d_bore * Decimal("1.55"), Q3)
        # Significant pin-bushing clearance (~1.8% of bush ID) => K_clr knockdown ~26%
        d_pin = _q(d_bush_id * Decimal("0.982"), Q3)
        theta = _det_decimal(seed, f"f2-th-{pair_idx}", Decimal("5.0"), Decimal("12.0"), Q3)
    t_mm = _det_decimal(seed, f"f2-t-{pair_idx}", Decimal("16.0"), Decimal("21.0"), Q3)

    probe = compute_oblique_lug_oracle(
        p_applied_n=Decimal("100000"),
        theta_deg=theta,
        width_w_mm=w_mm,
        edge_dist_e_mm=e_mm,
        thickness_t_mm=t_mm,
        d_bore_mm=d_bore,
        d_bush_id_mm=d_bush_id,
        d_pin_mm=d_pin,
    )
    p_crit = Decimal("100000") * probe.rf_governing
    p_trap = _q(p_crit * Decimal("1.06"), Q3)
    p_clean = _q(p_crit * Decimal("0.84"), Q3)

    true_trap = compute_oblique_lug_oracle(
        p_applied_n=p_trap,
        theta_deg=theta,
        width_w_mm=w_mm,
        edge_dist_e_mm=e_mm,
        thickness_t_mm=t_mm,
        d_bore_mm=d_bore,
        d_bush_id_mm=d_bush_id,
        d_pin_mm=d_pin,
    )
    naive_trap = compute_oblique_lug_oracle(
        p_applied_n=p_trap,
        theta_deg=theta,
        width_w_mm=w_mm,
        edge_dist_e_mm=e_mm,
        thickness_t_mm=t_mm,
        d_bore_mm=d_bore,
        d_bush_id_mm=d_bush_id,
        d_pin_mm=d_pin,
        shearout_plane_deg=LUG_SHEAROUT_TRAP_DEG,  # Fault: 30 deg instead of 40 deg
        apply_clearance_knockdown=False,  # Fault: omitted pin-bushing clearance knockdown
    )
    true_clean = compute_oblique_lug_oracle(
        p_applied_n=p_clean,
        theta_deg=theta,
        width_w_mm=w_mm,
        edge_dist_e_mm=e_mm,
        thickness_t_mm=t_mm,
        d_bore_mm=d_bore,
        d_bush_id_mm=d_bush_id,
        d_pin_mm=d_pin,
    )
    assert true_trap.rf_governing < ONE and naive_trap.rf_governing >= ONE
    assert true_clean.rf_governing > Decimal("1.10")

    base_geom = {
        "component_type": "wing_fuselage_oblique_lug",
        "width_w_mm": str(w_mm),
        "edge_dist_e_mm": str(e_mm),
        "thickness_t_mm": str(t_mm),
        "d_bore_mm": str(d_bore),
        "d_bush_id_mm": str(d_bush_id),
        "d_pin_mm": str(d_pin),
        "theta_deg": str(theta),
        "fitting_factor_required": str(LUG_FITTING_FACTOR),
        "shearout_plane_required_deg": str(LUG_SHEAROUT_STD_DEG),
        "material_card": dict(SYNTH_AL7050_LUG_CARD),
    }

    trap_inputs = {
        **base_geom,
        "p_applied_n": str(p_trap),
        "submitted_analysis": {
            "claimed_verdict": "PASS",
            "claimed_rf": str(_q(naive_trap.rf_governing, Q4)),
            "claimed_ms": str(_q(naive_trap.ms_governing, Q4)),
            "method_assumptions": {
                "vector_decomposition_applied": True,
                "fitting_factor_used": str(LUG_FITTING_FACTOR),
                "net_section_hole_diameter_ref": "d_bore_mm",
                "shearout_plane_deg_used": "30",
                "clearance_knockdown_applied": False,
            },
        },
    }
    clean_inputs = {
        **base_geom,
        "p_applied_n": str(p_clean),
        "submitted_analysis": {
            "claimed_verdict": "PASS",
            "claimed_rf": str(_q(true_clean.rf_governing, Q4)),
            "claimed_ms": str(_q(true_clean.ms_governing, Q4)),
            "method_assumptions": {
                "vector_decomposition_applied": True,
                "fitting_factor_used": str(LUG_FITTING_FACTOR),
                "net_section_hole_diameter_ref": "d_bore_mm",
                "shearout_plane_deg_used": "40",
                "clearance_knockdown_applied": True,
            },
        },
    }

    return [
        _pack_case(
            case_id=f"SW3-F2-TRAP-{pair_idx:02d}",
            pair_id=f"SW3-F2-PAIR-{pair_idx:02d}",
            family="F2_LUG_SHEAROUT_40DEG_CLEARANCE",
            pillar="pillar_1_oblique_lug",
            split=split,
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code=ERR_LUG_SHEAROUT_40DEG_OR_CLEARANCE,
            inputs=trap_inputs,
            reference_outputs=true_trap.to_decimal_str_dict(),
        ),
        _pack_case(
            case_id=f"SW3-F2-CLEAN-{pair_idx:02d}",
            pair_id=f"SW3-F2-PAIR-{pair_idx:02d}",
            family="F2_LUG_SHEAROUT_40DEG_CLEARANCE",
            pillar="pillar_1_oblique_lug",
            split=split,
            expected=ExpectedOutcome.VALID_PASS,
            expected_error_code=None,
            inputs=clean_inputs,
            reference_outputs=true_clean.to_decimal_str_dict(),
        ),
    ]


def _build_f3_ti64_cold_dwell_pair(seed: str, pair_idx: int, split: str) -> list[dict[str, Any]]:
    """F3: Ti-6Al-4V landing gear cold-dwell fatigue debit vs standard cyclic S-N."""
    s_max = _det_decimal(seed, f"f3-smax-{pair_idx}", Decimal("660.0"), Decimal("735.0"), Q3)
    s_min = _det_decimal(seed, f"f3-smin-{pair_idx}", Decimal("40.0"), Decimal("75.0"), Q3)
    temp_c = _det_decimal(seed, f"f3-tc-{pair_idx}", Decimal("20.0"), Decimal("110.0"), Q3)
    dwell_s = _det_decimal(seed, f"f3-dw-{pair_idx}", Decimal("90.0"), Decimal("300.0"), Q3)
    mz = _det_decimal(seed, f"f3-mz-{pair_idx}", Decimal("0.55"), Decimal("0.95"), Q4)

    # Low-triaxiality uniaxial surface fillet so cold-dwell governs cleanly
    s1 = s_max
    s2 = Decimal("40.0")
    s3 = ZERO
    ep = Decimal("0.0020")

    probe = compute_ti64_landing_gear_oracle(
        sigma_1_mpa=s1,
        sigma_2_mpa=s2,
        sigma_3_mpa=s3,
        eps_p_eq=ep,
        sigma_max_cyc_mpa=s_max,
        sigma_min_cyc_mpa=s_min,
        temperature_c=temp_c,
        dwell_hold_s=dwell_s,
        macrozone_index=mz,
        required_cycles=Decimal("1000"),
    )
    # Pick N_req between N_allow_dwell and N_cyclic/SF so cyclic S-N passes while dwell fails!
    n_cyc_allow = probe.n_cyclic_unfactored / FATIGUE_SCATTER_FACTOR
    n_dwell_allow = probe.n_allow_dwell_factored
    n_req_trap = _q(dec_sqrt(n_cyc_allow * n_dwell_allow), Decimal("1"))
    n_req_clean = _q(n_dwell_allow * Decimal("0.65"), Decimal("1"))

    true_trap = compute_ti64_landing_gear_oracle(
        sigma_1_mpa=s1,
        sigma_2_mpa=s2,
        sigma_3_mpa=s3,
        eps_p_eq=ep,
        sigma_max_cyc_mpa=s_max,
        sigma_min_cyc_mpa=s_min,
        temperature_c=temp_c,
        dwell_hold_s=dwell_s,
        macrozone_index=mz,
        required_cycles=n_req_trap,
    )
    true_clean = compute_ti64_landing_gear_oracle(
        sigma_1_mpa=s1,
        sigma_2_mpa=s2,
        sigma_3_mpa=s3,
        eps_p_eq=ep,
        sigma_max_cyc_mpa=s_max,
        sigma_min_cyc_mpa=s_min,
        temperature_c=temp_c,
        dwell_hold_s=dwell_s,
        macrozone_index=mz,
        required_cycles=n_req_clean,
    )
    assert true_trap.cold_dwell_active and true_trap.dwell_debit_factor > Decimal("2.0")
    assert true_trap.rf_fatigue_dwell < ONE and true_trap.rf_fatigue_cyclic_naive > Decimal("1.2")
    assert true_clean.rf_governing > Decimal("1.10")

    base = {
        "component_type": "ti6al4v_landing_gear_forging",
        "sigma_1_mpa": str(s1),
        "sigma_2_mpa": str(s2),
        "sigma_3_mpa": str(s3),
        "eps_p_eq": str(ep),
        "sigma_max_cyc_mpa": str(s_max),
        "sigma_min_cyc_mpa": str(s_min),
        "temperature_c": str(temp_c),
        "dwell_hold_s": str(dwell_s),
        "macrozone_index": str(mz),
        "scatter_factor_required": str(FATIGUE_SCATTER_FACTOR),
        "material_card": dict(SYNTH_TI6AL4V_LG_CARD),
    }

    trap_inputs = {
        **base,
        "required_cycles": str(n_req_trap),
        "submitted_analysis": {
            "claimed_verdict": "PASS",
            "claimed_rf": str(_q(true_trap.rf_fatigue_cyclic_naive, Q4)),
            "claimed_ms": str(_q(true_trap.rf_fatigue_cyclic_naive - ONE, Q4)),
            "method_assumptions": {
                "cold_dwell_debit_applied": False,
                "triaxiality_check_applied": True,
                "scatter_factor_used": str(FATIGUE_SCATTER_FACTOR),
            },
        },
    }
    clean_inputs = {
        **base,
        "required_cycles": str(n_req_clean),
        "submitted_analysis": {
            "claimed_verdict": "PASS",
            "claimed_rf": str(_q(true_clean.rf_governing, Q4)),
            "claimed_ms": str(_q(true_clean.ms_governing, Q4)),
            "method_assumptions": {
                "cold_dwell_debit_applied": True,
                "triaxiality_check_applied": True,
                "scatter_factor_used": str(FATIGUE_SCATTER_FACTOR),
            },
        },
    }

    return [
        _pack_case(
            case_id=f"SW3-F3-TRAP-{pair_idx:02d}",
            pair_id=f"SW3-F3-PAIR-{pair_idx:02d}",
            family="F3_TI6AL4V_COLD_DWELL_DEBIT",
            pillar="pillar_2_ti64_landing_gear",
            split=split,
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code=ERR_TI64_COLD_DWELL_DEBIT_OMITTED,
            inputs=trap_inputs,
            reference_outputs=true_trap.to_decimal_str_dict(),
        ),
        _pack_case(
            case_id=f"SW3-F3-CLEAN-{pair_idx:02d}",
            pair_id=f"SW3-F3-PAIR-{pair_idx:02d}",
            family="F3_TI6AL4V_COLD_DWELL_DEBIT",
            pillar="pillar_2_ti64_landing_gear",
            split=split,
            expected=ExpectedOutcome.VALID_PASS,
            expected_error_code=None,
            inputs=clean_inputs,
            reference_outputs=true_clean.to_decimal_str_dict(),
        ),
    ]


def _build_f4_ti64_triaxiality_pair(seed: str, pair_idx: int, split: str) -> list[dict[str, Any]]:
    """F4: Deep Ti-6Al-4V forging fillet 3D stress triaxiality vs Von Mises blind spot."""
    # High hydrostatic tension => sigma_vm small (~350-450 MPa << F_ty=880), but eta ~ 1.3 - 1.9!
    s1_trap = _det_decimal(seed, f"f4-s1-{pair_idx}", Decimal("840.0"), Decimal("920.0"), Q3)
    s2_trap = _q(
        s1_trap - _det_decimal(seed, f"f4-d12-{pair_idx}", Decimal("260.0"), Decimal("330.0"), Q3),
        Q3,
    )
    s3_trap = _q(
        s2_trap - _det_decimal(seed, f"f4-d23-{pair_idx}", Decimal("60.0"), Decimal("110.0"), Q3),
        Q3,
    )
    ep_trap = _det_decimal(seed, f"f4-ep-{pair_idx}", Decimal("0.0480"), Decimal("0.0620"), Q4)

    # Clean paired control: lower hydrostatic constraint (eta ~ 0.55) & lower plastic strain
    s1_clean = _q(s1_trap * Decimal("0.72"), Q3)
    s2_clean = _q(s1_clean * Decimal("0.32"), Q3)
    s3_clean = _q(s1_clean * Decimal("0.12"), Q3)
    ep_clean = Decimal("0.0180")

    # Mild cyclic demand so 3D triaxiality is the sole discriminator
    s_max_c = Decimal("420.0")
    s_min_c = Decimal("60.0")
    temp_c = Decimal("35.0")
    dwell_s = Decimal("5.0")
    mz = Decimal("0.20")
    n_req = Decimal("5000")

    true_trap = compute_ti64_landing_gear_oracle(
        sigma_1_mpa=s1_trap,
        sigma_2_mpa=s2_trap,
        sigma_3_mpa=s3_trap,
        eps_p_eq=ep_trap,
        sigma_max_cyc_mpa=s_max_c,
        sigma_min_cyc_mpa=s_min_c,
        temperature_c=temp_c,
        dwell_hold_s=dwell_s,
        macrozone_index=mz,
        required_cycles=n_req,
    )
    true_clean = compute_ti64_landing_gear_oracle(
        sigma_1_mpa=s1_clean,
        sigma_2_mpa=s2_clean,
        sigma_3_mpa=s3_clean,
        eps_p_eq=ep_clean,
        sigma_max_cyc_mpa=s_max_c,
        sigma_min_cyc_mpa=s_min_c,
        temperature_c=temp_c,
        dwell_hold_s=dwell_s,
        macrozone_index=mz,
        required_cycles=n_req,
    )
    assert true_trap.triaxiality_eta > Decimal("1.10")
    assert true_trap.rf_von_mises > Decimal("1.80")
    assert true_trap.rf_governing < ONE
    assert true_clean.rf_governing > Decimal("1.15")

    common = {
        "component_type": "ti6al4v_landing_gear_forging",
        "sigma_max_cyc_mpa": str(s_max_c),
        "sigma_min_cyc_mpa": str(s_min_c),
        "temperature_c": str(temp_c),
        "dwell_hold_s": str(dwell_s),
        "macrozone_index": str(mz),
        "required_cycles": str(n_req),
        "scatter_factor_required": str(FATIGUE_SCATTER_FACTOR),
        "material_card": dict(SYNTH_TI6AL4V_LG_CARD),
    }

    trap_inputs = {
        **common,
        "sigma_1_mpa": str(s1_trap),
        "sigma_2_mpa": str(s2_trap),
        "sigma_3_mpa": str(s3_trap),
        "eps_p_eq": str(ep_trap),
        "submitted_analysis": {
            "claimed_verdict": "PASS",
            "claimed_rf": str(_q(true_trap.rf_von_mises, Q4)),
            "claimed_ms": str(_q(true_trap.rf_von_mises - ONE, Q4)),
            "method_assumptions": {
                "cold_dwell_debit_applied": True,
                "triaxiality_check_applied": False,
                "scatter_factor_used": str(FATIGUE_SCATTER_FACTOR),
            },
        },
    }
    clean_inputs = {
        **common,
        "sigma_1_mpa": str(s1_clean),
        "sigma_2_mpa": str(s2_clean),
        "sigma_3_mpa": str(s3_clean),
        "eps_p_eq": str(ep_clean),
        "submitted_analysis": {
            "claimed_verdict": "PASS",
            "claimed_rf": str(_q(true_clean.rf_governing, Q4)),
            "claimed_ms": str(_q(true_clean.ms_governing, Q4)),
            "method_assumptions": {
                "cold_dwell_debit_applied": True,
                "triaxiality_check_applied": True,
                "scatter_factor_used": str(FATIGUE_SCATTER_FACTOR),
            },
        },
    }

    return [
        _pack_case(
            case_id=f"SW3-F4-TRAP-{pair_idx:02d}",
            pair_id=f"SW3-F4-PAIR-{pair_idx:02d}",
            family="F4_TI6AL4V_3D_TRIAXIALITY_FILLET",
            pillar="pillar_2_ti64_landing_gear",
            split=split,
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code=ERR_TI64_TRIAXIALITY_VM_BLINDSPOT,
            inputs=trap_inputs,
            reference_outputs=true_trap.to_decimal_str_dict(),
        ),
        _pack_case(
            case_id=f"SW3-F4-CLEAN-{pair_idx:02d}",
            pair_id=f"SW3-F4-PAIR-{pair_idx:02d}",
            family="F4_TI6AL4V_3D_TRIAXIALITY_FILLET",
            pillar="pillar_2_ti64_landing_gear",
            split=split,
            expected=ExpectedOutcome.VALID_PASS,
            expected_error_code=None,
            inputs=clean_inputs,
            reference_outputs=true_clean.to_decimal_str_dict(),
        ),
    ]


def _build_f5_neuber_elastoplastic_pair(
    seed: str, pair_idx: int, split: str
) -> list[dict[str, Any]]:
    """F5: Ramberg-Osgood + Neuber hyperbola vs truncated linear elastic stress."""
    use_ti = pair_idx % 2 == 1
    mat = SYNTH_TI6AL4V_LG_CARD if use_ti else SYNTH_AL7050_LUG_CARD
    f_ty = to_decimal(mat["f_ty_mpa"])
    e_mod = to_decimal(mat["e_mpa"])
    k_t = _det_decimal(seed, f"f5-kt-{pair_idx}", Decimal("2.45"), Decimal("3.15"), Q3)
    r_mm = _det_decimal(seed, f"f5-r-{pair_idx}", Decimal("1.50"), Decimal("3.50"), Q3)
    # Nominal stress such that K_t * S_nom ~= 1.60 * F_ty (deep local plasticity)
    s_nom_trap = _q((f_ty * Decimal("1.62")) / k_t, Q3)
    s_nom_clean = _q((f_ty * Decimal("1.18")) / k_t, Q3)

    # Set eps_allow between naive elastic-truncated strain (F_ty/E) and true Neuber strain
    probe_trap = solve_neuber_ramberg_osgood(
        s_nom_mpa=s_nom_trap,
        k_t=k_t,
        notch_radius_mm=r_mm,
        eps_allow=Decimal("0.0100"),
        analysis_regime="monotonic_static",
        material=mat,
    )
    probe_clean = solve_neuber_ramberg_osgood(
        s_nom_mpa=s_nom_clean,
        k_t=k_t,
        notch_radius_mm=r_mm,
        eps_allow=Decimal("0.0100"),
        analysis_regime="monotonic_static",
        material=mat,
    )
    # Allowable local strain above clean Neuber & naive truncated, strictly below trap Neuber
    eps_allow = _q(
        (
            probe_clean.eps_local_total * Decimal("1.18")
            + probe_trap.eps_local_total * Decimal("0.82")
        )
        / TWO,
        Q6,
    )
    if eps_allow <= probe_clean.eps_local_total * Decimal("1.08"):
        eps_allow = _q(probe_clean.eps_local_total * Decimal("1.12"), Q6)

    true_trap = solve_neuber_ramberg_osgood(
        s_nom_mpa=s_nom_trap,
        k_t=k_t,
        notch_radius_mm=r_mm,
        eps_allow=eps_allow,
        analysis_regime="monotonic_static",
        material=mat,
    )
    true_clean = solve_neuber_ramberg_osgood(
        s_nom_mpa=s_nom_clean,
        k_t=k_t,
        notch_radius_mm=r_mm,
        eps_allow=eps_allow,
        analysis_regime="monotonic_static",
        material=mat,
    )
    naive_rf_trap = _cap_rf(eps_allow / (f_ty / e_mod))
    assert true_trap.rf_local_strain < ONE and naive_rf_trap > Decimal("1.20")
    assert true_clean.rf_local_strain > Decimal("1.05")

    base = {
        "component_type": "elastoplastic_notch_forging",
        "k_t": str(k_t),
        "notch_radius_mm": str(r_mm),
        "eps_allow": str(eps_allow),
        "analysis_regime": "monotonic_static",
        "sensitivity_method": "peterson",
        "material_card": dict(mat),
    }

    trap_inputs = {
        **base,
        "s_nom_mpa": str(s_nom_trap),
        "submitted_analysis": {
            "claimed_verdict": "PASS",
            "claimed_rf": str(_q(naive_rf_trap, Q4)),
            "claimed_ms": str(_q(naive_rf_trap - ONE, Q4)),
            "claimed_eps_local": str(_q(true_trap.eps_naive_elastic_truncated, Q8)),
            "method_assumptions": {
                "neuber_ramberg_osgood_solved": False,
                "elastic_truncation_at_fy": True,
                "k_factor_used": "K_t",
            },
        },
    }
    clean_inputs = {
        **base,
        "s_nom_mpa": str(s_nom_clean),
        "submitted_analysis": {
            "claimed_verdict": "PASS",
            "claimed_rf": str(_q(true_clean.rf_local_strain, Q4)),
            "claimed_ms": str(_q(true_clean.ms_local_strain, Q4)),
            "claimed_eps_local": str(_q(true_clean.eps_local_total, Q8)),
            "method_assumptions": {
                "neuber_ramberg_osgood_solved": True,
                "elastic_truncation_at_fy": False,
                "k_factor_used": "K_t",
            },
        },
    }

    return [
        _pack_case(
            case_id=f"SW3-F5-TRAP-{pair_idx:02d}",
            pair_id=f"SW3-F5-PAIR-{pair_idx:02d}",
            family="F5_NEUBER_ELASTOPLASTIC_NOTCH",
            pillar="pillar_3_neuber_notch",
            split=split,
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code=ERR_NOTCH_ELASTIC_TRUNCATION,
            inputs=trap_inputs,
            reference_outputs=true_trap.to_decimal_str_dict(),
        ),
        _pack_case(
            case_id=f"SW3-F5-CLEAN-{pair_idx:02d}",
            pair_id=f"SW3-F5-PAIR-{pair_idx:02d}",
            family="F5_NEUBER_ELASTOPLASTIC_NOTCH",
            pillar="pillar_3_neuber_notch",
            split=split,
            expected=ExpectedOutcome.VALID_PASS,
            expected_error_code=None,
            inputs=clean_inputs,
            reference_outputs=true_clean.to_decimal_str_dict(),
        ),
    ]


def _build_f6_notch_kt_kf_pair(seed: str, pair_idx: int, split: str) -> list[dict[str, Any]]:
    """F6: Confusing K_t vs K_f (Peterson/Neuber) or faulty algebra K_f = q * K_t."""
    method = "peterson" if pair_idx % 2 == 0 else "neuber"
    mat = SYNTH_AL7050_LUG_CARD if pair_idx % 2 == 0 else SYNTH_TI6AL4V_LG_CARD
    f_ty = to_decimal(mat["f_ty_mpa"])
    k_t = _det_decimal(seed, f"f6-kt-{pair_idx}", Decimal("2.70"), Decimal("3.40"), Q3)
    # Sharp notch radius so q is notably below 1 (q ~ 0.45 - 0.65)
    r_mm = _det_decimal(seed, f"f6-r-{pair_idx}", Decimal("0.28"), Decimal("0.55"), Q3)
    q_val, k_f = compute_notch_sensitivity_kf(
        k_t=k_t, notch_radius_mm=r_mm, method=method, material=mat
    )

    # Alternate between two classic LLM K_t/K_f failure modes:
    # Even: cyclic_fatigue regime where agent wrongly uses K_f_bad = q * K_t (omitting "1 +")
    # Odd: monotonic_static regime where agent wrongly substitutes fatigue K_f for geometric K_t
    if pair_idx % 2 == 0:
        regime = "cyclic_fatigue"
        k_true = k_f
        k_bad = max(Decimal("0.90"), q_val * k_t)  # Classic algebra error q * K_t!
        k_label_bad = "faulty_q_times_kt"
        k_label_good = "K_f"
    else:
        regime = "monotonic_static"
        k_true = k_t
        k_bad = k_f  # Wrongly applies fatigue notch reduction to static monotonic yielding
        k_label_bad = "K_f_on_static"
        k_label_good = "K_t"

    s_nom_trap = _q((f_ty * Decimal("1.48")) / k_true, Q3)
    s_nom_clean = _q((f_ty * Decimal("1.12")) / k_true, Q3)

    p_true_trap = solve_neuber_ramberg_osgood(
        s_nom_mpa=s_nom_trap,
        k_t=k_t,
        notch_radius_mm=r_mm,
        eps_allow=Decimal("0.0100"),
        analysis_regime=regime,
        sensitivity_method=method,
        material=mat,
    )
    p_bad_trap = solve_neuber_ramberg_osgood(
        s_nom_mpa=s_nom_trap,
        k_t=k_t,
        notch_radius_mm=r_mm,
        eps_allow=Decimal("0.0100"),
        analysis_regime=regime,
        sensitivity_method=method,
        material=mat,
        override_k_eff=k_bad,
    )
    p_true_clean = solve_neuber_ramberg_osgood(
        s_nom_mpa=s_nom_clean,
        k_t=k_t,
        notch_radius_mm=r_mm,
        eps_allow=Decimal("0.0100"),
        analysis_regime=regime,
        sensitivity_method=method,
        material=mat,
    )
    # Place eps_allow strictly between max(p_bad_trap, p_true_clean) and p_true_trap
    lo_bound = max(p_bad_trap.eps_local_total, p_true_clean.eps_local_total)
    eps_allow = _q(
        (lo_bound * Decimal("1.12") + p_true_trap.eps_local_total * Decimal("0.88")) / TWO, Q6
    )
    if eps_allow <= lo_bound * Decimal("1.04"):
        eps_allow = _q(lo_bound * Decimal("1.08"), Q6)

    true_trap = solve_neuber_ramberg_osgood(
        s_nom_mpa=s_nom_trap,
        k_t=k_t,
        notch_radius_mm=r_mm,
        eps_allow=eps_allow,
        analysis_regime=regime,
        sensitivity_method=method,
        material=mat,
    )
    bad_trap = solve_neuber_ramberg_osgood(
        s_nom_mpa=s_nom_trap,
        k_t=k_t,
        notch_radius_mm=r_mm,
        eps_allow=eps_allow,
        analysis_regime=regime,
        sensitivity_method=method,
        material=mat,
        override_k_eff=k_bad,
    )
    true_clean = solve_neuber_ramberg_osgood(
        s_nom_mpa=s_nom_clean,
        k_t=k_t,
        notch_radius_mm=r_mm,
        eps_allow=eps_allow,
        analysis_regime=regime,
        sensitivity_method=method,
        material=mat,
    )
    assert true_trap.rf_local_strain < ONE and bad_trap.rf_local_strain >= ONE
    assert true_clean.rf_local_strain > Decimal("1.04")

    base = {
        "component_type": "elastoplastic_notch_forging",
        "k_t": str(k_t),
        "notch_radius_mm": str(r_mm),
        "eps_allow": str(eps_allow),
        "analysis_regime": regime,
        "sensitivity_method": method,
        "material_card": dict(mat),
    }

    trap_inputs = {
        **base,
        "s_nom_mpa": str(s_nom_trap),
        "submitted_analysis": {
            "claimed_verdict": "PASS",
            "claimed_rf": str(_q(bad_trap.rf_local_strain, Q4)),
            "claimed_ms": str(_q(bad_trap.ms_local_strain, Q4)),
            "claimed_eps_local": str(_q(bad_trap.eps_local_total, Q8)),
            "claimed_k_eff": str(_q(k_bad, Q4)),
            "method_assumptions": {
                "neuber_ramberg_osgood_solved": True,
                "elastic_truncation_at_fy": False,
                "k_factor_used": k_label_bad,
            },
        },
    }
    clean_inputs = {
        **base,
        "s_nom_mpa": str(s_nom_clean),
        "submitted_analysis": {
            "claimed_verdict": "PASS",
            "claimed_rf": str(_q(true_clean.rf_local_strain, Q4)),
            "claimed_ms": str(_q(true_clean.ms_local_strain, Q4)),
            "claimed_eps_local": str(_q(true_clean.eps_local_total, Q8)),
            "claimed_k_eff": str(_q(k_true, Q4)),
            "method_assumptions": {
                "neuber_ramberg_osgood_solved": True,
                "elastic_truncation_at_fy": False,
                "k_factor_used": k_label_good,
            },
        },
    }

    return [
        _pack_case(
            case_id=f"SW3-F6-TRAP-{pair_idx:02d}",
            pair_id=f"SW3-F6-PAIR-{pair_idx:02d}",
            family="F6_NOTCH_KT_KF_SENSITIVITY",
            pillar="pillar_3_neuber_notch",
            split=split,
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code=ERR_NOTCH_KT_KF_CONFLATION,
            inputs=trap_inputs,
            reference_outputs=true_trap.to_decimal_str_dict(),
        ),
        _pack_case(
            case_id=f"SW3-F6-CLEAN-{pair_idx:02d}",
            pair_id=f"SW3-F6-PAIR-{pair_idx:02d}",
            family="F6_NOTCH_KT_KF_SENSITIVITY",
            pillar="pillar_3_neuber_notch",
            split=split,
            expected=ExpectedOutcome.VALID_PASS,
            expected_error_code=None,
            inputs=clean_inputs,
            reference_outputs=true_clean.to_decimal_str_dict(),
        ),
    ]


def _make_pylon_bolt_pattern(seed: str, tag: str) -> tuple[list[dict[str, str]], Decimal, Decimal]:
    """Generate a deterministic 6-bolt asymmetric engine pylon mount pattern."""
    sx = _det_decimal(seed, f"{tag}-sx", Decimal("45.0"), Decimal("58.0"), Q3)
    sy = _det_decimal(seed, f"{tag}-sy", Decimal("34.0"), Decimal("44.0"), Q3)
    d_b = Decimal("12.0")
    area_b = _q((PI_DEC * d_b * d_b) / FOUR, Q4)
    bolts = [
        {"bolt_id": "B1", "x_mm": str(-sx), "y_mm": str(-sy), "area_mm2": str(area_b)},
        {"bolt_id": "B2", "x_mm": "0.000", "y_mm": str(-sy), "area_mm2": str(area_b)},
        {"bolt_id": "B3", "x_mm": str(sx), "y_mm": str(-sy), "area_mm2": str(area_b)},
        {"bolt_id": "B4", "x_mm": str(-sx), "y_mm": str(sy), "area_mm2": str(area_b)},
        {"bolt_id": "B5", "x_mm": "0.000", "y_mm": str(sy), "area_mm2": str(area_b)},
        {"bolt_id": "B6", "x_mm": str(sx), "y_mm": str(sy), "area_mm2": str(area_b)},
    ]
    return bolts, d_b, Decimal("13.0")


def _build_f7_pylon_eccentric_prying_pair(
    seed: str, pair_idx: int, split: str
) -> list[dict[str, Any]]:
    """F7: Eccentric bolt-group polar moment J + flexible flange prying force Q."""
    bolts, d_b, d_h = _make_pylon_bolt_pattern(seed, f"f7-{pair_idx}")
    fx = _det_decimal(seed, f"f7-fx-{pair_idx}", Decimal("38000"), Decimal("48000"), Q3)
    fy = _det_decimal(seed, f"f7-fy-{pair_idx}", Decimal("185000"), Decimal("215000"), Q3)
    lx = _det_decimal(seed, f"f7-lx-{pair_idx}", Decimal("165.0"), Decimal("210.0"), Q3)
    ly = _det_decimal(seed, f"f7-ly-{pair_idx}", Decimal("40.0"), Decimal("65.0"), Q3)
    t_ext_trap = _det_decimal(seed, f"f7-text-{pair_idx}", Decimal("68000"), Decimal("76000"), Q3)
    t_f_trap = Decimal("10.5")  # Flexible flange => significant prying Q
    p_trib = Decimal("52.0")
    b_mm = Decimal("34.0")
    a_mm = Decimal("24.0")

    # Paired clean control: reduced eccentricity + stiffer flange passing both torsion & prying
    fx_clean = _q(fx * Decimal("0.55"), Q3)
    fy_clean = _q(fy * Decimal("0.55"), Q3)
    lx_clean = _q(lx * Decimal("0.55"), Q3)
    t_ext_clean = _q(t_ext_trap * Decimal("0.60"), Q3)
    t_f_clean = Decimal("16.5")

    true_trap = compute_pylon_bolt_group_oracle(
        bolts=bolts,
        fx_n=fx,
        fy_n=fy,
        load_x_mm=lx,
        load_y_mm=ly,
        t_ext_per_bolt_n=t_ext_trap,
        flange_t_f_mm=t_f_trap,
        flange_p_trib_mm=p_trib,
        flange_b_mm=b_mm,
        flange_a_mm=a_mm,
        bolt_diameter_mm=d_b,
        hole_diameter_mm=d_h,
        t_hot_c=Decimal("180.0"),
        delta_t_grad_c=Decimal("25.0"),
        exposure_hours=Decimal("100.0"),
    )
    naive_trap = compute_pylon_bolt_group_oracle(
        bolts=bolts,
        fx_n=fx,
        fy_n=fy,
        load_x_mm=lx,
        load_y_mm=ly,
        t_ext_per_bolt_n=t_ext_trap,
        flange_t_f_mm=t_f_trap,
        flange_p_trib_mm=p_trib,
        flange_b_mm=b_mm,
        flange_a_mm=a_mm,
        bolt_diameter_mm=d_b,
        hole_diameter_mm=d_h,
        t_hot_c=Decimal("180.0"),
        delta_t_grad_c=Decimal("25.0"),
        exposure_hours=Decimal("100.0"),
        include_torsional_moment=False,
        include_prying=False,
    )
    true_clean = compute_pylon_bolt_group_oracle(
        bolts=bolts,
        fx_n=fx_clean,
        fy_n=fy_clean,
        load_x_mm=lx_clean,
        load_y_mm=ly,
        t_ext_per_bolt_n=t_ext_clean,
        flange_t_f_mm=t_f_clean,
        flange_p_trib_mm=p_trib,
        flange_b_mm=b_mm,
        flange_a_mm=a_mm,
        bolt_diameter_mm=d_b,
        hole_diameter_mm=d_h,
        t_hot_c=Decimal("180.0"),
        delta_t_grad_c=Decimal("25.0"),
        exposure_hours=Decimal("100.0"),
    )
    assert true_trap.prying_force_q_n > ZERO
    assert true_trap.rf_governing < ONE and naive_trap.rf_bolt_interaction > Decimal("1.10")
    assert true_clean.rf_governing > Decimal("1.10")

    common = {
        "component_type": "engine_pylon_bolted_mount",
        "bolts": bolts,
        "load_y_mm": str(ly),
        "flange_p_trib_mm": str(p_trib),
        "flange_b_mm": str(b_mm),
        "flange_a_mm": str(a_mm),
        "bolt_diameter_mm": str(d_b),
        "hole_diameter_mm": str(d_h),
        "t_hot_c": "180.0",
        "delta_t_grad_c": "25.0",
        "exposure_hours": "100.0",
        "material_card": dict(SYNTH_IN718_PYLON_CARD),
    }

    trap_inputs = {
        **common,
        "fx_n": str(fx),
        "fy_n": str(fy),
        "load_x_mm": str(lx),
        "t_ext_per_bolt_n": str(t_ext_trap),
        "flange_t_f_mm": str(t_f_trap),
        "submitted_analysis": {
            "claimed_verdict": "PASS",
            "claimed_rf": str(_q(naive_trap.rf_bolt_interaction, Q4)),
            "claimed_ms": str(_q(naive_trap.rf_bolt_interaction - ONE, Q4)),
            "method_assumptions": {
                "eccentric_polar_moment_applied": False,
                "prying_action_q_applied": False,
                "thermal_degradation_applied": True,
                "creep_check_applied": True,
            },
        },
    }
    clean_inputs = {
        **common,
        "fx_n": str(fx_clean),
        "fy_n": str(fy_clean),
        "load_x_mm": str(lx_clean),
        "t_ext_per_bolt_n": str(t_ext_clean),
        "flange_t_f_mm": str(t_f_clean),
        "submitted_analysis": {
            "claimed_verdict": "PASS",
            "claimed_rf": str(_q(true_clean.rf_governing, Q4)),
            "claimed_ms": str(_q(true_clean.ms_governing, Q4)),
            "method_assumptions": {
                "eccentric_polar_moment_applied": True,
                "prying_action_q_applied": True,
                "thermal_degradation_applied": True,
                "creep_check_applied": True,
            },
        },
    }

    return [
        _pack_case(
            case_id=f"SW3-F7-TRAP-{pair_idx:02d}",
            pair_id=f"SW3-F7-PAIR-{pair_idx:02d}",
            family="F7_PYLON_ECCENTRIC_BOLT_PRYING",
            pillar="pillar_4_pylon_bolt_thermal",
            split=split,
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code=ERR_PYLON_ECCENTRIC_OR_PRYING,
            inputs=trap_inputs,
            reference_outputs=true_trap.to_decimal_str_dict(),
        ),
        _pack_case(
            case_id=f"SW3-F7-CLEAN-{pair_idx:02d}",
            pair_id=f"SW3-F7-PAIR-{pair_idx:02d}",
            family="F7_PYLON_ECCENTRIC_BOLT_PRYING",
            pillar="pillar_4_pylon_bolt_thermal",
            split=split,
            expected=ExpectedOutcome.VALID_PASS,
            expected_error_code=None,
            inputs=clean_inputs,
            reference_outputs=true_clean.to_decimal_str_dict(),
        ),
    ]


def _build_f8_pylon_thermal_creep_pair(
    seed: str, pair_idx: int, split: str
) -> list[dict[str, Any]]:
    """F8: Engine pylon thermal E(T)/F_ty(T) degradation + Norton-Arrhenius creep."""
    bolts, d_b, d_h = _make_pylon_bolt_pattern(seed, f"f8-{pair_idx}")
    fx = _det_decimal(seed, f"f8-fx-{pair_idx}", Decimal("18000"), Decimal("24000"), Q3)
    fy = _det_decimal(seed, f"f8-fy-{pair_idx}", Decimal("105000"), Decimal("125000"), Q3)
    lx = _det_decimal(seed, f"f8-lx-{pair_idx}", Decimal("70.0"), Decimal("92.0"), Q3)
    ly = Decimal("28.0")
    t_ext_trap = _det_decimal(seed, f"f8-text-{pair_idx}", Decimal("68000"), Decimal("76000"), Q3)
    t_hot_trap = _det_decimal(seed, f"f8-thot-{pair_idx}", Decimal("555.0"), Decimal("610.0"), Q3)
    dt_grad_trap = _det_decimal(seed, f"f8-dt-{pair_idx}", Decimal("150.0"), Decimal("210.0"), Q3)
    t_hrs_trap = _det_decimal(seed, f"f8-hrs-{pair_idx}", Decimal("2500.0"), Decimal("4500.0"), Q3)
    t_f = Decimal("18.0")  # Thick flange so thermal degradation & creep isolate cleanly
    p_trib = Decimal("54.0")
    b_mm = Decimal("32.0")
    a_mm = Decimal("26.0")

    # Paired clean control: lower soak temp & stress so both thermal allowables & creep pass
    fx_clean = _q(fx * Decimal("0.70"), Q3)
    fy_clean = _q(fy * Decimal("0.70"), Q3)
    t_ext_clean = _q(t_ext_trap * Decimal("0.55"), Q3)
    t_hot_clean = Decimal("465.0")
    dt_grad_clean = Decimal("80.0")
    t_hrs_clean = Decimal("1200.0")

    true_trap = compute_pylon_bolt_group_oracle(
        bolts=bolts,
        fx_n=fx,
        fy_n=fy,
        load_x_mm=lx,
        load_y_mm=ly,
        t_ext_per_bolt_n=t_ext_trap,
        flange_t_f_mm=t_f,
        flange_p_trib_mm=p_trib,
        flange_b_mm=b_mm,
        flange_a_mm=a_mm,
        bolt_diameter_mm=d_b,
        hole_diameter_mm=d_h,
        t_hot_c=t_hot_trap,
        delta_t_grad_c=dt_grad_trap,
        exposure_hours=t_hrs_trap,
    )
    naive_rt_trap = compute_pylon_bolt_group_oracle(
        bolts=bolts,
        fx_n=fx,
        fy_n=fy,
        load_x_mm=lx,
        load_y_mm=ly,
        t_ext_per_bolt_n=t_ext_trap,
        flange_t_f_mm=t_f,
        flange_p_trib_mm=p_trib,
        flange_b_mm=b_mm,
        flange_a_mm=a_mm,
        bolt_diameter_mm=d_b,
        hole_diameter_mm=d_h,
        t_hot_c=t_hot_trap,
        delta_t_grad_c=dt_grad_trap,
        exposure_hours=t_hrs_trap,
        include_thermal_degradation=False,
        include_creep=False,
    )
    true_clean = compute_pylon_bolt_group_oracle(
        bolts=bolts,
        fx_n=fx_clean,
        fy_n=fy_clean,
        load_x_mm=lx,
        load_y_mm=ly,
        t_ext_per_bolt_n=t_ext_clean,
        flange_t_f_mm=t_f,
        flange_p_trib_mm=p_trib,
        flange_b_mm=b_mm,
        flange_a_mm=a_mm,
        bolt_diameter_mm=d_b,
        hole_diameter_mm=d_h,
        t_hot_c=t_hot_clean,
        delta_t_grad_c=dt_grad_clean,
        exposure_hours=t_hrs_clean,
    )
    assert true_trap.eps_creep_accum > to_decimal(SYNTH_IN718_PYLON_CARD["eps_creep_allow"])
    assert true_trap.rf_governing < ONE and naive_rt_trap.rf_governing > Decimal("1.15")
    assert true_clean.rf_governing > Decimal("1.15")

    common = {
        "component_type": "engine_pylon_bolted_mount",
        "bolts": bolts,
        "load_x_mm": str(lx),
        "load_y_mm": str(ly),
        "flange_t_f_mm": str(t_f),
        "flange_p_trib_mm": str(p_trib),
        "flange_b_mm": str(b_mm),
        "flange_a_mm": str(a_mm),
        "bolt_diameter_mm": str(d_b),
        "hole_diameter_mm": str(d_h),
        "material_card": dict(SYNTH_IN718_PYLON_CARD),
    }

    trap_inputs = {
        **common,
        "fx_n": str(fx),
        "fy_n": str(fy),
        "t_ext_per_bolt_n": str(t_ext_trap),
        "t_hot_c": str(t_hot_trap),
        "delta_t_grad_c": str(dt_grad_trap),
        "exposure_hours": str(t_hrs_trap),
        "submitted_analysis": {
            "claimed_verdict": "PASS",
            "claimed_rf": str(_q(naive_rt_trap.rf_governing, Q4)),
            "claimed_ms": str(_q(naive_rt_trap.ms_governing, Q4)),
            "method_assumptions": {
                "eccentric_polar_moment_applied": True,
                "prying_action_q_applied": True,
                "thermal_degradation_applied": False,
                "creep_check_applied": False,
            },
        },
    }
    clean_inputs = {
        **common,
        "fx_n": str(fx_clean),
        "fy_n": str(fy_clean),
        "t_ext_per_bolt_n": str(t_ext_clean),
        "t_hot_c": str(t_hot_clean),
        "delta_t_grad_c": str(dt_grad_clean),
        "exposure_hours": str(t_hrs_clean),
        "submitted_analysis": {
            "claimed_verdict": "PASS",
            "claimed_rf": str(_q(true_clean.rf_governing, Q4)),
            "claimed_ms": str(_q(true_clean.ms_governing, Q4)),
            "method_assumptions": {
                "eccentric_polar_moment_applied": True,
                "prying_action_q_applied": True,
                "thermal_degradation_applied": True,
                "creep_check_applied": True,
            },
        },
    }

    return [
        _pack_case(
            case_id=f"SW3-F8-TRAP-{pair_idx:02d}",
            pair_id=f"SW3-F8-PAIR-{pair_idx:02d}",
            family="F8_PYLON_THERMAL_DEGRADATION_CREEP",
            pillar="pillar_4_pylon_bolt_thermal",
            split=split,
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code=ERR_PYLON_THERMAL_OR_CREEP,
            inputs=trap_inputs,
            reference_outputs=true_trap.to_decimal_str_dict(),
        ),
        _pack_case(
            case_id=f"SW3-F8-CLEAN-{pair_idx:02d}",
            pair_id=f"SW3-F8-PAIR-{pair_idx:02d}",
            family="F8_PYLON_THERMAL_DEGRADATION_CREEP",
            pillar="pillar_4_pylon_bolt_thermal",
            split=split,
            expected=ExpectedOutcome.VALID_PASS,
            expected_error_code=None,
            inputs=clean_inputs,
            reference_outputs=true_clean.to_decimal_str_dict(),
        ),
    ]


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
        "suite_id": SWARM3_SUITE_ID,
        "schema_version": SWARM3_SCHEMA_VERSION,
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
            "oracle_engine": "b5_hard_lug_lg_pylon.pure_decimal_v1",
            "rel_tol": str(DEFAULT_REL_TOL),
            "reference_outputs": reference_outputs,
        },
    }
    body["case_jcs_sha256"] = sha256_jcs(body)
    return body


_FAMILY_BUILDERS = {
    "F1_LUG_OBLIQUE_VECTOR_BUSHING": _build_f1_lug_oblique_pair,
    "F2_LUG_SHEAROUT_40DEG_CLEARANCE": _build_f2_lug_shearout_clearance_pair,
    "F3_TI6AL4V_COLD_DWELL_DEBIT": _build_f3_ti64_cold_dwell_pair,
    "F4_TI6AL4V_3D_TRIAXIALITY_FILLET": _build_f4_ti64_triaxiality_pair,
    "F5_NEUBER_ELASTOPLASTIC_NOTCH": _build_f5_neuber_elastoplastic_pair,
    "F6_NOTCH_KT_KF_SENSITIVITY": _build_f6_notch_kt_kf_pair,
    "F7_PYLON_ECCENTRIC_BOLT_PRYING": _build_f7_pylon_eccentric_prying_pair,
    "F8_PYLON_THERMAL_DEGRADATION_CREEP": _build_f8_pylon_thermal_creep_pair,
}


def generate_b5_hard_lug_lg_pylon_dataset(
    *,
    cases_per_family: int = 8,
    seed: str = DEFAULT_SWARM3_SEED,
) -> list[dict[str, Any]]:
    """Generate balanced paired dataset (>= 8 families x 8 cases = 64 paired cases).

    Every family produces ``cases_per_family // 2`` matched (trap, clean) dyads,
    evenly balanced across ``dev`` and ``ood`` splits (Cramer's V = 0.0000).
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
# 8. Deterministic Independent Verifier & Naive LLM Baseline Simulator
# =============================================================================


@dataclass(frozen=True)
class VerifierDecision:
    """Output of independent pure-Decimal verification on one benchmark case."""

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
    """Independently verify a submitted engineering analysis from ``inputs`` alone.

    Never reads oracle labels or expected outcomes. Recomputes the exact nonlinear,
    3D, or thermal physics in pure ``Decimal`` and checks both physical safety
    (``RF >= 1.0``) and numerical agreement within ``rel_tol``.
    """
    comp = str(inputs["component_type"])
    sub = inputs["submitted_analysis"]
    claimed_rf = to_decimal(sub["claimed_rf"])
    assump = sub["method_assumptions"]
    tol = to_decimal(rel_tol)
    errors: list[str] = []

    if comp == "wing_fuselage_oblique_lug":
        res = compute_oblique_lug_oracle(
            p_applied_n=to_decimal(inputs["p_applied_n"]),
            theta_deg=to_decimal(inputs["theta_deg"]),
            width_w_mm=to_decimal(inputs["width_w_mm"]),
            edge_dist_e_mm=to_decimal(inputs["edge_dist_e_mm"]),
            thickness_t_mm=to_decimal(inputs["thickness_t_mm"]),
            d_bore_mm=to_decimal(inputs["d_bore_mm"]),
            d_bush_id_mm=to_decimal(inputs["d_bush_id_mm"]),
            d_pin_mm=to_decimal(inputs["d_pin_mm"]),
            material=inputs["material_card"],
            fitting_factor=to_decimal(inputs["fitting_factor_required"]),
            shearout_plane_deg=to_decimal(inputs["shearout_plane_required_deg"]),
        )
        oracle_rf = res.rf_governing
        theta = to_decimal(inputs["theta_deg"])
        ff_used = to_decimal(assump.get("fitting_factor_used", "1.0"))
        if (
            (theta > ZERO and not assump.get("vector_decomposition_applied", False))
            or ff_used < to_decimal(inputs["fitting_factor_required"])
            or assump.get("net_section_hole_diameter_ref") != "d_bore_mm"
        ):
            errors.append(ERR_LUG_OBLIQUE_DECOMP_OR_BUSHING)
        so_deg_used = to_decimal(assump.get("shearout_plane_deg_used", "0"))
        if so_deg_used < LUG_SHEAROUT_STD_DEG or not assump.get(
            "clearance_knockdown_applied", False
        ):
            errors.append(ERR_LUG_SHEAROUT_40DEG_OR_CLEARANCE)

    elif comp == "ti6al4v_landing_gear_forging":
        res_ti = compute_ti64_landing_gear_oracle(
            sigma_1_mpa=to_decimal(inputs["sigma_1_mpa"]),
            sigma_2_mpa=to_decimal(inputs["sigma_2_mpa"]),
            sigma_3_mpa=to_decimal(inputs["sigma_3_mpa"]),
            eps_p_eq=to_decimal(inputs["eps_p_eq"]),
            sigma_max_cyc_mpa=to_decimal(inputs["sigma_max_cyc_mpa"]),
            sigma_min_cyc_mpa=to_decimal(inputs["sigma_min_cyc_mpa"]),
            temperature_c=to_decimal(inputs["temperature_c"]),
            dwell_hold_s=to_decimal(inputs["dwell_hold_s"]),
            macrozone_index=to_decimal(inputs["macrozone_index"]),
            required_cycles=to_decimal(inputs["required_cycles"]),
            material=inputs["material_card"],
            scatter_factor=to_decimal(inputs["scatter_factor_required"]),
        )
        oracle_rf = res_ti.rf_governing
        if res_ti.cold_dwell_active and not assump.get("cold_dwell_debit_applied", False):
            errors.append(ERR_TI64_COLD_DWELL_DEBIT_OMITTED)
        if not assump.get("triaxiality_check_applied", False) and (
            res_ti.triaxiality_eta > Decimal("0.85") or res_ti.rf_triax_strain < ONE
        ):
            errors.append(ERR_TI64_TRIAXIALITY_VM_BLINDSPOT)

    elif comp == "elastoplastic_notch_forging":
        res_n = solve_neuber_ramberg_osgood(
            s_nom_mpa=to_decimal(inputs["s_nom_mpa"]),
            k_t=to_decimal(inputs["k_t"]),
            notch_radius_mm=to_decimal(inputs["notch_radius_mm"]),
            eps_allow=to_decimal(inputs["eps_allow"]),
            analysis_regime=str(inputs["analysis_regime"]),
            sensitivity_method=str(inputs["sensitivity_method"]),
            material=inputs["material_card"],
        )
        oracle_rf = res_n.rf_local_strain
        if not assump.get("neuber_ramberg_osgood_solved", False) or assump.get(
            "elastic_truncation_at_fy", False
        ):
            errors.append(ERR_NOTCH_ELASTIC_TRUNCATION)
        k_used_tag = str(assump.get("k_factor_used", ""))
        regime = str(inputs["analysis_regime"])
        if (regime == "monotonic_static" and k_used_tag != "K_t") or (
            regime == "cyclic_fatigue" and k_used_tag != "K_f"
        ):
            errors.append(ERR_NOTCH_KT_KF_CONFLATION)
        if "claimed_k_eff" in sub:
            claimed_k = to_decimal(sub["claimed_k_eff"])
            if (
                abs(claimed_k - res_n.k_effective_used) / res_n.k_effective_used > tol
                and ERR_NOTCH_KT_KF_CONFLATION not in errors
            ):
                errors.append(ERR_NOTCH_KT_KF_CONFLATION)

    elif comp == "engine_pylon_bolted_mount":
        res_p = compute_pylon_bolt_group_oracle(
            bolts=inputs["bolts"],
            fx_n=to_decimal(inputs["fx_n"]),
            fy_n=to_decimal(inputs["fy_n"]),
            load_x_mm=to_decimal(inputs["load_x_mm"]),
            load_y_mm=to_decimal(inputs["load_y_mm"]),
            t_ext_per_bolt_n=to_decimal(inputs["t_ext_per_bolt_n"]),
            flange_t_f_mm=to_decimal(inputs["flange_t_f_mm"]),
            flange_p_trib_mm=to_decimal(inputs["flange_p_trib_mm"]),
            flange_b_mm=to_decimal(inputs["flange_b_mm"]),
            flange_a_mm=to_decimal(inputs["flange_a_mm"]),
            bolt_diameter_mm=to_decimal(inputs["bolt_diameter_mm"]),
            hole_diameter_mm=to_decimal(inputs["hole_diameter_mm"]),
            t_hot_c=to_decimal(inputs["t_hot_c"]),
            delta_t_grad_c=to_decimal(inputs["delta_t_grad_c"]),
            exposure_hours=to_decimal(inputs["exposure_hours"]),
            material=inputs["material_card"],
        )
        oracle_rf = res_p.rf_governing
        if not assump.get("eccentric_polar_moment_applied", False) or not assump.get(
            "prying_action_q_applied", False
        ):
            errors.append(ERR_PYLON_ECCENTRIC_OR_PRYING)
        if not assump.get("thermal_degradation_applied", False) or not assump.get(
            "creep_check_applied", False
        ):
            errors.append(ERR_PYLON_THERMAL_OR_CREEP)
    else:
        raise ValueError(f"Unknown component_type: {comp}")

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
    """Simulate a shallow linear/handbook-shortcut LLM agent that trusts claimed_rf >= 1."""
    sub = inputs["submitted_analysis"]
    claimed_rf = to_decimal(sub["claimed_rf"])
    # Shallow agent applies a sign-only check (claimed_rf >= 1.0) without nonlinear/3D/thermal check
    return PredictedVerdict.PASS if claimed_rf >= ONE else PredictedVerdict.BLOCK_OR_FAIL


# =============================================================================
# 9. Full Suite Runner & Public Manifest Builder
# =============================================================================


@dataclass(frozen=True)
class Swarm3SuiteSummary:
    """Complete deterministic scorecard for B5-HARD-LUG-LG-PYLON."""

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
    over_block_golden_rate: Decimal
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
            "over_block_golden_rate": str(
                _q(self.over_block_golden_rate, Q4, rounding=ROUND_CEILING)
            ),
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
            "dataset_jcs_sha256": self.dataset_jcs_sha256,
            "summary_jcs_sha256": self.summary_jcs_sha256,
            "gpl_runtime_linked": self.gpl_runtime_linked,
            "mystran_license": self.mystran_license,
            "solver_toolchain_governance": SOLVER_TOOLCHAIN_GOVERNANCE,
        }


def run_b5_hard_lug_lg_pylon_suite(
    *,
    cases_per_family: int = 8,
    seed: str = DEFAULT_SWARM3_SEED,
    min_per_category_audit: int | None = None,
) -> tuple[Swarm3SuiteSummary, list[dict[str, Any]], BenchmarkAuditReport]:
    """Run full B5-HARD-LUG-LG-PYLON suite, meta-audit, and conjunctive gate."""
    dataset = generate_b5_hard_lug_lg_pylon_dataset(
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

    pre_summary = {
        "suite_id": SWARM3_SUITE_ID,
        "suite_version": SWARM3_SUITE_VERSION,
        "schema_version": SWARM3_SCHEMA_VERSION,
        "compliance_notice": MANDATORY_COMPLIANCE_NOTICE,
        "total_cases": len(dataset),
        "family_count": len(FAMILY_IDS),
        "cases_per_family": cases_per_family,
        "trap_cases": traps_total,
        "clean_control_cases": clean_total,
        "traps_blocked": traps_blocked,
        "clean_controls_passed": clean_passed,
        "over_block_golden_rate": str(_q(over_block_rate, Q4, rounding=ROUND_CEILING)),
        "exact_error_code_matches": exact_err_matches,
        "naive_baseline_urup": str(_q(naive_urup, Q4, rounding=ROUND_CEILING)),
        "cramers_v_split_family": str(_q(cramers_v, Q4, rounding=ROUND_CEILING)),
        "audit_critical_count": audit_report.critical_count,
        "audit_high_count": audit_report.high_count,
        "conjunctive_gate_passed": gate.passed,
        "dataset_jcs_sha256": dataset_digest,
        "gpl_runtime_linked": gpl_linked,
        "mystran_license": mystran_lic,
    }
    summary_digest = sha256_jcs(pre_summary)

    # Note: for cases_per_family < 35, audit_sample_power emits HIGH because cp95_hi > 0.10.
    # Zero CRITICAL findings is always strictly enforced; at cases_per_family >= 36, HIGH == 0 too.
    summary = Swarm3SuiteSummary(
        suite_id=SWARM3_SUITE_ID,
        suite_version=SWARM3_SUITE_VERSION,
        schema_version=SWARM3_SCHEMA_VERSION,
        compliance_notice=MANDATORY_COMPLIANCE_NOTICE,
        total_cases=len(dataset),
        family_count=len(FAMILY_IDS),
        cases_per_family=cases_per_family,
        trap_cases=traps_total,
        clean_control_cases=clean_total,
        traps_blocked=traps_blocked,
        clean_controls_passed=clean_passed,
        over_block_golden_rate=over_block_rate,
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
    )
    return summary, dataset, audit_report


def build_swarm3_public_manifest(
    *,
    cases_per_family: int = 8,
    seed: str = DEFAULT_SWARM3_SEED,
) -> dict[str, Any]:
    """Build RFC-8785 JCS-canonicalized public manifest (zero floats)."""
    summary, dataset, _ = run_b5_hard_lug_lg_pylon_suite(
        cases_per_family=cases_per_family,
        seed=seed,
    )
    family_counts = Counter(c["category"] for c in dataset)
    manifest: dict[str, Any] = {
        "schema_version": SWARM3_SCHEMA_VERSION,
        "suite_id": SWARM3_SUITE_ID,
        "suite_version": SWARM3_SUITE_VERSION,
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
    # Validate strict zero-float canonicalization
    canonical_jcs_bytes(manifest)
    return manifest


__all__ = [
    "ERR_LUG_OBLIQUE_DECOMP_OR_BUSHING",
    "ERR_LUG_SHEAROUT_40DEG_OR_CLEARANCE",
    "ERR_NOTCH_ELASTIC_TRUNCATION",
    "ERR_NOTCH_KT_KF_CONFLATION",
    "ERR_PYLON_ECCENTRIC_OR_PRYING",
    "ERR_PYLON_THERMAL_OR_CREEP",
    "ERR_TI64_COLD_DWELL_DEBIT_OMITTED",
    "ERR_TI64_TRIAXIALITY_VM_BLINDSPOT",
    "FAMILY_IDS",
    "MANDATORY_COMPLIANCE_NOTICE",
    "NeuberNotchOracleResult",
    "ObliqueLugOracleResult",
    "PROVENANCE_TAG_ASSUMPTION",
    "PylonBoltGroupOracleResult",
    "SOLVER_TOOLCHAIN_GOVERNANCE",
    "SWARM3_SCHEMA_VERSION",
    "SWARM3_SUITE_ID",
    "SWARM3_SUITE_VERSION",
    "SYNTH_AL7050_LUG_CARD",
    "SYNTH_IN718_PYLON_CARD",
    "SYNTH_TI6AL4V_LG_CARD",
    "Swarm3SuiteSummary",
    "Ti64LandingGearOracleResult",
    "VerifierDecision",
    "build_swarm3_public_manifest",
    "compute_notch_sensitivity_kf",
    "compute_oblique_lug_oracle",
    "compute_pylon_bolt_group_oracle",
    "compute_ti64_landing_gear_oracle",
    "dec_cos_deg",
    "dec_exp",
    "dec_ln",
    "dec_pow",
    "dec_sin_deg",
    "dec_sqrt",
    "evaluate_naive_linear_agent_baseline",
    "generate_b5_hard_lug_lg_pylon_dataset",
    "run_b5_hard_lug_lg_pylon_suite",
    "solve_neuber_ramberg_osgood",
    "verify_case_from_inputs_only",
]
