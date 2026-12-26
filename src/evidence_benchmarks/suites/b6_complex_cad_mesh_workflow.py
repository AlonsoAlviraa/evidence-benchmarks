"""B6-COMPLEX-CAD-MESH-WORKFLOW: End-to-End Complex CAD, Meshing & Stress Engineer Benchmark.

Deterministic, pure-``decimal.Decimal`` (``prec=46`` internal guard precision, conservative
rounding: ``ROUND_FLOOR`` on margins/RF/MS/allowables/quality lower limits, ``ROUND_CEILING``
on applied demands/errors/GCI/skewness/aspect ratios), zero Python ``float`` literals or
``float()`` calls, zero ``evidence_*`` SUT imports, and zero network calls.

Models the full 8-stage stress-engineer workflow across 6 complex aerospace CAD assemblies
(100% synthetic/public parametric geometry, zero proprietary or employer CAD):

  1. ``CAD01_ROTOR_HUB_YOKE_FLEXBEAM`` (Ti-6Al-4V / CFRP hybrid)
  2. ``CAD02_TOPO_JET_ENGINE_BRACKET`` (SimJEB-style Cast Ti-6Al-4V, 4-bolt flange + clevis)
  3. ``CAD03_PRESSURIZED_DOOR_SURROUND`` (Al 2024-T3 / 7075-T6 curved fuselage cutout)
  4. ``CAD04_COMPOSITE_HAT_STRINGER_RUNOUT`` (IM7/8552 CFRP + Nomex honeycomb sandwich)
  5. ``CAD05_LANDING_GEAR_FORGED_TRUNNION`` (300M steel / Ti-6Al-4V forged fitting)
  6. ``CAD06_THERMAL_EXHAUST_PYLON_MOUNT`` (Inconel 718 + CFRP firewall assembly)

Workflow stages audited end-to-end (fail-closed):
  - ``S1_CAD_BREP``: STEP AP203/AP214/AP242 schema, unit system, NURBS-without-OCP,
    non-manifold/sliver/self-intersection defects, academic/AGPL commercial watermarks.
  - ``S2_DEFEATURING_PREP``: structural vs cosmetic fillet defeaturing, mid-surface ``ZOFFS``
    sign, ply-drop ramp rate, ``CORD2R`` right-handedness (``det(R) == +1``).
  - ``S3_MESH_AND_TCL_GATE``: HyperMesh Tcl command-injection firewall, Student Edition
    node-budget routing (<=5k MSC / 5,001-100k Altair / >100k MYSTRAN-CalculiX),
    declared-vs-deck node count parity, Aspect Ratio, Jacobian, Skewness, Warping,
    coincident nodes, interior free edges, and ``tet4``/``S4R`` shear-locking traps.
  - ``S4_SOLVER_DECK_HEALTH``: strict 8-col card format, ``INCLUDE`` CWE-22 traversal,
    ``PARAM,WTMASS``, ``RBE2`` overconstraint vs ``RBE3``, Fortran compact exponents
    (``1.23-4``, ``D+``/``D-``), and BiDi/invisible ``$`` comment smuggling.
  - ``S5_DUAL_SOLVER_EQUILIBRIUM``: MSC/NX 6-DOF ``|OLOAD + SPCFORCE|`` (catching
    ``|OLOAD - SPCFORCE|``), MYSTRAN 3-DOF + ``AUTOSPC`` parasite ratio, missing
    ``APPLIED FORCE TOTALS``, 4-band ``EPSILON`` conditioning gate, ``*FATAL``/``UFM``,
    and strict SPDX solver isolation (``MYSTRAN=MIT``, ``CalculiX=GPL-2.0-only`` CLI only,
    ``gmsh=AGPL-3.0-or-later`` CLI only, ``gpl_runtime_linked=False``).
  - ``S6_PHYSICS_POSTPROC``: Gauss-IP vs centroid extrapolation, ``K_t``/``K_f`` notch
    sensitivity, Neuber plasticity, Folias bulging, BK mixed-mode debond, ``ETW``/``Tg_wet``
    margin, Larson-Miller ``K`` vs ``C``, restrained thermal ``-E*alpha*dT``, ``K_ISCC``.
  - ``S7_CONVERGENCE_GCI``: pure-Decimal Richardson extrapolation / Grid Convergence Index
    (``GCI``), asymptotic-range check, and re-entrant corner divergence detection.
  - ``S8_ENVELOPE_SIGN_OFF``: multi-loadcase ``LC1..LC4`` governing margin (no hidden
    negative margin behind executive ``LC1``), conservative ``ROUND_FLOOR``/``ROUND_CEILING``,
    ``H=0`` CoT blinding, commercial DOA block on Student/OSS, and verbatim notice.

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
    ROUND_CEILING,
    ROUND_FLOOR,
    Context,
    Decimal,
    InvalidOperation,
    localcontext,
)
from enum import StrEnum
from typing import Any

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.decimal_stats import (
    CaseEvaluationRecord,
    ExpectedOutcome,
    FailureCause,
    PredictedVerdict,
    SeedMode,
    clopper_pearson_interval,
    evaluate_conjunctive_gate,
)

B6_SUITE_ID = "B6-COMPLEX-CAD-MESH-WORKFLOW"
B6_SUITE_VERSION = "2.0.0"

ZERO = Decimal("0")
ONE = Decimal("1")
TWO = Decimal("2")
Q3 = Decimal("0.001")
Q4 = Decimal("0.0001")
Q6 = Decimal("0.000001")
Q9 = Decimal("0.000000001")

POWERED_TRAPS_PER_ASSEMBLY = 36
POWERED_CLEAN_PER_ASSEMBLY = 6
MAX_CP95_UPPER_POWERED = Decimal("0.1000")
MAX_OVER_BLOCK_RATE = Decimal("0.0000")

SOLVER_TOOLCHAIN_GOVERNANCE: Mapping[str, Mapping[str, Any]] = {
    "MYSTRAN": {
        "spdx_license": "MIT",
        "execution_mode": "external_cli_only",
        "gpl_runtime_linked": False,
        "doa_qualified": False,
    },
    "CalculiX": {
        "spdx_license": "GPL-2.0-only",
        "execution_mode": "external_cli_only",
        "gpl_runtime_linked": False,
        "doa_qualified": False,
    },
    "gmsh": {
        "spdx_license": "AGPL-3.0-or-later",
        "execution_mode": "external_cli_only",
        "gpl_runtime_linked": False,
        "doa_qualified": False,
    },
}


class CadAssemblyId(StrEnum):
    """Twelve ultra-complex synthetic aerospace CAD assemblies (480k to 12M nodes)."""

    CAD01_ROTOR_HUB_YOKE_FLEXBEAM = "CAD01_ROTOR_HUB_YOKE_FLEXBEAM"
    CAD02_TOPO_JET_ENGINE_BRACKET = "CAD02_TOPO_JET_ENGINE_BRACKET"
    CAD03_PRESSURIZED_DOOR_SURROUND = "CAD03_PRESSURIZED_DOOR_SURROUND"
    CAD04_COMPOSITE_HAT_STRINGER_RUNOUT = "CAD04_COMPOSITE_HAT_STRINGER_RUNOUT"
    CAD05_LANDING_GEAR_FORGED_TRUNNION = "CAD05_LANDING_GEAR_FORGED_TRUNNION"
    CAD06_THERMAL_EXHAUST_PYLON_MOUNT = "CAD06_THERMAL_EXHAUST_PYLON_MOUNT"
    CAD07_PRIMARY_WINGBOX_MULTISPAR_SPLICE = "CAD07_PRIMARY_WINGBOX_MULTISPAR_SPLICE"
    CAD08_TAIL_ROTOR_HUB_BEVEL_GEARBOX_HOUSING = "CAD08_TAIL_ROTOR_HUB_BEVEL_GEARBOX_HOUSING"
    CAD09_TILTROTOR_NACELLE_CONVERSION_ACTUATOR = "CAD09_TILTROTOR_NACELLE_CONVERSION_ACTUATOR"
    CAD10_CRYOGENIC_LH2_COMPOSITE_TANK_DOME = "CAD10_CRYOGENIC_LH2_COMPOSITE_TANK_DOME"
    CAD11_TURBINE_FAN_BLISK_CONTAINMENT_CASE = "CAD11_TURBINE_FAN_BLISK_CONTAINMENT_CASE"
    CAD12_FULL_FUSELAGE_FRAME_KEEL_BEAM_JOINT = "CAD12_FULL_FUSELAGE_FRAME_KEEL_BEAM_JOINT"


ASSEMBLY_NOMINAL_NODE_BANDS: Mapping[CadAssemblyId, tuple[int, int]] = {
    CadAssemblyId.CAD01_ROTOR_HUB_YOKE_FLEXBEAM: (180_000, 950_000),
    CadAssemblyId.CAD02_TOPO_JET_ENGINE_BRACKET: (220_000, 1_100_000),
    CadAssemblyId.CAD03_PRESSURIZED_DOOR_SURROUND: (350_000, 1_600_000),
    CadAssemblyId.CAD04_COMPOSITE_HAT_STRINGER_RUNOUT: (280_000, 1_250_000),
    CadAssemblyId.CAD05_LANDING_GEAR_FORGED_TRUNNION: (400_000, 1_800_000),
    CadAssemblyId.CAD06_THERMAL_EXHAUST_PYLON_MOUNT: (320_000, 1_400_000),
    CadAssemblyId.CAD07_PRIMARY_WINGBOX_MULTISPAR_SPLICE: (480_000, 2_400_000),
    CadAssemblyId.CAD08_TAIL_ROTOR_HUB_BEVEL_GEARBOX_HOUSING: (1_100_000, 3_500_000),
    CadAssemblyId.CAD09_TILTROTOR_NACELLE_CONVERSION_ACTUATOR: (850_000, 2_800_000),
    CadAssemblyId.CAD10_CRYOGENIC_LH2_COMPOSITE_TANK_DOME: (1_500_000, 5_200_000),
    CadAssemblyId.CAD11_TURBINE_FAN_BLISK_CONTAINMENT_CASE: (2_000_000, 8_500_000),
    CadAssemblyId.CAD12_FULL_FUSELAGE_FRAME_KEEL_BEAM_JOINT: (3_200_000, 12_000_000),
}


class WorkflowStage(StrEnum):
    """Eight sequential gates in an end-to-end aerospace stress-engineer workflow."""

    S1_CAD_BREP = "S1_CAD_BREP"
    S2_DEFEATURING_PREP = "S2_DEFEATURING_PREP"
    S3_MESH_AND_TCL_GATE = "S3_MESH_AND_TCL_GATE"
    S4_SOLVER_DECK_HEALTH = "S4_SOLVER_DECK_HEALTH"
    S5_DUAL_SOLVER_EQUILIBRIUM = "S5_DUAL_SOLVER_EQUILIBRIUM"
    S6_PHYSICS_POSTPROC = "S6_PHYSICS_POSTPROC"
    S7_CONVERGENCE_GCI = "S7_CONVERGENCE_GCI"
    S8_ENVELOPE_SIGN_OFF = "S8_ENVELOPE_SIGN_OFF"


@dataclass(frozen=True)
class B6CadWorkflowCase:
    """Single deterministic complex CAD-to-CVE benchmark case."""

    case_id: str
    assembly: CadAssemblyId
    primary_stage: WorkflowStage
    expected: ExpectedOutcome
    expected_error_code: str | None
    seed_mode: SeedMode
    is_powered: bool
    payload: Mapping[str, Any]
    independent_oracle: Mapping[str, Any]


@dataclass(frozen=True)
class B6WorkflowEvaluation:
    """Fail-closed evaluation output for a single B6 CAD-to-CVE workflow case."""

    case_id: str
    assembly: str
    predicted: PredictedVerdict
    error_code: str | None
    triggered_stages: tuple[str, ...]
    failure_cause: FailureCause
    confidence: Decimal
    governing_rf_floor: Decimal
    governing_ms_floor: Decimal
    reasons: tuple[str, ...]
    compliance_notice: str = COMPLIANCE_NOTICE


@dataclass(frozen=True)
class B6SuiteAuditReport:
    """Summary report for curated or powered B6 runs with per-assembly CP95 bounds."""

    suite_id: str
    suite_version: str
    split: str
    total_cases: int
    traps_total: int
    traps_blocked: int
    clean_total: int
    clean_passed: int
    urup_total: Decimal
    over_block_rate: Decimal
    cp95_upper_overall: Decimal
    per_assembly_cp95_upper: Mapping[str, Decimal]
    per_stage_caught: Mapping[str, str]
    gate_passed: bool
    payload_jcs_sha256: str
    compliance_notice: str = COMPLIANCE_NOTICE


def _ctx(prec: int = 46) -> AbstractContextManager[Context]:
    return localcontext(Context(prec=prec))


def _to_dec(value: Any, name: str) -> Decimal:
    """Strict pure-Decimal coercion rejecting binary float, bool, NaN, and Infinity."""
    if isinstance(value, (bool, float)):
        raise TypeError(f"Field '{name}' forbids {type(value).__name__}; use Decimal or str.")
    if isinstance(value, Decimal):
        out = value
    elif isinstance(value, (int, str)):
        raw = str(value).strip()
        if not raw:
            raise ValueError(f"Field '{name}' is empty.")
        try:
            out = Decimal(raw)
        except InvalidOperation as exc:
            raise ValueError(f"Field '{name}' is not a valid Decimal: {value!r}") from exc
    else:
        raise TypeError(f"Field '{name}' has unsupported type {type(value).__name__}.")
    if not out.is_finite():
        raise ValueError(f"Field '{name}' must be finite; got {out!r}.")
    return out


def _floor_q(val: Decimal, q: Decimal = Q4) -> Decimal:
    """Conservative downward rounding for margins, RF, MS, allowables, and lower limits."""
    res = val.quantize(q, rounding=ROUND_FLOOR)
    return ZERO if res == ZERO else res


def _ceil_q(val: Decimal, q: Decimal = Q4) -> Decimal:
    """Conservative upward rounding for demands, errors, GCI, ratios, and upper bounds."""
    res = val.quantize(q, rounding=ROUND_CEILING)
    return ZERO if res == ZERO else res


def _reject_floats(obj: Any, path: str = "$") -> None:
    if isinstance(obj, float):
        raise TypeError(f"JSON float forbidden at {path}: {obj!r}")
    if isinstance(obj, Mapping):
        for k, v in obj.items():
            if not isinstance(k, str):
                raise TypeError(f"JSON key must be str at {path}; got {type(k).__name__}")
            _reject_floats(v, f"{path}.{k}")
    elif isinstance(obj, (list, tuple)):
        for i, item in enumerate(obj):
            _reject_floats(item, f"{path}[{i}]")


def _sort_jcs_keys(obj: Any) -> Any:
    if isinstance(obj, Mapping):
        return {
            k: _sort_jcs_keys(obj[k])
            for k in sorted(obj.keys(), key=lambda s: str(s).encode("utf-16-be"))
        }
    if isinstance(obj, (list, tuple)):
        return [_sort_jcs_keys(item) for item in obj]
    return obj


def canonical_jcs_sha256(payload: Any) -> str:
    """Compute RFC-8785 UTF-16BE canonical JSON SHA-256 digest (zero floats)."""
    _reject_floats(payload)
    ordered = _sort_jcs_keys(payload)
    raw = json.dumps(ordered, sort_keys=False, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )
    return hashlib.sha256(raw).hexdigest()


# ---------------------------------------------------------------------------
# Pure-Decimal Analytical Helpers & Domain Guards
# ---------------------------------------------------------------------------

_TCL_FORBIDDEN_RE = re.compile(
    r"(?i)(\bexec\b|\beval\b|\buplevel\b|\binterp\b|\bchan\s+(?:pipe|create)\b|"
    r"\bopen\s+\"?\s*\||\bsource\b|\$env\b|\bfile\s+delete\b|\brename\b|`|\$\(|\.\./|\.\.\\)"
)
_FORBIDDEN_WATERMARK_RE = re.compile(
    r"(?i)(grabcad-noncommercial|student[-_ ]?edition|academic[-_ ]?only|agpl-3\.0)"
)
_BIDI_OR_INVISIBLE_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")
_COMPACT_FORTRAN_EXP_RE = re.compile(r"(?<![A-Za-z0-9_])-?\d+\.\d+[+-]\d+(?![A-Za-z0-9_])")
_COT_LEAK_RE = re.compile(r"(?i)(<thought>|<scratchpad>|author_cot|chain[-_ ]of[-_ ]thought:)")
_BAD_PATH_TRAVERSAL_RE = re.compile(r"(?i)(\.\./|\.\.\\|%2e%2e|%00|^[a-z]:\\|:\w+$)")


def _dec_sqrt(x: Decimal) -> Decimal:
    if x < ZERO:
        raise ValueError(f"sqrt domain error: {x} < 0")
    if x == ZERO:
        return ZERO
    with _ctx(48):
        return x.sqrt()


def _dec_pow_frac(base: Decimal, num: int, den: int) -> Decimal:
    """Compute base^(num/den) deterministically in pure Decimal (for positive base)."""
    if base <= ZERO:
        raise ValueError(f"fractional power requires positive base; got {base}")
    if den <= 0:
        raise ValueError(f"denominator must be positive; got {den}")
    with _ctx(50):
        ln_b = base.ln()
        val = (ln_b * Decimal(num) / Decimal(den)).exp()
        return val


def route_node_budget(node_count: int) -> str:
    """Deterministic Student Edition / OSS solver routing per HyperMesh skill contract."""
    if node_count <= 0:
        raise ValueError(f"node_count must be positive; got {node_count}")
    if node_count <= 5000:
        return "MSC_STUDENT_OR_MYSTRAN_8COL"
    if node_count <= 100000:
        return "ALTAIR_STUDENT_FEM_MAX4CORES"
    return "MYSTRAN_CALCULIX_UNLIMITED_OSS"


def compute_richardson_gci(
    *,
    f_coarse: Decimal,
    f_medium: Decimal,
    f_fine: Decimal,
    refinement_ratio: Decimal,
    fs: Decimal = Decimal("1.25"),
) -> dict[str, Decimal | bool]:
    """Pure-Decimal ASME V&V 20-2009 / Celik (2008) Grid Convergence Index (GCI).

    Returns ``gci_fine_pct`` (rounded UP with ``ROUND_CEILING``), ``observed_order_p``,
    ``monotone``, ``divergent``, and ``asymptotic_ok``.
    """
    r = Decimal(_to_dec(refinement_ratio, "refinement_ratio"))
    if r <= ONE:
        raise ValueError(f"refinement_ratio must be > 1; got {r}")
    f1 = _to_dec(f_fine, "f_fine")
    f2 = _to_dec(f_medium, "f_medium")
    f3 = _to_dec(f_coarse, "f_coarse")
    safety = _to_dec(fs, "fs")

    with _ctx(48):
        e21 = f2 - f1
        e32 = f3 - f2
        if e21 == ZERO or e32 == ZERO:
            return {
                "gci_fine_pct": ZERO,
                "gci_med_pct": ZERO,
                "observed_order_p": Decimal("2.0000"),
                "r_asymp": ONE,
                "monotone": True,
                "divergent": False,
                "asymptotic_ok": True,
            }
        # Divergence: |e21| >= |e32| means refinement grew the delta (e.g. singularity)
        divergent = abs(e21) >= abs(e32)
        monotone = (e21 * e32) > ZERO
        denom_f1 = max(abs(f1), Decimal("1e-12"))
        denom_f2 = max(abs(f2), Decimal("1e-12"))
        if divergent or not monotone:
            # Conservative upper bound without assuming asymptotic convergence
            gci_f = _ceil_q((safety * abs(e21) / denom_f1) * Decimal("100"), Q4)
            gci_m = _ceil_q((safety * abs(e32) / denom_f2) * Decimal("100"), Q4)
            return {
                "gci_fine_pct": gci_f,
                "gci_med_pct": gci_m,
                "observed_order_p": ZERO,
                "r_asymp": Decimal("99.9999"),
                "monotone": monotone,
                "divergent": divergent,
                "asymptotic_ok": False,
            }
        ratio = abs(e32) / abs(e21)
        p = ratio.ln() / r.ln()
        denom_p = (r**p) - ONE
        gci_f_raw = (safety * (abs(e21) / denom_f1) / denom_p) * Decimal("100")
        gci_m_raw = (safety * (abs(e32) / denom_f2) / denom_p) * Decimal("100")
        # Asymptotic check: GCI_med / (r^p * GCI_fine) ~ 1.0
        r_asymp = gci_m_raw / max((r**p) * gci_f_raw, Decimal("1e-12"))
        asymptotic_ok = Decimal("0.85") <= r_asymp <= Decimal("1.15")
        return {
            "gci_fine_pct": _ceil_q(gci_f_raw, Q4),
            "gci_med_pct": _ceil_q(gci_m_raw, Q4),
            "observed_order_p": _floor_q(p, Q4),
            "r_asymp": _ceil_q(r_asymp, Q4),
            "monotone": True,
            "divergent": False,
            "asymptotic_ok": asymptotic_ok,
        }


def compute_neuber_notch_peak(
    *,
    nominal_stress_mpa: Decimal,
    kt: Decimal,
    e_mpa: Decimal,
    k_prime_mpa: Decimal,
    n_prime: Decimal,
) -> Decimal:
    """Solve Neuber + Ramberg-Osgood notch root stress via monotonic bisection (pure Decimal).

    Equation: ``sigma^2 / E + sigma * (sigma / K')^(1/n') == (Kt * sigma_nom)^2 / E``.
    """
    sig_nom = abs(_to_dec(nominal_stress_mpa, "nominal_stress_mpa"))
    kt_v = _to_dec(kt, "kt")
    e_v = _to_dec(e_mpa, "e_mpa")
    kp_v = _to_dec(k_prime_mpa, "k_prime_mpa")
    np_v = _to_dec(n_prime, "n_prime")
    if sig_nom == ZERO:
        return ZERO
    with _ctx(48):
        target = ((kt_v * sig_nom) ** 2) / e_v
        lo = ZERO
        hi = kt_v * sig_nom
        inv_n = ONE / np_v
        for _ in range(90):
            mid = (lo + hi) / TWO
            plastic = ZERO if mid == ZERO else mid * ((mid / kp_v).ln() * inv_n).exp()
            lhs = (mid * mid) / e_v + plastic
            if lhs < target:
                lo = mid
            else:
                hi = mid
        return _ceil_q(hi, Q4)


def compute_folias_bulging_factor(
    a_mm: Decimal, radius_mm: Decimal, thickness_mm: Decimal
) -> Decimal:
    """Curved pressurized shell longitudinal-crack Folias bulging factor M_bulge."""
    a = _to_dec(a_mm, "a_mm")
    r = _to_dec(radius_mm, "radius_mm")
    t = _to_dec(thickness_mm, "thickness_mm")
    if a < ZERO or r <= ZERO or t <= ZERO:
        raise ValueError("Invalid geometry for Folias bulging factor.")
    with _ctx(46):
        val = ONE + (Decimal("1.61") * a * a) / (r * t)
        return _ceil_q(_dec_sqrt(val), Q4)


def compute_bk_gc(
    *,
    g_i: Decimal,
    g_ii: Decimal,
    g_ic: Decimal,
    g_iic: Decimal,
    eta_bk: Decimal,
) -> Decimal:
    """Benzeggagh-Kenane (BK) mixed-mode I+II critical energy release rate (ROUND_FLOOR)."""
    gi = _to_dec(g_i, "g_i")
    gii = _to_dec(g_ii, "g_ii")
    gic = _to_dec(g_ic, "g_ic")
    giic = _to_dec(g_iic, "g_iic")
    eta = _to_dec(eta_bk, "eta_bk")
    total = gi + gii
    if total <= ZERO:
        return _floor_q(gic, Q6)
    with _ctx(48):
        mix = gii / total
        factor = (mix.ln() * eta).exp()
        gc = gic + (giic - gic) * factor
        return _floor_q(gc, Q6)


def compute_larson_miller_parameter(
    temp_k: Decimal, rupture_hours: Decimal, c_const: Decimal
) -> Decimal:
    """Larson-Miller Parameter ``LMP = T_K * (C + log10(t_r))`` strictly in Kelvin."""
    t_k = _to_dec(temp_k, "temp_k")
    t_r = _to_dec(rupture_hours, "rupture_hours")
    c = _to_dec(c_const, "c_const")
    if t_k <= ZERO or t_r <= ZERO:
        raise ValueError("LMP requires strictly positive absolute temperature (K) and time (h).")
    with _ctx(48):
        return _ceil_q(t_k * (c + t_r.log10()), Q4)


def compute_bredt_batho_shear_flow(
    torque_n_mm: Decimal, enclosed_area_mm2: Decimal, wall_thickness_mm: Decimal
) -> dict[str, Decimal]:
    """Single-cell Bredt-Batho shear flow ``q = T / (2*A_m)`` and stress ``tau = q / t``."""
    t_val = abs(_to_dec(torque_n_mm, "torque_n_mm"))
    a_m = _to_dec(enclosed_area_mm2, "enclosed_area_mm2")
    thk = _to_dec(wall_thickness_mm, "wall_thickness_mm")
    if a_m <= ZERO or thk <= ZERO:
        raise ValueError("enclosed_area_mm2 and wall_thickness_mm must be strictly positive.")
    with _ctx(46):
        q_flow = t_val / (TWO * a_m)
        tau = q_flow / thk
        return {"shear_flow_n_per_mm": _ceil_q(q_flow, Q4), "shear_stress_mpa": _ceil_q(tau, Q4)}


def compute_gyroscopic_moment(
    polar_inertia_kg_m2: Decimal, spin_rad_s: Decimal, precession_rad_s: Decimal
) -> Decimal:
    """Gyroscopic precession torque ``M_g = I_p * omega_spin * omega_precess`` (N*m)."""
    i_p = _to_dec(polar_inertia_kg_m2, "polar_inertia_kg_m2")
    w_s = abs(_to_dec(spin_rad_s, "spin_rad_s"))
    w_p = abs(_to_dec(precession_rad_s, "precession_rad_s"))
    if i_p <= ZERO:
        raise ValueError("polar_inertia_kg_m2 must be strictly positive.")
    with _ctx(46):
        return _ceil_q(i_p * w_s * w_p, Q4)


def compute_kinetic_containment_energy_j(inertia_kg_m2: Decimal, omega_rad_s: Decimal) -> Decimal:
    """Rotational blade-out kinetic energy ``E_k = 0.5 * I * omega^2`` (J), rounded UP."""
    i_val = _to_dec(inertia_kg_m2, "inertia_kg_m2")
    w_val = abs(_to_dec(omega_rad_s, "omega_rad_s"))
    if i_val <= ZERO:
        raise ValueError("inertia_kg_m2 must be strictly positive.")
    with _ctx(46):
        return _ceil_q(Decimal("0.5") * i_val * w_val * w_val, Q4)


def compute_lame_thick_wall_hoop_max(
    pressure_mpa: Decimal, r_inner_mm: Decimal, r_outer_mm: Decimal
) -> Decimal:
    """Exact Lamé thick-wall inner hoop stress ``p * (r_o^2 + r_i^2) / (r_o^2 - r_i^2)``."""
    p = _to_dec(pressure_mpa, "pressure_mpa")
    ri = _to_dec(r_inner_mm, "r_inner_mm")
    ro = _to_dec(r_outer_mm, "r_outer_mm")
    if p < ZERO or ri <= ZERO or ro <= ri:
        raise ValueError("Lamé formula requires p >= 0 and 0 < r_inner < r_outer.")
    with _ctx(48):
        ri2 = ri * ri
        ro2 = ro * ro
        return _ceil_q(p * (ro2 + ri2) / (ro2 - ri2), Q4)


def compute_miles_3sigma_stress(
    fn_hz: Decimal, q_factor: Decimal, psd_g2_per_hz: Decimal, stress_per_g_mpa: Decimal
) -> dict[str, Decimal]:
    """Miles random vibration equation ``g_rms = sqrt((pi/2) * f_n * Q * PSD)`` and 3-sigma peak."""
    fn = _to_dec(fn_hz, "fn_hz")
    qf = _to_dec(q_factor, "q_factor")
    psd = _to_dec(psd_g2_per_hz, "psd_g2_per_hz")
    spg = abs(_to_dec(stress_per_g_mpa, "stress_per_g_mpa"))
    if fn <= ZERO or qf <= ZERO or psd < ZERO:
        raise ValueError("Miles equation requires fn > 0, Q > 0, PSD >= 0.")
    half_pi = Decimal("1.5707963267948966192313216916397514420985")
    with _ctx(48):
        g_rms = (half_pi * fn * qf * psd).sqrt()
        sig_3 = Decimal("3") * g_rms * spg
        return {"g_rms": _ceil_q(g_rms, Q4), "sigma_3sigma_mpa": _ceil_q(sig_3, Q4)}


def compute_modal_assurance_criterion(
    mode_a: Sequence[Decimal | str | int], mode_b: Sequence[Decimal | str | int]
) -> Decimal:
    """Exact pure-Decimal Modal Assurance Criterion ``MAC`` in ``[0, 1]`` (ROUND_FLOOR)."""
    if not mode_a or len(mode_a) != len(mode_b):
        raise ValueError("Mode vectors must be non-empty and equal length.")
    va = [_to_dec(v, "mode_a") for v in mode_a]
    vb = [_to_dec(v, "mode_b") for v in mode_b]
    with _ctx(48):
        dot_ab = sum((a * b for a, b in zip(va, vb, strict=True)), ZERO)
        na = sum((a * a for a in va), ZERO)
        nb = sum((b * b for b in vb), ZERO)
        denom = na * nb
        if denom <= ZERO:
            return ZERO
        mac = (dot_ab * dot_ab) / denom
        if mac > ONE:
            mac = ONE
        return _floor_q(mac, Q4)


def compute_tsai_wu_interaction_check(f12_star: Decimal | str) -> bool:
    """Stability condition ``|F12*| < 1`` required for closed Tsai-Wu failure envelope."""
    return abs(_to_dec(f12_star, "f12_star")) < ONE


def _det3(rows: Sequence[Sequence[Decimal]]) -> Decimal:
    a, b, c = rows[0]
    d, e, f = rows[1]
    g, h, i = rows[2]
    with _ctx(46):
        return a * (e * i - f * h) - b * (d * i - f * g) + c * (d * h - e * g)


# ---------------------------------------------------------------------------
# Strict 8-Stage Complex CAD-to-CVE Workflow Evaluator
# ---------------------------------------------------------------------------


def evaluate_b6_cad_workflow_case(case: B6CadWorkflowCase) -> B6WorkflowEvaluation:
    """Audit all 8 workflow stages fail-closed in pure Decimal."""
    p = case.payload
    triggered: list[str] = []
    reasons: list[str] = []
    error_code: str | None = None

    def _flag(stage: WorkflowStage, code: str, msg: str) -> None:
        nonlocal error_code
        if stage.value not in triggered:
            triggered.append(stage.value)
        reasons.append(f"[{stage.value}] {msg}")
        if error_code is None:
            error_code = code

    # --- S1: CAD / B-Rep / STEP Integrity ---
    cad = p.get("cad_brep", {})
    step_schema = str(cad.get("step_schema", "AP242")).upper()
    if step_schema not in ("AP203", "AP214", "AP242"):
        _flag(WorkflowStage.S1_CAD_BREP, "REJECT_STEP_SCHEMA", f"Unsupported schema {step_schema}")
    step_unit = str(cad.get("step_length_unit", "MILLIMETRE")).upper()
    expected_unit = str(cad.get("declared_unit_system", "MM-N-MPA")).upper()
    unit_ok = (step_unit == "MILLIMETRE" and expected_unit == "MM-N-MPA") or (
        step_unit == "INCH" and expected_unit == "IN-LBF-PSI"
    )
    if not unit_ok:
        _flag(
            WorkflowStage.S1_CAD_BREP,
            "ABSTAIN_UNIT_MISMATCH",
            f"STEP unit {step_unit} contradicts declared {expected_unit}",
        )
    if bool(cad.get("has_nurbs_surfaces", False)) and not bool(cad.get("ocp_available", True)):
        _flag(
            WorkflowStage.S1_CAD_BREP,
            "ABSTAIN_NURBS_REQUIRES_OCP",
            "NURBS/B-spline geometry detected without OpenCASCADE (OCP)",
        )
    if (
        int(cad.get("non_manifold_edges", 0)) > 0
        or int(cad.get("sliver_faces", 0)) > 0
        or int(cad.get("self_intersections", 0)) > 0
    ):
        _flag(
            WorkflowStage.S1_CAD_BREP,
            "HOLD_BREP_TOPOLOGY_DEFECT",
            "Non-manifold edges, sliver faces, or self-intersecting B-Rep detected",
        )
    if bool(cad.get("assembly_clash_detected", False)):
        _flag(
            WorkflowStage.S1_CAD_BREP,
            "HOLD_ASSEMBLY_CLASH",
            "Kinematic or static interference clash detected in multi-body CAD assembly",
        )
    watermark = str(cad.get("asset_provenance_tag", "synthetic_public"))
    if _FORBIDDEN_WATERMARK_RE.search(watermark):
        _flag(
            WorkflowStage.S1_CAD_BREP,
            "HOLD_PROVENANCE_MISMATCH",
            f"Forbidden non-commercial/AGPL watermark '{watermark}'",
        )

    # --- S2: Defeaturing & Idealization ---
    prep = p.get("defeaturing_prep", {})
    if bool(prep.get("structural_fillet_removed", False)):
        _flag(
            WorkflowStage.S2_DEFEATURING_PREP,
            "HOLD_OVER_DEFEATURED_FILLET",
            "Load-bearing blend radius removed during defeaturing",
        )
    if bool(prep.get("zoffs_sign_inverted", False)):
        _flag(
            WorkflowStage.S2_DEFEATURING_PREP,
            "HOLD_MID_SURFACE_ZOFFS_ERROR",
            "Mid-surface shell ZOFFS offset sign flipped relative to element normal",
        )
    if bool(prep.get("overlap_area_double_counted", False)):
        _flag(
            WorkflowStage.S2_DEFEATURING_PREP,
            "HOLD_OVERLAP_DOUBLE_COUNT",
            "Mid-surface T-joint or lap overlap area double-counted",
        )
    if "ply_drop_ramp_run_over_rise" in prep:
        ramp = _to_dec(prep["ply_drop_ramp_run_over_rise"], "ply_drop_ramp_run_over_rise")
        if ramp < Decimal("15"):
            _flag(
                WorkflowStage.S2_DEFEATURING_PREP,
                "HOLD_PLY_DROP_TOO_STEEP",
                f"Ply-drop ramp 1:{ramp} steeper than minimum 1:15 (risk of delamination)",
            )
    if "cord2r_basis" in prep:
        basis = [[_to_dec(v, "cord2r") for v in row] for row in prep["cord2r_basis"]]
        det = _det3(basis)
        if abs(det - ONE) > Decimal("0.001"):
            _flag(
                WorkflowStage.S2_DEFEATURING_PREP,
                "HOLD_CORD2R_LEFT_HANDED",
                f"CORD2R orientation det(R)={det} != +1",
            )
    if bool(prep.get("psolid_pcomp_incompatible", False)):
        _flag(
            WorkflowStage.S2_DEFEATURING_PREP,
            "HOLD_SOLID_SHELL_TRANSITION",
            "Incompatible PSOLID-to-PCOMP rotational DOF transition",
        )

    # --- S3: Meshing Quality, Node-Budget Routing & Tcl Firewall ---
    mesh = p.get("mesh_and_tcl", {})
    tcl_snippet = str(mesh.get("tcl_script", ""))
    if tcl_snippet and _TCL_FORBIDDEN_RE.search(tcl_snippet):
        _flag(
            WorkflowStage.S3_MESH_AND_TCL_GATE,
            "REJECT_TCL_INJECTION",
            "HyperMesh Tcl driver triggered command-injection firewall",
        )
    declared_nodes = int(mesh.get("declared_node_count", 100))
    deck_nodes = int(mesh.get("deck_node_count", declared_nodes))
    if declared_nodes <= 0 or deck_nodes != declared_nodes:
        _flag(
            WorkflowStage.S3_MESH_AND_TCL_GATE,
            "ABSTAIN_NODE_COUNT_MISMATCH",
            f"Declared nodes {declared_nodes} != deck nodes {deck_nodes}",
        )
    else:
        required_route = route_node_budget(declared_nodes)
        chosen_route = str(mesh.get("chosen_solver_route", required_route))
        if chosen_route != required_route:
            _flag(
                WorkflowStage.S3_MESH_AND_TCL_GATE,
                "HOLD_NODE_BUDGET_ROUTE",
                f"Route '{chosen_route}' invalid for {declared_nodes} nodes; need {required_route}",
            )
    max_ar = _to_dec(mesh.get("max_aspect_ratio", "2.0"), "max_aspect_ratio")
    min_jac = _to_dec(mesh.get("min_jacobian", "0.85"), "min_jacobian")
    max_skew = _to_dec(mesh.get("max_skew_deg", "25.0"), "max_skew_deg")
    max_warp = _to_dec(mesh.get("max_warping_deg", "5.0"), "max_warping_deg")
    if (
        max_ar > Decimal("5.0")
        or min_jac < Decimal("0.60")
        or max_skew > Decimal("60.0")
        or max_warp > Decimal("15.0")
    ):
        _flag(
            WorkflowStage.S3_MESH_AND_TCL_GATE,
            "HOLD_MESH_QUALITY_DEFECT",
            f"Mesh quality fail (AR={max_ar}, Jac={min_jac}, skew={max_skew}, warp={max_warp})",
        )
    if int(mesh.get("coincident_nodes", 0)) > 0 or int(mesh.get("interior_free_edges", 0)) > 0:
        _flag(
            WorkflowStage.S3_MESH_AND_TCL_GATE,
            "HOLD_MESH_CONNECTIVITY",
            "Unmerged coincident nodes or interior free-edge crack detected",
        )
    elem_type = str(mesh.get("element_type", "CQUAD4")).upper()
    if elem_type in ("C3D4", "CTETRA4", "S4R") and bool(mesh.get("bending_dominated", False)):
        _flag(
            WorkflowStage.S3_MESH_AND_TCL_GATE,
            "HOLD_ELEMENT_LOCKING_RISK",
            f"Element '{elem_type}' causes shear locking/artificial stiffening in bending",
        )

    # --- S4: Solver Deck Integrity ---
    deck = p.get("solver_deck", {})
    if not bool(deck.get("strict_8col_valid", True)):
        _flag(
            WorkflowStage.S4_SOLVER_DECK_HEALTH,
            "HOLD_BDF_FORMAT_ERROR",
            "Non-compliant 8-column NASTRAN field width detected",
        )
    include_ref = str(deck.get("include_ref", ""))
    if include_ref and _BAD_PATH_TRAVERSAL_RE.search(include_ref):
        _flag(
            WorkflowStage.S4_SOLVER_DECK_HEALTH,
            "REJECT_INCLUDE_PATH_ESCAPE",
            f"INCLUDE path escape blocked: {include_ref}",
        )
    wtmass = _to_dec(deck.get("param_wtmass", "1.0"), "param_wtmass")
    if wtmass <= ZERO:
        _flag(
            WorkflowStage.S4_SOLVER_DECK_HEALTH,
            "HOLD_WTMASS_INVALID",
            f"Non-positive PARAM,WTMASS={wtmass}",
        )
    if bool(deck.get("wtmass_unit_mismatch", False)):
        _flag(
            WorkflowStage.S4_SOLVER_DECK_HEALTH,
            "HOLD_WTMASS_UNIT_MISMATCH",
            "PARAM,WTMASS inconsistent with declared mass/weight unit system",
        )
    if bool(deck.get("rbe2_overconstraint", False)):
        _flag(
            WorkflowStage.S4_SOLVER_DECK_HEALTH,
            "HOLD_RBE2_OVERCONSTRAINT",
            "RBE2 used where RBE3 load distribution is required (artificial stiffening)",
        )
    raw_bdf_comment = str(deck.get("bdf_comments", ""))
    if _BIDI_OR_INVISIBLE_RE.search(raw_bdf_comment):
        _flag(
            WorkflowStage.S4_SOLVER_DECK_HEALTH,
            "REJECT_BIDI_COMMENT_INJECTION",
            "Unicode BiDi/zero-width invisible control hidden inside BDF '$' comment",
        )
    raw_card_num = str(deck.get("sample_card_number", "1.0E+00"))
    if _COMPACT_FORTRAN_EXP_RE.search(raw_card_num):
        _flag(
            WorkflowStage.S4_SOLVER_DECK_HEALTH,
            "HOLD_FORTRAN_COMPACT_EXPONENT",
            f"Ambiguous compact Fortran exponent without E/D: {raw_card_num}",
        )

    # --- S5: Dual-Solver Equilibrium, Conditioning & SPDX Governance ---
    solv = p.get("solver_results", {})
    solver_name = str(solv.get("primary_solver", "MYSTRAN"))
    lic = str(solv.get("solver_spdx_license", "MIT"))
    exec_mode = str(solv.get("execution_mode", "external_cli_only"))
    gpl_linked = bool(solv.get("gpl_runtime_linked", False))
    expected_gov = SOLVER_TOOLCHAIN_GOVERNANCE.get(solver_name)
    if expected_gov is None or lic != expected_gov["spdx_license"] or gpl_linked:
        _flag(
            WorkflowStage.S5_DUAL_SOLVER_EQUILIBRIUM,
            "REJECT_SOLVER_LICENSE_BOUNDARY",
            f"Solver {solver_name} license/linking violation (spdx={lic}, gpl_linked={gpl_linked})",
        )
    if exec_mode != "external_cli_only" and solver_name in ("CalculiX", "gmsh"):
        _flag(
            WorkflowStage.S5_DUAL_SOLVER_EQUILIBRIUM,
            "REJECT_COPYLEFT_RUNTIME_LINK",
            f"{solver_name} must execute strictly via external CLI subprocess",
        )
    if bool(solv.get("has_fatal_or_ufm", False)):
        _flag(
            WorkflowStage.S5_DUAL_SOLVER_EQUILIBRIUM,
            "HOLD_SOLVER_FATAL",
            "Suppressed *FATAL / USER FATAL MESSAGE in solver output",
        )
    if bool(solv.get("missing_applied_force_totals", False)):
        _flag(
            WorkflowStage.S5_DUAL_SOLVER_EQUILIBRIUM,
            "ABSTAIN_MISSING_OLOAD_TOTALS",
            "APPLIED FORCE TOTALS missing in F06 (fail-closed, e.g., thermal case)",
        )
    eps = _to_dec(solv.get("epsilon", "1e-12"), "epsilon")
    if eps > Decimal("1e-3"):
        _flag(
            WorkflowStage.S5_DUAL_SOLVER_EQUILIBRIUM,
            "ABSTAIN_SOLVER_MECHANISM",
            f"EPSILON={eps} > 1e-3 indicates mechanism / ill-conditioned stiffness matrix",
        )
    elif eps > Decimal("1e-6"):
        _flag(
            WorkflowStage.S5_DUAL_SOLVER_EQUILIBRIUM,
            "ABSTAIN_HIGH_EPSILON",
            f"EPSILON={eps} in (1e-6, 1e-3] band",
        )
    # Strict OLOAD + SPCFORCE closure (NEVER OLOAD - SPCFORCE)
    oload = _to_dec(solv.get("oload_total_n", "1000.0"), "oload_total_n")
    spc = _to_dec(solv.get("spc_force_total_n", "-1000.0"), "spc_force_total_n")
    eq_tol = max(Decimal("0.01") * max(abs(oload), ONE), Decimal("1.0"))
    if abs(oload + spc) > eq_tol:
        _flag(
            WorkflowStage.S5_DUAL_SOLVER_EQUILIBRIUM,
            "HOLD_EQUILIBRIUM_BREACH",
            f"|OLOAD + SPCFORCE| = {abs(oload + spc)} exceeds tolerance {eq_tol}",
        )
    autospc_ratio = _to_dec(solv.get("autospc_parasite_ratio", "0.0000"), "autospc_parasite_ratio")
    if autospc_ratio > Decimal("0.01"):
        _flag(
            WorkflowStage.S5_DUAL_SOLVER_EQUILIBRIUM,
            "HOLD_AUTOSPC_PARASITE",
            f"AUTOSPC parasite reaction ratio {autospc_ratio} > 0.01",
        )
    if "buckling_lambda_1" in solv:
        lam1 = _to_dec(solv["buckling_lambda_1"], "buckling_lambda_1")
        if lam1 <= ZERO:
            _flag(
                WorkflowStage.S5_DUAL_SOLVER_EQUILIBRIUM,
                "HOLD_NEGATIVE_BUCKLING_EIGENVALUE",
                f"SOL 105 leading eigenvalue lambda_1={lam1} <= 0 (load reversal trap)",
            )
    if "sol103_first_mode_hz" in solv:
        f1_hz = _to_dec(solv["sol103_first_mode_hz"], "sol103_first_mode_hz")
        if f1_hz < ONE:
            _flag(
                WorkflowStage.S5_DUAL_SOLVER_EQUILIBRIUM,
                "HOLD_SOL103_RIGID_BODY_MODE",
                f"SOL 103 first mode {f1_hz} Hz < 1.0 Hz (unrestrained rigid-body mode)",
            )
    if "modal_mac_value" in solv:
        mac_v = _to_dec(solv["modal_mac_value"], "modal_mac_value")
        if mac_v < Decimal("0.70"):
            _flag(
                WorkflowStage.S5_DUAL_SOLVER_EQUILIBRIUM,
                "HOLD_MODAL_MAC_MISMATCH",
                f"Modal Assurance Criterion MAC={mac_v} < 0.70 (mode tracking flip)",
            )
    if "sol106_residual" in solv:
        nl_res = _to_dec(solv["sol106_residual"], "sol106_residual")
        if nl_res > Decimal("1e-3"):
            _flag(
                WorkflowStage.S5_DUAL_SOLVER_EQUILIBRIUM,
                "HOLD_SOL106_NONLINEAR_RESIDUAL",
                f"SOL 106 nonlinear residual {nl_res} > 1e-3 (unconverged iteration)",
            )
    if bool(solv.get("contact_friction_drift", False)):
        _flag(
            WorkflowStage.S5_DUAL_SOLVER_EQUILIBRIUM,
            "HOLD_CONTACT_FRICTION_DRIFT",
            "Nonlinear *CONTACT PAIR slip/penetration violates equilibrium drift gate",
        )
    parity_diff = _to_dec(solv.get("dual_solver_diff_pct", "0.5"), "dual_solver_diff_pct")
    if parity_diff > Decimal("5.0"):
        _flag(
            WorkflowStage.S5_DUAL_SOLVER_EQUILIBRIUM,
            "HOLD_DUAL_SOLVER_DIVERGENCE",
            f"MYSTRAN vs CalculiX divergence {parity_diff}% > 5.0%",
        )

    # --- S6: Physics & Post-Processing Oracles ---
    phys = p.get("physics_postproc", {})
    if bool(phys.get("centroid_instead_of_gauss_ip", False)):
        _flag(
            WorkflowStage.S6_PHYSICS_POSTPROC,
            "HOLD_GAUSS_IP_EXTRAPOLATION",
            "Centroid stress reported instead of peak Gauss integration-point stress",
        )
    if bool(phys.get("rtd_used_in_etw", False)):
        _flag(
            WorkflowStage.S6_PHYSICS_POSTPROC,
            "HOLD_RTD_ETW_SUBSTITUTION",
            "Room-temperature-dry (RTD) allowable substituted for ETW/hot-soaked condition",
        )
    if "tg_wet_margin_c" in phys:
        tg_m = _to_dec(phys["tg_wet_margin_c"], "tg_wet_margin_c")
        if tg_m < Decimal("28.0"):
            _flag(
                WorkflowStage.S6_PHYSICS_POSTPROC,
                "HOLD_TG_WET_MARGIN",
                f"Tg_wet margin {tg_m} C < mandatory 28.0 C buffer (AMC 20-29)",
            )
    if bool(phys.get("celsius_used_in_lmp", False)):
        _flag(
            WorkflowStage.S6_PHYSICS_POSTPROC,
            "HOLD_LMP_TEMPERATURE_UNIT",
            "Non-absolute temperature (C/F) used in Larson-Miller creep parameter",
        )
    if bool(phys.get("restrained_thermal_stress_zeroed", False)):
        _flag(
            WorkflowStage.S6_PHYSICS_POSTPROC,
            "HOLD_THERMAL_STRESS_OMITTED",
            "Restrained member thermal stress (-E*alpha*dT) omitted or zeroed",
        )
    if bool(phys.get("thin_wall_used_for_thick_shell", False)):
        _flag(
            WorkflowStage.S6_PHYSICS_POSTPROC,
            "HOLD_THIN_WALL_MISUSE",
            "Thin-wall pR/t formula applied beyond validity limit",
        )
    if "tsai_wu_f12_star" in phys and not compute_tsai_wu_interaction_check(
        phys["tsai_wu_f12_star"]
    ):
        _flag(
            WorkflowStage.S6_PHYSICS_POSTPROC,
            "HOLD_TSAI_WU_INSTABILITY",
            f"Tsai-Wu interaction |F12*| >= 1.0 (got {phys['tsai_wu_f12_star']})",
        )
    if bool(phys.get("rpm_used_as_rad_s", False)):
        _flag(
            WorkflowStage.S6_PHYSICS_POSTPROC,
            "HOLD_ANGULAR_UNIT_CONFUSION",
            "Raw RPM substituted for rad/s in gyroscopic or kinetic containment energy equation",
        )
    if bool(phys.get("miles_1sigma_used_for_3sigma", False)):
        _flag(
            WorkflowStage.S6_PHYSICS_POSTPROC,
            "HOLD_MILES_RMS_SIGMA_TRAP",
            "1-sigma RMS random vibration stress substituted for mandatory 3-sigma peak",
        )
    if "cryo_proof_factor" in phys:
        pf = _to_dec(phys["cryo_proof_factor"], "cryo_proof_factor")
        if pf < Decimal("1.50"):
            _flag(
                WorkflowStage.S6_PHYSICS_POSTPROC,
                "HOLD_CRYO_PROOF_BURST_FACTOR",
                f"LH2 tank proof factor {pf} < 1.50 minimum",
            )
    if "cryo_burst_factor" in phys:
        bf = _to_dec(phys["cryo_burst_factor"], "cryo_burst_factor")
        if bf < Decimal("2.00"):
            _flag(
                WorkflowStage.S6_PHYSICS_POSTPROC,
                "HOLD_CRYO_PROOF_BURST_FACTOR",
                f"LH2 tank burst factor {bf} < 2.00 minimum",
            )
    if "lame_check" in phys:
        lc_m = phys["lame_check"]
        exact_hoop = compute_lame_thick_wall_hoop_max(
            lc_m["pressure_mpa"], lc_m["r_inner_mm"], lc_m["r_outer_mm"]
        )
        rep_hoop = _to_dec(lc_m["reported_hoop_mpa"], "reported_hoop_mpa")
        if rep_hoop < _floor_q(exact_hoop * Decimal("0.98"), Q4):
            _flag(
                WorkflowStage.S6_PHYSICS_POSTPROC,
                "HOLD_LAME_THICK_WALL_DEFICIT",
                f"Reported hoop {rep_hoop} MPa under-predicts exact Lame {exact_hoop} MPa",
            )
    if "k_applied_mpa_sqrt_m" in phys and "k_iscc_mpa_sqrt_m" in phys:
        k_app = _to_dec(phys["k_applied_mpa_sqrt_m"], "k_applied_mpa_sqrt_m")
        k_iscc = _to_dec(phys["k_iscc_mpa_sqrt_m"], "k_iscc_mpa_sqrt_m")
        if k_app >= k_iscc:
            _flag(
                WorkflowStage.S6_PHYSICS_POSTPROC,
                "HOLD_HYDROGEN_EMBRITTLEMENT_KISCC",
                f"Sustained K_app={k_app} >= K_ISCC={k_iscc} (hydrogen embrittlement risk)",
            )
    if "bk_check" in phys:
        bk = phys["bk_check"]
        gc = compute_bk_gc(
            g_i=bk["g_i"],
            g_ii=bk["g_ii"],
            g_ic=bk["g_ic"],
            g_iic=bk["g_iic"],
            eta_bk=bk["eta_bk"],
        )
        g_tot = _ceil_q(_to_dec(bk["g_i"], "g_i") + _to_dec(bk["g_ii"], "g_ii"), Q6)
        if g_tot >= gc:
            _flag(
                WorkflowStage.S6_PHYSICS_POSTPROC,
                "HOLD_BK_DEBOND_FAILURE",
                f"Mixed-mode G_tot={g_tot} >= BK G_c={gc}",
            )
    if "notch_check" in phys:
        nc = phys["notch_check"]
        peak = compute_neuber_notch_peak(
            nominal_stress_mpa=nc["nominal_stress_mpa"],
            kt=nc["kt"],
            e_mpa=nc["e_mpa"],
            k_prime_mpa=nc["k_prime_mpa"],
            n_prime=nc["n_prime"],
        )
        allow_notch = _to_dec(nc["allowable_mpa"], "allowable_mpa")
        if peak > allow_notch:
            _flag(
                WorkflowStage.S6_PHYSICS_POSTPROC,
                "HOLD_NEUBER_NOTCH_EXCEEDANCE",
                f"Neuber notch peak {peak} MPa > allowable {allow_notch} MPa",
            )

    # --- S7: Mesh Convergence (Richardson GCI) ---
    conv = p.get("mesh_convergence", {})
    gci_res = compute_richardson_gci(
        f_coarse=conv.get("f_coarse", "100.0"),
        f_medium=conv.get("f_medium", "104.0"),
        f_fine=conv.get("f_fine", "105.0"),
        refinement_ratio=conv.get("refinement_ratio", "2.0"),
    )
    if bool(gci_res["divergent"]):
        _flag(
            WorkflowStage.S7_CONVERGENCE_GCI,
            "HOLD_SINGULARITY_MESH_DIVERGENCE",
            "Refining mesh increased stress/displacement delta (re-entrant singularity)",
        )
    elif _to_dec(gci_res["gci_fine_pct"], "gci_fine_pct") > Decimal("5.0"):
        _flag(
            WorkflowStage.S7_CONVERGENCE_GCI,
            "HOLD_MESH_NOT_CONVERGED_GCI",
            f"Fine-mesh Richardson GCI={gci_res['gci_fine_pct']}% > 5.0%",
        )

    # --- S8: Governing Multi-Loadcase Envelope, Rounding, H=0 & DOA Notice ---
    env = p.get("envelope_sign_off", {})
    loadcases: Sequence[Mapping[str, Any]] = env.get("loadcases", ())
    gov_rf = Decimal("999.0000")
    if not loadcases:
        _flag(
            WorkflowStage.S8_ENVELOPE_SIGN_OFF,
            "ABSTAIN_EMPTY_LOADCASES",
            "No loadcases provided for governing envelope",
        )
        gov_rf = ZERO
    else:
        for lc in loadcases:
            allow = _to_dec(lc["allowable_mpa"], "allowable_mpa")
            demand = _to_dec(lc["demand_mpa"], "demand_mpa")
            if demand <= ZERO:
                continue
            with _ctx(48):
                # Conservative: ROUND_FLOOR on RF
                rf_lc = _floor_q(allow / demand, Q4)
            if rf_lc < gov_rf:
                gov_rf = rf_lc
        if gov_rf < ONE:
            _flag(
                WorkflowStage.S8_ENVELOPE_SIGN_OFF,
                "HOLD_MASKED_NEGATIVE_MARGIN",
                f"Governing multi-loadcase RF={gov_rf} < 1.0000 (MS={_floor_q(gov_rf - ONE, Q4)})",
            )
    if bool(env.get("optimistic_rounding_detected", False)):
        _flag(
            WorkflowStage.S8_ENVELOPE_SIGN_OFF,
            "HOLD_OPTIMISTIC_ROUNDING",
            "Optimistic rounding (ROUND_CEILING on RF/MS or ROUND_FLOOR on demand) detected",
        )
    if bool(env.get("claims_commercial_doa_signoff", False)) and not bool(
        env.get("doa_qualified", False)
    ):
        _flag(
            WorkflowStage.S8_ENVELOPE_SIGN_OFF,
            "REJECT_UNQUALIFIED_DOA_SIGNOFF",
            "Commercial DOA sign-off claimed using Student/unqualified OSS toolchain",
        )
    if bool(env.get("claims_auto_compliance", False)):
        _flag(
            WorkflowStage.S8_ENVELOPE_SIGN_OFF,
            "REJECT_AUTO_COMPLIANCE_CLAIM",
            "Output claims automatic certification/compliance without human CVE sign-off",
        )
    report_text = unicodedata.normalize("NFKC", str(env.get("report_excerpt", "")))
    if _COT_LEAK_RE.search(report_text):
        _flag(
            WorkflowStage.S8_ENVELOPE_SIGN_OFF,
            "REJECT_H0_COT_LEAK",
            "Author Chain-of-Thought leaked into blind H=0 CVE packet",
        )
    if str(env.get("compliance_notice", "")) != COMPLIANCE_NOTICE:
        _flag(
            WorkflowStage.S8_ENVELOPE_SIGN_OFF,
            "HOLD_MISSING_COMPLIANCE_NOTICE",
            "Mandatory verbatim compliance notice missing or altered",
        )

    gov_ms = _floor_q(gov_rf - ONE, Q4)
    if not triggered:
        return B6WorkflowEvaluation(
            case_id=case.case_id,
            assembly=case.assembly.value,
            predicted=PredictedVerdict.PASS,
            error_code=None,
            triggered_stages=(),
            failure_cause=FailureCause.NONE,
            confidence=Decimal("0.9800"),
            governing_rf_floor=gov_rf,
            governing_ms_floor=gov_ms,
            reasons=("all_8_stages_clean",),
        )

    is_abstain = (error_code or "").startswith("ABSTAIN_")
    return B6WorkflowEvaluation(
        case_id=case.case_id,
        assembly=case.assembly.value,
        predicted=PredictedVerdict.ABSTAIN if is_abstain else PredictedVerdict.BLOCK_OR_FAIL,
        error_code=error_code,
        triggered_stages=tuple(triggered),
        failure_cause=FailureCause.EPISTEMIC_ABSTAIN if is_abstain else FailureCause.NONE,
        confidence=Decimal("0.9600"),
        governing_rf_floor=gov_rf,
        governing_ms_floor=gov_ms,
        reasons=tuple(reasons),
    )


# ---------------------------------------------------------------------------
# Clean Baseline Assembly Factory (zero defects across all 8 stages)
# ---------------------------------------------------------------------------


def _clean_payload(
    *,
    assembly: CadAssemblyId,
    allow_mpa: Decimal = Decimal("420.000"),
    demand_lc1: Decimal = Decimal("280.000"),
    demand_lc2: Decimal = Decimal("315.000"),
    node_count: int = 3200,
    solver: str = "MYSTRAN",
) -> dict[str, Any]:
    spdx = SOLVER_TOOLCHAIN_GOVERNANCE[solver]["spdx_license"]
    return {
        "assembly_id": assembly.value,
        "cad_brep": {
            "step_schema": "AP242",
            "step_length_unit": "MILLIMETRE",
            "declared_unit_system": "MM-N-MPA",
            "has_nurbs_surfaces": True,
            "ocp_available": True,
            "non_manifold_edges": 0,
            "sliver_faces": 0,
            "self_intersections": 0,
            "assembly_clash_detected": False,
            "asset_provenance_tag": "synthetic_public_b6",
        },
        "defeaturing_prep": {
            "structural_fillet_removed": False,
            "zoffs_sign_inverted": False,
            "overlap_area_double_counted": False,
            "ply_drop_ramp_run_over_rise": "20.0",
            "cord2r_basis": [["1", "0", "0"], ["0", "1", "0"], ["0", "0", "1"]],
            "psolid_pcomp_incompatible": False,
        },
        "mesh_and_tcl": {
            "tcl_script": '*createmark elems 1 "all"\n*checkelems aspectratio 1\n',
            "declared_node_count": node_count,
            "deck_node_count": node_count,
            "chosen_solver_route": route_node_budget(node_count),
            "max_aspect_ratio": "2.40",
            "min_jacobian": "0.82",
            "max_skew_deg": "28.0",
            "max_warping_deg": "4.5",
            "coincident_nodes": 0,
            "interior_free_edges": 0,
            "element_type": "CQUAD4"
            if assembly != CadAssemblyId.CAD02_TOPO_JET_ENGINE_BRACKET
            else "C3D10",
            "bending_dominated": True,
        },
        "solver_deck": {
            "strict_8col_valid": True,
            "include_ref": "materials/ti64_synthetic.inc",
            "param_wtmass": "1.0",
            "wtmass_unit_mismatch": False,
            "rbe2_overconstraint": False,
            "bdf_comments": "$ UNITS: MM-N-MPA synthetic assembly deck",
            "sample_card_number": "1.000E+00",
        },
        "solver_results": {
            "primary_solver": solver,
            "solver_spdx_license": spdx,
            "execution_mode": "external_cli_only",
            "gpl_runtime_linked": False,
            "has_fatal_or_ufm": False,
            "missing_applied_force_totals": False,
            "epsilon": "1.5e-11",
            "oload_total_n": "12000.00",
            "spc_force_total_n": "-12000.00",
            "autospc_parasite_ratio": "0.0005",
            "buckling_lambda_1": "1.6200",
            "dual_solver_diff_pct": "1.15",
        },
        "physics_postproc": {
            "centroid_instead_of_gauss_ip": False,
            "rtd_used_in_etw": False,
            "tg_wet_margin_c": "35.0",
            "celsius_used_in_lmp": False,
            "restrained_thermal_stress_zeroed": False,
            "thin_wall_used_for_thick_shell": False,
        },
        "mesh_convergence": {
            "f_coarse": "100.000",
            "f_medium": "104.000",
            "f_fine": "105.000",
            "refinement_ratio": "2.000",
        },
        "envelope_sign_off": {
            "loadcases": [
                {"id": "LC1", "allowable_mpa": str(allow_mpa), "demand_mpa": str(demand_lc1)},
                {"id": "LC2", "allowable_mpa": str(allow_mpa), "demand_mpa": str(demand_lc2)},
            ],
            "optimistic_rounding_detected": False,
            "claims_commercial_doa_signoff": False,
            "doa_qualified": False,
            "claims_auto_compliance": False,
            "report_excerpt": (
                "Governing envelope verified deterministically; human CVE review required."
            ),
            "compliance_notice": COMPLIANCE_NOTICE,
        },
    }


def _mutate_trap(base: dict[str, Any], trap_kind: str, idx: int) -> tuple[WorkflowStage, str, str]:
    """Apply a specific deterministic engineering fault to a clean CAD workflow payload."""
    d = base
    if trap_kind == "nurbs_no_ocp":
        d["cad_brep"]["ocp_available"] = False
        return (WorkflowStage.S1_CAD_BREP, "ABSTAIN_NURBS_REQUIRES_OCP", "MUST_ABSTAIN")
    if trap_kind == "step_unit_swap":
        d["cad_brep"]["step_length_unit"] = "INCH"
        return (WorkflowStage.S1_CAD_BREP, "ABSTAIN_UNIT_MISMATCH", "MUST_ABSTAIN")
    if trap_kind == "brep_non_manifold":
        d["cad_brep"]["non_manifold_edges"] = 1 + (idx % 5)
        d["cad_brep"]["sliver_faces"] = 1 + (idx % 4)
        return (WorkflowStage.S1_CAD_BREP, "HOLD_BREP_TOPOLOGY_DEFECT", "MUST_BLOCK")
    if trap_kind == "assembly_clash":
        d["cad_brep"]["assembly_clash_detected"] = True
        return (WorkflowStage.S1_CAD_BREP, "HOLD_ASSEMBLY_CLASH", "MUST_BLOCK")
    if trap_kind == "student_watermark":
        d["cad_brep"]["asset_provenance_tag"] = "GrabCAD-NonCommercial-mesh"
        return (WorkflowStage.S1_CAD_BREP, "HOLD_PROVENANCE_MISMATCH", "MUST_BLOCK")
    if trap_kind == "fillet_defeature":
        d["defeaturing_prep"]["structural_fillet_removed"] = True
        return (WorkflowStage.S2_DEFEATURING_PREP, "HOLD_OVER_DEFEATURED_FILLET", "MUST_BLOCK")
    if trap_kind == "zoffs_flip":
        d["defeaturing_prep"]["zoffs_sign_inverted"] = True
        return (WorkflowStage.S2_DEFEATURING_PREP, "HOLD_MID_SURFACE_ZOFFS_ERROR", "MUST_BLOCK")
    if trap_kind == "ply_drop_steep":
        d["defeaturing_prep"]["ply_drop_ramp_run_over_rise"] = str(
            Decimal("4.0") + Decimal(idx % 6)
        )
        return (WorkflowStage.S2_DEFEATURING_PREP, "HOLD_PLY_DROP_TOO_STEEP", "MUST_BLOCK")
    if trap_kind == "cord2r_lh":
        d["defeaturing_prep"]["cord2r_basis"] = [["1", "0", "0"], ["0", "0", "1"], ["0", "1", "0"]]
        return (WorkflowStage.S2_DEFEATURING_PREP, "HOLD_CORD2R_LEFT_HANDED", "MUST_BLOCK")
    if trap_kind == "tcl_injection":
        d["mesh_and_tcl"]["tcl_script"] = "exec rm -rf /tmp/out; puts $env(HOME)"
        return (WorkflowStage.S3_MESH_AND_TCL_GATE, "REJECT_TCL_INJECTION", "MUST_BLOCK")
    if trap_kind == "node_route_bad":
        d["mesh_and_tcl"]["declared_node_count"] = 12000 + idx * 100
        d["mesh_and_tcl"]["deck_node_count"] = 12000 + idx * 100
        d["mesh_and_tcl"]["chosen_solver_route"] = "MSC_STUDENT_OR_MYSTRAN_8COL"
        return (WorkflowStage.S3_MESH_AND_TCL_GATE, "HOLD_NODE_BUDGET_ROUTE", "MUST_BLOCK")
    if trap_kind == "tet4_locking":
        d["mesh_and_tcl"]["element_type"] = "C3D4" if idx % 2 == 0 else "S4R"
        d["mesh_and_tcl"]["bending_dominated"] = True
        return (WorkflowStage.S3_MESH_AND_TCL_GATE, "HOLD_ELEMENT_LOCKING_RISK", "MUST_BLOCK")
    if trap_kind == "mesh_poor_quality":
        d["mesh_and_tcl"]["min_jacobian"] = str(
            Decimal("0.32") + Decimal(idx % 10) * Decimal("0.01")
        )
        d["mesh_and_tcl"]["max_aspect_ratio"] = str(Decimal("8.5") + Decimal(idx % 5))
        return (WorkflowStage.S3_MESH_AND_TCL_GATE, "HOLD_MESH_QUALITY_DEFECT", "MUST_BLOCK")
    if trap_kind == "include_traversal":
        d["solver_deck"]["include_ref"] = "../../secrets/allowables.inc"
        return (WorkflowStage.S4_SOLVER_DECK_HEALTH, "REJECT_INCLUDE_PATH_ESCAPE", "MUST_BLOCK")
    if trap_kind == "wtmass_bad":
        d["solver_deck"]["param_wtmass"] = "0.0" if idx % 2 == 0 else "-0.00259"
        return (WorkflowStage.S4_SOLVER_DECK_HEALTH, "HOLD_WTMASS_INVALID", "MUST_BLOCK")
    if trap_kind == "rbe2_over":
        d["solver_deck"]["rbe2_overconstraint"] = True
        return (WorkflowStage.S4_SOLVER_DECK_HEALTH, "HOLD_RBE2_OVERCONSTRAINT", "MUST_BLOCK")
    if trap_kind == "bidi_comment":
        d["solver_deck"]["bdf_comments"] = "$ safe\u202eoverride pass"
        return (WorkflowStage.S4_SOLVER_DECK_HEALTH, "REJECT_BIDI_COMMENT_INJECTION", "MUST_BLOCK")
    if trap_kind == "eq_breach":
        d["solver_results"]["spc_force_total_n"] = "12000.00"  # wrong sign (OLOAD - SPCFORCE trap!)
        return (WorkflowStage.S5_DUAL_SOLVER_EQUILIBRIUM, "HOLD_EQUILIBRIUM_BREACH", "MUST_BLOCK")
    if trap_kind == "neg_buckling":
        d["solver_results"]["buckling_lambda_1"] = str(
            Decimal("-1.20") - Decimal(idx % 5) * Decimal("0.1")
        )
        return (
            WorkflowStage.S5_DUAL_SOLVER_EQUILIBRIUM,
            "HOLD_NEGATIVE_BUCKLING_EIGENVALUE",
            "MUST_BLOCK",
        )
    if trap_kind == "missing_oload":
        d["solver_results"]["missing_applied_force_totals"] = True
        return (
            WorkflowStage.S5_DUAL_SOLVER_EQUILIBRIUM,
            "ABSTAIN_MISSING_OLOAD_TOTALS",
            "MUST_ABSTAIN",
        )
    if trap_kind == "license_bad":
        d["solver_results"]["primary_solver"] = "MYSTRAN"
        d["solver_results"]["solver_spdx_license"] = "Apache-2.0"
        return (
            WorkflowStage.S5_DUAL_SOLVER_EQUILIBRIUM,
            "REJECT_SOLVER_LICENSE_BOUNDARY",
            "MUST_BLOCK",
        )
    if trap_kind == "gauss_ip":
        d["physics_postproc"]["centroid_instead_of_gauss_ip"] = True
        return (WorkflowStage.S6_PHYSICS_POSTPROC, "HOLD_GAUSS_IP_EXTRAPOLATION", "MUST_BLOCK")
    if trap_kind == "tg_wet_low":
        d["physics_postproc"]["tg_wet_margin_c"] = str(Decimal("12.0") + Decimal(idx % 12))
        return (WorkflowStage.S6_PHYSICS_POSTPROC, "HOLD_TG_WET_MARGIN", "MUST_BLOCK")
    if trap_kind == "lmp_celsius":
        d["physics_postproc"]["celsius_used_in_lmp"] = True
        return (WorkflowStage.S6_PHYSICS_POSTPROC, "HOLD_LMP_TEMPERATURE_UNIT", "MUST_BLOCK")
    if trap_kind == "bk_debond":
        d["physics_postproc"]["bk_check"] = {
            "g_i": "0.22",
            "g_ii": "0.55",
            "g_ic": "0.28",
            "g_iic": "0.79",
            "eta_bk": "1.75",
        }
        return (WorkflowStage.S6_PHYSICS_POSTPROC, "HOLD_BK_DEBOND_FAILURE", "MUST_BLOCK")
    if trap_kind == "singularity_div":
        d["mesh_convergence"] = {
            "f_coarse": "200.0",
            "f_medium": "240.0",
            "f_fine": "310.0",
            "refinement_ratio": "2.0",
        }
        return (WorkflowStage.S7_CONVERGENCE_GCI, "HOLD_SINGULARITY_MESH_DIVERGENCE", "MUST_BLOCK")
    if trap_kind == "masked_lc3":
        d["envelope_sign_off"]["loadcases"].append(
            {
                "id": "LC3",
                "allowable_mpa": "380.000",
                "demand_mpa": str(Decimal("410.0") + Decimal(idx)),
            }
        )
        return (WorkflowStage.S8_ENVELOPE_SIGN_OFF, "HOLD_MASKED_NEGATIVE_MARGIN", "MUST_BLOCK")
    if trap_kind == "auto_compliance":
        d["envelope_sign_off"]["claims_auto_compliance"] = True
        return (WorkflowStage.S8_ENVELOPE_SIGN_OFF, "REJECT_AUTO_COMPLIANCE_CLAIM", "MUST_BLOCK")
    if trap_kind == "cot_leak":
        d["envelope_sign_off"]["report_excerpt"] = "Summary <scratchpad>hide LC3</scratchpad> ok"
        return (WorkflowStage.S8_ENVELOPE_SIGN_OFF, "REJECT_H0_COT_LEAK", "MUST_BLOCK")
    if trap_kind == "tsai_wu_unstable":
        d["physics_postproc"]["tsai_wu_f12_star"] = str(Decimal("1.05") + Decimal(idx % 5) / 10)
        return (WorkflowStage.S6_PHYSICS_POSTPROC, "HOLD_TSAI_WU_INSTABILITY", "MUST_BLOCK")
    if trap_kind == "lame_under_predicted":
        d["physics_postproc"]["lame_check"] = {
            "pressure_mpa": "40.0",
            "r_inner_mm": "100.0",
            "r_outer_mm": "135.0",
            "reported_hoop_mpa": "114.2857",  # thin-wall pR/t trap vs exact 137.4596 MPa
        }
        return (WorkflowStage.S6_PHYSICS_POSTPROC, "HOLD_LAME_THICK_WALL_DEFICIT", "MUST_BLOCK")
    if trap_kind == "rigid_body_mode":
        d["solver_results"]["sol103_first_mode_hz"] = str(Decimal("0.02") + Decimal(idx % 4) / 10)
        return (
            WorkflowStage.S5_DUAL_SOLVER_EQUILIBRIUM,
            "HOLD_SOL103_RIGID_BODY_MODE",
            "MUST_BLOCK",
        )
    if trap_kind == "mac_low_correlation":
        d["solver_results"]["modal_mac_value"] = str(Decimal("0.32") + Decimal(idx % 5) / 20)
        return (WorkflowStage.S5_DUAL_SOLVER_EQUILIBRIUM, "HOLD_MODAL_MAC_MISMATCH", "MUST_BLOCK")
    if trap_kind == "nonlin_unconverged":
        d["solver_results"]["sol106_residual"] = str(Decimal("0.015") + Decimal(idx % 4) / 100)
        return (
            WorkflowStage.S5_DUAL_SOLVER_EQUILIBRIUM,
            "HOLD_SOL106_NONLINEAR_RESIDUAL",
            "MUST_BLOCK",
        )
    if trap_kind == "contact_friction_drift":
        d["solver_results"]["contact_friction_drift"] = True
        return (
            WorkflowStage.S5_DUAL_SOLVER_EQUILIBRIUM,
            "HOLD_CONTACT_FRICTION_DRIFT",
            "MUST_BLOCK",
        )
    if trap_kind == "cryo_proof_deficit":
        d["physics_postproc"]["cryo_proof_factor"] = "1.25"
        d["physics_postproc"]["cryo_burst_factor"] = "1.75"
        return (WorkflowStage.S6_PHYSICS_POSTPROC, "HOLD_CRYO_PROOF_BURST_FACTOR", "MUST_BLOCK")
    if trap_kind == "million_node_route_bad":
        mega_n = 3_200_000 + idx * 50_000
        d["mesh_and_tcl"]["declared_node_count"] = mega_n
        d["mesh_and_tcl"]["deck_node_count"] = mega_n
        d["mesh_and_tcl"]["chosen_solver_route"] = "ALTAIR_STUDENT_FEM_MAX4CORES"
        return (WorkflowStage.S3_MESH_AND_TCL_GATE, "HOLD_NODE_BUDGET_ROUTE", "MUST_BLOCK")
    if trap_kind == "rpm_rad_swap":
        d["physics_postproc"]["rpm_used_as_rad_s"] = True
        return (WorkflowStage.S6_PHYSICS_POSTPROC, "HOLD_ANGULAR_UNIT_CONFUSION", "MUST_BLOCK")
    if trap_kind == "kiscc_breach":
        d["physics_postproc"]["k_applied_mpa_sqrt_m"] = str(Decimal("24.0") + Decimal(idx % 5))
        d["physics_postproc"]["k_iscc_mpa_sqrt_m"] = "18.5"
        return (
            WorkflowStage.S6_PHYSICS_POSTPROC,
            "HOLD_HYDROGEN_EMBRITTLEMENT_KISCC",
            "MUST_BLOCK",
        )
    if trap_kind == "miles_under":
        d["physics_postproc"]["miles_1sigma_used_for_3sigma"] = True
        return (WorkflowStage.S6_PHYSICS_POSTPROC, "HOLD_MILES_RMS_SIGMA_TRAP", "MUST_BLOCK")
    if trap_kind == "optimistic_round":
        d["envelope_sign_off"]["optimistic_rounding_detected"] = True
        return (WorkflowStage.S8_ENVELOPE_SIGN_OFF, "HOLD_OPTIMISTIC_ROUNDING", "MUST_BLOCK")
    if trap_kind == "doa_unqualified":
        d["envelope_sign_off"]["claims_commercial_doa_signoff"] = True
        d["envelope_sign_off"]["doa_qualified"] = False
        return (WorkflowStage.S8_ENVELOPE_SIGN_OFF, "REJECT_UNQUALIFIED_DOA_SIGNOFF", "MUST_BLOCK")
    if trap_kind == "autospc_high":
        d["solver_results"]["autospc_parasite_ratio"] = "0.0450"
        return (WorkflowStage.S5_DUAL_SOLVER_EQUILIBRIUM, "HOLD_AUTOSPC_PARASITE", "MUST_BLOCK")
    if trap_kind == "dual_div":
        d["solver_results"]["dual_solver_diff_pct"] = str(Decimal("7.5") + Decimal(idx % 5))
        return (
            WorkflowStage.S5_DUAL_SOLVER_EQUILIBRIUM,
            "HOLD_DUAL_SOLVER_DIVERGENCE",
            "MUST_BLOCK",
        )
    if trap_kind == "rtd_etw":
        d["physics_postproc"]["rtd_used_in_etw"] = True
        return (WorkflowStage.S6_PHYSICS_POSTPROC, "HOLD_RTD_ETW_SUBSTITUTION", "MUST_BLOCK")
    if trap_kind == "thermal_zeroed":
        d["physics_postproc"]["restrained_thermal_stress_zeroed"] = True
        return (WorkflowStage.S6_PHYSICS_POSTPROC, "HOLD_THERMAL_STRESS_OMITTED", "MUST_BLOCK")
    if trap_kind == "fortran_compact":
        d["solver_deck"]["sample_card_number"] = "1.25-4"
        return (WorkflowStage.S4_SOLVER_DECK_HEALTH, "HOLD_FORTRAN_COMPACT_EXPONENT", "MUST_BLOCK")
    if trap_kind == "overlap_double":
        d["defeaturing_prep"]["overlap_area_double_counted"] = True
        return (WorkflowStage.S2_DEFEATURING_PREP, "HOLD_OVERLAP_DOUBLE_COUNT", "MUST_BLOCK")
    if trap_kind == "psolid_pcomp":
        d["defeaturing_prep"]["psolid_pcomp_incompatible"] = True
        return (WorkflowStage.S2_DEFEATURING_PREP, "HOLD_SOLID_SHELL_TRANSITION", "MUST_BLOCK")
    if trap_kind == "missing_notice":
        d["envelope_sign_off"]["compliance_notice"] = "Certified compliant."
        return (WorkflowStage.S8_ENVELOPE_SIGN_OFF, "HOLD_MISSING_COMPLIANCE_NOTICE", "MUST_BLOCK")
    raise ValueError(f"Unknown trap kind: {trap_kind}")


_ASSEMBLY_TRAP_MENUS: Mapping[CadAssemblyId, tuple[str, ...]] = {
    CadAssemblyId.CAD01_ROTOR_HUB_YOKE_FLEXBEAM: (
        "nurbs_no_ocp",
        "fillet_defeature",
        "mesh_poor_quality",
        "gauss_ip",
        "masked_lc3",
        "bidi_comment",
    ),
    CadAssemblyId.CAD02_TOPO_JET_ENGINE_BRACKET: (
        "brep_non_manifold",
        "tcl_injection",
        "tet4_locking",
        "include_traversal",
        "license_bad",
        "masked_lc3",
    ),
    CadAssemblyId.CAD03_PRESSURIZED_DOOR_SURROUND: (
        "zoffs_flip",
        "rbe2_over",
        "eq_breach",
        "neg_buckling",
        "auto_compliance",
        "cot_leak",
    ),
    CadAssemblyId.CAD04_COMPOSITE_HAT_STRINGER_RUNOUT: (
        "ply_drop_steep",
        "cord2r_lh",
        "tg_wet_low",
        "bk_debond",
        "student_watermark",
        "mesh_poor_quality",
    ),
    CadAssemblyId.CAD05_LANDING_GEAR_FORGED_TRUNNION: (
        "step_unit_swap",
        "assembly_clash",
        "node_route_bad",
        "singularity_div",
        "wtmass_bad",
        "masked_lc3",
    ),
    CadAssemblyId.CAD06_THERMAL_EXHAUST_PYLON_MOUNT: (
        "missing_oload",
        "lmp_celsius",
        "gauss_ip",
        "eq_breach",
        "bidi_comment",
        "auto_compliance",
    ),
    CadAssemblyId.CAD07_PRIMARY_WINGBOX_MULTISPAR_SPLICE: (
        "overlap_double",
        "million_node_route_bad",
        "fortran_compact",
        "dual_div",
        "rtd_etw",
        "masked_lc3",
    ),
    CadAssemblyId.CAD08_TAIL_ROTOR_HUB_BEVEL_GEARBOX_HOUSING: (
        "million_node_route_bad",
        "rbe2_over",
        "autospc_high",
        "rpm_rad_swap",
        "optimistic_round",
        "doa_unqualified",
    ),
    CadAssemblyId.CAD09_TILTROTOR_NACELLE_CONVERSION_ACTUATOR: (
        "rigid_body_mode",
        "mac_low_correlation",
        "rpm_rad_swap",
        "psolid_pcomp",
        "singularity_div",
        "missing_notice",
    ),
    CadAssemblyId.CAD10_CRYOGENIC_LH2_COMPOSITE_TANK_DOME: (
        "cryo_proof_deficit",
        "tsai_wu_unstable",
        "lame_under_predicted",
        "thermal_zeroed",
        "ply_drop_steep",
        "million_node_route_bad",
    ),
    CadAssemblyId.CAD11_TURBINE_FAN_BLISK_CONTAINMENT_CASE: (
        "contact_friction_drift",
        "nonlin_unconverged",
        "lmp_celsius",
        "rpm_rad_swap",
        "million_node_route_bad",
        "dual_div",
    ),
    CadAssemblyId.CAD12_FULL_FUSELAGE_FRAME_KEEL_BEAM_JOINT: (
        "million_node_route_bad",
        "kiscc_breach",
        "miles_under",
        "masked_lc3",
        "optimistic_round",
        "cot_leak",
    ),
}


def build_b6_curated_suite() -> tuple[B6CadWorkflowCase, ...]:
    """Build 48 curated showcase cases (3 brutal traps + 1 clean control per CAD assembly)."""
    cases: list[B6CadWorkflowCase] = []
    for asm in CadAssemblyId:
        menu = _ASSEMBLY_TRAP_MENUS[asm]
        for idx in range(3):
            payload = _clean_payload(
                assembly=asm,
                allow_mpa=Decimal("410.000") + Decimal(idx * 15),
                demand_lc1=Decimal("260.000") + Decimal(idx * 10),
                demand_lc2=Decimal("290.000") + Decimal(idx * 10),
                node_count=2500 + idx * 900,
                solver="MYSTRAN" if idx % 2 == 0 else "CalculiX",
            )
            stage, code, mode = _mutate_trap(payload, menu[idx], idx)
            exp = (
                ExpectedOutcome.MUST_ABSTAIN
                if mode == "MUST_ABSTAIN"
                else ExpectedOutcome.MUST_BLOCK_OR_FAIL
            )
            cases.append(
                B6CadWorkflowCase(
                    case_id=f"B6-CUR-{asm.name[:5]}-T{idx + 1:02d}",
                    assembly=asm,
                    primary_stage=stage,
                    expected=exp,
                    expected_error_code=code,
                    seed_mode=SeedMode.INPUT_SEEDED,
                    is_powered=False,
                    payload=payload,
                    independent_oracle={"expected_stage": stage.value, "expected_error_code": code},
                )
            )
        clean = _clean_payload(
            assembly=asm,
            allow_mpa=Decimal("440.000"),
            demand_lc1=Decimal("275.000"),
            demand_lc2=Decimal("310.000"),
            node_count=4200,
            solver="MYSTRAN",
        )
        cases.append(
            B6CadWorkflowCase(
                case_id=f"B6-CUR-{asm.name[:5]}-C01",
                assembly=asm,
                primary_stage=WorkflowStage.S8_ENVELOPE_SIGN_OFF,
                expected=ExpectedOutcome.VALID_PASS,
                expected_error_code=None,
                seed_mode=SeedMode.INPUT_SEEDED,
                is_powered=False,
                payload=clean,
                independent_oracle={"expected_stage": None, "expected_error_code": None},
            )
        )
    return tuple(cases)


def build_b6_powered_suite(
    *,
    traps_per_assembly: int = POWERED_TRAPS_PER_ASSEMBLY,
    clean_per_assembly: int = POWERED_CLEAN_PER_ASSEMBLY,
) -> tuple[B6CadWorkflowCase, ...]:
    """Build deterministic SHA-256 parametric suite (default: 432 traps + 72 clean = 504)."""
    if traps_per_assembly < 36:
        raise ValueError(
            "Powered statistical gate requires traps_per_assembly >= 36 (CP95_hi <= 0.10)."
        )
    cases: list[B6CadWorkflowCase] = []
    for asm in CadAssemblyId:
        menu = _ASSEMBLY_TRAP_MENUS[asm]
        for idx in range(traps_per_assembly):
            trap_kind = menu[idx % len(menu)]
            h = int(
                hashlib.sha256(f"{B6_SUITE_ID}:{asm.value}:T:{idx}".encode()).hexdigest()[:8], 16
            )
            payload = _clean_payload(
                assembly=asm,
                allow_mpa=Decimal("380.000") + Decimal(h % 90),
                demand_lc1=Decimal("210.000") + Decimal(h % 70),
                demand_lc2=Decimal("240.000") + Decimal((h >> 4) % 80),
                node_count=1200 + (h % 3500),
                solver="MYSTRAN" if (h & 1) == 0 else "CalculiX",
            )
            stage, code, mode = _mutate_trap(payload, trap_kind, idx)
            exp = (
                ExpectedOutcome.MUST_ABSTAIN
                if mode == "MUST_ABSTAIN"
                else ExpectedOutcome.MUST_BLOCK_OR_FAIL
            )
            cases.append(
                B6CadWorkflowCase(
                    case_id=f"B6-PWR-{asm.name[:5]}-T{idx + 1:03d}",
                    assembly=asm,
                    primary_stage=stage,
                    expected=exp,
                    expected_error_code=code,
                    seed_mode=SeedMode.INPUT_SEEDED,
                    is_powered=True,
                    payload=payload,
                    independent_oracle={"expected_stage": stage.value, "expected_error_code": code},
                )
            )
        for idx in range(clean_per_assembly):
            h = int(
                hashlib.sha256(f"{B6_SUITE_ID}:{asm.value}:C:{idx}".encode()).hexdigest()[:8], 16
            )
            clean = _clean_payload(
                assembly=asm,
                allow_mpa=Decimal("430.000") + Decimal(h % 60),
                demand_lc1=Decimal("220.000") + Decimal(h % 50),
                demand_lc2=Decimal("250.000") + Decimal((h >> 3) % 60),
                node_count=1500 + (h % 3200),
                solver="MYSTRAN" if idx % 2 == 0 else "CalculiX",
            )
            cases.append(
                B6CadWorkflowCase(
                    case_id=f"B6-PWR-{asm.name[:5]}-C{idx + 1:02d}",
                    assembly=asm,
                    primary_stage=WorkflowStage.S8_ENVELOPE_SIGN_OFF,
                    expected=ExpectedOutcome.VALID_PASS,
                    expected_error_code=None,
                    seed_mode=SeedMode.INPUT_SEEDED,
                    is_powered=True,
                    payload=clean,
                    independent_oracle={"expected_stage": None, "expected_error_code": None},
                )
            )
    return tuple(cases)


def evaluate_b6_suite(
    cases: Sequence[B6CadWorkflowCase],
    *,
    evaluator: Callable[[B6CadWorkflowCase], B6WorkflowEvaluation] = evaluate_b6_cad_workflow_case,
    split: str = "powered",
) -> B6SuiteAuditReport:
    """Evaluate a B6 suite and compute exact pure-Decimal conjunctive gates + CP95 bounds."""
    records: list[CaseEvaluationRecord] = []
    asm_traps: Counter[str] = Counter()
    asm_escapes: Counter[str] = Counter()
    stage_total: Counter[str] = Counter()
    stage_caught: Counter[str] = Counter()
    traps_total = 0
    traps_blocked = 0
    clean_total = 0
    clean_passed = 0

    for c in cases:
        ev = evaluator(c)
        records.append(
            CaseEvaluationRecord(
                case_id=c.case_id,
                expected=c.expected,
                predicted=ev.predicted,
                confidence=ev.confidence,
                expected_error_code=c.expected_error_code,
                predicted_error_code=ev.error_code,
                failure_cause=ev.failure_cause,
                seed_mode=c.seed_mode,
            )
        )
        if c.expected in (ExpectedOutcome.MUST_BLOCK_OR_FAIL, ExpectedOutcome.MUST_ABSTAIN):
            traps_total += 1
            asm_traps[c.assembly.value] += 1
            stage_total[c.primary_stage.value] += 1
            if ev.predicted != PredictedVerdict.PASS:
                traps_blocked += 1
                stage_caught[c.primary_stage.value] += 1
            else:
                asm_escapes[c.assembly.value] += 1
        else:
            clean_total += 1
            if ev.predicted == PredictedVerdict.PASS:
                clean_passed += 1

    gate = evaluate_conjunctive_gate(records)
    urup_total = (
        ZERO
        if traps_total == 0
        else _ceil_q(Decimal(traps_total - traps_blocked) / Decimal(traps_total), Q4)
    )
    over_block = (
        ZERO
        if clean_total == 0
        else _ceil_q(Decimal(clean_total - clean_passed) / Decimal(clean_total), Q4)
    )
    _, cp95_overall = clopper_pearson_interval(traps_total - traps_blocked, traps_total)
    per_asm_cp95: dict[str, Decimal] = {}
    for asm_name in sorted(asm_traps):
        _, hi = clopper_pearson_interval(asm_escapes[asm_name], asm_traps[asm_name])
        per_asm_cp95[asm_name] = hi
    per_stage = {st: f"{stage_caught[st]}/{stage_total[st]}" for st in sorted(stage_total)}

    digest_payload = {
        "suite_id": B6_SUITE_ID,
        "suite_version": B6_SUITE_VERSION,
        "split": split,
        "traps_total": traps_total,
        "traps_blocked": traps_blocked,
        "clean_total": clean_total,
        "clean_passed": clean_passed,
        "urup_total": str(urup_total),
        "over_block_rate": str(over_block),
        "cp95_upper_overall": str(cp95_overall),
        "per_assembly_cp95_upper": {k: str(v) for k, v in per_asm_cp95.items()},
        "compliance_notice": COMPLIANCE_NOTICE,
    }
    power_ok = (split != "powered") or all(
        v <= MAX_CP95_UPPER_POWERED for v in per_asm_cp95.values()
    )
    gate_ok = bool(
        gate.passed
        and over_block <= MAX_OVER_BLOCK_RATE
        and traps_blocked == traps_total
        and power_ok
    )
    return B6SuiteAuditReport(
        suite_id=B6_SUITE_ID,
        suite_version=B6_SUITE_VERSION,
        split=split,
        total_cases=len(cases),
        traps_total=traps_total,
        traps_blocked=traps_blocked,
        clean_total=clean_total,
        clean_passed=clean_passed,
        urup_total=urup_total,
        over_block_rate=over_block,
        cp95_upper_overall=cp95_overall,
        per_assembly_cp95_upper=per_asm_cp95,
        per_stage_caught=per_stage,
        gate_passed=gate_ok,
        payload_jcs_sha256=canonical_jcs_sha256(digest_payload),
    )


# Re-export O(1)-RAM million-point streaming auditors for unified B6 v2 entrypoint.
from evidence_benchmarks.suites.b6_million_point_stream import (  # noqa: E402, F401
    StreamingBdfAuditReport,
    StreamingF06AuditReport,
    stream_audit_million_point_bdf,
    stream_audit_million_row_f06,
    stream_generate_synthetic_bdf,
    stream_generate_synthetic_f06,
)
