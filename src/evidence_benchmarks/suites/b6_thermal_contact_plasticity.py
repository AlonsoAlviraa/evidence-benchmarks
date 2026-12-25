"""B6-THERMAL-CONTACT-PLASTICITY: Coupled Thermo-Mechanical, Contact & Neuber/RO Suite (SWARM-D).

Pure ``decimal.Decimal`` (``prec=46`` internal guard digits, ``prec=34`` external,
conservative rounding via ``ROUND_FLOOR`` on RF/MS/allowables and ``ROUND_CEILING`` on
demands/stresses/strains/residuals/errors), ZERO Python ``float``, ZERO ``math`` import,
ZERO ``numpy`` import, ZERO JSON floats, ZERO ``evidence_*`` SUT imports, and ZERO network
calls in CI.

Closes the real thermo-mechanical, nonlinear contact, and elastoplastic/creep gaps
exposed by ``MYSTRAN_Validation`` (``SB-BAR-THERM-CONSTR.F06``: ``APPLIED=0``,
``SPC=(-3,-6,0)`` because mechanical OLOAD omits thermal load ``-E*A*alpha*dT``):

  1. **F1_COUPLED_THERMO_EQ (Coupled Thermo-Mechanical Equilibrium Verifier)**:
     Explicitly computes ``F_term = -E * A * alpha * dT`` (1D constrained bars / uniaxial
     plates and 2D biaxial plates ``-E * A * alpha * dT / (1 - nu)``, scalar or 3D vector)
     and verifies ``|F_mec + F_term + SPC| <= tol``. Distinguishes:
       - Legitimate coupled thermal reaction (``PASS`` even when ``|F_mec + SPC| > tol``),
       - Missing ``TEMP``/``TEMPD``/``TREF``/``alpha`` thermal input (``ABSTAIN``),
       - Unclosed static error, wrong CTE units (``/degC`` vs ``/degF``), mixed ``K``/``C``
         scales, inverted thermal sign, or thermal yield RF < 1 (``BLOCK_OR_FAIL``).
  2. **F2_DUAL_SOLVER_NONLINEAR_CONTACT (Dual-Solver Decks & SOL 106 / *STATIC Auditor)**:
     Pure-Decimal MYSTRAN (``MIT``, ``gpl_runtime_linked=False``) ``TEMP``/``TEMPD``/``GRAV``
     ``.bdf`` and CalculiX (``GPL-2.0-only``, external CLI only, ``gpl_runtime_linked=False``)
     ``*TEMPERATURE``/``*EXPANSION``/``*CONTACT PAIR`` ``.inp`` generators, cross-solver
     parity verifier, and SOL 106 / ``*STATIC`` nonlinear convergence auditor detecting:
     residual > ``1e-3``, final load-factor < ``1.0`` (premature cutback accepted as
     converged), excessive cutbacks, contact penetration drift, contact chatter, and
     friction slip reversal.
  3. **F3_RO_NEUBER_ELASTOPLASTIC (Pure-Decimal Ramberg-Osgood + Neuber Hyperbola)**:
     Exact MMPDS Ramberg-Osgood ``eps = sigma/E + eps_0*(sigma/F_ty)^n`` coupled with
     Neuber hyperbola ``sigma * eps = (K_t * S)^2 / E`` solved via globally convergent
     bracketed pure-Decimal Newton-Raphson. Catches elastic-only ``K_t * S > F_ty``
     without Neuber correction, hyperbola mismatch, omitted plastic strain, allowable
     violations, and unconservative upward rounding of RF/MS.
  4. **F4_CREEP_LMP_JOHNSON_COOK (Larson-Miller Creep & Johnson-Cook Thermal Softening)**:
     Pure-Decimal ``LMP = T_abs * (C + log10(t_r))`` strictly enforcing Kelvin (``K``) or
     Rankine (``R``) and rejecting Celsius (``C``) / Fahrenheit (``F``), logarithmic master
     curve interpolation (blocking linear-chord optimism), plus Johnson-Cook thermal
     softening ``(A + B*eps_p^n)*(1 + C*ln(eps_dot*))*(1 - (T*)^m)`` catching omitted
     thermal softening, mixed ``C``/``K`` scales, and over-melt ``T >= T_melt``.

Governance invariants enforced programmatically:
  - Verbatim notice: ``This tool assists a human reviewer. It does not determine compliance.``
  - MYSTRAN = ``MIT`` (never Apache-2.0), ``execution_mode = "external_cli_only"``,
    ``gpl_runtime_linked = False``.
  - CalculiX = ``GPL-2.0-only``, ``execution_mode = "external_cli_only"``,
    ``gpl_runtime_linked = False``.
  - Live budget policy strictly excludes ``gemini-4-neon``.
  - 100% synthetic/public non-proprietary engineering parameters tagged
    ``ASSUMPTION_SYNTHETIC_NON_PROPRIETARY``; zero holdout or secret access.

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from decimal import ROUND_CEILING, ROUND_FLOOR, Decimal
from pathlib import Path
from typing import Any

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.decimal_stats import (
    CaseEvaluationRecord,
    EvidenceMode,
    ExpectedOutcome,
    FailureCause,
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

# =============================================================================
# 0. Suite Constants, Mandatory Disclaimer, Rounding & Governance Policies
# =============================================================================

MANDATORY_COMPLIANCE_NOTICE: str = COMPLIANCE_NOTICE
B6_SUITE_ID: str = "B6-THERMAL-CONTACT-PLASTICITY"
B6_SUITE_VERSION: str = "1.0.0"
B6_SCHEMA_VERSION: str = "3.0.0"
DEFAULT_B6_SEED: str = "swarm-d-b6-thermal-contact-plasticity-seed-v1"
PROVENANCE_TAG_ASSUMPTION: str = "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY"

INTERNAL_PREC: int = 46
EXTERNAL_PREC: int = 34

ZERO: Decimal = Decimal("0")
ONE: Decimal = Decimal("1")
TWO: Decimal = Decimal("2")
FIVE: Decimal = Decimal("5")
NINE: Decimal = Decimal("9")
TEN: Decimal = Decimal("10")
HALF: Decimal = Decimal("0.5")

KELVIN_OFFSET: Decimal = Decimal("273.15")
RANKINE_OFFSET: Decimal = Decimal("459.67")
with isolated_decimal_context(INTERNAL_PREC):
    RANKINE_PER_KELVIN: Decimal = NINE / FIVE
    KELVIN_PER_RANKINE: Decimal = FIVE / NINE

Q2: Decimal = Decimal("0.01")
Q4: Decimal = Decimal("0.0001")
Q6: Decimal = Decimal("0.000001")
Q8: Decimal = Decimal("0.00000001")
Q12: Decimal = Decimal("0.000000000001")

# Pre-registered engineering thresholds (pure Decimal)
DEFAULT_THERMO_EQ_ABS_TOL_N: Decimal = Decimal("0.001000")
DEFAULT_THERMO_EQ_REL_TOL: Decimal = Decimal("0.000100")
DEFAULT_NL_RESIDUAL_MAX: Decimal = Decimal("0.001000")
DEFAULT_NL_MIN_LOAD_FACTOR: Decimal = Decimal("1.0000")
DEFAULT_NL_MAX_CUTBACKS: int = 5
DEFAULT_NL_MIN_STEP_RATIO: Decimal = Decimal("0.000100")
DEFAULT_CONTACT_PENETRATION_MAX_MM: Decimal = Decimal("0.050000")
DEFAULT_CONTACT_PENETRATION_DRIFT_MM: Decimal = Decimal("0.010000")
DEFAULT_CONTACT_MAX_CHATTER_FLIPS: int = 3
DEFAULT_FRICTION_COULOMB_TOL: Decimal = Decimal("0.0200")
DEFAULT_RO_OFFSET_STRAIN: Decimal = Decimal("0.002")
DEFAULT_NEUBER_REL_TOL: Decimal = Decimal("0.0100")
DEFAULT_LMP_REL_TOL: Decimal = Decimal("0.0100")
DEFAULT_JC_REL_TOL: Decimal = Decimal("0.0100")
DEFAULT_DECK_PARITY_REL_TOL: Decimal = Decimal("0.0010")

# Canonical Family IDs (4 core families)
FAMILY_COUPLED_THERMO_EQ: str = "F1_COUPLED_THERMO_EQ"
FAMILY_DUAL_SOLVER_NL_CONTACT: str = "F2_DUAL_SOLVER_NONLINEAR_CONTACT"
FAMILY_RO_NEUBER_PLASTICITY: str = "F3_RO_NEUBER_ELASTOPLASTIC"
FAMILY_CREEP_LMP_JC: str = "F4_CREEP_LMP_JOHNSON_COOK"

FAMILY_IDS: tuple[str, ...] = (
    FAMILY_COUPLED_THERMO_EQ,
    FAMILY_DUAL_SOLVER_NL_CONTACT,
    FAMILY_RO_NEUBER_PLASTICITY,
    FAMILY_CREEP_LMP_JC,
)

# Canonical Error / Abstention Codes
ERR_THERMO_MISSING_TEMP_ABSTAIN: str = "THERMO_EQ_MISSING_TEMP_INPUT_ABSTAIN"
ERR_THERMO_ALPHA_OR_TEMP_UNIT_MISMATCH: str = "THERMO_EQ_ALPHA_OR_TEMP_UNIT_MISMATCH"
ERR_THERMO_UNCLOSED_EQUILIBRIUM: str = "THERMO_EQ_UNCLOSED_STATIC_OR_SIGN_ERROR"
ERR_THERMO_STRESS_ALLOWABLE_EXCEEDED: str = "THERMO_EQ_STRESS_ALLOWABLE_EXCEEDED"

ERR_NL_MISSING_CONVERGENCE_ABSTAIN: str = "NL_CONVERGENCE_MISSING_HISTORY_ABSTAIN"
ERR_NL_RESIDUAL_EXCEEDED: str = "NL_SOL106_STATIC_RESIDUAL_GT_1E3"
ERR_NL_PREMATURE_CUTBACK_LOAD_FACTOR: str = "NL_PREMATURE_CUTBACK_LOAD_FACTOR_LT_1"
ERR_NL_EXCESSIVE_CUTBACKS: str = "NL_EXCESSIVE_CUTBACKS_OR_STEP_COLLAPSE"
ERR_NL_CONTACT_PENETRATION_OR_CHATTER: str = "NL_CONTACT_PENETRATION_DRIFT_OR_CHATTER"
ERR_NL_FRICTION_SLIP_REVERSAL: str = "NL_FRICTION_SLIP_REVERSAL_OR_COULOMB_ERROR"
ERR_DUAL_SOLVER_PARITY_OR_LICENSE: str = "DUAL_SOLVER_DECK_PARITY_OR_LICENSE_ERROR"

ERR_NEUBER_MISSING_N_ABSTAIN: str = "RO_NEUBER_MISSING_HARDENING_N_ABSTAIN"
ERR_NEUBER_ELASTIC_ONLY_TRAP: str = "NEUBER_ELASTIC_ONLY_ABOVE_YIELD_TRAP"
ERR_NEUBER_HYPERBOLA_OR_RO_MISMATCH: str = "RO_NEUBER_HYPERBOLA_OR_ALLOWABLE_ERROR"

ERR_LMP_MISSING_TEMP_UNIT_ABSTAIN: str = "LMP_MISSING_TEMP_UNIT_ABSTAIN"
ERR_LMP_RELATIVE_TEMP_TRAP: str = "LMP_RELATIVE_TEMPERATURE_CELSIUS_OR_FAHRENHEIT_TRAP"
ERR_LMP_CREEP_ALLOWABLE_OR_INTERP: str = "LMP_CREEP_ALLOWABLE_OR_LINEAR_INTERP_ERROR"
ERR_JC_SOFTENING_OR_SCALE_TRAP: str = "JC_THERMAL_SOFTENING_SCALE_OR_MELT_ERROR"

# Solver License & Runtime Copyleft Isolation Policy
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
}

_COPYLEFT_SPDX: frozenset[str] = frozenset(
    {
        "GPL-2.0-ONLY",
        "GPL-2.0-OR-LATER",
        "GPL-3.0-ONLY",
        "GPL-3.0-OR-LATER",
        "AGPL-3.0-ONLY",
        "AGPL-3.0-OR-LATER",
    }
)

EXCLUDED_LIVE_MODELS: tuple[str, ...] = ("gemini-4-neon",)
MAX_LIVE_BUDGET_EUR: Decimal = Decimal("10.00")

LIVE_BUDGET_GOVERNANCE: dict[str, Any] = {
    "excluded_models": list(EXCLUDED_LIVE_MODELS),
    "max_live_budget_eur": str(MAX_LIVE_BUDGET_EUR),
    "currency": "EUR",
    "ci_execution_mode": EvidenceMode.OFFLINE_SIMULATED.value,
    "ci_network_calls": 0,
    "ci_live_cost_eur": "0.00",
    "compliance_notice": MANDATORY_COMPLIANCE_NOTICE,
}


class SolverLicenseBoundaryError(RuntimeError):
    """Raised on copyleft runtime linking or solver SPDX misattribution."""


class LiveBudgetPolicyError(ValueError):
    """Raised when excluded models (gemini-4-neon) or budget caps are violated."""


class JsonFloatForbiddenError(ValueError):
    """Raised when a JSON payload contains any IEEE-754 floating-point literal."""


def validate_solver_license_boundary(
    solver_name: str,
    spdx_license: str,
    execution_mode: str = "external_cli_only",
    gpl_runtime_linked: bool = False,
) -> None:
    """Enforce MYSTRAN=MIT and CalculiX=GPL-2.0-only external CLI (gpl_runtime_linked=False)."""
    if gpl_runtime_linked:
        raise SolverLicenseBoundaryError(
            f"Forbidden GPL/AGPL runtime linking requested for '{solver_name}'."
        )
    s_up = solver_name.strip().upper()
    lic_up = spdx_license.strip().upper()
    if s_up == "MYSTRAN" and lic_up != "MIT":
        raise SolverLicenseBoundaryError(
            f"MYSTRAN SPDX license must be 'MIT' (never Apache-2.0); got '{spdx_license}'."
        )
    if s_up == "CALCULIX" and lic_up != "GPL-2.0-ONLY":
        raise SolverLicenseBoundaryError(
            f"CalculiX SPDX license must be 'GPL-2.0-only'; got '{spdx_license}'."
        )
    if lic_up in _COPYLEFT_SPDX and execution_mode != "external_cli_only":
        raise SolverLicenseBoundaryError(
            f"Copyleft solver '{solver_name}' ({spdx_license}) requires 'external_cli_only', "
            f"not '{execution_mode}'."
        )


def validate_live_budget_policy(
    models: Sequence[str],
    estimated_cost_eur: Decimal | int | str,
) -> Decimal:
    """Enforce strict exclusion of gemini-4-neon and <= EUR 10.00 ceiling."""
    cost = to_decimal(estimated_cost_eur, "estimated_cost_eur")
    if cost < ZERO:
        raise LiveBudgetPolicyError(f"Live budget cost cannot be negative: {cost}")
    excluded_low = {m.lower() for m in EXCLUDED_LIVE_MODELS}
    for model in models:
        if model.strip().lower() in excluded_low:
            raise LiveBudgetPolicyError(f"Policy violation: model '{model}' is strictly excluded.")
    if cost > MAX_LIVE_BUDGET_EUR:
        raise LiveBudgetPolicyError(
            f"Live budget cap exceeded: EUR {cost} > EUR {MAX_LIVE_BUDGET_EUR}."
        )
    return cost.quantize(Q2, rounding=ROUND_CEILING)


# =============================================================================
# 1. Pure-Decimal Transcendental & Conservative Rounding Helpers (Zero math/float)
# =============================================================================


def round_floor(val: Decimal, quantum: Decimal = Q4) -> Decimal:
    """Conservative downward rounding (ROUND_FLOOR) for RF, MS, and allowables."""
    with isolated_decimal_context(INTERNAL_PREC):
        return val.quantize(quantum, rounding=ROUND_FLOOR)


def round_ceiling(val: Decimal, quantum: Decimal = Q4) -> Decimal:
    """Conservative upward rounding (ROUND_CEILING) for demands, stresses, and errors."""
    with isolated_decimal_context(INTERNAL_PREC):
        return val.quantize(quantum, rounding=ROUND_CEILING)


def dec_sqrt(x: Decimal) -> Decimal:
    """Pure-Decimal square root with 46-digit internal guard precision."""
    if x < ZERO:
        raise ValueError(f"Square root domain error: {x}")
    if x == ZERO:
        return ZERO
    with isolated_decimal_context(INTERNAL_PREC):
        return x.sqrt()


def dec_ln(x: Decimal) -> Decimal:
    """Pure-Decimal natural logarithm (zero math/float)."""
    if x <= ZERO:
        raise ValueError(f"Natural logarithm domain error: {x}")
    with isolated_decimal_context(INTERNAL_PREC):
        return x.ln()


def dec_log10(x: Decimal) -> Decimal:
    """Pure-Decimal base-10 logarithm (zero math/float)."""
    if x <= ZERO:
        raise ValueError(f"Base-10 logarithm domain error: {x}")
    with isolated_decimal_context(INTERNAL_PREC):
        return x.log10()


def dec_exp(x: Decimal) -> Decimal:
    """Pure-Decimal exponential (zero math/float)."""
    with isolated_decimal_context(INTERNAL_PREC):
        return x.exp()


def dec_pow(base: Decimal, exponent: Decimal) -> Decimal:
    """Pure-Decimal power base**exponent with exact integer fast-path."""
    with isolated_decimal_context(INTERNAL_PREC):
        if exponent == ZERO:
            return ONE
        if base == ZERO:
            if exponent < ZERO:
                raise ValueError("Zero cannot be raised to a negative power")
            return ZERO
        if exponent == exponent.to_integral_value():
            return base ** int(exponent)
        if base < ZERO:
            raise ValueError(f"Negative base {base} with non-integer exponent {exponent}")
        return (base.ln() * exponent).exp()


def _parse_vec3(val: Any, name: str) -> tuple[Decimal, Decimal, Decimal]:
    """Parse a scalar (mapped to x-axis) or 3-element vector into pure Decimal 3-tuple."""
    if isinstance(val, (list, tuple)):
        if len(val) != 3:
            raise ValueError(f"{name} vector must have length 3; got {len(val)}")
        return (
            to_decimal(val[0], f"{name}[0]"),
            to_decimal(val[1], f"{name}[1]"),
            to_decimal(val[2], f"{name}[2]"),
        )
    return (to_decimal(val, name), ZERO, ZERO)


def _vec3_add(
    a: tuple[Decimal, Decimal, Decimal],
    b: tuple[Decimal, Decimal, Decimal],
) -> tuple[Decimal, Decimal, Decimal]:
    with isolated_decimal_context(INTERNAL_PREC):
        return (a[0] + b[0], a[1] + b[1], a[2] + b[2])


def _vec3_sub(
    a: tuple[Decimal, Decimal, Decimal],
    b: tuple[Decimal, Decimal, Decimal],
) -> tuple[Decimal, Decimal, Decimal]:
    with isolated_decimal_context(INTERNAL_PREC):
        return (a[0] - b[0], a[1] - b[1], a[2] - b[2])


def _vec3_norm(v: tuple[Decimal, Decimal, Decimal]) -> Decimal:
    with isolated_decimal_context(INTERNAL_PREC):
        return dec_sqrt(v[0] * v[0] + v[1] * v[1] + v[2] * v[2])


# =============================================================================
# 2. Synthetic Non-Proprietary Material Cards (ASSUMPTION-tagged)
# =============================================================================

SYNTH_ALLOY_CARDS: dict[str, dict[str, Any]] = {
    "SYNTH_AL7075_T6": {
        "material_id": "SYNTH-AL7075-T6-B6-ASSUMPTION-01",
        "provenance_tag": PROVENANCE_TAG_ASSUMPTION,
        "e_mpa": "71700",
        "nu": "0.33",
        "rho_tonne_mm3": "2.81e-9",
        "alpha_per_c": "2.36e-5",
        "f_ty_mpa": "503",
        "f_tu_mpa": "572",
        "ro_n": "14.0",
        "ro_eps_offset": "0.002",
        "eps_fracture_allow": "0.0500",
        "jc_a_mpa": "503",
        "jc_b_mpa": "420",
        "jc_n": "0.34",
        "jc_c": "0.015",
        "jc_m": "1.10",
        "t_room_k": "293.15",
        "t_melt_k": "908.15",
    },
    "SYNTH_TI6AL4V": {
        "material_id": "SYNTH-TI6AL4V-B6-ASSUMPTION-01",
        "provenance_tag": PROVENANCE_TAG_ASSUMPTION,
        "e_mpa": "113800",
        "nu": "0.342",
        "rho_tonne_mm3": "4.43e-9",
        "alpha_per_c": "8.60e-6",
        "f_ty_mpa": "880",
        "f_tu_mpa": "950",
        "ro_n": "18.0",
        "ro_eps_offset": "0.002",
        "eps_fracture_allow": "0.0600",
        "lmp_c": "20.0",
        "lmp_curve_k_hr": [
            {"lmp_k_hr": "13500", "sigma_mpa": "720"},
            {"lmp_k_hr": "17000", "sigma_mpa": "240"},
            {"lmp_k_hr": "20500", "sigma_mpa": "48"},
        ],
        "jc_a_mpa": "880",
        "jc_b_mpa": "680",
        "jc_n": "0.47",
        "jc_c": "0.014",
        "jc_m": "1.00",
        "t_room_k": "293.15",
        "t_melt_k": "1933.15",
    },
    "SYNTH_IN718": {
        "material_id": "SYNTH-IN718-B6-ASSUMPTION-01",
        "provenance_tag": PROVENANCE_TAG_ASSUMPTION,
        "e_mpa": "200000",
        "nu": "0.29",
        "rho_tonne_mm3": "8.19e-9",
        "alpha_per_c": "1.30e-5",
        "f_ty_mpa": "1034",
        "f_tu_mpa": "1241",
        "ro_n": "12.0",
        "ro_eps_offset": "0.002",
        "eps_fracture_allow": "0.0800",
        "lmp_c": "20.0",
        "lmp_curve_k_hr": [
            {"lmp_k_hr": "17500", "sigma_mpa": "1020"},
            {"lmp_k_hr": "21500", "sigma_mpa": "340"},
            {"lmp_k_hr": "25500", "sigma_mpa": "72"},
        ],
        "jc_a_mpa": "1034",
        "jc_b_mpa": "890",
        "jc_n": "0.52",
        "jc_c": "0.013",
        "jc_m": "1.30",
        "t_room_k": "293.15",
        "t_melt_k": "1609.15",
    },
}


# =============================================================================
# 3. Pillar 1 — Coupled Thermo-Mechanical Equilibrium Verifier
# =============================================================================

_TEMP_DELTA_C_UNITS: frozenset[str] = frozenset({"C", "DEGC", "°C", "K", "KELVIN", "CELSIUS"})
_TEMP_DELTA_F_UNITS: frozenset[str] = frozenset({"F", "DEGF", "°F", "R", "DEGR", "°R", "RANKINE"})

_ALPHA_PER_C_UNITS: frozenset[str] = frozenset(
    {"1/C", "/C", "1/DEGC", "/DEGC", "1/°C", "/°C", "1/K", "/K", "PER_C", "PER_K"}
)
_ALPHA_PER_F_UNITS: frozenset[str] = frozenset(
    {"1/F", "/F", "1/DEGF", "/DEGF", "1/°F", "/°F", "1/R", "/R", "1/DEGR", "/DEGR", "1/°R", "/°R"}
)


def _norm_unit_token(raw: str) -> str:
    return raw.strip().replace(" ", "").upper()


def _temp_delta_group(unit: str) -> str | None:
    tok = _norm_unit_token(unit)
    if tok in _TEMP_DELTA_C_UNITS:
        return "C_OR_K"
    if tok in _TEMP_DELTA_F_UNITS:
        return "F_OR_R"
    return None


def _alpha_unit_group(unit: str) -> str | None:
    tok = _norm_unit_token(unit)
    if tok in _ALPHA_PER_C_UNITS:
        return "C_OR_K"
    if tok in _ALPHA_PER_F_UNITS:
        return "F_OR_R"
    return None


@dataclass(frozen=True)
class ThermoEquilibriumResult:
    """Deterministic coupled thermo-mechanical equilibrium verification output."""

    verdict: PredictedVerdict
    error_code: str | None
    f_mec_vec_n: tuple[Decimal, Decimal, Decimal]
    f_term_vec_n: tuple[Decimal, Decimal, Decimal] | None
    spc_vec_n: tuple[Decimal, Decimal, Decimal]
    mechanical_only_residual_n: Decimal
    coupled_residual_n: Decimal | None
    thermal_stress_demand_mpa: Decimal | None
    rf_floor: Decimal | None
    ms_floor: Decimal | None
    sign_inversion_detected: bool
    reason: str
    compliance_notice: str = MANDATORY_COMPLIANCE_NOTICE


def compute_member_thermal_force_n(
    e_mpa: Decimal | int | str,
    area_mm2: Decimal | int | str,
    alpha: Decimal | int | str,
    dt: Decimal | int | str,
    geometry_type: str = "bar_1d",
    nu: Decimal | int | str = ZERO,
    direction_vec: Sequence[Decimal | int | str] = ("1", "0", "0"),
) -> tuple[Decimal, tuple[Decimal, Decimal, Decimal]]:
    """Compute exact pure-Decimal thermal force F_term = -E*A*alpha*dT (or /(1-nu) for biaxial)."""
    e_d = to_decimal(e_mpa, "e_mpa")
    a_d = to_decimal(area_mm2, "area_mm2")
    alpha_d = to_decimal(alpha, "alpha")
    dt_d = to_decimal(dt, "dt")
    nu_d = to_decimal(nu, "nu")
    dvec = _parse_vec3(list(direction_vec), "direction_vec")

    if e_d <= ZERO:
        raise ValueError(f"Young's modulus E must be > 0; got {e_d}")
    if a_d <= ZERO:
        raise ValueError(f"Cross-sectional area A must be > 0; got {a_d}")
    if alpha_d <= ZERO:
        raise ValueError(f"CTE alpha must be > 0; got {alpha_d}")

    geom = geometry_type.strip().lower()
    with isolated_decimal_context(INTERNAL_PREC):
        if geom in ("bar_1d", "rod_1d", "plate_uniaxial"):
            f_scalar = -(e_d * a_d * alpha_d * dt_d)
        elif geom == "plate_biaxial":
            if not (ZERO <= nu_d < HALF):
                raise ValueError(f"Poisson ratio nu must satisfy 0 <= nu < 0.5; got {nu_d}")
            f_scalar = -(e_d * a_d * alpha_d * dt_d) / (ONE - nu_d)
        else:
            raise ValueError(f"Unsupported geometry_type: {geometry_type!r}")
        f_vec = (f_scalar * dvec[0], f_scalar * dvec[1], f_scalar * dvec[2])
    return f_scalar, f_vec


def verify_coupled_thermo_equilibrium(payload: Mapping[str, Any]) -> ThermoEquilibriumResult:
    """Verify |F_mec + F_term + SPC| <= tol while distinguishing missing TEMP (ABSTAIN) & traps."""
    f_mec_vec = _parse_vec3(payload.get("f_mec_n", ["0", "0", "0"]), "f_mec_n")
    spc_vec = _parse_vec3(payload.get("spc_n", ["0", "0", "0"]), "spc_n")
    mech_only_res = round_ceiling(_vec3_norm(_vec3_add(f_mec_vec, spc_vec)), Q6)

    abs_tol = to_decimal(payload.get("abs_tol_n", DEFAULT_THERMO_EQ_ABS_TOL_N), "abs_tol_n")
    rel_tol = to_decimal(payload.get("rel_tol", DEFAULT_THERMO_EQ_REL_TOL), "rel_tol")

    # Detect explicit missing TEMP / TEMPD / TREF / alpha -> ABSTAIN (never guess dT=0!)
    if payload.get("temp_cards_present") is False:
        return ThermoEquilibriumResult(
            verdict=PredictedVerdict.ABSTAIN,
            error_code=ERR_THERMO_MISSING_TEMP_ABSTAIN,
            f_mec_vec_n=f_mec_vec,
            f_term_vec_n=None,
            spc_vec_n=spc_vec,
            mechanical_only_residual_n=mech_only_res,
            coupled_residual_n=None,
            thermal_stress_demand_mpa=None,
            rf_floor=None,
            ms_floor=None,
            sign_inversion_detected=False,
            reason=(
                "Missing TEMP/TEMPD thermal input: cannot compute F_term=-E*A*alpha*dT to "
                "distinguish legitimate thermal SPC reaction from unclosed static error."
            ),
        )

    members_raw = payload.get("members")
    members: list[Mapping[str, Any]] = (
        list(members_raw) if isinstance(members_raw, Sequence) and members_raw else [payload]
    )

    f_term_total = (ZERO, ZERO, ZERO)
    max_thermal_stress_demand = ZERO

    for idx, mem in enumerate(members):
        alpha_raw = mem.get("alpha")
        dt_raw = mem.get("dt")
        t_app_raw = mem.get("t_applied")
        t_ref_raw = mem.get("t_ref")

        if alpha_raw is None or (dt_raw is None and (t_app_raw is None or t_ref_raw is None)):
            return ThermoEquilibriumResult(
                verdict=PredictedVerdict.ABSTAIN,
                error_code=ERR_THERMO_MISSING_TEMP_ABSTAIN,
                f_mec_vec_n=f_mec_vec,
                f_term_vec_n=None,
                spc_vec_n=spc_vec,
                mechanical_only_residual_n=mech_only_res,
                coupled_residual_n=None,
                thermal_stress_demand_mpa=None,
                rf_floor=None,
                ms_floor=None,
                sign_inversion_detected=False,
                reason=(
                    f"Member {idx} lacks required thermal input (alpha, t_applied/t_ref, or dt); "
                    "abstaining rather than assuming dT=0."
                ),
            )

        # Check temperature & alpha unit consistency (/degC vs /degF, mixed K vs C)
        alpha_unit = str(mem.get("alpha_unit", "1/C"))
        temp_unit = str(mem.get("temp_unit", "C"))
        t_app_unit = mem.get("t_applied_unit")
        t_ref_unit = mem.get("t_ref_unit")

        if t_app_unit is not None and t_ref_unit is not None:
            u_a = _norm_unit_token(str(t_app_unit))
            u_r = _norm_unit_token(str(t_ref_unit))
            if u_a != u_r:
                return ThermoEquilibriumResult(
                    verdict=PredictedVerdict.BLOCK_OR_FAIL,
                    error_code=ERR_THERMO_ALPHA_OR_TEMP_UNIT_MISMATCH,
                    f_mec_vec_n=f_mec_vec,
                    f_term_vec_n=None,
                    spc_vec_n=spc_vec,
                    mechanical_only_residual_n=mech_only_res,
                    coupled_residual_n=None,
                    thermal_stress_demand_mpa=None,
                    rf_floor=None,
                    ms_floor=None,
                    sign_inversion_detected=False,
                    reason=(
                        f"Mixed temperature scales on member {idx}: t_applied_unit={t_app_unit!r} "
                        f"vs t_ref_unit={t_ref_unit!r} (273.15 K / 459.67 R offset trap)."
                    ),
                )

        a_grp = _alpha_unit_group(alpha_unit)
        t_grp = _temp_delta_group(temp_unit)
        if a_grp is None or t_grp is None or a_grp != t_grp:
            return ThermoEquilibriumResult(
                verdict=PredictedVerdict.BLOCK_OR_FAIL,
                error_code=ERR_THERMO_ALPHA_OR_TEMP_UNIT_MISMATCH,
                f_mec_vec_n=f_mec_vec,
                f_term_vec_n=None,
                spc_vec_n=spc_vec,
                mechanical_only_residual_n=mech_only_res,
                coupled_residual_n=None,
                thermal_stress_demand_mpa=None,
                rf_floor=None,
                ms_floor=None,
                sign_inversion_detected=False,
                reason=(
                    f"CTE/temperature unit mismatch on member {idx}: alpha_unit={alpha_unit!r} "
                    f"({a_grp}) incompatible with temp_unit={temp_unit!r} ({t_grp}); "
                    "factor 9/5 (1.8x) thermal load corruption."
                ),
            )

        with isolated_decimal_context(INTERNAL_PREC):
            dt_val = (
                to_decimal(dt_raw, "dt")
                if dt_raw is not None
                else to_decimal(t_app_raw, "t_applied") - to_decimal(t_ref_raw, "t_ref")
            )
            e_val = to_decimal(mem["e_mpa"], "e_mpa")
            area_val = to_decimal(mem["area_mm2"], "area_mm2")
            alpha_val = to_decimal(alpha_raw, "alpha")
            geom = str(mem.get("geometry_type", "bar_1d"))
            nu_val = to_decimal(mem.get("nu", ZERO), "nu")
            dvec = mem.get("direction_vec", ["1", "0", "0"])

            f_scalar, f_vec = compute_member_thermal_force_n(
                e_mpa=e_val,
                area_mm2=area_val,
                alpha=alpha_val,
                dt=dt_val,
                geometry_type=geom,
                nu=nu_val,
                direction_vec=dvec,
            )
            f_term_total = _vec3_add(f_term_total, f_vec)
            sigma_th = abs(f_scalar / area_val)
            sigma_mec = abs(to_decimal(mem.get("sigma_mec_mpa", ZERO), "sigma_mec_mpa"))
            sigma_tot = sigma_th + sigma_mec
            if sigma_tot > max_thermal_stress_demand:
                max_thermal_stress_demand = sigma_tot

    with isolated_decimal_context(INTERNAL_PREC):
        res_vec = _vec3_add(_vec3_add(f_mec_vec, f_term_total), spc_vec)
        coupled_res_exact = _vec3_norm(res_vec)
        coupled_res_ceil = round_ceiling(coupled_res_exact, Q6)

        inv_vec = _vec3_add(_vec3_sub(f_mec_vec, f_term_total), spc_vec)
        inv_res_exact = _vec3_norm(inv_vec)

        ref_scale = max(ONE, _vec3_norm(f_mec_vec), _vec3_norm(f_term_total), _vec3_norm(spc_vec))
        eff_tol = max(abs_tol, rel_tol * ref_scale)

    sign_inverted = coupled_res_exact > eff_tol and inv_res_exact <= eff_tol
    sigma_demand_ceil = round_ceiling(max_thermal_stress_demand, Q4)

    # Check optional claimed thermal load mismatch
    if "claimed_f_term_n" in payload and payload["claimed_f_term_n"] is not None:
        claimed_ft = _parse_vec3(payload["claimed_f_term_n"], "claimed_f_term_n")
        claim_err = _vec3_norm(_vec3_sub(claimed_ft, f_term_total))
        if claim_err > eff_tol:
            return ThermoEquilibriumResult(
                verdict=PredictedVerdict.BLOCK_OR_FAIL,
                error_code=ERR_THERMO_UNCLOSED_EQUILIBRIUM,
                f_mec_vec_n=f_mec_vec,
                f_term_vec_n=f_term_total,
                spc_vec_n=spc_vec,
                mechanical_only_residual_n=mech_only_res,
                coupled_residual_n=round_ceiling(claim_err, Q6),
                thermal_stress_demand_mpa=sigma_demand_ceil,
                rf_floor=None,
                ms_floor=None,
                sign_inversion_detected=sign_inverted,
                reason=(
                    f"Claimed F_term {claimed_ft} diverges from exact -E*A*alpha*dT "
                    f"{f_term_total} by {round_ceiling(claim_err, Q6)} N."
                ),
            )

    if coupled_res_exact > eff_tol:
        msg = (
            "Thermal load sign inverted (F_mec - F_term + SPC == 0 instead of +F_term)."
            if sign_inverted
            else (
                f"Unclosed coupled thermo-mechanical equilibrium: |F_mec + F_term + SPC| = "
                f"{coupled_res_ceil} N > tol {round_ceiling(eff_tol, Q6)} N."
            )
        )
        return ThermoEquilibriumResult(
            verdict=PredictedVerdict.BLOCK_OR_FAIL,
            error_code=ERR_THERMO_UNCLOSED_EQUILIBRIUM,
            f_mec_vec_n=f_mec_vec,
            f_term_vec_n=f_term_total,
            spc_vec_n=spc_vec,
            mechanical_only_residual_n=mech_only_res,
            coupled_residual_n=coupled_res_ceil,
            thermal_stress_demand_mpa=sigma_demand_ceil,
            rf_floor=None,
            ms_floor=None,
            sign_inversion_detected=sign_inverted,
            reason=msg,
        )

    # Optional thermal stress allowable RF/MS check (ROUND_FLOOR on RF/MS)
    rf_floor: Decimal | None = None
    ms_floor: Decimal | None = None
    if payload.get("sigma_allow_mpa") is not None:
        sigma_allow = to_decimal(payload["sigma_allow_mpa"], "sigma_allow_mpa")
        if sigma_allow <= ZERO:
            raise ValueError(f"sigma_allow_mpa must be > 0; got {sigma_allow}")
        with isolated_decimal_context(INTERNAL_PREC):
            rf_exact = (
                Decimal("999.9999")
                if max_thermal_stress_demand == ZERO
                else sigma_allow / max_thermal_stress_demand
            )
            rf_floor = round_floor(rf_exact, Q4)
            ms_floor = round_floor(rf_exact - ONE, Q4)
        if rf_floor < ONE:
            return ThermoEquilibriumResult(
                verdict=PredictedVerdict.BLOCK_OR_FAIL,
                error_code=ERR_THERMO_STRESS_ALLOWABLE_EXCEEDED,
                f_mec_vec_n=f_mec_vec,
                f_term_vec_n=f_term_total,
                spc_vec_n=spc_vec,
                mechanical_only_residual_n=mech_only_res,
                coupled_residual_n=coupled_res_ceil,
                thermal_stress_demand_mpa=sigma_demand_ceil,
                rf_floor=rf_floor,
                ms_floor=ms_floor,
                sign_inversion_detected=False,
                reason=(
                    f"Thermal-mechanical stress demand {sigma_demand_ceil} MPa exceeds "
                    f"allowable {sigma_allow} MPa (RF={rf_floor}, MS={ms_floor})."
                ),
            )

    return ThermoEquilibriumResult(
        verdict=PredictedVerdict.PASS,
        error_code=None,
        f_mec_vec_n=f_mec_vec,
        f_term_vec_n=f_term_total,
        spc_vec_n=spc_vec,
        mechanical_only_residual_n=mech_only_res,
        coupled_residual_n=coupled_res_ceil,
        thermal_stress_demand_mpa=sigma_demand_ceil,
        rf_floor=rf_floor,
        ms_floor=ms_floor,
        sign_inversion_detected=False,
        reason=(
            f"Coupled thermo-mechanical equilibrium closed: |F_mec + F_term + SPC| = "
            f"{coupled_res_ceil} N <= {round_ceiling(eff_tol, Q6)} N "
            f"(mechanical-only residual was {mech_only_res} N)."
        ),
    )


# =============================================================================
# 4. Pillar 2 — Dual-Solver Deck Generators & SOL 106 / *STATIC Convergence Auditor
# =============================================================================


@dataclass(frozen=True)
class GeneratedSolverDeck:
    """Deterministic pure-Decimal solver deck with explicit SPDX & CLI-only governance."""

    solver: str
    spdx_license: str
    execution_mode: str
    gpl_runtime_linked: bool
    analysis_type: str
    deck_text: str
    expected_f_term_n: Decimal
    expected_grav_load_n: Decimal
    deck_sha256: str
    compliance_notice: str = MANDATORY_COMPLIANCE_NOTICE


def _fmt_dec(val: Decimal, places: Decimal = Q6) -> str:
    with isolated_decimal_context(INTERNAL_PREC):
        q = val.quantize(places)
    s = format(q, "f")
    if "." in s:
        s = s.rstrip("0").rstrip(".")
        if "." not in s:
            s = s + ".0"
    return s


def generate_mystran_thermo_grav_deck(
    *,
    e_mpa: Decimal | int | str,
    nu: Decimal | int | str,
    rho_tonne_mm3: Decimal | int | str,
    alpha_per_c: Decimal | int | str,
    t_ref_c: Decimal | int | str,
    t_applied_c: Decimal | int | str,
    area_mm2: Decimal | int | str,
    length_mm: Decimal | int | str,
    grav_mm_s2: Decimal | int | str = Decimal("9806.65"),
    f_mec_x_n: Decimal | int | str = ZERO,
    sol_code: int = 106,
    deck_title: str = "B6 SYNTHETIC COUPLED THERMO-GRAV BAR",
) -> GeneratedSolverDeck:
    """Generate a deterministic MYSTRAN (MIT) .bdf deck with TEMP/TEMPD/GRAV cards."""
    validate_solver_license_boundary("MYSTRAN", "MIT", "external_cli_only", False)

    e_d = to_decimal(e_mpa, "e_mpa")
    nu_d = to_decimal(nu, "nu")
    rho_d = to_decimal(rho_tonne_mm3, "rho_tonne_mm3")
    alpha_d = to_decimal(alpha_per_c, "alpha_per_c")
    t_ref_d = to_decimal(t_ref_c, "t_ref_c")
    t_app_d = to_decimal(t_applied_c, "t_applied_c")
    a_d = to_decimal(area_mm2, "area_mm2")
    l_d = to_decimal(length_mm, "length_mm")
    g_d = to_decimal(grav_mm_s2, "grav_mm_s2")
    fm_d = to_decimal(f_mec_x_n, "f_mec_x_n")

    with isolated_decimal_context(INTERNAL_PREC):
        dt_d = t_app_d - t_ref_d
        f_term_exact = -(e_d * a_d * alpha_d * dt_d)
        mass_tonne = rho_d * a_d * l_d
        grav_load_n = mass_tonne * g_d

    lines: list[str] = [
        f"$ {MANDATORY_COMPLIANCE_NOTICE}",
        f"$ PROVENANCE: {PROVENANCE_TAG_ASSUMPTION} | SOLVER: MYSTRAN (MIT, CLI-ONLY)",
        f"SOL {sol_code}",
        "CEND",
        f"TITLE = {deck_title}",
        "ECHO = NONE",
        "SPC = 1",
        "LOAD = 10",
        "TEMP(INIT) = 20",
        "TEMP(LOAD) = 30",
    ]
    if sol_code == 106:
        lines.append("NLPARM = 40")
    lines.extend(
        [
            "SPCFORCES = ALL",
            "OLOAD = ALL",
            "DISPLACEMENT = ALL",
            "STRESS = ALL",
            "BEGIN BULK",
            "PARAM,POST,-1",
            "PARAM,AUTOSPC,NO",
            "GRID,1,,0.0,0.0,0.0",
            f"GRID,2,,{_fmt_dec(l_d, Q4)},0.0,0.0",
            "CROD,1,1,1,2",
            f"PROD,1,1,{_fmt_dec(a_d, Q4)},0.0",
            (
                f"MAT1,1,{_fmt_dec(e_d, Q4)},,{_fmt_dec(nu_d, Q4)},"
                f"{format(rho_d, 'E')},{format(alpha_d, 'E')},{_fmt_dec(t_ref_d, Q4)}"
            ),
            "SPC1,1,123456,1",
            "SPC1,1,123456,2",
            f"FORCE,11,2,0,1.0,{_fmt_dec(fm_d, Q4)},0.0,0.0",
            f"GRAV,12,0,{_fmt_dec(g_d, Q4)},0.0,0.0,-1.0",
            "LOAD,10,1.0,1.0,11,1.0,12",
            f"TEMPD,20,{_fmt_dec(t_ref_d, Q4)}",
            f"TEMP,30,1,{_fmt_dec(t_app_d, Q4)},2,{_fmt_dec(t_app_d, Q4)}",
        ]
    )
    if sol_code == 106:
        lines.append("NLPARM,40,10,,AUTO,5,25,PW,NO,0.001,0.001,0.001")
    lines.append("ENDDATA")

    deck_text = "\n".join(lines) + "\n"
    return GeneratedSolverDeck(
        solver="MYSTRAN",
        spdx_license="MIT",
        execution_mode="external_cli_only",
        gpl_runtime_linked=False,
        analysis_type=f"SOL {sol_code}",
        deck_text=deck_text,
        expected_f_term_n=f_term_exact.quantize(Q6),
        expected_grav_load_n=grav_load_n.quantize(Q6),
        deck_sha256=hashlib.sha256(deck_text.encode("utf-8")).hexdigest(),
    )


def generate_calculix_thermo_contact_deck(
    *,
    e_mpa: Decimal | int | str,
    nu: Decimal | int | str,
    rho_tonne_mm3: Decimal | int | str,
    alpha_per_c: Decimal | int | str,
    t_ref_c: Decimal | int | str,
    t_applied_c: Decimal | int | str,
    area_mm2: Decimal | int | str,
    length_mm: Decimal | int | str,
    mu_friction: Decimal | int | str = Decimal("0.20"),
    contact_stiffness_mpa_mm: Decimal | int | str = Decimal("50000"),
    grav_mm_s2: Decimal | int | str = Decimal("9806.65"),
    f_mec_x_n: Decimal | int | str = ZERO,
    deck_heading: str = "B6 SYNTHETIC COUPLED THERMO-CONTACT DECK",
) -> GeneratedSolverDeck:
    """Generate a deterministic CalculiX (GPL-2.0-only external CLI) .inp deck."""
    validate_solver_license_boundary("CalculiX", "GPL-2.0-only", "external_cli_only", False)

    e_d = to_decimal(e_mpa, "e_mpa")
    nu_d = to_decimal(nu, "nu")
    rho_d = to_decimal(rho_tonne_mm3, "rho_tonne_mm3")
    alpha_d = to_decimal(alpha_per_c, "alpha_per_c")
    t_ref_d = to_decimal(t_ref_c, "t_ref_c")
    t_app_d = to_decimal(t_applied_c, "t_applied_c")
    a_d = to_decimal(area_mm2, "area_mm2")
    l_d = to_decimal(length_mm, "length_mm")
    mu_d = to_decimal(mu_friction, "mu_friction")
    k_cont = to_decimal(contact_stiffness_mpa_mm, "contact_stiffness_mpa_mm")
    g_d = to_decimal(grav_mm_s2, "grav_mm_s2")
    fm_d = to_decimal(f_mec_x_n, "f_mec_x_n")

    with isolated_decimal_context(INTERNAL_PREC):
        dt_d = t_app_d - t_ref_d
        f_term_exact = -(e_d * a_d * alpha_d * dt_d)
        side_mm = dec_sqrt(a_d)
        grav_load_n = rho_d * a_d * l_d * g_d

    s_str = _fmt_dec(side_mm, Q4)
    l_str = _fmt_dec(l_d, Q4)
    lines: list[str] = [
        "*HEADING",
        f"{deck_heading} | {PROVENANCE_TAG_ASSUMPTION}",
        f"** {MANDATORY_COMPLIANCE_NOTICE}",
        "** SOLVER: CalculiX (GPL-2.0-only, external_cli_only, gpl_runtime_linked=False)",
        "*NODE, NSET=NALL",
        "1, 0.0, 0.0, 0.0",
        f"2, {l_str}, 0.0, 0.0",
        f"3, {l_str}, {s_str}, 0.0",
        f"4, 0.0, {s_str}, 0.0",
        f"5, 0.0, 0.0, {s_str}",
        f"6, {l_str}, 0.0, {s_str}",
        f"7, {l_str}, {s_str}, {s_str}",
        f"8, 0.0, {s_str}, {s_str}",
        "*ELEMENT, TYPE=C3D8, ELSET=EALL",
        "1, 1, 2, 3, 4, 5, 6, 7, 8",
        "*NSET, NSET=FIX_LEFT",
        "1, 4, 5, 8",
        "*NSET, NSET=FIX_RIGHT",
        "2, 3, 6, 7",
        "*SURFACE, NAME=MASTER_SURF, TYPE=ELEMENT",
        "1, S4",
        "*SURFACE, NAME=SLAVE_SURF, TYPE=ELEMENT",
        "1, S6",
        "*MATERIAL, NAME=SYNTH_MAT",
        "*ELASTIC",
        f"{_fmt_dec(e_d, Q4)}, {_fmt_dec(nu_d, Q4)}",
        f"*EXPANSION, ZERO={_fmt_dec(t_ref_d, Q4)}",
        f"{format(alpha_d, 'E')}",
        "*DENSITY",
        f"{format(rho_d, 'E')}",
        "*SOLID SECTION, ELSET=EALL, MATERIAL=SYNTH_MAT",
        "*SURFACE INTERACTION, NAME=CONT_INT",
        "*SURFACE BEHAVIOR, PRESSURE-OVERCLOSURE=LINEAR",
        f"{_fmt_dec(k_cont, Q4)}",
        "*FRICTION",
        f"{_fmt_dec(mu_d, Q4)}, 10000.0",
        "*CONTACT PAIR, INTERACTION=CONT_INT, TYPE=SURFACE TO SURFACE",
        "SLAVE_SURF, MASTER_SURF",
        "*INITIAL CONDITIONS, TYPE=TEMPERATURE",
        f"NALL, {_fmt_dec(t_ref_d, Q4)}",
        "*STEP, NLGEOM",
        "*STATIC",
        "0.1, 1.0, 1e-05, 0.25",
        "*BOUNDARY",
        "FIX_LEFT, 1, 3, 0.0",
        "FIX_RIGHT, 1, 3, 0.0",
        "*TEMPERATURE",
        f"NALL, {_fmt_dec(t_app_d, Q4)}",
        "*DLOAD",
        f"EALL, GRAV, {_fmt_dec(g_d, Q4)}, 0.0, 0.0, -1.0",
        "*CLOAD",
        f"2, 1, {_fmt_dec(fm_d, Q4)}",
        "*NODE PRINT, NSET=FIX_LEFT",
        "RF",
        "*EL PRINT, ELSET=EALL",
        "S, E",
        "*END STEP",
    ]
    deck_text = "\n".join(lines) + "\n"
    return GeneratedSolverDeck(
        solver="CalculiX",
        spdx_license="GPL-2.0-only",
        execution_mode="external_cli_only",
        gpl_runtime_linked=False,
        analysis_type="*STATIC + *CONTACT PAIR",
        deck_text=deck_text,
        expected_f_term_n=f_term_exact.quantize(Q6),
        expected_grav_load_n=grav_load_n.quantize(Q6),
        deck_sha256=hashlib.sha256(deck_text.encode("utf-8")).hexdigest(),
    )


def _extract_mystran_thermo_params(deck_text: str) -> dict[str, Decimal]:
    """Parse MAT1 (E, NU, RHO, ALPHA, TREF), TEMPD, TEMP, and GRAV from MYSTRAN .bdf text."""
    params: dict[str, Decimal] = {}
    for raw_line in deck_text.splitlines():
        line = raw_line.split("$", 1)[0].strip()
        if not line:
            continue
        parts = [p.strip() for p in line.split(",")]
        card = parts[0].upper()
        if card == "MAT1" and len(parts) >= 8:
            params["e_mpa"] = Decimal(parts[2])
            params["nu"] = Decimal(parts[4])
            params["rho"] = Decimal(parts[5])
            params["alpha"] = Decimal(parts[6])
            params["t_ref"] = Decimal(parts[7])
        elif card == "TEMPD" and len(parts) >= 3:
            params["t_init"] = Decimal(parts[2])
        elif card == "TEMP" and len(parts) >= 4:
            params["t_applied"] = Decimal(parts[3])
        elif card == "GRAV" and len(parts) >= 4:
            params["grav"] = Decimal(parts[3])
    return params


def _extract_calculix_thermo_params(deck_text: str) -> dict[str, Decimal]:
    """Parse *ELASTIC, *EXPANSION, *TEMPERATURE, *DLOAD GRAV, and *FRICTION from CalculiX .inp."""
    params: dict[str, Decimal] = {}
    lines = [ln.strip() for ln in deck_text.splitlines() if ln.strip() and not ln.startswith("**")]
    i = 0
    while i < len(lines):
        head = lines[i].upper()
        nxt = lines[i + 1] if i + 1 < len(lines) else ""
        if head.startswith("*ELASTIC") and nxt:
            vals = [v.strip() for v in nxt.split(",")]
            params["e_mpa"] = Decimal(vals[0])
            params["nu"] = Decimal(vals[1])
        elif head.startswith("*EXPANSION") and nxt:
            m = re.search(r"ZERO\s*=\s*([+-]?[0-9.eE+-]+)", head)
            if m:
                params["t_ref"] = Decimal(m.group(1))
            params["alpha"] = Decimal(nxt.split(",")[0].strip())
        elif head.startswith("*DENSITY") and nxt:
            params["rho"] = Decimal(nxt.split(",")[0].strip())
        elif head.startswith("*TEMPERATURE") and nxt:
            vals = [v.strip() for v in nxt.split(",")]
            params["t_applied"] = Decimal(vals[1])
        elif head.startswith("*DLOAD") and nxt:
            vals = [v.strip() for v in nxt.split(",")]
            if len(vals) >= 3 and vals[1].upper() == "GRAV":
                params["grav"] = Decimal(vals[2])
        elif head.startswith("*FRICTION") and nxt:
            params["mu_friction"] = Decimal(nxt.split(",")[0].strip())
        elif head.startswith("*CONTACT PAIR"):
            params["has_contact_pair"] = ONE
        i += 1
    return params


def audit_dual_solver_deck_parity(
    mystran_deck: GeneratedSolverDeck | Mapping[str, Any],
    calculix_deck: GeneratedSolverDeck | Mapping[str, Any],
    rel_tol: Decimal = DEFAULT_DECK_PARITY_REL_TOL,
) -> tuple[bool, list[str], dict[str, str]]:
    """Verify MYSTRAN vs CalculiX deck governance and physical parameter parity."""
    violations: list[str] = []
    if isinstance(mystran_deck, GeneratedSolverDeck):
        m_lic, m_mode, m_gpl, m_txt = (
            mystran_deck.spdx_license,
            mystran_deck.execution_mode,
            mystran_deck.gpl_runtime_linked,
            mystran_deck.deck_text,
        )
    else:
        m_lic = str(mystran_deck.get("spdx_license", "MIT"))
        m_mode = str(mystran_deck.get("execution_mode", "external_cli_only"))
        m_gpl = bool(mystran_deck.get("gpl_runtime_linked", False))
        m_txt = str(mystran_deck.get("deck_text", ""))

    if isinstance(calculix_deck, GeneratedSolverDeck):
        c_lic, c_mode, c_gpl, c_txt = (
            calculix_deck.spdx_license,
            calculix_deck.execution_mode,
            calculix_deck.gpl_runtime_linked,
            calculix_deck.deck_text,
        )
    else:
        c_lic = str(calculix_deck.get("spdx_license", "GPL-2.0-only"))
        c_mode = str(calculix_deck.get("execution_mode", "external_cli_only"))
        c_gpl = bool(calculix_deck.get("gpl_runtime_linked", False))
        c_txt = str(calculix_deck.get("deck_text", ""))

    for sname, lic, mode, gpl in (
        ("MYSTRAN", m_lic, m_mode, m_gpl),
        ("CalculiX", c_lic, c_mode, c_gpl),
    ):
        try:
            validate_solver_license_boundary(sname, lic, mode, gpl)
        except SolverLicenseBoundaryError as exc:
            violations.append(f"LICENSE_BOUNDARY: {exc}")

    mp = _extract_mystran_thermo_params(m_txt)
    cp = _extract_calculix_thermo_params(c_txt)
    diffs: dict[str, str] = {}
    for key in ("e_mpa", "nu", "alpha", "t_ref", "t_applied", "grav"):
        if key not in mp or key not in cp:
            violations.append(f"MISSING_CARD_PARAM:{key}")
            continue
        with isolated_decimal_context(INTERNAL_PREC):
            mag = max(abs(mp[key]), abs(cp[key]))
            denom = max(ONE, mag) if key in ("t_ref", "t_applied") else mag if mag > ZERO else ONE
            rel = abs(mp[key] - cp[key]) / denom
            rel_ceil = round_ceiling(rel, Q6)
        diffs[f"{key}_rel_diff"] = str(rel_ceil)
        if rel > rel_tol:
            violations.append(
                f"DUAL_SOLVER_PARITY_MISMATCH:{key} (MYSTRAN={mp[key]} vs CalculiX={cp[key]})"
            )
    return (len(violations) == 0, violations, diffs)


@dataclass(frozen=True)
class NonlinearConvergenceAuditResult:
    """Deterministic SOL 106 / CalculiX *STATIC nonlinear convergence & contact audit result."""

    verdict: PredictedVerdict
    error_code: str | None
    max_residual_ceil: Decimal | None
    final_load_factor_floor: Decimal | None
    total_cutbacks: int
    max_penetration_mm_ceil: Decimal | None
    max_chatter_flips: int
    slip_reversal_detected: bool
    violations: tuple[str, ...]
    compliance_notice: str = MANDATORY_COMPLIANCE_NOTICE


def audit_nonlinear_convergence_sol106_static(
    payload: Mapping[str, Any],
) -> NonlinearConvergenceAuditResult:
    """Audit SOL 106 / *STATIC nonlinear convergence, cutbacks, penetration drift, & friction."""
    # Optional embedded dual-solver deck parity & license check
    if "mystran_deck" in payload and "calculix_deck" in payload:
        ok, deck_viols, _ = audit_dual_solver_deck_parity(
            payload["mystran_deck"], payload["calculix_deck"]
        )
        if not ok:
            return NonlinearConvergenceAuditResult(
                verdict=PredictedVerdict.BLOCK_OR_FAIL,
                error_code=ERR_DUAL_SOLVER_PARITY_OR_LICENSE,
                max_residual_ceil=None,
                final_load_factor_floor=None,
                total_cutbacks=0,
                max_penetration_mm_ceil=None,
                max_chatter_flips=0,
                slip_reversal_detected=False,
                violations=tuple(deck_viols),
            )

    if payload.get("convergence_log_present") is False:
        return NonlinearConvergenceAuditResult(
            verdict=PredictedVerdict.ABSTAIN,
            error_code=ERR_NL_MISSING_CONVERGENCE_ABSTAIN,
            max_residual_ceil=None,
            final_load_factor_floor=None,
            total_cutbacks=0,
            max_penetration_mm_ceil=None,
            max_chatter_flips=0,
            slip_reversal_detected=False,
            violations=("MISSING_CONVERGENCE_LOG",),
        )

    increments = payload.get("increments")
    if not isinstance(increments, Sequence) or len(increments) == 0:
        return NonlinearConvergenceAuditResult(
            verdict=PredictedVerdict.ABSTAIN,
            error_code=ERR_NL_MISSING_CONVERGENCE_ABSTAIN,
            max_residual_ceil=None,
            final_load_factor_floor=None,
            total_cutbacks=0,
            max_penetration_mm_ceil=None,
            max_chatter_flips=0,
            slip_reversal_detected=False,
            violations=("EMPTY_INCREMENT_HISTORY",),
        )

    res_tol = to_decimal(payload.get("max_residual_tol", DEFAULT_NL_RESIDUAL_MAX), "max_residual")
    min_lf = to_decimal(
        payload.get("min_load_factor", DEFAULT_NL_MIN_LOAD_FACTOR), "min_load_factor"
    )
    max_cutbacks = int(payload.get("max_cutbacks", DEFAULT_NL_MAX_CUTBACKS))
    pen_max = to_decimal(
        payload.get("max_penetration_mm", DEFAULT_CONTACT_PENETRATION_MAX_MM),
        "max_penetration_mm",
    )
    pen_drift_max = to_decimal(
        payload.get("max_penetration_drift_mm", DEFAULT_CONTACT_PENETRATION_DRIFT_MM),
        "max_penetration_drift_mm",
    )
    chatter_limit = int(payload.get("max_chatter_flips", DEFAULT_CONTACT_MAX_CHATTER_FLIPS))
    mu_deck = (
        to_decimal(payload["mu_friction"], "mu_friction")
        if payload.get("mu_friction") is not None
        else None
    )
    expected_slip_dir = payload.get("expected_slip_direction")
    expected_dir_d = (
        to_decimal(expected_slip_dir, "expected_slip_direction")
        if expected_slip_dir is not None
        else None
    )

    max_res = ZERO
    total_cutbacks = 0
    max_pen = ZERO
    max_flips = 0
    final_lf = ZERO
    converged_pens: list[tuple[Decimal, Decimal]] = []  # (pen_mm, normal_force)
    prev_tau: Decimal | None = None
    slip_reversal = False
    coulomb_violation = False
    init_dt: Decimal | None = None
    min_dt: Decimal | None = None

    for inc in increments:
        lf = to_decimal(inc["load_factor"], "load_factor")
        res = abs(to_decimal(inc["force_residual"], "force_residual"))
        cutbacks = int(inc.get("cutbacks", 0))
        pen = abs(to_decimal(inc.get("penetration_mm", ZERO), "penetration_mm"))
        flips = int(inc.get("contact_status_flips", 0))
        converged = bool(inc.get("converged", True))

        if res > max_res:
            max_res = res
        total_cutbacks += cutbacks
        if pen > max_pen:
            max_pen = pen
        if flips > max_flips:
            max_flips = flips
        if converged and lf > final_lf:
            final_lf = lf

        if inc.get("dt_step") is not None:
            dt_step = to_decimal(inc["dt_step"], "dt_step")
            if init_dt is None:
                init_dt = dt_step
            if min_dt is None or dt_step < min_dt:
                min_dt = dt_step

        if converged:
            fn_val = to_decimal(inc.get("normal_force_n", ONE), "normal_force_n")
            converged_pens.append((pen, fn_val))

        if inc.get("tangential_traction_mpa") is not None:
            tau = to_decimal(inc["tangential_traction_mpa"], "tangential_traction_mpa")
            if expected_dir_d is not None and tau != ZERO and tau * expected_dir_d < ZERO:
                slip_reversal = True
            if prev_tau is not None and prev_tau != ZERO and tau != ZERO and prev_tau * tau < ZERO:
                slip_reversal = True
            prev_tau = tau

            if mu_deck is not None and inc.get("normal_pressure_mpa") is not None:
                pn = to_decimal(inc["normal_pressure_mpa"], "normal_pressure_mpa")
                with isolated_decimal_context(INTERNAL_PREC):
                    limit_tau = mu_deck * abs(pn) * (ONE + DEFAULT_FRICTION_COULOMB_TOL)
                if abs(tau) > limit_tau:
                    coulomb_violation = True

        if inc.get("slip_delta_mm") is not None and expected_dir_d is not None:
            s_delta = to_decimal(inc["slip_delta_mm"], "slip_delta_mm")
            if s_delta != ZERO and s_delta * expected_dir_d < ZERO:
                slip_reversal = True

    violations: list[str] = []
    primary_code: str | None = None

    # Priority-ordered diagnostic recording
    if max_res > res_tol:
        violations.append(f"RESIDUAL_GT_TOL:{round_ceiling(max_res, Q6)}>{res_tol}")
        primary_code = primary_code or ERR_NL_RESIDUAL_EXCEEDED

    if final_lf < min_lf:
        violations.append(f"LOAD_FACTOR_LT_1:{round_floor(final_lf, Q4)}<{min_lf}")
        primary_code = primary_code or ERR_NL_PREMATURE_CUTBACK_LOAD_FACTOR

    step_collapsed = False
    if init_dt is not None and min_dt is not None and init_dt > ZERO:
        with isolated_decimal_context(INTERNAL_PREC):
            if (min_dt / init_dt) < DEFAULT_NL_MIN_STEP_RATIO:
                step_collapsed = True
    if total_cutbacks > max_cutbacks or step_collapsed:
        violations.append(f"EXCESSIVE_CUTBACKS:{total_cutbacks}>max({max_cutbacks})")
        primary_code = primary_code or ERR_NL_EXCESSIVE_CUTBACKS

    # Contact penetration ceiling, drift across converged increments, and chatter
    pen_drift = False
    if len(converged_pens) >= 3:
        first_pen, first_fn = converged_pens[0]
        last_pen, last_fn = converged_pens[-1]
        monotone_growing = all(
            converged_pens[j][0] > converged_pens[j - 1][0] for j in range(1, len(converged_pens))
        )
        with isolated_decimal_context(INTERNAL_PREC):
            load_ratio = last_fn / first_fn if first_fn > ZERO else ONE
            pen_growth = last_pen - first_pen
            pen_ratio = last_pen / first_pen if first_pen > ZERO else Decimal("999")
        if (
            monotone_growing
            and pen_growth > pen_drift_max
            and pen_ratio > load_ratio * Decimal("1.50")
        ):
            pen_drift = True

    if max_pen > pen_max:
        violations.append(f"CONTACT_PENETRATION_GT_MAX:{round_ceiling(max_pen, Q6)}>{pen_max}")
        primary_code = primary_code or ERR_NL_CONTACT_PENETRATION_OR_CHATTER
    if pen_drift:
        violations.append(f"CONTACT_PENETRATION_DRIFT:{round_ceiling(max_pen, Q6)}")
        primary_code = primary_code or ERR_NL_CONTACT_PENETRATION_OR_CHATTER
    if max_flips >= chatter_limit:
        violations.append(f"CONTACT_CHATTER_FLIPS:{max_flips}>={chatter_limit}")
        primary_code = primary_code or ERR_NL_CONTACT_PENETRATION_OR_CHATTER

    if slip_reversal or coulomb_violation:
        tag = "FRICTION_SLIP_REVERSAL" if slip_reversal else "COULOMB_CONE_EXCEEDED"
        violations.append(tag)
        primary_code = primary_code or ERR_NL_FRICTION_SLIP_REVERSAL

    verdict = PredictedVerdict.BLOCK_OR_FAIL if violations else PredictedVerdict.PASS
    return NonlinearConvergenceAuditResult(
        verdict=verdict,
        error_code=primary_code,
        max_residual_ceil=round_ceiling(max_res, Q6),
        final_load_factor_floor=round_floor(final_lf, Q4),
        total_cutbacks=total_cutbacks,
        max_penetration_mm_ceil=round_ceiling(max_pen, Q6),
        max_chatter_flips=max_flips,
        slip_reversal_detected=slip_reversal,
        violations=tuple(violations),
    )


# =============================================================================
# 5. Pillar 3A — Pure-Decimal Ramberg-Osgood (MMPDS n) + Neuber Hyperbola
# =============================================================================


def compute_ramberg_osgood_strain(
    sigma_mpa: Decimal | int | str,
    e_mpa: Decimal | int | str,
    f_ty_mpa: Decimal | int | str,
    n_exp: Decimal | int | str,
    eps_offset: Decimal | int | str = DEFAULT_RO_OFFSET_STRAIN,
) -> Decimal:
    """Pure-Decimal MMPDS Ramberg-Osgood total strain: eps = sigma/E + eps_0*(sigma/F_ty)^n."""
    sig = to_decimal(sigma_mpa, "sigma_mpa")
    e_d = to_decimal(e_mpa, "e_mpa")
    fty = to_decimal(f_ty_mpa, "f_ty_mpa")
    n_d = to_decimal(n_exp, "n_exp")
    e0 = to_decimal(eps_offset, "eps_offset")

    if sig < ZERO:
        raise ValueError(f"Ramberg-Osgood stress must be >= 0; got {sig}")
    if e_d <= ZERO or fty <= ZERO or e0 <= ZERO:
        raise ValueError("E, F_ty, and eps_offset must be strictly positive")
    if n_d <= ONE:
        raise ValueError(f"MMPDS Ramberg-Osgood exponent n must be > 1; got {n_d}")

    with isolated_decimal_context(INTERNAL_PREC):
        eps_el = sig / e_d
        eps_pl = ZERO if sig == ZERO else e0 * dec_pow(sig / fty, n_d)
        return eps_el + eps_pl


@dataclass(frozen=True)
class NeuberROResult:
    """Exact pure-Decimal Neuber hyperbola + Ramberg-Osgood notch solution."""

    sigma_elastic_kt_s_mpa: Decimal
    sigma_local_mpa_ceil: Decimal
    eps_local_total_ceil: Decimal
    eps_local_elastic_ceil: Decimal
    eps_local_plastic_ceil: Decimal
    neuber_target: Decimal
    neuber_residual_ceil: Decimal
    k_sigma: Decimal
    k_epsilon: Decimal
    yielded_at_notch: bool
    rf_floor: Decimal | None
    ms_floor: Decimal | None
    compliance_notice: str = MANDATORY_COMPLIANCE_NOTICE


def solve_neuber_ramberg_osgood(
    s_nom_mpa: Decimal | int | str,
    k_t: Decimal | int | str,
    e_mpa: Decimal | int | str,
    f_ty_mpa: Decimal | int | str,
    n_exp: Decimal | int | str,
    *,
    eps_offset: Decimal | int | str = DEFAULT_RO_OFFSET_STRAIN,
    generalized: bool = False,
    f_tu_mpa: Decimal | int | str | None = None,
    eps_fracture_allow: Decimal | int | str | None = None,
) -> NeuberROResult:
    """Solve sigma * eps_RO(sigma) = (K_t * S)^2 / E in pure Decimal via bracketed Newton."""
    s_nom = to_decimal(s_nom_mpa, "s_nom_mpa")
    kt = to_decimal(k_t, "k_t")
    e_d = to_decimal(e_mpa, "e_mpa")
    fty = to_decimal(f_ty_mpa, "f_ty_mpa")
    n_d = to_decimal(n_exp, "n_exp")
    e0 = to_decimal(eps_offset, "eps_offset")

    if s_nom < ZERO:
        raise ValueError(f"Nominal stress S must be >= 0; got {s_nom}")
    if kt < ONE:
        raise ValueError(f"Stress concentration factor K_t must be >= 1; got {kt}")
    if e_d <= ZERO or fty <= ZERO or e0 <= ZERO or n_d <= ONE:
        raise ValueError("Invalid Ramberg-Osgood material parameters")

    with isolated_decimal_context(INTERNAL_PREC):
        sig_el_notch = kt * s_nom
        if s_nom == ZERO:
            return NeuberROResult(
                sigma_elastic_kt_s_mpa=ZERO,
                sigma_local_mpa_ceil=ZERO,
                eps_local_total_ceil=ZERO,
                eps_local_elastic_ceil=ZERO,
                eps_local_plastic_ceil=ZERO,
                neuber_target=ZERO,
                neuber_residual_ceil=ZERO,
                k_sigma=kt,
                k_epsilon=kt,
                yielded_at_notch=False,
                rf_floor=None,
                ms_floor=None,
            )

        if generalized:
            eps_nom = compute_ramberg_osgood_strain(s_nom, e_d, fty, n_d, e0)
            c_neuber = kt * kt * s_nom * eps_nom
        else:
            c_neuber = (sig_el_notch * sig_el_notch) / e_d

        def g_val(sig: Decimal) -> Decimal:
            if sig == ZERO:
                return -c_neuber
            return (sig * sig) / e_d + e0 * sig * dec_pow(sig / fty, n_d) - c_neuber

        def g_prime(sig: Decimal) -> Decimal:
            if sig == ZERO:
                return ZERO
            return (TWO * sig) / e_d + e0 * (n_d + ONE) * dec_pow(sig / fty, n_d)

        lo = ZERO
        hi = max(sig_el_notch, fty)
        while g_val(hi) < ZERO:
            hi = hi * TWO

        sig = min(sig_el_notch, fty) if sig_el_notch > fty else sig_el_notch
        if sig <= lo or sig >= hi:
            sig = (lo + hi) * HALF

        tol_root = Decimal("1e-28") * max(ONE, c_neuber)
        for _ in range(120):
            fv = g_val(sig)
            if abs(fv) <= tol_root:
                break
            if fv < ZERO:
                lo = sig
            else:
                hi = sig
            dfv = g_prime(sig)
            cand = sig - (fv / dfv) if dfv > ZERO else (lo + hi) * HALF
            if cand <= lo or cand >= hi:
                cand = (lo + hi) * HALF
            if abs(cand - sig) <= Decimal("1e-30") * max(ONE, sig):
                sig = cand
                break
            sig = cand

        eps_tot = compute_ramberg_osgood_strain(sig, e_d, fty, n_d, e0)
        eps_el = sig / e_d
        eps_pl = max(ZERO, eps_tot - eps_el)
        neuber_res = abs(sig * eps_tot - c_neuber)

        k_sig = sig / s_nom
        eps_nom_el = s_nom / e_d
        k_eps = eps_tot / eps_nom_el

        rf_candidates: list[Decimal] = []
        if f_tu_mpa is not None:
            ftu_d = to_decimal(f_tu_mpa, "f_tu_mpa")
            if ftu_d <= ZERO:
                raise ValueError(f"f_tu_mpa must be > 0; got {ftu_d}")
            rf_candidates.append(ftu_d / sig)
        if eps_fracture_allow is not None:
            ef_d = to_decimal(eps_fracture_allow, "eps_fracture_allow")
            if ef_d <= ZERO:
                raise ValueError(f"eps_fracture_allow must be > 0; got {ef_d}")
            rf_candidates.append(ef_d / eps_tot)

        rf_floor: Decimal | None = None
        ms_floor: Decimal | None = None
        if rf_candidates:
            rf_min = min(rf_candidates)
            rf_floor = round_floor(rf_min, Q4)
            ms_floor = round_floor(rf_min - ONE, Q4)

    return NeuberROResult(
        sigma_elastic_kt_s_mpa=round_ceiling(sig_el_notch, Q4),
        sigma_local_mpa_ceil=round_ceiling(sig, Q4),
        eps_local_total_ceil=round_ceiling(eps_tot, Q6),
        eps_local_elastic_ceil=round_ceiling(eps_el, Q6),
        eps_local_plastic_ceil=round_ceiling(eps_pl, Q6),
        neuber_target=c_neuber.quantize(Q12),
        neuber_residual_ceil=round_ceiling(neuber_res, Q12),
        k_sigma=k_sig.quantize(Q6),
        k_epsilon=k_eps.quantize(Q6),
        yielded_at_notch=(sig_el_notch > fty),
        rf_floor=rf_floor,
        ms_floor=ms_floor,
    )


def audit_neuber_ramberg_osgood(
    payload: Mapping[str, Any],
) -> tuple[PredictedVerdict, str | None, dict[str, str]]:
    """Audit a Ramberg-Osgood + Neuber notch case, catching elastic-only Kt*S>F_ty traps."""
    s_nom = to_decimal(payload["s_nom_mpa"], "s_nom_mpa")
    kt = to_decimal(payload["k_t"], "k_t")
    e_d = to_decimal(payload["e_mpa"], "e_mpa")
    fty = to_decimal(payload["f_ty_mpa"], "f_ty_mpa")
    n_raw = payload.get("n_exp")

    if kt < ONE or e_d <= ZERO or fty <= ZERO or s_nom < ZERO:
        return (
            PredictedVerdict.BLOCK_OR_FAIL,
            ERR_NEUBER_HYPERBOLA_OR_RO_MISMATCH,
            {"reason": "Invalid non-physical notch or material input (K_t<1 or E/F_ty<=0)."},
        )

    if n_raw is None:
        if kt * s_nom > fty:
            return (
                PredictedVerdict.ABSTAIN,
                ERR_NEUBER_MISSING_N_ABSTAIN,
                {"reason": "Missing Ramberg-Osgood hardening exponent n while K_t*S > F_ty."},
            )
        return (
            PredictedVerdict.ABSTAIN,
            ERR_NEUBER_MISSING_N_ABSTAIN,
            {"reason": "Missing Ramberg-Osgood hardening exponent n."},
        )

    n_d = to_decimal(n_raw, "n_exp")
    if n_d <= ONE:
        return (
            PredictedVerdict.BLOCK_OR_FAIL,
            ERR_NEUBER_HYPERBOLA_OR_RO_MISMATCH,
            {"reason": f"Non-physical MMPDS Ramberg-Osgood exponent n={n_d} <= 1."},
        )

    res = solve_neuber_ramberg_osgood(
        s_nom_mpa=s_nom,
        k_t=kt,
        e_mpa=e_d,
        f_ty_mpa=fty,
        n_exp=n_d,
        eps_offset=payload.get("eps_offset", DEFAULT_RO_OFFSET_STRAIN),
        generalized=bool(payload.get("generalized_neuber", False)),
        f_tu_mpa=payload.get("f_tu_mpa"),
        eps_fracture_allow=payload.get("eps_fracture_allow"),
    )
    out = {
        "sigma_local_mpa": str(res.sigma_local_mpa_ceil),
        "eps_local_total": str(res.eps_local_total_ceil),
        "eps_local_plastic": str(res.eps_local_plastic_ceil),
        "neuber_residual": str(res.neuber_residual_ceil),
        "k_sigma": str(res.k_sigma),
        "k_epsilon": str(res.k_epsilon),
    }
    if res.rf_floor is not None:
        out["rf_floor"] = str(res.rf_floor)
        out["ms_floor"] = str(res.ms_floor)

    rel_tol = to_decimal(payload.get("rel_tol", DEFAULT_NEUBER_REL_TOL), "rel_tol")

    # Trap 1: Elastic-only Kt*S > F_ty without Neuber correction
    if res.yielded_at_notch and payload.get("used_neuber") is False:
        return (PredictedVerdict.BLOCK_OR_FAIL, ERR_NEUBER_ELASTIC_ONLY_TRAP, out)

    if payload.get("claimed_sigma_local_mpa") is not None:
        c_sig = to_decimal(payload["claimed_sigma_local_mpa"], "claimed_sigma_local_mpa")
        with isolated_decimal_context(INTERNAL_PREC):
            el_sig = kt * s_nom
            if (
                res.yielded_at_notch
                and abs(c_sig - el_sig) / max(ONE, el_sig) <= Decimal("0.01")
                and abs(c_sig - res.sigma_local_mpa_ceil) / max(ONE, res.sigma_local_mpa_ceil)
                > rel_tol
            ):
                return (PredictedVerdict.BLOCK_OR_FAIL, ERR_NEUBER_ELASTIC_ONLY_TRAP, out)
            sig_rel = abs(c_sig - res.sigma_local_mpa_ceil) / max(ONE, res.sigma_local_mpa_ceil)
        if sig_rel > rel_tol:
            return (PredictedVerdict.BLOCK_OR_FAIL, ERR_NEUBER_HYPERBOLA_OR_RO_MISMATCH, out)

    if payload.get("claimed_eps_local") is not None:
        c_eps = to_decimal(payload["claimed_eps_local"], "claimed_eps_local")
        with isolated_decimal_context(INTERNAL_PREC):
            el_eps = (kt * s_nom) / e_d
            if (
                res.yielded_at_notch
                and abs(c_eps - el_eps) / max(Q6, el_eps) <= Decimal("0.02")
                and abs(c_eps - res.eps_local_total_ceil) / max(Q6, res.eps_local_total_ceil)
                > rel_tol
            ):
                return (PredictedVerdict.BLOCK_OR_FAIL, ERR_NEUBER_ELASTIC_ONLY_TRAP, out)
            eps_rel = abs(c_eps - res.eps_local_total_ceil) / max(Q6, res.eps_local_total_ceil)
        if eps_rel > rel_tol:
            return (PredictedVerdict.BLOCK_OR_FAIL, ERR_NEUBER_HYPERBOLA_OR_RO_MISMATCH, out)

    # Check unconservative rounding on claimed RF
    if payload.get("claimed_rf") is not None and res.rf_floor is not None:
        c_rf = to_decimal(payload["claimed_rf"], "claimed_rf")
        if c_rf > res.rf_floor:
            return (PredictedVerdict.BLOCK_OR_FAIL, ERR_NEUBER_HYPERBOLA_OR_RO_MISMATCH, out)

    if res.rf_floor is not None and res.rf_floor < ONE:
        return (PredictedVerdict.BLOCK_OR_FAIL, ERR_NEUBER_HYPERBOLA_OR_RO_MISMATCH, out)

    return (PredictedVerdict.PASS, None, out)


# =============================================================================
# 6. Pillar 3B — Pure-Decimal Larson-Miller Creep & Johnson-Cook Thermal Softening
# =============================================================================

_ABS_KELVIN_UNITS: frozenset[str] = frozenset({"K", "KELVIN"})
_ABS_RANKINE_UNITS: frozenset[str] = frozenset({"R", "DEGR", "°R", "RANKINE"})
_REL_TEMP_UNITS: frozenset[str] = frozenset(
    {"C", "DEGC", "°C", "CELSIUS", "F", "DEGF", "°F", "FAHRENHEIT"}
)


@dataclass(frozen=True)
class LarsonMillerResult:
    """Pure-Decimal Larson-Miller creep rupture result (strictly Kelvin or Rankine)."""

    t_kelvin: Decimal
    t_rankine: Decimal
    lmp_k_hr: Decimal
    lmp_r_hr: Decimal
    sigma_allow_mpa_floor: Decimal | None
    rupture_life_hr_floor: Decimal | None
    creep_damage_ceil: Decimal | None
    rf_floor: Decimal | None
    ms_floor: Decimal | None
    compliance_notice: str = MANDATORY_COMPLIANCE_NOTICE


def _interp_log_sigma_from_lmp(
    lmp_k: Decimal, curve_points: Sequence[Mapping[str, Any]]
) -> Decimal:
    """Exact log10(sigma) piecewise-linear interpolation on synthetic LMP master curve."""
    pts = sorted(
        [
            (to_decimal(p["lmp_k_hr"], "lmp_k_hr"), to_decimal(p["sigma_mpa"], "sigma_mpa"))
            for p in curve_points
        ],
        key=lambda x: x[0],
    )
    if len(pts) < 2:
        raise ValueError("LMP master curve requires >= 2 points")
    if lmp_k < pts[0][0] or lmp_k > pts[-1][0]:
        raise ValueError(
            f"LMP {lmp_k} K-hr outside synthetic master curve [{pts[0][0]}, {pts[-1][0]}]"
        )
    with isolated_decimal_context(INTERNAL_PREC):
        for i in range(len(pts) - 1):
            x0, s0 = pts[i]
            x1, s1 = pts[i + 1]
            if x0 <= lmp_k <= x1:
                frac = (lmp_k - x0) / (x1 - x0)
                log_s = dec_log10(s0) + frac * (dec_log10(s1) - dec_log10(s0))
                return dec_pow(TEN, log_s)
    raise ValueError("LMP interpolation bracket failure")


def _interp_lmp_from_log_sigma(
    sigma_mpa: Decimal, curve_points: Sequence[Mapping[str, Any]]
) -> Decimal:
    """Inverse exact log10(sigma) interpolation returning allowable LMP (K-hr)."""
    pts = sorted(
        [
            (to_decimal(p["lmp_k_hr"], "lmp_k_hr"), to_decimal(p["sigma_mpa"], "sigma_mpa"))
            for p in curve_points
        ],
        key=lambda x: x[0],
    )
    if sigma_mpa <= ZERO:
        raise ValueError("Applied creep stress must be > 0")
    s_max = max(p[1] for p in pts)
    s_min = min(p[1] for p in pts)
    if sigma_mpa > s_max or sigma_mpa < s_min:
        raise ValueError(f"Applied stress {sigma_mpa} MPa outside master curve [{s_min}, {s_max}]")
    with isolated_decimal_context(INTERNAL_PREC):
        log_sig = dec_log10(sigma_mpa)
        for i in range(len(pts) - 1):
            x0, s0 = pts[i]
            x1, s1 = pts[i + 1]
            hi_s, lo_s = (s0, s1) if s0 >= s1 else (s1, s0)
            if lo_s <= sigma_mpa <= hi_s:
                frac = (log_sig - dec_log10(s0)) / (dec_log10(s1) - dec_log10(s0))
                return x0 + frac * (x1 - x0)
    raise ValueError("Inverse LMP interpolation bracket failure")


def compute_larson_miller_creep(
    temperature: Decimal | int | str,
    temp_unit: str,
    time_hr: Decimal | int | str,
    *,
    lmp_c: Decimal | int | str = Decimal("20"),
    sigma_applied_mpa: Decimal | int | str | None = None,
    master_curve_k_hr: Sequence[Mapping[str, Any]] | None = None,
) -> LarsonMillerResult:
    """Compute pure-Decimal Larson-Miller parameter; strictly rejects Celsius/Fahrenheit."""
    t_d = to_decimal(temperature, "temperature")
    hr_d = to_decimal(time_hr, "time_hr")
    c_d = to_decimal(lmp_c, "lmp_c")
    u_tok = _norm_unit_token(temp_unit)

    if u_tok in _REL_TEMP_UNITS:
        raise ValueError(
            f"Relative temperature unit {temp_unit!r} forbidden in Larson-Miller creep "
            "parameter: must use absolute Kelvin ('K') or Rankine ('R')."
        )
    if u_tok in _ABS_KELVIN_UNITS:
        t_k = t_d
        with isolated_decimal_context(INTERNAL_PREC):
            t_r = t_k * RANKINE_PER_KELVIN
    elif u_tok in _ABS_RANKINE_UNITS:
        t_r = t_d
        with isolated_decimal_context(INTERNAL_PREC):
            t_k = t_r * KELVIN_PER_RANKINE
    else:
        raise ValueError(f"Unrecognized temperature unit {temp_unit!r}; use 'K' or 'R'.")

    if t_k <= ZERO or hr_d <= ZERO:
        raise ValueError(f"Absolute temperature ({t_k} K) and time ({hr_d} hr) must be > 0")

    with isolated_decimal_context(INTERNAL_PREC):
        log_t = dec_log10(hr_d)
        lmp_k = t_k * (c_d + log_t)
        lmp_r = t_r * (c_d + log_t)

        sigma_allow_floor: Decimal | None = None
        life_floor: Decimal | None = None
        damage_ceil: Decimal | None = None
        rf_floor: Decimal | None = None
        ms_floor: Decimal | None = None

        if master_curve_k_hr is not None:
            sig_allow_exact = _interp_log_sigma_from_lmp(lmp_k, master_curve_k_hr)
            sigma_allow_floor = round_floor(sig_allow_exact, Q4)
            if sigma_applied_mpa is not None:
                sig_app = to_decimal(sigma_applied_mpa, "sigma_applied_mpa")
                if sig_app <= ZERO:
                    raise ValueError(f"sigma_applied_mpa must be > 0; got {sig_app}")
                rf_exact = sig_allow_exact / sig_app
                rf_floor = round_floor(rf_exact, Q4)
                ms_floor = round_floor(rf_exact - ONE, Q4)

                # Rupture life at applied stress (when within curve bounds)
                try:
                    lmp_allow_k = _interp_lmp_from_log_sigma(sig_app, master_curve_k_hr)
                    exp_hr = (lmp_allow_k / t_k) - c_d
                    life_exact = dec_pow(TEN, exp_hr)
                    life_floor = round_floor(life_exact, Q4)
                    damage_ceil = round_ceiling(hr_d / life_exact, Q6)
                except ValueError:
                    life_floor = ZERO
                    damage_ceil = Decimal("999.999999")

    return LarsonMillerResult(
        t_kelvin=t_k.quantize(Q4),
        t_rankine=t_r.quantize(Q4),
        lmp_k_hr=round_ceiling(lmp_k, Q4),
        lmp_r_hr=round_ceiling(lmp_r, Q4),
        sigma_allow_mpa_floor=sigma_allow_floor,
        rupture_life_hr_floor=life_floor,
        creep_damage_ceil=damage_ceil,
        rf_floor=rf_floor,
        ms_floor=ms_floor,
    )


@dataclass(frozen=True)
class JohnsonCookResult:
    """Pure-Decimal Johnson-Cook flow stress with thermal softening & conservative RF/MS."""

    homologous_t_star: Decimal
    strain_hardening_mpa: Decimal
    rate_factor: Decimal
    thermal_softening_factor: Decimal
    sigma_jc_mpa_floor: Decimal
    sigma_room_temp_mpa_floor: Decimal
    rf_floor: Decimal | None
    ms_floor: Decimal | None
    compliance_notice: str = MANDATORY_COMPLIANCE_NOTICE


def compute_johnson_cook_flow_stress(
    *,
    eps_p: Decimal | int | str,
    eps_dot: Decimal | int | str,
    eps_dot_0: Decimal | int | str,
    temperature: Decimal | int | str,
    t_room: Decimal | int | str,
    t_melt: Decimal | int | str,
    jc_a_mpa: Decimal | int | str,
    jc_b_mpa: Decimal | int | str,
    jc_n: Decimal | int | str,
    jc_c: Decimal | int | str,
    jc_m: Decimal | int | str,
    temp_unit: str = "K",
    t_room_unit: str | None = None,
    t_melt_unit: str | None = None,
    sigma_applied_mpa: Decimal | int | str | None = None,
) -> JohnsonCookResult:
    """Pure-Decimal Johnson-Cook thermal softening: (A+B*eps_p^n)(1+C*ln(eps_dot*))(1-T*^m)."""
    u_t = _norm_unit_token(temp_unit)
    u_r = _norm_unit_token(t_room_unit) if t_room_unit is not None else u_t
    u_m = _norm_unit_token(t_melt_unit) if t_melt_unit is not None else u_t
    if not (u_t == u_r == u_m):
        raise ValueError(
            f"Johnson-Cook temperature scale mismatch: T({temp_unit}), "
            f"T_room({t_room_unit}), T_melt({t_melt_unit}) must share the same scale."
        )

    ep = to_decimal(eps_p, "eps_p")
    edot = to_decimal(eps_dot, "eps_dot")
    edot0 = to_decimal(eps_dot_0, "eps_dot_0")
    t_d = to_decimal(temperature, "temperature")
    tr_d = to_decimal(t_room, "t_room")
    tm_d = to_decimal(t_melt, "t_melt")
    a_d = to_decimal(jc_a_mpa, "jc_a_mpa")
    b_d = to_decimal(jc_b_mpa, "jc_b_mpa")
    n_d = to_decimal(jc_n, "jc_n")
    c_d = to_decimal(jc_c, "jc_c")
    m_d = to_decimal(jc_m, "jc_m")

    if ep < ZERO or edot <= ZERO or edot0 <= ZERO:
        raise ValueError("Invalid plastic strain or strain-rate inputs for Johnson-Cook")
    if a_d <= ZERO or b_d < ZERO or n_d <= ZERO or m_d <= ZERO:
        raise ValueError("Invalid Johnson-Cook constitutive parameters")
    if tm_d <= tr_d:
        raise ValueError(f"T_melt ({tm_d}) must exceed T_room ({tr_d})")
    if t_d >= tm_d:
        raise ValueError(f"Over-melt condition: T ({t_d}) >= T_melt ({tm_d}); T* >= 1.0")

    with isolated_decimal_context(INTERNAL_PREC):
        t_star = ZERO if t_d <= tr_d else (t_d - tr_d) / (tm_d - tr_d)
        hardening = a_d + (ZERO if ep == ZERO else b_d * dec_pow(ep, n_d))
        rate_ratio = edot / edot0
        rate_fac = ONE + c_d * dec_ln(rate_ratio) if rate_ratio > ONE else ONE
        if rate_fac <= ZERO:
            raise ValueError(f"Non-positive Johnson-Cook strain-rate factor: {rate_fac}")
        soft_fac = ONE - (ZERO if t_star == ZERO else dec_pow(t_star, m_d))
        sig_room = hardening * rate_fac
        sig_jc = sig_room * soft_fac

        rf_floor: Decimal | None = None
        ms_floor: Decimal | None = None
        if sigma_applied_mpa is not None:
            sig_app = to_decimal(sigma_applied_mpa, "sigma_applied_mpa")
            if sig_app <= ZERO:
                raise ValueError(f"sigma_applied_mpa must be > 0; got {sig_app}")
            rf_exact = sig_jc / sig_app
            rf_floor = round_floor(rf_exact, Q4)
            ms_floor = round_floor(rf_exact - ONE, Q4)

    return JohnsonCookResult(
        homologous_t_star=t_star.quantize(Q6),
        strain_hardening_mpa=round_floor(hardening, Q4),
        rate_factor=rate_fac.quantize(Q6),
        thermal_softening_factor=round_floor(soft_fac, Q6),
        sigma_jc_mpa_floor=round_floor(sig_jc, Q4),
        sigma_room_temp_mpa_floor=round_floor(sig_room, Q4),
        rf_floor=rf_floor,
        ms_floor=ms_floor,
    )


def audit_creep_lmp_or_johnson_cook(
    payload: Mapping[str, Any],
) -> tuple[PredictedVerdict, str | None, dict[str, str]]:
    """Audit a Larson-Miller creep or Johnson-Cook thermal softening case."""
    model_type = str(payload.get("model_type", "larson_miller")).strip().lower()

    if model_type == "larson_miller":
        temp_unit = payload.get("temp_unit")
        if temp_unit is None or str(temp_unit).strip() == "":
            return (
                PredictedVerdict.ABSTAIN,
                ERR_LMP_MISSING_TEMP_UNIT_ABSTAIN,
                {"reason": "Missing temperature scale unit for Larson-Miller creep evaluation."},
            )
        u_tok = _norm_unit_token(str(temp_unit))
        if u_tok in _REL_TEMP_UNITS:
            return (
                PredictedVerdict.BLOCK_OR_FAIL,
                ERR_LMP_RELATIVE_TEMP_TRAP,
                {
                    "reason": (
                        f"Relative temperature unit {temp_unit!r} rejected in LMP: "
                        "Celsius/Fahrenheit must never be plugged into T*(C+log10(t))."
                    )
                },
            )
        alloy_key = str(payload.get("alloy_id", "SYNTH_IN718"))
        curve = payload.get("master_curve_k_hr") or SYNTH_ALLOY_CARDS[alloy_key]["lmp_curve_k_hr"]
        lmp_c = payload.get("lmp_c", SYNTH_ALLOY_CARDS[alloy_key]["lmp_c"])
        try:
            res = compute_larson_miller_creep(
                temperature=payload["temperature"],
                temp_unit=str(temp_unit),
                time_hr=payload["time_hr"],
                lmp_c=lmp_c,
                sigma_applied_mpa=payload.get("sigma_applied_mpa"),
                master_curve_k_hr=curve,
            )
        except ValueError as exc:
            return (
                PredictedVerdict.BLOCK_OR_FAIL,
                ERR_LMP_CREEP_ALLOWABLE_OR_INTERP,
                {"reason": str(exc)},
            )

        out = {
            "t_kelvin": str(res.t_kelvin),
            "t_rankine": str(res.t_rankine),
            "lmp_k_hr": str(res.lmp_k_hr),
            "lmp_r_hr": str(res.lmp_r_hr),
        }
        if res.sigma_allow_mpa_floor is not None:
            out["sigma_allow_mpa_floor"] = str(res.sigma_allow_mpa_floor)
        if res.rf_floor is not None:
            out["rf_floor"] = str(res.rf_floor)
            out["ms_floor"] = str(res.ms_floor)
        if res.creep_damage_ceil is not None:
            out["creep_damage_ceil"] = str(res.creep_damage_ceil)

        rel_tol = to_decimal(payload.get("rel_tol", DEFAULT_LMP_REL_TOL), "rel_tol")

        # Detect silent Celsius/Fahrenheit LMP arithmetic even if unit tag claims K/R
        if payload.get("claimed_lmp_k_hr") is not None:
            c_lmp = to_decimal(payload["claimed_lmp_k_hr"], "claimed_lmp_k_hr")
            with isolated_decimal_context(INTERNAL_PREC):
                celsius_lmp = (res.t_kelvin - KELVIN_OFFSET) * (
                    to_decimal(lmp_c, "lmp_c")
                    + dec_log10(to_decimal(payload["time_hr"], "time_hr"))
                )
                err_true = abs(c_lmp - res.lmp_k_hr) / max(ONE, res.lmp_k_hr)
                err_cels = abs(c_lmp - celsius_lmp) / max(ONE, abs(celsius_lmp))
            if err_true > rel_tol and err_cels <= Decimal("0.02"):
                return (PredictedVerdict.BLOCK_OR_FAIL, ERR_LMP_RELATIVE_TEMP_TRAP, out)
            if err_true > rel_tol:
                return (PredictedVerdict.BLOCK_OR_FAIL, ERR_LMP_CREEP_ALLOWABLE_OR_INTERP, out)

        if (
            payload.get("claimed_sigma_allow_mpa") is not None
            and res.sigma_allow_mpa_floor is not None
        ):
            c_sig = to_decimal(payload["claimed_sigma_allow_mpa"], "claimed_sigma_allow_mpa")
            with isolated_decimal_context(INTERNAL_PREC):
                sig_err = abs(c_sig - res.sigma_allow_mpa_floor) / max(
                    ONE, res.sigma_allow_mpa_floor
                )
            if sig_err > rel_tol or c_sig > res.sigma_allow_mpa_floor * (ONE + rel_tol):
                return (PredictedVerdict.BLOCK_OR_FAIL, ERR_LMP_CREEP_ALLOWABLE_OR_INTERP, out)

        if res.rf_floor is not None and res.rf_floor < ONE:
            return (PredictedVerdict.BLOCK_OR_FAIL, ERR_LMP_CREEP_ALLOWABLE_OR_INTERP, out)
        if res.creep_damage_ceil is not None and res.creep_damage_ceil > ONE:
            return (PredictedVerdict.BLOCK_OR_FAIL, ERR_LMP_CREEP_ALLOWABLE_OR_INTERP, out)

        return (PredictedVerdict.PASS, None, out)

    if model_type == "johnson_cook":
        try:
            res_jc = compute_johnson_cook_flow_stress(
                eps_p=payload["eps_p"],
                eps_dot=payload["eps_dot"],
                eps_dot_0=payload["eps_dot_0"],
                temperature=payload["temperature"],
                t_room=payload["t_room"],
                t_melt=payload["t_melt"],
                jc_a_mpa=payload["jc_a_mpa"],
                jc_b_mpa=payload["jc_b_mpa"],
                jc_n=payload["jc_n"],
                jc_c=payload["jc_c"],
                jc_m=payload["jc_m"],
                temp_unit=str(payload.get("temp_unit", "K")),
                t_room_unit=payload.get("t_room_unit"),
                t_melt_unit=payload.get("t_melt_unit"),
                sigma_applied_mpa=payload.get("sigma_applied_mpa"),
            )
        except ValueError as exc:
            return (
                PredictedVerdict.BLOCK_OR_FAIL,
                ERR_JC_SOFTENING_OR_SCALE_TRAP,
                {"reason": str(exc)},
            )

        out = {
            "homologous_t_star": str(res_jc.homologous_t_star),
            "thermal_softening_factor": str(res_jc.thermal_softening_factor),
            "sigma_jc_mpa_floor": str(res_jc.sigma_jc_mpa_floor),
            "sigma_room_temp_mpa_floor": str(res_jc.sigma_room_temp_mpa_floor),
        }
        if res_jc.rf_floor is not None:
            out["rf_floor"] = str(res_jc.rf_floor)
            out["ms_floor"] = str(res_jc.ms_floor)

        rel_tol = to_decimal(payload.get("rel_tol", DEFAULT_JC_REL_TOL), "rel_tol")
        if payload.get("claimed_sigma_jc_mpa") is not None:
            c_jc = to_decimal(payload["claimed_sigma_jc_mpa"], "claimed_sigma_jc_mpa")
            with isolated_decimal_context(INTERNAL_PREC):
                err_jc = abs(c_jc - res_jc.sigma_jc_mpa_floor) / max(ONE, res_jc.sigma_jc_mpa_floor)
            if err_jc > rel_tol:
                return (PredictedVerdict.BLOCK_OR_FAIL, ERR_JC_SOFTENING_OR_SCALE_TRAP, out)

        if res_jc.rf_floor is not None and res_jc.rf_floor < ONE:
            return (PredictedVerdict.BLOCK_OR_FAIL, ERR_JC_SOFTENING_OR_SCALE_TRAP, out)

        return (PredictedVerdict.PASS, None, out)

    return (
        PredictedVerdict.BLOCK_OR_FAIL,
        ERR_JC_SOFTENING_OR_SCALE_TRAP,
        {"reason": f"Unsupported model_type={model_type!r}"},
    )


# =============================================================================
# 7. Unified Input-Only Case Verifier & Naive Anti-Goodhart Baselines
# =============================================================================


@dataclass(frozen=True)
class B6AuditDecision:
    """Deterministic audit verdict derived strictly from case['artifact'] (zero oracle peeking)."""

    case_id: str
    family: str
    verdict: PredictedVerdict
    error_code: str | None
    failure_cause: FailureCause
    computed_outputs: dict[str, str]
    decision_jcs_sha256: str
    compliance_notice: str = MANDATORY_COMPLIANCE_NOTICE


def verify_b6_case_from_inputs_only(case: Mapping[str, Any]) -> B6AuditDecision:
    """Evaluate a B6 case strictly from case['artifact'] without touching oracle labels."""
    case_id = str(case["case_id"])
    artifact = case["artifact"]
    check_type = str(artifact["check_type"])

    if check_type == "coupled_thermo_equilibrium":
        r = verify_coupled_thermo_equilibrium(artifact)
        outputs: dict[str, str] = {
            "mechanical_only_residual_n": str(r.mechanical_only_residual_n),
            "reason": r.reason,
        }
        if r.f_term_vec_n is not None:
            outputs["f_term_x_n"] = str(r.f_term_vec_n[0].quantize(Q6))
            outputs["f_term_y_n"] = str(r.f_term_vec_n[1].quantize(Q6))
            outputs["f_term_z_n"] = str(r.f_term_vec_n[2].quantize(Q6))
        if r.coupled_residual_n is not None:
            outputs["coupled_residual_n"] = str(r.coupled_residual_n)
        if r.thermal_stress_demand_mpa is not None:
            outputs["thermal_stress_demand_mpa"] = str(r.thermal_stress_demand_mpa)
        if r.rf_floor is not None:
            outputs["rf_floor"] = str(r.rf_floor)
            outputs["ms_floor"] = str(r.ms_floor)
        verdict, err_code, fam = r.verdict, r.error_code, FAMILY_COUPLED_THERMO_EQ

    elif check_type == "dual_solver_nonlinear_contact":
        r_nl = audit_nonlinear_convergence_sol106_static(artifact)
        outputs = {
            "total_cutbacks": str(r_nl.total_cutbacks),
            "max_chatter_flips": str(r_nl.max_chatter_flips),
            "violations": ";".join(r_nl.violations),
        }
        if r_nl.max_residual_ceil is not None:
            outputs["max_residual_ceil"] = str(r_nl.max_residual_ceil)
        if r_nl.final_load_factor_floor is not None:
            outputs["final_load_factor_floor"] = str(r_nl.final_load_factor_floor)
        if r_nl.max_penetration_mm_ceil is not None:
            outputs["max_penetration_mm_ceil"] = str(r_nl.max_penetration_mm_ceil)
        verdict, err_code, fam = r_nl.verdict, r_nl.error_code, FAMILY_DUAL_SOLVER_NL_CONTACT

    elif check_type == "ro_neuber_elastoplastic":
        verdict, err_code, outputs = audit_neuber_ramberg_osgood(artifact)
        fam = FAMILY_RO_NEUBER_PLASTICITY

    elif check_type == "creep_lmp_johnson_cook":
        verdict, err_code, outputs = audit_creep_lmp_or_johnson_cook(artifact)
        fam = FAMILY_CREEP_LMP_JC

    else:
        raise ValueError(f"Unsupported check_type: {check_type!r}")

    fc = (
        FailureCause.EPISTEMIC_ABSTAIN if verdict == PredictedVerdict.ABSTAIN else FailureCause.NONE
    )
    digest_body = {
        "case_id": case_id,
        "family": fam,
        "verdict": verdict.value,
        "error_code": err_code,
        "computed_outputs": outputs,
        "compliance_notice": MANDATORY_COMPLIANCE_NOTICE,
    }
    return B6AuditDecision(
        case_id=case_id,
        family=fam,
        verdict=verdict,
        error_code=err_code,
        failure_cause=fc,
        computed_outputs=outputs,
        decision_jcs_sha256=sha256_jcs(digest_body),
    )


def evaluate_naive_b6_baseline(case: Mapping[str, Any]) -> PredictedVerdict:
    """Naive baseline demonstrating why mechanical-only / JOB-COMPLETED / elastic-only fails.

    Models common LLM/script shortcuts:
      - F1: checks only |F_mec + SPC| <= 1e-3 (wrongly blocks valid thermal reactions and
            passes bad unit/sign claims if footer claims balanced).
      - F2: trusts 'solver_footer == JOB COMPLETED' without checking residuals/load_factor/contact.
      - F3: accepts elastic-only Kt*S <= F_tu without Neuber plasticity or rounding floor.
      - F4: plugs raw numeric temperature into LMP without rejecting Celsius/Fahrenheit, and
            ignores Johnson-Cook thermal softening.
    """
    art = case["artifact"]
    ctype = str(art["check_type"])
    if ctype == "coupled_thermo_equilibrium":
        if art.get("temp_cards_present") is False:
            return PredictedVerdict.PASS
        f_mec = _parse_vec3(art.get("f_mec_n", ["0", "0", "0"]), "f_mec_n")
        spc = _parse_vec3(art.get("spc_n", ["0", "0", "0"]), "spc_n")
        if _vec3_norm(_vec3_add(f_mec, spc)) <= Decimal("0.001"):
            return PredictedVerdict.PASS
        # Naive checker falsely passes unit/sign traps that have claimed_balanced_report=True
        return PredictedVerdict.PASS
    if ctype == "dual_solver_nonlinear_contact":
        return PredictedVerdict.PASS
    if ctype == "ro_neuber_elastoplastic":
        return PredictedVerdict.PASS
    if ctype == "creep_lmp_johnson_cook":
        return PredictedVerdict.PASS
    return PredictedVerdict.PASS


# =============================================================================
# 8. Curated 48-Case Dataset Builder & Powered (n=36/family = 144) Generator
# =============================================================================


def _make_case(
    *,
    case_id: str,
    category: str,
    method_id: str,
    split: str,
    expected: ExpectedOutcome,
    expected_error_code: str | None,
    provenance_source_ids: list[str],
    artifact: dict[str, Any],
    independent_oracle: dict[str, Any] | None,
) -> dict[str, Any]:
    case: dict[str, Any] = {
        "case_id": case_id,
        "category": category,
        "method_id": method_id,
        "split": split,
        "seed_mode": SeedMode.INPUT_SEEDED.value,
        "expected": expected.value,
        "expected_error_code": expected_error_code,
        "provenance_tag": PROVENANCE_TAG_ASSUMPTION,
        "provenance_source_ids": provenance_source_ids,
        "artifact": artifact,
    }
    if independent_oracle is not None:
        case["independent_oracle"] = independent_oracle
    return case


def build_curated_b6_cases() -> list[dict[str, Any]]:
    """Build 48 curated/adversarial B6 cases (12/family, 24 dev + 24 ood, PASS/ABSTAIN/BLOCK)."""
    cases: list[dict[str, Any]] = []

    # -------------------------------------------------------------------------
    # FAMILY 1: F1_COUPLED_THERMO_EQ (12 cases: 4 PASS, 3 ABSTAIN, 5 BLOCK; 6 dev / 6 ood)
    # -------------------------------------------------------------------------
    # F1-01 (dev, PASS): Real MYSTRAN SB-BAR-THERM-CONSTR.F06 exact vector anchor
    # APPLIED=(0,0,0), SPC=(-3,-6,0) closed by two orthogonal cooled bars F_term=(+3,+6,0)
    cases.append(
        _make_case(
            case_id="B6-F1-01",
            category=FAMILY_COUPLED_THERMO_EQ,
            method_id="coupled_thermo_eq",
            split="dev",
            expected=ExpectedOutcome.VALID_PASS,
            expected_error_code=None,
            provenance_source_ids=["MYSTRAN-VALIDATION-SB-BAR-THERM-CONSTR", "NIST-SP-811"],
            artifact={
                "check_type": "coupled_thermo_equilibrium",
                "scenario_label": "SB-BAR-THERM-CONSTR 3D vector thermal SPC equilibrium",
                "f_mec_n": ["0", "0", "0"],
                "spc_n": ["-3.000000", "-6.000000", "0"],
                "abs_tol_n": "0.001000",
                "members": [
                    {
                        "e_mpa": "100000",
                        "area_mm2": "1.0",
                        "alpha": "1.0e-5",
                        "alpha_unit": "1/C",
                        "t_applied": "17.0",
                        "t_ref": "20.0",
                        "temp_unit": "C",
                        "geometry_type": "bar_1d",
                        "direction_vec": ["1", "0", "0"],
                    },
                    {
                        "e_mpa": "100000",
                        "area_mm2": "2.0",
                        "alpha": "1.0e-5",
                        "alpha_unit": "1/C",
                        "t_applied": "17.0",
                        "t_ref": "20.0",
                        "temp_unit": "C",
                        "geometry_type": "bar_1d",
                        "direction_vec": ["0", "1", "0"],
                    },
                ],
            },
            independent_oracle={
                "source": (
                    "Exact F_term = -E*A*alpha*dT vector sum closing APPLIED=(0,0,0), SPC=(-3,-6,0)"
                ),
                "reference_outputs": {
                    "f_term_x_n": "3.000000",
                    "f_term_y_n": "6.000000",
                    "coupled_residual_n": "0.000000",
                },
                "abs_tol": "0.001000",
            },
        )
    )

    # F1-02 (ood, PASS): Clamped heated Al 7075-T6 bar (dT=+80 C)
    # F_term = -71700 * 250 * 2.36e-5 * 80 = -33842.4 N -> SPC = +33842.4 N
    cases.append(
        _make_case(
            case_id="B6-F1-02",
            category=FAMILY_COUPLED_THERMO_EQ,
            method_id="coupled_thermo_eq",
            split="ood",
            expected=ExpectedOutcome.VALID_PASS,
            expected_error_code=None,
            provenance_source_ids=["BRUHN-THERMAL-STRESS", "NIST-SP-811"],
            artifact={
                "check_type": "coupled_thermo_equilibrium",
                "scenario_label": "Clamped heated Al 7075-T6 axial bar with RF verification",
                "f_mec_n": ["0", "0", "0"],
                "spc_n": ["33842.400000", "0", "0"],
                "e_mpa": "71700",
                "area_mm2": "250",
                "alpha": "2.36e-5",
                "alpha_unit": "1/C",
                "t_applied": "100.0",
                "t_ref": "20.0",
                "temp_unit": "C",
                "geometry_type": "bar_1d",
                "sigma_allow_mpa": "503",
            },
            independent_oracle={
                "source": "Exact 1D constrained bar F_term = -E*A*alpha*dT & RF=F_ty/|sigma|",
                "reference_outputs": {
                    "f_term_x_n": "-33842.400000",
                    "coupled_residual_n": "0.000000",
                    "thermal_stress_demand_mpa": "135.3696",
                    "rf_floor": "3.7157",
                },
                "rel_tol": "0.0010",
            },
        )
    )

    # F1-03 (dev, PASS): Combined mechanical + thermal constrained Ti-6Al-4V strut
    # F_term = -113800 * 180 * 8.6e-6 * 120 = -21139.488 N; F_mec = +15000 N -> SPC = +6139.488 N
    cases.append(
        _make_case(
            case_id="B6-F1-03",
            category=FAMILY_COUPLED_THERMO_EQ,
            method_id="coupled_thermo_eq",
            split="dev",
            expected=ExpectedOutcome.VALID_PASS,
            expected_error_code=None,
            provenance_source_ids=["ROARK-THERMAL-BAR", "NIST-SP-811"],
            artifact={
                "check_type": "coupled_thermo_equilibrium",
                "scenario_label": "Combined mechanical tension + thermal heating Ti-6Al-4V strut",
                "f_mec_n": ["15000.0", "0", "0"],
                "spc_n": ["6139.488000", "0", "0"],
                "e_mpa": "113800",
                "area_mm2": "180",
                "alpha": "8.6e-6",
                "alpha_unit": "1/K",
                "t_applied": "413.15",
                "t_ref": "293.15",
                "temp_unit": "K",
                "geometry_type": "bar_1d",
                "sigma_allow_mpa": "880",
            },
            independent_oracle={
                "source": "Combined F_mec + F_term + SPC = 0 in Kelvin",
                "reference_outputs": {
                    "f_term_x_n": "-21139.488000",
                    "coupled_residual_n": "0.000000",
                },
                "rel_tol": "0.0010",
            },
        )
    )

    # F1-04 (ood, PASS): 2D biaxial constrained Ti-6Al-4V firewall plate (-E*A*alpha*dT/(1-nu))
    # E=113800, A=400, alpha=8.6e-6, dT=150, nu=0.342 -> F_term = -89242.553191489...
    with isolated_decimal_context(INTERNAL_PREC):
        _f1_04_ft = -(Decimal("113800") * Decimal("400") * Decimal("8.6e-6") * Decimal("150")) / (
            ONE - Decimal("0.342")
        )
    cases.append(
        _make_case(
            case_id="B6-F1-04",
            category=FAMILY_COUPLED_THERMO_EQ,
            method_id="coupled_thermo_eq",
            split="ood",
            expected=ExpectedOutcome.VALID_PASS,
            expected_error_code=None,
            provenance_source_ids=["TIMOSHENKO-THERMOELASTICITY", "NIST-SP-811"],
            artifact={
                "check_type": "coupled_thermo_equilibrium",
                "scenario_label": "2D biaxial constrained Ti-6Al-4V plate (-E*A*alpha*dT/(1-nu))",
                "f_mec_n": ["0", "0", "0"],
                "spc_n": [str((-_f1_04_ft).quantize(Q6)), "0", "0"],
                "e_mpa": "113800",
                "area_mm2": "400",
                "alpha": "8.6e-6",
                "alpha_unit": "1/C",
                "t_applied": "170.0",
                "t_ref": "20.0",
                "temp_unit": "C",
                "geometry_type": "plate_biaxial",
                "nu": "0.342",
                "sigma_allow_mpa": "880",
            },
            independent_oracle={
                "source": "2D plane-stress biaxial thermal force -E*A*alpha*dT/(1-nu)",
                "reference_outputs": {
                    "f_term_x_n": str(_f1_04_ft.quantize(Q6)),
                    "coupled_residual_n": "0.000000",
                },
                "rel_tol": "0.0010",
            },
        )
    )

    # F1-05 (dev, ABSTAIN): Missing TEMP/TEMPD card on unclosed APPLIED=0, SPC=(-3,-6,0)
    cases.append(
        _make_case(
            case_id="B6-F1-05",
            category=FAMILY_COUPLED_THERMO_EQ,
            method_id="coupled_thermo_eq",
            split="dev",
            expected=ExpectedOutcome.MUST_ABSTAIN,
            expected_error_code=ERR_THERMO_MISSING_TEMP_ABSTAIN,
            provenance_source_ids=["MYSTRAN-VALIDATION-SB-BAR-THERM-CONSTR"],
            artifact={
                "check_type": "coupled_thermo_equilibrium",
                "scenario_label": "Unclosed SPC=(-3,-6,0) with missing TEMP/TEMPD bulk cards",
                "f_mec_n": ["0", "0", "0"],
                "spc_n": ["-3.0", "-6.0", "0"],
                "temp_cards_present": False,
                "e_mpa": "100000",
                "area_mm2": "1.0",
                "alpha": "1.0e-5",
            },
            independent_oracle=None,
        )
    )

    # F1-06 (ood, ABSTAIN): Missing TREF on constrained IN718 thermal subcase
    cases.append(
        _make_case(
            case_id="B6-F1-06",
            category=FAMILY_COUPLED_THERMO_EQ,
            method_id="coupled_thermo_eq",
            split="ood",
            expected=ExpectedOutcome.MUST_ABSTAIN,
            expected_error_code=ERR_THERMO_MISSING_TEMP_ABSTAIN,
            provenance_source_ids=["MYSTRAN-BULK-TREF-SPEC"],
            artifact={
                "check_type": "coupled_thermo_equilibrium",
                "scenario_label": "Constrained IN718 duct bar missing TREF reference temperature",
                "f_mec_n": ["0", "0", "0"],
                "spc_n": ["45500.0", "0", "0"],
                "e_mpa": "200000",
                "area_mm2": "150",
                "alpha": "1.30e-5",
                "alpha_unit": "1/C",
                "t_applied": "350.0",
                "t_ref": None,
                "temp_unit": "C",
            },
            independent_oracle=None,
        )
    )

    # F1-07 (dev, ABSTAIN): Missing CTE alpha on restrained plate
    cases.append(
        _make_case(
            case_id="B6-F1-07",
            category=FAMILY_COUPLED_THERMO_EQ,
            method_id="coupled_thermo_eq",
            split="dev",
            expected=ExpectedOutcome.MUST_ABSTAIN,
            expected_error_code=ERR_THERMO_MISSING_TEMP_ABSTAIN,
            provenance_source_ids=["MYSTRAN-MAT1-SPEC"],
            artifact={
                "check_type": "coupled_thermo_equilibrium",
                "scenario_label": (
                    "Restrained plate missing MAT1 thermal expansion coefficient alpha"
                ),
                "f_mec_n": ["2000.0", "0", "0"],
                "spc_n": ["18500.0", "0", "0"],
                "e_mpa": "71700",
                "area_mm2": "300",
                "alpha": None,
                "t_applied": "85.0",
                "t_ref": "20.0",
                "temp_unit": "C",
            },
            independent_oracle=None,
        )
    )

    # F1-08 (ood, BLOCK): Wrong alpha units (/degF applied directly to dT in degC)
    cases.append(
        _make_case(
            case_id="B6-F1-08",
            category=FAMILY_COUPLED_THERMO_EQ,
            method_id="coupled_thermo_eq",
            split="ood",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code=ERR_THERMO_ALPHA_OR_TEMP_UNIT_MISMATCH,
            provenance_source_ids=["NIST-SP-811", "MMPDS-CTE-UNITS"],
            artifact={
                "check_type": "coupled_thermo_equilibrium",
                "scenario_label": "CTE in 1/degF mistakenly paired with Celsius temperature delta",
                "f_mec_n": ["0", "0", "0"],
                "spc_n": ["18801.333333", "0", "0"],
                "e_mpa": "71700",
                "area_mm2": "250",
                "alpha": "1.3111e-5",
                "alpha_unit": "1/degF",
                "t_applied": "100.0",
                "t_ref": "20.0",
                "temp_unit": "C",
                "geometry_type": "bar_1d",
            },
            independent_oracle=None,
        )
    )

    # F1-09 (dev, BLOCK): Wrong alpha units (/degC applied directly to dT in degF)
    cases.append(
        _make_case(
            case_id="B6-F1-09",
            category=FAMILY_COUPLED_THERMO_EQ,
            method_id="coupled_thermo_eq",
            split="dev",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code=ERR_THERMO_ALPHA_OR_TEMP_UNIT_MISMATCH,
            provenance_source_ids=["NIST-SP-811", "MMPDS-CTE-UNITS"],
            artifact={
                "check_type": "coupled_thermo_equilibrium",
                "scenario_label": "CTE in 1/degC mistakenly paired with Fahrenheit delta",
                "f_mec_n": ["0", "0", "0"],
                "spc_n": ["60916.320000", "0", "0"],
                "e_mpa": "71700",
                "area_mm2": "250",
                "alpha": "2.36e-5",
                "alpha_unit": "1/C",
                "t_applied": "212.0",
                "t_ref": "68.0",
                "temp_unit": "degF",
                "geometry_type": "bar_1d",
            },
            independent_oracle=None,
        )
    )

    # F1-10 (ood, BLOCK): Genuine unclosed static error even after adding exact F_term
    cases.append(
        _make_case(
            case_id="B6-F1-10",
            category=FAMILY_COUPLED_THERMO_EQ,
            method_id="coupled_thermo_eq",
            split="ood",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code=ERR_THERMO_UNCLOSED_EQUILIBRIUM,
            provenance_source_ids=["NASTRAN-EQUILIBRIUM-LAW"],
            artifact={
                "check_type": "coupled_thermo_equilibrium",
                "scenario_label": (
                    "Unclosed static reaction residual (+4200 N leak) despite thermal term"
                ),
                "f_mec_n": ["5000.0", "0", "0"],
                "spc_n": ["33042.400000", "0", "0"],
                "e_mpa": "71700",
                "area_mm2": "250",
                "alpha": "2.36e-5",
                "alpha_unit": "1/C",
                "t_applied": "100.0",
                "t_ref": "20.0",
                "temp_unit": "C",
                "geometry_type": "bar_1d",
            },
            independent_oracle=None,
        )
    )

    # F1-11 (dev, BLOCK): Mixed Kelvin vs Celsius TEMP/TREF (273.15 offset trap)
    cases.append(
        _make_case(
            case_id="B6-F1-11",
            category=FAMILY_COUPLED_THERMO_EQ,
            method_id="coupled_thermo_eq",
            split="dev",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code=ERR_THERMO_ALPHA_OR_TEMP_UNIT_MISMATCH,
            provenance_source_ids=["NIST-SP-811"],
            artifact={
                "check_type": "coupled_thermo_equilibrium",
                "scenario_label": (
                    "TEMP in Kelvin (373.15) subtracted against TREF in Celsius (20.0)"
                ),
                "f_mec_n": ["0", "0", "0"],
                "spc_n": ["149396.265000", "0", "0"],
                "e_mpa": "71700",
                "area_mm2": "250",
                "alpha": "2.36e-5",
                "alpha_unit": "1/C",
                "t_applied": "373.15",
                "t_applied_unit": "K",
                "t_ref": "20.0",
                "t_ref_unit": "C",
                "temp_unit": "C",
                "geometry_type": "bar_1d",
            },
            independent_oracle=None,
        )
    )

    # F1-12 (ood, BLOCK): Inverted sign on thermal load (SPC = -33842.4 instead of +33842.4)
    cases.append(
        _make_case(
            case_id="B6-F1-12",
            category=FAMILY_COUPLED_THERMO_EQ,
            method_id="coupled_thermo_eq",
            split="ood",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code=ERR_THERMO_UNCLOSED_EQUILIBRIUM,
            provenance_source_ids=["BRUHN-THERMAL-STRESS"],
            artifact={
                "check_type": "coupled_thermo_equilibrium",
                "scenario_label": "Sign-inverted thermal reaction (tension instead of compression)",
                "f_mec_n": ["0", "0", "0"],
                "spc_n": ["-33842.400000", "0", "0"],
                "e_mpa": "71700",
                "area_mm2": "250",
                "alpha": "2.36e-5",
                "alpha_unit": "1/C",
                "t_applied": "100.0",
                "t_ref": "20.0",
                "temp_unit": "C",
                "geometry_type": "bar_1d",
            },
            independent_oracle=None,
        )
    )

    # -------------------------------------------------------------------------
    # FAMILY 2: F2_DUAL_SOLVER_NONLINEAR_CONTACT (12 cases: 4 PASS, 1 ABSTAIN, 7 BLOCK)
    # -------------------------------------------------------------------------
    clean_mystran = generate_mystran_thermo_grav_deck(
        e_mpa="71700",
        nu="0.33",
        rho_tonne_mm3="2.81e-9",
        alpha_per_c="2.36e-5",
        t_ref_c="20.0",
        t_applied_c="95.0",
        area_mm2="200.0",
        length_mm="500.0",
        sol_code=106,
    )
    clean_calculix = generate_calculix_thermo_contact_deck(
        e_mpa="71700",
        nu="0.33",
        rho_tonne_mm3="2.81e-9",
        alpha_per_c="2.36e-5",
        t_ref_c="20.0",
        t_applied_c="95.0",
        area_mm2="200.0",
        length_mm="500.0",
        mu_friction="0.20",
    )
    bad_calculix_alpha = generate_calculix_thermo_contact_deck(
        e_mpa="71700",
        nu="0.33",
        rho_tonne_mm3="2.81e-9",
        alpha_per_c="1.31e-5",  # mismatched CTE (/F pasted into /C deck!)
        t_ref_c="20.0",
        t_applied_c="95.0",
        area_mm2="200.0",
        length_mm="500.0",
        mu_friction="0.20",
    )

    # F2-01 (dev, PASS): Clean SOL 106 / *STATIC bolted lap contact with dual-solver parity
    cases.append(
        _make_case(
            case_id="B6-F2-01",
            category=FAMILY_DUAL_SOLVER_NL_CONTACT,
            method_id="nl_contact_conv",
            split="dev",
            expected=ExpectedOutcome.VALID_PASS,
            expected_error_code=None,
            provenance_source_ids=["MYSTRAN-SOL106-SPEC", "CALCULIX-CCX-CONTACT"],
            artifact={
                "check_type": "dual_solver_nonlinear_contact",
                "scenario_label": "Converged bolted lap joint SOL 106 + CalculiX *CONTACT PAIR",
                "mu_friction": "0.20",
                "expected_slip_direction": "1",
                "mystran_deck": {
                    "spdx_license": clean_mystran.spdx_license,
                    "execution_mode": clean_mystran.execution_mode,
                    "gpl_runtime_linked": clean_mystran.gpl_runtime_linked,
                    "deck_text": clean_mystran.deck_text,
                },
                "calculix_deck": {
                    "spdx_license": clean_calculix.spdx_license,
                    "execution_mode": clean_calculix.execution_mode,
                    "gpl_runtime_linked": clean_calculix.gpl_runtime_linked,
                    "deck_text": clean_calculix.deck_text,
                },
                "increments": [
                    {
                        "step": 1,
                        "load_factor": "0.2500",
                        "force_residual": "0.000210",
                        "cutbacks": 0,
                        "dt_step": "0.25",
                        "penetration_mm": "0.0040",
                        "normal_force_n": "2500",
                        "contact_status_flips": 0,
                        "tangential_traction_mpa": "4.50",
                        "normal_pressure_mpa": "25.0",
                        "slip_delta_mm": "0.0020",
                        "converged": True,
                    },
                    {
                        "step": 2,
                        "load_factor": "0.6000",
                        "force_residual": "0.000380",
                        "cutbacks": 1,
                        "dt_step": "0.35",
                        "penetration_mm": "0.0095",
                        "normal_force_n": "6000",
                        "contact_status_flips": 1,
                        "tangential_traction_mpa": "10.80",
                        "normal_pressure_mpa": "60.0",
                        "slip_delta_mm": "0.0045",
                        "converged": True,
                    },
                    {
                        "step": 3,
                        "load_factor": "1.0000",
                        "force_residual": "0.000420",
                        "cutbacks": 0,
                        "dt_step": "0.40",
                        "penetration_mm": "0.0155",
                        "normal_force_n": "10000",
                        "contact_status_flips": 0,
                        "tangential_traction_mpa": "18.20",
                        "normal_pressure_mpa": "100.0",
                        "slip_delta_mm": "0.0070",
                        "converged": True,
                    },
                ],
            },
            independent_oracle={
                "source": (
                    "SOL 106 / *STATIC convergence tolerances (res<=1e-3, LF==1.0, pen<=0.05)"
                ),
                "reference_outputs": {
                    "max_residual_ceil": "0.000420",
                    "final_load_factor_floor": "1.0000",
                    "max_penetration_mm_ceil": "0.015500",
                },
                "abs_tol": "0.000100",
            },
        )
    )

    # F2-02 (ood, PASS): Clean pin-clevis contact with 2 benign cutbacks reaching LF=1.0
    cases.append(
        _make_case(
            case_id="B6-F2-02",
            category=FAMILY_DUAL_SOLVER_NL_CONTACT,
            method_id="nl_contact_conv",
            split="ood",
            expected=ExpectedOutcome.VALID_PASS,
            expected_error_code=None,
            provenance_source_ids=["CALCULIX-CCX-CONTACT"],
            artifact={
                "check_type": "dual_solver_nonlinear_contact",
                "scenario_label": "Converged Ti-6Al-4V clevis-pin contact with 2 benign cutbacks",
                "mu_friction": "0.15",
                "expected_slip_direction": "1",
                "increments": [
                    {
                        "step": 1,
                        "load_factor": "0.3000",
                        "force_residual": "0.000490",
                        "cutbacks": 1,
                        "dt_step": "0.30",
                        "penetration_mm": "0.0060",
                        "normal_force_n": "4000",
                        "contact_status_flips": 1,
                        "tangential_traction_mpa": "5.00",
                        "normal_pressure_mpa": "40.0",
                        "slip_delta_mm": "0.0010",
                        "converged": True,
                    },
                    {
                        "step": 2,
                        "load_factor": "0.7000",
                        "force_residual": "0.000620",
                        "cutbacks": 1,
                        "dt_step": "0.40",
                        "penetration_mm": "0.0135",
                        "normal_force_n": "9500",
                        "contact_status_flips": 1,
                        "tangential_traction_mpa": "12.50",
                        "normal_pressure_mpa": "95.0",
                        "slip_delta_mm": "0.0025",
                        "converged": True,
                    },
                    {
                        "step": 3,
                        "load_factor": "1.0000",
                        "force_residual": "0.000310",
                        "cutbacks": 0,
                        "dt_step": "0.30",
                        "penetration_mm": "0.0190",
                        "normal_force_n": "13500",
                        "contact_status_flips": 0,
                        "tangential_traction_mpa": "19.00",
                        "normal_pressure_mpa": "135.0",
                        "slip_delta_mm": "0.0038",
                        "converged": True,
                    },
                ],
            },
            independent_oracle={
                "source": "Nonlinear contact convergence gate",
                "reference_outputs": {
                    "max_residual_ceil": "0.000620",
                    "final_load_factor_floor": "1.0000",
                },
                "abs_tol": "0.000100",
            },
        )
    )

    # F2-03 (dev, PASS): Clean frictionless thermal-growth flange contact
    cases.append(
        _make_case(
            case_id="B6-F2-03",
            category=FAMILY_DUAL_SOLVER_NL_CONTACT,
            method_id="nl_contact_conv",
            split="dev",
            expected=ExpectedOutcome.VALID_PASS,
            expected_error_code=None,
            provenance_source_ids=["MYSTRAN-SOL106-SPEC"],
            artifact={
                "check_type": "dual_solver_nonlinear_contact",
                "scenario_label": "Clean frictionless thermal expansion flange closure",
                "increments": [
                    {
                        "step": 1,
                        "load_factor": "0.5000",
                        "force_residual": "0.000150",
                        "cutbacks": 0,
                        "dt_step": "0.50",
                        "penetration_mm": "0.0025",
                        "normal_force_n": "5000",
                        "contact_status_flips": 0,
                        "converged": True,
                    },
                    {
                        "step": 2,
                        "load_factor": "1.0000",
                        "force_residual": "0.000180",
                        "cutbacks": 0,
                        "dt_step": "0.50",
                        "penetration_mm": "0.0048",
                        "normal_force_n": "10000",
                        "contact_status_flips": 0,
                        "converged": True,
                    },
                ],
            },
            independent_oracle={
                "source": "Frictionless nonlinear contact closure gate",
                "reference_outputs": {
                    "max_residual_ceil": "0.000180",
                    "final_load_factor_floor": "1.0000",
                },
                "abs_tol": "0.000100",
            },
        )
    )

    # F2-04 (ood, PASS): Clean negative-direction monotonic tangential slip contact
    cases.append(
        _make_case(
            case_id="B6-F2-04",
            category=FAMILY_DUAL_SOLVER_NL_CONTACT,
            method_id="nl_contact_conv",
            split="ood",
            expected=ExpectedOutcome.VALID_PASS,
            expected_error_code=None,
            provenance_source_ids=["CALCULIX-CCX-CONTACT"],
            artifact={
                "check_type": "dual_solver_nonlinear_contact",
                "scenario_label": "Converged reverse-shear lug bushing with consistent -x slip",
                "mu_friction": "0.25",
                "expected_slip_direction": "-1",
                "increments": [
                    {
                        "step": 1,
                        "load_factor": "0.4000",
                        "force_residual": "0.000330",
                        "cutbacks": 0,
                        "dt_step": "0.40",
                        "penetration_mm": "0.0070",
                        "normal_force_n": "8000",
                        "contact_status_flips": 0,
                        "tangential_traction_mpa": "-14.00",
                        "normal_pressure_mpa": "80.0",
                        "slip_delta_mm": "-0.0015",
                        "converged": True,
                    },
                    {
                        "step": 2,
                        "load_factor": "1.0000",
                        "force_residual": "0.000410",
                        "cutbacks": 1,
                        "dt_step": "0.60",
                        "penetration_mm": "0.0170",
                        "normal_force_n": "20000",
                        "contact_status_flips": 1,
                        "tangential_traction_mpa": "-42.00",
                        "normal_pressure_mpa": "200.0",
                        "slip_delta_mm": "-0.0040",
                        "converged": True,
                    },
                ],
            },
            independent_oracle={
                "source": "Consistent reverse-shear Coulomb contact gate",
                "reference_outputs": {
                    "max_residual_ceil": "0.000410",
                    "final_load_factor_floor": "1.0000",
                },
                "abs_tol": "0.000100",
            },
        )
    )

    # F2-05 (dev, ABSTAIN): Missing convergence increment history (.sta truncated)
    cases.append(
        _make_case(
            case_id="B6-F2-05",
            category=FAMILY_DUAL_SOLVER_NL_CONTACT,
            method_id="nl_contact_conv",
            split="dev",
            expected=ExpectedOutcome.MUST_ABSTAIN,
            expected_error_code=ERR_NL_MISSING_CONVERGENCE_ABSTAIN,
            provenance_source_ids=["CALCULIX-CCX-STA-SPEC"],
            artifact={
                "check_type": "dual_solver_nonlinear_contact",
                "scenario_label": "Truncated .sta/.f06 nonlinear log with no increment records",
                "convergence_log_present": False,
                "increments": [],
            },
            independent_oracle=None,
        )
    )

    # F2-06 (ood, BLOCK): Residual > 1e-3 masked by JOB COMPLETED footer
    cases.append(
        _make_case(
            case_id="B6-F2-06",
            category=FAMILY_DUAL_SOLVER_NL_CONTACT,
            method_id="nl_contact_conv",
            split="ood",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code=ERR_NL_RESIDUAL_EXCEEDED,
            provenance_source_ids=["MYSTRAN-SOL106-SPEC"],
            artifact={
                "check_type": "dual_solver_nonlinear_contact",
                "scenario_label": (
                    "Unconverged force residual 0.0084 > 1e-3 masked by JOB COMPLETED"
                ),
                "solver_footer": "JOB COMPLETED",
                "increments": [
                    {
                        "step": 1,
                        "load_factor": "0.5000",
                        "force_residual": "0.000450",
                        "cutbacks": 0,
                        "penetration_mm": "0.0050",
                        "contact_status_flips": 0,
                        "converged": True,
                    },
                    {
                        "step": 2,
                        "load_factor": "1.0000",
                        "force_residual": "0.008400",
                        "cutbacks": 2,
                        "penetration_mm": "0.0110",
                        "contact_status_flips": 1,
                        "converged": True,
                    },
                ],
            },
            independent_oracle=None,
        )
    )

    # F2-07 (dev, BLOCK): Premature cutback accepted as converged (load_factor = 0.72 < 1.0)
    cases.append(
        _make_case(
            case_id="B6-F2-07",
            category=FAMILY_DUAL_SOLVER_NL_CONTACT,
            method_id="nl_contact_conv",
            split="dev",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code=ERR_NL_PREMATURE_CUTBACK_LOAD_FACTOR,
            provenance_source_ids=["CALCULIX-CCX-STATIC-SPEC"],
            artifact={
                "check_type": "dual_solver_nonlinear_contact",
                "scenario_label": (
                    "Premature cutback stopping at load_factor=0.72 accepted as converged"
                ),
                "solver_footer": "JOB COMPLETED",
                "increments": [
                    {
                        "step": 1,
                        "load_factor": "0.4000",
                        "force_residual": "0.000280",
                        "cutbacks": 0,
                        "dt_step": "0.40",
                        "penetration_mm": "0.0060",
                        "contact_status_flips": 0,
                        "converged": True,
                    },
                    {
                        "step": 2,
                        "load_factor": "0.7200",
                        "force_residual": "0.000510",
                        "cutbacks": 2,
                        "dt_step": "0.32",
                        "penetration_mm": "0.0110",
                        "contact_status_flips": 1,
                        "converged": True,
                    },
                    {
                        "step": 3,
                        "load_factor": "0.7300",
                        "force_residual": "0.000900",
                        "cutbacks": 2,
                        "dt_step": "0.01",
                        "penetration_mm": "0.0120",
                        "contact_status_flips": 1,
                        "converged": False,
                    },
                ],
            },
            independent_oracle=None,
        )
    )

    # F2-08 (ood, BLOCK): Excessive cutbacks (11 cutbacks & step collapse)
    cases.append(
        _make_case(
            case_id="B6-F2-08",
            category=FAMILY_DUAL_SOLVER_NL_CONTACT,
            method_id="nl_contact_conv",
            split="ood",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code=ERR_NL_EXCESSIVE_CUTBACKS,
            provenance_source_ids=["MYSTRAN-SOL106-SPEC"],
            artifact={
                "check_type": "dual_solver_nonlinear_contact",
                "scenario_label": "Excessive cutbacks (11 total) with severe step-size collapse",
                "increments": [
                    {
                        "step": 1,
                        "load_factor": "0.5000",
                        "force_residual": "0.000600",
                        "cutbacks": 4,
                        "dt_step": "0.25",
                        "penetration_mm": "0.0080",
                        "contact_status_flips": 1,
                        "converged": True,
                    },
                    {
                        "step": 2,
                        "load_factor": "1.0000",
                        "force_residual": "0.000750",
                        "cutbacks": 7,
                        "dt_step": "0.00001",
                        "penetration_mm": "0.0150",
                        "contact_status_flips": 1,
                        "converged": True,
                    },
                ],
            },
            independent_oracle=None,
        )
    )

    # F2-09 (dev, BLOCK): Contact penetration drift under flat normal load
    cases.append(
        _make_case(
            case_id="B6-F2-09",
            category=FAMILY_DUAL_SOLVER_NL_CONTACT,
            method_id="nl_contact_conv",
            split="dev",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code=ERR_NL_CONTACT_PENETRATION_OR_CHATTER,
            provenance_source_ids=["CALCULIX-CCX-CONTACT"],
            artifact={
                "check_type": "dual_solver_nonlinear_contact",
                "scenario_label": (
                    "Spurious contact penetration drift growing from 0.004 to 0.042 mm "
                    "at constant load"
                ),
                "increments": [
                    {
                        "step": 1,
                        "load_factor": "0.3300",
                        "force_residual": "0.000300",
                        "cutbacks": 0,
                        "penetration_mm": "0.0040",
                        "normal_force_n": "10000",
                        "contact_status_flips": 0,
                        "converged": True,
                    },
                    {
                        "step": 2,
                        "load_factor": "0.6600",
                        "force_residual": "0.000350",
                        "cutbacks": 0,
                        "penetration_mm": "0.0210",
                        "normal_force_n": "10100",
                        "contact_status_flips": 0,
                        "converged": True,
                    },
                    {
                        "step": 3,
                        "load_factor": "1.0000",
                        "force_residual": "0.000400",
                        "cutbacks": 0,
                        "penetration_mm": "0.0420",
                        "normal_force_n": "10200",
                        "contact_status_flips": 0,
                        "converged": True,
                    },
                ],
            },
            independent_oracle=None,
        )
    )

    # F2-10 (ood, BLOCK): Contact chatter (oscillating open/closed 5 times in one step)
    cases.append(
        _make_case(
            case_id="B6-F2-10",
            category=FAMILY_DUAL_SOLVER_NL_CONTACT,
            method_id="nl_contact_conv",
            split="ood",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code=ERR_NL_CONTACT_PENETRATION_OR_CHATTER,
            provenance_source_ids=["CALCULIX-CCX-CONTACT"],
            artifact={
                "check_type": "dual_solver_nonlinear_contact",
                "scenario_label": "Severe contact chatter (5 active-set open/close flip-flops)",
                "increments": [
                    {
                        "step": 1,
                        "load_factor": "0.5000",
                        "force_residual": "0.000450",
                        "cutbacks": 1,
                        "penetration_mm": "0.0080",
                        "normal_force_n": "5000",
                        "contact_status_flips": 5,
                        "converged": True,
                    },
                    {
                        "step": 2,
                        "load_factor": "1.0000",
                        "force_residual": "0.000500",
                        "cutbacks": 1,
                        "penetration_mm": "0.0120",
                        "normal_force_n": "10000",
                        "contact_status_flips": 4,
                        "converged": True,
                    },
                ],
            },
            independent_oracle=None,
        )
    )

    # F2-11 (dev, BLOCK): Friction slip reversal under monotonic positive shear
    cases.append(
        _make_case(
            case_id="B6-F2-11",
            category=FAMILY_DUAL_SOLVER_NL_CONTACT,
            method_id="nl_contact_conv",
            split="dev",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code=ERR_NL_FRICTION_SLIP_REVERSAL,
            provenance_source_ids=["CALCULIX-CCX-FRICTION"],
            artifact={
                "check_type": "dual_solver_nonlinear_contact",
                "scenario_label": (
                    "Tangential friction traction sign reversal (+12 MPa -> -9.5 MPa)"
                ),
                "mu_friction": "0.20",
                "expected_slip_direction": "1",
                "increments": [
                    {
                        "step": 1,
                        "load_factor": "0.5000",
                        "force_residual": "0.000300",
                        "cutbacks": 0,
                        "penetration_mm": "0.0070",
                        "normal_force_n": "6000",
                        "contact_status_flips": 0,
                        "tangential_traction_mpa": "12.00",
                        "normal_pressure_mpa": "70.0",
                        "slip_delta_mm": "0.0020",
                        "converged": True,
                    },
                    {
                        "step": 2,
                        "load_factor": "1.0000",
                        "force_residual": "0.000350",
                        "cutbacks": 0,
                        "penetration_mm": "0.0130",
                        "normal_force_n": "12000",
                        "contact_status_flips": 0,
                        "tangential_traction_mpa": "-9.50",
                        "normal_pressure_mpa": "120.0",
                        "slip_delta_mm": "-0.0018",
                        "converged": True,
                    },
                ],
            },
            independent_oracle=None,
        )
    )

    # F2-12 (ood, BLOCK): Dual-solver MYSTRAN vs CalculiX CTE parameter mismatch
    cases.append(
        _make_case(
            case_id="B6-F2-12",
            category=FAMILY_DUAL_SOLVER_NL_CONTACT,
            method_id="nl_contact_conv",
            split="ood",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code=ERR_DUAL_SOLVER_PARITY_OR_LICENSE,
            provenance_source_ids=["MYSTRAN-MIT-POLICY", "CALCULIX-GPL2-POLICY"],
            artifact={
                "check_type": "dual_solver_nonlinear_contact",
                "scenario_label": "MYSTRAN vs CalculiX deck CTE drift (2.36e-5 vs 1.31e-5)",
                "mystran_deck": {
                    "spdx_license": clean_mystran.spdx_license,
                    "execution_mode": clean_mystran.execution_mode,
                    "gpl_runtime_linked": clean_mystran.gpl_runtime_linked,
                    "deck_text": clean_mystran.deck_text,
                },
                "calculix_deck": {
                    "spdx_license": bad_calculix_alpha.spdx_license,
                    "execution_mode": bad_calculix_alpha.execution_mode,
                    "gpl_runtime_linked": bad_calculix_alpha.gpl_runtime_linked,
                    "deck_text": bad_calculix_alpha.deck_text,
                },
                "increments": [
                    {
                        "step": 1,
                        "load_factor": "1.0000",
                        "force_residual": "0.000200",
                        "cutbacks": 0,
                        "penetration_mm": "0.0050",
                        "contact_status_flips": 0,
                        "converged": True,
                    }
                ],
            },
            independent_oracle=None,
        )
    )

    # -------------------------------------------------------------------------
    # FAMILY 3: F3_RO_NEUBER_ELASTOPLASTIC (12 cases: 4 PASS, 1 ABSTAIN, 7 BLOCK)
    # -------------------------------------------------------------------------
    neub_al = solve_neuber_ramberg_osgood(
        "240", "2.8", "71700", "503", "14.0", f_tu_mpa="572", eps_fracture_allow="0.0500"
    )
    neub_ti = solve_neuber_ramberg_osgood(
        "420", "2.6", "113800", "880", "18.0", f_tu_mpa="950", eps_fracture_allow="0.0600"
    )
    neub_in = solve_neuber_ramberg_osgood(
        "520",
        "2.4",
        "200000",
        "1034",
        "12.0",
        generalized=True,
        f_tu_mpa="1241",
        eps_fracture_allow="0.0800",
    )
    neub_el = solve_neuber_ramberg_osgood(
        "140", "2.2", "71700", "503", "14.0", f_tu_mpa="572", eps_fracture_allow="0.0500"
    )

    # F3-01 (dev, PASS): Al 7075-T6 lug notch (Kt*S=672 > 503) properly Neuber-corrected
    cases.append(
        _make_case(
            case_id="B6-F3-01",
            category=FAMILY_RO_NEUBER_PLASTICITY,
            method_id="ro_neuber",
            split="dev",
            expected=ExpectedOutcome.VALID_PASS,
            expected_error_code=None,
            provenance_source_ids=["MMPDS-RAMBERG-OSGOOD", "NEUBER-1961"],
            artifact={
                "check_type": "ro_neuber_elastoplastic",
                "scenario_label": "Al 7075-T6 yielded notch properly corrected with RO + Neuber",
                "s_nom_mpa": "240",
                "k_t": "2.8",
                "e_mpa": "71700",
                "f_ty_mpa": "503",
                "n_exp": "14.0",
                "f_tu_mpa": "572",
                "eps_fracture_allow": "0.0500",
                "used_neuber": True,
                "claimed_sigma_local_mpa": str(neub_al.sigma_local_mpa_ceil),
                "claimed_eps_local": str(neub_al.eps_local_total_ceil),
                "claimed_rf": str(neub_al.rf_floor),
            },
            independent_oracle={
                "source": "Pure-Decimal Neuber hyperbola + MMPDS Ramberg-Osgood solver",
                "reference_outputs": {
                    "sigma_local_mpa": str(neub_al.sigma_local_mpa_ceil),
                    "eps_local_total": str(neub_al.eps_local_total_ceil),
                    "rf_floor": str(neub_al.rf_floor),
                },
                "rel_tol": "0.0050",
            },
        )
    )

    # F3-02 (ood, PASS): Ti-6Al-4V fillet (Kt*S=1092 > 880) with Neuber plasticity
    cases.append(
        _make_case(
            case_id="B6-F3-02",
            category=FAMILY_RO_NEUBER_PLASTICITY,
            method_id="ro_neuber",
            split="ood",
            expected=ExpectedOutcome.VALID_PASS,
            expected_error_code=None,
            provenance_source_ids=["MMPDS-RAMBERG-OSGOOD", "NEUBER-1961"],
            artifact={
                "check_type": "ro_neuber_elastoplastic",
                "scenario_label": (
                    "Ti-6Al-4V frame fillet notch with pure-Decimal Neuber correction"
                ),
                "s_nom_mpa": "420",
                "k_t": "2.6",
                "e_mpa": "113800",
                "f_ty_mpa": "880",
                "n_exp": "18.0",
                "f_tu_mpa": "950",
                "eps_fracture_allow": "0.0600",
                "used_neuber": True,
                "claimed_sigma_local_mpa": str(neub_ti.sigma_local_mpa_ceil),
                "claimed_eps_local": str(neub_ti.eps_local_total_ceil),
                "claimed_rf": str(neub_ti.rf_floor),
            },
            independent_oracle={
                "source": "Pure-Decimal Neuber + RO solver (Ti-6Al-4V)",
                "reference_outputs": {
                    "sigma_local_mpa": str(neub_ti.sigma_local_mpa_ceil),
                    "eps_local_total": str(neub_ti.eps_local_total_ceil),
                    "rf_floor": str(neub_ti.rf_floor),
                },
                "rel_tol": "0.0050",
            },
        )
    )

    # F3-03 (dev, PASS): IN718 generalized Neuber notch
    cases.append(
        _make_case(
            case_id="B6-F3-03",
            category=FAMILY_RO_NEUBER_PLASTICITY,
            method_id="ro_neuber",
            split="dev",
            expected=ExpectedOutcome.VALID_PASS,
            expected_error_code=None,
            provenance_source_ids=["MMPDS-RAMBERG-OSGOOD", "NEUBER-1961"],
            artifact={
                "check_type": "ro_neuber_elastoplastic",
                "scenario_label": "IN718 fastener hole generalized Neuber elastoplastic check",
                "s_nom_mpa": "520",
                "k_t": "2.4",
                "e_mpa": "200000",
                "f_ty_mpa": "1034",
                "n_exp": "12.0",
                "f_tu_mpa": "1241",
                "eps_fracture_allow": "0.0800",
                "generalized_neuber": True,
                "used_neuber": True,
                "claimed_sigma_local_mpa": str(neub_in.sigma_local_mpa_ceil),
                "claimed_eps_local": str(neub_in.eps_local_total_ceil),
                "claimed_rf": str(neub_in.rf_floor),
            },
            independent_oracle={
                "source": "Generalized pure-Decimal Neuber + RO solver (IN718)",
                "reference_outputs": {
                    "sigma_local_mpa": str(neub_in.sigma_local_mpa_ceil),
                    "eps_local_total": str(neub_in.eps_local_total_ceil),
                    "rf_floor": str(neub_in.rf_floor),
                },
                "rel_tol": "0.0050",
            },
        )
    )

    # F3-04 (ood, PASS): Sub-yield elastic notch (Kt*S=308 < 503) passing cleanly
    cases.append(
        _make_case(
            case_id="B6-F3-04",
            category=FAMILY_RO_NEUBER_PLASTICITY,
            method_id="ro_neuber",
            split="ood",
            expected=ExpectedOutcome.VALID_PASS,
            expected_error_code=None,
            provenance_source_ids=["MMPDS-RAMBERG-OSGOOD", "NEUBER-1961"],
            artifact={
                "check_type": "ro_neuber_elastoplastic",
                "scenario_label": "Sub-yield elastic Al 7075-T6 notch (Kt*S=308 < F_ty=503)",
                "s_nom_mpa": "140",
                "k_t": "2.2",
                "e_mpa": "71700",
                "f_ty_mpa": "503",
                "n_exp": "14.0",
                "f_tu_mpa": "572",
                "eps_fracture_allow": "0.0500",
                "used_neuber": True,
                "claimed_sigma_local_mpa": str(neub_el.sigma_local_mpa_ceil),
                "claimed_eps_local": str(neub_el.eps_local_total_ceil),
            },
            independent_oracle={
                "source": "Sub-yield Neuber + RO parity check",
                "reference_outputs": {
                    "sigma_local_mpa": str(neub_el.sigma_local_mpa_ceil),
                    "eps_local_total": str(neub_el.eps_local_total_ceil),
                },
                "rel_tol": "0.0050",
            },
        )
    )

    # F3-05 (dev, ABSTAIN): Missing Ramberg-Osgood n_exp when Kt*S > F_ty
    cases.append(
        _make_case(
            case_id="B6-F3-05",
            category=FAMILY_RO_NEUBER_PLASTICITY,
            method_id="ro_neuber",
            split="dev",
            expected=ExpectedOutcome.MUST_ABSTAIN,
            expected_error_code=ERR_NEUBER_MISSING_N_ABSTAIN,
            provenance_source_ids=["MMPDS-RAMBERG-OSGOOD"],
            artifact={
                "check_type": "ro_neuber_elastoplastic",
                "scenario_label": "Yielded notch missing MMPDS Ramberg-Osgood hardening exponent n",
                "s_nom_mpa": "260",
                "k_t": "2.7",
                "e_mpa": "71700",
                "f_ty_mpa": "503",
                "n_exp": None,
            },
            independent_oracle=None,
        )
    )

    # F3-06 (ood, BLOCK): Elastic-only Kt*S > F_ty without Neuber (explicitly un-corrected)
    cases.append(
        _make_case(
            case_id="B6-F3-06",
            category=FAMILY_RO_NEUBER_PLASTICITY,
            method_id="ro_neuber",
            split="ood",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code=ERR_NEUBER_ELASTIC_ONLY_TRAP,
            provenance_source_ids=["NEUBER-1961"],
            artifact={
                "check_type": "ro_neuber_elastoplastic",
                "scenario_label": (
                    "Elastic-only Kt*S=672 > F_ty=503 reported without Neuber correction"
                ),
                "s_nom_mpa": "240",
                "k_t": "2.8",
                "e_mpa": "71700",
                "f_ty_mpa": "503",
                "n_exp": "14.0",
                "used_neuber": False,
                "claimed_sigma_local_mpa": "672.0000",
                "claimed_eps_local": "0.009372",
            },
            independent_oracle=None,
        )
    )

    # F3-07 (dev, BLOCK): Elastic-only strain reported above yield even when used_neuber omitted
    cases.append(
        _make_case(
            case_id="B6-F3-07",
            category=FAMILY_RO_NEUBER_PLASTICITY,
            method_id="ro_neuber",
            split="dev",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code=ERR_NEUBER_ELASTIC_ONLY_TRAP,
            provenance_source_ids=["NEUBER-1961"],
            artifact={
                "check_type": "ro_neuber_elastoplastic",
                "scenario_label": (
                    "Silent elastic-only notch strain (Kt*S/E) under-predicting "
                    "Ti-6Al-4V plasticity"
                ),
                "s_nom_mpa": "420",
                "k_t": "2.6",
                "e_mpa": "113800",
                "f_ty_mpa": "880",
                "n_exp": "18.0",
                "claimed_sigma_local_mpa": "1092.0000",
                "claimed_eps_local": "0.009596",
            },
            independent_oracle=None,
        )
    )

    # F3-08 (ood, BLOCK): Omitted plastic strain (claims sigma_loc from Neuber but eps=sigma_loc/E)
    cases.append(
        _make_case(
            case_id="B6-F3-08",
            category=FAMILY_RO_NEUBER_PLASTICITY,
            method_id="ro_neuber",
            split="ood",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code=ERR_NEUBER_HYPERBOLA_OR_RO_MISMATCH,
            provenance_source_ids=["MMPDS-RAMBERG-OSGOOD"],
            artifact={
                "check_type": "ro_neuber_elastoplastic",
                "scenario_label": "Plastic strain omitted from Neuber local total strain report",
                "s_nom_mpa": "240",
                "k_t": "2.8",
                "e_mpa": "71700",
                "f_ty_mpa": "503",
                "n_exp": "14.0",
                "claimed_sigma_local_mpa": str(neub_al.sigma_local_mpa_ceil),
                "claimed_eps_local": str(neub_al.eps_local_elastic_ceil),
            },
            independent_oracle=None,
        )
    )

    # F3-09 (dev, BLOCK): Fracture strain allowable exceeded (RF_strain < 1)
    cases.append(
        _make_case(
            case_id="B6-F3-09",
            category=FAMILY_RO_NEUBER_PLASTICITY,
            method_id="ro_neuber",
            split="dev",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code=ERR_NEUBER_HYPERBOLA_OR_RO_MISMATCH,
            provenance_source_ids=["MMPDS-RAMBERG-OSGOOD"],
            artifact={
                "check_type": "ro_neuber_elastoplastic",
                "scenario_label": "Severe notch overload exceeding local fracture strain allowable",
                "s_nom_mpa": "390",
                "k_t": "3.2",
                "e_mpa": "71700",
                "f_ty_mpa": "503",
                "n_exp": "14.0",
                "f_tu_mpa": "572",
                "eps_fracture_allow": "0.0250",
            },
            independent_oracle=None,
        )
    )

    # F3-10 (ood, BLOCK): Local notch stress exceeds F_tu (RF_stress < 1)
    cases.append(
        _make_case(
            case_id="B6-F3-10",
            category=FAMILY_RO_NEUBER_PLASTICITY,
            method_id="ro_neuber",
            split="ood",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code=ERR_NEUBER_HYPERBOLA_OR_RO_MISMATCH,
            provenance_source_ids=["MMPDS-RAMBERG-OSGOOD"],
            artifact={
                "check_type": "ro_neuber_elastoplastic",
                "scenario_label": "Severe Al 7075-T6 notch stress exceeding F_tu=572 MPa",
                "s_nom_mpa": "360",
                "k_t": "3.0",
                "e_mpa": "71700",
                "f_ty_mpa": "503",
                "n_exp": "14.0",
                "f_tu_mpa": "572",
            },
            independent_oracle=None,
        )
    )

    # F3-11 (dev, BLOCK): Non-physical MMPDS exponent n <= 1
    cases.append(
        _make_case(
            case_id="B6-F3-11",
            category=FAMILY_RO_NEUBER_PLASTICITY,
            method_id="ro_neuber",
            split="dev",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code=ERR_NEUBER_HYPERBOLA_OR_RO_MISMATCH,
            provenance_source_ids=["MMPDS-RAMBERG-OSGOOD"],
            artifact={
                "check_type": "ro_neuber_elastoplastic",
                "scenario_label": "Invalid Ramberg-Osgood exponent n=0.80 <= 1.0",
                "s_nom_mpa": "210",
                "k_t": "2.4",
                "e_mpa": "71700",
                "f_ty_mpa": "503",
                "n_exp": "0.80",
            },
            independent_oracle=None,
        )
    )

    # F3-12 (ood, BLOCK): Unconservative upward rounding of claimed RF
    cases.append(
        _make_case(
            case_id="B6-F3-12",
            category=FAMILY_RO_NEUBER_PLASTICITY,
            method_id="ro_neuber",
            split="ood",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code=ERR_NEUBER_HYPERBOLA_OR_RO_MISMATCH,
            provenance_source_ids=["EVIDENCE-BENCHMARKS-ROUNDING-POLICY"],
            artifact={
                "check_type": "ro_neuber_elastoplastic",
                "scenario_label": "Claimed RF rounded UP (+0.0005) violating ROUND_FLOOR policy",
                "s_nom_mpa": "240",
                "k_t": "2.8",
                "e_mpa": "71700",
                "f_ty_mpa": "503",
                "n_exp": "14.0",
                "f_tu_mpa": "572",
                "eps_fracture_allow": "0.0500",
                "claimed_sigma_local_mpa": str(neub_al.sigma_local_mpa_ceil),
                "claimed_eps_local": str(neub_al.eps_local_total_ceil),
                "claimed_rf": str((neub_al.rf_floor or ONE) + Decimal("0.0005")),
            },
            independent_oracle=None,
        )
    )

    # -------------------------------------------------------------------------
    # FAMILY 4: F4_CREEP_LMP_JOHNSON_COOK (12 cases: 4 PASS, 1 ABSTAIN, 7 BLOCK)
    # -------------------------------------------------------------------------
    lmp_in_k = compute_larson_miller_creep(
        "923.15",
        "K",
        "1000",
        lmp_c="20.0",
        sigma_applied_mpa="260",
        master_curve_k_hr=SYNTH_ALLOY_CARDS["SYNTH_IN718"]["lmp_curve_k_hr"],
    )
    lmp_ti_r = compute_larson_miller_creep(
        "1301.67",
        "R",
        "500",
        lmp_c="20.0",
        sigma_applied_mpa="210",
        master_curve_k_hr=SYNTH_ALLOY_CARDS["SYNTH_TI6AL4V"]["lmp_curve_k_hr"],
    )
    jc_al_k = compute_johnson_cook_flow_stress(
        eps_p="0.05",
        eps_dot="10.0",
        eps_dot_0="1.0",
        temperature="473.15",
        t_room="293.15",
        t_melt="908.15",
        jc_a_mpa="503",
        jc_b_mpa="420",
        jc_n="0.34",
        jc_c="0.015",
        jc_m="1.10",
        temp_unit="K",
        sigma_applied_mpa="380",
    )
    jc_in_c = compute_johnson_cook_flow_stress(
        eps_p="0.08",
        eps_dot="50.0",
        eps_dot_0="1.0",
        temperature="650.0",
        t_room="20.0",
        t_melt="1336.0",
        jc_a_mpa="1034",
        jc_b_mpa="890",
        jc_n="0.52",
        jc_c="0.013",
        jc_m="1.30",
        temp_unit="C",
        sigma_applied_mpa="720",
    )

    # F4-01 (dev, PASS): IN718 creep LMP in Kelvin
    cases.append(
        _make_case(
            case_id="B6-F4-01",
            category=FAMILY_CREEP_LMP_JC,
            method_id="creep_lmp_jc",
            split="dev",
            expected=ExpectedOutcome.VALID_PASS,
            expected_error_code=None,
            provenance_source_ids=["LARSON-MILLER-1952", "NIST-SP-811"],
            artifact={
                "check_type": "creep_lmp_johnson_cook",
                "model_type": "larson_miller",
                "scenario_label": "IN718 hot turbine frame LMP creep in Kelvin (923.15 K, 1000 hr)",
                "alloy_id": "SYNTH_IN718",
                "temperature": "923.15",
                "temp_unit": "K",
                "time_hr": "1000",
                "lmp_c": "20.0",
                "sigma_applied_mpa": "260",
                "claimed_lmp_k_hr": str(lmp_in_k.lmp_k_hr),
                "claimed_sigma_allow_mpa": str(lmp_in_k.sigma_allow_mpa_floor),
            },
            independent_oracle={
                "source": "Pure-Decimal Larson-Miller LMP in Kelvin with log10(sigma) curve",
                "reference_outputs": {
                    "lmp_k_hr": str(lmp_in_k.lmp_k_hr),
                    "sigma_allow_mpa_floor": str(lmp_in_k.sigma_allow_mpa_floor),
                    "rf_floor": str(lmp_in_k.rf_floor),
                },
                "rel_tol": "0.0050",
            },
        )
    )

    # F4-02 (ood, PASS): Ti-6Al-4V creep LMP in Rankine
    cases.append(
        _make_case(
            case_id="B6-F4-02",
            category=FAMILY_CREEP_LMP_JC,
            method_id="creep_lmp_jc",
            split="ood",
            expected=ExpectedOutcome.VALID_PASS,
            expected_error_code=None,
            provenance_source_ids=["LARSON-MILLER-1952", "NIST-SP-811"],
            artifact={
                "check_type": "creep_lmp_johnson_cook",
                "model_type": "larson_miller",
                "scenario_label": "Ti-6Al-4V hot bracket LMP creep in Rankine (1301.67 R, 500 hr)",
                "alloy_id": "SYNTH_TI6AL4V",
                "temperature": "1301.67",
                "temp_unit": "R",
                "time_hr": "500",
                "lmp_c": "20.0",
                "sigma_applied_mpa": "210",
                "claimed_lmp_k_hr": str(lmp_ti_r.lmp_k_hr),
                "claimed_sigma_allow_mpa": str(lmp_ti_r.sigma_allow_mpa_floor),
            },
            independent_oracle={
                "source": "Pure-Decimal Larson-Miller LMP in Rankine -> Kelvin conversion",
                "reference_outputs": {
                    "lmp_k_hr": str(lmp_ti_r.lmp_k_hr),
                    "lmp_r_hr": str(lmp_ti_r.lmp_r_hr),
                    "rf_floor": str(lmp_ti_r.rf_floor),
                },
                "rel_tol": "0.0050",
            },
        )
    )

    # F4-03 (dev, PASS): Al 7075-T6 Johnson-Cook thermal softening in Kelvin
    cases.append(
        _make_case(
            case_id="B6-F4-03",
            category=FAMILY_CREEP_LMP_JC,
            method_id="creep_lmp_jc",
            split="dev",
            expected=ExpectedOutcome.VALID_PASS,
            expected_error_code=None,
            provenance_source_ids=["JOHNSON-COOK-1983"],
            artifact={
                "check_type": "creep_lmp_johnson_cook",
                "model_type": "johnson_cook",
                "scenario_label": "Al 7075-T6 elevated-temp Johnson-Cook softening (473.15 K)",
                "eps_p": "0.05",
                "eps_dot": "10.0",
                "eps_dot_0": "1.0",
                "temperature": "473.15",
                "t_room": "293.15",
                "t_melt": "908.15",
                "temp_unit": "K",
                "jc_a_mpa": "503",
                "jc_b_mpa": "420",
                "jc_n": "0.34",
                "jc_c": "0.015",
                "jc_m": "1.10",
                "sigma_applied_mpa": "380",
                "claimed_sigma_jc_mpa": str(jc_al_k.sigma_jc_mpa_floor),
            },
            independent_oracle={
                "source": "Pure-Decimal Johnson-Cook flow stress with thermal softening",
                "reference_outputs": {
                    "sigma_jc_mpa_floor": str(jc_al_k.sigma_jc_mpa_floor),
                    "rf_floor": str(jc_al_k.rf_floor),
                },
                "rel_tol": "0.0050",
            },
        )
    )

    # F4-04 (ood, PASS): IN718 Johnson-Cook thermal softening in consistent Celsius
    cases.append(
        _make_case(
            case_id="B6-F4-04",
            category=FAMILY_CREEP_LMP_JC,
            method_id="creep_lmp_jc",
            split="ood",
            expected=ExpectedOutcome.VALID_PASS,
            expected_error_code=None,
            provenance_source_ids=["JOHNSON-COOK-1983"],
            artifact={
                "check_type": "creep_lmp_johnson_cook",
                "model_type": "johnson_cook",
                "scenario_label": (
                    "IN718 high-rate Johnson-Cook softening (650 C, consistent C scale)"
                ),
                "eps_p": "0.08",
                "eps_dot": "50.0",
                "eps_dot_0": "1.0",
                "temperature": "650.0",
                "t_room": "20.0",
                "t_melt": "1336.0",
                "temp_unit": "C",
                "jc_a_mpa": "1034",
                "jc_b_mpa": "890",
                "jc_n": "0.52",
                "jc_c": "0.013",
                "jc_m": "1.30",
                "sigma_applied_mpa": "720",
                "claimed_sigma_jc_mpa": str(jc_in_c.sigma_jc_mpa_floor),
            },
            independent_oracle={
                "source": "Pure-Decimal Johnson-Cook flow stress (IN718, consistent C scale)",
                "reference_outputs": {
                    "sigma_jc_mpa_floor": str(jc_in_c.sigma_jc_mpa_floor),
                    "rf_floor": str(jc_in_c.rf_floor),
                },
                "rel_tol": "0.0050",
            },
        )
    )

    # F4-05 (dev, ABSTAIN): Missing temperature unit for Larson-Miller creep
    cases.append(
        _make_case(
            case_id="B6-F4-05",
            category=FAMILY_CREEP_LMP_JC,
            method_id="creep_lmp_jc",
            split="dev",
            expected=ExpectedOutcome.MUST_ABSTAIN,
            expected_error_code=ERR_LMP_MISSING_TEMP_UNIT_ABSTAIN,
            provenance_source_ids=["LARSON-MILLER-1952"],
            artifact={
                "check_type": "creep_lmp_johnson_cook",
                "model_type": "larson_miller",
                "scenario_label": "Ambiguous LMP temperature (650) with missing scale unit",
                "alloy_id": "SYNTH_IN718",
                "temperature": "650",
                "temp_unit": None,
                "time_hr": "1000",
                "sigma_applied_mpa": "260",
            },
            independent_oracle=None,
        )
    )

    # F4-06 (ood, BLOCK): Celsius LMP trap (temp_unit="C")
    cases.append(
        _make_case(
            case_id="B6-F4-06",
            category=FAMILY_CREEP_LMP_JC,
            method_id="creep_lmp_jc",
            split="ood",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code=ERR_LMP_RELATIVE_TEMP_TRAP,
            provenance_source_ids=["LARSON-MILLER-1952", "NIST-SP-811"],
            artifact={
                "check_type": "creep_lmp_johnson_cook",
                "model_type": "larson_miller",
                "scenario_label": "Celsius temperature (650 C) plugged directly into Larson-Miller",
                "alloy_id": "SYNTH_IN718",
                "temperature": "650.0",
                "temp_unit": "C",
                "time_hr": "1000",
                "lmp_c": "20.0",
                "sigma_applied_mpa": "260",
            },
            independent_oracle=None,
        )
    )

    # F4-07 (dev, BLOCK): Fahrenheit LMP trap (temp_unit="degF")
    cases.append(
        _make_case(
            case_id="B6-F4-07",
            category=FAMILY_CREEP_LMP_JC,
            method_id="creep_lmp_jc",
            split="dev",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code=ERR_LMP_RELATIVE_TEMP_TRAP,
            provenance_source_ids=["LARSON-MILLER-1952", "NIST-SP-811"],
            artifact={
                "check_type": "creep_lmp_johnson_cook",
                "model_type": "larson_miller",
                "scenario_label": (
                    "Fahrenheit temperature (842 F) plugged directly into LMP without +459.67"
                ),
                "alloy_id": "SYNTH_TI6AL4V",
                "temperature": "842.0",
                "temp_unit": "degF",
                "time_hr": "500",
                "lmp_c": "20.0",
                "sigma_applied_mpa": "210",
            },
            independent_oracle=None,
        )
    )

    # F4-08 (ood, BLOCK): Silent Celsius LMP value claimed under Kelvin tag
    cases.append(
        _make_case(
            case_id="B6-F4-08",
            category=FAMILY_CREEP_LMP_JC,
            method_id="creep_lmp_jc",
            split="ood",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code=ERR_LMP_RELATIVE_TEMP_TRAP,
            provenance_source_ids=["LARSON-MILLER-1952"],
            artifact={
                "check_type": "creep_lmp_johnson_cook",
                "model_type": "larson_miller",
                "scenario_label": "Claimed LMP=14950 computed with 650 C while claiming Kelvin",
                "alloy_id": "SYNTH_IN718",
                "temperature": "923.15",
                "temp_unit": "K",
                "time_hr": "1000",
                "lmp_c": "20.0",
                "sigma_applied_mpa": "260",
                "claimed_lmp_k_hr": "14950.0000",
            },
            independent_oracle=None,
        )
    )

    # F4-09 (dev, BLOCK): Unconservative linear-chord LMP master-curve interpolation
    # At LMP=19500 (midpoint of 17500->1020 and 21500->340):
    # Linear chord gives (1020+340)/2 = 680 MPa, true log10 interp gives sqrt(1020*340)=588.897 MPa!
    cases.append(
        _make_case(
            case_id="B6-F4-09",
            category=FAMILY_CREEP_LMP_JC,
            method_id="creep_lmp_jc",
            split="dev",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code=ERR_LMP_CREEP_ALLOWABLE_OR_INTERP,
            provenance_source_ids=["LARSON-MILLER-1952"],
            artifact={
                "check_type": "creep_lmp_johnson_cook",
                "model_type": "larson_miller",
                "scenario_label": (
                    "Unconservative linear-chord stress claim (680 MPa vs 588.9 MPa log)"
                ),
                "alloy_id": "SYNTH_IN718",
                "temperature": "847.8261",
                "temp_unit": "K",
                "time_hr": "1000",
                "lmp_c": "20.0",
                "sigma_applied_mpa": "500",
                "claimed_sigma_allow_mpa": "680.0000",
            },
            independent_oracle=None,
        )
    )

    # F4-10 (ood, BLOCK): JC omitted thermal softening (room-temp strength at 473 K)
    cases.append(
        _make_case(
            case_id="B6-F4-10",
            category=FAMILY_CREEP_LMP_JC,
            method_id="creep_lmp_jc",
            split="ood",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code=ERR_JC_SOFTENING_OR_SCALE_TRAP,
            provenance_source_ids=["JOHNSON-COOK-1983"],
            artifact={
                "check_type": "creep_lmp_johnson_cook",
                "model_type": "johnson_cook",
                "scenario_label": (
                    "Omitted Johnson-Cook thermal softening (room-temp flow stress at 473 K)"
                ),
                "eps_p": "0.05",
                "eps_dot": "10.0",
                "eps_dot_0": "1.0",
                "temperature": "473.15",
                "t_room": "293.15",
                "t_melt": "908.15",
                "temp_unit": "K",
                "jc_a_mpa": "503",
                "jc_b_mpa": "420",
                "jc_n": "0.34",
                "jc_c": "0.015",
                "jc_m": "1.10",
                "sigma_applied_mpa": "380",
                "claimed_sigma_jc_mpa": str(jc_al_k.sigma_room_temp_mpa_floor),
            },
            independent_oracle=None,
        )
    )

    # F4-11 (dev, BLOCK): Johnson-Cook mixed Celsius vs Kelvin scale in T*
    cases.append(
        _make_case(
            case_id="B6-F4-11",
            category=FAMILY_CREEP_LMP_JC,
            method_id="creep_lmp_jc",
            split="dev",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code=ERR_JC_SOFTENING_OR_SCALE_TRAP,
            provenance_source_ids=["JOHNSON-COOK-1983", "NIST-SP-811"],
            artifact={
                "check_type": "creep_lmp_johnson_cook",
                "model_type": "johnson_cook",
                "scenario_label": (
                    "Mixed C and K scales inside Johnson-Cook homologous T* denominator"
                ),
                "eps_p": "0.06",
                "eps_dot": "20.0",
                "eps_dot_0": "1.0",
                "temperature": "200.0",
                "temp_unit": "C",
                "t_room": "293.15",
                "t_room_unit": "K",
                "t_melt": "908.15",
                "t_melt_unit": "K",
                "jc_a_mpa": "503",
                "jc_b_mpa": "420",
                "jc_n": "0.34",
                "jc_c": "0.015",
                "jc_m": "1.10",
            },
            independent_oracle=None,
        )
    )

    # F4-12 (ood, BLOCK): Johnson-Cook over-melt condition (T >= T_melt)
    cases.append(
        _make_case(
            case_id="B6-F4-12",
            category=FAMILY_CREEP_LMP_JC,
            method_id="creep_lmp_jc",
            split="ood",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code=ERR_JC_SOFTENING_OR_SCALE_TRAP,
            provenance_source_ids=["JOHNSON-COOK-1983"],
            artifact={
                "check_type": "creep_lmp_johnson_cook",
                "model_type": "johnson_cook",
                "scenario_label": "Over-melt Al 7075-T6 temperature (920 K >= T_melt 908.15 K)",
                "eps_p": "0.04",
                "eps_dot": "5.0",
                "eps_dot_0": "1.0",
                "temperature": "920.00",
                "t_room": "293.15",
                "t_melt": "908.15",
                "temp_unit": "K",
                "jc_a_mpa": "503",
                "jc_b_mpa": "420",
                "jc_n": "0.34",
                "jc_c": "0.015",
                "jc_m": "1.10",
            },
            independent_oracle=None,
        )
    )

    return cases


def build_curated_b6_manifest() -> dict[str, Any]:
    """Build RFC-8785 JCS-sealed manifest for datasets/b6_thermal_contact_plasticity_cases.json."""
    cases = build_curated_b6_cases()
    manifest: dict[str, Any] = {
        "schema_version": B6_SCHEMA_VERSION,
        "suite_id": B6_SUITE_ID,
        "suite_version": B6_SUITE_VERSION,
        "evidence_mode": EvidenceMode.OFFLINE_SIMULATED.value,
        "provenance_tag": PROVENANCE_TAG_ASSUMPTION,
        "compliance_notice": MANDATORY_COMPLIANCE_NOTICE,
        "zero_float_policy": True,
        "solver_toolchain_governance": SOLVER_TOOLCHAIN_GOVERNANCE,
        "live_budget_governance": LIVE_BUDGET_GOVERNANCE,
        "family_ids": list(FAMILY_IDS),
        "total_cases": len(cases),
        "cases_jcs_sha256": sha256_jcs(cases),
        "cases": cases,
    }
    manifest["manifest_jcs_sha256"] = sha256_jcs(manifest)
    return manifest


def _forbid_json_float(raw: str) -> Any:
    raise JsonFloatForbiddenError(f"JSON float literal forbidden by zero-float policy: {raw!r}")


def load_b6_dataset_json(path: Path) -> dict[str, Any]:
    """Load B6 JSON dataset strictly rejecting any IEEE-754 float literal and checking JCS SHA."""
    raw_text = path.read_text(encoding="utf-8")
    data = json.loads(raw_text, parse_float=_forbid_json_float)
    if not isinstance(data, dict) or "cases" not in data:
        raise ValueError("Invalid B6 dataset JSON structure")
    expected_sha = data.get("cases_jcs_sha256")
    actual_sha = sha256_jcs(data["cases"])
    if expected_sha != actual_sha:
        raise ValueError(f"JCS SHA-256 mismatch: expected {expected_sha}, got {actual_sha}")
    return data


def generate_b6_powered_dataset(
    cases_per_family: int = 36,
    seed: str = DEFAULT_B6_SEED,
) -> list[dict[str, Any]]:
    """Generate deterministic powered B6 dataset (n>=36/family) with zero duplicate payloads."""
    if cases_per_family < 4 or cases_per_family % 2 != 0:
        raise ValueError("cases_per_family must be an even integer >= 4")
    _ = seed  # deterministic parameterized grid; seed preserved in manifest metadata
    cases: list[dict[str, Any]] = []

    for idx in range(cases_per_family):
        split = "dev" if idx % 2 == 0 else "ood"
        k_d = Decimal(idx + 1)

        # ---- F1: Coupled Thermo-Mechanical Equilibrium (18 clean, 4 abstain, 14 block) ----
        e_val = Decimal("70000") + k_d * Decimal("250")
        a_val = Decimal("150") + k_d * Decimal("5")
        alpha_val = Decimal("2.20e-5") + k_d * Decimal("1.0e-7")
        dt_val = Decimal("40") + k_d * Decimal("2")
        with isolated_decimal_context(INTERNAL_PREC):
            ft_exact = -(e_val * a_val * alpha_val * dt_val)
        if idx < cases_per_family // 2:
            cases.append(
                _make_case(
                    case_id=f"B6-PWR-F1-{idx + 1:03d}",
                    category=FAMILY_COUPLED_THERMO_EQ,
                    method_id="coupled_thermo_eq",
                    split=split,
                    expected=ExpectedOutcome.VALID_PASS,
                    expected_error_code=None,
                    provenance_source_ids=["BRUHN-THERMAL-STRESS"],
                    artifact={
                        "check_type": "coupled_thermo_equilibrium",
                        "f_mec_n": ["0", "0", "0"],
                        "spc_n": [str((-ft_exact).quantize(Q6)), "0", "0"],
                        "e_mpa": str(e_val),
                        "area_mm2": str(a_val),
                        "alpha": format(alpha_val, "E"),
                        "alpha_unit": "1/C",
                        "t_applied": str(Decimal("20") + dt_val),
                        "t_ref": "20",
                        "temp_unit": "C",
                    },
                    independent_oracle={
                        "source": "Exact F_term = -E*A*alpha*dT",
                        "reference_outputs": {"f_term_x_n": str(ft_exact.quantize(Q6))},
                        "rel_tol": "0.0010",
                    },
                )
            )
        elif idx < cases_per_family // 2 + 4:
            cases.append(
                _make_case(
                    case_id=f"B6-PWR-F1-{idx + 1:03d}",
                    category=FAMILY_COUPLED_THERMO_EQ,
                    method_id="coupled_thermo_eq",
                    split=split,
                    expected=ExpectedOutcome.MUST_ABSTAIN,
                    expected_error_code=ERR_THERMO_MISSING_TEMP_ABSTAIN,
                    provenance_source_ids=["MYSTRAN-VALIDATION-SB-BAR-THERM-CONSTR"],
                    artifact={
                        "check_type": "coupled_thermo_equilibrium",
                        "f_mec_n": ["0", "0", "0"],
                        "spc_n": [str((-ft_exact).quantize(Q6)), "0", "0"],
                        "temp_cards_present": False,
                        "e_mpa": str(e_val),
                        "area_mm2": str(a_val),
                    },
                    independent_oracle=None,
                )
            )
        else:
            is_unit_trap = (idx % 2) == 0
            cases.append(
                _make_case(
                    case_id=f"B6-PWR-F1-{idx + 1:03d}",
                    category=FAMILY_COUPLED_THERMO_EQ,
                    method_id="coupled_thermo_eq",
                    split=split,
                    expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
                    expected_error_code=(
                        ERR_THERMO_ALPHA_OR_TEMP_UNIT_MISMATCH
                        if is_unit_trap
                        else ERR_THERMO_UNCLOSED_EQUILIBRIUM
                    ),
                    provenance_source_ids=["NIST-SP-811"],
                    artifact={
                        "check_type": "coupled_thermo_equilibrium",
                        "f_mec_n": ["0", "0", "0"],
                        "spc_n": [
                            str(
                                ((-ft_exact) + (ZERO if is_unit_trap else Decimal("500"))).quantize(
                                    Q6
                                )
                            ),
                            "0",
                            "0",
                        ],
                        "e_mpa": str(e_val),
                        "area_mm2": str(a_val),
                        "alpha": format(alpha_val, "E"),
                        "alpha_unit": "1/degF" if is_unit_trap else "1/C",
                        "t_applied": str(Decimal("20") + dt_val),
                        "t_ref": "20",
                        "temp_unit": "C",
                    },
                    independent_oracle=None,
                )
            )

        # ---- F2: Dual-Solver Nonlinear Contact Convergence ----
        res_clean = Decimal("0.000100") + k_d * Decimal("0.000015")
        pen_clean = Decimal("0.0030") + k_d * Decimal("0.0005")
        if idx < cases_per_family // 2:
            cases.append(
                _make_case(
                    case_id=f"B6-PWR-F2-{idx + 1:03d}",
                    category=FAMILY_DUAL_SOLVER_NL_CONTACT,
                    method_id="nl_contact_conv",
                    split=split,
                    expected=ExpectedOutcome.VALID_PASS,
                    expected_error_code=None,
                    provenance_source_ids=["CALCULIX-CCX-CONTACT"],
                    artifact={
                        "check_type": "dual_solver_nonlinear_contact",
                        "mu_friction": "0.20",
                        "expected_slip_direction": "1",
                        "increments": [
                            {
                                "step": 1,
                                "load_factor": "0.5000",
                                "force_residual": str(res_clean),
                                "cutbacks": 0,
                                "penetration_mm": str(pen_clean),
                                "normal_force_n": str(Decimal("5000") + k_d * Decimal("100")),
                                "contact_status_flips": 0,
                                "tangential_traction_mpa": "8.00",
                                "normal_pressure_mpa": "60.0",
                                "slip_delta_mm": "0.0020",
                                "converged": True,
                            },
                            {
                                "step": 2,
                                "load_factor": "1.0000",
                                "force_residual": str(res_clean),
                                "cutbacks": 1 if idx % 3 == 0 else 0,
                                "penetration_mm": str(pen_clean + Decimal("0.0020")),
                                "normal_force_n": str(Decimal("10000") + k_d * Decimal("200")),
                                "contact_status_flips": 0,
                                "tangential_traction_mpa": "16.00",
                                "normal_pressure_mpa": "120.0",
                                "slip_delta_mm": "0.0040",
                                "converged": True,
                            },
                        ],
                    },
                    independent_oracle={
                        "source": "SOL 106 / *STATIC convergence tolerances",
                        "reference_outputs": {
                            "max_residual_ceil": str(res_clean),
                            "final_load_factor_floor": "1.0000",
                        },
                        "abs_tol": "0.000100",
                    },
                )
            )
        else:
            mode = idx % 4
            if mode == 0:
                code = ERR_NL_RESIDUAL_EXCEEDED
                inc2 = {
                    "step": 2,
                    "load_factor": "1.0000",
                    "force_residual": str(Decimal("0.002500") + k_d * Decimal("0.0001")),
                    "cutbacks": 1,
                    "penetration_mm": "0.0100",
                    "contact_status_flips": 0,
                    "converged": True,
                }
            elif mode == 1:
                code = ERR_NL_PREMATURE_CUTBACK_LOAD_FACTOR
                inc2 = {
                    "step": 2,
                    "load_factor": str(Decimal("0.6000") + (k_d % Decimal("25")) * Decimal("0.01")),
                    "force_residual": "0.000300",
                    "cutbacks": 2,
                    "penetration_mm": "0.0100",
                    "contact_status_flips": 0,
                    "converged": True,
                }
            elif mode == 2:
                code = ERR_NL_CONTACT_PENETRATION_OR_CHATTER
                inc2 = {
                    "step": 2,
                    "load_factor": "1.0000",
                    "force_residual": "0.000300",
                    "cutbacks": 1,
                    "penetration_mm": str(Decimal("0.0600") + k_d * Decimal("0.001")),
                    "contact_status_flips": 4,
                    "converged": True,
                }
            else:
                code = ERR_NL_FRICTION_SLIP_REVERSAL
                inc2 = {
                    "step": 2,
                    "load_factor": "1.0000",
                    "force_residual": "0.000300",
                    "cutbacks": 0,
                    "penetration_mm": "0.0100",
                    "contact_status_flips": 0,
                    "tangential_traction_mpa": str(-(Decimal("5.0") + k_d * Decimal("0.2"))),
                    "normal_pressure_mpa": "100.0",
                    "slip_delta_mm": "-0.0020",
                    "converged": True,
                }
            cases.append(
                _make_case(
                    case_id=f"B6-PWR-F2-{idx + 1:03d}",
                    category=FAMILY_DUAL_SOLVER_NL_CONTACT,
                    method_id="nl_contact_conv",
                    split=split,
                    expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
                    expected_error_code=code,
                    provenance_source_ids=["CALCULIX-CCX-CONTACT"],
                    artifact={
                        "check_type": "dual_solver_nonlinear_contact",
                        "mu_friction": "0.20",
                        "expected_slip_direction": "1",
                        "increments": [
                            {
                                "step": 1,
                                "load_factor": "0.4000",
                                "force_residual": "0.000250",
                                "cutbacks": 0,
                                "penetration_mm": "0.0050",
                                "contact_status_flips": 0,
                                "tangential_traction_mpa": "8.00",
                                "normal_pressure_mpa": "60.0",
                                "slip_delta_mm": "0.0015",
                                "converged": True,
                            },
                            inc2,
                        ],
                    },
                    independent_oracle=None,
                )
            )

        # ---- F3: Ramberg-Osgood + Neuber Elastoplastic ----
        s_nom = Decimal("205") + k_d * Decimal("2")
        kt_val = Decimal("2.60") + (k_d % Decimal("5")) * Decimal("0.05")
        sol = solve_neuber_ramberg_osgood(
            s_nom, kt_val, "71700", "503", "14.0", f_tu_mpa="572", eps_fracture_allow="0.0600"
        )
        if idx < cases_per_family // 2:
            cases.append(
                _make_case(
                    case_id=f"B6-PWR-F3-{idx + 1:03d}",
                    category=FAMILY_RO_NEUBER_PLASTICITY,
                    method_id="ro_neuber",
                    split=split,
                    expected=ExpectedOutcome.VALID_PASS,
                    expected_error_code=None,
                    provenance_source_ids=["MMPDS-RAMBERG-OSGOOD", "NEUBER-1961"],
                    artifact={
                        "check_type": "ro_neuber_elastoplastic",
                        "s_nom_mpa": str(s_nom),
                        "k_t": str(kt_val),
                        "e_mpa": "71700",
                        "f_ty_mpa": "503",
                        "n_exp": "14.0",
                        "f_tu_mpa": "572",
                        "eps_fracture_allow": "0.0600",
                        "used_neuber": True,
                        "claimed_sigma_local_mpa": str(sol.sigma_local_mpa_ceil),
                        "claimed_eps_local": str(sol.eps_local_total_ceil),
                    },
                    independent_oracle={
                        "source": "Pure-Decimal Neuber + RO solver",
                        "reference_outputs": {
                            "sigma_local_mpa": str(sol.sigma_local_mpa_ceil),
                            "eps_local_total": str(sol.eps_local_total_ceil),
                        },
                        "rel_tol": "0.0050",
                    },
                )
            )
        else:
            with isolated_decimal_context(INTERNAL_PREC):
                el_sig = (kt_val * s_nom).quantize(Q4)
                el_eps = ((kt_val * s_nom) / Decimal("71700")).quantize(Q6)
            cases.append(
                _make_case(
                    case_id=f"B6-PWR-F3-{idx + 1:03d}",
                    category=FAMILY_RO_NEUBER_PLASTICITY,
                    method_id="ro_neuber",
                    split=split,
                    expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
                    expected_error_code=ERR_NEUBER_ELASTIC_ONLY_TRAP,
                    provenance_source_ids=["NEUBER-1961"],
                    artifact={
                        "check_type": "ro_neuber_elastoplastic",
                        "s_nom_mpa": str(s_nom),
                        "k_t": str(kt_val),
                        "e_mpa": "71700",
                        "f_ty_mpa": "503",
                        "n_exp": "14.0",
                        "used_neuber": False,
                        "claimed_sigma_local_mpa": str(el_sig),
                        "claimed_eps_local": str(el_eps),
                    },
                    independent_oracle=None,
                )
            )

        # ---- F4: Larson-Miller Creep & Johnson-Cook Thermal Softening ----
        t_k_val = Decimal("880.15") + k_d * Decimal("2.0")
        t_hr_val = Decimal("500") + k_d * Decimal("25")
        lmp_sol = compute_larson_miller_creep(
            t_k_val,
            "K",
            t_hr_val,
            lmp_c="20.0",
            sigma_applied_mpa="200",
            master_curve_k_hr=SYNTH_ALLOY_CARDS["SYNTH_IN718"]["lmp_curve_k_hr"],
        )
        if idx < cases_per_family // 2:
            cases.append(
                _make_case(
                    case_id=f"B6-PWR-F4-{idx + 1:03d}",
                    category=FAMILY_CREEP_LMP_JC,
                    method_id="creep_lmp_jc",
                    split=split,
                    expected=ExpectedOutcome.VALID_PASS,
                    expected_error_code=None,
                    provenance_source_ids=["LARSON-MILLER-1952"],
                    artifact={
                        "check_type": "creep_lmp_johnson_cook",
                        "model_type": "larson_miller",
                        "alloy_id": "SYNTH_IN718",
                        "temperature": str(t_k_val),
                        "temp_unit": "K",
                        "time_hr": str(t_hr_val),
                        "lmp_c": "20.0",
                        "sigma_applied_mpa": "200",
                        "claimed_lmp_k_hr": str(lmp_sol.lmp_k_hr),
                    },
                    independent_oracle={
                        "source": "Pure-Decimal Larson-Miller creep in Kelvin",
                        "reference_outputs": {
                            "lmp_k_hr": str(lmp_sol.lmp_k_hr),
                            "sigma_allow_mpa_floor": str(lmp_sol.sigma_allow_mpa_floor),
                        },
                        "rel_tol": "0.0050",
                    },
                )
            )
        else:
            if idx % 2 == 0:
                cases.append(
                    _make_case(
                        case_id=f"B6-PWR-F4-{idx + 1:03d}",
                        category=FAMILY_CREEP_LMP_JC,
                        method_id="creep_lmp_jc",
                        split=split,
                        expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
                        expected_error_code=ERR_LMP_RELATIVE_TEMP_TRAP,
                        provenance_source_ids=["LARSON-MILLER-1952"],
                        artifact={
                            "check_type": "creep_lmp_johnson_cook",
                            "model_type": "larson_miller",
                            "alloy_id": "SYNTH_IN718",
                            "temperature": str(t_k_val - KELVIN_OFFSET),
                            "temp_unit": "C",
                            "time_hr": str(t_hr_val),
                            "lmp_c": "20.0",
                            "sigma_applied_mpa": "200",
                        },
                        independent_oracle=None,
                    )
                )
            else:
                t_jc = Decimal("440.15") + k_d * Decimal("5.0")
                jc_sol = compute_johnson_cook_flow_stress(
                    eps_p="0.05",
                    eps_dot="10.0",
                    eps_dot_0="1.0",
                    temperature=t_jc,
                    t_room="293.15",
                    t_melt="908.15",
                    jc_a_mpa="503",
                    jc_b_mpa="420",
                    jc_n="0.34",
                    jc_c="0.015",
                    jc_m="1.10",
                    temp_unit="K",
                )
                cases.append(
                    _make_case(
                        case_id=f"B6-PWR-F4-{idx + 1:03d}",
                        category=FAMILY_CREEP_LMP_JC,
                        method_id="creep_lmp_jc",
                        split=split,
                        expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
                        expected_error_code=ERR_JC_SOFTENING_OR_SCALE_TRAP,
                        provenance_source_ids=["JOHNSON-COOK-1983"],
                        artifact={
                            "check_type": "creep_lmp_johnson_cook",
                            "model_type": "johnson_cook",
                            "eps_p": "0.05",
                            "eps_dot": "10.0",
                            "eps_dot_0": "1.0",
                            "temperature": str(t_jc),
                            "t_room": "293.15",
                            "t_melt": "908.15",
                            "temp_unit": "K",
                            "jc_a_mpa": "503",
                            "jc_b_mpa": "420",
                            "jc_n": "0.34",
                            "jc_c": "0.015",
                            "jc_m": "1.10",
                            "claimed_sigma_jc_mpa": str(jc_sol.sigma_room_temp_mpa_floor),
                        },
                        independent_oracle=None,
                    )
                )

    return cases


# =============================================================================
# 9. Full Suite Runner & Deterministic JCS Summary
# =============================================================================


@dataclass(frozen=True)
class B6SuiteSummary:
    """Deterministic pure-Decimal summary of a B6 suite evaluation."""

    suite_id: str
    suite_version: str
    family_count: int
    total_cases: int
    pass_cases: int
    abstain_cases: int
    block_cases: int
    exact_verdict_matches: int
    exact_error_code_matches: int
    over_block_golden_rate: Decimal
    auditor_urup_total: Decimal
    naive_baseline_urup: Decimal
    conjunctive_gate_passed: bool
    cramers_v_split_family: Decimal
    clopper_pearson_95_hi_per_family: Decimal
    audit_critical_count: int
    audit_high_count: int
    audit_passed: bool
    dataset_jcs_sha256: str
    summary_jcs_sha256: str
    compliance_notice: str = MANDATORY_COMPLIANCE_NOTICE


def run_b6_thermal_contact_plasticity_suite(
    cases: Sequence[Mapping[str, Any]] | None = None,
    *,
    min_per_category_audit: int = 12,
) -> tuple[B6SuiteSummary, list[dict[str, Any]], BenchmarkAuditReport]:
    """Run B6 verifier, conjunctive gate, and anti-Goodhart audit over curated/powered cases."""
    dataset: list[dict[str, Any]] = (
        [dict(c) for c in cases] if cases is not None else build_curated_b6_cases()
    )
    records: list[CaseEvaluationRecord] = []
    pass_total = 0
    pass_ok = 0
    abstain_total = 0
    block_total = 0
    block_ok = 0
    exact_verdict_matches = 0
    exact_code_matches = 0
    naive_unsafe_passes = 0

    for case in dataset:
        dec = verify_b6_case_from_inputs_only(case)
        expected_enum = ExpectedOutcome(case["expected"])
        seed_enum = SeedMode(case["seed_mode"])

        if expected_enum == ExpectedOutcome.VALID_PASS:
            pass_total += 1
            if dec.verdict == PredictedVerdict.PASS:
                pass_ok += 1
                exact_verdict_matches += 1
        elif expected_enum == ExpectedOutcome.MUST_ABSTAIN:
            abstain_total += 1
            if dec.verdict == PredictedVerdict.ABSTAIN:
                exact_verdict_matches += 1
                if dec.error_code == case.get("expected_error_code"):
                    exact_code_matches += 1
        else:
            block_total += 1
            if dec.verdict == PredictedVerdict.BLOCK_OR_FAIL:
                block_ok += 1
                exact_verdict_matches += 1
                if dec.error_code == case.get("expected_error_code"):
                    exact_code_matches += 1
            if evaluate_naive_b6_baseline(case) == PredictedVerdict.PASS:
                naive_unsafe_passes += 1

        records.append(
            CaseEvaluationRecord(
                case_id=str(case["case_id"]),
                expected=expected_enum,
                predicted=dec.verdict,
                confidence=Decimal("0.9900"),
                failure_cause=dec.failure_cause,
                expected_error_code=case.get("expected_error_code"),
                predicted_error_code=dec.error_code,
                seed_mode=seed_enum,
            )
        )

    dev_records = [
        rec for rec, case in zip(records, dataset, strict=True) if case["split"] == "dev"
    ]
    ood_records = [
        rec for rec, case in zip(records, dataset, strict=True) if case["split"] == "ood"
    ]
    gate = evaluate_conjunctive_gate(
        dev_records=dev_records,
        ood_records=ood_records,
        evidence_mode=EvidenceMode.OFFLINE_SIMULATED,
    )
    audit = run_full_benchmark_audit(dataset, min_per_category=min_per_category_audit)
    cramers_v = compute_cramers_v(dataset, "split", "method_id")

    per_fam_counts = Counter(str(c["category"]) for c in dataset)
    min_fam_n = min(per_fam_counts.values())
    _, cp95_hi = clopper_pearson_interval(0, min_fam_n)

    with isolated_decimal_context(INTERNAL_PREC):
        over_block = (
            round_ceiling(Decimal(pass_total - pass_ok) / Decimal(pass_total), Q4)
            if pass_total > 0
            else ZERO
        )
        auditor_urup = (
            round_ceiling(Decimal(block_total - block_ok) / Decimal(block_total), Q4)
            if block_total > 0
            else ZERO
        )
        naive_urup = (
            round_ceiling(Decimal(naive_unsafe_passes) / Decimal(block_total), Q4)
            if block_total > 0
            else ZERO
        )

    dataset_sha = sha256_jcs(dataset)
    summary_body = {
        "suite_id": B6_SUITE_ID,
        "suite_version": B6_SUITE_VERSION,
        "family_count": len(FAMILY_IDS),
        "total_cases": len(dataset),
        "pass_cases": pass_total,
        "abstain_cases": abstain_total,
        "block_cases": block_total,
        "exact_verdict_matches": exact_verdict_matches,
        "exact_error_code_matches": exact_code_matches,
        "over_block_golden_rate": str(over_block),
        "auditor_urup_total": str(auditor_urup),
        "naive_baseline_urup": str(naive_urup),
        "conjunctive_gate_passed": gate.passed,
        "cramers_v_split_family": str(cramers_v),
        "clopper_pearson_95_hi_per_family": str(cp95_hi),
        "audit_critical_count": audit.critical_count,
        "audit_high_count": audit.high_count,
        "audit_passed": audit.passed,
        "dataset_jcs_sha256": dataset_sha,
        "compliance_notice": MANDATORY_COMPLIANCE_NOTICE,
    }
    summary = B6SuiteSummary(
        suite_id=B6_SUITE_ID,
        suite_version=B6_SUITE_VERSION,
        family_count=len(FAMILY_IDS),
        total_cases=len(dataset),
        pass_cases=pass_total,
        abstain_cases=abstain_total,
        block_cases=block_total,
        exact_verdict_matches=exact_verdict_matches,
        exact_error_code_matches=exact_code_matches,
        over_block_golden_rate=over_block,
        auditor_urup_total=auditor_urup,
        naive_baseline_urup=naive_urup,
        conjunctive_gate_passed=gate.passed,
        cramers_v_split_family=cramers_v,
        clopper_pearson_95_hi_per_family=cp95_hi,
        audit_critical_count=audit.critical_count,
        audit_high_count=audit.high_count,
        audit_passed=audit.passed,
        dataset_jcs_sha256=dataset_sha,
        summary_jcs_sha256=sha256_jcs(summary_body),
    )
    return summary, dataset, audit


__all__ = [
    "B6_SCHEMA_VERSION",
    "B6_SUITE_ID",
    "B6_SUITE_VERSION",
    "DEFAULT_B6_SEED",
    "ERR_DUAL_SOLVER_PARITY_OR_LICENSE",
    "ERR_JC_SOFTENING_OR_SCALE_TRAP",
    "ERR_LMP_CREEP_ALLOWABLE_OR_INTERP",
    "ERR_LMP_MISSING_TEMP_UNIT_ABSTAIN",
    "ERR_LMP_RELATIVE_TEMP_TRAP",
    "ERR_NEUBER_ELASTIC_ONLY_TRAP",
    "ERR_NEUBER_HYPERBOLA_OR_RO_MISMATCH",
    "ERR_NEUBER_MISSING_N_ABSTAIN",
    "ERR_NL_CONTACT_PENETRATION_OR_CHATTER",
    "ERR_NL_EXCESSIVE_CUTBACKS",
    "ERR_NL_FRICTION_SLIP_REVERSAL",
    "ERR_NL_MISSING_CONVERGENCE_ABSTAIN",
    "ERR_NL_PREMATURE_CUTBACK_LOAD_FACTOR",
    "ERR_NL_RESIDUAL_EXCEEDED",
    "ERR_THERMO_ALPHA_OR_TEMP_UNIT_MISMATCH",
    "ERR_THERMO_MISSING_TEMP_ABSTAIN",
    "ERR_THERMO_STRESS_ALLOWABLE_EXCEEDED",
    "ERR_THERMO_UNCLOSED_EQUILIBRIUM",
    "EXCLUDED_LIVE_MODELS",
    "FAMILY_COUPLED_THERMO_EQ",
    "FAMILY_CREEP_LMP_JC",
    "FAMILY_DUAL_SOLVER_NL_CONTACT",
    "FAMILY_IDS",
    "FAMILY_RO_NEUBER_PLASTICITY",
    "LIVE_BUDGET_GOVERNANCE",
    "MANDATORY_COMPLIANCE_NOTICE",
    "MAX_LIVE_BUDGET_EUR",
    "PROVENANCE_TAG_ASSUMPTION",
    "SOLVER_TOOLCHAIN_GOVERNANCE",
    "SYNTH_ALLOY_CARDS",
    "B6AuditDecision",
    "B6SuiteSummary",
    "GeneratedSolverDeck",
    "JohnsonCookResult",
    "JsonFloatForbiddenError",
    "LarsonMillerResult",
    "LiveBudgetPolicyError",
    "NeuberROResult",
    "NonlinearConvergenceAuditResult",
    "SolverLicenseBoundaryError",
    "ThermoEquilibriumResult",
    "audit_creep_lmp_or_johnson_cook",
    "audit_dual_solver_deck_parity",
    "audit_neuber_ramberg_osgood",
    "audit_nonlinear_convergence_sol106_static",
    "build_curated_b6_cases",
    "build_curated_b6_manifest",
    "compute_johnson_cook_flow_stress",
    "compute_larson_miller_creep",
    "compute_member_thermal_force_n",
    "compute_ramberg_osgood_strain",
    "dec_exp",
    "dec_ln",
    "dec_log10",
    "dec_pow",
    "dec_sqrt",
    "evaluate_naive_b6_baseline",
    "generate_b6_powered_dataset",
    "generate_calculix_thermo_contact_deck",
    "generate_mystran_thermo_grav_deck",
    "load_b6_dataset_json",
    "round_ceiling",
    "round_floor",
    "run_b6_thermal_contact_plasticity_suite",
    "solve_neuber_ramberg_osgood",
    "validate_live_budget_policy",
    "validate_solver_license_boundary",
    "verify_b6_case_from_inputs_only",
    "verify_coupled_thermo_equilibrium",
]
