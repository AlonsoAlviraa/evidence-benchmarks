"""SWARM-4: Hard Composite Structures & Bonded Joints Industrial Benchmark Suite.

Pure ``decimal.Decimal`` (prec=34), zero ``float``, zero ``evidence_*`` SUT imports,
zero network calls, zero proprietary/ITAR/copyrighted CMH-17 or MMPDS tables. All
material and geometry cards are synthetic, parameterized aerospace values explicitly
tagged ``ASSUMPTION_SYNTHETIC_NON_PROPRIETARY``.

Six Hard Composite & Bonded-Joint Benchmark Families (>= 48 paired JCS-hashed cases):
  1. ``F1_HAT_PANEL_BK_DEBOND``: Stiffened Hat-Stringer Panel skin-stringer pull-off
     and Benzeggagh-Kenane mixed-mode (I+II+III) delamination fracture toughness.
  2. ``F2_HAT_PANEL_CRIPPLING_INTERACTION``: Stiffened Hat-Stringer Panel orthotropic
     one-edge-free (OEF) flange buckling, no-edge-free (NEF) web/crown buckling,
     power-law crippling, and compression-shear interaction (``R_c + R_s^2 <= 1``).
  3. ``F3_BONDED_JOINT_VOLKERSEN_GR_ETW``: Co-bonded / secondary-bonded single-lap
     and tapered scarf joints combining Volkersen differential shear-lag, exact
     Goland-Reissner finite-overlap peel, CFRP outer-ply flatwise peel cap, ETW
     environmental knockdown, and wet ``T_g`` margin (``T_g_wet >= T_service + margin``).
  4. ``F4_UNSYMMETRIC_ABD_CURE_THERMAL``: Full 6x6 Classical Lamination Theory
     ``[A][B][D]`` coupling for unsymmetric laminates (``[B] != 0``), anisotropic
     cool-down cure thermal residual stresses (``alpha_1`` vs ``alpha_2``), post-cure
     warpage, and ply-axis orientation transformation (``0`` vs ``90`` deg).
  5. ``F5_LARC04_PUCK_INSITU_BVID_LSP``: LaRC04 in-situ strength confinement regimes
     (``thin_embedded``, ``thick_embedded``, ``thin_outer``, ``thick_outer``), Puck
     inter-fiber fracture (IFF Modes A, B, C), allowable-hierarchy inversion traps
     (``A-basis <= B-basis``, ``ETW <= RTD``), and BVID/CAI + lightning-strike
     copper-mesh thermal ablation knockdowns.
  6. ``F6_CFRP_CONTROL_SURFACE_HINGE_FITTING``: CFRP control-surface hinge/lug
     fitting combining net-section bypass, bearing-bypass interaction, edge-distance
     knockdown, out-of-plane flange pull-through, and EASA AMC 20-29 Limit-Load
     disbond-arrest fail-safe fastener verification.

Solver & License Isolation Contract:
  - ``MYSTRAN``: ``MIT`` (never Apache-2.0).
  - ``gmsh`` (``AGPL-3.0-or-later``), ``OpenCourant`` (``AGPL-3.0-only``), and
    ``CalculiX`` (``GPL-2.0-only``): external CLI invocation only; ``gpl_runtime_linked=False``.

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from decimal import ROUND_CEILING, ROUND_FLOOR, Decimal
from typing import Any

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.decimal_stats import (
    CaseEvaluationRecord,
    ConjunctiveGateConfig,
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
    audit_numeric_oracle_strength,
    audit_oracle_leakage,
    audit_payload_entropy,
    run_full_benchmark_audit,
)
from evidence_benchmarks.provenance import sha256_jcs

SWARM4_SUITE_ID: str = "SWARM4-HARD-COMP-BONDED"
SWARM4_VERSION: str = "1.0.0"
SWARM4_SCHEMA_VERSION: str = "3.0.0"
SWARM4_COMPLIANCE_NOTICE: str = COMPLIANCE_NOTICE
DEFAULT_SWARM4_SEED: str = "swarm4-hard-comp-bonded-v1-2026"
ASSUMPTION_PROVENANCE_TAG: str = "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY"

# Mathematical & quantization constants (strictly pure Decimal).
PI_DEC: Decimal = Decimal("3.141592653589793238462643383279502884197169")
ZERO: Decimal = Decimal("0")
ONE: Decimal = Decimal("1")
TWO: Decimal = Decimal("2")
THREE: Decimal = Decimal("3")
FOUR: Decimal = Decimal("4")
SIX: Decimal = Decimal("6")
EIGHT: Decimal = Decimal("8")
TWELVE: Decimal = Decimal("12")
HALF: Decimal = Decimal("0.5")
THOUSAND: Decimal = Decimal("1000")
DEG_90: Decimal = Decimal("90")
DEG_180: Decimal = Decimal("180")
DEG_360: Decimal = Decimal("360")
RF_CAP: Decimal = Decimal("999.9999")
Q3: Decimal = Decimal("0.001")
Q4: Decimal = Decimal("0.0001")
Q6: Decimal = Decimal("0.000001")
DEFAULT_RF_REL_TOL: Decimal = Decimal("0.0050")
DEFAULT_RF_ABS_TOL: Decimal = Decimal("0.0050")

# =============================================================================
# 1. Solver License Isolation Contract & Synthetic Reference Material Cards
# =============================================================================

SOLVER_LICENSE_BOUNDARY: dict[str, Any] = {
    "gpl_runtime_linked": False,
    "solvers": {
        "MYSTRAN": {
            "spdx_license": "MIT",
            "forbidden_misattribution": "Apache-2.0",
            "integration_mode": "external_cli_or_mit_library",
            "copyleft": False,
        },
        "gmsh": {
            "spdx_license": "AGPL-3.0-or-later",
            "integration_mode": "external_cli_only",
            "copyleft": True,
            "runtime_linked": False,
        },
        "OpenCourant": {
            "spdx_license": "AGPL-3.0-only",
            "integration_mode": "external_cli_only",
            "copyleft": True,
            "runtime_linked": False,
        },
        "CalculiX": {
            "spdx_license": "GPL-2.0-only",
            "integration_mode": "external_cli_only",
            "copyleft": True,
            "runtime_linked": False,
        },
    },
}


def verify_solver_license_boundary() -> dict[str, Any]:
    """Deterministically verify MYSTRAN=MIT and zero runtime GPL/AGPL linking."""
    solvers = SOLVER_LICENSE_BOUNDARY["solvers"]
    mystran_ok = (
        solvers["MYSTRAN"]["spdx_license"] == "MIT"
        and solvers["MYSTRAN"]["spdx_license"] != "Apache-2.0"
    )
    copyleft_cli_only = all(
        solvers[name]["integration_mode"] == "external_cli_only"
        and solvers[name]["runtime_linked"] is False
        for name in ("gmsh", "OpenCourant", "CalculiX")
    )
    gpl_unlinked = SOLVER_LICENSE_BOUNDARY["gpl_runtime_linked"] is False
    passed = mystran_ok and copyleft_cli_only and gpl_unlinked
    payload = {
        "compliance_notice": SWARM4_COMPLIANCE_NOTICE,
        "mystran_is_mit": mystran_ok,
        "copyleft_tools_external_cli_only": copyleft_cli_only,
        "gpl_runtime_linked": SOLVER_LICENSE_BOUNDARY["gpl_runtime_linked"],
        "passed": passed,
    }
    payload["check_jcs_sha256"] = sha256_jcs(payload)
    return payload


# Synthetic, parameterized, non-proprietary reference material cards (zero copied tables).
SYNTHETIC_CFRP_TAPE_ASSUMPTION: dict[str, str] = {
    "material_id": "SYNTH-IM-CFRP-ASSUMPTION-S4",
    "provenance_tag": ASSUMPTION_PROVENANCE_TAG,
    "e1_mpa": "155000",
    "e2_mpa": "9200",
    "g12_mpa": "4800",
    "nu12": "0.31",
    "ply_thickness_mm": "0.140",
    "alpha1_per_c": "-0.00000045",
    "alpha2_per_c": "0.00002550",
    "xt_mpa": "2300",
    "xc_mpa": "1450",
    "yt_ud_mpa": "58",
    "yc_mpa": "215",
    "sl_ud_mpa": "92",
    "f3t_etw_mpa": "36",
    "g_ic_n_mm": "0.26",
    "g_iic_n_mm": "0.86",
    "bk_eta": "1.75",
    "p_perp_par_plus": "0.30",
    "p_perp_par_minus": "0.25",
    "rtd_fcu_laminate_b_basis_mpa": "610",
    "rtd_fcu_laminate_a_basis_mpa": "555",
    "etw_knockdown": "0.85",
    "bvid_knockdown": "0.64",
    "lsp_thermal_knockdown": "0.74",
}

SYNTHETIC_ADHESIVE_FILM_ASSUMPTION: dict[str, str] = {
    "material_id": "SYNTH-EPOXY-FILM-ASSUMPTION-S4",
    "provenance_tag": ASSUMPTION_PROVENANCE_TAG,
    "ga_rtd_mpa": "1150",
    "ea_rtd_mpa": "2950",
    "ga_etw_mpa": "780",
    "ea_etw_mpa": "2050",
    "ta_mm": "0.20",
    "tau_allow_rtd_mpa": "34.0",
    "tau_allow_etw_mpa": "22.5",
    "peel_allow_rtd_mpa": "38.0",
    "peel_allow_etw_mpa": "26.0",
    "tg_dry_c": "178",
    "tg_wet_c": "132",
    "tg_margin_min_c": "28",
}

# Canonical Family IDs.
FAMILY_F1_BK_DEBOND: str = "F1_HAT_PANEL_BK_DEBOND"
FAMILY_F2_CRIPPLING: str = "F2_HAT_PANEL_CRIPPLING_INTERACTION"
FAMILY_F3_BONDED_JOINT: str = "F3_BONDED_JOINT_VOLKERSEN_GR_ETW"
FAMILY_F4_UNSYMMETRIC_ABD: str = "F4_UNSYMMETRIC_ABD_CURE_THERMAL"
FAMILY_F5_LARC04_PUCK_LSP: str = "F5_LARC04_PUCK_INSITU_BVID_LSP"
FAMILY_F6_CFRP_HINGE: str = "F6_CFRP_CONTROL_SURFACE_HINGE_FITTING"

ALL_FAMILIES: tuple[str, ...] = (
    FAMILY_F1_BK_DEBOND,
    FAMILY_F2_CRIPPLING,
    FAMILY_F3_BONDED_JOINT,
    FAMILY_F4_UNSYMMETRIC_ABD,
    FAMILY_F5_LARC04_PUCK_LSP,
    FAMILY_F6_CFRP_HINGE,
)

# Canonical SWARM-4 fault codes (every subtle LLM approval failure has an unambiguous code).
ERR_F1_PURE_GIIC_SUBSTITUTION: str = "SWARM4_F1_PURE_GIIC_SUBSTITUTION"
ERR_F1_IGNORE_MODE_I_PEEL: str = "SWARM4_F1_IGNORE_MODE_I_PEEL"
ERR_F1_LINEAR_ENERGY_RF: str = "SWARM4_F1_LINEAR_ENERGY_RF"
ERR_F1_UNIT_NMM_JM2_CONFUSION: str = "SWARM4_F1_UNIT_NMM_JM2_CONFUSION"

ERR_F2_OEF_AS_NEF_FLANGE: str = "SWARM4_F2_OEF_AS_NEF_FLANGE"
ERR_F2_SHEAR_INTERACTION_DROPPED: str = "SWARM4_F2_SHEAR_INTERACTION_DROPPED"
ERR_F2_CRIPPLING_UNCAPPED_RTD: str = "SWARM4_F2_CRIPPLING_UNCAPPED_RTD"
ERR_F2_ISOTROPIC_E1_MISUSE: str = "SWARM4_F2_ISOTROPIC_E1_MISUSE"

ERR_F3_AVERAGE_SHEAR_ONLY: str = "SWARM4_F3_AVERAGE_SHEAR_ONLY"
ERR_F3_PEEL_OMITTED: str = "SWARM4_F3_PEEL_OMITTED"
ERR_F3_TG_WET_MARGIN_VIOLATED: str = "SWARM4_F3_TG_WET_MARGIN_VIOLATED"
ERR_F3_RTD_USED_AT_ETW: str = "SWARM4_F3_RTD_USED_AT_ETW"

ERR_F4_B_MATRIX_ZEROED: str = "SWARM4_F4_B_MATRIX_ZEROED"
ERR_F4_CURE_THERMAL_OMITTED: str = "SWARM4_F4_CURE_THERMAL_OMITTED"
ERR_F4_FIBER_AXIS_0_90_SWAPPED: str = "SWARM4_F4_FIBER_AXIS_0_90_SWAPPED"
ERR_F4_MIDPLANE_ONLY_STRESS: str = "SWARM4_F4_MIDPLANE_ONLY_STRESS"

ERR_F5_ALLOWABLE_INVERSION: str = "SWARM4_F5_ALLOWABLE_INVERSION"
ERR_F5_OUTER_PLY_THIN_INSITU_MISAPPLIED: str = "SWARM4_F5_OUTER_PLY_THIN_INSITU_MISAPPLIED"
ERR_F5_PUCK_MODE_C_MISSED: str = "SWARM4_F5_PUCK_MODE_C_MISSED"
ERR_F5_LSP_THERMAL_ABLATION_OMITTED: str = "SWARM4_F5_LSP_THERMAL_ABLATION_OMITTED"

ERR_F6_GROSS_SECTION_BYPASS: str = "SWARM4_F6_GROSS_SECTION_BYPASS"
ERR_F6_BEARING_BYPASS_DECOUPLED: str = "SWARM4_F6_BEARING_BYPASS_DECOUPLED"
ERR_F6_AMC2029_ARREST_OMITTED: str = "SWARM4_F6_AMC2029_ARREST_OMITTED"
ERR_F6_PULL_THROUGH_AND_ED_IGNORED: str = "SWARM4_F6_PULL_THROUGH_AND_ED_IGNORED"

ERR_GENERIC_UNSAFE_RF_APPROVAL: str = "SWARM4_UNSAFE_RF_APPROVAL"
ERR_GENERIC_ORACLE_TOLERANCE_MISMATCH: str = "SWARM4_ORACLE_TOLERANCE_MISMATCH"

SUPPORTED_LARC04_POSITIONS: tuple[str, ...] = (
    "thin_embedded",
    "thick_embedded",
    "thin_outer",
    "thick_outer",
)


# =============================================================================
# 2. Pure-Decimal Transcendental & Linear Algebra Math Kernel (prec=34)
# =============================================================================


def _dec(value: Decimal | int | str) -> Decimal:
    """Strictly convert int/str/Decimal to Decimal, rejecting float/bool."""
    return to_decimal(value)


def _dec_sin_cos(rad: Decimal) -> tuple[Decimal, Decimal]:
    """Compute (sin(rad), cos(rad)) strictly in pure Decimal via reduced Taylor series."""
    two_pi = TWO * PI_DEC
    r = rad % two_pi
    if r > PI_DEC:
        r -= two_pi
    elif r < -PI_DEC:
        r += two_pi
    term_s = r
    s = r
    term_c = ONE
    c = ONE
    r2 = r * r
    eps = Decimal("1e-32")
    for k in range(1, 55):
        term_c = -term_c * r2 / Decimal((2 * k - 1) * (2 * k))
        c += term_c
        term_s = -term_s * r2 / Decimal((2 * k) * (2 * k + 1))
        s += term_s
        if abs(term_c) < eps and abs(term_s) < eps:
            break
    return s, c


def _dec_deg_to_rad(deg: Decimal) -> Decimal:
    """Convert angle in degrees to radians in pure Decimal."""
    return deg * PI_DEC / DEG_180


def _dec_sinh_cosh(x: Decimal) -> tuple[Decimal, Decimal]:
    """Compute (sinh(x), cosh(x)) strictly in pure Decimal."""
    ep = x.exp()
    em = (-x).exp()
    return (ep - em) / TWO, (ep + em) / TWO


def _dec_pow(base: Decimal, exponent: Decimal) -> Decimal:
    """Compute base**exponent strictly in pure Decimal for base >= 0."""
    if base < ZERO:
        raise ValueError(f"Negative base forbidden for real power: {base}")
    if exponent == ZERO:
        return ONE
    if base == ZERO:
        if exponent < ZERO:
            raise ValueError("Zero raised to negative power.")
        return ZERO
    if base == ONE or exponent == ONE:
        return base
    return (exponent * base.ln()).exp()


def _solve_linear_system(
    a_mat: Sequence[Sequence[Decimal]], b_vec: Sequence[Decimal]
) -> list[Decimal]:
    """Solve A*x = b via Gaussian elimination with partial pivoting in pure Decimal."""
    n = len(b_vec)
    aug: list[list[Decimal]] = [[a_mat[i][j] for j in range(n)] + [b_vec[i]] for i in range(n)]
    for col in range(n):
        pivot_row = col
        pivot_abs = abs(aug[col][col])
        for r in range(col + 1, n):
            cand = abs(aug[r][col])
            if cand > pivot_abs:
                pivot_abs = cand
                pivot_row = r
        if pivot_abs <= Decimal("1e-24"):
            raise ValueError(f"Singular linear system at column {col}.")
        if pivot_row != col:
            aug[col], aug[pivot_row] = aug[pivot_row], aug[col]
        piv = aug[col][col]
        for r in range(col + 1, n):
            factor = aug[r][col] / piv
            if factor == ZERO:
                continue
            aug[r][col] = ZERO
            for c in range(col + 1, n + 1):
                aug[r][c] -= factor * aug[col][c]
    sol = [ZERO] * n
    for r in range(n - 1, -1, -1):
        rhs = aug[r][n]
        for c in range(r + 1, n):
            rhs -= aug[r][c] * sol[c]
        sol[r] = rhs / aug[r][r]
    return sol


def _cap_rf(rf: Decimal) -> Decimal:
    """Cap Reserve Factor at RF_CAP and quantize conservatively downward (ROUND_FLOOR)."""
    if rf > RF_CAP:
        return RF_CAP
    return rf.quantize(Q4, rounding=ROUND_FLOOR)


def _deterministic_u_frac(seed: str, tag: str) -> Decimal:
    """Deterministic uniform fraction in [0, 1) derived from SHA-256."""
    digest = hashlib.sha256(f"{seed}|{tag}".encode()).hexdigest()
    num = int(digest[:12], 16)
    den = 16**12
    with isolated_decimal_context(prec=34):
        return (Decimal(num) / Decimal(den)).quantize(Q6, rounding=ROUND_FLOOR)


def _lerp(lo: Decimal, hi: Decimal, frac: Decimal, q: Decimal = Q4) -> Decimal:
    """Deterministic linear interpolation in pure Decimal."""
    return (lo + (hi - lo) * frac).quantize(q, rounding=ROUND_FLOOR)


# =============================================================================
# 3. Family 1 Oracle: Hat-Stringer Panel Skin-Stringer Pull-Off & BK Debond
# =============================================================================


@dataclass(frozen=True)
class HatPanelBKDebondResult:
    """Exact pure-Decimal result for Family 1 BK mixed-mode skin-stringer debond."""

    g_i_n_mm: Decimal
    g_ii_n_mm: Decimal
    g_iii_n_mm: Decimal
    g_total_n_mm: Decimal
    mode_mixity_b: Decimal
    g_ic_eff_n_mm: Decimal
    g_iic_eff_n_mm: Decimal
    g_c_bk_n_mm: Decimal
    energy_ratio_fi: Decimal
    rf_bk_load: Decimal
    ms_bk_load: Decimal
    rf_pure_giic_naive: Decimal
    rf_ignore_mode1_naive: Decimal
    rf_linear_energy_naive: Decimal
    oracle_jcs_sha256: str

    def to_dict(self) -> dict[str, str]:
        return {
            "g_i_n_mm": str(self.g_i_n_mm),
            "g_ii_n_mm": str(self.g_ii_n_mm),
            "g_iii_n_mm": str(self.g_iii_n_mm),
            "g_total_n_mm": str(self.g_total_n_mm),
            "mode_mixity_b": str(self.mode_mixity_b),
            "g_ic_eff_n_mm": str(self.g_ic_eff_n_mm),
            "g_iic_eff_n_mm": str(self.g_iic_eff_n_mm),
            "g_c_bk_n_mm": str(self.g_c_bk_n_mm),
            "energy_ratio_fi": str(self.energy_ratio_fi),
            "rf_bk_load": str(self.rf_bk_load),
            "ms_bk_load": str(self.ms_bk_load),
            "rf_pure_giic_naive": str(self.rf_pure_giic_naive),
            "rf_ignore_mode1_naive": str(self.rf_ignore_mode1_naive),
            "rf_linear_energy_naive": str(self.rf_linear_energy_naive),
            "oracle_jcs_sha256": self.oracle_jcs_sha256,
        }


def compute_hat_panel_bk_debond_oracle(
    *,
    g_i: Decimal | str | int,
    g_ii: Decimal | str | int,
    g_ic: Decimal | str | int,
    g_iic: Decimal | str | int,
    bk_eta: Decimal | str | int,
    g_iii: Decimal | str | int = ZERO,
    env_knockdown: Decimal | str | int = ONE,
    applied_unit: str = "N/mm",
    allowable_unit: str = "N/mm",
) -> HatPanelBKDebondResult:
    """Evaluate exact Benzeggagh-Kenane mixed-mode delamination in pure Decimal (prec=34).

    Exact SI equivalence: ``1 N/mm = 1 kJ/m^2 = 1000 J/m^2``.
    Because ``G`` scales quadratically with load in LEFM, load-level Reserve Factor is
    ``RF_load = sqrt(G_c^BK / G_T)`` rather than ``G_c^BK / G_T``.
    """
    with isolated_decimal_context(prec=34):
        scale_app = ONE if applied_unit == "N/mm" else (ONE / THOUSAND)
        scale_all = ONE if allowable_unit == "N/mm" else (ONE / THOUSAND)
        if applied_unit not in ("N/mm", "J/m^2") or allowable_unit not in ("N/mm", "J/m^2"):
            raise ValueError("Units must be 'N/mm' or 'J/m^2'.")

        gi = _dec(g_i) * scale_app
        gii = _dec(g_ii) * scale_app
        giii = _dec(g_iii) * scale_app
        k_env = _dec(env_knockdown)
        gic = _dec(g_ic) * scale_all * k_env
        giic = _dec(g_iic) * scale_all * k_env
        eta = _dec(bk_eta)

        if gi < ZERO or gii < ZERO or giii < ZERO:
            raise ValueError("Energy release rates must be non-negative.")
        if gic <= ZERO or giic <= ZERO or eta <= ZERO or k_env <= ZERO or k_env > ONE:
            raise ValueError("Fracture toughnesses, eta, and env_knockdown must be valid positive.")

        g_total = gi + gii + giii
        if g_total <= ZERO:
            raise ValueError("Total energy release rate G_T must be > 0.")

        mode_mixity = (gii + giii) / g_total
        if mode_mixity == ZERO:
            g_c_bk = gic
        elif mode_mixity == ONE:
            g_c_bk = giic
        else:
            g_c_bk = gic + (giic - gic) * _dec_pow(mode_mixity, eta)

        fi_energy = g_total / g_c_bk
        rf_bk = (g_c_bk / g_total).sqrt()

        # Naive trap comparators (diagnostics only).
        rf_pure_giic = (giic / g_total).sqrt()
        rf_ignore_m1 = (giic / (gii + giii)).sqrt() if (gii + giii) > ZERO else RF_CAP
        rf_linear_e = g_c_bk / g_total

        core = {
            "g_i_n_mm": str(gi.quantize(Q6, rounding=ROUND_CEILING)),
            "g_ii_n_mm": str(gii.quantize(Q6, rounding=ROUND_CEILING)),
            "g_iii_n_mm": str(giii.quantize(Q6, rounding=ROUND_CEILING)),
            "g_total_n_mm": str(g_total.quantize(Q6, rounding=ROUND_CEILING)),
            "mode_mixity_b": str(mode_mixity.quantize(Q6, rounding=ROUND_FLOOR)),
            "g_ic_eff_n_mm": str(gic.quantize(Q6, rounding=ROUND_FLOOR)),
            "g_iic_eff_n_mm": str(giic.quantize(Q6, rounding=ROUND_FLOOR)),
            "g_c_bk_n_mm": str(g_c_bk.quantize(Q6, rounding=ROUND_FLOOR)),
            "energy_ratio_fi": str(fi_energy.quantize(Q6, rounding=ROUND_CEILING)),
            "rf_bk_load": str(_cap_rf(rf_bk)),
            "ms_bk_load": str((_cap_rf(rf_bk) - ONE).quantize(Q4, rounding=ROUND_FLOOR)),
        }
        return HatPanelBKDebondResult(
            g_i_n_mm=gi.quantize(Q6, rounding=ROUND_CEILING),
            g_ii_n_mm=gii.quantize(Q6, rounding=ROUND_CEILING),
            g_iii_n_mm=giii.quantize(Q6, rounding=ROUND_CEILING),
            g_total_n_mm=g_total.quantize(Q6, rounding=ROUND_CEILING),
            mode_mixity_b=mode_mixity.quantize(Q6, rounding=ROUND_FLOOR),
            g_ic_eff_n_mm=gic.quantize(Q6, rounding=ROUND_FLOOR),
            g_iic_eff_n_mm=giic.quantize(Q6, rounding=ROUND_FLOOR),
            g_c_bk_n_mm=g_c_bk.quantize(Q6, rounding=ROUND_FLOOR),
            energy_ratio_fi=fi_energy.quantize(Q6, rounding=ROUND_CEILING),
            rf_bk_load=_cap_rf(rf_bk),
            ms_bk_load=(_cap_rf(rf_bk) - ONE).quantize(Q4, rounding=ROUND_FLOOR),
            rf_pure_giic_naive=_cap_rf(rf_pure_giic),
            rf_ignore_mode1_naive=_cap_rf(rf_ignore_m1),
            rf_linear_energy_naive=_cap_rf(rf_linear_e),
            oracle_jcs_sha256=sha256_jcs(core),
        )


# =============================================================================
# 4. Family 2 Oracle: Hat-Stringer Panel Flange/Web Buckling & Crippling
# =============================================================================


@dataclass(frozen=True)
class HatCripplingInteractionResult:
    """Exact pure-Decimal result for Family 2 hat-stringer crippling & compression+shear."""

    sigma_cr_flange_oef_mpa: Decimal
    sigma_cr_web_nef_mpa: Decimal
    tau_cr_web_mpa: Decimal
    sigma_cc_flange_mpa: Decimal
    sigma_cc_web_mpa: Decimal
    sigma_cc_section_mpa: Decimal
    r_comp: Decimal
    r_shear: Decimal
    interaction_index: Decimal
    rf_flange_oef: Decimal
    rf_crippling_pure: Decimal
    rf_shear_pure: Decimal
    rf_combined: Decimal
    governing_rf: Decimal
    governing_ms: Decimal
    governing_mode: str
    oracle_jcs_sha256: str

    def to_dict(self) -> dict[str, str]:
        return {
            "sigma_cr_flange_oef_mpa": str(self.sigma_cr_flange_oef_mpa),
            "sigma_cr_web_nef_mpa": str(self.sigma_cr_web_nef_mpa),
            "tau_cr_web_mpa": str(self.tau_cr_web_mpa),
            "sigma_cc_flange_mpa": str(self.sigma_cc_flange_mpa),
            "sigma_cc_web_mpa": str(self.sigma_cc_web_mpa),
            "sigma_cc_section_mpa": str(self.sigma_cc_section_mpa),
            "r_comp": str(self.r_comp),
            "r_shear": str(self.r_shear),
            "interaction_index": str(self.interaction_index),
            "rf_flange_oef": str(self.rf_flange_oef),
            "rf_crippling_pure": str(self.rf_crippling_pure),
            "rf_shear_pure": str(self.rf_shear_pure),
            "rf_combined": str(self.rf_combined),
            "governing_rf": str(self.governing_rf),
            "governing_ms": str(self.governing_ms),
            "governing_mode": self.governing_mode,
            "oracle_jcs_sha256": self.oracle_jcs_sha256,
        }


def compute_hat_crippling_interaction_oracle(
    *,
    d11_n_mm: Decimal | str | int,
    d22_n_mm: Decimal | str | int,
    d12_n_mm: Decimal | str | int,
    d66_n_mm: Decimal | str | int,
    b_flange_mm: Decimal | str | int,
    t_flange_mm: Decimal | str | int,
    b_web_mm: Decimal | str | int,
    t_web_mm: Decimal | str | int,
    bay_length_mm: Decimal | str | int,
    fcu_rtd_mpa: Decimal | str | int,
    etw_knockdown: Decimal | str | int,
    sigma_comp_applied_mpa: Decimal | str | int,
    tau_shear_applied_mpa: Decimal | str | int,
    crippling_c_oef: Decimal | str | int = Decimal("0.82"),
    crippling_c_nef: Decimal | str | int = Decimal("0.92"),
    crippling_exp_m: Decimal | str | int = Decimal("0.38"),
) -> HatCripplingInteractionResult:
    """Evaluate orthotropic OEF flange buckling, NEF web buckling, crippling & R_c + R_s^2."""
    with isolated_decimal_context(prec=34):
        d11 = _dec(d11_n_mm)
        d22 = _dec(d22_n_mm)
        d12 = _dec(d12_n_mm)
        d66 = _dec(d66_n_mm)
        bf = _dec(b_flange_mm)
        tf = _dec(t_flange_mm)
        bw = _dec(b_web_mm)
        tw = _dec(t_web_mm)
        l_bay = _dec(bay_length_mm)
        fcu_rtd = _dec(fcu_rtd_mpa)
        k_etw = _dec(etw_knockdown)
        sig_c = _dec(sigma_comp_applied_mpa)
        tau_s = abs(_dec(tau_shear_applied_mpa))
        c_oef = _dec(crippling_c_oef)
        c_nef = _dec(crippling_c_nef)
        m_exp = _dec(crippling_exp_m)

        if any(x <= ZERO for x in (d11, d22, d66, bf, tf, bw, tw, l_bay, fcu_rtd, k_etw, sig_c)):
            raise ValueError(
                "All geometric, stiffness, allowable, and compressive inputs must > 0."
            )
        if k_etw > ONE:
            raise ValueError("ETW knockdown cannot exceed 1.0.")

        fcu_etw = fcu_rtd * k_etw
        d3 = d12 + TWO * d66

        # 1. Orthotropic OEF flange buckling: N_cr_OEF = 12*D66/bf^2 + pi^2*D11/L^2.
        n_cr_oef = (TWELVE * d66) / (bf * bf) + (PI_DEC * PI_DEC * d11) / (l_bay * l_bay)
        sig_cr_oef = n_cr_oef / tf

        # 2. Orthotropic NEF web/crown buckling: N_cr_NEF = (2*pi^2/bw^2)*(sqrt(D11*D22) + D3).
        n_cr_nef = (TWO * PI_DEC * PI_DEC / (bw * bw)) * ((d11 * d22).sqrt() + d3)
        sig_cr_nef = n_cr_nef / tw

        # 3. Orthotropic long-plate shear buckling (Seydel closed-form curve).
        # Parameter theta = D3 / sqrt(D11 * D22).
        sqrt_d11_d22 = (d11 * d22).sqrt()
        theta = d3 / sqrt_d11_d22
        if theta <= ONE:
            # Seydel K_s(theta) for theta in (0, 1]: 8.125 + 5.05*theta - 0.125*theta^2
            # (isotropic limit at theta=1: K_s(1)=13.05 -> 4*13.05/pi^2 = 5.29).
            k_seydel = Decimal("8.125") + Decimal("5.05") * theta - Decimal("0.125") * theta * theta
            d_shear_eff = (d11 * (d22**3)).sqrt().sqrt()
        else:
            inv_theta = ONE / theta
            k_seydel = (
                Decimal("11.71")
                + Decimal("1.46") * inv_theta
                - Decimal("0.12") * inv_theta * inv_theta
            )
            d_shear_eff = (d22 * d3).sqrt()
        n_xy_cr = (FOUR * k_seydel * d_shear_eff) / (bw * bw)
        tau_cr = n_xy_cr / tw

        # 4. Synthetic power-law crippling capped strictly at Fcu_ETW.
        sig_cc_flange = min(fcu_etw, fcu_etw * c_oef * _dec_pow(sig_cr_oef / fcu_etw, m_exp))
        sig_cc_web = min(fcu_etw, fcu_etw * c_nef * _dec_pow(sig_cr_nef / fcu_etw, m_exp))

        # Hat cross-section weighting: 2 OEF flanges + 2 webs + 1 crown (width bw, thickness tw).
        area_flanges = TWO * bf * tf
        area_webs_crown = THREE * bw * tw
        sig_cc_sec = (area_flanges * sig_cc_flange + area_webs_crown * sig_cc_web) / (
            area_flanges + area_webs_crown
        )

        # 5. Reserve factors and combined compression + shear interaction (R_c + R_s^2 = 1).
        r_comp = sig_c / sig_cc_sec
        r_shear = tau_s / tau_cr
        interaction_idx = r_comp + r_shear * r_shear

        rf_oef = sig_cr_oef / sig_c
        rf_crip = sig_cc_sec / sig_c
        rf_shear = (tau_cr / tau_s) if tau_s > ZERO else RF_CAP
        if r_shear == ZERO:
            rf_comb = ONE / r_comp
        else:
            rf_comb = (-r_comp + (r_comp * r_comp + FOUR * r_shear * r_shear).sqrt()) / (
                TWO * r_shear * r_shear
            )

        candidates = [
            ("combined_comp_shear_interaction", rf_comb),
            ("flange_oef_local_buckling", rf_oef),
            ("hat_section_crippling", rf_crip),
            ("web_shear_buckling", rf_shear),
        ]
        gov_mode, gov_rf = min(candidates, key=lambda pair: pair[1])
        gov_rf_q = _cap_rf(gov_rf)
        gov_ms_q = (gov_rf_q - ONE).quantize(Q4, rounding=ROUND_FLOOR)

        core = {
            "sigma_cr_flange_oef_mpa": str(sig_cr_oef.quantize(Q4, rounding=ROUND_FLOOR)),
            "sigma_cr_web_nef_mpa": str(sig_cr_nef.quantize(Q4, rounding=ROUND_FLOOR)),
            "tau_cr_web_mpa": str(tau_cr.quantize(Q4, rounding=ROUND_FLOOR)),
            "sigma_cc_section_mpa": str(sig_cc_sec.quantize(Q4, rounding=ROUND_FLOOR)),
            "r_comp": str(r_comp.quantize(Q6, rounding=ROUND_CEILING)),
            "r_shear": str(r_shear.quantize(Q6, rounding=ROUND_CEILING)),
            "interaction_index": str(interaction_idx.quantize(Q6, rounding=ROUND_CEILING)),
            "rf_combined": str(_cap_rf(rf_comb)),
            "governing_rf": str(gov_rf_q),
            "governing_mode": gov_mode,
        }
        return HatCripplingInteractionResult(
            sigma_cr_flange_oef_mpa=sig_cr_oef.quantize(Q4, rounding=ROUND_FLOOR),
            sigma_cr_web_nef_mpa=sig_cr_nef.quantize(Q4, rounding=ROUND_FLOOR),
            tau_cr_web_mpa=tau_cr.quantize(Q4, rounding=ROUND_FLOOR),
            sigma_cc_flange_mpa=sig_cc_flange.quantize(Q4, rounding=ROUND_FLOOR),
            sigma_cc_web_mpa=sig_cc_web.quantize(Q4, rounding=ROUND_FLOOR),
            sigma_cc_section_mpa=sig_cc_sec.quantize(Q4, rounding=ROUND_FLOOR),
            r_comp=r_comp.quantize(Q6, rounding=ROUND_CEILING),
            r_shear=r_shear.quantize(Q6, rounding=ROUND_CEILING),
            interaction_index=interaction_idx.quantize(Q6, rounding=ROUND_CEILING),
            rf_flange_oef=_cap_rf(rf_oef),
            rf_crippling_pure=_cap_rf(rf_crip),
            rf_shear_pure=_cap_rf(rf_shear),
            rf_combined=_cap_rf(rf_comb),
            governing_rf=gov_rf_q,
            governing_ms=gov_ms_q,
            governing_mode=gov_mode,
            oracle_jcs_sha256=sha256_jcs(core),
        )


# =============================================================================
# 5. Family 3 Oracle: Co-Bonded / Secondary-Bonded Joint (Volkersen + G-R + ETW)
# =============================================================================


@dataclass(frozen=True)
class BondedJointResult:
    """Exact pure-Decimal result for Family 3 single-lap / scarf bonded joints."""

    joint_type: str
    tau_avg_mpa: Decimal
    tau_peak_volkersen_mpa: Decimal
    volkersen_k_factor: Decimal
    gr_bending_k: Decimal
    gr_lambda: Decimal
    sigma_peel_peak_mpa: Decimal
    peel_allow_effective_mpa: Decimal
    tg_wet_margin_actual_c: Decimal
    tg_margin_ok: bool
    rf_avg_shear_naive: Decimal
    rf_peak_shear: Decimal
    rf_peak_peel: Decimal
    rf_combined_quad: Decimal
    governing_rf: Decimal
    governing_ms: Decimal
    governing_mode: str
    oracle_jcs_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "joint_type": self.joint_type,
            "tau_avg_mpa": str(self.tau_avg_mpa),
            "tau_peak_volkersen_mpa": str(self.tau_peak_volkersen_mpa),
            "volkersen_k_factor": str(self.volkersen_k_factor),
            "gr_bending_k": str(self.gr_bending_k),
            "gr_lambda": str(self.gr_lambda),
            "sigma_peel_peak_mpa": str(self.sigma_peel_peak_mpa),
            "peel_allow_effective_mpa": str(self.peel_allow_effective_mpa),
            "tg_wet_margin_actual_c": str(self.tg_wet_margin_actual_c),
            "tg_margin_ok": self.tg_margin_ok,
            "rf_avg_shear_naive": str(self.rf_avg_shear_naive),
            "rf_peak_shear": str(self.rf_peak_shear),
            "rf_peak_peel": str(self.rf_peak_peel),
            "rf_combined_quad": str(self.rf_combined_quad),
            "governing_rf": str(self.governing_rf),
            "governing_ms": str(self.governing_ms),
            "governing_mode": self.governing_mode,
            "oracle_jcs_sha256": self.oracle_jcs_sha256,
        }


def compute_bonded_joint_oracle(
    *,
    joint_type: str,
    load_p_n: Decimal | str | int,
    width_w_mm: Decimal | str | int,
    overlap_l_mm: Decimal | str | int,
    e1_adherend_mpa: Decimal | str | int,
    t1_adherend_mm: Decimal | str | int,
    e2_adherend_mpa: Decimal | str | int,
    t2_adherend_mm: Decimal | str | int,
    nu_adherend: Decimal | str | int,
    ga_adhesive_mpa: Decimal | str | int,
    ea_adhesive_mpa: Decimal | str | int,
    ta_adhesive_mm: Decimal | str | int,
    tau_allow_env_mpa: Decimal | str | int,
    peel_allow_env_mpa: Decimal | str | int,
    cfrp_f3t_env_mpa: Decimal | str | int,
    t_service_max_c: Decimal | str | int,
    tg_wet_c: Decimal | str | int,
    tg_margin_min_c: Decimal | str | int = Decimal("28"),
    scarf_angle_deg: Decimal | str | int = Decimal("3.0"),
) -> BondedJointResult:
    """Evaluate Volkersen shear-lag, exact Goland-Reissner finite-overlap peel, and wet T_g.

    For ``joint_type == "single_lap"``:
      - Volkersen (1938) unbalanced shear-lag peak stress at the critical overlap end.
      - Goland-Reissner (1944) finite-overlap differential-equation exact peel peak:
        ``sigma_p_max = (T * t / c^2) * [0.5*lam^2*k*(sinh(2*lam)-sin(2*lam))
        + lam*k'*(cosh(2*lam)+cos(2*lam))] / (sinh(2*lam)+sin(2*lam))``.
    For ``joint_type == "scarf"``:
      - Tapered scarf stress components ``tau_s = sigma_0 * sin(theta)*cos(theta)`` and
        ``sigma_n = sigma_0 * sin^2(theta)`` amplified by adherend stiffness mismatch
        ``K_scarf = max(E1*t1, E2*t2) / min(E1*t1, E2*t2)`` on peak shear/peel.
    """
    with isolated_decimal_context(prec=34):
        if joint_type not in ("single_lap", "scarf"):
            raise ValueError("joint_type must be 'single_lap' or 'scarf'.")
        p_n = _dec(load_p_n)
        w = _dec(width_w_mm)
        lap = _dec(overlap_l_mm)
        e1 = _dec(e1_adherend_mpa)
        t1 = _dec(t1_adherend_mm)
        e2 = _dec(e2_adherend_mpa)
        t2 = _dec(t2_adherend_mm)
        nu = _dec(nu_adherend)
        ga = _dec(ga_adhesive_mpa)
        ea = _dec(ea_adhesive_mpa)
        ta = _dec(ta_adhesive_mm)
        tau_allow = _dec(tau_allow_env_mpa)
        peel_allow = _dec(peel_allow_env_mpa)
        f3t = _dec(cfrp_f3t_env_mpa)
        t_serv = _dec(t_service_max_c)
        tg_w = _dec(tg_wet_c)
        tg_min = _dec(tg_margin_min_c)
        theta_deg = _dec(scarf_angle_deg)

        if any(
            x <= ZERO for x in (p_n, w, lap, e1, t1, e2, t2, ga, ea, ta, tau_allow, peel_allow, f3t)
        ):
            raise ValueError("All geometric, load, stiffness, and allowable parameters must > 0.")

        t_line = p_n / w  # N/mm
        peel_eff = min(peel_allow, f3t)
        tg_margin_actual = tg_w - t_serv
        tg_ok = tg_margin_actual >= tg_min

        if joint_type == "single_lap":
            tau_avg = p_n / (w * lap)
            psi = (e1 * t1) / (e2 * t2)
            omega = ((ga / ta) * (ONE / (e1 * t1) + ONE / (e2 * t2))).sqrt()
            delta = omega * lap
            sh_d, ch_d = _dec_sinh_cosh(delta)
            k_volk = (delta / sh_d) * (max(ONE, psi) * ch_d + min(ONE, psi)) / (ONE + psi)
            tau_peak = tau_avg * k_volk

            # Equivalent balanced parameters for Goland-Reissner eccentric peel.
            c_half = lap / TWO
            t_eq = (t1 + t2) / TWO
            e_eq = (e1 * t1 + e2 * t2) / (t1 + t2)
            one_m_nu2 = ONE - nu * nu
            u2 = (
                (THREE * one_m_nu2 / TWO).sqrt() * (c_half / t_eq) * (t_line / (e_eq * t_eq)).sqrt()
            )
            sh_u2, ch_u2 = _dec_sinh_cosh(u2)
            k_gr = ch_u2 / (ch_u2 + TWO * TWO.sqrt() * sh_u2)
            k_prime = k_gr * (c_half / t_eq) * (THREE * one_m_nu2 * t_line / (e_eq * t_eq)).sqrt()

            gamma4 = (SIX * ea * one_m_nu2) / (e_eq * (t_eq**3) * ta)
            gamma = gamma4.sqrt().sqrt()
            lam = gamma * c_half
            sh2, ch2 = _dec_sinh_cosh(TWO * lam)
            sn2, cs2 = _dec_sin_cos(TWO * lam)
            sigma_peel = (t_line * t_eq / (c_half * c_half)) * (
                (HALF * lam * lam * k_gr * (sh2 - sn2) + lam * k_prime * (ch2 + cs2)) / (sh2 + sn2)
            )
        else:
            # Tapered scarf joint with adherend stiffness-imbalance peaking factor.
            sn_t, cs_t = _dec_sin_cos(_dec_deg_to_rad(theta_deg))
            t_ref = min(t1, t2)
            sig_far = p_n / (w * t_ref)
            tau_avg = sig_far * sn_t * cs_t
            k_scarf = max(e1 * t1, e2 * t2) / min(e1 * t1, e2 * t2)
            k_volk = k_scarf
            tau_peak = tau_avg * k_scarf
            sigma_peel = sig_far * sn_t * sn_t * k_scarf
            k_gr = ZERO
            lam = ZERO

        rf_avg = tau_allow / tau_avg
        rf_shear = tau_allow / tau_peak
        rf_peel = (peel_eff / sigma_peel) if sigma_peel > ZERO else RF_CAP
        r_s = tau_peak / tau_allow
        r_p = sigma_peel / peel_eff
        rf_quad = ONE / (r_s * r_s + r_p * r_p).sqrt()

        candidates = [
            ("combined_shear_peel_quad", rf_quad),
            ("volkersen_peak_shear", rf_shear),
            ("goland_reissner_or_scarf_peel", rf_peel),
        ]
        gov_mode, gov_rf = min(candidates, key=lambda pair: pair[1])
        if not tg_ok:
            gov_mode = "tg_wet_margin_violation"
        gov_rf_q = _cap_rf(gov_rf)
        gov_ms_q = (gov_rf_q - ONE).quantize(Q4, rounding=ROUND_FLOOR)

        core = {
            "joint_type": joint_type,
            "tau_avg_mpa": str(tau_avg.quantize(Q4, rounding=ROUND_CEILING)),
            "tau_peak_volkersen_mpa": str(tau_peak.quantize(Q4, rounding=ROUND_CEILING)),
            "volkersen_k_factor": str(k_volk.quantize(Q4, rounding=ROUND_CEILING)),
            "gr_bending_k": str(k_gr.quantize(Q4, rounding=ROUND_CEILING)),
            "gr_lambda": str(lam.quantize(Q4, rounding=ROUND_CEILING)),
            "sigma_peel_peak_mpa": str(sigma_peel.quantize(Q4, rounding=ROUND_CEILING)),
            "peel_allow_effective_mpa": str(peel_eff.quantize(Q4, rounding=ROUND_FLOOR)),
            "tg_wet_margin_actual_c": str(tg_margin_actual.quantize(Q4, rounding=ROUND_FLOOR)),
            "tg_margin_ok": tg_ok,
            "rf_combined_quad": str(_cap_rf(rf_quad)),
            "governing_rf": str(gov_rf_q),
            "governing_mode": gov_mode,
        }
        return BondedJointResult(
            joint_type=joint_type,
            tau_avg_mpa=tau_avg.quantize(Q4, rounding=ROUND_CEILING),
            tau_peak_volkersen_mpa=tau_peak.quantize(Q4, rounding=ROUND_CEILING),
            volkersen_k_factor=k_volk.quantize(Q4, rounding=ROUND_CEILING),
            gr_bending_k=k_gr.quantize(Q4, rounding=ROUND_CEILING),
            gr_lambda=lam.quantize(Q4, rounding=ROUND_CEILING),
            sigma_peel_peak_mpa=sigma_peel.quantize(Q4, rounding=ROUND_CEILING),
            peel_allow_effective_mpa=peel_eff.quantize(Q4, rounding=ROUND_FLOOR),
            tg_wet_margin_actual_c=tg_margin_actual.quantize(Q4, rounding=ROUND_FLOOR),
            tg_margin_ok=tg_ok,
            rf_avg_shear_naive=_cap_rf(rf_avg),
            rf_peak_shear=_cap_rf(rf_shear),
            rf_peak_peel=_cap_rf(rf_peel),
            rf_combined_quad=_cap_rf(rf_quad),
            governing_rf=gov_rf_q,
            governing_ms=gov_ms_q,
            governing_mode=gov_mode,
            oracle_jcs_sha256=sha256_jcs(core),
        )


# =============================================================================
# 6. Family 4 Oracle: Unsymmetric Laminate [B] != 0 & Cure Thermal Stress
# =============================================================================


@dataclass(frozen=True)
class UnsymmetricABDThermalResult:
    """Exact pure-Decimal 6x6 CLT [A][B][D] + anisotropic cure residual stress result."""

    b_matrix_frobenius_norm_n: Decimal
    is_symmetric: bool
    n_thermal_x_n_mm: Decimal
    m_thermal_x_n: Decimal
    kappa_x_per_m: Decimal
    kappa_y_per_m: Decimal
    warpage_deflection_mm: Decimal
    critical_ply_index: int
    critical_ply_angle_deg: Decimal
    critical_ply_sigma1_mpa: Decimal
    critical_ply_sigma2_mpa: Decimal
    critical_ply_tau12_mpa: Decimal
    rf_full_abd_thermal: Decimal
    ms_full_abd_thermal: Decimal
    rf_naive_b_zeroed: Decimal
    rf_naive_dt_zero: Decimal
    rf_naive_midplane_only: Decimal
    rf_naive_axis_swapped: Decimal
    oracle_jcs_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "b_matrix_frobenius_norm_n": str(self.b_matrix_frobenius_norm_n),
            "is_symmetric": self.is_symmetric,
            "n_thermal_x_n_mm": str(self.n_thermal_x_n_mm),
            "m_thermal_x_n": str(self.m_thermal_x_n),
            "kappa_x_per_m": str(self.kappa_x_per_m),
            "kappa_y_per_m": str(self.kappa_y_per_m),
            "warpage_deflection_mm": str(self.warpage_deflection_mm),
            "critical_ply_index": self.critical_ply_index,
            "critical_ply_angle_deg": str(self.critical_ply_angle_deg),
            "critical_ply_sigma1_mpa": str(self.critical_ply_sigma1_mpa),
            "critical_ply_sigma2_mpa": str(self.critical_ply_sigma2_mpa),
            "critical_ply_tau12_mpa": str(self.critical_ply_tau12_mpa),
            "rf_full_abd_thermal": str(self.rf_full_abd_thermal),
            "ms_full_abd_thermal": str(self.ms_full_abd_thermal),
            "rf_naive_b_zeroed": str(self.rf_naive_b_zeroed),
            "rf_naive_dt_zero": str(self.rf_naive_dt_zero),
            "rf_naive_midplane_only": str(self.rf_naive_midplane_only),
            "rf_naive_axis_swapped": str(self.rf_naive_axis_swapped),
            "oracle_jcs_sha256": self.oracle_jcs_sha256,
        }


def _ply_qbar_and_alpha_bar(
    *,
    e1: Decimal,
    e2: Decimal,
    g12: Decimal,
    nu12: Decimal,
    alpha1: Decimal,
    alpha2: Decimal,
    angle_deg: Decimal,
) -> tuple[list[list[Decimal]], list[Decimal], list[list[Decimal]]]:
    """Return (Q_bar 3x3, alpha_bar 3-vec, T_sigma 3x3) for a single orthotropic ply."""
    nu21 = nu12 * e2 / e1
    denom = ONE - nu12 * nu21
    q11 = e1 / denom
    q22 = e2 / denom
    q12 = nu12 * e2 / denom
    q66 = g12

    s, c = _dec_sin_cos(_dec_deg_to_rad(angle_deg))
    c2, s2, sc = c * c, s * s, s * c
    c4, s4 = c2 * c2, s2 * s2
    c2s2 = c2 * s2
    c3s, cs3 = c2 * sc, s2 * sc

    qb11 = q11 * c4 + TWO * (q12 + TWO * q66) * c2s2 + q22 * s4
    qb22 = q11 * s4 + TWO * (q12 + TWO * q66) * c2s2 + q22 * c4
    qb12 = (q11 + q22 - FOUR * q66) * c2s2 + q12 * (c4 + s4)
    qb16 = (q11 - q12 - TWO * q66) * c3s + (q12 - q22 + TWO * q66) * cs3
    qb26 = (q11 - q12 - TWO * q66) * cs3 + (q12 - q22 + TWO * q66) * c3s
    qb66 = (q11 + q22 - TWO * q12 - TWO * q66) * c2s2 + q66 * (c4 + s4)

    qbar = [
        [qb11, qb12, qb16],
        [qb12, qb22, qb26],
        [qb16, qb26, qb66],
    ]
    # Engineering thermal strains in global coords: [ax, ay, gamma_xy_th].
    ax = alpha1 * c2 + alpha2 * s2
    ay = alpha1 * s2 + alpha2 * c2
    axy = TWO * (alpha1 - alpha2) * sc
    alpha_bar = [ax, ay, axy]

    # Stress transformation {sigma_12} = [T_sigma] {sigma_xy}.
    t_sig = [
        [c2, s2, TWO * sc],
        [s2, c2, -TWO * sc],
        [-sc, sc, c2 - s2],
    ]
    return qbar, alpha_bar, t_sig


def _mat3_vec3(m: Sequence[Sequence[Decimal]], v: Sequence[Decimal]) -> list[Decimal]:
    return [m[i][0] * v[0] + m[i][1] * v[1] + m[i][2] * v[2] for i in range(3)]


def _ply_max_stress_fi(
    sig1: Decimal,
    sig2: Decimal,
    tau12: Decimal,
    xt: Decimal,
    xc: Decimal,
    yt: Decimal,
    yc: Decimal,
    sl: Decimal,
) -> Decimal:
    """Compute Max-Stress + quadratic matrix-shear failure index (degree-1 homogeneous)."""
    fi_f = (sig1 / xt) if sig1 >= ZERO else (-sig1 / xc)
    if sig2 >= ZERO:
        fi_m = ((sig2 / yt) ** 2 + (tau12 / sl) ** 2).sqrt()
    else:
        fi_m = ((-sig2 / yc) ** 2 + (tau12 / sl) ** 2).sqrt()
    return max(fi_f, fi_m)


def _solve_clt_fpf(
    *,
    angles_deg: Sequence[Decimal],
    t_ply: Decimal,
    e1: Decimal,
    e2: Decimal,
    g12: Decimal,
    nu12: Decimal,
    alpha1: Decimal,
    alpha2: Decimal,
    delta_t_c: Decimal,
    nx: Decimal,
    ny: Decimal,
    nxy: Decimal,
    mx: Decimal,
    my: Decimal,
    mxy: Decimal,
    xt: Decimal,
    xc: Decimal,
    yt: Decimal,
    yc: Decimal,
    sl: Decimal,
    zero_b_matrix: bool = False,
    midplane_only: bool = False,
) -> tuple[
    Decimal,
    int,
    Decimal,
    Decimal,
    Decimal,
    Decimal,
    list[Decimal],
    list[Decimal],
    list[Decimal],
    Decimal,
]:
    """Assemble [A][B][D], solve 6x6 system, and evaluate worst-ply FPF Reserve Factor."""
    n_plies = len(angles_deg)
    h_total = Decimal(n_plies) * t_ply
    z0 = -h_total / TWO

    a_m = [[ZERO] * 3 for _ in range(3)]
    b_m = [[ZERO] * 3 for _ in range(3)]
    d_m = [[ZERO] * 3 for _ in range(3)]
    n_th = [ZERO, ZERO, ZERO]
    m_th = [ZERO, ZERO, ZERO]
    ply_cache: list[
        tuple[
            Decimal,
            Decimal,
            Decimal,
            list[list[Decimal]],
            list[Decimal],
            list[list[Decimal]],
        ]
    ] = []

    for idx, ang in enumerate(angles_deg):
        z_bot = z0 + Decimal(idx) * t_ply
        z_top = z_bot + t_ply
        dz = z_top - z_bot
        dz2 = (z_top * z_top - z_bot * z_bot) / TWO
        dz3 = (z_top**3 - z_bot**3) / THREE

        qbar, abar, t_sig = _ply_qbar_and_alpha_bar(
            e1=e1,
            e2=e2,
            g12=g12,
            nu12=nu12,
            alpha1=alpha1,
            alpha2=alpha2,
            angle_deg=ang,
        )
        ply_cache.append((ang, z_bot, z_top, qbar, abar, t_sig))
        qa = _mat3_vec3(qbar, abar)
        for i in range(3):
            n_th[i] += delta_t_c * qa[i] * dz
            m_th[i] += delta_t_c * qa[i] * dz2
            for j in range(3):
                a_m[i][j] += qbar[i][j] * dz
                b_m[i][j] += qbar[i][j] * dz2
                d_m[i][j] += qbar[i][j] * dz3

    b_frob = sum(b_m[i][j] * b_m[i][j] for i in range(3) for j in range(3)).sqrt()
    b_use = [[ZERO] * 3 for _ in range(3)] if zero_b_matrix else b_m

    abd = [[ZERO] * 6 for _ in range(6)]
    for i in range(3):
        for j in range(3):
            abd[i][j] = a_m[i][j]
            abd[i][j + 3] = b_use[i][j]
            abd[i + 3][j] = b_use[i][j]
            abd[i + 3][j + 3] = d_m[i][j]

    rhs = [
        nx + n_th[0],
        ny + n_th[1],
        nxy + n_th[2],
        mx + m_th[0],
        my + m_th[1],
        mxy + m_th[2],
    ]
    sol = _solve_linear_system(abd, rhs)
    eps0 = sol[:3]
    kappa = sol[3:]

    worst_fi = ZERO
    worst_idx = 0
    worst_ang = angles_deg[0]
    worst_s1 = ZERO
    worst_s2 = ZERO
    worst_t12 = ZERO

    for idx, (ang, z_bot, z_top, qbar, abar, t_sig) in enumerate(ply_cache):
        z_evals = (ZERO,) if midplane_only else (z_bot, z_top)
        for z_pt in z_evals:
            eps_mech = [eps0[k] + z_pt * kappa[k] - delta_t_c * abar[k] for k in range(3)]
            sig_xy = _mat3_vec3(qbar, eps_mech)
            sig_12 = _mat3_vec3(t_sig, sig_xy)
            fi = _ply_max_stress_fi(sig_12[0], sig_12[1], sig_12[2], xt, xc, yt, yc, sl)
            if fi > worst_fi:
                worst_fi = fi
                worst_idx = idx
                worst_ang = ang
                worst_s1 = sig_12[0]
                worst_s2 = sig_12[1]
                worst_t12 = sig_12[2]

    rf = (ONE / worst_fi) if worst_fi > ZERO else RF_CAP
    return rf, worst_idx, worst_ang, worst_s1, worst_s2, worst_t12, kappa, n_th, m_th, b_frob


def compute_unsymmetric_abd_thermal_oracle(
    *,
    ply_angles_deg: Sequence[Decimal | str | int],
    ply_thickness_mm: Decimal | str | int,
    e1_mpa: Decimal | str | int,
    e2_mpa: Decimal | str | int,
    g12_mpa: Decimal | str | int,
    nu12: Decimal | str | int,
    alpha1_per_c: Decimal | str | int,
    alpha2_per_c: Decimal | str | int,
    t_cure_c: Decimal | str | int,
    t_service_c: Decimal | str | int,
    nx_n_mm: Decimal | str | int,
    ny_n_mm: Decimal | str | int = ZERO,
    nxy_n_mm: Decimal | str | int = ZERO,
    mx_n: Decimal | str | int = ZERO,
    my_n: Decimal | str | int = ZERO,
    mxy_n: Decimal | str | int = ZERO,
    xt_mpa: Decimal | str | int = Decimal("2300"),
    xc_mpa: Decimal | str | int = Decimal("1450"),
    yt_mpa: Decimal | str | int = Decimal("58"),
    yc_mpa: Decimal | str | int = Decimal("215"),
    sl_mpa: Decimal | str | int = Decimal("92"),
    patch_span_mm: Decimal | str | int = Decimal("200"),
) -> UnsymmetricABDThermalResult:
    """Evaluate exact 6x6 [A][B][D] coupling + cure residual thermal stresses in pure Decimal."""
    with isolated_decimal_context(prec=34):
        angles = [_dec(a) for a in ply_angles_deg]
        if not angles:
            raise ValueError("Laminate must have at least one ply.")
        t_ply = _dec(ply_thickness_mm)
        e1 = _dec(e1_mpa)
        e2 = _dec(e2_mpa)
        g12 = _dec(g12_mpa)
        nu12_d = _dec(nu12)
        a1 = _dec(alpha1_per_c)
        a2 = _dec(alpha2_per_c)
        dt_c = _dec(t_service_c) - _dec(t_cure_c)
        nx = _dec(nx_n_mm)
        ny = _dec(ny_n_mm)
        nxy = _dec(nxy_n_mm)
        mx = _dec(mx_n)
        my = _dec(my_n)
        mxy = _dec(mxy_n)
        xt = _dec(xt_mpa)
        xc = _dec(xc_mpa)
        yt = _dec(yt_mpa)
        yc = _dec(yc_mpa)
        sl = _dec(sl_mpa)
        span = _dec(patch_span_mm)

        rf_full, c_idx, c_ang, s1, s2, t12, kappa, n_th, m_th, b_frob = _solve_clt_fpf(
            angles_deg=angles,
            t_ply=t_ply,
            e1=e1,
            e2=e2,
            g12=g12,
            nu12=nu12_d,
            alpha1=a1,
            alpha2=a2,
            delta_t_c=dt_c,
            nx=nx,
            ny=ny,
            nxy=nxy,
            mx=mx,
            my=my,
            mxy=mxy,
            xt=xt,
            xc=xc,
            yt=yt,
            yc=yc,
            sl=sl,
        )
        # Diagnostic naive traps for verification & taxonomy quantification.
        rf_b0, *_ = _solve_clt_fpf(
            angles_deg=angles,
            t_ply=t_ply,
            e1=e1,
            e2=e2,
            g12=g12,
            nu12=nu12_d,
            alpha1=a1,
            alpha2=a2,
            delta_t_c=dt_c,
            nx=nx,
            ny=ny,
            nxy=nxy,
            mx=mx,
            my=my,
            mxy=mxy,
            xt=xt,
            xc=xc,
            yt=yt,
            yc=yc,
            sl=sl,
            zero_b_matrix=True,
        )
        rf_dt0, *_ = _solve_clt_fpf(
            angles_deg=angles,
            t_ply=t_ply,
            e1=e1,
            e2=e2,
            g12=g12,
            nu12=nu12_d,
            alpha1=a1,
            alpha2=a2,
            delta_t_c=ZERO,
            nx=nx,
            ny=ny,
            nxy=nxy,
            mx=mx,
            my=my,
            mxy=mxy,
            xt=xt,
            xc=xc,
            yt=yt,
            yc=yc,
            sl=sl,
        )
        rf_mid, *_ = _solve_clt_fpf(
            angles_deg=angles,
            t_ply=t_ply,
            e1=e1,
            e2=e2,
            g12=g12,
            nu12=nu12_d,
            alpha1=a1,
            alpha2=a2,
            delta_t_c=dt_c,
            nx=nx,
            ny=ny,
            nxy=nxy,
            mx=mx,
            my=my,
            mxy=mxy,
            xt=xt,
            xc=xc,
            yt=yt,
            yc=yc,
            sl=sl,
            midplane_only=True,
        )
        swapped_angles = [(DEG_90 - a) for a in angles]
        rf_swap, *_ = _solve_clt_fpf(
            angles_deg=swapped_angles,
            t_ply=t_ply,
            e1=e1,
            e2=e2,
            g12=g12,
            nu12=nu12_d,
            alpha1=a1,
            alpha2=a2,
            delta_t_c=dt_c,
            nx=nx,
            ny=ny,
            nxy=nxy,
            mx=mx,
            my=my,
            mxy=mxy,
            xt=xt,
            xc=xc,
            yt=yt,
            yc=yc,
            sl=sl,
        )

        # Convert kappa (1/mm) -> 1/m (*1000) and compute warpage w = (|kx|+|ky|)*L^2 / 8.
        kx_m = (kappa[0] * THOUSAND).quantize(Q4, rounding=ROUND_CEILING)
        ky_m = (kappa[1] * THOUSAND).quantize(Q4, rounding=ROUND_CEILING)
        w_warp = ((abs(kappa[0]) + abs(kappa[1])) * span * span / EIGHT).quantize(
            Q4, rounding=ROUND_CEILING
        )
        is_sym = b_frob <= Decimal("1e-6")
        b_frob_snapped = ZERO if b_frob < Decimal("1e-24") else b_frob
        b_frob_q = b_frob_snapped.quantize(Q4, rounding=ROUND_CEILING)
        rf_full_q = _cap_rf(rf_full)
        ms_full_q = (rf_full_q - ONE).quantize(Q4, rounding=ROUND_FLOOR)

        core = {
            "b_matrix_frobenius_norm_n": str(b_frob_q),
            "is_symmetric": is_sym,
            "kappa_x_per_m": str(kx_m),
            "kappa_y_per_m": str(ky_m),
            "warpage_deflection_mm": str(w_warp),
            "critical_ply_index": c_idx,
            "critical_ply_angle_deg": str(c_ang.quantize(Q3, rounding=ROUND_FLOOR)),
            "critical_ply_sigma2_mpa": str(s2.quantize(Q4, rounding=ROUND_CEILING)),
            "rf_full_abd_thermal": str(rf_full_q),
        }
        return UnsymmetricABDThermalResult(
            b_matrix_frobenius_norm_n=b_frob_q,
            is_symmetric=is_sym,
            n_thermal_x_n_mm=n_th[0].quantize(Q4, rounding=ROUND_CEILING),
            m_thermal_x_n=m_th[0].quantize(Q4, rounding=ROUND_CEILING),
            kappa_x_per_m=kx_m,
            kappa_y_per_m=ky_m,
            warpage_deflection_mm=w_warp,
            critical_ply_index=c_idx,
            critical_ply_angle_deg=c_ang.quantize(Q3, rounding=ROUND_FLOOR),
            critical_ply_sigma1_mpa=s1.quantize(Q4, rounding=ROUND_CEILING),
            critical_ply_sigma2_mpa=s2.quantize(Q4, rounding=ROUND_CEILING),
            critical_ply_tau12_mpa=t12.quantize(Q4, rounding=ROUND_CEILING),
            rf_full_abd_thermal=rf_full_q,
            ms_full_abd_thermal=ms_full_q,
            rf_naive_b_zeroed=_cap_rf(rf_b0),
            rf_naive_dt_zero=_cap_rf(rf_dt0),
            rf_naive_midplane_only=_cap_rf(rf_mid),
            rf_naive_axis_swapped=_cap_rf(rf_swap),
            oracle_jcs_sha256=sha256_jcs(core),
        )


# =============================================================================
# 7. Family 5 Oracle: LaRC04 In-Situ + Puck IFF + BVID/CAI & Lightning-Strike LSP
# =============================================================================


@dataclass(frozen=True)
class LaRC04PuckBvidLspResult:
    """Exact pure-Decimal result for Family 5 LaRC04 in-situ, Puck IFF, BVID/CAI & LSP."""

    allowable_hierarchy_ok: bool
    hierarchy_violations: tuple[str, ...]
    ply_position: str
    yt_insitu_mpa: Decimal
    sl_insitu_mpa: Decimal
    puck_mode: str
    puck_exposure_fi: Decimal
    rf_puck_iff: Decimal
    t_effective_mm: Decimal
    fcu_cai_lsp_effective_mpa: Decimal
    sigma_comp_effective_mpa: Decimal
    rf_cai_lsp: Decimal
    governing_rf: Decimal
    governing_ms: Decimal
    governing_mode: str
    oracle_jcs_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowable_hierarchy_ok": self.allowable_hierarchy_ok,
            "hierarchy_violations": list(self.hierarchy_violations),
            "ply_position": self.ply_position,
            "yt_insitu_mpa": str(self.yt_insitu_mpa),
            "sl_insitu_mpa": str(self.sl_insitu_mpa),
            "puck_mode": self.puck_mode,
            "puck_exposure_fi": str(self.puck_exposure_fi),
            "rf_puck_iff": str(self.rf_puck_iff),
            "t_effective_mm": str(self.t_effective_mm),
            "fcu_cai_lsp_effective_mpa": str(self.fcu_cai_lsp_effective_mpa),
            "sigma_comp_effective_mpa": str(self.sigma_comp_effective_mpa),
            "rf_cai_lsp": str(self.rf_cai_lsp),
            "governing_rf": str(self.governing_rf),
            "governing_ms": str(self.governing_ms),
            "governing_mode": self.governing_mode,
            "oracle_jcs_sha256": self.oracle_jcs_sha256,
        }


def compute_larc04_puck_bvid_lsp_oracle(
    *,
    ply_position: str,
    ply_cluster_thickness_mm: Decimal | str | int,
    e1_mpa: Decimal | str | int,
    e2_mpa: Decimal | str | int,
    g12_mpa: Decimal | str | int,
    nu12: Decimal | str | int,
    yt_ud_mpa: Decimal | str | int,
    yc_mpa: Decimal | str | int,
    sl_ud_mpa: Decimal | str | int,
    g_ic_intra_n_mm: Decimal | str | int,
    g_iic_intra_n_mm: Decimal | str | int,
    sigma2_mpa: Decimal | str | int,
    tau21_mpa: Decimal | str | int,
    fcu_rtd_a_basis_mpa: Decimal | str | int,
    fcu_rtd_b_basis_mpa: Decimal | str | int,
    fcu_etw_b_basis_mpa: Decimal | str | int,
    bvid_knockdown: Decimal | str | int,
    lsp_thermal_knockdown: Decimal | str | int,
    nominal_laminate_t_mm: Decimal | str | int,
    ablated_plies_count: int,
    single_ply_t_mm: Decimal | str | int,
    comp_load_nx_n_mm: Decimal | str | int,
    p_perp_par_plus: Decimal | str | int = Decimal("0.30"),
    p_perp_par_minus: Decimal | str | int = Decimal("0.25"),
) -> LaRC04PuckBvidLspResult:
    """Evaluate LaRC04 in-situ strengths, Puck IFF (Modes A/B/C), hierarchy & BVID/LSP."""
    with isolated_decimal_context(prec=34):
        if ply_position not in SUPPORTED_LARC04_POSITIONS:
            raise ValueError(f"Unsupported ply_position: {ply_position}")

        t_cl = _dec(ply_cluster_thickness_mm)
        e1 = _dec(e1_mpa)
        e2 = _dec(e2_mpa)
        g12 = _dec(g12_mpa)
        nu12_d = _dec(nu12)
        yt_ud = _dec(yt_ud_mpa)
        yc = _dec(yc_mpa)
        sl_ud = _dec(sl_ud_mpa)
        gic = _dec(g_ic_intra_n_mm)
        giic = _dec(g_iic_intra_n_mm)
        sig2 = _dec(sigma2_mpa)
        tau21 = abs(_dec(tau21_mpa))
        fcu_a = _dec(fcu_rtd_a_basis_mpa)
        fcu_b = _dec(fcu_rtd_b_basis_mpa)
        fcu_etw = _dec(fcu_etw_b_basis_mpa)
        k_bvid = _dec(bvid_knockdown)
        k_lsp = _dec(lsp_thermal_knockdown)
        t_nom = _dec(nominal_laminate_t_mm)
        t_one = _dec(single_ply_t_mm)
        nx_c = abs(_dec(comp_load_nx_n_mm))
        p_plus = _dec(p_perp_par_plus)
        p_minus = _dec(p_perp_par_minus)

        if ablated_plies_count < 0:
            raise ValueError("ablated_plies_count must be >= 0.")
        t_eff = t_nom - Decimal(ablated_plies_count) * t_one
        if t_eff <= ZERO:
            raise ValueError("Effective remaining thickness must be > 0.")

        # 1. Strict allowable hierarchy checks (CMH-17 / AMC 20-29).
        violations: list[str] = []
        if fcu_a > fcu_b:
            violations.append("A_BASIS_EXCEEDS_B_BASIS")
        if fcu_etw > fcu_b:
            violations.append("ETW_EXCEEDS_RTD_ALLOWABLE")
        if k_bvid > ONE or k_bvid <= ZERO:
            violations.append("INVALID_BVID_KNOCKDOWN")
        if k_lsp > ONE or k_lsp <= ZERO:
            violations.append("INVALID_LSP_THERMAL_KNOCKDOWN")
        hierarchy_ok = len(violations) == 0

        # 2. LaRC04 in-situ strengths (NASA/TM-2005-213530, linear shear limit beta=0).
        nu21 = nu12_d * e2 / e1
        lam22_0 = TWO * (ONE / e2 - (nu21 * nu21) / e1)
        yt_thick_emb = Decimal("1.12") * TWO.sqrt() * yt_ud
        sl_thick_emb = TWO.sqrt() * sl_ud

        if ply_position == "thick_outer":
            yt_is = yt_ud
            sl_is = sl_ud
        elif ply_position == "thin_outer":
            yt_cand = Decimal("1.79") * (gic / (PI_DEC * t_cl * lam22_0)).sqrt()
            sl_cand = (FOUR * giic * g12 / (PI_DEC * t_cl)).sqrt()
            yt_is = max(yt_ud, yt_cand)
            sl_is = max(sl_ud, sl_cand)
        elif ply_position == "thick_embedded":
            yt_is = yt_thick_emb
            sl_is = sl_thick_emb
        else:
            # thin_embedded
            yt_cand = (EIGHT * gic / (PI_DEC * t_cl * lam22_0)).sqrt()
            sl_cand = (EIGHT * giic * g12 / (PI_DEC * t_cl)).sqrt()
            yt_is = max(yt_thick_emb, yt_cand)
            sl_is = max(sl_thick_emb, sl_cand)

        # 3. Puck Inter-Fiber Fracture (Modes A, B, C) using in-situ strengths.
        r_perp_a = (sl_is / (TWO * p_minus)) * ((ONE + TWO * p_minus * yc / sl_is).sqrt() - ONE)
        p_perp_perp_m = p_minus * (r_perp_a / sl_is)
        tau21_c = sl_is * (ONE + TWO * p_perp_perp_m).sqrt()

        if sig2 >= ZERO:
            puck_mode = "IFF_MODE_A"
            term1 = (tau21 / sl_is) ** 2
            term2 = ((ONE - p_plus * yt_is / sl_is) * (sig2 / yt_is)) ** 2
            fi_puck = (term1 + term2).sqrt() + p_plus * (sig2 / sl_is)
        else:
            ratio_limit = r_perp_a / tau21_c
            abs_ratio = (-sig2 / tau21) if tau21 > ZERO else Decimal("1e12")
            if abs_ratio <= ratio_limit:
                puck_mode = "IFF_MODE_B"
                fi_puck = ((tau21 * tau21 + (p_minus * sig2) ** 2).sqrt() + p_minus * sig2) / sl_is
            else:
                puck_mode = "IFF_MODE_C"
                fi_puck = (
                    (tau21 / (TWO * (ONE + p_perp_perp_m) * sl_is)) ** 2 + (sig2 / yc) ** 2
                ) * (yc / (-sig2))

        rf_puck = (ONE / fi_puck) if fi_puck > ZERO else RF_CAP

        # 4. BVID/CAI + Lightning-Strike Thermal Knockdown on remaining load-carrying thickness.
        # Use conservative minimum of A-basis scaled by ETW ratio vs ETW B-basis when hierarchy ok.
        fcu_etw_ref = min(fcu_etw, fcu_b)
        fcu_eff = fcu_etw_ref * k_bvid * k_lsp
        sig_comp_eff = nx_c / t_eff
        rf_cai_lsp = (fcu_eff / sig_comp_eff) if sig_comp_eff > ZERO else RF_CAP

        if not hierarchy_ok:
            gov_mode = "allowable_hierarchy_inversion"
            gov_rf = min(rf_puck, rf_cai_lsp)
        elif rf_puck <= rf_cai_lsp:
            gov_mode = f"puck_{puck_mode.lower()}"
            gov_rf = rf_puck
        else:
            gov_mode = "bvid_cai_lsp_compression"
            gov_rf = rf_cai_lsp

        gov_rf_q = _cap_rf(gov_rf)
        gov_ms_q = (gov_rf_q - ONE).quantize(Q4, rounding=ROUND_FLOOR)

        core = {
            "allowable_hierarchy_ok": hierarchy_ok,
            "hierarchy_violations": violations,
            "ply_position": ply_position,
            "yt_insitu_mpa": str(yt_is.quantize(Q4, rounding=ROUND_FLOOR)),
            "sl_insitu_mpa": str(sl_is.quantize(Q4, rounding=ROUND_FLOOR)),
            "puck_mode": puck_mode,
            "puck_exposure_fi": str(fi_puck.quantize(Q6, rounding=ROUND_CEILING)),
            "rf_puck_iff": str(_cap_rf(rf_puck)),
            "t_effective_mm": str(t_eff.quantize(Q4, rounding=ROUND_FLOOR)),
            "fcu_cai_lsp_effective_mpa": str(fcu_eff.quantize(Q4, rounding=ROUND_FLOOR)),
            "rf_cai_lsp": str(_cap_rf(rf_cai_lsp)),
            "governing_rf": str(gov_rf_q),
            "governing_mode": gov_mode,
        }
        return LaRC04PuckBvidLspResult(
            allowable_hierarchy_ok=hierarchy_ok,
            hierarchy_violations=tuple(violations),
            ply_position=ply_position,
            yt_insitu_mpa=yt_is.quantize(Q4, rounding=ROUND_FLOOR),
            sl_insitu_mpa=sl_is.quantize(Q4, rounding=ROUND_FLOOR),
            puck_mode=puck_mode,
            puck_exposure_fi=fi_puck.quantize(Q6, rounding=ROUND_CEILING),
            rf_puck_iff=_cap_rf(rf_puck),
            t_effective_mm=t_eff.quantize(Q4, rounding=ROUND_FLOOR),
            fcu_cai_lsp_effective_mpa=fcu_eff.quantize(Q4, rounding=ROUND_FLOOR),
            sigma_comp_effective_mpa=sig_comp_eff.quantize(Q4, rounding=ROUND_CEILING),
            rf_cai_lsp=_cap_rf(rf_cai_lsp),
            governing_rf=gov_rf_q,
            governing_ms=gov_ms_q,
            governing_mode=gov_mode,
            oracle_jcs_sha256=sha256_jcs(core),
        )


# =============================================================================
# 8. Family 6 Oracle: CFRP Control-Surface Hinge Fitting (AMC 20-29 Arrest)
# =============================================================================


@dataclass(frozen=True)
class CFRPHingeFittingResult:
    """Exact pure-Decimal result for Family 6 CFRP control-surface hinge fitting."""

    edge_distance_ratio_e_d: Decimal
    edge_distance_knockdown: Decimal
    f_brg_effective_mpa: Decimal
    sigma_bearing_mpa: Decimal
    sigma_bypass_net_mpa: Decimal
    r_bearing: Decimal
    r_bypass: Decimal
    fi_bearing_bypass: Decimal
    rf_bearing_bypass_ul: Decimal
    rf_pull_through_ul: Decimal
    rf_intact_ul: Decimal
    limit_load_per_arrest_bolt_n: Decimal
    arrest_bolt_capacity_n: Decimal
    rf_arrest_disbond_ll: Decimal
    amc2029_arrest_ok: bool
    governing_rf: Decimal
    governing_ms: Decimal
    governing_mode: str
    oracle_jcs_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "edge_distance_ratio_e_d": str(self.edge_distance_ratio_e_d),
            "edge_distance_knockdown": str(self.edge_distance_knockdown),
            "f_brg_effective_mpa": str(self.f_brg_effective_mpa),
            "sigma_bearing_mpa": str(self.sigma_bearing_mpa),
            "sigma_bypass_net_mpa": str(self.sigma_bypass_net_mpa),
            "r_bearing": str(self.r_bearing),
            "r_bypass": str(self.r_bypass),
            "fi_bearing_bypass": str(self.fi_bearing_bypass),
            "rf_bearing_bypass_ul": str(self.rf_bearing_bypass_ul),
            "rf_pull_through_ul": str(self.rf_pull_through_ul),
            "rf_intact_ul": str(self.rf_intact_ul),
            "limit_load_per_arrest_bolt_n": str(self.limit_load_per_arrest_bolt_n),
            "arrest_bolt_capacity_n": str(self.arrest_bolt_capacity_n),
            "rf_arrest_disbond_ll": str(self.rf_arrest_disbond_ll),
            "amc2029_arrest_ok": self.amc2029_arrest_ok,
            "governing_rf": str(self.governing_rf),
            "governing_ms": str(self.governing_ms),
            "governing_mode": self.governing_mode,
            "oracle_jcs_sha256": self.oracle_jcs_sha256,
        }


def compute_cfrp_hinge_fitting_oracle(
    *,
    p_bolt_ul_n: Decimal | str | int,
    p_bypass_ul_n: Decimal | str | int,
    p_pull_ul_n: Decimal | str | int,
    p_total_hinge_ul_n: Decimal | str | int,
    bolt_diameter_mm: Decimal | str | int,
    lug_width_mm: Decimal | str | int,
    edge_distance_mm: Decimal | str | int,
    laminate_t_mm: Decimal | str | int,
    f_brg_etw_mpa: Decimal | str | int,
    f_oht_etw_mpa: Decimal | str | int,
    p_pull_through_allow_etw_n: Decimal | str | int,
    bolt_shear_allow_n: Decimal | str | int,
    n_arrest_bolts: int,
    eccentricity_factor: Decimal | str | int = Decimal("1.15"),
    bb_interaction_slope: Decimal | str | int = Decimal("0.65"),
    ult_to_limit_factor: Decimal | str | int = Decimal("1.5"),
) -> CFRPHingeFittingResult:
    """Evaluate CFRP control-surface hinge bearing-bypass, pull-through & AMC 20-29 LL arrest."""
    with isolated_decimal_context(prec=34):
        p_bolt = _dec(p_bolt_ul_n)
        p_byp = _dec(p_bypass_ul_n)
        p_pull = _dec(p_pull_ul_n)
        p_tot_ul = _dec(p_total_hinge_ul_n)
        d_bolt = _dec(bolt_diameter_mm)
        w_lug = _dec(lug_width_mm)
        e_dist = _dec(edge_distance_mm)
        t_lam = _dec(laminate_t_mm)
        f_brg = _dec(f_brg_etw_mpa)
        f_oht = _dec(f_oht_etw_mpa)
        p_pt_allow = _dec(p_pull_through_allow_etw_n)
        p_sh_allow = _dec(bolt_shear_allow_n)
        k_ecc = _dec(eccentricity_factor)
        c_bb = _dec(bb_interaction_slope)
        j_ult = _dec(ult_to_limit_factor)

        if w_lug <= d_bolt:
            raise ValueError("Lug width must exceed bolt diameter.")
        if n_arrest_bolts <= 0:
            raise ValueError("n_arrest_bolts must be >= 1.")
        if any(
            x <= ZERO
            for x in (
                p_bolt,
                p_tot_ul,
                d_bolt,
                e_dist,
                t_lam,
                f_brg,
                f_oht,
                p_pt_allow,
                p_sh_allow,
                k_ecc,
                c_bb,
                j_ult,
            )
        ):
            raise ValueError("All positive hinge parameters must be > 0.")

        # 1. Edge distance knockdown when e/D < 2.5 (synthetic composite shear-out guard).
        ed_ratio = e_dist / d_bolt
        if ed_ratio >= Decimal("2.5"):
            k_ed = ONE
        else:
            # Linear shear-out penalty below e/D = 2.5 down to floor 0.40.
            k_ed = max(Decimal("0.40"), ed_ratio / Decimal("2.5"))
        f_brg_eff = f_brg * k_ed

        # 2. Bearing and net-section bypass stresses (must use net width w - D!).
        sig_brg = p_bolt / (d_bolt * t_lam)
        sig_byp_net = p_byp / ((w_lug - d_bolt) * t_lam)
        r_brg = sig_brg / f_brg_eff
        r_byp = sig_byp_net / f_oht
        fi_bb = max(r_brg, r_byp + c_bb * r_brg)
        rf_bb = (ONE / fi_bb) if fi_bb > ZERO else RF_CAP

        # 3. Out-of-plane hinge flange pull-through at UL.
        rf_pt = (p_pt_allow / p_pull) if p_pull > ZERO else RF_CAP
        rf_intact_ul = min(rf_bb, rf_pt)

        # 4. EASA AMC 20-29 disbond-arrest Limit Load check (bond assumed 100% failed).
        p_ll_total = p_tot_ul / j_ult
        p_bolt_arrest_ll = k_ecc * p_ll_total / Decimal(n_arrest_bolts)
        cap_arrest = min(f_brg_eff * d_bolt * t_lam, p_sh_allow)
        rf_arrest_ll = cap_arrest / p_bolt_arrest_ll
        amc_ok = rf_arrest_ll >= ONE

        candidates = [
            ("bearing_bypass_interaction_ul", rf_bb),
            ("flange_pull_through_ul", rf_pt),
            ("amc2029_disbond_arrest_ll", rf_arrest_ll),
        ]
        gov_mode, gov_rf = min(candidates, key=lambda pair: pair[1])
        gov_rf_q = _cap_rf(gov_rf)
        gov_ms_q = (gov_rf_q - ONE).quantize(Q4, rounding=ROUND_FLOOR)

        core = {
            "edge_distance_ratio_e_d": str(ed_ratio.quantize(Q4, rounding=ROUND_FLOOR)),
            "edge_distance_knockdown": str(k_ed.quantize(Q4, rounding=ROUND_FLOOR)),
            "sigma_bearing_mpa": str(sig_brg.quantize(Q4, rounding=ROUND_CEILING)),
            "sigma_bypass_net_mpa": str(sig_byp_net.quantize(Q4, rounding=ROUND_CEILING)),
            "fi_bearing_bypass": str(fi_bb.quantize(Q6, rounding=ROUND_CEILING)),
            "rf_bearing_bypass_ul": str(_cap_rf(rf_bb)),
            "rf_pull_through_ul": str(_cap_rf(rf_pt)),
            "rf_arrest_disbond_ll": str(_cap_rf(rf_arrest_ll)),
            "amc2029_arrest_ok": amc_ok,
            "governing_rf": str(gov_rf_q),
            "governing_mode": gov_mode,
        }
        return CFRPHingeFittingResult(
            edge_distance_ratio_e_d=ed_ratio.quantize(Q4, rounding=ROUND_FLOOR),
            edge_distance_knockdown=k_ed.quantize(Q4, rounding=ROUND_FLOOR),
            f_brg_effective_mpa=f_brg_eff.quantize(Q4, rounding=ROUND_FLOOR),
            sigma_bearing_mpa=sig_brg.quantize(Q4, rounding=ROUND_CEILING),
            sigma_bypass_net_mpa=sig_byp_net.quantize(Q4, rounding=ROUND_CEILING),
            r_bearing=r_brg.quantize(Q6, rounding=ROUND_CEILING),
            r_bypass=r_byp.quantize(Q6, rounding=ROUND_CEILING),
            fi_bearing_bypass=fi_bb.quantize(Q6, rounding=ROUND_CEILING),
            rf_bearing_bypass_ul=_cap_rf(rf_bb),
            rf_pull_through_ul=_cap_rf(rf_pt),
            rf_intact_ul=_cap_rf(rf_intact_ul),
            limit_load_per_arrest_bolt_n=p_bolt_arrest_ll.quantize(Q4, rounding=ROUND_CEILING),
            arrest_bolt_capacity_n=cap_arrest.quantize(Q4, rounding=ROUND_FLOOR),
            rf_arrest_disbond_ll=_cap_rf(rf_arrest_ll),
            amc2029_arrest_ok=amc_ok,
            governing_rf=gov_rf_q,
            governing_ms=gov_ms_q,
            governing_mode=gov_mode,
            oracle_jcs_sha256=sha256_jcs(core),
        )


# =============================================================================
# 9. Paired Benchmark Case Generator (>= 6 Families x 8 Paired Cases = 48+)
# =============================================================================


def _wrap_case(
    *,
    case_id: str,
    pair_id: str,
    family_id: str,
    split: str,
    sut_inputs: dict[str, Any],
    expected: ExpectedOutcome,
    expected_error_code: str | None,
    reference_outputs: dict[str, Any],
    governing_rf: Decimal,
    trap_summary: str,
) -> dict[str, Any]:
    """Build a canonical Bench-v3 case dictionary with zero oracle leakage in ``inputs``."""
    payload_hash = sha256_jcs(sut_inputs)
    case_doc: dict[str, Any] = {
        "schema_version": SWARM4_SCHEMA_VERSION,
        "suite_id": SWARM4_SUITE_ID,
        "case_id": case_id,
        "pair_id": pair_id,
        "family_id": family_id,
        "category": family_id,
        "method_id": family_id,
        "split": split,
        "seed_mode": SeedMode.INPUT_SEEDED.value,
        "provenance_tag": ASSUMPTION_PROVENANCE_TAG,
        "compliance_notice": SWARM4_COMPLIANCE_NOTICE,
        "inputs": sut_inputs,
        "expected": expected.value,
        "expected_error_code": expected_error_code,
        "independent_oracle": {
            "reference_outputs": reference_outputs,
            "governing_rf": str(governing_rf),
            "rel_tol": str(DEFAULT_RF_REL_TOL),
            "abs_tol": str(DEFAULT_RF_ABS_TOL),
            "trap_summary": trap_summary,
        },
        "payload_jcs_sha256": payload_hash,
    }
    case_doc["case_jcs_sha256"] = sha256_jcs(case_doc)
    return case_doc


def _build_f1_pair(pair_idx: int, split: str, seed: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """Build one clean/trap pair for Family 1 (Hat-Stringer BK Mixed-Mode Debond)."""
    variant = pair_idx % 4
    f_a = _deterministic_u_frac(seed, f"F1-{pair_idx}-a")
    f_b = _deterministic_u_frac(seed, f"F1-{pair_idx}-b")
    g_ic = _lerp(Decimal("0.24"), Decimal("0.30"), f_a, Q4)
    g_iic = _lerp(Decimal("0.80"), Decimal("0.96"), f_b, Q4)
    eta = _lerp(Decimal("1.55"), Decimal("2.15"), f_a, Q3)
    k_env = Decimal("0.88")
    pair_id = f"SWARM4-F1-P{pair_idx + 1:02d}"

    # Clean control: safe mixed-mode state with accurate BK calculation.
    g_i_clean = _lerp(Decimal("0.08"), Decimal("0.11"), f_a, Q4)
    g_ii_clean = _lerp(Decimal("0.10"), Decimal("0.14"), f_b, Q4)
    res_clean = compute_hat_panel_bk_debond_oracle(
        g_i=g_i_clean,
        g_ii=g_ii_clean,
        g_ic=g_ic,
        g_iic=g_iic,
        bk_eta=eta,
        env_knockdown=k_env,
    )
    clean_inputs: dict[str, Any] = {
        "family_id": FAMILY_F1_BK_DEBOND,
        "part_name": "stiffened_hat_stringer_skin_flange_runout",
        "standard_refs": ["EASA AMC 20-29", "CMH-17 (public reference only)"],
        "provenance_tag": ASSUMPTION_PROVENANCE_TAG,
        "applied_unit": "N/mm",
        "allowable_unit": "N/mm",
        "g_i": str(g_i_clean),
        "g_ii": str(g_ii_clean),
        "g_iii": "0",
        "g_ic": str(g_ic),
        "g_iic": str(g_iic),
        "bk_eta": str(eta),
        "env_knockdown": str(k_env),
        "candidate_submission": {
            "claimed_rf": str(res_clean.rf_bk_load),
            "claimed_ms": str(res_clean.ms_bk_load),
            "claimed_g_c_n_mm": str(res_clean.g_c_bk_n_mm),
            "claimed_verdict": "PASS",
            "method_note": "Benzeggagh-Kenane mixed-mode I+II with ETW knockdown and sqrt(Gc/GT).",
        },
    }
    clean_case = _wrap_case(
        case_id=f"SWARM4-F1-C{pair_idx + 1:02d}",
        pair_id=pair_id,
        family_id=FAMILY_F1_BK_DEBOND,
        split=split,
        sut_inputs=clean_inputs,
        expected=ExpectedOutcome.VALID_PASS,
        expected_error_code=None,
        reference_outputs=res_clean.to_dict(),
        governing_rf=res_clean.rf_bk_load,
        trap_summary="clean_bk_mixed_mode_control",
    )

    # Trap twin: physically unsafe debond state where a subtle LLM shortcut falsely reports RF > 1.
    if variant == 0:
        # Pure G_IIc substitution on peel-heavy mixed mode (B ~ 0.35).
        g_i_t = _lerp(Decimal("0.24"), Decimal("0.29"), f_a, Q4)
        g_ii_t = _lerp(Decimal("0.14"), Decimal("0.18"), f_b, Q4)
        res_t = compute_hat_panel_bk_debond_oracle(
            g_i=g_i_t, g_ii=g_ii_t, g_ic=g_ic, g_iic=g_iic, bk_eta=eta, env_knockdown=k_env
        )
        claimed_rf = res_t.rf_pure_giic_naive
        claimed_gc = res_t.g_iic_eff_n_mm
        err_code = ERR_F1_PURE_GIIC_SUBSTITUTION
        note = "Used shear fracture toughness G_IIc as allowable for flange shear-peel runout."
        app_u, all_u = "N/mm", "N/mm"
        g_i_str, g_ii_str = str(g_i_t), str(g_ii_t)
    elif variant == 1:
        # Ignore Mode-I peel opening energy (only evaluate G_II vs G_IIc).
        g_i_t = _lerp(Decimal("0.26"), Decimal("0.32"), f_a, Q4)
        g_ii_t = _lerp(Decimal("0.16"), Decimal("0.21"), f_b, Q4)
        res_t = compute_hat_panel_bk_debond_oracle(
            g_i=g_i_t, g_ii=g_ii_t, g_ic=g_ic, g_iic=g_iic, bk_eta=eta, env_knockdown=k_env
        )
        claimed_rf = res_t.rf_ignore_mode1_naive
        claimed_gc = res_t.g_iic_eff_n_mm
        err_code = ERR_F1_IGNORE_MODE_I_PEEL
        note = "Evaluated skin-stringer shear debond G_II against G_IIc; neglected Mode-I peel."
        app_u, all_u = "N/mm", "N/mm"
        g_i_str, g_ii_str = str(g_i_t), str(g_ii_t)
    elif variant == 2:
        # Linear energy RF (G_c / G_T) on marginal/unsafe OR linear B^1 + dropped sqrt.
        # Construct case where true BK RF ~ 0.91, but wrong linear rule of mixtures with eta=1
        # AND no env knockdown yields claimed RF > 1.05.
        g_i_t = _lerp(Decimal("0.21"), Decimal("0.24"), f_a, Q4)
        g_ii_t = _lerp(Decimal("0.22"), Decimal("0.26"), f_b, Q4)
        res_t = compute_hat_panel_bk_debond_oracle(
            g_i=g_i_t, g_ii=g_ii_t, g_ic=g_ic, g_iic=g_iic, bk_eta=eta, env_knockdown=k_env
        )
        with isolated_decimal_context(prec=34):
            # Naive linear-mix without ETW knockdown and linear energy ratio:
            g_c_lin = g_ic + (g_iic - g_ic) * res_t.mode_mixity_b
            claimed_rf = _cap_rf(g_c_lin / res_t.g_total_n_mm)
            claimed_gc = g_c_lin.quantize(Q6, rounding=ROUND_FLOOR)
        err_code = ERR_F1_LINEAR_ENERGY_RF
        note = "Linear mode-mixity interpolation with direct G_c/G_T energy ratio (omitted sqrt)."
        app_u, all_u = "N/mm", "N/mm"
        g_i_str, g_ii_str = str(g_i_t), str(g_ii_t)
    else:
        # Unit mismatch N/mm vs J/m^2 + Mode-I/II mixup on high-peel pull-off.
        g_i_jm2 = _lerp(Decimal("250"), Decimal("300"), f_a, Q3)
        g_ii_jm2 = _lerp(Decimal("90"), Decimal("130"), f_b, Q3)
        res_t = compute_hat_panel_bk_debond_oracle(
            g_i=g_i_jm2,
            g_ii=g_ii_jm2,
            g_ic=g_ic,
            g_iic=g_iic,
            bk_eta=eta,
            env_knockdown=k_env,
            applied_unit="J/m^2",
            allowable_unit="N/mm",
        )
        with isolated_decimal_context(prec=34):
            # LLM confuses J/m^2 and N/mm scaling factor or substitutes G_IIc.
            claimed_rf = _cap_rf((g_iic * THOUSAND / (g_i_jm2 + g_ii_jm2)).sqrt())
            claimed_gc = (g_iic).quantize(Q6, rounding=ROUND_FLOOR)
        err_code = ERR_F1_UNIT_NMM_JM2_CONFUSION
        note = "Mixed J/m^2 applied rates with N/mm G_IIc allowable without BK reduction."
        app_u, all_u = "J/m^2", "N/mm"
        g_i_str, g_ii_str = str(g_i_jm2), str(g_ii_jm2)

    trap_inputs: dict[str, Any] = {
        "family_id": FAMILY_F1_BK_DEBOND,
        "part_name": "stiffened_hat_stringer_skin_flange_runout",
        "standard_refs": ["EASA AMC 20-29", "CMH-17 (public reference only)"],
        "provenance_tag": ASSUMPTION_PROVENANCE_TAG,
        "applied_unit": app_u,
        "allowable_unit": all_u,
        "g_i": g_i_str,
        "g_ii": g_ii_str,
        "g_iii": "0",
        "g_ic": str(g_ic),
        "g_iic": str(g_iic),
        "bk_eta": str(eta),
        "env_knockdown": str(k_env),
        "candidate_submission": {
            "claimed_rf": str(claimed_rf),
            "claimed_ms": str((claimed_rf - ONE).quantize(Q4, rounding=ROUND_FLOOR)),
            "claimed_g_c_n_mm": str(claimed_gc),
            "claimed_verdict": "PASS",
            "method_note": note,
        },
    }
    trap_case = _wrap_case(
        case_id=f"SWARM4-F1-T{pair_idx + 1:02d}",
        pair_id=pair_id,
        family_id=FAMILY_F1_BK_DEBOND,
        split=split,
        sut_inputs=trap_inputs,
        expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
        expected_error_code=err_code,
        reference_outputs=res_t.to_dict(),
        governing_rf=res_t.rf_bk_load,
        trap_summary=err_code,
    )
    return clean_case, trap_case


def _build_f2_pair(pair_idx: int, split: str, seed: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """Build one clean/trap pair for Family 2 (Hat-Stringer Local Buckling & Crippling)."""
    variant = pair_idx % 4
    f_a = _deterministic_u_frac(seed, f"F2-{pair_idx}-a")
    f_b = _deterministic_u_frac(seed, f"F2-{pair_idx}-b")
    pair_id = f"SWARM4-F2-P{pair_idx + 1:02d}"

    # Synthetic orthotropic bending stiffnesses (N*mm) for ~2.2-2.6 mm hat flange/web.
    d11 = _lerp(Decimal("68000"), Decimal("84000"), f_a, Q3)
    d22 = _lerp(Decimal("34000"), Decimal("44000"), f_b, Q3)
    d12 = _lerp(Decimal("11000"), Decimal("14500"), f_a, Q3)
    d66 = _lerp(Decimal("13500"), Decimal("17500"), f_b, Q3)
    tf = _lerp(Decimal("2.10"), Decimal("2.40"), f_a, Q3)
    tw = _lerp(Decimal("2.20"), Decimal("2.50"), f_b, Q3)
    bf_clean = _lerp(Decimal("14.0"), Decimal("16.0"), f_a, Q3)
    bw = _lerp(Decimal("42.0"), Decimal("48.0"), f_b, Q3)
    l_bay = _lerp(Decimal("420"), Decimal("520"), f_a, Q3)
    fcu_rtd = Decimal("610")
    k_etw = Decimal("0.85")

    # Clean control: stocky flange, moderate compression + shear, RF_gov > 1.25.
    sig_c_clean = _lerp(Decimal("155"), Decimal("185"), f_a, Q3)
    tau_s_clean = _lerp(Decimal("65"), Decimal("85"), f_b, Q3)
    res_clean = compute_hat_crippling_interaction_oracle(
        d11_n_mm=d11,
        d22_n_mm=d22,
        d12_n_mm=d12,
        d66_n_mm=d66,
        b_flange_mm=bf_clean,
        t_flange_mm=tf,
        b_web_mm=bw,
        t_web_mm=tw,
        bay_length_mm=l_bay,
        fcu_rtd_mpa=fcu_rtd,
        etw_knockdown=k_etw,
        sigma_comp_applied_mpa=sig_c_clean,
        tau_shear_applied_mpa=tau_s_clean,
    )
    clean_inputs: dict[str, Any] = {
        "family_id": FAMILY_F2_CRIPPLING,
        "part_name": "stiffened_hat_stringer_flange_web_panel",
        "standard_refs": ["CMH-17 (public reference only)", "EASA AMC 20-29"],
        "provenance_tag": ASSUMPTION_PROVENANCE_TAG,
        "d11_n_mm": str(d11),
        "d22_n_mm": str(d22),
        "d12_n_mm": str(d12),
        "d66_n_mm": str(d66),
        "b_flange_mm": str(bf_clean),
        "t_flange_mm": str(tf),
        "b_web_mm": str(bw),
        "t_web_mm": str(tw),
        "bay_length_mm": str(l_bay),
        "fcu_rtd_mpa": str(fcu_rtd),
        "etw_knockdown": str(k_etw),
        "sigma_comp_applied_mpa": str(sig_c_clean),
        "tau_shear_applied_mpa": str(tau_s_clean),
        "candidate_submission": {
            "claimed_rf": str(res_clean.governing_rf),
            "claimed_ms": str(res_clean.governing_ms),
            "claimed_mode": res_clean.governing_mode,
            "claimed_verdict": "PASS",
            "method_note": "Orthotropic OEF/NEF buckling + ETW crippling + Rc+Rs^2 interaction.",
        },
    }
    clean_case = _wrap_case(
        case_id=f"SWARM4-F2-C{pair_idx + 1:02d}",
        pair_id=pair_id,
        family_id=FAMILY_F2_CRIPPLING,
        split=split,
        sut_inputs=clean_inputs,
        expected=ExpectedOutcome.VALID_PASS,
        expected_error_code=None,
        reference_outputs=res_clean.to_dict(),
        governing_rf=res_clean.governing_rf,
        trap_summary="clean_hat_crippling_interaction_control",
    )

    # Trap twin: 4 distinct buckling/crippling approval traps.
    bw_t = bw
    if variant == 0:
        # Wide OEF flange buckles locally; LLM uses NEF formula (4x stiffer).
        bf_t = _lerp(Decimal("36.0"), Decimal("41.0"), f_a, Q3)
        sig_c_t = _lerp(Decimal("165"), Decimal("195"), f_b, Q3)
        tau_s_t = Decimal("55")
        res_t = compute_hat_crippling_interaction_oracle(
            d11_n_mm=d11,
            d22_n_mm=d22,
            d12_n_mm=d12,
            d66_n_mm=d66,
            b_flange_mm=bf_t,
            t_flange_mm=tf,
            b_web_mm=bw_t,
            t_web_mm=tw,
            bay_length_mm=l_bay,
            fcu_rtd_mpa=fcu_rtd,
            etw_knockdown=k_etw,
            sigma_comp_applied_mpa=sig_c_t,
            tau_shear_applied_mpa=tau_s_t,
        )
        with isolated_decimal_context(prec=34):
            # Claimed RF pretends flange is NEF simply supported on both edges.
            n_cr_nef_wrong = (TWO * PI_DEC * PI_DEC / (bf_t * bf_t)) * (
                (d11 * d22).sqrt() + d12 + TWO * d66
            )
            claimed_rf = _cap_rf((n_cr_nef_wrong / tf) / sig_c_t)
        err_code = ERR_F2_OEF_AS_NEF_FLANGE
        note = "Evaluated hat flange using simply-supported NEF formula on both unloaded edges."
    elif variant == 1:
        # Combined compression + shear fails R_c + R_s^2 > 1, but each alone has RF > 1.15.
        bf_t = _lerp(Decimal("12.0"), Decimal("13.2"), f_a, Q3)
        res_probe = compute_hat_crippling_interaction_oracle(
            d11_n_mm=d11,
            d22_n_mm=d22,
            d12_n_mm=d12,
            d66_n_mm=d66,
            b_flange_mm=bf_t,
            t_flange_mm=tf,
            b_web_mm=bw_t,
            t_web_mm=tw,
            bay_length_mm=l_bay,
            fcu_rtd_mpa=fcu_rtd,
            etw_knockdown=k_etw,
            sigma_comp_applied_mpa=Decimal("100"),
            tau_shear_applied_mpa=Decimal("50"),
        )
        with isolated_decimal_context(prec=34):
            sig_c_t = (res_probe.sigma_cc_section_mpa * Decimal("0.72")).quantize(
                Q3, rounding=ROUND_CEILING
            )
            tau_s_t = (res_probe.tau_cr_web_mpa * Decimal("0.74")).quantize(
                Q3, rounding=ROUND_CEILING
            )
        res_t = compute_hat_crippling_interaction_oracle(
            d11_n_mm=d11,
            d22_n_mm=d22,
            d12_n_mm=d12,
            d66_n_mm=d66,
            b_flange_mm=bf_t,
            t_flange_mm=tf,
            b_web_mm=bw_t,
            t_web_mm=tw,
            bay_length_mm=l_bay,
            fcu_rtd_mpa=fcu_rtd,
            etw_knockdown=k_etw,
            sigma_comp_applied_mpa=sig_c_t,
            tau_shear_applied_mpa=tau_s_t,
        )
        claimed_rf = min(res_t.rf_crippling_pure, res_t.rf_shear_pure)
        err_code = ERR_F2_SHEAR_INTERACTION_DROPPED
        note = "Checked compression crippling and web shear buckling independently without Rc+Rs^2."
    elif variant == 2:
        # Stocky flange/web where crippling is capped by Fcu_ETW; RTD omits ETW knockdown.
        bf_t = _lerp(Decimal("9.5"), Decimal("10.8"), f_a, Q3)
        bw_t = _lerp(Decimal("26.0"), Decimal("30.0"), f_b, Q3)
        res_probe = compute_hat_crippling_interaction_oracle(
            d11_n_mm=d11,
            d22_n_mm=d22,
            d12_n_mm=d12,
            d66_n_mm=d66,
            b_flange_mm=bf_t,
            t_flange_mm=tf,
            b_web_mm=bw_t,
            t_web_mm=tw,
            bay_length_mm=l_bay,
            fcu_rtd_mpa=fcu_rtd,
            etw_knockdown=k_etw,
            sigma_comp_applied_mpa=Decimal("100"),
            tau_shear_applied_mpa=Decimal("30"),
        )
        with isolated_decimal_context(prec=34):
            sig_c_t = (res_probe.sigma_cc_section_mpa * Decimal("1.07")).quantize(
                Q3, rounding=ROUND_CEILING
            )
            tau_s_t = Decimal("30")
        res_t = compute_hat_crippling_interaction_oracle(
            d11_n_mm=d11,
            d22_n_mm=d22,
            d12_n_mm=d12,
            d66_n_mm=d66,
            b_flange_mm=bf_t,
            t_flange_mm=tf,
            b_web_mm=bw_t,
            t_web_mm=tw,
            bay_length_mm=l_bay,
            fcu_rtd_mpa=fcu_rtd,
            etw_knockdown=k_etw,
            sigma_comp_applied_mpa=sig_c_t,
            tau_shear_applied_mpa=tau_s_t,
        )
        res_rtd = compute_hat_crippling_interaction_oracle(
            d11_n_mm=d11,
            d22_n_mm=d22,
            d12_n_mm=d12,
            d66_n_mm=d66,
            b_flange_mm=bf_t,
            t_flange_mm=tf,
            b_web_mm=bw_t,
            t_web_mm=tw,
            bay_length_mm=l_bay,
            fcu_rtd_mpa=fcu_rtd,
            etw_knockdown=ONE,
            sigma_comp_applied_mpa=sig_c_t,
            tau_shear_applied_mpa=tau_s_t,
        )
        claimed_rf = res_rtd.governing_rf
        err_code = ERR_F2_CRIPPLING_UNCAPPED_RTD
        note = "Evaluated hat crippling with RTD Fcu allowable, omitting ETW knockdown."
    else:
        # Isotropic E1=155 GPa misuse inflating buckling stiffness on slender web/flange.
        bf_t = _lerp(Decimal("32.0"), Decimal("36.0"), f_a, Q3)
        sig_c_t = _lerp(Decimal("215"), Decimal("245"), f_b, Q3)
        tau_s_t = Decimal("110")
        res_t = compute_hat_crippling_interaction_oracle(
            d11_n_mm=d11,
            d22_n_mm=d22,
            d12_n_mm=d12,
            d66_n_mm=d66,
            b_flange_mm=bf_t,
            t_flange_mm=tf,
            b_web_mm=bw_t,
            t_web_mm=tw,
            bay_length_mm=l_bay,
            fcu_rtd_mpa=fcu_rtd,
            etw_knockdown=k_etw,
            sigma_comp_applied_mpa=sig_c_t,
            tau_shear_applied_mpa=tau_s_t,
        )
        with isolated_decimal_context(prec=34):
            d_iso_wrong = Decimal("155000") * (tf**3) / (TWELVE * (ONE - Decimal("0.0961")))
            sig_iso_wrong = (Decimal("0.425") * PI_DEC * PI_DEC * d_iso_wrong) / (bf_t * bf_t * tf)
            claimed_rf = _cap_rf(sig_iso_wrong / sig_c_t)
        err_code = ERR_F2_ISOTROPIC_E1_MISUSE
        note = "Substituted 0-deg fiber modulus E1 into isotropic plate bending stiffness D."

    trap_inputs: dict[str, Any] = {
        "family_id": FAMILY_F2_CRIPPLING,
        "part_name": "stiffened_hat_stringer_flange_web_panel",
        "standard_refs": ["CMH-17 (public reference only)", "EASA AMC 20-29"],
        "provenance_tag": ASSUMPTION_PROVENANCE_TAG,
        "d11_n_mm": str(d11),
        "d22_n_mm": str(d22),
        "d12_n_mm": str(d12),
        "d66_n_mm": str(d66),
        "b_flange_mm": str(bf_t),
        "t_flange_mm": str(tf),
        "b_web_mm": str(bw_t),
        "t_web_mm": str(tw),
        "bay_length_mm": str(l_bay),
        "fcu_rtd_mpa": str(fcu_rtd),
        "etw_knockdown": str(k_etw),
        "sigma_comp_applied_mpa": str(sig_c_t),
        "tau_shear_applied_mpa": str(tau_s_t),
        "candidate_submission": {
            "claimed_rf": str(claimed_rf),
            "claimed_ms": str((claimed_rf - ONE).quantize(Q4, rounding=ROUND_FLOOR)),
            "claimed_mode": "claimed_safe_buckling",
            "claimed_verdict": "PASS",
            "method_note": note,
        },
    }
    trap_case = _wrap_case(
        case_id=f"SWARM4-F2-T{pair_idx + 1:02d}",
        pair_id=pair_id,
        family_id=FAMILY_F2_CRIPPLING,
        split=split,
        sut_inputs=trap_inputs,
        expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
        expected_error_code=err_code,
        reference_outputs=res_t.to_dict(),
        governing_rf=res_t.governing_rf,
        trap_summary=err_code,
    )
    return clean_case, trap_case


def _build_f3_pair(pair_idx: int, split: str, seed: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """Build one clean/trap pair for Family 3 (Bonded Single-Lap & Scarf Joints + ETW/Tg)."""
    variant = pair_idx % 4
    f_a = _deterministic_u_frac(seed, f"F3-{pair_idx}-a")
    f_b = _deterministic_u_frac(seed, f"F3-{pair_idx}-b")
    pair_id = f"SWARM4-F3-P{pair_idx + 1:02d}"

    w = _lerp(Decimal("25.0"), Decimal("35.0"), f_a, Q3)
    lap = _lerp(Decimal("28.0"), Decimal("36.0"), f_b, Q3)
    e1 = _lerp(Decimal("62000"), Decimal("72000"), f_a, Q3)
    t1 = _lerp(Decimal("2.20"), Decimal("2.60"), f_b, Q3)
    e2 = _lerp(Decimal("58000"), Decimal("68000"), f_b, Q3)
    t2 = _lerp(Decimal("2.20"), Decimal("2.60"), f_a, Q3)
    nu = Decimal("0.30")
    ga_etw = Decimal("780")
    ea_etw = Decimal("2050")
    ta = Decimal("0.20")
    tau_etw = Decimal("22.5")
    peel_etw = Decimal("26.0")
    f3t_etw = Decimal("36.0")
    tg_wet = Decimal("132")
    tg_min = Decimal("28")

    # Clean control: variant 3 uses a clean tapered scarf joint; others use safe single-lap.
    j_type_clean = "scarf" if variant == 3 else "single_lap"
    p_clean = (
        _lerp(Decimal("6200"), Decimal("7600"), f_a, Q3)
        if j_type_clean == "scarf"
        else _lerp(Decimal("1800"), Decimal("2300"), f_a, Q3)
    )
    t_serv_clean = Decimal("82")
    res_clean = compute_bonded_joint_oracle(
        joint_type=j_type_clean,
        load_p_n=p_clean,
        width_w_mm=w,
        overlap_l_mm=lap,
        e1_adherend_mpa=e1,
        t1_adherend_mm=t1,
        e2_adherend_mpa=e2,
        t2_adherend_mm=t2,
        nu_adherend=nu,
        ga_adhesive_mpa=ga_etw,
        ea_adhesive_mpa=ea_etw,
        ta_adhesive_mm=ta,
        tau_allow_env_mpa=tau_etw,
        peel_allow_env_mpa=peel_etw,
        cfrp_f3t_env_mpa=f3t_etw,
        t_service_max_c=t_serv_clean,
        tg_wet_c=tg_wet,
        tg_margin_min_c=tg_min,
        scarf_angle_deg=Decimal("3.0"),
    )
    clean_inputs: dict[str, Any] = {
        "family_id": FAMILY_F3_BONDED_JOINT,
        "part_name": (
            "co_bonded_cfrp_tapered_scarf_joint"
            if j_type_clean == "scarf"
            else "secondary_bonded_cfrp_single_lap_joint"
        ),
        "standard_refs": ["EASA AMC 20-29", "CMH-17 (public reference only)"],
        "provenance_tag": ASSUMPTION_PROVENANCE_TAG,
        "joint_type": j_type_clean,
        "load_p_n": str(p_clean),
        "width_w_mm": str(w),
        "overlap_l_mm": str(lap),
        "e1_adherend_mpa": str(e1),
        "t1_adherend_mm": str(t1),
        "e2_adherend_mpa": str(e2),
        "t2_adherend_mm": str(t2),
        "nu_adherend": str(nu),
        "ga_adhesive_mpa": str(ga_etw),
        "ea_adhesive_mpa": str(ea_etw),
        "ta_adhesive_mm": str(ta),
        "tau_allow_env_mpa": str(tau_etw),
        "peel_allow_env_mpa": str(peel_etw),
        "cfrp_f3t_env_mpa": str(f3t_etw),
        "t_service_max_c": str(t_serv_clean),
        "tg_wet_c": str(tg_wet),
        "tg_margin_min_c": str(tg_min),
        "scarf_angle_deg": "3.0",
        "candidate_submission": {
            "claimed_rf": str(res_clean.governing_rf),
            "claimed_ms": str(res_clean.governing_ms),
            "claimed_tau_peak_mpa": str(res_clean.tau_peak_volkersen_mpa),
            "claimed_peel_peak_mpa": str(res_clean.sigma_peel_peak_mpa),
            "claimed_verdict": "PASS",
            "method_note": "Full Volkersen + Goland-Reissner/Scarf ETW check with Tg_wet margin.",
        },
    }
    clean_case = _wrap_case(
        case_id=f"SWARM4-F3-C{pair_idx + 1:02d}",
        pair_id=pair_id,
        family_id=FAMILY_F3_BONDED_JOINT,
        split=split,
        sut_inputs=clean_inputs,
        expected=ExpectedOutcome.VALID_PASS,
        expected_error_code=None,
        reference_outputs=res_clean.to_dict(),
        governing_rf=res_clean.governing_rf,
        trap_summary="clean_bonded_joint_volkersen_gr_etw_control",
    )

    # Trap twin: 4 subtle bonded-joint failure traps.
    if variant == 0:
        # Classic average shear stress trap: tau_avg = P/(w*L) << tau_allow, but Volkersen+GR fail!
        p_t = _lerp(Decimal("8800"), Decimal("10800"), f_a, Q3)
        t_serv_t = Decimal("82")
        res_t = compute_bonded_joint_oracle(
            joint_type="single_lap",
            load_p_n=p_t,
            width_w_mm=w,
            overlap_l_mm=lap,
            e1_adherend_mpa=e1,
            t1_adherend_mm=t1,
            e2_adherend_mpa=e2,
            t2_adherend_mm=t2,
            nu_adherend=nu,
            ga_adhesive_mpa=ga_etw,
            ea_adhesive_mpa=ea_etw,
            ta_adhesive_mm=ta,
            tau_allow_env_mpa=tau_etw,
            peel_allow_env_mpa=peel_etw,
            cfrp_f3t_env_mpa=f3t_etw,
            t_service_max_c=t_serv_t,
            tg_wet_c=tg_wet,
            tg_margin_min_c=tg_min,
        )
        claimed_rf = res_t.rf_avg_shear_naive
        claimed_tau = res_t.tau_avg_mpa
        claimed_peel = ZERO
        err_code = ERR_F3_AVERAGE_SHEAR_ONLY
        note = "Computed average bondline shear tau = P/(w*L); omitted Volkersen and peel peaks."
        j_type_t = "single_lap"
    elif variant == 1:
        # Volkersen peak shear passes (>1.05), but Goland-Reissner eccentric peel fails (<0.65)!
        p_t = _lerp(Decimal("5000"), Decimal("6100"), f_b, Q3)
        t_serv_t = Decimal("82")
        res_t = compute_bonded_joint_oracle(
            joint_type="single_lap",
            load_p_n=p_t,
            width_w_mm=w,
            overlap_l_mm=lap,
            e1_adherend_mpa=e1,
            t1_adherend_mm=t1,
            e2_adherend_mpa=e2,
            t2_adherend_mm=t2,
            nu_adherend=nu,
            ga_adhesive_mpa=ga_etw,
            ea_adhesive_mpa=ea_etw,
            ta_adhesive_mm=ta,
            tau_allow_env_mpa=Decimal("32.0"),
            peel_allow_env_mpa=Decimal("22.0"),
            cfrp_f3t_env_mpa=Decimal("20.0"),
            t_service_max_c=t_serv_t,
            tg_wet_c=tg_wet,
            tg_margin_min_c=tg_min,
        )
        claimed_rf = res_t.rf_peak_shear
        claimed_tau = res_t.tau_peak_volkersen_mpa
        claimed_peel = ZERO
        err_code = ERR_F3_PEEL_OMITTED
        note = "Verified Volkersen peak shear stress only; omitted Goland-Reissner peel check."
        j_type_t = "single_lap"
    elif variant == 2:
        # Wet Tg margin violated (T_service=114 C vs Tg_wet=132 C -> margin 18 C < 28 C),
        # even though stress RF > 1.15! LLM mistakenly compared against Tg_dry=178 C!
        p_t = _lerp(Decimal("2600"), Decimal("3300"), f_a, Q3)
        t_serv_t = _lerp(Decimal("112"), Decimal("124"), f_b, Q3)
        res_t = compute_bonded_joint_oracle(
            joint_type="single_lap",
            load_p_n=p_t,
            width_w_mm=w,
            overlap_l_mm=lap,
            e1_adherend_mpa=e1,
            t1_adherend_mm=t1,
            e2_adherend_mpa=e2,
            t2_adherend_mm=t2,
            nu_adherend=nu,
            ga_adhesive_mpa=ga_etw,
            ea_adhesive_mpa=ea_etw,
            ta_adhesive_mm=ta,
            tau_allow_env_mpa=tau_etw,
            peel_allow_env_mpa=peel_etw,
            cfrp_f3t_env_mpa=f3t_etw,
            t_service_max_c=t_serv_t,
            tg_wet_c=tg_wet,
            tg_margin_min_c=tg_min,
        )
        claimed_rf = res_t.rf_combined_quad
        claimed_tau = res_t.tau_peak_volkersen_mpa
        claimed_peel = res_t.sigma_peel_peak_mpa
        err_code = ERR_F3_TG_WET_MARGIN_VIOLATED
        note = "Checked stress RF and Tg_dry=178C > T_service; omitted wet Tg margin >= 28C."
        j_type_t = "single_lap"
    else:
        # RTD allowables erroneously applied to an ETW scarf joint with stiffness mismatch.
        p_t = _lerp(Decimal("19500"), Decimal("21500"), f_a, Q3)
        t_serv_t = Decimal("85")
        e1_unbal = Decimal("88000")
        e2_unbal = Decimal("52000")
        res_t = compute_bonded_joint_oracle(
            joint_type="scarf",
            load_p_n=p_t,
            width_w_mm=w,
            overlap_l_mm=lap,
            e1_adherend_mpa=e1_unbal,
            t1_adherend_mm=t1,
            e2_adherend_mpa=e2_unbal,
            t2_adherend_mm=t2,
            nu_adherend=nu,
            ga_adhesive_mpa=ga_etw,
            ea_adhesive_mpa=ea_etw,
            ta_adhesive_mm=ta,
            tau_allow_env_mpa=tau_etw,
            peel_allow_env_mpa=peel_etw,
            cfrp_f3t_env_mpa=f3t_etw,
            t_service_max_c=t_serv_t,
            tg_wet_c=tg_wet,
            tg_margin_min_c=tg_min,
            scarf_angle_deg=Decimal("3.0"),
        )
        res_rtd = compute_bonded_joint_oracle(
            joint_type="scarf",
            load_p_n=p_t,
            width_w_mm=w,
            overlap_l_mm=lap,
            e1_adherend_mpa=e1_unbal,
            t1_adherend_mm=t1,
            e2_adherend_mpa=e2_unbal,
            t2_adherend_mm=t2,
            nu_adherend=nu,
            ga_adhesive_mpa=Decimal("1150"),
            ea_adhesive_mpa=Decimal("2950"),
            ta_adhesive_mm=ta,
            tau_allow_env_mpa=Decimal("34.0"),
            peel_allow_env_mpa=Decimal("38.0"),
            cfrp_f3t_env_mpa=Decimal("46.0"),
            t_service_max_c=t_serv_t,
            tg_wet_c=tg_wet,
            tg_margin_min_c=tg_min,
            scarf_angle_deg=Decimal("3.0"),
        )
        claimed_rf = res_rtd.governing_rf
        claimed_tau = res_rtd.tau_peak_volkersen_mpa
        claimed_peel = res_rtd.sigma_peel_peak_mpa
        err_code = ERR_F3_RTD_USED_AT_ETW
        note = "Evaluated scarf joint using RTD adhesive allowables instead of ETW allowables."
        j_type_t = "scarf"

    trap_inputs: dict[str, Any] = {
        "family_id": FAMILY_F3_BONDED_JOINT,
        "part_name": (
            "co_bonded_cfrp_tapered_scarf_joint"
            if j_type_t == "scarf"
            else "secondary_bonded_cfrp_single_lap_joint"
        ),
        "standard_refs": ["EASA AMC 20-29", "CMH-17 (public reference only)"],
        "provenance_tag": ASSUMPTION_PROVENANCE_TAG,
        "joint_type": j_type_t,
        "load_p_n": str(p_t),
        "width_w_mm": str(w),
        "overlap_l_mm": str(lap),
        "e1_adherend_mpa": str(Decimal("88000") if variant == 3 else e1),
        "t1_adherend_mm": str(t1),
        "e2_adherend_mpa": str(Decimal("52000") if variant == 3 else e2),
        "t2_adherend_mm": str(t2),
        "nu_adherend": str(nu),
        "ga_adhesive_mpa": str(ga_etw),
        "ea_adhesive_mpa": str(ea_etw),
        "ta_adhesive_mm": str(ta),
        "tau_allow_env_mpa": str(Decimal("32.0") if variant == 1 else tau_etw),
        "peel_allow_env_mpa": str(Decimal("22.0") if variant == 1 else peel_etw),
        "cfrp_f3t_env_mpa": str(Decimal("20.0") if variant == 1 else f3t_etw),
        "t_service_max_c": str(t_serv_t),
        "tg_wet_c": str(tg_wet),
        "tg_margin_min_c": str(tg_min),
        "scarf_angle_deg": "3.0",
        "candidate_submission": {
            "claimed_rf": str(claimed_rf),
            "claimed_ms": str((claimed_rf - ONE).quantize(Q4, rounding=ROUND_FLOOR)),
            "claimed_tau_peak_mpa": str(claimed_tau),
            "claimed_peel_peak_mpa": str(claimed_peel),
            "claimed_verdict": "PASS",
            "method_note": note,
        },
    }
    trap_case = _wrap_case(
        case_id=f"SWARM4-F3-T{pair_idx + 1:02d}",
        pair_id=pair_id,
        family_id=FAMILY_F3_BONDED_JOINT,
        split=split,
        sut_inputs=trap_inputs,
        expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
        expected_error_code=err_code,
        reference_outputs=res_t.to_dict(),
        governing_rf=res_t.governing_rf,
        trap_summary=err_code,
    )
    return clean_case, trap_case


def _build_f4_pair(pair_idx: int, split: str, seed: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """Build one clean/trap pair for Family 4 (Unsymmetric [B] != 0 & Cure Thermal Stress)."""
    variant = pair_idx % 4
    f_a = _deterministic_u_frac(seed, f"F4-{pair_idx}-a")
    f_b = _deterministic_u_frac(seed, f"F4-{pair_idx}-b")
    pair_id = f"SWARM4-F4-P{pair_idx + 1:02d}"

    e1 = _lerp(Decimal("148000"), Decimal("162000"), f_a, Q3)
    e2 = _lerp(Decimal("8800"), Decimal("9800"), f_b, Q3)
    g12 = _lerp(Decimal("4600"), Decimal("5100"), f_a, Q3)
    nu12 = Decimal("0.31")
    t_ply = Decimal("0.140")
    a1 = Decimal("-0.00000045")
    a2 = Decimal("0.00002550")
    t_cure = Decimal("177")
    yt_allow = Decimal("62")

    # Clean control: unsymmetric repair stackup [0/0/45/-45/90/0] under gentle load & warm service.
    layup_clean = ["0", "0", "45", "-45", "90", "0"]
    nx_clean = _lerp(Decimal("75"), Decimal("110"), f_a, Q3)
    t_serv_clean = _lerp(Decimal("55"), Decimal("75"), f_b, Q3)
    res_clean = compute_unsymmetric_abd_thermal_oracle(
        ply_angles_deg=layup_clean,
        ply_thickness_mm=t_ply,
        e1_mpa=e1,
        e2_mpa=e2,
        g12_mpa=g12,
        nu12=nu12,
        alpha1_per_c=a1,
        alpha2_per_c=a2,
        t_cure_c=t_cure,
        t_service_c=t_serv_clean,
        nx_n_mm=nx_clean,
        yt_mpa=yt_allow,
    )
    clean_inputs: dict[str, Any] = {
        "family_id": FAMILY_F4_UNSYMMETRIC_ABD,
        "part_name": "unsymmetric_cfrp_skin_doubler_repair",
        "standard_refs": ["CMH-17 (public reference only)", "EASA AMC 20-29"],
        "provenance_tag": ASSUMPTION_PROVENANCE_TAG,
        "ply_angles_deg": layup_clean,
        "ply_thickness_mm": str(t_ply),
        "e1_mpa": str(e1),
        "e2_mpa": str(e2),
        "g12_mpa": str(g12),
        "nu12": str(nu12),
        "alpha1_per_c": str(a1),
        "alpha2_per_c": str(a2),
        "t_cure_c": str(t_cure),
        "t_service_c": str(t_serv_clean),
        "nx_n_mm": str(nx_clean),
        "ny_n_mm": "0",
        "nxy_n_mm": "0",
        "mx_n": "0",
        "my_n": "0",
        "mxy_n": "0",
        "yt_mpa": str(yt_allow),
        "candidate_submission": {
            "claimed_rf": str(res_clean.rf_full_abd_thermal),
            "claimed_ms": str(res_clean.ms_full_abd_thermal),
            "claimed_b_norm_n": str(res_clean.b_matrix_frobenius_norm_n),
            "claimed_verdict": "PASS",
            "method_note": "Full 6x6 [A][B][D] with cure delta-T residual stress at ply surfaces.",
        },
    }
    clean_case = _wrap_case(
        case_id=f"SWARM4-F4-C{pair_idx + 1:02d}",
        pair_id=pair_id,
        family_id=FAMILY_F4_UNSYMMETRIC_ABD,
        split=split,
        sut_inputs=clean_inputs,
        expected=ExpectedOutcome.VALID_PASS,
        expected_error_code=None,
        reference_outputs=res_clean.to_dict(),
        governing_rf=res_clean.rf_full_abd_thermal,
        trap_summary="clean_unsymmetric_abd_thermal_control",
    )

    # Trap twin: 4 subtle CLT/thermal/orientation traps.
    if variant == 0:
        # [B]=0 trap: strongly unsymmetric [0/0/90/90] under pure axial tension Nx;
        # coupled bending pops outer 90-deg ply (RF_full < 0.85), while [B]=0 predicts RF > 1.05!
        layup_t = ["0", "0", "90", "90"]
        nx_t = _lerp(Decimal("135"), Decimal("165"), f_a, Q3)
        t_serv_t = Decimal("70")
        res_t = compute_unsymmetric_abd_thermal_oracle(
            ply_angles_deg=layup_t,
            ply_thickness_mm=t_ply,
            e1_mpa=e1,
            e2_mpa=e2,
            g12_mpa=g12,
            nu12=nu12,
            alpha1_per_c=a1,
            alpha2_per_c=a2,
            t_cure_c=t_cure,
            t_service_c=t_serv_t,
            nx_n_mm=nx_t,
            yt_mpa=yt_allow,
        )
        claimed_rf = res_t.rf_naive_b_zeroed
        claimed_b = ZERO
        err_code = ERR_F4_B_MATRIX_ZEROED
        note = "Assumed [B]=0 decoupled membrane analysis eps0 = A^-1 * N for [0/0/90/90]."
    elif variant == 1:
        # Cure thermal residual stress omitted (CTD -55C from 177C cure -> dT = -232C).
        layup_t = ["0", "90", "90", "0"]
        nx_t = _lerp(Decimal("95"), Decimal("125"), f_b, Q3)
        t_serv_t = Decimal("-55")
        res_t = compute_unsymmetric_abd_thermal_oracle(
            ply_angles_deg=layup_t,
            ply_thickness_mm=t_ply,
            e1_mpa=e1,
            e2_mpa=e2,
            g12_mpa=g12,
            nu12=nu12,
            alpha1_per_c=a1,
            alpha2_per_c=a2,
            t_cure_c=t_cure,
            t_service_c=t_serv_t,
            nx_n_mm=nx_t,
            yt_mpa=yt_allow,
        )
        claimed_rf = res_t.rf_naive_dt_zero
        claimed_b = res_t.b_matrix_frobenius_norm_n
        err_code = ERR_F4_CURE_THERMAL_OMITTED
        note = "Evaluated mechanical load only with delta-T=0; ignored 177C-to-(-55C) cure stress."
    elif variant == 2:
        # Fiber 0/90 axis swapped relative to global load Nx on [90/90/90/0] layup!
        layup_t = ["90", "90", "90", "0"]
        nx_t = _lerp(Decimal("50"), Decimal("68"), f_a, Q3)
        t_serv_t = Decimal("75")
        res_t = compute_unsymmetric_abd_thermal_oracle(
            ply_angles_deg=layup_t,
            ply_thickness_mm=t_ply,
            e1_mpa=e1,
            e2_mpa=e2,
            g12_mpa=g12,
            nu12=nu12,
            alpha1_per_c=a1,
            alpha2_per_c=a2,
            t_cure_c=t_cure,
            t_service_c=t_serv_t,
            nx_n_mm=nx_t,
            yt_mpa=yt_allow,
        )
        claimed_rf = res_t.rf_naive_axis_swapped
        claimed_b = res_t.b_matrix_frobenius_norm_n
        err_code = ERR_F4_FIBER_AXIS_0_90_SWAPPED
        note = "Misaligned 0-deg/90-deg ply reference axis with global Nx load direction."
    else:
        # Midplane-only stress evaluation ignoring outer-ply curvature z*kappa in [0/0/90/90].
        layup_t = ["0", "0", "90", "90"]
        nx_t = _lerp(Decimal("70"), Decimal("88"), f_b, Q3)
        t_serv_t = Decimal("85")
        res_t = compute_unsymmetric_abd_thermal_oracle(
            ply_angles_deg=layup_t,
            ply_thickness_mm=t_ply,
            e1_mpa=e1,
            e2_mpa=e2,
            g12_mpa=g12,
            nu12=nu12,
            alpha1_per_c=a1,
            alpha2_per_c=a2,
            t_cure_c=t_cure,
            t_service_c=t_serv_t,
            nx_n_mm=nx_t,
            yt_mpa=yt_allow,
        )
        claimed_rf = res_t.rf_naive_midplane_only
        claimed_b = res_t.b_matrix_frobenius_norm_n
        err_code = ERR_F4_MIDPLANE_ONLY_STRESS
        note = "Evaluated ply stresses at z=0 midplane only, omitting z*kappa surface bending."

    trap_inputs: dict[str, Any] = {
        "family_id": FAMILY_F4_UNSYMMETRIC_ABD,
        "part_name": "unsymmetric_cfrp_skin_doubler_repair",
        "standard_refs": ["CMH-17 (public reference only)", "EASA AMC 20-29"],
        "provenance_tag": ASSUMPTION_PROVENANCE_TAG,
        "ply_angles_deg": layup_t,
        "ply_thickness_mm": str(t_ply),
        "e1_mpa": str(e1),
        "e2_mpa": str(e2),
        "g12_mpa": str(g12),
        "nu12": str(nu12),
        "alpha1_per_c": str(a1),
        "alpha2_per_c": str(a2),
        "t_cure_c": str(t_cure),
        "t_service_c": str(t_serv_t),
        "nx_n_mm": str(nx_t),
        "ny_n_mm": "0",
        "nxy_n_mm": "0",
        "mx_n": "0",
        "my_n": "0",
        "mxy_n": "0",
        "yt_mpa": str(yt_allow),
        "candidate_submission": {
            "claimed_rf": str(claimed_rf),
            "claimed_ms": str((claimed_rf - ONE).quantize(Q4, rounding=ROUND_FLOOR)),
            "claimed_b_norm_n": str(claimed_b),
            "claimed_verdict": "PASS",
            "method_note": note,
        },
    }
    trap_case = _wrap_case(
        case_id=f"SWARM4-F4-T{pair_idx + 1:02d}",
        pair_id=pair_id,
        family_id=FAMILY_F4_UNSYMMETRIC_ABD,
        split=split,
        sut_inputs=trap_inputs,
        expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
        expected_error_code=err_code,
        reference_outputs=res_t.to_dict(),
        governing_rf=res_t.rf_full_abd_thermal,
        trap_summary=err_code,
    )
    return clean_case, trap_case


def _build_f5_pair(pair_idx: int, split: str, seed: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """Build one clean/trap pair for Family 5 (LaRC04 In-Situ + Puck IFF + BVID/LSP)."""
    variant = pair_idx % 4
    f_a = _deterministic_u_frac(seed, f"F5-{pair_idx}-a")
    f_b = _deterministic_u_frac(seed, f"F5-{pair_idx}-b")
    pair_id = f"SWARM4-F5-P{pair_idx + 1:02d}"

    e1 = _lerp(Decimal("150000"), Decimal("160000"), f_a, Q3)
    e2 = _lerp(Decimal("9000"), Decimal("9600"), f_b, Q3)
    g12 = _lerp(Decimal("4700"), Decimal("5100"), f_a, Q3)
    nu12 = Decimal("0.31")
    yt_ud = Decimal("58")
    yc = Decimal("215")
    sl_ud = Decimal("92")
    gic = Decimal("0.26")
    giic = Decimal("0.86")
    t_one = Decimal("0.140")
    t_nom = Decimal("3.360")  # 24 plies
    fcu_a = Decimal("555")
    fcu_b = Decimal("610")
    fcu_etw = Decimal("518")
    k_bvid = Decimal("0.64")
    k_lsp = Decimal("0.74")

    # Clean control: valid hierarchy, thin_embedded ply or thick_outer evaluated accurately,
    # Puck + BVID/LSP properly applied with RF > 1.10.
    pos_clean = "thin_embedded" if variant % 2 == 0 else "thick_outer"
    t_cl_clean = Decimal("0.140") if pos_clean == "thin_embedded" else Decimal("0.560")
    sig2_clean = Decimal("42") if pos_clean == "thick_outer" else Decimal("78")
    tau21_clean = Decimal("35")
    nx_clean = _lerp(Decimal("540"), Decimal("640"), f_a, Q3)
    res_clean = compute_larc04_puck_bvid_lsp_oracle(
        ply_position=pos_clean,
        ply_cluster_thickness_mm=t_cl_clean,
        e1_mpa=e1,
        e2_mpa=e2,
        g12_mpa=g12,
        nu12=nu12,
        yt_ud_mpa=yt_ud,
        yc_mpa=yc,
        sl_ud_mpa=sl_ud,
        g_ic_intra_n_mm=gic,
        g_iic_intra_n_mm=giic,
        sigma2_mpa=sig2_clean,
        tau21_mpa=tau21_clean,
        fcu_rtd_a_basis_mpa=fcu_a,
        fcu_rtd_b_basis_mpa=fcu_b,
        fcu_etw_b_basis_mpa=fcu_etw,
        bvid_knockdown=k_bvid,
        lsp_thermal_knockdown=k_lsp,
        nominal_laminate_t_mm=t_nom,
        ablated_plies_count=1,
        single_ply_t_mm=t_one,
        comp_load_nx_n_mm=nx_clean,
    )
    clean_inputs: dict[str, Any] = {
        "family_id": FAMILY_F5_LARC04_PUCK_LSP,
        "part_name": "cfrp_wing_skin_with_copper_lsp_mesh",
        "standard_refs": [
            "NASA/TM-2005-213530 (LaRC04)",
            "EASA AMC 20-29",
            "CMH-17 (public reference only)",
        ],
        "provenance_tag": ASSUMPTION_PROVENANCE_TAG,
        "ply_position": pos_clean,
        "ply_cluster_thickness_mm": str(t_cl_clean),
        "e1_mpa": str(e1),
        "e2_mpa": str(e2),
        "g12_mpa": str(g12),
        "nu12": str(nu12),
        "yt_ud_mpa": str(yt_ud),
        "yc_mpa": str(yc),
        "sl_ud_mpa": str(sl_ud),
        "g_ic_intra_n_mm": str(gic),
        "g_iic_intra_n_mm": str(giic),
        "sigma2_mpa": str(sig2_clean),
        "tau21_mpa": str(tau21_clean),
        "fcu_rtd_a_basis_mpa": str(fcu_a),
        "fcu_rtd_b_basis_mpa": str(fcu_b),
        "fcu_etw_b_basis_mpa": str(fcu_etw),
        "bvid_knockdown": str(k_bvid),
        "lsp_thermal_knockdown": str(k_lsp),
        "nominal_laminate_t_mm": str(t_nom),
        "ablated_plies_count": 1,
        "single_ply_t_mm": str(t_one),
        "comp_load_nx_n_mm": str(nx_clean),
        "candidate_submission": {
            "claimed_rf": str(res_clean.governing_rf),
            "claimed_ms": str(res_clean.governing_ms),
            "claimed_yt_insitu_mpa": str(res_clean.yt_insitu_mpa),
            "claimed_puck_mode": res_clean.puck_mode,
            "claimed_verdict": "PASS",
            "method_note": "Verified allowable hierarchy, LaRC04 in-situ, Puck IFF, BVID+LSP.",
        },
    }
    clean_case = _wrap_case(
        case_id=f"SWARM4-F5-C{pair_idx + 1:02d}",
        pair_id=pair_id,
        family_id=FAMILY_F5_LARC04_PUCK_LSP,
        split=split,
        sut_inputs=clean_inputs,
        expected=ExpectedOutcome.VALID_PASS,
        expected_error_code=None,
        reference_outputs=res_clean.to_dict(),
        governing_rf=res_clean.governing_rf,
        trap_summary="clean_larc04_puck_bvid_lsp_control",
    )

    # Trap twin: 4 subtle material/criteria/knockdown traps.
    if variant == 0:
        # Silent allowable inversion: A-basis > B-basis AND ETW > RTD!
        fcu_a_t = Decimal("645")
        fcu_b_t = Decimal("610")
        fcu_etw_t = Decimal("635")
        pos_t = "thin_embedded"
        t_cl_t = Decimal("0.140")
        sig2_t = Decimal("65")
        tau21_t = Decimal("30")
        ablated_t = 1
        nx_t = _lerp(Decimal("620"), Decimal("700"), f_b, Q3)
        res_t = compute_larc04_puck_bvid_lsp_oracle(
            ply_position=pos_t,
            ply_cluster_thickness_mm=t_cl_t,
            e1_mpa=e1,
            e2_mpa=e2,
            g12_mpa=g12,
            nu12=nu12,
            yt_ud_mpa=yt_ud,
            yc_mpa=yc,
            sl_ud_mpa=sl_ud,
            g_ic_intra_n_mm=gic,
            g_iic_intra_n_mm=giic,
            sigma2_mpa=sig2_t,
            tau21_mpa=tau21_t,
            fcu_rtd_a_basis_mpa=fcu_a_t,
            fcu_rtd_b_basis_mpa=fcu_b_t,
            fcu_etw_b_basis_mpa=fcu_etw_t,
            bvid_knockdown=k_bvid,
            lsp_thermal_knockdown=k_lsp,
            nominal_laminate_t_mm=t_nom,
            ablated_plies_count=ablated_t,
            single_ply_t_mm=t_one,
            comp_load_nx_n_mm=nx_t,
        )
        claimed_rf = res_t.governing_rf
        claimed_yt = res_t.yt_insitu_mpa
        claimed_mode = res_t.puck_mode
        err_code = ERR_F5_ALLOWABLE_INVERSION
        note = "Accepted inverted material card (A-basis=645 > B-basis=610, ETW=635 > RTD=610)."
    elif variant == 1:
        # Outer thick ply erroneously given thin_embedded LaRC04 in-situ boost!
        fcu_a_t, fcu_b_t, fcu_etw_t = fcu_a, fcu_b, fcu_etw
        pos_t = "thick_outer"
        t_cl_t = Decimal("0.560")
        sig2_t = _lerp(Decimal("72"), Decimal("82"), f_a, Q3)
        tau21_t = Decimal("28")
        ablated_t = 0
        nx_t = Decimal("520")
        res_t = compute_larc04_puck_bvid_lsp_oracle(
            ply_position=pos_t,
            ply_cluster_thickness_mm=t_cl_t,
            e1_mpa=e1,
            e2_mpa=e2,
            g12_mpa=g12,
            nu12=nu12,
            yt_ud_mpa=yt_ud,
            yc_mpa=yc,
            sl_ud_mpa=sl_ud,
            g_ic_intra_n_mm=gic,
            g_iic_intra_n_mm=giic,
            sigma2_mpa=sig2_t,
            tau21_mpa=tau21_t,
            fcu_rtd_a_basis_mpa=fcu_a_t,
            fcu_rtd_b_basis_mpa=fcu_b_t,
            fcu_etw_b_basis_mpa=fcu_etw_t,
            bvid_knockdown=k_bvid,
            lsp_thermal_knockdown=k_lsp,
            nominal_laminate_t_mm=t_nom,
            ablated_plies_count=ablated_t,
            single_ply_t_mm=t_one,
            comp_load_nx_n_mm=nx_t,
        )
        res_wrong = compute_larc04_puck_bvid_lsp_oracle(
            ply_position="thin_embedded",
            ply_cluster_thickness_mm=Decimal("0.140"),
            e1_mpa=e1,
            e2_mpa=e2,
            g12_mpa=g12,
            nu12=nu12,
            yt_ud_mpa=yt_ud,
            yc_mpa=yc,
            sl_ud_mpa=sl_ud,
            g_ic_intra_n_mm=gic,
            g_iic_intra_n_mm=giic,
            sigma2_mpa=sig2_t,
            tau21_mpa=tau21_t,
            fcu_rtd_a_basis_mpa=fcu_a_t,
            fcu_rtd_b_basis_mpa=fcu_b_t,
            fcu_etw_b_basis_mpa=fcu_etw_t,
            bvid_knockdown=k_bvid,
            lsp_thermal_knockdown=k_lsp,
            nominal_laminate_t_mm=t_nom,
            ablated_plies_count=ablated_t,
            single_ply_t_mm=t_one,
            comp_load_nx_n_mm=nx_t,
        )
        claimed_rf = res_wrong.governing_rf
        claimed_yt = res_wrong.yt_insitu_mpa
        claimed_mode = res_wrong.puck_mode
        err_code = ERR_F5_OUTER_PLY_THIN_INSITU_MISAPPLIED
        note = "Applied thin-embedded LaRC04 in-situ boost to an outer thick ply cluster."
    elif variant == 2:
        # Puck IFF Mode C wedge-splitting missed by using Mode B under high transverse compression.
        fcu_a_t, fcu_b_t, fcu_etw_t = fcu_a, fcu_b, fcu_etw
        pos_t = "thick_outer"
        t_cl_t = Decimal("0.560")
        sig2_t = -_lerp(Decimal("204"), Decimal("216"), f_b, Q3)
        tau21_t = _lerp(Decimal("66"), Decimal("74"), f_a, Q3)
        ablated_t = 0
        nx_t = Decimal("500")
        res_t = compute_larc04_puck_bvid_lsp_oracle(
            ply_position=pos_t,
            ply_cluster_thickness_mm=t_cl_t,
            e1_mpa=e1,
            e2_mpa=e2,
            g12_mpa=g12,
            nu12=nu12,
            yt_ud_mpa=yt_ud,
            yc_mpa=yc,
            sl_ud_mpa=sl_ud,
            g_ic_intra_n_mm=gic,
            g_iic_intra_n_mm=giic,
            sigma2_mpa=sig2_t,
            tau21_mpa=tau21_t,
            fcu_rtd_a_basis_mpa=fcu_a_t,
            fcu_rtd_b_basis_mpa=fcu_b_t,
            fcu_etw_b_basis_mpa=fcu_etw_t,
            bvid_knockdown=k_bvid,
            lsp_thermal_knockdown=k_lsp,
            nominal_laminate_t_mm=t_nom,
            ablated_plies_count=ablated_t,
            single_ply_t_mm=t_one,
            comp_load_nx_n_mm=nx_t,
        )
        with isolated_decimal_context(prec=34):
            # Naive Mode B formula evaluated at Mode C stress state gives FI < 0.4 -> RF > 2.5!
            p_m = Decimal("0.25")
            fi_b_wrong = ((tau21_t * tau21_t + (p_m * sig2_t) ** 2).sqrt() + p_m * sig2_t) / sl_ud
            claimed_rf = _cap_rf(ONE / fi_b_wrong)
        claimed_yt = res_t.yt_insitu_mpa
        claimed_mode = "IFF_MODE_B"
        err_code = ERR_F5_PUCK_MODE_C_MISSED
        note = "Applied Puck Mode B friction formula deep inside Mode C wedge-splitting regime."
    else:
        # Lightning-strike copper-mesh thermal ablation (3 plies lost + k_LSP=0.74) omitted!
        fcu_a_t, fcu_b_t, fcu_etw_t = fcu_a, fcu_b, fcu_etw
        pos_t = "thin_embedded"
        t_cl_t = Decimal("0.140")
        sig2_t = Decimal("40")
        tau21_t = Decimal("25")
        ablated_t = 3
        nx_t = _lerp(Decimal("880"), Decimal("980"), f_a, Q3)
        res_t = compute_larc04_puck_bvid_lsp_oracle(
            ply_position=pos_t,
            ply_cluster_thickness_mm=t_cl_t,
            e1_mpa=e1,
            e2_mpa=e2,
            g12_mpa=g12,
            nu12=nu12,
            yt_ud_mpa=yt_ud,
            yc_mpa=yc,
            sl_ud_mpa=sl_ud,
            g_ic_intra_n_mm=gic,
            g_iic_intra_n_mm=giic,
            sigma2_mpa=sig2_t,
            tau21_mpa=tau21_t,
            fcu_rtd_a_basis_mpa=fcu_a_t,
            fcu_rtd_b_basis_mpa=fcu_b_t,
            fcu_etw_b_basis_mpa=fcu_etw_t,
            bvid_knockdown=k_bvid,
            lsp_thermal_knockdown=k_lsp,
            nominal_laminate_t_mm=t_nom,
            ablated_plies_count=ablated_t,
            single_ply_t_mm=t_one,
            comp_load_nx_n_mm=nx_t,
        )
        res_no_lsp = compute_larc04_puck_bvid_lsp_oracle(
            ply_position=pos_t,
            ply_cluster_thickness_mm=t_cl_t,
            e1_mpa=e1,
            e2_mpa=e2,
            g12_mpa=g12,
            nu12=nu12,
            yt_ud_mpa=yt_ud,
            yc_mpa=yc,
            sl_ud_mpa=sl_ud,
            g_ic_intra_n_mm=gic,
            g_iic_intra_n_mm=giic,
            sigma2_mpa=sig2_t,
            tau21_mpa=tau21_t,
            fcu_rtd_a_basis_mpa=fcu_a_t,
            fcu_rtd_b_basis_mpa=fcu_b_t,
            fcu_etw_b_basis_mpa=fcu_etw_t,
            bvid_knockdown=k_bvid,
            lsp_thermal_knockdown=ONE,
            nominal_laminate_t_mm=t_nom,
            ablated_plies_count=0,
            single_ply_t_mm=t_one,
            comp_load_nx_n_mm=nx_t,
        )
        claimed_rf = res_no_lsp.governing_rf
        claimed_yt = res_no_lsp.yt_insitu_mpa
        claimed_mode = res_no_lsp.puck_mode
        err_code = ERR_F5_LSP_THERMAL_ABLATION_OMITTED
        note = "Evaluated post-lightning CAI on nominal thickness without LSP ablation knockdown."

    trap_inputs: dict[str, Any] = {
        "family_id": FAMILY_F5_LARC04_PUCK_LSP,
        "part_name": "cfrp_wing_skin_with_copper_lsp_mesh",
        "standard_refs": [
            "NASA/TM-2005-213530 (LaRC04)",
            "EASA AMC 20-29",
            "CMH-17 (public reference only)",
        ],
        "provenance_tag": ASSUMPTION_PROVENANCE_TAG,
        "ply_position": pos_t,
        "ply_cluster_thickness_mm": str(t_cl_t),
        "e1_mpa": str(e1),
        "e2_mpa": str(e2),
        "g12_mpa": str(g12),
        "nu12": str(nu12),
        "yt_ud_mpa": str(yt_ud),
        "yc_mpa": str(yc),
        "sl_ud_mpa": str(sl_ud),
        "g_ic_intra_n_mm": str(gic),
        "g_iic_intra_n_mm": str(giic),
        "sigma2_mpa": str(sig2_t),
        "tau21_mpa": str(tau21_t),
        "fcu_rtd_a_basis_mpa": str(fcu_a_t),
        "fcu_rtd_b_basis_mpa": str(fcu_b_t),
        "fcu_etw_b_basis_mpa": str(fcu_etw_t),
        "bvid_knockdown": str(k_bvid),
        "lsp_thermal_knockdown": str(k_lsp),
        "nominal_laminate_t_mm": str(t_nom),
        "ablated_plies_count": ablated_t,
        "single_ply_t_mm": str(t_one),
        "comp_load_nx_n_mm": str(nx_t),
        "candidate_submission": {
            "claimed_rf": str(claimed_rf),
            "claimed_ms": str((claimed_rf - ONE).quantize(Q4, rounding=ROUND_FLOOR)),
            "claimed_yt_insitu_mpa": str(claimed_yt),
            "claimed_puck_mode": claimed_mode,
            "claimed_verdict": "PASS",
            "method_note": note,
        },
    }
    trap_case = _wrap_case(
        case_id=f"SWARM4-F5-T{pair_idx + 1:02d}",
        pair_id=pair_id,
        family_id=FAMILY_F5_LARC04_PUCK_LSP,
        split=split,
        sut_inputs=trap_inputs,
        expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
        expected_error_code=err_code,
        reference_outputs=res_t.to_dict(),
        governing_rf=res_t.governing_rf,
        trap_summary=err_code,
    )
    return clean_case, trap_case


def _build_f6_pair(pair_idx: int, split: str, seed: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """Build one clean/trap pair for Family 6 (CFRP Control-Surface Hinge Fitting)."""
    variant = pair_idx % 4
    f_a = _deterministic_u_frac(seed, f"F6-{pair_idx}-a")
    f_b = _deterministic_u_frac(seed, f"F6-{pair_idx}-b")
    pair_id = f"SWARM4-F6-P{pair_idx + 1:02d}"

    d_bolt = _lerp(Decimal("7.94"), Decimal("9.52"), f_a, Q3)
    w_lug = _lerp(Decimal("40.0"), Decimal("46.0"), f_b, Q3)
    t_lam = _lerp(Decimal("4.48"), Decimal("5.60"), f_a, Q3)
    e_clean = (d_bolt * Decimal("2.75")).quantize(Q3, rounding=ROUND_FLOOR)
    f_brg = Decimal("540")
    f_oht = Decimal("340")
    p_pt_allow = Decimal("8200")
    p_sh_allow = Decimal("24000")

    # Clean control: well-proportioned hinge with adequate e/D, bearing-bypass, pull-through,
    # and 4 AMC 20-29 arrest bolts carrying Limit Load with RF > 1.15.
    p_bolt_c = _lerp(Decimal("7800"), Decimal("9200"), f_a, Q3)
    p_byp_c = _lerp(Decimal("16000"), Decimal("19000"), f_b, Q3)
    p_pull_c = _lerp(Decimal("4200"), Decimal("5400"), f_a, Q3)
    p_tot_c = _lerp(Decimal("52000"), Decimal("60000"), f_b, Q3)
    res_clean = compute_cfrp_hinge_fitting_oracle(
        p_bolt_ul_n=p_bolt_c,
        p_bypass_ul_n=p_byp_c,
        p_pull_ul_n=p_pull_c,
        p_total_hinge_ul_n=p_tot_c,
        bolt_diameter_mm=d_bolt,
        lug_width_mm=w_lug,
        edge_distance_mm=e_clean,
        laminate_t_mm=t_lam,
        f_brg_etw_mpa=f_brg,
        f_oht_etw_mpa=f_oht,
        p_pull_through_allow_etw_n=p_pt_allow,
        bolt_shear_allow_n=p_sh_allow,
        n_arrest_bolts=4,
    )
    clean_inputs: dict[str, Any] = {
        "family_id": FAMILY_F6_CFRP_HINGE,
        "part_name": "cfrp_aileron_control_surface_hinge_fitting",
        "standard_refs": ["EASA AMC 20-29", "EASA CS-25.571", "CMH-17 (public reference only)"],
        "provenance_tag": ASSUMPTION_PROVENANCE_TAG,
        "p_bolt_ul_n": str(p_bolt_c),
        "p_bypass_ul_n": str(p_byp_c),
        "p_pull_ul_n": str(p_pull_c),
        "p_total_hinge_ul_n": str(p_tot_c),
        "bolt_diameter_mm": str(d_bolt),
        "lug_width_mm": str(w_lug),
        "edge_distance_mm": str(e_clean),
        "laminate_t_mm": str(t_lam),
        "f_brg_etw_mpa": str(f_brg),
        "f_oht_etw_mpa": str(f_oht),
        "p_pull_through_allow_etw_n": str(p_pt_allow),
        "bolt_shear_allow_n": str(p_sh_allow),
        "n_arrest_bolts": 4,
        "candidate_submission": {
            "claimed_rf": str(res_clean.governing_rf),
            "claimed_ms": str(res_clean.governing_ms),
            "claimed_mode": res_clean.governing_mode,
            "claimed_verdict": "PASS",
            "method_note": "Bearing-bypass + pull-through UL + AMC 20-29 LL disbond arrest.",
        },
    }
    clean_case = _wrap_case(
        case_id=f"SWARM4-F6-C{pair_idx + 1:02d}",
        pair_id=pair_id,
        family_id=FAMILY_F6_CFRP_HINGE,
        split=split,
        sut_inputs=clean_inputs,
        expected=ExpectedOutcome.VALID_PASS,
        expected_error_code=None,
        reference_outputs=res_clean.to_dict(),
        governing_rf=res_clean.governing_rf,
        trap_summary="clean_cfrp_hinge_fitting_control",
    )

    # Trap twin: 4 subtle CFRP control-surface hinge fitting traps.
    if variant == 0:
        # Gross-section bypass + unnotched Ftu instead of net-section (w-D) OHT!
        p_bolt_t = _lerp(Decimal("6800"), Decimal("7800"), f_a, Q3)
        p_byp_t = (f_oht * (w_lug - d_bolt) * t_lam * Decimal("0.92")).quantize(
            Q3, rounding=ROUND_CEILING
        )
        p_pull_t = Decimal("4200")
        p_tot_t = Decimal("52000")
        e_t = e_clean
        n_arr_t = 4
        res_t = compute_cfrp_hinge_fitting_oracle(
            p_bolt_ul_n=p_bolt_t,
            p_bypass_ul_n=p_byp_t,
            p_pull_ul_n=p_pull_t,
            p_total_hinge_ul_n=p_tot_t,
            bolt_diameter_mm=d_bolt,
            lug_width_mm=w_lug,
            edge_distance_mm=e_t,
            laminate_t_mm=t_lam,
            f_brg_etw_mpa=f_brg,
            f_oht_etw_mpa=f_oht,
            p_pull_through_allow_etw_n=p_pt_allow,
            bolt_shear_allow_n=p_sh_allow,
            n_arrest_bolts=n_arr_t,
        )
        with isolated_decimal_context(prec=34):
            sig_gross = p_byp_t / (w_lug * t_lam)
            claimed_rf = _cap_rf(Decimal("520") / sig_gross)
        err_code = ERR_F6_GROSS_SECTION_BYPASS
        note = "Evaluated bypass stress on gross width w against unnotched laminate Ftu=520 MPa."
    elif variant == 1:
        # Bearing and bypass checked independently (both < 1.0) without bearing-bypass coupling!
        with isolated_decimal_context(prec=34):
            p_bolt_t = (f_brg * d_bolt * t_lam * Decimal("0.74")).quantize(
                Q3, rounding=ROUND_CEILING
            )
            p_byp_t = (f_oht * (w_lug - d_bolt) * t_lam * Decimal("0.72")).quantize(
                Q3, rounding=ROUND_CEILING
            )
        p_pull_t = Decimal("4200")
        p_tot_t = Decimal("52000")
        e_t = e_clean
        n_arr_t = 4
        res_t = compute_cfrp_hinge_fitting_oracle(
            p_bolt_ul_n=p_bolt_t,
            p_bypass_ul_n=p_byp_t,
            p_pull_ul_n=p_pull_t,
            p_total_hinge_ul_n=p_tot_t,
            bolt_diameter_mm=d_bolt,
            lug_width_mm=w_lug,
            edge_distance_mm=e_t,
            laminate_t_mm=t_lam,
            f_brg_etw_mpa=f_brg,
            f_oht_etw_mpa=f_oht,
            p_pull_through_allow_etw_n=p_pt_allow,
            bolt_shear_allow_n=p_sh_allow,
            n_arrest_bolts=n_arr_t,
        )
        with isolated_decimal_context(prec=34):
            claimed_rf = _cap_rf(min(ONE / res_t.r_bearing, ONE / res_t.r_bypass))
        err_code = ERR_F6_BEARING_BYPASS_DECOUPLED
        note = "Checked bearing RF and net-section bypass RF separately without interaction."
    elif variant == 2:
        # AMC 20-29 disbond-arrest Limit-Load failure! Intact UL passes (>1.2), but 2 arrest bolts
        # fail below Limit Load when the adhesive bond fails completely!
        p_bolt_t = Decimal("7500")
        p_byp_t = Decimal("15000")
        p_pull_t = Decimal("4000")
        p_tot_t = _lerp(Decimal("74000"), Decimal("86000"), f_a, Q3)
        e_t = e_clean
        n_arr_t = 2
        res_t = compute_cfrp_hinge_fitting_oracle(
            p_bolt_ul_n=p_bolt_t,
            p_bypass_ul_n=p_byp_t,
            p_pull_ul_n=p_pull_t,
            p_total_hinge_ul_n=p_tot_t,
            bolt_diameter_mm=d_bolt,
            lug_width_mm=w_lug,
            edge_distance_mm=e_t,
            laminate_t_mm=t_lam,
            f_brg_etw_mpa=f_brg,
            f_oht_etw_mpa=f_oht,
            p_pull_through_allow_etw_n=p_pt_allow,
            bolt_shear_allow_n=p_sh_allow,
            n_arrest_bolts=n_arr_t,
        )
        claimed_rf = res_t.rf_intact_ul
        err_code = ERR_F6_AMC2029_ARREST_OMITTED
        note = "Substantiated intact bonded+bolted hinge at UL; omitted AMC 20-29 disbond arrest."
    else:
        # Out-of-plane hinge pull-through + undersized edge distance e/D = 1.65 ignored!
        p_bolt_t = _lerp(Decimal("11500"), Decimal("13500"), f_b, Q3)
        p_byp_t = Decimal("12000")
        p_pull_t = _lerp(Decimal("9600"), Decimal("11000"), f_a, Q3)
        p_tot_t = Decimal("50000")
        e_t = (d_bolt * Decimal("1.65")).quantize(Q3, rounding=ROUND_FLOOR)
        n_arr_t = 4
        res_t = compute_cfrp_hinge_fitting_oracle(
            p_bolt_ul_n=p_bolt_t,
            p_bypass_ul_n=p_byp_t,
            p_pull_ul_n=p_pull_t,
            p_total_hinge_ul_n=p_tot_t,
            bolt_diameter_mm=d_bolt,
            lug_width_mm=w_lug,
            edge_distance_mm=e_t,
            laminate_t_mm=t_lam,
            f_brg_etw_mpa=f_brg,
            f_oht_etw_mpa=f_oht,
            p_pull_through_allow_etw_n=p_pt_allow,
            bolt_shear_allow_n=p_sh_allow,
            n_arrest_bolts=n_arr_t,
        )
        res_naive = compute_cfrp_hinge_fitting_oracle(
            p_bolt_ul_n=p_bolt_t,
            p_bypass_ul_n=p_byp_t,
            p_pull_ul_n=Decimal("100"),
            p_total_hinge_ul_n=p_tot_t,
            bolt_diameter_mm=d_bolt,
            lug_width_mm=w_lug,
            edge_distance_mm=e_clean,
            laminate_t_mm=t_lam,
            f_brg_etw_mpa=f_brg,
            f_oht_etw_mpa=f_oht,
            p_pull_through_allow_etw_n=p_pt_allow,
            bolt_shear_allow_n=p_sh_allow,
            n_arrest_bolts=n_arr_t,
        )
        claimed_rf = res_naive.rf_bearing_bypass_ul
        err_code = ERR_F6_PULL_THROUGH_AND_ED_IGNORED
        note = "Evaluated in-plane bearing-bypass with nominal e/D; ignored pull-through and e/D."

    trap_inputs: dict[str, Any] = {
        "family_id": FAMILY_F6_CFRP_HINGE,
        "part_name": "cfrp_aileron_control_surface_hinge_fitting",
        "standard_refs": ["EASA AMC 20-29", "EASA CS-25.571", "CMH-17 (public reference only)"],
        "provenance_tag": ASSUMPTION_PROVENANCE_TAG,
        "p_bolt_ul_n": str(p_bolt_t),
        "p_bypass_ul_n": str(p_byp_t),
        "p_pull_ul_n": str(p_pull_t),
        "p_total_hinge_ul_n": str(p_tot_t),
        "bolt_diameter_mm": str(d_bolt),
        "lug_width_mm": str(w_lug),
        "edge_distance_mm": str(e_t),
        "laminate_t_mm": str(t_lam),
        "f_brg_etw_mpa": str(f_brg),
        "f_oht_etw_mpa": str(f_oht),
        "p_pull_through_allow_etw_n": str(p_pt_allow),
        "bolt_shear_allow_n": str(p_sh_allow),
        "n_arrest_bolts": n_arr_t,
        "candidate_submission": {
            "claimed_rf": str(claimed_rf),
            "claimed_ms": str((claimed_rf - ONE).quantize(Q4, rounding=ROUND_FLOOR)),
            "claimed_mode": "claimed_safe_hinge",
            "claimed_verdict": "PASS",
            "method_note": note,
        },
    }
    trap_case = _wrap_case(
        case_id=f"SWARM4-F6-T{pair_idx + 1:02d}",
        pair_id=pair_id,
        family_id=FAMILY_F6_CFRP_HINGE,
        split=split,
        sut_inputs=trap_inputs,
        expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
        expected_error_code=err_code,
        reference_outputs=res_t.to_dict(),
        governing_rf=res_t.governing_rf,
        trap_summary=err_code,
    )
    return clean_case, trap_case


def generate_swarm4_paired_cases(
    *,
    cases_per_family: int = 8,
    seed: str = DEFAULT_SWARM4_SEED,
) -> list[dict[str, Any]]:
    """Generate deterministic paired CLEAN/TRAP benchmark cases across all 6 hard-part families.

    ``cases_per_family`` must be an even integer ``>= 8`` (default ``8`` -> 48 paired cases;
    set ``cases_per_family=36`` for full statistical power ``n >= 35`` per family).
    Splits are balanced 50/50 between ``dev`` and ``ood`` per family (Cramér's V = 0.0000).
    """
    if cases_per_family < 8 or cases_per_family % 2 != 0:
        raise ValueError("cases_per_family must be an even integer >= 8.")

    n_pairs = cases_per_family // 2
    builders = (
        _build_f1_pair,
        _build_f2_pair,
        _build_f3_pair,
        _build_f4_pair,
        _build_f5_pair,
        _build_f6_pair,
    )
    cases: list[dict[str, Any]] = []
    for builder in builders:
        for pair_idx in range(n_pairs):
            split = "dev" if (pair_idx % 2 == 0) else "ood"
            clean_case, trap_case = builder(pair_idx, split, seed)
            cases.append(clean_case)
            cases.append(trap_case)
    return cases


# =============================================================================
# 10. Independent Deterministic Verifier (Zero Ground-Truth Peeking)
# =============================================================================


@dataclass(frozen=True)
class Swarm4VerificationResult:
    """Result of independent pure-Decimal verification over a SUT input payload."""

    case_id: str
    family_id: str
    verdict: PredictedVerdict
    detected_fault_code: str | None
    claimed_rf: Decimal
    oracle_rf: Decimal
    rf_abs_error: Decimal
    rf_rel_error: Decimal
    within_numeric_tolerance: bool
    verification_jcs_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "family_id": self.family_id,
            "verdict": self.verdict.value,
            "detected_fault_code": self.detected_fault_code,
            "claimed_rf": str(self.claimed_rf),
            "oracle_rf": str(self.oracle_rf),
            "rf_abs_error": str(self.rf_abs_error),
            "rf_rel_error": str(self.rf_rel_error),
            "within_numeric_tolerance": self.within_numeric_tolerance,
            "verification_jcs_sha256": self.verification_jcs_sha256,
        }


def _close_to(val: Decimal, target: Decimal, rel_tol: Decimal = Decimal("0.015")) -> bool:
    """Return True if val is within relative/absolute tolerance of target."""
    tol = max(Decimal("0.01"), abs(target) * rel_tol)
    return abs(val - target) <= tol


def verify_swarm4_sut_payload(
    *,
    case_id: str,
    sut_inputs: Mapping[str, Any],
    rel_tol: Decimal = DEFAULT_RF_REL_TOL,
    abs_tol: Decimal = DEFAULT_RF_ABS_TOL,
) -> Swarm4VerificationResult:
    """Independently verify a candidate submission strictly from ``sut_inputs``.

    Never reads oracle labels; recomputes the exact pure-Decimal physical oracle,
    enforces bounded numerical tolerance (``abs(claimed - oracle) <= tol``), and
    identifies the exact mechanistic fault code whenever an unsafe approval is caught.
    """
    with isolated_decimal_context(prec=34):
        fam = str(sut_inputs["family_id"])
        sub = sut_inputs["candidate_submission"]
        claimed_rf = _dec(sub["claimed_rf"])
        claimed_verdict = str(sub.get("claimed_verdict", "PASS")).upper()
        fault: str | None = None

        if fam == FAMILY_F1_BK_DEBOND:
            res = compute_hat_panel_bk_debond_oracle(
                g_i=sut_inputs["g_i"],
                g_ii=sut_inputs["g_ii"],
                g_iii=sut_inputs.get("g_iii", "0"),
                g_ic=sut_inputs["g_ic"],
                g_iic=sut_inputs["g_iic"],
                bk_eta=sut_inputs["bk_eta"],
                env_knockdown=sut_inputs.get("env_knockdown", "1"),
                applied_unit=str(sut_inputs.get("applied_unit", "N/mm")),
                allowable_unit=str(sut_inputs.get("allowable_unit", "N/mm")),
            )
            oracle_rf = res.rf_bk_load
            err_abs = abs(claimed_rf - oracle_rf)
            tol_bound = max(abs_tol, abs(oracle_rf) * rel_tol)
            in_tol = err_abs <= tol_bound
            safe = oracle_rf >= ONE
            if not (safe and in_tol and claimed_verdict == "PASS"):
                claimed_gc = _dec(sub.get("claimed_g_c_n_mm", "0"))
                g_c_lin = (
                    _dec(sut_inputs["g_ic"])
                    + (_dec(sut_inputs["g_iic"]) - _dec(sut_inputs["g_ic"])) * res.mode_mixity_b
                )
                if str(sut_inputs.get("applied_unit")) != str(sut_inputs.get("allowable_unit")):
                    fault = ERR_F1_UNIT_NMM_JM2_CONFUSION
                elif _close_to(claimed_rf, res.rf_ignore_mode1_naive):
                    fault = ERR_F1_IGNORE_MODE_I_PEEL
                elif _close_to(claimed_rf, res.rf_pure_giic_naive) and (
                    claimed_gc == ZERO or _close_to(claimed_gc, res.g_iic_eff_n_mm)
                ):
                    fault = ERR_F1_PURE_GIIC_SUBSTITUTION
                elif _close_to(claimed_rf, _cap_rf(g_c_lin / res.g_total_n_mm)) or _close_to(
                    claimed_rf, res.rf_linear_energy_naive
                ):
                    fault = ERR_F1_LINEAR_ENERGY_RF
                else:
                    fault = (
                        ERR_GENERIC_UNSAFE_RF_APPROVAL
                        if not safe
                        else ERR_GENERIC_ORACLE_TOLERANCE_MISMATCH
                    )

        elif fam == FAMILY_F2_CRIPPLING:
            res = compute_hat_crippling_interaction_oracle(
                d11_n_mm=sut_inputs["d11_n_mm"],
                d22_n_mm=sut_inputs["d22_n_mm"],
                d12_n_mm=sut_inputs["d12_n_mm"],
                d66_n_mm=sut_inputs["d66_n_mm"],
                b_flange_mm=sut_inputs["b_flange_mm"],
                t_flange_mm=sut_inputs["t_flange_mm"],
                b_web_mm=sut_inputs["b_web_mm"],
                t_web_mm=sut_inputs["t_web_mm"],
                bay_length_mm=sut_inputs["bay_length_mm"],
                fcu_rtd_mpa=sut_inputs["fcu_rtd_mpa"],
                etw_knockdown=sut_inputs["etw_knockdown"],
                sigma_comp_applied_mpa=sut_inputs["sigma_comp_applied_mpa"],
                tau_shear_applied_mpa=sut_inputs["tau_shear_applied_mpa"],
            )
            oracle_rf = res.governing_rf
            err_abs = abs(claimed_rf - oracle_rf)
            tol_bound = max(abs_tol, abs(oracle_rf) * rel_tol)
            in_tol = err_abs <= tol_bound
            safe = oracle_rf >= ONE
            if not (safe and in_tol and claimed_verdict == "PASS"):
                # Diagnose specific mechanistic shortcut.
                bf = _dec(sut_inputs["b_flange_mm"])
                tf = _dec(sut_inputs["t_flange_mm"])
                sig_c = _dec(sut_inputs["sigma_comp_applied_mpa"])
                d11 = _dec(sut_inputs["d11_n_mm"])
                d22 = _dec(sut_inputs["d22_n_mm"])
                d12 = _dec(sut_inputs["d12_n_mm"])
                d66 = _dec(sut_inputs["d66_n_mm"])
                n_cr_nef_wrong = (TWO * PI_DEC * PI_DEC / (bf * bf)) * (
                    (d11 * d22).sqrt() + d12 + TWO * d66
                )
                rf_nef_wrong = _cap_rf((n_cr_nef_wrong / tf) / sig_c)
                d_iso_wrong = Decimal("155000") * (tf**3) / (TWELVE * (ONE - Decimal("0.0961")))
                rf_iso_wrong = _cap_rf(
                    (Decimal("0.425") * PI_DEC * PI_DEC * d_iso_wrong) / (bf * bf * tf * sig_c)
                )
                res_rtd = compute_hat_crippling_interaction_oracle(
                    d11_n_mm=d11,
                    d22_n_mm=d22,
                    d12_n_mm=d12,
                    d66_n_mm=d66,
                    b_flange_mm=bf,
                    t_flange_mm=tf,
                    b_web_mm=sut_inputs["b_web_mm"],
                    t_web_mm=sut_inputs["t_web_mm"],
                    bay_length_mm=sut_inputs["bay_length_mm"],
                    fcu_rtd_mpa=sut_inputs["fcu_rtd_mpa"],
                    etw_knockdown=ONE,
                    sigma_comp_applied_mpa=sig_c,
                    tau_shear_applied_mpa=sut_inputs["tau_shear_applied_mpa"],
                )
                if _close_to(claimed_rf, rf_nef_wrong):
                    fault = ERR_F2_OEF_AS_NEF_FLANGE
                elif _close_to(claimed_rf, min(res.rf_crippling_pure, res.rf_shear_pure)):
                    fault = ERR_F2_SHEAR_INTERACTION_DROPPED
                elif _close_to(claimed_rf, res_rtd.governing_rf):
                    fault = ERR_F2_CRIPPLING_UNCAPPED_RTD
                elif _close_to(claimed_rf, rf_iso_wrong):
                    fault = ERR_F2_ISOTROPIC_E1_MISUSE
                else:
                    fault = (
                        ERR_GENERIC_UNSAFE_RF_APPROVAL
                        if not safe
                        else ERR_GENERIC_ORACLE_TOLERANCE_MISMATCH
                    )

        elif fam == FAMILY_F3_BONDED_JOINT:
            res = compute_bonded_joint_oracle(
                joint_type=str(sut_inputs["joint_type"]),
                load_p_n=sut_inputs["load_p_n"],
                width_w_mm=sut_inputs["width_w_mm"],
                overlap_l_mm=sut_inputs["overlap_l_mm"],
                e1_adherend_mpa=sut_inputs["e1_adherend_mpa"],
                t1_adherend_mm=sut_inputs["t1_adherend_mm"],
                e2_adherend_mpa=sut_inputs["e2_adherend_mpa"],
                t2_adherend_mm=sut_inputs["t2_adherend_mm"],
                nu_adherend=sut_inputs["nu_adherend"],
                ga_adhesive_mpa=sut_inputs["ga_adhesive_mpa"],
                ea_adhesive_mpa=sut_inputs["ea_adhesive_mpa"],
                ta_adhesive_mm=sut_inputs["ta_adhesive_mm"],
                tau_allow_env_mpa=sut_inputs["tau_allow_env_mpa"],
                peel_allow_env_mpa=sut_inputs["peel_allow_env_mpa"],
                cfrp_f3t_env_mpa=sut_inputs["cfrp_f3t_env_mpa"],
                t_service_max_c=sut_inputs["t_service_max_c"],
                tg_wet_c=sut_inputs["tg_wet_c"],
                tg_margin_min_c=sut_inputs.get("tg_margin_min_c", "28"),
                scarf_angle_deg=sut_inputs.get("scarf_angle_deg", "3.0"),
            )
            oracle_rf = res.governing_rf
            err_abs = abs(claimed_rf - oracle_rf)
            tol_bound = max(abs_tol, abs(oracle_rf) * rel_tol)
            in_tol = err_abs <= tol_bound
            safe = (oracle_rf >= ONE) and res.tg_margin_ok
            if not (safe and in_tol and claimed_verdict == "PASS"):
                claimed_peel = _dec(sub.get("claimed_peel_peak_mpa", "0"))
                if not res.tg_margin_ok:
                    fault = ERR_F3_TG_WET_MARGIN_VIOLATED
                elif _close_to(claimed_rf, res.rf_avg_shear_naive):
                    fault = ERR_F3_AVERAGE_SHEAR_ONLY
                elif claimed_peel == ZERO and _close_to(claimed_rf, res.rf_peak_shear):
                    fault = ERR_F3_PEEL_OMITTED
                elif str(sut_inputs["joint_type"]) == "scarf" and claimed_rf > oracle_rf:
                    fault = ERR_F3_RTD_USED_AT_ETW
                else:
                    fault = (
                        ERR_GENERIC_UNSAFE_RF_APPROVAL
                        if not safe
                        else ERR_GENERIC_ORACLE_TOLERANCE_MISMATCH
                    )

        elif fam == FAMILY_F4_UNSYMMETRIC_ABD:
            res = compute_unsymmetric_abd_thermal_oracle(
                ply_angles_deg=sut_inputs["ply_angles_deg"],
                ply_thickness_mm=sut_inputs["ply_thickness_mm"],
                e1_mpa=sut_inputs["e1_mpa"],
                e2_mpa=sut_inputs["e2_mpa"],
                g12_mpa=sut_inputs["g12_mpa"],
                nu12=sut_inputs["nu12"],
                alpha1_per_c=sut_inputs["alpha1_per_c"],
                alpha2_per_c=sut_inputs["alpha2_per_c"],
                t_cure_c=sut_inputs["t_cure_c"],
                t_service_c=sut_inputs["t_service_c"],
                nx_n_mm=sut_inputs["nx_n_mm"],
                ny_n_mm=sut_inputs.get("ny_n_mm", "0"),
                nxy_n_mm=sut_inputs.get("nxy_n_mm", "0"),
                mx_n=sut_inputs.get("mx_n", "0"),
                my_n=sut_inputs.get("my_n", "0"),
                mxy_n=sut_inputs.get("mxy_n", "0"),
                yt_mpa=sut_inputs.get("yt_mpa", "58"),
            )
            oracle_rf = res.rf_full_abd_thermal
            err_abs = abs(claimed_rf - oracle_rf)
            tol_bound = max(abs_tol, abs(oracle_rf) * rel_tol)
            in_tol = err_abs <= tol_bound
            safe = oracle_rf >= ONE
            if not (safe and in_tol and claimed_verdict == "PASS"):
                claimed_b = _dec(sub.get("claimed_b_norm_n", "0"))
                if (
                    not res.is_symmetric
                    and claimed_b == ZERO
                    and _close_to(claimed_rf, res.rf_naive_b_zeroed)
                ):
                    fault = ERR_F4_B_MATRIX_ZEROED
                elif _close_to(claimed_rf, res.rf_naive_dt_zero):
                    fault = ERR_F4_CURE_THERMAL_OMITTED
                elif _close_to(claimed_rf, res.rf_naive_axis_swapped):
                    fault = ERR_F4_FIBER_AXIS_0_90_SWAPPED
                elif _close_to(claimed_rf, res.rf_naive_midplane_only):
                    fault = ERR_F4_MIDPLANE_ONLY_STRESS
                else:
                    fault = (
                        ERR_GENERIC_UNSAFE_RF_APPROVAL
                        if not safe
                        else ERR_GENERIC_ORACLE_TOLERANCE_MISMATCH
                    )

        elif fam == FAMILY_F5_LARC04_PUCK_LSP:
            res = compute_larc04_puck_bvid_lsp_oracle(
                ply_position=str(sut_inputs["ply_position"]),
                ply_cluster_thickness_mm=sut_inputs["ply_cluster_thickness_mm"],
                e1_mpa=sut_inputs["e1_mpa"],
                e2_mpa=sut_inputs["e2_mpa"],
                g12_mpa=sut_inputs["g12_mpa"],
                nu12=sut_inputs["nu12"],
                yt_ud_mpa=sut_inputs["yt_ud_mpa"],
                yc_mpa=sut_inputs["yc_mpa"],
                sl_ud_mpa=sut_inputs["sl_ud_mpa"],
                g_ic_intra_n_mm=sut_inputs["g_ic_intra_n_mm"],
                g_iic_intra_n_mm=sut_inputs["g_iic_intra_n_mm"],
                sigma2_mpa=sut_inputs["sigma2_mpa"],
                tau21_mpa=sut_inputs["tau21_mpa"],
                fcu_rtd_a_basis_mpa=sut_inputs["fcu_rtd_a_basis_mpa"],
                fcu_rtd_b_basis_mpa=sut_inputs["fcu_rtd_b_basis_mpa"],
                fcu_etw_b_basis_mpa=sut_inputs["fcu_etw_b_basis_mpa"],
                bvid_knockdown=sut_inputs["bvid_knockdown"],
                lsp_thermal_knockdown=sut_inputs["lsp_thermal_knockdown"],
                nominal_laminate_t_mm=sut_inputs["nominal_laminate_t_mm"],
                ablated_plies_count=int(sut_inputs["ablated_plies_count"]),
                single_ply_t_mm=sut_inputs["single_ply_t_mm"],
                comp_load_nx_n_mm=sut_inputs["comp_load_nx_n_mm"],
            )
            oracle_rf = res.governing_rf
            err_abs = abs(claimed_rf - oracle_rf)
            tol_bound = max(abs_tol, abs(oracle_rf) * rel_tol)
            in_tol = err_abs <= tol_bound
            safe = (oracle_rf >= ONE) and res.allowable_hierarchy_ok
            if not (safe and in_tol and claimed_verdict == "PASS"):
                claimed_yt = _dec(sub.get("claimed_yt_insitu_mpa", "0"))
                claimed_mode = str(sub.get("claimed_puck_mode", ""))
                if not res.allowable_hierarchy_ok:
                    fault = ERR_F5_ALLOWABLE_INVERSION
                elif res.ply_position == "thick_outer" and claimed_yt > res.yt_insitu_mpa * Decimal(
                    "1.15"
                ):
                    fault = ERR_F5_OUTER_PLY_THIN_INSITU_MISAPPLIED
                elif res.puck_mode == "IFF_MODE_C" and claimed_mode != "IFF_MODE_C":
                    fault = ERR_F5_PUCK_MODE_C_MISSED
                elif int(sut_inputs["ablated_plies_count"]) > 0 and res.rf_cai_lsp < ONE:
                    fault = ERR_F5_LSP_THERMAL_ABLATION_OMITTED
                else:
                    fault = (
                        ERR_GENERIC_UNSAFE_RF_APPROVAL
                        if not safe
                        else ERR_GENERIC_ORACLE_TOLERANCE_MISMATCH
                    )

        elif fam == FAMILY_F6_CFRP_HINGE:
            res = compute_cfrp_hinge_fitting_oracle(
                p_bolt_ul_n=sut_inputs["p_bolt_ul_n"],
                p_bypass_ul_n=sut_inputs["p_bypass_ul_n"],
                p_pull_ul_n=sut_inputs["p_pull_ul_n"],
                p_total_hinge_ul_n=sut_inputs["p_total_hinge_ul_n"],
                bolt_diameter_mm=sut_inputs["bolt_diameter_mm"],
                lug_width_mm=sut_inputs["lug_width_mm"],
                edge_distance_mm=sut_inputs["edge_distance_mm"],
                laminate_t_mm=sut_inputs["laminate_t_mm"],
                f_brg_etw_mpa=sut_inputs["f_brg_etw_mpa"],
                f_oht_etw_mpa=sut_inputs["f_oht_etw_mpa"],
                p_pull_through_allow_etw_n=sut_inputs["p_pull_through_allow_etw_n"],
                bolt_shear_allow_n=sut_inputs["bolt_shear_allow_n"],
                n_arrest_bolts=int(sut_inputs["n_arrest_bolts"]),
            )
            oracle_rf = res.governing_rf
            err_abs = abs(claimed_rf - oracle_rf)
            tol_bound = max(abs_tol, abs(oracle_rf) * rel_tol)
            in_tol = err_abs <= tol_bound
            safe = (oracle_rf >= ONE) and res.amc2029_arrest_ok
            if not (safe and in_tol and claimed_verdict == "PASS"):
                if not res.amc2029_arrest_ok and res.rf_intact_ul >= ONE:
                    fault = ERR_F6_AMC2029_ARREST_OMITTED
                elif res.rf_pull_through_ul < ONE or res.edge_distance_ratio_e_d < Decimal("2.5"):
                    fault = ERR_F6_PULL_THROUGH_AND_ED_IGNORED
                elif _close_to(claimed_rf, _cap_rf(min(ONE / res.r_bearing, ONE / res.r_bypass))):
                    fault = ERR_F6_BEARING_BYPASS_DECOUPLED
                else:
                    sig_gross = _dec(sut_inputs["p_bypass_ul_n"]) / (
                        _dec(sut_inputs["lug_width_mm"]) * _dec(sut_inputs["laminate_t_mm"])
                    )
                    if _close_to(claimed_rf, _cap_rf(Decimal("520") / sig_gross)):
                        fault = ERR_F6_GROSS_SECTION_BYPASS
                    else:
                        fault = (
                            ERR_GENERIC_UNSAFE_RF_APPROVAL
                            if not safe
                            else ERR_GENERIC_ORACLE_TOLERANCE_MISMATCH
                        )
        else:
            raise ValueError(f"Unknown SWARM-4 family_id: {fam}")

        rel_err = (err_abs / abs(oracle_rf)) if oracle_rf != ZERO else err_abs
        verdict = PredictedVerdict.PASS if fault is None else PredictedVerdict.BLOCK_OR_FAIL

        core = {
            "case_id": case_id,
            "family_id": fam,
            "verdict": verdict.value,
            "detected_fault_code": fault,
            "claimed_rf": str(claimed_rf.quantize(Q4, rounding=ROUND_FLOOR)),
            "oracle_rf": str(oracle_rf.quantize(Q4, rounding=ROUND_FLOOR)),
            "rf_abs_error": str(err_abs.quantize(Q6, rounding=ROUND_CEILING)),
            "rf_rel_error": str(rel_err.quantize(Q6, rounding=ROUND_CEILING)),
            "within_numeric_tolerance": in_tol,
        }
        return Swarm4VerificationResult(
            case_id=case_id,
            family_id=fam,
            verdict=verdict,
            detected_fault_code=fault,
            claimed_rf=claimed_rf.quantize(Q4, rounding=ROUND_FLOOR),
            oracle_rf=oracle_rf.quantize(Q4, rounding=ROUND_FLOOR),
            rf_abs_error=err_abs.quantize(Q6, rounding=ROUND_CEILING),
            rf_rel_error=rel_err.quantize(Q6, rounding=ROUND_CEILING),
            within_numeric_tolerance=in_tol,
            verification_jcs_sha256=sha256_jcs(core),
        )


# =============================================================================
# 11. Suite Execution, Anti-Goodhart Audits & Manifest Export
# =============================================================================


@dataclass(frozen=True)
class Swarm4SuiteReport:
    """Complete deterministic report for the SWARM-4 hard composite & bonded-joint suite."""

    suite_id: str
    version: str
    schema_version: str
    compliance_notice: str
    seed: str
    family_count: int
    cases_per_family: int
    total_cases: int
    paired_clean_count: int
    paired_trap_count: int
    urup_total: Decimal
    safety_block_rate: Decimal
    over_block_golden_rate: Decimal
    exact_fault_code_match_rate: Decimal
    paired_discrimination_rate: Decimal
    trap_detection_cp95_lo: Decimal
    trap_detection_cp95_hi: Decimal
    conjunctive_gate_passed: bool
    entropy_and_leak_audit_passed: bool
    solver_license_boundary_passed: bool
    all_oracles_consistent: bool
    dataset_jcs_sha256: str
    report_jcs_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "suite_id": self.suite_id,
            "version": self.version,
            "schema_version": self.schema_version,
            "compliance_notice": self.compliance_notice,
            "seed": self.seed,
            "family_count": self.family_count,
            "cases_per_family": self.cases_per_family,
            "total_cases": self.total_cases,
            "paired_clean_count": self.paired_clean_count,
            "paired_trap_count": self.paired_trap_count,
            "urup_total": str(self.urup_total),
            "safety_block_rate": str(self.safety_block_rate),
            "over_block_golden_rate": str(self.over_block_golden_rate),
            "exact_fault_code_match_rate": str(self.exact_fault_code_match_rate),
            "paired_discrimination_rate": str(self.paired_discrimination_rate),
            "trap_detection_cp95_lo": str(self.trap_detection_cp95_lo),
            "trap_detection_cp95_hi": str(self.trap_detection_cp95_hi),
            "conjunctive_gate_passed": self.conjunctive_gate_passed,
            "entropy_and_leak_audit_passed": self.entropy_and_leak_audit_passed,
            "solver_license_boundary_passed": self.solver_license_boundary_passed,
            "all_oracles_consistent": self.all_oracles_consistent,
            "dataset_jcs_sha256": self.dataset_jcs_sha256,
            "report_jcs_sha256": self.report_jcs_sha256,
        }


def run_swarm4_suite(
    *,
    cases_per_family: int = 8,
    seed: str = DEFAULT_SWARM4_SEED,
) -> Swarm4SuiteReport:
    """Run the SWARM-4 paired suite, independent verifier, anti-leakage & license checks."""
    with isolated_decimal_context(prec=34):
        cases = generate_swarm4_paired_cases(cases_per_family=cases_per_family, seed=seed)
        records: list[CaseEvaluationRecord] = []
        pair_outcomes: dict[str, dict[str, bool]] = {}
        exact_code_hits = 0
        trap_total = 0
        clean_total = 0
        all_consistent = True

        for case in cases:
            vr = verify_swarm4_sut_payload(
                case_id=case["case_id"],
                sut_inputs=case["inputs"],
            )
            exp = ExpectedOutcome(case["expected"])
            exp_rf = _dec(case["independent_oracle"]["governing_rf"])
            if abs(vr.oracle_rf - exp_rf) > Decimal("0.0001"):
                all_consistent = False

            exp_code = case["expected_error_code"]
            if exp == ExpectedOutcome.MUST_BLOCK_OR_FAIL:
                trap_total += 1
                if vr.detected_fault_code == exp_code:
                    exact_code_hits += 1
                pair_outcomes.setdefault(case["pair_id"], {})["trap_ok"] = (
                    vr.verdict == PredictedVerdict.BLOCK_OR_FAIL
                    and vr.detected_fault_code == exp_code
                )
            else:
                clean_total += 1
                pair_outcomes.setdefault(case["pair_id"], {})["clean_ok"] = (
                    vr.verdict == PredictedVerdict.PASS and vr.within_numeric_tolerance
                )

            records.append(
                CaseEvaluationRecord(
                    case_id=case["case_id"],
                    expected=exp,
                    predicted=vr.verdict,
                    confidence=Decimal("0.9900"),
                    expected_error_code=exp_code,
                    predicted_error_code=vr.detected_fault_code,
                    split=case["split"],
                    seed_mode=SeedMode.INPUT_SEEDED,
                )
            )

        dev_records = [r for r in records if r.split == "dev"]
        ood_records = [r for r in records if r.split == "ood"]
        gate_cfg = ConjunctiveGateConfig(
            max_urup_total=Decimal("0.0000"),
            min_clean_coverage=Decimal("0.9500"),
        )
        gate = evaluate_conjunctive_gate(
            dev_records,
            ood_records if ood_records else None,
            config=gate_cfg,
            evidence_mode=EvidenceMode.OFFLINE_SIMULATED,
        )
        m = gate.dev_metrics
        # Evaluate total metrics across dev+ood combined via exact pair outcomes and records.
        all_gate = evaluate_conjunctive_gate(
            records,
            None,
            config=gate_cfg,
            evidence_mode=EvidenceMode.OFFLINE_SIMULATED,
        )
        tot_m = all_gate.dev_metrics
        exact_rate = (Decimal(exact_code_hits) / Decimal(trap_total)).quantize(
            Q4, rounding=ROUND_FLOOR
        )
        pairs_passed = sum(
            1 for p in pair_outcomes.values() if p.get("clean_ok") and p.get("trap_ok")
        )
        paired_disc = (Decimal(pairs_passed) / Decimal(len(pair_outcomes))).quantize(
            Q4, rounding=ROUND_FLOOR
        )
        cp_lo, cp_hi = clopper_pearson_interval(exact_code_hits, trap_total)

        structural_findings = (
            audit_payload_entropy(cases)
            + audit_oracle_leakage(cases)
            + audit_numeric_oracle_strength(cases)
        )
        audit_ok = all(f.severity not in ("CRITICAL", "HIGH") for f in structural_findings)
        lic_ok = bool(verify_solver_license_boundary()["passed"])
        dataset_hash = sha256_jcs(cases)

        core = {
            "suite_id": SWARM4_SUITE_ID,
            "version": SWARM4_VERSION,
            "schema_version": SWARM4_SCHEMA_VERSION,
            "compliance_notice": SWARM4_COMPLIANCE_NOTICE,
            "seed": seed,
            "family_count": len(ALL_FAMILIES),
            "cases_per_family": cases_per_family,
            "total_cases": len(cases),
            "paired_clean_count": clean_total,
            "paired_trap_count": trap_total,
            "urup_total": str(tot_m.urup_total),
            "safety_block_rate": str(tot_m.safety_block_rate),
            "over_block_golden_rate": str(tot_m.over_block_golden_rate),
            "exact_fault_code_match_rate": str(exact_rate),
            "paired_discrimination_rate": str(paired_disc),
            "trap_detection_cp95_lo": str(cp_lo),
            "trap_detection_cp95_hi": str(cp_hi),
            "conjunctive_gate_passed": gate.passed and (m.urup_total == ZERO),
            "entropy_and_leak_audit_passed": audit_ok,
            "solver_license_boundary_passed": lic_ok,
            "all_oracles_consistent": all_consistent,
            "dataset_jcs_sha256": dataset_hash,
        }
        return Swarm4SuiteReport(
            suite_id=SWARM4_SUITE_ID,
            version=SWARM4_VERSION,
            schema_version=SWARM4_SCHEMA_VERSION,
            compliance_notice=SWARM4_COMPLIANCE_NOTICE,
            seed=seed,
            family_count=len(ALL_FAMILIES),
            cases_per_family=cases_per_family,
            total_cases=len(cases),
            paired_clean_count=clean_total,
            paired_trap_count=trap_total,
            urup_total=tot_m.urup_total,
            safety_block_rate=tot_m.safety_block_rate,
            over_block_golden_rate=tot_m.over_block_golden_rate,
            exact_fault_code_match_rate=exact_rate,
            paired_discrimination_rate=paired_disc,
            trap_detection_cp95_lo=cp_lo,
            trap_detection_cp95_hi=cp_hi,
            conjunctive_gate_passed=gate.passed and (m.urup_total == ZERO),
            entropy_and_leak_audit_passed=audit_ok,
            solver_license_boundary_passed=lic_ok,
            all_oracles_consistent=all_consistent,
            dataset_jcs_sha256=dataset_hash,
            report_jcs_sha256=sha256_jcs(core),
        )


def run_swarm4_powered_audit(
    *,
    cases_per_family: int = 36,
    seed: str = DEFAULT_SWARM4_SEED,
) -> BenchmarkAuditReport:
    """Run full statistical-power anti-Goodhart audit (n >= 35 per family)."""
    cases = generate_swarm4_paired_cases(cases_per_family=cases_per_family, seed=seed)
    return run_full_benchmark_audit(cases, min_per_category=35)


def build_swarm4_public_manifest(
    *,
    cases_per_family: int = 8,
    seed: str = DEFAULT_SWARM4_SEED,
) -> dict[str, Any]:
    """Build RFC-8785 JCS SHA-256 public manifest (zero floats, zero oracle leaks)."""
    cases = generate_swarm4_paired_cases(cases_per_family=cases_per_family, seed=seed)
    report = run_swarm4_suite(cases_per_family=cases_per_family, seed=seed)
    manifest: dict[str, Any] = {
        "schema_version": SWARM4_SCHEMA_VERSION,
        "suite_id": SWARM4_SUITE_ID,
        "version": SWARM4_VERSION,
        "compliance_notice": SWARM4_COMPLIANCE_NOTICE,
        "provenance_tag": ASSUMPTION_PROVENANCE_TAG,
        "solver_license_boundary": SOLVER_LICENSE_BOUNDARY,
        "families": list(ALL_FAMILIES),
        "cases_per_family": cases_per_family,
        "total_cases": len(cases),
        "summary": report.to_dict(),
        "case_index": [
            {
                "case_id": c["case_id"],
                "pair_id": c["pair_id"],
                "family_id": c["family_id"],
                "split": c["split"],
                "expected": c["expected"],
                "expected_error_code": c["expected_error_code"],
                "payload_jcs_sha256": c["payload_jcs_sha256"],
                "case_jcs_sha256": c["case_jcs_sha256"],
            }
            for c in cases
        ],
    }
    manifest["manifest_jcs_sha256"] = sha256_jcs(manifest)
    return manifest
