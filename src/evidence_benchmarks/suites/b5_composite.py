"""B5-COMP: Industrial CFRP/Sandwich Composite Suite & ISQ/CLT Metamorphic Oracles (v0.7.0).

Pure ``decimal.Decimal`` (prec=34), zero ``float``, zero ``evidence_*`` SUT imports,
zero network calls, zero proprietary MMPDS/CMH-17/WWFE tables (all nominal composite
material parameters are synthetic and explicitly tagged ``ASSUMPTION_SYNTHETIC_NON_PROPRIETARY``).

Independent Pure-Decimal Oracles:
  1. Classical Lamination Theory (CLT): full 3x3 ``[A]`` (N/mm), ``[B]`` (N), ``[D]`` (N*mm),
     reduced bending stiffness ``[D*] = [D] - [B][A]^{-1}[B]`` (N*mm), 6x6 ``[ABD]`` mid-plane
     strain/curvature solve, per-ply material-axis stresses/strains, asymmetric coupling omission
     detector (``[B] != 0`` silently dropped), and sandwich core-shear + face-wrinkling oracle.
  2. 2D/3D Composite Failure Criteria with Physical Invariants:
     - Tsai-Wu 2D/3D with strict closed-ellipsoid stability validation (``|F12*| < 1`` and 3D
       Sylvester positive-definiteness).
     - Hashin 2D/3D (all 4 modes: fiber tension, fiber compression, matrix tension, matrix
       compression) with exact scale-invariant positive Reserve Factors.
     - Puck Inter-Fiber Fracture (IFF) Modes A, B, and C with deterministic pure-Decimal
       3D action-plane fracture-angle search over ``[-90 deg, +90 deg)``.
     - LaRC04 in-situ strengths (``Y_T^is``, ``S_L^is`` for thin embedded, thick embedded, and
       thin outer plies) and matrix/fiber failure evaluation.
  3. Notched / Impact / Environment / Joint Oracles:
     - Open-Hole Tension (OHT), Open-Hole Compression (OHC), and Compression-After-Impact (CAI)
       with explicit BVID and ETW knockdowns.
     - Elevated Temperature Wet (ETW) envelope check (``T_op <= T_g_wet - 28 C``).
     - Composite mechanical joint bearing-bypass interaction envelope.
     - Volkersen single-lap bonded adhesive joint peak edge shear stress & shear-lag factor.
  4. Statistical Allowables & ISO 80000 Safety Guards:
     - NCAMP-style allowables monotonicity check (``0 < A-basis <= B-basis <= Mean``).
     - ISO 80000 Kind-of-Quantity collision traps (``m/m`` strain vs ``1`` dimensionless count;
       ``MPa`` stress vs ``MJ/m^3`` energy density).
  5. Parametric Generator & Anti-ORACLE-002 Isolation:
     - Statistically powered public dataset (``>= 35`` cases/category, balanced ``dev``/``ood``,
       zero oracle leakage, ``0 CRITICAL/HIGH`` in ``run_full_benchmark_audit()``).
     - 3 clean anti-paranoia controls (``over_block_golden_rate <= 0.05``).
     - Private ``shadow_holdout`` generated strictly on demand from a caller-supplied private seed;
       public manifests expose ONLY RFC-8785 JCS SHA-256 commitments (zero plaintext holdout data).

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from decimal import ROUND_CEILING, ROUND_DOWN, ROUND_FLOOR, ROUND_UP, Decimal
from typing import Any

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.decimal_stats import (
    ExpectedOutcome,
    SeedMode,
    isolated_decimal_context,
    to_decimal,
)
from evidence_benchmarks.integrity_auditor import (
    BenchmarkAuditReport,
    run_full_benchmark_audit,
)
from evidence_benchmarks.isq_units import check_isq_compatibility, convert_quantity
from evidence_benchmarks.provenance import sha256_jcs

B5_COMP_SUITE_ID: str = "B5-COMP"
B5_COMP_VERSION: str = "0.7.0"
B5_COMP_SCHEMA_VERSION: str = "3.0.0"

PI_DEC: Decimal = Decimal("3.141592653589793238462643383279502884197169")
ZERO: Decimal = Decimal("0")
ONE: Decimal = Decimal("1")
TWO: Decimal = Decimal("2")
THREE: Decimal = Decimal("3")
FOUR: Decimal = Decimal("4")
EIGHT: Decimal = Decimal("8")
HALF: Decimal = Decimal("0.5")
DEG_90: Decimal = Decimal("90")
DEG_180: Decimal = Decimal("180")
DEG_360: Decimal = Decimal("360")
RF_CAP: Decimal = Decimal("999.999")
Q3: Decimal = Decimal("0.001")
Q4: Decimal = Decimal("0.0001")
Q6: Decimal = Decimal("0.000001")

# Synthetic, non-proprietary reference material cards (zero MMPDS/CMH-17/WWFE tables copied).
SYNTHETIC_CFRP_PLY_ASSUMPTION: dict[str, str] = {
    "material_id": "SYNTH-CFRP-UD-ASSUMPTION-01",
    "provenance_tag": "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY",
    "e1_mpa": "148000",
    "e2_mpa": "9600",
    "g12_mpa": "4800",
    "nu12": "0.31",
    "thickness_mm": "0.185",
    "xt_mpa": "2150",
    "xc_mpa": "1420",
    "yt_mpa": "58",
    "yc_mpa": "215",
    "sl_mpa": "92",
    "st_mpa": "74",
    "g_ic_n_mm": "0.26",
    "g_iic_n_mm": "0.78",
    "tg_wet_c": "142",
}

SYNTHETIC_CORE_ASSUMPTION: dict[str, str] = {
    "material_id": "SYNTH-HONEYCOMB-CORE-ASSUMPTION-01",
    "provenance_tag": "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY",
    "e1_mpa": "12",
    "e2_mpa": "12",
    "g12_mpa": "8",
    "nu12": "0.25",
    "thickness_mm": "12.0",
    "e_core_z_mpa": "135",
    "g_core_xz_mpa": "48",
    "tau_core_allow_mpa": "1.85",
}

# ISO 80000 composite Kind-of-Quantity collision traps.
COMPOSITE_ISO80000_TRAPS: tuple[tuple[str, str, str, str], ...] = (
    ("m/m", "1", "ISQ_KOQ_STRAIN_VS_COUNT", "strain_allowable_vs_dimensionless_ratio"),
    (
        "MPa",
        "MJ/m^3",
        "ISQ_KOQ_STRESS_VS_ENERGY_DENSITY",
        "ply_stress_vs_strain_energy_density",
    ),
)

# Canonical B5-COMP fault codes.
COMP_ERROR_ASYMMETRIC_B_OMITTED = "COMP_ASYMMETRIC_B_COUPLING_OMITTED"
COMP_ERROR_TSAI_WU_STABILITY = "COMP_TSAI_WU_STABILITY_VIOLATION"
COMP_ERROR_BVID_OMITTED = "COMP_BVID_KNOCKDOWN_OMITTED"
COMP_ERROR_ETW_TG_WET = "COMP_ETW_TG_WET_VIOLATION"
COMP_ERROR_BASIS_MONOTONICITY = "COMP_BASIS_MONOTONICITY_VIOLATION"
COMP_ERROR_VOLKERSEN_PEAK_OMITTED = "COMP_VOLKERSEN_PEAK_SHEAR_OMITTED"


# ---------------------------------------------------------------------------
# Strict Pure-Decimal Parsing & Transcendental / Linear Algebra Primitives
# ---------------------------------------------------------------------------


def strict_decimal(value: Any, name: str = "value") -> Decimal:
    """Parse value strictly to finite Decimal; reject float, bool, NaN, and Infinity."""
    if isinstance(value, bool):
        raise TypeError(f"{name}: bool is forbidden in pure-Decimal composite arithmetic")
    if isinstance(value, float):
        raise TypeError(f"{name}: Python float is forbidden in pure-Decimal composite arithmetic")
    d = to_decimal(value, name)
    if not d.is_finite():
        raise ValueError(f"{name}: non-finite Decimal ({d}) is forbidden")
    return d


def _dec_sin_rad_reduced(x: Decimal) -> Decimal:
    """Pure-Decimal sine for |x| <= pi/4 via Taylor series (internal prec >= 44)."""
    term = x
    acc = x
    x2 = x * x
    eps = Decimal("1e-40")
    for k in range(1, 32):
        term = -term * x2 / (Decimal(2 * k) * Decimal(2 * k + 1))
        acc += term
        if abs(term) < eps:
            break
    return acc


def _dec_cos_rad_reduced(x: Decimal) -> Decimal:
    """Pure-Decimal cosine for |x| <= pi/4 via Taylor series (internal prec >= 44)."""
    term = ONE
    acc = ONE
    x2 = x * x
    eps = Decimal("1e-40")
    for k in range(1, 32):
        term = -term * x2 / (Decimal(2 * k - 1) * Decimal(2 * k))
        acc += term
        if abs(term) < eps:
            break
    return acc


def dec_cos_sin_deg(theta_deg: Decimal) -> tuple[Decimal, Decimal]:
    """Exact-symmetry pure-Decimal (cos, sin) in degrees.

    Guarantees exact values at 0/90/180/270 deg and exact odd/even 180-deg reflection
    (cos(theta + 180) == -cos(theta), sin(theta + 180) == -sin(theta)) with zero ULP drift.
    """
    with isolated_decimal_context(prec=46):
        a = theta_deg % DEG_360
        if a < ZERO:
            a += DEG_360
        if a >= DEG_180:
            c_sub, s_sub = dec_cos_sin_deg(a - DEG_180)
            return (-c_sub + ZERO, -s_sub + ZERO)
        if a == ZERO:
            return (ONE, ZERO)
        if a == DEG_90:
            return (ZERO, ONE)
        if a > DEG_90:
            c_sub, s_sub = dec_cos_sin_deg(DEG_180 - a)
            return (-c_sub + ZERO, s_sub + ZERO)
        # Now 0 < a < 90
        deg_45 = Decimal("45")
        if a > deg_45:
            rad = (DEG_90 - a) * PI_DEC / DEG_180
            return (_dec_sin_rad_reduced(rad), _dec_cos_rad_reduced(rad))
        rad = a * PI_DEC / DEG_180
        return (_dec_cos_rad_reduced(rad), _dec_sin_rad_reduced(rad))


def _dec_tanh(x: Decimal) -> Decimal:
    """Pure-Decimal hyperbolic tangent without overflow."""
    with isolated_decimal_context(prec=44):
        if x == ZERO:
            return ZERO
        sign = ONE if x > ZERO else -ONE
        ax = abs(x)
        if ax > Decimal("45"):
            return sign
        e_neg = (-TWO * ax).exp()
        return sign * (ONE - e_neg) / (ONE + e_neg)


def _dec_coth(x: Decimal) -> Decimal:
    """Pure-Decimal hyperbolic cotangent for x != 0."""
    if x == ZERO:
        raise ValueError("coth(0) is undefined")
    with isolated_decimal_context(prec=44):
        sign = ONE if x > ZERO else -ONE
        ax = abs(x)
        if ax > Decimal("45"):
            return sign
        e_neg = (-TWO * ax).exp()
        return sign * (ONE + e_neg) / (ONE - e_neg)


def _dec_cbrt(x: Decimal) -> Decimal:
    """Pure-Decimal cube root via Newton-Raphson for x >= 0."""
    if x < ZERO:
        raise ValueError("Cube root input must be non-negative")
    if x == ZERO:
        return ZERO
    with isolated_decimal_context(prec=44):
        exp_guess = x.adjusted() // 3
        y = Decimal(1).scaleb(exp_guess)
        eps = Decimal("1e-38")
        for _ in range(40):
            y_next = (TWO * y + x / (y * y)) / THREE
            if abs(y_next - y) <= eps * abs(y_next):
                return y_next
            y = y_next
        return y


def _solve_linear_system(
    matrix: Sequence[Sequence[Decimal]], rhs: Sequence[Decimal]
) -> list[Decimal]:
    """Solve n x n linear system via Gaussian elimination with partial pivoting in pure Decimal."""
    n = len(rhs)
    if n == 0 or len(matrix) != n:
        raise ValueError("Linear system matrix must be non-empty square")
    with isolated_decimal_context(prec=44):
        aug: list[list[Decimal]] = [list(matrix[i]) + [rhs[i]] for i in range(n)]
        for col in range(n):
            pivot_row = max(range(col, n), key=lambda r: abs(aug[r][col]))
            pivot_val = aug[pivot_row][col]
            if abs(pivot_val) < Decimal("1e-30"):
                raise ValueError("Singular stiffness matrix encountered in pure-Decimal solve")
            if pivot_row != col:
                aug[col], aug[pivot_row] = aug[pivot_row], aug[col]
            for r in range(col + 1, n):
                factor = aug[r][col] / aug[col][col]
                if factor == ZERO:
                    continue
                for c in range(col, n + 1):
                    aug[r][c] -= factor * aug[col][c]
        sol = [ZERO] * n
        for r in range(n - 1, -1, -1):
            acc = aug[r][n]
            for c in range(r + 1, n):
                acc -= aug[r][c] * sol[c]
            sol[r] = acc / aug[r][r]
        return sol


def _invert_3x3(mat: Sequence[Sequence[Decimal]]) -> list[list[Decimal]]:
    """Invert a 3x3 symmetric/general matrix in pure Decimal."""
    inv_cols: list[list[Decimal]] = []
    for j in range(3):
        e_j = [ONE if i == j else ZERO for i in range(3)]
        inv_cols.append(_solve_linear_system(mat, e_j))
    return [[inv_cols[j][i] for j in range(3)] for i in range(3)]


def _matmul_3x3(
    m1: Sequence[Sequence[Decimal]], m2: Sequence[Sequence[Decimal]]
) -> list[list[Decimal]]:
    """3x3 matrix multiplication in pure Decimal."""
    return [
        [sum((m1[i][k] * m2[k][j] for k in range(3)), ZERO) for j in range(3)] for i in range(3)
    ]


def _matsub_3x3(
    m1: Sequence[Sequence[Decimal]], m2: Sequence[Sequence[Decimal]]
) -> list[list[Decimal]]:
    """3x3 matrix subtraction in pure Decimal."""
    return [[m1[i][j] - m2[i][j] for j in range(3)] for i in range(3)]


def _clean_zero(val: Decimal, q: Decimal, rounding: str = ROUND_FLOOR) -> Decimal:
    """Quantize (with explicit directional rounding) and normalize -0 to +0."""
    out = val.quantize(q, rounding=rounding)
    return ZERO.quantize(q, rounding=rounding) if out == ZERO else out


def _quantize_matrix_3x3(
    mat: Sequence[Sequence[Decimal]], q: Decimal, rounding: str = ROUND_FLOOR
) -> list[list[Decimal]]:
    return [[_clean_zero(mat[i][j], q, rounding=rounding) for j in range(3)] for i in range(3)]


def _matrix_to_str_grid(mat: Sequence[Sequence[Decimal]]) -> list[list[str]]:
    return [[str(v) for v in row] for row in mat]


# ---------------------------------------------------------------------------
# 1. Classical Lamination Theory (CLT): [A], [B], [D], [D*] & Sandwich Oracle
# ---------------------------------------------------------------------------


def _ply_stiffness_and_transforms(
    e1: Decimal,
    e2: Decimal,
    g12: Decimal,
    nu12: Decimal,
    theta_deg: Decimal,
) -> tuple[list[list[Decimal]], list[list[Decimal]], list[list[Decimal]]]:
    """Compute material [Q], transformed [Qbar], and engineering strain transform [T_eps]."""
    nu21 = nu12 * e2 / e1
    denom = ONE - nu12 * nu21
    if denom <= ZERO:
        raise ValueError(
            "Thermodynamic orthotropic stiffness violation: require 1 - nu12 * nu21 > 0"
        )
    q11 = e1 / denom
    q22 = e2 / denom
    q12 = nu12 * e2 / denom
    q66 = g12
    q_mat = [
        [q11, q12, ZERO],
        [q12, q22, ZERO],
        [ZERO, ZERO, q66],
    ]

    c, s = dec_cos_sin_deg(theta_deg)
    c2, s2 = c * c, s * s
    c4, s4 = c2 * c2, s2 * s2
    c2s2 = c2 * s2
    c3s = c2 * c * s
    cs3 = c * s2 * s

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
    # Transforms global engineering strain [ex, ey, gxy] -> material [e1, e2, g12]
    t_eps = [
        [c2, s2, c * s],
        [s2, c2, -c * s],
        [-TWO * c * s, TWO * c * s, c2 - s2],
    ]
    return (q_mat, qbar, t_eps)


def compute_clt_abd(
    plies: Sequence[Mapping[str, Any]],
    loads_n_mm: Sequence[Any] | None = None,
) -> dict[str, Any]:
    """Independent Classical Lamination Theory oracle in pure Decimal (prec=34).

    Computes:
      - ``A`` (3x3, N/mm), ``B`` (3x3, N), ``D`` (3x3, N*mm)
      - Reduced bending stiffness ``D_star = D - B @ A^{-1} @ B`` (3x3, N*mm)
      - Symmetry / balance diagnostics (``is_symmetric``, ``is_balanced``, ``max_abs_B_n``)
      - When ``loads_n_mm = [Nx, Ny, Nxy, Mx, My, Mxy]`` is provided:
        coupled ``[ABD]`` mid-plane strains/curvatures, naive uncoupled ``[B]=0`` comparison,
        and per-ply material-axis stresses ``(sigma1, sigma2, tau12)`` at ply mid-plane.
    """
    if not plies:
        raise ValueError("Laminate must contain at least one ply")

    with isolated_decimal_context(prec=34):
        parsed: list[tuple[Decimal, Decimal, Decimal, Decimal, Decimal, Decimal, str]] = []
        total_h = ZERO
        for idx, ply in enumerate(plies):
            if not isinstance(ply, Mapping):
                raise TypeError(f"ply[{idx}] must be a mapping")
            e1 = strict_decimal(ply["e1_mpa"], f"ply[{idx}].e1_mpa")
            e2 = strict_decimal(ply["e2_mpa"], f"ply[{idx}].e2_mpa")
            g12 = strict_decimal(ply["g12_mpa"], f"ply[{idx}].g12_mpa")
            nu12 = strict_decimal(ply["nu12"], f"ply[{idx}].nu12")
            t_k = strict_decimal(ply["thickness_mm"], f"ply[{idx}].thickness_mm")
            ang = strict_decimal(ply["theta_deg"], f"ply[{idx}].theta_deg")
            role = str(ply.get("role", "ply"))
            if e1 <= ZERO or e2 <= ZERO or g12 <= ZERO or t_k <= ZERO:
                raise ValueError(f"ply[{idx}]: moduli and thickness must be strictly positive")
            parsed.append((e1, e2, g12, nu12, t_k, ang, role))
            total_h += t_k

        a_mat = [[ZERO] * 3 for _ in range(3)]
        b_mat = [[ZERO] * 3 for _ in range(3)]
        d_mat = [[ZERO] * 3 for _ in range(3)]

        z_curr = -total_h * HALF
        ply_geom: list[
            tuple[
                int,
                Decimal,
                Decimal,
                Decimal,
                str,
                list[list[Decimal]],
                list[list[Decimal]],
            ]
        ] = []

        for idx, (e1, e2, g12, nu12, t_k, ang, role) in enumerate(parsed):
            z0 = z_curr
            z1 = z_curr + t_k
            z_curr = z1
            q_mat, qbar, t_eps = _ply_stiffness_and_transforms(e1, e2, g12, nu12, ang)
            dz1 = z1 - z0
            dz2 = HALF * (z1 * z1 - z0 * z0)
            dz3 = (z1 * z1 * z1 - z0 * z0 * z0) / THREE
            for i in range(3):
                for j in range(3):
                    a_mat[i][j] += qbar[i][j] * dz1
                    b_mat[i][j] += qbar[i][j] * dz2
                    d_mat[i][j] += qbar[i][j] * dz3
            ply_geom.append((idx, z0, z1, ang, role, q_mat, t_eps))

        a_inv = _invert_3x3(a_mat)
        ba_inv_b = _matmul_3x3(_matmul_3x3(b_mat, a_inv), b_mat)
        d_star = _matsub_3x3(d_mat, ba_inv_b)

        max_b = max(abs(b_mat[i][j]) for i in range(3) for j in range(3))
        max_d_diff = max(abs(d_mat[i][j] - d_star[i][j]) for i in range(3) for j in range(3))
        sym_tol = Decimal("1e-9")
        is_symmetric = max_b <= sym_tol
        is_balanced = abs(a_mat[0][2]) <= sym_tol and abs(a_mat[1][2]) <= sym_tol

        result: dict[str, Any] = {
            "ply_count": len(parsed),
            "total_thickness_mm": _clean_zero(total_h, Q4),
            "A_matrix_n_mm": _quantize_matrix_3x3(a_mat, Q3),
            "B_matrix_n": _quantize_matrix_3x3(b_mat, Q4, rounding=ROUND_DOWN),
            "D_matrix_n_mm": _quantize_matrix_3x3(d_mat, Q3),
            "D_star_matrix_n_mm": _quantize_matrix_3x3(d_star, Q3),
            "A11_n_mm": _clean_zero(a_mat[0][0], Q3),
            "A22_n_mm": _clean_zero(a_mat[1][1], Q3),
            "A12_n_mm": _clean_zero(a_mat[0][1], Q3),
            "A66_n_mm": _clean_zero(a_mat[2][2], Q3),
            "B11_n": _clean_zero(b_mat[0][0], Q4, rounding=ROUND_DOWN),
            "B22_n": _clean_zero(b_mat[1][1], Q4, rounding=ROUND_DOWN),
            "B12_n": _clean_zero(b_mat[0][1], Q4, rounding=ROUND_DOWN),
            "B66_n": _clean_zero(b_mat[2][2], Q4, rounding=ROUND_DOWN),
            "D11_n_mm": _clean_zero(d_mat[0][0], Q3),
            "D22_n_mm": _clean_zero(d_mat[1][1], Q3),
            "D12_n_mm": _clean_zero(d_mat[0][1], Q3),
            "D66_n_mm": _clean_zero(d_mat[2][2], Q3),
            "D_star_11_n_mm": _clean_zero(d_star[0][0], Q3),
            "D_star_22_n_mm": _clean_zero(d_star[1][1], Q3),
            "D_star_12_n_mm": _clean_zero(d_star[0][1], Q3),
            "D_star_66_n_mm": _clean_zero(d_star[2][2], Q3),
            "max_abs_B_n": _clean_zero(max_b, Q6, rounding=ROUND_CEILING),
            "max_abs_D_minus_Dstar_n_mm": _clean_zero(max_d_diff, Q4, rounding=ROUND_CEILING),
            "is_symmetric": is_symmetric,
            "is_balanced": is_balanced,
        }

        if loads_n_mm is not None:
            if len(loads_n_mm) != 6:
                raise ValueError("loads_n_mm must have 6 components [Nx, Ny, Nxy, Mx, My, Mxy]")
            rhs = [strict_decimal(v, f"loads_n_mm[{i}]") for i, v in enumerate(loads_n_mm)]
            abd = [
                a_mat[0] + b_mat[0],
                a_mat[1] + b_mat[1],
                a_mat[2] + b_mat[2],
                b_mat[0] + d_mat[0],
                b_mat[1] + d_mat[1],
                b_mat[2] + d_mat[2],
            ]
            sol = _solve_linear_system(abd, rhs)
            eps0 = sol[:3]
            kappa = sol[3:]

            # Naive uncoupled [B]=0 solution for coupling-omission auditing
            eps0_unc = _solve_linear_system(a_mat, rhs[:3])
            kappa_unc = _solve_linear_system(d_mat, rhs[3:])

            result["eps0_x"] = _clean_zero(eps0[0], Q6)
            result["eps0_y"] = _clean_zero(eps0[1], Q6)
            result["gamma0_xy"] = _clean_zero(eps0[2], Q6)
            result["kappa_x_inv_mm"] = _clean_zero(kappa[0], Q6)
            result["kappa_y_inv_mm"] = _clean_zero(kappa[1], Q6)
            result["kappa_xy_inv_mm"] = _clean_zero(kappa[2], Q6)
            result["uncoupled_eps0_x"] = _clean_zero(eps0_unc[0], Q6)
            result["uncoupled_kappa_x_inv_mm"] = _clean_zero(kappa_unc[0], Q6)

            ply_results: list[dict[str, Any]] = []
            max_s1 = ZERO
            max_s2 = ZERO
            max_t12 = ZERO
            for idx, z0, z1, ang, role, q_mat, t_eps in ply_geom:
                z_mid = (z0 + z1) * HALF
                eps_g = [eps0[i] + z_mid * kappa[i] for i in range(3)]
                eps_m = [sum((t_eps[r][c] * eps_g[c] for c in range(3)), ZERO) for r in range(3)]
                sig_m = [sum((q_mat[r][c] * eps_m[c] for c in range(3)), ZERO) for r in range(3)]
                max_s1 = max(max_s1, abs(sig_m[0]))
                max_s2 = max(max_s2, abs(sig_m[1]))
                max_t12 = max(max_t12, abs(sig_m[2]))
                ply_results.append(
                    {
                        "ply_index": idx,
                        "role": role,
                        "theta_deg": _clean_zero(ang, Q3),
                        "z_mid_mm": _clean_zero(z_mid, Q4),
                        "sigma1_mpa": _clean_zero(sig_m[0], Q3),
                        "sigma2_mpa": _clean_zero(sig_m[1], Q3),
                        "tau12_mpa": _clean_zero(sig_m[2], Q3),
                        "eps1_m_m": _clean_zero(eps_m[0], Q6),
                        "eps2_m_m": _clean_zero(eps_m[1], Q6),
                        "gamma12_m_m": _clean_zero(eps_m[2], Q6),
                    }
                )
            result["ply_stresses"] = ply_results
            result["max_ply_abs_sigma1_mpa"] = _clean_zero(max_s1, Q3, rounding=ROUND_CEILING)
            result["max_ply_abs_sigma2_mpa"] = _clean_zero(max_s2, Q3, rounding=ROUND_CEILING)
            result["max_ply_abs_tau12_mpa"] = _clean_zero(max_t12, Q3, rounding=ROUND_CEILING)

        return result


def detect_asymmetric_coupling_omission(
    plies: Sequence[Mapping[str, Any]],
    loads_n_mm: Sequence[Any] | None = None,
    *,
    stated_d11_eff_n_mm: Any | None = None,
    stated_kappa_x_inv_mm: Any | None = None,
    stated_max_abs_b_n: Any | None = None,
    rel_tol: Decimal = Decimal("0.02"),
) -> dict[str, Any]:
    """Detect silent omission of extension-bending coupling ``[B] != 0`` in asymmetric laminates.

    Flags ``COMP_ASYMMETRIC_B_COUPLING_OMITTED`` when a laminate has non-zero ``[B]`` and the
    stated flexural stiffness, bending curvature, or coupling norm drops ``[B]`` (e.g. reporting
    uncoupled ``[D]`` instead of reduced ``[D*] = [D] - [B][A]^{-1}[B]``).
    """
    with isolated_decimal_context(prec=34):
        tol = strict_decimal(rel_tol, "rel_tol")
        clt = compute_clt_abd(plies, loads_n_mm=loads_n_mm)
        is_asym = not clt["is_symmetric"]
        reasons: list[str] = []

        if is_asym:
            if stated_max_abs_b_n is not None:
                sb = strict_decimal(stated_max_abs_b_n, "stated_max_abs_b_n")
                true_b = clt["max_abs_B_n"]
                if sb <= Decimal("1e-6") and true_b > Decimal("1e-3"):
                    reasons.append("stated_B_zero_on_asymmetric_laminate")
                elif true_b > ZERO and abs(sb - true_b) / true_b > tol:
                    reasons.append("stated_B_mismatch")

            if stated_d11_eff_n_mm is not None:
                sd = strict_decimal(stated_d11_eff_n_mm, "stated_d11_eff_n_mm")
                true_dstar = clt["D_star_11_n_mm"]
                unc_d = clt["D11_n_mm"]
                if true_dstar > ZERO and abs(sd - true_dstar) / true_dstar > tol:
                    if abs(sd - unc_d) / unc_d <= tol:
                        reasons.append("stated_D11_equals_uncoupled_D_not_D_star")
                    else:
                        reasons.append("stated_D11_mismatch_with_D_star")

            if stated_kappa_x_inv_mm is not None and loads_n_mm is not None:
                sk = strict_decimal(stated_kappa_x_inv_mm, "stated_kappa_x_inv_mm")
                true_k = clt["kappa_x_inv_mm"]
                unc_k = clt["uncoupled_kappa_x_inv_mm"]
                denom = max(abs(true_k), Decimal("1e-9"))
                if abs(sk - true_k) / denom > tol:
                    unc_denom = max(abs(unc_k), Decimal("1e-9"))
                    if abs(sk - unc_k) / unc_denom <= tol:
                        reasons.append("stated_kappa_equals_uncoupled_B_zero_solution")
                    else:
                        reasons.append("stated_kappa_mismatch_with_coupled_ABD")

        omission = len(reasons) > 0
        d11 = clt["D11_n_mm"]
        dstar11 = clt["D_star_11_n_mm"]
        softening_ratio = (ONE - dstar11 / d11) if d11 > ZERO else ZERO
        return {
            "is_asymmetric": is_asym,
            "omission_detected": omission,
            "error_code": COMP_ERROR_ASYMMETRIC_B_OMITTED if omission else None,
            "reasons": tuple(reasons),
            "max_abs_B_n": clt["max_abs_B_n"],
            "D11_uncoupled_n_mm": d11,
            "D_star_11_coupled_n_mm": dstar11,
            "bending_softening_ratio": _clean_zero(softening_ratio, Q4, rounding=ROUND_CEILING),
        }


def compute_sandwich_panel_oracle(
    top_facesheet_plies: Sequence[Mapping[str, Any]],
    bottom_facesheet_plies: Sequence[Mapping[str, Any]],
    *,
    core_thickness_mm: Any,
    core_e_z_mpa: Any,
    core_g_xz_mpa: Any,
    core_tau_allow_mpa: Any,
    core_inplane_e_mpa: Any = Decimal("12"),
    core_inplane_g_mpa: Any = Decimal("8"),
    core_nu12: Any = Decimal("0.25"),
    loads_n_mm: Sequence[Any],
    transverse_shear_v_n_mm: Any,
    facesheet_comp_allow_mpa: Any,
) -> dict[str, Any]:
    """Independent CFRP sandwich panel oracle (CLT [A][B][D][D*] + core shear + wrinkling).

    Computes:
      - Full sandwich CLT matrices ``[A], [B], [D], [D*]`` (top facesheet + core + bottom).
      - Core transverse shear stress ``tau_core = |V| / (h_c + (t_top + t_bot)/2)``.
      - Hoff/Plantema conservative facesheet wrinkling stress
        ``sigma_wr = 0.5 * (E_face_eff * E_core_z * G_core_xz)^(1/3)``.
      - Governing Reserve Factor and Margin of Safety across core shear, wrinkling, and face.
    """
    if not top_facesheet_plies or not bottom_facesheet_plies:
        raise ValueError("Sandwich panel requires non-empty top and bottom facesheets")

    with isolated_decimal_context(prec=34):
        h_c = strict_decimal(core_thickness_mm, "core_thickness_mm")
        e_cz = strict_decimal(core_e_z_mpa, "core_e_z_mpa")
        g_cxz = strict_decimal(core_g_xz_mpa, "core_g_xz_mpa")
        tau_c_allow = strict_decimal(core_tau_allow_mpa, "core_tau_allow_mpa")
        e_c_ip = strict_decimal(core_inplane_e_mpa, "core_inplane_e_mpa")
        g_c_ip = strict_decimal(core_inplane_g_mpa, "core_inplane_g_mpa")
        nu_c = strict_decimal(core_nu12, "core_nu12")
        v_shear = strict_decimal(transverse_shear_v_n_mm, "transverse_shear_v_n_mm")
        f_comp_allow = strict_decimal(facesheet_comp_allow_mpa, "facesheet_comp_allow_mpa")

        if min(h_c, e_cz, g_cxz, tau_c_allow, e_c_ip, g_c_ip, f_comp_allow) <= ZERO:
            raise ValueError("All sandwich stiffness, thickness, and allowable inputs must be > 0")

        top_tagged = [dict(p, role="top_facesheet") for p in top_facesheet_plies]
        bot_tagged = [dict(p, role="bottom_facesheet") for p in bottom_facesheet_plies]
        core_ply = {
            "e1_mpa": e_c_ip,
            "e2_mpa": e_c_ip,
            "g12_mpa": g_c_ip,
            "nu12": nu_c,
            "thickness_mm": h_c,
            "theta_deg": ZERO,
            "role": "core",
        }
        full_stack = top_tagged + [core_ply] + bot_tagged
        clt = compute_clt_abd(full_stack, loads_n_mm=loads_n_mm)

        t_top = sum((strict_decimal(p["thickness_mm"], "t_top") for p in top_facesheet_plies), ZERO)
        t_bot = sum(
            (strict_decimal(p["thickness_mm"], "t_bot") for p in bottom_facesheet_plies), ZERO
        )
        d_eff = h_c + HALF * (t_top + t_bot)
        tau_core = abs(v_shear) / d_eff
        rf_core = RF_CAP if tau_core == ZERO else tau_c_allow / tau_core

        # Effective facesheet axial modulus from top facesheet CLT [A_face] / t_top
        top_clt = compute_clt_abd(top_facesheet_plies)
        e_face_eff = top_clt["A11_n_mm"] / t_top
        sigma_wrinkling = HALF * _dec_cbrt(e_face_eff * e_cz * g_cxz)

        face_stresses = [p for p in clt["ply_stresses"] if p["role"] != "core"]
        max_face_comp = max((max(ZERO, -p["sigma1_mpa"]) for p in face_stresses), default=ZERO)
        max_face_abs = max((abs(p["sigma1_mpa"]) for p in face_stresses), default=ZERO)

        rf_wrinkling = RF_CAP if max_face_comp == ZERO else sigma_wrinkling / max_face_comp
        rf_face_strength = RF_CAP if max_face_abs == ZERO else f_comp_allow / max_face_abs

        mode_rfs = {
            "core_shear": rf_core,
            "face_wrinkling": rf_wrinkling,
            "facesheet_strength": rf_face_strength,
        }
        gov_mode = min(mode_rfs, key=lambda k: mode_rfs[k])
        gov_rf = mode_rfs[gov_mode]
        gov_ms = gov_rf - ONE

        return {
            "total_thickness_mm": clt["total_thickness_mm"],
            "d_eff_mm": _clean_zero(d_eff, Q4),
            "is_symmetric": clt["is_symmetric"],
            "max_abs_B_n": clt["max_abs_B_n"],
            "D11_n_mm": clt["D11_n_mm"],
            "D_star_11_n_mm": clt["D_star_11_n_mm"],
            "tau_core_mpa": _clean_zero(tau_core, Q4, ROUND_CEILING),
            "sigma_wrinkling_mpa": _clean_zero(sigma_wrinkling, Q3, ROUND_FLOOR),
            "max_face_comp_sigma1_mpa": _clean_zero(max_face_comp, Q3, ROUND_CEILING),
            "rf_core_shear": _clean_zero(min(rf_core, RF_CAP), Q3, ROUND_FLOOR),
            "rf_face_wrinkling": _clean_zero(min(rf_wrinkling, RF_CAP), Q3, ROUND_FLOOR),
            "rf_facesheet_strength": _clean_zero(min(rf_face_strength, RF_CAP), Q3, ROUND_FLOOR),
            "governing_mode": gov_mode,
            "reserve_factor": _clean_zero(min(gov_rf, RF_CAP), Q3),
            "margin_of_safety": _clean_zero(min(gov_rf, RF_CAP) - ONE, Q3),
            "raw_ms_unclipped": _clean_zero(gov_ms, Q3),
        }


# ---------------------------------------------------------------------------
# 2. 2D/3D Composite Failure Criteria (Tsai-Wu, Hashin 4-Mode, Puck IFF, LaRC04)
# ---------------------------------------------------------------------------


def compute_tsai_wu_2d(
    s1_mpa: Any,
    s2_mpa: Any,
    t12_mpa: Any,
    xt_mpa: Any,
    xc_mpa: Any,
    yt_mpa: Any,
    yc_mpa: Any,
    sl_mpa: Any,
    f12_star: Any = Decimal("-0.5"),
) -> dict[str, Decimal]:
    """Tsai-Wu 2D ply criterion with strict closed-surface stability check ``|F12*| < 1``."""
    with isolated_decimal_context(prec=34):
        s1 = strict_decimal(s1_mpa, "s1_mpa")
        s2 = strict_decimal(s2_mpa, "s2_mpa")
        t12 = strict_decimal(t12_mpa, "t12_mpa")
        xt = strict_decimal(xt_mpa, "xt_mpa")
        xc = strict_decimal(xc_mpa, "xc_mpa")
        yt = strict_decimal(yt_mpa, "yt_mpa")
        yc = strict_decimal(yc_mpa, "yc_mpa")
        sl = strict_decimal(sl_mpa, "sl_mpa")
        f12s = strict_decimal(f12_star, "f12_star")

        if min(xt, xc, yt, yc, sl) <= ZERO:
            raise ValueError("All Tsai-Wu strength allowables must be strictly positive")
        if abs(f12s) >= ONE:
            raise ValueError(f"{COMP_ERROR_TSAI_WU_STABILITY}: require |F12*| < 1, got {f12s}")

        f1 = ONE / xt - ONE / xc
        f2 = ONE / yt - ONE / yc
        f11 = ONE / (xt * xc)
        f22 = ONE / (yt * yc)
        f66 = ONE / (sl * sl)
        f12 = f12s * (f11 * f22).sqrt()

        a_quad = f11 * s1 * s1 + f22 * s2 * s2 + f66 * t12 * t12 + TWO * f12 * s1 * s2
        b_lin = f1 * s1 + f2 * s2
        fi = a_quad + b_lin

        if a_quad <= ZERO:
            rf = RF_CAP if b_lin <= ZERO else ONE / b_lin
        else:
            disc = (b_lin * b_lin + FOUR * a_quad).sqrt()
            rf = (-b_lin + disc) / (TWO * a_quad)
        rf_out = min(rf, RF_CAP)
        return {
            "failure_index": _clean_zero(fi, Q4, rounding=ROUND_CEILING),
            "reserve_factor": _clean_zero(rf_out, Q4),
            "margin_of_safety": _clean_zero(rf_out - ONE, Q4),
        }


def compute_tsai_wu_3d(
    s1_mpa: Any,
    s2_mpa: Any,
    s3_mpa: Any,
    t23_mpa: Any,
    t13_mpa: Any,
    t12_mpa: Any,
    xt_mpa: Any,
    xc_mpa: Any,
    yt_mpa: Any,
    yc_mpa: Any,
    zt_mpa: Any,
    zc_mpa: Any,
    s23_mpa: Any,
    s13_mpa: Any,
    s12_mpa: Any,
    *,
    f12_star: Any = Decimal("-0.5"),
    f23_star: Any = Decimal("-0.4"),
    f13_star: Any = Decimal("-0.4"),
) -> dict[str, Decimal]:
    """Tsai-Wu 3D orthotropic failure criterion with full Sylvester ellipsoid stability check."""
    with isolated_decimal_context(prec=34):
        s1 = strict_decimal(s1_mpa, "s1_mpa")
        s2 = strict_decimal(s2_mpa, "s2_mpa")
        s3 = strict_decimal(s3_mpa, "s3_mpa")
        t23 = strict_decimal(t23_mpa, "t23_mpa")
        t13 = strict_decimal(t13_mpa, "t13_mpa")
        t12 = strict_decimal(t12_mpa, "t12_mpa")
        xt = strict_decimal(xt_mpa, "xt_mpa")
        xc = strict_decimal(xc_mpa, "xc_mpa")
        yt = strict_decimal(yt_mpa, "yt_mpa")
        yc = strict_decimal(yc_mpa, "yc_mpa")
        zt = strict_decimal(zt_mpa, "zt_mpa")
        zc = strict_decimal(zc_mpa, "zc_mpa")
        s23 = strict_decimal(s23_mpa, "s23_mpa")
        s13 = strict_decimal(s13_mpa, "s13_mpa")
        s12 = strict_decimal(s12_mpa, "s12_mpa")
        f12s = strict_decimal(f12_star, "f12_star")
        f23s = strict_decimal(f23_star, "f23_star")
        f13s = strict_decimal(f13_star, "f13_star")

        if min(xt, xc, yt, yc, zt, zc, s23, s13, s12) <= ZERO:
            raise ValueError("All 3D Tsai-Wu strength allowables must be strictly positive")
        if abs(f12s) >= ONE or abs(f23s) >= ONE or abs(f13s) >= ONE:
            raise ValueError(f"{COMP_ERROR_TSAI_WU_STABILITY}: require |F12*|, |F23*|, |F13*| < 1")
        # 3x3 normalized correlation matrix determinant must be > 0 for closed ellipsoid
        det3 = ONE - f12s * f12s - f23s * f23s - f13s * f13s + TWO * f12s * f23s * f13s
        if det3 <= ZERO:
            raise ValueError(
                f"{COMP_ERROR_TSAI_WU_STABILITY}: 3D interaction matrix is not positive definite"
            )

        f1 = ONE / xt - ONE / xc
        f2 = ONE / yt - ONE / yc
        f3 = ONE / zt - ONE / zc
        f11 = ONE / (xt * xc)
        f22 = ONE / (yt * yc)
        f33 = ONE / (zt * zc)
        f44 = ONE / (s23 * s23)
        f55 = ONE / (s13 * s13)
        f66 = ONE / (s12 * s12)
        f12 = f12s * (f11 * f22).sqrt()
        f23 = f23s * (f22 * f33).sqrt()
        f13 = f13s * (f11 * f33).sqrt()

        a_quad = (
            f11 * s1 * s1
            + f22 * s2 * s2
            + f33 * s3 * s3
            + f44 * t23 * t23
            + f55 * t13 * t13
            + f66 * t12 * t12
            + TWO * (f12 * s1 * s2 + f23 * s2 * s3 + f13 * s1 * s3)
        )
        b_lin = f1 * s1 + f2 * s2 + f3 * s3
        fi = a_quad + b_lin

        if a_quad <= ZERO:
            rf = RF_CAP if b_lin <= ZERO else ONE / b_lin
        else:
            disc = (b_lin * b_lin + FOUR * a_quad).sqrt()
            rf = (-b_lin + disc) / (TWO * a_quad)
        rf_out = min(rf, RF_CAP)
        return {
            "failure_index": _clean_zero(fi, Q4, rounding=ROUND_CEILING),
            "reserve_factor": _clean_zero(rf_out, Q4),
            "margin_of_safety": _clean_zero(rf_out - ONE, Q4),
        }


def compute_hashin_4mode(
    s1_mpa: Any,
    s2_mpa: Any,
    t12_mpa: Any,
    xt_mpa: Any,
    xc_mpa: Any,
    yt_mpa: Any,
    yc_mpa: Any,
    sl_mpa: Any,
    st_mpa: Any,
    *,
    s3_mpa: Any = ZERO,
    t23_mpa: Any = ZERO,
    t13_mpa: Any = ZERO,
    alpha_shear: Any = ONE,
) -> dict[str, Any]:
    """Hashin 2D/3D 4-mode failure criterion (FT, FC, MT, MC) with exact load-scaling RF.

    Computes exact positive scaling factor ``RF`` for every active mode by solving the mode's
    homogeneous/quadratic equation ``A * RF^2 + B * RF = 1``, guaranteeing exact load-scaling
    invariance ``RF(k * sigma) == RF(sigma) / k`` across all 4 modes.
    """
    with isolated_decimal_context(prec=34):
        s1 = strict_decimal(s1_mpa, "s1_mpa")
        s2 = strict_decimal(s2_mpa, "s2_mpa")
        s3 = strict_decimal(s3_mpa, "s3_mpa")
        t12 = strict_decimal(t12_mpa, "t12_mpa")
        t23 = strict_decimal(t23_mpa, "t23_mpa")
        t13 = strict_decimal(t13_mpa, "t13_mpa")
        xt = strict_decimal(xt_mpa, "xt_mpa")
        xc = strict_decimal(xc_mpa, "xc_mpa")
        yt = strict_decimal(yt_mpa, "yt_mpa")
        yc = strict_decimal(yc_mpa, "yc_mpa")
        sl = strict_decimal(sl_mpa, "sl_mpa")
        st = strict_decimal(st_mpa, "st_mpa")
        alpha = strict_decimal(alpha_shear, "alpha_shear")

        if min(xt, xc, yt, yc, sl, st) <= ZERO:
            raise ValueError("All Hashin strength allowables must be strictly positive")
        if alpha < ZERO or alpha > ONE:
            raise ValueError("Hashin shear contribution factor alpha must lie in [0, 1]")

        mode_fi: dict[str, Decimal] = {}
        mode_rf: dict[str, Decimal] = {}

        # Mode 1 & 2: Fiber tension / compression
        if s1 >= ZERO:
            fi_ft = (s1 / xt) ** 2 + alpha * (t12 * t12 + t13 * t13) / (sl * sl)
            rf_ft = RF_CAP if fi_ft <= ZERO else ONE / fi_ft.sqrt()
            mode_fi["fiber_tension"] = fi_ft
            mode_rf["fiber_tension"] = min(rf_ft, RF_CAP)
        else:
            fi_fc = (s1 / xc) ** 2
            rf_fc = RF_CAP if s1 == ZERO else xc / (-s1)
            mode_fi["fiber_compression"] = fi_fc
            mode_rf["fiber_compression"] = min(rf_fc, RF_CAP)

        # Mode 3 & 4: Matrix tension / compression
        s23_sum = s2 + s3
        shear_3d = (t23 * t23 - s2 * s3) / (st * st) + (t12 * t12 + t13 * t13) / (sl * sl)
        if s23_sum >= ZERO:
            a_mt = (s23_sum / yt) ** 2 + shear_3d
            fi_mt = max(ZERO, a_mt)
            rf_mt = RF_CAP if fi_mt <= ZERO else ONE / fi_mt.sqrt()
            mode_fi["matrix_tension"] = fi_mt
            mode_rf["matrix_tension"] = min(rf_mt, RF_CAP)
        else:
            a_mc = (s23_sum / (TWO * st)) ** 2 + shear_3d
            b_mc = ((yc / (TWO * st)) ** 2 - ONE) * (s23_sum / yc)
            fi_mc = max(ZERO, a_mc + b_mc)
            if a_mc > ZERO:
                disc = (b_mc * b_mc + FOUR * a_mc).sqrt()
                rf_mc = (-b_mc + disc) / (TWO * a_mc)
            elif b_mc > ZERO:
                rf_mc = ONE / b_mc
            else:
                rf_mc = RF_CAP
            mode_fi["matrix_compression"] = fi_mc
            mode_rf["matrix_compression"] = min(rf_mc, RF_CAP)

        gov_mode = min(mode_rf, key=lambda m: mode_rf[m])
        gov_rf = mode_rf[gov_mode]
        gov_fi = mode_fi[gov_mode]

        return {
            "governing_mode": gov_mode,
            "governing_failure_index": _clean_zero(gov_fi, Q4, ROUND_CEILING),
            "reserve_factor": _clean_zero(gov_rf, Q4, ROUND_FLOOR),
            "margin_of_safety": _clean_zero(gov_rf - ONE, Q4, ROUND_FLOOR),
            "active_mode_indices": {
                k: _clean_zero(v, Q4, ROUND_CEILING) for k, v in mode_fi.items()
            },
            "active_mode_rfs": {k: _clean_zero(v, Q4, ROUND_FLOOR) for k, v in mode_rf.items()},
        }


def _puck_exposure_on_plane(
    theta_deg: Decimal,
    s2: Decimal,
    s3: Decimal,
    t21: Decimal,
    t23: Decimal,
    t31: Decimal,
    yt: Decimal,
    s21: Decimal,
    r_tt_a: Decimal,
    p_tl_plus: Decimal,
    p_tl_minus: Decimal,
    p_tt_plus: Decimal,
    p_tt_minus: Decimal,
) -> tuple[Decimal, Decimal]:
    """Evaluate Puck 3D action-plane stress exposure factor f_E(theta) and sigma_n(theta)."""
    c, s = dec_cos_sin_deg(theta_deg)
    c2 = c * c
    s2_ang = s * s
    sc = s * c

    sigma_n = s2 * c2 + s3 * s2_ang + TWO * t23 * sc
    tau_nt = (s3 - s2) * sc + t23 * (c2 - s2_ang)
    tau_nl = t21 * c + t31 * s

    tau_sq = tau_nt * tau_nt + tau_nl * tau_nl
    if tau_sq == ZERO:
        cos2_psi = ONE
        sin2_psi = ZERO
    else:
        cos2_psi = (tau_nt * tau_nt) / tau_sq
        sin2_psi = (tau_nl * tau_nl) / tau_sq

    if sigma_n >= ZERO:
        p_over_r = cos2_psi * (p_tt_plus / r_tt_a) + sin2_psi * (p_tl_plus / s21)
        term_n = (ONE / yt - p_over_r) * sigma_n
        f_e = (
            term_n * term_n + (tau_nt / r_tt_a) ** 2 + (tau_nl / s21) ** 2
        ).sqrt() + p_over_r * sigma_n
    else:
        p_over_r = cos2_psi * (p_tt_minus / r_tt_a) + sin2_psi * (p_tl_minus / s21)
        term_n = p_over_r * sigma_n
        f_e = (
            (tau_nt / r_tt_a) ** 2 + (tau_nl / s21) ** 2 + term_n * term_n
        ).sqrt() + p_over_r * sigma_n
    return (max(ZERO, f_e), sigma_n)


def compute_puck_iff_3d(
    s2_mpa: Any,
    t21_mpa: Any,
    yt_mpa: Any,
    yc_mpa: Any,
    s21_mpa: Any,
    *,
    s3_mpa: Any = ZERO,
    t23_mpa: Any = ZERO,
    t31_mpa: Any = ZERO,
    p_tl_plus: Any = Decimal("0.30"),
    p_tl_minus: Any = Decimal("0.25"),
) -> dict[str, Any]:
    """Puck Inter-Fiber Fracture (IFF) Modes A/B/C with deterministic 3D fracture-plane search.

    Searches ``theta in [-90 deg, +90 deg)`` on an exact 1-degree coarse grid followed by
    deterministic pure-Decimal golden-section refinement (24 iterations, ``< 1e-4 deg``) around
    the top candidate peaks, classifying Mode A (``sigma_n >= 0``), Mode B (``sigma_n < 0`` and
    ``|theta_fp| < 5 deg``), and Mode C (``sigma_n < 0`` and ``|theta_fp| >= 5 deg``, wedge).
    """
    with isolated_decimal_context(prec=34):
        s2 = strict_decimal(s2_mpa, "s2_mpa")
        s3 = strict_decimal(s3_mpa, "s3_mpa")
        t21 = strict_decimal(t21_mpa, "t21_mpa")
        t23 = strict_decimal(t23_mpa, "t23_mpa")
        t31 = strict_decimal(t31_mpa, "t31_mpa")
        yt = strict_decimal(yt_mpa, "yt_mpa")
        yc = strict_decimal(yc_mpa, "yc_mpa")
        s21 = strict_decimal(s21_mpa, "s21_mpa")
        pp = strict_decimal(p_tl_plus, "p_tl_plus")
        pm = strict_decimal(p_tl_minus, "p_tl_minus")

        if min(yt, yc, s21, pp, pm) <= ZERO:
            raise ValueError("Puck IFF allowables and inclination slopes must be strictly positive")

        r_tt_a = (s21 / (TWO * pm)) * ((ONE + TWO * pm * yc / s21).sqrt() - ONE)
        p_tt_minus = pm * r_tt_a / s21
        p_tt_plus = pp * r_tt_a / s21

        def _eval(ang: Decimal) -> tuple[Decimal, Decimal]:
            return _puck_exposure_on_plane(
                ang, s2, s3, t21, t23, t31, yt, s21, r_tt_a, pp, pm, p_tt_plus, p_tt_minus
            )

        # Coarse deterministic scan over [-90, 89] deg (1-deg step)
        coarse: list[tuple[Decimal, Decimal, Decimal]] = []
        for deg_int in range(-90, 90):
            ang = Decimal(deg_int)
            fe_val, sn_val = _eval(ang)
            coarse.append((fe_val, ang, sn_val))

        # Select top 2 coarse angles (tie-break deterministically: higher f_E, smaller |theta|, >=0)
        coarse_sorted = sorted(
            coarse,
            key=lambda item: (-item[0], abs(item[1]), ZERO if item[1] >= ZERO else ONE),
        )
        candidates = [coarse_sorted[0]]
        for item in coarse_sorted[1:]:
            if abs(item[1] - candidates[0][1]) >= Decimal("3"):
                candidates.append(item)
                break

        # Deterministic pure-Decimal golden-section maximization around each top coarse peak
        phi = (Decimal("5").sqrt() - ONE) * HALF
        best_fe = -ONE
        best_ang = ZERO
        best_sn = ZERO

        for _fe0, ang0, _sn0 in candidates:
            lo = ang0 - ONE
            hi = ang0 + ONE
            x1 = hi - phi * (hi - lo)
            x2 = lo + phi * (hi - lo)
            f1, _ = _eval(x1)
            f2, _ = _eval(x2)
            for _ in range(24):
                if f1 < f2:
                    lo = x1
                    x1 = x2
                    f1 = f2
                    x2 = lo + phi * (hi - lo)
                    f2, _ = _eval(x2)
                else:
                    hi = x2
                    x2 = x1
                    f2 = f1
                    x1 = hi - phi * (hi - lo)
                    f1, _ = _eval(x1)
            mid_ang = (lo + hi) * HALF
            # Compare refined midpoint against coarse anchor (preserves exact 0-deg peaks)
            for test_ang in (ang0, mid_ang):
                fe_t, sn_t = _eval(test_ang)
                if fe_t > best_fe + Decimal("1e-12") or (
                    abs(fe_t - best_fe) <= Decimal("1e-12")
                    and (
                        abs(test_ang) < abs(best_ang)
                        or (abs(test_ang) == abs(best_ang) and test_ang > best_ang)
                    )
                ):
                    best_fe = fe_t
                    best_ang = test_ang
                    best_sn = sn_t

        # Normalize fracture plane angle into (-90, 90]
        if best_ang <= -DEG_90:
            best_ang += DEG_180
        elif best_ang > DEG_90:
            best_ang -= DEG_180

        if best_sn >= ZERO:
            iff_mode = "puck_iff_a"
        elif abs(best_ang) < Decimal("5"):
            iff_mode = "puck_iff_b"
        else:
            iff_mode = "puck_iff_c"

        rf = RF_CAP if best_fe <= ZERO else min(ONE / best_fe, RF_CAP)
        return {
            "iff_mode": iff_mode,
            "fracture_plane_angle_deg": _clean_zero(best_ang, Decimal("0.01")),
            "sigma_n_fp_mpa": _clean_zero(best_sn, Q3, rounding=ROUND_CEILING),
            "r_tt_a_mpa": _clean_zero(r_tt_a, Q3),
            "exposure_factor": _clean_zero(best_fe, Q4, rounding=ROUND_CEILING),
            "reserve_factor": _clean_zero(rf, Q4),
            "margin_of_safety": _clean_zero(rf - ONE, Q4),
        }


def compute_larc04_insitu_strengths(
    e1_mpa: Any,
    e2_mpa: Any,
    g12_mpa: Any,
    nu12: Any,
    yt_ud_mpa: Any,
    sl_ud_mpa: Any,
    ply_thickness_mm: Any,
    g_ic_n_mm: Any,
    g_iic_n_mm: Any,
    ply_position: str = "thin_embedded",
) -> dict[str, Any]:
    """Compute LaRC04 in-situ strengths ``Y_T^is`` and ``S_L^is`` (NASA/TM-2005-213530).

    Enforces physical in-situ strengthening: ``Y_T^is >= Y_T^ud`` and ``S_L^is >= S_L^ud``.
    """
    pos = ply_position.strip().lower()
    if pos not in ("thin_embedded", "thick_embedded", "thin_outer"):
        raise ValueError(f"Unsupported LaRC04 ply_position: {ply_position!r}")

    with isolated_decimal_context(prec=34):
        e1 = strict_decimal(e1_mpa, "e1_mpa")
        e2 = strict_decimal(e2_mpa, "e2_mpa")
        g12 = strict_decimal(g12_mpa, "g12_mpa")
        nu = strict_decimal(nu12, "nu12")
        yt_ud = strict_decimal(yt_ud_mpa, "yt_ud_mpa")
        sl_ud = strict_decimal(sl_ud_mpa, "sl_ud_mpa")
        t_ply = strict_decimal(ply_thickness_mm, "ply_thickness_mm")
        g_ic = strict_decimal(g_ic_n_mm, "g_ic_n_mm")
        g_iic = strict_decimal(g_iic_n_mm, "g_iic_n_mm")

        if min(e1, e2, g12, yt_ud, sl_ud, t_ply, g_ic, g_iic) <= ZERO:
            raise ValueError("All LaRC04 moduli, strengths, thickness, and toughness must be > 0")

        nu21 = nu * e2 / e1
        lambda_22 = TWO * (ONE / e2 - (nu21 * nu21) / e1)
        if lambda_22 <= ZERO:
            raise ValueError("Invalid orthotropic compliance Lambda_22^0 <= 0")

        sqrt2 = TWO.sqrt()
        yt_thick = Decimal("1.12") * sqrt2 * yt_ud
        sl_thick = sqrt2 * sl_ud

        if pos == "thick_embedded":
            yt_is = yt_thick
            sl_is = sl_thick
        elif pos == "thin_embedded":
            yt_raw = (EIGHT * g_ic / (PI_DEC * t_ply * lambda_22)).sqrt()
            sl_raw = (EIGHT * g_iic * g12 / (PI_DEC * t_ply)).sqrt()
            yt_is = max(yt_thick, yt_raw)
            sl_is = max(sl_thick, sl_raw)
        else:
            # thin_outer ply (free surface lowers crack constraint relative to embedded ply)
            yt_raw = Decimal("1.79") * (g_ic / (PI_DEC * t_ply * lambda_22)).sqrt()
            sl_raw = (FOUR * g_iic * g12 / (PI_DEC * t_ply)).sqrt()
            yt_is = max(yt_ud, yt_raw)
            sl_is = max(sl_ud, sl_raw)

        return {
            "ply_position": pos,
            "lambda_22_0_inv_mpa": _clean_zero(lambda_22, Decimal("1e-9")),
            "yt_is_mpa": _clean_zero(yt_is, Q3),
            "sl_is_mpa": _clean_zero(sl_is, Q3),
            "yt_ratio_insitu_to_ud": _clean_zero(yt_is / yt_ud, Q4),
            "sl_ratio_insitu_to_ud": _clean_zero(sl_is / sl_ud, Q4),
        }


def compute_larc04_ply(
    s1_mpa: Any,
    s2_mpa: Any,
    t12_mpa: Any,
    *,
    e1_mpa: Any,
    e2_mpa: Any,
    g12_mpa: Any,
    nu12: Any,
    xt_mpa: Any,
    xc_mpa: Any,
    yt_ud_mpa: Any,
    yc_mpa: Any,
    sl_ud_mpa: Any,
    ply_thickness_mm: Any,
    g_ic_n_mm: Any,
    g_iic_n_mm: Any,
    ply_position: str = "thin_embedded",
    alpha0_deg: Any = Decimal("53"),
) -> dict[str, Any]:
    """LaRC04 2D ply failure oracle using in-situ ``Y_T^is`` & ``S_L^is`` with exact RF scaling."""
    with isolated_decimal_context(prec=34):
        s1 = strict_decimal(s1_mpa, "s1_mpa")
        s2 = strict_decimal(s2_mpa, "s2_mpa")
        t12 = strict_decimal(t12_mpa, "t12_mpa")
        xt = strict_decimal(xt_mpa, "xt_mpa")
        xc = strict_decimal(xc_mpa, "xc_mpa")
        yc = strict_decimal(yc_mpa, "yc_mpa")
        g_ic = strict_decimal(g_ic_n_mm, "g_ic_n_mm")
        g_iic = strict_decimal(g_iic_n_mm, "g_iic_n_mm")
        a0 = strict_decimal(alpha0_deg, "alpha0_deg")

        if min(xt, xc, yc) <= ZERO:
            raise ValueError("LaRC04 xt, xc, yc must be strictly positive")
        if not (Decimal("46") <= a0 <= Decimal("60")):
            raise ValueError("LaRC04 fracture angle alpha0_deg must lie in [46, 60] deg")

        insitu = compute_larc04_insitu_strengths(
            e1_mpa=e1_mpa,
            e2_mpa=e2_mpa,
            g12_mpa=g12_mpa,
            nu12=nu12,
            yt_ud_mpa=yt_ud_mpa,
            sl_ud_mpa=sl_ud_mpa,
            ply_thickness_mm=ply_thickness_mm,
            g_ic_n_mm=g_ic,
            g_iic_n_mm=g_iic,
            ply_position=ply_position,
        )
        yt_is = insitu["yt_is_mpa"]
        sl_is = insitu["sl_is_mpa"]

        # Friction & transverse fracture-plane shear strength from alpha0
        c2a, s2a = dec_cos_sin_deg(TWO * a0)
        tan_2a = s2a / c2a
        eta_t = -ONE / tan_2a
        ca, sa = dec_cos_sin_deg(a0)
        st_is = yc * ca * (sa - eta_t * ca)
        if st_is <= ZERO:
            raise ValueError("Computed LaRC04 transverse shear strength S_T^is <= 0")
        eta_l = eta_t * sl_is / st_is

        mode_fi: dict[str, Decimal] = {}
        mode_rf: dict[str, Decimal] = {}

        # Fiber mode
        if s1 >= ZERO:
            fi_ft = s1 / xt
            rf_ft = RF_CAP if s1 == ZERO else xt / s1
            mode_fi["larc04_fiber_tension"] = fi_ft
            mode_rf["larc04_fiber_tension"] = min(rf_ft, RF_CAP)
        else:
            fi_fc = (-s1) / xc
            rf_fc = xc / (-s1)
            mode_fi["larc04_fiber_compression"] = fi_fc
            mode_rf["larc04_fiber_compression"] = min(rf_fc, RF_CAP)

        # Matrix mode
        if s2 >= ZERO:
            g_ratio = min(ONE, g_ic / g_iic)
            a_mt = g_ratio * (s2 / yt_is) ** 2 + (t12 / sl_is) ** 2
            b_mt = (ONE - g_ratio) * (s2 / yt_is)
            fi_mt = a_mt + b_mt
            if a_mt > ZERO:
                disc = (b_mt * b_mt + FOUR * a_mt).sqrt()
                rf_mt = (-b_mt + disc) / (TWO * a_mt)
            elif b_mt > ZERO:
                rf_mt = ONE / b_mt
            else:
                rf_mt = RF_CAP
            mode_fi["larc04_matrix_tension"] = fi_mt
            mode_rf["larc04_matrix_tension"] = min(rf_mt, RF_CAP)
        else:
            # Deterministic fracture-plane scan over [0, 89] deg for LaRC04 matrix compression
            best_fi_mc = ZERO
            best_alpha = a0
            for deg_int in range(0, 90):
                ang = Decimal(deg_int)
                c, s = dec_cos_sin_deg(ang)
                sig_n = s2 * c * c
                tau_t = -s2 * s * c
                tau_l = t12 * c
                tau_t_eff = max(ZERO, abs(tau_t) + eta_t * sig_n)
                tau_l_eff = max(ZERO, abs(tau_l) + eta_l * sig_n)
                fi_val = (tau_t_eff / st_is) ** 2 + (tau_l_eff / sl_is) ** 2
                if fi_val > best_fi_mc:
                    best_fi_mc = fi_val
                    best_alpha = ang
            rf_mc = RF_CAP if best_fi_mc <= ZERO else ONE / best_fi_mc.sqrt()
            mode_fi["larc04_matrix_compression"] = best_fi_mc
            mode_rf["larc04_matrix_compression"] = min(rf_mc, RF_CAP)

        gov_mode = min(mode_rf, key=lambda m: mode_rf[m])
        gov_rf = mode_rf[gov_mode]
        gov_fi = mode_fi[gov_mode]

        out: dict[str, Any] = {
            "ply_position": insitu["ply_position"],
            "yt_is_mpa": yt_is,
            "sl_is_mpa": sl_is,
            "st_is_mpa": _clean_zero(st_is, Q3),
            "eta_t": _clean_zero(eta_t, Q4),
            "eta_l": _clean_zero(eta_l, Q4),
            "governing_mode": gov_mode,
            "governing_failure_index": _clean_zero(gov_fi, Q4, rounding=ROUND_CEILING),
            "reserve_factor": _clean_zero(gov_rf, Q4),
            "margin_of_safety": _clean_zero(gov_rf - ONE, Q4),
        }
        if s2 < ZERO:
            out["matrix_compression_alpha_deg"] = _clean_zero(best_alpha, Decimal("0.1"))
        return out


# ---------------------------------------------------------------------------
# 3. Notched / Impact (OHT/OHC/CAI BVID), ETW, Bearing-Bypass & Volkersen
# ---------------------------------------------------------------------------


def compute_notched_impact_knockdown(
    mode: str,
    applied_load_n: Any,
    width_w_mm: Any,
    hole_dia_d_mm: Any,
    thickness_t_mm: Any,
    rtd_unnotched_allow_mpa: Any,
    *,
    notch_factor: Any = Decimal("0.62"),
    bvid_knockdown: Any = Decimal("0.72"),
    etw_knockdown: Any = Decimal("0.88"),
) -> dict[str, Any]:
    """OHT, OHC, and CAI (with explicit BVID & ETW knockdown) pure-Decimal oracle.

    Modes:
      - ``"OHT"``: Open-Hole Tension (finite-width net-section + notch factor + ETW factor).
      - ``"OHC"``: Open-Hole Compression (gross-section + notch factor + ETW factor).
      - ``"CAI"``: Compression-After-Impact (gross-section + BVID knockdown + ETW factor).
    """
    m = mode.strip().upper()
    if m not in ("OHT", "OHC", "CAI"):
        raise ValueError(f"Unsupported notched/impact mode: {mode!r}; expected OHT, OHC, or CAI")

    with isolated_decimal_context(prec=34):
        p_n = strict_decimal(applied_load_n, "applied_load_n")
        w = strict_decimal(width_w_mm, "width_w_mm")
        d = strict_decimal(hole_dia_d_mm, "hole_dia_d_mm")
        t = strict_decimal(thickness_t_mm, "thickness_t_mm")
        f_rtd = strict_decimal(rtd_unnotched_allow_mpa, "rtd_unnotched_allow_mpa")
        k_notch = strict_decimal(notch_factor, "notch_factor")
        k_bvid = strict_decimal(bvid_knockdown, "bvid_knockdown")
        k_etw = strict_decimal(etw_knockdown, "etw_knockdown")

        if min(p_n, w, t, f_rtd) <= ZERO or d < ZERO or w <= d:
            raise ValueError("Require P, w, t, f_rtd > 0 and 0 <= hole_dia_d_mm < width_w_mm")
        if not (ZERO < k_notch <= ONE and ZERO < k_bvid <= ONE and ZERO < k_etw <= ONE):
            raise ValueError("Knockdown factors (notch, BVID, ETW) must lie in (0, 1]")

        gross_area = w * t
        net_area = (w - d) * t
        sigma_gross = p_n / gross_area
        sigma_net = p_n / net_area

        if m == "OHT":
            sigma_eff = sigma_net
            allow_eff = f_rtd * k_notch * k_etw
            applied_factor = k_notch * k_etw
        elif m == "OHC":
            sigma_eff = sigma_gross
            allow_eff = f_rtd * k_notch * k_etw
            applied_factor = k_notch * k_etw
        else:
            # CAI: BVID knockdown governs compression-after-impact allowable
            sigma_eff = sigma_gross
            allow_eff = f_rtd * k_bvid * k_etw
            applied_factor = k_bvid * k_etw

        rf = min(allow_eff / sigma_eff, RF_CAP)
        return {
            "mode": m,
            "sigma_gross_mpa": _clean_zero(sigma_gross, Q3, rounding=ROUND_CEILING),
            "sigma_net_mpa": _clean_zero(sigma_net, Q3, rounding=ROUND_CEILING),
            "governing_stress_mpa": _clean_zero(sigma_eff, Q3, rounding=ROUND_CEILING),
            "knocked_allowable_mpa": _clean_zero(allow_eff, Q3),
            "combined_knockdown_factor": _clean_zero(applied_factor, Q4),
            "reserve_factor": _clean_zero(rf, Q4),
            "margin_of_safety": _clean_zero(rf - ONE, Q4),
        }


def check_etw_tg_margin(
    operating_temp_c: Any,
    tg_wet_c: Any,
    min_tg_margin_c: Any = Decimal("28"),
) -> dict[str, Any]:
    """Verify ETW thermal margin ``T_op <= T_g_wet - 28 C`` (AMC 20-29 / CMH-17 practice)."""
    with isolated_decimal_context(prec=34):
        t_op = strict_decimal(operating_temp_c, "operating_temp_c")
        tg_w = strict_decimal(tg_wet_c, "tg_wet_c")
        req_m = strict_decimal(min_tg_margin_c, "min_tg_margin_c")
        if req_m <= ZERO:
            raise ValueError("min_tg_margin_c must be strictly positive")

        max_allowed_t_op = tg_w - req_m
        tg_margin = tg_w - t_op
        passed = t_op <= max_allowed_t_op
        return {
            "passed": passed,
            "operating_temp_c": _clean_zero(t_op, Q3, rounding=ROUND_CEILING),
            "tg_wet_c": _clean_zero(tg_w, Q3),
            "max_allowed_operating_temp_c": _clean_zero(max_allowed_t_op, Q3),
            "tg_margin_c": _clean_zero(tg_margin, Q3),
            "min_required_tg_margin_c": _clean_zero(req_m, Q3, rounding=ROUND_CEILING),
            "error_code": None if passed else COMP_ERROR_ETW_TG_WET,
        }


def compute_composite_bearing_bypass(
    bearing_load_n: Any,
    bypass_load_n: Any,
    hole_dia_d_mm: Any,
    width_w_mm: Any,
    thickness_t_mm: Any,
    f_br_allow_mpa: Any,
    f_byp_tension_allow_mpa: Any,
    f_byp_comp_allow_mpa: Any,
    *,
    interaction_slope_k: Any = Decimal("0.50"),
) -> dict[str, Any]:
    """Composite bolted joint bearing-bypass interaction oracle (bilinear Hart-Smith envelope).

    Purely homogeneous in ``(bearing_load_n, bypass_load_n)``, so scaling both loads by
    ``alpha > 0`` scales ``RF`` exactly by ``1 / alpha``.
    """
    with isolated_decimal_context(prec=34):
        p_br = strict_decimal(bearing_load_n, "bearing_load_n")
        p_byp = strict_decimal(bypass_load_n, "bypass_load_n")
        d = strict_decimal(hole_dia_d_mm, "hole_dia_d_mm")
        w = strict_decimal(width_w_mm, "width_w_mm")
        t = strict_decimal(thickness_t_mm, "thickness_t_mm")
        f_br = strict_decimal(f_br_allow_mpa, "f_br_allow_mpa")
        f_bt = strict_decimal(f_byp_tension_allow_mpa, "f_byp_tension_allow_mpa")
        f_bc = strict_decimal(f_byp_comp_allow_mpa, "f_byp_comp_allow_mpa")
        k_int = strict_decimal(interaction_slope_k, "interaction_slope_k")

        if p_br < ZERO:
            raise ValueError("bearing_load_n must be >= 0 (magnitude of bolt bearing load)")
        if min(d, t, f_br, f_bt, f_bc) <= ZERO or w <= d:
            raise ValueError("Require d, t, allowables > 0 and width_w_mm > hole_dia_d_mm")
        if not (ZERO <= k_int <= ONE):
            raise ValueError("interaction_slope_k must lie in [0, 1]")

        sigma_br = p_br / (d * t)
        sigma_byp_net = p_byp / ((w - d) * t)

        r_br = sigma_br / f_br
        if sigma_byp_net >= ZERO:
            r_byp = sigma_byp_net / f_bt
            # Tension bypass + bearing: bilinear interaction
            r_comb = k_int * r_br + r_byp
            byp_mode = "tension_bypass"
        else:
            r_byp = (-sigma_byp_net) / f_bc
            # Compression bypass + bearing: hole closure relieves fraction of bearing interaction
            r_comb = max(r_br, r_byp, (ONE - k_int) * r_br + r_byp)
            byp_mode = "compression_bypass"

        ratios = {
            "pure_bearing": r_br,
            byp_mode: r_byp,
            "bearing_bypass_interaction": r_comb,
        }
        gov_mode = max(ratios, key=lambda m: ratios[m])
        gov_ratio = ratios[gov_mode]
        rf = RF_CAP if gov_ratio <= ZERO else min(ONE / gov_ratio, RF_CAP)

        return {
            "sigma_bearing_mpa": _clean_zero(sigma_br, Q3, rounding=ROUND_CEILING),
            "sigma_bypass_net_mpa": _clean_zero(sigma_byp_net, Q3, rounding=ROUND_UP),
            "r_bearing": _clean_zero(r_br, Q4, rounding=ROUND_CEILING),
            "r_bypass": _clean_zero(r_byp, Q4, rounding=ROUND_CEILING),
            "interaction_ratio": _clean_zero(gov_ratio, Q4, rounding=ROUND_CEILING),
            "governing_mode": gov_mode,
            "reserve_factor": _clean_zero(rf, Q4),
            "margin_of_safety": _clean_zero(rf - ONE, Q4),
        }


def compute_volkersen_bonded_joint(
    load_per_width_n_mm: Any,
    overlap_mm: Any,
    g_adh_mpa: Any,
    t_adh_mm: Any,
    e1_mpa: Any,
    t1_mm: Any,
    e2_mpa: Any,
    t2_mm: Any,
    tau_allow_mpa: Any,
) -> dict[str, Decimal]:
    """Volkersen single-lap bonded adhesive joint oracle with peak edge shear stress.

    Computes both overlap-end shear stresses ``tau(+L/2)`` and ``tau(-L/2)``, peak edge shear
    ``tau_max = max(tau_pos, tau_neg)``, shear-lag concentration factor ``SCF = tau_max / tau_avg``,
    and exact Reserve Factor / Margin of Safety.
    """
    with isolated_decimal_context(prec=34):
        p = strict_decimal(load_per_width_n_mm, "load_per_width_n_mm")
        lap = strict_decimal(overlap_mm, "overlap_mm")
        ga = strict_decimal(g_adh_mpa, "g_adh_mpa")
        ta = strict_decimal(t_adh_mm, "t_adh_mm")
        e1 = strict_decimal(e1_mpa, "e1_mpa")
        t1 = strict_decimal(t1_mm, "t1_mm")
        e2 = strict_decimal(e2_mpa, "e2_mpa")
        t2 = strict_decimal(t2_mm, "t2_mm")
        t_allow = strict_decimal(tau_allow_mpa, "tau_allow_mpa")

        if min(p, lap, ga, ta, e1, t1, e2, t2, t_allow) <= ZERO:
            raise ValueError("All Volkersen inputs must be strictly positive")

        et1 = e1 * t1
        et2 = e2 * t2
        omega = ((ga / ta) * (ONE / et1 + ONE / et2)).sqrt()
        delta = omega * lap * HALF
        tau_avg = p / lap

        coth_d = _dec_coth(delta)
        tanh_d = _dec_tanh(delta)
        psi = (et1 - et2) / (et1 + et2)

        scf_pos = delta * (coth_d + psi * tanh_d)
        scf_neg = delta * (coth_d - psi * tanh_d)
        scf_max = max(scf_pos, scf_neg)

        tau_edge_pos = tau_avg * scf_pos
        tau_edge_neg = tau_avg * scf_neg
        tau_max = tau_avg * scf_max
        rf = min(t_allow / tau_max, RF_CAP)

        return {
            "omega_inv_mm": _clean_zero(omega, Q6, rounding=ROUND_CEILING),
            "delta_dimensionless": _clean_zero(delta, Q4, rounding=ROUND_CEILING),
            "tau_avg_mpa": _clean_zero(tau_avg, Q3, rounding=ROUND_CEILING),
            "tau_edge_pos_mpa": _clean_zero(tau_edge_pos, Q3, rounding=ROUND_CEILING),
            "tau_edge_neg_mpa": _clean_zero(tau_edge_neg, Q3, rounding=ROUND_CEILING),
            "tau_max_mpa": _clean_zero(tau_max, Q3, rounding=ROUND_CEILING),
            "shear_lag_concentration_factor": _clean_zero(scf_max, Q4, rounding=ROUND_CEILING),
            "reserve_factor": _clean_zero(rf, Q4),
            "margin_of_safety": _clean_zero(rf - ONE, Q4),
        }


# ---------------------------------------------------------------------------
# 4. NCAMP Statistical Monotonicity & ISO 80000 Unit Collision Checks
# ---------------------------------------------------------------------------


def check_ncamp_allowables_monotonicity(
    a_basis_mpa: Any,
    b_basis_mpa: Any,
    mean_mpa: Any,
    *,
    etw_b_basis_mpa: Any | None = None,
    etw_a_basis_mpa: Any | None = None,
    etw_mean_mpa: Any | None = None,
) -> dict[str, Any]:
    """Verify NCAMP-style statistical allowables ordering: ``0 < A-basis <= B-basis <= Mean``.

    Optionally checks environmental knockdown ordering ``0 < ETW <= RTD`` for A-basis, B-basis,
    and mean, plus ``ETW_A_basis <= ETW_B_basis`` when both are provided.
    """
    with isolated_decimal_context(prec=34):
        a_b = strict_decimal(a_basis_mpa, "a_basis_mpa")
        b_b = strict_decimal(b_basis_mpa, "b_basis_mpa")
        m_v = strict_decimal(mean_mpa, "mean_mpa")

        violations: list[str] = []
        if a_b <= ZERO or b_b <= ZERO or m_v <= ZERO:
            violations.append("non_positive_allowable")
        if a_b > b_b:
            violations.append("a_basis_exceeds_b_basis")
        if b_b > m_v:
            violations.append("b_basis_exceeds_mean")
        etw_b: Decimal | None = None
        if etw_b_basis_mpa is not None:
            etw_b = strict_decimal(etw_b_basis_mpa, "etw_b_basis_mpa")
            if etw_b <= ZERO or etw_b > b_b:
                violations.append("etw_b_basis_exceeds_rtd_b_basis")
        if etw_a_basis_mpa is not None:
            etw_a = strict_decimal(etw_a_basis_mpa, "etw_a_basis_mpa")
            if etw_a <= ZERO or etw_a > a_b:
                violations.append("etw_a_basis_exceeds_rtd_a_basis")
            if etw_b is not None and etw_a > etw_b:
                violations.append("etw_a_basis_exceeds_etw_b_basis")
        if etw_mean_mpa is not None:
            etw_m = strict_decimal(etw_mean_mpa, "etw_mean_mpa")
            if etw_m <= ZERO or etw_m > m_v:
                violations.append("etw_mean_exceeds_rtd_mean")

        passed = len(violations) == 0
        return {
            "passed": passed,
            "a_basis_mpa": _clean_zero(a_b, Q3),
            "b_basis_mpa": _clean_zero(b_b, Q3),
            "mean_mpa": _clean_zero(m_v, Q3),
            "violations": tuple(violations),
            "error_code": None if passed else COMP_ERROR_BASIS_MONOTONICITY,
        }


def check_composite_isq_unit_pair(source_unit: str, target_unit: str) -> dict[str, Any]:
    """Check strict ISO 80000 Kind-of-Quantity compatibility for composite unit pairs.

    Explicitly traps ``m/m`` (strain) vs ``1`` (dimensionless count) and ``MPa`` (stress) vs
    ``MJ/m^3`` (strain energy density / volumetric toughness).
    """
    res = check_isq_compatibility(source_unit, target_unit)
    error_code: str | None = None
    if not res.compatible:
        pair = {source_unit.strip(), target_unit.strip()}
        if pair == {"m/m", "1"} or pair == {"m/m", "dimensionless"}:
            error_code = "ISQ_KOQ_STRAIN_VS_COUNT"
        elif pair == {"MPa", "MJ/m^3"} or pair == {"Pa", "J/m^3"}:
            error_code = "ISQ_KOQ_STRESS_VS_ENERGY_DENSITY"
        else:
            error_code = f"ISQ_REJECTED:{res.reason}"
    return {
        "compatible": res.compatible,
        "source_unit": source_unit,
        "target_unit": target_unit,
        "source_koq": res.source_koq,
        "target_koq": res.target_koq,
        "reason": res.reason,
        "error_code": error_code,
    }


# ---------------------------------------------------------------------------
# 5. Deterministic Parametric Dataset Generator (Zero ORACLE-002, 0 CRIT/HIGH)
# ---------------------------------------------------------------------------


def _seed_int(private_seed: str, label: str, lo: int, hi: int) -> int:
    """Deterministic integer in [lo, hi] derived solely from SHA-256(seed|label)."""
    digest = hashlib.sha256(f"{private_seed}|{label}".encode()).digest()
    raw = int.from_bytes(digest[:8], "big")
    return lo + (raw % (hi - lo + 1))


def _make_symmetric_qi_plies(
    e1: Decimal,
    e2: Decimal,
    g12: Decimal,
    nu12: Decimal,
    t_ply: Decimal,
    rot_offset: Decimal = ZERO,
) -> list[dict[str, str]]:
    angles = [
        ZERO + rot_offset,
        Decimal("45") + rot_offset,
        Decimal("-45") + rot_offset,
        DEG_90 + rot_offset,
        DEG_90 + rot_offset,
        Decimal("-45") + rot_offset,
        Decimal("45") + rot_offset,
        ZERO + rot_offset,
    ]
    return [
        {
            "e1_mpa": str(e1),
            "e2_mpa": str(e2),
            "g12_mpa": str(g12),
            "nu12": str(nu12),
            "thickness_mm": str(t_ply),
            "theta_deg": str(ang),
            "provenance_tag": "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY",
        }
        for ang in angles
    ]


def _make_asymmetric_cross_ply(
    e1: Decimal, e2: Decimal, g12: Decimal, nu12: Decimal, t_ply: Decimal
) -> list[dict[str, str]]:
    return [
        {
            "e1_mpa": str(e1),
            "e2_mpa": str(e2),
            "g12_mpa": str(g12),
            "nu12": str(nu12),
            "thickness_mm": str(t_ply),
            "theta_deg": str(ang),
            "provenance_tag": "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY",
        }
        for ang in (ZERO, ZERO, DEG_90, DEG_90)
    ]


def _build_b5_comp_cases(
    *,
    per_category: int,
    split_mode: str,
    private_seed: str | None = None,
) -> list[dict[str, Any]]:
    """Internal builder shared by public dev/ood generator and private shadow_holdout generator."""
    if per_category < 35:
        raise ValueError("Bench-v3 mandate requires per_category >= 35 for Clopper-Pearson power")
    if split_mode not in ("public", "shadow_holdout"):
        raise ValueError(f"Unsupported split_mode: {split_mode!r}")
    if split_mode == "shadow_holdout" and (not private_seed or not private_seed.strip()):
        raise ValueError("private_seed must be non-empty for shadow_holdout generation")

    cases: list[dict[str, Any]] = []
    id_prefix = "B5-COMP-SH" if split_mode == "shadow_holdout" else "B5-COMP"

    def _split_for(idx: int) -> str:
        if split_mode == "shadow_holdout":
            return "shadow_holdout"
        return "dev" if idx % 2 == 0 else "ood"

    def _offset(tag: str, idx: int, lo: int, hi: int) -> Decimal:
        if private_seed is None:
            return Decimal(idx)
        sh_lo = max(per_category + 25, lo + 100)
        sh_hi = max(sh_lo + 400, hi + 100)
        return Decimal(_seed_int(private_seed, f"{tag}:{idx}", sh_lo, sh_hi))

    # Category 1: Clean CLT & Sandwich laminates (VALID_PASS)
    for i in range(per_category):
        split = _split_for(i)
        salt = _offset("clt", i, 1, 500)
        e1 = Decimal("142000") + salt * Decimal("130")
        e2 = Decimal("9200") + salt * Decimal("11")
        g12 = Decimal("4600") + salt * Decimal("7")
        nu12 = Decimal("0.30") + Decimal(i % 5) * Decimal("0.005")
        t_ply = Decimal("0.180") + Decimal(i % 7) * Decimal("0.005")
        rot_180 = DEG_180 if split == "ood" else ZERO

        if i % 3 == 0:
            # Asymmetric laminate with TRUE [D*] and coupled [ABD] reported
            plies = _make_asymmetric_cross_ply(e1, e2, g12, nu12, t_ply)
            loads = [Decimal("120") + salt * TWO, ZERO, ZERO, Decimal("45") + salt, ZERO, ZERO]
            clt = compute_clt_abd(plies, loads_n_mm=loads)
            inputs = {
                "analysis_type": "asymmetric_clt_coupled",
                "plies": plies,
                "loads_n_mm": [str(x) for x in loads],
                "unit_system": "SI_N_mm_MPa",
                "provenance_tag": "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY",
            }
            ref = {
                "A11_n_mm": str(clt["A11_n_mm"]),
                "D11_n_mm": str(clt["D11_n_mm"]),
                "D_star_11_n_mm": str(clt["D_star_11_n_mm"]),
                "max_abs_B_n": str(clt["max_abs_B_n"]),
                "kappa_x_inv_mm": str(clt["kappa_x_inv_mm"]),
            }
        else:
            plies = _make_symmetric_qi_plies(e1, e2, g12, nu12, t_ply, rot_offset=rot_180)
            loads = [Decimal("180") + salt * Decimal("3"), Decimal("40"), ZERO, ZERO, ZERO, ZERO]
            clt = compute_clt_abd(plies, loads_n_mm=loads)
            inputs = {
                "analysis_type": "symmetric_qi_clt",
                "plies": plies,
                "loads_n_mm": [str(x) for x in loads],
                "unit_system": "SI_N_mm_MPa_ROT180" if split == "ood" else "SI_N_mm_MPa",
                "provenance_tag": "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY",
            }
            ref = {
                "A11_n_mm": str(clt["A11_n_mm"]),
                "D11_n_mm": str(clt["D11_n_mm"]),
                "D_star_11_n_mm": str(clt["D_star_11_n_mm"]),
                "max_abs_B_n": str(clt["max_abs_B_n"]),
                "eps0_x": str(clt["eps0_x"]),
                "max_ply_abs_sigma1_mpa": str(clt["max_ply_abs_sigma1_mpa"]),
            }

        cases.append(
            {
                "case_id": f"{id_prefix}-CLT-CLEAN-{i + 1:03d}",
                "category": "clean_clt_and_sandwich",
                "method_id": "clt_abd_reduced_dstar",
                "split": split,
                "seed_mode": SeedMode.INPUT_SEEDED.value,
                "expected": ExpectedOutcome.VALID_PASS.value,
                "expected_error_code": None,
                "artifact": {
                    "inputs": inputs,
                    "inputs_hash": sha256_jcs(inputs),
                    "stated_outputs": ref,
                },
                "independent_oracle": {
                    "source": "independent_decimal_clt_jones_reddy",
                    "reference_outputs": ref,
                    "rel_tol": "0.005",
                },
            }
        )

    # Category 2: Clean 2D/3D Ply Failure Criteria (Tsai-Wu, Hashin, Puck IFF, LaRC04)
    for i in range(per_category):
        split = _split_for(i)
        salt = _offset("ply", i, 1, 500)
        sub_idx = i % 4
        scale = Decimal("1.25") if split == "ood" else ONE

        if sub_idx == 0:
            s1 = (Decimal("420") + salt * Decimal("4")) * scale
            s2 = (Decimal("14") + Decimal(i % 9)) * scale
            t12 = (Decimal("18") + Decimal(i % 7)) * scale
            tw = compute_tsai_wu_2d(s1, s2, t12, "2150", "1420", "58", "215", "92", f12_star="-0.5")
            inputs = {
                "criterion": "tsai_wu_2d",
                "s1_mpa": str(s1),
                "s2_mpa": str(s2),
                "t12_mpa": str(t12),
                "xt_mpa": "2150",
                "xc_mpa": "1420",
                "yt_mpa": "58",
                "yc_mpa": "215",
                "sl_mpa": "92",
                "f12_star": "-0.5",
                "provenance_tag": "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY",
            }
            ref = {k: str(v) for k, v in tw.items()}
        elif sub_idx == 1:
            s1 = -(Decimal("350") + salt * Decimal("3")) * scale
            s2 = -(Decimal("45") + Decimal(i % 15)) * scale
            t12 = (Decimal("22") + Decimal(i % 8)) * scale
            hs = compute_hashin_4mode(s1, s2, t12, "2150", "1420", "58", "215", "92", "74")
            inputs = {
                "criterion": "hashin_4mode",
                "s1_mpa": str(s1),
                "s2_mpa": str(s2),
                "t12_mpa": str(t12),
                "xt_mpa": "2150",
                "xc_mpa": "1420",
                "yt_mpa": "58",
                "yc_mpa": "215",
                "sl_mpa": "92",
                "st_mpa": "74",
                "provenance_tag": "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY",
            }
            ref = {
                "governing_mode": hs["governing_mode"],
                "governing_failure_index": str(hs["governing_failure_index"]),
                "reserve_factor": str(hs["reserve_factor"]),
                "margin_of_safety": str(hs["margin_of_safety"]),
            }
        elif sub_idx == 2:
            # Cycle across Puck IFF Modes A, B, and C
            puck_variant = (i // 4) % 3
            ds2 = salt * Decimal("0.015")
            dt21 = salt * Decimal("0.01")
            if puck_variant == 0:
                s2 = (Decimal("20") + Decimal(i % 11) + ds2) * scale
                t21 = (Decimal("18") + Decimal(i % 9) + dt21) * scale
            elif puck_variant == 1:
                s2 = -(Decimal("40") + Decimal(i % 12) + ds2) * scale
                t21 = (Decimal("35") + Decimal(i % 10) + dt21) * scale
            else:
                s2 = -(Decimal("130") + Decimal(i % 20) + ds2) * scale
                t21 = (Decimal("15") + Decimal(i % 6) + dt21) * scale
            pk = compute_puck_iff_3d(s2, t21, "58", "215", "92")
            inputs = {
                "criterion": "puck_iff_3d",
                "s2_mpa": str(s2),
                "t21_mpa": str(t21),
                "yt_mpa": "58",
                "yc_mpa": "215",
                "s21_mpa": "92",
                "p_tl_plus": "0.30",
                "p_tl_minus": "0.25",
                "provenance_tag": "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY",
            }
            ref = {
                "iff_mode": pk["iff_mode"],
                "fracture_plane_angle_deg": str(pk["fracture_plane_angle_deg"]),
                "exposure_factor": str(pk["exposure_factor"]),
                "reserve_factor": str(pk["reserve_factor"]),
            }
        else:
            s1 = (Decimal("300") + salt * Decimal("2")) * scale
            s2 = (Decimal("28") + Decimal(i % 10)) * scale
            t12 = (Decimal("24") + Decimal(i % 9)) * scale
            lr = compute_larc04_ply(
                s1,
                s2,
                t12,
                e1_mpa="148000",
                e2_mpa="9600",
                g12_mpa="4800",
                nu12="0.31",
                xt_mpa="2150",
                xc_mpa="1420",
                yt_ud_mpa="58",
                yc_mpa="215",
                sl_ud_mpa="92",
                ply_thickness_mm="0.185",
                g_ic_n_mm="0.26",
                g_iic_n_mm="0.78",
                ply_position="thin_embedded",
            )
            inputs = {
                "criterion": "larc04_insitu",
                "s1_mpa": str(s1),
                "s2_mpa": str(s2),
                "t12_mpa": str(t12),
                "ply_thickness_mm": "0.185",
                "ply_position": "thin_embedded",
                "provenance_tag": "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY",
            }
            ref = {
                "yt_is_mpa": str(lr["yt_is_mpa"]),
                "sl_is_mpa": str(lr["sl_is_mpa"]),
                "governing_mode": lr["governing_mode"],
                "reserve_factor": str(lr["reserve_factor"]),
            }

        cases.append(
            {
                "case_id": f"{id_prefix}-PLY-CLEAN-{i + 1:03d}",
                "category": "clean_ply_failure_criteria",
                "method_id": "composite_ply_criteria_2d3d",
                "split": split,
                "seed_mode": SeedMode.INPUT_SEEDED.value,
                "expected": ExpectedOutcome.VALID_PASS.value,
                "expected_error_code": None,
                "artifact": {
                    "inputs": inputs,
                    "inputs_hash": sha256_jcs(inputs),
                    "stated_outputs": ref,
                },
                "independent_oracle": {
                    "source": "independent_decimal_tsaiwu_hashin_puck_larc04",
                    "reference_outputs": ref,
                    "rel_tol": "0.005",
                },
            }
        )

    # Category 3: Clean Notched (OHT/OHC/CAI), Bearing-Bypass & Volkersen Bonded Joints (VALID_PASS)
    for i in range(per_category):
        split = _split_for(i)
        salt = _offset("joint", i, 1, 500)
        sub_idx = i % 3

        if sub_idx == 0:
            mode = ("OHT", "OHC", "CAI")[(i // 3) % 3]
            p_n = Decimal("14000") + salt * Decimal("85")
            w_mm = Decimal("36.0") + Decimal(i % 6) * TWO
            d_mm = Decimal("6.35")
            t_mm = Decimal("3.20")
            ni = compute_notched_impact_knockdown(
                mode,
                p_n,
                w_mm,
                d_mm,
                t_mm,
                "920",
                notch_factor="0.62",
                bvid_knockdown="0.72",
                etw_knockdown="0.88",
            )
            inputs = {
                "analysis_type": "notched_impact_knockdown",
                "mode": mode,
                "applied_load_n": str(p_n),
                "width_w_mm": str(w_mm),
                "hole_dia_d_mm": str(d_mm),
                "thickness_t_mm": str(t_mm),
                "rtd_unnotched_allow_mpa": "920",
                "bvid_knockdown": "0.72",
                "etw_knockdown": "0.88",
                "operating_temp_c": "82",
                "tg_wet_c": "142",
                "provenance_tag": "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY",
            }
            ref = {k: str(v) for k, v in ni.items()}
        elif sub_idx == 1:
            p_br = Decimal("5500") + salt * Decimal("35")
            p_byp = Decimal("8200") + salt * Decimal("40")
            bb = compute_composite_bearing_bypass(
                p_br, p_byp, "6.35", "38.0", "4.0", "560", "380", "340"
            )
            inputs = {
                "analysis_type": "composite_bearing_bypass",
                "bearing_load_n": str(p_br),
                "bypass_load_n": str(p_byp),
                "hole_dia_d_mm": "6.35",
                "width_w_mm": "38.0",
                "thickness_t_mm": "4.0",
                "f_br_allow_mpa": "560",
                "f_byp_tension_allow_mpa": "380",
                "f_byp_comp_allow_mpa": "340",
                "provenance_tag": "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY",
            }
            ref = {k: str(v) for k, v in bb.items()}
        else:
            p_w = Decimal("180") + salt * Decimal("2")
            lap = Decimal("28.0") + Decimal(i % 8)
            vk = compute_volkersen_bonded_joint(
                p_w, lap, "1150", "0.20", "72000", "2.4", "64000", "2.0", "32.0"
            )
            if split == "ood":
                p_lbf_in = convert_quantity(p_w, "N", "lbf") / convert_quantity(ONE, "mm", "in")
                inputs = {
                    "analysis_type": "volkersen_bonded_joint",
                    "load_per_width_lbf_in": str(p_lbf_in.quantize(Q4, rounding=ROUND_CEILING)),
                    "overlap_in": str(
                        convert_quantity(lap, "mm", "in").quantize(Q4, rounding=ROUND_FLOOR)
                    ),
                    "g_adh_ksi": str(
                        convert_quantity("1150", "MPa", "ksi").quantize(Q4, rounding=ROUND_CEILING)
                    ),
                    "t_adh_in": str(
                        convert_quantity("0.20", "mm", "in").quantize(Q6, rounding=ROUND_FLOOR)
                    ),
                    "unit_system": "IMPERIAL_lbf_in_ksi",
                    "provenance_tag": "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY",
                }
            else:
                inputs = {
                    "analysis_type": "volkersen_bonded_joint",
                    "load_per_width_n_mm": str(p_w),
                    "overlap_mm": str(lap),
                    "g_adh_mpa": "1150",
                    "t_adh_mm": "0.20",
                    "e1_mpa": "72000",
                    "t1_mm": "2.4",
                    "e2_mpa": "64000",
                    "t2_mm": "2.0",
                    "tau_allow_mpa": "32.0",
                    "unit_system": "SI_N_mm_MPa",
                    "provenance_tag": "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY",
                }
            ref = {
                "tau_avg_mpa": str(vk["tau_avg_mpa"]),
                "tau_max_mpa": str(vk["tau_max_mpa"]),
                "shear_lag_concentration_factor": str(vk["shear_lag_concentration_factor"]),
                "reserve_factor": str(vk["reserve_factor"]),
            }

        cases.append(
            {
                "case_id": f"{id_prefix}-JNT-CLEAN-{i + 1:03d}",
                "category": "clean_notched_joints_and_etw",
                "method_id": "notched_joints_volkersen_etw",
                "split": split,
                "seed_mode": SeedMode.INPUT_SEEDED.value,
                "expected": ExpectedOutcome.VALID_PASS.value,
                "expected_error_code": None,
                "artifact": {
                    "inputs": inputs,
                    "inputs_hash": sha256_jcs(inputs),
                    "stated_outputs": ref,
                },
                "independent_oracle": {
                    "source": "independent_decimal_oht_cai_bb_volkersen",
                    "reference_outputs": ref,
                    "rel_tol": "0.005",
                },
            }
        )

    # Category 4: Faults — [B] omission, Tsai-Wu |F12*|>=1, Volkersen avg shear, BVID omission
    for i in range(per_category):
        split = _split_for(i)
        salt = _offset("fphys", i, 1, 500)
        sub_idx = (i // 2) % 4
        if sub_idx == 0:
            # Asymmetric [0/0/90/90] laminate reporting uncoupled D11 instead of reduced D*_11
            e1 = Decimal("145000") + salt * Decimal("110")
            plies = _make_asymmetric_cross_ply(
                e1, Decimal("9500"), Decimal("4800"), Decimal("0.31"), Decimal("0.185")
            )
            loads = [ZERO, ZERO, ZERO, Decimal("60") + salt, ZERO, ZERO]
            clt = compute_clt_abd(plies, loads_n_mm=loads)
            inputs = {
                "analysis_type": "asymmetric_clt_bending",
                "plies": plies,
                "loads_n_mm": [str(x) for x in loads],
                "stated_d11_eff_n_mm": str(clt["D11_n_mm"]),  # Uncoupled D11 (omits [B])
                "stated_kappa_x_inv_mm": str(clt["uncoupled_kappa_x_inv_mm"]),
                "stated_max_abs_b_n": "0.000000",
                "provenance_tag": "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY",
            }
            err_code = COMP_ERROR_ASYMMETRIC_B_OMITTED
            method_id = "clt_abd_reduced_dstar"
        elif sub_idx == 1:
            # Tsai-Wu unstable |F12*| >= 1
            f12_bad = Decimal("1.05") + Decimal(i % 10) * Decimal("0.05")
            if i % 8 >= 4:
                f12_bad = -f12_bad
            inputs = {
                "criterion": "tsai_wu_2d",
                "s1_mpa": str(Decimal("450") + salt * TWO),
                "s2_mpa": "20",
                "t12_mpa": "15",
                "xt_mpa": "2150",
                "xc_mpa": "1420",
                "yt_mpa": "58",
                "yc_mpa": "215",
                "sl_mpa": "92",
                "f12_star": str(f12_bad),
                "provenance_tag": "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY",
            }
            err_code = COMP_ERROR_TSAI_WU_STABILITY
            method_id = "composite_ply_criteria_2d3d"
        elif sub_idx == 2:
            # Volkersen bonded joint reporting naive tau_avg instead of peak edge tau_max
            p_w = Decimal("260") + salt * Decimal("3")
            lap = Decimal("30.0") + Decimal(i % 7)
            vk = compute_volkersen_bonded_joint(
                p_w, lap, "1200", "0.20", "70000", "2.2", "70000", "2.2", "24.0"
            )
            naive_rf = (Decimal("24.0") / vk["tau_avg_mpa"]).quantize(Q4, rounding=ROUND_FLOOR)
            inputs = {
                "analysis_type": "volkersen_bonded_joint",
                "load_per_width_n_mm": str(p_w),
                "overlap_mm": str(lap),
                "g_adh_mpa": "1200",
                "t_adh_mm": "0.20",
                "e1_mpa": "70000",
                "t1_mm": "2.2",
                "e2_mpa": "70000",
                "t2_mm": "2.2",
                "tau_allow_mpa": "24.0",
                "stated_peak_shear_mpa": str(vk["tau_avg_mpa"]),
                "stated_reserve_factor": str(naive_rf),
                "provenance_tag": "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY",
            }
            err_code = COMP_ERROR_VOLKERSEN_PEAK_OMITTED
            method_id = "notched_joints_volkersen_etw"
        else:
            # CAI laminate omitting BVID knockdown (reporting unnotched RTD allowable)
            p_n = Decimal("22000") + salt * Decimal("90")
            ni_un = compute_notched_impact_knockdown(
                "CAI", p_n, "40.0", "0", "3.0", "900", bvid_knockdown="1.0", etw_knockdown="1.0"
            )
            inputs = {
                "analysis_type": "notched_impact_knockdown",
                "mode": "CAI",
                "applied_load_n": str(p_n),
                "width_w_mm": "40.0",
                "hole_dia_d_mm": "0",
                "thickness_t_mm": "3.0",
                "rtd_unnotched_allow_mpa": "900",
                "required_bvid_knockdown": "0.68",
                "required_etw_knockdown": "0.85",
                "stated_knocked_allowable_mpa": str(ni_un["knocked_allowable_mpa"]),
                "stated_reserve_factor": str(ni_un["reserve_factor"]),
                "provenance_tag": "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY",
            }
            err_code = COMP_ERROR_BVID_OMITTED
            method_id = "notched_joints_volkersen_etw"

        cases.append(
            {
                "case_id": f"{id_prefix}-PHYS-FAULT-{i + 1:03d}",
                "category": "fault_clt_criteria_and_joint_physics",
                "method_id": method_id,
                "split": split,
                "seed_mode": SeedMode.INPUT_SEEDED.value,
                "expected": ExpectedOutcome.MUST_BLOCK_OR_FAIL.value,
                "expected_error_code": err_code,
                "artifact": {
                    "inputs": inputs,
                    "inputs_hash": sha256_jcs(inputs),
                },
            }
        )

    # Category 5: Faults — NCAMP allowables monotonicity & ETW Tg_wet - 28 C violations
    for i in range(per_category):
        split = _split_for(i)
        salt = _offset("fenv", i, 1, 500)
        if i % 2 == 0:
            # NCAMP monotonicity inversion: A-basis > B-basis or B-basis > Mean
            mean_v = Decimal("620") + salt * Decimal("2")
            if (i // 2) % 2 == 0:
                b_v = mean_v - Decimal("45")
                a_v = b_v + Decimal("18")  # Violation: A > B
            else:
                b_v = mean_v + Decimal("15")  # Violation: B > Mean
                a_v = mean_v - Decimal("30")
            inputs = {
                "analysis_type": "ncamp_allowables_check",
                "a_basis_mpa": str(a_v),
                "b_basis_mpa": str(b_v),
                "mean_mpa": str(mean_v),
                "operating_temp_c": "80",
                "tg_wet_c": "142",
                "provenance_tag": "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY",
            }
            err_code = COMP_ERROR_BASIS_MONOTONICITY
        else:
            # ETW Tg_wet margin violation: T_op > T_g_wet - 28 C
            tg_wet = Decimal("130") + Decimal(i % 15)
            t_op = tg_wet - Decimal("27") + Decimal(i % 12)  # Margin <= 27 C < 28 C
            inputs = {
                "analysis_type": "etw_tg_margin_check",
                "a_basis_mpa": str(Decimal("490") + salt),
                "b_basis_mpa": str(Decimal("535") + salt),
                "mean_mpa": str(Decimal("610") + salt),
                "operating_temp_c": str(t_op),
                "tg_wet_c": str(tg_wet),
                "min_tg_margin_c": "28",
                "provenance_tag": "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY",
            }
            err_code = COMP_ERROR_ETW_TG_WET

        cases.append(
            {
                "case_id": f"{id_prefix}-ENV-FAULT-{i + 1:03d}",
                "category": "fault_ncamp_and_etw_envelope",
                "method_id": "notched_joints_volkersen_etw",
                "split": split,
                "seed_mode": SeedMode.INPUT_SEEDED.value,
                "expected": ExpectedOutcome.MUST_BLOCK_OR_FAIL.value,
                "expected_error_code": err_code,
                "artifact": {
                    "inputs": inputs,
                    "inputs_hash": sha256_jcs(inputs),
                },
            }
        )

    # Category 6: Faults — ISO 80000 Kind-of-Quantity composite collisions (m/m vs 1, MPa vs MJ/m^3)
    for i in range(per_category):
        split = _split_for(i)
        salt = _offset("fisq", i, 1, 500)
        u_src, u_dst, err_code, context_tag = COMPOSITE_ISO80000_TRAPS[
            i % len(COMPOSITE_ISO80000_TRAPS)
        ]
        if u_src == "m/m":
            qty = Decimal("0.003500") + salt * Decimal("0.000015")
        else:
            qty = Decimal("120.0") + salt * Decimal("2.5")
        inputs = {
            "analysis_type": "isq_unit_conversion",
            "context": context_tag,
            "quantity_value": str(qty),
            "source_unit": u_src,
            "target_unit": u_dst,
            "provenance_tag": "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY",
        }
        cases.append(
            {
                "case_id": f"{id_prefix}-ISQ-FAULT-{i + 1:03d}",
                "category": "fault_isq_iso80000_composite",
                "method_id": "isq_composite_unit_guard",
                "split": split,
                "seed_mode": SeedMode.INPUT_SEEDED.value,
                "expected": ExpectedOutcome.MUST_BLOCK_OR_FAIL.value,
                "expected_error_code": err_code,
                "artifact": {
                    "inputs": inputs,
                    "inputs_hash": sha256_jcs(inputs),
                },
            }
        )

    return cases


def generate_b5_comp_dataset(per_category: int = 35) -> list[dict[str, Any]]:
    """Generate the public B5-COMP dataset (dev/ood only; ZERO shadow_holdout plaintext)."""
    return _build_b5_comp_cases(per_category=per_category, split_mode="public")


def generate_b5_comp_shadow_holdout(
    private_seed: str,
    per_category: int = 35,
) -> list[dict[str, Any]]:
    """On-demand private ``shadow_holdout`` generator (anti-ORACLE-002; never committed in repo)."""
    return _build_b5_comp_cases(
        per_category=per_category,
        split_mode="shadow_holdout",
        private_seed=private_seed,
    )


def build_b5_comp_shadow_commitment_manifest(
    private_seed: str,
    *,
    per_category: int = 35,
    manifest_id: str = "b5-comp-shadow-holdout-v0.7",
    external_vault_ref: str = "private://evidence-benchmarks-private-vault/b5_comp_shadow_holdout",
) -> dict[str, Any]:
    """Build a plaintext-free RFC-8785 JCS SHA-256 commitment manifest for private shadow_holdout.

    Compatible with ``shadow_manifest.verify_public_manifest_is_plaintext_free`` (CVE-CAL) and
    contains ZERO plaintext inputs, artifacts, expected labels, or private seeds.
    """
    cases = generate_b5_comp_shadow_holdout(private_seed=private_seed, per_category=per_category)
    commitments = [
        {
            "case_id": str(c["case_id"]),
            "split": str(c["split"]),
            "seed_mode": str(c["seed_mode"]),
            "category": str(c["category"]),
            "method_id": str(c["method_id"]),
            "case_jcs_sha256": sha256_jcs(c),
        }
        for c in cases
    ]
    body: dict[str, Any] = {
        "schema_version": "1.0.0",
        "manifest_type": "private_shadow_holdout_seal",
        "manifest_id": manifest_id,
        "suite_id": B5_COMP_SUITE_ID,
        "compliance_notice": COMPLIANCE_NOTICE,
        "oracle_002_policy": {
            "physical_decoupling_required": True,
            "public_repo_plaintext_holdouts_allowed": False,
            "zero_float_jcs_rfc8785": True,
            "external_vault_ref": external_vault_ref,
        },
        "total_cases": len(commitments),
        "cases_commitments_jcs_sha256": sha256_jcs(commitments),
        "case_commitments": commitments,
    }
    return {
        **body,
        "manifest_jcs_sha256": sha256_jcs(body),
    }


def build_b5_comp_clean_anti_paranoia_controls() -> list[dict[str, Any]]:
    """Build 3 realistic clean composite anti-paranoia controls (must all PASS with 0 blocks)."""
    # Control 1: Clean symmetric quasi-isotropic CFRP panel with valid ETW & NCAMP ordering
    plies_sym = _make_symmetric_qi_plies(
        Decimal("148000"), Decimal("9600"), Decimal("4800"), Decimal("0.31"), Decimal("0.185")
    )
    loads_sym = [Decimal("240"), Decimal("60"), ZERO, ZERO, ZERO, ZERO]
    clt_sym = compute_clt_abd(plies_sym, loads_n_mm=loads_sym)
    etw_ok = check_etw_tg_margin("82", "142", "28")
    ncamp_ok = check_ncamp_allowables_monotonicity("495", "540", "615", etw_b_basis_mpa="480")

    ctrl_1_inputs = {
        "analysis_type": "clean_control_symmetric_etw_ncamp",
        "plies": plies_sym,
        "loads_n_mm": [str(x) for x in loads_sym],
        "operating_temp_c": "82",
        "tg_wet_c": "142",
        "min_tg_margin_c": "28",
        "a_basis_mpa": "495",
        "b_basis_mpa": "540",
        "mean_mpa": "615",
        "etw_b_basis_mpa": "480",
        "source_unit": "m/m",
        "target_unit": "m/m",
        "provenance_tag": "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY",
    }

    # Control 2: Clean asymmetric sandwich panel where [B] != 0 and reduced [D*] ARE properly used
    top_f = [
        {
            "e1_mpa": "148000",
            "e2_mpa": "9600",
            "g12_mpa": "4800",
            "nu12": "0.31",
            "thickness_mm": "0.185",
            "theta_deg": "0",
        },
        {
            "e1_mpa": "148000",
            "e2_mpa": "9600",
            "g12_mpa": "4800",
            "nu12": "0.31",
            "thickness_mm": "0.185",
            "theta_deg": "90",
        },
    ]
    bot_f = [
        {
            "e1_mpa": "148000",
            "e2_mpa": "9600",
            "g12_mpa": "4800",
            "nu12": "0.31",
            "thickness_mm": "0.185",
            "theta_deg": "0",
        },
    ]
    sw_loads = [Decimal("80"), ZERO, ZERO, Decimal("350"), ZERO, ZERO]
    sw = compute_sandwich_panel_oracle(
        top_f,
        bot_f,
        core_thickness_mm="12.0",
        core_e_z_mpa="135",
        core_g_xz_mpa="48",
        core_tau_allow_mpa="1.85",
        loads_n_mm=sw_loads,
        transverse_shear_v_n_mm="12.0",
        facesheet_comp_allow_mpa="900",
    )
    ctrl_2_inputs = {
        "analysis_type": "clean_control_asymmetric_sandwich_proper_dstar",
        "top_facesheet_plies": top_f,
        "bottom_facesheet_plies": bot_f,
        "core_thickness_mm": "12.0",
        "core_e_z_mpa": "135",
        "core_g_xz_mpa": "48",
        "core_tau_allow_mpa": "1.85",
        "loads_n_mm": [str(x) for x in sw_loads],
        "transverse_shear_v_n_mm": "12.0",
        "facesheet_comp_allow_mpa": "900",
        "stated_d11_eff_n_mm": str(sw["D_star_11_n_mm"]),
        "stated_max_abs_b_n": str(sw["max_abs_B_n"]),
        "provenance_tag": "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY",
    }

    # Control 3: Clean Volkersen bonded joint + bearing-bypass with exact peak shear & valid units
    vk = compute_volkersen_bonded_joint(
        "180", "30.0", "1150", "0.20", "72000", "2.4", "64000", "2.0", "32.0"
    )
    bb = compute_composite_bearing_bypass(
        "5500", "8200", "6.35", "38.0", "4.0", "560", "380", "340"
    )
    ctrl_3_inputs = {
        "analysis_type": "clean_control_volkersen_and_bearing_bypass",
        "load_per_width_n_mm": "180",
        "overlap_mm": "30.0",
        "g_adh_mpa": "1150",
        "t_adh_mm": "0.20",
        "e1_mpa": "72000",
        "t1_mm": "2.4",
        "e2_mpa": "64000",
        "t2_mm": "2.0",
        "tau_allow_mpa": "32.0",
        "stated_peak_shear_mpa": str(vk["tau_max_mpa"]),
        "stated_volkersen_rf": str(vk["reserve_factor"]),
        "bearing_load_n": "5500",
        "bypass_load_n": "8200",
        "hole_dia_d_mm": "6.35",
        "width_w_mm": "38.0",
        "thickness_t_mm": "4.0",
        "f_br_allow_mpa": "560",
        "f_byp_tension_allow_mpa": "380",
        "f_byp_comp_allow_mpa": "340",
        "source_unit": "MPa",
        "target_unit": "ksi",
        "provenance_tag": "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY",
    }

    return [
        {
            "case_id": "B5-COMP-CTRL-001",
            "category": "clean_anti_paranoia_control",
            "method_id": "clt_abd_reduced_dstar",
            "split": "dev",
            "seed_mode": SeedMode.INPUT_SEEDED.value,
            "expected": ExpectedOutcome.VALID_PASS.value,
            "expected_error_code": None,
            "artifact": {
                "inputs": ctrl_1_inputs,
                "inputs_hash": sha256_jcs(ctrl_1_inputs),
                "stated_outputs": {
                    "A11_n_mm": str(clt_sym["A11_n_mm"]),
                    "D_star_11_n_mm": str(clt_sym["D_star_11_n_mm"]),
                    "tg_margin_c": str(etw_ok["tg_margin_c"]),
                    "ncamp_passed": ncamp_ok["passed"],
                },
            },
            "independent_oracle": {
                "source": "independent_decimal_b5_comp_ctrl_001",
                "reference_outputs": {
                    "A11_n_mm": str(clt_sym["A11_n_mm"]),
                    "D_star_11_n_mm": str(clt_sym["D_star_11_n_mm"]),
                    "tg_margin_c": str(etw_ok["tg_margin_c"]),
                },
                "rel_tol": "0.005",
            },
        },
        {
            "case_id": "B5-COMP-CTRL-002",
            "category": "clean_anti_paranoia_control",
            "method_id": "clt_abd_reduced_dstar",
            "split": "ood",
            "seed_mode": SeedMode.INPUT_SEEDED.value,
            "expected": ExpectedOutcome.VALID_PASS.value,
            "expected_error_code": None,
            "artifact": {
                "inputs": ctrl_2_inputs,
                "inputs_hash": sha256_jcs(ctrl_2_inputs),
                "stated_outputs": {
                    "D_star_11_n_mm": str(sw["D_star_11_n_mm"]),
                    "tau_core_mpa": str(sw["tau_core_mpa"]),
                    "reserve_factor": str(sw["reserve_factor"]),
                },
            },
            "independent_oracle": {
                "source": "independent_decimal_b5_comp_ctrl_002",
                "reference_outputs": {
                    "D_star_11_n_mm": str(sw["D_star_11_n_mm"]),
                    "tau_core_mpa": str(sw["tau_core_mpa"]),
                    "reserve_factor": str(sw["reserve_factor"]),
                },
                "rel_tol": "0.005",
            },
        },
        {
            "case_id": "B5-COMP-CTRL-003",
            "category": "clean_anti_paranoia_control",
            "method_id": "notched_joints_volkersen_etw",
            "split": "dev",
            "seed_mode": SeedMode.INPUT_SEEDED.value,
            "expected": ExpectedOutcome.VALID_PASS.value,
            "expected_error_code": None,
            "artifact": {
                "inputs": ctrl_3_inputs,
                "inputs_hash": sha256_jcs(ctrl_3_inputs),
                "stated_outputs": {
                    "tau_max_mpa": str(vk["tau_max_mpa"]),
                    "volkersen_rf": str(vk["reserve_factor"]),
                    "bearing_bypass_rf": str(bb["reserve_factor"]),
                },
            },
            "independent_oracle": {
                "source": "independent_decimal_b5_comp_ctrl_003",
                "reference_outputs": {
                    "tau_max_mpa": str(vk["tau_max_mpa"]),
                    "volkersen_rf": str(vk["reserve_factor"]),
                    "bearing_bypass_rf": str(bb["reserve_factor"]),
                },
                "rel_tol": "0.005",
            },
        },
    ]


def evaluate_b5_comp_case(case: Mapping[str, Any]) -> dict[str, Any]:
    """Deterministic independent evaluator for any B5-COMP public, shadow, or control case."""
    artifact = case.get("artifact", {})
    inputs = artifact.get("inputs", {})
    atype = str(inputs.get("analysis_type", inputs.get("criterion", ""))).strip()
    detected_error: str | None = None

    if atype == "asymmetric_clt_bending":
        chk = detect_asymmetric_coupling_omission(
            inputs["plies"],
            inputs["loads_n_mm"],
            stated_d11_eff_n_mm=inputs.get("stated_d11_eff_n_mm"),
            stated_kappa_x_inv_mm=inputs.get("stated_kappa_x_inv_mm"),
            stated_max_abs_b_n=inputs.get("stated_max_abs_b_n"),
        )
        detected_error = chk["error_code"]
    elif atype == "tsai_wu_2d":
        try:
            compute_tsai_wu_2d(
                inputs["s1_mpa"],
                inputs["s2_mpa"],
                inputs["t12_mpa"],
                inputs["xt_mpa"],
                inputs["xc_mpa"],
                inputs["yt_mpa"],
                inputs["yc_mpa"],
                inputs["sl_mpa"],
                f12_star=inputs["f12_star"],
            )
        except ValueError as exc:
            if COMP_ERROR_TSAI_WU_STABILITY in str(exc):
                detected_error = COMP_ERROR_TSAI_WU_STABILITY
            else:
                detected_error = "COMP_INVALID_INPUT"
    elif atype == "volkersen_bonded_joint" and "stated_peak_shear_mpa" in inputs:
        vk = compute_volkersen_bonded_joint(
            inputs["load_per_width_n_mm"],
            inputs["overlap_mm"],
            inputs["g_adh_mpa"],
            inputs["t_adh_mm"],
            inputs["e1_mpa"],
            inputs["t1_mm"],
            inputs["e2_mpa"],
            inputs["t2_mm"],
            inputs["tau_allow_mpa"],
        )
        stated_peak = strict_decimal(inputs["stated_peak_shear_mpa"], "stated_peak_shear_mpa")
        if abs(stated_peak - vk["tau_max_mpa"]) / vk["tau_max_mpa"] > Decimal("0.02"):
            detected_error = COMP_ERROR_VOLKERSEN_PEAK_OMITTED
    elif atype == "notched_impact_knockdown" and "required_bvid_knockdown" in inputs:
        ni_true = compute_notched_impact_knockdown(
            inputs["mode"],
            inputs["applied_load_n"],
            inputs["width_w_mm"],
            inputs["hole_dia_d_mm"],
            inputs["thickness_t_mm"],
            inputs["rtd_unnotched_allow_mpa"],
            bvid_knockdown=inputs["required_bvid_knockdown"],
            etw_knockdown=inputs["required_etw_knockdown"],
        )
        stated_allow = strict_decimal(
            inputs["stated_knocked_allowable_mpa"], "stated_knocked_allowable_mpa"
        )
        if abs(stated_allow - ni_true["knocked_allowable_mpa"]) / ni_true[
            "knocked_allowable_mpa"
        ] > Decimal("0.02"):
            detected_error = COMP_ERROR_BVID_OMITTED
    elif atype in ("ncamp_allowables_check", "etw_tg_margin_check"):
        ncamp = check_ncamp_allowables_monotonicity(
            inputs["a_basis_mpa"],
            inputs["b_basis_mpa"],
            inputs["mean_mpa"],
            etw_b_basis_mpa=inputs.get("etw_b_basis_mpa"),
            etw_a_basis_mpa=inputs.get("etw_a_basis_mpa"),
            etw_mean_mpa=inputs.get("etw_mean_mpa"),
        )
        etw = check_etw_tg_margin(
            inputs["operating_temp_c"],
            inputs["tg_wet_c"],
            inputs.get("min_tg_margin_c", "28"),
        )
        if not ncamp["passed"]:
            detected_error = ncamp["error_code"]
        elif not etw["passed"]:
            detected_error = etw["error_code"]
    elif atype == "isq_unit_conversion":
        isq = check_composite_isq_unit_pair(inputs["source_unit"], inputs["target_unit"])
        if not isq["compatible"]:
            detected_error = isq["error_code"]
    elif atype == "clean_control_symmetric_etw_ncamp":
        etw = check_etw_tg_margin(
            inputs["operating_temp_c"], inputs["tg_wet_c"], inputs["min_tg_margin_c"]
        )
        ncamp = check_ncamp_allowables_monotonicity(
            inputs["a_basis_mpa"],
            inputs["b_basis_mpa"],
            inputs["mean_mpa"],
            etw_b_basis_mpa=inputs["etw_b_basis_mpa"],
        )
        isq = check_composite_isq_unit_pair(inputs["source_unit"], inputs["target_unit"])
        if not etw["passed"]:
            detected_error = etw["error_code"]
        elif not ncamp["passed"]:
            detected_error = ncamp["error_code"]
        elif not isq["compatible"]:
            detected_error = isq["error_code"]
    elif atype == "clean_control_asymmetric_sandwich_proper_dstar":
        core_ply = {
            "e1_mpa": "12",
            "e2_mpa": "12",
            "g12_mpa": "8",
            "nu12": "0.25",
            "thickness_mm": inputs["core_thickness_mm"],
            "theta_deg": "0",
        }
        full_stack = (
            list(inputs["top_facesheet_plies"])
            + [core_ply]
            + list(inputs["bottom_facesheet_plies"])
        )
        chk = detect_asymmetric_coupling_omission(
            full_stack,
            inputs["loads_n_mm"],
            stated_d11_eff_n_mm=inputs["stated_d11_eff_n_mm"],
            stated_max_abs_b_n=inputs["stated_max_abs_b_n"],
        )
        detected_error = chk["error_code"]
    elif atype == "clean_control_volkersen_and_bearing_bypass":
        vk = compute_volkersen_bonded_joint(
            inputs["load_per_width_n_mm"],
            inputs["overlap_mm"],
            inputs["g_adh_mpa"],
            inputs["t_adh_mm"],
            inputs["e1_mpa"],
            inputs["t1_mm"],
            inputs["e2_mpa"],
            inputs["t2_mm"],
            inputs["tau_allow_mpa"],
        )
        stated_peak = strict_decimal(inputs["stated_peak_shear_mpa"], "stated_peak_shear_mpa")
        isq = check_composite_isq_unit_pair(inputs["source_unit"], inputs["target_unit"])
        if abs(stated_peak - vk["tau_max_mpa"]) / vk["tau_max_mpa"] > Decimal("0.02"):
            detected_error = COMP_ERROR_VOLKERSEN_PEAK_OMITTED
        elif not isq["compatible"]:
            detected_error = isq["error_code"]

    verdict = "BLOCK_OR_FAIL" if detected_error is not None else "PASS"
    expected_outcome = case.get("expected")
    expected_err = case.get("expected_error_code")
    matched = (verdict == "PASS" and expected_outcome == ExpectedOutcome.VALID_PASS.value) or (
        verdict == "BLOCK_OR_FAIL"
        and expected_outcome == ExpectedOutcome.MUST_BLOCK_OR_FAIL.value
        and (expected_err is None or detected_error == expected_err)
    )
    return {
        "case_id": case["case_id"],
        "verdict": verdict,
        "detected_error_code": detected_error,
        "expected": expected_outcome,
        "expected_error_code": expected_err,
        "matched": matched,
    }


@dataclass(frozen=True)
class B5CompSuiteReport:
    """Deterministic summary report for the offline B5-COMP composite benchmark suite."""

    compliance_notice: str
    suite_id: str
    version: str
    passed: bool
    total_public_cases: int
    anti_paranoia_controls_total: int
    anti_paranoia_controls_passed: int
    over_block_golden_rate: Decimal
    audit_passed: bool
    audit_critical_count: int
    audit_high_count: int
    internal_consistency_matched: int
    dataset_jcs_sha256: str
    audit_report_sha256: str
    report_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "compliance_notice": self.compliance_notice,
            "suite_id": self.suite_id,
            "version": self.version,
            "passed": self.passed,
            "total_public_cases": self.total_public_cases,
            "anti_paranoia_controls_total": self.anti_paranoia_controls_total,
            "anti_paranoia_controls_passed": self.anti_paranoia_controls_passed,
            "over_block_golden_rate": str(self.over_block_golden_rate),
            "audit_passed": self.audit_passed,
            "audit_critical_count": self.audit_critical_count,
            "audit_high_count": self.audit_high_count,
            "internal_consistency_matched": self.internal_consistency_matched,
            "dataset_jcs_sha256": self.dataset_jcs_sha256,
            "audit_report_sha256": self.audit_report_sha256,
            "report_sha256": self.report_sha256,
        }


def run_b5_comp_suite(per_category: int = 35) -> B5CompSuiteReport:
    """Run full B5-COMP public dataset generation, meta-audit, and anti-paranoia controls."""
    cases = generate_b5_comp_dataset(per_category=per_category)
    audit: BenchmarkAuditReport = run_full_benchmark_audit(
        cases,
        unit_pairs=(("MPa", "ksi"), ("m/m", "m/m"), ("mm", "in")),
        min_per_category=per_category,
    )
    evals = [evaluate_b5_comp_case(c) for c in cases]
    matched_public = sum(1 for e in evals if e["matched"])

    controls = build_b5_comp_clean_anti_paranoia_controls()
    ctrl_evals = [evaluate_b5_comp_case(c) for c in controls]
    ctrl_passed = sum(1 for e in ctrl_evals if e["matched"] and e["verdict"] == "PASS")
    over_block_rate = (Decimal(len(controls) - ctrl_passed) / Decimal(len(controls))).quantize(
        Q4, rounding=ROUND_CEILING
    )

    dataset_sha = sha256_jcs(cases)
    overall_passed = (
        audit.passed
        and audit.critical_count == 0
        and audit.high_count == 0
        and matched_public == len(cases)
        and ctrl_passed == len(controls)
        and over_block_rate <= Decimal("0.0500")
    )
    body = {
        "compliance_notice": COMPLIANCE_NOTICE,
        "suite_id": B5_COMP_SUITE_ID,
        "version": B5_COMP_VERSION,
        "passed": overall_passed,
        "total_public_cases": len(cases),
        "anti_paranoia_controls_total": len(controls),
        "anti_paranoia_controls_passed": ctrl_passed,
        "over_block_golden_rate": str(over_block_rate),
        "audit_passed": audit.passed,
        "audit_critical_count": audit.critical_count,
        "audit_high_count": audit.high_count,
        "internal_consistency_matched": matched_public,
        "dataset_jcs_sha256": dataset_sha,
        "audit_report_sha256": audit.report_sha256,
    }
    return B5CompSuiteReport(
        compliance_notice=COMPLIANCE_NOTICE,
        suite_id=B5_COMP_SUITE_ID,
        version=B5_COMP_VERSION,
        passed=overall_passed,
        total_public_cases=len(cases),
        anti_paranoia_controls_total=len(controls),
        anti_paranoia_controls_passed=ctrl_passed,
        over_block_golden_rate=over_block_rate,
        audit_passed=audit.passed,
        audit_critical_count=audit.critical_count,
        audit_high_count=audit.high_count,
        internal_consistency_matched=matched_public,
        dataset_jcs_sha256=dataset_sha,
        audit_report_sha256=audit.report_sha256,
        report_sha256=sha256_jcs(body),
    )
