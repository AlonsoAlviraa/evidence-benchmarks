"""Offline, deterministic, Hypothesis-backed pytest suite for SWARM-B
(`B6-COMPOSITE-BUCKLING-SOL105`).

Verifies:
  1. Strict Pure-Decimal invariant: ZERO ``float`` literals/calls, ZERO ``math``/``numpy``
     imports, ZERO JSON floats across source, tests, and ``datasets/b6_comp_buckling_cases.json``.
  2. Strict decoupling & governance:
     - Zero ``evidence_*`` SUT imports.
     - Verbatim compliance notice:
       "This tool assists a human reviewer. It does not determine compliance."
     - License boundaries: MYSTRAN == MIT, CalculiX == GPL-2.0-only external CLI
       (``gpl_runtime_linked == False``).
     - Repository continuity anchors (isotropic SSSS Navier ``8.269896`` vs MYSTRAN ``8.287128``,
       ``0.2084%`` ROUND_CEILING error; CFRP ``[0/+45/-45/90]s`` CLT axial extension).
  3. Hypothesis property-based tests:
     - CLPT ``[A][B][D]`` symmetry, ``[A][A]^{-1} = I``, 180-deg invariance, and asymmetric
       ``[0/90]`` reduced bending ``[D*] = [D] - [B][A]^{-1}[B]`` strict softening.
     - SSSS orthotropic uniaxial buckling (``m = 1..12`` global minimum + isotropic Navier
       ``k_c = 4`` limit) and Rayleigh-Ritz pure shear (Timoshenko ``k_s = 9.34`` + directional
       ``+45 deg`` shear sign asymmetry).
     - Allen/Plantema sandwich core-shear reduction, Hoff face wrinkling, and crimping bounds.
     - Strict 8-column MYSTRAN SOL 105 ``PCOMP``/``MAT8`` BDF generator invariants (``SB`` in
       field 5 for ``FT=TSAI``, zero ``T1..T4`` on ``CQUAD4``+``PCOMP``, ``MAT8`` stability
       ``nu12*nu21 < 1``, right-handed ``CORD2R``).
     - Failure criteria properties: ply-drop ``< 1:15``, ETW/``Tg_wet``, BVID/CAI, Tsai-Wu
       ``|F12*| >= 1`` fail-closed stability & scale homogeneity, Puck IFF Modes A/B/C
       homogeneity & Mode C oblique fracture angle, LaRC04 in-situ confinement regimes.
  4. Curated 52-case (``>= 42``) dataset verification:
     - Exact JCS SHA-256 integrity, 100% trap detection, 100% canonical error-code match,
       ``0.0000`` over-block rate, ``1.0000`` naive baseline URUP, ``0.0000`` Cramér's V,
       0 CRITICAL / 0 HIGH in full meta-audit, and bit-exact double-execution determinism.

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import ast
import json
from decimal import ROUND_CEILING, Decimal
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.decimal_stats import ExpectedOutcome, PredictedVerdict
from evidence_benchmarks.integrity_auditor import (
    audit_numeric_oracle_strength,
    audit_oracle_leakage,
    audit_payload_entropy,
    audit_runner_source_code,
    run_full_benchmark_audit,
)
from evidence_benchmarks.provenance import canonical_jcs_bytes, sha256_jcs
from evidence_benchmarks.suites.b6_composite_buckling_sol105 import (
    ANCHOR_ISO_SSSS_ERR_PCT,
    ANCHOR_ISO_SSSS_MYSTRAN_LAMBDA1,
    ANCHOR_ISO_SSSS_NAVIER_N_MM,
    DEFAULT_B6_SEED,
    ERR_CQUAD4_T1_T4_ON_PCOMP,
    ERR_LEFT_HANDED_CORD2R,
    ERR_MAT8_THERMO_INSTABILITY,
    ERR_MISSING_PCOMP_PLIES,
    ERR_MODE_SWITCHING,
    ERR_NEGATIVE_BUCKLING_EIGENVALUE,
    ERR_PCOMP_FIELD_SHIFT,
    ERR_PCOMP_MISSING_SB_FOR_FT,
    ERR_SOLVER_FATAL_OR_OVERFLOW,
    FAMILY_IDS,
    MANDATORY_COMPLIANCE_NOTICE,
    PI_DEC,
    SOLVER_TOOLCHAIN_GOVERNANCE,
    SYNTHETIC_CFRP_T800_ASSUMPTION,
    OrthotropicPlyMaterial,
    SolverLicenseBoundaryError,
    audit_mystran_pcomp_bdf,
    build_layup_plies,
    compute_axial_extension_clpt,
    compute_clpt_abd,
    compute_mac_decimal,
    compute_ply_stresses_clpt,
    compute_reduced_stiffness_q,
    compute_sandwich_allen_plantema_buckling,
    compute_ssss_orthotropic_shear_buckling,
    compute_ssss_orthotropic_uniaxial_buckling,
    compute_transformed_stiffness_qbar,
    evaluate_bvid_cai_knockdown,
    evaluate_dual_solver_buckling_parity,
    evaluate_etw_tg_wet_knockdown,
    evaluate_larc04_insitu_and_failure,
    evaluate_ply_drop_ramp,
    evaluate_puck_iff_2d,
    evaluate_tsai_wu_2d,
    format_nastran_field_8,
    generate_mystran_sol105_pcomp_bdf,
    make_material_from_dict,
    parse_calculix_buckle_dat,
    parse_mystran_sol105_f06,
    round_ceiling,
    round_floor,
    run_b6_composite_buckling_suite,
    validate_cord2r_right_handed,
    validate_mat8_thermodynamic_stability,
    validate_solver_license_boundary,
    verify_b6_case_from_inputs_only,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
SUITE_PATH = (
    REPO_ROOT / "src" / "evidence_benchmarks" / "suites" / "b6_composite_buckling_sol105.py"
)
DATASET_PATH = REPO_ROOT / "datasets" / "b6_comp_buckling_cases.json"
TEST_PATH = Path(__file__).resolve()

FORBIDDEN_IMPORTS: frozenset[str] = frozenset(
    {
        "math",
        "numpy",
        "evidence_layer",
        "evidence_calc",
        "evidence_eval",
        "evidence_kernel",
        "evidence_coverage",
        "evidence_domain",
        "evidence_ingest",
        "evidence_api",
    }
)


def _assert_no_python_floats(obj: Any, path: str = "$") -> None:
    """Recursively assert zero Python float instances exist in any payload."""
    assert not isinstance(obj, float), f"Forbidden Python float at {path}: {obj!r}"
    if isinstance(obj, dict):
        for k, v in obj.items():
            _assert_no_python_floats(v, f"{path}.{k}")
    elif isinstance(obj, (list, tuple)):
        for idx, item in enumerate(obj):
            _assert_no_python_floats(item, f"{path}[{idx}]")


def _scan_ast_purity(py_path: Path) -> list[str]:
    """Scan Python source for float literals, float() calls, and forbidden imports."""
    src = py_path.read_text(encoding="utf-8")
    tree = ast.parse(src, filename=str(py_path))
    issues: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, (float, complex)):
            issues.append(f"{py_path.name}:{node.lineno}: float/complex literal {node.value!r}")
        elif (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "float"
        ):
            issues.append(f"{py_path.name}:{node.lineno}: float() call forbidden")
        elif isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                if root in FORBIDDEN_IMPORTS:
                    issues.append(f"{py_path.name}:{node.lineno}: forbidden import {alias.name!r}")
        elif isinstance(node, ast.ImportFrom):
            root = (node.module or "").split(".")[0]
            if root in FORBIDDEN_IMPORTS:
                issues.append(
                    f"{py_path.name}:{node.lineno}: forbidden import from {node.module!r}"
                )
    return issues


# =============================================================================
# 1. Governance, Pure-Decimal AST Purity, License Isolation & Continuity Anchors
# =============================================================================


def test_ast_purity_zero_float_math_numpy_and_sut_imports() -> None:
    """Suite and test sources must contain ZERO float, math, numpy, or evidence_* SUT imports."""
    assert _scan_ast_purity(SUITE_PATH) == []
    assert _scan_ast_purity(TEST_PATH) == []
    assert audit_runner_source_code(SUITE_PATH.read_text(encoding="utf-8"), SUITE_PATH.name) == []


def test_governance_verbatim_notice_and_solver_licenses() -> None:
    """Verify exact verbatim notice, MYSTRAN=MIT, CalculiX=GPL-2.0-only unlinked external CLI."""
    expected_notice = "This tool assists a human reviewer. It does not determine compliance."
    assert expected_notice == MANDATORY_COMPLIANCE_NOTICE
    assert expected_notice == COMPLIANCE_NOTICE

    gov_check = validate_solver_license_boundary()
    assert gov_check["valid"] is True
    assert gov_check["mystran_spdx"] == "MIT"
    assert gov_check["calculix_spdx"] == "GPL-2.0-only"
    assert gov_check["gpl_runtime_linked"] is False

    # Tampered license governance must fail closed
    tampered_mys = {
        "MYSTRAN": {**SOLVER_TOOLCHAIN_GOVERNANCE["MYSTRAN"], "spdx_license": "Apache-2.0"},
        "CalculiX": SOLVER_TOOLCHAIN_GOVERNANCE["CalculiX"],
    }
    with pytest.raises(SolverLicenseBoundaryError):
        validate_solver_license_boundary(tampered_mys)

    tampered_ccx = {
        "MYSTRAN": SOLVER_TOOLCHAIN_GOVERNANCE["MYSTRAN"],
        "CalculiX": {**SOLVER_TOOLCHAIN_GOVERNANCE["CalculiX"], "gpl_runtime_linked": True},
    }
    with pytest.raises(SolverLicenseBoundaryError):
        validate_solver_license_boundary(tampered_ccx)


def test_repository_continuity_anchors_and_rounding_direction() -> None:
    """Verify isotropic SSSS Navier anchor (0.2084% err) and conservative rounding polarity."""
    err_pct = (
        (ANCHOR_ISO_SSSS_MYSTRAN_LAMBDA1 - ANCHOR_ISO_SSSS_NAVIER_N_MM).copy_abs()
        / ANCHOR_ISO_SSSS_NAVIER_N_MM
        * Decimal("100")
    ).quantize(Decimal("0.0001"), rounding=ROUND_CEILING)
    assert err_pct == ANCHOR_ISO_SSSS_ERR_PCT

    # Verify ROUND_FLOOR strictly <= exact and ROUND_CEILING strictly >= exact
    x = Decimal("1.23456789")
    assert round_floor(x, Decimal("0.0001")) == Decimal("1.2345")
    assert round_ceiling(x, Decimal("0.0001")) == Decimal("1.2346")
    assert round_floor(Decimal("-0.00001"), Decimal("0.0001")) == Decimal("-0.0001")
    assert round_ceiling(Decimal("0.00001"), Decimal("0.0001")) == Decimal("0.0001")


# =============================================================================
# 2. Hypothesis Property-Based Tests: CLPT [A][B][D], [D*], and Plate Buckling
# =============================================================================


@settings(max_examples=25, deadline=None, derandomize=True)
@given(
    theta1=st.integers(min_value=-90, max_value=90),
    theta2=st.integers(min_value=-90, max_value=90),
    t_milli=st.integers(min_value=100, max_value=400),
)
def test_hypothesis_symmetric_layup_has_zero_b_and_exact_d_star_equals_d(
    theta1: int,
    theta2: int,
    t_milli: int,
) -> None:
    """Every symmetric layup [t1/t2/t2/t1] must satisfy [B] == 0, [D*] == [D], [A][A]^-1 == I."""
    mat = make_material_from_dict(SYNTHETIC_CFRP_T800_ASSUMPTION)
    t_ply = Decimal(t_milli) / Decimal("1000")
    plies = build_layup_plies([theta1, theta2], mat, t_ply, symmetric=True)
    abd = compute_clpt_abd(plies)

    assert abd.is_symmetric is True
    assert abd.b_coupling_ratio == Decimal("0.000000")
    for i in range(3):
        for j in range(3):
            assert abd.B[i][j].copy_abs() <= Decimal("1e-25")
            assert (abd.D_star[i][j] - abd.D[i][j]).copy_abs() <= Decimal("1e-25")
            # Check [A] * [A]^-1 == I
            prod = sum((abd.A[i][k] * abd.A_inv[k][j] for k in range(3)), Decimal("0"))
            target = Decimal("1") if i == j else Decimal("0")
            assert (prod - target).copy_abs() <= Decimal("1e-25")

    # 180-deg ply rotation invariance of [Q_bar]
    q = compute_reduced_stiffness_q(mat)
    qb0 = compute_transformed_stiffness_qbar(q, Decimal(theta1))
    qb180 = compute_transformed_stiffness_qbar(q, Decimal(theta1 + 180))
    for i in range(3):
        for j in range(3):
            assert (qb0[i][j] - qb180[i][j]).copy_abs() <= Decimal("1e-24")


@settings(max_examples=20, deadline=None, derandomize=True)
@given(
    e1_gpa=st.integers(min_value=100, max_value=220),
    e2_gpa=st.integers(min_value=6, max_value=15),
    side_mm=st.integers(min_value=150, max_value=400),
)
def test_hypothesis_asymmetric_0_90_d_star_strictly_softens_buckling(
    e1_gpa: int,
    e2_gpa: int,
    side_mm: int,
) -> None:
    """Asymmetric [0/90] cross-ply has [B]!=0 and strict [D*] buckling knockdown (< raw [D])."""
    mat = OrthotropicPlyMaterial(
        material_id="HYP-ASYM",
        e1_mpa=Decimal(e1_gpa) * Decimal("1000"),
        e2_mpa=Decimal(e2_gpa) * Decimal("1000"),
        g12_mpa=Decimal("5000"),
        nu12=Decimal("0.30"),
        g1z_mpa=Decimal("5000"),
        g2z_mpa=Decimal("3000"),
        xt_mpa=Decimal("2000"),
        xc_mpa=Decimal("1400"),
        yt_mpa=Decimal("55"),
        yc_mpa=Decimal("200"),
        sl_mpa=Decimal("90"),
        sb_mpa=Decimal("65"),
    )
    plies = build_layup_plies(["0", "90"], mat, Decimal("0.300"))
    abd = compute_clpt_abd(plies)
    buck = compute_ssss_orthotropic_uniaxial_buckling(abd, Decimal(side_mm), Decimal(side_mm))

    assert abd.is_symmetric is False
    assert abd.b_coupling_ratio > Decimal("0.10")
    assert abd.D_star[0][0] < abd.D[0][0]
    assert abd.D_star[1][1] < abd.D[1][1]
    assert buck.nx_cr_governing_n_mm < buck.nx_cr_raw_d_n_mm
    assert buck.b_coupling_knockdown_ratio < Decimal("0.85")


@settings(max_examples=20, deadline=None, derandomize=True)
@given(
    a_mm=st.integers(min_value=150, max_value=900),
    b_mm=st.integers(min_value=150, max_value=350),
)
def test_hypothesis_uniaxial_mode_sweep_finds_global_minimum_m1_to_12(
    a_mm: int,
    b_mm: int,
) -> None:
    """Uniaxial SSSS m=1..12 sweep must return the exact global minimum across all 12 half-waves."""
    mat = make_material_from_dict(SYNTHETIC_CFRP_T800_ASSUMPTION)
    plies = build_layup_plies(["0", "45", "-45", "90"], mat, Decimal("0.185"), symmetric=True)
    abd = compute_clpt_abd(plies)
    buck = compute_ssss_orthotropic_uniaxial_buckling(
        abd, Decimal(a_mm), Decimal(b_mm), include_ritz_anisotropy=False, max_m=12
    )
    assert len(buck.mode_sweep) == 12
    assert 1 <= buck.governing_m <= 12
    for _m, nx_m in buck.mode_sweep:
        assert buck.nx_cr_clpt_n_mm <= nx_m


def test_isotropic_exact_navier_uniaxial_and_timoshenko_shear_limits() -> None:
    """Verify isotropic limit recovers Navier k_c=4.0000 and Timoshenko shear k_s=9.34."""
    e_iso = Decimal("71700")
    nu_iso = Decimal("0.33")
    g_iso = e_iso / (Decimal("2") * (Decimal("1") + nu_iso))
    iso_mat = OrthotropicPlyMaterial(
        material_id="ISO-AL-7075-CHECK",
        e1_mpa=e_iso,
        e2_mpa=e_iso,
        g12_mpa=g_iso,
        nu12=nu_iso,
        g1z_mpa=g_iso,
        g2z_mpa=g_iso,
        xt_mpa=Decimal("500"),
        xc_mpa=Decimal("462"),
        yt_mpa=Decimal("500"),
        yc_mpa=Decimal("462"),
        sl_mpa=Decimal("300"),
        sb_mpa=Decimal("200"),
    )
    h_mm = Decimal("2.0")
    a_mm = Decimal("200.0")
    plies = build_layup_plies(["0"], iso_mat, h_mm)
    abd = compute_clpt_abd(plies)
    buck = compute_ssss_orthotropic_uniaxial_buckling(abd, a_mm, a_mm)

    d_exact = e_iso * (h_mm**3) / (Decimal("12") * (Decimal("1") - nu_iso * nu_iso))
    nx_exact = Decimal("4") * PI_DEC * PI_DEC * d_exact / (a_mm * a_mm)
    rel_err = (buck.nx_cr_governing_n_mm - nx_exact).copy_abs() / nx_exact
    assert rel_err < Decimal("0.0001")
    assert buck.governing_m == 1

    # Pure shear Timoshenko square plate limit: k_s ≈ 9.34 (5x5 Ritz gives 9.3427)
    sh = compute_ssss_orthotropic_shear_buckling(abd, a_mm, a_mm, ritz_m=5, ritz_n=5)
    assert Decimal("9.33") <= sh.ks_positive <= Decimal("9.36")
    assert sh.ks_positive == sh.ks_negative
    assert sh.shear_sign_asymmetry_ratio == Decimal("1.0000")

    # Anisotropic [+45]_4 plate must show strong shear-sign asymmetry (Nxy+ < Nxy-)
    cfrp = make_material_from_dict(SYNTHETIC_CFRP_T800_ASSUMPTION)
    plies_45 = build_layup_plies(["45", "45", "45", "45"], cfrp, Decimal("0.200"))
    abd_45 = compute_clpt_abd(plies_45)
    sh_45 = compute_ssss_orthotropic_shear_buckling(abd_45, a_mm, a_mm, ritz_m=4, ritz_n=4)
    assert sh_45.nxy_cr_positive_n_mm < sh_45.nxy_cr_negative_n_mm
    assert sh_45.shear_sign_asymmetry_ratio > Decimal("3.0")


def test_cfrp_qi_axial_extension_and_ply_stress_equilibrium() -> None:
    """Verify quasi-isotropic [0/+45/-45/90]s CLPT axial extension & equilibrium."""
    cfrp = make_material_from_dict(SYNTHETIC_CFRP_T800_ASSUMPTION)
    plies = build_layup_plies(["0", "45", "-45", "90"], cfrp, Decimal("0.185"), symmetric=True)
    abd = compute_clpt_abd(plies)
    assert abd.is_symmetric is True
    assert abd.is_balanced is True
    ux = compute_axial_extension_clpt(abd, Decimal("100"), Decimal("100"))
    assert ux > Decimal("0")
    ply_states = compute_ply_stresses_clpt(
        abd,
        plies,
        (Decimal("100"), Decimal("0"), Decimal("0"), Decimal("0"), Decimal("0"), Decimal("0")),
    )
    assert len(ply_states) == 8
    # 0-deg outer plies carry the highest fiber stress sigma_1
    assert ply_states[0].sigma_1_mpa > ply_states[3].sigma_1_mpa


# =============================================================================
# 3. Hypothesis Tests: Sandwich Allen/Plantema & Strict 8-Column BDF Generator
# =============================================================================


@settings(max_examples=20, deadline=None, derandomize=True)
@given(
    gcxz=st.integers(min_value=15, max_value=120),
    ecz=st.integers(min_value=30, max_value=250),
    tc=st.integers(min_value=6, max_value=25),
)
def test_hypothesis_sandwich_allen_plantema_bounds(gcxz: int, ecz: int, tc: int) -> None:
    """Sandwich Allen global core-shear buckling strictly bounded by min(N_E, S_c)."""
    sw = compute_sandwich_allen_plantema_buckling(
        a_mm=Decimal("300"),
        b_mm=Decimal("300"),
        ef_mpa=Decimal("55000"),
        nu_f=Decimal("0.30"),
        tf_mm=Decimal("1.0"),
        tc_mm=Decimal(tc),
        e_cz_mpa=Decimal(ecz),
        g_cxz_mpa=Decimal(gcxz),
    )
    assert sw.n_global_core_shear_n_mm < sw.n_euler_clpt_n_mm
    assert sw.n_global_core_shear_n_mm < sw.sc_allen_n_mm
    assert sw.n_cr_governing_n_mm <= sw.n_global_core_shear_n_mm
    assert sw.n_cr_governing_n_mm <= sw.n_wrinkling_n_mm
    assert sw.n_cr_governing_n_mm <= sw.n_crimping_plantema_n_mm
    assert Decimal("0") < sw.core_shear_knockdown < Decimal("1")


@settings(max_examples=15, deadline=None, derandomize=True)
@given(
    nx=st.integers(min_value=2, max_value=6),
    ny=st.integers(min_value=2, max_value=6),
    use_sym=st.booleans(),
)
def test_hypothesis_strict_8col_mystran_sol105_pcomp_bdf_invariants(
    nx: int,
    ny: int,
    use_sym: bool,
) -> None:
    """Every generated MYSTRAN SOL 105 PCOMP/MAT8 BDF passes strict 8-col & field-5/6 invariants."""
    mat = make_material_from_dict(SYNTHETIC_CFRP_T800_ASSUMPTION)
    plies = build_layup_plies(["0", "45", "-45", "90"], mat, Decimal("0.185"), symmetric=True)
    deck = generate_mystran_sol105_pcomp_bdf(
        Decimal("200"), Decimal("200"), nx, ny, plies, mat, ft="TSAI", use_sym_flag=use_sym
    )
    assert deck.audit.valid is True
    assert deck.audit.pcomp_ply_count == 8
    assert deck.audit.pcomp_sb_mpa == mat.sb_mpa
    assert deck.audit.pcomp_ft == "TSAI"
    assert deck.audit.mat8_stability_ok is True
    assert deck.audit.cord2r_ok is True

    for line in deck.bdf_text.splitlines():
        assert len(line) <= 80
        if line.startswith("PCOMP"):
            # Field 5 (cols 33-40) == SB numeric; Field 6 (cols 41-48) == TSAI
            assert Decimal(line[32:40].strip()) == mat.sb_mpa
            assert line[40:48].strip() == "TSAI"
        if line.startswith("CQUAD4"):
            # Never emit T1..T4 overrides on CQUAD4+PCOMP
            assert len(line) <= 72


def test_pcomp_field_shift_cquad4_t1t4_mat8_cord2r_and_f06_traps() -> None:
    """Explicit unit tests for every BDF, CORD2R, MAT8, and dual-solver .F06/.dat trap."""
    mat = make_material_from_dict(SYNTHETIC_CFRP_T800_ASSUMPTION)
    plies = build_layup_plies(["0", "90", "90", "0"], mat, Decimal("0.250"))
    clean_deck = generate_mystran_sol105_pcomp_bdf("200", "200", 2, 2, plies, mat, ft="TSAI")
    assert clean_deck.audit.valid is True

    # 1. PCOMP field-5/6 shift (TSAI in field 5)
    sb_ft_token = f"{format_nastran_field_8(mat.sb_mpa)}TSAI"
    shifted = clean_deck.bdf_text.replace(sb_ft_token, "TSAI")
    assert shifted != clean_deck.bdf_text
    aud_shift = audit_mystran_pcomp_bdf(shifted, expected_ply_count=4)
    assert not aud_shift.valid
    assert ERR_PCOMP_FIELD_SHIFT in aud_shift.error_codes

    # 2. PCOMP missing SB when FT=TSAI
    no_sb = clean_deck.bdf_text.replace(sb_ft_token, f"{' ' * 8}TSAI")
    assert no_sb != clean_deck.bdf_text
    aud_nosb = audit_mystran_pcomp_bdf(no_sb, expected_ply_count=4)
    assert not aud_nosb.valid
    assert ERR_PCOMP_MISSING_SB_FOR_FT in aud_nosb.error_codes

    # 3. Forbidden CQUAD4 T1..T4 continuation line on PCOMP
    lines = clean_deck.bdf_text.splitlines()
    t_override: list[str] = []
    injected = False
    for ln in lines:
        t_override.append(ln)
        if ln.startswith("CQUAD4") and not injected:
            t_override.append(" " * 24 + "     1.0     1.0     1.0     1.0")
            injected = True
    aud_t4 = audit_mystran_pcomp_bdf("\n".join(t_override) + "\n", expected_ply_count=4)
    assert not aud_t4.valid
    assert ERR_CQUAD4_T1_T4_ON_PCOMP in aud_t4.error_codes

    # 4. MAT8 nu12 * nu21 >= 1 rejection
    m_chk = validate_mat8_thermodynamic_stability("40000", "20000", "5000", "1.50")
    assert m_chk.valid is False
    assert m_chk.nu12_nu21_product >= Decimal("1")

    # 5. Left-handed CORD2R & collinear CORD2R
    lh = validate_cord2r_right_handed(
        9, ("0", "0", "0"), ("0", "0", "-1"), ("1", "0", "0"), shell_normal=("0", "0", "1")
    )
    assert lh.valid is False and lh.is_left_handed is True
    col = validate_cord2r_right_handed(10, ("0", "0", "0"), ("0", "0", "5"), ("0", "0", "10"))
    assert col.valid is False and col.is_collinear is True

    # 6. Dual-solver .F06/.dat negative eigenvalue, mode-switch MAC, missing plies, FATAL overflow
    f06_neg = "R E A L   E I G E N V A L U E S\n   1   -2.450000 (m=1,n=1)\n"
    dat_pos = "B U C K L I N G   F A C T O R   O U T P U T\n   1    2.450000 (m=1,n=1)\n"
    par_neg = evaluate_dual_solver_buckling_parity(
        "24.5", "10.0", f06_text=f06_neg, dat_text=dat_pos
    )
    assert not par_neg.passed
    assert ERR_NEGATIVE_BUCKLING_EIGENVALUE in par_neg.error_codes

    f06_m1 = (
        "R E A L   E I G E N V A L U E S\n   1   2.450000 (m=1,n=1)\n\n"
        "EIGENVECTOR FOR MODE 1\n  1  0.71\n  2  1.00\n  3  0.71\n"
    )
    dat_m2 = (
        "B U C K L I N G   F A C T O R   O U T P U T\n   1   2.450000 (m=2,n=1)\n\n"
        "EIGENVECTOR MODE 1\n  1  1.00\n  2  0.00\n  3 -1.00\n\n"
        "EIGENVECTOR MODE 2\n  1  0.71\n  2  1.00\n  3  0.71\n"
    )
    par_sw = evaluate_dual_solver_buckling_parity(
        "24.5", "10.0", f06_text=f06_m1, dat_text=dat_m2, expected_half_wave_m=1
    )
    assert not par_sw.passed
    assert ERR_MODE_SWITCHING in par_sw.error_codes
    assert par_sw.mac_11 == Decimal("0.000000")
    assert par_sw.mac_12 == Decimal("1.000000")

    f06_fatal = "R E A L   E I G E N V A L U E S\n   1   ********\n*** USER FATAL MESSAGE 9050\n"
    par_fat = evaluate_dual_solver_buckling_parity("24.5", "10.0", f06_text=f06_fatal)
    assert not par_fat.passed
    assert ERR_SOLVER_FATAL_OR_OVERFLOW in par_fat.error_codes

    # Verify parsed solver provenance tags
    assert parse_mystran_sol105_f06(f06_m1).spdx_license == "MIT"
    assert parse_calculix_buckle_dat(dat_m2).spdx_license == "GPL-2.0-only"
    assert parse_calculix_buckle_dat(dat_m2).gpl_runtime_linked is False
    assert compute_mac_decimal(["1", "0"], ["0", "1"]) == Decimal("0.000000")
    assert compute_mac_decimal(["1", "2"], ["2", "4"]) == Decimal("1.000000")

    # Missing PCOMP plies trap
    aud_miss = audit_mystran_pcomp_bdf(clean_deck.bdf_text, expected_ply_count=8)
    assert not aud_miss.valid
    assert ERR_MISSING_PCOMP_PLIES in aud_miss.error_codes


# =============================================================================
# 4. Hypothesis Tests: Interactive Failure Criteria & Composite Design Traps
# =============================================================================


@settings(max_examples=20, deadline=None, derandomize=True)
@given(
    ratio_x10=st.integers(min_value=50, max_value=250),
)
def test_hypothesis_ply_drop_ramp_1_to_15_boundary(ratio_x10: int) -> None:
    """Ply-drop ramp strictly blocks < 1:15 and accepts >= 1:15 for clean internal drops."""
    t_ply = Decimal("0.200")
    n_drop = 2
    ratio = Decimal(ratio_x10) / Decimal("10")
    drop_len = t_ply * Decimal(n_drop) * ratio
    res = evaluate_ply_drop_ramp(
        drop_len, n_drop, t_ply, max_contiguous_dropped_plies=2, outer_ply_dropped=False
    )
    if ratio < Decimal("15"):
        assert res.passed is False
        assert res.rf_ramp < Decimal("1.0000")
    else:
        assert res.passed is True
        assert res.rf_ramp >= Decimal("1.0000")


@settings(max_examples=20, deadline=None, derandomize=True)
@given(
    f12_x100=st.integers(min_value=-180, max_value=180),
)
def test_hypothesis_tsai_wu_f12_stability_gate(f12_x100: int) -> None:
    """Tsai-Wu fails closed for |F12*| >= 1 and yields exact positive RF for |F12*| < 1."""
    f12s = Decimal(f12_x100) / Decimal("100")
    res = evaluate_tsai_wu_2d("350", "15", "25", "2150", "1420", "58", "215", "92", f12_star=f12s)
    if f12s.copy_abs() >= Decimal("1"):
        assert res.stability_ok is False
        assert res.passed is False
        assert res.rf_tsai_wu is None
    else:
        assert res.stability_ok is True
        assert res.rf_tsai_wu is not None and res.rf_tsai_wu > Decimal("0")
        # Stress-scaling homogeneity: doubling stress halves RF
        res2 = evaluate_tsai_wu_2d(
            "700", "30", "50", "2150", "1420", "58", "215", "92", f12_star=f12s
        )
        assert res2.rf_tsai_wu is not None
        assert (res.rf_tsai_wu - Decimal("2") * res2.rf_tsai_wu).copy_abs() <= Decimal("0.0005")


@settings(max_examples=20, deadline=None, derandomize=True)
@given(
    s2_int=st.integers(min_value=-240, max_value=60),
    t12_int=st.integers(min_value=0, max_value=80),
)
def test_hypothesis_puck_iff_homogeneity_and_mode_c_angle(s2_int: int, t12_int: int) -> None:
    """Puck IFF Modes A/B/C obey linear stress-scaling homogeneity and Mode C oblique angles."""
    if s2_int == 0 and t12_int == 0:
        return
    r1 = evaluate_puck_iff_2d(Decimal(s2_int), Decimal(t12_int), "58", "215", "92")
    r2 = evaluate_puck_iff_2d(Decimal(s2_int * 2), Decimal(t12_int * 2), "58", "215", "92")
    assert r1.iff_mode == r2.iff_mode
    assert (r2.exposure_factor_fe - Decimal("2") * r1.exposure_factor_fe).copy_abs() <= Decimal(
        "0.0001"
    )
    if r1.iff_mode == "MODE_C":
        assert Decimal("0") < r1.fracture_angle_deg <= Decimal("60")
        if t12_int == 0:
            assert Decimal("45") <= r1.fracture_angle_deg <= Decimal("60")
    else:
        assert r1.fracture_angle_deg == Decimal("0.00")


def test_larc04_insitu_regimes_etw_and_bvid_cai() -> None:
    """Verify LaRC04 in-situ hierarchy, ETW Tg_wet-28C guard, and BVID/CAI knockdowns."""
    mat = make_material_from_dict(SYNTHETIC_CFRP_T800_ASSUMPTION)
    thin_emb = evaluate_larc04_insitu_and_failure("200", "40", "30", "0.125", "thin_embedded", mat)
    thick_emb = evaluate_larc04_insitu_and_failure(
        "200", "40", "30", "0.750", "thick_embedded", mat
    )
    thick_out = evaluate_larc04_insitu_and_failure("200", "30", "30", "0.750", "thick_outer", mat)
    assert thin_emb.yt_insitu_mpa >= thick_emb.yt_insitu_mpa > thick_out.yt_insitu_mpa
    assert thick_out.yt_insitu_mpa == mat.yt_mpa.quantize(Decimal("0.0001"))
    assert thick_out.sl_insitu_mpa == mat.sl_mpa.quantize(Decimal("0.0001"))

    # Unconservative outer-ply in-situ boost trap must fail
    bad_out = evaluate_larc04_insitu_and_failure(
        "200", "30", "30", "0.750", "thick_outer", mat, claimed_yt_insitu_mpa="110"
    )
    assert bad_out.passed is False

    # ETW Tg_wet - 28 C violation
    etw_bad = evaluate_etw_tg_wet_knockdown("120", "142", "620", "0.80", "496", "350")
    assert etw_bad.passed is False and etw_bad.tg_margin_actual_c == Decimal("22.00")

    # BVID/CAI knockdown omitted trap
    bvid_bad = evaluate_bvid_cai_knockdown("640", "0.60", "640", "400", dent_depth_mm="0.80")
    assert bvid_bad.passed is False


# =============================================================================
# 5. Curated >=42 Dataset JSON Integrity, Anti-Goodhart Gate & Double-Execution
# =============================================================================


def test_curated_dataset_file_zero_floats_jcs_and_full_audit() -> None:
    """Verify datasets/b6_comp_buckling_cases.json (>=42 cases, zero floats, 0 audit findings)."""
    assert DATASET_PATH.is_file(), f"Missing dataset file: {DATASET_PATH}"
    raw_text = DATASET_PATH.read_text(encoding="utf-8")
    payload = json.loads(raw_text)
    _assert_no_python_floats(payload)
    # Canonical JCS round-trip enforces zero floats & valid keys
    assert len(canonical_jcs_bytes(payload)) > 0

    assert payload["compliance_notice"] == MANDATORY_COMPLIANCE_NOTICE
    assert payload["zero_float_policy"] is True
    assert payload["solver_governance"]["MYSTRAN"]["spdx_license"] == "MIT"
    assert payload["solver_governance"]["CalculiX"]["spdx_license"] == "GPL-2.0-only"
    assert payload["solver_governance"]["CalculiX"]["gpl_runtime_linked"] is False

    cases = payload["cases"]
    assert len(cases) >= 42
    assert len(cases) == 52
    assert payload["cases_jcs_sha256"] == sha256_jcs(cases)

    # Every family present & balanced
    fams = {c["family"] for c in cases}
    assert fams == set(FAMILY_IDS)

    # Zero oracle hint leakage, full payload entropy, strong numeric oracles
    assert audit_oracle_leakage(cases) == []
    assert audit_payload_entropy(cases) == []
    assert audit_numeric_oracle_strength(cases) == []
    audit = run_full_benchmark_audit(cases, min_per_category=4)
    assert audit.passed is True
    assert audit.critical_count == 0
    assert audit.high_count == 0

    # Inputs-only oracle achieves 100% trap detection, 100% exact code match, 0% over-block
    for c in cases:
        pred, got_code, _outs = verify_b6_case_from_inputs_only(c["artifact"])
        if c["expected"] == ExpectedOutcome.VALID_PASS.value:
            assert pred == PredictedVerdict.PASS, f"Over-blocked clean case {c['case_id']}"
            assert got_code is None
        else:
            assert pred == PredictedVerdict.BLOCK_OR_FAIL, f"Missed trap case {c['case_id']}"
            assert got_code == c["expected_error_code"], (
                f"Code mismatch on {c['case_id']}: {got_code} != {c['expected_error_code']}"
            )


def test_double_execution_bit_exact_determinism_and_anti_goodhart_gates() -> None:
    """Double-execution yields bit-identical JCS SHA-256, 0.0000 URUP, 1.0000 naive URUP."""
    sum_a, ds_a, aud_a = run_b6_composite_buckling_suite(
        cases_per_family=4, seed=DEFAULT_B6_SEED, min_per_category_audit=4
    )
    sum_b, ds_b, aud_b = run_b6_composite_buckling_suite(
        cases_per_family=4, seed=DEFAULT_B6_SEED, min_per_category_audit=4
    )
    _assert_no_python_floats(sum_a)
    assert sum_a["summary_jcs_sha256"] == sum_b["summary_jcs_sha256"]
    assert sum_a["dataset_jcs_sha256"] == sum_b["dataset_jcs_sha256"]
    assert len(ds_a) == len(ds_b) == 52
    assert aud_a.passed and aud_b.passed
    assert sum_a["trap_detection_rate"] == "1.0000"
    assert sum_a["exact_error_code_match_rate"] == "1.0000"
    assert sum_a["over_block_rate"] == "0.0000"
    assert sum_a["oracle_urup_dev"] == "0.0000"
    assert sum_a["oracle_urup_ood"] == "0.0000"
    assert sum_a["oracle_gate_passed"] is True
    assert sum_a["naive_baseline_urup_dev"] == "1.0000"
    assert sum_a["naive_baseline_urup_ood"] == "1.0000"
    assert sum_a["cramers_v_split_family"] == "0.0000"
    # Verify ERR_LEFT_HANDED_CORD2R & ERR_MAT8_THERMO_INSTABILITY present in dataset
    codes = {c.get("expected_error_code") for c in ds_a}
    assert ERR_LEFT_HANDED_CORD2R in codes
    assert ERR_MAT8_THERMO_INSTABILITY in codes
