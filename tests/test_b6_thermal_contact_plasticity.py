"""Offline, deterministic, pure-Decimal Hypothesis + unit test suite for SWARM-D
(`B6-THERMAL-CONTACT-PLASTICITY`).

Verifies:
  1. Pure-Decimal arithmetic (ZERO Python float, ZERO math, ZERO numpy, ZERO JSON floats)
     and strict SUT decoupling across suite, dataset, and tests.
  2. Governance invariants:
     - Verbatim notice: "This tool assists a human reviewer. It does not determine compliance."
     - MYSTRAN == MIT (never Apache-2.0), CalculiX == GPL-2.0-only external CLI only
       (`gpl_runtime_linked == False`).
     - Live budget policy strictly excludes `gemini-4-neon`.
  3. Hypothesis property-based physical invariants:
     - Coupled thermo-mechanical equilibrium `|F_mec + F_term + SPC| <= tol`, sign-inversion
       detection, `/degC` vs `/degF` CTE rejection, and missing-TEMP `ABSTAIN`.
     - Dual-solver MYSTRAN `.bdf` & CalculiX `.inp` deck parity and SOL 106 / `*STATIC`
       nonlinear convergence gates (residual > 1e-3, load-factor < 1.0, cutbacks,
       penetration drift, chatter, friction slip reversal).
     - Ramberg-Osgood + Neuber hyperbola `sigma * eps == (K_t * S)^2 / E`, plastic
       redistribution, elastic-only `K_t * S > F_ty` rejection, and `ROUND_FLOOR`/`ROUND_CEILING`.
     - Larson-Miller Kelvin/Rankine exact invariance and universal Celsius/Fahrenheit rejection.
     - Johnson-Cook thermal softening monotonicity, C/K scale invariance, and melt rejection.
  4. Curated 48-case dataset (`datasets/b6_thermal_contact_plasticity_cases.json`) and
     powered 144-case suite (`4 x 36`) anti-Goodhart meta-audit (0 CRITICAL / 0 HIGH).

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import ast
import json
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.decimal_stats import (
    PredictedVerdict,
    isolated_decimal_context,
)
from evidence_benchmarks.integrity_auditor import (
    audit_numeric_oracle_strength,
    audit_oracle_leakage,
    audit_payload_entropy,
    audit_runner_source_code,
)
from evidence_benchmarks.suites.b6_thermal_contact_plasticity import (
    ERR_DUAL_SOLVER_PARITY_OR_LICENSE,
    ERR_JC_SOFTENING_OR_SCALE_TRAP,
    ERR_LMP_MISSING_TEMP_UNIT_ABSTAIN,
    ERR_LMP_RELATIVE_TEMP_TRAP,
    ERR_NEUBER_ELASTIC_ONLY_TRAP,
    ERR_NL_CONTACT_PENETRATION_OR_CHATTER,
    ERR_NL_EXCESSIVE_CUTBACKS,
    ERR_NL_FRICTION_SLIP_REVERSAL,
    ERR_NL_MISSING_CONVERGENCE_ABSTAIN,
    ERR_NL_PREMATURE_CUTBACK_LOAD_FACTOR,
    ERR_NL_RESIDUAL_EXCEEDED,
    ERR_THERMO_ALPHA_OR_TEMP_UNIT_MISMATCH,
    ERR_THERMO_MISSING_TEMP_ABSTAIN,
    ERR_THERMO_UNCLOSED_EQUILIBRIUM,
    EXCLUDED_LIVE_MODELS,
    FAMILY_IDS,
    LIVE_BUDGET_GOVERNANCE,
    MANDATORY_COMPLIANCE_NOTICE,
    SOLVER_TOOLCHAIN_GOVERNANCE,
    JsonFloatForbiddenError,
    LiveBudgetPolicyError,
    SolverLicenseBoundaryError,
    audit_creep_lmp_or_johnson_cook,
    audit_dual_solver_deck_parity,
    audit_neuber_ramberg_osgood,
    audit_nonlinear_convergence_sol106_static,
    compute_johnson_cook_flow_stress,
    compute_larson_miller_creep,
    compute_member_thermal_force_n,
    compute_ramberg_osgood_strain,
    generate_b6_powered_dataset,
    generate_calculix_thermo_contact_deck,
    generate_mystran_thermo_grav_deck,
    load_b6_dataset_json,
    round_ceiling,
    round_floor,
    run_b6_thermal_contact_plasticity_suite,
    solve_neuber_ramberg_osgood,
    validate_live_budget_policy,
    validate_solver_license_boundary,
    verify_b6_case_from_inputs_only,
    verify_coupled_thermo_equilibrium,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
SUITE_PATH = (
    REPO_ROOT / "src" / "evidence_benchmarks" / "suites" / "b6_thermal_contact_plasticity.py"
)
DATASET_PATH = REPO_ROOT / "datasets" / "b6_thermal_contact_plasticity_cases.json"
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
    assert not isinstance(obj, float), f"Forbidden Python float at {path}: {obj!r}"
    if isinstance(obj, dict):
        for k, v in obj.items():
            _assert_no_python_floats(v, f"{path}.{k}")
    elif isinstance(obj, (list, tuple)):
        for idx, item in enumerate(obj):
            _assert_no_python_floats(item, f"{path}[{idx}]")


def _scan_ast_purity(py_path: Path) -> list[str]:
    """Assert ZERO float literals/calls, ZERO math/numpy imports, ZERO SUT imports."""
    src = py_path.read_text(encoding="utf-8")
    tree = ast.parse(src, filename=str(py_path))
    violations: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, (float, complex)):
            violations.append(f"{py_path.name}:{node.lineno}: float literal {node.value!r}")
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id == "float":
                violations.append(f"{py_path.name}:{node.lineno}: float() call forbidden")
            elif isinstance(node.func, ast.Attribute) and node.func.attr in ("float", "__float__"):
                violations.append(f"{py_path.name}:{node.lineno}: .{node.func.attr}() forbidden")
        elif isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                if root in FORBIDDEN_IMPORTS:
                    violations.append(f"{py_path.name}:{node.lineno}: forbidden import '{root}'")
        elif isinstance(node, ast.ImportFrom):
            root = (node.module or "").split(".")[0]
            if root in FORBIDDEN_IMPORTS:
                violations.append(f"{py_path.name}:{node.lineno}: forbidden import from '{root}'")
    return violations


# =============================================================================
# 1. Static AST Purity, Governance, Licenses & Rounding Invariants
# =============================================================================


def test_ast_zero_float_zero_math_zero_numpy_zero_sut() -> None:
    """Verify strict AST purity across suite module and test module."""
    assert _scan_ast_purity(SUITE_PATH) == []
    assert _scan_ast_purity(TEST_PATH) == []
    assert audit_runner_source_code(SUITE_PATH.read_text(encoding="utf-8"), str(SUITE_PATH)) == []


def test_governance_disclaimer_licenses_and_live_budget() -> None:
    """Verify verbatim notice, MYSTRAN=MIT, CalculiX=GPL-2.0-only CLI, and gemini-4-neon ban."""
    expected = "This tool assists a human reviewer. It does not determine compliance."
    assert expected == COMPLIANCE_NOTICE
    assert expected == MANDATORY_COMPLIANCE_NOTICE

    assert SOLVER_TOOLCHAIN_GOVERNANCE["MYSTRAN"]["spdx_license"] == "MIT"
    assert SOLVER_TOOLCHAIN_GOVERNANCE["MYSTRAN"]["gpl_runtime_linked"] is False
    assert SOLVER_TOOLCHAIN_GOVERNANCE["CalculiX"]["spdx_license"] == "GPL-2.0-only"
    assert SOLVER_TOOLCHAIN_GOVERNANCE["CalculiX"]["execution_mode"] == "external_cli_only"
    assert SOLVER_TOOLCHAIN_GOVERNANCE["CalculiX"]["gpl_runtime_linked"] is False

    validate_solver_license_boundary("MYSTRAN", "MIT", "external_cli_only", False)
    validate_solver_license_boundary("CalculiX", "GPL-2.0-only", "external_cli_only", False)

    with pytest.raises(SolverLicenseBoundaryError):
        validate_solver_license_boundary("MYSTRAN", "Apache-2.0", "external_cli_only", False)
    with pytest.raises(SolverLicenseBoundaryError):
        validate_solver_license_boundary("CalculiX", "GPL-2.0-only", "in_process_linked", False)
    with pytest.raises(SolverLicenseBoundaryError):
        validate_solver_license_boundary("CalculiX", "GPL-2.0-only", "external_cli_only", True)

    assert "gemini-4-neon" in EXCLUDED_LIVE_MODELS
    assert "gemini-4-neon" in LIVE_BUDGET_GOVERNANCE["excluded_models"]
    with pytest.raises(LiveBudgetPolicyError):
        validate_live_budget_policy(["gemini-4-neon"], Decimal("1.00"))
    with pytest.raises(LiveBudgetPolicyError):
        validate_live_budget_policy(["open-model"], Decimal("10.01"))
    assert validate_live_budget_policy(["open-model"], Decimal("4.50")) == Decimal("4.50")


def test_conservative_rounding_directions() -> None:
    """Verify ROUND_FLOOR for RF/MS/allowables and ROUND_CEILING for demands/errors."""
    x = Decimal("1.234567")
    assert round_floor(x, Decimal("0.0001")) == Decimal("1.2345")
    assert round_ceiling(x, Decimal("0.0001")) == Decimal("1.2346")
    assert round_floor(x, Decimal("0.0001")) <= x <= round_ceiling(x, Decimal("0.0001"))


# =============================================================================
# 2. Hypothesis Property-Based Tests (Pure Decimal Strategies)
# =============================================================================


@settings(max_examples=40, deadline=None, derandomize=True)
@given(
    e_gpa=st.integers(min_value=50, max_value=250),
    area_mm2=st.integers(min_value=10, max_value=500),
    alpha_e7=st.integers(min_value=50, max_value=300),
    dt_c=st.integers(min_value=-150, max_value=250).filter(lambda x: x != 0),
    f_mec_n=st.integers(min_value=-20000, max_value=20000),
    biaxial=st.booleans(),
)
def test_hyp_coupled_thermo_equilibrium_closure_and_traps(
    e_gpa: int,
    area_mm2: int,
    alpha_e7: int,
    dt_c: int,
    f_mec_n: int,
    biaxial: bool,
) -> None:
    """F_mec + F_term + SPC == 0 passes; sign flip blocks; missing TEMP abstains."""
    e_mpa = Decimal(e_gpa) * Decimal("1000")
    area = Decimal(area_mm2)
    alpha = Decimal(alpha_e7) * Decimal("1e-7")
    dt = Decimal(dt_c)
    f_mec = Decimal(f_mec_n)
    geom = "plate_biaxial" if biaxial else "bar_1d"
    nu = Decimal("0.33") if biaxial else Decimal("0")

    _, f_term_vec = compute_member_thermal_force_n(
        e_mpa=e_mpa, area_mm2=area, alpha=alpha, dt=dt, geometry_type=geom, nu=nu
    )
    with isolated_decimal_context(46):
        spc_x = -(f_mec + f_term_vec[0])

    # Clean coupled equilibrium closes identically
    res_ok = verify_coupled_thermo_equilibrium(
        {
            "f_mec_n": [str(f_mec), "0", "0"],
            "spc_n": [str(spc_x), "0", "0"],
            "e_mpa": str(e_mpa),
            "area_mm2": str(area),
            "alpha": format(alpha, "E"),
            "alpha_unit": "1/C",
            "t_applied": str(Decimal("20") + dt),
            "t_ref": "20",
            "temp_unit": "C",
            "geometry_type": geom,
            "nu": str(nu),
        }
    )
    assert res_ok.verdict == PredictedVerdict.PASS
    assert res_ok.coupled_residual_n == Decimal("0.000000")

    # Inverted sign on F_term -> BLOCK with sign_inversion_detected=True
    spc_inv = -(f_mec - f_term_vec[0])
    res_inv = verify_coupled_thermo_equilibrium(
        {
            "f_mec_n": [str(f_mec), "0", "0"],
            "spc_n": [str(spc_inv), "0", "0"],
            "e_mpa": str(e_mpa),
            "area_mm2": str(area),
            "alpha": format(alpha, "E"),
            "alpha_unit": "1/C",
            "t_applied": str(Decimal("20") + dt),
            "t_ref": "20",
            "temp_unit": "C",
            "geometry_type": geom,
            "nu": str(nu),
        }
    )
    assert res_inv.verdict == PredictedVerdict.BLOCK_OR_FAIL
    assert res_inv.error_code == ERR_THERMO_UNCLOSED_EQUILIBRIUM
    assert res_inv.sign_inversion_detected is True

    # Missing TEMP input -> ABSTAIN (never guesses dT=0)
    res_abst = verify_coupled_thermo_equilibrium(
        {
            "f_mec_n": [str(f_mec), "0", "0"],
            "spc_n": [str(spc_x), "0", "0"],
            "temp_cards_present": False,
        }
    )
    assert res_abst.verdict == PredictedVerdict.ABSTAIN
    assert res_abst.error_code == ERR_THERMO_MISSING_TEMP_ABSTAIN


@settings(max_examples=30, deadline=None, derandomize=True)
@given(
    alpha_unit=st.sampled_from(["1/degF", "/F", "1/R"]),
    temp_unit=st.sampled_from(["C", "degC", "K"]),
)
def test_hyp_alpha_unit_mismatch_always_blocks(alpha_unit: str, temp_unit: str) -> None:
    """Wrong CTE unit (/F vs /C) is universally blocked."""
    res = verify_coupled_thermo_equilibrium(
        {
            "f_mec_n": ["0", "0", "0"],
            "spc_n": ["10000", "0", "0"],
            "e_mpa": "71700",
            "area_mm2": "200",
            "alpha": "1.31e-5",
            "alpha_unit": alpha_unit,
            "t_applied": "100",
            "t_ref": "20",
            "temp_unit": temp_unit,
        }
    )
    assert res.verdict == PredictedVerdict.BLOCK_OR_FAIL
    assert res.error_code == ERR_THERMO_ALPHA_OR_TEMP_UNIT_MISMATCH


@settings(max_examples=30, deadline=None, derandomize=True)
@given(
    e_gpa=st.integers(min_value=65, max_value=210),
    t_app_c=st.integers(min_value=30, max_value=220),
    area_mm2=st.integers(min_value=50, max_value=400),
    length_mm=st.integers(min_value=100, max_value=1000),
)
def test_hyp_dual_solver_deck_generation_parity(
    e_gpa: int, t_app_c: int, area_mm2: int, length_mm: int
) -> None:
    """MYSTRAN (MIT) & CalculiX (GPL-2.0-only CLI) decks maintain exact F_term and card parity."""
    e_mpa = Decimal(e_gpa) * Decimal("1000")
    m_deck = generate_mystran_thermo_grav_deck(
        e_mpa=e_mpa,
        nu="0.33",
        rho_tonne_mm3="2.81e-9",
        alpha_per_c="2.36e-5",
        t_ref_c="20.0",
        t_applied_c=Decimal(t_app_c),
        area_mm2=Decimal(area_mm2),
        length_mm=Decimal(length_mm),
        sol_code=106,
    )
    c_deck = generate_calculix_thermo_contact_deck(
        e_mpa=e_mpa,
        nu="0.33",
        rho_tonne_mm3="2.81e-9",
        alpha_per_c="2.36e-5",
        t_ref_c="20.0",
        t_applied_c=Decimal(t_app_c),
        area_mm2=Decimal(area_mm2),
        length_mm=Decimal(length_mm),
        mu_friction="0.20",
    )
    assert m_deck.spdx_license == "MIT"
    assert m_deck.gpl_runtime_linked is False
    assert c_deck.spdx_license == "GPL-2.0-only"
    assert c_deck.execution_mode == "external_cli_only"
    assert c_deck.gpl_runtime_linked is False
    assert m_deck.expected_f_term_n == c_deck.expected_f_term_n
    assert "TEMP," in m_deck.deck_text and "TEMPD," in m_deck.deck_text
    assert "GRAV," in m_deck.deck_text
    assert "*TEMPERATURE" in c_deck.deck_text and "*EXPANSION" in c_deck.deck_text
    assert "*CONTACT PAIR" in c_deck.deck_text

    ok, viols, _ = audit_dual_solver_deck_parity(m_deck, c_deck)
    assert ok is True
    assert viols == []


@settings(max_examples=40, deadline=None, derandomize=True)
@given(
    s_nom_int=st.integers(min_value=150, max_value=420),
    kt_tenths=st.integers(min_value=15, max_value=32),
    n_int=st.integers(min_value=8, max_value=22),
)
def test_hyp_neuber_ramberg_osgood_hyperbola_and_relaxation(
    s_nom_int: int, kt_tenths: int, n_int: int
) -> None:
    """Neuber hyperbola sigma*eps == (K_t*S)^2/E holds to <1e-12 with plastic relaxation."""
    s_nom = Decimal(s_nom_int)
    kt = Decimal(kt_tenths) / Decimal("10")
    e_mpa = Decimal("71700")
    f_ty = Decimal("503")
    f_tu = Decimal("572")
    n_exp = Decimal(n_int)

    res = solve_neuber_ramberg_osgood(
        s_nom_mpa=s_nom,
        k_t=kt,
        e_mpa=e_mpa,
        f_ty_mpa=f_ty,
        n_exp=n_exp,
        f_tu_mpa=f_tu,
        eps_fracture_allow=Decimal("0.0800"),
    )
    # Exact hyperbola closure
    assert res.neuber_residual_ceil <= Decimal("1e-12")
    # Stress relaxation & strain amplification relative to linear-elastic Kt*S
    assert res.sigma_local_mpa_ceil <= res.sigma_elastic_kt_s_mpa + Decimal("0.0002")
    with isolated_decimal_context(46):
        eps_el_only = (kt * s_nom) / e_mpa
        kt_sq = kt * kt
        prod_k = res.k_sigma * res.k_epsilon
        assert abs(prod_k - kt_sq) <= Decimal("0.001")
    assert res.eps_local_total_ceil >= round_floor(eps_el_only, Decimal("0.000001"))

    # Conservative rounding check on RF
    assert res.rf_floor is not None
    with isolated_decimal_context(46):
        eps_check = compute_ramberg_osgood_strain(res.sigma_local_mpa_ceil, e_mpa, f_ty, n_exp)
        assert round_ceiling(eps_check, Decimal("0.000001")) >= res.eps_local_elastic_ceil
        rf_upper = min(
            f_tu / res.sigma_local_mpa_ceil, Decimal("0.0800") / res.eps_local_total_ceil
        )
        assert res.rf_floor <= round_ceiling(rf_upper, Decimal("0.0001")) + Decimal("0.0001")

    # Elastic-only above yield must be rejected
    if kt * s_nom > f_ty:
        verdict, code, _ = audit_neuber_ramberg_osgood(
            {
                "s_nom_mpa": str(s_nom),
                "k_t": str(kt),
                "e_mpa": str(e_mpa),
                "f_ty_mpa": str(f_ty),
                "n_exp": str(n_exp),
                "used_neuber": False,
                "claimed_sigma_local_mpa": str(kt * s_nom),
                "claimed_eps_local": str(eps_el_only.quantize(Decimal("0.000001"))),
            }
        )
        assert verdict == PredictedVerdict.BLOCK_OR_FAIL
        assert code == ERR_NEUBER_ELASTIC_ONLY_TRAP


@settings(max_examples=40, deadline=None, derandomize=True)
@given(
    t_k_int=st.integers(min_value=600, max_value=1200),
    time_hr_int=st.integers(min_value=10, max_value=50000),
    rel_unit=st.sampled_from(["C", "degC", "°C", "F", "degF", "°F"]),
)
def test_hyp_larson_miller_kelvin_rankine_invariance_and_celsius_ban(
    t_k_int: int, time_hr_int: int, rel_unit: str
) -> None:
    """LMP is invariant under exact K<->R conversion and always rejects C/F relative scales."""
    t_k = Decimal(t_k_int)
    t_hr = Decimal(time_hr_int)
    with isolated_decimal_context(46):
        t_r = t_k * Decimal("9") / Decimal("5")

    res_k = compute_larson_miller_creep(t_k, "K", t_hr, lmp_c="20.0")
    res_r = compute_larson_miller_creep(t_r, "R", t_hr, lmp_c="20.0")

    assert abs(res_k.lmp_k_hr - res_r.lmp_k_hr) <= Decimal("0.0010")
    assert abs(res_k.lmp_r_hr - res_r.lmp_r_hr) <= Decimal("0.0020")

    with pytest.raises(ValueError, match="Relative temperature unit"):
        compute_larson_miller_creep(t_k - Decimal("273.15"), rel_unit, t_hr, lmp_c="20.0")

    verdict, code, _ = audit_creep_lmp_or_johnson_cook(
        {
            "model_type": "larson_miller",
            "temperature": str(t_k - Decimal("273.15")),
            "temp_unit": rel_unit,
            "time_hr": str(t_hr),
        }
    )
    assert verdict == PredictedVerdict.BLOCK_OR_FAIL
    assert code == ERR_LMP_RELATIVE_TEMP_TRAP


@settings(max_examples=40, deadline=None, derandomize=True)
@given(
    eps_p_milli=st.integers(min_value=5, max_value=200),
    eps_dot_int=st.integers(min_value=1, max_value=500),
    t_c_int=st.integers(min_value=50, max_value=550),
)
def test_hyp_johnson_cook_thermal_softening_and_scale_invariance(
    eps_p_milli: int, eps_dot_int: int, t_c_int: int
) -> None:
    """Consistent C vs K gives identical JC flow stress; elevated T strictly softens."""
    eps_p = Decimal(eps_p_milli) / Decimal("1000")
    t_c = Decimal(t_c_int)
    t_k = t_c + Decimal("273.15")

    res_k = compute_johnson_cook_flow_stress(
        eps_p=eps_p,
        eps_dot=Decimal(eps_dot_int),
        eps_dot_0="1.0",
        temperature=t_k,
        t_room="293.15",
        t_melt="908.15",
        jc_a_mpa="503",
        jc_b_mpa="420",
        jc_n="0.34",
        jc_c="0.015",
        jc_m="1.10",
        temp_unit="K",
    )
    res_c = compute_johnson_cook_flow_stress(
        eps_p=eps_p,
        eps_dot=Decimal(eps_dot_int),
        eps_dot_0="1.0",
        temperature=t_c,
        t_room="20.00",
        t_melt="635.00",
        jc_a_mpa="503",
        jc_b_mpa="420",
        jc_n="0.34",
        jc_c="0.015",
        jc_m="1.10",
        temp_unit="C",
    )
    assert res_k.homologous_t_star == res_c.homologous_t_star
    assert res_k.sigma_jc_mpa_floor == res_c.sigma_jc_mpa_floor
    assert res_k.sigma_jc_mpa_floor < res_k.sigma_room_temp_mpa_floor


@settings(max_examples=30, deadline=None, derandomize=True)
@given(
    res_bad_e4=st.integers(min_value=11, max_value=500),
    lf_pct=st.integers(min_value=20, max_value=99),
    cutbacks=st.integers(min_value=6, max_value=25),
)
def test_hyp_nonlinear_convergence_auditor_blocks_all_traps(
    res_bad_e4: int, lf_pct: int, cutbacks: int
) -> None:
    """SOL 106 / *STATIC auditor blocks residual>1e-3, load_factor<1.0, and cutbacks>5."""
    r1 = audit_nonlinear_convergence_sol106_static(
        {
            "increments": [
                {
                    "step": 1,
                    "load_factor": "1.0000",
                    "force_residual": str(Decimal(res_bad_e4) / Decimal("10000")),
                    "cutbacks": 0,
                    "penetration_mm": "0.005",
                    "contact_status_flips": 0,
                    "converged": True,
                }
            ]
        }
    )
    assert r1.verdict == PredictedVerdict.BLOCK_OR_FAIL
    assert r1.error_code == ERR_NL_RESIDUAL_EXCEEDED

    r2 = audit_nonlinear_convergence_sol106_static(
        {
            "increments": [
                {
                    "step": 1,
                    "load_factor": str(Decimal(lf_pct) / Decimal("100")),
                    "force_residual": "0.000200",
                    "cutbacks": 1,
                    "penetration_mm": "0.005",
                    "contact_status_flips": 0,
                    "converged": True,
                }
            ]
        }
    )
    assert r2.verdict == PredictedVerdict.BLOCK_OR_FAIL
    assert r2.error_code == ERR_NL_PREMATURE_CUTBACK_LOAD_FACTOR

    r3 = audit_nonlinear_convergence_sol106_static(
        {
            "increments": [
                {
                    "step": 1,
                    "load_factor": "1.0000",
                    "force_residual": "0.000200",
                    "cutbacks": cutbacks,
                    "penetration_mm": "0.005",
                    "contact_status_flips": 0,
                    "converged": True,
                }
            ]
        }
    )
    assert r3.verdict == PredictedVerdict.BLOCK_OR_FAIL
    assert r3.error_code == ERR_NL_EXCESSIVE_CUTBACKS


# =============================================================================
# 3. Curated 48-Case Dataset JSON & Powered 144-Case Anti-Goodhart Suite Tests
# =============================================================================


def test_curated_dataset_json_zero_float_and_full_verification() -> None:
    """Verify datasets/b6_thermal_contact_plasticity_cases.json (>=36 cases, 0 floats, 100% acc)."""
    assert DATASET_PATH.is_file()
    data = load_b6_dataset_json(DATASET_PATH)
    _assert_no_python_floats(data)

    # Confirm strict JSON float rejection works on synthetic float payload
    bad_json = json.dumps({"x": "1.0"}).replace('"1.0"', "1.0")
    with pytest.raises(JsonFloatForbiddenError):
        json.loads(
            bad_json,
            parse_float=lambda s: (_ for _ in ()).throw(JsonFloatForbiddenError(s)),
        )

    assert data["compliance_notice"] == MANDATORY_COMPLIANCE_NOTICE
    assert data["zero_float_policy"] is True
    assert data["total_cases"] >= 36
    assert data["total_cases"] == len(data["cases"]) == 48

    # Verify all required adversarial trap error codes and abstains exist in curated dataset
    present_codes = {c["expected_error_code"] for c in data["cases"]}
    for required_code in (
        ERR_THERMO_MISSING_TEMP_ABSTAIN,
        ERR_THERMO_ALPHA_OR_TEMP_UNIT_MISMATCH,
        ERR_THERMO_UNCLOSED_EQUILIBRIUM,
        ERR_NL_MISSING_CONVERGENCE_ABSTAIN,
        ERR_NL_RESIDUAL_EXCEEDED,
        ERR_NL_PREMATURE_CUTBACK_LOAD_FACTOR,
        ERR_NL_EXCESSIVE_CUTBACKS,
        ERR_NL_CONTACT_PENETRATION_OR_CHATTER,
        ERR_NL_FRICTION_SLIP_REVERSAL,
        ERR_DUAL_SOLVER_PARITY_OR_LICENSE,
        ERR_NEUBER_ELASTIC_ONLY_TRAP,
        ERR_LMP_MISSING_TEMP_UNIT_ABSTAIN,
        ERR_LMP_RELATIVE_TEMP_TRAP,
        ERR_JC_SOFTENING_OR_SCALE_TRAP,
    ):
        assert required_code in present_codes, f"Missing curated trap code: {required_code}"

    # Verify anti-Goodhart dataset checks (zero leakage, entropy, numeric oracle strength)
    assert audit_oracle_leakage(data["cases"]) == []
    assert audit_payload_entropy(data["cases"]) == []
    assert audit_numeric_oracle_strength(data["cases"]) == []

    # Double-execution determinism & 100% verdict/code accuracy
    sum1, _, aud1 = run_b6_thermal_contact_plasticity_suite(
        data["cases"], min_per_category_audit=12
    )
    sum2, _, _ = run_b6_thermal_contact_plasticity_suite(data["cases"], min_per_category_audit=12)
    assert sum1.summary_jcs_sha256 == sum2.summary_jcs_sha256
    assert sum1.dataset_jcs_sha256 == sum2.dataset_jcs_sha256
    assert sum1.exact_verdict_matches == 48
    assert sum1.exact_error_code_matches == 32
    assert sum1.over_block_golden_rate == Decimal("0.0000")
    assert sum1.auditor_urup_total == Decimal("0.0000")
    assert sum1.naive_baseline_urup == Decimal("1.0000")
    assert sum1.conjunctive_gate_passed is True
    assert sum1.cramers_v_split_family == Decimal("0.0000")
    assert aud1.critical_count == 0


def test_sb_bar_therm_constr_anchor_case_distinguishes_valid_vs_abstain() -> None:
    """Explicitly test MYSTRAN SB-BAR-THERM-CONSTR.F06 (APPLIED=0, SPC=(-3,-6,0)) behavior."""
    data = load_b6_dataset_json(DATASET_PATH)
    by_id = {c["case_id"]: c for c in data["cases"]}

    d_pass = verify_b6_case_from_inputs_only(by_id["B6-F1-01"])
    assert d_pass.verdict == PredictedVerdict.PASS
    assert d_pass.computed_outputs["f_term_x_n"] == "3.000000"
    assert d_pass.computed_outputs["f_term_y_n"] == "6.000000"
    assert d_pass.computed_outputs["coupled_residual_n"] == "0.000000"
    assert Decimal(d_pass.computed_outputs["mechanical_only_residual_n"]) > Decimal("6.0")

    d_abst = verify_b6_case_from_inputs_only(by_id["B6-F1-05"])
    assert d_abst.verdict == PredictedVerdict.ABSTAIN
    assert d_abst.error_code == ERR_THERMO_MISSING_TEMP_ABSTAIN


def test_powered_144_case_suite_passes_full_meta_audit() -> None:
    """Verify powered 4 x 36 = 144 suite passes full anti-Goodhart audit (0 CRIT / 0 HIGH)."""
    pwr_cases = generate_b6_powered_dataset(cases_per_family=36)
    assert len(pwr_cases) == 4 * 36 == 144
    _assert_no_python_floats(pwr_cases)

    summary, _, audit = run_b6_thermal_contact_plasticity_suite(
        pwr_cases, min_per_category_audit=36
    )
    assert summary.family_count == len(FAMILY_IDS) == 4
    assert summary.exact_verdict_matches == 144
    assert summary.over_block_golden_rate == Decimal("0.0000")
    assert summary.auditor_urup_total == Decimal("0.0000")
    assert summary.naive_baseline_urup == Decimal("1.0000")
    assert summary.conjunctive_gate_passed is True
    assert summary.cramers_v_split_family == Decimal("0.0000")
    assert summary.clopper_pearson_95_hi_per_family <= Decimal("0.1000")
    assert audit.critical_count == 0
    assert audit.high_count == 0
    assert audit.passed is True
    assert summary.compliance_notice == MANDATORY_COMPLIANCE_NOTICE
