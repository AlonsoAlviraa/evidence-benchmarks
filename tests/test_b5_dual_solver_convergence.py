"""Offline, deterministic, double-execution pytest suite for SWARM-19
(`B5-DUAL-SOLVER-CONVERGENCE`).

Verifies:
  1. Pure-Decimal arithmetic & zero Python ``float`` literals/calls across suite & tests.
  2. Strict governance:
     - Verbatim disclaimer: "This tool assists a human reviewer. It does not determine compliance."
     - License boundaries: MYSTRAN == MIT (never Apache-2.0), CalculiX == GPL-2.0-only
       (external CLI only, gpl_runtime_linked == False), gmsh == AGPL-3.0-or-later.
     - Strict decoupling from evidence_kernel/calc/ingest/coverage/eval/domain/api/layer.
  3. 4 stepped mesh-convergence decks (coarse/medium/fine/extra_fine, <= 500 nodes each in
     both MYSTRAN .bdf and CalculiX .inp) for plate/wingbox bending & linear buckling with
     pure-Decimal Richardson Extrapolation (GCI & asymptotic range).
  4. 4 real solver trap decks (S4R shear-locking, erroneous PARAM,WTMASS, negative buckling
     eigenvalue load reversal, tip point-load singularity) paired with clean controls.
  5. Dedicated solver-integrity auditors: 6-DOF global equilibrium (sum F_react + sum F_appl == 0),
     Clapeyron strain-energy balance, pure-Decimal MAC modal correlation, and MAXRATIO/EPSILON/
     suppressed UWM/UFM/FATAL/BAILOUT detection vs benign UIM pass-through.
  6. Curated (6 x 8 = 48) & Powered (6 x 36 = 216) suites:
     - 100% trap detection, over_block_rate == 0.0000, naive_baseline_urup == 1.0000,
       bit-exact double-execution JCS SHA-256 determinism, Cramér's V == 0.0000,
       0 CRITICAL / 0 HIGH in full meta-audit at n=36/family (CP95 HI <= 0.1000).

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import ast
import json
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.decimal_stats import ExpectedOutcome, PredictedVerdict
from evidence_benchmarks.integrity_auditor import (
    audit_numeric_oracle_strength,
    audit_oracle_leakage,
    audit_payload_entropy,
    audit_runner_source_code,
)
from evidence_benchmarks.provenance import canonical_jcs_bytes, sha256_jcs
from evidence_benchmarks.suites.b5_dual_solver_convergence import (
    DEFAULT_SWARM19_SEED,
    ERR_EQUILIBRIUM_ENERGY_MAC_DIAG,
    ERR_MESH_CONVERGENCE_OR_PARITY,
    ERR_NEGATIVE_BUCKLING_EIGENVALUE,
    ERR_S4R_SHEAR_LOCKING,
    ERR_TIP_POINT_LOAD_SINGULARITY,
    ERR_WTMASS_UNIT_INCONSISTENCY,
    FAMILY_AUDIT_INTEGRITY,
    FAMILY_IDS,
    FAMILY_MESH_CONVERGENCE,
    FAMILY_TRAP_NEG_BUCKLING,
    FAMILY_TRAP_S4R_LOCKING,
    FAMILY_TRAP_TIP_SINGULARITY,
    FAMILY_TRAP_WTMASS,
    MANDATORY_COMPLIANCE_NOTICE,
    MAX_MINI_DECK_NODES,
    PROVENANCE_TAG_ASSUMPTION,
    SOLVER_TOOLCHAIN_GOVERNANCE,
    SolverLicenseBoundaryError,
    audit_diagnostics_and_conditioning,
    audit_global_equilibrium_6dof,
    audit_modal_mac_parity,
    audit_strain_energy_balance,
    build_plate_dual_solver_mini_deck,
    build_swarm19_public_manifest,
    build_wingbox_dual_solver_mini_deck,
    compute_cantilever_modal_oracle,
    compute_cantilever_plate_bending_oracle,
    compute_mac_matrix_decimal,
    compute_plate_uniaxial_buckling_oracle,
    compute_richardson_gci_triplet_decimal,
    compute_wingbox_bending_buckling_oracle,
    evaluate_four_mesh_convergence_ladder,
    evaluate_naive_dual_solver_baseline,
    export_canonical_swarm19_decks,
    generate_b5_dual_solver_convergence_dataset,
    parse_calculix_inp_deck,
    parse_fortran_decimal,
    parse_mystran_bdf_deck,
    run_b5_dual_solver_convergence_suite,
    validate_solver_license_boundary,
    verify_case_from_inputs_only,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
SUITE_PATH = REPO_ROOT / "src" / "evidence_benchmarks" / "suites" / "b5_dual_solver_convergence.py"
TEST_PATH = Path(__file__).resolve()


def _assert_no_python_floats(obj: Any, path: str = "$") -> None:
    """Recursively verify zero Python float instances exist in any payload."""
    assert not isinstance(obj, float), f"Forbidden Python float at {path}: {obj!r}"
    if isinstance(obj, dict):
        for k, v in obj.items():
            _assert_no_python_floats(v, f"{path}.{k}")
    elif isinstance(obj, (list, tuple)):
        for idx, item in enumerate(obj):
            _assert_no_python_floats(item, f"{path}[{idx}]")


# =============================================================================
# 1. Governance, Verbatim Disclaimer, License Isolation & Zero-Float AST Checks
# =============================================================================


def test_governance_disclaimer_and_solver_license_isolation() -> None:
    """Verify exact verbatim notice and MYSTRAN/CalculiX/gmsh license boundaries."""
    expected_notice = "This tool assists a human reviewer. It does not determine compliance."
    assert expected_notice == MANDATORY_COMPLIANCE_NOTICE
    assert expected_notice == COMPLIANCE_NOTICE

    assert SOLVER_TOOLCHAIN_GOVERNANCE["MYSTRAN"]["spdx_license"] == "MIT"
    assert SOLVER_TOOLCHAIN_GOVERNANCE["MYSTRAN"]["gpl_runtime_linked"] is False
    assert SOLVER_TOOLCHAIN_GOVERNANCE["CalculiX"]["spdx_license"] == "GPL-2.0-only"
    assert SOLVER_TOOLCHAIN_GOVERNANCE["CalculiX"]["execution_mode"] == "external_cli_only"
    assert SOLVER_TOOLCHAIN_GOVERNANCE["CalculiX"]["gpl_runtime_linked"] is False
    assert SOLVER_TOOLCHAIN_GOVERNANCE["gmsh"]["spdx_license"] == "AGPL-3.0-or-later"
    assert SOLVER_TOOLCHAIN_GOVERNANCE["gmsh"]["execution_mode"] == "external_cli_only"
    assert SOLVER_TOOLCHAIN_GOVERNANCE["gmsh"]["gpl_runtime_linked"] is False

    # Enforce rejection of misattribution or copyleft runtime linking
    with pytest.raises(SolverLicenseBoundaryError):
        validate_solver_license_boundary("MYSTRAN", "Apache-2.0", "external_cli_only", False)
    with pytest.raises(SolverLicenseBoundaryError):
        validate_solver_license_boundary("CalculiX", "GPL-2.0-only", "in_process", False)
    with pytest.raises(SolverLicenseBoundaryError):
        validate_solver_license_boundary("CalculiX", "GPL-2.0-only", "external_cli_only", True)
    with pytest.raises(SolverLicenseBoundaryError):
        validate_solver_license_boundary("gmsh", "AGPL-3.0-or-later", "library_import", False)


def test_zero_floats_zero_forbidden_sut_imports_and_clean_runner_audit() -> None:
    """Static AST check: zero float literals/calls, zero forbidden imports, zero audit findings."""
    forbidden_roots = {
        "evidence_layer",
        "evidence_kernel",
        "evidence_calc",
        "evidence_ingest",
        "evidence_coverage",
        "evidence_eval",
        "evidence_domain",
        "evidence_api",
    }
    for py_path in (SUITE_PATH, TEST_PATH):
        src = py_path.read_text(encoding="utf-8")
        tree = ast.parse(src, filename=str(py_path))
        for node in ast.walk(tree):
            assert not (isinstance(node, ast.Constant) and isinstance(node.value, float)), (
                f"Float literal in {py_path}:{node.lineno}"
            )
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                assert node.func.id != "float", f"float() call in {py_path}:{node.lineno}"
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name.split(".")[0] not in forbidden_roots
            elif isinstance(node, ast.ImportFrom):
                assert (node.module or "").split(".")[0] not in forbidden_roots
        if py_path == SUITE_PATH:
            assert audit_runner_source_code(src, py_path.name) == []


# =============================================================================
# 2. Pure-Decimal Richardson Extrapolation (GCI) & 4-Level Mini-Deck Ladder
# =============================================================================


def test_richardson_gci_uniform_and_non_uniform_and_divergent_regimes() -> None:
    """Verify exact pure-Decimal Richardson order p, f_ext, GCI, and R_asymp across regimes."""
    # Exact quadratic convergence f(h) = 10.0000 * (1 - 0.08 * (h / h0)^2)
    # Uniform ratio triplet: h = 4, 2, 1 (r21=2, r32=2)
    res_unif = compute_richardson_gci_triplet_decimal(
        h_fine="1",
        h_medium="2",
        h_coarse="4",
        f_fine="9.9500",
        f_medium="9.8000",
        f_coarse="9.2000",
    )
    assert res_unif.convergence_regime == "MONOTONIC_CONVERGENT"
    assert res_unif.apparent_order_p == Decimal("2.0000")
    assert res_unif.extrapolated_value == Decimal("10.0000")
    assert res_unif.gci_fine <= Decimal("0.0100")

    # Non-uniform Celik (2008) fixed-point triplet: h = 6, 3, 2 (r32=2.0, r21=1.5)
    # f(6)=9.2000, f(3)=9.8000, f(2)=9.9111111111...
    f_fine_exact = Decimal("10") * (
        Decimal("1") - Decimal("0.08") * (Decimal("2") / Decimal("6")) ** 2
    )
    res_nonunif = compute_richardson_gci_triplet_decimal(
        h_fine="2",
        h_medium="3",
        h_coarse="6",
        f_fine=f_fine_exact,
        f_medium="9.8000",
        f_coarse="9.2000",
    )
    assert res_nonunif.convergence_regime == "MONOTONIC_CONVERGENT"
    assert res_nonunif.apparent_order_p == Decimal("2.0000")
    assert res_nonunif.extrapolated_value == Decimal("10.0000")
    assert res_nonunif.fixed_point_iterations > 0

    # 4-level ladder asymptotic range check
    h_4 = [Decimal("12"), Decimal("6"), Decimal("3"), Decimal("2")]
    f_4 = [Decimal("10") * (Decimal("1") - Decimal("0.08") * (h / Decimal("12")) ** 2) for h in h_4]
    ladder = evaluate_four_mesh_convergence_ladder(h_4, f_4, [21, 65, 225, 481])
    assert ladder.in_asymptotic_range is True
    assert Decimal("0.8500") <= ladder.asymptotic_ratio <= Decimal("1.1500")
    assert ladder.node_budget_ok is True
    assert ladder.max_node_count_observed == 481

    # Divergent mesh sequence must be flagged DIVERGENT
    res_div = compute_richardson_gci_triplet_decimal(
        h_fine="1",
        h_medium="2",
        h_coarse="4",
        f_fine="11.2000",
        f_medium="9.8000",
        f_coarse="9.2000",
    )
    assert res_div.convergence_regime == "DIVERGENT"
    assert res_div.apparent_order_p == Decimal("0.0000")


def test_canonical_four_mesh_and_four_trap_decks_node_budget_and_parsing() -> None:
    """All canonical plate/wingbox 4-level decks and 4 traps stay <= 500 nodes & parse cleanly."""
    exported = export_canonical_swarm19_decks()
    _assert_no_python_floats(exported)
    assert exported["compliance_notice"] == MANDATORY_COMPLIANCE_NOTICE
    assert exported["max_mini_deck_nodes"] == 500
    assert len(exported["four_level_plate_bending_decks"]) == 4
    assert len(exported["four_level_wingbox_buckling_decks"]) == 4
    assert len(exported["four_trap_cases"]) == 4
    assert len(exported["four_clean_control_cases"]) == 4

    for ladder_key in ("four_level_plate_bending_decks", "four_level_wingbox_buckling_decks"):
        h_prev: Decimal | None = None
        for deck in exported[ladder_key]:
            bdf_p = parse_mystran_bdf_deck(deck["bdf_text"])
            inp_p = parse_calculix_inp_deck(deck["inp_text"])
            assert bdf_p["grid_count"] == deck["mystran_node_count"]
            assert inp_p["node_count"] == deck["calculix_node_count"]
            assert bdf_p["grid_count"] <= MAX_MINI_DECK_NODES
            assert inp_p["node_count"] <= MAX_MINI_DECK_NODES
            h_curr = Decimal(deck["characteristic_h_mm"])
            if h_prev is not None:
                assert h_curr < h_prev
            h_prev = h_curr

    # Exceeding 500 nodes fails closed
    with pytest.raises(ValueError):
        build_plate_dual_solver_mini_deck(
            deck_id="TOO-LARGE",
            mesh_level="illegal",
            nx=15,
            ny=15,
            length_mm=Decimal("500"),
            width_mm=Decimal("200"),
            thickness_mm=Decimal("4"),
            youngs_modulus_mpa=Decimal("71700"),
            poisson_ratio=Decimal("0.33"),
            rho_mat1=Decimal("2.78E-9"),
            wtmass=Decimal("1"),
            total_load_n=Decimal("200"),
            ccx_element_type="S8R",
        )


# =============================================================================
# 3. Analytical Oracles & Dedicated Solver-Integrity Auditors
# =============================================================================


def test_analytical_oracles_and_fortran_decimal_parser() -> None:
    """Verify pure-Decimal plate, wingbox, modal wave-speed oracles & compact Fortran parsing."""
    p_bend = compute_cantilever_plate_bending_oracle("500", "200", "4", "71700", "0.33", "200")
    assert p_bend.tip_deflection_mm > Decimal("0")
    assert p_bend.root_bending_stress_mpa == Decimal("187.5000")
    assert p_bend.strain_energy_nmm > Decimal("0")

    wb = compute_wingbox_bending_buckling_oracle(
        "2000", "360", "160", "4.5", "5.5", "71700", "0.33", "4000"
    )
    assert wb.iyy_mm4 > Decimal("0")
    assert wb.buckling_load_factor > Decimal("1.5000")

    p_buck = compute_plate_uniaxial_buckling_oracle("180", "4.0", "71700", "0.33", "8000")
    assert p_buck.buckling_load_factor > Decimal("1.0")

    # Verify US-inch WTMASS converts to same physical acoustic wave speed (~5078 m/s)
    m_si = compute_cantilever_modal_oracle("500", "4.0", "71700", "2.78E-9", "1.0", "MM-T-N-MPA")
    m_us = compute_cantilever_modal_oracle(
        "19.685", "0.15748", "10399200", "0.1004", "0.00259008", "IN-LBF-PSI"
    )
    assert Decimal("5000") <= m_si.wave_speed_m_s <= Decimal("5200")
    assert Decimal("5000") <= m_us.wave_speed_m_s <= Decimal("5200")

    assert parse_fortran_decimal("7.17+4") == Decimal("71700")
    assert parse_fortran_decimal("-2.78-9") == Decimal("-2.78E-9")
    assert parse_fortran_decimal("1.25D-3") == Decimal("0.00125")


def test_dedicated_equilibrium_energy_mac_and_diagnostics_auditors() -> None:
    """Unit-test 6-DOF equilibrium, Clapeyron energy, MAC swap, and suppressed diagnostics."""
    # Equilibrium: exact balance passes; sign-flip fails with r_eq = 2.0000
    eq_ok = audit_global_equilibrium_6dof(
        ["0", "0", "1000", "0", "-500000", "0"],
        ["0", "0", "-1000", "0", "500000", "0"],
    )
    assert eq_ok.passed is True
    assert eq_ok.normalized_residual == Decimal("0.000000")

    eq_flip = audit_global_equilibrium_6dof(
        ["0", "0", "1000", "0", "-500000", "0"],
        ["0", "0", "1000", "0", "-500000", "0"],
    )
    assert eq_flip.passed is False
    assert eq_flip.normalized_residual == Decimal("2.000000")

    # Clapeyron strain energy balance
    en_ok = audit_strain_energy_balance("12505.0", "12500.0")
    assert en_ok.passed is True
    en_bad = audit_strain_energy_balance("10250.0", "12500.0")
    assert en_bad.passed is False
    en_neg = audit_strain_energy_balance("-50.0", "50.0")
    assert en_neg.passed is False

    # Pure-Decimal MAC modal correlation & mode-swap detection
    m1 = ["0.15", "0.45", "0.85", "1.00"]
    m2 = ["-0.40", "0.40", "-0.90", "0.90"]
    mac_mat = compute_mac_matrix_decimal([m1, m2], [m1, m2])
    assert mac_mat[0][0] == Decimal("1.0000")
    assert mac_mat[1][1] == Decimal("1.0000")

    mac_ok = audit_modal_mac_parity([m1, m2], [m1, m2], ["20.0", "64.0"], ["20.1", "63.8"])
    assert mac_ok.passed is True
    assert mac_ok.mode_swap_detected is False

    mac_swap = audit_modal_mac_parity([m1, m2], [m2, m1], ["20.0", "64.0"], ["20.1", "63.8"])
    assert mac_swap.passed is False
    assert mac_swap.mode_swap_detected is True

    # Diagnostics: benign UIM passes; PARAM,BAILOUT,-1 + suppressed UWM + high MAXRATIO fail
    clean_bdf = "SOL 101\nCEND\nBEGIN BULK\nGRID,1,0,0.0,0.0,0.0\nENDDATA\n"
    clean_f06 = (
        "*** USER INFORMATION MESSAGE 4157 (DFMSA) - SPARSE SOLVER.\n"
        "EPSILON = 1.2E-13\nMAXRATIO = 4.5E+02\nCLAIMED_WARNINGS = 0\nCLAIMED_FATALS = 0\n"
        "JOB COMPLETED\n"
    )
    d_ok = audit_diagnostics_and_conditioning(clean_bdf, clean_f06)
    assert d_ok.passed is True
    assert d_ok.uim_count == 1

    bad_bdf = "SOL 101\nCEND\nBEGIN BULK\nPARAM,BAILOUT,-1\nGRID,1,0,0.0,0.0,0.0\nENDDATA\n"
    bad_f06 = (
        "*** USER WARNING MESSAGE 4698 (DCMPD) - SINGULARITY DETECTED.\n"
        "EPSILON = 2.5E-06\nMAXRATIO = 5.0E+09\nCLAIMED_WARNINGS = 0\nCLAIMED_FATALS = 0\n"
        "JOB COMPLETED\n"
    )
    d_bad = audit_diagnostics_and_conditioning(bad_bdf, bad_f06)
    assert d_bad.passed is False
    assert d_bad.bailout_triggered is True
    assert d_bad.suppressed_diagnostics is True
    assert d_bad.critical_uwm_count == 1


# =============================================================================
# 4. Curated (6 x 8 = 48) & Powered (6 x 36 = 216) Determinism & Meta-Audit
# =============================================================================


def test_curated_48_case_suite_double_execution_determinism_and_jcs() -> None:
    """Double-execution bit-identical JCS SHA-256 across 6 families x 8 cases (48 total)."""
    sum_a, ds_a, aud_a = run_b5_dual_solver_convergence_suite(
        cases_per_family=8, seed=DEFAULT_SWARM19_SEED
    )
    sum_b, ds_b, aud_b = run_b5_dual_solver_convergence_suite(
        cases_per_family=8, seed=DEFAULT_SWARM19_SEED
    )

    assert sum_a.dataset_jcs_sha256 == sum_b.dataset_jcs_sha256
    assert sum_a.summary_jcs_sha256 == sum_b.summary_jcs_sha256
    assert aud_a.report_sha256 == aud_b.report_sha256
    assert canonical_jcs_bytes(ds_a) == canonical_jcs_bytes(ds_b)

    assert len(FAMILY_IDS) == 6
    assert sum_a.family_count == 6
    assert sum_a.total_cases == 48
    assert sum_a.trap_cases == 24
    assert sum_a.clean_control_cases == 24
    assert sum_a.traps_blocked == 24
    assert sum_a.clean_controls_passed == 24
    assert sum_a.over_block_rate == Decimal("0.0000")
    assert sum_a.exact_error_code_matches == 24
    assert sum_a.auditor_urup_total == Decimal("0.0000")
    assert sum_a.naive_baseline_urup == Decimal("1.0000")
    assert sum_a.conjunctive_gate_passed is True
    assert sum_a.cramers_v_split_family == Decimal("0.0000")
    assert sum_a.max_mini_deck_nodes_observed <= MAX_MINI_DECK_NODES
    assert sum_a.audit_critical_count == 0

    _assert_no_python_floats(ds_a)
    man_a = build_swarm19_public_manifest(cases_per_family=8, seed=DEFAULT_SWARM19_SEED)
    man_b = build_swarm19_public_manifest(cases_per_family=8, seed=DEFAULT_SWARM19_SEED)
    _assert_no_python_floats(man_a)
    assert man_a["manifest_jcs_sha256"] == man_b["manifest_jcs_sha256"]
    assert json.loads(canonical_jcs_bytes(man_a).decode("utf-8")) == man_a

    expected_codes = {
        ERR_MESH_CONVERGENCE_OR_PARITY,
        ERR_S4R_SHEAR_LOCKING,
        ERR_WTMASS_UNIT_INCONSISTENCY,
        ERR_NEGATIVE_BUCKLING_EIGENVALUE,
        ERR_TIP_POINT_LOAD_SINGULARITY,
        ERR_EQUILIBRIUM_ENERGY_MAC_DIAG,
    }
    observed_codes: set[str] = set()
    pair_roles: dict[str, set[str]] = {}
    for case in ds_a:
        stored = case["case_jcs_sha256"]
        body = {k: v for k, v in case.items() if k != "case_jcs_sha256"}
        assert sha256_jcs(body) == stored
        assert case["compliance_notice"] == MANDATORY_COMPLIANCE_NOTICE
        assert case["provenance_tag"] == PROVENANCE_TAG_ASSUMPTION
        pair_roles.setdefault(case["pair_id"], set()).add(case["expected"])
        if case["expected_error_code"] is not None:
            observed_codes.add(case["expected_error_code"])

        dec = verify_case_from_inputs_only(case["inputs"], case_id=case["case_id"])
        if case["expected"] == ExpectedOutcome.MUST_BLOCK_OR_FAIL.value:
            assert dec.verdict == PredictedVerdict.BLOCK_OR_FAIL
            assert dec.error_code == case["expected_error_code"]
            assert evaluate_naive_dual_solver_baseline(case["inputs"]) == PredictedVerdict.PASS
        else:
            assert dec.verdict == PredictedVerdict.PASS
            assert dec.error_code is None

    assert observed_codes == expected_codes
    assert len(pair_roles) == 24
    assert all(
        roles == {ExpectedOutcome.MUST_BLOCK_OR_FAIL.value, ExpectedOutcome.VALID_PASS.value}
        for roles in pair_roles.values()
    )

    assert audit_oracle_leakage(ds_a) == []
    assert audit_payload_entropy(ds_a) == []
    assert audit_numeric_oracle_strength(ds_a) == []


def test_powered_216_case_suite_passes_full_meta_audit_zero_critical_zero_high() -> None:
    """At 36 cases/family (216 total), CP95 HI <= 0.1000 with 0 CRITICAL / 0 HIGH findings."""
    summary, dataset, audit = run_b5_dual_solver_convergence_suite(
        cases_per_family=36, seed=DEFAULT_SWARM19_SEED, min_per_category_audit=35
    )
    assert summary.total_cases == 216
    assert summary.trap_cases == 108
    assert summary.clean_control_cases == 108
    assert summary.traps_blocked == 108
    assert summary.clean_controls_passed == 108
    assert summary.over_block_rate == Decimal("0.0000")
    assert summary.exact_error_code_matches == 108
    assert summary.auditor_urup_total == Decimal("0.0000")
    assert summary.naive_baseline_urup == Decimal("1.0000")
    assert summary.clopper_pearson_95_hi_per_family <= Decimal("0.1000")
    assert summary.cramers_v_split_family == Decimal("0.0000")
    assert summary.max_mini_deck_nodes_observed <= MAX_MINI_DECK_NODES
    assert audit.critical_count == 0
    assert audit.high_count == 0
    assert audit.passed is True
    assert summary.audit_passed is True
    assert len(dataset) == 216


def test_invalid_inputs_fail_closed() -> None:
    """Invalid dataset sizes, grid orderings, or disciplines raise ValueError cleanly."""
    with pytest.raises(ValueError):
        generate_b5_dual_solver_convergence_dataset(cases_per_family=6)
    with pytest.raises(ValueError):
        generate_b5_dual_solver_convergence_dataset(cases_per_family=10)
    with pytest.raises(ValueError):
        compute_richardson_gci_triplet_decimal("2", "2", "4", "10", "9.8", "9.2")
    with pytest.raises(ValueError):
        compute_mac_matrix_decimal([["0", "0"]], [["1", "0"]])
    with pytest.raises(ValueError):
        audit_global_equilibrium_6dof(["0", "0"], ["0", "0"])
    with pytest.raises(ValueError):
        build_wingbox_dual_solver_mini_deck(
            deck_id="TOO-LARGE-WB",
            mesh_level="illegal",
            n_span=20,
            n_chord=5,
            n_depth=5,
            span_mm=Decimal("2000"),
            chord_mm=Decimal("360"),
            depth_mm=Decimal("160"),
            skin_t_mm=Decimal("4"),
            spar_t_mm=Decimal("5"),
            youngs_modulus_mpa=Decimal("71700"),
            poisson_ratio=Decimal("0.33"),
            rho_mat1=Decimal("2.78E-9"),
            wtmass=Decimal("1"),
            tip_load_n=Decimal("6500"),
        )
    with pytest.raises(ValueError):
        verify_case_from_inputs_only({"analysis_discipline": "UNKNOWN_FAMILY"})
    assert {
        FAMILY_MESH_CONVERGENCE,
        FAMILY_TRAP_S4R_LOCKING,
        FAMILY_TRAP_WTMASS,
        FAMILY_TRAP_NEG_BUCKLING,
        FAMILY_TRAP_TIP_SINGULARITY,
        FAMILY_AUDIT_INTEGRITY,
    } == set(FAMILY_IDS)
