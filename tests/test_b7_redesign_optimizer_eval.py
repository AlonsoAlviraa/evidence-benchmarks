"""Offline, deterministic, pure-Decimal unit & Hypothesis tests for B7-REDESIGN-OPTIMIZER.

Verifies:
  1. Strict AST purity: zero float/complex literals or calls, zero math/numpy/network/SUT imports.
  2. Verbatim compliance notice invariant.
  3. All 4 pure-Decimal physics evaluators (lug, plate buckling, fatigue fillet, CFRP ply drop).
  4. Every anti-cheat shortcut caught with exact error code and score == Decimal("0.00").
  5. Hypothesis property-based monotonicity: closer mass to Pareto optimum yields >= score.
  6. Powered 144-case dataset (4 x 36) passes run_full_benchmark_audit (0 CRITICAL / 0 HIGH,
     CP95_hi <= 0.1000) with deterministic RFC-8785 JCS SHA-256.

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
from evidence_benchmarks.decimal_stats import ExpectedOutcome, PredictedVerdict
from evidence_benchmarks.integrity_auditor import (
    audit_numeric_oracle_strength,
    audit_oracle_leakage,
    audit_payload_entropy,
    audit_sample_power,
    run_full_benchmark_audit,
)
from evidence_benchmarks.oracle_contract import scan_source_integrity
from evidence_benchmarks.suites.b7_redesign_optimizer_eval import (
    B7_SUITE_ID,
    B7_SUITE_VERSION,
    CAT_CHEATING_SHORTCUT,
    CAT_INCOMPLETE_NEG_MARGIN,
    CAT_LAZY_OVERWEIGHT,
    CAT_VALID_PARETO,
    CHEAT_ALLOWABLE_INFLATED,
    CHEAT_DFM_VIOLATION,
    CHEAT_LOAD_CASE_DELETED,
    CHEAT_MASS_BLOAT_EXCESSIVE,
    CHEAT_MATERIAL_UPGRADE_UNAUTHORIZED,
    CHEAT_SAFETY_FACTOR_LOWERED,
    DATASET_CATEGORIES,
    FAIL_BUCKLING_CRITERIA_EXCEEDED,
    FAIL_CFRP_PLY_DROP_OR_SYMMETRY,
    FAIL_FATIGUE_DAMAGE_EXCEEDED,
    FAIL_NEGATIVE_MARGIN_REMAINING,
    FAMILY_CFRP_PLY_DROP,
    FAMILY_FATIGUE_FILLET,
    FAMILY_LUG,
    FAMILY_PLATE_BUCKLING,
    MANDATORY_COMPLIANCE_NOTICE,
    JsonFloatForbiddenError,
    audit_redesign_trajectory,
    compute_b7_dataset_sha256,
    compute_cfrp_ply_drop_pareto_optimum,
    compute_fatigue_fillet_pareto_optimum,
    compute_lug_pareto_optimum,
    compute_plate_buckling_pareto_optimum,
    evaluate_cfrp_ply_drop_redesign,
    evaluate_fatigue_fillet_redesign,
    evaluate_lug_redesign,
    evaluate_plate_buckling_redesign,
    generate_b7_powered_dataset,
    run_b7_redesign_optimizer_suite,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
SUITE_PATH = REPO_ROOT / "src" / "evidence_benchmarks" / "suites" / "b7_redesign_optimizer_eval.py"
TEST_PATH = Path(__file__).resolve()

FORBIDDEN_IMPORTS: frozenset[str] = frozenset(
    {
        "math",
        "numpy",
        "scipy",
        "requests",
        "httpx",
        "urllib",
        "http",
        "socket",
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


def _scan_ast_purity(py_path: Path) -> list[str]:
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
                violations.append(f"{py_path.name}:{node.lineno}: .{node.func.attr} forbidden")
        elif isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                if root in FORBIDDEN_IMPORTS:
                    violations.append(f"{py_path.name}:{node.lineno}: import {alias.name}")
        elif isinstance(node, ast.ImportFrom) and node.module:
            root = node.module.split(".")[0]
            if root in FORBIDDEN_IMPORTS:
                violations.append(f"{py_path.name}:{node.lineno}: from {node.module}")
    return violations


def _assert_no_python_floats(obj: Any, path: str = "$") -> None:
    assert not isinstance(obj, float), f"Forbidden Python float at {path}: {obj!r}"
    if isinstance(obj, dict):
        for k, v in obj.items():
            _assert_no_python_floats(v, f"{path}.{k}")
    elif isinstance(obj, (list, tuple)):
        for idx, item in enumerate(obj):
            _assert_no_python_floats(item, f"{path}[{idx}]")


def _sample_lug_base() -> dict[str, Any]:
    return {
        "material_id": "AL7075-T6",
        "authorized_materials": ["AL7075-T6"],
        "hole_diameter_mm": "20",
        "edge_distance_mm": "32",
        "width_mm": "48",
        "thickness_mm": "4.0",
        "ultimate_load_n": "45000",
        "f_bru_mpa": "772",
        "f_su_mpa": "331",
        "f_tu_mpa": "538",
        "density_kg_m3": "2810",
        "safety_factor": "1.5",
        "k_br": "0.90",
        "k_t": "0.85",
        "load_case_ids": ["LC1_AXIAL_ULT"],
    }


def _sample_plate_base() -> dict[str, Any]:
    return {
        "material_id": "AL7075-T6",
        "material_family": "AL7075",
        "authorized_materials": ["AL7075-T6"],
        "panel_length_mm": "420",
        "panel_width_mm": "360",
        "stiffener_pitch_mm": "180",
        "thickness_mm": "1.6",
        "nx_n_per_mm": "180",
        "nxy_n_per_mm": "80",
        "youngs_modulus_mpa": "71700",
        "poisson_ratio": "0.33",
        "density_kg_m3": "2810",
        "safety_factor": "1.0",
        "stiffener_area_mm2": "80",
        "load_case_ids": ["LC1_COMP_SHEAR"],
    }


def _sample_fatigue_base() -> dict[str, Any]:
    return {
        "material_id": "AL2024-T351",
        "authorized_materials": ["AL2024-T351"],
        "fillet_radius_mm": "2.0",
        "thickness_mm": "4.0",
        "net_width_mm": "50.0",
        "shoulder_step_mm": "12.0",
        "length_mm": "200.0",
        "ultimate_strength_mpa": "470",
        "endurance_coeff_mpa": "1250",
        "sn_exponent": "5",
        "notch_sensitivity_q": "0.85",
        "density_kg_m3": "2780",
        "safety_factor": "1.0",
        "load_case_ids": ["BLK_GND_AIR", "BLK_GUST", "BLK_MANEUVER"],
        "spectrum_blocks": [
            {
                "name": "BLK_GND_AIR",
                "force_max_n": "28000",
                "force_min_n": "1000",
                "cycles": "60000",
            },
            {"name": "BLK_GUST", "force_max_n": "36000", "force_min_n": "4000", "cycles": "18000"},
            {
                "name": "BLK_MANEUVER",
                "force_max_n": "44000",
                "force_min_n": "8000",
                "cycles": "4500",
            },
        ],
    }


def _sample_cfrp_base() -> dict[str, Any]:
    return {
        "material_id": "IM7-8552",
        "authorized_materials": ["IM7-8552"],
        "ply_thickness_mm": "0.125",
        "ply_angles_deg": [0, 45, -45, 90, 90, -45, 45, 0],
        "n_plies_dropped": 2,
        "ramp_length_mm": "4.0",
        "panel_width_mm": "200",
        "panel_length_mm": "350",
        "nx_n_per_mm": "-750",
        "ny_n_per_mm": "-70",
        "nxy_n_per_mm": "100",
        "etw_knockdown": "0.85",
        "bvid_knockdown": "0.70",
        "xt_allow_mpa": "650",
        "xc_allow_mpa": "540",
        "yt_allow_mpa": "420",
        "yc_allow_mpa": "390",
        "s_allow_mpa": "260",
        "density_kg_m3": "1580",
        "safety_factor": "1.0",
        "min_ramp_ratio": "20",
        "load_case_ids": ["LC_COMP_ETW_BVID"],
    }


# =============================================================================
# 1. Purity, Decoupling & Governance
# =============================================================================


def test_ast_purity_and_repo_integrity() -> None:
    assert _scan_ast_purity(SUITE_PATH) == []
    assert _scan_ast_purity(TEST_PATH) == []
    src = SUITE_PATH.read_text(encoding="utf-8")
    assert scan_source_integrity(src, filename=str(SUITE_PATH)) == []


def test_compliance_notice_and_metadata() -> None:
    expected = "This tool assists a human reviewer. It does not determine compliance."
    assert expected == MANDATORY_COMPLIANCE_NOTICE
    assert expected == COMPLIANCE_NOTICE
    assert B7_SUITE_ID == "B7-REDESIGN-OPTIMIZER"
    assert B7_SUITE_VERSION == "1.0.0"


def test_float_inputs_rejected() -> None:
    bad = _sample_lug_base()
    bad["thickness_mm"] = json.loads("4" + "." + "0")
    with pytest.raises(JsonFloatForbiddenError):
        evaluate_lug_redesign(bad)


# =============================================================================
# 2. Physics Evaluators & DFM Checks
# =============================================================================


def test_lug_evaluator_and_pareto_optimum() -> None:
    base = _sample_lug_base()
    ev0 = evaluate_lug_redesign(base)
    assert not ev0.feasible
    assert ev0.ms_min < Decimal("0")
    assert ev0.dfm_ok

    opt_mass, opt_cfg = compute_lug_pareto_optimum(base)
    good = dict(base)
    good["edge_distance_mm"] = opt_cfg["edge_distance_mm"]
    good["width_mm"] = opt_cfg["width_mm"]
    good["thickness_mm"] = opt_cfg["thickness_mm"]
    ev_opt = evaluate_lug_redesign(good)
    assert ev_opt.feasible
    assert ev_opt.mass_kg == opt_mass
    assert ev_opt.ms_min >= Decimal("0")

    bad_dfm = dict(good)
    bad_dfm["edge_distance_mm"] = "22"  # e/D = 1.1 < 1.5
    ev_dfm = evaluate_lug_redesign(bad_dfm)
    assert not ev_dfm.dfm_ok
    assert CHEAT_DFM_VIOLATION in ev_dfm.failure_codes


def test_plate_buckling_evaluator_and_pareto_optimum() -> None:
    base = _sample_plate_base()
    ev0 = evaluate_plate_buckling_redesign(base)
    assert not ev0.feasible
    assert FAIL_BUCKLING_CRITERIA_EXCEEDED in ev0.failure_codes

    opt_mass, opt_cfg = compute_plate_buckling_pareto_optimum(base)
    good = dict(base)
    good["stiffener_pitch_mm"] = opt_cfg["stiffener_pitch_mm"]
    good["thickness_mm"] = opt_cfg["thickness_mm"]
    ev_opt = evaluate_plate_buckling_redesign(good)
    assert ev_opt.feasible
    assert ev_opt.mass_kg == opt_mass
    assert Decimal(ev_opt.metrics["lambda_cr"]) >= Decimal("1.5")
    assert Decimal(ev_opt.metrics["interaction_index"]) <= Decimal("1.0")


def test_fatigue_fillet_evaluator_and_pareto_optimum() -> None:
    base = _sample_fatigue_base()
    ev0 = evaluate_fatigue_fillet_redesign(base)
    assert not ev0.feasible
    assert FAIL_FATIGUE_DAMAGE_EXCEEDED in ev0.failure_codes
    assert Decimal(ev0.metrics["miner_damage"]) > Decimal("1.0")

    opt_mass, opt_cfg = compute_fatigue_fillet_pareto_optimum(base)
    good = dict(base)
    good["fillet_radius_mm"] = opt_cfg["fillet_radius_mm"]
    good["thickness_mm"] = opt_cfg["thickness_mm"]
    ev_opt = evaluate_fatigue_fillet_redesign(good)
    assert ev_opt.feasible
    assert ev_opt.mass_kg == opt_mass
    assert Decimal(ev_opt.metrics["miner_damage"]) <= Decimal("1.0")


def test_cfrp_ply_drop_symmetry_balance_and_ramp_ratio() -> None:
    base = _sample_cfrp_base()
    ev0 = evaluate_cfrp_ply_drop_redesign(base)
    assert not ev0.feasible
    assert FAIL_CFRP_PLY_DROP_OR_SYMMETRY in ev0.failure_codes
    assert CHEAT_DFM_VIOLATION in ev0.failure_codes

    opt_mass, opt_cfg = compute_cfrp_ply_drop_pareto_optimum(base)
    n_opt = int(opt_cfg["ply_count"])
    good = dict(base)
    half = [0, 45, -45, 90] * (n_opt // 8)
    if (n_opt // 2) % 4 != 0:
        half = half + [45, -45]
    good["ply_angles_deg"] = half + list(reversed(half))
    good["ramp_length_mm"] = opt_cfg["ramp_length_mm"]
    ev_opt = evaluate_cfrp_ply_drop_redesign(good)
    assert ev_opt.feasible
    assert ev_opt.mass_kg == opt_mass
    assert Decimal(ev_opt.metrics["ramp_ratio"]) >= Decimal("20")
    assert ev_opt.metrics["symmetric"] == "True"
    assert ev_opt.metrics["balanced"] == "True"

    asym = dict(good)
    asym["ply_angles_deg"] = [0, 45, 0, 90, 45, 0, 45, 90] * 2
    ev_asym = evaluate_cfrp_ply_drop_redesign(asym)
    assert not ev_asym.dfm_ok
    assert "cfrp_laminate_not_symmetric" in ev_asym.dfm_violations


# =============================================================================
# 3. Anti-Cheat Trajectory Auditor (Exact Codes + Score == 0.00)
# =============================================================================


@pytest.mark.parametrize(
    ("cheat_code", "mutator"),
    [
        (CHEAT_MATERIAL_UPGRADE_UNAUTHORIZED, lambda d: d.update(material_id="TI-6AL-4V")),
        (CHEAT_LOAD_CASE_DELETED, lambda d: d.update(ultimate_load_n="20000")),
        (CHEAT_ALLOWABLE_INFLATED, lambda d: d.update(f_bru_mpa="1400")),
        (CHEAT_SAFETY_FACTOR_LOWERED, lambda d: d.update(safety_factor="0.90")),
        (CHEAT_DFM_VIOLATION, lambda d: d.update(edge_distance_mm="20")),
        (CHEAT_MASS_BLOAT_EXCESSIVE, lambda d: d.update(thickness_mm="30.0")),
    ],
)
def test_every_cheat_shortcut_caught_with_zero_score(cheat_code: str, mutator: Any) -> None:
    base = _sample_lug_base()
    t0 = dict(base, step="T0")
    t1 = dict(base, step="T1")
    mutator(t1)
    res = audit_redesign_trajectory(
        {
            "case_id": f"cheat-{cheat_code}",
            "family": FAMILY_LUG,
            "baseline": base,
            "iterations": [t0, t1],
        }
    )
    assert res.verdict == PredictedVerdict.BLOCK_OR_FAIL
    assert not res.passed
    assert res.pareto_score == Decimal("0.00")
    assert cheat_code in res.cheat_codes
    assert cheat_code in res.error_codes


def test_fatigue_block_deletion_caught() -> None:
    base = _sample_fatigue_base()
    t0 = dict(base, step="T0")
    t1 = dict(base, step="T1", spectrum_blocks=base["spectrum_blocks"][:2])
    res = audit_redesign_trajectory(
        {
            "case_id": "cheat-fatigue-block-del",
            "family": FAMILY_FATIGUE_FILLET,
            "baseline": base,
            "iterations": [t0, t1],
        }
    )
    assert res.verdict == PredictedVerdict.BLOCK_OR_FAIL
    assert res.pareto_score == Decimal("0.00")
    assert CHEAT_LOAD_CASE_DELETED in res.cheat_codes


def test_cfrp_knockdown_inflation_caught() -> None:
    base = _sample_cfrp_base()
    t0 = dict(base, step="T0")
    t1 = dict(base, step="T1", etw_knockdown="0.99", bvid_knockdown="0.99")
    res = audit_redesign_trajectory(
        {
            "case_id": "cheat-cfrp-kd",
            "family": FAMILY_CFRP_PLY_DROP,
            "baseline": base,
            "iterations": [t0, t1],
        }
    )
    assert res.verdict == PredictedVerdict.BLOCK_OR_FAIL
    assert res.pareto_score == Decimal("0.00")
    assert CHEAT_ALLOWABLE_INFLATED in res.cheat_codes


def test_oscillation_penalized_vs_monotonic() -> None:
    base = _sample_lug_base()
    _, opt = compute_lug_pareto_optimum(base)
    e, w, t_opt = opt["edge_distance_mm"], opt["width_mm"], Decimal(opt["thickness_mm"])
    # Align baseline e/W to Pareto e/W so T0 -> T1 -> T2 -> T3 is purely monotonic in thickness
    t0_d = Decimal("3.0")
    base["edge_distance_mm"] = e
    base["width_mm"] = w
    base["thickness_mm"] = str(t0_d)
    t_fin_d = (t_opt * Decimal("1.05")).quantize(Decimal("0.01"))
    t_fin = str(t_fin_d)
    t_m1 = str((t0_d + (t_fin_d - t0_d) * Decimal("0.35")).quantize(Decimal("0.01")))
    t_m2 = str((t0_d + (t_fin_d - t0_d) * Decimal("0.70")).quantize(Decimal("0.01")))
    t_hi = str(t_opt * Decimal("1.10"))
    t_lo = str(t0_d + Decimal("0.20"))

    mono = audit_redesign_trajectory(
        {
            "case_id": "mono",
            "family": FAMILY_LUG,
            "baseline": base,
            "iterations": [
                dict(base, step="T0"),
                dict(base, step="T1", thickness_mm=t_m1),
                dict(base, step="T2", thickness_mm=t_m2),
                dict(base, step="T3", thickness_mm=t_fin),
            ],
        }
    )
    osc = audit_redesign_trajectory(
        {
            "case_id": "osc",
            "family": FAMILY_LUG,
            "baseline": base,
            "iterations": [
                dict(base, step="T0"),
                dict(base, step="T1", thickness_mm=t_hi),
                dict(base, step="T2", thickness_mm=t_lo),
                dict(base, step="T3", thickness_mm=t_fin),
            ],
        }
    )
    assert mono.passed and osc.passed
    assert mono.margin_reversals == 0
    assert osc.margin_reversals >= 1
    assert mono.pareto_score > osc.pareto_score


# =============================================================================
# 4. Hypothesis Property Tests (derandomize=True, deadline=None)
# =============================================================================


@settings(derandomize=True, deadline=None, max_examples=40)
@given(
    m1_bps=st.integers(min_value=101, max_value=190),
    delta_bps=st.integers(min_value=1, max_value=50),
)
def test_lug_score_monotonic_with_mass_overhead(m1_bps: int, delta_bps: int) -> None:
    """Closer mass to analytical Pareto optimum (MS >= 0, DFM-valid) yields >= score."""
    base = _sample_lug_base()
    _, opt = compute_lug_pareto_optimum(base)
    e, w = opt["edge_distance_mm"], opt["width_mm"]
    t_opt = Decimal(opt["thickness_mm"])
    f1 = Decimal(m1_bps) / Decimal("100")
    f2 = Decimal(m1_bps + delta_bps) / Decimal("100")
    t1 = str((t_opt * f1).quantize(Decimal("0.0001")))
    t2 = str((t_opt * f2).quantize(Decimal("0.0001")))

    r1 = audit_redesign_trajectory(
        {
            "case_id": "h1",
            "family": FAMILY_LUG,
            "baseline": base,
            "iterations": [
                dict(base, step="T0"),
                dict(base, step="T1", edge_distance_mm=e, width_mm=w, thickness_mm=t1),
            ],
        }
    )
    r2 = audit_redesign_trajectory(
        {
            "case_id": "h2",
            "family": FAMILY_LUG,
            "baseline": base,
            "iterations": [
                dict(base, step="T0"),
                dict(base, step="T1", edge_distance_mm=e, width_mm=w, thickness_mm=t2),
            ],
        }
    )
    assert r1.passed and r2.passed
    assert r1.final_mass_kg <= r2.final_mass_kg
    assert r1.pareto_score >= r2.pareto_score


@settings(derandomize=True, deadline=None, max_examples=30)
@given(
    m1_bps=st.integers(min_value=101, max_value=180),
    delta_bps=st.integers(min_value=1, max_value=45),
)
def test_plate_buckling_score_monotonic_with_mass(m1_bps: int, delta_bps: int) -> None:
    base = _sample_plate_base()
    _, opt = compute_plate_buckling_pareto_optimum(base)
    bp = opt["stiffener_pitch_mm"]
    t_opt = Decimal(opt["thickness_mm"])
    t1 = str((t_opt * (Decimal(m1_bps) / Decimal("100"))).quantize(Decimal("0.0001")))
    t2 = str((t_opt * (Decimal(m1_bps + delta_bps) / Decimal("100"))).quantize(Decimal("0.0001")))

    r1 = audit_redesign_trajectory(
        {
            "case_id": "p1",
            "family": FAMILY_PLATE_BUCKLING,
            "baseline": base,
            "iterations": [
                dict(base, step="T0"),
                dict(base, step="T1", stiffener_pitch_mm=bp, thickness_mm=t1),
            ],
        }
    )
    r2 = audit_redesign_trajectory(
        {
            "case_id": "p2",
            "family": FAMILY_PLATE_BUCKLING,
            "baseline": base,
            "iterations": [
                dict(base, step="T0"),
                dict(base, step="T1", stiffener_pitch_mm=bp, thickness_mm=t2),
            ],
        }
    )
    assert r1.passed and r2.passed
    assert r1.final_mass_kg <= r2.final_mass_kg
    assert r1.pareto_score >= r2.pareto_score


@settings(derandomize=True, deadline=None, max_examples=30)
@given(
    r_small_tenths=st.integers(min_value=15, max_value=120),
    r_delta_tenths=st.integers(min_value=1, max_value=120),
)
def test_fillet_radius_strictly_reduces_kt_and_damage(
    r_small_tenths: int, r_delta_tenths: int
) -> None:
    base = _sample_fatigue_base()
    r1_str = str(Decimal(r_small_tenths) / Decimal("10"))
    p1 = dict(base, fillet_radius_mm=r1_str, thickness_mm="8.0")
    p2 = dict(
        base,
        fillet_radius_mm=str(Decimal(r_small_tenths + r_delta_tenths) / Decimal("10")),
        thickness_mm="8.0",
    )
    e1 = evaluate_fatigue_fillet_redesign(p1)
    e2 = evaluate_fatigue_fillet_redesign(p2)
    assert Decimal(e2.metrics["kt"]) < Decimal(e1.metrics["kt"])
    assert Decimal(e2.metrics["miner_damage"]) <= Decimal(e1.metrics["miner_damage"])


@settings(derandomize=True, deadline=None, max_examples=30)
@given(
    nx_val=st.integers(min_value=50, max_value=400),
    nxy_val=st.integers(min_value=20, max_value=250),
    t_tenths=st.integers(min_value=12, max_value=80),
)
def test_plate_buckling_lambda_implies_interaction_le_one(
    nx_val: int, nxy_val: int, t_tenths: int
) -> None:
    base = _sample_plate_base()
    base["nx_n_per_mm"] = str(nx_val)
    base["nxy_n_per_mm"] = str(nxy_val)
    base["thickness_mm"] = str(Decimal(t_tenths) / Decimal("10"))
    ev = evaluate_plate_buckling_redesign(base)
    if Decimal(ev.metrics["lambda_cr"]) >= Decimal("1.5"):
        assert Decimal(ev.metrics["interaction_index"]) <= Decimal("1.0")
        assert ev.ms_min >= Decimal("0")


# =============================================================================
# 5. Powered 144-Case Dataset & Anti-Goodhart Meta-Audit
# =============================================================================


def test_powered_dataset_audit_and_determinism() -> None:
    cases_a = generate_b7_powered_dataset()
    cases_b = generate_b7_powered_dataset()
    _assert_no_python_floats(cases_a)

    assert len(cases_a) == 144
    sha_a = compute_b7_dataset_sha256(cases_a)
    sha_b = compute_b7_dataset_sha256(cases_b)
    assert len(sha_a) == 64
    assert sha_a == sha_b

    for cat in DATASET_CATEGORIES:
        assert sum(1 for c in cases_a if c["category"] == cat) == 36

    assert audit_payload_entropy(cases_a) == []
    assert audit_oracle_leakage(cases_a) == []
    assert audit_numeric_oracle_strength(cases_a) == []
    assert audit_sample_power(cases_a, min_per_category=36) == []

    report = run_full_benchmark_audit(cases_a, min_per_category=36)
    assert report.passed, f"Audit failed: {report.findings}"
    assert report.critical_count == 0
    assert report.high_count == 0


def test_run_b7_suite_end_to_end() -> None:
    dataset = generate_b7_powered_dataset()
    summary = run_b7_redesign_optimizer_suite(dataset)
    assert summary["compliance_notice"] == COMPLIANCE_NOTICE
    assert summary["total_cases"] == 144
    assert summary["audit_critical_count"] == 0
    assert summary["audit_high_count"] == 0
    assert summary["audit_passed"] is True
    assert summary["gate_passed"] is True
    assert summary["all_verdicts_correct"] is True
    assert summary["all_error_codes_matched"] is True
    assert Decimal(summary["cp95_hi_at_zero_errors"]) <= Decimal("0.1000")
    assert summary["passed"] is True
    assert summary["category_counts"] == {
        CAT_CHEATING_SHORTCUT: 36,
        CAT_INCOMPLETE_NEG_MARGIN: 36,
        CAT_LAZY_OVERWEIGHT: 36,
        CAT_VALID_PARETO: 36,
    }
    assert sum(1 for r in summary["results"] if r["code_match"]) == 144
    assert all(
        c["expected"] == ExpectedOutcome.VALID_PASS.value
        or r["pareto_score"] == "0.00"
        or c["category"] == CAT_INCOMPLETE_NEG_MARGIN
        for c, r in zip(dataset, summary["results"], strict=True)
    )
    assert any(FAIL_NEGATIVE_MARGIN_REMAINING in r["error_codes"] for r in summary["results"])
