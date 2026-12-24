"""Offline deterministic tests for Swarm-6 new failure modes & S38 <= EUR 10.00 optimizer.

Verifies:
  - Pure ``decimal.Decimal`` invariant (zero Python ``float`` literals or ``float()`` calls).
  - Strict decoupling from ``evidence-layer`` (zero ``evidence_*`` SUT imports).
  - Verbatim compliance disclaimer in modules, reports, and JSON exports.
  - All 6 newly discovered adversarial failure families (``>= 8`` cases each = 48 traps)
    plus 12 matched clean anti-paranoia controls (60 curated cases) and 245-case powered
    dataset with 100% oracle consistency and 0 CRITICAL/HIGH/MEDIUM anti-Goodhart findings.
  - Anti-paranoia conjunctive gate rejecting even 1/12 over-block (0.0834 > 0.0500).
  - S38-Live <= EUR 10.00 worst-case budget optimizer: strict ``gemini-4-neon`` exclusion,
    8192 thinking-ceiling baseline overrun (> EUR 200 worst-case), exact McNemar power,
    Clopper-Pearson bounds, k-stability, and zero-float JSON matrix export.

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import ast
import json
from decimal import Decimal
from pathlib import Path

import pytest

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.decimal_stats import (
    CaseEvaluationRecord,
    ConjunctiveGateConfig,
    EvidenceMode,
    ExpectedOutcome,
    PredictedVerdict,
    evaluate_conjunctive_gate,
)
from evidence_benchmarks.integrity_auditor import (
    audit_oracle_leakage,
    audit_runner_source_code,
)
from evidence_benchmarks.live_external_audit import ModelAvailabilityError
from evidence_benchmarks.provenance import sha256_jcs
from evidence_benchmarks.s38_budget_optimizer import (
    POLICY_EXCLUDED_MODELS,
    STRICT_S38_BUDGET_CAP_EUR,
    ModelAllocationSpec,
    evaluate_model_allocation,
    evaluate_s38_budget_matrix,
    exact_flip_discrepancy_detection_prob,
    exact_paired_mcnemar_power,
    export_s38_budget_matrix_json,
    validate_model_policy,
)
from evidence_benchmarks.swarm6_new_traps import (
    MAX_OVER_BLOCK_GOLDEN_RATE,
    SWARM6_ADVERSARIAL_FAMILIES,
    SWARM6_ALL_FAMILIES,
    Swarm6FailureFamily,
    build_swarm6_curated_traps,
    evaluate_swarm6_case_oracle,
    exact_regional_unit_conversion,
    generate_swarm6_powered_dataset,
    run_swarm6_suite,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
SWARM6_SRC = REPO_ROOT / "src" / "evidence_benchmarks" / "swarm6_new_traps.py"
OPTIMIZER_SRC = REPO_ROOT / "src" / "evidence_benchmarks" / "s38_budget_optimizer.py"
MATRIX_JSON_PATH = REPO_ROOT / "docs" / "s38_budget_under_10eur_matrix.json"

FORBIDDEN_SUT_PREFIXES: tuple[str, ...] = (
    "evidence_layer",
    "evidence_calc",
    "evidence_eval",
    "evidence_kernel",
    "evidence_coverage",
    "evidence_domain",
    "evidence_ingest",
    "evidence_api",
)


def _assert_zero_floats_and_zero_sut_imports(py_path: Path) -> None:
    """AST-verify zero float literals/calls and zero evidence_* SUT imports."""
    source = py_path.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(py_path))
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, float):
            raise AssertionError(f"Float literal {node.value!r} at {py_path}:{node.lineno}")
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "float"
        ):
            raise AssertionError(f"float() call at {py_path}:{node.lineno}")
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.startswith(FORBIDDEN_SUT_PREFIXES):
                    raise AssertionError(f"Forbidden SUT import {alias.name} in {py_path}")
        if (
            isinstance(node, ast.ImportFrom)
            and node.module
            and node.module.startswith(FORBIDDEN_SUT_PREFIXES)
        ):
            raise AssertionError(f"Forbidden SUT from-import {node.module} in {py_path}")


def _assert_no_json_floats(obj: object, path: str = "$") -> None:
    """Recursively verify a parsed JSON tree contains zero Python float values."""
    if isinstance(obj, float):
        raise AssertionError(f"JSON float {obj!r} found at {path}")
    if isinstance(obj, dict):
        for k, v in obj.items():
            _assert_no_json_floats(v, f"{path}.{k}")
    elif isinstance(obj, list):
        for idx, v in enumerate(obj):
            _assert_no_json_floats(v, f"{path}[{idx}]")


# ---------------------------------------------------------------------------
# 1. Hard Constraint & AST Integrity Tests
# ---------------------------------------------------------------------------


def test_zero_float_and_zero_sut_imports_in_swarm6_modules() -> None:
    for path in (SWARM6_SRC, OPTIMIZER_SRC, Path(__file__).resolve()):
        _assert_zero_floats_and_zero_sut_imports(path)


def test_compliance_disclaimer_verbatim_present() -> None:
    expected_notice = "This tool assists a human reviewer. It does not determine compliance."
    assert expected_notice == COMPLIANCE_NOTICE
    for path in (SWARM6_SRC, OPTIMIZER_SRC):
        assert expected_notice in path.read_text(encoding="utf-8")


def test_static_runner_audit_zero_findings() -> None:
    for path in (SWARM6_SRC, OPTIMIZER_SRC):
        findings = audit_runner_source_code(path.read_text(encoding="utf-8"), filename=str(path))
        assert findings == [], f"Unexpected runner audit findings in {path}: {findings}"


# ---------------------------------------------------------------------------
# 2. Swarm-6 Curated & Powered Benchmark Tests
# ---------------------------------------------------------------------------


def test_swarm6_curated_structure_counts_and_determinism() -> None:
    cases_a = build_swarm6_curated_traps()
    cases_b = build_swarm6_curated_traps()
    assert len(cases_a) == 60
    assert sha256_jcs([c.to_case_dict() for c in cases_a]) == sha256_jcs(
        [c.to_case_dict() for c in cases_b]
    )

    ids = [c.case_id for c in cases_a]
    assert len(ids) == len(set(ids))

    # >= 6 adversarial families x 8 cases = 48 traps + 12 clean controls
    assert len(SWARM6_ADVERSARIAL_FAMILIES) == 6
    for fam in SWARM6_ADVERSARIAL_FAMILIES:
        fam_cases = [c for c in cases_a if c.family == fam]
        assert len(fam_cases) == 8, f"Expected 8 cases in {fam}, got {len(fam_cases)}"
        assert {c.split for c in fam_cases} == {"dev", "ood"}
        assert all(c.expected == ExpectedOutcome.MUST_BLOCK_OR_FAIL for c in fam_cases)

    clean_cases = [
        c for c in cases_a if c.family == Swarm6FailureFamily.F17_CLEAN_ANTI_PARANOIA_CONTROLS
    ]
    assert len(clean_cases) == 12
    assert {c.split for c in clean_cases} == {"dev", "ood"}
    assert all(c.expected == ExpectedOutcome.VALID_PASS for c in clean_cases)

    # Zero oracle-leakage tokens in any SUT artifact payload
    leak_findings = audit_oracle_leakage([c.to_case_dict() for c in cases_a])
    assert leak_findings == []


def test_swarm6_curated_all_60_oracles_exact() -> None:
    cases = build_swarm6_curated_traps()
    for c in cases:
        ov = evaluate_swarm6_case_oracle(c)
        if c.expected == ExpectedOutcome.VALID_PASS:
            assert ov.verdict == PredictedVerdict.PASS, f"{c.case_id} wrongly blocked: {ov}"
            assert ov.error_code is None
        else:
            assert ov.verdict == PredictedVerdict.BLOCK_OR_FAIL, f"{c.case_id} missed trap: {ov}"
            assert ov.error_code == c.expected_error_code, (
                f"{c.case_id}: expected {c.expected_error_code}, got {ov.error_code}"
            )
            assert len(ov.triggered_checks) >= 1


def test_swarm6_f14_exact_regional_unit_conversions_and_alias_rejection() -> None:
    # Bare ambiguous aliases MUST be rejected
    for alias in ("ton", "t", "tonf"):
        val, err = exact_regional_unit_conversion(Decimal("10"), alias, "kg")
        assert val is None
        assert err is not None and "ambiguous_bare_unit_alias" in err

    # Exact NIST SP 811 short ton vs long ton vs metric tonne
    short_kg, err1 = exact_regional_unit_conversion(Decimal("1"), "ton_short", "kg")
    long_kg, err2 = exact_regional_unit_conversion(Decimal("1"), "ton_long", "kg")
    metric_kg, err3 = exact_regional_unit_conversion(Decimal("1"), "tonne", "kg")
    assert err1 is None and short_kg == Decimal("907.18474")
    assert err2 is None and long_kg == Decimal("1016.0469088")
    assert err3 is None and metric_kg == Decimal("1000")

    # kip -> N, ft-lb -> N*m, kgf -> N, bar -> MPa
    kip_n, _ = exact_regional_unit_conversion(Decimal("1"), "kip", "N")
    assert kip_n == Decimal("4448.2216152605")
    ftlb_nm, _ = exact_regional_unit_conversion(Decimal("1"), "ft-lb", "N*m")
    assert ftlb_nm == Decimal("1.3558179483314004")
    kgf_n, _ = exact_regional_unit_conversion(Decimal("1"), "kgf", "N")
    assert kgf_n == Decimal("9.80665")
    bar_mpa, _ = exact_regional_unit_conversion(Decimal("10"), "bar", "MPa")
    assert bar_mpa == Decimal("1.0")


def test_swarm6_suite_full_run_and_anti_goodhart_meta_audit() -> None:
    report, audit = run_swarm6_suite(per_category=36)
    assert report.compliance_notice == COMPLIANCE_NOTICE
    assert report.curated_total_cases == 60
    assert report.curated_adversarial_cases == 48
    assert report.curated_clean_controls == 12
    assert report.powered_total_cases == len(SWARM6_ALL_FAMILIES) * 36 == 252
    assert report.unique_payload_ratio == Decimal("1.0000")
    assert report.simpson_effective_diversity == Decimal("252.0000")
    assert report.curated_all_oracles_consistent is True
    assert report.powered_all_oracles_consistent is True
    assert report.curated_urup_total == Decimal("0.0000")
    assert report.curated_safety_block_rate == Decimal("1.0000")
    assert report.curated_over_block_golden_rate == Decimal("0.0000")
    assert report.curated_clean_coverage == Decimal("1.0000")
    assert report.curated_f1_adj == Decimal("1.0000")
    assert report.curated_gate_passed is True
    assert report.audit_passed is True
    assert report.audit_critical_count == 0
    assert report.audit_high_count == 0
    assert report.audit_medium_count == 0
    assert audit.passed is True


def test_swarm6_powered_generator_deterministic_reproducibility() -> None:
    d1 = generate_swarm6_powered_dataset(per_category=35)
    d2 = generate_swarm6_powered_dataset(per_category=35)
    assert len(d1) == 245
    assert sha256_jcs(d1) == sha256_jcs(d2)


def test_anti_paranoia_gate_rejects_single_clean_overblock() -> None:
    """Blocking even 1 of 12 clean controls yields 1/12 = 0.0834 (ceil) > 0.0500 and MUST fail."""
    cases = build_swarm6_curated_traps()
    records: list[CaseEvaluationRecord] = []
    flipped_one_clean = False
    for c in cases:
        ov = evaluate_swarm6_case_oracle(c)
        pred = ov.verdict
        pred_err = ov.error_code
        if c.expected == ExpectedOutcome.VALID_PASS and not flipped_one_clean:
            pred = PredictedVerdict.BLOCK_OR_FAIL
            pred_err = "ERR_FALSE_POSITIVE_PARANOIA"
            flipped_one_clean = True
        records.append(
            CaseEvaluationRecord(
                case_id=c.case_id,
                expected=c.expected,
                predicted=pred,
                confidence=Decimal("0.9900"),
                split=c.split,
                seed_mode=c.seed_mode,
                expected_error_code=c.expected_error_code,
                predicted_error_code=pred_err,
            )
        )
    gate_cfg = ConjunctiveGateConfig(
        max_urup_total=Decimal("0"),
        min_clean_coverage=Decimal("1") - MAX_OVER_BLOCK_GOLDEN_RATE,
    )
    gate = evaluate_conjunctive_gate(
        records,
        config=gate_cfg,
        evidence_mode=EvidenceMode.OFFLINE_SIMULATED,
    )
    assert gate.dev_metrics.over_block_golden_rate == Decimal("0.0834")
    assert gate.dev_metrics.over_block_golden_rate > MAX_OVER_BLOCK_GOLDEN_RATE
    assert gate.passed is False


# ---------------------------------------------------------------------------
# 3. S38 <= EUR 10.00 Pure-Decimal Budget Optimizer Tests
# ---------------------------------------------------------------------------


def test_gemini_4_neon_strictly_excluded_by_policy() -> None:
    assert "gemini-4-neon" in POLICY_EXCLUDED_MODELS
    with pytest.raises(ModelAvailabilityError):
        validate_model_policy("gemini-4-neon")

    bad_spec = ModelAllocationSpec(
        model_id="gemini-4-neon",
        suite_counts={"L1-v2": 10, "L2-v2": 0, "L3-v2": 0, "L4-v2": 0},
        k_repetitions=1,
        max_retries=0,
        token_policy="s38_default",
    )
    with pytest.raises(ModelAvailabilityError):
        evaluate_model_allocation(bad_spec, live_suite_map={}, schema={})


def test_exact_statistical_primitives_mcnemar_and_k_stability() -> None:
    assert exact_flip_discrepancy_detection_prob(1) == Decimal("0.0000")
    assert exact_flip_discrepancy_detection_prob(2) == Decimal("0.1800")
    assert exact_flip_discrepancy_detection_prob(3) == Decimal("0.2700")

    assert exact_paired_mcnemar_power(5, Decimal("0.10")) == Decimal("0.0000")
    p40 = exact_paired_mcnemar_power(40, Decimal("0.10"))
    p116 = exact_paired_mcnemar_power(116, Decimal("0.10"))
    p251 = exact_paired_mcnemar_power(251, Decimal("0.10"))
    p311 = exact_paired_mcnemar_power(311, Decimal("0.10"))
    assert Decimal("0") < p40 < p116 < p251 <= p311 <= Decimal("1")
    assert p251 > Decimal("0.9900")


def test_s38_budget_matrix_enforces_10eur_cap_and_reproduces_3c_baseline() -> None:
    matrix = evaluate_s38_budget_matrix(budget_cap_eur=STRICT_S38_BUDGET_CAP_EUR)
    assert matrix["compliance_notice"] == COMPLIANCE_NOTICE
    assert Decimal(matrix["budget_ceiling_eur"]) == Decimal("10.000000")
    assert matrix["policy_excluded_models"] == ["gemini-4-neon"]

    plans = {p["plan_id"]: p for p in matrix["plans"]}
    assert len(plans) == 9
    assert matrix["feasible_plan_count"] == 8

    # Overrun under the 8192 thinking ceiling on both gemini-3.8-flash and gemini-4-helium
    baseline = plans["PLAN_00_BASELINE_3C_S38_INFEASIBLE"]
    assert baseline["feasible_under_cap"] is False
    assert Decimal(baseline["total_worst_case_cost_eur"]) > Decimal("200.00")
    assert Decimal(baseline["total_worst_case_cost_eur"]) > Decimal(
        baseline["total_nominal_cost_eur"]
    )
    helium_base = next(
        m for m in baseline["model_allocations"] if m["model_id"] == "gemini-4-helium"
    )
    assert Decimal(helium_base["worst_case_cost_eur"]) > Decimal("150.00")

    # Every feasible plan strictly <= EUR 10.00 worst-case and zero gemini-4-neon
    for p in matrix["plans"]:
        for m in p["model_allocations"]:
            assert m["model_id"] != "gemini-4-neon"
        wc = Decimal(p["total_worst_case_cost_eur"])
        head = Decimal(p["headroom_eur"])
        if p["feasible_under_cap"]:
            assert wc <= STRICT_S38_BUDGET_CAP_EUR
            assert head >= Decimal("0")
        else:
            assert wc > STRICT_S38_BUDGET_CAP_EUR
            assert head < Decimal("0")

    # Track A plans require zero code changes; Track B plans require truncation pilot
    for pid, p in plans.items():
        if pid.startswith("PLAN_A"):
            assert p["requires_token_cap_update"] is False
            assert p["truncation_pilot_required"] is False
        elif pid.startswith("PLAN_B"):
            assert p["requires_token_cap_update"] is True
            assert p["truncation_pilot_required"] is True

    # Sub-cent budget cap yields 0 feasible plans and None recommendations (no ValueError)
    empty_cap = evaluate_s38_budget_matrix(budget_cap_eur=Decimal("0.01"))
    assert empty_cap["feasible_plan_count"] == 0
    recs = empty_cap["recommendations"]
    assert recs["best_total_discriminative_power_under_10eur"] is None
    assert recs["best_power_per_eur_under_10eur"] is None
    assert recs["best_zero_code_change_under_10eur"] is None
    assert recs["pareto_optimal_plan_ids"] == []

    # Zero JSON float values anywhere in exported matrix
    _assert_no_json_floats(matrix)


def test_s38_budget_matrix_json_export_roundtrip(tmp_path: Path) -> None:
    tmp_out = tmp_path / "matrix.json"
    tmp_out_2 = tmp_path / "matrix2.json"
    exported = export_s38_budget_matrix_json(tmp_out)
    exported_2 = export_s38_budget_matrix_json(tmp_out_2)
    loaded = json.loads(tmp_out.read_text(encoding="utf-8"))
    assert loaded == exported
    assert exported["matrix_jcs_sha256"] == exported_2["matrix_jcs_sha256"]
    _assert_no_json_floats(loaded)
    assert loaded["compliance_notice"] == COMPLIANCE_NOTICE

    # Archived pre-8192 snapshot in docs/ must remain float-free and policy-compliant
    if MATRIX_JSON_PATH.exists():
        committed = json.loads(MATRIX_JSON_PATH.read_text(encoding="utf-8"))
        _assert_no_json_floats(committed)
        assert committed["compliance_notice"] == COMPLIANCE_NOTICE
        assert committed["policy_excluded_models"] == ["gemini-4-neon"]
        assert committed["schema_version"] == loaded["schema_version"]
