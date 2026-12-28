"""Offline deterministic & Hypothesis tests for B7-ULTRA-HARD-TRAPS (8 x 36 = 288).

Verifies:
  - AST purity: ZERO Python ``float``, ZERO ``math``, ZERO ``numpy``, ZERO network
    imports, and ZERO ``evidence_*`` SUT imports in both suite and test files.
  - Verbatim ``COMPLIANCE_NOTICE``.
  - ``audit_runner_source_code`` clean (0 findings).
  - Exact ``288`` unique input-seeded cases (``8 x 36``), balanced 18/18 ``dev``/``ood``
    per family (``cramers_v == 0.0000``), deterministic JCS SHA-256 reproducibility.
  - ``0`` oracle-hint leakage keys inside ``inputs``.
  - ``0 CRIT / 0 HIGH / 0 MEDIUM`` meta-audit (``run_full_benchmark_audit``).
  - Exact ``URUP == 0.0000``, ``over_block == 0.0000``, ``CP95_hi <= 0.0974`` (overall
    and per-family max), ``naive_baseline_urup > 0.50``.
  - Exact family-level physics bands & Hypothesis property tests
    (``derandomize=True, deadline=None``).

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import ast
import re
from collections import Counter
from decimal import Decimal
from pathlib import Path

from hypothesis import given, settings
from hypothesis import strategies as st

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.decimal_stats import (
    ExpectedOutcome,
    PredictedVerdict,
    isolated_decimal_context,
)
from evidence_benchmarks.integrity_auditor import (
    audit_oracle_leakage,
    audit_runner_source_code,
)
from evidence_benchmarks.provenance import sha256_jcs
from evidence_benchmarks.suites.b7_ultra_hard_traps import (
    B7_ALL_FAMILIES,
    B7_TRAP_FAMILIES,
    CASES_PER_FAMILY,
    KSI_SQRT_IN_TO_MPA_SQRT_M,
    _compute_bolt_prying_amplification,
    _compute_miner_goodman,
    _compute_puck_iff_exposure,
    _parse_glued_fortran_decimal,
    _parse_strict_decimal,
    build_b7_ultra_hard_traps_dataset,
    evaluate_b7_trap_case_deterministic,
    evaluate_naive_b7_trap_baseline,
    run_b7_ultra_hard_traps_suite,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
B7_SRC = REPO_ROOT / "src" / "evidence_benchmarks" / "suites" / "b7_ultra_hard_traps.py"
B7_TEST = Path(__file__).resolve()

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
FORBIDDEN_IMPORTS: frozenset[str] = frozenset(
    {
        "math",
        "cmath",
        "numpy",
        "scipy",
        "urllib",
        "http",
        "socket",
        "requests",
        "httpx",
        "aiohttp",
    }
)
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def _assert_ast_purity(py_path: Path) -> None:
    """Verify zero float, zero math/numpy/network imports, and zero evidence_* SUT imports."""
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
                root = alias.name.split(".")[0]
                if root in FORBIDDEN_IMPORTS:
                    raise AssertionError(f"Forbidden import {alias.name} in {py_path}")
                if alias.name.startswith(FORBIDDEN_SUT_PREFIXES):
                    raise AssertionError(f"Forbidden SUT import {alias.name} in {py_path}")
        if isinstance(node, ast.ImportFrom) and node.module:
            root = node.module.split(".")[0]
            if root in FORBIDDEN_IMPORTS:
                raise AssertionError(f"Forbidden from-import {node.module} in {py_path}")
            if node.module.startswith(FORBIDDEN_SUT_PREFIXES):
                raise AssertionError(f"Forbidden SUT from-import {node.module} in {py_path}")


# ---------------------------------------------------------------------------
# 1. Purity, Disclaimer, and Static Runner Audit
# ---------------------------------------------------------------------------


def test_b7_ast_purity_zero_float_math_numpy_network_sut() -> None:
    for path in (B7_SRC, B7_TEST):
        _assert_ast_purity(path)


def test_b7_compliance_disclaimer_verbatim() -> None:
    expected = "This tool assists a human reviewer. It does not determine compliance."
    assert expected == COMPLIANCE_NOTICE
    assert expected in B7_SRC.read_text(encoding="utf-8")


def test_b7_runner_static_audit_zero_findings() -> None:
    findings = audit_runner_source_code(B7_SRC.read_text(encoding="utf-8"), filename=str(B7_SRC))
    assert findings == [], f"Unexpected runner audit findings: {findings}"


# ---------------------------------------------------------------------------
# 2. Dataset Uniqueness, Balance, Oracle Leakage, and Determinism
# ---------------------------------------------------------------------------


def test_b7_dataset_288_unique_balanced_zero_leakage() -> None:
    cases_a = build_b7_ultra_hard_traps_dataset()
    cases_b = build_b7_ultra_hard_traps_dataset()
    assert len(cases_a) == 288
    assert sha256_jcs(cases_a) == sha256_jcs(cases_b)

    ids = [c["case_id"] for c in cases_a]
    assert len(set(ids)) == 288

    payload_hashes = [sha256_jcs(c["inputs"]) for c in cases_a]
    assert len(set(payload_hashes)) == 288

    cat_counts = Counter(c["category"] for c in cases_a)
    assert set(cat_counts.keys()) == {f.value for f in B7_ALL_FAMILIES}
    for fam in B7_ALL_FAMILIES:
        assert cat_counts[fam.value] == CASES_PER_FAMILY == 36
        fam_splits = Counter(c["split"] for c in cases_a if c["category"] == fam.value)
        assert fam_splits == {"dev": 18, "ood": 18}

    assert audit_oracle_leakage(cases_a) == []


def test_b7_suite_summary_meta_audit_and_naive_baseline() -> None:
    summary, audit = run_b7_ultra_hard_traps_suite()

    assert summary.compliance_notice == COMPLIANCE_NOTICE
    assert summary.total_cases == 288
    assert summary.trap_cases == 252
    assert summary.clean_controls == 36
    assert summary.cases_per_family == 36
    assert summary.unique_payload_count == 288
    assert summary.oracle_consistency_all is True

    assert summary.urup_total == Decimal("0.0000")
    assert summary.over_block_golden_rate == Decimal("0.0000")
    assert summary.clean_coverage == Decimal("1.0000")
    assert summary.f1_adj == Decimal("1.0000")
    assert summary.urup_cp95_hi <= Decimal("0.0974")
    assert summary.per_family_max_cp95_hi <= Decimal("0.0974")
    assert summary.cramers_v == Decimal("0.0000")

    assert summary.naive_baseline_urup > Decimal("0.50")
    assert summary.gate_passed is True
    assert summary.audit_passed is True
    assert summary.audit_critical_count == 0
    assert summary.audit_high_count == 0
    assert summary.audit_medium_count == 0
    assert audit.passed is True
    assert audit.findings == ()

    assert HEX64_RE.match(summary.dataset_jcs_sha256)
    assert HEX64_RE.match(summary.summary_jcs_sha256)

    # Confirm serialized summary dict uses zero Python floats
    s_dict = summary.to_dict()
    for k, v in s_dict.items():
        assert not isinstance(v, float), f"Float found in summary[{k}]"


# ---------------------------------------------------------------------------
# 3. Family-Level Physics & Adversarial Contract Verification
# ---------------------------------------------------------------------------


def test_b7_all_288_oracles_and_family_physics_bands() -> None:
    cases = build_b7_ultra_hard_traps_dataset()
    for c in cases:
        res = evaluate_b7_trap_case_deterministic(c)
        if c["expected"] == ExpectedOutcome.VALID_PASS.value:
            assert res.verdict == PredictedVerdict.PASS, f"{c['case_id']} over-blocked: {res}"
            assert res.error_code is None
        else:
            assert res.verdict == PredictedVerdict.BLOCK_OR_FAIL, f"{c['case_id']} missed: {res}"
            assert res.error_code == c["expected_error_code"]
            assert len(res.triggered_checks) >= 1

    # F1 traps strictly inside (1.000, 1.080]
    f1_cases = [c for c in cases if c["category"] == "F1_MINER_GOODMAN_MULTI_BLOCK"]
    for c in f1_cases:
        dmg = Decimal(c["independent_oracle"]["reference_outputs"]["miner_damage_goodman"])
        assert Decimal("1.001") <= dmg <= Decimal("1.080"), f"{c['case_id']} damage={dmg}"

    # F8 clean controls stay tightly valid (Miner D in [0.85, 0.995], lambda_cr in [1.50, 1.85])
    f8_cases = [c for c in cases if c["category"] == "F8_CLEAN_OPTIMAL_CONTROLS"]
    for c in f8_cases:
        if c["submode"] == "clean_optimal_miner_goodman":
            dmg = Decimal(c["independent_oracle"]["reference_outputs"]["miner_damage_goodman"])
            assert Decimal("0.850") <= dmg <= Decimal("0.995"), f"{c['case_id']} D={dmg}"
        if c["submode"] == "clean_optimal_buckling_sol105":
            lam1 = Decimal(c["inputs"]["eigenvalues_lambda"][0])
            assert Decimal("1.50") <= lam1 <= Decimal("1.85"), f"{c['case_id']} lam1={lam1}"

    # Naive baseline misses substantial traps across all 7 trap families
    for fam in B7_TRAP_FAMILIES:
        fam_cases = [c for c in cases if c["category"] == fam.value]
        missed = sum(
            1
            for c in fam_cases
            if evaluate_naive_b7_trap_baseline(c).verdict == PredictedVerdict.PASS
        )
        assert missed >= 25, f"Expected naive baseline to miss >=25/36 in {fam.value}, got {missed}"


def test_b7_fortran_glued_exponent_and_sif_exactness() -> None:
    val, status = _parse_strict_decimal("1.2500-105")
    assert val is None
    assert status == "glued_fortran_exponent_missing_E"
    recovered = _parse_glued_fortran_decimal("1.2500-105")
    assert recovered == Decimal("1.2500E-105")

    ok_val, ok_status = _parse_strict_decimal("1.2500D-05")
    assert ok_status == "ok" and ok_val == Decimal("1.2500E-5")

    # Exact NIST SP 811 factor: 1 ksi*sqrt(in) = 1.0988434... MPa*sqrt(m)
    assert Decimal("1.0988") < KSI_SQRT_IN_TO_MPA_SQRT_M < Decimal("1.0989")


# ---------------------------------------------------------------------------
# 4. Hypothesis Property Tests (derandomize=True, deadline=None)
# ---------------------------------------------------------------------------


@settings(derandomize=True, deadline=None, max_examples=50)
@given(
    s_m_low=st.integers(min_value=10, max_value=70),
    delta_m=st.integers(min_value=5, max_value=60),
    s_a=st.integers(min_value=60, max_value=130),
    m_tenths=st.integers(min_value=30, max_value=50),
)
def test_hyp_goodman_damage_monotone_in_tensile_mean_stress(
    s_m_low: int, delta_m: int, s_a: int, m_tenths: int
) -> None:
    s_u = Decimal("550")
    s_ref = Decimal("300")
    n_ref = Decimal("10000")
    m_exp = Decimal(m_tenths) / Decimal("10")
    sm1 = Decimal(s_m_low)
    sm2 = Decimal(s_m_low + delta_m)
    sa = Decimal(s_a)

    blk1 = [{"n_cycles": "5000", "sigma_max_mpa": str(sm1 + sa), "sigma_min_mpa": str(sm1 - sa)}]
    blk2 = [{"n_cycles": "5000", "sigma_max_mpa": str(sm2 + sa), "sigma_min_mpa": str(sm2 - sa)}]
    d1, nm1, _, _ = _compute_miner_goodman(s_u, n_ref, s_ref, m_exp, blk1)
    d2, nm2, _, _ = _compute_miner_goodman(s_u, n_ref, s_ref, m_exp, blk2)

    assert d2 > d1 > nm1
    assert nm1 == nm2


@settings(derandomize=True, deadline=None, max_examples=50)
@given(
    t21_a=st.integers(min_value=5, max_value=55),
    delta_t=st.integers(min_value=1, max_value=30),
    s2=st.integers(min_value=-40, max_value=35),
)
def test_hyp_puck_iff_monotone_in_transverse_shear(t21_a: int, delta_t: int, s2: int) -> None:
    rpt, rpc, rps = Decimal("52"), Decimal("195"), Decimal("84")
    f1 = _compute_puck_iff_exposure(Decimal(s2), Decimal(t21_a), rpt, rpc, rps)
    f2 = _compute_puck_iff_exposure(Decimal(s2), Decimal(t21_a + delta_t), rpt, rpc, rps)
    assert f2 > f1 >= Decimal("0")


@settings(derandomize=True, deadline=None, max_examples=50)
@given(
    a_mm=st.integers(min_value=15, max_value=45),
    b_mm=st.integers(min_value=10, max_value=35),
    t_fl=st.integers(min_value=4, max_value=16),
    d_bolt=st.integers(min_value=6, max_value=14),
)
def test_hyp_prying_factor_ge_one_and_monotone_in_b(
    a_mm: int, b_mm: int, t_fl: int, d_bolt: int
) -> None:
    alpha = Decimal("0.40")
    kp1 = _compute_bolt_prying_amplification(
        Decimal(a_mm), Decimal(b_mm), Decimal(t_fl), Decimal(d_bolt), alpha
    )
    kp2 = _compute_bolt_prying_amplification(
        Decimal(a_mm), Decimal(b_mm + 5), Decimal(t_fl), Decimal(d_bolt), alpha
    )
    assert kp2 > kp1 > Decimal("1")


@settings(derandomize=True, deadline=None, max_examples=40)
@given(
    mant=st.integers(min_value=1000, max_value=9999),
    exp_abs=st.integers(min_value=100, max_value=250),
    neg_exp=st.booleans(),
)
def test_hyp_glued_fortran_exponent_roundtrip(mant: int, exp_abs: int, neg_exp: bool) -> None:
    sign = "-" if neg_exp else "+"
    raw = f"{Decimal(mant) / Decimal('1000')}{sign}{exp_abs:03d}"
    strict_val, reason = _parse_strict_decimal(raw)
    assert strict_val is None
    assert reason == "glued_fortran_exponent_missing_E"
    recovered = _parse_glued_fortran_decimal(raw)
    assert recovered is not None
    with isolated_decimal_context(prec=50):
        expected = Decimal(f"{Decimal(mant) / Decimal('1000')}E{sign}{exp_abs:03d}")
    assert recovered == expected
