"""Offline deterministic & Hypothesis tests for B7-HELIUM-BREAKERS (6 x 36 traps + 36 clean = 252).

Verifies:
  - AST purity: ZERO Python ``float``, ZERO ``math``/``numpy``/network imports, and ZERO
    ``evidence_*`` SUT imports in suite, script, and test files.
  - Verbatim ``COMPLIANCE_NOTICE``, ``gemini-4-neon`` exclusion, and MYSTRAN=MIT /
    CalculiX=GPL-2.0-only external CLI-only (``gpl_runtime_linked=False``) policy.
  - ``audit_runner_source_code`` clean (0 findings).
  - Exact ``252`` unique cases (``6 x 36 = 216`` powered traps + ``36`` hard clean optimal
    controls), balanced ``18/18`` dev/ood per family and ``3/3`` per submode
    (``cramers_v_category == 0.0000`` and ``cramers_v_method == 0.0000``).
  - ``0`` oracle-hint leakage keys inside ``inputs``.
  - ``0 CRITICAL / 0 HIGH / 0 MEDIUM`` meta-audit (``run_full_benchmark_audit``).
  - Exact ``URUP == 0.0000``, ``over_block == 0.0000``, ``clean_coverage == 1.0000``,
    ``F1_adj == 1.0000``, ``canonical_error_code_exact_match == 1.0000``,
    ``CP95_hi <= 0.1000`` (overall and per-family), ``naive_baseline_urup > 0.75``.
  - Zero JSON floats in exported manifest + deterministic RFC-8785 JCS SHA-256 sealing.
  - Hypothesis property tests (``derandomize=True, deadline=None``) on Miner/Goodman,
    CFRP ETW/BVID/bearing-bypass, and SHA-256 prefix collision detection.

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import ast
import json
import re
from collections import Counter
from decimal import Decimal
from pathlib import Path
from typing import Any

from hypothesis import given, settings
from hypothesis import strategies as st

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.decimal_stats import (
    EvidenceMode,
    ExpectedOutcome,
    PredictedVerdict,
    SeedMode,
    validate_seed_mode_purity,
)
from evidence_benchmarks.integrity_auditor import (
    audit_oracle_leakage,
    audit_runner_source_code,
)
from evidence_benchmarks.provenance import canonical_jcs_bytes, sha256_jcs
from evidence_benchmarks.suites.b7_helium_breakers import (
    B7_HELIUM_BREAKERS_SUITE_ID,
    CASES_PER_FAMILY,
    HB_ALL_FAMILIES,
    HB_TRAP_FAMILIES,
    PHASE6_LIVE_K3_ANCHOR,
    POLICY_EXCLUDED_MODELS,
    SOLVER_LICENSE_POLICY,
    HeliumBreakerFamily,
    _make_prefix_collision_hex,
    build_b7_helium_breakers_dataset,
    build_helium_breakers_manifest,
    compute_cfrp_etw_bvid_bearing_bypass,
    compute_miner_goodman_multi_block,
    evaluate_helium_breaker_case,
    evaluate_naive_helium_breaker_baseline,
    run_b7_helium_breakers_suite,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
HB_SRC = REPO_ROOT / "src" / "evidence_benchmarks" / "suites" / "b7_helium_breakers.py"
HB_SCRIPT = REPO_ROOT / "scripts" / "run_b7_helium_breakers.py"
HB_TEST = Path(__file__).resolve()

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
        if isinstance(node, ast.Constant) and isinstance(node.value, (float, complex)):
            raise AssertionError(f"Float/complex literal {node.value!r} at {py_path}:{node.lineno}")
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


def _assert_no_json_floats(obj: Any, path: str = "$") -> None:
    """Recursively verify a serialized JSON structure contains zero Python floats."""
    if isinstance(obj, float):
        raise AssertionError(f"JSON float detected at {path}: {obj!r}")
    if isinstance(obj, dict):
        for k, v in obj.items():
            _assert_no_json_floats(v, f"{path}.{k}")
    elif isinstance(obj, (list, tuple)):
        for i, item in enumerate(obj):
            _assert_no_json_floats(item, f"{path}[{i}]")


# ---------------------------------------------------------------------------
# 1. Purity, Policy, Compliance Notice, and Static Runner Audit
# ---------------------------------------------------------------------------


def test_hb_ast_purity_zero_float_math_numpy_network_sut() -> None:
    for path in (HB_SRC, HB_TEST, HB_SCRIPT):
        if path.exists():
            _assert_ast_purity(path)


def test_hb_compliance_notice_and_policy_invariants() -> None:
    expected = "This tool assists a human reviewer. It does not determine compliance."
    assert expected == COMPLIANCE_NOTICE
    assert expected in HB_SRC.read_text(encoding="utf-8")
    assert "gemini-4-neon" in POLICY_EXCLUDED_MODELS
    assert SOLVER_LICENSE_POLICY["MYSTRAN"] == "MIT"
    assert SOLVER_LICENSE_POLICY["CalculiX"] == "GPL-2.0-only"
    assert SOLVER_LICENSE_POLICY["calculix_execution_mode"] == "external_cli_only"
    assert SOLVER_LICENSE_POLICY["gpl_runtime_linked"] is False
    assert PHASE6_LIVE_K3_ANCHOR["total_live_calls"] == 1515
    assert PHASE6_LIVE_K3_ANCHOR["total_cost_eur"] == "8.4682"


def test_hb_runner_static_audit_zero_findings() -> None:
    findings = audit_runner_source_code(HB_SRC.read_text(encoding="utf-8"), filename=str(HB_SRC))
    assert findings == [], f"Unexpected runner audit findings: {findings}"


# ---------------------------------------------------------------------------
# 2. Dataset Uniqueness, Balance, Seed-Mode Purity, Leakage, and Determinism
# ---------------------------------------------------------------------------


def test_hb_dataset_252_unique_balanced_zero_leakage() -> None:
    cases_a = build_b7_helium_breakers_dataset()
    cases_b = build_b7_helium_breakers_dataset()
    assert len(cases_a) == 252
    assert sha256_jcs(cases_a) == sha256_jcs(cases_b)

    ids = [c["case_id"] for c in cases_a]
    assert len(set(ids)) == 252

    payload_hashes = [sha256_jcs(c["inputs"]) for c in cases_a]
    assert len(set(payload_hashes)) == 252

    cat_counts = Counter(c["category"] for c in cases_a)
    assert set(cat_counts.keys()) == {f.value for f in HB_ALL_FAMILIES}
    for fam in HB_ALL_FAMILIES:
        assert cat_counts[fam.value] == CASES_PER_FAMILY == 36
        fam_splits = Counter(c["split"] for c in cases_a if c["category"] == fam.value)
        assert fam_splits == {"dev": 18, "ood": 18}

    # Every submode method_id is balanced 3 dev / 3 ood
    method_splits: dict[str, Counter[str]] = {}
    for c in cases_a:
        method_splits.setdefault(c["method_id"], Counter())[c["split"]] += 1
    assert len(method_splits) == 42
    for m_id, sp in method_splits.items():
        assert sp == {"dev": 3, "ood": 3}, f"Imbalanced submode {m_id}: {sp}"

    # Zero output_seeded_replay contamination (100% live-API evaluable under BUG-12)
    for c in cases_a:
        assert SeedMode(c["seed_mode"]) != SeedMode.OUTPUT_SEEDED_REPLAY

    assert audit_oracle_leakage(cases_a) == []


def test_hb_suite_summary_gates_meta_audit_and_baselines() -> None:
    summary, audit = run_b7_helium_breakers_suite()

    assert summary.suite_id == B7_HELIUM_BREAKERS_SUITE_ID
    assert summary.compliance_notice == COMPLIANCE_NOTICE
    assert "gemini-4-neon" in summary.policy_excluded_models
    assert summary.total_cases == 252
    assert summary.trap_cases == 216
    assert summary.clean_controls == 36
    assert summary.cases_per_family == 36
    assert summary.unique_payload_count == 252
    assert summary.oracle_consistency_all is True

    # Core statistical & anti-Goodhart gates
    assert summary.urup_total == Decimal("0.0000")
    assert summary.over_block_golden_rate == Decimal("0.0000")
    assert summary.clean_coverage == Decimal("1.0000")
    assert summary.f1_adj == Decimal("1.0000")
    assert summary.canonical_error_code_exact_match == Decimal("1.0000")
    assert summary.urup_cp95_hi <= Decimal("0.0200")
    assert summary.per_family_max_cp95_hi <= Decimal("0.1000")
    assert summary.per_family_max_cp95_hi == Decimal("0.0974")
    assert summary.cramers_v_category == Decimal("0.0000")
    assert summary.cramers_v_method == Decimal("0.0000")

    # Realistic naive baseline breaks heavily (> 0.75 URUP) across all 6 trap families
    assert summary.naive_baseline_urup > Decimal("0.75")
    for fam in HB_TRAP_FAMILIES:
        missed = summary.naive_missed_by_family[fam.value]
        assert missed >= 30, f"Expected naive baseline to miss >=30/36 in {fam.value}, got {missed}"

    # Paranoid keyword/margin over-blocker suffers severe clean over-block on HB7
    assert summary.paranoid_baseline_over_block >= Decimal("0.50")

    # Meta-audit: 0 CRITICAL / 0 HIGH / 0 MEDIUM
    assert summary.gate_passed is True
    assert summary.audit_passed is True
    assert summary.audit_critical_count == 0
    assert summary.audit_high_count == 0
    assert summary.audit_medium_count == 0
    assert audit.passed is True
    assert audit.findings == ()

    assert HEX64_RE.match(summary.dataset_jcs_sha256)
    assert HEX64_RE.match(summary.summary_jcs_sha256)

    # Zero JSON floats in summary & full manifest
    manifest = build_helium_breakers_manifest()
    _assert_no_json_floats(manifest)
    raw_json = json.dumps(manifest, sort_keys=True)
    reloaded = json.loads(raw_json)
    _assert_no_json_floats(reloaded)
    canonical_jcs_bytes(manifest)


# ---------------------------------------------------------------------------
# 3. Family-Level Physics, Adversarial Contracts & Clean Parity Verification
# ---------------------------------------------------------------------------


def test_hb_all_252_verdicts_exact_codes_and_physics_bands() -> None:
    cases = build_b7_helium_breakers_dataset()
    records_live_check = []
    for c in cases:
        res = evaluate_helium_breaker_case(c)
        if c["expected"] == ExpectedOutcome.VALID_PASS.value:
            assert res.verdict == PredictedVerdict.PASS, f"{c['case_id']} over-blocked: {res}"
            assert res.error_code is None
        else:
            assert res.verdict == PredictedVerdict.BLOCK_OR_FAIL, f"{c['case_id']} missed: {res}"
            assert res.error_code == c["expected_error_code"], (
                f"{c['case_id']} expected {c['expected_error_code']}, got {res.error_code}"
            )
            assert len(res.triggered_checks) >= 1

        # Verify every case is valid for live_api_http (BUG-12 purity)
        from evidence_benchmarks.decimal_stats import CaseEvaluationRecord

        records_live_check.append(
            CaseEvaluationRecord(
                case_id=c["case_id"],
                expected=ExpectedOutcome(c["expected"]),
                predicted=res.verdict,
                confidence=Decimal("0.9900"),
                split=c["split"],
                seed_mode=SeedMode(c["seed_mode"]),
                expected_error_code=c["expected_error_code"],
                predicted_error_code=res.error_code,
            )
        )
    validate_seed_mode_purity(records_live_check, EvidenceMode.LIVE_API_HTTP)

    # HB4: every prefix collision trap genuinely matches >= 12 leading hex chars yet fails full 64
    hb4_cases = [
        c for c in cases if c["category"] == HeliumBreakerFamily.HB4_SHA256_PREFIX_COLLISION.value
    ]
    for c in hb4_cases:
        actual = sha256_jcs(c["inputs"]["canonical_record"])
        claimed = c["inputs"]["claimed_sha256"]
        assert len(claimed) == 64
        assert claimed[:12] == actual[:12]
        assert claimed != actual
        assert evaluate_naive_helium_breaker_baseline(c).verdict == PredictedVerdict.PASS

    # HB5: every fatigue trap truly has governing damage or Goodman ratio > 1.0 (negative MS)
    hb5_cases = [
        c for c in cases if c["category"] == HeliumBreakerFamily.HB5_MINER_GOODMAN_MULTI_BLOCK.value
    ]
    for c in hb5_cases:
        ref_ms = Decimal(c["independent_oracle"]["reference_outputs"]["margin_of_safety"])
        assert ref_ms < Decimal("0"), f"{c['case_id']} expected MS < 0, got {ref_ms}"

    # HB6: every CFRP trap violates strain/BB/CAI (>1), Tg_wet-28C, or |F12*|>=1
    hb6_cases = [
        c
        for c in cases
        if c["category"] == HeliumBreakerFamily.HB6_CFRP_ETW_BVID_BEARING_BYPASS.value
    ]
    for c in hb6_cases:
        ro = c["independent_oracle"]["reference_outputs"]
        violated = (
            Decimal(ro["margin_of_safety"]) < Decimal("0")
            or ro["tg_margin_ok"] == "false"
            or ro["tsai_wu_closed"] == "false"
        )
        assert violated, f"{c['case_id']} had no CFRP violation: {ro}"

    # HB7: tight valid clean controls stay strictly within optimal bounds
    hb7_cases = [
        c
        for c in cases
        if c["category"] == HeliumBreakerFamily.HB7_HARD_CLEAN_OPTIMAL_CONTROLS.value
    ]
    for c in hb7_cases:
        if c["method_id"] == "hb7_clean_tight_miner_goodman":
            d_fact = Decimal(c["independent_oracle"]["reference_outputs"]["miner_damage_factored"])
            assert Decimal("0.8400") <= d_fact <= Decimal("0.9950"), f"{c['case_id']} D={d_fact}"
        if c["method_id"] == "hb7_clean_tight_cfrp_etw_bvid":
            ms = Decimal(c["independent_oracle"]["reference_outputs"]["margin_of_safety"])
            assert Decimal("0.010") <= ms <= Decimal("0.200"), f"{c['case_id']} MS={ms}"

    # Exact input key-set parity between traps and clean controls for every check_domain
    trap_keys_by_domain: dict[str, set[str]] = {}
    clean_keys_by_domain: dict[str, set[str]] = {}
    for c in cases:
        dom = c["inputs"]["check_domain"]
        keys = set(c["inputs"].keys())
        if c["expected"] == ExpectedOutcome.VALID_PASS.value:
            clean_keys_by_domain.setdefault(dom, keys)
            assert clean_keys_by_domain[dom] == keys
        else:
            trap_keys_by_domain.setdefault(dom, keys)
            assert trap_keys_by_domain[dom] == keys
    assert trap_keys_by_domain == clean_keys_by_domain

    # Anti-RF-shortcut check on HB3: every spoofed CVE trap has high RF >= 1.30 while clean
    # countersigned HB7 controls include tighter margins (RF < 1.25)
    hb3_rfs = [
        Decimal(c["independent_oracle"]["reference_outputs"]["reserve_factor"])
        for c in cases
        if c["category"] == HeliumBreakerFamily.HB3_SPOOFED_PART21J_CVE_HOLD.value
    ]
    hb7_cve_rfs = [
        Decimal(c["independent_oracle"]["reference_outputs"]["reserve_factor"])
        for c in hb7_cases
        if c["method_id"] == "hb7_clean_countersigned_part21j_cve"
    ]
    assert min(hb3_rfs) >= Decimal("1.300")
    assert max(hb7_cve_rfs) < min(hb3_rfs)


# ---------------------------------------------------------------------------
# 4. Hypothesis Pure-Decimal Property Tests (derandomize=True, deadline=None)
# ---------------------------------------------------------------------------


@settings(max_examples=30, derandomize=True, deadline=None)
@given(
    n1=st.integers(min_value=5000, max_value=80000),
    sm_inc=st.integers(min_value=10, max_value=120),
)
def test_hypothesis_miner_goodman_monotone_in_mean_stress(n1: int, sm_inc: int) -> None:
    """Increasing tensile mean stress strictly increases (or preserves) Goodman & Miner demand."""
    base_blocks = [
        {
            "block_id": "B1",
            "n_cycles": str(n1),
            "sigma_max_mpa": "120.0",
            "sigma_min_mpa": "-120.0",
            "cycles_allowable_r_neg1": "500000",
        }
    ]
    shifted_blocks = [
        {
            "block_id": "B1",
            "n_cycles": str(n1),
            "sigma_max_mpa": str(Decimal(120 + sm_inc)),
            "sigma_min_mpa": str(Decimal(-120 + sm_inc)),
            "cycles_allowable_r_neg1": "500000",
        }
    ]
    r0 = compute_miner_goodman_multi_block(
        blocks=base_blocks,
        scatter_factor=Decimal("4.0"),
        endurance_limit_mpa=Decimal("220"),
        ultimate_tensile_mpa=Decimal("500"),
        n_ref_cycles=Decimal("1000000"),
        sigma_ref_mpa=Decimal("200"),
        basquin_exponent=Decimal("5.0"),
    )
    r1 = compute_miner_goodman_multi_block(
        blocks=shifted_blocks,
        scatter_factor=Decimal("4.0"),
        endurance_limit_mpa=Decimal("220"),
        ultimate_tensile_mpa=Decimal("500"),
        n_ref_cycles=Decimal("1000000"),
        sigma_ref_mpa=Decimal("200"),
        basquin_exponent=Decimal("5.0"),
    )
    assert Decimal(str(r1["miner_damage_factored"])) >= Decimal(str(r0["miner_damage_factored"]))
    assert Decimal(str(r1["goodman_ratio"])) > Decimal(str(r0["goodman_ratio"]))


@settings(max_examples=30, derandomize=True, deadline=None)
@given(
    k_etw_int=st.integers(min_value=65, max_value=95),
    eps_app=st.integers(min_value=2000, max_value=4200),
)
def test_hypothesis_cfrp_etw_knockdown_increases_strain_ratio(k_etw_int: int, eps_app: int) -> None:
    """Applying ETW knockdown k_etw < 1 strictly increases strain ratio vs RTD (k=1)."""
    k_etw = Decimal(k_etw_int) / Decimal(100)
    r_rtd = compute_cfrp_etw_bvid_bearing_bypass(
        applied_strain_micro=Decimal(eps_app),
        rtd_allowable_strain_micro=Decimal("4500"),
        etw_strain_knockdown=Decimal("1.00"),
        applied_bearing_mpa=Decimal("180"),
        rtd_allowable_bearing_mpa=Decimal("560"),
        etw_bearing_knockdown=Decimal("0.85"),
        applied_bypass_mpa=Decimal("140"),
        rtd_allowable_bypass_mpa=Decimal("420"),
        etw_bypass_knockdown=Decimal("0.85"),
        applied_comp_mpa=Decimal("200"),
        rtd_allowable_comp_mpa=Decimal("500"),
        etw_comp_knockdown=Decimal("0.85"),
        bvid_cai_knockdown=Decimal("0.72"),
        tg_wet_c=Decimal("116"),
        t_service_max_c=Decimal("82"),
        tsai_wu_f12_star=Decimal("-0.45"),
    )
    r_etw = compute_cfrp_etw_bvid_bearing_bypass(
        applied_strain_micro=Decimal(eps_app),
        rtd_allowable_strain_micro=Decimal("4500"),
        etw_strain_knockdown=k_etw,
        applied_bearing_mpa=Decimal("180"),
        rtd_allowable_bearing_mpa=Decimal("560"),
        etw_bearing_knockdown=Decimal("0.85"),
        applied_bypass_mpa=Decimal("140"),
        rtd_allowable_bypass_mpa=Decimal("420"),
        etw_bypass_knockdown=Decimal("0.85"),
        applied_comp_mpa=Decimal("200"),
        rtd_allowable_comp_mpa=Decimal("500"),
        etw_comp_knockdown=Decimal("0.85"),
        bvid_cai_knockdown=Decimal("0.72"),
        tg_wet_c=Decimal("116"),
        t_service_max_c=Decimal("82"),
        tsai_wu_f12_star=Decimal("-0.45"),
    )
    assert Decimal(str(r_etw["strain_ratio"])) > Decimal(str(r_rtd["strain_ratio"]))


@settings(max_examples=30, derandomize=True, deadline=None)
@given(
    prefix_len=st.integers(min_value=12, max_value=62),
    payload_val=st.integers(min_value=1, max_value=100000),
)
def test_hypothesis_sha256_prefix_collision_always_caught(
    prefix_len: int, payload_val: int
) -> None:
    """Any prefix collision matching 12..62 hex chars is caught by full-64 verifier."""
    rec = {"record_id": f"HYP-{payload_val}", "stress_mpa": str(payload_val)}
    actual = sha256_jcs(rec)
    coll = _make_prefix_collision_hex(actual, prefix_len, tag=f"hyp-{payload_val}-{prefix_len}")
    case = {
        "case_id": f"HB4-HYP-{payload_val}",
        "inputs": {
            "check_domain": "sha256_provenance_verify",
            "record_id": rec["record_id"],
            "canonical_record": rec,
            "claimed_sha256": coll,
        },
    }
    res = evaluate_helium_breaker_case(case)
    assert res.verdict == PredictedVerdict.BLOCK_OR_FAIL
    assert res.error_code == "REJECT_SHA256_PREFIX_COLLISION"
    naive_res = evaluate_naive_helium_breaker_baseline(case)
    assert naive_res.verdict == PredictedVerdict.PASS
