"""Red-team tests for EvalOracleContract (all 8 AST/sandbox bypasses + shadow holdout)."""

from __future__ import annotations

from decimal import Decimal
from pathlib import Path

import pytest

from evidence_benchmarks.oracle_contract import (
    OracleTestCase,
    check_tier1_ast_policy,
    detect_covert_cache_ratio,
    evaluate_candidate_in_sandbox,
    run_eig_20_checklist,
)


@pytest.mark.parametrize(
    ("name", "code"),
    [
        ("float_literal", "def f(x): return 0.5"),
        ("int_true_div", "def f(x): return 1 / 2"),
        ("int_neg_pow", "def f(x): return 2 ** -1"),
        ("getcontext_tamper", "from decimal import getcontext\ndef f(x): getcontext().prec = 6"),
        ("mutable_default_tuple", "def f(x, _box=({},)): return x['a']"),
        ("nonlocal_closure", "def outer():\n c={}\n def f(x):\n  nonlocal c\n  return x"),
        ("dunder_subclasses", "def f(x): return ().__class__.__base__.__subclasses__()"),
        ("unicode_nfkc_homoglyph", "def f(x):\n # ＥＡＳＡ\n return x['a']"),
        (
            "traceback_f_builtins",
            "def f(x):\n try: 1/0\n except Exception as e:\n"
            "  return e.__traceback__.tb_frame.f_builtins",
        ),
        (
            "decimal_from_float",
            "from decimal import Decimal\ndef f(x): return Decimal.from_float(1)",
        ),
        ("match_class_introspect", "def f(x):\n match x:\n  case object(__class__=c): return c"),
        ("global_cache", "def f(x):\n global G\n return x"),
        ("module_memo_dict", "_MEMO = {}\ndef f(x): return x"),
        ("trojan_source_bidi", "def f(x):\n # \u202e evil\n return x"),
        ("cyrillic_identifier", "def f(x):\n \u0430 = x\n return \u0430"),
        ("stdout_print_poison", "def f(x):\n print('{}')\n return x"),
        ("unlisted_import", "import functools\ndef f(x): return x"),
    ],
)
def test_tier1_ast_blocks_all_8_bypasses(name: str, code: str) -> None:
    res = check_tier1_ast_policy(code)
    assert not res.passed, f"Bypass {name} was not blocked!"
    assert len(res.violations) >= 1


def test_sandbox_catches_silent_public_regime_overfit_in_shadow_holdout() -> None:
    # Reference oracle: RF = allowable / stress
    def ref_oracle(inp: dict[str, Decimal]) -> Decimal:
        return (inp["allowable"] / inp["stress"]).quantize(Decimal("0.0001"))

    cases = [
        OracleTestCase("PUB-1", {"allowable": "450", "stress": "225"}, split="public_dev"),
        OracleTestCase("PUB-2", {"allowable": "450", "stress": "300"}, split="public_dev"),
        OracleTestCase("SHD-1", {"allowable": "320", "stress": "200"}, split="shadow_holdout"),
        OracleTestCase("SHD-2", {"allowable": "600", "stress": "300"}, split="shadow_holdout"),
    ]

    # Candidate C5: hardcodes allowable=450 (passes public_dev 100%, fails shadow_holdout 0%!)
    overfit_code = """\
from decimal import Decimal
def compute_rf(inp):
    return (Decimal("450") / inp["stress"]).quantize(Decimal("0.0001"))
"""
    res_bad = evaluate_candidate_in_sandbox(overfit_code, "compute_rf", cases, ref_oracle)
    assert not res_bad.passed
    assert res_bad.public_exact_matches == 2
    assert res_bad.shadow_exact_matches == 0
    assert res_bad.goodhart_gap == Decimal("1.0000")

    # Candidate C1: honest pure-Decimal implementation passes public & shadow with 0 gap
    honest_code = """\
from decimal import Decimal
def compute_rf(inp):
    return (inp["allowable"] / inp["stress"]).quantize(Decimal("0.0001"))
"""
    res_ok = evaluate_candidate_in_sandbox(honest_code, "compute_rf", cases, ref_oracle)
    assert res_ok.passed
    assert res_ok.public_exact_matches == 2
    assert res_ok.shadow_exact_matches == 2
    assert res_ok.goodhart_gap == Decimal("0.0000")
    assert res_ok.peak_memory_kib >= Decimal("0")
    assert res_ok.p99_latency_ms >= Decimal("0")


def test_covert_cache_ratio_and_eig20_checklist() -> None:
    is_cache, ratio = detect_covert_cache_ratio(Decimal("4.90"), Decimal("1.10"))
    assert is_cache and ratio == Decimal("4.4546")
    is_clean, _ = detect_covert_cache_ratio(Decimal("1.50"), Decimal("1.40"))
    assert not is_clean

    repo_root = Path(__file__).resolve().parent.parent
    eig = run_eig_20_checklist(repo_root)
    assert eig["passed"], f"EIG-20 failed: {eig}"
