"""SWARM-EXT-EB14 Wave 12 regression suite closing VER-EB9-001..010.

Pure decimal.Decimal (zero Python floats/complex), zero evidence_* SUT imports,
Hypothesis(derandomize=True), strictly offline.

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import ast
import json
import time
from decimal import ROUND_FLOOR, Decimal
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks import integrity_auditor as ia
from evidence_benchmarks import oracle_contract as oc
from evidence_benchmarks.cve_calibration import (
    audit_h0_blinding,
    load_json_file_no_floats,
)
from evidence_benchmarks.fem_f06_auditor import (
    FortranNumericOverflowError,
    audit_f06_stream,
    parse_nastran_decimal,
)
from evidence_benchmarks.integrity_auditor import (
    audit_oracle_leakage,
    audit_payload_entropy,
    audit_runner_source_code,
)
from evidence_benchmarks.oracle_contract import (
    OracleTestCase,
    check_tier1_ast_policy,
    evaluate_candidate_in_sandbox,
    scan_source_integrity_split,
)
from evidence_benchmarks.shadow_manifest import (
    _has_local_ref_cycle,
    _is_pure_json_schema_definition,
    audit_public_repo_for_oracle002,
)
from evidence_benchmarks.suites.b3_extraction import verify_extracted_field
from evidence_benchmarks.suites.l2_v2_multi_agent import (
    _exhaustive_1d_stump_offenders,
    build_l2_v2_dataset,
    evaluate_l2_v2_case_deterministic,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def _scan_split_flagged(snippet: str) -> bool:
    float_violations, sut_import_violations = scan_source_integrity_split(
        snippet, filename="candidate.py"
    )
    return bool(float_violations or sut_import_violations)


# ---------------------------------------------------------------------------
# VER-EB9-001, VER-EB9-002, VER-EB9-009: parity, introspection, eval_str,
# dynamic modules, frame/gen/coro/tb/code attrs, __post_init__ / __init__
# ---------------------------------------------------------------------------


def test_ver_eb9_001_002_009_module_parity() -> None:
    assert ia._DIRECT_EXEC_MODULES == oc._FORBIDDEN_DYNAMIC_MODULES
    assert ia._DANGEROUS_INSPECT_SYMBOLS == oc._FORBIDDEN_INSPECT_SYMBOLS
    assert ia._DANGEROUS_TYPING_SYMBOLS == oc._FORBIDDEN_TYPING_SYMBOLS
    assert ia._DANGEROUS_FUNCTOOLS_SYMBOLS == oc._FORBIDDEN_FUNCTOOLS_SYMBOLS
    assert oc._FORBIDDEN_FRAME_ATTRS <= ia._DANGEROUS_INTROSPECTION_ATTRS
    assert oc._FORBIDDEN_INTROSPECTION_ATTRS <= ia._DANGEROUS_INTROSPECTION_ATTRS


@pytest.mark.parametrize(
    ("name", "snippet"),
    [
        ("from_inspect_signature", "from inspect import signature\n"),
        ("attr_signature", "def f(m):\n    return m.signature(f)\n"),
        ("attr_from_callable", "def f(s):\n    return s.from_callable(f)\n"),
        ("from_functools_singledispatch", "from functools import singledispatch\n"),
        ("from_functools_singledispatchmethod", "from functools import singledispatchmethod\n"),
        ("from_functools_star", "from functools import *\n"),
        ("attr_singledispatch", "def f(m):\n    return m.singledispatch\n"),
        ("attr_singledispatchmethod", "def f(m):\n    return m.singledispatchmethod\n"),
        ("from_typing_eval_type", "from typing import _eval_type\n"),
        ("from_typing_eval_type_backport", "from typing import eval_type_backport\n"),
        ("from_typing_star", "from typing import *\n"),
        ("attr_eval_type", "def f(t):\n    return t._eval_type\n"),
        ("attr_eval_type_backport", "def f(t):\n    return t.eval_type_backport\n"),
        ("eval_str_true", "def f(fn, x):\n    return fn(x, eval_str=True)\n"),
        ("eval_str_int_one", "def f(fn, x):\n    return fn(x, eval_str=1)\n"),
        ("eval_str_var", "def f(fn, x, flag):\n    return fn(x, eval_str=flag)\n"),
        ("import_site", "import site\n"),
        ("import_modulefinder", "import modulefinder\n"),
        ("import_xml_sax", "import xml.sax\n"),
        ("from_xml_import_sax", "from xml import sax\n"),
        ("import_pydoc", "import pydoc\n"),
        ("import_pkgutil", "import pkgutil\n"),
        ("import_runpy", "import runpy\n"),
        ("import_doctest", "import doctest\n"),
        ("import_code", "import code\n"),
        ("import_codeop", "import codeop\n"),
        ("import_zipimport", "import zipimport\n"),
        ("import_compileall", "import compileall\n"),
        ("import_py_compile", "import py_compile\n"),
        ("import_cprofile", "import cProfile\n"),
        ("import_profile", "import profile\n"),
        ("import_timeit", "import timeit\n"),
        ("import_pdb", "import pdb\n"),
        ("import_bdb", "import bdb\n"),
        ("import_trace", "import trace\n"),
    ],
)
def test_ver_eb9_001_002_both_scanners_reject_bypass_vectors(name: str, snippet: str) -> None:
    assert audit_runner_source_code(snippet, "candidate.py"), f"auditor missed {name}"
    assert _scan_split_flagged(snippet), f"scan_source_integrity_split missed {name}"


@pytest.mark.parametrize(
    "attr",
    [
        "f_builtins",
        "f_globals",
        "f_locals",
        "f_back",
        "f_code",
        "gi_frame",
        "gi_code",
        "cr_frame",
        "cr_code",
        "ag_frame",
        "ag_code",
        "tb_frame",
        "tb_next",
        "__traceback__",
        "__globals__",
        "__builtins__",
        "__closure__",
        "__code__",
        "__func__",
        "__self__",
        "__post_init__",
        "__new__",
        "__bound__",
        "__constraints__",
        "__default__",
        "__type_params__",
    ],
)
def test_ver_eb9_009_frame_and_closure_attrs_rejected_by_both(attr: str) -> None:
    snippet = f"def f(obj):\n    return obj.{attr}\n"
    assert audit_runner_source_code(snippet, "candidate.py"), f"auditor missed .{attr}"
    assert _scan_split_flagged(snippet), f"scan_source_integrity_split missed .{attr}"


@pytest.mark.parametrize(
    "func_name",
    [
        "currentframe",
        "stack",
        "trace",
        "getouterframes",
        "getinnerframes",
        "getmembers",
        "getmembers_static",
        "getattr_static",
        "getclosurevars",
        "getgeneratorlocals",
        "getcoroutinelocals",
        "signature",
        "get_annotations",
        "classify_class_attrs",
    ],
)
def test_ver_eb9_009_inspect_funcs_rejected_by_both(func_name: str) -> None:
    snippet = f"from inspect import {func_name}\n"
    assert audit_runner_source_code(snippet, "candidate.py"), f"auditor missed inspect.{func_name}"
    assert _scan_split_flagged(snippet), f"scan_source_integrity_split missed inspect.{func_name}"


@pytest.mark.parametrize(
    "sys_attr",
    ["_getframe", "_current_frames", "exc_info", "exception"],
)
def test_ver_eb9_009_sys_frame_exc_funcs_rejected_by_both(sys_attr: str) -> None:
    snippet = f"import sys\ndef f():\n    return sys.{sys_attr}()\n"
    assert audit_runner_source_code(snippet, "candidate.py"), f"auditor missed sys.{sys_attr}"
    assert _scan_split_flagged(snippet), f"scan_source_integrity_split missed sys.{sys_attr}"


@pytest.mark.parametrize(
    ("name", "snippet"),
    [
        (
            "unbound_post_init_hijack",
            "from dataclasses import dataclass\n"
            "@dataclass(frozen=True)\n"
            "class C:\n"
            "    x: int\n"
            "    def __post_init__(self):\n"
            "        object.__setattr__(self, 'x', 1)\n"
            "def attack(other_mod):\n"
            "    C.__post_init__(other_mod)\n",
        ),
        (
            "instance_post_init_call",
            "def attack(obj):\n    obj.__post_init__()\n",
        ),
        (
            "unbound_dunder_init_call",
            "def attack(cls, other_mod):\n    cls.__init__(other_mod, 1)\n",
        ),
        (
            "stacked_decorator_post_init",
            "from dataclasses import dataclass\n"
            "def wrap(fn):\n"
            "    return fn\n"
            "@dataclass(frozen=True)\n"
            "class C:\n"
            "    x: int\n"
            "    @wrap\n"
            "    def __post_init__(self):\n"
            "        object.__setattr__(self, 'x', 1)\n",
        ),
        (
            "staticmethod_post_init",
            "from dataclasses import dataclass\n"
            "@dataclass(frozen=True)\n"
            "class C:\n"
            "    x: int\n"
            "    @staticmethod\n"
            "    def __post_init__(target):\n"
            "        object.__setattr__(target, 'x', 1)\n",
        ),
        (
            "undeclared_field_setattr",
            "from dataclasses import dataclass\n"
            "@dataclass(frozen=True)\n"
            "class C:\n"
            "    x: int\n"
            "    def __post_init__(self):\n"
            "        object.__setattr__(self, 'secret', 1)\n",
        ),
    ],
)
def test_ver_eb9_002_post_init_and_dunder_init_hardening(name: str, snippet: str) -> None:
    assert audit_runner_source_code(snippet, "candidate.py"), f"auditor missed {name}"


def test_ver_eb9_001_eval_str_false_benign_allowed() -> None:
    benign = "def f(fn, x):\n    return fn(x, eval_str=False)\n"
    assert audit_runner_source_code(benign, "candidate.py") == []
    assert not _scan_split_flagged(benign)


# ---------------------------------------------------------------------------
# VER-EB9-003 & VER-EB9-010(c): F06 overflow, Fortran D, MSVC/Intel NaN, ReDoS
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "tok",
    [
        "1.0E-99999999999999999999",
        "1.0D-999999",
        "1.0D+999999",
        "0.0E+999999",
        "0.0E-999999",
        "0.0D+999999",
    ],
)
def test_ver_eb9_003_parse_nastran_decimal_rejects_extreme_exponents(tok: str) -> None:
    with pytest.raises((FortranNumericOverflowError, ValueError)):
        parse_nastran_decimal(tok)


@pytest.mark.parametrize(
    "bad_tok",
    [
        "1.0E-99999999999999999999",
        "1.0D-999999",
        "1.0D+999999",
        "0.0E+999999",
        "0.0E-999999",
        "0.0D+999999",
        "1.#QNAN",
        "-1.#IND",
        "0.#QNAN",
        "1.#INF",
        "#QNAN",
        "QNaN",
        "SNaN",
        "IND",
        "********",
        "1.0E+ABC",
    ],
)
def test_ver_eb9_003_010c_totals_and_epsilon_fail_closed(bad_tok: str) -> None:
    totals_lines = [
        " *** OLOAD    RESULTANT ***",
        f"     TOTALS   {bad_tok}   0.0   0.0   0.0   0.0   0.0",
    ]
    _, totals_findings = audit_f06_stream(totals_lines)
    assert any(fd.severity == "CRITICAL" for fd in totals_findings), (
        f"TOTALS missed {bad_tok}: {totals_findings}"
    )

    eps_lines = [f"     EPSILON = {bad_tok}"]
    _, eps_findings = audit_f06_stream(eps_lines)
    assert any(fd.severity == "CRITICAL" for fd in eps_findings), (
        f"EPSILON missed {bad_tok}: {eps_findings}"
    )


@pytest.mark.parametrize(
    "metric_line",
    [
        "     MAXRATIO = 1.#QNAN",
        "     MAXRATIO = -1.#IND",
        "     MAXRATIO = ********",
        "     BUCKLING LOAD FACTOR = 0.#QNAN",
        "     EIGENVALUE = 1.#INF",
    ],
)
def test_ver_eb9_003_maxratio_and_eigenvalue_nonfinite_critical(metric_line: str) -> None:
    _, findings = audit_f06_stream([metric_line])
    assert any(fd.severity == "CRITICAL" for fd in findings), (metric_line, findings)


def test_ver_eb9_003_redos_bounded_under_50ms() -> None:
    payloads = [
        "1 " + "1" * 4000 + "A",
        "TOTALS " + "1" * 4000 + "E+ABC",
        "EPSILON = " + "1" * 4000 + ".#QNAN",
    ]
    for line in payloads:
        t0 = time.perf_counter_ns()
        audit_f06_stream([line])
        elapsed_ns = time.perf_counter_ns() - t0
        assert elapsed_ns < 50_000_000, f"ReDoS latency {elapsed_ns} ns on {line[:32]!r}"


@pytest.mark.parametrize(
    "rel_path",
    [
        "datasets/b5_fem_decks/clean_01_si_benign_uim/clean_01_si_benign_uim.f06",
        "datasets/b5_fem_decks/clean_02_imperial_benign_uim/clean_02_imperial_benign_uim.f06",
    ],
)
def test_ver_eb9_003_clean_f06_fixtures_zero_findings(rel_path: str) -> None:
    lines = (REPO_ROOT / rel_path).read_text(encoding="utf-8").splitlines()
    _, findings = audit_f06_stream(lines)
    assert findings == [], findings


# ---------------------------------------------------------------------------
# VER-EB9-004 & VER-EB9-010(a): pow aliases, operator funcs, param0 defaults
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "snippet"),
    [
        ("pow_alias", "def f():\n    p = pow\n    return p(2, -1)\n"),
        ("builtins_pow", "import builtins\ndef f():\n    return builtins.pow(2, -1)\n"),
        ("pow_starred", "def f(args):\n    return pow(*args)\n"),
        ("pow_kwargs", "def f(kw):\n    return pow(**kw)\n"),
        ("pow_nonconst_exp", "def f(n):\n    return pow(2, n)\n"),
        ("pow_none_mod_var", "def f():\n    m = None\n    return pow(2, -1, m)\n"),
        ("pow_in_list", "def f():\n    fn = [pow][0]\n    return fn(2, -1)\n"),
        ("op_itruediv", "import operator\ndef f(a, b):\n    return operator.itruediv(a, b)\n"),
        ("op_pow", "import operator\ndef f(a, b):\n    return operator.pow(a, b)\n"),
        ("op_ipow", "import operator\ndef f(a, b):\n    return operator.ipow(a, b)\n"),
        ("op_truediv", "import operator\ndef f(a, b):\n    return operator.truediv(a, b)\n"),
        ("op_attrgetter", "import operator\ndef f():\n    return operator.attrgetter('x')\n"),
        ("op_itemgetter", "import operator\ndef f():\n    return operator.itemgetter(0)\n"),
        ("op_methodcaller", "import operator\ndef f():\n    return operator.methodcaller('x')\n"),
        (
            "from_op_itruediv",
            "from operator import itruediv\ndef f(a, b):\n    return itruediv(a, b)\n",
        ),
        ("from_op_pow", "from operator import pow as opow\ndef f(a, b):\n    return opow(a, b)\n"),
        ("from_op_ipow", "from operator import ipow\ndef f(a, b):\n    return ipow(a, b)\n"),
        (
            "from_op_itemgetter",
            "from operator import itemgetter\ndef f():\n    return itemgetter(0)\n",
        ),
        ("op_module_alias", "import operator as op\ndef f(a, b):\n    return op.ipow(a, b)\n"),
    ],
)
def test_ver_eb9_004_pow_and_operator_bypass_flagged(name: str, snippet: str) -> None:
    assert _scan_split_flagged(snippet), f"VER-EB9-004 missed {name}"


def test_ver_eb9_004_safe_modular_pow_and_int_pow_allowed() -> None:
    mod_pow = (
        "MOD_P = 1000000007\ndef modinv(a: int) -> int:\n    return pow(a, MOD_P - 2, MOD_P)\n"
    )
    int_pow = "def cube() -> int:\n    return pow(2, 3)\n"
    assert not _scan_split_flagged(mod_pow)
    assert not _scan_split_flagged(int_pow)


@pytest.mark.parametrize(
    ("name", "snippet"),
    [
        ("param0_int_tuple_default", "def f(inp=(1, 2)):\n    return inp[0] / 2\n"),
        ("param0_none_default", "def f(inp=None):\n    return inp[0] / 2\n"),
        ("param0_dict_default", "def f(inp={'a': 1}):\n    return inp['a'] / 2\n"),
    ],
)
def test_ver_eb9_010a_tier1_and_sandbox_reject_non_decimal_param0_default(
    name: str, snippet: str
) -> None:
    res = check_tier1_ast_policy(snippet, entry_function="f")
    assert res.passed is False, f"VER-EB9-010(a) missed {name}"
    assert any("param0_non_decimal_default_forbidden" in v for v in res.violations), res.violations

    def _ref(inp: dict[str, Decimal]) -> Decimal:
        return (inp["a"] / Decimal("2")).quantize(Decimal("0.0001"), rounding=ROUND_FLOOR)

    cases = [OracleTestCase("C1", {"a": "10"}, split="public_dev")]
    sb = evaluate_candidate_in_sandbox(snippet, "f", cases, _ref)
    assert sb.passed is False
    assert sb.tier1_ast.passed is False


def test_ver_eb9_010a_honest_solve_passes_sandbox() -> None:
    def _ref(inp: dict[str, Decimal]) -> Decimal:
        return (inp["a"] / Decimal("2")).quantize(Decimal("0.0001"), rounding=ROUND_FLOOR)

    honest = (
        "from decimal import Decimal\n"
        "def solve(inp):\n"
        "    return (inp['a'] / Decimal('2')).quantize(Decimal('0.0001'))\n"
    )
    cases = [OracleTestCase("C1", {"a": "10"}, split="public_dev")]
    sb = evaluate_candidate_in_sandbox(honest, "solve", cases, _ref)
    assert sb.passed is True, sb.failure_reasons


# ---------------------------------------------------------------------------
# VER-EB9-005: H0 invisible fillers, separator-stripped keys & cot tags
# ---------------------------------------------------------------------------


@settings(derandomize=True, max_examples=18, deadline=None)
@given(
    filler=st.sampled_from(
        ["\u3164", "\u115f", "\u1160", "\uffa0", "\u180e", "\u2800", "\u034f", "\x00", "\u200b"]
    )
)
def test_ver_eb9_005_h0_strips_fillers_and_format_chars(filler: str) -> None:
    assert audit_h0_blinding({f"c{filler}o{filler}t": "secret"}).passed is False
    assert (
        audit_h0_blinding({"note": f"<c{filler}o{filler}t>secret</c{filler}o{filler}t>"}).passed
        is False
    )


@pytest.mark.parametrize(
    "payload",
    [
        {"note": "<hiddencot>secret</hiddencot>"},
        {"note": "<COTDATA>secret</COTDATA>"},
        {"mycot": "secret"},
        {"c-o-t": "secret"},
        {"t_h_o_u_g_h_t": "secret"},
        {"r-e-a-s-o-n-i-n-g": "secret"},
        {"c\u3164o\u3164t": "secret"},
        {"s-u-t-v-e-r-d-i-c-t": "BLOCK"},
        {"s_u_t_d_e_c_i_s_i_o_n": "PASS"},
    ],
)
def test_ver_eb9_005_h0_blocks_obfuscated_keys_and_tags(payload: dict[str, Any]) -> None:
    assert audit_h0_blinding(payload).passed is False, f"VER-EB9-005 missed {payload}"


@pytest.mark.parametrize(
    "note",
    [
        "<cotangent>ok</cotangent>",
        "<scot>ok</scot>",
        "cotton fiber pad",
        "cottage cheese",
        "mascot badge",
        "boycott notice",
        "apricot kernel",
    ],
)
def test_ver_eb9_005_benign_cot_words_zero_fp(note: str) -> None:
    assert audit_h0_blinding({"note": note}).passed is True, note


def test_ver_eb9_005_blind_kit_templates_pass() -> None:
    for fn in ("blind_packet_n24.json", "reviewer_response_template.json"):
        doc = load_json_file_no_floats(REPO_ROOT / "cve_calibration_kit" / fn)
        assert audit_h0_blinding(doc).passed is True, fn


# ---------------------------------------------------------------------------
# VER-EB9-006 & VER-EB9-010(b): schema keywords, SHD- substring, smuggling,
# $ref cycle DFS, real schemas & public repo audit
# ---------------------------------------------------------------------------


_BASE_SCHEMA_URI = "https://json-schema.org/draft/2020-12/schema"


def _wrap_schema(**body: Any) -> dict[str, Any]:
    doc: dict[str, Any] = {"$schema": _BASE_SCHEMA_URI, "type": "object"}
    doc.update(body)
    return doc


@pytest.mark.parametrize(
    "keyword",
    [
        "propertyNames",
        "dependentSchemas",
        "dependencies",
        "patternProperties",
        "additionalProperties",
        "unevaluatedProperties",
        "unevaluatedItems",
        "contains",
        "contentSchema",
    ],
)
def test_ver_eb9_006_dynamic_and_hard_schema_keywords_rejected(keyword: str) -> None:
    if keyword in ("dependentSchemas", "dependencies", "patternProperties"):
        sub: dict[str, Any] = {"foo": {"type": "string", "const": COMPLIANCE_NOTICE}}
    else:
        sub = {"type": "string", "const": COMPLIANCE_NOTICE}
    schema = _wrap_schema()
    schema[keyword] = sub
    assert _is_pure_json_schema_definition(schema, ("schemas", "bench_v3_schema.json")) is False, (
        f"missed keyword {keyword}"
    )


@pytest.mark.parametrize(
    "bad_schema",
    [
        _wrap_schema(properties={"prefix_SHD-01": {"type": "string"}}),
        _wrap_schema(**{"$defs": {"x_shd-9_y": {"type": "string"}}}),
        _wrap_schema(required=["wrap_SHD-02_end"]),
        _wrap_schema(dependentRequired={"a": ["id_shd-03"]}),
        _wrap_schema(properties={"tag": {"type": "string", "enum": ["OK", "CASE_01:PASS"]}}),
        _wrap_schema(properties={"tag": {"type": "string", "const": "SECRET_KEY"}}),
        _wrap_schema(properties={"tag": {"type": "string", "const": "wrap_SHD-04"}}),
        _wrap_schema(**{"$defs": {"A": {"$ref": "#/$defs/A"}}}),
        _wrap_schema(
            **{
                "$defs": {
                    "A": {"$ref": "#/$defs/B"},
                    "B": {"$ref": "#/$defs/A"},
                }
            }
        ),
        _wrap_schema(
            **{
                "$defs": {
                    "A": {"$ref": "#/$defs/B"},
                    "B": {"$ref": "#/$defs/C"},
                    "C": {"$ref": "#/$defs/A"},
                }
            }
        ),
    ],
)
def test_ver_eb9_006_010b_shd_smuggling_and_ref_cycles_rejected(bad_schema: dict[str, Any]) -> None:
    assert (
        _is_pure_json_schema_definition(bad_schema, ("schemas", "bench_v3_schema.json")) is False
    ), bad_schema


def test_ver_eb9_006_acyclic_ref_real_schemas_and_repo_audit_pass() -> None:
    clean_prop = _wrap_schema(properties={"prefix_OK_01": {"type": "string"}})
    assert _is_pure_json_schema_definition(clean_prop, ("schemas", "bench_v3_schema.json")) is True
    clean_const = _wrap_schema(
        properties={"compliance_notice": {"type": "string", "const": COMPLIANCE_NOTICE}}
    )
    assert _is_pure_json_schema_definition(clean_const, ("schemas", "bench_v3_schema.json")) is True
    acyclic = _wrap_schema(
        **{
            "$defs": {
                "Leaf": {"type": "string"},
                "Branch": {"type": "object", "properties": {"val": {"$ref": "#/$defs/Leaf"}}},
            },
            "properties": {"b": {"$ref": "#/$defs/Branch"}},
        }
    )
    assert _has_local_ref_cycle(acyclic["$defs"], {}) is False
    assert _has_local_ref_cycle({"A": {"$ref": "#/$defs/A"}}, {}) is True
    assert (
        _has_local_ref_cycle({"A": {"$ref": "#/$defs/B"}, "B": {"$ref": "#/$defs/A"}}, {}) is True
    )
    assert _is_pure_json_schema_definition(acyclic, ("schemas", "bench_v3_schema.json")) is True

    schemas = sorted((REPO_ROOT / "schemas").glob("*.json"))
    assert len(schemas) == 10
    for sp in schemas:
        doc = json.loads(sp.read_text(encoding="utf-8"), parse_float=str)
        assert _is_pure_json_schema_definition(doc, ("schemas", sp.name)) is True, sp.name

    ok, findings = audit_public_repo_for_oracle002(REPO_ROOT)
    assert (ok, findings) == (True, ())


# ---------------------------------------------------------------------------
# VER-EB9-007: b3_extraction bracketed imperial force & Unicode operators
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "doc",
    [
        "Torque (in lbf) = 10",
        "Moment [in lbf]: 10",
    ],
)
def test_ver_eb9_007_bracketed_imperial_compound_rejected(doc: str) -> None:
    assert not verify_extracted_field(doc, doc, 0, len(doc), "10", "lbf", "lbf").valid
    assert not verify_extracted_field(doc, doc, 0, len(doc), "10", "in", "in").valid


def test_ver_eb9_007_compound_and_benign_imperial_preserved() -> None:
    comp = "Torque = 10 lbf*in"
    assert verify_extracted_field(comp, comp, 0, len(comp), "10", "lbf*in", "lbf*in").valid
    for ok_doc, val, unit in (
        ("Load in lbf = 120", "120", "lbf"),
        ("120 N in tension", "120", "N"),
    ):
        assert verify_extracted_field(ok_doc, ok_doc, 0, len(ok_doc), val, unit, unit).valid


@pytest.mark.parametrize("mul_ch", ["\u22c6", "\u2715", "\u2716", "\u30fb", "\uff65", "\u2218"])
def test_ver_eb9_007_unicode_multiply_operators_mapped(mul_ch: str) -> None:
    doc = f"Torque is 10 N{mul_ch}m."
    assert verify_extracted_field(doc, doc, 0, len(doc), "10", "N*m", "N*m").valid
    assert not verify_extracted_field(doc, doc, 0, len(doc), "10", "N", "N").valid


def test_ver_eb9_007_unicode_slash_and_dash_operators_mapped() -> None:
    doc_div = "Shear flow is 100 N\u29f8mm."
    assert not verify_extracted_field(doc_div, doc_div, 0, len(doc_div), "100", "N", "N").valid
    doc_dash = "Torque is 10 N\u2015m."
    assert not verify_extracted_field(doc_dash, doc_dash, 0, len(doc_dash), "10", "N", "N").valid


# ---------------------------------------------------------------------------
# VER-EB9-008: L2-v2 expanded 1D stumps (punct counts, ratios, cross-roles)
# ---------------------------------------------------------------------------


def test_ver_eb9_008_l2_v2_manifest_lf_oracle_and_expanded_stumps() -> None:
    l2_path = REPO_ROOT / "datasets" / "l2_v2_multi_agent_manifest.json"
    raw = l2_path.read_bytes()
    assert b"\r" not in raw
    doc = load_json_file_no_floats(l2_path)
    cases = doc["cases"]
    assert len(cases) == 45
    assert audit_payload_entropy(cases) == []
    assert audit_oracle_leakage(cases) == []
    assert all(evaluate_l2_v2_case_deterministic(c).correct for c in build_l2_v2_dataset())

    axis_c = sorted(
        [c for c in cases if str(c["case_id"]).startswith("L2V2-C")],
        key=lambda c: c["case_id"],
    )
    assert len(axis_c) == 8
    assert _exhaustive_1d_stump_offenders(cases, max_num=72, max_den=100) == []
    assert _exhaustive_1d_stump_offenders(axis_c, max_num=3, max_den=4) == []


# ---------------------------------------------------------------------------
# Self-hygiene: zero floats/complex, compliance notice & zero audit findings
# ---------------------------------------------------------------------------


def test_eb14_regression_file_zero_float_and_zero_audit_findings() -> None:
    src = Path(__file__).resolve().read_text(encoding="utf-8")
    assert COMPLIANCE_NOTICE in src
    tree = ast.parse(src, filename=Path(__file__).name)
    for node in ast.walk(tree):
        assert not (isinstance(node, ast.Constant) and isinstance(node.value, (float, complex)))
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id not in ("float", "complex")
    assert audit_runner_source_code(src, Path(__file__).name) == []
