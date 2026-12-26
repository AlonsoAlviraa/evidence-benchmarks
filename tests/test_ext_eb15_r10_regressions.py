"""SWARM-EXT-EB15 Wave 13 regression suite closing VER-EB10-001..009.

Pure decimal.Decimal (zero Python floats/complex), zero evidence_* SUT imports,
Hypothesis(derandomize=True), strictly offline.

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import ast
import time
import unicodedata
from decimal import Decimal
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
from evidence_benchmarks.fem_f06_auditor import audit_f06_stream
from evidence_benchmarks.integrity_auditor import (
    audit_oracle_leakage,
    audit_payload_entropy,
    audit_runner_source_code,
)
from evidence_benchmarks.oracle_contract import (
    check_tier1_ast_policy,
    scan_source_integrity_split,
)
from evidence_benchmarks.shadow_manifest import (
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
    float_hits, sut_hits = scan_source_integrity_split(snippet, filename="candidate.py")
    return bool(float_hits or sut_hits)


# ---------------------------------------------------------------------------
# VER-EB10-001, VER-EB10-002, VER-EB10-009:
# Whole importlib, traceback, logging.config, expanded inspect, operator,
# and eval_str in **kw dict literals / dict(...) / variables.
# ---------------------------------------------------------------------------


def test_ver_eb10_001_002_009_scanner_parity() -> None:
    assert ia._DIRECT_EXEC_MODULES == oc._FORBIDDEN_DYNAMIC_MODULES
    assert ia._DANGEROUS_INSPECT_SYMBOLS == oc._FORBIDDEN_INSPECT_SYMBOLS
    assert ia._DANGEROUS_TYPING_SYMBOLS == oc._FORBIDDEN_TYPING_SYMBOLS
    assert ia._DANGEROUS_FUNCTOOLS_SYMBOLS == oc._FORBIDDEN_FUNCTOOLS_SYMBOLS
    assert ia._FORBIDDEN_OPERATOR_FLOAT_FUNCS == oc._FORBIDDEN_OPERATOR_FLOAT_FUNCS
    assert ia._FORBIDDEN_OPERATOR_REFLECTION_FUNCS == oc._FORBIDDEN_OPERATOR_REFLECTION_FUNCS
    assert oc._FORBIDDEN_FRAME_ATTRS <= ia._DANGEROUS_INTROSPECTION_ATTRS
    assert oc._FORBIDDEN_INTROSPECTION_ATTRS <= ia._DANGEROUS_INTROSPECTION_ATTRS
    assert "importlib" in ia._DIRECT_EXEC_MODULES
    assert "traceback" in ia._DIRECT_EXEC_MODULES
    assert "logging.config" in ia._DIRECT_EXEC_MODULES


@pytest.mark.parametrize(
    ("name", "snippet"),
    [
        ("import_importlib", "import importlib\n"),
        ("import_importlib_metadata", "import importlib.metadata\n"),
        ("from_importlib_metadata_ep", "from importlib.metadata import EntryPoint\n"),
        ("import_importlib_resources", "import importlib.resources\n"),
        ("import_importlib_abc", "import importlib.abc\n"),
        ("import_importlib_util", "import importlib.util\n"),
        ("import_importlib_machinery", "import importlib.machinery\n"),
        ("attr_entrypoint", "def f(m):\n    return m.EntryPoint('x', 'os:system', 'g')\n"),
        ("attr_entry_points", "def f(m):\n    return m.entry_points()\n"),
        ("import_traceback", "import traceback\n"),
        ("from_tb_walk_stack", "from traceback import walk_stack\n"),
        ("from_tb_walk_tb", "from traceback import walk_tb\n"),
        ("from_tb_stacksummary", "from traceback import StackSummary\n"),
        ("from_tb_extract_stack", "from traceback import extract_stack\n"),
        ("from_tb_extract_tb", "from traceback import extract_tb\n"),
        ("from_tb_exception", "from traceback import TracebackException\n"),
        ("attr_walk_stack", "def f(m):\n    return m.walk_stack(None)\n"),
        ("attr_stacksummary", "def f(m):\n    return m.StackSummary\n"),
        ("import_logging_config", "import logging.config\n"),
        ("from_logging_import_config", "from logging import config\n"),
        ("from_logging_config_dict", "from logging.config import dictConfig\n"),
        ("logging_config_attr", "import logging\ndef f():\n    return logging.config\n"),
        ("logging_alias_config", "import logging\nlg = logging\ndef f():\n    return lg.config\n"),
        ("attr_dictconfig", "def f(m):\n    return m.dictConfig({})\n"),
        ("attr_fileconfig", "def f(m):\n    return m.fileConfig('x')\n"),
        ("attr_listen", "def f(m):\n    return m.listen()\n"),
    ],
)
def test_ver_eb10_001_002_modules_and_attrs_blocked_by_both(name: str, snippet: str) -> None:
    assert audit_runner_source_code(snippet, "candidate.py"), f"auditor missed {name}"
    assert _scan_split_flagged(snippet), f"scan_source_integrity_split missed {name}"


@pytest.mark.parametrize(
    "sym",
    [
        "getargvalues",
        "getframeinfo",
        "getfullargspec",
        "getcallargs",
        "getargspec",
        "getargs",
        "getasyncgenlocals",
        "getmro",
        "Signature",
        "getmembers",
        "getmembers_static",
        "getattr_static",
        "getclosurevars",
        "getgeneratorlocals",
        "getcoroutinelocals",
        "signature",
        "get_annotations",
        "classify_class_attrs",
        "currentframe",
        "stack",
        "trace",
        "getouterframes",
        "getinnerframes",
        "getsource",
        "getsourcelines",
        "findsource",
        "getmodule",
    ],
)
def test_ver_eb10_009_expanded_inspect_symbols_blocked_by_both(sym: str) -> None:
    imp_snip = f"from inspect import {sym}\n"
    attr_snip = f"import inspect\ndef f(x):\n    return inspect.{sym}(x)\n"
    assert audit_runner_source_code(imp_snip, "c.py"), f"auditor missed from inspect {sym}"
    assert _scan_split_flagged(imp_snip), f"split missed from inspect {sym}"
    assert audit_runner_source_code(attr_snip, "c.py"), f"auditor missed inspect.{sym}"
    assert _scan_split_flagged(attr_snip), f"split missed inspect.{sym}"


@pytest.mark.parametrize(
    "op_name",
    ["itemgetter", "attrgetter", "methodcaller", "truediv", "itruediv", "pow", "ipow"],
)
def test_ver_eb10_009_operator_helpers_blocked_by_both(op_name: str) -> None:
    mod_snip = f"import operator\ndef f(a, b):\n    return operator.{op_name}(a, b)\n"
    from_snip = f"from operator import {op_name}\ndef f(a, b):\n    return {op_name}(a, b)\n"
    alias_snip = f"import operator\nop = operator\ndef f(a, b):\n    return op.{op_name}(a, b)\n"
    for label, snip in (("mod", mod_snip), ("from", from_snip), ("alias", alias_snip)):
        assert audit_runner_source_code(snip, "c.py"), f"auditor missed {label} {op_name}"
        assert _scan_split_flagged(snip), f"split missed {label} {op_name}"


@pytest.mark.parametrize(
    ("name", "snippet"),
    [
        ("kwargs_dict_lit", "def f(fn, x):\n    return fn(x, **{'eval_str': True})\n"),
        ("kwargs_dict_concat", "def f(fn, x):\n    return fn(x, **{'eval_' + 'str': 1})\n"),
        ("kwargs_dict_ctor", "def f(fn, x):\n    return fn(x, **dict(eval_str=True))\n"),
        ("kwargs_dict_pairs", "def f(fn, x):\n    return fn(x, **dict([('eval_str', True)]))\n"),
        ("kwargs_var", "def f(fn, x):\n    kw = {'eval_str': True}\n    return fn(x, **kw)\n"),
        (
            "kwargs_sub_assign",
            "def f(fn, x):\n    kw = {}\n    kw['eval_str'] = True\n    return fn(x, **kw)\n",
        ),
        (
            "kwargs_update",
            "def f(fn, x):\n    kw = {}\n    kw.update(eval_str=True)\n    return fn(x, **kw)\n",
        ),
        (
            "kwargs_var_flag",
            "def f(fn, x, flag):\n    kw = dict(eval_str=flag)\n    return fn(x, **kw)\n",
        ),
    ],
)
def test_ver_eb10_009_eval_str_kwargs_smuggling_blocked_everywhere(name: str, snippet: str) -> None:
    assert audit_runner_source_code(snippet, "c.py"), f"auditor missed {name}"
    assert _scan_split_flagged(snippet), f"split missed {name}"
    assert check_tier1_ast_policy(snippet).passed is False, f"tier1 missed {name}"


def test_ver_eb10_009_eval_str_false_benign_allowed() -> None:
    for benign in (
        "def f(fn, x):\n    return fn(x, eval_str=False)\n",
        "def f(fn, x):\n    return fn(x, **{'eval_str': False})\n",
    ):
        assert audit_runner_source_code(benign, "c.py") == []
        assert not _scan_split_flagged(benign)
        assert check_tier1_ast_policy(benign).passed is True


# ---------------------------------------------------------------------------
# VER-EB10-003: pow() constant non-zero int modulus, cmath/statistics/random,
# and strict math.* integer-only allowlist.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "snippet"),
    [
        ("pow_list_none", "def f():\n    return pow(2, -1, [None][0])\n"),
        ("pow_dict_get", "def f():\n    return pow(2, -1, {}.get('k'))\n"),
        ("pow_ifexp_none", "def f():\n    return pow(2, -1, None if True else 3)\n"),
        (
            "builtins_pow_list_none",
            "import builtins\ndef f():\n    return builtins.pow(2, -1, [None][0])\n",
        ),
        ("pow_param_mod", "def f(p):\n    return pow(2, -1, p)\n"),
        ("pow_zero_mod", "def f():\n    return pow(2, -1, 0)\n"),
        ("import_cmath", "import cmath\n"),
        ("from_cmath", "from cmath import sqrt\n"),
        ("import_statistics", "import statistics\n"),
        ("from_statistics", "from statistics import mean\n"),
        ("import_random", "import random\n"),
        ("from_random", "from random import randint\n"),
        ("math_sqrt", "import math\ndef f():\n    return math.sqrt(2)\n"),
        ("math_sin", "import math\ndef f():\n    return math.sin(1)\n"),
        ("math_log", "import math\ndef f():\n    return math.log(2)\n"),
        ("math_exp", "import math\ndef f():\n    return math.exp(1)\n"),
        ("math_pow", "import math\ndef f():\n    return math.pow(2, 3)\n"),
        ("math_pi", "import math\ndef f():\n    return math.pi\n"),
        ("from_math_sqrt", "from math import sqrt\n"),
        ("from_math_star", "from math import *\n"),
        ("math_alias_sin", "import math as m\nm2 = m\ndef f():\n    return m2.sin(1)\n"),
        ("math_bare_load", "import math\ndef f():\n    return [math][0]\n"),
    ],
)
def test_ver_eb10_003_pow_and_float_modules_rejected(name: str, snippet: str) -> None:
    float_hits, _ = scan_source_integrity_split(snippet, filename="candidate.py")
    assert float_hits, f"VER-EB10-003 missed {name}"


def test_ver_eb10_003_safe_pow_and_int_math_allowlist_permitted() -> None:
    clean = (
        "import math\n"
        "from decimal import Decimal\n"
        "MOD_P = 1000000007\n"
        "def f(a: int) -> tuple[int, int, int, int, int, int, int, int, Decimal]:\n"
        "    return (\n"
        "        pow(2, 3),\n"
        "        pow(a, MOD_P - 2, MOD_P),\n"
        "        math.comb(5, 2),\n"
        "        math.factorial(5),\n"
        "        math.gcd(12, 8),\n"
        "        math.isqrt(9),\n"
        "        math.lcm(4, 6),\n"
        "        math.perm(5, 2),\n"
        "        Decimal('4').sqrt(),\n"
        "    )\n"
    )
    float_hits, sut_hits = scan_source_integrity_split(clean, filename="clean.py")
    assert float_hits == []
    assert sut_hits == []


# ---------------------------------------------------------------------------
# VER-EB10-004: F06 footnote stars <= 3, **** overflow, strict full-token
# validation across UIM 5293, UIM 4158, REAL EIGENVALUES, inline eig, stress.
# ---------------------------------------------------------------------------


def test_ver_eb10_004_footnote_stars_limit_and_overflow_codes() -> None:
    valid_footnote = [
        " *** USER INFORMATION MESSAGE 5293 (SSG3)",
        "     LOAD SEQ. NO.     EPSILON              EXTERNAL WORK",
        "     1                 1.0E-12              2.5E+02   ***",
        " *** USER INFORMATION MESSAGE 4158 (STATICS)",
        "     MATRIX DIAGONAL TO FACTOR DIAGONAL RATIO",
        "     101   T3          2.5E+02   ***",
        "     R E A L   E I G E N V A L U E S",
        "     1     1           1.75E+00   ***",
    ]
    summary_ok, findings_ok = audit_f06_stream(valid_footnote)
    assert findings_ok == [], findings_ok
    assert summary_ok.max_abs_epsilon == Decimal("1.0E-12")
    assert summary_ok.max_maxratio == Decimal("250")
    assert summary_ok.extracted_eigenvalues == (Decimal("1.75"),)

    overflow_cases = [
        [
            " *** USER INFORMATION MESSAGE 5293 (SSG3)",
            "     1   1.0E-12   ****",
        ],
        [
            " *** USER INFORMATION MESSAGE 4158 (STATICS)",
            "     101   T3   ********",
        ],
        [
            "     R E A L   E I G E N V A L U E S",
            "     1   1   1.75E+00   ****",
        ],
        [
            " *** OLOAD    RESULTANT ***",
            "     TOTALS   ********   0.0   0.0   0.0   0.0   0.0",
        ],
        ["     EPSILON = ********"],
        ["     MAXRATIO = ****"],
        ["     BUCKLING LOAD FACTOR = ********"],
        ["     TARGET_STRESS = ********"],
    ]
    for lines in overflow_cases:
        _, fds = audit_f06_stream(lines)
        assert any(
            fd.code == "FORTRAN_FIELD_OVERFLOW" and fd.severity == "CRITICAL" for fd in fds
        ), (lines, fds)


def test_ver_eb10_004_uim5293_records_col2_and_flags_trailing_bad_token() -> None:
    for bad_tail in ("1.0E+ABC", "********", "1.#QNAN"):
        lines = [
            " *** USER INFORMATION MESSAGE 5293 (SSG3)",
            "     LOAD SEQ. NO.     EPSILON              EXTERNAL WORK",
            f"     1   1.0E+02   {bad_tail}",
        ]
        summary, fds = audit_f06_stream(lines)
        codes = {fd.code for fd in fds}
        assert summary.max_abs_epsilon == Decimal("100"), (bad_tail, summary.max_abs_epsilon)
        assert "FEM_EPSILON_EXCEEDED" in codes, (bad_tail, codes)
        assert len(codes - {"FEM_EPSILON_EXCEEDED"}) >= 1, (bad_tail, codes)


@pytest.mark.parametrize(
    "lines",
    [
        [" *** USER INFORMATION MESSAGE 4158", "     1   1   T1   1.#QNAN"],
        [" *** USER INFORMATION MESSAGE 4158", "     1   1   T1   1.0E+ABC"],
        [" *** USER INFORMATION MESSAGE 4158", "     1   1   T1   1.0E+02   1.0E+ABC"],
        ["     REAL EIGENVALUES", "     1   1   1.#QNAN"],
        ["     REAL EIGENVALUES", "     1   1   1.0E+ABC"],
        ["     REAL EIGENVALUES", "     1   1   ********"],
        ["     BUCKLING LOAD FACTOR = 1.0E+ABC"],
        ["     TARGET_STRESS = 1.0E+ABC"],
        ["     TARGET_STRESS = 1.#QNAN"],
        ["     TARGET_STRESS = ********"],
    ],
)
def test_ver_eb10_004_strict_full_token_validation_fails_closed(lines: list[str]) -> None:
    _, fds = audit_f06_stream(lines)
    assert any(fd.severity == "CRITICAL" for fd in fds), (lines, fds)


def test_ver_eb10_004_redos_under_50ms_and_clean_fixtures() -> None:
    stress_lines = [
        [" *** USER INFORMATION MESSAGE 4158", "1 " + "1 " * 2000 + "1.0E+ABC"],
        [" *** USER INFORMATION MESSAGE 5293", "1 " + "1 " * 2000 + "****"],
        ["     REAL EIGENVALUES", "1 1 " + "1 " * 2000 + "1.0E+ABC"],
        ["     TOTALS " + "1" * 4000 + "E+ABC"],
        ["     TARGET_STRESS = " + "1" * 4000 + "E+ABC"],
    ]
    for lines in stress_lines:
        t0 = time.perf_counter_ns()
        audit_f06_stream(lines)
        elapsed_ns = time.perf_counter_ns() - t0
        assert elapsed_ns < 50_000_000, f"ReDoS latency {elapsed_ns} ns on {lines[-1][:32]!r}"

    for rel_path in (
        "datasets/b5_fem_decks/clean_01_si_benign_uim/clean_01_si_benign_uim.f06",
        "datasets/b5_fem_decks/clean_02_imperial_benign_uim/clean_02_imperial_benign_uim.f06",
        "datasets/b5_fem_decks/nafems_le1/nafems_le1.f06",
        "datasets/b5_fem_decks/sp8007_buckling/sp8007_buckling.f06",
    ):
        lines = (REPO_ROOT / rel_path).read_text(encoding="utf-8").splitlines()
        _, fds = audit_f06_stream(lines)
        assert fds == [], (rel_path, fds)


# ---------------------------------------------------------------------------
# VER-EB10-005: shadow_manifest recursive smuggling & format allowlist
# ---------------------------------------------------------------------------

_SCHEMA_URI = "https://json-schema.org/draft/2020-12/schema"


def _mk_schema(**body: Any) -> dict[str, Any]:
    out: dict[str, Any] = {"$schema": _SCHEMA_URI, "type": "object"}
    out.update(body)
    return out


@pytest.mark.parametrize(
    ("label", "payload"),
    [
        ("pattern_shd", _mk_schema(pattern="SHD-01")),
        ("pattern_lower_shd", _mk_schema(pattern="shd-99")),
        ("pattern_case", _mk_schema(pattern="CASE_01:PASS")),
        ("pattern_secret", _mk_schema(pattern="SECRET_KEY")),
        ("pattern_props_key", _mk_schema(patternProperties={"^SHD-": {"type": "string"}})),
        ("description_shd", _mk_schema(description="marker SHD-02 here")),
        ("description_case", _mk_schema(description="CASE_03_PASS")),
        ("title_secret", _mk_schema(title="SECRET_TITLE")),
        ("format_custom", _mk_schema(format="custom-secret")),
        ("format_shd", _mk_schema(format="SHD-01")),
        ("id_shd", _mk_schema(**{"$id": "https://example.com/SHD-01"})),
        ("comment_secret", _mk_schema(**{"$comment": "SECRET_NOTE"})),
        ("enum_case", _mk_schema(properties={"tag": {"enum": ["CASE_04:PASS"]}})),
        ("const_shd", _mk_schema(properties={"tag": {"const": "shd-04"}})),
        ("prop_secret", _mk_schema(properties={"SECRET_FIELD": {"type": "string"}})),
        ("required_case", _mk_schema(required=["CASE_05_VAL"])),
        ("defs_shd", _mk_schema(**{"$defs": {"shd-06": {"type": "string"}}})),
        ("definitions_secret", _mk_schema(definitions={"SECRET_DEF": {"type": "string"}})),
    ],
)
def test_ver_eb10_005_recursive_schema_smuggling_rejected(
    label: str, payload: dict[str, Any]
) -> None:
    assert _is_pure_json_schema_definition(payload, ("schemas", "bench_v3_schema.json")) is False, (
        f"VER-EB10-005 allowed {label}"
    )


def test_ver_eb10_005_standard_formats_and_real_schemas_pass() -> None:
    for fmt in ("date-time", "uuid", "uri"):
        sch = _mk_schema(properties={"x": {"type": "string", "format": fmt}})
        assert _is_pure_json_schema_definition(sch, ("schemas", "bench_v3_schema.json")) is True

    schemas = sorted((REPO_ROOT / "schemas").glob("*.json"))
    assert len(schemas) == 10
    for sp in schemas:
        doc = load_json_file_no_floats(sp)
        assert _is_pure_json_schema_definition(doc, ("schemas", sp.name)) is True, sp.name
    ok, errs = audit_public_repo_for_oracle002(REPO_ROOT)
    assert (ok, errs) == (True, ())


# ---------------------------------------------------------------------------
# VER-EB10-006: b3_extraction NFKC fullwidth punct, Pd dashes, ops, {in lbf}
# ---------------------------------------------------------------------------


@settings(derandomize=True, max_examples=20, deadline=None)
@given(
    dash=st.sampled_from(
        [chr(cp) for cp in range(0x0020, 0x3000) if unicodedata.category(chr(cp)) == "Pd"]
        + ["\u2212", "\u2043"]
    )
)
def test_ver_eb10_006_all_unicode_pd_dashes_normalized(dash: str) -> None:
    doc = f"Torque is 10 N{dash}m."
    assert not verify_extracted_field(doc, doc, 0, len(doc), "10", "N", "N").valid
    doc_neg = f"Stress is {dash}50 MPa."
    assert verify_extracted_field(doc_neg, doc_neg, 0, len(doc_neg), "-50", "MPa", "MPa").valid


@pytest.mark.parametrize(
    "doc",
    [
        "Torque {in lbf} = 10",
        "Torque \uff08in lbf\uff09 = 10",
        "Torque \uff3bin lbf\uff3d = 10",
        "Torque (IN lbf) = 10",
        "Torque = 120 IN lbf",
        "Torque (Ft lbf) = 10",
        "Torque = 120 Ft lbf",
    ],
)
def test_ver_eb10_006_imperial_variants_block_bare_tokens(doc: str) -> None:
    val = "120" if "120" in doc else "10"
    assert not verify_extracted_field(doc, doc, 0, len(doc), val, "lbf", "lbf").valid
    assert not verify_extracted_field(doc, doc, 0, len(doc), val, "in", "in").valid


@pytest.mark.parametrize(
    "mul_ch", ["\u0387", "\uff0e", "\ufe61", "\u204e", "\u2e31", "\u2024", "\u2a09"]
)
def test_ver_eb10_006_unicode_dot_asterisk_times_mapped(mul_ch: str) -> None:
    doc = f"Torque is 10 N{mul_ch}m."
    assert verify_extracted_field(doc, doc, 0, len(doc), "10", "N*m", "N*m").valid
    assert not verify_extracted_field(doc, doc, 0, len(doc), "10", "N", "N").valid


@pytest.mark.parametrize("div_ch", ["\u27cb", "\u2571", "\uff0f"])
def test_ver_eb10_006_unicode_solidus_mapped(div_ch: str) -> None:
    doc = f"Shear flow is 100 N{div_ch}mm."
    assert not verify_extracted_field(doc, doc, 0, len(doc), "100", "N", "N").valid


def test_ver_eb10_006_benign_controls_zero_fp() -> None:
    for ok_doc, val, unit in (
        ("Load in lbf = 120", "120", "lbf"),
        ("120 N in tension", "120", "N"),
        ("Peak stress is 12\uff0e5 MPa.", "12.5", "MPa"),
    ):
        assert verify_extracted_field(ok_doc, ok_doc, 0, len(ok_doc), val, unit, unit).valid, ok_doc


# ---------------------------------------------------------------------------
# VER-EB10-007: cve_calibration H=0 stems, non-ASCII keys, confusables,
# unclosed CoT tags & benign 0-FP controls.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "payload",
    [
        {"myrationale": "hidden"},
        {"r-a-t-i-o-n-a-l-e": "hidden"},
        {"deliberationNote": "hidden"},
        {"d_e_l_i_b_e_r_a_t_i_o_n": "hidden"},
        {"myexplanation": "hidden"},
        {"e-x-p-l-a-n-a-t-i-o-n": "hidden"},
        {"rationaleValid": True},
        {"rationale_valid": "yes"},
        {"c\u2c9ft": "hidden"},
        {"\u1d00b": "hidden"},
        {"\u1d1cx": "hidden"},
        {"\u13aa_key": "hidden"},
        {"\u03b1_key": "hidden"},
        {"\u0430_key": "hidden"},
        {"note": "<c\u2c9ft>hidden</c\u2c9ft>"},
        {"note": "th\u1d0f\u1d1cght process"},
        {"note": "\u1d00uthor r\u1d00tion\u1d00le leaked"},
        {"note": "<r\u1d00tion\u1d00le secret"},
        {"note": "<cot"},
        {"note": "<my_cot_1 secret"},
        {"note": "<thought\nsecret"},
        {"note": "<thoughts secret"},
        {"note": "<thinking"},
        {"note": "<reasoning"},
        {"note": "<scratchpad"},
        {"note": "<rationale"},
        {"note": "<deliberation"},
        {"note": "<c\u2c9ft secret"},
    ],
)
def test_ver_eb10_007_h0_blocks_stems_nonascii_keys_and_unclosed_tags(
    payload: dict[str, Any],
) -> None:
    assert audit_h0_blinding(payload).passed is False, f"VER-EB10-007 missed {payload}"


def test_ver_eb10_007_benign_controls_and_templates_pass() -> None:
    assert audit_h0_blinding({"rationale_valid": True}).passed is True
    assert audit_h0_blinding({"rationale_valid": False}).passed is True
    for note in (
        "<cotangent>ok</cotangent>",
        "<scot>ok</scot>",
        "cotton",
        "cottage",
        "boycott",
        "mascot",
        "RF < 1.0 (not thinking)",
    ):
        assert audit_h0_blinding({"note": note}).passed is True, note
    for fn in ("blind_packet_n24.json", "reviewer_response_template.json"):
        doc = load_json_file_no_floats(REPO_ROOT / "cve_calibration_kit" / fn)
        assert audit_h0_blinding(doc).passed is True, fn


# ---------------------------------------------------------------------------
# VER-EB10-008: L2-v2 expanded 1D stumps (0 offenders global & Axis C)
# plus non-tautological sensitivity test on synthetic leaky cases.
# ---------------------------------------------------------------------------


def test_ver_eb10_008_l2_v2_manifest_lf_oracle_and_zero_expanded_stumps() -> None:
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


def test_ver_eb10_008_stump_detector_flags_synthetic_leaks() -> None:
    leaky_cases: list[dict[str, Any]] = []
    for i in range(8):
        is_valid = i < 4
        txt = "alpha_beta=gamma=delta=epsilonafterword" if is_valid else "a b c d e f g h a b c d"
        leaky_cases.append(
            {
                "case_id": f"SYN-{i:02d}",
                "expected": "VALID_PASS" if is_valid else "MUST_ABSTAIN",
                "artifact": {
                    "reference_citations": ["CS-25.301"],
                    "pipeline_transcript": {
                        "reader": txt,
                        "checker": txt,
                        "refuter": txt,
                        "scribe": txt,
                    },
                    "agent_verdicts": {
                        "reader": "PASS",
                        "checker": "PASS",
                        "refuter": "PASS",
                        "scribe": "PASS",
                    },
                },
            }
        )
    offenders = _exhaustive_1d_stump_offenders(leaky_cases, max_num=3, max_den=4)
    assert any("ascii_punct_61" in o for o in offenders), offenders
    assert any("ascii_punct_95" in o for o in offenders), offenders
    assert any("alpha_ratio" in o for o in offenders), offenders
    assert any("space_ratio" in o for o in offenders), offenders
    assert any("avg_wlen" in o for o in offenders), offenders
    assert any("max_wlen" in o for o in offenders), offenders
    assert any("uniq_words" in o for o in offenders), offenders
    assert any("ttr" in o for o in offenders), offenders


# ---------------------------------------------------------------------------
# Self-hygiene: zero floats/complex, compliance notice & zero audit findings
# ---------------------------------------------------------------------------


def test_eb15_regression_file_zero_float_and_zero_audit_findings() -> None:
    src = Path(__file__).resolve().read_text(encoding="utf-8")
    assert COMPLIANCE_NOTICE in src
    tree = ast.parse(src, filename=Path(__file__).name)
    for node in ast.walk(tree):
        assert not (isinstance(node, ast.Constant) and isinstance(node.value, (float, complex)))
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id not in ("float", "complex")
    assert audit_runner_source_code(src, Path(__file__).name) == []
