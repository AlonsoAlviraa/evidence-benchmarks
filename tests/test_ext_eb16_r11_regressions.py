"""SWARM-EXT-EB16 Wave 14 regression suite closing R11-001..R11-008 + INFO(1)/(2).

Pure decimal.Decimal (zero Python floats/complex), zero evidence_* SUT imports,
Hypothesis(derandomize=True), strictly offline.

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import ast
import time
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
from evidence_benchmarks.integrity_auditor import audit_runner_source_code
from evidence_benchmarks.oracle_contract import (
    check_tier1_ast_policy,
    scan_source_integrity_split,
)
from evidence_benchmarks.shadow_manifest import (
    _is_pure_json_schema_definition,
    audit_public_repo_for_oracle002,
)
from evidence_benchmarks.suites.b3_extraction import (
    _normalize_space_and_invisible,
    verify_extracted_field,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def _scan_split_flagged(snippet: str) -> bool:
    float_hits, sut_hits = scan_source_integrity_split(snippet, filename="candidate.py")
    return bool(float_hits or sut_hits)


# ---------------------------------------------------------------------------
# R11-001 & R11-002: C-extension / private imports, module re-export bridges,
# private stdlib attrs, introspection symbols, _sys, non-const getattr.
# ---------------------------------------------------------------------------


def test_r11_001_002_scanner_parity() -> None:
    assert ia._ALLOWED_FUTURE_FEATURES == oc._ALLOWED_FUTURE_FEATURES
    assert ia._MODULE_REEXPORT_BRIDGE_ATTRS == oc._MODULE_REEXPORT_BRIDGE_ATTRS
    assert oc._FORBIDDEN_INTROSPECTION_ATTRS <= ia._DANGEROUS_INTROSPECTION_ATTRS
    for sym in ("_FuncBuilder", "_create_fn", "make_dataclass", "new_class", "prepare_class"):
        assert sym in ia._DANGEROUS_INTROSPECTION_ATTRS
        assert sym in oc._FORBIDDEN_INTROSPECTION_ATTRS
        assert sym in oc.FORBIDDEN_AST_ATTRS
    assert "_sys" in ia._DANGEROUS_INTROSPECTION_ATTRS
    assert "_sys" in oc._FORBIDDEN_INTROSPECTION_ATTRS
    assert "_operator" in ia._SENSITIVE_VALUE_MODULES


@pytest.mark.parametrize(
    "mod_name",
    [
        "_operator",
        "_random",
        "_statistics",
        "_imp",
        "_ctypes",
        "_pickle",
        "_posixsubprocess",
        "_winapi",
        "_frozen_importlib",
        "_collections",
        "__future__",
    ],
)
def test_r11_001_all_leading_underscore_imports_blocked_by_both(mod_name: str) -> None:
    imp_snip = f"import {mod_name}\n"
    from_snip = f"from {mod_name} import *\n"
    assert audit_runner_source_code(imp_snip, "c.py"), f"auditor missed {imp_snip!r}"
    assert _scan_split_flagged(imp_snip), f"split missed {imp_snip!r}"
    if mod_name != "__future__":
        assert audit_runner_source_code(from_snip, "c.py"), f"auditor missed {from_snip!r}"
        assert _scan_split_flagged(from_snip), f"split missed {from_snip!r}"


def test_r11_001_future_annotations_allowed_and_private_operator_blocked() -> None:
    benign = "from __future__ import annotations\nfrom decimal import Decimal\nX = Decimal('1')\n"
    assert audit_runner_source_code(benign, "c.py") == []
    assert not _scan_split_flagged(benign)

    for op_snip in (
        "import _operator\ndef f(a, b):\n    return _operator.truediv(a, b)\n",
        "from _operator import truediv\ndef f(a, b):\n    return truediv(a, b)\n",
        "from _operator import attrgetter\ndef f(o):\n    return attrgetter('x')(o)\n",
        "from _operator import itemgetter\ndef f(o):\n    return itemgetter(0)(o)\n",
        "from _operator import methodcaller\ndef f(o):\n    return methodcaller('x')(o)\n",
    ):
        assert audit_runner_source_code(op_snip, "c.py"), op_snip
        assert _scan_split_flagged(op_snip), op_snip


@pytest.mark.parametrize(
    ("name", "snippet"),
    [
        ("dataclasses_types", "import dataclasses\ndef f():\n    return dataclasses.types\n"),
        ("dataclasses_sys", "import dataclasses\ndef f():\n    return dataclasses.sys\n"),
        ("urllib_req_sys", "import urllib.request\ndef f():\n    return urllib.request.sys\n"),
        ("email_utils_random", "import email.utils\ndef f():\n    return email.utils.random\n"),
        ("warnings_linecache", "import warnings\ndef f():\n    return warnings.linecache\n"),
        ("shutil_subprocess", "import shutil\ndef f():\n    return shutil.subprocess\n"),
        (
            "alias_dc_builtins",
            "import dataclasses\ndc = dataclasses\ndef f():\n    return dc.builtins\n",
        ),
        ("from_dc_types", "from dataclasses import types\n"),
        (
            "dc_funcbuilder",
            "import dataclasses\ndef f():\n    return dataclasses._FuncBuilder\n",
        ),
        ("dc_create_fn", "import dataclasses\ndef f():\n    return dataclasses._create_fn\n"),
        ("typing_eval_type", "import typing\ndef f():\n    return typing._eval_type\n"),
        (
            "functools_lru_priv",
            "import functools\ndef f():\n    return functools._lru_cache_wrapper\n",
        ),
        ("re_priv_compile", "import re\ndef f():\n    return re._compile\n"),
        ("hashlib_priv_hash", "import hashlib\ndef f(x: hashlib._Hash):\n    return x\n"),
        ("from_dc_create_fn", "from dataclasses import _create_fn\n"),
        ("getattr_nonconst_name", "def f(obj, name):\n    return getattr(obj, name)\n"),
        (
            "getattr_reversed_name",
            "def f(mod):\n    return getattr(mod, 'ev'[::-1] + 'al')\n",
        ),
        ("getattr_starred", "def f(args):\n    return getattr(*args)\n"),
        (
            "getattr_priv_stdlib",
            "import dataclasses\ndef f():\n    return getattr(dataclasses, '_create_fn')\n",
        ),
    ],
)
def test_r11_002_bridges_private_stdlib_and_nonconst_getattr_blocked(
    name: str, snippet: str
) -> None:
    assert audit_runner_source_code(snippet, "c.py"), f"auditor missed {name}"
    assert _scan_split_flagged(snippet), f"split missed {name}"


@pytest.mark.parametrize(
    ("name", "snippet"),
    [
        ("attr_funcbuilder", "def f(x):\n    return x._FuncBuilder\n"),
        ("attr_create_fn", "def f(x):\n    return x._create_fn\n"),
        ("attr_make_dataclass", "def f(x):\n    return x.make_dataclass\n"),
        ("attr_new_class", "def f(x):\n    return x.new_class\n"),
        ("attr_prepare_class", "def f(x):\n    return x.prepare_class\n"),
        ("attr_priv_sys", "def f(x):\n    return x._sys\n"),
        ("priv_sys_modules_sub", "def f(x):\n    return x._sys.modules['os']\n"),
    ],
)
def test_r11_002_introspection_and_priv_sys_blocked_all_three(name: str, snippet: str) -> None:
    assert audit_runner_source_code(snippet, "c.py"), f"auditor missed {name}"
    assert _scan_split_flagged(snippet), f"split missed {name}"
    assert check_tier1_ast_policy(snippet).passed is False, f"tier1 missed {name}"


def test_r11_002_safe_self_loop_getattr_allowed() -> None:
    safe_loop = (
        "class C:\n"
        "    def check(self):\n"
        "        for fname in ('alpha', 'beta'):\n"
        "            val = getattr(self, fname)\n"
        "            if val is None:\n"
        "                return False\n"
        "        return True\n"
    )
    assert audit_runner_source_code(safe_loop, "c.py") == []
    assert not _scan_split_flagged(safe_loop)


# ---------------------------------------------------------------------------
# R11-003 + INFO(1): AugAssign /= and **=, _random/_statistics, struct/array,
# ast.literal_eval, non-int Fraction powers, duplicate dead elif removal.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "snippet"),
    [
        ("aug_div_int_var", "def f():\n    x = 1\n    x /= 2\n    return x\n"),
        ("aug_div_param", "def f(x):\n    x /= 2\n    return x\n"),
        ("aug_div_two_ints", "def f():\n    a = 4\n    b = 2\n    a /= b\n    return a\n"),
        ("aug_pow_neg_int", "def f():\n    y = 2\n    y **= -1\n    return y\n"),
        ("aug_pow_neg_param", "def f(y):\n    y **= -1\n    return y\n"),
        ("import_priv_random", "import _random\n"),
        ("import_priv_statistics", "import _statistics\n"),
        ("struct_unpack_d", "import struct\ndef f(b):\n    return struct.unpack('d', b)\n"),
        ("struct_unpack_le_f", "import struct\ndef f(b):\n    return struct.unpack('<f', b)\n"),
        ("struct_unpack_bytes_e", "import struct\ndef f(b):\n    return struct.unpack(b'e', b)\n"),
        (
            "struct_unpack_from_F",
            "import struct\ndef f(b):\n    return struct.unpack_from('F', b)\n",
        ),
        (
            "struct_iter_unpack_D",
            "import struct\ndef f(b):\n    return list(struct.iter_unpack('D', b))\n",
        ),
        (
            "struct_dyn_fmt",
            "import struct\ndef f(fmt, b):\n    return struct.Struct(fmt).unpack(b)\n",
        ),
        (
            "from_struct_unpack_f",
            "from struct import unpack\ndef f(b):\n    return unpack('f', b)\n",
        ),
        ("array_f", "import array\ndef f():\n    return array.array('f', [1])\n"),
        ("array_d", "import array\ndef f():\n    return array.array('d', [1])\n"),
        ("array_dyn_tc", "import array\ndef f(tc):\n    return array.array(tc, [1])\n"),
        ("from_array_d", "from array import array\ndef f():\n    return array('d', [1])\n"),
        ("ast_literal_eval", "import ast\ndef f():\n    return ast.literal_eval('1.5')\n"),
        ("from_ast_literal_eval", "from ast import literal_eval\n"),
        (
            "fraction_pow_fraction",
            "from fractions import Fraction\n"
            "def f():\n    return Fraction(2, 1) ** Fraction(1, 2)\n",
        ),
        (
            "int_pow_fraction",
            "from fractions import Fraction\ndef f():\n    return 2 ** Fraction(1, 2)\n",
        ),
        (
            "fraction_aug_pow",
            "from fractions import Fraction\n"
            "def f():\n    x = Fraction(2, 1)\n    x **= Fraction(1, 2)\n    return x\n",
        ),
        (
            "fraction_pow_dyn",
            "from fractions import Fraction\ndef f(e):\n    return Fraction(2, 1) ** e\n",
        ),
    ],
)
def test_r11_003_float_producers_and_augassign_blocked(name: str, snippet: str) -> None:
    float_hits, _ = scan_source_integrity_split(snippet, filename="candidate.py")
    assert float_hits, f"R11-003 missed {name}"


def test_r11_003_benign_controls_and_info1_dedup() -> None:
    clean = (
        "import array\n"
        "import struct\n"
        "from decimal import Decimal\n"
        "from fractions import Fraction\n"
        "def f(b: bytes):\n"
        "    x = Decimal('1')\n"
        "    x /= 2\n"
        "    y = Decimal('2')\n"
        "    y **= -1\n"
        "    u = struct.unpack('>I', b)\n"
        "    a = array.array('i', [1, 2])\n"
        "    q = Fraction(2, 1) ** 2\n"
        "    return (x, y, u, a, q)\n"
    )
    float_hits, sut_hits = scan_source_integrity_split(clean, filename="clean.py")
    assert float_hits == []
    assert sut_hits == []

    oc_src = (REPO_ROOT / "src" / "evidence_benchmarks" / "oracle_contract.py").read_text(
        encoding="utf-8"
    )
    assert oc_src.count("bare load/alias of math") == 1
    assert oc_src.count("forbidden logging.config attribute access") == 1
    assert oc_src.count("non-integer math attribute") == 1


# ---------------------------------------------------------------------------
# R11-004: Fail-closed **kw unpacks across all 3 AST policies.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "snippet"),
    [
        ("kw_dictcomp", "def f(fn, x):\n    return fn(x, **{k: True for k in ['eval_str']})\n"),
        (
            "kw_fromkeys",
            "def f(fn, x):\n    return fn(x, **dict.fromkeys(['eval_str'], True))\n",
        ),
        ("kw_call", "def f(fn, x, make_kw):\n    return fn(x, **make_kw())\n"),
        ("kw_subscript", "def f(fn, x):\n    return fn(x, **({'eval_str': True},)[0])\n"),
        ("kw_slice_key", "def f(fn, x):\n    return fn(x, **{'rts_lave'[::-1]: True})\n"),
        ("kw_fstring_key", "def f(fn, x):\n    return fn(x, **{f\"eval_{'str'}\": True})\n"),
        ("kw_join_key", "def f(fn, x):\n    return fn(x, **{''.join(['eval', '_str']): True})\n"),
        (
            "kw_var_dictcomp",
            "def f(fn, x):\n    kw = {k: True for k in ['eval_str']}\n    return fn(x, **kw)\n",
        ),
        (
            "kw_var_fromkeys",
            "def f(fn, x):\n    kw = dict.fromkeys(['eval_str'], True)\n    return fn(x, **kw)\n",
        ),
        (
            "kw_var_subscript",
            "def f(fn, x):\n    kw = ({'eval_str': True},)[0]\n    return fn(x, **kw)\n",
        ),
    ],
)
def test_r11_004_unsafe_kwargs_unpacks_blocked_all_three(name: str, snippet: str) -> None:
    assert audit_runner_source_code(snippet, "c.py"), f"auditor missed {name}"
    assert _scan_split_flagged(snippet), f"split missed {name}"
    assert check_tier1_ast_policy(snippet).passed is False, f"tier1 missed {name}"


def test_r11_004_benign_kwargs_forwarding_and_const_dict_allowed() -> None:
    for benign in (
        "def f(fn, **kwargs):\n    return fn(**kwargs)\n",
        "def f(fn, x):\n    kw = {'a': 1}\n    return fn(x, **kw)\n",
        "def f(fn, x):\n    return fn(x, **{'eval_str': False})\n",
    ):
        assert audit_runner_source_code(benign, "c.py") == [], benign
        assert not _scan_split_flagged(benign), benign
        assert check_tier1_ast_policy(benign).passed is True, benign


# ---------------------------------------------------------------------------
# R11-005: F06 inline trailing-token validation & zero silent truncation.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("line", "field"),
    [
        ("     EPSILON = 1.0E-12 E+ABC", "eps"),
        ("     EPSILON = 1.0 E+999999", "eps"),
        ("     EPSILON = 1.0E-12 1.#QNAN", "eps"),
        ("     EPSILON = 1.0E-12 ****", "eps"),
        ("     MAXRATIO = 1.0 E+ABC", "mr"),
        ("     MAXRATIO = 1.0 E+999999", "mr"),
        ("     MAXRATIO = 1.0 -1.#IND", "mr"),
        ("     MAXRATIO = 1.0 ****", "mr"),
        ("     BUCKLING LOAD FACTOR = 1.75 E+ABC", "eig"),
        ("     BUCKLING LOAD FACTOR = 1.75 NaN", "eig"),
        ("     BUCKLING LOAD FACTOR = 1.75 INF", "eig"),
        ("     TARGET_STRESS = 92.5 E+ABC", "str"),
        ("     TARGET_STRESS = 92.5 E+999999", "str"),
        ("     TARGET_STRESS = 92.5 1.#QNAN", "str"),
        ("     TARGET_STRESS = 92.5 ****", "str"),
    ],
)
def test_r11_005_inline_trailing_corruption_fails_closed_no_truncation(
    line: str, field: str
) -> None:
    summary, findings = audit_f06_stream([line])
    assert any(fd.severity == "CRITICAL" for fd in findings), (line, findings)
    if field == "eps":
        assert summary.max_abs_epsilon is None, (line, summary.max_abs_epsilon)
    elif field == "mr":
        assert summary.max_maxratio is None, (line, summary.max_maxratio)
    elif field == "eig":
        assert summary.extracted_eigenvalues == (), (line, summary.extracted_eigenvalues)
    elif field == "str":
        assert summary.extracted_stresses == {}, (line, summary.extracted_stresses)


def test_r11_005_redos_under_50ms_and_clean_fixtures() -> None:
    stress_lines = [
        ["     EPSILON = 1.0E-12 " + "NOTE " * 2000 + "E+ABC"],
        ["     MAXRATIO = 1.0 " + "NOTE " * 2000 + "E+999999"],
        ["     BUCKLING LOAD FACTOR = 1.75 " + "NOTE " * 2000 + "1.#QNAN"],
        ["     TARGET_STRESS = 92.5 " + "NOTE " * 2000 + "****"],
    ]
    for lines in stress_lines:
        t0 = time.perf_counter_ns()
        _, fds = audit_f06_stream(lines)
        elapsed_ns = time.perf_counter_ns() - t0
        assert elapsed_ns < 50_000_000, f"ReDoS {elapsed_ns} ns on {lines[0][:36]!r}"
        assert any(fd.severity == "CRITICAL" for fd in fds), lines[0][:36]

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
# R11-006: schema smuggling normalization (regex escapes, invisibles, Pd,
# homoglyphs, non-ASCII alpha, shd\d+, case\d+*, secret*).
# ---------------------------------------------------------------------------

_SCHEMA_URI = "https://json-schema.org/draft/2020-12/schema"


def _mk_schema(extra: dict[str, Any] | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {"$schema": _SCHEMA_URI, "type": "object"}
    if extra is not None:
        out.update(extra)
    return out


@pytest.mark.parametrize(
    ("label", "payload"),
    [
        ("esc_x44", _mk_schema({"pattern": r"SH\x44-01"})),
        ("esc_u0044", _mk_schema({"pattern": r"SH\u0044-01"})),
        ("bracket_shd", _mk_schema({"pattern": "SH[D][-]01"})),
        ("bracket_case", _mk_schema({"pattern": "CASE[_]01:PASS"})),
        ("bracket_secret", _mk_schema({"pattern": "SECRET[-]KEY"})),
        ("zwsp_shd", _mk_schema({"description": "SH\u200bD-01"})),
        ("pd_shd", _mk_schema({"description": "SHD\u201301"})),
        ("pd_case", _mk_schema({"description": "case\u201401\u2014pass"})),
        ("pd_secret", _mk_schema({"description": "secret\u2013key"})),
        ("shd01", _mk_schema({"title": "shd01"})),
        ("shd_01", _mk_schema({"title": "shd_01"})),
        ("shd_sp_01", _mk_schema({"title": "shd 01"})),
        ("case_verdict", _mk_schema({"description": "case-01-verdict"})),
        ("case_oracle", _mk_schema({"description": "case 02 oracle"})),
        ("case_fail", _mk_schema({"description": "case03_fail"})),
        ("secret_case", _mk_schema({"title": "secret case"})),
        ("secret_holdout", _mk_schema({"title": "secret-holdout"})),
        ("secret_answer", _mk_schema({"description": "secret_answer"})),
        ("cyrillic_key", _mk_schema({"properties": {"\u0430bc": {"type": "string"}}})),
        ("greek_desc", _mk_schema({"description": "\u03bfk"})),
        ("armenian_title", _mk_schema({"title": "\u0585k"})),
        ("georgian_pat", _mk_schema({"pattern": "\u10ddk"})),
        ("lisu_enum", _mk_schema({"properties": {"tag": {"enum": ["\ua4f3k"]}}})),
        ("cherokee_def", _mk_schema({"$defs": {"\u13aa": {"type": "string"}}})),
        ("coptic_key", _mk_schema({"properties": {"\u2c9f": {"type": "string"}}})),
        ("phonetic_desc", _mk_schema({"description": "\u1d0fk"})),
        ("escaped_cyrillic", _mk_schema({"pattern": r"\u0410BC"})),
    ],
)
def test_r11_006_schema_smuggling_variants_rejected(label: str, payload: dict[str, Any]) -> None:
    assert _is_pure_json_schema_definition(payload, ("schemas", "bench_v3_schema.json")) is False, (
        f"R11-006 allowed {label}"
    )


def test_r11_006_real_schemas_and_repo_audit_pass() -> None:
    schemas = sorted((REPO_ROOT / "schemas").glob("*.json"))
    assert len(schemas) == 10
    for sp in schemas:
        doc = load_json_file_no_floats(sp)
        assert _is_pure_json_schema_definition(doc, ("schemas", sp.name)) is True, sp.name
    ok, errs = audit_public_repo_for_oracle002(REPO_ROOT)
    assert (ok, errs) == (True, ())


# ---------------------------------------------------------------------------
# R11-007 + INFO(2): H=0 unclosed no_ws / non-ASCII / delimiter tags,
# extended homoglyph scripts, and <scot> text 0-FP fix.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "note",
    [
        "<c o t\nsecret",
        "<t h o u g h t\nstep 1: pass",
        "<c\no\nt\nsecret",
        "<c\u10ddt\nsecret",
        "<thought=1\nsecret",
        "<cot[0]\nsecret",
        "<c\u0585t\nsecret",
        "<c\ua4f3t\nsecret",
        "<\u04abt\u0585t",
        "<\u04abo\u0585t\nsecret",
        "<\u0586oo",
        "<c\u043et=1\nsecret",
    ],
)
def test_r11_007_unclosed_spaced_delimited_and_homoglyph_tags_blocked(note: str) -> None:
    assert audit_h0_blinding({"note": note}).passed is False, f"R11-007 missed {note!r}"


@settings(derandomize=True, max_examples=20, deadline=None)
@given(
    ch_o=st.sampled_from(["\u10dd", "\u0585", "\ua4f3", "\ua4f7", "\u2c9f", "\u03bf", "\u043e"]),
    ch_c=st.sampled_from(["\u04ab", "\ua4db", "\u2ca5", "\u03f2", "\u0441"]),
)
def test_r11_007_hypothesis_homoglyph_unclosed_tags_blocked(ch_o: str, ch_c: str) -> None:
    assert audit_h0_blinding({"note": f"<{ch_c}{ch_o}t\nsecret"}).passed is False


def test_r11_007_info2_scot_text_and_benign_controls_pass() -> None:
    for note in (
        "<scot> text",
        "<cotangent> text",
        "<cotangent>ok</cotangent>",
        "<scot>ok</scot>",
        "RF < 1.0 (not thinking)",
    ):
        assert audit_h0_blinding({"note": note}).passed is True, note
    assert audit_h0_blinding({"rationale_valid": True}).passed is True
    assert audit_h0_blinding({"rationale_valid": False}).passed is True
    for fn in ("blind_packet_n24.json", "reviewer_response_template.json"):
        doc = load_json_file_no_floats(REPO_ROOT / "cve_calibration_kit" / fn)
        assert audit_h0_blinding(doc).passed is True, fn


# ---------------------------------------------------------------------------
# R11-008: B3 Unicode Ps/Pe & angle brackets + Sm/So/Po/Sk/Pd compound ops.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "doc",
    [
        "Torque <in lbf>: 120",
        "Torque \u3010in lbf\u3011: 120",
        "Torque \u27e8in lbf\u27e9: 120",
    ],
)
def test_r11_008_angle_and_unicode_brackets_block_bare_tokens(doc: str) -> None:
    assert not verify_extracted_field(doc, doc, 0, len(doc), "120", "lbf", "lbf").valid, doc
    assert not verify_extracted_field(doc, doc, 0, len(doc), "120", "in", "in").valid, doc


@settings(derandomize=True, max_examples=20, deadline=None)
@given(
    pair=st.sampled_from(
        [
            ("<", ">"),
            ("(", ")"),
            ("[", "]"),
            ("{", "}"),
            ("\u3010", "\u3011"),
            ("\u27e8", "\u27e9"),
            ("\uff08", "\uff09"),
            ("\uff3b", "\uff3d"),
            ("\u2983", "\u2984"),
        ]
    )
)
def test_r11_008_hypothesis_ps_pe_brackets_block_bare_tokens(pair: tuple[str, str]) -> None:
    op_b, cl_b = pair
    doc = f"Torque {op_b}in lbf{cl_b}: 120"
    assert not verify_extracted_field(doc, doc, 0, len(doc), "120", "lbf", "lbf").valid
    assert not verify_extracted_field(doc, doc, 0, len(doc), "120", "in", "in").valid


@pytest.mark.parametrize(
    "sep",
    ["\u2299", "\u2797", "\u2e33", "\u25e6", "\u2afd", "\u02d9", "\u2013", "\u2014"],
)
def test_r11_008_unicode_symbol_compound_ops_block_bare_unit(sep: str) -> None:
    doc = f"Torque is 10 N{sep}m."
    assert not verify_extracted_field(doc, doc, 0, len(doc), "10", "N", "N").valid, repr(sep)


def test_r11_008_benign_unit_glyphs_and_controls_preserved() -> None:
    assert "°C" in _normalize_space_and_invisible("100 °C")
    assert "mm²" in _normalize_space_and_invisible("50 mm²")
    for ok_doc, val, unit in (
        ("Load in lbf = 120", "120", "lbf"),
        ("120 N in tension", "120", "N"),
        ("10\uff0e0 N\uff0em", "10.0", "N*m"),
        ("Stress is \u201350 MPa.", "-50", "MPa"),
    ):
        assert verify_extracted_field(ok_doc, ok_doc, 0, len(ok_doc), val, unit, unit).valid, ok_doc
    assert not verify_extracted_field(
        "10\uff0e0 N\uff0em", "10\uff0e0 N\uff0em", 0, 11, "10.0", "N", "N"
    ).valid


# ---------------------------------------------------------------------------
# Self-hygiene: zero floats/complex, compliance notice & zero audit findings.
# ---------------------------------------------------------------------------


def test_eb16_regression_file_zero_float_and_zero_audit_findings() -> None:
    src = Path(__file__).resolve().read_text(encoding="utf-8")
    assert COMPLIANCE_NOTICE in src
    tree = ast.parse(src, filename=Path(__file__).name)
    for node in ast.walk(tree):
        assert not (isinstance(node, ast.Constant) and isinstance(node.value, (float, complex)))
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id not in ("float", "complex")
    assert audit_runner_source_code(src, Path(__file__).name) == []
