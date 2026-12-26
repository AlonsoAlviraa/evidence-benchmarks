"""SWARM-EXT-EB17 Wave 15 regression suite closing R12-001..R12-009.

Pure decimal.Decimal (zero Python floats/complex), zero evidence_* SUT imports,
Hypothesis(derandomize=True), strictly offline.

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import json
import subprocess
import sys
import time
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
from evidence_benchmarks.integrity_auditor import audit_runner_source_code
from evidence_benchmarks.oracle_contract import (
    check_tier1_ast_policy,
    scan_source_integrity_split,
)
from evidence_benchmarks.shadow_manifest import (
    PUBLIC_SCHEMA_ALLOWLIST,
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
# R12-001 & R12-002: Complete stdlib re-export bridges, enum safe allowlist,
# dangerous module-chain attrs, and memoryview closure in BOTH scanners.
# ---------------------------------------------------------------------------

_INTROSPECTED_STDLIB_MODULES: tuple[str, ...] = (
    "enum",
    "dataclasses",
    "typing",
    "collections",
    "functools",
    "shutil",
    "tarfile",
    "zipfile",
    "zipapp",
    "sys",
    "logging",
    "inspect",
    "secrets",
    "pathlib",
    "re",
    "json",
    "io",
    "contextlib",
    "warnings",
    "weakref",
)


def test_r12_001_002_parity_and_programmatic_stdlib_reexports() -> None:
    assert ia._MODULE_REEXPORT_BRIDGE_ATTRS == oc._MODULE_REEXPORT_BRIDGE_ATTRS
    assert ia._ALLOWED_ENUM_MEMBERS == oc._ALLOWED_ENUM_MEMBERS
    assert ia._DANGEROUS_MODULE_CHAIN_ATTRS == oc._DANGEROUS_MODULE_CHAIN_ATTRS
    assert "memoryview" in ia._ATTRGETTER_DANGEROUS_PARTS
    assert "memoryview" in ia._FORBIDDEN_REFLECTION_NAMES

    probe_code = (
        "import builtins, importlib, json, types\n"
        f"mods = {list(_INTROSPECTED_STDLIB_MODULES)!r}\n"
        "found = set()\n"
        "for mn in mods:\n"
        "    m = importlib.import_module(mn)\n"
        "    for attr in dir(m):\n"
        "        val = m.__dict__.get(attr)\n"
        "        if (\n"
        "            isinstance(val, types.ModuleType)\n"
        "            or val is builtins\n"
        "            or val is builtins.__dict__\n"
        "        ):\n"
        "            found.add(attr)\n"
        "print(json.dumps(sorted(found)))\n"
    )
    proc = subprocess.run(
        [sys.executable, "-I", "-c", probe_code],
        capture_output=True,
        text=True,
        check=True,
    )
    discovered = set(json.loads(proc.stdout, parse_float=str))
    missing_ia = sorted(discovered - ia._MODULE_REEXPORT_BRIDGE_ATTRS)
    missing_oc = sorted(discovered - oc._MODULE_REEXPORT_BRIDGE_ATTRS)
    assert missing_ia == [], f"integrity_auditor missing stdlib bridges: {missing_ia}"
    assert missing_oc == [], f"oracle_contract missing stdlib bridges: {missing_oc}"


@pytest.mark.parametrize(
    ("name", "snippet"),
    [
        ("enum_bltns", "import enum\ndef f():\n    return enum.bltns\n"),
        ("enum_bltns_alias", "import enum as e\ndef f():\n    return e.bltns\n"),
        ("enum_rebind_bltns", "import enum\ne = enum\ndef f():\n    return e.bltns\n"),
        ("from_enum_bltns", "from enum import bltns\n"),
        ("from_enum_star", "from enum import *\n"),
        ("from_enum_bin", "from enum import bin\n"),
        ("from_enum_mappingproxy", "from enum import MappingProxyType\n"),
        ("enum_getattr_bltns", "import enum\ndef f():\n    return getattr(enum, 'bltns')\n"),
        ("enum_vars", "import enum\ndef f():\n    return vars(enum)\n"),
        ("shutil_nt", "import shutil\ndef f():\n    return shutil.nt\n"),
        ("shutil_posix", "import shutil\ndef f():\n    return shutil.posix\n"),
        ("zipfile_shutil", "import zipfile\ndef f():\n    return zipfile.shutil\n"),
        ("sys_monitoring", "import sys\ndef f():\n    return sys.monitoring\n"),
        ("tarfile_shutil", "import tarfile\ndef f():\n    return tarfile.shutil\n"),
        ("zipapp_zipfile", "import zipapp\ndef f():\n    return zipapp.zipfile\n"),
        ("json_decoder_bridge", "import json\ndef f():\n    return json.decoder\n"),
        ("secrets_base64_bridge", "import secrets\ndef f():\n    return secrets.base64\n"),
        ("pathlib_ntpath_bridge", "import pathlib\ndef f():\n    return pathlib.ntpath\n"),
        ("mod_chain_vars", "import json\ndef f():\n    return json.vars\n"),
        ("mod_chain_globals", "import json\ndef f():\n    return json.globals\n"),
        ("mod_chain_locals", "import json\ndef f():\n    return json.locals\n"),
        ("mod_chain_getattr", "import json\ndef f():\n    return json.getattr\n"),
        ("mod_chain_setattr", "import json\ndef f():\n    return json.setattr\n"),
        ("mod_chain_delattr", "import json\ndef f():\n    return json.delattr\n"),
        ("mod_chain_breakpoint", "import json\ndef f():\n    return json.breakpoint\n"),
        ("mod_chain_memoryview", "import json\ndef f():\n    return json.memoryview\n"),
        ("mod_chain_eval", "import json\ndef f():\n    return json.eval\n"),
        ("mod_chain_exec", "import json\ndef f():\n    return json.exec\n"),
        ("mod_chain_compile", "import json\ndef f():\n    return json.compile\n"),
        ("mod_chain_dunder_import", "import json\ndef f():\n    return json.__import__\n"),
        ("memoryview_call", "def f(b):\n    return memoryview(b)\n"),
        ("memoryview_alias", "def f(b):\n    mv = memoryview\n    return mv(b)\n"),
        ("builtins_memoryview", "import builtins\ndef f(b):\n    return builtins.memoryview(b)\n"),
        ("from_builtins_memoryview", "from builtins import memoryview\n"),
        (
            "getattr_builtins_memoryview",
            "import builtins\ndef f():\n    return getattr(builtins, 'memoryview')\n",
        ),
        (
            "alias_builtins_memoryview",
            "import builtins as b\ndef f():\n    mv = b.memoryview\n    return mv\n",
        ),
        (
            "collections_abc_sys",
            "import collections.abc\ndef f():\n    return collections.abc.sys\n",
        ),
    ],
)
def test_r12_001_002_bridges_enum_and_memoryview_blocked_both_scanners(
    name: str, snippet: str
) -> None:
    assert audit_runner_source_code(snippet, "c.py"), f"auditor missed {name}"
    assert _scan_split_flagged(snippet), f"split missed {name}"


def test_r12_001_002_benign_controls_pass_both_scanners() -> None:
    for benign in (
        "from enum import StrEnum, Enum, IntEnum, auto\nclass E(StrEnum):\n    A = 'a'\n",
        "import re\nPAT = re.compile('a')\n",
        "import array\ndef f():\n    return array.array('i', [1, 2])\n",
        "import time\ndef f():\n    return time.perf_counter_ns()\n",
        "import collections.abc\ndef f(d: collections.abc.Mapping[str, int]):\n    return d\n",
    ):
        assert audit_runner_source_code(benign, "c.py") == [], benign
        assert not _scan_split_flagged(benign), benign


# ---------------------------------------------------------------------------
# R12-003: Fail-closed **name unpacks across ALL 3 AST policies.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "snippet"),
    [
        ("plain_param", "def run(g, d):\n    return g(**d)\n"),
        ("tuple_unpack", "def run(g):\n    d, = [{'eval_str': True}]\n    return g(**d)\n"),
        ("list_unpack", "def run(g):\n    [d] = [{'eval_str': True}]\n    return g(**d)\n"),
        (
            "for_target",
            "def run(g):\n    for d in [{'eval_str': True}]:\n        return g(**d)\n",
        ),
        ("with_target", "def run(g, ctx):\n    with ctx() as d:\n        return g(**d)\n"),
        ("match_binding", "def run(g, x):\n    match x:\n        case d:\n            g(**d)\n"),
        (
            "dunder_setitem",
            "def run(g):\n    d = {}\n    d.__setitem__('eval_str', True)\n    return g(**d)\n",
        ),
        (
            "dict_update",
            "def run(g):\n    d = {}\n    d.update({'eval_str': True})\n    return g(**d)\n",
        ),
        (
            "dict_setdefault",
            "def run(g):\n    d = {}\n    d.setdefault('eval_str', True)\n    return g(**d)\n",
        ),
        (
            "subscript_eval_str_true",
            "def run(g):\n    d = {}\n    d['eval_str'] = True\n    return g(**d)\n",
        ),
        (
            "subscript_dyn_key",
            "def run(g, k):\n    d = {}\n    d[k] = True\n    return g(**d)\n",
        ),
        (
            "mutating_helper",
            "def run(g, mutate):\n    d = {}\n    mutate(d)\n    return g(**d)\n",
        ),
        (
            "mutated_kwarg_param",
            "def run(g, **kw):\n    kw['eval_str'] = True\n    return g(**kw)\n",
        ),
        (
            "alias_then_mutate",
            "def run(g):\n    d = {'a': 1}\n    e = d\n"
            "    e['eval_str'] = True\n    return g(**d)\n",
        ),
        (
            "closure_capture",
            "def run(g):\n    d = {'a': 1}\n    def inner():\n        return d\n"
            "    inner()\n    return g(**d)\n",
        ),
        (
            "dict_shadowed",
            "def run(g, dict):\n    d = dict(eval_str=True)\n    return g(**d)\n",
        ),
    ],
)
def test_r12_003_unsafe_name_kwargs_blocked_all_three(name: str, snippet: str) -> None:
    assert audit_runner_source_code(snippet, "c.py"), f"auditor missed {name}"
    assert _scan_split_flagged(snippet), f"split missed {name}"
    assert check_tier1_ast_policy(snippet).passed is False, f"tier1 missed {name}"


def test_r12_003_benign_kwargs_controls_pass_all_three() -> None:
    for benign in (
        "def f(fn, **kwargs):\n    return fn(**kwargs)\n",
        "def f(fn, x):\n    kw = {'a': 1}\n    return fn(x, **kw)\n",
        "def f(fn, x):\n    return fn(x, **{'eval_str': False})\n",
    ):
        assert audit_runner_source_code(benign, "c.py") == [], benign
        assert not _scan_split_flagged(benign), benign
        assert check_tier1_ast_policy(benign).passed is True, benign


# ---------------------------------------------------------------------------
# R12-008: Enhanced int/Fraction tracking and secrets.SystemRandom floats.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "snippet"),
    [
        ("int_call_div", "def f():\n    return int('1') / int('2')\n"),
        ("int_ann_div", "def f(x: int, y: int):\n    return x / y\n"),
        (
            "multi_assign_int_div",
            "def f():\n    x = 1\n    x = 1\n    y = 2\n    y = 2\n    return x / y\n",
        ),
        ("list_sub_aug_div", "def f():\n    a = [1]\n    a[0] /= [2][0]\n    return a\n"),
        ("list_tuple_sub_div", "def f():\n    a = [1]\n    return a[0] / (2,)[0]\n"),
        (
            "aug_pow_int_call_exp",
            "def f():\n    y = 2\n    e = int('-1')\n    y **= e\n    return y\n",
        ),
        ("aug_pow_ann_int_exp", "def f(e: int):\n    y = 2\n    y **= e\n    return y\n"),
        ("binop_pow_ann_int_exp", "def f(e: int):\n    return 2 ** e\n"),
        (
            "secrets_sr_random",
            "import secrets\ndef f():\n    return secrets.SystemRandom().random()\n",
        ),
        (
            "secrets_sr_uniform",
            "import secrets\ndef f():\n    return secrets.SystemRandom().uniform(0, 1)\n",
        ),
        (
            "secrets_sr_gauss",
            "from secrets import SystemRandom\n"
            "def f():\n    r = SystemRandom()\n    return r.gauss(0, 1)\n",
        ),
        (
            "secrets_sr_normalvariate",
            "from secrets import SystemRandom\n"
            "def f():\n    return SystemRandom().normalvariate(0, 1)\n",
        ),
        (
            "fraction_list_pow",
            "from fractions import Fraction\n"
            "def f():\n    a = [Fraction(2, 1)]\n    return a[0] ** a[0]\n",
        ),
        (
            "fraction_list_aug_pow",
            "from fractions import Fraction\n"
            "def f():\n    a = [Fraction(2, 1)]\n    a[0] **= a[0]\n    return a\n",
        ),
        (
            "fraction_unpack_pow",
            "from fractions import Fraction\n"
            "def f():\n    f_val, = [Fraction(2, 1)]\n    return f_val ** f_val\n",
        ),
    ],
)
def test_r12_008_int_fraction_and_systemrandom_blocked(name: str, snippet: str) -> None:
    float_hits, _ = scan_source_integrity_split(snippet, filename="candidate.py")
    assert float_hits, f"R12-008 missed {name}"


def test_r12_008_benign_controls() -> None:
    clean = (
        "import secrets\n"
        "from decimal import Decimal\n"
        "from fractions import Fraction\n"
        "def f(e: int):\n"
        "    a = Decimal('1') / 2\n"
        "    b = Decimal('2') ** int(e)\n"
        "    q = Fraction(2, 1) ** 2\n"
        "    tok = secrets.token_hex(16)\n"
        "    ri = secrets.SystemRandom().randint(1, 10)\n"
        "    return (a, b, q, tok, ri)\n"
    )
    float_hits, sut_hits = scan_source_integrity_split(clean, filename="clean.py")
    assert float_hits == []
    assert sut_hits == []


# ---------------------------------------------------------------------------
# R12-004: F06 finditer same-line metrics, full O(N) tail scan, EeDd lookahead.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("line", "check_code"),
    [
        ("     EPSILON = 1.0E-12  EPSILON = 1.0E-02", "FEM_EPSILON_EXCEEDED"),
        ("     MAXRATIO = 1.0E+02  MAXRATIO = 1.0E+09", "FEM_MAXRATIO_EXCEEDED"),
        ("     LAMBDA = 1.5  LAMBDA = -0.25", "FEM_NEGATIVE_BUCKLING_EIGENVALUE"),
        ("     SIGMA_X = 100.0, SIGMA_Y = 1.#QNAN", "FEM_F06_NONFINITE_METRIC"),
        ("     EPSILON = 0.0 + 999999", "FEM_F06_FORTRAN_NUMERIC_OVERFLOW"),
        ("     EPSILON = 0.0, E999999", "FEM_F06_FORTRAN_NUMERIC_OVERFLOW"),
        ("     MAXRATIO = 1.0 ; E999999", "FEM_F06_FORTRAN_NUMERIC_OVERFLOW"),
        ("     EPSILON = 0.0, +999999", "FEM_F06_FORTRAN_NUMERIC_OVERFLOW"),
        ("     EPSILON   E+999999", "FEM_F06_FORTRAN_NUMERIC_OVERFLOW"),
        ("     MAXRATIO  E+999999", "FEM_F06_FORTRAN_NUMERIC_OVERFLOW"),
    ],
)
def test_r12_004_same_line_and_detached_tail_caught(line: str, check_code: str) -> None:
    _, findings = audit_f06_stream([line])
    codes = {fd.code for fd in findings}
    assert check_code in codes, (line, findings)
    assert any(fd.severity == "CRITICAL" for fd in findings)


def test_r12_004_middle_token_2000_line_under_50ms_and_uim5293_header_clean() -> None:
    line = "     EPSILON = 1.0E-12 " + "NOTE " * 1000 + "E+999999 " + "NOTE " * 1000
    t0 = time.perf_counter_ns()
    _, fds = audit_f06_stream([line])
    elapsed_ns = time.perf_counter_ns() - t0
    assert elapsed_ns < 50_000_000, f"Tail scan too slow: {elapsed_ns} ns"
    assert any(fd.severity == "CRITICAL" for fd in fds)

    _, hdr_fds = audit_f06_stream(
        [
            " *** USER INFORMATION MESSAGE 5293 (SSG3)",
            "     LOAD SEQ. NO.  EPSILON  EXTERNAL WORK",
            "     1  1.25E-14  3.45E+02",
        ]
    )
    assert hdr_fds == [], hdr_fds

    for rel_path in (
        "datasets/b5_fem_decks/clean_01_si_benign_uim/clean_01_si_benign_uim.f06",
        "datasets/b5_fem_decks/clean_02_imperial_benign_uim/clean_02_imperial_benign_uim.f06",
        "datasets/b5_fem_decks/nafems_le1/nafems_le1.f06",
        "datasets/b5_fem_decks/sp8007_buckling/sp8007_buckling.f06",
    ):
        lines = (REPO_ROOT / rel_path).read_text(encoding="utf-8").splitlines()
        _, clean_fds = audit_f06_stream(lines)
        assert clean_fds == [], (rel_path, clean_fds)


# ---------------------------------------------------------------------------
# R12-005: Schema octal decoding, regex skeleton, expanded separators.
# ---------------------------------------------------------------------------

_SCHEMA_URI = "https://json-schema.org/draft/2020-12/schema"


def _mk_schema(extra: dict[str, Any] | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {"$schema": _SCHEMA_URI, "type": "object"}
    if extra is not None:
        out.update(extra)
    return out


@pytest.mark.parametrize(
    ("label", "pattern"),
    [
        ("oct_shd", r"SH\104\05501"),
        ("comment_shd", r"SH(?#note)D-01"),
        ("noncap_group", r"(?:SH)(?:D)-01"),
        ("named_group", r"(?P<x>SHD)-01"),
        ("dup_class", r"SH[DD]-01"),
        ("self_range_class", r"SH[D-D]-01"),
        ("quant_brace_one", r"SHD{1}-01"),
        ("quant_repeat_pass", r"CASE01PAS{2}"),
        ("quant_star_plus_q", r"S*H+D?-01"),
        ("anchors_ws_dot", r"^\bS\sH\sD.01$"),
        ("dot_sep_shd", r"SHD.01"),
        ("colon_sep_shd", r"SHD:01"),
        ("slash_sep_shd", r"SHD/01"),
        ("case_dot_pass", r"CASE.01.PASS"),
        ("shd_dot_pass_json", r"SHD.01.PASS.json"),
    ],
)
def test_r12_005_schema_octal_skeleton_and_separators_rejected(label: str, pattern: str) -> None:
    payload = _mk_schema({"pattern": pattern})
    assert _is_pure_json_schema_definition(payload, ("schemas", "bench_v3_schema.json")) is False, (
        f"R12-005 allowed {label}: {pattern!r}"
    )


def test_r12_005_all_9_real_schemas_and_repo_audit_pass() -> None:
    assert len(PUBLIC_SCHEMA_ALLOWLIST) == 9
    for name in sorted(PUBLIC_SCHEMA_ALLOWLIST):
        sp = REPO_ROOT / "schemas" / name
        assert sp.is_file(), name
        doc = load_json_file_no_floats(sp)
        assert _is_pure_json_schema_definition(doc, ("schemas", name)) is True, name
    assert audit_public_repo_for_oracle002(REPO_ROOT) == (True, ())


# ---------------------------------------------------------------------------
# R12-006 & R12-009: H=0 separator/enclosed/confusable tag folding + 0 FP.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "note",
    [
        "<c/o/t>",
        "<t/h/o/u/g/h/t>",
        "<c+o+t\nsecret",
        "<c,o,t\nsecret",
        "<t=h=o=u=g=h=t\nsecret",
        "<c\u00b7o\u00b7t\nsecret",
        "<c=\U0001042ct\nsecret",
        "<\U0001f152\U0001f15e\U0001f163>",
        "<\u03c2ot>",
        "<\u03c2cratchpad>",
        "<c\U00010499t\nsecret",
        "<c\u2d54t\nsecret",
        "<\u157cidden_thought>",
        "<c\u2c41t>",
        "<c\U000104ebt>",
        "<c\U0001e92et>",
        "<c\U000118c9t>",
    ],
)
def test_r12_006_obfuscated_tag_headers_and_scripts_blocked(note: str) -> None:
    assert audit_h0_blinding({"note": note}).passed is False, f"R12-006 missed {note!r}"


@settings(derandomize=True, max_examples=20, deadline=None)
@given(
    sep=st.sampled_from(["/", "+", ",", ";", "=", "\u00b7", "-", "_", ".", " "]),
    ch_o=st.sampled_from(
        ["\U0001042c", "\U00010499", "\u2d54", "\u2c41", "\U000104eb", "\U0001e92e", "\U000118c9"]
    ),
)
def test_r12_006_hypothesis_delimited_and_script_tags_blocked(sep: str, ch_o: str) -> None:
    assert audit_h0_blinding({"note": f"<c{sep}{ch_o}{sep}t\nsecret"}).passed is False


def test_r12_009_benign_math_inequality_and_h0_controls_pass() -> None:
    assert audit_h0_blinding({"text": "Check: \u03c3_1 < \u03c3_allow for 2024-T3"}).passed is True
    for note in (
        "<scot> text",
        "<scot>",
        "<cotangent>",
        "<cotangent> text",
        "RF < 1.0 (not thinking)",
    ):
        assert audit_h0_blinding({"note": note}).passed is True, note
    assert audit_h0_blinding({"rationale_valid": True}).passed is True
    for fn in ("blind_packet_n24.json", "reviewer_response_template.json"):
        doc = load_json_file_no_floats(REPO_ROOT / "cve_calibration_kit" / fn)
        assert audit_h0_blinding(doc).passed is True, fn


# ---------------------------------------------------------------------------
# R12-007: B3 Pi/Pf quotes, double angles, ASCII quotes, Pc/Lm/subscripts,
# ASCII backslash/tilde, and contiguous compound operator runs.
# ---------------------------------------------------------------------------


@settings(derandomize=True, max_examples=20, deadline=None)
@given(
    pair=st.sampled_from(
        [
            ("\u00ab", "\u00bb"),
            ("\u2039", "\u203a"),
            ("\u2018", "\u2019"),
            ("\u201c", "\u201d"),
            ("\u226a", "\u226b"),
            ('"', '"'),
            ("'", "'"),
        ]
    ),
    unit_pair=st.sampled_from([("in", "lbf"), ("ft", "lbf")]),
)
def test_r12_007_hypothesis_quotes_block_bare_imperial_tokens(
    pair: tuple[str, str], unit_pair: tuple[str, str]
) -> None:
    op_q, cl_q = pair
    u1, u2 = unit_pair
    doc = f"Torque {op_q}{u1} {u2}{cl_q}: 120"
    assert not verify_extracted_field(doc, doc, 0, len(doc), "120", u2, u2).valid, doc
    assert not verify_extracted_field(doc, doc, 0, len(doc), "120", u1, u1).valid, doc


@pytest.mark.parametrize(
    "sep",
    ["\u203f", "\u02e3", "\u208b", "\u2093", "\\", "~", "\u2299\u2299", "\u2299-"],
)
def test_r12_007_expanded_ops_and_contiguous_runs_block_bare_unit(sep: str) -> None:
    doc = f"Torque is 120 N{sep}m."
    assert not verify_extracted_field(doc, doc, 0, len(doc), "120", "N", "N").valid, repr(sep)


def test_r12_007_benign_controls_preserved() -> None:
    assert "\u00b0C" in _normalize_space_and_invisible("100 \u00b0C")
    assert "mm\u00b2" in _normalize_space_and_invisible("50 mm\u00b2")
    for ok_doc, val, unit in (
        ("Load in lbf = 120", "120", "lbf"),
        ("120 N in tension", "120", "N"),
        ("10\uff0e0 N\uff0em", "10.0", "N*m"),
    ):
        assert verify_extracted_field(ok_doc, ok_doc, 0, len(ok_doc), val, unit, unit).valid, ok_doc
    assert not verify_extracted_field(
        "10\uff0e0 N\uff0em", "10\uff0e0 N\uff0em", 0, 11, "10.0", "N", "N"
    ).valid


# ---------------------------------------------------------------------------
# Self-hygiene: zero floats/complex, compliance notice & zero audit findings.
# ---------------------------------------------------------------------------


def test_eb17_regression_file_zero_float_and_zero_audit_findings() -> None:
    src = Path(__file__).resolve().read_text(encoding="utf-8")
    assert COMPLIANCE_NOTICE in src
    assert Decimal("1") == Decimal("1")
    float_hits, sut_hits = scan_source_integrity_split(src, filename=Path(__file__).name)
    assert float_hits == []
    assert sut_hits == []
    assert audit_runner_source_code(src, Path(__file__).name) == []
