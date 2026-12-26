"""SWARM-EXT-EB18 Wave 16 regression suite closing R13-001..R13-007.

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
# R13-001 & R13-002: Unconditional dangerous attrs, bare stdlib module loads,
# sqlite3.Binary / sqlite3.dbapi2, and 2-hop stdlib re-export bridge closure.
# ---------------------------------------------------------------------------


def test_r13_001_002_parity_and_2hop_stdlib_bridge_enumeration() -> None:
    assert ia._MODULE_REEXPORT_BRIDGE_ATTRS == oc._MODULE_REEXPORT_BRIDGE_ATTRS
    assert ia._UNCONDITIONAL_DANGEROUS_ATTRS == oc._UNCONDITIONAL_DANGEROUS_ATTRS
    assert ia._DIRECT_EXEC_MODULES == oc._FORBIDDEN_DYNAMIC_MODULES
    assert "sqlite3.dbapi2" in ia._DIRECT_EXEC_MODULES
    assert "Binary" in ia._ATTRGETTER_DANGEROUS_PARTS
    assert "dbapi2" in ia._ATTRGETTER_DANGEROUS_PARTS
    for req in (
        "socket",
        "ssl",
        "encodings",
        "dbapi2",
        "parse",
        "genericpath",
        "calendar",
        "selectors",
        "select",
        "bltns",
        "nt",
        "posix",
        "shutil",
        "monitoring",
    ):
        assert req in ia._MODULE_REEXPORT_BRIDGE_ATTRS
        assert req in oc._MODULE_REEXPORT_BRIDGE_ATTRS

    probe_code = (
        "import builtins, importlib, json, sys, types\n"
        "gui_skip = {\n"
        "    'antigravity', 'this', 'idlelib', 'tkinter', 'turtle', 'turtledemo',\n"
        "    '__hello__', '__phello__', 'test', 'venv', 'ensurepip', 'pydoc', 'pydoc_data',\n"
        "    'curses', 'readline', 'rlcompleter', 'tty', 'pty', 'termios', 'fcntl',\n"
        "    'grp', 'pwd', 'spwd', 'crypt', 'nis', 'ossaudiodev', 'syslog', 'resource',\n"
        "}\n"
        "found = set()\n"
        "for mn in sorted(sys.stdlib_module_names):\n"
        "    if mn.startswith('_') or mn in gui_skip:\n"
        "        continue\n"
        "    try:\n"
        "        m = importlib.import_module(mn)\n"
        "    except Exception:\n"
        "        continue\n"
        "    for attr, val in list(vars(m).items()):\n"
        "        is_mod = isinstance(val, types.ModuleType)\n"
        "        if is_mod or val is builtins or val is builtins.__dict__:\n"
        "            found.add(attr)\n"
        "            if is_mod:\n"
        "                for attr2, val2 in list(vars(val).items()):\n"
        "                    is_m2 = isinstance(val2, types.ModuleType)\n"
        "                    if is_m2 or val2 is builtins or val2 is builtins.__dict__:\n"
        "                        found.add(attr2)\n"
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
    assert missing_ia == [], f"integrity_auditor missing 2-hop stdlib bridges: {missing_ia}"
    assert missing_oc == [], f"oracle_contract missing 2-hop stdlib bridges: {missing_oc}"


@pytest.mark.parametrize(
    ("name", "snippet"),
    [
        ("list_enum_bltns", "import enum\ndef f():\n    return [enum][0].bltns\n"),
        (
            "list_shutil_nt_system",
            "import shutil\ndef f():\n    return [shutil][0].nt.system('id')\n",
        ),
        ("list_sys_monitoring", "import sys\ndef f():\n    return [sys][0].monitoring\n"),
        (
            "ifexp_enum_bltns",
            "import enum\ndef f(c):\n    return (enum if c else None).bltns\n",
        ),
        ("param_bltns", "def f(m):\n    return m.bltns\n"),
        ("param_nt", "def f(m):\n    return m.nt\n"),
        ("param_posix", "def f(m):\n    return m.posix\n"),
        ("param_shutil", "def f(m):\n    return m.shutil\n"),
        ("param_monitoring", "def f(m):\n    return m.monitoring\n"),
        ("param_vars", "def f(m):\n    return m.vars\n"),
        ("param_globals", "def f(m):\n    return m.globals\n"),
        ("param_locals", "def f(m):\n    return m.locals\n"),
        ("param_getattr", "def f(m):\n    return m.getattr\n"),
        ("param_setattr", "def f(m):\n    return m.setattr\n"),
        ("param_delattr", "def f(m):\n    return m.delattr\n"),
        ("param_breakpoint", "def f(m):\n    return m.breakpoint\n"),
        ("param_memoryview", "def f(m):\n    return m.memoryview\n"),
        ("param_dunder_import", "def f(m):\n    return m.__import__\n"),
        ("param_system_return", "def f(m):\n    return m.system\n"),
        ("param_system_alias", "def f(m):\n    fn = m.system\n    return fn\n"),
        ("param_system_call", "def f(m):\n    return m.system('id')\n"),
        ("bare_enum_list", "import enum\ndef f():\n    return [enum][0]\n"),
        ("bare_shutil_list", "import shutil\ndef f():\n    return [shutil][0]\n"),
        ("bare_sys_list", "import sys\ndef f():\n    return [sys][0]\n"),
        ("bare_json_list", "import json\ndef f():\n    return [json][0]\n"),
        ("bare_enum_call_arg", "import enum\ndef f(g):\n    return g(enum)\n"),
        ("bare_re_alias", "import re\ndef f():\n    r = re\n    return r\n"),
        ("sqlite3_binary_attr", "import sqlite3\ndef f(b):\n    return sqlite3.Binary(b)\n"),
        ("from_sqlite3_binary", "from sqlite3 import Binary\n"),
        ("sqlite3_dbapi2_attr", "import sqlite3\ndef f():\n    return sqlite3.dbapi2\n"),
        ("from_sqlite3_dbapi2", "from sqlite3 import dbapi2\n"),
        ("import_sqlite3_dbapi2", "import sqlite3.dbapi2\n"),
        ("from_sqlite3_star", "from sqlite3 import *\n"),
        ("param_binary_attr", "def f(m):\n    return m.Binary\n"),
        ("param_dbapi2_attr", "def f(m):\n    return m.dbapi2\n"),
        ("locale_encodings_bridge", "import locale\ndef f():\n    return locale.encodings\n"),
        ("ntpath_genericpath_bridge", "import ntpath\ndef f():\n    return ntpath.genericpath\n"),
        (
            "socketserver_selectors_bridge",
            "import socketserver\ndef f():\n    return socketserver.selectors\n",
        ),
        ("selectors_select_bridge", "import selectors\ndef f():\n    return selectors.select\n"),
        ("ftplib_socket_bridge", "import ftplib\ndef f():\n    return ftplib.socket\n"),
        ("ftplib_ssl_bridge", "import ftplib\ndef f():\n    return ftplib.ssl\n"),
        ("imaplib_calendar_bridge", "import imaplib\ndef f():\n    return imaplib.calendar\n"),
        (
            "urllib_parse_no_dotted_import",
            "import urllib\ndef f(s):\n    return urllib.parse.unquote(s)\n",
        ),
        ("bare_os_path", "import os\ndef f():\n    return os.path\n"),
    ],
)
def test_r13_001_002_vectors_blocked_both_scanners(name: str, snippet: str) -> None:
    assert audit_runner_source_code(snippet, "c.py"), f"auditor missed {name}"
    assert _scan_split_flagged(snippet), f"split missed {name}"


def test_r13_001_002_benign_controls_pass_both_scanners() -> None:
    for benign in (
        "import ast\ndef f(s):\n    return ast.parse(s)\n",
        "import datetime\ndef f():\n    return datetime.datetime.now()\n",
        "import urllib.parse\ndef f(s):\n    return urllib.parse.unquote(s)\n",
        "import os\ndef f(p):\n    return os.path.realpath(p)\n",
        "import sys\ndef f():\n    return list(sys.path)\n",
        "from dataclasses import dataclass\n"
        "@dataclass(frozen=True)\n"
        "class Spec:\n    system: str = 'SI'\n"
        "    def label(self) -> str:\n        return f'{self.system}'\n",
    ):
        assert audit_runner_source_code(benign, "c.py") == [], benign
        assert not _scan_split_flagged(benign), benign


# ---------------------------------------------------------------------------
# R13-003: secrets/SystemRandom subclass & container indirection,
# ListComp/GeneratorExp int sequences, module-wide Fraction power gate.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "snippet"),
    [
        (
            "sr_subclass_random",
            "from secrets import SystemRandom\n"
            "class R(SystemRandom):\n    pass\n"
            "def f():\n    return R().random()\n",
        ),
        (
            "sr_qual_subclass_gauss",
            "import secrets\n"
            "class R(secrets.SystemRandom):\n    pass\n"
            "def f():\n    return R().gauss(0, 1)\n",
        ),
        (
            "sr_list_index_random",
            "import secrets\ndef f():\n    return [secrets.SystemRandom()][0].random()\n",
        ),
        (
            "sr_list_index_uniform",
            "import secrets\ndef f():\n    return [secrets.SystemRandom()][0].uniform(0, 1)\n",
        ),
        (
            "listcomp_range_div",
            "def f():\n    xs = [i for i in range(3)]\n    return xs[1] / xs[2]\n",
        ),
        (
            "genexp_range_tuple_div",
            "def f():\n    xs = tuple(i for i in range(3))\n    return xs[1] / xs[2]\n",
        ),
        (
            "listcomp_direct_sub_div",
            "def f():\n    return [i for i in range(3)][1] / [i for i in range(3)][2]\n",
        ),
        (
            "listcomp_int_list_div",
            "def f():\n    xs = [i + 1 for i in [1, 2, 3]]\n    return xs[0] / xs[1]\n",
        ),
        (
            "fraction_helper_binop_pow",
            "from fractions import Fraction\n"
            "def g(a, b):\n    return a ** b\n"
            "def f():\n    return g(Fraction(2, 1), Fraction(1, 2))\n",
        ),
        (
            "fraction_helper_aug_pow",
            "from fractions import Fraction\n"
            "def g(a, b):\n    a **= b\n    return a\n"
            "def f():\n    return g(Fraction(2, 1), Fraction(1, 2))\n",
        ),
    ],
)
def test_r13_003_float_escapes_blocked(name: str, snippet: str) -> None:
    float_hits, _ = scan_source_integrity_split(snippet, filename="candidate.py")
    assert float_hits, f"R13-003 missed {name}"


def test_r13_003_benign_controls_pass() -> None:
    clean = (
        "import secrets\n"
        "from decimal import Decimal\n"
        "from fractions import Fraction\n"
        "def f(e: int):\n"
        "    a = Decimal('2') ** int(e)\n"
        "    b = Fraction(2, 1) ** 2\n"
        "    tok = secrets.token_hex(16)\n"
        "    ri = secrets.SystemRandom().randint(1, 10)\n"
        "    return (a, b, tok, ri)\n"
    )
    float_hits, sut_hits = scan_source_integrity_split(clean, filename="clean.py")
    assert float_hits == []
    assert sut_hits == []


# ---------------------------------------------------------------------------
# R13-004: F06 eigenvalue separators, tail bracket/quote/dot stripping,
# and unconditional [+-]\d{6,} overflow flagging.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("line", "expected_code"),
    [
        ("     EIGENVALUE   E+999999", "FEM_F06_FORTRAN_NUMERIC_OVERFLOW"),
        ("     BUCKLING LOAD FACTOR  -1.5", "FEM_NEGATIVE_BUCKLING_EIGENVALUE"),
        ("     EIGENVALUE IS -1.5", "FEM_NEGATIVE_BUCKLING_EIGENVALUE"),
        ("     EPSILON = 1.0E-12 NOTE +999999", "FEM_F06_FORTRAN_NUMERIC_OVERFLOW"),
        ("     EPSILON = 1.0E-12 [E+999999]", "FEM_F06_FORTRAN_NUMERIC_OVERFLOW"),
        ("     EPSILON = 1.0E-12 {E+999999}", "FEM_F06_FORTRAN_NUMERIC_OVERFLOW"),
        ('     EPSILON = 1.0E-12 "E+999999"', "FEM_F06_FORTRAN_NUMERIC_OVERFLOW"),
        ("     EPSILON = 1.0E-12 .E+999999", "FEM_F06_FORTRAN_NUMERIC_OVERFLOW"),
        ("     MAXRATIO = 1.0 [E+999999]", "FEM_F06_FORTRAN_NUMERIC_OVERFLOW"),
        ("     LAMBDA = 1.5 .D+999999", "FEM_F06_FORTRAN_NUMERIC_OVERFLOW"),
        ("     EIGENVALUE   [E+999999]", "FEM_F06_FORTRAN_NUMERIC_OVERFLOW"),
    ],
)
def test_r13_004_eigenvalue_and_tail_overflow_caught(line: str, expected_code: str) -> None:
    _, findings = audit_f06_stream([line])
    codes = {fd.code for fd in findings}
    assert expected_code in codes, (line, findings)
    assert any(fd.severity == "CRITICAL" for fd in findings)


def test_r13_004_redos_under_50ms_and_clean_f06_fixtures() -> None:
    stress_lines = [
        "     EPSILON = 1.0E-12 " + "NOTE " * 1000 + "[E+999999] " + "NOTE " * 1000,
        "     EPSILON = 1.0E-12 " + "NOTE " * 1000 + "+999999 " + "NOTE " * 1000,
        "     EIGENVALUE = 1.5 " + "NOTE " * 1000 + ".E+999999 " + "NOTE " * 1000,
    ]
    for line in stress_lines:
        t0 = time.perf_counter_ns()
        _, fds = audit_f06_stream([line])
        elapsed_ns = time.perf_counter_ns() - t0
        assert elapsed_ns < 50_000_000, f"Tail scan too slow: {elapsed_ns} ns"
        assert any(fd.code == "FEM_F06_FORTRAN_NUMERIC_OVERFLOW" for fd in fds), fds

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
# R13-005: Schema $id URL-unquote / ASCII-only & regex skeleton hardening.
# ---------------------------------------------------------------------------

_SCHEMA_URI = "https://json-schema.org/draft/2020-12/schema"


def _mk_schema(extra: dict[str, Any] | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {"$schema": _SCHEMA_URI, "type": "object"}
    if extra is not None:
        out.update(extra)
    return out


@pytest.mark.parametrize(
    ("label", "schema_id"),
    [
        ("pct_shd_dash", "https://example.com/SHD%2D01"),
        ("double_pct_shd", "https://example.com/SHD%252D01"),
        ("pct_case_pass", "https://example.com/CASE%5F01%3APASS"),
        ("non_ascii_frac_slash", "https://example.com/foo\u2044bar"),
    ],
)
def test_r13_005_schema_id_url_unquote_and_ascii_enforced(label: str, schema_id: str) -> None:
    payload = _mk_schema({"$id": schema_id})
    assert _is_pure_json_schema_definition(payload, ("schemas", "bench_v3_schema.json")) is False, (
        f"R13-005 allowed $id {label}: {schema_id!r}"
    )


@pytest.mark.parametrize(
    ("label", "pattern"),
    [
        ("verbose_x", r"(?x)S H D - 0 1"),
        ("lookahead", r"SH(?=D)D-01"),
        ("lookbehind", r"SH(?<=H)D-01"),
        ("class_filler_tilde", r"S[H~]D-01"),
        ("empty_alt", r"S(|)HD-01"),
        ("alt_branch_shd", r"SH(?:D|X)-01"),
        ("tilde_sep_shd", r"SHD~01"),
        ("tilde_sep_case_pass", r"CASE~01~PASS"),
    ],
)
def test_r13_005_schema_pattern_constructs_rejected(label: str, pattern: str) -> None:
    payload = _mk_schema({"pattern": pattern})
    assert _is_pure_json_schema_definition(payload, ("schemas", "bench_v3_schema.json")) is False, (
        f"R13-005 allowed pattern {label}: {pattern!r}"
    )


def test_r13_005_all_9_allowlisted_schemas_and_repo_audit_pass() -> None:
    assert len(PUBLIC_SCHEMA_ALLOWLIST) == 9
    for name in sorted(PUBLIC_SCHEMA_ALLOWLIST):
        sp = REPO_ROOT / "schemas" / name
        doc = load_json_file_no_floats(sp)
        assert _is_pure_json_schema_definition(doc, ("schemas", name)) is True, name
    assert audit_public_repo_for_oracle002(REPO_ROOT) == (True, ())


# ---------------------------------------------------------------------------
# R13-006: H=0 Unicode angle brackets, empty <> stripping, IPA & Old Italic.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "note",
    [
        "\u27e8cot\u27e9",
        "\u2039thought\u203a",
        "\u00abcot\u00bb",
        "\u3008cot\u3009",
        "\u300areasoning\u300b",
        "\uff1ccot\uff1e",
        "\ufe64cot\ufe65",
        "<c<>o<>t> secret",
        "<c<<>>o<>t> secret",
        "\u27e8c\u27e8\u27e9o\u27e8\u27e9t\u27e9 secret",
        "<c\u0254t>",
        "<r\u0259asoning>",
        "<scr\u0250tchpad>",
        "<\U00010302\U0001030f\U00010315>",
        "<c\U0001030ft>",
        "\u27e8c\u0254t\u27e9",
        "\u27e8c\U0001030ft\u27e9",
    ],
)
def test_r13_006_angle_brackets_empty_pairs_ipa_and_old_italic_blocked(note: str) -> None:
    assert audit_h0_blinding({"note": note}).passed is False, f"R13-006 missed {note!r}"


@settings(derandomize=True, max_examples=20, deadline=None)
@given(
    pair=st.sampled_from(
        [
            ("\u27e8", "\u27e9"),
            ("\u2039", "\u203a"),
            ("\u00ab", "\u00bb"),
            ("\u3008", "\u3009"),
            ("\u300a", "\u300b"),
            ("\uff1c", "\uff1e"),
            ("\ufe64", "\ufe65"),
        ]
    ),
    ch_o=st.sampled_from(["\u0254", "\u0275", "\U0001030f"]),
)
def test_r13_006_hypothesis_angle_brackets_and_homoglyphs_blocked(
    pair: tuple[str, str], ch_o: str
) -> None:
    op_a, cl_a = pair
    assert audit_h0_blinding({"note": f"{op_a}c{ch_o}t{cl_a} secret"}).passed is False


def test_r13_006_benign_controls_zero_fp() -> None:
    for note in (
        "\u27e8u, v\u27e9",
        "Check: \u03c3_1 < \u03c3_allow for 2024-T3",
        "<scot> text",
        "<cotangent> text",
        "RF < 1.0 (not thinking)",
    ):
        assert audit_h0_blinding({"note": note}).passed is True, note
    for fn in ("blind_packet_n24.json", "reviewer_response_template.json"):
        doc = load_json_file_no_floats(REPO_ROOT / "cve_calibration_kit" / fn)
        assert audit_h0_blinding(doc).passed is True, fn


# ---------------------------------------------------------------------------
# R13-007: B3 backtick/pipe/mixed delimiters, subscript digits, tight |/+
# and spaced dot between unit tokens (without breaking sentence periods).
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "doc",
    [
        "Torque `in lbf`: 120",
        "Torque 'in lbf\u201d: 120",
        "Torque |in lbf|: 120",
        "Torque \u201cin lbf': 120",
    ],
)
def test_r13_007_mixed_delimiters_block_bare_imperial_tokens(doc: str) -> None:
    assert not verify_extracted_field(doc, doc, 0, len(doc), "120", "lbf", "lbf").valid, doc
    assert not verify_extracted_field(doc, doc, 0, len(doc), "120", "in", "in").valid, doc


@settings(derandomize=True, max_examples=20, deadline=None)
@given(
    left_d=st.sampled_from(["`", "|", "'", '"', "\u201c", "\u2018", "("]),
    right_d=st.sampled_from(["`", "|", "'", '"', "\u201d", "\u2019", ")"]),
    unit_pair=st.sampled_from([("in", "lbf"), ("ft", "lbf")]),
)
def test_r13_007_hypothesis_mixed_delimiters(
    left_d: str, right_d: str, unit_pair: tuple[str, str]
) -> None:
    u1, u2 = unit_pair
    doc = f"Torque {left_d}{u1} {u2}{right_d}: 120"
    assert not verify_extracted_field(doc, doc, 0, len(doc), "120", u2, u2).valid, doc
    assert not verify_extracted_field(doc, doc, 0, len(doc), "120", u1, u1).valid, doc


@pytest.mark.parametrize(
    "doc",
    [
        "Torque is 120 N\u2080m.",
        "Torque is 120 N|m.",
        "Torque is 120 N+m.",
        "Torque is 120 N . m.",
    ],
)
def test_r13_007_subscript_pipe_plus_and_spaced_dot_block_bare_units(doc: str) -> None:
    assert not verify_extracted_field(doc, doc, 0, len(doc), "120", "N", "N").valid, doc
    assert not verify_extracted_field(doc, doc, 0, len(doc), "120", "m", "m").valid, doc


def test_r13_007_benign_controls_preserved() -> None:
    assert "\u00b0C" in _normalize_space_and_invisible("100 \u00b0C")
    assert "mm\u00b2" in _normalize_space_and_invisible("50 mm\u00b2")
    for ok_doc, val, unit in (
        ("Force is 120 N. Margin is 1.5", "120", "N"),
        ("Load in lbf = 120", "120", "lbf"),
        ("120 N in tension", "120", "N"),
        ("10\uff0e0 N\uff0em", "10.0", "N*m"),
        ("Torque is 120 N . m.", "120", "N*m"),
    ):
        assert verify_extracted_field(ok_doc, ok_doc, 0, len(ok_doc), val, unit, unit).valid, ok_doc
    assert not verify_extracted_field(
        "10\uff0e0 N\uff0em", "10\uff0e0 N\uff0em", 0, 11, "10.0", "N", "N"
    ).valid


# ---------------------------------------------------------------------------
# Self-hygiene: zero floats/complex, compliance notice & zero audit findings.
# ---------------------------------------------------------------------------


def test_eb18_regression_file_zero_float_and_zero_audit_findings() -> None:
    src = Path(__file__).resolve().read_text(encoding="utf-8")
    assert COMPLIANCE_NOTICE in src
    assert Decimal("1") == Decimal("1")
    float_hits, sut_hits = scan_source_integrity_split(src, filename=Path(__file__).name)
    assert float_hits == []
    assert sut_hits == []
    assert audit_runner_source_code(src, Path(__file__).name) == []
    assert check_tier1_ast_policy("def f(x):\n    return x\n").passed is True
