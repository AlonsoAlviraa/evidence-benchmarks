"""SWARM-EXT-EB20 Wave 18 regression suite closing R15-001..R15-007.

Pure decimal.Decimal (zero Python floats/complex), zero evidence_* SUT imports,
Hypothesis(derandomize=True, deadline=None), strictly offline.

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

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
# R15-001: Wildcard/relative ImportFrom, stdlib module re-export classification,
# dangerous stdlib packages, and expanded _UNCONDITIONAL_DANGEROUS_ATTRS.
# ---------------------------------------------------------------------------


def test_r15_001_parity_and_dangerous_attrs() -> None:
    assert ia._UNCONDITIONAL_DANGEROUS_ATTRS == oc._UNCONDITIONAL_DANGEROUS_ATTRS
    assert ia._STDLIB_SUBMODULES == oc._STDLIB_SUBMODULES
    assert ia._ALLOWLISTED_STDLIB_IMPORTFROM_MODULES == oc._ALLOWLISTED_STDLIB_IMPORTFROM_MODULES
    assert ia._FORBIDDEN_STDLIB_IMPORTFROM_PREFIXES == oc._FORBIDDEN_STDLIB_IMPORTFROM_PREFIXES
    for attr in (
        "io",
        "socket",
        "struct",
        "math",
        "codecs",
        "HTTPConnection",
        "HTTPSConnection",
        "urlopen",
    ):
        assert attr in ia._UNCONDITIONAL_DANGEROUS_ATTRS
        assert attr in oc._UNCONDITIONAL_DANGEROUS_ATTRS


@pytest.mark.parametrize(
    ("name", "snippet"),
    [
        ("poc_os_star", "from os import *\ndef f():\n    return system\n"),
        (
            "poc_logging_handlers_star",
            "from logging.handlers import *\n"
            "def f():\n    return struct.unpack('d', b'\\x00\\x00\\x00\\x00\\x00\\x00\\xf0?')[0]\n",
        ),
        (
            "poc_idlelib_rpc",
            "from idlelib import rpc\ndef g(m):\n    return m.socket.socket\ng([rpc][0])\n",
        ),
        (
            "poc_urllib_request_http",
            "from urllib.request import http\n"
            "def g(m):\n    return m.client.HTTPConnection\ng([http][0])\n",
        ),
        ("rel_import_dot", "from . import helper\n"),
        ("rel_import_dotdot", "from ..os import path\n"),
        ("star_import_decimal", "from decimal import *\n"),
        ("import_turtledemo", "from turtledemo import clock\n"),
        ("import_pyrepl", "from _pyrepl import readline\n"),
        ("import_ensurepip", "from ensurepip import bootstrap\n"),
        ("import_http_client", "from http.client import HTTPConnection\n"),
        ("import_logging_handlers", "from logging.handlers import RotatingFileHandler\n"),
        ("param_io", "def f(m):\n    return m.io\n"),
        ("param_socket", "def f(m):\n    return m.socket\n"),
        ("param_struct", "def f(m):\n    return m.struct\n"),
        ("param_math", "def f(m):\n    return m.math\n"),
        ("param_codecs", "def f(m):\n    return m.codecs\n"),
        ("param_http_conn", "def f(m):\n    return m.HTTPConnection\n"),
        ("param_https_conn", "def f(m):\n    return m.HTTPSConnection\n"),
        ("param_urlopen", "def f(m):\n    return m.urlopen\n"),
        ("urlopen_outside_live_audit", "import urllib.request\nurllib.request.urlopen('x')\n"),
    ],
)
def test_r15_001_pocs_and_vectors_blocked_both_scanners(name: str, snippet: str) -> None:
    assert audit_runner_source_code(snippet, "c.py"), f"integrity_auditor missed {name}"
    assert _scan_split_flagged(snippet), f"oracle_contract missed {name}"


def test_r15_001_benign_controls_pass_both_scanners() -> None:
    for benign in (
        "from datetime import datetime\ndef f():\n    return datetime.now()\n",
        "from logging import handlers\ndef f():\n    return handlers.RotatingFileHandler\n",
        "from decimal import Decimal\ndef f():\n    return Decimal('1')\n",
        "import urllib.parse\ndef f(s):\n    return urllib.parse.unquote(s)\n",
    ):
        assert audit_runner_source_code(benign, "c.py") == [], benign
        assert not _scan_split_flagged(benign), benign


# ---------------------------------------------------------------------------
# R15-007: Tightened self.system (@dataclass(frozen=True) + undecorated
# instance method) and monkeypatch.setattr (uncallable from module).
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "snippet"),
    [
        (
            "system_staticmethod",
            "from dataclasses import dataclass\n@dataclass(frozen=True)\nclass S:\n"
            "    system: str = 'SI'\n    @staticmethod\n"
            "    def lbl(self):\n        return f'{self.system}'\n",
        ),
        (
            "system_classmethod",
            "from dataclasses import dataclass\n@dataclass(frozen=True)\nclass S:\n"
            "    system: str = 'SI'\n    @classmethod\n"
            "    def lbl(self):\n        return f'{self.system}'\n",
        ),
        (
            "system_stacked_decorator",
            "def wrap(c):\n    return c\n"
            "from dataclasses import dataclass\n@wrap\n@dataclass(frozen=True)\nclass S:\n"
            "    system: str = 'SI'\n"
            "    def lbl(self):\n        return f'{self.system}'\n",
        ),
        (
            "system_non_frozen_dataclass",
            "from dataclasses import dataclass\n@dataclass\nclass S:\n"
            "    system: str = 'SI'\n"
            "    def lbl(self):\n        return f'{self.system}'\n",
        ),
        (
            "system_custom_method_decorator",
            "def dec(fn):\n    return fn\n"
            "from dataclasses import dataclass\n@dataclass(frozen=True)\nclass S:\n"
            "    system: str = 'SI'\n    @dec\n"
            "    def lbl(self):\n        return f'{self.system}'\n",
        ),
    ],
)
def test_r15_007_system_exemptions_tightened_both_scanners(name: str, snippet: str) -> None:
    assert audit_runner_source_code(snippet, "c.py"), f"integrity_auditor missed {name}"
    assert _scan_split_flagged(snippet), f"oracle_contract missed {name}"


@pytest.mark.parametrize(
    ("name", "snippet"),
    [
        (
            "mp_direct_call_in_module",
            "import pytest\n"
            "def test_x(monkeypatch: pytest.MonkeyPatch):\n"
            "    monkeypatch.setattr('a', 'b', 1)\n"
            "test_x(object())\n",
        ),
        (
            "mp_aliased_ref_in_module",
            "import pytest\n"
            "def test_x(monkeypatch: pytest.MonkeyPatch):\n"
            "    monkeypatch.setattr('a', 'b', 1)\n"
            "fn = test_x\n",
        ),
    ],
)
def test_r15_007_monkeypatch_callable_from_module_blocked(name: str, snippet: str) -> None:
    assert audit_runner_source_code(snippet, "tests/test_sample.py"), name


def test_r15_007_benign_controls_pass() -> None:
    dc_ok = (
        "from dataclasses import dataclass\n"
        "@dataclass(frozen=True)\n"
        "class Spec:\n"
        "    system: str = 'SI'\n"
        "    def label(self) -> str:\n"
        "        return f'{self.system}'\n"
    )
    assert audit_runner_source_code(dc_ok, "c.py") == []
    assert not _scan_split_flagged(dc_ok)
    mp_ok = (
        "import pytest\n"
        "import socket\n"
        "def test_ok(monkeypatch: pytest.MonkeyPatch):\n"
        "    monkeypatch.setattr(socket, 'socket', lambda: None)\n"
    )
    assert audit_runner_source_code(mp_ok, "tests/test_sample.py") == []


# ---------------------------------------------------------------------------
# R15-002: Sound Decimal provenance (no AnnAssign trust, kill-on-reassignment,
# class-scoped dec_attrs, receiver-proven parent/parents, fail-closed Pow,
# .timestamp, float-returning time.*, and json.loads/load without parse_float=).
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "snippet"),
    [
        (
            "ann_int_div",
            "from decimal import Decimal\ndef f():\n    x: Decimal = 1\n    return x / 2\n",
        ),
        (
            "ann_bare_div",
            "from decimal import Decimal\ndef f():\n    x: Decimal\n    return x / 2\n",
        ),
        (
            "reassign_int_div",
            "from decimal import Decimal\n"
            "def f():\n    x = Decimal('1')\n    x = 1\n    return x / 2\n",
        ),
        (
            "reassign_int_augdiv",
            "from decimal import Decimal\n"
            "def f():\n    x = Decimal('1')\n    x = 1\n    x /= 2\n    return x\n",
        ),
        (
            "reassign_for_div",
            "from decimal import Decimal\n"
            "def f():\n    x = Decimal('1')\n"
            "    for x in [1, 2]:\n        pass\n    return x / 2\n",
        ),
        (
            "reassign_with_div",
            "from decimal import Decimal\n"
            "def f(ctx):\n    x = Decimal('1')\n"
            "    with ctx() as x:\n        pass\n    return x / 2\n",
        ),
        (
            "reassign_except_div",
            "from decimal import Decimal\n"
            "def f():\n    x = Decimal('1')\n"
            "    try:\n        pass\n    except Exception as x:\n        pass\n"
            "    return x / 2\n",
        ),
        (
            "reassign_matchas_div",
            "from decimal import Decimal\n"
            "def f(y):\n    x = Decimal('1')\n"
            "    match y:\n        case x:\n            return x / 2\n",
        ),
        (
            "reassign_namedexpr_div",
            "from decimal import Decimal\n"
            "def f():\n    x = Decimal('1')\n    if (x := 1):\n        return x / 2\n",
        ),
        (
            "global_dec_attr_poison",
            "from decimal import Decimal\n"
            "class D:\n    real: Decimal\ndef f():\n    return (1).real / 2\n",
        ),
        (
            "class_bad_default_dec_attr",
            "from decimal import Decimal\n"
            "class D:\n    real: Decimal = 1\ndef f():\n    return D().real / 2\n",
        ),
        (
            "global_parent_poison",
            "class Box:\n    parent = 1\ndef f():\n    return Box.parent / 2\n",
        ),
        (
            "ann_pow_neg_aug",
            "from decimal import Decimal\n"
            "def f():\n    x: Decimal = 2\n    x **= -1\n    return x\n",
        ),
        (
            "ann_pow_neg",
            "from decimal import Decimal\ndef f():\n    x: Decimal = 2\n    return x ** -1\n",
        ),
        ("unproven_pow_params", "def h(a, b):\n    return a ** b\n"),
        (
            "reassigned_pow_neg_aug",
            "from decimal import Decimal\n"
            "def f():\n    x = Decimal('2')\n    x = 2\n    x **= -1\n    return x\n",
        ),
        ("timestamp_attr", "def f(dt):\n    return dt.timestamp\n"),
        ("timestamp_call", "def f(dt):\n    return dt.timestamp()\n"),
        (
            "timestamp_methodcaller",
            "from operator import methodcaller\n"
            "def f(dt):\n    return methodcaller('timestamp')(dt)\n",
        ),
        ("time_time", "import time\ndef f():\n    return time.time()\n"),
        ("time_monotonic", "import time\ndef f():\n    return time.monotonic()\n"),
        ("time_perf_counter", "import time\ndef f():\n    return time.perf_counter()\n"),
        ("time_process_time", "import time\ndef f():\n    return time.process_time()\n"),
        ("time_thread_time", "import time\ndef f():\n    return time.thread_time()\n"),
        ("time_mktime", "import time\ndef f(t):\n    return time.mktime(t)\n"),
        ("from_time_monotonic", "from time import monotonic\ndef f():\n    return monotonic()\n"),
        ("time_getattr", "import time\ndef f():\n    return getattr(time, 'perf_counter')()\n"),
        ("json_loads_no_pf", "import json\ndef f(s):\n    return json.loads(s)\n"),
        ("json_load_no_pf", "import json\ndef f(fh):\n    return json.load(fh)\n"),
        (
            "json_loads_pf_none",
            "import json\ndef f(s):\n    return json.loads(s, parse_float=None)\n",
        ),
        ("json_decoder_no_pf", "import json\ndef f():\n    return json.JSONDecoder()\n"),
        ("from_json_loads_no_pf", "from json import loads\ndef f(s):\n    return loads(s)\n"),
        ("json_loads_bare_alias", "import json\ndef f():\n    return json.loads\n"),
    ],
)
def test_r15_002_float_escapes_blocked(name: str, snippet: str) -> None:
    float_hits, _ = scan_source_integrity_split(snippet, filename="candidate.py")
    assert float_hits, f"R15-002 missed {name}"


def test_r15_002_benign_controls_pass() -> None:
    clean = (
        "import json\n"
        "import time\n"
        "from decimal import Decimal\n"
        "from pathlib import Path\n"
        "def f(s: str, p: Path, e: int):\n"
        "    x: Decimal | None = None\n"
        "    x = Decimal('2')\n"
        "    y = x / 2\n"
        "    z = Decimal('2') ** int(e)\n"
        "    t0 = time.perf_counter_ns()\n"
        "    d = json.loads(s, parse_float=Decimal)\n"
        "    out = p.parent / 'sub'\n"
        "    return (y, z, t0, d, out)\n"
    )
    float_hits, sut_hits = scan_source_integrity_split(clean, filename="clean.py")
    assert float_hits == []
    assert sut_hits == []


# ---------------------------------------------------------------------------
# R15-003: F06 ReDoS (<10 ms, target <5 ms) and all 9 inline/wrapped/tail PoCs.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "line"),
    [
        ("stars_eps", "**** " + "EPSILON " * 5000),
        ("vm_open", "VON_MISES (" * 2000),
        ("nan_eig", "NAN " + "EIGENVALUE " * 5000),
        ("eig_spaces", "     EIGENVALUE" + " " * 20000 + "X"),
    ],
)
def test_r15_003_redos_strictly_under_10ms(name: str, line: str) -> None:
    audit_f06_stream(["     EIGENVALUE = 1.5"])
    samples: list[Decimal] = []
    for _ in range(3):
        t0 = time.perf_counter_ns()
        audit_f06_stream([line])
        samples.append(Decimal(time.perf_counter_ns() - t0) / Decimal("1000000"))
    samples.sort()
    median_ms = samples[1]
    assert median_ms < Decimal("10"), (
        f"R15-003 ReDoS {name} median took {median_ms} ms (samples={samples})"
    )


@pytest.mark.parametrize(
    "line",
    [
        "     EIGENVALUE (NaN)",
        "     EPSILON [Inf]",
        '     EPSILON "NaN"',
        "     MAXRATIO (Inf)",
        "     EIGENVALUE ~E+999999~",
        "     EIGENVALUE ~-1.5~",
        "     EPSILON = 1.0E-12 ~E+99999~",
        "     EPSILON = 1.0E-12 foo(+ 999999)",
        "     VON_MISES 100.0E+999999",
    ],
)
def test_r15_003_inline_wrapped_tail_pocs_caught(line: str) -> None:
    _, findings = audit_f06_stream([line])
    assert any(fd.severity == "CRITICAL" for fd in findings), (line, findings)


@settings(derandomize=True, max_examples=20, deadline=None)
@given(
    left_w=st.sampled_from(["(", "[", '"', "~", "`", "<", "|"]),
    right_w=st.sampled_from([")", "]", '"', "~", "`", ">", "|"]),
    tok=st.sampled_from(["NaN", "Inf", "Infinity", "IND", "E+999999", "-1.5"]),
)
def test_r15_003_hypothesis_wrapped_metrics_flagged(left_w: str, right_w: str, tok: str) -> None:
    line = f"     EIGENVALUE {left_w}{tok}{right_w}"
    _, findings = audit_f06_stream([line])
    assert any(fd.severity == "CRITICAL" for fd in findings), line


def test_r15_003_benign_f06_banners_zero_fp() -> None:
    benign = [
        "     USER INFORMATION MESSAGE 5293 (SSG3)",
        "     INDICATOR STATUS: FINAL INDEX CHECK COMPLETE",
        "     EIGENVALUE = 1.500000E+00",
        "     EPSILON = 1.250000E-14",
        "     MAXRATIO = 1.020000E+02",
        "     VON_MISES (ELM 101) = 245.5",
    ]
    _, findings = audit_f06_stream(benign)
    assert findings == [], findings


# ---------------------------------------------------------------------------
# R15-004: Zero-padded quantifiers, named/numbered backrefs, caret classes,
# and independent per-group optional/star expansion.
# ---------------------------------------------------------------------------

_SCHEMA_URI = "https://json-schema.org/draft/2020-12/schema"


def _mk_schema(pattern: str) -> dict[str, Any]:
    return {"$schema": _SCHEMA_URI, "type": "object", "pattern": pattern}


@pytest.mark.parametrize(
    "pattern",
    [
        r"S[^A-G]D-01",
        r"S[HX^]D-01",
        r"SX{00}HD-01",
        r"SX{00,1}HD-01",
        r"S(?:XY)?(?:H)?D-01",
        r"S(?:X)*H*D-01",
        r"(?P<a>D)SH(?P=a)-01",
        r"(?P<a>H)foo_S(?P=a)D-01",
        r"(?<a>H)foo_S\k<a>D-01",
        r"C[AX^]SE_01_PASS",
        r"C[^B-Z]SE_01_PASS",
        r"C(?:XX)?(?:A)?SE_01_PASS",
    ],
)
def test_r15_004_all_12_pocs_rejected(pattern: str) -> None:
    assert (
        _is_pure_json_schema_definition(_mk_schema(pattern), ("schemas", "bench_v3_schema.json"))
        is False
    ), f"R15-004 allowed pattern: {pattern!r}"


def test_r15_004_all_9_allowlisted_schemas_and_repo_pass() -> None:
    assert len(PUBLIC_SCHEMA_ALLOWLIST) == 9
    for name in sorted(PUBLIC_SCHEMA_ALLOWLIST):
        doc = load_json_file_no_floats(REPO_ROOT / "schemas" / name)
        assert _is_pure_json_schema_definition(doc, ("schemas", name)) is True, name
    assert audit_public_repo_for_oracle002(REPO_ROOT) == (True, ())


# ---------------------------------------------------------------------------
# R15-005: Unicode angle-bracket homoglyphs, HTML5 comment/PI/nested tag
# stripping with fail-closed depth cap, and benign cotter/math FPs.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "note",
    [
        "\u227acot\u227b",
        "\u2aa1cot\u2aa2",
        "\u2af7cot\u2af8",
        "\u1438cot\u1433",
        "<c<!--x--!>o<?pi?>t>",
        "<c<1>o<2>t>",
        "<c" + "<//" * 17 + ">" * 17 + "o<>t>",
        "<c" + "<//" * 100 + ">" * 100 + "o<>t>",
        "<\u0441\u043et>secret</\u0441\u043et>",
        "\u27e8c\u1d10t\u27e9",
        "\u27e8c\u0186t\u27e9",
        "\u27e8c\u00f8t\u27e9",
    ],
)
def test_r15_005_homoglyphs_and_deep_nesting_blocked(note: str) -> None:
    assert audit_h0_blinding({"note": note}).passed is False, f"R15-005 missed {note!r}"


@settings(derandomize=True, max_examples=20, deadline=None)
@given(
    pair=st.sampled_from(
        [
            ("\u227a", "\u227b"),
            ("\u2aa1", "\u2aa2"),
            ("\u2af7", "\u2af8"),
            ("\u1438", "\u1433"),
            ("\u22d8", "\u22d9"),
            ("\u2abb", "\u2abc"),
        ]
    ),
    sep=st.sampled_from(["<!--x--!>", "<?pi?>", "<1>", "<//>", "<>"]),
)
def test_r15_005_hypothesis_angle_brackets_and_fillers(pair: tuple[str, str], sep: str) -> None:
    op_a, cl_a = pair
    assert audit_h0_blinding({"note": f"{op_a}c{sep}o{sep}t{cl_a} leak"}).passed is False


def test_r15_005_benign_controls_zero_fp() -> None:
    for note in (
        "cotter",
        "cotter_pin",
        "Check: \u03c3_1 <\u03c3_allow",
        "Inner product \u27e8\u03c3, \u03b5\u27e9",
        "Inner product \u27e8u, v\u27e9",
        "<scot> text",
        "<cotangent>",
    ):
        assert audit_h0_blinding({"note": note}).passed is True, note
    for fn in ("blind_packet_n24.json", "reviewer_response_template.json"):
        doc = load_json_file_no_floats(REPO_ROOT / "cve_calibration_kit" / fn)
        assert audit_h0_blinding(doc).passed is True, fn


# ---------------------------------------------------------------------------
# R15-006: Generalized B3 non-alnum separator runs & imperial delimiters.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "doc",
    [
        "Torque is 120 N & m.",
        "Torque is 120 N : m.",
        "Torque is 120 N = m.",
        "Torque is 120 N ; m.",
        "Torque is 120 N | . m.",
        "Torque is 120 N + - m.",
        "Torque is 120 N ~ ~ m.",
        "Torque is 120 N@m.",
        "Torque is 120 (N)(m).",
    ],
)
def test_r15_006_separator_pocs_block_bare_si_units(doc: str) -> None:
    assert not verify_extracted_field(doc, doc, 0, len(doc), "120", "N", "N").valid, doc
    assert not verify_extracted_field(doc, doc, 0, len(doc), "120", "m", "m").valid, doc


@pytest.mark.parametrize(
    "delim",
    ["#", ":", "@", "\u2035", "\u02b9"],
)
def test_r15_006_imperial_delimiter_pocs_blocked(delim: str) -> None:
    doc = f"Torque {delim}in lbf{delim}: 120"
    assert not verify_extracted_field(doc, doc, 0, len(doc), "120", "lbf", "lbf").valid, doc
    assert not verify_extracted_field(doc, doc, 0, len(doc), "120", "in", "in").valid, doc


@settings(derandomize=True, max_examples=20, deadline=None)
@given(
    delim=st.sampled_from(["#", ":", "@", "\u2035", "\u02b9", "~", "`"]),
    sep=st.sampled_from([" & ", " : ", " = ", " ; ", " | . ", " + - ", " ~ ~ ", "@"]),
)
def test_r15_006_hypothesis_delimiters_and_separators(delim: str, sep: str) -> None:
    imp_doc = f"Torque {delim}in lbf{delim}: 120"
    assert not verify_extracted_field(imp_doc, imp_doc, 0, len(imp_doc), "120", "lbf", "lbf").valid
    si_doc = f"Torque is 120 N{sep}m."
    assert not verify_extracted_field(si_doc, si_doc, 0, len(si_doc), "120", "N", "N").valid


def test_r15_006_benign_controls_preserved() -> None:
    assert "\u00b0C" in _normalize_space_and_invisible("100 \u00b0C")
    assert "mm\u00b2" in _normalize_space_and_invisible("50 mm\u00b2")
    for ok_doc, val, unit in (
        ("Force is 120 N. Margin is 1.5", "120", "N"),
        ("50 mm^2", "50", "mm^2"),
        ("Load in lbf = 120", "120", "lbf"),
        ("120 N in tension", "120", "N"),
        ("Torque is 120 N . m.", "120", "N*m"),
    ):
        assert verify_extracted_field(ok_doc, ok_doc, 0, len(ok_doc), val, unit, unit).valid, ok_doc


# ---------------------------------------------------------------------------
# Self-hygiene: zero floats/complex, compliance notice & zero audit findings.
# ---------------------------------------------------------------------------


def test_eb20_regression_file_zero_float_and_zero_audit_findings() -> None:
    src = Path(__file__).resolve().read_text(encoding="utf-8")
    assert COMPLIANCE_NOTICE in src
    assert Decimal("1") == Decimal("1")
    float_hits, sut_hits = scan_source_integrity_split(src, filename=Path(__file__).name)
    assert float_hits == []
    assert sut_hits == []
    assert audit_runner_source_code(src, Path(__file__).name) == []
    assert check_tier1_ast_policy("def f(x):\n    return x\n").passed is True
