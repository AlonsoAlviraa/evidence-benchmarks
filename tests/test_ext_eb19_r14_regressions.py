"""SWARM-EXT-EB19 Wave 17 regression suite closing R14-001..R14-007.

Pure decimal.Decimal (zero Python floats/complex), zero evidence_* SUT imports,
Hypothesis(derandomize=True), strictly offline.

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import json
import pathlib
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
# R14-001 & R14-002: ImportFrom stdlib submodule tracking, expanded
# _UNCONDITIONAL_DANGEROUS_ATTRS, collections.abc base check, tight .system
# and immediate-scope monkeypatch.setattr exemptions.
# ---------------------------------------------------------------------------


def test_r14_001_002_exact_parity_and_stdlib_submodules_coverage() -> None:
    assert ia._UNCONDITIONAL_DANGEROUS_ATTRS == oc._UNCONDITIONAL_DANGEROUS_ATTRS
    assert ia._STDLIB_SUBMODULES == oc._STDLIB_SUBMODULES
    for attr in (
        "pickle",
        "types",
        "_os",
        "os",
        "subprocess",
        "importlib",
        "builtins",
        "ctypes",
        "marshal",
        "sys",
        "_sys",
    ):
        assert attr in ia._UNCONDITIONAL_DANGEROUS_ATTRS
        assert attr in oc._UNCONDITIONAL_DANGEROUS_ATTRS

    probe_code = (
        "import json, os, pathlib, sys\n"
        "stdlib_dir = pathlib.Path(os.__file__).parent\n"
        "skip = {'test', 'idlelib', 'turtledemo', 'ensurepip', '__phello__',"
        " '_pyrepl', 'encodings'}\n"
        "pairs = []\n"
        "for mn in sorted(sys.stdlib_module_names):\n"
        "    if mn in skip:\n"
        "        continue\n"
        "    pkg = stdlib_dir / mn\n"
        "    if pkg.is_dir():\n"
        "        for py in pkg.rglob('*.py'):\n"
        "            rel = py.relative_to(stdlib_dir)\n"
        "            parts = list(rel.with_suffix('').parts)\n"
        "            if parts[-1] == '__init__':\n"
        "                parts = parts[:-1]\n"
        "            if len(parts) >= 2 and '__pycache__' not in parts:\n"
        "                for i in range(2, len(parts) + 1):\n"
        "                    child = parts[i - 1]\n"
        "                    if child != '__main__':\n"
        "                        pairs.append(['.'.join(parts[:i-1]), child])\n"
        "print(json.dumps(sorted(set(tuple(p) for p in pairs))))\n"
    )
    proc = subprocess.run(
        [sys.executable, "-I", "-c", probe_code],
        capture_output=True,
        text=True,
        check=True,
    )
    discovered = json.loads(proc.stdout, parse_float=str)
    assert len(discovered) > 100
    missing_ia = [
        (mod, ch) for mod, ch in discovered if not ia._is_stdlib_importfrom_submodule(mod, ch)
    ]
    missing_oc = [
        (mod, ch) for mod, ch in discovered if not oc._is_stdlib_importfrom_submodule(mod, ch)
    ]
    assert missing_ia == [], f"integrity_auditor missing stdlib submodules: {missing_ia}"
    assert missing_oc == [], f"oracle_contract missing stdlib submodules: {missing_oc}"
    assert ia._is_stdlib_importfrom_submodule("os", "path") is True
    assert ia._is_stdlib_importfrom_submodule("collections", "abc") is True
    assert oc._is_stdlib_importfrom_submodule("encodings", "utf_8") is True
    assert pathlib.Path(sys.base_prefix).exists()


@pytest.mark.parametrize(
    ("name", "snippet"),
    [
        (
            "from_logging_handlers_list",
            "from logging import handlers\ndef f():\n    return [handlers][0]\n",
        ),
        (
            "from_logging_handlers_arg",
            "from logging import handlers\ndef f(g):\n    return g(handlers)\n",
        ),
        (
            "from_logging_handlers_alias",
            "from logging import handlers\ndef f():\n    h = handlers\n    return h\n",
        ),
        ("from_http_cookies_list", "from http import cookies\ndef f():\n    return [cookies][0]\n"),
        (
            "from_http_cookies_pickle",
            "from http import cookies\ndef f():\n    return cookies.pickle\n",
        ),
        ("from_dbm_dumb_list", "from dbm import dumb\ndef f():\n    return [dumb][0]\n"),
        ("from_dbm_dumb_os", "from dbm import dumb\ndef f():\n    return dumb._os\n"),
        (
            "from_xml_etree_et_list",
            "from xml.etree import ElementTree as ET\ndef f():\n    return [ET][0]\n",
        ),
        ("param_pickle", "def f(m):\n    return m.pickle\n"),
        ("param_types", "def f(m):\n    return m.types\n"),
        ("param__os", "def f(m):\n    return m._os\n"),
        ("param_os", "def f(m):\n    return m.os\n"),
        ("param_subprocess", "def f(m):\n    return m.subprocess\n"),
        ("param_importlib", "def f(m):\n    return m.importlib\n"),
        ("param_builtins", "def f(m):\n    return m.builtins\n"),
        ("param_ctypes", "def f(m):\n    return m.ctypes\n"),
        ("param_marshal", "def f(m):\n    return m.marshal\n"),
        ("param_sys", "def f(m):\n    return m.sys\n"),
        ("param__sys", "def f(m):\n    return m._sys\n"),
        (
            "collections_abc_list",
            "import collections.abc\ndef f():\n    return [collections.abc][0]\n",
        ),
        (
            "system_dict_non_dataclass",
            "class S:\n    system: str = 'SI'\n"
            "    def d(self):\n        return {'system': self.system}\n",
        ),
        (
            "system_dict_on_dataclass",
            "from dataclasses import dataclass\n@dataclass\nclass S:\n    system: str = 'SI'\n"
            "    def d(self):\n        return {'system': self.system}\n",
        ),
        (
            "system_setdefault_on_dataclass",
            "from dataclasses import dataclass\n@dataclass\nclass S:\n    system: str = 'SI'\n"
            "    def d(self, m):\n        return m.setdefault('k', (self.system,))\n",
        ),
        (
            "system_compare_eq_on_dataclass",
            "from dataclasses import dataclass\n@dataclass\nclass S:\n    system: str = 'SI'\n"
            "    def eq(self, other):\n        return self.system == other.system\n",
        ),
        (
            "system_compare_ne_on_dataclass",
            "from dataclasses import dataclass\n@dataclass\nclass S:\n    system: str = 'SI'\n"
            "    def ne(self, other):\n        return self.system != other.system\n",
        ),
        (
            "system_call_on_dataclass",
            "from dataclasses import dataclass\n@dataclass\nclass S:\n    system: str = 'SI'\n"
            "    def run(self, g):\n        return g(self.system)\n",
        ),
        (
            "system_spoofed_dataclass_decorator",
            "def dataclass(c):\n    return c\n@dataclass\nclass S:\n    system: str = 'SI'\n"
            "    def lbl(self):\n        return f'{self.system}'\n",
        ),
        (
            "system_list_on_dataclass",
            "from dataclasses import dataclass\n@dataclass\nclass S:\n    system: str = 'SI'\n"
            "    def d(self):\n        return [self.system]\n",
        ),
        (
            "system_other_receiver_formatted",
            "from dataclasses import dataclass\n@dataclass\nclass S:\n    system: str = 'SI'\n"
            "    def lbl(self, other):\n        return f'{other.system}'\n",
        ),
    ],
)
def test_r14_001_002_vectors_blocked_both_scanners(name: str, snippet: str) -> None:
    assert audit_runner_source_code(snippet, "c.py"), f"integrity_auditor missed {name}"
    assert _scan_split_flagged(snippet), f"oracle_contract missed {name}"


@pytest.mark.parametrize(
    ("name", "filename", "snippet"),
    [
        (
            "mp_nested_helper_def",
            "tests/test_sample.py",
            "import pytest\n"
            "def test_x(monkeypatch: pytest.MonkeyPatch):\n"
            "    def helper(monkeypatch):\n"
            "        monkeypatch.setattr('a', 'b', 1)\n"
            "    helper(object())\n",
        ),
        (
            "mp_nested_lambda",
            "tests/test_sample.py",
            "import pytest\n"
            "def test_x(monkeypatch: pytest.MonkeyPatch):\n"
            "    fn = lambda monkeypatch: monkeypatch.setattr('a', 'b', 1)\n"
            "    fn(object())\n",
        ),
        (
            "mp_reassigned_in_test",
            "tests/test_sample.py",
            "import pytest\n"
            "def test_x(monkeypatch: pytest.MonkeyPatch):\n"
            "    monkeypatch = object()\n"
            "    monkeypatch.setattr('a', 'b', 1)\n",
        ),
        (
            "mp_default_param",
            "tests/test_sample.py",
            "import pytest\n"
            "def test_x(monkeypatch: pytest.MonkeyPatch = None):\n"
            "    monkeypatch.setattr('a', 'b', 1)\n",
        ),
        (
            "mp_shadowed_pytest",
            "tests/test_sample.py",
            "import pytest\n"
            "pytest = object()\n"
            "def test_x(monkeypatch: pytest.MonkeyPatch):\n"
            "    monkeypatch.setattr('a', 'b', 1)\n",
        ),
        (
            "mp_non_test_file_path",
            "src/pkg/helper.py",
            "import pytest\n"
            "def test_x(monkeypatch: pytest.MonkeyPatch):\n"
            "    monkeypatch.setattr('a', 'b', 1)\n",
        ),
    ],
)
def test_r14_001_monkeypatch_tightened_exemptions_blocked(
    name: str, filename: str, snippet: str
) -> None:
    assert audit_runner_source_code(snippet, filename), f"monkeypatch bypass missed: {name}"


def test_r14_001_002_benign_controls_pass() -> None:
    for benign in (
        "from logging import handlers\ndef f():\n    return handlers.RotatingFileHandler\n",
        "from logging import getLogger\ndef f():\n    return getLogger('x')\n",
        "import collections.abc\ndef f(d: collections.abc.Mapping[str, int]):\n    return d\n",
        "from dataclasses import dataclass\n@dataclass(frozen=True)\nclass Spec:\n"
        "    system: str = 'SI'\n    def label(self) -> str:\n        return f'{self.system}'\n",
    ):
        assert audit_runner_source_code(benign, "c.py") == [], benign
        assert not _scan_split_flagged(benign), benign
    mp_ok = (
        "import pytest\n"
        "import socket\n"
        "def test_ok(monkeypatch: pytest.MonkeyPatch):\n"
        "    monkeypatch.setattr(socket, 'socket', lambda: None)\n"
    )
    assert audit_runner_source_code(mp_ok, "tests/test_sample.py") == []


# ---------------------------------------------------------------------------
# R14-003: Fail-closed ast.Div (BinOp & AugAssign), untrusted : Decimal on
# ** when fractions is imported, and forbidden .total_seconds.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "snippet"),
    [
        ("unproven_div_params", "def f(a, b):\n    return a / b\n"),
        (
            "dict_scalars_int_div",
            "def f():\n    d = {'scalars': {'a': 1, 'b': 2}}\n"
            "    return d['scalars']['a'] / d['scalars']['b']\n",
        ),
        ("unproven_aug_div_params", "def f(a, b):\n    a /= b\n    return a\n"),
        ("set_int_div", "def f():\n    xs = list({1, 2})\n    return xs[0] / xs[1]\n"),
        ("set_for_int_div", "def f():\n    for x in {1, 2}:\n        return x / 2\n"),
        (
            "enumerate_int_div",
            "def f():\n    for i, x in enumerate(['a', 'b']):\n        return i / 2\n",
        ),
        (
            "zip_int_div",
            "def f():\n    for a, b in zip([1, 2], [3, 4]):\n        return a / b\n",
        ),
        (
            "starred_int_div",
            "def f():\n    a, *rest = [1, 2, 3]\n    return a / rest[0]\n",
        ),
        (
            "sum_abs_min_max_int_div",
            "def f():\n    return sum([1, 2]) / max(abs(-3), min(4, 5))\n",
        ),
        (
            "round_1arg_decimal_div",
            "from decimal import Decimal\ndef f():\n    return round(Decimal('1.5')) / 2\n",
        ),
        (
            "cross_fn_decimal_poison",
            "from decimal import Decimal\n"
            "def f():\n    x = Decimal('1')\n    return x\n"
            "def g(x):\n    return x / 2\n",
        ),
        (
            "shadowed_decimal_div",
            "Decimal = int\ndef f():\n    return Decimal(1) / Decimal(2)\n",
        ),
        (
            "fraction_imported_decimal_ann_pow",
            "from decimal import Decimal\nfrom fractions import Fraction\n"
            "def f(a: Decimal, b: Decimal):\n    return a ** b\n",
        ),
        (
            "fraction_imported_decimal_ann_int_pow",
            "from decimal import Decimal\nfrom fractions import Fraction\n"
            "def f(a: Decimal, b: int):\n    return a ** b\n",
        ),
        (
            "fraction_imported_decimal_ann_aug_pow",
            "from decimal import Decimal\nfrom fractions import Fraction\n"
            "def f(a: Decimal, b: Decimal):\n    a **= b\n    return a\n",
        ),
        ("total_seconds_call", "def f(td):\n    return td.total_seconds()\n"),
        ("total_seconds_attr", "def f(td):\n    return td.total_seconds\n"),
        ("total_seconds_getattr", "def f(td):\n    return getattr(td, 'total_seconds')\n"),
        (
            "total_seconds_methodcaller",
            "from operator import methodcaller\n"
            "def f(td):\n    return methodcaller('total_seconds')(td)\n",
        ),
    ],
)
def test_r14_003_float_escapes_blocked(name: str, snippet: str) -> None:
    float_hits, _ = scan_source_integrity_split(snippet, filename="candidate.py")
    assert float_hits, f"R14-003 missed {name}"


def test_r14_003_benign_controls_pass() -> None:
    clean = (
        "from decimal import Decimal\n"
        "from fractions import Fraction\n"
        "from pathlib import Path\n"
        "def f(a: Decimal, b: Decimal, e: int, p: Path):\n"
        "    x = a / b\n"
        "    x /= Decimal('2')\n"
        "    r = round(Decimal('1.5'), 1) / 2\n"
        "    pw = a ** 2\n"
        "    pw2 = Decimal('2') ** int(e)\n"
        "    fr = Fraction(2, 1) ** 2\n"
        "    out = p / 'sub' / 'file.json'\n"
        "    return (x, r, pw, pw2, fr, out)\n"
    )
    float_hits, sut_hits = scan_source_integrity_split(clean, filename="clean.py")
    assert float_hits == []
    assert sut_hits == []


# ---------------------------------------------------------------------------
# R14-004: Kill 3.7s F06 ReDoS (<10 ms) & catch nested wrappers / tail forms.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "line",
    [
        "     EIGENVALUE" + " " * 5000 + "X",
        "     EIGENVALUE" + " " * 5000 + "1.5",
        "     EPSILON" + " " * 5000 + "X",
        "     MAXRATIO" + " " * 5000 + "X",
        "     VON_MISES" + " " * 5000 + "X",
    ],
)
def test_r14_004_redos_strictly_under_10ms(line: str) -> None:
    audit_f06_stream(["     EIGENVALUE = 1.5"])
    t0 = time.perf_counter_ns()
    audit_f06_stream([line])
    elapsed_ms = Decimal(time.perf_counter_ns() - t0) / Decimal("1000000")
    assert elapsed_ms < Decimal("10"), f"ReDoS exceeded 10ms: {elapsed_ms} ms on end={line[-3:]!r}"


@pytest.mark.parametrize(
    ("line", "expected_code"),
    [
        ("     EIGENVALUE ((E+999999))", "FEM_F06_FORTRAN_NUMERIC_OVERFLOW"),
        ("     EIGENVALUE ((-1.5))", "FEM_F06_MALFORMED_METRIC"),
        ("     EIGENVALUE <E+999999>", "FEM_F06_FORTRAN_NUMERIC_OVERFLOW"),
        ("     EIGENVALUE `E+999999`", "FEM_F06_FORTRAN_NUMERIC_OVERFLOW"),
        ("     EIGENVALUE |E+999999|", "FEM_F06_FORTRAN_NUMERIC_OVERFLOW"),
        ("     EPSILON = 1.0E-12 .+999999", "FEM_F06_FORTRAN_NUMERIC_OVERFLOW"),
        ("     EPSILON = 1.0E-12 X=E+999999", "FEM_F06_FORTRAN_NUMERIC_OVERFLOW"),
        ("     EPSILON = 1.0E-12 <1.0E+999999>", "FEM_F06_FORTRAN_NUMERIC_OVERFLOW"),
        ("     MAXRATIO = 1.0 X=D+999999", "FEM_F06_FORTRAN_NUMERIC_OVERFLOW"),
        ("     LAMBDA = 1.5 `E+999999`", "FEM_F06_FORTRAN_NUMERIC_OVERFLOW"),
    ],
)
def test_r14_004_wrappers_and_tails_caught(line: str, expected_code: str) -> None:
    _, findings = audit_f06_stream([line])
    codes = {fd.code for fd in findings}
    assert expected_code in codes, (line, findings)
    assert any(fd.severity == "CRITICAL" for fd in findings)


# ---------------------------------------------------------------------------
# R14-005: Fail-closed schema regex branch cap, nested pipes, {0 quantifiers,
# backreferences, and optional/char-class decoys.
# ---------------------------------------------------------------------------

_SCHEMA_URI = "https://json-schema.org/draft/2020-12/schema"


def _mk_schema(pattern: str) -> dict[str, Any]:
    return {"$schema": _SCHEMA_URI, "type": "object", "pattern": pattern}


@pytest.mark.parametrize(
    ("label", "pattern"),
    [
        ("gt32_alt_branches", "(" + "|".join(f"A{i}" for i in range(33)) + "|SHD-01)"),
        ("nested_deep_alt", "((((((SHD-01|a)|b)|c)|d)|e))"),
        ("zero_quant_exact", r"SX{0}HD-01"),
        ("zero_quant_range", r"SX{0,1}HD-01"),
        ("zero_quant_open", r"SX{,1}HD-01"),
        ("backref_1", r"(S)\1HD-01"),
        ("backref_digit", r"(S)HD-0\1"),
        ("backref_9", r"(a)(b)(c)(d)(e)(f)(g)(h)(i)\9"),
        ("opt_char_shd", r"SX?HD-01"),
        ("opt_group_shd", r"S(?:X)?HD-01"),
        ("star_char_shd", r"SX*HD-01"),
        ("class_multi_shd", r"S[HX]D-01"),
        ("class_range_shd", r"S[G-I]D-01"),
        ("class_case_pass", r"C[AX]SE_01_PASS"),
        ("class_alpha_cap_overflow", r"S[A-Za-z]D-01"),
    ],
)
def test_r14_005_regex_cap_and_decoys_rejected(label: str, pattern: str) -> None:
    assert (
        _is_pure_json_schema_definition(_mk_schema(pattern), ("schemas", "bench_v3_schema.json"))
        is False
    ), f"R14-005 allowed pattern {label}: {pattern!r}"


def test_r14_005_all_9_allowlisted_schemas_and_repo_audit_pass() -> None:
    assert len(PUBLIC_SCHEMA_ALLOWLIST) == 10
    assert "compact_verdict_v5.schema.json" in PUBLIC_SCHEMA_ALLOWLIST
    for name in sorted(PUBLIC_SCHEMA_ALLOWLIST):
        doc = load_json_file_no_floats(REPO_ROOT / "schemas" / name)
        assert _is_pure_json_schema_definition(doc, ("schemas", name)) is True, name
    assert audit_public_repo_for_oracle002(REPO_ROOT) == (True, ())


# ---------------------------------------------------------------------------
# R14-006: H=0 _prepare_h0_tag_text on raw_pre_homoglyph, extra Unicode angle
# brackets, and iterative HTML comment / non-alnum tag stripping.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "note",
    [
        "\u27e8c\u1d10t\u27e9",
        "\u27e8c\u0186t\u27e9",
        "\u27e8c\u00f8t\u27e9",
        "<c<>\u0186<>t>",
        "\u02c2cot\u02c3",
        "\u29fccot\u29fd",
        "\u226acot\u226b",
        "\u2991cot\u2992",
        "\u2989cot\u298a",
        "\u2993cot\u2994",
        "\u2995cot\u2996",
        "\u27eacot\u27eb",
        "<c<//>o<//>t>",
        "<c<!---->o<!---->t>",
        "<c<!>o<!>t>",
        "<c<->o<->t>",
    ],
)
def test_r14_006_h0_obfuscations_blocked(note: str) -> None:
    assert audit_h0_blinding({"note": note}).passed is False, f"R14-006 missed {note!r}"


@settings(derandomize=True, max_examples=20, deadline=None)
@given(
    pair=st.sampled_from(
        [
            ("\u02c2", "\u02c3"),
            ("\u29fc", "\u29fd"),
            ("\u226a", "\u226b"),
            ("\u2991", "\u2992"),
            ("\u2989", "\u298a"),
            ("\u2993", "\u2994"),
            ("\u2995", "\u2996"),
            ("\u27ea", "\u27eb"),
        ]
    ),
    sep=st.sampled_from(["<>", "<//>", "<!---->", "<!>", "<->"]),
)
def test_r14_006_hypothesis_brackets_and_comment_fillers(pair: tuple[str, str], sep: str) -> None:
    op_a, cl_a = pair
    assert audit_h0_blinding({"note": f"{op_a}c{sep}o{sep}t{cl_a} secret"}).passed is False


def test_r14_006_benign_controls_zero_fp() -> None:
    for note in (
        "\u27e8u, v\u27e9",
        "Check: \u03c3_1 < \u03c3_allow for 2024-T3",
        "<scot> text",
        "<scot>",
        "<cotangent>",
    ):
        assert audit_h0_blinding({"note": note}).passed is True, note
    assert audit_h0_blinding({"rationale_valid": True}).passed is True
    for fn in ("blind_packet_n24.json", "reviewer_response_template.json"):
        doc = load_json_file_no_floats(REPO_ROOT / "cve_calibration_kit" / fn)
        assert audit_h0_blinding(doc).passed is True, fn


# ---------------------------------------------------------------------------
# R14-007: B3 spaced | / +, multi-dot .. / . ., tight & : = ;, and extra
# imperial delimiters (~, ′, ″, ¦, ‖).
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "doc",
    [
        "Torque is 120 N | m.",
        "Torque is 120 N + m.",
        "Torque is 120 N..m.",
        "Torque is 120 N . . m.",
        "Torque is 120 N&m.",
        "Torque is 120 N:m.",
        "Torque is 120 N=m.",
        "Torque is 120 N;m.",
    ],
)
def test_r14_007_separators_block_bare_si_units(doc: str) -> None:
    assert not verify_extracted_field(doc, doc, 0, len(doc), "120", "N", "N").valid, doc
    assert not verify_extracted_field(doc, doc, 0, len(doc), "120", "m", "m").valid, doc


@pytest.mark.parametrize(
    "delim",
    ["~", "\u2032", "\u2033", "\u00a6", "\u2016"],
)
def test_r14_007_extra_imperial_delimiters_blocked(delim: str) -> None:
    doc = f"Torque {delim}in lbf{delim}: 120"
    assert not verify_extracted_field(doc, doc, 0, len(doc), "120", "lbf", "lbf").valid, doc
    assert not verify_extracted_field(doc, doc, 0, len(doc), "120", "in", "in").valid, doc


@settings(derandomize=True, max_examples=20, deadline=None)
@given(
    left_d=st.sampled_from(["~", "\u2032", "\u2033", "\u00a6", "\u2016", "`", "|"]),
    right_d=st.sampled_from(["~", "\u2032", "\u2033", "\u00a6", "\u2016", "`", "|"]),
    sep=st.sampled_from([" | ", " + ", "..", " . . ", "&", ":", "=", ";"]),
)
def test_r14_007_hypothesis_delimiters_and_separators(left_d: str, right_d: str, sep: str) -> None:
    imp_doc = f"Torque {left_d}in lbf{right_d}: 120"
    assert not verify_extracted_field(imp_doc, imp_doc, 0, len(imp_doc), "120", "lbf", "lbf").valid
    si_doc = f"Torque is 120 N{sep}m."
    assert not verify_extracted_field(si_doc, si_doc, 0, len(si_doc), "120", "N", "N").valid


def test_r14_007_benign_controls_preserved() -> None:
    assert "\u00b0C" in _normalize_space_and_invisible("100 \u00b0C")
    assert "mm\u00b2" in _normalize_space_and_invisible("50 mm\u00b2")
    for ok_doc, val, unit in (
        ("Force is 120 N. Margin is 1.5", "120", "N"),
        ("50 mm^2", "50", "mm^2"),
        ("Load in lbf = 120", "120", "lbf"),
        ("120 N in tension", "120", "N"),
        ("10\uff0e0 N\uff0em", "10.0", "N*m"),
        ("Torque is 120 N . m.", "120", "N*m"),
    ):
        assert verify_extracted_field(ok_doc, ok_doc, 0, len(ok_doc), val, unit, unit).valid, ok_doc


# ---------------------------------------------------------------------------
# Self-hygiene: zero floats/complex, compliance notice & zero audit findings.
# ---------------------------------------------------------------------------


def test_eb19_regression_file_zero_float_and_zero_audit_findings() -> None:
    src = Path(__file__).resolve().read_text(encoding="utf-8")
    assert COMPLIANCE_NOTICE in src
    assert Decimal("1") == Decimal("1")
    float_hits, sut_hits = scan_source_integrity_split(src, filename=Path(__file__).name)
    assert float_hits == []
    assert sut_hits == []
    assert audit_runner_source_code(src, Path(__file__).name) == []
    assert check_tier1_ast_policy("def f(x):\n    return x\n").passed is True
