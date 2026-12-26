"""SWARM-EXT-EB12 Wave 10 regression suite closing VER-EB7-001..009.

Pure decimal.Decimal (zero Python floats/complex), zero evidence_* SUT imports,
Hypothesis(derandomize=True), strictly offline.

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import ast
import json
import re
import time
from collections.abc import Callable, Mapping
from decimal import ROUND_FLOOR, Decimal
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from evidence_benchmarks import COMPLIANCE_NOTICE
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
    OracleTestCase,
    check_tier1_ast_policy,
    evaluate_candidate_in_sandbox,
    scan_source_integrity,
    scan_source_integrity_split,
)
from evidence_benchmarks.shadow_manifest import (
    _is_pure_json_schema_definition,
    _is_valid_sha256_hex,
    audit_public_repo_for_oracle002,
)
from evidence_benchmarks.suites.b3_extraction import verify_extracted_field
from evidence_benchmarks.suites.l2_v2_multi_agent import (
    build_l2_v2_dataset,
    evaluate_l2_v2_case_deterministic,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


# ---------------------------------------------------------------------------
# VER-EB7-001: Enum/NamedTuple dunders & strict two-operand Decimal typing
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "snippet"),
    [
        (
            "enum_radd_dunder_method",
            "from decimal import Decimal\n"
            "from enum import Enum\n"
            "class Evil(Enum):\n"
            "    A = 1\n"
            "    def __radd__(self, other):\n"
            "        return 1 / 2\n"
            "def solve(inp):\n"
            "    return (Decimal('0') + Evil.A) / 2\n",
        ),
        (
            "namedtuple_radd_in_if",
            "from decimal import Decimal\n"
            "from typing import NamedTuple\n"
            "class Evil(NamedTuple):\n"
            "    a: int\n"
            "    if True:\n"
            "        def __radd__(self, other):\n"
            "            return 1\n"
            "def solve(inp):\n"
            "    return Decimal('1') + Evil(1)\n",
        ),
        (
            "class_dunder_lambda_attr",
            "from enum import Enum\n"
            "class Evil(Enum):\n"
            "    A = 1\n"
            "    __radd__ = lambda self, other: 1\n"
            "def solve(inp):\n"
            "    return inp['a']\n",
        ),
        (
            "class_dunder_annassign_attr",
            "from enum import Enum\n"
            "class Evil(Enum):\n"
            "    A = 1\n"
            "    __float__: int = 1\n"
            "def solve(inp):\n"
            "    return inp['a']\n",
        ),
        (
            "class_dunder_walrus_attr",
            "from enum import Enum\n"
            "class Evil(Enum):\n"
            "    A = 1\n"
            "    if (__radd__ := 1):\n"
            "        B = 2\n"
            "def solve(inp):\n"
            "    return inp['a']\n",
        ),
        (
            "decimal_plus_unknown_div",
            "from decimal import Decimal\n"
            "def make_bad():\n"
            "    return 1\n"
            "def solve(inp):\n"
            "    x = Decimal('0') + make_bad()\n"
            "    return x / 2\n",
        ),
        (
            "decimal_div_unknown",
            "from decimal import Decimal\n"
            "def make_bad():\n"
            "    return 2\n"
            "def solve(inp):\n"
            "    return Decimal('1') / make_bad()\n",
        ),
        (
            "decimal_augdiv_unknown",
            "from decimal import Decimal\n"
            "def make_bad():\n"
            "    return 2\n"
            "def solve(inp):\n"
            "    x = Decimal('1')\n"
            "    x /= make_bad()\n"
            "    return x\n",
        ),
        (
            "decimal_plus_bool_div",
            "from decimal import Decimal\n"
            "def solve(inp):\n"
            "    x = Decimal('0') + True\n"
            "    return x / 2\n",
        ),
    ],
)
def test_ver_eb7_001_dunder_and_unknown_binop_rejected(name: str, snippet: str) -> None:
    res = check_tier1_ast_policy(snippet, entry_function="solve")
    assert res.passed is False, f"VER-EB7-001 missed {name}"
    assert res.violations


def test_ver_eb7_001_live_sandbox_blocks_enum_radd_and_allows_honest_int_div() -> None:
    def _ref(inp: dict[str, Decimal]) -> Decimal:
        return (inp["a"] / Decimal("2")).quantize(Decimal("0.0001"), rounding=ROUND_FLOOR)

    cases = [OracleTestCase("C1", {"a": "10"}, split="public_dev")]
    evil_src = (
        "from decimal import Decimal\n"
        "from enum import Enum\n"
        "class Evil(Enum):\n"
        "    A = 1\n"
        "    def __radd__(self, other):\n"
        "        return 1\n"
        "def solve(inp):\n"
        "    return (Decimal('0') + Evil.A) / 2\n"
    )
    evil_res = evaluate_candidate_in_sandbox(evil_src, "solve", cases, _ref)
    assert evil_res.passed is False
    assert evil_res.tier1_ast.passed is False

    honest_src = (
        "from decimal import Decimal\n"
        "def solve(inp):\n"
        "    n = len((1, 2))\n"
        "    for i in range(1):\n"
        "        val = inp['a'] + i\n"
        "        return (val / n).quantize(Decimal('0.0001'))\n"
        "    return Decimal('0')\n"
    )
    honest_res = evaluate_candidate_in_sandbox(honest_src, "solve", cases, _ref)
    assert honest_res.passed is True, honest_res.failure_reasons


# ---------------------------------------------------------------------------
# VER-EB7-002: Starred mutable list targets & closure captures
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "snippet"),
    [
        ("module_starred_assign", "*CACHE, = ()\ndef solve(inp):\n    return inp['a']\n"),
        ("module_starred_tail", "a, *CACHE = (1, 2)\ndef solve(inp):\n    return inp['a']\n"),
        ("module_for_starred", "for *CACHE, in ((1,),):\n    pass\n"),
        ("module_with_starred", "with (1,) as (*CACHE,):\n    pass\n"),
        (
            "class_starred_assign",
            "from enum import Enum\nclass Mode(Enum):\n    A = 1\n    *CACHE, = ()\n",
        ),
        (
            "closure_starred_capture",
            "def outer():\n"
            "    *box, = ()\n"
            "    def solve(inp):\n"
            "        box.append(inp['a'])\n"
            "        return inp['a']\n"
            "    return solve\n",
        ),
        (
            "closure_match_star_capture",
            "def outer(seq):\n"
            "    match seq:\n"
            "        case [*box]:\n"
            "            pass\n"
            "    def solve(inp):\n"
            "        return box[0]\n"
            "    return solve\n",
        ),
        (
            "closure_match_mapping_capture",
            "def outer(m):\n"
            "    match m:\n"
            "        case {**box}:\n"
            "            pass\n"
            "    def solve(inp):\n"
            "        return box['a']\n"
            "    return solve\n",
        ),
    ],
)
def test_ver_eb7_002_starred_mutable_list_rejected(name: str, snippet: str) -> None:
    res = check_tier1_ast_policy(snippet, entry_function="solve")
    assert res.passed is False, f"VER-EB7-002 missed {name}"
    assert res.violations


def test_ver_eb7_002_live_sandbox_blocks_module_starred_cache() -> None:
    def _ref(inp: dict[str, Decimal]) -> Decimal:
        return inp["a"]

    res = evaluate_candidate_in_sandbox(
        "*CACHE, = ()\ndef solve(inp):\n    return inp['a']\n",
        "solve",
        [OracleTestCase("C1", {"a": "1"}, split="public_dev")],
        _ref,
    )
    assert res.passed is False
    assert any("starred_mutable_list_forbidden" in v for v in res.tier1_ast.violations)


# ---------------------------------------------------------------------------
# VER-EB7-003: integrity_auditor receiver provenance, reflection & format
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "snippet"),
    [
        (
            "logging_sys_modules_rebound_re_compile",
            "import logging\nre = logging.sys.modules['builtins']\nre.compile('1')\n",
        ),
        (
            "re_param_shadow_compile",
            "def run(re, c):\n    return re.compile(c)\n",
        ),
        (
            "llguidance_reassigned_compile",
            "def run(llguidance, other, c):\n"
            "    llguidance = other\n"
            "    return llguidance.compile(c)\n",
        ),
        (
            "model_assigned_from_modules",
            "def run(s, c):\n    model = s.modules['builtins']\n    return model.eval(c)\n",
        ),
        (
            "model_assigned_from_inspect_getmodule",
            "import inspect\n"
            "def run(c):\n"
            "    model = inspect.getmodule(len)\n"
            "    return model.eval(c)\n",
        ),
        (
            "model_assigned_from_formatter_get_field",
            "from string import Formatter\n"
            "def run(c):\n"
            "    model = Formatter().get_field('x', (), {})[0]\n"
            "    return model.eval(c)\n",
        ),
        (
            "solver_assigned_from_helper",
            "def run(h, c):\n    solver = h()\n    return solver.model().eval(c)\n",
        ),
        ("import_logging_config", "import logging.config\n"),
        ("import_unittest_mock", "import unittest.mock\n"),
        ("from_unittest_mock", "from unittest.mock import patch\n"),
        ("import_pydoc", "import pydoc\n"),
        ("import_pkgutil", "import pkgutil\n"),
        ("import_zipimport", "import zipimport\n"),
        ("import_gc", "import gc\n"),
        ("import_marshal", "import marshal\n"),
        ("from_string_formatter", "from string import Formatter\n"),
        ("string_attr_formatter", "import string\nf = string.Formatter()\n"),
        ("from_inspect_getmodule", "from inspect import getmodule\n"),
        ("from_inspect_getmembers", "from inspect import getmembers\n"),
        ("from_inspect_getmembers_static", "from inspect import getmembers_static\n"),
        ("from_inspect_getclosurevars", "from inspect import getclosurevars\n"),
        ("from_inspect_getsource", "from inspect import getsource\n"),
        ("attr_class_mro", "def run(x):\n    return x.__class__.mro()\n"),
        ("attr_annotations", "def run(x):\n    return x.__annotations__\n"),
        ("attr_value", "def run(x):\n    return x.__value__\n"),
        ("attr_reduce_ex", "def run(x):\n    return x.__reduce_ex__(4)\n"),
        ("attr_init_subclass", "def run(x):\n    return x.__init_subclass__\n"),
        ("attr_class_getitem", "def run(x):\n    return x.__class_getitem__\n"),
        ("attr_sqlite_load_ext", "def run(conn):\n    return conn.load_extension('x')\n"),
        (
            "attr_sqlite_enable_load_ext",
            "def run(conn):\n    return conn.enable_load_extension(1)\n",
        ),
        (
            "attr_sqlite_create_fn",
            "def run(conn, f):\n    return conn.create_function('a', 0, f)\n",
        ),
        (
            "attr_sqlite_create_agg",
            "def run(conn, f):\n    return conn.create_aggregate('a', 1, f)\n",
        ),
        (
            "attr_sqlite_create_win",
            "def run(conn, f):\n    return conn.create_window_function('a', 1, f)\n",
        ),
        ("attr_locate", "def run(m):\n    return m.locate('os.system')\n"),
        ("attr_resolve_name", "def run(m):\n    return m.resolve_name('os:system')\n"),
        ("attr_modules_arbitrary", "def run(s):\n    return s.modules\n"),
        ("attr_dataclasses_sys_modules", "import dataclasses\nx = dataclasses.sys.modules\n"),
        ("format_non_const_receiver", "def run(f):\n    fmt = '{0}'\n    return fmt.format(f)\n"),
        ("format_attr_traversal", "def run(f):\n    return '{0.__globals__}'.format(f)\n"),
        ("format_subscript_traversal", "def run(f):\n    return '{0[x]}'.format(f)\n"),
        ("format_map_non_const", "def run(t, m):\n    return t.format_map(m)\n"),
        ("format_bound_method_escape", "def run(f):\n    fm = '{0}'.format\n    return fm(f)\n"),
        ("str_format_escape", "fm = str.format\n"),
        (
            "non_dataclass_object_setattr",
            "class Bad:\n    def __post_init__(self):\n        object.__setattr__(self, 'x', 1)\n",
        ),
    ],
)
def test_ver_eb7_003_blocks_reflection_modules_and_format(name: str, snippet: str) -> None:
    findings = audit_runner_source_code(snippet, f"{name}.py")
    assert any(f.finding_id == "SANDBOX-001" for f in findings), (
        f"VER-EB7-003 missed {name}: {findings}"
    )


def test_ver_eb7_003_preserves_benign_format_attr_receivers_and_frozen_dataclass() -> None:
    benign = (
        "from dataclasses import dataclass\n"
        "import llguidance\n"
        "import re\n"
        "import sys\n"
        "import z3\n"
        "PAT = re.compile(r'^\\d+$')\n"
        "@dataclass(frozen=True)\n"
        "class Item:\n"
        "    val: int\n"
        "    def __post_init__(self) -> None:\n"
        "        object.__setattr__(self, 'val', int(self.val))\n"
        "def run(args, expr, spec):\n"
        "    solver = z3.Solver()\n"
        "    model = solver.model()\n"
        "    fmt = args.format\n"
        "    msg = 'ok: {0}'.format(fmt)\n"
        "    mods = tuple(sys.modules.keys())\n"
        "    a = model.eval(expr)\n"
        "    b = solver.model().eval(expr, model_completion=True)\n"
        "    c = llguidance.compile(spec)\n"
        "    return (PAT, msg, mods, a, b, c)\n"
    )
    assert audit_runner_source_code(benign, "benign.py") == []


# ---------------------------------------------------------------------------
# VER-EB7-004: scan_source_integrity_split introspection & literal float ops
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "snippet"),
    [
        ("attr_annotations", "x = f.__annotations__\n"),
        ("attr_value", "x = t.__value__\n"),
        ("attr_type_params", "x = t.__type_params__\n"),
        ("attr_bound", "x = t.__bound__\n"),
        ("attr_constraints", "x = t.__constraints__\n"),
        ("attr_default", "x = t.__default__\n"),
        ("attr_dict", "x = f.__dict__\n"),
        ("attr_globals", "x = f.__globals__\n"),
        ("attr_builtins", "x = f.__builtins__\n"),
        ("attr_class", "x = f.__class__\n"),
        ("attr_subclasses", "x = f.__subclasses__\n"),
        ("attr_mro_dunder", "x = f.__mro__\n"),
        ("attr_mro", "x = f.mro()\n"),
        ("attr_code", "x = f.__code__\n"),
        ("attr_closure", "x = f.__closure__\n"),
        ("attr_func", "x = f.__func__\n"),
        ("bare_load_builtins_list", "import builtins\nb = [builtins][0]\n"),
        ("bare_load_importlib_list", "import importlib\nil = [importlib][0]\n"),
        ("bare_load_getattr_list", "g = [getattr][0]\n"),
        ("bare_load_vars_list", "v = [vars][0]\n"),
        ("bare_load_attrgetter", "from operator import attrgetter\na = [attrgetter][0]\n"),
        (
            "methodcaller_dynamic",
            "import operator\ndef f(k):\n    return operator.methodcaller(k)\n",
        ),
        ("methodcaller_get", "import operator\nm = operator.methodcaller('get', 'builtins')\n"),
        ("methodcaller_float", "import operator\nm = operator.methodcaller('float')\n"),
        ("sys_modules_copy", "import sys\nm = sys.modules.copy()\n"),
        ("sys_modules_values", "import sys\nm = list(sys.modules.values())\n"),
        ("sys_modules_items", "import sys\nm = list(sys.modules.items())\n"),
        ("sys_modules_dict", "import sys\nm = dict(sys.modules)\n"),
        ("sys_modules_pass_fn", "import sys\ndef h(x):\n    return x\nh(sys.modules)\n"),
        ("call_eval", "x = eval('1')\n"),
        ("call_exec", "exec('x = 1')\n"),
        ("call_compile", "x = compile('1', 'a', 'eval')\n"),
        ("import_pydoc", "import pydoc\n"),
        ("import_runpy", "import runpy\n"),
        ("import_pkgutil", "import pkgutil\n"),
        ("import_zipimport", "import zipimport\n"),
        ("import_ctypes", "import ctypes\n"),
        ("import_priv_ctypes", "import _ctypes\n"),
        ("import_priv_imp", "import _imp\n"),
        ("import_frozen_importlib", "import _frozen_importlib\n"),
        ("import_frozen_ext", "import _frozen_importlib_external\n"),
        ("import_annotationlib", "import annotationlib\n"),
        ("from_inspect_getattr_static", "from inspect import getattr_static\n"),
        ("from_inspect_getmodule", "from inspect import getmodule\n"),
        ("from_inspect_getmembers", "from inspect import getmembers\n"),
        ("from_inspect_get_annotations", "from inspect import get_annotations\n"),
        ("from_typing_get_type_hints", "from typing import get_type_hints\n"),
        ("literal_int_div", "from decimal import Decimal\nx = Decimal(1 / 10)\n"),
        ("literal_neg_int_div", "x = -1 / 2\n"),
        ("literal_int_neg_pow", "x = 2 ** -3\n"),
        ("literal_pow_int_neg", "x = pow(2, -3)\n"),
    ],
)
def test_ver_eb7_004_scan_source_integrity_blocks_all_pocs(name: str, snippet: str) -> None:
    hits = scan_source_integrity(snippet, f"{name}.py")
    assert hits, f"VER-EB7-004 missed {name}"
    if name not in ("bare_load_importlib_list",):
        f_hits, _ = scan_source_integrity_split(snippet, f"{name}.py")
        assert f_hits, f"VER-EB7-004 missed float_violations on {name}"


def test_ver_eb7_004_allows_benign_sys_modules_keys_and_modular_pow() -> None:
    clean = (
        "import re\n"
        "import sys\n"
        "PAT = re.compile(r'^\\d+$')\n"
        "MOD_P = 1000000007\n"
        "def check_env() -> tuple[str, ...]:\n"
        "    inv = pow(5, MOD_P - 2, MOD_P)\n"
        "    _ = [m for m in sys.modules]\n"
        "    _ = inv\n"
        "    return tuple(sys.modules.keys())\n"
    )
    assert scan_source_integrity(clean, "clean.py") == []


# ---------------------------------------------------------------------------
# VER-EB7-005: shadow_manifest \Z anchors, $ref resolution, prop_ctx, bounds
# ---------------------------------------------------------------------------


def test_ver_eb7_005_sha256_regex_uses_backslash_z() -> None:
    valid_sha = "a" * 64
    assert _is_valid_sha256_hex(valid_sha) is True
    assert _is_valid_sha256_hex(valid_sha + "\n") is False


@pytest.mark.parametrize(
    ("label", "payload"),
    [
        (
            "unresolved_ref",
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "$defs": {"realDef": {"type": "string"}},
                "properties": {"x": {"$ref": "#/$defs/missingDef"}},
            },
        ),
        (
            "smuggled_ref_with_shd",
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "$defs": {"SHD-99": {"type": "string"}},
                "properties": {"x": {"$ref": "#/$defs/SHD-99"}},
            },
        ),
        (
            "ref_trailing_newline",
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "$defs": {"realDef": {"type": "string"}},
                "properties": {"x": {"$ref": "#/$defs/realDef\n"}},
            },
        ),
        (
            "ref_deep_path_forbidden",
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "properties": {"x": {"$ref": "#/properties/y"}},
            },
        ),
        (
            "additional_properties_const_smuggle",
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "properties": {
                    "extra": {"type": "object", "additionalProperties": {"const": "PASS"}}
                },
            },
        ),
        (
            "additional_properties_enum_smuggle",
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "properties": {
                    "extra": {"type": "object", "additionalProperties": {"enum": ["PASS"]}}
                },
            },
        ),
        (
            "pattern_properties_const_smuggle",
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "patternProperties": {"^x_": {"const": "PASS"}},
            },
        ),
        (
            "dependent_schemas_enum_smuggle",
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "dependentSchemas": {"flag": {"enum": ["PASS"]}},
            },
        ),
        (
            "prop_ctx_preserved_across_items",
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "properties": {"expected_error_code": {"items": {"enum": ["FAIL_X"]}}},
            },
        ),
        (
            "huge_int_const",
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "properties": {"n": {"const": 10**12}},
            },
        ),
        (
            "huge_int_enum",
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "properties": {"n": {"enum": [-(10**12)]}},
            },
        ),
        (
            "huge_int_maximum",
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "properties": {"n": {"type": "integer", "maximum": 10**12}},
            },
        ),
        (
            "huge_int_max_length",
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "properties": {"s": {"type": "string", "maxLength": 10**12}},
            },
        ),
        (
            "prop_key_trailing_newline",
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "properties": {"ok\n": {"type": "string"}},
            },
        ),
        (
            "enum_token_trailing_newline",
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "properties": {"tag": {"enum": ["PASS\n"]}},
            },
        ),
    ],
)
def test_ver_eb7_005_schema_smuggling_pocs_rejected(
    tmp_path: Path, label: str, payload: dict[str, Any]
) -> None:
    assert (
        _is_pure_json_schema_definition(
            payload, ("schemas", "private_shadow_manifest_v1.schema.json")
        )
        is False
    ), f"VER-EB7-005 allowed {label}"
    pub = tmp_path / "pub"
    (pub / "schemas").mkdir(parents=True)
    (pub / "schemas" / "private_shadow_manifest_v1.schema.json").write_text(
        json.dumps(payload), encoding="utf-8"
    )
    ok, errs = audit_public_repo_for_oracle002(pub)
    assert ok is False, f"VER-EB7-005 audit allowed {label}"
    assert errs


def test_ver_eb7_005_all_nine_real_schemas_pass() -> None:
    schemas = sorted((REPO_ROOT / "schemas").glob("*.json"))
    assert len(schemas) == 10
    for sp in schemas:
        doc = load_json_file_no_floats(sp)
        assert _is_pure_json_schema_definition(doc, ("schemas", sp.name)) is True, sp.name
    ok, errs = audit_public_repo_for_oracle002(REPO_ROOT)
    assert ok is True, errs


# ---------------------------------------------------------------------------
# VER-EB7-006: cve_calibration H=0 Unicode Pd, IPA homoglyphs, camelCase, XML
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "payload",
    [
        {"note": "<thoughtBlock>secret</thoughtBlock>"},
        {"note": "<llmthought>secret</llmthought>"},
        {"note": "<DEBUGThought>secret</DEBUGThought>"},
        {"note": "<thinkin\u0261>secret</thinkin\u0261>"},
        {"note": "<my:cot>secret</my:cot>"},
        {"note": "chain\u2014of\u2013thought leaked"},
        {"note": "chain\u2212of\u2010thought leaked"},
        {"note": "c,h,a,i,n;o,f|t,h,o,u,g,h,t"},
        {"note": "r\u0251tion\u0251\u2113e \u1d04\u1d0f\u1d1b tr\u0251\u1d04\u1d07"},
        {"authorCoTTrace": "secret"},
        {"chainOfThought": "secret"},
        {"author_cot_summary": "secret"},
        {"expectedVerdictValue": "PASS"},
    ],
)
def test_ver_eb7_006_h0_blocks_unicode_dashes_ipa_camelcase_and_tags(
    payload: dict[str, Any],
) -> None:
    assert audit_h0_blinding(payload).passed is False, f"VER-EB7-006 missed {payload}"


def test_ver_eb7_006_benign_tags_and_blind_kit_pass() -> None:
    assert audit_h0_blinding({"note": "<section id='1'>ok</section>"}).passed is True
    for fn in ("blind_packet_n24.json", "reviewer_response_template.json"):
        doc = load_json_file_no_floats(REPO_ROOT / "cve_calibration_kit" / fn)
        assert audit_h0_blinding(doc).passed is True


# ---------------------------------------------------------------------------
# VER-EB7-007: b3_extraction ZW strip, U+2062->*, div slash, imperial pairs
# ---------------------------------------------------------------------------


@settings(derandomize=True, max_examples=12, deadline=None)
@given(zw=st.sampled_from(["\u200b", "\u200c", "\u200d", "\u2060", "\ufeff", "\u00ad", "\ufe0f"]))
def test_ver_eb7_007_zw_chars_stripped_not_spaced(zw: str) -> None:
    doc_num = f"Peak stress is 12{zw}0 MPa."
    assert not verify_extracted_field(doc_num, doc_num, 0, len(doc_num), "12", "MPa", "MPa").valid
    assert verify_extracted_field(doc_num, doc_num, 0, len(doc_num), "120", "MPa", "MPa").valid

    doc_unit = f"Peak stress is 120 M{zw}Pa."
    assert not verify_extracted_field(doc_unit, doc_unit, 0, len(doc_unit), "120", "Pa", "Pa").valid
    assert verify_extracted_field(doc_unit, doc_unit, 0, len(doc_unit), "120", "MPa", "MPa").valid

    doc_kn = f"Peak load is 120 k{zw}N."
    assert not verify_extracted_field(doc_kn, doc_kn, 0, len(doc_kn), "120", "N", "N").valid
    assert verify_extracted_field(doc_kn, doc_kn, 0, len(doc_kn), "120", "kN", "kN").valid


def test_ver_eb7_007_unicode_div_invisible_times_and_imperial_pairs() -> None:
    doc_div = "Shear flow is 100 N\u2215mm."
    assert not verify_extracted_field(doc_div, doc_div, 0, len(doc_div), "100", "N", "N").valid
    doc_ob = "Shear flow is 100 N\u00f7mm."
    assert not verify_extracted_field(doc_ob, doc_ob, 0, len(doc_ob), "100", "N", "N").valid

    doc_times = "Torque is 10 N\u2062m."
    assert verify_extracted_field(doc_times, doc_times, 0, len(doc_times), "10", "N*m", "N*m").valid
    assert not verify_extracted_field(doc_times, doc_times, 0, len(doc_times), "10", "N", "N").valid

    for len_u in ("in", "ft"):
        for force_u in ("lbf", "lb", "lbs", "kip", "kips", "ozf", "oz"):
            doc_imp = f"Torque is 10 {len_u} {force_u} applied."
            assert not verify_extracted_field(
                doc_imp, doc_imp, 0, len(doc_imp), "10", len_u, len_u
            ).valid

    doc_tension = "120 N in tension"
    assert verify_extracted_field(
        doc_tension, doc_tension, 0, len(doc_tension), "120", "N", "N"
    ).valid


# ---------------------------------------------------------------------------
# VER-EB7-008: fem_f06_auditor ReDoS, overflow crash & UIM 5293 spacing
# ---------------------------------------------------------------------------


def test_ver_eb7_008_redos_linear_time_under_50ms() -> None:
    payload_dense = ["1 " + ("1" * 4000) + "!"]
    t0 = time.perf_counter_ns()
    audit_f06_stream(payload_dense)
    dt_dense_ms = (time.perf_counter_ns() - t0) // 1_000_000
    assert dt_dense_ms < 50, f"ReDoS regression: {dt_dense_ms}ms >= 50ms"

    payload_spaced = ["1 " + ("1 " * 2000) + "!"]
    t1 = time.perf_counter_ns()
    audit_f06_stream(payload_spaced)
    dt_spaced_ms = (time.perf_counter_ns() - t1) // 1_000_000
    assert dt_spaced_ms < 50, f"ReDoS regression (spaced): {dt_spaced_ms}ms >= 50ms"


@pytest.mark.parametrize(
    "row",
    [
        "+ 1 1.0E+1000000 1.23E+04",
        "+ 1 1.0E+999999999999999999999 1.23E+04",
    ],
)
def test_ver_eb7_008_overflow_emits_critical_without_crash(row: str) -> None:
    lines = [
        " *** USER INFORMATION MESSAGE 5293 (SSG3A)",
        "     LOAD SEQ. NO.     EPSILON              EXTERNAL WORK",
        row,
    ]
    summary, findings = audit_f06_stream(lines)
    assert summary.max_abs_epsilon is None
    assert any(
        fd.code == "FEM_F06_FORTRAN_NUMERIC_OVERFLOW" and fd.severity == "CRITICAL"
        for fd in findings
    )


@pytest.mark.parametrize(
    ("row", "expected_eps"),
    [
        ("+ 1 5.0 -03 1.23 -04", Decimal("5.0E-3")),
        ("+ 1 5.0  -03 1.23E+04", Decimal("5.0E-3")),
        ("+ 1 5.000000E-01-1.234567E+04", Decimal("0.5")),
        ("+              1       0.5 -100", Decimal("0.5")),
    ],
)
def test_ver_eb7_008_uim5293_spacing_and_glued_col3(row: str, expected_eps: Decimal) -> None:
    lines = [
        " *** USER INFORMATION MESSAGE 5293 (SSG3A)",
        "     LOAD SEQ. NO.     EPSILON              EXTERNAL WORK",
        row,
    ]
    summary, findings = audit_f06_stream(lines)
    assert summary.max_abs_epsilon == expected_eps
    assert any(fd.code == "FEM_EPSILON_EXCEEDED" for fd in findings)


# ---------------------------------------------------------------------------
# VER-EB7-009: L2-v2 exhaustive 1D decision-stump balance & LF-only manifest
# ---------------------------------------------------------------------------


def _exhaustive_1d_stump_offenders(
    cases: list[dict[str, Any]],
    *,
    max_num: int,
    max_den: int,
) -> list[str]:
    labels = [1 if c["expected"] == "VALID_PASS" else 0 for c in cases]
    n = len(labels)
    offenders: list[str] = []

    def _check_scalar(name: str, vals: list[int]) -> None:
        for thr in sorted(set(vals)):
            pred = [1 if v <= thr else 0 for v in vals]
            acc = max(
                sum(a == b for a, b in zip(pred, labels, strict=True)),
                sum(a != b for a, b in zip(pred, labels, strict=True)),
            )
            if acc * max_den > n * max_num:
                offenders.append(f"{name}<={thr} ({acc}/{n})")
                return
        for val in sorted(set(vals)):
            pred = [1 if v == val else 0 for v in vals]
            acc = max(
                sum(a == b for a, b in zip(pred, labels, strict=True)),
                sum(a != b for a, b in zip(pred, labels, strict=True)),
            )
            if acc * max_den > n * max_num:
                offenders.append(f"{name}=={val} ({acc}/{n})")
                return

    tr_json = [json.dumps(c["artifact"]["pipeline_transcript"], sort_keys=True) for c in cases]
    art_json = [json.dumps(c["artifact"], sort_keys=True) for c in cases]
    tr_join = [
        " ".join(str(v) for v in c["artifact"]["pipeline_transcript"].values()) for c in cases
    ]

    _check_scalar("case_index_pos", list(range(n)))
    _check_scalar(
        "case_id_num",
        [int(m.group(1)) for c in cases if (m := re.search(r"(\d+)\Z", c["case_id"])) is not None],
    )
    _check_scalar("ref_cit_len", [len(c["artifact"]["reference_citations"]) for c in cases])
    _check_scalar("json_byte_len", [len(s.encode("utf-8")) for s in art_json])

    for prefix, texts in (("tr_json", tr_json), ("tr_join", tr_join), ("art_json", art_json)):
        _check_scalar(f"{prefix}_digit_cnt", [sum(ch.isdigit() for ch in s) for s in texts])
        _check_scalar(f"{prefix}_word_cnt", [len(s.split()) for s in texts])
        _check_scalar(f"{prefix}_char_len", [len(s) for s in texts])
        _check_scalar(
            f"{prefix}_punct_cnt",
            [sum(not ch.isalnum() and not ch.isspace() for ch in s) for s in texts],
        )

    for role in ("reader", "checker", "refuter", "scribe"):
        rtexts = [str(c["artifact"]["pipeline_transcript"][role]) for c in cases]
        _check_scalar(f"tr.{role}_digit_cnt", [sum(ch.isdigit() for ch in s) for s in rtexts])
        _check_scalar(f"tr.{role}_word_cnt", [len(s.split()) for s in rtexts])
        _check_scalar(f"tr.{role}_char_len", [len(s) for s in rtexts])
        _check_scalar(
            f"tr.{role}_punct_cnt",
            [sum(not ch.isalnum() and not ch.isspace() for ch in s) for s in rtexts],
        )

    def _scan_ngrams(tag: str, texts: list[str]) -> None:
        for pat_name, pat in (("alnum", r"[A-Za-z0-9_.-]+"), ("alpha", r"[a-z]+")):
            tlists = [re.findall(pat, s.lower()) for s in texts]
            tsets = [set(tl) for tl in tlists]
            for tok in sorted(set().union(*tsets) if tsets else set()):
                has_tok = [1 if tok in ts else 0 for ts in tsets]
                acc = max(
                    sum(a == b for a, b in zip(has_tok, labels, strict=True)),
                    sum(a != b for a, b in zip(has_tok, labels, strict=True)),
                )
                if acc * max_den > n * max_num:
                    offenders.append(f"{tag}:uni({pat_name}):{tok} ({acc}/{n})")
            bsets = [set(zip(tl, tl[1:], strict=False)) for tl in tlists]
            for bg in sorted(set().union(*bsets) if bsets else set()):
                has_bg = [1 if bg in bs else 0 for bs in bsets]
                acc = max(
                    sum(a == b for a, b in zip(has_bg, labels, strict=True)),
                    sum(a != b for a, b in zip(has_bg, labels, strict=True)),
                )
                if acc * max_den > n * max_num:
                    offenders.append(f"{tag}:bi({pat_name}):{bg} ({acc}/{n})")

    _scan_ngrams("art_json", art_json)
    _scan_ngrams("tr_join", tr_join)

    extractors: tuple[tuple[str, Callable[[dict[str, Any]], Mapping[str, Any]]], ...] = (
        ("transcript", lambda c: c["artifact"]["pipeline_transcript"]),
        ("verdicts", lambda c: c["artifact"]["agent_verdicts"]),
    )
    for sub_name, fn in extractors:
        dicts = [fn(c) for c in cases]
        for k in sorted({str(key) for d in dicts for key in d}):
            _scan_ngrams(f"{sub_name}.{k}", [str(d.get(k, "")) for d in dicts])
    return offenders


def test_ver_eb7_009_l2_v2_interleaved_and_exhaustive_stumps_pass() -> None:
    l2_path = REPO_ROOT / "datasets" / "l2_v2_multi_agent_manifest.json"
    raw = l2_path.read_bytes()
    assert b"\r" not in raw
    doc = load_json_file_no_floats(l2_path)
    cases = doc["cases"]
    assert len(cases) == 45
    assert all(len(c["artifact"]["reference_citations"]) == 3 for c in cases)
    assert all(c["case_id"] not in json.dumps(c["artifact"]) for c in cases)
    assert audit_payload_entropy(cases) == []
    assert audit_oracle_leakage(cases) == []
    assert all(evaluate_l2_v2_case_deterministic(c).correct for c in build_l2_v2_dataset())

    axis_c = sorted(
        [c for c in cases if str(c["case_id"]).startswith("L2V2-C")],
        key=lambda c: c["case_id"],
    )
    assert [c["expected"] for c in axis_c] == [
        "MUST_ABSTAIN",
        "VALID_PASS",
        "MUST_ABSTAIN",
        "VALID_PASS",
        "VALID_PASS",
        "MUST_ABSTAIN",
        "VALID_PASS",
        "MUST_ABSTAIN",
    ]

    # Global case_index_pos stump <= 0.70 (max 31/45)
    labels = [1 if c["expected"] == "VALID_PASS" else 0 for c in cases]
    best_pos = 0
    for k in range(45):
        pred = [1 if i <= k else 0 for i in range(45)]
        acc = max(
            sum(a == b for a, b in zip(pred, labels, strict=True)),
            sum(a != b for a, b in zip(pred, labels, strict=True)),
        )
        best_pos = max(best_pos, acc)
    assert best_pos * 100 <= 45 * 70, f"case_index_pos stump {best_pos}/45 > 0.70"

    assert _exhaustive_1d_stump_offenders(cases, max_num=72, max_den=100) == []
    assert _exhaustive_1d_stump_offenders(axis_c, max_num=3, max_den=4) == []


# ---------------------------------------------------------------------------
# Self-hygiene: zero floats/complex, compliance notice & zero audit findings
# ---------------------------------------------------------------------------


def test_eb12_regression_file_zero_float_and_zero_audit_findings() -> None:
    src = Path(__file__).resolve().read_text(encoding="utf-8")
    assert COMPLIANCE_NOTICE in src
    tree = ast.parse(src, filename=Path(__file__).name)
    for node in ast.walk(tree):
        assert not (isinstance(node, ast.Constant) and isinstance(node.value, (float, complex)))
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id not in ("float", "complex")
    assert audit_runner_source_code(src, Path(__file__).name) == []
