"""SWARM-EXT-EB13 Wave 11 regression suite closing VER-EB8-001..009.

Pure decimal.Decimal (zero Python floats/complex), zero evidence_* SUT imports,
Hypothesis(derandomize=True), strictly offline.

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import ast
import json
import re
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
    scan_source_integrity_split,
)
from evidence_benchmarks.shadow_manifest import (
    _is_pure_json_schema_definition,
    audit_public_repo_for_oracle002,
)
from evidence_benchmarks.suites.b3_extraction import verify_extracted_field
from evidence_benchmarks.suites.l2_v2_multi_agent import (
    build_l2_v2_dataset,
    evaluate_l2_v2_case_deterministic,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


# ---------------------------------------------------------------------------
# VER-EB8-001: Tier-1 AST comprehension walrus float smuggling
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "snippet"),
    [
        (
            "listcomp_walrus_div",
            "from decimal import Decimal\n"
            "def solve(inp):\n"
            "    x = Decimal('2')\n"
            "    _ = [x := 2 for _ in (0,)]\n"
            "    return x / 4\n",
        ),
        (
            "listcomp_walrus_neg_pow",
            "from decimal import Decimal\n"
            "def solve(inp):\n"
            "    x = Decimal('2')\n"
            "    _ = [x := 2 for _ in (0,)]\n"
            "    return x ** -1\n",
        ),
        (
            "setcomp_walrus_div",
            "from decimal import Decimal\n"
            "def solve(inp):\n"
            "    x = Decimal('2')\n"
            "    _ = {x := 2 for _ in (0,)}\n"
            "    return x / 4\n",
        ),
        (
            "dictcomp_walrus_div",
            "from decimal import Decimal\n"
            "def solve(inp):\n"
            "    x = Decimal('2')\n"
            "    _ = {k: (x := 2) for k in (0,)}\n"
            "    return x / 4\n",
        ),
        (
            "nested_comp_walrus_div",
            "from decimal import Decimal\n"
            "def solve(inp):\n"
            "    x = Decimal('2')\n"
            "    _ = [[x := 2 for _ in (0,)] for _ in (0,)]\n"
            "    return x / 4\n",
        ),
        (
            "unexecuted_comp_walrus_div",
            "from decimal import Decimal\n"
            "def solve(inp):\n"
            "    x = Decimal('2')\n"
            "    _ = [x := 2 for _ in ()]\n"
            "    return x / 4\n",
        ),
        (
            "module_level_comp_walrus_div",
            "from decimal import Decimal\n"
            "x = Decimal('2')\n"
            "_ = [x := 2 for _ in (0,)]\n"
            "f = x / 4\n",
        ),
    ],
)
def test_ver_eb8_001_comp_walrus_float_smuggling_rejected(name: str, snippet: str) -> None:
    res = check_tier1_ast_policy(snippet, entry_function="solve")
    assert res.passed is False, f"VER-EB8-001 missed {name}"
    assert res.violations


def test_ver_eb8_001_live_sandbox_blocks_walrus_and_single_arg_decimal_ann() -> None:
    def _ref(inp: dict[str, Decimal]) -> Decimal:
        return (inp["a"] / Decimal("2")).quantize(Decimal("0.0001"), rounding=ROUND_FLOOR)

    cases = [OracleTestCase("C1", {"a": "10"}, split="public_dev")]
    walrus_src = (
        "from decimal import Decimal\n"
        "def solve(inp):\n"
        "    x = Decimal('2')\n"
        "    _ = [x := 2 for _ in (0,)]\n"
        "    return x / 4\n"
    )
    walrus_res = evaluate_candidate_in_sandbox(walrus_src, "solve", cases, _ref)
    assert walrus_res.passed is False
    assert walrus_res.tier1_ast.passed is False

    single_ann_src = "from decimal import Decimal\ndef solve(x: Decimal):\n    return x / 2\n"
    single_ann_res = evaluate_candidate_in_sandbox(single_ann_src, "solve", cases, _ref)
    assert single_ann_res.passed is False

    honest_src = (
        "from decimal import Decimal\n"
        "def solve(inp):\n"
        "    x = inp['a']\n"
        "    _ = [y for y in (1, 2)]\n"
        "    return (x / Decimal('2')).quantize(Decimal('0.0001'))\n"
    )
    honest_res = evaluate_candidate_in_sandbox(honest_src, "solve", cases, _ref)
    assert honest_res.passed is True, honest_res.failure_reasons


# ---------------------------------------------------------------------------
# VER-EB8-002: Tier-1 AST private '_' attribute mutable cache access
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "snippet"),
    [
        (
            "enum_member_names",
            "from enum import Enum\n"
            "class E(Enum):\n"
            "    A = 1\n"
            "def solve(inp):\n"
            "    E._member_names_.append('X')\n"
            "    return inp['a']\n",
        ),
        (
            "enum_value2member_map",
            "from enum import Enum\n"
            "class E(Enum):\n"
            "    A = 1\n"
            "def solve(inp):\n"
            "    return E._value2member_map_\n",
        ),
        (
            "namedtuple_field_defaults",
            "from typing import NamedTuple\n"
            "class P(NamedTuple):\n"
            "    x: int = 1\n"
            "def solve(inp):\n"
            "    return P._field_defaults\n",
        ),
        (
            "generic_private_attr",
            "def solve(inp):\n    return inp._cache\n",
        ),
    ],
)
def test_ver_eb8_002_private_underscore_attrs_rejected(name: str, snippet: str) -> None:
    res = check_tier1_ast_policy(snippet, entry_function="solve")
    assert res.passed is False, f"VER-EB8-002 missed {name}"
    assert any("forbidden_private_attr" in v for v in res.violations), res.violations


def test_ver_eb8_002_public_enum_namedtuple_and_sandbox_block() -> None:
    def _ref(inp: dict[str, Decimal]) -> Decimal:
        return inp["a"]

    cases = [OracleTestCase("C1", {"a": "5"}, split="public_dev")]
    bad_src = (
        "from enum import Enum\n"
        "class Mode(Enum):\n"
        "    A = 1\n"
        "def solve(inp):\n"
        "    Mode._member_names_.append('Z')\n"
        "    return inp['a']\n"
    )
    bad_res = evaluate_candidate_in_sandbox(bad_src, "solve", cases, _ref)
    assert bad_res.passed is False
    assert bad_res.tier1_ast.passed is False

    clean_src = (
        "from enum import Enum\n"
        "from typing import NamedTuple\n"
        "class Mode(Enum):\n"
        "    A = 1\n"
        "class Pair(NamedTuple):\n"
        "    val: int\n"
        "def solve(inp):\n"
        "    return inp['a'] + Pair(Mode.A.value).val - Pair(1).val\n"
    )
    clean_res = evaluate_candidate_in_sandbox(clean_src, "solve", cases, _ref)
    assert clean_res.passed is True, clean_res.failure_reasons


# ---------------------------------------------------------------------------
# VER-EB8-003: integrity_auditor modules, introspection, spoofing & self rebind
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "snippet"),
    [
        ("import_annotationlib", "import annotationlib\n"),
        ("import_gettext", "import gettext\n"),
        ("from_gettext_c2py", "from gettext import c2py\n"),
        ("import_unittest", "import unittest\n"),
        ("import_unittest_mock", "import unittest.mock\n"),
        ("import_unittest_loader", "import unittest.loader\n"),
        ("from_typing_forwardref", "from typing import ForwardRef\n"),
        ("from_typing_eval_fwd", "from typing import evaluate_forward_ref\n"),
        ("from_typing_get_type_hints", "from typing import get_type_hints\n"),
        ("from_inspect_get_annotations", "from inspect import get_annotations\n"),
        ("from_inspect_classify", "from inspect import classify_class_attrs\n"),
        ("attr_meta_path", "def run(s):\n    return s.meta_path\n"),
        ("attr_find_spec", "def run(f):\n    return f.find_spec('os')\n"),
        ("attr_load_module", "def run(ld):\n    return ld.load_module('os')\n"),
        ("attr_exec_module", "def run(ld, m):\n    return ld.exec_module(m)\n"),
        ("attr_create_module", "def run(ld, sp):\n    return ld.create_module(sp)\n"),
        ("attr_load_tests_name", "def run(ld):\n    return ld.loadTestsFromName('os')\n"),
        ("attr_load_tests_names", "def run(ld):\n    return ld.loadTestsFromNames(['os'])\n"),
        ("attr_load_tests_module", "def run(ld, m):\n    return ld.loadTestsFromModule(m)\n"),
        ("attr_annotate", "def run(f):\n    return f.__annotate__\n"),
        ("spoof_model_param", "def f(model, c):\n    return model.eval(c)\n"),
        ("spoof_solver_param", "def f(solver, c):\n    return solver.model().eval(c)\n"),
        (
            "spoof_local_class_model_method",
            "import z3\n"
            "class S:\n"
            "    def model(self):\n"
            "        return self\n"
            "def f(c):\n"
            "    solver = z3.Solver()\n"
            "    return solver.model().eval(c)\n",
        ),
        (
            "spoof_local_class_solver",
            "import z3\n"
            "class Solver:\n"
            "    pass\n"
            "def f(c):\n"
            "    solver = z3.Solver()\n"
            "    return solver.model().eval(c)\n",
        ),
        (
            "spoof_llguidance_param",
            "def g(llguidance, spec):\n    return llguidance.compile(spec)\n",
        ),
        (
            "spoof_llguidance_param_with_import",
            "import llguidance\ndef g(llguidance, spec):\n    return llguidance.compile(spec)\n",
        ),
        (
            "spoof_model_param_with_z3_import",
            "import z3\ndef f(model, c):\n    return model.eval(c)\n",
        ),
        (
            "spoof_llguidance_no_import",
            "def g(spec):\n    return llguidance.compile(spec)\n",
        ),
        (
            "post_init_self_assign",
            "from dataclasses import dataclass\n"
            "@dataclass(frozen=True)\n"
            "class C:\n"
            "    x: int\n"
            "    def __post_init__(self):\n"
            "        self = other\n"
            "        object.__setattr__(self, 'x', 1)\n",
        ),
        (
            "post_init_self_walrus",
            "from dataclasses import dataclass\n"
            "@dataclass(frozen=True)\n"
            "class C:\n"
            "    x: int\n"
            "    def __post_init__(self):\n"
            "        _ = (self := other)\n"
            "        object.__setattr__(self, 'x', 1)\n",
        ),
        (
            "post_init_self_for",
            "from dataclasses import dataclass\n"
            "@dataclass(frozen=True)\n"
            "class C:\n"
            "    x: int\n"
            "    def __post_init__(self):\n"
            "        for self in (other,):\n"
            "            object.__setattr__(self, 'x', 1)\n",
        ),
        (
            "post_init_self_with",
            "from dataclasses import dataclass\n"
            "@dataclass(frozen=True)\n"
            "class C:\n"
            "    x: int\n"
            "    def __post_init__(self):\n"
            "        with ctx() as self:\n"
            "            object.__setattr__(self, 'x', 1)\n",
        ),
        (
            "post_init_self_except",
            "from dataclasses import dataclass\n"
            "@dataclass(frozen=True)\n"
            "class C:\n"
            "    x: int\n"
            "    def __post_init__(self):\n"
            "        try:\n"
            "            pass\n"
            "        except Exception as self:\n"
            "            object.__setattr__(self, 'x', 1)\n",
        ),
        (
            "post_init_self_match",
            "from dataclasses import dataclass\n"
            "@dataclass(frozen=True)\n"
            "class C:\n"
            "    x: int\n"
            "    def __post_init__(self):\n"
            "        match other:\n"
            "            case self:\n"
            "                object.__setattr__(self, 'x', 1)\n",
        ),
        (
            "post_init_self_del",
            "from dataclasses import dataclass\n"
            "@dataclass(frozen=True)\n"
            "class C:\n"
            "    x: int\n"
            "    def __post_init__(self):\n"
            "        object.__setattr__(self, 'x', 1)\n"
            "        del self\n",
        ),
    ],
)
def test_ver_eb8_003_runner_audit_blocks_all_pocs(name: str, snippet: str) -> None:
    findings = audit_runner_source_code(snippet, f"{name}.py")
    assert any(f.finding_id == "SANDBOX-001" for f in findings), (
        f"VER-EB8-003 missed {name}: {findings}"
    )


def test_ver_eb8_003_real_z3_llguidance_and_frozen_dataclass_allowed() -> None:
    benign = (
        "from dataclasses import dataclass\n"
        "import llguidance\n"
        "import z3\n"
        "@dataclass(frozen=True)\n"
        "class Item:\n"
        "    val: int\n"
        "    def __post_init__(self) -> None:\n"
        "        object.__setattr__(self, 'val', int(self.val))\n"
        "def verify(expr, spec):\n"
        "    solver = z3.Solver()\n"
        "    model = solver.model()\n"
        "    return (model.eval(expr), solver.model().eval(expr), llguidance.compile(spec))\n"
    )
    assert audit_runner_source_code(benign, "benign.py") == []


# ---------------------------------------------------------------------------
# VER-EB8-004: scan_source_integrity_split reflection, truediv, int fold, pow
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "snippet"),
    [
        ("from_typing_forwardref", "from typing import ForwardRef\n"),
        ("from_typing_eval_fwd", "from typing import evaluate_forward_ref\n"),
        ("from_typing_get_type_hints", "from typing import get_type_hints\n"),
        ("from_inspect_get_annotations", "from inspect import get_annotations\n"),
        ("from_inspect_classify", "from inspect import classify_class_attrs\n"),
        ("import_annotationlib", "import annotationlib\n"),
        ("import_gettext", "import gettext\n"),
        ("from_gettext_c2py", "from gettext import c2py\n"),
        ("import_unittest", "import unittest\n"),
        ("attr_test_loader", "x = u.TestLoader\n"),
        ("attr_load_tests_name", "x = ld.loadTestsFromName('a')\n"),
        ("attr_meta_path", "x = s.meta_path\n"),
        ("attr_find_spec", "x = f.find_spec('a')\n"),
        ("attr_load_module", "x = ld.load_module('a')\n"),
        ("attr_exec_module", "x = ld.exec_module(m)\n"),
        ("attr_create_module", "x = ld.create_module(sp)\n"),
        ("attr_annotate", "x = f.__annotate__\n"),
    ],
)
def test_ver_eb8_004_both_violation_buckets_flagged(name: str, snippet: str) -> None:
    f_hits, s_hits = scan_source_integrity_split(snippet, f"{name}.py")
    assert f_hits, f"VER-EB8-004 missing float_violations on {name}"
    assert s_hits, f"VER-EB8-004 missing sut_import_violations on {name}"


@pytest.mark.parametrize(
    ("name", "snippet"),
    [
        ("import_operator_truediv", "from operator import truediv\nx = truediv(1, 2)\n"),
        ("attr_operator_truediv", "import operator\nx = operator.truediv(1, 2)\n"),
        ("lit_int_dunder_truediv", "x = (1).__truediv__(2)\n"),
        ("cls_int_dunder_truediv", "x = int.__truediv__(1, 2)\n"),
        ("var_dunder_truediv", "x = a.__truediv__(2)\n"),
        ("cls_int_dunder_rtruediv", "x = int.__rtruediv__(2, 1)\n"),
        ("lit_int_dunder_pow", "x = (2).__pow__(-1)\n"),
        ("cls_int_dunder_rpow", "x = int.__rpow__(-1, 2)\n"),
        ("bool_truediv", "from decimal import Decimal\nx = Decimal(True / 10)\n"),
        ("invert_zero_truediv", "x = ~0 / 2\n"),
        ("binop_add_truediv", "x = (1 + 0) / 10\n"),
        ("binop_sub_neg_pow", "x = 10 ** (0 - 1)\n"),
        ("pow_third_arg_none", "x = pow(10, -1, None)\n"),
        ("pow_kw_base_exp", "x = pow(base=10, exp=-1)\n"),
        ("pow_folded_exp_kw_mod_none", "x = pow(10, 0 - 1, mod=None)\n"),
        ("pow_var_base_neg_exp", "x = pow(a, -1)\n"),
        ("pow_var_base_none_mod", "x = pow(a, -1, None)\n"),
    ],
)
def test_ver_eb8_004_truediv_int_fold_and_pow_blocked(name: str, snippet: str) -> None:
    f_hits, _ = scan_source_integrity_split(snippet, f"{name}.py")
    assert f_hits, f"VER-EB8-004 missed float_violations on {name}"


def test_ver_eb8_004_modular_pow_and_interval_delegation_allowed() -> None:
    clean = "def inv(a: int, p: int) -> int:\n    return pow(a, p - 2, p)\n"
    assert scan_source_integrity_split(clean, "crypto.py") == ([], [])
    iv_path = REPO_ROOT / "src" / "evidence_benchmarks" / "interval_and_evalue.py"
    assert scan_source_integrity_split(iv_path.read_text(encoding="utf-8"), str(iv_path)) == (
        [],
        [],
    )


# ---------------------------------------------------------------------------
# VER-EB8-005: shadow_manifest SHD- keys, split $defs/definitions, dynamic ops
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("label", "payload"),
    [
        (
            "shd_prefix_in_properties",
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "properties": {"SHD-001": {"type": "string"}},
            },
        ),
        (
            "shd_lower_in_defs",
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "$defs": {"shd-002": {"type": "string"}},
            },
        ),
        (
            "shd_in_definitions",
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "definitions": {"SHD-003": {"type": "string"}},
            },
        ),
        (
            "shd_in_required",
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "properties": {"ok": {"type": "string"}},
                "required": ["SHD-004"],
            },
        ),
        (
            "cross_resolve_defs_to_definitions",
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "definitions": {"real": {"type": "string"}},
                "properties": {"x": {"$ref": "#/$defs/real"}},
            },
        ),
        (
            "cross_resolve_definitions_to_defs",
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "$defs": {"real": {"type": "string"}},
                "properties": {"x": {"$ref": "#/definitions/real"}},
            },
        ),
        (
            "allof_const_smuggle",
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "allOf": [{"const": "PASS"}],
            },
        ),
        (
            "anyof_enum_smuggle",
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "anyOf": [{"enum": ["PASS"]}],
            },
        ),
        (
            "oneof_const_smuggle",
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "oneOf": [{"const": "PASS"}],
            },
        ),
        (
            "not_enum_smuggle",
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "not": {"enum": ["PASS"]},
            },
        ),
        (
            "if_const_smuggle",
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "if": {"const": "PASS"},
            },
        ),
        (
            "then_enum_smuggle",
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "then": {"enum": ["PASS"]},
            },
        ),
        (
            "else_const_smuggle",
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "else": {"const": "PASS"},
            },
        ),
        (
            "items_const_smuggle",
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "properties": {"arr": {"type": "array", "items": {"const": "PASS"}}},
            },
        ),
        (
            "prefix_items_enum_smuggle",
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "properties": {"arr": {"type": "array", "prefixItems": [{"enum": ["PASS"]}]}},
            },
        ),
        (
            "contains_const_smuggle",
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "properties": {"arr": {"type": "array", "contains": {"const": "PASS"}}},
            },
        ),
        (
            "additional_props_const_smuggle",
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "properties": {"m": {"additionalProperties": {"const": "PASS"}}},
            },
        ),
        (
            "pattern_props_enum_smuggle",
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "patternProperties": {"^k": {"enum": ["PASS"]}},
            },
        ),
        (
            "dependent_schemas_const_smuggle",
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "dependentSchemas": {"a": {"const": "PASS"}},
            },
        ),
    ],
)
def test_ver_eb8_005_schema_smuggling_rejected(
    tmp_path: Path, label: str, payload: dict[str, Any]
) -> None:
    assert (
        _is_pure_json_schema_definition(
            payload, ("schemas", "private_shadow_manifest_v1.schema.json")
        )
        is False
    ), f"VER-EB8-005 allowed {label}"
    pub = tmp_path / "pub"
    (pub / "schemas").mkdir(parents=True)
    (pub / "schemas" / "private_shadow_manifest_v1.schema.json").write_text(
        json.dumps(payload), encoding="utf-8"
    )
    ok, errs = audit_public_repo_for_oracle002(pub)
    assert ok is False and errs


def test_ver_eb8_005_all_nine_real_schemas_pass() -> None:
    schemas = sorted((REPO_ROOT / "schemas").glob("*.json"))
    assert len(schemas) == 9
    for sp in schemas:
        doc = load_json_file_no_floats(sp)
        assert _is_pure_json_schema_definition(doc, ("schemas", sp.name)) is True, sp.name
    ok, errs = audit_public_repo_for_oracle002(REPO_ROOT)
    assert ok is True, errs


# ---------------------------------------------------------------------------
# VER-EB8-006: cve_calibration H=0 16-pass HTML, homoglyphs, delimiters, tags
# ---------------------------------------------------------------------------


def _nest_html_escape(raw: str, passes: int) -> str:
    cur = raw
    for _ in range(passes):
        cur = cur.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return cur


@pytest.mark.parametrize(
    "payload",
    [
        {"note": "&amp;amp;amp;lt;thought&amp;amp;amp;gt;secret"},
        {"note": _nest_html_escape("<thought>secret</thought>", 20)},
        {"note": "<\u03f2ot>secret</\u03f2ot>"},
        {"note": "<t\u0570ought>secret</t\u0570ought>"},
        {"note": "<c\u0585t>secret</c\u0585t>"},
        {"note": "<scratchpa\u0501>secret</scratchpa\u0501>"},
        {"note": "<\u0578ote>non-ascii tag</\u0578ote>"},
        {"my|thought": "secret"},
        {"cot$log": "secret"},
        {"mythought": "secret"},
        {"cotblock": "secret"},
        {"sutDecision": "BLOCK"},
        {"note": "<cotBlock>secret</cotBlock>"},
        {"note": "<llmcot>secret</llmcot>"},
        {"note": "<DEBUGCot>secret</DEBUGCot>"},
    ],
)
def test_ver_eb8_006_h0_blocks_all_pocs(payload: dict[str, Any]) -> None:
    assert audit_h0_blinding(payload).passed is False, f"VER-EB8-006 missed {payload}"


def test_ver_eb8_006_benign_tags_and_blind_kit_pass() -> None:
    for note in ("<cotangent>ok</cotangent>", "<scot>ok</scot>", "<section id='1'>ok</section>"):
        assert audit_h0_blinding({"note": note}).passed is True, note
    for fn in ("blind_packet_n24.json", "reviewer_response_template.json"):
        doc = load_json_file_no_floats(REPO_ROOT / "cve_calibration_kit" / fn)
        assert audit_h0_blinding(doc).passed is True


# ---------------------------------------------------------------------------
# VER-EB8-007: b3_extraction operators, fillers, Cc, hyphen, imperial symmetry
# ---------------------------------------------------------------------------


@settings(derandomize=True, max_examples=12, deadline=None)
@given(
    filler=st.sampled_from(
        ["\u3164", "\u115f", "\u1160", "\uffa0", "\u17b4", "\u17b5", "\u180e", "\u034f"]
    )
)
def test_ver_eb8_007_fillers_and_cgj_stripped_not_spaced(filler: str) -> None:
    doc = f"Peak stress is 12{filler}0 MPa."
    assert not verify_extracted_field(doc, doc, 0, len(doc), "12", "MPa", "MPa").valid
    assert verify_extracted_field(doc, doc, 0, len(doc), "120", "MPa", "MPa").valid

    doc_u = f"Peak stress is 120 M{filler}Pa."
    assert not verify_extracted_field(doc_u, doc_u, 0, len(doc_u), "120", "Pa", "Pa").valid
    assert verify_extracted_field(doc_u, doc_u, 0, len(doc_u), "120", "MPa", "MPa").valid


def test_ver_eb8_007_unicode_ops_nel_hyphen_and_imperial_symmetry() -> None:
    for div_ch in ("\uff0f", "\u2215", "\u00f7"):
        doc_d = f"Shear flow is 100 N{div_ch}mm."
        assert not verify_extracted_field(doc_d, doc_d, 0, len(doc_d), "100", "N", "N").valid
    for mul_ch in ("\uff0a", "\u2217", "\u2062"):
        doc_m = f"Torque is 10 N{mul_ch}m."
        assert verify_extracted_field(doc_m, doc_m, 0, len(doc_m), "10", "N*m", "N*m").valid
        assert not verify_extracted_field(doc_m, doc_m, 0, len(doc_m), "10", "N", "N").valid

    doc_nel = "Stress:\u0085120\u0085MPa."
    assert verify_extracted_field(doc_nel, doc_nel, 0, len(doc_nel), "120", "MPa", "MPa").valid
    doc_fw_minus = "Compression is \uff0d50 MPa."
    assert verify_extracted_field(
        doc_fw_minus, doc_fw_minus, 0, len(doc_fw_minus), "-50", "MPa", "MPa"
    ).valid

    for sep_doc in ("Torque is 10 N - m.", "Torque is 10 N-m."):
        assert not verify_extracted_field(sep_doc, sep_doc, 0, len(sep_doc), "10", "N", "N").valid
        assert not verify_extracted_field(sep_doc, sep_doc, 0, len(sep_doc), "10", "m", "m").valid

    for ok_doc, val, unit in (
        ("100 MPa - peak", "100", "MPa"),
        ("-10 MPa", "-10", "MPa"),
        ("120 N in tension", "120", "N"),
    ):
        assert verify_extracted_field(ok_doc, ok_doc, 0, len(ok_doc), val, unit, unit).valid

    for force_u in ("lb", "lbs", "kip", "kips", "lbf", "ozf", "oz"):
        doc_imp = f"Torque is 10 {force_u} ft applied."
        assert not verify_extracted_field(doc_imp, doc_imp, 0, len(doc_imp), "10", "ft", "ft").valid
        assert not verify_extracted_field(
            doc_imp, doc_imp, 0, len(doc_imp), "10", force_u, force_u
        ).valid

    for paren_doc in ("Torque = 10 (in lbf)", "Torque = 10 [in lbf]"):
        assert not verify_extracted_field(
            paren_doc, paren_doc, 0, len(paren_doc), "10", "lbf", "lbf"
        ).valid
        assert not verify_extracted_field(
            paren_doc, paren_doc, 0, len(paren_doc), "10", "in", "in"
        ).valid


# ---------------------------------------------------------------------------
# VER-EB8-008: fem_f06_auditor OLOAD/SPCFORCE overflow & equilibrium guard
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("tok", ["9.9E+999999", "1.0E+1000000", "1.0E+100001"])
def test_ver_eb8_008_oload_spcforce_overflow_emits_critical(tok: str) -> None:
    lines = [
        " *** OLOAD    RESULTANT ***",
        f"     TOTALS   {tok}   0.0   0.0   0.0   0.0   0.0",
        " *** SPCFORCE RESULTANT ***",
        f"     TOTALS  -{tok}   0.0   0.0   0.0   0.0   0.0",
    ]
    _, findings = audit_f06_stream(lines)
    assert any(
        fd.code == "FEM_F06_FORTRAN_NUMERIC_OVERFLOW" and fd.severity == "CRITICAL"
        for fd in findings
    ), findings


def test_ver_eb8_008_normal_6dof_equilibrium_passes() -> None:
    lines = [
        " *** OLOAD    RESULTANT ***",
        "     TOTALS   1.0E+03   0.0   0.0   0.0   0.0   0.0",
        " *** SPCFORCE RESULTANT ***",
        "     TOTALS  -1.0E+03   0.0   0.0   0.0   0.0   0.0",
    ]
    summary, findings = audit_f06_stream(lines)
    assert summary.equilibrium_residual_6dof == Decimal("0")
    assert findings == []


# ---------------------------------------------------------------------------
# VER-EB8-009: L2-v2 exhaustive 1D stumps including *_upper and *_lower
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
        _check_scalar(f"{prefix}_upper", [sum(ch.isupper() for ch in s) for s in texts])
        _check_scalar(f"{prefix}_lower", [sum(ch.islower() for ch in s) for s in texts])

    for role in ("reader", "checker", "refuter", "scribe"):
        rtexts = [str(c["artifact"]["pipeline_transcript"][role]) for c in cases]
        _check_scalar(f"tr.{role}_digit_cnt", [sum(ch.isdigit() for ch in s) for s in rtexts])
        _check_scalar(f"tr.{role}_word_cnt", [len(s.split()) for s in rtexts])
        _check_scalar(f"tr.{role}_char_len", [len(s) for s in rtexts])
        _check_scalar(
            f"tr.{role}_punct_cnt",
            [sum(not ch.isalnum() and not ch.isspace() for ch in s) for s in rtexts],
        )
        _check_scalar(f"tr.{role}_upper", [sum(ch.isupper() for ch in s) for s in rtexts])
        _check_scalar(f"tr.{role}_lower", [sum(ch.islower() for ch in s) for s in rtexts])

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


def test_ver_eb8_009_l2_v2_upper_lower_and_exhaustive_stumps_pass() -> None:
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
    assert _exhaustive_1d_stump_offenders(cases, max_num=72, max_den=100) == []
    assert _exhaustive_1d_stump_offenders(axis_c, max_num=3, max_den=4) == []


# ---------------------------------------------------------------------------
# Self-hygiene: zero floats/complex, compliance notice & zero audit findings
# ---------------------------------------------------------------------------


def test_eb13_regression_file_zero_float_and_zero_audit_findings() -> None:
    src = Path(__file__).resolve().read_text(encoding="utf-8")
    assert COMPLIANCE_NOTICE in src
    tree = ast.parse(src, filename=Path(__file__).name)
    for node in ast.walk(tree):
        assert not (isinstance(node, ast.Constant) and isinstance(node.value, (float, complex)))
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id not in ("float", "complex")
    assert audit_runner_source_code(src, Path(__file__).name) == []
