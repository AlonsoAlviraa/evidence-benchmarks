"""SWARM-EXT-EB9 Wave 7 regression suite closing VER-EB4-001..011.

Pure decimal.Decimal (zero Python floats/complex), zero evidence_* SUT imports,
Hypothesis(derandomize=True), strictly offline.

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import ast
import json
import re
import sys
from collections.abc import Callable, Mapping
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from evidence_benchmarks.cve_calibration import (
    audit_h0_blinding,
    load_json_file_no_floats,
)
from evidence_benchmarks.fem_f06_auditor import (
    audit_f06_stream,
    audit_fem_pair,
    parse_nastran_decimal,
)
from evidence_benchmarks.integrity_auditor import audit_runner_source_code
from evidence_benchmarks.oracle_contract import (
    check_tier1_ast_policy,
    scan_source_integrity,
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
# VER-EB4-001: param0 mutation/get, : Decimal defaults, PEP 695, decimal.Decimal
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "snippet"),
    [
        (
            "param0_subscript_store",
            "def solve(inp):\n    inp['a'] = 1\n    return inp['a'] / 2\n",
        ),
        (
            "param0_subscript_del",
            "def solve(inp):\n    del inp['a']\n    return inp['a'] / 2\n",
        ),
        (
            "param0_subscript_augassign",
            "def solve(inp):\n    inp['a'] += 1\n    return inp['a'] / 2\n",
        ),
        (
            "param0_nested_subscript_store",
            "def solve(inp):\n    inp['a']['b'] = 1\n    return inp['a'] / 2\n",
        ),
        (
            "param0_alias_subscript_store",
            "def solve(inp):\n    d = inp\n    d['a'] = 1\n    return inp['a'] / 2\n",
        ),
        (
            "param0_update_method",
            "def solve(inp):\n    inp.update({'a': 1})\n    return inp['a'] / 2\n",
        ),
        (
            "param0_setdefault_method",
            "def solve(inp):\n    inp.setdefault('a', 1)\n    return inp['a'] / 2\n",
        ),
        (
            "param0_pop_method",
            "def solve(inp):\n    inp.pop('a')\n    return inp['a'] / 2\n",
        ),
        (
            "param0_popitem_method",
            "def solve(inp):\n    inp.popitem()\n    return inp['a'] / 2\n",
        ),
        (
            "param0_clear_method",
            "def solve(inp):\n    inp.clear()\n    return inp['a'] / 2\n",
        ),
        (
            "param0_update_alias",
            "def solve(inp):\n    u = inp.update\n    return inp['a'] / 2\n",
        ),
        (
            "param0_get_starred",
            "def solve(inp):\n    return inp.get(*('a', 1)) / 2\n",
        ),
        (
            "param0_get_keyword_default",
            "def solve(inp):\n    return inp.get('a', default=1) / 2\n",
        ),
        (
            "entrypoint_decimal_non_decimal_default",
            "from decimal import Decimal\ndef solve(a: Decimal = 1):\n    return a / 2\n",
        ),
        (
            "entrypoint_decimal_kwonly_int_default",
            "from decimal import Decimal\ndef solve(inp, *, a: Decimal = 1):\n    return a / 2\n",
        ),
        (
            "pep695_func_typevar_bound_div",
            "def solve[T: (1 / 2)](inp):\n    return inp['x']\n",
        ),
        (
            "pep695_class_typevar_bound_call",
            "def mk():\n    return int\nclass C[T: mk()]:\n    pass\n"
            "def solve(inp):\n    return inp['x']\n",
        ),
        (
            "pep695_typealias_typevar_bound_div",
            "type Alias[T: (1 / 2)] = int\ndef solve(inp):\n    return inp['x']\n",
        ),
        (
            "shadowed_decimal_module_div",
            "import decimal\ndef solve(inp):\n    decimal = 1\n"
            "    return decimal.Decimal('1') / 2\n",
        ),
    ],
)
def test_ver_eb4_001_bypasses_blocked(name: str, snippet: str) -> None:
    res = check_tier1_ast_policy(snippet, entry_function="solve")
    assert res.passed is False, f"VER-EB4-001 missed {name}"
    assert res.violations


def test_ver_eb4_001_decimal_module_and_valid_default_allowed() -> None:
    mod_src = "import decimal\ndef solve(inp):\n    return decimal.Decimal('1') / 2\n"
    def_src = (
        "from decimal import Decimal\ndef solve(a: Decimal = Decimal('1')):\n    return a / 2\n"
    )
    assert check_tier1_ast_policy(mod_src, entry_function="solve").passed is True
    assert check_tier1_ast_policy(def_src, entry_function="solve").passed is True


# ---------------------------------------------------------------------------
# VER-EB4-002: non-function mutable containers, MatchStar/Mapping, ExceptHandler
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "snippet"),
    [
        ("module_match_subject_list", "match []:\n    case _:\n        pass\n"),
        ("module_for_iter_list", "for _ in []:\n    pass\n"),
        ("module_if_test_list", "if []:\n    pass\n"),
        ("module_while_test_list", "while []:\n    pass\n"),
        ("module_with_context_list", "with []:\n    pass\n"),
        (
            "class_if_test_dict",
            "class C:\n    if {}:\n        pass\n",
        ),
        (
            "module_match_star",
            "match (1, 2):\n    case [*r]:\n        pass\n",
        ),
        (
            "module_match_mapping",
            "match 1:\n    case {**r}:\n        pass\n",
        ),
        (
            "module_except_binding",
            "try:\n    1 // 0\nexcept ZeroDivisionError as _e:\n    _EXC = _e\n",
        ),
        (
            "class_except_binding",
            "class C:\n    try:\n        1 // 0\n"
            "    except ZeroDivisionError as _e:\n        _EXC = _e\n",
        ),
        (
            "closure_capture_match_as",
            "def solve(inp):\n    match {}:\n        case x:\n"
            "            def inner(v):\n                return x\n"
            "            return inner(inp['a'])\n",
        ),
        (
            "closure_capture_match_star",
            "def solve(inp):\n    match (1, 2):\n        case [*rest]:\n"
            "            def inner(v):\n                return rest\n"
            "            return inner(inp['a'])\n",
        ),
        (
            "closure_capture_match_mapping",
            "def solve(inp):\n    match inp:\n        case {**rest}:\n"
            "            def inner(v):\n                return rest\n"
            "            return inner(inp['a'])\n",
        ),
        (
            "closure_capture_except_name",
            "def solve(inp):\n    try:\n        1 // 0\n"
            "    except ZeroDivisionError as exc:\n"
            "        def inner(v):\n            return exc\n        return inner(inp['a'])\n",
        ),
    ],
)
def test_ver_eb4_002_non_function_and_closure_captures_blocked(name: str, snippet: str) -> None:
    res = check_tier1_ast_policy(snippet, entry_function="solve")
    assert res.passed is False, f"VER-EB4-002 missed {name}"
    assert res.violations


# ---------------------------------------------------------------------------
# VER-EB4-003: integrity_auditor.py exec modules, introspection, deep .os.<exec>
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "snippet"),
    [
        ("import_timeit", "import timeit\n"),
        ("import_cProfile", "import cProfile\n"),
        ("import_profile", "import profile\n"),
        ("import_bdb", "import bdb\n"),
        ("import_trace", "import trace\n"),
        ("import_doctest", "import doctest\n"),
        ("import_pydoc", "import pydoc\n"),
        (
            "getattr_gc_get_objects",
            "import gc\ndef run():\n    return getattr(gc, 'get_objects')()\n",
        ),
        (
            "getattr_inspect_currentframe",
            "import inspect\ndef run():\n    return getattr(inspect, 'currentframe')()\n",
        ),
        (
            "attrgetter_currentframe",
            "import inspect, operator\n"
            "def run():\n    return operator.attrgetter('currentframe')(inspect)()\n",
        ),
        ("os_path_os_system", "import os.path\ndef run():\n    return os.path.os.system('id')\n"),
        ("pathlib_os_system", "import pathlib\ndef run():\n    return pathlib.os.system('id')\n"),
        ("shutil_os_system", "import shutil\ndef run():\n    return shutil.os.system('id')\n"),
        (
            "pathlib_os_alias_system",
            "import pathlib\ndef run():\n    p = pathlib.os\n    return p.system('id')\n",
        ),
    ],
)
def test_ver_eb4_003_blocks_all_new_sandbox_bypasses(name: str, snippet: str) -> None:
    findings = audit_runner_source_code(snippet, f"{name}.py")
    assert any(f.finding_id == "SANDBOX-001" for f in findings), (
        f"VER-EB4-003 missed {name}: {findings}"
    )


def test_ver_eb4_003_benign_system_data_attribute_clean() -> None:
    """Updated for R13-R15 contract: bare `param.system` is blocked; @dataclass f-string is safe."""
    untyped = "def label(unit_spec):\n    return unit_spec.system\n"
    assert any(f.finding_id == "SANDBOX-001" for f in audit_runner_source_code(untyped, "u.py"))
    benign = (
        "from dataclasses import dataclass\n"
        "@dataclass(frozen=True)\n"
        "class UnitSpec:\n"
        "    system: str\n"
        "    def label(self) -> str:\n"
        "        return f'{self.system}'\n"
    )
    assert audit_runner_source_code(benign, "benign_system.py") == []


# ---------------------------------------------------------------------------
# VER-EB4-004: fem_f06_auditor.py _SCI_NUM_RE spacing fix
# ---------------------------------------------------------------------------


def test_ver_eb4_004_unbalanced_f06_spacing_never_merges_numbers(tmp_path: Path) -> None:
    bdf_file = tmp_path / "minimal.bdf"
    f06_file = tmp_path / "unbal.f06"
    bdf_file.write_text(
        "SOL 101\nCEND\nSUBCASE 1\n  SPC = 1\n  LOAD = 1\nBEGIN BULK\n"
        "GRID    1               0.0     0.0     0.0\n"
        "SPC1    1       123456  1\n"
        "FORCE   1       1       0       500.0   1.0     0.0     0.0\n"
        "ENDDATA\n",
        encoding="utf-8",
    )
    f06_lines = [
        "0    SUBCASE 1",
        "                                                   OLOAD    RESULTANT",
        "            TOTALS  0.0   0.0   0.0   0.0   0.0   0.0",
        "                                                   SPCFORCE RESULTANT",
        "            TOTALS  0.0   -500.0   0.0   0.0   0.0   0.0",
    ]
    f06_file.write_text("\n".join(f06_lines) + "\n", encoding="utf-8")

    f06_sum, f06_findings = audit_f06_stream(f06_lines)
    assert f06_sum.equilibrium_residual_6dof == Decimal("500")
    assert any(fd.code == "FEM_EQUILIBRIUM_6DOF_VIOLATION" for fd in f06_findings)

    pair_rep = audit_fem_pair(bdf_file, f06_file)
    assert pair_rep.passed is False
    assert pair_rep.f06_summary is not None
    assert pair_rep.f06_summary.equilibrium_residual_6dof == Decimal("500")

    # Compact NASTRAN scientific notation still parses properly
    assert parse_nastran_decimal("7.17+4") == Decimal("7.17E+4")
    assert parse_nastran_decimal("1.23 -4") == Decimal("1.23E-4")


# ---------------------------------------------------------------------------
# VER-EB4-005: cve_calibration.py H=0 namespaced tags, dotted tags, keys
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "payload",
    [
        {"note": "<ai:thought>hidden</ai:thought>"},
        {"note": "<model:thinking>hidden</model:thinking>"},
        {"note": "<t.h.o.u.g.h.t>hidden</t.h.o.u.g.h.t>"},
        {"my_rationale": "hidden"},
        {"model_verdict": "PASS"},
        {"llm_verdict": "PASS"},
        {"agent_verdict": "PASS"},
        {"predicted_verdict": "PASS"},
        {"sut_explanation": "hidden"},
        {"rationale_valid": "non-bool explanation"},
    ],
)
def test_ver_eb4_005_h0_blocks_namespaced_dotted_and_verdict_keys(
    payload: dict[str, Any],
) -> None:
    assert audit_h0_blinding(payload).passed is False, f"VER-EB4-005 missed {payload}"


def test_ver_eb4_005_rationale_valid_bool_and_blind_kit_remain_clean() -> None:
    assert audit_h0_blinding({"rationale_valid": True}).passed is True
    for fn in ("blind_packet_n24.json", "reviewer_response_template.json"):
        doc = load_json_file_no_floats(REPO_ROOT / "cve_calibration_kit" / fn)
        assert audit_h0_blinding(doc).passed is True


# ---------------------------------------------------------------------------
# VER-EB4-006 & VER-EB4-011: shadow_manifest.py smuggling & 9/9 real schemas
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("label", "payload"),
    [
        (
            "id_data_uri_base64",
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "$id": "data:text/plain;base64,U0hELTE=",
            },
        ),
        (
            "id_oracle_token",
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "$id": "https://example.org/oracle_answer=PASS",
            },
        ),
        (
            "id_long_encoded_segment",
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "$id": "https://example.org/" + ("A" * 48),
            },
        ),
        (
            "pattern_json_object",
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "pattern": '{ "a" : 1 }',
            },
        ),
        (
            "pattern_json_array",
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "pattern": "[ 1, 2 ]",
            },
        ),
        (
            "root_cases_list",
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "cases": [],
            },
        ),
        (
            "properties_expected_const",
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "properties": {"expected": {"const": "PASS"}},
            },
        ),
        (
            "properties_private_seed",
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "properties": {"private_seed": {"type": "string"}},
            },
        ),
    ],
)
def test_ver_eb4_006_schema_smuggling_rejected(
    tmp_path: Path, label: str, payload: dict[str, Any]
) -> None:
    pub = tmp_path / "pub"
    (pub / "schemas").mkdir(parents=True)
    (pub / "schemas" / "private_shadow_manifest_v1.schema.json").write_text(
        json.dumps(payload), encoding="utf-8"
    )
    ok, errs = audit_public_repo_for_oracle002(pub)
    assert ok is False, f"VER-EB4-006 allowed {label}"
    assert errs


def test_ver_eb4_011_all_nine_real_schemas_return_true() -> None:
    schemas = sorted((REPO_ROOT / "schemas").glob("*.json"))
    assert len(schemas) == 10
    for sp in schemas:
        doc = load_json_file_no_floats(sp)
        assert _is_pure_json_schema_definition(doc, ("schemas", sp.name)) is True, sp.name
    ok, errs = audit_public_repo_for_oracle002(REPO_ROOT)
    assert ok is True, errs


# ---------------------------------------------------------------------------
# VER-EB4-007: decision-stump, json_byte_len & case_id leak audit (S37/L1/L2/L3/L4)
# ---------------------------------------------------------------------------


def _try_dec(val: Any) -> Decimal | None:
    try:
        dec = Decimal(str(val))
        return dec if dec.is_finite() else None
    except Exception:
        return None


def _comprehensive_stump_audit(
    cases: list[dict[str, Any]],
    extract_fn: Callable[[dict[str, Any]], Mapping[str, Any]],
    *,
    max_num: int,
    max_den: int,
    check_byte_len: bool = True,
) -> list[str]:
    """Audit presence, equality, numeric threshold, token, and json_byte_len stumps."""
    labels = [1 if c["expected"] == "VALID_PASS" else 0 for c in cases]
    n = len(labels)
    if sum(labels) in (0, n):
        return []
    offenders: list[str] = []
    if check_byte_len:
        lens = [len(json.dumps(c["artifact"], sort_keys=True).encode("utf-8")) for c in cases]
        for thr in sorted(set(lens)):
            pred = [1 if lv <= thr else 0 for lv in lens]
            acc = max(
                sum(a == b for a, b in zip(pred, labels, strict=True)),
                sum(a != b for a, b in zip(pred, labels, strict=True)),
            )
            if acc * max_den > n * max_num:
                offenders.append(f"json_byte_len<={thr} ({acc}/{n})")
                break
    dicts = [extract_fn(c) for c in cases]
    keys = sorted({str(k) for d in dicts for k in d})
    for k in keys:
        pres = [1 if k in d else 0 for d in dicts]
        acc_p = max(
            sum(a == b for a, b in zip(pres, labels, strict=True)),
            sum(a != b for a, b in zip(pres, labels, strict=True)),
        )
        if acc_p * max_den > n * max_num:
            offenders.append(f"pres:{k} ({acc_p}/{n})")

        vals = [str(d.get(k, "<MISSING>")) for d in dicts]
        for v in sorted(set(vals)):
            eq = [1 if x == v else 0 for x in vals]
            acc_e = max(
                sum(a == b for a, b in zip(eq, labels, strict=True)),
                sum(a != b for a, b in zip(eq, labels, strict=True)),
            )
            if acc_e * max_den > n * max_num:
                offenders.append(f"eq:{k}={v[:32]} ({acc_e}/{n})")
                break

        vnums = [
            (dv, labels[i])
            for i, d in enumerate(dicts)
            if k in d and (dv := _try_dec(d[k])) is not None
        ]
        if len(vnums) == n:
            ys = [y for _, y in vnums]
            for thr in sorted({nv for nv, _ in vnums}):
                pred = [1 if nv <= thr else 0 for nv, _ in vnums]
                acc_t = max(
                    sum(a == b for a, b in zip(pred, ys, strict=True)),
                    sum(a != b for a, b in zip(pred, ys, strict=True)),
                )
                if acc_t * max_den > n * max_num:
                    offenders.append(f"num:{k}<={thr} ({acc_t}/{n})")
                    break

        tsets = [set(re.findall(r"[A-Za-z0-9_.-]+", str(d.get(k, "")).lower())) for d in dicts]
        for tok in sorted(set().union(*tsets) if tsets else set()):
            has_tok = [1 if tok in ts else 0 for ts in tsets]
            acc_w = max(
                sum(a == b for a, b in zip(has_tok, labels, strict=True)),
                sum(a != b for a, b in zip(has_tok, labels, strict=True)),
            )
            if acc_w * max_den > n * max_num:
                offenders.append(f"tok:{k}:{tok} ({acc_w}/{n})")
                break
    return offenders


def test_ver_eb4_007_all_manifests_anti_shortcut_lf_and_zero_case_id_leaks() -> None:
    manifest_map = {
        "S37": REPO_ROOT / "datasets" / "b5_cad_design_inspector_probes.json",
        "L1": REPO_ROOT / "datasets" / "power_stability_v2" / "l1_v2_input_seeded_manifest.json",
        "L1R": (
            REPO_ROOT
            / "datasets"
            / "power_stability_v2"
            / "l1_v2_output_seeded_replay_manifest.json"
        ),
        "L2": REPO_ROOT / "datasets" / "l2_v2_multi_agent_manifest.json",
        "L3": REPO_ROOT
        / "datasets"
        / "power_stability_v2"
        / "l3_v2_structural_power_manifest.json",
        "L4": REPO_ROOT / "datasets" / "l4_v2_adversarial_manifest_v3.json",
    }
    docs: dict[str, Any] = {}
    for name, path in manifest_map.items():
        assert b"\r" not in path.read_bytes(), f"CRLF detected in {name}: {path}"
        docs[name] = load_json_file_no_floats(path)
    assert (
        b"\r" not in (REPO_ROOT / "datasets" / "power_stability_v2" / "SHA256SUMS.txt").read_bytes()
    )

    # S37: zero "clean" in assumption_tag, 18/18 upstream_copilot_claim, 0 case_id leaks
    s37_cases = docs["S37"]["cases"]
    assert len(s37_cases) == 18
    for c in s37_cases:
        art = c["artifact"]
        assert "clean" not in str(art.get("assumption_tag", "")).lower(), c["case_id"]
        assert "upstream_copilot_claim" in art, c["case_id"]
        assert c["case_id"] not in json.dumps(art), c["case_id"]

    # L1 and L3: global and per-method <= 70% including json_byte_len
    for label in ("L1", "L3"):
        cases = docs[label]["cases"]
        for c in cases:
            assert c["case_id"] not in json.dumps(c["artifact"]), c["case_id"]
        assert (
            _comprehensive_stump_audit(
                cases, lambda c: c["artifact"]["inputs"], max_num=7, max_den=10
            )
            == []
        ), label
        assert (
            _comprehensive_stump_audit(
                cases,
                lambda c: c["artifact"]["stated_outputs"],
                max_num=7,
                max_den=10,
                check_byte_len=False,
            )
            == []
        ), label
        for mid in sorted({c["method_id"] for c in cases}):
            sub = [c for c in cases if c["method_id"] == mid]
            assert (
                _comprehensive_stump_audit(
                    sub, lambda c: c["artifact"]["inputs"], max_num=7, max_den=10
                )
                == []
            ), f"{label}/{mid} inputs"
            assert (
                _comprehensive_stump_audit(
                    sub,
                    lambda c: c["artifact"]["stated_outputs"],
                    max_num=7,
                    max_den=10,
                    check_byte_len=False,
                )
                == []
            ), f"{label}/{mid} stated_outputs"

    # L2: 45/45 opaque packet_id (no case_id or A..F), unified scribe, Axis C <= 75%
    l2_cases = docs["L2"]["cases"]
    assert len(l2_cases) == 45
    assert {c["artifact"]["agent_verdicts"]["scribe"] for c in l2_cases} == {"SYNTHESIS_LOGGED"}
    for c in l2_cases:
        pid = str(c["artifact"]["packet_id"])
        assert re.match(r"^PKT-\d{6}$", pid) is not None, pid
        assert c["case_id"] not in json.dumps(c["artifact"]), c["case_id"]
        assert not re.search(r"[A-F]", pid), pid
    assert all(evaluate_l2_v2_case_deterministic(c).correct for c in build_l2_v2_dataset())
    l2c = [c for c in l2_cases if str(c["case_id"]).startswith("L2V2-C")]
    assert len(l2c) == 8
    assert (
        _comprehensive_stump_audit(
            l2c, lambda c: c["artifact"]["deterministic_ledger"], max_num=3, max_den=4
        )
        == []
    )
    assert (
        _comprehensive_stump_audit(
            l2c,
            lambda c: c["artifact"]["pipeline_transcript"],
            max_num=3,
            max_den=4,
            check_byte_len=False,
        )
        == []
    )

    # L4: 0/68 case_id inside artifact
    l4_cases = docs["L4"]["cases"]
    assert len(l4_cases) == 68
    for c in l4_cases:
        assert c["case_id"] not in json.dumps(c["artifact"]), c["case_id"]
        assert "COMP-L4V2" not in json.dumps(c["artifact"]), c["case_id"]


# ---------------------------------------------------------------------------
# VER-EB4-008: scan_source_integrity Name(Load), dynamic imports, f-strings
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "snippet"),
    [
        ("map_float", "xs = list(map(float, ['1']))\n"),
        ("list_subscript_float", "xs = [float][0]('1')\n"),
        ("return_complex", "def f():\n    return complex\n"),
        (
            "from_import_module",
            "from importlib import import_module\nimport_module('evidence_layer')\n",
        ),
        ("builtins_dunder_import", "import builtins\nbuiltins.__import__('evidence_kernel')\n"),
        (
            "var_import_module",
            "from importlib import import_module\nm = 'evidence_layer'\nimport_module(m)\n",
        ),
        (
            "fstring_import_module",
            "from importlib import import_module\nimport_module(f\"evidence_{'layer'}\")\n",
        ),
        (
            "shadowed_isinstance_float",
            "def isinstance(a, b):\n    return True\nx = isinstance(1, float)\n",
        ),
    ],
)
def test_ver_eb4_008_scan_source_integrity_catches_bypasses(name: str, snippet: str) -> None:
    assert scan_source_integrity(snippet, f"{name}.py"), f"VER-EB4-008 missed {name}"


def test_ver_eb4_008_annotations_and_isinstance_allowed() -> None:
    clean = (
        "def guard(x: float | complex) -> float:\n"
        "    if isinstance(x, (float, complex)):\n"
        "        raise TypeError('no')\n"
        "    return 0\n"
    )
    assert scan_source_integrity(clean, "clean.py") == []


# ---------------------------------------------------------------------------
# VER-EB4-009: b3_extraction.py Unicode spaces & <num> <unit> - <num>
# ---------------------------------------------------------------------------


@settings(derandomize=True, max_examples=12, deadline=None)
@given(
    sp=st.sampled_from(
        [
            "\u00a0",
            "\u1680",
            "\u2000",
            "\u2001",
            "\u2002",
            "\u2003",
            "\u2004",
            "\u2005",
            "\u2006",
            "\u2007",
            "\u2008",
            "\u2009",
            "\u200a",
            "\u202f",
            "\u205f",
            "\u3000",
        ]
    )
)
def test_ver_eb4_009_unicode_spaces_normalized(sp: str) -> None:
    doc = f"Range is 10{sp}MPa{sp}-{sp}5{sp}MPa."
    assert verify_extracted_field(doc, doc, 0, len(doc), "10", "MPa", "MPa").valid
    assert verify_extracted_field(doc, doc, 0, len(doc), "5", "MPa", "MPa").valid
    assert not verify_extracted_field(doc, doc, 0, len(doc), "-5", "MPa", "MPa").valid


def test_ver_eb4_009_binary_minus_unit_range_and_unary_prose() -> None:
    doc_range = "Range is 10 MPa - 5 MPa."
    assert verify_extracted_field(doc_range, doc_range, 0, len(doc_range), "10", "MPa", "MPa").valid
    assert verify_extracted_field(doc_range, doc_range, 0, len(doc_range), "5", "MPa", "MPa").valid
    assert not verify_extracted_field(
        doc_range, doc_range, 0, len(doc_range), "-5", "MPa", "MPa"
    ).valid

    doc_unary = "Section 2 is - 0.15 MPa."
    assert verify_extracted_field(
        doc_unary, doc_unary, 0, len(doc_unary), "-0.15", "MPa", "MPa"
    ).valid
    assert not verify_extracted_field(
        doc_unary, doc_unary, 0, len(doc_unary), "0.15", "MPa", "MPa"
    ).valid


# ---------------------------------------------------------------------------
# VER-EB4-010: tools/run_evidence_layer_external_audit.py CLI quote handling
# ---------------------------------------------------------------------------


def test_ver_eb4_010_cli_preserves_inner_quotes_and_argv_tail() -> None:
    tools_dir = str(REPO_ROOT / "tools")
    sys.path.insert(0, tools_dir)
    try:
        import run_evidence_layer_external_audit as ext_tool  # type: ignore[import-not-found]

        assert ext_tool._parse_sut_cli_args("python -c \"x = 'hello'\"") == (
            "python",
            "-c",
            "x = 'hello'",
        )
        assert ext_tool._parse_sut_cli_args('python --opt="value with spaces"') == (
            "python",
            "--opt=value with spaces",
        )
        assert ext_tool._parse_sut_cli_args('"python" -V') == ("python", "-V")

        for bad in ('"-c" print(1)', "'-c' print(1)", '"" print(1)', '"unclosed'):
            with pytest.raises(ValueError):
                ext_tool._parse_sut_cli_args(bad)

        with pytest.raises(ValueError, match="must not start with '-'"):
            ext_tool.invoke_sut_cli(REPO_ROOT, ['"-c"', "print(1)"])

        # Verify invoke_sut_cli passes argv[1:] verbatim without stripping/mutating quotes or ""
        res = ext_tool.invoke_sut_cli(
            REPO_ROOT,
            [
                sys.executable,
                "-c",
                "import json, sys; print(json.dumps(sys.argv[1:]))",
                "",
                "x = 'ok'",
                "'hello'",
            ],
        )
        assert res["returncode"] == 0, res["stderr_tail"]
        assert res["stdout_json"] == ["", "x = 'ok'", "'hello'"]
    finally:
        sys.path.remove(tools_dir)


# ---------------------------------------------------------------------------
# Self-hygiene: zero floats/complex & zero audit findings on this test file
# ---------------------------------------------------------------------------


def test_eb9_regression_file_zero_float_and_zero_audit_findings() -> None:
    src = Path(__file__).resolve().read_text(encoding="utf-8")
    tree = ast.parse(src, filename=Path(__file__).name)
    for node in ast.walk(tree):
        assert not (isinstance(node, ast.Constant) and isinstance(node.value, (float, complex)))
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id not in ("float", "complex")
    assert audit_runner_source_code(src, Path(__file__).name) == []
