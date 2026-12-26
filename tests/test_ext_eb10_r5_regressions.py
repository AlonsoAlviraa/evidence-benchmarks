"""SWARM-EXT-EB10 Wave 8 regression suite closing VER-EB5-001..010.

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
)
from evidence_benchmarks.integrity_auditor import (
    audit_oracle_leakage,
    audit_payload_entropy,
    audit_runner_source_code,
)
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
# VER-EB5-001: Structural param0 read-only allowlist in oracle_contract.py
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "snippet"),
    [
        (
            "dict_setdefault_call",
            "def solve(inp):\n    dict.setdefault(inp, 'k', 1)\n    return inp['k'] / 2\n",
        ),
        (
            "alias_ior_mutation",
            "def solve(inp):\n    d = inp\n    d |= {'k': 1}\n    return inp['k'] / 2\n",
        ),
        (
            "tuple_wrap_subscript_store",
            "def solve(inp):\n    (inp,)[0]['k'] = 1\n    return inp['k'] / 2\n",
        ),
        (
            "helper_escape_mut",
            "def mut(d):\n    return None\n"
            "def solve(inp):\n    mut(inp)\n    return inp['k'] / 2\n",
        ),
        (
            "direct_ior_mutation",
            "def solve(inp):\n    inp |= {'k': 1}\n    return inp['k'] / 2\n",
        ),
        (
            "nested_subscript_store",
            "def solve(inp):\n    inp['a']['b'] = 1\n    return inp['a'] / 2\n",
        ),
        (
            "get_non_decimal_default",
            "def solve(inp):\n    return inp.get('k', 1) / 2\n",
        ),
        (
            "get_method_escape",
            "def solve(inp):\n    g = inp.get\n    return g('k') / 2\n",
        ),
    ],
)
def test_ver_eb5_001_param0_escape_and_mutation_invalidated(name: str, snippet: str) -> None:
    res = check_tier1_ast_policy(snippet, entry_function="solve")
    assert res.passed is False, f"VER-EB5-001 missed {name}"
    assert res.violations


def test_ver_eb5_001_readonly_param0_forms_still_allowed() -> None:
    clean_cases = (
        "def solve(inp):\n    return inp['a'] / inp['b']\n",
        "def solve(inp):\n    return inp.get('a') / 2\n",
        "from decimal import Decimal\ndef solve(inp):\n    return inp.get('a', Decimal('1')) / 2\n",
    )
    for src in clean_cases:
        res = check_tier1_ast_policy(src, entry_function="solve")
        assert res.passed is True, res.violations


# ---------------------------------------------------------------------------
# VER-EB5-002: ExceptHandler.type, AnnAssign.annotation, bare class, class CF
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "snippet"),
    [
        ("except_type_namedexpr_list", "try:\n    pass\nexcept (box := []):\n    pass\n"),
        (
            "except_type_list_container",
            "try:\n    pass\nexcept [ZeroDivisionError][0]:\n    pass\n",
        ),
        ("except_type_disallowed_call", "try:\n    pass\nexcept mk():\n    pass\n"),
        ("annassign_annotation_namedexpr", "x: (box := []) = 1\n"),
        ("annassign_annotation_list", "x: [1]\n"),
        ("annassign_annotation_call", "x: mk() = 1\n"),
        ("bare_class_no_base", "class C:\n    pass\n"),
        (
            "enum_class_body_try",
            "from enum import Enum\nclass C(Enum):\n    try:\n        A = 1\n"
            "    except Exception:\n        A = 2\n",
        ),
        (
            "enum_class_body_for",
            "from enum import Enum\nclass C(Enum):\n    for _i in (1,):\n        A = _i\n",
        ),
        (
            "enum_class_body_while",
            "from enum import Enum\nclass C(Enum):\n    while False:\n        pass\n",
        ),
        (
            "enum_class_body_with",
            "from enum import Enum\nclass C(Enum):\n    with (1,):\n        pass\n",
        ),
        (
            "enum_class_body_match",
            "from enum import Enum\nclass C(Enum):\n    match 1:\n"
            "        case _:\n            A = 1\n",
        ),
        (
            "enum_class_nested_if_try",
            "from enum import Enum\nclass C(Enum):\n    if True:\n        try:\n"
            "            A = 1\n        except Exception:\n            pass\n",
        ),
    ],
)
def test_ver_eb5_002_non_function_and_class_guards(name: str, snippet: str) -> None:
    res = check_tier1_ast_policy(snippet, entry_function="solve")
    assert res.passed is False, f"VER-EB5-002 missed {name}"
    assert res.violations


def test_ver_eb5_002_allowlisted_enum_class_still_allowed() -> None:
    src = (
        "from enum import Enum\n"
        "from decimal import Decimal\n"
        "class Mode(Enum):\n"
        "    A = 1\n"
        "def solve(inp):\n"
        "    return inp['x'] + Decimal('1')\n"
    )
    assert check_tier1_ast_policy(src, entry_function="solve").passed is True


# ---------------------------------------------------------------------------
# VER-EB5-003: Pure annotation exemption & dynamic float/importlib reflection
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "snippet"),
    [
        ("ann_call_tuple_float", "def g(a: box.append((float,)[0]('1.5'))):\n    return a\n"),
        ("ann_namedexpr_float", "def g(a: (f := float)):\n    return a\n"),
        ("ann_listcomp_float", "def g(a: [float for _ in (1,)]):\n    return a\n"),
        ("ann_lambda_float", "def g(a: (lambda: float)()):\n    return a\n"),
        ("getattr_builtins_float", "import builtins\nx = getattr(builtins, 'float')\n"),
        ("getattr_builtins_other", "import builtins\nx = getattr(builtins, 'int')\n"),
        ("getattr_target_complex", "x = getattr(obj, 'complex')\n"),
        ("getattr_target_dunder_import", "x = getattr(obj, '__import__')\n"),
        ("getattr_target_import_module", "x = getattr(obj, 'import_module')\n"),
        ("builtins_dict_float", "import builtins\nx = builtins.__dict__['float']\n"),
        ("vars_builtins", "import builtins\nx = vars(builtins)\n"),
        ("vars_importlib", "import importlib\nx = vars(importlib)\n"),
        (
            "attrgetter_builtins_float",
            "import builtins, operator\nx = operator.attrgetter('float')(builtins)\n",
        ),
        (
            "attrgetter_import_module",
            "import operator\nx = operator.attrgetter('import_module')\n",
        ),
        ("import_importlib_util", "import importlib.util\n"),
        ("from_importlib_machinery", "from importlib.machinery import SourceFileLoader\n"),
        (
            "importlib_util_spec_from_file_location",
            "import importlib\ns = importlib.util.spec_from_file_location('m', 'p.py')\n",
        ),
    ],
)
def test_ver_eb5_003_annotation_and_reflection_bypasses_blocked(name: str, snippet: str) -> None:
    hits = scan_source_integrity(snippet, f"{name}.py")
    assert hits, f"VER-EB5-003 missed {name}"


def test_ver_eb5_003_pure_static_type_annotations_allowed() -> None:
    clean = (
        "from collections.abc import Callable\n"
        "def guard(x: float | complex, cb: Callable[[float], float]) -> tuple[float, ...]:\n"
        "    if isinstance(x, (float, complex)):\n"
        "        raise TypeError('no')\n"
        "    return ()\n"
    )
    assert scan_source_integrity(clean, "clean.py") == []


# ---------------------------------------------------------------------------
# VER-EB5-004: shadow_manifest.py cases/expected enum & spaced pattern hints
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("label", "payload"),
    [
        (
            "cases_enum_smuggle",
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "properties": {"cases": {"enum": ["SHD-1"]}},
            },
        ),
        (
            "cases_items_enum_smuggle",
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "properties": {"cases": {"type": "array", "items": {"enum": ["SHD-1"]}}},
            },
        ),
        (
            "cases_items_const_smuggle",
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "properties": {"cases": {"type": "array", "items": {"const": "SHD-1"}}},
            },
        ),
        (
            "expected_enum_pipe_smuggle",
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "properties": {
                    "cases": {
                        "type": "array",
                        "items": {"properties": {"expected": {"enum": ["SHD-1|PASS"]}}},
                    }
                },
            },
        ),
        (
            "expected_enum_literal_expected",
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "properties": {"expected": {"enum": ["expected"]}},
            },
        ),
        (
            "expected_enum_literal_holdout",
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "properties": {"expected": {"enum": ["holdout"]}},
            },
        ),
        (
            "pattern_spaced_single_quote_json",
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "pattern": "{ 'case' : 'SHD-1' }",
            },
        ),
    ],
)
def test_ver_eb5_004_smuggling_vectors_rejected(
    tmp_path: Path, label: str, payload: dict[str, Any]
) -> None:
    pub = tmp_path / "pub"
    (pub / "schemas").mkdir(parents=True)
    (pub / "schemas" / "private_shadow_manifest_v1.schema.json").write_text(
        json.dumps(payload), encoding="utf-8"
    )
    ok, errs = audit_public_repo_for_oracle002(pub)
    assert ok is False, f"VER-EB5-004 allowed {label}"
    assert errs


def test_ver_eb5_004_all_nine_real_schemas_pass() -> None:
    schemas = sorted((REPO_ROOT / "schemas").glob("*.json"))
    assert len(schemas) == 10
    for sp in schemas:
        doc = load_json_file_no_floats(sp)
        assert _is_pure_json_schema_definition(doc, ("schemas", sp.name)) is True, sp.name
    ok, errs = audit_public_repo_for_oracle002(REPO_ROOT)
    assert ok is True, errs


# ---------------------------------------------------------------------------
# VER-EB5-005: integrity_auditor.py execution modules & introspection attrs
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "snippet"),
    [
        ("import_asyncio", "import asyncio\n"),
        ("import_multiprocessing", "import multiprocessing\n"),
        ("import_tkinter", "import tkinter\n"),
        ("import_webbrowser", "import webbrowser\n"),
        ("import_cmd", "import cmd\n"),
        ("import_rlcompleter", "import rlcompleter\n"),
        ("import_venv", "import venv\n"),
        ("import_py_compile", "import py_compile\n"),
        ("import_compileall", "import compileall\n"),
        ("os_startfile", "import os\ndef run():\n    return os.startfile('calc.exe')\n"),
        ("from_os_startfile", "from os import startfile\n"),
        ("gc_get_referents", "import gc\ndef run(x):\n    return gc.get_referents(x)\n"),
        ("inspect_trace", "import inspect\ndef run():\n    return inspect.trace()\n"),
        (
            "inspect_getouterframes",
            "import inspect\ndef run(f):\n    return inspect.getouterframes(f)\n",
        ),
        (
            "getattr_startfile",
            "import os\ndef run():\n    return getattr(os, 'startfile')('x')\n",
        ),
        (
            "attrgetter_getouterframes",
            "import inspect, operator\n"
            "def run():\n    return operator.attrgetter('getouterframes')(inspect)\n",
        ),
    ],
)
def test_ver_eb5_005_blocks_new_modules_startfile_and_introspection(
    name: str, snippet: str
) -> None:
    findings = audit_runner_source_code(snippet, f"{name}.py")
    assert any(f.finding_id == "SANDBOX-001" for f in findings), (
        f"VER-EB5-005 missed {name}: {findings}"
    )


# ---------------------------------------------------------------------------
# VER-EB5-006: fem_f06_auditor.py whitespace-delimited F06 regex fix
# ---------------------------------------------------------------------------


def test_ver_eb5_006_spcforce_integer_never_merges_with_preceding_decimal(tmp_path: Path) -> None:
    bdf_file = tmp_path / "minimal.bdf"
    f06_file = tmp_path / "unbal.f06"
    bdf_file.write_text(
        "SOL 101\nCEND\nSUBCASE 1\n  SPC = 1\n  LOAD = 1\nBEGIN BULK\n"
        "GRID    1               0.0     0.0     0.0\n"
        "SPC1    1       123456  1\n"
        "FORCE   1       1       0       500.0   0.0     0.0     1.0\n"
        "ENDDATA\n",
        encoding="utf-8",
    )
    f06_lines = [
        "0    SUBCASE 1",
        "                                                   OLOAD    RESULTANT",
        "   0  TOTALS    0.0   0.0   0.0   0.0   0.0   0.0",
        "                                                   SPCFORCE RESULTANT",
        "   0  TOTALS    0.0   0.0 -500   0.0   0.0   0.0",
    ]
    f06_file.write_text("\n".join(f06_lines) + "\n", encoding="utf-8")

    f06_sum, f06_findings = audit_f06_stream(f06_lines)
    assert f06_sum.equilibrium_residual_6dof == Decimal("500")
    assert any(fd.code == "FEM_EQUILIBRIUM_6DOF_VIOLATION" for fd in f06_findings)

    pair_rep = audit_fem_pair(bdf_file, f06_file)
    assert pair_rep.passed is False
    assert pair_rep.f06_summary is not None
    assert pair_rep.f06_summary.equilibrium_residual_6dof == Decimal("500")

    # Single-scalar UIM 5293 compact spaced exponent parsing remains intact
    f06_uim5293 = [
        " *** USER INFORMATION MESSAGE 5293 (SSG3A)",
        "     LOAD SEQ. NO.     EPSILON              EXTERNAL WORK",
        "+              1       5.0 -03              1.2345678E+02",
    ]
    sum_5293, f_5293 = audit_f06_stream(f06_uim5293)
    assert sum_5293.max_abs_epsilon == Decimal("5.0E-3")
    assert any(fd.code == "FEM_EPSILON_EXCEEDED" for fd in f_5293)


@settings(derandomize=True, max_examples=12, deadline=None)
@given(force_mag=st.integers(min_value=1, max_value=9999))
def test_ver_eb5_006_hypothesis_zero_dot_zero_minus_int(force_mag: int) -> None:
    lines = [
        "0    SUBCASE 1",
        "                                                   OLOAD    RESULTANT",
        "   0  TOTALS    0.0   0.0   0.0   0.0   0.0   0.0",
        "                                                   SPCFORCE RESULTANT",
        f"   0  TOTALS    0.0   0.0 -{force_mag}   0.0   0.0   0.0",
    ]
    f06_sum, _ = audit_f06_stream(lines)
    assert f06_sum.equilibrium_residual_6dof == Decimal(force_mag)


# ---------------------------------------------------------------------------
# VER-EB5-007: cve_calibration.py H=0 tag prefix/suffix & SUT disclosure keys
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "payload",
    [
        {"note": "<ai:deep_thought>hidden</ai:deep_thought>"},
        {"note": "<thought2>hidden</thought2>"},
        {"note": "<model_thinking_v1>hidden</model_thinking_v1>"},
        {"model_prediction": "PASS"},
        {"sut_output": "PASS"},
        {"sut_response": "PASS"},
        {"sut_action": "PASS"},
        {"sut_confidence": "0.99"},
        {"llm_explanation": "because"},
        {"custom_explanation": "because"},
        {"predicted_verdict": "PASS"},
        {"note": "predicted verdict was pass"},
        {"note": "sut explanation attached"},
        {"note": "model prediction indicates pass"},
        {"note": "sut output logged"},
    ],
)
def test_ver_eb5_007_h0_blocks_broadened_tags_keys_and_phrases(payload: dict[str, Any]) -> None:
    assert audit_h0_blinding(payload).passed is False, f"VER-EB5-007 missed {payload}"


def test_ver_eb5_007_blind_kit_remains_clean() -> None:
    for fn in ("blind_packet_n24.json", "reviewer_response_template.json"):
        doc = load_json_file_no_floats(REPO_ROOT / "cve_calibration_kit" / fn)
        assert audit_h0_blinding(doc).passed is True


# ---------------------------------------------------------------------------
# VER-EB5-008: b3_extraction.py zero-width spaces, imperial 'in', spaced torque
# ---------------------------------------------------------------------------


@settings(derandomize=True, max_examples=10, deadline=None)
@given(zw=st.sampled_from(["\u200b", "\u200c", "\u200d", "\u2060", "\ufeff"]))
def test_ver_eb5_008_zero_width_spaces_normalized_to_ascii_space(zw: str) -> None:
    doc = f"Torque is 10 N{zw}m peak."
    assert not verify_extracted_field(doc, doc, 0, len(doc), "10", "N", "N").valid


def test_ver_eb5_008_imperial_in_and_spaced_compound_units() -> None:
    doc_lbf_in = "Torque is 10 lbf in peak."
    assert not verify_extracted_field(
        doc_lbf_in, doc_lbf_in, 0, len(doc_lbf_in), "10", "lbf", "lbf"
    ).valid

    doc_n_in_tension = "120 N in tension"
    assert verify_extracted_field(
        doc_n_in_tension, doc_n_in_tension, 0, len(doc_n_in_tension), "120", "N", "N"
    ).valid

    doc_nm_range = "Range is 10 N m - 5 N m."
    assert verify_extracted_field(
        doc_nm_range, doc_nm_range, 0, len(doc_nm_range), "5", "N*m", "N*m"
    ).valid
    assert verify_extracted_field(
        doc_nm_range, doc_nm_range, 0, len(doc_nm_range), "5", "N m", "N*m"
    ).valid
    assert not verify_extracted_field(
        doc_nm_range, doc_nm_range, 0, len(doc_nm_range), "-5", "N*m", "N*m"
    ).valid

    doc_lbf_range = "Range is 10 lbf in - 5 lbf in."
    assert verify_extracted_field(
        doc_lbf_range, doc_lbf_range, 0, len(doc_lbf_range), "5", "lbf*in", "lbf*in"
    ).valid
    assert verify_extracted_field(
        doc_lbf_range, doc_lbf_range, 0, len(doc_lbf_range), "5", "lbf in", "lbf*in"
    ).valid


# ---------------------------------------------------------------------------
# VER-EB5-009: L2 uniform reference_citations, LF manifest & global stump <= 0.72
# ---------------------------------------------------------------------------


def _audit_stumps(
    cases: list[dict[str, Any]],
    extract_fn: Callable[[dict[str, Any]], Mapping[str, Any]],
    *,
    max_num: int,
    max_den: int,
    check_byte_len: bool = False,
) -> list[str]:
    labels = [1 if c["expected"] == "VALID_PASS" else 0 for c in cases]
    n = len(labels)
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

        tsets = [set(re.findall(r"[A-Za-z0-9_.-]+", str(d.get(k, "")).lower())) for d in dicts]
        for tok in sorted(set().union(*tsets) if tsets else set()):
            has_tok = [1 if tok in ts else 0 for ts in tsets]
            acc_w = max(
                sum(a == b for a, b in zip(has_tok, labels, strict=True)),
                sum(a != b for a, b in zip(has_tok, labels, strict=True)),
            )
            if acc_w * max_den > n * max_num:
                offenders.append(f"tok:{k}:{tok} ({acc_w}/{n})")
    return offenders


def test_ver_eb5_009_l2_uniform_citations_lf_and_global_stump_le_072() -> None:
    l2_path = REPO_ROOT / "datasets" / "l2_v2_multi_agent_manifest.json"
    raw = l2_path.read_bytes()
    assert b"\r" not in raw, "CRLF detected in l2_v2_multi_agent_manifest.json"
    doc = load_json_file_no_floats(l2_path)
    cases = doc["cases"]
    assert len(cases) == 45
    assert all("reference_citations" in c["artifact"] for c in cases)
    assert all(c["case_id"] not in json.dumps(c["artifact"]) for c in cases)
    assert audit_payload_entropy(cases) == []
    assert audit_oracle_leakage(cases) == []
    assert all(evaluate_l2_v2_case_deterministic(c).correct for c in build_l2_v2_dataset())

    assert (
        _audit_stumps(cases, lambda c: c["artifact"], max_num=72, max_den=100, check_byte_len=True)
        == []
    )
    assert (
        _audit_stumps(
            cases,
            lambda c: c["artifact"]["deterministic_ledger"],
            max_num=72,
            max_den=100,
        )
        == []
    )
    assert (
        _audit_stumps(
            cases,
            lambda c: c["artifact"]["pipeline_transcript"],
            max_num=72,
            max_den=100,
        )
        == []
    )
    assert (
        _audit_stumps(
            cases,
            lambda c: c["artifact"]["agent_verdicts"],
            max_num=72,
            max_den=100,
        )
        == []
    )

    l2c = [c for c in cases if str(c["case_id"]).startswith("L2V2-C")]
    assert len(l2c) == 8
    assert (
        _audit_stumps(l2c, lambda c: c["artifact"]["deterministic_ledger"], max_num=3, max_den=4)
        == []
    )
    assert (
        _audit_stumps(
            l2c,
            lambda c: c["artifact"]["pipeline_transcript"],
            max_num=3,
            max_den=4,
            check_byte_len=True,
        )
        == []
    )


# ---------------------------------------------------------------------------
# VER-EB5-010: Windows CRT backslash-quote escapes in _split_nt_cli_args
# ---------------------------------------------------------------------------


def test_ver_eb5_010_nt_cli_crt_backslash_quote_escapes() -> None:
    tools_dir = str(REPO_ROOT / "tools")
    sys.path.insert(0, tools_dir)
    try:
        import run_evidence_layer_external_audit as ext_tool  # type: ignore[import-not-found]

        assert ext_tool._parse_sut_cli_args('python -c "print(\\"hi\\")"') == (
            "python",
            "-c",
            'print("hi")',
        )
        assert ext_tool._split_nt_cli_args('python -c "dir\\\\"') == ["python", "-c", "dir\\"]
        assert ext_tool._split_nt_cli_args('python -c "a\\\\\\"b"') == ["python", "-c", 'a\\"b']
        assert ext_tool._split_nt_cli_args("python C:\\dir\\file.py") == [
            "python",
            "C:\\dir\\file.py",
        ]
        with pytest.raises(ValueError, match="unclosed quote"):
            ext_tool._split_nt_cli_args('python -c "unclosed\\"')
    finally:
        sys.path.remove(tools_dir)


# ---------------------------------------------------------------------------
# Self-hygiene: zero floats/complex & zero audit findings on this test file
# ---------------------------------------------------------------------------


def test_eb10_regression_file_zero_float_and_zero_audit_findings() -> None:
    src = Path(__file__).resolve().read_text(encoding="utf-8")
    tree = ast.parse(src, filename=Path(__file__).name)
    for node in ast.walk(tree):
        assert not (isinstance(node, ast.Constant) and isinstance(node.value, (float, complex)))
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id not in ("float", "complex")
    assert audit_runner_source_code(src, Path(__file__).name) == []
