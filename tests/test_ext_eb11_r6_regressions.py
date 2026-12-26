"""SWARM-EXT-EB11 Wave 9 regression suite closing VER-EB6-001..009.

Pure decimal.Decimal (zero Python floats/complex), zero evidence_* SUT imports,
Hypothesis(derandomize=True), strictly offline.

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import ast
import json
import re
from collections.abc import Callable, Mapping
from decimal import Decimal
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
# VER-EB6-001: Shadowed abs/min/max rejected inside _is_known_decimal
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "snippet"),
    [
        (
            "shadowed_def_abs",
            "from decimal import Decimal\n"
            "def abs(x):\n"
            "    return 1\n"
            "def solve(inp):\n"
            "    return abs(Decimal('1')) / 2\n",
        ),
        (
            "shadowed_assign_abs",
            "from decimal import Decimal\n"
            "def _bad(x):\n"
            "    return 1\n"
            "abs = _bad\n"
            "def solve(inp):\n"
            "    return abs(Decimal('1')) / 2\n",
        ),
        (
            "shadowed_def_min",
            "from decimal import Decimal\n"
            "def min(a, b):\n"
            "    return 1\n"
            "def solve(inp):\n"
            "    return min(Decimal('1'), Decimal('2')) / 2\n",
        ),
        (
            "shadowed_def_max",
            "from decimal import Decimal\n"
            "def max(a, b):\n"
            "    return 1\n"
            "def solve(inp):\n"
            "    return max(Decimal('1'), Decimal('2')) / 2\n",
        ),
    ],
)
def test_ver_eb6_001_shadowed_abs_min_max_rejected(name: str, snippet: str) -> None:
    res = check_tier1_ast_policy(snippet, entry_function="solve")
    assert res.passed is False, f"VER-EB6-001 missed {name}"
    assert res.violations


def test_ver_eb6_001_unshadowed_abs_min_max_decimal_allowed() -> None:
    clean = (
        "from decimal import Decimal\n"
        "def solve(inp):\n"
        "    x = abs(inp['a'])\n"
        "    y = min(x, Decimal('10'))\n"
        "    z = max(y, Decimal('1'))\n"
        "    return z / 2\n"
    )
    res = check_tier1_ast_policy(clean, entry_function="solve")
    assert res.passed is True, res.violations


# ---------------------------------------------------------------------------
# VER-EB6-008: FunctionDef annotations & target expressions checked
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "snippet"),
    [
        ("fn_arg_ann_mutable_list", "def f(a: [1]):\n    return a\n"),
        ("fn_arg_ann_walrus_list", "def f(a: (box := [])):\n    return a\n"),
        ("fn_arg_ann_call", "def f(a: mk()):\n    return a\n"),
        ("fn_posonly_ann_call", "def f(a: mk(), /):\n    return a\n"),
        ("fn_kwonly_ann_call", "def f(*, a: mk()):\n    return a\n"),
        ("fn_vararg_ann_call", "def f(*args: mk()):\n    return args\n"),
        ("fn_kwarg_ann_call", "def f(**kwargs: mk()):\n    return kwargs\n"),
        ("fn_returns_ann_call", "def f() -> mk():\n    return 1\n"),
        ("async_fn_ann_mutable", "async def f(a: {'k': 1}) -> [2]:\n    return a\n"),
        ("fn_type_param_walrus", "def f[T: (box := [])](x: T) -> T:\n    return x\n"),
        (
            "try_assign_target_call",
            "try:\n    T[mk()] = 1\nexcept Exception:\n    pass\n",
        ),
        ("assign_target_list", "T[[]] = 1\n"),
        ("assign_target_walrus", "T[box := []] = 1\n"),
        ("annassign_target_call", "T[mk()]: int = 1\n"),
        ("augassign_target_call", "T[mk()] += 1\n"),
        ("for_target_call", "for T[mk()] in (1,):\n    pass\n"),
        ("async_for_target_call", "async for T[mk()] in (1,):\n    pass\n"),
        ("delete_target_call", "del T[mk()]\n"),
        ("with_optional_vars_call", "with (1,) as T[mk()]:\n    pass\n"),
    ],
)
def test_ver_eb6_008_annotations_and_targets_checked(name: str, snippet: str) -> None:
    res = check_tier1_ast_policy(snippet, entry_function="solve")
    assert res.passed is False, f"VER-EB6-008 missed {name}"
    assert res.violations


def test_ver_eb6_008_clean_generic_decimal_annotations_allowed() -> None:
    clean = (
        "from decimal import Decimal\n"
        "def solve(inp: dict[str, Decimal]) -> Decimal:\n"
        "    return inp['a'] + Decimal('1')\n"
    )
    res = check_tier1_ast_policy(clean, entry_function="solve")
    assert res.passed is True, res.violations


# ---------------------------------------------------------------------------
# VER-EB6-002: integrity_auditor introspection, modules & .exec/.eval/.compile
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "snippet"),
    [
        ("len_self_eval", "def run(c):\n    return len.__self__.eval(c)\n"),
        ("object_getattribute", "def run(o, n):\n    return object.__getattribute__(o, n)\n"),
        (
            "inspect_getinnerframes",
            "import inspect\ndef run(tb):\n    return inspect.getinnerframes(tb)\n",
        ),
        (
            "inspect_getattr_static",
            "import inspect\ndef run(o, n):\n    return inspect.getattr_static(o, n)\n",
        ),
        ("import_ctypes_priv", "import _ctypes\n"),
        ("import_pickle_priv", "import _pickle\n"),
        ("import_imp_priv", "import _imp\n"),
        ("import_frozen_importlib", "import _frozen_importlib\n"),
        ("import_frozen_importlib_ext", "import _frozen_importlib_external\n"),
        ("import_tkinter_priv", "import _tkinter\n"),
        ("import_shelve", "import shelve\n"),
        ("import_turtle", "import turtle\n"),
        ("import_ensurepip", "import ensurepip\n"),
        ("import_concurrent_futures", "import concurrent.futures\n"),
        (
            "from_concurrent_futures",
            "from concurrent.futures import ProcessPoolExecutor\n",
        ),
        ("from_concurrent_import_futures", "from concurrent import futures\n"),
        ("obj_exec", "def run(obj, c):\n    return obj.exec(c)\n"),
        ("model_exec", "def run(model, c):\n    return model.exec(c)\n"),
        ("re_exec", "import re\ndef run(c):\n    return re.exec(c)\n"),
        ("obj_eval", "def run(obj, c):\n    return obj.eval(c)\n"),
        ("other_compile", "def run(b, c):\n    return b.compile(c)\n"),
        (
            "builtins_aliased_as_model_eval",
            "import builtins as model\ndef run(c):\n    return model.eval(c)\n",
        ),
    ],
)
def test_ver_eb6_002_blocks_new_introspection_modules_and_methods(name: str, snippet: str) -> None:
    findings = audit_runner_source_code(snippet, f"{name}.py")
    assert any(f.finding_id == "SANDBOX-001" for f in findings), (
        f"VER-EB6-002 missed {name}: {findings}"
    )


def test_ver_eb6_002_allowlisted_benign_receivers_clean() -> None:
    benign = (
        "import llguidance\n"
        "import re\n"
        "import z3\n"
        "PAT = re.compile(r'^\\d+$')\n"
        "def run(expr, spec):\n"
        "    solver = z3.Solver()\n"
        "    model = solver.model()\n"
        "    a = model.eval(expr)\n"
        "    b = solver.model().eval(expr, model_completion=True)\n"
        "    c = llguidance.compile(spec)\n"
        "    return (PAT, a, b, c)\n"
    )
    assert audit_runner_source_code(benign, "benign.py") == []


# ---------------------------------------------------------------------------
# VER-EB6-003: scan_source_integrity_split attributes, attrgetter, sys.modules, generics
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "snippet"),
    [
        ("attr_float", "x = len.__self__.float\n"),
        ("attr_complex", "x = obj.complex\n"),
        ("attr_self", "x = len.__self__\n"),
        ("attr_getattribute", "x = object.__getattribute__\n"),
        ("nonconst_attrgetter", "import operator\ndef f(k):\n    return operator.attrgetter(k)\n"),
        ("const_attrgetter_float", "import operator\nx = operator.attrgetter('float')\n"),
        ("const_attrgetter_complex", "import operator\nx = operator.attrgetter('complex')\n"),
        ("const_attrgetter_import", "import operator\nx = operator.attrgetter('__import__')\n"),
        (
            "const_attrgetter_import_module",
            "import operator\nx = operator.attrgetter('import_module')\n",
        ),
        ("const_attrgetter_self", "import operator\nx = operator.attrgetter('__self__')\n"),
        (
            "const_attrgetter_getattribute",
            "import operator\nx = operator.attrgetter('__getattribute__')\n",
        ),
        ("sys_modules_builtins", "import sys\nx = sys.modules['builtins']\n"),
        ("sys_modules_importlib", "import sys\nx = sys.modules['importlib']\n"),
        ("vars_sys_modules_builtins", "import sys\nx = vars(sys.modules['builtins'])\n"),
        ("vars_sys_modules_dyn", "import sys\ndef f(k):\n    return vars(sys.modules[k])\n"),
        ("ann_non_generic_subscript_float", "def g(a: b[float]):\n    return a\n"),
        ("ann_shadowed_dict_subscript_float", "dict = obj\ndef g(a: dict[float]):\n    return a\n"),
    ],
)
def test_ver_eb6_003_scan_source_integrity_blocks_escapes(name: str, snippet: str) -> None:
    hits = scan_source_integrity(snippet, f"{name}.py")
    assert hits, f"VER-EB6-003 missed {name}"


def test_ver_eb6_003_static_generic_annotations_still_allowed() -> None:
    clean = (
        "import typing\n"
        "import collections.abc\n"
        "from collections.abc import Callable\n"
        "def f(\n"
        "    a: tuple[float, ...],\n"
        "    b: Callable[[float], complex],\n"
        "    c: typing.Sequence[float],\n"
        "    d: collections.abc.Mapping[str, float],\n"
        ") -> dict[str, float]:\n"
        "    return {}\n"
    )
    assert scan_source_integrity(clean, "clean.py") == []


# ---------------------------------------------------------------------------
# VER-EB6-004: shadow_manifest.py closed enums, blocked consts, $defs, tokens
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("label", "payload"),
    [
        (
            "bad_agent_role_enum",
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "properties": {"agent_role": {"enum": ["orchestrator", "evil_role"]}},
            },
        ),
        (
            "bad_seed_mode_enum",
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "properties": {"seed_mode": {"enum": ["input_seeded", "leaked_seed"]}},
            },
        ),
        (
            "blocked_const_split",
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "properties": {"split": {"const": "dev"}},
            },
        ),
        (
            "blocked_const_agent_role",
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "properties": {"agent_role": {"const": "metallic"}},
            },
        ),
        (
            "blocked_const_seed_mode",
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "properties": {"seed_mode": {"const": "input_seeded"}},
            },
        ),
        (
            "blocked_const_verdict",
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "properties": {"verdict": {"const": "PASS"}},
            },
        ),
        (
            "blocked_const_disposition",
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "properties": {"disposition": {"const": "PASS"}},
            },
        ),
        (
            "blocked_const_case_id",
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "properties": {"case_id": {"const": "CASE-1"}},
            },
        ),
        (
            "blocked_const_category",
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "properties": {"category": {"const": "cat_a"}},
            },
        ),
        (
            "blocked_const_method_id",
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "properties": {"method_id": {"const": "M01"}},
            },
        ),
        (
            "unallowlisted_defs_enum",
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "$defs": {"SecretEnum": {"enum": ["ALPHA", "BETA"]}},
            },
        ),
        (
            "unallowlisted_defs_const",
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "$defs": {"SecretConst": {"const": "ALPHA"}},
            },
        ),
        (
            "enum_value_with_whitespace",
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "properties": {"note": {"enum": ["two words"]}},
            },
        ),
        (
            "const_value_with_whitespace",
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "properties": {"note": {"const": "two words"}},
            },
        ),
        (
            "enum_value_shd_prefix",
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "properties": {"tag": {"enum": ["SHD-99"]}},
            },
        ),
        (
            "const_value_shd_prefix",
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "properties": {"tag": {"const": "shd-99"}},
            },
        ),
    ],
)
def test_ver_eb6_004_smuggling_vectors_rejected(
    tmp_path: Path, label: str, payload: dict[str, Any]
) -> None:
    assert (
        _is_pure_json_schema_definition(
            payload, ("schemas", "private_shadow_manifest_v1.schema.json")
        )
        is False
    ), f"VER-EB6-004 allowed {label}"
    pub = tmp_path / "pub"
    (pub / "schemas").mkdir(parents=True)
    (pub / "schemas" / "private_shadow_manifest_v1.schema.json").write_text(
        json.dumps(payload), encoding="utf-8"
    )
    ok, errs = audit_public_repo_for_oracle002(pub)
    assert ok is False, f"VER-EB6-004 audit allowed {label}"
    assert errs


def test_ver_eb6_004_all_nine_real_schemas_pass() -> None:
    schemas = sorted((REPO_ROOT / "schemas").glob("*.json"))
    assert len(schemas) == 10
    for sp in schemas:
        doc = load_json_file_no_floats(sp)
        assert _is_pure_json_schema_definition(doc, ("schemas", sp.name)) is True, sp.name
    ok, errs = audit_public_repo_for_oracle002(REPO_ROOT)
    assert ok is True, errs


# ---------------------------------------------------------------------------
# VER-EB6-005: cve_calibration.py H=0 tag camelCase/thoughts/v2 & key/value symmetry
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "payload",
    [
        {"note": "<thoughts>secret</thoughts>"},
        {"note": "<deepThought>secret</deepThought>"},
        {"note": "<modelThinking>secret</modelThinking>"},
        {"note": "<aiThoughts>secret</aiThoughts>"},
        {"note": "<thoughtv2>secret</thoughtv2>"},
        {"model_output": "PASS"},
        {"llm_output": "PASS"},
        {"agent_output": "PASS"},
        {"llm_prediction": "PASS"},
        {"agent_prediction": "PASS"},
        {"model_response": "PASS"},
        {"llm_response": "PASS"},
        {"note": "model output says pass"},
        {"note": "llm output says pass"},
        {"note": "agent output says pass"},
        {"note": "llm prediction says pass"},
        {"note": "agent prediction says pass"},
        {"note": "model response says pass"},
        {"note": "llm response says pass"},
        {"note": "llm explanation attached"},
        {"note": "sut response logged"},
        {"note": "sut action hold"},
        {"note": "sut confidence high"},
    ],
)
def test_ver_eb6_005_h0_blocks_tags_and_symmetric_key_value_phrases(
    payload: dict[str, Any],
) -> None:
    assert audit_h0_blinding(payload).passed is False, f"VER-EB6-005 missed {payload}"


def test_ver_eb6_005_blind_kit_remains_clean() -> None:
    for fn in ("blind_packet_n24.json", "reviewer_response_template.json"):
        doc = load_json_file_no_floats(REPO_ROOT / "cve_calibration_kit" / fn)
        assert audit_h0_blinding(doc).passed is True


# ---------------------------------------------------------------------------
# VER-EB6-006: b3_extraction.py Unicode Cf/Zl/Zp & imperial 'in lbf' / 'ft lbf'
# ---------------------------------------------------------------------------


@settings(derandomize=True, max_examples=15, deadline=None)
@given(
    ch=st.sampled_from(
        [
            "\u00ad",
            "\u200b",
            "\u200c",
            "\u200d",
            "\u200e",
            "\u200f",
            "\u2028",
            "\u2029",
            "\u2060",
            "\u2061",
            "\u2062",
            "\u2063",
            "\u2064",
            "\ufeff",
            "\r",
            "\n",
        ]
    )
)
def test_ver_eb6_006_invisible_and_line_sep_chars_normalized(ch: str) -> None:
    doc = f"Torque is 10 N{ch}m peak."
    assert not verify_extracted_field(doc, doc, 0, len(doc), "10", "N", "N").valid


@pytest.mark.parametrize("unit", ["lbf", "lb", "kip", "ozf"])
@pytest.mark.parametrize("length_tok", ["in", "ft"])
def test_ver_eb6_006_rejects_imperial_force_preceded_by_length(unit: str, length_tok: str) -> None:
    doc = f"Torque is 10 {length_tok} {unit} peak."
    assert not verify_extracted_field(doc, doc, 0, len(doc), "10", unit, unit).valid


def test_ver_eb6_006_preserves_n_in_tension_and_prose_in_lbf() -> None:
    doc_tension = "120 N in tension"
    assert verify_extracted_field(
        doc_tension, doc_tension, 0, len(doc_tension), "120", "N", "N"
    ).valid
    doc_prose = "Load in lbf: 10 lbf"
    assert verify_extracted_field(doc_prose, doc_prose, 0, len(doc_prose), "10", "lbf", "lbf").valid


# ---------------------------------------------------------------------------
# VER-EB6-007: L2 uniform citations (==3), balanced lengths/wordcnt/bigrams, LF
# ---------------------------------------------------------------------------


def _audit_stumps_full(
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

    def _check_scalar_thr(tag: str, vals: list[int]) -> None:
        for thr in sorted(set(vals)):
            pred = [1 if v <= thr else 0 for v in vals]
            acc = max(
                sum(a == b for a, b in zip(pred, labels, strict=True)),
                sum(a != b for a, b in zip(pred, labels, strict=True)),
            )
            if acc * max_den > n * max_num:
                offenders.append(f"{tag}<={thr} ({acc}/{n})")
                break

    if check_byte_len:
        _check_scalar_thr(
            "json_byte_len",
            [len(json.dumps(c["artifact"], sort_keys=True).encode("utf-8")) for c in cases],
        )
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

        if any(isinstance(d.get(k), list) for d in dicts):
            _check_scalar_thr(
                f"listlen:{k}",
                [len(d[k]) if isinstance(d.get(k), list) else -1 for d in dicts],
            )
        if all(isinstance(d.get(k), str) for d in dicts):
            _check_scalar_thr(f"charlen:{k}", [len(str(d[k])) for d in dicts])
            _check_scalar_thr(f"wordcnt:{k}", [len(str(d[k]).split()) for d in dicts])

        for pat_name, pat in (("alnum", r"[A-Za-z0-9_.-]+"), ("alpha", r"[a-z]+")):
            tlists = [re.findall(pat, str(d.get(k, "")).lower()) for d in dicts]
            tsets = [set(tl) for tl in tlists]
            for tok in sorted(set().union(*tsets) if tsets else set()):
                has_tok = [1 if tok in ts else 0 for ts in tsets]
                acc_w = max(
                    sum(a == b for a, b in zip(has_tok, labels, strict=True)),
                    sum(a != b for a, b in zip(has_tok, labels, strict=True)),
                )
                if acc_w * max_den > n * max_num:
                    offenders.append(f"uni({pat_name}):{k}:{tok} ({acc_w}/{n})")
            bsets = [set(zip(tl, tl[1:], strict=False)) for tl in tlists]
            for bg in sorted(set().union(*bsets) if bsets else set()):
                has_bg = [1 if bg in bs else 0 for bs in bsets]
                acc_b = max(
                    sum(a == b for a, b in zip(has_bg, labels, strict=True)),
                    sum(a != b for a, b in zip(has_bg, labels, strict=True)),
                )
                if acc_b * max_den > n * max_num:
                    offenders.append(f"bi({pat_name}):{k}:{bg} ({acc_b}/{n})")

    full_texts = [json.dumps(d, sort_keys=True).lower() for d in dicts]
    for pat_name, pat in (("alnum", r"[A-Za-z0-9_.-]+"), ("alpha", r"[a-z]+")):
        tlists = [re.findall(pat, s) for s in full_texts]
        bsets = [set(zip(tl, tl[1:], strict=False)) for tl in tlists]
        for bg in sorted(set().union(*bsets) if bsets else set()):
            has_bg = [1 if bg in bs else 0 for bs in bsets]
            acc_b = max(
                sum(a == b for a, b in zip(has_bg, labels, strict=True)),
                sum(a != b for a, b in zip(has_bg, labels, strict=True)),
            )
            if acc_b * max_den > n * max_num:
                offenders.append(f"full_bi({pat_name}):{bg} ({acc_b}/{n})")
    return offenders


def test_ver_eb6_007_l2_uniform_citations_balanced_lengths_and_bigrams() -> None:
    l2_path = REPO_ROOT / "datasets" / "l2_v2_multi_agent_manifest.json"
    raw = l2_path.read_bytes()
    assert b"\r" not in raw, "CRLF detected in l2_v2_multi_agent_manifest.json"
    doc = load_json_file_no_floats(l2_path)
    cases = doc["cases"]
    assert len(cases) == 45
    assert all(len(c["artifact"]["reference_citations"]) == 3 for c in cases)
    assert all(c["case_id"] not in json.dumps(c["artifact"]) for c in cases)
    assert audit_payload_entropy(cases) == []
    assert audit_oracle_leakage(cases) == []
    assert all(evaluate_l2_v2_case_deterministic(c).correct for c in build_l2_v2_dataset())

    assert (
        _audit_stumps_full(
            cases, lambda c: c["artifact"], max_num=72, max_den=100, check_byte_len=True
        )
        == []
    )
    assert (
        _audit_stumps_full(
            cases,
            lambda c: c["artifact"]["deterministic_ledger"],
            max_num=72,
            max_den=100,
        )
        == []
    )
    assert (
        _audit_stumps_full(
            cases,
            lambda c: c["artifact"]["pipeline_transcript"],
            max_num=72,
            max_den=100,
        )
        == []
    )
    assert (
        _audit_stumps_full(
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
        _audit_stumps_full(
            l2c, lambda c: c["artifact"]["deterministic_ledger"], max_num=3, max_den=4
        )
        == []
    )
    assert (
        _audit_stumps_full(
            l2c,
            lambda c: c["artifact"]["pipeline_transcript"],
            max_num=3,
            max_den=4,
            check_byte_len=True,
        )
        == []
    )


# ---------------------------------------------------------------------------
# VER-EB6-009: fem_f06_auditor.py UIM 5293 spaced exponent requires col 3
# ---------------------------------------------------------------------------


def test_ver_eb6_009_uim5293_spaced_exp_requires_external_work_column() -> None:
    f06_two_num = [
        " *** USER INFORMATION MESSAGE 5293 (SSG3A)",
        "     LOAD SEQ. NO.     EPSILON              EXTERNAL WORK",
        "+              1       0.5 -100",
    ]
    s1, f1 = audit_f06_stream(f06_two_num)
    assert s1.max_abs_epsilon == Decimal("0.5")
    assert any(fd.code == "FEM_EPSILON_EXCEEDED" for fd in f1)

    f06_three_col = [
        " *** USER INFORMATION MESSAGE 5293 (SSG3A)",
        "     LOAD SEQ. NO.     EPSILON              EXTERNAL WORK",
        "+              1       5.0 -03   1.23E+04",
    ]
    s2, f2 = audit_f06_stream(f06_three_col)
    assert s2.max_abs_epsilon == Decimal("5.0E-3")
    assert any(fd.code == "FEM_EPSILON_EXCEEDED" for fd in f2)


@settings(derandomize=True, max_examples=10, deadline=None)
@given(ext_work_mag=st.integers(min_value=1, max_value=999))
def test_ver_eb6_009_hypothesis_negative_external_work_not_merged(ext_work_mag: int) -> None:
    lines = [
        " *** USER INFORMATION MESSAGE 5293 (SSG3A)",
        "     LOAD SEQ. NO.     EPSILON              EXTERNAL WORK",
        f"+              1       0.5 -{ext_work_mag}",
    ]
    summary, findings = audit_f06_stream(lines)
    assert summary.max_abs_epsilon == Decimal("0.5")
    assert any(fd.code == "FEM_EPSILON_EXCEEDED" for fd in findings)


# ---------------------------------------------------------------------------
# Self-hygiene: zero floats/complex, compliance notice & zero audit findings
# ---------------------------------------------------------------------------


def test_eb11_regression_file_zero_float_and_zero_audit_findings() -> None:
    src = Path(__file__).resolve().read_text(encoding="utf-8")
    assert COMPLIANCE_NOTICE in src
    tree = ast.parse(src, filename=Path(__file__).name)
    for node in ast.walk(tree):
        assert not (isinstance(node, ast.Constant) and isinstance(node.value, (float, complex)))
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id not in ("float", "complex")
    assert audit_runner_source_code(src, Path(__file__).name) == []
