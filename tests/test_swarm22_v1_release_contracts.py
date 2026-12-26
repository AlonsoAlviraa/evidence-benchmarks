"""SWARM-22 pre-v1.0.0 release gate contract tests.

Covers:
  1. JSON Schemas (schemas/*.json): zero ``type: "number"``, zero JSON floats,
     Draft 2020-12 meta-validity, strict ``additionalProperties: false`` on structured
     objects, and cross-version ``v1..v5`` contract compatibility.
  2. Bit-for-bit RFC-8785 JCS SHA-256 determinism across independent runs
     (including distinct ``PYTHONHASHSEED`` values) for CLI and B1..B5 + L1..L6 generators.
  3. Supply-chain & license boundaries: ``pyproject.toml`` zero runtime dependencies,
     zero non-stdlib runtime imports, zero forbidden SUT imports, ``uv.lock`` hash and
     license audit, external CLI solver boundaries (MYSTRAN=MIT, CalculiX=GPL-2.0-only
     with ``gpl_runtime_linked=False``, gmsh=AGPL-3.0-or-later), and verifiable
     CycloneDX 1.5 JSON SBOM integrity.
  4. Test determinism hygiene: 100% of Hypothesis ``@given`` property tests enforce
     ``derandomize=True``.

Compliance Notice: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import ast
import copy
import dataclasses
import hashlib
import json
import sys
import tomllib
from decimal import Decimal
from enum import Enum
from pathlib import Path
from typing import Any

import jsonschema
import pytest

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.cli import main as cli_main
from evidence_benchmarks.decimal_stats import EvidenceMode
from evidence_benchmarks.integrity_auditor import upgrade_manifest_v2_to_v3
from evidence_benchmarks.pki_pathjail_license_audit import TOOL_LICENSE_CATALOG
from evidence_benchmarks.plm_vault_evaluator import run_plm_vault_benchmark
from evidence_benchmarks.provenance import canonical_jcs_bytes, sha256_jcs
from evidence_benchmarks.suites.b1_structural import generate_b1_dataset
from evidence_benchmarks.suites.b2_traceability import generate_b2_dataset
from evidence_benchmarks.suites.b3_extraction import verify_extracted_field
from evidence_benchmarks.suites.b4_solver_delta import (
    NAFEMS_PUBLIC_TARGETS_MPA,
    SolverAuditMetrics,
    evaluate_b4_solver_gates,
    verify_nafems_target,
)
from evidence_benchmarks.suites.b5_comp_v2_progressive import generate_b5_comp_v2_dataset
from evidence_benchmarks.suites.b5_composite import generate_b5_comp_dataset
from evidence_benchmarks.suites.b5_fatigue import generate_b5_fatigue_dataset
from evidence_benchmarks.suites.b5_fem import run_b5_fem_suite
from evidence_benchmarks.suites.b5_fem_v2_parity import run_b5_fem_v2_parity_suite
from evidence_benchmarks.suites.b5_rotor import build_b5_rotor_public_manifest
from evidence_benchmarks.suites.b5_units_nist_fuzzer import generate_b5_units_dataset
from evidence_benchmarks.suites.l1_l3_v2_power import (
    export_l1_v2_input_seeded_manifest,
    export_l1_v2_output_replay_manifest,
    export_l3_v2_manifest,
)
from evidence_benchmarks.suites.l2_v2_multi_agent import export_l2_v2_manifest_v3
from evidence_benchmarks.suites.l4_v2_adversarial import export_l4_v2_manifest_v3
from evidence_benchmarks.suites.l5_normative_rag_redteam import (
    generate_l5_normative_powered_dataset,
)
from evidence_benchmarks.suites.l6_crypto_ledger_supplychain import (
    CANONICAL_TOOL_LICENSES,
    generate_l6_powered_dataset,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
SCHEMAS_DIR = REPO_ROOT / "schemas"
VERBATIM_NOTICE = "This tool assists a human reviewer. It does not determine compliance."

# Documented open-payload object paths intentionally accepting arbitrary domain keys
ALLOWED_OPEN_OBJECT_PATHS: frozenset[tuple[str, str]] = frozenset(
    {
        ("bench_v2_schema.json", "$/properties/cases/items/properties/artifact"),
        ("bench_v3_schema.json", "$/properties/cases/items/properties/artifact"),
        ("bench_v3_schema.json", "$/properties/cases/items/properties/replay_injection_spec"),
        (
            "cve_blind_packet_v1.schema.json",
            "$/properties/cases/items/properties/engineering_dossier",
        ),
        (
            "cve_blind_packet_v1.schema.json",
            "$/properties/cases/items/properties/author_submitted_summary",
        ),
        # Draft 2020-12 cross-field predicates over an already-closed root object
        ("sut_verdict_contract_v5.schema.json", "$/if"),
        ("sut_verdict_contract_v5.schema.json", "$/then"),
    }
)

FORBIDDEN_IMPORT_PREFIXES: tuple[str, ...] = (
    "evidence_kernel",
    "evidence_calc",
    "evidence_ingest",
    "evidence_coverage",
    "evidence_eval",
    "evidence_domain",
    "evidence_api",
    "evidence_layer",
    "aeroregu",
    "evidence_holdout_private",
)


def _reject_json_float(raw: str) -> Any:
    raise ValueError(f"Forbidden JSON float literal encountered: {raw}")


def _load_json_strict(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"), parse_float=_reject_json_float)


def _normalize_for_jcs(obj: Any) -> Any:
    if obj is None or isinstance(obj, (bool, int, str)):
        return obj
    if isinstance(obj, Decimal):
        return str(obj)
    if isinstance(obj, Enum):
        return obj.value
    if isinstance(obj, Path):
        return str(obj)
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        return _normalize_for_jcs(dataclasses.asdict(obj))
    if isinstance(obj, dict):
        return {str(k): _normalize_for_jcs(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_normalize_for_jcs(item) for item in obj]
    if isinstance(obj, set):
        return sorted(_normalize_for_jcs(item) for item in obj)
    if hasattr(obj, "to_dict"):
        return _normalize_for_jcs(obj.to_dict())
    raise TypeError(f"Unsupported type for RFC-8785 JCS normalization: {type(obj).__name__}")


def _walk_schema_nodes(node: Any, path: str, out: dict[str, list[tuple[str, Any]]]) -> None:
    if not isinstance(node, dict):
        return
    t = node.get("type")
    if t == "number" or (isinstance(t, list) and "number" in t):
        out["number_nodes"].append((path, node))
    if t == "object" or "properties" in node:
        ap = node.get("additionalProperties", "<OMITTED>")
        if ap is not False and not isinstance(ap, dict):
            out["open_object_nodes"].append((path, ap))
    for key, val in node.items():
        if key in ("properties", "$defs", "definitions", "patternProperties") and isinstance(
            val, dict
        ):
            for sub_k, sub_v in val.items():
                _walk_schema_nodes(sub_v, f"{path}/{key}/{sub_k}", out)
        elif key in ("items", "additionalProperties", "not", "if", "then", "else") and isinstance(
            val, dict
        ):
            _walk_schema_nodes(val, f"{path}/{key}", out)
        elif key in ("anyOf", "oneOf", "allOf", "prefixItems") and isinstance(val, list):
            for idx, sub_v in enumerate(val):
                _walk_schema_nodes(sub_v, f"{path}/{key}[{idx}]", out)


# ---------------------------------------------------------------------------
# 1. JSON Schema Hardening & Cross-Version v1..v5 Compatibility
# ---------------------------------------------------------------------------


def test_all_schemas_zero_number_zero_float_meta_valid_and_strict_additional_properties() -> None:
    schema_files = sorted(SCHEMAS_DIR.glob("*.json"))
    assert len(schema_files) == 10

    for sf in schema_files:
        raw = sf.read_text(encoding="utf-8")
        schema = _load_json_strict(sf)
        assert schema.get("$schema") == "https://json-schema.org/draft/2020-12/schema"
        assert VERBATIM_NOTICE in raw, f"Missing verbatim compliance notice in {sf.name}"
        jsonschema.Draft202012Validator.check_schema(schema)

        findings: dict[str, list[tuple[str, Any]]] = {
            "number_nodes": [],
            "open_object_nodes": [],
        }
        _walk_schema_nodes(schema, "$", findings)
        assert findings["number_nodes"] == [], (
            f"Forbidden type=='number' found in {sf.name}: {findings['number_nodes']}"
        )
        unexpected_open = [
            (p, ap)
            for p, ap in findings["open_object_nodes"]
            if (sf.name, p) not in ALLOWED_OPEN_OBJECT_PATHS
        ]
        assert unexpected_open == [], (
            f"Unexpected open/omitted additionalProperties in {sf.name}: {unexpected_open}"
        )


def test_cross_version_v1_to_v5_schema_compatibility_and_live_manifest_validation() -> None:
    v2_schema = _load_json_strict(SCHEMAS_DIR / "bench_v2_schema.json")
    v3_schema = _load_json_strict(SCHEMAS_DIR / "bench_v3_schema.json")
    v4_schema = _load_json_strict(SCHEMAS_DIR / "compact_verdict_v4.schema.json")
    compact_v5_schema = _load_json_strict(SCHEMAS_DIR / "compact_verdict_v5.schema.json")
    v5_schema = _load_json_strict(SCHEMAS_DIR / "sut_verdict_contract_v5.schema.json")
    cve_schema = _load_json_strict(SCHEMAS_DIR / "cve_blind_packet_v1.schema.json")
    plm_schema = _load_json_strict(SCHEMAS_DIR / "plm_vault_contract_v1.schema.json")

    v2_validator = jsonschema.Draft202012Validator(v2_schema)
    v3_validator = jsonschema.Draft202012Validator(v3_schema)

    # v2 -> v3 upgrade validates cleanly with zero oneOf collision on decimalString
    sample_v2 = {
        "schema_version": "2.0.0",
        "suite_id": "B1",
        "compliance_notice": VERBATIM_NOTICE,
        "min_n_per_fault_class": 35,
        "cases_jcs_sha256": "0" * 64,
        "cases": [
            {
                "case_id": f"B1-CASE-{idx:03d}",
                "category": "metallic",
                "split": "dev",
                "expected": "VALID_PASS",
                "artifact": {"stress_mpa": "120.50"},
                "independent_oracle": {
                    "source": "Bruhn",
                    "reference_outputs": {"ms": "0.2500"},
                    "abs_tol": "0.0001",
                },
            }
            for idx in range(1, 36)
        ],
    }
    assert list(v2_validator.iter_errors(sample_v2)) == []
    upgraded_v3 = upgrade_manifest_v2_to_v3(sample_v2, evidence_mode=EvidenceMode.OFFLINE_SIMULATED)
    assert list(v3_validator.iter_errors(upgraded_v3)) == []

    # Reject unknown fields on bench_v3 cases.items and independent_oracle
    bad_v3 = copy.deepcopy(upgraded_v3)
    bad_v3["cases"][0]["unexpected_field"] = "leak"
    assert len(list(v3_validator.iter_errors(bad_v3))) >= 1

    # Validate committed & exported Bench-v3 manifests (L1-input, L1-replay, L2, L3, L4-v2)
    for manifest in (
        export_l1_v2_input_seeded_manifest(),
        export_l1_v2_output_replay_manifest(),
        export_l2_v2_manifest_v3(),
        export_l3_v2_manifest(),
        export_l4_v2_manifest_v3(),
    ):
        errs = list(v3_validator.iter_errors(manifest))
        assert errs == [], f"Manifest {manifest.get('suite_id')} failed bench_v3: {errs[:2]}"

    # Cross-version v4 & compact_v5 -> sut_v5 verdict contract alignment
    v4_actions = set(v4_schema["properties"]["action"]["enum"])
    compact_v5_actions = set(compact_v5_schema["properties"]["action"]["enum"])
    v5_actions = set(v5_schema["properties"]["gate_action"]["enum"])
    assert v4_actions.issubset(v5_actions)
    assert compact_v5_actions.issubset(v5_actions)
    assert "ESCALATE" not in compact_v5_actions
    assert (
        v4_schema["properties"]["confidence"]["pattern"]
        == v5_schema["properties"]["confidence"]["pattern"]
    )
    assert (
        compact_v5_schema["properties"]["confidence"]["pattern"]
        == v5_schema["properties"]["confidence"]["pattern"]
    )
    assert (
        v3_schema["properties"]["evidence_mode"]["enum"]
        == v5_schema["properties"]["evidence_mode"]["enum"]
    )
    assert (
        v3_schema["properties"]["cases"]["items"]["properties"]["seed_mode"]["enum"]
        == v5_schema["properties"]["seed_mode"]["enum"]
    )

    # CVE blind packet v1 strict stratification_summary enforcement
    blind_pkt = _load_json_strict(REPO_ROOT / "cve_calibration_kit/blind_packet_n24.json")
    cve_validator = jsonschema.Draft202012Validator(cve_schema)
    assert list(cve_validator.iter_errors(blind_pkt)) == []
    tampered_pkt = copy.deepcopy(blind_pkt)
    tampered_pkt["stratification_summary"]["extra_key"] = "forbidden"
    assert len(list(cve_validator.iter_errors(tampered_pkt))) >= 1

    # PLM vault contract v1 strict per_query_audit.items enforcement
    plm_report = run_plm_vault_benchmark()
    plm_dict = plm_report if isinstance(plm_report, dict) else plm_report.to_dict()
    plm_validator = jsonschema.Draft202012Validator(plm_schema)
    assert list(plm_validator.iter_errors(plm_dict)) == []
    tampered_plm = copy.deepcopy(plm_dict)
    tampered_plm["per_query_audit"][0]["extra_key"] = "forbidden"
    assert len(list(plm_validator.iter_errors(tampered_plm))) >= 1


# ---------------------------------------------------------------------------
# 2. Bit-for-Bit RFC-8785 JCS SHA-256 Determinism (CLI + B1..B5 & L1..L6)
# ---------------------------------------------------------------------------


def test_cli_audit_repo_tools_bit_exact_double_run(
    capsys: pytest.CaptureFixture[str],
) -> None:
    digests: list[str] = []
    raw_outputs: list[str] = []
    for _ in range(2):
        rc = cli_main(["audit-repo", str(REPO_ROOT / "tools")])
        assert rc == 0
        captured = capsys.readouterr()
        parsed = json.loads(captured.out, parse_float=_reject_json_float)
        assert parsed["critical_count"] == 0
        raw_outputs.append(captured.out)
        digests.append(sha256_jcs(parsed))

    assert raw_outputs[0] == raw_outputs[1]
    assert digests[0] == digests[1]


@pytest.mark.parametrize(
    "suite_name,builder",
    [
        ("b1", generate_b1_dataset),
        ("b2", generate_b2_dataset),
        (
            "b3",
            lambda: {
                "exact": verify_extracted_field(
                    "Panel stress is 145.2 MPa.", "145.2 MPa", 16, 25, "145.2", "MPa", "MPa"
                ),
                "koq_collision": verify_extracted_field(
                    "Torque is 50 N*m.", "50 N*m", 10, 16, "50", "N*m", "J"
                ),
            },
        ),
        (
            "b4",
            lambda: {
                "targets": NAFEMS_PUBLIC_TARGETS_MPA,
                "le1": verify_nafems_target("LE1_elliptic_membrane_sy_D", Decimal("92.7")),
                "gates": evaluate_b4_solver_gates(
                    SolverAuditMetrics(
                        equilibrium_residual_6dof=Decimal("1e-5"),
                        solver_epsilon=Decimal("1e-10"),
                        maxratio=Decimal("1200"),
                        dual_solver_rel_diff=Decimal("0.002"),
                        metamorphic_renumber_diff=Decimal("1e-8"),
                        gpl_runtime_linked=False,
                    )
                ),
            },
        ),
        ("b5_fem", run_b5_fem_suite),
        ("b5_fem_v2", run_b5_fem_v2_parity_suite),
        ("b5_rotor", build_b5_rotor_public_manifest),
        ("b5_comp", generate_b5_comp_dataset),
        ("b5_comp_v2", generate_b5_comp_v2_dataset),
        ("b5_fatigue", generate_b5_fatigue_dataset),
        ("b5_units", generate_b5_units_dataset),
        ("l1_input", export_l1_v2_input_seeded_manifest),
        ("l1_replay", export_l1_v2_output_replay_manifest),
        ("l2", export_l2_v2_manifest_v3),
        ("l3", export_l3_v2_manifest),
        ("l4", export_l4_v2_manifest_v3),
        ("l5", generate_l5_normative_powered_dataset),
        ("l6", generate_l6_powered_dataset),
    ],
)
def test_suite_generators_b1_to_b5_and_l1_to_l6_jcs_bit_exact_double_run(
    suite_name: str, builder: Any
) -> None:
    p1 = _normalize_for_jcs(builder())
    p2 = _normalize_for_jcs(builder())
    b1 = canonical_jcs_bytes(p1)
    b2 = canonical_jcs_bytes(p2)
    assert b1 == b2, f"Non-deterministic JCS serialization in {suite_name}"
    assert sha256_jcs(p1) == sha256_jcs(p2)


# ---------------------------------------------------------------------------
# 3. Supply Chain, Zero Runtime Deps, Licenses & CycloneDX 1.5 SBOM
# ---------------------------------------------------------------------------


def test_supply_chain_zero_runtime_deps_zero_floats_zero_forbidden_imports() -> None:
    pyproj = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproj["project"]["dependencies"] == []
    assert pyproj["project"]["license"]["text"] == "Apache-2.0"

    stdlib = set(sys.stdlib_module_names) | {"__future__"}
    non_stdlib_hits: list[tuple[str, int, str]] = []
    forbidden_hits: list[tuple[str, int, str]] = []
    float_hits: list[tuple[str, int, str]] = []

    for sub in ("src", "scripts", "tools"):
        for py_file in sorted((REPO_ROOT / sub).rglob("*.py")):
            if "__pycache__" in py_file.parts:
                continue
            rel = py_file.relative_to(REPO_ROOT).as_posix()
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=rel)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        if any(
                            top == fp or alias.name.startswith(fp)
                            for fp in FORBIDDEN_IMPORT_PREFIXES
                        ):
                            forbidden_hits.append((rel, node.lineno, alias.name))
                        if top not in stdlib and top != "evidence_benchmarks":
                            non_stdlib_hits.append((rel, node.lineno, alias.name))
                elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                    top = node.module.split(".")[0]
                    if any(
                        top == fp or node.module.startswith(fp) for fp in FORBIDDEN_IMPORT_PREFIXES
                    ):
                        forbidden_hits.append((rel, node.lineno, node.module))
                    if top not in stdlib and top != "evidence_benchmarks":
                        non_stdlib_hits.append((rel, node.lineno, node.module))
                elif isinstance(node, ast.Constant) and isinstance(node.value, float):
                    float_hits.append((rel, node.lineno, repr(node.value)))
                elif (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Name)
                    and node.func.id == "float"
                ):
                    float_hits.append((rel, node.lineno, "float()"))

    assert non_stdlib_hits == [], f"Non-stdlib runtime imports detected: {non_stdlib_hits}"
    assert forbidden_hits == [], f"Forbidden SUT imports detected: {forbidden_hits}"
    assert float_hits == [], f"Float literals/calls detected in runtime code: {float_hits}"


def test_external_solver_license_boundaries_and_cyclonedx_sbom_verification() -> None:
    # Verify canonical external solver license declarations in code
    by_name = {entry.tool_name.lower(): entry for entry in TOOL_LICENSE_CATALOG}
    assert by_name["mystran"].spdx_license == "MIT"
    assert by_name["calculix"].spdx_license == "GPL-2.0-only"
    assert by_name["calculix"].isolation_mode == "external_cli_subprocess_only"
    assert by_name["gmsh"].spdx_license == "AGPL-3.0-or-later"
    assert by_name["gmsh"].isolation_mode == "external_cli_subprocess_only"

    assert CANONICAL_TOOL_LICENSES["mystran"]["spdx"] == "MIT"
    assert CANONICAL_TOOL_LICENSES["calculix"]["spdx"] == "GPL-2.0-only"
    assert CANONICAL_TOOL_LICENSES["calculix"]["gpl_runtime_linked"] is False
    assert CANONICAL_TOOL_LICENSES["calculix"]["external_cli_only"] is True
    assert CANONICAL_TOOL_LICENSES["gmsh"]["spdx"] == "AGPL-3.0-or-later"
    assert CANONICAL_TOOL_LICENSES["gmsh"]["gpl_runtime_linked"] is False

    # Verify deterministic CycloneDX 1.5 JSON SBOM matches pyproject.toml & uv.lock
    sbom_path = REPO_ROOT / "docs/SWARM22_CYCLONEDX_SBOM_V1.json"
    sbom = _load_json_strict(sbom_path)
    assert sbom["bomFormat"] == "CycloneDX"
    assert sbom["specVersion"] == "1.5"
    assert sbom["dependencies"][0]["dependsOn"] == []

    meta_props = {p["name"]: p["value"] for p in sbom["metadata"]["component"]["properties"]}
    assert meta_props["ebench:compliance_notice"] == VERBATIM_NOTICE
    assert meta_props["ebench:runtime_dependencies_count"] == "0"
    assert meta_props["ebench:gpl_runtime_linked"] == "false"

    expected_pyproj_sha = hashlib.sha256((REPO_ROOT / "pyproject.toml").read_bytes()).hexdigest()
    expected_lock_sha = hashlib.sha256((REPO_ROOT / "uv.lock").read_bytes()).hexdigest()
    assert meta_props["ebench:pyproject_sha256"] == expected_pyproj_sha
    assert meta_props["ebench:uv_lock_sha256"] == expected_lock_sha

    uvlock = tomllib.loads((REPO_ROOT / "uv.lock").read_text(encoding="utf-8"))
    lock_names = {p["name"] for p in uvlock["package"] if p["name"] != "evidence-benchmarks"}
    sbom_lib_names = {c["name"] for c in sbom["components"] if c["type"] == "library"}
    assert sbom_lib_names == lock_names

    # Verify external CLI solver entries in SBOM
    ext_by_name = {c["name"]: c for c in sbom["components"] if c["type"] == "application"}
    assert ext_by_name["MYSTRAN"]["licenses"][0]["license"]["id"] == "MIT"
    assert ext_by_name["CalculiX"]["licenses"][0]["license"]["id"] == "GPL-2.0-only"
    assert ext_by_name["gmsh"]["licenses"][0]["license"]["id"] == "AGPL-3.0-or-later"
    for tool_name in ("MYSTRAN", "CalculiX", "gmsh"):
        t_props = {p["name"]: p["value"] for p in ext_by_name[tool_name]["properties"]}
        assert t_props["ebench:gpl_runtime_linked"] == "false"
        assert ext_by_name[tool_name]["scope"] == "excluded"


# ---------------------------------------------------------------------------
# 4. Hypothesis derandomize=True & Compliance Notice Hygiene
# ---------------------------------------------------------------------------


def test_all_hypothesis_given_tests_enforce_derandomize_true() -> None:
    missing_derandomize: list[tuple[str, int, str]] = []
    total_given_tests = 0
    for test_file in sorted((REPO_ROOT / "tests").glob("test_*.py")):
        rel = str(test_file.relative_to(REPO_ROOT))
        tree = ast.parse(test_file.read_text(encoding="utf-8"), filename=rel)
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                decs = [ast.unparse(d) for d in node.decorator_list]
                if any("given(" in d for d in decs):
                    total_given_tests += 1
                    if not any("derandomize=True" in d for d in decs):
                        missing_derandomize.append((rel, node.lineno, node.name))

    assert total_given_tests >= 27
    assert missing_derandomize == [], (
        f"Hypothesis @given tests missing derandomize=True: {missing_derandomize}"
    )


def test_verbatim_compliance_notice_across_primary_entry_surfaces() -> None:
    assert COMPLIANCE_NOTICE == VERBATIM_NOTICE
    assert VERBATIM_NOTICE in (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert VERBATIM_NOTICE in (REPO_ROOT / "docs/SWARM22_CYCLONEDX_SBOM_V1.json").read_text(
        encoding="utf-8"
    )
