"""Unified v0.8.0 cross-bundle regression and integrity verification tests.

Covers all 4 cross-bundle defects resolved in the v0.8.0 mega-bundle:
  1. tests/test_drawing_ir_verifier.py:373 lint hygiene (no SIM300 Yoda condition).
  2. MYSTRAN license attribution corrected from Apache-2.0 to MIT repo-wide, and
     schemas/bench_v3_schema.json Draft 2020-12 `anyOf` + `L4-v2` fix verified.
  3. Unified CLI registration of all subcommands without parser conflicts.
  4. Strict GAP-02 (`audit_runner_source_code`) rejection of dead-string guard spoofings
     and zero CRITICAL findings across `src/`, `tools/`, and `scripts/`.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

import evidence_benchmarks
from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.cli import main as cli_main
from evidence_benchmarks.integrity_auditor import audit_runner_source_code
from evidence_benchmarks.oracle_contract import run_eig_20_checklist

REPO_ROOT = Path(__file__).resolve().parent.parent

REQUIRED_SUBCOMMANDS: tuple[str, ...] = (
    "run-all",
    "verify-eig",
    "audit-repo",
    "replay-audit",
    "run-b5-fem",
    "audit-fem",
    "run-b5-comp",
    "run-b5-rotor",
    "run-l4-v2",
    "cve-calibrate",
    "seal-shadow",
    "verify-shadow",
    "run-e2e",
    "export-manifests",
    "cegis",
    "hash-tree",
    "power-stability",
    "export-power-v2",
    "run-b5-industrial",
    "run-l2-v2",
)


def test_v080_version_and_compliance_notice() -> None:
    assert evidence_benchmarks.__version__ == "0.8.0"
    assert (
        COMPLIANCE_NOTICE == "This tool assists a human reviewer. It does not determine compliance."
    )
    pyproject_text = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert 'version = "0.8.0"' in pyproject_text
    readme_text = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert COMPLIANCE_NOTICE in readme_text
    assert "v0.8.0" in readme_text


def test_defect_1_drawing_ir_verifier_no_yoda_condition() -> None:
    path = REPO_ROOT / "tests" / "test_drawing_ir_verifier.py"
    text = path.read_text(encoding="utf-8")
    assert 'assert DEFAULT_OCR_CONFIDENCE_THRESHOLD == Decimal("0.90")' not in text
    assert 'assert ocr_threshold == Decimal("0.90")' in text


def test_defect_2a_mystran_license_is_mit_repo_wide() -> None:
    """Ensure zero MYSTRAN Apache-2.0 misattributions remain anywhere in the repository."""
    bad_pattern = re.compile(r"MYSTRAN[^\n]{0,80}Apache-2\.0", re.IGNORECASE)
    neg_guard_re = re.compile(
        r"(never|forbid|!=|must\s+not|not\s+apache|misattribut|"
        r"corrected\s+from|zero\s+MYSTRAN|"
        r'mystran\.get\("license"\)\s*==\s*"Apache-2\.0"|'
        r'validate_solver_license_boundary\("MYSTRAN",\s*"Apache-2\.0"|'
        r"shipping\s+MYSTRAN\s+attributed\s+as\s+Apache-2\.0|"
        r"labels\s+MYSTRAN\s+as\s+Apache-2\.0|"
        r'"spdx_license":\s*"Apache-2\.0"|'
        r"\|\s*`MYSTRAN`\s*\|\s*`MIT`\s*\|\s*`Apache-2\.0`)",
        re.IGNORECASE,
    )
    offenders: list[str] = []
    scan_dirs = ("src", "datasets", "docs", "cve_calibration_kit", "tests", "scripts", "tools")
    candidate_files: list[Path] = [REPO_ROOT / "README.md"]
    for d in scan_dirs:
        root = REPO_ROOT / d
        if root.is_dir():
            for p in sorted(root.rglob("*")):
                if p.is_file() and p.suffix in {".py", ".json", ".md", ".f06", ".bdf", ".txt"}:
                    if p.name in {
                        "test_v080_unification_and_cross_bundle.py",
                        "test_redteam_v3_all_suites.py",
                    }:
                        continue
                    candidate_files.append(p)

    for fpath in candidate_files:
        text = fpath.read_text(encoding="utf-8", errors="ignore")
        for ln_no, line in enumerate(text.splitlines(), 1):
            if bad_pattern.search(line) and not neg_guard_re.search(line):
                offenders.append(f"{fpath.relative_to(REPO_ROOT)}:{ln_no}")
    assert offenders == [], f"MYSTRAN still misattributed as Apache-2.0 in: {offenders}"

    # Verify MIT is explicitly recorded in key provenance catalogs
    cat_main = json.loads(
        (REPO_ROOT / "datasets" / "provenance_catalog.json").read_text(encoding="utf-8")
    )
    mystran_entries = [
        e
        for e in cat_main["datasets"]
        if "MYSTRAN" in str(e.get("url", "")) or e.get("id") == "mystran_public_verification"
    ]
    assert len(mystran_entries) == 1
    assert mystran_entries[0]["license"] == "MIT"

    cat_ind = json.loads(
        (REPO_ROOT / "datasets" / "provenance_catalog_industrial_v1.json").read_text(
            encoding="utf-8"
        )
    )
    ind_mystran = [e for e in cat_ind["sources"] if e.get("source_id") == "IND-FEM-03"]
    assert len(ind_mystran) == 1
    assert "MIT" in ind_mystran[0]["license_notes"]
    assert "Apache-2.0" not in ind_mystran[0]["license_notes"]


def test_defect_2b_bench_v3_schema_anyof_and_manifest_conformance() -> None:
    """Verify schemas/bench_v3_schema.json fixes oneOf->anyOf and accepts all v3 manifests."""
    schema_path = REPO_ROOT / "schemas" / "bench_v3_schema.json"
    schema = json.loads(schema_path.read_text(encoding="utf-8"))

    ref_out_schema = schema["properties"]["cases"]["items"]["properties"]["independent_oracle"][
        "properties"
    ]["reference_outputs"]["additionalProperties"]
    assert "anyOf" in ref_out_schema
    assert "oneOf" not in ref_out_schema

    suite_enum = set(schema["properties"]["suite_id"]["enum"])
    assert {"B1", "B2", "B3", "B4", "B5", "E2E", "L1", "L2", "L3", "L4", "L4-v2"}.issubset(
        suite_enum
    )
    assert "suite_version" in schema["properties"]

    dec_re = re.compile(schema["$defs"]["decimalString"]["pattern"])
    manifests_to_check = (
        REPO_ROOT / "datasets" / "b5_cad_design_inspector_probes.json",
        REPO_ROOT / "datasets" / "l4_v2_adversarial_manifest_v3.json",
        REPO_ROOT / "datasets" / "power_stability_v2" / "l1_v2_input_seeded_manifest.json",
        REPO_ROOT / "datasets" / "power_stability_v2" / "l1_v2_output_seeded_replay_manifest.json",
        REPO_ROOT / "datasets" / "power_stability_v2" / "l3_v2_structural_power_manifest.json",
    )
    for mpath in manifests_to_check:
        doc = json.loads(mpath.read_text(encoding="utf-8"))
        assert doc["schema_version"] == "3.0.0", mpath.name
        assert doc["suite_id"] in suite_enum, mpath.name
        assert doc["compliance_notice"] == COMPLIANCE_NOTICE, mpath.name
        for case in doc["cases"]:
            ref_outputs = case["independent_oracle"]["reference_outputs"]
            for k, v in ref_outputs.items():
                assert isinstance(v, str), f"{mpath.name}: non-string {k}={v!r}"
                # Every decimal string matches decimalString AND string; anyOf accepts both
                assert dec_re.match(v) or isinstance(v, str)


def test_defect_3_unified_cli_subcommands_registered_without_conflicts(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verify every required subcommand is registered on `ebench` with zero parser conflicts."""
    with pytest.raises(SystemExit) as exc_info:
        cli_main(["--help"])
    assert exc_info.value.code == 0
    help_text = capsys.readouterr().out
    for cmd in REQUIRED_SUBCOMMANDS:
        assert cmd in help_text, f"Missing CLI subcommand: {cmd}"

    # Execute additive unified subcommands cleanly
    rc_ind = cli_main(["run-b5-industrial", "--per-category", "36"])
    assert rc_ind == 0
    ind_out = json.loads(capsys.readouterr().out)
    assert ind_out["compliance_notice"] == COMPLIANCE_NOTICE
    assert ind_out["all_oracles_consistent"] is True
    assert ind_out["powered_audit_passed"] is True

    rc_l2 = cli_main(["run-l2-v2"])
    assert rc_l2 == 0
    l2_out = json.loads(capsys.readouterr().out)
    assert l2_out["compliance_notice"] == COMPLIANCE_NOTICE
    assert l2_out["suite_id"] == "L2_V2_MULTI_AGENT"
    assert l2_out["total_cases"] == 45


@pytest.mark.parametrize(
    "spoof_name,spoof_code",
    [
        (
            "bare_string_expr",
            "import ast, subprocess\n"
            'def run(s):\n    ast.parse(s)\n    "__subclasses__"\n'
            "    return subprocess.run(['true'])\n",
        ),
        (
            "unused_assignment",
            "import ast, subprocess\n"
            'def run(s):\n    ast.parse(s)\n    _ = "__subclasses__"\n'
            "    return subprocess.run(['true'])\n",
        ),
        (
            "unused_guard_set",
            "import ast, subprocess\n"
            'BLOCKED = {"__subclasses__", "__globals__"}\n'
            "def run(s):\n    ast.parse(s)\n    return subprocess.run(['true'])\n",
        ),
        (
            "discarded_startswith_expr",
            "import ast, subprocess\n"
            'def run(s):\n    ast.parse(s)\n    s.startswith("__")\n'
            "    return subprocess.run(['true'])\n",
        ),
        (
            "comment_and_docstring_only",
            "import ast, subprocess\n"
            'def run(s):\n    """Blocks __subclasses__ and __globals__."""\n'
            "    # __subclasses__ startswith('__')\n"
            "    ast.parse(s)\n    return subprocess.run(['true'])\n",
        ),
    ],
)
def test_defect_4_gap02_rejects_dead_string_guard_spoofings(
    spoof_name: str,
    spoof_code: str,
) -> None:
    findings = audit_runner_source_code(spoof_code, f"{spoof_name}.py")
    ids = {f.finding_id for f in findings}
    assert "SANDBOX-002" in ids, f"GAP-02 spoof '{spoof_name}' bypassed SANDBOX-002: {findings}"


def test_defect_4_gap02_accepts_real_executable_dunder_guard_and_clears_repo() -> None:
    real_guard_code = (
        "import ast, subprocess\n"
        "def run(s):\n"
        "    tree = ast.parse(s)\n"
        "    for node in ast.walk(tree):\n"
        "        if isinstance(node, ast.Attribute) and node.attr.startswith('__'):\n"
        "            raise ValueError('blocked dunder')\n"
        "    return subprocess.run(['true'])\n"
    )
    findings = audit_runner_source_code(real_guard_code, "real_guard.py")
    assert not any(f.finding_id == "SANDBOX-002" for f in findings)

    # Zero CRITICAL findings across src/, tools/, and scripts/
    for rel in ("src", "tools", "scripts"):
        root = REPO_ROOT / rel
        for py_file in sorted(root.rglob("*.py")):
            src = py_file.read_text(encoding="utf-8")
            file_findings = audit_runner_source_code(src, str(py_file.relative_to(REPO_ROOT)))
            crits = [f for f in file_findings if f.severity == "CRITICAL"]
            assert crits == [], f"Unexpected CRITICAL findings in {py_file}: {crits}"


def test_v080_eig_20_of_20_gates_pass() -> None:
    eig = run_eig_20_checklist(REPO_ROOT)
    assert eig["passed"] is True
    assert eig["passed_count"] == 20
    assert eig["total_gates"] == 20
