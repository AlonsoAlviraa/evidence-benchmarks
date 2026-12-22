"""Regression tests for GAP-02 (static AST analyzer vs sandbox) and ORACLE-002 co-location."""

from __future__ import annotations

from pathlib import Path

from evidence_benchmarks.integrity_auditor import (
    audit_holdout_colocation,
    audit_runner_source_code,
)


def test_gap02_pure_static_ast_analyzer_has_no_sandbox002_fp() -> None:
    src = """
import ast
from pathlib import Path

def scan(path: Path) -> int:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    return sum(1 for _ in ast.walk(tree))
"""
    findings = audit_runner_source_code(src, "check_repo_integrity.py")
    assert not any(f.finding_id in ("SANDBOX-001", "SANDBOX-002") for f in findings)


def test_gap02_does_not_allow_execution_bypasses_with_ast_parse() -> None:
    bypasses = [
        "import ast, subprocess\nt = ast.parse('1')\nsubprocess.run(['echo', 'hi'])",
        "import ast, importlib\nt = ast.parse('1')\nimportlib.import_module('os')",
        "import ast\nt = ast.parse('1')\neval('1+1')",
        "import ast\nt = ast.parse('1')\nexec('x=1')",
        "import ast, ctypes\nt = ast.parse('1')",
        "import ast\nt = ast.parse('1')\ngetattr(__builtins__, 'eval')('1')",
    ]
    for idx, code in enumerate(bypasses):
        findings = audit_runner_source_code(code, f"bypass_{idx}.py")
        ids = {f.finding_id for f in findings}
        assert ids & {"SANDBOX-001", "SANDBOX-002"}, f"Bypass #{idx} slipped through: {code}"


def test_oracle002_detects_colocated_holdout_and_passes_isolated(tmp_path: Path) -> None:
    bad_dir = tmp_path / "colocated"
    bad_dir.mkdir()
    holdout = bad_dir / "holdout_cases.json"
    holdout.write_text("[]", encoding="utf-8")
    (bad_dir / "build_holdout_dataset.py").write_text("pass\n", encoding="utf-8")
    findings = audit_holdout_colocation(holdout)
    assert any(f.finding_id == "ORACLE-002" for f in findings)

    good_dir = tmp_path / "isolated"
    good_dir.mkdir()
    clean_holdout = good_dir / "holdout_cases.json"
    clean_holdout.write_text("[]", encoding="utf-8")
    assert audit_holdout_colocation(clean_holdout) == []
