"""Regression tests for GAP-02 (SANDBOX-002 AST static analyzer precision) and ORACLE-002."""

from __future__ import annotations

from pathlib import Path

from evidence_benchmarks.integrity_auditor import (
    audit_holdout_colocation,
    audit_runner_source_code,
)


def test_gap02_readonly_static_ast_analyzer_does_not_trigger_sandbox_002() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    checker_path = repo_root / "tools" / "check_repo_integrity.py"
    src = checker_path.read_text(encoding="utf-8")
    findings = audit_runner_source_code(src, "tools/check_repo_integrity.py")
    assert findings == [], f"Unexpected false positive on static AST analyzer: {findings}"


def test_gap02_ast_sandbox_runners_still_trigger_sandbox_001_and_002() -> None:
    # 1. ast.parse + exec without dunder guard -> BOTH SANDBOX-001 and SANDBOX-002
    exec_runner = "import ast\ndef run(code):\n    ast.parse(code)\n    exec(code, {})\n"
    ids_exec = {f.finding_id for f in audit_runner_source_code(exec_runner, "bad_exec.py")}
    assert {"SANDBOX-001", "SANDBOX-002"}.issubset(ids_exec)

    # 2. ast.parse + eval without dunder guard -> BOTH SANDBOX-001 and SANDBOX-002
    eval_runner = "from ast import parse\ndef run(expr):\n    parse(expr)\n    return eval(expr)\n"
    ids_eval = {f.finding_id for f in audit_runner_source_code(eval_runner, "bad_eval.py")}
    assert {"SANDBOX-001", "SANDBOX-002"}.issubset(ids_eval)

    # 3. ast.parse + subprocess runner without dunder guard -> SANDBOX-002 MUST STILL FIRE!
    subproc_runner = (
        "import ast\nimport subprocess\n"
        "def run(code):\n    ast.parse(code)\n    subprocess.run(['python3', '-c', code])\n"
    )
    ids_sub = {f.finding_id for f in audit_runner_source_code(subproc_runner, "bad_subproc.py")}
    assert "SANDBOX-002" in ids_sub

    # 4. ast.parse + compile/importlib without dunder guard -> SANDBOX-002 MUST STILL FIRE!
    compile_runner = (
        "import ast\ndef run(code):\n"
        "    t = ast.parse(code)\n"
        "    return compile(t, '<x>', 'exec')\n"
    )
    ids_comp = {f.finding_id for f in audit_runner_source_code(compile_runner, "bad_compile.py")}
    assert "SANDBOX-002" in ids_comp

    # 5. Hardened oracle_contract.py (uses ast.parse + subprocess WITH dunder guards) -> 0 findings
    repo_root = Path(__file__).resolve().parent.parent
    oracle_src = (repo_root / "src" / "evidence_benchmarks" / "oracle_contract.py").read_text(
        encoding="utf-8"
    )
    assert audit_runner_source_code(oracle_src, "oracle_contract.py") == []


def test_oracle002_synthetic_colocated_and_isolated_holdout_vectors(tmp_path: Path) -> None:
    # Synthetic replication of `ebench audit-repo bench` (13 holdouts co-located with runner)
    bad_dir = tmp_path / "bench_colocated"
    bad_dir.mkdir()
    (bad_dir / "build_holdout_dataset.py").write_text("# generator\n", encoding="utf-8")
    (bad_dir / "runner.py").write_text("# runner\n", encoding="utf-8")
    total_crit = 0
    for idx in range(1, 14):
        hf = bad_dir / f"holdout_slice_{idx:02d}.json"
        hf.write_text("[]", encoding="utf-8")
        findings = audit_holdout_colocation(hf)
        assert len(findings) == 1
        assert findings[0].finding_id == "ORACLE-002"
        assert findings[0].severity == "CRITICAL"
        assert "build_holdout_dataset.py" in findings[0].detail
        assert "runner.py" in findings[0].detail
        total_crit += 1
    assert total_crit == 13

    # Isolated holdout directory (zero co-located runner/generator scripts) -> 0 findings
    good_dir = tmp_path / "sealed_holdout_external"
    good_dir.mkdir()
    isolated_hf = good_dir / "holdout_sealed.json"
    isolated_hf.write_text("[]", encoding="utf-8")
    assert audit_holdout_colocation(isolated_hf) == []
