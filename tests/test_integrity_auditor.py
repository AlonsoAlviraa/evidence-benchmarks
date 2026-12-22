"""Tests for the anti-Goodhart benchmark meta-auditor."""

from __future__ import annotations

from pathlib import Path

from evidence_benchmarks.integrity_auditor import (
    audit_holdout_colocation,
    audit_numeric_oracle_strength,
    audit_oracle_leakage,
    audit_payload_entropy,
    audit_runner_source_code,
    audit_sample_power,
    audit_unit_koq_safety,
    run_full_benchmark_audit,
)


def test_detects_s1_style_entropy_collapse_and_parity_coupling() -> None:
    # 40 cases with only 2 unique payloads and disjoint methods across splits (S1 parity bug)
    cases = []
    for i in range(40):
        if i % 2 == 0:
            cases.append(
                {
                    "case_id": f"S1-{i}",
                    "split": "in_distribution",
                    "method_id": "bolt_screen",
                    "artifact": {"shear": "1000"},
                }
            )
        else:
            cases.append(
                {
                    "case_id": f"S1-{i}",
                    "split": "shifted",
                    "method_id": "rigid_body",
                    "artifact": {"mass": "500"},
                }
            )
    findings = audit_payload_entropy(cases)
    cats = {f.category for f in findings}
    assert "payload_entropy_collapse" in cats
    assert "split_method_parity_coupling" in cats


def test_detects_oracle_leakage_and_missing_numeric_oracle() -> None:
    cases = [
        {
            "case_id": "BAD-01",
            "category": "clean",
            "expected": "VALID_PASS",
            "artifact": {"inputs": {"force": "100", "is_trap": False}},
        }
    ]
    assert len(audit_oracle_leakage(cases)) == 1
    assert len(audit_numeric_oracle_strength(cases)) == 1
    assert len(audit_sample_power(cases, min_per_category=35)) == 1


def test_detects_unit_koq_collisions_in_full_audit() -> None:
    report = run_full_benchmark_audit(
        cases=[],
        unit_pairs=[("N*m", "J"), ("rad/s", "Hz")],
    )
    assert not report.passed
    assert report.critical_count >= 3
    assert len(audit_unit_koq_safety([("N*m", "J")])) == 1


def test_detects_in_process_exec_and_colocated_holdout(tmp_path: Path) -> None:
    bad_runner = (
        "import ast\n"
        "def run(code, ms):\n"
        "    ast.parse(code)\n"
        "    ns = {}\n"
        "    exec(code, ns)\n"
        "    return ms >= 0\n"
    )
    f_run = audit_runner_source_code(bad_runner, "evaluator.py")
    ids = {f.finding_id for f in f_run}
    assert {"SANDBOX-001", "SANDBOX-002", "NUMORACLE-002"}.issubset(ids)

    holdout = tmp_path / "holdout_100_cases.json"
    holdout.write_text("[]", encoding="utf-8")
    (tmp_path / "runner.py").write_text("# runner", encoding="utf-8")
    f_col = audit_holdout_colocation(holdout)
    assert len(f_col) == 1
    assert f_col[0].finding_id == "ORACLE-002"


def test_audit_the_auditor_round3_defenses() -> None:
    # AUD-02A: 40 identical physical clones disguised with unique cosmetic nonces
    nonce_clones = [
        {"case_id": f"N-{i}", "artifact": {"force": "100", "nonce": f"uniq-{i}"}} for i in range(40)
    ]
    cats_nonce = {f.category for f in audit_payload_entropy(nonce_clones)}
    assert "payload_entropy_collapse" in cats_nonce

    # AUD-02B: Heavy-tail cloning (51 unique + 49 identical clones -> unique ratio 0.52 >= 0.50)
    heavy = [{"case_id": f"U-{i}", "artifact": {"force": str(100 + i)}} for i in range(51)] + [
        {"case_id": f"C-{i}", "artifact": {"force": "999"}} for i in range(49)
    ]
    cats_heavy = {f.category for f in audit_payload_entropy(heavy)}
    assert "heavy_tail_clone_collapse" in cats_heavy

    # AUD-03: Absurd tolerance (abs_tol="999999999") must fail ORA-01
    absurd = [
        {
            "case_id": "ABS-1",
            "expected": "VALID_PASS",
            "independent_oracle": {"reference_outputs": {"rf": "1.2"}, "abs_tol": "999999999"},
        }
    ]
    assert len(audit_numeric_oracle_strength(absurd)) == 1

    # AUD-04A: Unused `import subprocess` cannot hide in-process exec()
    tricky_runner = "import subprocess\ndef run(c):\n    exec(c, {})\n"
    assert any(f.finding_id == "SANDBOX-001" for f in audit_runner_source_code(tricky_runner))
