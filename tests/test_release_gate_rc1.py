"""Offline red-team tests for S40-B pre-v1.0.0-rc1 release gate & 20/20 EIG matrix.

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.cli import main as cli_main
from evidence_benchmarks.cve_calibration import load_json_file_no_floats
from evidence_benchmarks.integrity_auditor import audit_runner_source_code
from evidence_benchmarks.oracle_contract import (
    VERIFICATION_AUTOMATED_VERIFIED,
    VERIFICATION_HUMAN_REQUIRED,
    run_eig_20_checklist,
)
from evidence_benchmarks.release_gate_rc1 import (
    DEFAULT_PRIVATE_VAULT_REPO,
    EXCLUDED_MODEL_ID,
    GAP02_REDTEAM_VECTORS,
    RELEASE_TARGET,
    ReleaseGateRC1Report,
    _summarize_suite_power,
    check_compliance_notice_and_aerospace_scope,
    check_gap02_zero_bypasses,
    check_gemini_4_neon_exclusion,
    check_manifest_bit_for_bit_reproducibility,
    check_oracle002_private_vault_isolation,
    check_zero_float_and_sut_decoupling,
    export_rc1_audit_artifacts,
    render_rc1_markdown_report,
    run_pre_v1_rc1_release_gate,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def _assert_no_python_floats(obj: Any, path: str = "$") -> None:
    if isinstance(obj, float):
        raise AssertionError(f"Unexpected Python float at {path}: {obj!r}")
    if isinstance(obj, dict):
        for k, v in obj.items():
            _assert_no_python_floats(v, f"{path}.{k}")
    elif isinstance(obj, (list, tuple)):
        for i, v in enumerate(obj):
            _assert_no_python_floats(v, f"{path}[{i}]")


@pytest.fixture(scope="module")
def rc1_gen_report() -> ReleaseGateRC1Report:
    return run_pre_v1_rc1_release_gate(REPO_ROOT, verify_committed_disk_parity=False)


def test_eig_20_checklist_programmatic_full_20_gates_and_determinism(
    rc1_gen_report: ReleaseGateRC1Report,
) -> None:
    res_a = rc1_gen_report.eig_20_summary
    res_b = run_eig_20_checklist(REPO_ROOT)

    assert res_a["compliance_notice"] == COMPLIANCE_NOTICE
    assert res_a["passed"] is True
    assert res_a["passed_count"] == 20
    assert res_a["total_gates"] == 20
    assert res_a["implicit_gates_count"] == 0
    assert res_a["automated_verified_count"] == 19
    assert res_a["human_required_count"] == 1
    assert res_a["failed_count"] == 0
    assert res_a["human_signoff_required"] is True

    # Verify all 20 gates are present, ordered EIG-01..EIG-20, with 64-hex SHA-256 digests
    gates = res_a["gates"]
    assert len(gates) == 20
    expected_ids = [f"EIG-{i:02d}" for i in range(1, 21)]
    assert [g["gate_id"] for g in gates] == expected_ids
    assert len(res_a["gate_evidence_sha256"]) == 20

    for g in gates:
        assert g["passed"] is True
        assert g["automated_precheck_passed"] is True
        digest = g["evidence_sha256"]
        assert isinstance(digest, str) and len(digest) == 64
        assert all(ch in "0123456789abcdef" for ch in digest)
        assert res_a["gate_evidence_sha256"][g["gate_id"]] == digest
        if g["gate_id"] == "EIG-20":
            assert g["verification_label"] == VERIFICATION_HUMAN_REQUIRED
            assert g["human_signoff_required"] is True
        else:
            assert g["verification_label"] == VERIFICATION_AUTOMATED_VERIFIED
            assert g["human_signoff_required"] is False

    # Bit-for-bit determinism across independent runs
    assert res_a == res_b
    assert res_a["checklist_jcs_sha256"] == res_b["checklist_jcs_sha256"]
    assert len(res_a["checklist_jcs_sha256"]) == 64
    _assert_no_python_floats(res_a)


def test_pre_v1_rc1_release_gate_structure_and_zero_floats(
    rc1_gen_report: ReleaseGateRC1Report,
) -> None:
    rep = rc1_gen_report
    assert rep.compliance_notice == COMPLIANCE_NOTICE
    assert rep.release_target == RELEASE_TARGET
    assert rep.overall_automated_passed is True
    assert rep.human_signoff_required is True
    assert rep.checks_passed_count == 8
    assert rep.checks_total_count == 8
    assert rep.release_decision == "READY_FOR_V1_0_0_RC1_TAG_PENDING_HUMAN_EIG20_SIGNOFF"

    assert [c.check_id for c in rep.checks] == [f"RC1-0{i}" for i in range(1, 9)]
    for chk in rep.checks:
        assert chk.passed is True, f"{chk.check_id} failed: {chk.failures}"
        assert len(chk.evidence_sha256) == 64
        if chk.check_id == "RC1-07":
            assert chk.verification_label == VERIFICATION_HUMAN_REQUIRED
            assert chk.human_signoff_required is True
        else:
            assert chk.verification_label == VERIFICATION_AUTOMATED_VERIFIED
            assert chk.human_signoff_required is False

    _assert_no_python_floats(rep.to_dict())


def test_rc1_01_blocks_float_literal_and_sut_import_in_synthetic_repo(tmp_path: Path) -> None:
    (tmp_path / "src" / "pkg").mkdir(parents=True)
    (tmp_path / "src" / "pkg" / "bad_float.py").write_text("X = 1.5\n", encoding="utf-8")
    (tmp_path / "src" / "pkg" / "bad_sut.py").write_text(
        "import evidence_layer.kernel\n", encoding="utf-8"
    )
    chk = check_zero_float_and_sut_decoupling(tmp_path)
    assert chk.passed is False
    assert chk.evidence["float_violation_count"] == 1
    assert chk.evidence["sut_import_violation_count"] == 1


def test_rc1_01_blocks_json_float_in_datasets(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir(parents=True)
    (tmp_path / "src" / "ok.py").write_text("X = '1'\n", encoding="utf-8")
    (tmp_path / "datasets").mkdir(parents=True)
    (tmp_path / "datasets" / "bad.json").write_text('{"margin": 0.25}\n', encoding="utf-8")

    chk = check_zero_float_and_sut_decoupling(tmp_path)
    assert chk.passed is False
    assert chk.evidence["json_float_error_count"] == 1


def test_rc1_02_manifest_reproducibility_and_strict_disk_parity(
    rc1_gen_report: ReleaseGateRC1Report,
) -> None:
    chk_gen = next(c for c in rc1_gen_report.checks if c.check_id == "RC1-02")
    assert chk_gen.passed is True, chk_gen.failures
    assert chk_gen.evidence["power_stability_sha256sums_verified"] == 4
    assert chk_gen.evidence["manifests_double_checked"] >= 11
    for rec in chk_gen.evidence["manifests"]:
        assert rec["regen_bit_exact"] is True
        assert len(rec["jcs_sha256"]) == 64

    # Strict disk-parity check detects any stale committed manifest on disk
    chk_strict = check_manifest_bit_for_bit_reproducibility(
        REPO_ROOT, verify_committed_disk_parity=True
    )
    assert (
        chk_strict.evidence["committed_manifests_bit_exact"]
        + chk_strict.evidence["committed_manifests_drifted"]
        == 6
    )
    if chk_strict.evidence["committed_manifests_drifted"] > 0:
        assert chk_strict.passed is False
        assert len(chk_strict.failures) == chk_strict.evidence["committed_manifests_drifted"]
    else:
        assert chk_strict.passed is True


def test_rc1_03_oracle002_blocks_plaintext_holdout_in_synthetic_repo(tmp_path: Path) -> None:
    (tmp_path / "datasets").mkdir(parents=True)
    (tmp_path / "datasets" / "leaked_shadow_holdout.json").write_text(
        json.dumps(
            {
                "cases": [
                    {
                        "case_id": "LEAK-01",
                        "split": "shadow_holdout",
                        "seed_mode": "input_seeded",
                        "artifact": {"stress_mpa": "310"},
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    chk = check_oracle002_private_vault_isolation(tmp_path)
    assert chk.passed is False
    assert chk.evidence["public_repo_oracle002_clean"] is False
    assert chk.evidence["private_vault_repo"] == DEFAULT_PRIVATE_VAULT_REPO
    assert chk.evidence["one_byte_tamper_detected"] is True
    assert chk.evidence["in_tree_vault_blocked"] is True
    assert chk.evidence["colocated_runner_blocked"] is True


def test_rc1_04_gap02_catches_all_14_redteam_vectors_and_zero_repo_fp() -> None:
    assert len(GAP02_REDTEAM_VECTORS) == 14
    chk = check_gap02_zero_bypasses(REPO_ROOT)
    assert chk.passed is True, chk.failures
    assert chk.evidence["redteam_vectors_tested"] == 14
    assert chk.evidence["redteam_vectors_caught"] == 14
    assert chk.evidence["redteam_bypasses_missed"] == 0
    assert chk.evidence["repo_static_audit_findings"] == 0

    for rel in (
        "src/evidence_benchmarks/release_gate_rc1.py",
        "src/evidence_benchmarks/oracle_contract.py",
        "src/evidence_benchmarks/cli.py",
        "tools/check_repo_integrity.py",
    ):
        p = REPO_ROOT / rel
        assert audit_runner_source_code(p.read_text(encoding="utf-8"), rel) == []


def test_rc1_05_statistical_power_cp95_and_underpowered_rejection(
    rc1_gen_report: ReleaseGateRC1Report,
) -> None:
    chk = next(c for c in rc1_gen_report.checks if c.check_id == "RC1-05")
    assert chk.passed is True, chk.failures
    assert chk.evidence["cp95_threshold"] == "0.1000"
    assert chk.evidence["min_n_threshold"] == 36
    assert chk.evidence["powered_suites_count"] >= 7
    assert chk.evidence["powered_categories_total"] >= 39
    assert chk.evidence["global_max_cp95_hi_k0"] == "0.0974"

    # Negative test: n=35 exact CP95_hi=0.10003244... -> 0.1001 > 0.1000 must fail (SW5-025)
    n35_cases = [{"category": "cat_n35"} for _ in range(35)]
    sum35, errs35 = _summarize_suite_power("UNDERPOWERED_N35", n35_cases)
    assert sum35["passed"] is False
    assert sum35["min_n"] == 35
    assert len(errs35) == 1

    # Negative test: n=10 underpowered category must fail CP95 <= 0.1000
    underpowered_cases = [{"category": "cat_small"} for _ in range(10)]
    summary, errs = _summarize_suite_power("UNDERPOWERED_TEST", underpowered_cases)
    assert summary["passed"] is False
    assert summary["min_n"] == 10
    assert len(errs) == 1


def test_rc1_06_gemini_4_neon_excluded_across_all_surfaces() -> None:
    chk = check_gemini_4_neon_exclusion(REPO_ROOT)
    assert chk.passed is True, chk.failures
    assert chk.evidence["excluded_model_id"] == EXCLUDED_MODEL_ID
    assert all(chk.evidence["enforcement"].values())


def test_rc1_08_aerospace_scope_and_compliance_notice() -> None:
    chk8 = check_compliance_notice_and_aerospace_scope(REPO_ROOT)
    assert chk8.passed is True, chk8.failures
    assert chk8.evidence["verbatim_notice"] == COMPLIANCE_NOTICE
    assert chk8.evidence["commercial_scope_leakage_hits"] == 0


def test_cli_release_gate_rc1_determinism_and_artifact_export(
    rc1_gen_report: ReleaseGateRC1Report, tmp_path: Path, capsys: Any
) -> None:
    out_dir = tmp_path / "rc1_artifacts"
    rc = cli_main(["release-gate-rc1", "--skip-committed-disk-parity", "--out-dir", str(out_dir)])
    assert rc == 0

    stdout_doc = json.loads(capsys.readouterr().out)
    assert stdout_doc["compliance_notice"] == COMPLIANCE_NOTICE
    assert stdout_doc["overall_automated_passed"] is True
    assert stdout_doc["human_signoff_required"] is True

    # Cross-run bit-for-bit determinism between fixture run and CLI run
    assert stdout_doc["report_jcs_sha256"] == rc1_gen_report.report_jcs_sha256
    assert stdout_doc == rc1_gen_report.to_dict()

    json_file = out_dir / "release_gate_rc1_report.json"
    md_file = out_dir / "release_gate_rc1_summary.md"
    sums_file = out_dir / "SHA256SUMS.txt"
    assert json_file.is_file()
    assert md_file.is_file()
    assert sums_file.is_file()

    # Exported JSON must pass strict zero-float loader
    parsed = load_json_file_no_floats(json_file)
    assert parsed["report_jcs_sha256"] == rc1_gen_report.report_jcs_sha256

    # Markdown report contains verbatim compliance notice and all RC1/EIG identifiers
    md_text = md_file.read_text(encoding="utf-8")
    assert COMPLIANCE_NOTICE in md_text
    assert "RC1-01" in md_text and "RC1-08" in md_text
    assert "EIG-01" in md_text and "EIG-20" in md_text
    assert "HUMAN_REQUIRED" in md_text
    assert render_rc1_markdown_report(rc1_gen_report) == md_text

    # Direct export helper check
    exported = export_rc1_audit_artifacts(rc1_gen_report, tmp_path / "direct")
    assert set(exported.keys()) == {"json", "markdown", "sha256sums"}
    assert exported["markdown"].read_text(encoding="utf-8") == md_text
