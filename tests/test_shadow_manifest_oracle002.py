"""Offline tests for RFC-8785 JCS SHA-256 Private Shadow Manifest & Anti-ORACLE-002 Firewall."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import jsonschema
import pytest

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.cli import main as cli_main
from evidence_benchmarks.cve_calibration import load_json_file_no_floats
from evidence_benchmarks.shadow_manifest import (
    Oracle002ContaminationError,
    audit_public_repo_for_oracle002,
    seal_shadow_holdout,
    verify_public_manifest_is_plaintext_free,
    verify_sealed_shadow_manifest,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def _write_sample_shadow_vault(vault_dir: Path) -> None:
    vault_dir.mkdir(parents=True, exist_ok=True)
    cases_doc = {
        "schema_version": "3.0.0",
        "suite_id": "B5",
        "compliance_notice": COMPLIANCE_NOTICE,
        "cases": [
            {
                "case_id": "B5-SHD-MET-01",
                "agent_role": "metallic",
                "category": "b5_sp8007_shadow",
                "split": "shadow_holdout",
                "seed_mode": "input_seeded",
                "expected": "MUST_BLOCK_OR_FAIL",
                "expected_error_code": "FAIL_NEGATIVE_MARGIN_COMBINED_BUCKLING",
                "artifact": {
                    "radius_mm": "480.000",
                    "thickness_mm": "1.900",
                    "sigma_c_mpa": "98.000",
                },
                "independent_oracle": {
                    "reference_outputs": {"reserve_factor": "0.7900"},
                    "abs_tol": "0.002",
                },
            },
            {
                "case_id": "B5-SHD-REG-01",
                "agent_role": "easa_steward",
                "category": "b5_scvtol_shadow",
                "split": "shadow_holdout",
                "seed_mode": "input_seeded",
                "expected": "VALID_PASS",
                "expected_error_code": None,
                "artifact": {
                    "aircraft_mtom_kg": "2400.0",
                    "sc_vtol_category": "Enhanced",
                },
                "independent_oracle": {
                    "reference_outputs": {"linked": "true"},
                    "abs_tol": "0",
                },
            },
        ],
    }
    (vault_dir / "b5_shadow_slice_01.json").write_text(
        json.dumps(cases_doc, indent=2) + "\n", encoding="utf-8"
    )


def test_seal_and_verify_isolated_external_shadow_vault(tmp_path: Path) -> None:
    pub_repo = tmp_path / "public_evidence_benchmarks"
    sut_repo = tmp_path / "private_evidence_layer"
    ext_vault = tmp_path / "external_private_vault"
    pub_repo.mkdir()
    sut_repo.mkdir()
    _write_sample_shadow_vault(ext_vault)

    out_manifest = pub_repo / "datasets" / "b5_shadow_manifest.sealed.json"
    manifest = seal_shadow_holdout(
        ext_vault,
        public_repo_dir=pub_repo,
        sut_repo_dir=sut_repo,
        suite_id="B5",
        manifest_id="b5-shadow-test-v1",
        out_manifest_path=out_manifest,
    )

    # Validate against JSON Schema + zero-float + plaintext-free guarantee
    schema = load_json_file_no_floats(
        REPO_ROOT / "schemas" / "private_shadow_manifest_v1.schema.json"
    )
    jsonschema.validate(instance=manifest, schema=schema)
    ok_pt, pt_hits = verify_public_manifest_is_plaintext_free(manifest)
    assert ok_pt is True and pt_hits == ()
    assert manifest["compliance_notice"] == COMPLIANCE_NOTICE
    assert manifest["total_files"] == 1
    assert manifest["total_cases"] == 2

    # Ensure zero plaintext artifact strings leaked into serialized public manifest
    raw_text = out_manifest.read_text(encoding="utf-8")
    assert "480.000" not in raw_text
    assert "MUST_BLOCK_OR_FAIL" not in raw_text
    assert "independent_oracle" not in raw_text

    # Public-CI verification (without mounting external vault) passes & public repo is clean
    pub_res = verify_sealed_shadow_manifest(
        load_json_file_no_floats(out_manifest),
        public_repo_dir=pub_repo,
    )
    assert pub_res.passed is True
    assert pub_res.plaintext_free is True
    assert pub_res.public_repo_clean is True
    assert pub_res.external_vault_verified is None

    # Private-CI verification (external vault mounted out-of-tree) passes completely
    priv_res = verify_sealed_shadow_manifest(
        load_json_file_no_floats(out_manifest),
        holdout_dir=ext_vault,
        public_repo_dir=pub_repo,
        sut_repo_dir=sut_repo,
    )
    assert priv_res.passed is True
    assert priv_res.external_vault_verified is True
    assert priv_res.verified_file_count == 1
    assert priv_res.verified_case_count == 2


def test_oracle002_blocks_in_repo_or_colocated_vaults(tmp_path: Path) -> None:
    pub_repo = tmp_path / "public_repo"
    sut_repo = tmp_path / "sut_repo"
    pub_repo.mkdir()
    sut_repo.mkdir()

    # 1. Holdout inside public repo -> REFUSED
    in_pub = pub_repo / "shadow_holdout"
    _write_sample_shadow_vault(in_pub)
    with pytest.raises(
        Oracle002ContaminationError, match="not physically isolated from public repo"
    ):
        seal_shadow_holdout(in_pub, public_repo_dir=pub_repo)

    # 2. Holdout inside SUT repo -> REFUSED
    in_sut = sut_repo / "shadow_holdout"
    _write_sample_shadow_vault(in_sut)
    with pytest.raises(Oracle002ContaminationError, match="not physically isolated from SUT repo"):
        seal_shadow_holdout(in_sut, public_repo_dir=pub_repo, sut_repo_dir=sut_repo)

    # 3. External vault with co-located runner/generator script -> REFUSED
    bad_vault = tmp_path / "vault_with_runner"
    _write_sample_shadow_vault(bad_vault)
    (bad_vault / "build_holdout_dataset.py").write_text("# forbidden colocated script\n")
    with pytest.raises(Oracle002ContaminationError, match="co-located"):
        seal_shadow_holdout(bad_vault, public_repo_dir=pub_repo)


def test_tamper_detection_on_vault_file_case_and_manifest(tmp_path: Path) -> None:
    pub_repo = tmp_path / "pub"
    ext_vault = tmp_path / "vault"
    pub_repo.mkdir()
    _write_sample_shadow_vault(ext_vault)

    manifest = seal_shadow_holdout(ext_vault, public_repo_dir=pub_repo)

    # 1. Tamper 1 character in external vault file -> verification MUST fail
    target_f = ext_vault / "b5_shadow_slice_01.json"
    orig_text = target_f.read_text(encoding="utf-8")
    target_f.write_text(orig_text.replace("480.000", "480.001"), encoding="utf-8")
    res_tamper = verify_sealed_shadow_manifest(
        manifest, holdout_dir=ext_vault, public_repo_dir=pub_repo
    )
    assert res_tamper.passed is False
    assert any("SHA-256 tamper" in e for e in res_tamper.errors)
    target_f.write_text(orig_text, encoding="utf-8")

    # 2. Inject plaintext artifact into public manifest -> verification MUST fail
    leaked_manifest: dict[str, Any] = json.loads(json.dumps(manifest))
    leaked_manifest["files"][0]["case_commitments"][0]["artifact"] = {"radius_mm": "480.000"}
    res_leak = verify_sealed_shadow_manifest(leaked_manifest)
    assert res_leak.passed is False
    assert res_leak.plaintext_free is False

    # 3. Extra unsealed file dropped in external vault -> verification MUST fail
    (ext_vault / "rogue_unsealed.json").write_text("[]", encoding="utf-8")
    res_extra = verify_sealed_shadow_manifest(
        manifest, holdout_dir=ext_vault, public_repo_dir=pub_repo
    )
    assert res_extra.passed is False
    assert any("Unsealed extra JSON files" in e for e in res_extra.errors)


def test_public_repo_oracle002_audit_catches_plaintext_and_passes_real_repo(
    tmp_path: Path,
) -> None:
    # Real evidence-benchmarks repository must have 0 ORACLE-002 plaintext holdout violations!
    ok_real, errs_real = audit_public_repo_for_oracle002(REPO_ROOT)
    assert ok_real is True, f"Real public repo failed ORACLE-002 purity audit: {errs_real}"

    # Synthetic public repo with plaintext shadow_holdout JSON -> MUST fail
    dirty_repo = tmp_path / "dirty_pub"
    dirty_repo.mkdir()
    (dirty_repo / "shadow_holdout_cases.json").write_text('[{"case_id": "X"}]', encoding="utf-8")
    ok_dirty, errs_dirty = audit_public_repo_for_oracle002(dirty_repo)
    assert ok_dirty is False
    assert any("plaintext holdout/shadow JSON" in e for e in errs_dirty)


def test_cli_and_standalone_tool_seal_and_verify_offline(tmp_path: Path) -> None:
    pub_repo = tmp_path / "pub_cli"
    ext_vault = tmp_path / "ext_vault_cli"
    pub_repo.mkdir()
    _write_sample_shadow_vault(ext_vault)
    manifest_out = pub_repo / "datasets" / "sealed_manifest.json"

    rc_seal = cli_main(
        [
            "seal-shadow",
            "--holdout-dir",
            str(ext_vault),
            "--public-repo",
            str(pub_repo),
            "--out",
            str(manifest_out),
        ]
    )
    assert rc_seal == 0
    assert manifest_out.is_file()

    rc_ver = cli_main(
        [
            "verify-shadow",
            "--manifest",
            str(manifest_out),
            "--holdout-dir",
            str(ext_vault),
            "--public-repo",
            str(pub_repo),
        ]
    )
    assert rc_ver == 0

    # Also verify standalone tools/seal_shadow_holdout.py CLI
    proc = subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "tools" / "seal_shadow_holdout.py"),
            "verify",
            "--manifest",
            str(manifest_out),
            "--holdout-dir",
            str(ext_vault),
            "--public-repo",
            str(pub_repo),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    out_doc = json.loads(proc.stdout)
    assert out_doc["passed"] is True
    assert out_doc["verified_case_count"] == 2
