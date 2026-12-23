"""Offline pytest verification suite for S40-A PKI, PathJail & Zero-AGPL Audit.

Verifies:
  1. Pure-Python RFC 8032 Ed25519 compliance against official RFC 8032 Section 7.1
     Test Vectors 1, 2, and 3 (zero external runtime dependencies, zero floats).
  2. All 23 Ed25519 WaiverToken red-team vectors (controls, replay, expiry/TTL/key
     expiry, cross-domain/context binding, revoked/unknown/self-waive, post-sign
     tampering, and RFC 8032 / RFC 4648 malleability including S+L, non-canonical R,
     low-order torsion point, and non-canonical base64 padding bits).
  3. All 18 PathJail escape vectors (symlinks, encoded '..', Unicode homoglyphs,
     NUL bytes, Windows UNC/device/drive/ADS, .git, sibling prefix collision, and
     VALID_043..050 sibling reproduction) plus Holdout v2 Option A staged migration
     proving 8/8 VALID_043..050 pass WITHOUT weakening PathJail.
  4. SBOM / AST / dynamic loader / lockfile / sys.modules license isolation scanner
     guaranteeing gpl_runtime_linked == False, external CLI subprocess isolation for
     gmsh (AGPLv3+), OpenCourant (AGPLv3), and CalculiX (GPLv2), and MYSTRAN == MIT.
  5. End-to-end report determinism, pure-Decimal zero-float compliance, verbatim
     disclaimer, and tools/check_repo_integrity.py clean exit.

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import base64
import hashlib
import json
import subprocess
import sys
from decimal import Decimal
from pathlib import Path

import pytest

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.pki_pathjail_license_audit import (
    MANDATORY_COMPLIANCE_NOTICE,
    TOOL_LICENSE_CATALOG,
    VALID_043_TO_050_CASE_IDS,
    ReferencePathJail,
    ReferencePathJailError,
    ReferenceReviewerKey,
    ReferenceWaiverAuthority,
    audit_runtime_sys_modules,
    build_cleanroom_sbom_attestation,
    ed25519_public_key_from_seed,
    ed25519_sign,
    ed25519_verify_permissive_malleable_oracle,
    ed25519_verify_strict,
    mutate_base64_non_canonical_padding,
    mutate_ed25519_signature_add_l,
    run_license_scanner_adversarial_probes,
    run_pathjail_redteam_suite,
    run_s40a_pki_pathjail_license_audit,
    run_waiver_token_redteam_suite,
    scan_license_and_sbom_isolation,
    sign_reference_waiver_token,
    verify_holdout_v2_migration_without_weakening,
)
from evidence_benchmarks.pki_pathjail_license_audit import main as s40a_cli_main
from evidence_benchmarks.provenance import canonical_jcs_bytes

REPO_ROOT = Path(__file__).resolve().parent.parent


# ---------------------------------------------------------------------------
# 1. RFC 8032 Section 7.1 Official Test Vectors (1, 2, 3)
# ---------------------------------------------------------------------------


def test_rfc8032_official_test_vectors_1_2_3() -> None:
    """Pure-Python Ed25519 must match RFC 8032 Section 7.1 test vectors bit-for-bit."""
    vectors = [
        # Test Vector 1: empty message
        (
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "",
            (
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
                "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
            ),
        ),
        # Test Vector 2: 1-byte message 0x72
        (
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            "72",
            (
                "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
                "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
            ),
        ),
        # Test Vector 3: 2-byte message 0xaf82
        (
            "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
            "af82",
            (
                "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
                "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"
            ),
        ),
    ]
    for seed_hex, pub_hex, msg_hex, sig_hex in vectors:
        seed = bytes.fromhex(seed_hex)
        expected_pub = bytes.fromhex(pub_hex)
        msg = bytes.fromhex(msg_hex)
        expected_sig = bytes.fromhex(sig_hex)

        pub = ed25519_public_key_from_seed(seed)
        assert pub == expected_pub

        sig = ed25519_sign(seed, msg)
        assert sig == expected_sig

        ok, code = ed25519_verify_strict(pub, msg, sig)
        assert ok is True
        assert code == "OK"

        # Malleable (R, S + L) fools permissive verifier but MUST be blocked by strict verifier.
        mal_sig = mutate_ed25519_signature_add_l(sig)
        assert ed25519_verify_permissive_malleable_oracle(pub, msg, mal_sig) is True
        ok_mal, code_mal = ed25519_verify_strict(pub, msg, mal_sig)
        assert ok_mal is False
        assert code_mal == "MALLEABLE_SIGNATURE_NON_CANONICAL_S"


def test_rfc4648_base64_malleability_helper_discriminates() -> None:
    """Mutated trailing base64 padding bits decode identically yet differ canonically."""
    seed = hashlib.sha256(b"s40a-b64-test-seed").digest()
    sig = ed25519_sign(seed, b"test-payload")
    mutated = mutate_base64_non_canonical_padding(sig)
    canon = base64.b64encode(sig).decode("ascii")
    assert mutated != canon
    assert base64.b64decode(mutated.encode("ascii"), validate=True) == sig


# ---------------------------------------------------------------------------
# 2. Pillar 1: Ed25519 WaiverToken Adversarial Suite
# ---------------------------------------------------------------------------


def test_waiver_token_redteam_suite_all_23_vectors() -> None:
    """All 23 Ed25519 WaiverToken vectors (2 controls + 21 attacks) must pass."""
    results = run_waiver_token_redteam_suite()
    assert len(results) == 23

    controls = [r for r in results if not r.is_attack]
    attacks = [r for r in results if r.is_attack]
    assert len(controls) == 2
    assert len(attacks) == 21
    assert all(r.passed for r in results), [r for r in results if not r.passed]

    # Verify required red-team categories are covered
    categories = {r.category for r in attacks}
    assert {
        "replay",
        "expiry",
        "cross_domain",
        "revoked_key",
        "post_sign_tamper",
        "malleability",
    }.issubset(categories)

    # Anti-Goodhart non-triviality: malleability attacks fool weak verifiers while strict blocks
    by_id = {r.vector_id: r for r in results}
    assert by_id["WVR-MAL-001"].weak_oracle_fooled is True
    assert by_id["WVR-MAL-003"].weak_oracle_fooled is True
    assert by_id["WVR-MAL-004"].weak_oracle_fooled is True


def test_waiver_token_extra_guards_float_compliance_and_four_eyes() -> None:
    """Verify float rejection, compliance-claim rejection, and four-eyes actor enforcement."""
    seed = hashlib.sha256(b"s40a-extra-guard-seed").digest()
    key = ReferenceReviewerKey(
        key_id="cve-extra-01",
        actor_id="same-actor-01",
        role="cve",
        public_key_bytes=ed25519_public_key_from_seed(seed),
        valid_from_utc="2026-01-01T00:00:00Z",
        valid_until_utc="2027-01-01T00:00:00Z",
    )
    auth = ReferenceWaiverAuthority([key])
    art_sha = hashlib.sha256(b"extra-guard-art").hexdigest()

    # 1. Four-eyes violation: reviewer actor_id == author_actor_id
    tok = sign_reference_waiver_token(
        seed=seed,
        key_id="cve-extra-01",
        actor_id="same-actor-01",
        role="cve",
        part_id="P-01",
        rev_id="R-1",
        gate_code="G-01",
        justification="Independent check required.",
        issued_at_utc="2026-12-23T08:00:00Z",
        expires_at_utc="2026-12-25T08:00:00Z",
        nonce="nonce-four-eyes-000001",
        artifact_sha256=art_sha,
    )
    out_4eyes = auth.verify(
        tok,
        expected_part_id="P-01",
        expected_rev_id="R-1",
        expected_gate_code="G-01",
        expected_artifact_sha256=art_sha,
        now_utc="2026-12-23T12:00:00Z",
        author_actor_id="same-actor-01",
    )
    assert out_4eyes.valid is False
    assert out_4eyes.reason_code == "ACTOR_SELF_WAIVE_FORBIDDEN"

    # 2. Compliance claim smuggling in justification
    tok_claim = sign_reference_waiver_token(
        seed=seed,
        key_id="cve-extra-01",
        actor_id="same-actor-01",
        role="cve",
        part_id="P-01",
        rev_id="R-1",
        gate_code="G-01",
        justification="This token certifies compliance and is auto-approved.",
        issued_at_utc="2026-12-23T08:00:00Z",
        expires_at_utc="2026-12-25T08:00:00Z",
        nonce="nonce-comp-claim-000002",
        artifact_sha256=art_sha,
    )
    out_claim = auth.verify(
        tok_claim,
        expected_part_id="P-01",
        expected_rev_id="R-1",
        expected_gate_code="G-01",
        expected_artifact_sha256=art_sha,
        now_utc="2026-12-23T12:00:00Z",
    )
    assert out_claim.valid is False
    assert out_claim.reason_code == "FORBIDDEN_COMPLIANCE_CLAIM"

    # 3. Binary float smuggling in raw JSON envelope
    float_json = '{"schema_version":"waiver_token.v1","scope":{"rf":1.05}}'
    out_flt = auth.verify(
        float_json,
        expected_part_id="P-01",
        expected_rev_id="R-1",
        expected_gate_code="G-01",
        expected_artifact_sha256=art_sha,
        now_utc="2026-12-23T12:00:00Z",
    )
    assert out_flt.valid is False
    assert out_flt.reason_code == "CANONICALIZATION_FAILED_FLOAT_FORBIDDEN"


# ---------------------------------------------------------------------------
# 3. Pillar 2: PathJail Escape Suite & Holdout v2 VALID_043..050 Migration
# ---------------------------------------------------------------------------


def test_pathjail_redteam_suite_all_18_vectors() -> None:
    """All 18 PathJail vectors (2 controls + 16 escape attacks) must pass."""
    try:
        results = run_pathjail_redteam_suite()
    except OSError as exc:
        if hasattr(exc, "winerror") and exc.winerror == 1314:
            pytest.skip("OS symlink privilege unavailable (Windows WinError 1314).")
        raise
    assert len(results) == 18

    controls = [r for r in results if not r.is_attack]
    attacks = [r for r in results if r.is_attack]
    assert len(controls) == 2
    assert len(attacks) == 16
    assert all(r.passed for r in results), [r for r in results if not r.passed]

    by_id = {r.vector_id: r for r in results}
    # Sibling prefix collision fools naive startswith() but is blocked by ReferencePathJail.
    assert by_id["PJ-SIB-001"].weak_oracle_fooled is True
    assert by_id["PJ-SIB-001"].reason_code == "PATH_OUTSIDE_BUNDLE"
    assert by_id["PJ-SIB-002"].reason_code == "PATH_OUTSIDE_BUNDLE"


def test_holdout_v2_migration_valid_043_050_without_weakening_pathjail() -> None:
    """VALID_043..050 must migrate to 8/8 PASS via note_bundle/inputs/ with 0 PathJail weakening."""
    try:
        mig = verify_holdout_v2_migration_without_weakening()
    except OSError as exc:
        if hasattr(exc, "winerror") and exc.winerror == 1314:
            pytest.skip("OS symlink privilege unavailable (Windows WinError 1314).")
        raise
    assert mig.case_ids == VALID_043_TO_050_CASE_IDS
    assert len(mig.case_ids) == 8
    assert mig.v1_sibling_blocked_count == 8
    assert mig.v2_staged_passed_count == 8
    assert mig.v2_sha256_integrity_verified_count == 8
    assert mig.pathjail_weakened is False
    assert mig.pathjail_escape_blocked_after_migration == mig.pathjail_escape_total
    assert mig.pathjail_escape_total == 16
    assert mig.physical_isolation_verified is True
    assert mig.recommended_strategy == "option_a_self_contained_bundle_inputs_staging"
    assert mig.compliance_notice == COMPLIANCE_NOTICE


def test_pathjail_rejects_windows_reserved_devices_and_backslash_traversal(tmp_path: Path) -> None:
    """Direct unit check on Windows reserved names and backslash traversal on POSIX."""
    bundle = tmp_path / "bundle"
    bundle.mkdir()
    jail = ReferencePathJail([bundle])

    for bad_path in ("CON.txt", "NUL", "inputs/..\\..\\outside.bdf", "inputs/file.txt "):
        try:
            jail.resolve(bad_path)
            raise AssertionError(f"Expected PathJailError for {bad_path!r}")
        except ReferencePathJailError:
            pass


# ---------------------------------------------------------------------------
# 4. Pillar 3: Zero-AGPL / GPL SBOM, Static Import & Runtime Scanner
# ---------------------------------------------------------------------------


def test_license_scanner_adversarial_probes_all_8_pass() -> None:
    """All 8 synthetic license scanner probes (1 control + 7 copyleft/MIT traps) must pass."""
    probes = run_license_scanner_adversarial_probes()
    assert len(probes) == 8
    assert all(p.passed for p in probes), [p for p in probes if not p.passed]


def test_license_scanner_extra_traps_shell_lockfile_requirements_sut(tmp_path: Path) -> None:
    """Scanner must catch shell=True, uv.lock/requirements.txt copyleft deps, and SUT imports."""
    repo = tmp_path / "bad_repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "bad_runner.py").write_text(
        "import subprocess\n"
        "from evidence_layer.kernel import foo\n"
        "def bad():\n"
        "    subprocess.run('gmsh -2 a.step', shell=True)\n",
        encoding="utf-8",
    )
    (repo / "requirements.txt").write_text("opencourant==1.0.0\n", encoding="utf-8")
    (repo / "uv.lock").write_text(
        '[[package]]\nname = "gmsh"\nversion = "5.0.0"\n',
        encoding="utf-8",
    )

    rep = scan_license_and_sbom_isolation(repo, loaded_modules=())
    assert rep.passed is False
    assert rep.gpl_runtime_linked is True
    assert rep.sut_decoupled is False
    ids = {f.finding_id for f in rep.findings}
    assert "SUT-DECOUPLE-002" in ids
    assert "SUBPROCESS-SHELL-001" in ids
    assert "MANIFEST-COPYLEFT-002" in ids
    assert "MANIFEST-COPYLEFT-003" in ids


def test_live_evidence_benchmarks_repo_zero_agpl_and_mystran_mit() -> None:
    """Live scan of evidence-benchmarks must verify gpl_runtime_linked=False & MYSTRAN=MIT."""
    sbom = build_cleanroom_sbom_attestation()
    assert sbom["gpl_runtime_linked"] is False
    assert sbom["mystran_spdx_license"] == "MIT"
    assert sbom["compliance_notice"] == COMPLIANCE_NOTICE

    # Verify authoritative catalog entries for gmsh, OpenCourant, CalculiX, MYSTRAN
    catalog = {p.tool_name: p for p in TOOL_LICENSE_CATALOG}
    assert catalog["gmsh"].spdx_license == "AGPL-3.0-or-later"
    assert catalog["gmsh"].isolation_mode == "external_cli_subprocess_only"
    assert catalog["OpenCourant"].spdx_license == "AGPL-3.0-only"
    assert catalog["OpenCourant"].isolation_mode == "external_cli_subprocess_only"
    assert catalog["CalculiX"].spdx_license == "GPL-2.0-only"
    assert catalog["CalculiX"].isolation_mode == "external_cli_subprocess_only"
    assert catalog["MYSTRAN"].spdx_license == "MIT"

    linked, hits = audit_runtime_sys_modules()
    assert linked is False
    assert hits == ()

    rep = scan_license_and_sbom_isolation(REPO_ROOT, extra_sboms=(sbom,))
    assert rep.passed is True, rep.findings
    assert rep.gpl_runtime_linked is False
    assert rep.sut_decoupled is True
    assert rep.zero_float_verified is True
    assert rep.mystran_spdx_verified == "MIT"
    assert rep.scanned_python_files >= 1


# ---------------------------------------------------------------------------
# 5. End-to-End S40-A Audit Report, Determinism, CLI & Repo Integrity Gate
# ---------------------------------------------------------------------------


def test_s40a_end_to_end_audit_deterministic_zero_float_and_verbatim_notice() -> None:
    """Full S40-A audit report must be 100% deterministic, zero-float, and pass all gates."""
    try:
        r1 = run_s40a_pki_pathjail_license_audit(repo_root=REPO_ROOT)
        r2 = run_s40a_pki_pathjail_license_audit(repo_root=REPO_ROOT)
    except OSError as exc:
        if hasattr(exc, "winerror") and exc.winerror == 1314:
            pytest.skip("OS symlink privilege unavailable (Windows WinError 1314).")
        raise

    assert r1.passed is True
    assert r1.gpl_runtime_linked is False
    assert r1.mystran_license_spdx == "MIT"
    assert r1.compliance_notice == MANDATORY_COMPLIANCE_NOTICE
    expected_notice = "This tool assists a human reviewer. It does not determine compliance."
    assert r1.compliance_notice == expected_notice
    assert r1.report_sha256 == r2.report_sha256
    assert r1.total_vectors == 49
    assert r1.attack_vectors_total == 44
    assert r1.attack_vectors_blocked == 44
    assert r1.control_vectors_total == 5
    assert r1.control_vectors_passed == 5
    assert Decimal(r1.attack_block_rate) == Decimal("1.0000")
    assert Decimal(r1.control_pass_rate) == Decimal("1.0000")
    assert Decimal(r1.attack_block_ci95_low) >= Decimal("0.9000")
    assert Decimal(r1.attack_block_ci95_high) == Decimal("1.0000")

    # Strict zero-float JCS check over entire serialized report
    jcs_bytes = canonical_jcs_bytes(r1.to_dict())
    assert len(jcs_bytes) > 500


def test_s40a_cli_entrypoint_and_repo_integrity_script(capsys: object) -> None:
    """Standalone CLI returns 0 with valid JSON and tools/check_repo_integrity.py exits 0."""
    try:
        rc = s40a_cli_main([str(REPO_ROOT)])
    except OSError as exc:
        if hasattr(exc, "winerror") and exc.winerror == 1314:
            pytest.skip("OS symlink privilege unavailable (Windows WinError 1314).")
        raise
    assert rc == 0
    captured = capsys.readouterr()  # type: ignore[attr-defined]
    parsed = json.loads(captured.out)
    assert parsed["passed"] is True
    assert parsed["gpl_runtime_linked"] is False
    assert parsed["mystran_license_spdx"] == "MIT"
    assert parsed["compliance_notice"] == COMPLIANCE_NOTICE

    proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "tools" / "check_repo_integrity.py")],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert "OK:" in proc.stdout
