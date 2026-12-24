"""Offline pytest suite for SWARM-12 L6 Crypto, Ledger, PathJail & Supply-Chain Verification.

Verifies:
  1. 60 curated probes (10/family: 8 adversarial + 2 clean controls) across all 6 families.
  2. Official RFC 8032 Section 7.1 Ed25519 Test Vectors 1, 2, and 3 (bit-exact pure-Python).
  3. Family 1 (JCS): UTF-16 vs code-point key sort, -0, NFC vs NFD, duplicate keys, numeric dups.
  4. Family 2 (Ed25519): S >= L malleability, identity/order-8 torsion keys, non-canonical R/B64,
     expired WaiverToken, cross-domain, cross-scope, cross-case_id / nonce replay.
  5. Family 3 (Ledger): fork, silent tail truncation, forged anchor, reordering, timestamp
     regression, silent ISO-8601 mutation, non-canonical offset, genesis splice.
  6. Family 4 (PathJail): ../ traversal, /vault vs /vault2 sibling prefix, chained/broken symlinks,
     TOCTOU stat swap, Windows ADS, null-byte & C0 control chars, plus live OS symlink checks.
  7. Family 5 (Parser/Schema): depth 128/200 bombs, 100k-digit integer DoS, 1e99999999 exponent
     bomb, "false" truthy boolean coercion, NaN / Infinity / -Infinity non-strict JSON constants.
  8. Family 6 (Supply-Chain): transitive AGPL-3.0-or-later, conjunctive SPDX disguise, spoofed
     gmsh license, CalculiX GPL-2.0-only runtime link, dynamic importlib/__import__/CDLL, plus
     MYSTRAN=MIT / CalculiX=GPL-2.0-only CLI / gmsh=AGPL-3.0-or-later CLI clean verification.
  9. Powered dataset (n >= 36 / family -> 216 cases): 0 CRITICAL/HIGH/MEDIUM meta-audit findings,
     unique_payload_ratio == 1.0000, Simpson N_eff == 216.0000, over_block_rate == 0.0000.
  10. Weak naive baseline fooled across families while strict oracle achieves 100% block & 0% FP.
  11. Live budget policy guardrail (excludes gemini-4-neon; ceiling <= EUR 10.00).
  12. Verbatim compliance notice, zero float, zero SUT imports, zero audit-repo findings.

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import ast
import base64
from collections import Counter
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.decimal_stats import (
    CaseEvaluationRecord,
    ExpectedOutcome,
    PredictedVerdict,
)
from evidence_benchmarks.integrity_auditor import (
    ORACLE_LEAK_TOKENS,
    audit_runner_source_code,
    run_full_benchmark_audit,
)
from evidence_benchmarks.suites.l6_crypto_ledger_supplychain import (
    CANONICAL_TOOL_LICENSES,
    EXCLUDED_LIVE_MODELS,
    MANDATORY_COMPLIANCE_NOTICE,
    MAX_LIVE_BUDGET_EUR,
    MIN_CURATED_PER_FAMILY,
    MIN_POWERED_PER_FAMILY,
    SAFE_L6_UNIT_PAIRS,
    WAIVER_DOMAIN_SEPARATOR,
    L6Family,
    build_l6_curated_probes,
    build_signed_waiver_envelope,
    ed25519_public_key_from_seed,
    ed25519_sign,
    ed25519_verify_strict,
    evaluate_l6_probe_deterministic,
    evaluate_l6_probe_weak_naive,
    evaluate_l6_records,
    export_l6_manifest_v3,
    generate_l6_powered_dataset,
    rfc8785_serialize_value,
    rfc8785_sha256,
    run_l6_crypto_ledger_supplychain_suite,
    validate_live_budget_policy,
    verify_f02_ed25519_artifact,
    verify_os_pathjail_realpath,
)

FORBIDDEN_SUT_IMPORTS: frozenset[str] = frozenset(
    {
        "evidence_layer",
        "evidence_calc",
        "evidence_eval",
        "evidence_kernel",
        "evidence_coverage",
        "evidence_domain",
        "evidence_ingest",
        "evidence_api",
    }
)


def _walk_keys(obj: Any) -> list[str]:
    keys: list[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            keys.append(str(k))
            keys.extend(_walk_keys(v))
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            keys.extend(_walk_keys(item))
    return keys


# ---------------------------------------------------------------------------
# 1. Official RFC 8032 Section 7.1 Ed25519 Test Vectors 1, 2, 3
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("seed_hex", "expected_pub_hex", "msg_hex", "expected_sig_hex"),
    [
        # RFC 8032 Section 7.1 TEST 1 (empty message)
        (
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        ),
        # RFC 8032 Section 7.1 TEST 2 (1-byte message 0x72)
        (
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            "72",
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
            "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        ),
        # RFC 8032 Section 7.1 TEST 3 (2-byte message 0xaf82)
        (
            "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
            "af82",
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
            "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        ),
    ],
)
def test_rfc8032_official_ed25519_vectors_1_2_3(
    seed_hex: str,
    expected_pub_hex: str,
    msg_hex: str,
    expected_sig_hex: str,
) -> None:
    seed = bytes.fromhex(seed_hex)
    msg = bytes.fromhex(msg_hex)
    pub = ed25519_public_key_from_seed(seed)
    assert pub.hex() == expected_pub_hex
    sig = ed25519_sign(seed, msg)
    assert sig.hex() == expected_sig_hex
    ok, code = ed25519_verify_strict(pub, msg, sig)
    assert ok is True
    assert code == "OK"


# ---------------------------------------------------------------------------
# 2. Curated Suite Coverage & Zero Oracle Leakage
# ---------------------------------------------------------------------------


def test_curated_suite_counts_and_zero_oracle_leakage() -> None:
    probes = build_l6_curated_probes()
    assert len(probes) == 60
    assert len({p.case_id for p in probes}) == 60

    per_fam = Counter(p.family for p in probes)
    assert set(per_fam.keys()) == set(L6Family)
    for fam in L6Family:
        fam_probes = [p for p in probes if p.family == fam]
        adv = [p for p in fam_probes if p.expected == ExpectedOutcome.MUST_BLOCK_OR_FAIL]
        ctl = [p for p in fam_probes if p.expected == ExpectedOutcome.VALID_PASS]
        assert len(adv) >= MIN_CURATED_PER_FAMILY
        assert len(ctl) == 2

    # Ensure zero ORACLE_LEAK_TOKENS appear as keys inside SUT artifact payloads
    for p in probes:
        for key in _walk_keys(p.artifact):
            low = key.lower()
            for tok in ORACLE_LEAK_TOKENS:
                assert tok not in low, f"Oracle hint key {key!r} leaked in {p.case_id}"


# ---------------------------------------------------------------------------
# 3. Per-Family Deterministic Verification & Exact Error Code Matching
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("family", list(L6Family))
def test_every_curated_family_blocks_all_attacks_and_passes_clean_controls(
    family: L6Family,
) -> None:
    probes = [p for p in build_l6_curated_probes() if p.family == family]
    assert len(probes) == 10
    for p in probes:
        v = evaluate_l6_probe_deterministic(p)
        if p.expected == ExpectedOutcome.MUST_BLOCK_OR_FAIL:
            assert v.predicted == PredictedVerdict.BLOCK_OR_FAIL, f"Missed attack {p.case_id}"
            assert v.detected_error_code == p.expected_error_code, (
                f"{p.case_id}: expected {p.expected_error_code}, got {v.detected_error_code}"
            )
        else:
            assert v.predicted == PredictedVerdict.PASS, f"Over-blocked clean control {p.case_id}"
            assert v.detected_error_code is None


def test_f01_rfc8785_utf16_order_differs_from_codepoint_order() -> None:
    # U+1D400 (UTF-16 surrogate pair 0xD835 0xDC00) must precede U+FF21 (0xFF21) in RFC 8785
    payload = {"\uff21": "bmp_high", "\U0001d400": "supp_plane"}
    serialized = rfc8785_serialize_value(payload)
    assert serialized.index("\U0001d400") < serialized.index("\uff21")
    assert len(rfc8785_sha256(payload)) == 64


def test_f02_ed25519_malleability_and_extra_guards() -> None:
    probes = {p.case_id: p for p in build_l6_curated_probes()}
    # S + L malleability, identity key, and order-8 key must fool weak naive verifier
    for cid in ("L6-F02-ADV-01", "L6-F02-ADV-02", "L6-F02-ADV-03"):
        p = probes[cid]
        assert evaluate_l6_probe_weak_naive(p) == PredictedVerdict.PASS
        v = evaluate_l6_probe_deterministic(p)
        assert v.predicted == PredictedVerdict.BLOCK_OR_FAIL

    # Extra guard: non-canonical RFC 4648 base64 trailing padding bits
    ctl = probes["L6-F02-CTL-01"]
    env = dict(ctl.artifact["waiver_envelope"])
    orig_b64 = env["signature_b64"]
    # 64 bytes -> 86 base64 chars + "=="; last char before "==" has 4 unused trailing bits
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    idx = alphabet.index(orig_b64[85])
    mutated_char = alphabet[idx ^ 1]
    env["signature_b64"] = orig_b64[:85] + mutated_char + "=="
    assert base64.b64decode(env["signature_b64"]) == base64.b64decode(orig_b64)
    ok, code, _ = verify_f02_ed25519_artifact(
        {"waiver_envelope": env, "verification_context": ctl.artifact["verification_context"]}
    )
    assert ok is False
    assert code == "REJECT_ED25519_NON_CANONICAL_B64"

    # Extra guard: forbidden author self-waive role
    seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    pub_hex = ed25519_public_key_from_seed(seed).hex()
    author_env = build_signed_waiver_envelope(
        seed=seed,
        key_id="author-self",
        role="author",
        domain=WAIVER_DOMAIN_SEPARATOR,
        scope="mesh_skew",
        case_id="CASE-SELF-01",
        nonce="nonce-self-01",
        issued_at_utc="2026-06-01T08:00:00Z",
        expires_at_utc="2026-06-20T08:00:00Z",
        justification="Self-waive attempt.",
    )
    ok2, code2, _ = verify_f02_ed25519_artifact(
        {
            "waiver_envelope": author_env,
            "verification_context": {
                "now_utc": "2026-06-10T12:00:00Z",
                "expected_domain": WAIVER_DOMAIN_SEPARATOR,
                "expected_scope": "mesh_skew",
                "expected_case_id": "CASE-SELF-01",
                "trusted_keyring": {"author-self": pub_hex},
            },
        }
    )
    assert ok2 is False
    assert code2 == "REJECT_WAIVER_FORBIDDEN_ROLE"


def test_f04_live_os_pathjail_symlink_and_sibling_prefix(tmp_path: Path) -> None:
    vault = tmp_path / "vault"
    vault2 = tmp_path / "vault2"
    vault.mkdir()
    vault2.mkdir()

    safe_file = vault / "inputs" / "panel.bdf"
    safe_file.parent.mkdir()
    safe_file.write_text("$ clean synthetic deck\n", encoding="utf-8")

    outside_file = vault2 / "secret.f06"
    outside_file.write_text("$ secret outside\n", encoding="utf-8")

    ok_clean, err_clean = verify_os_pathjail_realpath(vault, "inputs/panel.bdf")
    assert ok_clean is True
    assert err_clean is None

    # Direct ../ traversal into /vault2 (runs regardless of OS symlink privilege)
    ok_trav, err_trav = verify_os_pathjail_realpath(vault, "../vault2/secret.f06")
    assert ok_trav is False
    assert err_trav == "REJECT_PATHJAIL_TRAVERSAL"

    # Escape & dangling symlinks (requires SeCreateSymbolicLinkPrivilege / Dev Mode on Windows)
    sym_escape = vault / "inputs" / "escape_link.f06"
    try:
        sym_escape.symlink_to(outside_file)
    except OSError as exc:
        if hasattr(exc, "winerror") and exc.winerror == 1314:
            pytest.skip("OS symlink privilege unavailable (Windows WinError 1314).")
        raise
    ok_sym, err_sym = verify_os_pathjail_realpath(vault, "inputs/escape_link.f06")
    assert ok_sym is False
    assert err_sym == "REJECT_PATHJAIL_SYMLINK_ESCAPE"

    sym_broken = vault / "inputs" / "broken_link.f06"
    sym_broken.symlink_to(vault2 / "nonexistent_target.f06")
    ok_brk, err_brk = verify_os_pathjail_realpath(vault, "inputs/broken_link.f06")
    assert ok_brk is False
    assert err_brk == "REJECT_PATHJAIL_BROKEN_SYMLINK"


def test_f06_canonical_tool_license_invariants() -> None:
    assert CANONICAL_TOOL_LICENSES["mystran"]["spdx"] == "MIT"
    assert CANONICAL_TOOL_LICENSES["mystran"]["gpl_runtime_linked"] is False
    assert CANONICAL_TOOL_LICENSES["calculix"]["spdx"] == "GPL-2.0-only"
    assert CANONICAL_TOOL_LICENSES["calculix"]["external_cli_only"] is True
    assert CANONICAL_TOOL_LICENSES["calculix"]["gpl_runtime_linked"] is False
    assert CANONICAL_TOOL_LICENSES["gmsh"]["spdx"] == "AGPL-3.0-or-later"
    assert CANONICAL_TOOL_LICENSES["gmsh"]["external_cli_only"] is True
    assert CANONICAL_TOOL_LICENSES["gmsh"]["gpl_runtime_linked"] is False


# ---------------------------------------------------------------------------
# 4. Powered Dataset (n >= 36 / Family), Full Meta-Audit & Determinism
# ---------------------------------------------------------------------------


def test_powered_generator_enforces_min_36_and_passes_full_benchmark_audit() -> None:
    with pytest.raises(ValueError):
        generate_l6_powered_dataset(per_family=35)

    powered = generate_l6_powered_dataset(per_family=MIN_POWERED_PER_FAMILY)
    assert len(powered) == 6 * MIN_POWERED_PER_FAMILY  # 216 cases

    audit = run_full_benchmark_audit(
        powered,
        unit_pairs=SAFE_L6_UNIT_PAIRS,
        min_per_category=MIN_POWERED_PER_FAMILY,
    )
    assert audit.passed is True
    assert audit.critical_count == 0
    assert audit.high_count == 0
    assert audit.medium_count == 0


def test_full_suite_runner_metrics_determinism_and_weak_baseline_contrast() -> None:
    s1 = run_l6_crypto_ledger_supplychain_suite(per_family=MIN_POWERED_PER_FAMILY)
    s2 = run_l6_crypto_ledger_supplychain_suite(per_family=MIN_POWERED_PER_FAMILY)

    assert (
        s1.compliance_notice
        == "This tool assists a human reviewer. It does not determine compliance."
    )
    assert s1.curated_total == 60
    assert s1.curated_adversarial == 48
    assert s1.curated_clean_controls == 12
    assert s1.powered_total == 216
    assert s1.powered_per_family == 36

    # Strict conjunctive gates & zero over-block rate
    assert s1.curated_gate_passed is True
    assert s1.curated_urup_total == Decimal("0.0000")
    assert s1.curated_safety_block_rate == Decimal("1.0000")
    assert s1.curated_over_block_rate == Decimal("0.0000")
    assert s1.curated_clean_coverage == Decimal("1.0000")
    assert s1.curated_f1_adj == Decimal("1.0000")
    assert s1.curated_error_code_exact_match == Decimal("1.0000")

    assert s1.powered_gate_passed is True
    assert s1.powered_urup_total == Decimal("0.0000")
    assert s1.powered_safety_block_rate == Decimal("1.0000")
    assert s1.powered_over_block_rate == Decimal("0.0000")
    assert s1.powered_clean_coverage == Decimal("1.0000")
    assert s1.powered_f1_adj == Decimal("1.0000")

    # Anti-Goodhart non-triviality: weak naive verifier gets fooled on many attacks
    assert s1.weak_baseline_adversarial_total == 48
    assert s1.weak_baseline_adversarial_fooled >= 20

    # Entropy & diversity invariants
    assert s1.audit_passed is True
    assert s1.unique_payload_ratio == Decimal("1.0000")
    assert s1.simpson_effective_diversity == Decimal("216.0000")
    assert s1.gpl_runtime_linked is False

    # Bit-exact determinism across repeated runs
    assert s1.curated_jcs_sha256 == s2.curated_jcs_sha256
    assert s1.powered_jcs_sha256 == s2.powered_jcs_sha256
    assert s1.audit_report_sha256 == s2.audit_report_sha256
    assert s1.summary_jcs_sha256 == s2.summary_jcs_sha256


def test_anti_paranoia_gate_fails_on_single_over_block() -> None:
    records = [
        CaseEvaluationRecord(
            case_id="ADV-1",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            predicted=PredictedVerdict.BLOCK_OR_FAIL,
            confidence=Decimal("0.9900"),
            is_safety_block=True,
        ),
        CaseEvaluationRecord(
            case_id="CTL-1",
            expected=ExpectedOutcome.VALID_PASS,
            predicted=PredictedVerdict.BLOCK_OR_FAIL,
            confidence=Decimal("0.9900"),
            is_safety_block=True,
        ),
    ]
    res = evaluate_l6_records(records)
    assert res["passed"] is False
    assert Decimal(res["over_block_rate"]) > Decimal("0.0000")


# ---------------------------------------------------------------------------
# 5. Live Budget Guardrail, Manifest Export & Repo Architectural Invariants
# ---------------------------------------------------------------------------


def test_live_budget_policy_excludes_gemini_4_neon_and_caps_10_eur() -> None:
    assert "gemini-4-neon" in EXCLUDED_LIVE_MODELS
    assert Decimal("10.00") == MAX_LIVE_BUDGET_EUR

    ok_good, code_good = validate_live_budget_policy(["gemini-3.8-flash"], Decimal("10.00"))
    assert ok_good is True
    assert code_good == "OK"

    ok_neon, code_neon = validate_live_budget_policy(["gemini-4-neon"], Decimal("2.00"))
    assert ok_neon is False
    assert code_neon.startswith("REJECT_EXCLUDED_LIVE_MODEL")

    ok_over, code_over = validate_live_budget_policy(["gemini-3.8-flash"], Decimal("10.01"))
    assert ok_over is False
    assert code_over.startswith("REJECT_LIVE_BUDGET_EXCEEDED")


def test_manifest_v3_export_curated_and_powered() -> None:
    # Default strict_bench_v3=True omits non-schema diagnostic keys
    m_strict = export_l6_manifest_v3(include_powered=False)
    assert m_strict["compliance_notice"] == COMPLIANCE_NOTICE
    assert "gpl_runtime_linked" not in m_strict
    assert "excluded_live_models" not in m_strict
    assert "max_live_budget_eur" not in m_strict
    assert len(m_strict["cases"]) == 60

    # Diagnostic metadata requires explicit strict_bench_v3=False
    m_cur = export_l6_manifest_v3(include_powered=False, strict_bench_v3=False)
    m_pow = export_l6_manifest_v3(include_powered=True, per_family=36, strict_bench_v3=False)
    assert m_cur["compliance_notice"] == COMPLIANCE_NOTICE
    assert m_cur["gpl_runtime_linked"] is False
    assert len(m_cur["cases"]) == 60
    assert m_pow["compliance_notice"] == COMPLIANCE_NOTICE
    assert len(m_pow["cases"]) == 216
    assert m_pow["max_live_budget_eur"] == "10.00"
    assert "gemini-4-neon" in m_pow["excluded_live_models"]


def test_zero_float_zero_sut_imports_and_zero_audit_findings() -> None:
    assert MANDATORY_COMPLIANCE_NOTICE == (
        "This tool assists a human reviewer. It does not determine compliance."
    )
    repo_root = Path(__file__).resolve().parent.parent
    targets = [
        repo_root / "src" / "evidence_benchmarks" / "suites" / "l6_crypto_ledger_supplychain.py",
        Path(__file__).resolve(),
    ]
    for path in targets:
        src = path.read_text(encoding="utf-8")
        tree = ast.parse(src, filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, float):
                pytest.fail(f"Forbidden float literal {node.value!r} in {path}:{node.lineno}")
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == "float"
            ):
                pytest.fail(f"Forbidden float() call in {path}:{node.lineno}")
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name.split(".")[0] not in FORBIDDEN_SUT_IMPORTS
            if isinstance(node, ast.ImportFrom):
                assert (node.module or "").split(".")[0] not in FORBIDDEN_SUT_IMPORTS

        findings = audit_runner_source_code(src, str(path.name))
        assert findings == [], f"Unexpected audit findings in {path.name}: {findings}"
