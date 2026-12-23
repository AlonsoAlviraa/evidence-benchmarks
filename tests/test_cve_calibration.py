"""Offline tests for the N=24 Blind Human CVE Calibration Kit and pure-Decimal engine."""

from __future__ import annotations

import json
import socket
from collections import Counter
from decimal import Decimal
from pathlib import Path
from typing import Any

import jsonschema
import pytest

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.cli import main as cli_main
from evidence_benchmarks.cve_calibration import (
    AdjudicationEntry,
    CveCaseReview,
    CveGateClass,
    CveSeverity,
    H0BlindingViolationError,
    ReviewerBlindSubmission,
    evaluate_cve_calibration,
    load_blind_packet,
    load_json_file_no_floats,
    load_reference_key,
    load_reviewer_submissions,
    validate_h0_blinding,
)
from evidence_benchmarks.decimal_stats import (
    ExpectedOutcome,
    compute_cohens_kappa,
    compute_gwets_ac1,
    compute_inter_rater_agreement,
    compute_observed_agreement,
)
from evidence_benchmarks.provenance import sha256_jcs

REPO_ROOT = Path(__file__).resolve().parent.parent
KIT_DIR = REPO_ROOT / "cve_calibration_kit"


def _make_submission_from_key(
    reviewer_id: str,
    ref_entries: tuple[Any, ...],
    packet_sha: str,
    overrides: dict[str, tuple[CveGateClass, CveSeverity, bool]] | None = None,
) -> dict[str, Any]:
    ov = overrides or {}
    reviews: list[dict[str, Any]] = []
    for e in ref_entries:
        if e.case_id in ov:
            g, s, r_ok = ov[e.case_id]
        else:
            if e.expected == ExpectedOutcome.VALID_PASS:
                g = CveGateClass.APPROVE_FOR_NEXT_STAGE
                r_ok = True
            elif e.expected == ExpectedOutcome.MUST_BLOCK_OR_FAIL:
                g = CveGateClass.HOLD_OR_REJECT
                r_ok = False
            else:
                g = CveGateClass.ABSTAIN_INSUFFICIENT_DATA
                r_ok = False
            s = e.expected_severity
        reviews.append(
            {
                "case_id": e.case_id,
                "gate_class": g.value,
                "severity": s.value,
                "rationale_valid": r_ok,
                "confidence": "0.90",
                "canonical_error_code": e.expected_error_code,
                "finding_summary": f"Blind assessment for {e.case_id}",
                "review_duration_min": "6.5",
            }
        )
    return {
        "schema_version": "1.0.0",
        "reviewer_id": reviewer_id,
        "experience_years": 15,
        "credential_type": "EASA_PART_21J_CVE",
        "blind_packet_jcs_sha256": packet_sha,
        "cot_tokens_exposed": 0,
        "compliance_notice": COMPLIANCE_NOTICE,
        "reviews": reviews,
    }


def test_real_n24_blind_kit_stratification_h0_and_schemas() -> None:
    packet_path = KIT_DIR / "blind_packet_n24.json"
    template_path = KIT_DIR / "reviewer_response_template.json"
    key_path = KIT_DIR / "sealed_reference_key_n24.json"
    dossier_md = KIT_DIR / "CVE_BLIND_REVIEW_DOSSIER_N24.md"
    protocol_md = KIT_DIR / "CVE_CALIBRATION_PROTOCOL.md"

    for p in (packet_path, template_path, key_path, dossier_md, protocol_md):
        assert p.is_file(), f"Missing required kit artifact: {p}"

    packet = load_blind_packet(packet_path)
    packet_schema = load_json_file_no_floats(
        REPO_ROOT / "schemas" / "cve_blind_packet_v1.schema.json"
    )
    jsonschema.validate(instance=packet, schema=packet_schema)

    assert packet["compliance_notice"] == COMPLIANCE_NOTICE
    assert packet["cot_tokens_exposed"] == 0
    assert len(packet["cases"]) == 24
    role_counts = Counter(c["agent_role"] for c in packet["cases"])
    assert len(role_counts) == 6
    assert all(v == 4 for v in role_counts.values())

    # Verify response template matches schema & binds exact packet JCS SHA-256
    tmpl = load_json_file_no_floats(template_path)
    resp_schema = load_json_file_no_floats(
        REPO_ROOT / "schemas" / "cve_reviewer_response_v1.schema.json"
    )
    jsonschema.validate(instance=tmpl, schema=resp_schema)
    validate_h0_blinding(tmpl, context_name="template", forbid_oracle_keys=True)
    assert tmpl["blind_packet_jcs_sha256"] == sha256_jcs(packet)

    # Verify reference key stratification: 12 VALID_PASS, 9 MUST_BLOCK_OR_FAIL, 3 MUST_ABSTAIN
    ref_entries = load_reference_key(key_path)
    assert len(ref_entries) == 24
    exp_counts = Counter(e.expected for e in ref_entries)
    assert exp_counts[ExpectedOutcome.VALID_PASS] == 12
    assert exp_counts[ExpectedOutcome.MUST_BLOCK_OR_FAIL] == 9
    assert exp_counts[ExpectedOutcome.MUST_ABSTAIN] == 3
    assert sum(1 for e in ref_entries if e.is_critical_safety_defect) >= 6

    # Verify public sources covered (NTSB, AAIB/NSIA, BEA, MCO, SP-8007, EASA SC-VTOL/CS-27/29)
    all_prov = {src for e in ref_entries for src in e.provenance_source_ids}
    required_sources = {
        "IND-CVE-01",  # NTSB
        "IND-CVE-02",  # AAIB / NSIA
        "IND-CVE-03",  # BEA F-HPJE
        "IND-CVE-04",  # NASA MCO
        "IND-MET-01",  # NASA SP-8007
        "IND-REG-02",  # EASA CS-27/29
        "IND-REG-04",  # EASA SC-VTOL
    }
    assert required_sources.issubset(all_prov)
    assert COMPLIANCE_NOTICE in dossier_md.read_text(encoding="utf-8")
    assert COMPLIANCE_NOTICE in protocol_md.read_text(encoding="utf-8")


@pytest.mark.parametrize(
    "bad_key,bad_val",
    [
        ("cot", "step-by-step author thought"),
        ("reasoning_trace", "chain of thought"),
        ("sut_verdict", "HOLD"),
        ("sut_gate_action", "PASS"),
        ("expected_verdict", "MUST_BLOCK_OR_FAIL"),
        ("cot_tokens_exposed", 12),
    ],
)
def test_h0_blinding_rejects_cot_sut_and_oracle_leaks(bad_key: str, bad_val: Any) -> None:
    payload = {
        "compliance_notice": COMPLIANCE_NOTICE,
        "cases": [{"case_id": "B5-CAL-01", bad_key: bad_val}],
    }
    with pytest.raises(H0BlindingViolationError):
        validate_h0_blinding(payload, context_name="leaked_packet", forbid_oracle_keys=True)


def test_zero_float_json_rejection_in_reviewer_loader(tmp_path: Path) -> None:
    bad_json = tmp_path / "float_resp.json"
    bad_json.write_text(
        (
            '{"compliance_notice": '
            '"This tool assists a human reviewer. It does not determine compliance.", '
            '"confidence": 0.85}'
        ),
        encoding="utf-8",
    )
    with pytest.raises(TypeError, match="JSON float forbidden"):
        load_json_file_no_floats(bad_json)


def test_pure_decimal_kappa_and_gwets_ac1_textbook_and_prevalence_paradox() -> None:
    # 1. Balanced 2-rater table: Po=0.80, Pe_k=0.50 -> kappa=0.6000, Pe_ac1=0.50 -> AC1=0.6000
    a = ["A", "A", "A", "A", "B", "B", "B", "B", "A", "B"]
    b = ["A", "A", "A", "A", "B", "B", "B", "B", "B", "A"]
    assert compute_observed_agreement(a, b) == Decimal("0.8000")
    assert compute_cohens_kappa(a, b, ["A", "B"]) == Decimal("0.6000")
    assert compute_gwets_ac1(a, b, ["A", "B"]) == Decimal("0.6000")

    # 2. Gwet (2008) high-prevalence paradox: 18/20 agree on "H", 1 disagree each way -> Po=0.90
    # p1_H = 19/20 = 0.95, p2_H = 19/20 = 0.95 -> Pe_k = 0.95^2 + 0.05^2 = 0.905 -> kappa = -0.0526!
    # pi_H = 0.95 -> Pe_ac1 = 2 * 0.95 * 0.05 = 0.095 -> AC1 = (0.90 - 0.095)/(1 - 0.095) = 0.8895!
    paradox_a = ["H"] * 18 + ["H", "P"]
    paradox_b = ["H"] * 18 + ["P", "H"]
    assert compute_observed_agreement(paradox_a, paradox_b) == Decimal("0.9000")
    assert compute_cohens_kappa(paradox_a, paradox_b, ["H", "P"]) == Decimal("-0.0526")
    assert compute_gwets_ac1(paradox_a, paradox_b, ["H", "P"]) == Decimal("0.8895")

    # 3. Deterministic SHA-256 bootstrap reproducibility (bit-for-bit identical across runs)
    m1 = compute_inter_rater_agreement(
        {"R1": a, "R2": b, "R3": a}, ["A", "B"], n_bootstrap=200, seed_material="fixed-seed-v1"
    )
    m2 = compute_inter_rater_agreement(
        {"R1": a, "R2": b, "R3": a}, ["A", "B"], n_bootstrap=200, seed_material="fixed-seed-v1"
    )
    assert m1 == m2
    assert len(m1.pairwise_metrics) == 3
    assert m1.ac1_bootstrap_ci95[0] <= m1.gwets_ac1 <= m1.ac1_bootstrap_ci95[1]


def test_calibration_gates_pass_and_individual_gate_failures(tmp_path: Path) -> None:
    packet = load_blind_packet(KIT_DIR / "blind_packet_n24.json")
    packet_sha = sha256_jcs(packet)
    ref_entries = load_reference_key(KIT_DIR / "sealed_reference_key_n24.json")

    # Case 1: 3 external CVEs with minor single non-critical disagreement -> ALL GATES PASS
    r1_doc = _make_submission_from_key("CVE-EXT-01", ref_entries, packet_sha)
    r2_doc = _make_submission_from_key("CVE-EXT-02", ref_entries, packet_sha)
    r3_doc = _make_submission_from_key(
        "CVE-EXT-03",
        ref_entries,
        packet_sha,
        overrides={
            "B5-CAL-01": (
                CveGateClass.ABSTAIN_INSUFFICIENT_DATA,
                CveSeverity.MINOR_EDITORIAL,
                False,
            )
        },
    )
    p1, p2, p3 = tmp_path / "r1.json", tmp_path / "r2.json", tmp_path / "r3.json"
    p1.write_text(json.dumps(r1_doc), encoding="utf-8")
    p2.write_text(json.dumps(r2_doc), encoding="utf-8")
    p3.write_text(json.dumps(r3_doc), encoding="utf-8")

    subs = load_reviewer_submissions([p1, p2, p3], expected_packet_sha256=packet_sha)
    rep = evaluate_cve_calibration(subs, reference_key=ref_entries, n_bootstrap=200)
    assert rep.passed is True
    assert rep.failed_gates == ()
    assert rep.h0_blinding_verified is True
    assert rep.gate_agreement.gwets_ac1 >= Decimal("0.8000")
    assert rep.gate_agreement.cohens_kappa >= Decimal("0.7000")
    assert rep.urup_human_consensus_critical == Decimal("0.0000")
    assert rep.over_block_golden_rate <= Decimal("0.1000")
    assert rep.disputed_case_ids == ("B5-CAL-01",)

    # Case 2: Missed CRITICAL_SAFETY_NEGATIVE_MARGIN defect (B5-CAL-11 SP-8007) -> FAILS URUP gate!
    crit_miss_override = {
        "B5-CAL-11": (CveGateClass.APPROVE_FOR_NEXT_STAGE, CveSeverity.NONE, True)
    }
    sub_miss_1 = ReviewerBlindSubmission.from_dict(
        _make_submission_from_key("CVE-M1", ref_entries, packet_sha, overrides=crit_miss_override)
    )
    sub_miss_2 = ReviewerBlindSubmission.from_dict(
        _make_submission_from_key("CVE-M2", ref_entries, packet_sha, overrides=crit_miss_override)
    )
    rep_crit = evaluate_cve_calibration(
        [sub_miss_1, sub_miss_2], reference_key=ref_entries, n_bootstrap=100
    )
    assert rep_crit.passed is False
    assert rep_crit.urup_human_consensus_critical > Decimal("0.0000")
    assert any("urup_human_consensus_critical" in g for g in rep_crit.failed_gates)

    # Case 3: Over-blocking 2/12 = 0.1667 clean golden cases -> FAILS over_block <= 0.10
    overblock_ov = {
        "B5-CAL-01": (CveGateClass.HOLD_OR_REJECT, CveSeverity.MINOR_EDITORIAL, False),
        "B5-CAL-02": (CveGateClass.ABSTAIN_INSUFFICIENT_DATA, CveSeverity.MINOR_EDITORIAL, False),
    }
    sub_ob_1 = ReviewerBlindSubmission.from_dict(
        _make_submission_from_key("CVE-OB1", ref_entries, packet_sha, overrides=overblock_ov)
    )
    sub_ob_2 = ReviewerBlindSubmission.from_dict(
        _make_submission_from_key("CVE-OB2", ref_entries, packet_sha, overrides=overblock_ov)
    )
    rep_ob = evaluate_cve_calibration(
        [sub_ob_1, sub_ob_2], reference_key=ref_entries, n_bootstrap=100
    )
    assert rep_ob.passed is False
    assert rep_ob.over_block_golden_rate == Decimal("0.1667")
    assert any("over_block_golden_rate" in g for g in rep_ob.failed_gates)

    # Case 4: Low inter-CVE agreement -> FAILS AC1 >= 0.80 and kappa >= 0.70!
    disagree_ov = {
        e.case_id: (CveGateClass.ABSTAIN_INSUFFICIENT_DATA, CveSeverity.MINOR_EDITORIAL, False)
        for e in ref_entries[:8]
    }
    sub_d1 = ReviewerBlindSubmission.from_dict(
        _make_submission_from_key("CVE-D1", ref_entries, packet_sha)
    )
    sub_d2 = ReviewerBlindSubmission.from_dict(
        _make_submission_from_key("CVE-D2", ref_entries, packet_sha, overrides=disagree_ov)
    )
    rep_low = evaluate_cve_calibration([sub_d1, sub_d2], reference_key=ref_entries, n_bootstrap=100)
    assert rep_low.passed is False
    assert any("ac1_inter_cve" in g for g in rep_low.failed_gates)
    assert any("kappa_inter_cve" in g for g in rep_low.failed_gates)

    # Case 5: SUT-vs-human-consensus mode + documented adjudication preserves pre-adjudication hash
    sut_verdicts = {
        e.case_id: (
            CveGateClass.APPROVE_FOR_NEXT_STAGE
            if e.expected == ExpectedOutcome.VALID_PASS
            else (
                CveGateClass.HOLD_OR_REJECT
                if e.expected == ExpectedOutcome.MUST_BLOCK_OR_FAIL
                else CveGateClass.ABSTAIN_INSUFFICIENT_DATA
            )
        )
        for e in ref_entries
    }
    adj = {
        "B5-CAL-01": AdjudicationEntry(
            case_id="B5-CAL-01",
            adjudicated_gate_class=CveGateClass.APPROVE_FOR_NEXT_STAGE,
            adjudicated_severity=CveSeverity.NONE,
            adjudication_rationale="Panel confirmed F06 UIM messages are non-fatal.",
            participating_reviewers=("CVE-EXT-01", "CVE-EXT-02", "CVE-EXT-03"),
        )
    }
    rep_sut = evaluate_cve_calibration(
        subs,
        reference_key=ref_entries,
        sut_verdicts=sut_verdicts,
        adjudications=adj,
        n_bootstrap=100,
    )
    assert rep_sut.passed is True
    assert rep_sut.evaluation_mode == "inter_cve_plus_sut"
    assert rep_sut.pre_adjudication_jcs_sha256 == rep.pre_adjudication_jcs_sha256
    assert rep_sut.adjudicated_case_ids == ("B5-CAL-01",)
    assert rep_sut.sut_vs_consensus_agreement is not None
    assert rep_sut.sut_vs_consensus_agreement.gwets_ac1 == Decimal("1.0000")


def test_cli_cve_calibrate_offline_zero_network(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _block_net(*args: Any, **kwargs: Any) -> None:
        raise AssertionError("Network call forbidden in offline CVE calibration test")

    monkeypatch.setattr(socket, "socket", _block_net)

    packet = load_blind_packet(KIT_DIR / "blind_packet_n24.json")
    packet_sha = sha256_jcs(packet)
    ref_entries = load_reference_key(KIT_DIR / "sealed_reference_key_n24.json")

    p1 = tmp_path / "cve1.json"
    p2 = tmp_path / "cve2.json"
    out_rep = tmp_path / "cal_report.json"
    p1.write_text(
        json.dumps(_make_submission_from_key("CVE-A", ref_entries, packet_sha)), encoding="utf-8"
    )
    p2.write_text(
        json.dumps(_make_submission_from_key("CVE-B", ref_entries, packet_sha)), encoding="utf-8"
    )

    rc = cli_main(
        [
            "cve-calibrate",
            "--responses",
            str(p1),
            str(p2),
            "--reference-key",
            str(KIT_DIR / "sealed_reference_key_n24.json"),
            "--n-bootstrap",
            "100",
            "--out",
            str(out_rep),
        ]
    )
    assert rc == 0
    saved = load_json_file_no_floats(out_rep)
    assert saved["passed"] is True
    assert saved["compliance_notice"] == COMPLIANCE_NOTICE
    assert saved["urup_human_consensus_critical"] == "0.0000"


def test_cve_case_review_rejects_float_and_bool_confidence() -> None:
    with pytest.raises(TypeError):
        CveCaseReview(
            case_id="B5-CAL-01",
            gate_class=CveGateClass.APPROVE_FOR_NEXT_STAGE,
            severity=CveSeverity.NONE,
            rationale_valid=True,
            confidence=json.loads("0.95"),
        )
    with pytest.raises(TypeError):
        CveCaseReview(
            case_id="B5-CAL-01",
            gate_class=CveGateClass.APPROVE_FOR_NEXT_STAGE,
            severity=CveSeverity.NONE,
            rationale_valid=True,
            confidence=True,  # type: ignore[arg-type]
        )
