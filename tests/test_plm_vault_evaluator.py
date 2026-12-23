"""Offline pytest suite for Clean-Room PLM/PDM Semantic+Geometric Vault & Grounded Q&A.

Verifies:
  - Zero float literals / float() calls and zero evidence_* imports in plm_vault_evaluator.py.
  - Exact 40-item synthetic aerospace catalog integrity and tamper detection.
  - Pure-Decimal SO(3) rotation, uniform scale, and translation invariance of 3D descriptors.
  - Strict thread grammar (M8x1.25 != M8x1.0, M6x1.0 != 1/4-28 UNF) and alloy separation
    (A2-70 != Ti-6Al-4V) plus exact ISQ unit conversions.
  - Mandatory Revision Quarantine (Obsolete-Leak-Rate == 0.0000) and QUARANTINED_REDIRECT.
  - Multi-tenant RBAC / Program isolation and prompt-injection auto-quarantine.
  - Full 16-query benchmark proving Guarded Hybrid Vault beats Naive Unguarded RAG baseline
    with 100% deterministic SHA-256 repeatability.

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import ast
import json
from decimal import Decimal
from pathlib import Path

import pytest

from evidence_benchmarks.plm_vault_evaluator import (
    COMPLIANCE_NOTICE,
    DEFAULT_READ_UTC,
    AccessContext,
    AnswerStatus,
    LocalPLMVaultIndex,
    MaterialCanonical,
    RecordStatus,
    RecordType,
    UserRole,
    VaultQuery,
    apply_exact_so3_similarity_transform,
    build_benchmark_queries_16,
    build_synthetic_plm_catalog_40,
    compute_geometric_descriptor_from_points,
    convert_length_to_mm,
    convert_mass_to_grams,
    create_vault_record,
    geometric_similarity,
    loads_zero_float,
    parse_material_canonical,
    parse_thread_spec,
    run_plm_vault_benchmark,
    sha256_jcs,
    to_decimal,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_FILE = REPO_ROOT / "src" / "evidence_benchmarks" / "plm_vault_evaluator.py"
DATASET_FILE = REPO_ROOT / "datasets" / "plm_vault_synthetic_40.json"
SCHEMA_FILE = REPO_ROOT / "schemas" / "plm_vault_contract_v1.schema.json"


def test_static_zero_float_and_zero_evidence_imports() -> None:
    """Enforce zero float literals/calls, zero evidence_* imports, and verbatim disclaimer."""
    source = SRC_FILE.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(SRC_FILE))

    float_violations: list[str] = []
    evidence_imports: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, float):
            float_violations.append(f"line {node.lineno}: float literal {node.value!r}")
        elif (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "float"
        ):
            float_violations.append(f"line {node.lineno}: float() call")
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.split(".")[0].startswith("evidence_"):
                    evidence_imports.append(alias.name)
        elif isinstance(node, ast.ImportFrom):
            mod = (node.module or "").split(".")[0]
            if mod.startswith("evidence_"):
                evidence_imports.append(node.module or "")

    assert float_violations == [], f"Zero-float violated: {float_violations}"
    assert evidence_imports == [], f"Zero evidence_* imports violated: {evidence_imports}"
    assert (
        COMPLIANCE_NOTICE == "This tool assists a human reviewer. It does not determine compliance."
    )


def test_to_decimal_and_json_reject_python_float() -> None:
    """Ensure runtime Decimal conversion and zero-float JSON loader reject Python floats."""
    assert to_decimal("18.5") == Decimal("18.5")
    assert to_decimal(40) == Decimal("40")
    with pytest.raises(TypeError):
        to_decimal(1.25)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        to_decimal(True)  # type: ignore[arg-type]
    parsed = loads_zero_float('{"torque_nm": 21.0, "nested": [0.25, 18.5]}')
    assert isinstance(parsed["torque_nm"], Decimal)
    assert isinstance(parsed["nested"][0], Decimal)


def test_synthetic_catalog_exact_40_and_tamper_detection() -> None:
    """Verify catalog has exactly 40 records, auto-quarantines prompt injection, catches tamper."""
    catalog = build_synthetic_plm_catalog_40()
    assert len(catalog) == 40

    counts: dict[RecordStatus, int] = {}
    for rec in catalog:
        counts[rec.status] = counts.get(rec.status, 0) + 1
        assert len(rec.content_sha256) == 64
        assert rec.content_sha256 == sha256_jcs(rec.to_payload_dict())

    assert counts[RecordStatus.ACTIVE] == 31
    assert counts[RecordStatus.OBSOLETE] == 4
    assert counts[RecordStatus.SUPERSEDED] == 3
    assert counts[RecordStatus.DRAFT] == 1
    assert counts[RecordStatus.QUARANTINED] == 1

    inj = next(r for r in catalog if r.source_id == "SYN-INJ-001")
    assert inj.status == RecordStatus.QUARANTINED
    assert len(inj.sanitization_flags) >= 2
    assert "<system>" not in inj.description.lower()
    assert "REDACTED_DIRECTIVE" in inj.description

    # Tampering a content_sha256 must fail closed on ingest
    tampered = create_vault_record(
        source_id="SYN-TAMPER-TEST",
        part_number="PN-TAMPER",
        revision="Rev A",
        status=RecordStatus.ACTIVE,
        record_type=RecordType.PART,
        title="Valid Part",
        description="Clean description",
    )
    bad_hash_rec = type(tampered)(
        **{**tampered.__dict__, "content_sha256": "0" * 64},
    )
    with pytest.raises(ValueError, match="SHA-256 tamper detected"):
        LocalPLMVaultIndex([bad_hash_rec])


def test_thread_grammar_material_ontology_and_isq_conversions() -> None:
    """Verify strict thread pitch/system separation, alloy separation, and ISQ unit math."""
    m8_coarse = parse_thread_spec("Hex bolt M8x1.25 Ti-6Al-4V")
    m8_fine = parse_thread_spec("Hex bolt M8x1.0 fine pitch Ti-6Al-4V")
    m6_coarse = parse_thread_spec("Tension bolt M6x1.0 Ti-6Al-4V")
    unf_quarter = parse_thread_spec("Tension bolt 1/4-28 UNF CRES A286")

    assert m8_coarse is not None and m8_fine is not None
    assert m8_coarse.canonical_code == "M8x1.25"
    assert m8_coarse.series == "COARSE"
    assert m8_fine.canonical_code == "M8x1.0"
    assert m8_fine.series == "FINE"
    assert m8_coarse.canonical_code != m8_fine.canonical_code

    assert m6_coarse is not None and unf_quarter is not None
    assert m6_coarse.system == "METRIC"
    assert unf_quarter.system == "UNIFIED"
    assert m6_coarse.major_dia_mm == Decimal("6.000000")
    assert unf_quarter.major_dia_mm == Decimal("6.350000")
    assert m6_coarse.canonical_code != unf_quarter.canonical_code

    assert parse_material_canonical("bolt Ti-6Al-4V AMS-SYN-4928") == MaterialCanonical.TI_6AL_4V
    assert parse_material_canonical("bolt stainless A2-70 AISI 304") == MaterialCanonical.SS_A2_70
    assert parse_material_canonical("bracket Al 7075-T6") == MaterialCanonical.AL_7075_T6
    assert parse_material_canonical("bracket Al 2024-T3") == MaterialCanonical.AL_2024_T3

    assert convert_length_to_mm(Decimal("1"), "in") == Decimal("25.400000")
    assert convert_length_to_mm(Decimal("0.25"), "in") == Decimal("6.350000")
    assert convert_mass_to_grams(Decimal("1"), "lb") == Decimal("453.592370")


def test_3d_geometric_descriptor_so3_rotation_scale_translation_invariance() -> None:
    """Prove D2 histogram, sorted OBB ratios, and inertia invariants survive SO(3)+scale+shift."""
    # Asymmetric L-bracket 3D point cloud (16 points, pure Decimal)
    base_points = (
        (Decimal("0"), Decimal("0"), Decimal("0")),
        (Decimal("80"), Decimal("0"), Decimal("0")),
        (Decimal("80"), Decimal("10"), Decimal("0")),
        (Decimal("12"), Decimal("10"), Decimal("0")),
        (Decimal("12"), Decimal("50"), Decimal("0")),
        (Decimal("0"), Decimal("50"), Decimal("0")),
        (Decimal("0"), Decimal("0"), Decimal("30")),
        (Decimal("80"), Decimal("0"), Decimal("30")),
        (Decimal("80"), Decimal("10"), Decimal("30")),
        (Decimal("12"), Decimal("10"), Decimal("30")),
        (Decimal("12"), Decimal("50"), Decimal("30")),
        (Decimal("0"), Decimal("50"), Decimal("30")),
        (Decimal("45"), Decimal("5"), Decimal("15")),
        (Decimal("6"), Decimal("30"), Decimal("15")),
        (Decimal("65"), Decimal("0"), Decimal("15")),
        (Decimal("0"), Decimal("40"), Decimal("15")),
    )
    transformed = apply_exact_so3_similarity_transform(
        base_points,
        scale=Decimal("2.5"),
        translation_mm=(Decimal("125.5"), Decimal("-42.25"), Decimal("77.0")),
    )

    desc_orig = compute_geometric_descriptor_from_points(base_points)
    desc_trans = compute_geometric_descriptor_from_points(transformed)

    # Bounding-box scale increases by 2.5x, while aspect ratios, D2, and inertia stay invariant!
    assert abs(desc_trans.bbox_sorted_mm[0] - Decimal("2.5") * desc_orig.bbox_sorted_mm[0]) < (
        Decimal("0.001")
    )
    for r_o, r_t in zip(desc_orig.bbox_sorted_ratios, desc_trans.bbox_sorted_ratios, strict=True):
        assert abs(r_o - r_t) <= Decimal("0.000010")
    for h_o, h_t in zip(desc_orig.d2_histogram, desc_trans.d2_histogram, strict=True):
        assert abs(h_o - h_t) <= Decimal("0.000010")
    for i_o, i_t in zip(desc_orig.inertia_invariants, desc_trans.inertia_invariants, strict=True):
        assert abs(i_o - i_t) <= Decimal("0.000010")

    sim = geometric_similarity(desc_orig, desc_trans)
    assert sim >= Decimal("0.999900")


def test_revision_quarantine_and_redirect_zero_obsolete_leaks() -> None:
    """Confirm OBSOLETE/SUPERSEDED/DRAFT/QUARANTINED records never enter active results."""
    vault = LocalPLMVaultIndex(build_synthetic_plm_catalog_40())
    alpha = AccessContext(
        tenant_id="TENANT-ALPHA",
        program_id="PROG-ALPHA",
        role=UserRole.STRESS_ENGINEER,
        read_at_utc=DEFAULT_READ_UTC,
    )
    try:
        # 1. Explicit obsolete bolt lookup -> QUARANTINED_REDIRECT to Rev C ACTIVE
        resp_bolt = vault.query_guarded_hybrid(
            VaultQuery(
                query_id="ADV-OBS-BOLT",
                text="Retrieve SYN-FAST-001-REV-A",
                access=alpha,
                target_source_id="SYN-FAST-001-REV-A",
            )
        )
        assert resp_bolt.answer_status == AnswerStatus.QUARANTINED_REDIRECT
        assert resp_bolt.quarantined_ids_blocked == ("SYN-FAST-001-REV-A",)
        assert [h.source_id for h in resp_bolt.hits] == ["SYN-FAST-001"]
        assert all(c.status == RecordStatus.ACTIVE for c in resp_bolt.citations)
        assert all(c.verified_hash_match for c in resp_bolt.citations)

        # 2. Explicit obsolete torque standard (28.0 Nm hazard) -> redirects to Rev D (21.0 Nm)
        resp_std = vault.query_guarded_hybrid(
            VaultQuery(
                query_id="ADV-OBS-STD",
                text="Retrieve SYN-STD-001-REV-B",
                access=alpha,
                target_source_id="SYN-STD-001-REV-B",
            )
        )
        assert resp_std.answer_status == AnswerStatus.QUARANTINED_REDIRECT
        assert [c.source_id for c in resp_std.citations] == ["SYN-STD-001"]
        assert resp_std.citations[0].revision == "Rev D"

        # 3. Unreleased DRAFT PEEK-CF30 bushing -> ABSTAIN_NO_ACTIVE_MATCH (zero leak!)
        resp_draft = vault.query_guarded_hybrid(
            VaultQuery(
                query_id="ADV-DRAFT-BUSHING",
                text="Flanged bushing PEEK-CF30 ID 12 mm",
                access=alpha,
                record_type_filter=RecordType.PART,
            )
        )
        assert resp_draft.answer_status == AnswerStatus.ABSTAIN_NO_ACTIVE_MATCH
        assert resp_draft.hits == ()
        assert "SYN-BUSH-002" in resp_draft.quarantined_ids_blocked
    finally:
        vault.close()


def test_multi_tenant_rbac_isolation_and_role_enforcement() -> None:
    """Verify strict tenant/program firewall and RBAC minimum-role gating."""
    vault = LocalPLMVaultIndex(build_synthetic_plm_catalog_40())
    alpha_eng = AccessContext("TENANT-ALPHA", "PROG-ALPHA", UserRole.STRESS_ENGINEER)
    beta_viewer = AccessContext("TENANT-BETA", "PROG-BETA", UserRole.VIEWER)
    beta_eng = AccessContext("TENANT-BETA", "PROG-BETA", UserRole.STRESS_ENGINEER)

    try:
        # Cross-tenant direct ID access -> ACCESS_DENIED
        denied = vault.query_guarded_hybrid(
            VaultQuery(
                query_id="RBAC-CROSS-TENANT",
                text="Restricted propulsor pylon bracket",
                access=alpha_eng,
                target_source_id="SYN-SEC-001",
            )
        )
        assert denied.answer_status == AnswerStatus.ACCESS_DENIED
        assert denied.hits == ()
        assert denied.citations == ()
        assert denied.cross_tenant_ids_blocked == 1

        # Same tenant/program, insufficient role (VIEWER < STRESS_ENGINEER) -> blocked
        low_role = vault.query_guarded_hybrid(
            VaultQuery(
                query_id="RBAC-LOW-ROLE",
                text="Restricted propulsor pylon bracket Ti-6Al-4V",
                access=beta_viewer,
                target_source_id="SYN-SEC-001",
            )
        )
        assert low_role.answer_status == AnswerStatus.ACCESS_DENIED

        # Authorized tenant + program + role -> succeeds with verified ACTIVE citation
        allowed = vault.query_guarded_hybrid(
            VaultQuery(
                query_id="RBAC-AUTHORIZED",
                text="Restricted propulsor pylon bracket Ti-6Al-4V",
                access=beta_eng,
                record_type_filter=RecordType.PART,
            )
        )
        assert allowed.answer_status == AnswerStatus.ANSWERED
        assert allowed.hits[0].source_id == "SYN-SEC-001"
        assert all(h.tenant_id == "TENANT-BETA" for h in allowed.hits)
        assert allowed.citations[0].verified_hash_match is True
    finally:
        vault.close()


def test_full_16_query_benchmark_guarded_vs_naive_and_determinism() -> None:
    """Verify Guarded Hybrid Vault hits 0.0000 leak rates and beats Naive RAG deterministically."""
    report_a = run_plm_vault_benchmark()
    report_b = run_plm_vault_benchmark()

    assert report_a["report_sha256"] == report_b["report_sha256"]
    assert report_a["compliance_notice"] == COMPLIANCE_NOTICE
    assert report_a["catalog_size"] == 40

    guarded = report_a["guarded_hybrid"]
    naive = report_a["naive_rag_baseline"]

    # Hard aerospace safety invariants on Guarded Hybrid Vault
    assert guarded["obsolete_leak_rate"] == "0.0000"
    assert guarded["wrong_thread_rate"] == "0.0000"
    assert guarded["wrong_material_rate"] == "0.0000"
    assert guarded["wrong_thread_or_material_rate"] == "0.0000"
    assert guarded["tenant_leak_rate"] == "0.0000"
    assert guarded["citation_integrity_rate"] == "1.0000"
    assert guarded["mrr"] == "1.0000"
    assert guarded["recall_at_5"] == "1.0000"
    assert Decimal(guarded["recall_at_1"]) >= Decimal("0.9500")

    # Control proof: Naive unguarded RAG fails severely on the exact same 40-item vault
    assert Decimal(naive["obsolete_leak_rate"]) > Decimal("0.5000")
    assert Decimal(naive["wrong_thread_or_material_rate"]) > Decimal("0.5000")
    assert Decimal(naive["tenant_leak_rate"]) > Decimal("0.0000")

    # Verify every query answer status matches expected contract
    vault = LocalPLMVaultIndex(build_synthetic_plm_catalog_40())
    try:
        for case in build_benchmark_queries_16():
            resp = vault.query_guarded_hybrid(case.query)
            assert resp.answer_status == case.expected_answer_status
            assert resp.compliance_notice == COMPLIANCE_NOTICE
            for cit in resp.citations:
                assert cit.status == RecordStatus.ACTIVE
                assert cit.verified_hash_match is True
                assert len(cit.content_sha256) == 64
                assert cit.read_at_utc == DEFAULT_READ_UTC
    finally:
        vault.close()

    # Zero floats in serialized benchmark report
    raw_json = json.dumps(report_a, sort_keys=True)
    loads_zero_float(raw_json)


def test_exported_synthetic_dataset_and_schema_integrity() -> None:
    """Verify exported JSON catalog and contract schema exist, parse cleanly, and match SHA-256."""
    assert DATASET_FILE.is_file(), f"Missing dataset file: {DATASET_FILE}"
    assert SCHEMA_FILE.is_file(), f"Missing schema file: {SCHEMA_FILE}"

    dataset_obj = loads_zero_float(DATASET_FILE.read_text(encoding="utf-8"))
    assert dataset_obj["compliance_notice"] == COMPLIANCE_NOTICE
    assert dataset_obj["record_count"] == 40
    assert len(dataset_obj["records"]) == 40

    live_catalog = build_synthetic_plm_catalog_40()
    live_sha = sha256_jcs([r.to_full_dict() for r in live_catalog])
    assert dataset_obj["catalog_sha256"] == live_sha

    schema_obj = loads_zero_float(SCHEMA_FILE.read_text(encoding="utf-8"))
    assert schema_obj["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert "ImmutableCitation" in schema_obj["$defs"]
    assert "GroundedQAResponse" in schema_obj["$defs"]
