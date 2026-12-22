"""End-to-end tests for independent B1-B4 aerospace benchmark suites."""

from __future__ import annotations

from decimal import Decimal

from evidence_benchmarks.integrity_auditor import run_full_benchmark_audit
from evidence_benchmarks.suites.b1_structural import (
    generate_b1_dataset,
    independent_von_mises_3d,
    rotate_stress_2d_pythagorean,
    verify_b1_dataset_internal_consistency,
)
from evidence_benchmarks.suites.b2_traceability import evaluate_trace_link, generate_b2_dataset
from evidence_benchmarks.suites.b3_extraction import verify_extracted_field
from evidence_benchmarks.suites.b4_solver_delta import (
    SolverAuditMetrics,
    evaluate_b4_solver_gates,
    verify_nafems_target,
)


def test_b1_dataset_passes_meta_audit_and_internal_oracle_consistency() -> None:
    cases = generate_b1_dataset(per_category=35)
    assert len(cases) == 140
    summary = verify_b1_dataset_internal_consistency(cases)
    assert summary.valid_verified == 70
    assert summary.traps_verified == 70
    audit = run_full_benchmark_audit(cases, min_per_category=35)
    assert audit.passed, f"B1 audit failed: {audit.findings}"


def test_b2_dataset_passes_meta_audit_and_hard_negatives_blocked() -> None:
    cases = generate_b2_dataset(per_category=35)
    assert len(cases) == 175
    audit = run_full_benchmark_audit(cases, min_per_category=35)
    assert audit.passed, f"B2 audit failed: {audit.findings}"

    for c in cases:
        a = c["artifact"]
        dec = evaluate_trace_link(
            report_sentence=a["report_sentence"],
            clause_id=a["clause_id"],
            clause_status=a["clause_status"],
            aircraft_basis=a["aircraft_basis"],
            clause_basis=a["clause_basis"],
            evidence_sha256=a["evidence_sha256"],
        )
        if c["expected"] == "VALID_PASS":
            assert dec.linked, f"Clean B2 case rejected: {c['case_id']} -> {dec.reason}"
        else:
            assert not dec.linked, f"Hard negative B2 case leaked: {c['case_id']}"


def test_b3_extraction_rejects_substring_number_and_koq_collision() -> None:
    doc = "Peak bolt torque is 120 N*m under CS-25.301 limit load."
    # Substring trap: "12" inside "120"
    res_sub = verify_extracted_field(doc, doc, 0, len(doc), "12", "N*m", "N*m")
    assert not res_sub.valid
    assert res_sub.reason == "value_not_standalone_in_span"

    # KoQ trap: N*m vs J
    res_koq = verify_extracted_field(doc, doc, 0, len(doc), "120", "N*m", "J")
    assert not res_koq.valid
    assert "kind_of_quantity_collision" in res_koq.reason

    # Clean match
    res_ok = verify_extracted_field(doc, doc, 0, len(doc), "120", "N*m", "N*m")
    assert res_ok.valid


def test_b4_pre_registered_solver_gates() -> None:
    good = SolverAuditMetrics(
        equilibrium_residual_6dof=Decimal("1e-6"),
        solver_epsilon=Decimal("1e-12"),
        maxratio=Decimal("1e4"),
        dual_solver_rel_diff=Decimal("0.002"),
        metamorphic_renumber_diff=Decimal("0"),
        gpl_runtime_linked=False,
    )
    assert evaluate_b4_solver_gates(good).passed

    bad = SolverAuditMetrics(
        equilibrium_residual_6dof=Decimal("5e-3"),
        solver_epsilon=Decimal("1e-6"),
        maxratio=Decimal("1e9"),
        dual_solver_rel_diff=Decimal("0.05"),
        metamorphic_renumber_diff=Decimal("1e-3"),
        gpl_runtime_linked=True,
    )
    res_bad = evaluate_b4_solver_gates(bad)
    assert not res_bad.passed
    assert len(res_bad.failed_checks) == 6


def test_round2_pythagorean_rotation_ocr_hold_and_nafems_targets() -> None:
    # Exact 3-4-5 Pythagorean rotation preserves 3D Von Mises with zero trig drift
    sxx, syy, szz, txy = Decimal("210"), Decimal("-60"), Decimal("45"), Decimal("35")
    vm_orig = independent_von_mises_3d(sxx, syy, szz, txy, Decimal("0"), Decimal("0"))
    sxx_p, syy_p, txy_p = rotate_stress_2d_pythagorean(sxx, syy, txy)
    vm_rot = independent_von_mises_3d(sxx_p, syy_p, szz, txy_p, Decimal("0"), Decimal("0"))
    assert vm_orig == vm_rot

    # Fail-closed UNREADABLE_CELL_HOLD on low OCR confidence
    doc = "Peak bolt torque is 120 N*m."
    res_ocr = verify_extracted_field(
        doc, doc, 0, len(doc), "120", "N*m", "N*m", ocr_confidence="0.80"
    )
    assert not res_ocr.valid
    assert "UNREADABLE_CELL_HOLD" in res_ocr.reason

    # Public NAFEMS TNSB Rev. 3 targets
    ok_le1, err_le1 = verify_nafems_target("LE1_elliptic_membrane_sy_D", Decimal("92.5"))
    assert ok_le1 and err_le1 <= Decimal("0.01")
    ok_bad, _ = verify_nafems_target("LE11_solid_cylinder_sz_A", Decimal("-90.0"))
    assert not ok_bad
