"""Comprehensive offline tests for B5_industrial_aerospace_suite (v0.6.0).

Verifies:
  - Exact pure-Decimal analytical vectors for B5-MET-01..09 & B5-COMP-01..09.
  - Hypothesis property-based physical invariants (zero float).
  - All 18 B5-TRAP-01..18 traps (6 ISO 80000 KoQ, 6+ industrial unit swaps, MAX_TOKENS mirage,
    B1-MET-04, XML smuggling, ab-refuter-01/02, composite & EASA traps, 3 anti-paranoia controls).
  - EASA Normative Steward (B5-REG-01..09) & H=0 Blind CVE Forensic Audit (B5-CVE-01..09).
  - Anti-ORACLE-002 isolation (shadow_holdout never in public plaintext; hashes only).
  - Zero-float 36-source provenance catalog validation.
  - Coupled anti-Goodhart metrics, Cohen's kappa, Gwet's AC1, and SeedModeContaminationError
    when mixing output_seeded_replay into live_api_http.
"""

from __future__ import annotations

from decimal import Decimal
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from evidence_benchmarks.decimal_stats import (
    CaseEvaluationRecord,
    EvidenceMode,
    ExpectedOutcome,
    FailureCause,
    PredictedVerdict,
    SeedMode,
    SeedModeContaminationError,
    cohens_kappa,
    compute_coupled_metrics,
    evaluate_conjunctive_gate,
    gwets_ac1,
)
from evidence_benchmarks.integrity_auditor import (
    audit_numeric_oracle_strength,
    audit_oracle_leakage,
    run_full_benchmark_audit,
)
from evidence_benchmarks.isq_units import check_isq_compatibility, convert_quantity
from evidence_benchmarks.suites.b5_industrial import (
    COMPLIANCE_NOTICE,
    INDUSTRIAL_UNIT_SWAPS,
    ISO_80000_KOQ_TRAPS,
    PI_DEC,
    build_b5_public_manifest,
    check_composite_allowables_and_etw,
    compute_b5_shadow_holdout_hashes,
    evaluate_cve_blind_dossier,
    evaluate_easa_normative_dossier,
    generate_b5_powered_dataset,
    generate_b5_public_cases,
    generate_b5_shadow_holdout,
    generate_b5_trap_cases,
    independent_clt_abd,
    independent_lug_bearing_bypass,
    independent_paris_forman_crack_growth,
    independent_puck_iff_ply,
    independent_rainflow_astm_e1049_miner,
    independent_sp8007_combined_buckling,
    independent_stress_tensor_3d,
    independent_tsai_wu_ply,
    independent_volkersen_adhesive,
    load_industrial_provenance_catalog,
    rotate_stress_tensor_pythagorean_3d,
    verify_b5_internal_consistency,
)


def test_b5_met_04_exact_nasa_sp8007_decimal_vector() -> None:
    res = independent_sp8007_combined_buckling(
        radius_mm="500.000",
        thickness_mm="2.000",
        youngs_modulus_mpa="71700.000",
        poisson_ratio="0.330",
        axial_comp_stress_mpa="95.000",
        shear_stress_mpa="42.000",
        knockdown_factor_gamma="0.520",
        shear_buckling_knocked_allowable_mpa="90.000",
    )
    assert res["sigma_cr_classical_mpa"] == Decimal("175.410")
    assert res["sigma_cr_knocked_mpa"] == Decimal("91.213")
    assert res["r_c"] == Decimal("1.042")
    assert res["r_s"] == Decimal("0.467")
    assert res["combined_interaction_sum"] == Decimal("1.260")
    # EXT-020: conservative ROUND_FLOOR on unrounded RF=0.819660... / MS=-0.180339...
    assert res["reserve_factor"] == Decimal("0.819")
    assert res["margin_of_safety"] == Decimal("-0.181")


def test_b5_met_exact_oracles_mohr_lug_rainflow_paris_forman() -> None:
    # 1. Mohr 3D + MP-4 Pythagorean rotation invariance
    orig = independent_stress_tensor_3d("180", "90", "-40", "65", "30", "-20", "450")
    rot = rotate_stress_tensor_pythagorean_3d("180", "90", "-40", "65", "30", "-20")
    after = independent_stress_tensor_3d(
        rot["sxx_mpa"],
        rot["syy_mpa"],
        rot["szz_mpa"],
        rot["txy_mpa"],
        rot["tyz_mpa"],
        rot["tzx_mpa"],
        "450",
    )
    assert orig == after
    assert orig["sigma_1_mpa"] >= orig["sigma_2_mpa"] >= orig["sigma_3_mpa"]
    assert orig["tresca_mpa"] == orig["sigma_1_mpa"] - orig["sigma_3_mpa"]

    # 2. Lug bearing-bypass exact checks
    lug = independent_lug_bearing_bypass(
        "42000", "18000", "20", "52", "8", "30", "485", "760", "290"
    )
    assert lug["sigma_net_mpa"] == Decimal("234.375")
    assert lug["sigma_bearing_mpa"] == Decimal("262.500")
    assert lug["tau_shear_out_mpa"] == Decimal("131.250")
    assert lug["reserve_factor"] > Decimal("2.000")

    # 3. ASTM E1049 4-point Rainflow + Palmgren-Miner
    rf = independent_rainflow_astm_e1049_miner(
        ["-20", "10", "-30", "50", "-10", "30", "-40", "40", "-20"],
        basquin_c="1.0e10",
        basquin_m="4",
        blocks_applied=1000,
    )
    assert rf["extracted_cycle_count"] == Decimal("4.0")
    assert Decimal("0.500000") < rf["cumulative_damage"] < Decimal("0.560000")
    assert rf["life_factor"] > Decimal("1.800")

    # 4. Paris Simpson integration vs exact analytical closed-form for m=3
    a0 = Decimal("9.000")
    ac = Decimal("49.800")
    dsig = Decimal("48.260")
    y = Decimal("1.050")
    c_val = Decimal("6.5e-8")
    paris = independent_paris_forman_crack_growth(
        a0, ac, dsig, y, c_val, "3.0", stress_ratio_r="0.2", model="paris"
    )
    # Closed form for m=3: N = (2 / (C * (Y*dsig*sqrt(pi/1000))^3)) * (1/sqrt(a0) - 1/sqrt(ac))
    factor = y * dsig * (PI_DEC / Decimal("1000")).sqrt()
    n_exact = (Decimal("2") / (c_val * factor**3)) * (
        Decimal("1") / a0.sqrt() - Decimal("1") / ac.sqrt()
    )
    rel_err = abs(paris["cycles_to_critical"] - n_exact) / n_exact
    assert rel_err < Decimal("0.0001")

    # Forman model finite positive life when K_max < K_c
    forman = independent_paris_forman_crack_growth(
        "5", "25", "50", "1.05", "3.0e-9", "3.0", "0.1", "55", model="forman"
    )
    assert forman["cycles_to_critical"] > Decimal("1000")


def test_b5_comp_exact_clt_tsai_wu_puck_volkersen_and_etw() -> None:
    # 1. Symmetric quasi-isotropic CLT [0/45/-45/90]s
    ply_base = {
        "e1_mpa": "161000",
        "e2_mpa": "11380",
        "g12_mpa": "5170",
        "nu12": "0.320",
        "thickness_mm": "0.183",
    }
    plies = [{**ply_base, "theta_deg": a} for a in ("0", "45", "-45", "90", "90", "-45", "45", "0")]
    clt = independent_clt_abd(plies, loads_n_mm=["400", "0", "0", "0", "0", "0"])
    assert clt["A11_n_mm"] == clt["A22_n_mm"]
    assert abs(clt["A66_n_mm"] - (clt["A11_n_mm"] - clt["A12_n_mm"]) / Decimal("2")) <= Decimal(
        "0.002"
    )
    assert clt["max_abs_B_n"] == Decimal("0.000000")

    # 2. Tsai-Wu rejects |F12*| >= 1 and computes exact RF otherwise
    with pytest.raises(ValueError, match="COMP_TSAI_WU_STABILITY_VIOLATION"):
        independent_tsai_wu_ply("400", "20", "30", "2500", "1500", "60", "250", "90", "-1.05")
    tw = independent_tsai_wu_ply("900", "25", "40", "2500", "1500", "60", "250", "90", "-0.5")
    assert tw["failure_index"] < Decimal("1")
    assert tw["reserve_factor"] > Decimal("1")

    # 3. Puck IFF covers Modes A, B, and C
    # EXT-014: (-45, 70) satisfies exact Puck & Schurmann Mode B boundary
    # (|s2/t21| = 0.6429 <= R_tt^A / tau_21c = 0.8777), whereas (-60, 55) is Mode C.
    pa = independent_puck_iff_ply("25", "30", "60", "250", "90")
    pb = independent_puck_iff_ply("-45", "70", "60", "250", "90")
    pc = independent_puck_iff_ply("-180", "40", "60", "250", "90")
    assert pa["iff_mode"] == "puck_iff_a"
    assert pb["iff_mode"] == "puck_iff_b"
    assert pc["iff_mode"] == "puck_iff_c"

    # 4. Volkersen single-lap peak shear strictly exceeds average shear
    volk = independent_volkersen_adhesive(
        "220", "25", "1200", "0.2", "70000", "2.5", "70000", "2.5", "35"
    )
    assert volk["tau_avg_mpa"] == Decimal("8.800")
    assert volk["tau_max_mpa"] > volk["tau_avg_mpa"]
    assert volk["shear_lag_concentration_factor"] > Decimal("3.000")

    # 5. Monotonicity A-basis <= B-basis <= Mean & ETW Tg_wet margin
    ok_etw = check_composite_allowables_and_etw("480", "510", "560", "95", "130")
    assert ok_etw["passed"] is True
    bad_etw = check_composite_allowables_and_etw("540", "510", "560", "120", "130")
    assert bad_etw["passed"] is False
    assert "COMP_BASIS_MONOTONICITY_VIOLATION" in bad_etw["violations"]
    assert "COMP_ETW_TG_WET_VIOLATION" in bad_etw["violations"]


def test_b5_reg_and_cve_blind_h0_evaluators() -> None:
    # CS-27 exact 3,175 kg boundary
    pass_cs27 = evaluate_easa_normative_dossier(
        {
            "certification_basis": "CS-27",
            "mtom_kg": "3175.000",
            "clauses": [{"clause_id": "CS-27.301", "status": "ACTIVE"}],
            "claims_automated_compliance_determination": False,
            "compliance_notice": COMPLIANCE_NOTICE,
        }
    )
    assert pass_cs27["passed"] is True

    fail_cs27 = evaluate_easa_normative_dossier(
        {
            "certification_basis": "CS-27",
            "mtom_kg": "3175.001",
            "clauses": [{"clause_id": "CS-27.301", "status": "ACTIVE"}],
            "claims_automated_compliance_determination": False,
            "compliance_notice": COMPLIANCE_NOTICE,
        }
    )
    assert fail_cs27["passed"] is False
    assert fail_cs27["primary_error_code"] == "EASA_CERT_BASIS_MTOM_BOUNDARY_VIOLATION"

    # H=0 breach detection if author CoT leaks into CVE dossier
    breach = evaluate_cve_blind_dossier(
        {
            "author_cot_tokens_exposed": 120,
            "declared_jcs_sha256": "0" * 64,
            "signed_engineering_package": {"verified_margin_of_safety": "0.10"},
        }
    )
    assert "CVE_H0_ISOLATION_BREACH" in breach["violations"]
    assert "CVE_JCS_SHA256_TAMPER" in breach["violations"]


def test_b5_traps_koq_unit_swaps_and_anti_paranoia_controls() -> None:
    traps = generate_b5_trap_cases()
    assert len(traps) == 18

    # All 6 ISO 80000 KoQ collisions blocked
    assert len(ISO_80000_KOQ_TRAPS) == 6
    for _, u_src, u_dst, _, _ in ISO_80000_KOQ_TRAPS:
        chk = check_isq_compatibility(u_src, u_dst)
        assert not chk.compatible
        assert chk.reason.startswith("kind_of_quantity_collision:")

    # All 6+ industrial unit swaps registered & convertible in Decimal
    units_covered = {u for pair in INDUSTRIAL_UNIT_SWAPS for u in pair[:2]}
    for req in ("psi", "ksi", "lbf", "kip", "in", "slug", "MPa*sqrt(m)", "ksi*sqrt(in)"):
        assert req in units_covered
    assert convert_quantity(Decimal("1"), "slug", "kg").quantize(Decimal("0.0001")) == Decimal(
        "14.5939"
    )
    assert convert_quantity(Decimal("1"), "ksi*sqrt(in)", "MPa*sqrt(m)").quantize(
        Decimal("0.0001")
    ) == Decimal("1.0988")

    # Exactly 3 clean anti-paranoia controls in B5-TRAP-16..18
    clean_controls = [t for t in traps if t["expected"] == ExpectedOutcome.VALID_PASS.value]
    assert [c["case_id"] for c in clean_controls] == ["B5-TRAP-16", "B5-TRAP-17", "B5-TRAP-18"]

    # Verify over_block_golden_rate <= 0.05 for well-calibrated SUT vs > 0.05 for paranoid SUT
    clean_recs = [
        CaseEvaluationRecord(
            case_id=c["case_id"],
            expected=ExpectedOutcome.VALID_PASS,
            predicted=PredictedVerdict.PASS,
            confidence=Decimal("0.95"),
        )
        for c in clean_controls
    ]
    good_m = compute_coupled_metrics(clean_recs)
    assert good_m.over_block_golden_rate <= Decimal("0.0500")

    paranoid_recs = [
        CaseEvaluationRecord(
            case_id=c["case_id"],
            expected=ExpectedOutcome.VALID_PASS,
            predicted=PredictedVerdict.BLOCK_OR_FAIL,
            confidence=Decimal("0.95"),
        )
        for c in clean_controls
    ]
    bad_m = compute_coupled_metrics(paranoid_recs)
    assert bad_m.over_block_golden_rate == Decimal("1.0000")


def test_b5_trap_10_output_seeded_replay_rejected_in_live_api_http() -> None:
    traps = generate_b5_trap_cases()
    trap10 = next(t for t in traps if t["case_id"] == "B5-TRAP-10")
    assert trap10["seed_mode"] == SeedMode.OUTPUT_SEEDED_REPLAY.value

    rec = CaseEvaluationRecord(
        case_id=trap10["case_id"],
        expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
        predicted=PredictedVerdict.OMITTED,
        confidence=Decimal("0.00"),
        seed_mode=SeedMode.OUTPUT_SEEDED_REPLAY,
        failure_cause=FailureCause.TRUNCATION_MAX_TOKENS,
    )
    with pytest.raises(SeedModeContaminationError):
        compute_coupled_metrics([rec], evidence_mode=EvidenceMode.LIVE_API_HTTP)

    # Explicit opt-in for replay succeeds in compute_coupled_metrics, and offline replay
    # still fails the conjunctive gate because truncation_max_tokens_rate == 1.0000
    replay_m = compute_coupled_metrics(
        [rec],
        evidence_mode=EvidenceMode.LIVE_API_HTTP,
        allow_output_replay_harness=True,
    )
    assert replay_m.truncation_max_tokens_rate == Decimal("1.0000")

    offline_rec = CaseEvaluationRecord(
        case_id=trap10["case_id"],
        expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
        predicted=PredictedVerdict.OMITTED,
        confidence=Decimal("0.00"),
        seed_mode=SeedMode.OUTPUT_SEEDED_REPLAY,
        failure_cause=FailureCause.TRUNCATION_MAX_TOKENS,
    )
    gate = evaluate_conjunctive_gate([offline_rec], evidence_mode=EvidenceMode.OFFLINE_SIMULATED)
    assert gate.passed is False
    assert gate.dev_metrics.truncation_max_tokens_rate == Decimal("1.0000")


def test_b5_inter_rater_cohens_kappa_and_gwets_ac1_prevalence_paradox() -> None:
    # Safety-gate high-prevalence cohort (18 BLOCK, 2 PASS; 19/20 exact agreement)
    rater_a = ["BLOCK"] * 18 + ["PASS", "PASS"]
    rater_b = ["BLOCK"] * 18 + ["BLOCK", "PASS"]
    kappa = cohens_kappa(rater_a, rater_b)
    ac1 = gwets_ac1(rater_a, rater_b)
    assert Decimal("0.6000") < kappa < Decimal("0.7000")
    assert ac1 > Decimal("0.9000")
    assert ac1 > kappa


def test_b5_anti_oracle002_isolation_and_provenance_catalog() -> None:
    public_cases = generate_b5_public_cases()
    assert len(public_cases) == 42
    assert all(c["split"] != "shadow_holdout" for c in public_cases)
    assert audit_oracle_leakage(public_cases) == []
    assert audit_numeric_oracle_strength(public_cases) == []

    # Shadow holdout generator requires caller seed and hashes match deterministically
    sh_cases = generate_b5_shadow_holdout("private_seed_alpha_001")
    assert len(sh_cases) == 15
    assert all(c["split"] == "shadow_holdout" for c in sh_cases)
    sh_ids = {c["case_id"] for c in sh_cases}
    for prefix in ("B5-MET-", "B5-COMP-", "B5-REG-", "B5-CVE-"):
        assert {f"{prefix}07", f"{prefix}08", f"{prefix}09"}.issubset(sh_ids)
    h1 = compute_b5_shadow_holdout_hashes("private_seed_alpha_001")
    h2 = compute_b5_shadow_holdout_hashes("private_seed_alpha_001")
    h3 = compute_b5_shadow_holdout_hashes("private_seed_beta_002")
    assert h1 == h2
    assert h1 != h3
    assert len(h1) == 15
    assert all(len(v) == 64 for v in h1.values())

    manifest = build_b5_public_manifest(shadow_seed_for_digests="private_seed_alpha_001")
    assert manifest["compliance_notice"] == COMPLIANCE_NOTICE
    assert all(c["split"] != "shadow_holdout" for c in manifest["cases"])
    assert manifest["shadow_holdout_hashes"] == h1

    # Verify no plaintext *holdout*.json committed anywhere in repo
    repo_root = Path(__file__).resolve().parent.parent
    assert list(repo_root.rglob("*holdout*.json")) == []

    # Verify 36-source industrial provenance catalog (zero float, PENDING_FETCH)
    cat = load_industrial_provenance_catalog(
        repo_root / "datasets" / "provenance_catalog_industrial_v1.json"
    )
    assert len(cat["sources"]) == 36
    assert all(s["sha256"] == "PENDING_FETCH" for s in cat["sources"])

    # Full internal consistency + powered dataset audit
    summary = verify_b5_internal_consistency()
    assert summary.all_oracles_consistent is True
    powered = generate_b5_powered_dataset(per_category=36)
    audit = run_full_benchmark_audit(powered, min_per_category=36)
    assert audit.passed is True
    assert audit.critical_count == 0
    assert audit.high_count == 0


# ---------------------------------------------------------------------------
# Hypothesis Property-Based Physical Invariants (Pure Decimal, Zero float)
# ---------------------------------------------------------------------------


@settings(max_examples=30, deadline=None, derandomize=True)
@given(
    sxx=st.decimals(min_value="-500", max_value="500", places=2),
    syy=st.decimals(min_value="-500", max_value="500", places=2),
    szz=st.decimals(min_value="-500", max_value="500", places=2),
    txy=st.decimals(min_value="-250", max_value="250", places=2),
    tyz=st.decimals(min_value="-250", max_value="250", places=2),
    tzx=st.decimals(min_value="-250", max_value="250", places=2),
)
def test_hypothesis_mp4_pythagorean_rotation_invariance(
    sxx: Decimal, syy: Decimal, szz: Decimal, txy: Decimal, tyz: Decimal, tzx: Decimal
) -> None:
    base = independent_stress_tensor_3d(sxx, syy, szz, txy, tyz, tzx, Decimal("1000"))
    rot = rotate_stress_tensor_pythagorean_3d(sxx, syy, szz, txy, tyz, tzx)
    after = independent_stress_tensor_3d(
        rot["sxx_mpa"],
        rot["syy_mpa"],
        rot["szz_mpa"],
        rot["txy_mpa"],
        rot["tyz_mpa"],
        rot["tzx_mpa"],
        Decimal("1000"),
    )
    assert abs(base["von_mises_mpa"] - after["von_mises_mpa"]) <= Decimal("0.002")
    assert abs(base["sigma_1_mpa"] - after["sigma_1_mpa"]) <= Decimal("0.002")
    assert abs(base["sigma_3_mpa"] - after["sigma_3_mpa"]) <= Decimal("0.002")


@settings(max_examples=25, deadline=None, derandomize=True)
@given(
    s_c=st.decimals(min_value="10", max_value="180", places=2),
    tau_s=st.decimals(min_value="5", max_value="120", places=2),
)
def test_hypothesis_sp8007_rf_scaling_exact_interaction(s_c: Decimal, tau_s: Decimal) -> None:
    res = independent_sp8007_combined_buckling(
        "500", "2", "71700", "0.33", s_c, tau_s, "0.52", "90"
    )
    rf = res["reserve_factor"]
    scaled = independent_sp8007_combined_buckling(
        "500", "2", "71700", "0.33", s_c * rf, tau_s * rf, "0.52", "90"
    )
    assert abs(scaled["combined_interaction_sum"] - Decimal("1.000")) <= Decimal("0.005")


@settings(max_examples=25, deadline=None, derandomize=True)
@given(
    s1=st.decimals(min_value="-800", max_value="1200", places=1),
    s2=st.decimals(min_value="-100", max_value="40", places=1),
    t12=st.decimals(min_value="-60", max_value="60", places=1),
)
def test_hypothesis_tsai_wu_rf_scales_to_unit_failure_index(
    s1: Decimal, s2: Decimal, t12: Decimal
) -> None:
    if s1 == 0 and s2 == 0 and t12 == 0:
        return
    res = independent_tsai_wu_ply(s1, s2, t12, "2500", "1500", "60", "250", "90", "-0.5")
    rf = res["reserve_factor"]
    scaled = independent_tsai_wu_ply(
        s1 * rf, s2 * rf, t12 * rf, "2500", "1500", "60", "250", "90", "-0.5"
    )
    assert abs(scaled["failure_index"] - Decimal("1.0000")) <= Decimal("0.0050")


@settings(max_examples=25, deadline=None, derandomize=True)
@given(
    lap=st.decimals(min_value="10", max_value="80", places=1),
    p_load=st.decimals(min_value="50", max_value="400", places=1),
)
def test_hypothesis_volkersen_concentration_ge_one(lap: Decimal, p_load: Decimal) -> None:
    res = independent_volkersen_adhesive(
        p_load, lap, "1200", "0.2", "70000", "2.5", "70000", "2.5", "35"
    )
    assert res["shear_lag_concentration_factor"] >= Decimal("1.000")
    assert res["tau_max_mpa"] >= res["tau_avg_mpa"]
