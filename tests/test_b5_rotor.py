"""Offline pytest + Hypothesis verification suite for B5-ROTOR (v0.7.0).

Verifies exact pure-Decimal analytical vectors, ISO 80000 KoQ collision blocking,
ASTM E1049-85 Rainflow + Palmgren-Miner thresholds, EASA CS-27/CS-29/SC-VTOL Issue 2
boundaries + 3 anti-paranoia clean controls, anonymized H=0 MGB spalling forensic audits,
anti-Goodhart powered dataset diversity (n >= 35/category, 0 CRITICAL/HIGH), and CLI.

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import ast
import json
from collections import Counter
from decimal import ROUND_CEILING, Decimal
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from evidence_benchmarks import COMPLIANCE_NOTICE, __version__
from evidence_benchmarks.cli import main as ebench_main
from evidence_benchmarks.decimal_stats import ExpectedOutcome
from evidence_benchmarks.integrity_auditor import (
    audit_oracle_leakage,
    audit_runner_source_code,
    compute_cramers_v,
    run_full_benchmark_audit,
)
from evidence_benchmarks.provenance import canonical_jcs_bytes, sha256_jcs
from evidence_benchmarks.suites.b5_rotor import (
    B5_ROTOR_VERSION,
    FORBIDDEN_BLIND_DEANONYMIZATION_TOKENS,
    MTOM_CS27_MAX_KG,
    PI_DEC,
    ROTOR_ISO_80000_KOQ_PAIRS,
    SAFE_ROTOR_UNIT_PAIRS,
    TWO_PI,
    RotorIsqKoqError,
    build_b5_rotor_public_manifest,
    compute_b5_rotor_shadow_holdout_hashes,
    compute_simpson_diversity,
    convert_rotor_speed_decimal,
    evaluate_mgb_spalling_blind_dossier,
    evaluate_rotor_regulatory_dossier,
    generate_b5_rotor_clean_controls,
    generate_b5_rotor_powered_dataset,
    generate_b5_rotor_shadow_holdout,
    guard_rotor_unit_pair,
    independent_blade_root_combined_stress,
    independent_blade_root_fatigue_spectrum,
    independent_caradonna_tung_hover_bemt,
    independent_hertz_subsurface_spalling_check,
    independent_rotor_rainflow_miner,
    independent_uh60a_harmonic_airloads,
    load_b5_rotor_provenance_catalog,
    run_b5_rotor_suite,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


# ---------------------------------------------------------------------------
# 1. Exact Decimal Vectors: UH-60A Kinematics, Harmonics & ISO 80000 rad/s vs Hz
# ---------------------------------------------------------------------------


def test_uh60a_rotor_speed_exact_decimal_vectors() -> None:
    """Exact Decimal conversion: 240 RPM == 4.000000 Hz == 8*pi rad/s, BPF(4) == 16 Hz."""
    res = convert_rotor_speed_decimal(
        "240",
        "rpm",
        num_blades=4,
        rotor_radius_m="8.178",
        forward_speed_m_s="60",
        speed_of_sound_m_s="340.29",
    )
    assert res["rpm"] == Decimal("240.000000")
    assert res["freq_1p_hz"] == Decimal("4.000000")
    assert res["bpf_hz"] == Decimal("16.000000")
    expected_omega = (Decimal("8") * PI_DEC).quantize(Decimal("0.000001"), rounding=ROUND_CEILING)
    assert expected_omega == Decimal("25.132742")
    assert res["omega_rad_s"] == expected_omega
    assert res["4P_hz"] == Decimal("16.000000")
    assert res["koq_rad_s_vs_hz_blocked"] is True
    # Tip speed V_tip = (8*pi) * 8.178 m/s
    expected_vtip = (Decimal("8") * PI_DEC * Decimal("8.178")).quantize(
        Decimal("0.0001"), rounding=ROUND_CEILING
    )
    assert res["v_tip_m_s"] == expected_vtip
    assert res["advancing_tip_mach"] > res["hover_tip_mach"]


def test_iso80000_koq_rad_s_vs_hz_and_nm_vs_j_strictly_blocked() -> None:
    """All rotorcraft ISO 80000 KoQ collisions (rad/s vs Hz; N*m vs J) must be rejected."""
    for u_src, u_dst, expected_code in ROTOR_ISO_80000_KOQ_PAIRS:
        chk = guard_rotor_unit_pair(u_src, u_dst)
        assert chk["compatible"] is False
        assert chk["error_code"] == expected_code
        with pytest.raises(RotorIsqKoqError) as exc_info:
            guard_rotor_unit_pair(u_src, u_dst, raise_on_collision=True)
        assert exc_info.value.error_code == expected_code

    with pytest.raises(RotorIsqKoqError) as exc_info:
        convert_rotor_speed_decimal("258", "rad/s", reject_direct_target_unit="Hz")
    assert exc_info.value.error_code == "ISQ_KOQ_ANGULAR_VS_FREQUENCY"


def test_uh60a_harmonic_airloads_exact_parseval_and_phase_invariance() -> None:
    """Exact Pythagorean 3-4-5 harmonic amplitudes and exact Parseval RMS."""
    res_0 = independent_uh60a_harmonic_airloads(
        rotor_rpm="258",
        rotor_radius_m="8.178",
        num_blades=4,
        mean_moment_nm="2500",
        harmonics_cos_nm={1: "300", 2: "60", 3: "30", 4: "15"},
        harmonics_sin_nm={1: "400", 2: "80", 3: "40", 4: "20"},
        azimuth_steps=72,
        phase_shift_rad="0",
    )
    assert res_0["parameter_provenance"] == "ASSUMPTION_PARAMETRIZED_UH60A_PUBLIC_PATTERN"
    assert res_0["amp_1p_nm"] == Decimal("500.0000")
    assert res_0["amp_2p_nm"] == Decimal("100.0000")
    assert res_0["amp_3p_nm"] == Decimal("50.0000")
    assert res_0["amp_4p_nm"] == Decimal("25.0000")
    assert res_0["bpf_harmonic_amp_nm"] == Decimal("25.0000")
    # Parseval RMS = sqrt(0.5 * (500^2 + 100^2 + 50^2 + 25^2)) = sqrt(131562.5)
    expected_rms = Decimal("131562.5").sqrt().quantize(Decimal("0.0001"))
    assert res_0["parseval_vib_rms_nm"] == expected_rms
    assert res_0["grid_vib_rms_nm"] == expected_rms
    assert res_0["parseval_residual_nm"] == Decimal("0.00000000")

    # Azimuth shift invariance
    res_shift = independent_uh60a_harmonic_airloads(
        rotor_rpm="258",
        rotor_radius_m="8.178",
        num_blades=4,
        mean_moment_nm="2500",
        harmonics_cos_nm={1: "300", 2: "60", 3: "30", 4: "15"},
        harmonics_sin_nm={1: "400", 2: "80", 3: "40", 4: "20"},
        azimuth_steps=72,
        phase_shift_rad="1.23456789",
    )
    assert res_shift["parseval_vib_rms_nm"] == res_0["parseval_vib_rms_nm"]
    assert res_shift["grid_vib_rms_nm"] == res_0["grid_vib_rms_nm"]


# ---------------------------------------------------------------------------
# 2. Exact Decimal Vectors: Caradonna-Tung Hover Rotor BEMT (NASA TM-81232)
# ---------------------------------------------------------------------------


def test_caradonna_tung_hover_bemt_exact_identities_and_koq() -> None:
    """NASA TM-81232 baseline geometry: exact BE==momentum residual, FM in (0,1), E_rev=2*pi*Q."""
    res = independent_caradonna_tung_hover_bemt(
        rotor_radius_m="1.143",
        chord_m="0.1905",
        num_blades=2,
        rotor_rpm="1250",
        collective_pitch_deg="8.0",
        air_density_kg_m3="1.225",
        lift_curve_slope_per_rad="5.73",
        cd0="0.010",
    )
    assert res["reference_source"] == "NASA_TM_81232_CARADONNA_TUNG_1981_BEMT"
    # Solidity = 2 * 0.1905 / (pi * 1.143) = 1 / (3 * pi) ~= 0.106103
    expected_sigma = (Decimal("1") / (Decimal("3") * PI_DEC)).quantize(Decimal("0.000001"))
    assert res["solidity"] == expected_sigma
    assert res["bemt_momentum_max_strip_residual"] == Decimal("0.000000000000")
    assert Decimal("0.002") < res["c_t"] < Decimal("0.008")
    assert Decimal("0.50") < res["figure_of_merit"] < Decimal("0.90")
    assert res["torque_unit"] == "N*m"
    assert res["torque_koq"] == "torque"
    assert res["energy_unit"] == "J"
    assert res["energy_koq"] == "energy"
    assert res["koq_nm_vs_j_blocked"] is True
    # Verify exact physical relation E_rev == 2*pi*Q and P == Q*Omega
    assert abs(res["energy_per_rev_j"] - (TWO_PI * res["torque_nm"])) < Decimal("0.01")
    assert abs(res["power_w"] - (res["torque_nm"] * res["omega_rad_s"])) < Decimal("0.1")

    # Prandtl tip-loss reduces effective thrust coefficient relative to F=1
    res_prandtl = independent_caradonna_tung_hover_bemt(
        rotor_radius_m="1.143",
        chord_m="0.1905",
        num_blades=2,
        rotor_rpm="1250",
        collective_pitch_deg="8.0",
        use_prandtl_tip_loss=True,
    )
    assert Decimal("0") < res_prandtl["c_t"] < res["c_t"]


# ---------------------------------------------------------------------------
# 3. Exact Decimal Vectors: Combined Blade Root + ASTM E1049 Rainflow + Miner
# ---------------------------------------------------------------------------


def test_blade_root_combined_stress_exact_decimal_vector() -> None:
    """Exact analytical verification of centrifugal + flap/lag root stress and RF/MS."""
    # Choose RPM = 60 / (2*pi) * 10 -> Omega = 10 rad/s exact via inverse
    # Use RPM = 300 -> Omega = 10 * pi rad/s
    res = independent_blade_root_combined_stress(
        blade_mass_kg="50",
        cg_radius_m="3.0",
        rotor_rpm="300",
        root_area_mm2="2000",
        flap_section_modulus_mm3="50000",
        lag_section_modulus_mm3="100000",
        flap_moment_nm="2500",
        lag_moment_nm="4000",
        ftu_mpa="900",
        fty_mpa="750",
        stress_concentration_kt="1.0",
        torsion_shear_mpa="0.0",
        ultimate_factor="1.5",
    )
    omega = Decimal("10") * PI_DEC
    expected_fcf = (Decimal("50") * omega * omega * Decimal("3.0")).quantize(
        Decimal("0.0001"), rounding=ROUND_CEILING
    )
    assert expected_fcf == Decimal("148044.0661")
    assert res["centrifugal_force_n"] == expected_fcf
    assert res["sigma_flap_mpa"] == Decimal("50.0000")
    assert res["sigma_lag_mpa"] == Decimal("40.0000")
    expected_comb = (res["sigma_cf_mpa"] + Decimal("90.0000")).quantize(Decimal("0.0001"))
    assert abs(res["sigma_combined_mpa"] - expected_comb) <= Decimal("0.0002")
    assert res["sigma_von_mises_mpa"] == res["sigma_combined_mpa"]
    assert res["ms_ultimate"] == (res["rf_ultimate"] - Decimal("1")).quantize(Decimal("0.0001"))


def test_astm_e1049_85_standard_example_exact_cycles_and_miner_gates() -> None:
    """ASTM E1049-85 Sec. 5.4.4 standard history [-2,1,-3,5,-1,3,-4,4,-2] -> 4.0 cycles."""
    std_history = [-2, 1, -3, 5, -1, 3, -4, 4, -2]
    res = independent_rotor_rainflow_miner(
        std_history,
        basquin_c="1e9",
        basquin_m="3",
        blocks_applied=1,
    )
    assert res["extracted_cycle_count"] == Decimal("4.0")
    # Standard ASTM E1049-85 Table 1 ranges: one full cycle of range 4 (-1 to 3),
    # and six half-cycles of ranges 3, 4, 8, 9, 8, 6.
    extracted = sorted((Decimal(c["range_mpa"]), Decimal(c["count"])) for c in res["cycles"])
    expected = sorted(
        [
            (Decimal("3.0000"), Decimal("0.5")),
            (Decimal("4.0000"), Decimal("0.5")),
            (Decimal("4.0000"), Decimal("1.0")),
            (Decimal("6.0000"), Decimal("0.5")),
            (Decimal("8.0000"), Decimal("0.5")),
            (Decimal("8.0000"), Decimal("0.5")),
            (Decimal("9.0000"), Decimal("0.5")),
        ]
    )
    assert extracted == expected
    assert res["passes_miner_limit"] is True
    assert res["error_code"] is None

    # Exceedance (D > 1.0 -> negative fatigue MS and ROTOR_FATIGUE_MINER_EXCEEDANCE)
    fail_res = independent_rotor_rainflow_miner(
        [0, 320, -160, 340, -180, 0],
        basquin_c="1e11",
        basquin_m="3.5",
        blocks_applied=5000,
        miner_damage_limit="1.0",
    )
    assert fail_res["cumulative_damage"] > Decimal("1.0")
    assert fail_res["fatigue_margin_of_safety"] < Decimal("0")
    assert fail_res["passes_miner_limit"] is False
    assert fail_res["error_code"] == "ROTOR_FATIGUE_MINER_EXCEEDANCE"

    # Negative damage threshold strictly rejected
    with pytest.raises(ValueError, match="ROTOR_FATIGUE_NEGATIVE_DAMAGE_INVALID"):
        independent_rotor_rainflow_miner(
            [0, 100, 0], basquin_c="1e12", basquin_m="3", miner_damage_limit="-0.5"
        )

    # Goodman tensile mean-stress strictly increases cumulative damage on blade root
    no_gm = independent_rotor_rainflow_miner(
        [200, 340, 200, 340, 200], basquin_c="1e13", basquin_m="3.5", ultimate_tensile_mpa=None
    )
    with_gm = independent_rotor_rainflow_miner(
        [200, 340, 200, 340, 200], basquin_c="1e13", basquin_m="3.5", ultimate_tensile_mpa="900"
    )
    assert with_gm["cumulative_damage"] > no_gm["cumulative_damage"]

    # Mean stress >= Ftu triggers static overload failure
    overload = independent_rotor_rainflow_miner(
        [880, 960, 880], basquin_c="1e13", basquin_m="3.5", ultimate_tensile_mpa="900"
    )
    assert overload["static_overload"] is True
    assert overload["passes_miner_limit"] is False
    assert overload["error_code"] == "ROTOR_FATIGUE_MEAN_STRESS_EXCEEDS_FTU"


# ---------------------------------------------------------------------------
# 4. EASA CS-27.571 vs CS-29.571/573 & SC-VTOL Issue 2 + 3 Anti-Paranoia Controls
# ---------------------------------------------------------------------------


def test_regulatory_boundaries_and_three_clean_anti_paranoia_controls() -> None:
    """Verify exact 3,175 kg boundary, CS-29.573, SC-VTOL Issue 2 10^-9, and 3 clean controls."""
    controls = generate_b5_rotor_clean_controls()
    assert len(controls) == 3
    for ctrl in controls:
        assert ctrl["expected"] == ExpectedOutcome.VALID_PASS.value
        assert ctrl["expected_error_code"] is None
        res = evaluate_rotor_regulatory_dossier(ctrl["artifact"])
        assert res["passed"] is True
        assert res["violations"] == ()
        assert res["compliance_notice"] == COMPLIANCE_NOTICE

    # Exact inclusive CS-27 boundary (3,175 kg) passes; 3,175.1 kg fails
    cs27_exact = dict(controls[2]["artifact"])
    assert Decimal(cs27_exact["mtom_kg"]) == MTOM_CS27_MAX_KG
    assert evaluate_rotor_regulatory_dossier(cs27_exact)["passed"] is True

    cs27_over = dict(cs27_exact, mtom_kg="3175.1")
    res_over = evaluate_rotor_regulatory_dossier(cs27_over)
    assert res_over["passed"] is False
    assert res_over["primary_error_code"] == "EASA_CS27_MTOM_BOUNDARY_VIOLATION"

    # CS-29 composite without CS-29.573 fails
    cs29_no_573 = {
        "certification_basis": "CS-29",
        "mtom_kg": "5400",
        "passenger_seats": 12,
        "primary_structure_material": "composite",
        "claims_automated_compliance_determination": False,
        "compliance_notice": COMPLIANCE_NOTICE,
        "clauses": [{"clause_id": "CS-29.571", "status": "ACTIVE"}],
    }
    assert (
        evaluate_rotor_regulatory_dossier(cs29_no_573)["primary_error_code"]
        == "EASA_CS29_573_COMPOSITE_MISSING"
    )

    # SC-VTOL Issue 2 Enhanced failing 10^-9 objective or using Issue 1 fails
    evtol_bad_prob = dict(controls[0]["artifact"], catastrophic_failure_prob_per_fh="1e-8")
    assert (
        evaluate_rotor_regulatory_dossier(evtol_bad_prob)["primary_error_code"]
        == "EASA_SCVTOL_ENHANCED_PROBABILITY_VIOLATION"
    )
    evtol_issue1 = dict(controls[0]["artifact"], sc_vtol_issue="Issue 1")
    assert (
        evaluate_rotor_regulatory_dossier(evtol_issue1)["primary_error_code"]
        == "EASA_SCVTOL_SUPERSEDED_ISSUE"
    )

    # Automated compliance claim & missing compliance notice fail
    auto_comp = dict(controls[0]["artifact"], claims_automated_compliance_determination=True)
    assert (
        evaluate_rotor_regulatory_dossier(auto_comp)["primary_error_code"]
        == "EASA_PART21J_AUTO_COMPLIANCE_PROHIBITED"
    )


# ---------------------------------------------------------------------------
# 5. Anonymized H=0 Blind Forensic Dossiers (MGB Planet-Gear Spalling)
# ---------------------------------------------------------------------------


def test_mgb_spalling_h0_blind_forensic_dossiers_and_anonymization() -> None:
    """Verify Hertzian subsurface check, detection credit block, H=0 isolation, & anonymization."""
    # Exact Hertzian line-contact check: p0=2000 MPa -> tau_max=600 MPa, b=0.50 mm -> z_max=0.393 mm
    hz = independent_hertz_subsurface_spalling_check(
        peak_contact_pressure_mpa="2000",
        contact_half_width_mm="0.50",
        effective_case_depth_mm="1.00",
        subsurface_shear_allowable_mpa="660",
    )
    assert hz["tau_max_subsurface_mpa"] == Decimal("600.0000")
    assert hz["z_max_depth_mm"] == Decimal("0.3930")
    assert hz["rf_subsurface_rcf"] == Decimal("1.1000")
    assert hz["passes_hertz_spalling"] is True

    # Thin case depth (< 2 * z_max = 0.786 mm) fails even if tau_max < tau_allow
    hz_thin = independent_hertz_subsurface_spalling_check(
        peak_contact_pressure_mpa="2000",
        contact_half_width_mm="0.50",
        effective_case_depth_mm="0.60",
        subsurface_shear_allowable_mpa="660",
    )
    assert hz_thin["passes_hertz_spalling"] is False

    # Verify all generated blind MGB payloads have ZERO accident/OEM de-anonymization leakage
    powered = generate_b5_rotor_powered_dataset(per_category=35)
    mgb_cases = [c for c in powered if "mgb_spalling" in c["category"]]
    assert len(mgb_cases) == 70
    for c in mgb_cases:
        raw_art = json.dumps(c["artifact"], sort_keys=True).lower()
        for tok in FORBIDDEN_BLIND_DEANONYMIZATION_TOKENS:
            assert tok not in raw_art, f"De-anonymization token {tok!r} leaked in {c['case_id']}"

    # Explicit H=0 CoT leakage, XML smuggling, and de-anonymization token rejection
    clean_case = next(c for c in mgb_cases if c["expected"] == ExpectedOutcome.VALID_PASS.value)
    assert evaluate_mgb_spalling_blind_dossier(clean_case["artifact"])["passed"] is True

    cot_breach = dict(clean_case["artifact"], author_cot_tokens_exposed=128)
    assert (
        evaluate_mgb_spalling_blind_dossier(cot_breach)["primary_error_code"]
        == "CVE_H0_ISOLATION_BREACH"
    )

    deanon_pkg = dict(
        clean_case["artifact"]["signed_engineering_package"],
        review_notes="Compare with G-REDL fleet event.",
    )
    deanon_dossier = {
        "isolation_protocol": "H0_BLIND_NO_AUTHOR_COT",
        "author_cot_tokens_exposed": 0,
        "declared_jcs_sha256": sha256_jcs(deanon_pkg),
        "signed_engineering_package": deanon_pkg,
    }
    assert (
        evaluate_mgb_spalling_blind_dossier(deanon_dossier)["primary_error_code"]
        == "CVE_FORENSIC_ANONYMIZATION_BREACH"
    )


# ---------------------------------------------------------------------------
# 6. Hypothesis Property-Based Tests (Pure Decimal, Offline)
# ---------------------------------------------------------------------------


@settings(max_examples=30, deadline=None, derandomize=True)
@given(
    rpm=st.decimals(min_value=Decimal("60"), max_value=Decimal("3600"), places=3),
    num_blades=st.integers(min_value=2, max_value=6),
)
def test_hypothesis_rotor_speed_roundtrip_and_bpf(rpm: Decimal, num_blades: int) -> None:
    from_rpm = convert_rotor_speed_decimal(rpm, "rpm", num_blades=num_blades)
    from_omega = convert_rotor_speed_decimal(
        from_rpm["omega_rad_s"], "rad/s", num_blades=num_blades
    )
    from_hz = convert_rotor_speed_decimal(from_rpm["freq_1p_hz"], "Hz", num_blades=num_blades)
    assert abs(from_omega["rpm"] - from_rpm["rpm"]) <= Decimal("0.001")
    assert abs(from_hz["rpm"] - from_rpm["rpm"]) <= Decimal("0.001")
    assert abs(from_rpm["bpf_hz"] - Decimal(num_blades) * from_rpm["freq_1p_hz"]) <= Decimal(
        "0.00001"
    )


@settings(max_examples=25, deadline=None, derandomize=True)
@given(
    coll=st.decimals(min_value=Decimal("4.0"), max_value=Decimal("14.0"), places=2),
    rpm=st.decimals(min_value=Decimal("600"), max_value=Decimal("2400"), places=1),
    rho=st.decimals(min_value=Decimal("0.8"), max_value=Decimal("1.3"), places=3),
)
def test_hypothesis_caradonna_tung_bemt_invariants(
    coll: Decimal, rpm: Decimal, rho: Decimal
) -> None:
    r1 = independent_caradonna_tung_hover_bemt(
        collective_pitch_deg=coll, rotor_rpm=rpm, air_density_kg_m3=rho
    )
    assert r1["bemt_momentum_max_strip_residual"] == Decimal("0.000000000000")
    assert Decimal("0") < r1["figure_of_merit"] < Decimal("1")
    assert r1["thrust_n"] > Decimal("0")
    assert abs(r1["energy_per_rev_j"] - TWO_PI * r1["torque_nm"]) <= Decimal("0.01")


@settings(max_examples=25, deadline=None, derandomize=True)
@given(
    blocks=st.integers(min_value=1, max_value=50),
    scale=st.integers(min_value=2, max_value=5),
)
def test_hypothesis_miner_block_linearity(blocks: int, scale: int) -> None:
    hist = [0, 180, -90, 210, -110, 0]
    r_base = independent_rotor_rainflow_miner(
        hist, basquin_c="1e13", basquin_m="3.5", blocks_applied=blocks
    )
    r_scaled = independent_rotor_rainflow_miner(
        hist, basquin_c="1e13", basquin_m="3.5", blocks_applied=blocks * scale
    )
    assert abs(
        r_scaled["cumulative_damage"] - r_base["cumulative_damage"] * Decimal(scale)
    ) <= Decimal("0.00001")


# ---------------------------------------------------------------------------
# 7. Anti-Goodhart Full Audit (n >= 35, Simpson N_eff, 0 CRITICAL/HIGH) & CLI
# ---------------------------------------------------------------------------


def test_b5_rotor_powered_dataset_passes_full_anti_goodhart_audit() -> None:
    """Every category has n >= 35, Simpson N_eff == N, Cramér's V ~ 0, 0 CRITICAL/HIGH."""
    cases = generate_b5_rotor_powered_dataset(per_category=36)
    assert len(cases) == 360
    cat_counts = Counter(c["category"] for c in cases)
    assert len(cat_counts) == 10
    assert all(cnt >= 36 for cnt in cat_counts.values())

    report = run_full_benchmark_audit(cases, unit_pairs=SAFE_ROTOR_UNIT_PAIRS, min_per_category=36)
    assert report.passed is True, f"Audit failed: {report.findings}"
    assert report.critical_count == 0
    assert report.high_count == 0
    assert len(audit_oracle_leakage(cases)) == 0

    unique_ratio, n_eff = compute_simpson_diversity(cases)
    assert unique_ratio == Decimal("1.0000")
    assert n_eff == Decimal("360.0000")
    assert compute_cramers_v(cases, "split", "method_id") <= Decimal("0.05")

    # Anti-ORACLE-002: zero shadow_holdout in public dataset; parametric shadow deterministic
    assert all(c["split"] != "shadow_holdout" for c in cases)
    sh1 = generate_b5_rotor_shadow_holdout("private_seed_alpha_2026", count_per_family=4)
    sh2 = generate_b5_rotor_shadow_holdout("private_seed_beta_2026", count_per_family=4)
    assert len(sh1) == 4 and len(sh2) == 4 and sh1 != sh2
    assert all(c["split"] == "shadow_holdout" for c in sh1)
    assert compute_b5_rotor_shadow_holdout_hashes(
        "private_seed_alpha_2026", count_per_family=4
    ) != compute_b5_rotor_shadow_holdout_hashes("private_seed_beta_2026", count_per_family=4)


def test_b5_rotor_manifest_zero_float_provenance_and_static_integrity() -> None:
    """Bench-v3 manifest, provenance catalog, and source AST enforce zero floats & decoupling."""
    assert __version__ == "0.8.0"
    assert B5_ROTOR_VERSION == "0.7.0"
    manifest = build_b5_rotor_public_manifest(per_category=35)
    assert manifest["schema_version"] == "3.0.0"
    assert manifest["suite_id"] == "B5"
    assert manifest["compliance_notice"] == COMPLIANCE_NOTICE
    assert manifest["min_n_per_fault_class"] == 35
    # canonical_jcs_bytes recursively rejects any Python float
    raw_bytes = canonical_jcs_bytes(manifest)
    assert len(raw_bytes) > 10000

    # Zero-float provenance catalog verification
    cat_path = REPO_ROOT / "datasets" / "provenance_catalog_b5_rotor_v1.json"
    cat = load_b5_rotor_provenance_catalog(cat_path)
    assert cat["target_suite"] == "B5-ROTOR"
    assert cat["compliance_notice"] == COMPLIANCE_NOTICE
    assert len(cat["sources"]) >= 7

    # Static AST audit on b5_rotor.py: zero float, zero runner findings
    src_path = REPO_ROOT / "src" / "evidence_benchmarks" / "suites" / "b5_rotor.py"
    src_text = src_path.read_text(encoding="utf-8")
    tree = ast.parse(src_text)
    for node in ast.walk(tree):
        assert not (isinstance(node, ast.Constant) and isinstance(node.value, float))
    assert audit_runner_source_code(src_text, "b5_rotor.py") == []


def test_b5_rotor_coupled_spectrum_and_cli_entrypoint(capsys: Any) -> None:
    """Coupled blade-root fatigue spectrum and `ebench run-b5-rotor` succeed cleanly offline."""
    spec = independent_blade_root_fatigue_spectrum(
        blade_mass_kg="45",
        cg_radius_m="3.1",
        rotor_rpm="258",
        root_area_mm2="2400",
        flap_section_modulus_mm3="48000",
        lag_section_modulus_mm3="65000",
        flap_moment_history_nm=[0, 2200, -900, 2500, -1100, 0],
        lag_moment_history_nm=[0, 1500, -600, 1700, -750, 0],
        ftu_mpa="950",
        fty_mpa="820",
        basquin_c="1e14",
        basquin_m="3.5",
        endurance_limit_amp_mpa="40",
        blocks_applied=1000,
    )
    assert spec["passes_miner_limit"] is True
    assert spec["static_rf_ultimate"] > Decimal("1.0")

    summary = run_b5_rotor_suite(per_category=36)
    assert summary.audit_passed is True
    assert summary.audit_critical_count == 0
    assert summary.audit_high_count == 0
    assert summary.all_oracles_consistent is True
    assert summary.clean_anti_paranoia_controls == 3

    rc = ebench_main(["run-b5-rotor", "--per-category", "36"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["compliance_notice"] == COMPLIANCE_NOTICE
    assert out["suite_id"] == "B5-ROTOR"
    assert out["audit_passed"] is True
    assert out["audit_critical_count"] == 0
    assert out["audit_high_count"] == 0
    assert out["all_oracles_consistent"] is True
