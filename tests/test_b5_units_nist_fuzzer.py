"""Metamorphic Hypothesis fuzzer & verification tests for B5-UNITS (S39-B).

Verifies:
  1. Metamorphic reversibility ``u1 -> u2 -> u1`` and transitivity ``u1 -> u2 -> u3`` across
     all angular, photometric, molar/catalytic, magnetic (SI & CGS), and NIST SP 811 B.8
     disambiguated unit families in pure 50-digit ``Decimal`` arithmetic.
  2. Exact blocking of all 6 S37 ISO 80000 KoQ collision pairs (``N*m/J``, ``MPa/MJ/m^3``,
     ``rad/s/Hz``, ``Hz/1/s``, ``m/m/1``, ``rad/sr``) plus extended photometric & aerospace KoQ
     collisions.
  3. Exact blocking of NIST B.8 homonyms (``Btu``, ``kcal``, ``cal``, ``bbl``, optional strict
     ``lb``), ``g`` (gram) vs ``g_force`` / ``g_0`` / ``m/s^2`` / ``g_limit``, all 5 S37
     UnitSafe Pint prefix/constant bugs (``fL``, ``fc``, ``units/h``, ``R``, ``AU``), CGS/SI
     magnetic boundary (``G``/``mG`` vs ``T``, ``Mx`` vs ``Wb``), gauge pressures, and clinical
     non-SI tokens.
  4. Strict rejection of ``float``, ``bool``, ``NaN``, ``sNaN``, ``Inf``, ``-Inf``, and ``None``.
  5. Zero-float AST integrity, zero ``evidence_*`` SUT imports, zero network imports, powered
     meta-audit pass (``0 CRITICAL``, ``0 HIGH``), and verbatim compliance notice.

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import ast
import inspect
import json
from decimal import Decimal
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.integrity_auditor import audit_runner_source_code
from evidence_benchmarks.isq_units import check_isq_compatibility
from evidence_benchmarks.provenance import canonical_jcs_bytes
from evidence_benchmarks.suites import b5_units_nist_fuzzer as mod
from evidence_benchmarks.suites.b5_units_nist_fuzzer import (
    BLOCKED_UNIT_TOKENS,
    EXACT_BBL_OIL_M3,
    EXACT_BBL_US_DRY_M3,
    EXACT_BBL_US_LIQ_M3,
    EXACT_BTU_ISO_J,
    EXACT_BTU_IT_J,
    EXACT_BTU_TH_J,
    EXACT_KCAL_IT_J,
    EXACT_KCAL_TH_J,
    EXACT_LB_AVDP_KG,
    EXACT_LB_TROY_KG,
    EXTENDED_ISO80000_KOQ_PAIRS,
    ISO80000_KOQ_COLLISION_PAIRS_6,
    S37_NIST_B8_DISAGREEMENT_CATALOG,
    S37_UNITSAFE_TARGET_FAMILIES,
    check_extended_unit_compatibility,
    convert_cgs_magnetic_correspondence,
    convert_extended_quantity,
    generate_b5_units_dataset,
    list_convertible_pairs_by_koq,
    normalize_unit_token,
    run_b5_units_nist_fuzzer_suite,
    strict_decimal,
    unit_decimal_context,
    verify_roundtrip_reversibility,
)

# ---------------------------------------------------------------------------
# Pure-Decimal Hypothesis Strategies (zero float generation for valid inputs)
# ---------------------------------------------------------------------------

FINITE_DECIMALS = st.decimals(
    min_value=Decimal("-1000000000000"),
    max_value=Decimal("1000000000000"),
    allow_nan=False,
    allow_infinity=False,
    places=6,
)

NONZERO_DECIMALS = FINITE_DECIMALS.filter(lambda d: d != Decimal("0"))

ALL_CONVERTIBLE_PAIRS = list_convertible_pairs_by_koq()
UNITSAFE_FAMILY_PAIRS = list_convertible_pairs_by_koq(S37_UNITSAFE_TARGET_FAMILIES)
ANGULAR_PAIRS = list_convertible_pairs_by_koq(("angular",))
PHOTOMETRIC_PAIRS = list_convertible_pairs_by_koq(("photometric",))
MOLAR_PAIRS = list_convertible_pairs_by_koq(("molar",))
MAGNETIC_PAIRS = list_convertible_pairs_by_koq(("magnetic_si", "magnetic_cgs"))
NIST_B8_VALID_PAIRS = [
    ("Btu_IT", "J"),
    ("Btu_th", "J"),
    ("Btu_ISO", "J"),
    ("Btu_IT", "Btu_th"),
    ("kcal_IT", "J"),
    ("kcal_th", "J"),
    ("kcal_IT", "kcal_th"),
    ("bbl_us_liq", "L"),
    ("bbl_oil", "L"),
    ("bbl_us_dry", "L"),
    ("bbl_oil", "bbl_us_liq"),
    ("lb", "kg"),
    ("lbm", "kg"),
    ("lb_av", "kg"),
    ("lb_troy", "kg"),
    ("lb_av", "lb_troy"),
    ("g", "kg"),
    ("g_force", "m/s^2"),
    ("m H2O", "Pa"),
    ("degF/1000ft", "K/km"),
]


# ---------------------------------------------------------------------------
# 1. Hypothesis Metamorphic Reversibility (u1 -> u2 -> u1) & Linearity
# ---------------------------------------------------------------------------


@settings(max_examples=250, derandomize=True, deadline=None)
@given(
    value=FINITE_DECIMALS,
    pair=st.sampled_from(ALL_CONVERTIBLE_PAIRS),
)
def test_hypothesis_roundtrip_reversibility_all_families(
    value: Decimal, pair: tuple[str, str]
) -> None:
    u1, u2 = pair
    rt = verify_roundtrip_reversibility(value, u1, u2)
    assert rt.within_tolerance, f"Roundtrip failed for {value} {u1}->{u2}->{u1}: err={rt.rel_error}"
    assert isinstance(rt.converted, Decimal)
    assert isinstance(rt.round_tripped, Decimal)
    assert rt.converted.is_finite()
    assert rt.round_tripped.is_finite()


@settings(max_examples=120, derandomize=True, deadline=None)
@given(value=FINITE_DECIMALS, pair=st.sampled_from(ANGULAR_PAIRS))
def test_hypothesis_angular_reversibility(value: Decimal, pair: tuple[str, str]) -> None:
    rt = verify_roundtrip_reversibility(value, pair[0], pair[1])
    assert rt.within_tolerance


@settings(max_examples=120, derandomize=True, deadline=None)
@given(value=FINITE_DECIMALS, pair=st.sampled_from(PHOTOMETRIC_PAIRS))
def test_hypothesis_photometric_reversibility(value: Decimal, pair: tuple[str, str]) -> None:
    rt = verify_roundtrip_reversibility(value, pair[0], pair[1])
    assert rt.within_tolerance


@settings(max_examples=120, derandomize=True, deadline=None)
@given(value=FINITE_DECIMALS, pair=st.sampled_from(MOLAR_PAIRS))
def test_hypothesis_molar_catalytic_reversibility(value: Decimal, pair: tuple[str, str]) -> None:
    rt = verify_roundtrip_reversibility(value, pair[0], pair[1])
    assert rt.within_tolerance


@settings(max_examples=120, derandomize=True, deadline=None)
@given(value=FINITE_DECIMALS, pair=st.sampled_from(MAGNETIC_PAIRS))
def test_hypothesis_magnetic_si_and_cgs_reversibility(
    value: Decimal, pair: tuple[str, str]
) -> None:
    rt = verify_roundtrip_reversibility(value, pair[0], pair[1])
    assert rt.within_tolerance


@settings(max_examples=120, derandomize=True, deadline=None)
@given(value=FINITE_DECIMALS, pair=st.sampled_from(NIST_B8_VALID_PAIRS))
def test_hypothesis_nist_b8_disambiguated_reversibility(
    value: Decimal, pair: tuple[str, str]
) -> None:
    rt = verify_roundtrip_reversibility(value, pair[0], pair[1])
    assert rt.within_tolerance


@settings(max_examples=80, derandomize=True, deadline=None)
@given(
    value=NONZERO_DECIMALS,
    scale=st.decimals(
        min_value=Decimal("0.001"),
        max_value=Decimal("1000"),
        allow_nan=False,
        allow_infinity=False,
        places=4,
    ),
    pair=st.sampled_from(UNITSAFE_FAMILY_PAIRS),
)
def test_hypothesis_metamorphic_scale_linearity(
    value: Decimal, scale: Decimal, pair: tuple[str, str]
) -> None:
    u1, u2 = pair
    r1 = convert_extended_quantity(value, u1, u2).output_value
    r2 = convert_extended_quantity(value * scale, u1, u2).output_value
    with unit_decimal_context(50):
        expected = r1 * scale
        rel_err = abs(r2 - expected) / max(abs(expected), Decimal("1e-45"))
    assert rel_err <= Decimal("1e-40")


@settings(max_examples=60, derandomize=True, deadline=None)
@given(
    value=NONZERO_DECIMALS,
    triple=st.sampled_from(
        [
            ("deg", "arcmin", "arcsec"),
            ("arcsec", "urad", "rad"),
            ("deg^2", "sr", "arcmin^2"),
            ("foot_candle", "lux", "lm/m^2"),
            ("foot_lambert", "cd/m^2", "cd/cm^2"),
            ("kcal_th/mol", "kJ/mol", "J/mol"),
            ("kat/L", "ukat/L", "nkat/L"),
            ("T", "mT", "nT"),
            ("Wb", "mWb", "uWb"),
            ("kG", "G", "mG"),
            ("bbl_oil", "gal_US", "L"),
            ("Btu_IT", "kJ", "J"),
            ("lb_av", "oz_av", "g"),
        ]
    ),
)
def test_hypothesis_metamorphic_transitivity(value: Decimal, triple: tuple[str, str, str]) -> None:
    u1, u2, u3 = triple
    direct = convert_extended_quantity(value, u1, u3).output_value
    mid = convert_extended_quantity(value, u1, u2).output_value
    chained = convert_extended_quantity(mid, u2, u3).output_value
    with unit_decimal_context(50):
        rel_err = abs(chained - direct) / max(abs(direct), Decimal("1e-45"))
    assert rel_err <= Decimal("1e-40")


# ---------------------------------------------------------------------------
# 2. Exact Blocking of All 6 S37 ISO 80000 KoQ Pairs (+ Extended Photometric/Aero)
# ---------------------------------------------------------------------------


@settings(max_examples=90, derandomize=True, deadline=None)
@given(
    value=FINITE_DECIMALS,
    pair=st.sampled_from(ISO80000_KOQ_COLLISION_PAIRS_6),
    swap=st.booleans(),
)
def test_hypothesis_blocks_all_6_s37_iso80000_koq_pairs(
    value: Decimal, pair: tuple[str, str], swap: bool
) -> None:
    src, dst = (pair[1], pair[0]) if swap else pair
    chk = check_extended_unit_compatibility(src, dst)
    assert not chk.compatible
    assert chk.error_code == "ISO80000_KOQ_COLLISION"
    assert chk.reason.startswith("kind_of_quantity_collision:")

    core_chk = check_isq_compatibility(src, dst)
    assert not core_chk.compatible
    assert core_chk.reason.startswith("kind_of_quantity_collision:")

    with pytest.raises(ValueError, match="ISO80000_KOQ_COLLISION"):
        convert_extended_quantity(value, src, dst)


@pytest.mark.parametrize(("src", "dst"), EXTENDED_ISO80000_KOQ_PAIRS)
def test_blocks_all_extended_iso80000_koq_collisions_both_directions(src: str, dst: str) -> None:
    for u1, u2 in ((src, dst), (dst, src)):
        chk = check_extended_unit_compatibility(u1, u2)
        assert not chk.compatible
        assert chk.error_code == "ISO80000_KOQ_COLLISION"
        with pytest.raises(ValueError, match="ISO80000_KOQ_COLLISION"):
            convert_extended_quantity(Decimal("42"), u1, u2)


# ---------------------------------------------------------------------------
# 3. Exact Blocking of Ambiguities (Btu, kcal, bbl, g-force vs gram, Pint bugs, CGS)
# ---------------------------------------------------------------------------

AMBIGUOUS_BLOCKED_CASES: list[tuple[str, str, str]] = [
    ("Btu", "J", "AMBIGUOUS_HOMONYM_BTU"),
    ("BTU", "kJ", "AMBIGUOUS_HOMONYM_BTU"),
    ("btu", "J", "AMBIGUOUS_HOMONYM_BTU"),
    ("J", "Btu", "AMBIGUOUS_HOMONYM_BTU"),
    ("kcal", "J", "AMBIGUOUS_HOMONYM_KCAL"),
    ("Cal", "kJ", "AMBIGUOUS_HOMONYM_KCAL"),
    ("cal", "J", "AMBIGUOUS_HOMONYM_CAL"),
    ("bbl", "L", "AMBIGUOUS_HOMONYM_BBL"),
    ("L", "bbl", "AMBIGUOUS_HOMONYM_BBL"),
    ("g", "g_force", "AMBIGUOUS_G_GRAM_VS_G_FORCE"),
    ("g_force", "g", "AMBIGUOUS_G_GRAM_VS_G_FORCE"),
    ("g", "g_0", "AMBIGUOUS_G_GRAM_VS_G_FORCE"),
    ("g", "g₀", "AMBIGUOUS_G_GRAM_VS_G_FORCE"),
    ("g", "m/s^2", "AMBIGUOUS_G_GRAM_VS_G_FORCE"),
    ("m/s^2", "g", "AMBIGUOUS_G_GRAM_VS_G_FORCE"),
    ("g", "g_limit", "AMBIGUOUS_G_GRAM_VS_G_FORCE"),
    ("g_force", "kg", "AMBIGUOUS_G_GRAM_VS_G_FORCE"),
    ("fL", "L", "AMBIGUOUS_PINT_PREFIX_BUG"),
    ("fc", "lux", "AMBIGUOUS_PINT_PREFIX_BUG"),
    ("units/h", "1/s", "AMBIGUOUS_PINT_PREFIX_BUG"),
    ("R", "J/mol", "AMBIGUOUS_PINT_CONSTANT_SHADOWING"),
    ("AU", "m", "AMBIGUOUS_PINT_CONSTANT_SHADOWING"),
    ("G", "T", "CGS_SI_EM_SYSTEM_MISMATCH"),
    ("mG", "T", "CGS_SI_EM_SYSTEM_MISMATCH"),
    ("mG", "nT", "CGS_SI_EM_SYSTEM_MISMATCH"),
    ("Mx", "Wb", "CGS_SI_EM_SYSTEM_MISMATCH"),
    ("psig", "Pa", "DATUM_DEPENDENT_GAUGE_PRESSURE"),
    ("psia", "psi", "DATUM_DEPENDENT_GAUGE_PRESSURE"),
    ("Gy(RBE)", "J", "CLINICAL_OR_NON_SI_ABSTAIN"),
    ("mg/kg/dose", "kg", "CLINICAL_OR_NON_SI_ABSTAIN"),
    ("photons/m²", "1", "CLINICAL_OR_NON_SI_ABSTAIN"),
    ("IU", "mol", "CLINICAL_OR_NON_SI_ABSTAIN"),
    ("Osm/kg", "mol", "CLINICAL_OR_NON_SI_ABSTAIN"),
    ("mOsm/L", "mol", "CLINICAL_OR_NON_SI_ABSTAIN"),
    ("mEq/h", "mol", "CLINICAL_OR_NON_SI_ABSTAIN"),
    ("M☉", "kg", "CLINICAL_OR_NON_SI_ABSTAIN"),
]


@settings(max_examples=120, derandomize=True, deadline=None)
@given(value=FINITE_DECIMALS, case=st.sampled_from(AMBIGUOUS_BLOCKED_CASES))
def test_hypothesis_blocks_all_ambiguities_and_s37_hazards(
    value: Decimal, case: tuple[str, str, str]
) -> None:
    src, dst, expected_code = case
    chk = check_extended_unit_compatibility(src, dst)
    assert not chk.compatible
    assert chk.error_code == expected_code
    with pytest.raises(ValueError, match=expected_code):
        convert_extended_quantity(value, src, dst)


def test_strict_lb_disambiguation_opt_in_blocks_bare_lb_only() -> None:
    # Default: bare lb uses exact NIST SP 811 avoirdupois (0.45359237 kg)
    default_rec = convert_extended_quantity(Decimal("1"), "lb", "kg")
    assert default_rec.output_value == EXACT_LB_AVDP_KG

    # Strict opt-in blocks bare lb while allowing explicit lb_av and lb_troy
    chk_bare = check_extended_unit_compatibility("lb", "kg", strict_lb_disambiguation=True)
    assert not chk_bare.compatible
    assert chk_bare.error_code == "AMBIGUOUS_HOMONYM_LB"
    with pytest.raises(ValueError, match="AMBIGUOUS_HOMONYM_LB"):
        convert_extended_quantity(Decimal("1"), "lb", "kg", strict_lb_disambiguation=True)

    av = convert_extended_quantity(Decimal("1"), "lb_av", "kg", strict_lb_disambiguation=True)
    troy = convert_extended_quantity(Decimal("1"), "lb_troy", "kg", strict_lb_disambiguation=True)
    assert av.output_value == EXACT_LB_AVDP_KG
    assert troy.output_value == EXACT_LB_TROY_KG


# ---------------------------------------------------------------------------
# 4. Exact NIST SP 811 / B.8 & S37 UnitSafe Quantitative Oracle Checks
# ---------------------------------------------------------------------------


def test_exact_nist_sp811_b8_factors_and_spreads() -> None:
    # Btu_IT vs Btu_th vs Btu_ISO
    assert convert_extended_quantity("1", "Btu_IT", "J").output_value == EXACT_BTU_IT_J
    assert convert_extended_quantity("1", "Btu_th", "J").output_value == EXACT_BTU_TH_J
    assert convert_extended_quantity("1", "Btu_ISO", "J").output_value == EXACT_BTU_ISO_J
    assert EXACT_BTU_TH_J.quantize(Decimal("0.001")) == Decimal("1054.350")

    # kcal_IT vs kcal_th
    kcal_it_j = convert_extended_quantity("1", "kcal_IT", "J").output_value
    kcal_th_j = convert_extended_quantity("1", "kcal_th", "J").output_value
    assert kcal_it_j == EXACT_KCAL_IT_J
    assert kcal_th_j == EXACT_KCAL_TH_J
    assert kcal_it_j == Decimal("4186.8")
    assert kcal_th_j == Decimal("4184")

    # bbl_us_liq (31.5 gal) vs bbl_oil (42 gal, +33.3333%) vs bbl_us_dry
    liq_l = convert_extended_quantity("1", "bbl_us_liq", "L").output_value
    oil_l = convert_extended_quantity("1", "bbl_oil", "L").output_value
    dry_l = convert_extended_quantity("1", "bbl_us_dry", "L").output_value
    assert liq_l == Decimal("119.240471196")
    assert oil_l == Decimal("158.987294928")
    assert dry_l == Decimal("115.627123584")
    assert convert_extended_quantity("1", "bbl_us_liq", "m^3").output_value == EXACT_BBL_US_LIQ_M3
    assert convert_extended_quantity("1", "bbl_oil", "m^3").output_value == EXACT_BBL_OIL_M3
    assert convert_extended_quantity("1", "bbl_us_dry", "m^3").output_value == EXACT_BBL_US_DRY_M3
    rel_bbl_pct = ((oil_l - liq_l) / liq_l * Decimal("100")).quantize(Decimal("0.0001"))
    assert rel_bbl_pct == Decimal("33.3333")

    # lb avoirdupois exact 0.45359237 kg vs lb_troy exact 0.3732417216 kg (-17.7143%)
    assert convert_extended_quantity("1", "lb", "kg").output_value == Decimal("0.45359237")
    assert convert_extended_quantity("1", "lbm", "kg").output_value == Decimal("0.45359237")
    assert convert_extended_quantity("1", "lb_av", "kg").output_value == Decimal("0.45359237")
    assert convert_extended_quantity("1", "lb_troy", "kg").output_value == Decimal("0.3732417216")
    rel_lb_pct = (
        (EXACT_LB_TROY_KG - EXACT_LB_AVDP_KG) / EXACT_LB_AVDP_KG * Decimal("100")
    ).quantize(Decimal("0.0001"))
    assert rel_lb_pct == Decimal("-17.7143")

    # S37 aerospace unparsed resolutions: m H₂O and °F/1000ft
    assert convert_extended_quantity("1", "m H₂O", "Pa").output_value == Decimal("9806.65")
    lapse = convert_extended_quantity("1", "°F/1000ft", "K/km").output_value
    assert lapse.quantize(Decimal("0.000001")) == Decimal("1.822689")


def test_exact_angular_photometric_molar_and_cgs_magnetic_identities() -> None:
    # Angular: 1 deg = 60 arcmin = 3600 arcsec; 1 sr ~= 3282.806350 deg^2
    assert convert_extended_quantity("1", "deg", "arcmin").output_value.quantize(
        Decimal("0.0000000001")
    ) == Decimal("60.0000000000")
    assert convert_extended_quantity("1", "deg", "arcsec").output_value.quantize(
        Decimal("0.0000000001")
    ) == Decimal("3600.0000000000")
    assert convert_extended_quantity("1", "sr", "deg²").output_value.quantize(
        Decimal("0.000001")
    ) == Decimal("3282.806350")
    assert convert_extended_quantity("1", "rad", "µrad").output_value == Decimal("1000000")

    # Photometric: 1 lux == 1 lm/m^2, 1 lm == 1000 mlm, foot_candle & foot_lambert
    assert convert_extended_quantity("250", "lux", "lm/m²").output_value == Decimal("250")
    assert convert_extended_quantity("1", "lm", "mlm").output_value == Decimal("1000")
    assert convert_extended_quantity("1", "foot_candle", "lux").output_value.quantize(
        Decimal("0.000001")
    ) == Decimal("10.763910")
    assert convert_extended_quantity("1", "foot_lambert", "cd/m²").output_value.quantize(
        Decimal("0.000001")
    ) == Decimal("3.426259")

    # Molar & catalytic
    assert convert_extended_quantity("1", "kJ/mol", "J/mol").output_value == Decimal("1000")
    assert convert_extended_quantity("1", "kcal_th/mol", "kJ/mol").output_value == Decimal("4.184")
    assert convert_extended_quantity("1", "µkat/L", "nkat/L").output_value == Decimal("1000")

    # Magnetic: SI intra-family, CGS intra-family, and explicit NIST SP 811 correspondence
    assert convert_extended_quantity("1", "G", "mG").output_value == Decimal("1000")
    assert convert_extended_quantity("1", "kMx", "Mx").output_value == Decimal("1000")
    assert convert_extended_quantity("1", "T", "uT").output_value == Decimal("1000000")

    # Explicit CGS <-> SI correspondence requires explicit opt-in flag
    with pytest.raises(ValueError, match="CGS_SI_EM_SYSTEM_MISMATCH"):
        convert_cgs_magnetic_correspondence("1", "G", "T")

    g_to_t = convert_cgs_magnetic_correspondence(
        "1", "G", "T", acknowledge_cgs_si_correspondence=True
    )
    assert g_to_t.output_value == Decimal("0.0001")
    assert g_to_t.correspondence_not_equality is True

    mg_to_nt = convert_cgs_magnetic_correspondence(
        "1", "mG", "nT", acknowledge_cgs_si_correspondence=True
    )
    assert mg_to_nt.output_value == Decimal("100")

    mx_to_wb = convert_cgs_magnetic_correspondence(
        "1", "Mx", "Wb", acknowledge_cgs_si_correspondence=True
    )
    assert mx_to_wb.output_value == Decimal("1e-8")


@settings(max_examples=60, derandomize=True, deadline=None)
@given(
    value=FINITE_DECIMALS,
    pair=st.sampled_from([("G", "T"), ("mG", "nT"), ("mG", "uT"), ("Mx", "Wb"), ("Mx", "nWb")]),
)
def test_hypothesis_cgs_si_correspondence_roundtrip(value: Decimal, pair: tuple[str, str]) -> None:
    cgs_u, si_u = pair
    fwd = convert_cgs_magnetic_correspondence(
        value, cgs_u, si_u, acknowledge_cgs_si_correspondence=True
    )
    rev = convert_cgs_magnetic_correspondence(
        fwd.output_value, si_u, cgs_u, acknowledge_cgs_si_correspondence=True
    )
    assert fwd.correspondence_not_equality is True
    assert rev.correspondence_not_equality is True
    assert abs(rev.output_value - value) <= Decimal("1e-30")


# ---------------------------------------------------------------------------
# 5. Strict Zero-Float / Zero-Bool / Zero-NaN / Zero-Inf Input Guard
# ---------------------------------------------------------------------------


@settings(max_examples=100, derandomize=True, deadline=None)
@given(bad_float=st.floats(allow_nan=True, allow_infinity=True))
def test_hypothesis_rejects_all_python_floats(bad_float: float) -> None:
    with pytest.raises(TypeError, match="float"):
        strict_decimal(bad_float)
    with pytest.raises(TypeError, match="float"):
        convert_extended_quantity(bad_float, "m", "mm")  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="float"):
        verify_roundtrip_reversibility(bad_float, "deg", "rad")  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("bad_val", "exc_type"),
    [
        (True, TypeError),
        (False, TypeError),
        (None, TypeError),
        (Decimal("NaN"), ValueError),
        (Decimal("sNaN"), ValueError),
        (Decimal("Infinity"), ValueError),
        (Decimal("-Infinity"), ValueError),
        ("NaN", ValueError),
        ("sNaN", ValueError),
        ("Infinity", ValueError),
        ("-Inf", ValueError),
        ("not-a-number", ValueError),
    ],
)
def test_rejects_bool_none_nan_snan_inf_and_invalid_strings(
    bad_val: object, exc_type: type[Exception]
) -> None:
    with pytest.raises(exc_type):
        strict_decimal(bad_val)
    with pytest.raises(exc_type):
        convert_extended_quantity(bad_val, "lb_av", "kg")  # type: ignore[arg-type]


def test_rejects_invalid_unit_tokens() -> None:
    with pytest.raises(TypeError):
        normalize_unit_token(123)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        normalize_unit_token("   ")
    chk = check_extended_unit_compatibility("unknown_xyz", "m")
    assert not chk.compatible
    assert chk.error_code == "UNKNOWN_UNIT"


# ---------------------------------------------------------------------------
# 6. Static Integrity, Powered Meta-Audit, JCS Zero-Float & Verbatim Notice
# ---------------------------------------------------------------------------


def test_static_zero_float_zero_sut_imports_and_zero_network_in_source() -> None:
    src_path = Path(inspect.getfile(mod))
    source_text = src_path.read_text(encoding="utf-8")
    tree = ast.parse(source_text, filename=str(src_path))

    forbidden_prefixes = (
        "evidence_layer",
        "evidence_calc",
        "evidence_eval",
        "evidence_kernel",
        "evidence_coverage",
        "evidence_domain",
        "evidence_ingest",
        "evidence_api",
    )
    forbidden_network = {"urllib", "http", "socket", "requests", "httpx", "aiohttp"}

    for node in ast.walk(tree):
        if isinstance(node, ast.Constant):
            assert not isinstance(node.value, float), f"float literal at line {node.lineno}"
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                assert node.func.id != "float", f"float() call at line {node.lineno}"
        elif isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                assert root not in forbidden_prefixes
                assert root not in forbidden_network
        elif isinstance(node, ast.ImportFrom):
            root = (node.module or "").split(".")[0]
            assert root not in forbidden_prefixes
            assert root not in forbidden_network

    findings = audit_runner_source_code(source_text, src_path.name)
    assert [f for f in findings if f.severity == "CRITICAL"] == []


def test_full_b5_units_suite_meta_audit_and_jcs_serialization() -> None:
    expected_notice = "This tool assists a human reviewer. It does not determine compliance."
    assert expected_notice == COMPLIANCE_NOTICE
    assert len(S37_NIST_B8_DISAGREEMENT_CATALOG) == 4
    assert len(BLOCKED_UNIT_TOKENS) >= 24

    report = run_b5_units_nist_fuzzer_suite(per_category=35)
    assert report.compliance_notice == COMPLIANCE_NOTICE
    assert report.audit_passed is True
    assert report.audit_critical_count == 0
    assert report.audit_high_count == 0
    assert report.all_oracles_consistent is True
    assert report.s37_koq_pairs_blocked == 6
    assert report.s37_koq_pairs_total == 6
    assert report.extended_koq_pairs_blocked == report.extended_koq_pairs_total
    assert report.category_count == 6
    assert report.total_powered_cases == 210
    assert report.clean_control_cases == 105

    # Verify RFC-8785 JCS zero-float JSON serialization on report and dataset
    rep_dict = report.to_dict()
    raw_bytes = canonical_jcs_bytes(rep_dict)
    parsed = json.loads(raw_bytes.decode("utf-8"))
    assert parsed["compliance_notice"] == COMPLIANCE_NOTICE

    dataset = generate_b5_units_dataset(per_category=35)
    assert len(dataset) == 210
    canonical_jcs_bytes(dataset)
