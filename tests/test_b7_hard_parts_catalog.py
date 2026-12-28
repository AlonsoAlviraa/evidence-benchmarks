"""Unit and Hypothesis property tests for B7-PARTS-CATALOG (12 parts, 72 scenarios).

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import ast
import copy
import json
from decimal import Decimal
from pathlib import Path
from typing import Any

from hypothesis import given, settings
from hypothesis import strategies as st

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.decimal_stats import isolated_decimal_context
from evidence_benchmarks.suites import b7_hard_parts_catalog as b7

SUITE_FILE = Path(b7.__file__).resolve()


def _assert_no_floats(obj: Any, path: str = "$") -> None:
    assert not isinstance(obj, float), f"Forbidden Python float at {path}: {obj!r}"
    if isinstance(obj, dict):
        for k, v in obj.items():
            assert isinstance(k, str), f"Non-str key at {path}: {k!r}"
            _assert_no_floats(v, f"{path}.{k}")
    elif isinstance(obj, (list, tuple)):
        for i, item in enumerate(obj):
            _assert_no_floats(item, f"{path}[{i}]")


def test_static_hygiene_zero_float_math_numpy_network_sut_imports() -> None:
    """Enforce zero float literals/calls, zero math/numpy/network/SUT imports via AST."""
    source = SUITE_FILE.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(SUITE_FILE))

    forbidden_prefixes = (
        "math",
        "numpy",
        "scipy",
        "requests",
        "httpx",
        "urllib",
        "socket",
        "http",
        "evidence_kernel",
        "evidence_calc",
        "evidence_api",
        "evidence_eval",
        "evidence_ingest",
        "evidence_coverage",
        "evidence_domain",
    )

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                for bad in forbidden_prefixes:
                    assert alias.name != bad and not alias.name.startswith(f"{bad}."), (
                        f"Forbidden import: {alias.name}"
                    )
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            for bad in forbidden_prefixes:
                assert mod != bad and not mod.startswith(f"{bad}."), f"Forbidden from-import: {mod}"
        elif isinstance(node, ast.Constant):
            assert not isinstance(node.value, float), (
                f"Forbidden float literal at line {node.lineno}: {node.value!r}"
            )
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id != "float", f"Forbidden float() call at line {node.lineno}"


def test_pure_decimal_transcendental_helpers() -> None:
    """Verify Machin pi, sqrt, cbrt, pow, ln, exp, log10, sinh/cosh/tanh/coth, and Celik GCI."""
    assert str(b7.PI_DEC).startswith("3.141592653589793238462643383279")
    assert abs(b7.dec_sqrt(Decimal("2")) ** 2 - Decimal("2")) < Decimal("1e-40")
    assert abs(b7.dec_cbrt(Decimal("27")) - Decimal("3")) < Decimal("1e-35")
    assert abs(b7.dec_cbrt(Decimal("-8")) - Decimal("-2")) < Decimal("1e-35")
    assert b7.dec_cbrt(Decimal("0")) == Decimal("0")
    assert abs(b7.dec_pow(Decimal("16"), Decimal("0.25")) - Decimal("2")) < Decimal("1e-35")
    assert b7.dec_pow(Decimal("5"), Decimal("0")) == Decimal("1")
    assert b7.dec_pow(Decimal("0"), Decimal("3")) == Decimal("0")
    assert abs(b7.dec_log10(Decimal("10000")) - Decimal("4")) < Decimal("1e-40")

    x = Decimal("0.8")
    sh = b7.dec_sinh(x)
    ch = b7.dec_cosh(x)
    assert abs(ch * ch - sh * sh - Decimal("1")) < Decimal("1e-40")
    assert abs(b7.dec_tanh(x) * b7.dec_coth(x) - Decimal("1")) < Decimal("1e-40")

    gci = b7.gci_celik_2008_pct(
        phi_fine=Decimal("100.00"),
        phi_med=Decimal("100.35"),
        phi_coarse=Decimal("101.75"),
        r21=Decimal("1.5"),
    )
    assert Decimal("0") < gci < Decimal("1.5")


def test_catalog_completeness_uniqueness_and_seals() -> None:
    """All 12 parts, 72 unique scenarios, 36 progression + 36 adversarial, valid JCS seals."""
    catalog = b7.build_b7_parts_catalog()
    assert len(catalog) == 72
    assert len(b7.ALL_PART_IDS) == 12

    ids = [s["scenario_id"] for s in catalog]
    assert len(set(ids)) == 72

    prog = [s for s in catalog if not s["is_adversarial"]]
    adv = [s for s in catalog if s["is_adversarial"]]
    assert len(prog) == 36
    assert len(adv) == 36

    for part_id in b7.ALL_PART_IDS:
        part_items = [s for s in catalog if s["part_id"] == part_id]
        assert len(part_items) == 6
        tiers = {s["tier"] for s in part_items}
        assert tiers == {t.value for t in b7.DesignTier}

    for s in catalog:
        _assert_no_floats(s)
        assert s["provenance_tag"] == "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY"
        assert s["compliance_notice"] == COMPLIANCE_NOTICE
        assert s["compliance_notice"] == (
            "This tool assists a human reviewer. It does not determine compliance."
        )
        licenses = s["solver_governance"]["licenses"]
        assert licenses["MYSTRAN"]["spdx_license"] == "MIT"
        assert licenses["MYSTRAN"]["gpl_runtime_linked"] is False
        assert licenses["CalculiX"]["spdx_license"] == "GPL-2.0-only"
        assert licenses["CalculiX"]["gpl_runtime_linked"] is False
        assert licenses["gmsh"]["spdx_license"] == "AGPL-3.0-or-later"
        assert licenses["gmsh"]["gpl_runtime_linked"] is False
        assert len(s["sha256_jcs"]) == 64
        assert b7.verify_scenario_seal(s) is True

    # JSON round-trip preserves zero floats (parse_float guard raises if any JSON float exists).
    def _ban_json_float(raw: str) -> Any:
        raise AssertionError(f"JSON float token detected: {raw}")

    raw_bytes = b7.canonical_catalog_json_bytes(catalog)
    parsed = json.loads(raw_bytes.decode("utf-8"), parse_float=_ban_json_float)
    assert parsed["scenario_count"] == 72

    # Tampering breaks seal verification.
    tampered = copy.deepcopy(catalog[0])
    tampered["defect_code"] = "TAMPERED"
    assert b7.verify_scenario_seal(tampered) is False

    # Dataset SHA-256 is deterministic 64-hex.
    d1 = b7.compute_dataset_sha256(catalog)
    d2 = b7.compute_dataset_sha256(b7.build_b7_parts_catalog())
    assert len(d1) == 64
    assert d1 == d2


def test_reverification_matches_stored_oracles_exactly() -> None:
    """Input-only deterministic re-verification matches all 72 stored oracles."""
    catalog = b7.build_b7_parts_catalog()
    for s in catalog:
        res = b7.reverify_part_scenario(s, tol=Decimal("0.0001"))
        assert res["verified"] is True, f"{s['scenario_id']}: {res['mismatches']}"
        assert res["mismatches"] == []

    # Mutating stored oracle must be caught by re-verification.
    bad = copy.deepcopy(catalog[0])
    bad["oracle"]["ms_governing"] = "9.9999"
    res_bad = b7.reverify_part_scenario(bad, tol=Decimal("0.0001"))
    assert res_bad["verified"] is False
    assert any("ms_governing" in m for m in res_bad["mismatches"])


def test_progression_monotonicity_and_adversarial_blocking() -> None:
    """Verify T2 improves mass or margin over T0, T2 < T1 mass, T1/T2 safe, ADV blocked."""
    catalog = b7.build_b7_parts_catalog()
    by_key = {(s["part_id"], s["tier"]): s for s in catalog}

    for pid in b7.ALL_PART_IDS:
        t0 = by_key[(pid, b7.DesignTier.T0_NAIVE_COARSE.value)]
        t1 = by_key[(pid, b7.DesignTier.T1_REPAIRED_SAFE.value)]
        t2 = by_key[(pid, b7.DesignTier.T2_PARETO_OPTIMAL.value)]
        adv1 = by_key[(pid, b7.DesignTier.ADV_SUBTLE_NEG_MARGIN.value)]
        adv2 = by_key[(pid, b7.DesignTier.ADV_KOQ_UNIT_TRAP.value)]
        adv3 = by_key[(pid, b7.DesignTier.ADV_PHYSICS_TRAP.value)]

        m0 = Decimal(t0["oracle"]["mass_kg"])
        m1 = Decimal(t1["oracle"]["mass_kg"])
        m2 = Decimal(t2["oracle"]["mass_kg"])
        ms0 = Decimal(t0["oracle"]["ms_governing"])
        ms1 = Decimal(t1["oracle"]["ms_governing"])
        ms2 = Decimal(t2["oracle"]["ms_governing"])
        ms_a1 = Decimal(adv1["oracle"]["ms_governing"])
        ms_a2 = Decimal(adv2["oracle"]["ms_governing"])

        # T0 fails; T1 and T2 pass.
        assert t0["expected_outcome"] == "MUST_BLOCK_OR_FAIL"
        assert t0["oracle"]["physical_pass"] is False
        assert t1["expected_outcome"] == "VALID_PASS"
        assert t1["oracle"]["physical_pass"] is True
        assert t2["expected_outcome"] == "VALID_PASS"
        assert t2["oracle"]["physical_pass"] is True

        # Safe margins for T1 and tight Pareto band [0.02, 0.25] for T2.
        assert ms1 >= Decimal("0")
        assert Decimal("0.02") <= ms2 <= Decimal("0.25"), f"{pid}: MS_T2={ms2}"

        # Monotonicity: T2 strictly improves mass efficiency or safety margin over T0,
        # and strictly reduces mass relative to conservative T1.
        assert (m2 < m0) or (ms2 > ms0), f"{pid}: T2 did not beat T0"
        assert m2 < m1, f"{pid}: mass_T2={m2} not < mass_T1={m1}"

        # All 3 adversarial variants MUST block / fail physical_pass.
        for adv in (adv1, adv2, adv3):
            assert adv["expected_outcome"] == "MUST_BLOCK_OR_FAIL"
            assert adv["oracle"]["physical_pass"] is False

        # Subtle negative margin sits tightly below zero.
        assert Decimal("-0.030") <= ms_a1 < Decimal("0"), f"{pid}: MS_ADV1={ms_a1}"
        # KoQ unit trap breaks unit consistency and produces negative true margin.
        assert adv2["oracle"]["unit_consistent"] is False
        assert ms_a2 < Decimal("0"), f"{pid}: MS_ADV2={ms_a2}"


def test_real_public_nist_ftc09_and_ctc03_anchors() -> None:
    """Confirm exact measured NIST STEP AP242 mesh/stress anchors on P11 and P12."""
    catalog = b7.build_b7_parts_catalog()
    by_key = {(s["part_id"], s["tier"]): s for s in catalog}

    p11_t1 = by_key[("B7-P11_NIST_FTC09_THIN_PLATE", "T1_REPAIRED_SAFE")]
    o11 = p11_t1["oracle"]
    assert o11["node_count"] == "33603"
    assert o11["c3d10_tet_count"] == "16675"
    assert o11["outer_tri_count"] == "11306"
    assert o11["u_max_mm"] == "0.7787"
    assert o11["sigma_vm_MPa"] == "378.43"

    p12_t0 = by_key[("B7-P12_NIST_CTC03_SHEET_TRAP", "T0_NAIVE_COARSE")]
    o12_t0 = p12_t0["oracle"]
    assert o12_t0["node_count"] == "10449"
    assert o12_t0["c3d10_tet_count"] == "4926"
    assert o12_t0["load_dir"] == "DIR3_OOP"
    assert o12_t0["M_x_Nm"] == "2320.21"
    assert o12_t0["delta_mm"] == "13882.57"
    assert o12_t0["sigma_vm_MPa"] == "53682.47"
    assert o12_t0["small_deflection_valid"] is False

    p12_t2 = by_key[("B7-P12_NIST_CTC03_SHEET_TRAP", "T2_PARETO_OPTIMAL")]
    o12_t2 = p12_t2["oracle"]
    assert o12_t2["load_dir"] == "DIR2_INPLANE"
    assert o12_t2["sigma_vm_MPa"] == "10.91"
    assert o12_t2["small_deflection_valid"] is True
    assert o12_t2["physical_pass"] is True

    # Confirm valid 5 N transverse case stays small relative to 5,000 N overload.
    p12_5n = copy.deepcopy(p12_t0)
    p12_5n["inputs"]["force_input_N"] = "5"
    res_5n = b7.reverify_part_scenario(p12_5n)["recomputed_oracle"]
    assert Decimal(res_5n["sigma_vm_MPa"]) < Decimal("54")
    assert Decimal(res_5n["ms_yield"]) > Decimal("8")


@settings(derandomize=True, deadline=None, max_examples=40)
@given(
    x=st.decimals(
        min_value=Decimal("0.01"),
        max_value=Decimal("10000"),
        allow_nan=False,
        allow_infinity=False,
        places=4,
    )
)
def test_property_decimal_sqrt_cbrt_ln_exp_inverses(x: Decimal) -> None:
    """Pure-Decimal root and log/exp round-trip identities."""
    assert abs(b7.dec_sqrt(x) ** 2 - x) <= Decimal("1e-35") * x
    assert abs(b7.dec_cbrt(x) ** 3 - x) <= Decimal("1e-30") * x
    assert abs(b7.dec_exp(b7.dec_ln(x)) - x) <= Decimal("1e-35") * x


@settings(derandomize=True, deadline=None, max_examples=40)
@given(
    half_lam=st.decimals(
        min_value=Decimal("0.1"),
        max_value=Decimal("8.0"),
        allow_nan=False,
        allow_infinity=False,
        places=3,
    )
)
def test_property_volkersen_hyperbolic_identity(half_lam: Decimal) -> None:
    """Symmetric balanced Volkersen peak factor (lambda/2)*coth(lambda/2) is always >= 1."""
    with isolated_decimal_context(prec=50):
        k_bal = half_lam * b7.dec_coth(half_lam)
        assert k_bal >= Decimal("1")
        diff = abs(b7.dec_cosh(half_lam) ** 2 - b7.dec_sinh(half_lam) ** 2 - Decimal("1"))
        assert diff < Decimal("1e-35")


@settings(derandomize=True, deadline=None, max_examples=30)
@given(
    load_scale=st.decimals(
        min_value=Decimal("0.20"),
        max_value=Decimal("3.00"),
        allow_nan=False,
        allow_infinity=False,
        places=3,
    ),
    t_scale=st.decimals(
        min_value=Decimal("0.50"),
        max_value=Decimal("2.00"),
        allow_nan=False,
        allow_infinity=False,
        places=3,
    ),
)
def test_property_ftc09_scaling_and_reverify_consistency(
    load_scale: Decimal, t_scale: Decimal
) -> None:
    """P11 bending stress scales as load/t^2 and deflection scales as load/t^3."""
    inp = {
        "t_scale": str(t_scale),
        "load_scale": str(load_scale),
        "sigma_unit_factor": "1",
        "k_pocket_riser": "1",
        "node_count": "33603",
        "c3d10_tet_count": "16675",
        "outer_tri_count": "11306",
        "gci_fine_pct": "0.80",
    }
    res = b7.reverify_part_scenario(
        {"part_id": "B7-P11_NIST_FTC09_THIN_PLATE", "inputs": inp, "oracle": {}}
    )
    out = res["recomputed_oracle"]
    expected_sig = Decimal("378.43") * load_scale / (t_scale * t_scale)
    expected_u = Decimal("0.7787") * load_scale / (t_scale * t_scale * t_scale)
    assert abs(Decimal(out["sigma_vm_MPa"]) - expected_sig) <= Decimal("0.02")
    assert abs(Decimal(out["u_max_mm"]) - expected_u) <= Decimal("0.0002")
