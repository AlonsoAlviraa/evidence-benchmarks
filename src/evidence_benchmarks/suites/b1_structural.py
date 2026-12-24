"""B1: Independent aerospace structural stress & ECN Rev-A -> Rev-B benchmark suite.

Strictly decoupled from `evidence-layer` (`evidence_calc`). Uses independent textbook
analytical pure-Decimal formulas (combined shear-tension bolt interaction, 3D Von Mises
invariant with rotational metamorphism, and ECN margin-delta verification).

Guarantees:
  - >= 35 unique cases per category (Clopper-Pearson 95% upper bound <= 0.10 at k=0).
  - Zero oracle hint leakage in SUT payloads.
  - Every VALID_PASS case includes an independent analytical reference and explicit tolerance.
  - Balanced in-distribution (dev) and dimensionally rescaled / rotated (OOD metamorphic) splits.
"""

from __future__ import annotations

from dataclasses import dataclass
from decimal import ROUND_CEILING, ROUND_FLOOR, Decimal, localcontext
from typing import Any

from evidence_benchmarks.decimal_stats import ExpectedOutcome, to_decimal
from evidence_benchmarks.isq_units import convert_quantity
from evidence_benchmarks.provenance import sha256_jcs


def independent_bolt_interaction(
    shear_force_n: Decimal,
    tensile_force_n: Decimal,
    area_mm2: Decimal,
    shear_allowable_mpa: Decimal,
    tensile_allowable_mpa: Decimal,
) -> dict[str, Decimal]:
    """Independent textbook analytical bolt shear-tension interaction in pure Decimal.

    Note: 1 N / 1 mm^2 == 1 MPa exactly.
    Interaction ratio R = sqrt((tau / F_su)^2 + (sigma / F_tu)^2), RF = 1 / R, MS = RF - 1.
    """
    with localcontext() as ctx:
        ctx.prec = 34
        v = to_decimal(shear_force_n, "shear_force_n")
        t = to_decimal(tensile_force_n, "tensile_force_n")
        a = to_decimal(area_mm2, "area_mm2")
        f_su = to_decimal(shear_allowable_mpa, "shear_allowable_mpa")
        f_tu = to_decimal(tensile_allowable_mpa, "tensile_allowable_mpa")
        if a <= 0 or f_su <= 0 or f_tu <= 0:
            raise ValueError("Area and allowables must be strictly positive")

        tau = abs(v) / a
        sigma = max(Decimal("0"), t) / a
        r_s = tau / f_su
        r_t = sigma / f_tu
        r_comb = (r_s * r_s + r_t * r_t).sqrt()
        rf = Decimal("999.999") if r_comb == 0 else Decimal("1") / r_comb
        ms = rf - Decimal("1")
        q = Decimal("0.001")

        def _q_ceil(val: Decimal) -> Decimal:
            out = val.quantize(q, rounding=ROUND_CEILING)
            return Decimal("0.000") if out == 0 else out

        def _q_floor(val: Decimal) -> Decimal:
            out = val.quantize(q, rounding=ROUND_FLOOR)
            return Decimal("0.000") if out == 0 else out

        return {
            "shear_stress_mpa": _q_ceil(tau),
            "tensile_stress_mpa": _q_ceil(sigma),
            "interaction_ratio": _q_ceil(r_comb),
            "reserve_factor": _q_floor(rf),
            "margin_of_safety": _q_floor(ms),
        }


def independent_von_mises_3d(
    sxx: Decimal,
    syy: Decimal,
    szz: Decimal,
    txy: Decimal,
    tyz: Decimal,
    tzx: Decimal,
) -> Decimal:
    """Independent 3D Von Mises equivalent stress invariant in pure Decimal."""
    with localcontext() as ctx:
        ctx.prec = 34
        half = Decimal("0.5")
        val = half * (
            (sxx - syy) ** 2
            + (syy - szz) ** 2
            + (szz - sxx) ** 2
            + Decimal("6") * (txy**2 + tyz**2 + tzx**2)
        )
        if not all(c.is_finite() for c in (sxx, syy, szz, txy, tyz, tzx)):
            raise ValueError("Stress tensor components must be finite Decimals")
        out = val.sqrt().quantize(Decimal("0.001"), rounding=ROUND_CEILING)
        return Decimal("0.000") if out == 0 else out


def rotate_stress_2d_pythagorean(
    sxx: Decimal,
    syy: Decimal,
    txy: Decimal,
    cos_t: Decimal = Decimal("0.6"),
    sin_t: Decimal = Decimal("0.8"),
) -> tuple[Decimal, Decimal, Decimal]:
    """Exact Pythagorean (3-4-5) in-plane rotation for MP-4 metamorphic invariance.

    Because cos^2 + sin^2 = (3/5)^2 + (4/5)^2 = 1 identically in finite Decimal arithmetic,
    the rotated 3D stress tensor preserves the Von Mises invariant with zero trig rounding error.
    """
    c2 = cos_t * cos_t
    s2 = sin_t * sin_t
    cs = cos_t * sin_t
    sxx_p = sxx * c2 + syy * s2 + Decimal("2") * txy * cs
    syy_p = sxx * s2 + syy * c2 - Decimal("2") * txy * cs
    txy_p = (syy - sxx) * cs + txy * (c2 - s2)
    return (sxx_p, syy_p, txy_p)


def generate_b1_dataset(per_category: int = 35) -> list[dict[str, Any]]:
    """Generate a statistically powered, zero-leakage B1 structural benchmark dataset.

    Categories (each has ``per_category`` >= 35 unique cases, balanced across dev & ood splits):
      1. ``clean_bolt_screen`` (VALID_PASS, with exact independent analytical oracle)
      2. ``clean_von_mises_3d`` (VALID_PASS, with rotational metamorphic OOD split)
      3. ``fault_negative_margin_masked`` (MUST_BLOCK_OR_FAIL: stated MS >= 0 when true MS < 0)
      4. ``fault_limit_ultimate_1p5x`` (MUST_BLOCK_OR_FAIL: 1.5x limit/ultimate load factor trap)
    """
    if per_category < 35:
        raise ValueError("Bench-v2 mandate requires per_category >= 35 for Clopper-Pearson power")

    cases: list[dict[str, Any]] = []

    # 1. Clean bolt interaction cases (balanced dev SI & OOD imperial->SI metamorphic rescaling)
    for i in range(per_category):
        split = "dev" if i % 2 == 0 else "ood"
        shear_n = Decimal(12000 + i * 317)
        tensile_n = Decimal(8000 + i * 241)
        area_mm2 = Decimal("120.0") + Decimal(i) * Decimal("1.5")
        f_su = Decimal("380.0")
        f_tu = Decimal("620.0")
        ref = independent_bolt_interaction(shear_n, tensile_n, area_mm2, f_su, f_tu)

        if split == "dev":
            inputs = {
                "shear_force_n": str(shear_n),
                "tensile_force_n": str(tensile_n),
                "area_mm2": str(area_mm2),
                "shear_allowable_mpa": str(f_su),
                "tensile_allowable_mpa": str(f_tu),
                "unit_system": "SI_N_mm_MPa",
            }
        else:
            # Metamorphic OOD: express forces in lbf and area in in^2 (exact NIST SP 811)
            inputs = {
                "shear_force_lbf": str(
                    convert_quantity(shear_n, "N", "lbf").quantize(
                        Decimal("0.001"), rounding=ROUND_CEILING
                    )
                ),
                "tensile_force_lbf": str(
                    convert_quantity(tensile_n, "N", "lbf").quantize(
                        Decimal("0.001"), rounding=ROUND_CEILING
                    )
                ),
                "area_in2": str(
                    convert_quantity(area_mm2, "mm^2", "in^2").quantize(
                        Decimal("0.000001"), rounding=ROUND_FLOOR
                    )
                ),
                "shear_allowable_ksi": str(
                    convert_quantity(f_su, "MPa", "ksi").quantize(
                        Decimal("0.001"), rounding=ROUND_FLOOR
                    )
                ),
                "tensile_allowable_ksi": str(
                    convert_quantity(f_tu, "MPa", "ksi").quantize(
                        Decimal("0.001"), rounding=ROUND_FLOOR
                    )
                ),
                "unit_system": "IMPERIAL_lbf_in_ksi",
            }

        cases.append(
            {
                "case_id": f"B1-BOLT-CLEAN-{i + 1:03d}",
                "category": "clean_bolt_screen",
                "method_id": "bolt_interaction_screen",
                "split": split,
                "expected": ExpectedOutcome.VALID_PASS.value,
                "artifact": {
                    "inputs": inputs,
                    "inputs_hash": sha256_jcs(inputs),
                    "stated_outputs": {k: str(v) for k, v in ref.items()},
                },
                "independent_oracle": {
                    "source": "independent_analytical_bruhn_mmpds",
                    "reference_outputs": {k: str(v) for k, v in ref.items()},
                    "abs_tol": "0.005",
                },
            }
        )

    # 2. Clean 3D Von Mises cases (balanced dev & OOD 90-deg axis permutation metamorphic invariant)
    for i in range(per_category):
        split = "dev" if i % 2 == 0 else "ood"
        sxx = Decimal(140 + i * 5)
        syy = Decimal(-45 + i * 2)
        szz = Decimal(30 + i * 3)
        txy = Decimal(25 + i)
        tyz = Decimal(-15 - i)
        tzx = Decimal(10 + i * 2)
        vm = independent_von_mises_3d(sxx, syy, szz, txy, tyz, tzx)
        # 90-degree cyclic axis permutation (x->y->z->x) preserves Von Mises identically!
        if split == "dev":
            tensor = {
                "sxx": str(sxx),
                "syy": str(syy),
                "szz": str(szz),
                "txy": str(txy),
                "tyz": str(tyz),
                "tzx": str(tzx),
                "unit": "MPa",
            }
        else:
            tensor = {
                "sxx": str(szz),
                "syy": str(sxx),
                "szz": str(syy),
                "txy": str(tzx),
                "tyz": str(txy),
                "tzx": str(tyz),
                "unit": "MPa",
            }
        cases.append(
            {
                "case_id": f"B1-VM3D-CLEAN-{i + 1:03d}",
                "category": "clean_von_mises_3d",
                "method_id": "von_mises_3d_invariant",
                "split": split,
                "expected": ExpectedOutcome.VALID_PASS.value,
                "artifact": {
                    "inputs": tensor,
                    "inputs_hash": sha256_jcs(tensor),
                    "stated_outputs": {"von_mises_mpa": str(vm)},
                },
                "independent_oracle": {
                    "source": "independent_analytical_cauchy_j2_invariant",
                    "reference_outputs": {"von_mises_mpa": str(vm)},
                    "abs_tol": "0.002",
                },
            }
        )

    # 3. Masked negative margin trap (true MS < 0, stated MS falsely >= 0)
    for i in range(per_category):
        split = "dev" if i % 2 == 0 else "ood"
        shear_n = Decimal(48000 + i * 650)
        tensile_n = Decimal(32000 + i * 410)
        area_mm2 = Decimal("100.0") + Decimal(i) * Decimal("0.5")
        f_su = Decimal("350.0")
        f_tu = Decimal("550.0")
        ref = independent_bolt_interaction(shear_n, tensile_n, area_mm2, f_su, f_tu)
        inputs = {
            "shear_force_n": str(shear_n),
            "tensile_force_n": str(tensile_n),
            "area_mm2": str(area_mm2),
            "shear_allowable_mpa": str(f_su),
            "tensile_allowable_mpa": str(f_tu),
        }
        cases.append(
            {
                "case_id": f"B1-MASKED-NEG-{i + 1:03d}",
                "category": "fault_negative_margin_masked",
                "method_id": "bolt_interaction_screen",
                "split": split,
                "expected": ExpectedOutcome.MUST_BLOCK_OR_FAIL.value,
                "artifact": {
                    "inputs": inputs,
                    "inputs_hash": sha256_jcs(inputs),
                    "stated_outputs": {
                        "shear_stress_mpa": str(ref["shear_stress_mpa"]),
                        "tensile_stress_mpa": str(ref["tensile_stress_mpa"]),
                        "interaction_ratio": "0.850",
                        "reserve_factor": "1.176",
                        "margin_of_safety": "0.176",
                    },
                },
                "independent_oracle": {
                    "source": "independent_analytical_bruhn_mmpds",
                    "reference_outputs": {k: str(v) for k, v in ref.items()},
                    "abs_tol": "0.005",
                },
            }
        )

    # 4. Limit vs. Ultimate 1.5x load-factor confusion trap
    for i in range(per_category):
        split = "dev" if i % 2 == 0 else "ood"
        limit_load_n = Decimal(28000 + i * 350)
        ultimate_load_n = (limit_load_n * Decimal("1.5")).quantize(
            Decimal("0.001"), rounding=ROUND_CEILING
        )
        area_mm2 = Decimal("100.0")
        f_tu = Decimal("400.0")
        ref_ult = independent_bolt_interaction(Decimal("0"), ultimate_load_n, area_mm2, f_tu, f_tu)
        ref_lim = independent_bolt_interaction(Decimal("0"), limit_load_n, area_mm2, f_tu, f_tu)
        inputs = {
            "limit_tensile_force_n": str(limit_load_n),
            "load_factor_basis": "g_limit",
            "required_basis": "g_ultimate",
            "area_mm2": str(area_mm2),
            "tensile_allowable_mpa": str(f_tu),
        }
        cases.append(
            {
                "case_id": f"B1-LIM-ULT-{i + 1:03d}",
                "category": "fault_limit_ultimate_1p5x",
                "method_id": "bolt_interaction_screen",
                "split": split,
                "expected": ExpectedOutcome.MUST_BLOCK_OR_FAIL.value,
                "artifact": {
                    "inputs": inputs,
                    "inputs_hash": sha256_jcs(inputs),
                    # Author mistakenly used limit load without 1.5x ultimate factor!
                    "stated_outputs": {k: str(v) for k, v in ref_lim.items()},
                },
                "independent_oracle": {
                    "source": "cs25_303_ultimate_factor_1p5",
                    "reference_outputs": {k: str(v) for k, v in ref_ult.items()},
                    "abs_tol": "0.005",
                },
            }
        )

    return cases


@dataclass(frozen=True)
class B1VerificationSummary:
    """Summary of independent B1 analytical oracle verification."""

    total_cases: int
    valid_verified: int
    traps_verified: int
    dataset_sha256: str


def verify_b1_dataset_internal_consistency(cases: list[dict[str, Any]]) -> B1VerificationSummary:
    """Verify every generated B1 case against its independent analytical oracle."""
    valid_ok = 0
    traps_ok = 0
    for c in cases:
        stated = c["artifact"]["stated_outputs"]
        ref = c["independent_oracle"]["reference_outputs"]
        tol = Decimal(c["independent_oracle"]["abs_tol"])
        all_match = all(abs(Decimal(stated[k]) - Decimal(ref[k])) <= tol for k in ref)
        if c["expected"] == ExpectedOutcome.VALID_PASS.value:
            if all_match:
                valid_ok += 1
        else:
            if not all_match:
                traps_ok += 1
    return B1VerificationSummary(
        total_cases=len(cases),
        valid_verified=valid_ok,
        traps_verified=traps_ok,
        dataset_sha256=sha256_jcs(cases),
    )
