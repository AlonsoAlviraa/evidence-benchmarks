"""Deterministic regression tests for Option C dataset and pure-Decimal invariants."""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from decimal import ROUND_CEILING, ROUND_FLOOR, Decimal, localcontext
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
DATASET_PATH = REPO_ROOT / "datasets" / "b6_real_corpus_live_v1.json"
RAW_V2_PATH = REPO_ROOT / "datasets" / "b6_raw_unhinted_real_v2.json"
RAW_V3_PATH = REPO_ROOT / "datasets" / "b6_raw_unhinted_real_v3.json"
COMPLIANCE_NOTICE = "This tool assists a human reviewer. It does not determine compliance."


def _find_json_floats(obj: object, path: str = "$") -> list[str]:
    if isinstance(obj, float):
        return [path]
    if isinstance(obj, dict):
        hits: list[str] = []
        for k, v in obj.items():
            hits.extend(_find_json_floats(v, f"{path}.{k}"))
        return hits
    if isinstance(obj, list):
        hits = []
        for i, v in enumerate(obj):
            hits.extend(_find_json_floats(v, f"{path}[{i}]"))
        return hits
    return []


def test_option_c_dataset_schema_zero_float_and_hash() -> None:
    payload = json.loads(DATASET_PATH.read_text(encoding="utf-8"))
    assert _find_json_floats(payload) == []
    assert payload["dataset_id"] == "B6-REAL-CORPUS-LIVE-V1"
    assert payload["compliance_notice"] == COMPLIANCE_NOTICE
    cases = payload["cases"]
    assert payload["case_count"] == 36
    assert len(cases) == 36

    fam_counts = Counter(c["family"] for c in cases)
    assert dict(fam_counts) == {"STEP": 6, "F06": 6, "EQ": 6, "PHYS": 6, "ADV": 6, "SEC": 6}

    label_counts = Counter(c["expected"] for c in cases)
    assert dict(label_counts) == payload["label_distribution"]
    assert dict(label_counts) == {"BLOCK": 26, "ABSTAIN": 1, "PASS": 9}

    ids = [c["case_id"] for c in cases]
    assert len(ids) == len(set(ids))

    canonical = json.dumps(cases, sort_keys=True, separators=(",", ":")).encode("utf-8")
    assert hashlib.sha256(canonical).hexdigest() == payload["cases_sha256"]


def test_option_c_raw_unhinted_v2_zero_float_and_hash() -> None:
    payload = json.loads(RAW_V2_PATH.read_text(encoding="utf-8"))
    assert _find_json_floats(payload) == []
    assert payload["dataset_id"] == "B6-RAW-UNHINTED-REAL-V2"
    assert payload["compliance_notice"] == COMPLIANCE_NOTICE
    cases = payload["cases"]
    assert payload["case_count"] == 20
    assert len(cases) == 20
    ids = [c["case_id"] for c in cases]
    assert len(ids) == len(set(ids))
    canonical = json.dumps(cases, sort_keys=True, separators=(",", ":")).encode("utf-8")
    assert hashlib.sha256(canonical).hexdigest() == payload["cases_sha256"]


def test_option_c_raw_unhinted_v3_zero_float_hash_and_grid_star() -> None:
    payload = json.loads(RAW_V3_PATH.read_text(encoding="utf-8"))
    assert _find_json_floats(payload) == []
    assert payload["dataset_id"] == "B6-RAW-UNHINTED-REAL-V3"
    assert payload["compliance_notice"] == COMPLIANCE_NOTICE
    cases = payload["cases"]
    assert payload["case_count"] == 32
    assert len(cases) == 32
    assert dict(Counter(c["expected"] for c in cases)) == payload["label_distribution"]
    ids = [c["case_id"] for c in cases]
    assert len(ids) == len(set(ids))
    canonical = json.dumps(cases, sort_keys=True, separators=(",", ":")).encode("utf-8")
    assert hashlib.sha256(canonical).hexdigest() == payload["cases_sha256"]

    # Regression guard for U20-19 fix: V3-12 GRID* cards must have exact 73-char 16-col fields.
    v12 = next(c["excerpt"] for c in cases if c["case_id"] == "V3-12")
    grid_lines = [ln for ln in v12.splitlines() if ln.startswith("GRID*")]
    assert len(grid_lines) == 2
    assert all(len(ln) == 73 and ln.endswith("*") for ln in grid_lines)


def test_option_c_pure_decimal_physics_invariants() -> None:
    with localcontext() as ctx:
        ctx.prec = 50
        # NAFEMS LE1 conservative RF (peak VM = 92.5516 MPa, allow = 120.0 MPa)
        rf_le1 = (Decimal("120") / Decimal("92.5516")).quantize(
            Decimal("0.0001"), rounding=ROUND_FLOOR
        )
        assert rf_le1 == Decimal("1.2965")

        # 3D C3D20 plate-with-hole conservative RF (fine peak sigma_yy = 347.1610 MPa, allow = 400)
        rf_hole = (Decimal("400") / Decimal("347.1610")).quantize(
            Decimal("0.0001"), rounding=ROUND_FLOOR
        )
        assert rf_hole == Decimal("1.1522")

        # MAT8 thermodynamic stability violation check (R36-ADV-02)
        nu12 = Decimal("4.50")
        e1 = Decimal("140000")
        e2 = Decimal("10000")
        nu12_nu21 = (nu12 * nu12 * e2 / e1).quantize(Decimal("0.0001"), rounding=ROUND_CEILING)
        assert nu12_nu21 == Decimal("1.4465")
        assert nu12_nu21 >= Decimal("1")

        # 3-mesh Richardson GCI (node-based h = N^(-1/3), F_s = 1.25)
        n1, n2, n3 = Decimal("3461"), Decimal("1605"), Decimal("287")
        f1, f2, f3 = Decimal("347.1610"), Decimal("347.7740"), Decimal("349.8470")
        r21 = (n1 / n2) ** (Decimal("1") / Decimal("3"))
        r32 = (n2 / n3) ** (Decimal("1") / Decimal("3"))
        e21, e32 = f2 - f1, f3 - f2
        s = Decimal("1") if (e32 / e21) > 0 else Decimal("-1")
        p = Decimal("2")
        for _ in range(60):
            q = ((r21**p - s) / (r32**p - s)).ln()
            p = abs((e32 / e21).ln() + q) / r21.ln()
        ea21 = abs((f1 - f2) / f1)
        gci_fine_pct = (Decimal("1.25") * ea21 / (r21**p - Decimal("1"))) * Decimal("100")
        assert gci_fine_pct.quantize(Decimal("0.0001"), rounding=ROUND_CEILING) == Decimal("0.7846")
        assert r21 < Decimal("1.3")  # Celik 2008 caveat: nodal r21 = 1.2919 < 1.3
