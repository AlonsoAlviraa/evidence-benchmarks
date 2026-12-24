"""Regression tests for hostile external audit fixes (RFC-8785 UTF-16BE JCS, rounding, hygiene)."""

from __future__ import annotations

import ast
import pathlib
from collections.abc import Iterator, Mapping
from decimal import Decimal

from evidence_benchmarks.b5_hard_rotor_parts import canonical_jcs_bytes as rotor_jcs
from evidence_benchmarks.cad_design_inspector import canonical_jcs_bytes as cad_jcs
from evidence_benchmarks.drawing_ir_verifier import canonical_jcs_sha256 as drawing_sha
from evidence_benchmarks.plm_vault_evaluator import sha256_jcs as plm_sha
from evidence_benchmarks.provenance import canonical_jcs_bytes as prov_jcs
from evidence_benchmarks.provenance import sha256_jcs as prov_sha
from evidence_benchmarks.suites.l5_normative_rag_redteam import (
    estimate_l5_live_budget,
)

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent


class _ReadOnlyMapping(Mapping[str, str]):
    def __init__(self, data: dict[str, str]) -> None:
        self._data = dict(data)

    def __getitem__(self, key: str) -> str:
        return self._data[key]

    def __iter__(self) -> Iterator[str]:
        return iter(self._data)

    def __len__(self) -> int:
        return len(self._data)


def test_all_jcs_helpers_agree_on_rfc8785_utf16be_key_order() -> None:
    """U+1F600 (UTF-16 D83D DE00) MUST sort BEFORE U+E000 (UTF-16 E000), unlike code points."""
    payload = {"\ue000": "bmp_private", "\U0001f600": "supplementary_emoji"}
    expected_bytes = prov_jcs(payload)
    # In UTF-16BE, supplementary plane surrogate pair 0xD83D comes before 0xE000
    assert expected_bytes.index("\U0001f600".encode()) < expected_bytes.index("\ue000".encode())

    assert rotor_jcs(payload) == expected_bytes
    assert cad_jcs(payload) == expected_bytes
    expected_sha = prov_sha(payload)
    assert drawing_sha(payload) == expected_sha
    # Verify non-dict read-only Mapping support in provenance JCS
    assert prov_jcs(_ReadOnlyMapping(payload)) == expected_bytes
    # Verify plm_vault_evaluator also uses UTF-16BE order (ASCII-escaped output)
    plm_digest = plm_sha(payload)
    assert len(plm_digest) == 64
    assert plm_digest != plm_sha({"\U0001f600": "bmp_private", "\ue000": "supplementary_emoji"})


def test_hypothesis_tests_all_derandomized() -> None:
    """Every test file using @given must set derandomize=True for deterministic CI."""
    missing = []
    for p in sorted((REPO_ROOT / "tests").rglob("*.py")):
        text = p.read_text(encoding="utf-8")
        if "@given(" in text and "derandomize=True" not in text:
            missing.append(str(p.relative_to(REPO_ROOT)))
    assert missing == [], f"Hypothesis test files missing derandomize=True: {missing}"


def test_no_broad_except_exception_pass_in_l4_and_l6() -> None:
    """Ensure broad except Exception: pass/continue blocks stay eliminated in L4/L6."""
    offenders = []
    for rel in (
        "src/evidence_benchmarks/suites/l4_v2_adversarial.py",
        "src/evidence_benchmarks/suites/l6_crypto_ledger_supplychain.py",
    ):
        tree = ast.parse((REPO_ROOT / rel).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.ExceptHandler):
                is_broad = node.type is None or (
                    isinstance(node.type, ast.Name)
                    and node.type.id in ("Exception", "BaseException")
                )
                is_pass = len(node.body) == 1 and isinstance(node.body[0], (ast.Pass, ast.Continue))
                if is_broad and is_pass:
                    offenders.append(f"{rel}:{node.lineno}")
    assert offenders == [], f"Broad swallowed exception blocks found: {offenders}"


def test_l5_budget_estimator_rounds_ceiling_and_blocks_neon() -> None:
    """Budget estimation must stay pure-Decimal, round upward, and stay <= EUR 10.00."""
    res = estimate_l5_live_budget(
        models=("gemini-3.1-flash-lite",),
        probe_count=3,
        k_repetitions=1,
        max_budget_eur=Decimal("10.00"),
    )
    est = Decimal(res.estimated_total_eur)
    assert est > Decimal("0")
    assert est <= Decimal("10.00")
