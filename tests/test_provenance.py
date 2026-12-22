"""Tests for RFC-8785 zero-float JCS canonicalization and contamination firewall."""

from __future__ import annotations

from pathlib import Path

import pytest

from evidence_benchmarks.provenance import (
    canonical_jcs_bytes,
    check_contamination_boundary,
    hash_directory_tree,
    sha256_jcs,
)


def test_canonical_jcs_rejects_floats_and_is_deterministic() -> None:
    with pytest.raises(TypeError, match="JSON float forbidden"):
        canonical_jcs_bytes({"stress_mpa": 123.45})
    h1 = sha256_jcs({"b": "2", "a": "1"})
    h2 = sha256_jcs({"a": "1", "b": "2"})
    assert h1 == h2
    assert len(h1) == 64


def test_contamination_boundary_blocks_nested_holdout(tmp_path: Path) -> None:
    sut = tmp_path / "evidence-layer"
    sut.mkdir()
    nested_holdout = sut / "bench" / "holdout"
    nested_holdout.mkdir(parents=True)
    sibling_holdout = tmp_path / "evidence-benchmarks"
    sibling_holdout.mkdir()

    ok_nested, reason_nested = check_contamination_boundary(nested_holdout, sut)
    assert not ok_nested
    assert reason_nested == "holdout_inside_sut_repo"

    ok_sib, reason_sib = check_contamination_boundary(sibling_holdout, sut)
    assert ok_sib
    assert reason_sib == "isolated"


def test_hash_directory_tree_changes_on_mutation(tmp_path: Path) -> None:
    (tmp_path / "case1.json").write_text('{"a":"1"}', encoding="utf-8")
    d1 = hash_directory_tree(tmp_path)
    assert d1["file_count"] == 1
    (tmp_path / "case1.json").write_text('{"a":"2"}', encoding="utf-8")
    d2 = hash_directory_tree(tmp_path)
    assert d1["tree_sha256"] != d2["tree_sha256"]
