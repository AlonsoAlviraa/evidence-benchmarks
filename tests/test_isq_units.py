"""Unit and Kind-of-Quantity collision tests for isq_units."""

from __future__ import annotations

from decimal import Decimal

import pytest

from evidence_benchmarks.isq_units import check_isq_compatibility, convert_quantity


@pytest.mark.parametrize(
    ("src", "dst"),
    [
        ("N*m", "J"),
        ("MPa", "MJ/m^3"),
        ("rad/s", "Hz"),
        ("Hz", "1/s"),
        ("m/m", "1"),
        ("rad", "sr"),
        ("g_limit", "g_ultimate"),
    ],
)
def test_blocks_all_isq_kind_of_quantity_collisions(src: str, dst: str) -> None:
    res = check_isq_compatibility(src, dst)
    assert not res.compatible
    assert res.reason.startswith("kind_of_quantity_collision:")
    with pytest.raises(ValueError, match="kind_of_quantity_collision"):
        convert_quantity(Decimal("100"), src, dst)


def test_valid_nist_sp811_conversions() -> None:
    # 1 in == 25.4 mm exactly
    assert convert_quantity(Decimal("1"), "in", "mm") == Decimal("25.4")
    # 1000 psi -> ~6.894757 MPa
    mpa = convert_quantity(Decimal("1000"), "psi", "MPa").quantize(Decimal("0.0001"))
    assert mpa == Decimal("6.8948")
