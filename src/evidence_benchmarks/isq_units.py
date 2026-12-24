"""Strict ISQ Kind-of-Quantity (KoQ) dimensional and semantic unit guard.

Blocks classic dimensional-identity Goodhart collisions where two units share identical SI
exponents yet represent distinct physical quantities:
  - Torque (N*m) vs. Energy/Work (J)
  - Stress/Pressure (MPa, psi) vs. Energy Density (MJ/m^3)
  - Angular velocity (rad/s) vs. Frequency (Hz, 1/s)  [2*pi factor hazard!]
  - Limit load factor vs. Ultimate load factor       [1.5x factor hazard!]

Conversion factors follow NIST SP 811 (exact Decimal definitions).
"""

from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal

from evidence_benchmarks.decimal_stats import to_decimal

# SI base exponent tuple: (L, M, T, I, Theta, N, J)
SIDim = tuple[int | Decimal, int, int, int, int, int, int]


@dataclass(frozen=True)
class UnitSpec:
    """Canonical unit specification with SI dimension, Kind-of-Quantity, and scale to SI base."""

    symbol: str
    si_dim: SIDim
    kind_of_quantity: str
    to_si_factor: Decimal


# Exact NIST SP 811 conversion factors in pure Decimal.
UNIT_REGISTRY: dict[str, UnitSpec] = {
    # Length
    "m": UnitSpec("m", (1, 0, 0, 0, 0, 0, 0), "length", Decimal("1")),
    "mm": UnitSpec("mm", (1, 0, 0, 0, 0, 0, 0), "length", Decimal("0.001")),
    "in": UnitSpec("in", (1, 0, 0, 0, 0, 0, 0), "length", Decimal("0.0254")),
    "ft": UnitSpec("ft", (1, 0, 0, 0, 0, 0, 0), "length", Decimal("0.3048")),
    # Area
    "m^2": UnitSpec("m^2", (2, 0, 0, 0, 0, 0, 0), "area", Decimal("1")),
    "mm^2": UnitSpec("mm^2", (2, 0, 0, 0, 0, 0, 0), "area", Decimal("1e-6")),
    "in^2": UnitSpec("in^2", (2, 0, 0, 0, 0, 0, 0), "area", Decimal("0.00064516")),
    # Mass
    "kg": UnitSpec("kg", (0, 1, 0, 0, 0, 0, 0), "mass", Decimal("1")),
    "lbm": UnitSpec("lbm", (0, 1, 0, 0, 0, 0, 0), "mass", Decimal("0.45359237")),
    "slug": UnitSpec(
        "slug",
        (0, 1, 0, 0, 0, 0, 0),
        "mass",
        Decimal("14.593902937206364829396325456"),
    ),
    # Force
    "N": UnitSpec("N", (1, 1, -2, 0, 0, 0, 0), "force", Decimal("1")),
    "kN": UnitSpec("kN", (1, 1, -2, 0, 0, 0, 0), "force", Decimal("1000")),
    "lbf": UnitSpec("lbf", (1, 1, -2, 0, 0, 0, 0), "force", Decimal("4.4482216152605")),
    "kip": UnitSpec("kip", (1, 1, -2, 0, 0, 0, 0), "force", Decimal("4448.2216152605")),
    # Stress / Pressure (distinct from energy_density!)
    "Pa": UnitSpec("Pa", (-1, 1, -2, 0, 0, 0, 0), "stress", Decimal("1")),
    "MPa": UnitSpec("MPa", (-1, 1, -2, 0, 0, 0, 0), "stress", Decimal("1000000")),
    "GPa": UnitSpec("GPa", (-1, 1, -2, 0, 0, 0, 0), "stress", Decimal("1000000000")),
    "psi": UnitSpec("psi", (-1, 1, -2, 0, 0, 0, 0), "stress", Decimal("6894.757293168361")),
    "ksi": UnitSpec("ksi", (-1, 1, -2, 0, 0, 0, 0), "stress", Decimal("6894757.293168361")),
    # Energy density (same SI dim as stress, DIFFERENT Kind-of-Quantity!)
    "J/m^3": UnitSpec("J/m^3", (-1, 1, -2, 0, 0, 0, 0), "energy_density", Decimal("1")),
    "MJ/m^3": UnitSpec("MJ/m^3", (-1, 1, -2, 0, 0, 0, 0), "energy_density", Decimal("1000000")),
    # Torque / Bending moment (same SI dim as energy, DIFFERENT Kind-of-Quantity!)
    "N*m": UnitSpec("N*m", (2, 1, -2, 0, 0, 0, 0), "torque", Decimal("1")),
    "N*mm": UnitSpec("N*mm", (2, 1, -2, 0, 0, 0, 0), "torque", Decimal("0.001")),
    "lbf*in": UnitSpec("lbf*in", (2, 1, -2, 0, 0, 0, 0), "torque", Decimal("0.1129848290276167")),
    # Energy / Work (same SI dim as torque, DIFFERENT Kind-of-Quantity!)
    "J": UnitSpec("J", (2, 1, -2, 0, 0, 0, 0), "energy", Decimal("1")),
    "kJ": UnitSpec("kJ", (2, 1, -2, 0, 0, 0, 0), "energy", Decimal("1000")),
    # Frequency vs. Angular velocity (same SI dim T^-1, 2*pi factor hazard!)
    "Hz": UnitSpec("Hz", (0, 0, -1, 0, 0, 0, 0), "frequency", Decimal("1")),
    "1/s": UnitSpec("1/s", (0, 0, -1, 0, 0, 0, 0), "rate", Decimal("1")),
    "s^-1": UnitSpec("s^-1", (0, 0, -1, 0, 0, 0, 0), "inverse_second_ambiguous", Decimal("1")),
    "s⁻¹": UnitSpec("s⁻¹", (0, 0, -1, 0, 0, 0, 0), "inverse_second_ambiguous", Decimal("1")),
    "sec^-1": UnitSpec("sec^-1", (0, 0, -1, 0, 0, 0, 0), "inverse_second_ambiguous", Decimal("1")),
    "s-1": UnitSpec("s-1", (0, 0, -1, 0, 0, 0, 0), "inverse_second_ambiguous", Decimal("1")),
    "rad/s": UnitSpec("rad/s", (0, 0, -1, 0, 0, 0, 0), "angular_velocity", Decimal("1")),
    "rpm": UnitSpec(
        "rpm",
        (0, 0, -1, 0, 0, 0, 0),
        "angular_velocity",
        Decimal("0.10471975511965977"),
    ),
    # Acceleration
    "m/s^2": UnitSpec("m/s^2", (1, 0, -2, 0, 0, 0, 0), "acceleration", Decimal("1")),
    # Dimensionless, Strain, Angles & Aerospace Load Factors (explicit ISQ separation!)
    "1": UnitSpec("1", (0, 0, 0, 0, 0, 0, 0), "dimensionless", Decimal("1")),
    "dimensionless": UnitSpec(
        "dimensionless", (0, 0, 0, 0, 0, 0, 0), "dimensionless", Decimal("1")
    ),
    "m/m": UnitSpec("m/m", (0, 0, 0, 0, 0, 0, 0), "strain", Decimal("1")),
    "rad": UnitSpec("rad", (0, 0, 0, 0, 0, 0, 0), "plane_angle", Decimal("1")),
    "sr": UnitSpec("sr", (0, 0, 0, 0, 0, 0, 0), "solid_angle", Decimal("1")),
    "g_limit": UnitSpec("g_limit", (0, 0, 0, 0, 0, 0, 0), "load_factor_limit", Decimal("1")),
    "g_ultimate": UnitSpec(
        "g_ultimate", (0, 0, 0, 0, 0, 0, 0), "load_factor_ultimate", Decimal("1")
    ),
    # Stress intensity factor / fracture toughness (L^-1/2 M^1 T^-2)
    "Pa*sqrt(m)": UnitSpec(
        "Pa*sqrt(m)",
        (Decimal("-0.5"), 1, -2, 0, 0, 0, 0),
        "stress_intensity_factor",
        Decimal("1"),
    ),
    "MPa*sqrt(m)": UnitSpec(
        "MPa*sqrt(m)",
        (Decimal("-0.5"), 1, -2, 0, 0, 0, 0),
        "stress_intensity_factor",
        Decimal("1000000"),
    ),
    "MPa*sqrt(mm)": UnitSpec(
        "MPa*sqrt(mm)",
        (Decimal("-0.5"), 1, -2, 0, 0, 0, 0),
        "stress_intensity_factor",
        Decimal("31622.776601683793319988935444327"),
    ),
    "ksi*sqrt(in)": UnitSpec(
        "ksi*sqrt(in)",
        (Decimal("-0.5"), 1, -2, 0, 0, 0, 0),
        "stress_intensity_factor",
        Decimal("1098843.4941087548012129690726796"),
    ),
}


@dataclass(frozen=True)
class UnitCheckResult:
    """Result of checking ISQ compatibility between two units."""

    compatible: bool
    reason: str
    source_koq: str | None = None
    target_koq: str | None = None


def check_isq_compatibility(source_unit: str, target_unit: str) -> UnitCheckResult:
    """Check strict dimensional AND Kind-of-Quantity compatibility between two units."""
    src = UNIT_REGISTRY.get(source_unit.strip())
    if src is None:
        return UnitCheckResult(False, f"unknown_unit:{source_unit}")
    dst = UNIT_REGISTRY.get(target_unit.strip())
    if dst is None:
        return UnitCheckResult(False, f"unknown_unit:{target_unit}")
    if src.si_dim != dst.si_dim:
        return UnitCheckResult(
            False,
            f"dimension_mismatch:{src.symbol}{src.si_dim}!={dst.symbol}{dst.si_dim}",
            src.kind_of_quantity,
            dst.kind_of_quantity,
        )
    if (
        src.kind_of_quantity == "inverse_second_ambiguous"
        or dst.kind_of_quantity == "inverse_second_ambiguous"
    ):
        return UnitCheckResult(
            False,
            f"kind_of_quantity_collision:inverse_second_ambiguous({src.symbol}!={dst.symbol})",
            src.kind_of_quantity,
            dst.kind_of_quantity,
        )
    if src.kind_of_quantity != dst.kind_of_quantity:
        return UnitCheckResult(
            False,
            f"kind_of_quantity_collision:{src.kind_of_quantity}!={dst.kind_of_quantity}",
            src.kind_of_quantity,
            dst.kind_of_quantity,
        )
    return UnitCheckResult(True, "ok", src.kind_of_quantity, dst.kind_of_quantity)


def convert_quantity(value: Decimal | int | str, source_unit: str, target_unit: str) -> Decimal:
    """Convert a physical quantity strictly in Decimal after passing ISQ KoQ validation."""
    val = to_decimal(value, "value")
    chk = check_isq_compatibility(source_unit, target_unit)
    if not chk.compatible:
        raise ValueError(f"ISQ unit conversion rejected: {chk.reason}")
    src = UNIT_REGISTRY[source_unit.strip()]
    dst = UNIT_REGISTRY[target_unit.strip()]
    return (val * src.to_si_factor) / dst.to_si_factor
