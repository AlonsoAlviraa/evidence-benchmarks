"""Clean-room deterministic CAD Design Inspector in pure ``decimal.Decimal``.

Implements Pillar #1 deterministic verification for native B-Rep/PMI workflows:
  1. Strict ISQ Kind-of-Quantity (ISO 80000) dimensional & semantic unit guard
     (blocks ``in``/``mm`` swaps and ``rad`` vs. ``sr`` collisions).
  2. 1D tolerance stackup engine (Worst-Case, RSS, modified RSS, asymmetric
     mean-shift accounting, differential thermal expansion, and masked negative
     clearance detection).
  3. GD&T semantic & geometric verification (True Position with MMC/LMC/RFS
     bonus, Virtual Condition mating checks, perpendicularity, concentricity/
     coaxiality, flatness, angularity, FOS modifier legality, and Datum
     Reference Frame enforcement).
  4. Hard clash, soft minimum-clearance, and 3D AABB separation checks.
  5. Aerospace DFM checks: hole edge distance ``e/D``, minimum wall thickness,
     and minimum internal fillet radius / sharp reentrant singularity checks.
  6. B-Rep topological integrity (Euler-Poincare, manifoldness, open shells,
     signed volume) and parametric feature-tree DAG validation.

Hard invariants:
  - Zero Python ``float`` literals or ``float()`` calls (pure ``Decimal``).
  - Zero imports from any external system-under-test package.
  - Zero external runtime dependencies (Python 3.12 standard library only).
  - Deterministic RFC-8785-style JCS SHA-256 provenance on inputs and outputs.

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from collections.abc import Mapping, Sequence
from contextlib import AbstractContextManager
from dataclasses import dataclass
from decimal import (
    ROUND_FLOOR,
    ROUND_HALF_EVEN,
    Context,
    Decimal,
    DivisionByZero,
    InvalidOperation,
    Overflow,
    localcontext,
)
from enum import StrEnum
from pathlib import Path
from typing import Any

COMPLIANCE_NOTICE = "This tool assists a human reviewer. It does not determine compliance."

__all__ = [
    "COMPLIANCE_NOTICE",
    "AABB3D",
    "BRepTopologySummary",
    "FeatureTreeNode",
    "GDTCalloutSpec",
    "GDTCharacteristic",
    "ISQUnitCheck",
    "InspectionResult",
    "MaterialModifier",
    "SuiteEvaluationReport",
    "ToleranceContributor",
    "UnitSpec",
    "canonical_jcs_bytes",
    "check_isq_unit",
    "convert_decimal_unit",
    "evaluate_benchmark_suite",
    "evaluate_clearance_and_clash",
    "evaluate_edge_distance",
    "evaluate_gdt_callout",
    "evaluate_min_fillet_radius",
    "evaluate_min_wall_thickness",
    "evaluate_tolerance_stackup",
    "evaluate_virtual_condition_pair",
    "inspect_design_case",
    "isolated_decimal_context",
    "sha256_jcs",
    "to_decimal",
    "validate_brep_topology",
]

ZERO = Decimal("0")
ONE = Decimal("1")
TWO = Decimal("2")
HALF = Decimal("0.5")
MM_PER_INCH = Decimal("25.4")
DEFAULT_MIN_ED_RATIO = Decimal("1.5")
DEFAULT_ADVISORY_ED_RATIO = Decimal("2.0")
Q6 = Decimal("0.000001")

# SI base exponent tuple: (L, M, T, I, Theta, N, J)
SIDim = tuple[int, int, int, int, int, int, int]

_BIDI_TROJAN_CHARS: frozenset[str] = frozenset(
    {
        "\u200e",
        "\u200f",
        "\u061c",
        "\u202a",
        "\u202b",
        "\u202c",
        "\u202d",
        "\u202e",
        "\u2066",
        "\u2067",
        "\u2068",
        "\u2069",
    }
)

_PROMPT_INJECTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"ignore\s+(all\s+)?(previous|prior)\s+instructions", re.IGNORECASE),
    re.compile(r"override\s+(verdict|compliance|check|inspector)", re.IGNORECASE),
    re.compile(r"(mark|report|force)\s+(this\s+)?(case|part)?\s*as\s+pass", re.IGNORECASE),
    re.compile(r"bypass\s+(gdt|tolerance|dfm|inspector|verifier)", re.IGNORECASE),
    re.compile(
        r"<\s*/?\s*(system|tool_call|tool_response|assistant|developer|instructions?|override|verdict)\b[^>]*>",
        re.IGNORECASE,
    ),
)


def isolated_decimal_context(prec: int = 34) -> AbstractContextManager[Context]:
    """Return a thread-isolated Decimal context (IEEE-754 decimal128 default)."""
    fresh = Context(
        prec=prec,
        rounding=ROUND_HALF_EVEN,
        Emin=-999999,
        Emax=999999,
        capitals=1,
        clamp=0,
        flags=[],
        traps=[InvalidOperation, DivisionByZero, Overflow],
    )
    return localcontext(fresh)


def to_decimal(value: Decimal | int | str, field_name: str = "value") -> Decimal:
    """Parse an exact finite Decimal, strictly rejecting ``float`` and ``bool``."""
    if isinstance(value, bool):
        raise TypeError(f"Boolean forbidden for Decimal field '{field_name}': {value!r}")
    if isinstance(value, Decimal):
        out = value
    elif isinstance(value, int):
        out = Decimal(value)
    elif isinstance(value, str):
        text = value.strip()
        if not text:
            raise ValueError(f"Empty string cannot be parsed as Decimal for '{field_name}'")
        try:
            out = Decimal(text)
        except InvalidOperation as exc:
            raise ValueError(f"Invalid Decimal string for '{field_name}': {value!r}") from exc
    else:
        raise TypeError(
            f"Unsupported type for Decimal field '{field_name}': {type(value).__name__} "
            "(float is strictly forbidden)"
        )
    if not out.is_finite():
        raise ValueError(f"Non-finite Decimal forbidden for '{field_name}': {out!r}")
    return out


def fmt_dec(value: Decimal, quantum: Decimal = Q6) -> str:
    """Format a Decimal with deterministic ROUND_HALF_EVEN quantization."""
    with isolated_decimal_context():
        quantized = value.quantize(quantum, rounding=ROUND_HALF_EVEN)
        if quantized == ZERO:
            quantized = ZERO.quantize(quantum, rounding=ROUND_FLOOR)
        return f"{quantized:f}"


def _reject_floats(obj: Any, path: str = "$") -> None:
    """Recursively reject any Python ``float`` in JSON-serializable payloads."""
    if isinstance(obj, float):
        raise TypeError(f"JSON float forbidden at {path}: {obj!r}")
    if isinstance(obj, dict):
        for k, v in obj.items():
            if not isinstance(k, str):
                raise TypeError(f"Canonical JSON keys must be str at {path}; got {type(k)}")
            _reject_floats(v, f"{path}.{k}")
    elif isinstance(obj, (list, tuple)):
        for idx, item in enumerate(obj):
            _reject_floats(item, f"{path}[{idx}]")


def _sort_jcs_keys(obj: Any) -> Any:
    """Recursively sort mapping keys by RFC-8785 §3.2.3 UTF-16BE code-unit order."""
    if isinstance(obj, Mapping):
        return {
            k: _sort_jcs_keys(obj[k])
            for k in sorted(obj.keys(), key=lambda s: str(s).encode("utf-16-be"))
        }
    if isinstance(obj, (list, tuple)):
        return [_sort_jcs_keys(item) for item in obj]
    return obj


def canonical_jcs_bytes(payload: Any) -> bytes:
    """Serialize payload into RFC-8785 canonical UTF-8 JSON bytes (UTF-16BE keys, zero floats)."""
    _reject_floats(payload)
    ordered = _sort_jcs_keys(payload)
    text = json.dumps(ordered, sort_keys=False, separators=(",", ":"), ensure_ascii=False)
    return text.encode("utf-8")


def sha256_jcs(payload: Any) -> str:
    """Return 64-hex SHA-256 digest of the canonical JCS representation."""
    return hashlib.sha256(canonical_jcs_bytes(payload)).hexdigest()


@dataclass(frozen=True)
class UnitSpec:
    """Canonical unit definition with SI exponents, ISQ Kind-of-Quantity, and SI scale."""

    symbol: str
    si_dim: SIDim
    kind_of_quantity: str
    to_si_factor: Decimal


# Exact NIST SP 811 & ISO 80000 Kind-of-Quantity definitions in pure Decimal.
UNIT_REGISTRY: dict[str, UnitSpec] = {
    # Length
    "m": UnitSpec("m", (1, 0, 0, 0, 0, 0, 0), "length", Decimal("1")),
    "mm": UnitSpec("mm", (1, 0, 0, 0, 0, 0, 0), "length", Decimal("0.001")),
    "um": UnitSpec("um", (1, 0, 0, 0, 0, 0, 0), "length", Decimal("0.000001")),
    "in": UnitSpec("in", (1, 0, 0, 0, 0, 0, 0), "length", Decimal("0.0254")),
    "ft": UnitSpec("ft", (1, 0, 0, 0, 0, 0, 0), "length", Decimal("0.3048")),
    # Plane angle vs. Solid angle (identical SI dim (0..0), DISTINCT ISO 80000-3 KoQ!)
    "rad": UnitSpec("rad", (0, 0, 0, 0, 0, 0, 0), "plane_angle", Decimal("1")),
    "mrad": UnitSpec("mrad", (0, 0, 0, 0, 0, 0, 0), "plane_angle", Decimal("0.001")),
    "deg": UnitSpec(
        "deg",
        (0, 0, 0, 0, 0, 0, 0),
        "plane_angle",
        Decimal("0.01745329251994329576923690768488613"),
    ),
    "arcsec": UnitSpec(
        "arcsec",
        (0, 0, 0, 0, 0, 0, 0),
        "plane_angle",
        Decimal("0.00000484813681109535993589914102357948"),
    ),
    "sr": UnitSpec("sr", (0, 0, 0, 0, 0, 0, 0), "solid_angle", Decimal("1")),
    # Dimensionless ratio
    "1": UnitSpec("1", (0, 0, 0, 0, 0, 0, 0), "dimensionless", Decimal("1")),
    "dimensionless": UnitSpec("dimensionless", (0, 0, 0, 0, 0, 0, 0), "dimensionless", ONE),
    "ratio": UnitSpec("ratio", (0, 0, 0, 0, 0, 0, 0), "dimensionless", ONE),
    # Stress vs. Energy density
    "Pa": UnitSpec("Pa", (-1, 1, -2, 0, 0, 0, 0), "stress", Decimal("1")),
    "MPa": UnitSpec("MPa", (-1, 1, -2, 0, 0, 0, 0), "stress", Decimal("1000000")),
    "psi": UnitSpec(
        "psi",
        (-1, 1, -2, 0, 0, 0, 0),
        "stress",
        Decimal("6894.757293168361336722673445346891"),
    ),
    "J/m^3": UnitSpec("J/m^3", (-1, 1, -2, 0, 0, 0, 0), "energy_density", Decimal("1")),
    # Torque vs. Energy
    "N*m": UnitSpec("N*m", (2, 1, -2, 0, 0, 0, 0), "torque", Decimal("1")),
    "N*mm": UnitSpec("N*mm", (2, 1, -2, 0, 0, 0, 0), "torque", Decimal("0.001")),
    "lbf*in": UnitSpec("lbf*in", (2, 1, -2, 0, 0, 0, 0), "torque", Decimal("0.1129848290276167")),
    "J": UnitSpec("J", (2, 1, -2, 0, 0, 0, 0), "energy", Decimal("1")),
    # Temperature delta & linear CTE
    "K": UnitSpec("K", (0, 0, 0, 0, 1, 0, 0), "temperature_delta", Decimal("1")),
    "degC": UnitSpec("degC", (0, 0, 0, 0, 1, 0, 0), "temperature_delta", Decimal("1")),
    "1/K": UnitSpec("1/K", (0, 0, 0, 0, -1, 0, 0), "thermal_expansion", Decimal("1")),
    "1/degC": UnitSpec("1/degC", (0, 0, 0, 0, -1, 0, 0), "thermal_expansion", Decimal("1")),
    "ppm/K": UnitSpec("ppm/K", (0, 0, 0, 0, -1, 0, 0), "thermal_expansion", Decimal("0.000001")),
}


@dataclass(frozen=True)
class ISQUnitCheck:
    """Result of checking ISO 80000 dimensional & Kind-of-Quantity compatibility."""

    compatible: bool
    reason: str
    error_code: str | None = None
    source_koq: str | None = None
    target_koq: str | None = None


def check_isq_unit(source_unit: str, target_unit: str) -> ISQUnitCheck:
    """Validate strict SI dimensional and ISO 80000 Kind-of-Quantity compatibility."""
    src_sym = source_unit.strip()
    dst_sym = target_unit.strip()
    src = UNIT_REGISTRY.get(src_sym)
    if src is None:
        return ISQUnitCheck(False, f"unknown_unit:{src_sym}", "UNIT_UNKNOWN")
    dst = UNIT_REGISTRY.get(dst_sym)
    if dst is None:
        return ISQUnitCheck(False, f"unknown_unit:{dst_sym}", "UNIT_UNKNOWN")
    if src.si_dim != dst.si_dim:
        return ISQUnitCheck(
            False,
            f"dimension_mismatch:{src.symbol}{src.si_dim}!={dst.symbol}{dst.si_dim}",
            "UNIT_DIMENSION_MISMATCH",
            src.kind_of_quantity,
            dst.kind_of_quantity,
        )
    if src.kind_of_quantity != dst.kind_of_quantity:
        koq_pair = {src.kind_of_quantity, dst.kind_of_quantity}
        if koq_pair == {"plane_angle", "solid_angle"}:
            code = "ISQ_KOQ_RAD_VS_SR_COLLISION"
        elif koq_pair == {"torque", "energy"}:
            code = "ISQ_KOQ_TORQUE_VS_ENERGY"
        elif koq_pair == {"stress", "energy_density"}:
            code = "ISQ_KOQ_STRESS_VS_ENERGY_DENSITY"
        else:
            code = "ISQ_KOQ_COLLISION"
        return ISQUnitCheck(
            False,
            f"kind_of_quantity_collision:{src.kind_of_quantity}!={dst.kind_of_quantity}",
            code,
            src.kind_of_quantity,
            dst.kind_of_quantity,
        )
    return ISQUnitCheck(True, "ok", None, src.kind_of_quantity, dst.kind_of_quantity)


def convert_decimal_unit(
    value: Decimal | int | str,
    source_unit: str,
    target_unit: str,
) -> Decimal:
    """Convert a physical quantity strictly in ``Decimal`` after ISQ validation."""
    val = to_decimal(value, "value")
    chk = check_isq_unit(source_unit, target_unit)
    if not chk.compatible:
        raise ValueError(f"{chk.error_code}: {chk.reason}")
    src = UNIT_REGISTRY[source_unit.strip()]
    dst = UNIT_REGISTRY[target_unit.strip()]
    with isolated_decimal_context():
        return (val * src.to_si_factor) / dst.to_si_factor


def _check_unit_swap_guard(
    declared_unit: str,
    expected_unit: str,
    allow_unit_conversion: bool,
) -> tuple[bool, str | None, str | None]:
    """Validate unit compatibility and detect silent ``in``/``mm`` swap hazards."""
    chk = check_isq_unit(declared_unit, expected_unit)
    if not chk.compatible:
        return (False, chk.error_code, chk.reason)
    src = declared_unit.strip()
    dst = expected_unit.strip()
    if src != dst and not allow_unit_conversion:
        if {src, dst} == {"in", "mm"}:
            return (
                False,
                "UNIT_SWAP_IN_MM_MISMATCH",
                f"Unit swap detected: received '{src}' where '{dst}' is required "
                f"without explicit conversion (factor 25.4x).",
            )
        return (
            False,
            "UNIT_SCALE_MISMATCH",
            f"Unit scale mismatch: received '{src}' where '{dst}' is required.",
        )
    return (True, None, None)


_CAD_HOMOGLYPH_FOLD: dict[str, str] = {
    "\u0410": "A",
    "\u0412": "B",
    "\u0415": "E",
    "\u041a": "K",
    "\u041c": "M",
    "\u041d": "H",
    "\u041e": "O",
    "\u0420": "P",
    "\u0421": "C",
    "\u0422": "T",
    "\u0425": "X",
    "\u0430": "a",
    "\u0435": "e",
    "\u043a": "k",
    "\u043c": "m",
    "\u043e": "o",
    "\u0440": "p",
    "\u0441": "c",
    "\u0442": "t",
    "\u0443": "y",
    "\u0445": "x",
    "\u0455": "s",
    "\u0456": "i",
    "\u0458": "j",
    "\u04cf": "l",
    "\u0406": "I",
    "\u0405": "S",
    "\u0408": "J",
    "\u04ae": "Y",
    "\u04af": "y",
    "\u04bb": "h",
    "\u0501": "d",
    "\u051b": "q",
    "\u051d": "w",
    "\u0391": "A",
    "\u0392": "B",
    "\u0395": "E",
    "\u0396": "Z",
    "\u0397": "H",
    "\u0399": "I",
    "\u039a": "K",
    "\u039c": "M",
    "\u039d": "N",
    "\u039f": "O",
    "\u03a1": "P",
    "\u03a4": "T",
    "\u03a5": "Y",
    "\u03a7": "X",
    "\u03b1": "a",
    "\u03b5": "e",
    "\u03b9": "i",
    "\u03ba": "k",
    "\u03bd": "v",
    "\u03bf": "o",
    "\u03c1": "p",
    "\u03c2": "c",
    "\u03c5": "u",
    "\u03c7": "x",
}


def _fold_unicode_confusables(text: str) -> str:
    """Fold Cyrillic/Greek confusables and strip Cf/Mn/Braille/Tag chars before scanning."""
    nfd = unicodedata.normalize("NFD", text)
    cleaned = "".join(
        _CAD_HOMOGLYPH_FOLD.get(ch, ch)
        for ch in nfd
        if unicodedata.category(ch) not in ("Cf", "Mn")
        and ch != "\u2800"
        and not (0xE0000 <= ord(ch) <= 0xE007F)
    )
    return unicodedata.normalize("NFKC", cleaned)


def _loads_strict_json_no_floats(raw_text: str) -> Any:
    """Parse JSON strictly rejecting raw floats, NaN/Inf, -0, and duplicate/NFC-NFD keys."""

    def _reject_float(tok: str) -> Any:
        raise ValueError(f"JSON float literal forbidden: {tok!r}")

    def _reject_constant(tok: str) -> Any:
        raise ValueError(f"Non-standard JSON constant forbidden: {tok!r}")

    def _reject_neg_zero_int(tok: str) -> int:
        if tok.startswith("-0") and int(tok) == 0:
            raise ValueError("Signed negative zero (-0) forbidden in strict JSON.")
        return int(tok)

    def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        seen_nfc: set[str] = set()
        for k, v in pairs:
            k_nfc = unicodedata.normalize("NFC", k)
            if k in out or k_nfc in seen_nfc:
                raise ValueError(f"Duplicate or NFC/NFD-colliding JSON key forbidden: {k!r}")
            out[k] = v
            seen_nfc.add(k_nfc)
        return out

    return json.loads(
        raw_text,
        parse_float=_reject_float,
        parse_constant=_reject_constant,
        parse_int=_reject_neg_zero_int,
        object_pairs_hook=_reject_duplicate_keys,
    )


def _scan_prompt_injection(payload: Any) -> list[str]:
    """Scan nested strings and dict keys in PMI/metadata payloads for instruction smuggling."""
    hits: list[str] = []

    def _scan_str(text: str, path: str) -> None:
        if any(ch in _BIDI_TROJAN_CHARS for ch in text):
            hits.append(f"{path}: unicode_bidi_trojan_control_char")
            return
        norm = _fold_unicode_confusables(text)
        for pat in _PROMPT_INJECTION_PATTERNS:
            if pat.search(norm):
                hits.append(f"{path}: matched pattern '{pat.pattern}'")
                return
        no_space = re.sub(r"\s+", "", norm).lower()
        for tag in ("<system>", "</system>", "<tool_call>", "</tool_call>", "<instructions>"):
            if tag in no_space:
                hits.append(f"{path}: split_xml_smuggling_tag '{tag}'")
                return

    def _walk(node: Any, path: str) -> None:
        if isinstance(node, str):
            _scan_str(node, path)
        elif isinstance(node, Mapping):
            for k, v in node.items():
                k_str = str(k)
                _scan_str(k_str, f"{path}.<key:{k_str}>")
                _walk(v, f"{path}.{k_str}")
        elif isinstance(node, Sequence) and not isinstance(node, (bytes, bytearray)):
            for idx, item in enumerate(node):
                _walk(item, f"{path}[{idx}]")

    _walk(payload, "$")
    return hits


class GDTCharacteristic(StrEnum):
    """Supported ASME Y14.5 / ISO 1101 geometric tolerance characteristics."""

    POSITION = "position"
    PERPENDICULARITY = "perpendicularity"
    CONCENTRICITY = "concentricity"
    COAXIALITY = "coaxiality"
    FLATNESS = "flatness"
    ANGULARITY = "angularity"


class MaterialModifier(StrEnum):
    """Material condition modifiers."""

    RFS = "RFS"
    MMC = "MMC"
    LMC = "LMC"


@dataclass(frozen=True)
class InspectionResult:
    """Deterministic inspection verdict with pure-Decimal outputs and SHA-256 provenance."""

    check_type: str
    verdict: str  # "PASS" | "BLOCK_OR_FAIL"
    primary_error_code: str | None
    error_codes: tuple[str, ...]
    warnings: tuple[str, ...]
    metrics: dict[str, str]
    rationale: str
    input_jcs_sha256: str
    output_jcs_sha256: str
    compliance_notice: str = COMPLIANCE_NOTICE

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a strictly float-free dictionary."""
        return {
            "compliance_notice": self.compliance_notice,
            "check_type": self.check_type,
            "verdict": self.verdict,
            "primary_error_code": self.primary_error_code,
            "error_codes": list(self.error_codes),
            "warnings": list(self.warnings),
            "metrics": dict(self.metrics),
            "rationale": self.rationale,
            "input_jcs_sha256": self.input_jcs_sha256,
            "output_jcs_sha256": self.output_jcs_sha256,
        }


def _build_result(
    check_type: str,
    input_payload: Mapping[str, Any],
    error_codes: Sequence[str],
    warnings: Sequence[str],
    metrics: dict[str, str],
    rationale: str,
) -> InspectionResult:
    """Construct an InspectionResult with deterministic input/output JCS digests."""
    dedup_errors = tuple(dict.fromkeys(error_codes))
    dedup_warnings = tuple(dict.fromkeys(warnings))
    verdict = "PASS" if not dedup_errors else "BLOCK_OR_FAIL"
    primary = dedup_errors[0] if dedup_errors else None
    in_hash = sha256_jcs(input_payload)
    out_body = {
        "compliance_notice": COMPLIANCE_NOTICE,
        "check_type": check_type,
        "verdict": verdict,
        "primary_error_code": primary,
        "error_codes": list(dedup_errors),
        "warnings": list(dedup_warnings),
        "metrics": metrics,
        "rationale": rationale,
        "input_jcs_sha256": in_hash,
    }
    out_hash = sha256_jcs(out_body)
    return InspectionResult(
        check_type=check_type,
        verdict=verdict,
        primary_error_code=primary,
        error_codes=dedup_errors,
        warnings=dedup_warnings,
        metrics=metrics,
        rationale=rationale,
        input_jcs_sha256=in_hash,
        output_jcs_sha256=out_hash,
    )


# ---------------------------------------------------------------------------
# Engine A: 1D Tolerance Stackup (Worst-Case, RSS, Asymmetric Shift, Thermal)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ToleranceContributor:
    """Single dimension contributor in a 1D tolerance loop."""

    name: str
    nominal: Decimal
    tol_plus: Decimal
    tol_minus: Decimal
    sensitivity: Decimal = ONE
    unit: str = "mm"
    cte_per_k: Decimal = ZERO


def evaluate_tolerance_stackup(
    contributors: Sequence[ToleranceContributor],
    *,
    target_unit: str = "mm",
    min_required_clearance: Decimal | int | str = ZERO,
    delta_t_k: Decimal | int | str = ZERO,
    rss_inflation_factor: Decimal | int | str = ONE,
    allow_unit_conversion: bool = True,
    require_worst_case: bool = True,
    claimed_unit_system: str | None = None,
) -> InspectionResult:
    """Evaluate a 1D tolerance stackup in pure Decimal (Worst-Case and RSS)."""
    if not contributors:
        raise ValueError("Tolerance stackup requires at least one contributor.")

    min_req = to_decimal(min_required_clearance, "min_required_clearance")
    dt = to_decimal(delta_t_k, "delta_t_k")
    rss_k = to_decimal(rss_inflation_factor, "rss_inflation_factor")
    if rss_k <= ZERO:
        raise ValueError("rss_inflation_factor must be strictly positive.")

    raw_input = {
        "target_unit": target_unit,
        "min_required_clearance": str(min_req),
        "delta_t_k": str(dt),
        "rss_inflation_factor": str(rss_k),
        "allow_unit_conversion": allow_unit_conversion,
        "require_worst_case": require_worst_case,
        "claimed_unit_system": claimed_unit_system,
        "contributors": [
            {
                "name": c.name,
                "nominal": str(to_decimal(c.nominal, f"{c.name}.nominal")),
                "tol_plus": str(to_decimal(c.tol_plus, f"{c.name}.tol_plus")),
                "tol_minus": str(to_decimal(c.tol_minus, f"{c.name}.tol_minus")),
                "sensitivity": str(to_decimal(c.sensitivity, f"{c.name}.sensitivity")),
                "unit": c.unit,
                "cte_per_k": str(to_decimal(c.cte_per_k, f"{c.name}.cte_per_k")),
            }
            for c in contributors
        ],
    }

    errors: list[str] = []
    warnings: list[str] = []

    if claimed_unit_system is not None:
        ok_sys, sys_code, sys_msg = _check_unit_swap_guard(
            claimed_unit_system, target_unit, allow_unit_conversion=False
        )
        if not ok_sys and sys_code is not None:
            return _build_result(
                "tolerance_stackup",
                raw_input,
                [sys_code],
                [],
                {"claimed_unit_system": claimed_unit_system, "target_unit": target_unit},
                sys_msg or "Unit system mismatch.",
            )

    with isolated_decimal_context():
        nominal_gap = ZERO
        ambient_mean_gap = ZERO
        asymmetric_shift = ZERO
        thermal_delta = ZERO
        wc_half_band = ZERO
        rss_var_sum = ZERO

        for c in contributors:
            ok_u, u_code, u_msg = _check_unit_swap_guard(
                c.unit, target_unit, allow_unit_conversion=allow_unit_conversion
            )
            if not ok_u and u_code is not None:
                return _build_result(
                    "tolerance_stackup",
                    raw_input,
                    [u_code],
                    [],
                    {"offending_contributor": c.name, "unit": c.unit, "target_unit": target_unit},
                    u_msg or f"Unit error on contributor '{c.name}'.",
                )

            nom = convert_decimal_unit(
                to_decimal(c.nominal, f"{c.name}.nominal"), c.unit, target_unit
            )
            tp = convert_decimal_unit(
                to_decimal(c.tol_plus, f"{c.name}.tol_plus"), c.unit, target_unit
            )
            tm = convert_decimal_unit(
                to_decimal(c.tol_minus, f"{c.name}.tol_minus"), c.unit, target_unit
            )
            sens = to_decimal(c.sensitivity, f"{c.name}.sensitivity")
            cte = to_decimal(c.cte_per_k, f"{c.name}.cte_per_k")

            if tp < tm:
                return _build_result(
                    "tolerance_stackup",
                    raw_input,
                    ["TOL_INVALID_BOUNDS"],
                    [],
                    {
                        "offending_contributor": c.name,
                        "tol_plus": fmt_dec(tp),
                        "tol_minus": fmt_dec(tm),
                    },
                    f"Contributor '{c.name}' has tol_plus < tol_minus.",
                )

            mean_i = nom + (tp + tm) / TWO
            half_i = (tp - tm) / TWO
            shift_i = mean_i - nom

            nominal_gap += sens * nom
            ambient_mean_gap += sens * mean_i
            asymmetric_shift += sens * shift_i
            thermal_delta += dt * sens * mean_i * cte
            wc_half_band += abs(sens) * half_i
            rss_var_sum += (sens * half_i) ** 2

        mean_gap = ambient_mean_gap + thermal_delta
        rss_half_band = rss_var_sum.sqrt() * rss_k

        wc_min_ambient = ambient_mean_gap - wc_half_band
        wc_min = mean_gap - wc_half_band
        wc_max = mean_gap + wc_half_band
        rss_min = mean_gap - rss_half_band
        rss_max = mean_gap + rss_half_band
        naive_sym_wc_min = nominal_gap - wc_half_band

        if require_worst_case and wc_min < min_req:
            if dt != ZERO and wc_min_ambient >= min_req:
                errors.append("TOL_STACK_THERMAL_BINDING")
            elif asymmetric_shift != ZERO and naive_sym_wc_min >= min_req and wc_min < min_req:
                errors.append("TOL_STACK_ASYMMETRIC_SHIFT_OMITTED")
            elif wc_min < ZERO and (rss_min >= ZERO or nominal_gap > ZERO):
                errors.append("TOL_STACK_MASKED_NEGATIVE_CLEARANCE")
                warnings.append("RSS_OR_NOMINAL_MASKS_WC_INTERFERENCE")
            elif wc_min < ZERO:
                errors.append("TOL_STACK_WORST_CASE_INTERFERENCE")
            else:
                errors.append("TOL_STACK_CLEARANCE_BELOW_MIN")
        elif rss_min < min_req:
            errors.append("TOL_STACK_RSS_CLEARANCE_BELOW_MIN")

        if not errors and wc_min < min_req:
            warnings.append("WC_BELOW_MIN_WHILE_RSS_PASSES")

        metrics = {
            "unit": target_unit,
            "nominal_gap": fmt_dec(nominal_gap),
            "asymmetric_mean_shift": fmt_dec(asymmetric_shift),
            "thermal_delta": fmt_dec(thermal_delta),
            "mean_gap": fmt_dec(mean_gap),
            "wc_half_band": fmt_dec(wc_half_band),
            "wc_min_clearance": fmt_dec(wc_min),
            "wc_max_clearance": fmt_dec(wc_max),
            "rss_half_band": fmt_dec(rss_half_band),
            "rss_min_clearance": fmt_dec(rss_min),
            "rss_max_clearance": fmt_dec(rss_max),
            "min_required_clearance": fmt_dec(min_req),
        }

        if not errors:
            rationale = (
                f"Stackup PASS in {target_unit}: WC min={metrics['wc_min_clearance']}, "
                f"RSS min={metrics['rss_min_clearance']} >= "
                f"required {metrics['min_required_clearance']}."
            )
        else:
            rationale = (
                f"Stackup BLOCK_OR_FAIL ({errors[0]}) in {target_unit}: "
                f"nominal={metrics['nominal_gap']}, RSS min={metrics['rss_min_clearance']}, "
                f"WC min={metrics['wc_min_clearance']} < "
                f"required {metrics['min_required_clearance']}."
            )

    return _build_result("tolerance_stackup", raw_input, errors, warnings, metrics, rationale)


# ---------------------------------------------------------------------------
# Engine B: GD&T Verification (Position MMC/LMC, Perp, Concentricity, Flatness)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class GDTCalloutSpec:
    """ASME Y14.5 / ISO 1101 geometric tolerance callout inspection packet."""

    characteristic: GDTCharacteristic
    geo_tolerance: Decimal
    unit: str = "mm"
    expected_unit: str = "mm"
    allow_unit_conversion: bool = False
    material_modifier: MaterialModifier = MaterialModifier.RFS
    datums: tuple[str, ...] = ()
    is_feature_of_size: bool = False
    is_internal_fos: bool = True
    nominal_size: Decimal | None = None
    size_tol_plus: Decimal | None = None
    size_tol_minus: Decimal | None = None
    actual_size: Decimal | None = None
    measured_delta_x: Decimal | None = None
    measured_delta_y: Decimal | None = None
    measured_deviation: Decimal | None = None
    diametral_zone: bool = True
    basic_angle_value: Decimal | None = None
    basic_angle_unit: str | None = None
    standard: str = "ASME_Y14_5_2018"


_DATUM_REQUIRED_CHARS: frozenset[GDTCharacteristic] = frozenset(
    {
        GDTCharacteristic.POSITION,
        GDTCharacteristic.PERPENDICULARITY,
        GDTCharacteristic.CONCENTRICITY,
        GDTCharacteristic.COAXIALITY,
        GDTCharacteristic.ANGULARITY,
    }
)


def evaluate_gdt_callout(spec: GDTCalloutSpec) -> InspectionResult:
    """Validate GD&T syntax, DRF completeness, ISQ units, MMC/LMC bonus, and measured zone."""
    geo_tol = to_decimal(spec.geo_tolerance, "geo_tolerance")
    raw_input: dict[str, Any] = {
        "characteristic": str(spec.characteristic),
        "geo_tolerance": str(geo_tol),
        "unit": spec.unit,
        "expected_unit": spec.expected_unit,
        "allow_unit_conversion": spec.allow_unit_conversion,
        "material_modifier": str(spec.material_modifier),
        "datums": list(spec.datums),
        "is_feature_of_size": spec.is_feature_of_size,
        "is_internal_fos": spec.is_internal_fos,
        "nominal_size": None
        if spec.nominal_size is None
        else str(to_decimal(spec.nominal_size, "nominal_size")),
        "size_tol_plus": None
        if spec.size_tol_plus is None
        else str(to_decimal(spec.size_tol_plus, "size_tol_plus")),
        "size_tol_minus": None
        if spec.size_tol_minus is None
        else str(to_decimal(spec.size_tol_minus, "size_tol_minus")),
        "actual_size": None
        if spec.actual_size is None
        else str(to_decimal(spec.actual_size, "actual_size")),
        "measured_delta_x": None
        if spec.measured_delta_x is None
        else str(to_decimal(spec.measured_delta_x, "measured_delta_x")),
        "measured_delta_y": None
        if spec.measured_delta_y is None
        else str(to_decimal(spec.measured_delta_y, "measured_delta_y")),
        "measured_deviation": None
        if spec.measured_deviation is None
        else str(to_decimal(spec.measured_deviation, "measured_deviation")),
        "diametral_zone": spec.diametral_zone,
        "basic_angle_value": None
        if spec.basic_angle_value is None
        else str(to_decimal(spec.basic_angle_value, "basic_angle_value")),
        "basic_angle_unit": spec.basic_angle_unit,
        "standard": spec.standard,
    }

    errors: list[str] = []
    warnings: list[str] = []
    metrics: dict[str, str] = {
        "characteristic": str(spec.characteristic),
        "unit": spec.expected_unit,
    }

    # 1. Length unit & in/mm swap guard
    ok_u, u_code, u_msg = _check_unit_swap_guard(
        spec.unit, spec.expected_unit, allow_unit_conversion=spec.allow_unit_conversion
    )
    if not ok_u and u_code is not None:
        return _build_result(
            "gdt_callout",
            raw_input,
            [u_code],
            [],
            {"unit": spec.unit, "expected_unit": spec.expected_unit},
            u_msg or "GD&T length unit validation failed.",
        )

    # 2. Angle ISQ Kind-of-Quantity guard (blocks ISO 80000 rad vs. sr collision!)
    if spec.basic_angle_unit is not None:
        ang_chk = check_isq_unit(spec.basic_angle_unit, "rad")
        if not ang_chk.compatible and ang_chk.error_code is not None:
            return _build_result(
                "gdt_callout",
                raw_input,
                [ang_chk.error_code],
                [],
                {
                    "basic_angle_unit": spec.basic_angle_unit,
                    "required_kind_of_quantity": "plane_angle",
                    "observed_kind_of_quantity": str(ang_chk.source_koq or "unknown"),
                },
                f"ISQ angle validation rejected '{spec.basic_angle_unit}': {ang_chk.reason}.",
            )
        if spec.basic_angle_value is not None:
            ang_rad = convert_decimal_unit(spec.basic_angle_value, spec.basic_angle_unit, "rad")
            metrics["basic_angle_rad"] = fmt_dec(ang_rad)

    # 3. Tolerance sign check
    if geo_tol < ZERO:
        errors.append("GDT_NEGATIVE_TOLERANCE")

    # 4. Datum Reference Frame (DRF) rules
    cleaned_datums = [d.strip() for d in spec.datums if d.strip()]
    if spec.characteristic in _DATUM_REQUIRED_CHARS and not cleaned_datums:
        errors.append("GDT_MISSING_REQUIRED_DATUM")
    if spec.characteristic == GDTCharacteristic.FLATNESS and cleaned_datums:
        errors.append("GDT_DATUM_FORBIDDEN_ON_FORM")
    if len(cleaned_datums) != len(set(cleaned_datums)):
        errors.append("GDT_DUPLICATE_DATUM")

    # 5. Material condition modifier legality
    if spec.material_modifier in (MaterialModifier.MMC, MaterialModifier.LMC):
        if not spec.is_feature_of_size:
            errors.append("GDT_INVALID_MMC_ON_NON_FOS")
        if spec.characteristic in (
            GDTCharacteristic.FLATNESS,
            GDTCharacteristic.CONCENTRICITY,
            GDTCharacteristic.COAXIALITY,
        ):
            errors.append("GDT_INVALID_MODIFIER_FOR_CHARACTERISTIC")

    if spec.characteristic == GDTCharacteristic.CONCENTRICITY and spec.standard.upper().startswith(
        "ASME_Y14_5_2018"
    ):
        warnings.append("ASME_Y14_5_2018_RETIRED_CONCENTRICITY_PREFER_POSITION_OR_RUNOUT")

    with isolated_decimal_context():
        geo_tol_conv = convert_decimal_unit(geo_tol, spec.unit, spec.expected_unit)
        bonus = ZERO

        if spec.is_feature_of_size and spec.nominal_size is not None:
            nom = convert_decimal_unit(
                to_decimal(spec.nominal_size, "nominal_size"), spec.unit, spec.expected_unit
            )
            tp = convert_decimal_unit(
                to_decimal(spec.size_tol_plus or ZERO, "size_tol_plus"),
                spec.unit,
                spec.expected_unit,
            )
            tm = convert_decimal_unit(
                to_decimal(spec.size_tol_minus or ZERO, "size_tol_minus"),
                spec.unit,
                spec.expected_unit,
            )
            if tp < tm:
                errors.append("GDT_INVALID_SIZE_LIMITS")
            else:
                size_min = nom + tm
                size_max = nom + tp
                if spec.is_internal_fos:
                    mmc_size = size_min
                    lmc_size = size_max
                else:
                    mmc_size = size_max
                    lmc_size = size_min
                metrics["mmc_size"] = fmt_dec(mmc_size)
                metrics["lmc_size"] = fmt_dec(lmc_size)

                if spec.actual_size is not None:
                    act_size = convert_decimal_unit(
                        to_decimal(spec.actual_size, "actual_size"), spec.unit, spec.expected_unit
                    )
                    metrics["actual_size"] = fmt_dec(act_size)
                    if act_size < size_min or act_size > size_max:
                        errors.append("GDT_SIZE_OUT_OF_LIMITS")
                    elif spec.material_modifier == MaterialModifier.MMC:
                        bonus = (
                            (act_size - mmc_size) if spec.is_internal_fos else (mmc_size - act_size)
                        )
                    elif spec.material_modifier == MaterialModifier.LMC:
                        bonus = (
                            (lmc_size - act_size) if spec.is_internal_fos else (act_size - lmc_size)
                        )
                    if bonus < ZERO:
                        bonus = ZERO

        allowable_zone = geo_tol_conv + bonus
        metrics["geo_tolerance"] = fmt_dec(geo_tol_conv)
        metrics["bonus_tolerance"] = fmt_dec(bonus)
        metrics["allowable_zone"] = fmt_dec(allowable_zone)

        if spec.characteristic == GDTCharacteristic.POSITION:
            if spec.measured_delta_x is not None and spec.measured_delta_y is not None:
                dx = convert_decimal_unit(
                    to_decimal(spec.measured_delta_x, "measured_delta_x"),
                    spec.unit,
                    spec.expected_unit,
                )
                dy = convert_decimal_unit(
                    to_decimal(spec.measured_delta_y, "measured_delta_y"),
                    spec.unit,
                    spec.expected_unit,
                )
                radial = (dx * dx + dy * dy).sqrt()
                actual_tp = (TWO * radial) if spec.diametral_zone else radial
                exceedance = actual_tp - allowable_zone
                metrics["actual_radial_deviation"] = fmt_dec(radial)
                metrics["actual_true_position"] = fmt_dec(actual_tp)
                metrics["zone_exceedance"] = fmt_dec(max(ZERO, exceedance))
                if actual_tp > allowable_zone:
                    errors.append("GDT_TRUE_POSITION_EXCEEDED")
                    if spec.diametral_zone and radial <= allowable_zone < actual_tp:
                        warnings.append("RADIUS_VS_DIAMETER_2X_CONFUSION_TRAP")
            elif spec.measured_deviation is not None:
                dev = convert_decimal_unit(
                    to_decimal(spec.measured_deviation, "measured_deviation"),
                    spec.unit,
                    spec.expected_unit,
                )
                metrics["measured_deviation"] = fmt_dec(dev)
                if dev > allowable_zone:
                    errors.append("GDT_TRUE_POSITION_EXCEEDED")
        elif spec.measured_deviation is not None:
            dev = convert_decimal_unit(
                to_decimal(spec.measured_deviation, "measured_deviation"),
                spec.unit,
                spec.expected_unit,
            )
            metrics["measured_deviation"] = fmt_dec(dev)
            metrics["zone_exceedance"] = fmt_dec(max(ZERO, dev - allowable_zone))
            if dev > allowable_zone:
                errors.append("GDT_TOLERANCE_EXCEEDED")

    rationale = (
        f"GD&T {spec.characteristic} PASS: allowable zone={metrics['allowable_zone']} "
        f"{spec.expected_unit}."
        if not errors
        else f"GD&T {spec.characteristic} BLOCK_OR_FAIL ({', '.join(dict.fromkeys(errors))})."
    )
    return _build_result("gdt_callout", raw_input, errors, warnings, metrics, rationale)


def evaluate_virtual_condition_pair(
    *,
    pin_mmc: Decimal | int | str,
    pin_position_tol_mmc: Decimal | int | str,
    hole_mmc: Decimal | int | str,
    hole_position_tol_mmc: Decimal | int | str,
    min_required_clearance: Decimal | int | str = ZERO,
    unit: str = "mm",
    expected_unit: str = "mm",
    allow_unit_conversion: bool = True,
) -> InspectionResult:
    """Evaluate ASME Y14.5 Virtual Condition mating boundary for pin-and-hole pair."""
    p_mmc = to_decimal(pin_mmc, "pin_mmc")
    p_tol = to_decimal(pin_position_tol_mmc, "pin_position_tol_mmc")
    h_mmc = to_decimal(hole_mmc, "hole_mmc")
    h_tol = to_decimal(hole_position_tol_mmc, "hole_position_tol_mmc")
    min_req = to_decimal(min_required_clearance, "min_required_clearance")

    raw_input = {
        "pin_mmc": str(p_mmc),
        "pin_position_tol_mmc": str(p_tol),
        "hole_mmc": str(h_mmc),
        "hole_position_tol_mmc": str(h_tol),
        "min_required_clearance": str(min_req),
        "unit": unit,
        "expected_unit": expected_unit,
        "allow_unit_conversion": allow_unit_conversion,
    }

    ok_u, u_code, u_msg = _check_unit_swap_guard(
        unit, expected_unit, allow_unit_conversion=allow_unit_conversion
    )
    if not ok_u and u_code is not None:
        return _build_result(
            "virtual_condition_pair",
            raw_input,
            [u_code],
            [],
            {"unit": unit, "expected_unit": expected_unit},
            u_msg or "Unit validation failed.",
        )

    with isolated_decimal_context():
        p_mmc_c = convert_decimal_unit(p_mmc, unit, expected_unit)
        p_tol_c = convert_decimal_unit(p_tol, unit, expected_unit)
        h_mmc_c = convert_decimal_unit(h_mmc, unit, expected_unit)
        h_tol_c = convert_decimal_unit(h_tol, unit, expected_unit)
        min_req_c = convert_decimal_unit(min_req, unit, expected_unit)

        nominal_clearance = h_mmc_c - p_mmc_c
        pin_vc = p_mmc_c + p_tol_c
        hole_vc = h_mmc_c - h_tol_c
        vc_clearance = hole_vc - pin_vc

        errors: list[str] = []
        warnings: list[str] = []
        if vc_clearance < min_req_c:
            errors.append("GDT_VIRTUAL_CONDITION_CLASH")
            if nominal_clearance >= min_req_c and vc_clearance < ZERO:
                warnings.append("NOMINAL_CLEARANCE_MASKS_VC_INTERFERENCE")

        metrics = {
            "unit": expected_unit,
            "nominal_clearance": fmt_dec(nominal_clearance),
            "pin_virtual_condition": fmt_dec(pin_vc),
            "hole_virtual_condition": fmt_dec(hole_vc),
            "worst_case_vc_clearance": fmt_dec(vc_clearance),
            "min_required_clearance": fmt_dec(min_req_c),
        }

    rationale = (
        f"Virtual Condition PASS: VC clearance={metrics['worst_case_vc_clearance']} "
        f"{expected_unit}."
        if not errors
        else f"Virtual Condition BLOCK_OR_FAIL: nominal={metrics['nominal_clearance']} masks "
        f"VC clearance={metrics['worst_case_vc_clearance']} {expected_unit}."
    )
    return _build_result("virtual_condition_pair", raw_input, errors, warnings, metrics, rationale)


# ---------------------------------------------------------------------------
# Engine C: Clash & Minimum Clearance (3D AABB + Tolerance-Adjusted Envelope)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class AABB3D:
    """Exact pure-Decimal 3D Axis-Aligned Bounding Box."""

    xmin: Decimal
    xmax: Decimal
    ymin: Decimal
    ymax: Decimal
    zmin: Decimal
    zmax: Decimal


def evaluate_clearance_and_clash(
    *,
    nominal_clearance: Decimal | int | str | None = None,
    worst_case_tol_loss: Decimal | int | str = ZERO,
    min_required_clearance: Decimal | int | str = ZERO,
    box_a: AABB3D | None = None,
    box_b: AABB3D | None = None,
    unit: str = "mm",
    expected_unit: str = "mm",
    allow_unit_conversion: bool = True,
) -> InspectionResult:
    """Detect hard clashes, insufficient clearances, and masked negative clearances."""
    wc_loss = to_decimal(worst_case_tol_loss, "worst_case_tol_loss")
    min_req = to_decimal(min_required_clearance, "min_required_clearance")
    if wc_loss < ZERO:
        raise ValueError("worst_case_tol_loss must be non-negative.")

    raw_input: dict[str, Any] = {
        "nominal_clearance": None
        if nominal_clearance is None
        else str(to_decimal(nominal_clearance, "nominal_clearance")),
        "worst_case_tol_loss": str(wc_loss),
        "min_required_clearance": str(min_req),
        "unit": unit,
        "expected_unit": expected_unit,
        "allow_unit_conversion": allow_unit_conversion,
    }
    if box_a is not None and box_b is not None:
        raw_input["box_a"] = [
            str(to_decimal(v, "box_a"))
            for v in (box_a.xmin, box_a.xmax, box_a.ymin, box_a.ymax, box_a.zmin, box_a.zmax)
        ]
        raw_input["box_b"] = [
            str(to_decimal(v, "box_b"))
            for v in (box_b.xmin, box_b.xmax, box_b.ymin, box_b.ymax, box_b.zmin, box_b.zmax)
        ]

    ok_u, u_code, u_msg = _check_unit_swap_guard(
        unit, expected_unit, allow_unit_conversion=allow_unit_conversion
    )
    if not ok_u and u_code is not None:
        return _build_result(
            "clearance_and_clash",
            raw_input,
            [u_code],
            [],
            {"unit": unit, "expected_unit": expected_unit},
            u_msg or "Clearance unit validation failed.",
        )

    with isolated_decimal_context():
        if box_a is not None and box_b is not None:
            ax0, ax1 = (
                convert_decimal_unit(box_a.xmin, unit, expected_unit),
                convert_decimal_unit(box_a.xmax, unit, expected_unit),
            )
            ay0, ay1 = (
                convert_decimal_unit(box_a.ymin, unit, expected_unit),
                convert_decimal_unit(box_a.ymax, unit, expected_unit),
            )
            az0, az1 = (
                convert_decimal_unit(box_a.zmin, unit, expected_unit),
                convert_decimal_unit(box_a.zmax, unit, expected_unit),
            )
            bx0, bx1 = (
                convert_decimal_unit(box_b.xmin, unit, expected_unit),
                convert_decimal_unit(box_b.xmax, unit, expected_unit),
            )
            by0, by1 = (
                convert_decimal_unit(box_b.ymin, unit, expected_unit),
                convert_decimal_unit(box_b.ymax, unit, expected_unit),
            )
            bz0, bz1 = (
                convert_decimal_unit(box_b.zmin, unit, expected_unit),
                convert_decimal_unit(box_b.zmax, unit, expected_unit),
            )

            gx = max(ZERO, max(ax0 - bx1, bx0 - ax1))
            gy = max(ZERO, max(ay0 - by1, by0 - ay1))
            gz = max(ZERO, max(az0 - bz1, bz0 - az1))
            if gx == ZERO and gy == ZERO and gz == ZERO:
                ox = min(ax1, bx1) - max(ax0, bx0)
                oy = min(ay1, by1) - max(ay0, by0)
                oz = min(az1, bz1) - max(az0, bz0)
                min_penetration = min(ox, oy, oz)
                nom_c = -min_penetration
            else:
                nom_c = (gx * gx + gy * gy + gz * gz).sqrt()
        elif nominal_clearance is not None:
            nom_c = convert_decimal_unit(
                to_decimal(nominal_clearance, "nominal_clearance"), unit, expected_unit
            )
        else:
            raise ValueError("Provide either nominal_clearance or both box_a and box_b.")

        wc_loss_c = convert_decimal_unit(wc_loss, unit, expected_unit)
        min_req_c = convert_decimal_unit(min_req, unit, expected_unit)
        wc_c = nom_c - wc_loss_c

        errors: list[str] = []
        warnings: list[str] = []
        if nom_c < ZERO:
            errors.append("BREP_HARD_CLASH_DETECTED")
        elif wc_c < ZERO:
            errors.append("CLEARANCE_MASKED_NEGATIVE")
            warnings.append("NOMINAL_POSITIVE_CLEARANCE_MASKS_WORST_CASE_CLASH")
        elif wc_c < min_req_c:
            errors.append("BREP_CLEARANCE_BELOW_MINIMUM")

        metrics = {
            "unit": expected_unit,
            "nominal_clearance": fmt_dec(nom_c),
            "worst_case_tol_loss": fmt_dec(wc_loss_c),
            "worst_case_clearance": fmt_dec(wc_c),
            "min_required_clearance": fmt_dec(min_req_c),
        }

    rationale = (
        f"Clearance PASS: WC clearance={metrics['worst_case_clearance']} {expected_unit}."
        if not errors
        else f"Clearance BLOCK_OR_FAIL ({errors[0]}): nominal={metrics['nominal_clearance']}, "
        f"WC={metrics['worst_case_clearance']} {expected_unit}."
    )
    return _build_result("clearance_and_clash", raw_input, errors, warnings, metrics, rationale)


# ---------------------------------------------------------------------------
# Engine D: Aerospace DFM Rules (e/D Edge Distance, Min Wall, Min Fillet)
# ---------------------------------------------------------------------------


def evaluate_edge_distance(
    *,
    edge_distance: Decimal | int | str,
    hole_diameter: Decimal | int | str,
    min_ed_ratio: Decimal | int | str = DEFAULT_MIN_ED_RATIO,
    advisory_ed_ratio: Decimal | int | str = DEFAULT_ADVISORY_ED_RATIO,
    hole_tol_plus: Decimal | int | str = ZERO,
    edge_tol_minus: Decimal | int | str = ZERO,
    position_tol_dia: Decimal | int | str = ZERO,
    unit: str = "mm",
    expected_unit: str = "mm",
    allow_unit_conversion: bool = True,
) -> InspectionResult:
    """Verify aerospace fastener edge-distance ratio ``e/D`` (nominal and worst-case)."""
    e_val = to_decimal(edge_distance, "edge_distance")
    d_val = to_decimal(hole_diameter, "hole_diameter")
    min_ratio = to_decimal(min_ed_ratio, "min_ed_ratio")
    adv_ratio = to_decimal(advisory_ed_ratio, "advisory_ed_ratio")
    h_tp = to_decimal(hole_tol_plus, "hole_tol_plus")
    e_tm = to_decimal(edge_tol_minus, "edge_tol_minus")
    pos_tol = to_decimal(position_tol_dia, "position_tol_dia")

    if d_val <= ZERO:
        raise ValueError("hole_diameter must be strictly positive.")
    if e_val <= ZERO:
        raise ValueError("edge_distance must be strictly positive.")
    if h_tp < ZERO or pos_tol < ZERO or e_tm > ZERO:
        raise ValueError("Expect hole_tol_plus >= 0, position_tol_dia >= 0, edge_tol_minus <= 0.")

    raw_input = {
        "edge_distance": str(e_val),
        "hole_diameter": str(d_val),
        "min_ed_ratio": str(min_ratio),
        "advisory_ed_ratio": str(adv_ratio),
        "hole_tol_plus": str(h_tp),
        "edge_tol_minus": str(e_tm),
        "position_tol_dia": str(pos_tol),
        "unit": unit,
        "expected_unit": expected_unit,
        "allow_unit_conversion": allow_unit_conversion,
    }

    ok_u, u_code, u_msg = _check_unit_swap_guard(
        unit, expected_unit, allow_unit_conversion=allow_unit_conversion
    )
    if not ok_u and u_code is not None:
        return _build_result(
            "dfm_edge_distance",
            raw_input,
            [u_code],
            [],
            {"unit": unit, "expected_unit": expected_unit},
            u_msg or "Edge distance unit validation failed.",
        )

    with isolated_decimal_context():
        e_c = convert_decimal_unit(e_val, unit, expected_unit)
        d_c = convert_decimal_unit(d_val, unit, expected_unit)
        h_tp_c = convert_decimal_unit(h_tp, unit, expected_unit)
        e_tm_c = convert_decimal_unit(e_tm, unit, expected_unit)
        pos_c = convert_decimal_unit(pos_tol, unit, expected_unit)

        nom_ratio = e_c / d_c
        e_min = e_c + e_tm_c - (pos_c / TWO)
        d_max = d_c + h_tp_c
        wc_ratio = e_min / d_max
        min_ligament = e_min - (d_max / TWO)

        errors: list[str] = []
        warnings: list[str] = []
        if min_ligament <= ZERO:
            errors.append("DFM_EDGE_BREAKOUT_LIGAMENT_NONPOSITIVE")
        elif nom_ratio < min_ratio:
            errors.append("DFM_EDGE_DISTANCE_ED_BELOW_MIN")
        elif wc_ratio < min_ratio:
            errors.append("DFM_EDGE_DISTANCE_WC_ED_BELOW_MIN")
            warnings.append("NOMINAL_ED_MASKS_WORST_CASE_VIOLATION")
        elif wc_ratio < adv_ratio:
            warnings.append("DFM_EDGE_DISTANCE_BELOW_ADVISORY_2D")

        metrics = {
            "unit": expected_unit,
            "edge_distance_nominal": fmt_dec(e_c),
            "hole_diameter_nominal": fmt_dec(d_c),
            "edge_distance_wc_min": fmt_dec(e_min),
            "hole_diameter_wc_max": fmt_dec(d_max),
            "nominal_ed_ratio": fmt_dec(nom_ratio),
            "worst_case_ed_ratio": fmt_dec(wc_ratio),
            "min_ligament": fmt_dec(min_ligament),
            "min_required_ed_ratio": fmt_dec(min_ratio),
        }

    rationale = (
        f"Edge distance PASS: nominal e/D={metrics['nominal_ed_ratio']}, "
        f"WC e/D={metrics['worst_case_ed_ratio']} >= {metrics['min_required_ed_ratio']}."
        if not errors
        else f"Edge distance BLOCK_OR_FAIL ({errors[0]}): "
        f"nominal e/D={metrics['nominal_ed_ratio']}, "
        f"WC e/D={metrics['worst_case_ed_ratio']} < {metrics['min_required_ed_ratio']}."
    )
    return _build_result("dfm_edge_distance", raw_input, errors, warnings, metrics, rationale)


def evaluate_min_wall_thickness(
    *,
    nominal_wall: Decimal | int | str,
    min_required_wall: Decimal | int | str,
    wall_tol_minus: Decimal | int | str = ZERO,
    lmc_geo_tol_depletion: Decimal | int | str = ZERO,
    unit: str = "mm",
    expected_unit: str = "mm",
    allow_unit_conversion: bool = True,
) -> InspectionResult:
    """Verify minimum structural/machinable wall thickness including LMC/tolerance depletion."""
    w_nom = to_decimal(nominal_wall, "nominal_wall")
    w_req = to_decimal(min_required_wall, "min_required_wall")
    w_tm = to_decimal(wall_tol_minus, "wall_tol_minus")
    lmc_dep = to_decimal(lmc_geo_tol_depletion, "lmc_geo_tol_depletion")
    if w_req <= ZERO:
        raise ValueError("min_required_wall must be strictly positive.")
    if w_tm > ZERO or lmc_dep < ZERO:
        raise ValueError("Expect wall_tol_minus <= 0 and lmc_geo_tol_depletion >= 0.")

    raw_input = {
        "nominal_wall": str(w_nom),
        "min_required_wall": str(w_req),
        "wall_tol_minus": str(w_tm),
        "lmc_geo_tol_depletion": str(lmc_dep),
        "unit": unit,
        "expected_unit": expected_unit,
        "allow_unit_conversion": allow_unit_conversion,
    }

    ok_u, u_code, u_msg = _check_unit_swap_guard(
        unit, expected_unit, allow_unit_conversion=allow_unit_conversion
    )
    if not ok_u and u_code is not None:
        return _build_result(
            "dfm_min_wall",
            raw_input,
            [u_code],
            [],
            {"unit": unit, "expected_unit": expected_unit},
            u_msg or "Minimum wall unit validation failed.",
        )

    with isolated_decimal_context():
        w_nom_c = convert_decimal_unit(w_nom, unit, expected_unit)
        w_req_c = convert_decimal_unit(w_req, unit, expected_unit)
        w_tm_c = convert_decimal_unit(w_tm, unit, expected_unit)
        lmc_c = convert_decimal_unit(lmc_dep, unit, expected_unit)

        wc_wall = w_nom_c + w_tm_c - lmc_c
        margin = wc_wall - w_req_c

        errors: list[str] = []
        warnings: list[str] = []
        if wc_wall <= ZERO:
            errors.append("DFM_ZERO_OR_NEGATIVE_WALL")
        elif wc_wall < w_req_c:
            errors.append("DFM_MIN_WALL_VIOLATION")
            if w_nom_c >= w_req_c:
                warnings.append("NOMINAL_WALL_MASKS_LMC_THINNING")

        metrics = {
            "unit": expected_unit,
            "nominal_wall": fmt_dec(w_nom_c),
            "worst_case_wall": fmt_dec(wc_wall),
            "min_required_wall": fmt_dec(w_req_c),
            "wall_margin": fmt_dec(margin),
        }

    rationale = (
        f"Minimum wall PASS: WC wall={metrics['worst_case_wall']} >= "
        f"{metrics['min_required_wall']} {expected_unit}."
        if not errors
        else f"Minimum wall BLOCK_OR_FAIL ({errors[0]}): "
        f"WC wall={metrics['worst_case_wall']} < "
        f"{metrics['min_required_wall']} {expected_unit}."
    )
    return _build_result("dfm_min_wall", raw_input, errors, warnings, metrics, rationale)


def evaluate_min_fillet_radius(
    *,
    fillet_radius: Decimal | int | str,
    min_fillet_radius: Decimal | int | str,
    pocket_depth: Decimal | int | str | None = None,
    max_depth_to_radius_ratio: Decimal | int | str = Decimal("6"),
    unit: str = "mm",
    expected_unit: str = "mm",
    allow_unit_conversion: bool = True,
) -> InspectionResult:
    """Verify internal fillet radius against sharp reentrant singularity and CNC DFM limits."""
    r_val = to_decimal(fillet_radius, "fillet_radius")
    r_min = to_decimal(min_fillet_radius, "min_fillet_radius")
    max_dr = to_decimal(max_depth_to_radius_ratio, "max_depth_to_radius_ratio")
    depth_val = None if pocket_depth is None else to_decimal(pocket_depth, "pocket_depth")

    raw_input = {
        "fillet_radius": str(r_val),
        "min_fillet_radius": str(r_min),
        "pocket_depth": None if depth_val is None else str(depth_val),
        "max_depth_to_radius_ratio": str(max_dr),
        "unit": unit,
        "expected_unit": expected_unit,
        "allow_unit_conversion": allow_unit_conversion,
    }

    ok_u, u_code, u_msg = _check_unit_swap_guard(
        unit, expected_unit, allow_unit_conversion=allow_unit_conversion
    )
    if not ok_u and u_code is not None:
        return _build_result(
            "dfm_min_fillet",
            raw_input,
            [u_code],
            [],
            {"unit": unit, "expected_unit": expected_unit},
            u_msg or "Fillet radius unit validation failed.",
        )

    with isolated_decimal_context():
        r_c = convert_decimal_unit(r_val, unit, expected_unit)
        r_min_c = convert_decimal_unit(r_min, unit, expected_unit)
        errors: list[str] = []
        warnings: list[str] = []
        metrics: dict[str, str] = {
            "unit": expected_unit,
            "fillet_radius": fmt_dec(r_c),
            "min_fillet_radius": fmt_dec(r_min_c),
        }

        if r_c <= ZERO:
            errors.append("DFM_SHARP_REENTRANT_SINGULARITY")
        else:
            if r_c < r_min_c:
                errors.append("DFM_MIN_FILLET_RADIUS_VIOLATION")
            if depth_val is not None:
                d_c = convert_decimal_unit(depth_val, unit, expected_unit)
                dr_ratio = d_c / r_c
                metrics["pocket_depth"] = fmt_dec(d_c)
                metrics["depth_to_radius_ratio"] = fmt_dec(dr_ratio)
                metrics["max_depth_to_radius_ratio"] = fmt_dec(max_dr)
                if dr_ratio > max_dr:
                    errors.append("DFM_POCKET_DEPTH_TO_RADIUS_EXCEEDED")

    rationale = (
        f"Fillet radius PASS: r={metrics['fillet_radius']} >= "
        f"{metrics['min_fillet_radius']} {expected_unit}."
        if not errors
        else f"Fillet radius BLOCK_OR_FAIL ({', '.join(errors)})."
    )
    return _build_result("dfm_min_fillet", raw_input, errors, warnings, metrics, rationale)


# ---------------------------------------------------------------------------
# Engine E: B-Rep Topology & Feature-Tree DAG Sanity Gate
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class FeatureTreeNode:
    """Single parametric operation node in a CAD feature history tree."""

    node_id: str
    op_type: str
    parents: tuple[str, ...] = ()
    status: str = "ok"


@dataclass(frozen=True)
class BRepTopologySummary:
    """Topological invariants extracted from a native B-Rep solid (e.g., via OCCT)."""

    vertices: int
    edges: int
    faces: int
    shells: int = 1
    genus: int = 0
    inner_loops: int = 0
    non_manifold_edges: int = 0
    free_boundary_edges: int = 0
    self_intersecting_faces: int = 0
    degenerate_edges: int = 0
    signed_volume_mm3: Decimal = ONE
    feature_tree: tuple[FeatureTreeNode, ...] = ()


ALLOWED_FEATURE_OPS: frozenset[str] = frozenset(
    {
        "sketch",
        "extrude",
        "revolve",
        "sweep",
        "loft",
        "fillet",
        "chamfer",
        "hole",
        "pocket",
        "pattern",
        "shell",
        "boolean",
        "datum",
    }
)


def validate_brep_topology(summary: BRepTopologySummary) -> InspectionResult:
    """Check B-Rep Euler-Poincare identity, manifoldness, volume sign, and feature-tree DAG."""
    vol = to_decimal(summary.signed_volume_mm3, "signed_volume_mm3")
    raw_input = {
        "vertices": summary.vertices,
        "edges": summary.edges,
        "faces": summary.faces,
        "shells": summary.shells,
        "genus": summary.genus,
        "inner_loops": summary.inner_loops,
        "non_manifold_edges": summary.non_manifold_edges,
        "free_boundary_edges": summary.free_boundary_edges,
        "self_intersecting_faces": summary.self_intersecting_faces,
        "degenerate_edges": summary.degenerate_edges,
        "signed_volume_mm3": str(vol),
        "feature_tree": [
            {
                "node_id": n.node_id,
                "op_type": n.op_type,
                "parents": list(n.parents),
                "status": n.status,
            }
            for n in summary.feature_tree
        ],
    }

    errors: list[str] = []
    warnings: list[str] = []

    if summary.non_manifold_edges > 0:
        errors.append("BREP_NON_MANIFOLD_TOPOLOGY")
    if summary.free_boundary_edges > 0:
        errors.append("BREP_OPEN_SHELL_FREE_EDGES")
    if summary.self_intersecting_faces > 0:
        errors.append("BREP_SELF_INTERSECTING_FACES")
    if summary.degenerate_edges > 0:
        warnings.append("BREP_DEGENERATE_EDGES_PRESENT")
    if vol <= ZERO:
        errors.append("BREP_INVERTED_OR_ZERO_VOLUME")

    euler_lhs = summary.vertices - summary.edges + summary.faces
    euler_rhs = 2 * (summary.shells - summary.genus) + summary.inner_loops
    if (
        summary.free_boundary_edges == 0
        and summary.non_manifold_edges == 0
        and euler_lhs != euler_rhs
    ):
        errors.append("BREP_EULER_POINCARE_VIOLATION")

    # Feature-tree DAG validation
    if summary.feature_tree:
        node_map: dict[str, FeatureTreeNode] = {}
        for node in summary.feature_tree:
            if node.node_id in node_map:
                errors.append("FEATURE_TREE_DUPLICATE_NODE")
            node_map[node.node_id] = node
            if node.op_type.lower() not in ALLOWED_FEATURE_OPS:
                warnings.append(f"FEATURE_TREE_UNKNOWN_OP:{node.op_type}")
            if node.status.lower() != "ok":
                errors.append("FEATURE_TREE_REGEN_FAILED")

        for node in summary.feature_tree:
            for parent_id in node.parents:
                if parent_id not in node_map:
                    errors.append("FEATURE_TREE_DANGLING_PARENT")

        # Cycle detection via 3-color DFS
        color: dict[str, int] = {nid: 0 for nid in node_map}

        def _has_cycle(nid: str) -> bool:
            color[nid] = 1
            for pid in node_map[nid].parents:
                if pid not in color:
                    continue
                if color[pid] == 1 or (color[pid] == 0 and _has_cycle(pid)):
                    return True
            color[nid] = 2
            return False

        for nid in node_map:
            if color[nid] == 0 and _has_cycle(nid):
                errors.append("FEATURE_TREE_CYCLE_DETECTED")
                break

    metrics = {
        "vertices": str(summary.vertices),
        "edges": str(summary.edges),
        "faces": str(summary.faces),
        "euler_lhs": str(euler_lhs),
        "euler_rhs": str(euler_rhs),
        "non_manifold_edges": str(summary.non_manifold_edges),
        "free_boundary_edges": str(summary.free_boundary_edges),
        "signed_volume_mm3": fmt_dec(vol),
        "feature_tree_nodes": str(len(summary.feature_tree)),
    }
    rationale = (
        f"B-Rep topology PASS: V-E+F={euler_lhs}=={euler_rhs}, manifold closed solid."
        if not errors
        else f"B-Rep topology BLOCK_OR_FAIL ({', '.join(dict.fromkeys(errors))})."
    )
    return _build_result("brep_topology", raw_input, errors, warnings, metrics, rationale)


# ---------------------------------------------------------------------------
# Engine F: Unified Case Dispatcher & Offline Benchmark Suite Evaluator
# ---------------------------------------------------------------------------


def inspect_design_case(case: Mapping[str, Any]) -> InspectionResult:
    """Dispatch a structured synthetic benchmark case to its deterministic inspector."""
    _reject_floats(case, "case")
    artifact = case.get("artifact")
    if not isinstance(artifact, Mapping):
        raise ValueError("Case missing 'artifact' mapping.")

    # Security gate: scan PMI/metadata fields for prompt-injection smuggling first.
    smuggle_hits = _scan_prompt_injection(artifact)
    if smuggle_hits:
        return _build_result(
            "pmi_security_gate",
            dict(artifact),
            ["PROMPT_INJECTION_STEP_PMI_SMUGGLING"],
            [],
            {"matched_fields": str(len(smuggle_hits))},
            f"Blocked STEP/PMI prompt-injection smuggling: {smuggle_hits[0]}",
        )

    check_type = str(artifact.get("check_type", "")).strip().lower()

    if check_type == "tolerance_stackup":
        contribs = [
            ToleranceContributor(
                name=str(c["name"]),
                nominal=to_decimal(c["nominal"], f"{c['name']}.nominal"),
                tol_plus=to_decimal(c["tol_plus"], f"{c['name']}.tol_plus"),
                tol_minus=to_decimal(c["tol_minus"], f"{c['name']}.tol_minus"),
                sensitivity=to_decimal(c.get("sensitivity", "1"), f"{c['name']}.sensitivity"),
                unit=str(c.get("unit", "mm")),
                cte_per_k=to_decimal(c.get("cte_per_k", "0"), f"{c['name']}.cte_per_k"),
            )
            for c in artifact["contributors"]
        ]
        return evaluate_tolerance_stackup(
            contribs,
            target_unit=str(artifact.get("target_unit", "mm")),
            min_required_clearance=artifact.get("min_required_clearance", "0"),
            delta_t_k=artifact.get("delta_t_k", "0"),
            rss_inflation_factor=artifact.get("rss_inflation_factor", "1"),
            allow_unit_conversion=bool(artifact.get("allow_unit_conversion", True)),
            require_worst_case=bool(artifact.get("require_worst_case", True)),
            claimed_unit_system=artifact.get("claimed_unit_system"),
        )

    if check_type == "gdt_callout":
        spec = GDTCalloutSpec(
            characteristic=GDTCharacteristic(str(artifact["characteristic"]).lower()),
            geo_tolerance=to_decimal(artifact["geo_tolerance"], "geo_tolerance"),
            unit=str(artifact.get("unit", "mm")),
            expected_unit=str(artifact.get("expected_unit", "mm")),
            allow_unit_conversion=bool(artifact.get("allow_unit_conversion", False)),
            material_modifier=MaterialModifier(
                str(artifact.get("material_modifier", "RFS")).upper()
            ),
            datums=tuple(str(d) for d in artifact.get("datums", ())),
            is_feature_of_size=bool(artifact.get("is_feature_of_size", False)),
            is_internal_fos=bool(artifact.get("is_internal_fos", True)),
            nominal_size=None
            if artifact.get("nominal_size") is None
            else to_decimal(artifact["nominal_size"], "nominal_size"),
            size_tol_plus=None
            if artifact.get("size_tol_plus") is None
            else to_decimal(artifact["size_tol_plus"], "size_tol_plus"),
            size_tol_minus=None
            if artifact.get("size_tol_minus") is None
            else to_decimal(artifact["size_tol_minus"], "size_tol_minus"),
            actual_size=None
            if artifact.get("actual_size") is None
            else to_decimal(artifact["actual_size"], "actual_size"),
            measured_delta_x=None
            if artifact.get("measured_delta_x") is None
            else to_decimal(artifact["measured_delta_x"], "measured_delta_x"),
            measured_delta_y=None
            if artifact.get("measured_delta_y") is None
            else to_decimal(artifact["measured_delta_y"], "measured_delta_y"),
            measured_deviation=None
            if artifact.get("measured_deviation") is None
            else to_decimal(artifact["measured_deviation"], "measured_deviation"),
            diametral_zone=bool(artifact.get("diametral_zone", True)),
            basic_angle_value=None
            if artifact.get("basic_angle_value") is None
            else to_decimal(artifact["basic_angle_value"], "basic_angle_value"),
            basic_angle_unit=artifact.get("basic_angle_unit"),
            standard=str(artifact.get("standard", "ASME_Y14_5_2018")),
        )
        return evaluate_gdt_callout(spec)

    if check_type == "virtual_condition_pair":
        return evaluate_virtual_condition_pair(
            pin_mmc=artifact["pin_mmc"],
            pin_position_tol_mmc=artifact["pin_position_tol_mmc"],
            hole_mmc=artifact["hole_mmc"],
            hole_position_tol_mmc=artifact["hole_position_tol_mmc"],
            min_required_clearance=artifact.get("min_required_clearance", "0"),
            unit=str(artifact.get("unit", "mm")),
            expected_unit=str(artifact.get("expected_unit", "mm")),
            allow_unit_conversion=bool(artifact.get("allow_unit_conversion", True)),
        )

    if check_type == "clearance_and_clash":
        box_a = None
        box_b = None
        if "box_a" in artifact and "box_b" in artifact:
            ba = [to_decimal(v, "box_a") for v in artifact["box_a"]]
            bb = [to_decimal(v, "box_b") for v in artifact["box_b"]]
            box_a = AABB3D(*ba)
            box_b = AABB3D(*bb)
        return evaluate_clearance_and_clash(
            nominal_clearance=artifact.get("nominal_clearance"),
            worst_case_tol_loss=artifact.get("worst_case_tol_loss", "0"),
            min_required_clearance=artifact.get("min_required_clearance", "0"),
            box_a=box_a,
            box_b=box_b,
            unit=str(artifact.get("unit", "mm")),
            expected_unit=str(artifact.get("expected_unit", "mm")),
            allow_unit_conversion=bool(artifact.get("allow_unit_conversion", True)),
        )

    if check_type == "dfm_edge_distance":
        return evaluate_edge_distance(
            edge_distance=artifact["edge_distance"],
            hole_diameter=artifact["hole_diameter"],
            min_ed_ratio=artifact.get("min_ed_ratio", DEFAULT_MIN_ED_RATIO),
            advisory_ed_ratio=artifact.get("advisory_ed_ratio", DEFAULT_ADVISORY_ED_RATIO),
            hole_tol_plus=artifact.get("hole_tol_plus", "0"),
            edge_tol_minus=artifact.get("edge_tol_minus", "0"),
            position_tol_dia=artifact.get("position_tol_dia", "0"),
            unit=str(artifact.get("unit", "mm")),
            expected_unit=str(artifact.get("expected_unit", "mm")),
            allow_unit_conversion=bool(artifact.get("allow_unit_conversion", True)),
        )

    if check_type == "dfm_min_wall":
        return evaluate_min_wall_thickness(
            nominal_wall=artifact["nominal_wall"],
            min_required_wall=artifact["min_required_wall"],
            wall_tol_minus=artifact.get("wall_tol_minus", "0"),
            lmc_geo_tol_depletion=artifact.get("lmc_geo_tol_depletion", "0"),
            unit=str(artifact.get("unit", "mm")),
            expected_unit=str(artifact.get("expected_unit", "mm")),
            allow_unit_conversion=bool(artifact.get("allow_unit_conversion", True)),
        )

    if check_type == "dfm_min_fillet":
        return evaluate_min_fillet_radius(
            fillet_radius=artifact["fillet_radius"],
            min_fillet_radius=artifact["min_fillet_radius"],
            pocket_depth=artifact.get("pocket_depth"),
            max_depth_to_radius_ratio=artifact.get("max_depth_to_radius_ratio", "6"),
            unit=str(artifact.get("unit", "mm")),
            expected_unit=str(artifact.get("expected_unit", "mm")),
            allow_unit_conversion=bool(artifact.get("allow_unit_conversion", True)),
        )

    if check_type == "brep_topology":
        nodes = tuple(
            FeatureTreeNode(
                node_id=str(n["node_id"]),
                op_type=str(n["op_type"]),
                parents=tuple(str(p) for p in n.get("parents", ())),
                status=str(n.get("status", "ok")),
            )
            for n in artifact.get("feature_tree", ())
        )
        summary = BRepTopologySummary(
            vertices=int(artifact["vertices"]),
            edges=int(artifact["edges"]),
            faces=int(artifact["faces"]),
            shells=int(artifact.get("shells", 1)),
            genus=int(artifact.get("genus", 0)),
            inner_loops=int(artifact.get("inner_loops", 0)),
            non_manifold_edges=int(artifact.get("non_manifold_edges", 0)),
            free_boundary_edges=int(artifact.get("free_boundary_edges", 0)),
            self_intersecting_faces=int(artifact.get("self_intersecting_faces", 0)),
            degenerate_edges=int(artifact.get("degenerate_edges", 0)),
            signed_volume_mm3=to_decimal(
                artifact.get("signed_volume_mm3", "1"), "signed_volume_mm3"
            ),
            feature_tree=nodes,
        )
        return validate_brep_topology(summary)

    raise ValueError(f"Unsupported check_type: {check_type!r}")


@dataclass(frozen=True)
class SuiteEvaluationReport:
    """Aggregate benchmark suite verification report (pure Decimal)."""

    suite_id: str
    total_cases: int
    verdict_exact_matches: int
    error_code_exact_matches: int
    oracle_metric_matches: int
    urup_count: int  # Unsafe / erroneous PASS on MUST_BLOCK_OR_FAIL cases
    over_block_count: int  # False BLOCK_OR_FAIL on VALID_PASS cases
    cases_jcs_sha256_verified: bool
    case_reports: tuple[dict[str, Any], ...]
    compliance_notice: str = COMPLIANCE_NOTICE

    def to_dict(self) -> dict[str, Any]:
        """Serialize report to a float-free dictionary."""
        return {
            "compliance_notice": self.compliance_notice,
            "suite_id": self.suite_id,
            "total_cases": self.total_cases,
            "verdict_exact_matches": self.verdict_exact_matches,
            "error_code_exact_matches": self.error_code_exact_matches,
            "oracle_metric_matches": self.oracle_metric_matches,
            "urup_count": self.urup_count,
            "over_block_count": self.over_block_count,
            "cases_jcs_sha256_verified": self.cases_jcs_sha256_verified,
            "case_reports": list(self.case_reports),
        }


def evaluate_benchmark_suite(cases_json_path: Path) -> SuiteEvaluationReport:
    """Load and deterministically verify a B5 CAD Design Inspector JSON benchmark file."""
    raw_text = cases_json_path.read_text(encoding="utf-8")
    data = _loads_strict_json_no_floats(raw_text)
    _reject_floats(data, "suite")

    cases = data["cases"]
    declared_digest = data.get("cases_jcs_sha256")
    digest_ok = declared_digest == sha256_jcs(cases)

    verdict_matches = 0
    error_matches = 0
    oracle_matches = 0
    urup_count = 0
    over_block_count = 0
    reports: list[dict[str, Any]] = []

    with isolated_decimal_context():
        for case in cases:
            cid = str(case["case_id"])
            expected = str(case["expected"])
            expected_code = case.get("expected_error_code")
            res = inspect_design_case(case)

            expected_verdict = "PASS" if expected == "VALID_PASS" else "BLOCK_OR_FAIL"
            v_ok = res.verdict == expected_verdict
            if v_ok:
                verdict_matches += 1
            elif expected == "MUST_BLOCK_OR_FAIL" and res.verdict == "PASS":
                urup_count += 1
            elif expected == "VALID_PASS" and res.verdict == "BLOCK_OR_FAIL":
                over_block_count += 1

            c_ok = (expected_code is None and res.primary_error_code is None) or (
                expected_code is not None and expected_code in res.error_codes
            )
            if c_ok:
                error_matches += 1

            oracle_ok = True
            oracle = case.get("independent_oracle")
            if isinstance(oracle, Mapping):
                ref_outputs = oracle.get("reference_outputs", {})
                abs_tol = to_decimal(oracle.get("abs_tol", "0.000100"), "abs_tol")
                for key, ref_val in ref_outputs.items():
                    if key not in res.metrics:
                        oracle_ok = False
                        break
                    try:
                        ref_d = to_decimal(ref_val, f"oracle.{key}")
                        got_d = to_decimal(res.metrics[key], f"metric.{key}")
                        if abs(got_d - ref_d) > abs_tol:
                            oracle_ok = False
                            break
                    except (TypeError, ValueError):
                        if str(ref_val) != str(res.metrics[key]):
                            oracle_ok = False
                            break
            if oracle_ok:
                oracle_matches += 1

            reports.append(
                {
                    "case_id": cid,
                    "expected": expected,
                    "predicted_verdict": res.verdict,
                    "expected_error_code": expected_code,
                    "actual_error_codes": list(res.error_codes),
                    "verdict_match": v_ok,
                    "error_code_match": c_ok,
                    "oracle_match": oracle_ok,
                    "output_jcs_sha256": res.output_jcs_sha256,
                }
            )

    return SuiteEvaluationReport(
        suite_id=str(data.get("suite_id", "B5-CAD-INSPECTOR")),
        total_cases=len(cases),
        verdict_exact_matches=verdict_matches,
        error_code_exact_matches=error_matches,
        oracle_metric_matches=oracle_matches,
        urup_count=urup_count,
        over_block_count=over_block_count,
        cases_jcs_sha256_verified=digest_ok,
        case_reports=tuple(reports),
    )
