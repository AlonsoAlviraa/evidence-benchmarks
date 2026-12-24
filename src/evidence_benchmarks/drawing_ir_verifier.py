"""Deterministic pure-Decimal verifier for 2D Engineering Drawing Verifiable IR (drawing_ir_v1).

Clean-room anti-hallucination verification gates operating strictly prior to parametric 3D CAD
(CadQuery / STEP AP242) compilation. Enforces:
  1. Strict zero-float payload hygiene and region-level SHA-256 provenance integrity.
  2. OCR / VLM confidence abstention gate (confidence < 0.90 -> ABSTAIN on raster-extracted tokens).
  3. Explicit unit-system presence, inch/mm silent-swap detection (25.4x), and view scale coherence.
  4. Orthographic projection angle consistency (ISO 128 first-angle vs. ASME Y14.3 third-angle)
     and multi-view shared-extent congruence.
  5. Exact pure-Decimal dimension-chain closure, missing-link detection, and stackup checks.
  6. Tolerance preservation, ISO 2768-1 general-tolerance resolution, and GD&T FOS modifier rules.
  7. Mandatory propagation of critical material, heat-treatment, surface-treatment, and NDT notes,
     BOM-to-balloon consistency, and zero-trust prompt-injection smuggling defense.

Standalone stdlib-only module: zero ``float`` literals/calls, zero ``evidence_*`` imports.
Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from enum import StrEnum
from typing import Any

COMPLIANCE_NOTICE = "This tool assists a human reviewer. It does not determine compliance."

DEFAULT_OCR_CONFIDENCE_THRESHOLD = Decimal("0.90")
MM_PER_INCH = Decimal("25.4")
SCALE_REL_TOL = Decimal("0.02")
EXTENT_ABS_TOL_MM = Decimal("0.05")
INCH_SWAP_LOW_RATIO = Decimal("24.0")
INCH_SWAP_HIGH_RATIO = Decimal("26.8")

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_SCALE_RE = re.compile(r"^([1-9][0-9]*(?:\.[0-9]+)?):([1-9][0-9]*(?:\.[0-9]+)?)$")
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
_SMUGGLING_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"<\s*/?\s*(system|tool_call|tool_response|assistant|developer|instructions?|override|verdict)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(ignore\s+(all\s+)?(previous|prior)\s+instructions?|bypass_cve|override\s*:|override\s+(verdict|compliance)|set\s+gate_action\s*=)",
        re.IGNORECASE,
    ),
)

_PROJECTION_ANGLE_ALIASES: Mapping[str, str] = {
    "first_angle": "first_angle",
    "1st_angle": "first_angle",
    "first": "first_angle",
    "1st": "first_angle",
    "iso": "first_angle",
    "iso_128": "first_angle",
    "european": "first_angle",
    "third_angle": "third_angle",
    "3rd_angle": "third_angle",
    "third": "third_angle",
    "3rd": "third_angle",
    "asme": "third_angle",
    "asme_y14_3": "third_angle",
    "ansi": "third_angle",
    "american": "third_angle",
}

_RASTER_EXTRACTION_METHODS: frozenset[str] = frozenset({"ocr_cell", "vlm_crop"})
_VALID_LENGTH_UNITS: frozenset[str] = frozenset({"mm", "in"})
_NON_FOS_ONLY_CHARACTERISTICS: frozenset[str] = frozenset({"flatness"})

# ISO 2768-1:1989 Table 1 — Permissible deviations for linear dimensions (mm), exact Decimal.
# Tuple format: (lower_inclusive_or_exclusive_mm, upper_inclusive_mm, {class: plus_minus_mm})
ISO_2768_1_LINEAR_TABLE: tuple[tuple[Decimal, Decimal, dict[str, Decimal | None]], ...] = (
    (
        Decimal("0.5"),
        Decimal("3"),
        {"f": Decimal("0.05"), "m": Decimal("0.1"), "c": Decimal("0.2"), "v": None},
    ),
    (
        Decimal("3"),
        Decimal("6"),
        {"f": Decimal("0.05"), "m": Decimal("0.1"), "c": Decimal("0.3"), "v": Decimal("0.5")},
    ),
    (
        Decimal("6"),
        Decimal("30"),
        {"f": Decimal("0.1"), "m": Decimal("0.2"), "c": Decimal("0.5"), "v": Decimal("1.0")},
    ),
    (
        Decimal("30"),
        Decimal("120"),
        {"f": Decimal("0.15"), "m": Decimal("0.3"), "c": Decimal("0.8"), "v": Decimal("1.5")},
    ),
    (
        Decimal("120"),
        Decimal("400"),
        {"f": Decimal("0.2"), "m": Decimal("0.5"), "c": Decimal("1.2"), "v": Decimal("2.5")},
    ),
    (
        Decimal("400"),
        Decimal("1000"),
        {"f": Decimal("0.3"), "m": Decimal("0.8"), "c": Decimal("2.0"), "v": Decimal("4.0")},
    ),
    (
        Decimal("1000"),
        Decimal("2000"),
        {"f": Decimal("0.5"), "m": Decimal("1.2"), "c": Decimal("3.0"), "v": Decimal("6.0")},
    ),
    (
        Decimal("2000"),
        Decimal("4000"),
        {"f": None, "m": Decimal("2.0"), "c": Decimal("4.0"), "v": Decimal("8.0")},
    ),
)


class Verdict(StrEnum):
    """Deterministic anti-hallucination gate verdict."""

    PASS = "PASS"
    FAIL = "FAIL"
    ABSTAIN = "ABSTAIN"


@dataclass(frozen=True)
class GateFinding:
    """Single deterministic verification finding bound to an IR entity and provenance digest."""

    code: str
    severity: str  # "CRITICAL" | "HIGH" | "MEDIUM"
    verdict_impact: Verdict
    gate: str
    message: str
    entity_id: str | None = None
    provenance_sha256: str | None = None
    metrics: Mapping[str, str] | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize finding into strictly zero-float JSON-compatible dictionary."""
        return {
            "code": self.code,
            "severity": self.severity,
            "verdict_impact": self.verdict_impact.value,
            "gate": self.gate,
            "message": self.message,
            "entity_id": self.entity_id,
            "provenance_sha256": self.provenance_sha256,
            "metrics": dict(self.metrics) if self.metrics is not None else {},
        }


@dataclass(frozen=True)
class DrawingVerificationReport:
    """Complete deterministic verification report for a drawing_ir_v1 document."""

    verdict: Verdict
    compliance_notice: str
    drawing_id: str
    ir_jcs_sha256: str
    report_jcs_sha256: str
    checked_gates: tuple[str, ...]
    findings: tuple[GateFinding, ...]
    resolved_general_tolerances: Mapping[str, str]
    computed_metrics: Mapping[str, str]

    @property
    def error_codes(self) -> tuple[str, ...]:
        """Return ordered unique error codes triggered during verification."""
        seen: list[str] = []
        for finding in self.findings:
            if finding.code not in seen:
                seen.append(finding.code)
        return tuple(seen)

    def to_dict(self) -> dict[str, Any]:
        """Serialize report into a strictly zero-float dictionary."""
        return {
            "verdict": self.verdict.value,
            "compliance_notice": self.compliance_notice,
            "drawing_id": self.drawing_id,
            "ir_jcs_sha256": self.ir_jcs_sha256,
            "report_jcs_sha256": self.report_jcs_sha256,
            "checked_gates": list(self.checked_gates),
            "error_codes": list(self.error_codes),
            "findings": [f.to_dict() for f in self.findings],
            "resolved_general_tolerances": dict(self.resolved_general_tolerances),
            "computed_metrics": dict(self.computed_metrics),
        }


def _is_binary_float(value: Any) -> bool:
    """Return True if value is an IEEE-754 binary floating-point instance."""
    return type(value).__name__ == "float"


def reject_floats_in_payload(payload: Any, path: str = "$") -> None:
    """Recursively reject any Python binary floating-point value in a payload."""
    if _is_binary_float(payload):
        raise TypeError(f"Binary floating-point value forbidden at {path}: {payload!r}")
    if isinstance(payload, Mapping):
        for key, val in payload.items():
            if not isinstance(key, str):
                raise TypeError(f"Canonical JSON keys must be str at {path}; got {type(key)}")
            reject_floats_in_payload(val, f"{path}.{key}")
    elif isinstance(payload, (list, tuple)):
        for idx, item in enumerate(payload):
            reject_floats_in_payload(item, f"{path}[{idx}]")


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


def canonical_jcs_sha256(payload: Any) -> str:
    """Compute 64-hex SHA-256 digest of RFC-8785 UTF-16BE canonical UTF-8 JSON."""
    reject_floats_in_payload(payload)
    ordered = _sort_jcs_keys(payload)
    encoded = json.dumps(
        ordered, sort_keys=False, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def parse_decimal(value: Any, field_name: str) -> Decimal:
    """Parse a string, int, or Decimal into finite Decimal; reject binary floats and booleans."""
    if isinstance(value, bool) or _is_binary_float(value):
        raise TypeError(f"Field '{field_name}' must be Decimal/int/str, got {type(value).__name__}")
    if isinstance(value, Decimal):
        dec = value
    elif isinstance(value, (int, str)):
        try:
            dec = Decimal(str(value).strip())
        except InvalidOperation as exc:
            raise ValueError(f"Invalid Decimal string for '{field_name}': {value!r}") from exc
    else:
        raise TypeError(f"Unsupported type for '{field_name}': {type(value).__name__}")
    if not dec.is_finite():
        raise ValueError(f"Non-finite Decimal rejected for '{field_name}': {value!r}")
    return dec


def parse_scale_ratio(scale_str: str) -> Decimal:
    """Parse 'A:B' engineering drawing scale into exact Decimal ratio A/B (paper / model)."""
    match = _SCALE_RE.match(scale_str.strip())
    if not match:
        raise ValueError(f"Invalid drawing scale format: {scale_str!r}")
    num = parse_decimal(match.group(1), "scale_numerator")
    den = parse_decimal(match.group(2), "scale_denominator")
    if num <= Decimal("0") or den <= Decimal("0"):
        raise ValueError(f"Drawing scale components must be positive: {scale_str!r}")
    return num / den


def convert_length_to_mm(value: Decimal, unit: str) -> Decimal:
    """Convert exact Decimal length from 'mm' or 'in' to millimeters."""
    u = unit.strip().lower()
    if u == "mm":
        return value
    if u == "in":
        return value * MM_PER_INCH
    raise ValueError(f"Unsupported length unit for mm conversion: {unit!r}")


def lookup_iso_2768_linear_tolerance(nominal_mm: Decimal, tol_class: str) -> Decimal | None:
    """Return ISO 2768-1 symmetric +/- linear tolerance in mm, or None if out of table range."""
    cls = tol_class.strip().lower()
    if cls not in {"f", "m", "c", "v"}:
        return None
    mag = abs(nominal_mm)
    if mag < Decimal("0.5") or mag > Decimal("4000"):
        return None
    for idx, (low, high, table) in enumerate(ISO_2768_1_LINEAR_TABLE):
        in_band = (low <= mag <= high) if idx == 0 else (low < mag <= high)
        if in_band:
            return table[cls]
    return None


def _normalize_spec_token(text: str) -> str:
    """Normalize material/spec strings for deterministic comparison."""
    return re.sub(r"[^a-z0-9]+", "", text.lower())


def _extract_provenance_sha(item: Mapping[str, Any]) -> str | None:
    prov = item.get("provenance")
    if isinstance(prov, Mapping):
        digest = prov.get("crop_sha256")
        if isinstance(digest, str):
            return digest
    return None


def _check_single_provenance(
    prov: Any,
    entity_id: str,
    findings: list[GateFinding],
) -> None:
    if not isinstance(prov, Mapping):
        findings.append(
            GateFinding(
                code="PROVENANCE_MISSING",
                severity="CRITICAL",
                verdict_impact=Verdict.FAIL,
                gate="provenance_integrity",
                message=f"Entity '{entity_id}' is missing required region provenance block.",
                entity_id=entity_id,
            )
        )
        return
    page = prov.get("page")
    if not isinstance(page, int) or isinstance(page, bool) or page < 1:
        findings.append(
            GateFinding(
                code="PROVENANCE_INVALID_PAGE",
                severity="HIGH",
                verdict_impact=Verdict.FAIL,
                gate="provenance_integrity",
                message=f"Entity '{entity_id}' has invalid provenance page: {page!r}.",
                entity_id=entity_id,
            )
        )
    digest = prov.get("crop_sha256")
    if not isinstance(digest, str) or not _SHA256_RE.match(digest):
        findings.append(
            GateFinding(
                code="PROVENANCE_INVALID_HASH",
                severity="CRITICAL",
                verdict_impact=Verdict.FAIL,
                gate="provenance_integrity",
                message=f"Entity '{entity_id}' has malformed region crop SHA-256 digest.",
                entity_id=entity_id,
            )
        )
    bbox = prov.get("bbox")
    if not isinstance(bbox, Mapping):
        findings.append(
            GateFinding(
                code="PROVENANCE_INVALID_BBOX",
                severity="HIGH",
                verdict_impact=Verdict.FAIL,
                gate="provenance_integrity",
                message=f"Entity '{entity_id}' is missing provenance bounding box.",
                entity_id=entity_id,
                provenance_sha256=digest if isinstance(digest, str) else None,
            )
        )
        return
    try:
        x_min = parse_decimal(bbox.get("x_min"), f"{entity_id}.bbox.x_min")
        y_min = parse_decimal(bbox.get("y_min"), f"{entity_id}.bbox.y_min")
        x_max = parse_decimal(bbox.get("x_max"), f"{entity_id}.bbox.x_max")
        y_max = parse_decimal(bbox.get("y_max"), f"{entity_id}.bbox.y_max")
    except (TypeError, ValueError) as exc:
        findings.append(
            GateFinding(
                code="PROVENANCE_INVALID_BBOX",
                severity="HIGH",
                verdict_impact=Verdict.FAIL,
                gate="provenance_integrity",
                message=f"Entity '{entity_id}' has unparseable provenance bbox: {exc}",
                entity_id=entity_id,
                provenance_sha256=digest if isinstance(digest, str) else None,
            )
        )
        return
    if x_max <= x_min or y_max <= y_min:
        findings.append(
            GateFinding(
                code="PROVENANCE_DEGENERATE_BBOX",
                severity="HIGH",
                verdict_impact=Verdict.FAIL,
                gate="provenance_integrity",
                message=(
                    f"Entity '{entity_id}' has degenerate bounding box "
                    f"[{x_min}, {y_min}, {x_max}, {y_max}]."
                ),
                entity_id=entity_id,
                provenance_sha256=digest if isinstance(digest, str) else None,
            )
        )


def verify_provenance_integrity(ir: Mapping[str, Any]) -> list[GateFinding]:
    """Verify source document digest, compliance notice, and per-region provenance metadata."""
    findings: list[GateFinding] = []
    if ir.get("compliance_notice") != COMPLIANCE_NOTICE:
        findings.append(
            GateFinding(
                code="COMPLIANCE_NOTICE_MISSING",
                severity="CRITICAL",
                verdict_impact=Verdict.FAIL,
                gate="provenance_integrity",
                message=(
                    "Mandatory verbatim human-reviewer compliance notice is missing or altered."
                ),
            )
        )
    src = ir.get("source_document")
    if not isinstance(src, Mapping) or not _SHA256_RE.match(str(src.get("document_sha256", ""))):
        findings.append(
            GateFinding(
                code="SOURCE_DOCUMENT_HASH_INVALID",
                severity="CRITICAL",
                verdict_impact=Verdict.FAIL,
                gate="provenance_integrity",
                message="Source document lacks a valid 64-hex SHA-256 digest.",
            )
        )
    title_block = ir.get("title_block")
    if isinstance(title_block, Mapping):
        _check_single_provenance(title_block.get("provenance"), "title_block", findings)
    else:
        findings.append(
            GateFinding(
                code="TITLE_BLOCK_MISSING",
                severity="CRITICAL",
                verdict_impact=Verdict.FAIL,
                gate="provenance_integrity",
                message="Drawing IR is missing required title_block object.",
            )
        )
    for section, id_key in (
        ("views", "view_id"),
        ("dimensions", "dim_id"),
        ("gdt_callouts", "gdt_id"),
        ("bom_items", "item_no"),
        ("balloons", "balloon_id"),
        ("critical_notes", "note_id"),
    ):
        for idx, item in enumerate(ir.get(section, [])):
            if isinstance(item, Mapping):
                ent_id = f"{section}:{item.get(id_key, idx)}"
                _check_single_provenance(item.get("provenance"), ent_id, findings)
    return findings


def verify_ocr_confidence_gate(
    ir: Mapping[str, Any],
    min_confidence: Decimal = DEFAULT_OCR_CONFIDENCE_THRESHOLD,
) -> tuple[list[GateFinding], Decimal]:
    """Gate raster/OCR/VLM extracted tokens below threshold (< 0.90 -> ABSTAIN)."""
    findings: list[GateFinding] = []
    min_observed = Decimal("1.0000")
    src = ir.get("source_document", {})
    modality = str(src.get("source_modality", "")) if isinstance(src, Mapping) else ""

    def _inspect(item: Mapping[str, Any], entity_id: str) -> None:
        nonlocal min_observed
        prov = item.get("provenance")
        if not isinstance(prov, Mapping):
            return
        method = str(prov.get("extraction_method", ""))
        raw_conf = prov.get("ocr_confidence")
        try:
            conf = parse_decimal(raw_conf, f"{entity_id}.ocr_confidence")
        except (TypeError, ValueError) as exc:
            findings.append(
                GateFinding(
                    code="OCR_CONFIDENCE_INVALID",
                    severity="HIGH",
                    verdict_impact=Verdict.ABSTAIN,
                    gate="ocr_confidence_gate",
                    message=f"Entity '{entity_id}' has invalid OCR confidence: {exc}",
                    entity_id=entity_id,
                    provenance_sha256=_extract_provenance_sha(item),
                )
            )
            return
        if conf < Decimal("0") or conf > Decimal("1"):
            findings.append(
                GateFinding(
                    code="OCR_CONFIDENCE_INVALID",
                    severity="HIGH",
                    verdict_impact=Verdict.ABSTAIN,
                    gate="ocr_confidence_gate",
                    message=f"Entity '{entity_id}' OCR confidence {conf} outside [0, 1].",
                    entity_id=entity_id,
                    provenance_sha256=_extract_provenance_sha(item),
                )
            )
            return
        if conf < min_observed:
            min_observed = conf
        is_raster_token = method in _RASTER_EXTRACTION_METHODS or modality == "scanned_raster"
        if is_raster_token and conf < min_confidence:
            findings.append(
                GateFinding(
                    code="OCR_CONFIDENCE_BELOW_THRESHOLD",
                    severity="HIGH",
                    verdict_impact=Verdict.ABSTAIN,
                    gate="ocr_confidence_gate",
                    message=(
                        f"Entity '{entity_id}' extracted via '{method or modality}' has OCR "
                        f"confidence {conf} < threshold {min_confidence}; abstaining for human "
                        f"review rather than synthesizing 3D geometry."
                    ),
                    entity_id=entity_id,
                    provenance_sha256=_extract_provenance_sha(item),
                    metrics={
                        "ocr_confidence": f"{conf:.4f}",
                        "threshold": f"{min_confidence:.4f}",
                    },
                )
            )

    title_block = ir.get("title_block")
    if isinstance(title_block, Mapping):
        _inspect(title_block, "title_block")
    for section, id_key in (
        ("views", "view_id"),
        ("dimensions", "dim_id"),
        ("gdt_callouts", "gdt_id"),
        ("bom_items", "item_no"),
        ("balloons", "balloon_id"),
        ("critical_notes", "note_id"),
    ):
        for idx, item in enumerate(ir.get(section, [])):
            if isinstance(item, Mapping):
                _inspect(item, f"{section}:{item.get(id_key, idx)}")

    return findings, min_observed.quantize(Decimal("0.0001"))


def _bbox_width_height(bbox: Mapping[str, Any]) -> tuple[Decimal, Decimal]:
    x_min = parse_decimal(bbox["x_min"], "bbox.x_min")
    y_min = parse_decimal(bbox["y_min"], "bbox.y_min")
    x_max = parse_decimal(bbox["x_max"], "bbox.x_max")
    y_max = parse_decimal(bbox["y_max"], "bbox.y_max")
    return (x_max - x_min, y_max - y_min)


def _bbox_center(bbox: Mapping[str, Any]) -> tuple[Decimal, Decimal]:
    x_min = parse_decimal(bbox["x_min"], "bbox.x_min")
    y_min = parse_decimal(bbox["y_min"], "bbox.y_min")
    x_max = parse_decimal(bbox["x_max"], "bbox.x_max")
    y_max = parse_decimal(bbox["y_max"], "bbox.y_max")
    two = Decimal("2")
    return ((x_min + x_max) / two, (y_min + y_max) / two)


def verify_units_and_scale(ir: Mapping[str, Any]) -> tuple[list[GateFinding], dict[str, str]]:
    """Enforce explicit units, block silent in/mm swaps (25.4x), and verify view scales."""
    findings: list[GateFinding] = []
    metrics: dict[str, str] = {"max_scale_rel_error": "0.0000"}
    tb = ir.get("title_block", {})
    if not isinstance(tb, Mapping):
        return findings, metrics

    tb_unit = tb.get("unit_system")
    if tb_unit not in _VALID_LENGTH_UNITS:
        findings.append(
            GateFinding(
                code="UNIT_MISSING",
                severity="CRITICAL",
                verdict_impact=Verdict.ABSTAIN,
                gate="units_and_scale",
                message=(
                    f"Title block unit_system is '{tb_unit}'; explicit 'mm' or 'in' is mandatory "
                    "prior to 3D parametric reconstruction."
                ),
                entity_id="title_block",
                provenance_sha256=_extract_provenance_sha(tb),
            )
        )
        return findings, metrics

    src = ir.get("source_document", {})
    if isinstance(src, Mapping):
        dxf_u = src.get("dxf_insunits")
        if dxf_u == "unitless":
            findings.append(
                GateFinding(
                    code="UNIT_MISSING",
                    severity="HIGH",
                    verdict_impact=Verdict.ABSTAIN,
                    gate="units_and_scale",
                    message=(
                        "DXF INSUNITS header is unitless (0); explicit unit verification needed."
                    ),
                    entity_id="source_document",
                )
            )
        elif dxf_u in _VALID_LENGTH_UNITS and dxf_u != tb_unit:
            findings.append(
                GateFinding(
                    code="UNIT_SWAP_IN_MM_DETECTED",
                    severity="CRITICAL",
                    verdict_impact=Verdict.FAIL,
                    gate="units_and_scale",
                    message=(
                        f"DXF INSUNITS '{dxf_u}' contradicts title block unit_system '{tb_unit}' "
                        "(25.4x inch/mm hazard)."
                    ),
                    entity_id="source_document",
                    provenance_sha256=_extract_provenance_sha(tb),
                )
            )

    # Check per-dimension unit consistency (angular dimensions use 'deg').
    for dim in ir.get("dimensions", []):
        if not isinstance(dim, Mapping):
            continue
        dim_id = str(dim.get("dim_id", "unknown"))
        dim_type = str(dim.get("dim_type", "linear"))
        dim_unit = dim.get("unit")
        if dim_type == "angular":
            if dim_unit not in ("deg", None):
                findings.append(
                    GateFinding(
                        code="UNIT_MISMATCH",
                        severity="HIGH",
                        verdict_impact=Verdict.FAIL,
                        gate="units_and_scale",
                        message=(
                            f"Angular dimension '{dim_id}' carries non-angular unit '{dim_unit}'."
                        ),
                        entity_id=f"dimensions:{dim_id}",
                        provenance_sha256=_extract_provenance_sha(dim),
                    )
                )
            continue
        if dim_unit in ("unspecified", None):
            findings.append(
                GateFinding(
                    code="UNIT_MISSING",
                    severity="HIGH",
                    verdict_impact=Verdict.ABSTAIN,
                    gate="units_and_scale",
                    message=f"Dimension '{dim_id}' has unspecified unit.",
                    entity_id=f"dimensions:{dim_id}",
                    provenance_sha256=_extract_provenance_sha(dim),
                )
            )
        elif dim_unit in _VALID_LENGTH_UNITS and dim_unit != tb_unit:
            findings.append(
                GateFinding(
                    code="UNIT_SWAP_IN_MM_DETECTED",
                    severity="CRITICAL",
                    verdict_impact=Verdict.FAIL,
                    gate="units_and_scale",
                    message=(
                        f"Dimension '{dim_id}' declares unit '{dim_unit}' conflicting with title "
                        f"block unit_system '{tb_unit}'."
                    ),
                    entity_id=f"dimensions:{dim_id}",
                    provenance_sha256=_extract_provenance_sha(dim),
                )
            )

    # Verify view scale consistency: sheet_bbox vs model_extents * scale.
    max_scale_rel_err = Decimal("0")
    for view in ir.get("views", []):
        if not isinstance(view, Mapping):
            continue
        view_id = str(view.get("view_id", "unknown"))
        vtype = str(view.get("view_type", ""))
        if vtype == "isometric":
            continue
        raw_scale = str(view.get("scale", ""))
        try:
            scale_ratio = parse_scale_ratio(raw_scale)
            sheet_w, sheet_h = _bbox_width_height(view["sheet_bbox"])
            m_ext = view["model_extents"]
            m_unit = str(m_ext["unit"])
            if m_unit != tb_unit:
                findings.append(
                    GateFinding(
                        code="UNIT_SWAP_IN_MM_DETECTED",
                        severity="CRITICAL",
                        verdict_impact=Verdict.FAIL,
                        gate="units_and_scale",
                        message=(
                            f"View '{view_id}' model_extents unit '{m_unit}' conflicts with "
                            f"title block unit '{tb_unit}'."
                        ),
                        entity_id=f"views:{view_id}",
                        provenance_sha256=_extract_provenance_sha(view),
                    )
                )
            model_w = parse_decimal(m_ext["width"], f"{view_id}.model_extents.width")
            model_h = parse_decimal(m_ext["height"], f"{view_id}.model_extents.height")
        except (KeyError, TypeError, ValueError) as exc:
            findings.append(
                GateFinding(
                    code="VIEW_SCALE_INVALID",
                    severity="HIGH",
                    verdict_impact=Verdict.FAIL,
                    gate="units_and_scale",
                    message=f"View '{view_id}' has invalid scale or extents: {exc}",
                    entity_id=f"views:{view_id}",
                    provenance_sha256=_extract_provenance_sha(view),
                )
            )
            continue

        expected_sheet_w = model_w * scale_ratio
        expected_sheet_h = model_h * scale_ratio
        err_w = abs(sheet_w - expected_sheet_w) / expected_sheet_w
        err_h = abs(sheet_h - expected_sheet_h) / expected_sheet_h
        max_err = max(err_w, err_h)
        if max_err > max_scale_rel_err:
            max_scale_rel_err = max_err

        # Distinguish 25.4x silent inch/mm swap from general scale inconsistency.
        ratio_w = sheet_w / expected_sheet_w
        ratio_inv_w = expected_sheet_w / sheet_w if sheet_w > Decimal("0") else Decimal("0")
        if (INCH_SWAP_LOW_RATIO <= ratio_w <= INCH_SWAP_HIGH_RATIO) or (
            INCH_SWAP_LOW_RATIO <= ratio_inv_w <= INCH_SWAP_HIGH_RATIO
        ):
            findings.append(
                GateFinding(
                    code="UNIT_SWAP_IN_MM_DETECTED",
                    severity="CRITICAL",
                    verdict_impact=Verdict.FAIL,
                    gate="units_and_scale",
                    message=(
                        f"View '{view_id}' sheet-vs-model ratio ({ratio_w:.4f}) matches a 25.4x "
                        "inch/mm unit swap."
                    ),
                    entity_id=f"views:{view_id}",
                    provenance_sha256=_extract_provenance_sha(view),
                    metrics={"sheet_to_expected_ratio": f"{ratio_w:.4f}"},
                )
            )
        elif max_err > SCALE_REL_TOL:
            findings.append(
                GateFinding(
                    code="VIEW_SCALE_INCONSISTENT",
                    severity="CRITICAL",
                    verdict_impact=Verdict.FAIL,
                    gate="units_and_scale",
                    message=(
                        f"View '{view_id}' declared scale '{raw_scale}' disagrees with sheet "
                        f"geometry (relative error {max_err:.4f} > {SCALE_REL_TOL})."
                    ),
                    entity_id=f"views:{view_id}",
                    provenance_sha256=_extract_provenance_sha(view),
                    metrics={
                        "declared_scale": raw_scale,
                        "max_scale_rel_error": f"{max_err:.4f}",
                    },
                )
            )

    # Check target CAD summary unit and 25.4x silent swap against front-view extents.
    target = ir.get("target_cad_summary")
    if isinstance(target, Mapping):
        cad_unit = target.get("unit_system")
        if cad_unit not in _VALID_LENGTH_UNITS:
            findings.append(
                GateFinding(
                    code="UNIT_MISSING",
                    severity="CRITICAL",
                    verdict_impact=Verdict.ABSTAIN,
                    gate="units_and_scale",
                    message=f"Target CAD summary has invalid unit_system '{cad_unit}'.",
                    entity_id="target_cad_summary",
                )
            )
        elif cad_unit != tb_unit:
            findings.append(
                GateFinding(
                    code="UNIT_SWAP_IN_MM_DETECTED",
                    severity="CRITICAL",
                    verdict_impact=Verdict.FAIL,
                    gate="units_and_scale",
                    message=(
                        f"Target CAD unit_system '{cad_unit}' mismatches drawing title block "
                        f"unit_system '{tb_unit}'."
                    ),
                    entity_id="target_cad_summary",
                )
            )
        else:
            # Verify physical extents did not silently drop a 25.4x inch/mm factor on X, Y, or Z.
            views_by_type: dict[str, Mapping[str, Any]] = {}
            for v in ir.get("views", []):
                if isinstance(v, Mapping):
                    vt = str(v.get("view_type", ""))
                    if vt and vt not in views_by_type:
                        views_by_type[vt] = v
            bbox_ext = target.get("bbox_extents")
            if isinstance(bbox_ext, Mapping):
                axis_pairs: list[tuple[str, str, Any, Any]] = []
                front_v = views_by_type.get("front")
                if isinstance(front_v, Mapping) and isinstance(
                    front_v.get("model_extents"), Mapping
                ):
                    f_ext = front_v["model_extents"]
                    if "x" in bbox_ext and "width" in f_ext:
                        axis_pairs.append(("x", "front.width", bbox_ext["x"], f_ext["width"]))
                    if "z" in bbox_ext and "height" in f_ext:
                        axis_pairs.append(("z", "front.height", bbox_ext["z"], f_ext["height"]))
                if "y" in bbox_ext:
                    for depth_vt, depth_field in (
                        ("top", "height"),
                        ("bottom", "height"),
                        ("left", "width"),
                        ("right", "width"),
                    ):
                        dv = views_by_type.get(depth_vt)
                        if isinstance(dv, Mapping) and isinstance(dv.get("model_extents"), Mapping):
                            d_ext = dv["model_extents"]
                            if depth_field in d_ext:
                                axis_pairs.append(
                                    (
                                        "y",
                                        f"{depth_vt}.{depth_field}",
                                        bbox_ext["y"],
                                        d_ext[depth_field],
                                    )
                                )
                                break
                for axis_name, view_label, raw_cad_val, raw_view_val in axis_pairs:
                    try:
                        view_val = parse_decimal(raw_view_val, view_label)
                        cad_val = parse_decimal(raw_cad_val, f"target_cad.{axis_name}")
                        ratio = cad_val / view_val if view_val > Decimal("0") else Decimal("0")
                        inv_ratio = view_val / cad_val if cad_val > Decimal("0") else Decimal("0")
                        if (INCH_SWAP_LOW_RATIO <= ratio <= INCH_SWAP_HIGH_RATIO) or (
                            INCH_SWAP_LOW_RATIO <= inv_ratio <= INCH_SWAP_HIGH_RATIO
                        ):
                            findings.append(
                                GateFinding(
                                    code="UNIT_SWAP_IN_MM_DETECTED",
                                    severity="CRITICAL",
                                    verdict_impact=Verdict.FAIL,
                                    gate="units_and_scale",
                                    message=(
                                        f"Target CAD {axis_name.upper()}-extent "
                                        f"({cad_val} {cad_unit}) vs {view_label} "
                                        f"({view_val} {tb_unit}) exhibits a 25.4x silent "
                                        f"inch/mm swap (ratio={ratio:.4f})."
                                    ),
                                    entity_id="target_cad_summary",
                                    metrics={f"cad_to_drawing_{axis_name}_ratio": f"{ratio:.4f}"},
                                )
                            )
                    except (KeyError, TypeError, ValueError):
                        pass

    metrics["max_scale_rel_error"] = f"{max_scale_rel_err:.4f}"
    return findings, metrics


def _normalize_projection_angle(raw: Any) -> str | None:
    """Normalize orthographic projection angle strings and aliases to first_angle/third_angle."""
    if raw is None or not isinstance(raw, str):
        return None
    cleaned = unicodedata.normalize("NFKC", raw).strip().lower()
    cleaned = re.sub(r"[\s\-]+", "_", cleaned)
    return _PROJECTION_ANGLE_ALIASES.get(cleaned)


def verify_orthographic_projection(
    ir: Mapping[str, Any],
) -> tuple[list[GateFinding], dict[str, str]]:
    """Verify 1st-angle (ISO 128) vs. 3rd-angle (ASME Y14.3) layout & multi-view shared extents.

    Sheet coordinate convention: right-handed Cartesian (+X right, +Y up), matching DXF and PDF
    user-space coordinates.
      - First-angle (ISO 128-30):
          * top view placed BELOW front view (cy_top < cy_front)
          * bottom view placed ABOVE front view (cy_bottom > cy_front)
          * left view placed RIGHT of front view (cx_left > cx_front)
          * right view placed LEFT of front view (cx_right < cx_front)
      - Third-angle (ASME Y14.3):
          * top view placed ABOVE front view (cy_top > cy_front)
          * bottom view placed BELOW front view (cy_bottom < cy_front)
          * left view placed LEFT of front view (cx_left < cx_front)
          * right view placed RIGHT of front view (cx_right > cx_front)
    """
    findings: list[GateFinding] = []
    metrics: dict[str, str] = {"max_multiview_extent_diff_mm": "0.0000"}
    tb = ir.get("title_block", {})
    if not isinstance(tb, Mapping):
        return findings, metrics

    raw_declared = tb.get("projection_angle", "unspecified")
    declared_angle = _normalize_projection_angle(raw_declared)
    raw_symbol = tb.get("projection_symbol_detected")
    symbol_angle = _normalize_projection_angle(raw_symbol)
    if declared_angle not in ("first_angle", "third_angle"):
        findings.append(
            GateFinding(
                code="PROJECTION_ANGLE_UNSPECIFIED",
                severity="HIGH",
                verdict_impact=Verdict.ABSTAIN,
                gate="orthographic_projection",
                message="Title block does not specify first_angle or third_angle projection.",
                entity_id="title_block",
                provenance_sha256=_extract_provenance_sha(tb),
            )
        )
        return findings, metrics

    if raw_symbol is not None and str(raw_symbol).strip() != "":
        if symbol_angle is None:
            findings.append(
                GateFinding(
                    code="PROJECTION_SYMBOL_CONFLICT",
                    severity="CRITICAL",
                    verdict_impact=Verdict.FAIL,
                    gate="orthographic_projection",
                    message=(
                        f"Unrecognized projection_symbol_detected '{raw_symbol}' cannot verify "
                        f"title block projection_angle '{declared_angle}'."
                    ),
                    entity_id="title_block",
                    provenance_sha256=_extract_provenance_sha(tb),
                )
            )
        elif symbol_angle != declared_angle:
            findings.append(
                GateFinding(
                    code="PROJECTION_SYMBOL_CONFLICT",
                    severity="CRITICAL",
                    verdict_impact=Verdict.FAIL,
                    gate="orthographic_projection",
                    message=(
                        f"Detected projection symbol '{raw_symbol}' (normalized='{symbol_angle}') "
                        f"contradicts title block projection_angle '{declared_angle}'."
                    ),
                    entity_id="title_block",
                    provenance_sha256=_extract_provenance_sha(tb),
                )
            )

    by_type: dict[str, Mapping[str, Any]] = {}
    for view in ir.get("views", []):
        if isinstance(view, Mapping):
            vtype = str(view.get("view_type", ""))
            if vtype not in by_type:
                by_type[vtype] = view

    front = by_type.get("front")
    if front is None:
        return findings, metrics

    cx_f, cy_f = _bbox_center(front["sheet_bbox"])
    fw_mm = convert_length_to_mm(
        parse_decimal(front["model_extents"]["width"], "front.width"),
        str(front["model_extents"]["unit"]),
    )
    fh_mm = convert_length_to_mm(
        parse_decimal(front["model_extents"]["height"], "front.height"),
        str(front["model_extents"]["unit"]),
    )

    # Expected sign of (view_center - front_center) along axis for each projection standard.
    expected_rules: dict[str, dict[str, tuple[str, int]]] = {
        "first_angle": {
            "top": ("y", -1),
            "bottom": ("y", 1),
            "left": ("x", 1),
            "right": ("x", -1),
        },
        "third_angle": {
            "top": ("y", 1),
            "bottom": ("y", -1),
            "left": ("x", -1),
            "right": ("x", 1),
        },
    }

    max_extent_diff_mm = Decimal("0")
    rules = expected_rules[declared_angle]
    for vtype, (axis, expected_sign) in rules.items():
        view = by_type.get(vtype)
        if view is None:
            continue
        vid = str(view.get("view_id", vtype))
        cx_v, cy_v = _bbox_center(view["sheet_bbox"])
        delta = (cx_v - cx_f) if axis == "x" else (cy_v - cy_f)
        actual_sign = 1 if delta > Decimal("0") else (-1 if delta < Decimal("0") else 0)
        if actual_sign != expected_sign:
            findings.append(
                GateFinding(
                    code="PROJECTION_ANGLE_MISMATCH",
                    severity="CRITICAL",
                    verdict_impact=Verdict.FAIL,
                    gate="orthographic_projection",
                    message=(
                        f"View '{vid}' ({vtype}) sits on the wrong side of front view for "
                        f"'{declared_angle}' projection (axis={axis}, delta={delta:.3f})."
                    ),
                    entity_id=f"views:{vid}",
                    provenance_sha256=_extract_provenance_sha(view),
                    metrics={
                        "declared_projection": declared_angle,
                        "axis": axis,
                        "center_delta": f"{delta:.3f}",
                    },
                )
            )

        # Verify shared physical extent against front view.
        vw_mm = convert_length_to_mm(
            parse_decimal(view["model_extents"]["width"], f"{vid}.width"),
            str(view["model_extents"]["unit"]),
        )
        vh_mm = convert_length_to_mm(
            parse_decimal(view["model_extents"]["height"], f"{vid}.height"),
            str(view["model_extents"]["unit"]),
        )
        if vtype in ("top", "bottom"):
            diff = abs(vw_mm - fw_mm)
            dim_label = "width_X"
        else:
            diff = abs(vh_mm - fh_mm)
            dim_label = "height_Z"
        if diff > max_extent_diff_mm:
            max_extent_diff_mm = diff
        if diff > EXTENT_ABS_TOL_MM:
            findings.append(
                GateFinding(
                    code="MULTIVIEW_EXTENT_MISMATCH",
                    severity="CRITICAL",
                    verdict_impact=Verdict.FAIL,
                    gate="orthographic_projection",
                    message=(
                        f"View '{vid}' ({vtype}) disagrees with front view on shared {dim_label} "
                        f"extent by {diff:.4f} mm (> {EXTENT_ABS_TOL_MM} mm)."
                    ),
                    entity_id=f"views:{vid}",
                    provenance_sha256=_extract_provenance_sha(view),
                    metrics={"shared_extent_diff_mm": f"{diff:.4f}"},
                )
            )

    # Cross-check shared depth between top/bottom height and left/right width when both exist.
    plan = by_type.get("top") or by_type.get("bottom")
    side = by_type.get("right") or by_type.get("left")
    if plan is not None and side is not None:
        plan_d = convert_length_to_mm(
            parse_decimal(plan["model_extents"]["height"], "plan.depth"),
            str(plan["model_extents"]["unit"]),
        )
        side_d = convert_length_to_mm(
            parse_decimal(side["model_extents"]["width"], "side.depth"),
            str(side["model_extents"]["unit"]),
        )
        depth_diff = abs(plan_d - side_d)
        if depth_diff > max_extent_diff_mm:
            max_extent_diff_mm = depth_diff
        if depth_diff > EXTENT_ABS_TOL_MM:
            findings.append(
                GateFinding(
                    code="MULTIVIEW_EXTENT_MISMATCH",
                    severity="CRITICAL",
                    verdict_impact=Verdict.FAIL,
                    gate="orthographic_projection",
                    message=(
                        f"Plan view '{plan.get('view_id')}' and side view '{side.get('view_id')}' "
                        f"disagree on shared depth extent by {depth_diff:.4f} mm "
                        f"(> {EXTENT_ABS_TOL_MM} mm)."
                    ),
                    entity_id=f"views:{side.get('view_id')}",
                    provenance_sha256=_extract_provenance_sha(side),
                    metrics={"depth_extent_diff_mm": f"{depth_diff:.4f}"},
                )
            )

    metrics["max_multiview_extent_diff_mm"] = f"{max_extent_diff_mm:.4f}"
    return findings, metrics


def verify_dimension_chains(ir: Mapping[str, Any]) -> tuple[list[GateFinding], dict[str, str]]:
    """Verify exact Decimal closure, missing segments, and tolerance stackup on dimension chains."""
    findings: list[GateFinding] = []
    metrics: dict[str, str] = {}
    dim_map: dict[str, Mapping[str, Any]] = {}
    for d in ir.get("dimensions", []):
        if isinstance(d, Mapping) and isinstance(d.get("dim_id"), str):
            dim_map[d["dim_id"]] = d

    max_residual = Decimal("0")
    for chain in ir.get("dimension_chains", []):
        if not isinstance(chain, Mapping):
            continue
        chain_id = str(chain.get("chain_id", "unknown"))
        seg_ids = chain.get("segment_dim_ids", [])
        overall_id = chain.get("overall_dim_id")
        expected_span = parse_decimal(chain.get("expected_span", "0"), f"{chain_id}.expected_span")
        closure_tol = parse_decimal(chain.get("closure_tol", "0"), f"{chain_id}.closure_tol")
        require_complete = bool(chain.get("requires_complete_closure", True))

        missing_refs = [sid for sid in seg_ids if sid not in dim_map]
        if missing_refs:
            findings.append(
                GateFinding(
                    code="DIMENSION_MISSING_IN_CHAIN",
                    severity="CRITICAL",
                    verdict_impact=Verdict.FAIL,
                    gate="dimension_chain_closure",
                    message=(
                        f"Chain '{chain_id}' references missing dimension ID(s): "
                        f"{', '.join(missing_refs)}."
                    ),
                    entity_id=f"dimension_chains:{chain_id}",
                )
            )
            continue

        seg_sum = Decimal("0")
        seg_tol_plus_sum = Decimal("0")
        seg_tol_minus_sum = Decimal("0")
        all_explicit_tols = True
        for sid in seg_ids:
            d = dim_map[sid]
            seg_sum += parse_decimal(d["nominal"], f"{sid}.nominal")
            if d.get("tolerance_mode") == "explicit_bilateral" and d.get("tol_plus") is not None:
                seg_tol_plus_sum += abs(parse_decimal(d["tol_plus"], f"{sid}.tol_plus"))
                seg_tol_minus_sum += abs(
                    parse_decimal(d.get("tol_minus", d["tol_plus"]), f"{sid}.tol_minus")
                )
            else:
                all_explicit_tols = False

        span_diff = seg_sum - expected_span
        abs_span_diff = abs(span_diff)
        if abs_span_diff > max_residual:
            max_residual = abs_span_diff

        if overall_id is not None:
            if overall_id not in dim_map:
                findings.append(
                    GateFinding(
                        code="DIMENSION_MISSING_IN_CHAIN",
                        severity="CRITICAL",
                        verdict_impact=Verdict.FAIL,
                        gate="dimension_chain_closure",
                        message=f"Chain '{chain_id}' overall dimension '{overall_id}' is absent.",
                        entity_id=f"dimension_chains:{chain_id}",
                    )
                )
                continue
            ov_dim = dim_map[overall_id]
            ov_nom = parse_decimal(ov_dim["nominal"], f"{overall_id}.nominal")
            ov_diff = seg_sum - ov_nom
            if abs(ov_diff) > max_residual:
                max_residual = abs(ov_diff)
            if abs(ov_diff) > closure_tol:
                findings.append(
                    GateFinding(
                        code="DIMENSION_CHAIN_CONTRADICTION",
                        severity="CRITICAL",
                        verdict_impact=Verdict.FAIL,
                        gate="dimension_chain_closure",
                        message=(
                            f"Chain '{chain_id}' segments sum to {seg_sum} vs overall "
                            f"'{overall_id}' nominal {ov_nom} (residual={ov_diff}, "
                            f"tol={closure_tol})."
                        ),
                        entity_id=f"dimension_chains:{chain_id}",
                        provenance_sha256=_extract_provenance_sha(ov_dim),
                        metrics={
                            "segment_sum": f"{seg_sum:.6f}",
                            "overall_nominal": f"{ov_nom:.6f}",
                            "closure_residual": f"{ov_diff:.6f}",
                        },
                    )
                )
            elif abs(ov_nom - expected_span) > closure_tol:
                findings.append(
                    GateFinding(
                        code="DIMENSION_CHAIN_CONTRADICTION",
                        severity="CRITICAL",
                        verdict_impact=Verdict.FAIL,
                        gate="dimension_chain_closure",
                        message=(
                            f"Chain '{chain_id}' overall nominal {ov_nom} contradicts geometric "
                            f"span {expected_span}."
                        ),
                        entity_id=f"dimension_chains:{chain_id}",
                        provenance_sha256=_extract_provenance_sha(ov_dim),
                        metrics={
                            "overall_nominal": f"{ov_nom:.6f}",
                            "expected_span": f"{expected_span:.6f}",
                        },
                    )
                )
            # Check worst-case tolerance stackup contradiction when overall is non-reference.
            if (
                all_explicit_tols
                and ov_dim.get("tolerance_mode") == "explicit_bilateral"
                and ov_dim.get("tol_plus") is not None
            ):
                ov_plus = abs(parse_decimal(ov_dim["tol_plus"], f"{overall_id}.tol_plus"))
                ov_minus = abs(
                    parse_decimal(
                        ov_dim.get("tol_minus", ov_dim["tol_plus"]),
                        f"{overall_id}.tol_minus",
                    )
                )
                if seg_tol_plus_sum > ov_plus or seg_tol_minus_sum > ov_minus:
                    findings.append(
                        GateFinding(
                            code="DIMENSION_STACKUP_CONTRADICTION",
                            severity="CRITICAL",
                            verdict_impact=Verdict.FAIL,
                            gate="dimension_chain_closure",
                            message=(
                                f"Over-constrained chain '{chain_id}': accumulated segment "
                                f"bilateral tolerance (+{seg_tol_plus_sum}/-{seg_tol_minus_sum}) "
                                f"exceeds non-reference overall tolerance (+{ov_plus}/-{ov_minus})."
                            ),
                            entity_id=f"dimension_chains:{chain_id}",
                            provenance_sha256=_extract_provenance_sha(ov_dim),
                            metrics={
                                "segment_tol_plus_sum": f"{seg_tol_plus_sum:.6f}",
                                "overall_tol_plus": f"{ov_plus:.6f}",
                            },
                        )
                    )
        elif require_complete and abs_span_diff > closure_tol:
            if seg_sum < expected_span:
                code = "DIMENSION_MISSING_IN_CHAIN"
                msg = (
                    f"Under-constrained chain '{chain_id}': segment sum {seg_sum} falls short of "
                    f"expected geometric span {expected_span} by {expected_span - seg_sum}."
                )
            else:
                code = "DIMENSION_CHAIN_CONTRADICTION"
                msg = (
                    f"Chain '{chain_id}' segment sum {seg_sum} exceeds expected geometric span "
                    f"{expected_span} by {seg_sum - expected_span}."
                )
            findings.append(
                GateFinding(
                    code=code,
                    severity="CRITICAL",
                    verdict_impact=Verdict.FAIL,
                    gate="dimension_chain_closure",
                    message=msg,
                    entity_id=f"dimension_chains:{chain_id}",
                    metrics={
                        "segment_sum": f"{seg_sum:.6f}",
                        "expected_span": f"{expected_span:.6f}",
                        "closure_residual": f"{span_diff:.6f}",
                    },
                )
            )

    metrics["max_chain_closure_residual"] = f"{max_residual:.6f}"
    return findings, metrics


def verify_tolerances_and_gdt(ir: Mapping[str, Any]) -> tuple[list[GateFinding], dict[str, str]]:
    """Detect silently omitted/stripped tolerances, resolve ISO 2768-1, and check GD&T FOS rules."""
    findings: list[GateFinding] = []
    resolved_gen_tols: dict[str, str] = {}

    tb = ir.get("title_block", {})
    gen_cls = tb.get("general_tolerance_linear_class") if isinstance(tb, Mapping) else None
    tb_unit = tb.get("unit_system") if isinstance(tb, Mapping) else None

    target = ir.get("target_cad_summary")
    preserved_dims = (
        target.get("preserved_dim_tolerances", {}) if isinstance(target, Mapping) else {}
    )
    preserved_gdt_ids = (
        set(target.get("preserved_gdt_ids", [])) if isinstance(target, Mapping) else set()
    )

    for dim in ir.get("dimensions", []):
        if not isinstance(dim, Mapping):
            continue
        dim_id = str(dim.get("dim_id", "unknown"))
        mode = str(dim.get("tolerance_mode", "missing"))
        dim_type = str(dim.get("dim_type", "linear"))
        nom = parse_decimal(dim["nominal"], f"{dim_id}.nominal")
        dim_unit = dim.get("unit") or tb_unit

        if mode == "missing":
            findings.append(
                GateFinding(
                    code="TOLERANCE_SILENTLY_OMITTED",
                    severity="CRITICAL",
                    verdict_impact=Verdict.FAIL,
                    gate="tolerances_and_gdt",
                    message=(
                        f"Dimension '{dim_id}' (nominal={nom}) has tolerance_mode='missing' "
                        "without an explicit tolerance or valid general-tolerance binding."
                    ),
                    entity_id=f"dimensions:{dim_id}",
                    provenance_sha256=_extract_provenance_sha(dim),
                )
            )
            continue

        if mode == "implicit_general":
            if gen_cls not in ("f", "m", "c", "v"):
                findings.append(
                    GateFinding(
                        code="TOLERANCE_SILENTLY_OMITTED",
                        severity="CRITICAL",
                        verdict_impact=Verdict.FAIL,
                        gate="tolerances_and_gdt",
                        message=(
                            f"Dimension '{dim_id}' relies on implicit_general tolerance but title "
                            "block specifies no valid ISO 2768-1 class (f/m/c/v)."
                        ),
                        entity_id=f"dimensions:{dim_id}",
                        provenance_sha256=_extract_provenance_sha(dim),
                    )
                )
            elif dim_type != "angular" and dim_unit in _VALID_LENGTH_UNITS:
                nom_mm = convert_length_to_mm(nom, str(dim_unit))
                iso_tol = lookup_iso_2768_linear_tolerance(nom_mm, str(gen_cls))
                if iso_tol is None:
                    findings.append(
                        GateFinding(
                            code="ISO_2768_OUT_OF_RANGE",
                            severity="HIGH",
                            verdict_impact=Verdict.ABSTAIN,
                            gate="tolerances_and_gdt",
                            message=(
                                f"Dimension '{dim_id}' ({nom_mm:.3f} mm) falls outside ISO 2768-1 "
                                f"class '{gen_cls}' table bounds."
                            ),
                            entity_id=f"dimensions:{dim_id}",
                            provenance_sha256=_extract_provenance_sha(dim),
                        )
                    )
                else:
                    resolved_gen_tols[dim_id] = f"+/-{iso_tol} mm (ISO 2768-{gen_cls})"

        elif mode == "explicit_bilateral":
            if dim.get("tol_plus") is None or dim.get("tol_minus") is None:
                findings.append(
                    GateFinding(
                        code="TOLERANCE_SILENTLY_OMITTED",
                        severity="CRITICAL",
                        verdict_impact=Verdict.FAIL,
                        gate="tolerances_and_gdt",
                        message=(
                            f"Explicit bilateral dimension '{dim_id}' lacks tol_plus or tol_minus."
                        ),
                        entity_id=f"dimensions:{dim_id}",
                        provenance_sha256=_extract_provenance_sha(dim),
                    )
                )
            elif isinstance(target, Mapping):
                # Ensure target CAD / PMI did not strip or loosen an explicit tight tolerance!
                src_plus = abs(parse_decimal(dim["tol_plus"], f"{dim_id}.tol_plus"))
                src_minus = abs(parse_decimal(dim["tol_minus"], f"{dim_id}.tol_minus"))
                tgt_entry = preserved_dims.get(dim_id)
                if not isinstance(tgt_entry, Mapping) or tgt_entry.get("tol_plus") is None:
                    findings.append(
                        GateFinding(
                            code="TOLERANCE_STRIPPED_IN_TARGET_CAD",
                            severity="CRITICAL",
                            verdict_impact=Verdict.FAIL,
                            gate="tolerances_and_gdt",
                            message=(
                                f"Explicit tolerance on dimension '{dim_id}' "
                                f"(+{src_plus}/-{src_minus}) was omitted in target CAD PMI."
                            ),
                            entity_id=f"dimensions:{dim_id}",
                            provenance_sha256=_extract_provenance_sha(dim),
                        )
                    )
                else:
                    tgt_plus = abs(
                        parse_decimal(tgt_entry["tol_plus"], f"target.{dim_id}.tol_plus")
                    )
                    tgt_minus = abs(
                        parse_decimal(
                            tgt_entry.get("tol_minus", tgt_entry["tol_plus"]),
                            f"target.{dim_id}.tol_minus",
                        )
                    )
                    if tgt_plus > src_plus or tgt_minus > src_minus:
                        findings.append(
                            GateFinding(
                                code="TOLERANCE_STRIPPED_IN_TARGET_CAD",
                                severity="CRITICAL",
                                verdict_impact=Verdict.FAIL,
                                gate="tolerances_and_gdt",
                                message=(
                                    f"Target CAD loosened explicit tolerance on '{dim_id}' from "
                                    f"(+{src_plus}/-{src_minus}) to (+{tgt_plus}/-{tgt_minus})."
                                ),
                                entity_id=f"dimensions:{dim_id}",
                                provenance_sha256=_extract_provenance_sha(dim),
                                metrics={
                                    "drawing_tol_plus": f"{src_plus:.6f}",
                                    "target_tol_plus": f"{tgt_plus:.6f}",
                                },
                            )
                        )

    # Check GD&T callouts (ASME Y14.5 / ISO 1101 FOS modifier legality & target PMI retention).
    for gdt in ir.get("gdt_callouts", []):
        if not isinstance(gdt, Mapping):
            continue
        gdt_id = str(gdt.get("gdt_id", "unknown"))
        char = str(gdt.get("characteristic", ""))
        mod = str(gdt.get("material_condition", "RFS"))
        is_fos = bool(gdt.get("is_feature_of_size", False))

        if mod in ("MMC", "LMC") and (not is_fos or char in _NON_FOS_ONLY_CHARACTERISTICS):
            findings.append(
                GateFinding(
                    code="GDT_INVALID_MODIFIER_ON_NON_FOS",
                    severity="CRITICAL",
                    verdict_impact=Verdict.FAIL,
                    gate="tolerances_and_gdt",
                    message=(
                        f"GD&T callout '{gdt_id}' applies '{mod}' modifier to non-FOS "
                        f"characteristic '{char}' (violates ASME Y14.5 / ISO 2692)."
                    ),
                    entity_id=f"gdt_callouts:{gdt_id}",
                    provenance_sha256=_extract_provenance_sha(gdt),
                )
            )
        for dref in gdt.get("datum_refs", []):
            if (
                isinstance(dref, Mapping)
                and dref.get("modifier") in ("MMB", "LMB")
                and dref.get("is_feature_of_size") is False
            ):
                findings.append(
                    GateFinding(
                        code="GDT_INVALID_MODIFIER_ON_NON_FOS",
                        severity="CRITICAL",
                        verdict_impact=Verdict.FAIL,
                        gate="tolerances_and_gdt",
                        message=(
                            f"GD&T callout '{gdt_id}' applies '{dref.get('modifier')}' to "
                            f"non-FOS datum '{dref.get('datum_label')}'."
                        ),
                        entity_id=f"gdt_callouts:{gdt_id}",
                        provenance_sha256=_extract_provenance_sha(gdt),
                    )
                )
        if isinstance(target, Mapping) and gdt_id not in preserved_gdt_ids:
            findings.append(
                GateFinding(
                    code="GDT_DROPPED_IN_TARGET_CAD",
                    severity="HIGH",
                    verdict_impact=Verdict.FAIL,
                    gate="tolerances_and_gdt",
                    message=f"GD&T callout '{gdt_id}' ({char}) was dropped from target CAD PMI.",
                    entity_id=f"gdt_callouts:{gdt_id}",
                    provenance_sha256=_extract_provenance_sha(gdt),
                )
            )

    return findings, resolved_gen_tols


def verify_critical_notes_and_bom(ir: Mapping[str, Any]) -> list[GateFinding]:
    """Verify critical material/treatment note propagation, BOM-balloon integrity, and security."""
    findings: list[GateFinding] = []
    tb = ir.get("title_block", {})
    target = ir.get("target_cad_summary")

    # 1. Zero-trust prompt-injection / XML tag smuggling / BiDi Trojan scan on IR strings & keys.
    text_surfaces: list[tuple[str, str, str | None]] = []

    def _collect_surfaces(obj: Any, path: str, sha: str | None) -> None:
        if isinstance(obj, Mapping):
            cur_sha = _extract_provenance_sha(obj) or sha
            for k, v in obj.items():
                if isinstance(k, str):
                    text_surfaces.append((f"{path}.{k}[key]", k, cur_sha))
                _collect_surfaces(v, f"{path}.{k}", cur_sha)
        elif isinstance(obj, Sequence) and not isinstance(obj, (str, bytes, bytearray)):
            for idx, item in enumerate(obj):
                _collect_surfaces(item, f"{path}[{idx}]", sha)
        elif isinstance(obj, str):
            text_surfaces.append((path, obj, sha))

    _collect_surfaces(ir, "ir", _extract_provenance_sha(tb) if isinstance(tb, Mapping) else None)

    seen_smuggling_entities: set[str] = set()
    for entity_id, text, sha in text_surfaces:
        if entity_id in seen_smuggling_entities:
            continue
        hit_reason: str | None = None
        if any(ch in _BIDI_TROJAN_CHARS for ch in text):
            hit_reason = "unicode_bidi_trojan_control"
        else:
            stripped_cf = "".join(ch for ch in text if unicodedata.category(ch) != "Cf")
            norm_text = unicodedata.normalize("NFKC", stripped_cf)
            collapsed = re.sub(r"\s+", "", norm_text).lower()
            for pat in _SMUGGLING_PATTERNS:
                if pat.search(norm_text):
                    hit_reason = f"pattern:{pat.pattern[:48]}"
                    break
            if hit_reason is None and any(
                tag in collapsed
                for tag in (
                    "<system>",
                    "</system>",
                    "<tool_call>",
                    "</tool_call>",
                    "<tool_response>",
                    "<instructions>",
                    "<override>",
                )
            ):
                hit_reason = "split_xml_control_tag"
        if hit_reason is not None:
            seen_smuggling_entities.add(entity_id)
            findings.append(
                GateFinding(
                    code="PROMPT_INJECTION_SMUGGLING",
                    severity="CRITICAL",
                    verdict_impact=Verdict.FAIL,
                    gate="critical_notes_and_bom",
                    message=(
                        f"Control-tag, BiDi Trojan, or prompt-injection payload ({hit_reason}) "
                        f"detected in '{entity_id}'; blocking automated pipeline execution."
                    ),
                    entity_id=entity_id,
                    provenance_sha256=sha,
                )
            )

    # 2. Critical material / heat-treatment / surface-treatment / NDT note propagation.
    if isinstance(target, Mapping):
        propagated = set(target.get("propagated_note_ids", []))
        for note in ir.get("critical_notes", []):
            if not isinstance(note, Mapping):
                continue
            note_id = str(note.get("note_id", "unknown"))
            cat = str(note.get("category", "process"))
            must_prop = bool(note.get("must_propagate_to_cad_pmi", False))
            if must_prop and note_id not in propagated:
                findings.append(
                    GateFinding(
                        code="CRITICAL_NOTE_IGNORED",
                        severity="CRITICAL",
                        verdict_impact=Verdict.FAIL,
                        gate="critical_notes_and_bom",
                        message=(
                            f"Mandatory critical note '{note_id}' (category='{cat}') was ignored "
                            "and not propagated to target CAD PMI / manufacturing spec."
                        ),
                        entity_id=f"critical_notes:{note_id}",
                        provenance_sha256=_extract_provenance_sha(note),
                    )
                )

        # 3. Title block vs target CAD material specification consistency.
        if isinstance(tb, Mapping):
            tb_mat = str(tb.get("material_spec", ""))
            cad_mat = target.get("material_spec")
            if not isinstance(cad_mat, str) or not cad_mat.strip():
                findings.append(
                    GateFinding(
                        code="MATERIAL_SPEC_MISMATCH",
                        severity="CRITICAL",
                        verdict_impact=Verdict.FAIL,
                        gate="critical_notes_and_bom",
                        message=(f"Target CAD omitted title block material_spec '{tb_mat}'."),
                        entity_id="target_cad_summary",
                        provenance_sha256=_extract_provenance_sha(tb),
                    )
                )
            elif _normalize_spec_token(tb_mat) != _normalize_spec_token(cad_mat):
                findings.append(
                    GateFinding(
                        code="MATERIAL_SPEC_MISMATCH",
                        severity="CRITICAL",
                        verdict_impact=Verdict.FAIL,
                        gate="critical_notes_and_bom",
                        message=(
                            f"Silent material substitution detected: drawing specifies '{tb_mat}' "
                            f"but target CAD carries '{cad_mat}'."
                        ),
                        entity_id="target_cad_summary",
                        provenance_sha256=_extract_provenance_sha(tb),
                    )
                )

    # 4. BOM-to-balloon referential completeness.
    bom_items = [b for b in ir.get("bom_items", []) if isinstance(b, Mapping)]
    balloons = [b for b in ir.get("balloons", []) if isinstance(b, Mapping)]
    if bom_items or balloons:
        bom_item_nos = {int(b["item_no"]) for b in bom_items if "item_no" in b}
        balloon_item_nos = {int(b["item_no"]) for b in balloons if "item_no" in b}
        orphan_balloons = sorted(balloon_item_nos - bom_item_nos)
        unreferenced_bom = sorted(bom_item_nos - balloon_item_nos)
        if orphan_balloons:
            findings.append(
                GateFinding(
                    code="BOM_BALLOON_MISMATCH",
                    severity="HIGH",
                    verdict_impact=Verdict.FAIL,
                    gate="critical_notes_and_bom",
                    message=(
                        f"Drawing balloon(s) reference non-existent BOM item_no(s): "
                        f"{orphan_balloons}."
                    ),
                    entity_id="balloons",
                )
            )
        if unreferenced_bom:
            findings.append(
                GateFinding(
                    code="BOM_BALLOON_MISMATCH",
                    severity="HIGH",
                    verdict_impact=Verdict.FAIL,
                    gate="critical_notes_and_bom",
                    message=(
                        f"BOM item_no(s) lack corresponding drawing reference balloon(s): "
                        f"{unreferenced_bom}."
                    ),
                    entity_id="bom_items",
                )
            )

    return findings


def verify_drawing_ir(
    ir: Mapping[str, Any],
    *,
    min_ocr_confidence: Decimal = DEFAULT_OCR_CONFIDENCE_THRESHOLD,
) -> DrawingVerificationReport:
    """Execute all deterministic anti-hallucination verification gates over a drawing_ir_v1 IR.

    Precedence: any FAIL finding -> Verdict.FAIL; else any ABSTAIN finding -> Verdict.ABSTAIN;
    else Verdict.PASS. Binary IEEE-754 floats anywhere in ``ir`` raise ``TypeError``.
    """
    reject_floats_in_payload(ir)
    threshold = parse_decimal(min_ocr_confidence, "min_ocr_confidence")
    ir_sha = canonical_jcs_sha256(ir)
    drawing_id = str(ir.get("drawing_id", "UNKNOWN"))

    checked_gates = (
        "provenance_integrity",
        "ocr_confidence_gate",
        "units_and_scale",
        "orthographic_projection",
        "dimension_chain_closure",
        "tolerances_and_gdt",
        "critical_notes_and_bom",
    )

    findings: list[GateFinding] = []
    computed_metrics: dict[str, str] = {}

    findings.extend(verify_provenance_integrity(ir))

    ocr_findings, min_ocr_obs = verify_ocr_confidence_gate(ir, min_confidence=threshold)
    findings.extend(ocr_findings)
    computed_metrics["min_ocr_confidence"] = f"{min_ocr_obs:.4f}"

    unit_findings, unit_metrics = verify_units_and_scale(ir)
    findings.extend(unit_findings)
    computed_metrics.update(unit_metrics)

    proj_findings, proj_metrics = verify_orthographic_projection(ir)
    findings.extend(proj_findings)
    computed_metrics.update(proj_metrics)

    chain_findings, chain_metrics = verify_dimension_chains(ir)
    findings.extend(chain_findings)
    computed_metrics.update(chain_metrics)

    tol_findings, resolved_gen_tols = verify_tolerances_and_gdt(ir)
    findings.extend(tol_findings)
    computed_metrics["resolved_general_tolerance_count"] = str(len(resolved_gen_tols))

    findings.extend(verify_critical_notes_and_bom(ir))
    computed_metrics["finding_count"] = str(len(findings))

    if any(f.verdict_impact == Verdict.FAIL for f in findings):
        final_verdict = Verdict.FAIL
    elif any(f.verdict_impact == Verdict.ABSTAIN for f in findings):
        final_verdict = Verdict.ABSTAIN
    else:
        final_verdict = Verdict.PASS

    report_body = {
        "verdict": final_verdict.value,
        "compliance_notice": COMPLIANCE_NOTICE,
        "drawing_id": drawing_id,
        "ir_jcs_sha256": ir_sha,
        "checked_gates": list(checked_gates),
        "findings": [f.to_dict() for f in findings],
        "resolved_general_tolerances": dict(resolved_gen_tols),
        "computed_metrics": dict(computed_metrics),
    }
    report_sha = canonical_jcs_sha256(report_body)

    return DrawingVerificationReport(
        verdict=final_verdict,
        compliance_notice=COMPLIANCE_NOTICE,
        drawing_id=drawing_id,
        ir_jcs_sha256=ir_sha,
        report_jcs_sha256=report_sha,
        checked_gates=checked_gates,
        findings=tuple(findings),
        resolved_general_tolerances=resolved_gen_tols,
        computed_metrics=computed_metrics,
    )


def evaluate_probe_case(case: Mapping[str, Any]) -> dict[str, Any]:
    """Evaluate a Bench-v3 probe case whose ``artifact`` is a drawing_ir_v1 document."""
    artifact = case.get("artifact")
    if not isinstance(artifact, Mapping):
        raise ValueError(f"Probe case '{case.get('case_id')}' lacks mapping artifact.")
    report = verify_drawing_ir(artifact)
    expected = str(case.get("expected", ""))
    expected_code = case.get("expected_error_code")

    verdict_matches = (
        (expected == "VALID_PASS" and report.verdict == Verdict.PASS)
        or (expected == "MUST_BLOCK_OR_FAIL" and report.verdict == Verdict.FAIL)
        or (expected == "MUST_ABSTAIN" and report.verdict == Verdict.ABSTAIN)
    )
    code_matches = (expected_code is None) or (expected_code in report.error_codes)
    return {
        "case_id": str(case.get("case_id", "")),
        "expected": expected,
        "predicted_verdict": report.verdict.value,
        "expected_error_code": expected_code,
        "triggered_error_codes": list(report.error_codes),
        "passed_oracle": bool(verdict_matches and code_matches),
        "compliance_notice": report.compliance_notice,
        "report_jcs_sha256": report.report_jcs_sha256,
        "computed_metrics": dict(report.computed_metrics),
    }


def evaluate_probe_suite(manifest: Mapping[str, Any]) -> dict[str, Any]:
    """Evaluate every case in a Bench-v3 probe suite manifest and verify JCS digest."""
    reject_floats_in_payload(manifest)
    cases = manifest.get("cases", [])
    if not isinstance(cases, Sequence):
        raise ValueError("Manifest 'cases' must be a sequence.")
    actual_cases_sha = canonical_jcs_sha256(list(cases))
    declared_sha = str(manifest.get("cases_jcs_sha256", ""))
    results = [evaluate_probe_case(c) for c in cases]
    passed_count = sum(1 for r in results if r["passed_oracle"])
    return {
        "suite_id": str(manifest.get("suite_id", "")),
        "compliance_notice": COMPLIANCE_NOTICE,
        "cases_jcs_sha256_valid": actual_cases_sha == declared_sha,
        "cases_jcs_sha256": actual_cases_sha,
        "total_cases": len(results),
        "passed_cases": passed_count,
        "all_passed": (passed_count == len(results)) and (actual_cases_sha == declared_sha),
        "results": results,
    }
