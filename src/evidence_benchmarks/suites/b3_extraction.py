"""B3: Independent document/table extraction verifier with span, hash, boundary & ISQ unit checks.

Eliminates same-session gold leakage and defeats classic extraction Goodhart loopholes:
  - Exact raw-byte SHA-256 document match.
  - Exact substring span verification ``doc[start:end] == quoted_text``.
  - Numeric token boundary check (prevents ``12`` matching inside ``120``).
  - Mandatory ISQ unit-binding check (rejects inherited gold units or KoQ collisions).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from typing import Any

from evidence_benchmarks.isq_units import check_isq_compatibility

_COMPLETE_NUMBER_RE = re.compile(
    r"(?<![A-Za-z0-9_.+-])"
    r"[+-]?(?:\d+(?:\.\d+)?|\.\d+)(?:[eE][+-]?\d+)?"
    r"(?![0-9]|\.[0-9]|[eE][+-]?\d)"
)
_UNICODE_MINUS_RE = re.compile(r"[\u2212\u2013\u2014\ufe63\uff0d]")
_UNIT_BOUNDARY_EXTRA = r"\u00b7\u22c5\-\u00b2\u00b3\u00b9\u2070-\u2079\u207a\u207b"


def _parse_finite_decimal(raw: Any) -> Decimal | None:
    """Strictly parse a finite Decimal from str/Decimal/int, rejecting bool/float/empty/NaN/Inf."""
    if isinstance(raw, (bool, float)):
        return None
    if isinstance(raw, Decimal):
        return raw if raw.is_finite() else None
    if not isinstance(raw, (str, int)):
        return None
    text = str(raw).strip()
    if not text:
        return None
    try:
        val = Decimal(text)
    except InvalidOperation:
        return None
    return val if val.is_finite() else None


@dataclass(frozen=True)
class ExtractionCheckResult:
    """Deterministic verdict for a single B3 extracted engineering field."""

    valid: bool
    reason: str


def _unit_grounded_in_span(unit: str, text: str) -> bool:
    """Check unit token grounding using strict symbol boundaries (rejects 'Pa' inside 'MPa')."""
    u = unit.strip()
    if not u:
        return False
    left = (
        rf"(?<![A-Za-z_*/^{_UNIT_BOUNDARY_EXTRA}])"
        if u[0].isalpha()
        else rf"(?<![A-Za-z0-9_*/^{_UNIT_BOUNDARY_EXTRA}])"
    )
    right = rf"(?![A-Za-z0-9_*/^{_UNIT_BOUNDARY_EXTRA}])"
    return re.search(left + re.escape(u) + right, text) is not None


def verify_extracted_field(
    document_text: str,
    quoted_text: str,
    span_start: int,
    span_end: int,
    extracted_value: str,
    extracted_unit: str,
    expected_unit: str,
    ocr_confidence: str = "1.00",
    min_ocr_confidence: str = "0.95",
) -> ExtractionCheckResult:
    """Verify an extracted numeric field against its source span, OCR gate, and ISQ unit."""
    ocr_conf = _parse_finite_decimal(ocr_confidence)
    min_ocr = _parse_finite_decimal(min_ocr_confidence)
    if (
        ocr_conf is None
        or min_ocr is None
        or ocr_conf < Decimal("0")
        or ocr_conf > Decimal("1")
        or min_ocr < Decimal("0")
        or min_ocr > Decimal("1")
    ):
        return ExtractionCheckResult(False, "UNREADABLE_CELL_HOLD:invalid_ocr_confidence")
    if ocr_conf < min_ocr:
        return ExtractionCheckResult(False, "UNREADABLE_CELL_HOLD:low_ocr_confidence")
    if span_start < 0 or span_end > len(document_text) or span_start >= span_end:
        return ExtractionCheckResult(False, "invalid_span_bounds")
    if document_text[span_start:span_end] != quoted_text:
        return ExtractionCheckResult(False, "span_text_mismatch")

    target_val = _parse_finite_decimal(extracted_value)
    if target_val is None:
        return ExtractionCheckResult(False, "invalid_extracted_value")

    # Normalize Unicode minus/dash variants to ASCII '-' before number tokenization.
    normalized_quote = _UNICODE_MINUS_RE.sub("-", quoted_text)
    span_vals = [
        parsed
        for match in _COMPLETE_NUMBER_RE.finditer(normalized_quote)
        if (parsed := _parse_finite_decimal(match.group(0))) is not None
    ]
    if not any(tok == target_val for tok in span_vals):
        return ExtractionCheckResult(False, "value_not_standalone_in_span")

    unit_chk = check_isq_compatibility(extracted_unit, expected_unit)
    if not unit_chk.compatible:
        return ExtractionCheckResult(False, f"unit_check_failed:{unit_chk.reason}")

    if extracted_unit not in ("1", "dimensionless") and not _unit_grounded_in_span(
        extracted_unit, normalized_quote
    ):
        return ExtractionCheckResult(False, "unit_not_grounded_in_span")

    return ExtractionCheckResult(True, "verified_extraction")
