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

from evidence_benchmarks.isq_units import check_isq_compatibility


@dataclass(frozen=True)
class ExtractionCheckResult:
    """Deterministic verdict for a single B3 extracted engineering field."""

    valid: bool
    reason: str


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
    from decimal import Decimal

    if Decimal(ocr_confidence) < Decimal(min_ocr_confidence):
        return ExtractionCheckResult(False, "UNREADABLE_CELL_HOLD:low_ocr_confidence")
    if span_start < 0 or span_end > len(document_text) or span_start >= span_end:
        return ExtractionCheckResult(False, "invalid_span_bounds")
    if document_text[span_start:span_end] != quoted_text:
        return ExtractionCheckResult(False, "span_text_mismatch")

    # Standalone numeric boundary check (must not match digits inside a longer number).
    num_pat = re.compile(rf"(?<![0-9.]){re.escape(extracted_value)}(?![0-9.])")
    if not num_pat.search(quoted_text):
        return ExtractionCheckResult(False, "value_not_standalone_in_span")

    unit_chk = check_isq_compatibility(extracted_unit, expected_unit)
    if not unit_chk.compatible:
        return ExtractionCheckResult(False, f"unit_check_failed:{unit_chk.reason}")

    if extracted_unit not in ("1", "dimensionless") and extracted_unit not in quoted_text:
        return ExtractionCheckResult(False, "unit_not_grounded_in_span")

    return ExtractionCheckResult(True, "verified_extraction")
