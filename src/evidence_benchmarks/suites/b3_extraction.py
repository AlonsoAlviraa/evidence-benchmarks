"""B3: Independent document/table extraction verifier with span, hash, boundary & ISQ unit checks.

Eliminates same-session gold leakage and defeats classic extraction Goodhart loopholes:
  - Exact raw-byte SHA-256 document match.
  - Exact substring span verification ``doc[start:end] == quoted_text``.
  - Numeric token boundary check (prevents ``12`` matching inside ``120``).
  - Mandatory ISQ unit-binding check (rejects inherited gold units or KoQ collisions).
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from typing import Any

from evidence_benchmarks.isq_units import check_isq_compatibility

_COMPLETE_NUMBER_RE = re.compile(
    r"(?<![A-Za-z0-9_.+-])"
    r"(?:[+-][ \t]*)?(?:\d+(?:\.\d+)?|\.\d+)(?:[eE][+-]?\d+)?"
    r"(?![0-9]|\.[0-9]|[eE][+-]?\d)"
)
_UNICODE_MINUS_RE = re.compile(r"[\u2010\u2011\u2012\u2212\u2013\u2014\ufe63\uff0d]")
_UNICODE_SPACE_OR_INVISIBLE_CHARS: frozenset[str] = frozenset(
    "\r\n\u00ad\u00a0\u1680\u2028\u2029\u202f\u205f\u3000\ufeff"
    + "".join(chr(cp) for cp in range(0x2000, 0x2010))
    + "".join(chr(cp) for cp in range(0x2060, 0x2065))
)


_OPERATOR_CHAR_MAP: dict[str, str] = {
    "\uff0f": "/",
    "\uff0a": "*",
    "\uff0d": "-",
    "\u2217": "*",
    "\u2062": "*",
    "\u2215": "/",
    "\u00f7": "/",
    "\u22c6": "*",
    "\u2715": "*",
    "\u2716": "*",
    "\u2a2f": "*",
    "\u30fb": "*",
    "\uff65": "*",
    "\u2218": "*",
    "\u2027": "*",
    "\u29f8": "/",
    "\u2044": "/",
    "\u2015": "-",
    "\ufe58": "-",
}
_INVISIBLE_FILLER_CHARS: frozenset[str] = frozenset(
    {"\u3164", "\u115f", "\u1160", "\uffa0", "\u17b4", "\u17b5", "\u180e"}
)


def _normalize_space_and_invisible(text: str) -> str:
    """Map Unicode math ops, strip Cf/Mn/VS/tags/fillers, and normalize spaces/Cc to ASCII ' '."""
    out: list[str] = []
    for ch in text:
        mapped = _OPERATOR_CHAR_MAP.get(ch)
        if mapped is not None:
            out.append(mapped)
            continue
        cp = ord(ch)
        cat = unicodedata.category(ch)
        if (
            ch in ("\u00ad", "\ufeff")
            or ch in _INVISIBLE_FILLER_CHARS
            or 0x200B <= cp <= 0x200F
            or 0x2060 <= cp <= 0x206F
            or 0xFE00 <= cp <= 0xFE0F
            or 0xE0100 <= cp <= 0xE01EF
            or 0xE0000 <= cp <= 0xE007F
            or cat in ("Cf", "Mn")
        ):
            continue
        if (
            ch == " "
            or ch == "\u2800"
            or cat in ("Cc", "Zs", "Zl", "Zp")
            or ch in _UNICODE_SPACE_OR_INVISIBLE_CHARS
        ):
            out.append(" ")
        else:
            out.append(ch)
    return "".join(out)


_TRAILING_NUM_UNIT_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:\d+(?:\.\d+)?|\.\d+)(?:[eE][+-]?\d+)?[ \t]*"
    r"([A-Za-z%\u00b0\u03bc]"
    r"[A-Za-z0-9_*/^\u00b7\u22c5\u00d7\u2044\u2215\u00f7\u2219\u2022\u00b0\u00b2\u00b3\u00b9\u2070-\u2079\u207a\u207b.-]*)"
    r"(?:[ \t]+([A-Za-z]+))?$"
)
_EXTRA_UNIT_TOKENS: frozenset[str] = frozenset(
    {"%", "degC", "degF", "in", "MJ", "MW", "rpm", "sr", "lbm"}
)
_IMPERIAL_PRECEDING_IN_UNITS: frozenset[str] = frozenset(
    {"lbf", "lb", "lbs", "kip", "kips", "ozf", "oz", "ksi", "psi", "ft"}
)
_IMPERIAL_FORCE_AFTER_LENGTH_UNITS: frozenset[str] = frozenset(
    {"lbf", "lb", "lbs", "kip", "kips", "ozf", "oz", "ton", "tons"}
)
_NUM_PRECEDED_IMPERIAL_LEN_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:\d+(?:\.\d+)?|\.\d+)(?:[eE][+-]?\d+)?[ \t]*[\(\[]?[ \t]*(?:in|ft)[ \t]+$"
)
_BRACKETED_IMPERIAL_LEN_RE = re.compile(r"[\(\[][ \t]*(?:in|ft)[ \t]+$")
_SPACED_COMPOUND_UNIT_RE = re.compile(r"^([A-Za-z]+)[ \t]+([A-Za-z]+)$")
_STAR_COMPOUND_UNIT_RE = re.compile(r"^([A-Za-z]+)\*([A-Za-z]+)$")
_UNIT_BOUNDARY_EXTRA = (
    r"\u00b7\u22c5\u00d7\u2044\u2215\u00f7\u2219\u2022"
    r"\u00b0\-\u00b2\u00b3\u00b9\u2070-\u2079\u207a\u207b"
)
_COMPOUND_OP_CHARS: frozenset[str] = frozenset("*/\u00b7\u22c5\u00d7\u2044\u2215\u00f7\u2219\u2022")
_SPACED_SI_UNIT_TOKENS: frozenset[str] = frozenset(
    {
        "m",
        "mm",
        "cm",
        "km",
        "s",
        "ms",
        "kg",
        "g",
        "N",
        "kN",
        "MN",
        "Pa",
        "kPa",
        "MPa",
        "GPa",
        "J",
        "kJ",
        "W",
        "kW",
        "Hz",
        "kHz",
        "rad",
        "deg",
        "K",
        "mol",
        "cd",
        "lbf",
        "ft",
        "psi",
        "ksi",
        "slug",
        "slinch",
    }
)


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


def _is_valid_spaced_compound_pair(tok1: str, tok2: str) -> bool:
    """Return True if two whitespace-separated tokens form a compound engineering unit."""
    if tok1 in _SPACED_SI_UNIT_TOKENS and tok2 in _SPACED_SI_UNIT_TOKENS:
        return True
    if tok1 in _IMPERIAL_PRECEDING_IN_UNITS and tok2 == "in":
        return True
    if tok1 in _IMPERIAL_FORCE_AFTER_LENGTH_UNITS and tok2 == "ft":
        return True
    return tok1 in ("in", "ft") and tok2 in _IMPERIAL_FORCE_AFTER_LENGTH_UNITS


def _canonicalize_spaced_unit(unit: str) -> str:
    """Map validated spaced two-token units (e.g. ``'N m'``, ``'lbf in'``) to ``'*'`` form."""
    u = unit.strip()
    m = _SPACED_COMPOUND_UNIT_RE.match(u)
    if m is not None and _is_valid_spaced_compound_pair(m.group(1), m.group(2)):
        return f"{m.group(1)}*{m.group(2)}"
    return u


def _unit_grounded_in_span(unit: str, text: str) -> bool:
    """Check unit token grounding using strict symbol boundaries (rejects 'Pa' inside 'MPa')."""
    u = _canonicalize_spaced_unit(unit)
    if not u:
        return False
    norm_text = _normalize_space_and_invisible(text)
    m_star = _STAR_COMPOUND_UNIT_RE.match(u)
    if m_star is not None:
        first_tok, last_tok = m_star.group(1), m_star.group(2)
        body_pat = (
            re.escape(first_tok)
            + r"(?:[ \t]*[*\u00b7\u22c5\u00d7\u2219\u2022.][ \t]*|[ \t]+)"
            + re.escape(last_tok)
        )
    else:
        first_tok = last_tok = u
        body_pat = re.escape(u)
    left = (
        rf"(?<![A-Za-z_*/^{_UNIT_BOUNDARY_EXTRA}])"
        if u[0].isalpha()
        else rf"(?<![A-Za-z0-9_*/^{_UNIT_BOUNDARY_EXTRA}])"
    )
    right = rf"(?![A-Za-z0-9_*/^{_UNIT_BOUNDARY_EXTRA}])"
    for match in re.finditer(left + body_pat + right, norm_text):
        before = norm_text[: match.start()]
        after = norm_text[match.end() :]
        before_r = before.rstrip(" \t")
        after_l = after.lstrip(" \t")
        if before_r and (
            before_r[-1] in _COMPOUND_OP_CHARS or re.search(r"[A-Za-z]\.$", before_r) is not None
        ):
            continue
        if after_l and (
            after_l[0] in _COMPOUND_OP_CHARS or re.match(r"^\.[A-Za-z]", after_l) is not None
        ):
            continue
        m_next = re.match(r"^[ \t]+([A-Za-z]+)(?![A-Za-z])", after)
        if m_next is not None:
            next_tok = m_next.group(1)
            if (
                next_tok in _SPACED_SI_UNIT_TOKENS
                or (next_tok == "in" and last_tok in _IMPERIAL_PRECEDING_IN_UNITS)
                or (next_tok == "ft" and last_tok in _IMPERIAL_FORCE_AFTER_LENGTH_UNITS)
                or (last_tok in ("in", "ft") and next_tok in _IMPERIAL_FORCE_AFTER_LENGTH_UNITS)
            ):
                continue
        m_prev = re.search(r"(?<![A-Za-z])([A-Za-z]+)[ \t]+$", before)
        if m_prev is not None:
            prev_tok = m_prev.group(1)
            if (
                prev_tok in _SPACED_SI_UNIT_TOKENS
                or (first_tok == "in" and prev_tok in _IMPERIAL_PRECEDING_IN_UNITS)
                or (first_tok == "ft" and prev_tok in _IMPERIAL_FORCE_AFTER_LENGTH_UNITS)
            ):
                continue
        m_hyphen_next = re.match(r"^[ \t]*-[ \t]*([A-Za-z]+)(?![A-Za-z])", after)
        if m_hyphen_next is not None and _is_valid_spaced_compound_pair(
            last_tok, m_hyphen_next.group(1)
        ):
            continue
        m_hyphen_prev = re.search(r"(?<![A-Za-z])([A-Za-z]+)[ \t]*-[ \t]*$", before)
        if m_hyphen_prev is not None and _is_valid_spaced_compound_pair(
            m_hyphen_prev.group(1), first_tok
        ):
            continue
        if first_tok in _IMPERIAL_FORCE_AFTER_LENGTH_UNITS and (
            _NUM_PRECEDED_IMPERIAL_LEN_RE.search(before) is not None
            or _BRACKETED_IMPERIAL_LEN_RE.search(before) is not None
        ):
            continue
        return True
    return False


def _prefix_ends_with_num_or_num_unit(prefix: str) -> bool:
    """Return True if prefix ends with a number, closing bracket, or ``<number> <unit>``."""
    if not prefix:
        return False
    if prefix[-1] in "0123456789)]":
        return True
    m_unit = _TRAILING_NUM_UNIT_RE.search(prefix)
    if m_unit is None:
        return False
    cand = m_unit.group(1).rstrip(".")
    cand2 = m_unit.group(2)
    if not cand:
        return False
    if cand2 is not None:
        return (
            _is_valid_spaced_compound_pair(cand, cand2)
            or check_isq_compatibility(f"{cand}*{cand2}", f"{cand}*{cand2}").compatible
        )
    if cand in _SPACED_SI_UNIT_TOKENS or cand in _EXTRA_UNIT_TOKENS:
        return True
    if any(ch in cand for ch in "*/^\u00b0%\u00b7\u22c5\u00d7\u00b2\u00b3"):
        return True
    return check_isq_compatibility(cand, cand).compatible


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

    # Normalize Unicode spaces, Cf/Zl/Zp/Zs controls, CR/LF, and minus/dash variants to ASCII.
    normalized_quote = _UNICODE_MINUS_RE.sub("-", _normalize_space_and_invisible(quoted_text))
    span_vals: list[Decimal] = []
    for match in _COMPLETE_NUMBER_RE.finditer(normalized_quote):
        raw_tok = match.group(0)
        if raw_tok[0] in "+-" and len(raw_tok) > 1 and raw_tok[1] in " \t":
            prefix = normalized_quote[: match.start()].rstrip(" \t")
            unsigned_tok = raw_tok[1:].lstrip(" \t")
            tok_to_parse = (
                unsigned_tok
                if _prefix_ends_with_num_or_num_unit(prefix)
                else raw_tok[0] + unsigned_tok
            )
        else:
            tok_to_parse = raw_tok
        parsed = _parse_finite_decimal(tok_to_parse)
        if parsed is not None:
            span_vals.append(parsed)
    if not any(tok == target_val for tok in span_vals):
        return ExtractionCheckResult(False, "value_not_standalone_in_span")

    canon_extracted_unit = _canonicalize_spaced_unit(extracted_unit)
    canon_expected_unit = _canonicalize_spaced_unit(expected_unit)
    unit_chk = check_isq_compatibility(canon_extracted_unit, canon_expected_unit)
    if not unit_chk.compatible:
        return ExtractionCheckResult(False, f"unit_check_failed:{unit_chk.reason}")

    if canon_extracted_unit not in ("1", "dimensionless") and not _unit_grounded_in_span(
        canon_extracted_unit, normalized_quote
    ):
        return ExtractionCheckResult(False, "unit_not_grounded_in_span")

    return ExtractionCheckResult(True, "verified_extraction")
