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
    "\ufe61": "*",
    "\uff0d": "-",
    "\u2217": "*",
    "\u2062": "*",
    "\u2215": "/",
    "\u00f7": "/",
    "\u22c6": "*",
    "\u2715": "*",
    "\u2716": "*",
    "\u2a2f": "*",
    "\u2a09": "*",
    "\u30fb": "*",
    "\uff65": "*",
    "\u2218": "*",
    "\u2027": "*",
    "\u0387": "*",
    "\u204e": "*",
    "\u2e31": "*",
    "\u2024": "*",
    "\u2297": "*",
    "\u2731": "*",
    "\u2732": "*",
    "\u2733": "*",
    "\u2e30": "*",
    "\u2055": "*",
    "\u29f8": "/",
    "\u2044": "/",
    "\u27cb": "/",
    "\u2571": "/",
    "\u2212": "-",
    "\u2043": "-",
    "\u2015": "-",
    "\ufe58": "-",
    "\ufe63": "-",
}
_PRESERVED_UNIT_GLYPHS: frozenset[str] = frozenset(
    {"\u00b0", "\u00b2", "\u00b3", "\u00b5", "\u03bc", "\u03a9", "\u00b9"}
)
_COMPOUND_OP_CATEGORIES: frozenset[str] = frozenset({"Sm", "So", "Po", "Sk", "Pd", "Pc", "Lm"})
_SLASH_MAPPED_OPS: frozenset[str] = frozenset(
    {"/", "\u2215", "\uff0f", "\u00f7", "\u2044", "\u29f8", "\u27cb", "\u2571"}
)
_QUOTED_IMPERIAL_PAIR_RE = re.compile(
    r'(["\'`|(~'
    "\u2032\u2033\u00a6\u2016"
    r"])[ \t]*((?:in|ft)[ \t]+(?:lbf|lb|lbs|kip|kips|ozf|oz|ton|tons)"
    r"|(?:lbf|lb|lbs|kip|kips|ozf|oz|ksi|psi|ft)[ \t]+in"
    r'|(?:lbf|lb|lbs|kip|kips|ozf|oz|ton|tons)[ \t]+ft)[ \t]*["\'`|)~'
    "\u2032\u2033\u00a6\u2016"
    r"]",
    re.IGNORECASE,
)
_SENTENCE_PUNCT_CHARS: frozenset[str] = frozenset({",", ";", ":", "!", "?"})
_INVISIBLE_FILLER_CHARS: frozenset[str] = frozenset(
    {"\u3164", "\u115f", "\u1160", "\uffa0", "\u17b4", "\u17b5", "\u180e"}
)


def _is_preserved_unit_glyph(ch: str) -> bool:
    cp = ord(ch)
    return (
        ch in _PRESERVED_UNIT_GLYPHS
        or cp == 0x2070
        or 0x2074 <= cp <= 0x207B
        or 0x2080 <= cp <= 0x2089
    )


def _is_unit_tok_char(ch: str) -> bool:
    return (ch.isascii() and (ch.isalnum() or ch == "_")) or _is_preserved_unit_glyph(ch)


def _is_b3_unit_token(tok: str) -> bool:
    if not tok:
        return False
    base = tok.lstrip("\u00b0\u00b5\u03bc").rstrip("\u00b2\u00b3\u00b9")
    while base and _is_preserved_unit_glyph(base[-1]):
        base = base[:-1]
    if not base:
        return False
    if (
        base in _SPACED_SI_UNIT_TOKENS
        or base in _EXTRA_UNIT_TOKENS
        or base.lower() in _IMPERIAL_PRECEDING_IN_UNITS
        or base.lower() in _IMPERIAL_FORCE_AFTER_LENGTH_UNITS
        or base.lower() in ("in", "ft", "sec", "hr", "min", "um", "nm", "bar", "atm")
    ):
        return True
    return (
        check_isq_compatibility(tok, tok).compatible
        or check_isq_compatibility(base, base).compatible
    )


def _extract_adjacent_tokens_span(s: str, start: int, end: int) -> tuple[str, str, bool]:
    n = len(s)
    l_pos = start - 1
    while l_pos >= 0 and s[l_pos] in (" ", "\t"):
        l_pos -= 1
    left_no_space = l_pos == start - 1
    l_end = l_pos + 1
    while l_pos >= 0 and _is_unit_tok_char(s[l_pos]):
        l_pos -= 1
    left_tok = s[l_pos + 1 : l_end]

    r_pos = end
    while r_pos < n and s[r_pos] in (" ", "\t"):
        r_pos += 1
    right_no_space = r_pos == end
    r_start = r_pos
    while r_pos < n and _is_unit_tok_char(s[r_pos]):
        r_pos += 1
    right_tok = s[r_start:r_pos]
    return (left_tok, right_tok, left_no_space and right_no_space)


def _is_compound_run_char(ch: str) -> bool:
    if ch == "\uff0e" or ch in _SLASH_MAPPED_OPS or _is_preserved_unit_glyph(ch):
        return False
    if ch in ("*", "-", "\\", "~"):
        return True
    if ch in _OPERATOR_CHAR_MAP:
        return True
    cp = ord(ch)
    if cp > 127:
        cat = unicodedata.category(ch)
        if cat in _COMPOUND_OP_CATEGORIES or 0x208A <= cp <= 0x209F:
            return unicodedata.normalize("NFKC", ch) not in _SENTENCE_PUNCT_CHARS
    return False


def _normalize_space_and_invisible(text: str) -> str:
    """Normalize invisibles, Unicode brackets/quotes, ops, Pd dashes, and compound runs."""
    pass1: list[str] = []
    for ch in text:
        if ch in _OPERATOR_CHAR_MAP:
            pass1.append(ch)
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
            pass1.append(" ")
        elif ch == "<" or ch in ("\uff1c", "\ufe64", "\u226a") or cat in ("Ps", "Pi"):
            pass1.append("(")
        elif ch == ">" or ch in ("\uff1e", "\ufe65", "\u226b") or cat in ("Pe", "Pf"):
            pass1.append(")")
        else:
            pass1.append(ch)

    cleaned = _QUOTED_IMPERIAL_PAIR_RE.sub(r"(\2)", "".join(pass1))
    out: list[str] = []
    n = len(cleaned)
    idx = 0
    while idx < n:
        ch = cleaned[idx]
        if ch == "\uff0e":
            prev_is_digit = idx > 0 and cleaned[idx - 1].isascii() and cleaned[idx - 1].isdigit()
            next_is_digit = (
                idx + 1 < n and cleaned[idx + 1].isascii() and cleaned[idx + 1].isdigit()
            )
            out.append("." if (prev_is_digit and next_is_digit) else "*")
            idx += 1
            continue
        if _is_preserved_unit_glyph(ch):
            out.append(ch)
            idx += 1
            continue
        if ch in ("|", "+"):
            end = idx + 1
            scan = end
            while scan < n:
                if cleaned[scan] in ("|", "+"):
                    scan += 1
                    end = scan
                elif cleaned[scan] in (" ", "\t"):
                    scan += 1
                else:
                    break
            l_tok, r_tok, _ = _extract_adjacent_tokens_span(cleaned, idx, end)
            if l_tok and r_tok and _is_b3_unit_token(l_tok) and _is_b3_unit_token(r_tok):
                out.append("*")
                idx = end
                continue
        if ch == ".":
            end = idx + 1
            dot_count = 1
            scan = end
            while scan < n:
                if cleaned[scan] == ".":
                    dot_count += 1
                    scan += 1
                    end = scan
                elif cleaned[scan] in (" ", "\t"):
                    scan += 1
                else:
                    break
            if dot_count >= 2:
                l_tok, r_tok, _ = _extract_adjacent_tokens_span(cleaned, idx, end)
                if l_tok and r_tok and _is_b3_unit_token(l_tok) and _is_b3_unit_token(r_tok):
                    out.append("*")
                    idx = end
                    continue
        if ch in ("&", ":", "=", ";"):
            end = idx + 1
            while end < n and cleaned[end] in ("&", ":", "=", ";"):
                end += 1
            l_tok, r_tok, tightly_adj = _extract_adjacent_tokens_span(cleaned, idx, end)
            if (
                tightly_adj
                and l_tok
                and r_tok
                and _is_b3_unit_token(l_tok)
                and _is_b3_unit_token(r_tok)
            ):
                out.append("*")
                idx = end
                continue
        if _is_compound_run_char(ch):
            end = idx + 1
            while end < n and _is_compound_run_char(cleaned[end]):
                end += 1
            run_len = end - idx
            if run_len >= 2 or ch in ("\\", "~") or ord(ch) > 127:
                l_tok, r_tok, tightly_adj = _extract_adjacent_tokens_span(cleaned, idx, end)
                is_between_units = bool(
                    l_tok and r_tok and _is_b3_unit_token(l_tok) and _is_b3_unit_token(r_tok)
                )
                if (
                    not is_between_units
                    and tightly_adj
                    and l_tok.isalpha()
                    and r_tok.isalpha()
                    and not (
                        run_len == 1
                        and ord(ch) > 127
                        and unicodedata.normalize("NFKC", ch) in _SENTENCE_PUNCT_CHARS
                    )
                ):
                    is_between_units = True
                if is_between_units:
                    out.append("*")
                    idx = end
                    continue
        cp = ord(ch)
        cat = unicodedata.category(ch)
        mapped = _OPERATOR_CHAR_MAP.get(ch)
        if mapped is not None:
            out.append(mapped)
            idx += 1
            continue
        if cat == "Pd":
            out.append("-")
            idx += 1
            continue
        if cp > 127 and (0xFE50 <= cp <= 0xFE6F or 0xFF01 <= cp <= 0xFF60 or cat.startswith("P")):
            out.append(unicodedata.normalize("NFKC", ch))
        else:
            out.append(ch)
        idx += 1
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
    r"(?<![A-Za-z0-9_])(?:\d+(?:\.\d+)?|\.\d+)(?:[eE][+-]?\d+)?"
    r"[ \t]*[\(\[\{]?[ \t]*(?:in|ft)[ \t]+$",
    re.IGNORECASE,
)
_BRACKETED_IMPERIAL_LEN_RE = re.compile(r"[\(\[\{][ \t]*(?:in|ft)[ \t]+$", re.IGNORECASE)
_SPACED_COMPOUND_UNIT_RE = re.compile(r"^([A-Za-z]+)[ \t]+([A-Za-z]+)$")
_STAR_COMPOUND_UNIT_RE = re.compile(r"^([A-Za-z]+)\*([A-Za-z]+)$")
_UNIT_BOUNDARY_EXTRA = (
    r"\u00b7\u22c5\u00d7\u2044\u2215\u00f7\u2219\u2022"
    r"\u00b0\-\u00b2\u00b3\u00b9\u2070-\u2079\u207a\u207b\u2080-\u2089"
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
    t1_low, t2_low = tok1.lower(), tok2.lower()
    if t1_low in _IMPERIAL_PRECEDING_IN_UNITS and t2_low == "in":
        return True
    if t1_low in _IMPERIAL_FORCE_AFTER_LENGTH_UNITS and t2_low == "ft":
        return True
    return t1_low in ("in", "ft") and t2_low in _IMPERIAL_FORCE_AFTER_LENGTH_UNITS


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
            next_low = next_tok.lower()
            last_low = last_tok.lower()
            if (
                next_tok in _SPACED_SI_UNIT_TOKENS
                or (next_low == "in" and last_low in _IMPERIAL_PRECEDING_IN_UNITS)
                or (next_low == "ft" and last_low in _IMPERIAL_FORCE_AFTER_LENGTH_UNITS)
                or (last_low in ("in", "ft") and next_low in _IMPERIAL_FORCE_AFTER_LENGTH_UNITS)
            ):
                continue
        m_prev = re.search(r"(?<![A-Za-z])([A-Za-z]+)[ \t]+$", before)
        if m_prev is not None:
            prev_tok = m_prev.group(1)
            prev_low = prev_tok.lower()
            first_low = first_tok.lower()
            if (
                prev_tok in _SPACED_SI_UNIT_TOKENS
                or (first_low == "in" and prev_low in _IMPERIAL_PRECEDING_IN_UNITS)
                or (first_low == "ft" and prev_low in _IMPERIAL_FORCE_AFTER_LENGTH_UNITS)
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
        m_dot_next = re.match(r"^[ \t]+\.[ \t]*([A-Za-z]+)(?![A-Za-z])", after)
        if m_dot_next is not None and _is_valid_spaced_compound_pair(last_tok, m_dot_next.group(1)):
            continue
        m_tight_dot_next = re.match(r"^\.[ \t]+([a-z]+)(?![A-Za-z])", after)
        if m_tight_dot_next is not None and _is_valid_spaced_compound_pair(
            last_tok, m_tight_dot_next.group(1)
        ):
            continue
        m_dot_prev = re.search(r"(?<![A-Za-z])([A-Za-z]+)[ \t]+\.[ \t]*$", before)
        if m_dot_prev is not None and _is_valid_spaced_compound_pair(
            m_dot_prev.group(1), first_tok
        ):
            continue
        m_tight_dot_prev = re.search(r"(?<![A-Za-z])([A-Za-z]+)\.[ \t]+$", before)
        if (
            m_tight_dot_prev is not None
            and first_tok.islower()
            and _is_valid_spaced_compound_pair(m_tight_dot_prev.group(1), first_tok)
        ):
            continue
        if first_tok.lower() in _IMPERIAL_FORCE_AFTER_LENGTH_UNITS and (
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
