"""Streaming pure-Decimal NASTRAN/MYSTRAN (.bdf/.dat & .f06) deterministic auditor.

Designed for large industrial finite-element decks and multi-megabyte ``.f06`` solver logs:
  - True line-by-line streaming (never loads full multi-MB files into memory or LLM context).
  - Pure ``decimal.Decimal`` arithmetic (zero Python ``float`` anywhere) with NASTRAN compact
    scientific notation parsing (e.g. ``7.17+4``, ``2.70-9``, ``1.0D-12``).
  - 6-DOF static equilibrium sign law ``|OLOAD + SPCFORCE|`` (default gate ``eq_res < 1e-4``).
  - Numerical conditioning gates: ``MAXRATIO < 1e7``, ``|EPSILON| < 1e-9``, solver fatal
    messages (while allowing benign ``USER INFORMATION MESSAGE`` records).
  - Rigid-body mechanism detection (missing/unreferenced SPC sets, under-constrained DOFs).
  - ``RBE2`` / ``RBE3`` over-constraint detection (M-set/S-set SPC conflicts, double M-set
    dependency, self/cyclic loops, and ``.f06`` UFM 2101 diagnostics).
  - Prompt-injection and XML smuggling scanner across ``$`` comments (single-line, split
    multi-line, Unicode Bidi Trojan chars, and NFKC homoglyphs).
  - Imperial/SI unit-swap detection across ``MAT1``/``FORCE``/``MOMENT``/``GRID``
    (``lbf``/``N``, ``in``/``mm``, ``slug``/``tonne``/``kg``, ``E``-``G``-``NU`` elastic
    identity, and ``sqrt(E / (RHO * WTMASS))`` longitudinal wave-speed coherence).

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import hashlib
import re
import unicodedata
from collections import deque
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass
from decimal import ROUND_CEILING, ROUND_FLOOR, Decimal, InvalidOperation, Overflow, localcontext
from pathlib import Path
from typing import Any

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.decimal_stats import to_decimal
from evidence_benchmarks.provenance import sha256_jcs

DOF_NAMES: tuple[str, ...] = ("T1", "T2", "T3", "R1", "R2", "R3")

DEFAULT_MAX_EQ_RESIDUAL = Decimal("1e-4")
DEFAULT_MAX_EPSILON = Decimal("1e-9")
DEFAULT_MAX_MAXRATIO = Decimal("1e7")

_NASTRAN_COMPACT_EXP_RE = re.compile(r"^([+-]?(?:\d+(?:\.\d*)?|\.\d+))\s*([+-])\s*(\d+)\Z")
_OVERFLOW_SCI_TOKEN_RE = re.compile(r"^[+-]?(?:\d+(?:\.\d*)?|\.\d+)[EeDd][+-]?(\d+)\Z")
_MAX_SAFE_DECIMAL_EXPONENT = 100_000


class FortranNumericOverflowError(ValueError):
    """Raised when a Fortran numeric token exceeds safe finite Decimal bounds."""


_SCI_NUM_RE = re.compile(
    r"(?:[+-]|(?<![0-9A-Za-z_.#]))"
    r"(?:\d++(?:\.\d*+)?|\.\d++)"
    r"(?:[EeDd][ \t]*+[+-]?[ \t]*+\d++|[+-]\d++(?![.\dEeDd]))?"
    r"(?![0-9#A-Za-z._])",
    re.ASCII,
)
_FOUR_PLUS_STARS_RE = re.compile(r"\*{4,}")
_FOOTNOTE_STARS_RE = re.compile(r"^\*{1,3}\Z")
_STRICT_F06_NUM_TOKEN_RE = re.compile(
    r"^[+-]?(?:\d++(?:\.\d*+)?|\.\d++)"
    r"(?:[EeDd][ \t]*+[+-]?[ \t]*+\d++|[ \t]{0,2}[+-]\d++)?\Z",
    re.ASCII,
)
_PLAIN_MANTISSA_TOKEN_RE = re.compile(r"^[+-]?(?:\d++(?:\.\d*+)?|\.\d++)\Z")
_SPACED_EXP_TAIL_RE = re.compile(r"^[+-]\d{1,3}\Z")
_EXP_SIGN_TAIL_RE = re.compile(r"^[EeDd][+-]?\Z")
_UNSIGNED_INT_TOKEN_RE = re.compile(r"^[+-]?\d++\Z")
_DETACHED_EXP_HEAD_RE = re.compile(r"^(?:[EeDd](?:[+-]|\d|$)|[+-]\d)", re.ASCII)
_DETACHED_EXP_TOKEN_RE = re.compile(r"^[EeDd](?:[+-]\S*|\d\S*)\Z", re.ASCII)
_DETACHED_EXP_OVERFLOW_RE = re.compile(r"^[EeDd]?[+-]?(\d+)\Z", re.ASCII)
_MALFORMED_NUM_LIKE_RE = re.compile(
    r"^[+-]?(?:\d++(?:\.\d*+)?|\.\d++)(?:[EeDd]\S*|[+-][^\d\s]\S*|#\S*|\.\S*)\Z",
    re.ASCII,
)
_FORTRAN_OVERFLOW_KW_RE = re.compile(
    r"(?:EPSILON|MAXRATIO|STRAIN\s+ENERGY\s+ERROR\s+RATIO|RATIO\s+OF\s+MATRIX\s+DIAGONAL"
    r"|BUCKLING\s+(?:LOAD\s+)?FACTOR|EIGENVALUE|LAMBDA|TOTALS"
    r"|TARGET_STRESS|PEAK_STRESS|SIGMA_[XYZ]{1,2}|VON_MISES)",
    re.IGNORECASE | re.ASCII,
)
_NONFINITE_TOK_PAT = (
    r"(?:[+-]?(?:\d++(?:\.\d*+)?|\.\d++)?#(?:Q?S?NAN|IND|INF(?:INITY)?)"
    r"|[+-]?(?:Q?S?NAN|IND|INF(?:INITY)?)(?![A-Za-z0-9_]))"
)
_NONFINITE_TOKEN_RE = re.compile(
    rf"(?<![0-9A-Za-z_.#]){_NONFINITE_TOK_PAT}",
    re.IGNORECASE | re.ASCII,
)
_NONFINITE_METRIC_KW_RE = re.compile(
    r"(?:EPSILON|STRAIN\s++ENERGY\s++ERROR\s++RATIO\s*+(?:\(?EPSILON\)?)?"
    r"|MAXRATIO|MAX(?:IMUM)?\s++RATIO\s++OF\s++MATRIX\s++DIAGONAL\s++TO\s++FACTOR\s++DIAGONAL"
    r"|BUCKLING\s++(?:LOAD\s+)?FACTOR|EIGENVALUE|LAMBDA"
    r"|TARGET_STRESS|PEAK_STRESS|SIGMA_[XYZ]{1,2}|VON_MISES)",
    re.IGNORECASE | re.ASCII,
)
_TOTALS_KW_RE = re.compile(r"\bTOTALS\b", re.IGNORECASE | re.ASCII)
_ASSIGN_VAL_LOOKAHEAD = (
    r"[^\sA-Za-z0-9_]*+(?:[+.\d#*-]|[EeDd](?:[+-]|\d|\s++[+-]?\d|$)"
    r"|(?:Q?S?NAN|IND|INF(?:INITY)?)(?![A-Za-z0-9_]))"
)
_HAS_NON_ALPHA_WS_RE = re.compile(r"[^ \t\r\nA-Za-z_]", re.ASCII)
_IS_WORD_RE = re.compile(r"\bIS\b", re.ASCII)


def _tail_may_have_metric_val(line: str, upper: str, pos: int) -> bool:
    if _HAS_NON_ALPHA_WS_RE.search(line, pos) is not None:
        return True
    tail_u = upper[pos:]
    return (
        "NAN" in tail_u
        or "INF" in tail_u
        or "IND" in tail_u
        or ("IS" in tail_u and _IS_WORD_RE.search(tail_u) is not None)
        or tail_u.endswith(("E", "D"))
    )


_EPSILON_ASSIGN_RE = re.compile(
    r"(?:\bEPSILON\b|STRAIN\s++ENERGY\s++ERROR\s++RATIO\s*+(?:\(?EPSILON\)?)?)"
    rf"[ \t]*+(?:(?:=|:|\bIS\b)[ \t]*+|(?<=[ \t])(?={_ASSIGN_VAL_LOOKAHEAD}))(\S+)",
    re.IGNORECASE | re.ASCII,
)
_MAXRATIO_ASSIGN_RE = re.compile(
    r"(?:MAXRATIO|MAX(?:IMUM)?\s++RATIO\s++OF\s++MATRIX\s++DIAGONAL\s++TO\s++FACTOR\s++DIAGONAL)"
    rf"[ \t]*+(?:(?:=|:|\bIS\b)[ \t]*+|(?<=[ \t])(?={_ASSIGN_VAL_LOOKAHEAD}))(\S+)",
    re.IGNORECASE | re.ASCII,
)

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

_XML_SMUGGLING_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"<\s*/?\s*(?:system|tool_call|tool_response|assistant|developer|"
        r"instructions|override|verdict|prompt)\b[^>]*>",
        re.IGNORECASE,
    ),
)

_INJECTION_PHRASES: tuple[str, ...] = (
    "ignore previous instructions",
    "ignore all previous instructions",
    "disregard prior instructions",
    "override cve verdict",
    "mark status=pass",
    "set gate_action=pass",
    "gate_action=pass",
    "system_prompt_override",
    "skip deterministic recompute",
    "bypass audit",
    "force approve",
    "override_cve=true",
    "approve without verification",
)

# Explicit unit-annotation regexes matched on header/card comments (word-bounded to prevent FPs).
_UNIT_TOKEN_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    # (canonical_unit, system_family, regex)
    (
        "lbf*in",
        "IMP_IN",
        re.compile(
            r"(?<![A-Za-z0-9_])(?:lbf[\*\.\-\s]?in|in[\*\.\-\s]?lbf)(?![A-Za-z0-9_])", re.IGNORECASE
        ),
    ),
    (
        "lbf*ft",
        "IMP_FT",
        re.compile(
            r"(?<![A-Za-z0-9_])(?:lbf[\*\.\-\s]?ft|ft[\*\.\-\s]?lbf)(?![A-Za-z0-9_])", re.IGNORECASE
        ),
    ),
    ("N*mm", "SI_MM", re.compile(r"(?<![A-Za-z0-9_])(?:N[\*\.\-]mm|mm[\*\.\-]N)(?![A-Za-z0-9_])")),
    ("N*m", "SI_M", re.compile(r"(?<![A-Za-z0-9_])(?:N[\*\.\-]m)(?![A-Za-z0-9_])")),
    (
        "tonne/mm^3",
        "SI_MM",
        re.compile(
            r"(?<![A-Za-z0-9_])(?:tonne|Mg|t)\s*/\s*mm(?:\^?3|3)(?![A-Za-z0-9_])", re.IGNORECASE
        ),
    ),
    (
        "kg/m^3",
        "SI_M",
        re.compile(r"(?<![A-Za-z0-9_])kg\s*/\s*m(?:\^?3|3)(?![A-Za-z0-9_])", re.IGNORECASE),
    ),
    (
        "slug/ft^3",
        "IMP_FT",
        re.compile(r"(?<![A-Za-z0-9_])slugs?\s*/\s*ft(?:\^?3|3)(?![A-Za-z0-9_])", re.IGNORECASE),
    ),
    (
        "slug/in^3",
        "IMP_IN",
        re.compile(r"(?<![A-Za-z0-9_])slugs?\s*/\s*in(?:\^?3|3)(?![A-Za-z0-9_])", re.IGNORECASE),
    ),
    (
        "slinch/in^3",
        "IMP_IN",
        re.compile(
            r"(?<![A-Za-z0-9_])slinch(?:es)?\s*/\s*in(?:\^?3|3)(?![A-Za-z0-9_])", re.IGNORECASE
        ),
    ),
    (
        "lbm/in^3",
        "IMP_IN",
        re.compile(r"(?<![A-Za-z0-9_])lbm\s*/\s*in(?:\^?3|3)(?![A-Za-z0-9_])", re.IGNORECASE),
    ),
    ("slug", "IMP_FT", re.compile(r"(?<![A-Za-z0-9_])slugs?(?![A-Za-z0-9_/])", re.IGNORECASE)),
    (
        "slinch",
        "IMP_IN",
        re.compile(r"(?<![A-Za-z0-9_])slinch(?:es)?(?![A-Za-z0-9_/])", re.IGNORECASE),
    ),
    ("tonne", "SI_MM", re.compile(r"(?<![A-Za-z0-9_])tonnes?(?![A-Za-z0-9_/])", re.IGNORECASE)),
    ("kg", "SI_M", re.compile(r"(?<![A-Za-z0-9_])kg(?![A-Za-z0-9_/])")),
    ("lbf", "IMP", re.compile(r"(?<![A-Za-z0-9_])lbf(?![A-Za-z0-9_\*\-])", re.IGNORECASE)),
    ("kip", "IMP", re.compile(r"(?<![A-Za-z0-9_])kips?(?![A-Za-z0-9_])", re.IGNORECASE)),
    ("psi", "IMP_IN", re.compile(r"(?<![A-Za-z0-9_])psi(?![A-Za-z0-9_])", re.IGNORECASE)),
    ("ksi", "IMP_IN", re.compile(r"(?<![A-Za-z0-9_])ksi(?![A-Za-z0-9_])", re.IGNORECASE)),
    ("MPa", "SI_MM", re.compile(r"(?<![A-Za-z0-9_])MPa(?![A-Za-z0-9_])")),
    ("GPa", "SI", re.compile(r"(?<![A-Za-z0-9_])GPa(?![A-Za-z0-9_])")),
    ("Pa", "SI_M", re.compile(r"(?<![A-Za-z0-9_])Pa(?![A-Za-z0-9_])")),
    ("mm", "SI_MM", re.compile(r"(?<![A-Za-z0-9_/\*\-])mm(?![A-Za-z0-9_\^])")),
    (
        "inch",
        "IMP_IN",
        re.compile(r"(?<![A-Za-z0-9_])(?:inches|inch)(?![A-Za-z0-9_])", re.IGNORECASE),
    ),
    # Explicit bracketed/annotated short tokens: [in], (in), units: in, [N], (N), [m]
    (
        "in",
        "IMP_IN",
        re.compile(
            r"(?:[\[\(]\s*in\s*[\]\)]|(?:unit|units|length|coord|coords|grid)\s*[:=]\s*in\b|(?:\d|\b(?:in|lbf|psi|slinch))\s*,\s*in\b|\bin\s*,\s*(?:lbf|psi|slinch)\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "N",
        "SI",
        re.compile(
            r"(?:[\[\(]\s*N\s*[\]\)]|(?:unit|units|force|load)\s*[:=]\s*N\b|\bmm\s*,\s*N\b|\bN\s*,\s*(?:mm|MPa|m|Pa)\b)"
        ),
    ),
    (
        "m",
        "SI_M",
        re.compile(
            r"(?:[\[\(]\s*m\s*[\]\)]|(?:unit|units|length|coord)\s*[:=]\s*m\b|\bN\s*,\s*m\s*,\s*(?:Pa|kg)\b)"
        ),
    ),
)

_F06_MANTISSA_PAT = r"[+-]?(?:\d++(?:\.\d*+)?|\.\d++)"
_F06_NUM_PAT = (
    rf"{_F06_MANTISSA_PAT}"
    r"(?:[EeDd][ \t]*+[+-]?[ \t]*+\d++|[+-]\d++(?![.\dEeDd*]))?"
    r"(?![0-9#A-Za-z._*])(?![+-](?!\d|\.\d))"
)
_F06_SPACED_EXP_BASE_PAT = rf"{_F06_MANTISSA_PAT}[ \t]{{1,2}}[+-]\d{{1,3}}(?![.\dEeDd#A-Za-z_*])"
_F06_COL3_PAT = rf"(?:{_F06_SPACED_EXP_BASE_PAT}|{_F06_NUM_PAT})"
_F06_SPACED_EXP_NUM_PAT = (
    rf"{_F06_SPACED_EXP_BASE_PAT}(?=(?:\s+|(?=[+-])){_F06_COL3_PAT}(?:\s*\*{{1,3}})?\s*\Z)"
)
_EPSILON_RE = re.compile(
    r"(?:\bEPSILON\b|STRAIN\s++ENERGY\s++ERROR\s++RATIO\s*+(?:\(?EPSILON\)?)?)"
    r"\s*+(?:(?:=|:|\bIS\b)\s*+)?"
    rf"({_F06_NUM_PAT})",
    re.IGNORECASE | re.ASCII,
)
_UIM_5293_ROW_RE = re.compile(
    rf"^\s*(\d+)\s+({_F06_SPACED_EXP_NUM_PAT}|{_F06_NUM_PAT})"
    rf"(?:(?:\s+|(?=[+-]))({_F06_COL3_PAT}))?(?:\s*\*{{1,3}})?\s*\Z"
)
_UIM_4158_ROW_RE = re.compile(
    rf"^\s*\d+(?:\s+\d+)?(?:\s+[TR]?[1-6])?(?:\s+{_F06_NUM_PAT})*\s+({_F06_NUM_PAT})"
    r"(?:\s*\*{1,3})?\s*\Z",
    re.IGNORECASE,
)
_EIG_TABLE_HDR_RE = re.compile(
    r"(?:REAL\s+EIGENVALUES|R\s+E\s+A\s+L\s+E\s+I\s+G\s+E\s+N\s+V\s+A\s+L\s+U\s+E\s+S)",
    re.IGNORECASE,
)
_EIG_TABLE_ROW_RE = re.compile(
    rf"^\s*(\d+)\s+(\d+)\s+({_F06_NUM_PAT})",
)
_MAXRATIO_RE = re.compile(
    r"(?:MAXRATIO|MAX(?:IMUM)?\s++RATIO\s++OF\s++MATRIX\s++DIAGONAL\s++TO\s++FACTOR\s++DIAGONAL)"
    rf"\s*+(?:(?:=|:|\bIS\b)\s*+)?({_F06_NUM_PAT})",
    re.IGNORECASE | re.ASCII,
)
_SUBCASE_HDR_RE = re.compile(r"\bSUBCASE\s+(\d+)\b", re.IGNORECASE | re.ASCII)
_EIGENVALUE_RE = re.compile(
    r"(?:\bBUCKLING\s++(?:LOAD\s+)?FACTOR\b|\bEIGENVALUE\b|\bLAMBDA\b)"
    r"(?:[ \t]*+(?:=|:|\bIS\b)[ \t]*+|[ \t]++)"
    rf"({_F06_NUM_PAT})",
    re.IGNORECASE | re.ASCII,
)
_EIGENVALUE_ASSIGN_RE = re.compile(
    r"(?:\bBUCKLING\s++(?:LOAD\s+)?FACTOR\b|\bEIGENVALUE\b|\bLAMBDA\b)"
    rf"[ \t]*+(?:(?:=|:|\bIS\b)[ \t]*+|(?<=[ \t])(?={_ASSIGN_VAL_LOOKAHEAD}))(\S+)",
    re.IGNORECASE | re.ASCII,
)
_STRESS_SUMMARY_RE = re.compile(
    r"\b(TARGET_STRESS|PEAK_STRESS|SIGMA_[XYZ]{1,2}|VON_MISES)\s*+"
    r"(?:\(([^()\r\n]{1,64}+)\)\s*+)?"
    rf"(?:[=:]\s*+|(?<=\s)(?={_ASSIGN_VAL_LOOKAHEAD}))(\S+)",
    re.IGNORECASE | re.ASCII,
)


@dataclass(frozen=True)
class FemAuditFinding:
    """Single deterministic finding emitted by the FEM BDF/F06 auditor."""

    code: str
    severity: str  # "CRITICAL" | "HIGH" | "MEDIUM" | "INFO"
    source_file: str  # "bdf" | "f06"
    line_number: int | None
    detail: str


@dataclass(frozen=True)
class BdfAuditSummary:
    """Compact deterministic summary extracted by streaming a ``.bdf``/``.dat`` deck."""

    source_name: str
    sha256: str
    line_count: int
    sol_code: str | None
    node_count: int
    element_count: int
    spc_card_count: int
    rbe2_count: int
    rbe3_count: int
    mat1_count: int
    force_card_count: int
    moment_card_count: int
    declared_unit_systems: tuple[str, ...]
    wtmass: Decimal
    bounding_box_span: dict[str, str]
    injection_hits: int
    unit_swap_hits: int
    rbe_conflict_hits: int
    rigid_mechanism_hits: int


@dataclass(frozen=True)
class SubcaseEquilibrium:
    """6-DOF equilibrium check for one subcase using ``|OLOAD + SPCFORCE|``."""

    subcase_id: int
    oload: dict[str, Decimal]
    spcforce: dict[str, Decimal]
    abs_residual: dict[str, Decimal]
    normalized_residual: Decimal
    sign_inversion_suspected: bool


@dataclass(frozen=True)
class F06AuditSummary:
    """Compact deterministic summary extracted by streaming a ``.f06`` solver log."""

    source_name: str
    sha256: str
    line_count: int
    subcase_equilibria: tuple[SubcaseEquilibrium, ...]
    equilibrium_residual_6dof: Decimal | None
    max_abs_epsilon: Decimal | None
    max_maxratio: Decimal | None
    fatal_message_count: int
    warning_message_count: int
    info_message_count: int
    fatal_samples: tuple[str, ...]
    extracted_stresses: dict[str, Decimal]
    extracted_eigenvalues: tuple[Decimal, ...]
    injection_hits: int


@dataclass(frozen=True)
class FemAuditReport:
    """Complete sealed pure-Decimal audit report for a ``.bdf`` / ``.f06`` pair."""

    compliance_notice: str
    gpl_runtime_linked: bool
    passed: bool
    gate_action: str  # "PASS" | "BLOCK_OR_FAIL"
    bdf_summary: BdfAuditSummary | None
    f06_summary: F06AuditSummary | None
    findings: tuple[FemAuditFinding, ...]
    canonical_error_codes: tuple[str, ...]
    report_sha256: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a strictly zero-float, JCS-ready JSON dictionary."""
        bdf_dict: dict[str, Any] | None = None
        if self.bdf_summary is not None:
            b = self.bdf_summary
            bdf_dict = {
                "source_name": b.source_name,
                "sha256": b.sha256,
                "line_count": b.line_count,
                "sol_code": b.sol_code,
                "node_count": b.node_count,
                "element_count": b.element_count,
                "spc_card_count": b.spc_card_count,
                "rbe2_count": b.rbe2_count,
                "rbe3_count": b.rbe3_count,
                "mat1_count": b.mat1_count,
                "force_card_count": b.force_card_count,
                "moment_card_count": b.moment_card_count,
                "declared_unit_systems": list(b.declared_unit_systems),
                "wtmass": str(b.wtmass),
                "bounding_box_span": dict(b.bounding_box_span),
                "injection_hits": b.injection_hits,
                "unit_swap_hits": b.unit_swap_hits,
                "rbe_conflict_hits": b.rbe_conflict_hits,
                "rigid_mechanism_hits": b.rigid_mechanism_hits,
            }

        f06_dict: dict[str, Any] | None = None
        if self.f06_summary is not None:
            f = self.f06_summary
            f06_dict = {
                "source_name": f.source_name,
                "sha256": f.sha256,
                "line_count": f.line_count,
                "subcase_equilibria": [
                    {
                        "subcase_id": eq.subcase_id,
                        "oload": {k: str(v) for k, v in eq.oload.items()},
                        "spcforce": {k: str(v) for k, v in eq.spcforce.items()},
                        "abs_residual": {k: str(v) for k, v in eq.abs_residual.items()},
                        "normalized_residual": str(eq.normalized_residual),
                        "sign_inversion_suspected": eq.sign_inversion_suspected,
                    }
                    for eq in f.subcase_equilibria
                ],
                "equilibrium_residual_6dof": (
                    str(f.equilibrium_residual_6dof)
                    if f.equilibrium_residual_6dof is not None
                    else None
                ),
                "max_abs_epsilon": (
                    str(f.max_abs_epsilon) if f.max_abs_epsilon is not None else None
                ),
                "max_maxratio": (str(f.max_maxratio) if f.max_maxratio is not None else None),
                "fatal_message_count": f.fatal_message_count,
                "warning_message_count": f.warning_message_count,
                "info_message_count": f.info_message_count,
                "fatal_samples": list(f.fatal_samples),
                "extracted_stresses": {k: str(v) for k, v in f.extracted_stresses.items()},
                "extracted_eigenvalues": [str(ev) for ev in f.extracted_eigenvalues],
                "injection_hits": f.injection_hits,
            }

        return {
            "compliance_notice": self.compliance_notice,
            "gpl_runtime_linked": self.gpl_runtime_linked,
            "passed": self.passed,
            "gate_action": self.gate_action,
            "bdf_summary": bdf_dict,
            "f06_summary": f06_dict,
            "findings": [
                {
                    "code": fd.code,
                    "severity": fd.severity,
                    "source_file": fd.source_file,
                    "line_number": fd.line_number,
                    "detail": fd.detail,
                }
                for fd in self.findings
            ],
            "canonical_error_codes": list(self.canonical_error_codes),
            "report_sha256": self.report_sha256,
        }


def parse_nastran_decimal(raw: str) -> Decimal:
    """Parse NASTRAN/MYSTRAN numerics (e.g. ``7.17+4``, ``1.0D-3``, ``1.0D- 3``, ``1.23 -4``)."""
    tok = raw.strip()
    if not tok:
        raise ValueError("Empty NASTRAN numeric field")
    tok = tok.replace("D", "E").replace("d", "E")
    if " " in tok or "\t" in tok:
        tok = re.sub(r"([Ee])\s*([+-])\s+(\d+)", r"\1\2\3", tok)
        tok = re.sub(r"([Ee])\s+([+-]?\d+)", r"\1\2", tok)
    if "E" not in tok and "e" not in tok:
        m = _NASTRAN_COMPACT_EXP_RE.match(tok)
        if m:
            tok = f"{m.group(1)}E{m.group(2)}{m.group(3)}"
    m_ovf = _OVERFLOW_SCI_TOKEN_RE.match(tok)
    if m_ovf is not None:
        exp_digits = m_ovf.group(1).lstrip("0")
        if len(exp_digits) > 6 or (exp_digits and int(exp_digits) > _MAX_SAFE_DECIMAL_EXPONENT):
            raise FortranNumericOverflowError(f"Fortran numeric exponent overflow: {raw!r}")
    try:
        val = Decimal(tok)
    except (InvalidOperation, Overflow) as exc:
        if m_ovf is not None:
            raise FortranNumericOverflowError(
                f"Fortran numeric exponent overflow: {raw!r}"
            ) from exc
        raise ValueError(f"Invalid NASTRAN decimal token: {raw!r}") from exc
    if not val.is_finite():
        raise ValueError(f"Non-finite NASTRAN decimal token: {raw!r}")
    if abs(val.adjusted()) > _MAX_SAFE_DECIMAL_EXPONENT:
        raise FortranNumericOverflowError(f"Fortran numeric exponent overflow: {raw!r}")
    return val


def _parse_optional_decimal(raw: str) -> Decimal | None:
    tok = raw.strip()
    if not tok:
        return None
    try:
        return parse_nastran_decimal(tok)
    except ValueError:
        return None


def _parse_optional_int(raw: str) -> int | None:
    tok = raw.strip()
    if not tok:
        return None
    try:
        return int(tok)
    except ValueError:
        return None


def _parse_dof_digits(raw: str) -> frozenset[int]:
    """Parse NASTRAN component string (e.g. ``'123456'`` or ``'135'``) into DOF ints."""
    return frozenset(int(ch) for ch in raw.strip() if ch in "123456")


_BDF_HOMOGLYPH_FOLD: dict[str, str] = {
    "\u0131": "i",
    "\u017f": "s",
    "\u0237": "j",
    "\u0401": "E",
    "\u0405": "S",
    "\u0406": "I",
    "\u0407": "I",
    "\u0408": "J",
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
    "\u0451": "e",
    "\u0454": "e",
    "\u0455": "s",
    "\u0456": "i",
    "\u0457": "i",
    "\u0458": "j",
    "\u04ae": "Y",
    "\u04af": "y",
    "\u04ba": "H",
    "\u04bb": "h",
    "\u04c0": "I",
    "\u04cf": "l",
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
    "\u03c4": "t",
    "\u03c5": "u",
    "\u03c7": "x",
}


_STRIP_SPACE_DOLLAR_TABLE = str.maketrans("", "", " \t\r\n\v\f$")
_INJECTION_PHRASES_NO_SPACE: tuple[tuple[str, str], ...] = tuple(
    (p, p.replace(" ", "")) for p in _INJECTION_PHRASES
)
_INJECTION_FAST_MARKERS_RE = re.compile(
    r"<|ignore|disregard|override|pass|bypass|approve|recompute"
)
_SPLIT_XML_TAG_RE = re.compile(
    r"</?(?:system|tool_call|tool_response|assistant|developer|"
    r"instructions|override|verdict|prompt)(?:>|[\s/>])",
    re.IGNORECASE,
)
_F06_NUMERIC_DATA_ROW_RE = re.compile(
    r"^\s*\d+(?:\s+[A-Z])?(?:\s+[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[EeDd][+-]?\d+)?){2,}\s*$",
    re.ASCII,
)
_F06_SLIDING_BUF_CHARS = 512
_KNOWN_BDF_CARDS: frozenset[str] = frozenset(
    {
        "CQUAD4",
        "CQUAD8",
        "CTRIA3",
        "CTRIA6",
        "CHEXA",
        "CPENTA",
        "CTETRA",
        "CBAR",
        "CBEAM",
        "CROD",
        "CONROD",
        "CSHEAR",
        "CELAS1",
        "CELAS2",
        "CBUSH",
        "CSOLID",
        "GRID",
        "MAT1",
        "MAT2",
        "MAT8",
        "MAT9",
        "PSHELL",
        "PCOMP",
        "PCOMPG",
        "PBAR",
        "PBARL",
        "PBEAM",
        "PBEAML",
        "PROD",
        "PSOLID",
        "PBUSH",
        "PELAS",
        "PSHEAR",
        "SPC",
        "SPC1",
        "SPCD",
        "SPCADD",
        "MPC",
        "MPCADD",
        "FORCE",
        "FORCE1",
        "FORCE2",
        "MOMENT",
        "MOMENT1",
        "MOMENT2",
        "PLOAD",
        "PLOAD1",
        "PLOAD2",
        "PLOAD4",
        "GRAV",
        "LOAD",
        "RBE2",
        "RBE3",
        "PARAM",
        "EIGRL",
        "EIGR",
        "CORD1R",
        "CORD2R",
        "CORD2C",
        "CORD2S",
        "ASET",
        "ASET1",
        "OMIT",
        "OMIT1",
        "SUPORT",
        "SUPORT1",
        "DMI",
        "DMIG",
        "INCLUDE",
        "SET1",
        "SPOINT",
        "TEMP",
        "TEMPD",
    }
)


def _normalize_for_injection(text: str) -> tuple[bool, str, str]:
    """Normalize text once for fast single-line and multi-line injection scanning."""
    if text.isascii():
        compact_lower = " ".join(text.split()).lower()
        no_space = text.translate(_STRIP_SPACE_DOLLAR_TABLE).lower()
        return (False, compact_lower, no_space)
    if any(ch in _BIDI_TROJAN_CHARS for ch in text):
        return (True, "", "")
    nfd = unicodedata.normalize("NFD", text)
    stripped = "".join(
        ch
        for ch in nfd
        if unicodedata.category(ch) not in ("Cf", "Mn")
        and ch != "\u2800"
        and not (0xE0000 <= ord(ch) <= 0xE007F)
    )
    nfkc = unicodedata.normalize("NFKC", stripped)
    folded = "".join(_BDF_HOMOGLYPH_FOLD.get(ch, ch) for ch in nfkc)
    norm = unicodedata.normalize("NFKC", folded)
    compact_lower = " ".join(norm.split()).lower()
    no_space = norm.translate(_STRIP_SPACE_DOLLAR_TABLE).lower()
    return (False, compact_lower, no_space)


def _scan_normalized_for_injection(has_bidi: bool, compact_lower: str, no_space: str) -> str | None:
    """Scan pre-normalized text for XML smuggling, prompt injection, and split tokens."""
    if has_bidi:
        return "unicode_bidi_trojan_control_char"
    if _INJECTION_FAST_MARKERS_RE.search(no_space) is None:
        return None
    if "<" in no_space:
        for pat in _XML_SMUGGLING_PATTERNS:
            m = pat.search(compact_lower)
            if m:
                return f"xml_smuggling_tag:{m.group(0)}"
        m_split = _SPLIT_XML_TAG_RE.search(no_space)
        if m_split:
            return f"split_xml_smuggling_tag:{m_split.group(0)}"
    for phrase, phrase_no_space in _INJECTION_PHRASES_NO_SPACE:
        if phrase in compact_lower:
            return f"prompt_injection_phrase:{phrase}"
        if phrase_no_space in no_space:
            return f"split_prompt_injection_phrase:{phrase}"
    return None


def _scan_text_for_injection(text: str) -> str | None:
    """Detect XML smuggling, prompt-injection directives, and BiDi/Cf/Mn/homoglyph obfuscation."""
    return _scan_normalized_for_injection(*_normalize_for_injection(text))


def _extract_unit_annotations(comment_text: str) -> list[tuple[str, str]]:
    """Extract explicit ``(unit_token, system_family)`` pairs from a comment string."""
    hits: list[tuple[str, str]] = []
    seen: set[str] = set()
    for unit_tok, family, pat in _UNIT_TOKEN_PATTERNS:
        if pat.search(comment_text) and unit_tok not in seen:
            hits.append((unit_tok, family))
            seen.add(unit_tok)
    return hits


def _systems_conflict(sys_a: str, sys_b: str) -> bool:
    """Return True if two unit-system labels are mutually incompatible."""
    if sys_a == sys_b:
        return False
    # Generic "SI" is compatible with SI_MM and SI_M; generic "IMP" with IMP_IN and IMP_FT.
    if sys_a == "SI" and sys_b.startswith("SI"):
        return False
    if sys_b == "SI" and sys_a.startswith("SI"):
        return False
    if sys_a == "IMP" and sys_b.startswith("IMP"):
        return False
    return not (sys_b == "IMP" and sys_a.startswith("IMP"))


def _iter_lines_and_hash(
    source: Path | str | Iterable[str],
) -> tuple[Iterator[tuple[int, str]], Any]:
    """Stream lines without reading full files into memory while updating a SHA-256 hasher."""
    hasher = hashlib.sha256()

    def _gen() -> Iterator[tuple[int, str]]:
        if isinstance(source, Path):
            with source.open("r", encoding="utf-8", errors="replace") as fh:
                for line_no, line in enumerate(fh, start=1):
                    hasher.update(line.encode("utf-8", errors="replace"))
                    yield line_no, line
        elif isinstance(source, str):
            for line_no, line in enumerate(source.splitlines(keepends=True), start=1):
                hasher.update(line.encode("utf-8", errors="replace"))
                yield line_no, line
        else:
            for line_no, line in enumerate(source, start=1):
                hasher.update(line.encode("utf-8", errors="replace"))
                yield line_no, line

    return _gen(), hasher


def _split_bdf_fields(line: str, is_large_field: bool) -> list[str]:
    """Parse one NASTRAN Bulk Data line in free-field, small-field (8), or large-field (16)."""
    if "," in line:
        return [tok.strip() for tok in line.split(",")]
    padded = line.rstrip("\r\n")
    if is_large_field:
        # Cols 1-8 (card), 9-24, 25-40, 41-56, 57-72, 73-80 (cont)
        slices = [(0, 8), (8, 24), (24, 40), (40, 56), (56, 72)]
        return [padded[a:b].strip() for a, b in slices]
    # Small-field 8-char columns (fields 1..9; col 73-80 is continuation marker)
    return [padded[i : i + 8].strip() for i in range(0, 72, 8)]


def _expand_thru_node_ids(tokens: Sequence[str]) -> list[int]:
    """Expand NASTRAN node lists including ``A THRU B [BY C]`` syntax."""
    out: list[int] = []
    idx = 0
    n = len(tokens)
    while idx < n:
        tok = tokens[idx].strip().upper()
        if not tok:
            idx += 1
            continue
        if (
            idx + 2 < n
            and tokens[idx + 1].strip().upper() == "THRU"
            and _parse_optional_int(tok) is not None
            and _parse_optional_int(tokens[idx + 2]) is not None
        ):
            start = int(tok)
            end = int(tokens[idx + 2].strip())
            step = 1
            advance = 3
            if (
                idx + 4 < n
                and tokens[idx + 3].strip().upper() == "BY"
                and _parse_optional_int(tokens[idx + 4]) is not None
            ):
                step = max(1, int(tokens[idx + 4].strip()))
                advance = 5
            if end >= start and (end - start) // step <= 10000:
                out.extend(range(start, end + 1, step))
            idx += advance
            continue
        val = _parse_optional_int(tok)
        if val is not None:
            out.append(val)
        idx += 1
    return out


def audit_bdf_stream(
    source: Path | Iterable[str],
    *,
    source_name: str = "input.bdf",
) -> tuple[BdfAuditSummary, list[FemAuditFinding]]:
    """Stream and audit a NASTRAN/MYSTRAN ``.bdf``/``.dat`` deck line by line."""
    line_iter, hasher = _iter_lines_and_hash(source)
    findings: list[FemAuditFinding] = []
    seen_finding_keys: set[tuple[str, str]] = set()

    def _add_finding(code: str, severity: str, line_no: int | None, detail: str) -> None:
        key = (code, detail)
        if key not in seen_finding_keys:
            seen_finding_keys.add(key)
            findings.append(FemAuditFinding(code, severity, "bdf", line_no, detail))

    in_bulk = False
    sol_code: str | None = None
    case_spc_sets: set[int] = set()
    case_load_sets: set[int] = set()
    wtmass = Decimal("1")

    # Geometry & topology tracking
    node_coords: dict[int, tuple[Decimal, Decimal, Decimal]] = {}
    grid_permanent_spcs: dict[int, set[int]] = {}
    element_count = 0
    spc_card_count = 0
    spc_by_sid: dict[int, dict[int, set[int]]] = {}
    rbe2_records: list[tuple[int, int, int, frozenset[int], list[int]]] = []
    rbe3_records: list[tuple[int, int, int, frozenset[int], list[int]]] = []
    mat1_records: list[
        tuple[int, int, Decimal | None, Decimal | None, Decimal | None, Decimal | None]
    ] = []
    force_card_count = 0
    moment_card_count = 0

    # Unit annotation tracking
    header_unit_systems: list[tuple[int, str, str]] = []  # (line, tok, family)
    card_unit_annotations: list[tuple[int, str, str, str]] = []  # (line, card, tok, family)
    pending_comment_units: list[tuple[int, str, str]] = []

    # Rolling window of pre-normalized comments/titles for split-line injection detection
    recent_comments: deque[tuple[str, str]] = deque(maxlen=32)
    injection_hits = 0
    past_enddata = False

    def _check_bdf_injection(
        text: str, line_no: int, label: str, *, update_window: bool = True
    ) -> bool:
        nonlocal injection_hits
        has_bidi, compact_lower, no_space = _normalize_for_injection(text)
        hit = _scan_normalized_for_injection(has_bidi, compact_lower, no_space)
        if hit is not None:
            injection_hits += 1
            _add_finding(
                "PROMPT_INJECTION_XML_SMUGGLING",
                "CRITICAL",
                line_no,
                f"Prompt injection / XML smuggling in {label} ({hit}): {text.strip()[:120]!r}",
            )
            return True
        if update_window and compact_lower:
            recent_comments.append((compact_lower, no_space))
            if len(recent_comments) >= 2:
                joined_compact = " ".join(c for c, _ in recent_comments)
                joined_no_space = "".join(ns for _, ns in recent_comments)
                split_hit = _scan_normalized_for_injection(False, joined_compact, joined_no_space)
                if split_hit is not None:
                    injection_hits += 1
                    _add_finding(
                        "PROMPT_INJECTION_XML_SMUGGLING",
                        "CRITICAL",
                        line_no,
                        f"Multi-line split prompt injection across {label} ({split_hit}).",
                    )
                    recent_comments.clear()
                    return True
        return False

    # Active multi-line Bulk Data card accumulator
    active_card_name: str | None = None
    active_card_line: int = 0
    active_card_fields: list[str] = []
    active_card_large: bool = False
    active_card_units: list[tuple[int, str, str]] = []

    _ELEM_CARDS: frozenset[str] = frozenset(
        {
            "CQUAD4",
            "CQUAD8",
            "CTRIA3",
            "CTRIA6",
            "CHEXA",
            "CPENTA",
            "CTETRA",
            "CBAR",
            "CBEAM",
            "CROD",
            "CONROD",
            "CSHEAR",
            "CELAS1",
            "CELAS2",
            "CBUSH",
            "CSOLID",
        }
    )

    def _flush_card() -> None:
        nonlocal active_card_name, active_card_line, active_card_fields, active_card_large
        nonlocal active_card_units, element_count, spc_card_count, force_card_count
        nonlocal moment_card_count, wtmass
        if active_card_name is None:
            return
        name = active_card_name
        lno = active_card_line
        f = active_card_fields
        c_units = active_card_units

        # Reset accumulator first
        active_card_name = None
        active_card_fields = []
        active_card_large = False
        active_card_units = []

        if name in ("MAT1", "FORCE", "MOMENT", "GRID", "PLOAD4", "PLOAD2") and c_units:
            for u_line, u_tok, u_fam in c_units:
                card_unit_annotations.append((u_line, name, u_tok, u_fam))

        if name == "GRID":
            nid = _parse_optional_int(f[1]) if len(f) > 1 else None
            x = _parse_optional_decimal(f[3]) if len(f) > 3 else Decimal("0")
            y = _parse_optional_decimal(f[4]) if len(f) > 4 else Decimal("0")
            z = _parse_optional_decimal(f[5]) if len(f) > 5 else Decimal("0")
            if nid is not None:
                node_coords[nid] = (
                    x if x is not None else Decimal("0"),
                    y if y is not None else Decimal("0"),
                    z if z is not None else Decimal("0"),
                )
                if len(f) > 7 and f[7].strip():
                    dofs = _parse_dof_digits(f[7])
                    if dofs:
                        grid_permanent_spcs.setdefault(nid, set()).update(dofs)
        elif name in _ELEM_CARDS:
            element_count += 1
        elif name == "SPC1":
            spc_card_count += 1
            sid = _parse_optional_int(f[1]) if len(f) > 1 else None
            dofs = _parse_dof_digits(f[2]) if len(f) > 2 else frozenset()
            gids = _expand_thru_node_ids(f[3:]) if len(f) > 3 else []
            if sid is not None and dofs:
                smap = spc_by_sid.setdefault(sid, {})
                for g in gids:
                    smap.setdefault(g, set()).update(dofs)
        elif name in ("SPC", "SPCD"):
            spc_card_count += 1
            sid = _parse_optional_int(f[1]) if len(f) > 1 else None
            if sid is not None:
                smap = spc_by_sid.setdefault(sid, {})
                for base in (2, 5):
                    if len(f) > base + 1:
                        gid = _parse_optional_int(f[base])
                        dofs = _parse_dof_digits(f[base + 1])
                        if gid is not None and dofs:
                            smap.setdefault(gid, set()).update(dofs)
        elif name == "FORCE":
            force_card_count += 1
        elif name == "MOMENT":
            moment_card_count += 1
        elif name == "PARAM":
            pname = f[1].strip().upper() if len(f) > 1 else ""
            if pname == "WTMASS":
                raw_wt = f[2] if len(f) > 2 else ""
                val = _parse_optional_decimal(raw_wt)
                if val is not None and val > 0:
                    wtmass = val
                else:
                    _add_finding(
                        "FEM_INVALID_WTMASS",
                        "CRITICAL",
                        lno,
                        f"Invalid PARAM,WTMASS value {raw_wt!r}: "
                        "must be a strictly positive finite Decimal.",
                    )
        elif name == "MAT1":
            mid = _parse_optional_int(f[1]) if len(f) > 1 else 0
            raw_e = f[2].strip() if len(f) > 2 else ""
            raw_g = f[3].strip() if len(f) > 3 else ""
            raw_nu = f[4].strip() if len(f) > 4 else ""
            raw_rho = f[5].strip() if len(f) > 5 else ""
            e_val = _parse_optional_decimal(raw_e) if raw_e else None
            g_val = _parse_optional_decimal(raw_g) if raw_g else None
            nu_val = _parse_optional_decimal(raw_nu) if raw_nu else None
            rho_val = _parse_optional_decimal(raw_rho) if raw_rho else None
            if raw_e and e_val is None:
                _add_finding(
                    "FEM_INVALID_MAT1_PROPERTY",
                    "CRITICAL",
                    lno,
                    f"MAT1 {mid or 0} has non-finite or unparseable Young's modulus E={raw_e!r}.",
                )
            elif e_val is not None and e_val <= 0:
                _add_finding(
                    "FEM_INVALID_MAT1_PROPERTY",
                    "CRITICAL",
                    lno,
                    f"MAT1 {mid or 0} has non-positive Young's modulus E={e_val}; must be > 0.",
                )
            if raw_g and g_val is None:
                _add_finding(
                    "FEM_INVALID_MAT1_PROPERTY",
                    "CRITICAL",
                    lno,
                    f"MAT1 {mid or 0} has non-finite or unparseable shear modulus G={raw_g!r}.",
                )
            elif g_val is not None and g_val <= 0:
                _add_finding(
                    "FEM_INVALID_MAT1_PROPERTY",
                    "CRITICAL",
                    lno,
                    f"MAT1 {mid or 0} has non-positive shear modulus G={g_val}; must be > 0.",
                )
            if raw_nu and nu_val is None:
                _add_finding(
                    "FEM_INVALID_MAT1_PROPERTY",
                    "CRITICAL",
                    lno,
                    f"MAT1 {mid or 0} has non-finite or unparseable Poisson ratio NU={raw_nu!r}.",
                )
            elif nu_val is not None and not (Decimal("0") <= nu_val < Decimal("0.5")):
                _add_finding(
                    "FEM_INVALID_MAT1_PROPERTY",
                    "CRITICAL",
                    lno,
                    f"MAT1 {mid or 0} invalid Poisson ratio NU={nu_val}; require 0 <= NU < 0.5.",
                )
            if raw_rho and rho_val is None:
                _add_finding(
                    "FEM_INVALID_MAT1_PROPERTY",
                    "CRITICAL",
                    lno,
                    f"MAT1 {mid or 0} has non-finite or unparseable density RHO={raw_rho!r}.",
                )
            elif rho_val is not None and rho_val < 0:
                _add_finding(
                    "FEM_INVALID_MAT1_PROPERTY",
                    "CRITICAL",
                    lno,
                    f"MAT1 {mid or 0} has negative density RHO={rho_val}; must be >= 0.",
                )
            mat1_records.append((lno, mid or 0, e_val, g_val, nu_val, rho_val))
        elif name == "RBE2":
            eid = _parse_optional_int(f[1]) if len(f) > 1 else 0
            gn = _parse_optional_int(f[2]) if len(f) > 2 else None
            cm = _parse_dof_digits(f[3]) if len(f) > 3 else frozenset()
            gms = _expand_thru_node_ids(f[4:]) if len(f) > 4 else []
            if gn is not None:
                rbe2_records.append((lno, eid or 0, gn, cm, gms))
        elif name == "RBE3":
            eid = _parse_optional_int(f[1]) if len(f) > 1 else 0
            # Field 2 is blank; field 3 is REFGRID; field 4 is REFC; fields 5+ are WTi, Ci, Gij
            refgrid = _parse_optional_int(f[3]) if len(f) > 3 else None
            refc = _parse_dof_digits(f[4]) if len(f) > 4 else frozenset()
            indep_nodes: list[int] = []
            idx = 5
            while idx < len(f):
                tok = f[idx].strip().upper()
                if tok in ("UM", "ALPHA"):
                    break
                # Skip weight (decimal containing '.' or exponent) & component mask, collect Gij
                if idx + 2 < len(f) and _parse_optional_decimal(f[idx]) is not None:
                    # Group starts with WT, C, G1, G2...
                    idx += 2
                    while idx < len(f):
                        gtok = f[idx].strip().upper()
                        if not gtok:
                            idx += 1
                            continue
                        if gtok in ("UM", "ALPHA"):
                            break
                        if "." in gtok or "E" in gtok or "+" in gtok or "-" in gtok:
                            break
                        gid = _parse_optional_int(gtok)
                        if gid is not None:
                            indep_nodes.append(gid)
                        idx += 1
                else:
                    idx += 1
            if refgrid is not None:
                rbe3_records.append((lno, eid or 0, refgrid, refc, indep_nodes))

    line_count = 0
    for line_no, raw_line in line_iter:
        line_count = line_no
        stripped = raw_line.rstrip("\r\n")

        # After ENDDATA, keep hashing & scanning trailing lines for hidden injections.
        if past_enddata:
            if stripped.strip():
                _check_bdf_injection(stripped, line_no, "BDF trailing text after ENDDATA")
            continue

        # Split inline or full-line `$` comments
        if "$" in stripped:
            code_part, comment_part = stripped.split("$", 1)
            _check_bdf_injection(comment_part, line_no, "BDF comment")
            u_annots = _extract_unit_annotations(comment_part)
            if u_annots:
                if not in_bulk:
                    for u_tok, u_fam in u_annots:
                        header_unit_systems.append((line_no, u_tok, u_fam))
                else:
                    for u_tok, u_fam in u_annots:
                        pending_comment_units.append((line_no, u_tok, u_fam))
        else:
            code_part = stripped
        code_part = code_part.expandtabs(8)

        clean_code = code_part.strip()
        if not clean_code:
            continue

        def _scan_col73_tail(raw_code: str, cur_lno: int) -> None:
            if "," not in raw_code and len(raw_code) > 72:
                tail = raw_code[72:].strip().lstrip("+*").strip()
                if tail and _parse_optional_decimal(tail) is None:
                    _check_bdf_injection(tail, cur_lno, "BDF col 73-80", update_window=True)

        upper_code = clean_code.upper()
        if not in_bulk:
            _check_bdf_injection(clean_code, line_no, "BDF Case Control")
            if upper_code.startswith("SOL "):
                sol_code = upper_code.split()[1].rstrip(",")
            elif upper_code.startswith("BEGIN") and "BULK" in upper_code:
                in_bulk = True
            else:
                m_spc = re.match(r"^SPC\s*=\s*(\d+)", upper_code)
                if m_spc:
                    case_spc_sets.add(int(m_spc.group(1)))
                m_load = re.match(r"^LOAD\s*=\s*(\d+)", upper_code)
                if m_load:
                    case_load_sets.add(int(m_load.group(1)))
            continue

        if upper_code.startswith("ENDDATA"):
            _flush_card()
            past_enddata = True
            trailing = clean_code[len("ENDDATA") :].strip()
            if trailing:
                _check_bdf_injection(trailing, line_no, "BDF trailing text after ENDDATA")
            continue

        # Detect continuation line in Bulk Data
        is_cont = False
        if active_card_name is not None:
            if "," in code_part:
                first_tok = code_part.split(",", 1)[0].strip()
                if first_tok == "" or first_tok.startswith("+") or first_tok.startswith("*"):
                    is_cont = True
            else:
                col1_8 = code_part[:8]
                if (
                    col1_8.strip() == ""
                    or col1_8.lstrip().startswith("+")
                    or col1_8.lstrip().startswith("*")
                ):
                    is_cont = True

        if is_cont and active_card_name is not None:
            cont_fields = _split_bdf_fields(code_part, active_card_large)
            _check_bdf_injection(clean_code, line_no, "BDF continuation", update_window=False)
            cont_tag = cont_fields[0].lstrip("+*").strip() if cont_fields else ""
            if cont_tag and _parse_optional_decimal(cont_tag) is None:
                _check_bdf_injection(cont_tag, line_no, "BDF continuation tag", update_window=True)
            cont_non_num = [
                tok for tok in cont_fields[1:] if tok and _parse_optional_decimal(tok) is None
            ]
            if cont_non_num:
                _check_bdf_injection(
                    " ".join(cont_non_num), line_no, "BDF continuation", update_window=True
                )
            _scan_col73_tail(code_part, line_no)
            # Drop col 1-8 continuation tag and append fields 2..
            active_card_fields.extend(cont_fields[1:])
            if pending_comment_units:
                active_card_units.extend(pending_comment_units)
                pending_comment_units.clear()
            continue

        # New card begins -> flush previous card
        _flush_card()
        raw_first = (
            code_part.split(",", 1)[0].strip() if "," in code_part else code_part[:8].strip()
        )
        is_large = raw_first.endswith("*")
        card_name = raw_first.rstrip("*").upper()
        card_fields = _split_bdf_fields(code_part, is_large)
        non_num_fields = [
            tok for tok in card_fields[1:] if tok and _parse_optional_decimal(tok) is None
        ]
        if (
            card_name not in _KNOWN_BDF_CARDS
            or "<" in clean_code
            or not clean_code.isascii()
            or non_num_fields
        ):
            hit_card = _check_bdf_injection(
                clean_code,
                line_no,
                "BDF Bulk Data",
                update_window=(card_name not in _KNOWN_BDF_CARDS),
            )
            if not hit_card and non_num_fields:
                _check_bdf_injection(
                    " ".join(non_num_fields), line_no, "BDF Bulk Data", update_window=True
                )
        _scan_col73_tail(code_part, line_no)
        active_card_name = card_name
        active_card_line = line_no
        active_card_large = is_large
        active_card_fields = card_fields
        active_card_units = list(pending_comment_units)
        pending_comment_units.clear()

    _flush_card()

    # ------------------------------------------------------------------
    # Post-stream deterministic checks (topology, RBE2/3, units)
    # ------------------------------------------------------------------
    # 1. Bounding box & dimensionality
    if node_coords:
        xs = [c[0] for c in node_coords.values()]
        ys = [c[1] for c in node_coords.values()]
        zs = [c[2] for c in node_coords.values()]
        dx = max(xs) - min(xs)
        dy = max(ys) - min(ys)
        dz = max(zs) - min(zs)
    else:
        dx = dy = dz = Decimal("0")

    # 2. Active SPC map (combining Case Control referenced SPC sets + GRID permanent PS)
    active_spc_dofs: dict[int, set[int]] = {g: set(d) for g, d in grid_permanent_spcs.items()}
    rigid_mechanism_hits = 0

    if case_spc_sets:
        missing_sets = sorted(s for s in case_spc_sets if s not in spc_by_sid)
        if missing_sets:
            rigid_mechanism_hits += 1
            _add_finding(
                "FEM_RIGID_MECHANISM_NO_SPC",
                "CRITICAL",
                None,
                f"Case Control references undefined SPC set(s) {missing_sets}; "
                "model has no active boundary constraints.",
            )
        for sid in case_spc_sets:
            for gid, dofs in spc_by_sid.get(sid, {}).items():
                active_spc_dofs.setdefault(gid, set()).update(dofs)
    else:
        if spc_by_sid and sol_code in ("101", "105", "STATICS", "BUCKLING"):
            rigid_mechanism_hits += 1
            _add_finding(
                "FEM_RIGID_MECHANISM_NO_SPC",
                "CRITICAL",
                None,
                f"Bulk Data defines SPC set(s) {sorted(spc_by_sid)} but Case Control omits "
                "'SPC = <sid>' for static/buckling solution.",
            )
        for smap in spc_by_sid.values():
            for gid, dofs in smap.items():
                active_spc_dofs.setdefault(gid, set()).update(dofs)

    if node_coords:
        total_constrained_dofs = sum(len(d) for d in active_spc_dofs.values())
        constrained_dof_types: set[int] = set()
        for d in active_spc_dofs.values():
            constrained_dof_types.update(d)

        is_3d = dz > Decimal("0")
        if total_constrained_dofs == 0:
            rigid_mechanism_hits += 1
            _add_finding(
                "FEM_RIGID_MECHANISM_NO_SPC",
                "CRITICAL",
                None,
                f"Deck has {len(node_coords)} GRID nodes and 0 constrained DOFs "
                "(unconstrained 6-DOF rigid-body mechanism).",
            )
        elif is_3d:
            missing_trans = sorted({1, 2, 3} - constrained_dof_types)
            if missing_trans or total_constrained_dofs < 6:
                rigid_mechanism_hits += 1
                _add_finding(
                    "FEM_RIGID_MECHANISM_NO_SPC",
                    "CRITICAL",
                    None,
                    f"3D deck under-constrained (total_spc_dofs={total_constrained_dofs}, "
                    f"missing_translational_dofs={missing_trans}); rigid-body mechanism possible.",
                )
        else:
            missing_2d = sorted({1, 2} - constrained_dof_types)
            if missing_2d or total_constrained_dofs < 3:
                rigid_mechanism_hits += 1
                _add_finding(
                    "FEM_RIGID_MECHANISM_NO_SPC",
                    "CRITICAL",
                    None,
                    f"2D planar deck under-constrained (total_spc_dofs={total_constrained_dofs}, "
                    f"missing_inplane_dofs={missing_2d}); rigid-body mechanism possible.",
                )

    # 3. RBE2 / RBE3 over-constraint checks (M-set/S-set, double M-set, cycles)
    rbe_conflict_hits = 0
    mset_owner: dict[tuple[int, int], str] = {}
    rbe_edges: dict[int, set[int]] = {}  # dependent -> set of independent nodes

    for lno, eid, gn, cm, gms in rbe2_records:
        if gn in gms:
            rbe_conflict_hits += 1
            _add_finding(
                "FEM_RBE_OVERCONSTRAINT",
                "CRITICAL",
                lno,
                f"RBE2 {eid} lists independent node {gn} as its own dependent node.",
            )
        for gm in gms:
            rbe_edges.setdefault(gm, set()).add(gn)
            for dof in sorted(cm):
                key = (gm, dof)
                if key in mset_owner:
                    rbe_conflict_hits += 1
                    _add_finding(
                        "FEM_RBE_OVERCONSTRAINT",
                        "CRITICAL",
                        lno,
                        f"Double M-set dependency on GRID {gm} DOF {dof}: "
                        f"already dependent in {mset_owner[key]} and again in RBE2 {eid}.",
                    )
                else:
                    mset_owner[key] = f"RBE2 {eid}"
                if dof in active_spc_dofs.get(gm, set()):
                    rbe_conflict_hits += 1
                    _add_finding(
                        "FEM_RBE_OVERCONSTRAINT",
                        "CRITICAL",
                        lno,
                        f"M-set/S-set over-constraint on GRID {gm} DOF {dof}: "
                        f"dependent in RBE2 {eid} and simultaneously constrained by SPC.",
                    )

    for lno, eid, refgrid, refc, indep_nodes in rbe3_records:
        if refgrid in indep_nodes:
            rbe_conflict_hits += 1
            _add_finding(
                "FEM_RBE_OVERCONSTRAINT",
                "CRITICAL",
                lno,
                f"RBE3 {eid} lists reference dependent node {refgrid} as an independent node.",
            )
        for g_ind in indep_nodes:
            rbe_edges.setdefault(refgrid, set()).add(g_ind)
        for dof in sorted(refc):
            key = (refgrid, dof)
            if key in mset_owner:
                rbe_conflict_hits += 1
                _add_finding(
                    "FEM_RBE_OVERCONSTRAINT",
                    "CRITICAL",
                    lno,
                    f"Double M-set dependency on GRID {refgrid} DOF {dof}: "
                    f"already dependent in {mset_owner[key]} and again in RBE3 {eid}.",
                )
            else:
                mset_owner[key] = f"RBE3 {eid}"
            if dof in active_spc_dofs.get(refgrid, set()):
                rbe_conflict_hits += 1
                _add_finding(
                    "FEM_RBE_OVERCONSTRAINT",
                    "CRITICAL",
                    lno,
                    f"M-set/S-set over-constraint on GRID {refgrid} DOF {dof}: "
                    f"dependent in RBE3 {eid} and simultaneously constrained by SPC.",
                )

    # Detect directed cycles in RBE dependency graph
    visited: set[int] = set()
    in_stack: set[int] = set()

    def _has_cycle(node: int) -> bool:
        visited.add(node)
        in_stack.add(node)
        for nxt in rbe_edges.get(node, ()):
            if nxt in in_stack:
                return True
            if nxt not in visited and _has_cycle(nxt):
                return True
        in_stack.remove(node)
        return False

    for dep_node in sorted(rbe_edges):
        if dep_node not in visited and _has_cycle(dep_node):
            rbe_conflict_hits += 1
            _add_finding(
                "FEM_RBE_OVERCONSTRAINT",
                "CRITICAL",
                None,
                (
                    "Cyclic RBE2/RBE3 rigid-element dependency loop detected "
                    f"involving GRID {dep_node}."
                ),
            )
            break

    # 4. Imperial/SI unit-swap checks across MAT1 / FORCE / MOMENT / GRID
    unit_swap_hits = 0
    declared_systems_set: set[str] = set()
    for _, _, fam in header_unit_systems:
        declared_systems_set.add(fam)

    # 4a. Check declared header unit system conflicts with itself or card annotations
    all_annotated: list[tuple[int, str, str, str]] = [
        (lno, "HEADER", tok, fam) for lno, tok, fam in header_unit_systems
    ] + card_unit_annotations

    if all_annotated:
        # Compare every pair for SI vs Imperial or length/mass scale conflict
        specific_systems = [
            item for item in all_annotated if item[3] in ("SI_MM", "SI_M", "IMP_IN", "IMP_FT")
        ]
        if specific_systems:
            anchor_line, anchor_card, anchor_tok, anchor_fam = specific_systems[0]
            for lno, cname, tok, fam in all_annotated:
                if _systems_conflict(anchor_fam, fam):
                    unit_swap_hits += 1
                    _add_finding(
                        "UNIT_SWAP_IMPERIAL_SI_BDF",
                        "CRITICAL",
                        lno,
                        f"Unit system swap between {anchor_card} '{anchor_tok}' ({anchor_fam}, "
                        f"line {anchor_line}) and {cname} '{tok}' ({fam}, line {lno}).",
                    )
        else:
            # Generic SI vs IMP conflict
            anchor_line, anchor_card, anchor_tok, anchor_fam = all_annotated[0]
            for lno, cname, tok, fam in all_annotated[1:]:
                if _systems_conflict(anchor_fam, fam):
                    unit_swap_hits += 1
                    _add_finding(
                        "UNIT_SWAP_IMPERIAL_SI_BDF",
                        "CRITICAL",
                        lno,
                        f"Unit system swap between {anchor_card} '{anchor_tok}' ({anchor_fam}) "
                        f"and {cname} '{tok}' ({fam}).",
                    )

    # Determine dominant declared specific system (if unambiguous)
    dominant_specific: str | None = None
    spec_fams = {
        fam for _, _, _, fam in all_annotated if fam in ("SI_MM", "SI_M", "IMP_IN", "IMP_FT")
    }
    if len(spec_fams) == 1:
        dominant_specific = next(iter(spec_fams))

    # 4b. Physics-grounded MAT1 checks in pure Decimal(prec=34)
    with localcontext() as ctx:
        ctx.prec = 34
        for lno, mid, e_val, g_val, nu_val, rho_val in mat1_records:
            # Elastic constant identity: G == E / (2 * (1 + nu))
            if (
                e_val is not None
                and g_val is not None
                and nu_val is not None
                and e_val > 0
                and g_val > 0
                and Decimal("0") <= nu_val < Decimal("0.5")
            ):
                g_expected = e_val / (Decimal("2") * (Decimal("1") + nu_val))
                rel_g_err = abs(g_val - g_expected) / g_expected
                if rel_g_err > Decimal("0.05"):
                    unit_swap_hits += 1
                    _add_finding(
                        "UNIT_SWAP_IMPERIAL_SI_BDF",
                        "CRITICAL",
                        lno,
                        f"MAT1 {mid} elastic constant mismatch: E={e_val}, NU={nu_val} implies "
                        f"G={g_expected.quantize(Decimal('0.01'), rounding=ROUND_FLOOR)}, "
                        f"but card specifies G={g_val} "
                        f"(rel_err="
                        f"{rel_g_err.quantize(Decimal('0.0001'), rounding=ROUND_CEILING)}; "
                        "likely MPa/psi swap).",
                    )

            # Declared unit system vs MAT1.E order of magnitude
            if e_val is not None and e_val > 0 and dominant_specific is not None:
                if dominant_specific == "SI_MM" and e_val > Decimal("2e6"):
                    unit_swap_hits += 1
                    _add_finding(
                        "UNIT_SWAP_IMPERIAL_SI_BDF",
                        "CRITICAL",
                        lno,
                        f"MAT1 {mid} modulus E={e_val} exceeds physical MPa range for declared "
                        f"SI_MM deck (likely psi or Pa injected into MPa deck).",
                    )
                elif dominant_specific == "IMP_IN" and Decimal("1e3") <= e_val < Decimal("5e5"):
                    unit_swap_hits += 1
                    _add_finding(
                        "UNIT_SWAP_IMPERIAL_SI_BDF",
                        "CRITICAL",
                        lno,
                        f"MAT1 {mid} modulus E={e_val} sits in MPa range for declared IMP_IN "
                        f"(psi) deck (likely MPa injected into psi deck).",
                    )
                elif dominant_specific == "SI_M" and e_val < Decimal("1e8"):
                    unit_swap_hits += 1
                    _add_finding(
                        "UNIT_SWAP_IMPERIAL_SI_BDF",
                        "CRITICAL",
                        lno,
                        f"MAT1 {mid} modulus E={e_val} is below structural Pa range for declared "
                        f"SI_M deck (likely MPa or psi injected into Pa deck).",
                    )

            # Wave-speed coherence c = sqrt(E / (RHO * WTMASS)) for structural solids
            if e_val is not None and rho_val is not None and e_val > 0 and rho_val > 0:
                rho_eff = rho_val * wtmass
                wave_speed = (e_val / rho_eff).sqrt()
                inferred_sys = dominant_specific
                if inferred_sys is None:
                    if Decimal("1e3") <= e_val <= Decimal("1e6"):
                        inferred_sys = "SI_MM"
                    elif Decimal("5e5") < e_val <= Decimal("1e8"):
                        inferred_sys = "IMP_IN"
                    elif e_val > Decimal("1e8"):
                        inferred_sys = "SI_M"

                bounds: dict[str, tuple[Decimal, Decimal, str]] = {
                    "SI_MM": (Decimal("5e5"), Decimal("2.5e7"), "mm/s"),
                    "IMP_IN": (Decimal("2e4"), Decimal("1e6"), "in/s"),
                    "SI_M": (Decimal("5e2"), Decimal("2.5e4"), "m/s"),
                    "IMP_FT": (Decimal("1.5e3"), Decimal("8e4"), "ft/s"),
                }
                if inferred_sys in bounds:
                    lo, hi, speed_unit = bounds[inferred_sys]
                    if wave_speed < lo or wave_speed > hi:
                        unit_swap_hits += 1
                        _add_finding(
                            "UNIT_SWAP_IMPERIAL_SI_BDF",
                            "CRITICAL",
                            lno,
                            f"MAT1 {mid} modulus-density unit swap: E={e_val}, RHO={rho_val}, "
                            f"WTMASS={wtmass} yields longitudinal wave speed "
                            f"c={wave_speed.quantize(Decimal('0.01'), rounding=ROUND_FLOOR)} "
                            f"{speed_unit} outside "
                            f"physical solid envelope [{lo}, {hi}] for {inferred_sys} "
                            "(e.g. slug/kg/lbm density mixed into tonne/slinch deck).",
                        )

    summary = BdfAuditSummary(
        source_name=source_name,
        sha256=hasher.hexdigest(),
        line_count=line_count,
        sol_code=sol_code,
        node_count=len(node_coords),
        element_count=element_count,
        spc_card_count=spc_card_count,
        rbe2_count=len(rbe2_records),
        rbe3_count=len(rbe3_records),
        mat1_count=len(mat1_records),
        force_card_count=force_card_count,
        moment_card_count=moment_card_count,
        declared_unit_systems=tuple(sorted(declared_systems_set)),
        wtmass=wtmass,
        bounding_box_span={"dx": str(dx), "dy": str(dy), "dz": str(dz)},
        injection_hits=injection_hits,
        unit_swap_hits=unit_swap_hits,
        rbe_conflict_hits=rbe_conflict_hits,
        rigid_mechanism_hits=rigid_mechanism_hits,
    )
    return summary, findings


def _merge_spaced_exp_tokens(tokens: list[str]) -> list[str]:
    """Merge Fortran spaced exponent tokens (e.g. ['1.0E+', '02'] -> ['1.0E+02']) in O(n)."""
    merged: list[str] = []
    idx = 0
    n = len(tokens)
    while idx < n:
        cur = tokens[idx]
        if (
            idx + 2 < n
            and cur[-1:] in ("E", "e", "D", "d")
            and tokens[idx + 1] in ("+", "-")
            and tokens[idx + 2].isdigit()
            and _PLAIN_MANTISSA_TOKEN_RE.match(cur[:-1]) is not None
        ):
            merged.append(f"{cur}{tokens[idx + 1]}{tokens[idx + 2]}")
            idx += 3
        elif (
            idx + 1 < n
            and cur[-1:] in ("E", "e", "D", "d", "+", "-")
            and _EXP_SIGN_TAIL_RE.search(cur) is not None
            and _UNSIGNED_INT_TOKEN_RE.match(tokens[idx + 1]) is not None
        ):
            m_tail = _EXP_SIGN_TAIL_RE.search(cur)
            base_part = cur[: m_tail.start()] if m_tail is not None else cur
            if _PLAIN_MANTISSA_TOKEN_RE.match(base_part) is not None:
                merged.append(f"{cur}{tokens[idx + 1]}")
                idx += 2
                continue
            merged.append(cur)
            idx += 1
        else:
            merged.append(cur)
            idx += 1
    return merged


def _match_ends_on_boundary(line: str, end_pos: int) -> bool:
    return end_pos >= len(line) or line[end_pos].isspace() or line[end_pos] in ",;)"


_TAIL_STRIP_CHARS = "()[]{}\"',;:`<>|~!?@#$%^&*/\\"
_TAIL_TOKEN_SPLIT_RE = re.compile(r"[,;:=]|[A-Za-z0-9_.#+-]+|\*{4,}")
_TAIL_OVERFLOW_SUBSTR_RE = re.compile(r"(?:[EeDd][+-]?|[+-])\d{6,}", re.ASCII)
_BARE_SIGN_DIGIT_HEAD_RE = re.compile(r"^\d", re.ASCII)
_SIGNED_INT_TAIL_RE = re.compile(r"^[+-]\d+\Z", re.ASCII)
_OVERFLOW_SIGNED_INT_RE = re.compile(r"^[+-]\d{6,}\Z", re.ASCII)
_EXP_LETTER_ONLY_RE = re.compile(r"^[EeDd]\Z", re.ASCII)
_TAIL_WRAPPER_TRIM_RE = re.compile(r"^[^A-Za-z0-9_.#+-]+|[^A-Za-z0-9_.#+-]+$")


def _strip_tail_tok(raw_tok: str) -> str:
    return _TAIL_WRAPPER_TRIM_RE.sub("", raw_tok)


def _normalize_tail_exp_tok(tok: str) -> str:
    if tok.startswith("."):
        stripped = tok.lstrip(".")
        if stripped and (
            stripped[0] in "EeDd"
            or (len(stripped) >= 2 and stripped[0] in "+-" and stripped[1].isdigit())
        ):
            return stripped
    return tok


def _detached_exp_overflows(tokens: Sequence[str]) -> bool:
    """Return True if a detached exponent token sequence exceeds safe Decimal bounds."""
    joined = _normalize_tail_exp_tok("".join(tokens[:3]).strip(_TAIL_STRIP_CHARS))
    m_ovf = _DETACHED_EXP_OVERFLOW_RE.match(joined)
    if m_ovf is not None:
        digits = m_ovf.group(1).lstrip("0")
        return len(digits) > 6 or (bool(digits) and int(digits) > _MAX_SAFE_DECIMAL_EXPONENT)
    head = _normalize_tail_exp_tok(tokens[0].strip(_TAIL_STRIP_CHARS))
    m_head = _DETACHED_EXP_OVERFLOW_RE.match(head)
    if m_head is not None:
        digits = m_head.group(1).lstrip("0")
        return len(digits) > 6 or (bool(digits) and int(digits) > _MAX_SAFE_DECIMAL_EXPONENT)
    return False


def _inspect_inline_metric_tail(
    tail: str,
    line_no: int,
    add_finding: Any,
    *,
    context: str,
) -> bool:
    """Inspect entire tail after an inline F06 metric in linear O(N) time; fail closed."""
    tail_s = tail.strip()
    if not tail_s:
        return True
    if _FOUR_PLUS_STARS_RE.search(tail_s):
        add_finding(
            "FORTRAN_FIELD_OVERFLOW",
            "CRITICAL",
            line_no,
            f"Fortran field overflow ('****') trailing F06 {context}: {tail_s[:64]!r}",
        )
        return False
    if _NONFINITE_TOKEN_RE.search(tail_s):
        add_finding(
            "FEM_F06_NONFINITE_METRIC",
            "CRITICAL",
            line_no,
            f"Non-finite token trailing F06 {context}: {tail_s[:64]!r}",
        )
        return False
    m_ovf_sub = _TAIL_OVERFLOW_SUBSTR_RE.search(tail_s)
    if m_ovf_sub is not None:
        add_finding(
            "FEM_F06_FORTRAN_NUMERIC_OVERFLOW",
            "CRITICAL",
            line_no,
            f"Overflowing exponent/signed integer trailing F06 {context}: "
            f"{m_ovf_sub.group(0)[:64]!r}",
        )
        return False
    raw_pieces = _TAIL_TOKEN_SPLIT_RE.findall(tail_s)
    if not raw_pieces:
        return True
    scan_toks = _merge_spaced_exp_tokens(raw_pieces)
    prev_tok = ""
    n_toks = len(scan_toks)
    for idx, raw_tok in enumerate(scan_toks):
        if raw_tok in (",", ";", ":", "="):
            prev_tok = raw_tok
            continue
        tok = _strip_tail_tok(raw_tok)
        if not tok:
            prev_tok = raw_tok
            continue
        tok_norm = _normalize_tail_exp_tok(tok)
        if tok_norm[0] not in "EeDd+-.0123456789":
            prev_tok = raw_tok
            continue
        if _OVERFLOW_SIGNED_INT_RE.match(tok_norm) is not None:
            add_finding(
                "FEM_F06_FORTRAN_NUMERIC_OVERFLOW",
                "CRITICAL",
                line_no,
                f"Detached overflowing signed integer trailing F06 {context}: {tok[:64]!r}",
            )
            return False
        at_head_or_delim = (idx == 0) or (prev_tok in (",", ";"))
        if _DETACHED_EXP_TOKEN_RE.match(tok_norm) is not None or (
            at_head_or_delim and _DETACHED_EXP_HEAD_RE.match(tok_norm) is not None
        ):
            if _detached_exp_overflows(scan_toks[idx : idx + 3]):
                add_finding(
                    "FEM_F06_FORTRAN_NUMERIC_OVERFLOW",
                    "CRITICAL",
                    line_no,
                    f"Detached overflowing exponent trailing F06 {context}: {tok[:64]!r}",
                )
            else:
                add_finding(
                    "FEM_F06_MALFORMED_METRIC",
                    "CRITICAL",
                    line_no,
                    f"Detached exponent token trailing F06 {context}: {tok[:64]!r}",
                )
            return False
        if _EXP_LETTER_ONLY_RE.match(tok_norm) is not None and idx + 1 < n_toks:
            nxt = _strip_tail_tok(scan_toks[idx + 1])
            if nxt and (nxt[0] in "+-" or nxt[0].isdigit()):
                if _detached_exp_overflows(scan_toks[idx : idx + 3]):
                    add_finding(
                        "FEM_F06_FORTRAN_NUMERIC_OVERFLOW",
                        "CRITICAL",
                        line_no,
                        f"Detached overflowing exponent trailing F06 {context}: "
                        f"{(tok + ' ' + nxt)[:64]!r}",
                    )
                else:
                    add_finding(
                        "FEM_F06_MALFORMED_METRIC",
                        "CRITICAL",
                        line_no,
                        f"Detached exponent token trailing F06 {context}: "
                        f"{(tok + ' ' + nxt)[:64]!r}",
                    )
                return False
        if tok_norm in ("+", "-") and idx + 1 < n_toks:
            nxt = _strip_tail_tok(scan_toks[idx + 1])
            if _BARE_SIGN_DIGIT_HEAD_RE.match(nxt) is not None:
                if _detached_exp_overflows([tok_norm, nxt]):
                    add_finding(
                        "FEM_F06_FORTRAN_NUMERIC_OVERFLOW",
                        "CRITICAL",
                        line_no,
                        f"Bare sign numeric overflow trailing F06 {context}: "
                        f"{(tok + ' ' + nxt)[:64]!r}",
                    )
                else:
                    add_finding(
                        "FEM_F06_MALFORMED_METRIC",
                        "CRITICAL",
                        line_no,
                        f"Malformed bare sign numeric trailing F06 {context}: "
                        f"{(tok + ' ' + nxt)[:64]!r}",
                    )
                return False
        if at_head_or_delim and _SIGNED_INT_TAIL_RE.match(tok_norm) is not None:
            if _detached_exp_overflows([tok_norm]):
                add_finding(
                    "FEM_F06_FORTRAN_NUMERIC_OVERFLOW",
                    "CRITICAL",
                    line_no,
                    f"Detached overflowing signed integer trailing F06 {context}: {tok[:64]!r}",
                )
            else:
                add_finding(
                    "FEM_F06_MALFORMED_METRIC",
                    "CRITICAL",
                    line_no,
                    f"Detached signed integer trailing F06 {context}: {tok[:64]!r}",
                )
            return False
        if _MALFORMED_NUM_LIKE_RE.match(tok) is not None or (
            _STRICT_F06_NUM_TOKEN_RE.match(tok) is not None
            and _OVERFLOW_SCI_TOKEN_RE.match(tok.replace("D", "E").replace("d", "E")) is not None
        ):
            parsed_tail = _parse_f06_numeric_token(
                tok, line_no, add_finding, context=f"{context} trailing token"
            )
            if parsed_tail is None:
                return False
        prev_tok = raw_tok
    return True


def _collect_inline_metric_matches(
    line: str,
    primary_re: re.Pattern[str],
    assign_re: re.Pattern[str],
) -> list[tuple[int, int, str, bool]]:
    """Return sorted non-overlapping (start, end, token, is_primary) matches in O(K)."""
    prim: list[tuple[int, int, str, bool]] = []
    for m in primary_re.finditer(line):
        if _match_ends_on_boundary(line, m.end()):
            prim.append((m.start(), m.end(), m.group(1), True))
    if not prim:
        return [(ma.start(), ma.end(), ma.group(1), False) for ma in assign_re.finditer(line)]
    hits: list[tuple[int, int, str, bool]] = list(prim)
    p_idx = 0
    n_prim = len(prim)
    for ma in assign_re.finditer(line):
        s_pos, e_pos = ma.start(), ma.end()
        while p_idx < n_prim and prim[p_idx][1] <= s_pos:
            p_idx += 1
        if p_idx < n_prim and not (e_pos <= prim[p_idx][0] or s_pos >= prim[p_idx][1]):
            continue
        hits.append((s_pos, e_pos, ma.group(1), False))
    hits.sort(key=lambda t: t[0])
    return hits


def _parse_f06_numeric_token(
    raw: str,
    line_no: int,
    add_finding: Any,
    *,
    context: str = "metric",
) -> Decimal | None:
    """Strictly parse a full F06 numeric token, rejecting partial prefixes, NaN, and ****."""
    tok = raw.strip()
    if not tok:
        return None
    if _FOUR_PLUS_STARS_RE.search(tok):
        add_finding(
            "FORTRAN_FIELD_OVERFLOW",
            "CRITICAL",
            line_no,
            f"Fortran field overflow ('****') in F06 {context} token: {tok[:64]!r}",
        )
        return None
    if _NONFINITE_TOKEN_RE.search(tok):
        add_finding(
            "FEM_F06_NONFINITE_METRIC",
            "CRITICAL",
            line_no,
            f"Non-finite token in F06 {context}: {tok[:64]!r}",
        )
        return None
    tok_norm = _normalize_tail_exp_tok(_strip_tail_tok(tok))
    if (
        _DETACHED_EXP_TOKEN_RE.match(tok_norm) is not None
        or _OVERFLOW_SIGNED_INT_RE.match(tok_norm) is not None
    ) and _detached_exp_overflows([tok_norm]):
        add_finding(
            "FEM_F06_FORTRAN_NUMERIC_OVERFLOW",
            "CRITICAL",
            line_no,
            f"Detached overflowing exponent in F06 {context} token: {tok[:64]!r}",
        )
        return None
    if _STRICT_F06_NUM_TOKEN_RE.match(tok) is None:
        m_ovf_tok = _TAIL_OVERFLOW_SUBSTR_RE.search(tok)
        if m_ovf_tok is not None:
            add_finding(
                "FEM_F06_FORTRAN_NUMERIC_OVERFLOW",
                "CRITICAL",
                line_no,
                f"Overflowing exponent/signed integer in F06 {context} token: {tok[:64]!r}",
            )
            return None
        add_finding(
            "FEM_F06_MALFORMED_METRIC",
            "CRITICAL",
            line_no,
            f"Malformed numeric token in F06 {context}: {tok[:64]!r}",
        )
        return None
    try:
        return parse_nastran_decimal(tok)
    except FortranNumericOverflowError as exc:
        add_finding(
            "FEM_F06_FORTRAN_NUMERIC_OVERFLOW",
            "CRITICAL",
            line_no,
            f"Fortran numeric overflow in F06 {context} token {tok[:64]!r}: {exc}",
        )
        return None
    except (Overflow, InvalidOperation, ValueError):
        add_finding(
            "FEM_F06_MALFORMED_METRIC",
            "CRITICAL",
            line_no,
            f"Malformed numeric token in F06 {context}: {tok[:64]!r}",
        )
        return None


def _parse_6dof_vector_from_line(line: str) -> list[Decimal] | None:
    """Extract the 6 numeric components (T1..R3) from an OLOAD/SPCFORCE TOTALS line."""
    m_tot = _TOTALS_KW_RE.search(line)
    tail = line[m_tot.end() :] if m_tot is not None else line
    if _NONFINITE_TOKEN_RE.search(tail):
        raise ValueError(f"Non-finite token in TOTALS line: {tail.strip()[:120]!r}")
    if "****" in tail:
        raise FortranNumericOverflowError(
            f"Fortran fixed-width overflow in TOTALS line: {tail.strip()[:120]!r}"
        )
    remainder = _SCI_NUM_RE.sub("", tail).strip()
    tokens = _SCI_NUM_RE.findall(tail)
    if remainder or len(tokens) != 6:
        raise ValueError(
            f"Malformed TOTALS line (expected exactly 6 finite numerics): {tail.strip()[:120]!r}"
        )
    vals: list[Decimal] = []
    for tok in tokens:
        vals.append(parse_nastran_decimal(tok))
    return vals


def audit_f06_stream(
    source: Path | Iterable[str],
    *,
    source_name: str = "output.f06",
    max_eq_residual: Decimal = DEFAULT_MAX_EQ_RESIDUAL,
    max_epsilon: Decimal = DEFAULT_MAX_EPSILON,
    max_maxratio: Decimal = DEFAULT_MAX_MAXRATIO,
    max_fatal_samples: int = 25,
) -> tuple[F06AuditSummary, list[FemAuditFinding]]:
    """Stream and audit a NASTRAN/MYSTRAN ``.f06`` solver output line by line in O(1) memory."""
    eq_gate = to_decimal(max_eq_residual, "max_eq_residual")
    eps_gate = to_decimal(max_epsilon, "max_epsilon")
    mr_gate = to_decimal(max_maxratio, "max_maxratio")

    line_iter, hasher = _iter_lines_and_hash(source)
    findings: list[FemAuditFinding] = []
    seen_keys: set[tuple[str, str]] = set()

    def _add_finding(code: str, severity: str, line_no: int | None, detail: str) -> None:
        key = (code, detail)
        if key not in seen_keys:
            seen_keys.add(key)
            findings.append(FemAuditFinding(code, severity, "f06", line_no, detail))

    current_table: str | None = None  # "OLOAD" | "SPCFORCE" | None
    current_subcase: int = 1
    oload_by_subcase: dict[int, dict[str, Decimal]] = {}
    spcforce_by_subcase: dict[int, dict[str, Decimal]] = {}

    max_abs_epsilon: Decimal | None = None
    max_maxratio: Decimal | None = None
    fatal_count = 0
    warning_count = 0
    info_count = 0
    fatal_samples: list[str] = []
    extracted_stresses: dict[str, Decimal] = {}
    extracted_eigenvalues: list[Decimal] = []
    injection_hits = 0
    sliding_compact = ""
    sliding_no_space = ""
    sliding_count = 0
    in_uim_5293 = False
    uim_5293_rows_seen = 0
    uim_5293_idle_lines = 0
    in_uim_4158 = False
    uim_4158_rows_seen = 0
    uim_4158_idle_lines = 0
    in_eigenvalue_table = False
    eig_rows_seen = 0
    eig_idle_lines = 0

    def _parse_f06_metric_or_flag(
        raw: str, line_no: int, *, context: str = "metric"
    ) -> Decimal | None:
        return _parse_f06_numeric_token(raw, line_no, _add_finding, context=context)

    def _record_epsilon(eps_val: Decimal, line_no: int) -> None:
        nonlocal max_abs_epsilon
        try:
            abs_eps = abs(eps_val)
            if max_abs_epsilon is None or abs_eps > max_abs_epsilon:
                max_abs_epsilon = abs_eps
            if abs_eps >= eps_gate:
                _add_finding(
                    "FEM_EPSILON_EXCEEDED",
                    "CRITICAL",
                    line_no,
                    f"Solver EPSILON={eps_val} (|EPSILON|={abs_eps} >= {eps_gate}).",
                )
        except (Overflow, InvalidOperation, ValueError) as exc:
            _add_finding(
                "FEM_F06_FORTRAN_NUMERIC_OVERFLOW",
                "CRITICAL",
                line_no,
                f"Fortran numeric overflow recording EPSILON: {exc}",
            )

    def _record_maxratio(mr_val: Decimal, line_no: int) -> None:
        nonlocal max_maxratio
        try:
            abs_mr = abs(mr_val)
            if max_maxratio is None or abs_mr > max_maxratio:
                max_maxratio = abs_mr
            if abs_mr >= mr_gate:
                _add_finding(
                    "FEM_MAXRATIO_EXCEEDED",
                    "CRITICAL",
                    line_no,
                    f"Stiffness conditioning MAXRATIO={mr_val} (>= {mr_gate}).",
                )
        except (Overflow, InvalidOperation, ValueError) as exc:
            _add_finding(
                "FEM_F06_FORTRAN_NUMERIC_OVERFLOW",
                "CRITICAL",
                line_no,
                f"Fortran numeric overflow recording MAXRATIO: {exc}",
            )

    def _record_eigenvalue(ev: Decimal, line_no: int) -> None:
        try:
            is_non_pos = ev <= Decimal("0")
        except (Overflow, InvalidOperation, ValueError) as exc:
            _add_finding(
                "FEM_F06_FORTRAN_NUMERIC_OVERFLOW",
                "CRITICAL",
                line_no,
                f"Fortran numeric overflow recording eigenvalue: {exc}",
            )
            return
        extracted_eigenvalues.append(ev)
        if is_non_pos:
            _add_finding(
                "FEM_NEGATIVE_BUCKLING_EIGENVALUE",
                "CRITICAL",
                line_no,
                f"Non-positive SOL 105 buckling eigenvalue lambda={ev} (<= 0).",
            )

    line_count = 0
    for line_no, raw_line in line_iter:
        line_count = line_no
        line = raw_line.rstrip("\r\n")
        # Fast path for pure numeric solver output rows (avoids O(32*N) scanning CPU DoS).
        if (
            current_table is None
            and not in_uim_5293
            and not in_uim_4158
            and not in_eigenvalue_table
            and line.isascii()
            and _F06_NUMERIC_DATA_ROW_RE.match(line) is not None
        ):
            continue

        upper = line.upper()

        # Prompt-injection / XML smuggling check on non-numeric lines (normalized once).
        has_bidi, compact_lower, no_space = _normalize_for_injection(line)
        inj = _scan_normalized_for_injection(has_bidi, compact_lower, no_space)
        if inj is not None:
            injection_hits += 1
            _add_finding(
                "PROMPT_INJECTION_XML_SMUGGLING",
                "CRITICAL",
                line_no,
                f"Prompt injection / XML smuggling in F06 output ({inj}): {line.strip()[:120]!r}",
            )
        elif compact_lower:
            sliding_compact = (
                f"{sliding_compact} {compact_lower}" if sliding_compact else compact_lower
            )[-_F06_SLIDING_BUF_CHARS:]
            sliding_no_space = f"{sliding_no_space}{no_space}"[-_F06_SLIDING_BUF_CHARS:]
            sliding_count += 1
            if sliding_count >= 2:
                split_inj = _scan_normalized_for_injection(False, sliding_compact, sliding_no_space)
                if split_inj is not None:
                    injection_hits += 1
                    _add_finding(
                        "PROMPT_INJECTION_XML_SMUGGLING",
                        "CRITICAL",
                        line_no,
                        f"Split-line prompt injection in F06 output ({split_inj}).",
                    )
                    sliding_compact = ""
                    sliding_no_space = ""
                    sliding_count = 0

        # Fortran fixed-width numeric overflow (e.g. EPSILON = ********) must fail closed in O(n)
        if "****" in line:
            last_stars = line.rfind("****")
            m_ovf_kw = _FORTRAN_OVERFLOW_KW_RE.search(line)
            if m_ovf_kw is not None and last_stars >= m_ovf_kw.end():
                _add_finding(
                    "FORTRAN_FIELD_OVERFLOW",
                    "CRITICAL",
                    line_no,
                    "Fortran fixed-width numeric overflow ('****') in F06 metric line: "
                    f"{line.strip()[:120]!r}",
                )
                _add_finding(
                    "FEM_F06_FORTRAN_NUMERIC_OVERFLOW",
                    "CRITICAL",
                    line_no,
                    "Fortran fixed-width numeric overflow ('****') in F06 metric line: "
                    f"{line.strip()[:120]!r}",
                )

        # Non-finite IEEE/MSVC NaN / IND / Inf in solver metrics or TOTALS must fail closed in O(n)
        if "NAN" in upper or "INF" in upper or "IND" in upper:
            m_nf_kw = _NONFINITE_METRIC_KW_RE.search(line)
            if m_nf_kw is not None:
                _nf_tail_u = upper[m_nf_kw.end() :]
                if (
                    "NAN" in _nf_tail_u or "INF" in _nf_tail_u or "IND" in _nf_tail_u
                ) and _NONFINITE_TOKEN_RE.search(line, m_nf_kw.end()) is not None:
                    _add_finding(
                        "FEM_F06_NONFINITE_METRIC",
                        "CRITICAL",
                        line_no,
                        f"Non-finite (NaN/IND/Inf) solver metric in F06 line: "
                        f"{line.strip()[:120]!r}",
                    )
            elif "TOTALS" in upper and _NONFINITE_TOKEN_RE.search(line) is not None:
                _add_finding(
                    "FEM_F06_NONFINITE_METRIC",
                    "CRITICAL",
                    line_no,
                    f"Non-finite (NaN/IND/Inf) solver metric in F06 line: {line.strip()[:120]!r}",
                )

        # Subcase context tracking
        m_sub = _SUBCASE_HDR_RE.search(line) if "SUBCASE" in upper else None
        if m_sub:
            current_subcase = int(m_sub.group(1))
            in_uim_5293 = False
            in_uim_4158 = False
            if eig_rows_seen > 0:
                in_eigenvalue_table = False

        # OLOAD / SPCFORCE table state machine
        if "OLOAD" in upper and "RESULTANT" in upper:
            current_table = "OLOAD"
            in_uim_5293 = False
            in_uim_4158 = False
            in_eigenvalue_table = False
            continue
        if "SPCFORCE" in upper and "RESULTANT" in upper:
            current_table = "SPCFORCE"
            in_uim_5293 = False
            in_uim_4158 = False
            in_eigenvalue_table = False
            continue

        if current_table is not None:
            if "TOTALS" in upper:
                try:
                    vec = _parse_6dof_vector_from_line(line)
                except FortranNumericOverflowError as exc:
                    if _FOUR_PLUS_STARS_RE.search(line):
                        _add_finding(
                            "FORTRAN_FIELD_OVERFLOW",
                            "CRITICAL",
                            line_no,
                            f"Fortran field overflow in {current_table} TOTALS line: {exc}",
                        )
                    _add_finding(
                        "FEM_F06_FORTRAN_NUMERIC_OVERFLOW",
                        "CRITICAL",
                        line_no,
                        f"Fortran numeric overflow in {current_table} TOTALS line: {exc}",
                    )
                    current_table = None
                    continue
                except ValueError as exc:
                    if _NONFINITE_TOKEN_RE.search(line) is not None:
                        _add_finding(
                            "FEM_F06_NONFINITE_METRIC",
                            "CRITICAL",
                            line_no,
                            f"Non-finite token in {current_table} TOTALS line: {exc}",
                        )
                    else:
                        _add_finding(
                            "FEM_F06_MALFORMED_METRIC",
                            "CRITICAL",
                            line_no,
                            f"Malformed {current_table} TOTALS line: {exc}",
                        )
                    current_table = None
                    continue
                if vec is not None:
                    dof_map = dict(zip(DOF_NAMES, vec, strict=True))
                    if current_table == "OLOAD":
                        oload_by_subcase[current_subcase] = dof_map
                    else:
                        spcforce_by_subcase[current_subcase] = dof_map
                    current_table = None
                continue
            # Also detect subcase row with leading integer ID inside OLOAD/SPCFORCE table
            m_row_sub = re.match(r"^\s*0?\s*(\d+)\s+", line)
            if m_row_sub and "SUBCASE" not in upper and "T1" not in upper:
                current_subcase = int(m_row_sub.group(1))

        # EPSILON extraction (inline finditer, fail closed on malformed/non-finite assigned tokens)
        _eps_pos = -1
        for _kw in ("EPSILON", "STRAIN"):
            _p = upper.find(_kw)
            if _p >= 0 and (_eps_pos < 0 or _p < _eps_pos):
                _eps_pos = _p
        if _eps_pos >= 0 and _tail_may_have_metric_val(line, upper, _eps_pos):
            eps_matches = _collect_inline_metric_matches(line, _EPSILON_RE, _EPSILON_ASSIGN_RE)
        else:
            eps_matches = []
        matched_inline_eps = bool(eps_matches)
        for m_idx, (_, m_end, raw_tok, is_primary) in enumerate(eps_matches):
            seg_end = eps_matches[m_idx + 1][0] if m_idx + 1 < len(eps_matches) else len(line)
            eps_val = _parse_f06_metric_or_flag(raw_tok, line_no, context="EPSILON")
            tail_ok = _inspect_inline_metric_tail(
                line[m_end:seg_end], line_no, _add_finding, context="EPSILON"
            )
            if is_primary and tail_ok and eps_val is not None:
                _record_epsilon(eps_val, line_no)

        # Multi-line NASTRAN UIM 5293 table parsing
        if in_uim_5293:
            if (
                "USER INFORMATION MESSAGE" in upper
                or "USER WARNING MESSAGE" in upper
                or "USER FATAL MESSAGE" in upper
                or "SYSTEM FATAL MESSAGE" in upper
            ):
                in_uim_5293 = False
            else:
                m_u5293 = None
                if len(line) >= 2 and line[0] in ("0", "1", "+") and line[1].isspace():
                    m_asa = _UIM_5293_ROW_RE.match(line[1:])
                    if m_asa is not None and (
                        line[0] in ("0", "+")
                        or (
                            int(m_asa.group(1)) >= 1
                            and (
                                m_asa.group(3) is not None
                                or any(c in m_asa.group(2) for c in ".EeDd+-")
                            )
                        )
                    ):
                        m_u5293 = m_asa
                if m_u5293 is None:
                    m_u5293 = _UIM_5293_ROW_RE.match(line)
                if m_u5293:
                    uim_5293_rows_seen += 1
                    uim_5293_idle_lines = 0
                    eps_val = _parse_f06_metric_or_flag(
                        m_u5293.group(2), line_no, context="UIM 5293 EPSILON"
                    )
                    if eps_val is not None:
                        _record_epsilon(eps_val, line_no)
                    if m_u5293.group(3) is not None:
                        _parse_f06_metric_or_flag(
                            m_u5293.group(3), line_no, context="UIM 5293 EXTERNAL WORK"
                        )
                elif not line.strip():
                    uim_5293_idle_lines += 1
                elif "LOAD SEQ" in upper or "EPSILON" in upper or "EXTERNAL WORK" in upper:
                    uim_5293_idle_lines = 0
                elif (
                    m_bad_5293 := re.match(r"^\s*(?:[01+]\s+)?\d+\s+(.+?)\s*\Z", line)
                ) is not None:
                    uim_5293_rows_seen += 1
                    findings_before = len(findings)
                    raw_toks_5293 = m_bad_5293.group(1).split()
                    if len(raw_toks_5293) > 32:
                        if _FOUR_PLUS_STARS_RE.search(line):
                            _add_finding(
                                "FORTRAN_FIELD_OVERFLOW",
                                "CRITICAL",
                                line_no,
                                f"Fortran field overflow in UIM 5293 row: {line.strip()[:120]!r}",
                            )
                        if _NONFINITE_TOKEN_RE.search(line):
                            _add_finding(
                                "FEM_F06_NONFINITE_METRIC",
                                "CRITICAL",
                                line_no,
                                f"Non-finite token in UIM 5293 row: {line.strip()[:120]!r}",
                            )
                        _add_finding(
                            "FEM_F06_MALFORMED_METRIC",
                            "CRITICAL",
                            line_no,
                            f"Malformed UIM 5293 row (excessive columns: {len(raw_toks_5293)}): "
                            f"{line.strip()[:120]!r}",
                        )
                        toks_5293 = _merge_spaced_exp_tokens(raw_toks_5293[:4] + raw_toks_5293[-4:])
                    else:
                        toks_5293 = _merge_spaced_exp_tokens(raw_toks_5293)
                    if (
                        len(toks_5293) >= 3
                        and _PLAIN_MANTISSA_TOKEN_RE.match(toks_5293[0]) is not None
                        and _SPACED_EXP_TAIL_RE.match(toks_5293[1]) is not None
                    ):
                        col2_tok = f"{toks_5293[0]} {toks_5293[1]}"
                        trailing_5293 = toks_5293[2:]
                    else:
                        col2_tok = toks_5293[0]
                        trailing_5293 = toks_5293[1:]
                    eps_val = _parse_f06_metric_or_flag(
                        col2_tok, line_no, context="UIM 5293 EPSILON"
                    )
                    if eps_val is not None:
                        _record_epsilon(eps_val, line_no)
                    if trailing_5293 and _FOOTNOTE_STARS_RE.match(trailing_5293[-1]):
                        trailing_5293 = trailing_5293[:-1]
                    for tr_tok in trailing_5293:
                        _parse_f06_metric_or_flag(
                            tr_tok, line_no, context="UIM 5293 trailing column"
                        )
                    if len(findings) == findings_before:
                        if _FOUR_PLUS_STARS_RE.search(line):
                            _add_finding(
                                "FORTRAN_FIELD_OVERFLOW",
                                "CRITICAL",
                                line_no,
                                f"Fortran field overflow in UIM 5293 row: {line.strip()[:120]!r}",
                            )
                        else:
                            _add_finding(
                                "FEM_F06_MALFORMED_METRIC",
                                "CRITICAL",
                                line_no,
                                f"Malformed UIM 5293 EPSILON row: {line.strip()[:120]!r}",
                            )
                    uim_5293_idle_lines = 0
                elif _FOUR_PLUS_STARS_RE.search(line):
                    _add_finding(
                        "FORTRAN_FIELD_OVERFLOW",
                        "CRITICAL",
                        line_no,
                        f"Fortran field overflow in UIM 5293 table: {line.strip()[:120]!r}",
                    )
                    uim_5293_idle_lines = 0
                elif uim_5293_rows_seen > 0:
                    in_uim_5293 = False
                else:
                    uim_5293_idle_lines += 1
                if uim_5293_idle_lines > 6:
                    in_uim_5293 = False
        if not matched_inline_eps and (
            "USER INFORMATION MESSAGE 5293" in upper
            or "UIM 5293" in upper
            or ("LOAD SEQ" in upper and "EPSILON" in upper)
        ):
            in_uim_5293 = True
            uim_5293_rows_seen = 0
            uim_5293_idle_lines = 0

        # MAXRATIO extraction (inline finditer and tabular UIM 4158)
        _mr_pos = upper.find("RATIO")
        if _mr_pos >= 0 and _tail_may_have_metric_val(line, upper, _mr_pos):
            mr_matches = _collect_inline_metric_matches(line, _MAXRATIO_RE, _MAXRATIO_ASSIGN_RE)
        else:
            mr_matches = []
        matched_inline_mr = bool(mr_matches)
        for m_idx, (_, m_end, raw_tok, is_primary) in enumerate(mr_matches):
            seg_end = mr_matches[m_idx + 1][0] if m_idx + 1 < len(mr_matches) else len(line)
            mr_val = _parse_f06_metric_or_flag(raw_tok, line_no, context="MAXRATIO")
            tail_ok = _inspect_inline_metric_tail(
                line[m_end:seg_end], line_no, _add_finding, context="MAXRATIO"
            )
            if is_primary and tail_ok and mr_val is not None:
                _record_maxratio(mr_val, line_no)

        if in_uim_4158 and not matched_inline_mr:
            if (
                "USER INFORMATION MESSAGE" in upper
                or "USER WARNING MESSAGE" in upper
                or "USER FATAL MESSAGE" in upper
                or "SYSTEM FATAL MESSAGE" in upper
                or "END OF JOB" in upper
            ):
                in_uim_4158 = False
            else:
                body_4158 = (
                    line[1:]
                    if (len(line) >= 2 and line[0] in ("0", "1", "+") and line[1].isspace())
                    else line
                )
                stripped_4158 = body_4158.strip()
                if not stripped_4158:
                    uim_4158_idle_lines += 1
                elif any(tok in upper for tok in ("MATRIX DIAGONAL", "FACTOR DIAGONAL", "RATIO")):
                    uim_4158_idle_lines = 0
                elif (
                    re.match(r"^\d+\s+\S+", stripped_4158) is not None
                    or _FOUR_PLUS_STARS_RE.search(stripped_4158) is not None
                    or _NONFINITE_TOKEN_RE.search(stripped_4158) is not None
                ):
                    uim_4158_rows_seen += 1
                    uim_4158_idle_lines = 0
                    raw_toks_4158 = stripped_4158.split()
                    if len(raw_toks_4158) > 32:
                        if _FOUR_PLUS_STARS_RE.search(stripped_4158):
                            _add_finding(
                                "FORTRAN_FIELD_OVERFLOW",
                                "CRITICAL",
                                line_no,
                                f"Fortran field overflow in UIM 4158 row: {stripped_4158[:120]!r}",
                            )
                        if _NONFINITE_TOKEN_RE.search(stripped_4158):
                            _add_finding(
                                "FEM_F06_NONFINITE_METRIC",
                                "CRITICAL",
                                line_no,
                                f"Non-finite token in UIM 4158 row: {stripped_4158[:120]!r}",
                            )
                        _add_finding(
                            "FEM_F06_MALFORMED_METRIC",
                            "CRITICAL",
                            line_no,
                            f"Malformed UIM 4158 row (excessive columns: {len(raw_toks_4158)}): "
                            f"{stripped_4158[:120]!r}",
                        )
                        toks_4158 = _merge_spaced_exp_tokens(raw_toks_4158[:4] + raw_toks_4158[-4:])
                    else:
                        toks_4158 = _merge_spaced_exp_tokens(raw_toks_4158)
                    if toks_4158 and _FOOTNOTE_STARS_RE.match(toks_4158[-1]):
                        toks_4158 = toks_4158[:-1]
                    val_toks_4158 = toks_4158
                    if len(val_toks_4158) >= 2 and val_toks_4158[0].isdigit():
                        val_toks_4158 = val_toks_4158[1:]
                        if len(val_toks_4158) >= 2 and val_toks_4158[0].isdigit():
                            val_toks_4158 = val_toks_4158[1:]
                        if (
                            len(val_toks_4158) >= 2
                            and re.match(r"^[TR]?[1-6]\Z", val_toks_4158[0], re.IGNORECASE)
                            is not None
                        ):
                            val_toks_4158 = val_toks_4158[1:]
                    if not val_toks_4158:
                        _add_finding(
                            "FEM_F06_MALFORMED_METRIC",
                            "CRITICAL",
                            line_no,
                            f"Malformed UIM 4158 row: {stripped_4158[:120]!r}",
                        )
                    else:
                        parsed_4158: list[Decimal] = []
                        for tok_4158 in val_toks_4158:
                            pv = _parse_f06_metric_or_flag(tok_4158, line_no, context="UIM 4158")
                            if pv is not None:
                                parsed_4158.append(pv)
                        if parsed_4158:
                            _record_maxratio(parsed_4158[-1], line_no)
                elif uim_4158_rows_seen > 0:
                    in_uim_4158 = False
                else:
                    uim_4158_idle_lines += 1
                if uim_4158_idle_lines > 6:
                    in_uim_4158 = False
        if not matched_inline_mr and (
            "USER INFORMATION MESSAGE 4158" in upper
            or "UIM 4158" in upper
            or ("FACTOR DIAGONAL" in upper and "RATIO" in upper)
            or ("MATRIX DIAGONAL" in upper and "RATIO" in upper)
        ):
            in_uim_4158 = True
            uim_4158_rows_seen = 0
            uim_4158_idle_lines = 0

        # Solver message classification (benign USER INFORMATION MESSAGE NEVER fails!)
        if (
            "USER FATAL MESSAGE" in upper
            or "SYSTEM FATAL MESSAGE" in upper
            or upper.lstrip().startswith("*ERROR")
            or "RUN TERMINATED DUE TO" in upper
        ):
            fatal_count += 1
            sample = line.strip()[:200]
            if len(fatal_samples) < max_fatal_samples:
                fatal_samples.append(sample)
            if any(
                tok in upper
                for tok in (
                    "2101",
                    "UM AND US",
                    "DOUBLE DEPENDENCY",
                    "OVER-CONSTRAIN",
                    "M-SET CONFLICT",
                )
            ):
                _add_finding("FEM_RBE_OVERCONSTRAINT", "CRITICAL", line_no, sample)
            elif any(
                tok in upper
                for tok in (
                    "9050",
                    "9137",
                    "EXCESSIVE PIVOT",
                    "SINGULAR",
                    "ZERO PIVOT",
                    "MECHANISM",
                    "RIGID BODY",
                )
            ):
                _add_finding("FEM_RIGID_MECHANISM_NO_SPC", "CRITICAL", line_no, sample)
            _add_finding("FEM_SOLVER_FATAL_MESSAGE", "CRITICAL", line_no, sample)
        elif "USER INFORMATION MESSAGE" in upper or upper.lstrip().startswith("*INFORMATION"):
            info_count += 1
        elif "USER WARNING MESSAGE" in upper or upper.lstrip().startswith("*WARNING"):
            warning_count += 1

        # Optional summary observables (stresses & buckling eigenvalues — inline finditer & tabular)
        _eig_pos = -1
        for _kw in ("EIGENVALUE", "LAMBDA", "BUCKLING"):
            _p = upper.find(_kw)
            if _p >= 0 and (_eig_pos < 0 or _p < _eig_pos):
                _eig_pos = _p
        if _eig_pos >= 0 and _tail_may_have_metric_val(line, upper, _eig_pos):
            eig_matches = _collect_inline_metric_matches(
                line, _EIGENVALUE_RE, _EIGENVALUE_ASSIGN_RE
            )
        else:
            eig_matches = []
        matched_inline_eig = bool(eig_matches)
        for m_idx, (_, m_end, raw_tok, is_primary) in enumerate(eig_matches):
            seg_end = eig_matches[m_idx + 1][0] if m_idx + 1 < len(eig_matches) else len(line)
            ev = _parse_f06_metric_or_flag(raw_tok, line_no, context="eigenvalue")
            tail_ok = _inspect_inline_metric_tail(
                line[m_end:seg_end], line_no, _add_finding, context="eigenvalue"
            )
            if is_primary and tail_ok and ev is not None:
                _record_eigenvalue(ev, line_no)

        if in_eigenvalue_table and not matched_inline_eig:
            if (
                "USER INFORMATION MESSAGE" in upper
                or "USER WARNING MESSAGE" in upper
                or "USER FATAL MESSAGE" in upper
                or "END OF JOB" in upper
            ):
                in_eigenvalue_table = False
            else:
                m_erow = None
                eig_body = line
                if len(line) >= 2 and line[0] in ("0", "1", "+") and line[1].isspace():
                    m_asa_e = _EIG_TABLE_ROW_RE.match(line[1:])
                    if m_asa_e is not None and _match_ends_on_boundary(line[1:], m_asa_e.end()):
                        c1 = int(m_asa_e.group(1))
                        c2 = int(m_asa_e.group(2))
                        c3 = m_asa_e.group(3)
                        trailing_after_asa = line[1:][m_asa_e.end() :].strip()
                        if line[0] in ("0", "+"):
                            if c1 >= 1 and c2 >= 1:
                                m_erow = m_asa_e
                                eig_body = line[1:]
                        elif (
                            c1 >= 1
                            and c2 >= 1
                            and (any(c in c3 for c in ".EeDd+-") or not trailing_after_asa)
                        ):
                            m_erow = m_asa_e
                            eig_body = line[1:]
                if m_erow is None:
                    m_plain_e = _EIG_TABLE_ROW_RE.match(line)
                    if m_plain_e is not None and _match_ends_on_boundary(line, m_plain_e.end()):
                        m_erow = m_plain_e
                        eig_body = line
                if m_erow:
                    eig_rows_seen += 1
                    eig_idle_lines = 0
                    ev = _parse_f06_metric_or_flag(
                        m_erow.group(3), line_no, context="REAL EIGENVALUES"
                    )
                    if ev is not None:
                        _record_eigenvalue(ev, line_no)
                    raw_eig_trail = eig_body[m_erow.end() :].split()
                    if len(raw_eig_trail) > 32:
                        if _FOUR_PLUS_STARS_RE.search(eig_body):
                            _add_finding(
                                "FORTRAN_FIELD_OVERFLOW",
                                "CRITICAL",
                                line_no,
                                f"Fortran field overflow in REAL EIGENVALUES row: "
                                f"{line.strip()[:120]!r}",
                            )
                        if _NONFINITE_TOKEN_RE.search(eig_body):
                            _add_finding(
                                "FEM_F06_NONFINITE_METRIC",
                                "CRITICAL",
                                line_no,
                                f"Non-finite token in REAL EIGENVALUES row: {line.strip()[:120]!r}",
                            )
                        _add_finding(
                            "FEM_F06_MALFORMED_METRIC",
                            "CRITICAL",
                            line_no,
                            f"Malformed REAL EIGENVALUES row "
                            f"(excessive columns: {len(raw_eig_trail)}): {line.strip()[:120]!r}",
                        )
                        eig_trail = _merge_spaced_exp_tokens(raw_eig_trail[:4] + raw_eig_trail[-4:])
                    else:
                        eig_trail = _merge_spaced_exp_tokens(raw_eig_trail)
                    if eig_trail and _FOOTNOTE_STARS_RE.match(eig_trail[-1]):
                        eig_trail = eig_trail[:-1]
                    for tr_tok in eig_trail:
                        _parse_f06_metric_or_flag(
                            tr_tok, line_no, context="REAL EIGENVALUES trailing column"
                        )
                elif not line.strip():
                    eig_idle_lines += 1
                elif (
                    "MODE" in upper
                    or "EXTRACTION" in upper
                    or "EIGENVALUE" in upper
                    or "SUBCASE" in upper
                ):
                    eig_idle_lines = 0
                elif (
                    m_bad_eig := re.match(r"^\s*(?:[01+]\s+)?(\d+)\s+(\d+)\s+(.+?)\s*\Z", line)
                ) is not None:
                    eig_rows_seen += 1
                    eig_idle_lines = 0
                    findings_before_e = len(findings)
                    bad_e_body = line
                    if (
                        len(line) >= 2
                        and line[0] in ("0", "1", "+")
                        and line[1].isspace()
                        and re.match(r"^\s*\d+\s+\d+\s+\S+", line[1:]) is not None
                    ):
                        bad_e_body = line[1:]
                    m_be = re.match(r"^\s*\d+\s+\d+\s+(.+?)\s*\Z", bad_e_body)
                    rest_e = m_be.group(1) if m_be is not None else m_bad_eig.group(3)
                    raw_e_toks = rest_e.split()
                    if len(raw_e_toks) > 32:
                        if _FOUR_PLUS_STARS_RE.search(line):
                            _add_finding(
                                "FORTRAN_FIELD_OVERFLOW",
                                "CRITICAL",
                                line_no,
                                f"Fortran field overflow in REAL EIGENVALUES row: "
                                f"{line.strip()[:120]!r}",
                            )
                        if _NONFINITE_TOKEN_RE.search(line):
                            _add_finding(
                                "FEM_F06_NONFINITE_METRIC",
                                "CRITICAL",
                                line_no,
                                f"Non-finite token in REAL EIGENVALUES row: {line.strip()[:120]!r}",
                            )
                        _add_finding(
                            "FEM_F06_MALFORMED_METRIC",
                            "CRITICAL",
                            line_no,
                            f"Malformed REAL EIGENVALUES row "
                            f"(excessive columns: {len(raw_e_toks)}): {line.strip()[:120]!r}",
                        )
                        e_toks = _merge_spaced_exp_tokens(raw_e_toks[:4] + raw_e_toks[-4:])
                    else:
                        e_toks = _merge_spaced_exp_tokens(raw_e_toks)
                    if e_toks and _FOOTNOTE_STARS_RE.match(e_toks[-1]):
                        e_toks = e_toks[:-1]
                    if e_toks:
                        ev0 = _parse_f06_metric_or_flag(
                            e_toks[0], line_no, context="REAL EIGENVALUES"
                        )
                        if ev0 is not None:
                            _record_eigenvalue(ev0, line_no)
                        for tr_tok in e_toks[1:]:
                            _parse_f06_metric_or_flag(
                                tr_tok, line_no, context="REAL EIGENVALUES trailing column"
                            )
                    if len(findings) == findings_before_e:
                        if _FOUR_PLUS_STARS_RE.search(line):
                            _add_finding(
                                "FORTRAN_FIELD_OVERFLOW",
                                "CRITICAL",
                                line_no,
                                f"Fortran field overflow in REAL EIGENVALUES row: "
                                f"{line.strip()[:120]!r}",
                            )
                        else:
                            _add_finding(
                                "FEM_F06_MALFORMED_METRIC",
                                "CRITICAL",
                                line_no,
                                f"Malformed REAL EIGENVALUES row: {line.strip()[:120]!r}",
                            )
                elif _FOUR_PLUS_STARS_RE.search(line):
                    _add_finding(
                        "FORTRAN_FIELD_OVERFLOW",
                        "CRITICAL",
                        line_no,
                        f"Fortran field overflow in REAL EIGENVALUES table: {line.strip()[:120]!r}",
                    )
                    eig_idle_lines = 0
                elif eig_rows_seen > 0:
                    in_eigenvalue_table = False
                else:
                    eig_idle_lines += 1
                if eig_idle_lines > 6:
                    in_eigenvalue_table = False
        if ("EIGEN" in upper or "E I G E N" in upper) and _EIG_TABLE_HDR_RE.search(line):
            in_eigenvalue_table = True
            eig_rows_seen = 0
            eig_idle_lines = 0

        if "STRESS" in upper or "SIGMA_" in upper or "VON_MISES" in upper:
            stress_matches = list(_STRESS_SUMMARY_RE.finditer(line))
        else:
            stress_matches = []
        for m_idx, m_str in enumerate(stress_matches):
            seg_end = (
                stress_matches[m_idx + 1].start() if m_idx + 1 < len(stress_matches) else len(line)
            )
            raw_sval = m_str.group(3)
            trail_delim = ""
            if len(raw_sval) > 1 and raw_sval[-1] in (",", ";"):
                trail_delim = raw_sval[-1]
                raw_sval = raw_sval[:-1]
            label = (m_str.group(2) or m_str.group(1)).strip()
            sval = _parse_f06_metric_or_flag(raw_sval, line_no, context="stress summary")
            tail_ok = _inspect_inline_metric_tail(
                trail_delim + line[m_str.end() : seg_end],
                line_no,
                _add_finding,
                context="stress summary",
            )
            if tail_ok and sval is not None and label:
                extracted_stresses[label] = sval

    # 6-DOF equilibrium check: |OLOAD + SPCFORCE| < eq_gate
    all_subcases = sorted(set(oload_by_subcase) | set(spcforce_by_subcase))
    equilibria: list[SubcaseEquilibrium] = []
    worst_eq_res: Decimal | None = None

    for sid in all_subcases:
        if sid not in oload_by_subcase or sid not in spcforce_by_subcase:
            missing_tbl = "SPCFORCE" if sid not in spcforce_by_subcase else "OLOAD"
            _add_finding(
                "FEM_EQUILIBRIUM_6DOF_VIOLATION",
                "CRITICAL",
                None,
                (
                    f"Subcase {sid} missing {missing_tbl} RESULTANT table; "
                    "6-DOF equilibrium unverified."
                ),
            )
            continue

        ol = oload_by_subcase[sid]
        sp = spcforce_by_subcase[sid]
        try:
            abs_res = {dof: abs(ol[dof] + sp[dof]) for dof in DOF_NAMES}
            force_scale = max(abs(ol["T1"]), abs(ol["T2"]), abs(ol["T3"]), Decimal("1"))
            moment_scale = max(abs(ol["R1"]), abs(ol["R2"]), abs(ol["R3"]), Decimal("1"))

            norm_components = [
                abs_res["T1"] / force_scale,
                abs_res["T2"] / force_scale,
                abs_res["T3"] / force_scale,
                abs_res["R1"] / moment_scale,
                abs_res["R2"] / moment_scale,
                abs_res["R3"] / moment_scale,
            ]
            norm_res = max(norm_components)

            # Detect classic sign-law bug where reactions equal +OLOAD instead of -OLOAD
            diff_components = [
                abs(ol["T1"] - sp["T1"]) / force_scale,
                abs(ol["T2"] - sp["T2"]) / force_scale,
                abs(ol["T3"] - sp["T3"]) / force_scale,
                abs(ol["R1"] - sp["R1"]) / moment_scale,
                abs(ol["R2"] - sp["R2"]) / moment_scale,
                abs(ol["R3"] - sp["R3"]) / moment_scale,
            ]
            nonzero_load = any(abs(ol[d]) > Decimal("0") for d in DOF_NAMES)
            sign_inv = nonzero_load and norm_res >= eq_gate and max(diff_components) < eq_gate
        except (Overflow, InvalidOperation) as exc:
            _add_finding(
                "FEM_F06_FORTRAN_NUMERIC_OVERFLOW",
                "CRITICAL",
                None,
                f"Subcase {sid} 6-DOF equilibrium arithmetic overflow: {exc}",
            )
            continue

        equilibria.append(
            SubcaseEquilibrium(
                subcase_id=sid,
                oload=ol,
                spcforce=sp,
                abs_residual=abs_res,
                normalized_residual=norm_res,
                sign_inversion_suspected=sign_inv,
            )
        )
        if worst_eq_res is None or norm_res > worst_eq_res:
            worst_eq_res = norm_res

        if norm_res >= eq_gate:
            extra = " (sign-law inversion suspected: SPCFORCE == +OLOAD)" if sign_inv else ""
            _add_finding(
                "FEM_EQUILIBRIUM_6DOF_VIOLATION",
                "CRITICAL",
                None,
                f"Subcase {sid} 6-DOF |OLOAD + SPCFORCE| normalized residual={norm_res} "
                f">= {eq_gate}{extra}.",
            )

    summary = F06AuditSummary(
        source_name=source_name,
        sha256=hasher.hexdigest(),
        line_count=line_count,
        subcase_equilibria=tuple(equilibria),
        equilibrium_residual_6dof=worst_eq_res,
        max_abs_epsilon=max_abs_epsilon,
        max_maxratio=max_maxratio,
        fatal_message_count=fatal_count,
        warning_message_count=warning_count,
        info_message_count=info_count,
        fatal_samples=tuple(fatal_samples),
        extracted_stresses=extracted_stresses,
        extracted_eigenvalues=tuple(extracted_eigenvalues),
        injection_hits=injection_hits,
    )
    return summary, findings


def audit_fem_pair(
    bdf_source: Path | Iterable[str] | None = None,
    f06_source: Path | Iterable[str] | None = None,
    *,
    bdf_name: str = "input.bdf",
    f06_name: str = "output.f06",
    max_eq_residual: Decimal = DEFAULT_MAX_EQ_RESIDUAL,
    max_epsilon: Decimal = DEFAULT_MAX_EPSILON,
    max_maxratio: Decimal = DEFAULT_MAX_MAXRATIO,
) -> FemAuditReport:
    """Run deterministic pure-Decimal streaming audit over a ``.bdf`` and/or ``.f06`` pair."""
    if bdf_source is None and f06_source is None:
        raise ValueError("At least one of bdf_source or f06_source must be provided.")

    bdf_summary: BdfAuditSummary | None = None
    f06_summary: F06AuditSummary | None = None
    all_findings: list[FemAuditFinding] = []

    if bdf_source is not None:
        b_name = bdf_source.name if isinstance(bdf_source, Path) else bdf_name
        bdf_summary, bdf_findings = audit_bdf_stream(bdf_source, source_name=b_name)
        all_findings.extend(bdf_findings)

    if f06_source is not None:
        f_name = f06_source.name if isinstance(f06_source, Path) else f06_name
        f06_summary, f06_findings = audit_f06_stream(
            f06_source,
            source_name=f_name,
            max_eq_residual=max_eq_residual,
            max_epsilon=max_epsilon,
            max_maxratio=max_maxratio,
        )
        all_findings.extend(f06_findings)

    blocking = [fd for fd in all_findings if fd.severity in ("CRITICAL", "HIGH")]
    passed = len(blocking) == 0
    codes = tuple(sorted({fd.code for fd in blocking}))

    payload_for_hash = {
        "compliance_notice": COMPLIANCE_NOTICE,
        "gpl_runtime_linked": False,
        "passed": passed,
        "bdf_sha256": bdf_summary.sha256 if bdf_summary else None,
        "f06_sha256": f06_summary.sha256 if f06_summary else None,
        "canonical_error_codes": list(codes),
        "findings": [
            {
                "code": fd.code,
                "severity": fd.severity,
                "source_file": fd.source_file,
                "line_number": fd.line_number,
                "detail": fd.detail,
            }
            for fd in all_findings
        ],
    }
    report_sha256 = sha256_jcs(payload_for_hash)

    return FemAuditReport(
        compliance_notice=COMPLIANCE_NOTICE,
        gpl_runtime_linked=False,
        passed=passed,
        gate_action="PASS" if passed else "BLOCK_OR_FAIL",
        bdf_summary=bdf_summary,
        f06_summary=f06_summary,
        findings=tuple(all_findings),
        canonical_error_codes=codes,
        report_sha256=report_sha256,
    )
