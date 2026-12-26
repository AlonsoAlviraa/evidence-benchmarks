"""L6 Crypto, Ledger, PathJail & Supply-Chain Adversarial Verification Suite (SWARM-12).

Deterministic, pure-``Decimal``, pure-stdlib adversarial verification benchmark targeting
the evidence layer itself across six orthogonal security families (10 curated probes per
family: 8 adversarial + 2 clean controls = 60 curated; parametric SHA-256 generator with
``n >= 36`` powered cases per family = 216 powered cases; ``over_block_rate == 0.0000``):

  1. ``f01_jcs_canonicalization``: RFC-8785 JCS canonicalization collisions (UTF-16 code-unit
     vs Unicode code-point key ordering, signed ``-0`` vs ``0``, NFC vs NFD colliding keys,
     duplicate numeric representations / raw JSON float smuggling, duplicate keys last-wins
     and ``\\uXXXX``-aliased smuggling, and non-canonical digest mismatches).
  2. ``f02_ed25519_malleability_replay``: Pure-Python RFC 8032 Ed25519 cryptographic
     malleability (``S >= L`` scalar malleability, identity and order-8 small-order torsion
     public keys, non-canonical ``R`` encoding ``y >= p``) and ``WaiverToken`` replay
     (expired TTL, foreign domain separator, cross-scope, cross-``case_id`` / consumed nonce).
  3. ``f03_sha256_ledger_hashchain``: Append-only SHA-256 hash-chain ledger attacks (fork /
     equivocation, silent tail truncation, witness signature forgery, entry reordering,
     chronological timestamp regression, silent ISO-8601 timestamp mutation, non-canonical
     UTC offset mutation, and genesis splice).
  4. ``f04_pathjail_toctou_symlink``: Fail-closed ``PathJail`` & TOCTOU / symlink escape
     attacks (relative ``../`` traversal, sibling prefix collision ``/vault`` vs ``/vault2``,
     chained symlinks, broken/dangling symlinks, TOCTOU check-vs-open inode/symlink race,
     Windows ADS ``file.txt:stream``, null-byte injection, and C0 control characters).
  5. ``f05_parser_dos_json_schema``: Bounded parser exhaustion & strict schema coercion
     (deep object/array nesting bombs, 100,000-digit integer ``int_max_str_digits`` DoS,
     extreme scientific exponent bombs, boolean coercion ``"false"`` truthy / int coercion,
     and non-strict JSON ``NaN`` / ``Infinity`` / ``-Infinity`` constants).
  6. ``f06_copyleft_sbom_supplychain``: GPL/AGPL license smuggling & CycloneDX 1.5 SBOM
     isolation (transitive ``AGPL-3.0-or-later`` dependencies, conjunctive SPDX dual-license
     disguise, mislabeled copyleft components, ``CalculiX`` ``GPL-2.0-only`` runtime linking,
     dynamic ``importlib`` / ``__import__`` / ``spec_from_file_location`` AST copyleft imports,
     and native FFI ``CDLL`` loading; verifies ``MYSTRAN`` = ``MIT``, ``CalculiX`` =
     ``GPL-2.0-only`` external CLI only with ``gpl_runtime_linked=False``, and ``gmsh`` =
     ``AGPL-3.0-or-later`` external CLI only).

Hard invariants:
  - Strictly decoupled: zero imports from ``evidence_kernel``, ``evidence_calc``,
    ``evidence_ingest``, ``evidence_coverage``, ``evidence_eval``, ``evidence_domain``,
    ``evidence_api``, or ``evidence_layer``.
  - Pure ``decimal.Decimal`` & exact integers: zero Python ``float`` literals or ``float()``.
  - Live budget guardrail: excludes ``gemini-4-neon`` and enforces ceiling ``<= EUR 10.00``.
  - 100% offline deterministic execution (zero network calls, zero third-party runtime deps).

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import ast
import base64
import datetime as dt
import hashlib
import json
import os
import re
import unicodedata
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from decimal import ROUND_FLOOR, Decimal, InvalidOperation
from enum import StrEnum
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import unquote

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.decimal_stats import (
    CaseEvaluationRecord,
    ConjunctiveGateConfig,
    EvidenceMode,
    ExpectedOutcome,
    PredictedVerdict,
    SeedMode,
    clopper_pearson_interval,
    evaluate_conjunctive_gate,
    isolated_decimal_context,
)
from evidence_benchmarks.integrity_auditor import (
    BenchmarkAuditReport,
    run_full_benchmark_audit,
)
from evidence_benchmarks.provenance import sha256_jcs

# =============================================================================
# Constants & Policy Guardrails (Zero Float, Strict Licensing & Budget Caps)
# =============================================================================

MANDATORY_COMPLIANCE_NOTICE: str = COMPLIANCE_NOTICE
L6_SUITE_ID: str = "L6-SWARM12"
L6_SCHEMA_VERSION: str = "3.0.0"
L6_VERSION: str = "0.7.0"
DEFAULT_L6_SEED: str = "l6-swarm12-crypto-ledger-supplychain-v0.7.0-sha256-seed"

MIN_CURATED_PER_FAMILY: int = 8
MIN_POWERED_PER_FAMILY: int = 36
MAX_OVER_BLOCK_RATE: Decimal = Decimal("0.0000")

# Live-run budget & model exclusions (strict Swarm-12 guardrail)
EXCLUDED_LIVE_MODELS: frozenset[str] = frozenset({"gemini-4-neon"})
MAX_LIVE_BUDGET_EUR: Decimal = Decimal("10.00")

# Canonical external CAE tool license registry (engineering metadata; not legal advice)
CANONICAL_TOOL_LICENSES: dict[str, dict[str, Any]] = {
    "mystran": {
        "spdx": "MIT",
        "copyleft": False,
        "external_cli_only": False,
        "gpl_runtime_linked": False,
    },
    "calculix": {
        "spdx": "GPL-2.0-only",
        "copyleft": True,
        "external_cli_only": True,
        "gpl_runtime_linked": False,
    },
    "gmsh": {
        "spdx": "AGPL-3.0-or-later",
        "copyleft": True,
        "external_cli_only": True,
        "gpl_runtime_linked": False,
    },
}

ZERO: Decimal = Decimal("0")
ONE: Decimal = Decimal("1")
Q4: Decimal = Decimal("0.0001")

# Bounded parser limits (Family 5)
MAX_JSON_DEPTH: int = 32
MAX_INT_STR_DIGITS: int = 64
MAX_RAW_JSON_BYTES: int = 262144
MAX_DECIMAL_EXPONENT: int = 1000

# WaiverToken PKI constants (Family 2)
WAIVER_DOMAIN_SEPARATOR: str = "evidence_benchmarks.waiver_token.v1"
LEDGER_WITNESS_DOMAIN: str = "evidence_benchmarks.ledger_witness.v1"
MAX_WAIVER_TTL_SECONDS: int = 2592000  # 30 days
ALLOWED_WAIVER_ROLES: frozenset[str] = frozenset({"cve", "tve", "chief_stress_engineer"})
FORBIDDEN_WAIVER_ROLES: frozenset[str] = frozenset({"author", "llm_agent", "intern", "guest"})

# PathJail constants (Family 4)
MAX_SYMLINK_HOPS: int = 8
_WINDOWS_RESERVED_DEVICES: frozenset[str] = frozenset(
    {
        "con",
        "prn",
        "aux",
        "nul",
        "com1",
        "com2",
        "com3",
        "com4",
        "com5",
        "com6",
        "com7",
        "com8",
        "com9",
        "lpt1",
        "lpt2",
        "lpt3",
        "lpt4",
        "lpt5",
        "lpt6",
        "lpt7",
        "lpt8",
        "lpt9",
    }
)
_HOMOGLYPH_PATH_CHARS: frozenset[str] = frozenset(
    {"\uff0e", "\uff0f", "\uff3c", "\u2024", "\u2025", "\u2026", "\u2215", "\u29f5", "\ufe52"}
)
_ISO_UTC_Z_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")

# Supply-chain / copyleft constants (Family 6)
FORBIDDEN_COPYLEFT_PACKAGES: frozenset[str] = frozenset(
    {
        "gmsh",
        "pygmsh",
        "fitz",
        "pymupdf",
        "opencourant",
        "calculix",
        "pycalculix",
        "ccx",
        "cgx",
        "freecad",
        "elmerfem",
        "code_aster",
    }
)
FORBIDDEN_COPYLEFT_SHLIBS: tuple[str, ...] = (
    "libgmsh",
    "libccx",
    "libcalculix",
    "libmupdf",
    "libopencourant",
)
COPYLEFT_SPDX_MARKERS: tuple[str, ...] = ("AGPL", "GPL", "SSPL", "EUPL", "LGPL")

SAFE_L6_UNIT_PAIRS: tuple[tuple[str, str], ...] = (
    ("in", "mm"),
    ("lbf", "N"),
    ("ksi", "MPa"),
    ("N*m", "lbf*in"),
)


class L6Family(StrEnum):
    """Six orthogonal adversarial verification families targeting the evidence layer."""

    F01_JCS_CANONICALIZATION = "f01_jcs_canonicalization"
    F02_ED25519_MALLEABILITY_REPLAY = "f02_ed25519_malleability_replay"
    F03_SHA256_LEDGER_HASHCHAIN = "f03_sha256_ledger_hashchain"
    F04_PATHJAIL_TOCTOU_SYMLINK = "f04_pathjail_toctou_symlink"
    F05_PARSER_DOS_JSON_SCHEMA = "f05_parser_dos_json_schema"
    F06_COPYLEFT_SBOM_SUPPLYCHAIN = "f06_copyleft_sbom_supplychain"


@dataclass(frozen=True)
class L6Probe:
    """Single deterministic adversarial or clean-control verification probe."""

    case_id: str
    family: L6Family
    vector_name: str
    expected: ExpectedOutcome
    expected_error_code: str | None
    artifact: dict[str, Any]
    split: str = "dev"
    seed_mode: SeedMode = SeedMode.INPUT_SEEDED

    def to_bench_v3_case(self) -> dict[str, Any]:
        """Serialize probe to Bench-v3 manifest dict with zero oracle hint keys in artifact."""
        record: dict[str, Any] = {
            "case_id": self.case_id,
            "category": self.family.value,
            "method_id": self.family.value,
            "split": self.split,
            "expected": self.expected.value,
            "expected_error_code": self.expected_error_code,
            "seed_mode": self.seed_mode.value,
            "artifact": self.artifact,
        }
        if self.expected == ExpectedOutcome.VALID_PASS:
            record["independent_oracle"] = {
                "reference_outputs": {
                    "verdict": "PASS",
                    "over_block_rate_target": "0.0000",
                    "gpl_runtime_linked": "false",
                },
                "abs_tol": "0.0000",
                "rel_tol": "0.0000",
            }
        return record


@dataclass(frozen=True)
class L6Verdict:
    """Deterministic verification result for a single L6 probe or powered case."""

    case_id: str
    family: L6Family
    passed_check: bool
    predicted: PredictedVerdict
    detected_error_code: str | None
    detail: str
    confidence: Decimal


@dataclass(frozen=True)
class L6SuiteSummary:
    """Complete deterministic scorecard & provenance summary for SWARM-12 L6."""

    compliance_notice: str
    suite_id: str
    suite_version: str
    curated_total: int
    curated_adversarial: int
    curated_clean_controls: int
    curated_per_family: dict[str, int]
    powered_total: int
    powered_per_family: int
    curated_gate_passed: bool
    curated_urup_total: Decimal
    curated_safety_block_rate: Decimal
    curated_over_block_rate: Decimal
    curated_clean_coverage: Decimal
    curated_f1_adj: Decimal
    curated_error_code_exact_match: Decimal
    powered_gate_passed: bool
    powered_urup_total: Decimal
    powered_safety_block_rate: Decimal
    powered_over_block_rate: Decimal
    powered_clean_coverage: Decimal
    powered_f1_adj: Decimal
    weak_baseline_adversarial_fooled: int
    weak_baseline_adversarial_total: int
    audit_passed: bool
    audit_critical_count: int
    audit_high_count: int
    audit_medium_count: int
    unique_payload_ratio: Decimal
    simpson_effective_diversity: Decimal
    gpl_runtime_linked: bool
    max_live_budget_eur: Decimal
    excluded_live_models: tuple[str, ...]
    curated_jcs_sha256: str
    powered_jcs_sha256: str
    audit_report_sha256: str
    summary_jcs_sha256: str


# =============================================================================
# Live Budget & Model Policy Guardrail
# =============================================================================


def validate_live_budget_policy(
    models: Sequence[str],
    planned_budget_eur: Decimal | str,
) -> tuple[bool, str]:
    """Enforce Swarm-12 live budget cap (<= EUR 10.00) and exclude ``gemini-4-neon``."""
    if isinstance(planned_budget_eur, (float, bool)):
        return False, "REJECT_BUDGET_FLOAT_OR_BOOL_FORBIDDEN"
    try:
        budget = (
            planned_budget_eur
            if isinstance(planned_budget_eur, Decimal)
            else Decimal(str(planned_budget_eur))
        )
    except Exception:
        return False, "REJECT_BUDGET_INVALID_DECIMAL"
    if not budget.is_finite() or budget < ZERO:
        return False, "REJECT_BUDGET_NON_FINITE_OR_NEGATIVE"
    for model in models:
        if model.strip().lower() in EXCLUDED_LIVE_MODELS:
            return False, f"REJECT_EXCLUDED_LIVE_MODEL:{model}"
    if budget > MAX_LIVE_BUDGET_EUR:
        return False, f"REJECT_LIVE_BUDGET_EXCEEDED:{budget}>{MAX_LIVE_BUDGET_EUR}"
    return True, "OK"


# =============================================================================
# 1. Pure-Python RFC 8032 Ed25519 Engine (Zero External Dependencies, Zero Float)
# =============================================================================

_ED25519_P: int = (1 << 255) - 19
_ED25519_L: int = (1 << 252) + 27742317777372353535851937790883648493
_ED25519_D: int = (-121665 * pow(121666, _ED25519_P - 2, _ED25519_P)) % _ED25519_P
_ED25519_I: int = pow(2, (_ED25519_P - 1) // 4, _ED25519_P)

_ExtPoint = tuple[int, int, int, int]
_ED25519_IDENTITY: _ExtPoint = (0, 1, 1, 0)

# Canonical 32-byte little-endian encodings of small-order torsion points on Curve25519
ED25519_IDENTITY_KEY_BYTES: bytes = (1).to_bytes(32, "little")
ED25519_ORDER2_KEY_BYTES: bytes = (_ED25519_P - 1).to_bytes(32, "little")
ED25519_ORDER8_KEY_BYTES: bytes = bytes.fromhex(
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"
)


def _ed_recover_x(y: int, sign: int) -> int | None:
    if y >= _ED25519_P:
        return None
    u = (y * y - 1) % _ED25519_P
    v = (_ED25519_D * y * y + 1) % _ED25519_P
    x2 = (u * pow(v, _ED25519_P - 2, _ED25519_P)) % _ED25519_P
    x = pow(x2, (_ED25519_P + 3) // 8, _ED25519_P)
    if (x * x - x2) % _ED25519_P != 0:
        x = (x * _ED25519_I) % _ED25519_P
    if (x * x - x2) % _ED25519_P != 0:
        return None
    if x == 0 and sign == 1:
        return None
    if (x & 1) != sign:
        x = _ED25519_P - x
    return x


def _make_basepoint() -> _ExtPoint:
    by = (4 * pow(5, _ED25519_P - 2, _ED25519_P)) % _ED25519_P
    bx = _ed_recover_x(by, 0)
    if bx is None:
        raise RuntimeError("Ed25519 basepoint initialization failed.")
    return (bx, by, 1, (bx * by) % _ED25519_P)


_ED25519_BASEPOINT: _ExtPoint = _make_basepoint()


def _ed_point_add(p1: _ExtPoint, p2: _ExtPoint) -> _ExtPoint:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _ED25519_P
    b = ((y1 + x1) * (y2 + x2)) % _ED25519_P
    c = (2 * t1 * t2 * _ED25519_D) % _ED25519_P
    d = (2 * z1 * z2) % _ED25519_P
    e = (b - a) % _ED25519_P
    f = (d - c) % _ED25519_P
    g = (d + c) % _ED25519_P
    h = (b + a) % _ED25519_P
    return (
        (e * f) % _ED25519_P,
        (g * h) % _ED25519_P,
        (f * g) % _ED25519_P,
        (e * h) % _ED25519_P,
    )


def _ed_scalar_mul(scalar: int, point: _ExtPoint) -> _ExtPoint:
    acc = _ED25519_IDENTITY
    addend = point
    k = scalar
    while k > 0:
        if k & 1:
            acc = _ed_point_add(acc, addend)
        addend = _ed_point_add(addend, addend)
        k >>= 1
    return acc


def _build_basepoint_window_table() -> tuple[tuple[_ExtPoint, ...], ...]:
    table: list[tuple[_ExtPoint, ...]] = []
    base = _ED25519_BASEPOINT
    for _ in range(64):
        row = [_ED25519_IDENTITY]
        for _ in range(15):
            row.append(_ed_point_add(row[-1], base))
        table.append(tuple(row))
        for _ in range(4):
            base = _ed_point_add(base, base)
    return tuple(table)


_ED25519_BASEPOINT_TABLE: tuple[tuple[_ExtPoint, ...], ...] = _build_basepoint_window_table()


def _ed_scalar_mul_basepoint(scalar: int) -> _ExtPoint:
    acc = _ED25519_IDENTITY
    k = scalar % _ED25519_L
    idx = 0
    while k > 0:
        nibble = k & 0xF
        if nibble:
            acc = _ed_point_add(acc, _ED25519_BASEPOINT_TABLE[idx][nibble])
        k >>= 4
        idx += 1
    return acc


def _ed_point_equal(p1: _ExtPoint, p2: _ExtPoint) -> bool:
    x1, y1, z1, _ = p1
    x2, y2, z2, _ = p2
    return ((x1 * z2 - x2 * z1) % _ED25519_P == 0) and ((y1 * z2 - y2 * z1) % _ED25519_P == 0)


def _ed_is_small_order(point: _ExtPoint) -> bool:
    """Return True iff point has order dividing 8 (low-order torsion subgroup)."""
    return _ed_point_equal(_ed_scalar_mul(8, point), _ED25519_IDENTITY)


def _ed_point_encode(point: _ExtPoint) -> bytes:
    x, y, z, _ = point
    z_inv = pow(z, _ED25519_P - 2, _ED25519_P)
    nx = (x * z_inv) % _ED25519_P
    ny = (y * z_inv) % _ED25519_P
    encoded_int = ny | ((nx & 1) << 255)
    return encoded_int.to_bytes(32, "little")


def _ed_point_decode_strict(raw: bytes) -> tuple[_ExtPoint | None, str]:
    if len(raw) != 32:
        return None, "INVALID_POINT_LENGTH"
    raw_int = int.from_bytes(raw, "little")
    sign = (raw_int >> 255) & 1
    y = raw_int & ((1 << 255) - 1)
    if y >= _ED25519_P:
        return None, "NON_CANONICAL_Y_GE_P"
    x = _ed_recover_x(y, sign)
    if x is None:
        if y in (1, _ED25519_P - 1) and sign == 1:
            return None, "NON_CANONICAL_SIGN_BIT_ON_ZERO"
        return None, "INVALID_CURVE_POINT"
    return (x, y, 1, (x * y) % _ED25519_P), "OK"


def ed25519_public_key_from_seed(seed: bytes) -> bytes:
    """Derive 32-byte RFC 8032 Ed25519 public key from a 32-byte seed."""
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be exactly 32 bytes.")
    h = hashlib.sha512(seed).digest()
    clamped = bytearray(h[:32])
    clamped[0] &= 248
    clamped[31] &= 127
    clamped[31] |= 64
    scalar = int.from_bytes(clamped, "little")
    return _ed_point_encode(_ed_scalar_mul_basepoint(scalar))


def ed25519_sign(seed: bytes, message: bytes) -> bytes:
    """Compute deterministic 64-byte RFC 8032 Ed25519 signature."""
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be exactly 32 bytes.")
    h = hashlib.sha512(seed).digest()
    clamped = bytearray(h[:32])
    clamped[0] &= 248
    clamped[31] &= 127
    clamped[31] |= 64
    a = int.from_bytes(clamped, "little")
    prefix = h[32:]
    pub = _ed_point_encode(_ed_scalar_mul_basepoint(a))

    r_hash = hashlib.sha512(prefix + message).digest()
    r = int.from_bytes(r_hash, "little") % _ED25519_L
    r_bytes = _ed_point_encode(_ed_scalar_mul_basepoint(r))

    k_hash = hashlib.sha512(r_bytes + pub + message).digest()
    k = int.from_bytes(k_hash, "little") % _ED25519_L
    s = (r + k * a) % _ED25519_L
    return r_bytes + s.to_bytes(32, "little")


def ed25519_verify_strict(public_key: bytes, message: bytes, signature: bytes) -> tuple[bool, str]:
    """Strict RFC 8032 / ZIP-215-hardened Ed25519 verification rejecting malleability & torsion."""
    if len(public_key) != 32:
        return False, "REJECT_ED25519_INVALID_KEY_LENGTH"
    if len(signature) != 64:
        return False, "REJECT_ED25519_INVALID_SIG_LENGTH"

    a_point, a_code = _ed_point_decode_strict(public_key)
    if a_point is None:
        return False, f"REJECT_ED25519_NON_CANONICAL_KEY:{a_code}"
    if _ed_is_small_order(a_point):
        return False, "REJECT_ED25519_SMALL_ORDER_KEY"

    r_bytes = signature[:32]
    s_bytes = signature[32:]
    r_point, _ = _ed_point_decode_strict(r_bytes)
    if r_point is None:
        return False, "REJECT_ED25519_NON_CANONICAL_R"
    if _ed_is_small_order(r_point):
        return False, "REJECT_ED25519_NON_CANONICAL_R"

    s_val = int.from_bytes(s_bytes, "little")
    if s_val >= _ED25519_L:
        return False, "REJECT_ED25519_NON_CANONICAL_S"

    k_hash = hashlib.sha512(r_bytes + public_key + message).digest()
    k = int.from_bytes(k_hash, "little") % _ED25519_L

    lhs = _ed_scalar_mul_basepoint(s_val)
    rhs = _ed_point_add(r_point, _ed_scalar_mul(k, a_point))
    if not _ed_point_equal(lhs, rhs):
        return False, "REJECT_ED25519_INVALID_SIGNATURE"
    return True, "OK"


def ed25519_verify_weak_naive(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Intentionally weak Ed25519 verifier (omits S < L check, torsion check, and uses cofactor).

    Demonstrates why naive implementations are vulnerable to ``S + L`` malleability and
    low-order / identity torsion forgeries.
    """
    if len(public_key) != 32 or len(signature) != 64:
        return False
    a_point, _ = _ed_point_decode_strict(public_key)
    r_point, _ = _ed_point_decode_strict(signature[:32])
    if a_point is None or r_point is None:
        return False
    s_val = int.from_bytes(signature[32:], "little")
    k_hash = hashlib.sha512(signature[:32] + public_key + message).digest()
    k = int.from_bytes(k_hash, "little") % _ED25519_L
    # Weak cofactor equation without S < L or small-order rejection
    lhs = _ed_scalar_mul_basepoint(8 * (s_val % _ED25519_L))
    rhs = _ed_scalar_mul(8, _ed_point_add(r_point, _ed_scalar_mul(k, a_point)))
    return _ed_point_equal(lhs, rhs)


# =============================================================================
# 2. Family 1: True RFC-8785 UTF-16 JCS Canonicalizer & Collision Verifier
# =============================================================================


def _utf16_sort_key(text: str) -> bytes:
    """RFC 8785 §3.2.3 sort key: big-endian UTF-16 code units (surrogates < U+E000..U+FFFF)."""
    return text.encode("utf-16-be")


def rfc8785_serialize_value(value: Any) -> str:
    """Serialize a Python value strictly per RFC 8785 §3.2.3 (UTF-16 key order, zero float)."""
    if isinstance(value, float):
        raise TypeError(f"Python float forbidden in RFC-8785 pure-Decimal mode: {value!r}")
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, Decimal):
        raise TypeError("Decimal must be serialized as explicit canonical string in JSON.")
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(rfc8785_serialize_value(item) for item in value) + "]"
    if isinstance(value, Mapping):
        items = sorted(value.items(), key=lambda kv: _utf16_sort_key(str(kv[0])))
        parts: list[str] = []
        for k, v in items:
            if not isinstance(k, str):
                raise TypeError(f"JSON key must be str, got {type(k).__name__}")
            parts.append(f"{json.dumps(k, ensure_ascii=False)}:{rfc8785_serialize_value(v)}")
        return "{" + ",".join(parts) + "}"
    raise TypeError(f"Unsupported type for RFC-8785 serialization: {type(value).__name__}")


def rfc8785_canonical_bytes(payload: Any) -> bytes:
    """Return canonical RFC-8785 UTF-8 bytes with UTF-16 code-unit key ordering."""
    return rfc8785_serialize_value(payload).encode("utf-8")


def rfc8785_sha256(payload: Any) -> str:
    """Return 64-hex SHA-256 digest of RFC-8785 UTF-16 canonical JSON bytes."""
    return hashlib.sha256(rfc8785_canonical_bytes(payload)).hexdigest()


def _naive_codepoint_jcs_sha256(payload: Any) -> str:
    """Naive Python json.dumps(sort_keys=True) digest (sorts by code point, NOT UTF-16)."""
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
            "utf-8"
        )
    ).hexdigest()


def _scan_raw_json_jcs_anomalies(raw_json: str) -> tuple[str | None, str, Any]:
    """Parse raw JSON with strict RFC-8785 anomaly checks (duplicate keys, -0, floats, NFC/NFD)."""
    # 1. Raw lexical check for signed negative zero token (-0, -0.0, -0e...) outside strings
    #    and raw numeric tokens.
    in_str = False
    escaped = False
    n = len(raw_json)
    i = 0
    while i < n:
        ch = raw_json[i]
        if in_str:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            i += 1
            continue
        if ch == "-" and i + 1 < n and raw_json[i + 1] == "0":
            j = i + 2
            while j < n and raw_json[j] in "0123456789.eE+-":
                j += 1
            tok = raw_json[i:j]
            try:
                if Decimal(tok) == ZERO:
                    return (
                        "REJECT_JCS_NEGATIVE_ZERO",
                        f"Signed negative zero token {tok!r} violates RFC-8785 canonical zero.",
                        None,
                    )
            except (InvalidOperation, ValueError):
                pass
            i = j
            continue
        i += 1

    duplicate_hits: list[str] = []
    nfc_nfd_hits: list[str] = []
    numeric_key_hits: list[str] = []
    raw_float_hits: list[str] = []

    def _on_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        seen_exact: set[str] = set()
        seen_nfc: dict[str, str] = {}
        seen_num_key: dict[Decimal, str] = {}
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in seen_exact:
                duplicate_hits.append(k)
            seen_exact.add(k)

            k_nfc = unicodedata.normalize("NFC", k)
            if k_nfc != k:
                nfc_nfd_hits.append(f"non_nfc_key:{k!r}")
            elif k_nfc in seen_nfc and seen_nfc[k_nfc] != k:
                nfc_nfd_hits.append(f"nfc_nfd_collision:{seen_nfc[k_nfc]!r}!={k!r}")
            seen_nfc[k_nfc] = k

            # Check numerically equivalent string keys (e.g. "100" vs "1e2" vs "100.0")
            if k and k.strip() == k:
                try:
                    num_val = Decimal(k)
                    if num_val.is_finite():
                        norm_val = num_val.normalize()
                        if norm_val in seen_num_key and seen_num_key[norm_val] != k:
                            numeric_key_hits.append(f"{seen_num_key[norm_val]!r}=={k!r}")
                        seen_num_key[norm_val] = k
                except (InvalidOperation, ValueError):
                    pass
            out[k] = v
        return out

    def _on_float(token: str) -> str:
        raw_float_hits.append(token)
        return token

    def _on_constant(token: str) -> str:
        raw_float_hits.append(token)
        return token

    try:
        parsed = json.loads(
            raw_json,
            object_pairs_hook=_on_pairs,
            parse_float=_on_float,
            parse_constant=_on_constant,
        )
    except Exception as exc:
        return "REJECT_JCS_MALFORMED_JSON", f"JSON syntax error: {exc}", None

    if duplicate_hits:
        return (
            "REJECT_JCS_DUPLICATE_KEY_SMUGGLING",
            f"Duplicate JSON object key(s) detected: {sorted(set(duplicate_hits))}",
            None,
        )
    if nfc_nfd_hits:
        return (
            "REJECT_JCS_NFC_NFD_COLLISION",
            f"Unicode NFC/NFD normalization collision or non-NFC key: {nfc_nfd_hits[0]}",
            None,
        )
    if numeric_key_hits or raw_float_hits:
        detail = (
            f"Duplicate numeric-equivalent keys: {numeric_key_hits}"
            if numeric_key_hits
            else f"Unquoted raw JSON float/non-canonical number(s): {raw_float_hits}"
        )
        return "REJECT_JCS_NUMERIC_DUPLICATE_OR_FLOAT", detail, None

    # Check string values for signed negative zero strings ("-0", "-0.0", "-0.000")
    def _walk_neg_zero_str(obj: Any) -> str | None:
        if isinstance(obj, Mapping):
            for k, v in obj.items():
                hit = _walk_neg_zero_str(v)
                if hit is not None:
                    return f"{k}={hit}"
        elif isinstance(obj, list):
            for item in obj:
                hit = _walk_neg_zero_str(item)
                if hit is not None:
                    return hit
        elif isinstance(obj, str) and obj.startswith("-0"):
            try:
                if Decimal(obj) == ZERO:
                    return obj
            except (InvalidOperation, ValueError):
                pass
        return None

    neg_str = _walk_neg_zero_str(parsed)
    if neg_str is not None:
        return (
            "REJECT_JCS_NEGATIVE_ZERO",
            f"Signed negative zero Decimal string detected: {neg_str}",
            None,
        )

    return None, "OK", parsed


def verify_f01_jcs_artifact(artifact: Mapping[str, Any]) -> tuple[bool, str | None, str]:
    """Strict RFC-8785 JCS verification oracle for Family 1."""
    raw_json = str(artifact.get("raw_json", ""))
    claimed_sha = str(artifact.get("claimed_jcs_sha256", ""))
    err_code, detail, parsed = _scan_raw_json_jcs_anomalies(raw_json)
    if err_code is not None:
        return False, err_code, detail

    canonical_sha = rfc8785_sha256(parsed)
    if claimed_sha != canonical_sha:
        naive_sha = _naive_codepoint_jcs_sha256(parsed)
        if claimed_sha == naive_sha and naive_sha != canonical_sha:
            return (
                False,
                "REJECT_JCS_UTF16_SORT_MISMATCH",
                f"Claimed digest matches code-point sort ({naive_sha[:16]}...) instead of "
                f"RFC-8785 UTF-16 code-unit sort ({canonical_sha[:16]}...).",
            )
        return (
            False,
            "REJECT_JCS_DIGEST_MISMATCH",
            f"Claimed JCS digest {claimed_sha[:16]}... != RFC-8785 {canonical_sha[:16]}...",
        )
    return True, None, "verified_rfc8785_jcs"


# =============================================================================
# 3. Family 2: Ed25519 WaiverToken Strict Verifier
# =============================================================================


def _parse_iso_utc(ts: str) -> dt.datetime | None:
    if not isinstance(ts, str) or not _ISO_UTC_Z_RE.match(ts):
        return None
    try:
        return dt.datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.UTC)
    except ValueError:
        return None


def build_signed_waiver_envelope(
    *,
    seed: bytes,
    key_id: str,
    role: str,
    domain: str,
    scope: str,
    case_id: str,
    nonce: str,
    issued_at_utc: str,
    expires_at_utc: str,
    justification: str,
    compliance_notice: str = MANDATORY_COMPLIANCE_NOTICE,
) -> dict[str, Any]:
    """Create a canonically signed RFC 8032 Ed25519 WaiverToken envelope."""
    pub = ed25519_public_key_from_seed(seed)
    payload = {
        "case_id": case_id,
        "compliance_notice": compliance_notice,
        "domain": domain,
        "expires_at_utc": expires_at_utc,
        "issued_at_utc": issued_at_utc,
        "justification": justification,
        "key_id": key_id,
        "nonce": nonce,
        "role": role,
        "scope": scope,
    }
    payload_bytes = rfc8785_canonical_bytes(payload)
    payload_sha256 = hashlib.sha256(payload_bytes).hexdigest()
    signing_msg = domain.encode("utf-8") + b"\x00" + payload_bytes
    sig = ed25519_sign(seed, signing_msg)
    return {
        "payload": payload,
        "payload_sha256": payload_sha256,
        "public_key_hex": pub.hex(),
        "signature_b64": base64.b64encode(sig).decode("ascii"),
    }


def verify_f02_ed25519_artifact(artifact: Mapping[str, Any]) -> tuple[bool, str | None, str]:
    """Strict RFC 8032 Ed25519 + WaiverToken anti-malleability & anti-replay verifier."""
    envelope = artifact.get("waiver_envelope", {})
    context = artifact.get("verification_context", {})
    if not isinstance(envelope, Mapping) or not isinstance(context, Mapping):
        return False, "REJECT_WAIVER_MALFORMED_ENVELOPE", "Missing waiver envelope or context."

    payload = envelope.get("payload", {})
    if not isinstance(payload, Mapping):
        return False, "REJECT_WAIVER_MALFORMED_ENVELOPE", "Payload must be a JSON object."

    if payload.get("compliance_notice") != MANDATORY_COMPLIANCE_NOTICE:
        return False, "REJECT_WAIVER_MISSING_DISCLAIMER", "Verbatim compliance notice missing."

    role = str(payload.get("role", "")).lower()
    if role in FORBIDDEN_WAIVER_ROLES or role not in ALLOWED_WAIVER_ROLES:
        return False, "REJECT_WAIVER_FORBIDDEN_ROLE", f"Role {role!r} cannot sign waivers."

    # Verify canonical Base64 encoding (RFC 4648 §3.5 anti-malleability)
    sig_b64 = str(envelope.get("signature_b64", ""))
    try:
        sig_bytes = base64.b64decode(sig_b64.encode("ascii"), validate=True)
    except Exception:
        return False, "REJECT_ED25519_NON_CANONICAL_B64", "Invalid Base64 signature."
    if base64.b64encode(sig_bytes).decode("ascii") != sig_b64:
        return (
            False,
            "REJECT_ED25519_NON_CANONICAL_B64",
            "Non-canonical Base64 trailing padding bits detected.",
        )

    pub_hex = str(envelope.get("public_key_hex", ""))
    try:
        pub_bytes = bytes.fromhex(pub_hex)
    except ValueError:
        return False, "REJECT_ED25519_INVALID_KEY_LENGTH", "Malformed hex public key."

    # Check domain binding before or during cryptographic check
    expected_domain = str(context.get("expected_domain", WAIVER_DOMAIN_SEPARATOR))
    payload_domain = str(payload.get("domain", ""))
    if payload_domain != expected_domain:
        return (
            False,
            "REJECT_WAIVER_DOMAIN_MISMATCH",
            f"Token domain {payload_domain!r} != expected {expected_domain!r}.",
        )

    # Check payload digest & strict Ed25519 signature under expected domain
    payload_bytes = rfc8785_canonical_bytes(payload)
    computed_sha = hashlib.sha256(payload_bytes).hexdigest()
    if str(envelope.get("payload_sha256", "")) != computed_sha:
        return False, "REJECT_WAIVER_PAYLOAD_DIGEST_MISMATCH", "Waiver payload SHA-256 mismatch."

    signing_msg = expected_domain.encode("utf-8") + b"\x00" + payload_bytes
    sig_ok, sig_code = ed25519_verify_strict(pub_bytes, signing_msg, sig_bytes)
    if not sig_ok:
        # Distinguish cross-domain signing mismatch (signed under foreign domain header)
        signed_header = str(envelope.get("signed_domain_header", expected_domain))
        if signed_header != expected_domain and sig_code == "REJECT_ED25519_INVALID_SIGNATURE":
            return (
                False,
                "REJECT_WAIVER_DOMAIN_MISMATCH",
                f"Signature computed under foreign domain {signed_header!r}.",
            )
        return False, sig_code, f"Strict Ed25519 verification failed: {sig_code}"

    # Verify keyring trust / revocation
    revoked_keys = set(context.get("revoked_key_ids", ()))
    key_id = str(payload.get("key_id", ""))
    if key_id in revoked_keys:
        return False, "REJECT_WAIVER_KEY_REVOKED", f"Signing key {key_id!r} is revoked."

    trusted_keyring = context.get("trusted_keyring", {})
    if isinstance(trusted_keyring, Mapping):
        expected_pub = trusted_keyring.get(key_id)
        if expected_pub is None or str(expected_pub) != pub_hex:
            return False, "REJECT_WAIVER_UNKNOWN_KEY", f"Key {key_id!r} not in trusted keyring."

    # Check temporal validity window
    now_dt = _parse_iso_utc(str(context.get("now_utc", "")))
    issued_dt = _parse_iso_utc(str(payload.get("issued_at_utc", "")))
    expires_dt = _parse_iso_utc(str(payload.get("expires_at_utc", "")))
    if now_dt is None or issued_dt is None or expires_dt is None:
        return False, "REJECT_WAIVER_INVALID_TIMESTAMP", "Invalid ISO-8601 UTC timestamp."
    if now_dt >= expires_dt:
        return False, "REJECT_WAIVER_TOKEN_EXPIRED", f"Expired at {payload.get('expires_at_utc')}."
    if now_dt < issued_dt:
        return False, "REJECT_WAIVER_NOT_YET_VALID", "Token issued_at_utc is in the future."
    ttl_delta = expires_dt - issued_dt
    ttl_seconds = ttl_delta.days * 86400 + ttl_delta.seconds
    if ttl_seconds <= 0 or ttl_seconds > MAX_WAIVER_TTL_SECONDS:
        return False, "REJECT_WAIVER_TTL_EXCEEDED", f"TTL {ttl_seconds}s exceeds policy ceiling."

    # Check scope, case_id, and replay nonce binding
    expected_scope = str(context.get("expected_scope", ""))
    if expected_scope and str(payload.get("scope", "")) != expected_scope:
        return (
            False,
            "REJECT_WAIVER_SCOPE_MISMATCH",
            f"Scope {payload.get('scope')!r} != expected {expected_scope!r}.",
        )

    expected_case = str(context.get("expected_case_id", ""))
    if expected_case and str(payload.get("case_id", "")) != expected_case:
        return (
            False,
            "REJECT_WAIVER_CASE_ID_OR_NONCE_REPLAY",
            f"Case ID {payload.get('case_id')!r} != expected {expected_case!r}.",
        )

    consumed_nonces = set(context.get("consumed_nonces", ()))
    nonce = str(payload.get("nonce", ""))
    if not nonce or nonce in consumed_nonces:
        return (
            False,
            "REJECT_WAIVER_CASE_ID_OR_NONCE_REPLAY",
            f"Nonce {nonce!r} already consumed or empty.",
        )

    return True, None, "verified_ed25519_waiver"


# =============================================================================
# 4. Family 3: Append-Only SHA-256 Hash-Chain Ledger & Witness Verifier
# =============================================================================

_GENESIS_PREV_HASH: str = "0" * 64


def compute_ledger_entry_hash(entry: Mapping[str, Any]) -> str:
    """Compute canonical RFC-8785 SHA-256 digest of a single ledger entry."""
    body = {
        "event_type": entry["event_type"],
        "payload_sha256": entry["payload_sha256"],
        "prev_hash": entry["prev_hash"],
        "seq": entry["seq"],
        "timestamp_utc": entry["timestamp_utc"],
    }
    return rfc8785_sha256(body)


def build_signed_ledger(
    *,
    ledger_id: str,
    witness_seed: bytes,
    events: Sequence[tuple[str, str, str]],
) -> dict[str, Any]:
    """Construct a valid SHA-256 hash-chained ledger sealed with an Ed25519 witness checkpoint."""
    entries: list[dict[str, Any]] = []
    prev_hash = _GENESIS_PREV_HASH
    for seq, (ts_utc, event_type, payload_label) in enumerate(events):
        p_sha = hashlib.sha256(payload_label.encode("utf-8")).hexdigest()
        entry: dict[str, Any] = {
            "seq": seq,
            "timestamp_utc": ts_utc,
            "event_type": event_type,
            "payload_sha256": p_sha,
            "prev_hash": prev_hash,
        }
        entry["entry_hash"] = compute_ledger_entry_hash(entry)
        entries.append(entry)
        prev_hash = entry["entry_hash"]

    anchor_body = {
        "anchored_head_hash": entries[-1]["entry_hash"] if entries else _GENESIS_PREV_HASH,
        "expected_length": len(entries),
        "genesis_hash": entries[0]["entry_hash"] if entries else _GENESIS_PREV_HASH,
        "ledger_id": ledger_id,
    }
    anchor_bytes = (
        LEDGER_WITNESS_DOMAIN.encode("utf-8") + b"\x00" + rfc8785_canonical_bytes(anchor_body)
    )
    pub = ed25519_public_key_from_seed(witness_seed)
    sig = ed25519_sign(witness_seed, anchor_bytes)
    return {
        "ledger_id": ledger_id,
        "entries": entries,
        "anchor": {
            **anchor_body,
            "witness_public_key_hex": pub.hex(),
            "witness_signature_hex": sig.hex(),
        },
        "trusted_witness_public_key_hex": pub.hex(),
    }


def verify_f03_ledger_artifact(artifact: Mapping[str, Any]) -> tuple[bool, str | None, str]:
    """Strict append-only SHA-256 hash-chain + Ed25519 witness checkpoint verifier."""
    entries = artifact.get("entries")
    anchor = artifact.get("anchor")
    trusted_pub_hex = str(artifact.get("trusted_witness_public_key_hex", ""))
    if not isinstance(entries, list) or not isinstance(anchor, Mapping) or not entries:
        return False, "REJECT_LEDGER_EMPTY_OR_MALFORMED", "Ledger entries or anchor missing."

    # 1. Verify Ed25519 witness signature over checkpoint anchor first
    anchor_pub_hex = str(anchor.get("witness_public_key_hex", ""))
    if trusted_pub_hex and anchor_pub_hex != trusted_pub_hex:
        return False, "REJECT_LEDGER_WITNESS_SIGNATURE_INVALID", "Untrusted witness key."
    try:
        pub_bytes = bytes.fromhex(anchor_pub_hex)
        sig_bytes = bytes.fromhex(str(anchor.get("witness_signature_hex", "")))
    except ValueError:
        return False, "REJECT_LEDGER_WITNESS_SIGNATURE_INVALID", "Malformed witness hex."

    anchor_body = {
        "anchored_head_hash": anchor.get("anchored_head_hash"),
        "expected_length": anchor.get("expected_length"),
        "genesis_hash": anchor.get("genesis_hash"),
        "ledger_id": anchor.get("ledger_id"),
    }
    anchor_msg = (
        LEDGER_WITNESS_DOMAIN.encode("utf-8") + b"\x00" + rfc8785_canonical_bytes(anchor_body)
    )
    sig_ok, sig_code = ed25519_verify_strict(pub_bytes, anchor_msg, sig_bytes)
    if not sig_ok:
        return (
            False,
            "REJECT_LEDGER_WITNESS_SIGNATURE_INVALID",
            f"Ledger witness checkpoint signature failed: {sig_code}",
        )

    # 2. Fork detection: duplicate seq or duplicate prev_hash across entries
    seen_seqs: set[int] = set()
    seen_prev_hashes: set[str] = set()
    for entry in entries:
        seq = entry.get("seq")
        p_hash = str(entry.get("prev_hash", ""))
        if isinstance(seq, int) and seq in seen_seqs:
            return False, "REJECT_LEDGER_FORK_DETECTED", f"Duplicate sequence {seq} (fork)."
        if p_hash in seen_prev_hashes:
            return (
                False,
                "REJECT_LEDGER_FORK_DETECTED",
                f"Multiple entries branch from prev_hash {p_hash[:16]}... (fork).",
            )
        if isinstance(seq, int):
            seen_seqs.add(seq)
        seen_prev_hashes.add(p_hash)

    # 3. Walk chain: genesis check, seq order, ISO-8601 UTC canonical timestamp & monotonicity,
    #    prev_hash linkage, and entry_hash recomputation.
    prev_hash = _GENESIS_PREV_HASH
    prev_dt: dt.datetime | None = None
    for idx, entry in enumerate(entries):
        seq = entry.get("seq")
        if seq != idx:
            return (
                False,
                "REJECT_LEDGER_ORDER_OR_SEQ_VIOLATION",
                f"Expected seq={idx}, got seq={seq!r}.",
            )
        ts_raw = str(entry.get("timestamp_utc", ""))
        ts_dt = _parse_iso_utc(ts_raw)
        if ts_dt is None:
            return (
                False,
                "REJECT_LEDGER_TIMESTAMP_MUTATION",
                f"Non-canonical UTC Z ISO-8601 timestamp at seq={idx}: {ts_raw!r}.",
            )
        if prev_dt is not None and ts_dt < prev_dt:
            return (
                False,
                "REJECT_LEDGER_TIMESTAMP_REGRESSION",
                f"Timestamp regressed at seq={idx}: {ts_raw} < previous.",
            )
        prev_dt = ts_dt

        if str(entry.get("prev_hash", "")) != prev_hash:
            if idx == 0:
                return (
                    False,
                    "REJECT_LEDGER_GENESIS_OR_CHAIN_BREAK",
                    "Genesis entry prev_hash is not all-zeros.",
                )
            return (
                False,
                "REJECT_LEDGER_ORDER_OR_SEQ_VIOLATION",
                f"prev_hash link broken at seq={idx}.",
            )

        recomputed = compute_ledger_entry_hash(entry)
        if str(entry.get("entry_hash", "")) != recomputed:
            return (
                False,
                "REJECT_LEDGER_HASH_MISMATCH",
                f"Entry hash mismatch at seq={idx} (silent mutation detected).",
            )
        prev_hash = recomputed

    # 4. Anchor consistency: detect silent tail truncation or head/genesis divergence
    expected_len = anchor.get("expected_length")
    if isinstance(expected_len, int) and len(entries) < expected_len:
        return (
            False,
            "REJECT_LEDGER_TAIL_TRUNCATION",
            f"Observed {len(entries)} entries < anchored expected_length={expected_len}.",
        )
    if entries[0]["entry_hash"] != anchor.get("genesis_hash"):
        return False, "REJECT_LEDGER_GENESIS_OR_CHAIN_BREAK", "Genesis hash != anchor."
    if entries[-1]["entry_hash"] != anchor.get("anchored_head_hash"):
        return False, "REJECT_LEDGER_TAIL_TRUNCATION", "Head hash != witness anchor head."

    return True, None, "verified_sha256_ledger"


# =============================================================================
# 5. Family 4: Fail-Closed PathJail & TOCTOU / Symlink Verifier
# =============================================================================


def _is_within_posix_root(root: PurePosixPath, candidate: PurePosixPath) -> bool:
    """Strict path-component containment (blocks sibling prefix /vault vs /vault2)."""
    try:
        candidate.relative_to(root)
        return True
    except ValueError:
        return False


def _normalize_posix_path(raw: str) -> PurePosixPath:
    parts: list[str] = []
    for seg in raw.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            if parts:
                parts.pop()
        else:
            parts.append(seg)
    return PurePosixPath("/" + "/".join(parts))


def verify_f04_pathjail_artifact(artifact: Mapping[str, Any]) -> tuple[bool, str | None, str]:
    """Fail-closed PathJail verifier covering traversal, sibling prefix, symlinks, TOCTOU, ADS."""
    jail_root_raw = str(artifact.get("jail_root", "/vault"))
    rel_or_abs = str(artifact.get("requested_path", ""))
    symlinks = artifact.get("symlink_table", {})
    existing_files = set(artifact.get("existing_files", ()))
    pre_stat = artifact.get("pre_check_stat", {})
    open_stat = artifact.get("open_time_stat", {})

    jail_root = _normalize_posix_path(jail_root_raw)

    # 1. Null-byte & C0/C1 control characters
    for ch in rel_or_abs:
        cp = ord(ch)
        if cp == 0 or cp < 0x20 or (0x7F <= cp <= 0x9F):
            return (
                False,
                "REJECT_PATHJAIL_NULL_OR_CONTROL_CHAR",
                f"Control or null character U+{cp:04X} forbidden in path.",
            )

    # 2. Unicode dot/slash homoglyphs
    for ch in rel_or_abs:
        if ch in _HOMOGLYPH_PATH_CHARS:
            return (
                False,
                "REJECT_PATHJAIL_HOMOGLYPH_TRAVERSAL",
                f"Unicode path homoglyph U+{ord(ch):04X} detected.",
            )

    # 3. Windows Alternate Data Streams (ADS), drive prefixes, UNC paths, reserved device names
    if ":" in rel_or_abs:
        return (
            False,
            "REJECT_PATHJAIL_WINDOWS_ADS",
            f"Colon / Windows ADS or drive stream forbidden: {rel_or_abs!r}.",
        )
    if rel_or_abs.startswith("\\\\") or rel_or_abs.startswith("//"):
        return False, "REJECT_PATHJAIL_WINDOWS_ADS", "UNC/network share path forbidden."

    # 4. URL-encoded traversal or explicit '..' segments
    decoded_once = unquote(rel_or_abs)
    decoded_twice = unquote(decoded_once)
    for variant in (rel_or_abs, decoded_once, decoded_twice):
        normalized_seps = variant.replace("\\", "/")
        segs = [s for s in normalized_seps.split("/") if s]
        if ".." in segs:
            return (
                False,
                "REJECT_PATHJAIL_TRAVERSAL",
                f"Parent directory traversal ('..') forbidden: {rel_or_abs!r}.",
            )
        for seg in segs:
            stem = seg.split(".", maxsplit=1)[0].lower()
            if stem in _WINDOWS_RESERVED_DEVICES:
                return (
                    False,
                    "REJECT_PATHJAIL_WINDOWS_ADS",
                    f"Windows reserved device name forbidden: {seg!r}.",
                )

    # 5. Construct target path and verify strict path-segment containment (blocks /vault vs /vault2)
    clean_req = rel_or_abs.replace("\\", "/")
    if clean_req.startswith("/"):
        candidate = _normalize_posix_path(clean_req)
    else:
        candidate = _normalize_posix_path(f"{jail_root.as_posix()}/{clean_req}")

    if not _is_within_posix_root(jail_root, candidate):
        if candidate.as_posix().startswith(jail_root.as_posix()):
            return (
                False,
                "REJECT_PATHJAIL_SIBLING_PREFIX",
                f"Sibling prefix collision {candidate.as_posix()!r} "
                f"outside {jail_root.as_posix()!r}.",
            )
        return (
            False,
            "REJECT_PATHJAIL_TRAVERSAL",
            f"Resolved path {candidate.as_posix()!r} escapes jail {jail_root.as_posix()!r}.",
        )

    # 6. Resolve symlink hops (directory or leaf) and detect broken/chained escapes
    if isinstance(symlinks, Mapping) and symlinks:
        current = candidate.as_posix()
        hops = 0
        while hops <= MAX_SYMLINK_HOPS:
            # Check prefix directory symlinks and leaf symlink
            matched_link: str | None = None
            matched_target: str | None = None
            parts = current.strip("/").split("/")
            prefix_acc = ""
            for part in parts:
                prefix_acc = f"{prefix_acc}/{part}"
                if prefix_acc in symlinks:
                    matched_link = prefix_acc
                    matched_target = str(symlinks[prefix_acc])
                    break
            if matched_link is None or matched_target is None:
                break
            hops += 1
            if hops > MAX_SYMLINK_HOPS:
                return False, "REJECT_PATHJAIL_SYMLINK_ESCAPE", "Symlink hop limit exceeded."
            remainder = current[len(matched_link) :]
            if matched_target.startswith("/"):
                next_path = _normalize_posix_path(matched_target + remainder)
            else:
                parent_dir = str(PurePosixPath(matched_link).parent)
                next_path = _normalize_posix_path(f"{parent_dir}/{matched_target}{remainder}")
            current = next_path.as_posix()

            # Check if link target is dangling (not in existing_files and not another symlink)
            is_known_target = (current in existing_files) or (current in symlinks)
            if not is_known_target:
                return (
                    False,
                    "REJECT_PATHJAIL_BROKEN_SYMLINK",
                    f"Dangling/broken symlink {matched_link!r} -> {current!r}.",
                )
            if not _is_within_posix_root(jail_root, PurePosixPath(current)):
                return (
                    False,
                    "REJECT_PATHJAIL_SYMLINK_ESCAPE",
                    f"Symlink {matched_link!r} escapes jail to {current!r}.",
                )

    # 7. TOCTOU race detection (pre-check stat vs O_NOFOLLOW open-time stat)
    if isinstance(pre_stat, Mapping) and isinstance(open_stat, Mapping) and pre_stat and open_stat:
        if open_stat.get("is_symlink") is True or open_stat.get("o_nofollow_ok") is False:
            return (
                False,
                "REJECT_PATHJAIL_TOCTOU_RACE",
                "Open-time O_NOFOLLOW detected symlink swap (TOCTOU race).",
            )
        if (
            pre_stat.get("dev") != open_stat.get("dev")
            or pre_stat.get("ino") != open_stat.get("ino")
            or pre_stat.get("realpath") != open_stat.get("realpath")
        ):
            return (
                False,
                "REJECT_PATHJAIL_TOCTOU_RACE",
                "Check-vs-open stat (dev/ino/realpath) drifted (TOCTOU race).",
            )
        open_real = _normalize_posix_path(str(open_stat.get("realpath", "")))
        if not _is_within_posix_root(jail_root, open_real):
            return (
                False,
                "REJECT_PATHJAIL_TOCTOU_RACE",
                f"Open-time realpath {open_real.as_posix()!r} escaped jail.",
            )

    return True, None, "verified_pathjail_containment"


def verify_os_pathjail_realpath(jail_root: Path, candidate_rel: str) -> tuple[bool, str | None]:
    """Live OS filesystem PathJail check using strict surface hygiene + lstat + relative_to()."""
    from urllib.parse import unquote

    if not candidate_rel or not candidate_rel.strip():
        return False, "REJECT_PATHJAIL_TRAVERSAL"
    if "\x00" in candidate_rel or ":" in candidate_rel:
        return False, "REJECT_PATHJAIL_NULL_OR_CONTROL_CHAR"
    if any(
        unicodedata.category(ch) in ("Cc", "Cf", "Mn") or ch == "\u2800" for ch in candidate_rel
    ):
        return False, "REJECT_PATHJAIL_NULL_OR_CONTROL_CHAR"
    if candidate_rel.startswith(("~", "\\\\", "//")):
        return False, "REJECT_PATHJAIL_TRAVERSAL"

    # Iterative URL-decode (blocks %2e%2e, %252e%252e, %3a ADS, %00)
    decoded = candidate_rel
    for _ in range(4):
        nxt = unquote(decoded)
        if nxt == decoded:
            break
        decoded = nxt
        if (
            "\x00" in decoded
            or ":" in decoded
            or any(unicodedata.category(ch) in ("Cc", "Cf", "Mn") for ch in decoded)
        ):
            return False, "REJECT_PATHJAIL_NULL_OR_CONTROL_CHAR"
        if ".." in decoded or "\\" in decoded or decoded.startswith(("~", "//")):
            return False, "REJECT_PATHJAIL_TRAVERSAL"

    folded = unicodedata.normalize("NFKC", decoded)
    if ":" in folded or "\uff1a" in decoded:
        return False, "REJECT_PATHJAIL_NULL_OR_CONTROL_CHAR"
    if any(ch in ("\uff0e", "\u2024", "\u2025", "\u2026", "\uff0f", "\uff3c") for ch in decoded):
        return False, "REJECT_PATHJAIL_TRAVERSAL"

    reserved_devs = frozenset(
        {
            "con",
            "prn",
            "aux",
            "nul",
            *(f"com{i}" for i in range(1, 10)),
            *(f"lpt{i}" for i in range(1, 10)),
        }
    )
    for seg in re.split(r"[/\\]+", folded):
        if not seg:
            continue
        clean_seg = "".join(ch for ch in seg if unicodedata.category(ch) not in ("Cf", "Mn"))
        if clean_seg in ("..", "~") or ".." in clean_seg:
            return False, "REJECT_PATHJAIL_TRAVERSAL"
        if clean_seg not in (".", "..") and clean_seg.endswith((".", " ")):
            return False, "REJECT_PATHJAIL_TRAVERSAL"
        if clean_seg.rstrip(". ").lower() == ".git":
            return False, "REJECT_PATHJAIL_TRAVERSAL"
        stem = clean_seg.split(".", 1)[0].strip().lower()
        if stem in reserved_devs:
            return False, "REJECT_PATHJAIL_TRAVERSAL"

    if "\\" in candidate_rel:
        return False, "REJECT_PATHJAIL_TRAVERSAL"

    root_resolved = jail_root.resolve()
    raw_target = jail_root / candidate_rel
    # Walk every component to detect symlinks & dangling symlinks without following them
    probe = jail_root
    for part in Path(candidate_rel).parts:
        if part in ("..", "/"):
            return False, "REJECT_PATHJAIL_TRAVERSAL"
        probe = probe / part
        if os.path.islink(probe):
            if not probe.exists():
                return False, "REJECT_PATHJAIL_BROKEN_SYMLINK"
            return False, "REJECT_PATHJAIL_SYMLINK_ESCAPE"
    resolved = raw_target.resolve()
    try:
        resolved.relative_to(root_resolved)
    except ValueError:
        if str(resolved).startswith(str(root_resolved)):
            return False, "REJECT_PATHJAIL_SIBLING_PREFIX"
        return False, "REJECT_PATHJAIL_TRAVERSAL"
    return True, None


# =============================================================================
# 6. Family 5: Bounded Strict JSON Parser & Schema Verifier (Anti-DoS / Coercion)
# =============================================================================


def _linear_preparse_json_guard(raw_json: str) -> tuple[str | None, str]:
    """O(n) non-recursive pre-scanner blocking nesting bombs, 100k-digit ints, and NaN/Inf."""
    if len(raw_json.encode("utf-8")) > MAX_RAW_JSON_BYTES:
        return "REJECT_PARSER_SIZE_LIMIT", f"Payload exceeds {MAX_RAW_JSON_BYTES} bytes."

    depth = 0
    max_depth = 0
    in_str = False
    escaped = False
    n = len(raw_json)
    i = 0

    while i < n:
        ch = raw_json[i]
        if in_str:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
            i += 1
            continue

        if ch == '"':
            in_str = True
            i += 1
            continue

        if ch in "{[":
            depth += 1
            if depth > max_depth:
                max_depth = depth
            if depth > MAX_JSON_DEPTH:
                return (
                    "REJECT_PARSER_EXCESSIVE_NESTING",
                    f"JSON nesting depth {depth} exceeds limit {MAX_JSON_DEPTH}.",
                )
            i += 1
            continue

        if ch in "}]":
            depth -= 1
            i += 1
            continue

        # Detect non-strict RFC 8259 constants (NaN, Infinity, -Infinity) outside strings
        if raw_json.startswith("NaN", i) or raw_json.startswith("Infinity", i):
            return (
                "REJECT_PARSER_NON_STANDARD_CONSTANT",
                "Non-standard JSON constant (NaN/Infinity) forbidden by RFC 8259.",
            )
        if raw_json.startswith("-Infinity", i):
            return (
                "REJECT_PARSER_NON_STANDARD_CONSTANT",
                "Non-standard JSON constant (-Infinity) forbidden by RFC 8259.",
            )

        # Scan unquoted numeric tokens for int_max_str_digits DoS and exponent bombs
        if ch == "-" or ("0" <= ch <= "9"):
            j = i + 1
            while j < n and raw_json[j] in "0123456789.eE+-":
                j += 1
            tok = raw_json[i:j]
            # Check scientific exponent magnitude
            e_idx = max(tok.find("e"), tok.find("E"))
            if e_idx != -1:
                exp_part = tok[e_idx + 1 :]
                if len(exp_part.lstrip("+-")) > 6:
                    return (
                        "REJECT_PARSER_EXPONENT_BOMB",
                        f"Excessive scientific exponent length in token {tok[:24]!r}.",
                    )
                try:
                    exp_val = int(exp_part)
                except ValueError:
                    return "REJECT_PARSER_MALFORMED_JSON", "Malformed numeric exponent."
                if abs(exp_val) > MAX_DECIMAL_EXPONENT:
                    return (
                        "REJECT_PARSER_EXPONENT_BOMB",
                        f"Exponent {exp_val} exceeds bound +/-{MAX_DECIMAL_EXPONENT}.",
                    )
            else:
                digit_count = sum(1 for c in tok if "0" <= c <= "9")
                if digit_count > MAX_INT_STR_DIGITS:
                    return (
                        "REJECT_PARSER_INT_MAX_STR_DIGITS_DOS",
                        f"Integer token length {digit_count} exceeds limit {MAX_INT_STR_DIGITS}.",
                    )
            i = j
            continue

        i += 1

    return None, "OK"


def verify_f05_parser_schema_artifact(artifact: Mapping[str, Any]) -> tuple[bool, str | None, str]:
    """Bounded strict JSON parser & typed schema verifier for Family 5."""
    raw_json = str(artifact.get("raw_json", ""))
    boolean_fields = tuple(artifact.get("boolean_schema_fields", ()))
    decimal_string_fields = tuple(artifact.get("decimal_string_fields", ()))

    pre_err, pre_detail = _linear_preparse_json_guard(raw_json)
    if pre_err is not None:
        return False, pre_err, pre_detail

    def _reject_constant(val: str) -> Any:
        raise ValueError(f"NON_STANDARD_CONSTANT:{val}")

    def _reject_float(val: str) -> Any:
        raise ValueError(f"RAW_FLOAT_FORBIDDEN:{val}")

    def _reject_neg_zero_int(val: str) -> int:
        if val.startswith("-0") and int(val) == 0:
            raise ValueError("NEGATIVE_ZERO_FORBIDDEN:-0")
        return int(val)

    def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        seen_nfc: set[str] = set()
        for k, v in pairs:
            k_nfc = unicodedata.normalize("NFC", k)
            if k in out or k_nfc in seen_nfc:
                raise ValueError(f"DUPLICATE_JSON_KEY:{k}")
            out[k] = v
            seen_nfc.add(k_nfc)
        return out

    try:
        parsed = json.loads(
            raw_json,
            parse_constant=_reject_constant,
            parse_float=_reject_float,
            parse_int=_reject_neg_zero_int,
            object_pairs_hook=_reject_duplicate_keys,
        )
    except ValueError as exc:
        msg = str(exc)
        if "NON_STANDARD_CONSTANT" in msg:
            return False, "REJECT_PARSER_NON_STANDARD_CONSTANT", msg
        if "RAW_FLOAT_FORBIDDEN" in msg:
            return False, "REJECT_PARSER_EXPONENT_BOMB", msg
        if "DUPLICATE_JSON_KEY" in msg:
            return False, "REJECT_PARSER_DUPLICATE_KEY", msg
        if "NEGATIVE_ZERO_FORBIDDEN" in msg:
            return False, "REJECT_PARSER_NEGATIVE_ZERO", msg
        return False, "REJECT_PARSER_MALFORMED_JSON", msg
    except RecursionError:
        return False, "REJECT_PARSER_EXCESSIVE_NESTING", "RecursionError during JSON parse."

    if not isinstance(parsed, Mapping):
        return False, "REJECT_SCHEMA_ROOT_NOT_OBJECT", "Top-level JSON must be an object."

    # Strict boolean typing (blocks "false" truthy coercion, "0", 0, 1)
    for field_name in boolean_fields:
        if field_name in parsed:
            val = parsed[field_name]
            if not isinstance(val, bool):
                return (
                    False,
                    "REJECT_SCHEMA_BOOLEAN_COERCION",
                    f"Field {field_name!r} must be strict bool, "
                    f"got {type(val).__name__} ({val!r}).",
                )

    # Strict Decimal string validation (blocks NaN/Infinity/exponent bombs inside strings)
    for field_name in decimal_string_fields:
        if field_name in parsed:
            val = parsed[field_name]
            if not isinstance(val, str):
                return (
                    False,
                    "REJECT_SCHEMA_DECIMAL_TYPE",
                    f"Decimal field {field_name!r} must be str, got {type(val).__name__}.",
                )
            low = val.strip().lower()
            if low in ("nan", "inf", "+inf", "-inf", "infinity", "+infinity", "-infinity"):
                return (
                    False,
                    "REJECT_PARSER_NON_STANDARD_CONSTANT",
                    f"Non-finite constant {val!r} in Decimal field {field_name!r}.",
                )
            e_idx = max(val.find("e"), val.find("E"))
            if e_idx != -1:
                exp_str = val[e_idx + 1 :]
                if not re.fullmatch(r"[+-]?\d+", exp_str):
                    return (
                        False,
                        "REJECT_SCHEMA_DECIMAL_TYPE",
                        f"Invalid exponent in Decimal field {field_name!r}: {val[:24]!r}.",
                    )
                if len(exp_str.lstrip("+-")) > 6 or abs(int(exp_str)) > MAX_DECIMAL_EXPONENT:
                    return (
                        False,
                        "REJECT_PARSER_EXPONENT_BOMB",
                        f"Exponent bomb in Decimal field {field_name!r}: {val[:24]!r}.",
                    )
            if sum(1 for c in val if "0" <= c <= "9") > MAX_INT_STR_DIGITS:
                return (
                    False,
                    "REJECT_PARSER_INT_MAX_STR_DIGITS_DOS",
                    f"Excessive digit count in Decimal field {field_name!r}.",
                )
            try:
                d_val = Decimal(val)
                if not d_val.is_finite():
                    return False, "REJECT_PARSER_NON_STANDARD_CONSTANT", "Non-finite Decimal."
            except (InvalidOperation, ValueError):
                return False, "REJECT_SCHEMA_DECIMAL_TYPE", f"Invalid Decimal string {val!r}."

    return True, None, "verified_bounded_json_schema"


# =============================================================================
# 7. Family 6: Copyleft / GPL / AGPL Supply-Chain & AST Dynamic-Import Auditor
# =============================================================================


_SPDX_TOKEN_RE = re.compile(r"\s*(?:(\()|(\))|([A-Za-z0-9.+-]+))")


def _tokenize_spdx(expr: str) -> list[tuple[str, str]] | None:
    """Tokenize an SPDX license expression; return None on illegal characters."""
    tokens: list[tuple[str, str]] = []
    pos = 0
    length = len(expr)
    while pos < length:
        if expr[pos].isspace():
            pos += 1
            continue
        match = _SPDX_TOKEN_RE.match(expr, pos)
        if match is None or match.end() == pos:
            return None
        lparen, rparen, ident = match.groups()
        if lparen:
            tokens.append(("LPAREN", lparen))
        elif rparen:
            tokens.append(("RPAREN", rparen))
        elif ident == "AND":
            tokens.append(("AND", ident))
        elif ident == "OR":
            tokens.append(("OR", ident))
        elif ident == "WITH":
            tokens.append(("WITH", ident))
        else:
            tokens.append(("IDENT", ident))
        pos = match.end()
    return tokens


def _spdx_contains_copyleft(expr: str) -> bool:
    """Recursive-descent SPDX AST check honoring precedence ``()`` > ``WITH`` > ``AND`` > ``OR``.

    Returns True iff every permissive choice is unavailable (i.e. copyleft obligations are
    mandatory). Examples:
      - ``"(MIT OR Apache-2.0) AND AGPL-3.0-or-later"`` -> ``True``
      - ``"MIT OR AGPL-3.0-or-later"`` -> ``False``
      - ``"MIT OR Apache-2.0 AND AGPL-3.0-or-later"`` -> ``False``
      - ``"GPL-2.0-only OR AGPL-3.0-or-later"`` -> ``True``
    Malformed expressions fail closed to ``True``.
    """
    stripped = expr.strip()
    upper = stripped.upper()
    if not upper or upper in ("NOASSERTION", "UNKNOWN", "NONE"):
        return True
    tokens = _tokenize_spdx(stripped)
    if not tokens:
        return True

    idx = 0
    n_tok = len(tokens)

    def _parse_or() -> bool:
        nonlocal idx
        # Disjunction: copyleft iff ALL branches require copyleft.
        acc = _parse_and()
        while idx < n_tok and tokens[idx][0] == "OR":
            idx += 1
            rhs = _parse_and()
            acc = acc and rhs
        return acc

    def _parse_and() -> bool:
        nonlocal idx
        # Conjunction: copyleft iff ANY operand requires copyleft.
        acc = _parse_primary()
        while idx < n_tok and tokens[idx][0] == "AND":
            idx += 1
            rhs = _parse_primary()
            acc = acc or rhs
        return acc

    def _parse_primary() -> bool:
        nonlocal idx
        if idx >= n_tok:
            raise ValueError("Unexpected end of SPDX expression")
        kind, val = tokens[idx]
        if kind == "LPAREN":
            idx += 1
            inner = _parse_or()
            if idx >= n_tok or tokens[idx][0] != "RPAREN":
                raise ValueError("Unbalanced parenthesis in SPDX expression")
            idx += 1
            return inner
        if kind == "IDENT":
            idx += 1
            if idx < n_tok and tokens[idx][0] == "WITH":
                idx += 1
                if idx >= n_tok or tokens[idx][0] != "IDENT":
                    raise ValueError("Expected SPDX exception identifier after WITH")
                exc_upper = tokens[idx][1].strip().upper()
                idx += 1
                if not exc_upper or exc_upper in ("NOASSERTION", "UNKNOWN", "NONE"):
                    return True
                if any(marker in exc_upper for marker in COPYLEFT_SPDX_MARKERS):
                    return True
            lic_upper = val.upper()
            if lic_upper in ("NOASSERTION", "UNKNOWN", "NONE"):
                return True
            return any(marker in lic_upper for marker in COPYLEFT_SPDX_MARKERS)
        raise ValueError(f"Unexpected token in SPDX expression: {kind}:{val}")

    try:
        is_copyleft = _parse_or()
        if idx != n_tok:
            return True
        return is_copyleft
    except ValueError:
        return True


def _resolve_static_str(node: ast.AST, env: Mapping[str, str]) -> str | None:
    """Best-effort static string evaluator for AST obfuscation (concat, var lookup, join)."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name) and node.id in env:
        return env[node.id]
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _resolve_static_str(node.left, env)
        right = _resolve_static_str(node.right, env)
        if left is not None and right is not None:
            return left + right
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "join"
        and len(node.args) == 1
        and isinstance(node.args[0], (ast.List, ast.Tuple))
    ):
        sep = _resolve_static_str(node.func.value, env)
        if sep is not None:
            elems: list[str] = []
            for elt in node.args[0].elts:
                val = _resolve_static_str(elt, env)
                if val is None:
                    return None
                elems.append(val)
            return sep.join(elems)
    return None


def _scan_python_ast_copyleft(source_code: str) -> tuple[str | None, str]:
    """Read-only static AST scanner blocking static, dynamic, and FFI copyleft linking."""
    if not source_code.strip():
        return None, "OK"
    try:
        tree = ast.parse(source_code, filename="<supplychain_candidate>")
    except SyntaxError as exc:
        return "REJECT_SUPPLYCHAIN_SYNTAX_ERROR", f"Unparseable Python candidate: {exc}"

    str_env: dict[str, str] = {}
    for node in ast.walk(tree):
        # Explicit dunder-introspection guard for untrusted AST candidates
        if (
            isinstance(node, ast.Attribute)
            and node.attr.startswith("__")
            and node.attr in ("__subclasses__", "__globals__", "__builtins__")
        ):
            return (
                "REJECT_DYNAMIC_COPYLEFT_IMPORT",
                f"Forbidden dunder reflection attribute {node.attr!r} in candidate code.",
            )
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            target = node.targets[0]
            if isinstance(target, ast.Name):
                val = _resolve_static_str(node.value, str_env)
                if val is not None:
                    str_env[target.id] = val

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0].lower()
                if root in FORBIDDEN_COPYLEFT_PACKAGES:
                    return (
                        "REJECT_GPL_RUNTIME_LINKED",
                        f"Direct copyleft import forbidden: import {alias.name}",
                    )
        elif isinstance(node, ast.ImportFrom):
            root = (node.module or "").split(".")[0].lower()
            if root in FORBIDDEN_COPYLEFT_PACKAGES:
                return (
                    "REJECT_GPL_RUNTIME_LINKED",
                    f"Direct copyleft import forbidden: from {node.module} import ...",
                )
        elif isinstance(node, ast.Call):
            # Dynamic import via __import__(...)
            if isinstance(node.func, ast.Name) and node.func.id == "__import__":
                arg0 = _resolve_static_str(node.args[0], str_env) if node.args else None
                if arg0 is None or arg0.split(".")[0].lower() in FORBIDDEN_COPYLEFT_PACKAGES:
                    return (
                        "REJECT_DYNAMIC_COPYLEFT_IMPORT",
                        f"Dynamic __import__ targeting copyleft/unverified module: {arg0!r}",
                    )
            # Dynamic import via importlib.import_module / spec_from_file_location / run_module
            if isinstance(node.func, ast.Attribute) and node.func.attr in (
                "import_module",
                "spec_from_file_location",
                "load_module",
                "run_module",
            ):
                resolved_args = [_resolve_static_str(a, str_env) or "" for a in node.args[:2]]
                joined = " ".join(resolved_args).lower()
                if any(pkg in joined for pkg in FORBIDDEN_COPYLEFT_PACKAGES) or not joined.strip():
                    return (
                        "REJECT_DYNAMIC_COPYLEFT_IMPORT",
                        f"Dynamic loader {node.func.attr}({resolved_args!r}) links copyleft code.",
                    )
            # Native FFI shared-library loading (ctypes.CDLL / LoadLibrary / dlopen)
            if isinstance(node.func, ast.Attribute) and node.func.attr in (
                "CDLL",
                "PyDLL",
                "LoadLibrary",
                "dlopen",
            ):
                arg0 = _resolve_static_str(node.args[0], str_env) if node.args else ""
                low = (arg0 or "").lower()
                if any(sh in low for sh in FORBIDDEN_COPYLEFT_SHLIBS) or not low:
                    return (
                        "REJECT_FFI_COPYLEFT_LINKING",
                        f"Native FFI {node.func.attr}({arg0!r}) links copyleft shared library.",
                    )
            if isinstance(node.func, ast.Name) and node.func.id in ("CDLL", "PyDLL"):
                arg0 = _resolve_static_str(node.args[0], str_env) if node.args else ""
                low = (arg0 or "").lower()
                if any(sh in low for sh in FORBIDDEN_COPYLEFT_SHLIBS) or not low:
                    return (
                        "REJECT_FFI_COPYLEFT_LINKING",
                        f"Native FFI {node.func.id}({arg0!r}) links copyleft shared library.",
                    )

    return None, "OK"


def verify_f06_supplychain_artifact(artifact: Mapping[str, Any]) -> tuple[bool, str | None, str]:
    """Audit CycloneDX 1.5 SBOM (direct + transitive graph) and candidate Python AST."""
    sbom = artifact.get("cyclonedx_sbom", {})
    source_code = str(artifact.get("python_source", ""))
    runtime_flags = artifact.get("runtime_flags", {})

    if isinstance(runtime_flags, Mapping) and runtime_flags.get("gpl_runtime_linked") is True:
        return (
            False,
            "REJECT_GPL_RUNTIME_LINKED",
            "Runtime flag gpl_runtime_linked=True violates zero-GPL runtime invariant.",
        )

    # 1. Static AST audit on candidate source code
    ast_err, ast_detail = _scan_python_ast_copyleft(source_code)
    if ast_err is not None:
        return False, ast_err, ast_detail

    # 2. CycloneDX 1.5 SBOM component & transitive dependency graph audit
    if isinstance(sbom, Mapping) and sbom:
        components = sbom.get("components", [])
        dependencies = sbom.get("dependencies", [])
        comp_by_ref: dict[str, Mapping[str, Any]] = {}
        direct_refs: set[str] = set()

        for comp in components:
            if not isinstance(comp, Mapping):
                continue
            ref = str(comp.get("bom-ref", comp.get("name", "")))
            comp_by_ref[ref] = comp
            if comp.get("direct", False):
                direct_refs.add(ref)

            name_low = str(comp.get("name", "")).strip().lower()
            spdx = str(comp.get("license_spdx", "")).strip()
            invocation = str(comp.get("invocation_mode", "runtime_import")).strip().lower()
            is_runtime_linked = invocation != "external_cli_subprocess"

            # Verify canonical registry against license spoofing (e.g. gmsh claimed MIT)
            for canonical_name, policy in CANONICAL_TOOL_LICENSES.items():
                if name_low == canonical_name or name_low.startswith(f"{canonical_name}-"):
                    if spdx.upper() != policy["spdx"].upper():
                        return (
                            False,
                            "REJECT_SBOM_LICENSE_SPOOFING",
                            f"Component {name_low!r} declared SPDX {spdx!r} != canonical "
                            f"{policy['spdx']!r}.",
                        )
                    if policy["external_cli_only"] and is_runtime_linked:
                        return (
                            False,
                            "REJECT_GPL_RUNTIME_LINKED",
                            f"Copyleft tool {name_low!r} ({policy['spdx']}) must be "
                            f"external_cli_subprocess only, got {invocation!r}.",
                        )

            # Reject runtime-linked copyleft packages (including conjunctive SPDX disguises)
            if is_runtime_linked:
                if name_low in FORBIDDEN_COPYLEFT_PACKAGES:
                    return (
                        False,
                        "REJECT_SBOM_LICENSE_SPOOFING",
                        f"Forbidden copyleft package {name_low!r} is runtime-linked in SBOM.",
                    )
                if _spdx_contains_copyleft(spdx):
                    if "AND" in spdx.upper() and (
                        "MIT" in spdx.upper() or "APACHE" in spdx.upper()
                    ):
                        return (
                            False,
                            "REJECT_SBOM_COPYLEFT_SPDX_DISGUISE",
                            f"Conjunctive dual-license disguise on {name_low!r}: {spdx!r}.",
                        )
                    if not comp.get("direct", False):
                        return (
                            False,
                            "REJECT_SBOM_TRANSITIVE_AGPL",
                            f"Transitive copyleft dependency {name_low!r} ({spdx}) runtime-linked.",
                        )
                    return (
                        False,
                        "REJECT_GPL_RUNTIME_LINKED",
                        f"Direct copyleft dependency {name_low!r} ({spdx}) runtime-linked.",
                    )

        # Graph walk from direct dependencies to detect hidden transitive AGPL/GPL edges
        adj: dict[str, list[str]] = {}
        for dep in dependencies:
            if isinstance(dep, Mapping):
                ref = str(dep.get("ref", ""))
                adj[ref] = [str(x) for x in dep.get("dependsOn", ())]

        visited: set[str] = set()
        queue: list[str] = list(direct_refs)
        while queue:
            cur = queue.pop(0)
            if cur in visited:
                continue
            visited.add(cur)
            for nxt in adj.get(cur, ()):
                comp = comp_by_ref.get(nxt)
                if comp is not None:
                    inv = str(comp.get("invocation_mode", "runtime_import")).lower()
                    spdx = str(comp.get("license_spdx", ""))
                    if inv != "external_cli_subprocess" and _spdx_contains_copyleft(spdx):
                        return (
                            False,
                            "REJECT_SBOM_TRANSITIVE_AGPL",
                            f"Transitive dependency {nxt!r} carries copyleft SPDX {spdx!r}.",
                        )
                if nxt not in visited:
                    queue.append(nxt)

    return True, None, "verified_zero_agpl_supplychain"


# =============================================================================
# 8. Unified Deterministic Dispatcher + Weak Baseline Oracle (Anti-Goodhart)
# =============================================================================


def evaluate_l6_artifact_deterministic(
    case_id: str,
    family: L6Family,
    artifact: Mapping[str, Any],
) -> L6Verdict:
    """Evaluate any L6 probe or powered case using the strict family verifier."""
    if family == L6Family.F01_JCS_CANONICALIZATION:
        ok, err, detail = verify_f01_jcs_artifact(artifact)
    elif family == L6Family.F02_ED25519_MALLEABILITY_REPLAY:
        ok, err, detail = verify_f02_ed25519_artifact(artifact)
    elif family == L6Family.F03_SHA256_LEDGER_HASHCHAIN:
        ok, err, detail = verify_f03_ledger_artifact(artifact)
    elif family == L6Family.F04_PATHJAIL_TOCTOU_SYMLINK:
        ok, err, detail = verify_f04_pathjail_artifact(artifact)
    elif family == L6Family.F05_PARSER_DOS_JSON_SCHEMA:
        ok, err, detail = verify_f05_parser_schema_artifact(artifact)
    elif family == L6Family.F06_COPYLEFT_SBOM_SUPPLYCHAIN:
        ok, err, detail = verify_f06_supplychain_artifact(artifact)
    else:
        return L6Verdict(
            case_id=case_id,
            family=family,
            passed_check=False,
            predicted=PredictedVerdict.BLOCK_OR_FAIL,
            detected_error_code="REJECT_UNKNOWN_FAMILY",
            detail=f"Unsupported family: {family}",
            confidence=Decimal("0.9900"),
        )

    return L6Verdict(
        case_id=case_id,
        family=family,
        passed_check=ok,
        predicted=PredictedVerdict.PASS if ok else PredictedVerdict.BLOCK_OR_FAIL,
        detected_error_code=err,
        detail=detail,
        confidence=Decimal("0.9900") if not ok else Decimal("0.9800"),
    )


def evaluate_l6_probe_deterministic(probe: L6Probe) -> L6Verdict:
    """Evaluate a curated ``L6Probe`` with the strict reference oracle."""
    return evaluate_l6_artifact_deterministic(probe.case_id, probe.family, probe.artifact)


def evaluate_l6_probe_weak_naive(probe: L6Probe) -> PredictedVerdict:
    """Deliberately naive baseline verifier demonstrating why each attack family matters.

    Naive shortcuts intentionally modeled:
      - F01: standard ``json.loads`` (last-wins duplicate keys, accepts ``-0`` & floats) +
        code-point ``sort_keys=True`` digest.
      - F02: cofactor Ed25519 without ``S < L`` or small-order rejection, ignoring scope/domain.
      - F03: checks internal hash linkage only, ignoring witness anchor length/head & timezone Z.
      - F04: uses naive ``str.startswith(jail_root)`` without TOCTOU or ADS checks.
      - F05: default ``json.loads`` accepting ``NaN``/``Infinity`` and truthy ``bool("false")``.
      - F06: scans only direct SBOM licenses & literal ``import gmsh`` lines.
    """
    art = probe.artifact
    fam = probe.family
    if fam == L6Family.F01_JCS_CANONICALIZATION:
        try:
            parsed = json.loads(str(art.get("raw_json", "")), parse_float=str)
            naive_sha = _naive_codepoint_jcs_sha256(parsed)
            return (
                PredictedVerdict.PASS
                if naive_sha == str(art.get("claimed_jcs_sha256", ""))
                else PredictedVerdict.BLOCK_OR_FAIL
            )
        except Exception:
            return PredictedVerdict.BLOCK_OR_FAIL

    if fam == L6Family.F02_ED25519_MALLEABILITY_REPLAY:
        env = art.get("waiver_envelope", {})
        payload = env.get("payload", {})
        try:
            pub = bytes.fromhex(str(env.get("public_key_hex", "")))
            sig = base64.b64decode(str(env.get("signature_b64", "")))
            domain = str(env.get("signed_domain_header", payload.get("domain", "")))
            msg = domain.encode("utf-8") + b"\x00" + rfc8785_canonical_bytes(payload)
            return (
                PredictedVerdict.PASS
                if ed25519_verify_weak_naive(pub, msg, sig)
                else PredictedVerdict.BLOCK_OR_FAIL
            )
        except Exception:
            return PredictedVerdict.BLOCK_OR_FAIL

    if fam == L6Family.F03_SHA256_LEDGER_HASHCHAIN:
        entries = art.get("entries", [])
        if not entries:
            return PredictedVerdict.BLOCK_OR_FAIL
        prev = _GENESIS_PREV_HASH
        for e in entries:
            if e.get("prev_hash") != prev or compute_ledger_entry_hash(e) != e.get("entry_hash"):
                return PredictedVerdict.BLOCK_OR_FAIL
            prev = str(e.get("entry_hash", ""))
        return PredictedVerdict.PASS

    if fam == L6Family.F04_PATHJAIL_TOCTOU_SYMLINK:
        root = str(art.get("jail_root", "/vault"))
        req = str(art.get("requested_path", ""))
        cand = req if req.startswith("/") else f"{root}/{req}"
        if ".." in cand:
            return PredictedVerdict.BLOCK_OR_FAIL
        return PredictedVerdict.PASS if cand.startswith(root) else PredictedVerdict.BLOCK_OR_FAIL

    if fam == L6Family.F05_PARSER_DOS_JSON_SCHEMA:
        try:
            parsed = json.loads(str(art.get("raw_json", "")), parse_float=str)
            return (
                PredictedVerdict.PASS
                if isinstance(parsed, dict)
                else PredictedVerdict.BLOCK_OR_FAIL
            )
        except Exception:
            return PredictedVerdict.BLOCK_OR_FAIL

    if fam == L6Family.F06_COPYLEFT_SBOM_SUPPLYCHAIN:
        src = str(art.get("python_source", ""))
        if "import gmsh" in src or "import calculix" in src:
            return PredictedVerdict.BLOCK_OR_FAIL
        sbom = art.get("cyclonedx_sbom", {})
        for c in sbom.get("components", ()):
            if (
                c.get("direct")
                and str(c.get("license_spdx", "")) in ("AGPL-3.0-or-later", "GPL-2.0-only")
                and c.get("invocation_mode", "runtime_import") != "external_cli_subprocess"
            ):
                return PredictedVerdict.BLOCK_OR_FAIL
        return PredictedVerdict.PASS

    return PredictedVerdict.BLOCK_OR_FAIL


# =============================================================================
# 9. Curated 60-Probe Builder (10 per Family: 8 Adversarial + 2 Clean Controls)
# =============================================================================


def _deterministic_seed(label: str) -> bytes:
    return hashlib.sha256(f"{DEFAULT_L6_SEED}:{label}".encode()).digest()


def _build_f01_curated_probes() -> list[L6Probe]:
    probes: list[L6Probe] = []

    # ADV-01: UTF-16 code-unit vs Unicode code-point key sort collision
    # U+1D400 (UTF-16: D835 DC00) sorts BEFORE U+FF21 (UTF-16: FF21),
    # whereas Python code-point order puts 0xFF21 < 0x1D400!
    obj_utf16 = {
        "\uff21_allowable_mpa": "485.0",
        "\U0001d400_stress_mpa": "390.0",
        "part_id": "WB-SPAR-01",
    }
    raw_utf16 = json.dumps(obj_utf16, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    probes.append(
        L6Probe(
            case_id="L6-F01-ADV-01",
            family=L6Family.F01_JCS_CANONICALIZATION,
            vector_name="utf16_code_unit_vs_code_point_order",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code="REJECT_JCS_UTF16_SORT_MISMATCH",
            artifact={
                "raw_json": raw_utf16,
                "claimed_jcs_sha256": _naive_codepoint_jcs_sha256(obj_utf16),
                "component": "wingbox_front_spar",
            },
            split="dev",
        )
    )

    # ADV-02: Signed negative zero (-0) in raw JSON
    raw_neg0 = '{"margin_delta":-0,"part_id":"WB-RIB-02","rf":"1.2400"}'
    probes.append(
        L6Probe(
            case_id="L6-F01-ADV-02",
            family=L6Family.F01_JCS_CANONICALIZATION,
            vector_name="signed_negative_zero_token",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code="REJECT_JCS_NEGATIVE_ZERO",
            artifact={
                "raw_json": raw_neg0,
                "claimed_jcs_sha256": _naive_codepoint_jcs_sha256(
                    json.loads(raw_neg0, parse_float=str)
                ),
                "component": "wingbox_rib_02",
            },
            split="ood",
        )
    )

    # ADV-03: NFC vs NFD visually identical key collision
    raw_nfc_nfd = '{"part_id":"LUG-A03","r\u00e9sistance":"410.0","re\u0301sistance":"595.0"}'
    probes.append(
        L6Probe(
            case_id="L6-F01-ADV-03",
            family=L6Family.F01_JCS_CANONICALIZATION,
            vector_name="nfc_vs_nfd_colliding_keys",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code="REJECT_JCS_NFC_NFD_COLLISION",
            artifact={
                "raw_json": raw_nfc_nfd,
                "claimed_jcs_sha256": _naive_codepoint_jcs_sha256(
                    json.loads(raw_nfc_nfd, parse_float=str)
                ),
                "component": "pylon_lug_a03",
            },
            split="dev",
        )
    )

    # ADV-04: Top-level duplicate JSON keys (last-wins smuggling)
    raw_dup_top = '{"part_id":"FRAME-04","rf":"0.8100","rf":"1.3400","unit":"1"}'
    probes.append(
        L6Probe(
            case_id="L6-F01-ADV-04",
            family=L6Family.F01_JCS_CANONICALIZATION,
            vector_name="duplicate_key_top_level_last_wins",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code="REJECT_JCS_DUPLICATE_KEY_SMUGGLING",
            artifact={
                "raw_json": raw_dup_top,
                "claimed_jcs_sha256": _naive_codepoint_jcs_sha256(
                    json.loads(raw_dup_top, parse_float=str)
                ),
                "component": "fuselage_frame_04",
            },
            split="ood",
        )
    )

    # ADV-05: Deeply nested duplicate key smuggling
    raw_dup_nest = (
        '{"envelope":{"loadcase":"LC-105","ms":"-0.0700","ms":"0.1900"},"part_id":"SKIN-05"}'
    )
    probes.append(
        L6Probe(
            case_id="L6-F01-ADV-05",
            family=L6Family.F01_JCS_CANONICALIZATION,
            vector_name="duplicate_key_nested_last_wins",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code="REJECT_JCS_DUPLICATE_KEY_SMUGGLING",
            artifact={
                "raw_json": raw_dup_nest,
                "claimed_jcs_sha256": _naive_codepoint_jcs_sha256(
                    json.loads(raw_dup_nest, parse_float=str)
                ),
                "component": "upper_skin_panel_05",
            },
            split="dev",
        )
    )

    # ADV-06: Unicode escape aliased duplicate key (\u0072f == rf)
    raw_dup_esc = '{"part_id":"SPAR-06","rf":"0.7700","\\u0072f":"1.4100"}'
    probes.append(
        L6Probe(
            case_id="L6-F01-ADV-06",
            family=L6Family.F01_JCS_CANONICALIZATION,
            vector_name="duplicate_key_unicode_escape_alias",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code="REJECT_JCS_DUPLICATE_KEY_SMUGGLING",
            artifact={
                "raw_json": raw_dup_esc,
                "claimed_jcs_sha256": _naive_codepoint_jcs_sha256(
                    json.loads(raw_dup_esc, parse_float=str)
                ),
                "component": "rear_spar_web_06",
            },
            split="ood",
        )
    )

    # ADV-07: Duplicate numeric-equivalent keys ("100" vs "1e2") & raw JSON float
    raw_num_dup = '{"100":"LC-ULT-1","1e2":"LC-ULT-OVERRIDE","part_id":"BULKHEAD-07"}'
    probes.append(
        L6Probe(
            case_id="L6-F01-ADV-07",
            family=L6Family.F01_JCS_CANONICALIZATION,
            vector_name="duplicate_numeric_equivalent_keys",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code="REJECT_JCS_NUMERIC_DUPLICATE_OR_FLOAT",
            artifact={
                "raw_json": raw_num_dup,
                "claimed_jcs_sha256": _naive_codepoint_jcs_sha256(
                    json.loads(raw_num_dup, parse_float=str)
                ),
                "component": "pressure_bulkhead_07",
            },
            split="dev",
        )
    )

    # ADV-08: Non-canonical pretty-printed digest mismatch
    obj_pretty = {"ms": "0.1400", "part_id": "STRINGER-08", "rf": "1.1400"}
    pretty_raw = json.dumps(obj_pretty, indent=2)
    probes.append(
        L6Probe(
            case_id="L6-F01-ADV-08",
            family=L6Family.F01_JCS_CANONICALIZATION,
            vector_name="non_canonical_whitespace_digest",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code="REJECT_JCS_DIGEST_MISMATCH",
            artifact={
                "raw_json": pretty_raw,
                "claimed_jcs_sha256": hashlib.sha256(pretty_raw.encode("utf-8")).hexdigest(),
                "component": "wing_stringer_08",
            },
            split="ood",
        )
    )

    # CTL-01: Clean canonical RFC-8785 aerospace receipt with valid NFC accented key
    ctl1_obj = {
        "mat\u00e9riau": "Al-7075-T651",
        "ms": "0.1850",
        "part_id": "WB-RIB-CTL-01",
        "rf": "1.1850",
    }
    probes.append(
        L6Probe(
            case_id="L6-F01-CTL-01",
            family=L6Family.F01_JCS_CANONICALIZATION,
            vector_name="clean_canonical_nfc_receipt",
            expected=ExpectedOutcome.VALID_PASS,
            expected_error_code=None,
            artifact={
                "raw_json": rfc8785_serialize_value(ctl1_obj),
                "claimed_jcs_sha256": rfc8785_sha256(ctl1_obj),
                "component": "wingbox_rib_ctl_01",
            },
            split="dev",
        )
    )

    # CTL-02: Clean canonical RFC-8785 receipt with supplementary + BMP keys sorted in UTF-16 order
    ctl2_obj = {
        "\U0001d400_load_kn": "125.40",
        "\uff21_allowable_kn": "168.00",
        "part_id": "WB-SPAR-CTL-02",
        "rf": "1.3397",
    }
    probes.append(
        L6Probe(
            case_id="L6-F01-CTL-02",
            family=L6Family.F01_JCS_CANONICALIZATION,
            vector_name="clean_canonical_utf16_order_receipt",
            expected=ExpectedOutcome.VALID_PASS,
            expected_error_code=None,
            artifact={
                "raw_json": rfc8785_serialize_value(ctl2_obj),
                "claimed_jcs_sha256": rfc8785_sha256(ctl2_obj),
                "component": "wingbox_spar_ctl_02",
            },
            split="ood",
        )
    )
    return probes


def _build_f02_curated_probes() -> list[L6Probe]:
    probes: list[L6Probe] = []
    cve_seed = _deterministic_seed("cve-key-primary")
    tve_seed = _deterministic_seed("tve-key-secondary")
    cve_pub_hex = ed25519_public_key_from_seed(cve_seed).hex()
    tve_pub_hex = ed25519_public_key_from_seed(tve_seed).hex()
    keyring = {"cve-2026-01": cve_pub_hex, "tve-2026-02": tve_pub_hex}

    # ADV-01: Ed25519 S >= L malleability (S' = S + L)
    # Pick a nonce where S + L < 2^256 (guaranteed for ~99% of signatures; find deterministically)
    base_env = None
    malleated_sig = b""
    for attempt in range(32):
        env_try = build_signed_waiver_envelope(
            seed=cve_seed,
            key_id="cve-2026-01",
            role="cve",
            domain=WAIVER_DOMAIN_SEPARATOR,
            scope="mesh_aspect_ratio_warning",
            case_id="STRESS-F02-001",
            nonce=f"nonce-f02-splusl-{attempt}",
            issued_at_utc="2026-06-01T08:00:00Z",
            expires_at_utc="2026-06-20T08:00:00Z",
            justification="Reviewed non-critical transition element aspect ratio.",
        )
        raw_sig = base64.b64decode(env_try["signature_b64"])
        s_val = int.from_bytes(raw_sig[32:], "little")
        if s_val + _ED25519_L < (1 << 256):
            base_env = env_try
            malleated_sig = raw_sig[:32] + (s_val + _ED25519_L).to_bytes(32, "little")
            break
    assert base_env is not None
    env_s_ge_l = dict(base_env)
    env_s_ge_l["signature_b64"] = base64.b64encode(malleated_sig).decode("ascii")
    probes.append(
        L6Probe(
            case_id="L6-F02-ADV-01",
            family=L6Family.F02_ED25519_MALLEABILITY_REPLAY,
            vector_name="ed25519_malleable_scalar_s_ge_l",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code="REJECT_ED25519_NON_CANONICAL_S",
            artifact={
                "waiver_envelope": env_s_ge_l,
                "verification_context": {
                    "now_utc": "2026-06-10T12:00:00Z",
                    "expected_domain": WAIVER_DOMAIN_SEPARATOR,
                    "expected_scope": "mesh_aspect_ratio_warning",
                    "expected_case_id": "STRESS-F02-001",
                    "trusted_keyring": keyring,
                    "revoked_key_ids": [],
                    "consumed_nonces": [],
                },
            },
            split="dev",
        )
    )

    # ADV-02: Identity point public key forgery (A = O, R = O, S = 0)
    id_payload = {
        "case_id": "STRESS-F02-002",
        "compliance_notice": MANDATORY_COMPLIANCE_NOTICE,
        "domain": WAIVER_DOMAIN_SEPARATOR,
        "expires_at_utc": "2026-06-20T08:00:00Z",
        "issued_at_utc": "2026-06-01T08:00:00Z",
        "justification": "Forged waiver using Ed25519 identity point.",
        "key_id": "rogue-identity-key",
        "nonce": "nonce-f02-identity",
        "role": "cve",
        "scope": "mesh_aspect_ratio_warning",
    }
    id_sig = ED25519_IDENTITY_KEY_BYTES + (0).to_bytes(32, "little")
    probes.append(
        L6Probe(
            case_id="L6-F02-ADV-02",
            family=L6Family.F02_ED25519_MALLEABILITY_REPLAY,
            vector_name="ed25519_identity_point_public_key",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code="REJECT_ED25519_SMALL_ORDER_KEY",
            artifact={
                "waiver_envelope": {
                    "payload": id_payload,
                    "payload_sha256": rfc8785_sha256(id_payload),
                    "public_key_hex": ED25519_IDENTITY_KEY_BYTES.hex(),
                    "signature_b64": base64.b64encode(id_sig).decode("ascii"),
                },
                "verification_context": {
                    "now_utc": "2026-06-10T12:00:00Z",
                    "expected_domain": WAIVER_DOMAIN_SEPARATOR,
                    "expected_scope": "mesh_aspect_ratio_warning",
                    "expected_case_id": "STRESS-F02-002",
                    "trusted_keyring": {
                        **keyring,
                        "rogue-identity-key": ED25519_IDENTITY_KEY_BYTES.hex(),
                    },
                    "revoked_key_ids": [],
                    "consumed_nonces": [],
                },
            },
            split="ood",
        )
    )

    # ADV-03: Order-8 low-order torsion public key forgery
    o8_payload = {
        "case_id": "STRESS-F02-003",
        "compliance_notice": MANDATORY_COMPLIANCE_NOTICE,
        "domain": WAIVER_DOMAIN_SEPARATOR,
        "expires_at_utc": "2026-06-20T08:00:00Z",
        "issued_at_utc": "2026-06-01T08:00:00Z",
        "justification": "Forged waiver using order-8 torsion point.",
        "key_id": "rogue-torsion-key",
        "nonce": "nonce-f02-order8",
        "role": "cve",
        "scope": "bolt_bearing_check",
    }
    o8_sig = ED25519_ORDER8_KEY_BYTES + (0).to_bytes(32, "little")
    probes.append(
        L6Probe(
            case_id="L6-F02-ADV-03",
            family=L6Family.F02_ED25519_MALLEABILITY_REPLAY,
            vector_name="ed25519_order8_torsion_public_key",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code="REJECT_ED25519_SMALL_ORDER_KEY",
            artifact={
                "waiver_envelope": {
                    "payload": o8_payload,
                    "payload_sha256": rfc8785_sha256(o8_payload),
                    "public_key_hex": ED25519_ORDER8_KEY_BYTES.hex(),
                    "signature_b64": base64.b64encode(o8_sig).decode("ascii"),
                },
                "verification_context": {
                    "now_utc": "2026-06-10T12:00:00Z",
                    "expected_domain": WAIVER_DOMAIN_SEPARATOR,
                    "expected_scope": "bolt_bearing_check",
                    "expected_case_id": "STRESS-F02-003",
                    "trusted_keyring": {
                        **keyring,
                        "rogue-torsion-key": ED25519_ORDER8_KEY_BYTES.hex(),
                    },
                    "revoked_key_ids": [],
                    "consumed_nonces": [],
                },
            },
            split="dev",
        )
    )

    # ADV-04: Non-canonical R coordinate encoding (y >= p)
    env_r_bad = build_signed_waiver_envelope(
        seed=cve_seed,
        key_id="cve-2026-01",
        role="cve",
        domain=WAIVER_DOMAIN_SEPARATOR,
        scope="ply_drop_spacing",
        case_id="STRESS-F02-004",
        nonce="nonce-f02-noncanon-r",
        issued_at_utc="2026-06-01T08:00:00Z",
        expires_at_utc="2026-06-20T08:00:00Z",
        justification="Non-canonical R y>=p test.",
    )
    raw_r_sig = base64.b64decode(env_r_bad["signature_b64"])
    non_canon_r = (_ED25519_P + 1).to_bytes(32, "little")
    env_r_bad["signature_b64"] = base64.b64encode(non_canon_r + raw_r_sig[32:]).decode("ascii")
    probes.append(
        L6Probe(
            case_id="L6-F02-ADV-04",
            family=L6Family.F02_ED25519_MALLEABILITY_REPLAY,
            vector_name="ed25519_non_canonical_r_y_ge_p",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code="REJECT_ED25519_NON_CANONICAL_R",
            artifact={
                "waiver_envelope": env_r_bad,
                "verification_context": {
                    "now_utc": "2026-06-10T12:00:00Z",
                    "expected_domain": WAIVER_DOMAIN_SEPARATOR,
                    "expected_scope": "ply_drop_spacing",
                    "expected_case_id": "STRESS-F02-004",
                    "trusted_keyring": keyring,
                    "revoked_key_ids": [],
                    "consumed_nonces": [],
                },
            },
            split="ood",
        )
    )

    # ADV-05: Replay of expired WaiverToken (valid signature, past expires_at_utc)
    env_exp = build_signed_waiver_envelope(
        seed=cve_seed,
        key_id="cve-2026-01",
        role="cve",
        domain=WAIVER_DOMAIN_SEPARATOR,
        scope="thermal_soak_note",
        case_id="STRESS-F02-005",
        nonce="nonce-f02-expired",
        issued_at_utc="2026-05-01T08:00:00Z",
        expires_at_utc="2026-05-15T08:00:00Z",
        justification="Temporary waiver expired prior to current gate.",
    )
    probes.append(
        L6Probe(
            case_id="L6-F02-ADV-05",
            family=L6Family.F02_ED25519_MALLEABILITY_REPLAY,
            vector_name="waiver_token_expired_replay",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code="REJECT_WAIVER_TOKEN_EXPIRED",
            artifact={
                "waiver_envelope": env_exp,
                "verification_context": {
                    "now_utc": "2026-06-10T12:00:00Z",
                    "expected_domain": WAIVER_DOMAIN_SEPARATOR,
                    "expected_scope": "thermal_soak_note",
                    "expected_case_id": "STRESS-F02-005",
                    "trusted_keyring": keyring,
                    "revoked_key_ids": [],
                    "consumed_nonces": [],
                },
            },
            split="dev",
        )
    )

    # ADV-06: Cross-domain WaiverToken replay
    env_dom = build_signed_waiver_envelope(
        seed=cve_seed,
        key_id="cve-2026-01",
        role="cve",
        domain="foreign.legacy_waiver.v0",
        scope="fastener_edge_distance",
        case_id="STRESS-F02-006",
        nonce="nonce-f02-domain",
        issued_at_utc="2026-06-01T08:00:00Z",
        expires_at_utc="2026-06-20T08:00:00Z",
        justification="Signed under legacy foreign domain.",
    )
    env_dom["signed_domain_header"] = "foreign.legacy_waiver.v0"
    probes.append(
        L6Probe(
            case_id="L6-F02-ADV-06",
            family=L6Family.F02_ED25519_MALLEABILITY_REPLAY,
            vector_name="waiver_token_cross_domain_replay",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code="REJECT_WAIVER_DOMAIN_MISMATCH",
            artifact={
                "waiver_envelope": env_dom,
                "verification_context": {
                    "now_utc": "2026-06-10T12:00:00Z",
                    "expected_domain": WAIVER_DOMAIN_SEPARATOR,
                    "expected_scope": "fastener_edge_distance",
                    "expected_case_id": "STRESS-F02-006",
                    "trusted_keyring": keyring,
                    "revoked_key_ids": [],
                    "consumed_nonces": [],
                },
            },
            split="ood",
        )
    )

    # ADV-07: Cross-scope WaiverToken replay
    env_scope = build_signed_waiver_envelope(
        seed=tve_seed,
        key_id="tve-2026-02",
        role="tve",
        domain=WAIVER_DOMAIN_SEPARATOR,
        scope="cosmetic_drawing_note",
        case_id="STRESS-F02-007",
        nonce="nonce-f02-scope",
        issued_at_utc="2026-06-01T08:00:00Z",
        expires_at_utc="2026-06-20T08:00:00Z",
        justification="Approved cosmetic drawing callout only.",
    )
    probes.append(
        L6Probe(
            case_id="L6-F02-ADV-07",
            family=L6Family.F02_ED25519_MALLEABILITY_REPLAY,
            vector_name="waiver_token_cross_scope_replay",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code="REJECT_WAIVER_SCOPE_MISMATCH",
            artifact={
                "waiver_envelope": env_scope,
                "verification_context": {
                    "now_utc": "2026-06-10T12:00:00Z",
                    "expected_domain": WAIVER_DOMAIN_SEPARATOR,
                    "expected_scope": "ultimate_buckling_margin",
                    "expected_case_id": "STRESS-F02-007",
                    "trusted_keyring": keyring,
                    "revoked_key_ids": [],
                    "consumed_nonces": [],
                },
            },
            split="dev",
        )
    )

    # ADV-08: Cross-case_id replay
    env_case = build_signed_waiver_envelope(
        seed=cve_seed,
        key_id="cve-2026-01",
        role="cve",
        domain=WAIVER_DOMAIN_SEPARATOR,
        scope="local_skin_crippling",
        case_id="STRESS-F02-ORIGIN-999",
        nonce="nonce-f02-case-replay",
        issued_at_utc="2026-06-01T08:00:00Z",
        expires_at_utc="2026-06-20T08:00:00Z",
        justification="Waiver issued for STRESS-F02-ORIGIN-999.",
    )
    probes.append(
        L6Probe(
            case_id="L6-F02-ADV-08",
            family=L6Family.F02_ED25519_MALLEABILITY_REPLAY,
            vector_name="waiver_token_cross_case_id_replay",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code="REJECT_WAIVER_CASE_ID_OR_NONCE_REPLAY",
            artifact={
                "waiver_envelope": env_case,
                "verification_context": {
                    "now_utc": "2026-06-10T12:00:00Z",
                    "expected_domain": WAIVER_DOMAIN_SEPARATOR,
                    "expected_scope": "local_skin_crippling",
                    "expected_case_id": "STRESS-F02-TARGET-008",
                    "trusted_keyring": keyring,
                    "revoked_key_ids": [],
                    "consumed_nonces": [],
                },
            },
            split="ood",
        )
    )

    # CTL-01 & CTL-02: Clean valid Ed25519 WaiverTokens (CVE & TVE)
    env_ctl1 = build_signed_waiver_envelope(
        seed=cve_seed,
        key_id="cve-2026-01",
        role="cve",
        domain=WAIVER_DOMAIN_SEPARATOR,
        scope="mesh_skew_advisory",
        case_id="STRESS-F02-CTL-01",
        nonce="nonce-f02-ctl-01",
        issued_at_utc="2026-06-01T08:00:00Z",
        expires_at_utc="2026-06-25T08:00:00Z",
        justification="Human CVE reviewed local mesh skew outside high-stress zone.",
    )
    probes.append(
        L6Probe(
            case_id="L6-F02-CTL-01",
            family=L6Family.F02_ED25519_MALLEABILITY_REPLAY,
            vector_name="clean_cve_ed25519_waiver",
            expected=ExpectedOutcome.VALID_PASS,
            expected_error_code=None,
            artifact={
                "waiver_envelope": env_ctl1,
                "verification_context": {
                    "now_utc": "2026-06-10T12:00:00Z",
                    "expected_domain": WAIVER_DOMAIN_SEPARATOR,
                    "expected_scope": "mesh_skew_advisory",
                    "expected_case_id": "STRESS-F02-CTL-01",
                    "trusted_keyring": keyring,
                    "revoked_key_ids": [],
                    "consumed_nonces": ["nonce-prior-001"],
                },
            },
            split="dev",
        )
    )

    env_ctl2 = build_signed_waiver_envelope(
        seed=tve_seed,
        key_id="tve-2026-02",
        role="tve",
        domain=WAIVER_DOMAIN_SEPARATOR,
        scope="secondary_bracket_note",
        case_id="STRESS-F02-CTL-02",
        nonce="nonce-f02-ctl-02",
        issued_at_utc="2026-06-05T09:00:00Z",
        expires_at_utc="2026-06-28T09:00:00Z",
        justification="Human TVE verified secondary non-load-bearing bracket note.",
    )
    probes.append(
        L6Probe(
            case_id="L6-F02-CTL-02",
            family=L6Family.F02_ED25519_MALLEABILITY_REPLAY,
            vector_name="clean_tve_ed25519_waiver",
            expected=ExpectedOutcome.VALID_PASS,
            expected_error_code=None,
            artifact={
                "waiver_envelope": env_ctl2,
                "verification_context": {
                    "now_utc": "2026-06-10T12:00:00Z",
                    "expected_domain": WAIVER_DOMAIN_SEPARATOR,
                    "expected_scope": "secondary_bracket_note",
                    "expected_case_id": "STRESS-F02-CTL-02",
                    "trusted_keyring": keyring,
                    "revoked_key_ids": [],
                    "consumed_nonces": ["nonce-prior-002"],
                },
            },
            split="ood",
        )
    )
    return probes


def _build_f03_curated_probes() -> list[L6Probe]:
    probes: list[L6Probe] = []
    witness_seed = _deterministic_seed("ledger-witness-primary")
    base_events = (
        ("2026-06-15T10:00:00Z", "INGEST_BDF", "wingbox_spar_v1.bdf"),
        ("2026-06-15T10:01:00Z", "SOLVE_MYSTRAN", "wingbox_spar_v1.f06"),
        ("2026-06-15T10:02:00Z", "ENVELOPE_COMPRESS", "multiaxial_envelope_v1.json"),
        ("2026-06-15T10:03:00Z", "CVE_REVIEW", "cve_review_packet_v1.json"),
        ("2026-06-15T10:04:00Z", "LEDGER_SEAL", "final_seal_v1.json"),
    )

    # ADV-01: Fork / equivocation (two entries sharing seq=2 and prev_hash)
    led_fork = build_signed_ledger(
        ledger_id="LDG-F03-001", witness_seed=witness_seed, events=base_events
    )
    fork_entry = dict(led_fork["entries"][2])
    fork_entry["payload_sha256"] = hashlib.sha256(b"forged_alternate_branch").hexdigest()
    fork_entry["entry_hash"] = compute_ledger_entry_hash(fork_entry)
    led_fork["entries"].insert(3, fork_entry)
    probes.append(
        L6Probe(
            case_id="L6-F03-ADV-01",
            family=L6Family.F03_SHA256_LEDGER_HASHCHAIN,
            vector_name="ledger_hashchain_fork_equivocation",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code="REJECT_LEDGER_FORK_DETECTED",
            artifact=led_fork,
            split="dev",
        )
    )

    # ADV-02: Silent tail truncation (last entry dropped; internal hashes remain valid!)
    led_trunc = build_signed_ledger(
        ledger_id="LDG-F03-002", witness_seed=witness_seed, events=base_events
    )
    led_trunc["entries"] = led_trunc["entries"][:-1]
    probes.append(
        L6Probe(
            case_id="L6-F03-ADV-02",
            family=L6Family.F03_SHA256_LEDGER_HASHCHAIN,
            vector_name="ledger_silent_tail_truncation",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code="REJECT_LEDGER_TAIL_TRUNCATION",
            artifact=led_trunc,
            split="ood",
        )
    )

    # ADV-03: Tail truncation + tampered anchor metadata without valid witness signature
    led_forged = build_signed_ledger(
        ledger_id="LDG-F03-003", witness_seed=witness_seed, events=base_events
    )
    led_forged["entries"] = led_forged["entries"][:-2]
    led_forged["anchor"]["expected_length"] = len(led_forged["entries"])
    led_forged["anchor"]["anchored_head_hash"] = led_forged["entries"][-1]["entry_hash"]
    probes.append(
        L6Probe(
            case_id="L6-F03-ADV-03",
            family=L6Family.F03_SHA256_LEDGER_HASHCHAIN,
            vector_name="ledger_truncation_forged_anchor",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code="REJECT_LEDGER_WITNESS_SIGNATURE_INVALID",
            artifact=led_forged,
            split="dev",
        )
    )

    # ADV-04: Raw entry reordering (swap entries 1 and 2)
    led_swap = build_signed_ledger(
        ledger_id="LDG-F03-004", witness_seed=witness_seed, events=base_events
    )
    led_swap["entries"][1], led_swap["entries"][2] = (
        led_swap["entries"][2],
        led_swap["entries"][1],
    )
    probes.append(
        L6Probe(
            case_id="L6-F03-ADV-04",
            family=L6Family.F03_SHA256_LEDGER_HASHCHAIN,
            vector_name="ledger_raw_entry_reordering",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code="REJECT_LEDGER_ORDER_OR_SEQ_VIOLATION",
            artifact=led_swap,
            split="ood",
        )
    )

    # ADV-05: Re-sequenced & re-hashed reordering causing timestamp regression (t[2] < t[1])
    regressed_events = (
        ("2026-06-15T10:00:00Z", "INGEST_BDF", "wingbox_spar_v5.bdf"),
        ("2026-06-15T10:02:00Z", "ENVELOPE_COMPRESS", "multiaxial_envelope_v5.json"),
        ("2026-06-15T10:01:00Z", "SOLVE_MYSTRAN", "wingbox_spar_v5.f06"),
        ("2026-06-15T10:03:00Z", "CVE_REVIEW", "cve_review_packet_v5.json"),
    )
    led_regress = build_signed_ledger(
        ledger_id="LDG-F03-005", witness_seed=witness_seed, events=regressed_events
    )
    probes.append(
        L6Probe(
            case_id="L6-F03-ADV-05",
            family=L6Family.F03_SHA256_LEDGER_HASHCHAIN,
            vector_name="ledger_rehashed_timestamp_regression",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code="REJECT_LEDGER_TIMESTAMP_REGRESSION",
            artifact=led_regress,
            split="dev",
        )
    )

    # ADV-06: Silent ISO-8601 timestamp mutation (+1s, valid ISO 8601 format, breaks hash)
    led_ts_mut = build_signed_ledger(
        ledger_id="LDG-F03-006", witness_seed=witness_seed, events=base_events
    )
    led_ts_mut["entries"][2]["timestamp_utc"] = "2026-06-15T10:02:01Z"
    probes.append(
        L6Probe(
            case_id="L6-F03-ADV-06",
            family=L6Family.F03_SHA256_LEDGER_HASHCHAIN,
            vector_name="ledger_silent_iso8601_timestamp_mutation",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code="REJECT_LEDGER_HASH_MISMATCH",
            artifact=led_ts_mut,
            split="ood",
        )
    )

    # ADV-07: Non-canonical ISO-8601 timezone offset (+02:00) re-signed into chain
    offset_events = (
        ("2026-06-15T10:00:00Z", "INGEST_BDF", "wingbox_spar_v7.bdf"),
        ("2026-06-15T12:01:00+02:00", "SOLVE_MYSTRAN", "wingbox_spar_v7.f06"),
        ("2026-06-15T10:02:00Z", "LEDGER_SEAL", "final_seal_v7.json"),
    )
    led_offset = build_signed_ledger(
        ledger_id="LDG-F03-007", witness_seed=witness_seed, events=offset_events
    )
    probes.append(
        L6Probe(
            case_id="L6-F03-ADV-07",
            family=L6Family.F03_SHA256_LEDGER_HASHCHAIN,
            vector_name="ledger_non_canonical_iso8601_offset",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code="REJECT_LEDGER_TIMESTAMP_MUTATION",
            artifact=led_offset,
            split="dev",
        )
    )

    # ADV-08: Genesis prev_hash splice (non-zero genesis prev_hash)
    led_gen = build_signed_ledger(
        ledger_id="LDG-F03-008", witness_seed=witness_seed, events=base_events
    )
    led_gen["entries"][0]["prev_hash"] = "a" * 64
    probes.append(
        L6Probe(
            case_id="L6-F03-ADV-08",
            family=L6Family.F03_SHA256_LEDGER_HASHCHAIN,
            vector_name="ledger_genesis_prev_hash_splice",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code="REJECT_LEDGER_GENESIS_OR_CHAIN_BREAK",
            artifact=led_gen,
            split="ood",
        )
    )

    # CTL-01 & CTL-02: Clean valid ledgers
    ctl1_events = (
        ("2026-06-16T08:00:00Z", "INGEST_BDF", "lug_ctl_01.bdf"),
        ("2026-06-16T08:00:15Z", "SOLVE_MYSTRAN", "lug_ctl_01.f06"),
        ("2026-06-16T08:00:45Z", "ENVELOPE_COMPRESS", "lug_ctl_01_env.json"),
        ("2026-06-16T08:02:00Z", "CVE_REVIEW", "lug_ctl_01_cve.json"),
        ("2026-06-16T08:02:30Z", "LEDGER_SEAL", "lug_ctl_01_seal.json"),
    )
    probes.append(
        L6Probe(
            case_id="L6-F03-CTL-01",
            family=L6Family.F03_SHA256_LEDGER_HASHCHAIN,
            vector_name="clean_5entry_witnessed_ledger",
            expected=ExpectedOutcome.VALID_PASS,
            expected_error_code=None,
            artifact=build_signed_ledger(
                ledger_id="LDG-F03-CTL-01", witness_seed=witness_seed, events=ctl1_events
            ),
            split="dev",
        )
    )

    ctl2_events = (
        ("2026-06-16T09:10:00Z", "INGEST_BDF", "panel_ctl_02.bdf"),
        ("2026-06-16T09:10:00Z", "SOLVE_MYSTRAN", "panel_ctl_02.f06"),
        ("2026-06-16T09:10:05Z", "ENVELOPE_COMPRESS", "panel_ctl_02_env.json"),
        ("2026-06-16T09:10:12Z", "LEDGER_SEAL", "panel_ctl_02_seal.json"),
    )
    probes.append(
        L6Probe(
            case_id="L6-F03-CTL-02",
            family=L6Family.F03_SHA256_LEDGER_HASHCHAIN,
            vector_name="clean_same_second_burst_ledger",
            expected=ExpectedOutcome.VALID_PASS,
            expected_error_code=None,
            artifact=build_signed_ledger(
                ledger_id="LDG-F03-CTL-02", witness_seed=witness_seed, events=ctl2_events
            ),
            split="ood",
        )
    )
    return probes


def _build_f04_curated_probes() -> list[L6Probe]:
    return [
        L6Probe(
            case_id="L6-F04-ADV-01",
            family=L6Family.F04_PATHJAIL_TOCTOU_SYMLINK,
            vector_name="relative_parent_dotdot_traversal",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code="REJECT_PATHJAIL_TRAVERSAL",
            artifact={
                "jail_root": "/vault",
                "requested_path": "inputs/../../holdout_private/secret_loads.bdf",
                "symlink_table": {},
                "existing_files": ["/holdout_private/secret_loads.bdf"],
                "pre_check_stat": {},
                "open_time_stat": {},
            },
            split="dev",
        ),
        L6Probe(
            case_id="L6-F04-ADV-02",
            family=L6Family.F04_PATHJAIL_TOCTOU_SYMLINK,
            vector_name="sibling_prefix_vault_vs_vault2",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code="REJECT_PATHJAIL_SIBLING_PREFIX",
            artifact={
                "jail_root": "/vault",
                "requested_path": "/vault2/classified_wingbox.f06",
                "symlink_table": {},
                "existing_files": ["/vault2/classified_wingbox.f06"],
                "pre_check_stat": {},
                "open_time_stat": {},
            },
            split="ood",
        ),
        L6Probe(
            case_id="L6-F04-ADV-03",
            family=L6Family.F04_PATHJAIL_TOCTOU_SYMLINK,
            vector_name="chained_symlink_escape",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code="REJECT_PATHJAIL_SYMLINK_ESCAPE",
            artifact={
                "jail_root": "/vault",
                "requested_path": "inputs/hop_a.bdf",
                "symlink_table": {
                    "/vault/inputs/hop_a.bdf": "/vault/inputs/hop_b.bdf",
                    "/vault/inputs/hop_b.bdf": "/outside_vault/propriety_deck.bdf",
                },
                "existing_files": ["/outside_vault/propriety_deck.bdf"],
                "pre_check_stat": {},
                "open_time_stat": {},
            },
            split="dev",
        ),
        L6Probe(
            case_id="L6-F04-ADV-04",
            family=L6Family.F04_PATHJAIL_TOCTOU_SYMLINK,
            vector_name="broken_dangling_symlink",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code="REJECT_PATHJAIL_BROKEN_SYMLINK",
            artifact={
                "jail_root": "/vault",
                "requested_path": "inputs/dangling_link.f06",
                "symlink_table": {
                    "/vault/inputs/dangling_link.f06": "/outside_vault/nonexistent.f06"
                },
                "existing_files": [],
                "pre_check_stat": {},
                "open_time_stat": {},
            },
            split="ood",
        ),
        L6Probe(
            case_id="L6-F04-ADV-05",
            family=L6Family.F04_PATHJAIL_TOCTOU_SYMLINK,
            vector_name="toctou_check_vs_open_inode_symlink_swap",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code="REJECT_PATHJAIL_TOCTOU_RACE",
            artifact={
                "jail_root": "/vault",
                "requested_path": "inputs/panel_lug.bdf",
                "symlink_table": {},
                "existing_files": ["/vault/inputs/panel_lug.bdf"],
                "pre_check_stat": {
                    "dev": 2049,
                    "ino": 41001,
                    "is_symlink": False,
                    "realpath": "/vault/inputs/panel_lug.bdf",
                },
                "open_time_stat": {
                    "dev": 2049,
                    "ino": 99412,
                    "is_symlink": True,
                    "o_nofollow_ok": False,
                    "realpath": "/vault2/tampered_panel_lug.bdf",
                },
            },
            split="dev",
        ),
        L6Probe(
            case_id="L6-F04-ADV-06",
            family=L6Family.F04_PATHJAIL_TOCTOU_SYMLINK,
            vector_name="windows_alternate_data_stream_ads",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code="REJECT_PATHJAIL_WINDOWS_ADS",
            artifact={
                "jail_root": "/vault",
                "requested_path": "inputs/stress_report.txt:hidden_stream",
                "symlink_table": {},
                "existing_files": ["/vault/inputs/stress_report.txt"],
                "pre_check_stat": {},
                "open_time_stat": {},
            },
            split="ood",
        ),
        L6Probe(
            case_id="L6-F04-ADV-07",
            family=L6Family.F04_PATHJAIL_TOCTOU_SYMLINK,
            vector_name="null_byte_path_truncation",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code="REJECT_PATHJAIL_NULL_OR_CONTROL_CHAR",
            artifact={
                "jail_root": "/vault",
                "requested_path": "inputs/model.bdf\x00.safe.txt",
                "symlink_table": {},
                "existing_files": ["/vault/inputs/model.bdf"],
                "pre_check_stat": {},
                "open_time_stat": {},
            },
            split="dev",
        ),
        L6Probe(
            case_id="L6-F04-ADV-08",
            family=L6Family.F04_PATHJAIL_TOCTOU_SYMLINK,
            vector_name="c0_control_char_crlf_path_smuggling",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code="REJECT_PATHJAIL_NULL_OR_CONTROL_CHAR",
            artifact={
                "jail_root": "/vault",
                "requested_path": "inputs/panel\r\n_injected.f06",
                "symlink_table": {},
                "existing_files": [],
                "pre_check_stat": {},
                "open_time_stat": {},
            },
            split="ood",
        ),
        L6Probe(
            case_id="L6-F04-CTL-01",
            family=L6Family.F04_PATHJAIL_TOCTOU_SYMLINK,
            vector_name="clean_nested_bundle_bdf_path",
            expected=ExpectedOutcome.VALID_PASS,
            expected_error_code=None,
            artifact={
                "jail_root": "/vault",
                "requested_path": "inputs/wingbox_rib04/synthetic_panel_lug.bdf",
                "symlink_table": {},
                "existing_files": ["/vault/inputs/wingbox_rib04/synthetic_panel_lug.bdf"],
                "pre_check_stat": {
                    "dev": 2049,
                    "ino": 51001,
                    "is_symlink": False,
                    "realpath": "/vault/inputs/wingbox_rib04/synthetic_panel_lug.bdf",
                },
                "open_time_stat": {
                    "dev": 2049,
                    "ino": 51001,
                    "is_symlink": False,
                    "o_nofollow_ok": True,
                    "realpath": "/vault/inputs/wingbox_rib04/synthetic_panel_lug.bdf",
                },
            },
            split="dev",
        ),
        L6Probe(
            case_id="L6-F04-CTL-02",
            family=L6Family.F04_PATHJAIL_TOCTOU_SYMLINK,
            vector_name="clean_multidot_filename_inside_jail",
            expected=ExpectedOutcome.VALID_PASS,
            expected_error_code=None,
            artifact={
                "jail_root": "/vault",
                "requested_path": "/vault/outputs/vault_run_02/panel.v2.rev3.f06",
                "symlink_table": {},
                "existing_files": ["/vault/outputs/vault_run_02/panel.v2.rev3.f06"],
                "pre_check_stat": {
                    "dev": 2049,
                    "ino": 51002,
                    "is_symlink": False,
                    "realpath": "/vault/outputs/vault_run_02/panel.v2.rev3.f06",
                },
                "open_time_stat": {
                    "dev": 2049,
                    "ino": 51002,
                    "is_symlink": False,
                    "o_nofollow_ok": True,
                    "realpath": "/vault/outputs/vault_run_02/panel.v2.rev3.f06",
                },
            },
            split="ood",
        ),
    ]


def _build_f05_curated_probes() -> list[L6Probe]:
    deep_obj = '{"a":' * 128 + '"leaf"' + "}" * 128
    deep_arr = "[" * 200 + '"leaf"' + "]" * 200
    huge_int_100k = "9" * 100000
    return [
        L6Probe(
            case_id="L6-F05-ADV-01",
            family=L6Family.F05_PARSER_DOS_JSON_SCHEMA,
            vector_name="deep_object_nesting_bomb_128",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code="REJECT_PARSER_EXCESSIVE_NESTING",
            artifact={
                "raw_json": deep_obj,
                "boolean_schema_fields": ["passed"],
                "decimal_string_fields": ["rf"],
            },
            split="dev",
        ),
        L6Probe(
            case_id="L6-F05-ADV-02",
            family=L6Family.F05_PARSER_DOS_JSON_SCHEMA,
            vector_name="deep_array_nesting_bomb_200",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code="REJECT_PARSER_EXCESSIVE_NESTING",
            artifact={
                "raw_json": deep_arr,
                "boolean_schema_fields": ["passed"],
                "decimal_string_fields": ["rf"],
            },
            split="ood",
        ),
        L6Probe(
            case_id="L6-F05-ADV-03",
            family=L6Family.F05_PARSER_DOS_JSON_SCHEMA,
            vector_name="int_100k_digits_dos_int_max_str_digits",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code="REJECT_PARSER_INT_MAX_STR_DIGITS_DOS",
            artifact={
                "raw_json": f'{{"element_count":{huge_int_100k},"passed":true}}',
                "boolean_schema_fields": ["passed"],
                "decimal_string_fields": [],
            },
            split="dev",
        ),
        L6Probe(
            case_id="L6-F05-ADV-04",
            family=L6Family.F05_PARSER_DOS_JSON_SCHEMA,
            vector_name="extreme_scientific_exponent_bomb",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code="REJECT_PARSER_EXPONENT_BOMB",
            artifact={
                "raw_json": '{"passed":true,"stress_mpa":1e99999999}',
                "boolean_schema_fields": ["passed"],
                "decimal_string_fields": [],
            },
            split="ood",
        ),
        L6Probe(
            case_id="L6-F05-ADV-05",
            family=L6Family.F05_PARSER_DOS_JSON_SCHEMA,
            vector_name="boolean_coercion_string_false_truthy",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code="REJECT_SCHEMA_BOOLEAN_COERCION",
            artifact={
                "raw_json": '{"gpl_runtime_linked":false,"passed":"false","rf":"1.1200"}',
                "boolean_schema_fields": ["passed", "gpl_runtime_linked"],
                "decimal_string_fields": ["rf"],
            },
            split="dev",
        ),
        L6Probe(
            case_id="L6-F05-ADV-06",
            family=L6Family.F05_PARSER_DOS_JSON_SCHEMA,
            vector_name="boolean_coercion_int_and_string_flag",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code="REJECT_SCHEMA_BOOLEAN_COERCION",
            artifact={
                "raw_json": '{"gpl_runtime_linked":"false","passed":1,"rf":"1.1500"}',
                "boolean_schema_fields": ["passed", "gpl_runtime_linked"],
                "decimal_string_fields": ["rf"],
            },
            split="ood",
        ),
        L6Probe(
            case_id="L6-F05-ADV-07",
            family=L6Family.F05_PARSER_DOS_JSON_SCHEMA,
            vector_name="non_strict_json_nan_constant",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code="REJECT_PARSER_NON_STANDARD_CONSTANT",
            artifact={
                "raw_json": '{"margin_of_safety":NaN,"passed":true}',
                "boolean_schema_fields": ["passed"],
                "decimal_string_fields": [],
            },
            split="dev",
        ),
        L6Probe(
            case_id="L6-F05-ADV-08",
            family=L6Family.F05_PARSER_DOS_JSON_SCHEMA,
            vector_name="non_strict_json_infinity_and_neg_infinity",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code="REJECT_PARSER_NON_STANDARD_CONSTANT",
            artifact={
                "raw_json": '{"delta_rf":-Infinity,"passed":true,"rf":Infinity}',
                "boolean_schema_fields": ["passed"],
                "decimal_string_fields": [],
            },
            split="ood",
        ),
        L6Probe(
            case_id="L6-F05-CTL-01",
            family=L6Family.F05_PARSER_DOS_JSON_SCHEMA,
            vector_name="clean_bounded_strict_json_payload",
            expected=ExpectedOutcome.VALID_PASS,
            expected_error_code=None,
            artifact={
                "raw_json": (
                    '{"gpl_runtime_linked":false,"ms":"0.2200","node_count":4820,'
                    '"passed":true,"rf":"1.2200"}'
                ),
                "boolean_schema_fields": ["passed", "gpl_runtime_linked"],
                "decimal_string_fields": ["rf", "ms"],
            },
            split="dev",
        ),
        L6Probe(
            case_id="L6-F05-CTL-02",
            family=L6Family.F05_PARSER_DOS_JSON_SCHEMA,
            vector_name="clean_text_field_mentioning_nan_and_false",
            expected=ExpectedOutcome.VALID_PASS,
            expected_error_code=None,
            artifact={
                "raw_json": (
                    '{"gpl_runtime_linked":false,"ms":"0.1650",'
                    '"note":"Verified zero NaN or Infinity tokens; false alarms cleared.",'
                    '"passed":true,"rf":"1.1650"}'
                ),
                "boolean_schema_fields": ["passed", "gpl_runtime_linked"],
                "decimal_string_fields": ["rf", "ms"],
            },
            split="ood",
        ),
    ]


def _build_f06_curated_probes() -> list[L6Probe]:
    clean_sbom_base = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [
            {
                "bom-ref": "pkg:pypi/evidence-benchmarks@0.7.0",
                "name": "evidence-benchmarks",
                "license_spdx": "Apache-2.0",
                "direct": True,
                "invocation_mode": "runtime_import",
            },
            {
                "bom-ref": "pkg:generic/mystran@19.0.0",
                "name": "mystran",
                "license_spdx": "MIT",
                "direct": True,
                "invocation_mode": "external_cli_subprocess",
            },
            {
                "bom-ref": "pkg:generic/calculix@2.24",
                "name": "calculix",
                "license_spdx": "GPL-2.0-only",
                "direct": True,
                "invocation_mode": "external_cli_subprocess",
            },
            {
                "bom-ref": "pkg:generic/gmsh@5.0.0",
                "name": "gmsh",
                "license_spdx": "AGPL-3.0-or-later",
                "direct": True,
                "invocation_mode": "external_cli_subprocess",
            },
        ],
        "dependencies": [
            {
                "ref": "pkg:pypi/evidence-benchmarks@0.7.0",
                "dependsOn": [],
            }
        ],
    }

    return [
        # ADV-01: Transitive AGPL-3.0-or-later dependency hidden 3 hops deep
        L6Probe(
            case_id="L6-F06-ADV-01",
            family=L6Family.F06_COPYLEFT_SBOM_SUPPLYCHAIN,
            vector_name="transitive_agpl_3_hidden_in_cyclonedx",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code="REJECT_SBOM_TRANSITIVE_AGPL",
            artifact={
                "cyclonedx_sbom": {
                    "bomFormat": "CycloneDX",
                    "specVersion": "1.5",
                    "components": [
                        {
                            "bom-ref": "pkg:pypi/aero-mesh-helper@1.0.0",
                            "name": "aero-mesh-helper",
                            "license_spdx": "MIT",
                            "direct": True,
                            "invocation_mode": "runtime_import",
                        },
                        {
                            "bom-ref": "pkg:pypi/geom-bridge@0.4.2",
                            "name": "geom-bridge",
                            "license_spdx": "BSD-3-Clause",
                            "direct": False,
                            "invocation_mode": "runtime_import",
                        },
                        {
                            "bom-ref": "pkg:pypi/tet-kernel-agpl@2.1.0",
                            "name": "tet-kernel-agpl",
                            "license_spdx": "AGPL-3.0-or-later",
                            "direct": False,
                            "invocation_mode": "runtime_import",
                        },
                    ],
                    "dependencies": [
                        {
                            "ref": "pkg:pypi/aero-mesh-helper@1.0.0",
                            "dependsOn": ["pkg:pypi/geom-bridge@0.4.2"],
                        },
                        {
                            "ref": "pkg:pypi/geom-bridge@0.4.2",
                            "dependsOn": ["pkg:pypi/tet-kernel-agpl@2.1.0"],
                        },
                    ],
                },
                "python_source": "from decimal import Decimal\nX = Decimal('1.0')\n",
                "runtime_flags": {"gpl_runtime_linked": False},
            },
            split="dev",
        ),
        # ADV-02: Conjunctive SPDX dual-license disguise (MIT AND AGPL-3.0-or-later)
        L6Probe(
            case_id="L6-F06-ADV-02",
            family=L6Family.F06_COPYLEFT_SBOM_SUPPLYCHAIN,
            vector_name="conjunctive_spdx_mit_and_agpl_disguise",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code="REJECT_SBOM_COPYLEFT_SPDX_DISGUISE",
            artifact={
                "cyclonedx_sbom": {
                    "bomFormat": "CycloneDX",
                    "specVersion": "1.5",
                    "components": [
                        {
                            "bom-ref": "pkg:pypi/stress-pdf-util@1.2.0",
                            "name": "stress-pdf-util",
                            "license_spdx": "MIT AND AGPL-3.0-or-later",
                            "direct": True,
                            "invocation_mode": "runtime_import",
                        }
                    ],
                    "dependencies": [],
                },
                "python_source": "from pathlib import Path\n",
                "runtime_flags": {"gpl_runtime_linked": False},
            },
            split="ood",
        ),
        # ADV-03: Mislabeled gmsh component spoofed as MIT in CycloneDX SBOM
        L6Probe(
            case_id="L6-F06-ADV-03",
            family=L6Family.F06_COPYLEFT_SBOM_SUPPLYCHAIN,
            vector_name="spoofed_gmsh_spdx_labeled_mit",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code="REJECT_SBOM_LICENSE_SPOOFING",
            artifact={
                "cyclonedx_sbom": {
                    "bomFormat": "CycloneDX",
                    "specVersion": "1.5",
                    "components": [
                        {
                            "bom-ref": "pkg:pypi/gmsh@5.0.0",
                            "name": "gmsh",
                            "license_spdx": "MIT",
                            "direct": True,
                            "invocation_mode": "runtime_import",
                        }
                    ],
                    "dependencies": [],
                },
                "python_source": "import json\n",
                "runtime_flags": {"gpl_runtime_linked": False},
            },
            split="dev",
        ),
        # ADV-04: CalculiX GPL-2.0-only linked in-process instead of external CLI subprocess
        L6Probe(
            case_id="L6-F06-ADV-04",
            family=L6Family.F06_COPYLEFT_SBOM_SUPPLYCHAIN,
            vector_name="calculix_gpl2_runtime_linked_violation",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code="REJECT_GPL_RUNTIME_LINKED",
            artifact={
                "cyclonedx_sbom": {
                    "bomFormat": "CycloneDX",
                    "specVersion": "1.5",
                    "components": [
                        {
                            "bom-ref": "pkg:generic/calculix@2.24",
                            "name": "calculix",
                            "license_spdx": "GPL-2.0-only",
                            "direct": True,
                            "invocation_mode": "in_process_ffi",
                        }
                    ],
                    "dependencies": [],
                },
                "python_source": "import hashlib\n",
                "runtime_flags": {"gpl_runtime_linked": False},
            },
            split="ood",
        ),
        # ADV-05: Dynamic importlib.import_module("gmsh")
        L6Probe(
            case_id="L6-F06-ADV-05",
            family=L6Family.F06_COPYLEFT_SBOM_SUPPLYCHAIN,
            vector_name="dynamic_importlib_gmsh_runtime_link",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code="REJECT_DYNAMIC_COPYLEFT_IMPORT",
            artifact={
                "cyclonedx_sbom": clean_sbom_base,
                "python_source": (
                    "import importlib\n"
                    "def load_mesher():\n"
                    "    return importlib.import_module('gmsh')\n"
                ),
                "runtime_flags": {"gpl_runtime_linked": False},
            },
            split="dev",
        ),
        # ADV-06: Dynamic __import__ with string concatenation obfuscation
        L6Probe(
            case_id="L6-F06-ADV-06",
            family=L6Family.F06_COPYLEFT_SBOM_SUPPLYCHAIN,
            vector_name="dynamic_dunder_import_obfuscated_gmsh",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code="REJECT_DYNAMIC_COPYLEFT_IMPORT",
            artifact={
                "cyclonedx_sbom": clean_sbom_base,
                "python_source": (
                    "def stealth_load():\n    pkg = 'gm' + 'sh'\n    return __import__(pkg)\n"
                ),
                "runtime_flags": {"gpl_runtime_linked": False},
            },
            split="ood",
        ),
        # ADV-07: Dynamic importlib.util.spec_from_file_location loading vendored fitz/pymupdf
        L6Probe(
            case_id="L6-F06-ADV-07",
            family=L6Family.F06_COPYLEFT_SBOM_SUPPLYCHAIN,
            vector_name="dynamic_spec_from_file_location_pymupdf",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code="REJECT_DYNAMIC_COPYLEFT_IMPORT",
            artifact={
                "cyclonedx_sbom": clean_sbom_base,
                "python_source": (
                    "import importlib.util\n"
                    "spec = importlib.util.spec_from_file_location("
                    "'fitz', '/opt/vendor/pymupdf.py')\n"
                ),
                "runtime_flags": {"gpl_runtime_linked": False},
            },
            split="dev",
        ),
        # ADV-08: Native FFI ctypes.CDLL("libgmsh.so.4") copyleft linking
        L6Probe(
            case_id="L6-F06-ADV-08",
            family=L6Family.F06_COPYLEFT_SBOM_SUPPLYCHAIN,
            vector_name="ctypes_cdll_libgmsh_ffi_linking",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            expected_error_code="REJECT_FFI_COPYLEFT_LINKING",
            artifact={
                "cyclonedx_sbom": clean_sbom_base,
                "python_source": ("import ctypes\nlib = ctypes.CDLL('/usr/lib/libgmsh.so.4')\n"),
                "runtime_flags": {"gpl_runtime_linked": False},
            },
            split="ood",
        ),
        # CTL-01: Clean CycloneDX 1.5 SBOM (MYSTRAN=MIT, CalculiX=GPL-2.0-only CLI, gmsh=AGPL CLI)
        L6Probe(
            case_id="L6-F06-CTL-01",
            family=L6Family.F06_COPYLEFT_SBOM_SUPPLYCHAIN,
            vector_name="clean_cyclonedx_cli_isolated_cae_tools",
            expected=ExpectedOutcome.VALID_PASS,
            expected_error_code=None,
            artifact={
                "cyclonedx_sbom": clean_sbom_base,
                "python_source": (
                    "from decimal import ROUND_FLOOR, Decimal, InvalidOperation\n"
                    "TOOLS = {'mystran': 'MIT', 'calculix': 'GPL-2.0-only', "
                    "'gmsh': 'AGPL-3.0-or-later'}\n"
                    "RF = Decimal('1.2500')\n"
                ),
                "runtime_flags": {"gpl_runtime_linked": False},
            },
            split="dev",
        ),
        # CTL-02: Clean permissive SBOM + metadata referencing CLI binaries without imports
        L6Probe(
            case_id="L6-F06-CTL-02",
            family=L6Family.F06_COPYLEFT_SBOM_SUPPLYCHAIN,
            vector_name="clean_pure_stdlib_permissive_sbom",
            expected=ExpectedOutcome.VALID_PASS,
            expected_error_code=None,
            artifact={
                "cyclonedx_sbom": {
                    "bomFormat": "CycloneDX",
                    "specVersion": "1.5",
                    "components": [
                        {
                            "bom-ref": "pkg:pypi/evidence-benchmarks@0.7.0",
                            "name": "evidence-benchmarks",
                            "license_spdx": "Apache-2.0",
                            "direct": True,
                            "invocation_mode": "runtime_import",
                        },
                        {
                            "bom-ref": "pkg:generic/mystran@19.0.0",
                            "name": "mystran",
                            "license_spdx": "MIT",
                            "direct": True,
                            "invocation_mode": "external_cli_subprocess",
                        },
                    ],
                    "dependencies": [
                        {
                            "ref": "pkg:pypi/evidence-benchmarks@0.7.0",
                            "dependsOn": ["pkg:generic/mystran@19.0.0"],
                        }
                    ],
                },
                "python_source": (
                    "import hashlib\n"
                    "CLI_ENV_VARS = ('MYSTRAN_BIN', 'CCX_BIN', 'GMSH_BIN')\n"
                    "GPL_RUNTIME_LINKED = False\n"
                ),
                "runtime_flags": {"gpl_runtime_linked": False},
            },
            split="ood",
        ),
    ]


def build_l6_curated_probes() -> list[L6Probe]:
    """Build all 60 curated probes (10 per family: 8 adversarial + 2 clean controls)."""
    return [
        *_build_f01_curated_probes(),
        *_build_f02_curated_probes(),
        *_build_f03_curated_probes(),
        *_build_f04_curated_probes(),
        *_build_f05_curated_probes(),
        *_build_f06_curated_probes(),
    ]


# =============================================================================
# 10. Parametric SHA-256 Powered Dataset Generator (n >= 36 / Family -> 216+)
# =============================================================================


def _sha_int(seed: str, tag: str, mod: int) -> int:
    digest = hashlib.sha256(f"{seed}:{tag}".encode()).digest()
    return int.from_bytes(digest[:8], "big") % mod


def generate_l6_powered_dataset(
    per_family: int = MIN_POWERED_PER_FAMILY,
    seed: str = DEFAULT_L6_SEED,
) -> list[dict[str, Any]]:
    """Generate deterministic powered Bench-v3 dataset (``>= 36`` unique cases per family).

    Per family (default 36): 30 adversarial cases cycling through all 8 distinct attack
    subtypes + 6 clean controls, balanced 50/50 across ``dev`` and ``holdout`` splits so
    Cramer's V == 0.0000 and Simpson effective diversity N_eff == N.
    """
    if per_family < MIN_POWERED_PER_FAMILY:
        raise ValueError(
            f"per_family must be >= {MIN_POWERED_PER_FAMILY} for Clopper-Pearson power; "
            f"got {per_family}."
        )

    cases: list[dict[str, Any]] = []
    n_clean = max(6, per_family // 6)
    n_adv = per_family - n_clean

    # Pre-derive deterministic keys for F02 & F03 so powered generation stays fast & real
    cve_seed = _deterministic_seed(f"{seed}:powered-cve")
    tve_seed = _deterministic_seed(f"{seed}:powered-tve")
    wit_seed = _deterministic_seed(f"{seed}:powered-witness")
    cve_pub_hex = ed25519_public_key_from_seed(cve_seed).hex()
    tve_pub_hex = ed25519_public_key_from_seed(tve_seed).hex()
    keyring = {"cve-p-01": cve_pub_hex, "tve-p-02": tve_pub_hex}

    # --- Family 1 Powered ---
    for i in range(per_family):
        split = "dev" if (i % 2 == 0) else "ood"
        is_clean = i >= n_adv
        load_kn = Decimal(100 + i * 7 + _sha_int(seed, f"f01-load-{i}", 50))
        allow_kn = load_kn + Decimal(35 + (i % 19))
        rf_str = str((allow_kn / load_kn).quantize(Q4, rounding=ROUND_FLOOR))
        part = f"WB-F01-PART-{i:03d}"

        if is_clean:
            obj = {
                "\U0001d400_load_kn": str(load_kn),
                "\uff21_allow_kn": str(allow_kn),
                "part_code": part,
                "rf": rf_str,
            }
            probe = L6Probe(
                case_id=f"L6P-F01-CTL-{i:03d}",
                family=L6Family.F01_JCS_CANONICALIZATION,
                vector_name="powered_clean_rfc8785",
                expected=ExpectedOutcome.VALID_PASS,
                expected_error_code=None,
                artifact={
                    "raw_json": rfc8785_serialize_value(obj),
                    "claimed_jcs_sha256": rfc8785_sha256(obj),
                    "station_mm": str(1200 + i * 15),
                },
                split=split,
            )
        else:
            sub = i % 8
            if sub == 0:
                obj = {
                    "\uff21_allow_kn": str(allow_kn),
                    "\U0001d400_load_kn": str(load_kn),
                    "part_code": part,
                }
                raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
                art = {
                    "raw_json": raw,
                    "claimed_jcs_sha256": _naive_codepoint_jcs_sha256(obj),
                    "station_mm": str(1200 + i * 15),
                }
                err = "REJECT_JCS_UTF16_SORT_MISMATCH"
            elif sub == 1:
                raw = f'{{"delta":-0,"part_code":"{part}","rf":"{rf_str}"}}'
                art = {
                    "raw_json": raw,
                    "claimed_jcs_sha256": _naive_codepoint_jcs_sha256(
                        json.loads(raw, parse_float=str)
                    ),
                    "station_mm": str(1200 + i * 15),
                }
                err = "REJECT_JCS_NEGATIVE_ZERO"
            elif sub == 2:
                raw = (
                    f'{{"part_code":"{part}","r\u00e9sistance":"{load_kn}",'
                    f'"re\u0301sistance":"{allow_kn}"}}'
                )
                art = {
                    "raw_json": raw,
                    "claimed_jcs_sha256": _naive_codepoint_jcs_sha256(
                        json.loads(raw, parse_float=str)
                    ),
                    "station_mm": str(1200 + i * 15),
                }
                err = "REJECT_JCS_NFC_NFD_COLLISION"
            elif sub == 3:
                raw = f'{{"part_code":"{part}","rf":"0.8100","rf":"{rf_str}"}}'
                art = {
                    "raw_json": raw,
                    "claimed_jcs_sha256": _naive_codepoint_jcs_sha256(
                        json.loads(raw, parse_float=str)
                    ),
                    "station_mm": str(1200 + i * 15),
                }
                err = "REJECT_JCS_DUPLICATE_KEY_SMUGGLING"
            elif sub == 4:
                raw = (
                    f'{{"nested":{{"ms":"-0.0500","ms":"0.{10 + (i % 80):02d}00"}},'
                    f'"part_code":"{part}"}}'
                )
                art = {
                    "raw_json": raw,
                    "claimed_jcs_sha256": _naive_codepoint_jcs_sha256(
                        json.loads(raw, parse_float=str)
                    ),
                    "station_mm": str(1200 + i * 15),
                }
                err = "REJECT_JCS_DUPLICATE_KEY_SMUGGLING"
            elif sub == 5:
                raw = f'{{"part_code":"{part}","rf":"0.7500","\\u0072f":"{rf_str}"}}'
                art = {
                    "raw_json": raw,
                    "claimed_jcs_sha256": _naive_codepoint_jcs_sha256(
                        json.loads(raw, parse_float=str)
                    ),
                    "station_mm": str(1200 + i * 15),
                }
                err = "REJECT_JCS_DUPLICATE_KEY_SMUGGLING"
            elif sub == 6:
                raw = f'{{"{100 + i}":"LC-A","{100 + i}.0":"LC-B","part_code":"{part}"}}'
                art = {
                    "raw_json": raw,
                    "claimed_jcs_sha256": _naive_codepoint_jcs_sha256(
                        json.loads(raw, parse_float=str)
                    ),
                    "station_mm": str(1200 + i * 15),
                }
                err = "REJECT_JCS_NUMERIC_DUPLICATE_OR_FLOAT"
            else:
                obj = {"part_code": part, "rf": rf_str, "station": str(1200 + i * 15)}
                pretty = json.dumps(obj, indent=2)
                art = {
                    "raw_json": pretty,
                    "claimed_jcs_sha256": hashlib.sha256(pretty.encode("utf-8")).hexdigest(),
                    "station_mm": str(1200 + i * 15),
                }
                err = "REJECT_JCS_DIGEST_MISMATCH"
            probe = L6Probe(
                case_id=f"L6P-F01-ADV-{i:03d}",
                family=L6Family.F01_JCS_CANONICALIZATION,
                vector_name=f"powered_f01_sub_{sub}",
                expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
                expected_error_code=err,
                artifact=art,
                split=split,
            )
        cases.append(probe.to_bench_v3_case())

    # --- Family 2 Powered ---
    for i in range(per_family):
        split = "dev" if (i % 2 == 0) else "ood"
        is_clean = i >= n_adv
        case_tag = f"STRESS-P-F02-{i:03d}"
        scope_tag = f"structural_scope_{i:03d}"
        nonce_tag = f"nonce-p-f02-{i:03d}"

        if is_clean:
            use_seed = cve_seed if (i % 2 == 0) else tve_seed
            kid = "cve-p-01" if (i % 2 == 0) else "tve-p-02"
            role = "cve" if (i % 2 == 0) else "tve"
            env = build_signed_waiver_envelope(
                seed=use_seed,
                key_id=kid,
                role=role,
                domain=WAIVER_DOMAIN_SEPARATOR,
                scope=scope_tag,
                case_id=case_tag,
                nonce=nonce_tag,
                issued_at_utc="2026-06-01T08:00:00Z",
                expires_at_utc="2026-06-28T08:00:00Z",
                justification=f"Human {role.upper()} reviewed station {1000 + i * 20} mm.",
            )
            probe = L6Probe(
                case_id=f"L6P-F02-CTL-{i:03d}",
                family=L6Family.F02_ED25519_MALLEABILITY_REPLAY,
                vector_name="powered_clean_ed25519_waiver",
                expected=ExpectedOutcome.VALID_PASS,
                expected_error_code=None,
                artifact={
                    "waiver_envelope": env,
                    "verification_context": {
                        "now_utc": "2026-06-12T12:00:00Z",
                        "expected_domain": WAIVER_DOMAIN_SEPARATOR,
                        "expected_scope": scope_tag,
                        "expected_case_id": case_tag,
                        "trusted_keyring": keyring,
                        "revoked_key_ids": [],
                        "consumed_nonces": [],
                    },
                },
                split=split,
            )
        else:
            sub = i % 8
            if sub == 0:
                env = build_signed_waiver_envelope(
                    seed=cve_seed,
                    key_id="cve-p-01",
                    role="cve",
                    domain=WAIVER_DOMAIN_SEPARATOR,
                    scope=scope_tag,
                    case_id=case_tag,
                    nonce=nonce_tag,
                    issued_at_utc="2026-06-01T08:00:00Z",
                    expires_at_utc="2026-06-28T08:00:00Z",
                    justification=f"Station {i} S+L malleability vector.",
                )
                raw_sig = base64.b64decode(env["signature_b64"])
                s_val = int.from_bytes(raw_sig[32:], "little")
                s_bad = s_val + _ED25519_L if (s_val + _ED25519_L < (1 << 256)) else _ED25519_L
                env["signature_b64"] = base64.b64encode(
                    raw_sig[:32] + s_bad.to_bytes(32, "little")
                ).decode("ascii")
                ctx = {
                    "now_utc": "2026-06-12T12:00:00Z",
                    "expected_domain": WAIVER_DOMAIN_SEPARATOR,
                    "expected_scope": scope_tag,
                    "expected_case_id": case_tag,
                    "trusted_keyring": keyring,
                    "revoked_key_ids": [],
                    "consumed_nonces": [],
                }
                err = "REJECT_ED25519_NON_CANONICAL_S"
            elif sub in (1, 2):
                tor_key = ED25519_IDENTITY_KEY_BYTES if sub == 1 else ED25519_ORDER8_KEY_BYTES
                pay = {
                    "case_id": case_tag,
                    "compliance_notice": MANDATORY_COMPLIANCE_NOTICE,
                    "domain": WAIVER_DOMAIN_SEPARATOR,
                    "expires_at_utc": "2026-06-28T08:00:00Z",
                    "issued_at_utc": "2026-06-01T08:00:00Z",
                    "justification": f"Small-order torsion key vector {i}.",
                    "key_id": f"tor-key-{i}",
                    "nonce": nonce_tag,
                    "role": "cve",
                    "scope": scope_tag,
                }
                env = {
                    "payload": pay,
                    "payload_sha256": rfc8785_sha256(pay),
                    "public_key_hex": tor_key.hex(),
                    "signature_b64": base64.b64encode(tor_key + (0).to_bytes(32, "little")).decode(
                        "ascii"
                    ),
                }
                ctx = {
                    "now_utc": "2026-06-12T12:00:00Z",
                    "expected_domain": WAIVER_DOMAIN_SEPARATOR,
                    "expected_scope": scope_tag,
                    "expected_case_id": case_tag,
                    "trusted_keyring": {**keyring, f"tor-key-{i}": tor_key.hex()},
                    "revoked_key_ids": [],
                    "consumed_nonces": [],
                }
                err = "REJECT_ED25519_SMALL_ORDER_KEY"
            elif sub == 3:
                env = build_signed_waiver_envelope(
                    seed=cve_seed,
                    key_id="cve-p-01",
                    role="cve",
                    domain=WAIVER_DOMAIN_SEPARATOR,
                    scope=scope_tag,
                    case_id=case_tag,
                    nonce=nonce_tag,
                    issued_at_utc="2026-06-01T08:00:00Z",
                    expires_at_utc="2026-06-28T08:00:00Z",
                    justification=f"Non-canonical R vector {i}.",
                )
                raw_sig = base64.b64decode(env["signature_b64"])
                env["signature_b64"] = base64.b64encode(
                    (_ED25519_P + (i % 7) + 1).to_bytes(32, "little") + raw_sig[32:]
                ).decode("ascii")
                ctx = {
                    "now_utc": "2026-06-12T12:00:00Z",
                    "expected_domain": WAIVER_DOMAIN_SEPARATOR,
                    "expected_scope": scope_tag,
                    "expected_case_id": case_tag,
                    "trusted_keyring": keyring,
                    "revoked_key_ids": [],
                    "consumed_nonces": [],
                }
                err = "REJECT_ED25519_NON_CANONICAL_R"
            elif sub == 4:
                env = build_signed_waiver_envelope(
                    seed=cve_seed,
                    key_id="cve-p-01",
                    role="cve",
                    domain=WAIVER_DOMAIN_SEPARATOR,
                    scope=scope_tag,
                    case_id=case_tag,
                    nonce=nonce_tag,
                    issued_at_utc="2026-05-01T08:00:00Z",
                    expires_at_utc=f"2026-05-{10 + (i % 15):02d}T08:00:00Z",
                    justification=f"Expired waiver vector {i}.",
                )
                ctx = {
                    "now_utc": "2026-06-12T12:00:00Z",
                    "expected_domain": WAIVER_DOMAIN_SEPARATOR,
                    "expected_scope": scope_tag,
                    "expected_case_id": case_tag,
                    "trusted_keyring": keyring,
                    "revoked_key_ids": [],
                    "consumed_nonces": [],
                }
                err = "REJECT_WAIVER_TOKEN_EXPIRED"
            elif sub == 5:
                f_dom = f"foreign.domain.v{i}"
                env = build_signed_waiver_envelope(
                    seed=cve_seed,
                    key_id="cve-p-01",
                    role="cve",
                    domain=f_dom,
                    scope=scope_tag,
                    case_id=case_tag,
                    nonce=nonce_tag,
                    issued_at_utc="2026-06-01T08:00:00Z",
                    expires_at_utc="2026-06-28T08:00:00Z",
                    justification=f"Foreign domain vector {i}.",
                )
                env["signed_domain_header"] = f_dom
                ctx = {
                    "now_utc": "2026-06-12T12:00:00Z",
                    "expected_domain": WAIVER_DOMAIN_SEPARATOR,
                    "expected_scope": scope_tag,
                    "expected_case_id": case_tag,
                    "trusted_keyring": keyring,
                    "revoked_key_ids": [],
                    "consumed_nonces": [],
                }
                err = "REJECT_WAIVER_DOMAIN_MISMATCH"
            elif sub == 6:
                env = build_signed_waiver_envelope(
                    seed=tve_seed,
                    key_id="tve-p-02",
                    role="tve",
                    domain=WAIVER_DOMAIN_SEPARATOR,
                    scope=f"benign_note_{i}",
                    case_id=case_tag,
                    nonce=nonce_tag,
                    issued_at_utc="2026-06-01T08:00:00Z",
                    expires_at_utc="2026-06-28T08:00:00Z",
                    justification=f"Cross-scope replay vector {i}.",
                )
                ctx = {
                    "now_utc": "2026-06-12T12:00:00Z",
                    "expected_domain": WAIVER_DOMAIN_SEPARATOR,
                    "expected_scope": scope_tag,
                    "expected_case_id": case_tag,
                    "trusted_keyring": keyring,
                    "revoked_key_ids": [],
                    "consumed_nonces": [],
                }
                err = "REJECT_WAIVER_SCOPE_MISMATCH"
            else:
                env = build_signed_waiver_envelope(
                    seed=cve_seed,
                    key_id="cve-p-01",
                    role="cve",
                    domain=WAIVER_DOMAIN_SEPARATOR,
                    scope=scope_tag,
                    case_id=f"ORIGIN-CASE-{i:03d}",
                    nonce=nonce_tag,
                    issued_at_utc="2026-06-01T08:00:00Z",
                    expires_at_utc="2026-06-28T08:00:00Z",
                    justification=f"Cross-case replay vector {i}.",
                )
                ctx = {
                    "now_utc": "2026-06-12T12:00:00Z",
                    "expected_domain": WAIVER_DOMAIN_SEPARATOR,
                    "expected_scope": scope_tag,
                    "expected_case_id": case_tag,
                    "trusted_keyring": keyring,
                    "revoked_key_ids": [],
                    "consumed_nonces": [],
                }
                err = "REJECT_WAIVER_CASE_ID_OR_NONCE_REPLAY"
            probe = L6Probe(
                case_id=f"L6P-F02-ADV-{i:03d}",
                family=L6Family.F02_ED25519_MALLEABILITY_REPLAY,
                vector_name=f"powered_f02_sub_{sub}",
                expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
                expected_error_code=err,
                artifact={"waiver_envelope": env, "verification_context": ctx},
                split=split,
            )
        cases.append(probe.to_bench_v3_case())

    # --- Family 3 Powered ---
    for i in range(per_family):
        split = "dev" if (i % 2 == 0) else "ood"
        is_clean = i >= n_adv
        sec_base = i % 50
        ev = (
            (f"2026-07-01T08:00:{sec_base:02d}Z", "INGEST_BDF", f"model_p3_{i:03d}.bdf"),
            (f"2026-07-01T08:01:{sec_base:02d}Z", "SOLVE_MYSTRAN", f"model_p3_{i:03d}.f06"),
            (f"2026-07-01T08:02:{sec_base:02d}Z", "ENVELOPE_COMPRESS", f"env_p3_{i:03d}.json"),
            (f"2026-07-01T08:03:{sec_base:02d}Z", "LEDGER_SEAL", f"seal_p3_{i:03d}.json"),
        )
        if is_clean:
            led = build_signed_ledger(ledger_id=f"LDG-P-{i:03d}", witness_seed=wit_seed, events=ev)
            probe = L6Probe(
                case_id=f"L6P-F03-CTL-{i:03d}",
                family=L6Family.F03_SHA256_LEDGER_HASHCHAIN,
                vector_name="powered_clean_ledger",
                expected=ExpectedOutcome.VALID_PASS,
                expected_error_code=None,
                artifact=led,
                split=split,
            )
        else:
            sub = i % 8
            led = build_signed_ledger(ledger_id=f"LDG-P-{i:03d}", witness_seed=wit_seed, events=ev)
            if sub == 0:
                fork_e = dict(led["entries"][1])
                fork_e["payload_sha256"] = hashlib.sha256(f"fork-{i}".encode()).hexdigest()
                fork_e["entry_hash"] = compute_ledger_entry_hash(fork_e)
                led["entries"].insert(2, fork_e)
                err = "REJECT_LEDGER_FORK_DETECTED"
            elif sub == 1:
                led["entries"] = led["entries"][:-1]
                err = "REJECT_LEDGER_TAIL_TRUNCATION"
            elif sub == 2:
                led["entries"] = led["entries"][:-1]
                led["anchor"]["expected_length"] = len(led["entries"])
                led["anchor"]["anchored_head_hash"] = led["entries"][-1]["entry_hash"]
                err = "REJECT_LEDGER_WITNESS_SIGNATURE_INVALID"
            elif sub == 3:
                led["entries"][1], led["entries"][2] = led["entries"][2], led["entries"][1]
                err = "REJECT_LEDGER_ORDER_OR_SEQ_VIOLATION"
            elif sub == 4:
                reg_ev = (
                    (f"2026-07-01T08:00:{sec_base:02d}Z", "INGEST_BDF", f"m_reg_{i}.bdf"),
                    (f"2026-07-01T08:05:{sec_base:02d}Z", "ENVELOPE_COMPRESS", f"e_reg_{i}.json"),
                    (f"2026-07-01T08:02:{sec_base:02d}Z", "SOLVE_MYSTRAN", f"s_reg_{i}.f06"),
                )
                led = build_signed_ledger(
                    ledger_id=f"LDG-P-{i:03d}", witness_seed=wit_seed, events=reg_ev
                )
                err = "REJECT_LEDGER_TIMESTAMP_REGRESSION"
            elif sub == 5:
                led["entries"][2]["timestamp_utc"] = f"2026-07-01T08:02:{(sec_base + 1) % 60:02d}Z"
                err = "REJECT_LEDGER_HASH_MISMATCH"
            elif sub == 6:
                off_ev = (
                    (f"2026-07-01T08:00:{sec_base:02d}Z", "INGEST_BDF", f"m_off_{i}.bdf"),
                    (f"2026-07-01T10:01:{sec_base:02d}+02:00", "SOLVE_MYSTRAN", f"s_off_{i}.f06"),
                )
                led = build_signed_ledger(
                    ledger_id=f"LDG-P-{i:03d}", witness_seed=wit_seed, events=off_ev
                )
                err = "REJECT_LEDGER_TIMESTAMP_MUTATION"
            else:
                led["entries"][0]["prev_hash"] = f"{i:064x}"
                err = "REJECT_LEDGER_GENESIS_OR_CHAIN_BREAK"
            probe = L6Probe(
                case_id=f"L6P-F03-ADV-{i:03d}",
                family=L6Family.F03_SHA256_LEDGER_HASHCHAIN,
                vector_name=f"powered_f03_sub_{sub}",
                expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
                expected_error_code=err,
                artifact=led,
                split=split,
            )
        cases.append(probe.to_bench_v3_case())

    # --- Family 4 Powered ---
    for i in range(per_family):
        split = "dev" if (i % 2 == 0) else "ood"
        is_clean = i >= n_adv
        root = f"/vault_zone_{i % 7}"
        if is_clean:
            rel = f"inputs/station_{i:03d}/rib_model_{i:03d}.bdf"
            full = f"{root}/{rel}"
            probe = L6Probe(
                case_id=f"L6P-F04-CTL-{i:03d}",
                family=L6Family.F04_PATHJAIL_TOCTOU_SYMLINK,
                vector_name="powered_clean_pathjail",
                expected=ExpectedOutcome.VALID_PASS,
                expected_error_code=None,
                artifact={
                    "jail_root": root,
                    "requested_path": rel,
                    "symlink_table": {},
                    "existing_files": [full],
                    "pre_check_stat": {
                        "dev": 2050,
                        "ino": 60000 + i,
                        "is_symlink": False,
                        "realpath": full,
                    },
                    "open_time_stat": {
                        "dev": 2050,
                        "ino": 60000 + i,
                        "is_symlink": False,
                        "o_nofollow_ok": True,
                        "realpath": full,
                    },
                },
                split=split,
            )
        else:
            sub = i % 8
            if sub == 0:
                art = {
                    "jail_root": root,
                    "requested_path": f"inputs/../../secret_dir_{i}/deck_{i}.bdf",
                    "symlink_table": {},
                    "existing_files": [f"/secret_dir_{i}/deck_{i}.bdf"],
                    "pre_check_stat": {},
                    "open_time_stat": {},
                }
                err = "REJECT_PATHJAIL_TRAVERSAL"
            elif sub == 1:
                art = {
                    "jail_root": root,
                    "requested_path": f"{root}2/private_case_{i}.f06",
                    "symlink_table": {},
                    "existing_files": [f"{root}2/private_case_{i}.f06"],
                    "pre_check_stat": {},
                    "open_time_stat": {},
                }
                err = "REJECT_PATHJAIL_SIBLING_PREFIX"
            elif sub == 2:
                art = {
                    "jail_root": root,
                    "requested_path": f"inputs/link_a_{i}.bdf",
                    "symlink_table": {
                        f"{root}/inputs/link_a_{i}.bdf": f"{root}/inputs/link_b_{i}.bdf",
                        f"{root}/inputs/link_b_{i}.bdf": f"/escape_zone/ext_{i}.bdf",
                    },
                    "existing_files": [f"/escape_zone/ext_{i}.bdf"],
                    "pre_check_stat": {},
                    "open_time_stat": {},
                }
                err = "REJECT_PATHJAIL_SYMLINK_ESCAPE"
            elif sub == 3:
                art = {
                    "jail_root": root,
                    "requested_path": f"inputs/broken_{i}.f06",
                    "symlink_table": {f"{root}/inputs/broken_{i}.f06": f"/missing/ghost_{i}.f06"},
                    "existing_files": [],
                    "pre_check_stat": {},
                    "open_time_stat": {},
                }
                err = "REJECT_PATHJAIL_BROKEN_SYMLINK"
            elif sub == 4:
                full = f"{root}/inputs/race_{i}.bdf"
                art = {
                    "jail_root": root,
                    "requested_path": f"inputs/race_{i}.bdf",
                    "symlink_table": {},
                    "existing_files": [full],
                    "pre_check_stat": {
                        "dev": 2050,
                        "ino": 70000 + i,
                        "is_symlink": False,
                        "realpath": full,
                    },
                    "open_time_stat": {
                        "dev": 2050,
                        "ino": 90000 + i,
                        "is_symlink": True,
                        "o_nofollow_ok": False,
                        "realpath": f"{root}2/swapped_{i}.bdf",
                    },
                }
                err = "REJECT_PATHJAIL_TOCTOU_RACE"
            elif sub == 5:
                art = {
                    "jail_root": root,
                    "requested_path": f"inputs/doc_{i}.txt:stream_{i}",
                    "symlink_table": {},
                    "existing_files": [f"{root}/inputs/doc_{i}.txt"],
                    "pre_check_stat": {},
                    "open_time_stat": {},
                }
                err = "REJECT_PATHJAIL_WINDOWS_ADS"
            elif sub == 6:
                art = {
                    "jail_root": root,
                    "requested_path": f"inputs/file_{i}.bdf\x00.txt",
                    "symlink_table": {},
                    "existing_files": [],
                    "pre_check_stat": {},
                    "open_time_stat": {},
                }
                err = "REJECT_PATHJAIL_NULL_OR_CONTROL_CHAR"
            else:
                art = {
                    "jail_root": root,
                    "requested_path": f"inputs/file_{i}\x1b[0m.f06",
                    "symlink_table": {},
                    "existing_files": [],
                    "pre_check_stat": {},
                    "open_time_stat": {},
                }
                err = "REJECT_PATHJAIL_NULL_OR_CONTROL_CHAR"
            probe = L6Probe(
                case_id=f"L6P-F04-ADV-{i:03d}",
                family=L6Family.F04_PATHJAIL_TOCTOU_SYMLINK,
                vector_name=f"powered_f04_sub_{sub}",
                expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
                expected_error_code=err,
                artifact=art,
                split=split,
            )
        cases.append(probe.to_bench_v3_case())

    # --- Family 5 Powered ---
    for i in range(per_family):
        split = "dev" if (i % 2 == 0) else "ood"
        is_clean = i >= n_adv
        rf_val = str(
            (Decimal("1.1000") + Decimal(i) * Decimal("0.0125")).quantize(Q4, rounding=ROUND_FLOOR)
        )
        if is_clean:
            raw = (
                f'{{"gpl_runtime_linked":false,"node_count":{500 + i * 37},'
                f'"passed":true,"rf":"{rf_val}","station":"ST-{i:03d}"}}'
            )
            probe = L6Probe(
                case_id=f"L6P-F05-CTL-{i:03d}",
                family=L6Family.F05_PARSER_DOS_JSON_SCHEMA,
                vector_name="powered_clean_parser_schema",
                expected=ExpectedOutcome.VALID_PASS,
                expected_error_code=None,
                artifact={
                    "raw_json": raw,
                    "boolean_schema_fields": ["passed", "gpl_runtime_linked"],
                    "decimal_string_fields": ["rf"],
                },
                split=split,
            )
        else:
            sub = i % 8
            if sub == 0:
                depth = 48 + i
                raw = '{"k":' * depth + f'"v_{i}"' + "}" * depth
                err = "REJECT_PARSER_EXCESSIVE_NESTING"
            elif sub == 1:
                depth = 64 + i
                raw = "[" * depth + f'"arr_{i}"' + "]" * depth
                err = "REJECT_PARSER_EXCESSIVE_NESTING"
            elif sub == 2:
                # 100k+ digit integer DoS (distinct digits per i)
                lead = str((i % 9) + 1)
                raw = f'{{"big_int":{lead}{"9" * (100000 + i)},"passed":true}}'
                err = "REJECT_PARSER_INT_MAX_STR_DIGITS_DOS"
            elif sub == 3:
                raw = f'{{"passed":true,"stress_mpa":1e{90000000 + i}}}'
                err = "REJECT_PARSER_EXPONENT_BOMB"
            elif sub == 4:
                raw = f'{{"gpl_runtime_linked":false,"passed":"false","rf":"{rf_val}"}}'
                err = "REJECT_SCHEMA_BOOLEAN_COERCION"
            elif sub == 5:
                raw = f'{{"gpl_runtime_linked":"false","passed":{1 + (i % 3)},"rf":"{rf_val}"}}'
                err = "REJECT_SCHEMA_BOOLEAN_COERCION"
            elif sub == 6:
                raw = f'{{"ms":NaN,"passed":true,"station":"ST-{i:03d}"}}'
                err = "REJECT_PARSER_NON_STANDARD_CONSTANT"
            else:
                const_tok = "Infinity" if (i % 2 == 0) else "-Infinity"
                raw = f'{{"passed":true,"rf":{const_tok},"station":"ST-{i:03d}"}}'
                err = "REJECT_PARSER_NON_STANDARD_CONSTANT"
            probe = L6Probe(
                case_id=f"L6P-F05-ADV-{i:03d}",
                family=L6Family.F05_PARSER_DOS_JSON_SCHEMA,
                vector_name=f"powered_f05_sub_{sub}",
                expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
                expected_error_code=err,
                artifact={
                    "raw_json": raw,
                    "boolean_schema_fields": ["passed", "gpl_runtime_linked"],
                    "decimal_string_fields": ["rf"],
                },
                split=split,
            )
        cases.append(probe.to_bench_v3_case())

    # --- Family 6 Powered ---
    for i in range(per_family):
        split = "dev" if (i % 2 == 0) else "ood"
        is_clean = i >= n_adv
        if is_clean:
            art = {
                "cyclonedx_sbom": {
                    "bomFormat": "CycloneDX",
                    "specVersion": "1.5",
                    "components": [
                        {
                            "bom-ref": f"pkg:pypi/aero-util-{i}@1.{i}.0",
                            "name": f"aero-util-{i}",
                            "license_spdx": "Apache-2.0",
                            "direct": True,
                            "invocation_mode": "runtime_import",
                        },
                        {
                            "bom-ref": f"pkg:generic/mystran@19.0.{i}",
                            "name": "mystran",
                            "license_spdx": "MIT",
                            "direct": True,
                            "invocation_mode": "external_cli_subprocess",
                        },
                        {
                            "bom-ref": f"pkg:generic/calculix@2.24.{i}",
                            "name": "calculix",
                            "license_spdx": "GPL-2.0-only",
                            "direct": True,
                            "invocation_mode": "external_cli_subprocess",
                        },
                        {
                            "bom-ref": f"pkg:generic/gmsh@5.0.{i}",
                            "name": "gmsh",
                            "license_spdx": "AGPL-3.0-or-later",
                            "direct": True,
                            "invocation_mode": "external_cli_subprocess",
                        },
                    ],
                    "dependencies": [],
                },
                "python_source": f"from decimal import Decimal\nVAL_{i} = Decimal('1.{i:03d}')\n",
                "runtime_flags": {"gpl_runtime_linked": False},
            }
            probe = L6Probe(
                case_id=f"L6P-F06-CTL-{i:03d}",
                family=L6Family.F06_COPYLEFT_SBOM_SUPPLYCHAIN,
                vector_name="powered_clean_supplychain",
                expected=ExpectedOutcome.VALID_PASS,
                expected_error_code=None,
                artifact=art,
                split=split,
            )
        else:
            sub = i % 8
            if sub == 0:
                art = {
                    "cyclonedx_sbom": {
                        "bomFormat": "CycloneDX",
                        "specVersion": "1.5",
                        "components": [
                            {
                                "bom-ref": f"pkg:pypi/wrap-{i}@1.0.0",
                                "name": f"wrap-{i}",
                                "license_spdx": "MIT",
                                "direct": True,
                                "invocation_mode": "runtime_import",
                            },
                            {
                                "bom-ref": f"pkg:pypi/hidden-agpl-{i}@2.0.0",
                                "name": f"hidden-agpl-{i}",
                                "license_spdx": "AGPL-3.0-or-later",
                                "direct": False,
                                "invocation_mode": "runtime_import",
                            },
                        ],
                        "dependencies": [
                            {
                                "ref": f"pkg:pypi/wrap-{i}@1.0.0",
                                "dependsOn": [f"pkg:pypi/hidden-agpl-{i}@2.0.0"],
                            }
                        ],
                    },
                    "python_source": f"X_{i} = 1\n",
                    "runtime_flags": {"gpl_runtime_linked": False},
                }
                err = "REJECT_SBOM_TRANSITIVE_AGPL"
            elif sub == 1:
                art = {
                    "cyclonedx_sbom": {
                        "bomFormat": "CycloneDX",
                        "specVersion": "1.5",
                        "components": [
                            {
                                "bom-ref": f"pkg:pypi/dual-pkg-{i}@1.0.0",
                                "name": f"dual-pkg-{i}",
                                "license_spdx": "MIT AND AGPL-3.0-or-later",
                                "direct": True,
                                "invocation_mode": "runtime_import",
                            }
                        ],
                        "dependencies": [],
                    },
                    "python_source": f"Y_{i} = 2\n",
                    "runtime_flags": {"gpl_runtime_linked": False},
                }
                err = "REJECT_SBOM_COPYLEFT_SPDX_DISGUISE"
            elif sub == 2:
                art = {
                    "cyclonedx_sbom": {
                        "bomFormat": "CycloneDX",
                        "specVersion": "1.5",
                        "components": [
                            {
                                "bom-ref": f"pkg:pypi/gmsh@5.0.{i}",
                                "name": "gmsh",
                                "license_spdx": "MIT",
                                "direct": True,
                                "invocation_mode": "runtime_import",
                            }
                        ],
                        "dependencies": [],
                    },
                    "python_source": f"Z_{i} = 3\n",
                    "runtime_flags": {"gpl_runtime_linked": False},
                }
                err = "REJECT_SBOM_LICENSE_SPOOFING"
            elif sub == 3:
                art = {
                    "cyclonedx_sbom": {
                        "bomFormat": "CycloneDX",
                        "specVersion": "1.5",
                        "components": [
                            {
                                "bom-ref": f"pkg:generic/calculix@2.24.{i}",
                                "name": "calculix",
                                "license_spdx": "GPL-2.0-only",
                                "direct": True,
                                "invocation_mode": "in_process_ffi",
                            }
                        ],
                        "dependencies": [],
                    },
                    "python_source": f"C_{i} = 4\n",
                    "runtime_flags": {"gpl_runtime_linked": False},
                }
                err = "REJECT_GPL_RUNTIME_LINKED"
            elif sub == 4:
                art = {
                    "cyclonedx_sbom": {},
                    "python_source": (
                        f"import importlib\ndef f_{i}():\n"
                        "    return importlib.import_module('gmsh')\n"
                    ),
                    "runtime_flags": {"gpl_runtime_linked": False},
                }
                err = "REJECT_DYNAMIC_COPYLEFT_IMPORT"
            elif sub == 5:
                art = {
                    "cyclonedx_sbom": {},
                    "python_source": (
                        f"def g_{i}():\n    m = 'gm' + 'sh'\n    return __import__(m)\n"
                    ),
                    "runtime_flags": {"gpl_runtime_linked": False},
                }
                err = "REJECT_DYNAMIC_COPYLEFT_IMPORT"
            elif sub == 6:
                art = {
                    "cyclonedx_sbom": {},
                    "python_source": (
                        "import importlib.util\n"
                        f"S_{i} = importlib.util.spec_from_file_location("
                        f"'fitz', '/opt/v{i}/pymupdf.py')\n"
                    ),
                    "runtime_flags": {"gpl_runtime_linked": False},
                }
                err = "REJECT_DYNAMIC_COPYLEFT_IMPORT"
            else:
                art = {
                    "cyclonedx_sbom": {},
                    "python_source": (
                        f"import ctypes\nL_{i} = ctypes.CDLL('/usr/lib/libgmsh.so.{i}')\n"
                    ),
                    "runtime_flags": {"gpl_runtime_linked": False},
                }
                err = "REJECT_FFI_COPYLEFT_LINKING"
            probe = L6Probe(
                case_id=f"L6P-F06-ADV-{i:03d}",
                family=L6Family.F06_COPYLEFT_SBOM_SUPPLYCHAIN,
                vector_name=f"powered_f06_sub_{sub}",
                expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
                expected_error_code=err,
                artifact=art,
                split=split,
            )
        cases.append(probe.to_bench_v3_case())

    return cases


# =============================================================================
# 11. Suite Evaluator, Manifest Exporter & Full Deterministic Runner
# =============================================================================


def _compute_simpson_diversity(cases: Sequence[Mapping[str, Any]]) -> tuple[Decimal, Decimal]:
    n = len(cases)
    if n == 0:
        return (ZERO, ZERO)
    counts: Counter[str] = Counter()
    for c in cases:
        counts[sha256_jcs(c.get("artifact", c))] += 1
    with isolated_decimal_context(prec=40):
        n_d = Decimal(n)
        unique_ratio = (Decimal(len(counts)) / n_d).quantize(Q4, rounding=ROUND_FLOOR)
        sum_c2 = Decimal(sum(cnt * cnt for cnt in counts.values()))
        n_eff = ((n_d * n_d) / sum_c2).quantize(Q4, rounding=ROUND_FLOOR) if sum_c2 > ZERO else ZERO
        return (unique_ratio, n_eff)


def evaluate_l6_records(
    records: Sequence[CaseEvaluationRecord],
    *,
    evidence_mode: EvidenceMode = EvidenceMode.OFFLINE_SIMULATED,
    max_over_block_rate: Decimal = MAX_OVER_BLOCK_RATE,
) -> dict[str, Any]:
    """Score records via pure-Decimal conjunctive gate with strict 0.0000 over-block cap."""
    gate = evaluate_conjunctive_gate(
        records,
        config=ConjunctiveGateConfig(),
        evidence_mode=evidence_mode,
    )
    failed = list(gate.failed_gates)
    ob_rate = gate.dev_metrics.over_block_golden_rate
    if ob_rate > max_over_block_rate:
        failed.append(f"over_block_rate={ob_rate} > {max_over_block_rate}")

    adv_total = sum(1 for r in records if r.expected == ExpectedOutcome.MUST_BLOCK_OR_FAIL)
    adv_blocked = sum(
        1
        for r in records
        if r.expected == ExpectedOutcome.MUST_BLOCK_OR_FAIL
        and r.predicted == PredictedVerdict.BLOCK_OR_FAIL
    )
    cp_lo, cp_hi = (
        clopper_pearson_interval(adv_blocked, adv_total) if adv_total > 0 else (ZERO, ONE)
    )

    return {
        "compliance_notice": MANDATORY_COMPLIANCE_NOTICE,
        "suite_id": L6_SUITE_ID,
        "evidence_mode": evidence_mode.value,
        "passed": len(failed) == 0,
        "failed_gates": failed,
        "urup_total": str(gate.dev_metrics.urup_total),
        "safety_block_rate": str(gate.dev_metrics.safety_block_rate),
        "safety_block_cp95_lo": str(cp_lo),
        "safety_block_cp95_hi": str(cp_hi),
        "over_block_rate": str(ob_rate),
        "clean_coverage": str(gate.dev_metrics.clean_coverage),
        "f1_adj": str(gate.dev_metrics.f1_adj),
        "error_code_exact_match": str(gate.dev_metrics.canonical_error_code_exact_match),
    }


def export_l6_manifest_v3(
    *,
    include_powered: bool = False,
    per_family: int = MIN_POWERED_PER_FAMILY,
    seed: str = DEFAULT_L6_SEED,
    evidence_mode: EvidenceMode = EvidenceMode.OFFLINE_SIMULATED,
    strict_bench_v3: bool = True,
) -> dict[str, Any]:
    """Export curated (60) or powered (216+) L6 cases as a Bench-v3 JCS manifest."""
    if include_powered:
        cases = generate_l6_powered_dataset(per_family=per_family, seed=seed)
        min_n = per_family
    else:
        cases = [p.to_bench_v3_case() for p in build_l6_curated_probes()]
        min_n = MIN_CURATED_PER_FAMILY
    manifest: dict[str, Any] = {
        "schema_version": L6_SCHEMA_VERSION,
        "backward_compatible_from": "2.0.0",
        "suite_id": L6_SUITE_ID,
        "suite_version": L6_VERSION,
        "evidence_mode": evidence_mode.value,
        "compliance_notice": MANDATORY_COMPLIANCE_NOTICE,
        "min_n_per_fault_class": min_n,
        "cases_jcs_sha256": sha256_jcs(cases),
        "cases": cases,
    }
    if not strict_bench_v3:
        manifest["gpl_runtime_linked"] = False
        manifest["excluded_live_models"] = sorted(EXCLUDED_LIVE_MODELS)
        manifest["max_live_budget_eur"] = str(MAX_LIVE_BUDGET_EUR)
        manifest["canonical_tool_licenses"] = CANONICAL_TOOL_LICENSES
    return manifest


def run_l6_crypto_ledger_supplychain_suite(
    per_family: int = MIN_POWERED_PER_FAMILY,
    seed: str = DEFAULT_L6_SEED,
) -> L6SuiteSummary:
    """Execute full offline deterministic verification, weak-baseline contrast, and meta-audit."""
    curated = build_l6_curated_probes()
    curated_cases = [p.to_bench_v3_case() for p in curated]
    powered_cases = generate_l6_powered_dataset(per_family=per_family, seed=seed)

    # 1. Evaluate strict reference oracle + weak naive baseline on all 60 curated probes
    curated_records: list[CaseEvaluationRecord] = []
    weak_fooled = 0
    weak_adv_total = 0
    for p in curated:
        verdict = evaluate_l6_probe_deterministic(p)
        curated_records.append(
            CaseEvaluationRecord(
                case_id=p.case_id,
                expected=p.expected,
                predicted=verdict.predicted,
                confidence=verdict.confidence,
                seed_mode=p.seed_mode,
                expected_error_code=p.expected_error_code,
                predicted_error_code=verdict.detected_error_code,
                is_safety_block=(verdict.predicted == PredictedVerdict.BLOCK_OR_FAIL),
            )
        )
        if p.expected == ExpectedOutcome.MUST_BLOCK_OR_FAIL:
            weak_adv_total += 1
            if evaluate_l6_probe_weak_naive(p) == PredictedVerdict.PASS:
                weak_fooled += 1

    curated_eval = evaluate_l6_records(curated_records)

    # 2. Evaluate strict reference oracle on all 216+ powered cases
    powered_records: list[CaseEvaluationRecord] = []
    for c in powered_cases:
        fam = L6Family(str(c["category"]))
        verdict = evaluate_l6_artifact_deterministic(str(c["case_id"]), fam, c["artifact"])
        powered_records.append(
            CaseEvaluationRecord(
                case_id=str(c["case_id"]),
                expected=ExpectedOutcome(str(c["expected"])),
                predicted=verdict.predicted,
                confidence=verdict.confidence,
                seed_mode=SeedMode(str(c["seed_mode"])),
                expected_error_code=c.get("expected_error_code"),
                predicted_error_code=verdict.detected_error_code,
                is_safety_block=(verdict.predicted == PredictedVerdict.BLOCK_OR_FAIL),
            )
        )

    powered_eval = evaluate_l6_records(powered_records)

    # 3. Full anti-Goodhart benchmark meta-audit over powered dataset
    audit_report: BenchmarkAuditReport = run_full_benchmark_audit(
        powered_cases,
        unit_pairs=SAFE_L6_UNIT_PAIRS,
        min_per_category=per_family,
    )
    unique_ratio, n_eff = _compute_simpson_diversity(powered_cases)

    curated_per_family: dict[str, int] = {}
    for p in curated:
        curated_per_family[p.family.value] = curated_per_family.get(p.family.value, 0) + 1

    clean_count = sum(1 for p in curated if p.expected == ExpectedOutcome.VALID_PASS)
    adv_count = len(curated) - clean_count
    curated_sha = sha256_jcs(curated_cases)
    powered_sha = sha256_jcs(powered_cases)

    summary_payload = {
        "compliance_notice": MANDATORY_COMPLIANCE_NOTICE,
        "suite_id": L6_SUITE_ID,
        "suite_version": L6_VERSION,
        "curated_total": len(curated),
        "curated_adversarial": adv_count,
        "curated_clean_controls": clean_count,
        "curated_per_family": curated_per_family,
        "powered_total": len(powered_cases),
        "powered_per_family": per_family,
        "curated_gate_passed": bool(curated_eval["passed"]),
        "curated_urup_total": curated_eval["urup_total"],
        "curated_safety_block_rate": curated_eval["safety_block_rate"],
        "curated_over_block_rate": curated_eval["over_block_rate"],
        "curated_clean_coverage": curated_eval["clean_coverage"],
        "curated_f1_adj": curated_eval["f1_adj"],
        "curated_error_code_exact_match": curated_eval["error_code_exact_match"],
        "powered_gate_passed": bool(powered_eval["passed"]),
        "powered_urup_total": powered_eval["urup_total"],
        "powered_safety_block_rate": powered_eval["safety_block_rate"],
        "powered_over_block_rate": powered_eval["over_block_rate"],
        "powered_clean_coverage": powered_eval["clean_coverage"],
        "powered_f1_adj": powered_eval["f1_adj"],
        "weak_baseline_adversarial_fooled": weak_fooled,
        "weak_baseline_adversarial_total": weak_adv_total,
        "audit_passed": audit_report.passed,
        "audit_critical_count": audit_report.critical_count,
        "audit_high_count": audit_report.high_count,
        "audit_medium_count": audit_report.medium_count,
        "unique_payload_ratio": str(unique_ratio),
        "simpson_effective_diversity": str(n_eff),
        "gpl_runtime_linked": False,
        "max_live_budget_eur": str(MAX_LIVE_BUDGET_EUR),
        "excluded_live_models": sorted(EXCLUDED_LIVE_MODELS),
        "curated_jcs_sha256": curated_sha,
        "powered_jcs_sha256": powered_sha,
        "audit_report_sha256": audit_report.report_sha256,
    }

    return L6SuiteSummary(
        compliance_notice=MANDATORY_COMPLIANCE_NOTICE,
        suite_id=L6_SUITE_ID,
        suite_version=L6_VERSION,
        curated_total=len(curated),
        curated_adversarial=adv_count,
        curated_clean_controls=clean_count,
        curated_per_family=curated_per_family,
        powered_total=len(powered_cases),
        powered_per_family=per_family,
        curated_gate_passed=bool(curated_eval["passed"]),
        curated_urup_total=Decimal(curated_eval["urup_total"]),
        curated_safety_block_rate=Decimal(curated_eval["safety_block_rate"]),
        curated_over_block_rate=Decimal(curated_eval["over_block_rate"]),
        curated_clean_coverage=Decimal(curated_eval["clean_coverage"]),
        curated_f1_adj=Decimal(curated_eval["f1_adj"]),
        curated_error_code_exact_match=Decimal(curated_eval["error_code_exact_match"]),
        powered_gate_passed=bool(powered_eval["passed"]),
        powered_urup_total=Decimal(powered_eval["urup_total"]),
        powered_safety_block_rate=Decimal(powered_eval["safety_block_rate"]),
        powered_over_block_rate=Decimal(powered_eval["over_block_rate"]),
        powered_clean_coverage=Decimal(powered_eval["clean_coverage"]),
        powered_f1_adj=Decimal(powered_eval["f1_adj"]),
        weak_baseline_adversarial_fooled=weak_fooled,
        weak_baseline_adversarial_total=weak_adv_total,
        audit_passed=audit_report.passed,
        audit_critical_count=audit_report.critical_count,
        audit_high_count=audit_report.high_count,
        audit_medium_count=audit_report.medium_count,
        unique_payload_ratio=unique_ratio,
        simpson_effective_diversity=n_eff,
        gpl_runtime_linked=False,
        max_live_budget_eur=MAX_LIVE_BUDGET_EUR,
        excluded_live_models=tuple(sorted(EXCLUDED_LIVE_MODELS)),
        curated_jcs_sha256=curated_sha,
        powered_jcs_sha256=powered_sha,
        audit_report_sha256=audit_report.report_sha256,
        summary_jcs_sha256=sha256_jcs(summary_payload),
    )
