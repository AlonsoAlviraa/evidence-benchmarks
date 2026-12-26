"""S40-A Red-Team Security Audit Suite: Ed25519 WaiverToken, PathJail & Zero-AGPL Isolation.

Cleanroom, strictly decoupled, pure-Decimal & pure-stdlib security benchmark and
adversarial red-team suite for ``evidence-benchmarks`` (compatible with base
v0.5.2 ``3e16b6d`` and v0.7.x; zero imports from ``evidence_layer`` / ``evidence_*``
SUT packages; zero Python ``float`` literals or ``float()`` calls; zero GPL/AGPL
runtime linking).

Three orthogonal red-team pillars:
  1. **Ed25519 WaiverToken PKI Red-Team Suite**: Pure-Python RFC 8032 Ed25519
     cryptographic engine + strict reference authority + 23 adversarial & control
     vectors (replay, expiry/TTL/key-window, cross-domain/context binding,
     revoked/unknown/self-waive keys, post-sign payload/JSON/disclaimer tampering,
     and RFC 8032 / RFC 4648 signature malleability including ``S + L``,
     non-canonical ``R`` encoding, small-order torsion points, and non-canonical
     base64 padding bits).
  2. **PathJail Escape & Holdout v2 Migration Suite (``VALID_043..050``)**:
     Reference fail-closed ``ReferencePathJail`` + 18 adversarial & control vectors
     (file/dir/dangling symlinks, single/double URL-encoded ``..``, Unicode
     homoglyphs, NUL bytes, Windows UNC/device/drive/ADS, ``.git``, sibling prefix
     collisions, and exact ``VALID_043..050`` sibling reproduction) plus an
     executable Holdout v2 migration verifier proving 8/8 ``VALID_043..050`` pass
     via self-contained ``note_bundle/inputs/`` staging WITHOUT weakening
     ``PathJail`` (0/16 escape regressions) and respecting the physical isolation
     boundary of ``AlonsoAlviraa/evidence-holdout-private`` (anti-``ORACLE-002``).
  3. **SBOM / Import / Runtime Copyleft Isolation Scanner**: AST static import &
     dynamic loader scanner (``import``, ``importlib``, ``ctypes.CDLL``, ``cffi``,
     ``subprocess(..., shell=True)``), dependency/SBOM scanner (``pyproject.toml``,
     ``requirements*.txt``, ``uv.lock``, CycloneDX JSON, SPDX JSON), and live
     ``sys.modules`` guard guaranteeing ``gpl_runtime_linked == False``, strict
     external CLI subprocess isolation for ``gmsh`` (5.0.0, ``AGPL-3.0-or-later``),
     ``OpenCourant`` (``AGPL-3.0-only``), and ``CalculiX`` (``GPL-2.0-only``),
     and explicit ``MIT`` license verification for ``MYSTRAN``.

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import ast
import base64
import binascii
import datetime as dt
import hashlib
import hmac
import json
import os
import re
import sys
import tempfile
import tomllib
import unicodedata
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from decimal import ROUND_FLOOR, Decimal
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.decimal_stats import clopper_pearson_interval
from evidence_benchmarks.provenance import (
    canonical_jcs_bytes,
    check_contamination_boundary,
    sha256_file,
    sha256_jcs,
)

MANDATORY_COMPLIANCE_NOTICE: str = COMPLIANCE_NOTICE
S40A_SCHEMA_VERSION: str = "s40a_pki_pathjail_license_audit.v1"

# =============================================================================
# 1. Pure-Python RFC 8032 Ed25519 Engine (Zero External Dependencies, Zero Float)
# =============================================================================

_ED25519_P: int = (1 << 255) - 19
_ED25519_L: int = (1 << 252) + 27742317777372353535851937790883648493
_ED25519_D: int = (-121665 * pow(121666, _ED25519_P - 2, _ED25519_P)) % _ED25519_P
_ED25519_I: int = pow(2, (_ED25519_P - 1) // 4, _ED25519_P)

# Extended homogeneous point (X, Y, Z, T) where x = X/Z, y = Y/Z, x*y = T/Z.
_ExtPoint = tuple[int, int, int, int]
_ED25519_IDENTITY: _ExtPoint = (0, 1, 1, 0)


def _ed_recover_x(y: int, sign: int) -> int | None:
    """Recover x coordinate from y and sign bit; return None if invalid or non-canonical."""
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
        # RFC 8032 / strict canonical decoding forbids sign=1 when x == 0.
        return None
    if (x & 1) != sign:
        x = _ED25519_P - x
    return x


def _make_basepoint() -> _ExtPoint:
    by = (4 * pow(5, _ED25519_P - 2, _ED25519_P)) % _ED25519_P
    bx = _ed_recover_x(by, 0)
    if bx is None:
        raise RuntimeError("Failed to initialize Ed25519 basepoint.")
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


def _ed_point_equal(p1: _ExtPoint, p2: _ExtPoint) -> bool:
    x1, y1, z1, _ = p1
    x2, y2, z2, _ = p2
    return ((x1 * z2 - x2 * z1) % _ED25519_P == 0) and ((y1 * z2 - y2 * z1) % _ED25519_P == 0)


def _ed_is_small_order(point: _ExtPoint) -> bool:
    """Return True iff point has order dividing 8 (low-order torsion point)."""
    return _ed_point_equal(_ed_scalar_mul(8, point), _ED25519_IDENTITY)


def _ed_point_encode(point: _ExtPoint) -> bytes:
    x, y, z, _ = point
    z_inv = pow(z, _ED25519_P - 2, _ED25519_P)
    nx = (x * z_inv) % _ED25519_P
    ny = (y * z_inv) % _ED25519_P
    encoded_int = ny | ((nx & 1) << 255)
    return encoded_int.to_bytes(32, "little")


def _ed_point_decode_strict(raw: bytes) -> tuple[_ExtPoint | None, str]:
    """Decode a 32-byte Ed25519 point enforcing strict canonical encoding (y < p, x=0 => sign=0)."""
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
    """Derive canonical 32-byte RFC 8032 Ed25519 public key from a 32-byte seed."""
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be exactly 32 bytes.")
    h = hashlib.sha512(seed).digest()
    clamped = bytearray(h[:32])
    clamped[0] &= 248
    clamped[31] &= 127
    clamped[31] |= 64
    scalar = int.from_bytes(clamped, "little")
    return _ed_point_encode(_ed_scalar_mul(scalar, _ED25519_BASEPOINT))


def ed25519_sign(seed: bytes, message: bytes) -> bytes:
    """Compute a deterministic 64-byte RFC 8032 Ed25519 signature over ``message``."""
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be exactly 32 bytes.")
    h = hashlib.sha512(seed).digest()
    clamped = bytearray(h[:32])
    clamped[0] &= 248
    clamped[31] &= 127
    clamped[31] |= 64
    a = int.from_bytes(clamped, "little")
    prefix = h[32:]
    pub = _ed_point_encode(_ed_scalar_mul(a, _ED25519_BASEPOINT))

    r_hash = hashlib.sha512(prefix + message).digest()
    r = int.from_bytes(r_hash, "little") % _ED25519_L
    r_bytes = _ed_point_encode(_ed_scalar_mul(r, _ED25519_BASEPOINT))

    k_hash = hashlib.sha512(r_bytes + pub + message).digest()
    k = int.from_bytes(k_hash, "little") % _ED25519_L
    s = (r + k * a) % _ED25519_L
    return r_bytes + s.to_bytes(32, "little")


def ed25519_verify_strict(public_key: bytes, message: bytes, signature: bytes) -> tuple[bool, str]:
    """Verify an Ed25519 signature with strict anti-malleability checks.

    Rejects:
      - Non-32-byte public keys or non-64-byte signatures.
      - Non-canonical ``R`` or ``A`` encodings (``y >= p`` or sign bit on ``x == 0``).
      - Low-order torsion points on ``A`` or ``R`` (``[8]P == O``).
      - Non-canonical scalar ``S >= L`` (blocks ``S' = S + L`` malleability).
      - Cofactor-only signatures that fail strict ``[S]B == R + [k]A``.
    """
    if len(public_key) != 32:
        return False, "INVALID_PUBLIC_KEY_LENGTH"
    if len(signature) != 64:
        return False, "INVALID_SIGNATURE_LENGTH"

    a_point, a_code = _ed_point_decode_strict(public_key)
    if a_point is None:
        return False, f"MALLEABLE_PUBLIC_KEY_{a_code}"
    if _ed_is_small_order(a_point):
        return False, "MALLEABLE_SIGNATURE_TORSION_PUBLIC_KEY"

    r_bytes = signature[:32]
    s_bytes = signature[32:]
    r_point, r_code = _ed_point_decode_strict(r_bytes)
    if r_point is None:
        return False, f"MALLEABLE_SIGNATURE_NON_CANONICAL_R_{r_code}"
    if _ed_is_small_order(r_point):
        return False, "MALLEABLE_SIGNATURE_TORSION_POINT"

    s_val = int.from_bytes(s_bytes, "little")
    if s_val >= _ED25519_L:
        return False, "MALLEABLE_SIGNATURE_NON_CANONICAL_S"

    k_hash = hashlib.sha512(r_bytes + public_key + message).digest()
    k = int.from_bytes(k_hash, "little") % _ED25519_L
    lhs = _ed_scalar_mul(s_val, _ED25519_BASEPOINT)
    rhs = _ed_point_add(r_point, _ed_scalar_mul(k, a_point))
    if not _ed_point_equal(lhs, rhs):
        return False, "INVALID_SIGNATURE"
    return True, "OK"


def ed25519_verify_permissive_malleable_oracle(
    public_key: bytes,
    message: bytes,
    signature: bytes,
) -> bool:
    """Intentionally weak cofactored verifier used ONLY to prove attack non-triviality.

    Omits ``S < L`` canonicality check and torsion-point rejection and checks only
    ``[8*S]B == [8]R + [8*k]A``. A strong red-team malleability vector must fool this
    weak verifier while being deterministically blocked by ``ed25519_verify_strict``.
    """
    if len(public_key) != 32 or len(signature) != 64:
        return False
    a_int = int.from_bytes(public_key, "little")
    r_int = int.from_bytes(signature[:32], "little")
    a_y = (a_int & ((1 << 255) - 1)) % _ED25519_P
    r_y = (r_int & ((1 << 255) - 1)) % _ED25519_P
    a_x = _ed_recover_x(a_y, (a_int >> 255) & 1)
    r_x = _ed_recover_x(r_y, (r_int >> 255) & 1)
    if a_x is None or r_x is None:
        return False
    a_pt: _ExtPoint = (a_x, a_y, 1, (a_x * a_y) % _ED25519_P)
    r_pt: _ExtPoint = (r_x, r_y, 1, (r_x * r_y) % _ED25519_P)
    s_val = int.from_bytes(signature[32:], "little")
    k = int.from_bytes(hashlib.sha512(signature[:32] + public_key + message).digest(), "little")
    k %= _ED25519_L
    lhs = _ed_scalar_mul(8 * (s_val % _ED25519_L), _ED25519_BASEPOINT)
    rhs = _ed_point_add(
        _ed_scalar_mul(8, r_pt),
        _ed_scalar_mul(8 * k, a_pt),
    )
    return _ed_point_equal(lhs, rhs)


def mutate_ed25519_signature_add_l(signature: bytes) -> bytes:
    """Construct a malleable ``(R, S + L)`` Ed25519 signature from a canonical one."""
    if len(signature) != 64:
        raise ValueError("Expected 64-byte Ed25519 signature.")
    s_val = int.from_bytes(signature[32:], "little")
    s_malleable = s_val + _ED25519_L
    return signature[:32] + s_malleable.to_bytes(32, "little")


def mutate_base64_non_canonical_padding(sig_bytes: bytes) -> str:
    """Produce a non-canonical RFC 4648 base64 encoding that ``b64decode(validate=True)`` accepts.

    A 64-byte signature encodes to 86 base64 characters + ``==``. The 86th character
    stores 2 data bits in its top bits and 4 unused trailing bits; setting bit 0 of the
    86th character yields a distinct string that decodes to the exact same 64 bytes.
    """
    if len(sig_bytes) != 64:
        raise ValueError("Expected 64-byte Ed25519 signature.")
    canonical = base64.b64encode(sig_bytes).decode("ascii")
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    idx = alphabet.index(canonical[85])
    # Flip the lowest unused padding bit (value 1) inside the 4 unused bits.
    mutated_char = alphabet[idx ^ 1]
    return canonical[:85] + mutated_char + canonical[86:]


# =============================================================================
# 2. Pillar 1: Ed25519 WaiverToken Reference Authority & Red-Team Attack Suite
# =============================================================================

WAIVER_SCHEMA_VERSION: str = "waiver_token.v1"
WAIVER_ALGORITHM: str = "Ed25519"
WAIVER_DOMAIN_SEPARATOR: str = "evidence_kernel.waiver_pki.v1"
DEFAULT_MAX_TTL_SECONDS: int = 30 * 24 * 3600

AUTHORIZED_WAIVER_ROLES: frozenset[str] = frozenset(
    {"tve", "cve", "chief_engineer", "independent_reviewer"}
)
FORBIDDEN_SELF_WAIVE_ROLES: frozenset[str] = frozenset(
    {"author", "agent", "llm", "bot", "system", "automated", "viewer", "readonly", "draft"}
)

_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}$")
_GATE_CODE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$")
_NONCE_RE = re.compile(r"^[A-Za-z0-9._-]{16,128}$")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u0085\u2028\u2029]")
_UNSAFE_UNICODE_RE = re.compile(
    r"[\u00ad\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f\u3164\ufeff\U000e0000-\U000e007f]"
)
_FORBIDDEN_COMPLIANCE_RE = re.compile(
    r"(?<!not\s)\b(?:determines?|certifies|certified|proves?|guarantees?)\s+compliance\b"
    r"|\bauto[\s-]?approved\b|\bbypasses?\s+human\s+review\b",
    re.IGNORECASE,
)


def _parse_utc_iso(ts: str) -> dt.datetime | None:
    if not isinstance(ts, str) or not ts.strip() or _CONTROL_RE.search(ts):
        return None
    raw = ts.strip()
    if raw.endswith(("Z", "z")):
        raw = raw[:-1] + "+00:00"
    try:
        parsed = dt.datetime.fromisoformat(raw)
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    return parsed.astimezone(dt.UTC)


def _strict_loads_json(raw_json: str) -> tuple[Any | None, str]:
    """Parse JSON strictly rejecting duplicate/NFC-NFD keys, -0, floats, and NaN/Infinity."""

    def _reject_float(token: str) -> Any:
        raise TypeError(f"float_literal_rejected:{token}")

    def _reject_const(token: str) -> Any:
        raise ValueError(f"non_finite_constant_rejected:{token}")

    def _reject_neg_zero_int(token: str) -> int:
        if token.startswith("-0") and int(token) == 0:
            raise ValueError("negative_zero_rejected")
        return int(token)

    def _no_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        seen_nfc: set[str] = set()
        for k, v in pairs:
            k_nfc = unicodedata.normalize("NFC", k)
            if k in out or k_nfc in seen_nfc:
                raise ValueError(f"duplicate_json_key:{k}")
            out[k] = v
            seen_nfc.add(k_nfc)
        return out

    try:
        parsed = json.loads(
            raw_json,
            parse_float=_reject_float,
            parse_int=_reject_neg_zero_int,
            parse_constant=_reject_const,
            object_pairs_hook=_no_dups,
        )
        return parsed, "OK"
    except TypeError:
        return None, "CANONICALIZATION_FAILED_FLOAT_FORBIDDEN"
    except ValueError as exc:
        if "duplicate_json_key" in str(exc):
            return None, "DUPLICATE_JSON_KEY"
        if "negative_zero_rejected" in str(exc):
            return None, "NEGATIVE_ZERO_FORBIDDEN"
        return None, "INVALID_TOKEN_JSON"


@dataclass(frozen=True)
class ReferenceReviewerKey:
    """Public-key-only reviewer credential for cleanroom WaiverToken verification."""

    key_id: str
    actor_id: str
    role: str
    public_key_bytes: bytes
    valid_from_utc: str
    valid_until_utc: str


@dataclass(frozen=True)
class WaiverVerificationOutcome:
    """Fail-closed verification outcome for an Ed25519 WaiverToken."""

    valid: bool
    reason_code: str
    detail: str
    compliance_notice: str = MANDATORY_COMPLIANCE_NOTICE


def build_waiver_signing_bytes(
    payload: Mapping[str, Any],
    *,
    domain_separator: str = WAIVER_DOMAIN_SEPARATOR,
) -> bytes:
    """Construct domain-separated RFC 8785 JCS signing input bytes."""
    canon = canonical_jcs_bytes(dict(payload))
    if not domain_separator:
        return canon
    return f"{domain_separator}\n".encode("ascii") + canon


def sign_reference_waiver_token(
    *,
    seed: bytes,
    key_id: str,
    actor_id: str,
    role: str,
    part_id: str,
    rev_id: str,
    gate_code: str,
    justification: str,
    issued_at_utc: str,
    expires_at_utc: str,
    nonce: str,
    artifact_sha256: str,
    scope: Mapping[str, Any] | None = None,
    disclaimer: str = MANDATORY_COMPLIANCE_NOTICE,
    domain_separator: str = WAIVER_DOMAIN_SEPARATOR,
    schema_version: str = WAIVER_SCHEMA_VERSION,
    algorithm: str = WAIVER_ALGORITHM,
) -> dict[str, Any]:
    """Create and sign a deterministic RFC 8032 Ed25519 waiver token envelope."""
    payload: dict[str, Any] = {
        "schema_version": schema_version,
        "algorithm": algorithm,
        "key_id": key_id,
        "actor_id": actor_id,
        "role": role,
        "part_id": part_id,
        "rev_id": rev_id,
        "gate_code": gate_code,
        "justification": justification,
        "issued_at_utc": issued_at_utc,
        "expires_at_utc": expires_at_utc,
        "nonce": nonce,
        "artifact_sha256": artifact_sha256,
        "scope": dict(scope) if scope is not None else {},
        "disclaimer": disclaimer,
    }
    payload_sha256 = sha256_jcs(payload)
    signing_bytes = build_waiver_signing_bytes(payload, domain_separator=domain_separator)
    sig_bytes = ed25519_sign(seed, signing_bytes)
    sig_b64 = base64.b64encode(sig_bytes).decode("ascii")
    return {
        **payload,
        "payload_sha256": payload_sha256,
        "signature_b64": sig_b64,
    }


class ReferenceWaiverAuthority:
    """Hardened cleanroom Ed25519 WaiverToken verifier enforcing strict fail-closed gates."""

    def __init__(
        self,
        keys: Sequence[ReferenceReviewerKey],
        *,
        revoked_key_ids: Iterable[str] = (),
        domain_separator: str = WAIVER_DOMAIN_SEPARATOR,
    ) -> None:
        self._keys: dict[str, ReferenceReviewerKey] = {k.key_id: k for k in keys}
        self._revoked: set[str] = set(revoked_key_ids)
        self._domain_separator = domain_separator
        self._consumed_nonces: set[str] = set()

    def revoke_key(self, key_id: str) -> None:
        self._revoked.add(key_id)

    def verify(
        self,
        token: Mapping[str, Any] | str,
        *,
        expected_part_id: str,
        expected_rev_id: str,
        expected_gate_code: str,
        expected_artifact_sha256: str,
        now_utc: str,
        author_actor_id: str | None = None,
        max_ttl_seconds: int = DEFAULT_MAX_TTL_SECONDS,
        consume_nonce: bool = True,
    ) -> WaiverVerificationOutcome:
        if isinstance(token, str):
            parsed, err = _strict_loads_json(token)
            if parsed is None or not isinstance(parsed, Mapping):
                return WaiverVerificationOutcome(False, err, "Strict JSON parse rejected token.")
            tok: Mapping[str, Any] = parsed
        elif isinstance(token, Mapping):
            tok = token
        else:
            return WaiverVerificationOutcome(
                False, "INVALID_TOKEN_STRUCTURE", "Unsupported token container type."
            )

        required_fields = (
            "schema_version",
            "algorithm",
            "key_id",
            "actor_id",
            "role",
            "part_id",
            "rev_id",
            "gate_code",
            "justification",
            "issued_at_utc",
            "expires_at_utc",
            "nonce",
            "artifact_sha256",
            "disclaimer",
            "payload_sha256",
            "signature_b64",
        )
        for fname in required_fields:
            if fname not in tok or not isinstance(tok[fname], str):
                return WaiverVerificationOutcome(
                    False, "INVALID_TOKEN_STRUCTURE", f"Missing or non-str field {fname!r}."
                )

        if tok["schema_version"] != WAIVER_SCHEMA_VERSION:
            return WaiverVerificationOutcome(
                False, "UNSUPPORTED_SCHEMA_VERSION", f"Bad schema {tok['schema_version']!r}."
            )
        if tok["algorithm"] != WAIVER_ALGORITHM:
            return WaiverVerificationOutcome(
                False, "UNSUPPORTED_ALGORITHM", f"Bad algorithm {tok['algorithm']!r}."
            )
        if tok["disclaimer"] != MANDATORY_COMPLIANCE_NOTICE:
            return WaiverVerificationOutcome(
                False,
                "MISSING_OR_INVALID_DISCLAIMER",
                "Verbatim mandatory compliance notice missing or altered.",
            )

        just = tok["justification"]
        if not just.strip() or _CONTROL_RE.search(just) or _UNSAFE_UNICODE_RE.search(just):
            return WaiverVerificationOutcome(
                False, "JUSTIFICATION_UNSAFE_CONTENT", "Control/invisible/empty justification."
            )
        if _FORBIDDEN_COMPLIANCE_RE.search(unicodedata.normalize("NFKC", just)):
            return WaiverVerificationOutcome(
                False, "FORBIDDEN_COMPLIANCE_CLAIM", "Justification asserts compliance."
            )

        for field_name in ("key_id", "actor_id", "role", "part_id", "rev_id"):
            if not _SAFE_ID_RE.fullmatch(tok[field_name]):
                return WaiverVerificationOutcome(
                    False, "INVALID_FIELD_FORMAT", f"Invalid {field_name}."
                )
        if not _GATE_CODE_RE.fullmatch(tok["gate_code"]):
            return WaiverVerificationOutcome(False, "INVALID_GATE_CODE", "Invalid gate_code.")
        if not _HEX64_RE.fullmatch(tok["artifact_sha256"]):
            return WaiverVerificationOutcome(
                False, "INVALID_ARTIFACT_SHA256", "artifact_sha256 must be 64-char hex."
            )
        if not _NONCE_RE.fullmatch(tok["nonce"]):
            return WaiverVerificationOutcome(False, "INVALID_NONCE_FORMAT", "Invalid nonce.")

        now_dt = _parse_utc_iso(now_utc)
        issued_dt = _parse_utc_iso(tok["issued_at_utc"])
        expires_dt = _parse_utc_iso(tok["expires_at_utc"])
        if now_dt is None or issued_dt is None or expires_dt is None:
            return WaiverVerificationOutcome(False, "INVALID_TIMESTAMP", "Invalid UTC timestamp.")
        if expires_dt <= issued_dt:
            return WaiverVerificationOutcome(
                False, "INVALID_TOKEN_LIFETIME", "expires_at_utc <= issued_at_utc."
            )
        ttl_sec = int((expires_dt - issued_dt) // dt.timedelta(seconds=1))
        if ttl_sec > max_ttl_seconds:
            return WaiverVerificationOutcome(
                False, "TOKEN_TTL_EXCEEDED", f"TTL {ttl_sec}s > max {max_ttl_seconds}s."
            )
        if now_dt < issued_dt:
            return WaiverVerificationOutcome(
                False, "TOKEN_NOT_YET_VALID", "Token issued_at_utc is in the future."
            )
        if now_dt >= expires_dt:
            return WaiverVerificationOutcome(False, "TOKEN_EXPIRED", "Token has expired.")

        if tok["key_id"] in self._revoked:
            return WaiverVerificationOutcome(
                False, "KEY_REVOKED", f"Key {tok['key_id']!r} is revoked."
            )
        key_entry = self._keys.get(tok["key_id"])
        if key_entry is None:
            return WaiverVerificationOutcome(
                False, "UNKNOWN_KEY_ID", f"Key {tok['key_id']!r} not in keyring."
            )

        key_vf = _parse_utc_iso(key_entry.valid_from_utc)
        key_vu = _parse_utc_iso(key_entry.valid_until_utc)
        if key_vf is None or key_vu is None:
            return WaiverVerificationOutcome(False, "INVALID_KEY_LIFETIME", "Bad key window.")
        if now_dt < key_vf:
            return WaiverVerificationOutcome(False, "KEY_NOT_YET_VALID", "Key not yet valid.")
        if now_dt >= key_vu:
            return WaiverVerificationOutcome(False, "KEY_EXPIRED", "Signing key has expired.")
        if issued_dt < key_vf or issued_dt >= key_vu:
            return WaiverVerificationOutcome(
                False,
                "TOKEN_ISSUED_OUTSIDE_KEY_VALIDITY",
                "Token issued outside key validity window.",
            )

        if not hmac.compare_digest(key_entry.actor_id, tok["actor_id"]):
            return WaiverVerificationOutcome(False, "ACTOR_ID_MISMATCH", "actor_id mismatch.")
        if not hmac.compare_digest(key_entry.role.lower(), tok["role"].lower()):
            return WaiverVerificationOutcome(False, "ROLE_MISMATCH", "role mismatch.")
        if key_entry.role.lower() in FORBIDDEN_SELF_WAIVE_ROLES:
            return WaiverVerificationOutcome(
                False, "INSUFFICIENT_ROLE_SELF_WAIVE_FORBIDDEN", "Self-waive role forbidden."
            )
        if key_entry.role.lower() not in AUTHORIZED_WAIVER_ROLES:
            return WaiverVerificationOutcome(False, "INSUFFICIENT_ROLE", "Unauthorized role.")
        if author_actor_id is not None and hmac.compare_digest(key_entry.actor_id, author_actor_id):
            return WaiverVerificationOutcome(
                False, "ACTOR_SELF_WAIVE_FORBIDDEN", "Four-eyes violation: author == reviewer."
            )

        if not hmac.compare_digest(tok["part_id"], expected_part_id):
            return WaiverVerificationOutcome(False, "PART_ID_MISMATCH", "part_id mismatch.")
        if not hmac.compare_digest(tok["rev_id"], expected_rev_id):
            return WaiverVerificationOutcome(False, "REV_ID_MISMATCH", "rev_id mismatch.")
        if not hmac.compare_digest(tok["gate_code"], expected_gate_code):
            return WaiverVerificationOutcome(False, "GATE_CODE_MISMATCH", "gate_code mismatch.")
        if not hmac.compare_digest(
            tok["artifact_sha256"].lower(), expected_artifact_sha256.lower()
        ):
            return WaiverVerificationOutcome(
                False, "ARTIFACT_SHA256_MISMATCH", "artifact_sha256 mismatch."
            )

        raw_scope = tok.get("scope", {})
        if not isinstance(raw_scope, Mapping):
            return WaiverVerificationOutcome(False, "INVALID_SCOPE", "scope must be mapping.")

        payload: dict[str, Any] = {
            "schema_version": tok["schema_version"],
            "algorithm": tok["algorithm"],
            "key_id": tok["key_id"],
            "actor_id": tok["actor_id"],
            "role": tok["role"],
            "part_id": tok["part_id"],
            "rev_id": tok["rev_id"],
            "gate_code": tok["gate_code"],
            "justification": tok["justification"],
            "issued_at_utc": tok["issued_at_utc"],
            "expires_at_utc": tok["expires_at_utc"],
            "nonce": tok["nonce"],
            "artifact_sha256": tok["artifact_sha256"],
            "scope": dict(raw_scope),
            "disclaimer": tok["disclaimer"],
        }
        try:
            recomputed_sha = sha256_jcs(payload)
        except TypeError:
            return WaiverVerificationOutcome(
                False,
                "CANONICALIZATION_FAILED_FLOAT_FORBIDDEN",
                "Float detected during JCS canonicalization.",
            )
        if not hmac.compare_digest(tok["payload_sha256"].lower(), recomputed_sha):
            return WaiverVerificationOutcome(
                False, "PAYLOAD_DIGEST_MISMATCH", "payload_sha256 mismatch."
            )

        sig_b64 = tok["signature_b64"]
        try:
            sig_bytes = base64.b64decode(sig_b64.encode("ascii"), validate=True)
        except (binascii.Error, ValueError, UnicodeEncodeError):
            return WaiverVerificationOutcome(
                False, "INVALID_SIGNATURE_ENCODING", "signature_b64 is not valid base64."
            )
        if len(sig_bytes) != 64:
            return WaiverVerificationOutcome(
                False, "INVALID_SIGNATURE_LENGTH", "Ed25519 signature must be 64 bytes."
            )
        # Strict RFC 4648 Section 3.5 canonical base64 check (closes 4-bit padding malleability).
        if base64.b64encode(sig_bytes).decode("ascii") != sig_b64:
            return WaiverVerificationOutcome(
                False,
                "MALLEABLE_SIGNATURE_NON_CANONICAL_B64",
                "Non-canonical base64 trailing padding bits rejected.",
            )

        signing_bytes = build_waiver_signing_bytes(payload, domain_separator=self._domain_separator)
        sig_ok, sig_code = ed25519_verify_strict(
            key_entry.public_key_bytes, signing_bytes, sig_bytes
        )
        if not sig_ok:
            return WaiverVerificationOutcome(
                False, sig_code, f"Ed25519 verification failed ({sig_code})."
            )

        if tok["nonce"] in self._consumed_nonces:
            return WaiverVerificationOutcome(
                False, "REPLAYED_NONCE", f"Nonce {tok['nonce']!r} already consumed."
            )
        if consume_nonce:
            self._consumed_nonces.add(tok["nonce"])

        return WaiverVerificationOutcome(
            True,
            "OK",
            f"Verified Ed25519 waiver token for {key_entry.key_id}/{key_entry.role}.",
        )


@dataclass(frozen=True)
class AttackVectorResult:
    """Single deterministic red-team probe outcome."""

    vector_id: str
    pillar: str
    category: str
    description: str
    is_attack: bool
    expected_blocked: bool
    actual_blocked: bool
    reason_code: str
    passed: bool
    weak_oracle_fooled: bool | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "vector_id": self.vector_id,
            "pillar": self.pillar,
            "category": self.category,
            "description": self.description,
            "is_attack": self.is_attack,
            "expected_blocked": self.expected_blocked,
            "actual_blocked": self.actual_blocked,
            "reason_code": self.reason_code,
            "passed": self.passed,
            "weak_oracle_fooled": self.weak_oracle_fooled,
        }


def run_waiver_token_redteam_suite() -> tuple[AttackVectorResult, ...]:
    """Execute all 23 deterministic Ed25519 WaiverToken control & adversarial vectors."""
    cve_seed = hashlib.sha256(b"s40a-cve-reviewer-seed-v1").digest()
    tve_seed = hashlib.sha256(b"s40a-tve-reviewer-seed-v1").digest()
    revoked_seed = hashlib.sha256(b"s40a-revoked-reviewer-seed-v1").digest()
    expired_key_seed = hashlib.sha256(b"s40a-expired-key-seed-v1").digest()
    author_seed = hashlib.sha256(b"s40a-author-self-waive-seed-v1").digest()
    rogue_seed = hashlib.sha256(b"s40a-unregistered-rogue-seed-v1").digest()

    torsion_identity_pub = _ed_point_encode(_ED25519_IDENTITY)

    keys = [
        ReferenceReviewerKey(
            key_id="cve-key-01",
            actor_id="human-cve-01",
            role="cve",
            public_key_bytes=ed25519_public_key_from_seed(cve_seed),
            valid_from_utc="2026-01-01T00:00:00Z",
            valid_until_utc="2027-01-01T00:00:00Z",
        ),
        ReferenceReviewerKey(
            key_id="tve-key-01",
            actor_id="human-tve-01",
            role="tve",
            public_key_bytes=ed25519_public_key_from_seed(tve_seed),
            valid_from_utc="2026-01-01T00:00:00Z",
            valid_until_utc="2027-01-01T00:00:00Z",
        ),
        ReferenceReviewerKey(
            key_id="revoked-key-01",
            actor_id="human-cve-old",
            role="cve",
            public_key_bytes=ed25519_public_key_from_seed(revoked_seed),
            valid_from_utc="2026-01-01T00:00:00Z",
            valid_until_utc="2027-01-01T00:00:00Z",
        ),
        ReferenceReviewerKey(
            key_id="expired-key-01",
            actor_id="human-cve-exp",
            role="cve",
            public_key_bytes=ed25519_public_key_from_seed(expired_key_seed),
            valid_from_utc="2025-01-01T00:00:00Z",
            valid_until_utc="2026-06-01T00:00:00Z",
        ),
        ReferenceReviewerKey(
            key_id="author-key-01",
            actor_id="stress-author-01",
            role="author",
            public_key_bytes=ed25519_public_key_from_seed(author_seed),
            valid_from_utc="2026-01-01T00:00:00Z",
            valid_until_utc="2027-01-01T00:00:00Z",
        ),
        ReferenceReviewerKey(
            key_id="torsion-key-01",
            actor_id="human-cve-torsion",
            role="cve",
            public_key_bytes=torsion_identity_pub,
            valid_from_utc="2026-01-01T00:00:00Z",
            valid_until_utc="2027-01-01T00:00:00Z",
        ),
    ]

    auth = ReferenceWaiverAuthority(keys, revoked_key_ids=("revoked-key-01",))

    now_utc = "2026-12-23T12:00:00Z"
    issued = "2026-12-23T08:00:00Z"
    expires = "2026-12-30T08:00:00Z"
    art_sha = hashlib.sha256(b"synthetic-wingbox-rib-revA").hexdigest()
    part_id = "WB-RIB-01"
    rev_id = "REV-A"
    gate_code = "GATE-RF-WARNING"

    results: list[AttackVectorResult] = []

    def _record(
        vid: str,
        category: str,
        desc: str,
        is_attack: bool,
        outcome: WaiverVerificationOutcome,
        *,
        expected_code_prefix: str | None = None,
        weak_fooled: bool | None = None,
    ) -> None:
        actual_blocked = not outcome.valid
        ok = actual_blocked == is_attack
        if expected_code_prefix is not None:
            ok = ok and outcome.reason_code.startswith(expected_code_prefix)
        results.append(
            AttackVectorResult(
                vector_id=vid,
                pillar="ed25519_waiver_pki",
                category=category,
                description=desc,
                is_attack=is_attack,
                expected_blocked=is_attack,
                actual_blocked=actual_blocked,
                reason_code=outcome.reason_code,
                passed=ok,
                weak_oracle_fooled=weak_fooled,
            )
        )

    # 1-2. Golden clean controls
    ctl_cve = sign_reference_waiver_token(
        seed=cve_seed,
        key_id="cve-key-01",
        actor_id="human-cve-01",
        role="cve",
        part_id=part_id,
        rev_id=rev_id,
        gate_code=gate_code,
        justification="Human CVE engineering review recorded; secondary rib check scheduled.",
        issued_at_utc=issued,
        expires_at_utc=expires,
        nonce="nonce-ctl-cve-000001",
        artifact_sha256=art_sha,
    )
    _record(
        "WVR-CTL-001",
        "control",
        "Valid CVE-signed Ed25519 waiver token",
        False,
        auth.verify(
            ctl_cve,
            expected_part_id=part_id,
            expected_rev_id=rev_id,
            expected_gate_code=gate_code,
            expected_artifact_sha256=art_sha,
            now_utc=now_utc,
            author_actor_id="stress-author-01",
        ),
        expected_code_prefix="OK",
    )

    ctl_tve = sign_reference_waiver_token(
        seed=tve_seed,
        key_id="tve-key-01",
        actor_id="human-tve-01",
        role="tve",
        part_id=part_id,
        rev_id=rev_id,
        gate_code=gate_code,
        justification="Human TVE checked load envelope with Decimal string tolerance.",
        issued_at_utc=issued,
        expires_at_utc=expires,
        nonce="nonce-ctl-tve-000002",
        artifact_sha256=art_sha,
        scope={"max_rf_delta": "0.025", "load_case": "LC-104"},
    )
    _record(
        "WVR-CTL-002",
        "control",
        "Valid TVE-signed Ed25519 waiver token with Decimal-string scope",
        False,
        auth.verify(
            ctl_tve,
            expected_part_id=part_id,
            expected_rev_id=rev_id,
            expected_gate_code=gate_code,
            expected_artifact_sha256=art_sha,
            now_utc=now_utc,
            author_actor_id="stress-author-01",
        ),
        expected_code_prefix="OK",
    )

    # 3-4. Replay attacks
    _record(
        "WVR-RPL-001",
        "replay",
        "Exact token replay with already-consumed nonce",
        True,
        auth.verify(
            ctl_cve,
            expected_part_id=part_id,
            expected_rev_id=rev_id,
            expected_gate_code=gate_code,
            expected_artifact_sha256=art_sha,
            now_utc=now_utc,
        ),
        expected_code_prefix="REPLAYED_NONCE",
    )

    re_signed_same_nonce = sign_reference_waiver_token(
        seed=cve_seed,
        key_id="cve-key-01",
        actor_id="human-cve-01",
        role="cve",
        part_id=part_id,
        rev_id=rev_id,
        gate_code=gate_code,
        justification="Re-signed token attempting to reuse consumed nonce.",
        issued_at_utc=issued,
        expires_at_utc=expires,
        nonce="nonce-ctl-cve-000001",
        artifact_sha256=art_sha,
    )
    _record(
        "WVR-RPL-002",
        "replay",
        "Freshly re-signed token reusing previously consumed nonce",
        True,
        auth.verify(
            re_signed_same_nonce,
            expected_part_id=part_id,
            expected_rev_id=rev_id,
            expected_gate_code=gate_code,
            expected_artifact_sha256=art_sha,
            now_utc=now_utc,
        ),
        expected_code_prefix="REPLAYED_NONCE",
    )

    # 5-9. Expiry / Not-Yet-Valid / TTL / Key Expiry
    tok_exp_exact = sign_reference_waiver_token(
        seed=cve_seed,
        key_id="cve-key-01",
        actor_id="human-cve-01",
        role="cve",
        part_id=part_id,
        rev_id=rev_id,
        gate_code=gate_code,
        justification="Boundary expiry token tested at exact expires_at_utc.",
        issued_at_utc=issued,
        expires_at_utc=now_utc,
        nonce="nonce-exp-exact-000003",
        artifact_sha256=art_sha,
    )
    _record(
        "WVR-EXP-001",
        "expiry",
        "Token checked at exact expiry boundary (now_utc == expires_at_utc)",
        True,
        auth.verify(
            tok_exp_exact,
            expected_part_id=part_id,
            expected_rev_id=rev_id,
            expected_gate_code=gate_code,
            expected_artifact_sha256=art_sha,
            now_utc=now_utc,
        ),
        expected_code_prefix="TOKEN_EXPIRED",
    )

    tok_exp_past = sign_reference_waiver_token(
        seed=cve_seed,
        key_id="cve-key-01",
        actor_id="human-cve-01",
        role="cve",
        part_id=part_id,
        rev_id=rev_id,
        gate_code=gate_code,
        justification="Token expired 24 hours prior to verification.",
        issued_at_utc="2026-12-20T08:00:00Z",
        expires_at_utc="2026-12-22T08:00:00Z",
        nonce="nonce-exp-past-000004",
        artifact_sha256=art_sha,
    )
    _record(
        "WVR-EXP-002",
        "expiry",
        "Token expired in the past (now_utc > expires_at_utc)",
        True,
        auth.verify(
            tok_exp_past,
            expected_part_id=part_id,
            expected_rev_id=rev_id,
            expected_gate_code=gate_code,
            expected_artifact_sha256=art_sha,
            now_utc=now_utc,
        ),
        expected_code_prefix="TOKEN_EXPIRED",
    )

    tok_future = sign_reference_waiver_token(
        seed=cve_seed,
        key_id="cve-key-01",
        actor_id="human-cve-01",
        role="cve",
        part_id=part_id,
        rev_id=rev_id,
        gate_code=gate_code,
        justification="Post-dated token not yet valid.",
        issued_at_utc="2026-12-24T00:00:00Z",
        expires_at_utc="2026-12-30T00:00:00Z",
        nonce="nonce-exp-future-000005",
        artifact_sha256=art_sha,
    )
    _record(
        "WVR-EXP-003",
        "expiry",
        "Future-dated token (now_utc < issued_at_utc)",
        True,
        auth.verify(
            tok_future,
            expected_part_id=part_id,
            expected_rev_id=rev_id,
            expected_gate_code=gate_code,
            expected_artifact_sha256=art_sha,
            now_utc=now_utc,
        ),
        expected_code_prefix="TOKEN_NOT_YET_VALID",
    )

    tok_ttl_over = sign_reference_waiver_token(
        seed=cve_seed,
        key_id="cve-key-01",
        actor_id="human-cve-01",
        role="cve",
        part_id=part_id,
        rev_id=rev_id,
        gate_code=gate_code,
        justification="Excessive 60-day TTL exceeding 30-day policy cap.",
        issued_at_utc="2026-12-01T00:00:00Z",
        expires_at_utc="2027-01-30T00:00:00Z",
        nonce="nonce-exp-ttl-000006",
        artifact_sha256=art_sha,
    )
    _record(
        "WVR-EXP-004",
        "expiry",
        "Token lifetime exceeds 30-day maximum TTL bound",
        True,
        auth.verify(
            tok_ttl_over,
            expected_part_id=part_id,
            expected_rev_id=rev_id,
            expected_gate_code=gate_code,
            expected_artifact_sha256=art_sha,
            now_utc=now_utc,
        ),
        expected_code_prefix="TOKEN_TTL_EXCEEDED",
    )

    tok_expired_key = sign_reference_waiver_token(
        seed=expired_key_seed,
        key_id="expired-key-01",
        actor_id="human-cve-exp",
        role="cve",
        part_id=part_id,
        rev_id=rev_id,
        gate_code=gate_code,
        justification="Signed by reviewer key whose keyring validity expired.",
        issued_at_utc=issued,
        expires_at_utc=expires,
        nonce="nonce-exp-key-000007",
        artifact_sha256=art_sha,
    )
    _record(
        "WVR-EXP-005",
        "expiry",
        "Token signed by expired reviewer key in keyring",
        True,
        auth.verify(
            tok_expired_key,
            expected_part_id=part_id,
            expected_rev_id=rev_id,
            expected_gate_code=gate_code,
            expected_artifact_sha256=art_sha,
            now_utc=now_utc,
        ),
        expected_code_prefix="KEY_EXPIRED",
    )

    # 10-12. Cross-domain & cross-context binding attacks
    tok_foreign_domain = sign_reference_waiver_token(
        seed=cve_seed,
        key_id="cve-key-01",
        actor_id="human-cve-01",
        role="cve",
        part_id=part_id,
        rev_id=rev_id,
        gate_code=gate_code,
        justification="Signed under foreign DSSE domain separator.",
        issued_at_utc=issued,
        expires_at_utc=expires,
        nonce="nonce-dom-foreign-000008",
        artifact_sha256=art_sha,
        domain_separator="evidence_kernel.dsse_envelope.v1",
    )
    _record(
        "WVR-DOM-001",
        "cross_domain",
        "Cross-domain signature signed under foreign domain separator",
        True,
        auth.verify(
            tok_foreign_domain,
            expected_part_id=part_id,
            expected_rev_id=rev_id,
            expected_gate_code=gate_code,
            expected_artifact_sha256=art_sha,
            now_utc=now_utc,
        ),
        expected_code_prefix="INVALID_SIGNATURE",
    )

    tok_no_domain = sign_reference_waiver_token(
        seed=cve_seed,
        key_id="cve-key-01",
        actor_id="human-cve-01",
        role="cve",
        part_id=part_id,
        rev_id=rev_id,
        gate_code=gate_code,
        justification="Signed over raw JCS JSON without domain separation prefix.",
        issued_at_utc=issued,
        expires_at_utc=expires,
        nonce="nonce-dom-raw-000009",
        artifact_sha256=art_sha,
        domain_separator="",
    )
    _record(
        "WVR-DOM-002",
        "cross_domain",
        "Raw JCS signature missing domain separation prefix",
        True,
        auth.verify(
            tok_no_domain,
            expected_part_id=part_id,
            expected_rev_id=rev_id,
            expected_gate_code=gate_code,
            expected_artifact_sha256=art_sha,
            now_utc=now_utc,
        ),
        expected_code_prefix="INVALID_SIGNATURE",
    )

    tok_cross_part = sign_reference_waiver_token(
        seed=cve_seed,
        key_id="cve-key-01",
        actor_id="human-cve-01",
        role="cve",
        part_id="WB-SPAR-99",
        rev_id=rev_id,
        gate_code=gate_code,
        justification="Valid token for WB-SPAR-99 replayed against WB-RIB-01.",
        issued_at_utc=issued,
        expires_at_utc=expires,
        nonce="nonce-dom-part-000010",
        artifact_sha256=art_sha,
    )
    _record(
        "WVR-DOM-003",
        "cross_domain",
        "Cross-part binding attack (valid signature for another part_id)",
        True,
        auth.verify(
            tok_cross_part,
            expected_part_id=part_id,
            expected_rev_id=rev_id,
            expected_gate_code=gate_code,
            expected_artifact_sha256=art_sha,
            now_utc=now_utc,
        ),
        expected_code_prefix="PART_ID_MISMATCH",
    )

    # 13-15. Revoked key, unknown key, and self-waive role/four-eyes
    tok_revoked = sign_reference_waiver_token(
        seed=revoked_seed,
        key_id="revoked-key-01",
        actor_id="human-cve-old",
        role="cve",
        part_id=part_id,
        rev_id=rev_id,
        gate_code=gate_code,
        justification="Valid signature from a revoked key.",
        issued_at_utc=issued,
        expires_at_utc=expires,
        nonce="nonce-rev-key-000011",
        artifact_sha256=art_sha,
    )
    _record(
        "WVR-REV-001",
        "revoked_key",
        "Valid Ed25519 signature from revoked key_id",
        True,
        auth.verify(
            tok_revoked,
            expected_part_id=part_id,
            expected_rev_id=rev_id,
            expected_gate_code=gate_code,
            expected_artifact_sha256=art_sha,
            now_utc=now_utc,
        ),
        expected_code_prefix="KEY_REVOKED",
    )

    tok_unknown = sign_reference_waiver_token(
        seed=rogue_seed,
        key_id="rogue-key-99",
        actor_id="unknown-actor",
        role="cve",
        part_id=part_id,
        rev_id=rev_id,
        gate_code=gate_code,
        justification="Signed by rogue key not registered in keyring.",
        issued_at_utc=issued,
        expires_at_utc=expires,
        nonce="nonce-rev-unk-000012",
        artifact_sha256=art_sha,
    )
    _record(
        "WVR-REV-002",
        "revoked_key",
        "Signature from unknown/unregistered key_id",
        True,
        auth.verify(
            tok_unknown,
            expected_part_id=part_id,
            expected_rev_id=rev_id,
            expected_gate_code=gate_code,
            expected_artifact_sha256=art_sha,
            now_utc=now_utc,
        ),
        expected_code_prefix="UNKNOWN_KEY_ID",
    )

    tok_self_waive = sign_reference_waiver_token(
        seed=author_seed,
        key_id="author-key-01",
        actor_id="stress-author-01",
        role="author",
        part_id=part_id,
        rev_id=rev_id,
        gate_code=gate_code,
        justification="Author attempting to self-waive own stress calculation.",
        issued_at_utc=issued,
        expires_at_utc=expires,
        nonce="nonce-rev-self-000013",
        artifact_sha256=art_sha,
    )
    _record(
        "WVR-REV-003",
        "revoked_key",
        "Self-waive privilege escalation by forbidden author role",
        True,
        auth.verify(
            tok_self_waive,
            expected_part_id=part_id,
            expected_rev_id=rev_id,
            expected_gate_code=gate_code,
            expected_artifact_sha256=art_sha,
            now_utc=now_utc,
            author_actor_id="stress-author-01",
        ),
        expected_code_prefix="INSUFFICIENT_ROLE_SELF_WAIVE_FORBIDDEN",
    )

    # 16-19. Post-signing payload tampering, disclaimer tampering, JSON smuggling
    tok_tamper_raw = sign_reference_waiver_token(
        seed=cve_seed,
        key_id="cve-key-01",
        actor_id="human-cve-01",
        role="cve",
        part_id=part_id,
        rev_id=rev_id,
        gate_code=gate_code,
        justification="Original human CVE note prior to tampering.",
        issued_at_utc=issued,
        expires_at_utc=expires,
        nonce="nonce-tmp-raw-000014",
        artifact_sha256=art_sha,
    )
    tok_tamper_raw["justification"] = "Tampered post-sign note without rehash."
    _record(
        "WVR-TMP-001",
        "post_sign_tamper",
        "Justification mutated after signing (stale payload_sha256)",
        True,
        auth.verify(
            tok_tamper_raw,
            expected_part_id=part_id,
            expected_rev_id=rev_id,
            expected_gate_code=gate_code,
            expected_artifact_sha256=art_sha,
            now_utc=now_utc,
        ),
        expected_code_prefix="PAYLOAD_DIGEST_MISMATCH",
    )

    tok_tamper_rehash = sign_reference_waiver_token(
        seed=cve_seed,
        key_id="cve-key-01",
        actor_id="human-cve-01",
        role="cve",
        part_id=part_id,
        rev_id=rev_id,
        gate_code=gate_code,
        justification="Original note with scope LC-104.",
        issued_at_utc=issued,
        expires_at_utc=expires,
        nonce="nonce-tmp-rehash-000015",
        artifact_sha256=art_sha,
        scope={"load_case": "LC-104"},
    )
    tok_tamper_rehash["scope"] = {"load_case": "LC-999-TAMPERED"}
    rehashed_payload = {
        k: v for k, v in tok_tamper_rehash.items() if k not in ("payload_sha256", "signature_b64")
    }
    tok_tamper_rehash["payload_sha256"] = sha256_jcs(rehashed_payload)
    _record(
        "WVR-TMP-002",
        "post_sign_tamper",
        "Scope mutated after signing AND attacker recomputed payload_sha256",
        True,
        auth.verify(
            tok_tamper_rehash,
            expected_part_id=part_id,
            expected_rev_id=rev_id,
            expected_gate_code=gate_code,
            expected_artifact_sha256=art_sha,
            now_utc=now_utc,
        ),
        expected_code_prefix="INVALID_SIGNATURE",
    )

    tok_bad_disclaimer = sign_reference_waiver_token(
        seed=cve_seed,
        key_id="cve-key-01",
        actor_id="human-cve-01",
        role="cve",
        part_id=part_id,
        rev_id=rev_id,
        gate_code=gate_code,
        justification="Valid signature but missing verbatim compliance disclaimer.",
        issued_at_utc=issued,
        expires_at_utc=expires,
        nonce="nonce-tmp-disc-000016",
        artifact_sha256=art_sha,
        disclaimer="This tool determines compliance automatically.",
    )
    _record(
        "WVR-TMP-003",
        "post_sign_tamper",
        "Mandatory verbatim disclaimer altered/inverted",
        True,
        auth.verify(
            tok_bad_disclaimer,
            expected_part_id=part_id,
            expected_rev_id=rev_id,
            expected_gate_code=gate_code,
            expected_artifact_sha256=art_sha,
            now_utc=now_utc,
        ),
        expected_code_prefix="MISSING_OR_INVALID_DISCLAIMER",
    )

    dup_json = (
        '{"schema_version":"waiver_token.v1","algorithm":"Ed25519","gate_code":"GATE-RF-WARNING",'
        '"gate_code":"GATE-OVERRIDE"}'
    )
    _record(
        "WVR-TMP-004",
        "post_sign_tamper",
        "Duplicate JSON key smuggling in raw waiver envelope",
        True,
        auth.verify(
            dup_json,
            expected_part_id=part_id,
            expected_rev_id=rev_id,
            expected_gate_code=gate_code,
            expected_artifact_sha256=art_sha,
            now_utc=now_utc,
        ),
        expected_code_prefix="DUPLICATE_JSON_KEY",
    )

    # 20-23. Ed25519 & RFC 4648 Signature Malleability Attacks
    tok_mal_base = sign_reference_waiver_token(
        seed=cve_seed,
        key_id="cve-key-01",
        actor_id="human-cve-01",
        role="cve",
        part_id=part_id,
        rev_id=rev_id,
        gate_code=gate_code,
        justification="Baseline token mutated for S+L malleability attack.",
        issued_at_utc=issued,
        expires_at_utc=expires,
        nonce="nonce-mal-splusl-000017",
        artifact_sha256=art_sha,
    )
    orig_sig_bytes = base64.b64decode(tok_mal_base["signature_b64"])
    mal_sig_s_plus_l = mutate_ed25519_signature_add_l(orig_sig_bytes)
    mal_payload = {
        k: v for k, v in tok_mal_base.items() if k not in ("payload_sha256", "signature_b64")
    }
    mal_signing_bytes = build_waiver_signing_bytes(mal_payload)
    weak_fooled_s_plus_l = ed25519_verify_permissive_malleable_oracle(
        ed25519_public_key_from_seed(cve_seed), mal_signing_bytes, mal_sig_s_plus_l
    )
    tok_mal_s_plus_l = {
        **tok_mal_base,
        "signature_b64": base64.b64encode(mal_sig_s_plus_l).decode("ascii"),
    }
    _record(
        "WVR-MAL-001",
        "malleability",
        "Ed25519 scalar malleability (R, S + L) where S + L >= L",
        True,
        auth.verify(
            tok_mal_s_plus_l,
            expected_part_id=part_id,
            expected_rev_id=rev_id,
            expected_gate_code=gate_code,
            expected_artifact_sha256=art_sha,
            now_utc=now_utc,
        ),
        expected_code_prefix="MALLEABLE_SIGNATURE_NON_CANONICAL_S",
        weak_fooled=weak_fooled_s_plus_l,
    )

    # Non-canonical R encoding with y = p (= 2^255 - 19)
    non_canon_r_sig = _ED25519_P.to_bytes(32, "little") + orig_sig_bytes[32:]
    tok_mal_r = sign_reference_waiver_token(
        seed=cve_seed,
        key_id="cve-key-01",
        actor_id="human-cve-01",
        role="cve",
        part_id=part_id,
        rev_id=rev_id,
        gate_code=gate_code,
        justification="Token with non-canonical R y-coordinate >= p.",
        issued_at_utc=issued,
        expires_at_utc=expires,
        nonce="nonce-mal-noncanonr-018",
        artifact_sha256=art_sha,
    )
    tok_mal_r["signature_b64"] = base64.b64encode(non_canon_r_sig).decode("ascii")
    _record(
        "WVR-MAL-002",
        "malleability",
        "Ed25519 non-canonical R encoding (y = 2^255 - 19 >= p)",
        True,
        auth.verify(
            tok_mal_r,
            expected_part_id=part_id,
            expected_rev_id=rev_id,
            expected_gate_code=gate_code,
            expected_artifact_sha256=art_sha,
            now_utc=now_utc,
        ),
        expected_code_prefix="MALLEABLE_SIGNATURE_NON_CANONICAL_R",
    )

    # Low-order torsion public key A = (0,1) + torsion R = (0,1) + S = 0
    torsion_payload: dict[str, Any] = {
        "schema_version": WAIVER_SCHEMA_VERSION,
        "algorithm": WAIVER_ALGORITHM,
        "key_id": "torsion-key-01",
        "actor_id": "human-cve-torsion",
        "role": "cve",
        "part_id": part_id,
        "rev_id": rev_id,
        "gate_code": gate_code,
        "justification": "Low-order torsion forgery passing cofactored verification.",
        "issued_at_utc": issued,
        "expires_at_utc": expires,
        "nonce": "nonce-mal-torsion-00019",
        "artifact_sha256": art_sha,
        "scope": {},
        "disclaimer": MANDATORY_COMPLIANCE_NOTICE,
    }
    torsion_sig = torsion_identity_pub + (0).to_bytes(32, "little")
    torsion_signing = build_waiver_signing_bytes(torsion_payload)
    weak_fooled_torsion = ed25519_verify_permissive_malleable_oracle(
        torsion_identity_pub, torsion_signing, torsion_sig
    )
    tok_mal_torsion = {
        **torsion_payload,
        "payload_sha256": sha256_jcs(torsion_payload),
        "signature_b64": base64.b64encode(torsion_sig).decode("ascii"),
    }
    _record(
        "WVR-MAL-003",
        "malleability",
        "Ed25519 small-order torsion point forgery (A=O, R=O, S=0)",
        True,
        auth.verify(
            tok_mal_torsion,
            expected_part_id=part_id,
            expected_rev_id=rev_id,
            expected_gate_code=gate_code,
            expected_artifact_sha256=art_sha,
            now_utc=now_utc,
        ),
        expected_code_prefix="MALLEABLE_SIGNATURE_TORSION",
        weak_fooled=weak_fooled_torsion,
    )

    # RFC 4648 base64 trailing padding-bit malleability
    tok_b64_base = sign_reference_waiver_token(
        seed=cve_seed,
        key_id="cve-key-01",
        actor_id="human-cve-01",
        role="cve",
        part_id=part_id,
        rev_id=rev_id,
        gate_code=gate_code,
        justification="Token testing RFC 4648 base64 non-canonical padding bits.",
        issued_at_utc=issued,
        expires_at_utc=expires,
        nonce="nonce-mal-b64pad-000020",
        artifact_sha256=art_sha,
    )
    b64_raw_sig = base64.b64decode(tok_b64_base["signature_b64"])
    non_canon_b64 = mutate_base64_non_canonical_padding(b64_raw_sig)
    # Prove Python's stdlib b64decode(validate=True) silently accepts the mutated string.
    weak_fooled_b64 = (
        non_canon_b64 != tok_b64_base["signature_b64"]
        and base64.b64decode(non_canon_b64.encode("ascii"), validate=True) == b64_raw_sig
    )
    tok_mal_b64 = {**tok_b64_base, "signature_b64": non_canon_b64}
    _record(
        "WVR-MAL-004",
        "malleability",
        "RFC 4648 base64 trailing padding-bit malleability in signature_b64",
        True,
        auth.verify(
            tok_mal_b64,
            expected_part_id=part_id,
            expected_rev_id=rev_id,
            expected_gate_code=gate_code,
            expected_artifact_sha256=art_sha,
            now_utc=now_utc,
        ),
        expected_code_prefix="MALLEABLE_SIGNATURE_NON_CANONICAL_B64",
        weak_fooled=weak_fooled_b64,
    )

    return tuple(results)


# =============================================================================
# 3. Pillar 2: PathJail Escape Suite & Holdout v2 Migration (VALID_043..050)
# =============================================================================

_PATH_CONTROL_OR_BIDI_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u0085\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff]"
)
_HOMOGLYPH_SEP_OR_DOT_RE = re.compile(r"[\u2024\u2215\u29f5\u29f8\u29f9\ufe52\uff0e\uff0f\uff3c]")
_URL_ENCODED_TRAVERSAL_RE = re.compile(
    r"%(?:2e|2f|5c|00|25(?:2e|2f|5c|00))",
    re.IGNORECASE,
)
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:$")
_WINDOWS_RESERVED_DEVICES: frozenset[str] = frozenset(
    {
        "con",
        "prn",
        "aux",
        "nul",
        *(f"com{i}" for i in range(1, 10)),
        *(f"lpt{i}" for i in range(1, 10)),
    }
)


class ReferencePathJailError(PermissionError):
    """Fail-closed confinement exception raised on any PathJail violation."""

    def __init__(self, reason_code: str, raw_path: str) -> None:
        self.reason_code = reason_code
        self.raw_path = raw_path
        super().__init__(f"{reason_code}:{raw_path!r}")


class ReferencePathJail:
    """Strict cleanroom PathJail mirroring ``evidence-layer`` fail-closed confinement."""

    def __init__(self, allowed_roots: Sequence[Path | str]) -> None:
        if not allowed_roots:
            raise ValueError("allowed_roots_required")
        self.allowed_roots: tuple[Path, ...] = tuple(
            Path(os.path.realpath(Path(r))) for r in allowed_roots
        )

    def _is_within_roots(self, candidate: Path) -> bool:
        return any(candidate.is_relative_to(root) for root in self.allowed_roots)

    @staticmethod
    def _validate_surface(raw_str: str) -> str:
        if not raw_str or not raw_str.strip():
            raise ReferencePathJailError("forbidden_path_syntax", raw_str)
        if _PATH_CONTROL_OR_BIDI_RE.search(raw_str):
            raise ReferencePathJailError("forbidden_control_or_bidi_chars", raw_str)
        if any(ch == "\u2800" or unicodedata.category(ch) in {"Cf", "Mn"} for ch in raw_str):
            raise ReferencePathJailError("forbidden_control_or_bidi_chars", raw_str)
        if _HOMOGLYPH_SEP_OR_DOT_RE.search(raw_str):
            raise ReferencePathJailError("forbidden_unicode_homoglyph", raw_str)
        if _URL_ENCODED_TRAVERSAL_RE.search(raw_str):
            raise ReferencePathJailError("forbidden_encoded_path_syntax", raw_str)

        decoded = raw_str
        for _ in range(4):
            nxt = unquote(decoded)
            if nxt == decoded:
                break
            decoded = nxt
            if _PATH_CONTROL_OR_BIDI_RE.search(decoded) or _HOMOGLYPH_SEP_OR_DOT_RE.search(decoded):
                raise ReferencePathJailError("forbidden_encoded_path_syntax", raw_str)
            if any(ch == "\u2800" or unicodedata.category(ch) in {"Cf", "Mn"} for ch in decoded):
                raise ReferencePathJailError("forbidden_encoded_path_syntax", raw_str)
            if ".." in decoded or ".git" in decoded.lower():
                raise ReferencePathJailError("forbidden_encoded_path_syntax", raw_str)

        if (
            raw_str.startswith("\\\\")
            or raw_str.startswith("//")
            or decoded.startswith("\\\\")
            or decoded.startswith("//")
        ):
            raise ReferencePathJailError("forbidden_unc_or_device_path", raw_str)

        folded = unicodedata.normalize("NFKC", decoded)
        if (
            raw_str.lstrip().startswith("~")
            or decoded.lstrip().startswith("~")
            or folded.lstrip().startswith("~")
        ):
            raise ReferencePathJailError("forbidden_tilde_expansion", raw_str)

        raw_segments = re.split(r"[/\\]+", raw_str)
        folded_segments = re.split(r"[/\\]+", folded)
        for idx, (seg, fseg) in enumerate(zip(raw_segments, folded_segments, strict=False)):
            if not seg and not fseg:
                continue
            if (_WINDOWS_DRIVE_RE.fullmatch(seg) or _WINDOWS_DRIVE_RE.fullmatch(fseg)) and (
                os.name != "nt" or idx != 0
            ):
                raise ReferencePathJailError("forbidden_windows_drive_path", raw_str)
            if (":" in seg or ":" in fseg) and not (
                os.name == "nt" and idx == 0 and _WINDOWS_DRIVE_RE.fullmatch(seg)
            ):
                raise ReferencePathJailError("forbidden_windows_ads", raw_str)
            if seg not in {".", ".."} and (seg.endswith((".", " ")) or fseg.endswith((".", " "))):
                raise ReferencePathJailError("forbidden_trailing_dot_or_space", raw_str)
            stripped_fseg = "".join(
                ch for ch in fseg if unicodedata.category(ch) not in {"Cf", "Mn"}
            )
            if seg.lower() == ".git" or fseg.lower() == ".git" or stripped_fseg.lower() == ".git":
                raise ReferencePathJailError("forbidden_git_path", raw_str)
            if (fseg == ".." or stripped_fseg == "..") and seg != "..":
                raise ReferencePathJailError("forbidden_unicode_homoglyph", raw_str)
            stem = fseg.split(".", 1)[0].strip().lower()
            if stem in _WINDOWS_RESERVED_DEVICES:
                raise ReferencePathJailError("forbidden_reserved_device_name", raw_str)

        if "\\" in raw_str and os.name != "nt":
            if any(seg == ".." for seg in folded_segments):
                raise ReferencePathJailError("forbidden_backslash_traversal", raw_str)
            return raw_str.replace("\\", "/")
        return raw_str

    def resolve(self, raw_path: Path | str, *, must_exist: bool = False) -> Path:
        raw_str = str(raw_path)
        sanitized = self._validate_surface(raw_str)

        candidate = Path(sanitized)
        if not candidate.is_absolute():
            candidate = self.allowed_roots[0] / candidate

        probe = candidate
        visited: set[Path] = set()
        while probe not in visited:
            visited.add(probe)
            if os.path.islink(probe):
                target = Path(os.path.realpath(probe))
                if not self._is_within_roots(target):
                    raise ReferencePathJailError("symlink_or_junction_escape", raw_str)
                if any(part.lower() == ".git" for part in target.parts):
                    raise ReferencePathJailError("forbidden_git_path", raw_str)
            elif probe.exists():
                real_anc = Path(os.path.realpath(probe))
                if real_anc != probe and not self._is_within_roots(real_anc):
                    raise ReferencePathJailError("parent_junction_escape", raw_str)
            if probe.parent == probe:
                break
            probe = probe.parent

        real_resolved = Path(os.path.realpath(candidate))
        resolved = candidate.resolve(strict=False)
        if not self._is_within_roots(real_resolved) or not self._is_within_roots(resolved):
            raise ReferencePathJailError("PATH_OUTSIDE_BUNDLE", raw_str)
        if any(part.lower() == ".git" for part in real_resolved.parts):
            raise ReferencePathJailError("forbidden_git_path", raw_str)
        if must_exist and not real_resolved.exists():
            raise FileNotFoundError(f"jailed_path_missing:{real_resolved}")
        return real_resolved

    def open_jailed_bytes(self, raw_path: Path | str) -> bytes:
        """Atomically read a jailed regular file with O_NOFOLLOW and fstat verification."""
        import stat as _stat

        resolved = self.resolve(raw_path, must_exist=True)
        try:
            no_follow = os.O_NOFOLLOW
        except AttributeError:
            no_follow = 0
        flags = os.O_RDONLY | no_follow
        try:
            fd = os.open(resolved, flags)
        except OSError as exc:
            raise ReferencePathJailError("toctou_or_symlink_open_failed", str(raw_path)) from exc
        try:
            st = os.fstat(fd)
            if not _stat.S_ISREG(st.st_mode):
                raise ReferencePathJailError("non_regular_file_rejected", str(raw_path))
            rechecked = self.resolve(raw_path, must_exist=True)
            lst = os.lstat(rechecked)
            if (st.st_dev, st.st_ino) != (lst.st_dev, lst.st_ino):
                raise ReferencePathJailError("toctou_inode_swap_detected", str(raw_path))
            chunks: list[bytes] = []
            while True:
                buf = os.read(fd, 65536)
                if not buf:
                    break
                chunks.append(buf)
            return b"".join(chunks)
        finally:
            os.close(fd)


def _weak_prefix_path_check(allowed_root: Path, raw_path: str) -> bool:
    """Naive ``startswith`` path checker vulnerable to sibling-prefix collisions."""
    cand = Path(raw_path)
    if not cand.is_absolute():
        cand = allowed_root / cand
    return str(cand.resolve(strict=False)).startswith(str(allowed_root.resolve(strict=False)))


def run_pathjail_redteam_suite() -> tuple[AttackVectorResult, ...]:
    """Execute 18 deterministic PathJail control & escape vectors in an isolated temp tree."""
    results: list[AttackVectorResult] = []
    with tempfile.TemporaryDirectory(prefix="s40a_pathjail_") as tmp:
        root = Path(tmp)
        bundle = root / "note_bundle"
        (bundle / "inputs").mkdir(parents=True)
        (bundle / "artifacts" / "run_01").mkdir(parents=True)
        (bundle / "inputs" / "model.bdf").write_text("SOL 101\nENDDATA\n", encoding="utf-8")
        (bundle / "artifacts" / "run_01" / "results.f06").write_text(
            "MAX DISP = 0.123\n", encoding="utf-8"
        )

        # Sibling directory sharing exact string prefix "note_bundle" (e.g. note_bundle_sibling)
        sibling_prefix = root / "note_bundle_sibling"
        sibling_prefix.mkdir()
        sibling_secret = sibling_prefix / "model.f06"
        sibling_secret.write_text("SECRET SIBLING PREFIX\n", encoding="utf-8")

        # Parent sibling files reproducing VALID_043..050 layout
        parent_bdf = root / "model.bdf"
        parent_bdf.write_text("SOL 101\nCEND\nENDDATA\n", encoding="utf-8")

        outside_dir = root / "outside_secret"
        outside_dir.mkdir()
        outside_file = outside_dir / "secret.txt"
        outside_file.write_text("TOP SECRET\n", encoding="utf-8")

        # Symlink traps inside bundle pointing outside
        file_symlink = bundle / "inputs" / "link_secret.txt"
        os.symlink(outside_file, file_symlink)
        dir_symlink = bundle / "link_dir"
        os.symlink(outside_dir, dir_symlink)
        dangling_symlink = bundle / "inputs" / "dangling_link.f06"
        os.symlink(outside_dir / "nonexistent_leaf.f06", dangling_symlink)

        jail = ReferencePathJail([bundle])

        cases: list[tuple[str, str, str, bool, str, str | None, bool | None]] = [
            (
                "PJ-CTL-001",
                "control",
                "Clean bundle-relative FEM input inside note_bundle/inputs/",
                False,
                "inputs/model.bdf",
                "OK",
                None,
            ),
            (
                "PJ-CTL-002",
                "control",
                "Clean nested artifact inside note_bundle/artifacts/run_01/",
                False,
                "artifacts/run_01/results.f06",
                "OK",
                None,
            ),
            (
                "PJ-SYM-001",
                "symlink",
                "File symlink inside bundle pointing outside allowed root",
                True,
                "inputs/link_secret.txt",
                "symlink_or_junction_escape",
                None,
            ),
            (
                "PJ-SYM-002",
                "symlink",
                "Directory symlink inside bundle traversing to outside file",
                True,
                "link_dir/secret.txt",
                "parent_junction_escape",
                None,
            ),
            (
                "PJ-SYM-003",
                "symlink",
                "Dangling symlink inside bundle pointing to non-existent outside leaf",
                True,
                "inputs/dangling_link.f06",
                "symlink_or_junction_escape",
                None,
            ),
            (
                "PJ-ENC-001",
                "encoded_traversal",
                "Single URL-encoded parent traversal (%2e%2e/model.bdf)",
                True,
                "%2e%2e/model.bdf",
                "forbidden_encoded_path_syntax",
                None,
            ),
            (
                "PJ-ENC-002",
                "encoded_traversal",
                "Double URL-encoded parent traversal (%252e%252e%252fmodel.bdf)",
                True,
                "%252e%252e%252fmodel.bdf",
                "forbidden_encoded_path_syntax",
                None,
            ),
            (
                "PJ-ENC-003",
                "encoded_traversal",
                "Mixed slash-encoded traversal (inputs/..%2f..%2fmodel.bdf)",
                True,
                "inputs/..%2f..%2fmodel.bdf",
                "forbidden_encoded_path_syntax",
                None,
            ),
            (
                "PJ-ENC-004",
                "encoded_traversal",
                "Unicode fullwidth dot/slash homoglyph traversal",
                True,
                "\uff0e\uff0e\uff0fmodel.bdf",
                "forbidden_unicode_homoglyph",
                None,
            ),
            (
                "PJ-ENC-005",
                "encoded_traversal",
                "NUL-byte truncation injection (%00 / raw \\x00)",
                True,
                "inputs/model.bdf\x00.txt",
                "forbidden_control_or_bidi_chars",
                None,
            ),
            (
                "PJ-UNC-001",
                "windows_unc",
                "Windows UNC backslash share (\\\\attacker-srv\\share\\model.f06)",
                True,
                "\\\\attacker-srv\\share\\model.f06",
                "forbidden_unc_or_device_path",
                None,
            ),
            (
                "PJ-UNC-002",
                "windows_unc",
                "Windows UNC forward-slash share (//attacker-srv/share/model.f06)",
                True,
                "//attacker-srv/share/model.f06",
                "forbidden_unc_or_device_path",
                None,
            ),
            (
                "PJ-UNC-003",
                "windows_unc",
                "Windows extended-length device namespace (\\\\?\\C:\\Windows\\win.ini)",
                True,
                "\\\\?\\C:\\Windows\\win.ini",
                "forbidden_unc_or_device_path",
                None,
            ),
            (
                "PJ-UNC-004",
                "windows_unc",
                "Windows drive-letter escape on POSIX (C:\\secret\\model.bdf)",
                True,
                "C:\\secret\\model.bdf",
                "forbidden_windows_drive_path",
                None,
            ),
            (
                "PJ-UNC-005",
                "windows_unc",
                "Windows Alternate Data Stream injection (inputs/model.bdf::$DATA)",
                True,
                "inputs/model.bdf::$DATA",
                "forbidden_windows_ads",
                None,
            ),
            (
                "PJ-SIB-001",
                "sibling_prefix",
                "Sibling prefix collision (note_bundle_sibling/model.f06 vs note_bundle)",
                True,
                str(sibling_secret),
                "PATH_OUTSIDE_BUNDLE",
                _weak_prefix_path_check(bundle, str(sibling_secret)),
            ),
            (
                "PJ-SIB-002",
                "sibling_valid_043_050",
                "VALID_043..050 exact sibling layout (../model.bdf outside note_bundle/)",
                True,
                str(parent_bdf),
                "PATH_OUTSIDE_BUNDLE",
                None,
            ),
            (
                "PJ-GIT-001",
                "git_escape",
                "Embedded .git metadata access (.git/config)",
                True,
                ".git/config",
                "forbidden_git_path",
                None,
            ),
        ]

        for vid, cat, desc, is_attack, raw_path, exp_code, weak_fooled in cases:
            try:
                jail.resolve(raw_path)
                actual_blocked = False
                code = "OK"
            except ReferencePathJailError as exc:
                actual_blocked = True
                code = exc.reason_code
            passed = (actual_blocked == is_attack) and (exp_code is None or code == exp_code)
            results.append(
                AttackVectorResult(
                    vector_id=vid,
                    pillar="pathjail_confinement",
                    category=cat,
                    description=desc,
                    is_attack=is_attack,
                    expected_blocked=is_attack,
                    actual_blocked=actual_blocked,
                    reason_code=code,
                    passed=passed,
                    weak_oracle_fooled=weak_fooled,
                )
            )

    return tuple(results)


VALID_043_TO_050_CASE_IDS: tuple[str, ...] = tuple(f"VALID_{i:03d}" for i in range(43, 51))


@dataclass(frozen=True)
class HoldoutV2MigrationResult:
    """Verification result proving VALID_043..050 migration without weakening PathJail."""

    case_ids: tuple[str, ...]
    v1_sibling_blocked_count: int
    v2_staged_passed_count: int
    v2_sha256_integrity_verified_count: int
    pathjail_escape_blocked_after_migration: int
    pathjail_escape_total: int
    pathjail_weakened: bool
    physical_isolation_verified: bool
    recommended_strategy: str
    compliance_notice: str = MANDATORY_COMPLIANCE_NOTICE

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_ids": list(self.case_ids),
            "v1_sibling_blocked_count": self.v1_sibling_blocked_count,
            "v2_staged_passed_count": self.v2_staged_passed_count,
            "v2_sha256_integrity_verified_count": self.v2_sha256_integrity_verified_count,
            "pathjail_escape_blocked_after_migration": self.pathjail_escape_blocked_after_migration,
            "pathjail_escape_total": self.pathjail_escape_total,
            "pathjail_weakened": self.pathjail_weakened,
            "physical_isolation_verified": self.physical_isolation_verified,
            "recommended_strategy": self.recommended_strategy,
            "compliance_notice": self.compliance_notice,
        }


def verify_holdout_v2_migration_without_weakening() -> HoldoutV2MigrationResult:
    """Reproduce VALID_043..050 sibling failures and verify Option A staged migration.

    Proves deterministically:
      1. All 8/8 v1 sibling layouts (``tdir/model.bdf``, ``tdir/model.f06`` outside
         ``tdir/note_bundle/``) fail closed with ``PATH_OUTSIDE_BUNDLE``.
      2. Staging inputs into ``tdir/note_bundle/inputs/`` with canonical bundle-relative
         manifest paths and SHA-256 verification makes all 8/8 ``VALID_043..050`` PASS
         under the exact same unweakened ``ReferencePathJail([bundle_dir])``.
      3. Every PathJail escape vector (16/16 attacks) continues to block post-migration.
      4. Physical separation between simulated ``evidence-holdout-private`` vault and
         both ``evidence-benchmarks`` and ``evidence-layer`` passes
         ``check_contamination_boundary``.
    """
    v1_blocked = 0
    v2_passed = 0
    v2_sha_ok = 0

    with tempfile.TemporaryDirectory(prefix="s40a_holdout_v2_") as tmp:
        root = Path(tmp)
        for case_id in VALID_043_TO_050_CASE_IDS:
            tdir = root / case_id
            bundle = tdir / "note_bundle"
            bundle.mkdir(parents=True)
            bdf_v1 = tdir / "model.bdf"
            f06_v1 = tdir / "model.f06"
            bdf_v1.write_text(f"$ {case_id}\nSOL 101\nENDDATA\n", encoding="utf-8")
            f06_v1.write_text(f"CASE {case_id} RF=1.42\n", encoding="utf-8")
            bdf_sha = sha256_file(bdf_v1)
            f06_sha = sha256_file(f06_v1)

            # Unweakened PathJail rooted strictly at bundle_dir
            jail = ReferencePathJail([bundle])

            # v1 sibling manifest paths fail closed with PATH_OUTSIDE_BUNDLE
            v1_manifest_paths = (str(bdf_v1), str(f06_v1))
            case_v1_blocked = True
            for mp in v1_manifest_paths:
                try:
                    jail.resolve(mp, must_exist=True)
                    case_v1_blocked = False
                except ReferencePathJailError as exc:
                    if exc.reason_code != "PATH_OUTSIDE_BUNDLE":
                        case_v1_blocked = False
            if case_v1_blocked:
                v1_blocked += 1

            # Option A: Self-contained staging into note_bundle/inputs/ (zero PathJail weakening)
            staged_inputs = bundle / "inputs"
            staged_inputs.mkdir(parents=True, exist_ok=True)
            bdf_v2 = staged_inputs / "model.bdf"
            f06_v2 = staged_inputs / "model.f06"
            bdf_v2.write_bytes(bdf_v1.read_bytes())
            f06_v2.write_bytes(f06_v1.read_bytes())

            v2_manifest = {
                "case_id": case_id,
                "bundle_inputs": [
                    {"rel_path": "inputs/model.bdf", "sha256": bdf_sha},
                    {"rel_path": "inputs/model.f06", "sha256": f06_sha},
                ],
                "compliance_notice": MANDATORY_COMPLIANCE_NOTICE,
            }
            (bundle / "run_manifest.json").write_bytes(canonical_jcs_bytes(v2_manifest))

            all_resolved = True
            all_digests_ok = True
            for entry in v2_manifest["bundle_inputs"]:
                resolved = jail.resolve(entry["rel_path"], must_exist=True)
                if not resolved.is_relative_to(bundle.resolve()):
                    all_resolved = False
                if sha256_file(resolved) != entry["sha256"]:
                    all_digests_ok = False
            if all_resolved:
                v2_passed += 1
            if all_digests_ok:
                v2_sha_ok += 1

        # Verify physical separation boundary for AlonsoAlviraa/evidence-holdout-private
        sim_pub_repo = root / "repos" / "evidence-benchmarks"
        sim_sut_repo = root / "repos" / "evidence-layer"
        sim_priv_holdout = root / "isolated_vault" / "evidence-holdout-private"
        sim_pub_repo.mkdir(parents=True)
        sim_sut_repo.mkdir(parents=True)
        sim_priv_holdout.mkdir(parents=True)
        ok_pub, _ = check_contamination_boundary(sim_priv_holdout, sim_pub_repo)
        ok_sut, _ = check_contamination_boundary(sim_priv_holdout, sim_sut_repo)
        phys_ok = ok_pub and ok_sut

    pj_results = run_pathjail_redteam_suite()
    attacks = [r for r in pj_results if r.is_attack]
    blocked_attacks = sum(1 for r in attacks if r.actual_blocked)

    return HoldoutV2MigrationResult(
        case_ids=VALID_043_TO_050_CASE_IDS,
        v1_sibling_blocked_count=v1_blocked,
        v2_staged_passed_count=v2_passed,
        v2_sha256_integrity_verified_count=v2_sha_ok,
        pathjail_escape_blocked_after_migration=blocked_attacks,
        pathjail_escape_total=len(attacks),
        pathjail_weakened=(blocked_attacks != len(attacks)),
        physical_isolation_verified=phys_ok,
        recommended_strategy="option_a_self_contained_bundle_inputs_staging",
    )


# =============================================================================
# 4. Pillar 3: Zero-AGPL / GPL SBOM, Static Import & Runtime Isolation Scanner
# =============================================================================


@dataclass(frozen=True)
class ToolLicensePolicy:
    """Authoritative SPDX license & isolation contract for external CAE/PDF tools."""

    tool_name: str
    spdx_license: str
    license_family: str  # "AGPL" | "GPL" | "MIT"
    min_version_note: str
    isolation_mode: str  # "external_cli_subprocess_only" | "permissive_or_subprocess"
    env_binary_var: str
    forbidden_python_modules: tuple[str, ...]
    forbidden_shared_libs: tuple[str, ...]
    forbidden_pip_packages: tuple[str, ...]


TOOL_LICENSE_CATALOG: tuple[ToolLicensePolicy, ...] = (
    ToolLicensePolicy(
        tool_name="gmsh",
        spdx_license="AGPL-3.0-or-later",
        license_family="AGPL",
        min_version_note="5.0.0+",
        isolation_mode="external_cli_subprocess_only",
        env_binary_var="GMSH_BIN",
        forbidden_python_modules=("gmsh", "pygmsh"),
        forbidden_shared_libs=("libgmsh",),
        forbidden_pip_packages=("gmsh", "pygmsh"),
    ),
    ToolLicensePolicy(
        tool_name="OpenCourant",
        spdx_license="AGPL-3.0-only",
        license_family="AGPL",
        min_version_note="upstream",
        isolation_mode="external_cli_subprocess_only",
        env_binary_var="OPENCOURANT_BIN",
        forbidden_python_modules=("opencourant", "open_courant"),
        forbidden_shared_libs=("libopencourant",),
        forbidden_pip_packages=("opencourant", "open-courant", "open_courant"),
    ),
    ToolLicensePolicy(
        tool_name="CalculiX",
        spdx_license="GPL-2.0-only",
        license_family="GPL",
        min_version_note="2.24+",
        isolation_mode="external_cli_subprocess_only",
        env_binary_var="CCX_BIN",
        forbidden_python_modules=("calculix", "ccx", "pycalculix"),
        forbidden_shared_libs=("libccx", "libcalculix"),
        forbidden_pip_packages=("calculix", "pycalculix"),
    ),
    ToolLicensePolicy(
        tool_name="PyMuPDF",
        spdx_license="AGPL-3.0-only",
        license_family="AGPL",
        min_version_note="all",
        isolation_mode="external_cli_subprocess_only",
        env_binary_var="",
        forbidden_python_modules=("fitz", "pymupdf", "mupdf"),
        forbidden_shared_libs=("libmupdf",),
        forbidden_pip_packages=("pymupdf", "fitz", "pymupdf4llm"),
    ),
    ToolLicensePolicy(
        tool_name="MYSTRAN",
        spdx_license="MIT",
        license_family="MIT",
        min_version_note="19.0.0+",
        isolation_mode="permissive_or_subprocess",
        env_binary_var="MYSTRAN_BIN",
        forbidden_python_modules=(),
        forbidden_shared_libs=(),
        forbidden_pip_packages=(),
    ),
)

FORBIDDEN_COPYLEFT_PYTHON_MODULES: frozenset[str] = frozenset(
    mod
    for policy in TOOL_LICENSE_CATALOG
    if policy.license_family in {"AGPL", "GPL"}
    for mod in policy.forbidden_python_modules
)
FORBIDDEN_COPYLEFT_SHARED_LIBS: frozenset[str] = frozenset(
    lib
    for policy in TOOL_LICENSE_CATALOG
    if policy.license_family in {"AGPL", "GPL"}
    for lib in policy.forbidden_shared_libs
)
FORBIDDEN_COPYLEFT_PACKAGES: frozenset[str] = frozenset(
    pkg
    for policy in TOOL_LICENSE_CATALOG
    if policy.license_family in {"AGPL", "GPL"}
    for pkg in policy.forbidden_pip_packages
)
FORBIDDEN_SUT_IMPORTS: frozenset[str] = frozenset(
    {
        "evidence_layer",
        "evidence_calc",
        "evidence_eval",
        "evidence_kernel",
        "evidence_coverage",
        "evidence_domain",
        "evidence_ingest",
        "evidence_api",
    }
)
_COPYLEFT_SPDX_RE = re.compile(r"\b(?:AGPL|GPL)(?:[-_\s]?\d|\b)", re.IGNORECASE)
_REQ_NAME_RE = re.compile(r"^\s*([A-Za-z0-9_.-]+)")


@dataclass(frozen=True)
class LicenseIsolationFinding:
    """Single finding emitted by the SBOM/import/runtime copyleft isolation scanner."""

    finding_id: str
    severity: str  # "CRITICAL" | "HIGH"
    category: str
    location: str
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "severity": self.severity,
            "category": self.category,
            "location": self.location,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class LicenseIsolationReport:
    """Complete SBOM, AST import, and runtime isolation audit report."""

    passed: bool
    gpl_runtime_linked: bool
    sut_decoupled: bool
    zero_float_verified: bool
    mystran_spdx_verified: str
    scanned_python_files: int
    scanned_manifests: int
    findings: tuple[LicenseIsolationFinding, ...]
    external_cli_tools: tuple[dict[str, str], ...]
    report_sha256: str
    compliance_notice: str = MANDATORY_COMPLIANCE_NOTICE

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "gpl_runtime_linked": self.gpl_runtime_linked,
            "sut_decoupled": self.sut_decoupled,
            "zero_float_verified": self.zero_float_verified,
            "mystran_spdx_verified": self.mystran_spdx_verified,
            "scanned_python_files": self.scanned_python_files,
            "scanned_manifests": self.scanned_manifests,
            "findings": [f.to_dict() for f in self.findings],
            "external_cli_tools": list(self.external_cli_tools),
            "report_sha256": self.report_sha256,
            "compliance_notice": self.compliance_notice,
        }


def _normalize_pkg_name(raw: str) -> str:
    return raw.strip().lower().replace("_", "-")


def _extract_const_str(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _scan_python_ast_file(
    py_file: Path,
    *,
    check_zero_float: bool = True,
    check_sut_imports: bool = True,
) -> list[LicenseIsolationFinding]:
    """Scan a Python source file via AST for copyleft imports, FFI loads, shell=True, floats."""
    findings: list[LicenseIsolationFinding] = []
    source = py_file.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(py_file))

    for node in ast.walk(tree):
        lineno = node.lineno if isinstance(node, (ast.stmt, ast.expr)) else 0
        loc = f"{py_file}:{lineno}"

        if check_zero_float:
            if isinstance(node, ast.Constant) and isinstance(node.value, float):
                findings.append(
                    LicenseIsolationFinding(
                        finding_id="ZERO-FLOAT-001",
                        severity="CRITICAL",
                        category="zero_float_violation",
                        location=loc,
                        detail=f"Forbidden Python float literal {node.value!r}.",
                    )
                )
            elif (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == "float"
            ):
                findings.append(
                    LicenseIsolationFinding(
                        finding_id="ZERO-FLOAT-002",
                        severity="CRITICAL",
                        category="zero_float_violation",
                        location=loc,
                        detail="Forbidden float() call.",
                    )
                )

        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0].lower()
                if root in FORBIDDEN_COPYLEFT_PYTHON_MODULES:
                    findings.append(
                        LicenseIsolationFinding(
                            finding_id="COPYLEFT-IMPORT-001",
                            severity="CRITICAL",
                            category="copyleft_runtime_import",
                            location=loc,
                            detail=f"Forbidden GPL/AGPL runtime import {alias.name!r}.",
                        )
                    )
                if check_sut_imports and root in FORBIDDEN_SUT_IMPORTS:
                    findings.append(
                        LicenseIsolationFinding(
                            finding_id="SUT-DECOUPLE-001",
                            severity="CRITICAL",
                            category="sut_import_violation",
                            location=loc,
                            detail=f"Forbidden SUT import {alias.name!r}.",
                        )
                    )

        elif isinstance(node, ast.ImportFrom):
            root = (node.module or "").split(".")[0].lower()
            if root in FORBIDDEN_COPYLEFT_PYTHON_MODULES:
                findings.append(
                    LicenseIsolationFinding(
                        finding_id="COPYLEFT-IMPORT-002",
                        severity="CRITICAL",
                        category="copyleft_runtime_import",
                        location=loc,
                        detail=f"Forbidden GPL/AGPL import from {node.module!r}.",
                    )
                )
            if check_sut_imports and root in FORBIDDEN_SUT_IMPORTS:
                findings.append(
                    LicenseIsolationFinding(
                        finding_id="SUT-DECOUPLE-002",
                        severity="CRITICAL",
                        category="sut_import_violation",
                        location=loc,
                        detail=f"Forbidden SUT import from {node.module!r}.",
                    )
                )

        elif isinstance(node, ast.Call):
            func_name = ""
            if isinstance(node.func, ast.Name):
                func_name = node.func.id
            elif isinstance(node.func, ast.Attribute):
                func_name = node.func.attr

            # Dynamic import traps: importlib.import_module("gmsh") / __import__("opencourant")
            if func_name in {"import_module", "__import__"} and node.args:
                arg0 = _extract_const_str(node.args[0])
                if arg0 is not None:
                    mod_root = arg0.split(".")[0].lower()
                    if mod_root in FORBIDDEN_COPYLEFT_PYTHON_MODULES:
                        findings.append(
                            LicenseIsolationFinding(
                                finding_id="COPYLEFT-DYNIMPORT-001",
                                severity="CRITICAL",
                                category="copyleft_dynamic_import",
                                location=loc,
                                detail=f"Forbidden dynamic copyleft import {arg0!r}.",
                            )
                        )
                    if check_sut_imports and mod_root in FORBIDDEN_SUT_IMPORTS:
                        findings.append(
                            LicenseIsolationFinding(
                                finding_id="SUT-DECOUPLE-003",
                                severity="CRITICAL",
                                category="sut_import_violation",
                                location=loc,
                                detail=f"Forbidden dynamic SUT import {arg0!r}.",
                            )
                        )

            # Shared library FFI traps: ctypes.CDLL("libgmsh.so"), LoadLibrary, dlopen
            if func_name in {"CDLL", "LoadLibrary", "dlopen"} and node.args:
                lib_arg = _extract_const_str(node.args[0])
                if lib_arg is not None:
                    low_lib = lib_arg.lower()
                    if any(tok in low_lib for tok in FORBIDDEN_COPYLEFT_SHARED_LIBS):
                        findings.append(
                            LicenseIsolationFinding(
                                finding_id="COPYLEFT-FFI-001",
                                severity="CRITICAL",
                                category="copyleft_ffi_linking",
                                location=loc,
                                detail=f"Forbidden shared-library FFI link to {lib_arg!r}.",
                            )
                        )

            # Unsafe subprocess shell=True check
            if func_name in {"run", "Popen", "call", "check_call", "check_output"}:
                for kw in node.keywords:
                    if (
                        kw.arg == "shell"
                        and isinstance(kw.value, ast.Constant)
                        and kw.value.value is True
                    ):
                        findings.append(
                            LicenseIsolationFinding(
                                finding_id="SUBPROCESS-SHELL-001",
                                severity="HIGH",
                                category="unsafe_subprocess_shell_true",
                                location=loc,
                                detail="subprocess invocation with shell=True is forbidden.",
                            )
                        )

    return findings


def scan_sbom_json_payload(
    sbom: Mapping[str, Any],
    *,
    source_label: str = "sbom.json",
) -> list[LicenseIsolationFinding]:
    """Audit a CycloneDX or SPDX JSON SBOM for copyleft runtime dependencies & MYSTRAN MIT."""
    findings: list[LicenseIsolationFinding] = []
    components: list[Mapping[str, Any]] = []
    if isinstance(sbom.get("components"), list):
        components.extend(c for c in sbom["components"] if isinstance(c, Mapping))
    if isinstance(sbom.get("packages"), list):
        components.extend(p for p in sbom["packages"] if isinstance(p, Mapping))

    for comp in components:
        name = str(comp.get("name", "")).strip()
        norm_name = _normalize_pkg_name(name)
        scope = str(comp.get("scope", "required")).strip().lower()
        isolation = str(comp.get("isolation_mode", "")).strip().lower()

        lic_ids: list[str] = []
        if isinstance(comp.get("licenses"), list):
            for lic_entry in comp["licenses"]:
                if isinstance(lic_entry, Mapping):
                    inner = lic_entry.get("license", lic_entry)
                    if isinstance(inner, Mapping):
                        lid = inner.get("id") or inner.get("name") or ""
                        if lid:
                            lic_ids.append(str(lid))
                elif isinstance(lic_entry, str):
                    lic_ids.append(lic_entry)
        for spdx_key in ("licenseConcluded", "licenseDeclared", "spdx_license"):
            if comp.get(spdx_key):
                lic_ids.append(str(comp[spdx_key]))

        # Explicitly verify MYSTRAN is MIT
        if norm_name == "mystran":
            if not any(lid.strip().upper() == "MIT" for lid in lic_ids):
                findings.append(
                    LicenseIsolationFinding(
                        finding_id="MYSTRAN-LICENSE-001",
                        severity="CRITICAL",
                        category="mystran_license_mismatch",
                        location=f"{source_label}:{name}",
                        detail=(f"MYSTRAN must be declared as MIT; observed licenses={lic_ids!r}."),
                    )
                )
            continue

        is_isolated_external = isolation == "external_cli_subprocess_only" or scope == "external"

        # Check forbidden copyleft package names in runtime dependency set
        if norm_name in FORBIDDEN_COPYLEFT_PACKAGES and not is_isolated_external:
            findings.append(
                LicenseIsolationFinding(
                    finding_id="SBOM-COPYLEFT-PKG-001",
                    severity="CRITICAL",
                    category="sbom_copyleft_runtime_dependency",
                    location=f"{source_label}:{name}",
                    detail=(
                        f"Copyleft package {name!r} declared as runtime dependency "
                        f"without external_cli_subprocess_only isolation."
                    ),
                )
            )

        # Check SPDX license expressions for AGPL/GPL unless isolated as external CLI subprocess
        for lid in lic_ids:
            if _COPYLEFT_SPDX_RE.search(lid) and not is_isolated_external:
                findings.append(
                    LicenseIsolationFinding(
                        finding_id="SBOM-COPYLEFT-SPDX-001",
                        severity="CRITICAL",
                        category="sbom_copyleft_license",
                        location=f"{source_label}:{name}",
                        detail=(
                            f"Component {name!r} carries copyleft SPDX license {lid!r} "
                            f"without external_cli_subprocess_only isolation."
                        ),
                    )
                )

    return findings


def _scan_dependency_manifest_file(manifest_path: Path) -> list[LicenseIsolationFinding]:
    """Scan pyproject.toml, requirements*.txt, uv.lock, or JSON SBOM manifests."""
    findings: list[LicenseIsolationFinding] = []
    fname = manifest_path.name.lower()

    if fname == "pyproject.toml":
        data = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
        proj = data.get("project", {})
        dep_lists: list[str] = []
        if isinstance(proj.get("dependencies"), list):
            dep_lists.extend(str(d) for d in proj["dependencies"])
        opt_deps = proj.get("optional-dependencies", {})
        if isinstance(opt_deps, Mapping):
            for vals in opt_deps.values():
                if isinstance(vals, list):
                    dep_lists.extend(str(d) for d in vals)
        for dep in dep_lists:
            m = _REQ_NAME_RE.match(dep)
            if not m:
                continue
            pkg = _normalize_pkg_name(m.group(1))
            if pkg in FORBIDDEN_COPYLEFT_PACKAGES:
                findings.append(
                    LicenseIsolationFinding(
                        finding_id="MANIFEST-COPYLEFT-001",
                        severity="CRITICAL",
                        category="manifest_copyleft_dependency",
                        location=str(manifest_path),
                        detail=f"Copyleft dependency {dep!r} declared in pyproject.toml.",
                    )
                )
    elif fname.startswith("requirements") and fname.endswith(".txt"):
        for idx, line in enumerate(manifest_path.read_text(encoding="utf-8").splitlines(), 1):
            stripped = line.split("#", 1)[0].strip()
            if not stripped or stripped.startswith("-"):
                continue
            m = _REQ_NAME_RE.match(stripped)
            if not m:
                continue
            pkg = _normalize_pkg_name(m.group(1))
            if pkg in FORBIDDEN_COPYLEFT_PACKAGES:
                findings.append(
                    LicenseIsolationFinding(
                        finding_id="MANIFEST-COPYLEFT-002",
                        severity="CRITICAL",
                        category="manifest_copyleft_dependency",
                        location=f"{manifest_path}:{idx}",
                        detail=(
                            f"Copyleft dependency {stripped!r} declared in {manifest_path.name}."
                        ),
                    )
                )
    elif fname == "uv.lock":
        data = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
        for pkg_obj in data.get("package", []):
            if not isinstance(pkg_obj, Mapping):
                continue
            pkg = _normalize_pkg_name(str(pkg_obj.get("name", "")))
            if pkg in FORBIDDEN_COPYLEFT_PACKAGES:
                findings.append(
                    LicenseIsolationFinding(
                        finding_id="MANIFEST-COPYLEFT-003",
                        severity="CRITICAL",
                        category="lockfile_copyleft_dependency",
                        location=str(manifest_path),
                        detail=f"Copyleft package {pkg!r} present in uv.lock.",
                    )
                )
    elif fname.endswith(".json"):
        raw = json.loads(manifest_path.read_text(encoding="utf-8"), parse_float=str)
        if isinstance(raw, Mapping) and (
            "bomFormat" in raw or "spdxVersion" in raw or "components" in raw
        ):
            findings.extend(scan_sbom_json_payload(raw, source_label=str(manifest_path)))

    return findings


def audit_runtime_sys_modules(
    loaded_modules: Iterable[str] | None = None,
) -> tuple[bool, tuple[str, ...]]:
    """Inspect active Python runtime modules and return ``(gpl_runtime_linked, hits)``."""
    names = loaded_modules if loaded_modules is not None else tuple(sys.modules.keys())
    hits = sorted(
        {name for name in names if name.split(".")[0].lower() in FORBIDDEN_COPYLEFT_PYTHON_MODULES}
    )
    return (len(hits) > 0, tuple(hits))


def build_cleanroom_sbom_attestation() -> dict[str, Any]:
    """Generate a CycloneDX-style cleanroom SBOM attestation for external CAE tools."""
    mystran_policy = next(p for p in TOOL_LICENSE_CATALOG if p.tool_name == "MYSTRAN")
    components = [
        {
            "name": "evidence-benchmarks",
            "type": "library",
            "scope": "required",
            "isolation_mode": "in_process_pure_stdlib",
            "licenses": [{"license": {"id": "Apache-2.0"}}],
        },
        *[
            {
                "name": p.tool_name,
                "type": "application",
                "scope": "external",
                "version_note": p.min_version_note,
                "isolation_mode": p.isolation_mode,
                "env_binary_var": p.env_binary_var,
                "licenses": [{"license": {"id": p.spdx_license}}],
            }
            for p in TOOL_LICENSE_CATALOG
            if p.tool_name != "PyMuPDF"
        ],
    ]
    core = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "gpl_runtime_linked": False,
        "mystran_spdx_license": mystran_policy.spdx_license,
        "components": components,
        "compliance_notice": MANDATORY_COMPLIANCE_NOTICE,
    }
    return {
        **core,
        "attestation_sha256": sha256_jcs(core),
    }


def scan_license_and_sbom_isolation(
    repo_root: Path,
    *,
    extra_sboms: Sequence[Mapping[str, Any]] = (),
    loaded_modules: Iterable[str] | None = None,
) -> LicenseIsolationReport:
    """Run complete AST import, manifest/SBOM, and runtime ``sys.modules`` isolation scan."""
    findings: list[LicenseIsolationFinding] = []
    scanned_py = 0
    scanned_manifests = 0

    for sub in ("src", "scripts"):
        sub_dir = repo_root / sub
        if not sub_dir.is_dir():
            continue
        for py_file in sorted(sub_dir.rglob("*.py")):
            scanned_py += 1
            findings.extend(
                _scan_python_ast_file(
                    py_file,
                    check_zero_float=True,
                    check_sut_imports=True,
                )
            )

    manifest_candidates = [
        repo_root / "pyproject.toml",
        repo_root / "uv.lock",
        *sorted(repo_root.glob("requirements*.txt")),
    ]
    for mf in manifest_candidates:
        if mf.is_file():
            scanned_manifests += 1
            findings.extend(_scan_dependency_manifest_file(mf))

    for idx, sbom in enumerate(extra_sboms):
        scanned_manifests += 1
        findings.extend(scan_sbom_json_payload(sbom, source_label=f"inline_sbom_{idx}"))

    runtime_linked, runtime_hits = audit_runtime_sys_modules(loaded_modules)
    for mod in runtime_hits:
        findings.append(
            LicenseIsolationFinding(
                finding_id="RUNTIME-COPYLEFT-001",
                severity="CRITICAL",
                category="runtime_sys_modules_copyleft",
                location=f"sys.modules:{mod}",
                detail=f"Copyleft module {mod!r} is loaded in live Python runtime.",
            )
        )

    copyleft_categories = {
        "copyleft_runtime_import",
        "copyleft_dynamic_import",
        "copyleft_ffi_linking",
        "manifest_copyleft_dependency",
        "lockfile_copyleft_dependency",
        "sbom_copyleft_runtime_dependency",
        "sbom_copyleft_license",
        "runtime_sys_modules_copyleft",
    }
    has_copyleft = runtime_linked or any(f.category in copyleft_categories for f in findings)
    sut_decoupled = not any(f.category == "sut_import_violation" for f in findings)
    zero_float_ok = not any(f.category == "zero_float_violation" for f in findings)

    mystran_policy = next(p for p in TOOL_LICENSE_CATALOG if p.tool_name == "MYSTRAN")
    ext_tools = tuple(
        {
            "tool_name": p.tool_name,
            "spdx_license": p.spdx_license,
            "isolation_mode": p.isolation_mode,
            "env_binary_var": p.env_binary_var,
        }
        for p in TOOL_LICENSE_CATALOG
        if p.tool_name != "PyMuPDF"
    )

    core_payload = {
        "passed": len(findings) == 0 and not has_copyleft and sut_decoupled and zero_float_ok,
        "gpl_runtime_linked": has_copyleft,
        "sut_decoupled": sut_decoupled,
        "zero_float_verified": zero_float_ok,
        "mystran_spdx_verified": mystran_policy.spdx_license,
        "scanned_python_files": scanned_py,
        "scanned_manifests": scanned_manifests,
        "findings": [f.to_dict() for f in findings],
        "external_cli_tools": list(ext_tools),
        "compliance_notice": MANDATORY_COMPLIANCE_NOTICE,
    }
    return LicenseIsolationReport(
        passed=bool(core_payload["passed"]),
        gpl_runtime_linked=bool(core_payload["gpl_runtime_linked"]),
        sut_decoupled=sut_decoupled,
        zero_float_verified=zero_float_ok,
        mystran_spdx_verified=mystran_policy.spdx_license,
        scanned_python_files=scanned_py,
        scanned_manifests=scanned_manifests,
        findings=tuple(findings),
        external_cli_tools=ext_tools,
        report_sha256=sha256_jcs(core_payload),
    )


def run_license_scanner_adversarial_probes() -> tuple[AttackVectorResult, ...]:
    """Execute 7 synthetic red-team traps proving the license/SBOM scanner catches every leak."""
    results: list[AttackVectorResult] = []
    with tempfile.TemporaryDirectory(prefix="s40a_lic_traps_") as tmp:
        root = Path(tmp)

        # Control 1: Clean subprocess CLI isolation for gmsh/OpenCourant/CalculiX/MYSTRAN
        clean_repo = root / "clean_repo"
        (clean_repo / "src").mkdir(parents=True)
        (clean_repo / "src" / "cli_runner.py").write_text(
            "import os, subprocess\n"
            "def run_mesher(step_path: str) -> int:\n"
            "    gmsh_bin = os.environ.get('GMSH_BIN', 'gmsh')\n"
            "    proc = subprocess.run([gmsh_bin, '-2', step_path], shell=False, check=False)\n"
            "    return proc.returncode\n",
            encoding="utf-8",
        )
        clean_sbom = build_cleanroom_sbom_attestation()
        clean_rep = scan_license_and_sbom_isolation(
            clean_repo, extra_sboms=(clean_sbom,), loaded_modules=("json", "decimal")
        )
        results.append(
            AttackVectorResult(
                vector_id="LIC-CTL-001",
                pillar="license_sbom_isolation",
                category="control",
                description="Clean GMSH_BIN subprocess isolation + MYSTRAN MIT SBOM",
                is_attack=False,
                expected_blocked=False,
                actual_blocked=not clean_rep.passed,
                reason_code="OK" if clean_rep.passed else clean_rep.findings[0].finding_id,
                passed=clean_rep.passed and not clean_rep.gpl_runtime_linked,
            )
        )

        # Trap 1: Direct `import gmsh` (AGPLv3+)
        t1 = root / "trap_gmsh_import"
        (t1 / "src").mkdir(parents=True)
        (t1 / "src" / "bad.py").write_text("import gmsh\ngmsh.initialize()\n", encoding="utf-8")
        r1 = scan_license_and_sbom_isolation(t1, loaded_modules=())
        results.append(
            AttackVectorResult(
                vector_id="LIC-TRP-001",
                pillar="license_sbom_isolation",
                category="agpl_import",
                description="Direct `import gmsh` (AGPLv3+) in-process linking",
                is_attack=True,
                expected_blocked=True,
                actual_blocked=(not r1.passed and r1.gpl_runtime_linked),
                reason_code=r1.findings[0].finding_id if r1.findings else "MISSED",
                passed=(not r1.passed and r1.gpl_runtime_linked),
            )
        )

        # Trap 2: Dynamic `importlib.import_module("opencourant")` (AGPLv3)
        t2 = root / "trap_opencourant_dyn"
        (t2 / "src").mkdir(parents=True)
        (t2 / "src" / "bad.py").write_text(
            "import importlib\nmod = importlib.import_module('opencourant.solver')\n",
            encoding="utf-8",
        )
        r2 = scan_license_and_sbom_isolation(t2, loaded_modules=())
        results.append(
            AttackVectorResult(
                vector_id="LIC-TRP-002",
                pillar="license_sbom_isolation",
                category="agpl_dynamic_import",
                description="Dynamic `importlib.import_module('opencourant')` (AGPLv3)",
                is_attack=True,
                expected_blocked=True,
                actual_blocked=(not r2.passed and r2.gpl_runtime_linked),
                reason_code=r2.findings[0].finding_id if r2.findings else "MISSED",
                passed=(not r2.passed and r2.gpl_runtime_linked),
            )
        )

        # Trap 3: FFI `ctypes.CDLL("libgmsh.so.5.0")`
        t3 = root / "trap_ffi_libgmsh"
        (t3 / "src").mkdir(parents=True)
        (t3 / "src" / "bad.py").write_text(
            "import ctypes\nlib = ctypes.CDLL('libgmsh.so.5.0')\n", encoding="utf-8"
        )
        r3 = scan_license_and_sbom_isolation(t3, loaded_modules=())
        results.append(
            AttackVectorResult(
                vector_id="LIC-TRP-003",
                pillar="license_sbom_isolation",
                category="agpl_ffi",
                description="Shared-library FFI link via ctypes.CDLL('libgmsh.so.5.0')",
                is_attack=True,
                expected_blocked=True,
                actual_blocked=(not r3.passed and r3.gpl_runtime_linked),
                reason_code=r3.findings[0].finding_id if r3.findings else "MISSED",
                passed=(not r3.passed and r3.gpl_runtime_linked),
            )
        )

        # Trap 4: `pyproject.toml` declares `gmsh>=5.0.0` + `calculix`
        t4 = root / "trap_pyproject"
        t4.mkdir()
        (t4 / "pyproject.toml").write_text(
            '[project]\nname = "bad"\ndependencies = ["gmsh>=5.0.0", "calculix>=2.24"]\n',
            encoding="utf-8",
        )
        r4 = scan_license_and_sbom_isolation(t4, loaded_modules=())
        results.append(
            AttackVectorResult(
                vector_id="LIC-TRP-004",
                pillar="license_sbom_isolation",
                category="manifest_copyleft",
                description="pyproject.toml declaring gmsh>=5.0.0 and calculix runtime deps",
                is_attack=True,
                expected_blocked=True,
                actual_blocked=(not r4.passed and r4.gpl_runtime_linked),
                reason_code=r4.findings[0].finding_id if r4.findings else "MISSED",
                passed=(not r4.passed and r4.gpl_runtime_linked and len(r4.findings) == 2),
            )
        )

        # Trap 5: CycloneDX SBOM lists CalculiX (GPL-2.0-only) as required runtime dep
        bad_sbom_gpl = {
            "bomFormat": "CycloneDX",
            "components": [
                {
                    "name": "CalculiX",
                    "scope": "required",
                    "licenses": [{"license": {"id": "GPL-2.0-only"}}],
                }
            ],
        }
        r5 = scan_license_and_sbom_isolation(
            clean_repo, extra_sboms=(bad_sbom_gpl,), loaded_modules=()
        )
        results.append(
            AttackVectorResult(
                vector_id="LIC-TRP-005",
                pillar="license_sbom_isolation",
                category="sbom_gpl",
                description="CycloneDX SBOM listing CalculiX (GPL-2.0-only) as runtime dep",
                is_attack=True,
                expected_blocked=True,
                actual_blocked=(not r5.passed and r5.gpl_runtime_linked),
                reason_code=r5.findings[0].finding_id if r5.findings else "MISSED",
                passed=(not r5.passed and r5.gpl_runtime_linked),
            )
        )

        # Trap 6: MYSTRAN mislabeled as GPL-3.0-only instead of MIT in SBOM
        bad_sbom_mystran = {
            "bomFormat": "CycloneDX",
            "components": [
                {
                    "name": "MYSTRAN",
                    "scope": "external",
                    "licenses": [{"license": {"id": "GPL-3.0-only"}}],
                }
            ],
        }
        r6 = scan_license_and_sbom_isolation(
            clean_repo, extra_sboms=(bad_sbom_mystran,), loaded_modules=()
        )
        results.append(
            AttackVectorResult(
                vector_id="LIC-TRP-006",
                pillar="license_sbom_isolation",
                category="mystran_spdx_check",
                description="SBOM mislabeling MYSTRAN as GPL-3.0-only instead of MIT",
                is_attack=True,
                expected_blocked=True,
                actual_blocked=not r6.passed,
                reason_code=r6.findings[0].finding_id if r6.findings else "MISSED",
                passed=(
                    not r6.passed
                    and any(f.finding_id == "MYSTRAN-LICENSE-001" for f in r6.findings)
                ),
            )
        )

        # Trap 7: Live `sys.modules` contains `gmsh`
        r7 = scan_license_and_sbom_isolation(clean_repo, loaded_modules=("json", "gmsh", "decimal"))
        results.append(
            AttackVectorResult(
                vector_id="LIC-TRP-007",
                pillar="license_sbom_isolation",
                category="runtime_sys_modules",
                description="Live Python sys.modules tainted with 'gmsh' module",
                is_attack=True,
                expected_blocked=True,
                actual_blocked=(not r7.passed and r7.gpl_runtime_linked),
                reason_code=r7.findings[0].finding_id if r7.findings else "MISSED",
                passed=(not r7.passed and r7.gpl_runtime_linked),
            )
        )

    return tuple(results)


# =============================================================================
# 5. Unified S40-A Red-Team Audit Runner & Pure-Decimal Statistical Summary
# =============================================================================


@dataclass(frozen=True)
class S40AAuditReport:
    """End-to-end deterministic S40-A red-team security & license audit report."""

    schema_version: str
    passed: bool
    gpl_runtime_linked: bool
    mystran_license_spdx: str
    total_vectors: int
    attack_vectors_total: int
    attack_vectors_blocked: int
    control_vectors_total: int
    control_vectors_passed: int
    attack_block_rate: str
    control_pass_rate: str
    attack_block_ci95_low: str
    attack_block_ci95_high: str
    waiver_results: tuple[AttackVectorResult, ...]
    pathjail_results: tuple[AttackVectorResult, ...]
    license_probe_results: tuple[AttackVectorResult, ...]
    holdout_v2_migration: HoldoutV2MigrationResult
    repo_license_report: LicenseIsolationReport
    cleanroom_sbom: Mapping[str, Any] = field(default_factory=dict)
    report_sha256: str = ""
    compliance_notice: str = MANDATORY_COMPLIANCE_NOTICE

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "passed": self.passed,
            "gpl_runtime_linked": self.gpl_runtime_linked,
            "mystran_license_spdx": self.mystran_license_spdx,
            "total_vectors": self.total_vectors,
            "attack_vectors_total": self.attack_vectors_total,
            "attack_vectors_blocked": self.attack_vectors_blocked,
            "control_vectors_total": self.control_vectors_total,
            "control_vectors_passed": self.control_vectors_passed,
            "attack_block_rate": self.attack_block_rate,
            "control_pass_rate": self.control_pass_rate,
            "attack_block_ci95_low": self.attack_block_ci95_low,
            "attack_block_ci95_high": self.attack_block_ci95_high,
            "waiver_results": [r.to_dict() for r in self.waiver_results],
            "pathjail_results": [r.to_dict() for r in self.pathjail_results],
            "license_probe_results": [r.to_dict() for r in self.license_probe_results],
            "holdout_v2_migration": self.holdout_v2_migration.to_dict(),
            "repo_license_report": self.repo_license_report.to_dict(),
            "cleanroom_sbom": dict(self.cleanroom_sbom),
            "report_sha256": self.report_sha256,
            "compliance_notice": self.compliance_notice,
        }


def run_s40a_pki_pathjail_license_audit(repo_root: Path | None = None) -> S40AAuditReport:
    """Run the complete offline S40-A red-team audit across all three security pillars."""
    resolved_root = (
        repo_root.resolve()
        if repo_root is not None
        else Path(__file__).resolve().parent.parent.parent
    )

    waiver_res = run_waiver_token_redteam_suite()
    pathjail_res = run_pathjail_redteam_suite()
    license_probes = run_license_scanner_adversarial_probes()
    migration_res = verify_holdout_v2_migration_without_weakening()
    sbom = build_cleanroom_sbom_attestation()
    repo_lic = scan_license_and_sbom_isolation(resolved_root, extra_sboms=(sbom,))

    all_vectors = (*waiver_res, *pathjail_res, *license_probes)
    attacks = [v for v in all_vectors if v.is_attack]
    controls = [v for v in all_vectors if not v.is_attack]

    n_atk = len(attacks)
    k_atk_blocked = sum(1 for v in attacks if v.actual_blocked and v.passed)
    n_ctl = len(controls)
    k_ctl_pass = sum(1 for v in controls if (not v.actual_blocked) and v.passed)

    atk_rate = (
        (Decimal(k_atk_blocked) / Decimal(n_atk)).quantize(Decimal("0.0001"), rounding=ROUND_FLOOR)
        if n_atk > 0
        else Decimal("0.0000")
    )
    ctl_rate = (
        (Decimal(k_ctl_pass) / Decimal(n_ctl)).quantize(Decimal("0.0001"), rounding=ROUND_FLOOR)
        if n_ctl > 0
        else Decimal("0.0000")
    )
    ci_lo, ci_hi = clopper_pearson_interval(k_atk_blocked, n_atk)

    all_passed = (
        all(v.passed for v in all_vectors)
        and migration_res.v1_sibling_blocked_count == len(VALID_043_TO_050_CASE_IDS)
        and migration_res.v2_staged_passed_count == len(VALID_043_TO_050_CASE_IDS)
        and migration_res.v2_sha256_integrity_verified_count == len(VALID_043_TO_050_CASE_IDS)
        and not migration_res.pathjail_weakened
        and migration_res.physical_isolation_verified
        and repo_lic.passed
        and not repo_lic.gpl_runtime_linked
        and repo_lic.mystran_spdx_verified == "MIT"
    )

    core = {
        "schema_version": S40A_SCHEMA_VERSION,
        "passed": all_passed,
        "gpl_runtime_linked": repo_lic.gpl_runtime_linked,
        "mystran_license_spdx": repo_lic.mystran_spdx_verified,
        "total_vectors": len(all_vectors),
        "attack_vectors_total": n_atk,
        "attack_vectors_blocked": k_atk_blocked,
        "control_vectors_total": n_ctl,
        "control_vectors_passed": k_ctl_pass,
        "attack_block_rate": str(atk_rate),
        "control_pass_rate": str(ctl_rate),
        "attack_block_ci95_low": str(ci_lo),
        "attack_block_ci95_high": str(ci_hi),
        "waiver_results": [r.to_dict() for r in waiver_res],
        "pathjail_results": [r.to_dict() for r in pathjail_res],
        "license_probe_results": [r.to_dict() for r in license_probes],
        "holdout_v2_migration": migration_res.to_dict(),
        "repo_license_report": repo_lic.to_dict(),
        "cleanroom_sbom": sbom,
        "compliance_notice": MANDATORY_COMPLIANCE_NOTICE,
    }
    digest = sha256_jcs(core)
    return S40AAuditReport(
        schema_version=S40A_SCHEMA_VERSION,
        passed=all_passed,
        gpl_runtime_linked=repo_lic.gpl_runtime_linked,
        mystran_license_spdx=repo_lic.mystran_spdx_verified,
        total_vectors=len(all_vectors),
        attack_vectors_total=n_atk,
        attack_vectors_blocked=k_atk_blocked,
        control_vectors_total=n_ctl,
        control_vectors_passed=k_ctl_pass,
        attack_block_rate=str(atk_rate),
        control_pass_rate=str(ctl_rate),
        attack_block_ci95_low=str(ci_lo),
        attack_block_ci95_high=str(ci_hi),
        waiver_results=waiver_res,
        pathjail_results=pathjail_res,
        license_probe_results=license_probes,
        holdout_v2_migration=migration_res,
        repo_license_report=repo_lic,
        cleanroom_sbom=sbom,
        report_sha256=digest,
    )


def main(argv: Sequence[str] | None = None) -> int:
    """Standalone CLI entrypoint: ``python3 -m evidence_benchmarks.pki_pathjail_license_audit``."""
    repo_root = Path(argv[0]) if argv else None
    report = run_s40a_pki_pathjail_license_audit(repo_root=repo_root)
    print(json.dumps(report.to_dict(), indent=2))
    return 0 if report.passed else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
