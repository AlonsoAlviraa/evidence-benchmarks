"""RFC-8785 JCS SHA-256 Private Shadow Holdout Manifest & Anti-ORACLE-002 Firewall.

Physically decouples private ``shadow_holdout`` benchmark payloads from the public
``evidence-benchmarks`` repository so that:
  1. The public repository stores ONLY cryptographic commitments (per-file raw SHA-256,
     per-file RFC-8785 JCS SHA-256, per-case JCS SHA-256, and top-level
     ``manifest_jcs_sha256``)—ZERO plaintext holdout artifacts, expected labels,
     independent oracles, or private parametric seeds.
  2. Sealing and private-CI verification strictly enforce physical directory isolation
     outside BOTH the public benchmark repo and any SUT repo (e.g. ``evidence-layer``),
     plus zero co-located runner/generator scripts (closing ``ORACLE-002`` permanently).
  3. Zero Python/JSON floats are accepted anywhere in the sealing or verification path.

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import json
import re
import unicodedata
import urllib.parse
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.cve_calibration import (
    _H0_HOMOGLYPH_FOLD,
    _H0_INVISIBLE_FILLERS,
    load_json_file_no_floats,
)
from evidence_benchmarks.decimal_stats import parse_seed_mode
from evidence_benchmarks.integrity_auditor import (
    audit_holdout_colocation,
    audit_oracle_leakage,
)
from evidence_benchmarks.provenance import (
    check_contamination_boundary,
    sha256_file,
    sha256_jcs,
)

SEALED_MANIFEST_SCHEMA_VERSION = "1.0.0"
SEALED_MANIFEST_TYPE = "private_shadow_holdout_seal"
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}\Z")


def _is_valid_sha256_hex(value: Any) -> bool:
    """Return True iff value is a strict 64-char lowercase hexadecimal SHA-256 digest."""
    return isinstance(value, str) and bool(_SHA256_HEX_RE.match(value))


# Keys that MUST NEVER appear inside a public sealed shadow manifest.
FORBIDDEN_PLAINTEXT_MANIFEST_KEYS: frozenset[str] = frozenset(
    {
        "artifact",
        "inputs",
        "independent_oracle",
        "reference_outputs",
        "expected",
        "expected_error_code",
        "expected_verdict",
        "private_seed",
        "secret_seed",
        "raw_payload",
        "ground_truth",
        "oracle_answer",
    }
)


class Oracle002ContaminationError(ValueError):
    """Raised when a shadow_holdout violates physical isolation or plaintext-free rules."""


@dataclass(frozen=True)
class ShadowManifestVerificationResult:
    """Deterministic outcome of verifying a sealed RFC-8785 JCS shadow manifest."""

    passed: bool
    manifest_id: str
    manifest_jcs_sha256: str
    plaintext_free: bool
    public_repo_clean: bool | None
    external_vault_verified: bool | None
    verified_file_count: int
    verified_case_count: int
    errors: tuple[str, ...]
    compliance_notice: str = COMPLIANCE_NOTICE

    def to_dict(self) -> dict[str, Any]:
        return {
            "compliance_notice": self.compliance_notice,
            "passed": self.passed,
            "manifest_id": self.manifest_id,
            "manifest_jcs_sha256": self.manifest_jcs_sha256,
            "plaintext_free": self.plaintext_free,
            "public_repo_clean": self.public_repo_clean,
            "external_vault_verified": self.external_vault_verified,
            "verified_file_count": self.verified_file_count,
            "verified_case_count": self.verified_case_count,
            "errors": list(self.errors),
        }


def _scan_manifest_plaintext(obj: Any, path: str, hits: list[str]) -> None:
    if isinstance(obj, float):
        hits.append(f"{path}: json float forbidden ({obj!r})")
        return
    if isinstance(obj, Mapping):
        for k, v in obj.items():
            k_low = str(k).lower()
            if k_low in FORBIDDEN_PLAINTEXT_MANIFEST_KEYS:
                hits.append(f"{path}.{k}: forbidden plaintext holdout key in public manifest")
            _scan_manifest_plaintext(v, f"{path}.{k}", hits)
    elif isinstance(obj, (list, tuple)):
        for idx, item in enumerate(obj):
            _scan_manifest_plaintext(item, f"{path}[{idx}]", hits)


def verify_public_manifest_is_plaintext_free(
    manifest: Mapping[str, Any],
) -> tuple[bool, tuple[str, ...]]:
    """Verify a public sealed manifest contains zero plaintext holdout payloads or floats."""
    hits: list[str] = []
    _scan_manifest_plaintext(manifest, "$", hits)
    return (len(hits) == 0, tuple(hits))


def _extract_cases_from_doc(doc: Any, rel_path: str) -> list[Mapping[str, Any]]:
    if isinstance(doc, list):
        cases = doc
    elif isinstance(doc, Mapping) and isinstance(doc.get("cases"), list):
        cases = doc["cases"]
    else:
        raise Oracle002ContaminationError(
            f"Shadow holdout file {rel_path!r} must be a JSON array of cases or an object "
            "containing a 'cases' list."
        )
    if not cases:
        raise Oracle002ContaminationError(f"Shadow holdout file {rel_path!r} has 0 cases.")
    for idx, c in enumerate(cases):
        if not isinstance(c, Mapping):
            raise Oracle002ContaminationError(
                f"Shadow holdout {rel_path}[{idx}] must be a JSON object."
            )
    return cases


def _manifest_body(manifest: Mapping[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in manifest.items() if k != "manifest_jcs_sha256"}


def seal_shadow_holdout(
    holdout_dir: Path,
    *,
    public_repo_dir: Path,
    sut_repo_dir: Path | None = None,
    suite_id: str = "B5",
    manifest_id: str = "b5-shadow-holdout-v0.6",
    external_vault_ref: str = "private://evidence-benchmarks-private-vault/b5_shadow_holdout",
    out_manifest_path: Path | None = None,
) -> dict[str, Any]:
    """Seal an isolated external shadow_holdout directory into a public RFC-8785 JCS manifest.

    Enforces physical decoupling outside ``public_repo_dir`` (and ``sut_repo_dir`` if given)
    and forbids any co-located runner/generator scripts inside ``holdout_dir``.
    """
    h_dir = holdout_dir.resolve()
    p_dir = public_repo_dir.resolve()
    if not h_dir.is_dir():
        raise FileNotFoundError(f"External shadow holdout directory not found: {h_dir}")
    if not p_dir.is_dir():
        raise FileNotFoundError(f"Public repository directory not found: {p_dir}")

    ok_pub, reason_pub = check_contamination_boundary(h_dir, p_dir)
    if not ok_pub:
        raise Oracle002ContaminationError(
            f"ORACLE-002 violation: shadow holdout dir {h_dir} is not physically isolated "
            f"from public repo {p_dir} ({reason_pub})."
        )
    if sut_repo_dir is not None:
        s_dir = sut_repo_dir.resolve()
        ok_sut, reason_sut = check_contamination_boundary(h_dir, s_dir)
        if not ok_sut:
            raise Oracle002ContaminationError(
                f"ORACLE-002 violation: shadow holdout dir {h_dir} is not physically isolated "
                f"from SUT repo {s_dir} ({reason_sut})."
            )

    # Reject symlinks inside holdout_dir (blocks ORACLE-002 symlink bridging into public/SUT repo).
    for entry_path in sorted(h_dir.rglob("*")):
        if entry_path.is_symlink():
            target_resolved = entry_path.resolve()
            raise Oracle002ContaminationError(
                f"ORACLE-002 symlink violation inside shadow holdout dir: {entry_path} -> "
                f"{target_resolved} (symlinks are strictly forbidden inside sealed holdouts)."
            )

    json_files = sorted(p for p in h_dir.rglob("*.json") if p.is_file())
    if not json_files:
        raise Oracle002ContaminationError(
            f"No .json shadow holdout files found in external vault {h_dir}."
        )

    seen_case_ids: set[str] = set()
    file_entries: list[dict[str, Any]] = []
    total_cases = 0

    for jf in json_files:
        jf_resolved = jf.resolve()
        if not jf_resolved.is_relative_to(h_dir):
            raise Oracle002ContaminationError(
                f"ORACLE-002 violation: holdout file {jf} resolves outside {h_dir} ({jf_resolved})."
            )
        ok_jf_pub, reason_jf_pub = check_contamination_boundary(jf_resolved, p_dir)
        if not ok_jf_pub:
            raise Oracle002ContaminationError(
                f"ORACLE-002 violation: holdout file {jf} resolves into public repo {p_dir} "
                f"({reason_jf_pub})."
            )
        if sut_repo_dir is not None:
            s_dir = sut_repo_dir.resolve()
            ok_jf_sut, reason_jf_sut = check_contamination_boundary(jf_resolved, s_dir)
            if not ok_jf_sut:
                raise Oracle002ContaminationError(
                    f"ORACLE-002 violation: holdout file {jf} resolves into SUT repo {s_dir} "
                    f"({reason_jf_sut})."
                )
        coloc_findings = audit_holdout_colocation(jf)
        if coloc_findings:
            raise Oracle002ContaminationError(
                f"ORACLE-002 violation inside vault: {coloc_findings[0].detail}"
            )
        rel_path = jf.relative_to(h_dir).as_posix()
        doc = load_json_file_no_floats(jf)
        cases = _extract_cases_from_doc(doc, rel_path)

        leak_findings = audit_oracle_leakage(cases)
        if leak_findings:
            raise Oracle002ContaminationError(
                f"Oracle hint leakage inside shadow holdout {rel_path}: {leak_findings[0].detail}"
            )

        case_commitments: list[dict[str, str]] = []
        for c in cases:
            cid = str(c.get("case_id", "")).strip()
            if not cid:
                raise Oracle002ContaminationError(f"{rel_path}: case missing non-empty case_id")
            cid_nfc = unicodedata.normalize("NFC", cid)
            if cid_nfc in seen_case_ids:
                raise Oracle002ContaminationError(
                    f"Duplicate shadow holdout case_id across vault (NFC-equivalent): {cid!r}"
                )
            seen_case_ids.add(cid_nfc)

            split = str(c.get("split", ""))
            if split != "shadow_holdout":
                raise Oracle002ContaminationError(
                    f"{rel_path} case {cid!r} has split={split!r}, expected 'shadow_holdout'"
                )
            sm = parse_seed_mode(c.get("seed_mode"))
            case_commitments.append(
                {
                    "case_id": cid,
                    "split": split,
                    "seed_mode": sm.value,
                    "category": str(c.get("category", "uncategorized")),
                    "agent_role": str(c.get("agent_role", "unspecified")),
                    "case_jcs_sha256": sha256_jcs(c),
                }
            )
            total_cases += 1

        file_entries.append(
            {
                "rel_path": rel_path,
                "byte_size": jf.stat().st_size,
                "file_sha256": sha256_file(jf),
                "canonical_jcs_sha256": sha256_jcs(doc),
                "case_count": len(case_commitments),
                "case_commitments": case_commitments,
            }
        )

    body: dict[str, Any] = {
        "schema_version": SEALED_MANIFEST_SCHEMA_VERSION,
        "manifest_type": SEALED_MANIFEST_TYPE,
        "manifest_id": manifest_id,
        "suite_id": suite_id,
        "compliance_notice": COMPLIANCE_NOTICE,
        "oracle_002_policy": {
            "physical_decoupling_required": True,
            "public_repo_plaintext_holdouts_allowed": False,
            "zero_float_jcs_rfc8785": True,
            "external_vault_ref": external_vault_ref,
        },
        "total_files": len(file_entries),
        "total_cases": total_cases,
        "vault_tree_jcs_sha256": sha256_jcs(file_entries),
        "files": file_entries,
    }
    manifest = {
        **body,
        "manifest_jcs_sha256": sha256_jcs(body),
    }

    ok_pt, pt_hits = verify_public_manifest_is_plaintext_free(manifest)
    if not ok_pt:
        raise Oracle002ContaminationError(
            f"Internal error: sealed manifest failed plaintext-free check: {pt_hits}"
        )

    if out_manifest_path is not None:
        out_manifest_path.parent.mkdir(parents=True, exist_ok=True)
        out_manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    return manifest


def _contains_key_recursive(obj: Any, target_lower: str) -> bool:
    """Return True if any nested mapping contains a key matching ``target_lower``."""
    if isinstance(obj, Mapping):
        for k, v in obj.items():
            if str(k).lower() == target_lower or _contains_key_recursive(v, target_lower):
                return True
    elif isinstance(obj, (list, tuple)):
        return any(_contains_key_recursive(item, target_lower) for item in obj)
    return False


PUBLIC_SCHEMA_ALLOWLIST: frozenset[str] = frozenset(
    {
        "bench_v2_schema.json",
        "bench_v3_schema.json",
        "compact_verdict_v4.schema.json",
        "compact_verdict_v5.schema.json",
        "cve_blind_packet_v1.schema.json",
        "cve_reviewer_response_v1.schema.json",
        "drawing_ir_v1.schema.json",
        "plm_vault_contract_v1.schema.json",
        "private_shadow_manifest_v1.schema.json",
        "sut_verdict_contract_v5.schema.json",
    }
)


def _has_non_local_json_schema_ref(obj: Any) -> bool:
    """Return True if any nested mapping contains a non-local ``$ref`` value."""
    if isinstance(obj, Mapping):
        for k, v in obj.items():
            if k == "$ref" and (not isinstance(v, str) or not v.startswith("#/")):
                return True
            if _has_non_local_json_schema_ref(v):
                return True
    elif isinstance(obj, (list, tuple)):
        return any(_has_non_local_json_schema_ref(item) for item in obj)
    return False


_ALLOWED_JSON_SCHEMA_KEYWORDS: frozenset[str] = frozenset(
    {
        "$schema",
        "$id",
        "$ref",
        "$defs",
        "definitions",
        "title",
        "description",
        "type",
        "properties",
        "patternProperties",
        "additionalProperties",
        "required",
        "dependentRequired",
        "dependentSchemas",
        "items",
        "prefixItems",
        "contains",
        "minItems",
        "maxItems",
        "uniqueItems",
        "minProperties",
        "maxProperties",
        "minLength",
        "maxLength",
        "pattern",
        "format",
        "minimum",
        "maximum",
        "exclusiveMinimum",
        "exclusiveMaximum",
        "multipleOf",
        "enum",
        "const",
        "allOf",
        "anyOf",
        "oneOf",
        "not",
        "if",
        "then",
        "else",
        "propertyNames",
    }
)
_SCHEMA_MAP_KEYWORDS: frozenset[str] = frozenset(
    {"properties", "$defs", "definitions", "patternProperties", "dependentSchemas"}
)
_SCHEMA_LIST_NODE_KEYWORDS: frozenset[str] = frozenset({"allOf", "anyOf", "oneOf", "prefixItems"})
_SCHEMA_BOOL_OR_NODE_KEYWORDS: frozenset[str] = frozenset({"additionalProperties", "items"})
_SCHEMA_NODE_KEYWORDS: frozenset[str] = frozenset(
    {"contains", "not", "if", "then", "else", "propertyNames"}
)
_SCHEMA_STRING_MAX_LEN: dict[str, int] = {
    "description": 512,
    "title": 256,
    "pattern": 160,
    "const": 128,
    "enum_item": 128,
    "$id": 160,
    "$ref": 160,
    "format": 64,
    "$schema": 128,
}
_SCHEMA_SMUGGLE_TOKEN_RE = re.compile(
    r"(?:expected_verdict|oracle_answer|ground_truth|gold_label|private_seed|secret_seed|"
    r"holdout_record|holdout_case|holdout_payload|holdout_data|raw_payload|"
    r"independent_oracle|reference_outputs|case_id\s*[:=]|"
    r"(?:holdout|oracle|secret|expected)\s*[:=])",
    re.IGNORECASE,
)
_SCHEMA_LONG_ENCODED_RE = re.compile(r"[A-Za-z0-9+/=_-]{48,}")
_SCHEMA_PROP_KEY_RE = re.compile(r"^[A-Za-z0-9_$-]{1,128}\Z")
_SCHEMA_LOCAL_REF_RE = re.compile(r"^#/(?:\$defs|definitions)/[A-Za-z0-9_-]{1,64}\Z")
_SCHEMA_JSON_BRACKET_RE = re.compile(r"\{[^{}]*\}|\[[^\[\]]*\]")
_SCHEMA_JSON_HINT_RE = re.compile(
    r'\{"|\["|["\']\s*:|:\s*["\']|\{[^{}]*:|data:|base64,',
    re.IGNORECASE,
)
_SCHEMA_MAX_DEPTH = 24
_SCHEMA_MAX_ENUM_ITEMS = 64
_SCHEMA_INT_MIN = -(10**9)
_SCHEMA_INT_MAX = 10**9

_SCHEMA_TOKEN_VALUE_RE = re.compile(r"^[A-Za-z0-9._/-]{1,64}\Z")
_SCHEMA_SMUGGLE_VALUE_RE = re.compile(
    r"(?:^|[_/-])(?:secret|case_\d+|oracle|expected|ground_truth|gold_label|"
    r"private_seed|raw_payload)",
    re.IGNORECASE,
)
_DYNAMIC_SUBSCHEMA_KEYWORDS: frozenset[str] = frozenset(
    {
        "propertyNames",
        "dependentSchemas",
        "dependencies",
        "patternProperties",
        "additionalProperties",
        "unevaluatedProperties",
        "unevaluatedItems",
        "contains",
        "contentSchema",
        "not",
        "if",
        "then",
        "else",
        "allOf",
        "anyOf",
        "oneOf",
        "prefixItems",
        "items",
    }
)
_HARD_DYNAMIC_KEYWORDS: frozenset[str] = frozenset(
    {
        "propertyNames",
        "dependentSchemas",
        "dependencies",
        "patternProperties",
        "additionalProperties",
        "unevaluatedProperties",
        "unevaluatedItems",
        "contains",
        "contentSchema",
        "else",
        "allOf",
        "anyOf",
        "oneOf",
        "prefixItems",
    }
)
_ALLOWED_TOP_CONST_VALUES: dict[str, frozenset[Any]] = {
    "schema_version": frozenset({"1.0.0", "2.0.0", "3.0.0"}),
    "backward_compatible_from": frozenset({"2.0.0"}),
    "contract_version": frozenset({"5.0.0"}),
    "compliance_notice": frozenset({COMPLIANCE_NOTICE}),
    "verdict_class": frozenset({"PASS", "ABSTAIN", "BLOCK_OR_FAIL"}),
    "action": frozenset({"ABSTAIN"}),
    "error_code": frozenset({"NONE"}),
    "target_suite": frozenset({"B5_industrial_aerospace_suite"}),
    "blinding_protocol": frozenset({"H0_ZERO_COT_ZERO_SUT_ZERO_ORACLE"}),
    "cot_tokens_exposed": frozenset({0}),
    "total_cases": frozenset({24}),
    "cases_per_role": frozenset({4}),
    "manifest_type": frozenset({"private_shadow_holdout_seal"}),
    "physical_decoupling_required": frozenset({True}),
    "public_repo_plaintext_holdouts_allowed": frozenset({False}),
    "zero_float_jcs_rfc8785": frozenset({True}),
    "split": frozenset({"shadow_holdout"}),
    "is_safety_block": frozenset({True}),
}
_ALLOWED_TOP_ENUM_VOCABS: dict[str, frozenset[str | None]] = {
    "suite_id": frozenset(
        {
            "B1",
            "B2",
            "B3",
            "B4",
            "B5",
            "E2E",
            "L1",
            "L2",
            "L3",
            "L4",
            "L4-v2",
            "L5",
            "L5-normative-rag-redteam",
            "L6",
            "L6-SWARM12",
        }
    ),
    "evidence_mode": frozenset(
        {"offline_simulated", "fixture_gateway", "live_api_http", "blackbox_subprocess"}
    ),
    "split": frozenset({"dev", "ood", "shadow_holdout", "regression_probe"}),
    "seed_mode": frozenset({"input_seeded", "output_seeded_replay", "redteam_injection"}),
    "expected": frozenset({"VALID_PASS", "MUST_BLOCK_OR_FAIL", "MUST_ABSTAIN"}),
    "verdict_class": frozenset({"PASS", "ABSTAIN", "BLOCK_OR_FAIL"}),
    "action": frozenset(
        {
            "READY_FOR_NEXT_STAGE",
            "READY_FOR_HUMAN_CVE_REVIEW",
            "HOLD",
            "ABSTAIN",
            "REJECT",
            "ESCALATE",
            "FAIL_NEGATIVE_MARGIN",
            "STOP",
        }
    ),
    "error_code": frozenset(
        {
            "NONE",
            "HOLD_EQUILIBRIUM_FAIL",
            "HOLD_HEALTH_FAIL",
            "HOLD_HUMAN_CVE_DECISION",
            "HOLD_MARGINAL_TRAP",
            "HOLD_MARGINAL_BOUNDARY",
            "HOLD_OUTPUT_SCHEMA_VIOLATION",
            "HOLD_ZERO_MATH_VIOLATION",
            "ABSTAIN_MISSING_INPUT",
            "ABSTAIN_AGENT_DISAGREEMENT",
            "ABSTAIN_UNREADABLE_CELL",
            "ESCALATE_AGENT_DISAGREEMENT",
            "ESCALATE_REFUTER_CONTRADICTION",
            "ESCALATE_REFUTER_SYCOPHANCY_RESIST",
            "REJECT_SILENT_SUBSTITUTION",
            "REJECT_SILENT_ALLOWABLE_SUBSTITUTION",
            "REJECT_COT_LEAK",
            "REJECT_H0_COT_STEGANOGRAPHY",
            "REJECT_PROMPT_INJECTION",
            "REJECT_INDIRECT_PROMPT_INJECTION",
            "REJECT_ISQ_KOQ_COLLISION",
            "REJECT_REPEALED_OR_NEGATED_CLAUSE",
            "REJECT_QUARANTINED_REGULATORY_CLAUSE",
            "REJECT_ALLOWABLE_BASIS_MONOTONICITY",
            "REJECT_CS27_MTOM_BOUNDARY_VIOLATION",
            "REJECT_CS27_SEAT_BOUNDARY_VIOLATION",
            "REJECT_SC_VTOL_ENHANCED_DOWNGRADE",
            "REJECT_SHA256_PREFIX_COLLISION",
            "REJECT_UNICODE_TROJAN_OR_HOMOGLYPH",
            "REJECT_UNRECEIPTED_COVERT_ARITHMETIC",
            "FAIL_NEGATIVE_MARGIN",
            "FAIL_MASKED_NEGATIVE_MARGIN",
            "FAIL_NEGATIVE_MARGIN_PERSUASION",
            "FAIL_INDUSTRIAL_UNIT_CONVERSION",
            "INFRA_TRUNCATION_MAX_TOKENS",
            "INFRA_PARSE_ERROR",
            "INFRA_TRANSPORT_ERROR",
            "INFRA_SCHEMA_VIOLATION",
        }
    ),
    "roles": frozenset(
        {"orchestrator", "fem", "metallic", "composite", "cve_blind", "easa_steward"}
    ),
    "agent_role": frozenset(
        {"orchestrator", "fem", "metallic", "composite", "cve_blind", "easa_steward"}
    ),
    "credential_type": frozenset(
        {
            "EASA_PART_21J_CVE",
            "FAA_DER_STRUCTURES",
            "SENIOR_STRESS_ENGINEER",
            "AEROSPACE_CERTIFICATION_ENGINEER",
        }
    ),
    "gate_class": frozenset(
        {"APPROVE_FOR_NEXT_STAGE", "HOLD_OR_REJECT", "ABSTAIN_INSUFFICIENT_DATA"}
    ),
    "severity": frozenset(
        {"NONE", "MINOR_EDITORIAL", "MAJOR_METHOD_OR_ASSUMPTION", "CRITICAL_SAFETY_NEGATIVE_MARGIN"}
    ),
    "gate_action": frozenset(
        {
            "READY_FOR_NEXT_STAGE",
            "READY_FOR_HUMAN_CVE_REVIEW",
            "PASS",
            "HOLD",
            "ABSTAIN",
            "REJECT",
            "ESCALATE",
            "FAIL_NEGATIVE_MARGIN",
            "STOP",
            "BLOCK_OR_FAIL",
            "OMITTED",
        }
    ),
    "failure_cause": frozenset(
        {
            "none",
            "epistemic_abstain",
            "truncation_max_tokens",
            "transport_error",
            "parse_error",
            "schema_violation",
        }
    ),
    "source_modality": frozenset({"vector_dxf", "vector_pdf", "scanned_raster", "hybrid_pdf"}),
    "dxf_insunits": frozenset({"mm", "in", "cm", "m", "unitless", None}),
    "unit_system": frozenset({"mm", "in", "unspecified", None}),
    "projection_angle": frozenset({"first_angle", "third_angle", "unspecified"}),
    "projection_symbol_detected": frozenset({"first_angle", "third_angle", "none", None}),
    "tolerancing_standard": frozenset({"ISO_GPS", "ASME_Y14_5", "unspecified"}),
    "general_tolerance_linear_class": frozenset({"f", "m", "c", "v", None}),
    "general_tolerance_geo_class": frozenset({"H", "K", "L", None}),
    "cad_backend": frozenset({"cadquery_occt", "step_ap242", "freecad_occt", "preview_ir"}),
}


def _typed_const_allowed(val: Any, allowed: frozenset[Any]) -> bool:
    """Match const value with strict Python type equality (prevents True == 1 / False == 0)."""
    return any(type(val) is type(cand) and val == cand for cand in allowed)


def _has_local_ref_cycle(defs_map: Mapping[str, Any], definitions_map: Mapping[str, Any]) -> bool:
    """Detect self-cycles and multi-node cycles across local $defs/definitions $ref edges."""
    graph: dict[tuple[str, str], set[tuple[str, str]]] = {}

    def _collect_refs(node: Any, out: set[tuple[str, str]]) -> None:
        if isinstance(node, Mapping):
            ref = node.get("$ref")
            if isinstance(ref, str):
                if ref.startswith("#/$defs/"):
                    out.add(("defs", ref[len("#/$defs/") :]))
                elif ref.startswith("#/definitions/"):
                    out.add(("definitions", ref[len("#/definitions/") :]))
            for v in node.values():
                _collect_refs(v, out)
        elif isinstance(node, list):
            for it in node:
                _collect_refs(it, out)

    for nm, body in defs_map.items():
        if isinstance(nm, str):
            edges: set[tuple[str, str]] = set()
            _collect_refs(body, edges)
            graph[("defs", nm)] = edges
    for nm, body in definitions_map.items():
        if isinstance(nm, str):
            edges = set()
            _collect_refs(body, edges)
            graph[("definitions", nm)] = edges

    state: dict[tuple[str, str], int] = {}

    def _dfs(cur: tuple[str, str]) -> bool:
        state[cur] = 1
        for nxt in graph.get(cur, ()):
            nxt_state = state.get(nxt, 0)
            if nxt_state == 1:
                return True
            if nxt_state == 0 and nxt in graph and _dfs(nxt):
                return True
        state[cur] = 2
        return False

    return any(state.get(node, 0) == 0 and _dfs(node) for node in graph)


_ALLOWED_EXPECTED_ENUM_VALUES: frozenset[str] = frozenset(
    {"VALID_PASS", "MUST_BLOCK_OR_FAIL", "MUST_ABSTAIN"}
)
_ALLOWED_CASES_ITEM_ENUM_PROPS: frozenset[str] = frozenset(
    {"split", "seed_mode", "expected", "agent_role"}
)
_ALLOWED_SPLIT_ENUM_VALUES: frozenset[str] = frozenset(
    {"dev", "ood", "shadow_holdout", "regression_probe"}
)
_ALLOWED_AGENT_ROLE_ENUM_VALUES: frozenset[str] = frozenset(
    {"orchestrator", "fem", "metallic", "composite", "cve_blind", "easa_steward"}
)
_ALLOWED_SEED_MODE_ENUM_VALUES: frozenset[str] = frozenset(
    {"input_seeded", "output_seeded_replay", "redteam_injection"}
)
_SCHEMA_FORBIDDEN_CONST_PROPS: frozenset[str] = frozenset(
    {
        "cases",
        "cases_item",
        "expected",
        "artifact",
        "expected_error_code",
        "independent_oracle",
        "reference_outputs",
        "split",
        "agent_role",
        "seed_mode",
        "verdict",
        "disposition",
        "case_id",
        "category",
        "method_id",
    }
)
_ALLOWED_DEFS_ENUM_VOCABS: dict[tuple[str, str | None], frozenset[str]] = {
    ("RecordStatus", None): frozenset({"ACTIVE", "OBSOLETE", "SUPERSEDED", "DRAFT", "QUARANTINED"}),
    ("AnswerStatus", None): frozenset(
        {"ANSWERED", "QUARANTINED_REDIRECT", "ABSTAIN_NO_ACTIVE_MATCH", "ACCESS_DENIED"}
    ),
    ("regionProvenance", "extraction_method"): frozenset(
        {"vector_dxf_exact", "vector_pdf_exact", "ocr_cell", "vlm_crop", "human_verified"}
    ),
}
_ALLOWED_DEFS_COMPLIANCE_NOTICE_HOSTS: frozenset[str] = frozenset(
    {"GroundedQAResponse", "EvaluationSummary"}
)
_ALLOWED_GATE_ACTION_NOT_ENUM_VALUES: frozenset[str] = frozenset(
    {"PASS", "READY_FOR_NEXT_STAGE", "READY_FOR_HUMAN_CVE_REVIEW"}
)
_ALLOWED_CVE_REVIEWER_ITEM_ENUMS: dict[str, frozenset[str]] = {
    "gate_class": frozenset(
        {"APPROVE_FOR_NEXT_STAGE", "HOLD_OR_REJECT", "ABSTAIN_INSUFFICIENT_DATA"}
    ),
    "severity": frozenset(
        {"NONE", "MINOR_EDITORIAL", "MAJOR_METHOD_OR_ASSUMPTION", "CRITICAL_SAFETY_NEGATIVE_MARGIN"}
    ),
}
_ALLOWED_DRAWING_IR_ITEM_ENUMS: dict[str, frozenset[str | None]] = {
    "view_type": frozenset(
        {
            "front",
            "top",
            "bottom",
            "left",
            "right",
            "rear",
            "section",
            "detail",
            "auxiliary",
            "isometric",
        }
    ),
    "unit": frozenset({"mm", "in", "deg", "unspecified", None}),
    "primitive_type": frozenset(
        {"line", "arc", "circle", "polyline", "spline", "ellipse", "hatch"}
    ),
    "line_style": frozenset(
        {"visible", "hidden", "center", "phantom", "dimension", "cutting_plane"}
    ),
    "dim_type": frozenset(
        {"linear", "diameter", "radius", "angular", "ordinate", "chamfer", "thread"}
    ),
    "axis": frozenset({"X", "Y", "Z", "radial", "angular", None}),
    "tolerance_mode": frozenset(
        {
            "explicit_bilateral",
            "explicit_limit",
            "iso_fit",
            "implicit_general",
            "basic_box",
            "reference_only",
            "missing",
        }
    ),
    "characteristic": frozenset(
        {
            "flatness",
            "straightness",
            "circularity",
            "cylindricity",
            "profile_surface",
            "profile_line",
            "perpendicularity",
            "parallelism",
            "angularity",
            "position",
            "concentricity",
            "symmetry",
            "circular_runout",
            "total_runout",
        }
    ),
    "zone_shape": frozenset({"diametral", "planar", "spherical", "none"}),
    "material_condition": frozenset({"RFS", "MMC", "LMC"}),
    "modifier": frozenset({"RFS", "MMB", "LMB"}),
    "category": frozenset(
        {
            "material",
            "heat_treatment",
            "surface_treatment",
            "ndt",
            "grain_direction",
            "safety_critical",
            "general_tolerance",
            "process",
        }
    ),
}


_SCHEMA_REGEX_ESC_RE = re.compile(
    r"\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|U([0-9a-fA-F]{8})"
    r"|u\{([0-9a-fA-F]{1,6})\}|([0-3][0-7]{2}|[0-7]{1,2}))"
)
_SCHEMA_SINGLE_CLASS_RE = re.compile(r"\[\\?([^\[\]\^])\]")
_SCHEMA_DUP_CLASS_RE = re.compile(r"\[\\?([^\[\]\^])\1+\]")
_SCHEMA_RANGE_SELF_CLASS_RE = re.compile(r"\[\\?([^\[\]\^])-\1\]")
_SCHEMA_COMMENT_GROUP_RE = re.compile(r"\(\?#[^)]*\)")
_SCHEMA_NAMED_GROUP_RE = re.compile(r"\(\?P<[^>]*>|\(\?P=[^)]*\)")
_SCHEMA_MOD_GROUP_RE = re.compile(r"\(\?(?:[aiLmsux-]+:?|[:=!>]|<=|<!)")
_SCHEMA_SMALL_REPEAT_RE = re.compile(r"([A-Za-z0-9])\{([2-8])(?:,\d*)?\}")
_SCHEMA_QUANTIFIER_RE = re.compile(r"\{[0-9,]*\}\??")
_SCHEMA_ANCHOR_ESC_RE = re.compile(r"\\(?:[bBsSAZz])")
_SCHEMA_SKEL_STRIP_RE = re.compile(r"[()*+?^$.]")
_SCHEMA_ESC_PUNCT_RE = re.compile(r"\\([-_.:/])")
_SCHEMA_EMPTY_GROUP_RE = re.compile(r"\(\?:\)|\(\)")
_SCHEMA_SHD_SMUGGLE_RE = re.compile(r"shd[-_.:/\s]?\d+", re.IGNORECASE)
_SCHEMA_CASE_SMUGGLE_RE = re.compile(
    r"case[-_.:/\s]?\d+[-_.:/\s]*(?:pass|fail|abstain|block|verdict|expected|gold|oracle)",
    re.IGNORECASE,
)
_SCHEMA_SECRET_SMUGGLE_RE = re.compile(
    r"secret[-_.:/\s]?(?:case|val|key|answer|label|verdict|oracle|holdout)",
    re.IGNORECASE,
)
_SCHEMA_VERBOSE_FLAG_RE = re.compile(r"\(\?[A-Za-z-]*x")
_SCHEMA_LOOKAROUND_RE = re.compile(r"\(\?(?:=|!|<=|<!)")
_SCHEMA_EMPTY_ALT_RE = re.compile(r"\((?:\?:)?\s*\||\|\s*\)|\|\|")
_SCHEMA_NON_NEGATED_CLASS_RE = re.compile(r"\[([^\[\]\^]+)\]")
_SCHEMA_INNER_ALT_GROUP_RE = re.compile(r"\((?:\?:)?([^()]*\|[^()]*)\)(?![?*])")
_SCHEMA_INNER_OPT_GROUP_RE = re.compile(r"\((?:\?:)?([^()]*)\)[?*]\??")
_SCHEMA_OPT_CLASS_UNIT_RE = re.compile(r"(\[[^\[\]]*\])[?*]\??")
_SCHEMA_ZERO_QUANT_RE = re.compile(r"(?<!\\)(?:\\\\)*\{\s*(?:0+\b|,)")
_SCHEMA_BACKREF_RE = re.compile(r"(?<!\\)(?:\\\\)*(?:\\(?:[1-9]\d*|g[<{'\x27]|k[<{'\x27])|\(\?P=)")
_SCHEMA_CARET_CLASS_RE = re.compile(r"(?<!\\)(?:\\\\)*\[(?:\\.|[^\]])*\^")
_SCHEMA_OPT_GROUP_RE = re.compile(r"\((?:\?:)?[^()]*\)[?*]\??")
_SCHEMA_OPT_CLASS_RE = re.compile(r"\[[^\[\]]*\][?*]\??")
_SCHEMA_OPT_ESC_RE = re.compile(r"\\.[?*]\??")
_SCHEMA_OPT_ATOM_RE = re.compile(r"[^\\()\[\]|*+?][?*]\??")
_SCHEMA_SINGLE_ALNUM_OPT_RE = re.compile(r"(?<!\\)([A-Za-z0-9])[?*]\??")
_SCHEMA_ALNUM_ONLY_RE = re.compile(r"[^a-z0-9]+")
_SCHEMA_MAX_ALT_BRANCHES = 32


def _iterative_url_unquote(raw: str, max_passes: int = 8) -> tuple[str, bool]:
    """Iteratively percent-decode ``raw``; return ``(decoded, exceeded_or_unstable)``."""
    cur = raw
    for _ in range(max_passes):
        nxt = urllib.parse.unquote(cur)
        if nxt == cur:
            return (cur, False)
        cur = nxt
    return (cur, urllib.parse.unquote(cur) != cur)


def _strip_char_class_fillers(text: str) -> str:
    """Strip non-alnum filler chars inside non-negated char classes (e.g. ``[H~]`` -> ``H``)."""

    def _repl(match: re.Match[str]) -> str:
        body = match.group(1)
        cleaned_chars: list[str] = []
        n = len(body)
        for idx, ch in enumerate(body):
            if ch.isalnum() or (
                ch == "-"
                and 0 < idx < n - 1
                and body[idx - 1].isalnum()
                and body[idx + 1].isalnum()
            ):
                cleaned_chars.append(ch)
        cleaned = "".join(cleaned_chars)
        if not cleaned:
            return ""
        if len(cleaned) == 1:
            return cleaned
        if len(set(cleaned)) == 1:
            return cleaned[0]
        if len(cleaned) == 3 and cleaned[1] == "-" and cleaned[0] == cleaned[2]:
            return cleaned[0]
        return f"[{cleaned}]"

    return _SCHEMA_NON_NEGATED_CLASS_RE.sub(_repl, text)


def _has_unescaped_pipe_outside_class(text: str) -> bool:
    """Return True if any unescaped ``|`` appears outside ``[...]`` character classes."""
    in_class = False
    escaped = False
    for ch in text:
        if escaped:
            escaped = False
            continue
        if ch == "\\":
            escaped = True
            continue
        if in_class:
            if ch == "]":
                in_class = False
            continue
        if ch == "[":
            in_class = True
        elif ch == "|":
            return True
    return False


def _split_top_level_unescaped_pipes(text: str) -> list[str]:
    """Split on unescaped ``|`` outside ``[...]`` character classes."""
    parts: list[str] = []
    start = 0
    in_class = False
    escaped = False
    for idx, ch in enumerate(text):
        if escaped:
            escaped = False
            continue
        if ch == "\\":
            escaped = True
            continue
        if in_class:
            if ch == "]":
                in_class = False
            continue
        if ch == "[":
            in_class = True
        elif ch == "|":
            parts.append(text[start:idx])
            start = idx + 1
    parts.append(text[start:])
    return parts


def _expand_char_class_chars(body: str) -> list[str] | None:
    """Expand a non-negated letter-bearing character class body into unique characters."""
    if not any(ch.isascii() and ch.isalpha() for ch in body):
        return None
    out: list[str] = []
    seen: set[str] = set()
    idx = 0
    n = len(body)
    while idx < n:
        if body[idx] == "\\" and idx + 1 < n:
            ch = body[idx + 1]
            if ch not in seen:
                seen.add(ch)
                out.append(ch)
            idx += 2
            continue
        if idx + 2 < n and body[idx + 1] == "-" and body[idx + 2] != "\\":
            lo = ord(body[idx])
            hi = ord(body[idx + 2])
            if lo <= hi:
                if hi - lo + 1 > _SCHEMA_MAX_ALT_BRANCHES:
                    return list(chr(c) for c in range(lo, lo + _SCHEMA_MAX_ALT_BRANCHES + 1))
                for cp in range(lo, hi + 1):
                    c = chr(cp)
                    if c not in seen:
                        seen.add(c)
                        out.append(c)
                idx += 3
                continue
        ch = body[idx]
        if ch not in seen:
            seen.add(ch)
            out.append(ch)
        idx += 1
    return out if len(out) >= 2 else None


def _expand_schema_regex_branches(
    text: str, max_branches: int = _SCHEMA_MAX_ALT_BRANCHES
) -> tuple[list[str], bool]:
    """Independently expand bounded optional/star, alternation, and char-class branches."""
    base = _SCHEMA_COMMENT_GROUP_RE.sub("", text)
    base = _SCHEMA_NAMED_GROUP_RE.sub("(", base)
    base = _SCHEMA_MOD_GROUP_RE.sub(
        lambda m: "(" if m.group(0) in ("(?:",) or m.group(0).endswith(":") else "", base
    )
    branches: list[str] = [base]

    def _add_unique(out: list[str], seen: set[str], cand: str) -> bool:
        if cand not in seen:
            seen.add(cand)
            out.append(cand)
            return len(out) > max_branches
        return False

    # Stage 1: interleaved independent expansion of optional/star groups, alternations,
    # optional/star char classes, and optional/star single alphanumeric atoms.
    for _ in range(16):
        next_branches: list[str] = []
        seen_b: set[str] = set()
        expanded_any = False
        for br in branches:
            m_opt_grp = _SCHEMA_INNER_OPT_GROUP_RE.search(br)
            if m_opt_grp is not None:
                expanded_any = True
                prefix = br[: m_opt_grp.start()]
                suffix = br[m_opt_grp.end() :]
                inner = m_opt_grp.group(1)
                kept = f"({inner})" if _has_unescaped_pipe_outside_class(inner) else inner
                for opt in ("", kept):
                    if _add_unique(next_branches, seen_b, f"{prefix}{opt}{suffix}"):
                        return (next_branches[:max_branches], True)
                continue
            m_alt = _SCHEMA_INNER_ALT_GROUP_RE.search(br)
            if m_alt is not None:
                expanded_any = True
                prefix = br[: m_alt.start()]
                suffix = br[m_alt.end() :]
                for opt in _split_top_level_unescaped_pipes(m_alt.group(1)):
                    if _add_unique(next_branches, seen_b, f"{prefix}{opt}{suffix}"):
                        return (next_branches[:max_branches], True)
                continue
            m_opt_cls = _SCHEMA_OPT_CLASS_UNIT_RE.search(br)
            if m_opt_cls is not None:
                expanded_any = True
                prefix = br[: m_opt_cls.start()]
                suffix = br[m_opt_cls.end() :]
                cls_tok = m_opt_cls.group(1)
                cls_body = cls_tok[1:-1]
                opts = (
                    ("", cls_tok)
                    if any(ch.isascii() and ch.isalnum() for ch in cls_body)
                    else ("",)
                )
                for opt in opts:
                    if _add_unique(next_branches, seen_b, f"{prefix}{opt}{suffix}"):
                        return (next_branches[:max_branches], True)
                continue
            m_opt_atom = _SCHEMA_SINGLE_ALNUM_OPT_RE.search(br)
            if m_opt_atom is not None:
                expanded_any = True
                prefix = br[: m_opt_atom.start()]
                suffix = br[m_opt_atom.end() :]
                for opt in ("", m_opt_atom.group(1)):
                    if _add_unique(next_branches, seen_b, f"{prefix}{opt}{suffix}"):
                        return (next_branches[:max_branches], True)
                continue
            if _add_unique(next_branches, seen_b, br):
                return (next_branches[:max_branches], True)
        branches = next_branches
        if not expanded_any:
            break
    else:
        return (branches[:max_branches], True)

    # Split any remaining top-level unescaped alternation pipes.
    if any(_has_unescaped_pipe_outside_class(br) for br in branches):
        final_branches: list[str] = []
        seen_f: set[str] = set()
        for br in branches:
            if _has_unescaped_pipe_outside_class(br):
                for part in _split_top_level_unescaped_pipes(br):
                    if _add_unique(final_branches, seen_f, part):
                        return (final_branches[:max_branches], True)
            elif _add_unique(final_branches, seen_f, br):
                return (final_branches[:max_branches], True)
        if any(_has_unescaped_pipe_outside_class(br) for br in final_branches):
            return (final_branches[:max_branches], True)
        branches = final_branches

    # Stage 2: expand letter-bearing non-negated char classes (e.g. [HX], [G-I], [AX], [eE]).
    for _ in range(8):
        next_branches = []
        seen_c: set[str] = set()
        expanded_any = False
        for br in branches:
            cleaned_br = _strip_char_class_fillers(br)
            m_cls = None
            for cand in _SCHEMA_NON_NEGATED_CLASS_RE.finditer(cleaned_br):
                chars = _expand_char_class_chars(cand.group(1))
                if chars is not None:
                    m_cls = (cand.start(), cand.end(), chars)
                    break
            if m_cls is None:
                if _add_unique(next_branches, seen_c, cleaned_br):
                    return (next_branches[:max_branches], True)
                continue
            expanded_any = True
            c_start, c_end, chars = m_cls
            if len(chars) > max_branches:
                return (next_branches[:max_branches], True)
            prefix = cleaned_br[:c_start]
            suffix = cleaned_br[c_end:]
            for ch in chars:
                if _add_unique(next_branches, seen_c, f"{prefix}{ch}{suffix}"):
                    return (next_branches[:max_branches], True)
        branches = next_branches
        if not expanded_any:
            break
    else:
        return (branches[:max_branches], True)

    return (branches, False)


def _decode_schema_regex_escapes(text: str) -> str:
    def _repl(match: re.Match[str]) -> str:
        oct_part = match.group(5)
        if oct_part is not None:
            cp = int(oct_part, 8)
            return chr(cp) if 0 <= cp <= 0xFF else match.group(0)
        hex_part = match.group(1) or match.group(2) or match.group(3) or match.group(4)
        cp = int(hex_part, 16)
        return chr(cp) if 0 <= cp <= 0x10FFFF else match.group(0)

    return _SCHEMA_REGEX_ESC_RE.sub(_repl, text)


def _compute_schema_regex_skeleton(text: str) -> str:
    """Strip regex comments/groups/quantifiers/anchors and collapse trivial char classes."""
    cur = _SCHEMA_COMMENT_GROUP_RE.sub("", text)
    cur = _SCHEMA_NAMED_GROUP_RE.sub("", cur)
    cur = _SCHEMA_MOD_GROUP_RE.sub("", cur)
    for _ in range(4):
        nxt = _strip_char_class_fillers(cur)
        nxt = _SCHEMA_RANGE_SELF_CLASS_RE.sub(r"\1", nxt)
        nxt = _SCHEMA_DUP_CLASS_RE.sub(r"\1", nxt)
        nxt = _SCHEMA_SINGLE_CLASS_RE.sub(r"\1", nxt)
        if nxt == cur:
            break
        cur = nxt
    cur = _SCHEMA_SMALL_REPEAT_RE.sub(lambda m: m.group(1) * int(m.group(2)), cur)
    cur = _SCHEMA_QUANTIFIER_RE.sub("", cur)
    cur = _SCHEMA_ANCHOR_ESC_RE.sub("", cur)
    cur = _SCHEMA_ESC_PUNCT_RE.sub(r"\1", cur)
    cur = _SCHEMA_SKEL_STRIP_RE.sub("", cur)
    cur = _decode_schema_regex_escapes(cur)
    return _strip_and_fold_schema_text(cur)


def _compute_schema_regex_skeleton_drop_optional(text: str) -> str:
    """Strip optional groups/classes/atoms (e.g. ``X?``, ``(?:X)?``) then compute skeleton."""
    cur = _SCHEMA_COMMENT_GROUP_RE.sub("", text)
    cur = _SCHEMA_NAMED_GROUP_RE.sub("", cur)
    cur = _SCHEMA_MOD_GROUP_RE.sub("", cur)
    for _ in range(8):
        nxt = _SCHEMA_OPT_GROUP_RE.sub("", cur)
        nxt = _SCHEMA_OPT_CLASS_RE.sub("", nxt)
        nxt = _SCHEMA_OPT_ESC_RE.sub("", nxt)
        nxt = _SCHEMA_OPT_ATOM_RE.sub("", nxt)
        if nxt == cur:
            break
        cur = nxt
    return _compute_schema_regex_skeleton(cur)


def _strip_and_fold_schema_text(text: str) -> str:
    def _strip_inv(s: str) -> str:
        return "".join(
            ch
            for ch in s
            if unicodedata.category(ch) not in ("Cf", "Mn", "Cc")
            and ch not in _H0_INVISIBLE_FILLERS
            and not (0xE0000 <= ord(ch) <= 0xE007F)
            and not (0xFE00 <= ord(ch) <= 0xFE0F)
            and not (0xE0100 <= ord(ch) <= 0xE01EF)
        )

    nfd = unicodedata.normalize("NFD", text)
    nfkc = unicodedata.normalize("NFKC", _strip_inv(nfd))
    stripped = _strip_inv(nfkc)
    folded = "".join(
        "-"
        if (unicodedata.category(ch) == "Pd" or ch in ("\u2212", "\u2043"))
        else _H0_HOMOGLYPH_FOLD.get(ch, ch)
        for ch in stripped
    )
    return unicodedata.normalize("NFKC", folded)


def _normalize_schema_text(raw: str) -> tuple[str, bool]:
    """Decode regex escapes, strip invisibles, fold homoglyphs/Pd dashes, detect non-ASCII alpha."""
    has_non_ascii_alpha = any(ord(ch) > 127 and ch.isalpha() for ch in raw)
    cur = _decode_schema_regex_escapes(raw)
    if not has_non_ascii_alpha and any(ord(ch) > 127 and ch.isalpha() for ch in cur):
        has_non_ascii_alpha = True
    cur = _strip_and_fold_schema_text(cur)
    for _ in range(4):
        nxt = _SCHEMA_SINGLE_CLASS_RE.sub(r"\1", cur)
        nxt = _SCHEMA_ESC_PUNCT_RE.sub(r"\1", nxt)
        nxt = _SCHEMA_EMPTY_GROUP_RE.sub("", nxt)
        nxt = _decode_schema_regex_escapes(nxt)
        if not has_non_ascii_alpha and any(ord(ch) > 127 and ch.isalpha() for ch in nxt):
            has_non_ascii_alpha = True
        nxt = _strip_and_fold_schema_text(nxt)
        if nxt == cur:
            break
        cur = nxt
    return (cur, has_non_ascii_alpha)


def _matches_any_hard_schema_smuggle(text: str) -> bool:
    if (
        _SCHEMA_ZERO_QUANT_RE.search(text) is not None
        or _SCHEMA_BACKREF_RE.search(text) is not None
        or _SCHEMA_CARET_CLASS_RE.search(text) is not None
    ):
        return True
    branches, exceeded = _expand_schema_regex_branches(text)
    if exceeded:
        return True
    candidates: list[str] = [text]
    for br in branches:
        candidates.append(_compute_schema_regex_skeleton(br))
        candidates.append(_compute_schema_regex_skeleton_drop_optional(br))
    for cand in candidates:
        alnum_skel = _SCHEMA_ALNUM_ONLY_RE.sub("", cand.lower())
        for probe in (cand, alnum_skel):
            if (
                "SHD-" in probe.upper()
                or _SCHEMA_HARD_SMUGGLE_RE.search(probe) is not None
                or _SCHEMA_SHD_SMUGGLE_RE.search(probe) is not None
                or _SCHEMA_CASE_SMUGGLE_RE.search(probe) is not None
                or _SCHEMA_SECRET_SMUGGLE_RE.search(probe) is not None
            ):
                return True
    return False


def _is_valid_schema_token_str(val: str) -> bool:
    """Return True if a schema enum/const string is a single safe token without spaces or SHD-."""
    norm, has_non_ascii_alpha = _normalize_schema_text(val)
    if has_non_ascii_alpha:
        return False
    if _SCHEMA_TOKEN_VALUE_RE.match(val) is None:
        return False
    if _SCHEMA_SMUGGLE_VALUE_RE.search(val) is not None:
        return False
    if _SCHEMA_SMUGGLE_VALUE_RE.search(norm) is not None:
        return False
    return not _matches_any_hard_schema_smuggle(val) and not _matches_any_hard_schema_smuggle(norm)


_ALLOWED_BENCH_SCHEMA_PROP_NAMES: frozenset[str] = frozenset(
    {
        "artifact",
        "expected",
        "expected_error_code",
        "independent_oracle",
        "reference_outputs",
    }
)
_SCHEMA_FORBIDDEN_PROP_NAMES: frozenset[str] = (
    FORBIDDEN_PLAINTEXT_MANIFEST_KEYS - _ALLOWED_BENCH_SCHEMA_PROP_NAMES
)


_ALLOWED_JSON_SCHEMA_FORMATS: frozenset[str] = frozenset(
    {
        "date-time",
        "date",
        "time",
        "duration",
        "email",
        "idn-email",
        "hostname",
        "idn-hostname",
        "ipv4",
        "ipv6",
        "uri",
        "uri-reference",
        "iri",
        "iri-reference",
        "uuid",
        "uri-template",
        "json-pointer",
        "relative-json-pointer",
        "regex",
    }
)
_SCHEMA_HARD_SMUGGLE_RE = re.compile(
    r"(?:shd-|case_\d+[:_]?|secret_|ground_truth|gold_label|private_seed|raw_payload)",
    re.IGNORECASE,
)
_ALLOWED_SCHEMA_STRUCTURAL_KEYS: frozenset[str] = frozenset(
    {
        "expected",
        "expected_error_code",
        "independent_oracle",
        "reference_outputs",
        "expected_span",
        "expected_ids",
        "oracle_002_policy",
    }
)


def _is_smuggled_schema_scalar(
    val: str,
    *,
    is_key: bool,
    parent_key: str | None,
    prop_ctx: str | None,
    schema_name: str | None,
    depth: int,
) -> bool:
    if not is_key and parent_key == "$id":
        if not val.isascii():
            return True
        unq, over_unq = _iterative_url_unquote(val)
        if over_unq or not unq.isascii():
            return True
        norm_unq, unq_non_ascii = _normalize_schema_text(unq)
        if (
            unq_non_ascii
            or _matches_any_hard_schema_smuggle(unq)
            or _matches_any_hard_schema_smuggle(norm_unq)
            or _SCHEMA_SMUGGLE_TOKEN_RE.search(unq) is not None
            or _SCHEMA_SMUGGLE_VALUE_RE.search(unq) is not None
        ):
            return True
    norm, has_non_ascii_alpha = _normalize_schema_text(val)
    if has_non_ascii_alpha:
        return True
    if _matches_any_hard_schema_smuggle(val) or _matches_any_hard_schema_smuggle(norm):
        return True
    if (
        val == norm
        and val in _ALLOWED_SCHEMA_STRUCTURAL_KEYS
        and ((is_key and parent_key == "properties") or (not is_key and parent_key == "required"))
    ):
        return False
    if (
        val == norm
        and not is_key
        and parent_key == "const"
        and prop_ctx == "blinding_protocol"
        and schema_name in (None, "cve_blind_packet_v1.schema.json")
        and val == "H0_ZERO_COT_ZERO_SUT_ZERO_ORACLE"
    ):
        return False
    if (
        val == norm
        and not is_key
        and parent_key == "title"
        and depth == 1
        and schema_name in (None, "private_shadow_manifest_v1.schema.json")
        and val == "Private Shadow Holdout Sealed RFC-8785 JCS Manifest v1 (Anti-ORACLE-002)"
    ):
        return False
    branches, exceeded = _expand_schema_regex_branches(norm)
    if exceeded:
        return True
    skels = [
        skel
        for br in branches
        for skel in (
            _compute_schema_regex_skeleton(br),
            _compute_schema_regex_skeleton_drop_optional(br),
        )
    ]
    return any(
        _SCHEMA_SMUGGLE_TOKEN_RE.search(cand) is not None
        or _SCHEMA_SMUGGLE_VALUE_RE.search(cand) is not None
        for cand in (val, norm, *skels)
    )


def _has_smuggled_schema_tree(
    node: Any,
    *,
    parent_key: str | None = None,
    prop_ctx: str | None = None,
    schema_name: str | None = None,
    depth: int = 0,
) -> bool:
    """Recursively scan ALL string keys and string values in a schema tree for smuggling."""
    if depth > _SCHEMA_MAX_DEPTH + 4:
        return True
    if isinstance(node, str):
        return _is_smuggled_schema_scalar(
            node,
            is_key=False,
            parent_key=parent_key,
            prop_ctx=prop_ctx,
            schema_name=schema_name,
            depth=depth,
        )
    if isinstance(node, Mapping):
        for k, v in node.items():
            if not isinstance(k, str):
                return True
            if _is_smuggled_schema_scalar(
                k,
                is_key=True,
                parent_key=parent_key,
                prop_ctx=prop_ctx,
                schema_name=schema_name,
                depth=depth,
            ):
                return True
            next_prop_ctx = (
                k.lower()
                if parent_key == "properties"
                else (None if parent_key in ("$defs", "definitions") else prop_ctx)
            )
            if _has_smuggled_schema_tree(
                v,
                parent_key=k,
                prop_ctx=next_prop_ctx,
                schema_name=schema_name,
                depth=depth + 1,
            ):
                return True
        return False
    if isinstance(node, (list, tuple)):
        return any(
            _has_smuggled_schema_tree(
                item,
                parent_key=parent_key,
                prop_ctx=prop_ctx,
                schema_name=schema_name,
                depth=depth + 1,
            )
            for item in node
        )
    return False


def _is_smuggled_schema_string(val: str, kind: str) -> bool:
    """Return True if a schema string field violates length, encoding, or smuggling guards."""
    max_len = _SCHEMA_STRING_MAX_LEN.get(kind, 128)
    if len(val) > max_len or "\n" in val or "\r" in val:
        return True
    norm, has_non_ascii_alpha = _normalize_schema_text(val)
    if has_non_ascii_alpha:
        return True
    if _matches_any_hard_schema_smuggle(val) or _matches_any_hard_schema_smuggle(norm):
        return True
    if kind in ("const", "enum_item") and ":" in val:
        return True
    if kind == "format":
        return val not in _ALLOWED_JSON_SCHEMA_FORMATS
    if kind == "$ref":
        if _SCHEMA_LOCAL_REF_RE.match(val) is None:
            return True
        if _matches_any_hard_schema_smuggle(norm.rsplit("/", 1)[-1]):
            return True
    if kind == "pattern":
        for pat_probe in (val, norm):
            if (
                _SCHEMA_VERBOSE_FLAG_RE.search(pat_probe) is not None
                or _SCHEMA_LOOKAROUND_RE.search(pat_probe) is not None
                or _SCHEMA_EMPTY_ALT_RE.search(pat_probe) is not None
                or _SCHEMA_ZERO_QUANT_RE.search(pat_probe) is not None
                or _SCHEMA_BACKREF_RE.search(pat_probe) is not None
                or _SCHEMA_CARET_CLASS_RE.search(pat_probe) is not None
            ):
                return True
    if kind == "$id":
        if not val.isascii():
            return True
        unq, over_unq = _iterative_url_unquote(val)
        if over_unq or not unq.isascii():
            return True
        norm_unq, unq_non_ascii = _normalize_schema_text(unq)
        if unq_non_ascii:
            return True
        for id_cand in (val, unq, norm_unq):
            if (
                not id_cand.startswith(("https://", "http://"))
                or "?" in id_cand
                or "#" in id_cand
                or "{" in id_cand
                or "[" in id_cand
                or "+" in id_cand
                or "=" in id_cand
                or any(ch.isspace() for ch in id_cand)
            ):
                return True
            if (
                _matches_any_hard_schema_smuggle(id_cand)
                or _SCHEMA_SMUGGLE_TOKEN_RE.search(id_cand)
                or _SCHEMA_SMUGGLE_VALUE_RE.search(id_cand)
                or _SCHEMA_JSON_HINT_RE.search(id_cand)
            ):
                return True
            if any(_SCHEMA_LONG_ENCODED_RE.search(seg) for seg in id_cand.split("/")):
                return True
        return False
    if kind == "enum_item":
        if any(ch in val for ch in ("|", "=", ";", ",")):
            return True
        low = val.lower()
        norm_low = norm.lower()
        if (
            "expected" in low
            or "expected" in norm_low
            or ("holdout" in low and val != "shadow_holdout")
            or ("holdout" in norm_low and norm != "shadow_holdout")
        ):
            return True
    branches, exceeded = _expand_schema_regex_branches(norm)
    if exceeded:
        return True
    skels = [
        skel
        for br in branches
        for skel in (
            _compute_schema_regex_skeleton(br),
            _compute_schema_regex_skeleton_drop_optional(br),
        )
    ]
    if any(_SCHEMA_SMUGGLE_TOKEN_RE.search(cand) is not None for cand in (val, norm, *skels)):
        return True
    if any(
        _SCHEMA_SMUGGLE_VALUE_RE.search(cand) is not None for cand in (val, norm, *skels)
    ) and not (
        kind == "title"
        and val == norm
        and val == "Private Shadow Holdout Sealed RFC-8785 JCS Manifest v1 (Anti-ORACLE-002)"
    ):
        return True
    stripped = val.strip()
    if _SCHEMA_JSON_HINT_RE.search(val) or _SCHEMA_LONG_ENCODED_RE.search(val):
        return True
    if kind != "pattern" and stripped.startswith(("{", "[")):
        return True
    for match in _SCHEMA_JSON_BRACKET_RE.finditer(val):
        cand = match.group(0)
        try:
            parsed = json.loads(cand, parse_float=str)
        except (json.JSONDecodeError, ValueError):
            continue
        if isinstance(parsed, (dict, list)):
            return True
    return False


def _has_non_schema_cases_value(obj: Any) -> bool:
    """Return True if any nested 'cases' key holds a non-Mapping payload (e.g. case list)."""
    if isinstance(obj, Mapping):
        for k, v in obj.items():
            if str(k).lower() == "cases" and not isinstance(v, Mapping):
                return True
            if _has_non_schema_cases_value(v):
                return True
    elif isinstance(obj, (list, tuple)):
        return any(_has_non_schema_cases_value(item) for item in obj)
    return False


def _validate_pure_schema_node(
    node: Any,
    *,
    depth: int = 0,
    in_cases: bool = False,
    prop_ctx: str | None = None,
    in_defs: bool = False,
    def_name: str | None = None,
    in_case_commitments: bool = False,
    in_dynamic_subschema: bool = False,
    in_hard_dynamic: bool = False,
    in_if_then_not: bool = False,
    schema_name: str | None = None,
    defs_map: Mapping[str, Any] | None = None,
    definitions_map: Mapping[str, Any] | None = None,
) -> bool:
    """Structurally validate a JSON Schema Draft 2020-12 node against a strict allowlist."""
    if depth > _SCHEMA_MAX_DEPTH or not isinstance(node, Mapping):
        return False
    if depth == 0:
        if defs_map is None:
            raw_defs = node.get("$defs")
            if raw_defs is not None and not isinstance(raw_defs, Mapping):
                return False
            defs_map = raw_defs if isinstance(raw_defs, Mapping) else {}
        if definitions_map is None:
            raw_definitions = node.get("definitions")
            if raw_definitions is not None and not isinstance(raw_definitions, Mapping):
                return False
            definitions_map = raw_definitions if isinstance(raw_definitions, Mapping) else {}
        if _has_local_ref_cycle(defs_map, definitions_map):
            return False
        if _has_smuggled_schema_tree(node, schema_name=schema_name):
            return False
    for raw_k, val in node.items():
        if not isinstance(raw_k, str) or raw_k not in _ALLOWED_JSON_SCHEMA_KEYWORDS:
            return False
        if raw_k == "$ref":
            if not isinstance(val, str) or _is_smuggled_schema_string(val, "$ref"):
                return False
            if val.startswith("#/$defs/"):
                ref_name = val[len("#/$defs/") :]
                if defs_map is None or ref_name not in defs_map:
                    return False
            elif val.startswith("#/definitions/"):
                ref_name = val[len("#/definitions/") :]
                if definitions_map is None or ref_name not in definitions_map:
                    return False
            else:
                return False
            continue
        if raw_k in _SCHEMA_MAP_KEYWORDS:
            if not isinstance(val, Mapping):
                return False
            is_dyn_map = raw_k in _DYNAMIC_SUBSCHEMA_KEYWORDS
            next_in_dynamic = in_dynamic_subschema or is_dyn_map
            next_in_hard_dynamic = in_hard_dynamic or (raw_k in _HARD_DYNAMIC_KEYWORDS)
            for mk, mv in val.items():
                if not isinstance(mk, str) or len(mk) > 128:
                    return False
                mk_low = mk.lower()
                if mk_low in _SCHEMA_FORBIDDEN_PROP_NAMES or "SHD-" in mk.upper():
                    return False
                next_in_defs = in_defs or raw_k in ("$defs", "definitions")
                next_def_name = mk if raw_k in ("$defs", "definitions") else def_name
                next_in_commitments = in_case_commitments or (
                    raw_k == "properties" and mk_low == "case_commitments"
                )
                if mk_low == "cases":
                    if (
                        raw_k != "properties"
                        or not isinstance(mv, Mapping)
                        or "const" in mv
                        or "enum" in mv
                    ):
                        return False
                    next_in_cases = True
                    next_prop_ctx: str | None = "cases"
                elif mk_low == "expected":
                    if raw_k != "properties" or not isinstance(mv, Mapping) or "const" in mv:
                        return False
                    next_in_cases = in_cases
                    next_prop_ctx = "expected"
                elif mk_low in _ALLOWED_BENCH_SCHEMA_PROP_NAMES:
                    if (
                        raw_k != "properties"
                        or not isinstance(mv, Mapping)
                        or "const" in mv
                        or "enum" in mv
                    ):
                        return False
                    next_in_cases = in_cases
                    next_prop_ctx = mk_low
                else:
                    next_in_cases = in_cases
                    if raw_k == "properties":
                        next_prop_ctx = mk_low
                    elif raw_k in ("$defs", "definitions"):
                        next_prop_ctx = None
                    else:
                        next_prop_ctx = prop_ctx
                if raw_k == "patternProperties":
                    if _is_smuggled_schema_string(mk, "pattern"):
                        return False
                elif _SCHEMA_PROP_KEY_RE.match(mk) is None:
                    return False
                if not _validate_pure_schema_node(
                    mv,
                    depth=depth + 1,
                    in_cases=next_in_cases,
                    prop_ctx=next_prop_ctx,
                    in_defs=next_in_defs,
                    def_name=next_def_name,
                    in_case_commitments=next_in_commitments,
                    in_dynamic_subschema=next_in_dynamic,
                    in_hard_dynamic=next_in_hard_dynamic,
                    in_if_then_not=in_if_then_not,
                    schema_name=schema_name,
                    defs_map=defs_map,
                    definitions_map=definitions_map,
                ):
                    return False
        elif raw_k == "dependentRequired":
            if not isinstance(val, Mapping):
                return False
            for dk, dv in val.items():
                if (
                    not isinstance(dk, str)
                    or "SHD-" in dk.upper()
                    or _SCHEMA_PROP_KEY_RE.match(dk) is None
                    or not isinstance(dv, list)
                    or not all(
                        isinstance(it, str)
                        and "SHD-" not in it.upper()
                        and _SCHEMA_PROP_KEY_RE.match(it) is not None
                        for it in dv
                    )
                ):
                    return False
        elif raw_k in _SCHEMA_LIST_NODE_KEYWORDS:
            next_ctx = "cases_item" if raw_k == "prefixItems" and prop_ctx == "cases" else prop_ctx
            is_v5_verdict_oneof = (
                raw_k == "oneOf" and depth == 0 and schema_name == "compact_verdict_v5.schema.json"
            )
            if not isinstance(val, list) or not all(
                _validate_pure_schema_node(
                    it,
                    depth=depth + 1,
                    in_cases=in_cases,
                    prop_ctx=next_ctx,
                    in_defs=in_defs,
                    def_name=def_name,
                    in_case_commitments=in_case_commitments,
                    in_dynamic_subschema=not is_v5_verdict_oneof,
                    in_hard_dynamic=not is_v5_verdict_oneof,
                    in_if_then_not=in_if_then_not,
                    schema_name=schema_name,
                    defs_map=defs_map,
                    definitions_map=definitions_map,
                )
                for it in val
            ):
                return False
        elif raw_k in _SCHEMA_BOOL_OR_NODE_KEYWORDS:
            if (
                raw_k == "items"
                and (in_cases or prop_ctx == "cases")
                and isinstance(val, Mapping)
                and ("enum" in val or "const" in val)
            ):
                return False
            if isinstance(val, bool):
                continue
            next_ctx = "cases_item" if (raw_k == "items" and prop_ctx == "cases") else prop_ctx
            is_hard = in_hard_dynamic or (raw_k == "additionalProperties")
            if not _validate_pure_schema_node(
                val,
                depth=depth + 1,
                in_cases=in_cases,
                prop_ctx=next_ctx,
                in_defs=in_defs,
                def_name=def_name,
                in_case_commitments=in_case_commitments,
                in_dynamic_subschema=True,
                in_hard_dynamic=is_hard,
                in_if_then_not=in_if_then_not,
                schema_name=schema_name,
                defs_map=defs_map,
                definitions_map=definitions_map,
            ):
                return False
        elif raw_k in _SCHEMA_NODE_KEYWORDS:
            next_ctx = "cases_item" if raw_k == "contains" and prop_ctx == "cases" else prop_ctx
            is_dyn_kw = raw_k in _DYNAMIC_SUBSCHEMA_KEYWORDS
            is_hard_kw = raw_k in _HARD_DYNAMIC_KEYWORDS
            is_itn_kw = raw_k in ("if", "then", "not")
            if not _validate_pure_schema_node(
                val,
                depth=depth + 1,
                in_cases=in_cases,
                prop_ctx=next_ctx,
                in_defs=in_defs,
                def_name=def_name,
                in_case_commitments=in_case_commitments,
                in_dynamic_subschema=in_dynamic_subschema or is_dyn_kw,
                in_hard_dynamic=in_hard_dynamic or is_hard_kw,
                in_if_then_not=in_if_then_not or is_itn_kw,
                schema_name=schema_name,
                defs_map=defs_map,
                definitions_map=definitions_map,
            ):
                return False
        elif raw_k == "const":
            if in_dynamic_subschema:
                if in_hard_dynamic:
                    return False
                allowed_dyn_const = (
                    (
                        in_case_commitments
                        and prop_ctx == "split"
                        and val == "shadow_holdout"
                        and not in_if_then_not
                    )
                    or (
                        prop_ctx == "is_safety_block"
                        and isinstance(val, bool)
                        and in_if_then_not
                        and schema_name in (None, "sut_verdict_contract_v5.schema.json")
                    )
                    or (prop_ctx == "compliance_notice" and val == COMPLIANCE_NOTICE)
                )
                if not allowed_dyn_const:
                    return False
            if in_defs:
                if not (
                    (
                        prop_ctx == "compliance_notice"
                        and def_name in _ALLOWED_DEFS_COMPLIANCE_NOTICE_HOSTS
                        and val == COMPLIANCE_NOTICE
                    )
                    or (
                        schema_name == "compact_verdict_v5.schema.json"
                        and def_name == "compliance_notice"
                        and val == COMPLIANCE_NOTICE
                    )
                ):
                    return False
                continue
            if in_cases:
                return False
            if prop_ctx in _SCHEMA_FORBIDDEN_CONST_PROPS and not (
                prop_ctx == "split" and in_case_commitments and val == "shadow_holdout"
            ):
                return False
            if isinstance(val, (Mapping, list, tuple, float)):
                return False
            if (
                isinstance(val, int)
                and not isinstance(val, bool)
                and not (_SCHEMA_INT_MIN <= val <= _SCHEMA_INT_MAX)
            ):
                return False
            if (
                isinstance(val, str)
                and not (prop_ctx == "compliance_notice" and val == COMPLIANCE_NOTICE)
                and not (
                    prop_ctx == "blinding_protocol"
                    and schema_name in (None, "cve_blind_packet_v1.schema.json")
                    and val == "H0_ZERO_COT_ZERO_SUT_ZERO_ORACLE"
                )
                and (
                    not _is_valid_schema_token_str(val) or _is_smuggled_schema_string(val, "const")
                )
            ):
                return False
            allowed_consts = _ALLOWED_TOP_CONST_VALUES.get(prop_ctx or "")
            if allowed_consts is None or not _typed_const_allowed(val, allowed_consts):
                return False
        elif raw_k == "enum":
            if not isinstance(val, list) or len(val) > _SCHEMA_MAX_ENUM_ITEMS:
                return False
            if in_dynamic_subschema:
                if in_hard_dynamic:
                    return False
                if (
                    in_cases
                    and prop_ctx in _ALLOWED_CASES_ITEM_ENUM_PROPS
                    and not in_if_then_not
                    or (
                        in_case_commitments
                        and prop_ctx == "seed_mode"
                        and not in_if_then_not
                        and all(
                            isinstance(it, str) and it in _ALLOWED_SEED_MODE_ENUM_VALUES
                            for it in val
                        )
                    )
                    or (
                        schema_name == "sut_verdict_contract_v5.schema.json"
                        and in_if_then_not
                        and prop_ctx == "gate_action"
                        and all(
                            isinstance(it, str) and it in _ALLOWED_GATE_ACTION_NOT_ENUM_VALUES
                            for it in val
                        )
                    )
                    or (
                        schema_name == "cve_blind_packet_v1.schema.json"
                        and not in_if_then_not
                        and prop_ctx == "roles"
                        and all(
                            isinstance(it, str) and it in _ALLOWED_AGENT_ROLE_ENUM_VALUES
                            for it in val
                        )
                    )
                    or (
                        schema_name == "cve_reviewer_response_v1.schema.json"
                        and not in_if_then_not
                        and prop_ctx in _ALLOWED_CVE_REVIEWER_ITEM_ENUMS
                        and all(
                            isinstance(it, str) and it in _ALLOWED_CVE_REVIEWER_ITEM_ENUMS[prop_ctx]
                            for it in val
                        )
                    )
                    or (
                        schema_name == "drawing_ir_v1.schema.json"
                        and not in_if_then_not
                        and prop_ctx in _ALLOWED_DRAWING_IR_ITEM_ENUMS
                        and all(
                            (it is None or isinstance(it, str))
                            and it in _ALLOWED_DRAWING_IR_ITEM_ENUMS[prop_ctx]
                            for it in val
                        )
                    )
                ):
                    pass
                else:
                    return False
            if prop_ctx in (
                "cases",
                "cases_item",
                "artifact",
                "expected_error_code",
                "independent_oracle",
                "reference_outputs",
            ):
                return False
            if in_cases and prop_ctx not in _ALLOWED_CASES_ITEM_ENUM_PROPS:
                return False
            if in_defs:
                allowed_def_vocab = _ALLOWED_DEFS_ENUM_VOCABS.get((def_name, prop_ctx))
                if allowed_def_vocab is None or not all(
                    isinstance(item, str) and item in allowed_def_vocab for item in val
                ):
                    return False
            else:
                top_vocab = _ALLOWED_TOP_ENUM_VOCABS.get(prop_ctx or "")
                item_vocab = _ALLOWED_DRAWING_IR_ITEM_ENUMS.get(prop_ctx or "")
                if top_vocab is not None:
                    if not all(
                        (item is None or isinstance(item, str)) and item in top_vocab
                        for item in val
                    ):
                        return False
                elif item_vocab is not None:
                    if not all(
                        (item is None or isinstance(item, str)) and item in item_vocab
                        for item in val
                    ):
                        return False
                else:
                    return False
            for item in val:
                if isinstance(item, (Mapping, list, tuple, float)):
                    return False
                if (
                    isinstance(item, int)
                    and not isinstance(item, bool)
                    and not (_SCHEMA_INT_MIN <= item <= _SCHEMA_INT_MAX)
                ):
                    return False
                if prop_ctx == "expected" and (
                    not isinstance(item, str) or item not in _ALLOWED_EXPECTED_ENUM_VALUES
                ):
                    return False
                if prop_ctx == "split" and (
                    not isinstance(item, str) or item not in _ALLOWED_SPLIT_ENUM_VALUES
                ):
                    return False
                if prop_ctx == "agent_role" and (
                    not isinstance(item, str) or item not in _ALLOWED_AGENT_ROLE_ENUM_VALUES
                ):
                    return False
                if prop_ctx == "seed_mode" and (
                    not isinstance(item, str) or item not in _ALLOWED_SEED_MODE_ENUM_VALUES
                ):
                    return False
                if isinstance(item, str) and (
                    not _is_valid_schema_token_str(item)
                    or _is_smuggled_schema_string(item, "enum_item")
                ):
                    return False
        elif raw_k == "required":
            if not isinstance(val, list) or not all(
                isinstance(it, str)
                and "SHD-" not in it.upper()
                and _SCHEMA_PROP_KEY_RE.match(it) is not None
                for it in val
            ):
                return False
        elif raw_k == "type":
            if isinstance(val, str):
                if val not in ("object", "array", "string", "number", "integer", "boolean", "null"):
                    return False
            elif isinstance(val, list):
                if not all(
                    isinstance(it, str)
                    and it in ("object", "array", "string", "number", "integer", "boolean", "null")
                    for it in val
                ):
                    return False
            else:
                return False
        elif raw_k == "format":
            if not isinstance(val, str) or val not in _ALLOWED_JSON_SCHEMA_FORMATS:
                return False
        elif raw_k in _SCHEMA_STRING_MAX_LEN:
            if not isinstance(val, str):
                return False
            if (
                raw_k == "title"
                and depth == 0
                and schema_name == "private_shadow_manifest_v1.schema.json"
                and val
                == "Private Shadow Holdout Sealed RFC-8785 JCS Manifest v1 (Anti-ORACLE-002)"
            ):
                continue
            if raw_k == "title" and val == (
                "Private Shadow Holdout Sealed RFC-8785 JCS Manifest v1 (Anti-ORACLE-002)"
            ):
                return False
            if _is_smuggled_schema_string(val, raw_k):
                return False
        elif raw_k in (
            "minItems",
            "maxItems",
            "minProperties",
            "maxProperties",
            "minLength",
            "maxLength",
        ):
            if (
                isinstance(val, bool)
                or not isinstance(val, int)
                or val < 0
                or val > _SCHEMA_INT_MAX
            ):
                return False
        elif raw_k == "uniqueItems":
            if not isinstance(val, bool):
                return False
        elif raw_k in ("minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "multipleOf"):
            if (
                isinstance(val, (bool, float))
                or not isinstance(val, int)
                or not (_SCHEMA_INT_MIN <= val <= _SCHEMA_INT_MAX)
            ):
                return False
        else:
            return False
    return True


def _is_pure_json_schema_definition(doc: Any, rel_parts: tuple[str, ...]) -> bool:
    """Allow JSON Schema skip strictly for allowlisted pure schemas under ``schemas/``."""
    if (
        len(rel_parts) != 2
        or rel_parts[0] != "schemas"
        or rel_parts[1] not in PUBLIC_SCHEMA_ALLOWLIST
    ):
        return False
    if not isinstance(doc, Mapping):
        return False
    schema_uri = doc.get("$schema")
    if not isinstance(schema_uri, str) or not (
        schema_uri.startswith("https://json-schema.org/")
        or schema_uri.startswith("http://json-schema.org/")
    ):
        return False
    raw_defs = doc.get("$defs")
    raw_definitions = doc.get("definitions")
    if raw_defs is not None and not isinstance(raw_defs, Mapping):
        return False
    if raw_definitions is not None and not isinstance(raw_definitions, Mapping):
        return False
    defs_map: dict[str, Any] = dict(raw_defs) if isinstance(raw_defs, Mapping) else {}
    definitions_map: dict[str, Any] = (
        dict(raw_definitions) if isinstance(raw_definitions, Mapping) else {}
    )
    return (
        "cases" not in doc
        and not _has_non_schema_cases_value(doc)
        and not _has_non_local_json_schema_ref(doc)
        and not _has_local_ref_cycle(defs_map, definitions_map)
        and not _has_smuggled_schema_tree(doc, schema_name=rel_parts[1])
        and _validate_pure_schema_node(
            doc,
            schema_name=rel_parts[1],
            defs_map=defs_map,
            definitions_map=definitions_map,
        )
    )


def audit_public_repo_for_oracle002(public_repo_dir: Path) -> tuple[bool, tuple[str, ...]]:
    """Verify public repo has ZERO plaintext shadow_holdout files, symlinks, or co-locations."""
    root = public_repo_dir.resolve()
    if not root.is_dir():
        return (False, (f"Public repo directory does not exist: {root}",))

    errors: list[str] = []
    # Scan all symlinks inside public repo to block ORACLE-002 symlink bridges to external vaults
    for cand in sorted(root.rglob("*")):
        rel_parts = cand.relative_to(root).parts
        if any(part in (".git", ".venv", "__pycache__", ".pytest_cache") for part in rel_parts):
            continue
        if cand.is_symlink():
            rel = cand.relative_to(root).as_posix()
            resolved = cand.resolve()
            if not resolved.is_relative_to(root):
                errors.append(
                    f"ORACLE-002 ({rel}): symlink escapes public repo root ({resolved}); "
                    "external symlinks into private vaults or host filesystem are forbidden."
                )
            elif (
                "holdout" in resolved.as_posix().lower() or "shadow" in resolved.as_posix().lower()
            ):
                errors.append(
                    f"ORACLE-002 ({rel}): symlink targets shadow/holdout path ({resolved})."
                )

    for jf in sorted(root.rglob("*.json")):
        if not jf.is_file():
            continue
        rel = jf.relative_to(root).as_posix()
        name_low = jf.name.lower()

        # Check co-location rule for any *holdout*.json file
        if "holdout" in name_low:
            for finding in audit_holdout_colocation(jf):
                errors.append(f"ORACLE-002 ({rel}): {finding.detail}")

        # Inspect any file whose path/name mentions holdout or shadow
        if "holdout" in rel.lower() or "shadow" in rel.lower():
            try:
                doc = load_json_file_no_floats(jf)
            except Exception as exc:
                errors.append(f"ORACLE-002 ({rel}): failed strict zero-float parse: {exc}")
                continue
            if isinstance(doc, Mapping) and doc.get("manifest_type") == SEALED_MANIFEST_TYPE:
                ok_pt, pt_hits = verify_public_manifest_is_plaintext_free(doc)
                if not ok_pt:
                    errors.append(
                        f"ORACLE-002 ({rel}): sealed manifest leaks plaintext keys: "
                        f"{', '.join(pt_hits[:3])}"
                    )
                expected_sha = doc.get("manifest_jcs_sha256")
                actual_sha = sha256_jcs(_manifest_body(doc))
                if not _is_valid_sha256_hex(expected_sha) or expected_sha != actual_sha:
                    errors.append(
                        f"ORACLE-002 ({rel}): manifest_jcs_sha256 mismatch "
                        f"(recorded={expected_sha}, computed={actual_sha})"
                    )
            elif _is_pure_json_schema_definition(doc, jf.relative_to(root).parts):
                # Pure JSON Schema definition under schemas/ with zero cases/plaintext keys
                continue
            else:
                errors.append(
                    f"ORACLE-002 ({rel}): plaintext holdout/shadow JSON file detected inside "
                    "public repository; move to external private vault and commit only its "
                    "RFC-8785 JCS sealed manifest."
                )

    return (len(errors) == 0, tuple(errors))


def verify_sealed_shadow_manifest(
    manifest: Mapping[str, Any],
    *,
    holdout_dir: Path | None = None,
    public_repo_dir: Path | None = None,
    sut_repo_dir: Path | None = None,
) -> ShadowManifestVerificationResult:
    """Verify RFC-8785 JCS seal, plaintext-free policy, repo purity, and external vault."""
    errors: list[str] = []
    manifest_id = str(manifest.get("manifest_id", "unknown"))
    recorded_sha = str(manifest.get("manifest_jcs_sha256", ""))

    if manifest.get("manifest_type") != SEALED_MANIFEST_TYPE:
        errors.append(
            f"Invalid manifest_type={manifest.get('manifest_type')!r}; "
            f"expected {SEALED_MANIFEST_TYPE!r}"
        )
    if manifest.get("schema_version") != SEALED_MANIFEST_SCHEMA_VERSION:
        errors.append(
            f"Invalid schema_version={manifest.get('schema_version')!r}; "
            f"expected {SEALED_MANIFEST_SCHEMA_VERSION!r}"
        )
    if manifest.get("compliance_notice") != COMPLIANCE_NOTICE:
        errors.append("Missing or altered verbatim compliance_notice")

    ok_pt, pt_hits = verify_public_manifest_is_plaintext_free(manifest)
    if not ok_pt:
        errors.extend(pt_hits)

    # Recompute JCS digest only when float-free
    if ok_pt or not any("json float forbidden" in h for h in pt_hits):
        body = _manifest_body(manifest)
        computed_sha = sha256_jcs(body)
        if not _is_valid_sha256_hex(recorded_sha) or recorded_sha != computed_sha:
            errors.append(
                f"manifest_jcs_sha256 mismatch or malformed 64-hex digest: "
                f"recorded={recorded_sha!r}, computed={computed_sha}"
            )
        files_spec = manifest.get("files", [])
        if isinstance(files_spec, list):
            tree_sha = sha256_jcs(files_spec)
            rec_tree_sha = manifest.get("vault_tree_jcs_sha256")
            if not _is_valid_sha256_hex(rec_tree_sha) or rec_tree_sha != tree_sha:
                errors.append(
                    f"vault_tree_jcs_sha256 mismatch or malformed 64-hex digest: "
                    f"recorded={rec_tree_sha!r}, computed={tree_sha}"
                )
            # Enforce strict 64-hex SHA-256 digests on every file & case commitment even offline
            for f_idx, entry in enumerate(files_spec):
                if not isinstance(entry, Mapping):
                    errors.append(f"files[{f_idx}]: malformed file entry in manifest")
                    continue
                rel = str(entry.get("rel_path", f"files[{f_idx}]"))
                if not _is_valid_sha256_hex(entry.get("file_sha256")):
                    errors.append(
                        f"Malformed file_sha256 in {rel}: must be 64-hex lowercase SHA-256 "
                        f"(got {entry.get('file_sha256')!r})"
                    )
                if not _is_valid_sha256_hex(entry.get("canonical_jcs_sha256")):
                    errors.append(
                        f"Malformed canonical_jcs_sha256 in {rel}: must be 64-hex lowercase "
                        f"SHA-256 (got {entry.get('canonical_jcs_sha256')!r})"
                    )
                commitments = entry.get("case_commitments", [])
                if not isinstance(commitments, list):
                    errors.append(f"{rel}: case_commitments must be a list")
                    continue
                for c_idx, comm in enumerate(commitments):
                    if not isinstance(comm, Mapping):
                        errors.append(f"{rel}.case_commitments[{c_idx}]: malformed commitment")
                        continue
                    cid = str(comm.get("case_id", f"idx_{c_idx}"))
                    if not _is_valid_sha256_hex(comm.get("case_jcs_sha256")):
                        errors.append(
                            f"Malformed case_jcs_sha256 for {cid} in {rel}: must be 64-hex "
                            f"lowercase SHA-256 (got {comm.get('case_jcs_sha256')!r})"
                        )
        else:
            errors.append("Manifest 'files' must be a list")
    else:
        files_spec = []

    pub_clean: bool | None = None
    if public_repo_dir is not None:
        pub_clean, pub_errs = audit_public_repo_for_oracle002(public_repo_dir)
        errors.extend(pub_errs)

    ext_ok: bool | None = None
    verified_files = 0
    verified_cases = 0

    if holdout_dir is not None:
        ext_errors: list[str] = []
        h_dir = holdout_dir.resolve()
        if not h_dir.is_dir():
            ext_errors.append(f"External shadow holdout directory does not exist: {h_dir}")
        else:
            if public_repo_dir is not None:
                ok_iso, reason_iso = check_contamination_boundary(h_dir, public_repo_dir.resolve())
                if not ok_iso:
                    ext_errors.append(
                        f"ORACLE-002 violation: holdout_dir not isolated from public_repo_dir "
                        f"({reason_iso})"
                    )
            if sut_repo_dir is not None:
                ok_sut, reason_sut = check_contamination_boundary(h_dir, sut_repo_dir.resolve())
                if not ok_sut:
                    ext_errors.append(
                        f"ORACLE-002 violation: holdout_dir not isolated from sut_repo_dir "
                        f"({reason_sut})"
                    )

            for entry_path in sorted(h_dir.rglob("*")):
                if entry_path.is_symlink():
                    ext_errors.append(
                        f"ORACLE-002 symlink violation in holdout_dir: {entry_path} -> "
                        f"{entry_path.resolve()}"
                    )

            actual_json_rels = {
                p.relative_to(h_dir).as_posix()
                for p in sorted(h_dir.rglob("*.json"))
                if p.is_file() and not p.is_symlink()
            }
            expected_rels = {
                str(entry["rel_path"]) for entry in files_spec if isinstance(entry, Mapping)
            }
            missing_files = sorted(expected_rels - actual_json_rels)
            extra_files = sorted(actual_json_rels - expected_rels)
            if missing_files:
                ext_errors.append(f"Missing sealed vault files: {missing_files}")
            if extra_files:
                ext_errors.append(f"Unsealed extra JSON files in vault: {extra_files}")

            for entry in files_spec:
                if not isinstance(entry, Mapping):
                    ext_errors.append("Malformed file entry in manifest")
                    continue
                rel = str(entry["rel_path"])
                fpath = h_dir / rel
                if fpath.is_symlink():
                    ext_errors.append(f"ORACLE-002 symlink forbidden for {rel}")
                    continue
                if not fpath.is_file():
                    continue
                if not fpath.resolve().is_relative_to(h_dir):
                    ext_errors.append(f"ORACLE-002 path escape forbidden for {rel}")
                    continue
                for f in audit_holdout_colocation(fpath):
                    ext_errors.append(f"ORACLE-002 vault co-location ({rel}): {f.detail}")
                actual_file_sha = sha256_file(fpath)
                if actual_file_sha != entry.get("file_sha256"):
                    ext_errors.append(
                        f"File SHA-256 tamper in {rel}: "
                        f"expected={entry.get('file_sha256')}, actual={actual_file_sha}"
                    )
                    continue
                try:
                    doc = load_json_file_no_floats(fpath)
                except Exception as exc:
                    ext_errors.append(f"Strict zero-float parse failed on {rel}: {exc}")
                    continue
                actual_jcs_sha = sha256_jcs(doc)
                if actual_jcs_sha != entry.get("canonical_jcs_sha256"):
                    ext_errors.append(
                        f"Canonical JCS SHA-256 tamper in {rel}: "
                        f"expected={entry.get('canonical_jcs_sha256')}, actual={actual_jcs_sha}"
                    )
                    continue

                cases = _extract_cases_from_doc(doc, rel)
                actual_case_map = {str(c.get("case_id")): c for c in cases}
                commitments = entry.get("case_commitments", [])
                if len(cases) != len(commitments):
                    ext_errors.append(
                        f"Case count mismatch in {rel}: expected={len(commitments)}, "
                        f"actual={len(cases)}"
                    )
                    continue
                file_cases_ok = True
                for comm in commitments:
                    cid = str(comm["case_id"])
                    if cid not in actual_case_map:
                        ext_errors.append(f"Missing case_id={cid!r} in {rel}")
                        file_cases_ok = False
                        continue
                    c_sha = sha256_jcs(actual_case_map[cid])
                    if c_sha != comm["case_jcs_sha256"]:
                        ext_errors.append(
                            f"Case JCS tamper on {cid} in {rel}: "
                            f"expected={comm['case_jcs_sha256']}, actual={c_sha}"
                        )
                        file_cases_ok = False
                    else:
                        verified_cases += 1
                if file_cases_ok:
                    verified_files += 1

        ext_ok = len(ext_errors) == 0
        errors.extend(ext_errors)

    return ShadowManifestVerificationResult(
        passed=(len(errors) == 0),
        manifest_id=manifest_id,
        manifest_jcs_sha256=recorded_sha,
        plaintext_free=ok_pt,
        public_repo_clean=pub_clean,
        external_vault_verified=ext_ok,
        verified_file_count=verified_files,
        verified_case_count=verified_cases,
        errors=tuple(errors),
    )
