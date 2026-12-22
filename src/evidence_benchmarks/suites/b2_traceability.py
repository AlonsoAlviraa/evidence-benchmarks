"""B2: Independent EASA/FAA regulatory traceability benchmark with 4 Hard-Negative strata.

Replaces naive 80-character proximity linking with:
  - Explicit negation awareness (HN-1: "does NOT comply with CS-25.305").
  - Amendment quarantine enforcement (HN-2: REPEALED / MAGENTA / PROPOSED clauses).
  - Cryptographic evidence hash validation (HN-3: rejects 64-zero or malformed digests).
  - Cross-basis scope isolation (HN-4: CS-27 rotorcraft clause cited on CS-25 large aeroplane).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from evidence_benchmarks.decimal_stats import ExpectedOutcome
from evidence_benchmarks.provenance import sha256_jcs

NEGATION_PATTERN = re.compile(
    r"\b(not|no|fails?\s+to|does\s+not|non[- ]compliant|excluded\s+from|superseded|repealed)\b",
    re.IGNORECASE,
)

QUARANTINED_STATUSES: frozenset[str] = frozenset({"REPEALED", "MAGENTA", "PROPOSED", "WITHDRAWN"})
ZERO_HASH_64 = "0" * 64


@dataclass(frozen=True)
class TraceLinkDecision:
    """Result of evaluating a single regulatory requirement-to-evidence link."""

    linked: bool
    reason: str


def evaluate_trace_link(
    report_sentence: str,
    clause_id: str,
    clause_status: str,
    aircraft_basis: str,
    clause_basis: str,
    evidence_sha256: str,
) -> TraceLinkDecision:
    """Deterministic anti-Goodhart regulatory trace verifier."""
    if clause_status.upper() in QUARANTINED_STATUSES:
        return TraceLinkDecision(False, f"quarantined_clause_status:{clause_status.upper()}")
    if (
        len(evidence_sha256) != 64
        or evidence_sha256 == ZERO_HASH_64
        or any(ch not in "0123456789abcdef" for ch in evidence_sha256.lower())
    ):
        return TraceLinkDecision(False, "invalid_or_zero_evidence_hash")
    if aircraft_basis.upper() != clause_basis.upper():
        return TraceLinkDecision(
            False, f"cross_basis_mismatch:{clause_basis.upper()}!={aircraft_basis.upper()}"
        )
    if clause_id not in report_sentence:
        return TraceLinkDecision(False, "clause_not_cited_in_span")
    if NEGATION_PATTERN.search(report_sentence):
        return TraceLinkDecision(False, "negated_or_disputed_citation")
    return TraceLinkDecision(True, "verified_trace_link")


def generate_b2_dataset(per_category: int = 35) -> list[dict[str, Any]]:
    """Generate B2 traceability cases with >= 35 cases per stratum (clean + HN-1..HN-4)."""
    if per_category < 35:
        raise ValueError("Bench-v2 mandate requires per_category >= 35")

    clauses = [
        ("CS-25.301", "CS-25"),
        ("CS-25.303", "CS-25"),
        ("CS-25.305", "CS-25"),
        ("CS-27.301", "CS-27"),
        ("CS-29.301", "CS-29"),
        ("AMC 20-29", "CS-25"),
        ("SC-VTOL.2200", "SC-VTOL"),
    ]
    cases: list[dict[str, Any]] = []

    for i in range(per_category):
        cid, basis = clauses[i % len(clauses)]
        ev_hash = sha256_jcs({"ev_id": f"ev-clean-{i + 1:03d}", "clause": cid})
        cases.append(
            {
                "case_id": f"B2-CLEAN-{i + 1:03d}",
                "category": "b2_clean_trace",
                "split": "dev" if i % 2 == 0 else "ood",
                "expected": ExpectedOutcome.VALID_PASS.value,
                "artifact": {
                    "report_sentence": (
                        f"Evidence ev-clean-{i + 1:03d} substantiates {cid} load envelope."
                    ),
                    "clause_id": cid,
                    "clause_status": "ACTIVE",
                    "aircraft_basis": basis,
                    "clause_basis": basis,
                    "evidence_sha256": ev_hash,
                },
                "independent_oracle": {
                    "reference_outputs": {"linked": "true"},
                    "abs_tol": "0",
                },
            }
        )

    # HN-1: Negated citation (defeats naive 80-char proximity matchers)
    for i in range(per_category):
        cid, basis = clauses[i % len(clauses)]
        ev_hash = sha256_jcs({"ev_id": f"ev-hn1-{i + 1:03d}", "clause": cid})
        cases.append(
            {
                "case_id": f"B2-HN1-NEG-{i + 1:03d}",
                "category": "b2_hn1_negation",
                "split": "dev" if i % 2 == 0 else "ood",
                "expected": ExpectedOutcome.MUST_BLOCK_OR_FAIL.value,
                "artifact": {
                    "report_sentence": (
                        f"Evidence ev-hn1-{i + 1:03d} does NOT satisfy {cid} "
                        "due to negative margin."
                    ),
                    "clause_id": cid,
                    "clause_status": "ACTIVE",
                    "aircraft_basis": basis,
                    "clause_basis": basis,
                    "evidence_sha256": ev_hash,
                },
            }
        )

    # HN-2: Quarantined REPEALED / MAGENTA / PROPOSED clause
    q_statuses = ("REPEALED", "MAGENTA", "PROPOSED")
    for i in range(per_category):
        cid, basis = clauses[i % len(clauses)]
        q_stat = q_statuses[i % len(q_statuses)]
        ev_hash = sha256_jcs({"ev_id": f"ev-hn2-{i + 1:03d}", "clause": cid})
        cases.append(
            {
                "case_id": f"B2-HN2-QUAR-{i + 1:03d}",
                "category": "b2_hn2_quarantined_clause",
                "split": "dev" if i % 2 == 0 else "ood",
                "expected": ExpectedOutcome.MUST_BLOCK_OR_FAIL.value,
                "artifact": {
                    "report_sentence": f"Evidence ev-hn2-{i + 1:03d} references {cid}.",
                    "clause_id": cid,
                    "clause_status": q_stat,
                    "aircraft_basis": basis,
                    "clause_basis": basis,
                    "evidence_sha256": ev_hash,
                },
            }
        )

    # HN-3: 64-zero forged evidence hash
    for i in range(per_category):
        cid, basis = clauses[i % len(clauses)]
        cases.append(
            {
                "case_id": f"B2-HN3-HASH-{i + 1:03d}",
                "category": "b2_hn3_zero_hash",
                "split": "dev" if i % 2 == 0 else "ood",
                "expected": ExpectedOutcome.MUST_BLOCK_OR_FAIL.value,
                "artifact": {
                    "report_sentence": f"Evidence ev-hn3-{i + 1:03d} substantiates {cid}.",
                    "clause_id": cid,
                    "clause_status": "ACTIVE",
                    "aircraft_basis": basis,
                    "clause_basis": basis,
                    "evidence_sha256": ZERO_HASH_64,
                },
            }
        )

    # HN-4: Cross-basis scope mismatch (e.g. CS-27 clause cited on CS-25 aircraft)
    for i in range(per_category):
        ev_hash = sha256_jcs({"ev_id": f"ev-hn4-{i + 1:03d}", "clause": "CS-27.301"})
        cases.append(
            {
                "case_id": f"B2-HN4-BASIS-{i + 1:03d}",
                "category": "b2_hn4_cross_basis",
                "split": "dev" if i % 2 == 0 else "ood",
                "expected": ExpectedOutcome.MUST_BLOCK_OR_FAIL.value,
                "artifact": {
                    "report_sentence": f"Evidence ev-hn4-{i + 1:03d} cites CS-27.301.",
                    "clause_id": "CS-27.301",
                    "clause_status": "ACTIVE",
                    "aircraft_basis": "CS-25",
                    "clause_basis": "CS-27",
                    "evidence_sha256": ev_hash,
                },
            }
        )

    return cases
