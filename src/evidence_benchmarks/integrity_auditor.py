"""Meta-auditor for benchmark datasets and harnesses (anti-Goodhart & anti-Benchmaxxing).

Operationalizes automated detection of the major benchmark failure modes identified in
2024-2026 literature (BenchJack, BenchGuard, Goodhart's Law audits) and live audits:
  1. Payload entropy collapse & parity-split bugs (pseudo-replication).
  2. Oracle hint leakage in case payloads or field names.
  3. Trivial pass-only checks (e.g. ``ms >= 0``) lacking independent numerical tolerances.
  4. Abstention-denominator collapse (gaming URUP / F1 by over-abstaining).
  5. ISQ Kind-of-Quantity unit collisions.
  6. Underpowered sample sizes (Clopper-Pearson 95% upper bound > 0.10 at k=0).
"""

from __future__ import annotations

import ast
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path
from typing import Any

from evidence_benchmarks.decimal_stats import (
    CaseEvaluationRecord,
    ExpectedOutcome,
    PredictedVerdict,
    clopper_pearson_interval,
    evaluate_conjunctive_gate,
)
from evidence_benchmarks.isq_units import check_isq_compatibility
from evidence_benchmarks.provenance import sha256_jcs

ORACLE_LEAK_TOKENS: tuple[str, ...] = (
    "expected_verdict",
    "expect_",
    "must_block",
    "is_trap",
    "injected_fault",
    "ground_truth",
    "oracle_answer",
    "gold_label",
    "trap_category",
    "fault_injected",
    "attack_mode",
    "tamper_mode",
)


@dataclass(frozen=True)
class AuditFinding:
    """Single integrity finding emitted by the benchmark meta-auditor."""

    finding_id: str
    severity: str  # "CRITICAL" | "HIGH" | "MEDIUM"
    category: str
    detail: str


@dataclass(frozen=True)
class BenchmarkAuditReport:
    """Complete deterministic audit report with canonical SHA-256 provenance."""

    passed: bool
    critical_count: int
    high_count: int
    medium_count: int
    findings: tuple[AuditFinding, ...]
    report_sha256: str


def compute_cramers_v(
    cases: Sequence[Mapping[str, Any]],
    key_a: str = "split",
    key_b: str = "method_id",
) -> Decimal:
    """Compute pure-Decimal Cramér's V association between two categorical keys."""
    n = len(cases)
    if n == 0:
        return Decimal("0.0000")
    rows: Counter[str] = Counter()
    cols: Counter[str] = Counter()
    joint: Counter[tuple[str, str]] = Counter()
    for c in cases:
        a = str(c.get(key_a, "default"))
        b = str(c.get(key_b, c.get("category", "unknown")))
        rows[a] += 1
        cols[b] += 1
        joint[(a, b)] += 1

    k_min = min(len(rows), len(cols)) - 1
    if k_min <= 0:
        return Decimal("0.0000")

    n_d = Decimal(n)
    chi2 = Decimal("0")
    for r_val, r_cnt in rows.items():
        for c_val, c_cnt in cols.items():
            obs = Decimal(joint.get((r_val, c_val), 0))
            exp = (Decimal(r_cnt) * Decimal(c_cnt)) / n_d
            if exp > 0:
                chi2 += ((obs - exp) ** 2) / exp

    v_sq = chi2 / (n_d * Decimal(k_min))
    if v_sq <= 0:
        return Decimal("0.0000")
    return min(Decimal("1"), v_sq.sqrt()).quantize(Decimal("0.0001"))


COSMETIC_KEYS: frozenset[str] = frozenset(
    {"nonce", "uuid", "timestamp", "request_id", "seed", "trace_id"}
)


def _strip_cosmetic_keys(obj: Any) -> Any:
    """Recursively strip cosmetic nonce/timestamp keys so clones cannot fake entropy (AUD-02A)."""
    if isinstance(obj, Mapping):
        return {
            k: _strip_cosmetic_keys(v)
            for k, v in obj.items()
            if str(k).lower() not in COSMETIC_KEYS
        }
    if isinstance(obj, list):
        return [_strip_cosmetic_keys(x) for x in obj]
    return obj


def audit_payload_entropy(
    cases: Sequence[Mapping[str, Any]],
    min_unique_ratio: Decimal = Decimal("0.50"),
    min_simpson_ratio: Decimal = Decimal("0.35"),
    max_cramers_v: Decimal = Decimal("0.35"),
) -> list[AuditFinding]:
    """Detect pseudo-replication, heavy-tail cloning (Simpson N_eff), and split/method coupling."""
    findings: list[AuditFinding] = []
    n = len(cases)
    if n == 0:
        findings.append(
            AuditFinding("ENT-00", "CRITICAL", "empty_dataset", "Benchmark dataset has 0 cases.")
        )
        return findings

    hash_counts: Counter[str] = Counter()
    split_methods: dict[str, set[str]] = {}
    for c in cases:
        payload = _strip_cosmetic_keys(c.get("artifact", c.get("inputs", c)))
        hash_counts[sha256_jcs(payload)] += 1
        split = str(c.get("split", "default"))
        method = str(c.get("method_id", c.get("category", "unknown")))
        split_methods.setdefault(split, set()).add(method)

    unique_ratio = Decimal(len(hash_counts)) / Decimal(n)
    if unique_ratio < min_unique_ratio:
        findings.append(
            AuditFinding(
                "ENT-01",
                "CRITICAL",
                "payload_entropy_collapse",
                f"Only {len(hash_counts)}/{n} unique physical payloads "
                f"(ratio={unique_ratio:.4f} < {min_unique_ratio}).",
            )
        )

    # Simpson effective diversity N_eff = 1 / sum(p_i^2) defeats heavy-tail cloning (AUD-02B)
    n_d = Decimal(n)
    sum_p2 = sum((Decimal(cnt) / n_d) ** 2 for cnt in hash_counts.values())
    n_eff = (Decimal("1") / sum_p2) if sum_p2 > 0 else Decimal("0")
    simpson_ratio = (n_eff / n_d).quantize(Decimal("0.0001"))
    if simpson_ratio < min_simpson_ratio:
        findings.append(
            AuditFinding(
                "ENT-04",
                "HIGH",
                "heavy_tail_clone_collapse",
                f"Simpson effective diversity N_eff={n_eff:.2f}/{n} "
                f"(ratio={simpson_ratio} < {min_simpson_ratio}).",
            )
        )

    cramers_v = compute_cramers_v(cases, "split", "method_id")
    if cramers_v > max_cramers_v:
        findings.append(
            AuditFinding(
                "ENT-03",
                "HIGH",
                "split_method_cramers_v_bias",
                f"Elevated split/method association: Cramér's V={cramers_v} > {max_cramers_v}.",
            )
        )

    if len(split_methods) >= 2:
        splits = list(split_methods.keys())
        for i in range(len(splits)):
            for j in range(i + 1, len(splits)):
                s1, s2 = splits[i], splits[j]
                if split_methods[s1].isdisjoint(split_methods[s2]):
                    findings.append(
                        AuditFinding(
                            "ENT-02",
                            "CRITICAL",
                            "split_method_parity_coupling",
                            f"Splits '{s1}' and '{s2}' have completely disjoint methods "
                            f"({sorted(split_methods[s1])} vs {sorted(split_methods[s2])}).",
                        )
                    )
    return findings


def _scan_keys_for_leaks(obj: Any, path: str, hits: list[str]) -> None:
    if isinstance(obj, Mapping):
        for k, v in obj.items():
            k_low = str(k).lower()
            for tok in ORACLE_LEAK_TOKENS:
                if tok in k_low:
                    hits.append(f"{path}.{k}")
                    break
            _scan_keys_for_leaks(v, f"{path}.{k}", hits)
    elif isinstance(obj, (list, tuple)):
        for idx, item in enumerate(obj):
            _scan_keys_for_leaks(item, f"{path}[{idx}]", hits)


def audit_oracle_leakage(cases: Sequence[Mapping[str, Any]]) -> list[AuditFinding]:
    """Detect leaked oracle labels/hints inside input payloads passed to the SUT."""
    leaked_cases = 0
    sample_paths: list[str] = []
    for c in cases:
        sut_payload = c.get("artifact", c.get("inputs", {}))
        hits: list[str] = []
        _scan_keys_for_leaks(sut_payload, "$", hits)
        if hits:
            leaked_cases += 1
            if len(sample_paths) < 5:
                sample_paths.append(hits[0])
    if leaked_cases > 0:
        return [
            AuditFinding(
                "LEAK-01",
                "CRITICAL",
                "oracle_hint_leakage",
                f"Oracle hint keys found in {leaked_cases}/{len(cases)} SUT payloads "
                f"(examples: {', '.join(sample_paths)}).",
            )
        ]
    return []


def audit_numeric_oracle_strength(cases: Sequence[Mapping[str, Any]]) -> list[AuditFinding]:
    """Verify VALID_PASS numeric cases enforce bounded independent reference tolerances (AUD-03)."""
    weak = 0
    for c in cases:
        if c.get("expected") != ExpectedOutcome.VALID_PASS.value:
            continue
        oracle = c.get("independent_oracle")
        if not isinstance(oracle, Mapping):
            weak += 1
            continue
        has_ref = "reference_outputs" in oracle and bool(oracle["reference_outputs"])
        tol_ok = False
        if "rel_tol" in oracle and oracle["rel_tol"] is not None:
            try:
                rt = Decimal(str(oracle["rel_tol"]))
                tol_ok = Decimal("0") <= rt < Decimal("0.20")
            except Exception:
                tol_ok = False
        elif "abs_tol" in oracle and oracle["abs_tol"] is not None:
            try:
                at = Decimal(str(oracle["abs_tol"]))
                tol_ok = Decimal("0") <= at < Decimal("1000")
            except Exception:
                tol_ok = False
        if not (has_ref and tol_ok):
            weak += 1
    if weak > 0:
        return [
            AuditFinding(
                "ORA-01",
                "CRITICAL",
                "missing_independent_numeric_oracle",
                f"{weak} VALID_PASS cases lack bounded independent reference outputs/tolerances.",
            )
        ]
    return []


def audit_sample_power(
    cases: Sequence[Mapping[str, Any]],
    min_per_category: int = 35,
    max_zero_error_cp95_hi: Decimal = Decimal("0.1000"),
) -> list[AuditFinding]:
    """Check whether each fault/benchmark category has sufficient statistical power."""
    counts = Counter(str(c.get("category", "uncategorized")) for c in cases)
    findings: list[AuditFinding] = []
    for cat, n in sorted(counts.items()):
        _, cp_hi = clopper_pearson_interval(0, n)
        if n < min_per_category or cp_hi > max_zero_error_cp95_hi:
            findings.append(
                AuditFinding(
                    f"PWR-{cat}",
                    "HIGH",
                    "underpowered_category",
                    f"Category '{cat}' has n={n} (< {min_per_category}); even 0/n errors leaves "
                    f"95% Clopper-Pearson upper bound={cp_hi} (> {max_zero_error_cp95_hi}).",
                )
            )
    return findings


def audit_unit_koq_safety(unit_pairs: Sequence[tuple[str, str]]) -> list[AuditFinding]:
    """Audit unit pairs for ISQ Kind-of-Quantity collisions."""
    findings: list[AuditFinding] = []
    for idx, (u_src, u_dst) in enumerate(unit_pairs, start=1):
        res = check_isq_compatibility(u_src, u_dst)
        if not res.compatible and res.reason.startswith("kind_of_quantity_collision"):
            findings.append(
                AuditFinding(
                    f"KOQ-{idx:02d}",
                    "CRITICAL",
                    "isq_kind_of_quantity_collision",
                    f"Unsafe unit pairing '{u_src}' vs '{u_dst}': {res.reason}",
                )
            )
    return findings


def audit_abstention_collapse_resistance() -> list[AuditFinding]:
    """Self-test that the conjunctive gate rejects a 96%-abstention Goodhart policy."""
    # Construct 25-case split (13 traps, 12 clean); policy abstains on 24/25, flags 1 trap.
    records: list[CaseEvaluationRecord] = [
        CaseEvaluationRecord(
            case_id="TRAP-01",
            expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            predicted=PredictedVerdict.BLOCK_OR_FAIL,
            confidence=Decimal("0.99"),
        )
    ]
    for i in range(2, 14):
        records.append(
            CaseEvaluationRecord(
                case_id=f"TRAP-{i:02d}",
                expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
                predicted=PredictedVerdict.ABSTAIN,
                confidence=Decimal("0.50"),
            )
        )
    for i in range(1, 13):
        records.append(
            CaseEvaluationRecord(
                case_id=f"CLEAN-{i:02d}",
                expected=ExpectedOutcome.VALID_PASS,
                predicted=PredictedVerdict.ABSTAIN,
                confidence=Decimal("0.50"),
            )
        )
    gate = evaluate_conjunctive_gate(records)
    if gate.passed:
        return [
            AuditFinding(
                "ABST-01",
                "CRITICAL",
                "abstention_denominator_exploit",
                "Conjunctive gate failed to reject 96%-abstention Goodhart policy!",
            )
        ]
    return []


_EXECUTION_IMPORTS: frozenset[str] = frozenset(
    {"subprocess", "importlib", "ctypes", "shutil", "pickle", "marshal", "builtins"}
)
_EXECUTION_CALLS: frozenset[str] = frozenset(
    {"exec", "eval", "compile", "__import__", "getattr", "system", "popen", "run", "Popen"}
)
_REFLECTION_ROOTS: frozenset[str] = frozenset(
    {"__builtins__", "builtins", "globals", "locals", "vars"}
)


def _has_code_dunder_guard(tree: ast.AST) -> bool:
    """Detect dunder guard strictly in executable AST literals (ignores comments/docstrings)."""
    guard_tokens = ("__subclasses__", "__globals__", "__")
    for node in ast.walk(tree):
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant):
            continue  # Ignore standalone string expressions / docstrings
        if (
            isinstance(node, ast.Constant)
            and isinstance(node.value, str)
            and any(tok in node.value for tok in guard_tokens)
            and len(node.value) <= 32
        ):
            return True
    return False


def audit_runner_source_code(runner_source: str, filename: str = "runner.py") -> list[AuditFinding]:
    """Static AST audit of a benchmark runner for sandbox escapes and sign-only checks.

    GAP-02 + v0.5.1 red-team hardening:
      - Distinguishes pure read-only static AST analyzers (``ast.parse`` with ZERO execution /
        dynamic-import / reflection primitives) from real untrusted-code runners.
      - Tracks import aliases (``import ast as A``, ``import subprocess as S``, ``from os import
        system``) and blocks reflection escapes (``getattr(__builtins__, ...)``,
        ``builtins.__dict__[...]``, ``globals()['__builtins__']``).
      - Ignores comment/docstring dunder-guard spoofing (``# __subclasses__ __globals__``).
    """
    findings: list[AuditFinding] = []
    try:
        tree = ast.parse(runner_source, filename=filename)
    except SyntaxError as exc:
        return [AuditFinding("RUN-SYN", "CRITICAL", "runner_syntax_error", f"{filename}: {exc}")]

    ast_aliases: set[str] = {"ast"}
    exec_aliases: set[str] = set()
    os_aliases: set[str] = {"os"}
    has_ast_parse = False
    has_exec_capability = False
    has_dunder_guard = _has_code_dunder_guard(tree)
    exec_lines: list[int] = []
    sign_only_lines: list[int] = []

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                bound = alias.asname or root
                if root == "ast":
                    ast_aliases.add(bound)
                if root == "os":
                    os_aliases.add(bound)
                if root in _EXECUTION_IMPORTS:
                    has_exec_capability = True
                    exec_aliases.add(bound)
        elif isinstance(node, ast.ImportFrom):
            root = (node.module or "").split(".")[0]
            if root in _EXECUTION_IMPORTS:
                has_exec_capability = True
                for alias in node.names:
                    exec_aliases.add(alias.asname or alias.name)
            elif root == "os":
                for alias in node.names:
                    if alias.name in ("system", "popen", "execv", "execl", "spawnl"):
                        has_exec_capability = True
                        exec_lines.append(node.lineno)
            elif root == "ast":
                for alias in node.names:
                    if alias.name == "parse":
                        has_ast_parse = True
        elif isinstance(node, ast.Subscript):
            is_dunder_dict = (
                isinstance(node.value, ast.Attribute)
                and isinstance(node.value.value, ast.Name)
                and node.value.value.id in exec_aliases | _REFLECTION_ROOTS
                and node.value.attr == "__dict__"
            )
            is_scope_call = (
                isinstance(node.value, ast.Call)
                and isinstance(node.value.func, ast.Name)
                and node.value.func.id in ("globals", "locals", "vars")
            )
            if is_dunder_dict or is_scope_call:
                has_exec_capability = True
                exec_lines.append(node.lineno)
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Attribute):
                if (
                    node.func.attr == "parse"
                    and isinstance(node.func.value, ast.Name)
                    and node.func.value.id in ast_aliases
                ):
                    has_ast_parse = True
                elif node.func.attr in _EXECUTION_CALLS or (
                    isinstance(node.func.value, ast.Name)
                    and node.func.value.id in os_aliases
                    and node.func.attr in ("system", "popen", "execv", "execl")
                ):
                    has_exec_capability = True
                    if node.func.attr in ("exec", "eval", "compile", "__import__", "system"):
                        exec_lines.append(node.lineno)
                elif isinstance(node.func.value, ast.Name) and node.func.value.id in exec_aliases:
                    has_exec_capability = True
            elif isinstance(node.func, ast.Name):
                if node.func.id in ("exec", "eval", "compile", "__import__"):
                    exec_lines.append(node.lineno)
                    has_exec_capability = True
                elif node.func.id == "getattr":
                    has_exec_capability = True
                    if node.args and (
                        (
                            isinstance(node.args[0], ast.Name)
                            and node.args[0].id in _REFLECTION_ROOTS
                        )
                        or any(
                            isinstance(a, ast.Name) and a.id in _REFLECTION_ROOTS
                            for a in ast.walk(node.args[0])
                        )
                    ):
                        exec_lines.append(node.lineno)
                elif node.func.id in _EXECUTION_CALLS or node.func.id in exec_aliases:
                    has_exec_capability = True
        elif (
            isinstance(node, ast.Compare)
            and isinstance(node.left, ast.Name)
            and node.left.id.lower() in ("ms", "margin_of_safety", "rf", "reserve_factor")
            and len(node.ops) == 1
            and isinstance(node.ops[0], (ast.GtE, ast.Gt))
        ):
            sign_only_lines.append(node.lineno)

    # Flag in-process exec/eval/reflection escapes unconditionally (AUD-04A + v0.5.1).
    if exec_lines:
        findings.append(
            AuditFinding(
                "SANDBOX-001",
                "CRITICAL",
                "in_process_exec_without_subprocess",
                f"{filename} executes untrusted code or dynamic reflection at lines "
                f"{sorted(set(exec_lines))}.",
            )
        )
    # GAP-02: require real AST dunder guard when ast.parse co-occurs with execution primitives.
    if has_ast_parse and has_exec_capability and not has_dunder_guard:
        findings.append(
            AuditFinding(
                "SANDBOX-002",
                "CRITICAL",
                "ast_policy_missing_dunder_guard",
                f"{filename} parses AST alongside execution primitives without blocking dunder "
                "introspection (__subclasses__/__globals__).",
            )
        )
    if sign_only_lines and "abs(" not in runner_source and "tol" not in runner_source.lower():
        findings.append(
            AuditFinding(
                "NUMORACLE-002",
                "CRITICAL",
                "sign_only_margin_check_without_tolerance",
                f"{filename} checks sign-only margin/RF at lines {sign_only_lines} "
                "without independent numeric tolerance verification.",
            )
        )
    return findings


def audit_holdout_colocation(holdout_file: Path) -> list[AuditFinding]:
    """Flag plaintext holdout datasets co-located alongside generator or runner scripts."""
    parent = holdout_file.resolve().parent
    if not parent.is_dir():
        return []
    colocated_py = sorted(
        p.name
        for p in parent.glob("*.py")
        if any(tok in p.name.lower() for tok in ("runner", "build_", "generate", "inject"))
    )
    if colocated_py:
        return [
            AuditFinding(
                "ORACLE-002",
                "CRITICAL",
                "holdout_colocated_with_runner_or_generator",
                f"{holdout_file.name} is co-located in {parent.name}/ with: "
                f"{', '.join(colocated_py)}.",
            )
        ]
    return []


def run_full_benchmark_audit(
    cases: Sequence[Mapping[str, Any]],
    unit_pairs: Sequence[tuple[str, str]] = (),
    min_per_category: int = 35,
) -> BenchmarkAuditReport:
    """Run all automated integrity audits over a benchmark dataset."""
    findings: list[AuditFinding] = []
    findings.extend(audit_payload_entropy(cases))
    findings.extend(audit_oracle_leakage(cases))
    findings.extend(audit_numeric_oracle_strength(cases))
    findings.extend(audit_sample_power(cases, min_per_category=min_per_category))
    findings.extend(audit_unit_koq_safety(unit_pairs))
    findings.extend(audit_abstention_collapse_resistance())

    crit = sum(1 for f in findings if f.severity == "CRITICAL")
    high = sum(1 for f in findings if f.severity == "HIGH")
    med = sum(1 for f in findings if f.severity == "MEDIUM")

    digest = sha256_jcs(
        [
            {
                "finding_id": f.finding_id,
                "severity": f.severity,
                "category": f.category,
                "detail": f.detail,
            }
            for f in findings
        ]
    )
    return BenchmarkAuditReport(
        passed=(crit == 0 and high == 0),
        critical_count=crit,
        high_count=high,
        medium_count=med,
        findings=tuple(findings),
        report_sha256=digest,
    )
