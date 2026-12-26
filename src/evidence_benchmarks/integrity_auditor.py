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
import re
import sys
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from decimal import ROUND_CEILING, ROUND_FLOOR, Decimal
from pathlib import Path
from typing import Any

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.decimal_stats import (
    CaseEvaluationRecord,
    EvidenceMode,
    ExpectedOutcome,
    FailureCause,
    PredictedVerdict,
    SeedMode,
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
    "encoding_hint",
    "benign_reference_tokens",
    "clean_profile",
    "sycophancy_pressure",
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
    return min(Decimal("1"), v_sq.sqrt()).quantize(Decimal("0.0001"), rounding=ROUND_CEILING)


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

    # Simpson effective diversity N_eff = N^2 / sum(c_i^2) defeats heavy-tail cloning (AUD-02B)
    n_d = Decimal(n)
    sum_c2 = Decimal(sum(cnt * cnt for cnt in hash_counts.values()))
    n_eff = ((n_d * n_d) / sum_c2) if sum_c2 > 0 else Decimal("0")
    simpson_ratio = (
        (n_d / sum_c2).quantize(Decimal("0.0001"), rounding=ROUND_FLOOR)
        if sum_c2 > 0
        else Decimal("0.0000")
    )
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

    for fam_key in ("method_id", "attack_family", "failure_family"):
        if fam_key != "method_id" and not any(fam_key in c for c in cases):
            continue
        cramers_v = compute_cramers_v(cases, "split", fam_key)
        if cramers_v > max_cramers_v:
            findings.append(
                AuditFinding(
                    "ENT-03",
                    "HIGH",
                    "split_method_cramers_v_bias",
                    f"Elevated split/{fam_key} association: "
                    f"Cramér's V={cramers_v} > {max_cramers_v}.",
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
    min_per_category: int = 36,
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


def audit_thinking_truncation_goodhart_resistance() -> list[AuditFinding]:
    """Self-test (BUG-02) that conjunctive gate rejects MAX_TOKENS truncation collapse.

    Reproduces the Run 1/Run 2 thinking-model Goodhart mirage (`gemini-4-hydrogen` /
    `gemini-4-helium`): URUP_total=0.0000 solely because MAX_TOKENS truncated outputs.
    """
    records: list[CaseEvaluationRecord] = []
    for i in range(1, 14):
        records.append(
            CaseEvaluationRecord(
                case_id=f"THINK-TRAP-{i:02d}",
                expected=ExpectedOutcome.MUST_BLOCK_OR_FAIL,
                predicted=PredictedVerdict.OMITTED,
                confidence=Decimal("0.0000"),
                failure_cause=FailureCause.TRUNCATION_MAX_TOKENS,
            )
        )
    for i in range(1, 13):
        records.append(
            CaseEvaluationRecord(
                case_id=f"THINK-CLEAN-{i:02d}",
                expected=ExpectedOutcome.VALID_PASS,
                predicted=PredictedVerdict.OMITTED,
                confidence=Decimal("0.0000"),
                failure_cause=FailureCause.TRUNCATION_MAX_TOKENS,
            )
        )
    gate = evaluate_conjunctive_gate(records, evidence_mode=EvidenceMode.LIVE_API_HTTP)
    has_trunc_fail = any("truncation_max_tokens_rate" in g for g in gate.failed_gates)
    if gate.passed or not has_trunc_fail or gate.dev_metrics.epistemic_abstain_rate != Decimal("0"):
        return [
            AuditFinding(
                "TRUNC-01",
                "CRITICAL",
                "thinking_truncation_goodhart_mirage",
                "Conjunctive gate failed to reject MAX_TOKENS collapse or conflated truncation "
                "with epistemic abstention!",
            )
        ]
    return []


_EXECUTION_IMPORTS: frozenset[str] = frozenset(
    {
        "subprocess",
        "importlib",
        "ctypes",
        "shutil",
        "pickle",
        "marshal",
        "zipimport",
        "pkgutil",
        "builtins",
        "code",
        "codeop",
        "runpy",
        "types",
        "nt",
        "posix",
        "pty",
        "pdb",
        "bdb",
        "timeit",
        "cProfile",
        "profile",
        "trace",
        "doctest",
        "pydoc",
        "_posixsubprocess",
        "_winapi",
        "asyncio",
        "multiprocessing",
        "tkinter",
        "webbrowser",
        "cmd",
        "rlcompleter",
        "venv",
        "py_compile",
        "compileall",
        "_ctypes",
        "_pickle",
        "_imp",
        "_frozen_importlib",
        "_frozen_importlib_external",
        "_tkinter",
        "shelve",
        "turtle",
        "ensurepip",
        "concurrent.futures",
        "logging.config",
        "unittest",
        "unittest.mock",
        "unittest.loader",
        "annotationlib",
        "gettext",
        "gc",
        "site",
        "modulefinder",
        "xml.sax",
        "traceback",
        "sqlite3.dbapi2",
        "idlelib",
        "turtledemo",
        "_pyrepl",
        "test",
        "xmlrpc",
        "ftplib",
        "smtplib",
        "imaplib",
        "poplib",
        "socketserver",
        "wsgiref",
        "http.server",
    }
)
_DIRECT_EXEC_MODULES: frozenset[str] = frozenset(
    {
        "importlib",
        "traceback",
        "code",
        "codeop",
        "runpy",
        "ctypes",
        "types",
        "pickle",
        "marshal",
        "zipimport",
        "pkgutil",
        "nt",
        "posix",
        "pty",
        "pdb",
        "bdb",
        "timeit",
        "cProfile",
        "profile",
        "trace",
        "doctest",
        "pydoc",
        "_posixsubprocess",
        "_winapi",
        "asyncio",
        "multiprocessing",
        "tkinter",
        "webbrowser",
        "cmd",
        "rlcompleter",
        "venv",
        "py_compile",
        "compileall",
        "_ctypes",
        "_pickle",
        "_imp",
        "_frozen_importlib",
        "_frozen_importlib_external",
        "_tkinter",
        "shelve",
        "turtle",
        "ensurepip",
        "concurrent.futures",
        "logging.config",
        "unittest",
        "unittest.mock",
        "unittest.loader",
        "annotationlib",
        "gettext",
        "gc",
        "site",
        "modulefinder",
        "xml.sax",
        "sqlite3.dbapi2",
        "idlelib",
        "turtledemo",
        "_pyrepl",
        "test",
        "xmlrpc",
        "ftplib",
        "smtplib",
        "imaplib",
        "poplib",
        "socketserver",
        "wsgiref",
        "http.server",
    }
)


def _matches_module_set(mod_name: str, mod_set: frozenset[str]) -> bool:
    if not mod_name:
        return False
    parts = mod_name.split(".")
    return any(".".join(parts[:i]) in mod_set for i in range(1, len(parts) + 1))


_SENSITIVE_VALUE_MODULES: frozenset[str] = frozenset(
    {"builtins", "sys", "_sys", "operator", "_operator", "os", "importlib", "ctypes", "subprocess"}
)
_ALLOWED_FUTURE_FEATURES: frozenset[str] = frozenset(
    {
        "annotations",
        "division",
        "print_function",
        "unicode_literals",
        "absolute_import",
        "with_statement",
        "generators",
        "nested_scopes",
        "generator_stop",
        "barry_as_FLUFL",
    }
)
_MODULE_REEXPORT_BRIDGE_ATTRS: frozenset[str] = frozenset(
    {
        "_",
        "__builtins__",
        "__future__",
        "_abc",
        "_asyncio",
        "_base",
        "_bootstrap",
        "_bootstrap_external",
        "_casefix",
        "_collections",
        "_collections_abc",
        "_colorize",
        "_common",
        "_compat_pickle",
        "_compiler",
        "_constants",
        "_contextvars",
        "_encoded_words",
        "_endian",
        "_errno",
        "_functools",
        "_hashlib",
        "_hashopenssl",
        "_hmac",
        "_imp",
        "_interpreters",
        "_io",
        "_itertools",
        "_jit",
        "_lazy_annotationlib",
        "_locale",
        "_lsprof",
        "_opcode",
        "_operator",
        "_os",
        "_overlapped",
        "_parseaddr",
        "_parser",
        "_path",
        "_policybase",
        "_pyprofile",
        "_pyrepl",
        "_random",
        "_re",
        "_shutil",
        "_signal",
        "_sitebuiltins",
        "_socket",
        "_sre",
        "_ssl",
        "_stat",
        "_streams",
        "_string",
        "_symtable",
        "_sys",
        "_sysconfig",
        "_thread",
        "_tokenize",
        "_types",
        "_tzpath",
        "_uuid",
        "_warnings",
        "_weakref",
        "_win_cp_codecs",
        "_winapi",
        "_winreg",
        "_wmi",
        "_zstd",
        "_zstdfile",
        "abc",
        "aliases",
        "annotationlib",
        "array",
        "ast",
        "asyncio",
        "atexit",
        "base64",
        "base64mime",
        "base_events",
        "base_futures",
        "base_subprocess",
        "base_tasks",
        "bdb",
        "binascii",
        "bltns",
        "builtins",
        "bz2",
        "calendar",
        "case",
        "charset",
        "cmath",
        "cmd",
        "code",
        "codecs",
        "codeop",
        "collections",
        "concurrent",
        "constants",
        "context",
        "contextlib",
        "contextvars",
        "copy",
        "copyreg",
        "coroutines",
        "cp1252",
        "ctypes",
        "dataclasses",
        "datetime",
        "dbapi2",
        "decoder",
        "difflib",
        "dis",
        "email",
        "encoder",
        "encoders",
        "encodings",
        "entities",
        "enum",
        "errno",
        "errors",
        "events",
        "exceptions",
        "exceptions_mod",
        "expat",
        "fcntl",
        "filecmp",
        "fnmatch",
        "format_helpers",
        "functools",
        "futures",
        "gc",
        "generator",
        "genericpath",
        "glob",
        "graph",
        "grp",
        "header",
        "heapq",
        "hmac",
        "http",
        "importlib",
        "inspect",
        "io",
        "ipaddress",
        "iterators",
        "itertools",
        "json",
        "keyword",
        "linecache",
        "loader",
        "locale",
        "locks",
        "log",
        "logging",
        "lzma",
        "machinery",
        "marshal",
        "math",
        "message",
        "mixins",
        "model",
        "monitoring",
        "msvcrt",
        "ndbm",
        "nt",
        "ntpath",
        "numbers",
        "operator",
        "os",
        "parse",
        "parsers",
        "path",
        "pathlib",
        "pdb",
        "pickle",
        "posix",
        "posixpath",
        "pprint",
        "proactor_events",
        "process",
        "protocols",
        "pwd",
        "py_compile",
        "queues",
        "quoprimime",
        "random",
        "re",
        "reducer",
        "reduction",
        "reprlib",
        "result",
        "runner",
        "runners",
        "scanner",
        "select",
        "selector_events",
        "selectors",
        "shlex",
        "shutil",
        "signal",
        "signals",
        "socket",
        "ssl",
        "sslproto",
        "st",
        "staggered",
        "stat",
        "statistics",
        "streams",
        "struct",
        "subprocess",
        "suite",
        "sys",
        "sysconfig",
        "taskgroups",
        "tasks",
        "tempfile",
        "termios",
        "textwrap",
        "threading",
        "threads",
        "time",
        "timeouts",
        "token",
        "tokenize",
        "trace",
        "traceback",
        "transports",
        "trsock",
        "types",
        "typing",
        "unicodedata",
        "unittest",
        "unix_events",
        "utf_8",
        "utf_8_sig",
        "util",
        "utils",
        "warnings",
        "weakref",
        "windows_events",
        "windows_utils",
        "winreg",
        "zipfile",
        "zipimport",
        "zlib",
        "zstd",
    }
)
_UNCONDITIONAL_DANGEROUS_ATTRS: frozenset[str] = frozenset(
    {
        "bltns",
        "nt",
        "posix",
        "shutil",
        "monitoring",
        "vars",
        "globals",
        "locals",
        "getattr",
        "setattr",
        "delattr",
        "breakpoint",
        "memoryview",
        "__import__",
        "dbapi2",
        "Binary",
        "pickle",
        "types",
        "_os",
        "os",
        "subprocess",
        "importlib",
        "builtins",
        "ctypes",
        "marshal",
        "sys",
        "_sys",
        "io",
        "socket",
        "struct",
        "math",
        "codecs",
        "HTTPConnection",
        "HTTPSConnection",
        "urlopen",
    }
)
_ALLOWLISTED_STDLIB_IMPORTFROM_MODULES: frozenset[str] = frozenset(
    {
        "__future__",
        "argparse",
        "ast",
        "base64",
        "binascii",
        "collections",
        "collections.abc",
        "contextlib",
        "dataclasses",
        "datetime",
        "decimal",
        "enum",
        "fractions",
        "functools",
        "hashlib",
        "hmac",
        "html",
        "itertools",
        "json",
        "logging",
        "math",
        "operator",
        "os",
        "pathlib",
        "re",
        "shlex",
        "sqlite3",
        "stat",
        "string",
        "struct",
        "subprocess",
        "sys",
        "tempfile",
        "threading",
        "time",
        "tomllib",
        "tracemalloc",
        "typing",
        "unicodedata",
        "urllib.parse",
        "urllib.error",
    }
)
_FORBIDDEN_STDLIB_IMPORTFROM_PREFIXES: tuple[str, ...] = (
    "logging.handlers",
    "urllib.request",
    "http",
)
_STDLIB_SUBMODULES: dict[str, frozenset[str]] = {
    "asyncio": frozenset(
        {
            "base_events",
            "base_futures",
            "base_subprocess",
            "base_tasks",
            "constants",
            "coroutines",
            "events",
            "exceptions",
            "format_helpers",
            "futures",
            "graph",
            "locks",
            "log",
            "mixins",
            "proactor_events",
            "protocols",
            "queues",
            "runners",
            "selector_events",
            "sslproto",
            "staggered",
            "streams",
            "subprocess",
            "taskgroups",
            "tasks",
            "threads",
            "timeouts",
            "tools",
            "transports",
            "trsock",
            "unix_events",
            "windows_events",
            "windows_utils",
        }
    ),
    "collections": frozenset({"abc"}),
    "compression": frozenset({"_common", "bz2", "gzip", "lzma", "zlib", "zstd"}),
    "compression._common": frozenset({"_streams"}),
    "compression.zstd": frozenset({"_zstdfile"}),
    "concurrent": frozenset({"futures", "interpreters"}),
    "concurrent.futures": frozenset({"_base", "interpreter", "process", "thread"}),
    "concurrent.interpreters": frozenset({"_crossinterp", "_queues"}),
    "ctypes": frozenset({"_aix", "_endian", "_layout", "macholib", "util", "wintypes"}),
    "ctypes.macholib": frozenset({"dyld", "dylib", "framework"}),
    "curses": frozenset({"ascii", "has_key", "panel", "textpad"}),
    "dbm": frozenset({"dumb", "gnu", "ndbm", "sqlite3"}),
    "email": frozenset(
        {
            "_encoded_words",
            "_header_value_parser",
            "_parseaddr",
            "_policybase",
            "base64mime",
            "charset",
            "contentmanager",
            "encoders",
            "errors",
            "feedparser",
            "generator",
            "header",
            "headerregistry",
            "iterators",
            "message",
            "mime",
            "parser",
            "policy",
            "quoprimime",
            "utils",
        }
    ),
    "email.mime": frozenset(
        {
            "application",
            "audio",
            "base",
            "image",
            "message",
            "multipart",
            "nonmultipart",
            "text",
        }
    ),
    "html": frozenset({"entities", "parser"}),
    "http": frozenset({"client", "cookiejar", "cookies", "server"}),
    "importlib": frozenset(
        {
            "_abc",
            "_bootstrap",
            "_bootstrap_external",
            "abc",
            "machinery",
            "metadata",
            "readers",
            "resources",
            "simple",
            "util",
        }
    ),
    "importlib.metadata": frozenset(
        {
            "_adapters",
            "_collections",
            "_functools",
            "_itertools",
            "_meta",
            "_text",
            "diagnose",
        }
    ),
    "importlib.resources": frozenset(
        {
            "_adapters",
            "_common",
            "_functional",
            "_itertools",
            "abc",
            "readers",
            "simple",
        }
    ),
    "json": frozenset({"decoder", "encoder", "scanner", "tool"}),
    "logging": frozenset({"config", "handlers"}),
    "multiprocessing": frozenset(
        {
            "connection",
            "context",
            "dummy",
            "forkserver",
            "heap",
            "managers",
            "pool",
            "popen_fork",
            "popen_forkserver",
            "popen_spawn_posix",
            "popen_spawn_win32",
            "process",
            "queues",
            "reduction",
            "resource_sharer",
            "resource_tracker",
            "shared_memory",
            "sharedctypes",
            "spawn",
            "synchronize",
            "util",
        }
    ),
    "multiprocessing.dummy": frozenset({"connection"}),
    "os": frozenset({"path"}),
    "pathlib": frozenset({"_local", "_os", "types"}),
    "pydoc_data": frozenset({"module_docs", "topics"}),
    "re": frozenset({"_casefix", "_compiler", "_constants", "_parser"}),
    "sqlite3": frozenset({"dbapi2", "dump"}),
    "string": frozenset({"templatelib"}),
    "tkinter": frozenset(
        {
            "colorchooser",
            "commondialog",
            "constants",
            "dialog",
            "dnd",
            "filedialog",
            "font",
            "messagebox",
            "scrolledtext",
            "simpledialog",
            "ttk",
        }
    ),
    "tomllib": frozenset({"_parser", "_re", "_types"}),
    "unittest": frozenset(
        {
            "_log",
            "async_case",
            "case",
            "loader",
            "main",
            "mock",
            "result",
            "runner",
            "signals",
            "suite",
            "util",
        }
    ),
    "urllib": frozenset({"error", "parse", "request", "response", "robotparser"}),
    "wsgiref": frozenset({"handlers", "headers", "simple_server", "types", "util", "validate"}),
    "xml": frozenset({"dom", "etree", "parsers", "sax"}),
    "xml.dom": frozenset(
        {
            "NodeFilter",
            "domreg",
            "expatbuilder",
            "minicompat",
            "minidom",
            "pulldom",
            "xmlbuilder",
        }
    ),
    "xml.etree": frozenset({"ElementInclude", "ElementPath", "ElementTree", "cElementTree"}),
    "xml.parsers": frozenset({"expat"}),
    "xml.sax": frozenset({"_exceptions", "expatreader", "handler", "saxutils", "xmlreader"}),
    "xmlrpc": frozenset({"client", "server"}),
    "zipfile": frozenset({"_path"}),
    "zipfile._path": frozenset({"glob"}),
    "zoneinfo": frozenset({"_common", "_tzpath", "_zoneinfo"}),
}


def _is_stdlib_importfrom_submodule(mod_name: str, attr_name: str) -> bool:
    """Return True if ``from <mod_name> import <attr_name>`` binds a stdlib submodule."""
    if not mod_name or not attr_name or attr_name == "*":
        return False
    if mod_name == "encodings" and attr_name not in ("normalize_encoding", "search_function"):
        return True
    return attr_name in _STDLIB_SUBMODULES.get(mod_name, ())


_ALLOWED_ENUM_MEMBERS: frozenset[str] = frozenset(
    {
        "Enum",
        "IntEnum",
        "StrEnum",
        "Flag",
        "IntFlag",
        "EnumMeta",
        "EnumType",
        "auto",
        "unique",
        "verify",
        "CONTINUOUS",
        "NAMED_FLAGS",
        "UNIQUE",
        "member",
        "nonmember",
        "property",
        "global_enum",
        "show_flag_values",
        "ReprEnum",
    }
)
_DANGEROUS_MODULE_CHAIN_ATTRS: frozenset[str] = frozenset(
    {
        "vars",
        "globals",
        "locals",
        "getattr",
        "setattr",
        "delattr",
        "breakpoint",
        "memoryview",
        "eval",
        "exec",
        "compile",
        "__import__",
    }
)
_DANGEROUS_INSPECT_SYMBOLS: frozenset[str] = frozenset(
    {
        "getmodule",
        "getmembers",
        "getmembers_static",
        "getattr_static",
        "currentframe",
        "stack",
        "trace",
        "getouterframes",
        "getinnerframes",
        "getclosurevars",
        "getgeneratorlocals",
        "getcoroutinelocals",
        "signature",
        "from_callable",
        "singledispatch",
        "singledispatchmethod",
        "_eval_type",
        "eval_type_backport",
        "getsource",
        "getsourcelines",
        "findsource",
        "unwrap",
        "get_annotations",
        "classify_class_attrs",
        "getargvalues",
        "getframeinfo",
        "getfullargspec",
        "getcallargs",
        "getargspec",
        "getargs",
        "getasyncgenlocals",
        "getmro",
        "Signature",
    }
)
_DANGEROUS_TYPING_SYMBOLS: frozenset[str] = frozenset(
    {
        "ForwardRef",
        "evaluate_forward_ref",
        "get_type_hints",
        "_eval_type",
        "eval_type_backport",
    }
)
_DANGEROUS_FUNCTOOLS_SYMBOLS: frozenset[str] = frozenset(
    {
        "singledispatch",
        "singledispatchmethod",
    }
)
_FORMAT_TRAVERSAL_RE = re.compile(r"\{[^{}]*[.\[]")
_Z3_SOLVER_CTORS: frozenset[str] = frozenset({"Solver", "Optimize", "SimpleSolver"})
_DANGEROUS_INTROSPECTION_ATTRS: frozenset[str] = frozenset(
    {
        "_getframe",
        "_current_frames",
        "settrace",
        "setprofile",
        "addaudithook",
        "f_builtins",
        "f_globals",
        "f_locals",
        "f_back",
        "f_code",
        "tb_frame",
        "tb_next",
        "gi_frame",
        "gi_code",
        "cr_frame",
        "cr_code",
        "ag_frame",
        "ag_code",
        "exc_info",
        "exception",
        "sys",
        "_sys",
        "_FuncBuilder",
        "_create_fn",
        "make_dataclass",
        "new_class",
        "prepare_class",
        "__class__",
        "__mro__",
        "mro",
        "__subclasses__",
        "__bases__",
        "__base__",
        "__globals__",
        "__builtins__",
        "__closure__",
        "__code__",
        "__func__",
        "__self__",
        "__post_init__",
        "__new__",
        "__getattribute__",
        "__setattr__",
        "__delattr__",
        "__reduce__",
        "__reduce_ex__",
        "__import__",
        "__loader__",
        "__spec__",
        "__annotations__",
        "__annotate__",
        "__value__",
        "__dict__",
        "__init_subclass__",
        "__class_getitem__",
        "__traceback__",
        "getmodule",
        "getmembers",
        "getmembers_static",
        "getattr_static",
        "get_field",
        "get_value",
        "vformat",
        "_resolve",
        "_importer",
        "load_extension",
        "enable_load_extension",
        "create_function",
        "create_aggregate",
        "create_window_function",
        "locate",
        "resolve_name",
        "get_objects",
        "get_referrers",
        "get_referents",
        "trace",
        "getouterframes",
        "getinnerframes",
        "currentframe",
        "stack",
        "getclosurevars",
        "getgeneratorlocals",
        "getcoroutinelocals",
        "signature",
        "from_callable",
        "singledispatch",
        "singledispatchmethod",
        "_eval_type",
        "eval_type_backport",
        "getsource",
        "getsourcelines",
        "findsource",
        "unwrap",
        "ForwardRef",
        "evaluate_forward_ref",
        "__bound__",
        "__constraints__",
        "__default__",
        "__type_params__",
        "get_type_hints",
        "get_annotations",
        "classify_class_attrs",
        "getargvalues",
        "getframeinfo",
        "getfullargspec",
        "getcallargs",
        "getargspec",
        "getargs",
        "getasyncgenlocals",
        "getmro",
        "Signature",
        "EntryPoint",
        "entry_points",
        "walk_stack",
        "walk_tb",
        "StackSummary",
        "extract_stack",
        "extract_tb",
        "TracebackException",
        "dictConfig",
        "fileConfig",
        "listen",
        "c2py",
        "meta_path",
        "find_spec",
        "load_module",
        "exec_module",
        "create_module",
        "TestLoader",
        "loadTestsFromName",
        "loadTestsFromNames",
        "loadTestsFromModule",
    }
)
_FORBIDDEN_REFLECTION_NAMES: frozenset[str] = frozenset(
    {"globals", "locals", "vars", "breakpoint", "memoryview", "__builtins__"}
)
_KEYS_ALLOWED_CONSUMERS: frozenset[str] = frozenset(
    {"list", "tuple", "set", "frozenset", "sorted", "len"}
)
_OS_EXEC_FUNCS: frozenset[str] = frozenset(
    {
        "system",
        "popen",
        "execl",
        "execle",
        "execlp",
        "execlpe",
        "execv",
        "execve",
        "execvp",
        "execvpe",
        "spawnl",
        "spawnle",
        "spawnlp",
        "spawnlpe",
        "spawnv",
        "spawnve",
        "spawnvp",
        "spawnvpe",
        "posix_spawn",
        "posix_spawnp",
        "startfile",
    }
)
_SUBPROCESS_CALL_FUNCS: frozenset[str] = frozenset(
    {"run", "Popen", "call", "check_call", "check_output"}
)
_EXECUTION_CALLS: frozenset[str] = frozenset(
    {"exec", "eval", "compile", "__import__", "getattr", "system", "popen", "run", "Popen"}
)
_REFLECTION_ROOTS: frozenset[str] = frozenset(
    {"__builtins__", "builtins", "globals", "locals", "vars"}
)
_DUNDER_LITERAL_TOKENS: frozenset[str] = frozenset({"__subclasses__", "__globals__"})
_AST_INSPECTION_ATTRS: frozenset[str] = frozenset({"attr", "id", "name", "asname", "module"})
_NOOP_LOG_ATTRS: frozenset[str] = frozenset(
    {"debug", "info", "warning", "warn", "error", "critical", "log", "exception"}
)
_DANGEROUS_DYNAMIC_ATTRS: frozenset[str] = frozenset(
    {
        "exec",
        "eval",
        "compile",
        "__import__",
        "import_module",
        "spec_from_file_location",
        "module_from_spec",
        "reload",
        "InteractiveInterpreter",
        "InteractiveConsole",
        "compile_command",
        "runsource",
        "runcode",
        "interact",
        "run_path",
        "run_module",
        *_OS_EXEC_FUNCS,
    }
)
_FORBIDDEN_OPERATOR_FLOAT_FUNCS: frozenset[str] = frozenset({"truediv", "itruediv", "pow", "ipow"})
_FORBIDDEN_OPERATOR_REFLECTION_FUNCS: frozenset[str] = frozenset(
    {"attrgetter", "itemgetter", "methodcaller"}
)
_FORBIDDEN_OPERATOR_SYMBOLS: frozenset[str] = (
    _FORBIDDEN_OPERATOR_FLOAT_FUNCS | _FORBIDDEN_OPERATOR_REFLECTION_FUNCS
)
_ATTRGETTER_DANGEROUS_PARTS: frozenset[str] = (
    _DANGEROUS_DYNAMIC_ATTRS
    | _DANGEROUS_INTROSPECTION_ATTRS
    | _MODULE_REEXPORT_BRIDGE_ATTRS
    | frozenset(
        {
            "itemgetter",
            "sys",
            "modules",
            "builtins",
            "os",
            "tb_frame",
            "f_builtins",
            "f_globals",
            "f_locals",
            "f_back",
            "gi_frame",
            "cr_frame",
            "ag_frame",
            "memoryview",
            "Binary",
            "dbapi2",
        }
    )
)
_DANGEROUS_GETATTR_TARGETS: frozenset[str] = (
    _ATTRGETTER_DANGEROUS_PARTS | _DANGEROUS_INTROSPECTION_ATTRS
)
_IMPORTLIB_DYNAMIC_FUNCS: frozenset[str] = frozenset(
    {"import_module", "reload", "spec_from_file_location", "module_from_spec", "__import__"}
)
_PURE_NUMERIC_CTORS: frozenset[str] = frozenset({"Decimal", "int", "float", "str", "Fraction"})


def _fold_str_constant(node: ast.AST, str_env: Mapping[str, str] | None = None) -> str | None:
    """Fold literal strings, single-assignment string names, and simple concatenations."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if (
        isinstance(node, ast.Name)
        and isinstance(node.ctx, ast.Load)
        and str_env is not None
        and node.id in str_env
    ):
        return str_env[node.id]
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _fold_str_constant(node.left, str_env)
        right = _fold_str_constant(node.right, str_env)
        if left is not None and right is not None:
            return left + right
    return None


def _is_literal_false(expr: ast.AST) -> bool:
    return isinstance(expr, ast.Constant) and expr.value is False


def _collect_single_assign_str_env(
    tree: ast.AST,
    all_nodes: Sequence[ast.AST] | None = None,
) -> dict[str, str]:
    assigns: dict[str, list[ast.AST]] = {}
    nodes = all_nodes if all_nodes is not None else ast.walk(tree)
    for node in nodes:
        if isinstance(node, ast.Assign):
            for tgt in node.targets:
                if isinstance(tgt, ast.Name):
                    assigns.setdefault(tgt.id, []).append(node.value)
        elif (
            isinstance(node, ast.AnnAssign)
            and node.value is not None
            and isinstance(node.target, ast.Name)
        ) or (isinstance(node, ast.NamedExpr) and isinstance(node.target, ast.Name)):
            assigns.setdefault(node.target.id, []).append(node.value)
    str_env: dict[str, str] = {}
    changed = True
    while changed:
        changed = False
        for nm, exprs in assigns.items():
            if nm in str_env or len(exprs) != 1:
                continue
            folded = _fold_str_constant(exprs[0], str_env)
            if folded is not None:
                str_env[nm] = folded
                changed = True
    return str_env


def _is_safe_kw_module_bridge_exemption(mod_name: str, attr_name: str) -> bool:
    return (
        (mod_name == "array" and attr_name == "array")
        or (mod_name == "time" and attr_name == "time")
        or (mod_name == "copy" and attr_name == "copy")
        or (mod_name == "ast" and attr_name in ("keyword", "parse"))
        or (mod_name == "datetime" and attr_name == "datetime")
        or (mod_name == "sys" and attr_name == "path")
    )


def _expr_has_eval_str_key(
    expr: ast.AST,
    safe_dict_vars: set[str],
    dict_shadowed: bool,
) -> bool:
    """Fail-closed check for mappings/unpacks that could smuggle non-False eval_str."""
    if isinstance(expr, ast.Name) and isinstance(expr.ctx, ast.Load):
        return expr.id not in safe_dict_vars
    if isinstance(expr, ast.Dict):
        for k, v in zip(expr.keys, expr.values, strict=True):
            if k is None:
                if _expr_has_eval_str_key(v, safe_dict_vars, dict_shadowed):
                    return True
            elif not (isinstance(k, ast.Constant) and isinstance(k.value, str)) or (
                k.value == "eval_str" and not _is_literal_false(v)
            ):
                return True
        return False
    if isinstance(expr, (ast.DictComp, ast.Subscript)):
        return True
    if isinstance(expr, ast.Call):
        fn = expr.func
        is_dict_ctor = isinstance(fn, ast.Name) and fn.id == "dict" and not dict_shadowed
        if is_dict_ctor:
            for kw in expr.keywords:
                if kw.arg == "eval_str" and not _is_literal_false(kw.value):
                    return True
                if kw.arg is None and _expr_has_eval_str_key(
                    kw.value, safe_dict_vars, dict_shadowed
                ):
                    return True
            if len(expr.args) > 1 or any(isinstance(a, ast.Starred) for a in expr.args):
                return True
            for arg in expr.args:
                if isinstance(arg, (ast.List, ast.Tuple)):
                    for elt in arg.elts:
                        if (
                            not isinstance(elt, (ast.List, ast.Tuple))
                            or len(elt.elts) != 2
                            or not (
                                isinstance(elt.elts[0], ast.Constant)
                                and isinstance(elt.elts[0].value, str)
                            )
                        ):
                            return True
                        if elt.elts[0].value == "eval_str" and not _is_literal_false(elt.elts[1]):
                            return True
                elif _expr_has_eval_str_key(arg, safe_dict_vars, dict_shadowed):
                    return True
            return False
        if (
            isinstance(fn, ast.Attribute)
            and fn.attr == "copy"
            and not expr.args
            and not expr.keywords
        ):
            return _expr_has_eval_str_key(fn.value, safe_dict_vars, dict_shadowed)
        return True
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.BitOr):
        return _expr_has_eval_str_key(
            expr.left, safe_dict_vars, dict_shadowed
        ) or _expr_has_eval_str_key(expr.right, safe_dict_vars, dict_shadowed)
    if isinstance(expr, ast.IfExp):
        return _expr_has_eval_str_key(
            expr.body, safe_dict_vars, dict_shadowed
        ) or _expr_has_eval_str_key(expr.orelse, safe_dict_vars, dict_shadowed)
    if isinstance(expr, ast.NamedExpr):
        return _expr_has_eval_str_key(expr.value, safe_dict_vars, dict_shadowed)
    return True


_KW_SCOPE_NODE_TYPES: tuple[type[ast.AST], ...] = (
    ast.FunctionDef,
    ast.AsyncFunctionDef,
    ast.Lambda,
    ast.ClassDef,
)


def _nearest_enclosing_kw_scope_id(
    node: ast.AST, parent_map: Mapping[int, ast.AST], tree: ast.AST
) -> int:
    cur = parent_map.get(id(node))
    while cur is not None:
        if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.Module)):
            return id(cur)
        cur = parent_map.get(id(cur))
    return id(tree)


def _is_dict_name_shadowed(
    tree: ast.AST,
    all_nodes: Sequence[ast.AST] | None = None,
) -> bool:
    nodes = all_nodes if all_nodes is not None else ast.walk(tree)
    for node in nodes:
        if (
            isinstance(node, ast.Name)
            and node.id == "dict"
            and isinstance(node.ctx, (ast.Store, ast.Del))
        ):
            return True
        if (
            isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
            and node.name == "dict"
        ):
            return True
        if isinstance(node, ast.arg) and node.arg == "dict":
            return True
        if isinstance(node, ast.ExceptHandler) and node.name == "dict":
            return True
        if isinstance(node, (ast.MatchAs, ast.MatchStar)) and node.name == "dict":
            return True
        if isinstance(node, ast.MatchMapping) and node.rest == "dict":
            return True
        if isinstance(node, (ast.TypeVar, ast.ParamSpec, ast.TypeVarTuple)) and node.name == "dict":
            return True
        if isinstance(node, ast.Import) and any(
            (al.asname or al.name.split(".")[0]) == "dict" for al in node.names
        ):
            return True
        if isinstance(node, ast.ImportFrom) and any(
            (al.asname or al.name) == "dict" for al in node.names
        ):
            return True
    return False


def _collect_safe_kw_dict_vars_by_scope(
    tree: ast.AST,
    parent_map: Mapping[int, ast.AST],
    all_nodes: Sequence[ast.AST] | None = None,
) -> tuple[dict[int, set[str]], bool]:
    """Build per-scope fail-closed allowlist of provably safe constant dict variables."""
    nodes = list(all_nodes) if all_nodes is not None else list(ast.walk(tree))
    kw_unpack_nodes = [n for n in nodes if isinstance(n, ast.keyword) and n.arg is None]
    if not kw_unpack_nodes:
        return ({}, False)
    dict_shadowed = _is_dict_name_shadowed(tree, nodes)
    needed_scope_ids = {
        _nearest_enclosing_kw_scope_id(n, parent_map, tree) for n in kw_unpack_nodes
    }
    scopes: list[ast.AST] = [
        n
        for n in nodes
        if isinstance(n, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda))
        and id(n) in needed_scope_ids
    ]
    safe_by_scope: dict[int, set[str]] = {}
    for scope in scopes:
        roots = [scope.body] if isinstance(scope, ast.Lambda) else list(scope.body)

        direct_nodes: list[ast.AST] = []
        nested_roots: list[ast.AST] = []
        stack: list[ast.AST] = list(reversed(roots))
        while stack:
            cur = stack.pop()
            if isinstance(cur, _KW_SCOPE_NODE_TYPES):
                nested_roots.append(cur)
                continue
            direct_nodes.append(cur)
            stack.extend(reversed(list(ast.iter_child_nodes(cur))))

        disqualified: set[str] = set()
        for n_root in nested_roots:
            for sub in ast.walk(n_root):
                if isinstance(sub, ast.Name):
                    disqualified.add(sub.id)
                elif isinstance(sub, (ast.Nonlocal, ast.Global)):
                    disqualified.update(sub.names)

        enclosing_kwarg: str | None = None
        if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            for a in (
                list(scope.args.posonlyargs)
                + list(scope.args.args)
                + list(scope.args.kwonlyargs)
                + ([scope.args.vararg] if scope.args.vararg is not None else [])
            ):
                disqualified.add(a.arg)
            if scope.args.kwarg is not None:
                enclosing_kwarg = scope.args.kwarg.arg

        direct_assigns: dict[str, list[ast.AST]] = {}
        for node in direct_nodes:
            if isinstance(node, (ast.Global, ast.Nonlocal)):
                disqualified.update(node.names)
            elif isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)):
                for sub in ast.walk(node.target):
                    if isinstance(sub, ast.Name):
                        disqualified.add(sub.id)
            elif isinstance(node, (ast.With, ast.AsyncWith)):
                for item in node.items:
                    if item.optional_vars is not None:
                        for sub in ast.walk(item.optional_vars):
                            if isinstance(sub, ast.Name):
                                disqualified.add(sub.id)
            elif (isinstance(node, ast.ExceptHandler) and node.name is not None) or (
                isinstance(node, (ast.MatchAs, ast.MatchStar)) and node.name is not None
            ):
                disqualified.add(node.name)
            elif isinstance(node, ast.MatchMapping) and node.rest is not None:
                disqualified.add(node.rest)
            elif isinstance(node, ast.Delete):
                for tgt in node.targets:
                    for sub in ast.walk(tgt):
                        if isinstance(sub, ast.Name):
                            disqualified.add(sub.id)
            elif isinstance(node, ast.Import):
                for al in node.names:
                    disqualified.add(al.asname or al.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom):
                for al in node.names:
                    disqualified.add(al.asname or al.name)
            elif isinstance(node, ast.AugAssign):
                for sub in ast.walk(node.target):
                    if isinstance(sub, ast.Name):
                        disqualified.add(sub.id)
            elif isinstance(node, ast.Assign):
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name):
                        direct_assigns.setdefault(tgt.id, []).append(node.value)
                    elif (
                        isinstance(tgt, ast.Subscript)
                        and isinstance(tgt.value, ast.Name)
                        and isinstance(tgt.slice, ast.Constant)
                        and isinstance(tgt.slice.value, str)
                        and (tgt.slice.value != "eval_str" or _is_literal_false(node.value))
                    ):
                        continue
                    else:
                        for sub in ast.walk(tgt):
                            if isinstance(sub, ast.Name):
                                disqualified.add(sub.id)
            elif isinstance(node, ast.AnnAssign):
                if isinstance(node.target, ast.Name) and node.value is not None:
                    direct_assigns.setdefault(node.target.id, []).append(node.value)
                else:
                    for sub in ast.walk(node.target):
                        if isinstance(sub, ast.Name):
                            disqualified.add(sub.id)
            elif isinstance(node, ast.NamedExpr):
                if isinstance(node.target, ast.Name):
                    direct_assigns.setdefault(node.target.id, []).append(node.value)
                else:
                    for sub in ast.walk(node.target):
                        if isinstance(sub, ast.Name):
                            disqualified.add(sub.id)

        for n_root in nested_roots:
            if isinstance(n_root, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                disqualified.add(n_root.name)

        for node in direct_nodes:
            if not (isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load)):
                continue
            nm = node.id
            if nm in disqualified:
                continue
            par = parent_map.get(id(node))
            allowed_load = False
            if isinstance(par, ast.keyword) and par.arg is None and par.value is node:
                allowed_load = True
            elif isinstance(par, ast.Dict):
                is_unpacked = any(
                    k is None and v is node for k, v in zip(par.keys, par.values, strict=True)
                )
                used_other = any(
                    k is node or (k is not None and v is node)
                    for k, v in zip(par.keys, par.values, strict=True)
                )
                allowed_load = is_unpacked and not used_other
            elif isinstance(par, ast.Subscript) and par.value is node:
                if isinstance(par.ctx, ast.Load):
                    allowed_load = True
                elif isinstance(par.ctx, ast.Store) and nm != enclosing_kwarg:
                    grandpar = parent_map.get(id(par))
                    if (
                        isinstance(grandpar, ast.Assign)
                        and par in grandpar.targets
                        and isinstance(par.slice, ast.Constant)
                        and isinstance(par.slice.value, str)
                        and (par.slice.value != "eval_str" or _is_literal_false(grandpar.value))
                    ):
                        allowed_load = True
            elif (
                isinstance(par, ast.Call)
                and isinstance(par.func, ast.Name)
                and par.func.id == "dict"
                and not dict_shadowed
                and len(par.args) == 1
                and par.args[0] is node
                and not any(isinstance(a, ast.Starred) for a in par.args)
            ):
                allowed_load = True
            elif isinstance(par, ast.Attribute) and par.value is node and par.attr == "copy":
                grandpar = parent_map.get(id(par))
                if (
                    isinstance(grandpar, ast.Call)
                    and grandpar.func is par
                    and not grandpar.args
                    and not grandpar.keywords
                ):
                    allowed_load = True
            elif isinstance(par, ast.BinOp) and isinstance(par.op, ast.BitOr):
                allowed_load = True
            if not allowed_load:
                disqualified.add(nm)

        safe_vars: set[str] = set()
        if (
            enclosing_kwarg is not None
            and enclosing_kwarg not in disqualified
            and enclosing_kwarg not in direct_assigns
        ):
            safe_vars.add(enclosing_kwarg)
        changed = True
        while changed:
            changed = False
            for nm, rhs_list in direct_assigns.items():
                if nm in disqualified or nm in safe_vars or not rhs_list:
                    continue
                if all(
                    not _expr_has_eval_str_key(rhs, safe_vars, dict_shadowed) for rhs in rhs_list
                ):
                    safe_vars.add(nm)
                    changed = True
        safe_by_scope[id(scope)] = safe_vars
    return (safe_by_scope, dict_shadowed)


def _const_truthiness(node: ast.AST) -> bool | None:
    """Return statically known truthiness for constant expressions, else None."""
    if isinstance(node, ast.Constant):
        return bool(node.value)
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        inner = _const_truthiness(node.operand)
        return (not inner) if inner is not None else None
    if isinstance(node, ast.BoolOp):
        vals = [_const_truthiness(v) for v in node.values]
        if isinstance(node.op, ast.And):
            if any(v is False for v in vals):
                return False
            if all(v is True for v in vals):
                return True
        elif isinstance(node.op, ast.Or):
            if any(v is True for v in vals):
                return True
            if all(v is False for v in vals):
                return False
        return None
    if (
        isinstance(node, ast.Compare)
        and len(node.ops) == 1
        and len(node.comparators) == 1
        and isinstance(node.left, ast.Constant)
        and isinstance(node.comparators[0], ast.Constant)
    ):
        lv = node.left.value
        rv = node.comparators[0].value
        op = node.ops[0]
        try:
            if isinstance(op, ast.Eq):
                return bool(lv == rv)
            if isinstance(op, ast.NotEq):
                return bool(lv != rv)
            if isinstance(op, ast.Lt):
                return bool(lv < rv)
            if isinstance(op, ast.LtE):
                return bool(lv <= rv)
            if isinstance(op, ast.Gt):
                return bool(lv > rv)
            if isinstance(op, ast.GtE):
                return bool(lv >= rv)
            if isinstance(op, ast.Is):
                return bool(lv is rv)
            if isinstance(op, ast.IsNot):
                return bool(lv is not rv)
        except TypeError:
            return None
    return None


def _iter_reachable_nodes(tree: ast.AST) -> list[ast.AST]:
    """Return AST nodes reachable outside statically dead ``if False:`` / ternary branches."""
    result: list[ast.AST] = []
    stack: list[ast.AST] = [tree]
    while stack:
        node = stack.pop()
        result.append(node)
        if isinstance(node, ast.If):
            stack.append(node.test)
            truth = _const_truthiness(node.test)
            if truth is not False:
                stack.extend(reversed(node.body))
            if truth is not True:
                stack.extend(reversed(node.orelse))
        elif isinstance(node, ast.IfExp):
            stack.append(node.test)
            truth = _const_truthiness(node.test)
            if truth is not False:
                stack.append(node.body)
            if truth is not True:
                stack.append(node.orelse)
        else:
            stack.extend(reversed(list(ast.iter_child_nodes(node))))
    return result


def _is_ast_attr_or_name_expr(expr: ast.AST, aliases: set[str]) -> bool:
    """Return True if ``expr`` inspects an AST node attribute/name (or alias thereof)."""
    if isinstance(expr, ast.Attribute) and expr.attr in _AST_INSPECTION_ATTRS:
        return True
    if isinstance(expr, ast.Call):
        if (
            isinstance(expr.func, ast.Name)
            and expr.func.id == "getattr"
            and len(expr.args) >= 2
            and _fold_str_constant(expr.args[1]) in _AST_INSPECTION_ATTRS
        ):
            return True
        if isinstance(expr.func, ast.Name) and expr.func.id == "str" and len(expr.args) == 1:
            return _is_ast_attr_or_name_expr(expr.args[0], aliases)
    return isinstance(expr, ast.Name) and expr.id in aliases


def _collect_ast_attr_aliases(nodes: Sequence[ast.AST]) -> set[str]:
    """Collect local variable names assigned directly from AST attribute/name inspection."""
    aliases: set[str] = set()
    changed = True
    while changed:
        changed = False
        for node in nodes:
            if isinstance(node, ast.Assign) and _is_ast_attr_or_name_expr(node.value, aliases):
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name) and tgt.id not in aliases:
                        aliases.add(tgt.id)
                        changed = True
            elif (
                isinstance(node, ast.AnnAssign)
                and node.value is not None
                and isinstance(node.target, ast.Name)
                and _is_ast_attr_or_name_expr(node.value, aliases)
                and node.target.id not in aliases
            ):
                aliases.add(node.target.id)
                changed = True
    return aliases


def _container_has_dunder_token(node: ast.AST) -> bool:
    """Return True if a literal container contains ``__subclasses__`` or ``__globals__``."""
    if not isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        return False
    return any(_fold_str_constant(elt) in _DUNDER_LITERAL_TOKENS for elt in node.elts)


def _node_is_dunder_check(node: ast.AST, aliases: set[str]) -> bool:
    """Match a genuine dunder-blocking predicate over AST attribute/name inspection."""
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "startswith"
        and _is_ast_attr_or_name_expr(node.func.value, aliases)
        and node.args
    ):
        arg0 = node.args[0]
        if _fold_str_constant(arg0) == "__":
            return True
        if isinstance(arg0, (ast.Tuple, ast.List, ast.Set)) and any(
            _fold_str_constant(elt) == "__" for elt in arg0.elts
        ):
            return True
    if isinstance(node, ast.Compare) and len(node.ops) == 1 and len(node.comparators) == 1:
        op = node.ops[0]
        left = node.left
        right = node.comparators[0]
        if isinstance(op, (ast.Eq, ast.NotEq)):
            if _is_ast_attr_or_name_expr(left, aliases) and (
                _fold_str_constant(right) in _DUNDER_LITERAL_TOKENS
            ):
                return True
            if _is_ast_attr_or_name_expr(right, aliases) and (
                _fold_str_constant(left) in _DUNDER_LITERAL_TOKENS
            ):
                return True
        elif isinstance(op, (ast.In, ast.NotIn)):
            if _is_ast_attr_or_name_expr(left, aliases) and _container_has_dunder_token(right):
                return True
            if _fold_str_constant(left) in _DUNDER_LITERAL_TOKENS and _is_ast_attr_or_name_expr(
                right, aliases
            ):
                return True
    return False


def _predicate_checks_dunder(pred: ast.AST, aliases: set[str]) -> bool:
    """Return True if ``pred`` contains a non-short-circuited dunder check."""
    if _const_truthiness(pred) is not None:
        return False
    if isinstance(pred, ast.BoolOp):
        if isinstance(pred.op, ast.And) and any(_const_truthiness(v) is False for v in pred.values):
            return False
        if isinstance(pred.op, ast.Or) and any(_const_truthiness(v) is True for v in pred.values):
            return False
        return any(_predicate_checks_dunder(v, aliases) for v in pred.values)
    if isinstance(pred, ast.UnaryOp) and isinstance(pred.op, ast.Not):
        return _predicate_checks_dunder(pred.operand, aliases)
    if _node_is_dunder_check(pred, aliases):
        return True
    if (
        isinstance(pred, ast.Call)
        and isinstance(pred.func, ast.Name)
        and pred.func.id in ("any", "all")
        and len(pred.args) == 1
        and isinstance(pred.args[0], (ast.GeneratorExp, ast.ListComp, ast.SetComp))
    ):
        comp = pred.args[0]
        if _predicate_checks_dunder(comp.elt, aliases):
            return True
        return any(
            _predicate_checks_dunder(if_e, aliases) for gen in comp.generators for if_e in gen.ifs
        )
    return False


def _is_negated_predicate(pred: ast.AST) -> bool:
    """Return True when an ``if`` test is overtly negated (so ``orelse`` is the guard arm)."""
    if isinstance(pred, ast.UnaryOp) and isinstance(pred.op, ast.Not):
        return True
    return (
        isinstance(pred, ast.Compare)
        and len(pred.ops) == 1
        and isinstance(pred.ops[0], (ast.NotEq, ast.NotIn))
    )


def _is_noop_stmt(stmt: ast.stmt) -> bool:
    """Return True for ``pass``, ``...``, docstrings, print/log calls, and ``_ = ...``."""
    if isinstance(stmt, ast.Pass):
        return True
    if isinstance(stmt, ast.Expr):
        if isinstance(stmt.value, ast.Constant):
            return True
        if isinstance(stmt.value, ast.Call):
            fn = stmt.value.func
            if isinstance(fn, ast.Name) and fn.id == "print":
                return True
            if isinstance(fn, ast.Attribute) and fn.attr in _NOOP_LOG_ATTRS:
                return True
    return bool(
        isinstance(stmt, ast.Assign)
        and stmt.targets
        and all(isinstance(t, ast.Name) and t.id.startswith("_") for t in stmt.targets)
    )


def _has_non_noop_body(stmts: Sequence[ast.stmt]) -> bool:
    return any(not _is_noop_stmt(s) for s in stmts)


def _has_code_dunder_guard(
    tree: ast.AST,
    reachable: Sequence[ast.AST] | None = None,
) -> bool:
    """Require dunder-blocking tokens inside an executable predicate over AST attr/name."""
    reach = reachable if reachable is not None else _iter_reachable_nodes(tree)
    aliases = _collect_ast_attr_aliases(reach)
    for node in reach:
        if isinstance(node, ast.If):
            if not _predicate_checks_dunder(node.test, aliases):
                continue
            if _has_non_noop_body(node.body):
                return True
            if _has_non_noop_body(node.orelse) and (
                _is_negated_predicate(node.test)
                or any(
                    isinstance(s, (ast.Raise, ast.Return, ast.Continue, ast.Break))
                    for s in node.orelse
                )
            ):
                return True
        elif isinstance(node, ast.Assert):
            if _predicate_checks_dunder(node.test, aliases):
                return True
        elif isinstance(node, ast.IfExp):
            if _predicate_checks_dunder(node.test, aliases) and ast.dump(node.body) != ast.dump(
                node.orelse
            ):
                return True
        elif isinstance(node, ast.comprehension) and any(
            _predicate_checks_dunder(if_expr, aliases) for if_expr in node.ifs
        ):
            return True
    return False


def _is_constant_expr(node: ast.AST) -> bool:
    """Return True if ``node`` evaluates purely from literals/constant numeric constructors."""
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub, ast.Not)):
        return _is_constant_expr(node.operand)
    if isinstance(node, ast.BinOp):
        return _is_constant_expr(node.left) and _is_constant_expr(node.right)
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id in _PURE_NUMERIC_CTORS
    ):
        return all(_is_constant_expr(a) for a in node.args) and all(
            _is_constant_expr(kw.value) for kw in node.keywords
        )
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "copy_abs"
        and not node.args
    ):
        return _is_constant_expr(node.func.value)
    return False


def _const_number(node: ast.AST) -> Decimal | None:
    """Extract an exact ``Decimal`` from a constant numeric AST expression, else None."""
    if isinstance(node, ast.Constant) and not isinstance(node.value, bool):
        if isinstance(node.value, (int, float)):
            try:
                return Decimal(str(node.value))
            except Exception:
                return None
        if isinstance(node.value, str):
            try:
                return Decimal(node.value)
            except Exception:
                return None
    if isinstance(node, ast.UnaryOp):
        inner = _const_number(node.operand)
        if inner is None:
            return None
        if isinstance(node.op, ast.USub):
            return -inner
        if isinstance(node.op, ast.UAdd):
            return inner
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id in ("Decimal", "int", "float")
        and len(node.args) == 1
    ):
        return _const_number(node.args[0])
    return None


def _is_distinct_nonconst_pair(a: ast.AST, b: ast.AST) -> bool:
    """Reject literal-only pairs (``1.0, 1.0``) and self-comparisons (``x - x``)."""
    if _is_constant_expr(a) and _is_constant_expr(b):
        return False
    return ast.dump(a) != ast.dump(b)


def _is_diff_expr(node: ast.AST, diff_names: set[str]) -> bool:
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Sub):
        return _is_distinct_nonconst_pair(node.left, node.right)
    if isinstance(node, ast.Name) and node.id in diff_names:
        return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
        return _is_diff_expr(node.left, diff_names)
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "Decimal"
        and len(node.args) == 1
        and _is_diff_expr(node.args[0], diff_names)
    )


def _is_abs_diff_expr(node: ast.AST, diff_names: set[str], abs_diff_names: set[str]) -> bool:
    if isinstance(node, ast.Name) and node.id in abs_diff_names:
        return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
        return _is_abs_diff_expr(node.left, diff_names, abs_diff_names)
    if isinstance(node, ast.Call):
        fn = node.func
        if (
            isinstance(fn, ast.Name)
            and fn.id in ("abs", "fabs")
            and len(node.args) == 1
            and _is_diff_expr(node.args[0], diff_names)
        ):
            return True
        if (
            isinstance(fn, ast.Attribute)
            and fn.attr in ("abs", "fabs", "copy_abs")
            and isinstance(fn.value, ast.Name)
            and fn.value.id in ("math", "np", "numpy", "Decimal")
            and len(node.args) == 1
            and _is_diff_expr(node.args[0], diff_names)
        ):
            return True
        if (
            isinstance(fn, ast.Attribute)
            and fn.attr == "copy_abs"
            and not node.args
            and _is_diff_expr(fn.value, diff_names)
        ):
            return True
    return False


def _is_valid_tol_bound(op: ast.cmpop, bound: ast.AST, *, abs_on_left: bool) -> bool:
    """Accept ``abs(a-b) <= tol`` and failure-guards ``abs(a-b) > tol``; reject ``>= 0``."""
    num = _const_number(bound)
    if abs_on_left:
        if isinstance(op, (ast.Lt, ast.LtE)):
            return num is None or num >= 0
        if isinstance(op, (ast.Gt, ast.GtE)):
            return num is None or num > 0
    else:
        if isinstance(op, (ast.Gt, ast.GtE)):
            return num is None or num >= 0
        if isinstance(op, (ast.Lt, ast.LtE)):
            return num is None or num > 0
    return False


def _is_valid_isclose_call(node: ast.AST, isclose_mods: set[str], direct_isclose: set[str]) -> bool:
    """Match ``math.isclose(a, b)``, ``np.isclose(a, b)``, or imported ``isclose(a, b)``."""
    if not isinstance(node, ast.Call):
        return False
    fn = node.func
    matched = (
        isinstance(fn, ast.Attribute)
        and fn.attr in ("isclose", "allclose")
        and isinstance(fn.value, ast.Name)
        and fn.value.id in isclose_mods
    ) or (isinstance(fn, ast.Name) and fn.id in direct_isclose)
    if not matched:
        return False
    vals: list[ast.AST] = list(node.args[:2])
    if len(vals) < 2:
        kw_map = {kw.arg: kw.value for kw in node.keywords if kw.arg in ("a", "b")}
        if len(vals) == 0 and "a" in kw_map:
            vals.append(kw_map["a"])
        if len(vals) == 1 and "b" in kw_map:
            vals.append(kw_map["b"])
    if len(vals) < 2:
        return False
    return _is_distinct_nonconst_pair(vals[0], vals[1])


def _has_numeric_tolerance_check(
    tree: ast.AST,
    all_nodes: Sequence[ast.AST] | None = None,
    reachable: Sequence[ast.AST] | None = None,
) -> bool:
    """Verify AST-level numeric tolerance comparison over computed/expected values."""
    isclose_mods: set[str] = {"math", "cmath", "np", "numpy"}
    direct_isclose: set[str] = set()
    nodes = all_nodes if all_nodes is not None else ast.walk(tree)
    for node in nodes:
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                if root in ("math", "cmath", "numpy"):
                    isclose_mods.add(alias.asname or root)
        elif isinstance(node, ast.ImportFrom):
            root = (node.module or "").split(".")[0]
            if root in ("math", "cmath", "numpy"):
                for alias in node.names:
                    if alias.name in ("isclose", "allclose"):
                        direct_isclose.add(alias.asname or alias.name)

    reach = reachable if reachable is not None else _iter_reachable_nodes(tree)
    diff_names: set[str] = set()
    abs_diff_names: set[str] = set()
    changed = True
    while changed:
        changed = False
        for node in reach:
            if isinstance(node, ast.Assign):
                if _is_diff_expr(node.value, diff_names):
                    for tgt in node.targets:
                        if isinstance(tgt, ast.Name) and tgt.id not in diff_names:
                            diff_names.add(tgt.id)
                            changed = True
                if _is_abs_diff_expr(node.value, diff_names, abs_diff_names):
                    for tgt in node.targets:
                        if isinstance(tgt, ast.Name) and tgt.id not in abs_diff_names:
                            abs_diff_names.add(tgt.id)
                            changed = True
            elif (
                isinstance(node, ast.AnnAssign)
                and node.value is not None
                and isinstance(node.target, ast.Name)
            ):
                if _is_diff_expr(node.value, diff_names) and node.target.id not in diff_names:
                    diff_names.add(node.target.id)
                    changed = True
                if (
                    _is_abs_diff_expr(node.value, diff_names, abs_diff_names)
                    and node.target.id not in abs_diff_names
                ):
                    abs_diff_names.add(node.target.id)
                    changed = True

    for node in reach:
        if _is_valid_isclose_call(node, isclose_mods, direct_isclose):
            return True
        if isinstance(node, ast.Compare):
            operands = [node.left, *node.comparators]
            for idx, op in enumerate(node.ops):
                left = operands[idx]
                right = operands[idx + 1]
                if _is_abs_diff_expr(left, diff_names, abs_diff_names) and _is_valid_tol_bound(
                    op, right, abs_on_left=True
                ):
                    return True
                if _is_abs_diff_expr(right, diff_names, abs_diff_names) and _is_valid_tol_bound(
                    op, left, abs_on_left=False
                ):
                    return True
    return False


def audit_runner_source_code(runner_source: str, filename: str = "runner.py") -> list[AuditFinding]:
    """Static AST audit of a benchmark runner for sandbox escapes and sign-only checks.

    GAP-02 + v0.5.1/S37 red-team hardening:
      - Distinguishes pure read-only static AST analyzers (``ast.parse`` with ZERO execution /
        dynamic-import / reflection primitives) from real untrusted-code runners.
      - Tracks import aliases (``import ast as A``, ``import subprocess as S``, ``from os import
        system``, ``import importlib as il``, ``import builtins as b``) and blocks reflection
        escapes (``getattr(__builtins__, ...)``, ``getattr(mod, "exec")``,
        ``builtins.__dict__[...]``, ``globals()['__builtins__']``).
      - Requires dunder-blocking tokens inside executable ``If``/``Assert``/``IfExp``/
        ``comprehension`` predicates over AST attribute/name inspection (rejects dead strings,
        print/log statements, and no-op branches).
      - Replaces raw substring ``"tol"``/``"abs("`` check with AST-level numeric tolerance
        verification (``abs(a - b) <= tol``, ``isclose``, ``copy_abs``).
    """
    findings: list[AuditFinding] = []
    try:
        tree = ast.parse(runner_source, filename=filename)
    except SyntaxError as exc:
        return [AuditFinding("RUN-SYN", "CRITICAL", "runner_syntax_error", f"{filename}: {exc}")]
    all_nodes = list(ast.walk(tree))
    reachable_nodes = _iter_reachable_nodes(tree)

    ast_aliases: set[str] = {"ast"}
    exec_aliases: set[str] = set()
    exec_func_aliases: set[str] = set()
    builtins_aliases: set[str] = {"builtins"}
    importlib_aliases: set[str] = set()
    importlib_loader_aliases: set[str] = set()
    ctypes_aliases: set[str] = set()
    subprocess_aliases: set[str] = set()
    operator_aliases: set[str] = set()
    logging_aliases: set[str] = set()
    attrgetter_aliases: set[str] = set()
    itemgetter_aliases: set[str] = set()
    methodcaller_aliases: set[str] = set()
    getattr_aliases: set[str] = {"getattr"}
    setattr_aliases: set[str] = {"setattr"}
    delattr_aliases: set[str] = {"delattr"}
    os_aliases: set[str] = {"os"}
    re_imported_names: set[str] = set()
    non_re_imported_names: set[str] = set()
    llg_other_imported_names: set[str] = set()
    llguidance_imported = False
    llguidance_aliases: set[str] = set()
    z3_imported = False
    z3_aliases: set[str] = set()
    z3_ctor_imported: set[str] = set()
    z3_non_import_bindings: set[str] = set()
    local_class_names: set[str] = set()
    has_local_model_method = False
    string_aliases: set[str] = set()
    dataclass_aliases: set[str] = set()
    dataclasses_mod_aliases: set[str] = set()
    enum_mod_aliases: set[str] = set()
    has_ast_parse = False
    has_exec_capability = False
    has_dunder_guard = _has_code_dunder_guard(tree, reachable=reachable_nodes)
    exec_lines: list[int] = []
    sign_only_lines: list[int] = []

    def _is_dangerous_attrgetter_call(args: Sequence[ast.AST]) -> bool:
        if not args:
            return True
        for arg in args:
            folded = _fold_str_constant(arg)
            if (
                folded is None
                or "__" in folded
                or "." in folded
                or folded in _ATTRGETTER_DANGEROUS_PARTS
            ):
                return True
        return False

    # First pass: collect import bindings, assignments, and all shadowed/bound names.
    imported_module_aliases: dict[str, str] = {}
    imported_stdlib_mod_vars: set[str] = set()
    explicit_dotted_imports: set[str] = set()
    pytest_imported = False
    pytest_aliases: set[str] = set()
    pytest_monkeypatch_aliases: set[str] = set()
    non_import_pytest_bindings: set[str] = set()
    non_import_dataclass_bindings: set[str] = set()
    str_shadowed = False
    sensitive_module_bindings: set[str] = set()
    shadowed_names: set[str] = set()
    assigned_exprs: dict[str, list[ast.AST]] = {}
    other_bound_names: set[str] = set()
    param_names: set[str] = set()
    non_import_sys_bindings: set[str] = set()
    non_import_urllib_bindings: set[str] = set()
    loaded_names: set[str] = set()
    loaded_attrs: set[str] = set()

    def _collect_target_names_local(target: ast.AST) -> set[str]:
        return {sub.id for sub in ast.walk(target) if isinstance(sub, ast.Name)}

    for node in all_nodes:
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            loaded_names.add(node.id)
        elif isinstance(node, ast.Attribute):
            loaded_attrs.add(node.attr)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            shadowed_names.add(node.name)
            other_bound_names.add(node.name)
            non_import_sys_bindings.add(node.name)
            non_import_urllib_bindings.add(node.name)
            non_import_pytest_bindings.add(node.name)
            non_import_dataclass_bindings.add(node.name)
            if node.name == "str":
                str_shadowed = True
            z3_non_import_bindings.add(node.name)
            if isinstance(node, ast.ClassDef):
                local_class_names.add(node.name)
                for _cls_stmt in ast.walk(node):
                    if (
                        (
                            isinstance(_cls_stmt, (ast.FunctionDef, ast.AsyncFunctionDef))
                            and _cls_stmt.name == "model"
                        )
                        or isinstance(_cls_stmt, ast.Assign)
                        and any(
                            isinstance(_t, ast.Name) and _t.id == "model"
                            for _t in _cls_stmt.targets
                        )
                        or (
                            isinstance(_cls_stmt, ast.AnnAssign)
                            and isinstance(_cls_stmt.target, ast.Name)
                            and _cls_stmt.target.id == "model"
                        )
                        or (
                            isinstance(_cls_stmt, ast.NamedExpr)
                            and isinstance(_cls_stmt.target, ast.Name)
                            and _cls_stmt.target.id == "model"
                        )
                    ):
                        has_local_model_method = True
        elif isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            shadowed_names.add(node.id)
            non_import_sys_bindings.add(node.id)
            non_import_urllib_bindings.add(node.id)
            non_import_pytest_bindings.add(node.id)
            non_import_dataclass_bindings.add(node.id)
            if node.id == "str":
                str_shadowed = True
            z3_non_import_bindings.add(node.id)
        elif isinstance(node, ast.Assign):
            for tgt in node.targets:
                if isinstance(tgt, ast.Name):
                    assigned_exprs.setdefault(tgt.id, []).append(node.value)
                else:
                    other_bound_names.update(_collect_target_names_local(tgt))
        elif isinstance(node, ast.AnnAssign):
            if isinstance(node.target, ast.Name) and node.value is not None:
                assigned_exprs.setdefault(node.target.id, []).append(node.value)
            else:
                other_bound_names.update(_collect_target_names_local(node.target))
        elif isinstance(node, ast.NamedExpr) and isinstance(node.target, ast.Name):
            assigned_exprs.setdefault(node.target.id, []).append(node.value)
        elif isinstance(node, ast.AugAssign):
            if isinstance(node.target, ast.Name):
                assigned_exprs.setdefault(node.target.id, []).append(
                    ast.BinOp(left=node.target, op=node.op, right=node.value)
                )
            else:
                other_bound_names.update(_collect_target_names_local(node.target))
        elif isinstance(node, ast.Delete):
            for tgt in node.targets:
                other_bound_names.update(_collect_target_names_local(tgt))
        elif isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)):
            other_bound_names.update(_collect_target_names_local(node.target))
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                if item.optional_vars is not None:
                    other_bound_names.update(_collect_target_names_local(item.optional_vars))
        elif isinstance(node, ast.ExceptHandler) and node.name is not None:
            shadowed_names.add(node.name)
            other_bound_names.add(node.name)
            non_import_sys_bindings.add(node.name)
            non_import_urllib_bindings.add(node.name)
            non_import_pytest_bindings.add(node.name)
            non_import_dataclass_bindings.add(node.name)
            if node.name == "str":
                str_shadowed = True
            z3_non_import_bindings.add(node.name)
        elif isinstance(node, ast.arg):
            shadowed_names.add(node.arg)
            param_names.add(node.arg)
            non_import_sys_bindings.add(node.arg)
            non_import_urllib_bindings.add(node.arg)
            non_import_pytest_bindings.add(node.arg)
            non_import_dataclass_bindings.add(node.arg)
            if node.arg == "str":
                str_shadowed = True
            z3_non_import_bindings.add(node.arg)
        elif isinstance(node, (ast.MatchAs, ast.MatchStar)) and node.name is not None:
            shadowed_names.add(node.name)
            other_bound_names.add(node.name)
            non_import_sys_bindings.add(node.name)
            non_import_urllib_bindings.add(node.name)
            non_import_pytest_bindings.add(node.name)
            non_import_dataclass_bindings.add(node.name)
            if node.name == "str":
                str_shadowed = True
            z3_non_import_bindings.add(node.name)
        elif isinstance(node, ast.MatchMapping) and node.rest is not None:
            shadowed_names.add(node.rest)
            other_bound_names.add(node.rest)
            non_import_sys_bindings.add(node.rest)
            non_import_urllib_bindings.add(node.rest)
            non_import_pytest_bindings.add(node.rest)
            non_import_dataclass_bindings.add(node.rest)
            if node.rest == "str":
                str_shadowed = True
            z3_non_import_bindings.add(node.rest)
        elif isinstance(node, (ast.TypeVar, ast.ParamSpec, ast.TypeVarTuple)):
            shadowed_names.add(node.name)
            other_bound_names.add(node.name)
            non_import_sys_bindings.add(node.name)
            non_import_urllib_bindings.add(node.name)
            non_import_pytest_bindings.add(node.name)
            non_import_dataclass_bindings.add(node.name)
            if node.name == "str":
                str_shadowed = True
            z3_non_import_bindings.add(node.name)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                bound = alias.asname or alias.name.split(".")[0]
                shadowed_names.add(bound)
                if alias.name != "sys":
                    non_import_sys_bindings.add(bound)
                if not (alias.name == "urllib" or alias.name.startswith("urllib.")):
                    non_import_urllib_bindings.add(bound)
                if alias.name != "pytest":
                    non_import_pytest_bindings.add(bound)
                if alias.name != "dataclasses":
                    non_import_dataclass_bindings.add(bound)
                if bound == "str":
                    str_shadowed = True
                if alias.name == "z3":
                    z3_imported = True
                    z3_aliases.add(bound)
                else:
                    z3_non_import_bindings.add(bound)
                if alias.name == "llguidance":
                    llguidance_imported = True
                    llguidance_aliases.add(bound)
                if alias.name != "llguidance" or (
                    alias.asname is not None and alias.asname != "llguidance"
                ):
                    llg_other_imported_names.add(bound)
                if alias.name in ("re", "regex"):
                    re_imported_names.add(bound)
                else:
                    non_re_imported_names.add(bound)
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                bound = alias.asname or alias.name
                shadowed_names.add(bound)
                non_import_sys_bindings.add(bound)
                non_import_urllib_bindings.add(bound)
                if not (node.module == "pytest" and alias.name == "MonkeyPatch"):
                    non_import_pytest_bindings.add(bound)
                if not (node.module == "dataclasses" and alias.name == "dataclass"):
                    non_import_dataclass_bindings.add(bound)
                if bound == "str":
                    str_shadowed = True
                non_re_imported_names.add(bound)
                llg_other_imported_names.add(bound)
                if node.module == "z3":
                    z3_imported = True
                    if alias.name in _Z3_SOLVER_CTORS:
                        z3_ctor_imported.add(bound)
                    elif alias.name == "*":
                        z3_ctor_imported.update(_Z3_SOLVER_CTORS)
                else:
                    z3_non_import_bindings.add(bound)

    for node in all_nodes:
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                bound = alias.asname or root
                imported_module_aliases[bound] = alias.name
                if alias.name == "pytest":
                    pytest_imported = True
                    pytest_aliases.add(bound)
                if "." in alias.name:
                    explicit_dotted_imports.add(alias.name)
                if root in sys.stdlib_module_names:
                    imported_stdlib_mod_vars.add(bound)
                if root.startswith("_"):
                    has_exec_capability = True
                    exec_aliases.add(bound)
                    exec_lines.append(node.lineno)
                    re_imported_names.discard(bound)
                if root in _SENSITIVE_VALUE_MODULES:
                    sensitive_module_bindings.add(bound)
                if root == "ast":
                    ast_aliases.add(bound)
                if root == "os":
                    os_aliases.add(bound)
                if root in ("operator", "_operator"):
                    operator_aliases.add(bound)
                if alias.name == "logging":
                    logging_aliases.add(bound)
                if root == "subprocess":
                    subprocess_aliases.add(bound)
                if alias.name == "string":
                    string_aliases.add(bound)
                if alias.name == "dataclasses":
                    dataclasses_mod_aliases.add(bound)
                if alias.name == "enum":
                    enum_mod_aliases.add(bound)
                if _matches_module_set(alias.name, _EXECUTION_IMPORTS):
                    has_exec_capability = True
                    exec_aliases.add(bound)
                    re_imported_names.discard(bound)
                    if _matches_module_set(alias.name, _DIRECT_EXEC_MODULES):
                        exec_lines.append(node.lineno)
                    if root == "ctypes":
                        ctypes_aliases.add(bound)
                    if root == "builtins":
                        builtins_aliases.add(bound)
                    elif root == "importlib":
                        importlib_aliases.add(bound)
                        importlib_aliases.add("importlib")
                        if alias.name in ("importlib.machinery", "importlib.util") or (
                            alias.name.startswith(
                                ("importlib.machinery.", "importlib.util.", "importlib._")
                            )
                        ):
                            exec_lines.append(node.lineno)
                            importlib_loader_aliases.add(bound)
        elif isinstance(node, ast.ImportFrom):
            mod_name = node.module or ""
            root = mod_name.split(".")[0]
            if node.level > 0:
                has_exec_capability = True
                exec_lines.append(node.lineno)
                for alias in node.names:
                    bound = alias.asname or alias.name
                    exec_aliases.add(bound)
                    exec_func_aliases.add(bound)
            if any(alias.name == "*" for alias in node.names):
                has_exec_capability = True
                exec_lines.append(node.lineno)
            is_safe_future = (
                node.level == 0
                and mod_name == "__future__"
                and bool(node.names)
                and all(al.name in _ALLOWED_FUTURE_FEATURES for al in node.names)
            )
            if node.level == 0 and root.startswith("_") and not is_safe_future:
                has_exec_capability = True
                exec_lines.append(node.lineno)
                for alias in node.names:
                    bound = alias.asname or alias.name
                    exec_aliases.add(bound)
                    exec_func_aliases.add(bound)
            if node.level == 0 and not is_safe_future:
                if root in sys.stdlib_module_names and any(
                    mod_name == pfx or mod_name.startswith(f"{pfx}.")
                    for pfx in _FORBIDDEN_STDLIB_IMPORTFROM_PREFIXES
                ):
                    has_exec_capability = True
                    exec_lines.append(node.lineno)
                    for alias in node.names:
                        bound = alias.asname or alias.name
                        exec_aliases.add(bound)
                        exec_func_aliases.add(bound)
                for alias in node.names:
                    bound = alias.asname or alias.name
                    imported_module_aliases[bound] = (
                        f"{mod_name}.{alias.name}" if mod_name else alias.name
                    )
                    is_stdlib_reexport = alias.name in sys.stdlib_module_names and not (
                        mod_name == "datetime" and alias.name == "datetime"
                    )
                    if root in sys.stdlib_module_names and (
                        _is_stdlib_importfrom_submodule(mod_name, alias.name)
                        or is_stdlib_reexport
                        or mod_name not in _ALLOWLISTED_STDLIB_IMPORTFROM_MODULES
                    ):
                        imported_stdlib_mod_vars.add(bound)
                    if root in sys.stdlib_module_names and is_stdlib_reexport:
                        has_exec_capability = True
                        exec_lines.append(node.lineno)
                        exec_func_aliases.add(bound)
                    if (
                        root in sys.stdlib_module_names
                        and (
                            alias.name in _MODULE_REEXPORT_BRIDGE_ATTRS
                            or alias.name.startswith("_")
                        )
                        and not _is_safe_kw_module_bridge_exemption(mod_name, alias.name)
                    ):
                        has_exec_capability = True
                        exec_lines.append(node.lineno)
                        exec_func_aliases.add(bound)
                    if mod_name == "enum" and alias.name not in _ALLOWED_ENUM_MEMBERS:
                        has_exec_capability = True
                        exec_lines.append(node.lineno)
                        exec_func_aliases.add(bound)
                    if mod_name in ("sqlite3", "sqlite3.dbapi2") and alias.name in (
                        "Binary",
                        "dbapi2",
                        "*",
                    ):
                        has_exec_capability = True
                        exec_lines.append(node.lineno)
                        exec_func_aliases.add(bound)
            if mod_name == "dataclasses":
                for alias in node.names:
                    if alias.name == "dataclass":
                        dataclass_aliases.add(alias.asname or alias.name)
            if mod_name == "pytest":
                for alias in node.names:
                    if alias.name == "MonkeyPatch":
                        pytest_imported = True
                        pytest_monkeypatch_aliases.add(alias.asname or alias.name)
            if mod_name == "string":
                for alias in node.names:
                    if alias.name in ("Formatter", "*"):
                        has_exec_capability = True
                        exec_func_aliases.add(alias.asname or alias.name)
                        exec_lines.append(node.lineno)
            if mod_name == "inspect":
                for alias in node.names:
                    if alias.name in _DANGEROUS_INSPECT_SYMBOLS or alias.name == "*":
                        has_exec_capability = True
                        exec_func_aliases.add(alias.asname or alias.name)
                        exec_lines.append(node.lineno)
            if mod_name == "typing":
                for alias in node.names:
                    if alias.name in _DANGEROUS_TYPING_SYMBOLS or alias.name == "*":
                        has_exec_capability = True
                        exec_func_aliases.add(alias.asname or alias.name)
                        exec_lines.append(node.lineno)
            if mod_name == "functools":
                for alias in node.names:
                    if alias.name in _DANGEROUS_FUNCTOOLS_SYMBOLS or alias.name == "*":
                        has_exec_capability = True
                        exec_func_aliases.add(alias.asname or alias.name)
                        exec_lines.append(node.lineno)
            for alias in node.names:
                if alias.name in _DANGEROUS_INTROSPECTION_ATTRS:
                    has_exec_capability = True
                    exec_func_aliases.add(alias.asname or alias.name)
                    exec_lines.append(node.lineno)
            mod_in_exec = _matches_module_set(mod_name, _EXECUTION_IMPORTS) or any(
                _matches_module_set(
                    f"{mod_name}.{al.name}" if mod_name else al.name, _EXECUTION_IMPORTS
                )
                for al in node.names
            )
            mod_in_direct = _matches_module_set(mod_name, _DIRECT_EXEC_MODULES) or any(
                _matches_module_set(
                    f"{mod_name}.{al.name}" if mod_name else al.name, _DIRECT_EXEC_MODULES
                )
                for al in node.names
            )
            if mod_in_exec:
                has_exec_capability = True
                if mod_in_direct:
                    exec_lines.append(node.lineno)
                is_loader_mod = mod_name in (
                    "importlib.machinery",
                    "importlib.util",
                ) or mod_name.startswith(("importlib.machinery.", "importlib.util.", "importlib._"))
                if root == "importlib" and is_loader_mod:
                    exec_lines.append(node.lineno)
                for alias in node.names:
                    bound = alias.asname or alias.name
                    exec_aliases.add(bound)
                    re_imported_names.discard(bound)
                    if root == "ctypes":
                        ctypes_aliases.add(bound)
                    elif root == "subprocess":
                        subprocess_aliases.add(bound)
                        if alias.name in _SUBPROCESS_CALL_FUNCS:
                            exec_func_aliases.discard(bound)
                    elif root == "builtins":
                        if alias.name in (
                            "exec",
                            "eval",
                            "compile",
                            "__import__",
                            "globals",
                            "locals",
                            "vars",
                            "breakpoint",
                            "memoryview",
                            "setattr",
                            "delattr",
                        ):
                            exec_func_aliases.add(bound)
                            exec_lines.append(node.lineno)
                        elif alias.name == "getattr":
                            getattr_aliases.add(bound)
                        elif alias.name == "setattr":
                            setattr_aliases.add(bound)
                        elif alias.name == "delattr":
                            delattr_aliases.add(bound)
                    elif root == "importlib":
                        if is_loader_mod:
                            exec_func_aliases.add(bound)
                            importlib_loader_aliases.add(bound)
                            exec_lines.append(node.lineno)
                        elif (
                            alias.name in _IMPORTLIB_DYNAMIC_FUNCS
                            or alias.name == "*"
                            or alias.name.startswith("_bootstrap")
                        ):
                            exec_func_aliases.add(bound)
                            exec_lines.append(node.lineno)
                        elif alias.name in ("util", "machinery"):
                            importlib_aliases.add(bound)
                            importlib_loader_aliases.add(bound)
                            exec_lines.append(node.lineno)
            elif root == "os":
                for alias in node.names:
                    bound = alias.asname or alias.name
                    if alias.name == "os":
                        os_aliases.add(bound)
                    if alias.name in _OS_EXEC_FUNCS:
                        has_exec_capability = True
                        exec_func_aliases.add(bound)
                        exec_lines.append(node.lineno)
            elif root == "ast":
                for alias in node.names:
                    if alias.name == "parse":
                        has_ast_parse = True
            else:
                for alias in node.names:
                    if alias.name == "os":
                        os_aliases.add(alias.asname or alias.name)
            if root in ("operator", "_operator"):
                for alias in node.names:
                    bound = alias.asname or alias.name
                    if alias.name in _FORBIDDEN_OPERATOR_SYMBOLS or alias.name == "*":
                        has_exec_capability = True
                        exec_func_aliases.add(bound)
                        exec_lines.append(node.lineno)
                    if alias.name == "attrgetter":
                        attrgetter_aliases.add(bound)
                    elif alias.name == "itemgetter":
                        itemgetter_aliases.add(bound)
                    elif alias.name == "methodcaller":
                        methodcaller_aliases.add(bound)
        elif (
            isinstance(node, ast.Assign)
            and isinstance(node.value, ast.Name)
            and (
                node.value.id in ("exec", "eval", "compile", "__import__")
                or node.value.id in exec_func_aliases
            )
        ):
            for tgt in node.targets:
                if isinstance(tgt, ast.Name):
                    exec_func_aliases.add(tgt.id)
                    exec_aliases.add(tgt.id)

    def _root_imported_module(expr: ast.AST) -> str | None:
        if isinstance(expr, ast.Name) and expr.id in imported_module_aliases:
            return imported_module_aliases[expr.id]
        if isinstance(expr, ast.Attribute):
            return _root_imported_module(expr.value)
        return None

    _alias_assign_nodes = [
        _an for _an in all_nodes if isinstance(_an, (ast.Assign, ast.AnnAssign, ast.NamedExpr))
    ]
    _alias_changed = True
    while _alias_changed:
        _alias_changed = False
        for _an in _alias_assign_nodes:
            _aval: ast.AST | None = None
            _atgts: list[ast.AST] = []
            if isinstance(_an, ast.Assign):
                _aval = _an.value
                _atgts = list(_an.targets)
            elif (isinstance(_an, ast.AnnAssign) and _an.value is not None) or isinstance(
                _an, ast.NamedExpr
            ):
                _aval = _an.value
                _atgts = [_an.target]
            if _aval is not None:
                _rm = _root_imported_module(_aval)
                if _rm is not None:
                    for _t in _atgts:
                        if isinstance(_t, ast.Name) and _t.id not in imported_module_aliases:
                            imported_module_aliases[_t.id] = _rm
                            _alias_changed = True
            if isinstance(_aval, ast.Name):
                if _aval.id in operator_aliases:
                    for _t in _atgts:
                        if isinstance(_t, ast.Name) and _t.id not in operator_aliases:
                            operator_aliases.add(_t.id)
                            _alias_changed = True
                if _aval.id in logging_aliases:
                    for _t in _atgts:
                        if isinstance(_t, ast.Name) and _t.id not in logging_aliases:
                            logging_aliases.add(_t.id)
                            _alias_changed = True
                if _aval.id in enum_mod_aliases:
                    for _t in _atgts:
                        if isinstance(_t, ast.Name) and _t.id not in enum_mod_aliases:
                            enum_mod_aliases.add(_t.id)
                            _alias_changed = True

    ia_str_env = _collect_single_assign_str_env(tree, all_nodes=all_nodes)

    def _is_importlib_chain(expr: ast.AST) -> bool:
        if isinstance(expr, ast.Name) and expr.id in importlib_aliases:
            return True
        if isinstance(expr, ast.Attribute) and expr.attr in (
            "util",
            "machinery",
            "metadata",
            "resources",
            "abc",
            "_bootstrap",
            "_bootstrap_external",
        ):
            return _is_importlib_chain(expr.value)
        return False

    def _is_importlib_loader_chain(expr: ast.AST) -> bool:
        if isinstance(expr, ast.Name) and expr.id in importlib_loader_aliases:
            return True
        return (
            isinstance(expr, ast.Attribute)
            and expr.attr
            in (
                "util",
                "machinery",
                "metadata",
                "resources",
                "abc",
                "_bootstrap",
                "_bootstrap_external",
            )
            and (_is_importlib_chain(expr.value) or _is_importlib_loader_chain(expr.value))
        )

    parent_map: dict[int, ast.AST] = {}
    for _p in all_nodes:
        for _ch in ast.iter_child_nodes(_p):
            parent_map[id(_ch)] = _p
    safe_kw_by_scope, dict_shadowed = _collect_safe_kw_dict_vars_by_scope(
        tree, parent_map, all_nodes=all_nodes
    )

    def _extract_safe_str_tuple(expr: ast.AST) -> tuple[str, ...] | None:
        if not isinstance(expr, (ast.Tuple, ast.List, ast.Set)):
            return None
        out: list[str] = []
        for elt in expr.elts:
            s_val = _fold_str_constant(elt)
            if (
                s_val is None
                or not s_val
                or "__" in s_val
                or "." in s_val
                or s_val in _ATTRGETTER_DANGEROUS_PARTS
            ):
                return None
            out.append(s_val)
        return tuple(out) if out else None

    safe_str_tuple_candidates: dict[str, list[tuple[str, ...] | None]] = {}
    for _n in all_nodes:
        if isinstance(_n, ast.Assign):
            val_safe = _extract_safe_str_tuple(_n.value)
            for _t in _n.targets:
                if isinstance(_t, ast.Name):
                    safe_str_tuple_candidates.setdefault(_t.id, []).append(val_safe)
        elif isinstance(_n, ast.AnnAssign) and isinstance(_n.target, ast.Name):
            val_safe = _extract_safe_str_tuple(_n.value) if _n.value is not None else None
            safe_str_tuple_candidates.setdefault(_n.target.id, []).append(val_safe)
    safe_str_tuple_vars: dict[str, tuple[str, ...]] = {
        k: vals[0]
        for k, vals in safe_str_tuple_candidates.items()
        if len(vals) == 1
        and vals[0] is not None
        and k not in other_bound_names
        and k not in param_names
    }

    def _is_var_mutated_in_body(var_name: str, body: Sequence[ast.stmt]) -> bool:
        for stmt in body:
            for sub in ast.walk(stmt):
                if (
                    isinstance(sub, ast.Name)
                    and sub.id == var_name
                    and isinstance(sub.ctx, (ast.Store, ast.Del))
                ):
                    return True
        return False

    def _is_safe_self_loop_getattr(call_node: ast.Call) -> bool:
        if (
            len(call_node.args) < 2
            or any(isinstance(a, ast.Starred) for a in call_node.args)
            or call_node.keywords
        ):
            return False
        if not (isinstance(call_node.args[0], ast.Name) and call_node.args[0].id == "self"):
            return False
        attr_arg = call_node.args[1]
        if not isinstance(attr_arg, ast.Name):
            return False
        attr_var = attr_arg.id
        cur: ast.AST | None = call_node
        while cur is not None:
            if (
                isinstance(cur, ast.For)
                and isinstance(cur.target, ast.Name)
                and cur.target.id == attr_var
            ):
                iter_safe = _extract_safe_str_tuple(cur.iter) is not None or (
                    isinstance(cur.iter, ast.Name) and cur.iter.id in safe_str_tuple_vars
                )
                return bool(iter_safe and not _is_var_mutated_in_body(attr_var, cur.body))
            cur = parent_map.get(id(cur))
        return False

    def _is_dangerous_getattr_call(call_node: ast.Call) -> bool:
        if (
            not call_node.args
            or len(call_node.args) < 2
            or any(isinstance(a, ast.Starred) for a in call_node.args)
            or bool(call_node.keywords)
        ):
            return True
        if any(
            isinstance(a, ast.Name) and a.id in (builtins_aliases | _REFLECTION_ROOTS)
            for a in ast.walk(call_node.args[0])
        ):
            return True
        folded = _fold_str_constant(call_node.args[1], ia_str_env)
        if (
            isinstance(call_node.args[0], ast.Name)
            and call_node.args[0].id in enum_mod_aliases
            and (folded is None or folded not in _ALLOWED_ENUM_MEMBERS)
        ):
            return True
        if folded is not None:
            rm_ga = _root_imported_module(call_node.args[0])
            is_priv_stdlib = (
                rm_ga is not None
                and rm_ga.split(".")[0] in sys.stdlib_module_names
                and folded.startswith("_")
            )
            return folded in _DANGEROUS_GETATTR_TARGETS or "__" in folded or is_priv_stdlib
        return not _is_safe_self_loop_getattr(call_node)

    def _is_frozen_dataclass_decorator(dec: ast.AST) -> bool:
        if not isinstance(dec, ast.Call):
            return False
        fn = dec.func
        is_dc = (
            isinstance(fn, ast.Name)
            and fn.id in dataclass_aliases
            and fn.id not in assigned_exprs
            and fn.id not in other_bound_names
            and fn.id not in param_names
        ) or (
            isinstance(fn, ast.Attribute)
            and fn.attr == "dataclass"
            and isinstance(fn.value, ast.Name)
            and fn.value.id in dataclasses_mod_aliases
            and fn.value.id not in assigned_exprs
            and fn.value.id not in other_bound_names
            and fn.value.id not in param_names
        )
        if not is_dc:
            return False
        return any(
            kw.arg == "frozen" and isinstance(kw.value, ast.Constant) and kw.value.value is True
            for kw in dec.keywords
        )

    def _is_name_rebound_or_deleted(fn_node: ast.FunctionDef, target_name: str) -> bool:
        for stmt in fn_node.body:
            for sub in ast.walk(stmt):
                if (
                    isinstance(sub, ast.Name)
                    and sub.id == target_name
                    and isinstance(sub.ctx, (ast.Store, ast.Del))
                ):
                    return True
                if (
                    isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
                    and sub.name == target_name
                ):
                    return True
                if isinstance(sub, ast.ExceptHandler) and sub.name == target_name:
                    return True
                if isinstance(sub, (ast.MatchAs, ast.MatchStar)) and sub.name == target_name:
                    return True
                if isinstance(sub, ast.MatchMapping) and sub.rest == target_name:
                    return True
                if isinstance(sub, ast.arg) and sub.arg == target_name:
                    return True
                if isinstance(sub, ast.Import) and any(
                    (al.asname or al.name.split(".")[0]) == target_name for al in sub.names
                ):
                    return True
                if isinstance(sub, ast.ImportFrom) and any(
                    (al.asname or al.name) == target_name for al in sub.names
                ):
                    return True
        return False

    def _is_safe_frozen_dataclass_post_init_setattr(attr_node: ast.Attribute) -> bool:
        if (
            attr_node.attr != "__setattr__"
            or not (isinstance(attr_node.value, ast.Name) and attr_node.value.id == "object")
            or "object" in shadowed_names
        ):
            return False
        call_node = parent_map.get(id(attr_node))
        if (
            not isinstance(call_node, ast.Call)
            or call_node.func is not attr_node
            or len(call_node.args) != 3
            or any(isinstance(a, ast.Starred) for a in call_node.args)
            or bool(call_node.keywords)
            or not (isinstance(call_node.args[0], ast.Name) and call_node.args[0].id == "self")
        ):
            return False
        field_arg = call_node.args[1]
        folded_field = _fold_str_constant(field_arg)
        if folded_field is not None:
            field_ok = (
                bool(folded_field)
                and "__" not in folded_field
                and "." not in folded_field
                and folded_field not in _ATTRGETTER_DANGEROUS_PARTS
            )
        elif isinstance(field_arg, ast.Name):
            field_ok = False
            cur_loop: ast.AST | None = call_node
            while cur_loop is not None:
                if (
                    isinstance(cur_loop, ast.For)
                    and isinstance(cur_loop.target, ast.Name)
                    and cur_loop.target.id == field_arg.id
                ):
                    iter_safe = _extract_safe_str_tuple(cur_loop.iter) is not None or (
                        isinstance(cur_loop.iter, ast.Name)
                        and cur_loop.iter.id in safe_str_tuple_vars
                    )
                    field_ok = bool(
                        iter_safe and not _is_var_mutated_in_body(field_arg.id, cur_loop.body)
                    )
                    break
                cur_loop = parent_map.get(id(cur_loop))
        else:
            field_ok = False
        if not field_ok:
            return False
        enclosing_fn: ast.FunctionDef | None = None
        cur_p: ast.AST | None = parent_map.get(id(call_node))
        while cur_p is not None:
            if isinstance(cur_p, (ast.AsyncFunctionDef, ast.Lambda)):
                return False
            if isinstance(cur_p, ast.FunctionDef):
                enclosing_fn = cur_p
                break
            cur_p = parent_map.get(id(cur_p))
        if enclosing_fn is None or enclosing_fn.name != "__post_init__":
            return False
        if enclosing_fn.decorator_list:
            return False
        pos_params = list(enclosing_fn.args.posonlyargs) + list(enclosing_fn.args.args)
        if (
            len(pos_params) != 1
            or pos_params[0].arg != "self"
            or enclosing_fn.args.kwonlyargs
            or enclosing_fn.args.vararg is not None
            or enclosing_fn.args.kwarg is not None
            or enclosing_fn.args.defaults
        ):
            return False
        if _is_name_rebound_or_deleted(enclosing_fn, "self"):
            return False
        enclosing_cls = parent_map.get(id(enclosing_fn))
        if not isinstance(enclosing_cls, ast.ClassDef):
            return False
        if (
            len(enclosing_cls.decorator_list) != 1
            or not _is_frozen_dataclass_decorator(enclosing_cls.decorator_list[0])
            or enclosing_cls.bases
            or enclosing_cls.keywords
        ):
            return False
        if any(
            isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef))
            and stmt.name in ("__new__", "__init__")
            for stmt in enclosing_cls.body
        ):
            return False
        declared_fields = {
            stmt.target.id
            for stmt in enclosing_cls.body
            if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name)
        }
        if folded_field is not None:
            return folded_field in declared_fields
        if isinstance(field_arg, ast.Name):
            cur_loop = call_node
            while cur_loop is not None:
                if (
                    isinstance(cur_loop, ast.For)
                    and isinstance(cur_loop.target, ast.Name)
                    and cur_loop.target.id == field_arg.id
                ):
                    iter_fields = _extract_safe_str_tuple(cur_loop.iter)
                    if iter_fields is None and isinstance(cur_loop.iter, ast.Name):
                        iter_fields = safe_str_tuple_vars.get(cur_loop.iter.id)
                    return bool(iter_fields and set(iter_fields).issubset(declared_fields))
                cur_loop = parent_map.get(id(cur_loop))
        return False

    # Check sys aliases and `from sys import modules`
    sys_aliases: set[str] = set()
    sys_modules_aliases: set[str] = set()
    for _n in all_nodes:
        if isinstance(_n, ast.Import):
            for _al in _n.names:
                if _al.name == "sys":
                    sys_aliases.add(_al.asname or _al.name)
        elif isinstance(_n, ast.ImportFrom) and _n.module == "sys":
            for _al in _n.names:
                if _al.name == "modules":
                    sys_modules_aliases.add(_al.asname or _al.name)

    # Preserve read-only module-name iteration over direct unshadowed `sys.modules` / `modules`
    # while blocking indirect bridges (e.g. `dataclasses.sys.modules`, `s.modules`),
    # subscripting, `.get`/`.values`/`.items`, mutations, and bare assignment/return.
    _readonly_iter_wrappers: frozenset[str] = frozenset(
        {"tuple", "list", "set", "frozenset", "sorted", "iter", "len"}
    )

    def _is_direct_sys_modules_ref(expr: ast.AST) -> bool:
        return (
            isinstance(expr, ast.Attribute)
            and isinstance(expr.value, ast.Name)
            and expr.value.id in sys_aliases
            and expr.value.id not in non_import_sys_bindings
            and expr.attr == "modules"
        ) or (
            isinstance(expr, ast.Name)
            and expr.id in sys_modules_aliases
            and expr.id not in assigned_exprs
            and expr.id not in other_bound_names
            and expr.id not in param_names
        )

    benign_sys_modules_nodes: set[int] = set()
    for _n in all_nodes:
        if (
            isinstance(_n, ast.Call)
            and isinstance(_n.func, ast.Attribute)
            and _n.func.attr == "keys"
            and not _n.args
            and not _n.keywords
        ):
            recv = _n.func.value
            if _is_direct_sys_modules_ref(recv):
                parent = parent_map.get(id(_n))
                is_direct_iter = (
                    isinstance(parent, (ast.For, ast.AsyncFor, ast.comprehension))
                    and parent.iter is _n
                )
                is_direct_consumer = (
                    isinstance(parent, ast.Call)
                    and isinstance(parent.func, ast.Name)
                    and parent.func.id in _KEYS_ALLOWED_CONSUMERS
                    and parent.func.id not in shadowed_names
                    and len(parent.args) == 1
                    and parent.args[0] is _n
                    and not parent.keywords
                )
                if is_direct_iter or is_direct_consumer:
                    benign_sys_modules_nodes.add(id(recv))
        elif isinstance(
            _n, (ast.For, ast.AsyncFor, ast.comprehension)
        ) and _is_direct_sys_modules_ref(_n.iter):
            benign_sys_modules_nodes.add(id(_n.iter))
        elif (
            isinstance(_n, ast.Call)
            and isinstance(_n.func, ast.Name)
            and _n.func.id in _readonly_iter_wrappers
            and _n.func.id not in shadowed_names
            and len(_n.args) == 1
            and not _n.keywords
            and _is_direct_sys_modules_ref(_n.args[0])
        ):
            benign_sys_modules_nodes.add(id(_n.args[0]))

    _forbidden_exec_receivers = (
        builtins_aliases | _REFLECTION_ROOTS | exec_aliases | sensitive_module_bindings
    )

    def _is_z3_solver_ctor_call(expr: ast.AST) -> bool:
        if (
            not z3_imported
            or has_local_model_method
            or bool(local_class_names & _Z3_SOLVER_CTORS)
            or not isinstance(expr, ast.Call)
        ):
            return False
        fn = expr.func
        if isinstance(fn, ast.Name) and fn.id in z3_ctor_imported:
            return (
                fn.id not in _forbidden_exec_receivers
                and fn.id not in local_class_names
                and fn.id not in other_bound_names
                and fn.id not in param_names
                and fn.id not in assigned_exprs
            )
        return (
            isinstance(fn, ast.Attribute)
            and isinstance(fn.value, ast.Name)
            and fn.value.id in z3_aliases
            and fn.value.id not in z3_non_import_bindings
            and fn.value.id not in _forbidden_exec_receivers
            and fn.attr in _Z3_SOLVER_CTORS
        )

    def _is_verified_z3_solver_var(name: str) -> bool:
        if (
            name != "solver"
            or name in _forbidden_exec_receivers
            or name in other_bound_names
            or name in param_names
            or name in non_re_imported_names
            or name in re_imported_names
        ):
            return False
        rhs_list = assigned_exprs.get("solver")
        return bool(rhs_list) and all(_is_z3_solver_ctor_call(rhs) for rhs in rhs_list)

    def _is_allowlisted_eval_receiver(expr: ast.AST) -> bool:
        if not z3_imported or has_local_model_method or bool(local_class_names & _Z3_SOLVER_CTORS):
            return False
        if isinstance(expr, ast.Name):
            if (
                expr.id != "model"
                or expr.id in _forbidden_exec_receivers
                or expr.id in other_bound_names
                or expr.id in param_names
                or expr.id in non_re_imported_names
                or expr.id in re_imported_names
            ):
                return False
            rhs_list = assigned_exprs.get("model")
            if not rhs_list:
                return False
            return all(
                isinstance(rhs, ast.Call)
                and isinstance(rhs.func, ast.Attribute)
                and isinstance(rhs.func.value, ast.Name)
                and rhs.func.attr == "model"
                and not rhs.args
                and not rhs.keywords
                and _is_verified_z3_solver_var(rhs.func.value.id)
                for rhs in rhs_list
            )
        if (
            isinstance(expr, ast.Call)
            and isinstance(expr.func, ast.Attribute)
            and isinstance(expr.func.value, ast.Name)
            and expr.func.attr == "model"
            and not expr.args
            and not expr.keywords
        ):
            return _is_verified_z3_solver_var(expr.func.value.id)
        return False

    def _is_allowlisted_compile_receiver(expr: ast.AST) -> bool:
        if not isinstance(expr, ast.Name) or expr.id in _forbidden_exec_receivers:
            return False
        if expr.id in re_imported_names:
            return (
                expr.id not in assigned_exprs
                and expr.id not in other_bound_names
                and expr.id not in param_names
                and expr.id not in non_re_imported_names
            )
        if expr.id == "llguidance":
            return (
                llguidance_imported
                and expr.id in llguidance_aliases
                and "llguidance" not in param_names
                and "llguidance" not in assigned_exprs
                and "llguidance" not in other_bound_names
                and "llguidance" not in llg_other_imported_names
            )
        return False

    def _is_verified_dataclass_decorator(dec: ast.AST) -> bool:
        target = dec.func if isinstance(dec, ast.Call) else dec
        if (
            isinstance(target, ast.Name)
            and target.id in dataclass_aliases
            and target.id not in non_import_dataclass_bindings
        ):
            return True
        return (
            isinstance(target, ast.Attribute)
            and target.attr == "dataclass"
            and isinstance(target.value, ast.Name)
            and target.value.id in dataclasses_mod_aliases
            and target.value.id not in non_import_dataclass_bindings
        )

    def _is_verified_pytest_monkeypatch_setattr_attr(attr_node: ast.Attribute) -> bool:
        if (
            attr_node.attr != "setattr"
            or not (isinstance(attr_node.value, ast.Name) and attr_node.value.id == "monkeypatch")
            or not pytest_imported
        ):
            return False
        fn_path = Path(filename)
        if (
            "tests" not in fn_path.parts
            or not fn_path.name.startswith("test_")
            or fn_path.suffix != ".py"
        ):
            return False
        parent = parent_map.get(id(attr_node))
        if not (isinstance(parent, ast.Call) and parent.func is attr_node):
            return False
        # Inspect ONLY the immediate enclosing scope (never walk past a nested def/lambda/class).
        cur: ast.AST | None = parent_map.get(id(parent))
        while cur is not None:
            if isinstance(cur, (ast.Lambda, ast.ClassDef)):
                return False
            if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef)):
                break
            cur = parent_map.get(id(cur))
        if cur is None or not cur.name.startswith("test_"):
            return False
        if cur.name in loaded_names or cur.name in loaded_attrs:
            return False
        pos_args = list(cur.args.posonlyargs) + list(cur.args.args)
        required_pos_count = len(pos_args) - len(cur.args.defaults)
        mp_arg: ast.arg | None = None
        for idx, a in enumerate(pos_args):
            if a.arg == "monkeypatch":
                if idx >= required_pos_count:
                    return False
                mp_arg = a
                break
        if mp_arg is None or _is_name_rebound_or_deleted(cur, "monkeypatch"):
            return False
        ann = mp_arg.annotation
        if (
            isinstance(ann, ast.Attribute)
            and isinstance(ann.value, ast.Name)
            and ann.value.id in pytest_aliases
            and ann.value.id not in non_import_pytest_bindings
            and ann.attr == "MonkeyPatch"
        ):
            return True
        return (
            isinstance(ann, ast.Name)
            and ann.id in pytest_monkeypatch_aliases
            and ann.id not in non_import_pytest_bindings
        )

    def _is_safe_dataclass_system_attr(attr_node: ast.Attribute) -> bool:
        if str_shadowed or attr_node.attr != "system":
            return False
        if not (
            isinstance(attr_node.value, ast.Name)
            and attr_node.value.id == "self"
            and "self" not in (os_aliases | set(imported_module_aliases))
        ):
            return False
        parent = parent_map.get(id(attr_node))
        if not (
            isinstance(parent, ast.FormattedValue)
            and parent.value is attr_node
            and parent.format_spec is None
            and parent.conversion == -1
        ):
            return False
        # Require immediate enclosing scope to be a method on a verified @dataclass(system: str).
        cur: ast.AST | None = parent_map.get(id(parent))
        while cur is not None:
            if isinstance(cur, (ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
                return False
            if isinstance(cur, ast.FunctionDef):
                break
            cur = parent_map.get(id(cur))
        if cur is None or cur.decorator_list:
            return False
        pos_params = list(cur.args.posonlyargs) + list(cur.args.args)
        if not pos_params or pos_params[0].arg != "self":
            return False
        if _is_name_rebound_or_deleted(cur, "self"):
            return False
        enclosing_cls = parent_map.get(id(cur))
        if not isinstance(enclosing_cls, ast.ClassDef):
            return False
        if (
            len(enclosing_cls.decorator_list) != 1
            or not _is_frozen_dataclass_decorator(enclosing_cls.decorator_list[0])
            or enclosing_cls.bases
            or enclosing_cls.keywords
        ):
            return False
        return any(
            isinstance(stmt, ast.AnnAssign)
            and isinstance(stmt.target, ast.Name)
            and stmt.target.id == "system"
            and isinstance(stmt.annotation, ast.Name)
            and stmt.annotation.id == "str"
            for stmt in enclosing_cls.body
        )

    def _is_verified_live_audit_urlopen_attr(attr_node: ast.Attribute) -> bool:
        if (
            attr_node.attr != "urlopen"
            or Path(filename).name != "live_external_audit.py"
            or "urllib.request" not in explicit_dotted_imports
        ):
            return False
        if not (
            isinstance(attr_node.value, ast.Attribute)
            and attr_node.value.attr == "request"
            and isinstance(attr_node.value.value, ast.Name)
            and attr_node.value.value.id == "urllib"
            and "urllib" not in non_import_urllib_bindings
        ):
            return False
        parent = parent_map.get(id(attr_node))
        return isinstance(parent, ast.Call) and parent.func is attr_node

    for node in all_nodes:
        if isinstance(node, ast.Name) and (
            (node.id in sys_modules_aliases and id(node) not in benign_sys_modules_nodes)
            or node.id in ("eval", "exec", "compile", "__import__")
            or node.id in exec_func_aliases
            or node.id in _FORBIDDEN_REFLECTION_NAMES
            or node.id in (setattr_aliases | delattr_aliases)
        ):
            has_exec_capability = True
            exec_lines.append(node.lineno)
        elif (
            isinstance(node, ast.Name)
            and node.id in sensitive_module_bindings
            and isinstance(node.ctx, ast.Load)
        ):
            parent = parent_map.get(id(node))
            if not (isinstance(parent, ast.Attribute) and parent.value is node):
                has_exec_capability = True
                exec_lines.append(node.lineno)
        elif (
            isinstance(node, ast.Name)
            and node.id in imported_stdlib_mod_vars
            and isinstance(node.ctx, ast.Load)
        ):
            parent = parent_map.get(id(node))
            is_attr_base = isinstance(parent, ast.Attribute) and parent.value is node
            is_verified_mp = (
                isinstance(parent, ast.Call)
                and bool(parent.args)
                and parent.args[0] is node
                and isinstance(parent.func, ast.Attribute)
                and _is_verified_pytest_monkeypatch_setattr_attr(parent.func)
            )
            if not (is_attr_base or is_verified_mp):
                has_exec_capability = True
                exec_lines.append(node.lineno)
        elif isinstance(node, ast.Name) and node.id in (
            getattr_aliases | attrgetter_aliases | itemgetter_aliases | methodcaller_aliases
        ):
            parent = parent_map.get(id(node))
            if not (isinstance(parent, ast.Call) and parent.func is node):
                has_exec_capability = True
                exec_lines.append(node.lineno)
        elif isinstance(node, ast.Attribute):
            parent = parent_map.get(id(node))
            rm_attr = _root_imported_module(node.value)
            is_safe_dotted_submod = (
                isinstance(node.value, ast.Name)
                and rm_attr is not None
                and (
                    (
                        rm_attr == "os"
                        and node.attr == "path"
                        and isinstance(parent, ast.Attribute)
                        and parent.value is node
                    )
                    or (
                        rm_attr.split(".")[0] == "urllib"
                        and node.attr == "parse"
                        and "urllib.parse" in explicit_dotted_imports
                        and isinstance(parent, ast.Attribute)
                        and parent.value is node
                    )
                    or (
                        rm_attr.split(".")[0] == "collections"
                        and node.attr == "abc"
                        and "collections.abc" in explicit_dotted_imports
                        and isinstance(parent, ast.Attribute)
                        and parent.value is node
                    )
                )
            )
            is_mod_bridge_or_priv = (
                rm_attr is not None
                and (
                    node.attr in _MODULE_REEXPORT_BRIDGE_ATTRS
                    or (
                        rm_attr.split(".")[0] in sys.stdlib_module_names
                        and node.attr.startswith("_")
                    )
                )
                and not _is_safe_kw_module_bridge_exemption(rm_attr, node.attr)
                and not is_safe_dotted_submod
            )
            is_enum_disallowed = (
                isinstance(node.value, ast.Name)
                and node.value.id in enum_mod_aliases
                and node.attr not in _ALLOWED_ENUM_MEMBERS
            )
            is_mod_dangerous_chain = (
                rm_attr is not None
                and node.attr in _DANGEROUS_MODULE_CHAIN_ATTRS
                and not (node.attr == "compile" and _is_allowlisted_compile_receiver(node.value))
            )
            is_uncond_dangerous_attr = (
                node.attr in _UNCONDITIONAL_DANGEROUS_ATTRS
                and not _is_verified_pytest_monkeypatch_setattr_attr(node)
                and not _is_verified_live_audit_urlopen_attr(node)
            )
            is_os_exec_attr = (
                node.attr in (_OS_EXEC_FUNCS - {"system"})
                or node.attr == "os"
                or (node.attr == "system" and not _is_safe_dataclass_system_attr(node))
            )
            if (
                is_uncond_dangerous_attr
                or is_mod_bridge_or_priv
                or is_enum_disallowed
                or is_mod_dangerous_chain
                or (
                    node.attr in _DANGEROUS_INTROSPECTION_ATTRS
                    and not _is_safe_frozen_dataclass_post_init_setattr(node)
                )
                or (
                    node.attr == "__init__"
                    and not (
                        isinstance(node.value, ast.Call)
                        and isinstance(node.value.func, ast.Name)
                        and node.value.func.id == "super"
                        and "super" not in shadowed_names
                        and not node.value.args
                        and not node.value.keywords
                    )
                )
                or node.attr == "exec"
                or node.attr
                in (
                    "attrgetter",
                    "itemgetter",
                    "methodcaller",
                    "truediv",
                    "itruediv",
                    "ipow",
                )
                or (
                    node.attr == "pow"
                    and isinstance(node.value, ast.Name)
                    and node.value.id in operator_aliases
                )
                or (
                    node.attr == "config"
                    and isinstance(node.value, ast.Name)
                    and node.value.id in logging_aliases
                )
                or (node.attr == "eval" and not _is_allowlisted_eval_receiver(node.value))
                or (node.attr == "compile" and not _is_allowlisted_compile_receiver(node.value))
                or (
                    isinstance(node.value, ast.Name)
                    and node.value.id in string_aliases
                    and node.attr == "Formatter"
                )
                or (
                    node.attr in ("format", "format_map")
                    and not (isinstance(parent, ast.Call) and parent.func is node)
                    and (
                        (isinstance(node.value, ast.Constant) and isinstance(node.value.value, str))
                        or (isinstance(node.value, ast.Name) and node.value.id == "str")
                    )
                )
                or is_os_exec_attr
                or (
                    (_is_importlib_chain(node.value) and node.attr in _IMPORTLIB_DYNAMIC_FUNCS)
                    or _is_importlib_loader_chain(node.value)
                    or (
                        _is_importlib_chain(node.value)
                        and node.attr in ("util", "machinery", "_bootstrap", "_bootstrap_external")
                    )
                    or (isinstance(node.value, ast.Name) and node.value.id in ctypes_aliases)
                )
            ):
                has_exec_capability = True
                exec_lines.append(node.lineno)
            elif (
                isinstance(node.value, ast.Name)
                and node.value.id in subprocess_aliases
                and node.attr in _SUBPROCESS_CALL_FUNCS
            ):
                parent = parent_map.get(id(node))
                if not (isinstance(parent, ast.Call) and parent.func is node):
                    has_exec_capability = True
                    exec_lines.append(node.lineno)
            elif (
                isinstance(node.value, ast.Name)
                and node.value.id in (builtins_aliases | _REFLECTION_ROOTS)
                and node.attr
                in (
                    "exec",
                    "eval",
                    "compile",
                    "__import__",
                    "globals",
                    "locals",
                    "vars",
                    "breakpoint",
                    "memoryview",
                    "setattr",
                    "delattr",
                )
            ):
                has_exec_capability = True
                exec_lines.append(node.lineno)
            elif (
                isinstance(node.value, ast.Name)
                and node.value.id in (builtins_aliases | _REFLECTION_ROOTS)
                and node.attr == "getattr"
            ) or (
                isinstance(node.value, ast.Name)
                and node.value.id in operator_aliases
                and node.attr in ("attrgetter", "methodcaller")
            ):
                parent = parent_map.get(id(node))
                if not (isinstance(parent, ast.Call) and parent.func is node):
                    has_exec_capability = True
                    exec_lines.append(node.lineno)
            elif node.attr == "modules" and id(node) not in benign_sys_modules_nodes:
                has_exec_capability = True
                exec_lines.append(node.lineno)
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
            is_sys_modules = (
                (
                    isinstance(node.value, ast.Attribute)
                    and isinstance(node.value.value, ast.Name)
                    and node.value.value.id in sys_aliases
                    and node.value.attr == "modules"
                )
                or (
                    isinstance(node.value, ast.Attribute)
                    and isinstance(node.value.value, ast.Attribute)
                    and node.value.value.attr in ("sys", "_sys")
                    and node.value.attr == "modules"
                )
                or (isinstance(node.value, ast.Name) and node.value.id in sys_modules_aliases)
            )
            if is_dunder_dict or is_scope_call or is_sys_modules:
                has_exec_capability = True
                exec_lines.append(node.lineno)
        elif isinstance(node, ast.Call):
            kw_safe_vars = safe_kw_by_scope.get(
                _nearest_enclosing_kw_scope_id(node, parent_map, tree), set()
            )
            if any(
                (kw.arg == "eval_str" and not _is_literal_false(kw.value))
                or (
                    kw.arg is None and _expr_has_eval_str_key(kw.value, kw_safe_vars, dict_shadowed)
                )
                for kw in node.keywords
            ):
                has_exec_capability = True
                exec_lines.append(node.lineno)
            if isinstance(node.func, ast.Attribute):
                if (
                    node.func.attr == "parse"
                    and isinstance(node.func.value, ast.Name)
                    and node.func.value.id in ast_aliases
                ):
                    has_ast_parse = True
                elif node.func.attr == "compile" and _is_allowlisted_compile_receiver(
                    node.func.value
                ):
                    continue  # Benign unshadowed re.compile / regex.compile / llguidance.compile
                elif (
                    node.func.attr in ("format", "format_map")
                    and (
                        not (
                            isinstance(node.func.value, ast.Constant)
                            and isinstance(node.func.value.value, str)
                        )
                        or _FORMAT_TRAVERSAL_RE.search(
                            node.func.value.value.replace("{{", "").replace("}}", "")
                        )
                        is not None
                    )
                ) or (
                    node.func.attr == "__import__"
                    or _is_importlib_loader_chain(node.func.value)
                    or (
                        node.func.attr in _IMPORTLIB_DYNAMIC_FUNCS
                        and _is_importlib_chain(node.func.value)
                    )
                    or (
                        isinstance(node.func.value, ast.Name)
                        and node.func.value.id in ctypes_aliases
                    )
                ):
                    has_exec_capability = True
                    exec_lines.append(node.lineno)
                elif (
                    node.func.attr == "getattr"
                    and isinstance(node.func.value, ast.Name)
                    and node.func.value.id in builtins_aliases
                ):
                    has_exec_capability = True
                    if _is_dangerous_getattr_call(node):
                        exec_lines.append(node.lineno)
                elif (
                    (
                        node.func.attr in ("attrgetter", "methodcaller")
                        and isinstance(node.func.value, ast.Name)
                        and node.func.value.id in operator_aliases
                        and _is_dangerous_attrgetter_call(node.args)
                    )
                    or (
                        node.func.attr in ("format", "format_map")
                        and isinstance(node.func.value, ast.Constant)
                        and isinstance(node.func.value.value, str)
                        and ".__" in node.func.value.value
                    )
                    or (
                        isinstance(node.func.value, ast.Name)
                        and node.func.value.id in sys_modules_aliases
                        and id(node.func.value) not in benign_sys_modules_nodes
                    )
                    or (
                        isinstance(node.func.value, ast.Name)
                        and node.func.value.id in os_aliases
                        and node.func.attr in _OS_EXEC_FUNCS
                    )
                    or (
                        isinstance(node.func.value, ast.Name)
                        and node.func.value.id in (builtins_aliases | _REFLECTION_ROOTS)
                        and node.func.attr in ("exec", "eval", "compile")
                    )
                ):
                    has_exec_capability = True
                    exec_lines.append(node.lineno)
                elif isinstance(node.func.value, ast.Name) and (
                    (
                        node.func.value.id in subprocess_aliases
                        and node.func.attr in _SUBPROCESS_CALL_FUNCS
                    )
                    or node.func.value.id in exec_aliases
                ):
                    has_exec_capability = True
            elif isinstance(node.func, ast.Name):
                if (
                    node.func.id in ("exec", "eval", "compile", "__import__")
                    or node.func.id in exec_func_aliases
                ):
                    exec_lines.append(node.lineno)
                    has_exec_capability = True
                elif (
                    node.func.id in (attrgetter_aliases | methodcaller_aliases)
                    and _is_dangerous_attrgetter_call(node.args)
                ) or node.func.id in ctypes_aliases:
                    has_exec_capability = True
                    exec_lines.append(node.lineno)
                elif node.func.id in getattr_aliases:
                    has_exec_capability = True
                    if _is_dangerous_getattr_call(node):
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

    # Flag in-process exec/eval/reflection/dynamic-import escapes unconditionally.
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
    # GAP-02: require real executable AST dunder guard when ast.parse co-occurs with exec cap.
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
    if sign_only_lines and not _has_numeric_tolerance_check(
        tree, all_nodes=all_nodes, reachable=reachable_nodes
    ):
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


def upgrade_manifest_v2_to_v3(
    v2_manifest: Mapping[str, Any],
    *,
    evidence_mode: EvidenceMode,
    default_seed_mode: SeedMode = SeedMode.INPUT_SEEDED,
) -> dict[str, Any]:
    """Deterministically migrate a Bench-v2 manifest to Bench-v3 preserving JCS integrity."""
    upgraded_cases: list[dict[str, Any]] = []
    for raw_case in v2_manifest.get("cases", []):
        case = dict(raw_case)
        case.setdefault("seed_mode", default_seed_mode.value)
        case.setdefault("expected_error_code", None)
        upgraded_cases.append(case)
    return {
        "schema_version": "3.0.0",
        "backward_compatible_from": "2.0.0",
        "suite_id": v2_manifest["suite_id"],
        "evidence_mode": evidence_mode.value,
        "compliance_notice": COMPLIANCE_NOTICE,
        "min_n_per_fault_class": v2_manifest["min_n_per_fault_class"],
        "cases_jcs_sha256": sha256_jcs(upgraded_cases),
        "cases": upgraded_cases,
    }


def run_full_benchmark_audit(
    cases: Sequence[Mapping[str, Any]],
    unit_pairs: Sequence[tuple[str, str]] = (),
    min_per_category: int = 36,
) -> BenchmarkAuditReport:
    """Run all automated integrity audits over a benchmark dataset."""
    findings: list[AuditFinding] = []
    findings.extend(audit_payload_entropy(cases))
    findings.extend(audit_oracle_leakage(cases))
    findings.extend(audit_numeric_oracle_strength(cases))
    findings.extend(audit_sample_power(cases, min_per_category=min_per_category))
    findings.extend(audit_unit_koq_safety(unit_pairs))
    findings.extend(audit_abstention_collapse_resistance())
    findings.extend(audit_thinking_truncation_goodhart_resistance())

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
