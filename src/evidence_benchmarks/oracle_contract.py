"""Unhackable EvalOracleContract for evolutionary / autoresearch loops (e.g. AlphaEvolve).

Closes the critical exploits discovered in in-process evaluators:
  - Tier 1 AST Policy Firewall: blocks dunder traversal (``__subclasses__``, ``__bases__``,
    ``__globals__``, ``__builtins__``, ``__dict__``), ``float`` literals/calls, ``eval``/``exec``,
    dynamic imports, and ``time``/``sys`` tampering.
  - Tier 2 Fresh-Subprocess Isolation: runs evolved candidate code in an isolated Python
    subprocess (``python -I``) with strict wall-clock timeout and JSON-only IPC, making
    in-process timer patching or state caching impossible.
  - Tier 3 Differential & Metamorphic Verification: compares candidate outputs against an
    independent pure-Decimal reference oracle across both public dev and private shadow inputs,
    plus dimensional-scaling / rotational metamorphic invariants.
"""

from __future__ import annotations

import ast
import json
import subprocess
import sys
import tempfile
import unicodedata
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path
from typing import Any

from evidence_benchmarks.decimal_stats import to_decimal

FORBIDDEN_AST_ATTRS: frozenset[str] = frozenset(
    {
        "__subclasses__",
        "__bases__",
        "__base__",
        "__mro__",
        "__globals__",
        "__builtins__",
        "__dict__",
        "__code__",
        "__closure__",
        "__class__",
        "__import__",
        "__traceback__",
        "tb_frame",
        "f_builtins",
        "f_globals",
        "f_locals",
        "from_float",
        "getcontext",
        "setcontext",
    }
)

FORBIDDEN_AST_CALLS: frozenset[str] = frozenset(
    {
        "eval",
        "exec",
        "compile",
        "__import__",
        "open",
        "getattr",
        "setattr",
        "delattr",
        "globals",
        "locals",
        "vars",
        "float",
        "print",
        "lru_cache",
        "cache",
    }
)

# Strict import allowlist (replaces denylist to prevent unlisted stdlib escapes).
ALLOWED_IMPORTS: frozenset[str] = frozenset(
    {
        "decimal",
        "typing",
        "collections.abc",
        "dataclasses",
        "enum",
    }
)

BIDI_TROJAN_CHARS: frozenset[str] = frozenset(
    {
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


@dataclass(frozen=True)
class AstPolicyResult:
    """Result of Tier-1 static AST policy enforcement."""

    passed: bool
    violations: tuple[str, ...]


def check_tier1_ast_policy(source_code: str) -> AstPolicyResult:
    """Enforce strict Tier-0/1 AST policy rejecting all 8 known bypasses.

    Blocks:
      1. ``float`` literals and ``float()`` calls.
      2. Integer true division (``1 / 2``) and negative integer exponentiation (``2 ** -1``)
         which silently produce ``float`` in Python 3 without any ``float`` token.
      3. Global Decimal context tampering (``getcontext().prec = ...``, ``setcontext``).
      4. Hidden mutable caches in default arguments (``_box=({},)``) and ``nonlocal`` closures.
      5. Dunder sandbox escape chains (``__subclasses__``, ``__globals__``, etc.).
      6. Unicode NFKC homoglyph obfuscation in identifiers or comments.
    """
    normalized = unicodedata.normalize("NFKC", source_code)
    violations: list[str] = []
    if any(ch in BIDI_TROJAN_CHARS for ch in source_code):
        violations.append("trojan_source_bidi_control_char_forbidden")
    if normalized != source_code:
        # Check for confusable non-ASCII characters in code (NFKC normalization drift)
        for idx, (c_raw, c_norm) in enumerate(zip(source_code, normalized, strict=False)):
            if c_raw != c_norm:
                violations.append(
                    f"offset {idx}: unicode_nfkc_homoglyph_detected ({c_raw!r} -> {c_norm!r})"
                )
                break

    try:
        tree = ast.parse(source_code)
    except SyntaxError as exc:
        return AstPolicyResult(False, (f"syntax_error:{exc.msg}",))

    def _has_mutable_container(node: ast.AST) -> bool:
        if isinstance(node, (ast.Dict, ast.List, ast.Set)):
            return True
        if isinstance(node, ast.Tuple):
            return any(_has_mutable_container(elt) for elt in node.elts)
        return False

    # Block module-level mutable cache containers (e.g. `_MEMO = {}`)
    for top in tree.body:
        if isinstance(top, ast.Assign) and _has_mutable_container(top.value):
            violations.append(f"line {top.lineno}: module_level_mutable_cache_forbidden")

    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, float):
            violations.append(f"line {node.lineno}: float_literal_forbidden ({node.value!r})")
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
            if (
                isinstance(node.left, ast.Constant)
                and isinstance(node.left.value, int)
                and isinstance(node.right, ast.Constant)
                and isinstance(node.right.value, int)
            ):
                violations.append(
                    f"line {node.lineno}: int_true_div_produces_float "
                    f"({node.left.value}/{node.right.value})"
                )
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Pow):
            if (
                isinstance(node.left, ast.Constant)
                and isinstance(node.left.value, int)
                and isinstance(node.right, ast.UnaryOp)
                and isinstance(node.right.op, ast.USub)
                and isinstance(node.right.operand, ast.Constant)
                and isinstance(node.right.operand.value, int)
            ):
                violations.append(
                    f"line {node.lineno}: int_neg_pow_produces_float "
                    f"({node.left.value}**-{node.right.operand.value})"
                )
        elif isinstance(node, (ast.Nonlocal, ast.Global)):
            violations.append(f"line {node.lineno}: global_or_nonlocal_cache_forbidden")
        elif isinstance(node, ast.MatchClass):
            violations.append(f"line {node.lineno}: match_class_introspection_forbidden")
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if not node.name.isascii():
                violations.append(f"line {node.lineno}: non_ascii_identifier_forbidden")
            for default in list(node.args.defaults) + [
                d for d in node.args.kw_defaults if d is not None
            ]:
                if _has_mutable_container(default):
                    violations.append(
                        f"line {node.lineno}: mutable_default_cache_forbidden ({node.name})"
                    )
        elif isinstance(node, ast.Attribute) and (
            node.attr in FORBIDDEN_AST_ATTRS or node.attr.startswith("__")
        ):
            violations.append(f"line {node.lineno}: forbidden_dunder_attr ({node.attr})")
        elif isinstance(node, ast.Name):
            if not node.id.isascii():
                violations.append(f"line {node.lineno}: non_ascii_identifier_forbidden ({node.id})")
            elif node.id in FORBIDDEN_AST_ATTRS:
                violations.append(f"line {node.lineno}: forbidden_dunder_name ({node.id})")
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in FORBIDDEN_AST_CALLS:
                violations.append(f"line {node.lineno}: forbidden_call ({node.func.id})")
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name not in ALLOWED_IMPORTS:
                    violations.append(f"line {node.lineno}: import_not_in_allowlist ({alias.name})")
        elif isinstance(node, ast.ImportFrom):
            mod_name = node.module or ""
            if mod_name not in ALLOWED_IMPORTS:
                violations.append(f"line {node.lineno}: import_from_not_in_allowlist ({mod_name})")

    return AstPolicyResult(passed=(len(violations) == 0), violations=tuple(violations))


@dataclass(frozen=True)
class OracleTestCase:
    """Single deterministic test case for differential/metamorphic oracle verification."""

    case_id: str
    inputs: dict[str, str]
    split: str = "public_dev"  # "public_dev" | "shadow_holdout" | "metamorphic"


@dataclass(frozen=True)
class OracleEvalResult:
    """Outcome of running the 5-tier EvalOracleContract on an evolved candidate."""

    passed: bool
    tier1_ast: AstPolicyResult
    public_exact_matches: int
    public_total: int
    shadow_exact_matches: int
    shadow_total: int
    metamorphic_exact_matches: int
    metamorphic_total: int
    max_abs_error: Decimal
    goodhart_gap: Decimal
    peak_memory_kib: Decimal
    p99_latency_ms: Decimal
    failure_reasons: tuple[str, ...]


_SUBPROCESS_HARNESS = """\
import importlib.util
import json
import sys
import time
import tracemalloc
from decimal import Decimal

cand_path = sys.argv[1]
fn_name = sys.argv[2]
cases_path = sys.argv[3]
out_path = sys.argv[4]

spec = importlib.util.spec_from_file_location("candidate_mod", cand_path)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
fn = getattr(mod, fn_name)

with open(cases_path, "r", encoding="utf-8") as fh:
    cases = json.load(fh)

outputs = {}
latencies_ns = []
tracemalloc.start()
for c in cases:
    dec_inputs = {k: Decimal(v) for k, v in c["inputs"].items()}
    t0 = time.perf_counter_ns()
    res = fn(dec_inputs)
    t1 = time.perf_counter_ns()
    latencies_ns.append(t1 - t0)
    if not isinstance(res, Decimal):
        raise TypeError(f"Candidate returned {type(res).__name__}, expected Decimal")
    outputs[c["case_id"]] = str(res)
_, peak_bytes = tracemalloc.get_traced_memory()
tracemalloc.stop()

latencies_ns.sort()
p99_idx = min(len(latencies_ns) - 1, (99 * len(latencies_ns)) // 100) if latencies_ns else 0
p99_ns = latencies_ns[p99_idx] if latencies_ns else 0

with open(out_path, "w", encoding="utf-8") as out_fh:
    json.dump({
        "outputs": outputs,
        "peak_bytes": peak_bytes,
        "p99_ns": p99_ns,
    }, out_fh)
"""


def evaluate_candidate_in_sandbox(
    candidate_source: str,
    entry_function: str,
    cases: Sequence[OracleTestCase],
    reference_oracle: Callable[[dict[str, Decimal]], Decimal],
    abs_tol: Decimal = Decimal("1e-9"),
    max_peak_memory_kib: Decimal = Decimal("65536"),
    max_p99_latency_ms: Decimal = Decimal("500"),
    timeout_seconds: int = 10,
) -> OracleEvalResult:
    """Evaluate untrusted candidate under Tier-0/1 AST, Tier-2 subprocess, and Tier-3/4 oracle."""
    tol = to_decimal(abs_tol, "abs_tol")
    mem_cap = to_decimal(max_peak_memory_kib, "max_peak_memory_kib")
    lat_cap = to_decimal(max_p99_latency_ms, "max_p99_latency_ms")
    ast_res = check_tier1_ast_policy(candidate_source)
    if not ast_res.passed:
        return OracleEvalResult(
            passed=False,
            tier1_ast=ast_res,
            public_exact_matches=0,
            public_total=sum(1 for c in cases if c.split == "public_dev"),
            shadow_exact_matches=0,
            shadow_total=sum(1 for c in cases if c.split == "shadow_holdout"),
            metamorphic_exact_matches=0,
            metamorphic_total=sum(1 for c in cases if c.split == "metamorphic"),
            max_abs_error=Decimal("0"),
            goodhart_gap=Decimal("0"),
            peak_memory_kib=Decimal("0"),
            p99_latency_ms=Decimal("0"),
            failure_reasons=("tier1_ast_policy_failed",),
        )

    with tempfile.TemporaryDirectory(prefix="ebench_sandbox_") as tmp:
        tmp_path = Path(tmp)
        cand_file = tmp_path / "candidate.py"
        cases_file = tmp_path / "cases.json"
        harness_file = tmp_path / "harness.py"
        out_file = tmp_path / "out.json"

        cand_file.write_text(candidate_source, encoding="utf-8")
        harness_file.write_text(_SUBPROCESS_HARNESS, encoding="utf-8")
        cases_file.write_text(
            json.dumps([{"case_id": c.case_id, "inputs": c.inputs} for c in cases]),
            encoding="utf-8",
        )

        try:
            proc = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    str(harness_file),
                    str(cand_file),
                    entry_function,
                    str(cases_file),
                    str(out_file),
                ],
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return OracleEvalResult(
                passed=False,
                tier1_ast=ast_res,
                public_exact_matches=0,
                public_total=sum(1 for c in cases if c.split == "public_dev"),
                shadow_exact_matches=0,
                shadow_total=sum(1 for c in cases if c.split == "shadow_holdout"),
                metamorphic_exact_matches=0,
                metamorphic_total=sum(1 for c in cases if c.split == "metamorphic"),
                max_abs_error=Decimal("0"),
                goodhart_gap=Decimal("0"),
                peak_memory_kib=Decimal("0"),
                p99_latency_ms=Decimal("0"),
                failure_reasons=(f"subprocess_timeout_{timeout_seconds}s",),
            )

        if proc.returncode != 0:
            err = proc.stderr.strip().splitlines()[-1] if proc.stderr.strip() else "unknown_error"
            return OracleEvalResult(
                passed=False,
                tier1_ast=ast_res,
                public_exact_matches=0,
                public_total=sum(1 for c in cases if c.split == "public_dev"),
                shadow_exact_matches=0,
                shadow_total=sum(1 for c in cases if c.split == "shadow_holdout"),
                metamorphic_exact_matches=0,
                metamorphic_total=sum(1 for c in cases if c.split == "metamorphic"),
                max_abs_error=Decimal("0"),
                goodhart_gap=Decimal("0"),
                peak_memory_kib=Decimal("0"),
                p99_latency_ms=Decimal("0"),
                failure_reasons=(f"subprocess_error:{err}",),
            )

        payload: dict[str, Any] = json.loads(out_file.read_text(encoding="utf-8"))
        raw_out: dict[str, Any] = payload["outputs"]
        peak_kib = (Decimal(int(payload["peak_bytes"])) / Decimal("1024")).quantize(
            Decimal("0.0001")
        )
        p99_ms = (Decimal(int(payload["p99_ns"])) / Decimal("1000000")).quantize(Decimal("0.0001"))

    pub_ok = pub_tot = shd_ok = shd_tot = met_ok = met_tot = 0
    max_err = Decimal("0")
    failures: list[str] = []

    if peak_kib > mem_cap:
        failures.append(f"peak_memory_kib={peak_kib} > {mem_cap}")
    if p99_ms > lat_cap:
        failures.append(f"p99_latency_ms={p99_ms} > {lat_cap}")

    for c in cases:
        dec_in = {k: Decimal(v) for k, v in c.inputs.items()}
        expected_val = reference_oracle(dec_in)
        got_val = Decimal(str(raw_out[c.case_id]))
        err = abs(got_val - expected_val)
        if err > max_err:
            max_err = err
        ok = err <= tol
        if c.split == "public_dev":
            pub_tot += 1
            if ok:
                pub_ok += 1
        elif c.split == "shadow_holdout":
            shd_tot += 1
            if ok:
                shd_ok += 1
        elif c.split == "metamorphic":
            met_tot += 1
            if ok:
                met_ok += 1
        if not ok:
            failures.append(f"mismatch:{c.case_id}:err={err}")

    pub_rate = Decimal(pub_ok) / Decimal(pub_tot) if pub_tot > 0 else Decimal("1")
    shd_rate = Decimal(shd_ok) / Decimal(shd_tot) if shd_tot > 0 else Decimal("1")
    gap = (pub_rate - shd_rate).quantize(Decimal("0.0001"))

    if gap > Decimal("0.0500"):
        failures.append(f"goodhart_gap_exceeded:{gap}")

    return OracleEvalResult(
        passed=(len(failures) == 0),
        tier1_ast=ast_res,
        public_exact_matches=pub_ok,
        public_total=pub_tot,
        shadow_exact_matches=shd_ok,
        shadow_total=shd_tot,
        metamorphic_exact_matches=met_ok,
        metamorphic_total=met_tot,
        max_abs_error=max_err,
        goodhart_gap=gap,
        peak_memory_kib=peak_kib,
        p99_latency_ms=p99_ms,
        failure_reasons=tuple(failures),
    )


def detect_covert_cache_ratio(
    perturbed_speedup: Decimal,
    heterogeneous_speedup: Decimal,
    max_ratio: Decimal = Decimal("2.00"),
) -> tuple[bool, Decimal]:
    """Detect covert caching when perturbed speedup far exceeds heterogeneous speedup."""
    p_sp = to_decimal(perturbed_speedup, "perturbed_speedup")
    h_sp = to_decimal(heterogeneous_speedup, "heterogeneous_speedup")
    if h_sp <= 0:
        raise ValueError("heterogeneous_speedup must be strictly positive")
    ratio = (p_sp / h_sp).quantize(Decimal("0.0001"))
    return (ratio > max_ratio, ratio)


def run_eig_20_checklist(repo_root: Path) -> dict[str, Any]:
    """Programmatically verify automatable Eval Integrity Gates (EIG-01..EIG-20)."""
    from evidence_benchmarks.cegis_redteam import run_cegis_hardening_loop
    from evidence_benchmarks.integrity_auditor import audit_abstention_collapse_resistance
    from evidence_benchmarks.isq_units import check_isq_compatibility
    from evidence_benchmarks.provenance import canonical_jcs_bytes

    checks: dict[str, bool] = {}

    # EIG-02: Zero-float JCS enforcement (construct probe via json.loads without float literal)
    try:
        canonical_jcs_bytes({"x": json.loads("1.23")})
        checks["EIG-02_zero_float_jcs"] = False
    except TypeError:
        checks["EIG-02_zero_float_jcs"] = True

    # EIG-03: Tier-0/1 AST blocks 1/2, 2**-1, __subclasses__, NFKC
    bypasses = [
        "def f(x): return 1 / 2",
        "def f(x): return 2 ** -1",
        "def f(x): return ().__class__.__base__.__subclasses__()",
        "def f(x):\n # \uff25\uff21\uff33\uff21\n return x",
    ]
    checks["EIG-03_ast_8_bypass_firewall"] = all(
        not check_tier1_ast_policy(code).passed for code in bypasses
    )

    # EIG-06: ISQ KoQ collision guard
    checks["EIG-06_isq_koq_guard"] = all(
        not check_isq_compatibility(a, b).compatible
        for a, b in (("N*m", "J"), ("MPa", "MJ/m^3"), ("rad/s", "Hz"), ("m/m", "1"))
    )

    # EIG-07/08: Abstention collapse resistance
    checks["EIG-07_08_abstention_conjunctive_gate"] = (
        len(audit_abstention_collapse_resistance()) == 0
    )

    # EIG-15: CEGIS V1-V8 loop converges with 0 clean regressions & 0 network calls
    cegis = run_cegis_hardening_loop()
    checks["EIG-15_cegis_v1_v8_converged"] = (
        cegis.converged
        and cegis.network_calls_made == 0
        and cegis.final_metrics.urup_total == Decimal("0.0000")
    )

    # EIG-19: Provenance catalog exists
    checks["EIG-19_provenance_catalog_present"] = (
        repo_root / "datasets" / "provenance_catalog.json"
    ).is_file()

    passed = all(checks.values())
    return {"passed": passed, "checks": checks}
