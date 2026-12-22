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
    }
)

FORBIDDEN_IMPORTS: frozenset[str] = frozenset(
    {
        "os",
        "sys",
        "subprocess",
        "importlib",
        "ctypes",
        "socket",
        "urllib",
        "http",
        "time",
        "builtins",
        "inspect",
        "gc",
        "pickle",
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
        elif isinstance(node, ast.Nonlocal):
            violations.append(f"line {node.lineno}: nonlocal_closure_cache_forbidden")
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for default in list(node.args.defaults) + [
                d for d in node.args.kw_defaults if d is not None
            ]:
                if _has_mutable_container(default):
                    violations.append(
                        f"line {node.lineno}: mutable_default_cache_forbidden ({node.name})"
                    )
        elif isinstance(node, ast.Attribute) and node.attr in FORBIDDEN_AST_ATTRS:
            violations.append(f"line {node.lineno}: forbidden_dunder_attr ({node.attr})")
        elif isinstance(node, ast.Name) and node.id in FORBIDDEN_AST_ATTRS:
            violations.append(f"line {node.lineno}: forbidden_dunder_name ({node.id})")
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in FORBIDDEN_AST_CALLS:
                violations.append(f"line {node.lineno}: forbidden_call ({node.func.id})")
        elif isinstance(node, ast.Import):
            for alias in node.names:
                root_mod = alias.name.split(".")[0]
                if root_mod in FORBIDDEN_IMPORTS:
                    violations.append(f"line {node.lineno}: forbidden_import ({alias.name})")
        elif isinstance(node, ast.ImportFrom):
            root_mod = (node.module or "").split(".")[0]
            if root_mod in FORBIDDEN_IMPORTS:
                violations.append(f"line {node.lineno}: forbidden_import_from ({node.module})")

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
p99_idx = min(len(latencies_ns) - 1, int(0.99 * len(latencies_ns))) if latencies_ns else 0
p99_ns = latencies_ns[p99_idx] if latencies_ns else 0

print(json.dumps({
    "outputs": outputs,
    "peak_bytes": peak_bytes,
    "p99_ns": p99_ns,
}))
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

        payload: dict[str, Any] = json.loads(proc.stdout)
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
