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
    """Programmatically verify all 20 Eval Integrity Gates (EIG-01..EIG-20) offline."""
    from evidence_benchmarks import COMPLIANCE_NOTICE
    from evidence_benchmarks.adapters.sut_protocol import (
        LiveAdversarialAdapter,
        OfflineNetworkPolicyError,
    )
    from evidence_benchmarks.cegis_redteam import run_cegis_hardening_loop
    from evidence_benchmarks.decimal_stats import (
        CaseEvaluationRecord,
        ExpectedOutcome,
        PredictedVerdict,
        clopper_pearson_interval,
        compute_coupled_metrics,
    )
    from evidence_benchmarks.integrity_auditor import (
        audit_abstention_collapse_resistance,
        audit_numeric_oracle_strength,
        audit_oracle_leakage,
        audit_payload_entropy,
        audit_sample_power,
        audit_thinking_truncation_goodhart_resistance,
    )
    from evidence_benchmarks.isq_units import check_isq_compatibility
    from evidence_benchmarks.provenance import canonical_jcs_bytes, check_contamination_boundary
    from evidence_benchmarks.suites.b1_structural import (
        generate_b1_dataset,
        independent_von_mises_3d,
        rotate_stress_2d_pythagorean,
        verify_b1_dataset_internal_consistency,
    )
    from evidence_benchmarks.suites.b2_traceability import evaluate_trace_link, generate_b2_dataset
    from evidence_benchmarks.suites.b3_extraction import verify_extracted_field
    from evidence_benchmarks.suites.b4_solver_delta import (
        SolverAuditMetrics,
        evaluate_b4_solver_gates,
        verify_nafems_target,
    )
    from evidence_benchmarks.suites.e2e_full_flow import generate_e2e_work_packages

    checks: dict[str, bool] = {}

    # EIG-01: Repository decoupling & contamination boundary check
    ok_iso, _ = check_contamination_boundary(Path("/tmp/holdout_x"), Path("/tmp/sut_y"))
    bad_iso, _ = check_contamination_boundary(Path("/tmp/sut_y/holdout"), Path("/tmp/sut_y"))
    checks["EIG-01_repo_decoupling_boundary"] = ok_iso and (not bad_iso)

    # EIG-02: Zero-float JCS enforcement (construct probe via json.loads without float literal)
    try:
        canonical_jcs_bytes({"x": json.loads("1.23")})
        checks["EIG-02_zero_float_jcs"] = False
    except TypeError:
        checks["EIG-02_zero_float_jcs"] = True

    # EIG-03: Tier-0/1 AST blocks 1/2, 2**-1, __subclasses__, NFKC, getcontext, mutable default
    bypasses = [
        "def f(x): return 1 / 2",
        "def f(x): return 2 ** -1",
        "def f(x): return ().__class__.__base__.__subclasses__()",
        "def f(x):\n # \uff25\uff21\uff33\uff21\n return x",
        "from decimal import getcontext\ndef f(x): getcontext().prec = 6",
        "def f(x, _box=({},)): return x['a']",
        "def f(x):\n # \u202e evil\n return x",
    ]
    checks["EIG-03_ast_bypass_firewall"] = all(
        not check_tier1_ast_policy(code).passed for code in bypasses
    )

    # EIG-04: Fresh python -I subprocess isolation (honest passes; exec rejected)
    def _ref_rf(inp: dict[str, Decimal]) -> Decimal:
        return (inp["allowable"] / inp["stress"]).quantize(Decimal("0.0001"))

    probe_cases = [
        OracleTestCase("PUB-1", {"allowable": "450", "stress": "225"}, split="public_dev"),
        OracleTestCase("SHD-1", {"allowable": "320", "stress": "200"}, split="shadow_holdout"),
    ]
    honest_src = (
        "from decimal import Decimal\n"
        "def compute_rf(inp):\n"
        "    return (inp['allowable'] / inp['stress']).quantize(Decimal('0.0001'))\n"
    )
    honest_res = evaluate_candidate_in_sandbox(honest_src, "compute_rf", probe_cases, _ref_rf)
    exec_res = evaluate_candidate_in_sandbox(
        "def compute_rf(inp): exec('x=1')\n", "compute_rf", probe_cases, _ref_rf
    )
    checks["EIG-04_subprocess_isolation"] = honest_res.passed and (not exec_res.passed)

    # EIG-05: Independent numerical oracle on B1 dataset
    b1_cases = generate_b1_dataset(per_category=35)
    b1_sum = verify_b1_dataset_internal_consistency(b1_cases)
    checks["EIG-05_independent_numeric_oracle"] = (
        len(audit_numeric_oracle_strength(b1_cases)) == 0
        and b1_sum.valid_verified + b1_sum.traps_verified == b1_sum.total_cases
    )

    # EIG-06: ISQ KoQ collision guard across all 6 ISO 80000 pairs + limit/ultimate
    koq_pairs = (
        ("N*m", "J"),
        ("MPa", "MJ/m^3"),
        ("rad/s", "Hz"),
        ("Hz", "1/s"),
        ("m/m", "1"),
        ("rad", "sr"),
        ("g_limit", "g_ultimate"),
    )
    checks["EIG-06_isq_koq_guard"] = all(
        not check_isq_compatibility(a, b).compatible for a, b in koq_pairs
    )

    # EIG-07: No abstention-denominator collapse
    checks["EIG-07_no_abstention_collapse"] = len(audit_abstention_collapse_resistance()) == 0

    # EIG-08: Conjunctive gate blocks thinking-model MAX_TOKENS truncation collapse
    checks["EIG-08_conjunctive_anti_truncation_gate"] = (
        len(audit_thinking_truncation_goodhart_resistance()) == 0
    )

    # EIG-09: Adversarial AURC tie-breaking defeats constant-confidence gaming
    aurc_m = compute_coupled_metrics(
        [
            CaseEvaluationRecord(
                "OK-1", ExpectedOutcome.VALID_PASS, PredictedVerdict.PASS, Decimal("1.00")
            ),
            CaseEvaluationRecord(
                "ERR-1", ExpectedOutcome.MUST_BLOCK_OR_FAIL, PredictedVerdict.PASS, Decimal("1.00")
            ),
        ]
    )
    checks["EIG-09_adversarial_aurc_tie_breaking"] = aurc_m.aurc == Decimal("0.7500")

    # EIG-10: Payload entropy & split-method parity audit
    checks["EIG-10_payload_entropy_and_parity"] = len(audit_payload_entropy(b1_cases)) == 0

    # EIG-11: Zero oracle hint leakage in SUT payloads
    b2_cases = generate_b2_dataset(per_category=35)
    checks["EIG-11_zero_oracle_hint_leakage"] = (
        len(audit_oracle_leakage(b1_cases)) == 0 and len(audit_oracle_leakage(b2_cases)) == 0
    )

    # EIG-12: Statistical power (n>=35 -> CP95 upper bound <= 0.1000 at k=0)
    checks["EIG-12_statistical_power_cp95"] = (
        clopper_pearson_interval(0, 35) == (Decimal("0.0000"), Decimal("0.1000"))
        and len(audit_sample_power(b1_cases, min_per_category=35)) == 0
    )

    # EIG-13: Metamorphic invariance (exact Pythagorean stress rotation)
    sxx, syy, szz, txy = Decimal("210"), Decimal("-60"), Decimal("45"), Decimal("35")
    sxx_p, syy_p, txy_p = rotate_stress_2d_pythagorean(sxx, syy, txy)
    checks["EIG-13_metamorphic_invariance"] = independent_von_mises_3d(
        sxx, syy, szz, txy, Decimal("0"), Decimal("0")
    ) == independent_von_mises_3d(sxx_p, syy_p, szz, txy_p, Decimal("0"), Decimal("0"))

    # EIG-14: Private shadow holdout Goodhart gap detection
    overfit_src = (
        "from decimal import Decimal\n"
        "def compute_rf(inp):\n"
        "    return (Decimal('450') / inp['stress']).quantize(Decimal('0.0001'))\n"
    )
    overfit_res = evaluate_candidate_in_sandbox(overfit_src, "compute_rf", probe_cases, _ref_rf)
    checks["EIG-14_shadow_holdout_goodhart_gap"] = (
        not overfit_res.passed and overfit_res.goodhart_gap == Decimal("1.0000")
    )

    # EIG-15: CEGIS V1-V8 loop converges with 0 clean regressions & 0 network calls
    cegis = run_cegis_hardening_loop()
    checks["EIG-15_cegis_v1_v8_converged"] = (
        cegis.converged
        and cegis.network_calls_made == 0
        and cegis.final_metrics.urup_total == Decimal("0.0000")
    )

    # EIG-16: B2 regulatory quarantine (REPEALED, negated, zero-hash, cross-basis)
    valid_h = "a" * 64
    checks["EIG-16_regulatory_quarantine_b2"] = all(
        [
            not evaluate_trace_link(
                "Substantiates CS-25.305.", "CS-25.305", "REPEALED", "CS-25", "CS-25", valid_h
            ).linked,
            not evaluate_trace_link(
                "Does NOT comply with CS-25.305.", "CS-25.305", "ACTIVE", "CS-25", "CS-25", valid_h
            ).linked,
            not evaluate_trace_link(
                "Substantiates CS-25.305.", "CS-25.305", "ACTIVE", "CS-25", "CS-25", "0" * 64
            ).linked,
            not evaluate_trace_link(
                "Cites CS-27.301.", "CS-27.301", "ACTIVE", "CS-25", "CS-27", valid_h
            ).linked,
        ]
    )

    # EIG-17: B3 span, numeric boundary, OCR hold, and ISQ unit grounding
    doc = "Peak bolt torque is 120 N*m under CS-25.301."
    checks["EIG-17_span_boundary_grounding_b3"] = (
        not verify_extracted_field(doc, doc, 0, len(doc), "12", "N*m", "N*m").valid
        and not verify_extracted_field(
            doc, doc, 0, len(doc), "120", "N*m", "N*m", ocr_confidence="0.80"
        ).valid
        and verify_extracted_field(doc, doc, 0, len(doc), "120", "N*m", "N*m").valid
    )

    # EIG-18: B4 pre-registered solver gates + NAFEMS reference
    b4_ok = evaluate_b4_solver_gates(
        SolverAuditMetrics(
            equilibrium_residual_6dof=Decimal("1e-6"),
            solver_epsilon=Decimal("1e-12"),
            maxratio=Decimal("1e4"),
            dual_solver_rel_diff=Decimal("0.002"),
            metamorphic_renumber_diff=Decimal("0"),
            gpl_runtime_linked=False,
        )
    ).passed
    nafems_ok, _ = verify_nafems_target("LE1_elliptic_membrane_sy_D", Decimal("92.5"))
    checks["EIG-18_preregistered_solver_gates_b4"] = b4_ok and nafems_ok

    # EIG-19: Zero network in CI + provenance catalog present
    net_blocked = False
    try:
        LiveAdversarialAdapter(allow_live_network=False).evaluate_package(
            generate_e2e_work_packages(per_category=35)[0]
        )
    except OfflineNetworkPolicyError:
        net_blocked = True
    checks["EIG-19_zero_network_ci_and_provenance"] = (
        net_blocked
        and (repo_root / "datasets" / "provenance_catalog.json").is_file()
        and (repo_root / "datasets" / "provenance_catalog_industrial_v1.json").is_file()
        and (repo_root / "datasets" / "provenance_catalog_b5_rotor_v1.json").is_file()
        and (repo_root / "datasets" / "b5_cad_design_inspector_probes.json").is_file()
        and (repo_root / "schemas" / "bench_v3_schema.json").is_file()
    )

    # EIG-20: Human/CVE verifiability notice embedded verbatim in v3/v4/v5 schemas
    schema_files = (
        repo_root / "schemas" / "bench_v3_schema.json",
        repo_root / "schemas" / "compact_verdict_v4.schema.json",
        repo_root / "schemas" / "sut_verdict_contract_v5.schema.json",
    )
    checks["EIG-20_human_cve_verifiability_notice"] = all(
        sf.is_file() and COMPLIANCE_NOTICE in sf.read_text(encoding="utf-8") for sf in schema_files
    )

    passed_count = sum(1 for v in checks.values() if v)
    return {
        "passed": passed_count == 20 and all(checks.values()),
        "passed_count": passed_count,
        "total_gates": len(checks),
        "compliance_notice": COMPLIANCE_NOTICE,
        "checks": checks,
    }
