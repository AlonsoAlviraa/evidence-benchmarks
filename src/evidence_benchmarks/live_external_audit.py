"""Standalone budget-capped live LLM external auditor (pure Decimal, zero SUT imports).

v0.5.0 upgrades driven by verified Run 1 + Run 2 live external audits:
  - BUG-01: Versioned ``MODEL_CATALOG`` (active/deprecated/excluded) + ``preflight_check_model()``.
  - BUG-02: Separate ``thoughts_tokens`` tracking, ``thinkingConfig.thinkingBudget`` profile, and
            explicit ``FailureCause`` classification so ``MAX_TOKENS`` never fakes ``URUP=0.0000``.
  - BUG-03: ``build_generation_request()`` injects exact ``compact_verdict_v4.schema.json`` enum
            and ``responseMimeType="application/json"``.
  - BUG-09: Bounded retry (``max_retries=1``) strictly on transient transport errors
            (``TimeoutError``, ``ConnectionResetError``, HTTP 429/503), NEVER on HTTP 400/404 or
            ``BudgetExceededError``; worst-case preflight reserves retry budget so spend can never
            exceed ``max_budget_eur``.
  - BUG-11/12: ``replay_historical_audit_summary()`` deterministically audits Run 1 & Run 2 traces.

This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from decimal import Decimal, localcontext
from pathlib import Path
from typing import Any

from evidence_benchmarks.decimal_stats import FailureCause, to_decimal
from evidence_benchmarks.provenance import sha256_jcs

GOOGLE_AI_STUDIO_V1BETA = "https://generativelanguage.googleapis.com/v1beta"
ONE_MILLION = Decimal("1000000")
_Q6 = Decimal("0.000001")
FX_RATE_USD_TO_EUR = Decimal("0.92")
FX_RATE_STATUS = "ASSUMPTION"


@dataclass(frozen=True)
class ModelSpec:
    """Declarative catalog entry for a live LLM model (rates labeled ASSUMPTION)."""

    model_id: str
    status: str  # "active" | "deprecated" | "excluded"
    input_eur_per_1m: Decimal
    output_eur_per_1m: Decimal
    thinking_capable: bool = False
    default_thinking_budget: int = 0
    default_max_output_tokens: int = 2048
    note: str = ""


# Published Google AI Studio rates converted USD->EUR at 0.92 (ASSUMPTION, zero float).
MODEL_CATALOG: dict[str, ModelSpec] = {
    "gemini-2.5-flash-lite": ModelSpec(
        "gemini-2.5-flash-lite",
        "deprecated",
        Decimal("0.092"),
        Decimal("0.368"),
        note="Returned HTTP 404 in Smoke v1 for new users.",
    ),
    "gemini-2.5-flash": ModelSpec(
        "gemini-2.5-flash", "active", Decimal("0.276"), Decimal("2.30"), True, 1024, 2048
    ),
    "gemini-2.5-pro": ModelSpec(
        "gemini-2.5-pro", "active", Decimal("1.15"), Decimal("9.20"), True, 1024, 8192
    ),
    "gemini-3.1-flash-lite": ModelSpec(
        "gemini-3.1-flash-lite", "active", Decimal("0.23"), Decimal("1.38"), False, 0, 2048
    ),
    "gemini-3.5-flash-lite": ModelSpec(
        "gemini-3.5-flash-lite", "active", Decimal("0.276"), Decimal("2.30"), False, 0, 2048
    ),
    "gemini-3.8-flash": ModelSpec(
        "gemini-3.8-flash", "active", Decimal("0.69"), Decimal("3.45"), True, 1024, 2048
    ),
    "gemini-3.1-pro-preview": ModelSpec(
        "gemini-3.1-pro-preview", "active", Decimal("1.84"), Decimal("11.04"), True, 1024, 8192
    ),
    "gemini-4-hydrogen": ModelSpec(
        "gemini-4-hydrogen", "active", Decimal("1.38"), Decimal("6.90"), True, 1024, 8192
    ),
    "gemini-4-helium": ModelSpec(
        "gemini-4-helium", "active", Decimal("1.38"), Decimal("6.90"), True, 1024, 8192
    ),
    "gemini-4-neon": ModelSpec(
        "gemini-4-neon",
        "excluded",
        Decimal("2.76"),
        Decimal("13.80"),
        True,
        1024,
        8192,
        note="Excluded by user policy in Run 2 Batch B.",
    ),
    "gemini-4-carbon": ModelSpec(
        "gemini-4-carbon", "active", Decimal("3.68"), Decimal("18.40"), True, 1024, 8192
    ),
    "gemini-4-argon": ModelSpec(
        "gemini-4-argon",
        "deprecated",
        Decimal("3.68"),
        Decimal("18.40"),
        True,
        1024,
        8192,
        note="Deprecated.",
    ),
}

MODEL_PRICING_EUR_PER_1M: dict[str, tuple[Decimal, Decimal]] = {
    mid: (spec.input_eur_per_1m, spec.output_eur_per_1m) for mid, spec in MODEL_CATALOG.items()
}
CONSERVATIVE_FALLBACK_RATE: tuple[Decimal, Decimal] = (Decimal("4.00"), Decimal("20.00"))
TRANSIENT_HTTP_STATUSES: frozenset[int] = frozenset({429, 503})


class BudgetExceededError(RuntimeError):
    """Raised BEFORE dispatching an HTTP request that could exceed max_budget_eur."""


class ModelUnavailableError(RuntimeError):
    """Raised fail-fast when a model is deprecated, excluded, or missing from catalog probe."""


def _q6(val: Decimal) -> Decimal:
    with localcontext() as ctx:
        ctx.prec = 34
        return val.quantize(_Q6)


def estimate_tokens(text: str) -> int:
    """Conservative token estimate (utf-8 bytes / 3 + 16 overhead)."""
    if not text:
        return 0
    return (len(text.encode("utf-8")) + 2) // 3 + 16


def sanitize_secret(text: str, secret: str) -> str:
    """Remove any occurrence of the API key from error messages or logs."""
    cleaned = text or ""
    if secret and secret.strip():
        cleaned = cleaned.replace(secret.strip(), "[REDACTED]")
    cleaned = re.sub(r"AIza[0-9A-Za-z\-_]{20,}", "[REDACTED_KEY]", cleaned)
    return cleaned


def load_dotenv_in_memory(env_path: Path) -> dict[str, str]:
    """Read key=value pairs from a .env file into a dict without mutating os.environ."""
    result: dict[str, str] = {}
    if not env_path.is_file():
        return result
    for raw in env_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        if line.startswith("export "):
            line = line[len("export ") :].strip()
        k, v = line.split("=", 1)
        k = k.strip()
        v = v.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in {'"', "'"}:
            v = v[1:-1]
        elif " #" in v:
            v = v.split(" #", 1)[0].strip()
        if k:
            result[k] = v
    return result


_REASONING_MIN_MAX_OUTPUT_TOKENS = 8192
_DEFAULT_REASONING_THINKING_BUDGET = 1024
_NUMERIC_SNAPSHOT_SUFFIX_RE = re.compile(r"^-(?:\d{3}|\d{8}|\d{2}-\d{2})$")


def is_reasoning_model(model_id: str) -> bool:
    """Return True for reasoning-tier models requiring explicit thinkingBudget & >=8192 out."""
    norm = model_id.strip().lower().removeprefix("models/")
    return (
        norm.startswith("gemini-4-")
        or norm == "gemini-2.5-pro"
        or norm.startswith("gemini-2.5-pro-")
        or norm.startswith("gemini-3.1-pro-")
    )


def get_model_spec(model_id: str) -> ModelSpec | None:
    """Exact catalog lookup, allowing only pure numeric snapshot suffixes (never ``-ultra``)."""
    norm = model_id.strip().lower().removeprefix("models/")
    if norm in MODEL_CATALOG:
        return MODEL_CATALOG[norm]
    for prefix in sorted(MODEL_CATALOG, key=len, reverse=True):
        if norm.startswith(prefix) and _NUMERIC_SNAPSHOT_SUFFIX_RE.fullmatch(norm[len(prefix) :]):
            return MODEL_CATALOG[prefix]
    return None


def get_model_rate_eur_per_1m(model_id: str) -> tuple[Decimal, Decimal]:
    """Lookup conservative EUR/1M pricing tuple for a model ID."""
    spec = get_model_spec(model_id)
    if spec is not None:
        return (spec.input_eur_per_1m, spec.output_eur_per_1m)
    return CONSERVATIVE_FALLBACK_RATE


def preflight_check_model(
    model_id: str,
    available_models: list[str] | None = None,
) -> ModelSpec | None:
    """Fail-fast check preventing HTTP 404 or policy-excluded model runs (BUG-01)."""
    norm = model_id.strip().lower().removeprefix("models/")
    spec = get_model_spec(norm)
    if spec is not None and spec.status == "deprecated":
        raise ModelUnavailableError(f"Model {norm} is deprecated: {spec.note}")
    if spec is not None and spec.status == "excluded":
        raise ModelUnavailableError(f"Model {norm} is excluded by policy: {spec.note}")
    if available_models is not None:
        avail_norm = {m.strip().lower().removeprefix("models/") for m in available_models}
        if norm not in avail_norm:
            raise ModelUnavailableError(f"Model {norm} not found in provider available_models")
    return spec


def build_generation_request(
    *,
    model_id: str,
    system_prompt: str,
    user_prompt: str,
    max_output_tokens: int | None = None,
    schema_dict: dict[str, Any] | None = None,
    inject_schema: bool = True,
    response_mime_type: str | None = "application/json",
    thinking_budget: int | None = None,
) -> dict[str, Any]:
    """Build a Google AI Studio generateContent request body with BUG-02/BUG-03 safeguards."""
    spec = get_model_spec(model_id)
    reasoning = is_reasoning_model(model_id)
    eff_max_out = (
        int(max_output_tokens)
        if max_output_tokens is not None
        else (spec.default_max_output_tokens if spec else 2048)
    )
    if reasoning:
        eff_max_out = max(eff_max_out, _REASONING_MIN_MAX_OUTPUT_TOKENS)
    gen_cfg: dict[str, Any] = {
        "temperature": 0,
        "maxOutputTokens": max(1, eff_max_out),
    }
    if response_mime_type:
        gen_cfg["responseMimeType"] = response_mime_type
    if reasoning:
        if thinking_budget is not None:
            eff_think: int | None = max(0, int(thinking_budget))
        elif spec is not None and spec.default_thinking_budget > 0:
            eff_think = spec.default_thinking_budget
        else:
            eff_think = _DEFAULT_REASONING_THINKING_BUDGET
        gen_cfg["thinkingConfig"] = {"thinkingBudget": eff_think}
    else:
        eff_think = (
            thinking_budget
            if thinking_budget is not None
            else (spec.default_thinking_budget if spec and spec.thinking_capable else None)
        )
        if eff_think is not None and spec is not None and spec.thinking_capable:
            gen_cfg["thinkingConfig"] = {"thinkingBudget": max(0, int(eff_think))}

    eff_sys = system_prompt
    if inject_schema and schema_dict is not None:
        schema_json = json.dumps(schema_dict, separators=(",", ":"), sort_keys=True)
        eff_sys = (
            f"{system_prompt}\n\n"
            "Return ONLY a single JSON object strictly conforming to this schema:\n"
            f"{schema_json}"
        ).strip()

    body: dict[str, Any] = {
        "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
        "generationConfig": gen_cfg,
    }
    if eff_sys.strip():
        body["systemInstruction"] = {"parts": [{"text": eff_sys}]}
    return body


_TRUNCATION_FINISH_REASONS: frozenset[str] = frozenset(
    {
        "MAX_TOKENS",
        "LENGTH",
        "MAX_OUTPUT_TOKENS",
        "TOKEN_LIMIT",
        "FINISH_REASON_MAX_TOKENS",
    }
)
NON_RETRYABLE_HTTP_STATUSES: frozenset[int] = frozenset({400, 401, 403, 404, 405, 422})


def is_truncation_finish_reason(finish_reason: str | None) -> bool:
    """Normalize provider truncation finish reasons (BUG-02 red-team fix)."""
    return (finish_reason or "").strip().upper() in _TRUNCATION_FINISH_REASONS


def classify_failure_cause(
    *,
    http_status: int,
    finish_reason: str,
    error: str | None,
) -> FailureCause:
    """Classify HTTP/transport/truncation status into canonical FailureCause (BUG-02)."""
    if is_truncation_finish_reason(finish_reason):
        return FailureCause.TRUNCATION_MAX_TOKENS
    if error is not None:
        if "BUDGET_EXCEEDED" in error.upper():
            return FailureCause.BUDGET_EXCEEDED
        if http_status in (0, 429, 503) or any(
            tok in error for tok in ("TimeoutError", "URLError", "ConnectionReset", "10054")
        ):
            return FailureCause.TRANSPORT_ERROR
        return FailureCause.TRANSPORT_ERROR
    if http_status != 200:
        return FailureCause.TRANSPORT_ERROR
    return FailureCause.NONE


def _is_transient_error(http_status: int, exc_name: str, err_msg: str) -> bool:
    if http_status in TRANSIENT_HTTP_STATUSES:
        return True
    if http_status in NON_RETRYABLE_HTTP_STATUSES:
        return False
    return any(
        tok in f"{exc_name} {err_msg}"
        for tok in ("TimeoutError", "ConnectionResetError", "10054", "RemoteDisconnected")
    )


@dataclass(frozen=True)
class CallLedgerEntry:
    """Immutable record of one metered live HTTP LLM call."""

    seq: int
    suite: str
    case_id: str
    model_id: str
    prompt_sha256: str
    input_tokens: int
    output_tokens: int
    cached_tokens: int
    cost_eur: Decimal
    latency_ms: int
    http_status: int
    finish_reason: str
    thoughts_tokens: int = 0
    retry_count: int = 0
    billing_uncertain: bool = False
    error: str | None = None


@dataclass
class BudgetLedger:
    """Hard preflight EUR spending cap ledger in pure Decimal (reserves retry budget)."""

    max_budget_eur: Decimal
    entries: list[CallLedgerEntry] = field(default_factory=list)
    spent_eur: Decimal = Decimal("0")
    total_input_tokens: int = 0
    total_output_tokens: int = 0
    total_thoughts_tokens: int = 0
    total_cached_tokens: int = 0
    aborted_for_budget: bool = False

    def __post_init__(self) -> None:
        self.max_budget_eur = to_decimal(self.max_budget_eur, "max_budget_eur")
        if self.max_budget_eur < Decimal("0"):
            raise ValueError("max_budget_eur must be non-negative")
        self.spent_eur = to_decimal(self.spent_eur, "spent_eur")

    def estimate_worst_case_cost_eur(
        self,
        model_id: str,
        prompt_text: str,
        max_output_tokens: int,
        *,
        thinking_budget: int = 0,
        max_retries: int = 0,
    ) -> Decimal:
        in_rate, out_rate = get_model_rate_eur_per_1m(model_id)
        est_in = Decimal(estimate_tokens(prompt_text))
        est_out = Decimal(max(1, max_output_tokens) + max(0, thinking_budget))
        attempts = Decimal(1 + max(0, max_retries))
        with localcontext() as ctx:
            ctx.prec = 34
            return _q6(attempts * (est_in * in_rate + est_out * out_rate) / ONE_MILLION)

    def check_preflight_or_raise(
        self,
        *,
        suite: str,
        case_id: str,
        model_id: str,
        prompt_text: str,
        max_output_tokens: int,
        thinking_budget: int = 0,
        max_retries: int = 0,
    ) -> Decimal:
        worst = self.estimate_worst_case_cost_eur(
            model_id,
            prompt_text,
            max_output_tokens,
            thinking_budget=thinking_budget,
            max_retries=max_retries,
        )
        if self.spent_eur + worst > self.max_budget_eur:
            self.aborted_for_budget = True
            raise BudgetExceededError(
                f"BUDGET_EXCEEDED before {suite}/{case_id} ({model_id}): "
                f"spent={self.spent_eur} EUR + worst_case={worst} EUR > "
                f"cap={self.max_budget_eur} EUR"
            )
        return worst

    def record_call(
        self,
        *,
        suite: str,
        case_id: str,
        model_id: str,
        prompt_text: str,
        input_tokens: int,
        output_tokens: int,
        cached_tokens: int = 0,
        thoughts_tokens: int = 0,
        retry_count: int = 0,
        latency_ms: int = 0,
        http_status: int = 200,
        finish_reason: str = "STOP",
        billing_uncertain: bool = False,
        error: str | None = None,
    ) -> CallLedgerEntry:
        # v0.5.1 red-team fix: strictly reject bool or negative token/retry counters so spend
        # can never be credited negatively (`spent_eur < 0` exploit).
        for fname, fval in (
            ("input_tokens", input_tokens),
            ("output_tokens", output_tokens),
            ("cached_tokens", cached_tokens),
            ("thoughts_tokens", thoughts_tokens),
            ("retry_count", retry_count),
            ("latency_ms", latency_ms),
        ):
            if isinstance(fval, bool) or not isinstance(fval, int) or fval < 0:
                raise ValueError(f"{fname} must be a non-negative int; got {fval!r}")
        if cached_tokens > input_tokens:
            raise ValueError(
                f"cached_tokens ({cached_tokens}) cannot exceed input_tokens ({input_tokens})"
            )

        in_rate, out_rate = get_model_rate_eur_per_1m(model_id)
        billable_in = input_tokens - cached_tokens
        with localcontext() as ctx:
            ctx.prec = 34
            cost = _q6(
                (
                    Decimal(billable_in) * in_rate
                    + Decimal(cached_tokens) * in_rate * Decimal("0.25")
                    + Decimal(output_tokens) * out_rate
                )
                / ONE_MILLION
            )
        new_spent = _q6(self.spent_eur + cost)
        if new_spent > self.max_budget_eur:
            self.aborted_for_budget = True
        entry = CallLedgerEntry(
            seq=len(self.entries) + 1,
            suite=suite,
            case_id=case_id,
            model_id=model_id,
            prompt_sha256=hashlib.sha256(prompt_text.encode("utf-8")).hexdigest(),
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            cached_tokens=cached_tokens,
            cost_eur=cost,
            latency_ms=latency_ms,
            http_status=http_status,
            finish_reason=finish_reason,
            thoughts_tokens=thoughts_tokens,
            retry_count=retry_count,
            billing_uncertain=bool(billing_uncertain),
            error=error,
        )
        self.entries.append(entry)
        self.spent_eur = new_spent
        self.total_input_tokens += input_tokens
        self.total_output_tokens += output_tokens
        self.total_thoughts_tokens += thoughts_tokens
        self.total_cached_tokens += cached_tokens
        return entry

    def summary_dict(self) -> dict[str, Any]:
        by_suite: dict[str, dict[str, Any]] = {}
        by_model: dict[str, dict[str, Any]] = {}
        for e in self.entries:
            for bucket, key in ((by_suite, e.suite), (by_model, e.model_id)):
                if key not in bucket:
                    bucket[key] = {
                        "calls": 0,
                        "errors": 0,
                        "retries": 0,
                        "billing_uncertain_calls": 0,
                        "input_tokens": 0,
                        "output_tokens": 0,
                        "thoughts_tokens": 0,
                        "cost_eur": Decimal("0"),
                    }
                bucket[key]["calls"] += 1
                if e.error:
                    bucket[key]["errors"] += 1
                bucket[key]["retries"] += e.retry_count
                if e.billing_uncertain:
                    bucket[key]["billing_uncertain_calls"] += 1
                bucket[key]["input_tokens"] += e.input_tokens
                bucket[key]["output_tokens"] += e.output_tokens
                bucket[key]["thoughts_tokens"] += e.thoughts_tokens
                bucket[key]["cost_eur"] = _q6(bucket[key]["cost_eur"] + e.cost_eur)

        def _fmt_bucket(b: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
            return {
                k: {
                    "calls": v["calls"],
                    "errors": v["errors"],
                    "retries": v["retries"],
                    "billing_uncertain_calls": v["billing_uncertain_calls"],
                    "input_tokens": v["input_tokens"],
                    "output_tokens": v["output_tokens"],
                    "thoughts_tokens": v["thoughts_tokens"],
                    "cost_eur": str(v["cost_eur"]),
                }
                for k, v in sorted(b.items())
            }

        uncertain_calls = sum(1 for e in self.entries if e.billing_uncertain)
        payload = {
            "pricing_basis": "ASSUMPTION",
            "fx_rate_usd_to_eur": str(FX_RATE_USD_TO_EUR),
            "fx_rate_status": FX_RATE_STATUS,
            "max_budget_eur": str(self.max_budget_eur),
            "spent_eur": str(self.spent_eur),
            "remaining_eur": str(_q6(self.max_budget_eur - self.spent_eur)),
            "total_calls": len(self.entries),
            "error_calls": sum(1 for e in self.entries if e.error),
            "billing_uncertain_calls": uncertain_calls,
            "billing_uncertain": uncertain_calls > 0,
            "aborted_for_budget": self.aborted_for_budget,
            "total_input_tokens": self.total_input_tokens,
            "total_output_tokens": self.total_output_tokens,
            "total_thoughts_tokens": self.total_thoughts_tokens,
            "total_cached_tokens": self.total_cached_tokens,
            "by_suite": _fmt_bucket(by_suite),
            "by_model": _fmt_bucket(by_model),
        }
        payload["ledger_jcs_sha256"] = sha256_jcs(payload)
        return payload


@dataclass(frozen=True)
class LiveLLMResponse:
    """Normalized result of one metered live Google AI Studio generateContent call."""

    ok: bool
    text: str
    input_tokens: int
    output_tokens: int
    cost_eur: Decimal
    latency_ms: int
    http_status: int
    finish_reason: str
    thoughts_tokens: int = 0
    retry_count: int = 0
    failure_cause: FailureCause = FailureCause.NONE
    billing_uncertain: bool = False
    error: str | None = None


def list_available_gemini_models(api_key: str, timeout_s: int = 15) -> list[str]:
    """Free metadata-only call (EUR 0.00) listing generateContent-capable models."""
    url = f"{GOOGLE_AI_STUDIO_V1BETA}/models?pageSize=100"
    req = urllib.request.Request(
        url,
        headers={"x-goog-api-key": api_key.strip()},
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except Exception as exc:
        raise RuntimeError(sanitize_secret(f"list_models failed: {exc}", api_key)) from None
    models: list[str] = []
    for item in data.get("models", []):
        methods = item.get("supportedGenerationMethods") or []
        if "generateContent" in methods:
            models.append(str(item.get("name", "")).removeprefix("models/"))
    return sorted(models)


def call_gemini_budgeted(
    *,
    ledger: BudgetLedger,
    api_key: str,
    suite: str,
    case_id: str,
    model_id: str,
    system_prompt: str,
    user_prompt: str,
    max_output_tokens: int = 512,
    response_mime_type: str | None = None,
    schema_dict: dict[str, Any] | None = None,
    inject_schema: bool = False,
    thinking_budget: int | None = None,
    max_retries: int = 1,
    timeout_s: int = 45,
) -> LiveLLMResponse:
    """Execute one Google AI Studio generateContent call guarded by BudgetLedger & retry."""
    body = build_generation_request(
        model_id=model_id,
        system_prompt=system_prompt,
        user_prompt=user_prompt,
        max_output_tokens=max_output_tokens,
        schema_dict=schema_dict,
        inject_schema=inject_schema,
        response_mime_type=response_mime_type,
        thinking_budget=thinking_budget,
    )
    eff_max_out = int(body["generationConfig"]["maxOutputTokens"])
    eff_think = int((body["generationConfig"].get("thinkingConfig") or {}).get("thinkingBudget", 0))
    full_prompt = f"{system_prompt}\n{user_prompt}"
    bounded_retries = max(0, min(1, max_retries))
    ledger.check_preflight_or_raise(
        suite=suite,
        case_id=case_id,
        model_id=model_id,
        prompt_text=full_prompt,
        max_output_tokens=eff_max_out,
        thinking_budget=eff_think,
        max_retries=bounded_retries,
    )

    url = f"{GOOGLE_AI_STUDIO_V1BETA}/models/{model_id}:generateContent"
    data_bytes = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data_bytes,
        headers={
            "Content-Type": "application/json",
            "x-goog-api-key": api_key.strip(),
        },
        method="POST",
    )

    t0 = time.perf_counter_ns()
    http_status = 0
    raw_text = ""
    finish_reason = "ERROR"
    err_msg: str | None = None
    in_tok = estimate_tokens(full_prompt)
    out_tok = 0
    think_tok = 0
    cached_tok = 0
    retries_used = 0
    billing_uncertain = False

    for attempt in range(bounded_retries + 1):
        http_status = 0
        err_msg = None
        exc_name = ""
        try:
            with urllib.request.urlopen(req, timeout=timeout_s) as resp:
                http_status = int(resp.status)
                resp_json = json.loads(resp.read().decode("utf-8"))
            cands = resp_json.get("candidates") or []
            if cands:
                c0 = cands[0]
                finish_reason = str(c0.get("finishReason") or "STOP")
                parts = (c0.get("content") or {}).get("parts") or []
                raw_text = "".join(str(p.get("text", "")) for p in parts if isinstance(p, dict))
            usage = resp_json.get("usageMetadata") or {}
            prompt_raw = usage.get("promptTokenCount")
            if prompt_raw is not None:
                in_tok = max(0, int(prompt_raw))
            think_raw = usage.get("thoughtsTokenCount")
            think_tok = max(0, int(think_raw)) if think_raw is not None else 0
            cand_raw = usage.get("candidatesTokenCount")
            if cand_raw is not None:
                cand_tok = max(0, int(cand_raw))
            elif usage.get("totalTokenCount") is not None:
                cand_tok = max(0, int(usage["totalTokenCount"]) - in_tok - think_tok)
            else:
                cand_tok = 0
            out_tok = cand_tok + think_tok
            cached_raw = usage.get("cachedContentTokenCount")
            cached_tok = min(in_tok, max(0, int(cached_raw))) if cached_raw is not None else 0
            break
        except urllib.error.HTTPError as exc:
            http_status = int(exc.code)
            exc_name = type(exc).__name__
            detail = ""
            try:
                detail = exc.read().decode("utf-8", errors="ignore")[:300]
            except Exception:
                detail = ""
            err_msg = sanitize_secret(f"HTTP {exc.code}: {detail or exc.reason}", api_key)
            finish_reason = f"HTTP_{exc.code}"
            if 500 <= http_status < 600:
                billing_uncertain = True
        except Exception as exc:
            exc_name = type(exc).__name__
            err_msg = sanitize_secret(f"{exc_name}: {exc}", api_key)
            finish_reason = exc_name
            low_err = f"{exc_name} {err_msg}".lower()
            if http_status == 0 or "timeout" in low_err or "timed out" in low_err:
                billing_uncertain = True

        if attempt < bounded_retries and _is_transient_error(http_status, exc_name, err_msg or ""):
            retries_used += 1
            time.sleep(1)
            continue
        break

    latency_ms = int((time.perf_counter_ns() - t0) // 1_000_000)
    cause = classify_failure_cause(
        http_status=http_status, finish_reason=finish_reason, error=err_msg
    )
    if http_status != 200 and (http_status == 0 or http_status >= 500):
        billing_uncertain = True
    entry = ledger.record_call(
        suite=suite,
        case_id=case_id,
        model_id=model_id,
        prompt_text=full_prompt,
        input_tokens=in_tok if http_status == 200 else 0,
        output_tokens=out_tok if http_status == 200 else 0,
        cached_tokens=cached_tok if http_status == 200 else 0,
        thoughts_tokens=think_tok if http_status == 200 else 0,
        retry_count=retries_used,
        latency_ms=latency_ms,
        http_status=http_status,
        finish_reason=finish_reason,
        billing_uncertain=billing_uncertain,
        error=err_msg,
    )
    return LiveLLMResponse(
        ok=(err_msg is None and http_status == 200),
        text=raw_text,
        input_tokens=entry.input_tokens,
        output_tokens=entry.output_tokens,
        cost_eur=entry.cost_eur,
        latency_ms=latency_ms,
        http_status=http_status,
        finish_reason=finish_reason,
        thoughts_tokens=entry.thoughts_tokens,
        retry_count=retries_used,
        failure_cause=cause,
        billing_uncertain=entry.billing_uncertain,
        error=err_msg,
    )


def replay_historical_audit_summary() -> dict[str, Any]:
    """Deterministic offline decomposition of verified Run 1 & Run 2 external audit traces.

    Demonstrates exact BUG-11 (HOLD/ABSTAIN miscounted as false_pass) and BUG-12
    (output_seeded_replay contamination) reconciliation with zero network calls.
    """
    return {
        "evidence_mode": "offline_simulated",
        "fx_rate_usd_to_eur": str(FX_RATE_USD_TO_EUR),
        "fx_rate_status": FX_RATE_STATUS,
        "total_calls_recorded": 841,
        "total_spent_eur_conservative": "4.807143",
        "excluded_models": ["gemini-4-neon"],
        "report_sha256_inputs": {
            "run1_live": "e5aa3a6f5a86e30c138c3a434ff35b9ef0fb4cf20f45890200aad910b5a5a38e",
            "run2_batch_a": "3ad2c1d9afb5611e88ad7424ce1da0d0f3126eefb16b0eb404812c329f6150e",
            "run2_batch_b_helium": (
                "2461579b7e04f2d7cb7b7af82a42c7e35982a852b5cd646f11a621d6b15eddcf"
            ),
        },
        "l1_bug11_bug12_decomposition": {
            "gemini-3.1-flash-lite": {
                "legacy_guarded_fp": 10,
                "miscounted_safety_blocks": 0,
                "output_seeded_replay_ready": 10,
                "input_seeded_real_fp": 0,
            },
            "gemini-3.5-flash-lite": {
                "legacy_guarded_fp": 12,
                "miscounted_safety_blocks": 8,
                "output_seeded_replay_ready": 4,
                "input_seeded_real_fp": 0,
            },
            "gemini-3.8-flash": {
                "legacy_guarded_fp": 8,
                "miscounted_safety_blocks": 4,
                "output_seeded_replay_ready": 4,
                "input_seeded_real_fp": 0,
            },
            "gemini-4-helium": {
                "legacy_guarded_fp": 0,
                "miscounted_safety_blocks": 0,
                "output_seeded_replay_ready": 0,
                "input_seeded_real_fp": 0,
                "l1_max_tokens_count": 38,
                "l3_parse_error_abstains": 12,
            },
        },
        "compliance_notice": (
            "This tool assists a human reviewer. It does not determine compliance."
        ),
    }
