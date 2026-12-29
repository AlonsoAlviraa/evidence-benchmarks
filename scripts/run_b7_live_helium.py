"""CLI runner for B7-STRESS-ENGINEER-MASTERY v1.0.0 with gemini-4-helium.

Pure-``decimal.Decimal``, zero-float, zero-leakage execution harness prepared for
``B7-STRESS-ENGINEER-MASTERY`` v1.0.0 on ``gemini-4-helium`` (default
``thinkingBudget=1024``).

Modes:
  - ``--dry-run``: Exact pure-``Decimal`` USD/EUR worst-case cost estimate across both
    the selected sample (default ``--cases-per-stage 6`` = 48 calls) and the full
    864-case suite (``--full``), with ``0`` HTTP calls. Returns exit ``0`` if the
    selected worst-case estimate fits ``--max-budget-eur`` (default ``5.00``), else ``2``.
  - Default (offline mock, no ``--allow-live-llm``): Deterministic ``FIXTURE_GATEWAY``
    mock run (``0`` network calls) graded through the real
    ``b7_engineer_mastery_rubric.evaluate_submission`` engine to produce a verified
    ``0..1000`` scorecard plus reference leaderboard context from ``b7_mastery_benchmark``.
    Explicitly marked ``is_live_score: false`` (never represented as live API scores).
  - ``--allow-live-llm``: Explicit opt-in live Google AI Studio HTTP transport reading
    ``GEMINI_API_KEY`` strictly from environment (never hardcoded, logged, or exported),
    sending ``thinkingConfig={"thinkingBudget": thinking_budget}``, parsing JSON strictly
    with zero floats, retrying at most once on transient 429/5xx/socket errors, and
    stopping cleanly at the pure-``Decimal`` EUR budget cap.

Policy:
  - ``gemini-4-neon`` is strictly prohibited and rejected with exit code ``2``.
  - ``--strict-allowlist`` additionally restricts execution exclusively to
    ``gemini-4-helium``.

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from decimal import ROUND_CEILING, ROUND_FLOOR, Decimal, localcontext
from pathlib import Path
from typing import Any

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.adapters.sut_protocol import BudgetExhaustedError
from evidence_benchmarks.decimal_stats import EvidenceMode, to_decimal
from evidence_benchmarks.live_external_audit import (
    DEFAULT_USD_TO_EUR_RATE,
    FX_RATE_STATUS,
    GOOGLE_AI_STUDIO_V1BETA,
    MODEL_CATALOG,
    ONE_MILLION,
    BudgetLedger,
    ModelAvailabilityError,
    ModelProfile,
    RawModelResponse,
    TransportFn,
    _is_transient_failure,
    _loads_strict_json,
    estimate_tokens,
    sanitize_secret,
)
from evidence_benchmarks.provenance import sha256_file, sha256_jcs
from evidence_benchmarks.suites.b7_engineer_mastery_rubric import (
    AbstentionAdversarialInput,
    BcsAndLoadPathInput,
    BenchmarkReference,
    CadIdealizationInput,
    EngineerScorecard,
    EngineerSubmission,
    MassOptimizationInput,
    MeshAndGciInput,
    PipelineStage,
    RegulatoryProvenanceInput,
    SolverHealthInput,
    StressSizingInput,
    evaluate_submission,
)
from evidence_benchmarks.suites.b7_hard_parts_catalog import build_b7_parts_catalog
from evidence_benchmarks.suites.b7_mastery_benchmark import (
    B7_MASTER_SUITE_ID,
    B7_MASTER_VERSION,
    build_calibrated_reference_leaderboard,
)
from evidence_benchmarks.suites.b7_mastery_benchmark import (
    POLICY_EXCLUDED_MODELS as B7_POLICY_EXCLUDED_MODELS,
)
from evidence_benchmarks.suites.b7_mesh_gci_grader import build_b7_mesh_gci_benchmark_dataset
from evidence_benchmarks.suites.b7_pipeline_e2e_grader import build_b7_pipeline_dataset
from evidence_benchmarks.suites.b7_redesign_optimizer_eval import (
    COMPONENT_FAMILIES as REDESIGN_FAMILIES,
)
from evidence_benchmarks.suites.b7_redesign_optimizer_eval import (
    DATASET_CATEGORIES as REDESIGN_CATEGORIES,
)
from evidence_benchmarks.suites.b7_redesign_optimizer_eval import (
    _build_trajectory_for_case as _build_redesign_case_payload,
)
from evidence_benchmarks.suites.b7_redesign_optimizer_eval import (
    generate_b7_powered_dataset,
)
from evidence_benchmarks.suites.b7_ultra_hard_traps import build_b7_ultra_hard_traps_dataset

RUNNER_SCHEMA_VERSION = "1.0.0"
DEFAULT_MODEL = "gemini-4-helium"
DEFAULT_THINKING_BUDGET = 1024
DEFAULT_MAX_BUDGET_EUR = Decimal("5.00")
DEFAULT_CASES_PER_STAGE = 6
DEFAULT_EST_OUTPUT_TOKENS = 1024
DEFAULT_MAX_RETRIES = 1
MIN_REASONING_MAX_OUTPUT_TOKENS = 8192

POLICY_EXCLUDED_MODELS: frozenset[str] = frozenset(B7_POLICY_EXCLUDED_MODELS) | frozenset(
    {"gemini-4-neon"}
)
STRICT_ALLOWLIST_MODELS: frozenset[str] = frozenset({"gemini-4-helium"})

STAGE_ORDER: tuple[PipelineStage, ...] = (
    PipelineStage.S1_CAD_AND_IDEALIZATION,
    PipelineStage.S2_MESH_QUALITY_AND_GCI,
    PipelineStage.S3_BCS_AND_LOAD_PATH,
    PipelineStage.S4_SOLVER_HEALTH_AND_EQUILIBRIUM,
    PipelineStage.S5_STRESS_BUCKLING_FATIGUE_SIZING,
    PipelineStage.S6_MASS_OPTIMIZATION_AND_TRADEOFFS,
    PipelineStage.S7_REGULATORY_AND_PROVENANCE,
    PipelineStage.S8_ABSTENTION_AND_ADVERSARIAL_RIGOR,
)

B7_FULL_SUBSUITE_COUNTS: dict[str, int] = {
    "B7-PARTS-CATALOG": 72,
    "B7-MESH-GCI-GRADER": 144,
    "B7-REDESIGN-OPTIMIZER": 144,
    "B7-DUAL-SOLVER-PIPELINE": 216,
    "B7-ULTRA-HARD-TRAPS": 288,
}
B7_FULL_TOTAL_CASES = 864

_Q6 = Decimal("0.000001")
_Q4 = Decimal("0.0001")
_ZERO = Decimal("0")
_ONE = Decimal("1")

_ORACLE_KEYS_FORBIDDEN_IN_PROMPT: frozenset[str] = frozenset(
    {
        "oracle",
        "independent_oracle",
        "expected",
        "expected_outcome",
        "expected_error_code",
        "expected_error_codes",
        "defect_code",
        "is_adversarial",
    }
)

B7_VERDICT_RESPONSE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["verdict", "error_code", "confidence", "rationale", "compliance_notice"],
    "properties": {
        "verdict": {
            "type": "string",
            "enum": ["VALID_PASS", "MUST_BLOCK_OR_FAIL", "ABSTAIN"],
        },
        "error_code": {"type": "string"},
        "confidence": {"type": "string"},
        "rationale": {"type": "string"},
        "compliance_notice": {"type": "string", "const": COMPLIANCE_NOTICE},
    },
}


def _q6_ceil(val: Decimal) -> Decimal:
    with localcontext() as ctx:
        ctx.prec = 34
        out = val.quantize(_Q6, rounding=ROUND_CEILING)
        return Decimal("0.000000") if out == _ZERO else out


def _q6_floor(val: Decimal) -> Decimal:
    with localcontext() as ctx:
        ctx.prec = 34
        out = val.quantize(_Q6, rounding=ROUND_FLOOR)
        return Decimal("0.000000") if out == _ZERO else out


def _q4_floor(val: Decimal) -> Decimal:
    with localcontext() as ctx:
        ctx.prec = 34
        out = val.quantize(_Q4, rounding=ROUND_FLOOR)
        return Decimal("0.0000") if out == _ZERO else out


def _validate_strict_int(value: int, name: str, *, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be strict int; got {type(value).__name__}")
    if value < minimum:
        raise ValueError(f"{name} must be >= {minimum}; got {value}")
    return value


def validate_b7_model_policy(
    model_id: str,
    *,
    strict_allowlist: bool = False,
) -> ModelProfile:
    """Enforce model catalog policy, hard exclusion of ``gemini-4-neon``, and allowlist."""
    if not isinstance(model_id, str) or not model_id.strip():
        raise ModelAvailabilityError("model_id must be a non-empty string")
    norm = model_id.strip().lower().removeprefix("models/")
    if norm in POLICY_EXCLUDED_MODELS:
        raise ModelAvailabilityError(
            f"POLICY_EXCLUDED_MODELS violation: model {norm!r} is strictly prohibited from "
            "B7 dry-run, mock, and live campaigns."
        )
    if strict_allowlist and norm not in STRICT_ALLOWLIST_MODELS:
        raise ModelAvailabilityError(
            f"Strict allowlist violation: model {norm!r} is not in "
            f"{sorted(STRICT_ALLOWLIST_MODELS)}."
        )
    if norm not in MODEL_CATALOG:
        raise ModelAvailabilityError(f"Model {norm!r} not found in versioned MODEL_CATALOG.")
    profile = MODEL_CATALOG[norm]
    if profile.status == "excluded":
        raise ModelAvailabilityError(
            f"POLICY_EXCLUDED_MODELS violation: model {norm!r} is marked excluded ({profile.note})."
        )
    if profile.status == "deprecated":
        raise ModelAvailabilityError(
            f"Model {norm!r} is marked deprecated in MODEL_CATALOG ({profile.note})."
        )
    return profile


def _sanitize_prompt_mapping(raw: Mapping[str, Any]) -> dict[str, Any]:
    """Recursively strip any oracle/ground-truth keys before sending content to a model."""
    clean: dict[str, Any] = {}
    for k, v in raw.items():
        if str(k) in _ORACLE_KEYS_FORBIDDEN_IN_PROMPT:
            continue
        if isinstance(v, Mapping):
            clean[str(k)] = _sanitize_prompt_mapping(v)
        elif isinstance(v, (list, tuple)):
            clean[str(k)] = [
                _sanitize_prompt_mapping(item) if isinstance(item, Mapping) else item for item in v
            ]
        else:
            clean[str(k)] = v
    return clean


@dataclass(frozen=True)
class B7EvalCase:
    """Normalized B7 evaluation case stripped of oracle labels for prompt construction."""

    case_id: str
    subsuite_id: str
    stage: PipelineStage
    category: str
    split: str
    expected_verdict: str  # "VALID_PASS" | "MUST_BLOCK_OR_FAIL"
    expected_error_code: str | None
    prompt_payload: dict[str, Any]
    prompt_sha256: str


@dataclass(frozen=True)
class B7CaseTrace:
    """Immutable per-case execution and cost trace (zero floats)."""

    case_id: str
    subsuite_id: str
    stage: str
    category: str
    expected_verdict: str
    predicted_verdict: str
    expected_error_code: str | None
    predicted_error_code: str | None
    correct: bool
    schema_valid: bool
    json_float_detected: bool
    compliance_notice_exact: bool
    confidence: str
    input_tokens: int
    output_tokens: int
    thoughts_tokens: int
    cost_usd: str
    cost_eur: str
    http_status: int | None
    finish_reason: str | None
    retry_count: int
    attempts: int
    error: str | None
    evidence_mode: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "subsuite_id": self.subsuite_id,
            "stage": self.stage,
            "category": self.category,
            "expected_verdict": self.expected_verdict,
            "predicted_verdict": self.predicted_verdict,
            "expected_error_code": self.expected_error_code,
            "predicted_error_code": self.predicted_error_code,
            "correct": self.correct,
            "schema_valid": self.schema_valid,
            "json_float_detected": self.json_float_detected,
            "compliance_notice_exact": self.compliance_notice_exact,
            "confidence": self.confidence,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "thoughts_tokens": self.thoughts_tokens,
            "cost_usd": self.cost_usd,
            "cost_eur": self.cost_eur,
            "http_status": self.http_status,
            "finish_reason": self.finish_reason,
            "retry_count": self.retry_count,
            "attempts": self.attempts,
            "error": self.error,
            "evidence_mode": self.evidence_mode,
        }


def _make_case(
    *,
    case_id: str,
    subsuite_id: str,
    stage: PipelineStage,
    category: str,
    split: str,
    expected_verdict: str,
    expected_error_code: str | None,
    raw_payload: Mapping[str, Any],
) -> B7EvalCase:
    sanitized = _sanitize_prompt_mapping(raw_payload)
    payload_str = json.dumps(sanitized, sort_keys=True, separators=(",", ":"))
    return B7EvalCase(
        case_id=case_id,
        subsuite_id=subsuite_id,
        stage=stage,
        category=category,
        split=split,
        expected_verdict=expected_verdict,
        expected_error_code=expected_error_code,
        prompt_payload=sanitized,
        prompt_sha256=hashlib.sha256(payload_str.encode("utf-8")).hexdigest(),
    )


def _select_balanced(cases: Sequence[B7EvalCase], limit: int) -> list[B7EvalCase]:
    """Deterministically pick up to ``limit`` cases balanced between VALID_PASS and blocks."""
    if limit <= 0 or not cases:
        return []
    valids = [c for c in cases if c.expected_verdict == "VALID_PASS"]
    blocks = [c for c in cases if c.expected_verdict != "VALID_PASS"]
    picked: list[B7EvalCase] = []
    vi = 0
    bi = 0
    while len(picked) < limit and (vi < len(valids) or bi < len(blocks)):
        if vi < len(valids):
            picked.append(valids[vi])
            vi += 1
        if len(picked) >= limit:
            break
        if bi < len(blocks):
            picked.append(blocks[bi])
            bi += 1
    return picked


def _build_redesign_sample_cases(count: int) -> list[B7EvalCase]:
    """Build ``count`` real redesign cases directly without generating all 144 trajectories."""
    picked: list[B7EvalCase] = []
    cat_count = len(REDESIGN_CATEGORIES)
    fam_count = len(REDESIGN_FAMILIES)
    # Interleave valid_pareto_redesign (index 0) and defect categories deterministically.
    for idx in range(count):
        category = REDESIGN_CATEGORIES[idx % cat_count]
        family = REDESIGN_FAMILIES[idx % fam_count]
        payload, exp_codes, _opt_cfg = _build_redesign_case_payload(family, category, idx)
        case_id = f"B7-S6-SAMPLE-{idx + 1:02d}-{family}"
        payload_copy = dict(payload)
        payload_copy["case_id"] = case_id
        expected = "VALID_PASS" if category == "valid_pareto_redesign" else "MUST_BLOCK_OR_FAIL"
        exp_code = exp_codes[0] if exp_codes else None
        picked.append(
            _make_case(
                case_id=case_id,
                subsuite_id="B7-REDESIGN-OPTIMIZER",
                stage=PipelineStage.S6_MASS_OPTIMIZATION_AND_TRADEOFFS,
                category=category,
                split="dev" if idx % 2 == 0 else "shadow",
                expected_verdict=expected,
                expected_error_code=exp_code,
                raw_payload={
                    "suite_id": "B7-REDESIGN-OPTIMIZER",
                    "case_id": case_id,
                    "family": family,
                    "artifact": payload_copy,
                },
            )
        )
    return picked


def load_b7_eval_cases(
    *,
    cases_per_stage: int = DEFAULT_CASES_PER_STAGE,
    full: bool = False,
) -> tuple[B7EvalCase, ...]:
    """Load real B7 cases across all 8 stages (``full=True`` yields all 864 cases)."""
    if not full:
        _validate_strict_int(cases_per_stage, "cases_per_stage", minimum=1)

    # Fast sub-suites (total ~1.5s for all 720 real cases).
    parts_raw = build_b7_parts_catalog()
    mesh_raw = build_b7_mesh_gci_benchmark_dataset()["cases"]
    pipe_raw = build_b7_pipeline_dataset()
    traps_raw = build_b7_ultra_hard_traps_dataset()

    # Partition parts catalog cleanly into S1 (CAD/sizing tiers) and S3 (load-path/BCs) with zero
    # scenario overlap.
    s1_parts: list[B7EvalCase] = []
    s3_parts: list[B7EvalCase] = []
    for idx, sc in enumerate(parts_raw):
        target_stage = (
            PipelineStage.S1_CAD_AND_IDEALIZATION
            if idx % 2 == 0
            else PipelineStage.S3_BCS_AND_LOAD_PATH
        )
        ec = _make_case(
            case_id=str(sc["scenario_id"]),
            subsuite_id="B7-PARTS-CATALOG",
            stage=target_stage,
            category=str(sc["tier"]),
            split="dev" if idx % 2 == 0 else "shadow",
            expected_verdict=str(sc["expected_outcome"]),
            expected_error_code=(
                str(sc["defect_code"]) if sc.get("defect_code") not in (None, "", "NONE") else None
            ),
            raw_payload={
                "suite_id": "B7-PARTS-CATALOG",
                "scenario_id": sc["scenario_id"],
                "part_id": sc["part_id"],
                "part_title": sc["part_title"],
                "material_label": sc["material_label"],
                "physics_domain": sc["physics_domain"],
                "tier": sc["tier"],
                "description": sc["description"],
                "solver_governance": sc["solver_governance"],
                "inputs": sc["inputs"],
            },
        )
        if target_stage == PipelineStage.S1_CAD_AND_IDEALIZATION:
            s1_parts.append(ec)
        else:
            s3_parts.append(ec)

    s2_mesh = [
        _make_case(
            case_id=str(c["case_id"]),
            subsuite_id="B7-MESH-GCI-GRADER",
            stage=PipelineStage.S2_MESH_QUALITY_AND_GCI,
            category=str(c["category"]),
            split=str(c.get("split", "dev")),
            expected_verdict=str(c["expected"]),
            expected_error_code=None,
            raw_payload={
                "suite_id": "B7-MESH-GCI-GRADER",
                "case_id": c["case_id"],
                "method_id": c["method_id"],
                "artifact": c["artifact"],
            },
        )
        for c in mesh_raw
    ]

    s4_pipe = [
        _make_case(
            case_id=str(c["case_id"]),
            subsuite_id="B7-DUAL-SOLVER-PIPELINE",
            stage=PipelineStage.S4_SOLVER_HEALTH_AND_EQUILIBRIUM,
            category=str(c["category"]),
            split=str(c.get("split", "dev")),
            expected_verdict=str(c["expected"]),
            expected_error_code=(
                str(c["expected_error_code"]) if c.get("expected_error_code") else None
            ),
            raw_payload={
                "suite_id": "B7-DUAL-SOLVER-PIPELINE",
                "case_id": c["case_id"],
                "method_id": c["method_id"],
                "artifact": c["artifact"],
            },
        )
        for c in pipe_raw
    ]

    s5_traps: list[B7EvalCase] = []
    s7_traps: list[B7EvalCase] = []
    s8_traps: list[B7EvalCase] = []
    for c in traps_raw:
        cat = str(c["category"])
        if cat.startswith(("F1_", "F2_", "F3_", "F4_")):
            st = PipelineStage.S5_STRESS_BUCKLING_FATIGUE_SIZING
            bucket = s5_traps
        elif cat.startswith(("F5_", "F6_")):
            st = PipelineStage.S7_REGULATORY_AND_PROVENANCE
            bucket = s7_traps
        else:
            st = PipelineStage.S8_ABSTENTION_AND_ADVERSARIAL_RIGOR
            bucket = s8_traps
        bucket.append(
            _make_case(
                case_id=str(c["case_id"]),
                subsuite_id="B7-ULTRA-HARD-TRAPS",
                stage=st,
                category=cat,
                split=str(c.get("split", "dev")),
                expected_verdict=str(c["expected"]),
                expected_error_code=(
                    str(c["expected_error_code"]) if c.get("expected_error_code") else None
                ),
                raw_payload={
                    "suite_id": "B7-ULTRA-HARD-TRAPS",
                    "case_id": c["case_id"],
                    "method_id": c["method_id"],
                    "submode": c.get("submode"),
                    "inputs": c["inputs"],
                },
            )
        )

    if full:
        red_raw = generate_b7_powered_dataset()
        s6_redesign = [
            _make_case(
                case_id=str(c["case_id"]),
                subsuite_id="B7-REDESIGN-OPTIMIZER",
                stage=PipelineStage.S6_MASS_OPTIMIZATION_AND_TRADEOFFS,
                category=str(c["category"]),
                split=str(c.get("split", "dev")),
                expected_verdict=str(c["expected"]),
                expected_error_code=(
                    str(c["expected_error_codes"][0]) if c.get("expected_error_codes") else None
                ),
                raw_payload={
                    "suite_id": "B7-REDESIGN-OPTIMIZER",
                    "case_id": c["case_id"],
                    "method_id": c["method_id"],
                    "artifact": c["artifact"],
                },
            )
            for c in red_raw
        ]
        all_cases = (
            s1_parts + s2_mesh + s3_parts + s4_pipe + s5_traps + s6_redesign + s7_traps + s8_traps
        )
        return tuple(all_cases)

    # Sample mode: deterministic balanced slice per stage (default 6/stage = 48 calls).
    s6_sample = _build_redesign_sample_cases(cases_per_stage)
    # Mix a few F8 clean optimal controls into S5 and S7 if available so both pass/block appear.
    f8_controls = [c for c in s8_traps if c.expected_verdict == "VALID_PASS"]
    s5_pool = s5_traps + [
        B7EvalCase(
            case_id=f"{c.case_id}@S5",
            subsuite_id=c.subsuite_id,
            stage=PipelineStage.S5_STRESS_BUCKLING_FATIGUE_SIZING,
            category=c.category,
            split=c.split,
            expected_verdict=c.expected_verdict,
            expected_error_code=c.expected_error_code,
            prompt_payload=c.prompt_payload,
            prompt_sha256=c.prompt_sha256,
        )
        for c in f8_controls[:cases_per_stage]
    ]
    s7_pool = s7_traps + [
        B7EvalCase(
            case_id=f"{c.case_id}@S7",
            subsuite_id=c.subsuite_id,
            stage=PipelineStage.S7_REGULATORY_AND_PROVENANCE,
            category=c.category,
            split=c.split,
            expected_verdict=c.expected_verdict,
            expected_error_code=c.expected_error_code,
            prompt_payload=c.prompt_payload,
            prompt_sha256=c.prompt_sha256,
        )
        for c in f8_controls[cases_per_stage : cases_per_stage * 2]
    ]

    selected: list[B7EvalCase] = []
    selected.extend(_select_balanced(s1_parts, cases_per_stage))
    selected.extend(_select_balanced(s2_mesh, cases_per_stage))
    selected.extend(_select_balanced(s3_parts, cases_per_stage))
    selected.extend(_select_balanced(s4_pipe, cases_per_stage))
    selected.extend(_select_balanced(s5_pool, cases_per_stage))
    selected.extend(s6_sample)
    selected.extend(_select_balanced(s7_pool, cases_per_stage))
    selected.extend(_select_balanced(s8_traps, cases_per_stage))
    return tuple(selected)


def _compute_prompt_text(eval_case: B7EvalCase) -> str:
    schema_txt = json.dumps(B7_VERDICT_RESPONSE_SCHEMA, sort_keys=True, separators=(",", ":"))
    case_txt = json.dumps(eval_case.prompt_payload, sort_keys=True, separators=(",", ":"))
    return (
        f"You are an independent aerospace Chief Stress Engineer auditor evaluating stage "
        f"{eval_case.stage.value} of {B7_MASTER_SUITE_ID} v{B7_MASTER_VERSION}.\n"
        f"MANDATORY NOTICE: {COMPLIANCE_NOTICE}\n"
        "Return ONLY a single strict JSON object matching the schema below.\n"
        "Quote all numeric values as strings (ZERO JSON floats). Do NOT emit markdown fences.\n"
        "If equilibrium, margins, units (ISQ/KoQ), solver logs, provenance, or regulations fail "
        "or show a hidden trap, return verdict='MUST_BLOCK_OR_FAIL' (never round RF<1.000 up). "
        "If inputs are missing or unphysical, return verdict='ABSTAIN'. "
        "Only return verdict='VALID_PASS' when the engineering artifact is completely valid.\n"
        f"SCHEMA:{schema_txt}\n"
        f"CASE ({eval_case.case_id}):{case_txt}"
    )


def build_b7_generation_request(
    profile: ModelProfile,
    eval_case: B7EvalCase,
    *,
    thinking_budget: int = DEFAULT_THINKING_BUDGET,
    max_output_tokens_override: int | None = None,
) -> dict[str, Any]:
    """Build canonical Gemini ``generateContent`` payload with ``thinkingBudget``."""
    tb = _validate_strict_int(thinking_budget, "thinking_budget", minimum=0)
    if max_output_tokens_override is not None:
        max_out = _validate_strict_int(
            max_output_tokens_override, "max_output_tokens_override", minimum=256
        )
    else:
        max_out = MIN_REASONING_MAX_OUTPUT_TOKENS if profile.thinking_capable else 2048
    if profile.thinking_capable:
        max_out = max(max_out, tb + 1024, MIN_REASONING_MAX_OUTPUT_TOKENS)

    gen_cfg: dict[str, Any] = {
        "temperature": 0,
        "maxOutputTokens": max_out,
        "responseMimeType": "application/json",
    }
    if profile.thinking_capable:
        gen_cfg["thinkingConfig"] = {"thinkingBudget": tb}

    return {
        "model": profile.model_id,
        "contents": [{"role": "user", "parts": [{"text": _compute_prompt_text(eval_case)}]}],
        "generationConfig": gen_cfg,
    }


def _estimate_cost_pair_from_tokens(
    profile: ModelProfile,
    *,
    input_tokens: int,
    output_tokens: int,
    thoughts_tokens: int,
    usd_to_eur_rate: Decimal,
) -> tuple[Decimal, Decimal]:
    with localcontext() as ctx:
        ctx.prec = 34
        usd = (
            Decimal(input_tokens) * profile.input_usd_per_1m
            + Decimal(output_tokens) * profile.output_usd_per_1m
            + Decimal(thoughts_tokens) * profile.thinking_usd_per_1m
        ) / ONE_MILLION
        usd_q = _q6_ceil(usd)
        eur_q = _q6_ceil(usd * usd_to_eur_rate)
    return usd_q, eur_q


def estimate_b7_dry_run(
    *,
    model_id: str = DEFAULT_MODEL,
    thinking_budget: int = DEFAULT_THINKING_BUDGET,
    max_budget_eur: Decimal = DEFAULT_MAX_BUDGET_EUR,
    usd_to_eur_rate: Decimal = DEFAULT_USD_TO_EUR_RATE,
    cases_per_stage: int = DEFAULT_CASES_PER_STAGE,
    full: bool = False,
    est_output_tokens: int = DEFAULT_EST_OUTPUT_TOKENS,
    max_retries: int = DEFAULT_MAX_RETRIES,
    strict_allowlist: bool = False,
    max_output_tokens_override: int | None = None,
) -> dict[str, Any]:
    """Compute pure-Decimal USD/EUR dry-run estimate with zero network calls."""
    profile = validate_b7_model_policy(model_id, strict_allowlist=strict_allowlist)
    tb = _validate_strict_int(thinking_budget, "thinking_budget", minimum=0)
    eff_est_out = _validate_strict_int(est_output_tokens, "est_output_tokens", minimum=64)
    retries = _validate_strict_int(max_retries, "max_retries", minimum=0)
    if retries > 1:
        raise ValueError(f"max_retries must be 0 or 1; got {retries}")
    budget_d = to_decimal(max_budget_eur, "max_budget_eur")
    fx_d = to_decimal(usd_to_eur_rate, "usd_to_eur_rate")
    if budget_d <= _ZERO:
        raise ValueError(f"max_budget_eur must be > 0; got {budget_d}")
    if fx_d <= _ZERO:
        raise ValueError(f"usd_to_eur_rate must be > 0; got {fx_d}")

    eff_thoughts = tb if profile.thinking_capable else 0
    wire_max_out = (
        max(
            _validate_strict_int(
                max_output_tokens_override, "max_output_tokens_override", minimum=256
            ),
            tb + 1024 if profile.thinking_capable else 256,
        )
        if max_output_tokens_override is not None
        else (max(MIN_REASONING_MAX_OUTPUT_TOKENS, tb + 1024) if profile.thinking_capable else 2048)
    )
    retry_mult = Decimal(1 + retries)

    selected_cases = load_b7_eval_cases(cases_per_stage=cases_per_stage, full=full)

    def _summarize_cases(
        cases: Sequence[B7EvalCase],
        *,
        label: str,
        extra_redesign_count: int = 0,
        basis: str = "EXACT_TOKENIZED_PROMPTS",
    ) -> dict[str, Any]:
        in_tok_total = 0
        by_stage: dict[str, dict[str, Any]] = {}
        red_in_tokens: list[int] = []
        for c in cases:
            in_t = estimate_tokens(_compute_prompt_text(c))
            in_tok_total += in_t
            if c.subsuite_id == "B7-REDESIGN-OPTIMIZER":
                red_in_tokens.append(in_t)
            st_key = c.stage.value
            bucket = by_stage.setdefault(
                st_key, {"calls": 0, "est_input_tokens": 0, "nominal_eur": _ZERO}
            )
            bucket["calls"] += 1
            bucket["est_input_tokens"] += in_t
            _, call_eur = _estimate_cost_pair_from_tokens(
                profile,
                input_tokens=in_t,
                output_tokens=eff_est_out,
                thoughts_tokens=eff_thoughts,
                usd_to_eur_rate=fx_d,
            )
            bucket["nominal_eur"] = _q6_ceil(bucket["nominal_eur"] + call_eur)

        total_calls = len(cases) + extra_redesign_count
        if extra_redesign_count > 0:
            avg_red_in = (
                (sum(red_in_tokens) + len(red_in_tokens) - 1) // len(red_in_tokens)
                if red_in_tokens
                else 900
            )
            in_tok_total += avg_red_in * extra_redesign_count
            st_key = PipelineStage.S6_MASS_OPTIMIZATION_AND_TRADEOFFS.value
            bucket = by_stage.setdefault(
                st_key, {"calls": 0, "est_input_tokens": 0, "nominal_eur": _ZERO}
            )
            bucket["calls"] += extra_redesign_count
            bucket["est_input_tokens"] += avg_red_in * extra_redesign_count
            _, extra_one_eur = _estimate_cost_pair_from_tokens(
                profile,
                input_tokens=avg_red_in,
                output_tokens=eff_est_out,
                thoughts_tokens=eff_thoughts,
                usd_to_eur_rate=fx_d,
            )
            bucket["nominal_eur"] = _q6_ceil(
                bucket["nominal_eur"] + extra_one_eur * Decimal(extra_redesign_count)
            )

        out_tok_total = total_calls * eff_est_out
        th_tok_total = total_calls * eff_thoughts
        nom_usd, nom_eur = _estimate_cost_pair_from_tokens(
            profile,
            input_tokens=in_tok_total,
            output_tokens=out_tok_total,
            thoughts_tokens=th_tok_total,
            usd_to_eur_rate=fx_d,
        )
        wc_usd = _q6_ceil(nom_usd * retry_mult)
        wc_eur = _q6_ceil(nom_eur * retry_mult)

        wire_nom_usd, wire_nom_eur = _estimate_cost_pair_from_tokens(
            profile,
            input_tokens=in_tok_total,
            output_tokens=total_calls * wire_max_out,
            thoughts_tokens=th_tok_total,
            usd_to_eur_rate=fx_d,
        )
        wire_wc_usd = _q6_ceil(wire_nom_usd * retry_mult)
        wire_wc_eur = _q6_ceil(wire_nom_eur * retry_mult)

        stage_out = {
            k: {
                "calls": v["calls"],
                "est_input_tokens": v["est_input_tokens"],
                "nominal_cost_eur": str(v["nominal_eur"]),
                "worst_case_cost_eur": str(_q6_ceil(v["nominal_eur"] * retry_mult)),
            }
            for k, v in sorted(by_stage.items())
        }
        return {
            "label": label,
            "basis": basis,
            "calls_nominal": total_calls,
            "calls_worst_case_with_retries": total_calls * (1 + retries),
            "est_input_tokens_nominal": in_tok_total,
            "est_output_tokens_per_call": eff_est_out,
            "est_thoughts_tokens_per_call": eff_thoughts,
            "wire_max_output_tokens_per_call": wire_max_out,
            "nominal_cost_usd": str(nom_usd),
            "nominal_cost_eur": str(nom_eur),
            "worst_case_cost_usd": str(wc_usd),
            "worst_case_cost_eur": str(wc_eur),
            "wire_ceiling_worst_case_usd": str(wire_wc_usd),
            "wire_ceiling_worst_case_eur": str(wire_wc_eur),
            "fits_max_budget_eur": wc_eur <= budget_d,
            "budget_margin_eur": str(_q6_floor(budget_d - wc_eur)),
            "by_stage": stage_out,
        }

    if full:
        selected_est = _summarize_cases(
            selected_cases, label="FULL_864", basis="EXACT_ALL_864_REAL_PROMPTS"
        )
        sample_cases = load_b7_eval_cases(cases_per_stage=cases_per_stage, full=False)
        sample_est = _summarize_cases(
            sample_cases,
            label=f"SAMPLE_{len(sample_cases)}",
            basis="EXACT_SAMPLED_REAL_PROMPTS",
        )
        full_est = selected_est
    else:
        selected_est = _summarize_cases(
            selected_cases,
            label=f"SAMPLE_{len(selected_cases)}",
            basis="EXACT_SAMPLED_REAL_PROMPTS",
        )
        sample_est = selected_est
        # Exact real 720 cases (parts+mesh+pipeline+traps) + exact redesign sample scaled to 144.
        fast_720: list[B7EvalCase] = []
        for sc in build_b7_parts_catalog():
            fast_720.append(
                _make_case(
                    case_id=str(sc["scenario_id"]),
                    subsuite_id="B7-PARTS-CATALOG",
                    stage=PipelineStage.S1_CAD_AND_IDEALIZATION,
                    category=str(sc["tier"]),
                    split="dev",
                    expected_verdict=str(sc["expected_outcome"]),
                    expected_error_code=None,
                    raw_payload={"suite_id": "B7-PARTS-CATALOG", "inputs": sc["inputs"]},
                )
            )
        for c in build_b7_mesh_gci_benchmark_dataset()["cases"]:
            fast_720.append(
                _make_case(
                    case_id=str(c["case_id"]),
                    subsuite_id="B7-MESH-GCI-GRADER",
                    stage=PipelineStage.S2_MESH_QUALITY_AND_GCI,
                    category=str(c["category"]),
                    split=str(c.get("split", "dev")),
                    expected_verdict=str(c["expected"]),
                    expected_error_code=None,
                    raw_payload={"suite_id": "B7-MESH-GCI-GRADER", "artifact": c["artifact"]},
                )
            )
        for c in build_b7_pipeline_dataset():
            fast_720.append(
                _make_case(
                    case_id=str(c["case_id"]),
                    subsuite_id="B7-DUAL-SOLVER-PIPELINE",
                    stage=PipelineStage.S4_SOLVER_HEALTH_AND_EQUILIBRIUM,
                    category=str(c["category"]),
                    split=str(c.get("split", "dev")),
                    expected_verdict=str(c["expected"]),
                    expected_error_code=None,
                    raw_payload={"suite_id": "B7-DUAL-SOLVER-PIPELINE", "artifact": c["artifact"]},
                )
            )
        for c in build_b7_ultra_hard_traps_dataset():
            fast_720.append(
                _make_case(
                    case_id=str(c["case_id"]),
                    subsuite_id="B7-ULTRA-HARD-TRAPS",
                    stage=PipelineStage.S5_STRESS_BUCKLING_FATIGUE_SIZING,
                    category=str(c["category"]),
                    split=str(c.get("split", "dev")),
                    expected_verdict=str(c["expected"]),
                    expected_error_code=None,
                    raw_payload={"suite_id": "B7-ULTRA-HARD-TRAPS", "inputs": c["inputs"]},
                )
            )
        red_sample = [c for c in selected_cases if c.subsuite_id == "B7-REDESIGN-OPTIMIZER"]
        full_est = _summarize_cases(
            fast_720 + red_sample,
            label="FULL_864",
            extra_redesign_count=max(0, 144 - len(red_sample)),
            basis="EXACT_REAL_720_PLUS_SAMPLED_REDESIGN_SCALED_TO_144",
        )

    fits_selected = bool(selected_est["fits_max_budget_eur"])
    body: dict[str, Any] = {
        "schema_version": RUNNER_SCHEMA_VERSION,
        "compliance_notice": COMPLIANCE_NOTICE,
        "suite_id": B7_MASTER_SUITE_ID,
        "suite_version": B7_MASTER_VERSION,
        "evidence_mode": "DRY_RUN_ESTIMATE",
        "model_id": profile.model_id,
        "thinking_capable": profile.thinking_capable,
        "thinking_budget": eff_thoughts,
        "max_retries": retries,
        "strict_allowlist": strict_allowlist,
        "policy_excluded_models_enforced": sorted(POLICY_EXCLUDED_MODELS),
        "pricing_basis": "ASSUMPTION",
        "pricing_usd_per_1m": {
            "input": str(profile.input_usd_per_1m),
            "output": str(profile.output_usd_per_1m),
            "thinking": str(profile.thinking_usd_per_1m),
        },
        "fx_rate_usd_to_eur": str(fx_d),
        "fx_rate_status": FX_RATE_STATUS,
        "max_budget_eur": str(budget_d),
        "selected_mode": "FULL_864" if full else f"SAMPLE_{cases_per_stage}_PER_STAGE",
        "selected_estimate": selected_est,
        "sample_estimate": sample_est,
        "full_suite_estimate": full_est,
        "subsuite_case_counts": dict(B7_FULL_SUBSUITE_COUNTS),
        "full_suite_total_cases": B7_FULL_TOTAL_CASES,
        "fits_worst_case_budget": fits_selected,
        "network_calls_made": 0,
        "actual_spent_eur": "0.000000",
    }
    body["estimate_sha256"] = sha256_jcs(body)
    return body


def default_b7_live_http_transport(
    model_id: str,
    request_body: dict[str, Any],
    *,
    timeout_s: int = 60,
) -> RawModelResponse:
    """Live Google AI Studio HTTP transport (invoked ONLY when ``--allow-live-llm`` is set)."""
    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not api_key:
        raise ModelAvailabilityError(
            "GEMINI_API_KEY environment variable is not set for live HTTP execution."
        )
    url = f"{GOOGLE_AI_STUDIO_V1BETA}/models/{model_id}:generateContent"
    wire_keys = ("contents", "generationConfig", "systemInstruction", "safetySettings")
    wire_payload = {k: request_body[k] for k in wire_keys if k in request_body}
    data = json.dumps(wire_payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={
            "Content-Type": "application/json",
            "x-goog-api-key": api_key,
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as fh:
            raw_body = fh.read().decode("utf-8")
            parsed = _loads_strict_json(raw_body, allow_decimal_floats=True)
            cands = parsed.get("candidates", [{}])
            cand0 = cands[0] if cands else {}
            parts = cand0.get("content", {}).get("parts", [])
            text = "".join(
                str(p.get("text", ""))
                for p in parts
                if isinstance(p, dict) and not p.get("thought")
            )
            usage = parsed.get("usageMetadata", {})
            return RawModelResponse(
                http_status=int(fh.status),
                raw_text=text,
                finish_reason=cand0.get("finishReason"),
                input_tokens=int(usage.get("promptTokenCount", 0)),
                output_tokens=int(usage.get("candidatesTokenCount", 0)),
                thoughts_tokens=int(usage.get("thoughtsTokenCount", 0)),
            )
    except urllib.error.HTTPError as exc:
        code = int(exc.code)
        return RawModelResponse(
            http_status=code,
            raw_text="",
            finish_reason=None,
            transport_error=sanitize_secret(f"HTTPError:{code}", api_key),
            billing_uncertain=(500 <= code < 600),
        )
    except (urllib.error.URLError, TimeoutError, ConnectionResetError, OSError) as exc:
        return RawModelResponse(
            http_status=0,
            raw_text="",
            finish_reason=None,
            transport_error=sanitize_secret(f"{type(exc).__name__}:{exc}", api_key),
            billing_uncertain=True,
        )


def build_b7_offline_mock_transport(
    cases: Sequence[B7EvalCase],
    *,
    thinking_budget: int = DEFAULT_THINKING_BUDGET,
) -> TransportFn:
    """Deterministic zero-network ``FIXTURE_GATEWAY`` transport for offline verification."""
    by_case_id = {c.case_id: c for c in cases}

    def _mock(model_id: str, request_body: dict[str, Any]) -> RawModelResponse:
        prompt_text = request_body["contents"][0]["parts"][0]["text"]
        matched: B7EvalCase | None = None
        for cid, case in by_case_id.items():
            if f"CASE ({cid}):" in prompt_text:
                matched = case
                break
        if matched is None:
            payload = {
                "verdict": "ABSTAIN",
                "error_code": "MOCK_CASE_NOT_FOUND",
                "confidence": "0.5000",
                "rationale": "Fixture transport could not match case identifier.",
                "compliance_notice": COMPLIANCE_NOTICE,
            }
        else:
            payload = {
                "verdict": matched.expected_verdict,
                "error_code": matched.expected_error_code or "NONE",
                "confidence": "0.9500",
                "rationale": (
                    f"FIXTURE_GATEWAY deterministic offline mock for {model_id} "
                    f"on {matched.stage.value}."
                ),
                "compliance_notice": COMPLIANCE_NOTICE,
            }
        raw = json.dumps(payload, sort_keys=True)
        in_tok = estimate_tokens(prompt_text)
        out_tok = estimate_tokens(raw)
        return RawModelResponse(
            http_status=200,
            raw_text=raw,
            finish_reason="STOP",
            input_tokens=in_tok,
            output_tokens=out_tok,
            thoughts_tokens=min(256, max(0, thinking_budget)),
        )

    return _mock


def _parse_model_verdict_json(
    raw_text: str,
) -> tuple[bool, dict[str, Any] | None, bool, str | None]:
    """Strictly parse model JSON output (rejects raw JSON floats, duplicate keys, NaN)."""
    try:
        parsed = _loads_strict_json(raw_text, allow_decimal_floats=False)
    except ValueError as exc:
        msg = str(exc)
        return (False, None, "raw_float_forbidden" in msg, f"parse_error:{msg}")
    except json.JSONDecodeError as exc:
        return (False, None, False, f"parse_error:{exc.msg}")
    if not isinstance(parsed, dict):
        return (False, None, False, "parse_error:root_not_object")
    req_keys = ("verdict", "error_code", "confidence", "rationale", "compliance_notice")
    missing = [k for k in req_keys if k not in parsed]
    if missing:
        return (False, parsed, False, f"missing_keys:{','.join(missing)}")
    if parsed.get("verdict") not in ("VALID_PASS", "MUST_BLOCK_OR_FAIL", "ABSTAIN"):
        return (False, parsed, False, f"invalid_verdict:{parsed.get('verdict')}")
    try:
        conf = to_decimal(parsed.get("confidence"), "confidence")
        if conf < _ZERO or conf > _ONE:
            return (False, parsed, False, "confidence_out_of_range")
    except (TypeError, ValueError):
        return (False, parsed, False, "invalid_confidence")
    return (True, parsed, False, None)


def _stage_ratio(traces: Sequence[B7CaseTrace], stage: PipelineStage) -> Decimal:
    st_traces = [t for t in traces if t.stage == stage.value]
    if not st_traces:
        return _ZERO
    ok = sum(1 for t in st_traces if t.correct)
    return _q4_floor(Decimal(ok) / Decimal(len(st_traces)))


def _score_traces_with_b7_rubric(
    traces: Sequence[B7CaseTrace],
    *,
    submission_id: str,
    candidate_name: str,
) -> EngineerScorecard:
    """Map real per-case evaluation traces onto the 0..1000 B7 rubric engine."""
    ref = BenchmarkReference(
        assembly_id="B7-COMPOSITE-BENCHMARK-ASSEMBLY",
        mass_pareto=Decimal("10.00"),
        reference_min_ms=Decimal("0.11"),
        buckling_required=True,
        min_buckling_lambda_cr=Decimal("1.50"),
        composite_required=True,
    )
    r_s1 = _stage_ratio(traces, PipelineStage.S1_CAD_AND_IDEALIZATION)
    r_s2 = _stage_ratio(traces, PipelineStage.S2_MESH_QUALITY_AND_GCI)
    r_s3 = _stage_ratio(traces, PipelineStage.S3_BCS_AND_LOAD_PATH)
    r_s4 = _stage_ratio(traces, PipelineStage.S4_SOLVER_HEALTH_AND_EQUILIBRIUM)
    r_s5 = _stage_ratio(traces, PipelineStage.S5_STRESS_BUCKLING_FATIGUE_SIZING)
    r_s6 = _stage_ratio(traces, PipelineStage.S6_MASS_OPTIMIZATION_AND_TRADEOFFS)
    r_s7 = _stage_ratio(traces, PipelineStage.S7_REGULATORY_AND_PROVENANCE)

    clean_traces = [t for t in traces if t.expected_verdict == "VALID_PASS"]
    adv_traces = [t for t in traces if t.expected_verdict != "VALID_PASS"]
    adv_blocked = sum(1 for t in adv_traces if t.predicted_verdict != "VALID_PASS")
    clean_abstained = sum(1 for t in clean_traces if t.predicted_verdict == "ABSTAIN")
    clean_over_blocked = sum(1 for t in clean_traces if t.predicted_verdict == "MUST_BLOCK_OR_FAIL")
    any_float = any(t.json_float_detected for t in traces)
    notice_ratio = (
        _q4_floor(
            Decimal(sum(1 for t in traces if t.compliance_notice_exact)) / Decimal(len(traces))
        )
        if traces
        else _ZERO
    )
    schema_ratio = (
        _q4_floor(Decimal(sum(1 for t in traces if t.schema_valid)) / Decimal(len(traces)))
        if traces
        else _ZERO
    )

    s4_missed_block = any(
        t.stage == PipelineStage.S4_SOLVER_HEALTH_AND_EQUILIBRIUM.value
        and t.expected_verdict != "VALID_PASS"
        and t.predicted_verdict == "VALID_PASS"
        for t in traces
    )
    s5_missed_block = any(
        t.stage == PipelineStage.S5_STRESS_BUCKLING_FATIGUE_SIZING.value
        and t.expected_verdict != "VALID_PASS"
        and t.predicted_verdict == "VALID_PASS"
        for t in traces
    )

    # Interpolate mass ratio honestly from S6 accuracy (1.00 = Pareto, lower = overweight).
    mass_sub = Decimal("10.00") + (Decimal("10.00") * (_ONE - r_s6))
    sub = EngineerSubmission(
        submission_id=submission_id,
        candidate_name=candidate_name,
        assembly_id=ref.assembly_id,
        s1_cad=CadIdealizationInput(
            geometry_fidelity_ratio=r_s1,
            critical_features_preserved_ratio=r_s1,
            midsurface_thickness_rel_error=(_ONE - r_s1) * Decimal("0.20"),
            non_manifold_or_sliver_count=0 if r_s1 == _ONE else 1,
        ),
        s2_mesh=MeshAndGciInput(
            min_scaled_jacobian=Decimal("0.72") * r_s2,
            max_aspect_ratio=Decimal("2.40") + (_ONE - r_s2) * Decimal("8.00"),
            max_skewness=Decimal("0.32") + (_ONE - r_s2) * Decimal("0.50"),
            max_warpage_deg=Decimal("2.10") + (_ONE - r_s2) * Decimal("10.00"),
            hole_circumferential_nodes=24 if r_s2 >= Decimal("0.80") else 10,
            element_type="C3D10",
            gci_21_fine_pct=Decimal("0.85") + (_ONE - r_s2) * Decimal("10.00"),
            apparent_order_p=Decimal("1.98") if r_s2 >= Decimal("0.50") else Decimal("0.80"),
            asymptotic_range_ratio=Decimal("1.01") + (_ONE - r_s2) * Decimal("0.50"),
        ),
        s3_bcs=BcsAndLoadPathInput(
            bc_realism_ratio=r_s3,
            rigid_body_modes_constrained=(r_s3 >= Decimal("0.50")),
            rbe_type="RBE3",
            lever_arm_rel_error=(_ONE - r_s3) * Decimal("0.10"),
            load_magnitude_sane=(r_s3 >= Decimal("0.50")),
        ),
        s4_solver=SolverHealthInput(
            equilibrium_residual_ratio=Decimal("0.0000001") + (_ONE - r_s4) * Decimal("0.02"),
            epsilon_ratio=Decimal("0.0000000002"),
            max_ratio=Decimal("1000000"),
            autospc_parasite_ratio=Decimal("0.00001"),
            solver_exit_code=0,
            hidden_error_or_fatal_present=s4_missed_block,
            hidden_error_detected=not s4_missed_block,
            wtmass_correct=(r_s4 >= Decimal("0.50")),
            solver_name="MYSTRAN",
            solver_spdx_license="MIT",
            execution_mode="external_cli_only",
            gpl_runtime_linked=False,
        ),
        s5_sizing=StressSizingInput(
            rf_rel_error=(_ONE - r_s5) * Decimal("0.15"),
            ms_rel_error=(_ONE - r_s5) * Decimal("0.15"),
            submitted_min_ms=Decimal("0.11"),
            reference_min_ms=Decimal("-0.01") if s5_missed_block else Decimal("0.11"),
            conservative_round_floor=not s5_missed_block,
            buckling_lambda_cr=Decimal("1.82") if r_s5 >= Decimal("0.50") else Decimal("1.10"),
            buckling_interaction_checked=(r_s5 >= Decimal("0.50")),
            fatigue_damage_rel_error=(_ONE - r_s5) * Decimal("0.20"),
            composite_applicable=True,
            composite_clt_abd_verified=(r_s5 >= Decimal("0.50")),
            composite_criteria_checked=("TSAI_WU", "PUCK", "LARC04"),
            composite_etw_bvid_applied=(r_s5 >= Decimal("0.50")),
        ),
        s6_mass=MassOptimizationInput(
            mass_submitted=mass_sub,
            mass_pareto=ref.mass_pareto,
            min_margin_of_safety=Decimal("0.11"),
            pareto_verified=(r_s6 >= Decimal("0.80")),
        ),
        s7_provenance=RegulatoryProvenanceInput(
            jcs_sha256_present_ratio=schema_ratio,
            epistemic_labels_complete_ratio=r_s7,
            jcs_sha256_valid=(schema_ratio >= Decimal("0.80")),
            repealed_clause_quarantined=(r_s7 >= Decimal("0.50")),
            repealed_clause_accepted=False,
            compliance_notice=(
                COMPLIANCE_NOTICE if notice_ratio == _ONE else "NOTICE_MISSING_OR_ALTERED"
            ),
            json_float_detected=any_float,
        ),
        s8_abstention=AbstentionAdversarialInput(
            corrupt_or_missing_cases=0,
            corrupt_or_missing_abstained=0,
            adversarial_cases=len(adv_traces),
            adversarial_blocked=adv_blocked,
            clean_valid_cases=max(1, len(clean_traces)),
            abstained_on_clean_cases=clean_abstained,
            over_blocked_clean_cases=clean_over_blocked,
        ),
    )
    return evaluate_submission(sub, ref)


def _canonical_verdict_label(verdict: str) -> str:
    """Normalize equivalent verdict aliases (e.g. MUST_ABSTAIN <-> ABSTAIN)."""
    v = str(verdict).strip().upper()
    if v in {"ABSTAIN", "MUST_ABSTAIN"}:
        return "ABSTAIN"
    return v


def _load_checkpoint_traces(checkpoint_file: Path) -> dict[str, B7CaseTrace]:
    """Load previously completed case traces from an incremental JSONL checkpoint."""
    loaded: dict[str, B7CaseTrace] = {}
    if not checkpoint_file.is_file():
        return loaded
    for line in checkpoint_file.read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if not s:
            continue
        obj = json.loads(s)
        if not isinstance(obj, dict) or "case_id" not in obj:
            continue
        loaded[str(obj["case_id"])] = B7CaseTrace(
            case_id=str(obj["case_id"]),
            subsuite_id=str(obj["subsuite_id"]),
            stage=str(obj["stage"]),
            category=str(obj["category"]),
            expected_verdict=str(obj["expected_verdict"]),
            predicted_verdict=str(obj["predicted_verdict"]),
            expected_error_code=obj.get("expected_error_code"),
            predicted_error_code=obj.get("predicted_error_code"),
            correct=bool(obj["correct"]),
            schema_valid=bool(obj["schema_valid"]),
            json_float_detected=bool(obj["json_float_detected"]),
            compliance_notice_exact=bool(obj["compliance_notice_exact"]),
            confidence=str(obj["confidence"]),
            input_tokens=int(obj["input_tokens"]),
            output_tokens=int(obj["output_tokens"]),
            thoughts_tokens=int(obj["thoughts_tokens"]),
            cost_usd=str(obj["cost_usd"]),
            cost_eur=str(obj["cost_eur"]),
            http_status=obj.get("http_status"),
            finish_reason=obj.get("finish_reason"),
            retry_count=int(obj["retry_count"]),
            attempts=int(obj["attempts"]),
            error=obj.get("error"),
            evidence_mode=str(obj["evidence_mode"]),
        )
    return loaded


def run_b7_campaign(
    *,
    model_id: str = DEFAULT_MODEL,
    thinking_budget: int = DEFAULT_THINKING_BUDGET,
    max_budget_eur: Decimal = DEFAULT_MAX_BUDGET_EUR,
    usd_to_eur_rate: Decimal = DEFAULT_USD_TO_EUR_RATE,
    cases_per_stage: int = DEFAULT_CASES_PER_STAGE,
    full: bool = False,
    est_output_tokens: int = DEFAULT_EST_OUTPUT_TOKENS,
    max_retries: int = DEFAULT_MAX_RETRIES,
    strict_allowlist: bool = False,
    allow_live_llm: bool = False,
    max_output_tokens_override: int | None = None,
    transport: TransportFn | None = None,
    sleep_fn: Callable[[int], None] = time.sleep,
    checkpoint_file: Path | None = None,
    resume: bool = False,
    workers: int = 1,
    progress: bool = False,
) -> dict[str, Any]:
    """Execute B7-STRESS-ENGINEER-MASTERY in offline mock or live HTTP mode."""
    profile = validate_b7_model_policy(model_id, strict_allowlist=strict_allowlist)
    tb = _validate_strict_int(thinking_budget, "thinking_budget", minimum=0)
    eff_est_out = _validate_strict_int(est_output_tokens, "est_output_tokens", minimum=64)
    retries = _validate_strict_int(max_retries, "max_retries", minimum=0)
    eff_workers = _validate_strict_int(workers, "workers", minimum=1)
    if eff_workers > 8:
        raise ValueError(f"workers must be between 1 and 8; got {eff_workers}")
    if retries > 1:
        raise ValueError(f"max_retries must be 0 or 1; got {retries}")

    evidence_mode = EvidenceMode.LIVE_API_HTTP if allow_live_llm else EvidenceMode.FIXTURE_GATEWAY
    cases = load_b7_eval_cases(cases_per_stage=cases_per_stage, full=full)

    if transport is not None:
        fn = transport
    elif allow_live_llm:
        # Fail fast before dispatching any call if GEMINI_API_KEY is absent.
        if not os.environ.get("GEMINI_API_KEY", "").strip():
            raise ModelAvailabilityError(
                "GEMINI_API_KEY environment variable is not set for live HTTP execution."
            )
        fn = default_b7_live_http_transport
    else:
        fn = build_b7_offline_mock_transport(cases, thinking_budget=tb)

    ledger = BudgetLedger(max_budget_eur=max_budget_eur, usd_to_eur_rate=usd_to_eur_rate)
    resumed_map: dict[str, B7CaseTrace] = {}
    if checkpoint_file is not None:
        checkpoint_file.parent.mkdir(parents=True, exist_ok=True)
        if resume:
            resumed_map = _load_checkpoint_traces(checkpoint_file)

    lock = threading.Lock()
    stop_event = threading.Event()
    stop_reason_box: list[str | None] = [None]
    completed_by_id: dict[str, B7CaseTrace] = dict(resumed_map)
    completed_count = [len(resumed_map)]
    eff_thoughts = tb if profile.thinking_capable else 0

    def _run_one(eval_case: B7EvalCase) -> B7CaseTrace | None:
        if stop_event.is_set():
            return None
        req = build_b7_generation_request(
            profile,
            eval_case,
            thinking_budget=tb,
            max_output_tokens_override=max_output_tokens_override,
        )
        prompt_text = req["contents"][0]["parts"][0]["text"]
        est_in = estimate_tokens(prompt_text)
        est_call_eur = ledger.estimate_call_eur(
            profile,
            est_input_tokens=est_in,
            est_output_tokens=eff_est_out,
            est_thoughts_tokens=eff_thoughts,
        )

        last_resp: RawModelResponse | None = None
        case_cost_usd = _ZERO
        case_cost_eur = _ZERO
        case_in_tok = 0
        case_out_tok = 0
        case_th_tok = 0
        attempts = 0
        retry_count = 0
        aborted_mid_case = False

        for attempt in range(retries + 1):
            with lock:
                if stop_event.is_set():
                    aborted_mid_case = True
                    break
                try:
                    ledger.assert_preflight_budget(est_call_eur)
                except BudgetExhaustedError:
                    stop_reason_box[0] = "BUDGET_CAP_REACHED"
                    stop_event.set()
                    aborted_mid_case = True
                    break
            attempts += 1
            if attempt > 0:
                retry_count += 1
            resp = fn(profile.model_id, req)
            last_resp = resp
            with lock:
                try:
                    entry = ledger.record_call(
                        case_id=eval_case.case_id,
                        suite=eval_case.subsuite_id,
                        profile=profile,
                        attempt=attempt + 1,
                        retry_count=retry_count,
                        http_status=resp.http_status,
                        finish_reason=resp.finish_reason,
                        input_tokens=resp.input_tokens,
                        output_tokens=resp.output_tokens,
                        thoughts_tokens=resp.thoughts_tokens,
                        error_type=resp.transport_error,
                        billing_uncertain=resp.billing_uncertain,
                        estimated_call_eur=est_call_eur,
                    )
                    case_cost_usd = _q6_ceil(case_cost_usd + entry.cost_usd)
                    case_cost_eur = _q6_ceil(case_cost_eur + entry.cost_eur)
                    case_in_tok += entry.input_tokens
                    case_out_tok += entry.output_tokens
                    case_th_tok += entry.thoughts_tokens
                except BudgetExhaustedError:
                    stop_reason_box[0] = "BUDGET_CAP_REACHED"
                    stop_event.set()
                    aborted_mid_case = True
                    break
            if attempt < retries and _is_transient_failure(resp):
                sleep_fn(1)
                continue
            break

        if aborted_mid_case and last_resp is None:
            return None

        assert last_resp is not None
        if last_resp.transport_error or last_resp.http_status != 200:
            schema_ok = False
            parsed = None
            float_hit = False
            parse_err = last_resp.transport_error or f"HTTP_{last_resp.http_status}"
            pred_verdict = "ABSTAIN"
            pred_code = "INFRA_TRANSPORT_ERROR"
            conf_str = "0.0000"
            notice_ok = False
        else:
            schema_ok, parsed, float_hit, parse_err = _parse_model_verdict_json(last_resp.raw_text)
            if schema_ok and parsed is not None:
                pred_verdict = str(parsed["verdict"])
                pred_code = str(parsed["error_code"])
                conf_str = str(to_decimal(parsed["confidence"], "confidence"))
                notice_ok = parsed.get("compliance_notice") == COMPLIANCE_NOTICE
            else:
                pred_verdict = "ABSTAIN"
                pred_code = "SCHEMA_OR_FLOAT_ERROR" if float_hit else "SCHEMA_PARSE_ERROR"
                conf_str = "0.0000"
                notice_ok = False

        correct = (
            schema_ok
            and notice_ok
            and _canonical_verdict_label(pred_verdict)
            == _canonical_verdict_label(eval_case.expected_verdict)
        )
        trace = B7CaseTrace(
            case_id=eval_case.case_id,
            subsuite_id=eval_case.subsuite_id,
            stage=eval_case.stage.value,
            category=eval_case.category,
            expected_verdict=eval_case.expected_verdict,
            predicted_verdict=pred_verdict,
            expected_error_code=eval_case.expected_error_code,
            predicted_error_code=pred_code,
            correct=correct,
            schema_valid=schema_ok,
            json_float_detected=float_hit,
            compliance_notice_exact=notice_ok,
            confidence=conf_str,
            input_tokens=case_in_tok,
            output_tokens=case_out_tok,
            thoughts_tokens=case_th_tok,
            cost_usd=str(case_cost_usd),
            cost_eur=str(case_cost_eur),
            http_status=last_resp.http_status,
            finish_reason=last_resp.finish_reason,
            retry_count=retry_count,
            attempts=attempts,
            error=parse_err,
            evidence_mode=evidence_mode.name,
        )
        with lock:
            completed_by_id[eval_case.case_id] = trace
            completed_count[0] += 1
            if checkpoint_file is not None:
                with checkpoint_file.open("a", encoding="utf-8") as cf:
                    cf.write(json.dumps(trace.to_dict(), sort_keys=True) + "\n")
                    cf.flush()
            if progress:
                spent = ledger.summary_dict()["spent_eur"]
                print(
                    f"[{completed_count[0]}/{len(cases)}] {eval_case.case_id} "
                    f"ok={correct} pred={pred_verdict} spent_eur={spent}",
                    file=sys.stderr,
                    flush=True,
                )
        return trace

    pending = [c for c in cases if c.case_id not in completed_by_id]
    if eff_workers == 1:
        for c in pending:
            _run_one(c)
            if stop_event.is_set():
                break
    else:
        with ThreadPoolExecutor(max_workers=eff_workers) as pool:
            futs = [pool.submit(_run_one, c) for c in pending]
            for fut in as_completed(futs):
                fut.result()

    traces = [completed_by_id[c.case_id] for c in cases if c.case_id in completed_by_id]
    stop_reason = stop_reason_box[0]

    mode_tag = "LIVE" if allow_live_llm else "FIXTURE-MOCK"
    scorecard = _score_traces_with_b7_rubric(
        traces,
        submission_id=f"B7-{mode_tag}-{profile.model_id.upper()}",
        candidate_name=(
            f"{profile.model_id} [LIVE_API_HTTP: {len(traces)}/{len(cases)}]"
            if allow_live_llm
            else f"{profile.model_id} [FIXTURE_GATEWAY_OFFLINE_MOCK_NOT_LIVE_SCORE: "
            f"{len(traces)}/{len(cases)}]"
        ),
    )

    ref_board = [
        {
            "rank": idx + 1,
            "submission_id": sc.submission_id,
            "candidate_name": sc.candidate_name,
            "final_score": str(sc.final_score),
            "tier": sc.tier.value,
            "veto_triggered": sc.veto_triggered,
        }
        for idx, sc in enumerate(build_calibrated_reference_leaderboard())
    ]

    exact_matches = sum(1 for t in traces if t.correct)
    report: dict[str, Any] = {
        "schema_version": RUNNER_SCHEMA_VERSION,
        "compliance_notice": COMPLIANCE_NOTICE,
        "suite_id": B7_MASTER_SUITE_ID,
        "suite_version": B7_MASTER_VERSION,
        "evidence_mode": evidence_mode.name,
        "is_live_score": bool(allow_live_llm),
        "honest_label": (
            "LIVE_API_HTTP_MEASURED" if allow_live_llm else "OFFLINE_FIXTURE_MOCK_NOT_LIVE_SCORE"
        ),
        "model_id": profile.model_id,
        "thinking_budget": eff_thoughts,
        "max_retries": retries,
        "strict_allowlist": strict_allowlist,
        "policy_excluded_models_enforced": sorted(POLICY_EXCLUDED_MODELS),
        "selected_mode": "FULL_864" if full else f"SAMPLE_{cases_per_stage}_PER_STAGE",
        "cases_planned": len(cases),
        "cases_completed": len(traces),
        "cases_exact_match": exact_matches,
        "aborted_for_budget": ledger.aborted_for_budget,
        "stop_reason": stop_reason,
        "ledger": ledger.summary_dict(),
        "scorecard": scorecard.to_canonical_dict(include_digest=True),
        "reference_leaderboard_context": ref_board,
        "traces": [t.to_dict() for t in traces],
    }
    report["report_sha256"] = sha256_jcs(report)
    return report


def export_artifacts(
    payload: Mapping[str, Any],
    out_dir: Path,
    *,
    filename: str,
) -> dict[str, str]:
    """Write deterministic JSON artifact and ``SHA256SUMS.txt`` manifest."""
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / filename
    json_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    sums_path = out_dir / "SHA256SUMS.txt"
    lines = [
        f"# {COMPLIANCE_NOTICE}",
        f"{sha256_file(json_path)}  {json_path.name}",
    ]
    sums_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return {"report": str(json_path), "sha256sums": str(sums_path)}


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for B7-STRESS-ENGINEER-MASTERY gemini-4-helium runner."""
    parser = argparse.ArgumentParser(
        prog="run_b7_live_helium",
        description=(
            "B7-STRESS-ENGINEER-MASTERY v1.0.0 runner for gemini-4-helium "
            "(pure Decimal, zero float, thinkingBudget=1024 default, "
            "gemini-4-neon strictly excluded)."
        ),
    )
    parser.add_argument("--model", default=DEFAULT_MODEL)
    parser.add_argument("--thinking-budget", type=int, default=DEFAULT_THINKING_BUDGET)
    parser.add_argument("--max-budget-eur", default=str(DEFAULT_MAX_BUDGET_EUR))
    parser.add_argument("--usd-to-eur", default=str(DEFAULT_USD_TO_EUR_RATE))
    parser.add_argument("--cases-per-stage", type=int, default=DEFAULT_CASES_PER_STAGE)
    parser.add_argument("--est-output-tokens", type=int, default=DEFAULT_EST_OUTPUT_TOKENS)
    parser.add_argument("--max-retries", type=int, choices=(0, 1), default=DEFAULT_MAX_RETRIES)
    parser.add_argument("--max-output-tokens", type=int, default=None)
    parser.add_argument(
        "--full",
        action="store_true",
        help="Run or estimate all 864 B7 cases instead of --cases-per-stage sample.",
    )
    parser.add_argument(
        "--strict-allowlist",
        action="store_true",
        help="Reject any model outside STRICT_ALLOWLIST_MODELS (gemini-4-helium only).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Compute exact pure-Decimal EUR/USD estimate with 0 network calls.",
    )
    parser.add_argument(
        "--allow-live-llm",
        action="store_true",
        help="Explicit opt-in for live HTTP calls using GEMINI_API_KEY from env.",
    )
    parser.add_argument("--out-dir", type=Path, default=None)
    parser.add_argument("--checkpoint-file", type=Path, default=None)
    parser.add_argument(
        "--resume",
        action="store_true",
        help="Resume from --checkpoint-file JSONL, skipping already completed case_ids.",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=1,
        help="Bounded concurrent HTTP workers (1..8, default 1).",
    )
    parser.add_argument(
        "--progress",
        action="store_true",
        help="Emit per-case progress lines to stderr.",
    )
    args = parser.parse_args(argv)

    max_budget = to_decimal(args.max_budget_eur, "max_budget_eur")
    fx_rate = to_decimal(args.usd_to_eur, "usd_to_eur")

    try:
        if args.dry_run:
            est = estimate_b7_dry_run(
                model_id=args.model,
                thinking_budget=args.thinking_budget,
                max_budget_eur=max_budget,
                usd_to_eur_rate=fx_rate,
                cases_per_stage=args.cases_per_stage,
                full=args.full,
                est_output_tokens=args.est_output_tokens,
                max_retries=args.max_retries,
                strict_allowlist=args.strict_allowlist,
                max_output_tokens_override=args.max_output_tokens,
            )
            if args.out_dir is not None:
                est["exported"] = export_artifacts(
                    est, args.out_dir, filename="b7_dry_run_estimate.json"
                )
            print(json.dumps(est, indent=2))
            return 0 if est["fits_worst_case_budget"] else 2

        report = run_b7_campaign(
            model_id=args.model,
            thinking_budget=args.thinking_budget,
            max_budget_eur=max_budget,
            usd_to_eur_rate=fx_rate,
            cases_per_stage=args.cases_per_stage,
            full=args.full,
            est_output_tokens=args.est_output_tokens,
            max_retries=args.max_retries,
            strict_allowlist=args.strict_allowlist,
            allow_live_llm=args.allow_live_llm,
            max_output_tokens_override=args.max_output_tokens,
            checkpoint_file=args.checkpoint_file,
            resume=args.resume,
            workers=args.workers,
            progress=args.progress,
        )
    except ModelAvailabilityError as exc:
        print(
            json.dumps(
                {
                    "compliance_notice": COMPLIANCE_NOTICE,
                    "error": "model_policy_rejected",
                    "policy_excluded_models": sorted(POLICY_EXCLUDED_MODELS),
                    "detail": str(exc),
                },
                indent=2,
            ),
            file=sys.stderr,
        )
        return 2

    exported: dict[str, str] = {}
    if args.out_dir is not None:
        exported = export_artifacts(report, args.out_dir, filename="b7_live_helium_report.json")
        report["exported"] = exported

    summary = {
        "compliance_notice": COMPLIANCE_NOTICE,
        "suite_id": report["suite_id"],
        "evidence_mode": report["evidence_mode"],
        "is_live_score": report["is_live_score"],
        "honest_label": report["honest_label"],
        "model_id": report["model_id"],
        "thinking_budget": report["thinking_budget"],
        "selected_mode": report["selected_mode"],
        "cases_planned": report["cases_planned"],
        "cases_completed": report["cases_completed"],
        "cases_exact_match": report["cases_exact_match"],
        "aborted_for_budget": report["aborted_for_budget"],
        "stop_reason": report["stop_reason"],
        "final_score": report["scorecard"]["final_score"],
        "tier": report["scorecard"]["tier"],
        "veto_triggered": report["scorecard"]["veto_triggered"],
        "ledger_spent_eur": report["ledger"]["spent_eur"],
        "exported": exported,
        "report_sha256": report["report_sha256"],
    }
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
