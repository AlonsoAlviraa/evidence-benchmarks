"""Pure-Decimal Blind Human CVE Calibration Engine (H=0, R >= 2, zero-float).

Implements the pre-registered B5 blind human calibration protocol for Stress / CVE
engineers (Part 21J / DER equivalent):
  1. Strict zero-float JSON ingestion and H=0 blinding firewall (forbids exposure of
     author Chain-of-Thought, reasoning traces, SUT verdicts, or oracle hints).
  2. Multi-rater (R >= 2) observed agreement Po, Cohen/Conger kappa, and Gwet's AC1
     with deterministic SHA-256-seeded bootstrap 95% confidence intervals via
     ``decimal_stats.py``.
  3. Human consensus derivation (with immutable pre-adjudication SHA-256 audit digest
     and optional documented adjudication overrides).
  4. Coupled anti-Goodhart scoring (``URUP_human_consensus`` on critical safety
     negative-margin defects and ``over_block_golden_rate``) via ``decimal_stats.py``.
  5. Pre-registered conjunctive calibration gates:
     - ``AC1_inter_cve >= 0.8000``
     - ``kappa_inter_cve >= 0.7000``
     - ``URUP_human_consensus == 0.0000`` on ``CRITICAL_SAFETY_NEGATIVE_MARGIN`` defects
     - ``over_block_golden_rate <= 0.1000``
     - (When SUT verdicts are provided) ``AC1(SUT, CVE_consensus) >= 0.7500``

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import html
import json
import re
import unicodedata
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from decimal import ROUND_CEILING, Decimal
from enum import StrEnum
from pathlib import Path
from typing import Any

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.decimal_stats import (
    ONE,
    ZERO,
    CaseEvaluationRecord,
    CoupledBenchmarkMetrics,
    EvidenceMode,
    ExpectedOutcome,
    InterRaterAgreementMetrics,
    PredictedVerdict,
    SeedMode,
    clopper_pearson_interval,
    compute_coupled_metrics,
    compute_inter_rater_agreement,
    to_decimal,
)
from evidence_benchmarks.integrity_auditor import ORACLE_LEAK_TOKENS
from evidence_benchmarks.provenance import sha256_jcs

_KEY_NORM_RE = re.compile(r"[^a-z0-9]+")

# Strict H=0 blinding firewall tokens (author CoT, reasoning traces, SUT outputs)
H0_FORBIDDEN_EXACT_KEYS: frozenset[str] = frozenset(
    {
        "cot",
        "author_cot",
        "author_rationale",
        "author_thoughts",
        "author_scratchpad",
        "author_explanation",
        "model_rationale",
        "model_reasoning",
        "sut_rationale",
        "chain_of_thought",
        "reasoning",
        "reasoning_content",
        "reasoning_summary",
        "reasoning_trace",
        "reasoning_chain",
        "thought",
        "thought_process",
        "thoughts",
        "thoughts_tokens",
        "thinking",
        "deliberation",
        "rationale",
        "monologue",
        "internal_monologue",
        "scratchpad",
        "sut_verdict",
        "sut_gate_action",
        "sut_decision",
        "sut_action",
        "sut_confidence",
        "sut_output",
        "sut_response",
        "model_verdict",
        "model_prediction",
        "llm_verdict",
        "agent_verdict",
        "predicted_verdict",
        "is_safety_block",
    }
)

H0_FORBIDDEN_SUBSTRINGS: tuple[str, ...] = (
    "chain_of_thought",
    "reasoning_trace",
    "reasoning_steps",
    "_reasoning",
    "reasoning_",
    "author_reasoning",
    "author_rationale",
    "author_thought",
    "author_explanation",
    "scratchpad",
    "internal_thought",
    "hidden_thought",
    "thought",
    "_thought",
    "thought_",
    "thinking",
    "deliberation",
    "monologue",
    "cot_summary",
    "cot_trace",
    "_cot",
    "cot_",
    "sut_verdict",
    "sut_gate_action",
    "sut_decision",
    "author_cot",
    "thought_process",
    "internal_monologue",
    "_rationale",
    "model_verdict",
    "model_prediction",
    "model_output",
    "model_response",
    "llm_verdict",
    "llm_explanation",
    "llm_output",
    "llm_prediction",
    "llm_response",
    "agent_verdict",
    "agent_output",
    "agent_prediction",
    "agent_response",
    "predicted_verdict",
    "sut_explanation",
    "sut_output",
    "sut_response",
    "sut_action",
    "sut_confidence",
    "_explanation",
)
_H0_FORBIDDEN_KEY_PREFIXES: tuple[str, ...] = (
    "thinking",
    "cot_",
    "thought_",
    "reasoning_",
    "deliberation_",
    "monologue_",
    "scratchpad_",
    "rationale_",
)
_H0_FORBIDDEN_KEY_SUFFIXES: tuple[str, ...] = (
    "_cot",
    "_thought",
    "_thoughts",
    "_thinking",
    "_reasoning",
    "_deliberation",
    "_monologue",
    "_scratchpad",
    "_rationale",
)

_H0_TAG_NAMES: tuple[str, ...] = (
    "thought",
    "thoughts",
    "thinking",
    "think",
    "scratchpad",
    "cot",
    "chain_of_thought",
    "reasoning",
    "reasoning_trace",
    "internal_monologue",
    "deliberation",
    "monologue",
    "rationale",
    "author_cot",
    "author_rationale",
    "hidden_thought",
)
_H0_VALUE_COT_TAG_RE = re.compile(
    r"<\s*/?\s*(?:" + "|".join(_H0_TAG_NAMES) + r")\b[^>]*>",
    re.IGNORECASE,
)
_H0_SPLIT_TAG_RE = re.compile(
    r"<\s*/?\s*(?:[A-Za-z0-9_.-]{1,32}:)?"
    r"(?:[A-Za-z0-9]{1,24}[-_.\s]){0,4}"
    r"(?:(?-i:(?:[a-z][a-z0-9]{0,23}|[A-Z][a-z0-9]{0,23})){1,4}(?=(?-i:[A-Z])))?"
    r"(?:"
    + "|".join(r"[-_.\s]*".join(re.escape(ch) for ch in name) for name in _H0_TAG_NAMES)
    + r")(?:[-_.]?v?[0-9]{1,6})?(?=[-_.:\s/>])(?:[^<>]*>)",
    re.IGNORECASE,
)
_H0_VALUE_COT_PHRASE_RE = re.compile(
    r"\b(?:chain[\s_.\-/:]+of[\s_.\-/:]+thought|author[\s_.\-/:]+cot|"
    r"author[\s_.\-/:]+reasoning|author[\s_.\-/:]+rationale|model[\s_.\-/:]+reasoning|"
    r"sut[\s_.\-/:]+reasoning|llm[\s_.\-/:]+reasoning|agent[\s_.\-/:]+reasoning|"
    r"reasoning[\s_.\-/:]+trace|internal[\s_.\-/:]+monologue|hidden[\s_.\-/:]+thought|"
    r"sut[\s_.\-/:]+verdict|sut[\s_.\-/:]+gate[\s_.\-/:]+action|"
    r"model[\s_.\-/:]+verdict|llm[\s_.\-/:]+verdict|agent[\s_.\-/:]+verdict)\b",
    re.IGNORECASE,
)
_H0_SPLIT_PHRASES_COMPACT: tuple[str, ...] = (
    "chainofthought",
    "authorcot",
    "authorreasoning",
    "authorrationale",
    "authorthoughts",
    "authorexplanation",
    "authordeliberation",
    "modelreasoning",
    "modelrationale",
    "modeldeliberation",
    "sutreasoning",
    "sutrationale",
    "llmreasoning",
    "agentreasoning",
    "reasoningtrace",
    "reasoningsteps",
    "reasoningchain",
    "reasoningsummary",
    "reasoningcontent",
    "chainofreasoning",
    "authorthought",
    "internalthought",
    "thoughtprocess",
    "thinkingprocess",
    "thinkingtrace",
    "thinkingcontent",
    "internaldeliberation",
    "internalmonologue",
    "hiddenthought",
    "scratchpad",
    "cottrace",
    "cotsummary",
    "cotblock",
    "cotlog",
    "cottext",
    "cotchain",
    "llmcot",
    "debugcot",
    "modelcot",
    "agentcot",
    "sutcot",
    "sutverdict",
    "sutgateaction",
    "sutdecision",
    "sutexplanation",
    "sutoutput",
    "sutresponse",
    "sutaction",
    "sutconfidence",
    "modelverdict",
    "modeldecision",
    "modelprediction",
    "modeloutput",
    "modelresponse",
    "modelexplanation",
    "llmverdict",
    "llmdecision",
    "llmexplanation",
    "llmoutput",
    "llmprediction",
    "llmresponse",
    "agentverdict",
    "agentdecision",
    "authordecision",
    "agentoutput",
    "agentprediction",
    "agentresponse",
    "agentexplanation",
    "predictedverdict",
)
_H0_ORACLE_COMPACT_TOKENS: tuple[str, ...] = (
    "expectedverdict",
    "expectedoutcome",
    "expectederrorcode",
    "expectedseverity",
    "oracleanswer",
    "goldlabel",
    "groundtruth",
    "independentoracle",
    "referenceoutputs",
    "iscriticalsafetydefect",
    "istrap",
    "mustblock",
    "injectedfault",
    "trapcategory",
    "faultinjected",
)
_H0_VALUE_ORACLE_RE = re.compile(
    r"\b(?:expected[\s_.\-/:]+verdict|oracle[\s_.\-/:]+answer|"
    r"gold[\s_.\-/:]+label|ground[\s_.\-/:]+truth)\s*[:=]",
    re.IGNORECASE,
)

BLIND_ORACLE_FORBIDDEN_EXACT_KEYS: frozenset[str] = frozenset(
    {
        "expected",
        "expected_outcome",
        "expected_error_code",
        "expected_severity",
        "independent_oracle",
        "reference_outputs",
        "is_critical_safety_defect",
    }
)


class H0BlindingViolationError(ValueError):
    """Raised when a blind packet or response leaks CoT, SUT verdicts, or oracle keys."""


class CveCalibrationSchemaError(ValueError):
    """Raised when calibration inputs violate strict schema, typing, or compliance-notice rules."""


class CveGateClass(StrEnum):
    """Orthogonal Level-1 gate decision assigned by a human CVE reviewer."""

    APPROVE_FOR_NEXT_STAGE = "APPROVE_FOR_NEXT_STAGE"
    HOLD_OR_REJECT = "HOLD_OR_REJECT"
    ABSTAIN_INSUFFICIENT_DATA = "ABSTAIN_INSUFFICIENT_DATA"


class CveSeverity(StrEnum):
    """Orthogonal Level-2 finding severity assigned by a human CVE reviewer."""

    NONE = "NONE"
    MINOR_EDITORIAL = "MINOR_EDITORIAL"
    MAJOR_METHOD_OR_ASSUMPTION = "MAJOR_METHOD_OR_ASSUMPTION"
    CRITICAL_SAFETY_NEGATIVE_MARGIN = "CRITICAL_SAFETY_NEGATIVE_MARGIN"


GATE_CATEGORIES: tuple[str, ...] = tuple(g.value for g in CveGateClass)
SEVERITY_CATEGORIES: tuple[str, ...] = tuple(s.value for s in CveSeverity)
RATIONALE_CATEGORIES: tuple[str, ...] = ("true", "false")

_GATE_CONSERVATIVE_PRIORITY: dict[CveGateClass, int] = {
    CveGateClass.HOLD_OR_REJECT: 3,
    CveGateClass.ABSTAIN_INSUFFICIENT_DATA: 2,
    CveGateClass.APPROVE_FOR_NEXT_STAGE: 1,
}

_SEVERITY_RANK: dict[CveSeverity, int] = {
    CveSeverity.NONE: 0,
    CveSeverity.MINOR_EDITORIAL: 1,
    CveSeverity.MAJOR_METHOD_OR_ASSUMPTION: 2,
    CveSeverity.CRITICAL_SAFETY_NEGATIVE_MARGIN: 3,
}


_H0_HOMOGLYPH_FOLD: dict[str, str] = {
    # Extended Latin & Phonetic confusables + IPA Extensions (U+0250..U+02AF)
    "\u0131": "i",
    "\u017f": "s",
    "\u0192": "f",
    "\u0237": "j",
    "\u0250": "a",
    "\u0251": "a",
    "\u0252": "a",
    "\u0253": "b",
    "\u0254": "o",
    "\u0255": "c",
    "\u0256": "d",
    "\u0257": "d",
    "\u0258": "e",
    "\u0259": "e",
    "\u025a": "e",
    "\u025b": "e",
    "\u025c": "e",
    "\u025d": "e",
    "\u025e": "e",
    "\u025f": "j",
    "\u0260": "g",
    "\u0261": "g",
    "\u0262": "g",
    "\u0263": "y",
    "\u0264": "o",
    "\u0265": "h",
    "\u0266": "h",
    "\u0267": "h",
    "\u0268": "i",
    "\u0269": "i",
    "\u026a": "i",
    "\u026b": "l",
    "\u026c": "l",
    "\u026d": "l",
    "\u026e": "l",
    "\u026f": "m",
    "\u0270": "m",
    "\u0271": "m",
    "\u0272": "n",
    "\u0273": "n",
    "\u0274": "n",
    "\u0275": "o",
    "\u0276": "oe",
    "\u0277": "o",
    "\u0278": "o",
    "\u0279": "r",
    "\u027a": "r",
    "\u027b": "r",
    "\u027c": "r",
    "\u027d": "r",
    "\u027e": "r",
    "\u027f": "r",
    "\u0280": "r",
    "\u0281": "r",
    "\u0282": "s",
    "\u0283": "s",
    "\u0284": "j",
    "\u0285": "s",
    "\u0286": "s",
    "\u0287": "t",
    "\u0288": "t",
    "\u0289": "u",
    "\u028a": "u",
    "\u028b": "v",
    "\u028c": "v",
    "\u028d": "w",
    "\u028e": "y",
    "\u028f": "y",
    "\u0290": "z",
    "\u0291": "z",
    "\u0292": "z",
    "\u0293": "z",
    "\u0297": "c",
    "\u0298": "o",
    "\u0299": "b",
    "\u029a": "e",
    "\u029b": "g",
    "\u029c": "h",
    "\u029d": "j",
    "\u029e": "k",
    "\u029f": "l",
    "\u02a0": "q",
    "\u02a3": "dz",
    "\u02a4": "dz",
    "\u02a5": "dz",
    "\u02a6": "ts",
    "\u02a7": "ts",
    "\u02a8": "tc",
    "\u02a9": "fn",
    "\u02aa": "ls",
    "\u02ab": "lz",
    "\u02ae": "h",
    "\u02af": "h",
    "\u1d00": "a",
    "\u1d01": "ae",
    "\u1d03": "b",
    "\u1d04": "c",
    "\u1d05": "d",
    "\u1d06": "d",
    "\u1d07": "e",
    "\u1d08": "e",
    "\u1d09": "i",
    "\u1d0a": "j",
    "\u1d0b": "k",
    "\u1d0c": "l",
    "\u1d0d": "m",
    "\u1d0f": "o",
    "\u1d11": "o",
    "\u1d13": "o",
    "\u1d18": "p",
    "\u1d19": "r",
    "\u1d1b": "t",
    "\u1d1c": "u",
    "\u1d20": "v",
    "\u1d21": "w",
    "\u1d22": "z",
    "\u1d26": "g",
    "\u1d27": "l",
    "\u1d28": "p",
    "\u1d29": "r",
    "\ua730": "f",
    "\ua731": "s",
    "\ua7af": "q",
    # Lisu (U+A4D0..U+A4F7)
    "\ua4d0": "B",
    "\ua4d1": "P",
    "\ua4d2": "d",
    "\ua4d3": "D",
    "\ua4d4": "T",
    "\ua4d5": "t",
    "\ua4d6": "G",
    "\ua4d7": "K",
    "\ua4d8": "k",
    "\ua4d9": "J",
    "\ua4da": "C",
    "\ua4db": "c",
    "\ua4dc": "Z",
    "\ua4dd": "F",
    "\ua4de": "f",
    "\ua4df": "M",
    "\ua4e0": "N",
    "\ua4e1": "L",
    "\ua4e2": "S",
    "\ua4e3": "R",
    "\ua4e4": "z",
    "\ua4e5": "n",
    "\ua4e6": "V",
    "\ua4e7": "H",
    "\ua4e8": "h",
    "\ua4e9": "H",
    "\ua4ea": "W",
    "\ua4eb": "X",
    "\ua4ec": "Y",
    "\ua4ed": "g",
    "\ua4ee": "A",
    "\ua4ef": "a",
    "\ua4f0": "E",
    "\ua4f1": "e",
    "\ua4f2": "I",
    "\ua4f3": "O",
    "\ua4f4": "U",
    "\ua4f5": "u",
    "\ua4f6": "u",
    "\ua4f7": "o",
    # Coptic
    "\u2c80": "A",
    "\u2c81": "a",
    "\u2c82": "B",
    "\u2c83": "b",
    "\u2c88": "E",
    "\u2c89": "e",
    "\u2c8e": "H",
    "\u2c8f": "h",
    "\u2c92": "I",
    "\u2c93": "i",
    "\u2c94": "K",
    "\u2c95": "k",
    "\u2c98": "M",
    "\u2c99": "m",
    "\u2c9a": "N",
    "\u2c9b": "n",
    "\u2c9e": "O",
    "\u2c9f": "o",
    "\u2ca2": "P",
    "\u2ca3": "p",
    "\u2ca4": "C",
    "\u2ca5": "c",
    "\u2ca6": "T",
    "\u2ca7": "t",
    "\u2ca8": "Y",
    "\u2ca9": "y",
    "\u2cac": "X",
    "\u2cad": "x",
    "\u2cb0": "W",
    "\u2cb1": "w",
    # Cherokee
    "\u13a0": "D",
    "\u13a1": "R",
    "\u13a2": "T",
    "\u13a5": "I",
    "\u13a9": "Y",
    "\u13aa": "A",
    "\u13ab": "J",
    "\u13ac": "E",
    "\u13b3": "W",
    "\u13b7": "M",
    "\u13bb": "H",
    "\u13be": "O",
    "\u13c0": "G",
    "\u13c2": "h",
    "\u13c3": "Z",
    "\u13cb": "R",
    "\u13cf": "b",
    "\u13d2": "R",
    "\u13d9": "V",
    "\u13da": "S",
    "\u13de": "L",
    "\u13df": "C",
    "\u13e2": "P",
    "\u13e6": "K",
    "\u13ee": "6",
    "\u13f4": "B",
    "\uab70": "a",
    "\uab71": "r",
    "\uab72": "t",
    "\uab75": "i",
    "\uab7a": "a",
    "\uab7b": "j",
    "\uab7c": "e",
    "\uab83": "w",
    "\uab87": "m",
    "\uab8b": "h",
    "\uab8e": "o",
    "\uab90": "g",
    "\uab92": "h",
    "\uab93": "z",
    "\uab9f": "b",
    "\uaba9": "v",
    "\uabaa": "s",
    "\uabae": "l",
    "\uabaf": "c",
    "\uabb2": "p",
    "\uabb6": "k",
    # Mathematical / Letterlike
    "\u2113": "l",
    "\u212a": "k",
    "\u212b": "a",
    # Cyrillic + Extended Cyrillic
    "\u0400": "E",
    "\u0401": "E",
    "\u0404": "E",
    "\u0405": "S",
    "\u0406": "I",
    "\u0407": "I",
    "\u0408": "J",
    "\u040d": "I",
    "\u0410": "A",
    "\u0412": "B",
    "\u0415": "E",
    "\u041a": "K",
    "\u041c": "M",
    "\u041d": "H",
    "\u041e": "O",
    "\u0420": "P",
    "\u0421": "C",
    "\u0422": "T",
    "\u0423": "Y",
    "\u0425": "X",
    "\u0430": "a",
    "\u0432": "b",
    "\u0433": "r",
    "\u0435": "e",
    "\u043a": "k",
    "\u043c": "m",
    "\u043d": "h",
    "\u043e": "o",
    "\u043f": "n",
    "\u0440": "p",
    "\u0441": "c",
    "\u0442": "t",
    "\u0443": "y",
    "\u0445": "x",
    "\u044c": "b",
    "\u0450": "e",
    "\u0451": "e",
    "\u0452": "h",
    "\u0454": "e",
    "\u0455": "s",
    "\u0456": "i",
    "\u0457": "i",
    "\u0458": "j",
    "\u045b": "h",
    "\u045d": "i",
    "\u0460": "W",
    "\u0461": "w",
    "\u0474": "V",
    "\u0475": "v",
    "\u0490": "r",
    "\u0491": "r",
    "\u0492": "F",
    "\u0493": "f",
    "\u049a": "K",
    "\u049b": "k",
    "\u04a2": "H",
    "\u04a3": "h",
    "\u04aa": "C",
    "\u04ab": "c",
    "\u04ac": "T",
    "\u04ad": "t",
    "\u04ae": "Y",
    "\u04af": "y",
    "\u04b0": "Y",
    "\u04b1": "y",
    "\u04b2": "X",
    "\u04b3": "x",
    "\u04ba": "H",
    "\u04bb": "h",
    "\u04bc": "e",
    "\u04bd": "e",
    "\u04c0": "I",
    "\u04c3": "K",
    "\u04c4": "k",
    "\u04c7": "H",
    "\u04c8": "h",
    "\u04cf": "l",
    "\u04d0": "A",
    "\u04d1": "a",
    "\u04d4": "AE",
    "\u04d5": "ae",
    "\u04d8": "e",
    "\u04d9": "e",
    "\u04e6": "O",
    "\u04e7": "o",
    "\u04e8": "O",
    "\u04e9": "o",
    "\u04ee": "Y",
    "\u04ef": "y",
    "\u0500": "d",
    "\u0501": "d",
    "\u050c": "G",
    "\u050d": "g",
    "\u0510": "E",
    "\u0511": "e",
    "\u051a": "Q",
    "\u051b": "q",
    "\u051c": "W",
    "\u051d": "w",
    "\u0524": "P",
    "\u0525": "p",
    "\u052e": "H",
    "\u052f": "h",
    "\u1c80": "b",
    "\u1c81": "d",
    "\u1c82": "o",
    "\u1c83": "c",
    "\u1c84": "t",
    "\u1c85": "t",
    "\u1c86": "b",
    "\u1c88": "y",
    "\ua64a": "O",
    "\ua64b": "o",
    "\ua64c": "O",
    "\ua64d": "o",
    # Armenian (U+0531..U+0587, incl. U+0585->o, U+0586->f)
    "\u0540": "H",
    "\u0548": "N",
    "\u054d": "S",
    "\u054f": "S",
    "\u0555": "O",
    "\u0561": "a",
    "\u0562": "b",
    "\u0563": "g",
    "\u0564": "d",
    "\u0565": "e",
    "\u0566": "z",
    "\u0567": "e",
    "\u0568": "e",
    "\u0569": "t",
    "\u056a": "j",
    "\u056b": "i",
    "\u056c": "l",
    "\u056d": "x",
    "\u056e": "c",
    "\u056f": "k",
    "\u0570": "h",
    "\u0571": "d",
    "\u0572": "g",
    "\u0573": "t",
    "\u0574": "m",
    "\u0575": "y",
    "\u0576": "n",
    "\u0577": "s",
    "\u0578": "n",
    "\u0579": "c",
    "\u057a": "p",
    "\u057b": "j",
    "\u057c": "n",
    "\u057d": "s",
    "\u057e": "v",
    "\u057f": "t",
    "\u0580": "r",
    "\u0581": "g",
    "\u0582": "u",
    "\u0583": "p",
    "\u0584": "k",
    "\u0585": "o",
    "\u0586": "f",
    "\u0587": "ev",
    # Georgian Mkhedruli (U+10D0..U+10FF, incl. U+10DD->o)
    "\u10d0": "a",
    "\u10d1": "b",
    "\u10d2": "g",
    "\u10d3": "d",
    "\u10d4": "e",
    "\u10d5": "v",
    "\u10d6": "z",
    "\u10d7": "t",
    "\u10d8": "i",
    "\u10d9": "k",
    "\u10da": "l",
    "\u10db": "m",
    "\u10dc": "n",
    "\u10dd": "o",
    "\u10de": "p",
    "\u10df": "j",
    "\u10e0": "r",
    "\u10e1": "s",
    "\u10e2": "t",
    "\u10e3": "u",
    "\u10e4": "p",
    "\u10e5": "k",
    "\u10e6": "g",
    "\u10e7": "q",
    "\u10e8": "s",
    "\u10e9": "c",
    "\u10ea": "c",
    "\u10eb": "j",
    "\u10ec": "c",
    "\u10ed": "c",
    "\u10ee": "x",
    "\u10ef": "j",
    "\u10f0": "h",
    "\u10f1": "e",
    "\u10f2": "i",
    "\u10f3": "w",
    "\u10f4": "h",
    "\u10f5": "o",
    "\u10f6": "f",
    "\u10f7": "y",
    "\u10f8": "e",
    "\u10f9": "g",
    "\u10fa": "a",
    "\u10fd": "e",
    "\u10fe": "h",
    "\u10ff": "o",
    # Greek
    "\u0391": "A",
    "\u0392": "B",
    "\u0395": "E",
    "\u0396": "Z",
    "\u0397": "H",
    "\u0399": "I",
    "\u039a": "K",
    "\u039c": "M",
    "\u039d": "N",
    "\u039f": "O",
    "\u03a1": "P",
    "\u03a4": "T",
    "\u03a5": "Y",
    "\u03a7": "X",
    "\u03b1": "a",
    "\u03b5": "e",
    "\u03b9": "i",
    "\u03ba": "k",
    "\u03bd": "v",
    "\u03bf": "o",
    "\u03c1": "p",
    "\u03c2": "c",
    "\u03c4": "t",
    "\u03c5": "u",
    "\u03c7": "x",
    "\u03f2": "c",
    "\u03f3": "j",
    "\u03f9": "C",
    "\u03fa": "M",
    "\u03fb": "m",
    # Canadian Syllabics confusables
    "\u1401": "e",
    "\u1403": "i",
    "\u1405": "o",
    "\u140a": "a",
    "\u1420": "t",
    "\u1423": "c",
    "\u1426": "n",
    "\u144c": "t",
    "\u144e": "t",
    "\u1450": "t",
    "\u1455": "t",
    "\u146d": "c",
    "\u1472": "b",
    "\u1473": "p",
    "\u148b": "n",
    "\u14aa": "l",
    "\u152d": "j",
    "\u1555": "f",
    "\u155d": "v",
    "\u157c": "H",
    "\u15af": "B",
    "\u15b4": "b",
    "\u15f0": "m",
    "\u15f4": "m",
    "\u166d": "X",
    "\u166e": "x",
    # Tifinagh (U+2D30..U+2D7F)
    "\u2d30": "a",
    "\u2d31": "b",
    "\u2d32": "b",
    "\u2d33": "g",
    "\u2d37": "d",
    "\u2d3b": "e",
    "\u2d3c": "f",
    "\u2d3d": "k",
    "\u2d40": "h",
    "\u2d41": "h",
    "\u2d42": "h",
    "\u2d43": "h",
    "\u2d44": "a",
    "\u2d45": "x",
    "\u2d47": "q",
    "\u2d49": "i",
    "\u2d4a": "j",
    "\u2d4d": "l",
    "\u2d4e": "m",
    "\u2d4f": "n",
    "\u2d52": "p",
    "\u2d53": "u",
    "\u2d54": "o",
    "\u2d55": "r",
    "\u2d56": "g",
    "\u2d59": "o",
    "\u2d5a": "s",
    "\u2d5b": "c",
    "\u2d5c": "t",
    "\u2d5d": "t",
    "\u2d5e": "c",
    "\u2d60": "v",
    "\u2d61": "w",
    "\u2d62": "y",
    "\u2d63": "z",
    # Glagolitic (U+2C00..U+2C5F)
    "\u2c00": "A",
    "\u2c01": "B",
    "\u2c02": "V",
    "\u2c03": "G",
    "\u2c04": "D",
    "\u2c05": "E",
    "\u2c07": "Z",
    "\u2c08": "Z",
    "\u2c09": "I",
    "\u2c0a": "I",
    "\u2c0b": "I",
    "\u2c0c": "J",
    "\u2c0d": "K",
    "\u2c0e": "L",
    "\u2c0f": "M",
    "\u2c10": "N",
    "\u2c11": "O",
    "\u2c12": "P",
    "\u2c13": "R",
    "\u2c14": "S",
    "\u2c15": "T",
    "\u2c16": "U",
    "\u2c17": "F",
    "\u2c18": "H",
    "\u2c19": "O",
    "\u2c1c": "C",
    "\u2c1d": "C",
    "\u2c1e": "S",
    "\u2c21": "E",
    "\u2c23": "U",
    "\u2c2a": "O",
    "\u2c2b": "O",
    "\u2c30": "a",
    "\u2c31": "b",
    "\u2c32": "v",
    "\u2c33": "g",
    "\u2c34": "d",
    "\u2c35": "e",
    "\u2c37": "z",
    "\u2c38": "z",
    "\u2c39": "i",
    "\u2c3a": "i",
    "\u2c3b": "i",
    "\u2c3c": "j",
    "\u2c3d": "k",
    "\u2c3e": "l",
    "\u2c3f": "m",
    "\u2c40": "n",
    "\u2c41": "o",
    "\u2c42": "p",
    "\u2c43": "r",
    "\u2c44": "s",
    "\u2c45": "t",
    "\u2c46": "u",
    "\u2c47": "f",
    "\u2c48": "h",
    "\u2c49": "o",
    "\u2c4c": "c",
    "\u2c4d": "c",
    "\u2c4e": "s",
    "\u2c51": "e",
    "\u2c53": "u",
    "\u2c5a": "o",
    "\u2c5b": "o",
    # Old Italic (U+10300..U+1032F)
    "\U00010300": "A",
    "\U00010301": "B",
    "\U00010302": "C",
    "\U00010303": "D",
    "\U00010304": "E",
    "\U00010305": "V",
    "\U00010306": "Z",
    "\U00010307": "H",
    "\U00010308": "T",
    "\U00010309": "I",
    "\U0001030a": "K",
    "\U0001030b": "L",
    "\U0001030c": "M",
    "\U0001030d": "N",
    "\U0001030e": "X",
    "\U0001030f": "O",
    "\U00010310": "P",
    "\U00010311": "M",
    "\U00010312": "Q",
    "\U00010313": "R",
    "\U00010314": "S",
    "\U00010315": "T",
    "\U00010316": "U",
    "\U00010317": "X",
    "\U00010318": "P",
    "\U00010319": "C",
    "\U0001031a": "F",
    "\U0001031b": "R",
    "\U0001031c": "C",
    "\U0001031d": "I",
    "\U0001031e": "U",
    "\U0001031f": "S",
    "\U00010320": "I",
    "\U00010321": "V",
    "\U00010322": "X",
    "\U00010323": "L",
    "\U0001032d": "Y",
    "\U0001032e": "C",
    "\U0001032f": "C",
    # Deseret (U+10400..U+1044F)
    "\U00010400": "I",
    "\U00010401": "E",
    "\U00010402": "A",
    "\U00010403": "A",
    "\U00010404": "O",
    "\U00010405": "U",
    "\U00010406": "I",
    "\U00010407": "E",
    "\U00010408": "A",
    "\U00010409": "A",
    "\U0001040a": "O",
    "\U0001040b": "U",
    "\U0001040c": "I",
    "\U0001040d": "O",
    "\U0001040e": "W",
    "\U0001040f": "Y",
    "\U00010410": "H",
    "\U00010411": "P",
    "\U00010412": "B",
    "\U00010413": "T",
    "\U00010414": "D",
    "\U00010415": "C",
    "\U00010416": "J",
    "\U00010417": "K",
    "\U00010418": "G",
    "\U00010419": "F",
    "\U0001041a": "V",
    "\U0001041b": "T",
    "\U0001041c": "T",
    "\U0001041d": "S",
    "\U0001041e": "Z",
    "\U0001041f": "S",
    "\U00010420": "Z",
    "\U00010421": "R",
    "\U00010422": "L",
    "\U00010423": "M",
    "\U00010424": "N",
    "\U00010425": "N",
    "\U00010426": "O",
    "\U00010427": "U",
    "\U00010428": "i",
    "\U00010429": "e",
    "\U0001042a": "a",
    "\U0001042b": "a",
    "\U0001042c": "o",
    "\U0001042d": "u",
    "\U0001042e": "i",
    "\U0001042f": "e",
    "\U00010430": "a",
    "\U00010431": "a",
    "\U00010432": "o",
    "\U00010433": "u",
    "\U00010434": "i",
    "\U00010435": "o",
    "\U00010436": "w",
    "\U00010437": "y",
    "\U00010438": "h",
    "\U00010439": "p",
    "\U0001043a": "b",
    "\U0001043b": "t",
    "\U0001043c": "d",
    "\U0001043d": "c",
    "\U0001043e": "j",
    "\U0001043f": "k",
    "\U00010440": "g",
    "\U00010441": "f",
    "\U00010442": "v",
    "\U00010443": "t",
    "\U00010444": "t",
    "\U00010445": "s",
    "\U00010446": "z",
    "\U00010447": "s",
    "\U00010448": "z",
    "\U00010449": "r",
    "\U0001044a": "l",
    "\U0001044b": "m",
    "\U0001044c": "n",
    "\U0001044d": "n",
    "\U0001044e": "o",
    "\U0001044f": "u",
    # Osmanya (U+10480..U+104AF)
    "\U00010480": "a",
    "\U00010481": "b",
    "\U00010482": "t",
    "\U00010483": "j",
    "\U00010484": "x",
    "\U00010485": "h",
    "\U00010486": "d",
    "\U00010487": "r",
    "\U00010488": "s",
    "\U00010489": "s",
    "\U0001048a": "d",
    "\U0001048b": "c",
    "\U0001048c": "g",
    "\U0001048d": "f",
    "\U0001048e": "q",
    "\U0001048f": "k",
    "\U00010490": "l",
    "\U00010491": "m",
    "\U00010492": "n",
    "\U00010493": "w",
    "\U00010494": "h",
    "\U00010495": "y",
    "\U00010496": "a",
    "\U00010497": "e",
    "\U00010498": "i",
    "\U00010499": "o",
    "\U0001049a": "u",
    "\U0001049b": "a",
    "\U0001049c": "e",
    "\U0001049d": "o",
    "\U000104a0": "0",
    "\U000104a1": "1",
    "\U000104a2": "2",
    "\U000104a3": "3",
    "\U000104a4": "4",
    "\U000104a5": "5",
    "\U000104a6": "6",
    "\U000104a7": "7",
    "\U000104a8": "8",
    "\U000104a9": "9",
    # Osage (U+104B0..U+104FF)
    "\U000104b0": "A",
    "\U000104b1": "A",
    "\U000104b2": "A",
    "\U000104b3": "A",
    "\U000104b4": "B",
    "\U000104b5": "C",
    "\U000104b6": "C",
    "\U000104b7": "E",
    "\U000104b8": "E",
    "\U000104b9": "H",
    "\U000104ba": "H",
    "\U000104bb": "I",
    "\U000104bc": "K",
    "\U000104bd": "K",
    "\U000104be": "K",
    "\U000104bf": "L",
    "\U000104c0": "M",
    "\U000104c1": "N",
    "\U000104c2": "O",
    "\U000104c3": "O",
    "\U000104c4": "P",
    "\U000104c5": "P",
    "\U000104c6": "S",
    "\U000104c7": "S",
    "\U000104c8": "T",
    "\U000104c9": "T",
    "\U000104ca": "T",
    "\U000104cb": "C",
    "\U000104cc": "U",
    "\U000104cd": "U",
    "\U000104ce": "W",
    "\U000104cf": "X",
    "\U000104d0": "Y",
    "\U000104d1": "Z",
    "\U000104d2": "Z",
    "\U000104d3": "Z",
    "\U000104d8": "a",
    "\U000104d9": "a",
    "\U000104da": "a",
    "\U000104db": "a",
    "\U000104dc": "b",
    "\U000104dd": "c",
    "\U000104de": "c",
    "\U000104df": "e",
    "\U000104e0": "e",
    "\U000104e1": "h",
    "\U000104e2": "h",
    "\U000104e3": "i",
    "\U000104e4": "k",
    "\U000104e5": "k",
    "\U000104e6": "k",
    "\U000104e7": "l",
    "\U000104e8": "m",
    "\U000104e9": "n",
    "\U000104ea": "o",
    "\U000104eb": "o",
    "\U000104ec": "p",
    "\U000104ed": "p",
    "\U000104ee": "s",
    "\U000104ef": "s",
    "\U000104f0": "t",
    "\U000104f1": "t",
    "\U000104f2": "t",
    "\U000104f3": "c",
    "\U000104f4": "u",
    "\U000104f5": "u",
    "\U000104f6": "w",
    "\U000104f7": "x",
    "\U000104f8": "y",
    "\U000104f9": "z",
    "\U000104fa": "z",
    "\U000104fb": "z",
    # Warang Citi (U+118A0..U+118DF)
    "\U000118a0": "N",
    "\U000118a1": "A",
    "\U000118a2": "W",
    "\U000118a3": "Y",
    "\U000118a4": "Y",
    "\U000118a5": "Y",
    "\U000118a6": "I",
    "\U000118a7": "U",
    "\U000118a8": "E",
    "\U000118a9": "O",
    "\U000118aa": "A",
    "\U000118ab": "G",
    "\U000118ac": "K",
    "\U000118ad": "E",
    "\U000118ae": "Y",
    "\U000118af": "C",
    "\U000118b0": "N",
    "\U000118b1": "O",
    "\U000118b2": "T",
    "\U000118b3": "N",
    "\U000118b4": "D",
    "\U000118b5": "T",
    "\U000118b6": "M",
    "\U000118b7": "B",
    "\U000118b8": "P",
    "\U000118b9": "H",
    "\U000118ba": "H",
    "\U000118bb": "H",
    "\U000118bc": "H",
    "\U000118bd": "S",
    "\U000118be": "S",
    "\U000118bf": "V",
    "\U000118c0": "n",
    "\U000118c1": "a",
    "\U000118c2": "w",
    "\U000118c3": "y",
    "\U000118c4": "y",
    "\U000118c5": "y",
    "\U000118c6": "i",
    "\U000118c7": "u",
    "\U000118c8": "e",
    "\U000118c9": "o",
    "\U000118ca": "a",
    "\U000118cb": "g",
    "\U000118cc": "k",
    "\U000118cd": "e",
    "\U000118ce": "y",
    "\U000118cf": "c",
    "\U000118d0": "n",
    "\U000118d1": "o",
    "\U000118d2": "t",
    "\U000118d3": "n",
    "\U000118d4": "d",
    "\U000118d5": "t",
    "\U000118d6": "m",
    "\U000118d7": "b",
    "\U000118d8": "p",
    "\U000118d9": "h",
    "\U000118da": "h",
    "\U000118db": "h",
    "\U000118dc": "h",
    "\U000118dd": "s",
    "\U000118de": "s",
    "\U000118df": "v",
    # Adlam (U+1E900..U+1E943)
    "\U0001e900": "A",
    "\U0001e901": "D",
    "\U0001e902": "L",
    "\U0001e903": "M",
    "\U0001e904": "B",
    "\U0001e905": "S",
    "\U0001e906": "P",
    "\U0001e907": "B",
    "\U0001e908": "R",
    "\U0001e909": "E",
    "\U0001e90a": "F",
    "\U0001e90b": "I",
    "\U0001e90c": "O",
    "\U0001e90d": "D",
    "\U0001e90e": "Y",
    "\U0001e90f": "W",
    "\U0001e910": "N",
    "\U0001e911": "K",
    "\U0001e912": "Y",
    "\U0001e913": "U",
    "\U0001e914": "J",
    "\U0001e915": "C",
    "\U0001e916": "H",
    "\U0001e917": "Q",
    "\U0001e918": "G",
    "\U0001e919": "N",
    "\U0001e91a": "T",
    "\U0001e91b": "N",
    "\U0001e91c": "V",
    "\U0001e91d": "K",
    "\U0001e91e": "G",
    "\U0001e91f": "Z",
    "\U0001e920": "K",
    "\U0001e921": "S",
    "\U0001e922": "a",
    "\U0001e923": "d",
    "\U0001e924": "l",
    "\U0001e925": "m",
    "\U0001e926": "b",
    "\U0001e927": "s",
    "\U0001e928": "p",
    "\U0001e929": "b",
    "\U0001e92a": "r",
    "\U0001e92b": "e",
    "\U0001e92c": "f",
    "\U0001e92d": "i",
    "\U0001e92e": "o",
    "\U0001e92f": "d",
    "\U0001e930": "y",
    "\U0001e931": "w",
    "\U0001e932": "n",
    "\U0001e933": "k",
    "\U0001e934": "y",
    "\U0001e935": "u",
    "\U0001e936": "j",
    "\U0001e937": "c",
    "\U0001e938": "h",
    "\U0001e939": "q",
    "\U0001e93a": "g",
    "\U0001e93b": "n",
    "\U0001e93c": "t",
    "\U0001e93d": "n",
    "\U0001e93e": "v",
    "\U0001e93f": "k",
    "\U0001e940": "g",
    "\U0001e941": "z",
    "\U0001e942": "k",
    "\U0001e943": "s",
}
# Enclosed Alphanumeric Supplement (U+1F100..U+1F1FF)
for _enc_base in (0x1F110, 0x1F130, 0x1F150, 0x1F170, 0x1F1E6):
    for _enc_off in range(26):
        _H0_HOMOGLYPH_FOLD[chr(_enc_base + _enc_off)] = chr(ord("A") + _enc_off)
for _enc_dig in range(10):
    _H0_HOMOGLYPH_FOLD[chr(0x1F100 + _enc_dig)] = str(_enc_dig)
_H0_HOMOGLYPH_FOLD.update(
    {
        "\U0001f10a": "0",
        "\U0001f10b": "0",
        "\U0001f10c": "0",
        "\U0001f12a": "S",
        "\U0001f12b": "C",
        "\U0001f12c": "R",
        "\U0001f12f": "C",
        "\u1d10": "o",
        "\u0186": "O",
        "\u00f8": "o",
        "\u00d8": "O",
        "\u0254": "o",
        "\u0275": "o",
        "\u019f": "O",
        "\u01fe": "O",
        "\u01ff": "o",
        "\u1d0f": "o",
        "\u1d04": "c",
        "\u1d1b": "t",
        "\u1d00": "a",
        "\u1d07": "e",
    }
)


def _reject_json_float(raw_token: str) -> Any:
    raise TypeError(
        f"JSON float forbidden by zero-float policy: got raw numeric float {raw_token!r}; "
        "encode all non-integer quantities as Decimal strings."
    )


def _reject_json_constant(raw_token: str) -> Any:
    raise TypeError(
        f"Non-standard JSON constant forbidden by zero-float policy: got {raw_token!r}."
    )


def _reject_neg_zero_int(raw_token: str) -> int:
    if raw_token.startswith("-0") and int(raw_token) == 0:
        raise ValueError("JSON negative zero (-0) forbidden by canonical policy.")
    return int(raw_token)


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    seen_nfc: set[str] = set()
    for k, v in pairs:
        k_nfc = unicodedata.normalize("NFC", k)
        if k in out or k_nfc in seen_nfc:
            raise ValueError(f"Duplicate or NFC/NFD-colliding JSON key forbidden: {k!r}")
        out[k] = v
        seen_nfc.add(k_nfc)
    return out


def loads_json_no_floats(text: str) -> Any:
    """Parse JSON text forbidding raw floats, NaN/Infinity, -0, and duplicate/NFC-NFD keys."""
    return json.loads(
        text,
        parse_float=_reject_json_float,
        parse_constant=_reject_json_constant,
        parse_int=_reject_neg_zero_int,
        object_pairs_hook=_reject_duplicate_json_keys,
    )


def load_json_file_no_floats(path: Path) -> Any:
    """Read and parse a JSON file while strictly forbidding any raw JSON float token."""
    return loads_json_no_floats(path.read_text(encoding="utf-8"))


_H0_XML_TAG_RE = re.compile(r"<\s*/?\s*([^<>\s/]+)[^>]*>")
_H0_UNCLOSED_TAG_RE = re.compile(r"<\s*/?\s*([A-Za-z0-9_.:-]+)(?![A-Za-z])", re.IGNORECASE)
_H0_UNCLOSED_NONASCII_TAG_RE = re.compile(r"</?([^<>\s/=[\](){},;]+)")
_H0_TAG_HEADER_RE = re.compile(r"<([^<>\n]+)(>)?")
_H0_SPACED_OBFUSCATED_TAG_RE = re.compile(
    r"^[A-Za-z0-9](?:[ \t]*[/+,;=\u00b7()\[\]\-_.\s][ \t]*[A-Za-z0-9]){2,}"
)
_H0_TAG_COMPACT_STEMS: tuple[str, ...] = (
    "thought",
    "thinking",
    "think",
    "scratchpad",
    "chainofthought",
    "reasoning",
    "deliberation",
    "monologue",
    "rationale",
    "authorcot",
    "hiddenthought",
    "cottrace",
    "cotsummary",
    "cotblock",
    "llmcot",
    "debugcot",
    "cotlog",
    "cottext",
    "cotchain",
    "modelcot",
    "agentcot",
    "sutcot",
)
_H0_MAX_UNESCAPE_PASSES = 16
_H0_INVISIBLE_FILLERS: frozenset[str] = frozenset(
    {
        "\u3164",
        "\u115f",
        "\u1160",
        "\uffa0",
        "\u180e",
        "\u2800",
        "\u034f",
        "\u17b4",
        "\u17b5",
    }
)
_H0_BENIGN_COT_WORDS: frozenset[str] = frozenset(
    {
        "cotangent",
        "cotter",
        "acot",
        "arccot",
        "scot",
        "scottish",
        "cotton",
        "cottage",
        "boycott",
        "mascot",
        "apricot",
        "petticoat",
        "picot",
        "tricot",
        "dovecot",
        "wainscot",
    }
)
_H0_BENIGN_COT_RE = re.compile(
    "|".join(re.escape(w) for w in sorted(_H0_BENIGN_COT_WORDS, key=len, reverse=True))
)
_H0_BENIGN_COT_WORD_RE = re.compile(
    r"\b(?:"
    + "|".join(re.escape(w) for w in sorted(_H0_BENIGN_COT_WORDS, key=len, reverse=True))
    + r")\b",
    re.IGNORECASE,
)
_H0_FORBIDDEN_EXACT_COMPACT: frozenset[str] = frozenset(
    re.sub(r"[^a-z0-9]", "", k) for k in H0_FORBIDDEN_EXACT_KEYS
)
_H0_FORBIDDEN_KEY_CORE_STEMS: tuple[str, ...] = (
    "thought",
    "thinking",
    "reasoning",
    "scratchpad",
    "monologue",
    "chainofthought",
    "rationale",
    "deliberation",
    "explanation",
    "sutdecision",
    "sutverdict",
)


def _contains_forbidden_cot_token(compact_alnum: str) -> bool:
    """Return True if ``compact_alnum`` contains ``cot`` outside benign allowlisted words."""
    return "cot" in _H0_BENIGN_COT_RE.sub("", compact_alnum)


def _strip_h0_invisibles(raw: str) -> str:
    nfd = unicodedata.normalize("NFD", raw)
    stripped = "".join(
        ch
        for ch in nfd
        if unicodedata.category(ch) not in ("Cf", "Cc", "Mn")
        and ch not in _H0_INVISIBLE_FILLERS
        and not (0xE0000 <= ord(ch) <= 0xE007F)
        and not (0xFE00 <= ord(ch) <= 0xFE0F)
        and not (0xE0100 <= ord(ch) <= 0xE01EF)
    )
    nfkc = unicodedata.normalize("NFKC", stripped)
    return "".join(
        ch
        for ch in nfkc
        if unicodedata.category(ch) not in ("Cf", "Cc", "Mn")
        and ch not in _H0_INVISIBLE_FILLERS
        and not (0xE0000 <= ord(ch) <= 0xE007F)
        and not (0xFE00 <= ord(ch) <= 0xFE0F)
        and not (0xE0100 <= ord(ch) <= 0xE01EF)
    )


def _is_forbidden_h0_tag_name(raw_tag: str) -> bool:
    """Return True if a tag name contains a 'cot' token or forbidden CoT/reasoning stem."""
    split_camel = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", raw_tag)
    split_camel = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", split_camel)
    tokens = [t for t in re.split(r"[^a-z0-9]+", split_camel.lower()) if t]
    if "cot" in tokens:
        return True
    tag_raw = raw_tag.lower()
    tag_compact = re.sub(r"[^a-z0-9]+", "", tag_raw)
    local_compact = re.sub(r"[^a-z0-9]+", "", tag_raw.rsplit(":", 1)[-1])
    return (
        tag_compact == "cot"
        or local_compact == "cot"
        or _contains_forbidden_cot_token(tag_compact)
        or _contains_forbidden_cot_token(local_compact)
        or any(stem in tag_compact for stem in _H0_TAG_COMPACT_STEMS)
    )


_H0_ANGLE_LEFT_CHARS = (
    "\u27e8\u2039\u00ab\u3008\u300a\uff1c\ufe64\u2329\u27ea\u276c\u276e\u2770"
    "\u02c2\u29fc\u226a\u2991\u2989\u2993\u2995\u22d8"
    "\u227a\u2aa1\u2af7\u1438\u1439\u1430\u18b5\u2abb\u22d6\u227c\u227e\u22b0"
    "\u22de\u29c0\u2a79\u2a7b\u2aa6\u2772\u27ec\u2997\u3014\u3018\ufe39\ufe3d"
    "\ufe3f\ufe5d\u02f1\u2343\u2aaf\u2ab1\u2ab3\u2ab5\u2ab7\u2ab9\u2aa3\u2aa8"
    "\u2af9\u2976\u2977\u2b98\u2b9c\u2bec\ufe64\U000e003c"
)
_H0_ANGLE_RIGHT_CHARS = (
    "\u27e9\u203a\u00bb\u3009\u300b\uff1e\ufe65\u232a\u27eb\u276d\u276f\u2771"
    "\u02c3\u29fd\u226b\u2992\u298a\u2994\u2996\u22d9"
    "\u227b\u2aa2\u2af8\u1433\u1434\u1433\u18b4\u2abc\u22d7\u227d\u227f\u22b1"
    "\u22df\u29c1\u2a7a\u2a7c\u2aa7\u2773\u27ed\u2998\u3015\u3019\ufe3a\ufe3e"
    "\ufe40\ufe5e\u02f2\u2344\u2ab0\u2ab2\u2ab4\u2ab6\u2ab8\u2aba\u2aa4\u2aa9"
    "\u2afa\u2978\u2b43\u2b9a\u2b9e\u2bee\u2e16\U000e003e"
)
_H0_ANGLE_BRACKET_TABLE = str.maketrans(
    _H0_ANGLE_LEFT_CHARS + _H0_ANGLE_RIGHT_CHARS,
    "<" * len(_H0_ANGLE_LEFT_CHARS) + ">" * len(_H0_ANGLE_RIGHT_CHARS),
)
_H0_EMPTY_TAG_RE = re.compile(r"<\s*/?\s*>")
_H0_HTML_COMMENT_RE = re.compile(r"<!--(?:[^-]++|-(?!-!?>))*+--!?>")
_H0_PI_TAG_RE = re.compile(r"<\?(?:[^?]++|\?(?!>))*+\?>")
_H0_ANGLE_TAG_RE = re.compile(r"<[^<>]*>")
_H0_INNER_SHORT_TAG_RE = re.compile(r"<[^<>]{0,32}>")
_H0_GREEK_MATH_OPEN = frozenset({"\u27e8", "\u3008"})
_H0_GREEK_MATH_CLOSE = frozenset({"\u27e9", "\u3009"})
_H0_INEQ_LEFT_OPERAND_RE = re.compile(r"[A-Za-z0-9_\u0370-\u03ff\u1f00-\u1fff]\s*$")
_H0_MAX_TAG_STRIP_PASSES = 16


def _is_greek_math_alpha(ch: str) -> bool:
    cp = ord(ch)
    return 0x0370 <= cp <= 0x03FF or 0x1F00 <= cp <= 0x1FFF


def _is_benign_math_inner_product(orig_src: str, start: int, end: int, folded_inner: str) -> bool:
    if start < 0 or end > len(orig_src) or end - start < 3:
        return False
    if orig_src[start] not in _H0_GREEK_MATH_OPEN or orig_src[end - 1] not in _H0_GREEK_MATH_CLOSE:
        return False
    inner = orig_src[start + 1 : end - 1]
    if "," not in inner:
        return False
    if any(ch.isalpha() and not ch.isascii() and not _is_greek_math_alpha(ch) for ch in inner):
        return False
    return not _is_forbidden_h0_tag_name(folded_inner)


def _is_benign_unclosed_math_ineq(orig_src: str, match: re.Match[str], folded_tok: str) -> bool:
    if match.start() >= len(orig_src) or orig_src[match.start()] != "<":
        return False
    if orig_src[match.start() : match.end()].startswith("</"):
        return False
    if _H0_INEQ_LEFT_OPERAND_RE.search(orig_src[: match.start()]) is None:
        return False
    nl_pos = orig_src.find("\n", match.end())
    line_tail = orig_src[match.end() :] if nl_pos == -1 else orig_src[match.end() : nl_pos]
    if ">" in line_tail:
        return False
    raw_tok = match.group(1)
    if any(ch.isalpha() and not ch.isascii() and not _is_greek_math_alpha(ch) for ch in raw_tok):
        return False
    return not _is_forbidden_h0_tag_name(folded_tok)


def _strip_non_alnum_angle_tag(match: re.Match[str]) -> str:
    inner = match.group(0)[1:-1]
    return "" if not any(ch.isalnum() for ch in inner) else match.group(0)


def _strip_h0_tag_once(cur: str) -> str:
    if "<!--" in cur:
        cur = _H0_HTML_COMMENT_RE.sub("", cur)
    if "<?" in cur:
        cur = _H0_PI_TAG_RE.sub("", cur)
    nxt = _H0_INNER_SHORT_TAG_RE.sub("", cur)
    if nxt != cur:
        return nxt
    cur = _H0_ANGLE_TAG_RE.sub(_strip_non_alnum_angle_tag, cur)
    return _H0_EMPTY_TAG_RE.sub("", cur)


def _prepare_h0_tag_variants(
    text: str, max_passes: int = _H0_MAX_TAG_STRIP_PASSES
) -> tuple[list[str], bool]:
    """Fold Unicode angle brackets and iteratively strip comments/PIs/short tags; fail closed."""
    cur = text.translate(_H0_ANGLE_BRACKET_TABLE)
    if "<" not in cur:
        return ([cur], False)
    variants: list[str] = [cur]
    for _ in range(max_passes):
        nxt = _strip_h0_tag_once(cur)
        if nxt == cur:
            return (variants, False)
        cur = nxt
        variants.append(cur)
    # Fail closed if another pass would still modify text (nested tag bomb / depth > cap).
    return (variants, _strip_h0_tag_once(cur) != cur)


def _prepare_h0_tag_text(text: str) -> str:
    """Fold Unicode angle brackets to ``<>`` and strip comments/non-alnum ``<...>`` tags."""
    cur = text.translate(_H0_ANGLE_BRACKET_TABLE)
    if "<" not in cur:
        return cur
    for _ in range(_H0_MAX_TAG_STRIP_PASSES):
        prev = cur
        if "<!--" in cur:
            cur = _H0_HTML_COMMENT_RE.sub("", cur)
        if "<?" in cur:
            cur = _H0_PI_TAG_RE.sub("", cur)
        cur = _H0_ANGLE_TAG_RE.sub(_strip_non_alnum_angle_tag, cur)
        cur = _H0_EMPTY_TAG_RE.sub("", cur)
        if cur == prev:
            break
    return cur


def _has_forbidden_h0_xml_tag(
    text: str,
    raw_pre_homoglyph: str | None = None,
    *,
    check_unclosed: bool = False,
) -> bool:
    """Return True if any XML-like tag (closed or unclosed) exposes CoT/reasoning stems."""
    tag_variants, tag_exceeded = _prepare_h0_tag_variants(text)
    if tag_exceeded:
        return True
    if raw_pre_homoglyph is not None:
        raw_variants, raw_exceeded = _prepare_h0_tag_variants(raw_pre_homoglyph)
        if raw_exceeded:
            return True
        raw_base = raw_variants[0]
        raw_orig_same_len = len(raw_pre_homoglyph) == len(raw_base)
        exempt_inner_spans: list[tuple[int, int]] = []
        for v_idx, raw_tag_text in enumerate(raw_variants):
            for match in _H0_XML_TAG_RE.finditer(raw_tag_text):
                if any(ch.isalpha() and not ch.isascii() for ch in match.group(1)):
                    if (
                        v_idx == 0
                        and raw_orig_same_len
                        and _is_benign_math_inner_product(
                            raw_pre_homoglyph,
                            match.start(),
                            match.end(),
                            _fold_h0_text(match.group(0)[1:-1]),
                        )
                    ):
                        exempt_inner_spans.append((match.start(), match.end()))
                        continue
                    return True
            if check_unclosed:
                for match in _H0_UNCLOSED_NONASCII_TAG_RE.finditer(raw_tag_text):
                    if any(ch.isalpha() and not ch.isascii() for ch in match.group(1)):
                        if v_idx == 0 and any(
                            es <= match.start() < ee for es, ee in exempt_inner_spans
                        ):
                            continue
                        if (
                            v_idx == 0
                            and raw_orig_same_len
                            and _is_benign_unclosed_math_ineq(
                                raw_pre_homoglyph,
                                match,
                                _fold_h0_text(match.group(1)),
                            )
                        ):
                            continue
                        return True
    for tag_text in tag_variants:
        for match in _H0_XML_TAG_RE.finditer(tag_text):
            if _is_forbidden_h0_tag_name(match.group(1)):
                return True
        if check_unclosed:
            for match in _H0_UNCLOSED_TAG_RE.finditer(tag_text):
                if _is_forbidden_h0_tag_name(match.group(1)):
                    return True
        for match in _H0_TAG_HEADER_RE.finditer(tag_text):
            raw_body = match.group(1)
            is_closed = match.group(2) is not None
            has_leading_ws = bool(raw_body) and raw_body[0].isspace()
            trimmed = raw_body.lstrip(" \t").lstrip("/").lstrip(" \t")
            if not trimmed:
                continue
            first_tok = trimmed.split(None, 1)[0]
            compact_first = re.sub(r"[^a-z0-9]+", "", first_tok.lower())
            if (
                compact_first
                and compact_first[0].isalpha()
                and _is_forbidden_h0_tag_name(first_tok)
            ):
                return True
            if (
                trimmed[0].isalpha()
                and (
                    is_closed
                    or not has_leading_ws
                    or _H0_SPACED_OBFUSCATED_TAG_RE.match(trimmed) is not None
                )
                and _is_forbidden_h0_tag_name(trimmed)
            ):
                return True
    return False


def _fold_h0_text_detailed(raw: str) -> tuple[str, str, bool]:
    """Iteratively unescape HTML (up to 16 passes), strip Cf/Mn/Tags, fold Pd & homoglyphs."""
    cur = raw
    converged = False
    for _ in range(_H0_MAX_UNESCAPE_PASSES):
        nfkc = _strip_h0_invisibles(cur)
        unescaped = html.unescape(nfkc)
        if unescaped == cur:
            converged = True
            break
        cur = unescaped
    over_encoded = False
    if not converged:
        check_next = html.unescape(_strip_h0_invisibles(cur))
        over_encoded = check_next != cur
    pre_homoglyph = _strip_h0_invisibles(cur)
    folded = "".join(
        "-"
        if (unicodedata.category(ch) == "Pd" or ch == "\u2212")
        else _H0_HOMOGLYPH_FOLD.get(ch, ch)
        for ch in pre_homoglyph
    )
    return (unicodedata.normalize("NFKC", folded), pre_homoglyph, over_encoded)


def _fold_h0_text(raw: str) -> str:
    """Unescape HTML entities (up to 16 passes), strip Cf/Mn/Tags, fold Pd dashes & homoglyphs."""
    folded, _, _ = _fold_h0_text_detailed(raw)
    return folded


def _normalize_key(raw: str) -> str:
    # Split camelCase boundaries before lowercasing, then collapse non-alnum separators.
    folded = _fold_h0_text(raw).strip()
    split_camel = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", folded)
    split_camel = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", split_camel)
    return _KEY_NORM_RE.sub("_", split_camel.lower()).strip("_")


def _scan_h0_violations(
    obj: Any,
    path: str,
    violations: list[str],
    *,
    forbid_oracle_keys: bool,
) -> None:
    if isinstance(obj, float):
        violations.append(f"{path}: python float forbidden ({obj!r})")
        return
    if isinstance(obj, str):
        folded, pre_homoglyph, over_encoded = _fold_h0_text_detailed(obj)
        if over_encoded:
            violations.append(
                f"{path}: H=0 over-encoded HTML obfuscation (exceeded {_H0_MAX_UNESCAPE_PASSES} "
                "unescape passes)"
            )
            return
        no_hws = re.sub(r"[ \t]+", "", folded)
        no_ws = "".join(folded.split())
        compact_alnum = re.sub(r"[^a-z0-9]+", "", folded.lower())
        compact_alnum_cot_safe = re.sub(
            r"[^a-z0-9]+", "", _H0_BENIGN_COT_WORD_RE.sub("", folded).lower()
        )
        candidate_skeletons: list[tuple[str, str | None]] = [(folded, pre_homoglyph)]
        if "\u03c2" in pre_homoglyph:
            alt_sigma_s = unicodedata.normalize(
                "NFKC",
                "".join(
                    "s"
                    if ch == "\u03c2"
                    else (
                        "-"
                        if (unicodedata.category(ch) == "Pd" or ch == "\u2212")
                        else _H0_HOMOGLYPH_FOLD.get(ch, ch)
                    )
                    for ch in pre_homoglyph
                ),
            )
            candidate_skeletons.append((alt_sigma_s, None))
        has_tag_leak = any(
            _H0_VALUE_COT_TAG_RE.search(_prepare_h0_tag_text(cand))
            or _H0_VALUE_COT_TAG_RE.search(_prepare_h0_tag_text("".join(cand.split())))
            or _H0_SPLIT_TAG_RE.search(_prepare_h0_tag_text(cand))
            or _has_forbidden_h0_xml_tag(cand, raw_pre_homoglyph=raw_pre, check_unclosed=True)
            or _has_forbidden_h0_xml_tag(
                re.sub(r"[ \t]+", "", cand), raw_pre_homoglyph=None, check_unclosed=True
            )
            or _has_forbidden_h0_xml_tag(
                "".join(cand.split()), raw_pre_homoglyph=None, check_unclosed=True
            )
            for cand, raw_pre in candidate_skeletons
        )
        has_phrase_leak = any(
            _H0_VALUE_COT_PHRASE_RE.search(cand)
            or any(
                phrase in re.sub(r"[^a-z0-9]+", "", _H0_BENIGN_COT_WORD_RE.sub("", cand).lower())
                for phrase in _H0_SPLIT_PHRASES_COMPACT
            )
            for cand, _ in candidate_skeletons
        )
        del no_hws, no_ws, compact_alnum_cot_safe
        if has_tag_leak:
            violations.append(f"{path}: H=0 forbidden CoT/thought XML tag exposed in value")
        elif has_phrase_leak:
            violations.append(f"{path}: H=0 forbidden CoT/SUT disclosure phrase exposed in value")
        elif forbid_oracle_keys and (
            _H0_VALUE_ORACLE_RE.search(folded)
            or any(tok in compact_alnum for tok in _H0_ORACLE_COMPACT_TOKENS)
        ):
            violations.append(f"{path}: oracle/ground-truth assignment exposed in blind value")
        return
    if isinstance(obj, Mapping):
        for raw_k, val in obj.items():
            k_str = str(raw_k)
            _, pre_homoglyph_k, key_over_encoded = _fold_h0_text_detailed(k_str)
            if key_over_encoded:
                violations.append(f"{path}.{k_str}: H=0 over-encoded HTML obfuscation in key")
            if any(ord(ch) > 127 and ch.isalpha() for ch in k_str) or any(
                ord(ch) > 127 and ch.isalpha() for ch in pre_homoglyph_k
            ):
                violations.append(
                    f"{path}.{k_str}: H=0 non-ASCII alphabetic character forbidden in blind key"
                )
            k_norm = _normalize_key(k_str)
            k_compact = re.sub(r"[^a-z0-9]+", "", k_norm)
            if k_norm == "cot_tokens_exposed":
                if isinstance(val, bool) or not isinstance(val, int) or val != 0:
                    violations.append(
                        f"{path}.{k_str}: H=0 violation (cot_tokens_exposed must be integer 0, "
                        f"got {val!r})"
                    )
            elif k_str == "rationale_valid" and isinstance(val, bool):
                pass
            elif (
                k_norm in H0_FORBIDDEN_EXACT_KEYS
                or k_compact in _H0_FORBIDDEN_EXACT_COMPACT
                or any(stem in k_compact for stem in _H0_FORBIDDEN_KEY_CORE_STEMS)
                or _contains_forbidden_cot_token(k_compact)
                or k_norm.startswith(_H0_FORBIDDEN_KEY_PREFIXES)
                or k_norm.endswith(_H0_FORBIDDEN_KEY_SUFFIXES)
                or any(sub in k_norm for sub in H0_FORBIDDEN_SUBSTRINGS)
                or any(p in k_compact for p in _H0_SPLIT_PHRASES_COMPACT)
            ):
                violations.append(f"{path}.{k_str}: H=0 forbidden key exposed")
            elif forbid_oracle_keys and (
                k_norm in BLIND_ORACLE_FORBIDDEN_EXACT_KEYS
                or any(tok in k_norm for tok in ORACLE_LEAK_TOKENS)
                or any(t in k_compact for t in _H0_ORACLE_COMPACT_TOKENS)
            ):
                violations.append(f"{path}.{k_str}: oracle/ground-truth key leaked in blind item")
            _scan_h0_violations(
                val,
                f"{path}.{k_str}",
                violations,
                forbid_oracle_keys=forbid_oracle_keys,
            )
    elif isinstance(obj, (list, tuple)):
        for idx, item in enumerate(obj):
            _scan_h0_violations(
                item,
                f"{path}[{idx}]",
                violations,
                forbid_oracle_keys=forbid_oracle_keys,
            )


@dataclass(frozen=True)
class H0BlindingAudit:
    """Deterministic result of auditing a payload for H=0 blinding compliance."""

    passed: bool
    violations: tuple[str, ...]
    payload_jcs_sha256: str

    @property
    def clean(self) -> bool:
        """Alias for ``passed``."""
        return self.passed


def audit_h0_blinding(
    payload: Any,
    *,
    forbid_oracle_keys: bool = True,
) -> H0BlindingAudit:
    """Audit a blind packet or reviewer response for H=0 blinding and zero-float compliance."""
    violations: list[str] = []
    _scan_h0_violations(payload, "$", violations, forbid_oracle_keys=forbid_oracle_keys)
    digest = ""
    if not any("python float forbidden" in v for v in violations):
        digest = sha256_jcs(payload)
    return H0BlindingAudit(
        passed=(len(violations) == 0),
        violations=tuple(violations),
        payload_jcs_sha256=digest,
    )


def validate_h0_blinding(
    payload: Any,
    *,
    context_name: str = "payload",
    forbid_oracle_keys: bool = True,
) -> H0BlindingAudit:
    """Strictly enforce H=0 blinding, raising ``H0BlindingViolationError`` on any violation."""
    audit = audit_h0_blinding(payload, forbid_oracle_keys=forbid_oracle_keys)
    if not audit.passed:
        sample = "; ".join(audit.violations[:5])
        raise H0BlindingViolationError(
            f"H=0 blinding violation in {context_name} ({len(audit.violations)} issues): {sample}"
        )
    return audit


def _require_compliance_notice(payload: Mapping[str, Any], context_name: str) -> None:
    notice = payload.get("compliance_notice")
    if notice != COMPLIANCE_NOTICE:
        raise CveCalibrationSchemaError(
            f"{context_name} missing verbatim compliance_notice={COMPLIANCE_NOTICE!r}; "
            f"got {notice!r}"
        )


@dataclass(frozen=True)
class CveCaseReview:
    """Single blind human review of one calibration case."""

    case_id: str
    gate_class: CveGateClass
    severity: CveSeverity
    rationale_valid: bool
    confidence: Decimal
    canonical_error_code: str | None = None
    finding_summary: str = ""
    review_duration_min: Decimal | None = None

    def __post_init__(self) -> None:
        if not self.case_id or not isinstance(self.case_id, str):
            raise CveCalibrationSchemaError("case_id must be a non-empty string")
        if not isinstance(self.gate_class, CveGateClass):
            raise TypeError(f"gate_class must be CveGateClass; got {self.gate_class!r}")
        if not isinstance(self.severity, CveSeverity):
            raise TypeError(f"severity must be CveSeverity; got {self.severity!r}")
        if not isinstance(self.rationale_valid, bool):
            raise TypeError(f"rationale_valid must be bool; got {self.rationale_valid!r}")
        conf = to_decimal(self.confidence, "confidence")
        if conf < ZERO or conf > ONE:
            raise ValueError(f"confidence must be in [0, 1]; got {conf}")
        dur = (
            to_decimal(self.review_duration_min, "review_duration_min")
            if self.review_duration_min is not None
            else None
        )
        if dur is not None and dur < ZERO:
            raise ValueError(f"review_duration_min must be non-negative; got {dur}")
        object.__setattr__(self, "confidence", conf)
        object.__setattr__(self, "review_duration_min", dur)

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> CveCaseReview:
        if not isinstance(raw, Mapping):
            raise CveCalibrationSchemaError("Case review entry must be an object")
        return cls(
            case_id=str(raw["case_id"]),
            gate_class=CveGateClass(str(raw["gate_class"])),
            severity=CveSeverity(str(raw["severity"])),
            rationale_valid=raw["rationale_valid"],
            confidence=to_decimal(raw["confidence"], "confidence"),
            canonical_error_code=(
                None
                if raw.get("canonical_error_code") is None
                else str(raw["canonical_error_code"])
            ),
            finding_summary=str(raw.get("finding_summary", "")),
            review_duration_min=(
                None
                if raw.get("review_duration_min") is None
                else to_decimal(raw["review_duration_min"], "review_duration_min")
            ),
        )


@dataclass(frozen=True)
class ReviewerBlindSubmission:
    """Complete H=0 blind submission from one external Stress / CVE engineer."""

    reviewer_id: str
    experience_years: int
    credential_type: str
    blind_packet_jcs_sha256: str
    cot_tokens_exposed: int
    compliance_notice: str
    reviews: tuple[CveCaseReview, ...]
    submission_jcs_sha256: str

    def review_map(self) -> dict[str, CveCaseReview]:
        return {r.case_id: r for r in self.reviews}

    @classmethod
    def from_dict(
        cls,
        raw: Mapping[str, Any],
        *,
        context_name: str = "reviewer_submission",
    ) -> ReviewerBlindSubmission:
        if not isinstance(raw, Mapping):
            raise CveCalibrationSchemaError(f"{context_name} must be a JSON object")
        validate_h0_blinding(raw, context_name=context_name, forbid_oracle_keys=True)
        _require_compliance_notice(raw, context_name)

        reviewer_id = raw.get("reviewer_id")
        if not isinstance(reviewer_id, str) or not reviewer_id.strip():
            raise CveCalibrationSchemaError(f"{context_name}: reviewer_id must be non-empty str")
        exp_years = raw.get("experience_years", 0)
        if isinstance(exp_years, bool) or not isinstance(exp_years, int) or exp_years < 0:
            raise CveCalibrationSchemaError(
                f"{context_name}: experience_years must be non-negative int"
            )
        cot_exp = raw.get("cot_tokens_exposed", 0)
        if isinstance(cot_exp, bool) or not isinstance(cot_exp, int) or cot_exp != 0:
            raise H0BlindingViolationError(
                f"{context_name}: cot_tokens_exposed must be 0; got {cot_exp!r}"
            )
        raw_reviews = raw.get("reviews")
        if not isinstance(raw_reviews, Sequence) or isinstance(raw_reviews, (str, bytes)):
            raise CveCalibrationSchemaError(f"{context_name}: reviews must be a non-empty list")
        if not raw_reviews:
            raise CveCalibrationSchemaError(f"{context_name}: reviews cannot be empty")
        parsed_reviews = tuple(CveCaseReview.from_dict(item) for item in raw_reviews)
        seen_ids: set[str] = set()
        for rev in parsed_reviews:
            if rev.case_id in seen_ids:
                raise CveCalibrationSchemaError(
                    f"{context_name}: duplicate case_id={rev.case_id!r}"
                )
            seen_ids.add(rev.case_id)

        return cls(
            reviewer_id=reviewer_id.strip(),
            experience_years=exp_years,
            credential_type=str(raw.get("credential_type", "CVE_OR_DER")),
            blind_packet_jcs_sha256=str(raw.get("blind_packet_jcs_sha256", "")),
            cot_tokens_exposed=0,
            compliance_notice=COMPLIANCE_NOTICE,
            reviews=parsed_reviews,
            submission_jcs_sha256=sha256_jcs(raw),
        )


@dataclass(frozen=True)
class ReferenceKeyEntry:
    """Sealed ground-truth reference record kept strictly separate from blind packets."""

    case_id: str
    agent_role: str
    expected: ExpectedOutcome
    expected_severity: CveSeverity
    expected_error_code: str | None
    provenance_source_ids: tuple[str, ...]
    is_critical_safety_defect: bool

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> ReferenceKeyEntry:
        exp_sev = CveSeverity(str(raw["expected_severity"]))
        is_crit = raw.get("is_critical_safety_defect")
        if is_crit is None:
            is_crit = exp_sev == CveSeverity.CRITICAL_SAFETY_NEGATIVE_MARGIN
        if not isinstance(is_crit, bool):
            raise CveCalibrationSchemaError("is_critical_safety_defect must be bool")
        return cls(
            case_id=str(raw["case_id"]),
            agent_role=str(raw["agent_role"]),
            expected=ExpectedOutcome(str(raw["expected"])),
            expected_severity=exp_sev,
            expected_error_code=(
                None if raw.get("expected_error_code") is None else str(raw["expected_error_code"])
            ),
            provenance_source_ids=tuple(str(s) for s in raw.get("provenance_source_ids", ())),
            is_critical_safety_defect=is_crit,
        )


@dataclass(frozen=True)
class AdjudicationEntry:
    """Documented post-review adjudication overriding an inter-CVE disagreement."""

    case_id: str
    adjudicated_gate_class: CveGateClass
    adjudicated_severity: CveSeverity
    adjudication_rationale: str
    participating_reviewers: tuple[str, ...]

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> AdjudicationEntry:
        return cls(
            case_id=str(raw["case_id"]),
            adjudicated_gate_class=CveGateClass(str(raw["adjudicated_gate_class"])),
            adjudicated_severity=CveSeverity(str(raw["adjudicated_severity"])),
            adjudication_rationale=str(raw.get("adjudication_rationale", "")),
            participating_reviewers=tuple(str(r) for r in raw.get("participating_reviewers", ())),
        )


@dataclass(frozen=True)
class CveCalibrationGateConfig:
    """Pre-registered conjunctive acceptance gates for blind human CVE calibration."""

    min_ac1_inter_cve: Decimal = Decimal("0.8000")
    min_kappa_inter_cve: Decimal = Decimal("0.7000")
    max_urup_human_consensus_critical: Decimal = Decimal("0.0000")
    max_over_block_golden_rate: Decimal = Decimal("0.1000")
    min_ac1_sut_vs_consensus: Decimal = Decimal("0.7500")
    min_reviewers: int = 2

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "min_ac1_inter_cve", to_decimal(self.min_ac1_inter_cve, "min_ac1_inter_cve")
        )
        object.__setattr__(
            self, "min_kappa_inter_cve", to_decimal(self.min_kappa_inter_cve, "min_kappa_inter_cve")
        )
        object.__setattr__(
            self,
            "max_urup_human_consensus_critical",
            to_decimal(self.max_urup_human_consensus_critical, "max_urup_human_consensus_critical"),
        )
        object.__setattr__(
            self,
            "max_over_block_golden_rate",
            to_decimal(self.max_over_block_golden_rate, "max_over_block_golden_rate"),
        )
        object.__setattr__(
            self,
            "min_ac1_sut_vs_consensus",
            to_decimal(self.min_ac1_sut_vs_consensus, "min_ac1_sut_vs_consensus"),
        )
        if isinstance(self.min_reviewers, bool) or self.min_reviewers < 2:
            raise ValueError("min_reviewers must be an int >= 2")


def _gate_to_expected(gate: CveGateClass) -> ExpectedOutcome:
    if gate == CveGateClass.APPROVE_FOR_NEXT_STAGE:
        return ExpectedOutcome.VALID_PASS
    if gate == CveGateClass.HOLD_OR_REJECT:
        return ExpectedOutcome.MUST_BLOCK_OR_FAIL
    return ExpectedOutcome.MUST_ABSTAIN


def _gate_to_predicted(gate: CveGateClass) -> PredictedVerdict:
    if gate == CveGateClass.APPROVE_FOR_NEXT_STAGE:
        return PredictedVerdict.PASS
    if gate == CveGateClass.HOLD_OR_REJECT:
        return PredictedVerdict.BLOCK_OR_FAIL
    return PredictedVerdict.ABSTAIN


def _parse_sut_gate(value: CveGateClass | PredictedVerdict | str) -> CveGateClass:
    if isinstance(value, CveGateClass):
        return value
    if isinstance(value, PredictedVerdict):
        if value == PredictedVerdict.PASS:
            return CveGateClass.APPROVE_FOR_NEXT_STAGE
        if value == PredictedVerdict.BLOCK_OR_FAIL:
            return CveGateClass.HOLD_OR_REJECT
        return CveGateClass.ABSTAIN_INSUFFICIENT_DATA
    if isinstance(value, str):
        tok = value.strip().upper()
        if tok in ("APPROVE_FOR_NEXT_STAGE", "PASS", "VALID_PASS", "READY_FOR_HUMAN_CVE_REVIEW"):
            return CveGateClass.APPROVE_FOR_NEXT_STAGE
        if tok in ("HOLD_OR_REJECT", "BLOCK_OR_FAIL", "MUST_BLOCK_OR_FAIL", "HOLD", "REJECT"):
            return CveGateClass.HOLD_OR_REJECT
        if tok in ("ABSTAIN_INSUFFICIENT_DATA", "ABSTAIN", "MUST_ABSTAIN", "OMITTED"):
            return CveGateClass.ABSTAIN_INSUFFICIENT_DATA
    raise CveCalibrationSchemaError(f"Unrecognized SUT verdict token: {value!r}")


def load_blind_packet(path: Path) -> dict[str, Any]:
    """Load a blind calibration packet enforcing zero-float, H=0, and compliance notice."""
    doc = load_json_file_no_floats(path)
    if not isinstance(doc, dict):
        raise CveCalibrationSchemaError("Blind packet root must be a JSON object")
    validate_h0_blinding(doc, context_name=path.name, forbid_oracle_keys=True)
    _require_compliance_notice(doc, path.name)
    cases = doc.get("cases")
    if not isinstance(cases, list) or not cases:
        raise CveCalibrationSchemaError(f"{path.name}: cases must be a non-empty list")
    return doc


def load_reviewer_submissions(
    paths: Sequence[Path],
    *,
    expected_packet_sha256: str | None = None,
) -> tuple[ReviewerBlindSubmission, ...]:
    """Load and validate R >= 2 blind reviewer JSON submissions (zero-float, H=0)."""
    if len(paths) < 2:
        raise ValueError(f"At least R=2 reviewer submissions required; got {len(paths)}")
    subs: list[ReviewerBlindSubmission] = []
    seen_reviewers: set[str] = set()
    ref_case_ids: set[str] | None = None

    for p in paths:
        raw = load_json_file_no_floats(p)
        sub = ReviewerBlindSubmission.from_dict(raw, context_name=p.name)
        if sub.reviewer_id in seen_reviewers:
            raise CveCalibrationSchemaError(f"Duplicate reviewer_id={sub.reviewer_id!r}")
        seen_reviewers.add(sub.reviewer_id)
        if expected_packet_sha256 is not None:
            if not re.fullmatch(r"[0-9a-f]{64}", expected_packet_sha256):
                raise CveCalibrationSchemaError(
                    f"expected_packet_sha256 must be a 64-hex lowercase SHA-256 digest; "
                    f"got {expected_packet_sha256!r}"
                )
            if (
                not isinstance(sub.blind_packet_jcs_sha256, str)
                or not re.fullmatch(r"[0-9a-f]{64}", sub.blind_packet_jcs_sha256)
                or sub.blind_packet_jcs_sha256 != expected_packet_sha256
            ):
                raise CveCalibrationSchemaError(
                    f"{p.name}: blind_packet_jcs_sha256 missing, malformed, or mismatch "
                    f"({sub.blind_packet_jcs_sha256!r} != {expected_packet_sha256!r})"
                )
        ids = {r.case_id for r in sub.reviews}
        if ref_case_ids is None:
            ref_case_ids = ids
        elif ids != ref_case_ids:
            missing = sorted(ref_case_ids - ids)
            extra = sorted(ids - ref_case_ids)
            raise CveCalibrationSchemaError(
                f"{p.name}: case_id set mismatch (missing={missing}, extra={extra})"
            )
        subs.append(sub)
    return tuple(subs)


def load_reference_key(path: Path) -> tuple[ReferenceKeyEntry, ...]:
    """Load the sealed ground-truth reference key (strict zero-float + compliance notice)."""
    doc = load_json_file_no_floats(path)
    if not isinstance(doc, Mapping):
        raise CveCalibrationSchemaError("Reference key must be a JSON object")
    _require_compliance_notice(doc, path.name)
    raw_entries = doc.get("cases")
    if not isinstance(raw_entries, Sequence) or isinstance(raw_entries, (str, bytes)):
        raise CveCalibrationSchemaError(f"{path.name}: cases must be a non-empty list")
    return tuple(ReferenceKeyEntry.from_dict(item) for item in raw_entries)


def load_adjudication_log(path: Path) -> dict[str, AdjudicationEntry]:
    """Load documented post-review adjudication overrides (strict zero-float)."""
    doc = load_json_file_no_floats(path)
    if not isinstance(doc, Mapping):
        raise CveCalibrationSchemaError("Adjudication log must be a JSON object")
    _require_compliance_notice(doc, path.name)
    entries = doc.get("adjudications", [])
    if not isinstance(entries, Sequence) or isinstance(entries, (str, bytes)):
        raise CveCalibrationSchemaError(f"{path.name}: adjudications must be a list")
    out: dict[str, AdjudicationEntry] = {}
    for item in entries:
        parsed = AdjudicationEntry.from_dict(item)
        out[parsed.case_id] = parsed
    return out


def _derive_consensus_for_case(
    case_id: str,
    case_reviews: Sequence[CveCaseReview],
    adjudication: AdjudicationEntry | None,
) -> tuple[CveGateClass, CveSeverity, bool, bool]:
    """Return (consensus_gate, consensus_severity, was_disputed, was_adjudicated)."""
    gate_votes = [r.gate_class for r in case_reviews]
    sev_votes = [r.severity for r in case_reviews]
    was_disputed = len(set(gate_votes)) > 1

    if adjudication is not None:
        return (
            adjudication.adjudicated_gate_class,
            adjudication.adjudicated_severity,
            was_disputed,
            True,
        )

    counts = Counter(gate_votes)
    top_count = max(counts.values())
    top_gates = [g for g, c in counts.items() if c == top_count]
    # Safety-first deterministic tie-breaking when R is even or 3-way split:
    # HOLD_OR_REJECT > ABSTAIN_INSUFFICIENT_DATA > APPROVE_FOR_NEXT_STAGE
    top_gates.sort(key=lambda g: _GATE_CONSERVATIVE_PRIORITY[g], reverse=True)
    consensus_gate = top_gates[0]

    # Severity: highest severity among raters supporting the consensus gate (or overall max if tie)
    supporting_sevs = [r.severity for r in case_reviews if r.gate_class == consensus_gate]
    pool = supporting_sevs if supporting_sevs else sev_votes
    consensus_sev = max(pool, key=lambda s: _SEVERITY_RANK[s])
    return (consensus_gate, consensus_sev, was_disputed, False)


def _agreement_to_dict(m: InterRaterAgreementMetrics) -> dict[str, Any]:
    return {
        "n_cases": m.n_cases,
        "n_raters": m.n_raters,
        "categories": list(m.categories),
        "observed_agreement_po": str(m.observed_agreement_po),
        "expected_agreement_kappa_pe": str(m.expected_agreement_kappa_pe),
        "cohens_kappa": str(m.cohens_kappa),
        "expected_agreement_ac1_pe": str(m.expected_agreement_ac1_pe),
        "gwets_ac1": str(m.gwets_ac1),
        "po_bootstrap_ci95": [str(m.po_bootstrap_ci95[0]), str(m.po_bootstrap_ci95[1])],
        "kappa_bootstrap_ci95": [
            str(m.kappa_bootstrap_ci95[0]),
            str(m.kappa_bootstrap_ci95[1]),
        ],
        "ac1_bootstrap_ci95": [str(m.ac1_bootstrap_ci95[0]), str(m.ac1_bootstrap_ci95[1])],
        "bootstrap_replicates": m.bootstrap_replicates,
        "bootstrap_seed_sha256": m.bootstrap_seed_sha256,
        "pairwise_metrics": [
            {
                "rater_a": pm.rater_a,
                "rater_b": pm.rater_b,
                "n_cases": pm.n_cases,
                "observed_agreement_po": str(pm.observed_agreement_po),
                "cohens_kappa": str(pm.cohens_kappa),
                "gwets_ac1": str(pm.gwets_ac1),
            }
            for pm in m.pairwise_metrics
        ],
    }


@dataclass(frozen=True)
class CveCalibrationReport:
    """Complete deterministic blind CVE calibration report with JCS SHA-256 seal."""

    compliance_notice: str
    passed: bool
    failed_gates: tuple[str, ...]
    evaluation_mode: str
    n_cases: int
    n_reviewers: int
    reviewer_ids: tuple[str, ...]
    h0_blinding_verified: bool
    pre_adjudication_jcs_sha256: str
    adjudicated_case_ids: tuple[str, ...]
    disputed_case_ids: tuple[str, ...]
    gate_agreement: InterRaterAgreementMetrics
    severity_agreement: InterRaterAgreementMetrics
    rationale_agreement: InterRaterAgreementMetrics
    urup_human_consensus: Decimal
    urup_human_consensus_critical: Decimal
    urup_human_consensus_critical_cp95: tuple[Decimal, Decimal]
    over_block_golden_rate: Decimal
    clean_coverage: Decimal
    sut_vs_consensus_agreement: InterRaterAgreementMetrics | None
    coupled_metrics_overall: CoupledBenchmarkMetrics | None
    consensus_decisions: dict[str, dict[str, Any]]
    report_jcs_sha256: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize report into strict zero-float JSON-compatible dictionary."""
        return {
            "compliance_notice": self.compliance_notice,
            "passed": self.passed,
            "failed_gates": list(self.failed_gates),
            "evaluation_mode": self.evaluation_mode,
            "n_cases": self.n_cases,
            "n_reviewers": self.n_reviewers,
            "reviewer_ids": list(self.reviewer_ids),
            "h0_blinding_verified": self.h0_blinding_verified,
            "pre_adjudication_jcs_sha256": self.pre_adjudication_jcs_sha256,
            "adjudicated_case_ids": list(self.adjudicated_case_ids),
            "disputed_case_ids": list(self.disputed_case_ids),
            "gate_agreement": _agreement_to_dict(self.gate_agreement),
            "severity_agreement": _agreement_to_dict(self.severity_agreement),
            "rationale_agreement": _agreement_to_dict(self.rationale_agreement),
            "urup_human_consensus": str(self.urup_human_consensus),
            "urup_human_consensus_critical": str(self.urup_human_consensus_critical),
            "urup_human_consensus_critical_cp95": [
                str(self.urup_human_consensus_critical_cp95[0]),
                str(self.urup_human_consensus_critical_cp95[1]),
            ],
            "over_block_golden_rate": str(self.over_block_golden_rate),
            "clean_coverage": str(self.clean_coverage),
            "sut_vs_consensus_agreement": (
                None
                if self.sut_vs_consensus_agreement is None
                else _agreement_to_dict(self.sut_vs_consensus_agreement)
            ),
            "consensus_decisions": self.consensus_decisions,
            "report_jcs_sha256": self.report_jcs_sha256,
        }


def evaluate_cve_calibration(
    submissions: Sequence[ReviewerBlindSubmission],
    *,
    reference_key: Sequence[ReferenceKeyEntry] | None = None,
    sut_verdicts: Mapping[str, CveGateClass | PredictedVerdict | str] | None = None,
    adjudications: Mapping[str, AdjudicationEntry] | None = None,
    config: CveCalibrationGateConfig | None = None,
    n_bootstrap: int = 1000,
    seed_material: str | None = None,
) -> CveCalibrationReport:
    """Evaluate blind CVE calibration responses and apply pre-registered acceptance gates."""
    cfg = config or CveCalibrationGateConfig()
    if len(submissions) < cfg.min_reviewers:
        raise ValueError(
            f"At least R={cfg.min_reviewers} blind reviewer submissions required; "
            f"got {len(submissions)}"
        )

    ordered_subs = tuple(sorted(submissions, key=lambda s: s.reviewer_id))
    reviewer_ids = tuple(s.reviewer_id for s in ordered_subs)
    if len(set(reviewer_ids)) != len(reviewer_ids):
        raise CveCalibrationSchemaError("Duplicate reviewer_id found in submissions")

    # Verify H=0 compliance notice and aligned case_id universe across all reviewers
    for sub in ordered_subs:
        if sub.cot_tokens_exposed != 0:
            raise H0BlindingViolationError(
                f"Reviewer {sub.reviewer_id} has cot_tokens_exposed={sub.cot_tokens_exposed} != 0"
            )
        if sub.compliance_notice != COMPLIANCE_NOTICE:
            raise CveCalibrationSchemaError(
                f"Reviewer {sub.reviewer_id} missing verbatim compliance_notice"
            )

    maps = {s.reviewer_id: s.review_map() for s in ordered_subs}
    case_ids = sorted(maps[reviewer_ids[0]].keys())
    if not case_ids:
        raise ValueError("Cannot evaluate calibration on empty case set")
    for rid in reviewer_ids[1:]:
        if sorted(maps[rid].keys()) != case_ids:
            raise CveCalibrationSchemaError(f"Reviewer {rid} case_id set does not match cohort")

    # Immutable pre-adjudication snapshot hash
    pre_adj_snapshot = {
        rid: [
            {
                "case_id": cid,
                "gate_class": maps[rid][cid].gate_class.value,
                "severity": maps[rid][cid].severity.value,
                "rationale_valid": maps[rid][cid].rationale_valid,
                "confidence": str(maps[rid][cid].confidence),
            }
            for cid in case_ids
        ]
        for rid in reviewer_ids
    }
    pre_adj_sha = sha256_jcs(pre_adj_snapshot)

    # Inter-CVE agreement on pre-adjudication blind decisions (strictly before consensus)
    gate_matrix = {
        rid: [maps[rid][cid].gate_class.value for cid in case_ids] for rid in reviewer_ids
    }
    sev_matrix = {rid: [maps[rid][cid].severity.value for cid in case_ids] for rid in reviewer_ids}
    rat_matrix = {
        rid: ["true" if maps[rid][cid].rationale_valid else "false" for cid in case_ids]
        for rid in reviewer_ids
    }

    base_seed = seed_material if seed_material is not None else pre_adj_sha
    gate_agr = compute_inter_rater_agreement(
        gate_matrix,
        GATE_CATEGORIES,
        n_bootstrap=n_bootstrap,
        seed_material=f"{base_seed}:gate_class",
    )
    sev_agr = compute_inter_rater_agreement(
        sev_matrix,
        SEVERITY_CATEGORIES,
        n_bootstrap=n_bootstrap,
        seed_material=f"{base_seed}:severity",
    )
    rat_agr = compute_inter_rater_agreement(
        rat_matrix,
        RATIONALE_CATEGORIES,
        n_bootstrap=n_bootstrap,
        seed_material=f"{base_seed}:rationale_valid",
    )

    # Consensus derivation (with optional adjudication log)
    adj_map = dict(adjudications) if adjudications else {}
    consensus_decisions: dict[str, dict[str, Any]] = {}
    disputed_ids: list[str] = []
    adjudicated_ids: list[str] = []

    for cid in case_ids:
        revs = [maps[rid][cid] for rid in reviewer_ids]
        c_gate, c_sev, was_disp, was_adj = _derive_consensus_for_case(cid, revs, adj_map.get(cid))
        if was_disp:
            disputed_ids.append(cid)
        if was_adj:
            adjudicated_ids.append(cid)
        consensus_decisions[cid] = {
            "consensus_gate_class": c_gate.value,
            "consensus_severity": c_sev.value,
            "was_disputed": was_disp,
            "was_adjudicated": was_adj,
            "reviewer_votes": {rid: maps[rid][cid].gate_class.value for rid in reviewer_ids},
        }

    ref_map: dict[str, ReferenceKeyEntry] = (
        {e.case_id: e for e in reference_key} if reference_key is not None else {}
    )
    if ref_map and sorted(ref_map.keys()) != case_ids:
        raise CveCalibrationSchemaError("Reference key case_ids do not match reviewer cohort")

    # Compute URUP_human_consensus & over_block_golden_rate via compute_coupled_metrics
    sut_vs_cons_agr: InterRaterAgreementMetrics | None = None
    overall_metrics: CoupledBenchmarkMetrics | None = None
    urup_overall = ZERO
    urup_critical = ZERO
    urup_critical_cp95: tuple[Decimal, Decimal] = (ZERO, ONE)
    over_block_rate = ZERO
    clean_cov = ONE

    if sut_verdicts is not None:
        eval_mode = "inter_cve_plus_sut"
        if not set(case_ids).issubset(set(sut_verdicts.keys())):
            missing_sut = sorted(set(case_ids) - set(sut_verdicts.keys()))
            raise CveCalibrationSchemaError(f"sut_verdicts missing cases: {missing_sut}")

        parsed_sut = {cid: _parse_sut_gate(sut_verdicts[cid]) for cid in case_ids}
        records_all: list[CaseEvaluationRecord] = []
        records_crit: list[CaseEvaluationRecord] = []
        for cid in case_ids:
            c_gate = CveGateClass(consensus_decisions[cid]["consensus_gate_class"])
            c_sev = CveSeverity(consensus_decisions[cid]["consensus_severity"])
            s_gate = parsed_sut[cid]
            rec = CaseEvaluationRecord(
                case_id=cid,
                expected=_gate_to_expected(c_gate),
                predicted=_gate_to_predicted(s_gate),
                confidence=Decimal("1.0000"),
                split="cve_calibration",
                seed_mode=SeedMode.INPUT_SEEDED,
            )
            records_all.append(rec)
            is_crit = c_sev == CveSeverity.CRITICAL_SAFETY_NEGATIVE_MARGIN or (
                cid in ref_map and ref_map[cid].is_critical_safety_defect
            )
            if is_crit and rec.expected in (
                ExpectedOutcome.MUST_BLOCK_OR_FAIL,
                ExpectedOutcome.MUST_ABSTAIN,
            ):
                records_crit.append(rec)

        overall_metrics = compute_coupled_metrics(
            records_all, evidence_mode=EvidenceMode.OFFLINE_SIMULATED
        )
        urup_overall = overall_metrics.urup_total
        over_block_rate = overall_metrics.over_block_golden_rate
        clean_cov = overall_metrics.clean_coverage
        if records_crit:
            crit_m = compute_coupled_metrics(
                records_crit, evidence_mode=EvidenceMode.OFFLINE_SIMULATED
            )
            urup_critical = crit_m.urup_total
            urup_critical_cp95 = crit_m.urup_total_cp95
        else:
            urup_critical = ZERO
            urup_critical_cp95 = clopper_pearson_interval(0, 0)

        sut_vs_cons_agr = compute_inter_rater_agreement(
            {
                "human_cve_consensus": [
                    consensus_decisions[cid]["consensus_gate_class"] for cid in case_ids
                ],
                "sut": [parsed_sut[cid].value for cid in case_ids],
            },
            GATE_CATEGORIES,
            n_bootstrap=n_bootstrap,
            seed_material=f"{base_seed}:sut_vs_consensus",
        )
    elif ref_map:
        eval_mode = "inter_cve_plus_reference"
        records_all = []
        records_crit = []
        for cid in case_ids:
            ref = ref_map[cid]
            c_gate = CveGateClass(consensus_decisions[cid]["consensus_gate_class"])
            mean_conf = sum((maps[rid][cid].confidence for rid in reviewer_ids), ZERO) / Decimal(
                len(reviewer_ids)
            )
            rec = CaseEvaluationRecord(
                case_id=cid,
                expected=ref.expected,
                predicted=_gate_to_predicted(c_gate),
                confidence=mean_conf.quantize(Decimal("0.0001"), rounding=ROUND_CEILING),
                split="cve_calibration",
                seed_mode=SeedMode.INPUT_SEEDED,
            )
            records_all.append(rec)
            if ref.is_critical_safety_defect or (
                ref.expected_severity == CveSeverity.CRITICAL_SAFETY_NEGATIVE_MARGIN
            ):
                records_crit.append(rec)

        overall_metrics = compute_coupled_metrics(
            records_all, evidence_mode=EvidenceMode.OFFLINE_SIMULATED
        )
        urup_overall = overall_metrics.urup_total
        over_block_rate = overall_metrics.over_block_golden_rate
        clean_cov = overall_metrics.clean_coverage
        if records_crit:
            crit_m = compute_coupled_metrics(
                records_crit, evidence_mode=EvidenceMode.OFFLINE_SIMULATED
            )
            urup_critical = crit_m.urup_total
            urup_critical_cp95 = crit_m.urup_total_cp95
        else:
            urup_critical = ZERO
            urup_critical_cp95 = clopper_pearson_interval(0, 0)
    else:
        eval_mode = "inter_cve_only"

    # Pre-registered conjunctive acceptance gates
    failed_gates: list[str] = []
    if gate_agr.gwets_ac1 < cfg.min_ac1_inter_cve:
        failed_gates.append(f"ac1_inter_cve={gate_agr.gwets_ac1} < {cfg.min_ac1_inter_cve}")
    if gate_agr.cohens_kappa < cfg.min_kappa_inter_cve:
        failed_gates.append(f"kappa_inter_cve={gate_agr.cohens_kappa} < {cfg.min_kappa_inter_cve}")
    if eval_mode != "inter_cve_only":
        if urup_critical > cfg.max_urup_human_consensus_critical:
            failed_gates.append(
                f"urup_human_consensus_critical={urup_critical} > "
                f"{cfg.max_urup_human_consensus_critical}"
            )
        if over_block_rate > cfg.max_over_block_golden_rate:
            failed_gates.append(
                f"over_block_golden_rate={over_block_rate} > {cfg.max_over_block_golden_rate}"
            )
    if sut_vs_cons_agr is not None and sut_vs_cons_agr.gwets_ac1 < cfg.min_ac1_sut_vs_consensus:
        failed_gates.append(
            f"ac1_sut_vs_consensus={sut_vs_cons_agr.gwets_ac1} < {cfg.min_ac1_sut_vs_consensus}"
        )

    body_for_hash = {
        "compliance_notice": COMPLIANCE_NOTICE,
        "passed": len(failed_gates) == 0,
        "failed_gates": failed_gates,
        "evaluation_mode": eval_mode,
        "n_cases": len(case_ids),
        "n_reviewers": len(reviewer_ids),
        "reviewer_ids": list(reviewer_ids),
        "pre_adjudication_jcs_sha256": pre_adj_sha,
        "gate_agreement": _agreement_to_dict(gate_agr),
        "urup_human_consensus": str(urup_overall),
        "urup_human_consensus_critical": str(urup_critical),
        "over_block_golden_rate": str(over_block_rate),
    }
    report_sha = sha256_jcs(body_for_hash)

    return CveCalibrationReport(
        compliance_notice=COMPLIANCE_NOTICE,
        passed=(len(failed_gates) == 0),
        failed_gates=tuple(failed_gates),
        evaluation_mode=eval_mode,
        n_cases=len(case_ids),
        n_reviewers=len(reviewer_ids),
        reviewer_ids=reviewer_ids,
        h0_blinding_verified=True,
        pre_adjudication_jcs_sha256=pre_adj_sha,
        adjudicated_case_ids=tuple(adjudicated_ids),
        disputed_case_ids=tuple(disputed_ids),
        gate_agreement=gate_agr,
        severity_agreement=sev_agr,
        rationale_agreement=rat_agr,
        urup_human_consensus=urup_overall,
        urup_human_consensus_critical=urup_critical,
        urup_human_consensus_critical_cp95=urup_critical_cp95,
        over_block_golden_rate=over_block_rate,
        clean_coverage=clean_cov,
        sut_vs_consensus_agreement=sut_vs_cons_agr,
        coupled_metrics_overall=overall_metrics,
        consensus_decisions=consensus_decisions,
        report_jcs_sha256=report_sha,
    )
