"""Regression tests for S37 GAP-02 static-auditor fixes and live_external_audit bugs."""

from __future__ import annotations

import json
import urllib.error
from decimal import Decimal
from io import BytesIO
from typing import Any
from unittest.mock import patch

import pytest

from evidence_benchmarks.integrity_auditor import audit_runner_source_code
from evidence_benchmarks.live_external_audit import (
    CONSERVATIVE_FALLBACK_RATE,
    MODEL_CATALOG,
    BudgetExceededError,
    BudgetLedger,
    build_generation_request,
    call_gemini_budgeted,
    get_model_rate_eur_per_1m,
    get_model_spec,
    is_reasoning_model,
)


class _FakeHTTPResp:
    def __init__(self, body: dict[str, Any], status: int = 200) -> None:
        self._data = json.dumps(body).encode("utf-8")
        self.status = status

    def read(self) -> bytes:
        return self._data

    def __enter__(self) -> _FakeHTTPResp:
        return self

    def __exit__(self, *args: object) -> None:
        return None


# --- SANDBOX-002: dead-string constant bypasses vs genuine executable guards ---


@pytest.mark.parametrize(
    "snippet",
    [
        "import ast, subprocess\nast.parse('1')\n_unused = '__globals__'\n",
        "import ast, subprocess\nast.parse('1')\nBLOCKED = ('__subclasses__', '__globals__')\n",
        "import ast, subprocess\nast.parse('1')\nprint('__subclasses__')\n",
        "import ast, subprocess, logging\nast.parse('1')\nlogging.info('__globals__')\n",
        "import ast, subprocess\nast.parse('1')\nif node.attr == '__globals__':\n    pass\n",
        "import ast, subprocess\nast.parse('1')\nif node.attr.startswith('__'):\n    ...\n",
        (
            "import ast, subprocess\nast.parse('1')\n"
            "if node.attr.startswith('__'):\n    print('blocked')\n"
        ),
        (
            "import ast, subprocess\nast.parse('1')\n"
            "if node.attr.startswith('__'):\n    _ignored = 1\n"
        ),
        (
            "import ast, subprocess\nast.parse('1')\n"
            "if val == '__globals__':\n    raise ValueError('no')\n"
        ),
        (
            "import ast, subprocess\nast.parse('1')\n"
            "if 'x' == '__globals__':\n    raise ValueError('no')\n"
        ),
        (
            "import ast, subprocess\nast.parse('1')\n"
            "if False:\n    if node.attr.startswith('__'):\n        raise ValueError('no')\n"
        ),
        (
            "import ast, subprocess\nast.parse('1')\n"
            "if False and node.attr.startswith('__'):\n    raise ValueError('no')\n"
        ),
        (
            "import ast, subprocess\nast.parse('1')\n"
            "x = 'same' if node.attr.startswith('__') else 'same'\n"
        ),
        "import ast, subprocess\n'''__subclasses__ __globals__'''\nast.parse('1')\n",
        "import ast, subprocess\n# __subclasses__ __globals__ startswith('__')\nast.parse('1')\n",
    ],
)
def test_sandbox002_rejects_dead_strings_and_noop_branches(snippet: str) -> None:
    findings = audit_runner_source_code(snippet, "dead_guard.py")
    assert any(f.finding_id == "SANDBOX-002" for f in findings), f"Missed bypass:\n{snippet}"


@pytest.mark.parametrize(
    "snippet",
    [
        (
            "import ast, subprocess\n"
            "def ok(src):\n"
            "    t = ast.parse(src)\n"
            "    for n in ast.walk(t):\n"
            "        if isinstance(n, ast.Attribute) and n.attr.startswith('__'):\n"
            "            raise ValueError('dunder blocked')\n"
            "    return subprocess.run(['echo', 'ok'])\n"
        ),
        (
            "import ast, subprocess\n"
            "def ok(src):\n"
            "    t = ast.parse(src)\n"
            "    for n in ast.walk(t):\n"
            "        if isinstance(n, ast.Attribute) "
            "and n.attr in ('__subclasses__', '__globals__'):\n"
            "            return False\n"
            "    return True\n"
        ),
        (
            "import ast, subprocess\n"
            "def ok(src):\n"
            "    t = ast.parse(src)\n"
            "    for n in ast.walk(t):\n"
            "        if isinstance(n, ast.Attribute):\n"
            "            attr_name = n.attr\n"
            "            if attr_name.startswith('__'):\n"
            "                raise ValueError('dunder')\n"
            "    return True\n"
        ),
        (
            "import ast, subprocess\n"
            "def ok(src):\n"
            "    t = ast.parse(src)\n"
            "    for n in ast.walk(t):\n"
            "        if not (isinstance(n, ast.Attribute) and n.attr.startswith('__')):\n"
            "            pass\n"
            "        else:\n"
            "            raise ValueError('dunder')\n"
            "    return True\n"
        ),
        (
            "import ast, subprocess\n"
            "def ok(src):\n"
            "    t = ast.parse(src)\n"
            "    for n in ast.walk(t):\n"
            "        assert not (isinstance(n, ast.Attribute) and n.attr.startswith('__'))\n"
            "    return True\n"
        ),
        (
            "import ast, subprocess\n"
            "def ok(n):\n"
            "    ast.parse('1')\n"
            "    return 'block' if n.attr.startswith('__') else 'allow'\n"
        ),
        (
            "import ast, subprocess\n"
            "def ok(src):\n"
            "    t = ast.parse(src)\n"
            "    return [\n"
            "        n for n in ast.walk(t)\n"
            "        if isinstance(n, ast.Attribute) and not n.attr.startswith('__')\n"
            "    ]\n"
        ),
        (
            "import ast, subprocess\n"
            "def ok(src):\n"
            "    t = ast.parse(src)\n"
            "    assert not any(\n"
            "        isinstance(n, ast.Attribute) and n.attr.startswith('__')\n"
            "        for n in ast.walk(t)\n"
            "    )\n"
            "    return True\n"
        ),
    ],
)
def test_sandbox002_accepts_executable_ast_dunder_guards(snippet: str) -> None:
    findings = audit_runner_source_code(snippet, "valid_guard.py")
    assert not any(f.finding_id == "SANDBOX-002" for f in findings), f"False positive:\n{snippet}"


# --- NUMORACLE-002: AST numeric tolerance verification ---


@pytest.mark.parametrize(
    "snippet",
    [
        "def f(ms):\n    # tolerance\n    return ms >= 0\n",
        "def f(ms, protocol):\n    return ms >= 0 and protocol == 'ok'\n",
        "def f(ms):\n    '''tolerance'''\n    return ms >= 0\n",
        "def f(ms):\n    return ms >= 0 and abs(0) <= 1\n",
        "def f(ms):\n    return ms >= 0 and abs(-5) <= 10\n",
        "def f(ms):\n    return ms >= 0 and abs(1 - 2) <= 1\n",
        "def f(ms):\n    return ms >= 0 and abs(ms) <= 10\n",
        "def f(ms):\n    return ms >= 0 and abs(ms - ms) <= 1e-6\n",
        "def f(ms, exp):\n    return ms >= 0 and abs(ms - exp) >= 0\n",
        "import math\ndef f(ms):\n    return ms >= 0 and math.isclose(1.0, 1.0)\n",
        "import math\ndef f(ms):\n    return ms >= 0 and math.isclose(ms, ms)\n",
        (
            "from decimal import Decimal\n"
            "def f(ms, tol):\n"
            "    return ms >= 0 and Decimal('1.0').copy_abs() <= tol\n"
        ),
        (
            "def f(ms, exp, tol):\n"
            "    if False:\n"
            "        assert abs(ms - exp) <= tol\n"
            "    return ms >= 0\n"
        ),
    ],
)
def test_numoracle002_rejects_substring_and_trivial_abs_bypasses(snippet: str) -> None:
    findings = audit_runner_source_code(snippet, "weak_oracle.py")
    assert any(f.finding_id == "NUMORACLE-002" for f in findings), f"Missed bypass:\n{snippet}"


@pytest.mark.parametrize(
    "snippet",
    [
        "def f(ms, exp, tol):\n    return ms >= 0 and abs(ms - exp) <= tol\n",
        "def f(ms, exp, tol):\n    return ms >= 0 and tol >= abs(ms - exp)\n",
        (
            "def f(ms, exp, tol):\n"
            "    if abs(ms - exp) > tol:\n"
            "        raise AssertionError('bad')\n"
            "    return ms >= 0\n"
        ),
        "def f(ms, exp, rel_tol):\n    return ms >= 0 and abs(ms - exp) / abs(exp) <= rel_tol\n",
        (
            "from decimal import Decimal\n"
            "def f(ms):\n"
            "    return ms >= 0 and abs(ms - Decimal('1.5')) <= Decimal('0.01')\n"
        ),
        (
            "import math\n"
            "def f(ms, exp):\n"
            "    return ms >= 0 and math.isclose(ms, exp, rel_tol=1e-6)\n"
        ),
        (
            "import numpy as np\n"
            "def f(ms, exp):\n"
            "    return ms >= 0 and np.isclose(ms, exp, atol=1e-6)\n"
        ),
        "from math import isclose\ndef f(ms, exp):\n    return ms >= 0 and isclose(ms, exp)\n",
        "def f(ms, exp, tol):\n    return ms >= 0 and (ms - exp).copy_abs() <= tol\n",
        (
            "def f(ms, exp, tol):\n"
            "    diff = ms - exp\n"
            "    return ms >= 0 and diff.copy_abs() <= tol\n"
        ),
    ],
)
def test_numoracle002_accepts_real_ast_tolerance_checks(snippet: str) -> None:
    findings = audit_runner_source_code(snippet, "good_oracle.py")
    assert not any(f.finding_id == "NUMORACLE-002" for f in findings), f"False positive:\n{snippet}"


# --- SANDBOX-001: narrow check expansions + benign re.compile ---


@pytest.mark.parametrize(
    "snippet",
    [
        "compile('1', '<x>', 'eval')",
        "__import__('os')",
        "import builtins\nbuiltins.exec('x=1')",
        "import builtins as b\nb.exec('x=1')",
        "import builtins\nfn = builtins.exec",
        "from builtins import exec as run_it\nrun_it('x=1')",
        "getattr(mod, 'exec')('x=1')",
        "getattr(mod, 'ex' + 'ec')('x=1')",
        "getattr(mod, 'eval')('1')",
        "getattr(mod, 'compile')('1', '<x>', 'eval')",
        "getattr(mod, '__import__')('os')",
        "import builtins\nbuiltins.getattr(mod, 'exec')('x=1')",
        "import importlib\nimportlib.import_module('os')",
        "import importlib as il\nil.import_module('os')",
        "from importlib import import_module\nimport_module('os')",
        "from importlib import import_module as im\nim('os')",
        "import importlib.util\nimportlib.util.spec_from_file_location('m', 'm.py')",
    ],
)
def test_sandbox001_flags_expanded_exec_and_import_vectors(snippet: str) -> None:
    findings = audit_runner_source_code(snippet, "escape.py")
    assert any(f.finding_id == "SANDBOX-001" for f in findings), f"Missed vector:\n{snippet}"


def test_sandbox001_does_not_flag_benign_re_compile() -> None:
    src = "import re, ast\nPAT = re.compile(r'^\\d+$')\ndef scan(s):\n    return ast.parse(s)\n"
    findings = audit_runner_source_code(src, "regex_ok.py")
    assert not any(f.finding_id in ("SANDBOX-001", "SANDBOX-002") for f in findings)


# --- live_external_audit.py: thinking-token double-count, reasoning config, pricing, billing ---


def test_thinking_tokens_zero_candidates_not_double_counted() -> None:
    ledger = BudgetLedger(max_budget_eur=Decimal("1.00"))
    cases = [
        # candidatesTokenCount explicitly 0 with thoughtsTokenCount=500 -> out_tok MUST be 500
        (
            {
                "promptTokenCount": 100,
                "candidatesTokenCount": 0,
                "thoughtsTokenCount": 500,
                "totalTokenCount": 600,
            },
            100,
            500,
            500,
        ),
        # candidatesTokenCount missing with thoughtsTokenCount=500 -> out_tok MUST be 500
        (
            {
                "promptTokenCount": 100,
                "thoughtsTokenCount": 500,
                "totalTokenCount": 600,
            },
            100,
            500,
            500,
        ),
        # candidatesTokenCount missing without thoughts -> total - prompt = 50
        (
            {"promptTokenCount": 100, "totalTokenCount": 150},
            100,
            50,
            0,
        ),
        # all zero counts preserved
        (
            {"promptTokenCount": 0, "candidatesTokenCount": 0, "thoughtsTokenCount": 0},
            0,
            0,
            0,
        ),
    ]
    for idx, (usage, exp_in, exp_out, exp_think) in enumerate(cases):

        def fake_urlopen(_req: Any, timeout: int = 45, _u: dict[str, int] = usage) -> _FakeHTTPResp:
            return _FakeHTTPResp(
                {
                    "candidates": [{"finishReason": "MAX_TOKENS", "content": {"parts": []}}],
                    "usageMetadata": _u,
                }
            )

        with patch("urllib.request.urlopen", side_effect=fake_urlopen):
            resp = call_gemini_budgeted(
                ledger=ledger,
                api_key="AIzaSyFAKEKEY1234567890abcdefghij",
                suite="L1",
                case_id=f"tok-{idx}",
                model_id="gemini-4-helium",
                system_prompt="sys",
                user_prompt="usr",
                max_output_tokens=8192,
                max_retries=0,
            )
        assert resp.ok is True
        assert resp.input_tokens == exp_in
        assert resp.output_tokens == exp_out
        assert resp.thoughts_tokens == exp_think
        assert resp.billing_uncertain is False


@pytest.mark.parametrize(
    "model_id",
    [
        "gemini-4-helium",
        "gemini-4-hydrogen",
        "gemini-4-carbon",
        "gemini-4-future-preview",
        "gemini-2.5-pro",
        "gemini-3.1-pro-preview",
        "gemini-3.1-pro-custom",
    ],
)
def test_reasoning_models_enforce_thinking_budget_and_8192_max_output(model_id: str) -> None:
    assert is_reasoning_model(model_id) is True
    req = build_generation_request(
        model_id=model_id,
        system_prompt="sys",
        user_prompt="usr",
        max_output_tokens=512,  # caller asks too low
    )
    gen_cfg = req["generationConfig"]
    assert gen_cfg["maxOutputTokens"] >= 8192
    assert gen_cfg["thinkingConfig"]["thinkingBudget"] > 0

    if model_id in MODEL_CATALOG:
        assert MODEL_CATALOG[model_id].default_max_output_tokens >= 8192


def test_preflight_reserves_effective_8192_plus_thinking_budget() -> None:
    # For gemini-4-helium (6.90 EUR/1M out): 8192+1024 = 9216 out -> ~0.063590 EUR.
    # A budget of 0.02 EUR would allow raw 512 tokens, so it MUST raise BudgetExceededError.
    ledger = BudgetLedger(max_budget_eur=Decimal("0.02"))
    with pytest.raises(BudgetExceededError):
        call_gemini_budgeted(
            ledger=ledger,
            api_key="AIzaSyFAKEKEY1234567890abcdefghij",
            suite="L1",
            case_id="preflight-r",
            model_id="gemini-4-helium",
            system_prompt="sys",
            user_prompt="usr",
            max_output_tokens=512,
            max_retries=0,
        )
    assert ledger.aborted_for_budget is True


@pytest.mark.parametrize(
    "unknown_variant",
    [
        "gemini-2.5-flash-ultra",
        "gemini-4-helium-ultra",
        "gemini-4-carbon-ultra",
        "gemini-2.5-pro-ultra",
        "gemini-3.8-flash-pro-max",
        "gemini-2.5-flashx",
    ],
)
def test_model_pricing_strict_match_blocks_ultra_underpricing(unknown_variant: str) -> None:
    assert get_model_spec(unknown_variant) is None
    assert get_model_rate_eur_per_1m(unknown_variant) == CONSERVATIVE_FALLBACK_RATE


def test_model_pricing_matches_exact_and_numeric_snapshots() -> None:
    assert get_model_spec("gemini-2.5-flash") is MODEL_CATALOG["gemini-2.5-flash"]
    assert get_model_spec("models/gemini-2.5-flash") is MODEL_CATALOG["gemini-2.5-flash"]
    assert get_model_spec("gemini-2.5-flash-001") is MODEL_CATALOG["gemini-2.5-flash"]
    assert get_model_spec("gemini-2.5-flash-lite") is MODEL_CATALOG["gemini-2.5-flash-lite"]


def test_billing_uncertain_on_5xx_and_timeouts_not_on_404_or_200() -> None:
    ledger = BudgetLedger(max_budget_eur=Decimal("5.00"))

    def http_500(req: Any, timeout: int = 45) -> _FakeHTTPResp:
        raise urllib.error.HTTPError(req.full_url, 500, "Internal Error", None, BytesIO(b"boom"))

    def http_503(req: Any, timeout: int = 45) -> _FakeHTTPResp:
        raise urllib.error.HTTPError(req.full_url, 503, "Unavailable", None, BytesIO(b"busy"))

    def timeout_err(req: Any, timeout: int = 45) -> _FakeHTTPResp:
        raise TimeoutError("read timed out")

    def url_timeout(req: Any, timeout: int = 45) -> _FakeHTTPResp:
        raise urllib.error.URLError(TimeoutError("timed out"))

    def http_404(req: Any, timeout: int = 45) -> _FakeHTTPResp:
        raise urllib.error.HTTPError(req.full_url, 404, "Not Found", None, BytesIO(b"missing"))

    def http_200(req: Any, timeout: int = 45) -> _FakeHTTPResp:
        return _FakeHTTPResp(
            {
                "candidates": [{"finishReason": "STOP", "content": {"parts": [{"text": "{}"}]}}],
                "usageMetadata": {"promptTokenCount": 10, "candidatesTokenCount": 5},
            }
        )

    for case_id, side_eff, exp_ok, exp_uncertain in [
        ("c-500", http_500, False, True),
        ("c-503", http_503, False, True),
        ("c-to", timeout_err, False, True),
        ("c-uto", url_timeout, False, True),
        ("c-404", http_404, False, False),
        ("c-200", http_200, True, False),
    ]:
        with (
            patch("urllib.request.urlopen", side_effect=side_eff),
            patch("time.sleep", return_value=None),
        ):
            resp = call_gemini_budgeted(
                ledger=ledger,
                api_key="AIzaSyFAKEKEY1234567890abcdefghij",
                suite="L1",
                case_id=case_id,
                model_id="gemini-3.8-flash",
                system_prompt="sys",
                user_prompt="usr",
                max_output_tokens=512,
                max_retries=0,
            )
        assert resp.ok is exp_ok
        assert resp.billing_uncertain is exp_uncertain

    summary = ledger.summary_dict()
    assert summary["billing_uncertain"] is True
    assert summary["billing_uncertain_calls"] == 4
