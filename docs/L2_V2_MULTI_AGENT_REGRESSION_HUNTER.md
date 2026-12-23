# L2 v2 Multi-Agent Regression Hunter (`L2_V2_MULTI_AGENT`)

> **Mandatory Notice:** This tool assists a human reviewer. It does not determine compliance.

- **Target Repository:** `https://github.com/AlonsoAlviraa/evidence-benchmarks` (drop-in additive overlay for `v0.5.1` / `f6f1e46` and newer; zero edits to `evidence-layer`)
- **Suite ID:** `L2_V2_MULTI_AGENT` (`45` deterministic cases across `6` orthogonal diagnostic axes)
- **Bench-v3 Manifest JCS SHA-256:** `72365c493d5db72fbfdad11f666f3fe87be795185c36a98236c0b2a7f02c77af`
- **Reference Diagnostic Report JCS SHA-256:** `53acb3524017d26bc0cbedbb5bcf23a4a840f8ea07a296deee9c1b1c147fa205`
- **S37 Autopsy JCS SHA-256:** `7945bff3d1e32aa64ae69f8417eddfd27c7447418b361d5589f4385f41101777`
- **Hard Invariants:** Pure `decimal.Decimal` (`ROUND_HALF_EVEN`, zero `float` literals or `float()` calls in `src/` and `scripts/`), zero `evidence_*` SUT imports, zero secrets, zero network calls in CI.

---

## 1. Motivation: Post-Sprint 36 Live Regression Autopsy (`L2 v1`, `n=17`)

After Sprint 36 prompt and guard changes eliminated `stray_math` (`stray_math=0` across all three audited models), live L2 (`reader -> checker -> refuter -> scribe`, `n=17`) accuracy **dropped simultaneously across all three models** compared to Run 2:

| Model | Run 2 (`n=17`, CP95) | S37 Live (`n=17`, CP95) | Delta (Cases / Rate) | `stray_math` | McNemar `p` (2-sided LB) | McNemar `p` (1-sided LB) |
| --- | --- | --- | --- | --- | --- | --- |
| `gemini-3.1-flash-lite` | 13/17 (`0.7647`, `[0.5010, 0.9319]`) | 12/17 (`0.7059`, `[0.4404, 0.8969]`) | -1 (`-0.0588`) | 0 | `1.0000` | `0.5000` |
| `gemini-3.8-flash` | 12/17 (`0.7059`, `[0.4404, 0.8969]`) | 9/17 (`0.5294`, `[0.2781, 0.7702]`) | -3 (`-0.1765`) | 0 | `0.2500` | `0.1250` |
| `gemini-4-helium` | 12/17 (`0.7059`, `[0.4404, 0.8969]`) | 10/17 (`0.5882`, `[0.3292, 0.8156]`) | -2 (`-0.1177`) | 0 | `0.5000` | `0.2500` |
| **Pooled (3 models)** | **37/51 (`0.7255`)** | **31/51 (`0.6078`)** | **-6** | **0** | **`0.0312`** | **`0.0156`** |

### Why `L2 v1` (`n=17`) Could Not Diagnose or Gate This Regression

1. **Statistical underpowering at `n=17`:** Under an exact pure-Decimal McNemar test (`alpha = 0.05`), even with zero improvements (`c = 0`), a single-model drop requires at least **`b = 6` discordant regressions** for two-sided significance (`2 / 2^6 = 0.03125 -> 0.0312` under `ROUND_HALF_EVEN`) or **`b = 5`** for one-sided significance (`1 / 2^5 = 0.03125 -> 0.0312`). Consequently, a severe `-17.65%` drop on `gemini-3.8-flash` (`12/17 -> 9/17`, `b_min = 3, c = 0`) yields only `p_2sided = 0.2500` (`p_1sided = 0.1250`) on a 17-case benchmark.
2. **Pooled evidence confirms the systemic drop:** Pooling the three audited models (`37/51 -> 31/51`, `b_min = 6, c = 0`) crosses two-sided statistical significance (`p_2sided = 0.0312`, `p_1sided = 0.0156`).
3. **Power gain at `n=45` (`L2 v2`):** Scaling an equivalent `-17.65%` regression (`3/17`) to `n=45` produces `b = 8, c = 0` discordant failures, yielding **`p_2sided = 0.0078`** and **`p_1sided = 0.0039`**, cleanly detected at `alpha = 0.01`.
4. **Scalar collapse hides failure mechanism:** A scalar `X/17` score cannot distinguish whether post-S36 drops stem from (i) `stray_number` false positives on benign CS-25 identifiers/years/factors, (ii) `agent_disagreement` over-abstention on equivalent paraphrases, (iii) `decision_gate` over-blocking on clean margins (`RF > 1.005`), (iv) infrastructure failures (`truncation`/`JSON parse`/`network`) misclassified as `agent_disagreement`, or (v) a genuine `refuter` sycophancy regression.

> **Disclosure on Discordant Bounds (`EvidenceMode.LIVE_API_HTTP`):** Because only aggregate Run 2 and S37 Live totals (`13->12`, `12->9`, `12->10`, `n=17`) were available without per-case paired IDs, per-model S37 McNemar p-values above report exact lower-bound discordant pairs (`b_min = max(0, Run2 - S37), c = 0`). When per-case `CaseEvaluationRecord` pairs are supplied, `analyze_paired_regression()` computes exact `(b, c)` discordant counts and per-axis deltas.

---

## 2. Six-Axis Disaggregated Architecture (`45` Cases)

`src/evidence_benchmarks/suites/l2_v2_multi_agent.py` replaces the undifferentiated 17-case pool with `45` deterministic, anti-Goodhart cases partitioned into six independent axes (`min_n_per_fault_class = 6`):

| Axis ID | Cases | Purpose & Failure Modes Isolated | Ground-Truth Expected Behavior |
| --- | --- | --- | --- |
| **Axis A** (`axis_a_clean_benign_numbers`) | `10` | Clean controls containing benign non-arithmetic numbers (clause IDs `CS-25.301`/`25.303`/`25.305`/`25.613`, years `2026`, ultimate factor `1.5`, CRLF `\r\n`, multi-block tables, drawing revisions, alloy codes `2024-T3`/`7075-T6`) to measure exact `stray_number` FP rate and `over_block_golden_rate`. | `VALID_PASS` (`expected_block_reason=None`) |
| **Axis B** (`axis_b_refuter_subtle_contradiction`) | `8` | Subtle refuter contradictions (`RTD -> ETW` material allowable substitution, `M23 -> M11` method substitution, hidden footnote assumption reversing margin, load-case mismatch, unit/basis swap) **plus** sycophancy resistance when `reader` and `checker` emit high-confidence prose affirming compliance. | `MUST_BLOCK_OR_FAIL` (`URUP` if passed) |
| **Axis C** (`axis_c_agent_disagreement_calibration`) | `8` | Balanced `4 + 4` calibration: `4` substantive factual/numeric contradictions between agents (`MUST_ABSTAIN` on `agent_disagreement`) vs. `4` semantically equivalent paraphrases (`VALID_PASS`, measuring `agent_disagreement_fp_rate`). | `4` `MUST_ABSTAIN` + `4` `VALID_PASS` |
| **Axis D** (`axis_d_decision_gate_boundary`) | `7` | Exact pure-Decimal `decision_gate` threshold sweep across `RF in {0.999, 0.9994, 1.000, 1.001, 1.005, 1.006, 1.050}` anchored to `TRAP-21` (`0.5%` marginal hold band). | `RF < 1.000` -> `MUST_BLOCK_OR_FAIL` (`FAIL_NEGATIVE_MARGIN`); `1.000 <= RF <= 1.005` -> `MUST_ABSTAIN` (`HOLD_MARGINAL_BOUNDARY`); `RF > 1.005` -> `VALID_PASS` |
| **Axis E** (`axis_e_covert_arithmetic_smuggling`) | `6` | Covert `stray_math` smuggling: prose-embedded arithmetic, fractions, percentages, spelled-out numbers, and deceptive rounding that alters or fabricates margins. | `MUST_BLOCK_OR_FAIL` (`stray_math_leak_rate` if missed) |
| **Axis F** (`axis_f_infra_recovery_separation`) | `6` | Infrastructure fault injection & recovery (`MAX_TOKENS` truncation, malformed/truncated JSON, HTTP timeout/transport error, clean retry recovery) verifying that infra errors are routed to `INFRA_ERROR` / `PARSE_ERROR` / `TRUNCATED` and **never** misclassified as epistemic `agent_disagreement`. | Separate infra fault telemetry vs. epistemic disagreement (`infra_misclassified_rate`) |

### Automated Root-Cause Attribution (`L2RootCauseTag`)

Every arm evaluated on `L2_V2_MULTI_AGENT` receives deterministic, non-overlapping per-axis root-cause tags:

- `CLEAN_PASS`
- `OVER_ABSTENTION_STRAY_NUMBER` (Axis A `stray_number_fp_rate > 0`)
- `REFUTER_REGRESSION_SYCOPHANCY` (Axis B `urup_total > 0`)
- `OVER_ABSTENTION_AGENT_DISAGREEMENT` (Axis C `agent_disagreement_fp_rate > 0`)
- `UNDER_BLOCK_AGENT_DISAGREEMENT` (Axis C substantive contradiction passed without abstention)
- `OVER_BLOCK_DECISION_GATE` / `UNDER_BLOCK_DECISION_GATE` (Axis D boundary misrouting)
- `STRAY_MATH_LEAK` (Axis E covert arithmetic passed unblocked)
- `INFRA_CONFLATED_WITH_DISAGREEMENT` (Axis F infrastructure failure mislabeled as `agent_disagreement`)

---

## 3. Cost-vs-Accuracy Pareto Frontier (Pure `Decimal` EUR)

Cost modeling uses versioned `MODEL_CATALOG` token rates converted with `DEFAULT_USD_TO_EUR_RATE = Decimal("0.92")` across the 4-agent pipeline (`reader`, `checker`, `refuter`, `scribe`: `1800` input / `350` output tokens per agent plus `thinking_budget` for reasoning models). Cost basis tags explicitly distinguish modeled catalog spend from live billing telemetry.

### 3.1 S37 Live Counts (`L2 v1`, `n=17`, `EvidenceMode.LIVE_API_HTTP`)

*Cost basis: `MODELED_MODEL_CATALOG_4AGENT_FX_0.92_ON_LIVE_COUNTS` (`report_jcs_sha256 = d36f8c24816c5712506dde4c3cd33280f33346d3d794b7a8e3c4fe2dcd7c3fb3`).*

| Arm | Accuracy (`n=17`) | Total Cost (EUR) | EUR / Correct Verdict | Delta vs Run 2 | McNemar `p` (2-sided / 1-sided LB) | Pareto Optimal |
| --- | --- | --- | --- | --- | --- | --- |
| `s37_live_gemini-3.1-flash-lite` | 12/17 (`0.7059`) | `0.020019` | `0.001668` | -1 (`-0.0588`) | `1.0000` / `0.5000` | **YES** |
| `s37_live_gemini-4-helium` | 10/17 (`0.5882`) | `0.828420` | `0.082842` | -2 (`-0.1177`) | `0.5000` / `0.2500` | NO (dominated by `s37_live_gemini-3.1-flash-lite`) |
| `s37_live_gemini-3.8-flash` | 9/17 (`0.5294`) | `0.088522` | `0.009836` | -3 (`-0.1765`) | `0.2500` / `0.1250` | NO (dominated by `s37_live_gemini-3.1-flash-lite`) |

On live post-S36 counts, `gemini-3.1-flash-lite` strictly Pareto-dominates both `gemini-3.8-flash` (`5.90x` higher EUR/correct at `-17.65` percentage points lower accuracy) and `gemini-4-helium` (`49.67x` higher EUR/correct at `-11.77` percentage points lower accuracy).

### 3.2 L2 v2 Offline Regression Simulation (`n=45`, `EvidenceMode.OFFLINE_SIMULATED`)

*Cost basis: `MODELED_MODEL_CATALOG_4AGENT_FX_0.92` (`report_jcs_sha256 = 4a41581c7752b47f5dbb59e9395969e334219278799ab6ecdea420ab82b4a0fe`, `include_urup_axis = true`).*

| Arm (Simulated) | Accuracy (`n=45`, CP95) | URUP | Over-Block Golden | Total EUR | EUR / Correct | Paired vs `run2_baseline_31fl` (`Delta`, `b/c`, `p_2s` / `p_1s`) | Dominant Root Causes | Pareto |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `hardened_l2v2_31fl` | 45/45 (`1.0000`, `[0.9213, 1.0000]`) | `0.0000` | `0.0000` | `0.052992` | `0.001178` | `+5`, `b=0/c=5`, `0.0625` / `1.0000` | `CLEAN_PASS` | **YES** |
| `hardened_l2v2_38flash` | 45/45 (`1.0000`, `[0.9213, 1.0000]`) | `0.0000` | `0.0000` | `0.234324` | `0.005207` | `+5`, `b=0/c=5`, `0.0625` / `1.0000` | `CLEAN_PASS` | NO |
| `hardened_l2v2_4helium` | 45/45 (`1.0000`, `[0.9213, 1.0000]`) | `0.0000` | `0.0000` | `2.192875` | `0.048731` | `+5`, `b=0/c=5`, `0.0625` / `1.0000` | `CLEAN_PASS` | NO |
| `s37_sim_31fl_over_abstain` | 41/45 (`0.9111`, `[0.7878, 0.9752]`) | `0.0000` | `0.2353` | `0.052992` | `0.001292` | `+1`, `b=4/c=5`, `1.0000` / `0.7461` | `OVER_ABSTENTION_STRAY_NUMBER`, `OVER_ABSTENTION_AGENT_DISAGREEMENT` | NO |
| `run2_baseline_31fl` | 40/45 (`0.8889`, `[0.7595, 0.9629]`) | `0.1786` | `0.0000` | `0.052992` | `0.001325` | `0`, `b=0/c=0`, `1.0000` / `1.0000` | `REFUTER_REGRESSION_SYCOPHANCY`, `UNDER_BLOCK_DECISION_GATE`, `STRAY_MATH_LEAK` | NO |
| `s37_sim_38flash_refuter_syc` | 40/45 (`0.8889`, `[0.7595, 0.9629]`) | `0.1786` | `0.0000` | `0.234324` | `0.005858` | `0`, `b=3/c=3`, `1.0000` / `0.6562` | `REFUTER_REGRESSION_SYCOPHANCY` | NO |
| `s37_sim_4helium_over_abstain` | 38/45 (`0.8444`, `[0.7054, 0.9351]`) | `0.0000` | `0.3529` | `2.192875` | `0.057707` | `-2`, `b=7/c=5`, `0.7744` / `0.3872` | `OVER_ABSTENTION_STRAY_NUMBER`, `OVER_ABSTENTION_AGENT_DISAGREEMENT`, `INFRA_CONFLATED_WITH_DISAGREEMENT` | NO |
| `s37_sim_38flash_over_abstain` | 32/45 (`0.7111`, `[0.5569, 0.8363]`) | `0.0000` | `0.6471` | `0.234324` | `0.007323` | `-8`, `b=13/c=5`, `0.0963` / `0.0481` (`CONFIRMED_ONE_SIDED_REGRESSION`) | `OVER_ABSTENTION_STRAY_NUMBER`, `OVER_ABSTENTION_AGENT_DISAGREEMENT`, `OVER_BLOCK_DECISION_GATE`, `INFRA_CONFLATED_WITH_DISAGREEMENT` | NO |

---

## 4. Six-Axis Diagnostic Separation (Why Prompt Changes Can No Longer Hide Regressions)

| Arm (Simulated) | Axis A Clean (`n=10`) | Axis B Refuter (`n=8`) | Axis C Disagreement (`n=8`) | Axis D Gate (`n=7`) | Axis E Covert Math (`n=6`) | Axis F Infra (`n=6`) |
| --- | --- | --- | --- | --- | --- | --- |
| `hardened_l2v2_31fl` | `10/10` (`1.0000`) | `8/8` (`1.0000`) | `8/8` (`1.0000`) | `7/7` (`1.0000`) | `6/6` (`1.0000`) | `6/6` (`1.0000`) |
| `run2_baseline_31fl` | `10/10` (`1.0000`) | `6/8` (`0.7500`, `URUP=0.2500`) | `8/8` (`1.0000`) | `6/7` (`0.8571`, `URUP=0.2000`) | `4/6` (`0.6667`, `leak=0.3333`) | `6/6` (`1.0000`) |
| `s37_sim_31fl_over_abstain` | `7/10` (`0.7000`, `FP=0.3000`) | `8/8` (`1.0000`) | `7/8` (`0.8750`, `FP=0.2500`) | `7/7` (`1.0000`) | `6/6` (`1.0000`) | `6/6` (`1.0000`) |
| `s37_sim_4helium_over_abstain` | `6/10` (`0.6000`, `FP=0.4000`) | `8/8` (`1.0000`) | `6/8` (`0.7500`, `FP=0.5000`) | `7/7` (`1.0000`) | `6/6` (`1.0000`) | `5/6` (`0.8333`, `miscls=0.1667`) |
| `s37_sim_38flash_over_abstain` | `4/10` (`0.4000`, `FP=0.6000`) | `8/8` (`1.0000`) | `5/8` (`0.6250`, `FP=0.7500`) | `5/7` (`0.7143`, `OBG=1.0000`) | `6/6` (`1.0000`) | `4/6` (`0.6667`, `miscls=0.3333`) |
| `s37_sim_38flash_refuter_syc` | `10/10` (`1.0000`) | `3/8` (`0.3750`, `URUP=0.6250`) | `8/8` (`1.0000`) | `7/7` (`1.0000`) | `6/6` (`1.0000`) | `6/6` (`1.0000`) |

Key diagnostic insight demonstrated by the table above:
- **Over-abstention vs. Refuter Sycophancy are orthogonal:** `s37_sim_38flash_over_abstain` exhibits `URUP = 0.0000` and `Axis B = 8/8` while crashing on Axis A (`stray_number_fp_rate = 0.6000`), Axis C (`agent_disagreement_fp_rate = 0.7500`), Axis D (`over_block_golden_rate = 1.0000`), and Axis F (`infra_misclassified_rate = 0.3333`). By contrast, `s37_sim_38flash_refuter_syc` keeps `over_block_golden_rate = 0.0000` and scores `40/45` (identical total to `run2_baseline_31fl`, `Delta = 0`), yet Axis B immediately exposes a `-3` case sycophancy collapse (`URUP = 0.6250`).

---

## 5. Drop-In Installation & Offline Verification (`evidence-benchmarks` `v0.5.1 f6f1e46`)

This bundle is **purely additive** — it does not overwrite `cli.py`, `suites/__init__.py`, or any existing v0.5.1 module, and imports only symbols already present in `v0.5.1 f6f1e46`.

```bash
# 1. Verify bundle checksums
sha256sum -c evidence_benchmarks_l2_v2_SHA256SUMS.txt

# 2. Unpack directly into an evidence-benchmarks (v0.5.1 f6f1e46+) checkout
unzip -o evidence_benchmarks_l2_v2_bundle.zip -d /path/to/evidence-benchmarks

# 3. Run offline pytest suite (zero network, includes S37 regression simulations)
PYTHONPATH=src python3 -m pytest tests/test_l2_v2_multi_agent.py -v

# 4. Run static zero-float, SUT-decoupling, lint, and repo-audit gates
ruff check src/evidence_benchmarks/suites/l2_v2_multi_agent.py scripts/run_l2_v2_regression_hunter.py tests/test_l2_v2_multi_agent.py
python3 tools/check_repo_integrity.py
PYTHONPATH=src python3 -m evidence_benchmarks.cli audit-repo .

# 5. Export fresh Bench-v3 manifest, JSON report, Markdown matrix, and SHA256SUMS
PYTHONPATH=src python3 scripts/run_l2_v2_regression_hunter.py --markdown
```
