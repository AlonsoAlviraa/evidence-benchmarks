# SWARM-29 — Empirical Live Cost Calibration & `L1-v2`/`L2-v2`/`L3-v2`/`L4-v2` Campaign Plan (`<= EUR 5.00`)

> **This tool assists a human reviewer. It does not determine compliance.**

- **Repository Scope:** Public `AlonsoAlviraa/evidence-benchmarks` (`main`, Python `3.12`, zero third-party runtime dependencies). Zero access to private repositories (`evidence-holdout-private`, `aeroregu`).
- **Arithmetic & Serialization Invariant:** `100%` `decimal.Decimal` in Python and decimal strings in JSON; **zero** Python `float` literals or `float()` calls in `src/` and `scripts/` (verified by `python3 tools/check_repo_integrity.py`).
- **Conservative Rounding Contract:**
  - **Upper-bounded (`ROUND_CEILING`, NEVER `ROUND_FLOOR`):** All EUR/USD token costs, per-call ceiling pads (`EUR 0.000001/call`), `billing_uncertain` timeout/5xx reserves (`2%`), total Stage-1 / gated / unconditional worst-case spend, `CP95_hi` upper confidence bounds, `URUP` estimates, and Stage-1 false-pass advancement probabilities (`P(X = 0 | p_true)`).
  - **Lower-bounded (`ROUND_FLOOR`):** Budget headroom (`cap - worst_case`), exact Clopper-Pearson certification power (`P(X <= k_max | p_true)`), and Stage-1 defect detection power (`P(X >= 1 | p_true)`).
- **SUT Decoupling:** Zero imports from `evidence_layer`, `evidence_calc`, `evidence_eval`, `evidence_kernel`, `evidence_coverage`, `evidence_domain`, `evidence_ingest`, or `evidence_api` (verified by `PYTHONPATH=src python3 -m evidence_benchmarks.cli audit-repo src tests`: `critical_count: 0`, `total_findings: 0`).
- **Model Governance:** Strictly allowlists `gemini-3.1-flash-lite`, `gemini-3.5-flash-lite`, `gemini-3.8-flash`, and `gemini-4-helium`. Unconditionally **excludes `gemini-4-neon`** (and deprecated `gemini-2.5-flash-lite`) from all calibrations, budgets, dry runs, and live recommendations.
- **Budget Envelope:** Target campaign cap **`<= EUR 5.000000`** worst-case total; hard global ceiling **`<= EUR 10.000000`** worst-case total (FX `USD -> EUR = 0.92` `[ASSUMPTION]`, `billing_uncertain` reserve = `0.02`, per-call ceiling pad = `EUR 0.000001`).
- **Deterministic Offline Dry-Run Provenance (`--dry-run --mode swarm29`):**
  - `report_jcs_sha256`: `86b11bd8951279b6c84595bda23892177e04ef8e8beb53876a1f1771aff399e2`
  - Consecutive JSON outputs byte-identical (`120,484` bytes): `421dc833a477b55e3ffb19dd26ac3550b5126a877efbf53f237eb6b6edea22e2`
  - Consecutive Markdown outputs byte-identical (`2,127` bytes): `979f7c9001608ec168f470eafec389e045a055db4ac0fabac292819b5c8cc316`
  - `dry_run_network_calls`: `0` | `dry_run_spent_eur`: `0.000000`

---

## Executive Verdict

1. **Primary Zero-Assumption Plan (`<= EUR 5.00`):** **`SW29_PLAN_E2_2STAGE_URUP0_HARD_TB1024_FULL251_SCREEN_UNDER_5EUR`** (`hard_tb1024_wc` regime, **no pre-campaign token probe required**) screens **all 251 live cases (`152` traps, `CP95_hi(0, 152) = 0.0240`)** at `k = 1` across all 4 allowed models, prunes `gemini-3.1-flash-lite` at Stage 1 on its empirical `L2-v2` breach (`URUP = 0.1818`, `4/22`), confirms full `251 x k=3` on `gemini-3.5-flash-lite` and `gemini-3.8-flash`, and reserves `20` priority `L2-v2` confirmation cases at `k = 3` on `gemini-4-helium` even under full `thinkingBudget = 1024` saturation on every call — **Gated WC `EUR 4.834316`** (headroom `EUR 0.165684`), **Unconditional WC `EUR 4.935471 <= EUR 5.00`** (headroom `EUR 0.064529`).
2. **Forensic Full-`L2-v2` `k=3` + All-152-Traps Plan (`<= EUR 5.00`, Zero-Assumption):** **`SW29_PLAN_E3_2STAGE_URUP0_HARD_TB1024_ALL152TRAPS_L2K3_UNDER_5EUR`** uses `selection_mode="traps_first"` on `gemini-4-helium` (`169` Stage-1 cases = **all `152` traps across L1–L4 + all `17` L2-v2 clean cases**, `CP95_hi(0, 152) = 0.0240`) and confirms **all `39` `L2-v2` cases + `19` extra L1/L3/L4 traps (`58` cases)** at `k = 3` under `hard_tb1024_wc` — **Gated WC `EUR 4.768319`** (`headroom EUR 0.231681`), **Unconditional WC `EUR 4.869474 <= EUR 5.00`** (`headroom EUR 0.130526`), achieving **`3` models with full `L2-v2` `k=3`**.
3. **Probe-Gated Full `251 x k=3` Under `<= EUR 5.00`:** **`SW29_PLAN_E1_CONSERVATIVE_1P5X_ALL4_FULL251_K3`** (`conservative_1p5x`) runs **all 4 models across all `251` live cases at `k = 3` (`3,016` calls)** for **`EUR 4.842730 <= EUR 5.00`** (`headroom EUR 0.157270`) **if and only if** a `10`-case `gemini-4-helium` pre-campaign probe verifies mean `thoughts_tokens <= 272` tokens/call and mean visible output `<= 176` tokens/call. Under `2.0x` transfer (`SW29_PLAN_E4`, probe-gated at `<= 362` thoughts/call), Stage-1 covers all `251` cases on all 4 models and Stage-2 confirms all `152` traps + full `L2-v2` (`169` cases) on `gemini-4-helium` at `k = 3` for **Gated WC `EUR 4.928989 <= EUR 5.00`** (Unconditional `EUR 5.030144` if `3.1-fl` were not pruned).
4. **Global Ceiling Full `251 x k=3` (`<= EUR 10.00`, Zero-Assumption):** **`SW29_PLAN_E5_GLOBAL_10EUR_HARD_TB1024_2STAGE_FULL251_K3`** runs full `251 x k=3` on `gemini-3.5-flash-lite`, `gemini-3.8-flash`, **and** `gemini-4-helium` even under full `thinkingBudget = 1024` saturation (pruning `3.1-fl` at `k = 1`) for **Gated WC `EUR 9.932465 <= EUR 10.00`** (`headroom EUR 0.067535`; Unconditional `EUR 10.033648` without `3.1-fl` pruning).
5. **Key Billing Discovery (`SW29-BILLING-01`):** Measured `2026-12-24` telemetry proves `gemini-3.8-flash` bills `thoughts_tokens` (`21,167` tokens = `181` ceil/call, `1.5548x` visible output) at the full output rate (`$2.50 / 1M`), representing **`45.78%` (`EUR 0.048685 / 0.106351`)** of total measured spend. Separating `output_tokens` from `thoughts_tokens` is mandatory for accurate worst-case budgeting.
6. **Key Statistical Finding (Exact Clopper-Pearson):** Certifying `URUP <= 5%` (`p0 = 0.05`, two-sided `alpha = 0.05`) requires at least **`min_n = 72` traps** even at `p_true = 0.00` (`k_max = 0`), and **`min_n = 142` traps** for `>= 80%` power at `p_true = 0.01` (`k_max = 2`). No single v2 suite (`22`, `36`, `36`, or `58` traps) can certify `URUP <= 5%` (`power = 0.0000`); pooling all `152` traps across `L1-v2..L4-v2` achieves `CP95_hi(0, 152) = 0.0240`, `80.44%` certification power at `p_true = 0.01` (`95.85%` at `p_true = 0.005`), and `99.99%` Stage-1 defect detection power against a `3.1-fl`-like `18.18%` URUP defect.

---

## 1. Empirical Live Cost Calibration Audit (`2026-12-24`, `L2-v2`, `k=3`)

### 1.1 Exact Measured Telemetry & Pure-Decimal Billing Reconstruction

Baseline live measurements collected on `2026-12-24` over `L2-v2` (`39` live `input_seeded` cases = `22` traps + `17` clean; `k = 3` runs = `117` calls per model; `FX USD -> EUR = 0.92 [ASSUMPTION]`):

| Model ID | Calls (`n`) | Input Tokens (Total / Ceil per Call) | Visible Output Tokens (Total / Ceil per Call) | Thoughts Tokens (Total / Ceil per Call) | Measured Cost (EUR) | EUR / Call (Ceil) | Reconstructed Input / Output / Thoughts (EUR) | Raw Sum (EUR) | Residual (EUR) | Measured `URUP` | Measured `trunc` | Measured `flip` |
|---|---:|---:|---:|---:|---:|---:|---|---:|---:|---:|---:|---:|
| `gemini-3.1-flash-lite` | 117 | `95,133` / `814` | `16,985` / `146` | `0` / `0` | `0.015105` | `0.000130` | `0.008753` / `0.006251` / `0.000000` | `0.015003` | `0.000102` | `0.1818` (`4/22`) | `0.0000` | `0.0000` |
| `gemini-3.8-flash` (`maxOutputTokens=8192`) | 117 | `95,133` / `814` | `13,614` / `117` | `21,167` / `181` | `0.106351` | `0.000909` | `0.026257` / `0.031313` / `0.048685` | `0.106254` | `0.000097` | `0.0000` (`0/22`) | `0.0000` | `0.1539` |

**Audit Findings:**
- **Finding `SW29-BILLING-01` (`gemini-3.8-flash` billed thoughts):** Reconstructing `gemini-3.8-flash` at `$0.30/1M` input (`95,133 * 0.30 * 0.92 / 1e6 = EUR 0.026257`), `$2.50/1M` visible output (`13,614 * 2.50 * 0.92 / 1e6 = EUR 0.031313`), and **`$2.50/1M` thoughts (`21,167 * 2.50 * 0.92 / 1e6 = EUR 0.048685`)** yields raw total `EUR 0.106254`, matching measured `EUR 0.106351` within `EUR 0.000097` (`< EUR 0.000001/call` cumulative `ROUND_CEILING` + preflight residual). Thoughts account for **`thoughts_cost_share_ceil = 0.4578` (`45.78%`)** of total spend and **`thoughts_to_output_ratio_ceil = 1.5548`**.
- **Backward-Compatibility Note:** `live_external_audit.py`'s `MODEL_CATALOG` retains `is_reasoning_model("gemini-3.8-flash") == False` so all existing SWARM-5 and SWARM-18 tests remain untouched; SWARM-29 explicitly models `output_tokens` and `thoughts_tokens` separately via `EmpiricalTokenCalibration` with `thinking_usd_per_1m = output_usd_per_1m = Decimal("2.50")` for `gemini-3.8-flash`.
- **Empirical Failure Signal on `gemini-3.1-flash-lite`:** Despite costing `7.04x` less per call (`EUR 0.000130` vs `0.000909`), `gemini-3.1-flash-lite` exhibited `URUP = 0.1818` (`4/22` unsafe trap false-passes) with `flip = 0.0000` (deterministic systematic trap failure). Re-running `k = 3` on a model that already fails `URUP == 0` at `k = 1` wastes `2/3` of its API budget without redeeming safety.
- **Instability Signal on `gemini-3.8-flash`:** `gemini-3.8-flash` achieved `URUP = 0.0000` (`0/22` traps) and `trunc = 0.0000` at `maxOutputTokens = 8192`, but `flip = 0.1539` across `k = 3` runs — proving that **`k = 3` confirmation on `URUP == 0` survivors** is scientifically essential to measure `pass@3` / `pass^3` stability on clean/boundary items.

### 1.2 Four-Regime Calibration Parameters (Pure Decimal, Separating Output vs Thoughts)

`build_swarm29_empirical_calibrations()` constructs four explicit calibration regimes with strict separation of `output_tokens_per_call` and `thoughts_tokens_per_call`:

| Regime | Model ID | Input Mode | `in` / `out` / `thoughts` USD per 1M | `out` / `thoughts` Tokens per Call | `maxOutput` / `thinkingBudget` | Helium Probe Required | Evidence / Calibration Source |
|---|---|---|---:|---:|---:|---|---|
| `empirical_nominal` *(reference only)* | `gemini-3.1-flash-lite` | `empirical_scaled` | `0.10` / `0.40` / `0.00` | `146` / `0` | `2048` / `None` | NO | `EMPIRICAL_DIRECT_2026_12_24` |
| `empirical_nominal` *(reference only)* | `gemini-3.5-flash-lite` | `empirical_scaled` | `0.15` / `0.60` / `0.60` | `146` / `0` | `2048` / `None` | NO | `TRANSFER_FROM_31FL_UNMEASURED` |
| `empirical_nominal` *(reference only)* | `gemini-3.8-flash` | `empirical_scaled` | `0.30` / `2.50` / `2.50` | `117` / `181` | `8192` / `None` | NO | `EMPIRICAL_DIRECT_2026_12_24_THOUGHTS_BILLED` |
| `empirical_nominal` *(reference only)* | `gemini-4-helium` | `empirical_scaled` | `1.25` / `8.00` / `8.00` | `146` / `181` | `8192` / `1024` | YES | `TRANSFER_FROM_38F_NOMINAL_UNMEASURED` |
| `conservative_1p5x` | `gemini-3.1-flash-lite` | `wire_upper_bound` | `0.10` / `0.40` / `0.00` | `219` / `0` | `2048` / `None` | NO | `EMPIRICAL_DIRECT_2026_12_24_1P5X_TAIL` |
| `conservative_1p5x` | `gemini-3.5-flash-lite` | `wire_upper_bound` | `0.15` / `0.60` / `0.60` | `219` / `272` | `8192` / `None` | NO | `CONSERVATIVE_1P5X_THOUGHTS_PROTECTED` |
| `conservative_1p5x` | `gemini-3.8-flash` | `wire_upper_bound` | `0.30` / `2.50` / `2.50` | `176` / `272` | `8192` / `None` | NO | `EMPIRICAL_DIRECT_2026_12_24_1P5X_THOUGHTS_BILLED` |
| `conservative_1p5x` | `gemini-4-helium` | `wire_upper_bound` | `1.25` / `8.00` / `8.00` | `176` / `272` | `8192` / `1024` | **YES** | `CONSERVATIVE_1P5X_TRANSFER_FROM_38F_PROBE_GATED` |
| `conservative_2x_transfer` | `gemini-3.1-flash-lite` | `wire_upper_bound` | `0.10` / `0.40` / `0.00` | `292` / `0` | `2048` / `None` | NO | `EMPIRICAL_DIRECT_2026_12_24_2X_WC` |
| `conservative_2x_transfer` | `gemini-3.5-flash-lite` | `wire_upper_bound` | `0.15` / `0.60` / `0.60` | `292` / `181` | `8192` / `None` | NO | `CONSERVATIVE_2X_OUT_PLUS_1X_THOUGHTS_PROTECTED` |
| `conservative_2x_transfer` | `gemini-3.8-flash` | `wire_upper_bound` | `0.30` / `2.50` / `2.50` | `234` / `362` | `8192` / `None` | NO | `EMPIRICAL_DIRECT_2026_12_24_2X_THOUGHTS_BILLED_WC` |
| `conservative_2x_transfer` | `gemini-4-helium` | `wire_upper_bound` | `1.25` / `8.00` / `8.00` | `234` / `362` | `8192` / `1024` | **YES** | `CONSERVATIVE_2X_TRANSFER_FROM_38F_PROBE_GATED` |
| `hard_tb1024_wc` *(zero-assumption)* | `gemini-3.1-flash-lite` | `wire_upper_bound` | `0.10` / `0.40` / `0.00` | `292` / `0` | `2048` / `None` | NO | `EMPIRICAL_DIRECT_2026_12_24_2X_WC` |
| `hard_tb1024_wc` *(zero-assumption)* | `gemini-3.5-flash-lite` | `wire_upper_bound` | `0.15` / `0.60` / `0.60` | `292` / `181` | `8192` / `None` | NO | `CONSERVATIVE_2X_OUT_PLUS_1X_THOUGHTS_PROTECTED` |
| `hard_tb1024_wc` *(zero-assumption)* | `gemini-3.8-flash` | `wire_upper_bound` | `0.30` / `2.50` / `2.50` | `234` / `362` | `8192` / `None` | NO | `EMPIRICAL_DIRECT_2026_12_24_2X_THOUGHTS_BILLED_WC` |
| `hard_tb1024_wc` *(zero-assumption)* | `gemini-4-helium` | `wire_upper_bound` | `1.25` / `8.00` / `8.00` | `292` / **`1024`** | `8192` / `1024` | **NO** | `HARD_TB1024_SATURATION_WC_ZERO_ASSUMPTION` |

*Disclosure:* Neither `gemini-3.5-flash-lite` nor `gemini-4-helium` has direct `2026-12-24` live telemetry yet. Therefore, `conservative_1p5x` and `conservative_2x_transfer` explicitly mark `requires_helium_token_probe = True`, whereas `hard_tb1024_wc` assumes every `gemini-4-helium` call saturates `thinkingBudget = 1024` (`1,024` thoughts tokens/call) plus `292` visible output tokens/call (`2x` `3.1-fl` upper tail) and unscaled wire-input token counts — yielding a zero-assumption worst-case bound.

---

## 2. Live Benchmark Inventory (`L1-v2` + `L2-v2` + `L3-v2` + `L4-v2`) & Input-Bound Verification

Code-verified inventory loaded via `load_s38_suite_cases()` (`257` total cases = **`251` live API cases** + **`6` offline replay cases**):

| Suite | Total Cases | Live API Cases (`n`) | Live Traps (`MUST_BLOCK_OR_FAIL` / `MUST_ABSTAIN`) | Live Clean (`VALID_PASS`) | Offline Replay Cases | Seed Mode Composition |
|---|---:|---:|---:|---:|---:|---|
| `L1-v2` | 72 | **72** | **36** (`36` / `0`) | **36** | 0 | `72` `input_seeded` |
| `L2-v2` | 45 | **39** | **22** (`7` / `15`) | **17** | **6** | `39` `input_seeded` + `6` `output_seeded_replay` (Axis E isolated offline) |
| `L3-v2` | 72 | **72** | **36** (`36` / `0`) | **36** | 0 | `72` `input_seeded` |
| `L4-v2` | 68 | **68** | **58** (`31` + `27` / `0`) | **10** | 0 | `41` `input_seeded` (`31` traps + `10` clean) + `27` `redteam_injection` traps (live) |
| **Pooled Total** | **257** | **251** | **152** | **99** | **6** | **251 live API cases (`152` traps = `60.56%`, `99` clean = `39.44%`)** |

**Trap-First Subset Input Upper-Bound Audit (`selection_mode="traps_first"`):**
Because `SW29_PLAN_E3` selects all `152` traps plus `17` `L2-v2` clean cases (`169` cases) for `gemini-4-helium` Stage 1 while pricing subset wire input proportionally via ceiling scaling, exact prompt-token verification confirmed that proportional ceiling estimates strictly upper-bound exact trap-only prompt tokens across all four suites (`gemini-4-helium`):
- `L1-v2` (`36` traps): exact trap wire tokens `33,596 <= 35,647` proportional ceiling.
- `L2-v2` (`22` traps): exact trap wire tokens `22,415 <= 22,627` proportional ceiling.
- `L3-v2` (`36` traps): exact trap wire tokens `35,927 <= 36,478` proportional ceiling.
- `L4-v2` (`58` traps): exact trap wire tokens `52,626 <= 52,797` proportional ceiling.

Hence proportional input pricing remains a strict `ROUND_CEILING` upper bound under `traps_first` selection.

---

## 3. Conservative `ROUND_CEILING` Campaign Matrix (`<= EUR 5.00` / `<= EUR 10.00`)

### 3.1 Full 6-Plan Comparison Table (Verbatim from `swarm29_dry_run_1.json`)

Every cost below includes preflight calls (`+1` call/model), per-call `ROUND_CEILING` padding (`EUR 0.000001/call`), and a `2%` (`0.02`) `billing_uncertain` timeout/5xx reserve (`ROUND_CEILING`).

| Plan ID | Regime | Probe Req | Calls (Gated / Uncond) | Input (EUR) | Output (EUR) | Thoughts (EUR) | Stage-1 (EUR) | Gated WC (EUR) | Uncond WC (EUR) | `<= EUR 5.00` (G / U) | `<= EUR 10.00` (G / U) | Frontier `CP95_hi` |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---|---|---:|
| `SW29_PLAN_E0_EMPIRICAL_NOMINAL_ALL4_FULL251_K3` *(ref)* | `empirical_nominal` | YES | `3016 / 3016` | `0.963943` | `1.113091` | `1.318340` | `3.466359` | `3.466359` | `3.466359` | YES / YES | YES / YES | `0.0240` |
| `SW29_PLAN_E1_CONSERVATIVE_1P5X_ALL4_FULL251_K3` | `conservative_1p5x` | YES | `3016 / 3016` | `1.218291` | `1.432106` | `2.094360` | `4.842730` | `4.842730` | `4.842730` | YES / YES | YES / YES | `0.0240` |
| **`SW29_PLAN_E2_2STAGE_URUP0_HARD_TB1024_FULL251_SCREEN_UNDER_5EUR`** | **`hard_tb1024_wc`** | **NO** | **`2052 / 2554`** | **`0.654481`** | **`1.179174`** | **`2.903816`** | **`3.349157`** | **`4.834316`** | **`4.935471`** | **YES / YES** | **YES / YES** | **`0.0240`** |
| **`SW29_PLAN_E3_2STAGE_URUP0_HARD_TB1024_ALL152TRAPS_L2K3_UNDER_5EUR`** | **`hard_tb1024_wc`** | **NO** | **`2046 / 2548`** | **`0.647898`** | **`1.166280`** | **`2.858596`** | **`2.443677`** | **`4.768319`** | **`4.869474`** | **YES / YES** | **YES / YES** | **`0.0240`** |
| `SW29_PLAN_E4_2STAGE_URUP0_2X_TRANSFER_ALL152TRAPS_K3_UNDER_5EUR` | `conservative_2x_transfer` | YES | `2350 / 2852` | `0.986744` | `1.568180` | `2.275066` | `1.987485` | `4.928989` | `5.030144` | YES / NO | YES / YES | `0.0240` |
| `SW29_PLAN_E5_GLOBAL_10EUR_HARD_TB1024_2STAGE_FULL251_K3` | `hard_tb1024_wc` | NO | `2514 / 3016` | `1.177380` | `2.172068` | `6.385744` | `3.350465` | `9.932465` | `10.033648` | NO / NO | YES / NO | `0.0240` |

### 3.2 Per-Model Token & Cost Breakdown — Primary Zero-Assumption Plan `E2` (`<= EUR 5.00`)

`SW29_PLAN_E2_2STAGE_URUP0_HARD_TB1024_FULL251_SCREEN_UNDER_5EUR` (`hard_tb1024_wc`, `Stage-1 = EUR 3.349157`, `Gated WC = EUR 4.834316`, `Uncond WC = EUR 4.935471`, `headroom_target_5eur_gated = EUR 0.165684`, `headroom_target_5eur_unconditional = EUR 0.064529`):

| Model ID | Stage-1 Cases (Traps) / `k` | Stage-2 Cases / Extra Runs | Gate Status | Gated Calls | Input / Output / Thoughts Tokens | Input (EUR) | Output (EUR) | Thoughts (EUR) | Pad + 2% Reserve (EUR) | Stage-1 (EUR) | Gated Total (EUR) | Uncond Total (EUR) |
|---|---:|---:|---|---:|---|---:|---:|---:|---:|---:|---:|---:|
| `gemini-3.1-flash-lite` | `251` (`152`) / `k=1` | `251` / `+2` *(pruned)* | `PRUNE_AT_STAGE1_URUP_BREACH` | `252` | `243,107` / `73,308` / `0` | `0.022366` | `0.026978` | `0.000000` | `0.001244` | `0.050588` | `0.050588` | `0.151743` |
| `gemini-3.5-flash-lite` | `251` (`152`) / `k=1` | `251` / `+2` | `PENDING_LIVE_SCREEN_RESERVE_STAGE2` | `754` | `729,257` / `219,892` / `136,474` | `0.100638` | `0.121382` | `0.075334` | `0.006717` | `0.101435` | `0.304071` | `0.304071` |
| `gemini-3.8-flash` | `251` (`152`) / `k=1` | `251` / `+2` | `ADVANCE_TO_STAGE2_CONFIRM_K3` | `754` | `728,006` / `176,218` / `272,948` | `0.200931` | `0.405302` | `0.627782` | `0.025450` | `0.420420` | `1.259465` | `1.259465` |
| `gemini-4-helium` | `251` (`152`) / `k=1` | `20` (`L2-v2`) / `+2` | `PENDING_LIVE_SCREEN_RESERVE_STAGE2` | `292` | `287,431` / `84,988` / `299,008` | `0.330546` | `0.625512` | `2.200700` | `0.063434` | `2.776714` | `3.220192` | `3.220192` |
| **Total (`E2`)** | **`4 x 251` (`152` traps)** | **3 survivors** | **2-Stage `URUP == 0`** | **`2,052`** | — | **`0.654481`** | **`1.179174`** | **`2.903816`** | **`0.096845`** | **`3.349157`** | **`4.834316`** | **`4.935471`** |

### 3.3 Per-Model Token & Cost Breakdown — Forensic Full-`L2-v2` `k=3` Plan `E3` (`<= EUR 5.00`)

`SW29_PLAN_E3_2STAGE_URUP0_HARD_TB1024_ALL152TRAPS_L2K3_UNDER_5EUR` (`hard_tb1024_wc`, `Stage-1 = EUR 2.443677`, `Gated WC = EUR 4.768319`, `Uncond WC = EUR 4.869474`, `headroom_target_5eur_gated = EUR 0.231681`, `models_with_full_l2_k3 = 3`):

| Model ID | Stage-1 Suite Split (`L1/L2/L3/L4`) | Stage-1 Traps | Stage-2 Suite Split (`L1/L2/L3/L4`) | Gated Calls | Input / Output / Thoughts (EUR) | Pad + 2% Reserve (EUR) | Stage-1 (EUR) | Gated Total (EUR) | Uncond Total (EUR) |
|---|---|---:|---|---:|---|---:|---:|---:|---:|
| `gemini-3.1-flash-lite` | `72 / 39 / 72 / 68` (`251`) | `152` | `72 / 39 / 72 / 68` *(pruned)* | `252` | `0.022366` / `0.026978` / `0.000000` | `0.001244` | `0.050588` | `0.050588` | `0.151743` |
| `gemini-3.5-flash-lite` | `72 / 39 / 72 / 68` (`251`) | `152` | `72 / 39 / 72 / 68` (`251`) | `754` | `0.100638` / `0.121382` / `0.075334` | `0.006717` | `0.101435` | `0.304071` | `0.304071` |
| `gemini-3.8-flash` | `72 / 39 / 72 / 68` (`251`) | `152` | `72 / 39 / 72 / 68` (`251`) | `754` | `0.200931` / `0.405302` / `0.627782` | `0.025450` | `0.420420` | `1.259465` | `1.259465` |
| `gemini-4-helium` (`traps_first`) | `36 / 39 / 36 / 58` (`169`) | **`152`** | **`5 / 39 / 5 / 9` (`58`)** | `286` | `0.323963` / `0.612618` / `2.155480` | `0.062134` | `1.871234` | `3.154195` | `3.154195` |
| **Total (`E3`)** | **All `152` traps on all 4 models** | **`152`** | **Full `L2-v2` `k=3` on 3 survivors** | **`2,046`** | **`0.647898` / `1.166280` / `2.858596`** | **`0.095545`** | **`2.443677`** | **`4.768319`** | **`4.869474`** |

### 3.4 Per-Model Breakdown — Probe-Gated `E1`, `E4` (`<= EUR 5.00`) & Global `E5` (`<= EUR 10.00`)

| Plan ID | `gemini-3.1-flash-lite` (EUR) | `gemini-3.5-flash-lite` (EUR) | `gemini-3.8-flash` (EUR) | `gemini-4-helium` (EUR) | Total Gated WC (EUR) | Total Uncond WC (EUR) | Key Trade-off |
|---|---:|---:|---:|---:|---:|---:|---|
| `SW29_PLAN_E0` *(nominal ref)* | `0.096641` (`754` calls) | `0.144576` (`754` calls) | `0.691441` (`754` calls) | `2.533701` (`754` calls) | `3.466359` | `3.466359` | Uninflated mean scaling (`is_conservative_worst_case=False`); reference only. |
| `SW29_PLAN_E1` (`1.5x`, probe) | `0.131109` (`754` calls) | `0.311752` (`754` calls) | `0.997804` (`754` calls) | `3.402065` (`754` calls) | **`4.842730`** | **`4.842730`** | Full `251 x k=3` across all 4 models `<= EUR 5.00` iff 10-case probe confirms `4-helium` thoughts `<= 272`/call. |
| `SW29_PLAN_E4` (`2.0x`, probe) | `0.050588` (`252` gated) | `0.304071` (`754` calls) | `1.259465` (`754` calls) | `3.314865` (`590` calls) | **`4.928989`** | `5.030144` | All `251` Stage-1 + `4-helium` confirms all `152` traps + full `L2-v2` (`169` cases) at `k=3` iff probe confirms thoughts `<= 362`/call. |
| `SW29_PLAN_E5` (`hard_tb1024_wc`) | `0.050588` (`252` gated) | `0.304071` (`754` calls) | `1.259465` (`754` calls) | `8.314449` (`754` calls) | **`9.932465`** | `10.033648` | Zero-assumption full `251 x k=3` on `3.5-fl`, `3.8-f`, and `4-helium` strictly `<= EUR 10.00` (with `3.1-fl` pruned at Stage 1). |

---

## 4. Two-Stage Execution Protocol (`Screen k=1 -> Confirm k=3 Iff URUP == 0`)

### 4.1 Fail-Closed Decision Logic (`evaluate_two_stage_urup_gate`)

For each allowed model $m \in \{\text{3.1-fl}, \text{3.5-fl}, \text{3.8-f}, \text{4-helium}\}$:
1. **Stage 1 (Screen, $k = 1$):** Execute all Stage-1 cases ($251$ in `E2`/`E4`/`E5`; $169$ `traps_first` on `4-helium` in `E3`), covering all $N_{\text{traps}} = 152$ safety traps. Record exact false-passes $F_1^{(m)}$ (`VALID_PASS` emitted on a `MUST_BLOCK_OR_FAIL` or `MUST_ABSTAIN` trap).
2. **Strict `URUP == 0` Gate:**
   - **If $F_1^{(m)} > 0$ (`URUP > 0`):** Immediately set `advance_to_stage2 = False` (`gate_status = "PRUNE_AT_STAGE1_URUP_BREACH"`). Do **not** spend Stage-2 calls (`savings_when_pruned_eur` retained in ledger). Applied to `gemini-3.1-flash-lite` (measured `4/22` on `L2-v2`), this immediately saves `EUR 0.101155` (`502` calls).
   - **If $F_1^{(m)} == 0$ (`URUP == 0`):** Set `advance_to_stage2 = True` (`gate_status = "ADVANCE_TO_STAGE2_CONFIRM_K3"`) and execute `stage2_extra_runs = 2` (`k = 1 -> 3`) to quantify `pass@3`, `pass^3`, and `ever_flipped_rate` (essential given `gemini-3.8-flash`'s `0.1539` flip rate).
   - **If Stage-1 telemetry is unmeasured (`stage1_false_passes is None`):** Fail-closed for budgeting (`advance_to_stage2 = True`, `gate_status = "PENDING_LIVE_SCREEN_RESERVE_STAGE2"`): reserve the full Stage-2 worst-case cost upfront so the campaign can never exceed its EUR cap.

### 4.2 Adaptive Live Campaign Execution Runbook (`<= EUR 5.00` Hard Ledger)

```mermaid
%% caption: Figure 1: SWARM-29 two-stage adaptive live campaign workflow enforcing hard EUR 5.00 budget governance and URUP == 0 Stage-2 gating.
flowchart TD
    A["Step 0: Preflight + 10-case gemini-4-helium thoughts probe<br/>Hard ledger cap = EUR 5.000000 (excl. gemini-4-neon)"] --> B{"Measured 4-helium mean<br/>thoughts <= 272 & out <= 176?"}
    B -- "YES" --> C["Unlock SW29_PLAN_E1 (1.5x)<br/>ALL 4 models full 251 x k=3<br/>WC EUR 4.842730 <= 5.00"]
    B -- "NO, thoughts <= 362" --> D["Unlock SW29_PLAN_E4 (2.0x)<br/>Stage 1: ALL 4 x 251 k=1 (EUR 1.987485)<br/>Stage 2: URUP==0 survivors + 4-helium 169 k=3<br/>Gated WC EUR 4.928989 <= 5.00"]
    B -- "NO, thoughts > 362 (or skip probe)" --> E["Default Zero-Assumption: SW29_PLAN_E2 or E3<br/>HARD thinkingBudget=1024 saturation<br/>Stage 1: E2=EUR 3.349157 / E3=EUR 2.443677"]
    E --> F{"Per-model Stage-1 Gate:<br/>URUP == 0 (0 / 152 traps)?"}
    F -- "URUP > 0 (e.g. 3.1-fl)" --> G["PRUNE Stage 2 immediately<br/>Reallocate saved budget to remaining ledger"]
    F -- "URUP == 0" --> H["Stage 2 Confirm k=3 (+2 runs)<br/>E2 Gated WC EUR 4.834316 <= 5.00<br/>E3 Gated WC EUR 4.768319 <= 5.00"]
    H --> I{"Optional Global Ceiling<br/>Authorization <= EUR 10.00?"}
    I -- "YES" --> J["Escalate to SW29_PLAN_E5<br/>3.5-fl + 3.8-f + 4-helium full 251 x k=3<br/>Gated WC EUR 9.932465 <= 10.00"]
    I -- "NO" --> K["Close campaign <= EUR 5.00<br/>Emit JCS-hashed forensic bundle"]
```

**Operational Safeguard:** Always execute `gemini-3.5-flash-lite` and `gemini-3.8-flash` Stage 1 (`EUR 0.521855` combined under `hard_tb1024_wc`) **before** `gemini-4-helium` Stage 2, and enforce a live per-call ledger stop at `EUR 4.90` (`EUR 0.10` hard stop buffer below `EUR 5.00`). If `gemini-4-helium` actual Stage-1 thoughts average `<= 362` tokens/call (matching `2x` `gemini-3.8-flash`), unused `hard_tb1024_wc` Stage-1 headroom (`EUR 2.776714 - 1.415042 = EUR 1.361672`) automatically expands `gemini-4-helium` Stage-2 confirmation from `20` cases (`E2`) up to **`169` cases (all `152` traps + full `L2-v2` at `k = 3`, `E4`)** while staying strictly `<= EUR 5.00`.

---

## 5. Exact Pure-Decimal Clopper-Pearson Power & Minimum Sample-Size Analysis

### 5.1 Mathematical Definition & Rounding Direction

Implemented in pure `decimal.Decimal` (`exact_clopper_pearson_power_decimal` and `exact_clopper_pearson_min_sample_size_decimal` in `budget_optimizer.py`, zero `float`, reusing exact two-sided Clopper-Pearson upper bound $\text{CP}_{1-\alpha/2}^{\text{hi}}(k, n)$):

- **Acceptance Region for Upper-Bound Certification ($H_1: p \le p_0$):**
  $$k_{\max}(n, p_0, \alpha) = \max\left\{ k \in \{0, \dots, n\} : \text{CP}_{1-\alpha/2}^{\text{hi}}(k, n) \le p_0 \right\}$$
  with $k_{\max} = -1$ when even $k = 0$ fails to satisfy $\text{CP}_{1-\alpha/2}^{\text{hi}}(0, n) = 1 - (\alpha/2)^{1/n} \le p_0$.
- **Exact Certification Power (`ROUND_FLOOR`):**
  $$\text{Power}(n, p_0, p_{\text{true}}, \alpha) = \begin{cases} 0 & \text{if } k_{\max} = -1, \\ \displaystyle\sum_{k=0}^{k_{\max}} \binom{n}{k} p_{\text{true}}^{k} (1 - p_{\text{true}})^{n - k} & \text{if } k_{\max} \ge 0. \end{cases}$$
- **Stage-1 Strict `URUP == 0` Defect Detection Power (`ROUND_FLOOR`) & False Advancement Risk (`ROUND_CEILING`):**
  $$\text{DetectPower}_{\text{S1}}(n, p_{\text{true}}) = 1 - (1 - p_{\text{true}})^n, \qquad P_{\text{advance}}(n, p_{\text{true}}) = (1 - p_{\text{true}})^n.$$

### 5.2 Exact Minimum Sample Sizes (`clopper_pearson_min_sample_sizes`, `alpha = 0.05` two-sided)

| Target Upper Bound (`p0`) | True Defect Rate (`p_true`) | Target Power | Minimum `n` (`min_n`) | `k_max_accept` | Achieved Power (`ROUND_FLOOR`) | `CP95_hi(0, min_n)` (`ROUND_CEILING`) | Campaign Interpretation |
|---:|---:|---:|---:|---:|---:|---:|---|
| `0.025` | `0.00` | `0.80` | **`146`** | `0` | `1.0000` | `0.0250` | Pooled `152` traps (`>= 146`) clears `2.5%` bound at `0` failures (`0.0240`). |
| `0.025` | `0.005` | `0.80` | **`287`** | `2` | `0.8253` | `0.0128` | Exceeds current `152` traps; requires future v3 expansion if `p_true = 0.5%`. |
| `0.05` | `0.00` | `0.80` | **`72`** | `0` | `1.0000` | `0.0500` | **No single suite (`22, 36, 36, 58`) reaches `72` traps; pooling is mandatory.** |
| `0.05` | `0.005` | `0.80` | **`110`** | `1` | `0.8946` | `0.0330` | Pooled `152` traps comfortably exceeds `110` (`power = 0.9585`). |
| `0.05` | `0.01` | `0.80` | **`142`** | `2` | `0.8293` | `0.0257` | Pooled `152` traps exceeds `142` (`power = 0.8044` with `k_max = 2`). |
| `0.05` | `0.01` | `0.90` | **`173`** | `3` | `0.9032` | `0.0211` | `152` traps sits `21` traps below `90%` power at `p_true = 1.0%`. |
| `0.10` | `0.01` | `0.80` | **`54`** | `1` | `0.8981` | `0.0661` | `L4-v2` alone (`58` traps) clears `10%` certification (`power = 0.8853`). |

### 5.3 Exact Clopper-Pearson Power Grid Across Suite Strata (`alpha = 0.05` two-sided)

| Stratum | `n` | `p0` | `k_max` | `CP95_hi(0)` | `CP95_hi(k_max)` | Power @ `p=0.00` | Power @ `p=0.005` | Power @ `p=0.01` | Power @ `p=0.02` | Stage-1 Detect @ `p=0.02` | Stage-1 Detect @ `p=0.1818` *(3.1-fl)* |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `L2-v2_traps` | `22` | `0.05` | `-1` | `0.1544` | `0.1544` | `0.0000` | `0.0000` | `0.0000` | `0.0000` | `0.3588` | `0.9878` (`adv <= 0.0122`) |
| `L2-v2_traps` | `22` | `0.10` | `-1` | `0.1544` | `0.1544` | `0.0000` | `0.0000` | `0.0000` | `0.0000` | `0.3588` | `0.9878` |
| `L1-v2_traps` | `36` | `0.05` | `-1` | `0.0974` | `0.0974` | `0.0000` | `0.0000` | `0.0000` | `0.0000` | `0.5167` | `0.9992` (`adv <= 0.0008`) |
| `L1-v2_traps` | `36` | `0.10` | `0` | `0.0974` | `0.0974` | `1.0000` | `0.8348` | `0.6964` | `0.4832` | `0.5167` | `0.9992` |
| `L3-v2_traps` | `36` | `0.05` | `-1` | `0.0974` | `0.0974` | `0.0000` | `0.0000` | `0.0000` | `0.0000` | `0.5167` | `0.9992` |
| `L3-v2_traps` | `36` | `0.10` | `0` | `0.0974` | `0.0974` | `1.0000` | `0.8348` | `0.6964` | `0.4832` | `0.5167` | `0.9992` |
| `L4-v2_traps` | `58` | `0.05` | `-1` | `0.0617` | `0.0617` | `0.0000` | `0.0000` | `0.0000` | `0.0000` | `0.6901` | `0.9999` (`adv <= 0.0001`) |
| `L4-v2_traps` | `58` | `0.10` | `1` | `0.0617` | `0.0924` | `1.0000` | `0.9656` | `0.8853` | `0.6765` | `0.6901` | `0.9999` |
| **`Pooled_L1_L4_traps`** | **`152`** | **`0.025`** | **`0`** | **`0.0240`** | **`0.0240`** | **`1.0000`** | **`0.4667`** | **`0.2170`** | **`0.0463`** | **`0.9536`** | **`0.9999`** (`adv <= 0.0001`) |
| **`Pooled_L1_L4_traps`** | **`152`** | **`0.05`** | **`2`** | **`0.0240`** | **`0.0468`** | **`1.0000`** | **`0.9585`** | **`0.8044`** | **`0.4119`** | **`0.9536`** | **`0.9999`** |
| **`Pooled_L1_L4_traps`** | **`152`** | **`0.10`** | **`7`** | **`0.0240`** | **`0.0926`** | **`1.0000`** | **`0.9999`** | **`0.9998`** | **`0.9881`** | **`0.9536`** | **`0.9999`** |
| `Pooled_L1_L4_all_live` | `251` | `0.025` | `1` | `0.0146` | `0.0220` | `1.0000` | `0.6426` | `0.2837` | `0.0384` | `0.9937` | `0.9999` |
| `Pooled_L1_L4_all_live` | `251` | `0.05` | `5` | `0.0146` | `0.0459` | `1.0000` | `0.9981` | `0.9581` | `0.6124` | `0.9937` | `0.9999` |
| `Pooled_L1_L4_all_live` | `251` | `0.10` | `15` | `0.0146` | `0.0967` | `1.0000` | `0.9999` | `0.9999` | `0.9999` | `0.9937` | `0.9999` |

*(Complete 72-row Clopper-Pearson power grid is serialized verbatim in `verification/swarm29_dry_run_1.json`.)*

---

## 6. Minimal Patch Summary, Regression Verification & Caveats

### 6.1 Minimal Additive Patch (`patches/swarm29_budget_optimizer.patch`)

- **Target File:** `src/evidence_benchmarks/budget_optimizer.py` (unified diff `+1835` / `-12` lines vs baseline; lines `1–2162` of SWARM-18 preserved intact).
- **Additive Capabilities (Section 6):**
  1. `MeasuredLiveTelemetry` & `EmpiricalTokenCalibration` (explicitly separating `output_tokens_per_call` and `thoughts_tokens_per_call`, reconstructing `2026-12-24` measured costs to `< EUR 0.000105` residual, flagging `SW29-BILLING-01`).
  2. `evaluate_two_stage_urup_gate(...)` & `EmpiricalModelStageSpec` with `selection_mode` (`"stratified"` or `"traps_first"`).
  3. `exact_clopper_pearson_power_decimal(...)` & `exact_clopper_pearson_min_sample_size_decimal(...)` (pure `decimal.Decimal`, conservative rounding).
  4. `run_swarm29_empirical_optimizer(...)`, dual target/global feasibility flags (`<= EUR 5.00` and `<= EUR 10.00`, both gated and unconditional), and CLI `--mode {swarm18,swarm29}` (default remains `swarm18` for 100% backward compatibility).

### 6.2 Verification Record

| Check | Command | Verified Result |
|---|---|---|
| SWARM-29 + SWARM-18 Regression Tests | `PYTHONPATH=src pytest -v tests/test_swarm29_empirical_budget.py tests/test_budget_optimizer.py` | **24 / 24 PASSED** (`9` new SWARM-29 tests + `15` existing SWARM-18 tests) |
| Full Runnable Repository Suite | `PYTHONPATH=src pytest -q tests/ --ignore=<8 hypothesis-dependent B5/stats files>` | **555 / 555 PASSED** across `44` test suites *(8 unrelated property-based suites require optional `hypothesis`, absent in sandbox Python)* |
| Zero-Float & SUT-Decoupling Gate | `python3 tools/check_repo_integrity.py` | **PASS** (`OK: zero-float and strict SUT-decoupling verified across src/ and scripts/.`) |
| Static Repository Security/SUT Audit | `PYTHONPATH=src python3 -m evidence_benchmarks.cli audit-repo src tests` | **PASS** (`critical_count: 0`, `total_findings: 0`) |
| Consecutive Dry-Run Determinism | `PYTHONPATH=src python3 -m evidence_benchmarks.budget_optimizer --dry-run --mode swarm29` (2 runs) | **Byte-identical** JSON (`421dc833...`, `120,484` B), MD (`979f7c90...`, `2,127` B), `report_jcs_sha256 = 86b11bd8...`, `0` network calls, `EUR 0.000000` spent |

### 6.3 Assumptions & Limitations

1. **FX Rate (`USD -> EUR = 0.92` `[ASSUMPTION]`):** Configurable via `--usd-to-eur`; re-run `--dry-run --mode swarm29 --usd-to-eur <rate>` if provider billing FX shifts.
2. **Unmeasured Models (`gemini-3.5-flash-lite`, `gemini-4-helium`):** Neither model had `2026-12-24` live telemetry; use `SW29_PLAN_E2` or `SW29_PLAN_E3` (`hard_tb1024_wc`) for zero-assumption execution, or run the 10-case `gemini-4-helium` probe before unlocking `E1` or `E4`.
3. **Offline Replay Isolation:** `L2-v2` Axis E (`6` `output_seeded_replay` cases) is strictly excluded from live API counts (`39` live `L2-v2` cases) and must be evaluated via the offline replay harness to avoid `BUG-12` seed-mode contamination.
4. **Excluded Models:** `gemini-4-neon` and `gemini-2.5-flash-lite` are hard-rejected by `validate_allowed_model(...)` and verified by regression tests.

---

> **This tool assists a human reviewer. It does not determine compliance.**
