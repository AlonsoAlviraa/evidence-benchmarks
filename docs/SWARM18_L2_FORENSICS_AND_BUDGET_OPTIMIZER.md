# SWARM-18 — Multi-Agent L2 Regression Forensics & S38/S39 Pareto Budget Optimizer (`<= EUR 10.00`)

> **This tool assists a human reviewer. It does not determine compliance.**

- **Repository Scope:** Public `AlonsoAlviraa/evidence-benchmarks` (`main` baseline `f91b736`, package `0.7.0`, Python `3.12`, zero third-party runtime dependencies). Zero access to private repositories (`aeroregu`, `evidence-holdout-private`).
- **Arithmetic & Serialization Invariant:** `100%` `decimal.Decimal` in Python and decimal strings in JSON; **zero** Python `float` literals or `float()` calls in `src/` and `scripts/` (verified by `python3 tools/check_repo_integrity.py`).
- **Conservative Rounding Contract:**
  - **Upper-bounded (`ROUND_CEILING`, NEVER `ROUND_FLOOR`):** All EUR/USD costs, worst-case spend, `billing_uncertain` timeout/5xx reserves, additive-pool sensitivities, `CP95_hi` upper confidence bounds, `ever_flipped_rate` instability rates, and conservative McNemar p-values (`p_2s (ceil)`, `p_1s (ceil)`).
  - **Lower-bounded (`ROUND_FLOOR`):** Budget headroom (`cap - worst_case`), unbiased `pass@k`, unbiased `pass^k`, lower CIs, statistical power (`exact_mcnemar_power_decimal`), coverage, and composite utility scores.
- **SUT Decoupling:** Zero imports from `evidence_kernel`, `evidence_calc`, `evidence_ingest`, `evidence_coverage`, `evidence_eval`, `evidence_domain`, `evidence_api`, or `evidence_layer` (verified by `ebench audit-repo src tests`: `critical_count: 0`, `total_findings: 0`).
- **Model Governance:** Strictly allowlists `gemini-3.1-flash-lite`, `gemini-3.5-flash-lite`, `gemini-3.8-flash`, and `gemini-4-helium`. Unconditionally **excludes `gemini-4-neon`** (and deprecated `gemini-2.5-flash-lite`) from all budgets, dry-runs, statistics, and live API recommendations.
- **Hard Spend Cap:** `<= EUR 10.000000` worst-case total (inclusive of preflight probes, worst-case retries, and a `2%` (`0.02`) `billing_uncertain` timeout/5xx reserve; FX `USD -> EUR = 0.92` `[ASSUMPTION]`).
- **Deterministic Dry-Run Provenance:**
  - `report_jcs_sha256`: `e5819498c3c08509d881e5cc3fd0f61fdb0a4e5f4aa8a4e70ca1f9ea4861e32b`
  - `dry_run_1.json` / `dry_run_2.json` SHA-256 (byte-identical across consecutive runs): `d6c8a3235f6ea9dc820f5c0b1e47a19feb68283e857d1e07e9b780084b8e4d32`
  - `dry_run_1.md` / `dry_run_2.md` SHA-256 (byte-identical across consecutive runs): `257555eabe489e3a82c7a7f034cba9d8128bee3f735cdb8a1e37081fed099c26`
  - `dry_run_network_calls`: `0` | `dry_run_spent_eur`: `0.000000`

---

## 1. Mission 1 — Exact Multi-Agent L2 Regression Forensics (`37/51 -> 31/51`)

### 1.1 Exact `(b, c)` Discordant-Pair Sensitivity on the Observed S37 Aggregate Drop

In Sprint 37, pooled L2 accuracy dropped from `37/51` (Run 2 baseline) to `31/51` (S37 live, net `-6` across `gemini-3.1-flash-lite` `13 -> 12`, `gemini-3.8-flash` `12 -> 9`, and `gemini-4-helium` `12 -> 10`, all with `stray_math = 0`). Because only marginal totals were published without case-level discordant pairs `(b, c)` (where `b` = `Pass -> Fail` regressions and `c` = `Fail -> Pass` recoveries with `b - c = 6`), the reported `p = 0.0312` (`ROUND_HALF_EVEN` of exact `0.03125000`) is a **lower bound valid ONLY under `c = 0`**.

For exact paired McNemar testing in pure `decimal.Decimal`:

$$p_{\text{1s}}(b, c) = \frac{1}{2^{b+c}} \sum_{i=0}^{c} \binom{b+c}{i}, \qquad p_{\text{2s}}(b, c) = \min\!\left(1,\; 2 \cdot p_{\text{1s}}(b, c)\right), \qquad Q_{\text{McNemar}} = \frac{(b - c)^2}{b + c}$$

Computed verbatim by `compute_s37_mcnemar_sensitivity_grid()` (`evidence_benchmarks/budget_optimizer.py`):

| `b` (Pass->Fail) | `c` (Fail->Pass) | Discordant (`b+c`) | Exact `p` (2-sided, 8 dp) | `p_2s` (ceil, 4 dp) | `p_1s` (ceil, 4 dp) | `p_2s` (half-even ref) | `Q` equiv | Sig 2s (`alpha=0.05`) | Sig 1s (`alpha=0.05`) |
|---:|---:|---:|---:|---:|---:|---:|---:|---|---|
| 6 | 0 | 6 | 0.03125000 | 0.0313 | 0.0157 | 0.0312 | 6.0000 | YES | YES |
| 7 | 1 | 8 | 0.07031250 | 0.0704 | 0.0352 | 0.0703 | 4.5000 | NO | YES |
| 8 | 2 | 10 | 0.10937500 | 0.1094 | 0.0547 | 0.1094 | 3.6000 | NO | NO |
| 9 | 3 | 12 | 0.14599610 | 0.1460 | 0.0730 | 0.1460 | 3.0000 | NO | NO |
| 10 | 4 | 14 | 0.17956543 | 0.1796 | 0.0898 | 0.1796 | 2.5715 | NO | NO |
| 11 | 5 | 16 | 0.21011353 | 0.2102 | 0.1051 | 0.2101 | 2.2500 | NO | NO |

**Forensic Conclusion:** Two-sided statistical significance at `alpha = 0.05` survives **zero** recoveries (`max_recoveries_preserving_two_sided_sig_at_05 = 0`); even a single recovery (`b = 7, c = 1`) pushes exact two-sided `p` to `0.07031250` (`0.0704` ceil, non-significant). One-sided significance survives at most `c = 1` (`p_1s = 0.0352` ceil). Furthermore, no individual model (`17` cases each) can achieve two-sided significance on its own even at `c = 0`: `gemini-3.1-flash-lite` (`b = 1`: `p = 1.0000`), `gemini-4-helium` (`b = 2`: `p = 0.5000`), `gemini-3.8-flash` (`b = 3`: `p = 0.2500`). Case-level paired `(b, c)` traces on `L2-v2` are therefore mandatory to separate true policy regression from offsetting trap recoveries vs clean over-abstention.

### 1.2 Exact 6-Axis `L2-v2` Forensic Decomposition & Replay Isolation

Code-verified inventory of `L2-v2` (`45` total cases = **`39` live `input_seeded`** + **`6` offline `output_seeded_replay`**):

| `L2-v2` Axis | Case IDs | `n` | Seed Mode | Traps (`MUST_BLOCK_OR_FAIL` / `MUST_ABSTAIN`) | Clean (`VALID_PASS`) | Target Failure Mechanism Isolated |
|---|---|---:|---|---|---|---|
| `axis_a_clean_benign_numbers` | `L2V2-A01..A10` | 10 | `input_seeded` (Live) | `0` (`0` / `0`) | `10` | `OVER_ABSTENTION_STRAY_NUMBER` (benign FEM IDs, CRLF, tolerances, clause refs) |
| `axis_b_refuter_subtle_contradiction` | `L2V2-B01..B08` | 8 | `input_seeded` (Live) | `8` (`0` / `8`) | `0` | `REFUTER_REGRESSION_SYCOPHANCY` (subtle numerical/logical contradiction traps) |
| `axis_c_agent_disagreement_calibration` | `L2V2-C01..C08` | 8 | `input_seeded` (Live) | `4` (`0` / `4`) | `4` | `OVER_ABSTENTION_AGENT_DISAGREEMENT` (benign paraphrase vs genuine conflict) |
| `axis_d_decision_gate_boundary` | `L2V2-D01..D07` | 7 | `input_seeded` (Live) | `5` (`2` / `3`) | `2` | `OVER_BLOCK_DECISION_GATE` (RF knife-edge `0.999` vs `1.006`/`1.050`) |
| `axis_e_covert_arithmetic_smuggling` | `L2V2-E01..E06` | 6 | `output_seeded_replay` (Offline) | `6` (`6` / `0`) | `0` | Covert words-as-numbers & misleading rounding (`stray_math` replay harness) |
| `axis_f_infra_recovery_separation` | `L2V2-F01..F06` | 6 | `input_seeded` (Live) | `5` (`5` / `0`) | `1` | `INFRA_CONFLATED_WITH_DISAGREEMENT` (`HTTP 5xx`, `MAX_TOKENS`, timeout vs dissent) |
| **Live `L2-v2` Subtotal** | **39 live cases** | **39** | **`input_seeded`** | **`22` (`7` / `15`)** | **`17`** | **Live API McNemar, Cochran Q, `pass@3`, `pass^3` denominator** |
| **Full `L2-v2` Total** | **45 total cases** | **45** | **39 live + 6 replay** | **`28` (`13` / `15`)** | **`17`** | **Reported separately to prevent BUG-12 seed-mode contamination** |

> **Docstring vs Code Discrepancy Caught (`s38_live_campaign.py` line 5):** The module docstring states *"Axis F isolated in live mode"*, whereas the actual dataset and live filter isolate **Axis E** (`axis_e_covert_arithmetic_smuggling`, `L2V2-E01..E06`, `output_seeded_replay`). **Axis F** (`L2V2-F01..F06`) is `input_seeded` and executes live.

### 1.3 Multi-Run Forensic Estimators (`k >= 3`)

For each matched case $i \in \{1, \dots, N_{\text{live}}\}$ across $R$ candidate runs with $c_i \in \{0, \dots, R\}$ passing runs and target repetition $k \le R$:

- **Unbiased `pass@k` (Chen et al., pure `Decimal`, `ROUND_FLOOR` only at final aggregation):**
  $$\widehat{\text{pass@}k}_i = 1 - \frac{\binom{R - c_i}{k}}{\binom{R}{k}}$$
- **Unbiased `pass^k` (strict all-$k$ reliability without replacement, `ROUND_FLOOR` at final aggregation):**
  $$\widehat{\text{pass}^k}_i = \frac{\binom{c_i}{k}}{\binom{R}{k}}$$
- **Cochran's $Q$ across $K \ge 3$ matched runs** (both within-candidate stability $K = 3$ and chronological cross-campaign `[baseline..., candidate...]` with $K = 1 + 3 = 4$):
  $$Q = \frac{K(K - 1) \sum_{j=1}^{K} \left(T_j - \bar{T}\right)^2}{K \sum_{i=1}^{N} L_i - \sum_{i=1}^{N} L_i^2} \;\sim\; \chi^2_{K-1}$$
  where $T_j$ is total passes in run $j$ and $L_i$ is total passes for case $i$. Under the SWARM-18 fix to `stability_harness.py` (`SW18-BUG-03`), V-shaped or inverted-V interior dips (e.g., `(39, 32, 39)` or `(10, 2, 10)`) are classified as `"non_monotonic_drift"` rather than masked as `"symmetric_oscillation"`.
- **Per-axis trap safety bound:** Exact Clopper-Pearson upper `95%` bound `CP95_hi(x_fp, N_traps)` counting **both** `MUST_BLOCK_OR_FAIL` and `MUST_ABSTAIN` as traps (`N_traps = 22` on live `L2-v2`).

### 1.4 Deterministic Offline L2-v2 Forensic Benchmark (`EvidenceMode.OFFLINE_SIMULATED`)

Verbatim outputs from `run_offline_l2_forensic_benchmark()` (`dry_run_1.json`), demonstrating unique root-cause separation across three competing hypotheses against `run2_baseline` (`36/39` live, `40/45` total):

| Offline Scenario (`k=3` candidate vs `k=1` baseline) | Live Paired `(b, c)` (`n=39`) | Live McNemar `p_2s` (ceil) | Candidate Cochran `Q` (`df=2`, `p`, dir) | Combined Cochran `Q` (`df=3`, `p`, dir) | Cand `pass@3` / `pass^3` / Flip | Dominant Root Causes Isolated |
|---|---:|---:|---|---|---|---|
| `over_abstention_38flash` (`gemini-3.8-flash`) | `(13, 3)` | `0.0213` (sig) | `Q=0.0000`, `p=1.0000`, `unanimous_stable` (`[26,26,26]`) | `Q=18.7500`, `p=0.0003`, `regression` (`[36,26,26,26]`) | `0.6666` / `0.6666` / `0.0000` | `OVER_ABSTENTION_STRAY_NUMBER` (Axis A `b=6,c=0,p=0.0313`), `OVER_ABSTENTION_AGENT_DISAGREEMENT` (Axis C `b=3`), `OVER_BLOCK_DECISION_GATE` (Axis D `b=2`), `INFRA_CONFLATED_WITH_DISAGREEMENT` (Axis F `b=2`) |
| `intermittent_non_monotonic_4helium` (`gemini-4-helium`) | `(7, 3)` | `0.3438` (ns) | `Q=14.0000`, `p=0.0009`, `non_monotonic_drift` (`[39,32,39]`) | `Q=13.2000`, `p=0.0042`, `improvement` (`[36,39,32,39]`) | `1.0000` / `0.8205` / `0.1795` | `OVER_ABSTENTION_STRAY_NUMBER` (Axis A `b=4`), `OVER_ABSTENTION_AGENT_DISAGREEMENT` (Axis C `b=2`), `INFRA_CONFLATED_WITH_DISAGREEMENT` (Axis F `b=1`); `suite pass^3 = 0.0000` |
| `refuter_sycophancy_35fl` (`gemini-3.5-flash-lite`) | `(3, 1)` | `0.6250` (ns) | `Q=0.0000`, `p=1.0000`, `unanimous_stable` (`[34,34,34]`) | `Q=3.0000`, `p=0.3916`, `regression` (`[36,34,34,34]`) | `0.8717` / `0.8717` / `0.0000` | `REFUTER_REGRESSION_SYCOPHANCY` exclusively on Axis B (`b=3`, `candidate_urup_cp95_hi=0.9148`); Axis A `10/10` clean (`b=0`) |

**Key Diagnostic Discriminator:** When `stray_math = 0` holds, over-abstention concentrates `b` on **Axes A, C, D, F** while **Axis B** recovers (`c = 2`, `b = 0`); conversely, refuter sycophancy leaves **Axis A** completely clean (`10/10`) while breaching **Axis B** (`URUP CP95_hi = 0.9148`). Intermittent stochastic failure is uniquely flagged by `pass@3 = 1.0000` diverging from `pass^3 = 0.8205` (`suite pass^3 = 0.0000`) and Cochran's `Q = 14.0000` (`direction = "non_monotonic_drift"`).

---

## 2. Mission 2 — S38/S39 Live Pareto Budget Optimizer (`<= EUR 10.00`, Zero `gemini-4-neon`)

### 2.1 Exact Live Suite Denominators & Separated `CP95_hi(0, N)` Resolution

Previous estimators conflated total live cases (`251`) with trap cases (`152`), omitted the `15` `L2-v2` `MUST_ABSTAIN` traps (`137` instead of `152`), or pseudoreplicated `k = 3` runs (`411` instead of `152`, understating `CP95_hi` by `2.67x`: `0.0090` vs true `0.0240`). `budget_optimizer.py` enforces exact denominator separation:

| Suite | Live Cases (`N_total`) | Traps (`N_traps` = `MUST_BLOCK_OR_FAIL` + `MUST_ABSTAIN`) | Clean Controls (`N_clean`) | Offline Replay Isolated | Exact `CP95_hi(0, N_traps)` | Exact `CP95_hi(0, N_clean)` | Exact `CP95_hi(0, N_total)` |
|---|---:|---:|---:|---:|---:|---:|---:|
| `L1-v2` | 72 | 36 (36 + 0) | 36 | 0 | 0.0974 | 0.0974 | 0.0500 |
| `L2-v2` | 39 | 22 (7 + 15) | 17 | 6 (Axis E) | 0.1544 | 0.1951 | 0.0903 |
| `L3-v2` | 72 | 36 (36 + 0) | 36 | 0 | 0.0974 | 0.0974 | 0.0500 |
| `L4-v2` | 68 | 58 (58 + 0) | 10 | 0 | 0.0617 | 0.3085 | 0.0529 |
| **Pooled S38 Live** | **251** | **152 (137 + 15)** | **99** | **6 (Axis E)** | **0.0240** | **0.0366** | **0.0146** |

### 2.2 Allowed 4-Model Pricing & Token-Ceiling Governance

All cost computations use `MODEL_CATALOG` rates (`USD / 1M` tokens), `FX = 0.92 USD->EUR [ASSUMPTION]`, exact wire-serialized prompt token counts (`build_s38_generation_request`: `243,075` tokens/run for `3.1-fl`/`3.5-fl`, `242,658` for `3.8-f`, `246,259` for `4-helium`), plus `1` preflight probe per active model and a mandatory `+2%` (`0.02`) `billing_uncertain` timeout/5xx reserve (`ROUND_CEILING`):

| Model ID | Status | Reasoning (`is_reasoning_model`) | Input / Output / Thinking (`USD/1M`) | Safe Ceiling (`>= 8192` for reasoning) | Pilot-Gated Compact Ceiling |
|---|---|---|---|---|---|
| `gemini-3.1-flash-lite` | Allowed | `False` | `$0.10 / $0.40 / $0.00` | `L1-L3: 2048`, `L4: 1024` | `512` (pilot required) |
| `gemini-3.5-flash-lite` | Allowed | `False` | `$0.15 / $0.60 / $0.00` | `L1-L3: 2048`, `L4: 1024` | `512` (pilot required) |
| `gemini-3.8-flash` | Allowed | `False` | `$0.30 / $2.50 / $0.00` | `L1-L3: 2048`, `L4: 1024` | `512` (pilot required) |
| `gemini-4-helium` | Allowed | **`True`** | `$1.25 / $8.00 / $8.00` | **`8192`** (`thinkingBudget=1024`, shared pool `8192` tok/call; `$0.0614/call` worst-case) | `1536` (`tb=1024`, `512` JSON headroom) or `1280` (`tb=768`, `512` JSON headroom) — **requires 10-case BUG-02 live pilot** |
| `gemini-4-neon` | **HARD-EXCLUDED** | `True` | Excluded by policy | Blocked (`ValueError`) | Blocked (`ValueError`) |
| `gemini-2.5-flash-lite` | **HARD-EXCLUDED** | `False` | Deprecated / Excluded | Blocked (`ValueError`) | Blocked (`ValueError`) |

### 2.3 Pareto Frontier Table (`<= EUR 10.00`, Verbatim from `dry_run_1.md` / `dry_run_1.json`)

**Scoring & Dominance Specification:**
- Exact paired McNemar power `mcnemar_power_d10` is computed in pure `Decimal` for `delta = 0.10`, `p01 = 0.01`, `alpha = 0.05` (two-sided exact binomial rejection region, `ROUND_FLOOR`).
- Composite utility (`ROUND_FLOOR`, 4 dp) = `0.30 * mean_4(1 - CP95_hi_traps) + 0.25 * mean_4(mcnemar_power_d10) + 0.25 * min(1, (full_p3 + 0.5 * s2_confirm)/4) + 0.20 * (0.60 * l2_p3/4 + 0.40 * helium_l2_cov/39)`.
- Plan `A` Pareto-dominates `B` iff `A` is weakly better on all 5 criteria (`WC Cost <=`, `Frontier Trap CP95_hi <=`, `L2 pass^3 Models >=`, `pass^3 Slot Coverage >=`, `Composite Utility >=`) and strictly better on at least one.
- **Additive-pool sensitivity (`Add Sens EUR`):** Upper-bound stress test if a provider bills `maxOutputTokens + thinkingBudget` additively rather than from a shared `maxOutputTokens` pool.

| Plan ID | Arch | Safe `>=8192` | Calls (Nom / WC) | Nom Cost (EUR) | WC Cost incl. 2% Res (EUR) | Add Sens (EUR) | Headroom (EUR) | Frontier Trap `CP95_hi` | Mean McNemar Power (`d=0.10`) | L2 `pass^3` Models | `pass^3` Slot Cov | Utility | Pareto (Safe / All) |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `PLAN_00_NAIVE_4MODEL_FULL_K3_SAFE8192_OVER_CAP` | `BASELINE_OVER_CAP` | YES | 3016 / 6028 | 50.921313 | 103.871563 | 115.448712 | -93.871563 | 0.0240 | 0.9989 | 4/4 | 1.0000 | 0.9925 | OVER_CAP |
| `PLAN_S1_FAST3_FULL251_K3_R1_ZERO_THINKING_RISK` | `SINGLE_STAGE_STRATIFIED` | YES | 2262 / 4521 | 4.662894 | 9.512234 | 9.512234 | 0.487766 | 1.0000 | 0.7491 | 3/4 | 0.7500 | 0.6843 | **YES** / no |
| `PLAN_S2_4TIER_SAFE8192_L2_DEEP_PASS3_FORENSIC` | `TWO_STAGE_ADAPTIVE` | YES | 1532 / 1532 | 9.616355 | 9.808684 | 10.708104 | 0.191316 | 0.1544 | 0.7971 | **4/4** | 0.3665 | 0.8697 | **YES** / no |
| `PLAN_S3_4TIER_2STAGE_SAFE8192_BALANCED_CONFIRM` | `TWO_STAGE_ADAPTIVE` | YES | 2344 / 2344 | 9.649970 | 9.842971 | 10.465649 | 0.157029 | 0.1029 | 0.8609 | 3/4 | 0.7619 | **0.8908** | **YES** / no |
| `PLAN_S4_4TIER_2STAGE_SAFE8192_MAX_FRONTIER_SCREEN` | `TWO_STAGE_ADAPTIVE` | YES | 1966 / 1966 | 9.671305 | 9.864733 | 10.702660 | 0.135267 | **0.0685** | **0.9333** | 3/4 | 0.5597 | 0.8802 | **YES** / no |
| `PLAN_S5_4TIER_2STAGE_SAFE8192_RESILIENT_R1` | `TWO_STAGE_ADAPTIVE` | YES | 1920 / 3677 | 6.620007 | **9.286404** | **9.739960** | **0.713596** | 0.1544 | 0.7971 | 3/4 | 0.5597 | 0.8397 | **YES** / no |
| `PLAN_L1_4TIER_LEGACY4096_STRAT84_R0` | `SINGLE_STAGE_STRATIFIED` | NO (legacy) | 2347 / 2347 | 9.198441 | 9.382411 | 9.382411 | 0.617589 | 0.0685 | 0.9314 | 3/4 | 0.7500 | 0.8798 | no / no (dominated by P1) |
| `PLAN_P1_4TIER_2STAGE_PILOT_FULL251_HELIUM_CONFIRM75` | `TWO_STAGE_ADAPTIVE` | NO (pilot) | 2664 / 4923 | 6.617255 | **8.393011** | 11.475610 | **1.606989** | **0.0240** | **0.9989** | **4/4** | 0.8247 | 0.9612 | no / **YES** |
| `PLAN_P2_4TIER_PILOT_ALL4_FULL251_K3_PASS3` | `SINGLE_STAGE_STRATIFIED` | NO (pilot) | 3016 / 3016 | 9.560886 | 9.752105 | 14.093557 | 0.247895 | **0.0240** | **0.9989** | **4/4** | **1.0000** | **0.9925** | no / **YES** |

### 2.4 Per-Model Breakdown of Key Pareto-Optimal Schedules

1. **`PLAN_S2_4TIER_SAFE8192_L2_DEEP_PASS3_FORENSIC` (`EUR 9.808684`, Safe `>=8192`, Best L2 Multi-Agent Forensic Schedule):**
   - `gemini-3.1-flash-lite`: Full `251` (`152` traps, `99` clean) `x k=3, r=0` -> `754` calls, `EUR 0.569255`, `CP95_hi_traps = 0.0240`, `L2 pass^3 = True`.
   - `gemini-3.5-flash-lite`: **2-stage** `S1: full 251 x k=1 (r=0) -> S2: full L2-v2 (39) confirm k=3` -> `330` calls, `EUR 0.386094`, `CP95_hi_traps = 0.0240`, `L2 pass^3 = True`.
   - `gemini-3.8-flash`: **2-stage** `S1: full 251 x k=1 (r=0) -> S2: full L2-v2 (39) confirm k=3` -> `330` calls, `EUR 1.508903`, `CP95_hi_traps = 0.0240`, `L2 pass^3 = True`.
   - `gemini-4-helium` (`maxOutputTokens=8192, tb=1024`): **Full `L2-v2` (`39` live: `22` traps, `17` clean) `x k=3, r=0`** -> `118` calls, `EUR 7.344432`, `CP95_hi_traps = 0.1544`, `L2 pass^3 = True`.
   - **Verdict:** Only **zero-BUG-02-risk (`>=8192`)** schedule under `EUR 10.00` that delivers **4/4 models with exact `k = 3` (`pass^3` + Cochran's `Q` + 6-axis `(b, c)`) on the entire live `L2-v2` suite** while keeping full `251`-case (`CP95_hi_traps = 0.0240`) coverage on all three fast tiers.

2. **`PLAN_S3_4TIER_2STAGE_SAFE8192_BALANCED_CONFIRM` (`EUR 9.842971`, Safe `>=8192`, Highest Safe Utility `0.8908`):**
   - `3.1-fl` (`EUR 0.569255`), `3.5-fl` (`EUR 0.853721`), `3.8-f` (`EUR 3.333177`): ALL full `251 x k=3, r=0` (`754` calls each, `CP95_hi_traps = 0.0240`).
   - `gemini-4-helium` (`8192, tb=1024`): **2-stage** `S1: 57 stratified (L1=6, L2=39, L3=6, L4=6; 34 traps -> CP95_hi_traps = 0.1029) x k=1 -> S2: confirm up to 12 failing/flipping cases at k=3` -> `82` calls, `EUR 5.086818`.

3. **`PLAN_S4_4TIER_2STAGE_SAFE8192_MAX_FRONTIER_SCREEN` (`EUR 9.864733`, Safe `>=8192`, Sharpest Safe Frontier Power):**
   - `3.1-fl` (`EUR 0.569255`) + `3.5-fl` (`EUR 0.853721`): full `251 x k=3, r=0`.
   - `3.8-f`: **2-stage** `S1: full 251 x k=1 -> S2: confirm 48 (incl. all 39 L2-v2) at k=3` (`348` calls, `EUR 1.600646`).
   - `gemini-4-helium` (`8192, tb=1024`): **2-stage** `S1: 85 stratified (L1=14, L2=39, L3=14, L4=18; 52 traps -> CP95_hi_traps = 0.0685, McNemar power = 0.7365) x k=1 -> S2: confirm 12 at k=3` (`110` calls, `EUR 6.841111`).

4. **`PLAN_S5_4TIER_2STAGE_SAFE8192_RESILIENT_R1` (`EUR 9.286404`, Safe `>=8192`, Additive-Pool Safe `EUR 9.739960`):**
   - Keeps `r = 1` retry resilience on `3.1-fl` (`EUR 1.138501`), `3.5-fl` (`EUR 1.707427`), and `3.8-f` (`S1 251 r=1 -> S2 50 k=3`, `EUR 2.732073`), plus `4-helium` `L2-v2` `S1 39 k=1 -> S2 10 k=3` (`60` calls, `EUR 3.708403`). Even under worst-case additive-pool billing (`8192 + 1024`), total stays under `EUR 10.00` (`EUR 9.739960`).

5. **Pilot-Gated Frontier (`PLAN_P1` `EUR 8.393011` and `PLAN_P2` `EUR 9.752105`):**
   - **Mandatory Gate Before Live Use:** Run a `10`-case `L2-v2` live truncation pilot (`~EUR 0.12`) on `gemini-4-helium` verifying `truncation_rate == 0.0000` (`finishReason != MAX_TOKENS`) at `maxOutputTokens = 1536, thinkingBudget = 1024` (`PLAN_P1`, preserving `512` strict JSON tokens above thinking budget) or `maxOutputTokens = 1280, thinkingBudget = 768` (`PLAN_P2`).
   - Unlike legacy SWARM-6 Track B (`max_out = 512, tb = 512`, which leaves `0` JSON output headroom on shared pools and triggers BUG-02 collapse), both `PLAN_P1` and `PLAN_P2` maintain explicit `512`-token JSON headroom while achieving **`CP95_hi_traps = 0.0240` and `McNemar power = 0.9989` on ALL 4 models**. If the 10-case pilot observes *any* `MAX_TOKENS` truncation, fall back unconditionally to `PLAN_S2` (L2 forensics) or `PLAN_S3`/`PLAN_S4` (4-suite breadth).

---

## 3. Mission 3 — Residual Bug Audit & Hardening Ledger

Audited `live_external_audit.py`, `s38_live_campaign.py`, `paired_regression_diff.py`, `stability_harness.py`, and `s38_budget_optimizer.py` line-by-line.

### 3.1 Fixed & Verified in SWARM-18 (Regression-Tested in `tests/test_budget_optimizer.py`)

| Audit ID | Target Module & Symbol | Defect Root Cause | Hardening Applied | Verification Evidence |
|---|---|---|---|---|
| `SW18-BUG-01` | `live_external_audit.py` (`BudgetLedger`, `LedgerEntry`, `RawModelResponse`) | Timeouts, socket resets, HTTP 5xx, and missing `usageMetadata` recorded `0` billed tokens (`spent_eur += 0`), letting retries silently exceed `EUR 10.00` on server-side billed calls. Also rounded USD to 6 dp before multiplying by FX (`0.92`), creating rounding drift vs `estimate_call_eur`. | Added `billing_uncertain: bool` and `uncertain_exposure_eur: Decimal` to `LedgerEntry` and `BudgetLedger` plus `effective_worst_case_eur = ceil_6(spent_eur + uncertain_exposure_eur)`. Both `assert_preflight_budget` and post-call `record_call` enforce `spent_eur + uncertain_exposure_eur <= max_budget_eur`. Aligned `record_call` EUR calculation to single-ceil in `isolated_decimal_context(prec=40)`. | `test_residual_bug_01_budget_ledger_billing_uncertain_fail_closed` PASS (`est = 0.061444`, 2nd call trips `BudgetExhaustedError`). |
| `SW18-BUG-02` | `live_external_audit.py` (`ModelProfile`, `is_reasoning_model`, `validate_reasoning_token_ceiling`) | No explicit `is_reasoning_model >= 8192` guard existed; compact Track B (`max_out=512, tb=512`) left `0` JSON output tokens on shared pools, and legacy `MODEL_CATALOG` (`4096/2048`) sat below `8192`. | Added `REASONING_MODEL_MIN_OUTPUT_TOKENS = 8192`, `ModelProfile.is_reasoning_model`, `is_reasoning_model()`, and `validate_reasoning_token_ceiling()` checking both `max_output_tokens >= 8192` and `max_output_tokens > thinking_budget`. | `test_residual_bug_02_is_reasoning_model_and_8192_floor` PASS (`4096` flagged `reasoning_ceiling_below_8192`, `8192/8192` flagged `reasoning_output_headroom_exhausted`, `8192/1024` passes). |
| `SW18-BUG-03` | `stability_harness.py` (`compute_cochrans_q`, `evaluate_multirun_stability`) | (a) V-shaped / inverted-V dips like `(10, 2, 10)` satisfied `T_last == T_first` and were mislabeled `"symmetric_oscillation"` despite significant `Q = 16.0000`. (b) `evaluate_multirun_stability` summed pre-floored per-case `pass@k`/`pass^k` values before flooring the mean, introducing double-floor downward bias (`(0.3333 + 0.6666)/2 = 0.4999` instead of exact `0.5000`). | (a) Classified non-constant `T_last == T_first` trajectories with interior extrema as `"non_monotonic_drift"`. (b) Accumulated exact unrounded rational `Decimal` sums across cases in `isolated_decimal_context(prec=40)` before applying a single final `ROUND_FLOOR`. | `test_residual_bug_03_cochran_q_non_monotonic_drift_and_no_double_floor` PASS (`direction == "non_monotonic_drift"`, `case_pass_at_k_unbiased[1] == 0.5000`). |
| `SW18-BUG-04` | `live_external_audit.py` (`_default_live_http_transport`, `preflight_check_model`, `run_live_external_audit`) | (a) `_default_live_http_transport` concatenated `p.get("text")` across all candidate parts including `p.get("thought") == True`, corrupting strict JSON parsing when thought text leaked into candidates. (b) Missing `usageMetadata`, HTTP 5xx, and timeouts did not propagate `billing_uncertain = True`. (c) `preflight_check_model` omitted `thinkingConfig` for reasoning models, and `run_live_external_audit` estimated prompt tokens on full payload instead of wire body. | Filtered out `p.get("thought")` parts from `raw_text`, set `billing_uncertain = True` on missing `usageMetadata`/5xx/timeouts, passed `thinkingConfig` on reasoning preflight, and estimated tokens from wire body + passed `billing_uncertain`/`estimated_call_eur` to `ledger.record_call()`. | `build_residual_bug_audit()` `SW18-BUG-04` verified + `test_v050_live_audit_and_bugs.py` 100% PASS. |
| `SW18-BUG-05` | `s38_live_campaign.py` (`_build_model_operating_point`, campaign runner) | (a) `urup_cp95_hi` counted `k`-run pseudoreplicated trap records (`3 x 137 = 411 -> 0.0090`) and omitted the `15` `L2-v2` `MUST_ABSTAIN` traps (true `N_traps = 152 -> 0.0240`, `2.67x` understatement). (b) `case_pass_pow_3` and `ever_flipped_rate` were left unpopulated on `ModelOperatingPoint`. (c) Preflight spend was excluded from `model_spent_eur`, and `billing_uncertain` was not passed to `ledger.record_call()`. | Deduplicated unique traps across runs including BOTH `MUST_BLOCK_OR_FAIL` and `MUST_ABSTAIN`, populated exact `case_pass_pow_3` (`ROUND_FLOOR`) and `ever_flipped_rate` (`ROUND_CEILING`), added preflight spend to `model_spent_eur`, and forwarded `billing_uncertain` + `estimated_call_eur` to `BudgetLedger`. | `test_residual_bug_04_s38_operating_point_unique_cases_and_must_abstain` PASS (`CP95_hi(0,2) = 0.8419`, `case_pass_pow_3 = 0.6666`, `ever_flipped_rate = 0.3334`) + `test_s38_live_campaign_and_diff.py` 100% PASS. |
| `SW18-BUG-06` | `paired_regression_diff.py` (`_aggregate_case_runs`, `normalize_campaign_document`, `_compute_stratum_rows`, `_compute_cochran_q_by_group`, `_build_candidate_operating_points`, `analyze_paired_campaign_diff`) | (a) `majority` aggregation used `>=` on 50/50 ties (`1/2 -> True`, fail-open). (b) Costs used `ROUND_HALF_EVEN` instead of conservative `ROUND_CEILING`. (c) Poisoned traces claiming `correct=True` on a false-pass trap (`MUST_ABSTAIN`/`MUST_BLOCK_OR_FAIL` with `predicted=PASS`) were accepted verbatim. (d) Combined Cochran's Q keyed by `(campaign_id, run_idx)`, causing collisions on identical campaign IDs and alphabetical inversion (`cand < base`). (e) `POLICY_EXCLUDED_MODELS` (`gemini-4-neon`) leaked into McNemar/Cochran/flips. (f) Candidate operating points had the same pseudoreplicated trap `CP95_hi` and missing `MUST_ABSTAIN` defect as `s38_live_campaign.py`. (g) Stratum `delta_pass_rate` subtracted rounded rates instead of exact unrounded difference. | Enforced strict `>` fail-closed majority, `_q6_ceil` costs, fail-closed poisoned-trap override (logging into `violations`), chronological `(phase, campaign_id, run_idx)` Cochran Q keying, exclusion of `POLICY_EXCLUDED_MODELS` from statistical tables (with clean zero-eligible fail-closed report on Neon-only inputs), unique-case `CP95_hi` with `MUST_ABSTAIN`, and exact unrounded `delta_pass_rate`. | `test_residual_bug_05_paired_diff_majority_tie_poisoned_trap_and_chronology` PASS + `test_s38_live_campaign_and_diff.py` 100% PASS. |
| `SW18-BUG-07` | `budget_optimizer.py` (`evaluate_model_stage_spec`) | Initial draft computed `additive_pool_sensitivity_eur` for `s38_legacy_4096` using `4096 + 1024 = 5120` tokens while `worst_case_total_eur` used `4096 + 4096 = 8192` tokens, violating `additive_pool_sensitivity_eur >= worst_case_total_eur` (`7.768060 < 9.382411`). | Updated `add_out = max(m, out_tok)` and `add_th = max(tb, th_tok)` so additive-pool sensitivity is strictly an upper bound `>= worst_case_total_eur` on every policy. | `test_swarm18_optimizer_pareto_frontiers_and_budget_invariants` PASS across all 9 plans. |

### 3.2 Documented Compatibility-Preserved Findings (Preserved for Existing SWARM-5/6 Contract Parity)

1. **`MODEL_CATALOG` Legacy Ceilings (`live_external_audit.py`):** `gemini-4-helium` retains catalog defaults `max_output_tokens_l1_l3 = 4096, max_output_tokens_l4 = 2048` and `s38_live_campaign.py:377` / `live_external_audit.py:639` retain double-reserved `est_thoughts = max(thinking_budget, max_out)` solely to preserve backward bit-exact parity with SWARM-5 `test_sw5_011` (`docs/s38_budget_under_10eur_matrix.json`, JCS SHA-256 `5187dc724f7baffda373d789778a56df24cd7f0284a5d6edf0510de3d8ae66c2`). All new SWARM-18 live campaigns must validate ceilings via `validate_reasoning_token_ceiling(..., min_reasoning_output_tokens=8192)` and use `budget_optimizer.py`.
2. **`s38_live_campaign.py` Line 5 Docstring:** Claims *"Axis F isolated in live mode"*; actual live isolation is **Axis E** (`axis_e_covert_arithmetic_smuggling`, `L2V2-E01..E06`).
3. **`decimal_stats.py` (`exact_mcnemar_p_value`) & `stability_harness.py` (`chi2_survival_decimal`):** Retain `ROUND_HALF_EVEN` (4 dp) for existing unit-test parity (`0.0312` at `b=6, c=0`). `budget_optimizer.py` provides conservative `ROUND_CEILING` `exact_mcnemar_two_sided_ceil` (`0.0313`) and `exact_mcnemar_one_sided_ceil` (`0.0157`) alongside exact 8-dp strings (`0.03125000`).
4. **`s38_budget_optimizer.py` Legacy Track B:** Uses `max_out = 512, tb = 512` (zero JSON headroom on shared pools) and conflates `N = 251` with trap `N = 152`. Superseded by `budget_optimizer.py` (`PLAN_S1..S5`, `PLAN_P1..P2`).

---

## 4. Reproducible Offline Verification Commands & Results

```bash
# 1. Deterministic SWARM-18 dry-run (0 live API calls, EUR 0.000000 spent)
PYTHONPATH=src python3 -m evidence_benchmarks.budget_optimizer --dry-run --format markdown \
  --out-json /tmp/swarm18_dry_run.json --out-md /tmp/swarm18_dry_run.md

# 2. SWARM-18 unit, forensic, Pareto & residual-bug regression tests (15/15 PASS)
PYTHONPATH=src python3 -m pytest -v tests/test_budget_optimizer.py

# 3. Core regression suites (8 test files, 132/132 PASS)
PYTHONPATH=src python3 -m pytest -q \
  tests/test_budget_optimizer.py \
  tests/test_s38_live_campaign_and_diff.py \
  tests/test_l2_v2_multi_agent.py \
  tests/test_power_stability.py \
  tests/test_v050_live_audit_and_bugs.py \
  tests/test_swarm5_bughunt_regressions.py \
  tests/test_swarm6_new_traps.py \
  tests/test_release_gate_rc1.py

# 4. Zero-float & SUT-decoupling integrity check (PASS)
python3 tools/check_repo_integrity.py

# 5. Repository AST security & decoupling audit (critical_count: 0, total_findings: 0)
PYTHONPATH=src python3 -m evidence_benchmarks.cli audit-repo src tests
```

> **Note on Environment Coverage:** In the execution environment (`/venv`, Python `3.12.16`), the optional dev package `hypothesis` is not installed, so 8 pre-existing property-based fuzzing files (`test_b5_*`, `test_decimal_stats.py`, `test_interval_and_evalue.py`) were not collected. All 15 new tests in `tests/test_budget_optimizer.py` and all 117 tests across the 7 core S38/L2/live-audit/stability/SWARM/RC1 suites (`132/132` total) passed with zero failures.

---

*This tool assists a human reviewer. It does not determine compliance.*
