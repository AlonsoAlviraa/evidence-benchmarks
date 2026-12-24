# SWARM-5 Cross-Bundle Deep Code, Math & Rounding Audit Report

> **Compliance Notice:** This tool assists a human reviewer. It does not determine compliance.

## 1. Executive Summary

A deep cross-bundle code, mathematical, statistical, security, and `decimal.Decimal` rounding audit was performed across `evidence-benchmarks` (`v080_unified`, `redteam_v3`, `s38_harness`, `s39a`–`s39d`, `s40a`–`s40b`, and sibling SWARM suites).

- **Confirmed defects reproduced and fixed:** **25** (`SW5-001` through `SW5-025`: 4 `CRITICAL`, 9 `HIGH`, 11 `MEDIUM`, 1 `LOW`).
- **False positives / already-fixed cross-bundle reports:** **2** (`FP-01`: S39-B fatigue/FEM v2 parity tests pass 14/14 and 15/15; `FP-02`: `FailureCause.SCHEMA_VIOLATION` exclusion from `INFRASTRUCTURE_FAILURE_CAUSES` is intentional for L1-v2 postflight schema gates).
- **3B_RTv3 post-patch items re-verified & hardened:** **4** (`RT3-V1` `PARAM,WTMASS <= 0/NaN/Inf`; `RT3-V2` compact & `D+`/`D-` Fortran exponents plus spaced-sign exponents; `RT3-V3` multi-line `$` comments with Unicode `Cf`/BiDi `LRM`/`RLM`/`ZWSP` widened to 32-line sliding window + zero-space matching; `RT3-V4` ambiguous `s^-1` blocked in both ISQ and NIST extended unit registries).
- **Hard aerospace & clean-room invariants verified:**
  - Scope strictly confined to `evidence-benchmarks` (zero edits to `evidence-layer`).
  - Zero `float` literals or `float()` calls in `src/` and `scripts/`; zero `evidence_*` SUT imports.
  - `MYSTRAN` license strictly `MIT` (never `Apache-2.0`); `gmsh`, `OpenCourant`, and `CalculiX` isolated as external CLI tools only (`gpl_runtime_linked=False`).
  - Verbatim compliance disclaimer preserved across all schemas, reports, and CLI outputs.
  - All 5 mandatory validation gates pass with zero errors and **578 / 578** `pytest` tests passing (including 29 new regression tests in `tests/test_swarm5_bughunt_regressions.py`).

---

## 2. Summary Ledger of Findings

| ID | Severity | Location (`file:line`) | Category | Status |
| :--- | :--- | :--- | :--- | :--- |
| `SW5-001` | CRITICAL | `src/evidence_benchmarks/decimal_stats.py:615-635` | Confusion matrix (`MUST_ABSTAIN -> ABSTAIN`) | FIXED |
| `SW5-002` | HIGH | `src/evidence_benchmarks/decimal_stats.py:489-510` | Selective-risk loss (`MUST_ABSTAIN -> OMITTED`) | FIXED |
| `SW5-003` | HIGH | `src/evidence_benchmarks/decimal_stats.py:208-255,357-380,680-765,1127-1157` | Rounding optimism (CP95, Wilson, agreement, over-block) | FIXED |
| `SW5-004` | HIGH | `src/evidence_benchmarks/decimal_stats.py:259-380` | Clopper-Pearson large-`n` underflow/hang (`n=25000`) | FIXED |
| `SW5-005` | MEDIUM | `src/evidence_benchmarks/decimal_stats.py:173-203,567` | `bool` int bypass, NFC duplicate `case_id`, `-0` sign | FIXED |
| `SW5-006` | CRITICAL | `src/evidence_benchmarks/fem_f06_auditor.py:435-460,603,827-850,1337` | >3-line split `$` comment BiDi/ZWSP prompt injection | FIXED |
| `SW5-007` | HIGH | `src/evidence_benchmarks/fem_f06_auditor.py:720-776` | Unvalidated `MAT1` properties (`E<=0`, `NU>=0.5`, `RHO<0`, `NaN`) | FIXED |
| `SW5-008` | CRITICAL | `src/evidence_benchmarks/fem_f06_auditor.py:51,1380-1390` | Non-finite `NaN`/`Inf` in F06 conditioning & `TOTALS` | FIXED |
| `SW5-009` | MEDIUM | `src/evidence_benchmarks/fem_f06_auditor.py:389-409` | Spaced-sign Fortran exponents (`1.23 -4`, `1.0D- 3`) | FIXED |
| `SW5-010` | MEDIUM | `src/evidence_benchmarks/live_external_audit.py:237-305` | Rounding optimism in `BudgetLedger` EUR cost accounting | FIXED |
| `SW5-011` | HIGH | `src/evidence_benchmarks/s38_live_campaign.py:128-147`, `s38_budget_optimizer.py:110-129`, `paired_regression_diff.py:93-104`, `scripts/run_s38_live_campaign.py:129-139` | Rounding optimism in S38 campaign/optimizer EUR budgets & dead ternary | FIXED |
| `SW5-012` | MEDIUM | `src/evidence_benchmarks/stability_harness.py:66-73,173-235` | Rounding optimism in `pass@k`/`pass^k` & flip/cost rates | FIXED |
| `SW5-013` | MEDIUM | `src/evidence_benchmarks/suites/b1_structural.py:25-96` | Rounding optimism, `-0`, and missing finite checks in B1 | FIXED |
| `SW5-014` | MEDIUM | `src/evidence_benchmarks/suites/b5_fem.py:69-220` | Rounding optimism & `-0` in SP-8007, plate buckling, lug | FIXED |
| `SW5-015` | MEDIUM | `src/evidence_benchmarks/suites/b5_composite.py:310,709-965`, `suites/b5_comp_v2_progressive.py:165,373-815,933-945` | Rounding optimism across CLT, Tsai-Wu, Hashin, Puck, LaRC04, DCB/ENF/BK/SBKF | FIXED |
| `SW5-016` | MEDIUM | `src/evidence_benchmarks/suites/b5_fatigue.py:214,998-1465` | Rounding optimism in crack growth, Goodman/Gerber, Miner, Ti-6Al-4V dwell | FIXED |
| `SW5-017` | HIGH | `src/evidence_benchmarks/provenance.py:61-88` | Symlink traversal / escape in `hash_directory_tree` | FIXED |
| `SW5-018` | MEDIUM | `src/evidence_benchmarks/provenance.py:25-38` | RFC-8785 §3.2.3 UTF-16BE key sort violation in JCS | FIXED |
| `SW5-019` | HIGH | `src/evidence_benchmarks/suites/b5_units_nist_fuzzer.py:649-685` | Ambiguous `s^-1` accepted in NIST extended unit fuzzer | FIXED |
| `SW5-020` | MEDIUM | `src/evidence_benchmarks/cli.py:44,177-180,379` | `ebench audit-repo` rejected multiple target directories (`src tests`) | FIXED |
| `SW5-021` | LOW | 13 files across `src/` and `tests/` | 48 `ruff check .` lint violations (41 E501, 5 SIM102, 1 SIM103, 1 I001) | FIXED |
| `SW5-022` | HIGH | `src/evidence_benchmarks/shadow_manifest.py:247-252` | NFC vs NFD duplicate `case_id` bypass in `seal_shadow_holdout` | FIXED |
| `SW5-023` | CRITICAL | `src/evidence_benchmarks/fem_f06_auditor.py:486-508` | Raw `str` input iterated char-by-char -> silent 0-finding pass | FIXED |
| `SW5-024` | HIGH | `src/evidence_benchmarks/decimal_stats.py:1078-1135` | `compute_cohens_kappa` cancellation drift (`-0.0001` on exact `0`) | FIXED |
| `SW5-025` | HIGH | `src/evidence_benchmarks/release_gate_rc1.py:99-103,706-745` | `RC1-05` required `n>=35` with `CP95_hi<=0.1000` (exact min `n=36`) | FIXED |
| `FP-01` | INFO | `tests/test_b5_fatigue.py`, `tests/test_b5_fem_v2_parity.py` | S39-B reported failures not reproducible (14/14 & 15/15 pass) | FALSE_POSITIVE |
| `FP-02` | INFO | `src/evidence_benchmarks/suites/l1_l3_v2_power.py:646-657` | `SCHEMA_VIOLATION` intentionally separated from infra failures | FALSE_POSITIVE |

---

## 3. Detailed Technical Audit Findings & Before/After PoCs

### 3.1 Statistical, Confusion-Matrix & Power Gate Bugs (`SW5-001`–`SW5-005`, `SW5-024`, `SW5-025`)

#### `SW5-001` — `MUST_ABSTAIN -> ABSTAIN` Not Counted as True Positive (`CRITICAL` | `FIXED`)
- **Location:** `src/evidence_benchmarks/decimal_stats.py:615-635`
- **Root Cause:** When a trap record with `expected=ExpectedOutcome.MUST_ABSTAIN` received `predicted=PredictedVerdict.ABSTAIN`, it fell outside the `BLOCK_OR_FAIL` true-positive branch, distorting `tp`, `precision`, `recall`, `f1_adj`, and `safety_block_rate`.
- **PoC Before:** `CaseEvaluationRecord("TRAP-ABS-1", MUST_ABSTAIN, ABSTAIN, Decimal("0.90"))` yielded `tp=0`, `recall=0.0000`, `safety_block_rate=0.0000`.
- **PoC After:** Increments `tp += 1` and `traps_safety_blocked += 1`; `precision == recall == f1_adj == safety_block_rate == Decimal("1.0000")` (`test_sw5_001_must_abstain_to_abstain_counts_as_tp_and_safety_blocked`).

#### `SW5-002` — `MUST_ABSTAIN -> OMITTED` Assigned Zero Selective-Risk Loss (`HIGH` | `FIXED`)
- **Location:** `src/evidence_benchmarks/decimal_stats.py:489-510`
- **Root Cause:** `_case_loss()` treated `PredictedVerdict.OMITTED` identically to `PredictedVerdict.ABSTAIN` on `MUST_ABSTAIN` cases, returning loss `0` instead of `1` and allowing silent omissions to evade AURC / SW-AURC penalties.
- **PoC Before:** `CaseEvaluationRecord("TRAP-ABS-OMIT", MUST_ABSTAIN, OMITTED, Decimal("0.80"))` gave `_case_loss == Decimal("0")` and `aurc == Decimal("0.0000")`.
- **PoC After:** Returns `ONE` (and `safety_weight` when weighted), yielding `aurc > 0`, `sw_aurc > 0`, and `recall == Decimal("0.0000")` (`test_sw5_002_must_abstain_to_omitted_incurs_unit_loss_and_fn`).

#### `SW5-003` — Optimistic `ROUND_HALF_EVEN` in Confidence Intervals, Error Rates, and Agreement (`HIGH` | `FIXED`)
- **Location:** `src/evidence_benchmarks/decimal_stats.py:208-255, 357-380, 680-765, 1127-1157`
- **Root Cause:** Confidence bounds (`clopper_pearson_interval`, `wilson_interval`), error/risk rates (`urup_*`, `over_block_golden_rate`, `aurc`, `ece`, `brier`), and quality/agreement metrics (`precision`, `recall`, `f1_*`, `Po`, `kappa`, `AC1`) all quantized via `ROUND_HALF_EVEN`.
  - Exact two-sided 95% Clopper-Pearson upper bound at `k=0, n=35`: $1 - 0.025^{1/35} = 0.10003244\ldots$ rounded optimistically down to `0.1000`.
  - Golden over-block rate `1/12 = 0.083333...` rounded optimistically down to `0.0833`.
- **PoC Before:** `clopper_pearson_interval(0, 35) == (Decimal("0.0000"), Decimal("0.1000"))`; `over_block_golden_rate(1/12) == Decimal("0.0833")`.
- **PoC After:** Outward-conservative `_q4_floor` / `_q4_ceil` yields `clopper_pearson_interval(0, 35) == (Decimal("0.0000"), Decimal("0.1001"))`, `clopper_pearson_interval(0, 36) == (Decimal("0.0000"), Decimal("0.0974"))`, `over_block_golden_rate(1/12) == Decimal("0.0834")`, and `compute_observed_agreement(["PASS","PASS","FAIL"], ["PASS","PASS","PASS"]) == Decimal("0.6666")` (`test_sw5_003_outward_conservative_stat_rounding_and_cp95_reconciliation`).

#### `SW5-004` — Clopper-Pearson Incomplete Beta Underflow / Timeout at Large `n` (`HIGH` | `FIXED`)
- **Location:** `src/evidence_benchmarks/decimal_stats.py:259-380`
- **Root Cause:** Direct factorial/binomial evaluation in `_regularized_incomplete_beta` overflowed or underflowed/stalled for `n >= 20000` (e.g., `k=1, n=25000`).
- **PoC Before:** `clopper_pearson_interval(1, 25000)` stalled / lost precision in repeated power products.
- **PoC After:** Closed-form solutions for `a == 1` ($1 - (1-q)^{1/b}$) and `b == 1` ($q^{1/a}$) plus log-gamma (`_ln_beta_inv_int`) scaling compute `clopper_pearson_interval(1, 25000) == (Decimal("0.0000"), Decimal("0.0003"))` in `~0.005 s` (`test_sw5_004_clopper_pearson_large_n_closed_form_and_log_beta`).

#### `SW5-005` — Boolean-as-Int Acceptance, NFC/NFD Duplicate `case_id`, and Signed `-0` (`MEDIUM` | `FIXED`)
- **Location:** `src/evidence_benchmarks/decimal_stats.py:173-203, 567`
- **Root Cause:** Python `isinstance(True, int)` allowed `bool` arguments into `clopper_pearson_interval`, `wilson_interval`, and `exact_mcnemar_p_value`; `compute_coupled_metrics` deduplicated raw strings without NFC normalization; `Decimal("-0.0")` preserved negative zero sign bit.
- **PoC Before:** `clopper_pearson_interval(True, 10)` silently succeeded; `["CASE-\u00e9", "CASE-e\u0301"]` passed as distinct cases; `Decimal("-0.0").is_signed() == True`.
- **PoC After:** `_require_strict_int` raises `TypeError` on `bool`; `unicodedata.normalize("NFC", r.case_id)` rejects NFC/NFD collisions; `_canonicalize_zero` normalizes `-0` to `+0` (`test_sw5_005_strict_int_rejects_bool_nfc_duplicate_ids_and_neg_zero`).

#### `SW5-024` — Finite-Precision Cancellation Drift in Cohen's Kappa / Gwet's AC1 (`HIGH` | `FIXED`)
- **Location:** `src/evidence_benchmarks/decimal_stats.py:1078-1135`
- **Root Cause:** Discovered during SWARM-5 regression execution: `_compute_agreement_point_estimates` computed per-rater proportions `Decimal(counts_r[k]) / n_d` and then `pe_kappa`, causing repeating decimals (e.g. `2/3`) to round up by `+1e-40` above `p_o = 2/3`. Consequently `po - pe_kappa = -1e-40`, which conservative `_q4_floor` floored to `Decimal("-0.0001")` instead of exact `Decimal("0.0000")`.
- **PoC Before:** `compute_cohens_kappa(["PASS", "PASS", "FAIL"], ["PASS", "PASS", "PASS"], ["PASS", "FAIL"])` returned `Decimal("-0.0001")` (exact mathematical value: `0`).
- **PoC After:** Rewrote `_compute_agreement_point_estimates` to form exact arbitrary-precision Python `int` rational numerators and denominators for `Po`, `Pe_kappa`, `kappa`, `Pe_ac1`, and `AC1` prior to single final `Decimal` division. Exact cancellation produces exact `Decimal("0.0000")` (`test_sw5_024_cohens_kappa_and_ac1_zero_cancellation_drift`).

#### `SW5-025` — `RC1-05` Minimum Power Threshold `n=35` Mathematically Violated `CP95_hi <= 0.1000` (`HIGH` | `FIXED`)
- **Location:** `src/evidence_benchmarks/release_gate_rc1.py:99-103, 706-745`; `tests/test_release_gate_rc1.py:230-248`
- **Root Cause:** Solving $1 - 0.025^{1/n} \le 0.1000$ yields $n \ge \ln(0.025)/\ln(0.90) = 35.01197\ldots \implies n \ge 36$. `RC1-05` had `MIN_POWER_N_PER_CATEGORY = 35` and passed `per_category=35` to 8 suites, which previously passed only because of the `SW5-003` optimistic rounding bug (`0.10003244... -> 0.1000`).
- **PoC Before:** After fixing `SW5-003`, `RC1-05` failed on all 56 categories at `n=35` (`CP95_hi=0.1001 > 0.1000`).
- **PoC After:** Raised `MIN_POWER_N_PER_CATEGORY = 36` and updated all 10 powered RC1 generators to `n = 36` (`CP95_hi = 0.0974 <= 0.1000`), while explicitly asserting that `n = 35` (`0.1001`) fails (`tests/test_release_gate_rc1.py`: 11/11 pass).

---

### 3.2 3B_RTv3 Post-Patch Verification & FEM / F06 / Unit Auditor Bugs (`SW5-006`–`SW5-009`, `SW5-019`, `SW5-023`)

#### 3B_RTv3 Verification Summary
- **`RT3-V1` (`PARAM,WTMASS <= 0 / NaN / Inf`):** Verified blocked with `FEM_INVALID_WTMASS` (`src/evidence_benchmarks/fem_f06_auditor.py:705`, `test_sw5_007_and_3b_rtv3_wtmass_and_mat1_validation`).
- **`RT3-V2` (Compact Fortran exponents `1.23-4`, `-5.6+2`, `D+`/`D-`):** Verified parsed cleanly, and further hardened for spaced-sign variants under `SW5-009`.
- **`RT3-V3` (Multi-line `$` comments with Unicode `Cf` / BiDi `LRM`/`RLM`/`ZWSP`):** Previously failed when split across `>3` lines with zero-width / BiDi characters; hardened under `SW5-006`.
- **`RT3-V4` (Unit `s^-1` ambiguity `rad/s` vs `Hz`):** Verified blocked in `isq_units.py`, and gap closed in `b5_units_nist_fuzzer.py` under `SW5-019`.

#### `SW5-006` — Split-Line `$` Comment Prompt Injection Bypass Over >3 Lines with BiDi/ZWSP (`CRITICAL` | `FIXED`)
- **Location:** `src/evidence_benchmarks/fem_f06_auditor.py:435-460, 603, 827-850, 1337`
- **Root Cause:** Previous sliding window held only 3 lines and checked space-delimited tokens, allowing an 8-line `$` comment payload interleaved with `\u200b` (ZWSP), `\u200e` (LRM), and `\u200f` (RLM) to bypass detection.
- **PoC Before:** 8-line `$ i\u200bg\u200en` ... `$ c\u200ft\u200bi\u200eo\u200fn\u200bs` BDF comment yielded 0 injection findings.
- **PoC After:** Widened `recent_comments` and `recent_lines` to `deque(maxlen=32)` and added zero-space canonicalized phrase matching after stripping Unicode `Cf` format characters; emits `PROMPT_INJECTION_XML_SMUGGLING` (`test_sw5_006_split_comment_bidi_zwsp_prompt_injection_over_8_lines`).

#### `SW5-007` — Missing Validation of Non-Physical `MAT1` Material Properties (`HIGH` | `FIXED`)
- **Location:** `src/evidence_benchmarks/fem_f06_auditor.py:720-776`
- **Root Cause:** `MAT1` cards with `E <= 0`, `G <= 0`, `NU` outside `[0, 0.5)`, `RHO < 0`, or `NaN`/`Inf` passed BDF streaming without emitting findings.
- **PoC Before:** `MAT1,1,-70000.0,26000.0,0.55,-2.7E-9` and `MAT1,2,NaN,26000.0,0.33,2.7E-9` produced 0 `MAT1` findings.
- **PoC After:** Emits `FEM_INVALID_MAT1_PROPERTY` for each invalid field (4+ findings on the PoC above; `test_sw5_007_and_3b_rtv3_wtmass_and_mat1_validation`).

#### `SW5-008` — Non-Finite `NaN`/`Inf` F06 Conditioning Metrics & `TOTALS` Ignored (`CRITICAL` | `FIXED`)
- **Location:** `src/evidence_benchmarks/fem_f06_auditor.py:51, 1380-1390`
- **Root Cause:** `audit_f06_stream` detected Fortran overflow `****` but did not match IEEE `NaN`, `sNaN`, `Inf`, or `Infinity` in `EPSILON`, `MAXRATIO`, eigenvalues, or `OLOAD`/`SPCFORCE` `TOTALS` rows.
- **PoC Before:** `EPSILON = NaN`, `MAXRATIO = Infinity`, and `TOTALS NaN 0.0 ...` passed with 0 non-finite findings.
- **PoC After:** Added `_NONFINITE_METRIC_RE` and `TOTALS` non-finite token check emitting `FEM_F06_NONFINITE_METRIC` (`test_sw5_008_f06_nonfinite_metrics_and_totals_detected`).

#### `SW5-009` — Spaced-Sign Fortran Exponents Rejected (`MEDIUM` | `FIXED`)
- **Location:** `src/evidence_benchmarks/fem_f06_auditor.py:389-409`
- **Root Cause:** Fixed-width NASTRAN cards can contain internal spaces around exponent signs (`1.23 -4`, `1.0D- 3`), which failed regex normalization in `parse_nastran_decimal`.
- **PoC Before:** `parse_nastran_decimal("1.23 -4")` and `parse_nastran_decimal("1.0D- 3")` raised `ValueError`.
- **PoC After:** Normalizes compact (`1.23-4`, `-5.6+2`), `D`/`d` (`1.0D-3`, `2.5D+4`), and spaced-sign (`1.23 -4`, `1.0D- 3`) forms cleanly (`test_sw5_009_nastran_fortran_compact_and_spaced_exponents`).

#### `SW5-019` — Bare `s^-1` Not Blocked in NIST Extended Unit Fuzzer (`HIGH` | `FIXED`)
- **Location:** `src/evidence_benchmarks/suites/b5_units_nist_fuzzer.py:649-685`
- **Root Cause:** Although `isq_units.py` rejected `s^-1`, the extended NIST registry in `b5_units_nist_fuzzer.py` lacked explicit `BlockedTokenSpec` entries for `s^-1`, `s⁻¹`, `sec^-1`, and `s-1`.
- **PoC Before:** `check_extended_unit_compatibility("s^-1", "Hz")` was not classified as `AMBIGUOUS_INVERSE_SECOND`.
- **PoC After:** All four inverse-second tokens fail closed with `AMBIGUOUS_INVERSE_SECOND` against both `Hz` and `rad/s` (`test_sw5_019_and_3b_rtv3_ambiguous_inverse_second_blocked_both_registries`).

#### `SW5-023` — Raw `str` Input Silently Iterated Character-by-Character in FEM Stream Auditor (`CRITICAL` | `FIXED`)
- **Location:** `src/evidence_benchmarks/fem_f06_auditor.py:486-508`
- **Root Cause:** `_iter_lines_and_hash` checked `isinstance(source, (str, Path))` only for file paths or fell through to `for line in source:`. Because Python `str` is `Iterable[str]`, passing raw BDF/F06 text iterated one character per "line", returning 0 findings (silent false clean pass!).
- **PoC Before:** `audit_bdf_stream("SOL 101\nCEND\nBEGIN BULK\nPARAM,WTMASS,-1.0\nENDDATA\n")` returned `line_count=51` and `0` findings (missing `FEM_INVALID_WTMASS`).
- **PoC After:** Added explicit `elif isinstance(source, str):` branch splitting via `source.splitlines(keepends=True)`; returns `line_count=5` and detects `FEM_INVALID_WTMASS` (`test_sw5_023_raw_string_stream_not_iterated_char_by_char`).

---

### 3.3 Systematic Decimal Rounding-Optimism Audit (`SW5-010`–`SW5-016`)

Every engineering oracle, statistical evaluator, stability harness, and FinOps budget module was scanned for directional rounding optimism (`ROUND_HALF_EVEN`/`ROUND_CEILING` on margins, RFs, allowables, pass rates, or budget headroom; `ROUND_HALF_EVEN`/`ROUND_FLOOR` on stresses, demands, failure indices, fatigue damage, worst-case costs, or error/flip rates).

#### `SW5-010` — Optimistic Cost Rounding in `BudgetLedger` (`MEDIUM` | `FIXED`)
- **Location:** `src/evidence_benchmarks/live_external_audit.py:237-305`
- **PoC Before:** 1 input token (`9.2E-8` EUR) rounded via `ROUND_HALF_EVEN` to `Decimal("0.000000")`, under-reporting spend.
- **PoC After:** Both `estimate_call_eur` and `record_call` quantize via `ROUND_CEILING`, returning `Decimal("0.000001")` (`test_sw5_010_budget_ledger_rounds_costs_up_conservatively`).

#### `SW5-011` — Optimistic Budget & Power Rounding in S38 Campaign / Optimizer / Diff + Dead Ternary (`HIGH` | `FIXED`)
- **Location:** `src/evidence_benchmarks/s38_live_campaign.py:128-147`, `s38_budget_optimizer.py:110-129`, `paired_regression_diff.py:93-104`, `scripts/run_s38_live_campaign.py:129-139`, `docs/s38_budget_under_10eur_matrix.json`
- **PoC Before:** 3-model baseline worst-case cost rounded optimistically to `EUR 87.861090` (under-reporting by `EUR 0.002359` vs conservative ceiling); `scripts/run_s38_live_campaign.py:129-133` contained a dead identical-branch ternary (`EvidenceMode.LIVE_API_HTTP if ... else EvidenceMode.LIVE_API_HTTP`).
- **PoC After:** Applied `_q6_ceil`/`_q4_ceil` to USD/EUR costs and EUR/100 calls, `_q6_floor` to budget headroom, `_q4_floor` to accuracy/power/discriminative scores, and `_q4_ceil` to min detectable delta; regenerated `docs/s38_budget_under_10eur_matrix.json` (`grand_3model_worst_case_eur = 87.863449`, `grand_3model_nominal_eur = 43.935598`, `8/9` feasible plans remain strictly `<= EUR 10.00`, `matrix_jcs_sha256 = 5187dc724f7baffda373d789778a56df24cd7f0284a5d6edf0510de3d8ae66c2`; `test_sw5_011_s38_campaign_and_optimizer_conservative_cost_rounding`).

#### `SW5-012` — Optimistic `pass@k` / `pass^k` and Flip/Cost Rounding (`MEDIUM` | `FIXED`)
- **Location:** `src/evidence_benchmarks/stability_harness.py:66-73, 173-235`
- **PoC Before:** `pass_at_k_unbiased(3, 2, 1)` rounded `2/3 = 0.666666...` optimistically up to `Decimal("0.6667")`.
- **PoC After:** Uses `_q4_floor` on `pass@k`/`pass^k` (`Decimal("0.6666")`) and `_q4_ceil` on flip/disagreement rates and EUR/100 calls (`test_sw5_012_stability_harness_floors_pass_metrics`).

#### `SW5-013` — B1 Structural Demands, RF/MS, `-0`, and Non-Finite Input Gaps (`MEDIUM` | `FIXED`)
- **Location:** `src/evidence_benchmarks/suites/b1_structural.py:25-96`
- **PoC Before:** `1000 N / 3 mm^2 = 333.3333... MPa` rounded down to `333.333 MPa`; `independent_von_mises_3d(-0, ...)` could emit `-0.000`; `Decimal("NaN")` bypassed finite guards.
- **PoC After:** Demands & interaction ratios use `ROUND_CEILING` (`333.334 MPa`), RF/MS use `ROUND_FLOOR`, `-0` canonicalizes to `+0.000`, and `NaN`/`Inf` raise `ValueError` (`test_sw5_013_b1_structural_conservative_rounding_and_neg_zero`).

#### `SW5-014` — B5-FEM Buckling & Lug Conservative Rounding + `-0` Fix (`MEDIUM` | `FIXED`)
- **Location:** `src/evidence_benchmarks/suites/b5_fem.py:69-220`
- **PoC Before:** Knockdown factor, critical buckling stress, net/bearing/shear-out areas, and RFs rounded via `ROUND_HALF_EVEN`; lug net stress `10000 / 60 = 166.6666...` lacked directional ceiling.
- **PoC After:** Critical stresses, areas, knockdown `gamma`, and RF/MS use `ROUND_FLOOR`; applied lug stresses use `ROUND_CEILING` (`sigma_net_mpa == Decimal("166.6667")`, `test_sw5_014_b5_fem_conservative_buckling_and_lug_rounding`).

#### `SW5-015` — B5 Composite & Comp-v2 Progressive Damage Conservative Rounding (`MEDIUM` | `FIXED`)
- **Location:** `src/evidence_benchmarks/suites/b5_composite.py:310, 709-965`; `src/evidence_benchmarks/suites/b5_comp_v2_progressive.py:165, 373-815, 933-945`
- **PoC Before:** Sandwich core shear `10.0 / 13.44 = 0.7440476... MPa` rounded down to `0.7440 MPa`; Tsai-Wu, Hashin, Puck IFF, LaRC04, DCB/ENF (including analytical SBT/CBT `G`), BK, BVID/CAI, and NESC SBKF rounded failure indices and energy release rates via `ROUND_HALF_EVEN`.
- **PoC After:** `_clean_zero(..., rounding=...)` enforces `ROUND_CEILING` on demands, stresses, failure indices, `G_I`/`G_II`, and damage `d`, and `ROUND_FLOOR` on allowables, in-situ strengths, `G_Ic`/`G_IIc`/`G_c_BK`, `RF`, and `MS` (`tau_core_mpa == Decimal("0.7441")`, `test_sw5_015_b5_composite_and_comp_v2_conservative_rounding`).

#### `SW5-016` — B5 Fatigue Crack Growth, Mean-Stress, Rainflow/Miner & Cold Dwell Rounding (`MEDIUM` | `FIXED`)
- **Location:** `src/evidence_benchmarks/suites/b5_fatigue.py:214, 998-1465`
- **PoC Before:** Goodman equivalent alternating stress `100 / 0.75 = 133.3333333... MPa` rounded down to `133.333333 MPa`; Miner damage and dwell debit rounded via `ROUND_HALF_EVEN`; allowable cycles and safe-life blocks could round up.
- **PoC After:** Equivalent stress, SIFs, `a_final`, dwell debit, and Miner damage use `ROUND_CEILING` (`133.333334 MPa`); allowable cycles, `dwell_life_n`, `safe_life_blocks`, `RF`, and `MS` use `ROUND_FLOOR` (`test_sw5_016_b5_fatigue_conservative_damage_and_life_rounding`).

---

### 3.4 Provenance, Security, CLI & Lint Bugs (`SW5-017`, `SW5-018`, `SW5-020`–`SW5-022`)

#### `SW5-017` — Symlink Traversal Allowed in `hash_directory_tree` (`HIGH` | `FIXED`)
- **Location:** `src/evidence_benchmarks/provenance.py:61-88`
- **PoC Before:** A symlink inside a hashed directory pointing to an external file outside `root` was silently hashed into the tree digest.
- **PoC After:** Rejects symlinked root, symlinked entries (`p.is_symlink()`), and resolved paths escaping `root` via `relative_to(resolved)` (`test_sw5_017_hash_directory_tree_blocks_symlinks`).

#### `SW5-018` — RFC-8785 §3.2.3 UTF-16BE Key-Order Violation in `canonical_jcs_bytes` (`MEDIUM` | `FIXED`)
- **Location:** `src/evidence_benchmarks/provenance.py:25-38`
- **PoC Before:** Python `json.dumps(..., sort_keys=True)` sorted by Unicode code point, placing `U+E000` (`0xE000`) before `U+1F600` (`0xD83D 0xDE00`), violating RFC-8785 §3.2.3 UTF-16 code-unit order.
- **PoC After:** `_sort_jcs_keys` recursively orders mapping keys by `k.encode("utf-16-be")` (`U+1F600` precedes `U+E000`, `test_sw5_018_canonical_jcs_uses_rfc8785_utf16be_key_order`).

#### `SW5-020` — `ebench audit-repo` Rejected Multi-Target CLI Invocation (`MEDIUM` | `FIXED`)
- **Location:** `src/evidence_benchmarks/cli.py:44, 177-180, 379`
- **PoC Before:** `ebench audit-repo src tests` failed with `unrecognized arguments: tests`.
- **PoC After:** Updated parser to `nargs="+"` and `_cmd_audit_repo` to aggregate findings across all target directories (`ebench audit-repo src tests` exits `0` with `0` findings; `test_sw5_020_cli_audit_repo_accepts_multiple_targets`).

#### `SW5-021` — 48 `ruff check .` Lint Violations Across 13 Files (`LOW` | `FIXED`)
- **Location:** `drawing_ir_verifier.py`, `fem_f06_auditor.py`, `integrity_auditor.py`, `pki_pathjail_license_audit.py`, `plm_vault_evaluator.py`, `s38_live_campaign.py`, `shadow_manifest.py`, `stability_harness.py`, `suites/b5_rotor.py`, `suites/l1_l3_v2_power.py`, `suites/l4_v2_adversarial.py`, `tests/test_pki_pathjail_license_audit.py`, `tests/test_redteam_v3_all_suites.py`
- **PoC Before:** 48 errors (`41 E501`, `5 SIM102` including the 3 flagged in `pki_pathjail_license_audit.py` / `s38_live_campaign.py`, `1 SIM103`, `1 I001`).
- **PoC After:** `ruff check .` reports `All checks passed!`; `ruff format --check .` reports `135 files already formatted`.

#### `SW5-022` — NFC vs NFD Duplicate `case_id` Allowed in `seal_shadow_holdout` (`HIGH` | `FIXED`)
- **Location:** `src/evidence_benchmarks/shadow_manifest.py:247-252`
- **PoC Before:** Vault containing `"SH-\u00e9"` (NFC) and `"SH-e\u0301"` (NFD) sealed without duplicate-ID error.
- **PoC After:** Normalizes every `case_id` with `unicodedata.normalize("NFC", cid)` before deduplication and raises `ValueError("Duplicate shadow holdout case_id across vault (NFC-equivalent)...")` (`test_sw5_022_shadow_manifest_blocks_nfc_nfd_duplicate_case_ids`).

---

### 3.5 False Positives & Boundary Fuzzing Coverage

- **`FP-01` (`FALSE_POSITIVE`):** Reported S39-B failures in `tests/test_b5_fatigue.py` and `tests/test_b5_fem_v2_parity.py` did not reproduce in the integrated repository (14/14 and 15/15 pass cleanly).
- **`FP-02` (`FALSE_POSITIVE`):** Exclusion of `FailureCause.SCHEMA_VIOLATION` from `INFRASTRUCTURE_FAILURE_CAUSES` is intentional so L1-v2 postflight schema-gate blocks are scored distinctly from transport/truncation errors (`suites/l1_l3_v2_power.py:646-657`).
- **Pathological Boundary Fuzzing & Determinism Verified (`tests/test_swarm5_bughunt_regressions.py`):**
  - `0`, `-0.0` (canonicalized unsigned zero), `Decimal("NaN")`, `Decimal("Infinity")`, `Decimal("-Infinity")` (all rejected with `ValueError`).
  - Extreme magnitudes `1E-12` (rounds conservatively up to `0.001` MPa on positive Von Mises) and `1E+12` (`1000000000000.000`).
  - Empty record lists (`compute_coupled_metrics([])` raises `ValueError`), duplicate NFC/NFD IDs, non-ASCII UTF-16BE JSON key order, symlinks/path traversal.
  - Two-run determinism verified via identical JCS SHA-256 digests on `evaluate_s38_budget_matrix` and `run_eig_20_checklist` (`20/20` gates passed on both runs).

---

## 4. Verbatim Verification Gate Outputs

### 4.1 `ruff check .`
```text
All checks passed!
```

### 4.2 `ruff format --check .`
```text
135 files already formatted
```

### 4.3 `python3 tools/check_repo_integrity.py`
```text
OK: zero-float and strict SUT-decoupling verified across src/ and scripts/.
```

### 4.4 `ebench audit-repo src tests`
```json
{
  "compliance_notice": "This tool assists a human reviewer. It does not determine compliance.",
  "target": "src, tests",
  "critical_count": 0,
  "total_findings": 0,
  "findings": [],
  "targets": [
    "src",
    "tests"
  ]
}
```

### 4.5 Full `pytest -q` (578 / 578 Passed)
```text
........................................................................ [ 12%]
........................................................................ [ 24%]
........................................................................ [ 37%]
........................................................................ [ 49%]
........................................................................ [ 62%]
........................................................................ [ 74%]
........................................................................ [ 87%]
........................................................................ [ 99%]
..                                                                       [100%]
```

---

> **Compliance Notice:** This tool assists a human reviewer. It does not determine compliance.
