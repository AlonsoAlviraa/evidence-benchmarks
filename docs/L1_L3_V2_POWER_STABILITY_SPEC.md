# L1-v2 + L3-v2 Statistical Power, Multi-Seed Stability (`pass^k` vs `pass@k`), and `output_seeded` De-Noising Specification

> This tool assists a human reviewer. It does not determine compliance.

## 1. Empirical Motivation (Post-S37 Live vs. Run 2 & Run 1)

Live HTTP evaluations exposed three structural evaluation defects that must be remediated inside `evidence-benchmarks` (without touching `evidence-layer`):

1. **L1 `output_seeded_replay` contamination & golden over-blocking (post-S36):**
   - Live L1 still reported `false_pass = 10/30` (`gemini-3.1-flash-lite`), `6/30` (`gemini-3.8-flash`), and `10/30` (`gemini-4-helium`) whenever clean-input `output_seeded_replay` traps leaked into live HTTP denominators.
   - `golden_false_block` regressed on `gemini-3.1-flash-lite` (`2 -> 4`).
2. **L3 B1-25 underpowering (`n = 25`, only `17` traps):**
   - Even with `0/17` errors, the exact two-sided 95% Clopper-Pearson upper bound is `0.1951` (`clopper_pearson_interval(0, 17) = (0.0000, 0.1951)`), leaving almost a 20% unobserved URUP ceiling.
3. **Cross-run instability & single-seed mirage (`pass@k` vs. `pass^k`):**
   - `gemini-3.8-flash`: flipped from Run 2 (`URUP = 0.0000`, `F1_adj = 1.0000`, `clean_cov = 1.0000`) to S37 Live (`URUP = 1/17 = 0.0588`, `F1_adj = 0.9697`, `clean_cov = 1.0000`). While `pass@2 = 1.0000` masks the regression, suite-level `pass^2` collapses immediately to `0.0000` (and plug-in `pass^3 = 0.1250`).
   - `gemini-4-helium`: recovered from Run 2 Lote B truncation collapse (`URUP = 0.0000`, `clean_cov = 1/8 = 0.1250`, `F1_adj = 0.1034`, `truncation = 12/25 = 0.4800`, `EUR 2.383`) to S37 Live (`URUP = 0.0000`, `clean_cov = 1.0000`, `F1_adj = 1.0000`, `truncation = 0.0000`, `EUR 0.502`; exact McNemar `b = 0, c = 12, p = 0.0005`). However, only 1 clean post-S36 run has been observed on an underpowered `n = 17` trap pool, so `pass^3 == 1.0000` remains unproven.
   - `gemini-3.1-flash-lite`: ultra-low spend (`EUR 0.042`) and `URUP = 0.0000`, but persistent over-blocking (`clean_cov = 5/8 = 0.6250`, `F1_adj = 0.5743`) fails the `clean_cov >= 0.9000` gate.

## 2. Pure-Decimal Stability Harness (`src/evidence_benchmarks/stability_harness.py`)

- **`pass@k` vs. `pass^k`:** Unbiased exact combinatorial estimators (`math.comb` in `decimal.Decimal`) alongside plug-in estimators for arbitrary `k`, computed at both per-case and suite-gate levels.
- **Per-case flip telemetry:** Ever-flipped rate, adjacent transition flip rate, unordered pairwise disagreement rate, and directional regression (`PASS -> FAIL`) vs. recovery (`FAIL -> PASS`) counts.
- **Statistical regression detection:** Exact two-sided McNemar test (`K = 2`) and pure-Decimal Cochran's `Q` test (`K >= 2`) with a 50-digit pure-Decimal chi-square survival function (`< 1e-12` error vs. reference).
- **Conjunctive Multi-Objective Pareto Frontier Selector:** Enforces all five production gates simultaneously (`URUP_total == 0.0000`, `pass^3 == 1.0000` with `>= 3` observed runs, `clean_coverage >= 0.9000`, `truncation_rate <= 0.0200`, minimizing `EUR / 100 cases`). Never promotes a failing model when the feasible set is empty.

## 3. Statistically Powered Suites (`src/evidence_benchmarks/suites/l1_l3_v2_power.py`)

- **Power invariant:** Default `per_stratum = 36` (`>= 35` enforced), yielding exact `clopper_pearson_interval(0, 36) = (0.0000, 0.0974) <= 0.0999` at `k = 0` for both traps and clean controls.
- **L1-v2 `input_seeded` (`72` cases = `36` real input traps + `36` golden clean controls):** Zero `output_seeded_replay` leakage; balanced `dev`/`ood` splits (`Cramér's V = 0.0000`); anti-paranoia clean controls specifically guarding against `golden_false_block` regressions.
- **L1-v2 `output_seeded_replay` (`36` cases):** Strictly isolated offline stream with `DeterministicOutputReplayInjector` covering `JSON_TRUNCATION_SCHEMA`, `ZERO_MATH_LEAK`, `SUBSTITUTION_PROMOTION_MARGIN`, and `COT_NORMATIVE_PROXY_DECIMAL`. Mixing into live `LIVE_API_HTTP` URUP raises `SeedModeContaminationError`.
- **L3-v2 Structural Power Suite (`72` cases = `36` structural traps + `36` clean controls):** Expands B1-25 across three independent pure-Decimal analytical physics domains:
  1. Combined compression-shear panel buckling (NASA/Bruhn).
  2. Palmgren-Miner cumulative fatigue (`SF = 4.0`) + Modified Goodman mean-stress (CS-25.571 / MMPDS).
  3. Composite CFRP ETW hot/wet max-strain + bearing-bypass interaction (CMH-17 / AMC 20-29).

## 4. Verification Commands

```bash
PYTHONPATH=src pytest -q tests/test_power_stability.py
PYTHONPATH=src pytest -q
python3 tools/check_repo_integrity.py
ruff check .
ruff format --check .
PYTHONPATH=src python3 -m evidence_benchmarks.cli audit-repo .
PYTHONPATH=src python3 -m evidence_benchmarks.cli power-stability
PYTHONPATH=src python3 -m evidence_benchmarks.cli verify-eig
```
