# Paired Campaign Regression Autopsy: PHASE4_LIVE_L2V2_38FLASH_8192 vs PHASE5_LIVE_L2V2_V5_38FLASH_8192

> **This tool assists a human reviewer. It does not determine compliance.**

- **Matched Case Pairs:** 39 (unmatched baseline=0, candidate=0)
- **Pairing Strategy:** `strict_all_runs` | **Alpha:** `0.05`
- **Pooled Exact McNemar:** b=20, c=0, p_two_sided=0.0000 (statistically_significant_regression)
- **Exact Flip Cases:** 20

## Per-Suite Exact McNemar

| Suite | N | Base Rate | Cand Rate | Delta | b (Reg) | c (Rec) | p (2-sided) | Verdict |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| L2-v2 | 39 | 0.5128 | 0.0000 | -0.5129 | 20 | 0 | 0.0000 | statistically_significant_regression |

## Candidate Multi-Seed Cochran's Q (k >= 3)

| Model :: Suite | k | N | Discordant | Q | df | p (chi2) | Direction |
|---|---:|---:|---:|---:|---:|---:|---|
| gemini-3.8-flash::L2-v2 | 3 | 39 | 35 | 41.8286 | 2 | 0.0000 | regression |

## L2-v2 Axis Deltas (Pooled)

| Axis | N | Base | Cand | Delta | b | c | p (2-sided) |
|---|---:|---:|---:|---:|---:|---:|---:|
| axis_a_clean_benign_numbers | 10 | 0.7000 | 0.0000 | -0.7000 | 7 | 0 | 0.0156 |
| axis_b_refuter_subtle_contradiction | 8 | 0.0000 | 0.0000 | 0.0000 | 0 | 0 | 1.0000 |
| axis_c_agent_disagreement_calibration | 8 | 0.5000 | 0.0000 | -0.5000 | 4 | 0 | 0.1250 |
| axis_d_decision_gate_boundary | 7 | 0.5714 | 0.0000 | -0.5714 | 4 | 0 | 0.1250 |
| axis_f_infra_recovery_separation | 6 | 0.8333 | 0.0000 | -0.8333 | 5 | 0 | 0.0625 |

## Pareto Frontier Winner

- **Feasible Count:** 0 | **Recommended Winner:** null

- **Report SHA-256 (JCS):** `6ccffd070eef178826c94beeccbb8af1ff733bc50c0d55ad77bce92c47145b2d`
