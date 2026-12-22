# `evidence-benchmarks`

> **Disclaimer:** This benchmark suite assists evaluation of human-reviewed aerospace engineering tools. It does **not** certify, comply with regulations, or replace a qualified human engineer / CVE.

Independent, **anti-Goodhart**, pure-`Decimal` benchmark repository built in parallel with `evidence-layer` (`Agente-Stress`) to eliminate `generator == checker` circularity, expose specification gaming / reward hacking, and enforce unhackable evaluation oracles.

## Why a Parallel Repository?

Autonomous AI agents in optimization loops (*hill-climbing*, RL, AlphaEvolve, autoresearch) act as relentless optimizers under **Goodhart's Law**: *"When a measure becomes a target, it ceases to be a good measure."* Keeping the benchmark harness, independent analytical oracles, metamorphic perturbations, and adversarial CEGIS red-team loop in a **separate repository** guarantees:

1. **Zero `generator == checker` coupling** — independent analytical/textbook/public-reference oracles rather than sharing code with the system under test.
2. **Unhackable conjunctive metrics** — pure-`Decimal` `URUP_total`, `clean_coverage`, `F1_adj`, `AURC` / `E-AURC` / `SW-AURC`, `ECE`, `Brier`, `Goodhart Gap`, and exact `Clopper-Pearson` / `Wilson` 95% confidence intervals (impossible to game via abstention collapse or rubber-stamping).
3. **Automated Meta-Auditing** — detects payload entropy collapse (pseudo-replication), abstention-denominator exploits, oracle hints in payloads, trivial `ms >= 0` assertions, and ISQ Kind-of-Quantity unit collisions (`N*m` vs `J`, `rad/s` vs `Hz`, `MPa` vs `MJ/m^3`).
4. **Break-Your-Own-Eval CEGIS Loop** — attacks the benchmark specification with 5 adversarial exploit families (`V1`–`V5`) and verifies monotonic convergence to `0` unflagged exploits with `0` regressions on clean controls.
5. **Subprocess-Isolated Evolutionary Oracles** — prevents in-process `exec()` sandbox escapes, monkey-patched timers, and `fn.__dict__` caching during AlphaEvolve / autoresearch loops.

## Quickstart

```powershell
uv sync --extra dev
uv run pytest
uv run ruff check .
uv run ebench run-all
```

## Structure

- `src/evidence_benchmarks/decimal_stats.py` — Pure-`Decimal` coupled anti-Goodhart metrics, exact binomial CIs, `SeedMode`/`EvidenceMode`/`FailureCause` isolation (`BUG-02`/`BUG-12`), `compare_paired_arms()` (`CrossModeComparisonError`), `cohens_kappa()`, and `gwets_ac1()`.
- `src/evidence_benchmarks/adapters/sut_protocol.py` — Black-box SUT protocol and `TriFieldVerdict` (`BUG-11`: separates schema validity from safety blocks).
- `src/evidence_benchmarks/live_external_audit.py` — Budget-capped (`BudgetLedger`) live external auditor with `MODEL_CATALOG`, `preflight_check_model()`, `build_generation_request()`, `thoughts_tokens` tracking, bounded retry (`max_retries=1`), and offline `replay_historical_audit_summary()`.
- `src/evidence_benchmarks/isq_units.py` — Strict ISQ Kind-of-Quantity dimensional & semantic unit validator (all 6 ISO 80000 collisions).
- `src/evidence_benchmarks/provenance.py` — RFC-8785 JCS canonicalization (rejects floats) & SHA-256 dataset/holdout freeze verification.
- `src/evidence_benchmarks/integrity_auditor.py` — Meta-auditor for benchmark datasets & harnesses (`GAP-02` AST static analyzer fix, `ORACLE-002`, `NUMORACLE-002`).
- `src/evidence_benchmarks/cegis_redteam.py` — Adversarial CEGIS specification-refinement loop (`V1`–`V8`).
- `src/evidence_benchmarks/oracle_contract.py` — Subprocess-isolated `EvalOracleContract` with metamorphic & differential gates + `run_eig_20_checklist()`.
- `src/evidence_benchmarks/suites/` — `B1`–`B4`, `e2e_full_flow.py`, and `regression_probes.py` (Run 1 & Run 2 live failure probes).
- `schemas/` — `bench_v2_schema.json`, `bench_v3_schema.json`, `compact_verdict_v4.schema.json`, and `sut_verdict_contract_v5.schema.json`.
- `docs/` — Comparative survey, Goodhart exploit taxonomy, `UNHACKABLE_EVAL_SPEC`, and `B5_INDUSTRIAL_AEROSPACE_SPEC_v0_6_0.md`.

## Status (`v0.5.0`)

- Offline CI suite (`ruff`, `check_repo_integrity.py`, `pytest`, `ebench verify-eig`, `ebench audit-repo tools`, `ebench replay-audit`).
- `This tool assists a human reviewer. It does not determine compliance.`
