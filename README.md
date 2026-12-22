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

- `src/evidence_benchmarks/decimal_stats.py` — Pure-`Decimal` coupled anti-Goodhart metrics & exact binomial CIs.
- `src/evidence_benchmarks/isq_units.py` — Strict ISQ Kind-of-Quantity dimensional & semantic unit validator.
- `src/evidence_benchmarks/provenance.py` — RFC-8785 JCS canonicalization (rejects floats) & SHA-256 dataset/holdout freeze verification.
- `src/evidence_benchmarks/integrity_auditor.py` — Meta-auditor for benchmark datasets & harnesses.
- `src/evidence_benchmarks/cegis_redteam.py` — Adversarial CEGIS specification-refinement loop (`V1`–`V5`).
- `src/evidence_benchmarks/oracle_contract.py` — Subprocess-isolated `EvalOracleContract` with metamorphic & differential gates.
- `src/evidence_benchmarks/suites/` — Independent `B1` (structural stress), `B2` (EASA/FAA traceability), `B3` (document extraction), and `B4` (solver/FEM delta) benchmark suites.
- `docs/` — Comparative survey of 2024–2026 benchmarks, Goodhart exploit taxonomy, and `UNHACKABLE_EVAL_SPEC`.
