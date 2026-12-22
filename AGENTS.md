# AGENTS.md — `evidence-benchmarks`

## Mission

Independent, unhackable, anti-Goodhart benchmark repository built **in parallel to and strictly decoupled from** `evidence-layer` (`Agente-Stress`).
Its purpose is to eliminate `generator == checker` circularity, expose reward hacking and specification gaming before any agent hill-climbs on an evaluation, and provide pure-`Decimal`, provenance-sealed aerospace engineering benchmarks (`B1`–`B4`), adversarial CEGIS red-teaming, and evolutionary oracle gates.

> **Disclaimer:** This benchmark suite assists evaluation of human-reviewed engineering tools. It does **not** certify, determine regulatory compliance, or replace a qualified human engineer / CVE / DER.

## Hard Constraints

1. **Zero `float` for physical quantities or benchmark metrics:** Every quantity, tolerance, score, URUP, AURC, Goodhart Gap, and confidence interval uses `decimal.Decimal` in Python and decimal strings in JSON.
2. **Strict decoupling from `evidence-layer`:** Never import `evidence_layer`, `evidence_calc`, `evidence_eval`, or private domain modules. Independent analytical oracles and reference data only.
3. **Zero employer or third-party confidential data:** Only public datasets (NASA NTRS, NIST SP 811, UnitSafe, QuRE, MobSTr, Dronology, EASA public Easy Access Rules), synthetic-independent cases, or owned derivations. Every dataset entry carries a provenance record and SHA-256 digest.
4. **Anti-Goodhart by construction:**
   - Never exclude `ABSTAIN` or omitted cases from URUP or coverage denominators.
   - Never accept trivial `ms >= 0` checks without an independent numerical reference and tolerance.
   - Always pair public dev metrics with metamorphic / OOD perturbations and measure Goodhart Gap.
   - Isolate untrusted evolved code in a fresh subprocess with restricted environment (never `exec()` in the evaluator process).
5. **No network calls in CI:** All core unit, property, CEGIS, and suite tests run 100% offline.

## Verification Commands

```powershell
uv sync --extra dev
uv run ruff check .
uv run ruff format --check .
uv run pytest
uv run ebench run-all
```
