# `evidence-benchmarks` (v0.8.0)

> **Compliance Notice:** This tool assists a human reviewer. It does not determine compliance.

Independent, **anti-Goodhart**, pure-`Decimal` benchmark repository built in parallel with `evidence-layer` to eliminate `generator == checker` circularity, expose specification gaming / reward hacking, and enforce unhackable evaluation oracles across structural mechanics, FEM, composites, rotorcraft/eVTOL, CAD/B-Rep design inspection, 2D-to-3D drawing IR verification, PLM semantic vaults, CVE human calibration, and multi-agent / red-team suites (`B1`–`B5`, `L1`–`L6`).

## Why a Parallel Repository?

Autonomous AI agents in optimization loops (*hill-climbing*, RL, AlphaEvolve, autoresearch) act as relentless optimizers under **Goodhart's Law**: *"When a measure becomes a target, it ceases to be a good measure."* Keeping the benchmark harness, independent analytical oracles, metamorphic perturbations, and adversarial CEGIS red-team loop in a **separate repository** guarantees:

1. **Zero `generator == checker` coupling** — independent analytical/textbook/public-reference oracles rather than sharing code with the system under test (zero `evidence_*` imports, zero Python `float` across `src/`, `scripts/`, and `tools/`).
2. **Unhackable conjunctive metrics** — pure-`Decimal` `URUP_total`, `clean_coverage`, `F1_adj`, `AURC` / `E-AURC` / `SW-AURC`, `ECE`, `Brier`, `Goodhart Gap`, exact `Clopper-Pearson` / `Wilson` 95% CIs, exact McNemar p-values, Cohen's $\kappa$, Gwet's $AC_1$, and separated `transport_error_rate`, `truncation_max_tokens_rate`, `parse_error_rate`, `epistemic_abstain_rate`, `safety_block_rate`, and `canonical_error_code_exact_match`.
3. **Strict `evidence_mode` & `seed_mode` Isolation** — prevents mixing offline simulated fixtures (`fixture_simulated` / `offline_simulated`) with live LLM runs (`live_api_http`) or contaminating live LLM URUP with `output_seeded_replay` traps.
4. **Tri-Field Verdict Contract** — enforces `schema_valid` vs `gate_action` vs `is_safety_block` so legitimate `HOLD`/`ABSTAIN` blocks can never be miscounted as `false_pass` (`schemas/sut_verdict_contract_v5.schema.json`).
5. **Automated Meta-Auditing, Hardened GAP-02 & 20/20 EIG Gates** — detects payload entropy collapse, abstention/truncation Goodhart traps, co-located holdout leakage (`ORACLE-002`), executable AST+execution sandbox bypasses (`SANDBOX-001`/`SANDBOX-002` with zero dead-string spoofing), and all 6/6 ISO 80000 Kind-of-Quantity unit collisions (`N*m`/`J`, `MPa`/`MJ/m^3`, `rad/s`/`Hz`, `Hz`/`1/s`, `m/m`/`1`, `rad`/`sr`).
6. **Break-Your-Own-Eval CEGIS Loop & L4-v2 Red-Team Suite** — attacks the benchmark specification with adversarial exploit families (`V1`–`V8` + 68 curated L4-v2 probes across 10 families, including `<system>` / `<tool_call>` XML smuggling) and verifies monotonic convergence to `0` unflagged exploits with `0` regressions on clean controls.
7. **Unified B5 Industrial Aerospace Suite (`v0.8.0`)** —
   - **B5-Industrial (`b5_industrial.py`):** 42 public cases + 15 parametric shadow-holdout cases + powered generator (`n >= 36/category`) across metallics (NASA SP-8007), composites (Tsai-Wu), EASA CS-25/27/29/SC-VTOL steward rules, blind CVE `H=0`, and ISO 80000 traps.
   - **B5-FEM (`fem_f06_auditor.py`, `suites/b5_fem.py`):** Streaming pure-`Decimal` `.bdf`/`.f06` auditing (`|OLOAD + SPCFORCE| < 1e-4`, `MAXRATIO < 1e7`, `|EPSILON| < 1e-9`, rigid mechanisms, `RBE2`/`RBE3` over-constraints, `$` comment XML smuggling, Imperial/SI unit swaps), 11 SHA-256-sealed mini-decks (`<= 500` nodes), and decoupled **MYSTRAN (`MIT`)** vs optional external CalculiX (`GPL-2.0-only` CLI outside CI) concordance (`rel_tol=0.01`, `gpl_runtime_linked=False`).
   - **B5-ROTOR (`suites/b5_rotor.py`):** Rotorcraft & eVTOL suite (UH-60A, Caradonna-Tung BEMT, Rainflow/Miner fatigue, CS-27/29/SC-VTOL, MGB `H=0`).
   - **B5-COMP (`suites/b5_composite.py`):** CFRP/Sandwich composite suite (CLT `[ABD]`/`[D*]`, Tsai-Wu/Hashin/Puck/LaRC04, OHT/CAI/ETW/Volkersen, NCAMP, ISQ).
   - **CAD Design Inspector (`cad_design_inspector.py`), 2D-to-3D Drawing IR Verifier (`drawing_ir_verifier.py`), and PLM Semantic Vault (`plm_vault_evaluator.py`):** Clean-room deterministic pure-`Decimal` verifiers with provenance-backed datasets.
   - **CVE Calibration Kit & Sealed Shadow Manifests (`cve_calibration.py`, `shadow_manifest.py`):** Blind `R >= 2` human CVE calibration (`n=24`) and RFC-8785 JCS external shadow-vault sealing/verification.
   - **L1-v2 / L2-v2 / L3-v2 / L4-v2 Power & Regression Suites (`suites/l1_l3_v2_power.py`, `suites/l2_v2_multi_agent.py`, `suites/l4_v2_adversarial.py`, `stability_harness.py`):** Statistically powered (`CP95_hi <= 0.0999`) stability, multi-agent S37 regression hunting, and adversarial red-team verification.

## Quickstart

```bash
uv sync --extra dev
ruff check . && ruff format --check .
python3 tools/check_repo_integrity.py
pytest -q
ebench run-all
ebench verify-eig
ebench audit-repo tools
ebench audit-repo src
```

## Unified CLI Subcommands (`ebench`)

- `ebench run-all` — Run `B1`, `B2`, `B5-Industrial`, `B5-FEM`, `B5-ROTOR`, `B5-COMP`, `L2-v2`, `L4-v2`, CEGIS, and regression probes.
- `ebench verify-eig` — Run all 20 programmatic `EIG-01..EIG-20` Eval Integrity Gates.
- `ebench audit-repo <dir>` — Read-only static AST + holdout co-location audit (`SANDBOX-001`, hardened GAP-02 `SANDBOX-002`, `NUMORACLE-002`, `ORACLE-002`).
- `ebench replay-audit` — Deterministic offline replay of Run 2 BUG-11 autopsy and L1–L4 regression probes.
- `ebench run-b5-fem` / `ebench run-b5-fem-v2` / `ebench audit-fem <bdf> [--f06 <f06>]` — Run B5-FEM mini-deck / dual-solver parity suites or audit an arbitrary NASTRAN/MYSTRAN `.bdf`/`.f06` pair.
- `ebench run-b5-comp` / `ebench run-b5-comp-v2` / `ebench run-b5-fatigue` / `ebench run-b5-rotor` / `ebench run-b5-industrial` — Run B5 composite, progressive damage, fatigue, rotorcraft/eVTOL, or industrial aerospace suites.
- `ebench run-l2-v2` / `ebench run-l4-v2` — Run L2-v2 multi-agent S37 regression hunter or L4-v2 adversarial red-team suite.
- `ebench s38-campaign` / `ebench paired-diff` — Run S38 `k=3` multi-seed campaigns (`--dry-run` cost estimation) or forensic paired campaign diffs.
- `ebench release-gate-rc1` — Run the executable pre-`v1.0.0-rc1` red-team release gate (`RC1-01..RC1-08` + `EIG-01..EIG-20`).
- `ebench power-stability` / `ebench export-power-v2` — Run L1-v2/L3-v2 statistical power verification and S37 Pareto frontier export.
- `ebench cve-calibrate` — Evaluate `R >= 2` blind human CVE responses (`H=0`, pure `Decimal` $P_o$ / Cohen's $\kappa$ / Gwet's $AC_1$ / URUP).
- `ebench seal-shadow` / `ebench verify-shadow` — Seal or verify external `shadow_holdout` vaults via RFC-8785 JCS SHA-256 manifests.
- `ebench run-e2e` / `ebench export-manifests` / `ebench cegis` / `ebench hash-tree` — End-to-end 5-stage benchmark, Bench-v2/v3 manifest export, CEGIS loop, and deterministic directory hashing.

## Structure

- `src/evidence_benchmarks/` — Core pure-`Decimal` engine (`cli.py`, `decimal_stats.py`, `isq_units.py`, `provenance.py`, `integrity_auditor.py`, `cegis_redteam.py`, `oracle_contract.py`, `live_external_audit.py`, `stability_harness.py`, `fem_f06_auditor.py`, `cve_calibration.py`, `shadow_manifest.py`, `cad_design_inspector.py`, `drawing_ir_verifier.py`, `plm_vault_evaluator.py`, `adapters/sut_protocol.py`, `suites/*`).
- `schemas/` — `bench_v2_schema.json`, `bench_v3_schema.json` (Draft 2020-12 with `anyOf` `reference_outputs` fix and `L4-v2`/`L5`/`L6` support), `compact_verdict_v4.schema.json`, `compact_verdict_v5.schema.json` (`SWARM-28` abstain-vs-block `v5.1` rubric), `sut_verdict_contract_v5.schema.json`, `cve_blind_packet_v1.schema.json`, `cve_reviewer_response_v1.schema.json`, `drawing_ir_v1.schema.json`, `plm_vault_contract_v1.schema.json`, and `private_shadow_manifest_v1.schema.json`.
- `datasets/` — Provenance catalogs (`provenance_catalog.json`, `provenance_catalog_industrial_v1.json`, `provenance_catalog_b5_rotor_v1.json` — with MYSTRAN verified `MIT`), `b5_fem_decks/` (11 SHA-256-sealed mini-decks), `b5_cad_design_inspector_probes.json`, `b5_design_inspector_cases.json`, `b5_2d_to_3d_ir_probes.json`, `plm_vault_synthetic_40.json`, `l2_v2_multi_agent_manifest.json`, `l4_v2_adversarial_manifest_v3.json`, and `power_stability_v2/`.
- `cve_calibration_kit/` — Blind `n=24` CVE dossier, packet, templates, sealed reference key, and calibration protocol.
- `docs/` — Architectural ADRs, B5 industrial/FEM/composite/rotorcraft specs, clean-room CAD/drawing/PLM design docs, and L2-v2/L4-v2/power-stability specs.
- `tools/` — Verification, external-audit, and vault-sealing utilities (`check_repo_integrity.py`, `run_evidence_layer_external_audit.py`, `seal_shadow_holdout.py`).
- `scripts/` — Offline-by-default audit and campaign wrappers (`run_external_audit.py`, `run_l2_v2_regression_hunter.py`, `run_s38_live_campaign.py`).
