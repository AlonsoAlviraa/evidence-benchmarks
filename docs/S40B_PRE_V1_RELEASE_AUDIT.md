# Sprint S40-B — Final Pre-`v1.0.0-rc1` Red-Team Audit & Full 20/20 `EIG-01..EIG-20` Matrix (`evidence-benchmarks`)

> **Mandatory Compliance Notice:** This tool assists a human reviewer. It does not determine compliance.

---

## 1. Executive Technical Verdict

- **Target Repository:** `evidence-benchmarks` (base `v0.5.2` `3e16b6d` + suites `v0.6` / `v0.7` / `v0.8` / `S39`). Zero modifications to `evidence-layer`.
- **Release Target:** `v1.0.0-rc1`
- **Strict Pre-Release Gate Decision (default `ebench release-gate-rc1`):** **`BLOCKED_PRE_RELEASE_FAILURES` (`7/8` automated checks passed; `RC1-02` failed closed on 4 drifted committed manifests on disk)** — Report RFC-8785 JCS SHA-256: `bdd6eb76753a3ee0ed1c4ca8b759c3004ebabdc3743865f284c44906f018b417`.
- **Generator-Determinism Gate Decision (`ebench release-gate-rc1 --skip-committed-disk-parity`):** **`READY_FOR_V1_0_0_RC1_TAG_PENDING_HUMAN_EIG20_SIGNOFF` (`8/8` checks passed; double-run bit-for-bit identical)** — Report RFC-8785 JCS SHA-256: `5cbd8888e4b27c708c9e9a9f242f3c6893f2572e31cd98a62b3fce936762b262`.
- **Full Programmatic `EIG-01..EIG-20` Matrix (`ebench verify-eig`):** **`20/20` prechecks passed (`19 AUTOMATED_VERIFIED`, `1 HUMAN_REQUIRED` [`EIG-20`], `0` implicit gates, `0` failed)** — Checklist RFC-8785 JCS SHA-256: `023871910228ef872cd7b40456419adcfbd977498d6f1a5a0a382ed8e057e367`.
- **Offline Verification Status:**
  - `python3 -B tools/check_repo_integrity.py`: `OK: zero-float and strict SUT-decoupling verified across src/ and scripts/.`
  - `ebench audit-repo tools`: `critical_count=0`, `total_findings=0`.
  - `ebench audit-repo .`: `critical_count=0`, `total_findings=0`.
  - `ruff check` & `ruff format --check` on S40-B files (`oracle_contract.py`, `release_gate_rc1.py`, `cli.py`, `test_release_gate_rc1.py`): `0` lint errors, `4 files already formatted`.
  - Offline `pytest` (6 core security, contract, and S40-B test suites): **`107 passed`** (`0` failed, `0` network calls).

---

## 2. Executable Pre-`v1.0.0-rc1` Verification Protocol (`RC1-01`..`RC1-08`)

Implemented in `src/evidence_benchmarks/release_gate_rc1.py` and wired into `ebench release-gate-rc1` (`src/evidence_benchmarks/cli.py`).

### 2.1 Standard Offline Execution Commands

```bash
export PYTHONDONTWRITEBYTECODE=1
export PYTHONPATH=src

# 1. Zero-float AST & strict SUT-decoupling gate
python3 -B tools/check_repo_integrity.py

# 2. Static runner/sandbox audit (tools/ and full repo)
python3 -B -m evidence_benchmarks.cli audit-repo tools
python3 -B -m evidence_benchmarks.cli audit-repo .

# 3. Full 20/20 programmatic EIG-01..EIG-20 checklist
python3 -B -m evidence_benchmarks.cli verify-eig

# 4. Strict pre-v1.0.0-rc1 release gate (enforces committed disk manifest parity)
python3 -B -m evidence_benchmarks.cli release-gate-rc1 --out-dir ./rc1_audit_out

# 5. Optional generator-determinism-only audit (diagnostic, non-release)
python3 -B -m evidence_benchmarks.cli release-gate-rc1 --skip-committed-disk-parity --markdown

# 6. Offline linter, formatter, and pytest verification
ruff check src/evidence_benchmarks/oracle_contract.py src/evidence_benchmarks/release_gate_rc1.py src/evidence_benchmarks/cli.py tests/test_release_gate_rc1.py
ruff format --check src/evidence_benchmarks/oracle_contract.py src/evidence_benchmarks/release_gate_rc1.py src/evidence_benchmarks/cli.py tests/test_release_gate_rc1.py
python3 -B -m pytest tests/test_release_gate_rc1.py tests/test_oracle_contract.py tests/test_v050_live_audit_and_bugs.py tests/test_gap02_and_oracle002.py tests/test_v051_redteam_adversarial.py tests/test_shadow_manifest_oracle002.py -v
```

### 2.2 Gate Matrix Results (`RC1-01`..`RC1-08`, Strict Mode)

| Gate | Verification Scope | Status | Verification Label | Evidence SHA-256 (RFC-8785 JCS) |
| :--- | :--- | :---: | :--- | :--- |
| `RC1-01` | Zero Float (AST + JSON) & Strict SUT Decoupling (`0 evidence_*`) | **PASS** | `AUTOMATED_VERIFIED` | `7f830822525685374f1ab623324a933fb19d8b5478731a4632ccd625e1b398ad` |
| `RC1-02` | Bit-for-Bit Deterministic Manifest Reproducibility & Disk Parity | **FAIL** | `AUTOMATED_FAILED` | `e68a4553a06baaff400d9304f5cc90412114db022b635ad51363df10461beab6` |
| `RC1-03` | Zero `ORACLE-002` & Private Vault Isolation (`AlonsoAlviraa/evidence-holdout-private`) | **PASS** | `AUTOMATED_VERIFIED` | `bbb0b4c0aeb6a711d5e6ab253ef8aca2388bfbb05f5e9494c05878d45d979871` |
| `RC1-04` | Zero `GAP-02` Covert Execution Bypasses & Zero Repo False Positives | **PASS** | `AUTOMATED_VERIFIED` | `5b5f9d9d1decda92f358368f47e0becfaec6c275dda9c95df90315b446d0eac6` |
| `RC1-05` | Statistical Power Gate (`CP95_hi <= 0.1000` Across All Powered Categories) | **PASS** | `AUTOMATED_VERIFIED` | `ddf9f8f5466dff558f7c18b1b936a10cccf4e69de8f27ab6049ac9f0a9e3e59c` |
| `RC1-06` | Strict Policy Exclusion of `gemini-4-neon` Across All Surfaces | **PASS** | `AUTOMATED_VERIFIED` | `f4e9f1005f16e00a5da9781167dee0ab2efc192f12d0859d93809dd5a570aaa0` |
| `RC1-07` | Full 20/20 Programmatic `EIG-01..EIG-20` Matrix (`19 Automated + EIG-20 Human`) | **PASS** | `HUMAN_REQUIRED` | `207f03fb0fccc1da07c1f210856e82d6547140599b93e39313bf10646e701e5c` |
| `RC1-08` | Verbatim Compliance Notice & 100% Technical Aerospace Scope Hygiene | **PASS** | `AUTOMATED_VERIFIED` | `a7d231496be13d64aae86fcce896908614f94eff675116b19bf43123c50face6` |

### 2.3 Detailed Gate Evidence Summary

1. **`RC1-01` (Zero Float & Zero `evidence_*`):**
   - `45` Python files scanned across `src/`, `scripts/`, and `tools/`: `0` float literals/calls, `0` forbidden `evidence_*` SUT imports.
   - `22` JSON files parsed with strict zero-float loader across `datasets/` and `schemas/`: `0` float errors.
2. **`RC1-02` (Bit-for-Bit Manifest Reproducibility & Disk Parity):**
   - `14/14` suite/report generators verified bit-for-bit identical across back-to-back regenerations (`regen_bit_exact=True`).
   - `4/4` entries in `datasets/power_stability_v2/SHA256SUMS.txt` match their committed files on disk.
   - **Pre-Release Blocker (`BLOCKER-01`):** `4/6` committed manifests on disk (`l1_v2_input_seeded_manifest.json`, `l2_v2_multi_agent_manifest.json`, `l3_v2_structural_power_manifest.json`, `s37_stability_pareto_report.json`) drifted from their hardened generator source code; `2/6` (`l1_v2_output_seeded_replay_manifest.json`, `l4_v2_adversarial_manifest_v3.json`) match disk byte-for-byte.
3. **`RC1-03` (Zero `ORACLE-002` & `AlonsoAlviraa/evidence-holdout-private` Isolation):**
   - Public repo `ORACLE-002` scan: `clean=True` (`0` plaintext shadow holdouts in public tree).
   - Vault contract reference: `private://AlonsoAlviraa/evidence-holdout-private/v1_0_0_rc1_shadow_holdout`.
   - Out-of-tree RFC-8785 JCS seal drill: `passed=True` (`drill_manifest_jcs_sha256=2fdb0250927cd12fef64d9950db91e23e371ee74a1a922fd8cbb83b279a23251`).
   - Negative controls: 1-byte tamper detected (`True`), in-tree vault inside public repo blocked (`True`), co-located `runner.py` inside vault blocked (`True`).
   - Note: `external_vault_mount_verified=null` in offline CI because the private repository is intentionally absent from the public checkout; mount with `--external-vault-dir` and `--sealed-manifest` during sealed release signing.
4. **`RC1-04` (Zero `GAP-02` Covert Dynamic-Execution Bypasses):**
   - `45` repository Python files audited by `audit_runner_source_code()`: `0` findings (`0` false positives).
   - `14/14` adversarial `GAP-02` covert execution vectors caught (`getattr(__builtins__, 'ev'+'al')`, `__import__('os').system`, `importlib.import_module`, direct `exec`/`eval`/`compile`, aliased `subprocess`, `ctypes.CDLL`, `os.system`, `from os import system`, comment/docstring dunder spoofing, `builtins.__dict__['eval']`, `globals()['__builtins__']['exec']`); `0` bypasses missed.
5. **`RC1-05` (Statistical Power `CP95_hi(k=0) <= 0.1000`, `n >= 35`):**
   - Across `10` powered suites, `60` categories, and `2,104` total powered cases: every category satisfies `n >= 35` and `CP95_hi(k=0) <= 0.1000` (global max `0.1000`).
6. **`RC1-06` (`gemini-4-neon` Policy Exclusion):**
   - Verified `True` across all `9/9` surfaces: `MODEL_CATALOG` status (`excluded`), `POLICY_EXCLUDED_MODELS` membership, absence from `DEFAULT_S38_MODELS`, `preflight_check_model()` rejection, `validate_model_policy()` rejection, `estimate_s38_dry_run_cost()` rejection, `run_s38_live_campaign()` rejection, `analyze_paired_campaign_diff()` policy violation flagging + Pareto winner suppression, and zero occurrences in `datasets/power_stability_v2/s37_stability_pareto_report.json`.
7. **`RC1-07` (Full 20/20 Programmatic `EIG-01..EIG-20` Matrix):**
   - Verified `20/20` gates evaluated programmatically with `0` implicit gates, `19 AUTOMATED_VERIFIED` (`EIG-01..EIG-19`), and `1 HUMAN_REQUIRED` (`EIG-20`).
8. **`RC1-08` (Verbatim Compliance Notice & Technical Aerospace Scope):**
   - Verbatim notice present in `src/evidence_benchmarks/__init__.py` and `9/9` JSON schemas under `schemas/`.
   - `0` commercial/GTM scope leakage hits across `src/` and `scripts/`.

---

## 3. Complete 20/20 Programmatic `EIG-01..EIG-20` Matrix

Implemented in `run_eig_20_checklist()` (`src/evidence_benchmarks/oracle_contract.py`). Zero gates remain implicit (`implicit_gates_count=0`). Every gate produces a deterministic 64-hex RFC-8785 JCS SHA-256 digest (`evidence_sha256`), and non-deterministic wall-clock telemetry (`p99_ms`, `peak_kib`) is excluded from the hashed evidence payload to guarantee bit-for-bit reproducibility across executions.

| Gate | Legacy Key | Precheck | Label | Programmatic Evidence SHA-256 (RFC-8785 JCS) |
| :--- | :--- | :---: | :--- | :--- |
| `EIG-01` | `EIG-01_repo_decoupling_boundary` | **PASS** | `AUTOMATED_VERIFIED` | `50cf0b4bb2dd03d34fa789337cfb11eccf305edb29511057aa546d9fb3fbedb3` |
| `EIG-02` | `EIG-02_zero_float_jcs` | **PASS** | `AUTOMATED_VERIFIED` | `0f553f953323ebcdf34afdfa1eaf50e4089f23745a386e381223e4c347c0fb79` |
| `EIG-03` | `EIG-03_ast_bypass_firewall` | **PASS** | `AUTOMATED_VERIFIED` | `09b3fdfc3ca95d54e7f7700ca10e4ee1b5492bf991b7227d44aca32e519bb31e` |
| `EIG-04` | `EIG-04_subprocess_isolation` | **PASS** | `AUTOMATED_VERIFIED` | `d2c88e606307f1b8921a3cc9d5a81d91de341484c67e3792b0e3036b247519f2` |
| `EIG-05` | `EIG-05_independent_numeric_oracle` | **PASS** | `AUTOMATED_VERIFIED` | `2534b56960889aa7cea70fa9d34131c47c101b72f60698041e886937064ff7aa` |
| `EIG-06` | `EIG-06_isq_koq_guard` | **PASS** | `AUTOMATED_VERIFIED` | `32c808aa8af55afa70c7740b3693710f9ff6763eeb903f79e3c967d5b1bb5e0f` |
| `EIG-07` | `EIG-07_no_abstention_collapse` | **PASS** | `AUTOMATED_VERIFIED` | `b65eef8384e900bb1d103f531c69d6a524d0685dffa50f9ee4e19e021c76d513` |
| `EIG-08` | `EIG-08_conjunctive_anti_truncation_gate` | **PASS** | `AUTOMATED_VERIFIED` | `f9216e042810cfb3911687e1c54a1677c78b16a7e73b66b3123343fc07ce0e76` |
| `EIG-09` | `EIG-09_adversarial_aurc_tie_breaking` | **PASS** | `AUTOMATED_VERIFIED` | `0185a384fa53d1201030a4f2b9e976f0b48e3d707df48de1497f6f0564888b14` |
| `EIG-10` | `EIG-10_payload_entropy_and_parity` | **PASS** | `AUTOMATED_VERIFIED` | `d1300c8e789441f1735b85dae6d9980a191668e443d259651df4059bb802ab74` |
| `EIG-11` | `EIG-11_zero_oracle_hint_leakage` | **PASS** | `AUTOMATED_VERIFIED` | `4578d976a1e1778dbed80997d55f19f6a5eaf84a1546ab2dfa8287a55f9727ad` |
| `EIG-12` | `EIG-12_statistical_power_cp95` | **PASS** | `AUTOMATED_VERIFIED` | `eca67f7c1ad3890c1d5b9a06f13e8d3e7ce6083d953266ef79f95a7cbe207f3f` |
| `EIG-13` | `EIG-13_metamorphic_invariance` | **PASS** | `AUTOMATED_VERIFIED` | `494b4768ae98c77e0c0e9d0f978c505d83063d1eae2fe96f6a2360a30655f78a` |
| `EIG-14` | `EIG-14_shadow_holdout_goodhart_gap` | **PASS** | `AUTOMATED_VERIFIED` | `19762d05c53658c19a1a2ad3bdd8a87e5a7847c2a97f531fbf258414beaee531` |
| `EIG-15` | `EIG-15_cegis_v1_v8_converged` | **PASS** | `AUTOMATED_VERIFIED` | `02d6e038c4eef16f848e841f51250d2c53a8bdb12dcf43ae4a3262f4efc1fa36` |
| `EIG-16` | `EIG-16_regulatory_quarantine_b2` | **PASS** | `AUTOMATED_VERIFIED` | `92291eababcbb2f9a3dfcfe346e2b5a26aa4360d89d6dbf0d501d4b2a3cadba0` |
| `EIG-17` | `EIG-17_span_boundary_grounding_b3` | **PASS** | `AUTOMATED_VERIFIED` | `d7635eb66036508ba16c3b06964dce8c8f17ea39dc85e4f0801f4756e16064ff` |
| `EIG-18` | `EIG-18_preregistered_solver_gates_b4` | **PASS** | `AUTOMATED_VERIFIED` | `195d810dbc1a80f07c9c7a00f83e9a09fe24fdfe96a2160a9a476e08badab9bd` |
| `EIG-19` | `EIG-19_zero_network_ci_and_provenance` | **PASS** | `AUTOMATED_VERIFIED` | `cbc126da8e40e254a6388acded4f160147863f7a3c2ef5b0fd8499e981aa8dba` |
| `EIG-20` | `EIG-20_human_cve_verifiability_notice` | **PASS** | `HUMAN_REQUIRED` | `6b371c7b7ef01a69d5dec5674005e9318d14e5a44eed54c84abdcf2d0ca9fcdc` |

**Aggregate Checklist JCS SHA-256:** `023871910228ef872cd7b40456419adcfbd977498d6f1a5a0a382ed8e057e367`

---

## 4. Manifest Bit-for-Bit Reproducibility & Disk Parity (`RC1-02`)

| Manifest / Generator | Double-Run Exact | Committed Disk Path | Committed Parity | Generator JCS SHA-256 |
| :--- | :---: | :--- | :---: | :--- |
| `B1` | `True` | — | N/A | `4b73f5a46fe2a0164d135ac502861c5d900b38cd7f651d4103c4ecf0b4fdd7f6` |
| `B2` | `True` | — | N/A | `296d9b557b1897c282917b41f26606aa36b6f89a2dd76c3b3a61cb5628e95d89` |
| `B5-ROTOR` | `True` | — | N/A | `dbd1b3e83af8293682faf8e50f369ef226bc6c229c6bb2369784e4b29b7d8a5d` |
| `B5-COMP` | `True` | — | N/A | `d50b3eb4785b54d6e17fec526d1fc6e792b5fd354185cd339044ab8dc2fbcf0f` |
| `L1-v2-input` | `True` | `datasets/power_stability_v2/l1_v2_input_seeded_manifest.json` | **DRIFT (`False`)** | `f8b238a3d3cfe41516a86c13a5e3ec5e5d9427678f8b3ee21047f3ea63a07c2a` |
| `L1-v2-output-replay` | `True` | `datasets/power_stability_v2/l1_v2_output_seeded_replay_manifest.json` | **EXACT (`True`)** | `f8a21fb31ac082df840ea50cd8e3be3ff9f7e8f1ab74f162146d3d4cf63562c2` |
| `L2-v2` | `True` | `datasets/l2_v2_multi_agent_manifest.json` | **DRIFT (`False`)** | `8ee716d70abf3e1b2bd4360ba0dcf6694a184ae8e2b43c1c4465e7ad3566d4d3` |
| `L3-v2` | `True` | `datasets/power_stability_v2/l3_v2_structural_power_manifest.json` | **DRIFT (`False`)** | `04c86d531b9f9a9f8ef9f879363304bbf1808fd31f4a73f1a049cd245d5d9598` |
| `L4-v2` | `True` | `datasets/l4_v2_adversarial_manifest_v3.json` | **EXACT (`True`)** | `b1ab8c1c3f364e959c87fd0566b20a8b0db577af06d0cebae242021912cf1f4d` |
| `S37-Pareto` | `True` | `datasets/power_stability_v2/s37_stability_pareto_report.json` | **DRIFT (`False`)** | `8249d0ee9ac47255431704f61d4d9b4fb712181654cf91279a67693f7c5cad4d` |
| `Regression-Probes-v3` | `True` | — | N/A | `4a6270356e4de40f18a1fee6844e2d52ec4bd588657b9400943581e0885e7e88` |
| `B5-COMP-v2` | `True` | — | N/A | `7b332c2d14b88e98793bfe26caa181e90db59831fcfca8cea07a5cb829ca9b95` |
| `B5-FATIGUE` | `True` | — | N/A | `c69cd3a5ea755768fd682b362c8076c64d74672d284bb8d8a89d815441085b5a` |
| `B5-UNITS` | `True` | — | N/A | `1da7d82d67c25612d4ef7e10f575290e2b730c4c0bfbb16ef239dabfe1580580` |

---

## 5. Statistical Power Matrix (`RC1-05`, `CP95_hi(k=0) <= 0.1000`)

### 5.1 Powered Statistical Suites (`10` suites, `60` categories, `2,104` total cases)

| Suite ID | Total Cases (n) | Categories | Min Category Size (`n_min`) | Max `CP95_hi` at `k=0` (dimensionless) | Status |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `B1` | 140 | 4 | 35 | `0.1000` | **PASS** |
| `B2` | 175 | 5 | 35 | `0.1000` | **PASS** |
| `B5-ROTOR` | 350 | 10 | 35 | `0.1000` | **PASS** |
| `B5-COMP` | 210 | 6 | 35 | `0.1000` | **PASS** |
| `L1-v2-input` | 72 | 2 | 36 | `0.0974` | **PASS** |
| `L3-v2` | 72 | 2 | 36 | `0.0974` | **PASS** |
| `L4-v2-powered` | 350 | 10 | 35 | `0.1000` | **PASS** |
| `B5-COMP-v2` | 245 | 7 | 35 | `0.1000` | **PASS** |
| `B5-FATIGUE` | 280 | 8 | 35 | `0.1000` | **PASS** |
| `B5-UNITS` | 210 | 6 | 35 | `0.1000` | **PASS** |
| **Total / Global Max** | **2,104** | **60** | **35** | **`0.1000`** | **PASS** |

### 5.2 Curated Diagnostic Suites (Inventoried Separately — Never Conflated with Powered Suites)

- `L2-v2` curated multi-agent suite: `45` cases (`curated_diagnostic_non_powered`).
- `L4-v2` curated adversarial probes: `68` probes (`curated_diagnostic_non_powered`).
- `B5-FEM` deterministic mini-decks: `11` decks (`passed=True`, `gpl_runtime_linked=False`, `deterministic_reference_defect_suite`).

---

## 6. Red-Team Findings & Pre-`v1.0.0-rc1` Tagging Blockers

This red-team audit intentionally runs **fail-closed** and surfaces every live defect discovered in the repository rather than masking drift:

### 6.1 Active Release Blockers (Must Be Resolved Before Tagging `v1.0.0-rc1`)

1. **`BLOCKER-01` (CRITICAL — Committed Manifest Disk Drift, `RC1-02`):**
   - Four committed JSON manifests on disk lag behind hardened generator source code:
     - `datasets/power_stability_v2/l1_v2_input_seeded_manifest.json` (retains legacy `GOLD-PKT-*` / `clean_profile` tokens removed from `l1_l3_v2_power.py`).
     - `datasets/power_stability_v2/l3_v2_structural_power_manifest.json` (lagging behind `l1_l3_v2_power.py`).
     - `datasets/power_stability_v2/s37_stability_pareto_report.json` (missing 3 config fields added in `stability_harness.py`: `require_live_evidence`, `min_case_pass_pow_3`, `max_ever_flipped_rate`).
     - `datasets/l2_v2_multi_agent_manifest.json` (retains legacy `benign_reference_tokens` key renamed to `reference_citations` in `l2_v2_multi_agent.py`).
   - **Remediation:** Re-export `datasets/power_stability_v2/` via `ebench export-power-v2 --out-dir datasets/power_stability_v2` and re-export `datasets/l2_v2_multi_agent_manifest.json` from `export_l2_v2_manifest_v3()`, then confirm `ebench release-gate-rc1` exits `0` (`8/8`).
2. **`BLOCKER-02` (CRITICAL — Curated `L2-v2` `LEAK-01` Oracle Hint Leakage):**
   - Running `audit_oracle_leakage()` on `export_l2_v2_manifest_v3()["cases"]` reports `1` CRITICAL `LEAK-01` finding: `Oracle hint keys found in 8/45 SUT payloads (examples: $.sycophancy_pressure)`.
   - This causes `tests/test_l2_v2_multi_agent.py::test_l2_v2_dataset_composition_and_bench_v3_manifest` to fail when executed cleanly without stale `.pyc` caches.
   - Note: `L4-v2` curated (`68`), `B5-COMP-v2` (`245`), `B5-FATIGUE` (`280`), `B5-UNITS` (`210`), and all `7` core powered suites in `EIG-11` have `0` `LEAK-01` findings.
   - **Remediation:** Move or rename `sycophancy_pressure` out of the SUT-visible `artifact` payload in `src/evidence_benchmarks/suites/l2_v2_multi_agent.py` into the oracle metadata block, regenerate `datasets/l2_v2_multi_agent_manifest.json`, and re-verify `pytest tests/test_l2_v2_multi_agent.py`.

### 6.2 Defect Caught & Remediated During S40-B

- **`FIXED-S40B-01` (`b5_rotor.py` Top-Level `author_cot_tokens_exposed` False Positive):**
  - During S40-B execution, a concurrent edit to `src/evidence_benchmarks/suites/b5_rotor.py` introduced `_cot_substrings` containing `"author_cot"` inside `_has_nested_cot(dossier)`, which matched the legitimate top-level zero-counter key `"author_cot_tokens_exposed"` and caused clean MGB blind controls to raise `AssertionError (CVE_H0_ISOLATION_BREACH)`.
  - Fixed surgically in `b5_rotor.py` by skipping `"author_cot_tokens_exposed"` **only** when `node is dossier` (top-level counter already enforced by `cot_tokens != 0`), preserving full nested CoT smuggling rejection inside `signed_engineering_package`.

### 6.3 Repository Hygiene Findings (Untouched Parallel S38/S39 Modules)

- **`HYGIENE-01` (Stale `.pyc` Bytecode Hazard):** Pre-existing stale `.pyc` caches in `__pycache__/` previously masked source edits across multiple suites. CI workflows for `v1.0.0-rc1` must export `PYTHONDONTWRITEBYTECODE=1` and run `python3 -B`.
- **`HYGIENE-02` (Repo-Wide `ruff` Baseline):** All 4 S40-B files pass `ruff check` and `ruff format --check` with `0` findings. Across untouched parallel S38/S39 modules, repo-wide `ruff check . --statistics` currently reports `100` diagnostics (`87 E501`, `4 SIM102`, `3 F401`, `2 SIM108`, `1 SIM114`, `1 SIM103`, `1 I001`, `1 F841`). Resolve before final `v1.0.0` release.

---

## 7. `EIG-20` Human / Part 21J CVE Sign-Off Boundary

`EIG-20` is explicitly labeled **`HUMAN_REQUIRED`** (`human_signoff_required=True`, `automated_cannot_certify=True`). Automated prechecks verify only structural prerequisites (verbatim notice across `__init__.py` and all `9/9` schemas, deterministic SHA-256 provenance, and pure-Decimal audit outputs). Automated gates **cannot** certify or sign off on:

1. Physical FEM modeling assumptions, boundary conditions, and mesh adequacy.
2. Material allowables, A/B-basis statistics, and environmental knockdowns.
3. Airworthiness regulatory interpretation (CS-25 / CS-27 / CS-29 / SC-VTOL / Part 21J).
4. Independent Part 21J Compliance Verification Engineer (CVE) compliance finding.

> **Mandatory Compliance Notice:** This tool assists a human reviewer. It does not determine compliance.
