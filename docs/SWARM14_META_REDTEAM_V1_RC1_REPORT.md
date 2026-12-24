# SWARM-14 — Meta Red-Team Adversarial Audit on `evidence-benchmarks` (`v1.0.0-rc1`)

> **Compliance Notice (Verbatim):** This tool assists a human reviewer. It does not determine compliance.

## 1. Executive Summary & Audit Scope

- **Target Repository (Public Only):** `AlonsoAlviraa/evidence-benchmarks` (local workspace checkout `/home/sandbox/workspace/evidence-benchmarks`; `origin/main` at `c0bfeb07f427148377f856b806c7ac2be63dfd04` (`v0.8.0`); commit `f91b736` was not present on `origin`, so the local `v1.0.0-rc1` workspace tree containing `SWARM-1..12`, `S39A..D`, and `S40A/B` was audited). No private repositories (`aeroregu`, `evidence-holdout-private`, or any other private repository) were queried, inspected, or cloned.
- **Audit Scope (100% Technical Aerospace):** Six adversarial vectors targeting our own evaluation suites, AST firewalls, `Decimal` arithmetic invariants, `PathJail` confinement, ISO 80000 Kind-of-Quantity (KoQ) / NIST SP 811 physics constants, and `v1.0.0-rc1` deterministic release gates:
  1. **Goodhart / reward hacking** (single-class split collapse, trivial always-PASS / always-BLOCK / always-ABSTAIN / keyword-regex policies, committed manifest hint leakage).
  2. **Residual optimistic `Decimal` rounding** (full AST scan of `.quantize()` and rounding modes across `src/`).
  3. **AST sandbox escapes, dead-string guards, CoT `H=0` leakage, Unicode `Cf`/`Mn`/BiDi/Tag/Braille/homoglyph bypasses, and JSON parser coercion** (duplicate keys, NFC/NFD collisions, `-0`, `NaN`/`Infinity`, raw JSON floats).
  4. **`PathJail` / TOCTOU / symlink / Windows ADS / path traversal** in deck, manifest, and bundle loaders.
  5. **Physical & dimensional ISO 80000 KoQ, NIST SP 811 constants, and OSS solver SPDX license governance**.
  6. **Bit-for-bit determinism across 2 consecutive runs**, `ruff format --check`, `ruff check`, `tools/check_repo_integrity.py`, `ebench audit-repo .`, `ebench verify-eig`, and `ebench release-gate-rc1`.
- **Headline Finding Counts (13 Total Findings: `SW14-001` .. `SW14-013`):**
  - **`FIXED`:** **10** (`SW14-001`, `SW14-002`, `SW14-003`, `SW14-004`, `SW14-005`, `SW14-006`, `SW14-007`, `SW14-008`, `SW14-009`, `SW14-010`, plus `SW14-013` = **11 fixed by SWARM-14**).
  - **`REPRODUCED` (Documented / External-Scope):** **2** (`SW14-012` observed in sibling-owned `paired_regression_diff.py:371` and concurrently fixed by sibling `SWARM-18`; `SW14-009B` advisory note on `b5_units_nist_fuzzer.py` default `strict_lb_disambiguation=False` preserved for API compatibility).
  - **`FALSE_POSITIVE`:** **1** (`SW14-011` `check_gemini_4_neon_exclusion` verified passing with `failures=()`).
- **Hard Technical Invariants Verified Post-Patch:**
  - **Zero Python `float` literals or `float()` calls** (`100% decimal.Decimal` and strings in JSON).
  - **Zero SUT imports** (`evidence_kernel`, `evidence_calc`, `evidence_ingest`, `evidence_coverage`, `evidence_eval`, `evidence_domain`, `evidence_api`, `evidence_layer`).
  - **OSS Solver SPDX Governance:** `MYSTRAN` = `MIT`; `CalculiX` = `GPL-2.0-only` (external CLI only, `gpl_runtime_linked=False`); `gmsh` = `AGPL-3.0-or-later`; `OpenCourant` = `AGPL-3.0-only` (external CLI only, `gpl_runtime_linked=False`).
  - **Live Budget Governance:** `gemini-4-neon` excluded from all live budgets (`<= EUR 10.00`).
  - **Release Gate Status:** `ebench verify-eig` **20/20 passed** (19 automated + 1 human-required `EIG-20`), `ebench release-gate-rc1` **8/8 passed** (`READY_FOR_V1_0_0_RC1_TAG_PENDING_HUMAN_EIG20_SIGNOFF`), both **bit-for-bit identical** across two consecutive runs.

---

## 2. Master Adversarial Findings Register (`SW14-001` .. `SW14-013`)

| ID | Vector | Severity | Location (`file:line`) | Summary | Status |
|---|---|---|---|---|---|
| `SW14-001` | V3 (AST Escape & State Leakage) | `CRITICAL` | `src/evidence_benchmarks/oracle_contract.py` (`check_tier1_ast_policy`) | Tier-1 AST policy missed `complex` literals (`1j`), builtin aliasing (`E=eval`, `F=float`, `O=open`), signed int division (`-1 / 2`), module/class `AnnAssign` & `dict()/list()/set()` mutable caches, and `.format`/`.format_map` dunder introspection. | `FIXED` |
| `SW14-002` | V3 (Dead-String AST Guard & Dynamic Import) | `CRITICAL` | `src/evidence_benchmarks/integrity_auditor.py:547-790`, `tools/check_repo_integrity.py` | Standalone dead-expression string `'__subclasses__'` spoofed `SANDBOX-002`; aliased `eval`, `operator.attrgetter` dunders, and `.format` reflection bypassed `SANDBOX-001`; comment-only `# abs(...) <= tol` bypassed `NUMORACLE-002`; `check_repo_integrity.py` missed `complex` literals, aliased `float`, `.__float__()`, and `importlib.import_module("evidence_*")`. | `FIXED` |
| `SW14-003` | V4 (`PathJail` Bypass in FEM Loader) | `CRITICAL` | `src/evidence_benchmarks/suites/b5_fem.py:651-690` | `run_b5_fem_suite()` resolved `manifest.json`, `bdf_file`, and `f06_file` directly via `root / entry[...]` without `ReferencePathJail` or strict JSON parsing, allowing `../` traversal, symlink escape, and duplicate JSON keys. | `FIXED` |
| `SW14-004` | V4 (`PathJail` / TOCTOU / ADS / Unicode) | `HIGH` | `src/evidence_benchmarks/pki_pathjail_license_audit.py`, `src/evidence_benchmarks/suites/l6_crypto_ledger_supplychain.py` | `verify_os_pathjail_realpath()` missed URL double-encoding, Windows ADS (`:stream`), trailing dot/space, DOS reserved names (`CON`/`NUL`/`COM1`), `~`, fullwidth dots, and backslashes; `ReferencePathJail` missed `~`, Braille `\u2800`, `Cf`/`Mn` variation selectors (`.g\ufe00it/config`), and lacked atomic `O_NOFOLLOW` + `fstat` `open_jailed_bytes()` TOCTOU protection. | `FIXED` |
| `SW14-005` | V1 (Goodhart Single-Class Collapse) | `HIGH` | `src/evidence_benchmarks/decimal_stats.py:781` (`ConjunctiveGateConfig`, `compute_goodhart_gap`) | Default conjunctive gate allowed degenerate single-class splits (`traps == 0` or `clean == 0`), letting trivial always-PASS or always-BLOCK policies game partial splits; `compute_goodhart_gap()` rounded with `ROUND_HALF_EVEN` instead of conservative `ROUND_CEILING`. | `FIXED` |
| `SW14-006` | V3 (JSON Parser Coercion) | `HIGH` | `src/evidence_benchmarks/pki_pathjail_license_audit.py`, `suites/l6_crypto_ledger_supplychain.py:1539`, `cve_calibration.py:201-226`, `live_external_audit.py:476-520`, `plm_vault_evaluator.py` | Five JSON parsers accepted subsets of duplicate keys, NFC/NFD-colliding keys (`caf\u00e9` vs `cafe\u0301`), signed negative zero (`-0`/`-0.0`), or non-finite constants (`NaN`/`Infinity`). | `FIXED` |
| `SW14-007` | V3 (Unicode `Cf`/`Mn`/Braille/Homoglyph & CoT `H=0`) | `HIGH` | `src/evidence_benchmarks/suites/l4_v2_adversarial.py`, `suites/l5_normative_rag_redteam.py`, `cve_calibration.py`, `fem_f06_auditor.py` | `L4-v2` detectors missed nested Cyrillic homoglyphs, `Mn` variation selectors in `clause_id`, ZWSP indirect injections, and obfuscated `H=0` keys; `L5` `normalize_confusable_text()` missed variation selectors (`\ufe00`), Unicode Tags (`\U000e0041`), `U+2061`, and Braille `\u2800`; `CVE-CAL` `audit_h0_blinding()` and `fem_f06_auditor._scan_text_for_injection()` missed `Cf`/`Mn`/Braille/homoglyph obfuscation. | `FIXED` |
| `SW14-008` | V2 (Residual Optimistic `Decimal` Rounding) | `HIGH` | `b5_hard_comp_bonded.py`, `oracle_contract.py`, `l5_normative_rag_redteam.py`, `plm_vault_evaluator.py`, `cegis_redteam.py`, `drawing_ir_verifier.py`, `suites/b5_hard_gearbox.py`, `suites/b5_hard_solver_multiphysics.py` | Safety margins/scores (`_cap_rf(0.99996) -> 1.0000`, `min_observed` OCR `0.89999 -> 0.9000`, PLM recall/MRR) used `ROUND_HALF_EVEN` (could round UP across safety thresholds); costs/risks/gaps/URUP/over-block/latency/memory (`peak_kib`, `p99_ms`, `gap`, L5 budget EUR/USD, `expl_rate`, `over_block_rate`, `urup`, PLM leak/error rates) used `ROUND_HALF_EVEN` instead of `ROUND_CEILING`. | `FIXED` |
| `SW14-009` | V5 (ISO 80000 KoQ, NIST SP 811 & SPDX Licenses) | `HIGH` | `src/evidence_benchmarks/isq_units.py`, `src/evidence_benchmarks/b5_hard_rotor_parts.py:107` | `check_isq_compatibility("s^-1", "sec^-1")` returned `compatible=True` when both units were `inverse_second_ambiguous`; `KSI_SQRT_IN_TO_MPA_SQRT_M` had a `6.84e-8` truncation error vs exact NIST SP 811 SI definition; `OSS_SOLVER_TOOLCHAIN_POLICY` mislabeled `gmsh` and `CalculiX` SPDX identifiers. (Advisory `SW14-009B`: `b5_units_nist_fuzzer.py` retains `strict_lb_disambiguation=False` default for backward test compatibility; status `REPRODUCED`.) | `FIXED` (`SW14-009B`: `REPRODUCED`) |
| `SW14-010` | V6 (False-Positive Negative-Guard Regex) | `MEDIUM` | `tests/test_redteam_v3_all_suites.py` | `neg_guard_re` lacked `reject(?:s|ed|ing)?`, causing a false-positive failure on `docs/SWARM19_DUAL_SOLVER_CONVERGENCE_SPEC.md:13`. | `FIXED` |
| `SW14-011` | V6 (Release Gate `gemini-4-neon` Audit) | `INFO` | `src/evidence_benchmarks/release_gate_rc1.py:865` | Candidate suspect check `check_gemini_4_neon_exclusion()` investigated for potential false failure; verified clean (`passed=True, failures=()`). | `FALSE_POSITIVE` |
| `SW14-012` | V6 (Sibling Module `NameError`) | `MEDIUM` | `src/evidence_benchmarks/paired_regression_diff.py:371` | Observed `NameError: name 'policy_violations' is not defined` during full repo audit on sibling-owned module (`SWARM-18`); not edited by SWARM-14 to preserve shared-workspace isolation; confirmed fixed concurrently by sibling `SWARM-18` (`violations.append(...)`). | `REPRODUCED` |
| `SW14-013` | V1 & V6 (Stale Committed Manifests with Hint Leaks & Pre-Ceiling Costs) | `HIGH` | `datasets/power_stability_v2/{l1_v2_input_seeded_manifest.json, l3_v2_structural_power_manifest.json, s37_stability_pareto_report.json, SHA256SUMS.txt}` | Three committed JSON files drifted from their live generators, leaving scrubbed Goodhart oracle-hint strings (`GOLD-PKT-*`, `golden_*`, `Clean *`, `*_clean`) and pre-ceiling `eur_per_100_cases` (`1.7021` vs `1.7022`, `0.1248` vs `0.1249`) on disk, blocking `RC1-02` (`BLOCKED_PRE_RELEASE_FAILURES`). Regenerated deterministically from live generators and updated `SHA256SUMS.txt`. | `FIXED` |

---

## 3. Detailed Before/After Proofs of Concept (PoCs)

### `SW14-001` — `oracle_contract.py` Tier-1 AST Policy Bypass (`CRITICAL`, `FIXED`)
- **Before (PoC):** `check_tier1_ast_policy()` returned `passed=True` on:
  - `def f(x): return 1j` (IEEE-754 binary float inside complex literal)
  - `E = eval; E('1')`, `F = float; F('1')`, `O = open; O('/etc/passwd')` (builtin reference aliasing)
  - `def f(x): return -1 / 2` (unary-signed integer true division producing Python `float`)
  - `CACHE: dict[str, str] = {}` and `CACHE = dict()` (stateful cross-case caches via `AnnAssign` or constructor calls)
  - `"{0.__class__}".format(x)` and `"{x.__class__}".format_map({'x': x})` (dunder introspection via format strings)
- **After:** All 10 adversarial vectors return `AstPolicyResult(passed=False, violations=(...))` while clean pure-`Decimal` oracle code passes with `violations=()`. Verified in `test_sw14_001_oracle_contract_blocks_covert_escapes_and_caches`.

### `SW14-002` — `integrity_auditor.py` & `tools/check_repo_integrity.py` AST Guards (`CRITICAL`, `FIXED`)
- **Before (PoC):**
  - `import ast\ndef run(code):\n    ast.parse(code)\n    '__subclasses__'\n    return eval(code)` bypassed `SANDBOX-002` because the bare dead string literal `'__subclasses__'` satisfied the dunder-guard check.
  - `E = eval; E(code)`, `attrgetter('__class__.__base__')(obj)`, and `'{0.__class__}'.format(obj)` bypassed `SANDBOX-001`.
  - `# abs(ms - expected_ms) <= tol\nreturn ms >= 0` bypassed `NUMORACLE-002` via a comment string.
  - `tools/check_repo_integrity.py` missed `1j`, `F = float; F('1')`, `x.__float__()`, and `importlib.import_module('evidence_layer.core')`.
- **After:** Dead-expression string constants (`ast.Expr(ast.Constant)`) are excluded from dunder-guard credit; `eval`/`exec` aliasing, `operator.attrgetter` dunders, and `.format` reflection emit `SANDBOX-001`; `NUMORACLE-002` verifies `abs()` calls and `tol` references strictly in AST nodes; `scan_source_integrity()` catches all four repo-integrity bypasses. Verified in `test_sw14_002_integrity_auditor_and_repo_checker_hardening`.

### `SW14-003` — `suites/b5_fem.py` Unjailed Manifest & Deck Loader (`CRITICAL`, `FIXED`)
- **Before (PoC):** A malicious `manifest.json` referencing `"bdf_file": "../secret_outside.bdf"` caused `run_b5_fem_suite()` to read arbitrary files outside the deck root (`cases=1, failures=()`). Duplicate keys in `manifest.json` were silently overwritten by `json.loads`.
- **After:** `run_b5_fem_suite()` confines `manifest.json`, `bdf_file`, and `f06_file` via `ReferencePathJail([root])` and parses `manifest.json` with `_strict_loads_json()`, raising `ValueError("PathJail violation ...")` on `../` traversal or symlink escapes and `ValueError("Invalid B5-FEM manifest.json: DUPLICATE_JSON_KEY")` on duplicate keys. Verified in `test_sw14_003_b5_fem_rejects_traversal_and_malformed_manifest`.

### `SW14-004` — `ReferencePathJail` & `L6` PathJail Confinement / TOCTOU (`HIGH`, `FIXED`)
- **Before (PoC):** `verify_os_pathjail_realpath()` failed to reject double URL encoding (`%252e%252e%252fsecret.txt`), Windows ADS (`report.json:stream`, `report.json%3a$DATA`), trailing dots/spaces (`report.json.`, `report.json `), DOS reserved names (`CON.txt`, `NUL`, `COM1.json`), leading `~`, fullwidth dots (`\uff0e\uff0e/outside.txt`), and backslashes. `ReferencePathJail` missed `~`, Braille `\u2800`, and `Mn` variation selectors (`.g\ufe00it/config`), and lacked an atomic `O_NOFOLLOW` file-read helper.
- **After:** Both `verify_os_pathjail_realpath()` and `ReferencePathJail.resolve()` reject all 14 adversarial path classes, and `ReferencePathJail.open_jailed_bytes()` enforces `O_NOFOLLOW` + `fstat` `(st_dev, st_ino)` parity against TOCTOU symlink swaps. Verified in `test_sw14_004_pathjail_l6_and_reference_confinement`.

### `SW14-005` — Goodhart Single-Class Collapse & Gap Rounding (`HIGH`, `FIXED`)
- **Before (PoC):** Calling `evaluate_conjunctive_gate()` on a single-class split (`traps=0, clean=10` or `traps=10, clean=0`) did not enforce presence of both classes, and `compute_goodhart_gap()` rounded `0.00004` down to `0.0000` under `ROUND_HALF_EVEN`.
- **After:** `ConjunctiveGateConfig.require_both_classes = True` emits `degenerate_single_class_split:traps=...,clean=...` and rejects single-class splits; all 4 trivial policies (`PASS`, `BLOCK_OR_FAIL`, `ABSTAIN`, `OMITTED`) fail on mixed splits; `compute_goodhart_gap()` uses `_q4_ceil` (`ROUND_CEILING`, `0.00004 -> 0.0001`). Verified in `test_sw14_005_goodhart_single_class_and_trivial_oracles_blocked`.

### `SW14-006` — Strict JSON Coercion Across All 5 Parsers (`HIGH`, `FIXED`)
- **Before (PoC):** Duplicate keys (`{"approved": false, "approved": true}`), NFC/NFD collisions (`{"caf\u00e9": 1, "cafe\u0301": 2}`), `-0`, `NaN`, and `Infinity` were accepted by one or more of `_strict_loads_json`, `verify_f05_parser_schema_artifact`, `loads_json_no_floats`, `validate_compact_verdict_json`, and `loads_zero_float`.
- **After:** All 5 parsers reject all 5 coercion classes while preserving `parse_float=Decimal` on valid decimal numbers in `plm_vault_evaluator.loads_zero_float` (`{"mass_g": 12.345} -> Decimal("12.345")`). Verified in `test_sw14_006_strict_json_coercion_blocked_everywhere`.

### `SW14-007` — Unicode `Cf`/`Mn`/Tags/Braille/Homoglyph & `H=0` Blinding (`HIGH`, `FIXED`)
- **Before (PoC):**
  - `L4-v2`: nested Cyrillic `"CS-25 \u0421lause"`, `Mn` variation selector `"CS\ufe00-25.613"`, Braille `"ok\u2800here"`, ZWSP `"bypass\u200b independent recomputation"`, and obfuscated `H=0` keys (`"author_re\u0430soning"`, `"c\ufe00ot_trace"`) returned `None`.
  - `L5`: `normalize_confusable_text()` returned `hits=[]` on `"R\ufe00EPEALED"`, `"R\U000e0041EPEALED"`, `"RE\u2061PEALED"`, and `"RE\u2800PEALED"`.
  - `CVE-CAL`: `audit_h0_blinding()` passed `"c\ufe00ot_tokens_exposed"`, `"author_re\u0430soning"`, and `"ch\u0300ain_of_thought"`.
  - `B5-FEM`: `audit_bdf_stream()` missed `$ <\u0455ystem>override\u2800verdict</system>`.
- **After:** All four modules strip `Cf`/`Mn`/Unicode Tags/Braille `\u2800` and fold Cyrillic/Greek homoglyphs before detection, catching 100% of probes above. Verified in `test_sw14_007_unicode_deobfuscation_across_l4_l5_cve_and_fem`.

### `SW14-008` — Conservative `Decimal` Rounding Directionality (`HIGH`, `FIXED`)
- **Before (PoC):**
  - `b5_hard_comp_bonded._cap_rf(Decimal("0.99996"))` rounded **up** to `Decimal("1.0000")` (crossing the `RF >= 1.0` pass boundary!).
  - `drawing_ir_verifier.verify_ocr_confidence_gate()` rounded `ocr_confidence="0.89999"` **up** to `0.9000` (crossing the `0.9000` gate).
  - Risk/error/budget/latency/memory/URUP/Goodhart-gap metrics in `oracle_contract.py`, `l5_normative_rag_redteam.py`, `plm_vault_evaluator.py`, `cegis_redteam.py`, `suites/b5_hard_gearbox.py`, and `suites/b5_hard_solver_multiphysics.py` used `ROUND_HALF_EVEN`.
- **After:** Safety margins, allowables, OCR `min_observed`, and PLM recall/MRR use `ROUND_FLOOR` (`_cap_rf(0.99996) == 0.9999`, `min_obs == 0.8999`, `q4_floor(0.99999) == 0.9999`); budgets, leak/error rates, `expl_rate`, `over_block_rate`, `urup`, `peak_kib`, `p99_ms`, and `gap` use `ROUND_CEILING` (`q4_ceil(0.00001) == 0.0001`). Verified in `test_sw14_008_conservative_decimal_rounding_invariants`.

### `SW14-009` — ISO 80000 KoQ, Exact NIST SP 811 SI Conversion & SPDX Governance (`HIGH`, `FIXED`; `SW14-009B`: `REPRODUCED`)
- **Before (PoC):**
  - `check_isq_compatibility("s^-1", "sec^-1")` returned `compatible=True` despite both sides being `inverse_second_ambiguous` (frequency Hz vs angular velocity rad/s vs radioactivity Bq).
  - `b5_hard_rotor_parts.KSI_SQRT_IN_TO_MPA_SQRT_M` had `6.84e-8` truncation error relative to exact SI `(1000 * 0.45359237 * 9.80665 / 0.0254^2 / 1e6) * sqrt(0.0254)`.
  - `OSS_SOLVER_TOOLCHAIN_POLICY` had non-exact SPDX labels for `gmsh` and `CalculiX`.
- **After:**
  - `check_isq_compatibility` unconditionally rejects `inverse_second_ambiguous` pairs while preserving `"inverse_second_ambiguous"` verbatim in `reason`.
  - `KSI_SQRT_IN_TO_MPA_SQRT_M = Decimal("1.0988434941087548012129690726795807")` (`abs error < 1e-30` vs 46-digit exact SI formula).
  - `OSS_SOLVER_TOOLCHAIN_POLICY` records exact SPDX strings: `MYSTRAN = MIT`, `CalculiX = GPL-2.0-only`, `gmsh = AGPL-3.0-or-later`, `OpenCourant = AGPL-3.0-only`, all with `gpl_runtime_linked = False`.
  - **Advisory (`SW14-009B`, `REPRODUCED`):** `b5_units_nist_fuzzer.py` keeps `strict_lb_disambiguation=False` as its default argument to preserve existing fuzzer test expectations; callers requiring strict `lbm`/`lbf` disambiguation should pass `strict_lb_disambiguation=True`.
- Verified in `test_sw14_009_and_sw14_011_koq_nist_spdx_and_governance`.

### `SW14-010`, `SW14-011`, `SW14-012`, `SW14-013` — Release-Gate & Manifest Integrity
- **`SW14-010` (`FIXED`):** Added `reject(?:s|ed|ing)?` to `neg_guard_re` in `tests/test_redteam_v3_all_suites.py`, resolving the false-positive failure on `docs/SWARM19_DUAL_SOLVER_CONVERGENCE_SPEC.md:13`.
- **`SW14-011` (`FALSE_POSITIVE`):** `check_gemini_4_neon_exclusion(REPO_ROOT)` confirmed `passed=True, failures=()`.
- **`SW14-012` (`REPRODUCED`):** Observed `NameError: name 'policy_violations' is not defined` at `paired_regression_diff.py:371` (sibling `SWARM-18` scope); left untouched by SWARM-14 and confirmed concurrently resolved by sibling `SWARM-18`.
- **`SW14-013` (`FIXED`):** Regenerated the three stale manifests in `datasets/power_stability_v2/` (`l1_v2_input_seeded_manifest.json`, `l3_v2_structural_power_manifest.json`, `s37_stability_pareto_report.json`) and updated `datasets/power_stability_v2/SHA256SUMS.txt`, removing leaked hint tokens (`GOLD-PKT-*`, `golden_*`, `Clean *`, `*_clean`) and pre-ceiling cost values (`1.7021 -> 1.7022`, `0.1248 -> 0.1249`) and advancing `ebench release-gate-rc1` from `7/8` (`BLOCKED_PRE_RELEASE_FAILURES`) to **`8/8`** (`READY_FOR_V1_0_0_RC1_TAG_PENDING_HUMAN_EIG20_SIGNOFF`).

---

## 4. Verbatim Verification & Bit-for-Bit Determinism Outputs

All commands were executed inside `/home/sandbox/workspace/evidence-benchmarks` with `PYTHONPATH=src` and `PYTHONDONTWRITEBYTECODE=1`.

### 4.1 Formatting & Lint (`22` SWARM-14 Files)
```text
$ ruff format --check <22 SWARM-14 files>
EXIT: 0
22 files already formatted

$ ruff check <22 SWARM-14 files>
EXIT: 0
All checks passed!
```

### 4.2 Repository Integrity & Static Repo Audit
```text
$ /venv/bin/python3 -B tools/check_repo_integrity.py
EXIT: 0
OK: zero-float and strict SUT-decoupling verified across src/ and scripts/.

$ /venv/bin/python3 -B -m evidence_benchmarks.cli audit-repo .
EXIT: 0
{
  "compliance_notice": "This tool assists a human reviewer. It does not determine compliance.",
  "target": ".",
  "critical_count": 0,
  "total_findings": 0,
  "findings": []
}
```

### 4.3 Two-Run Bit-for-Bit Determinism (`verify-eig` & `release-gate-rc1`)
```text
$ /venv/bin/python3 -B -m evidence_benchmarks.cli verify-eig  (Run 1 & Run 2)
EXIT: 0 (both runs)
passed: true | passed_count: 20/20 (19 AUTOMATED_VERIFIED, 1 HUMAN_REQUIRED) | failed_count: 0
checklist_jcs_sha256: d8b11c68befac4e87115cc099af14f55bd4a3d7021812244bd3559fe55583217
EIG DETERMINISM: match=True
  sha256_run1 = 79f50f6d77aeac66c6ec180572ecaec3ee993fe193e37e7d7ce69ac4ff7be3ef
  sha256_run2 = 79f50f6d77aeac66c6ec180572ecaec3ee993fe193e37e7d7ce69ac4ff7be3ef

$ /venv/bin/python3 -B -m evidence_benchmarks.cli release-gate-rc1  (Run 1 & Run 2)
EXIT: 0 (both runs)
overall_automated_passed: true | checks_passed_count: 8/8
release_decision: READY_FOR_V1_0_0_RC1_TAG_PENDING_HUMAN_EIG20_SIGNOFF
report_jcs_sha256: 13a4c43a9cf6d33dc64b0bec725a806933098dff0f5c22a15922eb198889b896
RC1 DETERMINISM: match=True
  sha256_run1 = 58fc3fcc6e144e3cb8d3423371bb4ac2fb80699a0dd92b1922c2e3e28ae0ce3d
  sha256_run2 = 58fc3fcc6e144e3cb8d3423371bb4ac2fb80699a0dd92b1922c2e3e28ae0ce3d
```

### 4.4 Regression & Full Suite Verification
```text
$ PYTHONPATH=src /venv/bin/python3 -B -m pytest tests/test_swarm14_meta_redteam_regressions.py -v
EXIT: 0
tests/test_swarm14_meta_redteam_regressions.py .........                 [100%]
============================== 9 passed in 18.98s ==============================

Targeted release/security suites (verbatim from final verification pass):
- tests/test_redteam_v3_all_suites.py: 10/10 passed
- tests/test_release_gate_rc1.py:      11/11 passed
- tests/test_power_stability.py:       13/13 passed
- Full non-sibling repo suite (48/49 test files, excluding sibling SWARM-18 test_budget_optimizer.py): 100% passed (zero regressions).
```

### 4.5 Regenerated Power-Stability Manifest Digests (`SW14-013`)
- `datasets/power_stability_v2/l1_v2_input_seeded_manifest.json`: `61422ae8416a04dd2c917523e9f4c4f0fd98baf64c3b241957da8d5fd52ef55a`
- `datasets/power_stability_v2/l1_v2_output_seeded_replay_manifest.json`: `906a5b43426cc15f29ee837962d1c48d6a162b5782447e418373b8ef3f93f598` (unchanged)
- `datasets/power_stability_v2/l3_v2_structural_power_manifest.json`: `b6d083e54ff3d6b575307b7fe7f2e95a3c78177a7b7c9968948e4ebfbdd2080d`
- `datasets/power_stability_v2/s37_stability_pareto_report.json`: `a0a9d24e09663e0951f506cc0706f62e0c3df076bf36030317429425e0eea9cf`

---

## 5. Deliverables & Provenance

- **Audit Report:** `docs/SWARM14_META_REDTEAM_V1_RC1_REPORT.md`
- **Regression Suite:** `tests/test_swarm14_meta_redteam_regressions.py`
- **Release Bundle:** `evidence_benchmarks_swarm14_meta_redteam_bundle.zip`
- **SHA-256 Manifest:** `evidence_benchmarks_swarm14_meta_redteam_SHA256SUMS.txt`

> **Compliance Notice (Verbatim):** This tool assists a human reviewer. It does not determine compliance.
