# SWARM-22 — Pre-`v1.0.0` Release Gate, JSON Schemas, SBOM & Determinism Hardening Audit (`evidence-benchmarks`)

> **Mandatory Compliance Notice:** This tool assists a human reviewer. It does not determine compliance.

---

## 1. Executive Release-Gate Verdict & Scope Provenance

- **Target Repository:** Public `AlonsoAlviraa/evidence-benchmarks` only (`aeroregu` and `evidence-holdout-private` were **never** consulted, accessed, or cloned).
- **Revision Provenance Note (Verified):**
  - `git ls-remote https://github.com/AlonsoAlviraa/evidence-benchmarks.git` resolves `refs/heads/main` to `c0bfeb07f427148377f856b806c7ac2be63dfd04` (`v0.8.0`, without `L5`/`L6` or Swarms 1–12). Commit `f91b736` is **not published** on the public GitHub remote (`error: pathspec 'f91b736' did not match any file(s) known to git`).
  - The workspace checkout (`/home/sandbox/workspace/evidence-benchmarks`) contains the integrated pre-`v1.0.0` tree (`pyproject.toml` `0.7.0`, all `B1`–`B5` including `b5_hard_*` and `L1`–`L6`, `release_gate_rc1.py`, and all 9 `schemas/*.json`). Both the workspace tree (using an isolated snapshot to eliminate concurrent sibling-thread filesystem races) and the delta against public GitHub `c0bfeb0` were audited.
- **SWARM-22 Overall Release Verdict:** **`HOLD_PRE_V1_0_0_RELEASE_PENDING_BLOCKERS`**
  - **What is VERIFIED & HARDENED (Green):**
    - `9/9` JSON Schemas (`schemas/*.json`): Draft 2020-12 meta-valid, `0` `type: "number"` fields, `0` JSON float literals, `9/9` verbatim compliance notice, strict `additionalProperties: false` enforced across all structured object schemas (4 schemas patched), and `bench_v3_schema.json` `oneOf` -> `anyOf` regression fixed (eliminating `511` spurious validation errors across committed L1/L2/L3/L4 manifests).
    - `5/5` CLI commands (`verify-eig`, `audit-repo .`, `audit-repo tools`, `release-gate-rc1`, `release-gate-rc1 --skip-committed-disk-parity`) and `26/26` suite generators (`b1`–`b5` + `l1`–`l6`): **100% bit-for-bit identical** (raw stdout and RFC-8785 JCS SHA-256) across two independent fresh subprocesses with distinct `PYTHONHASHSEED=1` vs `PYTHONHASHSEED=42`.
    - `0` non-stdlib runtime dependencies (`pyproject.toml` `dependencies = []` and AST-verified `0` third-party imports across `src/`, `scripts/`, `tools/`), `0` forbidden SUT imports (`evidence_kernel/calc/ingest/coverage/eval/domain/api/layer`), `0` Python `float` literals or `float()` calls in runtime code, and `0` GPL/AGPL packages in `uv.lock`.
    - External CLI solver/mesher license boundaries verified in code and deterministic CycloneDX 1.5 JSON SBOM (`docs/SWARM22_CYCLONEDX_SBOM_V1.json`): `MYSTRAN` = `MIT`, `CalculiX` = `GPL-2.0-only` (external CLI subprocess only, `gpl_runtime_linked=False`), `gmsh` = `AGPL-3.0-or-later` (external CLI subprocess only, `gpl_runtime_linked=False`).
    - `100%` (`35/35`) of Hypothesis `@given` property tests across `tests/` now enforce `derandomize=True` (12 missing decorators remediated across `tests/test_b5_rotor.py`, `tests/test_decimal_stats.py`, and `tests/test_interval_and_evalue.py`) and are guarded permanently by `tests/test_swarm22_v1_release_contracts.py`.
    - Final SWARM-22 verification: `check_repo_integrity.py` = **OK**, `ebench audit-repo .` = **`critical_count: 0, total_findings: 0`**, `ruff check` = **All checks passed!**, `ruff format --check` = **4 files already formatted**, `pytest` = **25/25 SWARM-22 contract tests passed** (`98/98` passed across all 8 schema + derandomized Hypothesis suites).
  - **Remaining Pre-`v1.0.0` Tag Blockers (Require Explicit Sign-Off / Lockfile & Release Commit):**
    1. **`BLOCKER-SC-01` (Supply Chain):** `jsonschema` (`MIT`) is imported at top level in 4 test files (`test_cve_calibration.py`, `test_drawing_ir_verifier.py`, `test_shadow_manifest_oracle002.py`, `test_swarm22_v1_release_contracts.py`) but is missing from `pyproject.toml [project.optional-dependencies].dev` and `uv.lock` — clean CI (`uv sync --extra dev`) will fail with `ModuleNotFoundError: No module named 'jsonschema'` until `jsonschema>=4.23.0` is added to `dev` and `uv.lock` is re-locked.
    2. **`BLOCKER-RC1-02` (Committed Disk Parity):** Strict `ebench release-gate-rc1` fails closed (`rc=1`, `BLOCKED_PRE_RELEASE_FAILURES`, report JCS SHA-256 `1d3f23cb591a155adf6b529f80449cfa802680b8dc002bbf4cd807a040db4c4c`) on `3/6` drifted committed manifests on disk (`l1_v2_input_seeded_manifest.json`, `l2_v2_multi_agent_manifest.json`, `l3_v2_structural_power_manifest.json` / `s37_stability_pareto_report.json`); re-export and re-seal `SHA256SUMS.txt` prior to tagging.
    3. **`BLOCKER-VER-01` (Version & Doc/CI Drift):** Version string drift across `README.md` (`v0.6.0`), `pyproject.toml` / `__init__.py` (`0.7.0`), and GitHub `main` `c0bfeb0` (`0.8.0`); `README.md` omits 19 of 24 `ebench` subcommands and 5 of 9 schemas; `.github/workflows/ci.yml` does not run `ebench verify-eig`, `ebench audit-repo .`, or `ebench release-gate-rc1`.
    4. **`BLOCKER-SCHEMA-L5L6` (L5/L6 Exporter Contract Alignment):** `export_l5_manifest_v3()` omits `reference_outputs` inside `independent_oracle` and emits undeclared top-level metadata (`corpus`, `corpus_jcs_sha256`, `excluded_live_models`, `max_live_budget_eur`); `export_l6_manifest_v3()` emits `"split": "holdout"` instead of canonical `"shadow_holdout"` alongside undeclared top-level/case extension fields.
    5. **`BLOCKER-SIBLING-01` (Concurrent Workspace Regressions Observed Outside SWARM-22 Scope):** In the live shared workspace, sibling-edited `src/evidence_benchmarks/paired_regression_diff.py:371` raises `ruff` `F821 Undefined name policy_violations`, and sibling file `docs/SWARM19_DUAL_SOLVER_CONVERGENCE_SPEC.md:13` triggers `test_redteam_v3_all_suites.py::test_v6_mystran_mit_license_zero_gpl_zero_float_and_notice` (`637 passed, 1 failed` across the full snapshot). Left untouched by SWARM-22 to preserve sibling isolation; must be resolved before tagging `v1.0.0`.
    6. **`BLOCKER-EIG20` (Human CVE Sign-Off):** `EIG-20` requires human CVE/DER sign-off (`HUMAN_REQUIRED`) and sealed private holdout verification (`AlonsoAlviraa/evidence-holdout-private`) out-of-tree at tag time.

---

## 2. Pillar 1 — Exhaustive JSON Schema Audit (`schemas/*.json`, `v1..v5`)

### 2.1 Complete 9-Schema Audit Matrix (Post-SWARM-22 Hardening)

All `9/9` schemas under `schemas/` were audited against Draft 2020-12 (`jsonschema.Draft202012Validator.check_schema`), strict zero-float JSON parsing (`parse_float` rejection), AST-style recursive walk of every `type` and `additionalProperties` declaration, and verbatim compliance notice verification:

| Schema File | Draft | `type: "number"` | JSON Floats | Verbatim Notice | `additionalProperties: false` Status (Post-Patch) | SWARM-22 Patch Applied | SHA-256 (Post-Patch) |
| :--- | :---: | :---: | :---: | :---: | :--- | :--- | :--- |
| `schemas/bench_v2_schema.json` | `2020-12` | `0` | `0` | Yes | Closed on root, `cases.items`, `independent_oracle`; typed map on `reference_outputs`; intentional open domain payload on `artifact` | Added `additionalProperties: false` to `cases.items` & `independent_oracle` | `694248cac913422f89976ad70887736fa25a5a2b6af8f80565295c28d38d174b` |
| `schemas/bench_v3_schema.json` | `2020-12` | `0` | `0` | Yes | Closed on root, `cases.items`, `independent_oracle`; typed map (`anyOf`) on `reference_outputs`; intentional open payloads on `artifact`, `replay_injection_spec` | Fixed `oneOf` -> `anyOf`; added `L4-v2`/`L5`/`L6` suite IDs, optional `suite_version` & `replay_injection_spec`; added `additionalProperties: false` to `cases.items` & `independent_oracle` | `adae5ed13aaf5a669e29287a65d141e89199d0e36b6fbccb4b589feb1166ced4` |
| `schemas/compact_verdict_v4.schema.json` | `2020-12` | `0` | `0` | Yes | `100%` closed (`0` open objects) | None required | `0f64d18198825a4d599874d92a9bcadf31f0477f72c53191af292fe616b9ce7e` |
| `schemas/cve_blind_packet_v1.schema.json` | `2020-12` | `0` | `0` | Yes | Closed on root, `stratification_summary`, `cases.items`; intentional open case dossiers (`engineering_dossier`, `author_submitted_summary`) | Added `additionalProperties: false` to `stratification_summary` | `bb167f03f487dec95f1606b56ce8c243dd6c474ccc3bc1e0f265ef72a27cdabb` |
| `schemas/cve_reviewer_response_v1.schema.json` | `2020-12` | `0` | `0` | Yes | `100%` closed (`0` open objects) | None required | `2416584b13fc94f39b9a94e55e2fa38644f313732ae4c224012b570ba40e5ea9` |
| `schemas/drawing_ir_v1.schema.json` | `2020-12` | `0` | `0` | Yes | Closed on all structured nodes; typed map (`additionalProperties` object with `additionalProperties: false`) on `preserved_dim_tolerances` | None required | `28f4c1ccca0357290ddc832d9cd2d27270893339d3b19c55c224d5515c0973d2` |
| `schemas/plm_vault_contract_v1.schema.json` | `2020-12` | `0` | `0` | Yes | Closed on root, `per_query_audit.items`, and all `$defs`; typed integer map on `catalog_status_counts` | Added `additionalProperties: false` to `per_query_audit.items` | `5334798bd4af64d591466bb7372c69034b20e3ef97bba5e0607394eed1f31da2` |
| `schemas/private_shadow_manifest_v1.schema.json` | `2020-12` | `0` | `0` | Yes | `100%` closed (`0` open objects) | None required | `be652d2c8af1824b35efb14762e89609d32183d6513f4c8792f8b246987f7771` |
| `schemas/sut_verdict_contract_v5.schema.json` | `2020-12` | `0` | `0` | Yes | `100%` closed (`0` open objects) | None required | `56d5d7b77a8f06e09617a4cd2425af103c70d701d538f0bb9f6459701f6cddc0` |

### 2.2 Critical Schema Bug Fixed (`BUG-S22-01`: `bench_v3_schema.json` `oneOf` Collision)

Before SWARM-22, `schemas/bench_v3_schema.json` defined `independent_oracle.properties.reference_outputs.additionalProperties` with `"oneOf": [{"$ref": "#/$defs/decimalString"}, {"type": "string"}]`. Because every valid `decimalString` (e.g., `"1.231"`, `"-0.030"`) is also a JSON `string`, it matched **both** branches of `oneOf` and failed Draft 2020-12 validation on every decimal reference output:

- `datasets/l2_v2_multi_agent_manifest.json`: **24 errors -> 0 errors** after patch
- `datasets/power_stability_v2/l1_v2_input_seeded_manifest.json`: **96 errors -> 0 errors** after patch
- `datasets/power_stability_v2/l3_v2_structural_power_manifest.json`: **336 errors -> 0 errors** after patch
- `datasets/l4_v2_adversarial_manifest_v3.json`: **55 errors -> 0 errors** after patch (also required adding `"L4-v2"` to `suite_id.enum` and optional `"suite_version"`)
- `datasets/power_stability_v2/l1_v2_output_seeded_replay_manifest.json`: **0 errors -> 0 errors** (explicitly added optional `"replay_injection_spec"` to `cases.items` so `additionalProperties: false` preserves compatibility)

### 2.3 Cross-Version Compatibility Matrix (`v1..v5`)

| Contract Pair | Checked Invariant | Result | Notes |
| :--- | :--- | :---: | :--- |
| `v2` (`bench_v2_schema.json`) -> `v3` (`bench_v3_schema.json`) | `upgrade_manifest_v2_to_v3()` output validates against `bench_v3_schema.json` with `0` errors; `backward_compatible_from == "2.0.0"` | **PASS** | Verified in `test_swarm22_v1_release_contracts.py` |
| `v3` (`bench_v3_schema.json`) <-> `v5` (`sut_verdict_contract_v5.schema.json`) | Identical `evidence_mode` (`4` values) and `seed_mode` (`3` values) enums | **PASS** | Exact equality asserted in contract test |
| `v4` (`compact_verdict_v4.schema.json`) -> `v5` (`sut_verdict_contract_v5.schema.json`) | Every `v4.action` (`8` values) is a strict subset of `v5.gate_action` (`11` values); identical `confidence` regex `^(0(\.\d{1,6})?\|1(\.0{1,6})?)$` | **PASS** | Exact subset + regex equality asserted |
| `v1` (`cve_blind_packet_v1` <-> `cve_reviewer_response_v1`) | Shared `schema_version == "1.0.0"`, `cot_tokens_exposed == 0`, 64-hex JCS hash linkage | **PASS** | `blind_packet_n24.json` validates with `0` errors; extra `stratification_summary` keys rejected |
| `v1` (`plm_vault_contract_v1.schema.json`) | `run_plm_vault_benchmark()` validates with `0` errors; extra `per_query_audit` keys rejected | **PASS** | Enforced with `additionalProperties: false` |
| `v3` (`bench_v3_schema.json`) <-> `L5` / `L6` Exporters | Live `export_l5_manifest_v3()` & `export_l6_manifest_v3()` conformance | **DRIFT FLAGGED** | `L5` omits `independent_oracle.reference_outputs` & adds `corpus`/`corpus_jcs_sha256`/`excluded_live_models`/`max_live_budget_eur`; `L6` emits `"split": "holdout"` (vs `"shadow_holdout"`) & adds `canonical_tool_licenses`/`gpl_runtime_linked`/`attack_family`/`vector_name` |

---

## 3. Pillar 2 — Bit-for-Bit Determinism Verification (2 Independent Subprocesses, `PYTHONHASHSEED=1` vs `42`)

To guarantee true process-level determinism (catching hidden `set` iteration order, hash randomization, and wall-clock leaks) without concurrent filesystem races from sibling workspace tasks, all 5 CLI entry points and all 26 `B1`–`B5` + `L1`–`L6` generators were executed twice in isolated fresh Python subprocesses (`PYTHONDONTWRITEBYTECODE=1`, Run 1 with `PYTHONHASHSEED=1` vs Run 2 with `PYTHONHASHSEED=42`) on an immutable snapshot of the repository. Every payload was parsed with strict `parse_float` rejection and hashed using RFC-8785 JCS (`canonical_jcs_bytes` / `sha256_jcs`).

### 3.1 CLI Dual-Run Determinism Matrix (`5/5` Bit-for-Bit Identical)

| CLI Command | Exit Codes `(R1, R2)` | Raw Stdout Identical | RFC-8785 JCS Identical | Verified RFC-8785 JCS SHA-256 (Run 1 == Run 2) |
| :--- | :---: | :---: | :---: | :--- |
| `ebench verify-eig` | `(0, 0)` | **True** | **True** | `fc6f4a1cf581ed4217eb8a10702523e860538cfe082c7a23592886a2050692f2` |
| `ebench audit-repo .` | `(0, 0)` | **True** | **True** | `04e5c96b387a59c52a870335ca0ac06b0d456ec3aeba358fef2e88c0e9eea038` |
| `ebench audit-repo tools` | `(0, 0)` | **True** | **True** | `1d50cba5391f8268a908034a11f0315150ff253bfaf20125e6d2dffe07ba6219` |
| `ebench release-gate-rc1` (strict) | `(1, 1)` | **True** | **True** | `5671ea005e6e435d9679cd3e2f264362892cc48dde34ceb59c898f11c42bf1eb` |
| `ebench release-gate-rc1 --skip-committed-disk-parity` | `(0, 0)` | **True** | **True** | `80c0cd659775f9f26fa27b46e93f18708d20158f5720c5845208fa8093774a8e` |

*(Operational Note: Running `ebench verify-eig` in a live directory while external processes concurrently create new `src/*.py` files naturally changes the `EIG-01`/`EIG-02` scanned file set between runs; on an immutable tree, `verify-eig` is 100% bit-exact across `PYTHONHASHSEED=1` and `PYTHONHASHSEED=42`.)*

### 3.2 Suite Generator Dual-Run Determinism Matrix (`26/26` Bit-for-Bit Identical)

| Suite / Generator Target | Match (`R1 == R2`) | Canonical JCS Bytes | Verified RFC-8785 JCS SHA-256 (Run 1 == Run 2) |
| :--- | :---: | :---: | :--- |
| `b1` (`generate_b1_dataset`) | **True** | `102,751` | `1ebe455026f7aa5e08f08b5e2013251cfff648eb6b2b600c9bc600681e92f63a` |
| `b2` (`generate_b2_dataset`) | **True** | `67,914` | `296d9b557b1897c282917b41f26606aa36b6f89a2dd76c3b3a61cb5628e95d89` |
| `b3` (`verify_extracted_field` vectors) | **True** | `308` | `d54f43953376814e3db698fc9b25087d8ed6478d0c680a3b84e7d6f92efb3005` |
| `b4` (`NAFEMS` + `evaluate_b4_solver_gates`) | **True** | `252` | `815fcf4a97bc45b223d0b490b48d563b5b8748ce8653bf9bf21f245982feee73` |
| `b5_fem` (`run_b5_fem_suite`) | **True** | `31,160` | `b268969f7338abcaf1dbbe8e3d1095b4184796ea369107bc309d1acb123d47ef` |
| `b5_fem_v2` (`run_b5_fem_v2_parity_suite`) | **True** | `9,136` | `2e67f33e432b7ce47cea5231d4a996c2e485b65247778dfcd069ed47b11403b6` |
| `b5_rotor` (`build_b5_rotor_public_manifest`) | **True** | `356,506` | `dbd1b3e83af8293682faf8e50f369ef226bc6c229c6bb2369784e4b29b7d8a5d` |
| `b5_comp` (`generate_b5_comp_dataset`) | **True** | `208,106` | `76b78b456749f3bebad54a38e3e0f23f68a66d03116e340dcf298d913adbd99f` |
| `b5_comp_v2` (`generate_b5_comp_v2_dataset`) | **True** | `194,820` | `e9ca0e0ae301b2c819966792d329a31f07d062a28b33ef1602b9add2133a1252` |
| `b5_fatigue` (`generate_b5_fatigue_dataset`) | **True** | `253,781` | `09f240a522312bd2d0d540b9c07137d6149d9c6209c36c5f3020ad99b0736a09` |
| `b5_units` (`generate_b5_units_dataset`) | **True** | `93,066` | `1da7d82d67c25612d4ef7e10f575290e2b730c4c0bfbb16ef239dabfe1580580` |
| `b5_hard_rotor` (`build_b5_hard_rotor_public_manifest`) | **True** | `13,582` | `61d8fbb769ae92377706a35ac9eacaccab99cfaa03ee5f590285b4d7d132bed2` |
| `b5_hard_fuselage` (`generate_b5_hard_fuselage_dataset`) | **True** | `101,449` | `70b26971375416ed74a27d9ab672c2a7d2cbfe7bf7e2aa1b9f1380e889afe66b` |
| `b5_hard_lug` (`build_swarm3_public_manifest`) | **True** | `15,159` | `dafb314a7c620b077b89d0def94975fcbdfac06073b6be7ce0c76a3c1859f576` |
| `b5_hard_comp_bonded` (`build_swarm4_public_manifest`) | **True** | `19,134` | `5d9282d35eef1061fd9a20a27163c25f55d9868f6be09d583f6015b42f99e1d7` |
| `b5_hard_gearbox` (`build_swarm7_public_manifest`) | **True** | `4,641` | `bc27b4f8f704240d849cb6cdd3dade590ab4f0abe06415689aaabf30c7897d80` |
| `b5_hard_flight_controls` (`build_swarm8_public_manifest`) | **True** | `12,622` | `6e80de0612a239afbb36fc871a5623336d3c7d78e3f526adf4d78b97665a58e0` |
| `b5_hard_evtol` (`build_swarm9_public_manifest`) | **True** | `12,762` | `f3a82090510fb62d7089b04b1ece12f977b4de4ba3386359d38df76315983e89` |
| `b5_hard_multiphysics` (`build_swarm10_public_manifest`) | **True** | `72,613` | `487e9a414e59d024bc8136b9e415e5d1a495548c14a1b90e2a12f37e18405046` |
| `l1_input` (`generate_l1_v2_input_seeded_cases`) | **True** | `69,188` | `d36db3484e6100ce1d601e0c66484b9043612ff335d111bcd0b138ed2211eeb9` |
| `l1_replay` (`generate_l1_v2_output_seeded_replay_cases`) | **True** | `33,999` | `f2262a661f318b8f1dd30ddd841c0545619da3ddcb2f4591f5c670033790b76c` |
| `l2` (`build_l2_v2_dataset`) | **True** | `49,833` | `6304e92d82af2ae67ce6c1d7f87e9868b23d427edafb32005b10a15d59cf35fe` |
| `l3` (`generate_l3_v2_dataset`) | **True** | `76,366` | `ee2dbb7761bf9eb849497d2da1990a8e97d76e27d3892386829fcaa1f41616f4` |
| `l4` (`generate_l4_v2_powered_dataset`) | **True** | `257,702` | `41c1f0d28411000cc2d3cb188cf08c92979b13ee109b24049191510c8faf40db` |
| `l5` (`generate_l5_normative_powered_dataset`) | **True** | `582,345` | `814672ca91047a21e4e481f8a4e5db7295d4281d75e75d6e37961dc7877badae` |
| `l6` (`generate_l6_powered_dataset`) | **True** | `618,615` | `2f9d909a33fc88b33e82316b330900bb19dc214a960ae80ea80dabb4da8fa926` |

---

## 4. Pillar 3 — Supply-Chain, License & Verifiable CycloneDX 1.5 SBOM Audit

### 4.1 Runtime Dependency & AST Decoupling Verification

- `pyproject.toml` (SHA-256 `458b5aa5f87741459bb4f1b101f09e70732ae5d8e278c9bbd86a4f7266b99f1a`):
  - `dependencies = []` (**zero** runtime third-party packages).
  - `license = { text = "Apache-2.0" }`, `requires-python = ">=3.12"`.
- Full AST scan across all Python modules in `src/`, `scripts/`, and `tools/`:
  - Non-stdlib runtime imports: **`0`**
  - Forbidden SUT imports (`evidence_kernel`, `evidence_calc`, `evidence_ingest`, `evidence_coverage`, `evidence_eval`, `evidence_domain`, `evidence_api`, `evidence_layer`, `aeroregu`, `evidence_holdout_private`): **`0`**
  - Python `float` literals or `float()` calls in runtime code: **`0`**
- `uv.lock` (SHA-256 `6afe1dcce8aa2ae42665af59fd4ae9cc893240b57936a98cf195b76b6094af84`):
  - `10` locked packages total (`1` editable `evidence-benchmarks` + `9` strictly dev-only packages; `0` GPL/AGPL packages).

### 4.2 Locked Package & External CLI License Inventory

| Component | Locked Version | Scope | Verified SPDX License | Copyleft Class | Primary Lockfile SHA-256 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `evidence-benchmarks` | `0.7.0` | Root (`dependencies=[]`) | `Apache-2.0` | Permissive | Editable (`.`) |
| `pytest` | `9.2.0` | `dev-only` | `MIT` | Permissive | `07acdcf88ec174f907dc01af70bf52d49b014bbab03faeeade31c96b18c2e588` |
| `hypothesis` | `6.177.3` | `dev-only` | `MPL-2.0` | Weak file-level (non-GPL/AGPL) | `3d3f7d1db7df3337449f922e79ec9d6be4cc78a36c5bbf33f6731f80ce2dc988` |
| `ruff` | `0.17.8` | `dev-only` | `MIT` | Permissive | `94fd372d8e90cb23893354cc2225efcc36620659b7ecbb3c993d16c1ef1c0dae` |
| `iniconfig` | `2.3.1` | `dev-only` | `MIT` | Permissive | `9121e2c1fdb355232495be3194c8dfe87ccc2d5dee45947b78e68f499790d7a7` |
| `pluggy` | `1.7.0` | `dev-only` | `MIT` | Permissive | `7dd7b0d8832ba3cb632c306926ded123429211b83641b35dc5c41ad2d34f9bec` |
| `packaging` | `26.4` | `dev-only` | `Apache-2.0 OR BSD-2-Clause` | Permissive | `81383611a09c1bc0b08b76e0fd5829d7c6824c65b27a6aee339da133f4233ea2` |
| `pygments` | `2.21.0` | `dev-only` | `BSD-2-Clause` | Permissive | `2363c69b61c4a97c838da3b130dcd6468f4848992b21a82f2a63ec34377137d9` |
| `sortedcontainers` | `2.4.0` | `dev-only` | `Apache-2.0` | Permissive | `a163dcaede0f1c021485e957a39245190e74249897e2ae4b2aa38595db237ee0` |
| `colorama` | `0.4.6` | `dev-only` (win32 marker) | `BSD-3-Clause` | Permissive | `4f1d9991f5acc0ca119f9d443620b77f9d6b33703e51011c16baf57afb285fc6` |
| `MYSTRAN` | External CLI | `excluded` (CLI boundary) | `MIT` | Permissive (`gpl_runtime_linked=False`) | Out-of-process binary only |
| `CalculiX` | External CLI | `excluded` (CLI boundary) | `GPL-2.0-only` | Copyleft (`external_cli_subprocess_only`, `gpl_runtime_linked=False`) | Out-of-process binary only |
| `gmsh` | External CLI | `excluded` (CLI boundary) | `AGPL-3.0-or-later` | Strong Copyleft (`external_cli_subprocess_only`, `gpl_runtime_linked=False`) | Out-of-process binary only |

- **Undeclared Dev Dependency Finding (`BLOCKER-SC-01`):** `jsonschema` (`MIT`, verified `4.26.0` in audit environment) is imported unconditionally by `tests/test_cve_calibration.py:12`, `tests/test_drawing_ir_verifier.py:26`, `tests/test_shadow_manifest_oracle002.py:11`, and `tests/test_swarm22_v1_release_contracts.py` but is omitted from `pyproject.toml [project.optional-dependencies].dev` and `uv.lock`. Add `"jsonschema>=4.23.0"` to `dev` and run `uv lock` before tagging `v1.0.0`.
- **Verifiable CycloneDX 1.5 JSON SBOM:** Saved at `docs/SWARM22_CYCLONEDX_SBOM_V1.json` (`0` JSON floats, deterministic UUIDv5-style serial derived from core JCS digest):
  - `sbom_core_jcs_sha256`: `b5c359b6d68c0a377164926b9ce0ae30e456f001b0680fc94d6231980e5a18e8`
  - `sbom_full_jcs_sha256`: `b0d13a50850779720a0363c273f0c032401b88d4e6b989bf57f25b18dd7b29dc`
  - File SHA-256: `eb14532e9eeaa93d4e47caf7fc3e1ab7c501c64f2cc5f5612ece2f0c21e3629e`

---

## 5. Pillar 4 — Documentation/CLI Drift, Test Hygiene & Hypothesis `derandomize=True` Audit

### 5.1 Documentation, README, CLI Help & CI Drift Inventory

| Surface | Observed State | Drift / Gap vs `v1.0.0` Readiness |
| :--- | :--- | :--- |
| Version strings | `README.md` (`v0.6.0`), `pyproject.toml` & `__init__.py` (`0.7.0`), GitHub `c0bfeb0` (`0.8.0`) | Three-way version drift; synchronize to `1.0.0` upon release cut |
| `README.md` CLI docs | Documents `5` of `24` `ebench` subcommands (`run-all`, `run-b5-fem`, `verify-eig`, `audit-repo`, `replay-audit`) | Missing `19` subcommands (`cegis`, `export-manifests`, `run-e2e`, `hash-tree`, `cve-calibrate`, `seal-shadow`, `verify-shadow`, `audit-fem`, `run-b5-fem-v2`, `run-b5-rotor`, `run-b5-comp`, `run-b5-comp-v2`, `run-b5-fatigue`, `power-stability`, `export-power-v2`, `run-l4-v2`, `s38-campaign`, `paired-diff`, `release-gate-rc1`) |
| `ebench --help` vs suites | `24` subcommands registered in `src/evidence_benchmarks/cli.py` | Newer suites `l5_normative_rag_redteam`, `l6_crypto_ledger_supplychain`, `b5_units_nist_fuzzer`, and `b5_hard_*` lack CLI subcommands |
| `README.md` schema list | Lists `4` schemas (`bench_v2`, `bench_v3`, `compact_verdict_v4`, `sut_verdict_contract_v5`) | Omits `5` schemas (`cve_blind_packet_v1`, `cve_reviewer_response_v1`, `drawing_ir_v1`, `plm_vault_contract_v1`, `private_shadow_manifest_v1`) |
| `AGENTS.md` | States benchmark scope `B1`–`B4` | Stale vs `B5`, `E2E`, `L1`–`L6`, and `release-gate-rc1` |
| `.github/workflows/ci.yml` | Runs `ruff`, `check_repo_integrity.py`, `pytest`, `ebench run-all` | Missing `ebench verify-eig`, `ebench audit-repo .`, and `ebench release-gate-rc1` |

### 5.2 Hypothesis `derandomize=True` & Flaky Test Remediation

- **AST Audit of all `@given(...)` Hypothesis tests across `tests/`:** Found **12** property tests missing `derandomize=True` across 3 files:
  1. `tests/test_b5_rotor.py` (`3` tests: lines `423`, `441`, `459`) — **PATCHED**
  2. `tests/test_decimal_stats.py` (`1` test: line `47`) — **PATCHED**
  3. `tests/test_interval_and_evalue.py` (`8` tests: lines `76`, `108`, `142`, `173`, `253`, `318`, `432`, `471`) — **PATCHED**
- **Post-Patch Status:** `35/35` (`100%`) of `@given` Hypothesis tests across `tests/` enforce explicit `derandomize=True`, guarded by `tests/test_swarm22_v1_release_contracts.py::test_all_hypothesis_given_tests_enforce_derandomize_true`.
- **Test Float Literal Audit:** All `10` float literals in pre-existing `tests/` (`test_b5_hard_fuselage_msd.py`, `test_cad_design_inspector.py`, `test_decimal_stats.py`, `test_l2_v2_multi_agent.py`, `test_l4_v2_adversarial.py`, `test_plm_vault_evaluator.py`, `test_provenance.py`) were inspected line-by-line and confirmed to be strictly negative-control `pytest.raises(TypeError)` tests proving runtime float rejection. `0` network calls (`urlopen`/`requests`/`httpx`) in any test.

---

## 6. Verbatim Verification Outputs

```text
=== 1. check_repo_integrity.py ===
OK: zero-float and strict SUT-decoupling verified across src/ and scripts/.

=== 2. ebench audit-repo . ===
{
  "compliance_notice": "This tool assists a human reviewer. It does not determine compliance.",
  "target": ".",
  "critical_count": 0,
  "total_findings": 0,
  "findings": []
}

=== 3. ebench audit-repo tools ===
{
  "compliance_notice": "This tool assists a human reviewer. It does not determine compliance.",
  "target": "tools",
  "critical_count": 0,
  "total_findings": 0,
  "findings": []
}

=== 4. ruff check (SWARM-22 files) ===
All checks passed!

=== 5. ruff format --check (SWARM-22 files) ===
4 files already formatted

=== 6. pytest -v tests/test_swarm22_v1_release_contracts.py ===
collected 25 items
tests/test_swarm22_v1_release_contracts.py .........................     [100%]
============================= 25 passed in 35.30s ==============================

=== 7. Extended Schema & Derandomized Hypothesis Suite Run ===
collected 98 items
tests/test_swarm22_v1_release_contracts.py .........................     [ 25%]
tests/test_b5_rotor.py ..............                                    [ 39%]
tests/test_decimal_stats.py ......                                       [ 45%]
tests/test_interval_and_evalue.py ................                       [ 62%]
tests/test_cve_calibration.py ............                               [ 74%]
tests/test_plm_vault_evaluator.py .........                              [ 83%]
tests/test_drawing_ir_verifier.py ...........                            [ 94%]
tests/test_shadow_manifest_oracle002.py .....                            [100%]
======================== 98 passed in 98.59s (0:01:38) =========================
```

---

## 7. SWARM-22 Deliverable File SHA-256 Manifest

| Path (relative to `evidence-benchmarks` repo root) | Bytes | SHA-256 |
| :--- | :---: | :--- |
| `docs/SWARM22_CYCLONEDX_SBOM_V1.json` | `11032` | `eb14532e9eeaa93d4e47caf7fc3e1ab7c501c64f2cc5f5612ece2f0c21e3629e` |
| `tests/test_swarm22_v1_release_contracts.py` | `22670` | `abdcdf6fcb43a3bdee98eee3efceadcc23d3bdb199d5a3f1e5dfb3962d78fa7f` |
| `schemas/bench_v2_schema.json` | `2063` | `694248cac913422f89976ad70887736fa25a5a2b6af8f80565295c28d38d174b` |
| `schemas/bench_v3_schema.json` | `3292` | `adae5ed13aaf5a669e29287a65d141e89199d0e36b6fbccb4b589feb1166ced4` |
| `schemas/cve_blind_packet_v1.schema.json` | `3152` | `bb167f03f487dec95f1606b56ce8c243dd6c474ccc3bc1e0f265ef72a27cdabb` |
| `schemas/plm_vault_contract_v1.schema.json` | `7804` | `5334798bd4af64d591466bb7372c69034b20e3ef97bba5e0607394eed1f31da2` |
| `tests/test_b5_rotor.py` | `25135` | `85491e740bcb53c63e7a7f04ad1eddcfb013dd7ba6fb9b842f04a284e2dba04d` |
| `tests/test_decimal_stats.py` | `6163` | `fbd616ac04df2451ba2d4eed66091cd21d7c0f1b5a4927e12784378b8e9cbd15` |
| `tests/test_interval_and_evalue.py` | `20961` | `6623887ce54bc58fa309876f8b0918b9f01d03fb5d18f7e185f94450c99e29eb` |

*(Compliance Notice: This tool assists a human reviewer. It does not determine compliance.)*
