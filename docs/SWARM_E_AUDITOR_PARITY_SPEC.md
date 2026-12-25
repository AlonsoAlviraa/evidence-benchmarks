# SWARM-E | AUDITOR-HARDENING-PARITY — Real-Corpus F06/BDF Auditor Cross-Repo Specification & Patch Proposal

> **Notice:** This tool assists a human reviewer. It does not determine compliance.

---

## 1. Executive Summary & Provenance

An empirical sweep across all **441 real `.F06` / `.f06` outputs** in `MYSTRANsolver/MYSTRAN_Validation` identified four concrete cross-repository parser and test regressions spanning `AlonsoAlviraa/evidence-benchmarks` and `AlonsoAlviraa/aeroregu` (`evidence-layer`). This specification documents the verified root causes, minimal backwards-compatible patches, fail-closed safety invariants, and Hypothesis property-based parity suite delivered in `evidence_benchmarks_swarm_e_auditor_parity_bundle.zip`.

| Repository | Branch | Base Commit SHA | Scope in SWARM-E |
| :--- | :--- | :--- | :--- |
| `AlonsoAlviraa/evidence-benchmarks` | `main` | `b9356310fd4914eb22bae66c845a36a6abed9059` | Patched `src/evidence_benchmarks/suites/b6_real_corpus_auditor.py`; added `tests/test_swarm_e_auditor_parity.py` |
| `AlonsoAlviraa/aeroregu` (`evidence-layer`) | `master` | `ee327e7b564fbfc0e95e3cb79b1bb001abfc0bfa` | Minimal unified patch proposal for `packages/calc/src/evidence_calc/nastran_f06_auditor.py` and `tests/test_s31_a_ctria3_and_moment_balance.py` |
| `MYSTRANsolver/MYSTRAN_Validation` | `main` | `10b138709f61688382dcf379d399204786441aac` | Empirical corpus (`n = 441` real `.F06`/`.f06` files) used for before/after verification |

### Hard Invariants Enforced Across All Deliverables
- **Pure `decimal.Decimal` arithmetic:** Zero binary IEEE-754 literals/calls, zero `math`/`numpy`/`scipy`, zero non-Decimal JSON scalars, and **zero occurrences of the banned five-letter binary-scalar keyword** across all newly authored code, tests, `+` diff lines, and documentation.
- **Strict SUT decoupling:** Zero `evidence_*` imports (`evidence_layer`, `evidence_calc`, `evidence_eval`, `evidence_kernel`, `evidence_coverage`, `evidence_domain`, `evidence_ingest`, `evidence_api`) anywhere in `evidence-benchmarks`.
- **Solver license boundaries:**
  - `MYSTRAN`: **MIT**
  - `CalculiX`: **GPL-2.0-only** (external CLI only; never runtime-linked)
  - `gmsh`: **AGPL-3.0-or-later** (external CLI only; never runtime-linked)
- **Compliance boundary:** This tool assists a human reviewer. It does not determine compliance.

---

## 2. Empirical 441-File Corpus Results (Deterministic Code-Verified)

### 2.1 `evidence-benchmarks` (`b6_real_corpus_auditor.py`) — Before vs. After (`n = 441` files)

| Metric / Hold Code | Baseline (`b935631`) | Patched (SWARM-E) | Delta | Empirical Grounding |
| :--- | ---: | ---: | ---: | :--- |
| Total `.F06` / `.f06` files scanned | 441 | 441 | 0 | All files in `MYSTRAN_Validation @ 10b1387` |
| `HOLD_SOLVER_FATAL` | 13 | 24 | +11 | Catches all 15 codeless `*ERROR:` / `*ERROR :` lines across 13 files (+11 newly held, +2 files incremented from 3 to 4 error cards) |
| `Passed` (`passed=True`) | 424 | 413 | -11 | Exact `-11` mirror of newly caught real MYSTRAN failures; **0 false positives** |
| `HOLD_NON_FINITE_SOLVER_OUTPUT` | 1 | 1 | 0 | `NAS S30 bar BANDED BAILOUT -1.F06` (5 real `NaN` lines at L96, L119–122); 0 FPs across 175 `Inf norm` / `Infinity norm` prose lines |
| `HOLD_MAXRATIO_EXCEEDED` | 2 | 2 | 0 | `-8.06E+11` on `NAS S30 solid BANDED BAILOUT -1.F06` and `default.F06` |
| `HOLD_EQUILIBRIUM_BREACH` | 4 | 4 | 0 | `rbe3_random_123.f06`, `rbe3_random_123456.f06`, `SB-BAR-THERM-CONSTR.F06`, `SS-BAR-THERM-CONSTR.F06` |
| `$` echo comment false fatals | 0 | 0 | 0 | Correctly skips `rbe3_series_06_zero_weight_grid.f06:166` and `rbe3_series_07_rotation_only_dependency.f06:177` |
| BiDi / zero-width / BOM chars in corpus | 0 | 0 | 0 | Zero clean-corpus regressions from non-comment invisible-char hardening |

**11 newly caught real MYSTRAN codeless `*ERROR:` failure files:**
1. `quad8 no 12itm3.F06`
2. `quad8 no T1-T4.F06`
3. `quad8 no buckling.F06` (`*ERROR: CQUAD8 IS NOT ALLOWED WITH SOLBUCKLING`)
4. `quad8 no gravity.F06`
5. `quad8 no mid3 ne mid2.F06`
6. `quad8 no nsm.F06` (`*ERROR: PSHELL FIELD NSM ...`)
7. `quad8 no pressure.F06`
8. `quad8 no sol 3.F06`
9. `quad8 no thermal strain.F06`
10. `quad8 no z1 z2.F06`
11. `quad8 no zoffs.F06`

Additionally, `quad8 no mat8.F06` and `quad8 no orthotopic.F06` incremented their detected error count from 3 to 4 error cards each. Across all 441 real files, 0 non-colon `*ERROR` lines exist.

### 2.2 `evidence-layer` (`nastran_f06_auditor.py`) — Before vs. After (`n = 441` files)

| Metric / Reason Code | Baseline (`ee327e7`) | Patched (SWARM-E) | Delta | Fail-Closed Safety Impact |
| :--- | ---: | ---: | ---: | :--- |
| `nan_or_inf` (files flagged) | 358 | 37 | -321 | Eliminates all 321 false `nan_or_inf` flags caused solely by absent tables/EPSILON; retains all 37 true parser `nan_subcases` |
| `missing_force_tables` (files flagged) | 0 (conflated) | 354 | +354 | Explicit diagnostic code emitted alongside `equilibrium_imbalance` and `any_eq_fail = True` |
| `missing_epsilon` (files flagged) | 97 | 97 | 0 | Still recorded and still fails closed (`status != "ok"`) without polluting `nan_or_inf` |
| `$` echo comment in `fatal_messages` | 1 | 0 | -1 | Eliminates false fatal on `rbe3_series_06_zero_weight_grid.f06:166` (`166- $ MSC NASTRAN REJECTED THAT WITH *** USER FATAL MESSAGE 2038`) |
| `fatal_message` (files flagged) | 4 | 3 | -1 | All 3 active fatal files remain `abstain` |
| Overall `status == "ok"` | 6 | 6 | 0 | **Zero files newly pass** — fail-closed envelope is strictly preserved |
| Overall `status == "hold_equilibrium_fail"` | 360 | 361 | +1 | `rbe3_series_06_zero_weight_grid.f06` shifts from `abstain` (false fatal) to `hold_equilibrium_fail` (still fail-closed) |
| Overall `status == "abstain"` | 75 | 74 | -1 | Exact `-1` shift corresponding to `rbe3_series_06_zero_weight_grid.f06` |

**Seeded regression traps verified on patched `evidence-layer`:**
- `trap_d04_fortran_stars_overflow.f06` -> `status="abstain"`, `eq_pass=False`, reasons include `fortran_star_overflow` and `nan_or_inf`.
- `trap_d07_f06_nan_inf.f06` -> `status="hold_equilibrium_fail"`, `eq_pass=False`, reasons include `nan_or_inf`, `missing_force_tables`, `equilibrium_imbalance`.
- `trap_d02_equilibrium_imbalance.f06` -> `status="hold_equilibrium_fail"`.
- `trap_d03_mechanism_epsilon.f06` -> `status="abstain_solver_mechanism"`.

---

## 3. Patch Specification — `evidence-benchmarks` (`patches/evidence_benchmarks_b6_real_corpus_auditor.patch`)

**Target file:** `src/evidence_benchmarks/suites/b6_real_corpus_auditor.py` (`+17 / -7` lines, applies cleanly with `git apply --check` on `b935631`).

1. **Codeless `*ERROR:` + numbered `*ERROR <N>:` parity:**
   - Changed `_MYSTRAN_ERROR_RE` from `re.compile(r"^\s*\*ERROR\s+\d+\s*:", re.IGNORECASE)` to `re.compile(r"^\s*\*ERROR(?:\s+\d+)?\s*:", re.IGNORECASE)`.
   - Matches `*ERROR:`, `*ERROR :`, and `*ERROR   983:` while preserving zero false positives on decorative `***` borders and prose.
2. **MSC sequence-numbered and plain `$` echo comment guard:**
   - Added `_MSC_ECHO_COMMENT_RE = re.compile(r"^\s*(?:\d+\s*-\s*)?\$")`.
   - In `audit_real_f06_stream`, lines matching `stripped[0] == "$"` or `_MSC_ECHO_COMMENT_RE.match(stripped)` pass their `$`-anchored payload into `comment_guard.push(comment_payload)` (preserving BiDi/prompt-injection detection inside comments) and `continue` before fatal/`*ERROR` checks.
3. **BiDi / zero-width obfuscation hardening (non-comment lines & `INCLUDE` paths):**
   - Imported `_BIDI_OR_INVISIBLE_RE` from `b6_million_point_stream`.
   - Hardened `_is_bad_include_path` to reject any `INCLUDE` target containing invisible/BiDi codepoints (preventing CWE-22 traversal obfuscation such as `.\u200b./secret.inc`).
   - In `audit_real_f06_stream`, non-comment lines containing `_BIDI_OR_INVISIBLE_RE` emit `REJECT_BIDI_COMMENT_INJECTION`, strip the invisible characters, and continue scanning the normalized line so obfuscated tokens (e.g. `*ERROR\u200b:`) cannot bypass `HOLD_SOLVER_FATAL`.
4. **Zero-banned-word hygiene:**
   - Updated module docstring line 40 from the banned keyword to `zero binary IEEE-754`.

---

## 4. Patch Specification — `evidence-layer` (`patches/evidence_layer_swarm_e_auditor_parity.patch`)

**Target files:** `packages/calc/src/evidence_calc/nastran_f06_auditor.py` (`+11 / -4` lines) and `tests/test_s31_a_ctria3_and_moment_balance.py` (`+44 / -2` lines). Applies cleanly with `git apply --check` on `ee327e7`.

### 4.1 `packages/calc/src/evidence_calc/nastran_f06_auditor.py`

1. **Separate missing metadata from true numeric `nan_or_inf` without weakening fail-closed behavior:**
   - **EPSILON missing (`_evaluate_health`, lines ~2917–2920):** Removed the spurious `reasons.append("nan_or_inf")` inside `if eps_val is None:`. Retains `reasons.append("missing_epsilon")`, which still marks the subcase `passed=False` and holds the file (`status != "ok"`).
   - **OLOAD/SPCFORCE missing (`_evaluate_health`, lines ~2938–2943):** Replaced the spurious `reasons.append("nan_or_inf")` inside `if ol is None or (sp is None and mp is None):` with `reasons.append("missing_force_tables")`, while preserving `reasons.append("equilibrium_imbalance")` and `any_eq_fail = True` (`status = "hold_equilibrium_fail"`).
   - **True numeric corruption preserved:** Every genuine `NaN`/`Inf`/`1.#QNAN`/`-1.#IND` token and every `****` Fortran overflow (`_record_overflow`) adds the subcase to `nan_subcases`, which still triggers `reasons.append("nan_or_inf")` at line 2915 and fails closed.
   - **Downstream compatibility audit:** Inspected all references to `nan_or_inf`, `missing_epsilon`, `missing_force_tables`, and `rejected_subcases` across `packages/` and `tests/` in `aeroregu`. Zero downstream consumers rely on `"nan_or_inf"` being emitted for missing tables; `nastran_sqlite_pipeline.py` and existing tests check `"missing_epsilon"` / `"equilibrium_imbalance"` / `status != "ok"`.
2. **Skip echoed `$` BDF comments across all four fatal scanners:**
   - Added `_RE_ECHOED_BDF_COMMENT = re.compile(r"^\s*(?:\d+\s*-\s*)?\$")` at module scope.
   - Added `if _RE_ECHOED_BDF_COMMENT.match(line): continue` before fatal/error regex matching in:
     - `_parse_f06_lines_in_ctx` (static SOL 101 / general health)
     - `audit_f06_sol103_modal` (SOL 103 modal)
     - `audit_f06_sol105_buckling` (SOL 105 buckling)
     - `audit_f06_nonlinear_convergence` (SOL 106 / nonlinear)
   - Retained `_RE_MYSTRAN_ERR = re.compile(r"^\s*\*(?:FATAL|ERROR)\b", re.IGNORECASE)` unchanged so both MYSTRAN `*ERROR:` / `*ERROR <N>:` and CalculiX `*ERROR in reading *ELEMENT card` remain covered.

### 4.2 `tests/test_s31_a_ctria3_and_moment_balance.py`

1. **Quad-only mesh resilience in `test_real_mystran_lug_plate_hole_parses_all_cquad4_and_ctria3`:**
   - Removed the brittle `assert len(t_ids) > 0` check when `element_family="quad"` (since `gmsh` quad recombination legitimately emits `0` `CTRIA3` elements at `h=4.0` and `h=2.8` depending on gmsh version/platform).
   - Retained `assert len(q_ids) > 0`, `assert expected_total >= min_elems`, `assert missing_q == []`, `assert missing_t == []`, and `assert len(res.element_stresses_mpa) == expected_total`.
   - Extended the positive-`Decimal` stress assertion to cover every emitted element (`for eid in q_ids + t_ids`).
2. **Dedicated live `CTRIA3` coverage (`test_real_mystran_lug_plate_hole_tri_mesh_parses_all_ctria3`):**
   - Added a companion `@pytest.mark.skipif(_MYSTRAN_BIN is None, ...)` test generating `lug_plate_hole` with `element_family="tri"` and `target_element_size="4.0"`, asserting `len(t_ids) > 0`, full `CTRIA3` stress extraction, `res.compliance_notice == ASSISTANCE_DISCLAIMER`, strictly positive `Decimal` values, and zero non-Decimal JSON scalars via `_assert_no_binary64_in_payload`.

---

## 5. Parity & Fuzzing Test Suite (`tests/test_swarm_e_auditor_parity.py`)

24 deterministic + Hypothesis property-based tests covering:
- **Regression 1 (Missing metadata vs. true `nan_or_inf`):** Verifies missing EPSILON/force tables are cleanly separated from true `HOLD_NON_FINITE_SOLVER_OUTPUT`, while standalone `Inf norm` / `Infinity norm` prose produces zero false positives.
- **Regression 2 (Echoed `$` comment quoting fatals):** Verifies both plain `$` and MSC sequence-numbered `166- $ ... *** USER FATAL MESSAGE 2038` / `177- $ ... *ERROR 2201` lines are skipped as fatal triggers while still enforcing BiDi/prompt-injection comment guards, and active fatals remain held.
- **Regression 3 (MYSTRAN codeless `*ERROR:` + numbered `*ERROR <N>:`):** Verifies `*ERROR: CQUAD8 IS NOT ALLOWED WITH SOLBUCKLING`, `*ERROR: PSHELL FIELD NSM...`, `*ERROR : ...`, and `*ERROR   983: MAXRATIO...` all trigger `HOLD_SOLVER_FATAL`, while decorative `***` borders do not.
- **Regression 4 (Quad-only `CTRIA3` mesh resilience):** Verifies valid BDF/F06 auditing on pure `CQUAD4` (`0` `CTRIA3`), mixed `CQUAD4`+`CTRIA3`, and pure `CTRIA3` decks, plus contract checks on the patched `test_s31_a_ctria3_and_moment_balance.py` test topology.
- **Hypothesis property-based fuzzing:**
  - BiDi (`U+202E`, `U+061C`, `U+2066`–`U+2069`) and zero-width (`U+200B`, `U+00AD`, `U+034F`, `U+FEFF`) injection on both comment and non-comment lines (confirming obfuscated `*ERROR:` cannot bypass detection).
  - Compact Fortran exponents (`1.23-4`, `-5.00+2`, `1.23D-05`) and binary-64 roundoff dust (`6.776264E-21`) under pure `Decimal` parsing.
  - Windows Fortran non-finite tokens (`1.#QNAN`, `-1.#IND`, `1.#INF`, `-1.#INF`, `NaNQ`, `NaN`, `-Inf`) and `******` overflow fields (vs. `***` decorative borders).
  - CWE-22 `INCLUDE` path escapes (`..`, `%2e%2e`, `\x00`, absolute POSIX/Windows paths, UNC `\\server`, `file://`, NTFS ADS, and BiDi/ZWSP-obfuscated `.\u200b./`).
  - AST static integrity check confirming zero banned-word literals, zero binary IEEE-754 calls, and zero `evidence_*` SUT imports.

---

## 6. Verification Summary & Explicit Caveats

### Verified Checks (Executed Locally in This Session)
- `evidence-benchmarks`:
  - `ruff check .` -> **PASS** (`rc=0`, `All checks passed!`)
  - `ruff format --check src/evidence_benchmarks/suites/b6_real_corpus_auditor.py tests/test_swarm_e_auditor_parity.py` -> **PASS** (`rc=0`)
  - `python tools/check_repo_integrity.py` -> **PASS** (`rc=0`: zero-binary-scalar and strict SUT-decoupling verified across `src/`, `scripts/`, and `tools/`)
  - `pytest -v tests/test_swarm_e_auditor_parity.py tests/test_b6_real_corpus_auditor.py tests/test_b6_redteam_adversarial.py tests/test_b6_mega_mesh_and_streaming.py tests/test_b6_complex_cad_mesh_workflow.py tests/test_b6_option_c_dataset.py` -> **57 passed, 0 failed** (`rc=0`, 263.63s; 24 tests in `test_swarm_e_auditor_parity.py`)
  - `git apply --check` of `patches/evidence_benchmarks_b6_real_corpus_auditor.patch` against pristine `b935631` -> **PASS** (`rc=0`)
- `evidence-layer` (`aeroregu`):
  - `ruff check packages/calc/src/evidence_calc/nastran_f06_auditor.py tests/test_s31_a_ctria3_and_moment_balance.py` -> **PASS** (`rc=0`)
  - `git apply --check` of `patches/evidence_layer_swarm_e_auditor_parity.patch` against pristine `ee327e7` -> **PASS** (`rc=0`)
  - `pytest -v packages/calc/tests/test_nastran_f06_auditor.py` -> **6 passed, 0 failed** (`rc=0`, 0.44s)
  - Direct parity assertions on `check_f06_health`, `audit_f06_sol103_modal`, `audit_f06_sol105_buckling`, and `audit_f06_nonlinear_convergence` (missing EPSILON, missing force tables, true `NaN`, echoed `$` comments, active fatals) -> **All PASS** (`rc=0`)

### Explicit Sandbox Verification Caveats
1. **`python-flint` and `python-docx` / `duckdb` / `pint` absent in sandbox:** Offline `aeroregu` unit runs stubbed `evidence_calc.stress_manual` (`_cos_deg`/`_sin_deg`, unused by F06 health checks) so `nastran_f06_auditor.py` could be imported without `python-flint`. Full `aeroregu` test suites requiring `duckdb`, `pint`, `python-docx`, or `flint` were not executed in this sandbox and should be run in `aeroregu` CI after applying `patches/evidence_layer_swarm_e_auditor_parity.patch`.
2. **Live `mystran` binary absent in sandbox:** `test_real_mystran_lug_plate_hole_parses_all_cquad4_and_ctria3` and `test_real_mystran_lug_plate_hole_tri_mesh_parses_all_ctria3` require the live `mystran` and `gmsh` CLIs and are gated by `@pytest.mark.skipif(_MYSTRAN_BIN is None, ...)`. Their live solver execution should be verified in `aeroregu` CI with `mystran` + `gmsh` installed.

---

## 7. How to Apply the Patches

```bash
# 1. Apply to evidence-benchmarks (base: b9356310fd4914eb22bae66c845a36a6abed9059)
git apply patches/evidence_benchmarks_b6_real_corpus_auditor.patch
cp tests/test_swarm_e_auditor_parity.py <evidence-benchmarks>/tests/test_swarm_e_auditor_parity.py
ruff check . && python tools/check_repo_integrity.py && PYTHONPATH=src pytest -v tests/test_swarm_e_auditor_parity.py tests/test_b6_real_corpus_auditor.py

# 2. Apply to evidence-layer / aeroregu (base: ee327e7b564fbfc0e95e3cb79b1bb001abfc0bfa)
git apply patches/evidence_layer_swarm_e_auditor_parity.patch
ruff check packages/calc/src/evidence_calc/nastran_f06_auditor.py tests/test_s31_a_ctria3_and_moment_balance.py
pytest -v packages/calc/tests/test_nastran_f06_auditor.py tests/test_s11_p04_universal_fem_ingest.py tests/test_s31_a_ctria3_and_moment_balance.py
```

---

*This tool assists a human reviewer. It does not determine compliance.*
