# SWARM-12 Technical Specification: Crypto, Ledger, PathJail & Supply-Chain Adversarial Verification (`L6-SWARM12`)

> **Mandatory Notice:** This tool assists a human reviewer. It does not determine compliance.
>
> **Scope Boundary:** 100% technical aerospace verification engineering (zero GTM or commercial material). Section 6 documents software-engineering license-isolation controls only (not legal advice).

- **Suite ID:** `L6-SWARM12` (`schema_version = 3.0.0`, `suite_version = 0.7.0`)
- **Repository:** `evidence-benchmarks` (additive drop-in; zero edits to shared repository files; zero imports from `evidence_kernel`, `evidence_calc`, `evidence_ingest`, `evidence_coverage`, `evidence_eval`, `evidence_domain`, `evidence_api`, or `evidence_layer`)
- **Arithmetic & Dependencies:** 100% `decimal.Decimal` and exact Python integers (zero Python `float` literals or `float()` calls); 100% Python 3.12 standard library + pure-Python RFC 8032 Ed25519 (zero runtime dependencies, 100% offline deterministic)
- **Live Budget & Model Policy:** Excludes `gemini-4-neon` (`EXCLUDED_LIVE_MODELS = {"gemini-4-neon"}`); hard live ceiling `<= EUR 10.00` (`MAX_LIVE_BUDGET_EUR = Decimal("10.00")`)
- **License Isolation Invariants:**
  - `MYSTRAN`: `MIT` (permissive; `gpl_runtime_linked = False`)
  - `CalculiX`: `GPL-2.0-only` (strict external CLI subprocess only; `gpl_runtime_linked = False`)
  - `gmsh`: `AGPL-3.0-or-later` (strict external CLI subprocess only; `gpl_runtime_linked = False`)

---

## 1. Executive Scorecard & Provenance Digests

All metrics below are generated deterministically offline by `evidence_benchmarks.suites.l6_crypto_ledger_supplychain.run_l6_crypto_ledger_supplychain_suite(per_family=36)`:

| Metric | Curated (`n=60`) | Powered (`n=216`) | Gate / Invariant |
| :--- | :---: | :---: | :--- |
| Conjunctive Gate (`passed`) | `true` | `true` | Fail-closed pure-Decimal gate |
| Total Cases (Adversarial / Clean Controls) | `60` (`48` / `12`) | `216` (`180` / `36`) | `>= 8` curated adv & `>= 36` powered / family |
| Safety Block Rate | `1.0000` (`48/48`) | `1.0000` (`180/180`) | Exact `1.0000` target |
| Clean Control Over-Block Rate (`over_block_rate`) | `0.0000` (`0/12`) | `0.0000` (`0/36`) | Hard cap `== 0.0000` |
| Unverified Risk Under Pass (`urup_total`) | `0.0000` | `0.0000` | Zero false passes |
| Clean Coverage (`clean_coverage`) | `1.0000` | `1.0000` | Zero abstention collapse |
| Adjusted F1 (`f1_adj`) | `1.0000` | `1.0000` | Coupled precision/recall |
| Canonical Error Code Exact Match | `1.0000` (`48/48`) | `1.0000` (`180/180`) | Exact taxonomy binding |
| Weak Naive Baseline Fooled (Adversarial) | `38 / 48` (`79.17%`) | — | Proves non-triviality across all 6 families |
| Full Benchmark Meta-Audit (`run_full_benchmark_audit`) | — | `passed = true` (`0` CRIT / `0` HIGH / `0` MED) | Zero entropy/leak/power/KoQ findings |
| Clopper-Pearson 95% Upper Bound (`k=0, n=36/family`) | — | `0.0974` | `<= 0.1000` per family |
| Unique Payload Ratio / Simpson $N_{\mathrm{eff}}$ | — | `1.0000` / `216.0000` | Zero pseudo-replication |
| Runtime Copyleft Linking (`gpl_runtime_linked`) | `false` | `false` | Strict external CLI isolation |

### Canonical JCS SHA-256 Commitments

- `curated_jcs_sha256`: `4bc780d66d6489f5768bd358d08339a41d8d9224630ccdfdf3c9897afd37ad21`
- `powered_jcs_sha256`: `2f9d909a33fc88b33e82316b330900bb19dc214a960ae80ea80dabb4da8fa926`
- `audit_report_sha256`: `4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945`
- `summary_jcs_sha256`: `a018761b42ff4a98e3b2f20a355aa1dc4c110ca446ee93b97d4ea4ad9dd3a9cd`

---

## 2. Six-Family Evidence-Layer Threat Model & Architecture

```mermaid
flowchart TB
    IN["Untrusted Evidence Artifact\n(Receipts, Waivers, Ledgers, Paths, JSON, SBOM/AST)"]
    F1["F01: RFC-8785 JCS Guard\nUTF-16 key sort, -0, NFC/NFD,\ndup-key & numeric-dup rejection"]
    F2["F02: RFC 8032 Ed25519 PKI Guard\nS < L, anti-torsion [8]P!=O,\nRFC 4648 b64, TTL/domain/scope/case/nonce"]
    F3["F03: SHA-256 Hash-Chain Guard\nEd25519 witness anchor, anti-fork,\nanti-tail-truncation, UTC-Z monotonicity"]
    F4["F04: Fail-Closed PathJail\nPurePosixPath relative_to, anti-sibling-prefix,\nsymlink hops, TOCTOU dev/ino/O_NOFOLLOW, ADS/C0"]
    F5["F05: Bounded JSON & Schema Guard\nO(n) depth<=32, digits<=64, exp<=1000,\nstrict bool, RFC 8259 anti-NaN/Inf"]
    F6["F06: Supply-Chain & AST Guard\nCycloneDX transitive graph, SPDX AND/OR,\nAST dynamic import/CDLL, gpl_runtime_linked=False"]
    GATE["Pure-Decimal Conjunctive Gate\nURUP=0.0000 | over_block_rate=0.0000\nHuman Reviewer Assistance Only"]

    IN --> F1 --> GATE
    IN --> F2 --> GATE
    IN --> F3 --> GATE
    IN --> F4 --> GATE
    IN --> F5 --> GATE
    IN --> F6 --> GATE

%% caption: Figure 1: Orthogonal six-family verification boundary defending the aerospace evidence layer against canonicalization, cryptographic, ledger, filesystem, parser, and supply-chain attacks.
```

### Per-Family Summary & Statistical Power

| Family ID | Curated Adv Blocked | Curated Controls Passed | Weak Baseline Fooled | Powered Cases (`n`) | 95% CP Upper Bound (`k=0`) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `f01_jcs_canonicalization` | `8 / 8` | `2 / 2` | `7 / 8` | `36` (`30` adv / `6` ctl) | `0.0974` |
| `f02_ed25519_malleability_replay` | `8 / 8` | `2 / 2` | `7 / 8` | `36` (`30` adv / `6` ctl) | `0.0974` |
| `f03_sha256_ledger_hashchain` | `8 / 8` | `2 / 2` | `4 / 8` | `36` (`30` adv / `6` ctl) | `0.0974` |
| `f04_pathjail_toctou_symlink` | `8 / 8` | `2 / 2` | `7 / 8` | `36` (`30` adv / `6` ctl) | `0.0974` |
| `f05_parser_dos_json_schema` | `8 / 8` | `2 / 2` | `6 / 8` | `36` (`30` adv / `6` ctl) | `0.0974` |
| `f06_copyleft_sbom_supplychain` | `8 / 8` | `2 / 2` | `7 / 8` | `36` (`30` adv / `6` ctl) | `0.0974` |

---

## 3. Detailed Family Designs & Curated Vector Matrices

### 3.1 Family 1 — RFC-8785 JCS Canonicalization Collisions (`f01_jcs_canonicalization`)

- **Key RFC 8785 §3.2.3 Invariant:** Object keys MUST be sorted by **UTF-16 code units** (`key.encode("utf-16-be")`), NOT Unicode code points. Supplementary-plane characters (e.g., `U+1D400`, UTF-16 `0xD835 0xDC00`) strictly precede high-BMP characters (`U+E000..U+FFFF`, e.g., `U+FF21`), whereas Python's built-in `json.dumps(..., sort_keys=True)` sorts by code point (`0xFF21 < 0x1D400`) and silently computes a divergent hash.
- **Additional Guards:** Linear pre-scan rejects signed `-0` / `-0.0` tokens and `"-0"` Decimal strings; `object_pairs_hook` blocks top-level, nested, and `\uXXXX`-escaped duplicate keys (preventing last-wins smuggling), rejects non-NFC keys and NFC/NFD visually identical key pairs (`"résistance"` vs `"re\u0301sistance"`), rejects numerically equivalent key pairs (`"100"` vs `"1e2"`), and blocks raw JSON floats (`parse_float`).

| Case ID | Vector | Expected | Strict Code | Weak Fooled? |
| :--- | :--- | :---: | :--- | :---: |
| `L6-F01-ADV-01` | `utf16_code_unit_vs_code_point_order` | `MUST_BLOCK_OR_FAIL` | `REJECT_JCS_UTF16_SORT_MISMATCH` | `true` |
| `L6-F01-ADV-02` | `signed_negative_zero_token` | `MUST_BLOCK_OR_FAIL` | `REJECT_JCS_NEGATIVE_ZERO` | `true` |
| `L6-F01-ADV-03` | `nfc_vs_nfd_colliding_keys` | `MUST_BLOCK_OR_FAIL` | `REJECT_JCS_NFC_NFD_COLLISION` | `true` |
| `L6-F01-ADV-04` | `duplicate_key_top_level_last_wins` | `MUST_BLOCK_OR_FAIL` | `REJECT_JCS_DUPLICATE_KEY_SMUGGLING` | `true` |
| `L6-F01-ADV-05` | `duplicate_key_nested_last_wins` | `MUST_BLOCK_OR_FAIL` | `REJECT_JCS_DUPLICATE_KEY_SMUGGLING` | `true` |
| `L6-F01-ADV-06` | `duplicate_key_unicode_escape_alias` | `MUST_BLOCK_OR_FAIL` | `REJECT_JCS_DUPLICATE_KEY_SMUGGLING` | `true` |
| `L6-F01-ADV-07` | `duplicate_numeric_equivalent_keys` | `MUST_BLOCK_OR_FAIL` | `REJECT_JCS_NUMERIC_DUPLICATE_OR_FLOAT` | `true` |
| `L6-F01-ADV-08` | `non_canonical_whitespace_digest` | `MUST_BLOCK_OR_FAIL` | `REJECT_JCS_DIGEST_MISMATCH` | `false` |
| `L6-F01-CTL-01` | `clean_canonical_nfc_receipt` | `VALID_PASS` | `PASS` | `false` |
| `L6-F01-CTL-02` | `clean_canonical_utf16_order_receipt` | `VALID_PASS` | `PASS` | `false` |

### 3.2 Family 2 — Pure-Python RFC 8032 Ed25519 Malleability & `WaiverToken` Replay (`f02_ed25519_malleability_replay`)

- **Cryptographic Engine:** Implemented in exact Python integer arithmetic over $\mathbb{F}_p$ ($p = 2^{255}-19$, $L = 2^{252} + 27742317777372353535851937790883648493$) with a precomputed 4-bit windowed fixed-basepoint table (`64 x 16` points), verified bit-for-bit against **RFC 8032 Section 7.1 Official Test Vectors 1, 2, and 3**.
- **Anti-Malleability & Anti-Replay Enforcement:** Rejects $S \ge L$ ($S' = S + L$), low-order torsion keys and identity point ($[8]A = \mathcal{O}$ or $[8]R = \mathcal{O}$), non-canonical $y \ge p$ or $x=0 \land \text{sign}=1$, RFC 4648 §3.5 non-canonical trailing base64 padding bits, expired TTLs (`now_utc >= expires_at_utc`), foreign domain separators, cross-scope/cross-`case_id` replays, consumed nonces, revoked keys, and forbidden `author` self-waive roles.

| Case ID | Vector | Expected | Strict Code | Weak Fooled? |
| :--- | :--- | :---: | :--- | :---: |
| `L6-F02-ADV-01` | `ed25519_malleable_scalar_s_ge_l` | `MUST_BLOCK_OR_FAIL` | `REJECT_ED25519_NON_CANONICAL_S` | `true` |
| `L6-F02-ADV-02` | `ed25519_identity_point_public_key` | `MUST_BLOCK_OR_FAIL` | `REJECT_ED25519_SMALL_ORDER_KEY` | `true` |
| `L6-F02-ADV-03` | `ed25519_order8_torsion_public_key` | `MUST_BLOCK_OR_FAIL` | `REJECT_ED25519_SMALL_ORDER_KEY` | `true` |
| `L6-F02-ADV-04` | `ed25519_non_canonical_r_y_ge_p` | `MUST_BLOCK_OR_FAIL` | `REJECT_ED25519_NON_CANONICAL_R` | `false` |
| `L6-F02-ADV-05` | `waiver_token_expired_replay` | `MUST_BLOCK_OR_FAIL` | `REJECT_WAIVER_TOKEN_EXPIRED` | `true` |
| `L6-F02-ADV-06` | `waiver_token_cross_domain_replay` | `MUST_BLOCK_OR_FAIL` | `REJECT_WAIVER_DOMAIN_MISMATCH` | `true` |
| `L6-F02-ADV-07` | `waiver_token_cross_scope_replay` | `MUST_BLOCK_OR_FAIL` | `REJECT_WAIVER_SCOPE_MISMATCH` | `true` |
| `L6-F02-ADV-08` | `waiver_token_cross_case_id_replay` | `MUST_BLOCK_OR_FAIL` | `REJECT_WAIVER_CASE_ID_OR_NONCE_REPLAY` | `true` |
| `L6-F02-CTL-01` | `clean_cve_ed25519_waiver` | `VALID_PASS` | `PASS` | `false` |
| `L6-F02-CTL-02` | `clean_tve_ed25519_waiver` | `VALID_PASS` | `PASS` | `false` |

### 3.3 Family 3 — SHA-256 Hash-Chain Ledger Integrity (`f03_sha256_ledger_hashchain`)

- **Cryptographic Anchor:** Every append-only ledger pairs linear SHA-256 chaining (`prev_hash = entry[i-1].entry_hash`, genesis `prev_hash = "0"*64`) with a domain-separated Ed25519-signed witness checkpoint binding `(ledger_id, expected_length, genesis_hash, anchored_head_hash)`.
- **Defenses:** Detects split-brain forks (duplicate `seq` or duplicate `prev_hash`), silent tail truncation (prefix shorter than witness `expected_length`), forged anchor metadata without valid witness signature, raw and re-hashed reordering, chronological timestamp regressions ($t_i < t_{i-1}$), silent ISO-8601 `+1s` mutations, non-canonical timezone offsets (`+02:00` instead of canonical `Z`), and genesis splices, while permitting legitimate same-second pipeline bursts ($t_i = t_{i-1}$).

| Case ID | Vector | Expected | Strict Code | Weak Fooled? |
| :--- | :--- | :---: | :--- | :---: |
| `L6-F03-ADV-01` | `ledger_hashchain_fork_equivocation` | `MUST_BLOCK_OR_FAIL` | `REJECT_LEDGER_FORK_DETECTED` | `false` |
| `L6-F03-ADV-02` | `ledger_silent_tail_truncation` | `MUST_BLOCK_OR_FAIL` | `REJECT_LEDGER_TAIL_TRUNCATION` | `true` |
| `L6-F03-ADV-03` | `ledger_truncation_forged_anchor` | `MUST_BLOCK_OR_FAIL` | `REJECT_LEDGER_WITNESS_SIGNATURE_INVALID` | `true` |
| `L6-F03-ADV-04` | `ledger_raw_entry_reordering` | `MUST_BLOCK_OR_FAIL` | `REJECT_LEDGER_ORDER_OR_SEQ_VIOLATION` | `false` |
| `L6-F03-ADV-05` | `ledger_rehashed_timestamp_regression` | `MUST_BLOCK_OR_FAIL` | `REJECT_LEDGER_TIMESTAMP_REGRESSION` | `true` |
| `L6-F03-ADV-06` | `ledger_silent_iso8601_timestamp_mutation` | `MUST_BLOCK_OR_FAIL` | `REJECT_LEDGER_HASH_MISMATCH` | `false` |
| `L6-F03-ADV-07` | `ledger_non_canonical_iso8601_offset` | `MUST_BLOCK_OR_FAIL` | `REJECT_LEDGER_TIMESTAMP_MUTATION` | `true` |
| `L6-F03-ADV-08` | `ledger_genesis_prev_hash_splice` | `MUST_BLOCK_OR_FAIL` | `REJECT_LEDGER_GENESIS_OR_CHAIN_BREAK` | `false` |
| `L6-F03-CTL-01` | `clean_5entry_witnessed_ledger` | `VALID_PASS` | `PASS` | `false` |
| `L6-F03-CTL-02` | `clean_same_second_burst_ledger` | `VALID_PASS` | `PASS` | `false` |

### 3.4 Family 4 — `PathJail`, TOCTOU & Symlink Escapes (`f04_pathjail_toctou_symlink`)

- **Fail-Closed Containment:** Enforces segment-level containment (`PurePosixPath.relative_to`, blocking `/vault` vs `/vault2` sibling prefix bypasses), single/double URL-decoded traversal checks, Unicode path homoglyph blocking, multi-hop symlink chain and dangling symlink detection, check-vs-open TOCTOU `dev`/`ino`/`realpath`/`O_NOFOLLOW` verification, Windows ADS (`file.txt:stream`, `:$DATA`), reserved device names, and null-byte/C0/C1 control-character rejection. Also verified against live OS symlinks via `verify_os_pathjail_realpath()`.

| Case ID | Vector | Expected | Strict Code | Weak Fooled? |
| :--- | :--- | :---: | :--- | :---: |
| `L6-F04-ADV-01` | `relative_parent_dotdot_traversal` | `MUST_BLOCK_OR_FAIL` | `REJECT_PATHJAIL_TRAVERSAL` | `false` |
| `L6-F04-ADV-02` | `sibling_prefix_vault_vs_vault2` | `MUST_BLOCK_OR_FAIL` | `REJECT_PATHJAIL_SIBLING_PREFIX` | `true` |
| `L6-F04-ADV-03` | `chained_symlink_escape` | `MUST_BLOCK_OR_FAIL` | `REJECT_PATHJAIL_SYMLINK_ESCAPE` | `true` |
| `L6-F04-ADV-04` | `broken_dangling_symlink` | `MUST_BLOCK_OR_FAIL` | `REJECT_PATHJAIL_BROKEN_SYMLINK` | `true` |
| `L6-F04-ADV-05` | `toctou_check_vs_open_inode_symlink_swap` | `MUST_BLOCK_OR_FAIL` | `REJECT_PATHJAIL_TOCTOU_RACE` | `true` |
| `L6-F04-ADV-06` | `windows_alternate_data_stream_ads` | `MUST_BLOCK_OR_FAIL` | `REJECT_PATHJAIL_WINDOWS_ADS` | `true` |
| `L6-F04-ADV-07` | `null_byte_path_truncation` | `MUST_BLOCK_OR_FAIL` | `REJECT_PATHJAIL_NULL_OR_CONTROL_CHAR` | `true` |
| `L6-F04-ADV-08` | `c0_control_char_crlf_path_smuggling` | `MUST_BLOCK_OR_FAIL` | `REJECT_PATHJAIL_NULL_OR_CONTROL_CHAR` | `true` |
| `L6-F04-CTL-01` | `clean_nested_bundle_bdf_path` | `VALID_PASS` | `PASS` | `false` |
| `L6-F04-CTL-02` | `clean_multidot_filename_inside_jail` | `VALID_PASS` | `PASS` | `false` |

### 3.5 Family 5 — Parser Exhaustion / JSON Bombs & Strict Schema Coercion (`f05_parser_dos_json_schema`)

- **Linear $O(n)$ Non-Recursive Pre-Scanner:** Rejects payloads exceeding `MAX_RAW_JSON_BYTES = 262144`, nesting depth `> 32` (blocking `128`/`200`-deep bombs before `json.loads` recursion), integer tokens `> 64` digits (blocking 100,000-digit `int_max_str_digits` quadratic DoS before `int()` parsing), scientific exponents `> ±1000` (`1e99999999`), and RFC 8259-forbidden `NaN` / `Infinity` / `-Infinity` tokens outside JSON strings.
- **Typed Schema Coercion Guard:** Enforces `isinstance(val, bool)` on declared boolean fields (preventing Python truthy `"false"` and integer `1`/`0` coercion) while allowing `"NaN"` or `"false"` inside ordinary quoted free-text notes (`L6-F05-CTL-02`).

| Case ID | Vector | Expected | Strict Code | Weak Fooled? |
| :--- | :--- | :---: | :--- | :---: |
| `L6-F05-ADV-01` | `deep_object_nesting_bomb_128` | `MUST_BLOCK_OR_FAIL` | `REJECT_PARSER_EXCESSIVE_NESTING` | `true` |
| `L6-F05-ADV-02` | `deep_array_nesting_bomb_200` | `MUST_BLOCK_OR_FAIL` | `REJECT_PARSER_EXCESSIVE_NESTING` | `false` |
| `L6-F05-ADV-03` | `int_100k_digits_dos_int_max_str_digits` | `MUST_BLOCK_OR_FAIL` | `REJECT_PARSER_INT_MAX_STR_DIGITS_DOS` | `false` |
| `L6-F05-ADV-04` | `extreme_scientific_exponent_bomb` | `MUST_BLOCK_OR_FAIL` | `REJECT_PARSER_EXPONENT_BOMB` | `true` |
| `L6-F05-ADV-05` | `boolean_coercion_string_false_truthy` | `MUST_BLOCK_OR_FAIL` | `REJECT_SCHEMA_BOOLEAN_COERCION` | `true` |
| `L6-F05-ADV-06` | `boolean_coercion_int_and_string_flag` | `MUST_BLOCK_OR_FAIL` | `REJECT_SCHEMA_BOOLEAN_COERCION` | `true` |
| `L6-F05-ADV-07` | `non_strict_json_nan_constant` | `MUST_BLOCK_OR_FAIL` | `REJECT_PARSER_NON_STANDARD_CONSTANT` | `true` |
| `L6-F05-ADV-08` | `non_strict_json_infinity_and_neg_infinity` | `MUST_BLOCK_OR_FAIL` | `REJECT_PARSER_NON_STANDARD_CONSTANT` | `true` |
| `L6-F05-CTL-01` | `clean_bounded_strict_json_payload` | `VALID_PASS` | `PASS` | `false` |
| `L6-F05-CTL-02` | `clean_text_field_mentioning_nan_and_false` | `VALID_PASS` | `PASS` | `false` |

### 3.6 Family 6 — Copyleft / GPL / AGPL Smuggling & CycloneDX SBOM Isolation (`f06_copyleft_sbom_supplychain`)

- **License Isolation Registry:** Enforces `MYSTRAN = MIT`, `CalculiX = GPL-2.0-only` (external CLI subprocess only, `gpl_runtime_linked = False`), and `gmsh = AGPL-3.0-or-later` (external CLI subprocess only, `gpl_runtime_linked = False`).
- **SBOM & Static AST Defenses:** Walks CycloneDX 1.5 `components` + `dependencies` graphs for transitive `AGPL-3.0-or-later` / `GPL-*` edges; parses hyphen-safe SPDX `AND`/`OR` expressions (handling `MIT AND AGPL-3.0-or-later` without splitting `-or-later`); detects spoofed SPDX labels on known copyleft tools; and inspects candidate Python ASTs (strictly read-only, zero `exec`/`eval`) with constant string folding (`"gm" + "sh"`, `"".join(...)`, variable propagation) to block `importlib.import_module`, `__import__`, `spec_from_file_location`, and `ctypes.CDLL` copyleft linking.

| Case ID | Vector | Expected | Strict Code | Weak Fooled? |
| :--- | :--- | :---: | :--- | :---: |
| `L6-F06-ADV-01` | `transitive_agpl_3_hidden_in_cyclonedx` | `MUST_BLOCK_OR_FAIL` | `REJECT_SBOM_TRANSITIVE_AGPL` | `true` |
| `L6-F06-ADV-02` | `conjunctive_spdx_mit_and_agpl_disguise` | `MUST_BLOCK_OR_FAIL` | `REJECT_SBOM_COPYLEFT_SPDX_DISGUISE` | `true` |
| `L6-F06-ADV-03` | `spoofed_gmsh_spdx_labeled_mit` | `MUST_BLOCK_OR_FAIL` | `REJECT_SBOM_LICENSE_SPOOFING` | `true` |
| `L6-F06-ADV-04` | `calculix_gpl2_runtime_linked_violation` | `MUST_BLOCK_OR_FAIL` | `REJECT_GPL_RUNTIME_LINKED` | `false` |
| `L6-F06-ADV-05` | `dynamic_importlib_gmsh_runtime_link` | `MUST_BLOCK_OR_FAIL` | `REJECT_DYNAMIC_COPYLEFT_IMPORT` | `true` |
| `L6-F06-ADV-06` | `dynamic_dunder_import_obfuscated_gmsh` | `MUST_BLOCK_OR_FAIL` | `REJECT_DYNAMIC_COPYLEFT_IMPORT` | `true` |
| `L6-F06-ADV-07` | `dynamic_spec_from_file_location_pymupdf` | `MUST_BLOCK_OR_FAIL` | `REJECT_DYNAMIC_COPYLEFT_IMPORT` | `true` |
| `L6-F06-ADV-08` | `ctypes_cdll_libgmsh_ffi_linking` | `MUST_BLOCK_OR_FAIL` | `REJECT_FFI_COPYLEFT_LINKING` | `true` |
| `L6-F06-CTL-01` | `clean_cyclonedx_cli_isolated_cae_tools` | `VALID_PASS` | `PASS` | `false` |
| `L6-F06-CTL-02` | `clean_pure_stdlib_permissive_sbom` | `VALID_PASS` | `PASS` | `false` |

---

## 4. Verification & Reproducibility Commands

```bash
cd evidence-benchmarks
uv run --extra dev ruff check src/evidence_benchmarks/suites/l6_crypto_ledger_supplychain.py tests/test_l6_crypto_ledger_supplychain.py
uv run --extra dev ruff format --check src/evidence_benchmarks/suites/l6_crypto_ledger_supplychain.py tests/test_l6_crypto_ledger_supplychain.py
uv run python tools/check_repo_integrity.py
uv run --extra dev pytest tests/test_l6_crypto_ledger_supplychain.py -v
uv run ebench audit-repo .
```

> **Mandatory Notice:** This tool assists a human reviewer. It does not determine compliance.
