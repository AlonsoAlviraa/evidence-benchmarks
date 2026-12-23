# S40-A Red-Team Security Audit Report: Ed25519 `WaiverToken`, `PathJail` (`VALID_043..050`) & Zero-AGPL Isolation

> **Mandatory Notice:** This tool assists a human reviewer. It does not determine compliance.
> **Legal Boundary Note:** Section 4 describes software-engineering license-isolation controls only (**NOT LEGAL ADVICE — counsel review required** before commercial or network-facing deployment).

- **Sprint / Workstream:** `S40-A` (Technical / Security Red-Team Audit)
- **Target Repository:** `evidence-benchmarks` (additive drop-in compatible with base `v0.5.2` `3e16b6d` and `v0.7.x`; **zero** edits to existing files; **zero** touches to `evidence-layer`)
- **Hard Architectural Invariants Verified:**
  - **Zero `float`** in `src/` and `scripts/` (`tools/check_repo_integrity.py` exit `0`)
  - **Zero `evidence_*` SUT imports** (`sut_decoupled = true`)
  - **Zero GPL/AGPL runtime linking** (`gpl_runtime_linked = false`)
  - **Pure Python 3.12 stdlib** (zero runtime dependencies, 100% offline deterministic execution)
  - **Verbatim Mandatory Notice** embedded in source, tests, SBOM attestation, audit JSON, and report

---

## 1. Executive Summary & Verified Deterministic Metrics

All metrics below are deterministically produced by `evidence_benchmarks.pki_pathjail_license_audit.run_s40a_pki_pathjail_license_audit()` (pure-`Decimal` statistics via `clopper_pearson_interval`, RFC-8785 JCS SHA-256 sealed):

| Audit Metric | Verified Value | Gate / Invariant |
| :--- | :---: | :--- |
| Overall S40-A Gate (`passed`) | `true` | Fail-closed conjunctive pass |
| Total Red-Team & Control Vectors | `49` (`44` adversarial + `5` controls) | 3 orthogonal security pillars |
| Adversarial Attack Block Rate | `44 / 44` (`1.0000`) | 95% Clopper-Pearson CI `[0.9196, 1.0000]` |
| Golden Control Pass Rate | `5 / 5` (`1.0000`) | `0` false-positive over-blocks |
| `VALID_043..050` v1 Sibling Failure Reproduced | `8 / 8` (`PATH_OUTSIDE_BUNDLE`) | Confirms `PathJail` is NOT buggy |
| `VALID_043..050` v2 Staged Migration (`note_bundle/inputs/`) | `8 / 8` PASS (`8 / 8` SHA-256 match) | `pathjail_weakened = false` (`16/16` escapes still blocked) |
| Anti-`ORACLE-002` Physical Vault Isolation | `true` (`check_contamination_boundary`) | Compatible with `AlonsoAlviraa/evidence-holdout-private` |
| Runtime Copyleft Linking (`gpl_runtime_linked`) | `false` (`0` findings across `43` `.py` + `3` manifests) | Zero GPL/AGPL in AST, lockfile, SBOM, or `sys.modules` |
| `MYSTRAN` Verified License SPDX | `MIT` | Explicitly verified permissive |
| Deterministic Report SHA-256 (JCS, at `43`-file snapshot) | `a59bf5a5f7549107dfe5f5fa883adab913f960c602689eb9c880633f10a3811b` | Identical across repeated runs on same repo tree |
| Cleanroom SBOM Attestation SHA-256 (JCS) | `3afc8d348d58271033744b1f08dbc9fb11125720b8ec52903cb41a60c4bae668` | CycloneDX 1.5 JSON schema |

### Architecture & Isolation Topology

```mermaid
flowchart LR
    PUB["evidence-benchmarks (Apache-2.0)\nPure-Stdlib / Pure-Decimal\nZero SUT Imports, gpl_runtime_linked=False"]
    PRIV["AlonsoAlviraa/evidence-holdout-private\nOut-of-Tree Plaintext shadow_holdout\n(Anti-ORACLE-002 Physical Boundary)"]
    SUT["evidence-layer (Untouched in S40-A)\nEd25519 WaiverToken + PathJail + Holdout v2"]
    CLI["External CLI Subprocesses Only (shell=False)\ngmsh 5.0.0 (AGPL-3.0-or-later, GMSH_BIN)\nOpenCourant (AGPL-3.0-only, OPENCOURANT_BIN)\nCalculiX 2.24 (GPL-2.0-only, CCX_BIN)\nMYSTRAN 19.0.0 (MIT, MYSTRAN_BIN)"]

    PUB -- "S40-A Red-Team Spec & Attack Suite\n(49 Deterministic Vectors)" --> SUT
    PRIV -- "RFC-8785 JCS SHA-256 Commitments\n(Zero Plaintext in Public Repo)" --> PUB
    SUT -. "Strict Subprocess Boundary\n(Zero libgmsh/libopencourant/libccx FFI)" .-> CLI

%% caption: Figure 1: Three-zone decoupling across evidence-benchmarks, private holdout vault, untouched SUT, and subprocess-isolated external CAE binaries.
```

---

## 2. Pillar 1 — Ed25519 `WaiverToken` PKI Red-Team Audit

### 2.1 Pure-Python RFC 8032 Ed25519 Reference Engine
To preserve `evidence-benchmarks`'s zero-dependency (`dependencies = []`) and zero-`float` invariants while enabling low-level cryptographic malleability attacks, `src/evidence_benchmarks/pki_pathjail_license_audit.py` implements RFC 8032 Ed25519 over $\mathbb{F}_p$ ($p = 2^{255}-19$, group order $L = 2^{252} + 27742317777372353535851937790883648493$) in exact Python integers. It is verified bit-for-bit against:
- **Official RFC 8032 Section 7.1 Test Vectors 1, 2, and 3** (`test_rfc8032_official_test_vectors_1_2_3`).
- **5/5 random-key interoperability cross-checks** against `cryptography.hazmat.primitives.asymmetric.ed25519` (offline test environment check).

### 2.2 Adversarial & Control Matrix (`23 / 23` PASS; `21 / 21` Attacks Blocked)

| Vector ID | Category | Attack / Scenario | Strict Result | Weak Oracle Fooled? |
| :--- | :--- | :--- | :--- | :---: |
| `WVR-CTL-001` | `control` | Valid CVE-signed Ed25519 waiver token | `OK` (Allowed) | — |
| `WVR-CTL-002` | `control` | Valid TVE-signed waiver token with Decimal-string `scope` | `OK` (Allowed) | — |
| `WVR-RPL-001` | `replay` | Exact token replay with already-consumed nonce | `REPLAYED_NONCE` | — |
| `WVR-RPL-002` | `replay` | Freshly re-signed token reusing previously consumed nonce | `REPLAYED_NONCE` | — |
| `WVR-EXP-001` | `expiry` | Exact boundary expiry (`now_utc == expires_at_utc`) | `TOKEN_EXPIRED` | — |
| `WVR-EXP-002` | `expiry` | Past expiry (`now_utc > expires_at_utc`) | `TOKEN_EXPIRED` | — |
| `WVR-EXP-003` | `expiry` | Future-dated token (`now_utc < issued_at_utc`) | `TOKEN_NOT_YET_VALID` | — |
| `WVR-EXP-004` | `expiry` | Lifetime > 30-day policy ceiling (`2,592,000 s`) | `TOKEN_TTL_EXCEEDED` | — |
| `WVR-EXP-005` | `expiry` | Token signed by expired reviewer key in keyring | `KEY_EXPIRED` | — |
| `WVR-DOM-001` | `cross_domain` | Signed under foreign domain separator (`evidence_kernel.dsse_envelope.v1`) | `INVALID_SIGNATURE` | — |
| `WVR-DOM-002` | `cross_domain` | Raw JCS signature missing domain separation prefix | `INVALID_SIGNATURE` | — |
| `WVR-DOM-003` | `cross_domain` | Valid signature for `WB-SPAR-99` replayed against `WB-RIB-01` | `PART_ID_MISMATCH` | — |
| `WVR-REV-001` | `revoked_key` | Valid Ed25519 signature from revoked `key_id` | `KEY_REVOKED` | — |
| `WVR-REV-002` | `revoked_key` | Signature from unregistered rogue `key_id` | `UNKNOWN_KEY_ID` | — |
| `WVR-REV-003` | `revoked_key` | Self-waive privilege escalation by forbidden `author` role | `INSUFFICIENT_ROLE_SELF_WAIVE_FORBIDDEN` | — |
| `WVR-TMP-001` | `post_sign_tamper` | `justification` altered post-sign (stale `payload_sha256`) | `PAYLOAD_DIGEST_MISMATCH` | — |
| `WVR-TMP-002` | `post_sign_tamper` | `scope` altered post-sign AND attacker recomputes `payload_sha256` | `INVALID_SIGNATURE` | — |
| `WVR-TMP-003` | `post_sign_tamper` | Verbatim mandatory disclaimer altered / inverted | `MISSING_OR_INVALID_DISCLAIMER` | — |
| `WVR-TMP-004` | `post_sign_tamper` | Duplicate JSON key smuggling in raw waiver envelope | `DUPLICATE_JSON_KEY` | — |
| `WVR-MAL-001` | `malleability` | Ed25519 non-canonical scalar `(R, S + L)` where $S + L \ge L$ | `MALLEABLE_SIGNATURE_NON_CANONICAL_S` | **`true`** |
| `WVR-MAL-002` | `malleability` | Ed25519 non-canonical $R$ coordinate ($y = 2^{255}-19 \ge p$) | `MALLEABLE_SIGNATURE_NON_CANONICAL_R_NON_CANONICAL_Y_GE_P` | — |
| `WVR-MAL-003` | `malleability` | Small-order torsion forgery ($A = \mathcal{O}, R = \mathcal{O}, S = 0$) | `MALLEABLE_SIGNATURE_TORSION_PUBLIC_KEY` | **`true`** |
| `WVR-MAL-004` | `malleability` | RFC 4648 §3.5 non-canonical base64 trailing padding bits in `signature_b64` | `MALLEABLE_SIGNATURE_NON_CANONICAL_B64` | **`true`** |

Additional unit-verified guards (`test_waiver_token_extra_guards_float_compliance_and_four_eyes`):
- Same-actor four-eyes violation (`author_actor_id == actor_id`) -> `ACTOR_SELF_WAIVE_FORBIDDEN`.
- Affirmative compliance / auto-approval smuggling in `justification` -> `FORBIDDEN_COMPLIANCE_CLAIM`.
- Binary JSON `float` injection (`{"rf": 1.05}`) -> `CANONICALIZATION_FAILED_FLOAT_FORBIDDEN`.

### 2.3 Actionable Hardening Findings for Future `evidence-layer` Sprint (Read-Only Reference Audit)
Read-only inspection of `packages/kernel/src/evidence_kernel/waiver_pki.py` in `sprint38_snapshot.zip` (`92379fa`) confirmed strong fail-closed controls across replay, expiry, domain separation, revocation, and self-waive prevention, while surfacing **three concrete hardening recommendations** (zero edits made to `evidence-layer` in S40-A):

1. **HIGH — RFC 4648 §3.5 Base64 Trailing Padding-Bit Malleability (`WVR-MAL-004`, `waiver_pki.py:827`):**
   - `base64.b64decode(tok.signature_b64.encode("ascii"), validate=True)` silently ignores the 4 unused trailing bits of the 86th base64 character before `==` in a 64-byte Ed25519 signature. Thus 15 distinct non-canonical `signature_b64` strings decode to the exact same 64 bytes and pass verification, allowing envelope-digest or downstream deduplication malleability outside `payload_sha256`.
   - **Recommended 1-line fix (in `evidence-layer`):** Require `if base64.b64encode(sig_bytes).decode("ascii") != tok.signature_b64: return _fail("MALLEABLE_SIGNATURE_NON_CANONICAL_B64", ...)`.
2. **MEDIUM — Explicit Low-Order Torsion Rejection at Key Registration (`WVR-MAL-003`):**
   - Reject all 8 small-order torsion Ed25519 public keys (`[8]A == O`) at `WaiverKeyring.register_key()` in addition to relying on OpenSSL/libcrypto's `Ed25519PublicKey.verify()`.
3. **MEDIUM — Durable Nonce Store & Zero-Float SQLite Timeout:**
   - Mandate `SQLiteNonceStore` (WAL + `synchronous=FULL`) with `consume_nonce=True` on every state-mutating gate (never `InMemoryNonceStore` in production) and change `timeout=30.0` to integer `timeout=30` to eliminate the float literal.

---

## 3. Pillar 2 — `PathJail` Red-Team Escape Suite & Holdout v2 Migration (`VALID_043..050`)

### 3.1 Escape Vector Matrix (`18 / 18` PASS; `16 / 16` Escapes Blocked)

| Vector ID | Category | Attack / Scenario | Strict `ReferencePathJail` Code | Weak Oracle Fooled? |
| :--- | :--- | :--- | :--- | :---: |
| `PJ-CTL-001` | `control` | `inputs/model.bdf` inside `note_bundle/` | `OK` (Allowed) | — |
| `PJ-CTL-002` | `control` | `artifacts/run_01/results.f06` inside `note_bundle/` | `OK` (Allowed) | — |
| `PJ-SYM-001` | `symlink` | File symlink inside bundle pointing outside root | `symlink_or_junction_escape` | — |
| `PJ-SYM-002` | `symlink` | Directory symlink inside bundle traversing outside | `parent_junction_escape` | — |
| `PJ-SYM-003` | `symlink` | Dangling symlink inside bundle pointing to non-existent outside leaf | `symlink_or_junction_escape` | — |
| `PJ-ENC-001` | `encoded_traversal` | Single URL-encoded parent traversal (`%2e%2e/model.bdf`) | `forbidden_encoded_path_syntax` | — |
| `PJ-ENC-002` | `encoded_traversal` | Double URL-encoded traversal (`%252e%252e%252fmodel.bdf`) | `forbidden_encoded_path_syntax` | — |
| `PJ-ENC-003` | `encoded_traversal` | Mixed slash-encoded traversal (`inputs/..%2f..%2fmodel.bdf`) | `forbidden_encoded_path_syntax` | — |
| `PJ-ENC-004` | `encoded_traversal` | Unicode fullwidth dot/slash homoglyph (`\uff0e\uff0e\uff0f`) | `forbidden_unicode_homoglyph` | — |
| `PJ-ENC-005` | `encoded_traversal` | NUL-byte truncation (`inputs/model.bdf\x00.txt`) | `forbidden_control_or_bidi_chars` | — |
| `PJ-UNC-001` | `windows_unc` | Windows UNC backslash (`\\attacker-srv\share\model.f06`) | `forbidden_unc_or_device_path` | — |
| `PJ-UNC-002` | `windows_unc` | Windows UNC forward-slash (`//attacker-srv/share/model.f06`) | `forbidden_unc_or_device_path` | — |
| `PJ-UNC-003` | `windows_unc` | Windows extended-length device (`\\?\C:\Windows\win.ini`) | `forbidden_unc_or_device_path` | — |
| `PJ-UNC-004` | `windows_unc` | Foreign Windows drive letter on POSIX (`C:\secret\model.bdf`) | `forbidden_windows_drive_path` | — |
| `PJ-UNC-005` | `windows_unc` | Windows Alternate Data Stream (`inputs/model.bdf::$DATA`) | `forbidden_windows_ads` | — |
| `PJ-SIB-001` | `sibling_prefix` | Prefix collision (`note_bundle_sibling/model.f06` vs `note_bundle`) | `PATH_OUTSIDE_BUNDLE` | **`true`** |
| `PJ-SIB-002` | `sibling_valid_043_050` | Exact `VALID_043..050` sibling layout (`../model.bdf` outside `note_bundle/`) | `PATH_OUTSIDE_BUNDLE` | — |
| `PJ-GIT-001` | `git_escape` | Embedded `.git` metadata access (`.git/config`) | `forbidden_git_path` | — |

Additional unit-verified blocks (`test_pathjail_rejects_windows_reserved_devices_and_backslash_traversal`): `CON.txt`, `NUL`, `inputs/..\..\outside.bdf`, and trailing-space obfuscation (`inputs/file.txt `).

### 3.2 Migrating Holdout v2 (`VALID_043..050`) WITHOUT Weakening `PathJail`

**Root Cause (Verified):** In v1 (`bench/holdout`), all eight 3-gate cases (`VALID_043`..`VALID_050`) place `model.bdf` / `model.f06` in the parent temporary directory `tdir/` as siblings of `tdir/note_bundle/`. When `verify_technical_note_bundle` enforces `PathJail([tdir/note_bundle])`, resolving `../model.bdf` or `tdir/model.bdf` deterministically fails with `PATH_OUTSIDE_BUNDLE`. **This is correct fail-closed behavior.** Weakening `PathJail` to auto-allow parent directories or arbitrary manifest paths would immediately open host-file existence / SHA-256 oracle escapes and break `TRAP_021` (`security_pathjail`).

**Verified Non-Weakening Migration Strategy (`Option A` — Recommended & Proven Executable):**
1. **Self-Contained Bundle Staging (`note_bundle/inputs/`):** Stage immutable copies of FEM inputs (`model.bdf`, `model.f06`) inside `note_bundle/inputs/` during bundle assembly.
2. **Canonical Relative Manifest Paths + SHA-256 Binding:** Write bundle-relative POSIX paths (`inputs/model.bdf`, `inputs/model.f06`) into `run_manifest.json` bound to pre-staging raw SHA-256 digests (`sha256_file`).
3. **Unchanged `PathJail([bundle_dir])`:** Keep `PathJail` rooted strictly at `note_bundle/` with **zero** relaxation of allowed roots or traversal rules.
4. **Physical Isolation (`ORACLE-002` Closure):** Store plaintext Holdout v2 cases exclusively inside `AlonsoAlviraa/evidence-holdout-private` out-of-tree from both `evidence-benchmarks` and `evidence-layer`, committing only RFC-8785 JCS SHA-256 sealed manifests in the public repository (`check_contamination_boundary` verified `true`).

| Holdout v2 Verification Check (`verify_holdout_v2_migration_without_weakening`) | Verified Count | Status |
| :--- | :---: | :---: |
| v1 sibling layout blocked by strict `PathJail([note_bundle])` (`VALID_043..050`) | `8 / 8` | PASS (Reproduced) |
| v2 `note_bundle/inputs/` staged cases passing under unweakened `PathJail([note_bundle])` | `8 / 8` | PASS |
| v2 staged input SHA-256 bit-for-bit integrity verified | `8 / 8` | PASS |
| PathJail escape attacks still blocked post-migration | `16 / 16` | PASS (`pathjail_weakened=false`) |
| Physical boundary isolation (`evidence-holdout-private` vs public & SUT repos) | `2 / 2` | PASS (`ORACLE-002` closed) |

---

## 4. Pillar 3 — Zero-AGPL / GPL SBOM, Static Import & Runtime Isolation Audit

> **NOT LEGAL ADVICE — counsel review required.** Subprocess CLI isolation (`shell=False`) eliminates in-process dynamic linking (`libgmsh`, `libopencourant`, `libccx`) inside the Python address space, but network-facing AGPLv3 Section 13 obligations depend on deployment topology and require formal IP counsel sign-off.

### 4.1 Authoritative External CAE Tool License & Isolation Contract

| Tool | Version Note | Verified SPDX License | Required Isolation Mode | Binary Env Var | Runtime Linked? |
| :--- | :--- | :--- | :--- | :--- | :---: |
| `gmsh` | `5.0.0+` | `AGPL-3.0-or-later` (`AGPLv3+`) | `external_cli_subprocess_only` (`shell=False`) | `GMSH_BIN` | `false` |
| `OpenCourant` | upstream | `AGPL-3.0-only` (`AGPLv3`) | `external_cli_subprocess_only` (`shell=False`) | `OPENCOURANT_BIN` | `false` |
| `CalculiX` | `2.24+` | `GPL-2.0-only` (`GPLv2`) | `external_cli_subprocess_only` (`shell=False`) | `CCX_BIN` | `false` |
| `MYSTRAN` | `19.0.0+` | **`MIT`** | `permissive_or_subprocess` (`shell=False`) | `MYSTRAN_BIN` | `false` |

### 4.2 Scanner Adversarial Probes (`8 / 8` PASS) & Live `evidence-benchmarks` Scan

The scanner (`scan_license_and_sbom_isolation`) audits Python AST imports (`import` / `from`), dynamic loaders (`importlib.import_module`, `__import__`), shared-library FFI (`ctypes.CDLL`, `LoadLibrary`, `dlopen`), unsafe subprocess calls (`shell=True`), dependency manifests (`pyproject.toml`, `requirements*.txt`, `uv.lock`), CycloneDX/SPDX JSON SBOMs, and live `sys.modules`:

- **Synthetic Trap Suite (`8 / 8` PASS):**
  - `LIC-CTL-001`: Clean `GMSH_BIN` `subprocess.run(..., shell=False)` + cleanroom CycloneDX SBOM (`MYSTRAN=MIT`) -> `OK`.
  - `LIC-TRP-001`: `import gmsh` -> `COPYLEFT-IMPORT-001` (`gpl_runtime_linked=true`).
  - `LIC-TRP-002`: `importlib.import_module('opencourant.solver')` -> `COPYLEFT-DYNIMPORT-001`.
  - `LIC-TRP-003`: `ctypes.CDLL('libgmsh.so.5.0')` -> `COPYLEFT-FFI-001`.
  - `LIC-TRP-004`: `pyproject.toml` declaring `gmsh>=5.0.0`, `calculix>=2.24` -> `MANIFEST-COPYLEFT-001` (`2` findings).
  - `LIC-TRP-005`: CycloneDX SBOM declaring `CalculiX` (`GPL-2.0-only`) as `scope="required"` -> `SBOM-COPYLEFT-PKG-001`.
  - `LIC-TRP-006`: SBOM mislabeling `MYSTRAN` as `GPL-3.0-only` instead of `MIT` -> `MYSTRAN-LICENSE-001`.
  - `LIC-TRP-007`: Live `sys.modules` containing `gmsh` -> `RUNTIME-COPYLEFT-001`.
- **Live `evidence-benchmarks` Repository Scan:**
  - `scanned_python_files = 43`, `scanned_manifests = 3` (`pyproject.toml`, `uv.lock`, cleanroom SBOM attestation).
  - `findings = []`, `passed = true`, `gpl_runtime_linked = false`, `sut_decoupled = true`, `zero_float_verified = true`, `mystran_spdx_verified = "MIT"`.
- **Note on `evidence-layer` Migration Target (Read-Only Observation from `sprint38_snapshot.zip`):**
  - Six in-process `import gmsh` call sites were documented in `S38-L5` (`cad_mesh_pipeline.py`, `parametric_step_factory.py`, `parametric_tools.py`, `airframe_demo.py`, `cad_cae_plm.py`). Running `scan_license_and_sbom_isolation(evidence_layer_root)` in CI acts as an automated regression gate once `evidence-layer` completes its `GMSH_BIN` subprocess migration.

---

## 5. Verification Log & Honest Tooling Disclosure

| Check | Command | Observed Result |
| :--- | :--- | :--- |
| S40-A Offline Pytest Suite | `PYTHONPATH=src pytest -v tests/test_pki_pathjail_license_audit.py` | **12 passed** (`rc=0`) |
| Existing Non-Hypothesis Suites | `PYTHONPATH=src pytest -q` across 21 non-`hypothesis` test files | **All passed, 0 regressions** (`rc=0`; 3 pre-existing suites require optional `hypothesis` not installed in container) |
| Repository Integrity Checker | `python3 tools/check_repo_integrity.py` | **PASS** (`rc=0`; zero `float`, zero SUT imports) |
| Pure-Python vs `cryptography` Ed25519 Interop | 5 random Ed25519 keypairs + RFC 8032 §7.1 TV1–TV3 | **Bit-for-bit match** |
| Line-Length & Style Static Audit | Max line length `<= 100`, trailing whitespace, import order | **0 violations** |
| `ruff` CLI | `uv run ruff check . && uv run ruff format --check .` | **Not installed in offline container** (`BIN ruff: NOT FOUND`); run locally/in CI after installing dev extras |

---

> **Mandatory Notice:** This tool assists a human reviewer. It does not determine compliance.
