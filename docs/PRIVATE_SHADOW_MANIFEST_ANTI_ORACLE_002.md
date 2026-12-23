# Private Shadow Holdout Manifest Specification (RFC-8785 JCS SHA-256, Anti-`ORACLE-002`)

> **Mandatory Scope Notice:** `"This tool assists a human reviewer. It does not determine compliance."`

---

## 1. Threat Model & Permanent Closure of `ORACLE-002`

In `v0.5.0`/`v0.5.1`, static auditing (`ebench audit-repo`) identified **13 `CRITICAL ORACLE-002`** findings where plaintext `*holdout*.json` files were co-located alongside benchmark runners/generators or committed directly inside an inspectable repository. Co-located or public-repo plaintext holdouts enable:
1. **Training-set / LLM contamination** via public Git scraping.
2. **Agentic inspection / reward hacking** when an evaluated harness or coding agent reads sibling holdout files in the workspace.
3. **Silent post-hoc editing** of private holdout cases without cryptographic auditability.

This specification (`v0.6.x`) closes **`ORACLE-002`** permanently through **physical decoupling + RFC-8785 JCS SHA-256 cryptographic commitment sealing**.

---

## 2. Two-Zone Physical Decoupling Topology

```mermaid
flowchart LR
    PUB["Public Repo: evidence-benchmarks\n(Schemas, Sealer/Verifier, Plaintext-Free Sealed Manifest)"]
    SUT["Product / SUT Repo: evidence-layer\n(Strictly Decoupled, Zero Imports)"]
    VAULT["Private External Vault (Out-of-Tree)\n(Plaintext shadow_holdout JSON + Private Seeds\nZero Co-Located Runner/Generator .py)"]

    VAULT -- "ebench seal-shadow\n(RFC-8785 JCS SHA-256 commitments only)" --> PUB
    PUB -- "ebench verify-shadow --public-repo .\n(0 plaintext holdouts in public CI)" --> PUB
    PUB -. "Private CI Mount\nebench verify-shadow --holdout-dir $VAULT" .-> VAULT
    SUT -. "Contamination Boundary Firewall\n(check_contamination_boundary)" .- VAULT

%% caption: Figure 1: Physical decoupling architecture isolating private shadow_holdout vaults outside both evidence-benchmarks and evidence-layer.
```

### Mandatory Separation Invariants
1. **Public Repo (`evidence-benchmarks`) Purity:**
   - Contains **ZERO** plaintext `shadow_holdout` payloads (`artifact`, `inputs`, `independent_oracle`, `reference_outputs`, `expected`, `expected_error_code`, `private_seed`).
   - Commits ONLY the plaintext-free public pointer manifest (`manifest_type = "private_shadow_holdout_seal"`, conforming to `schemas/private_shadow_manifest_v1.schema.json`).
2. **External Private Vault Isolation:**
   - Lives in a physically separate directory / private repository / encrypted bucket strictly outside **both** `evidence-benchmarks` and `evidence-layer` (enforced by `check_contamination_boundary()`).
   - Must contain **ZERO** co-located runner, builder, generator, or injector Python scripts (enforced by `audit_holdout_colocation()`).
3. **Strict Zero-Float RFC-8785 JCS Serialization:**
   - Every JSON file is parsed with `parse_float` rejecting any raw JSON float token.
   - Canonicalization uses `canonical_jcs_bytes()` (`sort_keys=True`, compact separators `(",", ":")`, UTF-8, `ensure_ascii=False`, zero floats).

---

## 3. Two-Level RFC-8785 JCS Commitment Schema

Defined formally in `schemas/private_shadow_manifest_v1.schema.json`:

| Field | Level | Cryptographic Binding | Plaintext Exposed? |
| :--- | :--- | :--- | :--- |
| `case_commitments[*].case_jcs_sha256` | Per-case | `SHA-256(JCS(case_object))` binding `case_id`, `split`, `seed_mode`, `artifact`, `expected`, `independent_oracle` | **No** (only ID, split, seed_mode, category, role, digest) |
| `files[*].file_sha256` | Per-file raw | `SHA-256(raw_file_bytes)` | **No** |
| `files[*].canonical_jcs_sha256` | Per-file canonical | `SHA-256(JCS(parsed_file_json))` | **No** |
| `vault_tree_jcs_sha256` | Vault tree | `SHA-256(JCS(files))` | **No** |
| `manifest_jcs_sha256` | Top-level seal | `SHA-256(JCS(manifest_without_seal))` | **No** |

Any 1-byte file edit, any single `Decimal` change in any holdout case, any extra unsealed file in the vault, or any leaked plaintext key in the public manifest deterministically fails verification with exit code `2`.

---

## 4. Sealing & Verification Workflow

### 4.1 Sealing an Isolated External Vault (Maintainer / Private CI)
```bash
# Using ebench CLI:
ebench seal-shadow \
  --holdout-dir /secure/private-vault/b5_shadow_holdout \
  --public-repo /path/to/evidence-benchmarks \
  --sut-repo /path/to/evidence-layer \
  --suite-id B5 \
  --manifest-id b5-shadow-holdout-v0.6 \
  --vault-ref private://evidence-benchmarks-private-vault/b5_shadow_holdout \
  --out /path/to/evidence-benchmarks/datasets/b5_shadow_manifest.sealed.json

# Or via standalone tool:
python3 tools/seal_shadow_holdout.py seal \
  --holdout-dir /secure/private-vault/b5_shadow_holdout \
  --public-repo /path/to/evidence-benchmarks \
  --out /path/to/evidence-benchmarks/datasets/b5_shadow_manifest.sealed.json
```

### 4.2 Public CI Verification (Zero Network, Zero Private Vault Required)
```bash
ebench verify-shadow \
  --manifest datasets/b5_shadow_manifest.sealed.json \
  --public-repo .
```
Verifies:
1. Valid `private_shadow_holdout_seal` schema & verbatim `compliance_notice`.
2. Zero floats and zero plaintext keys inside the sealed manifest.
3. Exact `vault_tree_jcs_sha256` and `manifest_jcs_sha256`.
4. Entire public repository contains **0** plaintext holdout/shadow JSON files and **0** `CRITICAL ORACLE-002` co-locations.

### 4.3 Private Evaluation CI Verification (External Vault Mounted Out-of-Tree)
```bash
ebench verify-shadow \
  --manifest datasets/b5_shadow_manifest.sealed.json \
  --holdout-dir /secure/private-vault/b5_shadow_holdout \
  --public-repo /path/to/evidence-benchmarks \
  --sut-repo /path/to/evidence-layer
```
Verifies all public checks **plus** physical decoupling outside both repos, zero co-located runner/generator scripts in the vault, exact file inventory, raw SHA-256, canonical JCS SHA-256, and every per-case `case_jcs_sha256`.
