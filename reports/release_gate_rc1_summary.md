# Pre-Release Verification Report — `evidence-benchmarks` `v1.0.0-rc1`

> **Mandatory Compliance Notice:** This tool assists a human reviewer. It does not determine compliance.

- **Release Target:** `v1.0.0-rc1`
- **Automated Gate Summary:** `8/8` passed (`overall_automated_passed=True`)
- **Human Sign-Off Required (EIG-20):** `True`
- **Release Decision:** `READY_FOR_V1_0_0_RC1_TAG_PENDING_HUMAN_EIG20_SIGNOFF`
- **Report RFC-8785 JCS SHA-256:** `52ffe56d4c2f25142ed1af6e31acf6b03b8147f6db015646090bc791aca7acfc`

## Pre-Release Gate Matrix (`RC1-01`..`RC1-08`)

| Gate | Verification Scope | Status | Label | Evidence SHA-256 (prefix) |
| :--- | :--- | :---: | :--- | :--- |
| `RC1-01` | Zero Float (AST + JSON) & Strict SUT Decoupling (0 evidence_*) | **PASS** | `AUTOMATED_VERIFIED` | `84856d98ff87cb0a` |
| `RC1-02` | Bit-for-Bit Deterministic Manifest Reproducibility & Disk Parity | **PASS** | `AUTOMATED_VERIFIED` | `279eb5936f5e2364` |
| `RC1-03` | Zero ORACLE-002 & Private Vault Isolation (AlonsoAlviraa/evidence-holdout-private) | **PASS** | `AUTOMATED_VERIFIED` | `602de27bf8cd900a` |
| `RC1-04` | Zero GAP-02 Covert Execution Bypasses & Zero Repo False Positives | **PASS** | `AUTOMATED_VERIFIED` | `f31256cbe2c6540f` |
| `RC1-05` | Statistical Power Gate (CP95_hi <= 0.1000 Across All Powered Categories) | **PASS** | `AUTOMATED_VERIFIED` | `ddf9f8f5466dff55` |
| `RC1-06` | Strict Policy Exclusion of gemini-4-neon Across All Surfaces | **PASS** | `AUTOMATED_VERIFIED` | `f4e9f1005f16e00a` |
| `RC1-07` | Full 20/20 Programmatic EIG-01..EIG-20 Matrix (19 Automated + EIG-20 Human) | **PASS** | `HUMAN_REQUIRED` | `9ca972fb0982d39c` |
| `RC1-08` | Verbatim Compliance Notice & 100% Technical Aerospace Scope Hygiene | **PASS** | `AUTOMATED_VERIFIED` | `a7d231496be13d64` |

## Full EIG-01..EIG-20 Programmatic Matrix

| Gate | Title | Precheck | Label | Evidence SHA-256 (prefix) |
| :--- | :--- | :---: | :--- | :--- |
| `EIG-01` | Repository Decoupling & Anti-ORACLE-002 Boundary | **PASS** | `AUTOMATED_VERIFIED` | `78d17d1ea4ffbfc2` |
| `EIG-02` | Zero-Float Enforcement (JCS + AST + Datasets) | **PASS** | `AUTOMATED_VERIFIED` | `b37533bee38c0932` |
| `EIG-03` | AST Bypass Firewall & GAP-02 Covert Execution Hardening | **PASS** | `AUTOMATED_VERIFIED` | `09b3fdfc3ca95d54` |
| `EIG-04` | Fresh Subprocess Isolation (python -I) & Zero Sandbox Findings | **PASS** | `AUTOMATED_VERIFIED` | `d2c88e606307f1b8` |
| `EIG-05` | Independent Numerical Oracle & Anti-Sign-Only Guard | **PASS** | `AUTOMATED_VERIFIED` | `2534b56960889aa7` |
| `EIG-06` | ISQ Kind-of-Quantity Guard (ISO 80000) | **PASS** | `AUTOMATED_VERIFIED` | `32c808aa8af55afa` |
| `EIG-07` | No Abstention-Denominator Collapse | **PASS** | `AUTOMATED_VERIFIED` | `b65eef8384e900bb` |
| `EIG-08` | Conjunctive Gate & Anti-Truncation Goodhart Guard | **PASS** | `AUTOMATED_VERIFIED` | `f9216e042810cfb3` |
| `EIG-09` | Adversarial Worst-Loss-First AURC Tie-Breaking | **PASS** | `AUTOMATED_VERIFIED` | `0185a384fa53d120` |
| `EIG-10` | Payload Entropy, Simpson N_eff & Split-Method Parity Audit | **PASS** | `AUTOMATED_VERIFIED` | `d1300c8e789441f1` |
| `EIG-11` | Zero Oracle Hint Leakage Across Suites | **PASS** | `AUTOMATED_VERIFIED` | `4578d976a1e1778d` |
| `EIG-12` | Statistical Power Gate (CP95_hi <= 0.1000, n >= 35) | **PASS** | `AUTOMATED_VERIFIED` | `eca67f7c1ad3890c` |
| `EIG-13` | Metamorphic Invariance (Rotation, Unit Scaling, BDF Renumbering) | **PASS** | `AUTOMATED_VERIFIED` | `494b4768ae98c77e` |
| `EIG-14` | Private Shadow Holdout Seal & Goodhart Gap Guard | **PASS** | `AUTOMATED_VERIFIED` | `19762d05c53658c1` |
| `EIG-15` | CEGIS Break-Your-Own-Eval Convergence (V1-V8) | **PASS** | `AUTOMATED_VERIFIED` | `02d6e038c4eef16f` |
| `EIG-16` | B2 Regulatory Quarantine (REPEALED/MAGENTA/PROPOSED/Cross-Basis) | **PASS** | `AUTOMATED_VERIFIED` | `92291eababcbb2f9` |
| `EIG-17` | B3 Span, Numeric Boundary, OCR & ISQ Unit Grounding | **PASS** | `AUTOMATED_VERIFIED` | `d7635eb66036508b` |
| `EIG-18` | Pre-Registered Solver Gates (B4 + B5-FEM + NAFEMS) | **PASS** | `AUTOMATED_VERIFIED` | `195d810dbc1a80f0` |
| `EIG-19` | Zero Network in CI & Cryptographic Provenance Catalog | **PASS** | `AUTOMATED_VERIFIED` | `cbc126da8e40e254` |
| `EIG-20` | Human/CVE Verifiability Boundary (Part 21J Sign-Off Required) | **PASS** | `HUMAN_REQUIRED` | `6b371c7b7ef01a69` |
