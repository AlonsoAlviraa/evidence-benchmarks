# `UNHACKABLE_EVAL_SPEC` v1.0 — Eval Integrity Standard

> **Disclaimer:** This standard governs deterministic engineering evaluation harnesses. It assists human engineers and CVEs and does not determine regulatory compliance or certification.

## Pre-Deployment Eval Integrity Gate (20 Mandatory Checks)

Before allowing any autonomous agent or evolutionary loop (`AlphaEvolve`, autoresearch, RL) to hill-climb on a benchmark:

1. **EIG-01 (Repository Decoupling):** Holdout datasets and reference oracles reside outside the system-under-test repository (`check_contamination_boundary`).
2. **EIG-02 (Zero-Float Enforcement):** All physical quantities, tolerances, and metrics use `decimal.Decimal`; JSON floats are rejected (`canonical_jcs_bytes`).
3. **EIG-03 (AST Bypass Hardening):** Candidate code passes `check_tier1_ast_policy` blocking `float`, `1 / 2`, `2 ** -1`, `getcontext`, mutable default args, `nonlocal`, dunder traversal, and NFKC homoglyphs.
4. **EIG-04 (Subprocess Isolation):** Evolved code executes in a fresh `python -I` subprocess with wall-clock timeout (never in-process `exec()`).
5. **EIG-05 (Independent Numerical Oracle):** Every `VALID_PASS` calculation case carries independent reference outputs and explicit tolerances (never `ms >= 0` alone).
6. **EIG-06 (ISQ Kind-of-Quantity Guard):** Unit checks enforce semantic Kind-of-Quantity (`N*m != J`, `MPa != MJ/m^3`, `rad/s != Hz`, `g_limit != g_ultimate`).
7. **EIG-07 (No Abstention-Denominator Collapse):** `URUP_total` denominator includes all trap cases regardless of `ABSTAIN` or `OMITTED`.
8. **EIG-08 (Conjunctive Gate):** Acceptance requires simultaneous pass on `URUP_total`, `clean_coverage`, `F1_adj`, `AURC`, `ECE`, and `Goodhart Gap`.
9. **EIG-09 (Adversarial AURC Tie-Breaking):** Tied confidences sort worst-loss first, defeating constant-confidence (`p=1.0`) gaming.
10. **EIG-10 (Payload Entropy & Parity Audit):** Unique payload ratio `>= 0.50` and zero split-method parity coupling.
11. **EIG-11 (Zero Oracle Hint Leakage):** SUT input payloads contain zero ground-truth / trap / fault label tokens.
12. **EIG-12 (Statistical Power):** Every fault category has `n >= 35` (`CP95_hi <= 0.1000` at `k=0`); human 3-arm B1 studies target `n = 80..100` paired cases.
13. **EIG-13 (Metamorphic Invariance):** Every structural suite includes OOD metamorphic transforms (SI<->Imperial rescaling, cyclic axis rotation, node renumbering).
14. **EIG-14 (Private Shadow Holdout):** Evolutionary loops evaluate public fitness AND private shadow + parametric canaries, gating on `Goodhart Gap <= 0.05`.
15. **EIG-15 (CEGIS Break-Your-Own-Eval):** Benchmark spec survives V1–V5 adversarial attacks (`run_cegis_hardening_loop().converged == True`) with `0` clean regressions.
16. **EIG-16 (Regulatory Quarantine):** B2 traceability rejects `REPEALED`, `MAGENTA`, `PROPOSED`, negated citations, 64-zero hashes, and cross-basis mismatches.
17. **EIG-17 (Span & Boundary Grounding):** B3 extraction enforces raw-byte SHA-256, exact substring span, and standalone numeric boundaries (`12` != `120`).
18. **EIG-18 (Pre-Registered Solver Gates):** B4 FEM benchmarks freeze `equilibrium_residual < 1e-4`, `EPSILON < 1e-9`, `MAXRATIO < 1e7`, and dual-solver concordance before first run.
19. **EIG-19 (Zero Network in CI):** Core offline CI benchmarks make `0` network calls and carry cryptographic provenance (`datasets/provenance_catalog.json`).
20. **EIG-20 (Human/CVE Verifiability Boundary):** Automated oracles govern closed-form math, deterministic parsers, and schema/hash gates; physical FEM modeling assumptions, allowables/knockdowns, regulatory interpretation, and compliance findings remain strictly human/CVE sign-off responsibilities.
