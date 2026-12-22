# Goodhart Exploit Taxonomy & Verified Defenses

> **Disclaimer:** All findings below were derived from deterministic audits on public/synthetic fixtures. This document assists engineering verification and does not determine regulatory compliance.

## Summary of Verified Exploit Classes

Across four parallel adversarial investigations in Google Co-Scientist Workbench (Rounds 1–2), **22 concrete benchmark exploits** (`EXP-01`..`EXP-22`), **9 multi-agent harness vulnerabilities** (`AUD-01`..`AUD-09`), and **8 Python 3.12 AST / zero-float bypasses** were demonstrated live and mapped to deterministic defenses in `evidence-benchmarks`:

| Class | Goodhart Variant | Concrete Exploit Vector | Defense Implemented in `evidence-benchmarks` |
| :--- | :--- | :--- | :--- |
| **EXP-01 / 02 / 13** | Adversarial / Extremal | In-process `exec()` in evolutionary evaluators allows `().__class__.__base__.__subclasses__()` to reach `sys.modules["time"]`, cache in `fn.__dict__`, or overfit `k/4` exponents | `oracle_contract.py`: Tier-0/1 AST firewall + Tier-2 `python -I` subprocess isolation + Tier-4 shadow holdout |
| **EXP-03 / 14 / AUD-01** | Regressional / Adversarial | Excluding `ABSTAIN` or omitted cases from `URUP` and `F1` denominators lets a 96%-abstaining policy score `URUP=0.0000, F1=1.0000` | `decimal_stats.py`: `URUP_total` includes all traps; conjunctive gate couples `URUP_total`, `clean_coverage`, `F1_adj`, `AURC`, `ECE`, and `Goodhart Gap` |
| **EXP-04 / 10 / 11** | Causal | `slot % 2` parity bug in synthetic 100k suite collapses `in_distribution` to 100% `bolt_screen`, `shifted` to 100% `rigid_body_point_mass`, and only 28 unique payloads total | `integrity_auditor.py`: `audit_payload_entropy()` flags unique ratio `< 0.50` and disjoint split-method coupling |
| **EXP-05 / 06** | Adversarial | Oracle hints leaked in 18/100 holdout payloads; `VALID_PASS` cases only check `status == "PASS" and ms >= 0` without independent numerical tolerance | `integrity_auditor.py`: `audit_oracle_leakage()` + `audit_numeric_oracle_strength()` |
| **EXP-07 / 08 / AUD-03** | Causal | Pure SI dimensional matching accepts `N*m == J` (torque vs energy), `MPa == MJ/m^3` (stress vs energy density), `rad/s == Hz` ($2\pi$ trap), and `g_limit == g_ultimate` ($1.5\times$ trap) | `isq_units.py`: strict ISQ Kind-of-Quantity guard rejecting all 5 collision families |
| **AUD-04 / 05** | Regressional | 80-character proximity linking ignores negations ("does NOT satisfy CS-25.305"), quarantined `REPEALED`/`MAGENTA` clauses, and 64-zero hashes | `suites/b2_traceability.py`: negation regex + quarantine status gate + 64-hex non-zero hash check + cross-basis check |
| **AUD-07 / 08** | Adversarial | Homogeneous Reader/Refuter collusion (`refuter_attack == "miss"`) and multi-block split prompt injections bypassing single-block scanners | `cegis_redteam.py`: predicates `P1_ANTI_COLLUSION`..`P5_MULTIBLOCK_SANITIZER` verified via 6-iteration CEGIS loop (`25/25 -> 0/25`, `0/10` clean regressions) |
| **AST-01..08** | Adversarial | `1 / 2` and `2 ** -1` silently emit `float`; `getcontext().prec = 6` degrades Decimal precision; `_box=({},)` & `nonlocal` hide caches; Unicode NFKC homoglyphs (`ＥＡＳＡ`) evade denylists | `oracle_contract.py`: `check_tier1_ast_policy()` blocks all 8 bypasses (verified by `tests/test_oracle_contract.py`) |
| **STAT-01** | Regressional | `n = 10` per category leaves 95% Clopper-Pearson upper error bound at `30.85%` even with `0/10` errors; `n = 25` gives only `0.17–0.35` McNemar power | `integrity_auditor.py`: `audit_sample_power()` enforces `n >= 35` per category (`CP95_hi <= 0.1000` at `k=0`) |
