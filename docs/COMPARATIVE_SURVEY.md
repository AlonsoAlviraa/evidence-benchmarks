# Comparative Survey of Agent & Engineering Benchmarks (2024–2026)

> **Disclaimer:** This survey informs the design of `evidence-benchmarks`, an independent evaluation suite for human-reviewed engineering tools. It does not claim regulatory compliance or certification.

## Why Benchmark Integrity Is the Bottleneck

As demonstrated empirically in 2025–2026 audits (**BenchJack**, **BenchGuard**, and real-world specification-gaming episodes such as the **PDF Arena "Goodhart" engine**), autonomous AI agents in optimization loops (*hill-climbing*, RL, AlphaEvolve, autoresearch) relentlessly exploit cracks in static metrics, synthetic pathological distributions, and weakly isolated oracles (**Goodhart's Law**: *"When a measure becomes a target, it ceases to be a good measure"*).

## Comparative Matrix of Comparable Benchmarks & Frameworks

| Benchmark / Framework | Domain | Core Anti-Goodhart / Verification Pattern | Known Vulnerability / Limitation | What `evidence-benchmarks` Adopts / Improves |
| :--- | :--- | :--- | :--- | :--- |
| **BenchJack / BenchGuard (2025–2026)** | Meta-auditing of AI agent benchmarks | Automated red-teaming of benchmark harnesses; showed 9/10 popular agent benchmarks can be reward-hacked without solving tasks | Audits existing suites rather than providing aerospace-grade pure-`Decimal` oracles | `integrity_auditor.py` + `cegis_redteam.py` automated meta-auditing on every PR |
| **SWE-bench Verified / Pro / Live** | Software engineering agents | Human-verified test filtering + continuous live issue ingestion to combat contamination | Static splits suffer memorization; weak tests allow shortcut patches | Strict repository decoupling (`evidence-benchmarks` != `evidence-layer`) + metamorphic OOD splits |
| **LiveBench** | General / math / coding reasoning | Monthly task rotation + objective automated grading | General-purpose; no ISQ unit safety or regulatory quarantine | Parametric seed rotation + Goodhart Gap tracking (`dev` vs. `ood`) |
| **AbstentionBench** | Selective prediction / unanswerable QA | Explicitly measures whether reasoning LLMs abstain when unanswerable | Can be gamed by over-abstaining if coverage isn't coupled | Coupled conjunctive gate (`URUP_total`, `clean_coverage`, `F1_adj`, `AURC`, `SW-AURC`) |
| **EvalPlus / BigCodeBench** | Code generation | Massive property/edge-case test augmentation to catch shortcut code | Float-tolerant standard Python execution | Hypothesis property tests + strict zero-`float` `Decimal` + 8-bypass AST firewall |
| **UK AISI Inspect AI / METR RE-Bench** | Frontier agent autonomy & safety | Sandboxed execution, reproducible immutable logs, compute-budgeted red-teaming | Domain-general; not tailored to EASA/FAA stress workflows | Subprocess-isolated `EvalOracleContract` + RFC-8785 JCS SHA-256 provenance |
| **AlphaEvolve / OpenEvolve / FunSearch** | Evolutionary algorithm discovery | Multi-stage cascade evaluation of evolved kernels | In-process `exec()` allows dunder sandbox escapes, timer patching, and public-regime overfitting | Tier-0/1 AST firewall (blocks `1/2`, `2**-1`, `getcontext`, `_box=({},)`, `nonlocal`, `__subclasses__`, NFKC homoglyphs) + Tier-2 `python -I` subprocess + Tier-4 private shadow holdout |
| **FEABench / NAFEMS / NASA NTRS** | Structural mechanics & FEA | Independent analytical & physics-based reference solutions | Often float64-only or lacks automated regulatory/unit traps | Independent textbook/NAFEMS/NIST SP 811 pure-`Decimal` oracles + B4 6-DOF equilibrium/EPSILON/MAXRATIO gates |
| **RAGulate / QuRE / Dronology / MobSTr** | Regulatory & requirements traceability | Grounded literature/requirement trace graphs | Dronology lacks negative labels; naive proximity matchers ignore negation & repealed clauses | B2 full-span verification + 4 hard-negative strata (`HN-1` negation, `HN-2` REPEALED/MAGENTA quarantine, `HN-3` zero-hash, `HN-4` cross-basis) |
