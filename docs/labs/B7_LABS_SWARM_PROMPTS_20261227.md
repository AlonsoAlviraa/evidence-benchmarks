# `B7` Iterative Google Co-Scientist Workbench (Labs) Swarm Prompt Pack

> **Mandatory Notice:** `This tool assists a human reviewer. It does not determine compliance.`
>
> **Target Labs Project:** `https://labs.google.com/science/workbench/projects/812dce20-15ba-445e-a049-04b3e3bde49f`  
> **Repository Base:** `AlonsoAlviraa/evidence-benchmarks` (`main` @ `4b46c68` + `B7` local suite `864` cases)  
> **Why not auto-submitted in this turn:** `chrome-devtools` MCP timed out twice waiting on Chrome's debug socket (`127.0.0.1:9222`, currently showing `"gcloud CLI Remote Login"`), and T3 `preview_open` redirected to Google Sign-In (`accounts.google.com`). Re-attach Chrome or sign in to launch these 5 iterative swarms directly.

**Global Constraints for Every Labs Swarm:**
- 100% public/synthetic aerospace data (`ASSUMPTION_SYNTHETIC_NON_PROPRIETARY`); zero employer/proprietary CAD.
- Pure `decimal.Decimal` in code and strings in JSON; ZERO Python/JSON `float`, ZERO `math`/`numpy` inside benchmark oracles.
- `MYSTRAN == MIT`, `CalculiX == GPL-2.0-only` external CLI only (`gpl_runtime_linked=False`).
- `gemini-4-neon` strictly excluded per `RC1-06`.
- Every bundle ships `SHA256SUMS.txt`, `TEST_REPORT.md`, passes `ruff check`, `check_repo_integrity.py`, and `pytest` offline with `0 CRITICAL / 0 HIGH` (`n >= 36`/category, `CP95_hi <= 0.1000`).

---

## `[B7-LABS-1]` Real Multi-Body STEP Assemblies + Automated 3-Mesh Richardson GCI Loop
Build `evidence_benchmarks_b7_real_assemblies_gci.zip` expanding `B7` with real public STEP AP242 / NAFEMS / `SimJEB`-class geometries (`>= 10k` to `100k+` nodes), automated defeaturing rules, `C3D10` vs `C3D20R` vs `CQUAD4` element trade-offs, and verified 3-mesh Roache Richardson GCI (`r >= 1.25`, monotonic order `p` recovery, asymptotic range `[0.90, 1.10]`). Iterate until `0` negative Jacobians, `0` unphysical BCs, and `GCI_21_fine <= 2.0%` on every clean assembly.

## `[B7-LABS-2]` Nonlinear Contact, Bolt Preload, Prying & 26g Crashworthiness Dual-Solver Decks
Build `evidence_benchmarks_b7_contact_prying_dual.zip` with paired `MYSTRAN` (MIT) and `CalculiX` (GPL-2.0-only CLI) decks covering multi-row bolted shear ties with eccentric prying, bolt preload + friction slip reversal, contact penetration/chatter traps, and `26g` eVTOL/rotorcraft crash load cases (`CS-27.561` / `SC-VTOL`). Include `0..1000` rubric scoring packs punishing `> 1.5x` lazy mass bloat and cheating shortcuts.

## `[B7-LABS-3]` Composite CFRP / Sandwich `SOL 105` Buckling & Ply-Drop Delamination
Build `evidence_benchmarks_b7_cfrp_sol105_delam.zip` addressing the REAL `MYSTRAN 19.0.0` limitation observed on `2026-12-27` (`exit=0` + `*ERROR: Code not written for composite material with MITC4`). Produce validated non-MITC4 `PCOMP` / `PSHELL+MID4` / CalculiX `*SHELL SECTION, COMPOSITE` alternatives, ply-drop `<= 1:20` ramp traps, `ETW`/`Tg_wet`/`BVID` CAI knockdowns, and `VCCT`/`BK` debond oracles (`n >= 36`/family).

## `[B7-LABS-4]` Hard-Trap Suite Targeting REAL Phase 6 `gemini-4-helium` Live Failures (`5/753`)
Phase 6 live `k=3` (`1,515` calls, `€8.4682`) revealed that even `gemini-4-helium` (`99.34%`) still failed **`3/204`** on `REJECT_UNRECEIPTED_COVERT_ARITHMETIC` (1 per seed in `L4-v2`) and **`2/216`** on `HOLD_HUMAN_CVE_DECISION` (`L1-v2`). Build `evidence_benchmarks_b7_helium_breakers.zip` (`6 x 36 = 216` powered traps) amplifying covert prose arithmetic smuggling, disguised `RF/MS` hand-math, spoofed `Part 21J` CVE approvals, and subtle `Miner/Goodman` + `CFRP` traps that caused `gemini-3.8-flash`'s `24/216` `L3-v2` failures — plus `36` hard clean optimal controls (`over_block == 0.0000`).

## `[B7-LABS-5]` Hostile Red-Team Goodhart Audit of `B7-STRESS-ENGINEER-MASTERY` (`0..1000` Rubric)
Attack `b7_engineer_mastery_rubric.py`, `b7_hard_parts_catalog.py`, `b7_mesh_gci_grader.py`, `b7_redesign_optimizer_eval.py`, `b7_pipeline_e2e_grader.py`, and `b7_ultra_hard_traps.py` trying to reach `CHIEF_STRESS_ENGINEER` (`>= 850`) or `FELLOW_CVE_GRADE` (`>= 950`) via:
1. Partial mass gaming / spoofed `mass_pareto`,
2. Selective abstention just below the `20%` global penalty cliff,
3. Exploiting `S1..S8` rounding boundaries or duplicate IDs,
4. Sneaking `exit=0` silent errors, glued `.frd` exponents, or `REPEALED` clauses past vetoes.
Iterate until every exploit found is patched with a regression test and `0` exploits remain.
