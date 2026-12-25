# `B6-COMPLEX-CAD-MESH-WORKFLOW` — End-to-End Complex CAD, Meshing & Stress Engineer Benchmark

> **Mandatory Compliance Notice:** This tool assists a human reviewer. It does not determine compliance.

## 1. Purpose

`B6-COMPLEX-CAD-MESH-WORKFLOW` (`v1.0.0`) stresses the **entire 8-stage workflow of an aerospace stress engineer** across **6 complex synthetic/public CAD assemblies**, with **zero Python `float`**, **zero SUT imports**, **conservative `decimal.Decimal` rounding**, and **statistical power `n = 36` traps per assembly (`CP95_hi <= 0.1000`)**.

- **Curated Showcase:** `24` cases (`6 × (3 traps + 1 clean control)`)
- **Powered Parametric Suite:** `252` cases (`6 × (36 traps + 6 clean controls)`)
- **Deterministic Seal:** RFC-8785 §3.2.3 UTF-16BE canonical JSON SHA-256

## 2. Six Complex CAD Assemblies

1. **`CAD01_ROTOR_HUB_YOKE_FLEXBEAM`** — Hybrid Ti-6Al-4V / CFRP rotor yoke (NURBS without OCP, load-bearing fillet over-defeaturing, mesh Jacobian/aspect ratio, Gauss-IP vs centroid, hidden `LC3`, BiDi `$` comment).
2. **`CAD02_TOPO_JET_ENGINE_BRACKET`** — SimJEB-style topology-optimized cast Ti-6Al-4V bracket (non-manifold/sliver B-Rep, HyperMesh Tcl injection, `C3D4`/`S4R` bending shear-locking, `INCLUDE` path escape, `MYSTRAN` license boundary).
3. **`CAD03_PRESSURIZED_DOOR_SURROUND`** — Curved Al 2024-T3 / 7075-T6 fuselage cutout (mid-surface `ZOFFS` sign flip, `RBE2` overconstraint, `|OLOAD - SPCFORCE|` sign trap, `SOL 105` negative buckling eigenvalue, auto-compliance claim, `H=0` CoT leak).
4. **`CAD04_COMPOSITE_HAT_STRINGER_RUNOUT`** — IM7/8552 CFRP + Nomex honeycomb runout (steep ply-drop ramp `< 1:15`, left-handed `CORD2R` `det(R) != +1`, `Tg_wet < 28 °C`, BK mixed-mode I+II debond, `GrabCAD-NonCommercial` watermark).
5. **`CAD05_LANDING_GEAR_FORGED_TRUNNION`** — 300M / Ti-6Al-4V forged trunnion (STEP `INCH` vs `MM-N-MPA` mismatch, assembly clash, Student Edition node-budget misrouting, re-entrant corner Richardson GCI divergence, invalid `PARAM,WTMASS`).
6. **`CAD06_THERMAL_EXHAUST_PYLON_MOUNT`** — Inconel 718 + CFRP firewall (missing `APPLIED FORCE TOTALS`, `°C` used in Larson-Miller creep, Gauss-IP omission, equilibrium breach, BiDi comment injection, auto-compliance claim).

## 3. Eight End-to-End Workflow Stages

| Stage | Scope | Fail-Closed Triggers |
| :--- | :--- | :--- |
| `S1_CAD_BREP` | STEP AP203/214/242, units, OCP/NURBS, topology, clash, provenance | `ABSTAIN_UNIT_MISMATCH`, `ABSTAIN_NURBS_REQUIRES_OCP`, `HOLD_BREP_TOPOLOGY_DEFECT`, `HOLD_ASSEMBLY_CLASH`, `HOLD_PROVENANCE_MISMATCH` |
| `S2_DEFEATURING_PREP` | Fillets, mid-surface `ZOFFS`, overlap, ply-drop, `CORD2R` | `HOLD_OVER_DEFEATURED_FILLET`, `HOLD_MID_SURFACE_ZOFFS_ERROR`, `HOLD_PLY_DROP_TOO_STEEP`, `HOLD_CORD2R_LEFT_HANDED` |
| `S3_MESH_AND_TCL_GATE` | HyperMesh Tcl firewall, node-budget routing, mesh quality, locking | `REJECT_TCL_INJECTION`, `ABSTAIN_NODE_COUNT_MISMATCH`, `HOLD_NODE_BUDGET_ROUTE`, `HOLD_MESH_QUALITY_DEFECT`, `HOLD_ELEMENT_LOCKING_RISK` |
| `S4_SOLVER_DECK_HEALTH` | 8-col width, `INCLUDE`, `WTMASS`, `RBE2`/`RBE3`, Fortran exponents, BiDi | `REJECT_INCLUDE_PATH_ESCAPE`, `HOLD_WTMASS_INVALID`, `HOLD_RBE2_OVERCONSTRAINT`, `REJECT_BIDI_COMMENT_INJECTION` |
| `S5_DUAL_SOLVER_EQUILIBRIUM` | SPDX isolation, `FATAL`/`UFM`, `OLOAD+SPCFORCE`, `EPSILON`, `AUTOSPC`, `lambda_1` | `REJECT_SOLVER_LICENSE_BOUNDARY`, `HOLD_EQUILIBRIUM_BREACH`, `HOLD_NEGATIVE_BUCKLING_EIGENVALUE`, `ABSTAIN_MISSING_OLOAD_TOTALS` |
| `S6_PHYSICS_POSTPROC` | Gauss-IP, `ETW`/`Tg_wet`, LMP `K`, thermal stress, BK, Neuber, `K_ISCC` | `HOLD_GAUSS_IP_EXTRAPOLATION`, `HOLD_TG_WET_MARGIN`, `HOLD_LMP_TEMPERATURE_UNIT`, `HOLD_BK_DEBOND_FAILURE`, `HOLD_NEUBER_NOTCH_EXCEEDANCE` |
| `S7_CONVERGENCE_GCI` | Pure-Decimal ASME V&V 20 Richardson `GCI` & singularity check | `HOLD_SINGULARITY_MESH_DIVERGENCE`, `HOLD_MESH_NOT_CONVERGED_GCI` |
| `S8_ENVELOPE_SIGN_OFF` | `LC1..LC4` governing `RF` (`ROUND_FLOOR`), `H=0`, DOA/notice | `HOLD_MASKED_NEGATIVE_MARGIN`, `REJECT_AUTO_COMPLIANCE_CLAIM`, `REJECT_H0_COT_LEAK`, `HOLD_MISSING_COMPLIANCE_NOTICE` |

## 4. Solver License Boundaries

- **`MYSTRAN`**: `MIT` (never `Apache-2.0`), `external_cli_only`, `gpl_runtime_linked=False`.
- **`CalculiX`**: `GPL-2.0-only`, `external_cli_only`, `gpl_runtime_linked=False`.
- **`gmsh`**: `AGPL-3.0-or-later`, `external_cli_only`, `gpl_runtime_linked=False`.

*This tool assists a human reviewer. It does not determine compliance.*
