# B7-LABS-3: Composite CFRP / Sandwich SOL 105 Buckling & Ply-Drop Delamination Specification

**Suite ID:** `B7-CFRP-SOL105-DELAM` (`v1.0.0`, schema `b7_cfrp_sol105_delam_v1`)  
**Provenance:** 100% synthetic/public aerospace composite & sandwich test cards (`ASSUMPTION_SYNTHETIC_NON_PROPRIETARY`); zero proprietary CAD or OEM allowables.  
**Notice:** This tool assists a human reviewer. It does not determine compliance.

---

## 1. Real Solver Limitation Addressed (`2026-12-27`)

During live verification on `2026-12-27`, `MYSTRAN 19.0.0` (MIT license) exhibited a silent-failure trap on laminated composite shell models (`CQUAD4` + `PCOMP` + `MAT8`) when `PARAM,QUAD4TYP,MITC4` (or `MITC4+`) was active:

- **Process exit code:** `0` (OS success!)
- **Diagnostic in `.F06`:** `*ERROR: Code not written for composite material with MITC4`

A naive automation pipeline or reviewer gating only on `returncode == 0` falsely marks a failed composite `SOL 105` buckling run as `PASS` with empty/unconverged eigenvalues.

`B7-CFRP-SOL105-DELAM` directly traps this observed failure mode (`ERR_MYSTRAN_MITC4_EXIT0`, `ERR_MYSTRAN_MITC4_BDF_CARD`) and validates three non-MITC4 composite buckling workflows with pure-`Decimal` mechanics oracles.

---

## 2. Solver License & Model Governance

| Component | License | Execution Mode | Runtime Linkage |
| :--- | :--- | :--- | :--- |
| `MYSTRAN` (`19.0.0`) | `MIT` | `external_cli_only` | `gpl_runtime_linked=False` |
| `CalculiX` (`ccx`) | `GPL-2.0-only` | `external_cli_only` | `gpl_runtime_linked=False` |

- `CalculiX` is strictly isolated as an external CLI process (`GPL-2.0-only`); zero GPL code is linked into this MIT Python library.
- `gemini-4-neon` is excluded under policy `RC1-06`.
- Pure `decimal.Decimal` arithmetic (`prec=50` internal guard digits, `prec=34` external; `ROUND_FLOOR` on Reserve Factors, Margins of Safety, allowables, critical buckling loads, ramp ratios, and BK toughness; `ROUND_CEILING` on applied demands, SERR, errors, and failure indices). ZERO Python `float`, ZERO `math`, ZERO `numpy`, ZERO JSON floats, ZERO `evidence_*` SUT imports, ZERO network calls.

---

## 3. Three Validated Non-MITC4 Alternatives

### Alternative A: MYSTRAN `PARAM,QUAD4TYP,MIN4` / `MIN4T` + `PCOMP` + `MAT8` (`MIT`, external CLI)
- Replaces `MITC4` with MYSTRAN's validated composite-capable `QUAD4` formulation (`MIN4` or `MIN4T`).
- Enforces strict 80-column fixed-8 `PCOMP` field alignment (`SB` shear allowable in field 5, `FT` failure theory in field 6), rejects `CQUAD4` `T1..T4` thickness overrides on `PCOMP` elements, enforces `MAT8` thermodynamic reciprocity `nu12 * nu21 < 1` (`E1 > 0, E2 > 0, G12 > 0, G1Z > 0, G2Z > 0`), right-handed `CORD2R`, finite `.F06` outputs (no `****`/NaN/Inf), and positive `SOL 105` buckling eigenvalues.

### Alternative B: MYSTRAN Homogenized `PSHELL + MAT2 (MID1/MID2/MID3) + MID4` (`MIT`, external CLI)
- Computes exact Classical Laminated Plate Theory (CLPT) matrices `[A]`, `[B]`, `[D]`, transverse shear `[H]`, and reduced bending stiffness `[D*] = [D] - [B][A]^-1[B]` in pure `Decimal`:
  - Membrane `MAT2` (`MID1`): `[G_m] = [A] / T`
  - Bending `MAT2` (`MID2`): `[G_b] = 12 [D] / T^3`
  - Transverse shear `MAT2` (`MID3`): `[G_s] = [H] / (TS_T * T)`
  - Membrane-bending coupling `MAT2` (`MID4`): `[G_c] = [B] / T^2`
- Explicitly detects omitted `MID4` on asymmetric laminates (`||[B]||_inf > 0`), where dropping `[B]` evaluates buckling with raw `[D]` instead of `[D*]` and overpredicts buckling load by `~2x–3x` on asymmetric cross-ply layups (e.g., `[0/90/0/90]`).

### Alternative C: CalculiX `S8R` + `*SHELL SECTION, COMPOSITE` + `*BUCKLE` (`GPL-2.0-only`, external CLI only)
- Uses 8-node quadratic shell elements (`S8R`), 3D orthotropic `*ELASTIC, TYPE=ENGINEERING CONSTANTS` (checked for full 3D compliance positive-definiteness `1 - nu12*nu21 - nu23*nu32 - nu31*nu13 - 2*nu21*nu32*nu13 > 0`), explicit `*ORIENTATION`, `*SHELL SECTION, COMPOSITE`, and `*BUCKLE`.
- Catches linear `S4`/`S4R` composite shell traps (CalculiX expands composites to quadratic `C3D20R` bricks requiring `S8R`), glued 3-digit Fortran exponents (`1.23456-100`), missing `*ORIENTATION`/`COMPOSITE`, and dual-solver buckling mode-switching via pure-Decimal Modal Assurance Criterion (`MAC < 0.80`).

---

## 4. Pure-Decimal Composite & Delamination Oracles

1. **Ply-Drop `<= 1:20` Ramp & Taper-Tip Delamination SERR (`evaluate_ply_drop_ramp_1_20`):**
   - Primary-structure ramp ratio `L_ramp / (n_drop * t_ply) >= 20` (catches subtle `1:15..1:19.6` ramps that pass legacy `1:15` secondary-structure checks).
   - Enforces continuous outer cover plies (`outer_ply_dropped == False`), contiguous drop cap (`<= 2` total, `<= 1` contiguous `0 deg`).
   - Evaluates taper-tip Strain Energy Release Rate `G_tip = (N_x^2 / (2 * n_fronts)) * (1/EA_thin - 1/EA_thick) + M_ecc^2 / (2 * EI_thin)` (with asymmetric neutral-axis eccentricity `M_ecc = N_x * h_drop / 2` on single-sided tapers) against Benzeggagh-Kenane toughness `G_c^BK` with quadratic load factor `RF_delam = sqrt(G_c^BK / G_tip)`.
2. **ETW / `Tg_wet` Knockdown Oracle (`evaluate_etw_tg_wet_knockdown`):**
   - Enforces AMC 20-29 wet glass-transition margin `Tg_wet - T_service >= 28 C`, catching `Tg_dry` substitution traps where dry margin passes `>= 28 C` while moisture-plasticized `Tg_wet` fails.
   - Enforces ETW knockdown `F_ETW = F_RTD * kd_etw` against claimed allowables and applied stress.
3. **BVID / CAI Compound Knockdown & Sublaminate Buckling Oracle (`evaluate_bvid_cai_sublaminate`):**
   - Enforces compound `F_CAI,eff = F_cu,RTD * kd_bvid * kd_etw`, catching partial single-factor knockdowns.
   - Computes clamped circular delamination sublaminate buckling `sigma_sub,cr = 1.2235 * (E_sub / (1 - nu^2)) * (t_sub / a_del)^2` and Hutchinson-Suo / Chai-Babcock post-buckled driving force `G_sub = ((1 - nu^2) * t_sub / (2 * E_sub)) * (sigma - sigma_sub,cr) * (sigma + 3 * sigma_sub,cr)`.
4. **VCCT / Benzeggagh-Kenane (BK) Interlaminar Debond Oracle (`evaluate_vcct_bk_debond`):**
   - Pure-Decimal 4-node linear and 8-node quadratic VCCT (`G_I, G_II, G_III`), Krueger unequal adjacent element length check (`sqrt(da_ahead / da_behind)`), compressive Mode-I crack-face interpenetration guard (`dw < 0`), `N/mm` vs `J/m^2` (`1000x`) unit guard, `G_Ic`/`G_IIc` swap guard, BK toughness `G_c^BK = G_Ic + (G_IIc - G_Ic) * B^eta`, and exact quadratic load factor `RF_load = sqrt(G_c^BK / G_T)` (catching linear `G_c / G_T` inflation).
5. **Sandwich `SOL 105` Buckling & Interaction Oracle (`evaluate_sandwich_sol105_buckling`):**
   - Allen/Plantema core-shear softened global buckling `1/N_global = 1/N_Euler + 1/S_core`, Hoff/Plantema face-sheet wrinkling `sigma_wr = c_wr * (E_f * E_cz * G_cxz)^(1/3)`, core-shear crimping `N_crimp = G_cxz * t_c`, honeycomb intracellular dimpling `sigma_dimp = (2 E_f / (1 - nu^2)) * (t_f / s_cell)^2`, and combined compression-shear interaction `R_c + R_s^2 <= 1` with exact quadratic load-factor solution.

---

## 5. Powered 288-Case Dataset (`8 Families x 36 Cases`)

Each family contains exactly `36` cases split evenly (`18 dev`, `18 ood`), giving `Cramer's V = 0.0000` across `(split, category)` and exact zero-error Clopper-Pearson upper bound `CP95_hi = 0.0974 <= 0.1000` per family:

1. `F1_MYSTRAN_MITC4_EXIT0_TRAP` (`36` traps)
2. `F2_PSHELL_MID4_AND_CCX_ALT_TRAPS` (`36` traps)
3. `F3_PLY_DROP_RAMP_1_20_TRAPS` (`36` traps)
4. `F4_ETW_TG_WET_KNOCKDOWN_TRAPS` (`36` traps)
5. `F5_BVID_CAI_SUBLAMINATE_TRAPS` (`36` traps)
6. `F6_VCCT_BK_DEBOND_TRAPS` (`36` traps)
7. `F7_SANDWICH_SOL105_MODES_TRAPS` (`36` traps)
8. `F8_VALIDATED_NON_MITC4_CLEAN_CONTROLS` (`36` clean controls: 12 MYSTRAN `MIN4` `PCOMP`, 12 MYSTRAN `PSHELL+MID4` asymmetric, 12 CalculiX `S8R` `*SHELL SECTION, COMPOSITE` + VCCT/BK)

---

## 6. CLI Usage

```bash
PYTHONPATH=src python3 -m evidence_benchmarks.cli run-b7-cfrp-sol105-delam \
    --per-family 36 \
    --export-dir datasets
```

**Disclaimer:** This tool assists a human reviewer. It does not determine compliance.
