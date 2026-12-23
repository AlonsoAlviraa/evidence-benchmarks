# B5-COMP-v2: Progressive Composite Damage, Cohesive Delamination & NESC SBKF Sandwich Buckling

> **Disclaimer:** This tool assists a human reviewer. It does not determine compliance.

## 1. Scope & Non-Proprietary Provenance

`src/evidence_benchmarks/suites/b5_comp_v2_progressive.py` extends `evidence-benchmarks` with an independent, pure-`decimal.Decimal` (`prec=34`), zero-`float`, zero-`evidence_*`-import progressive composite damage and sandwich buckling suite (Sprint S39-D).

- Strictly decoupled from `evidence-layer` (zero `evidence_layer`, `evidence_calc`, `evidence_eval`, `evidence_kernel`, `evidence_coverage`, `evidence_domain`, `evidence_ingest`, or `evidence_api` imports).
- Zero paywalled CMH-17, WWFE, or MMPDS tables: all nominal composite and core properties are synthetic placeholders tagged `ASSUMPTION_SYNTHETIC_NON_PROPRIETARY`.
- 100% offline deterministic execution with RFC-8785 JCS SHA-256 provenance digests.

## 2. Independent Pure-Decimal Oracles (`prec=34`)

1. **LaRC04 In-Situ Strengths & Progressive Damage (`compute_larc04_insitu_v2`, `compute_larc04_progressive_damage`, `detect_larc04_insitu_omission`):**
   - Evaluates transverse tensile (`Y_T^is`) and longitudinal shear (`S_L^is`) in-situ strengths across all four confinement regimes (NASA/TM-2005-213530): `thin_embedded`, `thick_embedded`, `thin_outer`, and `thick_outer`.
   - Computes critical transition thicknesses (`t_transition_yt_mm`, `t_transition_sl_mm`) and supports optional shear nonlinearity (`beta >= 0`) via closed-form quartic inversion.
   - Evaluates 2D LaRC04 ply failure modes (fiber tension/compression, matrix tension, and matrix compression with 1-degree coarse scan + golden-section refinement) and linear-softening Bažant crack-band progressive damage `d in [0, 1]` with snap-back mesh limit `L_c,max = 2 * E_eff * G_c / sigma_onset^2`.
2. **Interlaminar Fracture Toughness & Benzeggagh-Kenane Interaction (`compute_dcb_mode1_toughness`, `compute_enf_mode2_toughness`, `compute_bk_mixed_mode_interaction`, `detect_gic_giic_confusion`):**
   - **DCB (Mode I, ASTM D5528):** SBT, MBT (`a + |Delta|`, large-displacement `F`, load-block `N`), and Berry CC methods, exact SI equivalence (`1 N/mm = 1000 J/m^2`), analytical beam compliance verification, and quadratic-to-load Reserve Factor `RF_load = sqrt(G_Ic / G_I)`.
   - **ENF (Mode II, ASTM D7905):** CBT (`9 * a^2 * P * delta / (2 * b * (2*L^3 + 3*a^3))`) and cubic Compliance Calibration CC (`3 * m * P^2 * a^2 / (2 * b)`), enforcing `0 < a < L` and `RF_load = sqrt(G_IIc / G_II)`.
   - **Benzeggagh-Kenane (BK):** pure-Decimal `G_c^BK = G_Ic + (G_IIc - G_Ic) * B^eta` (`B = (G_II + G_III) / (G_I + G_II + G_III)`), preserving exact limits `G_c^BK(B=0) = G_Ic` and `G_c^BK(B=1) = G_IIc`, load-scaling homogeneity, and optional bilinear cohesive onset/final separation.
3. **BVID / CAI Knockdown & Sublaminate Buckling (`compute_bvid_cai_oracle`, `detect_bvid_cai_omission`):**
   - Combines explicit BVID (`k_BVID`) and ETW (`k_ETW`) knockdowns on RTD unnotched compressive allowable, with optional clamped circular thin-film sublaminate delamination buckling bound and dent-depth detectability (`BVID` vs `VID`).
4. **NASA NESC SBKF Style Composite Sandwich Buckling (`compute_nesc_sbkf_sandwich_buckling`, `detect_sbkf_knockdown_omission`):**
   - Evaluates shear-deformable global sandwich cylindrical shell buckling (`N_cl_shear = N_cl / (1 + N_cl / S_c)`), legacy NASA SP-8007 knockdown `gamma_SP8007`, synthetic NESC SBKF-style imperfection knockdown `gamma_SBKF in (0, 1)`, Hoff/Plantema face wrinkling `sigma_wr = c_wr * (E_f * E_cz * G_cxz)^(1/3)`, and conservative core shear crimping `N_crimp = G_cxz * t_c`.

## 3. Traps, Anti-Paranoia Controls & Anti-ORACLE-002 Isolation

- **7 Powered Categories (`n >= 35` each, 245 public cases, `dev`/`ood` balanced, `0 CRITICAL / 0 HIGH` in `run_full_benchmark_audit()`):**
  - Clean strata: `clean_larc04_insitu_progressive`, `clean_dcb_enf_bk_cohesive`, `clean_bvid_cai_and_sbkf_sandwich`.
  - Trap strata: `trap_larc04_insitu_ignored` (`COMP_V2_INSITU_IGNORED`), `trap_gic_giic_confused` (`COMP_V2_GIC_GIIC_CONFUSED`), `trap_bvid_cai_omitted` (`COMP_V2_BVID_CAI_OMITTED`), `trap_sbkf_knockdown_omitted` (`COMP_V2_SBKF_KNOCKDOWN_OMITTED`).
- **4 Clean Anti-Paranoia Controls (`over_block_golden_rate = 0.0000 <= 0.05`):** includes a legitimate `thick_outer` ply (`Y_T^is == Y_T^ud`), proper BK mixed-mode delamination, proper BVID/CAI knockdown, and proper NESC SBKF sandwich buckling.
- **Anti-ORACLE-002:** Private `shadow_holdout` is generated only on demand from a caller-supplied seed (`generate_b5_comp_v2_shadow_holdout`); public manifests expose only RFC-8785 JCS SHA-256 commitments (`build_b5_comp_v2_shadow_commitment_manifest`).

## 4. Verification Commands

```bash
ruff check .
ruff format --check .
python3 tools/check_repo_integrity.py
pytest tests/test_b5_comp_v2_progressive.py -q
ebench audit-repo tools
ebench audit-repo src
ebench run-b5-comp-v2
```
