# B5-COMP: Industrial CFRP/Sandwich Composite Suite & Metamorphic ISQ/CLT Fuzzer (v0.7.0)

> **Disclaimer:** This tool assists a human reviewer. It does not determine compliance.

## 1. Scope & Non-Proprietary Provenance

`src/evidence_benchmarks/suites/b5_composite.py` adds an independent, pure-`decimal.Decimal` (`prec=34`), zero-`float`, zero-`evidence_*`-import composite structural benchmark suite to `evidence-benchmarks` (`v0.7.0`). It is strictly decoupled from `evidence-layer` and compatible with `HEAD` (`v0.5.1`, commit `f6f1e46`) as well as the parallel `B5 v0.6.0`, `B5-FEM`, and `CVE-CAL` bundles.

No paywalled MMPDS, CMH-17, or WWFE tabular allowables are copied. All nominal material properties are synthetic placeholders explicitly labeled `ASSUMPTION_SYNTHETIC_NON_PROPRIETARY`.

## 2. Independent Pure-Decimal Oracles (`prec=34`)

1. **Classical Lamination Theory (CLT) & Sandwich Panels (`compute_clt_abd`, `detect_asymmetric_coupling_omission`, `compute_sandwich_panel_oracle`):**
   - Full 3×3 stiffness matrices `[A]` (N/mm), `[B]` (N), `[D]` (N·mm), and reduced bending stiffness `[D*] = [D] - [B][A]^{-1}[B]` (N·mm).
   - Full 6×6 `[ABD]` solve for mid-plane strains/curvatures and per-ply material-axis stresses/strains.
   - Explicit detector (`COMP_ASYMMETRIC_B_COUPLING_OMITTED`) for silent omission of `[B] != 0` coupling on asymmetric CFRP laminates and asymmetric sandwich panels.
   - Sandwich panel core shear (`tau_core = |V| / (h_c + (t_top + t_bot)/2)`) and Hoff/Plantema facesheet wrinkling (`0.5 * (E_face * E_core_z * G_core_xz)^(1/3)`).
2. **2D/3D Failure Criteria with Physical Invariants:**
   - **Tsai-Wu 2D/3D (`compute_tsai_wu_2d`, `compute_tsai_wu_3d`):** strict closed-ellipsoid stability validation (`|F12*| < 1` and 3D Sylvester positive-definiteness; rejects unstable interaction terms with `COMP_TSAI_WU_STABILITY_VIOLATION`).
   - **Hashin 2D/3D (`compute_hashin_4mode`):** all 4 modes (fiber tension, fiber compression, matrix tension, matrix compression) with exact quadratic/linear scaling `RF` solving `A*RF^2 + B*RF = 1`.
   - **Puck IFF 3D Action-Plane (`compute_puck_iff_3d`):** Modes A, B, and C with deterministic pure-Decimal 1° coarse scan over `[-90°, +90°)` followed by 24-iteration golden-section refinement.
   - **LaRC04 (`compute_larc04_insitu_strengths`, `compute_larc04_ply`):** in-situ strengths `Y_T^is` and `S_L^is` (thin embedded, thick embedded, thin outer) enforcing `Y_T^is >= Y_T^ud`, `S_L^is >= S_L^ud`.
3. **Notched / Impact / Environment / Joint Oracles:**
   - **OHT / OHC / CAI (`compute_notched_impact_knockdown`):** explicit BVID and ETW knockdowns (`COMP_BVID_KNOCKDOWN_OMITTED` when omitted).
   - **ETW Thermal Margin (`check_etw_tg_margin`):** enforces `T_op <= T_g_wet - 28 C` (`COMP_ETW_TG_WET_VIOLATION`).
   - **Composite Bearing-Bypass (`compute_composite_bearing_bypass`):** bilinear tension/compression interaction envelope.
   - **Volkersen Bonded Joint (`compute_volkersen_bonded_joint`):** exact overlap-end peak edge shear `tau_max` vs `tau_avg` (`COMP_VOLKERSEN_PEAK_SHEAR_OMITTED`).
4. **Statistical Monotonicity & ISO 80000 Guards:**
   - **NCAMP-style Monotonicity (`check_ncamp_allowables_monotonicity`):** `0 < A-basis <= B-basis <= Mean` and `ETW <= RTD` (`COMP_BASIS_MONOTONICITY_VIOLATION`).
   - **ISO 80000 KoQ Collisions (`check_composite_isq_unit_pair`):** blocks `m/m` (strain) vs `1` (dimensionless count) (`ISQ_KOQ_STRAIN_VS_COUNT`) and `MPa` (stress) vs `MJ/m^3` (energy density) (`ISQ_KOQ_STRESS_VS_ENERGY_DENSITY`).

## 3. Anti-ORACLE-002 Separation & Metamorphic Verification

- Public datasets (`generate_b5_comp_dataset(per_category=35)`) emit `dev`/`ood` splits only (6 categories × 35 = 210 cases), passing `run_full_benchmark_audit()` with `0 CRITICAL` and `0 HIGH` findings.
- Private `shadow_holdout` cases are generated strictly on demand via `generate_b5_comp_shadow_holdout(private_seed)` and committed publicly only via RFC-8785 JCS SHA-256 digests (`build_b5_comp_shadow_commitment_manifest`), with zero plaintext holdout payloads stored in the public repository.
- Deterministic Hypothesis fuzzer (`tests/test_b5_composite.py`, `derandomize=True`) verifies symmetric stacking reversal invariance, load and dimensional unit scaling invariance, `float`/`bool`/`NaN`/`Inf` rejection, 180° ply rotation invariance, and 3 clean anti-paranoia controls (`over_block_golden_rate = 0.0000 <= 0.05`).

## 4. Verification Commands

```bash
ruff check .
ruff format --check .
python3 tools/check_repo_integrity.py
pytest -q
ebench audit-repo tools
ebench run-b5-comp
```
