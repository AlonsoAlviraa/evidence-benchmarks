# SWARM-16: `B5-HARD-CREEP-CORROSION-SCC` Technical Specification

> **Disclaimer:** This tool assists a human reviewer. It does not determine compliance.

**Suite ID:** `B5-HARD-CREEP-CORROSION-SCC`  
**Suite Version:** `1.0.0` | **Schema Version:** `3.0.0`  
**Scope:** 100% Pure Technical Aerospace — Environmental, Thermal, Creep, Corrosion, Hydrogen Embrittlement & Stress Corrosion Cracking (SCC) Failure Modes Not Covered by SWARM-1..15  
**Repository Base:** `evidence-benchmarks` (`main` at `f91b736`)  
**Data Provenance:** `ASSUMPTION_SYNTHETIC_NON_PROPRIETARY` (100% public/synthetic engineering data; zero proprietary corpora, zero `aeroregu`, zero `evidence-holdout-private`)  
**Seed:** `swarm16-hard-creep-thermal-corrosion-scc-seed-v1`

---

## 1. Objective & Coverage Delta vs. SWARM-1..15

`B5-HARD-CREEP-CORROSION-SCC` provides a deterministic, pure-`decimal.Decimal` verification suite and six independent closed-form/analytical physics oracles targeting time-, temperature-, and environment-driven aerospace structural failure mechanisms omitted by SWARM-1..15:

| # | Family ID | Aerospace Domain & Target Component | Canonical Error Code | Trap Mechanisms Audited |
|---|---|---|---|---|
| F1 | `F1_CREEP_LARSON_MILLER_IN718_TI64` | Hot-section Ni-base (Inconel 718) & Ti-6Al-4V creep rupture | `CREEP_LMP_CELSIUS_FAHRENHEIT_OR_LINEAR_INTERP_ERROR` | (A) Relative temperature (`degC` or `degF`) plugged into `T_abs` instead of Kelvin/Rankine; (B) unconservative linear-chord stress interpolation vs. exact logarithmic `log10(sigma)` vs. `LMP` interpolation (Jensen's inequality) |
| F2 | `F2_TMF_CREEP_FATIGUE_EXHAUST_PYLON` | Hot exhaust pylon/mount under In-Phase (IP) vs. Out-of-Phase (OP) thermomechanical fatigue | `TMF_IN_PHASE_CREEP_DAMAGE_OR_ASME_BILINEAR_ENVELOPE_VIOLATION` | (A) Linear Miner `D_f + D_c <= 1` instead of concave-inward ASME bilinear creep-fatigue envelope `(0.30, 0.30)`; (B) isothermal fatigue-only omission of IP tensile dwell creep & phasing factor |
| F3 | `F3_AL7075_SCC_ST_VS_L_LT_TEMPER` | Thick aluminum forgings/plates (`7075-T6` vs. over-aged `7075-T73`) | `AL7075_SCC_L_LT_SUBSTITUTION_FOR_ST_OR_RESIDUAL_OMITTED` | (A) Substituting longitudinal/long-transverse (`L`/`LT`, `~290-335 MPa`) threshold for short-transverse (`ST`, `~48 MPa`) sustained loading on `7075-T6`; (B) omitting assembly/quench tensile residual stress |
| F4 | `F4_CORROSION_EXFOLIATION_FRETTING_THICKNESS` | Corroded/exfoliated skins, stiffeners & faying-surface lap joints | `CORROSION_EXFOLIATION_CUBIC_STIFFNESS_OR_FRETTING_ERROR` | (A) Linear `(1 - phi)` stress/stiffness scaling instead of exact `1/r` membrane, `1/r^2` bending, and `I ~ t^3` (`r^3`) flexural stiffness / buckling; (B) omitting fretting fatigue knockdown `K_fret` |
| F5 | `F5_HYDROGEN_EMBRITTLEMENT_UHS_STEEL_LG` | Ultra-high-strength landing-gear steels (`F_tu >= 1240 MPa`, synthetic 4340 / 300M) | `UHS_STEEL_HYDROGEN_EMBRITTLEMENT_KISCC_OR_SUSTAINED_LIMIT_ERROR` | (A) Evaluating sustained-load fracture with dry-air `K_Ic` instead of environment-degraded `K_ISCC` (and ignoring sustained-stress HE ceiling); (B) omitting or violating mandatory post-plating hydrogen-relief baking (`<= 4 h` delay, `>= 23 h` at `>= 190 C`) |
| F6 | `F6_OXIDATION_DECARB_MODULUS_ET_BIMETALLIC_TI_AL_STEEL` | High-temperature Ti/Steel panels & dissimilar Ti-Al-Steel bolted joints | `OXIDATION_DECARB_MODULUS_ET_OR_TI_AL_STEEL_CTE_ERROR` | (A) Omitting Ti alpha-case / steel decarburization effective section loss `t_eff = t_nom - n_faces * d_ox` and room-temperature `E(20 C)` vs. `E(T)` on `E(T) * t_eff^3` compressive buckling; (B) omitting differential CTE thermal preload evolution (`Delta F_th`) in dissimilar `AL7075 + STEEL4340 + TI64` joints |

---

## 2. Numerical Arithmetic, Precision & Conservative Rounding Contract

1. **Zero Floating-Point Policy:** Zero Python `float` literals, zero `float()` casts, zero `math.*` binary-float calls, and zero `numpy`/`scipy` floats appear anywhere in `src/evidence_benchmarks/suites/b5_hard_creep_corrosion_scc.py`, `tests/test_b5_hard_creep_corrosion_scc.py`, or emitted JSON payloads. Enforced statically via AST inspection (`tools/check_repo_integrity.py` and `test_governance_disclaimer_licenses_zero_float_ast_and_decoupling`) and dynamically across every serialized case.
2. **Decimal Context:** Internal arithmetic executes inside `isolated_decimal_context(prec=46)` (12 guard digits above IEEE 754 `decimal128`); external canonical representations use `prec=34` and exact base-10 decimal strings in RFC-8785 JCS JSON.
3. **Conservative Directional Quantization:**
   - **Allowables, capacities, effective thickness `t_eff`, degraded modulus `E(T)`, `K_ISCC`, Reserve Factors (`RF`), and Margins of Safety (`MS = RF - 1`):** rounded strictly **downward** via `q_down(..., ROUND_FLOOR)` so an unsafe margin (e.g., `RF = 0.99996`) truncates conservatively to `0.9999 < 1.0000` and can never be rounded up to a false `PASS`.
   - **Applied stresses, demands, `LMP`, fatigue/creep/ASME damage indices (`D_f`, `D_c`, `D_asme`), thermal preload demand, and relative errors:** rounded strictly **upward** via `q_up(..., ROUND_CEILING)`.
4. **Exact NIST SP 811 Absolute Temperature Conversion:**
   - `K = C + 273.15` (exact decimal)
   - `K = (F + 459.67) * 5 / 9` (exact decimal at `prec=46`)
   - `K = R * 5 / 9` (exact decimal at `prec=46`)
   - Rejects non-physical temperatures (`T_K <= 0`) fail-closed.
5. **ISQ Kind-of-Quantity (KoQ) Collisions Blocked:** Explicitly asserts 3 canonical KoQ guards (`MPa` vs. `MJ/m^3`, `N*m` vs. `J`, `g_limit` vs. `g_ultimate`) via `evidence_benchmarks.isq_units.check_isq_compatibility`.

---

## 3. Independent Analytical Oracle Formulations

All material cards carry `provenance_tag = "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY"` and synthetic, non-proprietary calibration constants representative of aerospace alloy classes.

### 3.1 Family 1 — Creep Larson-Miller (`compute_creep_larson_miller_oracle`)

- **Parameter Definition:**
  $$\mathrm{LMP} = T_{\mathrm{abs}} \cdot \left(C + \log_{10}(t_r)\right), \quad T_{\mathrm{abs}} \in \mathrm{K}, \; t_r \in \mathrm{h}$$
- **Master-Curve Interpolation (Log-Stress Space):** Given monotonic knots `(LMP_i, sigma_i)` with `sigma_i > 0`, exact logarithmic interpolation evaluates:
  $$\log_{10}(\sigma_{\mathrm{allow}}) = \log_{10}(\sigma_i) + \frac{\mathrm{LMP} - \mathrm{LMP}_i}{\mathrm{LMP}_{i+1} - \mathrm{LMP}_i} \cdot \left(\log_{10}(\sigma_{i+1}) - \log_{10}(\sigma_i)\right)$$
  Because `sigma(LMP) = 10^(a - b * LMP)` is strictly convex in `LMP`, Jensen's inequality guarantees that linear chord interpolation between knots strictly **overpredicts** allowable rupture stress (`sigma_linear_chord > sigma_log_exact`).
- **Reserve Factor:** `RF = q_down(sigma_allow / sigma_applied, 1e-4)`, `MS = q_down(RF - 1, 1e-4)`.
- **Synthetic Alloy Cards:** `SYNTH_IN718_CREEP_CARD` (`C = 20`, `T in [800, 1050] K`) and `SYNTH_TI64_CREEP_CARD` (`C = 20`, `T in [550, 820] K`).

### 3.2 Family 2 — TMF Creep-Fatigue & ASME Bilinear Envelope (`compute_tmf_creep_fatigue_oracle`)

- **Cyclic Fatigue Damage (Robinson-Taira / Miner with TMF Phasing):**
  $$D_f = \frac{K_{\mathrm{phase}} \cdot N_{\mathrm{applied}}}{N_{f,\mathrm{iso}}}, \quad K_{\mathrm{IP}} = 1.35 \text{ (in-phase)}, \; K_{\mathrm{OP}} = 1.15 \text{ (out-of-phase)}$$
- **Creep Dwell Damage (Robinson Time Fraction):** Evaluated at `(T_max, sigma_hold)` via the Family 1 Larson-Miller rupture life `t_r(T_max, sigma_hold)`:
  $$D_c = \frac{N_{\mathrm{applied}} \cdot t_{\mathrm{dwell}} \cdot \eta_{\mathrm{dwell}}}{t_r(T_{\max}, \sigma_{\mathrm{hold}})}$$
  where In-Phase tensile peak-temperature dwells carry full creep coupling (`eta_dwell = 1.00`), whereas Out-of-Phase compressive hot dwells carry reduced creep cavitation weight (`eta_dwell = 0.25`).
- **ASME Concave-Inward Bilinear Damage Envelope `(d_f0, d_c0) = (0.30, 0.30)`:**
  $$D_{\mathrm{ASME}} = \min\!\left(D_f + \frac{1 - d_{f0}}{d_{c0}} D_c,\; \frac{1 - d_{c0}}{d_{f0}} D_f + D_c\right)$$
  Satisfies exact boundary identities `D_ASME(1,0) = 1`, `D_ASME(0,1) = 1`, `D_ASME(0.30, 0.30) = 1`, and strictly dominates linear Miner `D_f + D_c` everywhere in the positive interior (`D_f > 0, D_c > 0`).
- **Reserve Factor:** `RF = q_down(1 / D_ASME, 1e-4)`.

### 3.3 Family 3 — Aluminum 7075-T6 vs. 7075-T73 SCC (`compute_al7075_scc_oracle`)

- **Sustained Effective Stress:**
  $$\sigma_{\mathrm{sust,eff}} = \sigma_{\mathrm{applied,sust}} + \sigma_{\mathrm{residual,tensile}} \quad (\mathrm{MPa})$$
- **Directional Threshold Selection (`L`, `LT`, `ST`):**
  - Synthetic `7075-T6`: `ST = 48 MPa`, `LT = 220 MPa`, `L = 335 MPa` (severe grain-boundary susceptibility in Short-Transverse).
  - Synthetic `7075-T73` (over-aged SCC-resistant): `ST = 295 MPa`, `LT = 310 MPa`, `L = 330 MPa`.
- **Reserve Factor:** `RF = q_down(sigma_SCC(temper, grain_dir) / sigma_sust,eff, 1e-4)`.

### 3.4 Family 4 — Corrosion/Exfoliation Thickness Loss & Fretting (`compute_corrosion_exfoliation_fretting_oracle`)

- **Remaining Thickness Ratio:** `t_rem = t_nom - d_corr`, `r = t_rem / t_nom = 1 - phi` (`0 < r <= 1`).
- **Exact Nonlinear Scaling:**
  - Membrane stress: `sigma_mem = sigma_mem,0 / r`
  - Bending stress: `sigma_bend = sigma_bend,0 / r^2`
  - Combined static stress: `sigma_static = sigma_mem + sigma_bend` (`RF_static = F_ty / sigma_static`)
  - Flexural stiffness & Euler buckling: `I_eff / I_0 = r^3`, `P_cr = P_cr,0 * r^3` (`RF_buckling = P_cr / P_applied`)
  - Fretting fatigue: `sigma_alt,eff = (sigma_alt,0 / r) * K_fret` (`RF_fretting = S_endurance / sigma_alt,eff`)
- **Governing Reserve Factor:** `RF_gov = min(RF_static, RF_buckling, RF_fretting)`.

### 3.5 Family 5 — Hydrogen Embrittlement in UHS Landing-Gear Steels (`compute_hydrogen_embrittlement_steel_oracle`)

- **Susceptibility Gate:** Ultra-high-strength threshold `F_tu >= 1240 MPa` (synthetic `4340_UHS` at `1800 MPa`, `300M_UHS` at `1930 MPa`, contrasted against lower-strength `4340_LOW_HE` at `1100 MPa`).
- **Post-Plating Bake Compliance Gate (for `F_tu >= 1240 MPa` and `electroplated_or_pickled = True`):** Requires `bake_delay_hours <= 4.0`, `bake_duration_hours >= 23.0`, and `bake_temp_c >= 190.0 C`; non-compliant bake triggers an explicit residual-hydrogen knockdown on both sustained-stress limit and `K_ISCC`.
- **Dual Governing Checks:**
  1. **Sustained-Stress Limit:** `sigma_total = sigma_static_sustained + sigma_pressfit_residual`, `RF_sustained = sigma_HE_allow / sigma_total`.
  2. **Environment-Assisted Fracture (`K_ISCC` vs. Dry `K_Ic`):**
     $$K_I = Y \cdot \sigma_{\mathrm{total}} \cdot \sqrt{\pi \cdot a_{\mathrm{m}}}, \quad \mathrm{RF}_{K_{\mathrm{ISCC}}} = \frac{K_{\mathrm{ISCC,eff}}}{K_I}$$
     where `K_ISCC` drops dramatically relative to dry-air `K_Ic` (e.g., `18 MPa*sqrt(m)` vs. `65 MPa*sqrt(m)` in synthetic `4340_UHS`, `16` vs. `58 MPa*sqrt(m)` in synthetic `300M_UHS`).
- **Governing Reserve Factor:** `RF_gov = min(RF_sustained, RF_K_ISCC)`.

### 3.6 Family 6 — Oxidation/Decarburization, `E(T)` & Dissimilar Ti-Al-Steel CTE Joints (`compute_oxidation_modulus_cte_joint_oracle`)

- **Effective Section & Temperature-Degraded Buckling:**
  $$t_{\mathrm{eff}} = t_{\mathrm{nom}} - n_{\mathrm{faces}} \cdot d_{\mathrm{ox}}, \quad I_{\mathrm{eff}} = \frac{b \cdot t_{\mathrm{eff}}^3}{12}, \quad P_{\mathrm{cr}}(T) = \frac{\pi^2 E(T) I_{\mathrm{eff}}}{L^2}$$
  `RF_buckling = P_cr(T) / P_comp`.
- **Dissimilar Ti-Al-Steel Bolted Joint Thermal Preload Evolution:**
  For a clamped stack of plate 1 (`L_1, alpha_1, E_1(T)`) + plate 2 (`L_2, alpha_2, E_2(T)`) fastened by a bolt (`L_b = L_1 + L_2, alpha_b, E_b(T)`):
  $$\Delta \delta_{\mathrm{th}} = \left[ L_1 (\alpha_1 - \alpha_b) + L_2 (\alpha_2 - \alpha_b) \right] \Delta T, \quad \Delta F_{\mathrm{th}} = \frac{k_b k_m}{k_b + k_m} \Delta \delta_{\mathrm{th}}$$
  where `Delta T = T_service - 20 C`, `k_b = E_b(T) A_b / L_b`, and `1/k_m = L_1/(E_1(T) A_c) + L_2/(E_2(T) A_c)`.
  - **Hot soak (`Delta T > 0`, `AL7075` stack + `TI64` bolt):** `Delta F_th > 0` drives bolt tension `F_b = F_preload + Delta F_th + C_j F_ext` past yield (`RF_bolt_thermal = (F_ty,bolt(T) * A_b) / F_b`).
  - **Cold soak (`Delta T < 0`):** `Delta F_th < 0` unloads clamp force `F_clamp = F_preload + Delta F_th - (1 - C_j) F_ext` below minimum clamp retention (`RF_clamp_retention = F_clamp / F_clamp,min`).
- **Governing Reserve Factor:** `RF_gov = min(RF_buckling, RF_bolt_thermal, RF_clamp_retention)`.

---

## 4. Solver License & Decoupling Governance

| Governance Control | Verified State |
|---|---|
| Mandatory Verbatim Disclaimer | `"This tool assists a human reviewer. It does not determine compliance."` |
| `MYSTRAN` License | `MIT` (explicitly forbids `Apache-2.0` misattribution; `execution_mode = external_cli_only`, `gpl_runtime_linked = False`) |
| `CalculiX` License | `GPL-2.0-only` (`execution_mode = external_cli_only`, `gpl_runtime_linked = False`) |
| `gmsh` License | `AGPL-3.0-or-later` (`execution_mode = external_cli_only`, `gpl_runtime_linked = False`) |
| SUT Decoupling (`evidence_kernel`/`calc`/`ingest`/`coverage`/`eval`/`domain`/`api`) | `0` imports (verified by `tools/check_repo_integrity.py` & `ebench audit-repo`) |
| Python `float` literals / `float()` calls | `0` occurrences across `src/` and `tests/` |
| Private Repo Access (`aeroregu`, `evidence-holdout-private`) | Never consulted, cloned, or referenced |

---

## 5. Verbatim Verification Outputs & JCS SHA-256 Digests

All outputs below were generated directly on `evidence-benchmarks` with `DEFAULT_SWARM16_SEED = "swarm16-hard-creep-thermal-corrosion-scc-seed-v1"` and verified across back-to-back double executions for bit-exact RFC-8785 JCS determinism.

### 5.1 Repository Integrity, Meta-Audit & Unit Tests

```text
$ python3 tools/check_repo_integrity.py
OK: zero-float and strict SUT-decoupling verified across src/ and scripts/.

$ PYTHONPATH=src python3 -m evidence_benchmarks.cli audit-repo src
{
  "compliance_notice": "This tool assists a human reviewer. It does not determine compliance.",
  "target": "src",
  "critical_count": 0,
  "total_findings": 0,
  "findings": []
}

$ PYTHONPATH=src python3 -m evidence_benchmarks.cli audit-repo tests
{
  "compliance_notice": "This tool assists a human reviewer. It does not determine compliance.",
  "target": "tests",
  "critical_count": 0,
  "total_findings": 0,
  "findings": []
}

$ PYTHONPATH=src python3 -m pytest -v tests/test_b5_hard_creep_corrosion_scc.py
collected 11 items
tests/test_b5_hard_creep_corrosion_scc.py ...........                    [100%]
============================== 11 passed in 2.18s ==============================
```

### 5.2 Curated (`n = 8` / family, 48 total) vs. Powered (`n = 36` / family, 216 total) Scorecards

| Metric | Curated (`n = 8` / family) | Powered (`n = 36` / family) |
|---|---|---|
| Total Cases (`Trap` / `Clean`) | `48` (`24` / `24`) | `216` (`108` / `108`) |
| Traps Blocked (`exact_error_code_matches`) | `24 / 24` (`24`) | `108 / 108` (`108`) |
| Clean Controls Passed (`over_block_rate`) | `24 / 24` (`0.0000`) | `108 / 108` (`0.0000`) |
| Naive Shallow Baseline URUP | `1.0000` (24/24 missed) | `1.0000` (108/108 missed) |
| Conjunctive Gate Passed | `true` | `true` |
| Split x Family Cramér's V | `0.0000` | `0.0000` |
| Clopper-Pearson 95% Upper Bound / Family | `0.3695` | `0.0974` (`<= 0.1000`) |
| Meta-Audit Findings (`CRITICAL` / `HIGH` / `passed`) | `0` / `6` / `false` (expected underpowered at `n=8`) | `0` / `0` / `true` |
| ISQ KoQ Collisions Blocked | `3` | `3` |
| Double-Run Bit-Exact JCS Determinism | `True` | `True` |
| `dataset_jcs_sha256` | `f7719b5b0e00d541c1ef31756d4626858fc42a1c550d1b78f462a7840a7144e1` | `948a41e99ac64194f9548d5d0f85c1d33c52f5bba4f9701a24c8e2ed6a7406fc` |
| `summary_jcs_sha256` (internal summary field) | `d36b1e77f6a132c5e2ce032bab82eddffd997e7a2a1bfa89c94ee7029151264b` | `c11b802692f80cdad7acf2933cf938432e1f270a60db994e453ed64091754950` |
| `audit.report_sha256` | `aab0825ba916d4c35173f52b65c8cc534fbcb54e79881737f6dc4a9d598f4bd6` | `4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945` |
| `manifest.manifest_jcs_sha256` (`n = 36`) | — | `9cdc8427b64ff28920448ab258c346175547e0aed0269c6f7f0371f77bd05fa8` |

### 5.3 Per-Family Reserve-Factor Separation Intervals (Powered Run, `n = 36`, 18 Trap / 18 Clean per Family)

| Family ID | Trap True RF Range (dimensionless) | Trap Naive Claimed RF Range (dimensionless) | Clean Control True RF Range (dimensionless) | Splits |
|---|---|---|---|---|
| `F1_CREEP_LARSON_MILLER_IN718_TI64` | `[0.0431, 0.5074]` | `[1.1423, 3.7594]` | `[1.2846, 1.4626]` | `dev`, `ood` |
| `F2_TMF_CREEP_FATIGUE_EXHAUST_PYLON` | `[0.6057, 0.7857]` | `[1.2183, 1.7774]` | `[1.9289, 5.6107]` | `dev`, `ood` |
| `F3_AL7075_SCC_ST_VS_L_LT_TEMPER` | `[0.4715, 0.7505]` | `[1.3366, 4.0809]` | `[1.3252, 4.3613]` | `dev`, `ood` |
| `F4_CORROSION_EXFOLIATION_FRETTING_THICKNESS` | `[0.6806, 0.8298]` | `[1.2162, 1.2924]` | `[1.2885, 1.4483]` | `dev`, `ood` |
| `F5_HYDROGEN_EMBRITTLEMENT_UHS_STEEL_LG` | `[0.5173, 0.8458]` | `[1.1639, 1.4386]` | `[1.1639, 1.5489]` | `dev`, `ood` |
| `F6_OXIDATION_DECARB_MODULUS_ET_BIMETALLIC_TI_AL_STEEL` | `[0.6146, 0.9712]` | `[1.1869, 1.3468]` | `[1.7878, 2.1696]` | `dev`, `ood` |

---

## 6. Deliverables & Reproducibility

1. `src/evidence_benchmarks/suites/b5_hard_creep_corrosion_scc.py` — Pure-Decimal oracles, synthetic material cards, paired dataset builders, inputs-only verifier, naive baseline, and manifest generator.
2. `tests/test_b5_hard_creep_corrosion_scc.py` — 11 offline unit, physics-invariant, AST governance, determinism, anti-Goodhart, and fail-closed domain tests.
3. `docs/SWARM16_CREEP_CORROSION_SCC_SPEC.md` — This technical specification with exact verified metrics and JCS SHA-256 digests.
4. `evidence_benchmarks_swarm16_creep_scc_bundle.zip` & `evidence_benchmarks_swarm16_creep_scc_SHA256SUMS.txt` — Deterministic deliverable bundle with internal and top-level SHA-256 checksums.

> This tool assists a human reviewer. It does not determine compliance.
