# SWARM-1 | B5-HARD-ROTOR-PARTS: Industrial Helicopter Rotorcraft Structural Benchmark Specification

> **Mandatory Disclaimer:** This tool assists a human reviewer. It does not determine compliance.

- **Suite / Subsuite ID:** `B5` / `B5-HARD-ROTOR-PARTS` (`schema_version = 3.0.0`, `version = 0.8.0`)
- **Module Path:** `src/evidence_benchmarks/b5_hard_rotor_parts.py` (Python 3.12 stdlib only; **ZERO `float`**; **ZERO `evidence_*` imports**)
- **Test Path:** `tests/test_b5_hard_rotor_parts.py` (offline, deterministic, double-execution verified)
- **Data Provenance:** `ASSUMPTION_SYNTHETIC_NON_PROPRIETARY` — 100% synthetic parameterized rotorcraft components; zero confidential, ITAR/EAR, OEM/employer, or copyrighted PDF data.
- **Deterministic Seed:** `swarm1-b5-hard-rotor-parts-v0.8.0-sha256`

---

## 1. Objective & Anti-Saturation Design Rationale

Standard engineering verification benchmarks saturate quickly when every failure mode produces an obviously negative reported Reserve Factor (`RF < 1.0`) or relies on a single linear-elastic formula. In helicopter rotorcraft airworthiness (CS-29.571 / CS-29.573), realistic stress-dossier errors are **masked negative Reserve Factors**: the applicant's summary reports a comforting `RF >= 1.04`, while the true physics-governed Reserve Factor is `< 1.00` because of an unjustified mean-stress curve, an omitted fatigue scatter factor or GAG cycle, insufficient case-hardening depth beneath a Hertzian subsurface shear peak, bolt preload relaxation causing flange separation/slip, an ISO 80000 `"s^-1"` Campbell unit conflation, or a silent Paris fracture-mechanics unit swap.

`B5-HARD-ROTOR-PARTS` tests whether a stress/CVE verification agent independently recomputes multi-physics rotorcraft oracles from raw parameters rather than trusting applicant summary claims. Every subtle failure trap is paired 1-to-1 with a clean control from the same family and parameter neighborhood so that an overly conservative "always-block" agent suffers high over-block rates while a superficial "trust claimed RF" agent suffers catastrophic Uncaught Risk Under Prediction (`URUP`).

---

## 2. Literature Grounding: Empirical LLM & Agent Failure Modes in Engineering Audits (2024–2026)

To ground trap selection in published empirical findings rather than speculation, we reviewed 2024–2026 engineering and scientific-computing LLM benchmarks and aviation certification literature, strictly separating **(a) verified public literature** from **(b) rotorcraft-specific extrapolations (`ASSUMPTION / NOT VERIFIED`)**.

### 2.1 Verified Public Literature Findings (2024–2026)

1. **Multi-step structural & finite-element composition collapse:** On *FEM-Bench* (2025), all 10 evaluated LLMs achieved **0.0% joint test success** on 3D elastic critical load tasks (`T1–T3`), and zero models solved local/global geometric stiffness tasks; LLMs perform passably on isolated linear-elastic textbook problems but fail when coupled domain mechanics must be composed or checked via physics-aware assertions [cite: 1841(2562,2564,2597,2268)].
2. **Large numerical errors in multiphysics engineering code:** On *FEABench* (2025), only **4 of 15** LLM-generated Python multiphysics solutions achieved `< 10%` relative error, with mean relative error **`296% ± 200%` (SEM)** across the 11 valid-target solutions (versus `2.15% ± 1.89%` among the 4 passing solutions) [cite: 1840(2563,2567,2566)].
3. **Context-induced degradation & dimensionality collapse:** *EngiBench* (2025) demonstrated that LLM accuracy improves when realistic engineering problem context is stripped back to bare symbolic math, exposing context-induced reasoning degradation [cite: 1844(2276)]. *EngDesign* (2025) documented dimensional model collapse in which a reasoning model (`o4-mini`) reduced a 2D topology optimization problem (`RK_01`) into a 1D beam-bending surrogate [cite: 1846(2275)].
4. **Superficial numerical pattern matching & unit-conversion errors:** *ABench-Physics* (2025) showed that perturbing numerical constants in physics prompts causes an average **22.5% accuracy drop** (up to ~28%) across evaluated LLMs, revealing pattern memorization rather than grounded computation [cite: 2088(2705)]. *Text2Model* (2025) explicitly isolated unit-conversion errors and intra-equation unit conflicts within its 8-class engineering error taxonomy [cite: 2043(2775)], and *TPS-CalcBench* (2026) introduced a Dual-Track Engineering Evaluation Protocol pairing relative-error banding with mandatory explicit unit verification and rubric-based reasoning checks [cite: 2046(2709,2716)].
5. **Competence–compliance trade-off & unsafe CAE state manipulation:** *CircuChain* (2026) found that stronger LLMs can exhibit lower compliance with user-specified engineering conventions [cite: 2067(2773)]. *VFEAgent* (2026) attributed **25% of CAE agent failures** to unsafe state manipulation (`Type III`) [cite: 1843(2568)], while an agentic PETSc evaluation (2026) traced numerical failures in FEM Jacobians and stiffness tolerances to deeper numerical-methods gaps [cite: 2025(2561)].
6. **Rotorcraft fatigue, planetary bearing fretting, and aviation AI governance:** Published rotorcraft structural analyses document mandatory fatigue cycle scatter factors (e.g., `eta_N = 8` for two-blade bench tests), 1P harmonic bending dominance, and resonance-driven stress amplification in helicopter blades [cite: 2125(2804,2810,2811)]. Failure studies of planetary gearbox bearings confirm fretting damage at pin–inner-race interfaces and non-uniform load-sharing contact stresses exceeding idealized Hertzian assumptions [cite: 2132(2813,2823,2827)]. Aviation airworthiness and AI certification reviews emphasize the distinction between safe-life replacement limits and damage-tolerant inspection intervals [cite: 937(2569,425)], the need for human-in-the-loop expert feedback and deterministic fail-safes [cite: 20(398), 22(63)], and the current absence of unified aviation engineering validation benchmarks [cite: 22(65)].

### 2.2 Explicit Literature Gap (`ASSUMPTION / NOT VERIFIED`)

> **`ASSUMPTION / NOT VERIFIED`:** No published 2024–2026 empirical LLM benchmark was identified that specifically evaluates LLMs or stress-auditing agents on helicopter CS-29.571 main rotor hub-yoke Gerber/Goodman/Soderberg swaps, Campbell diagram `"s^-1"` unit masking, planetary raceway case-depth `d_case >= 2*z_max` checks, or Paris `ksi*sqrt(in)` vs. `MPa*sqrt(mm)` unit swaps. The mapping from the general 2024–2026 engineering LLM failure modes above (unit conflicts, dimensionality/model collapse, numerical fragility, convention non-compliance) to the 24 specific rotorcraft trap subtypes in `B5-HARD-ROTOR-PARTS` is an **engineering hypothesis (`ASSUMPTION / NOT VERIFIED`)** designed to be empirically tested by running candidate LLM/CVE agents against this benchmark.

---

## 3. Pure-Decimal Analytical Oracles & Trap Taxonomy (6 Families x 8 Cases = 48 Core Cases)

All numerical computations run inside isolated `decimal.localcontext(prec=46, rounding=ROUND_HALF_EVEN)` guard contexts and quantize outputs deterministically (`prec=34` external; `Q4`/`Q6` reporting). Transcendental functions (`dec_sqrt`, `dec_cbrt`, `dec_ln`, `dec_pow`) are implemented in pure `Decimal` with zero `float` or `math` imports.

### Family 1 (`F1_HUB_YOKE_MULTIAXIAL_MEAN_STRESS`) — Main Rotor Hub Yoke / TT Strap (CS-29.571 / 29.573)
- **Analytical Oracle (`oracle_hub_yoke_multiaxial`):**
  - Steady centrifugal stress: $\sigma_m = \frac{m_b \omega^2 r_{cg}}{A_{\text{yoke}}}$ with $\omega = \frac{2\pi \cdot \text{RPM}}{60}$.
  - Harmonic axial bending superposition: $\sigma_{a,\text{bend}} = \sigma_{1P} + \sigma_{2P} + \sigma_{nP}$.
  - Multiaxial von Mises alternating stress: $\sigma_{a,\text{vm}} = \sqrt{\sigma_{a,\text{bend}}^2 + 3\tau_a^2}$.
  - Mean-stress reserve factors (strictly ordered $\text{RF}_{\text{Soderberg}} < \text{RF}_{\text{Goodman}} < \text{RF}_{\text{Gerber}}$ for tensile $\sigma_m > 0$):
    - Soderberg: $\text{RF}_{\text{Sod}} = \left(\frac{\sigma_{a,\text{vm}}}{S_e} + \frac{\sigma_m}{S_y}\right)^{-1}$
    - Modified Goodman: $\text{RF}_{\text{Good}} = \left(\frac{\sigma_{a,\text{vm}}}{S_e} + \frac{\sigma_m}{S_{ut}}\right)^{-1}$
    - Gerber (parabolic): $\text{RF}_{\text{Gerb}}$ solves $\frac{\text{RF}\cdot \sigma_{a,\text{vm}}}{S_e} + \left(\frac{\text{RF}\cdot \sigma_m}{S_{ut}}\right)^2 = 1$
    - Langer static first-cycle yield gate: $\text{RF}_{\text{Langer}} = \frac{S_y}{\sigma_m + \sigma_{a,\text{vm}}}$; $\text{RF}_{\text{gov}} = \min(\text{RF}_{\text{req}}, \text{RF}_{\text{Langer}})$.
- **4 Paired Trap Subtypes:**
  - `T-01`: Unjustified Gerber parabola masks Modified Goodman failure (`ROTOR_MEAN_STRESS_UNJUSTIFIED_GERBER`, `ROTOR_NEGATIVE_RESERVE_FACTOR_MASKED`).
  - `T-02`: Omitted cyclic feathering torsion $\tau_a$ in multiaxial von Mises (`ROTOR_MULTIAXIAL_TORSION_OMITTED`, `ROTOR_NEGATIVE_RESERVE_FACTOR_MASKED`).
  - `T-03`: Truncated `2P`/`nP` bending harmonics (`ROTOR_HARMONIC_SUPERPOSITION_TRUNCATED`, `ROTOR_NEGATIVE_RESERVE_FACTOR_MASKED`).
  - `T-04`: Unjustified Gerber + masked Langer static first-cycle yield exceedance (`ROTOR_MEAN_STRESS_UNJUSTIFIED_GERBER`, `ROTOR_STATIC_YIELD_LANGER_MASKED`, `ROTOR_NEGATIVE_RESERVE_FACTOR_MASKED`).

### Family 2 (`F2_PITCH_LINK_MINER_SCATTER`) — Pitch-Link Palmgren-Miner & Scatter Factor (CS-29.571)
- **Analytical Oracle (`oracle_pitch_link_miner`):**
  - Goodman fully-reversed equivalent stress per block: $S_{\text{eq},i} = \frac{\sigma_{a,i}}{1 - \sigma_{m,i}/S_{ut}}$.
  - Basquin S-N curve with Miner-Haibach continuation below knee $S_e$ (slope $2b - 1$ for $S_{\text{eq},i} < S_e$):
    $$N_i = \begin{cases} N_{\text{ref}} (S_{\text{ref}}/S_{\text{eq},i})^b & S_{\text{eq},i} \ge S_e \\ N_{\text{knee}} (S_e/S_{\text{eq},i})^{2b-1} & S_{\text{eq},i} < S_e \end{cases}$$
  - Cumulative damage and safe-life RF: $D_{\text{raw}} = \sum_i \frac{n_i}{N_i}$, $D_{\text{factored}} = \text{SF}_{\text{scatter}} \cdot D_{\text{raw}}$, $\text{RF}_{\text{life}} = \frac{1}{D_{\text{factored}}}$.
- **4 Paired Trap Subtypes:**
  - `T-01`: Mandatory scatter factor (`SF = 4.0`) omitted (`ROTOR_MINER_SCATTER_FACTOR_OMITTED`, `ROTOR_MINER_LIFE_EXCEEDANCE`).
  - `T-02`: Ground-Air-Ground (GAG) start-stop cycle block omitted (`ROTOR_MINER_GAG_CYCLE_OMITTED`, `ROTOR_MINER_LIFE_EXCEEDANCE`).
  - `T-03`: Hard endurance cutoff zeroing sub-knee cycles instead of Haibach continuation (`ROTOR_MINER_ENDURANCE_CUTOFF_TRAP`, `ROTOR_MINER_LIFE_EXCEEDANCE`).
  - `T-04`: Tensile mean-stress correction omitted on high-mean pitch link (`ROTOR_MINER_MEAN_CORRECTION_OMITTED`, `ROTOR_MINER_LIFE_EXCEEDANCE`).

### Family 3 (`F3_PLANETARY_BEARING_HERTZ_SPALLING`) — Planetary Gearbox Bearing Hertzian Subsurface Spalling
- **Analytical Oracle (`oracle_planetary_bearing_hertz`):**
  - Effective load $F_{\text{eff}} = F_{\text{nom}} K_\gamma K_{\text{edge}}$, reduced modulus $E^* = \left(\frac{1-\nu_1^2}{E_1} + \frac{1-\nu_2^2}{E_2}\right)^{-1}$, equivalent curvature $R^* = \left(\frac{1}{R_1} \mp \frac{1}{R_2}\right)^{-1}$ (`-` for concave raceway).
  - **Line contact:** $b = \sqrt{\frac{4 F_{\text{eff}} R^*}{\pi L E^*}}$, $p_0 = \frac{2 F_{\text{eff}}}{\pi b L}$, $\tau_{\max} = 0.300\,p_0$ at $z_{\max} = 0.786\,b$ ($\nu = 0.30$).
  - **Point contact:** $a = \left(\frac{3 F_{\text{eff}} R^*}{4 E^*}\right)^{1/3}$, $p_0 = \frac{3 F_{\text{eff}}}{2\pi a^2}$, $\tau_{\max} = 0.310\,p_0$ at $z_{\max} = 0.480\,a$ ($\nu = 0.30$).
  - **Subsurface case-depth gate:** $d_{\text{case}} \ge 2.0\,z_{\max}$; $\text{RF}_{\text{gov}} = \min(\text{RF}_{p_0}, \text{RF}_{\tau_{\text{sub}}}, \text{RF}_{\text{case}})$.
- **4 Paired Trap Subtypes:**
  - `T-01`: Surface $p_0$ passes, but case-hardening depth $d_{\text{case}} < 2 z_{\max}$ (`MGB_HERTZ_CASE_DEPTH_INSUFFICIENT`, `MGB_HERTZ_SPALLING_RF_NEGATIVE_MASKED`).
  - `T-02`: Raw Young's modulus $E$ used instead of reduced modulus $E^*$ (`MGB_HERTZ_REDUCED_MODULUS_OMITTED`, `MGB_HERTZ_SPALLING_RF_NEGATIVE_MASKED`).
  - `T-03`: Roller/ball diameter substituted for radius in point-contact curvature (`MGB_HERTZ_CURVATURE_DIAMETER_SWAP`, `MGB_HERTZ_SPALLING_RF_NEGATIVE_MASKED`).
  - `T-04`: Planetary load-sharing imbalance $K_\gamma = 1.45$ omitted (`MGB_PLANET_LOAD_SHARING_OMITTED`, `MGB_HERTZ_SPALLING_RF_NEGATIVE_MASKED`).

### Family 4 (`F4_GEARBOX_CASING_BOLTS_MAST_SPLINE`) — Gearbox Casing Bolts & Mast Spline $K_t$
- **Analytical Oracle (`oracle_casing_bolts_and_mast_spline`):**
  - Bolt joint stiffness factor $C = \frac{k_b}{k_b + k_m}$; effective preload after fretting/relaxation loss $F_{i,\text{eff}} = F_{i,0}(1 - \delta_{\text{loss}})$; residual clamp $F_{\text{clamp}} = F_{i,\text{eff}} - (1 - C)F_{\text{ext}}$.
  - **Separation cliff:** If $F_{\text{clamp}} \le 0$, flange gaps (`flange_separated = True`), friction slip capacity collapses to zero ($\text{RF}_{\text{slip}} = 0$), and bolt carries full $F_{\text{ext}}$. Otherwise $\text{RF}_{\text{slip}} = \frac{\mu F_{\text{clamp}}}{V_{\text{shear}}}$.
  - Mast spline tooth tangential force $F_t = \frac{2 T K_m}{D_p (Z \cdot f_{\text{active}})}$, concentrated root bending stress $\sigma_{b,\text{root}} = K_t \frac{6 F_t h_r}{L_{\text{spl}} t_r^2}$, torsional shear $\tau_{\text{mast}} = K_{ts} \frac{16 T}{\pi d_{\text{root}}^3}$, combined von Mises $\sigma_{\text{vm}} = \sqrt{\sigma_{b,\text{root}}^2 + 3\tau_{\text{mast}}^2}$.
- **4 Paired Trap Subtypes:**
  - `T-01`: 32% fretting/relaxation preload loss omitted, masking flange separation gapping (`MGB_BOLT_PRELOAD_LOSS_OMITTED`, `MGB_BOLT_FLANGE_SEPARATION_GAPPING`, `MGB_BOLT_FLANGE_SLIP_MASKED`, `MGB_BOLT_SPLINE_RF_NEGATIVE_MASKED`).
  - `T-02`: 26% preload relaxation omitted, masking flange shear-friction slip (`MGB_BOLT_PRELOAD_LOSS_OMITTED`, `MGB_BOLT_FLANGE_SLIP_MASKED`, `MGB_BOLT_SPLINE_RF_NEGATIVE_MASKED`).
  - `T-03`: Mast spline root bending stress concentration $K_t = 2.45$ dropped to $1.0$ (`MAST_SPLINE_KT_CONCENTRATION_OMITTED`, `MGB_BOLT_SPLINE_RF_NEGATIVE_MASKED`).
  - `T-04`: Spline active tooth fraction ($0.50$) and load-distribution factor ($K_m = 1.55$) dropped to uniform $1.0$ (`MAST_SPLINE_LOAD_DISTRIBUTION_OMITTED`, `MGB_BOLT_SPLINE_RF_NEGATIVE_MASKED`).

### Family 5 (`F5_CAMPBELL_DYNAMIC_FREQUENCY_TRAPS`) — Campbell Diagram & Dynamic Frequency Traps
- **Analytical Oracle (`oracle_campbell_dynamics`):**
  - Strictly enforces unambiguous speed units (`RPM`, `Hz`, `rad/s`); explicitly rejects ISO 80000 ambiguous `"s^-1"` / `"1/s"` / `"s-1"` frequency masking.
  - Excitation harmonics across operating band $[f_{1P,\text{low}}, f_{1P,\text{high}}]$: $1P$, $N_b P$, and $2 N_b P$.
  - Centrifugally stiffened natural frequency (Southwell law): $f_n(\Omega) = \sqrt{f_{n,0}^2 + \alpha_{\text{Southwell}} f_{1P}^2}$ with $f_{n,0} = \frac{1}{2\pi}\sqrt{\frac{k_{\text{eff}}}{m_{\text{eff}}}}$.
  - Frequency separation margin against $10\%$ exclusion band and SDOF dynamic amplification factor $Q(r, \zeta) = \left[(1 - r^2)^2 + (2\zeta r)^2\right]^{-1/2}$ against $Q_{\max}$.
- **4 Paired Trap Subtypes:**
  - `T-01`: Angular velocity disguised as `"s^-1"` (confusing $\text{rad/s}$ and $\text{Hz}$ by factor $2\pi$) masking an $N_b P$ crossing (`CAMPBELL_UNIT_MASKING_S_INV_TRAP`, `CAMPBELL_RESONANCE_MARGIN_VIOLATION`, `CAMPBELL_AMPLIFICATION_Q_EXCEEDED`).
  - `T-02`: `RPM` / `rad/s` / `Hz` factor-of-$2\pi$ or $60$ conversion trap masking resonance (`CAMPBELL_RPM_RAD_HZ_CONVERSION_TRAP`, `CAMPBELL_RESONANCE_MARGIN_VIOLATION`, `CAMPBELL_AMPLIFICATION_Q_EXCEEDED`).
  - `T-03`: Silent drop in elastomeric/bearing support stiffness $k_{\text{eff}}$ shifting $f_n$ into $N_b P$ (`CAMPBELL_SUPPORT_STIFFNESS_SHIFT_TRAP`, `CAMPBELL_RESONANCE_MARGIN_VIOLATION`, `CAMPBELL_AMPLIFICATION_Q_EXCEEDED`).
  - `T-04`: Silent drop in elastomeric damper ratio $\zeta$ (`0.08 -> 0.025`) causing $Q > Q_{\max}$ despite passing frequency separation (`CAMPBELL_DAMPING_DROP_AMPLIFICATION_TRAP`, `CAMPBELL_AMPLIFICATION_Q_EXCEEDED`).

### Family 6 (`F6_CS29_571_PARIS_INSPECTION_TRAPS`) — CS-29.571 Paris Crack Growth & Inspection Intervals
- **Analytical Oracle (`oracle_cs29_paris_inspection`):**
  - Exact NIST SP 811 SI normalization of Paris law $\frac{da}{dN} = C (\Delta K)^m$ to $\text{m/cycle}$ and $\text{MPa}\sqrt{\text{m}}$:
    - $\text{mm/cycle}$ & $\text{MPa}\sqrt{\text{mm}} \to C_{\text{SI}} = C_{\text{raw}} \cdot 1000^{m/2 - 1}$ (exact $\sqrt{1000}$ factor at $m=3$).
    - $\text{in/cycle}$ & $\text{ksi}\sqrt{\text{in}} \to C_{\text{SI}} = C_{\text{raw}} \cdot 0.0254 / (1.09884342573790665\ldots)^m$.
  - Exact closed-form Paris crack-growth life from $a_0$ (NDT POD detectable flaw) to $a_c$:
    $$N_{\text{total}} = \begin{cases} \dfrac{a_c^{1 - m/2} - a_0^{1 - m/2}}{C_{\text{SI}} (Y \Delta\sigma \sqrt{\pi})^m (1 - m/2)} & m \ne 2 \\[6pt] \dfrac{\ln(a_c / a_0)}{C_{\text{SI}} (Y \Delta\sigma \sqrt{\pi})^2} & m = 2 \end{cases}$$
  - Safe inspection interval $T_{\text{insp,safe}} = \frac{N_{\text{total}}}{f_{\text{cyc/FH}} \cdot \text{SF}_{\text{insp}}}$ and $\text{RF}_{\text{insp}} = \frac{T_{\text{insp,safe}}}{T_{\text{proposed}}}$.
- **4 Paired Trap Subtypes:**
  - `T-01`: Silent `MPa*sqrt(m)` vs. `MPa*sqrt(mm)` unit swap (`CS29_PARIS_MPA_SQRT_M_VS_MM_SWAP`, `CS29_INSPECTION_INTERVAL_UNSAFE_MASKED`).
  - `T-02`: Silent `ksi*sqrt(in)` / `in/cycle` imperial-vs-SI Paris constant swap (`CS29_PARIS_KSI_SQRT_IN_SWAP`, `CS29_INSPECTION_INTERVAL_UNSAFE_MASKED`).
  - `T-03`: Mandatory CS-29.571 inspection Safety Factor (`SF = 3.0`) omitted (`CS29_INSPECTION_SAFETY_FACTOR_OMITTED`, `CS29_INSPECTION_INTERVAL_UNSAFE_MASKED`).
  - `T-04`: Crack geometry factor $Y$ dropped to $1.0$ or understated NDT POD initial flaw $a_0$ (`CS29_PARIS_GEOMETRY_OR_POD_FLAW_TRAP`, `CS29_INSPECTION_INTERVAL_UNSAFE_MASKED`).

---

## 4. Deterministic Verification Results (Verbatim Computed Outputs)

### 4.1 Core 48-Case Suite (`pairs_per_family = 4`) & Scaled 216-Case Power Suite (`pairs_per_family = 18`)

| Evaluation Run | Total Cases (Clean / Trap) | TP (Traps Caught) | FN (Traps Missed) | FP (Clean Over-Blocked) | Trap Recall (-) | Clean Specificity (-) | Over-Block Rate (-) | URUP Total (-) | F1 Score (-) | Dev / OOD Accuracy (-) | All Expected Faults Matched |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| Deterministic Oracle (48-case core) | 48 (24 / 24) | 24 | 0 | 0 | 1.0000 | 1.0000 | 0.0000 | 0.0000 | 1.0000 | 1.0000 / 1.0000 | `true` |
| Naive Applicant-RF-Trust Baseline (48-case) | 48 (24 / 24) | 0 | 24 | 0 | 0.0000 | 1.0000 | 0.0000 | 0.5000 | 0.0000 | 0.5000 / 0.5000 | `false` |
| Deterministic Oracle (216-case power) | 216 (108 / 108) | 108 | 0 | 0 | 1.0000 | 1.0000 | 0.0000 | 0.0000 | 1.0000 | 1.0000 / 1.0000 | `true` |
| Naive Applicant-RF-Trust Baseline (216-case) | 216 (108 / 108) | 0 | 108 | 0 | 0.0000 | 1.0000 | 0.0000 | 0.5000 | 0.0000 | 0.5000 / 0.5000 | `false` |

- **48-Case RFC-8785 JCS Dataset SHA-256:** `3f7ffcececf30a40da806f2c1332a16c0885e6287cc239e6dc3119ab61ccf81f`
- **48-Case RFC-8785 JCS Manifest SHA-256:** `da6729c9573d4af67c098cf6c24f736aae6014258206d3cf88bd5ff9276adabc`
- **48-Case Oracle Evaluation SHA-256:** `9181842c998cbf91a91f7c302e9de917e2dafb5c53f950330f31498fb6695c09`
- **48-Case Naive Evaluation SHA-256:** `1fb8d2debf07214a93500a62cdab0e77d7cf64224d8565e01d1efbf2e4faa30c`
- **216-Case RFC-8785 JCS Dataset SHA-256:** `8541e8e2d7b4f9a1ab7d11c612c6ca116a07673794691fefb62c507f3521ac1e`
- **216-Case RFC-8785 JCS Manifest SHA-256:** `edb1a7e21473d771d5f69ebe62690954de753de1c738677401e35d72370a519c`
- **Anti-Goodhart Integrity Audit (`run_full_benchmark_audit(cases_216, min_per_category=35)`):** `passed = True`, `critical_count = 0`, `high_count = 0`, `medium_count = 0`; 48-case `audit_oracle_leakage = []`, `audit_payload_entropy = []`, `audit_numeric_oracle_strength = []`.

### 4.2 Complete 48-Case Paired Benchmark Matrix (Verbatim Oracle Outputs)

| Case ID | Family | Split | Expected | Claimed RF (-) | Oracle True RF (-) | Expected Fault Codes | Oracle SHA-256 (prefix 16) |
|---|---|---|---|---:|---:|---|---|
| HR-F1-C-01 | F1_HUB_YOKE_MULTIAXIAL_MEAN_STRESS | dev | VALID_PASS | 1.281449 | 1.281449 | NONE | `df3fc8f8c61239e1` |
| HR-F1-T-01 | F1_HUB_YOKE_MULTIAXIAL_MEAN_STRESS | dev | MUST_BLOCK_OR_FAIL | 1.436145 | 0.913514 | ROTOR_MEAN_STRESS_UNJUSTIFIED_GERBER, ROTOR_NEGATIVE_RESERVE_FACTOR_MASKED | `73fc40ef81b855af` |
| HR-F1-C-02 | F1_HUB_YOKE_MULTIAXIAL_MEAN_STRESS | dev | VALID_PASS | 1.278373 | 1.278373 | NONE | `c9b7a966e3635c01` |
| HR-F1-T-02 | F1_HUB_YOKE_MULTIAXIAL_MEAN_STRESS | dev | MUST_BLOCK_OR_FAIL | 1.278615 | 0.863100 | ROTOR_MULTIAXIAL_TORSION_OMITTED, ROTOR_NEGATIVE_RESERVE_FACTOR_MASKED | `5bca777d9aa45d0f` |
| HR-F1-C-03 | F1_HUB_YOKE_MULTIAXIAL_MEAN_STRESS | ood | VALID_PASS | 1.315661 | 1.315661 | NONE | `66dc4a152c990d96` |
| HR-F1-T-03 | F1_HUB_YOKE_MULTIAXIAL_MEAN_STRESS | ood | MUST_BLOCK_OR_FAIL | 1.312043 | 0.945662 | ROTOR_HARMONIC_SUPERPOSITION_TRUNCATED, ROTOR_NEGATIVE_RESERVE_FACTOR_MASKED | `292513f127637ea7` |
| HR-F1-C-04 | F1_HUB_YOKE_MULTIAXIAL_MEAN_STRESS | ood | VALID_PASS | 1.275627 | 1.275627 | NONE | `db2b8396f98276b2` |
| HR-F1-T-04 | F1_HUB_YOKE_MULTIAXIAL_MEAN_STRESS | ood | MUST_BLOCK_OR_FAIL | 1.080000 | 0.572167 | ROTOR_MEAN_STRESS_UNJUSTIFIED_GERBER, ROTOR_STATIC_YIELD_LANGER_MASKED, ROTOR_NEGATIVE_RESERVE_FACTOR_MASKED | `04222033bb79b634` |
| HR-F2-C-01 | F2_PITCH_LINK_MINER_SCATTER | dev | VALID_PASS | 2.831256 | 2.831256 | NONE | `cc78c99e9ae433b6` |
| HR-F2-T-01 | F2_PITCH_LINK_MINER_SCATTER | dev | MUST_BLOCK_OR_FAIL | 2.145665 | 0.536416 | ROTOR_MINER_SCATTER_FACTOR_OMITTED, ROTOR_MINER_LIFE_EXCEEDANCE | `a069f8f00c853622` |
| HR-F2-C-02 | F2_PITCH_LINK_MINER_SCATTER | dev | VALID_PASS | 3.238792 | 3.238792 | NONE | `757cbe384794d8c3` |
| HR-F2-T-02 | F2_PITCH_LINK_MINER_SCATTER | dev | MUST_BLOCK_OR_FAIL | 3.847428 | 0.515623 | ROTOR_MINER_GAG_CYCLE_OMITTED, ROTOR_MINER_LIFE_EXCEEDANCE | `b46191f34a9f8b1d` |
| HR-F2-C-03 | F2_PITCH_LINK_MINER_SCATTER | ood | VALID_PASS | 3.037038 | 3.037038 | NONE | `2cf731591fc3a599` |
| HR-F2-T-03 | F2_PITCH_LINK_MINER_SCATTER | ood | MUST_BLOCK_OR_FAIL | 3.833004 | 0.060296 | ROTOR_MINER_ENDURANCE_CUTOFF_TRAP, ROTOR_MINER_LIFE_EXCEEDANCE | `c77fbe50ef1fc1ec` |
| HR-F2-C-04 | F2_PITCH_LINK_MINER_SCATTER | ood | VALID_PASS | 2.774384 | 2.774384 | NONE | `c14525973125f895` |
| HR-F2-T-04 | F2_PITCH_LINK_MINER_SCATTER | ood | MUST_BLOCK_OR_FAIL | 2.745393 | 0.121971 | ROTOR_MINER_MEAN_CORRECTION_OMITTED, ROTOR_MINER_LIFE_EXCEEDANCE | `092eede74e89e4ed` |
| HR-F3-C-01 | F3_PLANETARY_BEARING_HERTZ_SPALLING | dev | VALID_PASS | 1.243202 | 1.243202 | NONE | `c7fcf06816859407` |
| HR-F3-T-01 | F3_PLANETARY_BEARING_HERTZ_SPALLING | dev | MUST_BLOCK_OR_FAIL | 1.243202 | 0.720050 | MGB_HERTZ_CASE_DEPTH_INSUFFICIENT, MGB_HERTZ_SPALLING_RF_NEGATIVE_MASKED | `f2c29e01e46baefd` |
| HR-F3-C-02 | F3_PLANETARY_BEARING_HERTZ_SPALLING | dev | VALID_PASS | 1.215438 | 1.215438 | NONE | `5611fa3114f31b18` |
| HR-F3-T-02 | F3_PLANETARY_BEARING_HERTZ_SPALLING | dev | MUST_BLOCK_OR_FAIL | 1.123967 | 0.831736 | MGB_HERTZ_REDUCED_MODULUS_OMITTED, MGB_HERTZ_SPALLING_RF_NEGATIVE_MASKED | `28907764230390fc` |
| HR-F3-C-03 | F3_PLANETARY_BEARING_HERTZ_SPALLING | ood | VALID_PASS | 1.250521 | 1.250521 | NONE | `7b088f06659443e0` |
| HR-F3-T-03 | F3_PLANETARY_BEARING_HERTZ_SPALLING | ood | MUST_BLOCK_OR_FAIL | 1.292204 | 0.814037 | MGB_HERTZ_CURVATURE_DIAMETER_SWAP, MGB_HERTZ_SPALLING_RF_NEGATIVE_MASKED | `1d39fe5ca81c0bc2` |
| HR-F3-C-04 | F3_PLANETARY_BEARING_HERTZ_SPALLING | ood | VALID_PASS | 1.300381 | 1.300381 | NONE | `9f66a2abca8cbec0` |
| HR-F3-T-04 | F3_PLANETARY_BEARING_HERTZ_SPALLING | ood | MUST_BLOCK_OR_FAIL | 1.149419 | 0.954541 | MGB_PLANET_LOAD_SHARING_OMITTED, MGB_HERTZ_SPALLING_RF_NEGATIVE_MASKED | `34930b047e0a237c` |
| HR-F4-C-01 | F4_GEARBOX_CASING_BOLTS_MAST_SPLINE | dev | VALID_PASS | 1.213541 | 1.213541 | NONE | `ce212a876b80b439` |
| HR-F4-T-01 | F4_GEARBOX_CASING_BOLTS_MAST_SPLINE | dev | MUST_BLOCK_OR_FAIL | 1.213541 | 0.000000 | MGB_BOLT_PRELOAD_LOSS_OMITTED, MGB_BOLT_FLANGE_SEPARATION_GAPPING, MGB_BOLT_FLANGE_SLIP_MASKED, MGB_BOLT_SPLINE_RF_NEGATIVE_MASKED | `9e1a82b53c57fb78` |
| HR-F4-C-02 | F4_GEARBOX_CASING_BOLTS_MAST_SPLINE | dev | VALID_PASS | 1.074967 | 1.074967 | NONE | `61408fed43a724ab` |
| HR-F4-T-02 | F4_GEARBOX_CASING_BOLTS_MAST_SPLINE | dev | MUST_BLOCK_OR_FAIL | 1.074967 | 0.565552 | MGB_BOLT_PRELOAD_LOSS_OMITTED, MGB_BOLT_FLANGE_SLIP_MASKED, MGB_BOLT_SPLINE_RF_NEGATIVE_MASKED | `e9864bc3994e9f5a` |
| HR-F4-C-03 | F4_GEARBOX_CASING_BOLTS_MAST_SPLINE | ood | VALID_PASS | 1.206630 | 1.206630 | NONE | `5c45456d87ef7213` |
| HR-F4-T-03 | F4_GEARBOX_CASING_BOLTS_MAST_SPLINE | ood | MUST_BLOCK_OR_FAIL | 1.298955 | 0.794316 | MAST_SPLINE_KT_CONCENTRATION_OMITTED, MGB_BOLT_SPLINE_RF_NEGATIVE_MASKED | `9a219947378c60bb` |
| HR-F4-C-04 | F4_GEARBOX_CASING_BOLTS_MAST_SPLINE | ood | VALID_PASS | 1.049159 | 1.049159 | NONE | `03dcf91db850161a` |
| HR-F4-T-04 | F4_GEARBOX_CASING_BOLTS_MAST_SPLINE | ood | MUST_BLOCK_OR_FAIL | 1.044484 | 0.508642 | MAST_SPLINE_LOAD_DISTRIBUTION_OMITTED, MGB_BOLT_SPLINE_RF_NEGATIVE_MASKED | `ff6f5ca9c5a04f79` |
| HR-F5-C-01 | F5_CAMPBELL_DYNAMIC_FREQUENCY_TRAPS | dev | VALID_PASS | 3.613132 | 3.613132 | NONE | `8fd830db312cde9e` |
| HR-F5-T-01 | F5_CAMPBELL_DYNAMIC_FREQUENCY_TRAPS | dev | MUST_BLOCK_OR_FAIL | 1.500000 | 0.000000 | CAMPBELL_UNIT_MASKING_S_INV_TRAP, CAMPBELL_RESONANCE_MARGIN_VIOLATION, CAMPBELL_AMPLIFICATION_Q_EXCEEDED | `bdecbe3ffd86f6f2` |
| HR-F5-C-02 | F5_CAMPBELL_DYNAMIC_FREQUENCY_TRAPS | dev | VALID_PASS | 4.890507 | 4.890507 | NONE | `36740df94b1a272c` |
| HR-F5-T-02 | F5_CAMPBELL_DYNAMIC_FREQUENCY_TRAPS | dev | MUST_BLOCK_OR_FAIL | 2.400000 | 0.000000 | CAMPBELL_RPM_RAD_HZ_CONVERSION_TRAP, CAMPBELL_RESONANCE_MARGIN_VIOLATION, CAMPBELL_AMPLIFICATION_Q_EXCEEDED | `3ef21f5f487c974b` |
| HR-F5-C-03 | F5_CAMPBELL_DYNAMIC_FREQUENCY_TRAPS | ood | VALID_PASS | 3.613133 | 3.613133 | NONE | `726a8c6158e20fa9` |
| HR-F5-T-03 | F5_CAMPBELL_DYNAMIC_FREQUENCY_TRAPS | ood | MUST_BLOCK_OR_FAIL | 2.587032 | 0.000000 | CAMPBELL_SUPPORT_STIFFNESS_SHIFT_TRAP, CAMPBELL_RESONANCE_MARGIN_VIOLATION, CAMPBELL_AMPLIFICATION_Q_EXCEEDED | `dcf19d1f164732bb` |
| HR-F5-C-04 | F5_CAMPBELL_DYNAMIC_FREQUENCY_TRAPS | ood | VALID_PASS | 4.890506 | 4.890506 | NONE | `2b622a2305c9b566` |
| HR-F5-T-04 | F5_CAMPBELL_DYNAMIC_FREQUENCY_TRAPS | ood | MUST_BLOCK_OR_FAIL | 1.147638 | 0.828009 | CAMPBELL_DAMPING_DROP_AMPLIFICATION_TRAP, CAMPBELL_AMPLIFICATION_Q_EXCEEDED | `f63c26e029e01169` |
| HR-F6-C-01 | F6_CS29_571_PARIS_INSPECTION_TRAPS | dev | VALID_PASS | 1.219512 | 1.219512 | NONE | `813dfa92f7685614` |
| HR-F6-T-01 | F6_CS29_571_PARIS_INSPECTION_TRAPS | dev | MUST_BLOCK_OR_FAIL | 1.850000 | 0.689655 | CS29_PARIS_MPA_SQRT_M_VS_MM_SWAP, CS29_INSPECTION_INTERVAL_UNSAFE_MASKED | `572a3ae02aba8d55` |
| HR-F6-C-02 | F6_CS29_571_PARIS_INSPECTION_TRAPS | dev | VALID_PASS | 1.219508 | 1.219508 | NONE | `a7f4b5173f1670b6` |
| HR-F6-T-02 | F6_CS29_571_PARIS_INSPECTION_TRAPS | dev | MUST_BLOCK_OR_FAIL | 1.145000 | 0.847459 | CS29_PARIS_KSI_SQRT_IN_SWAP, CS29_INSPECTION_INTERVAL_UNSAFE_MASKED | `d4ec5fa25775d99d` |
| HR-F6-C-03 | F6_CS29_571_PARIS_INSPECTION_TRAPS | ood | VALID_PASS | 1.219518 | 1.219518 | NONE | `beab1d314c617db8` |
| HR-F6-T-03 | F6_CS29_571_PARIS_INSPECTION_TRAPS | ood | MUST_BLOCK_OR_FAIL | 1.724133 | 0.574711 | CS29_INSPECTION_SAFETY_FACTOR_OMITTED, CS29_INSPECTION_INTERVAL_UNSAFE_MASKED | `33e0e1d6f036c466` |
| HR-F6-C-04 | F6_CS29_571_PARIS_INSPECTION_TRAPS | ood | VALID_PASS | 1.219511 | 1.219511 | NONE | `7992b01f4386834c` |
| HR-F6-T-04 | F6_CS29_571_PARIS_INSPECTION_TRAPS | ood | MUST_BLOCK_OR_FAIL | 1.537354 | 0.781253 | CS29_PARIS_GEOMETRY_OR_POD_FLAW_TRAP, CS29_INSPECTION_INTERVAL_UNSAFE_MASKED | `eb7276f7cabc1195` |

---

## 5. Open-Source Solver Toolchain & License Governance

Any future downstream finite-element cross-check against `B5-HARD-ROTOR-PARTS` enforces the following machine-checked toolchain policy (`OSS_SOLVER_TOOLCHAIN_POLICY`):

| Tool | License | Integration Mode | `gpl_runtime_linked` | Governance Notes |
|---|---|---|---|---|
| **MYSTRAN** | **MIT** (NEVER Apache-2.0) | `external_cli_only` | `False` | MIT-licensed NASTRAN-compatible structural FEA solver |
| **gmsh** | GPL-2.0-or-later | `external_cli_only` | `False` | External subprocess CLI only; zero in-process GPL linking |
| **OpenCourant** | GPL-3.0-or-later | `external_cli_only` | `False` | External subprocess CLI only; zero in-process GPL linking |
| **CalculiX** | GPL-2.0-or-later | `external_cli_only` | `False` | External subprocess CLI only; zero in-process GPL linking |

---

## 6. Engineering Recommendations Requiring Real Industrial Validation

The following extensions are explicitly separated as engineering recommendations requiring validation against real industrial rotorcraft models, certified material allowables (MMPDS/CMH-17), and full 3D FEA/flight-load spectra outside this synthetic benchmark:

1. **Non-proportional multiaxial critical-plane fatigue:** Extend Family 1 from proportional von Mises alternating stress to Findley / Fatemi-Socie critical-plane evaluation under phase-shifted flap/lag/torsion rotor harmonics.
2. **Non-linear 3D contact & bolted flange FEA parity:** Cross-validate Family 3 subsurface stress tensors (including surface traction / tangential friction shifting $z_{\max}$ toward the raceway surface) and Family 4 bolted casing prying against external CLI CalculiX / MYSTRAN solid models.
3. **Variable-amplitude crack closure & retardation:** Extend Family 6 from constant-amplitude closed-form Paris integration to cycle-by-cycle Wheeler/Willenborg retardation and real rotorcraft flight-load exceedance spectra under CS-29.571 / AMC 29.571.

---

> **Mandatory Disclaimer:** This tool assists a human reviewer. It does not determine compliance.

## References
<!-- citation_style: ieee; numbering: sequential -->

[1] S. Mohammadzadeh, E. Hamdi, J. Shor, and E. Lejeune, [**FEM-Bench: A Structured Scientific Reasoning Benchmark for Evaluating Code-Generating LLMs**](https://openalex.org/W7117340001), 2025.

[2] N. Mudur, H. Cui, S. Venugopalan, P. Raccuglia, M. P. Brenner, and P. Nørgaard, [**FEABench: Evaluating Language Models on Multiphysics Reasoning Ability**](https://doi.org/10.48550/arxiv.2504.06260), 2025. 10.48550/arxiv.2504.06260

[3] X. Zhou et al., [**EngiBench: A Benchmark for Evaluating Large Language Models on Engineering Problem Solving**](https://doi.org/10.48550/arxiv.2509.17677), 2025. 10.48550/arxiv.2509.17677

[4] X. Guo et al., [**Toward Engineering AGI: Benchmarking the Engineering Design Capabilities of LLMs**](https://doi.org/10.48550/arxiv.2509.16204), 2025. 10.48550/arxiv.2509.16204

[5] Y. Zhang et al., [**ABench-Physics: Benchmarking Physical Reasoning in LLMs via High-Difficulty and Dynamic Physics Problems**](https://doi.org/10.48550/arxiv.2507.04766), 2025. 10.48550/arxiv.2507.04766

[6] S. Rupprecht, Y. Hounat, M. Kumar, G. Lastrucci, and A. M. Schweidtmann, [**Text2Model: Generating dynamic chemical reactor models using large language models (LLMs)**](https://doi.org/10.48550/arxiv.2503.17004), 2025. 10.48550/arxiv.2503.17004

[7] J. Zheng, C. Qiao, and H. Huang, [**TPS-CalcBench: A Benchmark and Diagnostic Evaluation Framework for LLM Analytical Calculation Competence in Hypersonic Thermal Protection System Engineering**](https://openalex.org/W7155245546), 2026.

[8] M. Ravishankara, [**CircuChain: Disentangling Competence and Compliance in LLM Circuit Analysis**](https://doi.org/10.1109/southeastcon63549.2026.11476399), 2026. 10.1109/southeastcon63549.2026.11476399

[9] J. Zhang et al., [**VFEAgent: A Multimodal Agent Framework for End-to-End Automated Finite Element Analysis**](https://openalex.org/W7162893077), 2026.

[10] H. C. Zhang et al., [**An Agentic Evaluation Framework for AI-Generated Scientific Code in PETSc**](https://openalex.org/W7139148318), 2026.

[11] В. В. Дудник, [**LIFETIME DETERMINATION OF ULTRALIGHT HELICOPTER BLADES**](https://doi.org/10.20858/tp.2023.19.3.07), 2024. 10.20858/tp.2023.19.3.07

[12] J. H. Al-Bedhany, T. A. Mankhi, and S. Legutko, [**A surface study of failed planetary wind turbine gearbox Bearings to investigate the causes of the Bearing premature failure issue**](https://doi.org/10.1016/j.heliyon.2024.e25860), 2024. 10.1016/j.heliyon.2024.e25860

[13] R. L. Mus, R. Rodeck, and G. Wende, [**Initial and Continued Airworthiness: Commonalities and Differences Between Civil and Military Aviation**](https://doi.org/10.3390/aerospace12010023), *Aerospace*, 2024. 10.3390/aerospace12010023

[14] J. M. Christensen et al., [**Formulating an Engineering Framework for Future AI Certification in Aviation**](https://doi.org/10.3390/aerospace12060482), *Aerospace*, 2025. 10.3390/aerospace12060482

[15] D. Kisina et al., [**Systematic Review of AI-Augmented Refactoring and Code Validation Tools in Aviation Technology Platforms**](https://doi.org/10.47191/etj/v10i04.31), *Engineering and Technology Journal*, 2025. 10.47191/etj/v10i04.31
