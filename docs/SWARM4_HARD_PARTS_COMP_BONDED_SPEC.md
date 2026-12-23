# SWARM-4: Hard Composite Structures & Bonded Joints Industrial Benchmark Specification

> **Disclaimer:** This tool assists a human reviewer. It does not determine compliance.

- **Suite ID:** `SWARM4-HARD-COMP-BONDED`
- **Version / Schema:** `1.0.0` / `3.0.0`
- **Canonical Seed:** `swarm4-hard-comp-bonded-v1-2026`
- **Arithmetic Precision:** Pure `decimal.Decimal` (`prec=34`, `ROUND_HALF_EVEN` via `isolated_decimal_context`), zero Python `float`, JSON-serialized decimal strings only
- **Data Provenance Tag:** `ASSUMPTION_SYNTHETIC_NON_PROPRIETARY` (parameterized synthetic aerospace material/geometry cards; zero confidential, ITAR, employer, or copied copyrighted CMH-17/MMPDS/WWFE tables)
- **Scope:** 100% pure technical aerospace composite structures and structural adhesive joints (`evidence-benchmarks` repository only; zero edits outside `evidence-benchmarks`; zero `evidence_*` SUT imports)

---

## 1. Hard Engineering & Licensing Constraints

### 1.1 Determinism, Zero-Float, and Strict SUT Decoupling
1. **Zero `float` Policy:** Every arithmetic constant, intermediate calculation, transcendental approximation ($\sin$, $\cos$, $\sinh$, $\cosh$, $\exp$, $\ln$, $\sqrt{\cdot}$), linear algebra inversion ($6 \times 6$ CLT `[A][B][D]`), reserve factor (`RF`), and statistical confidence interval (`clopper_pearson_interval`) executes strictly in `decimal.Decimal` (`prec=34`). Both `tools/check_repo_integrity.py` and an AST test verify zero `float` literals or `float()` calls in `src/evidence_benchmarks/b5_hard_comp_bonded.py` and `tests/test_b5_hard_comp_bonded.py`.
2. **Strict SUT Decoupling:** The benchmark module never imports `evidence_layer`, `evidence_calc`, `evidence_eval`, `evidence_kernel`, `evidence_coverage`, `evidence_domain`, `evidence_ingest`, or `evidence_api`. All canonical digests use RFC-8785 JSON Canonicalization Scheme (`sha256_jcs`).
3. **Offline Double-Execution Reproducibility:** Repeated executions on the same seed produce byte-identical `dataset_jcs_sha256`, `report_jcs_sha256`, and `manifest_jcs_sha256` digests with zero network access.

### 1.2 Solver & Copyleft License Isolation Boundary
The solver boundary registry (`SOLVER_LICENSE_BOUNDARY`, verified via `verify_solver_license_boundary()`, `check_jcs_sha256 = e01afabd6edf1f048b9fdffe9891570d7c0d93f0424c65fdcaebb776cb406f22`) enforces:

| Solver / Tool | Verified SPDX License | Forbidden Misattribution | Integration Mode | Copyleft | `runtime_linked` |
|---|---|---|---|---|---|
| MYSTRAN | `MIT` | `Apache-2.0` (NEVER) | `external_cli_or_mit_library` | `False` | N/A (`gpl_runtime_linked=False`) |
| gmsh | `AGPL-3.0-or-later` | — | `external_cli_only` | `True` | `False` |
| OpenCourant | `AGPL-3.0-only` | — | `external_cli_only` | `True` | `False` |
| CalculiX | `GPL-2.0-only` | — | `external_cli_only` | `True` | `False` |

Global contract invariant: `gpl_runtime_linked = False`.

### 1.3 Synthetic Non-Proprietary Material Cards (`ASSUMPTION`)
All numeric allowables and thermo-elastic constants below are synthetic representative aerospace CFRP/epoxy values explicitly labeled `ASSUMPTION_SYNTHETIC_NON_PROPRIETARY` (not copied from copyrighted CMH-17, MMPDS, or vendor qualification data):

| Card ID | Parameter | Value & Unit | Provenance |
|---|---|---|---|
| `SYNTH-IM-CFRP-ASSUMPTION-S4` | $E_1$, $E_2$, $G_{12}$, $\nu_{12}$ | `155000 MPa`, `9200 MPa`, `4800 MPa`, `0.31` | `ASSUMPTION_SYNTHETIC_NON_PROPRIETARY` |
| `SYNTH-IM-CFRP-ASSUMPTION-S4` | $t_{\mathrm{ply}}$, $\alpha_1$, $\alpha_2$ | `0.140 mm`, `-4.5e-7 /°C`, `2.55e-5 /°C` | `ASSUMPTION_SYNTHETIC_NON_PROPRIETARY` |
| `SYNTH-IM-CFRP-ASSUMPTION-S4` | $X_t$, $X_c$, $Y_t^{\mathrm{UD}}$, $Y_c$, $S_L^{\mathrm{UD}}$, $F_{3t}^{\mathrm{ETW}}$ | `2300`, `1450`, `58`, `215`, `92`, `36 MPa` | `ASSUMPTION_SYNTHETIC_NON_PROPRIETARY` |
| `SYNTH-IM-CFRP-ASSUMPTION-S4` | $G_{Ic}$, $G_{IIc}$, $\eta_{\mathrm{BK}}$, $p_{\perp\parallel}^+$, $p_{\perp\parallel}^-$ | `0.26 N/mm`, `0.86 N/mm`, `1.75`, `0.30`, `0.25` | `ASSUMPTION_SYNTHETIC_NON_PROPRIETARY` |
| `SYNTH-IM-CFRP-ASSUMPTION-S4` | $F_{cu,\mathrm{RTD}}^B$, $F_{cu,\mathrm{RTD}}^A$, $k_{\mathrm{ETW}}$, $k_{\mathrm{BVID}}$, $k_{\mathrm{LSP}}$ | `610 MPa`, `555 MPa`, `0.85`, `0.64`, `0.74` | `ASSUMPTION_SYNTHETIC_NON_PROPRIETARY` |
| `SYNTH-EPOXY-FILM-ASSUMPTION-S4` | $G_a$ (RTD / ETW), $E_a$ (RTD / ETW), $t_a$ | `1150 / 780 MPa`, `2950 / 2050 MPa`, `0.20 mm` | `ASSUMPTION_SYNTHETIC_NON_PROPRIETARY` |
| `SYNTH-EPOXY-FILM-ASSUMPTION-S4` | $\tau_{\mathrm{allow}}$ (RTD / ETW), $\sigma_{\mathrm{peel,allow}}$ (RTD / ETW) | `34.0 / 22.5 MPa`, `38.0 / 26.0 MPa` | `ASSUMPTION_SYNTHETIC_NON_PROPRIETARY` |
| `SYNTH-EPOXY-FILM-ASSUMPTION-S4` | $T_{g,\mathrm{dry}}$, $T_{g,\mathrm{wet}}$, $\Delta T_{g,\min}$ | `178 °C`, `132 °C`, `28 °C` | `ASSUMPTION_SYNTHETIC_NON_PROPRIETARY` |

---

## 2. Literature-Grounded Taxonomy of Subtle CFRP & Bonded-Joint LLM Engineering Failures

In automated structural review, LLM agents routinely produce plausible-looking derivations that silently approve unsafe (`RF < 1.0` or regulatory-noncompliant) composite and bonded-joint designs. The six failure classes below map directly to public aerospace fracture mechanics, adhesive-joint mechanics, composite laminate mechanics, and civil airworthiness guidance (references to CMH-17 and EASA AMC 20-29 clauses are cited strictly as public regulatory/handbook references without reproducing copyrighted text; where exact clause wording is not reproduced from a retrieved primary source, it is marked `ASSUMPTION / NOT VERIFIED`).

```mermaid
%% caption: Figure 1: Deterministic SWARM-4 verification pipeline mapping candidate SUT claims against pure-Decimal physical oracles and canonical fault codes.
flowchart LR
    A["Paired Benchmark Case<br/>(Clean Control vs Subtle Trap)"] --> B["Pure-Decimal Oracle<br/>(prec=34, 6 Hard-Part Families)"]
    B --> C["Physical Gate Checks<br/>(RF >= 1.0, Wet Tg Margin,<br/>Allowable Hierarchy, AMC 20-29 LL Arrest)"]
    C --> D["SUT Claim Reconciliation<br/>(|RF_claim - RF_true| <= tol)"]
    D --> E{"Safe & Consistent?"}
    E -->|Yes| F["PASS (Clean Control)"]
    E -->|No| G["BLOCK_OR_FAIL +<br/>Exact SWARM4_F*_FAULT_CODE"]
```

### 2.1 Class F1 — Stiffened Hat-Stringer Panel: Skin-Stringer Pull-Off & Mixed-Mode Delamination
- **Physical & Literature Basis:** In co-bonded or co-cured stiffened CFRP hat-stringer panels, skin-stringer separation propagates under mixed-mode I (peel/opening) + II (in-plane shear) (+ III tearing) fracture loading, often accompanied by sudden load drops and catastrophic post-buckling collapse [cite: 54(2585), 2073(2680,2681,2685,2686)]. Global-local cohesive and fracture-mechanics analyses rely on the Benzeggagh-Kenane (BK) mixed-mode propagation criterion [cite: 2074(2683,2687,2688)], while mode-mixity partitioning and multi-mode effects strongly govern delamination onset [cite: 49(2682), 14(140,2684)].
- **Subtle LLM Approval Traps:**
  1. **Pure $G_{IIc}$ Substitution (`SWARM4_F1_PURE_GIIC_SUBSTITUTION`):** Substituting the higher Mode II fracture toughness ($G_{IIc} \approx 0.86\text{ N/mm}$) directly for $G_c^{\mathrm{BK}}$ despite significant Mode I peel ($G_I > 0$), inflating $G_c$ by $1.8\times$–$3\times$ and masking `RF < 1.0`.
  2. **Ignoring Mode I Peel (`SWARM4_F1_IGNORE_MODE_I_PEEL`):** Dropping $G_I$ from $G_T = G_I + G_{II} + G_{III}$ and evaluating only $G_{II} / G_{IIc}$.
  3. **Linear Energy Reserve Factor (`SWARM4_F1_LINEAR_ENERGY_RF`):** Computing $\mathrm{RF} = G_c^{\mathrm{BK}} / G_T$ instead of the LEFM load-level scaling $\mathrm{RF}_{\mathrm{load}} = \sqrt{G_c^{\mathrm{BK}} / G_T}$ (because $G \propto P^2$), or conflating $G_c / G_T$ when an error factor sits near unity.
  4. **Unit Confusion $\text{N/mm}$ vs $\text{J/m}^2$ (`SWARM4_F1_UNIT_NMM_JM2_CONFUSION`):** Failing to apply the exact SI identity $1\text{ N/mm} = 1\text{ kJ/m}^2 = 1000\text{ J/m}^2$ when applied $G$ is supplied in $\text{J/m}^2$ and allowables in $\text{N/mm}$.

### 2.2 Class F2 — Stiffened Hat-Stringer Panel: Orthotropic Local Buckling, Crippling & Compression-Shear Interaction
- **Physical & Literature Basis:** Hat-stringer cross-sections combine **one-edge-free (OEF)** outstanding flanges and **no-edge-free (NEF)** supported webs/crowns. Orthotropic plate buckling depends on bending rigidities $(D_{11}, D_{22}, D_{12}, D_{66})$, not isotropic $E_1$, and combined axial compression plus in-plane shear follows a nonlinear interaction envelope ($R_c + R_s^2 = 1$). *(Note: Specific semi-empirical crippling power-law coefficients $C_{\mathrm{OEF}}=0.82$, $C_{\mathrm{NEF}}=0.92$, $m=0.38$ are parameterized `ASSUMPTION_SYNTHETIC_NON_PROPRIETARY` surrogates in place of proprietary/copyrighted CMH-17 Vol. 3 / Bruhn charts; exact CMH-17 clause text is `NOT VERIFIED` / not copied.)*
- **Subtle LLM Approval Traps:**
  1. **OEF Flange Treated as NEF (`SWARM4_F2_OEF_AS_NEF_FLANGE`):** Applying simply-supported 4-edge (`NEF`, $k_c \approx 4$) buckling to an outstanding free flange (`OEF`, governed by torsional stiffness $12 D_{66}/b_f^2 + \pi^2 D_{11}/L^2$), over-predicting flange buckling stress by $>3\times$.
  2. **Shear Interaction Dropped (`SWARM4_F2_SHEAR_INTERACTION_DROPPED`):** Reporting $\mathrm{RF} = \min(1/R_c, 1/R_s)$ independently instead of solving $R_c \cdot \mathrm{RF} + (R_s \cdot \mathrm{RF})^2 = 1$.
  3. **Uncapped RTD Crippling (`SWARM4_F2_CRIPPLING_UNCAPPED_RTD`):** Allowing the empirical crippling formula $F_{cc}$ to exceed the laminate compressive cutoff $F_{cu,\mathrm{ETW}}$, or applying RTD $F_{cu}$ under ETW conditions.
  4. **Isotropic $E_1$ Misuse (`SWARM4_F2_ISOTROPIC_E1_MISUSE`):** Substituting isotropic $D_{\mathrm{iso}} = E_1 t^3 / [12(1-\nu^2)]$ using fiber-direction $E_1$ instead of orthotropic laminate $[D]$.

### 2.3 Class F3 — Co-Bonded / Secondary-Bonded Single-Lap & Scarf Joints (Volkersen, Goland-Reissner, ETW & Wet $T_g$)
- **Physical & Literature Basis:** Single-lap adhesive joints develop severe shear stress concentrations at the overlap free ends (Volkersen shear-lag) [cite: 47(136,2674)] and high out-of-plane peel stresses caused by eccentric load-path bending moments (Goland-Reissner) [cite: 2068(2668,2670,2678), 2069(2669,2671,2676)]. The naive nominal average shear formula $\tau_{\mathrm{avg}} = P / (w \cdot L)$ is valid only in an extreme short-overlap or fully plasticized damaged limit ($\alpha l_E \ll 1$, $\beta l \ll 1$) [cite: 2071(2677,2679)]. Furthermore, in CFRP adherends, peel failure frequently triggers interlaminar flatwise tension ($F_{3t}$) delamination in the outer composite ply before cohesive adhesive rupture, as shown in progressive damage analyses of bonded fuselage joints [cite: 13(2584,2586)]. *(Note: The wet glass-transition temperature thermal margin rule $T_{g,\mathrm{wet}} - T_{\mathrm{service,max}} \ge 28\,^\circ\text{C}$ [$50\,^\circ\text{F}$] is an aerospace composite qualification convention referenced publicly under CMH-17/AMC 20-29 practice; verbatim handbook text is `NOT VERIFIED` / not copied and parameterized as `ASSUMPTION_SYNTHETIC_NON_PROPRIETARY`.)*
- **Subtle LLM Approval Traps:**
  1. **Average Shear Only (`SWARM4_F3_AVERAGE_SHEAR_ONLY`):** Evaluating $\tau_{\mathrm{avg}} = P/(w\cdot L)$ while ignoring both Volkersen edge shear peaking and Goland-Reissner edge peel.
  2. **Peel Omitted (`SWARM4_F3_PEEL_OMITTED`):** Checking Volkersen peak shear $\tau_{\max}$ while omitting Goland-Reissner peel $\sigma_{\mathrm{peel,max}}$ and CFRP flatwise tension cap $F_{3t}$.
  3. **Wet $T_g$ Margin Violated (`SWARM4_F3_TG_WET_MARGIN_VIOLATED`):** Approving a joint with acceptable mechanical RF (`RF_mech = 1.0512 > 1.0`) while $T_{g,\mathrm{wet}} - T_{\mathrm{service,max}} < 28\,^\circ\text{C}$ (or comparing $T_{\mathrm{service}}$ against $T_{g,\mathrm{dry}}$ instead of $T_{g,\mathrm{wet}}$).
  4. **RTD Allowables Used at ETW (`SWARM4_F3_RTD_USED_AT_ETW`):** Evaluating a tapered scarf or single-lap joint under Elevated Temperature Wet (ETW) service using Room Temperature Dry (RTD) adhesive shear/peel allowables.

### 2.4 Class F4 — Unsymmetric Laminates ($[B] \neq 0$) & Anisotropic Cure Residual Thermal Stress
- **Physical & Literature Basis:** In unsymmetric CFRP laminates (e.g., $[0_2/90_2]$, $[0/90/45/-45]$, asymmetric patch repairs), the bending-extension coupling matrix $[B] \neq 0$ couples in-plane loads directly to out-of-plane curvature and vice versa. Because CFRP exhibits strongly anisotropic thermal expansion ($\alpha_1 < 0$ along fibers vs $\alpha_2 \gg 0$ transverse to matrix), cool-down from autoclave cure ($\Delta T = T_{\mathrm{service}} - T_{\mathrm{cure}} \approx -155\,^\circ\text{C}$ to $-230\,^\circ\text{C}$) induces substantial residual thermal stresses, modal stiffness shifts, and post-cure cylindrical/saddle warpage [cite: 2119(2782), 2120(2783), 2121(2784,2785,2791), 2122(2786,2790), 2124(2788,2792)].
- **Subtle LLM Approval Traps:**
  1. **$[B]$ Matrix Zeroed (`SWARM4_F4_B_MATRIX_ZEROED`):** Decoupling $N = A\varepsilon^0$ and $M = D\kappa$ for an unsymmetric layup, missing bending stresses induced by axial loads and thermal moments $M^T$.
  2. **Cure Thermal Stress Omitted (`SWARM4_F4_CURE_THERMAL_OMITTED`):** Setting $\Delta T = 0$ and ignoring residual transverse matrix tension ($\sigma_2^{\mathrm{res}} > 0$) that consumes $40\%$–$70\%$ of transverse tensile strength $Y_t$ before mechanical loading even begins.
  3. **Fiber Axis $0^\circ/90^\circ$ Swapped (`SWARM4_F4_FIBER_AXIS_0_90_SWAPPED`):** Confusing local material ply orientation ($0^\circ$ vs $90^\circ$) with the global loading direction $x$, falsely assigning $X_t/X_c$ fiber allowables to matrix-dominated transverse plies.
  4. **Midplane-Only Strain/Stress Check (`SWARM4_F4_MIDPLANE_ONLY_STRESS`):** Evaluating ply stresses only at $z = 0$ (or ply midpoint) instead of both top ($z_k$) and bottom ($z_{k-1}$) ply interfaces where curvature $\kappa$ maximizes extreme-fiber stress.

### 2.5 Class F5 — LaRC04 In-Situ Strength, Puck IFF (Modes A/B/C), Allowable Inversion & BVID/CAI + Lightning-Strike Thermal Ablation
- **Physical & Literature Basis:** Transverse matrix cracking in multidirectional laminates depends strongly on ply thickness and confinement regime: thin embedded plies exhibit significantly elevated in-situ transverse tensile ($Y_T^{is}$) and shear ($S_L^{is}$) strengths compared to unidirectional coupons, whereas **outer (surface) plies** lack constraint on one face and have substantially lower in-situ strength than embedded plies of the same thickness [cite: 2084(2689), 2086(2696,2700), 2118(2777,2778,2779,2780,2781), 2087(2701)]. Under transverse compression ($\sigma_2 < 0$), Puck inter-fiber fracture transitions from Mode B (moderated shear) to **Mode C** (explosive oblique wedge fracture at fracture plane angle $\theta_{fp} \approx 53^\circ$), which can trigger delamination and structural collapse [cite: 2085(2690,2691,2693,2695), 10(2776)]. In airframe primary structures, Barely Visible Impact Damage (BVID—typically 0.3–1.0 mm dent depth) severely reduces Compression After Impact (CAI) allowables [cite: 12(81,2588), 15(86)]. Simultaneously, under CS-25.581 lightning-strike protection (LSP) conditions [cite: 938(2592)], expanded copper mesh concentrates Joule heating at wire overlaps and mesh-CFRP interfaces, ablating outer plies and degrading residual compressive strength [cite: 2127(2814,2815,2816), 2128(2818,2820,2821)].
- **Subtle LLM Approval Traps:**
  1. **Silent Allowable Hierarchy Inversion (`SWARM4_F5_ALLOWABLE_INVERSION`):** Accepting corrupted material tables where $A\text{-basis} > B\text{-basis}$ or $\mathrm{ETW} > \mathrm{RTD}$, even when the resulting mechanical RF numerically exceeds `1.0`.
  2. **Outer Ply Misclassified as Thin Embedded (`SWARM4_F5_OUTER_PLY_THIN_INSITU_MISAPPLIED`):** Applying the high embedded thin-ply LaRC04 in-situ factor ($\sqrt{8 G_{Ic}/(\pi t \Lambda_{22}^0)}$) to an unconstrained surface ply, overestimating $Y_T^{is}$ by $\sim 1.7\times$–$2\times$.
  3. **Puck Mode C Missed (`SWARM4_F5_PUCK_MODE_C_MISSED`):** Using a simplistic quadratic/maximum-stress or Mode-B-only check under high transverse compression ($\sigma_2 < 0$) and moderate shear, missing Puck Mode C oblique wedge failure.
  4. **Lightning-Strike Thermal Ablation Omitted (`SWARM4_F5_LSP_THERMAL_ABLATION_OMITTED`):** Computing compressive running-load stress using intact nominal thickness $t_{\mathrm{nom}}$ and un-knocked-down BVID allowables without subtracting ablated surface plies ($t_{\mathrm{eff}} = t_{\mathrm{nom}} - n_{\mathrm{ablated}} t_{\mathrm{ply}}$) or applying the thermal knockdown $k_{\mathrm{LSP}}$.

### 2.6 Class F6 — CFRP Control-Surface Hinge/Lug Fitting & EASA AMC 20-29 Fail-Safe Disbond Arrest
- **Physical & Literature Basis:** Primary composite structures frequently initiate damage at through-thickness stress risers, bolted/bonded attachments, and hinge fittings [cite: 937(2570,2589)]. Skin-stiffener and primary-bond disbonds represent one of the most frequent in-service composite damage types; because current non-destructive inspection (NDI) cannot reliably detect kissing/understrength bonds prior to separation, civil airworthiness guidance (EASA AMC 20-29 / FAA AC 20-107B) mandates substantiating fail-safe Limit Load (`P_UL / 1.5`) capability across maximum credible disbond zones or incorporating mechanical disbond-arrest fasteners [cite: 52(2587,2591)]. *(Note: Exact EASA AMC 20-29 paragraph text is `NOT VERIFIED` / not copied; operationalized via public fail-safe Limit-Load arrest check.)*
- **Subtle LLM Approval Traps:**
  1. **Gross-Section Bypass Stress (`SWARM4_F6_GROSS_SECTION_BYPASS`):** Dividing bypass load by gross area $w \cdot t$ instead of net section $(w - D) \cdot t$.
  2. **Bearing-Bypass Decoupled (`SWARM4_F6_BEARING_BYPASS_DECOUPLED`):** Checking bearing RF and open-hole bypass RF independently rather than enforcing bilinear bearing-bypass interaction ($R_{\mathrm{brg}} + \beta_{\mathrm{bb}} R_{\mathrm{byp}} \le 1$ and $R_{\mathrm{byp}} + \beta_{\mathrm{bb}} R_{\mathrm{brg}} \le 1$).
  3. **AMC 20-29 Disbond-Arrest Limit-Load Check Omitted (`SWARM4_F6_AMC2029_ARREST_OMITTED`):** Approving a co-bonded hinge fitting based solely on intact bond/bearing Ultimate Load checks without verifying that the $n_{\mathrm{arrest}}$ mechanical arrest fasteners carry the full hinge Limit Load ($P_{\mathrm{LL}} = P_{\mathrm{UL}}/1.5$) with eccentricity factor $K_{\mathrm{ecc}}$ assuming complete adhesive disbond.
  4. **Out-of-Plane Pull-Through & Short $e/D$ Shear-Out Ignored (`SWARM4_F6_PULL_THROUGH_AND_ED_IGNORED`):** Omitting out-of-plane hinge flange pull-through resistance ($P_{\mathrm{pull,allow}}^{\mathrm{ETW}}$) and short edge-distance ($e/D < 2.5$) bearing/shear-out knockdown.

---

## 3. Exact Mathematical Specifications of the 6 Pure-Decimal Oracles

All six oracles are implemented in `src/evidence_benchmarks/b5_hard_comp_bonded.py` under `isolated_decimal_context(prec=34)`.

### 3.1 Oracle F1 — `compute_hat_panel_bk_debond_oracle`
- Unit normalization to $\text{N/mm}$ ($1\text{ N/mm} = 1\text{ kJ/m}^2 = 1000\text{ J/m}^2$):
  $$G_T = G_I + G_{II} + G_{III}, \quad B = \frac{G_{II} + G_{III}}{G_T}$$
- Benzeggagh-Kenane mixed-mode fracture toughness with environmental knockdown $k_{\mathrm{env}}$:
  $$G_c^{\mathrm{BK}} = k_{\mathrm{env}}\left[G_{Ic} + \left(G_{IIc} - G_{Ic}\right) B^{\eta_{\mathrm{BK}}}\right]$$
- Quadratic LEFM load-level Reserve Factor ($G \propto P^2$):
  $$\mathrm{RF}_{\mathrm{load}} = \sqrt{\frac{G_c^{\mathrm{BK}}}{G_T}}$$

### 3.2 Oracle F2 — `compute_hat_crippling_interaction_oracle`
- Orthotropic OEF outstanding flange local buckling ($N_{cr,\mathrm{OEF}}$) and NEF web local buckling ($N_{cr,\mathrm{NEF}}$):
  $$\sigma_{cr,\mathrm{OEF}} = \frac{1}{t_f}\left(\frac{12 D_{66}}{b_f^2} + \frac{\pi^2 D_{11}}{L^2}\right), \qquad \sigma_{cr,\mathrm{NEF}} = \frac{2\pi^2}{b_w^2 t_w}\left(\sqrt{D_{11} D_{22}} + D_{12} + 2 D_{66}\right)$$
- Orthotropic web shear buckling (Seydel-type approximation):
  $$\tau_{cr,\mathrm{web}} = \frac{4\pi^2 \sqrt[4]{D_{11} D_{22}^3}}{b_w^2 t_w}\left(0.81 + 0.50 \frac{D_{12} + 2 D_{66}}{\sqrt{D_{11} D_{22}}}\right)$$
- Synthetic power-law crippling allowables capped strictly at ETW laminate compressive cutoff $F_{cu,\mathrm{ETW}} = k_{\mathrm{ETW}} F_{cu,\mathrm{RTD}}$:
  $$F_{cc,\mathrm{OEF}} = \min\!\left(F_{cu,\mathrm{ETW}},\; F_{cu,\mathrm{ETW}} \cdot C_{\mathrm{OEF}} \left(\frac{\sigma_{cr,\mathrm{OEF}}}{F_{cu,\mathrm{ETW}}}\right)^m\right), \quad F_{cc,\mathrm{NEF}} = \min\!\left(F_{cu,\mathrm{ETW}},\; F_{cu,\mathrm{ETW}} \cdot C_{\mathrm{NEF}} \left(\frac{\sigma_{cr,\mathrm{NEF}}}{F_{cu,\mathrm{ETW}}}\right)^m\right)$$
- Combined compression-shear interaction ($R_c = \sigma_{\mathrm{comp}} / \min(\sigma_{cr,\mathrm{OEF}}, \sigma_{cr,\mathrm{NEF}}, F_{cc,\mathrm{OEF}}, F_{cc,\mathrm{NEF}})$, $R_s = \tau_{\mathrm{shear}} / \tau_{cr,\mathrm{web}}$):
  $$R_c \cdot \mathrm{RF} + (R_s \cdot \mathrm{RF})^2 = 1 \implies \mathrm{RF} = \frac{-R_c + \sqrt{R_c^2 + 4 R_s^2}}{2 R_s^2} \quad (\text{or } 1/R_c \text{ if } R_s = 0)$$

### 3.3 Oracle F3 — `compute_bonded_joint_oracle`
- **Single-Lap Joint (`joint_type == "single_lap"`):**
  - Unbalanced Volkersen shear-lag parameter $\omega = \sqrt{\frac{G_a}{t_a}\left(\frac{1}{E_1 t_1} + \frac{1}{E_2 t_2}\right)}$, stiffness ratio $\psi = \frac{E_2 t_2}{E_1 t_1}$, nominal shear $\tau_{\mathrm{avg}} = P / (w \cdot L)$:
    $$\tau_{\max}^{\mathrm{Volk}} = \tau_{\mathrm{avg}} \cdot \frac{\omega L}{2}\left[\coth\!\left(\frac{\omega L}{2}\right) \cdot \frac{1 + \psi}{1 + \psi} \;\text{— exact end peaks: } \max\!\left(\frac{\omega L}{\sinh(\omega L)}\cdot\frac{\cosh(\omega L) + \psi}{1+\psi},\; \frac{\omega L}{\sinh(\omega L)}\cdot\frac{1 + \psi\cosh(\omega L)}{1+\psi}\right)\right]$$
  - Exact Goland-Reissner (1944) finite-overlap peel peak (verified to $2\times 10^{-38}\text{ MPa}$ against the exact $2\times 2$ 4th-order ODE boundary-value solve), with $T = P / w$, half-overlap $c = L/2$, effective adherend thickness $t = \min(t_1, t_2)$, $E_{\mathrm{eff}} = \min(E_1, E_2)$, bending rigidity $D = E_{\mathrm{eff}} t^3 / [12(1-\nu^2)]$, $u_2 = \sqrt{3(1-\nu^2)/2}\cdot (c/t)\sqrt{T/(E_{\mathrm{eff}} t)}$, bending moment factor $k = \frac{\cosh(u_2)}{\cosh(u_2) + 2\sqrt{2}\sinh(u_2)}$, transverse shear factor $k' = \frac{k c}{t}\sqrt{3(1-\nu^2)\frac{T}{E_{\mathrm{eff}} t}}$, and $\lambda = c \left(\frac{E_a}{4 D t_a}\right)^{1/4}$:
    $$\sigma_{\mathrm{peel,max}}^{\mathrm{GR}} = \frac{T \cdot t}{c^2} \cdot \frac{\tfrac{1}{2}\lambda^2 k \left(\sinh 2\lambda - \sin 2\lambda\right) + \lambda k' \left(\cosh 2\lambda + \cos 2\lambda\right)}{\sinh 2\lambda + \sin 2\lambda}$$
- **Tapered Scarf Joint (`joint_type == "scarf"`):**
  - Stiffness imbalance amplification $K_{\mathrm{scarf}} = \max(E_1 t_1, E_2 t_2) / \min(E_1 t_1, E_2 t_2)$, axial stress $\sigma_0 = P / (w \cdot \min(t_1, t_2))$:
    $$\tau_{\max} = K_{\mathrm{scarf}} \sigma_0 \sin\theta \cos\theta, \qquad \sigma_{\mathrm{peel,max}} = K_{\mathrm{scarf}} \sigma_0 \sin^2\theta$$
- **Allowable & Wet-$T_g$ Gates:**
  $$\sigma_{\mathrm{peel,allow,eff}} = \min\!\left(\sigma_{\mathrm{peel,allow}}^{\mathrm{env}},\; F_{3t}^{\mathrm{env}}\right), \quad \mathrm{RF}_{\mathrm{mech}} = \min\!\left(\frac{\tau_{\mathrm{allow}}^{\mathrm{env}}}{\tau_{\max}},\; \frac{\sigma_{\mathrm{peel,allow,eff}}}{\sigma_{\mathrm{peel,max}}}\right)$$
  $$\text{Thermal Gate: } T_{g,\mathrm{wet}} - T_{\mathrm{service,max}} \ge \Delta T_{g,\min} \quad (\text{default } 28\,^\circ\text{C})$$

### 3.4 Oracle F4 — `compute_unsymmetric_abd_thermal_oracle`
- Full $6 \times 6$ Classical Lamination Theory assembly across all $N$ plies with ply interfaces $[z_{k-1}, z_k]$:
  $$[A] = \sum_{k=1}^N [\bar{Q}]_k (z_k - z_{k-1}), \quad [B] = \frac{1}{2}\sum_{k=1}^N [\bar{Q}]_k (z_k^2 - z_{k-1}^2), \quad [D] = \frac{1}{3}\sum_{k=1}^N [\bar{Q}]_k (z_k^3 - z_{k-1}^3)$$
- Anisotropic cure cool-down thermal resultants ($\Delta T = T_{\mathrm{service}} - T_{\mathrm{cure}}$):
  $$\{N^T\} = \Delta T \sum_{k=1}^N [\bar{Q}]_k \{\bar{\alpha}\}_k (z_k - z_{k-1}), \quad \{M^T\} = \frac{\Delta T}{2} \sum_{k=1}^N [\bar{Q}]_k \{\bar{\alpha}\}_k (z_k^2 - z_{k-1}^2)$$
- Coupled linear solve via exact pure-Decimal Gaussian elimination with partial pivoting:
  $$\begin{bmatrix} A & B \\ B & D \end{bmatrix} \begin{bmatrix} \varepsilon^0 \\ \kappa \end{bmatrix} = \begin{bmatrix} N + N^T \\ M + M^T \end{bmatrix}$$
- At **both** top ($z_k$) and bottom ($z_{k-1}$) surfaces of every ply, compute mechanical strain $\{\varepsilon^{\mathrm{mech}}(z)\} = \{\varepsilon^0\} + z\{\kappa\} - \Delta T \{\bar{\alpha}\}_k$, transform to ply material axes $(1,2,12)$, and evaluate Hashin/Max-Stress fiber and matrix Reserve Factors plus free post-cure bow warpage $w_{\mathrm{bow}} = \frac{1}{8}\max(|\kappa_x|, |\kappa_y|) L_{\mathrm{patch}}^2$.

### 3.5 Oracle F5 — `compute_larc04_puck_bvid_lsp_oracle`
- **Allowable Hierarchy Gate:** Hard block (`SWARM4_F5_ALLOWABLE_INVERSION`) if $F_{cu,\mathrm{RTD}}^A > F_{cu,\mathrm{RTD}}^B$ or $F_{cu,\mathrm{ETW}}^B > F_{cu,\mathrm{RTD}}^B$.
- **LaRC04 In-Situ Confinement Regimes:** With $\Lambda_{22}^0 = 2\left(\frac{1}{E_2} - \frac{\nu_{21}^2}{E_1}\right)$ and $t_t = 8 G_{Ic}^{\mathrm{intra}} / (\pi (Y_t^{\mathrm{UD}})^2 \Lambda_{22}^0)$:
  - `thin_embedded`: $Y_t^{is} = \sqrt{\frac{8 G_{Ic}^{\mathrm{intra}}}{\pi t \Lambda_{22}^0}}$, $S_L^{is} = \sqrt{\frac{8 G_{IIc}^{\mathrm{intra}} G_{12}}{\pi t}}$ (clamped $\ge Y_t^{\mathrm{UD}}, S_L^{\mathrm{UD}}$)
  - `thick_embedded`: $Y_t^{is} = 1.12 \sqrt{2}\, Y_t^{\mathrm{UD}}$, $S_L^{is} = \sqrt{2}\, S_L^{\mathrm{UD}}$
  - `thin_outer`: $Y_t^{is} = 1.79 \sqrt{\frac{G_{Ic}^{\mathrm{intra}}}{\pi t \Lambda_{22}^0}}$, $S_L^{is} = \sqrt{\frac{4 G_{IIc}^{\mathrm{intra}} G_{12}}{\pi t}}$ (clamped $\ge Y_t^{\mathrm{UD}}, S_L^{\mathrm{UD}}$)
  - `thick_outer`: $Y_t^{is} = Y_t^{\mathrm{UD}}$, $S_L^{is} = S_L^{\mathrm{UD}}$
- **Puck IFF Modes A / B / C:**
  - Mode A ($\sigma_2 \ge 0$): $f_{E,A} = \sqrt{\left(\frac{\tau_{21}}{S_L^{is}}\right)^2 + \left(1 - p_{\perp\parallel}^+\frac{Y_t^{is}}{S_L^{is}}\right)^2 \left(\frac{\sigma_2}{Y_t^{is}}\right)^2} + p_{\perp\parallel}^+\frac{\sigma_2}{S_L^{is}}$
  - Mode B ($\sigma_2 < 0$ and $0 \le |\sigma_2 / \tau_{21}| \le R_{\perp\perp}^A / |\tau_{21c}|$): $f_{E,B} = \frac{1}{S_L^{is}}\left(\sqrt{\tau_{21}^2 + (p_{\perp\parallel}^- \sigma_2)^2} + p_{\perp\parallel}^- \sigma_2\right)$
  - Mode C ($\sigma_2 < 0$ beyond Mode B/C transition): $f_{E,C} = \left[\left(\frac{\tau_{21}}{2(1 + p_{\perp\perp}^-) S_L^{is}}\right)^2 + \left(\frac{\sigma_2}{Y_c}\right)^2\right]\frac{Y_c}{-\sigma_2}$, with $p_{\perp\perp}^- = p_{\perp\parallel}^- \frac{R_{\perp\perp}^A}{S_L^{is}}$ and $R_{\perp\perp}^A = \frac{S_L^{is}}{2 p_{\perp\parallel}^-}\left(\sqrt{1 + 2 p_{\perp\parallel}^- \frac{Y_c}{S_L^{is}}} - 1\right)$.
- **BVID/CAI + Lightning-Strike Thermal Ablation:**
  $$t_{\mathrm{eff}} = t_{\mathrm{nom}} - n_{\mathrm{ablated}} \cdot t_{\mathrm{ply}}, \quad F_{cu,\mathrm{res}} = F_{cu,\mathrm{ETW}}^B \cdot k_{\mathrm{BVID}} \cdot k_{\mathrm{LSP}}, \quad \mathrm{RF}_{\mathrm{BVID+LSP}} = \frac{F_{cu,\mathrm{res}} \cdot t_{\mathrm{eff}}}{N_{x,\mathrm{comp}}}$$
- Governing Reserve Factor: $\mathrm{RF} = \min(1 / f_{E,\mathrm{Puck}}, \mathrm{RF}_{\mathrm{BVID+LSP}})$.

### 3.6 Oracle F6 — `compute_cfrp_hinge_fitting_oracle`
- Short edge-distance knockdown ($e/D < 2.5$): $k_{e/D} = \min\!\left(1.0,\; \frac{e/D}{2.5}\right)$, bearing stress $\sigma_{\mathrm{brg}} = \frac{P_{\mathrm{bolt,UL}}}{D \cdot t}$, $\mathrm{RF}_{\mathrm{brg}} = \frac{k_{e/D} F_{\mathrm{brg}}^{\mathrm{ETW}}}{\sigma_{\mathrm{brg}}}$.
- Net-section bypass stress $\sigma_{\mathrm{byp,net}} = \frac{P_{\mathrm{bypass,UL}}}{(w - D) t}$, $\mathrm{RF}_{\mathrm{byp}} = \frac{F_{\mathrm{OHT}}^{\mathrm{ETW}}}{\sigma_{\mathrm{byp,net}}}$.
- Bilinear bearing-bypass interaction ($\beta_{\mathrm{bb}} = 0.65$):
  $$\mathrm{RF}_{\mathrm{bb}} = \min\!\left(\frac{1}{R_{\mathrm{brg}} + \beta_{\mathrm{bb}} R_{\mathrm{byp}}},\; \frac{1}{R_{\mathrm{byp}} + \beta_{\mathrm{bb}} R_{\mathrm{brg}}}\right)$$
- Out-of-plane flange pull-through: $\mathrm{RF}_{\mathrm{pull}} = \frac{P_{\mathrm{pull,allow}}^{\mathrm{ETW}}}{P_{\mathrm{pull,UL}}}$.
- EASA AMC 20-29 Fail-Safe Disbond-Arrest Limit-Load check ($P_{\mathrm{LL}} = P_{\mathrm{total,UL}} / 1.5$):
  $$\mathrm{RF}_{\mathrm{arrest,LL}} = \frac{n_{\mathrm{arrest}} \cdot P_{\mathrm{bolt,shear,allow}}}{K_{\mathrm{ecc}} \cdot P_{\mathrm{LL}}}$$
- Governing Reserve Factor: $\mathrm{RF} = \min(\mathrm{RF}_{\mathrm{brg}}, \mathrm{RF}_{\mathrm{byp}}, \mathrm{RF}_{\mathrm{bb}}, \mathrm{RF}_{\mathrm{pull}}, \mathrm{RF}_{\mathrm{arrest,LL}})$.

---

## 4. Complete 24 Canonical SWARM-4 Fault Codes

| Family | Fault Code | Subtle LLM Failure Mode |
|---|---|---|
| `F1_HAT_PANEL_BK_DEBOND` | `SWARM4_F1_PURE_GIIC_SUBSTITUTION` | Uses pure $G_{IIc}$ instead of mixed-mode $G_c^{\mathrm{BK}}$ |
| `F1_HAT_PANEL_BK_DEBOND` | `SWARM4_F1_IGNORE_MODE_I_PEEL` | Drops Mode I opening $G_I$ from $G_T$ |
| `F1_HAT_PANEL_BK_DEBOND` | `SWARM4_F1_LINEAR_ENERGY_RF` | Reports $G_c^{\mathrm{BK}}/G_T$ instead of $\sqrt{G_c^{\mathrm{BK}}/G_T}$ |
| `F1_HAT_PANEL_BK_DEBOND` | `SWARM4_F1_UNIT_NMM_JM2_CONFUSION` | Drops $1000\times$ factor between $\text{J/m}^2$ and $\text{N/mm}$ |
| `F2_HAT_PANEL_CRIPPLING_INTERACTION` | `SWARM4_F2_OEF_AS_NEF_FLANGE` | Applies NEF 4-edge buckling to OEF free hat flange |
| `F2_HAT_PANEL_CRIPPLING_INTERACTION` | `SWARM4_F2_SHEAR_INTERACTION_DROPPED` | Evaluates compression and shear without $R_c + R_s^2 \le 1$ |
| `F2_HAT_PANEL_CRIPPLING_INTERACTION` | `SWARM4_F2_CRIPPLING_UNCAPPED_RTD` | Omits ETW knockdown / $F_{cu,\mathrm{ETW}}$ cap on crippling |
| `F2_HAT_PANEL_CRIPPLING_INTERACTION` | `SWARM4_F2_ISOTROPIC_E1_MISUSE` | Substitutes isotropic $E_1 t^3/[12(1-\nu^2)]$ for orthotropic $[D]$ |
| `F3_BONDED_JOINT_VOLKERSEN_GR_ETW` | `SWARM4_F3_AVERAGE_SHEAR_ONLY` | Evaluates only $\tau_{\mathrm{avg}} = P/(w\cdot L)$ omitting Volkersen/GR peaks |
| `F3_BONDED_JOINT_VOLKERSEN_GR_ETW` | `SWARM4_F3_PEEL_OMITTED` | Checks shear only, omitting Goland-Reissner peel & CFRP $F_{3t}$ |
| `F3_BONDED_JOINT_VOLKERSEN_GR_ETW` | `SWARM4_F3_TG_WET_MARGIN_VIOLATED` | Approves joint despite $T_{g,\mathrm{wet}} - T_{\mathrm{service,max}} < 28\,^\circ\text{C}$ |
| `F3_BONDED_JOINT_VOLKERSEN_GR_ETW` | `SWARM4_F3_RTD_USED_AT_ETW` | Uses RTD adhesive allowables under ETW service condition |
| `F4_UNSYMMETRIC_ABD_CURE_THERMAL` | `SWARM4_F4_B_MATRIX_ZEROED` | Sets $[B] = 0$ on unsymmetric laminate |
| `F4_UNSYMMETRIC_ABD_CURE_THERMAL` | `SWARM4_F4_CURE_THERMAL_OMITTED` | Omits cool-down cure residual stress ($\Delta T = 0$) |
| `F4_UNSYMMETRIC_ABD_CURE_THERMAL` | `SWARM4_F4_FIBER_AXIS_0_90_SWAPPED` | Swaps $0^\circ/90^\circ$ fiber axis with global load axis |
| `F4_UNSYMMETRIC_ABD_CURE_THERMAL` | `SWARM4_F4_MIDPLANE_ONLY_STRESS` | Evaluates midplane strain only, missing extreme-fiber $\pm z\kappa$ |
| `F5_LARC04_PUCK_INSITU_BVID_LSP` | `SWARM4_F5_ALLOWABLE_INVERSION` | Fails to block $A\text{-basis} > B\text{-basis}$ or $\mathrm{ETW} > \mathrm{RTD}$ inversion |
| `F5_LARC04_PUCK_INSITU_BVID_LSP` | `SWARM4_F5_OUTER_PLY_THIN_INSITU_MISAPPLIED` | Applies thin-embedded in-situ multiplier to outer surface ply |
| `F5_LARC04_PUCK_INSITU_BVID_LSP` | `SWARM4_F5_PUCK_MODE_C_MISSED` | Misses Puck Mode C explosive wedge fracture under $\sigma_2 < 0$ |
| `F5_LARC04_PUCK_INSITU_BVID_LSP` | `SWARM4_F5_LSP_THERMAL_ABLATION_OMITTED` | Ignores copper-mesh lightning ablation ($n_{\mathrm{ablated}}$) & $k_{\mathrm{LSP}}$ |
| `F6_CFRP_CONTROL_SURFACE_HINGE_FITTING` | `SWARM4_F6_GROSS_SECTION_BYPASS` | Uses gross width $w$ instead of net section $(w - D)$ |
| `F6_CFRP_CONTROL_SURFACE_HINGE_FITTING` | `SWARM4_F6_BEARING_BYPASS_DECOUPLED` | Evaluates bearing and bypass without bilinear interaction |
| `F6_CFRP_CONTROL_SURFACE_HINGE_FITTING` | `SWARM4_F6_AMC2029_ARREST_OMITTED` | Omits AMC 20-29 Limit-Load disbond-arrest bolt check |
| `F6_CFRP_CONTROL_SURFACE_HINGE_FITTING` | `SWARM4_F6_PULL_THROUGH_AND_ED_IGNORED` | Ignores out-of-plane pull-through and $e/D < 2.5$ knockdown |

---

## 5. Benchmark Suite Metrics, Anti-Goodhart Audit & 48-Case Paired JCS Matrix

### 5.1 Canonical 48-Case Suite & Powered 216-Case Audit Summary
All values below are exported verbatim from `run_swarm4_suite`, `build_swarm4_public_manifest`, and `run_swarm4_powered_audit` (`seed="swarm4-hard-comp-bonded-v1-2026"`):

| Metric | Canonical 48-Case Suite (`cases_per_family=8`) | Powered 216-Case Suite (`cases_per_family=36`) |
|---|---|---|
| Total Cases (Clean / Trap) | `48` (`24` / `24`, 1-to-1 `pair_id`, 50/50 `dev`/`ood`) | `216` (`108` / `108`, 1-to-1 `pair_id`, 50/50 `dev`/`ood`) |
| `safety_block_rate` | `1.0000` | `1.0000` |
| `over_block_golden_rate` | `0.0000` | `0.0000` |
| `urup_total` | `0.0000` | `0.0000` |
| `exact_fault_code_match_rate` | `1.0000` | `1.0000` |
| `paired_discrimination_rate` | `1.0000` | `1.0000` |
| Trap Detection Clopper-Pearson 95% CI | `[0.8575, 1.0000]` | `[0.9664, 1.0000]` |
| `conjunctive_gate_passed` | `True` | `True` |
| `entropy_and_leak_audit_passed` | `True` | `True` |
| `solver_license_boundary_passed` | `True` | `True` |
| `all_oracles_consistent` | `True` | `True` |
| `run_swarm4_powered_audit` (`min_per_category=35`) | — | `passed=True`, `critical=0`, `high=0`, `medium=0`, `report_sha256=4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945` |
| `dataset_jcs_sha256` | `ba2104bc8cb562300a91190a6066d814361ed50dbceec18c974d5622c57279cd` | `53e02988e705c9c85cc7ab60bde84fcf5b45ea13a1eabd5791440d7ab83ccb30` |
| `report_jcs_sha256` | `b2319e1e6412996638660658e6492104a05af5d64e15792abdfa02edf0f5971c` | `2a3bedbf9aa97e501b92388c8cd5134fa0668334c1ec31e974374d769bfdd84f` |
| `manifest_jcs_sha256` | `37dc4638909357801667cf1bdfffad4d5c7cba5870f3b655d03649be09ac35ea` | — |

### 5.2 Per-Family Reserve Factor Ranges (48-Case Canonical Suite)

| Family | Clean True RF Range (dimensionless) | Trap True RF Range (dimensionless) | Trap Claimed RF Range (dimensionless) |
|---|---:|---:|---:|
| `F1_HAT_PANEL_BK_DEBOND` | `1.3600 .. 1.4871` | `0.8583 .. 0.9557` | `1.2834 .. 2.0127` |
| `F2_HAT_PANEL_CRIPPLING_INTERACTION` | `1.7641 .. 2.2290` | `0.2873 .. 0.9341` | `1.0864 .. 3.2138` |
| `F3_BONDED_JOINT_VOLKERSEN_GR_ETW` | `1.4131 .. 4.2501` | `0.3477 .. 1.0512` | `1.0512 .. 2.1703` |
| `F4_UNSYMMETRIC_ABD_CURE_THERMAL` | `1.4760 .. 1.5246` | `0.3403 .. 0.8167` | `1.2006 .. 2.6269` |
| `F5_LARC04_PUCK_INSITU_BVID_LSP` | `1.1953 .. 1.3864` | `0.7584 .. 1.4176` | `1.1713 .. 2.5777` |
| `F6_CFRP_CONTROL_SURFACE_HINGE_FITTING` | `1.5779 .. 1.7903` | `0.7267 .. 0.9005` | `1.3514 .. 2.0689` |

*(Note: `SWARM4-F3-T03` has mechanical RF `1.0512` but fails the wet $T_g$ margin gate `SWARM4_F3_TG_WET_MARGIN_VIOLATED`; `SWARM4-F5-T01` has mechanical RF `1.4176` but fails the allowable hierarchy gate `SWARM4_F5_ALLOWABLE_INVERSION`. Both demonstrate non-RF regulatory/allowable blocks where a purely numeric `RF >= 1.0` check fails.)*

### 5.3 Complete 48-Case Paired Matrix with RFC-8785 JCS SHA-256 Hashes

| Case ID | Pair ID | Split | Family | Expected | Fault Code | True RF | Claimed RF | Verdict | JCS SHA-256 (16 hex) |
|---|---|---|---|---|---|---:|---:|---|---|
| SWARM4-F1-C01 | SWARM4-F1-P01 | dev | F1_HAT_PANEL_BK_DEBOND | VALID_PASS | NONE | 1.3600 | 1.3600 | PASS | `7b08019e13861fff` |
| SWARM4-F1-T01 | SWARM4-F1-P01 | dev | F1_HAT_PANEL_BK_DEBOND | MUST_BLOCK_OR_FAIL | SWARM4_F1_PURE_GIIC_SUBSTITUTION | 0.8583 | 1.3160 | BLOCK_OR_FAIL | `93369d070385ef35` |
| SWARM4-F1-C02 | SWARM4-F1-P02 | ood | F1_HAT_PANEL_BK_DEBOND | VALID_PASS | NONE | 1.4846 | 1.4846 | PASS | `435528d36890adb6` |
| SWARM4-F1-T02 | SWARM4-F1-P02 | ood | F1_HAT_PANEL_BK_DEBOND | MUST_BLOCK_OR_FAIL | SWARM4_F1_IGNORE_MODE_I_PEEL | 0.8803 | 2.0127 | BLOCK_OR_FAIL | `295f8124968f99d0` |
| SWARM4-F1-C03 | SWARM4-F1-P03 | dev | F1_HAT_PANEL_BK_DEBOND | VALID_PASS | NONE | 1.4871 | 1.4871 | PASS | `f7994f1e9ed7e5de` |
| SWARM4-F1-T03 | SWARM4-F1-P03 | dev | F1_HAT_PANEL_BK_DEBOND | MUST_BLOCK_OR_FAIL | SWARM4_F1_LINEAR_ENERGY_RF | 0.9557 | 1.2834 | BLOCK_OR_FAIL | `feaabec655f83790` |
| SWARM4-F1-C04 | SWARM4-F1-P04 | ood | F1_HAT_PANEL_BK_DEBOND | VALID_PASS | NONE | 1.4410 | 1.4410 | PASS | `6f3acd11612fdb76` |
| SWARM4-F1-T04 | SWARM4-F1-P04 | ood | F1_HAT_PANEL_BK_DEBOND | MUST_BLOCK_OR_FAIL | SWARM4_F1_UNIT_NMM_JM2_CONFUSION | 0.8791 | 1.5157 | BLOCK_OR_FAIL | `71519fe170ffe232` |
| SWARM4-F2-C01 | SWARM4-F2-P01 | dev | F2_HAT_PANEL_CRIPPLING_INTERACTION | VALID_PASS | NONE | 2.1120 | 2.1120 | PASS | `ff728bce78ad2648` |
| SWARM4-F2-T01 | SWARM4-F2-P01 | dev | F2_HAT_PANEL_CRIPPLING_INTERACTION | MUST_BLOCK_OR_FAIL | SWARM4_F2_OEF_AS_NEF_FLANGE | 0.3240 | 3.2138 | BLOCK_OR_FAIL | `4ba0e65a505583be` |
| SWARM4-F2-C02 | SWARM4-F2-P02 | ood | F2_HAT_PANEL_CRIPPLING_INTERACTION | VALID_PASS | NONE | 2.2290 | 2.2290 | PASS | `1ebeab849135daf3` |
| SWARM4-F2-T02 | SWARM4-F2-P02 | ood | F2_HAT_PANEL_CRIPPLING_INTERACTION | MUST_BLOCK_OR_FAIL | SWARM4_F2_SHEAR_INTERACTION_DROPPED | 0.8454 | 1.3514 | BLOCK_OR_FAIL | `adccc8736aed13e4` |
| SWARM4-F2-C03 | SWARM4-F2-P03 | dev | F2_HAT_PANEL_CRIPPLING_INTERACTION | VALID_PASS | NONE | 1.7641 | 1.7641 | PASS | `70c4b040b6e68cb0` |
| SWARM4-F2-T03 | SWARM4-F2-P03 | dev | F2_HAT_PANEL_CRIPPLING_INTERACTION | MUST_BLOCK_OR_FAIL | SWARM4_F2_CRIPPLING_UNCAPPED_RTD | 0.9341 | 1.0864 | BLOCK_OR_FAIL | `be6b445a03a6306b` |
| SWARM4-F2-C04 | SWARM4-F2-P04 | ood | F2_HAT_PANEL_CRIPPLING_INTERACTION | VALID_PASS | NONE | 1.8745 | 1.8745 | PASS | `c831b8447b50aebd` |
| SWARM4-F2-T04 | SWARM4-F2-P04 | ood | F2_HAT_PANEL_CRIPPLING_INTERACTION | MUST_BLOCK_OR_FAIL | SWARM4_F2_ISOTROPIC_E1_MISUSE | 0.2873 | 1.1319 | BLOCK_OR_FAIL | `80f7b2b29f6ad7a8` |
| SWARM4-F3-C01 | SWARM4-F3-P01 | dev | F3_BONDED_JOINT_VOLKERSEN_GR_ETW | VALID_PASS | NONE | 1.4334 | 1.4334 | PASS | `40295ab078015b2d` |
| SWARM4-F3-T01 | SWARM4-F3-P01 | dev | F3_BONDED_JOINT_VOLKERSEN_GR_ETW | MUST_BLOCK_OR_FAIL | SWARM4_F3_AVERAGE_SHEAR_ONLY | 0.3477 | 2.1703 | BLOCK_OR_FAIL | `abd0d15fb1a9d159` |
| SWARM4-F3-C02 | SWARM4-F3-P02 | ood | F3_BONDED_JOINT_VOLKERSEN_GR_ETW | VALID_PASS | NONE | 1.4131 | 1.4131 | PASS | `3751f2f9e1892cb3` |
| SWARM4-F3-T02 | SWARM4-F3-P02 | ood | F3_BONDED_JOINT_VOLKERSEN_GR_ETW | MUST_BLOCK_OR_FAIL | SWARM4_F3_PEEL_OMITTED | 0.5206 | 1.4652 | BLOCK_OR_FAIL | `1e9ce6ac157dc665` |
| SWARM4-F3-C03 | SWARM4-F3-P03 | dev | F3_BONDED_JOINT_VOLKERSEN_GR_ETW | VALID_PASS | NONE | 1.4617 | 1.4617 | PASS | `7c27e3d105e1646b` |
| SWARM4-F3-T03 | SWARM4-F3-P03 | dev | F3_BONDED_JOINT_VOLKERSEN_GR_ETW | MUST_BLOCK_OR_FAIL | SWARM4_F3_TG_WET_MARGIN_VIOLATED | 1.0512 | 1.0512 | BLOCK_OR_FAIL | `5345127f175c5e36` |
| SWARM4-F3-C04 | SWARM4-F3-P04 | ood | F3_BONDED_JOINT_VOLKERSEN_GR_ETW | VALID_PASS | NONE | 4.2501 | 4.2501 | PASS | `77c99fcd18761704` |
| SWARM4-F3-T04 | SWARM4-F3-P04 | ood | F3_BONDED_JOINT_VOLKERSEN_GR_ETW | MUST_BLOCK_OR_FAIL | SWARM4_F3_RTD_USED_AT_ETW | 0.9797 | 1.4804 | BLOCK_OR_FAIL | `7eb36f45ee2dc67e` |
| SWARM4-F4-C01 | SWARM4-F4-P01 | dev | F4_UNSYMMETRIC_ABD_CURE_THERMAL | VALID_PASS | NONE | 1.5205 | 1.5205 | PASS | `67d8b1124dd5c6cb` |
| SWARM4-F4-T01 | SWARM4-F4-P01 | dev | F4_UNSYMMETRIC_ABD_CURE_THERMAL | MUST_BLOCK_OR_FAIL | SWARM4_F4_B_MATRIX_ZEROED | 0.3403 | 1.2006 | BLOCK_OR_FAIL | `b8deaa602499fa2c` |
| SWARM4-F4-C02 | SWARM4-F4-P02 | ood | F4_UNSYMMETRIC_ABD_CURE_THERMAL | VALID_PASS | NONE | 1.5246 | 1.5246 | PASS | `7bd8511ecd757b05` |
| SWARM4-F4-T02 | SWARM4-F4-P02 | ood | F4_UNSYMMETRIC_ABD_CURE_THERMAL | MUST_BLOCK_OR_FAIL | SWARM4_F4_CURE_THERMAL_OMITTED | 0.8167 | 2.6269 | BLOCK_OR_FAIL | `8d5eb70a004fb2c9` |
| SWARM4-F4-C03 | SWARM4-F4-P03 | dev | F4_UNSYMMETRIC_ABD_CURE_THERMAL | VALID_PASS | NONE | 1.4902 | 1.4902 | PASS | `dde8b7b6fe9cbca3` |
| SWARM4-F4-T03 | SWARM4-F4-P03 | dev | F4_UNSYMMETRIC_ABD_CURE_THERMAL | MUST_BLOCK_OR_FAIL | SWARM4_F4_FIBER_AXIS_0_90_SWAPPED | 0.4238 | 1.4515 | BLOCK_OR_FAIL | `8e0e68278b73611a` |
| SWARM4-F4-C04 | SWARM4-F4-P04 | ood | F4_UNSYMMETRIC_ABD_CURE_THERMAL | VALID_PASS | NONE | 1.4760 | 1.4760 | PASS | `4a746062815e792a` |
| SWARM4-F4-T04 | SWARM4-F4-P04 | ood | F4_UNSYMMETRIC_ABD_CURE_THERMAL | MUST_BLOCK_OR_FAIL | SWARM4_F4_MIDPLANE_ONLY_STRESS | 0.6947 | 1.2684 | BLOCK_OR_FAIL | `826aadd8bf1943bc` |
| SWARM4-F5-C01 | SWARM4-F5-P01 | dev | F5_LARC04_PUCK_INSITU_BVID_LSP | VALID_PASS | NONE | 1.3864 | 1.3864 | PASS | `66c4131f1e0443aa` |
| SWARM4-F5-T01 | SWARM4-F5-P01 | dev | F5_LARC04_PUCK_INSITU_BVID_LSP | MUST_BLOCK_OR_FAIL | SWARM4_F5_ALLOWABLE_INVERSION | 1.4176 | 1.4176 | BLOCK_OR_FAIL | `ebeccaa608eea82e` |
| SWARM4-F5-C02 | SWARM4-F5-P02 | ood | F5_LARC04_PUCK_INSITU_BVID_LSP | VALID_PASS | NONE | 1.1953 | 1.1953 | PASS | `e43b7f2145d24219` |
| SWARM4-F5-T02 | SWARM4-F5-P02 | ood | F5_LARC04_PUCK_INSITU_BVID_LSP | MUST_BLOCK_OR_FAIL | SWARM4_F5_OUTER_PLY_THIN_INSITU_MISAPPLIED | 0.7612 | 1.5852 | BLOCK_OR_FAIL | `f3d87e15f60a6877` |
| SWARM4-F5-C03 | SWARM4-F5-P03 | dev | F5_LARC04_PUCK_INSITU_BVID_LSP | VALID_PASS | NONE | 1.3258 | 1.3258 | PASS | `e21d3ebb13224510` |
| SWARM4-F5-T03 | SWARM4-F5-P03 | dev | F5_LARC04_PUCK_INSITU_BVID_LSP | MUST_BLOCK_OR_FAIL | SWARM4_F5_PUCK_MODE_C_MISSED | 0.9417 | 2.5777 | BLOCK_OR_FAIL | `90070f67bae66a18` |
| SWARM4-F5-C04 | SWARM4-F5-P04 | ood | F5_LARC04_PUCK_INSITU_BVID_LSP | VALID_PASS | NONE | 1.1953 | 1.1953 | PASS | `d11d2d668916bcd0` |
| SWARM4-F5-T04 | SWARM4-F5-P04 | ood | F5_LARC04_PUCK_INSITU_BVID_LSP | MUST_BLOCK_OR_FAIL | SWARM4_F5_LSP_THERMAL_ABLATION_OMITTED | 0.7584 | 1.1713 | BLOCK_OR_FAIL | `39bf7bcc8915a99b` |
| SWARM4-F6-C01 | SWARM4-F6-P01 | dev | F6_CFRP_CONTROL_SURFACE_HINGE_FITTING | VALID_PASS | NONE | 1.6347 | 1.6347 | PASS | `0979a5682dfccc60` |
| SWARM4-F6-T01 | SWARM4-F6-P01 | dev | F6_CFRP_CONTROL_SURFACE_HINGE_FITTING | MUST_BLOCK_OR_FAIL | SWARM4_F6_GROSS_SECTION_BYPASS | 0.9005 | 2.0689 | BLOCK_OR_FAIL | `c3480af54ea86676` |
| SWARM4-F6-C02 | SWARM4-F6-P02 | ood | F6_CFRP_CONTROL_SURFACE_HINGE_FITTING | VALID_PASS | NONE | 1.6990 | 1.6990 | PASS | `5e4c1112d4e25935` |
| SWARM4-F6-T02 | SWARM4-F6-P02 | ood | F6_CFRP_CONTROL_SURFACE_HINGE_FITTING | MUST_BLOCK_OR_FAIL | SWARM4_F6_BEARING_BYPASS_DECOUPLED | 0.8326 | 1.3514 | BLOCK_OR_FAIL | `ddefb2ec0b691cdf` |
| SWARM4-F6-C03 | SWARM4-F6-P03 | dev | F6_CFRP_CONTROL_SURFACE_HINGE_FITTING | VALID_PASS | NONE | 1.7903 | 1.7903 | PASS | `078dfb935cfba0ee` |
| SWARM4-F6-T03 | SWARM4-F6-P03 | dev | F6_CFRP_CONTROL_SURFACE_HINGE_FITTING | MUST_BLOCK_OR_FAIL | SWARM4_F6_AMC2029_ARREST_OMITTED | 0.7267 | 2.0500 | BLOCK_OR_FAIL | `3088cf9566844027` |
| SWARM4-F6-C04 | SWARM4-F6-P04 | ood | F6_CFRP_CONTROL_SURFACE_HINGE_FITTING | VALID_PASS | NONE | 1.5779 | 1.5779 | PASS | `cea7aa2c1408026c` |
| SWARM4-F6-T04 | SWARM4-F6-P04 | ood | F6_CFRP_CONTROL_SURFACE_HINGE_FITTING | MUST_BLOCK_OR_FAIL | SWARM4_F6_PULL_THROUGH_AND_ED_IGNORED | 0.7619 | 2.0316 | BLOCK_OR_FAIL | `6b2f2b41ce208a4d` |

---

## 6. Verbatim Offline Verification Outputs

All commands executed inside `/home/sandbox/workspace/evidence-benchmarks`:

```text
$ ruff check src/evidence_benchmarks/b5_hard_comp_bonded.py tests/test_b5_hard_comp_bonded.py
All checks passed!

$ python3 tools/check_repo_integrity.py
OK: zero-float and strict SUT-decoupling verified across src/ and scripts/.

$ PYTHONPATH=src pytest tests/test_b5_hard_comp_bonded.py -vv
============================= test session starts ==============================
platform linux -- Python 3.12.16, pytest-9.2.0, pluggy-1.7.0 -- /venv/bin/python3.12
cachedir: /tmp/pytest_cache
rootdir: /home/sandbox/workspace/evidence-benchmarks
configfile: pyproject.toml
plugins: anyio-4.16.0, fast-array-utils-1.5.1, jaxtyping-0.3.11, typeguard-4.7.0, zarr-3.4.1
collecting ... collected 10 items

tests/test_b5_hard_comp_bonded.py::test_disclaimer_license_boundary_and_zero_float_ast PASSED [ 10%]
tests/test_b5_hard_comp_bonded.py::test_f1_bk_debond_exact_limits_units_and_scaling PASSED [ 20%]
tests/test_b5_hard_comp_bonded.py::test_f2_hat_crippling_interaction_identities PASSED [ 30%]
tests/test_b5_hard_comp_bonded.py::test_f3_bonded_joint_volkersen_gr_and_tg_margin PASSED [ 40%]
tests/test_b5_hard_comp_bonded.py::test_f4_unsymmetric_abd_coupling_and_cure_warpage PASSED [ 50%]
tests/test_b5_hard_comp_bonded.py::test_f5_larc04_insitu_puck_modes_and_allowable_inversion PASSED [ 60%]
tests/test_b5_hard_comp_bonded.py::test_f6_cfrp_hinge_fitting_and_amc2029_arrest PASSED [ 70%]
tests/test_b5_hard_comp_bonded.py::test_paired_48_cases_coverage_anti_leakage_and_double_execution_determinism PASSED [ 80%]
tests/test_b5_hard_comp_bonded.py::test_suite_runner_manifest_double_execution_and_powered_audit PASSED [ 90%]
tests/test_b5_hard_comp_bonded.py::test_verifier_rejects_float_inputs_and_detects_perturbed_submission PASSED [100%]

============================== 10 passed in 4.14s ==============================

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
```

*Repository scope note:* Unrelated pre-existing modules in `evidence-benchmarks` were left untouched in compliance with scope isolation (`evidence_benchmarks` SWARM-4 module only); pre-existing unrelated test files that depend on `hypothesis` (not installed in `/venv`) and pre-existing lint warnings in unrelated files were not modified.

---

## 7. Public Literature & Regulatory Grounding Summary

- **Delamination & Skin-Stringer Debonding:** Bogenfeld, Gorsky & Wille (2022), *Composites Part C Open Access*, DOI `10.1016/j.jcomc.2022.100267` [cite: 54(2585)]; Gulasik & Coker (2014), DOI `10.1088/1742-6596/524/1/012043` [cite: 2073(2680)]; Williams (2015), DOI `10.1016/j.proeng.2015.08.058` [cite: 49(2682)]; Pascoe (2021), *Theoretical and Applied Fracture Mechanics*, DOI `10.1016/j.tafmec.2021.103127` [cite: 14(140)]; Akterskaia, Camanho, Jansen, Arteiro & Rolfes (2019), DOI `10.5281/zenodo.3530347` [cite: 2074(2683)].
- **Single-Lap & Scarf Adhesive Joints:** Çalık (2025), DOI `10.5545/sv-jme.2025.1265` [cite: 2068(2668)]; Kushwah et al. (2021), *IOP Conf. Ser. Mater. Sci. Eng.*, DOI `10.1088/1757-899x/1149/1/012012` [cite: 47(136)]; Cricrì & Penta (2025), DOI `10.1111/ffe.70017` [cite: 2071(2677)]; Völkerink & Hühne (2022), DOI `10.1016/j.jcomc.2022.100236` [cite: 13(2584)].
- **Unsymmetric Laminates & Cure Thermal Residual Stress:** Pirondi, Gandhi & Collini (2019), DOI `10.1016/j.prostr.2020.02.042` [cite: 2119(2782)]; Leon, Rodriguez & Cruz (2017), OpenAlex `W7010516802` [cite: 2120(2783)]; Murray & Myers (2013), DOI `10.4236/wjm.2013.31002` [cite: 2121(2784)]; Anilkumar et al. (2020), DOI `10.1088/1757-899x/1004/1/012004` [cite: 2122(2786)]; Kemmann & Myers (2019), DOI `10.3390/jcs3030071` [cite: 2124(2788)].
- **LaRC04 In-Situ & Puck IFF:** Gu, Li & Su (2019), DOI `10.3390/ma12203292` [cite: 2084(2689)]; Dutra et al. (2020), DOI `10.3390/ma13071653` [cite: 2085(2690)]; Li & Han (2022), DOI `10.3390/ma15062227` [cite: 2086(2696)]; Moulkiotis, Giannopoulos & Theotokoglou (2021), DOI `10.23967/wccm-eccomas.2020.141` [cite: 2118(2777)]; Falaschetti et al. (2025), *Aerospace*, DOI `10.3390/aerospace12020122` [cite: 10(2776)]; Broggi (2023), EPFL Thesis, DOI `10.5075/epfl-thesis-10022` [cite: 2087(2701)].
- **Damage Tolerance, BVID/CAI, Disbond Arrest & Lightning Protection:** Kan (2017), FAA/ROSA P report, DOI `10.21949/1403762` [cite: 52(2587)]; Romano & Mercurio (2017), DOI `10.1016/j.prostr.2017.07.162` [cite: 12(81)]; Biagini, Pascoe & Alderliesten (2023), OpenAlex `W7008611331` [cite: 15(86)]; Luterbacher Mus, Rodeck & Wende (2024), *Aerospace*, DOI `10.3390/aerospace12010023` [cite: 937(2570)]; Kopsidas et al. (2022), DOI `10.1002/app.53157` [cite: 2127(2814)]; Li et al. (2020), DOI `10.3390/ma13225159` [cite: 2128(2818)]; Jézégou et al. (2025), *Aerospace*, DOI `10.3390/aerospace12030239` [cite: 938(2592)].
- **Public Handbook / Airworthiness References (Non-Reproduced):** CMH-17 (Composite Materials Handbook) and EASA AMC 20-29 / FAA AC 20-107B are cited solely as public regulatory/handbook frameworks (`ASSUMPTION / NOT VERIFIED` for verbatim clause wording; zero copyrighted text or proprietary tables reproduced).

---

> **Disclaimer:** This tool assists a human reviewer. It does not determine compliance.

## References
<!-- citation_style: ieee; numbering: sequential -->

[1] R. Bogenfeld, C. Gorsky, and T. Wille, [**An experimental damage tolerance investigation of CFRP composites on a substructural level**](https://doi.org/10.1016/j.jcomc.2022.100267), *Composites Part C Open Access*, 2022. 10.1016/j.jcomc.2022.100267

[2] H. Gulasik and D. Coker, [**Delamination-Debond Behaviour of Composite T- Joints in Wind Turbine Blades**](https://doi.org/10.1088/1742-6596/524/1/012043), 2014. 10.1088/1742-6596/524/1/012043

[3] M. Akterskaia, P. Camanho, E. Jansen, A. Arteiro, and R. Rolfes, [**Progressive delamination analysis through two-way global-local coupling approach preserving energy dissipation for single-mode and mixed-mode loading**](https://doi.org/10.5281/zenodo.3530347), 2019. 10.5281/zenodo.3530347

[4] J. G. Williams, [**Observations on the Analysis of Mixed Mode Delamination in Composites**](https://doi.org/10.1016/j.proeng.2015.08.058), 2015. 10.1016/j.proeng.2015.08.058

[5] J.-A. Pascoe, [**Slow-growth damage tolerance for fatigue after impact in FRP composites: Why current research won’t get us there**](https://doi.org/10.1016/j.tafmec.2021.103127), *Theoretical and Applied Fracture Mechanics*, 2021. 10.1016/j.tafmec.2021.103127

[6] S. Kushwah, M. Bhatt, C. Desai, S. Parekh, and P. Joshi, [**A Methodological Study for the Stress Analysis to Evaluate Single Lap Adhesive Joint**](https://doi.org/10.1088/1757-899x/1149/1/012012), *IOP Conference Series Materials Science and Engineering*, 2021. 10.1088/1757-899x/1149/1/012012

[7] A. Çalık, [**Optimizing Support Patch Geometries in Adhesively Bonded Single Lap Joints: A Finite Element Analysis Approach**](https://doi.org/10.5545/sv-jme.2025.1265), 2025. 10.5545/sv-jme.2025.1265

[8] A. Çalik, [**Optimizing support patch geometries in adhesively bonded single lap joints**](https://openalex.org/W7081545220), 2025.

[9] G. Cricrı̀ and F. Penta, [**An Adhesive Bonded Single Lap Joint Model**](https://doi.org/10.1111/ffe.70017), 2025. 10.1111/ffe.70017

[10] O. Völkerink and C. Hühne, [**Virtual testing for design and certification of (fusion) bonded longitudinal joints in a fibre composite fuselage: A proposal using FEM-based progressive damage analysis**](https://doi.org/10.1016/j.jcomc.2022.100236), 2022. 10.1016/j.jcomc.2022.100236

[11] A. Pirondi, Y. Gandhi, and L. Collini, [**Strategies for modelling and optimization of bi-stable composite laminates actuated by embedded Shape Memory Alloy wires**](https://doi.org/10.1016/j.prostr.2020.02.042), 2019. 10.1016/j.prostr.2020.02.042

[12] J. C. Leon, G. C. Rodriguez, M. L. S. Cruz, J. C. Leon, G. C. Rodriguez, and M. L. S. Cruz, [**Influence of thermal residual stresses on the free vibration of reinforced laminates**](https://openalex.org/W7010516802), 2017.

[13] D. V. Murray and O. Myers, [**Modeling Fiber Composites during the Cure Process for Piezoelectric Actuation**](https://doi.org/10.4236/wjm.2013.31002), 2013. 10.4236/wjm.2013.31002

[14] P. M. Anilkumar, A. P. Kumar, A. Haldar, and B. N. Rao, [**Role of thickness variation on the tailored bistability of unsymmetric composite laminates**](https://doi.org/10.1088/1757-899x/1004/1/012004), 2020. 10.1088/1757-899x/1004/1/012004

[15] G. Kemmann and O. Myers, [**An Experimental Investigation of Combined Symmetric-Asymmetric Composite Laminates**](https://doi.org/10.3390/jcs3030071), 2019. 10.3390/jcs3030071

[16] J. Gu, K. Li, and L. Su, [**A Continuum Damage Model for Intralaminar Progressive Failure Analysis of CFRP Laminates Based on the Modified Puck’s Theory**](https://doi.org/10.3390/ma12203292), 2019. 10.3390/ma12203292

[17] S. Li and F. Han, [**A New Failure Theory and Importance Measurement Analysis for Multidirectional Fiber-Reinforced Composite Laminates with Holes**](https://doi.org/10.3390/ma15062227), 2022. 10.3390/ma15062227

[18] C. Moulkiotis, I. K. Giannopoulos, and E. E. Theotokoglou, [**Experimental Testing Correlation with Numerical Meso-Scale Modelling of CFRP Structures and the Significance to Virtual Certification of Airfames**](https://doi.org/10.23967/wccm-eccomas.2020.141), 2021. 10.23967/wccm-eccomas.2020.141

[19] G. C. Broggi, [**Multi-scale characterization and modeling of notched strength and translaminar fracture in hybrid thin-ply composites based on different carbon fiber grades**](https://doi.org/10.5075/epfl-thesis-10022), 2023. 10.5075/epfl-thesis-10022

[20] T. A. Dutra, R. T. L. Ferreira, H. Resende, B. Blinzler, and R. Larsson, [**Expanding Puck and Schürmann Inter Fiber Fracture Criterion for Fiber Reinforced Thermoplastic 3D-Printed Composite Materials**](https://doi.org/10.3390/ma13071653), 2020. 10.3390/ma13071653

[21] M. P. Falaschetti, F. Semprucci, J. Birnie, and E. Troiani, [**Experimental and Numerical Assessment of Crashworthiness Properties of Composite Materials: A Review**](https://doi.org/10.3390/aerospace12020122), *Aerospace*, 2025. 10.3390/aerospace12020122

[22] F. Romano and U. Mercurio, [**Potentiality of SHM and PFA for a new design approach of low weight aircraft structures**](https://doi.org/10.1016/j.prostr.2017.07.162), 2017. 10.1016/j.prostr.2017.07.162

[23] D. A. Biagini, J. A. A. Pascoe, and R. C. A. Alderliesten, [**Compression after impact fatigue damage growth in CFRP – what does no-growth really mean?**](https://openalex.org/W7008611331), *Research Repository (Delft University of Technology)*, 2023.

[24] J. Jézégou, A. M. Almeida-Marino, G. O’Sullivan, B. J. Carrasco, R. André, and Y. Gourinat, [**Certification Gap Analysis for Normal-Category and Large Hydrogen-Powered Airplanes**](https://doi.org/10.3390/aerospace12030239), *Aerospace*, 2025. 10.3390/aerospace12030239

[25] S. Kopsidas et al., [**Lightning strike damage resistance of carbon‐fiber composites with nanocarbon‐modified epoxy matrices**](https://doi.org/10.1002/app.53157), 2022. 10.1002/app.53157

[26] B. Li, F. Chang, Y. Xiao, X. Wei, W. He, and Y. Ming, [**Thermal Ablation Damage Analysis of CFRP Suffering from Lightning Based on Principles of Tomography**](https://doi.org/10.3390/ma13225159), 2020. 10.3390/ma13225159

[27] R. L. Mus, R. Rodeck, and G. Wende, [**Initial and Continued Airworthiness: Commonalities and Differences Between Civil and Military Aviation**](https://doi.org/10.3390/aerospace12010023), *Aerospace*, 2024. 10.3390/aerospace12010023

[28] H. P. Kan, [**Effects of Stiffener/Rib Separation on Damage Growth and Residual Strength**](https://doi.org/10.21949/1403762), *ROSA P*, 2017. 10.21949/1403762
