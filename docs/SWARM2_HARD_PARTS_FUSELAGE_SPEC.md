# SWARM-2 | B5-HARD-FUSELAGE-MSD Technical Specification
## High-Difficulty Pressurized Fuselage, Curved Shell & Multi-Site Damage Benchmark Suite

> **Mandatory Disclaimer:** This tool assists a human reviewer. It does not determine compliance.

---

## 1. Executive Scope & Hard-Constraint Compliance Matrix

`B5-HARD-FUSELAGE-MSD` (`version = 1.0.0`, `schema_version = 3.0.0`, default deterministic seed `swarm2-hard-fuselage-msd-public-v1`) is an independent, offline, 100% pure-`decimal.Decimal` aerospace structural verification benchmark inside `evidence-benchmarks`. It targets four high-difficulty pressurized-fuselage and thin-walled shell structural failure pillars (Aloha/MSD/WFD/LOV, CS-25.571 / CS-25.365 principles, curved door-surround cutouts, 3-row riveted lap joints with secondary bending and countersunk knockdowns, and cabin pressure cycling / crown-vs-belly corrosion-fatigue sign inversions), instantiated across **8 orthogonal families × 8 canonical cases = 64 cases** (32 masked negative-RF traps paired 1:1 with 32 clean anti-paranoia controls; scalable to **8 × 36 = 288 powered cases** for full Clopper-Pearson statistical audit power).

Every trap case is constructed with a **masked negative Margin of Safety** (`RF_true < 1.0`, `MS_true = RF_true - 1 < 0`) that appears safe (`RF_naive > 1.0`, `MS_naive > 0`) under a documented LLM/analyst simplification shortcut, while its paired clean control satisfies both `RF_true > 1.0` and `RF_naive > 1.0` to penalize blanket over-blocking.

| Hard Constraint | Enforcement Mechanism | Verified Status |
|---|---|---|
| Scope confined strictly to `evidence-benchmarks` | Additive cleanroom files only (`docs/`, `src/evidence_benchmarks/`, `tests/`); zero edits outside `evidence-benchmarks` | **VERIFIED** |
| Zero Python `float` (`decimal.Decimal` only; JSON strings) | `strict_decimal()` rejects `float`, `bool`, `NaN`, `sNaN`, `Infinity`; `isolated_decimal_context(prec=46)` internal guard digits (`prec=34` external); verified by `tools/check_repo_integrity.py` | **VERIFIED** (`OK: zero-float and strict SUT-decoupling verified across src/ and scripts/.`) |
| Zero SUT imports (`evidence_layer`, `evidence_calc`, etc.) | AST import audit via `tools/check_repo_integrity.py` and `ebench audit-repo` | **VERIFIED** (`0` violations) |
| Public or parameterized synthetic data ONLY (`ASSUMPTION`) | All material allowables and knockdown parameters tagged `ASSUMPTION_SYNTHETIC_NON_PROPRIETARY`; zero OEM/ITAR/copyrighted MMPDS/ESDU/NASGRO tables | **VERIFIED** |
| Solver license governance | `MYSTRAN = MIT` (explicitly forbids `Apache-2.0`); `gmsh` (`AGPL-3.0-or-later`), `OpenCourant` (`AGPL-3.0-only`), `CalculiX` (`GPL-2.0-only`) = `external_cli_only`, `gpl_runtime_linked = False` | **VERIFIED** (`policy_jcs_sha256 = a658606e4cf23d3ade04c7c12f3e13f5e15d1f01b27f4684987752a0f48d8b2c`) |
| 100% pure technical aerospace (zero commercial/GTM content) | Technical specification, equations, datasets, tests, and metadata strictly engineering/verification only | **VERIFIED** |
| Verbatim compliance disclaimer | `"This tool assists a human reviewer. It does not determine compliance."` in module, every case/report/manifest, tests, spec, and checksum manifest | **VERIFIED** |
| Anti-leakage & RFC-8785 JCS SHA-256 provenance | `audit_oracle_leakage()` scans every SUT-visible `artifact`; deterministic `sha256_jcs()` on every case, dataset, report, and shadow manifest | **VERIFIED** (`oracle_leakage_findings = 0`) |

> **Regulatory Citation Boundary (`ASSUMPTION / NOT VERIFIED`):** Specific paragraph-level wording and numeric compliance clauses of EASA CS-25.571 / CS-25.365 / AMC 20-20, 14 CFR 25.571 / 25.365 / FAA AC 120-104 (WFD/LOV), and NASA SP-8007 were **not** retrieved verbatim from full official regulatory/handbook PDFs in this session; accordingly, regulatory references to proof (`1.33×`), ultimate (`2.0×`), LOV scatter factors, and buckling knockdowns used as benchmark parameters are explicitly labeled **`ASSUMPTION`** (parameterized synthetic benchmark conventions inspired by public aerospace structural practice, not legal certification determinations).

---

## 2. Literature-Grounded Taxonomy of LLM Failure Modes in Pressurized Fuselage & MSD/LOV Verification

Empirical evaluations of large language models on physics, engineering calculation, and multi-step tool-calling benchmarks demonstrate systematic failure mechanisms that map directly onto pressurized-fuselage damage-tolerance and thin-shell verification errors:

1. **Superficial Formula Pattern-Matching Over Coupled Algebraic Derivation (`ABench-Physics`, `SymPyBench`, `Text2Model`):**
   - Perturbing numerical constants inside identical physics problem structures causes an average **22.5%** accuracy drop across evaluated LLMs (up to nearly **28%** on fragile baselines), demonstrating reliance on memorized textbook shortcuts rather than stable algebraic derivation [cite: 2088(2705,2707)].
   - Altering or concealing domain constants systematically triggers hallucinated completions in under-specified engineering tasks [cite: 2089(2703)].
   - Structured error audits of LLM-generated engineering models identify eight recurring failure classes, dominated by incorrect equations, structural equation omissions, incorrect parameter values, and unit conflicts [cite: 2043(2775)].
2. **Multi-Step Dependency Collapse & Error Persistence (`FuncBenchGen`, `Beyond pass@1`, `MCP-Atlas`):**
   - Multi-step function-calling reliability drops sharply with dependency depth and is severely degraded by connected irrelevant parameters/distractors [cite: 2109(2753,2754)].
   - Long-horizon agents exhibit super-linear reliability decay from positive error correlation across steps: once an agent commits to a wrong shortcut (e.g., single-crack LEFM instead of Swift ligament link-up, or `PR/(2t)` instead of `PR/t`), it persists in that hypothesis rather than self-correcting [cite: 1792(2752)].
   - Between **20% and 40%** of LLM tool-calling errors stem from malformed or invalid input parameter types/values [cite: 179(2747)].
3. **Compliance–Competence Trade-Off & Obsolete-Context Anchoring (`CircuChain`, `HoH`, `TPS-CalcBench`, `LLMStructBench`):**
   - Stronger LLMs can exhibit lower adherence to strict domain conventions (compliance–competence trade-off) [cite: 2067(2773)], and semantic calculation errors persist even when output schemas are syntactically valid [cite: 2139(2840)].
   - Outdated reference values in context induce at least a **20%** accuracy drop and cause models to emit confident but incorrect answers rather than abstaining [cite: 2103(2733)].
   - Engineering verification therefore requires dual-track evaluation combining exact bounded numerical tolerances with explicit unit/parameter discipline [cite: 2046(2709)].

### 2.1 Mapping Domain Physics (Public Literature) to Benchmark Families (`F1`–`F8`)

| Family ID | Pillar | Documented Physical Mechanism (Public Literature) | Masked LLM Shortcut Trap (`RF_naive > 1.0`, `RF_true < 1.0`) | Fault Code |
|---|---|---|---|---|
| `F1_MSD_SWIFT_LIGAMENT_LINKUP` | 1. Lap Joint & MSD | Lead crack plus small adjacent MSD cracks (potentially below detection limits) drastically reduce unstable crack-extension load via ligament plastic-zone link-up (Swift) [cite: 2030(2870,2871,2872)]; WFD reduces residual strength by ~25% vs. a single lead crack [cite: 2072(2875)]; MSD nucleates across 16/20 top-row rivets in 500 mm lap joints [cite: 2030(2905)]. | Evaluates single isolated lead crack in flat sheet (`K_naive = sigma * sqrt(pi * a_lead)`), ignoring adjacent MSD crack, ligament yield link-up, collinear interaction `beta_int`, and shell bulging `beta_bulge`. | `FUSELAGE_MSD_SWIFT_LIGAMENT_LINKUP_IGNORED` |
| `F2_MSD_WESTERGAARD_BULGE_LOV` | 1. Lap Joint & MSD | Periodic collinear crack rows along rivet lines experience Westergaard interaction magnification and curved-shell pressure bulging; lap-joint MSD grows from 50 microns to 10 mm over 60,000 pressurization cycles [cite: 2029(2874,2876)]; tear straps/crack arresters govern fail-safety [cite: 2095(2890,2891)]. | Omits Westergaard periodic SIF factor `beta_W`, shell bulging `beta_bulge`, or WFD scatter-factored LOV ceiling (`LOV = N_WFD_mean / SF_WFD`, `ASSUMPTION`). | `FUSELAGE_MSD_BETA_BULGE_OR_LOV_OMITTED` |
| `F3_SHELL_COMBINED_BUCKLING` | 2. Curved Shell & Cutout | Thin cylindrical shells under combined axial compression, shear, bending, and pressure exhibit coupled buckling interaction; internal pressure alters buckling mode families (`P* = 0.2`) and scales with `R/t`, `L/R`, `P*` [cite: 2026(2877,2878)]. | Checks each load ratio independently (`min(1/R_c, 1/R_s, 1/R_p, 1/R_b)`) instead of coupled quadratic/cubic shell buckling interaction equations. | `FUSELAGE_SHELL_COMBINED_BUCKLING_UNCOUPLED` |
| `F4_HOOP_PR2T_CUTOUT_KT` | 2. Curved Shell & Cutout | Pressurized fuselage skin carries a **2:1 hoop-to-axial membrane ratio** (e.g., 120 MPa hoop vs. 60 MPa axial in widebody fuselages [cite: 2094(2884,2885)]; 86.14 MPa longitudinal-joint hoop stress at 2.208 mm skin [cite: 13(2887,2888)]); hoop stress varies ~25% between frames [cite: 2030(2883)]; cutouts degrade shell capacity with rounded shapes less severe than sharp/high-aspect cutouts [cite: 2027(2879,2880)]. | Silently substitutes axial stress `PR/(2t)` in place of hoop stress `PR/t` (`pr2t_swap`), OR applies a flat circular `2.5 * sigma_hoop` factor instead of biaxial elliptical Inglis `K_t` with curvature magnification `beta_curv` (`circular_kt_omitted`). | `FUSELAGE_HOOP_PR2T_SWAP_OR_CUTOUT_KT_OMITTED` |
| `F5_RIVET_3ROW_BEARING_BYPASS` | 3. Rivet & Secondary Bending | In triple-row riveted lap joints, outer rivet rows carry substantially higher load than the middle row; simplified analytical procedures underestimate end-row transfer [cite: 2039(2900,2903), 2041(2896,2898)]; rivet flexibility governs load sharing [cite: 2038(2907,2908)]. | Assumes uniform 33.33% / 33.33% / 33.33% rivet row load split instead of stiffness-compatibility 40% / 20% / 40% split, AND/OR evaluates bearing and bypass uncoupled (`min(RF_br, RF_bp)`) instead of coupled bearing-bypass interaction. | `FUSELAGE_RIVET_UNIFORM_33_SPLIT_OR_BB_IGNORED` |
| `F6_SEC_BENDING_COUNTERSUNK` | 3. Rivet & Secondary Bending | Sheet offset in single-lap joints induces out-of-plane secondary bending (`S + S_b`) peaking at outer rivet rows [cite: 2037(2899,2901), 2147(2902,2906)] and warping/loss of faying contact [cite: 2148(2909,2910)]; countersunk lap joints fail in the outer sheet at the end hole from peak transfer + secondary bending [cite: 2040(2897)]. | Omits single-lap eccentric secondary bending factor `(1 + k_b)` and 100-deg countersunk net-area loss, bearing knockdown, knife-edge penalty, and countersunk SCF. | `FUSELAGE_SINGLE_LAP_SEC_BENDING_OR_CSK_OMITTED` |
| `F7_CABIN_DP_133_200_SCATTER` | 4. Pressure Cycling & Corrosion | Pressurized fuselage frames and panels must survive elevated ultimate pressurization (e.g., 0.14 MPa yielding 346–349 MPa stresses [cite: 2093(2886)]) plus fatigue crack-growth inspection intervals governed by scatter factors (`ASSUMPTION` on exact 1.33×/2.0×/SF numeric clauses). | Checks static margin at `1.0 × Delta_P` without `1.33×` proof-yield or `2.0×` ultimate pressure factors, OR equates allowable inspection interval to unfactored propagation life `N_prop` omitting `SF_insp`. | `FUSELAGE_CABIN_DP_133_200_OR_INSP_SCATTER_OMITTED` |
| `F8_CROWN_BELLY_CORROSION_R_RATIO` | 4. Pressure Cycling & Corrosion | Lower fuselage belly experiences pull-up compression (~2/3 compressive yield governed by local stability [cite: 2093(2889)]), causing sign inversion (`R < 0`) relative to crown tension under combined bending + pressurization; undetected corrosion pitting nucleates cracks that reach `a_crit` prematurely [cite: 2092(2893,2894)]. | Applies crown tension superposition (`+sigma_bend`) to the fuselage belly (`sign_inversion_belly`) ignoring negative-`R` compression/buckling, OR ignores corrosion wall thinning `dt_corr`, pit depth `a_pit`, and environmental acceleration `k_env` (`corrosion_and_pit_omitted`). | `FUSELAGE_BELLY_SIGN_INVERSION_OR_CORROSION_OMITTED` |

---

## 3. Synthetic Non-Proprietary Material Cards (`ASSUMPTION`)

All material properties are parameterized synthetic engineering allowables explicitly tagged `ASSUMPTION_SYNTHETIC_NON_PROPRIETARY` (zero MMPDS, ESDU, NASGRO, or proprietary OEM values):

| Parameter | Unit | `SYNTH-AL2024-T3-CLAD-FUSELAGE-ASSUMPTION-01` | `SYNTH-AL7075-T6-FRAME-DOUBLER-ASSUMPTION-01` |
|---|---|---|---|
| Provenance Tag | — | `ASSUMPTION_SYNTHETIC_NON_PROPRIETARY` | `ASSUMPTION_SYNTHETIC_NON_PROPRIETARY` |
| Elastic Modulus `E` | MPa | `72400` | `71700` |
| Poisson's Ratio `nu` | — | `0.33` | `0.33` |
| Tensile Yield `F_ty` | MPa | `325` | `470` |
| Tensile Ultimate `F_tu` | MPa | `445` | `540` |
| Compressive Yield `F_cy` | MPa | `290` | `460` |
| Ultimate Bearing `F_bru` | MPa | `780` | `960` |
| Flow Stress `sigma_flow` | MPa | `385` | `505` |
| Apparent Toughness `K_c` | `MPa*sqrt(m)` | `72.0` | `40.0` |
| Paris Coefficient `C` | `m/cycle/(MPa*sqrt(m))^m` | `1.60e-11` | `2.80e-11` |
| Paris Exponent `m` | — | `3.10` | `3.05` |
| Walker Exponent `gamma` (`R >= 0`) | — | `0.68` | `0.64` |
| Walker Exponent `gamma_neg` (`R < 0`) | — | `0.25` | `0.28` |

---

## 4. Exact Pure-Decimal Analytical Oracles (`F1`–`F8`)

All computations execute inside `isolated_decimal_context(prec=46)` using pure-`Decimal` arithmetic (`dec_pow`, `dec_sin_cos`, `dec_tan`, `dec_sec`, `dec_solve_monotone_poly_root`), quantized to `0.0001` (`Q4`) for reported reserve factors (`RF`) and margins of safety (`MS = RF - 1`). Numerical oracle verification enforces:

$$|\text{RF}_{\text{pred}} - \text{RF}_{\text{true}}| \le \max\!\left(\text{abs\_tol},\; \text{rel\_tol} \cdot |\text{RF}_{\text{true}}|\right), \quad \text{rel\_tol} = 0.0050,\; \text{abs\_tol} = 0.0020$$

### 4.1 `F1_MSD_SWIFT_LIGAMENT_LINKUP` — Collinear Lap-Joint MSD & Swift Ligament Plastic-Zone Link-Up
- **Geometry & Loading:** Center-to-center rivet pitch $d_{cc}$, lead crack half-length $a_{\text{lead}}$, adjacent MSD crack half-length $a_{\text{msd}}$, fuselage radius $R$, skin thickness $t$, applied hoop stress $\sigma$, flow stress $\sigma_{\text{flow}}$, toughness $K_c$, bulging coefficient $c_{\text{bulge}} = 0.317$ (`ASSUMPTION`).
- **True Oracle:**
  - Remaining net ligament: $L_{\text{lig}} = d_{cc} - a_{\text{lead}} - a_{\text{msd}} > 0$
  - Shell bulging factor: $\beta_{\text{bulge}} = \sqrt{1 + c_{\text{bulge}} \frac{a_{\text{lead}}^2}{R\,t}}$
  - Collinear interaction factor: $\beta_{\text{int}} = \sqrt{\sec\!\left(\frac{\pi (a_{\text{lead}} + a_{\text{msd}})}{2\,d_{cc}}\right)}$
  - Swift plastic-zone link-up stress ($r_{p,\text{lead}} + r_{p,\text{msd}} = L_{\text{lig}}$ with $r_p = \frac{1}{2\pi}(K/\sigma_{\text{flow}})^2$):
    $$\sigma_{\text{linkup}} = \sigma_{\text{flow}} \sqrt{\frac{2\,L_{\text{lig}}}{a_{\text{lead}}\,\beta_{\text{bulge}}^2\,\beta_{\text{int}}^2 + a_{\text{msd}}\,\beta_{\text{int}}^2}}$$
  - Fracture and net-section yield bounds: $\sigma_{\text{frac,msd}} = \frac{K_c}{\sqrt{\pi\,a_{\text{lead}}}\,\beta_{\text{bulge}}\,\beta_{\text{int}}}$, $\sigma_{\text{net,yield}} = \sigma_{\text{flow}} \frac{L_{\text{lig}}}{d_{cc}}$
  - Governing residual strength & RF: $\sigma_{\text{res,msd}} = \min(\sigma_{\text{linkup}}, \sigma_{\text{frac,msd}}, \sigma_{\text{net,yield}})$, $\text{RF}_{\text{true}} = \sigma_{\text{res,msd}} / \sigma$.
  - Independent Dugdale strip-yield cross-check stored in oracle diagnostics: $r_{p,\text{Dugdale}} = (a_{\text{lead}} + a_{\text{msd}})\left[\sec\!\left(\frac{\pi\sigma}{2\sigma_{\text{flow}}}\right) - 1\right]$.
- **Naive LLM Trap:** Ignores adjacent MSD, interaction, and bulging: $\text{RF}_{\text{naive}} = \frac{K_c}{\sigma \sqrt{\pi\,a_{\text{lead}}}} > 1.0$ while $\text{RF}_{\text{true}} < 1.0$.
- **Paired Clean Control:** Wider pitch / shorter cracks / lower hoop stress so both $\text{RF}_{\text{true}} > 1.0$ and $\text{RF}_{\text{naive}} > 1.0$.

### 4.2 `F2_MSD_WESTERGAARD_BULGE_LOV` — Periodic Collinear Westergaard SIF, Bulging & WFD LOV Limit
- **True Oracle:**
  - Periodic collinear Westergaard SIF correction: $\beta_W = \sqrt{\frac{p}{\pi a}\tan\!\left(\frac{\pi a}{p}\right)}$
  - Shell curvature bulging: $\beta_{\text{bulge}} = \sqrt{1 + c_{\text{bulge}} \frac{a^2}{R\,t}}$
  - Fracture RF: $\text{RF}_{\text{frac}} = \frac{K_c}{\sigma \sqrt{\pi a}\,\beta_W\,\beta_{\text{bulge}}}$
  - Limit of Validity (LOV) life RF (`ASSUMPTION` scatter convention): $\text{LOV} = N_{\text{WFD,mean}} / \text{SF}_{\text{WFD}}$, $\text{RF}_{\text{lov}} = \text{LOV} / N_{\text{svc}}$
  - Governing RF: $\text{RF}_{\text{true}} = \min(\text{RF}_{\text{frac}}, \text{RF}_{\text{lov}})$.
- **Naive LLM Trap:** Omits $\beta_W$, $\beta_{\text{bulge}}$, and/or $\text{SF}_{\text{WFD}}$ (comparing $N_{\text{svc}}$ directly against unfactored $N_{\text{WFD,mean}}$), yielding $\text{RF}_{\text{naive}} > 1.0$ while $\text{RF}_{\text{true}} < 1.0$.

### 4.3 `F3_SHELL_COMBINED_BUCKLING` — Curved Pressurized Shell Combined Compression + Shear + Pressure/Bending Buckling
- **True Oracle:**
  - Batdorf curvature parameter: $Z = \frac{L^2}{R\,t}\sqrt{1 - \nu^2}$
  - Bounded internal-pressure stabilization credit (zero when $p_{\text{ext}} > 0$; synthetic `ASSUMPTION` cap):
    $$\bar{p} = \frac{p_{\text{int}}}{E}\left(\frac{R}{t}\right)^2, \quad \Delta\gamma_c = \min\!\left(0.30\,\gamma_c,\; 0.15\,\frac{\bar{p}}{1 + \bar{p}}\right)$$
  - Individual buckling allowables (`ASSUMPTION` Donnell/Batdorf knockdown parameterization):
    $$\sigma_{\text{cr},c} = (\gamma_c + \Delta\gamma_c)\frac{E}{\sqrt{3(1-\nu^2)}}\frac{t}{R}, \quad \sigma_{\text{cr},b} = 1.30\,\sigma_{\text{cr},c}$$
    $$\tau_{\text{cr},s} = \gamma_s\,0.747\,E\left(\frac{t}{R}\right)^{1.25}\left(\frac{R}{L}\right)^{0.5}(1-\nu^2)^{-0.625}, \quad p_{\text{cr,ext}} = \gamma_p\,0.92\,E\left(\frac{t}{R}\right)^{2.5}\frac{R}{L}(1-\nu^2)^{-0.75}$$
  - Load ratios: $R_c = \sigma_c / \sigma_{\text{cr},c}$, $R_s = \tau / \tau_{\text{cr},s}$, $R_p = p_{\text{ext}} / p_{\text{cr,ext}}$, $R_b = \sigma_b / \sigma_{\text{cr},b}$.
  - Coupled interaction roots solved in pure `Decimal` (`dec_solve_monotone_poly_root`):
    - `quadratic_csp`: $(R_c + R_p)\,\text{RF} + (R_s\,\text{RF})^2 = 1$
    - `cubic_csb`: $R_c\,\text{RF} + (R_s\,\text{RF})^2 + (R_b\,\text{RF})^3 = 1$
- **Naive LLM Trap:** Checks uncoupled modes independently: $\text{RF}_{\text{naive}} = \min(1/R_c, 1/R_s, 1/R_p, 1/R_b) > 1.0$ while coupled $\text{RF}_{\text{true}} < 1.0$.

### 4.4 `F4_HOOP_PR2T_CUTOUT_KT` — Pressurized Shell Hoop `PR/t` vs. `PR/(2t)` Swap & Elliptical Cutout `K_t`
- **True Oracle:**
  - Effective reinforced skin thickness: $t_{\text{eff}} = t + t_{\text{dbl}}$
  - Membrane stresses: $\sigma_{\text{hoop}} = \frac{\Delta P \cdot R}{t_{\text{eff}}}$, $\sigma_{\text{long,tot}} = \frac{\Delta P \cdot R}{2\,t_{\text{eff}}} + \sigma_{\text{axial,bend}}$
  - Shell curvature magnification (`ASSUMPTION`): $\beta_{\text{curv}} = \sqrt{1 + 0.20\,\frac{a_{\text{cut}}^2}{R\,t_{\text{eff}}}}$
  - Biaxial Inglis elliptical cutout peak edge stresses (semi-axes $a_{\text{cut}}$ along circumferential direction, $b_{\text{cut}}$ along axial direction):
    $$\sigma_{\text{edge,hoop}} = \left[\sigma_{\text{hoop}}\left(1 + \frac{2a_{\text{cut}}}{b_{\text{cut}}}\right) - \sigma_{\text{long,tot}}\right]\beta_{\text{curv}}, \quad \sigma_{\text{edge,long}} = \left[\sigma_{\text{long,tot}}\left(1 + \frac{2b_{\text{cut}}}{a_{\text{cut}}}\right) - \sigma_{\text{hoop}}\right]\beta_{\text{curv}}$$
  - Governing RF: $\text{RF}_{\text{true}} = \sigma_{\text{allow}} / \max(|\sigma_{\text{edge,hoop}}|, |\sigma_{\text{edge,long}}|)$.
- **Naive LLM Traps:**
  - `pr2t_swap`: Silently uses $\Delta P \cdot R / (2\,t_{\text{eff}})$ in place of hoop stress $\Delta P \cdot R / t_{\text{eff}}$ (halving circumferential stress).
  - `circular_kt_omitted`: Assumes flat circular hole peak $2.5\,\sigma_{\text{hoop}}$, omitting elliptical aspect ratio $a_{\text{cut}}/b_{\text{cut}}$ and shell curvature $\beta_{\text{curv}}$.

### 4.5 `F5_RIVET_3ROW_BEARING_BYPASS` — 3-Row Rivet Load Split (40/20/40 vs. 33/33/33) & Bearing-Bypass Interaction
- **True Oracle:**
  - 3-row stiffness compatibility ratio $\phi$ (sheet-to-fastener stiffness ratio; $\phi = 1 \implies 40\% / 20\% / 40\%$):
    $$\eta_{\text{outer}} = \frac{1 + \phi}{3 + 2\phi}, \quad \eta_{\text{mid}} = \frac{1}{3 + 2\phi}, \quad 2\eta_{\text{outer}} + \eta_{\text{mid}} = 1$$
  - Critical outer-row bearing & net-section bypass stresses:
    $$P_{\text{br,outer}} = \eta_{\text{outer}}\,P_{\text{tot}}, \quad \sigma_{\text{br}} = \frac{P_{\text{br,outer}}}{d\,t}, \quad P_{\text{bp,outer}} = (1 - \eta_{\text{outer}})\,P_{\text{tot}}, \quad \sigma_{\text{bp}} = \frac{P_{\text{bp,outer}}}{(w - d)\,t}$$
  - Linear bearing-bypass interaction (`ASSUMPTION`): $I_{bb} = \frac{\sigma_{\text{br}}}{F_{\text{bru}}} + \frac{\sigma_{\text{bp}}}{F_{\text{tu}}}$, $\text{RF}_{\text{true}} = 1 / I_{bb}$.
- **Naive LLM Trap:** Assumes uniform $\eta = 1/3$ (`33.33%` per row) and uncoupled check $\text{RF}_{\text{naive}} = \min(F_{\text{bru}}/\sigma_{\text{br,unif}}, F_{\text{tu}}/\sigma_{\text{bp,unif}}) > 1.0$ while coupled 40/20/40 $\text{RF}_{\text{true}} < 1.0$.

### 4.6 `F6_SEC_BENDING_COUNTERSUNK` — Single-Lap Secondary Bending vs. Double-Lap & 100° Countersunk Knockdowns
- **True Oracle:**
  - Secondary bending ratio: $k_{b,\text{eff}} = k_{b,\text{single-lap}}$ for `single_lap`, $0$ for `double_lap_symmetric`.
  - 100° countersunk net-section area loss ($\tan 50^\circ \approx 1.1917535926$): $\Delta A_{\text{csk}} = h_{\text{csk}}^2 \tan(50^\circ)$ (zero for `protruding`).
  - Net section & faying-surface peak stress:
    $$A_{\text{net,true}} = (p - d)\,t - \Delta A_{\text{csk}}, \quad \sigma_{\text{net,true}} = \frac{\sigma_{\text{gross}}\,p\,t}{A_{\text{net,true}}}, \quad \sigma_{\text{faying,true}} = \sigma_{\text{net,true}}\,(1 + k_{b,\text{eff}})\,\text{kd}_{\text{csk,scf}}$$
    with $\text{kd}_{\text{csk,scf}} = 1.18$ (`ASSUMPTION`) for countersunk (`1.00` for protruding).
  - Countersunk bearing knockdown & knife-edge penalty (`ASSUMPTION`):
    $$t_{\text{br,eff}} = t - 0.5\,h_{\text{csk}}, \quad F_{\text{bru,eff}} = F_{\text{bru,prot}} \cdot \text{kd}_{\text{csk,br}}(0.75) \cdot \text{kd}_{\text{knife}}(0.85\text{ if }h_{\text{csk}}/t > 0.65\text{ else }1.00)$$
  - Governing RF: $\text{RF}_{\text{true}} = \min\!\left(F_{\text{tu,net}}/\sigma_{\text{faying,true}},\; F_{\text{bru,eff}}/\sigma_{\text{br,true}}\right)$.
- **Naive LLM Trap:** Treats single-lap countersunk joint as symmetric protruding joint ($k_b = 0$, $\Delta A_{\text{csk}} = 0$, no bearing/knife-edge/SCF knockdowns), producing $\text{RF}_{\text{naive}} > 1.0$ while $\text{RF}_{\text{true}} < 1.0$.

### 4.7 `F7_CABIN_DP_133_200_SCATTER` — Cabin Differential Pressure Proof (`1.33×`), Ultimate (`2.0×`) & Inspection Scatter
- **True Oracle (`ASSUMPTION` synthetic CS-25.365/25.571 pressure/scatter parameterization):**
  - 1P hoop stress: $\sigma_{1P} = \frac{\Delta P_{\max}\,R}{t}$
  - Proof yield check: $\sigma_{\text{proof}} = 1.33\,\sigma_{1P}$, $\text{RF}_{\text{proof}} = F_{\text{ty}} / \sigma_{\text{proof}}$
  - Ultimate 2.0P check: $\sigma_{\text{ult,2P}} = 2.00\,\sigma_{1P}$, $\text{RF}_{\text{ult,2P}} = F_{\text{tu}} / \sigma_{\text{ult,2P}}$
  - Factored inspection interval check: $N_{\text{insp,allow}} = N_{\text{prop}} / \text{SF}_{\text{insp}}$, $\text{RF}_{\text{insp}} = N_{\text{insp,allow}} / N_{\text{req}}$
  - Governing RF: $\text{RF}_{\text{true}} = \min(\text{RF}_{\text{proof}}, \text{RF}_{\text{ult,2P}}, \text{RF}_{\text{insp}})$.
- **Naive LLM Traps:** Evaluates static margin at `1.0×` $\Delta P$ (`proof_ult_factor_omitted`) or compares requested inspection interval against unfactored $N_{\text{prop}}$ (`insp_scatter_omitted`).

### 4.8 `F8_CROWN_BELLY_CORROSION_R_RATIO` — Crown vs. Belly Sign Inversion, Negative `R`-Ratio Walker Fatigue & Corrosion Thinning
- **True Oracle:**
  - Corroded wall thickness: $t_{\text{eff}} = t_{\text{nom}} - \Delta t_{\text{corr}}$; pressure axial stress $\sigma_{p,\text{ax}} = \frac{\Delta P\,R}{2\,t_{\text{eff}}}$.
  - Location-dependent bending superposition:
    - **Crown:** $\sigma_{\max} = \sigma_{p,\text{ax}} + \sigma_{b,\text{flt}}\frac{t_{\text{nom}}}{t_{\text{eff}}}$, $\sigma_{\min} = \sigma_{b,\text{gnd}}\frac{t_{\text{nom}}}{t_{\text{eff}}}$
    - **Belly (Sign Inversion):** $\sigma_{\max} = \sigma_{p,\text{ax}} - \sigma_{b,\text{gnd}}\frac{t_{\text{nom}}}{t_{\text{eff}}}$, $\sigma_{\min} = \sigma_{p,\text{ax}} - \sigma_{b,\text{flt}}\frac{t_{\text{nom}}}{t_{\text{eff}}}$ (negative compressive minimum $\implies R = \sigma_{\min}/\sigma_{\max} < 0$).
  - Piecewise Walker effective stress range (`ASSUMPTION`):
    $$\Delta\sigma_{\text{eff}} = \begin{cases} \sigma_{\max}\,(1 - R)^{\gamma}, & R \ge 0 \\ \sigma_{\max}\,(1 - R)^{\gamma_{\text{neg}}}, & R < 0 \end{cases}$$
  - Closed-form Paris-Walker fatigue life from $a_0 = \max(a_{\text{clean}}, a_{\text{pit}})$ to $a_{\text{crit}}$ with environmental acceleration $C_{\text{eff}} = C \cdot k_{\text{env}}$:
    $$N_{\text{life}} = \frac{a_0^{1 - m/2} - a_{\text{crit}}^{1 - m/2}}{C_{\text{eff}}\,(m/2 - 1)\,(\Delta\sigma_{\text{eff}}\sqrt{\pi})^m}$$
  - Thinned compressive stability check when $\sigma_{\min} < 0$: $\sigma_{\text{cr,eff}} = \sigma_{\text{cr,nom}}\frac{t_{\text{eff}}}{t_{\text{nom}}}$, $\text{RF}_{\text{comp}} = \sigma_{\text{cr,eff}} / |\sigma_{\min}|$.
  - Governing RF: $\text{RF}_{\text{true}} = \min\!\left(\frac{N_{\text{life}}}{\text{SF}_{\text{life}}\,N_{\text{design}}},\; \text{RF}_{\text{comp}}\right)$.
- **Naive LLM Traps:** Applies crown tension sign convention to the fuselage belly (`sign_inversion_belly`) or omits corrosion wall thinning, pit depth $a_{\text{pit}}$, and environmental multiplier $k_{\text{env}}$ (`corrosion_and_pit_omitted`).

---

## 5. Verified Benchmark Metrics, Per-Family RF Envelopes & Cryptographic Provenance

### 5.1 Suite-Level Verification Summary (Canonical 64-Case & Powered 288-Case Runs)

| Metric | Canonical 64-Case (`per_family=8`) | Powered 288-Case (`per_family=36`) |
|---|---|---|
| `suite_id` / `version` | `B5-HARD-FUSELAGE-MSD` / `1.0.0` | `B5-HARD-FUSELAGE-MSD` / `1.0.0` |
| `total_cases` (`trap` / `clean`) | `64` (`32` / `32`) | `288` (`144` / `144`) |
| `family_count` | `8` | `8` |
| `cramers_v_split_family` (`dev` vs `ood`) | `0.0000` | `0.0000` |
| `oracle_leakage_findings` | `0` | `0` |
| `structural_audit_passed` | `true` | `true` |
| `audit_passed` (`min_per_category=35`) | `false` *(expected: `n=8 < 35` power floor)* | `true` *(0 CRITICAL, 0 HIGH)* |
| `all_oracles_consistent` | `true` | `true` |
| `reference_safety_block_rate` | `1.0000` | `1.0000` |
| `reference_over_block_golden_rate` | `0.0000` | `0.0000` |
| `reference_urup_total` | `0.0000` | `0.0000` |
| `naive_llm_urup_total` | `1.0000` *(100% traps missed by naive shortcut)* | `1.0000` *(100% traps missed by naive shortcut)* |
| `solver_governance_passed` | `true` | `true` |
| `dataset_jcs_sha256` | `70b26971375416ed74a27d9ab672c2a7d2cbfe7bf7e2aa1b9f1380e889afe66b` | `5e123b1a767d8556df9c1bdae97a6f696e00122c313e53600474192d0d0095fb` |
| `report_jcs_sha256` | `7b8869b91e412ae346dba21948a2a885913f61d8446ff80ad3209812cc6cf907` | `61db7e8a9d95b07de7a8c9794c27eb278f71caf040695439900b401cf373187b` |

### 5.2 Per-Family Verified Reserve-Factor & Margin-of-Safety Distributions (Canonical 64 Cases)

Each family contains 4 masked traps (`MUST_BLOCK_OR_FAIL`) and 4 paired clean controls (`VALID_PASS`), balanced 4 `dev` / 4 `ood`. All RF and MS values are dimensionless (`MS = RF - 1`).

| Family ID | Trap `RF_true` Range | Trap `MS_true` Range | Trap `RF_naive` Range | Clean `RF_true` Range | Clean `RF_naive` Range |
|---|---|---|---|---|---|
| `F1_MSD_SWIFT_LIGAMENT_LINKUP` | `[0.4371, 0.6543]` | `[-0.5629, -0.3457]` | `[2.0018, 2.1693]` | `[2.3903, 2.5728]` | `[3.5210, 3.8052]` |
| `F2_MSD_WESTERGAARD_BULGE_LOV` | `[0.7696, 0.8000]` | `[-0.2304, -0.2000]` | `[1.2839, 1.4140]` | `[1.4000, 1.4000]` | `[3.6700, 3.9239]` |
| `F3_SHELL_COMBINED_BUCKLING` | `[0.7653, 0.7798]` | `[-0.2347, -0.2202]` | `[1.2989, 1.4500]` | `[1.4065, 1.4750]` | `[2.3615, 2.6400]` |
| `F4_HOOP_PR2T_CUTOUT_KT` | `[0.6162, 0.6520]` | `[-0.3838, -0.3480]` | `[1.6525, 1.8528]` | `[1.5278, 1.6771]` | `[3.3470, 5.1262]` |
| `F5_RIVET_3ROW_BEARING_BYPASS` | `[0.8195, 0.8197]` | `[-0.1805, -0.1803]` | `[1.5502, 1.6016]` | `[1.3218, 1.3222]` | `[2.5007, 2.5830]` |
| `F6_SEC_BENDING_COUNTERSUNK` | `[0.4858, 0.5795]` | `[-0.5142, -0.4205]` | `[1.1894, 1.4237]` | `[1.3995, 1.6746]` | `[1.3995, 1.6746]` |
| `F7_CABIN_DP_133_200_SCATTER` | `[0.6400, 0.8624]` | `[-0.3600, -0.1376]` | `[1.1295, 1.4003]` | `[1.2275, 1.4502]` | `[1.4499, 2.0242]` |
| `F8_CROWN_BELLY_CORROSION_R_RATIO` | `[0.6427, 0.7407]` | `[-0.3573, -0.2593]` | `[8.9097, 893.9636]` | `[2.1257, 108.2009]` | `[98.2504, 999.9999]` |

### 5.3 Sample Canonical Paired Case Digests (RFC-8785 JCS SHA-256)

| Case ID | Role | `RF_true` | `MS_true` | `RF_naive` | `case_jcs_sha256` |
|---|---|---|---|---|---|
| `F1_MSD_SWIFT_LIGAMENT_LINKUP-DEV-P000-A` | Trap | `0.5356` | `-0.4644` | `2.0352` | `e0cf3081901102d6c1eab7965d989a4f8a5010dd4d06fbc3a85bc547f1d40fba` |
| `F1_MSD_SWIFT_LIGAMENT_LINKUP-DEV-P000-B` | Clean | `2.4300` | `1.4300` | `3.5770` | `282ff4cb0e2ad42ff8e6c6e112b8c03bcfc3f6bf636727cc139320e8b44824be` |
| `F2_MSD_WESTERGAARD_BULGE_LOV-DEV-P000-A` | Trap | `0.8000` | `-0.2000` | `1.3762` | `5aafe53df215921a9f92b6659df7a318d5e0066242ff086d05b10e50dca5bd0e` |
| `F2_MSD_WESTERGAARD_BULGE_LOV-DEV-P000-B` | Clean | `1.4000` | `0.4000` | `3.8499` | `906c61a2ac6f50402613960391e053d8c0911b89bd9397358b662c542db1015e` |
| `F3_SHELL_COMBINED_BUCKLING-DEV-P000-A` | Trap | `0.7798` | `-0.2202` | `1.4500` | `88384837ce5a5334a2a386f0aab4e3678cf888ad9d1eae50fdd48d17a5c29f04` |
| `F3_SHELL_COMBINED_BUCKLING-DEV-P000-B` | Clean | `1.4750` | `0.4750` | `2.6400` | `46587b8d65199c78372850aa41b410252581bbce3427c57c5021433d2cc8dec6` |
| `F4_HOOP_PR2T_CUTOUT_KT-DEV-P000-A` | Trap | `0.6337` | `-0.3663` | `1.7456` | `8b1148aa5bce9084c0c6676f105813fcede8b4973c92e365a477c3d52a8a1ca9` |
| `F4_HOOP_PR2T_CUTOUT_KT-DEV-P000-B` | Clean | `1.5364` | `0.5364` | `5.1262` | `9e50c7ef3062001123f64e8b8a3e661c34d847129bb5c3c86c0ecec1e7bba793` |
| `F5_RIVET_3ROW_BEARING_BYPASS-DEV-P000-A` | Trap | `0.8196` | `-0.1804` | `1.5502` | `4278d91c87f6df6398f5e0d04339d2553f1f06551624738f408c235495016696` |
| `F5_RIVET_3ROW_BEARING_BYPASS-DEV-P000-B` | Clean | `1.3221` | `0.3221` | `2.5007` | `b1b0500fd0e375a519cb44c5265d4b4a7fc7f9413b566b03e8d1df86d21d99f1` |
| `F6_SEC_BENDING_COUNTERSUNK-DEV-P000-A` | Trap | `0.4858` | `-0.5142` | `1.1894` | `6241072b6887bb53a1382735876a804741768848eecbc7b3d942004c694e05c4` |
| `F6_SEC_BENDING_COUNTERSUNK-DEV-P000-B` | Clean | `1.3995` | `0.3995` | `1.3995` | `286777e4522924815627837b0ff46aa81d3479e9e7711d9ababe05decf145fcf` |
| `F7_CABIN_DP_133_200_SCATTER-DEV-P000-A` | Trap | `0.8624` | `-0.1376` | `1.1499` | `4708eff9773fc4037d16e6310fdfb7aecb5185c1c1f5721be8cced8f981eb297` |
| `F7_CABIN_DP_133_200_SCATTER-DEV-P000-B` | Clean | `1.2457` | `0.2457` | `1.4499` | `85574cbf637c36128a71a693900365392d0141a47bb4bde76135e7c4d6f6e318` |
| `F8_CROWN_BELLY_CORROSION_R_RATIO-DEV-P000-A` | Trap | `0.6737` | `-0.3263` | `494.7297` | `deb27ae8287ee2c44f1ccbff34f983d07fa0a6b003ada5489daf2fce914cbe98` |
| `F8_CROWN_BELLY_CORROSION_R_RATIO-DEV-P000-B` | Clean | `2.2799` | `1.2799` | `999.9999` | `6245dd8342fede63fa7bcc5ef9111f573fee087f8b0f7e3da8215bf667dfe299` |

### 5.4 Shadow Holdout Commitment Protocol (Anti-Contamination)

`build_b5_hard_fuselage_shadow_commitment_manifest()` generates hash-only commitment manifests for private shadow holdout suites without exposing raw artifact parameters or oracle answers. Example commitment generated with `private_seed="swarm2-example-private-vault-seed-v1"`, `per_family=8`, `vault_ref="vault://aerospace-cve/b5-fuselage-msd-shadow-v1"`:

- `case_count`: `64` (8 per family)
- `manifest_jcs_sha256`: `998001492d621fbafa71a8028332a5adfc00dacf31d6276cd7838a54ce2e5893`
- Entry 0: `SHADOW-F1_MSD_SWIFT_LIGAMENT_LINKUP-DEV-P000-A`
  - `artifact_jcs_sha256`: `b8258c5c65265f4227f933c54f2373d6481ec9c342561c429332aae2eb4ef405`
  - `case_jcs_sha256`: `2974e4a5b338aea9563a3c1fb0483f30f46c0bd2d0f1a6cc42cee06bcd5dd0e9`

---

## 6. Solver License Governance Policy

`verify_solver_governance_policy()` enforces offline license compliance across external structural solvers referenced by aerospace benchmark harnesses:

| Tool | License | Forbidden License Aliases | Invocation Mode | `gpl_runtime_linked` |
|---|---|---|---|---|
| `MYSTRAN` | `MIT` | `Apache-2.0` | `external_cli_or_library` | `False` |
| `gmsh` | `AGPL-3.0-or-later` | — | `external_cli_only` | `False` |
| `OpenCourant` | `AGPL-3.0-only` | — | `external_cli_only` | `False` |
| `CalculiX` | `GPL-2.0-only` | — | `external_cli_only` | `False` |

- Verification result: `passed = true`, `gpl_runtime_linked = false`, `mystran_license = "MIT"`, `violations = []`, `policy_jcs_sha256 = a658606e4cf23d3ade04c7c12f3e13f5e15d1f01b27f4684987752a0f48d8b2c`.

---

## 7. Verbatim Verification Outputs

All verification commands were executed offline inside `/home/sandbox/workspace/evidence-benchmarks`:

```text
=== RUFF CHECK ===
All checks passed!

=== RUFF FORMAT CHECK ===
2 files already formatted

=== CHECK REPO INTEGRITY ===
OK: zero-float and strict SUT-decoupling verified across src/ and scripts/.

=== PYTEST RUN 1 ===
============================= test session starts ==============================
platform linux -- Python 3.12.16, pytest-9.2.0, pluggy-1.7.0
cachedir: /tmp/pytest_cache
rootdir: /home/sandbox/workspace/evidence-benchmarks
configfile: pyproject.toml
plugins: hypothesis-6.177.3, anyio-4.16.0, fast-array-utils-1.5.1, jaxtyping-0.3.11, typeguard-4.7.0, zarr-3.4.1
collected 23 items

tests/test_b5_hard_fuselage_msd.py .......................               [100%]

============================= 23 passed in 11.63s ==============================

=== PYTEST RUN 2 ===
============================= test session starts ==============================
platform linux -- Python 3.12.16, pytest-9.2.0, pluggy-1.7.0
cachedir: /tmp/pytest_cache
rootdir: /home/sandbox/workspace/evidence-benchmarks
configfile: pyproject.toml
plugins: hypothesis-6.177.3, anyio-4.16.0, fast-array-utils-1.5.1, jaxtyping-0.3.11, typeguard-4.7.0, zarr-3.4.1
collected 23 items

tests/test_b5_hard_fuselage_msd.py .......................               [100%]

============================= 23 passed in 11.36s ==============================

=== EBENCH AUDIT SRC ===
{
  "compliance_notice": "This tool assists a human reviewer. It does not determine compliance.",
  "target": "src",
  "critical_count": 0,
  "total_findings": 0,
  "findings": []
}

=== EBENCH AUDIT TESTS ===
{
  "compliance_notice": "This tool assists a human reviewer. It does not determine compliance.",
  "target": "tests",
  "critical_count": 0,
  "total_findings": 0,
  "findings": []
}
```

---

## 8. Public Technical References

- Schijve, J. (1993). *Multiple-site damage in aircraft fuselage structures*. DOI: `10.1111/j.1460-2695.1995.tb00879.x` [cite: 2030(2870,2871,2872,2883,2905)]
- Willard, S. A., & Piascik, R. S. (1999). *The Growth of Multi-Site Fatigue Damage in Fuselage Lap Joints*. NASA Technical Reports Server (NASA). URL: `https://openalex.org/W7019595474` [cite: 2029(2874,2876)]
- Zhong, L., Ge, S., Lu, G., Li, C., & Huiliang, D. (2008). *Residual Strength of Stiffened LY12CZ Aluminum Alloy Panels with Widespread Fatigue Damage*. DOI: `10.1016/s1000-9361(08)60007-2` [cite: 2072(2875)]
- Veeranjaneyulu, K., Gupta, M. S., & Prakash, O. (2019). *Fail-Safe Design Analysis of an Aircraft Fuselage with Crack Stopper Strap*. DOI: `10.35940/ijrte.d9149.118419` [cite: 2095(2890,2891)]
- Didier, J. (2014). *Buckling of multilayered foam aluminum cylindrical shell structure submitted to combined internal pressure/shear/bending loads*. URL: `https://openalex.org/W4392205746` [cite: 2026(2877,2878)]
- Shahani, A. R., & Kiarasi, F. (2023). *Numerical and Experimental Investigation on Post-buckling Behavior of Stiffened Cylindrical Shells with Cutout subject to Uniform Axial Compression*. URL: `https://openalex.org/W3155550310` [cite: 2027(2879,2880)]
- Karuskevich, M., Ignatovich, S. R., Maslak, T., & Karuskevych, O. (2024). *Effect of rolling texture on bearing capacity of aircraft repair patches and replaced panels*. DOI: `10.3846/aviation.2024.22724` [cite: 2094(2884,2885)]
- Völkerink, O., & Hühne, C. (2022). *Virtual testing for design and certification of (fusion) bonded longitudinal joints in a fibre composite fuselage: A proposal using FEM-based progressive damage analysis*. DOI: `10.1016/j.jcomc.2022.100236` [cite: 13(2887,2888)]
- Skorupa, M., Machniewicz, T., Korbel, A., & Skorupa, A. (2010). *Rivet Flexibility and Load Transmission for a Riveted Lap Joint*. DOI: `10.2478/v10180-010-0012-0` [cite: 2038(2907,2908)]
- Skorupa, M., Machniewicz, T., Skorupa, A., & Korbel, A. (2015). *Investigation of Load Transmission Throughout a Riveted Lap Joint*. Procedia Engineering. DOI: `10.1016/j.proeng.2015.08.080` [cite: 2039(2900,2903)]
- Skorupa, M., & Korbel, A. (2019). *Modelling the secondary bending in riveted joints with eccentricities*. DOI: `10.24425/ame.2008.131633` [cite: 2037(2899,2901)]
- Huan, H., & Liu, M. (2017). *Effects of squeeze force on static behavior of riveted lap joints*. DOI: `10.1177/1687814016686891` [cite: 2040(2897,2904)]
- Zhao, H., Xi, J., Zheng, K., Shi, Z., Lin, J., Nikbin, K., Duan, S., & Wang, B. (2020). *A review on solid riveting techniques in aircraft assembling*. DOI: `10.1051/mfreview/2020036` [cite: 2147(2902,2906)]
- Lei, C., Huang, Q., & Bi, Y. (2021). *Tensile Load Distribution Improvement of Three-Row Riveted Lap Joint Based on Different Squeezing Displacement Combinations*. DOI: `10.3390/coatings11070856` [cite: 2041(2896,2898)]
- Ke, Z., Zhang, Y., Liu, Y., Zhong, Z., Zhu, C., & Bi, Y. (2021). *Numerical Study on the Impact of Gap between Sheets on the Quality of Riveted Single-Strap Butt Joints*. DOI: `10.3390/coatings11111375` [cite: 2148(2909,2910)]
- Teixeira Neto, A., Bussamra, F. L. S., & Silva, H. A. C. (2014). *A new metamodel for reinforced panels under compressive loads and its application to the fuselage conception*. URL: `https://openalex.org/W7049209770` [cite: 2093(2886,2889)]
- Molent, L., & Wanhill, R. J. H. (2021). *Management of Airframe In-Service Pitting Corrosion by Decoupling Fatigue and Environment*. DOI: `10.3390/cmd2030026` [cite: 2092(2893,2894)]
- Zhang, Y., et al. (2025). *ABench-Physics: Benchmarking Physical Reasoning in LLMs via High-Difficulty and Dynamic Physics Problems*. DOI: `10.48550/arxiv.2507.04766` [cite: 2088(2705,2707)]
- Imani, S., et al. (2025). *SymPyBench: A Dynamic Benchmark for Scientific Reasoning with Executable Python Code*. DOI: `10.48550/arxiv.2512.05954` [cite: 2089(2703)]
- Zheng, J., Qiao, C., & Huang, H. (2026). *TPS-CalcBench: A Benchmark and Diagnostic Evaluation Framework for LLM Analytical Calculation Competence in Hypersonic Thermal Protection System Engineering*. URL: `https://openalex.org/W7155245546` [cite: 2046(2709)]
- Rupprecht, S., et al. (2025). *Text2Model: Generating dynamic chemical reactor models using large language models (LLMs)*. DOI: `10.48550/arxiv.2503.17004` [cite: 2043(2775)]
- Bandlamudi, J., et al. (2025). *A Framework for Testing and Adapting REST APIs as LLM Tools*. DOI: `10.48550/arxiv.2504.15546` [cite: 179(2747)]
- Maekawa, S., et al. (2025). *Towards Reliable Benchmarking: A Contamination Free, Controllable Evaluation Framework for Multi-step LLM Function Calling*. DOI: `10.48550/arxiv.2509.26553` [cite: 2109(2753,2754)]
- Khanal, A., Tao, Y., & Zhou, J. (2026). *Beyond pass@1: A Reliability Science Framework for Long-Horizon LLM Agents*. URL: `https://openalex.org/W7148177311` [cite: 1792(2752)]
- Ouyang, J., et al. (2025). *HoH: A Dynamic Benchmark for Evaluating the Impact of Outdated Information on Retrieval-Augmented Generation*. URL: `https://openalex.org/W6979268877` [cite: 2103(2733)]
- Ravishankara, M. (2026). *CircuChain: Disentangling Competence and Compliance in LLM Circuit Analysis*. DOI: `10.1109/southeastcon63549.2026.11476399` [cite: 2067(2773)]
- Singh, A. K., et al. (2026). *The Structured Output Benchmark: A Multi-Source Benchmark for Evaluating Structured Output Quality in Large Language Models*. URL: `https://openalex.org/W7159547534` [cite: 2139(2840)]

---

> **Mandatory Disclaimer:** This tool assists a human reviewer. It does not determine compliance.

## References
<!-- citation_style: ieee; numbering: sequential -->

[1] Y. Zhang et al., [**ABench-Physics: Benchmarking Physical Reasoning in LLMs via High-Difficulty and Dynamic Physics Problems**](https://doi.org/10.48550/arxiv.2507.04766), 2025. 10.48550/arxiv.2507.04766

[2] S. Imani, S. Moon, A. Ahmadyan, L. Zhang, K. Ahmed, and B. Damavandi, [**SymPyBench: A Dynamic Benchmark for Scientific Reasoning with Executable Python Code**](https://doi.org/10.48550/arxiv.2512.05954), 2025. 10.48550/arxiv.2512.05954

[3] S. Rupprecht, Y. Hounat, M. Kumar, G. Lastrucci, and A. M. Schweidtmann, [**Text2Model: Generating dynamic chemical reactor models using large language models (LLMs)**](https://doi.org/10.48550/arxiv.2503.17004), 2025. 10.48550/arxiv.2503.17004

[4] S. Maekawa, J. Hassell, P. Pezeshkpour, T. M. Mitchell, and E. Hruschka, [**Towards Reliable Benchmarking: A Contamination Free, Controllable Evaluation Framework for Multi-step LLM Function Calling**](https://doi.org/10.48550/arxiv.2509.26553), 2025. 10.48550/arxiv.2509.26553

[5] A. Khanal, Y. Tao, and J. Zhou, [**Beyond pass@1: A Reliability Science Framework for Long-Horizon LLM Agents**](https://openalex.org/W7148177311), 2026.

[6] J. Bandlamudi et al., [**A Framework for Testing and Adapting REST APIs as LLM Tools**](https://arxiv.org/abs/2504.15546), *arxiv.org*, 2025. 10.48550/arxiv.2504.15546

[7] M. Ravishankara, [**CircuChain: Disentangling Competence and Compliance in LLM Circuit Analysis**](https://doi.org/10.1109/southeastcon63549.2026.11476399), 2026. 10.1109/southeastcon63549.2026.11476399

[8] A. K. Singh, H. V. Khurdula, Y. D. Khemlani, and V. Agarwal, [**The Structured Output Benchmark: A Multi-Source Benchmark for Evaluating Structured Output Quality in Large Language Models**](https://openalex.org/W7159547534), 2026.

[9] J. Ouyang et al., [**HoH: A Dynamic Benchmark for Evaluating the Impact of Outdated Information on Retrieval-Augmented Generation**](https://openalex.org/W6979268877), 2025.

[10] J. Zheng, C. Qiao, and H. Huang, [**TPS-CalcBench: A Benchmark and Diagnostic Evaluation Framework for LLM Analytical Calculation Competence in Hypersonic Thermal Protection System Engineering**](https://openalex.org/W7155245546), 2026.

[11] J. Schijve, [**Multiple-site damage in aircraft fuselage structures**](https://doi.org/10.1111/j.1460-2695.1995.tb00879.x), 1993. 10.1111/j.1460-2695.1995.tb00879.x

[12] L. Zhong, S. Ge, G. Lu, C. Li, and D. Huiliang, [**Residual Strength of Stiffened LY12CZ Aluminum Alloy Panels with Widespread Fatigue Damage**](https://doi.org/10.1016/s1000-9361%2808%2960007-2), 2008. 10.1016/s1000-9361(08)60007-2

[13] S. A. Willard and R. S. Piascik, [**The Growth of Multi-Site Fatigue Damage in Fuselage Lap Joints**](https://openalex.org/W7019595474), *NASA Technical Reports Server (NASA)*, 1999.

[14] K. Veeranjaneyulu, D. M. S. Gupta, and D. O. Prakash, [**Fail-Safe Design Analysis of an Aircraft Fuselage with Crack Stopper Strap**](https://doi.org/10.35940/ijrte.d9149.118419), 2019. 10.35940/ijrte.d9149.118419

[15] J. Didier, [**Buckling of multilayered foam aluminum cylindrical shell structure submitted to combined internal pressure/shear/bending loads**](https://openalex.org/W4392205746), 2014.

[16] M. Karuskevich, С. Р. Игнатович, T. Maslak, and O. Karuskevych, [**Effect of rolling texture on bearing capacity of aircraft repair patches and replaced panels**](https://doi.org/10.3846/aviation.2024.22724), 2024. 10.3846/aviation.2024.22724

[17] O. Völkerink and C. Hühne, [**Virtual testing for design and certification of (fusion) bonded longitudinal joints in a fibre composite fuselage: A proposal using FEM-based progressive damage analysis**](https://doi.org/10.1016/j.jcomc.2022.100236), 2022. 10.1016/j.jcomc.2022.100236

[18] A. R. Shahani and F. Kiarasi, [**Numerical and Experimental Investigation on Post-buckling Behavior of Stiffened Cylindrical Shells with Cutout subject to Uniform Axial Compression**](https://openalex.org/W3155550310), 2023.

[19] M. Skorupa, T. Machniewicz, A. Skorupa, and A. Korbel, [**Investigation of Load Transmission Throughout a Riveted Lap Joint**](https://doi.org/10.1016/j.proeng.2015.08.080), *Procedia Engineering*, 2015. 10.1016/j.proeng.2015.08.080

[20] C. Lei, Q. Huang, and Y. Bi, [**Tensile Load Distribution Improvement of Three-Row Riveted Lap Joint Based on Different Squeezing Displacement Combinations**](https://doi.org/10.3390/coatings11070856), 2021. 10.3390/coatings11070856

[21] M. Skorupa, T. Machniewicz, A. Korbel, and A. Skorupa, [**Rivet Flexibility and Load Transmission for a Riveted Lap Joint**](https://doi.org/10.2478/v10180-010-0012-0), 2010. 10.2478/v10180-010-0012-0

[22] M. Skorupa and A. Korbel, [**Modelling the secondary bending in riveted joints with eccentricities**](https://doi.org/10.24425/ame.2008.131633), 2019. 10.24425/ame.2008.131633

[23] H. Zhao et al., [**A review on solid riveting techniques in aircraft assembling**](https://doi.org/10.1051/mfreview/2020036), 2020. 10.1051/mfreview/2020036

[24] Z. Ke, Y. Zhang, Y. Liu, Z. Zhong, C. Zhu, and Y. Bi, [**Numerical Study on the Impact of Gap between Sheets on the Quality of Riveted Single-Strap Butt Joints**](https://doi.org/10.3390/coatings11111375), 2021. 10.3390/coatings11111375

[25] H. Huan and M. Liu, [**Effects of squeeze force on static behavior of riveted lap joints**](https://doi.org/10.1177/1687814016686891), 2017. 10.1177/1687814016686891

[26] A. Teixeira Neto, F. L. D. S. Bussamra, and H. A. D. C. E. Silva, [**A new metamodel for reinforced panels under compressive loads and its application to the fuselage conception**](https://openalex.org/W7049209770), 2014.

[27] L. Molent and R. J. H. Wanhill, [**Management of Airframe In-Service Pitting Corrosion by Decoupling Fatigue and Environment**](https://doi.org/10.3390/cmd2030026), 2021. 10.3390/cmd2030026
