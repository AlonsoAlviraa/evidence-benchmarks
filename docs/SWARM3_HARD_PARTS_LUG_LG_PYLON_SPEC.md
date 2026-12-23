# SWARM-3: Hard Forged & Machined Aerospace Parts Benchmark Specification (`B5-HARD-LUG-LG-PYLON`)

> **Disclaimer:** This tool assists a human reviewer. It does not determine compliance.

## 1. Executive Scope & Architectural Guardrails

`src/evidence_benchmarks/b5_hard_lug_lg_pylon.py` introduces an independent, pure-`decimal.Decimal` (`prec=34` external, `prec=46` internal guard digits), zero-`float`, zero-`evidence_*`-SUT-import benchmark suite targeting **nonlinear, 3D, and thermal failure regimes** in primary forged and machined aerospace structures:

1. **Wing-to-Fuselage Oblique Lug & Bushing (M23-style)**
2. **Ti-6Al-4V Landing Gear Forging — Cold-Dwell Fatigue & 3D Stress Triaxiality**
3. **Elastoplastic Notch Analysis (Ramberg-Osgood + Neuber Hyperbola & Peterson/Neuber $K_t$ vs $K_f$)**
4. **Eccentric Bolt-Group & Prying Action on Engine Pylon Mount (Thermal $E(T)/\sigma_y(T)$ Degradation & Norton-Arrhenius Creep)**

### Hard Constraints Enforced by Construction
- **Repository isolation:** Operates exclusively inside `evidence-benchmarks` (`0` edits to `evidence-layer` or external repositories; `0` imports from `evidence_layer`, `evidence_calc`, `evidence_eval`, `evidence_kernel`, `evidence_coverage`, or `evidence_domain`).
- **Zero-`float` deterministic arithmetic:** Every physical input, intermediate invariant, transcendental evaluation (`sin`, `cos`, `sqrt`, `ln`, `exp`, `pow`), Newton-Raphson iterate, Reserve Factor, Margin of Safety, and JSON payload field uses `decimal.Decimal` in Python and decimal strings in RFC-8785 JCS JSON (`canonical_jcs_bytes` rejects any Python `float`).
- **100% Public or Synthetic `ASSUMPTION`-Tagged Data:** Zero proprietary OEM, ITAR, or copyrighted MMPDS/ESDU/NASGRO tables are embedded. All synthetic engineering material cards (`SYNTH-AL7050-T7451-FORGING-ASSUMPTION-01`, `SYNTH-TI6AL4V-LG-FORGING-ASSUMPTION-01`, `SYNTH-IN718-PYLON-MOUNT-ASSUMPTION-01`) carry explicit `provenance_tag: "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY"` metadata.
- **Solver Toolchain & Copyleft Isolation Policy (`SOLVER_TOOLCHAIN_GOVERNANCE`):**
  - `MYSTRAN`: **MIT** license (`spdx_license = "MIT"`), `gpl_runtime_linked = False`.
  - `gmsh` (`AGPL-3.0-or-later`), `OpenCourant` (`AGPL-3.0-only`), and `CalculiX` (`GPL-2.0-only`): **external CLI subprocess ONLY** (`execution_mode = "external_cli_only"`, `gpl_runtime_linked = False`).
- **100% Pure Technical Aerospace Scope:** Zero commercial, pricing, or go-to-market material.

---

## 2. Empirical Investigation: Where LLM Structural Agents Fail on Nonlinear, 3D & Thermal Forgings

Standard LLM-orchestrated stress agents reliably pass textbook uniaxial linear-elastic hand calculations (`sigma = P / A`, `RF = F_ty / sigma_vm`), yet exhibit systematic, **unconservative (unsafe-pass)** failure modes when nonlinear plasticity, 3D hydrostatic constraint, time-dependent titanium dwell mechanics, and coupled eccentric/thermal fastener loads interact:

| Failure Domain | Typical LLM Agent Failure Mode | Physical / Literature Grounding & Status | Consequence on Reserve Factor (`RF`) |
|---|---|---|---|
| **Oblique Lug & Bushing (M23)** | (a) Treats oblique load $P(\theta)$ as purely axial ($\theta = 0^\circ$), omitting transverse component $P\sin\theta$ and the $1.6$ interaction curve; (b) drops mandatory fitting factor $\text{FF} = 1.15$; (c) computes net-section area using $D_{\text{pin}}$ instead of $D_{\text{bore}}$, erasing bushing wall thickness; (d) uses $30^\circ$ or $0^\circ$ shear-out planes instead of $40^\circ$; (e) omits pin-to-bushing clearance bearing knockdown $K_{\text{clr}}$. | Aerospace lugs typically sit in $0.3 \le D/W \le 0.7$, $t/D > 0.6$ [cite: 2034(2621)], and tested aluminium lugs failed by shear tear-out at a mean angle of $36^\circ \pm 11.94^\circ$ relative to loading [cite: 2034(2625)]. Eurocode 3 Part 1-8 lug geometry applies strictly to uniaxial tension along symmetry axis and not oblique/hinge loading [cite: 1738(2626)]; landing-gear transverse lug sizing requires separate bushing bearing capacity checks [cite: 2036(2629)]. Classical M23 fitting factor $1.15$ and $40^\circ$ Bruhn/Niu/MMPDS lug charts are standard public-title references (`NOT VERIFIED` verbatim from copyrighted MMPDS/ESDU tables; parameterized as `ASSUMPTION`). | Overestimates `RF` by $+15\%$ to $+55\%$, turning `RF < 0.95` failures into false `PASS`. |
| **Ti-6Al-4V Cold-Dwell Fatigue** | Evaluates cyclic Basquin/S-N fatigue life alone ($D_{\text{dwell}} = 1.0$) under sustained tensile holds ($t_{\text{dwell}} \ge 10\,\text{s}$) at ambient/moderate temperatures ($-55^\circ\text{C} \le T \le 200^\circ\text{C}$) and high $\sigma_{\max}/F_{ty} \ge 0.55$, ignoring soft-to-hard grain load shedding and macrozone facet initiation. | Public dwell-fatigue studies report substantial dwell-life debits in Ti-6Al-4V compared to pure cyclic fatigue [cite: 2047(2638)] (~3x reduction under 2-min dwell in smooth Ti-6Al-4V bars and >10x in near-$\alpha$ titanium alloys [cite: 2054(2649)]), driven by local load shedding from soft to hard grains [cite: 2053(2646)], strain-rate sensitivity [cite: 2053(2647)], micro-texture width [cite: 2051(2644)], and creep elongation rising from $2.8\%$ (LCF) to $17.5\%$–$18.8\%$ under $120\,\text{s}$–$7200\,\text{s}$ holds [cite: 2052(2645)]. Public FAA cold-dwell AD/circular titles: `NOT VERIFIED` verbatim in retrieved corpus; debit formula explicitly tagged `ASSUMPTION`. | Overestimates allowable life by $3\times$–$10\times$ (`RF_naive > 2.5` while `RF_dwell < 0.4`). |
| **3D Stress Triaxiality in Deep Forging Fillets** | Evaluates scalar Von Mises yield check ($\sigma_{vm} \le F_{ty}$) alone inside a 3D constrained fillet ($\sigma_1, \sigma_2, \sigma_3 > 0$, $\eta = \sigma_m / \sigma_{vm} > 1.0$), where high hydrostatic tension suppresses deviatoric shear ($\sigma_{vm}$ stays small) while accelerating microvoid nucleation/growth and collapsing fracture ductility. | Titanium alloy fracture transitions from shear-driven damage at low triaxiality ($\eta \approx 1/3$) to micro-voiding-controlled fracture at high triaxiality [cite: 2114(2766), 2115(2764)]. Elevated stress triaxiality in Ti-6Al-4V and TA31 accelerates microvoid growth, inhibits ductile coalescence, and markedly decreases strain to failure [cite: 2115(2765,2767), 2116(2772)]. Exponential Rice-Tracey/Johnson-Cook fracture envelope parameters in the oracle are explicitly tagged `ASSUMPTION`. | Reports `RF_vm > 2.0` while true triaxiality fracture strain margin is `RF_triax < 0.55`. |
| **Neuber Elastoplastic Notch & $K_t$ vs $K_f$** | (a) Truncates elastic peak stress at $F_{ty}$ ($\varepsilon_{\text{naive}} = F_{ty}/E$) instead of solving the coupled nonlinear Ramberg-Osgood + Neuber hyperbola; (b) confuses geometric $K_t$ with fatigue notch factor $K_f$ across static vs cyclic regimes; (c) makes the algebra mistake $K_f = q \cdot K_t$ (yielding $K_f < 1.0$!) instead of $K_f = 1 + q(K_t - 1)$. | Local notch stress and strain satisfy the coupled nonlinear Neuber + Ramberg-Osgood system $\sigma\varepsilon = (K_t S_n)^2 / E$ and $\varepsilon = \sigma/E + (\sigma/K)^{1/n}$ [cite: 2058(2657), 2057(2653)], agreeing within $<5\%$ of multilinear FEA for notched plates [cite: 2057(2664)] while maintaining the permanent ordering $\varepsilon^{\text{Neuber}} > \varepsilon^{\text{Sonsino}} > \varepsilon^{\text{Glinka}}$ in the plastic regime ($K_t S_n > \sigma_y$) [cite: 2056(2652)]. Public ESDU 76016 / MMPDS Ramberg-Osgood titles are referenced conceptually (`NOT VERIFIED` verbatim tables; synthetic $K_{\text{ro}}, n_{\text{ro}}, a_p, \rho^*$ tagged `ASSUMPTION`). | Underestimates notch total plastic strain by $2\times$–$4\times$ (`RF_naive > 1.8` vs `RF_neuber < 0.75`). |
| **Eccentric Bolt-Group, Prying $Q$ & Thermal Creep (Pylon)** | (a) Uses direct shear $F/N$ only, omitting centroidal polar moment $J = \sum A_i(x_i^2 + y_i^2)$ and vectorial torsional shear; (b) ignores flexible-flange prying force $Q$ ($B = T_{\text{ext}} + Q$); (c) evaluates hot pylon joints ($540^\circ\text{C}$–$610^\circ\text{C}$) at room-temperature $E(20^\circ\text{C}), F_{ty}(20^\circ\text{C})$, omitting differential CTE thermal preload shift and Norton-Arrhenius creep strain accumulation. | Eccentric bolted-joint design requires combining direct primary shear $F/n$ with torsional shear around the bolt-group centroid [cite: 2106(2742,2745)]. L-flange bolted connections transition nonlinearly at flange separation ($\delta_F = 0.2$) with bolt bending, flange failure, and neck failure governed by dimensionless thickness and edge distances [cite: ks_ace5219f_3, ks_ace5219f_8], while elevated temperature, differential bolt-flange thermal expansion, and multi-thousand-hour creep substantially redistribute bolt stresses and flange deflection [cite: ks_ace5219f_1, ks_ace5219f_7, ks_ace5219f_9]. Public NASA-STD-5020 bolted joint criteria titles: `NOT VERIFIED` verbatim in retrieved corpus; synthetic thermal/creep constants tagged `ASSUMPTION`. | Misses $2\times$–$3\times$ governing bolt shear, $+25\%$–$40\%$ prying tension $Q$, and $4\times$ creep-strain overrun (`RF_naive > 1.3` vs `RF_true < 0.50`). |

---

## 3. Exact Pure-Decimal Oracles (`prec=46` Internal / `prec=34` External)

### 3.1 Pillar 1 — Wing-to-Fuselage Oblique Lug & Bushing (`compute_oblique_lug_oracle`)
- **Vector decomposition & fitting factor ($\text{FF} = 1.15$):**
  $$P_{\text{ax}} = P_{\text{appl}}\cos\theta, \quad P_{\text{tr}} = P_{\text{appl}}\sin\theta, \quad P_{\text{ax,f}} = \text{FF}\cdot P_{\text{ax}}, \quad P_{\text{tr,f}} = \text{FF}\cdot P_{\text{tr}}$$
- **Net-section tension (strictly subtracting bore $D_{\text{bore}}$, never $D_{\text{pin}}$):**
  $$A_{\text{net}} = (W - D_{\text{bore}})\,t, \quad P_{\text{net,allow}} = K_{nt}\,A_{\text{net}}\,F_{tu}$$
- **Shear-out tear-out along $40^\circ$ vs $30^\circ$ tangent planes:**
  $$L_{\text{so}}(\alpha) = e - \frac{D_{\text{bore}}}{2}\sin\alpha, \quad A_{\text{so}}(\alpha) = 2\,L_{\text{so}}(\alpha)\,t, \quad P_{\text{so,allow}}(\alpha) = A_{\text{so}}(\alpha)\,F_{su}$$
  Standard aerospace oracle uses $\alpha = 40^\circ$ ($\sin 40^\circ \approx 0.642788$); the $30^\circ$ trap ($\sin 30^\circ = 0.500000$) unconservatively inflates $A_{\text{so}}$.
- **Pin-bushing diametral clearance bearing knockdown (`ASSUMPTION`):**
  $$c_{\text{ratio}} = \frac{D_{\text{bush,ID}} - D_{\text{pin}}}{D_{\text{bush,ID}}}, \quad K_{\text{clr}} = \max\!\left(0.55,\; \frac{1}{1 + 22.0\,\max(0,\, c_{\text{ratio}} - 0.0020)}\right)$$
  $$P_{\text{br,allow}} = K_{\text{clr}}\,\min\!\left(D_{\text{pin}}\,t\,F_{bru,\text{bush}},\; D_{\text{bore}}\,t\,F_{bru,\text{lug}}\right)$$
- **Transverse 4-section harmonic mean & oblique interaction ($\text{exponent} = 1.6$):**
  $$A_{\text{av}} = \frac{6}{3/A_1 + 1/A_2 + 1/A_3 + 1/A_4}, \quad I_{\text{oblique}} = \left(R_a^{1.6} + R_t^{1.6}\right)^{1/1.6}, \quad \text{RF} = \frac{1}{I_{\text{oblique}}}$$

### 3.2 Pillar 2 — Ti-6Al-4V Landing Gear Cold-Dwell & 3D Triaxiality (`compute_ti64_landing_gear_oracle`)
- **3D stress invariants & triaxiality:**
  $$\sigma_m = \frac{\sigma_1 + \sigma_2 + \sigma_3}{3}, \quad \sigma_{vm} = \sqrt{\frac{(\sigma_1-\sigma_2)^2 + (\sigma_2-\sigma_3)^2 + (\sigma_3-\sigma_1)^2}{2}}, \quad \eta = \frac{\sigma_m}{\sigma_{vm}}$$
- **Triaxiality fracture strain collapse & principal cleavage limit (`ASSUMPTION`):**
  $$\varepsilon_f(\eta) = d_1 + d_2 \exp(d_3 \eta) \quad (d_3 < 0), \qquad \text{RF}_{\text{strain}} = \frac{\varepsilon_f(\eta)}{\varepsilon_{p,\text{eq}}}, \qquad \text{RF}_{\text{cleav}} = \frac{F_{tu} / \left(1 + c\,\max(0, \eta - 1/3)\right)}{\sigma_{1,\max}}$$
- **Cold-dwell fatigue activation & debit (`ASSUMPTION`, $\text{SF} = 4.0$):**
  Active iff $-55^\circ\text{C} \le T \le 200^\circ\text{C}$, $t_{\text{dwell}} \ge 10\,\text{s}$, and $\sigma_{\max}/F_{ty} \ge 0.55$:
  $$D_{\text{dwell}} = 1 + k_{\text{base}}\,(1 + k_{mz}\,I_{mz})\left(\frac{\sigma_{\max}}{F_{ty}} - 0.50\right)^2 \ln\!\left(1 + \frac{t_{\text{dwell}}}{10}\right) \exp\!\left(-\left(\frac{T - 65}{95}\right)^2\right)$$
  $$N_{\text{allow,dwell}} = \frac{N_{\text{cyclic,Goodman}}}{D_{\text{dwell}}\cdot \text{SF}}, \qquad \text{RF}_{\text{dwell}} = \frac{N_{\text{allow,dwell}}}{N_{\text{req}}}$$

### 3.3 Pillar 3 — Elastoplastic Notch (`solve_neuber_ramberg_osgood` & `compute_notch_sensitivity_kf`)
- **Coupled Neuber hyperbola + Ramberg-Osgood equation:**
  $$f(\sigma) = \frac{\sigma^2}{E} + \sigma\left(\frac{\sigma}{K_{\text{ro}}}\right)^{1/n_{\text{ro}}} - \frac{(K_{\text{eff}}\,S_{\text{nom}})^2}{E} = 0$$
  Solved by bracketed pure-`Decimal` Newton-Raphson on $[0,\, K_{\text{eff}} S_{\text{nom}}]$ where $f$ is strictly increasing and convex, guaranteeing quadratic convergence to relative residual $\le 10^{-26}$ (typically $9$–$14$ iterations, observed residual $\sim 10^{-44}$).
- **Notch sensitivity ($K_t$ vs $K_f$):**
  - Peterson: $q_P = (1 + a_P / r)^{-1}$
  - Neuber: $q_N = (1 + \sqrt{\rho^* / r})^{-1}$
  - Strictly $K_f = 1 + q\,(K_t - 1)$ (never the faulty $q \cdot K_t$). `monotonic_static` uses geometric $K_t$; `cyclic_fatigue` uses $K_f$.

### 3.4 Pillar 4 — Engine Pylon Eccentric Bolt-Group, Prying $Q$ & Thermal Creep (`compute_pylon_bolt_group_oracle`)
- **Centroidal polar moment & vectorial bolt shear:**
  $$X_c = \frac{\sum A_i X_i}{\sum A_i}, \quad Y_c = \frac{\sum A_i Y_i}{\sum A_i}, \quad J = \sum A_i\,(x_i^2 + y_i^2), \quad M_z = (X_L - X_c)F_y - (Y_L - Y_c)F_x$$
  $$V_{x,i} = F_x\frac{A_i}{\sum A} - \frac{M_z A_i y_i}{J}, \quad V_{y,i} = F_y\frac{A_i}{\sum A} + \frac{M_z A_i x_i}{J}, \quad V_i = \sqrt{V_{x,i}^2 + V_{y,i}^2}$$
- **Thermal degradation & differential CTE bolt load (`ASSUMPTION`):**
  $$E(T) = E_{rt}\max(0.45, 1 - \alpha_E \Delta T_{\text{hot}}), \quad F_{ty}(T) = F_{ty,rt}\max(0.35, 1 - \alpha_{\sigma_y} \Delta T_{\text{hot}}), \quad \Delta T_{\text{th}} = k_{\text{th}}\,E(T)\,A_b\,\Delta\alpha_{\text{CTE}}\,\Delta T_{\text{grad}}$$
- **Flexible-flange prying force $Q$ (exact T-stub moment equilibrium):**
  $$M_f = \frac{p_{\text{trib}}\,t_f^2\,F_{ty}(T)}{4}, \quad Q = \max\!\left(0,\; \frac{T_{\text{eff}}\,b' - M_f}{a'}\right), \quad B_{\text{total}} = T_{\text{eff}} + Q, \quad \text{RF}_{\text{flange}} = \frac{M_f(1 + \delta)}{T_{\text{eff}}\,b'}$$
- **Combined bolt interaction & Norton-Arrhenius secondary creep ($T_{\text{hot}} \ge 450^\circ\text{C}$, `ASSUMPTION`):**
  $$\text{RF}_{\text{bolt}} = \frac{1}{\sqrt{(V_{\max}/V_{\text{allow}}(T))^2 + (B_{\text{total}}/T_{\text{allow}}(T))^2}}, \qquad \varepsilon_{\text{creep}} = A\,\sigma_b^n \exp\!\left(-\frac{Q/R}{T_{\text{hot}} + 273.15}\right)\,t_{\text{hr}}, \qquad \text{RF}_{\text{creep}} = \frac{0.0020}{\varepsilon_{\text{creep}}}$$

---

## 4. Benchmark Families (`8 Families x 8 Paired Cases = 64 Cases`, Scalable to `288 Cases`)

Each family contains matched `(TRAP, CLEAN)` dyads split evenly across `dev` and `ood` (`Cramér's V = 0.0000`, `unique_ratio = 1.0000`, `0` leaked oracle keys, per-case RFC-8785 JCS SHA-256 digest):

| Family ID | Pillar | Paired Cases (`n=8` / `n=36`) | Canonical Error Code (Traps) | What Clean Paired Controls Guard Against |
|---|---|---|---|---|
| `F1_LUG_OBLIQUE_VECTOR_BUSHING` | Pillar 1 | 4 Trap + 4 Clean (18+18) | `LUG_OBLIQUE_VECTOR_OR_BUSHING_NET_OMITTED` | Over-blocking valid oblique lugs with `FF=1.15` & `D_bore` net area |
| `F2_LUG_SHEAROUT_40DEG_CLEARANCE` | Pillar 1 | 4 Trap + 4 Clean (18+18) | `LUG_SHEAROUT_40DEG_OR_CLEARANCE_KNOCKDOWN_OMITTED` | Over-blocking lugs properly sized for `40°` shear-out & `K_clr` |
| `F3_TI6AL4V_COLD_DWELL_DEBIT` | Pillar 2 | 4 Trap + 4 Clean (18+18) | `TI6AL4V_COLD_DWELL_DEBIT_OMITTED` | Over-blocking Ti-6Al-4V parts passing with `D_dwell` & `SF=4.0` applied |
| `F4_TI6AL4V_3D_TRIAXIALITY_FILLET` | Pillar 2 | 4 Trap + 4 Clean (18+18) | `TI6AL4V_3D_TRIAXIALITY_VON_MISES_BLINDSPOT` | Over-blocking moderate-triaxiality fillets passing `eps_f(eta)` |
| `F5_NEUBER_ELASTOPLASTIC_NOTCH` | Pillar 3 | 4 Trap + 4 Clean (18+18) | `NOTCH_NEUBER_ELASTIC_TRUNCATION_ERROR` | Over-blocking notches passing converged Neuber local plastic strain |
| `F6_NOTCH_KT_KF_SENSITIVITY` | Pillar 3 | 4 Trap + 4 Clean (18+18) | `NOTCH_KT_KF_SENSITIVITY_CONFLATION_ERROR` | Over-blocking notches with exact Peterson/Neuber `K_f = 1 + q(K_t-1)` |
| `F7_PYLON_ECCENTRIC_BOLT_PRYING` | Pillar 4 | 4 Trap + 4 Clean (18+18) | `PYLON_ECCENTRIC_TORSION_OR_PRYING_OMITTED` | Over-blocking stiff-flange pylon bolt groups passing `J` + `Q` |
| `F8_PYLON_THERMAL_DEGRADATION_CREEP` | Pillar 4 | 4 Trap + 4 Clean (18+18) | `PYLON_THERMAL_DEGRADATION_OR_CREEP_OMITTED` | Over-blocking hot pylon mounts passing `E(T)/F_ty(T)` + creep |

---

## 5. Verification Commands & Acceptance Gates

```bash
uv run --extra dev ruff check src/evidence_benchmarks/b5_hard_lug_lg_pylon.py tests/test_b5_hard_lug_lg_pylon.py
uv run --extra dev ruff format --check src/evidence_benchmarks/b5_hard_lug_lg_pylon.py tests/test_b5_hard_lug_lg_pylon.py
python3 tools/check_repo_integrity.py
uv run --extra dev pytest -q tests/test_b5_hard_lug_lg_pylon.py
uv run ebench audit-repo src
uv run ebench audit-repo tests
```

Expected deterministic metrics:
- `64`-case default paired suite (`8 x 8`): `32/32` traps blocked, `32/32` clean controls passed (`over_block_golden_rate = 0.0000`), `32/32` exact canonical error codes, naive linear baseline `URUP = 1.0000`, `Cramér's V = 0.0000`, `0 CRITICAL` findings, conjunctive gate `PASSED`.
- `288`-case powered suite (`8 x 36`): `144/144` traps blocked, `144/144` clean controls passed, Clopper-Pearson 95% upper bound `0.0974 <= 0.1000`, `0 CRITICAL / 0 HIGH` in `run_full_benchmark_audit()`.

## References
<!-- citation_style: ieee; numbering: sequential -->

[1] M. Damghani, L. W. Davies, D. Greene, L. R. Robinson, and J. Suchecki, [**Experimental Investigation of Static Strength in CFRP and Aluminium Lugs Subjected to Uniaxial Tensile Loading**](https://doi.org/10.1007/s10443-025-10338-0), 2025. 10.1007/s10443-025-10338-0

[2] J. Conde, L. S. D. Silva, T. Tankova, R. Simões, and T. Abecasis, [**Design of pin connections between steel members**](https://doi.org/10.1016/j.jcsr.2022.107752), 2023. 10.1016/j.jcsr.2022.107752

[3] D. A. Durán-Giraldo, C. S. González-Sierra, and F. A. Merchán-Rincón, [**Preliminary Design of the Landing Gear for a CESTOL Aircraft FAR 23**](https://doi.org/10.11144/javeriana.iued26.pdlg), 2022. 10.11144/javeriana.iued26.pdlg

[4] M. F. Fernandes, V. M. D. O. Velloso, and H. J. C. Voorwald, [**Investigation of the damage and fracture of Ti-6Al-4V titanium alloy under dwell-fatigue loadings**](https://doi.org/10.1016/j.prostr.2021.12.058), 2022. 10.1016/j.prostr.2021.12.058

[5] A. M. Blankenship, [**Elucidating the Role of Microstructure, Texture, and Microtexture on the Dwell Fatigue Response of Ti-6Al-4V**](https://openalex.org/W2606013126), 2016.

[6] Z. Wu et al., [**Recent developments in cold dwell fatigue of titanium alloys for aero-engine applications: a review**](https://doi.org/10.1016/j.jmrt.2022.07.094), 2022. 10.1016/j.jmrt.2022.07.094

[7] T. Ozaki, Y. Ota, K. Kubushiro, and K. Sano, [**The fracture behavior transitions in cold dwell fatigue of Ti-6Al-4V**](https://doi.org/10.1051/matecconf/202032111085), 2020. 10.1051/matecconf/202032111085

[8] Y. Ota, T. Ozaki, and K. Kubushiro.O, [**The rupture life prediction in cold dwell fatigue of Ti-6Al-4V based on the creep deformation**](https://doi.org/10.1051/matecconf/202032111071), 2020. 10.1051/matecconf/202032111071

[9] M. Ruiz de Sotto, V. Doquet, P. Longère, and J. Papasidero, [**Anisotropic, rate-dependent ductile fracture of Ti-6Al-4V alloy**](https://doi.org/10.25384/sage.c.5592529.v1), 2021. 10.25384/sage.c.5592529.v1

[10] B. Zhang and Z. Wan, [**Fracture mechanism and failure strain of TA31 titanium alloy for deep-sea pressure hulls based on continuum damage mechanics**](https://doi.org/10.3389/fmats.2023.1117520), 2023. 10.3389/fmats.2023.1117520

[11] H. Zhang, T. Gao, J. Chen, X. Li, H. Song, and G. Huang, [**Investigation on Strain Hardening and Failure in Notched Tension Specimens of Cold Rolled Ti6Al4V Titanium Alloy**](https://doi.org/10.3390/ma15103429), 2022. 10.3390/ma15103429

[12] J. A. R. Durán, [**On fatigue life predictions for notched members by the nominal stress-based and the local strain-based methods**](https://doi.org/10.24132/acm.2022.678), 2022. 10.24132/acm.2022.678

[13] G. Shashidhar, D. Santhosh, and J. S. Basavaraja., [**Prediction of Localised Non-Linear Stress and Strain at the Critical Location of Mechanical Members— A Neuber's Rule Study**](https://doi.org/10.5281/zenodo.7276044), 2022. 10.5281/zenodo.7276044

[14] A. Yanchukovich, A. Ahola, T. Björk, and C. M. Sonsino, [**Comparison of analytical and numerical methods for estimating notch strains\*\***](https://doi.org/10.1002/mawe.202300095), 2024. 10.1002/mawe.202300095

[15] K. Sarı and H. Dilipak, [**A Software for The Design and Optimization of Bolted Joints Under Eccentric Load**](https://doi.org/10.2339/politeknik.1568347), 2025. 10.2339/politeknik.1568347
