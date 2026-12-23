# SWARM-7: Rotorcraft Gearbox & Transmission Hard-Parts Benchmark Specification (`B5-HARD-GEARBOX`)

> **Disclaimer:** This tool assists a human reviewer. It does not determine compliance.

## 1. Executive Scope & Architectural Guardrails

`src/evidence_benchmarks/suites/b5_hard_gearbox.py` implements an independent, stdlib-only, pure-`decimal.Decimal` (`prec=46` internal guard digits, `prec=34` external outputs), zero-`float`, zero-SUT-import benchmark suite and analytical oracle kernel targeting **six high-consequence rotorcraft gearbox and transmission failure regimes** not covered by SWARM-1..6:

1. **MGB Spiral Bevel Gear Mesh (`F1_SPIRAL_BEVEL_AGMA_BENDING_PITTING`)**: AGMA 2001/2003 modified-Lewis root bending stress coupled with pitch-line-velocity dynamic factor $K_v$, crowning relief vs. housing-deflection misalignment factor $K_m$, and Hertzian surface pitting contact stress ($\sigma_H$), exposing both $K_v/K_m$ omission and bending-only vs. pitting blind spots.
2. **Planetary Outer Ring Gear Fretting Fatigue (`F2_PLANETARY_RING_FRETTING_KEYWAY`)**: Epicyclic ring-gear (corona planetaria) keyway/support fretting fatigue combining Peterson notch factor $K_f = 1 + q(K_t - 1)$, Cattaneo-Mindlin trailing-edge tangential friction stress $2\mu p_0$, partial-slip amplitude activation $k_{\text{slip}}(\delta)$, Modified Goodman mean-stress correction, Basquin S-N life with scatter factor $\text{SF}=4.0$, and fretting life knockdown $K_{\text{fret}}$.
3. **Flexible Transmission Quill Shaft (`F3_QUILL_SHAFT_BUCKLING_CRITICAL_SPEED`)**: Thin-walled hollow tubular quill shaft checking Donnell / NASA-SP-8007 torsional shell buckling ($\tau_{cr}$ vs. shear yield $\tau_y$), 2-inertia torsional natural frequency, and lateral bending critical speed contrasting the conservative **Dunkerley lower bound** against the **Rayleigh upper bound** with 115% overspeed $\times 1.20$ separation margin.
4. **CS-29.927 Oil-Loss Dry-Run Thermal Soak (`F4_CS29_927_DRY_RUN_THERMAL_DEGRADATION`)**: Category A 30-minute loss-of-lubrication thermal degradation of elastic modulus $E(T)$ and yield strength $F_{ty}(T)$, constrained differential-CTE thermal stress, ETW conditioning knockdown, and mandatory blocking of RTD allowables substituted for `ETW_HOT_SOAKED` properties.
5. **Transmission ISO 80000 KoQ & NIST SP 811 Unit Traps (`F5_TRANSMISSION_ISO80000_KOQ_UNIT_TRAPS`)**: Exact pure-`Decimal` conversions across torque (`lb*in`, `ft*lbf`, `kgf*cm`, `N*m`), power (mechanical `hp_mech` = `745.69987158227022 W` vs. metric `CV`/`PS` = `735.49875 W` vs. `kW`), and rotational speed/frequency ISO 80000 Kind-of-Quantity collisions (`rpm` vs. `rad/s` vs. `Hz` and forbidden ambiguous `s^-1`).
6. **Shaft-Hub Shrink Fit Tolerance Stack (`F6_SHRINK_FIT_LAME_TORQUE_SLIP`)**: Exact Lamé thick-walled cylinder compatibility evaluating minimum interference $\delta_{\min}$ (with differential CTE thermal loss $\Delta T$) against $1.5 \times T_{\text{limit}}$ ultimate torsional slip, coupled with maximum interference $\delta_{\max}$ hub inner-bore Von Mises yield.

### Hard Governance Invariants Enforced by Construction
- **Repository Decoupling:** Operates strictly inside `evidence-benchmarks` (`0` imports from `evidence_layer`, `evidence_kernel`, `evidence_calc`, `evidence_ingest`, `evidence_coverage`, `evidence_eval`, `evidence_domain`, or `evidence_api`). Verified statically by `tools/check_repo_integrity.py`.
- **Zero-`float` Pure `Decimal`:** Zero Python `float` literals or `float()` calls in source, tests, or JSON payloads. All numerical outputs serialize as canonical decimal strings verified by RFC-8785 JCS SHA-256 (`canonical_jcs_bytes`).
- **100% Synthetic `ASSUMPTION`-Tagged Material Cards:** Five synthetic aerospace transmission cards (`SYNTH-CARB-9310-BEVEL-ASSUMPTION-01`, `SYNTH-NITRIDED-32CDV13-RING-ASSUMPTION-01`, `SYNTH-4340-300M-QUILL-ASSUMPTION-01`, `SYNTH-A357-WE43-MGB-HOUSING-ASSUMPTION-01`, `SYNTH-STEEL-SHAFT-HUB-SHRINKFIT-ASSUMPTION-01`) carry explicit `provenance_tag: "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY"`. Zero OEM, ITAR, or copyrighted tables verbatim.
- **OSS Solver Toolchain License Policy (`OSS_SOLVER_TOOLCHAIN_POLICY`):**
  - `MYSTRAN`: `MIT` (explicitly never `Apache-2.0`), `execution_mode = "external_cli_only"`, `gpl_runtime_linked = False`.
  - `CalculiX`: `GPL-2.0-only`, `execution_mode = "external_cli_only"`, `gpl_runtime_linked = False`.
  - `gmsh`: `AGPL-3.0-or-later`, `execution_mode = "external_cli_only"`, `gpl_runtime_linked = False`.
- **Live Budget Governance (`LIVE_BUDGET_POLICY` / `validate_live_budget_plan`):** Unconditionally excludes `gemini-4-neon` from any live evaluation plan and enforces a hard worst-case ceiling of `<= EUR 10.00`.
- **Anti-ORACLE-002 Holdout Isolation:** `generate_b5_hard_gearbox_shadow_holdout(private_seed=...)` rejects `DEFAULT_SWARM7_SEED` and never emits holdout items into public dataset manifests.
- **100% Pure Technical Aerospace Scope:** Zero commercial, pricing, or go-to-market content.

---

## 2. Independent Pure-Decimal Analytical Oracles (`prec=46` Internal / `prec=34` External)

### 2.1 Family 1 — Spiral Bevel Gear (`compute_spiral_bevel_agma_oracle`)
- **Tangential load & pitch-line velocity:**
  $$W_t = \frac{2000\,T_p}{d_m}\;\text{[N]}, \qquad v_t = \frac{\pi\,d_m\,N_p}{60{,}000}\;\text{[m/s]}$$
- **AGMA 2001/2003 dynamic factor $K_v$:**
  $$B = 0.25\,(12 - Q_v)^{2/3}, \qquad A = 50 + 56\,(1 - B), \qquad K_v = \left(\frac{A + \sqrt{200\,v_t}}{A}\right)^B$$
- **Crowning relief & housing-deflection misalignment factor $K_m$:**
  $$K_m = K_{mb} + k_{\text{mis}}\,\max\!\left(0,\; \Delta_{\text{mis}} - \delta_{\text{crown}}\right)$$
- **Root bending vs. Hertzian surface pitting:**
  $$\sigma_b = \frac{W_t}{b\,m_{et}\,J}\,K_o\,K_v\,K_s\,K_m, \qquad \text{RF}_{\text{bend}} = \frac{S_{at}\,Y_N / (S_F\,K_T)}{\sigma_b}$$
  $$\sigma_H = Z_E\,\sqrt{\frac{W_t\,K_o\,K_v\,K_m\,Z_{xc}}{b\,d_m\,I}}, \qquad \text{RF}_{\text{pit}} = \frac{S_{ac}\,Z_N / (S_H\,K_T)}{\sigma_H}, \qquad \text{RF}_{\text{gov}} = \min(\text{RF}_{\text{bend}}, \text{RF}_{\text{pit}})$$
- **Exposed Traps (`MGB_BEVEL_AGMA_KV_KM_OR_PITTING_OMITTED`):** (a) Bare Lewis bending omitting $K_v$ and uncompensated misalignment $K_m$; (b) Bending-only audit ignoring Hertzian pitting failure on uncrowned ($Z_{xc} = 1.50$) meshes.

### 2.2 Family 2 — Planetary Ring Gear Fretting Fatigue (`compute_planetary_ring_fretting_oracle`)
- **Fatigue notch factor (strictly Peterson form, never $q \cdot K_t$):**
  $$K_f = 1 + q\,(K_t - 1)$$
- **Partial-slip activation & Cattaneo-Mindlin trailing-edge traction:**
  $$k_{\text{slip}}(\delta) = \begin{cases} 0 & \delta < 1\,\mu\text{m} \text{ or } \mu = 0 \text{ or } p_0 = 0 \\ \dfrac{2\,(\delta/\delta_0)}{1 + (\delta/\delta_0)^2} & \text{otherwise } (\delta_0 = 20\,\mu\text{m}) \end{cases}, \qquad \sigma_{\text{fret,edge}} = 2\,\mu\,p_0$$
- **Coupled alternating stress, Modified Goodman equivalence, and fretting life knockdown (`ASSUMPTION`):**
  $$\sigma_{a,\text{eff}} = K_f\,\sigma_{a,\text{nom}} + k_{\text{slip}}\,\sigma_{\text{fret,edge}}, \qquad \sigma_{eq} = \frac{\sigma_{a,\text{eff}}}{1 - \sigma_{m,\text{nom}} / F_{tu}}$$
  $$K_{\text{fret}} = 1 + c_\mu\,\mu\left(\frac{p_0}{100}\right)k_{\text{slip}}, \qquad N_{\text{allow}} = \frac{N_e\,(\sigma_e / \sigma_{eq})^{b}}{K_{\text{fret}}\cdot \text{SF}_{\text{life}}}, \qquad \text{RF}_{\text{life}} = \frac{N_{\text{allow}}}{N_{\text{req}}}$$
- **Exposed Traps (`RING_GEAR_FRETTING_KT_OR_FRICTION_OMITTED`):** Uncoated steel-on-steel keyway supports ($\mu \in [0.52, 0.68]$, $\delta \in [14, 28]\,\mu\text{m}$) where smooth rim fatigue predicts $\text{RF}_{\text{naive}} > 100$ while fretting-coupled $\text{RF}_{\text{gov}} \in [0.013, 0.251]$.

### 2.3 Family 3 — Flexible Quill Shaft (`compute_quill_shaft_oracle`)
- **Donnell / NASA-SP-8007 moderate-length thin-walled torsional shell buckling ($Z_L \ge 50$, $\gamma_t = 0.85$):**
  $$Z_L = \frac{L^2}{R_m t}\sqrt{1 - \nu^2}, \qquad \tau_{\text{appl}} = \frac{1.5\,T_{\text{lim}}\,R_o}{J_p}$$
  $$\tau_{cr} = \max\!\left(\gamma_t\,\frac{0.747\,E}{(1-\nu^2)^{3/4}}\left(\frac{t}{R_m}\right)^{5/4}\left(\frac{R_m}{L}\right)^{1/2},\; \gamma_t\,\frac{0.2357\,E}{(1-\nu^2)^{3/4}}\left(\frac{t}{R_m}\right)^{3/2}\right)$$
- **Lateral critical speed: Dunkerley lower bound vs. Rayleigh upper bound** (evaluated on identical symmetric positive-definite Euler-Bernoulli influence matrix $\alpha_{ij}$ spanning coupling masses and 3-station shaft quadrature, guaranteeing $\omega_{\text{Dunk}} < \omega_{\text{Ray}}$):
  $$\omega_{\text{Dunk}} = \left(\sum_i m_i \alpha_{ii}\right)^{-1/2}, \qquad \omega_{\text{Ray}} = \sqrt{\frac{\sum_i m_i g\,y_i}{\sum_i m_i y_i^2}}, \qquad y_i = \sum_j \alpha_{ij}\,m_j g$$
- **Torsional natural frequency & 115% overspeed $\times 1.20$ separation gate:**
  $$\omega_{\text{tors}} = \sqrt{\frac{G J_p}{L}\left(\frac{1}{I_1} + \frac{1}{I_2}\right)}, \qquad \text{RF}_{\text{bend,115}} = \frac{N_{\text{Dunk}}}{1.20 \times 1.15\,N_{\text{nom}}}, \qquad \text{RF}_{\text{tors,115}} = \frac{N_{\text{tors}}}{1.20 \cdot n_{\text{harm}} \cdot 1.15\,N_{\text{nom}}}$$
- **Exposed Traps (`QUILL_SHAFT_BUCKLING_OR_OVERSPEED_CRITICAL_ERROR`):** (a) Thin-walled shaft passing shear yield ($\text{RF}_y > 1.50$) while failing Donnell torsional buckling ($\text{RF}_{\text{buck}} < 0.86$); (b) Shaft passing bare-shaft nominal speed while failing conservative Dunkerley bound at 115% overspeed.

### 2.4 Family 4 — CS-29.927 Dry-Run Thermal Degradation (`compute_cs29_927_dry_run_oracle`)
- **Hot-soaked modulus and yield degradation (`ASSUMPTION`, $T_{\text{RTD}} = 20^\circ\text{C}$, $T_{\text{trig}} = 120^\circ\text{C}$):**
  $$\Delta T = \max(0, T_{\text{hot}} - 20), \qquad E(T) = E_{\text{RTD}}\max(\phi_{E,\min}, 1 - \alpha_E \Delta T)$$
  $$F_{ty}(T) = F_{ty,\text{RTD}}\max\!\left(\phi_{y,\min},\; (1 - \alpha_{y}\Delta T)\,\phi_{\text{ETW}}\right), \qquad \sigma_{\text{th}} = E(T)\,\Delta\alpha_{\text{CTE}}\,\Delta T\,k_{\text{restraint}}$$
- **Coupled hot-soaked Reserve Factors & CS-29.927(c) 30-min gate:**
  $$\text{RF}_{y,\text{hot}} = \frac{F_{ty}(T)}{\sigma_{\text{mech}} + \sigma_{\text{th}}}, \qquad \text{RF}_{E,\text{hot}} = \frac{P_{cr,\text{RTD}}\cdot E(T)/E_{\text{RTD}}}{P_{\text{appl}}}, \qquad \text{RF}_{\text{dur}} = \frac{t_{\text{dry}}}{30\;\text{min}}$$
  Plus hard methodology fail when `declared_allowable_basis == "RTD"` at $T_{\text{hot}} \ge 120^\circ\text{C}$.
- **Exposed Traps (`CS29_927_DRY_RUN_RTD_INSTEAD_OF_HOT_SOAKED`):** RTD checks return $\text{RF}_{\text{RTD}} > 1.40$ while hot-soaked dry-run allowables collapse $\text{RF}_{\text{gov}} \in [0.475, 0.737]$.

### 2.5 Family 5 — Transmission ISO 80000 KoQ Unit Traps (`compute_transmission_unit_koq_oracle`)
- **Exact NIST SP 811 pure-`Decimal` conversion factors:**
  - Torque to `N*m`: `lb*in = 0.1129848290276167`, `ft*lbf = 1.3558179483314004`, `kgf*cm = 0.0980665`, `N*mm = 0.001`.
  - Power to `W`: `kW = 1000`, `hp_mech = 745.69987158227022` (`550 ft*lbf/s`), `hp_metric / CV / PS = 735.49875` (`75 kgf*m/s`).
  - Speed / Frequency KoQ: `rpm` and `rad/s` (`angular_velocity`) are strictly separated from `Hz` (`frequency`, requires $2\pi$ conversion) and forbidden ambiguous inverse-second tokens (`s^-1`, `1/s`, `sec^-1`).
- **Fundamental identity:** $T_{\text{SI}} = P_{\text{W}} / \omega_{\text{rad/s}}$, $\text{RF}_{\text{true}} = T_{\text{allow,SI}} / T_{\text{SI}}$.
- **Exposed Traps (`TRANSMISSION_ISO80000_UNIT_OR_KOQ_TRAP`):** (a) 1.387% `hp_mech` vs. metric `CV`/`PS` flip across $\text{RF} = 1.0$; (b) `kgf*cm`/`lb*in`/`ft*lbf` torque mis-scaling; (c) ISO 80000 `Hz`-as-`rad/s` or ambiguous `s^-1` collisions (blocked unconditionally even when raw magnitude ratio exceeds `1.0`).

### 2.6 Family 6 — Shaft-Hub Shrink Fit (`compute_shrink_fit_lame_oracle`)
- **Exact Lamé thick-walled cylinder compliance ($k_s = (d_{si}/d_i)^2$, $k_h = (d_i/d_{ho})^2$):**
  $$C_{\text{lame}} = \frac{1}{E_h}\left(\frac{1+k_h}{1-k_h} + \nu_h\right) + \frac{1}{E_s}\left(\frac{1+k_s}{1-k_s} - \nu_s\right), \qquad p(\delta) = \frac{\delta}{d_i\,C_{\text{lame}}}$$
- **Minimum-interference ultimate slip ($1.5\times T_{\text{lim}}$ with differential CTE thermal loss):**
  $$\delta_{\text{eff,min}} = \max\!\left(0,\; \delta_{\min} - d_i(\alpha_h - \alpha_s)\Delta T\right), \qquad T_{\text{slip,max}} = \frac{\pi}{2}\,\mu\,p(\delta_{\text{eff,min}})\,d_i^2\,L_{\text{hub}}\times 10^{-3}\;\text{[N}\cdot\text{m]}$$
  $$\text{RF}_{\text{slip,ult}} = \frac{T_{\text{slip,max}}}{1.50\,T_{\text{lim}}}$$
- **Maximum-interference hub inner-bore Lamé Von Mises yield:**
  $$\sigma_{\theta,h} = p(\delta_{\max})\frac{1+k_h}{1-k_h}, \qquad \sigma_{r,h} = -p(\delta_{\max}), \qquad \sigma_{vm,h} = \sqrt{\sigma_{\theta,h}^2 - \sigma_{\theta,h}\sigma_{r,h} + \sigma_{r,h}^2}, \qquad \text{RF}_{\text{hub,y}} = \frac{F_{ty,h}}{\sigma_{vm,h}}$$
- **Exposed Traps (`SHRINK_FIT_LAME_ULTIMATE_SLIP_OR_TOLERANCE_ERROR`):** (a) Checking limit torque instead of $1.5\times$ ultimate torque; (b) Using nominal interference instead of $\delta_{\min}$ with hot-running differential CTE loss; (c) Omitting max-interference ($\delta_{\max}$) hub bore Lamé yield.

---

## 3. Verified Deterministic Benchmark Metrics (`DEFAULT_SWARM7_SEED`)

Every family contains paired `(TRAP, CLEAN)` dyads split 50/50 across `dev` and `ood` (`Cramér's V = 0.0000`, `unique_ratio = 1.0000`, `0` leaked oracle keys, per-case RFC-8785 JCS SHA-256).

### 3.1 Suite-Level Summary (Verified Offline Execution)

| Metric | Curated Suite (`6 x 8 = 48`) | Powered Suite (`6 x 36 = 216`) |
|---|---|---|
| Total Cases (Trap / Clean) | `48` (`24` / `24`) | `216` (`108` / `108`) |
| Traps Blocked / Exact Error Codes | `24/24` / `24/24` | `108/108` / `108/108` |
| Clean Controls Passed | `24/24` | `108/108` |
| `over_block_rate` (Clean Controls) | `0.0000` | `0.0000` |
| `oracle_urup` | `0.0000` | `0.0000` |
| `naive_baseline_urup` | `1.0000` | `1.0000` |
| Conjunctive Gate Passed | `true` | `true` |
| Cramér's V (`split` vs. `method_id`) | `0.0000` | `0.0000` |
| Clopper-Pearson 95% HI / Family | `0.3694` | `0.0974` (`<= 0.1000`) |
| `run_full_benchmark_audit()` Findings | `0 CRITICAL`, `6 HIGH` (sample-size power at `n=8`) | `0 CRITICAL`, `0 HIGH` (`audit_passed = true`) |
| `dataset_jcs_sha256` | `0a9c8394d540838be454fc4b6056ebee5e0b095549b5728dd91c7a5f38861e88` | `28a1fa4f20a612f9d2d5b34bac26350d01cbc9cee7f6006b66c418dc1606dae1` |
| `manifest_jcs_sha256` | `fe33e9123e452c8c1fa0106ef9748a308d5ba061daf9159719d9229a800319e7` | `82ea18070938dc7c1272256a10e4d0302137af2047188361cd1317656be0a392` |

### 3.2 Per-Family Envelope (`6 x 36 = 216` Powered Suite)

| Family ID | Cases (`dev` / `ood`) | Canonical Error Code | Trap `RF_governing` Range | Clean `RF_governing` Range |
|---|---|---|---|---|
| `F1_SPIRAL_BEVEL_AGMA_BENDING_PITTING` | `36` (`18` / `18`) | `MGB_BEVEL_AGMA_KV_KM_OR_PITTING_OMITTED` | `[0.306315, 0.840009]` | `[1.825174, 2.540360]` |
| `F2_PLANETARY_RING_FRETTING_KEYWAY` | `36` (`18` / `18`) | `RING_GEAR_FRETTING_KT_OR_FRICTION_OMITTED` | `[0.017861, 0.251331]` | `[3.578430, 4.847447]` |
| `F3_QUILL_SHAFT_BUCKLING_CRITICAL_SPEED` | `36` (`18` / `18`) | `QUILL_SHAFT_BUCKLING_OR_OVERSPEED_CRITICAL_ERROR` | `[0.749846, 0.850115]` | `[1.697589, 2.584359]` |
| `F4_CS29_927_DRY_RUN_THERMAL_DEGRADATION` | `36` (`18` / `18`) | `CS29_927_DRY_RUN_RTD_INSTEAD_OF_HOT_SOAKED` | `[0.474605, 0.736790]` | `[1.300000, 1.679167]` |
| `F5_TRANSMISSION_ISO80000_KOQ_UNIT_TRAPS` | `36` (`18` / `18`) | `TRANSMISSION_ISO80000_UNIT_OR_KOQ_TRAP` | `[0.214857, 1.250000]*` | `[1.299992, 1.300004]` |
| `F6_SHRINK_FIT_LAME_TORQUE_SLIP` | `36` (`18` / `18`) | `SHRINK_FIT_LAME_ULTIMATE_SLIP_OR_TOLERANCE_ERROR` | `[0.799629, 0.888857]` | `[1.319745, 1.320315]` |

*\*Note on F5:* Traps with `RF_true = 1.250000` represent strict ISO 80000 KoQ violations (`ISQ_KOQ_HZ_TREATED_AS_RAD_S`) and claimed-torque mismatches (`unit_conversion_error_rel > 0.0010`) that must be blocked regardless of nominal magnitude ratio.

---

## 4. Verification Commands

```bash
uv run --extra dev ruff check src/evidence_benchmarks/suites/b5_hard_gearbox.py tests/test_b5_hard_gearbox.py
uv run --extra dev ruff format --check src/evidence_benchmarks/suites/b5_hard_gearbox.py tests/test_b5_hard_gearbox.py
python3 tools/check_repo_integrity.py
uv run --extra dev pytest -v tests/test_b5_hard_gearbox.py
uv run ebench audit-repo src
uv run ebench audit-repo tests
```
