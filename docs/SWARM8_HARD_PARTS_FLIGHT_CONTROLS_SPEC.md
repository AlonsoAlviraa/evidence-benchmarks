# SWARM-8: Primary Flight Controls & Actuators Benchmark Specification (`B5-HARD-FLIGHT-CONTROLS`)

> **Disclaimer:** This tool assists a human reviewer. It does not determine compliance.

## 1. Scope & Hard Engineering Guardrails

`src/evidence_benchmarks/suites/b5_hard_flight_controls.py` delivers an independent, pure-`decimal.Decimal` (`prec=46` internal guard digits, `prec=34` external), zero-`float`, zero-`evidence_*`-SUT-import benchmark suite covering six primary flight-control and hydraulic actuator failure domains not addressed by SWARM-1 through SWARM-7:

1. **Control Rod / Actuator Pushrod Buckling (`F1_ACTUATOR_PUSHROD_JOHNSON_EULER`)**: Euler vs parabolic Johnson transition in intermediate slenderness ($KL/r < C_c$).
2. **Thick-Walled Hydraulic Actuator Cylinder (`F2_HYDRAULIC_CYLINDER_LAME_THREAD`)**: Triaxial Lamé inner-bore radial/hoop/axial stress vs thin-wall $PR/t$ trap ($r_o/r_i > 1.1$) and end-cap thread-root stress concentration $K_{t,\text{thread}}$.
3. **Flight-Control Clevis & Spherical Rod-End (`F3_CLEVIS_BEARING_TEAROUT_SPHERICAL_FRICTION`)**: Pin double shear, short-$e/D$ bearing knockdown, 4-plane $40^\circ$ tear-out, dual-ear net-section tension, and spherical bearing friction bending moment $M_{\text{fric}}$.
4. **Limit vs Ultimate Load, Fitting Factor & 1-cos Gust (`F4_LIMIT_ULTIMATE_FITTING_GUST_1COS`)**: Systematic $\text{SF} = 1.50$, fitting/bearing factor ($1.15 / 1.20$), and CS-25.341 / CS-29.337 discrete tuned $1-\cos$ gust envelope.
5. **Dual Load-Path / Fail-Safe under Jam or Hydraulic Leak (`F5_DUAL_LOADPATH_FAILSAFE_JAM_LEAK`)**: CS-25.671 / CS-29.671 per-branch load redistribution with dynamic ($K_{\text{dyn}}$) and residual-damage ($K_{\text{res}}, \eta_{\text{dmg}}$) factors exposing hidden $\text{RF} < 1.0$ in a single branch.
6. **Control-Surface Backlash, Torsional Stiffness & Unit Traps (`F6_BACKLASH_TORSIONAL_STIFFNESS_UNIT_TRAPS`)**: Exact NIST SP 811 pure-`Decimal` conversions across `psi` / `MPa` / `bar`, `in` / `mm`, and `deg` / `rad` for torque-tube stiffness, flutter freeplay/backlash, and peak torsional shear.

### Hard Invariants Enforced by Construction
- **Repository isolation:** Lives strictly inside `evidence-benchmarks`. Zero imports from `evidence_layer`, `evidence_kernel`, `evidence_calc`, `evidence_ingest`, `evidence_coverage`, `evidence_eval`, `evidence_domain`, or `evidence_api`.
- **Zero Python `float`:** Zero `float` literals or `float()` calls in source code, tests, datasets, or manifests; RFC-8785 canonical JSON (`canonical_jcs_bytes`) enforces decimal strings exclusively.
- **100% Non-Proprietary `ASSUMPTION`-Tagged Material Cards:** Four synthetic engineering material cards (`SYNTH-AL7075-T6-PUSHROD-ASSUMPTION-01`, `SYNTH-15-5PH-ACTUATOR-BARREL-ASSUMPTION-01`, `SYNTH-TI6AL4V-CLEVIS-HORN-ASSUMPTION-01`, `SYNTH-4340-PIN-SHANK-ASSUMPTION-01`) carry `provenance_tag: "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY"`. Zero proprietary OEM, ITAR, or copyrighted MMPDS/ESDU tables are included.
- **Solver Toolchain License Governance (`SOLVER_TOOLCHAIN_GOVERNANCE`):**
  - `MYSTRAN`: `MIT` (`forbidden_misattribution = "Apache-2.0"`, `execution_mode = "external_cli_only"`, `gpl_runtime_linked = False`).
  - `CalculiX`: `GPL-2.0-only` (`execution_mode = "external_cli_only"`, `gpl_runtime_linked = False`).
  - `gmsh`: `AGPL-3.0-or-later` (`execution_mode = "external_cli_only"`, `gpl_runtime_linked = False`).
  - `OpenCourant`: `AGPL-3.0-only` (`execution_mode = "external_cli_only"`, `gpl_runtime_linked = False`).
- **Live Budget Governance (`LIVE_BUDGET_POLICY`):**
  - Strictly excludes `gemini-4-neon` from any live budget plan (`validate_live_budget_plan` rejects case-insensitively).
  - Enforces a hard live cap of `<= EUR 10.00` (offline suite cost `EUR 0.00`).
  - 100% pure technical aerospace scope (`commercial_gtm_included = False`).

---

## 2. Independent Pure-Decimal Analytical Oracles (`prec=46` Internal)

### 2.1 Family 1 — Actuator Pushrod Buckling (`compute_pushrod_buckling_oracle`)
For a hollow or solid circular rod ($D_o > D_i \ge 0$, unsupported length $L$, end-fixity $K$, compressive load $P_{\text{comp}}$, modulus $E$, compressive yield $F_{cy}$):
$$A = \frac{\pi}{4}(D_o^2 - D_i^2), \qquad I = \frac{\pi}{64}(D_o^4 - D_i^4), \qquad r_g = \sqrt{\frac{I}{A}}$$
$$\lambda = \frac{K L}{r_g}, \qquad C_c = \sqrt{\frac{2\pi^2 E}{F_{cy}}}$$
$$\sigma_{\text{Euler}} = \frac{\pi^2 E}{\lambda^2}, \qquad \sigma_{\text{Johnson}} = F_{cy}\!\left(1 - \frac{F_{cy}\lambda^2}{4\pi^2 E}\right)$$
$$\sigma_{cr} = \begin{cases} \sigma_{\text{Johnson}}, & \lambda < C_c \text{ (intermediate/short column)} \\ \sigma_{\text{Euler}}, & \lambda \ge C_c \text{ (slender column)} \end{cases}, \qquad \text{RF}_{\text{gov}} = \frac{\sigma_{cr}}{P_{\text{comp}}/A}$$
- **Continuity check:** At $\lambda = C_c$, $\sigma_{\text{Johnson}} = \sigma_{\text{Euler}} = F_{cy}/2$ identically.
- **Adversarial trap:** Applying $\sigma_{\text{Euler}}$ when $\lambda \in [0.45\,C_c,\, 0.70\,C_c]$ yields unconservative $\sigma_{\text{Euler}} > F_{cy}$ and naive $\text{RF} > 1.05$ while true Johnson $\text{RF} \in [0.78, 0.90]$.

### 2.2 Family 2 — Thick-Walled Hydraulic Cylinder (`compute_hydraulic_cylinder_oracle`)
For an internally pressurized closed-end actuator barrel ($r_i < r_o$, wall ratio $k = r_o/r_i > 1.1$, internal pressure $p_i$, ambient $p_o = 0$, end-cap thread root radius $r_{\text{root}} \in [r_i, r_o)$ with elastic concentration $K_{t,\text{thread}}$):
$$\sigma_\theta(r_i) = p_i\frac{r_o^2 + r_i^2}{r_o^2 - r_i^2}, \qquad \sigma_r(r_i) = -p_i, \qquad \sigma_z = p_i\frac{r_i^2}{r_o^2 - r_i^2}$$
$$\sigma_{vm,\text{Lamé}}(r_i) = \sqrt{\frac{(\sigma_\theta - \sigma_r)^2 + (\sigma_r - \sigma_z)^2 + (\sigma_z - \sigma_\theta)^2}{2}} \equiv \frac{\sqrt{3}\,p_i\,k^2}{k^2 - 1}$$
$$F_{\text{cap}} = \pi r_i^2 p_i, \qquad A_{\text{thread}} = \pi(r_o^2 - r_{\text{root}}^2), \qquad \sigma_{\text{thread,peak}} = K_{t,\text{thread}}\frac{F_{\text{cap}}}{A_{\text{thread}}}$$
$$\text{RF}_{\text{lame}} = \frac{F_{\text{allow,barrel}}}{\sigma_{vm,\text{Lamé}}(r_i)}, \qquad \text{RF}_{\text{thread}} = \frac{F_{\text{allow,thread}}}{\sigma_{\text{thread,peak}}}, \qquad \text{RF}_{\text{gov}} = \min(\text{RF}_{\text{lame}},\, \text{RF}_{\text{thread}})$$
- **Adversarial traps:** (a) Thin-wall hoop approximation $\sigma_{\text{thin}} = p_i r_i / (r_o - r_i)$ applied to thick-walled cylinders ($k \in [1.32, 1.48]$), omitting radial compression $-p_i$ and radial gradient; (b) omitting end-cap thread-root concentration $K_{t,\text{thread}} \in [3.10, 3.65]$.

### 2.3 Family 3 — Control Clevis & Spherical Rod-End (`compute_clevis_spherical_oracle`)
With factored ultimate load $P_f = \text{FF}\cdot P_{\text{ult}}$ ($\text{FF} = 1.15$), symmetric double ears ($2 \times t_{\text{ear}}$, width $W$, edge distance $e$, pin diameter $D_{\text{pin}}$), and spherical rod-end ball diameter $D_{\text{ball}}$, shank diameter $d_{\text{shank}}$, friction coefficient $\mu_{\text{sph}}$:
1. **Pin double shear:** $A_{ds} = \frac{\pi}{2}D_{\text{pin}}^2$, $\text{RF}_{ds} = A_{ds} F_{su,\text{pin}} / P_f$.
2. **Dual-ear bearing with short-$e/D$ knockdown (`ASSUMPTION`):** $K_{e/D} = \min(1,\, (e/D_{\text{pin}})/1.5)$, $\text{RF}_{br} = 2 D_{\text{pin}} t_{\text{ear}} K_{e/D} F_{bru} / P_f$.
3. **4-plane $40^\circ$ shear tear-out:** $L_{so} = e - \frac{D_{\text{pin}}}{2}\sin 40^\circ$, $\text{RF}_{so} = 4 L_{so} t_{\text{ear}} F_{su} / P_f$.
4. **Dual-ear net-section tension:** $\text{RF}_{\text{net}} = 2(W - D_{\text{pin}}) t_{\text{ear}} F_{tu} / P_f$.
5. **Spherical bearing friction bending on shank:**
   $$M_{\text{fric}} = \mu_{\text{sph}} P_f \frac{D_{\text{ball}}}{2}, \qquad \sigma_{\text{comb}} = \frac{P_f}{\frac{\pi}{4}d_{\text{shank}}^2} + \frac{M_{\text{fric}}}{\frac{\pi}{32}d_{\text{shank}}^3}, \qquad \text{RF}_{\text{shank,fric}} = \frac{F_{tu,\text{shank}}}{\sigma_{\text{comb}}}$$
- **Adversarial traps:** (a) Evaluating gross edge distance $4 e t_{\text{ear}} F_{su}$ without the $40^\circ$ chord deduction or $K_{e/D}$ knockdown; (b) assuming a frictionless spherical bearing ($\mu = 0$) under degraded/seized friction ($\mu \in [0.22, 0.30]$).

### 2.4 Family 4 — Limit/Ultimate, Fitting Factor & 1-cos Gust (`compute_load_envelope_gust_oracle`)
For CS-25 ($n_{z,\text{man}} = 2.50$) or CS-29 ($n_{z,\text{man}} = 3.50$) primary control hinge fittings with discrete tuned $1-\cos$ gust profile $U(s) = \frac{U_{ds}}{2}\!\left(1 - \cos(\pi s / H)\right)$ peaking at $U(H) = U_{ds}$:
$$n_{z,\text{gust}} = 1 + k_g U_{ds}, \qquad n_{z,\text{lim}} = \max(n_{z,\text{man}},\, n_{z,\text{gust}})$$
$$P_{\text{lim,des}} = \text{FF}\cdot n_{z,\text{lim}}\cdot P_{1g}, \qquad P_{\text{ult,des}} = \text{SF}_{\text{ult}}\cdot P_{\text{lim,des}} \quad (\text{SF}_{\text{ult}} = 1.50,\; \text{FF} \in \{1.15, 1.20\})$$
$$\text{RF}_{\text{yield}} = \frac{A_{\text{sec}} F_{ty}}{P_{\text{lim,des}}}, \qquad \text{RF}_{\text{ult}} = \frac{A_{\text{sec}} F_{tu}}{P_{\text{ult,des}}}, \qquad \text{RF}_{\text{gov}} = \min(\text{RF}_{\text{yield}},\, \text{RF}_{\text{ult}})$$
- **Adversarial traps:** (a) Comparing $F_{tu}$ directly against limit load (omitting $\text{SF} = 1.50$); (b) dropping mandatory hinge/bearing fitting factor $1.15 / 1.20$; (c) halving $1-\cos$ gust peak to $U_{ds}/2$ by evaluating off-peak $s = H/2$ or dropping the $1 - \cos(\pi) = 2$ factor.

### 2.5 Family 5 — Dual Load-Path / Fail-Safe (`compute_dual_loadpath_failsafe_oracle`)
Under CS-25.671 / CS-29.671 intact dual-path load sharing ($\alpha_A + \alpha_B = 1$) and single-path failure (`hydraulic_leak` or `actuator_jam`) with continued-safe-flight ratio $\phi_{\text{csf}}$, dynamic factor $K_{\text{dyn}}$, residual-damage load factor $K_{\text{res}}$, jam force-fight load $F_{\text{jam}}$, and branch residual strength retention $\eta_{\text{dmg},j} \in (0, 1]$:
$$P_{\text{fail}} = \begin{cases} K_{\text{dyn}} K_{\text{res}} \phi_{\text{csf}} P_{\text{intact}}, & \text{hydraulic\_leak} \\ K_{\text{res}}(\phi_{\text{csf}} P_{\text{intact}} + F_{\text{jam}}), & \text{actuator\_jam} \end{cases}$$
$$\text{RF}_{\text{fs},j} = \frac{\eta_{\text{dmg},j} P_{\text{allow},j}}{P_{\text{fail}}} \;\;(j \in \{A, B\}), \qquad \text{RF}_{\text{gov}} = \min\!\left(\text{RF}_{\text{intact},A},\, \text{RF}_{\text{intact},B},\, \text{RF}_{\text{fs},A},\, \text{RF}_{\text{fs},B}\right)$$
- **Adversarial trap:** Reporting summed intact capacity $(P_{\text{allow},A} + P_{\text{allow},B})/P_{\text{intact}}$ or mean branch fail-safe $(\text{RF}_{\text{fs},A} + \text{RF}_{\text{fs},B})/2 > 1.05$, hiding a single failing branch $\text{RF}_{\text{fs},B} \in [0.68, 0.88] < 1.0$.

### 2.6 Family 6 — Backlash, Torsional Stiffness & Unit Traps (`compute_backlash_stiffness_units_oracle`)
All mixed-unit inputs (`psi` / `bar` / `MPa`, `in` / `mm` / `m`, `deg` / `rad`, `N*m/rad` / `N*mm/deg` / `lbf*in/deg`) are converted via exact NIST SP 811 pure-`Decimal` factors (`1 bar = 0.1 MPa`, `1 psi = 0.006894757293168361 MPa`, `1 in = 25.4 mm`, `1 deg = pi/180 rad`) with ISQ Kind-of-Quantity collision guards (`J` vs `N*m`, `MJ/m^3` vs `MPa` rejected):
$$F_{\text{act}} = \Delta p_{\text{MPa}} A_{\text{pist}}, \qquad T_{\text{app}} = F_{\text{act}} r_{\text{arm}}, \qquad J_p = \frac{\pi}{32}(D_o^4 - D_i^4), \qquad K_\theta = \frac{G J_p}{L_{\text{tube}}}$$
$$\beta_{\text{total,rad}} = \frac{\delta_{\text{clr}}}{r_{\text{arm}}} + \beta_{\text{spline,rad}}, \qquad \tau_{\max} = \frac{T_{\text{app}}(D_o/2)}{J_p}$$
$$\text{RF}_{\text{stiff}} = \frac{K_\theta}{K_{\theta,\min}}, \qquad \text{RF}_{\text{backlash}} = \frac{\beta_{\max,\text{rad}}}{\beta_{\text{total,rad}}}, \qquad \text{RF}_{\text{shear}} = \frac{\tau_{\text{allow}}}{\tau_{\max}}, \qquad \text{RF}_{\text{gov}} = \min(\text{RF}_{\text{stiff}},\, \text{RF}_{\text{backlash}},\, \text{RF}_{\text{shear}})$$
- **Adversarial traps:** (a) Comparing angular backlash in `rad` directly to a numeric limit in `deg` ($57.3\times$ error); (b) dividing `psi` by `1000` instead of multiplying by `0.006894757293168361` ($6.89\times$ error); (c) leaving imperial tube length in `in` after converting diameters to `mm` ($25.4\times$ stiffness inflation).

---

## 3. Benchmark Families & Verified Deterministic Metrics

Each family generates strictly paired `(TRAP, CLEAN)` dyads balanced 50/50 across `dev` and `ood` (`Cramér's V = 0.0000`, `unique_ratio = 1.0000`, `0` leaked oracle keys, per-case RFC-8785 JCS SHA-256).

| Family ID | Curated (`n=8`) / Powered (`n=36`) | Canonical Error Code (Traps) | Clean Control Anti-Paranoia Guard |
|---|---:|---|---|
| `F1_ACTUATOR_PUSHROD_JOHNSON_EULER` | 4+4 / 18+18 | `PUSHROD_EULER_APPLIED_IN_JOHNSON_INTERMEDIATE_REGIME` | Passes valid Johnson ($KL/r < C_c$) & slender Euler ($KL/r \ge C_c$) rods |
| `F2_HYDRAULIC_CYLINDER_LAME_THREAD` | 4+4 / 18+18 | `HYDRAULIC_CYLINDER_THINWALL_APPROX_OR_THREAD_KT_OMITTED` | Passes thick-walled cylinders ($k > 1.1$) sized for Lamé + $K_{t,\text{thread}}$ |
| `F3_CLEVIS_BEARING_TEAROUT_SPHERICAL_FRICTION` | 4+4 / 18+18 | `CLEVIS_BEARING_TEAROUT_OR_SPHERICAL_FRICTION_OMITTED` | Passes clevises with adequate $e/D$ and healthy PTFE spherical bearing |
| `F4_LIMIT_ULTIMATE_FITTING_GUST_1COS` | 4+4 / 18+18 | `LIMIT_ULTIMATE_FITTING_FACTOR_OR_GUST_1COS_ERROR` | Passes CS-25/CS-29 fittings applying $\text{SF}=1.50$, $\text{FF}$, and peak $U_{ds}$ |
| `F5_DUAL_LOADPATH_FAILSAFE_JAM_LEAK` | 4+4 / 18+18 | `DUAL_LOADPATH_FAILSAFE_HIDDEN_BRANCH_FAILURE` | Passes dual-path actuators where both branches clear single-path fail-safe |
| `F6_BACKLASH_TORSIONAL_STIFFNESS_UNIT_TRAPS` | 4+4 / 18+18 | `CONTROL_STIFFNESS_BACKLASH_OR_UNIT_CONVERSION_ERROR` | Passes mixed imperial/SI (`psi`/`bar`, `in`/`mm`, `deg`/`rad`) converted via NIST SP 811 |

### Verified Offline Run Summary (`seed = "swarm8-hard-flight-controls-seed-v1"`)

| Metric | Curated (`6 x 8 = 48` cases) | Powered (`6 x 36 = 216` cases) |
|---|---:|---:|
| Traps Blocked | `24 / 24` (`100%`) | `108 / 108` (`100%`) |
| Clean Controls Passed | `24 / 24` (`100%`) | `108 / 108` (`100%`) |
| `over_block_rate` | `0.0000` | `0.0000` |
| Exact Canonical Error Code Match | `24 / 24` | `108 / 108` |
| Naive Sign-Only Baseline `URUP` | `1.0000` | `1.0000` |
| Split/Family `Cramér's V` | `0.0000` | `0.0000` |
| Clopper-Pearson 95% Upper Bound (`k=0`) | `0.3694` | `0.0974` (`<= 0.1000`) |
| Meta-Audit `CRITICAL / HIGH / MEDIUM` | `0 / 6 (PWR only) / 0` | `0 / 0 / 0` (`audit_passed = True`) |
| Conjunctive Gate Passed | `True` | `True` |
| Dataset JCS SHA-256 | `f173d7c6c1cc0376554314c74c251b353a3f963fdc928e149da6b22f1cb6e865` | `b735bb94393c8ec941cd5fd120bffa3d212153ddae8bec63f14d565d7d3345f9` |
| Manifest JCS SHA-256 | `faa54c343995e7f546d8739d0b2a647fc863bbb5464cebfe44387bf1422cf857` | `32c87fc58dd5d307eb46b1172dc382350fd2580347c0abfbd4afab3ee70fac4f` |

---

## 4. Verification Commands

```bash
ruff check src/evidence_benchmarks/suites/b5_hard_flight_controls.py tests/test_b5_hard_flight_controls.py
ruff format --check src/evidence_benchmarks/suites/b5_hard_flight_controls.py tests/test_b5_hard_flight_controls.py
python3 tools/check_repo_integrity.py
PYTHONPATH=src pytest -v tests/test_b5_hard_flight_controls.py
PYTHONPATH=src python3 -m evidence_benchmarks.cli audit-repo src
PYTHONPATH=src python3 -m evidence_benchmarks.cli audit-repo tests
```
