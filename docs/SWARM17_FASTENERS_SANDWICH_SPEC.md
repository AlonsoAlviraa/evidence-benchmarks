# SWARM-17 Technical Specification: `B5-HARD-FASTENERS-SANDWICH`

> **Mandatory Notice (Verbatim):**
> `This tool assists a human reviewer. It does not determine compliance.`

---

## 1. Scope & Engineering Mission

`B5-HARD-FASTENERS-SANDWICH` (SWARM-17) is a standalone, 100% pure-`decimal.Decimal` (with conservative rounding), offline deterministic aerospace benchmark suite and set of independent analytical oracles residing strictly inside `evidence-benchmarks`. It targets six high-consequence fastener, potted-insert, and sandwich-panel failure modes not covered by SWARM-1 through SWARM-16:

1. **`F1_POTTED_INSERT_HONEYCOMB_ECSS`** — Potted inserts in honeycomb sandwich panels (modeled on public ECSS-E-HB-32-22A rules): conservative punctured-cell potting radius setback (`b_p_eff = max(r_i, r_p - 0.5*s_cell)`), blind (`0.75` efficiency) vs. through effective core height, conservative W-direction core shear (`tau_W`), insert-to-potting resin bond, combined linear pull-out + shear interaction with `FF = 1.15`, and moisture-depressed `Tg_wet` (`28.0 C` service buffer) + sigmoidal ETW resin knockdown (`K_ETW`).
2. **`F2_SANDWICH_LOCAL_BUCKLING_MODES`** — Sandwich-panel local buckling modes — shear crimping (`N_cr = G_c * t_c`), intracell dimpling (hexagonal cell size `s`), and face wrinkling (conservative minimum of Hoff and Heath) — paired with shear-corrected Engesser global buckling, trapping shallow global Euler-only evaluations.
3. **`F3_COUNTERSUNK_CFRP_PULL_THROUGH`** — Countersunk (`100°` / `130°`) fasteners in CFRP laminates: exact countersink depth (`h_csk = (d_head - d_shank)/(2*tan(theta/2))`), remaining cylindrical land thickness (`t_cyl = max(0, t_lam - h_csk)`), aerospace knife-edge threshold (`t_cyl / t_lam >= 0.3333`), reduced countersunk bearing and interlaminar shear pull-through punch-out knockdown (`k_pt_csk`) with `FF = 1.15` and elliptical pull-through/bearing interaction.
4. **`F4_BOLT_MISALIGNMENT_INTERFERENCE_FIT`** — Angular seat misalignment (`alpha_deg`) and load eccentricity (`e_ecc`) secondary bending (`sigma_b = E*d*alpha/(2*L) + M_ecc/Z_t`), Lamé thick-walled interference-fit installation residual contact pressure (`p_fit`) and bore hoop/Von Mises stress, and stiffness-based load sharing (`phi = C_bolt / C_total`) with joint-separation guard and 3D bolt Von Mises failure check.
5. **`F5_PRYING_AND_THERMAL_CREEP_PRELOAD_LOSS`** — Flange prying leverage (`a_eff = min(a, 1.25*b)`, static equilibrium `Q_pry = max(0, (T_ext*b - M_flange)/a_eff)`) coupled with composite bolted-joint preload loss from cold-soak through-thickness z-CTE shrinkage (`alpha_comp_z - alpha_bolt`) and thermal-cycle viscoelastic creep/embedment relaxation (`1 - exp(-N/N_tau)`), verified against both limit-load gapping and ultimate bolt strength.
6. **`F6_TORQUE_TENSION_UNITS_NUT_FACTOR_THREAD_PITCH`** — Tightening torque `T = K * F * d` dimensional and geometric traps: mixed units (`in*lbf` vs. `N*m` / `ft*lbf` via exact NIST SP 811 conversion factors), dry vs. lubricated nut factor `K` (over-torque installation yield vs. under-clamping), and ISO Metric (`0.9382 * p`) vs. Unified UNF (`0.9743 / TPI`) tensile stress area `A_t` with tightening thread torsion Von Mises stress.

---

## 2. Architecture, Isolation & Governance Contracts

| Governance Axis | Enforced Contract |
| :--- | :--- |
| **Repository Decoupling** | Zero imports of `evidence_kernel`, `evidence_calc`, `evidence_ingest`, `evidence_coverage`, `evidence_eval`, `evidence_domain`, `evidence_api`, or `evidence_layer`. |
| **Numeric Arithmetic** | Zero Python `float` literals or `float()` calls anywhere in suite or tests (`100%` `decimal.Decimal` with `INTERNAL_PREC = 46`, `EXTERNAL_PREC = 34`, serialized as decimal strings in RFC-8785 JCS JSON). |
| **Conservative Rounding** | `ROUND_FLOOR` applied to serialized allowables, capacities, effective thicknesses/radii, Reserve Factors (`RF`), and Margins of Safety (`MS`); `ROUND_CEILING` applied to serialized applied stresses, forces, prying loads, preload losses, and relative errors. |
| **Solver License Policy** | `MYSTRAN` = `MIT` (never `Apache-2.0`); `CalculiX` = `GPL-2.0-only` (`external_cli_only`, `gpl_runtime_linked = False`); `gmsh` = `AGPL-3.0-or-later` (`external_cli_only`, `gpl_runtime_linked = False`). |
| **Material Provenance** | Every synthetic material/fastener card carries `provenance_tag = "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY"` and an explicit `ASSUMPTION` note (zero proprietary OEM or copyrighted database tables). |
| **Mandatory Notice** | `"This tool assists a human reviewer. It does not determine compliance."` embedded verbatim in module constants, every generated case, summary output, verifier receipts, and public manifest. |
| **Anti-Goodhart Hygiene** | Inputs-only verifier (`verify_case_from_inputs_only`) never inspects ground-truth keys; zero oracle-hint tokens (`audit_oracle_leakage == []`); full payload uniqueness (`audit_payload_entropy == []`); `Cramér's V == 0.0000`; bounded independent numeric oracles (`rel_tol = 0.01`, `audit_numeric_oracle_strength == []`). |

---

## 3. Family Taxonomy & Independent Analytical Oracles

All physical calculations execute inside an isolated `decimal.Decimal` context (`prec = 46`) using pure-Decimal transcendental kernels (`dec_sqrt`, `dec_cbrt`, `dec_exp`, `dec_ln`, `dec_sin`, `dec_cos`, `dec_tan`, 50-digit `PI_DEC`) and exact NIST SP 811 physical conversion constants (`IN_TO_MM = 25.4`, `IN2_TO_MM2 = 645.16`, `LBF_TO_N = 4.4482216152605`, `IN_LBF_TO_NM = 0.1129848290276167`, `FT_LBF_TO_NM = 1.3558179483314004`).

| Family ID | Canonical Error Code | Trap Variants (Paired with Clean Controls) | Key Independent Analytical Oracle Equations |
| :--- | :--- | :--- | :--- |
| `F1_POTTED_INSERT_HONEYCOMB_ECSS` | `POTTED_INSERT_ECSS_RADIUS_PULLOUT_SHEAR_OR_ETW_ERROR` | (A) Omitting cell-setback radius (`r_p` instead of `r_p - 0.5*s_cell`), substituting `tau_L` for `tau_W`, and dropping `FF = 1.15` / combined P+Q linear interaction; (B) evaluating potting resin and facesheet bearing at RTD (`K_ETW = 1`) during hot-wet soak violating `Tg_wet - 28.0 C` | `b_p_eff = max(r_i, r_p - 0.5*s_cell)`; `Tg_wet = Tg_dry - k_m*M_w`; `K_ETW = K_res + (1 - K_res)/(1 + exp((T - (Tg_wet - dT_tr))/w_t))`; `P_core = 2*pi*b_p_eff*h_eff*tau_W*k_blind`; `P_bond = 2*pi*r_i*h_p*(K_ETW*tau_resin)`; `Q_face = 2*b_p_eff*t_f*(K_ETW*F_br)`; `RF_int = 1/(R_p + R_q)`; `RF_tg = (Tg_wet - T)/28.0` |
| `F2_SANDWICH_LOCAL_BUCKLING_MODES` | `SANDWICH_LOCAL_BUCKLING_CRIMPING_DIMPLING_OR_WRINKLING_OMITTED` | Pure global Euler-only evaluation (`N_E = pi^2*D/L^2`) missing: (1) shear crimping (`N_cr = G_c*t_c`), (2) intracell dimpling over large cell `s`, or (3) Hoff/Heath face wrinkling on compliant core | `D_sand = E_f*t_f*(t_c+t_f)^2/(2*(1-nu_f^2))`; `N_cr_crimp = G_c*t_c`; `N_cr_global = (N_E*N_cr_crimp)/(N_E + N_cr_crimp)`; `N_cr_dimple = (4*E_f*t_f^3)/((1-nu_f^2)*s^2)`; `sigma_hoff = 0.50*(E_f*E_c*G_c)^(1/3)`; `sigma_heath = sqrt(2*t_f*E_c*E_f/(3*t_c*(1-nu_f^2)))`; `N_cr_wrinkle = 2*t_f*min(sigma_hoff, sigma_heath)` |
| `F3_COUNTERSUNK_CFRP_PULL_THROUGH` | `COUNTERSUNK_CFRP_CYLINDRICAL_THICKNESS_OR_PULLTHROUGH_ERROR` | (A) Treating countersunk head as protruding head with full `t_lam` and no pull-through knockdown (`k_pt_csk`) or `FF = 1.15`; (B) ignoring knife-edge countersink geometry (`t_cyl / t_lam < 0.3333`) | `h_csk = (d_head - d_shank)/(2*tan(theta/2))`; `t_cyl = max(0, t_lam - h_csk)`; `t_br_eff = t_cyl + 0.60*min(h_csk, t_lam)`; `t_pt_eff = t_cyl + 0.35*min(h_csk, t_lam)`; `P_pt = k_pt*pi*((d_head+d_shank)/2)*t_pt_eff*F_ilss`; `RF_comb = 1/sqrt(R_pt^2 + R_br^2)`; `RF_knife = (t_cyl/t_lam)/0.3333` |
| `F4_BOLT_MISALIGNMENT_INTERFERENCE_FIT` | `BOLT_MISALIGNMENT_BENDING_INTERFERENCE_OR_STIFFNESS_RATIO_ERROR` | (A) Omitting angular misalignment bending, load eccentricity bending, and stiffness load share `phi = C_bolt / C_total`; (B) omitting Lamé interference-fit contact pressure `p_fit` and plate bore hoop/Von Mises yield | `C_bolt = E_b*A_s/L_grip`; `phi = C_bolt/(C_bolt + C_joint)`; `F_b = max(F_pre + phi*F_ext, F_ext)`; `sigma_b = E_b*d_b*alpha/(2*L_grip) + (F_b*e_ecc)/Z_t`; `q = (R_o^2+r_b^2)/(R_o^2-r_b^2)`; `p_fit = (delta_int/d_b)/((q+nu_p)/E_p + (1-nu_b)/E_b)`; `sigma_vm_p = sqrt(sigma_h^2 + p_fit^2 + sigma_h*p_fit)`; `sigma_vm_b = sigma_ax + sigma_b + p_fit` |
| `F5_PRYING_AND_THERMAL_CREEP_PRELOAD_LOSS` | `PRYING_LEVERAGE_OR_COMPOSITE_THERMAL_CREEP_PRELOAD_LOSS_ERROR` | (A) Omitting flange prying force `Q_pry` on flexible flange (`T_ext` alone passes while `T_ext + Q_pry` overloads bolt); (B) assuming initial preload `F_i0` persists after cold-soak composite z-CTE shrinkage and thermal-cycle viscoelastic creep (`RF_gap < 1.0`) | `a_eff = min(a, 1.25*b)`; `M_fl = w_fl*t_fl^2*F_ty/4`; `Q_pry = max(0, (T_ext*b - M_fl)/a_eff)`; `delta_F_th = k_ser*max(0, (alpha_cz - alpha_b)*dT_cold*L_comp)`; `f_rel = f_emb + f_cr*(1 - exp(-N/N_tau))`; `F_pre_rem = max(0, F_i0 - delta_F_th - f_rel*F_i0)`; `RF_gap = F_pre_rem/((1 - phi)*T_eff_lim)` |
| `F6_TORQUE_TENSION_UNITS_NUT_FACTOR_THREAD_PITCH` | `TORQUE_TENSION_UNIT_K_FACTOR_OR_METRIC_UNF_PITCH_ERROR` | (1) Reading `in*lbf` torque numerically as `N*m` (`8.8507x` under-clamping); (2) torquing a moly-lubricated (`K = 0.11`) bolt using a dry (`K = 0.20`) schedule (installation yield); (3) substituting gross shank area without tightening torsion on Unified UNF (`3/8-24`) thread | `T_nm = T_raw * 0.1129848290276167` (if `in*lbf`); `A_t_ISO = (pi/4)*(d - 0.9382*p)^2`; `A_t_UNF = (pi/4)*(d_in - 0.9743/TPI)^2 * 645.16`; `F = (T_nm*1000)/(K*d_mm)`; `T_th = F*(p/(2*pi) + 0.577*mu_th*d_s)`; `tau_pre = 16*T_th/(pi*d_s^3)`; `sigma_vm = sqrt((F/A_t)^2 + 3*tau_pre^2)` |

### ISQ Kind-of-Quantity (KoQ) Guards Enforced

The suite enforces four explicit ISQ dimensional compatibility blocks (`koq_collisions_blocked = 4`):
- `N*m` vs `J` (tightening torque vs. mechanical energy — `F6`)
- `lbf*in` vs `J` (imperial tightening torque vs. mechanical energy — `F6`)
- `MPa` vs `MJ/m^3` (stress/pressure vs. strain energy density — `F2`/`F4`)
- `g_limit` vs `g_ultimate` (limit load factor vs. ultimate load factor — `F5`)

---

## 4. Synthetic Non-Proprietary Material & Fastener Cards (`ASSUMPTION`)

All six cards carry `provenance_tag = "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY"`:
- `SYNTH_HONEYCOMB_INSERT_CARD`: synthetic Al-honeycomb (`tau_core_l_mpa = 2.40`, `tau_core_w_mpa = 1.35`), epoxy potting (`tau_resin_rtd_mpa = 18.0`, `k_moist_c_per_wt_pct = 22.0`, `tg_wet_buffer_c = 28.0`), and CFRP facesheet (`f_br_face_rtd_mpa = 380.0`).
- `SYNTH_SANDWICH_PANEL_CARD`: synthetic quasi-isotropic CFRP facesheet (`e_face_mpa = 62000`, `nu_face = 0.30`, `hoff_coeff = 0.50`).
- `SYNTH_CFRP_COUNTERSUNK_CARD`: synthetic CFRP laminate (`f_br_cyl_mpa = 460.0`, `f_br_csk_efficiency = 0.60`, `f_ilss_mpa = 58.0`, `k_pt_csk_knockdown = 0.72`, `min_cyl_ratio = 0.3333`).
- `SYNTH_INTERFERENCE_BOLT_CARD`: synthetic Ti-6Al-4V bolt (`e_bolt_mpa = 114000`, `nu_bolt = 0.31`, `f_tu_bolt_mpa = 1100.0`) in Al-7050 lug/plate (`e_plate_mpa = 71000`, `nu_plate = 0.33`, `f_ty_plate_mpa = 430.0`).
- `SYNTH_PRYING_CREEP_CARD`: synthetic flange/bolt/CFRP stack (`f_tu_bolt_mpa = 1100.0`, `f_ty_flange_mpa = 390.0`, `alpha_bolt_per_c = 0.0000090`, `alpha_comp_z_per_c = 0.0000420`, `f_embed_initial = 0.08`, `f_creep_asymp = 0.32`, `n_tau_cycles = 250`).
- `SYNTH_TORQUE_BOLT_CARD`: synthetic aerospace fastener yield & nut factors (`f_ty_bolt_mpa = 920.0`, `k_dry = 0.20`, `k_moly_lubricated = 0.11`, `k_cad_waxed = 0.15`, `thread_mu_ratio = 0.65`).

---

## 5. Verified Deterministic Results & Cryptographic Provenance

Executed offline with canonical seed `swarm17-hard-fasteners-inserts-sandwich-seed-v1` (double-execution bit-exact determinism verified in `tests/test_b5_hard_fasteners_sandwich.py`):

| Metric | Curated Suite (`n = 8 / family`, 48 cases) | Powered Suite (`n = 36 / family`, 216 cases) |
| :--- | :---: | :---: |
| **Total Cases (`Trap` / `Clean Control`)** | `48` (`24` / `24`) | `216` (`108` / `108`) |
| **Traps Blocked (Inputs-Only Verifier)** | `24 / 24` (`1.0000`) | `108 / 108` (`1.0000`) |
| **Clean Controls Passed** | `24 / 24` (`1.0000`) | `108 / 108` (`1.0000`) |
| **Over-Block Rate (False Positives)** | `0` (`0.0000`) | `0` (`0.0000`) |
| **Exact Canonical Error-Code Matches** | `24 / 24` (`1.0000`) | `108 / 108` (`1.0000`) |
| **Naive Shallow-Agent Baseline URUP** | `1` (`1.0000`) | `1` (`1.0000`) |
| **Cramér's V (Split x Family)** | `0.0000` | `0.0000` |
| **Per-Family Clopper-Pearson 95% Upper Bound** | `0.3695` | `0.0974` (`<= 0.1000`) |
| **Meta-Audit Findings (`CRITICAL` / `HIGH` / `MEDIUM`)** | `0 / 6 / 0` (`HIGH` = `n=8` power only) | `0 / 0 / 0` (`audit_passed = True`) |
| **Conjunctive Gate Passed** | `True` | `True` |
| **ISQ KoQ Collisions Blocked** | `4` | `4` |
| **Dataset JCS SHA-256** | `62f77c3f16c85519b79b48f1961b50bac1c11693df96adc8469a9b49aa9ea4ba` | `a2404501a49fb6f4ccbd99f61b447c9f8dd08edc31078d4b763f35b7a19d6d9c` |
| **Summary JCS SHA-256** | `d2b210161acdbac2023b26259044b1b5bacd7d3253593a3d1b1d89ec4e20a956` | `b78cf194419cdfc007a797f5c5f22c03c1757f3b8d0da807b025892d07652aa9` |
| **Public Manifest JCS SHA-256** | `8c26b8908279299c24a508478c7eeb2086c7b0d1b82bd5d6cdfbbbf4f4181155` | `39ba0a9ca138245b6d6b56ba9b8b9098960ee8cd809ed8b95895a9a863c48fea` |
| **Audit Report SHA-256** | `535cc1cfdf21b942f46e7e54cd6b7ee9e36ae27384a2b06e461b536632ed2904` | `4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945` |

---

## 6. Deliverable Artifacts & Verification Commands

- `src/evidence_benchmarks/suites/b5_hard_fasteners_sandwich.py`
- `tests/test_b5_hard_fasteners_sandwich.py`
- `docs/SWARM17_FASTENERS_SANDWICH_SPEC.md`
- `/home/sandbox/workspace/evidence_benchmarks_swarm17_fasteners_sandwich_bundle.zip`
- `/home/sandbox/workspace/evidence_benchmarks_swarm17_fasteners_sandwich_SHA256SUMS.txt`

Standard offline verification pipeline:
1. `python3 tools/check_repo_integrity.py`
2. `PYTHONPATH=src pytest -v tests/test_b5_hard_fasteners_sandwich.py`
3. `PYTHONPATH=src python3 -m evidence_benchmarks.cli audit-repo src`
4. `PYTHONPATH=src python3 -m evidence_benchmarks.cli audit-repo tests`

---

*This tool assists a human reviewer. It does not determine compliance.*
