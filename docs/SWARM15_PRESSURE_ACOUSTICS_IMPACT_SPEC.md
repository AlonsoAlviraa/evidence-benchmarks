# SWARM-15 Technical Specification: `B5-HARD-PRESSURE-ACOUSTICS-IMPACT`

> **Mandatory Notice (Verbatim):**
> `This tool assists a human reviewer. It does not determine compliance.`

---

## 1. Scope & Engineering Mission

`B5-HARD-PRESSURE-ACOUSTICS-IMPACT` (SWARM-15) is a standalone, 100% pure-`decimal.Decimal`, offline deterministic aerospace benchmark suite and set of independent analytical structural oracles residing strictly inside `evidence-benchmarks`. Scope is 100% technical aerospace (zero commercial or GTM content) and targets six high-consequence pressure-shell, fail-safe fracture, sonic fatigue, shock/vibration, high-velocity impact, and pressure-vessel failure families not covered by SWARM-1 through SWARM-12:

1. **`F1_REAR_PRESSURE_BULKHEAD_DOME_VS_CYLINDER`** — Hemispherical/spherical aft pressure bulkhead (`pR / (2t)` equibiaxial membrane) versus adjacent pressurized fuselage cylinder (`pR / t` hoop membrane, `2x` formula-swap trap) coupled with dome-to-cylinder ring-frame radial discontinuity bending stress (`phi_ring_discontinuity`), junction stress concentration factor (`K_t`), and biaxial Von Mises failure check (`CS-25.365` `2.0x` ultimate pressure factor).
2. **`F2_CRACK_ARREST_STRAP_BULGING_CS25571`** — Pressurized fuselage longitudinal skin crack fail-safe residual strength (`CS-25.571`): finite-panel geometry factor `beta_panel`, tear-strap stiffness ratio `mu_strap` and arrest reduction `beta_strap`, curved-shell Folias longitudinal crack bulging factor `M_bulge = sqrt(1 + 1.61 * a^2 / (R * t))`, net-section yield, and mandatory tear-strap bypass overload check `L_strap` (catching flat-plate bulging omission and unverified strap rupture).
3. **`F3_ACOUSTIC_SONIC_FATIGUE_MILES_MINER`** — Acoustic/sonic fatigue of exhaust/APU-adjacent skin panels: Blevins/Leissa fundamental clamped/simply-supported plate frequency `f_n`, acoustic pressure spectral density `S_p = p_ref^2 * 10^(SPL_dB / 10)` (catching `SPL_dB / 20` power-vs-amplitude dB confusion), Miles RMS and `3-sigma` peak bending stress, and Steinberg 3-band Gaussian Miner cumulative damage (`68.31% @ 1-sigma`, `27.10% @ 2-sigma`, `4.33% @ 3-sigma`, catching `1-sigma` Miner truncation that misses the dominant `3-sigma` tail).
4. **`F4_RANDOM_VIBRATION_SRS_Q_RESONANCE`** — Avionics/LRU mounting bracket under combined broadband random vibration (Miles `G_rms = sqrt((pi/2) * f_n * Q * W_0)`, mandatory `3-sigma` vs `1-sigma` peak fallacy) and Shock Response Spectrum (SRS) resonance amplification scaling `SRS_eff = SRS_Q10 * sqrt(Q_actual / 10)` (catching `Q=10`-uncorrected high-`Q` metallic brackets).
5. **`F5_BIRD_HAIL_IMPACT_VELOCITY_UNITS_DLF`** — Bird strike (`CS-25.631` / `CS-25.775`) and hail impact on cockpit windshield or wing leading edge: exact NIST/ICAO velocity unit conversions (`kt = 1852/3600 m/s`, `mph = 0.44704 m/s`, `km/h = 1000/3600 m/s`), normal kinetic energy `0.5 * m * (v * sin(theta))^2` (catching `kt`/`mph` divided by `3.6` as `km/h`, causing `3.43x`/`2.59x` energy underestimation), Wilbeck hydrodynamic squash force, and Dynamic Load Factor (`DLF`) peak reaction (catching quasi-static `DLF = 1.0` omission).
6. **`F6_PRESSURE_VESSEL_HYDRAULIC_ACCUM_PROOF_BURST_ALT`** — Aerospace pressure vessels and thick-wall hydraulic accumulators (`CS-25.1435`): exact 3D Lamé inner-wall Von Mises stress `sqrt(3) * p * r_o^2 / (r_o^2 - r_i^2)`, altitude differential pressure `delta_p_alt = P_meop_sl + (P_atm_sl - P_amb_alt)`, `1.5x` proof yield versus `2.0x` burst ultimate factors (catching `1.5x` burst substitution, thin-wall radial-stress omission, and sea-level gauge omission), plus Leak-Before-Burst (LBB) screening `a_crit >= 2 * t`.

---

## 2. Architecture, Isolation & Governance Contracts

| Governance Axis | Enforced Contract |
| :--- | :--- |
| **Repository Decoupling** | Zero imports of `evidence_kernel`, `evidence_calc`, `evidence_ingest`, `evidence_coverage`, `evidence_eval`, `evidence_domain`, `evidence_api`, or `evidence_layer`. Strictly scoped to public/synthetic data inside `evidence-benchmarks` (zero consultation of private/holdout repos). |
| **Numeric Arithmetic** | Zero Python `float` literals or `float()` calls anywhere in suite or tests (`100%` `decimal.Decimal` with `INTERNAL_PREC = 46`, `EXTERNAL_PREC = 34`, serialized as decimal strings in RFC-8785 JCS JSON). |
| **Conservative Rounding** | `ROUND_CEILING` (`quantize_conservative_up`) for stresses, loads, energy, cumulative damage, errors, URUP, and Clopper-Pearson upper bounds; `ROUND_FLOOR` (`quantize_conservative_down`) for Reserve Factors (`RF`), Margins of Safety (`MS`), allowables, and capacities. |
| **Solver License Policy** | `MYSTRAN` = `MIT` (never `Apache-2.0`); `CalculiX` = `GPL-2.0-only` (`external_cli_only`, `gpl_runtime_linked = False`); `gmsh` = `AGPL-3.0-or-later` (`external_cli_only`, `gpl_runtime_linked = False`). |
| **Material Provenance** | Every synthetic material card carries `provenance_tag = "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY"` and an explicit `ASSUMPTION` note (zero proprietary OEM or copyrighted database tables). |
| **Mandatory Notice** | `"This tool assists a human reviewer. It does not determine compliance."` embedded verbatim in module constants, every generated case, summary output, and public manifest. |
| **Anti-Goodhart Hygiene** | Inputs-only verifier (`verify_case_from_inputs_only`) never inspects ground-truth keys; zero oracle-hint tokens (`audit_oracle_leakage == []`); full payload uniqueness (`audit_payload_entropy == []`); `Cramér's V == 0.0000`; bounded independent numeric oracles (`rel_tol = 0.01`, `audit_numeric_oracle_strength == []`); clean controls achieve `over_block_rate == 0.0000`. |

---

## 3. Family Taxonomy & Independent Analytical Oracles

All physical calculations execute inside an isolated `decimal.Decimal` context (`prec = 46`) using pure-Decimal transcendental kernels (`dec_sqrt`, `dec_exp`, `dec_ln`, `dec_log10`, `dec_pow`, 50-digit `PI_DEC`) and exact NIST SP 811 / ISO / ICAO constants (`G0_STD = 9.80665 m/s^2`, `P_ATM_SL_MPA = 0.101325 MPa`, `P_REF_ACOUSTIC_PA = 0.00002 Pa`, `KT_TO_MS = 1852/3600`, `MPH_TO_MS = 0.44704`, `KMH_TO_MS = 1000/3600`).

| Family ID | Canonical Error Code | Trap Variants (Paired with Clean Controls) | Key Analytical Oracle Equations |
| :--- | :--- | :--- | :--- |
| `F1_REAR_PRESSURE_BULKHEAD_DOME_VS_CYLINDER` | `PRESSURE_BULKHEAD_DOME_CYLINDER_SWAP_OR_EDGE_DISCONTINUITY_OMITTED` | (A) Applying spherical dome formula `pR / (2t)` to cylindrical fuselage skin (`2x` hoop understatement); (B) omitting dome-to-cylinder ring-frame radial discontinuity bending (`phi_ring`) and edge junction SCF `K_t` | `p_ult = k_p * delta_p`; `sigma_dome = p_ult * R_d / (2*t_d)`; `sigma_cyl_hoop = p_ult * R_c / t_c`; `sigma_cyl_vm = (sqrt(3)/2) * sigma_cyl_hoop`; `sigma_bend_edge = phi * 1.815 * sigma_dome * sqrt(1 - nu^2) / (1 - nu^2)` (exact Roark discontinuity coupling); `sigma_edge_vm = K_t * sqrt(sigma_phi^2 - sigma_phi*sigma_theta + sigma_theta^2)`; `RF = min(F_tu/sigma_cyl_vm, F_tu/sigma_edge_vm)` |
| `F2_CRACK_ARREST_STRAP_BULGING_CS25571` | `CRACK_ARREST_BULGING_FACTOR_OR_STRAP_OVERLOAD_OMITTED` | (A) Omitting Folias curved-shell longitudinal bulging factor `M_bulge` (flat-plate assumption); (B) omitting tear-strap bypass overload check `RF_strap` when a stiff strap arrests skin `K_I` but ruptures in tension | `sigma_hoop = (LF * delta_p * R) / t`; `beta_panel = sqrt(1 / (1 - (2*a/W)^2))`; `mu_strap = (E_str * A_str) / (E_sk * b_pitch * t)`; `beta_strap = 1 / (1 + k_arr * mu_strap)`; `M_bulge = sqrt(1 + 1.61 * a^2 / (R * t))`; `K_I = sigma_hoop * sqrt(pi * a_m) * beta_panel * beta_strap * M_bulge`; `RF_fracture = K_c_app / K_I`; `RF_net = F_ty_sk / (sigma_hoop / (1 - 2*a/W))`; `RF_strap = F_tu_str / (sigma_hoop * (1 + alpha_bp * (2*a / b_pitch) * mu_strap / (1 + mu_strap)) * (E_str / E_sk))` |
| `F3_ACOUSTIC_SONIC_FATIGUE_MILES_MINER` | `ACOUSTIC_SONIC_FATIGUE_MILES_3SIGMA_OR_MINER_TAIL_OMITTED` | (A) Computing Miner damage using only `1-sigma` RMS stress (missing `2-sigma` & `3-sigma` Steinberg Gaussian tail); (B) computing pressure PSD using `10^(SPL/20)` instead of `10^(SPL/10)` | `D = E*t^3 / (12*(1 - nu^2))`; `f_n = (lambda_11 / (2*pi)) * sqrt(D / (rho*t)) * (1/a^2 + 1/b^2)`; `S_p = p_ref^2 * 10^(SPL/10)`; `Q = 1 / (2*zeta)`; `sigma_0 = C_b * (a_m / t_m)^2 / 1e6`; `sigma_rms = sqrt((pi/2) * f_n * Q * S_p) * sigma_0`; `sigma_3s = 3 * sigma_rms`; `D_miner = SF * N_tot * (0.6831/N(1s) + 0.2710/N(2s) + 0.0433/N(3s))`; `RF = min(F_ty/sigma_3s, (D_allow/D_miner)^(1/b))` |
| `F4_RANDOM_VIBRATION_SRS_Q_RESONANCE` | `RANDOM_VIB_1SIGMA_PEAK_OR_SRS_Q_AMPLIFICATION_OMITTED` | (A) Evaluating Miles' random vibration stress at `1-sigma` RMS instead of mandatory `3-sigma` peak (`3x` understatement); (B) using reference `Q=10` SRS acceleration without `sqrt(Q_actual / 10)` resonance scaling | `G_rms = sqrt((pi/2) * f_n * Q * W_0)`; `G_peak = 3 * G_rms`; `sigma_rand_ult = 1.50 * (m * g0 * G_peak * arm) / Z`; `SRS_eff = SRS_Q10 * sqrt(Q_actual / 10)`; `sigma_srs_ult = 1.50 * (m * g0 * SRS_eff * arm) / Z`; `RF = min(F_ty/sigma_rand_lim, F_tu/sigma_rand_ult, F_ty/sigma_srs_lim, F_tu/sigma_srs_ult)` |
| `F5_BIRD_HAIL_IMPACT_VELOCITY_UNITS_DLF` | `BIRD_HAIL_IMPACT_VELOCITY_UNIT_OR_DYNAMIC_LOAD_FACTOR_ERROR` | (A) Dividing `kt` or `mph` airspeeds by `3.6` as `km/h` (`3.43x` / `2.59x` kinetic-energy understatement); (B) omitting Dynamic Load Factor (`DLF = 1.0` quasi-static assumption) on Wilbeck hydrodynamic squash load | `v_ms = convert_velocity_to_ms(v_raw, unit)`; `v_n = v_ms * sin(theta)`; `E_norm = 0.5 * m * v_n^2`; `t_squash = L_proj / v_ms`; `F_avg = (m * v_n) / t_squash`; `F_peak_hydro = k_pulse * F_avg`; `F_dyn = DLF * F_peak_hydro`; `RF = min(E_cap / E_norm, F_ult / F_dyn)` |
| `F6_PRESSURE_VESSEL_HYDRAULIC_ACCUM_PROOF_BURST_ALT` | `PRESSURE_VESSEL_PROOF_BURST_FACTOR_OR_ALTITUDE_DP_ERROR` | (A) Substituting `1.5x` proof factor for `2.0x` burst ultimate pressure check; (B) ignoring altitude ambient pressure drop `P_atm_sl - P_amb_alt` AND replacing exact 3D Lamé inner-wall Von Mises with thin-wall closed-end approximation | `delta_p_alt = MEOP_sl + (P_atm_sl - P_amb_alt)`; `sigma_vm_lame(p) = sqrt(3) * p * r_o^2 / (r_o^2 - r_i^2)`; `RF_proof = F_ty / sigma_vm_lame(1.5 * delta_p_alt)`; `RF_burst = F_tu / sigma_vm_lame(2.0 * delta_p_alt)`; `a_crit = (1/pi) * (K_Ic / (1.12 * sigma_hoop_meop))^2`; `RF_lbb = a_crit_mm / (2 * t)`; `RF = min(RF_proof, RF_burst, RF_lbb)` |

### ISQ Kind-of-Quantity (KoQ) Guards Enforced

The suite enforces four explicit ISQ dimensional compatibility blocks (`koq_collisions_blocked = 4`):
- `Hz` vs `rad/s` (natural frequency vs angular velocity — `F3`/`F4`)
- `N*m` vs `J` (bending moment/torque vs impact kinetic energy — `F4`/`F5`)
- `MPa` vs `MJ/m^3` (stress/pressure vs volumetric strain energy density — `F1`/`F6`)
- `g_limit` vs `g_ultimate` (limit load factor vs ultimate load factor — `F4`)

---

## 4. Synthetic Non-Proprietary Material Cards (`ASSUMPTION`)

All six cards carry `provenance_tag = "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY"` and explicit `ASSUMPTION` notes:

- **`SYNTH_PRESSURE_BULKHEAD_CARD`** (`SYNTH-BULKHEAD-AL2024-T3-YFRAME-ASSUMPTION-01`): `E = 72400 MPa`, `nu = 0.33`, `F_tu = 440 MPa`, `F_ty = 310 MPa`.
- **`SYNTH_FUSELAGE_TEAR_STRAP_CARD`** (`SYNTH-FUSELAGE-AL2024-TI64-STRAP-ASSUMPTION-01`): `E_skin = 72400 MPa`, `E_strap = 110000 MPa`, `F_ty_skin = 310 MPa`, `F_tu_strap = 900 MPa`, `K_c_app = 118.0 MPa*sqrt(m)`, `k_arrest = 0.85`, `alpha_bypass = 1.25`.
- **`SYNTH_ACOUSTIC_PANEL_CARD`** (`SYNTH-APU-TI64-EXHAUST-PANEL-ASSUMPTION-01`): `E = 110000 MPa`, `nu = 0.31`, `rho = 4430 kg/m^3`, `F_ty = 760 MPa`, `S_ref = 165 MPa`, `N_ref = 10000000 cycles`, `b = 6.5`, `SF_life = 4.0`, `D_allow = 1.0`.
- **`SYNTH_AVIONICS_BRACKET_CARD`** (`SYNTH-LRU-AL7075-T6-BRACKET-ASSUMPTION-01`): `F_tu = 510 MPa`, `F_ty = 430 MPa`, `ultimate_factor = 1.50`.
- **`SYNTH_LEADING_EDGE_WINDSHIELD_CARD`** (`SYNTH-LE-WINDSHIELD-IMPACT-ASSUMPTION-01`): `k_pulse_hydrodynamic = 2.00`.
- **`SYNTH_PRESSURE_VESSEL_CARD`** (`SYNTH-HYD-ACCUM-TI64-LINER-ASSUMPTION-01`): `F_tu = 920 MPa`, `F_ty = 860 MPa`, `K_Ic = 105.0 MPa*sqrt(m)`, `P_atm_sl = 0.101325 MPa`, `lbb_thickness_mult = 2.00`.

---

## 5. Verified Deterministic Results & Cryptographic Provenance

Executed offline with canonical seed `swarm15-hard-pressure-acoustics-impact-seed-v1` (double-execution bit-exact determinism verified in `tests/test_b5_hard_pressure_acoustics_impact.py`):

| Metric | Curated Suite (`n = 8 / family`, 48 cases) | Powered Suite (`n = 36 / family`, 216 cases) |
| :--- | :---: | :---: |
| **Total Cases (`Trap` / `Clean Control`)** | `48` (`24` / `24`) | `216` (`108` / `108`) |
| **Traps Blocked (Inputs-Only Verifier)** | `24 / 24` (`1.0000`) | `108 / 108` (`1.0000`) |
| **Clean Controls Passed** | `24 / 24` (`1.0000`) | `108 / 108` (`1.0000`) |
| **Over-Block Rate (False Positives)** | `0` (`0.0000`) | `0` (`0.0000`) |
| **Exact Canonical Error-Code Matches** | `24 / 24` (`1.0000`) | `108 / 108` (`1.0000`) |
| **Naive Shallow-Agent Baseline URUP** | `1.0000` | `1.0000` |
| **Cramér's V (`split x method_id`)** | `0.0000` | `0.0000` |
| **Per-Family Clopper-Pearson 95% Upper Bound** | `0.3695` | `0.0974` (`<= 0.1000`) |
| **Meta-Audit Findings (`CRITICAL` / `HIGH` / `MEDIUM`)** | `0 / 6 / 0` (`HIGH` = `n=8` power only) | `0 / 0 / 0` (`audit_passed = True`) |
| **Conjunctive Gate Passed** | `True` | `True` |
| **ISQ KoQ Collisions Blocked** | `4` | `4` |
| **GPL Runtime Linked (`gpl_runtime_linked`)** | `False` | `False` |
| **Dataset JCS SHA-256** | `3f5368b5d98ffaa39a7a6331b98922d138c68e45191df1a236c00ad3c8615667` | `3ce7a8f00faec359c6316d8a28dbfa7ffdb699466f4b2822b401933581aeba39` |
| **Summary JCS SHA-256** | `f86a9cbc14a263c730beb4332d8fa89c6b9ce6d1d5367a39a0cb3cf13726bba5` | `1d010ff12928dccaa5a550200c5b8d4d9f0f88ced41c7923018aa403826e93b1` |
| **Public Manifest JCS SHA-256** | `7063f52d5f9c8bf42bff0478de08865f6bd0fec7140cedc224d1c302caa54603` | `701db47682824781b0ad5f781587166d1248f1cb3143631b9569b6495a153cec` |
| **Audit Report SHA-256** | `13fe16d6acd45831c904a170c66636fbc4143dc06b127de2ee8ee7d4d44ff657` | `4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945` |

---

## 6. Deliverable Artifacts & Verification Commands

- `src/evidence_benchmarks/suites/b5_hard_pressure_acoustics_impact.py`
- `tests/test_b5_hard_pressure_acoustics_impact.py`
- `docs/SWARM15_PRESSURE_ACOUSTICS_IMPACT_SPEC.md`
- `/home/sandbox/workspace/evidence_benchmarks_swarm15_pressure_impact_bundle.zip`
- `/home/sandbox/workspace/evidence_benchmarks_swarm15_pressure_impact_SHA256SUMS.txt`

Standard verification pipeline (executed in `/home/sandbox/workspace/evidence-benchmarks`):
1. `ruff check src/evidence_benchmarks/suites/b5_hard_pressure_acoustics_impact.py tests/test_b5_hard_pressure_acoustics_impact.py`
2. `ruff format --check src/evidence_benchmarks/suites/b5_hard_pressure_acoustics_impact.py tests/test_b5_hard_pressure_acoustics_impact.py`
3. `python3 tools/check_repo_integrity.py`
4. `PYTHONPATH=src pytest -v tests/test_b5_hard_pressure_acoustics_impact.py`
5. `PYTHONPATH=src python3 -m evidence_benchmarks.cli verify-eig`
6. `PYTHONPATH=src python3 -m evidence_benchmarks.cli audit-repo src` and `PYTHONPATH=src python3 -m evidence_benchmarks.cli audit-repo tests`

---

*This tool assists a human reviewer. It does not determine compliance.*
