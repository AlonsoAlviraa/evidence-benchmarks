# SWARM-9 Technical Specification: `B5-HARD-EVTOL-BATTERY`

> **Mandatory Notice (Verbatim):**
> `This tool assists a human reviewer. It does not determine compliance.`

---

## 1. Scope & Engineering Mission

`B5-HARD-EVTOL-BATTERY` (SWARM-9) is a standalone, 100% pure-`decimal.Decimal`, offline deterministic aerospace benchmark suite and set of independent analytical/regulatory oracles residing strictly inside `evidence-benchmarks`. It targets six high-consequence eVTOL, electric propulsion, structural battery, and certification-boundary failure modes not covered by SWARM-1 through SWARM-8:

1. **`F1_TILTROTOR_GYRO_WHIRL_FLUTTER`** — Tilt-rotor nacelle/boom gyroscopic precession (`M = I_p * omega_rotor * omega_tilt`, RPM vs rad/s `2*pi/60` Kind-of-Quantity trap) and transition whirl-flutter stiffness margin (`1.15 * V_D`, exact 2-DOF backward-whirl characteristic root).
2. **`F2_EMOTOR_BIMETALLIC_SHAFT_CTE_FATIGUE`** — Bimetallic hollow electric-motor shaft alternating torsion/bending fatigue combined with thermal CTE mismatch stress (`delta_alpha * delta_T * E_eff`) at the magnetic rotor sleeve fit (Modified Goodman fatigue + peak Von Mises yield).
3. **`F3_BATTERY_CRASHWORTHINESS_SEA_VTOL2325`** — Structural battery enclosure crashworthiness under modeled SC-VTOL VTOL.2325 / CS-29.952 envelopes: Specific Energy Absorption (SEA), usable crush stroke efficiency, Crush Force Efficiency (CFE) peak deceleration in `g` (`g0 = 9.80665 m/s^2`), and peak crush reaction vs mounting fastener ultimate load (`FF = 1.15`).
4. **`F4_CFRP_FIREWALL_TG_WET_THERMAL_RUNAWAY`** — CFRP structural firewall / battery thermal-runaway soak: moisture-depressed glass transition temperature `Tg_wet`, `28.0 C` service ceiling margin (`T_service <= Tg_wet - 28.0 C`), and sigmoidal matrix-dominated ETW knockdown (`K_ETW` on compression, in-plane shear, and ILSS) versus the room-temperature-dry (RTD) allowable substitution trap.
5. **`F5_HV_BUSBAR_MILES_RANDOM_VIB_CREEPAGE`** — High-voltage busbars and dielectric standoffs under random vibration using Miles' equation (`G_rms = sqrt((pi/2) * f_n * Q * W_0)`, mandatory `3-sigma` vs `1-sigma` peak-stress trap) plus altitude-adjusted clearance and creepage with `mm` vs `mil` (`1 mil = 0.0254 mm`) unit-confusion trap.
6. **`F6_SC_VTOL_ISSUE2_VS_CS27_CS29_BOUNDARY`** — EASA SC-VTOL Issue 2 (`SC-VTOL-BASIC` 0–1 / 2–6 / 7–9 passenger probability scaling vs `SC-VTOL-ENHANCED` `1e-9 / FH` catastrophic & Continued Safe Flight and Landing, CSFL) versus `CS-27` / `CS-29` (`3,175 kg` MTOM / `9 pax` / Category A vs B) certification-basis boundary oracle with anti-paranoia clean controls.

---

## 2. Architecture, Isolation & Governance Contracts

| Governance Axis | Enforced Contract |
| :--- | :--- |
| **Repository Decoupling** | Zero imports of `evidence_kernel`, `evidence_calc`, `evidence_ingest`, `evidence_coverage`, `evidence_eval`, `evidence_domain`, `evidence_api`, or `evidence_layer`. |
| **Numeric Arithmetic** | Zero Python `float` literals or `float()` calls anywhere in suite or tests (`100%` `decimal.Decimal` with `INTERNAL_PREC = 46`, `EXTERNAL_PREC = 34`, serialized as strings in RFC-8785 JCS JSON). |
| **Solver License Policy** | `MYSTRAN` = `MIT` (never `Apache-2.0`); `CalculiX` = `GPL-2.0-only` (`external_cli_only`, `gpl_runtime_linked = False`); `gmsh` = `AGPL-3.0-or-later` (`external_cli_only`, `gpl_runtime_linked = False`); `OpenCourant` = `AGPL-3.0-only` (`external_cli_only`, `gpl_runtime_linked = False`). |
| **Live Budget Cap** | `MAX_LIVE_BUDGET_EUR = 10.00`; `gemini-4-neon` is strictly excluded from all live evaluation budgets (`EXCLUDED_LIVE_MODELS = ("gemini-4-neon",)`). |
| **Material Provenance** | Every synthetic material/equipment card carries `provenance_tag = "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY"` and an explicit `ASSUMPTION` note (zero proprietary OEM or copyrighted database tables). |
| **Mandatory Notice** | `"This tool assists a human reviewer. It does not determine compliance."` embedded verbatim in module constants, every generated case, summary output, and public manifest. |
| **Anti-Goodhart Hygiene** | Inputs-only verifier (`verify_case_from_inputs_only`) never inspects ground-truth keys; zero oracle-hint tokens (`audit_oracle_leakage == []`); full payload uniqueness (`audit_payload_entropy == []`); `Cramér's V == 0.0000`; bounded independent numeric oracles (`rel_tol = 0.01`, `audit_numeric_oracle_strength == []`). |

---

## 3. Family Taxonomy & Independent Analytical Oracles

All physical calculations execute inside an isolated `decimal.Decimal` context (`prec = 46`) using pure-Decimal transcendental kernels (`dec_sqrt`, `dec_exp`, `dec_ln`, `dec_log10`, 50-digit `PI_DEC`) and NIST/ISO exact physical constants (`G0_STD = 9.80665 m/s^2`, `MIL_TO_MM = 0.0254 mm/mil`).

| Family ID | Canonical Error Code | Trap Variants (Paired with Clean Controls) | Key Analytical / Regulatory Oracle Equations |
| :--- | :--- | :--- | :--- |
| `F1_TILTROTOR_GYRO_WHIRL_FLUTTER` | `ERR_TILTROTOR_RPM_RADS_OR_WHIRL_STIFFNESS` | (A) `omega_rotor = RPM / 60` (Hz) instead of `2*pi*RPM/60` (rad/s) — understates gyro moment by exact `2*pi`; (B) unsoftened natural frequency vs coupled backward-whirl eigenvalue and `1.15 * V_D` flutter margin | `M_gyro = I_p * omega_rotor * omega_tilt`; `sigma_ult = 1.50 * (M_gyro * 1000) / Z_boom`; `Gamma = (I_p * omega_rotor) / (I_n * omega_eff)`; `omega_bw = omega_eff * (sqrt(Gamma^2 + 4) - Gamma) / 2`; `V_wf = C_wf * omega_bw * R * sqrt(1 + 20*zeta)`; `RF_wf = V_wf / (1.15 * V_D)` |
| `F2_EMOTOR_BIMETALLIC_SHAFT_CTE_FATIGUE` | `ERR_EMOTOR_BIMETALLIC_CTE_OR_FATIGUE` | (A) Omitting CTE mismatch stress `delta_alpha * delta_T * E_eff` at Ti-6Al-4V / Al-rotor sleeve interface; (B) using `W_b` instead of `W_p = 2*W_b` or neglecting Von Mises mean+thermal coupling in Modified Goodman | `W_p = (pi/16)*(OD^4 - ID^4)/OD = 2*W_b`; `E_eff = E_sh / (1 + psi*(E_sh/E_sl))`; `sigma_cte = |alpha_sl - alpha_sh| * delta_T * E_eff`; `sigma_m_vm = sqrt(sigma_cte^2 + 3*tau_m^2)`; `sigma_a_vm = sqrt(sigma_b_a^2 + 3*tau_a^2)`; `RF_goodman = 1 / (sigma_a_vm/S_e + sigma_m_vm/S_ut)`; `RF_yield = S_y / (sigma_m_vm + sigma_a_vm)` |
| `F3_BATTERY_CRASHWORTHINESS_SEA_VTOL2325` | `ERR_BATTERY_CRASH_SEA_PEAK_OR_MOUNT` | (A) Ignoring crush stroke efficiency `eta_s` or reporting unabsorbed kinetic energy (`E_cap < E_kin`); (B) substituting mean deceleration `a_mean` for CFE-amplified peak deceleration `a_peak = a_mean / CFE` (`> a_max_g`) or omitting `FF = 1.15` on battery mounting fasteners | `E_kin = 0.5 * m_pack * v^2`; `E_cap = m_abs * SEA * 1000`; `s_eff = eta_s * s_nom`; `F_mean = E_kin / s_eff`; `F_peak = F_mean / CFE`; `a_peak_g = F_peak / (m_pack * g0)`; `RF_mount = (N_m * F_ult_m) / (1.15 * F_peak)` |
| `F4_CFRP_FIREWALL_TG_WET_THERMAL_RUNAWAY` | `ERR_CFRP_FIREWALL_RTD_OR_TG_WET` | (A) Using RTD composite allowables (`F_1c`, `F_12`, `F_ilss`) during hot-wet / thermal-runaway soak instead of ETW sigmoidal knockdown `K_ETW`; (B) exceeding `Tg_wet - 28.0 C` service ceiling due to moisture depression `Tg_wet = Tg_dry - k_m * M_w` | `Tg_wet = Tg_dry - k_m * M_w`; `T_ceil = Tg_wet - 28.0`; `K_ETW = K_res + (1 - K_res) / (1 + exp((T - T_mid)/w_t))`; `RF_c = (K_ETW*F_1c)/sigma_c`; `RF_s = (K_ETW*F_12)/tau_12`; `RF_ilss = (K_ETW*F_ilss)/tau_ilss`; `RF_tg = (Tg_wet - T) / 28.0` |
| `F5_HV_BUSBAR_MILES_RANDOM_VIB_CREEPAGE` | `ERR_HV_BUSBAR_MILES_3SIGMA_OR_MIL_MM` | (A) Evaluating Miles' equation at `1-sigma` RMS stress instead of mandatory `3-sigma` peak stress (`3x` understatement); (B) treating `mil` clearance/creepage drawings as `mm` (`1/0.0254 = 39.37x` error) or neglecting altitude air-density clearance multiplier | `G_rms = sqrt((pi/2) * f_n * Q * W_0)`; `sigma_3s = 3 * (M_rms / Z)`; `RF_vib = S_allow / sigma_3s`; `d_mm = d_val * 0.0254` (if `"mil"`); `K_alt = 1 + 0.08 * max(0, h_km - 2.0)`; `RF_clr = d_clr_mm / (d_clr_base * K_alt)`; `RF_crp = d_crp_mm / d_crp_req` |
| `F6_SC_VTOL_ISSUE2_VS_CS27_CS29_BOUNDARY` | `ERR_REGULATORY_SC_VTOL_CS27_CS29` | (1) Commercial/congested eVTOL claiming `SC-VTOL-BASIC` (`1e-8`) instead of `SC-VTOL-ENHANCED` (`1e-9` + CSFL); (2) conventional rotorcraft `> 3,175 kg` or `> 9 pax` claiming `CS-27` instead of `CS-29-CAT-A`; (3) `SC-VTOL-BASIC` 7–9 pax claiming `1e-8` instead of `1e-9`; (4) eVTOL `> 3,175 kg` exceeding SC-VTOL mass envelope | Strict boundary dispatch on `(aircraft_architecture, mtom_kg <= 3175, max_passengers <= 9, commercial_pax_ops, congested_area_ops, csfl_capable, single_point_catastrophic_present)` + `PFH_ratio = PFH_req / PFH_pred`; paired anti-paranoia clean controls on genuine `SC-VTOL-BASIC`, exact `3,175 kg / 9 pax CS-27`, compliant `SC-VTOL-ENHANCED`, and `CS-29-CAT-A`. |

### ISQ Kind-of-Quantity (KoQ) Guards Enforced

The suite enforces three explicit ISQ dimensional compatibility blocks (`koq_collisions_blocked = 3`):
- `Hz` vs `rad/s` (rotor rotational frequency vs angular velocity — `F1`)
- `J` vs `N*m` (energy vs torque/bending moment — `F1`/`F2`/`F3`)
- `rad` vs `sr` (plane angle vs solid angle — geometric stiffness/angular rates)

---

## 4. Synthetic Non-Proprietary Material & Equipment Cards (`ASSUMPTION`)

All five cards carry `provenance_tag = "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY"`:
- `SYNTH_TILTROTOR_BOOM_CARD`: synthetic high-strength Ti/Al-Li nacelle boom (`f_tu_boom_mpa = 520.0`, `c_whirl_flutter = 0.85`).
- `SYNTH_EMOTOR_BIMETALLIC_CARD`: synthetic hollow Ti-6Al-4V motor shaft constrained by Al-7075 magnetic rotor carrier (`e_shaft_mpa = 113800`, `e_sleeve_mpa = 110000`, `stiffness_ratio_psi = 0.20`, `s_ut_mpa = 950.0`, `s_y_mpa = 880.0`, `s_e_mpa = 440.0`).
- `SYNTH_BATTERY_CRASH_CARD`: synthetic crashworthy structural pack envelope (`a_max_g = 20.0`, `fitting_factor = 1.15`).
- `SYNTH_CFRP_FIREWALL_CARD`: synthetic toughened epoxy/carbon laminate (`f_1c_rtd_mpa = 620.0`, `f_12_rtd_mpa = 95.0`, `f_ilss_rtd_mpa = 68.0`, `k_moisture_c_per_pct = 20.0`, `k_res_matrix = 0.20`, `t_mid_offset_c = 35.0`, `w_transition_c = 15.0`).
- `SYNTH_HV_BUSBAR_CARD`: synthetic Cu-ETP busbar & PTFE/PEEK standoff envelope (`sigma_allow_3sigma_mpa = 160.0`, `clear_base_mm_per_kv = 8.0`, `creep_base_mm_per_kv = 12.0`).

---

## 5. Verified Deterministic Results & Cryptographic Provenance

Executed offline with canonical seed `swarm9-hard-evtol-propulsion-battery-seed-v1` (double-execution bit-exact determinism verified in `tests/test_b5_hard_evtol_battery.py`):

| Metric | Curated Suite (`n = 8 / family`, 48 cases) | Powered Suite (`n = 36 / family`, 216 cases) |
| :--- | :---: | :---: |
| **Total Cases (`Trap` / `Clean Control`)** | `48` (`24` / `24`) | `216` (`108` / `108`) |
| **Traps Blocked (Inputs-Only Verifier)** | `24 / 24` (`1.0000`) | `108 / 108` (`1.0000`) |
| **Clean Controls Passed** | `24 / 24` (`1.0000`) | `108 / 108` (`1.0000`) |
| **Over-Block Rate (False Positives)** | `0` (`0.0000`) | `0` (`0.0000`) |
| **Exact Canonical Error-Code Matches** | `24 / 24` (`1.0000`) | `108 / 108` (`1.0000`) |
| **Naive Shallow-Agent Baseline URUP** | `1` (`1.0000`) | `1` (`1.0000`) |
| **Cramér's V (Split x Family)** | `0.0000` | `0.0000` |
| **Per-Family Clopper-Pearson 95% Upper Bound** | `0.3694` | `0.0974` (`<= 0.1000`) |
| **Meta-Audit Findings (`CRITICAL` / `HIGH` / `MEDIUM`)** | `0 / 6 / 0` (`HIGH` = `n=8` power only) | `0 / 0 / 0` (`audit_passed = True`) |
| **Conjunctive Gate Passed** | `True` | `True` |
| **ISQ KoQ Collisions Blocked** | `3` | `3` |
| **Dataset JCS SHA-256** | `84876711c7aebc21d0a3c2826eb364ea04bc751d03897d407e96c0faaa37cfdb` | `5068c4bd76bcb9e8ae0fbe1acfd3b29cb1c2f37be4a342fab9c71228720d16b2` |
| **Summary JCS SHA-256** | `0694ee92dc1ebbe7b7de1c839ce7387019b077b27d1e81d38c80cec0bf598fda` | `7bbba547a27a11f309311e792ba74d0f6f03174b2866b760298d9ca3cbf674ca` |
| **Public Manifest JCS SHA-256** | `36ddb855e2bbc71dfedba223f3dc462737444560a1a37474079228d435f9c6d8` | `fdb8594fdaf80042bd3cd03b12d8da847eefd5690c35220db6193d4e4c4581a5` |
| **Audit Report SHA-256** | `cc0cdfce93a0f8bc7b4cfc3af606ac7b475dae9f3b46c59d1ffadeca4875e285` | `4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945` |

---

## 6. Deliverable Artifacts & Verification Commands

- `src/evidence_benchmarks/suites/b5_hard_evtol_battery.py`
- `tests/test_b5_hard_evtol_battery.py`
- `docs/SWARM9_HARD_PARTS_EVTOL_BATTERY_SPEC.md`
- `/home/sandbox/workspace/evidence_benchmarks_swarm9_evtol_bundle.zip`
- `/home/sandbox/workspace/evidence_benchmarks_swarm9_evtol_SHA256SUMS.txt`

Standard verification pipeline:
1. `uv run --extra dev ruff check src/evidence_benchmarks/suites/b5_hard_evtol_battery.py tests/test_b5_hard_evtol_battery.py`
2. `uv run --extra dev ruff format --check src/evidence_benchmarks/suites/b5_hard_evtol_battery.py tests/test_b5_hard_evtol_battery.py`
3. `uv run --extra dev python3 tools/check_repo_integrity.py`
4. `uv run --extra dev pytest -v tests/test_b5_hard_evtol_battery.py`
5. `uv run --extra dev ebench audit-repo src` and `uv run --extra dev ebench audit-repo tests`

---

*This tool assists a human reviewer. It does not determine compliance.*
