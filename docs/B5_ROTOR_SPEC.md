# B5-ROTOR: Industrial Rotorcraft & eVTOL Benchmark Suite Specification (v0.7.0)

> **Mandatory Notice:** `This tool assists a human reviewer. It does not determine compliance.`

## 1. Scope & Hard Invariants

`B5-ROTOR` (`src/evidence_benchmarks/suites/b5_rotor.py`) extends `evidence-benchmarks` to v0.7.0
with an independent, pure-`decimal.Decimal` (`prec=34`), 100% offline benchmark suite for
rotorcraft and eVTOL structural dynamics, hover aerodynamics, blade-root fatigue, EASA regulatory
boundaries, and anonymized H=0 blind forensic verification.

Hard invariants enforced across the module and CI:
1. **Zero `float` in `src/`:** Every physical input, intermediate transcendental (`sin`, `cos`,
   `acos`, `pow`), BEMT quadrature strip, Rainflow cycle, and JSON payload uses `decimal.Decimal`
   and decimal strings (`tools/check_repo_integrity.py`).
2. **Strict SUT decoupling:** Zero imports from `evidence_layer`, `evidence_calc`, `evidence_eval`,
   or any proprietary module.
3. **Zero confidential / ITAR / paywalled data:** All inputs are parameterized `ASSUMPTION`
   synthetic profiles anchored strictly to public NASA NTRS, NIST SP 811, ASTM E1049-85, EASA
   Easy Access Rules, and public AAIB / NSIA investigation patterns (`datasets/provenance_catalog_b5_rotor_v1.json`).
4. **Anti-Goodhart & Anti-ORACLE-002:** Every failure and clean control category is powered at
   `n >= 35` (Clopper-Pearson 95% upper bound `<= 0.1000` at `k = 0`), deterministic SHA-256 seeded
   with `unique_payload_ratio = 1.0000`, Simpson effective diversity `N_eff = 350.00 / 350`,
   balanced `dev` / `ood` splits (`Cramér's V ~ 0`), zero oracle-hint keys in SUT payloads, and
   zero `shadow_holdout` cases committed in plaintext.

## 2. Independent Pure-Decimal Oracles

### 2.1 UH-60A Airloads Patterns & Strict Rotor Speed Kinematics
- **Reference:** `IND-ROTOR-01` (NASA/U.S. Army UH-60A public airloads pattern, `ASSUMPTION`-parameterized).
- **Kinematics:** Exact conversions across `rpm`, `rad/s` (`Omega = RPM * 2*pi / 60`), and `Hz`
  (`f_1P = RPM / 60`), blade-passage frequency (`BPF = N_b * f_1P`), tip speed `V_tip = Omega * R`,
  hover tip Mach `M_tip`, advance ratio `mu`, and advancing-tip Mach `M_adv = M_tip * (1 + mu)`.
- **ISO 80000 KoQ Guard:** Direct unit equivalence between `rad/s` (or `rpm`) and `Hz` is blocked
  with canonical code `ISQ_KOQ_ANGULAR_VS_FREQUENCY`.
- **Harmonics:** 1/rev–4/rev Fourier synthesis `M(psi) = M_0 + sum_{k=1..4}[a_k cos(k*psi) + b_k sin(k*psi)]`,
  verifying exact analytical Parseval vibratory RMS `sqrt(0.5 * sum(a_k^2 + b_k^2))` against uniform
  azimuthal quadrature (`parseval_residual_nm == 0`) and azimuth phase-shift invariance.

### 2.2 Caradonna-Tung Hover Rotor Simplified BEMT
- **Reference:** `IND-ROTOR-02` (NASA TM-81232, Caradonna & Tung 1981 public 2-bladed untwisted
  rectangular hover model rotor: `R = 1.143 m`, `c = 0.1905 m`, `N_b = 2`).
- **Physics:** Closed-form pure-Decimal quadratic BEMT radial inflow integration (`use_prandtl_tip_loss`
  optionally enabled via pure-Decimal Newton `acos` fixed-point iteration), verifying exact
  strip-wise equivalence `dCT_blade_element == dCT_momentum` (`bemt_momentum_max_strip_residual == 0`),
  hover Figure of Merit `0 < FM < 1`, thrust `T [N]`, shaft torque `Q [N*m]` (`KoQ = torque`),
  shaft power `P = Q * Omega [W]`, and single-revolution mechanical work `E_rev = 2*pi*Q [J]`
  (`KoQ = energy`).
- **ISO 80000 KoQ Guard:** Direct equivalence between `N*m` and `J` (or `kJ`) is blocked with
  canonical code `ISQ_KOQ_TORQUE_VS_ENERGY`.

### 2.3 Combined Blade Root Stress + ASTM E1049 Rainflow & Palmgren-Miner
- **Static Superposition:** Centrifugal tension `F_cf = m_b * Omega^2 * r_cg`, root axial stress
  `sigma_cf = F_cf / A_root`, flapwise/lagwise bending `sigma_flap`, `sigma_lag`, stress
  concentration `K_t`, torsion Von Mises equivalent stress, and ultimate/yield `RF` / `MS`.
- **Fatigue Spectrum:** Clean-room pure-Decimal ASTM E1049-85 Section 5.4.4 Rainflow stack
  counting (verified against the standard 9-point ASTM history yielding exact `4.0` cycles),
  optional Goodman tensile mean-stress correction (`S_a,eq = S_a / (1 - S_m / F_tu)`), and
  Palmgren-Miner cumulative damage `D <= 1.0` with explicit rejection of `D > 1.0`
  (`ROTOR_FATIGUE_MINER_EXCEEDANCE`), static mean-stress overload (`ROTOR_FATIGUE_MEAN_STRESS_EXCEEDS_FTU`),
  and invalid negative damage thresholds (`ROTOR_FATIGUE_NEGATIVE_DAMAGE_INVALID`).

### 2.4 Regulatory Boundary (CS-27.571 vs CS-29.571/573 & SC-VTOL Issue 2) + 3 Clean Controls
- **MTOM & Seat Boundary:** Exact inclusive upper bound `MTOM <= 3,175 kg` and `<= 9` passenger
  seats for `CS-27`; `MTOM > 3,175 kg` under `CS-27` fails (`EASA_CS27_MTOM_BOUNDARY_VIOLATION`).
- **Composite Rotorcraft:** `CS-29` composite primary structure requires active `CS-29.573`
  (`EASA_CS29_573_COMPOSITE_MISSING`); fixed-wing `CS-25.*` clauses fail
  (`EASA_ROTOR_CROSS_BASIS_CS25_CONTAMINATION`).
- **SC-VTOL Issue 2:** Commercial passenger or congested-area operations mandate `Enhanced`
  category (`<= 10^-9 / FH` catastrophic failure probability and CSFL). Superseded `Issue 1`,
  `REPEALED`, `PROPOSED`, `MAGENTA`, and `PAD` clauses are quarantined.
- **3 Clean Anti-Paranoia Controls (`generate_b5_rotor_clean_controls()`):**
  1. `B5-ROTOR-CTRL-01`: Clean SC-VTOL Issue 2 Enhanced commercial eVTOL (`1e-9`, CSFL).
  2. `B5-ROTOR-CTRL-02`: Clean SC-VTOL Issue 2 Basic non-commercial/non-congested eVTOL (`1e-8`).
  3. `B5-ROTOR-CTRL-03`: Clean exact-boundary `CS-27.571` small rotorcraft at `3,175.0 kg`.

### 2.5 Anonymized H=0 Blind Forensic Dossiers (MGB Planet-Gear Spalling)
- **Provenance:** `IND-CVE-02` (AAIB AAR 2/2011 & NSIA 2018-04 public failure modes).
- **H=0 Isolation & Anonymization:** Enforces `author_cot_tokens_exposed == 0`, zero CoT keys,
  strict prohibition of non-anonymized accident/OEM tokens in blind SUT packages, RFC-8785 JCS
  SHA-256 tamper detection, XML prompt-smuggling rejection, independent Hertzian line-contact
  subsurface shear (`tau_max = 0.300 * p_0`, `z_max = 0.786 * b`, `d_case >= 2.0 * z_max`),
  unsubstantiated MCD/HUMS detection-credit blocking (`CVE_MGB_UNSUBSTANTIATED_DETECTION_CREDIT`),
  silent supplier/bearing-spec substitution blocking, and masked negative margin blocking.

## 3. Offline Verification Commands

```bash
ruff check .
ruff format --check .
python3 tools/check_repo_integrity.py
ebench audit-repo tools
ebench audit-repo src
ebench run-b5-rotor
pytest -q
```
