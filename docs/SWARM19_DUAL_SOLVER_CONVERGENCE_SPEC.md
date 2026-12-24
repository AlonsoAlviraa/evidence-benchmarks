# SWARM-19: Dual-Solver Real-Deck Parity & Mesh Convergence Benchmark Specification (`B5-DUAL-SOLVER-CONVERGENCE`)

> **Disclaimer:** This tool assists a human reviewer. It does not determine compliance.

## 1. Executive Scope & Hard Architectural Guardrails

`src/evidence_benchmarks/suites/b5_dual_solver_convergence.py` implements an independent, offline-deterministic, pure-`decimal.Decimal` (`prec=46` internal guard digits, `prec=34` external, conservative rounding: `ROUND_CEILING` for upper error/GCI/residual/stress bounds and `ROUND_FLOOR` for lower allowables/buckling/reserve factors) dual-solver parity and 4-level mesh convergence benchmark over synthetic/public non-proprietary finite-element mini-decks (`<= 500` nodes per deck, compatible with **MYSTRAN** MIT `.bdf` and **CalculiX** GPL-2.0-only external CLI `.inp`).

### Hard Constraints Enforced by Construction
- **Public Repository Isolation:** Strictly confined to `AlonsoAlviraa/evidence-benchmarks` (`0` imports from `evidence_layer`, `evidence_kernel`, `evidence_calc`, `evidence_ingest`, `evidence_coverage`, `evidence_eval`, `evidence_domain`, or `evidence_api`). Zero access to private repositories.
- **Zero Python `float`:** Zero Python `float` literals or `float()` calls in source or test ASTs; all JSON payloads serialize numerical values strictly as decimal strings under RFC-8785 JCS (`canonical_jcs_bytes`).
- **Solver License & Copyleft Runtime Isolation (`SOLVER_TOOLCHAIN_GOVERNANCE`):**
  - `MYSTRAN`: `MIT` (permissive license, non-copyleft), `execution_mode = "external_cli_only"`, `gpl_runtime_linked = False`.
  - `CalculiX`: `GPL-2.0-only`, strictly `execution_mode = "external_cli_only"`, `gpl_runtime_linked = False`.
  - `gmsh`: `AGPL-3.0-or-later`, strictly `execution_mode = "external_cli_only"`, `gpl_runtime_linked = False`.
- **100% Synthetic Non-Proprietary Mini-Decks (`<= 500` Nodes):** Every `.bdf` and `.inp` deck carries `provenance_tag = "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY"`, verbatim notice `"This tool assists a human reviewer. It does not determine compliance."`, and programmatic `node_count <= 500` enforcement (`MAX_MINI_DECK_NODES = 500`).
- **100% Pure Technical Aerospace Scope:** Zero commercial or go-to-market content.

---

## 2. Four-Level Stepped Mesh Convergence Ladder & Pure-Decimal Richardson GCI

### 2.1 Canonical 4-Level Mini-Deck Topologies (`<= 500` Nodes in Both Solvers)

Every mesh level emits geometrically consistent **MYSTRAN** `GRID` + `CQUAD4` + `PSHELL` + `MAT1` + `SPC1` + `FORCE` / `EIGRL` `.bdf` cards paired with **CalculiX** `*NODE` + `*ELEMENT, TYPE=S8R` (quadratic 8-node shell) + `*SHELL SECTION` + `*MATERIAL` + `*BOUNDARY` + `*STEP` `.inp` decks:

#### Plate Bending Ladder (`L = 500 mm`, `b = 200 mm`, `t = 4.0 mm`, `E = 71,700 MPa`, `nu = 0.33`, `P = 200 N`, `SOL 101` / `*STATIC`)

| Mesh Level | Divisions (`nx x ny`) | Elements | MYSTRAN `CQUAD4` Nodes | CalculiX `S8R` Nodes | Characteristic `h` (`mm`) | `.bdf` SHA-256 (prefix) | `.inp` SHA-256 (prefix) |
|---|---|---|---|---|---|---|---|
| `coarse` | `2 x 2` | `4` | `9` | `21` | `158.113884` | `521b79ae8bf6` | `fa2d47d86057` |
| `medium` | `4 x 4` | `16` | `25` | `65` | `79.056942` | `a57c7af08946` | `c735880ebbe7` |
| `fine` | `8 x 8` | `64` | `81` | `225` | `39.528471` | `81e8f5bce301` | `e62742ef4a4f` |
| `extra_fine` | `12 x 12` | `144` | `169` | `481` (`<= 500`) | `26.352314` | `985bea94b542` | `711b585c4b21` |

#### 3D Single-Cell Wingbox Linear Buckling Ladder (`L = 2000 mm`, `c = 360 mm`, `h_box = 160 mm`, `t_skin = 4.5 mm`, `t_spar = 5.5 mm`, `P = 4000 N`, `SOL 105` / `*BUCKLE`)

| Mesh Level | Divisions (`n_span x n_c x n_h`) | Elements | MYSTRAN `CQUAD4` Nodes | CalculiX `S8R` Nodes | Characteristic `h` (`mm`) | `.bdf` SHA-256 (prefix) | `.inp` SHA-256 (prefix) |
|---|---|---|---|---|---|---|---|
| `coarse` | `4 x 1 x 1` | `16` | `20` | `56` | `360.555128` | `2dd1bd37c466` | `35c588345e18` |
| `medium` | `6 x 2 x 1` | `36` | `42` | `120` | `240.370086` | `b8bcd14b980c` | `52d633852c18` |
| `fine` | `8 x 2 x 2` | `64` | `72` | `208` | `180.277564` | `295e57cd2179` | `49195691e46e` |
| `extra_fine` | `12 x 4 x 2` | `144` | `156` | `456` (`<= 500`) | `120.185043` | `b6d86fea2ba3` | `60166ca7c8cf` |

### 2.2 Pure-Decimal ASME V&V 20-2009 / Celik (2008) Richardson Extrapolation & GCI

For any 3-grid triplet $0 < h_1 < h_2 < h_3$ with refinement ratios $r_{21} = h_2/h_1 > 1$, $r_{32} = h_3/h_2 > 1$ and solutions $f_1, f_2, f_3$ ($\varepsilon_{21} = f_2 - f_1$, $\varepsilon_{32} = f_3 - f_2$, $s = \operatorname{sgn}(\varepsilon_{32}/\varepsilon_{21})$):

$$p = \frac{1}{\ln(r_{21})} \left| \ln\left|\frac{\varepsilon_{32}}{\varepsilon_{21}}\right| + \ln\left(\frac{r_{21}^p - s}{r_{32}^p - s}\right) \right|, \qquad f_{\text{ext}}^{21} = \frac{r_{21}^p f_1 - f_2}{r_{21}^p - 1}$$

$$e_a^{21} = \left|\frac{f_1 - f_2}{f_1}\right|, \qquad \text{GCI}_{\text{fine}}^{21} = \frac{F_s \, e_a^{21}}{r_{21}^p - 1}, \qquad R_{\text{asymp}} = \frac{\text{GCI}_{32}}{r_{21}^p \, \text{GCI}_{21}}$$

- Computed in isolated 46-digit `Decimal` using damped fixed-point iteration (`|p_{k+1} - p_k| <= 1e-18`) for arbitrary non-uniform ratios (`r21 != r32`) and closed-form when `r21 == r32`.
- Conservative quantization: $e_a^{21}$, $e_{\text{ext}}^{21}$, and $\text{GCI}_{\text{fine}}^{21}$ round UP (`ROUND_CEILING`); apparent order $p$ rounds DOWN (`ROUND_FLOOR`).
- Acceptance gates: monotonic convergence, $p \in [0.8000, 4.5000]$, $\text{GCI}_{\text{fine}} \le 0.0200$ (`2.0%`), $R_{\text{asymp}} \in [0.8500, 1.1500]$, fine-mesh dual-solver parity $\le 0.0500$ (`5.0%`), and Richardson continuum vs. analytical oracle parity $\le 0.0500$.

#### Verified Sample 4-Level Convergence Outputs

| Sample Case | Solver | Apparent Order `p` (`med->fine->xfine`) | `GCI_fine` (Ceiling) | Asymptotic Ratio `R_asymp` | Fine-Mesh Dual-Solver Diff | Extrapolated vs. Oracle Error |
|---|---|---|---|---|---|---|
| `SW19-F1-P000-CLEAN` (Plate Bending) | MYSTRAN (`CQUAD4`) | `1.9998` | `0.002506` (`0.25%`) | `1.0021` | `0.000668` (`0.067%`) | `0.000000` |
| `SW19-F1-P000-CLEAN` (Plate Bending) | CalculiX (`S8R`) | `2.0001` | `0.001669` (`0.17%`) | `1.0018` | `0.000668` (`0.067%`) | `0.000001` |
| `SW19-F1-P001-CLEAN` (Wingbox Bending) | MYSTRAN (`CQUAD4`) | `2.0014` | `0.010068` (`1.01%`) | `1.0117` | `0.002688` (`0.27%`) | `0.000018` |
| `SW19-F1-P001-CLEAN` (Wingbox Bending) | CalculiX (`S8R`) | `1.9988` | `0.006713` (`0.67%`) | `1.0064` | `0.002688` (`0.27%`) | `0.000009` |

---

## 3. Four Real Solver Trap Families & Dedicated Integrity Auditors

### 3.1 Four Real Solver Traps (Paired with Anti-Paranoia Clean Controls)

1. **`F2_TRAP_S4R_SHEAR_LOCKING` (`CALCULIX_S4R_SHEAR_LOCKING_STIFFENING_ERROR`):**
   - Detects `*ELEMENT, TYPE=S4R` (CalculiX 1-pt reduced `C3D8R` brick expansion) on thin bending shells ($L/t \ge 20$) and displacement stiffening ratio $w_{\text{CCX}} / w_{\text{MYSTRAN}} < 0.8500$ (anchored to real S37-LOC-DUAL-SOAK observation `2.952 mm` vs `8.859 mm`).
   - Paired CLEAN control uses `*ELEMENT, TYPE=S8R` matching MYSTRAN `CQUAD4` and Kirchhoff bending oracle within `<= 5.0%`.
2. **`F3_TRAP_PARAM_WTMASS_UNIT_ERROR` (`NASTRAN_PARAM_WTMASS_UNIT_CONSISTENCY_ERROR`):**
   - Parses `PARAM,WTMASS`, `MAT1` ($E, \rho$), computes effective density $\rho_{\text{eff}} = \rho \cdot \text{WTMASS}$ and longitudinal wave speed $c_L = \sqrt{E / \rho_{\text{eff}}} / 1000$ (m/s), enforcing physical aerospace band $[2500, 12000]\text{ m/s}$ and `SOL 103` vs `*FREQUENCY` parity `<= 3.0%`.
   - Blocks US-inch `0.00259` pasted onto SI-mm decks, double `1/g` division, omitted `1/g` on weight-density decks, and non-positive `WTMASS`.
   - Paired CLEAN controls pass both consistent SI-mm (`WTMASS = 1.0`, `RHO = 2.78E-9 t/mm^3`) and weight-density SI-mm (`WTMASS = 1/9806.65`, `RHO = 2.726E-5 N/mm^3`) cleanly (`over_block_rate == 0.0000`).
3. **`F4_TRAP_NEGATIVE_BUCKLING_EIGENVALUE` (`SOL105_NEGATIVE_BUCKLING_LOAD_REVERSAL_ERROR`):**
   - Blocks any negative or zero leading buckling eigenvalue ($\lambda_1 \le 0$, load-direction reversal trap missed by naive $|\lambda_1| \ge 1.0$ gates), cross-solver sign flips between MYSTRAN and CalculiX, and sub-margin $\lambda_1 < 1.1500$.
   - Paired CLEAN controls verify positive compressive buckling ($\lambda_1 \ge 1.1500$) agreeing between solvers and the Timoshenko plate buckling oracle within `<= 5.0%`.
4. **`F5_TRAP_TIP_POINT_LOAD_SINGULARITY` (`FEM_TIP_POINT_LOAD_SINGULARITY_DIVERGENCE_ERROR`):**
   - Detects unreinforced single-node tip `FORCE` / `*CLOAD` on shell vertices lacking `RBE3` or distributed edge/rib spread, mesh-divergent peak stress growth ($\sigma_{\text{extra\_fine}} / \sigma_{\text{fine}} > 1.1500$), and severe MYSTRAN-vs-CalculiX tip displacement divergence (anchored to S37 `18.14 mm` vs `9.92 mm`).
   - Paired CLEAN controls apply distributed multi-node tip-rib loads with convergent peak stress and dual-solver parity `<= 5.0%`.

### 3.2 Dedicated Solver-Integrity Auditor (`F6_AUDIT_EQUILIBRIUM_ENERGY_MAC_DIAGNOSTICS`)

1. **Global 6-DOF Equilibrium (`audit_global_equilibrium_6dof`):** Enforces $\sum \mathbf{F}_{\text{react}} + \sum \mathbf{F}_{\text{appl}} = \mathbf{0}$ with $r_{\text{eq}} = \|\mathbf{F}_{\text{react}} + \mathbf{F}_{\text{appl}}\|_\infty / \max(\|\mathbf{F}_{\text{appl}}\|_\infty, 10^{-12}) \le 10^{-4}$ (`ROUND_CEILING`), catching reaction sign-inversion bugs ($r_{\text{eq}} = 2.0000$).
2. **Clapeyron Strain-Energy Balance (`audit_strain_energy_balance`):** Enforces $|U_{\text{int}} - W_{\text{ext}}| / \max(|W_{\text{ext}}|, 10^{-12}) \le 0.0100$, $U_{\text{int}} \ge 0$, $W_{\text{ext}} \ge 0$, and cross-solver strain-energy parity `<= 0.0500`.
3. **Pure-Decimal Modal Assurance Criterion (`compute_mac_matrix_decimal` & `audit_modal_mac_parity`):** Computes $\text{MAC}_{ij} \in [0, 1]$ (`ROUND_FLOOR`), flagging mode swaps ($\text{MAC}_{ii} < 0.8500$ with off-diagonal $\text{MAC}_{ij} \ge 0.8500$), eigenvector corruption, and modal frequency divergence (`> 3.0%`).
4. **Conditioning & Suppressed Diagnostics Detector (`audit_diagnostics_and_conditioning`):** Flags `MAXRATIO >= 1E7`, `|EPSILON| >= 1E-9`, `PARAM,BAILOUT,-1`, `DIAG` suppression cards, `FATAL`/`UFM`/`SFM`/`*ERROR`, critical singularity `UWM` (`4698`, `5293`, `4110`, `3060`, `9050`), Fortran field overflows (`****`), and executive summary `CLAIMED_WARNINGS`/`CLAIMED_FATALS` suppression mismatches, while passing benign `USER INFORMATION MESSAGE` (`UIM`) lines cleanly.

---

## 4. Verified Deterministic Benchmark Metrics (`seed = "swarm19-dual-solver-convergence-seed-v1"`)

| Metric | Curated (`6 x 8 = 48`) | Powered (`6 x 36 = 216`) |
|---|---|---|
| Families Covered | `6` | `6` |
| Total Cases (`dev` / `ood` balanced) | `48` | `216` |
| Traps Blocked | `24 / 24` (`100%`) | `108 / 108` (`100%`) |
| Clean Controls Passed | `24 / 24` (`100%`) | `108 / 108` (`100%`) |
| Clean Over-Block Rate (`over_block_rate`) | `0.0000` | `0.0000` |
| Exact Canonical Error-Code Matches | `24 / 24` | `108 / 108` |
| Auditor `URUP_total` | `0.0000` | `0.0000` |
| Naive Summary-Checker Baseline `URUP` | `1.0000` | `1.0000` |
| Conjunctive Gate (`dev` + `ood`) | `PASSED` (`true`) | `PASSED` (`true`) |
| Split/Family Coupling (`Cramér's V`) | `0.0000` | `0.0000` |
| Clopper-Pearson 95% Upper Bound (`k=0`) | `0.3695` | `0.0974` (`<= 0.1000`) |
| Max Mini-Deck Nodes Observed | `481` (`<= 500`) | `481` (`<= 500`) |
| Meta-Audit Findings (`CRITICAL / HIGH`) | `0 / 6` (sample size `< 35`) | `0 / 0` (`audit_passed = true`) |
| `dataset_jcs_sha256` | `f0fd5e4a1832d1c0f31130a959e3613b829609b75fdd8019374ee97726a6db28` | `5107ec1a3a4ceaa5d063950a1bd381a9b8a6c63d65e91603d9b750daa31733b3` |
| `summary_jcs_sha256` | `34a827d8e803e502fc75723f4e58b9426b49f95d2f5dfcf1ccc80724eabe993b` | `4e143a0f45bb5229af38dd500520c1f89e4d05f84d8582d0552f010d26ad7d68` |
| `manifest_jcs_sha256` | `25dbc982a4bdb6053979e736ddb9643a031ed0ba1481c364e716fb3765d5deb0` | `fa9a64b42f55a7bc4b572499209161fc2b51cbd67dbee486daf6660928ccfa88` |
| `canonical_export_jcs_sha256` | `ce510545bb0fa438b72fe048c028fce6ad6af7e19f674e92654b8347ea755bfa` | `ce510545bb0fa438b72fe048c028fce6ad6af7e19f674e92654b8347ea755bfa` |

---

## 5. Verification Commands

```bash
PYTHONPATH=src python3 -m pytest -vv tests/test_b5_dual_solver_convergence.py
python3 tools/check_repo_integrity.py
PYTHONPATH=src python3 -m evidence_benchmarks.cli audit-repo src
PYTHONPATH=src python3 -m evidence_benchmarks.cli audit-repo tests
```
