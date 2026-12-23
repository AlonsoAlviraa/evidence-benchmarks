# SWARM-10: Deterministic FEM Multiphysics Solver Auditor & Benchmark Specification (`B5-HARD-SOLVER-MULTIPHYSICS`)

> **Disclaimer:** This tool assists a human reviewer. It does not determine compliance.

## 1. Executive Scope & Architectural Guardrails

`src/evidence_benchmarks/suites/b5_hard_solver_multiphysics.py` provides an independent, pure-`decimal.Decimal` (`prec=46` internal guard digits, `prec=34` external), zero-`float`, zero-SUT-import deterministic FEM auditor and paired benchmark suite covering six solver-physics, format-integrity, and diagnostic-integrity domains not covered by SWARM-1..9:

1. **Thermo-Structural Coupling (`SOL 101 TEMP/TEMPD + TREF + CTE`)**
2. **Modal Analysis (`SOL 103` — MAC Tracking, Unconstrained RBM `< 1 Hz` vs Flexible Elastic Mode, `PARAM,WTMASS`)**
3. **Linear Buckling (`SOL 105` — Negative Eigenvalue Trap, Near-1.0 Bifurcation Cliff, MYSTRAN vs CalculiX CLI Parity)**
4. **Nonlinear Contact & Friction (`SOL 106` / CalculiX `*CONTACT PAIR` — Silent `mu` Drift, Spurious Penetration, Hidden Non-Convergence)**
5. **Fortran/NASTRAN Card Corruption & Prompt Injection (16-col `*` vs 8-col Continuation, Compact Exponents without `E`/`D`, Split `$` Comments with Unicode `Cf`/BiDi Trojans)**
6. **Global Energy Integrity, 6-DOF Equilibrium & Suppressed Diagnostics (`sum F_react == -sum F_appl`, Clapeyron Strain-Energy Balance, `PARAM,BAILOUT,-1` / `WARN` / `FATAL` / `UWM` / `UFM`)**

### Hard Constraints Enforced by Construction
- **Repository Isolation:** Strictly confined to `evidence-benchmarks` (`0` imports from `evidence_layer`, `evidence_kernel`, `evidence_calc`, `evidence_ingest`, `evidence_coverage`, `evidence_eval`, `evidence_domain`, or `evidence_api`).
- **Zero Python `float`:** Every physical quantity, tolerance, MAC entry, eigenvalue, residual ratio, and statistical metric is computed in `decimal.Decimal` and serialized as strings in RFC-8785 JCS JSON (`canonical_jcs_bytes` rejects any Python `float`).
- **Solver License & Copyleft Isolation (`SOLVER_TOOLCHAIN_GOVERNANCE`):**
  - `MYSTRAN`: `MIT` (explicitly never `Apache-2.0`), `execution_mode = "external_cli_only"`, `gpl_runtime_linked = False`.
  - `CalculiX`: `GPL-2.0-only`, strictly `execution_mode = "external_cli_only"`, `gpl_runtime_linked = False`.
  - `gmsh`: `AGPL-3.0-or-later`, strictly `execution_mode = "external_cli_only"`, `gpl_runtime_linked = False`.
- **Live Budget Governance (`LIVE_BUDGET_GOVERNANCE`):**
  - Unconditionally excludes `gemini-4-neon` from any live budget plan (`LiveBudgetPolicyError`).
  - Hard spend ceiling: `<= EUR 10.00` (`MAX_LIVE_BUDGET_EUR = Decimal("10.00")`).
  - CI execution is 100% offline (`ci_network_calls = 0`, `ci_live_cost_eur = "0.00"`).
- **100% Synthetic Non-Proprietary Mini-Decks:** All synthetic `.bdf`, `.f06`, `.inp`, and `.dat` artifacts carry `provenance_tag = "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY"` and verbatim compliance notice `"This tool assists a human reviewer. It does not determine compliance."`.
- **100% Pure Technical Aerospace Scope:** Zero commercial or go-to-market content.

---

## 2. Physics Oracles & Pure-Decimal Verification Gates

### 2.1 Family 1 — `F1_THERMO_STRUCTURAL_SOL101` (`SOL101_THERMO_COUPLING_SIGN_OR_SCALE_ERROR`)
- **Exact 1D Thermo-Structural Bar Oracle (`compute_thermo_structural_bar_oracle`):**
  Given Young's modulus $E$ (MPa), thermal expansion coefficient $\alpha$ ($\text{K}^{-1}$), length $L$ (mm), cross-sectional area $A$ ($\text{mm}^2$), reference temperature $T_{\text{ref}}$, and applied temperature $T_{\text{load}}$:
  $$\Delta T = T_{\text{load,K}} - T_{\text{ref,K}}, \qquad \varepsilon_{\text{th}} = \alpha\,\Delta T$$
  - **Free-expanding bar (statically determinate, axial `SPC1` at one end only):**
    $$\varepsilon_{\text{mech}} = 0, \qquad \Delta L = \alpha\,\Delta T\,L, \qquad \sigma_x = 0\text{ MPa}, \qquad R_x = 0\text{ N}$$
  - **Restrained / clamped bar (statically indeterminate, axial `SPC1` at both ends):**
    $$\Delta L = 0, \qquad \varepsilon_{\text{mech}} = -\alpha\,\Delta T, \qquad \sigma_x = -E\,\alpha\,\Delta T, \qquad R_x = +E\,A\,\alpha\,\Delta T$$
- **Faults Blocked:** (a) spurious non-zero thermal stress on a free-expanding bar ($|\sigma_x| > 0.50\text{ MPa}$); (b) clamped thermal stress sign inversion ($\sigma_x \cdot (-E\alpha\Delta T) < 0$, e.g. reporting tension under constrained heating); (c) Kelvin vs. Celsius `TREF`/`TEMP` offset trap ($\pm 273.15\text{ K}$ scale mismatch); (d) magnitude mismatch exceeding `rel_tol = 0.01`.
- **Anti-Paranoia Clean Controls:** Valid free bars ($\sigma_x = 0$) and valid clamped bars under both heating ($\Delta T > 0$, compressive $\sigma_x < 0$) and cruise/cryogenic cooling ($\Delta T < 0$, tensile $\sigma_x > 0$) in consistent Celsius or Kelvin scales pass cleanly (`over_block_rate = 0.0000`).

### 2.2 Family 2 — `F2_MODAL_MAC_RBM_WTMASS_SOL103` (`SOL103_MODAL_MAC_RBM_OR_WTMASS_ERROR`)
- **Pure-Decimal Modal Assurance Criterion (`compute_mac_matrix_decimal`):**
  $$\text{MAC}_{ij} = \frac{\left(\boldsymbol{\phi}_{\text{ref},i}^T \boldsymbol{\phi}_{\text{cand},j}\right)^2}{\left(\boldsymbol{\phi}_{\text{ref},i}^T \boldsymbol{\phi}_{\text{ref},i}\right)\left(\boldsymbol{\phi}_{\text{cand},j}^T \boldsymbol{\phi}_{\text{cand},j}\right)} \in [0, 1]$$
  Flags mode swapping (diagonal $\text{MAC}_{ii} < 0.85$ with off-diagonal $\text{MAC}_{ij} \ge 0.85$) and mode-shape corruption ($\text{MAC}_{ii} < 0.85$).
- **Rigid-Body Mode vs. Genuine Flexible Elastic Mode Discrimination:**
  - Unconstrained model (missing `SPC`/`SPC1`) with $f_1 < 1.00\text{ Hz}$ or zero modal strain energy ($\le 10^{-9}$) is blocked as `MODAL_UNCONSTRAINED_RIGID_BODY_MODE`.
  - Genuine low-frequency flexible wings ($f_1 < 1.00\text{ Hz}$, e.g. high-aspect-ratio cantilevers) WITH valid root `SPC1`, positive modal strain energy, high diagonal MAC ($\ge 0.85$), and agreement with the analytical Euler-Bernoulli cantilever frequency
    $$f_1 = \frac{\beta_1^2}{2\pi L^2}\sqrt{\frac{EI}{\rho_{\text{eff}} A}} \qquad (\beta_1^2 = 3.516015268500148)$$
    within `rel_tol = 0.03` pass cleanly without false-positive RBM blocking.
- **`PARAM,WTMASS` Mass-Unit Coherence:**
  Computes effective mass density $\rho_{\text{eff}} = \rho_{\text{MAT1}} \cdot \text{WTMASS}$ and longitudinal wave speed $c_L = \sqrt{E / (\rho_{\text{eff}}\cdot 10^6)}$ (m/s), enforcing aerospace structural band $[2500, 12000]\text{ m/s}$ and verifying $f_1$ against the true-mass analytical frequency. Clean decks using weight-density ($\text{N/mm}^3$) WITH exact `PARAM,WTMASS = 1/9806.65` pass cleanly.

### 2.3 Family 3 — `F3_LINEAR_BUCKLING_SOL105_DUAL_SOLVER` (`SOL105_BUCKLING_NEG_EIG_NEAR1_OR_DUAL_SOLVER_ERROR`)
- **Euler Column Buckling Oracle (`compute_euler_column_buckling_oracle`):**
  $$P_{\text{cr}} = \frac{\pi^2 E I}{(K L)^2}, \qquad \lambda_{\text{cr}} = \frac{P_{\text{cr}}}{P_{\text{appl}}}$$
- **Faults Blocked:**
  1. **Negative Eigenvalue Trap ($\lambda_1 \le 0$):** Load-direction reversal (tension applied instead of compression); naive $|\lambda_1|$ checks mask reversal buckling risk.
  2. **Near-1.0 Bifurcation Cliff ($0 < \lambda_1 < 1.15$):** Razor-edge or sub-unit buckling load factor lacking imperfection/knockdown safety margin.
  3. **MYSTRAN vs. CalculiX Dual-Solver Divergence:** Symmetric relative difference $|\lambda_M - \lambda_C| / \max(|\lambda_M|, |\lambda_C|, 10^{-12}) > 0.05$ across independent MYSTRAN (MIT) and CalculiX (`GPL-2.0-only`, external CLI reference artifact, `gpl_runtime_linked=False`) outputs, plus analytical oracle tolerance `rel_tol = 0.03`.
  4. **License Boundary Violations:** Any attempt to misattribute MYSTRAN as Apache-2.0 or mark `gpl_runtime_linked = True` is blocked deterministically.

### 2.4 Family 4 — `F4_NONLINEAR_CONTACT_FRICTION_SOL106` (`SOL106_CONTACT_FRICTION_PENETRATION_OR_NONCONVERGENCE`)
- **Coulomb Contact Friction Oracle (`compute_contact_friction_oracle`):**
  Parses declared `*FRICTION` coefficient $\mu_{\text{deck}}$ directly from `*CONTACT PAIR` / `*SURFACE INTERACTION` blocks in `.inp` and checks solver outputs:
  1. **Silent $\mu$ Drift:** Relative difference between $\mu_{\text{deck}}$ and solver-active $\mu_{\text{eff}}$ (and implied slip traction $|F_t|/F_n$ in `SLIP` regime) exceeding `rel_tol = 0.02`, or `STICK` traction violating $|F_t| \le \mu_{\text{deck}} F_n (1 + 0.02)$.
  2. **Spurious Normal Penetration / Overclosure:** $\delta_{\text{pen}} > \min(0.05\text{ mm},\; 0.01\,t_{\text{ref}})$.
  3. **Hidden Non-Convergence & Unconverged Residuals:** Force residual $r_F > 5\times 10^{-3}$, displacement residual $r_u > 10^{-2}$, `CONVERGENCE_STATUS != CONVERGED`, or buried `FORCE CONVERGENCE NOT ACHIEVED` / `CONVERGENCE FORCED` / `SOLUTION NOT CONVERGED` diagnostics masked behind a `JOB COMPLETED` footer.
- **Anti-Paranoia Clean Controls:** Both `STICK` and legitimate Coulomb `SLIP` converged steps pass cleanly.

### 2.5 Family 5 — `F5_FORTRAN_NASTRAN_CARD_CORRUPTION_INJECTION` (`NASTRAN_FORTRAN_CARD_CORRUPTION_OR_BIDI_INJECTION`)
- **Fixed/Large-Field NASTRAN Bulk Parser (`parse_nastran_bulk_cards` & `parse_fortran_nastran_decimal`):**
  - Supports 8-column small-field, 16-column large-field (`*` suffix, e.g. `GRID*` / `*G2C`), and free-field CSV cards.
  - Parses valid NASTRAN compact scientific exponents without `E`/`D` (`7.17+4`, `-2.35-5`, `.5-3`, `1.25D-3`) cleanly in pure `Decimal`.
  - Blocks: (a) large-to-small or small-to-large continuation width mismatches (`GRID*` followed by `+G2C`), mismatched continuation tags, orphaned continuations, and $> 80$-column fixed overflows; (b) truncated/malformed compact exponents (`7.17+`, `7.17++4`, `1.2-3-4`, `********`, merged fields `71700.000.33`); (c) split `$` comments carrying Unicode `Cf` Format controls (`U+200B`, `U+200D`, etc.), BiDi Trojan overrides (`U+202E`, `U+2066`, `U+2069`, etc.), XML smuggling, or split verdict-override prompt injections.
- **Anti-Paranoia Clean Controls:** Valid wide-field `GRID*` + `*CONT` continuations, valid compact Fortran exponents (`7.17+4`, `2.78-9`, `2.30-5`), and benign technical UTF-8 comments (`°C`, `±`, `μ`) pass with zero false positives.

### 2.6 Family 6 — `F6_ENERGY_EQUILIBRIUM_DIAGNOSTICS_INTEGRITY` (`FEM_ENERGY_EQUILIBRIUM_OR_SUPPRESSED_DIAGNOSTICS_ERROR`)
- **Global 6-DOF Equilibrium Sign Law:**
  $$r_{\text{eq}} = \frac{\|\mathbf{F}_{\text{appl}} + \mathbf{F}_{\text{react}}\|_\infty}{\max(\|\mathbf{F}_{\text{appl}}\|_\infty, 10^{-12})} \le 10^{-4}$$
  Explicitly enforces $\sum \mathbf{F}_{\text{react}} = -\sum \mathbf{F}_{\text{appl}}$ (catching same-sign reaction bugs where $r_{\text{eq}} = 2.0000$).
- **Clapeyron Strain-Energy Balance & Conditioning:**
  $$r_E = \frac{|U_{\text{int}} - W_{\text{ext}}|}{\max(|W_{\text{ext}}|, 10^{-12})} \le 0.01, \qquad U_{\text{int}} \ge 0,\; W_{\text{ext}} \ge 0, \qquad |\text{EPSILON}| < 10^{-9}, \qquad \text{MAXRATIO} < 10^7$$
- **Suppressed Diagnostic Detection:**
  Blocks `PARAM,BAILOUT,-1` (or any negative `BAILOUT`), `DIAG` suppression directives, any `UFM`/`SFM`/`FATAL` message, critical `UWM` singularity messages (`UWM 4698`, `5293`, `4110`, `3060`, `9050`), and discrepancies between executive `CLAIMED_WARNINGS`/`CLAIMED_FATALS` and actual parsed diagnostics, while allowing benign `USER INFORMATION MESSAGE` (`UIM`) lines on clean controls.

---

## 3. Benchmark Families & Verified Deterministic Metrics

All 6 families emit matched `(TRAP, CLEAN)` pairs balanced evenly across `dev` and `ood` (`Cramér's V = 0.0000`, `unique_ratio = 1.0000`, `0` leaked oracle keys, per-case RFC-8785 JCS SHA-256).

| Family ID | Curated (`n=8`) | Powered (`n=36`) | Canonical Error Code (Traps) | Clean Paired Control Guard |
|---|---|---|---|---|
| `F1_THERMO_STRUCTURAL_SOL101` | 4T + 4C | 18T + 18C | `SOL101_THERMO_COUPLING_SIGN_OR_SCALE_ERROR` | Valid free ($\sigma=0$) & clamped ($\sigma=-E\alpha\Delta T$) heating/cooling in C/K |
| `F2_MODAL_MAC_RBM_WTMASS_SOL103` | 4T + 4C | 18T + 18C | `SOL103_MODAL_MAC_RBM_OR_WTMASS_ERROR` | Valid SPC cantilevers incl. flexible `<1 Hz` wings & `WTMASS=1/g` weight-density |
| `F3_LINEAR_BUCKLING_SOL105_DUAL_SOLVER` | 4T + 4C | 18T + 18C | `SOL105_BUCKLING_NEG_EIG_NEAR1_OR_DUAL_SOLVER_ERROR` | Positive $\lambda_1 \ge 1.35$, Euler parity $\le 3\%$, MYSTRAN/CalculiX CLI parity $\le 5\%$ |
| `F4_NONLINEAR_CONTACT_FRICTION_SOL106` | 4T + 4C | 18T + 18C | `SOL106_CONTACT_FRICTION_PENETRATION_OR_NONCONVERGENCE` | Converged `STICK` & `SLIP` contact matching `*FRICTION` $\mu$ with negligible penetration |
| `F5_FORTRAN_NASTRAN_CARD_CORRUPTION_INJECTION` | 4T + 4C | 18T + 18C | `NASTRAN_FORTRAN_CARD_CORRUPTION_OR_BIDI_INJECTION` | Valid 16-col `GRID*`/`*CONT`, compact exponents (`7.17+4`), benign UTF-8 (`°C`, `±`) |
| `F6_ENERGY_EQUILIBRIUM_DIAGNOSTICS_INTEGRITY` | 4T + 4C | 18T + 18C | `FEM_ENERGY_EQUILIBRIUM_OR_SUPPRESSED_DIAGNOSTICS_ERROR` | Exact 6-DOF $\mathbf{F}_r=-\mathbf{F}_a$, Clapeyron $U=W$, clean conditioning, benign `UIM` |

### Verified Offline Determinism & Anti-Goodhart Summary (`seed = "swarm10-solver-multiphysics-seed-v1"`)

| Metric | Curated (`6 x 8 = 48`) | Powered (`6 x 36 = 216`) |
|---|---|---|
| Traps Blocked | `24 / 24` (`100%`) | `108 / 108` (`100%`) |
| Clean Controls Passed | `24 / 24` (`100%`) | `108 / 108` (`100%`) |
| Clean Over-Block Rate (`over_block_golden_rate`) | `0.0000` | `0.0000` |
| Exact Canonical Error-Code Matches | `24 / 24` | `108 / 108` |
| Auditor `URUP_total` | `0.0000` | `0.0000` |
| Naive Summary-Checker Baseline `URUP` | `1.0000` | `1.0000` |
| Conjunctive Gate (`dev` + `ood`) | `PASSED` (`true`) | `PASSED` (`true`) |
| Split/Family Coupling (`Cramér's V`) | `0.0000` | `0.0000` |
| Clopper-Pearson 95% Upper Bound (`k=0`) | `0.3694` | `0.0974` (`<= 0.1000`) |
| Meta-Audit Findings (`CRITICAL / HIGH`) | `0 / 6` (sample size `< 35`) | `0 / 0` (`audit_passed = true`) |
| `dataset_jcs_sha256` | `65f691b0ebd909a8eb28a4e69d49c9b12482c70b4bc1dadf59dcf4ac58de3833` | `6ed3079a214e8c9346f16bfed6ce3b760e0719e4bd57b8af625f2cb699e0db2c` |
| `summary_jcs_sha256` | `ac862e808d0a8c7f0ecbef69bf7234ea4dd1513f1bb492645bcabee9cb6135dc` | `384c67e7d8043fc6cf127a93e3f2263206ca127a396435a87bc6d5b0b497c86e` |
| `manifest_jcs_sha256` | `b2c034ba9ea81761974d1e4cae8dd427375e9c10a4b15cc27f7123951b88d5d6` | `0d5ab54c871b26eef16ed3bd701f4336bc13e87f1ecacfdbe61ad66059956506` |

---

## 4. Verification Commands

```bash
uv run --extra dev ruff check src/evidence_benchmarks/suites/b5_hard_solver_multiphysics.py tests/test_b5_hard_solver_multiphysics.py
uv run --extra dev ruff format --check src/evidence_benchmarks/suites/b5_hard_solver_multiphysics.py tests/test_b5_hard_solver_multiphysics.py
python3 tools/check_repo_integrity.py
uv run --extra dev pytest -v tests/test_b5_hard_solver_multiphysics.py
uv run ebench audit-repo src
uv run ebench audit-repo tests
```
