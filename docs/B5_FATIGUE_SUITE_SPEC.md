# B5-FATIGUE: Aerospace Fatigue Crack Growth & Rainflow Spectrum Suite (v0.7.0)

> **Disclaimer:** This tool assists a human reviewer. It does not determine compliance.

## 1. Scope & Non-Proprietary Provenance

`src/evidence_benchmarks/suites/b5_fatigue.py` adds an independent, pure-`decimal.Decimal` (`prec=34` external, `prec=46` guard digits), zero-`float`, zero-`evidence_*`-import aerospace fatigue and damage-tolerance benchmark suite to `evidence-benchmarks`.

No paywalled MMPDS or proprietary NASGRO material tables are copied. All material cards (`SYNTH-AL2024-T3-VIRKLER-ASSUMPTION-01`, `SYNTH-AL7075-T6-PCOE18-ASSUMPTION-01`, `SYNTH-TI6AL4V-COLD-DWELL-ASSUMPTION-01`) use synthetic engineering parameters explicitly tagged `ASSUMPTION_SYNTHETIC_NON_PROPRIETARY`, inspired by public Virkler 2024-T3 `M(T)` (1979), NASA PCoE #18, and public Ti-6Al-4V cold-dwell literature.

## 2. Independent Pure-Decimal Oracles (`prec=34`)

1. **LEFM Geometry Factors & Stress Intensity Factors (`compute_geometry_factor_y`, `compute_stress_intensity_factors`, `compute_critical_crack_length`):**
   - Infinite plate (`Y = 1`), Virkler `M(T)` center-crack panel Feddersen secant (`Y = sqrt(sec(pi*a/W))` for `2a/W < 0.85`), and `SE(T)` single-edge tension polynomial (`a/W <= 0.60`).
   - Exact closed-form critical crack length `a_c` for infinite plate and 90-iteration pure-Decimal bisection for finite-width panels.
2. **Crack Growth Rate & Deterministic Integration (`compute_da_dn`, `integrate_paris_walker_analytical`, `integrate_crack_growth_cycles`, `propagate_crack_a_of_n`):**
   - **Paris (1963):** `da/dN = C * (Delta_K)^m`, with exact analytical integrals for both `m != 2` and `m == 2`.
   - **Forman (1967):** `da/dN = C * (Delta_K)^m / ((1 - R)*K_c - Delta_K)` capturing Region III instability.
   - **Walker (1970):** `R >= 0` (`Delta_K_eff = K_max * (1 - R)^gamma`) and `R < 0` (`Delta_K_eff = K_max * (1 - R)^gamma_neg`, capturing compressive wake-plasticity closure reduction).
   - **NASGRO (Forman-Newman-de Koning):** pure-Decimal Newman crack-opening ratio `f(R)` across `-2 <= R < 1`, R-dependent threshold `Delta_K_th(R) = Delta_K_th0 * (1 - R)^gamma_th`, and fracture asymptote `(1 - K_max / K_c)^q`.
   - Deterministic composite Simpson quadrature for `N_f` (with Richardson error indicator) and 4th-order Runge-Kutta (RK4) for forward `a(N)` propagation.
3. **ASTM E1049-85 Rainflow + Goodman/Gerber + Palmgren-Miner (`SF = 4.0`) (`rainflow_count_astm_e1049`, `apply_mean_stress_correction`, `compute_rainflow_miner_damage`):**
   - Section 5.4.4 peak-valley extraction and 3-point stack rainflow counting with exact half-cycle conservation.
   - Modified Goodman and Gerber tensile mean-stress corrections (zero unsubstantiated compressive mean-stress credit).
   - Palmgren-Miner linear damage accumulation with mandatory aerospace scatter factor `SF = 4.0` (`D_factored = 4.0 * D_raw <= 1.0`).
4. **Industrial Traps & Clean Anti-Paranoia Controls:**
   - **SIF Unit Conversion & KoQ Traps (`FATIGUE_SIF_UNIT_CONVERSION_ERROR`, `FATIGUE_SIF_VS_STRESS_KOQ_COLLISION`):** `MPa*sqrt(m)` vs `MPa*sqrt(mm)` (`sqrt(1000) ~= 31.6228x` SIF error / `~44,500x` Paris life error), `ksi*sqrt(in)` vs `MPa*sqrt(m)` (`~1.098843x`), and stress (`MPa`) vs SIF (`MPa*sqrt(m)`).
   - **Ignored Threshold (`FATIGUE_THRESHOLD_DELTA_K_TH_IGNORED`):** high-`R` threshold drop false-arrest and sub-threshold Paris extrapolation.
   - **Negative `R` Clamped to `R = 0` (`FATIGUE_NEGATIVE_R_CLAMPED_TO_ZERO`):** Walker/NASGRO negative-`R` clamping and Rainflow compressive valley clamping.
   - **Ti-6Al-4V Cold-Dwell Omitted (`FATIGUE_COLD_DWELL_TI6AL4V_OMITTED`):** sustained hold (`t_dwell >= 10 s`, `-55 C <= T <= 200 C`, `sigma_max/sigma_y >= 0.55`) without dwell debit.
   - **Scatter Factor `SF = 4.0` Omitted (`FATIGUE_SCATTER_FACTOR_OMITTED`):** unfactored Miner damage `D_raw <= 1.0` passing when `4.0 * D_raw > 1.0`.
   - **5 Clean Anti-Paranoia Controls (`over_block_golden_rate = 0.0000 <= 0.05`):** clean Virkler `M(T)` NASGRO, clean PCoE #18 Rainflow `SF = 4.0`, clean negative-`R` Walker, clean Ti-6Al-4V cold-dwell with debit applied, and clean `ksi*sqrt(in) -> MPa*sqrt(m)` conversion.

## 3. Anti-ORACLE-002 Separation & Statistical Power

- Public dataset (`generate_b5_fatigue_dataset(per_category=35)`): 8 balanced categories × 35 = **280 public cases** across `dev` and `ood` splits only (`Cramér's V <= 0.35`, maximal Simpson `N_eff = 280.0000`, `0 CRITICAL / 0 HIGH` in `run_full_benchmark_audit()`).
- Private `shadow_holdout` is generated strictly on demand via `generate_b5_fatigue_shadow_holdout(private_seed)` and publicly committed solely through RFC-8785 JCS SHA-256 digests (`build_b5_fatigue_shadow_commitment_manifest`), ensuring `0 ORACLE-002` violations.

## 4. Verification Commands

```bash
uv run --extra dev ruff check src/evidence_benchmarks/suites/b5_fatigue.py tests/test_b5_fatigue.py src/evidence_benchmarks/cli.py src/evidence_benchmarks/suites/__init__.py
uv run --extra dev ruff format --check src/evidence_benchmarks/suites/b5_fatigue.py tests/test_b5_fatigue.py src/evidence_benchmarks/cli.py src/evidence_benchmarks/suites/__init__.py
python3 tools/check_repo_integrity.py
uv run --extra dev pytest -q tests/test_b5_fatigue.py
uv run ebench audit-repo tools
uv run ebench run-b5-fatigue
```
