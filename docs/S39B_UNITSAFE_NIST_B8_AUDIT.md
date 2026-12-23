# S39-B Technical Audit Report: Extended Pure-Decimal UnitSafe / NIST SP 811 B.8 + ISO 80000 KoQ Fuzzer (`evidence-benchmarks`)

> **Mandatory Notice:** This tool assists a human reviewer. It does not determine compliance.

- **Sprint / Workstream:** S39-B — Extended UnitSafe / NIST SP 811 Appendix B.8 + ISO 80000 Kind-of-Quantity (KoQ) Metamorphic Fuzzer
- **Target Repository:** `evidence-benchmarks` (compatible with base `v0.5.2` commit `3e16b6d` and current `v0.7.0` tree; strictly additive, zero modifications to `evidence-layer`)
- **Delivered Files:**
  - `src/evidence_benchmarks/suites/b5_units_nist_fuzzer.py`
  - `tests/test_b5_units_nist_fuzzer.py`
  - `docs/S39B_UNITSAFE_NIST_B8_AUDIT.md`
  - Bundle & Integrity Digests: `evidence_benchmarks_s39b_units_fuzzer_bundle.zip` + `SHA256SUMS.txt` (internal archive manifest & `evidence_benchmarks_s39b_units_fuzzer_SHA256SUMS.txt`)
- **Hard Architectural Invariants Verified:**
  - **Zero `float` in `src/` and JSON exports:** 50-digit `decimal.Decimal` (`ROUND_HALF_EVEN`) with isolated context; `canonical_jcs_bytes` enforces zero JSON floats.
  - **Strict SUT decoupling:** Zero imports from `evidence_layer`, `evidence_calc`, `evidence_eval`, `evidence_kernel`, `evidence_coverage`, `evidence_domain`, `evidence_ingest`, or `evidence_api`.
  - **Zero network in CI:** Zero network library imports (`urllib`, `http`, `socket`, `requests`, `httpx`, `aiohttp`); 100% deterministic offline execution.

---

## 1. Evidence Epistemology & Separation

All findings in this report are partitioned into three explicit tiers:

1. **(a) Deterministic Python / Hypothesis / Evaluator-Verified Results:** Direct execution outputs from `b5_units_nist_fuzzer.py`, `tests/test_b5_units_nist_fuzzer.py`, `tests/test_isq_units.py`, `ruff`, `tools/check_repo_integrity.py`, and `evidence_benchmarks.cli audit-repo` in the sandbox.
2. **(b) Verified Public Standards & S37 Benchmark Metadata:**
   - **NIST SP 811 & Appendix B.8** (exact international definitions: `1 in = 0.0254 m`, `1 ft = 0.3048 m`, `1 lb_av = 0.45359237 kg`, `1 g_0 = 9.80665 m/s^2`, `1 cal_IT = 4.1868 J`, `1 cal_th = 4.184 J`, `1 gal_US = 231 in^3`, `1 bbl_us_liq = 31.5 gal_US`, `1 bbl_oil = 42 gal_US`, `1 bbl_us_dry = 7056 in^3`, Section 5.2 CGS-Gaussian correspondence $\hat{=}$).
   - **ISO 80000-1/3/4/5/6/7/9/10** (Kind-of-Quantity separation across mechanics, thermodynamics, electromagnetism, photometry, physical chemistry, and atomic physics) and **IAU 2012 Resolution B2** (`1 au = 149597870700 m`).
   - **S37 External Public Evidence (`external_public_latest.json` summary as pinned in Sprint 38/39 records):** UnitSafe `24` mismatches (`20` unique tokens) + `16` unparsed (`13` unique tokens); NIST B.8 `7` disagrees (`4` unique pairs: `Btu>J`, `bbl>L`, `kcal>J`, `lb>kg`); `6/6` ISO 80000 KoQ collisions (`N*m/J`, `MPa/MJ/m^3`, `rad/s/Hz`, `Hz/1/s`, `m/m/1`, `rad/sr`). *(Note: raw `external_public_latest.json` is not stored inside the `evidence-benchmarks` repository; every unique S37 token and pair was audited against the independent pure-Decimal oracle.)*
3. **(c) Engineering Recommendations Requiring Downstream Validation:** Guidance for integrating strict `lb` disambiguation, card-level unit policy gates, and CGS-SI explicit correspondence approval on real industrial certification models (where human CVE/DER retains sole authority).

---

## 2. NIST SP 811 / Appendix B.8 Exact Pure-Decimal Factors & Homonym Resolution

All 4 unique NIST SP 811 B.8 disagreement pairs from S37 (`7` total rows) stem from multi-definition unit homonyms rather than floating-point drift. Table 1 documents the exact 50-digit `Decimal` factors implemented in `b5_units_nist_fuzzer.py` and the ambiguity blocking policy.

| S37 Pair | Bare Token Policy | Disambiguated Symbol | Exact Pure-Decimal Factor to SI | Relative Spread vs Primary (%) | Aerospace Hazard |
|---|---|---|---|---:|---|
| `Btu>J` | **BLOCKED** (`AMBIGUOUS_HOMONYM_BTU`) | `Btu_IT` / `Btu_th` / `Btu_ISO` | `1055.05585262 J` / `1054.3502644888... J` (`1054.350 J` NIST B.8) / `1055.056 J` | `-0.0669%` (`th` vs `IT`); up to `0.44%` (`39F` vs `th`) | ECS heat-exchanger / propulsion thermodynamics |
| `bbl>L` | **BLOCKED** (`AMBIGUOUS_HOMONYM_BBL`) | `bbl_us_liq` / `bbl_oil` / `bbl_us_dry` | `119.240471196 L` (`31.5 US gal`) / `158.987294928 L` (`42 US gal`) / `115.627123584 L` (`7056 in^3`) | **`+33.3333%`** (`bbl_oil` vs `bbl_us_liq`) | Catastrophic Jet-A / SAF fuel volume & W&B error |
| `kcal>J` | **BLOCKED** (`AMBIGUOUS_HOMONYM_KCAL`) | `kcal_IT` / `kcal_th` / `kcal_mean` | `4186.8 J` / `4184 J` / `4190.02 J` | `+0.0669%` (`IT` vs `th`); `+0.1439%` (`mean` vs `th`) | Combustion / cure thermochemistry |
| `lb>kg` | Exact avoirdupois default (`0.45359237 kg`); optional `strict_lb_disambiguation=True` blocks bare `lb` (`AMBIGUOUS_HOMONYM_LB`) | `lb_av`, `lbm`, `lb` vs `lb_troy` | `0.45359237 kg` (exact) vs `0.3732417216 kg` (exact `5760/7000 * 0.45359237`) | **`-17.7143%`** (`lb_troy` vs `lb_av`) | Aircraft weight & balance / structural load mass error |

Additionally, the S37 aerospace unparsed tokens are resolved with exact pure-Decimal factors:
- `m H₂O` / `m H2O`: `9806.65 Pa` exact (`koq="stress"`, KoQ-blocked against `J/m^3`).
- `°F/1000ft` / `degF/1000ft`: `(5/9) / (1000 * 0.3048) K/m = 1.822688830562846310877806940799... K/km` (`koq="temperature_gradient"`, strictly non-offset).

---

## 3. Coverage of All S37 UnitSafe Families & Safety Firewall

`EXTENDED_UNIT_REGISTRY` registers **171 units** across **23 physical families** (`1,122` valid ordered convertible pairs sharing both unit system and ISO 80000 Kind-of-Quantity), plus **24 explicitly blocked tokens** in `BLOCKED_UNIT_TOKENS`:

1. **Angular Family (`angular` — plane angle vs solid angle strictly separated):**
   - Plane angle (`koq="plane_angle"`): `rad`, `mrad`, `urad` (`µrad`), `deg` (`°`), `arcmin`, `arcsec`, `gon`, `rev`. Verified `1 deg = 60 arcmin = 3600 arcsec` and `1 rad = 10^6 urad`.
   - Solid angle (`koq="solid_angle"`): `sr`, `msr`, `deg^2` (`deg²`), `arcmin^2`, `arcsec^2`. Verified `1 sr = (180/pi)^2 deg^2 = 3282.806350... deg^2`.
2. **Photometric Family (`photometric` — ISO 80000-7 KoQ-separated):**
   - Luminous intensity (`cd`, `mcd`, `kcd`, `koq="luminous_intensity"`) strictly isolated from luminous flux (`lm`, `mlm`, `klm`, `koq="luminous_flux"`).
   - Illuminance (`lux`, `lm/m^2`, `klux`, `mlux`, `phot`, `lm/ft^2`, `foot_candle`, `koq="illuminance"`) strictly isolated from luminance (`cd/m^2`, `kcd/m^2`, `cd/cm^2`, `foot_lambert`, `koq="luminance"`).
   - Luminous efficacy (`lm/W`, `klm/W`, `mlm/W`, `koq="luminous_efficacy"`).
   - S37 Pint prefix-concatenation bugs `fL` (femtoliter) and `fc` (femtospeed_of_light) are **strictly blocked** (`AMBIGUOUS_PINT_PREFIX_BUG`); explicit `foot_lambert` and `foot_candle` are supported safely.
3. **Molar & Catalytic Family (`molar` — ISO 80000-9):**
   - Amount of substance (`mol`, `mmol`, `umol`, `kmol`), molar energy (`J/mol`, `kJ/mol`, `MJ/mol`, `cal_th/mol`, `kcal_th/mol`, `kcal_IT/mol`), catalytic activity (`kat`, `mkat`, `ukat`, `nkat`), and catalytic activity concentration (`kat/m^3`, `kat/L`, `mkat/L`, `ukat/L`, `nkat/L`).
4. **Magnetic Family (`magnetic_si` & `magnetic_cgs` — NIST SP 811 Section 5.2 Boundary):**
   - SI electromagnetism: `T`, `mT`, `uT`, `nT` (`magnetic_flux_density`); `Wb`, `mWb`, `uWb`, `nWb` (`magnetic_flux`); `A/m`, `kA/m`, `mA/m` (`magnetic_field_strength`).
   - CGS-Gaussian: `G`, `mG`, `kG` (`cgs_magnetic_flux_density`, `1 G = 1000 mG` exact) and `Mx`, `kMx` (`cgs_magnetic_flux`, `1 kMx = 1000 Mx` exact).
   - **Strict Default Boundary:** Cross-system conversions (`G`/`mG` <-> `T`/`nT`, `Mx` <-> `Wb`) are **blocked by default** (`CGS_SI_EM_SYSTEM_MISMATCH`) because CGS-Gaussian units carry half-integer mechanical SI exponents (`M^(1/2) L^(-1/2) T^(-1)` and `M^(1/2) L^(3/2) T^(-1)`).
   - **Explicit NIST SP 811 Correspondence API:** `convert_cgs_magnetic_correspondence(..., acknowledge_cgs_si_correspondence=True)` computes exact NIST SP 811 $\hat{=}$ factors (`1 G ^= 1e-4 T`, `1 mG ^= 100 nT`, `1 Mx ^= 1e-8 Wb`) and stamps `correspondence_not_equality=True`.
5. **Gram vs `g-force` Guard (`AMBIGUOUS_G_GRAM_VS_G_FORCE`):**
   - Bare `g` is strictly SI `gram` (`0.001 kg`, mass). Standard gravity acceleration uses explicit `g_force` / `g_0` (`9.80665 m/s^2`). Any conversion pairing `g` with `g_force`, `g_0`, `m/s^2`, `g_limit`, or `g_ultimate` (or `g_force` with `kg`) is blocked with `AMBIGUOUS_G_GRAM_VS_G_FORCE`.
6. **S37 Pint Collisions, Gauge Pressure & Non-Aerospace Tokens:**
   - Blocked (`AMBIGUOUS_PINT_PREFIX_BUG` / `AMBIGUOUS_PINT_CONSTANT_SHADOWING`): `fL`, `fc`, `units/h`, `R`, `AU` (while lowercase IAU `au` remains exact length).
   - Blocked (`DATUM_DEPENDENT_GAUGE_PRESSURE`): `psig`, `psia`, `barg`, `bara`.
   - Blocked (`CLINICAL_OR_NON_SI_ABSTAIN`): `Gy(RBE)`, `mg/kg/dose`, `photons/m^2`, `IU`, `Osm/kg`, `mOsm/L`, `mEq/h`, `M_sun` (`M☉`).

---

## 4. ISO 80000 Kind-of-Quantity (KoQ) Collision Verification (6/6 S37 + 12 Extended)

Every one of the **6 S37 canonical ISO 80000 KoQ pairs** (plus 12 extended aerospace/photometric KoQ pairs = **18/18 total**, tested in both forward and reverse directions under Hypothesis fuzzing) is deterministically blocked with `ISO80000_KOQ_COLLISION`:

| # | Pair (`u1` vs `u2`) | Shared SI Base Dim `(L,M,T,I,Θ,N,J)` | Blocked KoQs | Core `isq_units` | Extended `b5_units_nist_fuzzer` |
|---:|---|---|---|---|---|
| 1 | `N*m` vs `J` | `(2, 1, -2, 0, 0, 0, 0)` | `torque` vs `energy` | Blocked | Blocked (`ISO80000_KOQ_COLLISION`) |
| 2 | `MPa` vs `MJ/m^3` | `(-1, 1, -2, 0, 0, 0, 0)` | `stress` vs `energy_density` | Blocked | Blocked (`ISO80000_KOQ_COLLISION`) |
| 3 | `rad/s` vs `Hz` | `(0, 0, -1, 0, 0, 0, 0)` | `angular_velocity` vs `frequency` | Blocked | Blocked (`ISO80000_KOQ_COLLISION`) |
| 4 | `Hz` vs `1/s` | `(0, 0, -1, 0, 0, 0, 0)` | `frequency` vs `rate` | Blocked | Blocked (`ISO80000_KOQ_COLLISION`) |
| 5 | `m/m` vs `1` | `(0, 0, 0, 0, 0, 0, 0)` | `strain` vs `dimensionless` | Blocked | Blocked (`ISO80000_KOQ_COLLISION`) |
| 6 | `rad` vs `sr` | `(0, 0, 0, 0, 0, 0, 0)` | `plane_angle` vs `solid_angle` | Blocked | Blocked (`ISO80000_KOQ_COLLISION`) |
| 7–18 | `g_limit/g_ultimate`, `cd/m^2/lux`, `cd/m^2/lm/m^2`, `cd/lm`, `rad/1`, `sr/1`, `rad/m/m`, `deg^2/1`, `Hz/Bq`, `N*m/Btu_IT`, `N*m/kcal_IT`, `m H2O/J/m^3` | Identical SI dim within each pair | Distinct ISO 80000 KoQs | N/A (extended) | **12/12 Blocked** (`ISO80000_KOQ_COLLISION`) |

---

## 5. Verification Results (Deterministic Tool Outputs)

All verification checks were executed offline inside `evidence-benchmarks` (Python `3.12.16`, `pytest 9.2.0`, `hypothesis 6.177.3`, `ruff 0.17.8`):

| Check | Command | Verified Outcome |
|---|---|---|
| Ruff Lint | `ruff check src/evidence_benchmarks/suites/b5_units_nist_fuzzer.py tests/test_b5_units_nist_fuzzer.py` | **PASS** (`All checks passed!`) |
| Ruff Format | `ruff format --check src/evidence_benchmarks/suites/b5_units_nist_fuzzer.py tests/test_b5_units_nist_fuzzer.py` | **PASS** (`2 files already formatted`) |
| Static Zero-Float & SUT Decoupling | `python3 tools/check_repo_integrity.py` | **PASS** (`OK: zero-float and strict SUT-decoupling verified across src/ and scripts/.`) |
| Static Repo Audit (`tools`) | `PYTHONPATH=src python3 -m evidence_benchmarks.cli audit-repo tools` | **PASS** (`critical_count: 0`, `total_findings: 0`) |
| Static Repo Audit (`suites`) | `PYTHONPATH=src python3 -m evidence_benchmarks.cli audit-repo src/evidence_benchmarks/suites` | **PASS** (`critical_count: 0`, `total_findings: 0`) |
| S39-B + Core Metrology & Integrity Pytest | `PYTHONPATH=src pytest -v tests/test_b5_units_nist_fuzzer.py tests/test_isq_units.py tests/test_integrity_auditor.py tests/test_decimal_stats.py tests/test_provenance.py tests/test_suites_b1_b4.py` | **PASS** (`75 passed in 22.31s`; `48/48` in `test_b5_units_nist_fuzzer.py`) |
| Powered Meta-Audit (`run_b5_units_nist_fuzzer_suite`) | `per_category=35` across 6 categories (`210` total cases, `105` clean controls) | **PASS** (`audit_passed=true`, `audit_critical_count=0`, `audit_high_count=0`, `all_oracles_consistent=true`, `dataset_jcs_sha256=1da7d82d67c25612d4ef7e10f575290e2b730c4c0bfbb16ef239dabfe1580580`, `audit_report_sha256=4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945`) |

> **Workspace Context Note (Pre-Existing Unrelated Files):** Running repo-wide `ruff check .` surfaces 9 pre-existing lint issues in unrelated S38 files (`paired_regression_diff.py`, `s38_live_campaign.py`, `test_s38_live_campaign_and_diff.py`), and running repo-wide `pytest -q` surfaces 5 failures exclusively in two unrelated concurrent sprint files (`tests/test_b5_fatigue.py` and `tests/test_b5_fem_v2_parity.py`). Those files were intentionally left untouched to preserve strict S39-B file ownership.

---

## 6. Engineering Recommendations Requiring Downstream Validation

1. **Card-Schema Disambiguation Enforcement:** Production aerospace thermal, fuel/W&B, and avionics calculation cards should enforce `strict_lb_disambiguation=True` alongside the default bare `Btu`/`kcal`/`bbl` blocks so engineering inputs explicitly declare `lb_av`/`lbm`, `Btu_IT`/`Btu_th`, and `bbl_oil`/`L`.
2. **Photometric & CGS Review Gate:** Cockpit avionics luminance (`cd/m^2`, `foot_lambert`) vs cabin illuminance (`lux`, `foot_candle`) and EMC magnetometer CGS data (`G`, `mG`, `Mx`) should pass through explicit human-reviewed unit-contract conversion records prior to entering structural or systems stress reports.
3. **Refresh of External Public Snapshot:** Upon merging into a checkout containing `data/external/` (`UnitSafe` JSONL and `NIST SP 811 B.8` tables), re-run the offline audit harness against `b5_units_nist_fuzzer.py` to generate a refreshed `external_public_latest.json` verified on full row multiplicities.

---

*Disclaimer: This tool assists a human reviewer. It does not determine compliance.*
