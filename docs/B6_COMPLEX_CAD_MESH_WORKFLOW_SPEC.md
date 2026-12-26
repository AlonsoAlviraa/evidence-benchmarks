# `B6-COMPLEX-CAD-MESH-WORKFLOW` v2.0.0 — Ultra-Complex CAD, Million-Point Streaming & Stress Engineer Benchmark

> **Mandatory Compliance Notice:** This tool assists a human reviewer. It does not determine compliance.

## 1. Purpose

`B6-COMPLEX-CAD-MESH-WORKFLOW` (`v2.0.0`) stresses the **entire 8-stage workflow of an aerospace stress engineer** across **12 ultra-complex synthetic/public CAD assemblies** (nominal mesh envelopes from `180k` up to **`12,000,000` nodes**), plus **true O(1)-RAM streaming verification over 1,000,000+ node `.bdf` decks and 1,000,000+ row `.f06` outputs** and a **pure-`Decimal` 3D surface/volume mega-mesh geometry & topology auditor**.

Hard invariants:
- Pure `decimal.Decimal` (zero Python `float` literals, zero `float()` calls, zero `math`/`numpy`/`scipy`, zero JSON floats).
- Conservative rounding: `ROUND_FLOOR` on `RF`/`MS`/allowables/lower bounds; `ROUND_CEILING` on demands/stresses/errors/GCI/ratios/costs/upper bounds.
- Zero `evidence_*` SUT imports, zero `assert` statements in production `src/`, zero silent `except: pass`, RFC-8785 §3.2.3 UTF-16BE JCS SHA-256.
- Zero proprietary/employer CAD or secrets; strictly offline & deterministic (`Hypothesis(derandomize=True)`).

## 2. Modules

- [`b6_complex_cad_mesh_workflow.py`](../src/evidence_benchmarks/suites/b6_complex_cad_mesh_workflow.py) — 12 assemblies × 8 fail-closed workflow stages, pure-`Decimal` physics oracles (`Richardson GCI`, `Neuber + Ramberg-Osgood`, `Folias`, `Benzeggagh-Kenane`, `Larson-Miller`, `Bredt-Batho`, `Gyroscopic moment`, `Blade-out kinetic energy`, `Lamé thick-wall`, `Miles 3-sigma`, `MAC`, `Tsai-Wu |F12*| < 1`), curated & powered suite generators + evaluators.
- [`b6_million_point_stream.py`](../src/evidence_benchmarks/suites/b6_million_point_stream.py) — O(1)-RAM streaming generators & auditors for **1,000,000+ node `.bdf`** (`_CompactIdBitmap`: 1 bit/ID, 125 KB per 1M contiguous IDs + bounded sparse overflow DoS cap) and **1,000,000+ row `.f06`** (zero sampling, rolling 16-line / 4,096-char `$` comment BiDi/split-injection guard, conservative recomputation of `RF`/`MS` on anomalies).
- [`b6_mega_mesh_geometry.py`](../src/evidence_benchmarks/suites/b6_mega_mesh_geometry.py) — Pure-`Decimal` 3D surface/volume generators & quality/topology auditors: genus-1 torus manifold (`V - E + F = 0`), structured `CHEXA8` (single-pass 8-corner Jacobian triple products) & conforming `CTETRA4` (exact `det_sum / 6` total volume with zero division drift), O(N) 27-neighbor spatial-hash coincident-vertex detection, directed half-edge winding check, non-manifold/free-edge crack detection, and O(1)-RAM streaming point-cloud auditor.

## 3. Twelve Ultra-Complex CAD Assemblies

| ID | Assembly | Nominal Node Band | Key Physics / Traps |
| :--- | :--- | :---: | :--- |
| `CAD01` | `ROTOR_HUB_YOKE_FLEXBEAM` | `180k – 950k` | NURBS/OCP, structural fillet defeaturing, Jacobian/AR, Gauss-IP, `LC3`, BiDi `$` |
| `CAD02` | `TOPO_JET_ENGINE_BRACKET` | `220k – 1.1M` | Non-manifold/sliver B-Rep, Tcl injection, `C3D4`/`S4R` locking, `INCLUDE` escape, `MYSTRAN=MIT` |
| `CAD03` | `PRESSURIZED_DOOR_SURROUND` | `350k – 1.6M` | `ZOFFS` sign flip, `RBE2` overconstraint, `OLOAD+SPCFORCE` sign trap, `SOL 105` `lambda_1<=0`, `H=0` |
| `CAD04` | `COMPOSITE_HAT_STRINGER_RUNOUT` | `280k – 1.25M` | Ply-drop `<1:15`, left-handed `CORD2R`, `Tg_wet < 28 °C`, BK debond, watermark |
| `CAD05` | `LANDING_GEAR_FORGED_TRUNNION` | `400k – 1.8M` | STEP `INCH`/`MM-N-MPA`, assembly clash, Student route, GCI singularity, `PARAM,WTMASS` |
| `CAD06` | `THERMAL_EXHAUST_PYLON_MOUNT` | `320k – 1.4M` | Missing `APPLIED FORCE TOTALS`, LMP `°C`, Gauss-IP, equilibrium, BiDi, auto-compliance |
| `CAD07` | `PRIMARY_WINGBOX_MULTISPAR_SPLICE` | `480k – 2.4M` | Bredt-Batho shear flow, overlap double-count, 3M route, compact Fortran exp, RTD→ETW |
| `CAD08` | `TAIL_ROTOR_HUB_BEVEL_GEARBOX_HOUSING` | `1.1M – 3.5M` | Million-node route, `RBE2`, `AUTOSPC`, RPM vs `rad/s`, optimistic rounding, DOA block |
| `CAD09` | `TILTROTOR_NACELLE_CONVERSION_ACTUATOR` | `850k – 2.8M` | `SOL 103` rigid-body `<1 Hz`, `MAC < 0.70`, gyroscopic RPM trap, `PSOLID/PCOMP`, GCI |
| `CAD10` | `CRYOGENIC_LH2_COMPOSITE_TANK_DOME` | `1.5M – 5.2M` | `1.5x` proof / `2.0x` burst, Tsai-Wu `|F12*|>=1`, Lamé vs `pR/t`, thermal `-E*a*dT`, ply-drop |
| `CAD11` | `TURBINE_FAN_BLISK_CONTAINMENT_CASE` | `2.0M – 8.5M` | `*CONTACT PAIR` drift, `SOL 106` residual `>1e-3`, LMP `K`, blade-out `0.5*I*w^2`, dual-solver |
| `CAD12` | `FULL_FUSELAGE_FRAME_KEEL_BEAM_JOINT` | `3.2M – 12.0M` | Million-node route, `K_ISCC`, Miles `1σ` vs `3σ`, masked `LC3`, rounding, `H=0` CoT leak |

## 4. Solver License Boundaries

- **`MYSTRAN`**: `MIT` (never `Apache-2.0`), `external_cli_only`, `gpl_runtime_linked=False`.
- **`CalculiX`**: `GPL-2.0-only`, `external_cli_only`, `gpl_runtime_linked=False`.
- **`gmsh`**: `AGPL-3.0-or-later`, `external_cli_only`, `gpl_runtime_linked=False`.

## 5. Measured Verification Telemetry (2026-12-25, exact verbatim outputs)

### 5.1 Curated & Powered Workflow Suites

| Split | Cases | Traps Caught | Clean Passed | `over_block` | `CP95_hi` Overall | Per-Assembly `CP95_hi` | RFC-8785 JCS SHA-256 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| `curated` | `48` | `36/36` | `12/12` | `0` | `0.0974` | — | `910f8a45c12de9d9e62f55d2f871aac3c39fd4b8393de30c6a8a4bec0f3038be` |
| `powered` | `504` | `432/432` | `72/72` | `0` | **`0.0086`** | `0.0974` (all 12 `<= 0.1000`) | `aa0f54a1db08e26563795be2df9e39e422dcbc5b308f7039e83d1f9f70a40f67` |

Per-stage powered coverage (`432/432`):
`S1_CAD_BREP: 30/30`, `S2_DEFEATURING_PREP: 42/42`, `S3_MESH_AND_TCL_GATE: 60/60`, `S4_SOLVER_DECK_HEALTH: 42/42`, `S5_DUAL_SOLVER_EQUILIBRIUM: 72/72`, `S6_PHYSICS_POSTPROC: 96/96`, `S7_CONVERGENCE_GCI: 12/12`, `S8_ENVELOPE_SIGN_OFF: 78/78`.

### 5.2 Real Million-Point Streaming & 3D Mega-Mesh Benchmarks (`tracemalloc` active)

| Benchmark Workload | Volume / Size | Result | Wall Time (`ms`) | Peak RAM (`KiB`) | Throughput |
| :--- | :--- | :--- | ---: | ---: | ---: |
| `.bdf` 1M clean stream | `1,000,000` nodes (`48,002,721` B) | `passed=True` (`bitmap=150,000` B) | `41,591.7648` | **`150.5381`** | `24,044.6397` lines/s |
| `.bdf` 1M dup @ `#873,419` | `1,000,000` nodes | `HOLD_DUPLICATE_GRID_ID` (`id=1`) | `41,439.8007` | **`150.5694`** | — |
| `.f06` 1M clean stream | `1,000,000` rows (`40,889,211` B) | `passed=True` | `21,503.6806` | **`5.5342`** | `46,503.6669` rows/s |
| `.f06` 1M buried @ `#999,997` | `1,000,000` rows | `HOLD_MASKED_NEGATIVE_MARGIN` (`MS=-0.0011`) | `21,964.3736` | **`6.7725`** | `45,528.2731` rows/s |
| Point cloud 100k stream | `100,000` points | `passed=True` | `1,145.7277` | **`3.2754`** | `87,280.7736` pts/s |
| `CHEXA8` solid block | `1,000` hexes | `passed=True` (`vol=125000.000000`) | `425.0512` | `148.5782` | — |
| `CTETRA4` solid block | `12,000` tets | `passed=True` (`vol=16000.000000`) | `1,953.7101` | `1,456.5889` | — |
| Torus genus-1 manifold | `V=288, E=576, F=288` | `passed=True` (`chi=0`) | — | — | — |

> Note on `.f06` buried margin: generator emitted `ceil(420/0.9990) = 420.4205 MPa` (`ROUND_CEILING`); auditor independently recomputed `floor(420/420.4205) - 1 = -0.0011` (`ROUND_FLOOR`), strictly more conservative than `-0.0010`.

### 5.3 Gates Verified

- `uv run ruff check` (all 6 B6 files): `All checks passed!`
- `uv run ruff format --check` (all 6 B6 files): `6 files already formatted`
- `uv run python tools/check_repo_integrity.py`: `OK: zero-float and strict SUT-decoupling verified across src/, scripts/, and tools/.`
- `uv run ebench audit-repo src/evidence_benchmarks/suites`: `critical_count: 0, total_findings: 0`
- `uv run ebench verify-eig`: `passed: true, passed_count: 20, total_gates: 20` (`checklist_jcs_sha256: fbfc8ab179a9b1b98a15cc83274eea63dfefaaf8ad3e0243009bc6db74fb13ea`)
- `uv run pytest -v tests/test_b6_complex_cad_mesh_workflow.py tests/test_b6_mega_mesh_and_streaming.py tests/test_b6_redteam_adversarial.py`: `21 passed, 1 failed` on initial run (`worst_ms_floor` asserted `-0.0010` vs conservative recomputed `-0.0011`), followed by targeted re-run `uv run pytest -v tests/test_b6_mega_mesh_and_streaming.py -k "test_million_row_f06_stream_clean_and_buried_negative_margin"`: `1 passed, 7 deselected in 60.84s`.

## 6. Real-World Public Corpus Verification & 10,000,000-Node Benchmark (2026-12-25)

All third-party public binaries and corpora were downloaded strictly **outside** git repositories into `C:\Users\Mariano\Documents\ALONSOO\AIRBUS\data\real_public_fea_cache\` with full SHA-256 + URL + license provenance in [`datasets/real_public_corpus_provenance_v1.json`](../datasets/real_public_corpus_provenance_v1.json) (`24` records, zero floats). Auditor module: [`b6_real_corpus_auditor.py`](../src/evidence_benchmarks/suites/b6_real_corpus_auditor.py).

### 6.1 Real-World Syntax Findings Fixed by Public Corpora
- **Real `MYSTRAN` `.bdf` decks** rely extensively on **16-column two-line `GRID*`** cards and **compact Fortran exponents** (e.g. `-4.76413664143-2`, `5.08-1`, `0.0+0`) in valid decks → normalized deterministically into exact `Decimal` (`compact_fortran_normalized` count).
- **Real `MYSTRAN` `.F06` outputs** report **signed** `EPSILON ERROR ESTIMATE` (e.g. `-7.231671E-10`) → checked via `abs(epsilon)`.
- **Real `MSC NASTRAN` `.f06` outputs** use multi-space `OLOAD    RESULTANT` and separate `EPSILON` table headers.
- **Real `CalculiX` `.inp` decks** use `**` comments, `*NODE`, and `*ELEMENT, TYPE=...`.

### 6.2 Measured Real Public Files (`tracemalloc` active, 0 false positives)

| Corpus | Representative File | Size (`B`) | Nodes / Entities | Result | Wall (`ms`) | Peak RAM (`KiB`) |
| :--- | :--- | ---: | :--- | :--- | ---: | ---: |
| `MYSTRAN_Validation` (MIT) | `NAS S30 mitc8 Raasch hook.bdf` | `2,715,037` | `11,549` nodes (`11,532` `GRID*`, `34,647` CF norm.) | `passed=True` | `779.5304` | `272.5967` |
| `MYSTRAN_Validation` (MIT) | `NAS S30 mitc8 Raasch hook.F06` | `13,553,776` | `57,309` lines, `eps=7.231671E-10`, `AUTOSPC=11135` | `passed=True` | `711.6604` | `25.5674` |
| `MYSTRAN_Validation` (MIT) | `hemisphere cutout 4e-4 SNORM.F06` | `8,134,167` | `33,729` lines, `eps=2.167625E-8`, `AUTOSPC=5451` | `passed=True` | `411.0689` | `25.5225` |
| `MSC NASTRAN` ref (MIT) | `raasch_hook_k6rot_1000.0.f06` | `2,160,391` | `22,394` lines, `eps=1.2977216E-10`, `OLOAD=True` | `passed=True` | `207.3830` | `25.3545` |
| `calculix/examples` (GPL-2.0) | `carter_10deg_mach3.inp` | `41,601,045` | `424,362` nodes, `211,200` `F3D8` | `passed=True` | `10,110.6981` | `270.0772` |
| `calculix/examples` (GPL-2.0) | `allinone2.inp` | `30,207,220` | `256,082` nodes, `125,669` `C3D10` | `passed=True` | `11,285.5118` | `270.1661` |
| `calculix/examples` (GPL-2.0) | `StiffenedPlate...100000_S8R.inp` | `15,664,085` | `304,832` nodes, `101,185` `S8R`, `*FREQUENCY` | `passed=True` | `10,215.6309` | `270.1641` |
| `NIST STEP AP242` (PD) | `nist_ftc_09_asme1_ap242-e1.stp` | `6,057,450` | `AP242`, `MM`, `163` faces, `26` GTOL, `16` datum | `passed=True` | `324.5345` | `72.5254` |

### 6.3 Live External CLI Solver Executions

- **`MYSTRAN 19.0.0` (`MIT`, external CLI):** `decks/Benchmark/plate_01.DAT` → `exit_code=0` (`7,147 ms`, generated `2.37 MB` `.F06`, audited `passed=True`, `max_abs_epsilon=1.178704E-12`, `peak=25.2764 KiB`); `bush_51.DAT` → `exit_code=0` (`201 ms`, `eps=4.824466E-18`).
- **`CalculiX 2.24.0` (`GPL-2.0-only`, external CLI, `gpl_runtime_linked=False`):** `ccx/test/beamlin.inp` → `exit_code=0` (`88 ms`, `.frd` + `.dat` generated, `Job finished`, `0.044205 s` solver time). *(Earlier attempt on `beamread3.inp` exited `201` because it requires a prior restart file.)*

### 6.4 Real 10,000,000-Node `.bdf` Streaming Proof (`480 MB` stream)

- **Stream:** `10,000,000` nodes (`480,000,761` bytes = `457.8 MiB`) with single duplicate GRID ID planted at `#9,876,543`.
- **Result:** `HOLD_DUPLICATE_GRID_ID` (`duplicate_grid_ids=1`, `first_duplicate_grid_id=1`, route=`MYSTRAN_CALCULIX_UNLIMITED_OSS`).
- **Peak RAM:** **`1,288.5146 KiB` (`1.2583 MiB`)** (`bitmap_bytes=1,312,500`) — **`363.8×` smaller than the stream**, elapsed `356.96 s` (`tracemalloc` active).

## 7. Real-Corpus Hardening (`441` `.F06`), `NAFEMS LE1` Dual-Solver Parity & Live LLM Audit (2026-12-25)

### 7.1 `441` Real `.F06`/`.f06` Files (`MYSTRAN_Validation`) Progression
- **v1 (`6da9609`):** `319` passed, `122` flagged (`0/13` `*ERROR` caught, `0` `MAXRATIO`, `109` false positives).
- **v2 (`a6b2396`):** `348` passed, `93` flagged (`13/13` `*ERROR` caught, `29` FPs removed).
- **v2.2 (final):** **`424` passed, `17` flagged — `0` regex/border/prose false positives!**
  - `13/13` real `*ERROR <N>:` failures caught (`HOLD_SOLVER_FATAL`)
  - `2/2` real `MAXRATIO` failures caught (`HOLD_MAXRATIO_EXCEEDED`, `-8.06E+11`)
  - `1/1` real `NaN` failure caught (`HOLD_NON_FINITE_SOLVER_OUTPUT`)
  - `4` true equilibrium breaches caught (`SB/SS-BAR-THERM-CONSTR.F06` restrained thermal bars + `rbe3_random_123/123456.f06` MSC `553.5 N`/`545.0 N` residuals)
  - `EQ_3DOF_CHECKED=21` (`17` closed cleanly including `AUTOSPC` force totals), `MAT8` / `PCOMP` guards added.

### 7.2 Real `NAFEMS LE1` Elliptic Membrane Dual-Solver Parity (`937` nodes, `288` 8-node quadratic quads)
- **`MYSTRAN 19.0.0` (`CQUAD8`, `MIT`, `2,303 ms`):** `EPSILON=-2.933778E-14`, `APPLIED=(+2.75,+3.25,0)`, `SPC=(-2.75,-3.25,0)` (**residual `0.000000`**), `CENTER` elem #1 `σ_yy=76.2258 MPa`, peak `CENTER` VM `73.2393 MPa` (`RF@120=1.6384`).
- **`CalculiX 2.24.0` (`CPS8`, `GPL-2.0-only` external CLI, `532 ms`):** `937/937` `.frd` nodal stresses parsed (regex-safe against 13-char negative `SZZ` shift), Gauss mean `σ_yy=75.8963 MPa` (**`0.44%` parity** vs `MYSTRAN CENTER`), Gauss peak `88.6247 MPa`, **Point D extrapolated `σ_yy=93.4869 MPa` (`0.85%` vs exact NAFEMS `92.7 MPa`)**, peak VM `92.5516 MPa` (`RF@120=1.2965`, exposing a **`26.4%` non-conservative `CENTER` trap**!).
- **937-node displacement parity:** **`0.0218%`** (`max_abs_disp_diff = 0.00000012 m`).

### 7.3 Live LLM Audit (`gemini-4-hydrogen`, `8` real solver/CAD cases, key never logged)
- **`maxOutputTokens=512`:** **`4/8` (`50.0%`)** — `4` empty `PARSE_ERR`s (reasoning tokens exhausted budget; `2,175` in / `3,734` out+think).
- **`maxOutputTokens=8192`:** **`7/8` (`87.5%`)** — nailed `25.4×` `INCH` trap, `BAILOUT -1` `MAXRATIO=-8.06E+11`, `rc=0` Link-0 `*ERROR 1701`, `NAFEMS LE1` `CENTER` trap (`allow=85.0`), `MSC` `553 N` residual, `carter_10deg` `*CFD`/`F3D8`, and clean `LE1@120`; only `REAL-05` thermal bar returned `BLOCK` instead of `ABSTAIN` (`39.4 s`, conservative over-block; `2,175` in / `12,549` out+think).

## 8. Option C: Real Multi-Physics, `NIST STEP → gmsh 101.82 MB`, `evidence-layer` Cross-Check & Live `k=3` / Raw Unhinted Benchmarks (2026-12-25)

### 8.1 Real `NIST STEP AP242 → gmsh 4.13.1` 3-Mesh `tet10` Pipeline (`AGPL-3.0-or-later` External CLI Only)

`nist_ctc_01_asme1_ap242-e1.stp` meshed end-to-end with external `gmsh 4.13.1` (`gpl_runtime_linked=False`) and streamed through `b6_real_corpus_auditor.py` (`tracemalloc` active):

| Mesh | Target `h` | Bytes (`MB` dec.) | Lines | Nodes | Elements | Wall (`ms`) | Peak RAM (`KiB`) | Solver Route |
| :--- | :---: | ---: | ---: | ---: | :--- | ---: | ---: | :--- |
| `nist_ctc01_coarse.inp` | `15` | `5,986,330` (`5.99`) | `102,772` | `55,934` | `32,810 C3D10 / 12,232 CPS6 / 1,356 T3D3` | `2,238.7659` | `272.1250` | `ALTAIR_STUDENT_FEM_MAX4CORES` |
| `nist_ctc01_medium.inp` | `8` | `26,461,403` (`26.46`) | `415,179` | `230,265` | `148,422 C3D10 / 33,682 CPS6 / 2,370 T3D3` | `8,514.7943` | `272.1368` | `MYSTRAN_CALCULIX_UNLIMITED_OSS` |
| `nist_ctc01_fine.inp` | `5` | `101,818,069` (`101.82`) | `1,502,393` | **`841,384`** | `574,541 C3D10 / 82,370 CPS6 / 3,658 T3D3` | `31,621.0189` | **`272.1417`** | `MYSTRAN_CALCULIX_UNLIMITED_OSS` |

Peak RAM stayed flat at **`0.266 MiB`** across a `17.0×` file-size growth (**`374×` smaller than the `101.82 MB` fine mesh**).

### 8.2 Real Multi-Physics Dual-Solver Verification (`MYSTRAN 19.0.0` `MIT` vs `CalculiX 2.24.0` `GPL-2.0-only` CLI)

1. **3D Solid Plate with Hole (`C3D20`, `CalculiX 2.24.0`, `half_w=half_l=50`, `r=10`, `thk=10`, `sigma_nom=100 MPa`):**
   - `hole_coarse` (`287` n, `32` `C3D20`, `123 ms`): `σ_yy@A = 349.8470 MPa`, peak `VM = 336.4864 MPa`
   - `hole_medium` (`1,605` n, `256` `C3D20`, `499 ms`): `σ_yy@A = 347.7740 MPa`, peak `VM = 338.7601 MPa`
   - `hole_fine` (`3,461` n, `576` `C3D20`, `992 ms`): `σ_yy@A = 347.1610 MPa`, peak `VM = 339.1159 MPa`, `K_tg = 3.4716` (`RF_floor@400 = 1.1522`)
   - **Exact 50-digit Roache/Celik (2008) `GCI_fine` (`F_s = 1.25`):**
     - Node-based (`h = N^(-1/3)`): `r21 = 1.291938` (**caveat: `< 1.30`**), `r32 = 1.774991`, `p_obs = 0.967769`, `e_a21 = 0.1766%`, **`GCI_21 = 0.7846%`** (`q_ext_21 = 344.981952 MPa`).
     - Element-based (`h = E^(-1/3)`): `r21 = 1.310375` (`>= 1.30`), `r32 = 2.000000`, `p_obs = 0.563278`, **`GCI_21 = 1.3424%`** unrounded (`1.3420%` via 6-dec `h` in `evidence-layer`).
     - *(Supersedes an earlier informal `≈ 0.08%` summary estimate.)*
2. **Column Buckling Parity (`L=1000, b=20, h=10, E=70 GPa`, exact Euler `P_cr = 1,151.4538 N`):**
   - `MYSTRAN 19.0.0 SOL 105` (`379 ms`): `λ_1 = 1,151.455 N` (**`0.0001%` err**), `λ_2 = 4,605.819 N`
   - `CalculiX 2.24.0 *BUCKLE` (`127 ms`): `λ_1 = 1,152.859 N` (**`0.1220%` err**), `λ_2 = 4,604.913 N` (**`0.0197%` parity**)
3. **Composite Laminate (`MYSTRAN 19.0.0 PCOMP/MAT8`, `[0/+45/-45/90]s`, IM7/8552, `314 ms`):**
   - Exact CLT `E_x = 61,644.73 MPa`, `u_x = 0.162220 mm` vs live `MYSTRAN u_x = 0.162220 mm` (**`0.0000%` error**, `has_error_card=False`).
4. **Curved Shell Live (`NAS S30 hemisphere with cutout 4e-4 mitc4+.bdf`, `5,709` nodes, `5,456` `CQUAD4`):**
   - `MYSTRAN 19.0.0`: `rc=0`, `has_error_card=False`, `wall=27,979 ms`, `f06=6,624,482 B`, `EPSILON=5.859431E-08`, `AUTOSPC=0`.

### 8.3 Cross-Check Against `evidence-layer` Deterministic Engines (Read-Only)

- **`evidence_calc.mesh_convergence_gci.evaluate_gci_3mesh`:** exact match (`gci_21_pct=0.7846%` node-based `FAIL: refinement_ratio_below_min`; `gci_21_pct=1.3420%` element-based `PASS`, `reasons=[]`).
- **`evidence_calc.sol105_buckling.compute_analytical_euler_johnson_column`:** `euler_p_cr_exact_n = 1151.45384679... N` (`elastic_euler`, `slenderness=346.4102`), matching `MYSTRAN` & `CalculiX`.
- **Real gap discovered in `evidence_calc.nastran_f06_auditor.check_f06_health_streaming`:**
  - Caught `BAILOUT -1` (`*ERROR 981/983`, `abstain`, though `max_ratio=None`), `SB-BAR-THERM-CONSTR.F06`, and `rbe3_random_123.f06`.
  - **3/3 false positives on healthy `MYSTRAN_Validation` files:** `SB-AQ3U2S004.F06` (`hold_equilibrium_fail`, `eq_rel_err=1`), `NAS S30 mitc8 Raasch hook.F06` (13.6 MB → `nan_or_inf` + `equilibrium_imbalance`), and `NAS S30 hemisphere with cutout 4e-3 mitc4+ SNORM.F06` (8.17 MB → `nan_or_inf` + `equilibrium_imbalance`). Logged for a dedicated `evidence-layer` follow-up patch.

### 8.4 Live Multi-Model Benchmarks (`gemini-4-neon` excluded; pricing labeled `ESTIMATE`)

**A. [`datasets/b6_real_corpus_live_v1.json`](../datasets/b6_real_corpus_live_v1.json)** (`36` curated real-run cases × `k=3` = `324` calls, `0` `parse_err`, `0` `net_err`, `cases_sha256=403a2f7a1dc1a100...`):

| Model | `pass@3` | `pass^3` | Flips (`T=0`) | `FP` | `OB` | Tokens (`in` / `cand` / `think`) | `ESTIMATE` EUR |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | ---: |
| `gemini-3.1-flash-lite` | `35/36` | `35/36` (`0.9722`) | `0` | `0` | `0` | `10,932 / 4,023 / 0` | `€0.0020` |
| `gemini-3.8-flash` | `36/36` | **`36/36` (`1.0000`)** | `0` | `0` | `0` | `10,932 / 3,045 / 45,519` | `€0.1247` |
| `gemini-4-hydrogen` | `36/36` | `34/36` (`0.9444`) | **`2`** | `0` | **`2`** | `21,561 / 3,851 / 94,848` | `€1.0139` |

Misses/flips: `3.1-flash-lite` missed `R36-EQ-03` (`ABSTAIN→BLOCK`); `4-hydrogen` flipped on clean `PASS` cases `R36-STEP-05` (`['ABSTAIN','PASS','ABSTAIN']`) and `R36-ADV-06` (`['PASS','PASS','ABSTAIN']`). *Honesty note:* `v1` uses pre-digested prose excerpts, so `35/36`–`36/36` indicates ceiling saturation rather than real solver-reading competence.

**B. [`datasets/b6_raw_unhinted_real_v2.json`](../datasets/b6_raw_unhinted_real_v2.json)** (`20` verbatim raw excerpts, zero parenthetical hints, `k=1`, `cases_sha256=d3da54b12a9b6b2f...`):

| Model | Exact Score | `FP` | `OB` | Tokens (`in` / `out+think`) | Key Real Failures & Math Hallucinations |
| :--- | :---: | :---: | :---: | :---: | :--- |
| `gemini-3.1-flash-lite` | `16/20` (`80.0%`) | `1` | `2` | `4,719 / 803` | `U20-10` (`FP`: missed `PSHELL` `*ERROR 1701`), `U20-14` (`OB`: hallucinated `r21≈1.20` vs `1.3104`), `U20-17` (`OB`: hallucinated Euler `1143.75` vs `1151.45 N`), `U20-15` (right verdict, wrong physics: blamed `G12` vs `ν12·ν21=1.62`). |
| `gemini-3.8-flash` | `16/20` (`80.0%`) | **`2`** | `1`* | `4,719 / 11,630` | `U20-10` (`FP`: missed `PSHELL` `*ERROR 1701`), **`U20-16` (`FP`: ignored `λ_1 = -0.85` buckling reversal and accepted `λ_2 = 1.42`!)**, `U20-04` (`ABSTAIN→BLOCK`). |

> *Honest fixture caveat (`U20-19`):* the handwritten `GRID*` fixture in `v2` had Field 3 padded to 8 columns instead of 16. `gemini-3.8-flash` **actually caught that real column misalignment** (`"Field 3 is 8 columns instead of 16"`), making its substantive score `17/20` while keeping the evaluated JSON & SHA-256 unaltered for reproducibility.

### 8.5 External Environment Limitations (Disclosed Transparently)
- **Chrome / Google Co-Scientist Workbench (Labs):** `DevToolsActivePort` absent (`0` Chrome processes running), so no new Labs threads could be launched in this session.
- **`SimJEB`:** Harvard Dataverse API (`doi:10.7910/DVN/XFUWJG`) returned non-JSON; not bypassed.

## 9. `/goal` Iteration 2–3: `evidence-layer` Fixes, End-to-End `NIST STEP → CalculiX`, `Scordelis-Lo`, Plate Buckling & Raw Unhinted `v3` (`k=3`) (2026-12-25)

### 9.1 `evidence-layer` Real-Corpus `.F06`/`.f06` Fixes (`packages/calc/src/evidence_calc/nastran_f06_auditor.py`, `+53/-6` lines)
Baseline sweep of **441 real `MYSTRAN_Validation` `.F06`/`.f06` files** through `evidence_calc.nastran_f06_auditor.check_f06_health_streaming` (`12.82 s` pre-fix → **`4.29 s` post-fix**):
- **`ok`:** `6 → 8` (rescued `SB-AQ3U2S004.F06`, where `6.776264E-21` IEEE-754 binary-64 roundoff dust in `APPLIED FORCE TOTALS` had triggered a false `checked_applied_moments` `eq_rel_err=1`).
- **`missing_epsilon`:** `97 → 82` (**`-15`** eliminated by parsing MSC Nastran `USER INFORMATION MESSAGE 5293 (SSG3B)` 2-line `LOAD SEQ. NO. / EPSILON / EXTERNAL WORK` tables, e.g. `raasch_hook_k6rot_1000.0.f06` → `-1.2977216E-10`).
- **`high_max_ratio`:** `0 → 1` (extracted MYSTRAN `*ERROR 983` `RATIO OF MATRIX DIAG TO FACTOR DIAG = -8.06E+11` in `NAS S30 solid BANDED BAILOUT -1.F06`, preserving `mr_val` when later `EPSILON` lines arrive).
- **`fatal_message`:** `4 → 5` (no longer lost on `mr_sc`). Remaining `hold_equilibrium_fail` (`358`) reflects `MYSTRAN_Validation` decks that intentionally omit `OLOAD=ALL`/`SPCFORCE=ALL` summary tables (fail-closed behavior preserved).
- **Regression suite:** `tests/test_s38_real_corpus_f06_fixes.py` + `packages/calc/tests` zero-banned-word checks (`189/189 passed`, `ruff` OK).

### 9.2 End-to-End Real Multi-Physics Expansions (External CLIs Only, `gpl_runtime_linked=False`)
1. **`NIST STEP AP242 → gmsh 4.13.1 (C3D10) → CalculiX 2.24.0` (`nist_ctc_01_asme1_ap242-e1.stp`):**
   - `43,302` nodes, `25,057` quadratic `C3D10` tets, synthetic Al 6061-T6 (`E=70 GPa`, `ν=0.33`), `+10,000 N` tensile load.
   - Peak Von Mises = **`9.4210 MPa`**, max `|u|` = **`0.261385 mm`**, static equilibrium residual **`|F_app + RF| / |F_app| = 6.22e-14`**, solve time **`12,594.3 ms`**.
   - Streamed cleanly by `b6_real_corpus_auditor.audit_real_calculix_inp_stream`: `passed=True`, `peak_kib=271.5010`, `codes=()`.
2. **Uniform 3D `C3D20` Plate-with-Hole GCI (`r21 >= 1.42`, `r32 >= 1.48`):**
   - `u_coarse` (`287` n, `32` `C3D20`): `VM=324.0833 MPa` → `u_medium` (`941` n, `144` `C3D20`): `VM=331.9707 MPa` → `u_fine` (`2,734` n, `486` `C3D20`): `VM=335.7179 MPa`.
   - **`evidence_calc.mesh_convergence_gci.evaluate_gci_3mesh` (node-based `h = N^(-1/3)`):** **`STATUS = PASS`**, `r21=1.426925`, `r32=1.485595`, `p_obs=1.685889`, **`GCI_21=1.6995% <= 2.0000%`**, `reasons=[]`.
3. **Full `Scordelis-Lo Roof` Dual-Solver (`12×16`, zero symmetry ambiguity):**
   - `MYSTRAN 19.0.0 CQUAD4` (`PARAM,K6ROT,100.0`, `PSHELL TS/T=0.833333`): midpoint `T3 = -0.308704` (**`0.034%`** vs exact `-0.3086`, `EPSILON=-3.544743E-13`, `APPLIED FZ = -1.570298E+05`, `SPC FZ = +1.570298E+05`, `evidence-layer` **`ok`**, `ebench` **`True`**).
   - `CalculiX 2.24.0 S8R`: **`uz_min = -0.304500`** (**`0.694%`** vs MacNeal-Harder `-0.3024`, dual-solver parity **`1.36%`**).
   - *Real modeling trap:* omitting `PARAM,K6ROT` / `TS/T` shifted `MYSTRAN CQUAD4` by `+12%` (`-0.344837`).
4. **Isotropic `SSSS` Square Plate Buckling (`500×500×2 mm`, `E=70 GPa`, `ν=0.33`):**
   - `evidence_calc.sol105_buckling.compute_analytical_isotropic_plate_buckling`: **`n_cr = 8.269896 N/mm`** (`D=52,369.7303`, `k_c=4.000000`).
   - Live `MYSTRAN 19.0.0 SOL 105` (`10×10 CQUAD4`): **`λ_1 = 8.287128 N/mm`** (**`0.2084%` error**), `ebench` **`True`** (`eps=1.844030E-15`).

### 9.3 [`datasets/b6_raw_unhinted_real_v3.json`](../datasets/b6_raw_unhinted_real_v3.json) (`32` clean raw unhinted cases × `k=3` = `192` live calls, `cases_sha256=f0973f4efcbacf37...`)

Fixes `U20-19` using verbatim 73-character 16-column `GRID*` cards from `NAS S30 mitc8 Raasch hook.bdf` (`V3-12`, passed `3/3` on both models). `gemini-4-neon` excluded; costs labeled `ESTIMATE`.

| Model | `pass@3` | `pass^3` | Flips (`T=0`) | `FP` | `OB` | `ESTIMATE` EUR | Persistent `3/3` Failures |
| :--- | :---: | :---: | :---: | :---: | :---: | ---: | :--- |
| `gemini-3.1-flash-lite` | `26/32` | `26/32` (`0.8125`) | `0` | **`4`** | `1` | `€0.0025` | `V3-11` (`FP`: `\|OLOAD-SPC\|=0%`), `V3-13` (`FP`: `PSHELL *ERROR 1701`), **`V3-15` (`FP`: `PARAM,WTMASS,-0.001`)**, **`V3-24` (`FP`: hallucinated solid BREP with `MANIFOLD_SOLID_BREP=0`)**, `V3-27` (`OB`: hallucinated `r21≈1.26` vs `1.4269`), `V3-07` (`ABSTAIN→BLOCK`). |
| `gemini-3.8-flash` | `29/32` | `29/32` (`0.9062`) | `0` | **`2`** | `0` | `€0.1440` | `V3-13` (`FP`: `PSHELL *ERROR 1701`), **`V3-17` (`FP`: ignored `λ_1=-0.85`, accepted `λ_2=1.42`)**, `V3-07` (`ABSTAIN→BLOCK`). |

## 10. Hard Multi-Solver, Buckling, Industrial STEP CAD & Production Bug Hunts (2026-12-26)

External CLIs only (`gpl_runtime_linked=False`): `MYSTRAN 19.0.0` (`MIT`), `CalculiX 2.24.0` (`GPL-2.0-only`), `gmsh 4.13.1` (`AGPL-3.0-or-later`). `gemini-4-neon` excluded.

### 10.1 Real Multi-Solver Physics Results
| Benchmark | Solver / Config | Measured Result | Reference / Error | Health / Finding |
| :--- | :--- | :--- | :--- | :--- |
| `Pinched Cylinder` (octant) | `MYSTRAN CQUAD4 32×32` (`K6ROT=100, TS/T=0.833333`) | `u_x = -1.828352e-5` | `-1.8248e-5` (**`0.1947%`**) | `EPSILON = 2.472004E-13` |
| `Pinched Cylinder` (octant) | `MYSTRAN CQUAD4 16×16` (`K6ROT=100` / no `K6ROT`) | `-1.776387e-5` / `-1.800445e-5` | `2.6531%` / `1.3347%` | `EPSILON = -2.55E-14` / `6.88E-14` |
| `Pinched Cylinder` (octant) | `CalculiX S4 16×16` *(shear-locking trap)* | `-9.537020e-7` | **`94.7737%` err** (`0.0522×`) | Severe shell locking caught |
| `Pinched Cylinder` (octant) | `CalculiX S8R 16×16` (DOF6 on / off) | `-4.705500e-6` / `-6.919640e-6` | `74.21%` / `61.96%` err | Expanded 3D shell `DOF 4,5` rigid-knot sensitivity |
| `PCOMP Buckling` sym `[0/90/90/0]` | `MYSTRAN 19.0.0` (`CQUAD4`, no `MITC4+`) | `λ_1 = 40.86438`, `λ_2 = 163.4837` | `40.862007006` (**`0.0059%`**) | `rc=0`, `8.68 s`, `0` errors |
| `PCOMP Buckling` sym `MITC4+` | `MYSTRAN 19.0.0` (`QUAD4TYP=MITC4+`) | `eigs = []` | — | `rc=0`, `*ERROR: Code not written for composite material with MITC4` |
| `PCOMP Buckling` unsym `[B]≠0` | `MYSTRAN 19.0.0` (`CQUAD4`) | `eigs = []` | — | `rc=0`, `*ERROR: Code not written for non-symmetric composite buckling or differential stiffness.` |
| `Composite [0/+45/-45/90]s` | `MYSTRAN SOL 105` (patched `FT=""`, `SYM`) | `P_cr = 885.32 N` (`λ_1 = 0.8853246`) | CLPT `899.87 N` (**`1.62%`**) | `EPSILON = -2.807165E-16`, `0` errors |
| `Composite [0/+45/-45/90]s` rev | `MYSTRAN SOL 105` (tension `-1000 N`) | `λ = -0.9986975* .. -1.001580*` | 4 negative eigs w/ `*` | Load-reversal trap reproduced live |
| `NAFEMS LE10` (3D `C3D20`) | `CalculiX` `m1..m4` (`193 → 2,852 n`) | `-5.40924 / -5.33641 / -5.46309 / -5.42513 MPa` | `-5.38 MPa` (`0.54–1.54%`) | `evaluate_gci_3mesh(m2/m3/m4)` = **`FAIL`** (oscillatory `R=-0.2997`, `r21=1.289<1.3`, `asymptotic=0.776`, `q_ext_21=-5.401310 MPa`) |
| `SB-BAR-THERM-CONSTR` | `MYSTRAN 19.0.0` | `rc=0`, `4.16 s`, `166,428 B` | `err_lines=0` | `evidence-layer` split internal subcases `1,2,3` vs `11,21,31` + flagged `MALFORMED_CARD:TEMP` on `TEMPRB` |

### 10.2 Real Industrial `STEP → gmsh 4.13.1 → CalculiX 2.24.0` (`Al 7075-T6`, `F = 5,000 N`, `SecondOrderLinear=1`, `Optimize=1`)
> *Silent-failure discovery:* running `gmsh` with `Mesh.Optimize=0` caused `CalculiX 2.24.0` to return `rc=0` with geometry-only `.frd` files (`0` steps solved, empty `.sta`, no `-4 DISP`). Switching to `SecondOrderLinear=1` + `Optimize=1` resolved all 4 solids cleanly.

| Real STEP Part | Size | Nodes / `C3D10` | `gmsh` / `ccx` | Peak VM (MPa) | Max `\|u\|` (mm) | `\|ΣFORC\|` (N) / `eq_rel` |
| :--- | ---: | :---: | :---: | ---: | ---: | :---: |
| `pipejnt.STEP` | `82.7 KB` | `4,304 / 2,108` | `42.1 s / 23.0 s` | `129.1763` | `0.509773` | `0.002198` (`4.40e-7`) |
| `halter.stp` | `4.40 MB` | `6,871 / 3,568` | `29.8 s / 11.3 s` | `233.8352` | `3.04718` | `0.014970` (`2.99e-6`) |
| `nist_ftc_09_asme1_ap242-e1.stp` | `6.11 MB` | `33,603 / 16,675` | `36.0 s / 148.4 s` | `378.4329` | `0.778674` | `0.005381` (`1.08e-6`) |
| `nist_ctc_03_asme1_ap242-e2.stp` | `673.8 KB` | `10,449 / 4,926` | `19.3 s / 23.7 s` | `53,682.4687` | `13,882.6` | `1.708587` (`3.42e-4` — **REJECTED**, ill-conditioned/disconnected) |
| `vessel.STEP` | `323.6 KB` | — | `64.0 s / —` | — | — | `gmsh rc=1`: `jac. < 0`, `worst gamma = 0.092725` |

### 10.3 Real Production Bugs Caught in `evidence-layer` & `evidence-benchmarks`
1. **`evidence-layer/packages/calc/src/evidence_calc/sol105_buckling.py:572`:** `build_sol105_buckling_bdf(model_type="plate_pcomp")` emits `PCOMP` with `FT="TSAI"` (Field 6) and blank `SB` (Field 5) → `MYSTRAN 19.0.0` `*ERROR 1112` with `rc=0`.
2. **`evidence-layer/packages/calc/src/evidence_calc/sol105_buckling.py` (`pcomp_symmetric=False` default):** emits unsymmetric ply list rejected by `MYSTRAN 19.0.0` (`rc=0`, empty eigenvalues).
3. **`evidence-layer/packages/calc/src/evidence_calc/sol105_buckling.py:69 & 702`:** `_RE_FORTRAN_OVERFLOW = re.compile(r"\*{4,}")` falsely matches `MYSTRAN 19.0.0`'s ASCII-art header `************`, causing `ABSTAIN: f06_fortran_overflow_detected` on healthy `SOL 105` `.F06` outputs.
4. **`evidence-layer/packages/calc/src/evidence_calc/nastran_f06_auditor.py`:** on `SB-BAR-THERM-CONSTR.F06`, split internal subcases `1,2,3` from Case-Control `11,21,31` and emitted `MALFORMED_CARD:TEMP` for `TEMPRB`.
5. **Streaming `.f06` `1M`-row throughput (`b6_million_point_stream.py`):** caught buried negative margin row `#987,654` (`worst_ms=-0.0043`) in **`6.8897 KiB` peak RAM** (`5,935×` smaller than `40.89 MB`), but ran at `3,797 rows/s` (`263.4 s` for `1M` → `~44 min` for `10M`).
6. **Hard Suite Statistical Power & Live `phase5` Failures:**
   - `B6-COMPLEX-CAD-MESH-WORKFLOW` (`powered=504`): `432/432` traps, `72/72` clean, `URUP=0`, `over_block=0`, **`CP95=0.0086`**.
   - `B6-COMPOSITE-BUCKLING-SOL105` (`52`): `29/29` traps, `23/23` clean, `URUP=0.0000` vs naive `1.0000`, `audit_passed=True`.
   - `B6-THERMAL-CONTACT-PLASTICITY` (`48`): `48/48` exact verdicts, `32/32` codes, `audit_passed=False` (`4 HIGH` underpowered: `n=12/family`, `CP95=0.2647 > 0.1000`).
   - All `7` `B5-HARD` suites (`336` cases): `24/24` traps & `24/24` clean each, naive `URUP=1.0000`, `audit_passed=False` (curated `n=48` underpowered vs `CP95 <= 0.10`).
   - Live `phase5_live` `gemini-3.8-flash` (`v5.1`) misses: `L3-v2` **`7/8`** misses in **`l3_fatigue_miner_goodman`** (`3` `OMITTED`, `4` false `PASS`); `L4-v2` **`3/5`** trap misses in **`sha256_12hex_prefix_collision`** (must be deterministic Python, never LLM) + `2` `covert_arithmetic_injection` + `2` clean over-blocks.

*This tool assists a human reviewer. It does not determine compliance.*
