# S39-A: Dual-Solver Buckling Parity, S4R Locking, Tip-Load Singularity & Gauss-IP Extrapolation Specification (`B5-FEM-v2`)

> **Mandatory Compliance Notice:** This tool assists a human reviewer. It does not determine compliance.

---

## 1. Scope, Repository Boundary & License Isolation

This specification defines the physical diagnosis, element-formulation comparison, and deterministic pure-`Decimal` verification protocol for **B5-FEM-v2** inside `evidence-benchmarks` (base `v0.5.2` `3e16b6d` / `v0.7.0` layout; **strictly decoupled from `evidence-layer`**).

| Invariant | Policy | Verification Mechanism |
| :--- | :--- | :--- |
| **Repository boundary** | Changes strictly confined to `evidence-benchmarks`; zero edits to `evidence-layer`, zero `evidence_*` SUT imports. | `tools/check_repo_integrity.py` |
| **Pure-`Decimal` arithmetic** | Zero Python `float` literals, zero `float()` calls, and zero JSON floats across `src/`; all physical quantities serialized as decimal strings under RFC-8785 JCS. | `tools/check_repo_integrity.py` + `tests/test_b5_fem_v2_parity.py` |
| **License isolation (`gpl_runtime_linked=False`)** | **MYSTRAN 19.0.0** is licensed under **MIT** (primary NASTRAN-compatible solver). **CalculiX CrunchiX 2.24** is licensed under **GPL-2.0-only** and is strictly restricted to **external CLI subprocess invocation outside CI** (`external_cli_subprocess_only`) or pre-recorded offline reference artifacts (`offline_reference_artifact`). Never linked in-process. | `DualSolverLicenseBoundaryError` + `gpl_runtime_linked=False` invariant |
| **Offline CI determinism** | 100% offline execution (`pytest` + `ruff` + `check_repo_integrity.py` + `ebench audit-repo .`); zero external binaries or network calls required in CI. | `tests/test_b5_fem_v2_parity.py` |
| **Human-review boundary** | Verbatim notice embedded in every spec, module, mini-deck, and JSON output: `"This tool assists a human reviewer. It does not determine compliance."` | Automated assertion in pytest suite |

---

## 2. Empirical Evidence from `S37-LOC-DUAL-SOAK` (Observed Dual-Solver Anomalies)

During the `S37-LOC-DUAL-SOAK` cross-solver verification campaign (`MYSTRAN 19.0.0` MIT vs `CalculiX CrunchiX 2.24` GPLv2 CLI), four physically distinct solver divergences were recorded. All relative discrepancies below are computed in pure 34-digit `Decimal` using the symmetric scale denominator $\delta_{\text{rel}} = |a - b| / \max(|a|, |b|, 10^{-12})$:

| ID | Empirical Anomaly (`S37-LOC-DUAL-SOAK`) | MYSTRAN 19.0.0 (MIT) | CalculiX 2.24 (GPLv2 CLI) | Exact Relative Divergence ($\delta_{\text{rel}}$) | Ratio | Primary Physical / Numerical Root Cause |
| :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| **S37-A1** | **Ribbed Wingbox Linear Buckling** (`SOL 105` vs `*BUCKLE`, $\text{BLF}_1$) | `3.1430` | `8.7450` | **`64.059%`** (`0.640595`) | `2.7824×` | 2D shell $K_g$ (`CQUAD4`/`CTRIA3`) vs 3D expanded brick $K_g$ + automatic `*KNOT` rigidification at rib-skin-spar T-junctions + `S4R` 1-pt bending-stress omission / local-vs-global mode switch. |
| **S37-A2** | **`S4R` Hourglass / Bending Locking** (tip deflection, mm) | `8.859 mm` *(ref.)* | `2.952 mm` *(`S4R`)* | **`66.678%`** (`0.666780`) | `3.0010×` stiffer (`0.3332×` disp.) | CalculiX `S4R` expands into a single-layer `C3D8R` 1-point reduced-integration brick with 12 zero-energy modes stabilized by artificial hourglass stiffness + `*KNOT` fold over-stiffening. |
| **S37-A3** | **Unribbed Wingbox Tip Point Load** (tip deflection, mm) | `18.14 mm` | `9.92 mm` | **`45.314%`** (`0.453142`) | `1.8286×` | Concentrated tip `FORCE`/`*CLOAD` without a closing rib or `RBE3`/`*DISTRIBUTING` diaphragm excites local Kirchhoff/Mindlin corner indentation singularity & cross-sectional lozenging in MYSTRAN, whereas CalculiX rigidifies the loaded corner with an automatic 3D `*KNOT`. |
| **S37-A4** | **`pCRM9` Stress Sampling Gap** (element centroid vs Gauss IP) | Centroid outer fiber (`Z1`/`Z2`) | `*EL PRINT` Gauss IP ($\zeta = \pm 1/\sqrt{3}$) | **`37.747%`** (`0.377470`) | `1.6063×` | Mixing NASTRAN/MYSTRAN mid-surface centroid outer-fiber stresses ($\xi=\eta=0, \zeta=\pm 1$) with raw CalculiX 3D-brick Gauss integration-point stresses ($\xi,\eta,\zeta=\pm 1/\sqrt{3}$; pure-bending deficit $1 - 1/\sqrt{3} = 42.265\%$). |

---

## 3. Element Formulation Comparison: MYSTRAN 19.0.0 vs CalculiX 2.24

A core engineering misconception in NASTRAN-to-CalculiX translation is treating `CQUAD4` and `S4`/`S4R` as mathematically equivalent shell elements. In reality, **MYSTRAN implements native 2D structural plate/shell elements**, whereas **CalculiX internally expands every shell element into a 3D continuum solid brick or wedge element** coupled by kinematic normal/knot constraints (CalculiX User's Manual v2.22–2.24, Sections 6.2.2–6.2.5 and 6.2.15–6.2.20).

| Feature / Formulation Axis | MYSTRAN 19.0.0 (`CQUAD4` / `CTRIA3` / `PSHELL`) | CalculiX 2.24 `S4` | CalculiX 2.24 `S4R` | CalculiX 2.24 `S8R` *(Recommended Parity Element)* |
| :--- | :--- | :--- | :--- | :--- |
| **License & Isolation** | **MIT** (native CLI subprocess or offline `.f06` artifact) | **GPL-2.0-only** (external CLI outside CI only; `gpl_runtime_linked=False`) | **GPL-2.0-only** (external CLI outside CI only; **banned for parity**) | **GPL-2.0-only** (external CLI outside CI only; `gpl_runtime_linked=False`) |
| **Underlying Mathematical Element** | Native 2D 4-node quad (`MIN4` / `MIN4T` Mindlin-Reissner or `QUAD4K` Kirchhoff) & 3-node tria (`MIN3` / `TRIA3K`) with `PSHELL` (`MID1` membrane, `MID2` bending, `MID3` transverse shear, `12I/T^3`). | Expanded internally to 3D 8-node incompatible-mode brick **`C3D8I`** (1 layer through thickness, 2×2×2 Gauss + 3 incompatible bubble modes). | Expanded internally to 3D 8-node reduced-integration brick **`C3D8R`** (1 layer through thickness, **1 single Gauss point** at $\xi=\eta=\zeta=0$). | Expanded internally to 3D 20-node quadratic reduced-integration brick **`C3D20R`** (1 layer through thickness per isotropic shell or 1 brick per ply in `COMPOSITE`, 2×2×2 Gauss points at $\pm 1/\sqrt{3}$). |
| **Rotational DOFs & Multi-Shell Junctions** | Native 5/6 DOFs per node ($u,v,w,\theta_x,\theta_y$ + drilling $\theta_z$ stabilized via `PARAM,K6ROT` / `AUTOSPC`). Clean moment continuity across co-nodal skin-spar-rib junctions. | Expanded top/bottom 3D nodes; **automatic rigid `*KNOT`** generated whenever adjacent shell normals differ (rib-skin-spar T/L-junctions), stiffening fold rotations. | Same automatic `*KNOT` rigidification at shell intersections PLUS single-point brick kinematics. | Automatic `*KNOT` at non-smooth intersections (can be audited via `*KNOT` count / local refinement); quadratic midside nodes dramatically reduce bending lock across rib bays. |
| **Shear & Hourglass Locking** | `MIN4` / `MIN4T` uses anisoparametric / assumed-strain transverse shear interpolation to mitigate thin-plate shear locking. `CTRIA3` membrane/bending is stiffer on coarse meshes (avoid in high-gradient skin bays). | Incompatible modes alleviate bending shear locking on rectangular elements, **but degrade severely on skewed/tapered swept-wing quads** and are unsupported in `*DYNAMIC` or `*SHELL SECTION, COMPOSITE`. | **Severe defect:** 12 spurious zero-energy hourglass modes; CalculiX automatic artificial hourglass stiffness (v2.3+) causes **3× bending/hourglass locking** on thin wingboxes (`2.952 mm` vs `8.859 mm`) or catastrophic hourglassing if under-stabilized. | **Free of shear locking and zero-energy hourglass propagation** in standard well-restrained meshes; matches Navier/CLPT plate buckling and modal frequencies within `< 1.5%` on 6×6+ meshes. |
| **Linear Buckling Geometric Stiffness ($K_g$)** | `SOL 105`: 2D mid-surface differential stiffness assembled from membrane stress resultants $(N_{xx}, N_{yy}, N_{xy})$ acting on out-of-plane slope gradients $(\partial w/\partial x, \partial w/\partial y)$. Subject to shell $K_g$ formulation sensitivity on warped/drilling/offset shells and `LOAD`+`PLOAD4` Issue #196 hazard. | `*BUCKLE` (ARPACK Lanczos): 3D continuum initial-stress stiffness $\int B_{NL}^T \hat{\sigma} B_{NL}\,dV$ evaluated at 2×2×2 Gauss points of `C3D8I`. Requires preload inside `*BUCKLE` step. | **Unreliable for buckling:** single Gauss point sits on mid-plane ($\zeta=0$), so through-thickness bending pre-stress vanishes from $K_g$, while artificial hourglass stiffness inflates $K_e$, overpredicting $\lambda_1$. | Full 2×2×2 Gauss integration captures both membrane and linear through-thickness bending stress gradients in 3D $K_g$. Requires preload (`*CLOAD`/`*DLOAD`) strictly inside the `*BUCKLE` step. |
| **Default Stress Recovery Location** | Element centroid $(\xi=0, \eta=0)$ at top/bottom fibers $Z_1 = -t/2$, $Z_2 = +t/2$ (`STRESS(CORNER)` / `BILIN` optional). | `*EL PRINT` writes 2×2×2 Gauss IPs ($\pm 1/\sqrt{3}$); `*EL FILE` writes extrapolated nodal averages to `.frd`. | `*EL PRINT` writes **1 mid-plane center IP** ($\zeta=0$, bending stress $= 0$!); `*EL FILE` projects constant IP stress to nodes. | `*EL PRINT` writes 8 Gauss IPs at $(\pm 1/\sqrt{3}, \pm 1/\sqrt{3}, \pm 1/\sqrt{3})$; `*EL FILE` extrapolates to expanded corner/midside nodes in `.frd`. |

---

## 4. Deep Physical Diagnosis of the Four `S37-LOC-DUAL-SOAK` Divergences

### 4.1 Wingbox with Ribs Linear Buckling Divergence (`64.059%`: `3.1430` vs `8.7450`)

Linear bifurcation buckling solves the generalized symmetric eigenvalue problem:
$$(K_e + \lambda_i K_g)\,\phi_i = \mathbf{0}, \qquad \lambda_1 = \min_{\phi \neq 0} \left( -\frac{\phi^T K_e \phi}{\phi^T K_g \phi} \right)$$

A `64.059%` relative divergence (`3.1430` in MYSTRAN 19.0.0 vs `8.7450` in CalculiX 2.24, a `2.7824×` stiffness-to-buckling ratio) is **physically incompatible with solver roundoff** and proves that the two solvers are solving different structural boundary-value problems:

1. **Multi-Normal `*KNOT` Rotational Clamping at Rib-Skin-Spar Intersections:** In a ribbed wingbox, every rib-to-skin and rib-to-spar intersection joins orthogonal shell normals ($\Delta\theta = 90^\circ$). CalculiX replaces the shared line of nodes with rigid-body `*KNOT` equations tying the expanded top and bottom 3D solid faces across all intersecting panels. On coarse meshes (1–3 elements across a rib bay), this artificially restrains the panel edge rotation along ribs and spars, shifting the effective plate buckling coefficient $k_c$ from simply-supported ($k_c = 4.00$ for SSSS uniaxial compression) toward fully clamped ($k_c \approx 6.97$ for CCCC, a `1.74×` jump from boundary stiffening alone).
2. **Elastic Stiffness Inflation ($K_e$) vs Geometric Stiffness Deficit ($K_g$) in 1st-Order Expanded Shells:** When `S4R` (`C3D8R`) or coarse `S4` (`C3D8I`) is used on thin skins ($b/t \ge 40$), artificial hourglass stabilization (in `S4R`) and single-element through-thickness expansion inflate $\phi^T K_e \phi$, while 1-point mid-plane integration omits local bending stress contributions in $K_g$. Compounded with `*KNOT` stiffening, $\lambda_1$ inflates by `2×–3×`.
3. **MYSTRAN 19.0.0 2D Shell Differential Stiffness ($K_g$) & `CTRIA3` Sensitivity:** In MYSTRAN `SOL 105`, `CQUAD4` (`MIN4`/`QUAD4K`) and `CTRIA3` assemble 2D mid-surface differential stiffness from $(N_{xx}, N_{yy}, N_{xy})$ only; warped quads, non-zero `ZOFFS` offsets, or coarse `CTRIA3` gussets can under-stiffen or decouple in-plane/drilling geometric stiffness, producing lower local skin/web modes (`3.1430`) than 3D-expanded shells (`8.7450`).
4. **Local vs Global Buckling Mode Switching:** If Mode 1 in MYSTRAN is a localized inter-rib skin or web shear buckle ($\lambda_1 = 3.1430$) while `*KNOT`/hourglass stiffening in CalculiX suppresses that local bay mode so the lowest converged mode becomes a higher multi-bay or global wingbox mode ($\lambda_1 = 8.7450$), comparing scalar $\lambda_1$ without verifying modal equivalence (or refining the bay mesh with `S8R`) yields an invalid, unconservative parity check.

**Mandatory Engineering Mitigation:**
- Prohibit `S4R` for linear buckling parity; mandate `S8R` (`C3D20R`) with at least 4 quadratic elements per expected buckling half-wavelength across each rib bay.
- Block any dual-solver buckling run with $\delta_{\text{rel}}(\text{BLF}_1) > 5.0\%$ (`FEM_BUCKLING_PARITY_EXCEEDED`), and escalate $\delta_{\text{rel}}(\text{BLF}_1) > 20.0\%$ with explicit `FEM_SOL105_SHELL_KG_DIVERGENCE` diagnostic requiring mode-shape inspection and analytical plate/column bounding (NASA SP-8007 / Navier / Bruhn).

### 4.2 CalculiX `S4R` Hourglass Locking (`2.952 mm` vs `8.859 mm`, `-66.678%`)

In `S37-LOC-DUAL-SOAK`, switching the CalculiX wingbox mesh to `S4R` collapsed tip displacement from `8.859 mm` to `2.952 mm`:
$$\delta_{\text{rel}} = \frac{|2.952 - 8.859|}{8.859} = 0.666780 \ (66.678\%), \qquad \frac{u_{\text{S4R}}}{u_{\text{ref}}} = 0.333220, \qquad \frac{u_{\text{ref}}}{u_{\text{S4R}}} = 3.0010\times$$

- **Why `S4R` Locks in CalculiX:** Unlike Abaqus's native 2D shell `S4R` (which uses 5+ through-thickness Simpson/Gauss section points on a true 2D Mindlin shell), **CalculiX `S4R` maps to a 3D `C3D8R` solid brick with 1 single Gauss point at the brick center**. Pure shell bending creates zero strain at that single point, exciting the brick's 12 zero-energy hourglass modes. CalculiX automatically adds artificial hourglass stabilization stiffness (scaled from shear modulus $G$ and brick dimensions) to prevent singular stiffness matrices. In thin-walled aerospace shells ($L/t \gg 10$) joined at folded box corners (`*KNOT`), this artificial hourglass penalty + linear brick shear lock over-stiffens global bending by `~3×`, producing dangerously unconservative displacement and buckling predictions.
- **Detection Gate:** `b5_fem_v2_parity.py` inspects the `.inp` deck statically (`*ELEMENT, TYPE=S4R` -> `FEM_S4R_ELEMENT_FORBIDDEN_FOR_PARITY`) AND checks the quantitative displacement ratio $u_{\text{CalculiX}} / u_{\text{MYSTRAN}} \notin [0.85, 1.15]$ (`FEM_S4R_HOURGLASS_LOCKING`), blocking the run fail-closed.

### 4.3 Unribbed Wingbox Tip Point-Load Singularity (`18.14 mm` vs `9.92 mm`, `45.314%`)

When a concentrated load (`FORCE` / `*CLOAD`) is applied directly to a single tip corner node of an **unribbed** thin-walled wingbox:
$$\delta_{\text{rel}} = \frac{|18.14 - 9.92|}{18.14} = 0.453142 \ (45.314\%), \qquad \frac{u_{\text{MYSTRAN}}}{u_{\text{CalculiX}}} = 1.8286\times$$

- **Structural Mechanics Root Cause:** By Saint-Venant's principle and thin-walled box-beam theory (Vlasov / Megson / Bruhn), a closed thin-walled box without transverse diaphragms (ribs) has very low distortional stiffness against cross-sectional lozenging/ovalization. Furthermore, a concentrated point force on a 2D Kirchhoff/Mindlin plate (`MYSTRAN CQUAD4`) introduces a **mesh-dependent local indentation singularity** ($w_{\text{local}} \propto P/D$) at the loaded node, driving total nodal tip deflection to `18.14 mm`. In CalculiX, the loaded corner node sits at the intersection of the skin and spar web, so CalculiX automatically creates a **rigid 3D `*KNOT`** spanning the expanded thickness nodes of both walls—locally rigidifying the fold angle and suppressing corner indentation (`9.92 mm`).
- **Detection Gate:** When both decks lack tip rib/diaphragm stiffening and lack `RBE3` / `*DISTRIBUTING` coupling while applying a concentrated tip point load, any displacement divergence $> 5.0\%$ raises `FEM_UNRIBBED_TIP_POINT_LOAD_SINGULARITY` alongside `FEM_DISPLACEMENT_PARITY_EXCEEDED`.

### 4.4 `pCRM9` Stress Sampling Gap (`37.747%` Centroid vs Gauss IP) & Exact Pure-`Decimal` Extrapolation

In `S37-LOC-DUAL-SOAK`, comparing MYSTRAN `pCRM9` shell stresses against raw CalculiX `*EL PRINT` integration-point stresses produced a **`37.747%` gap** even on well-behaved static solutions.

#### Mathematical Derivation (`C3D20R` / `S8R` $2\times 2\times 2$ Gauss Points $\to$ `PSHELL` Centroid `Z1`/`Z2`)

A CalculiX `S8R` element expands into a `C3D20R` 20-node brick integrated at 8 Gauss points located at natural coordinates $(\xi_a, \eta_b, \zeta_c) \in \{-g, +g\}^3$ where $g = 1/\sqrt{3} \approx 0.5773502692$.

Let $\sigma^{(i)}$ ($i \in \{1,\dots,8\}$) denote the 6-component Cauchy stress tensor $(\sigma_{xx}, \sigma_{yy}, \sigma_{zz}, \tau_{xy}, \tau_{xz}, \tau_{yz})$ at each Gauss point, partitioned into the 4 top-layer Gauss points ($\zeta = +1/\sqrt{3}$) and 4 bottom-layer Gauss points ($\zeta = -1/\sqrt{3}$):

1. **Top & Bottom Gauss-Plane Averages (at element mid-plan $\xi = 0, \eta = 0$):**
   $$\bar{\sigma}_{\text{top,IP}} = \frac{1}{4}\sum_{\zeta = +g} \sigma^{(i)}, \qquad \bar{\sigma}_{\text{bot,IP}} = \frac{1}{4}\sum_{\zeta = -g} \sigma^{(i)}$$
2. **Exact Membrane & Gauss-Plane Bending Decomposition:**
   $$\sigma_{\text{mem}} = \frac{\bar{\sigma}_{\text{top,IP}} + \bar{\sigma}_{\text{bot,IP}}}{2}, \qquad \sigma_{\text{bend,IP}} = \frac{\bar{\sigma}_{\text{top,IP}} - \bar{\sigma}_{\text{bot,IP}}}{2}$$
3. **Exact Linear Extrapolation to Outer Shell Fibers ($\zeta = \pm 1$, i.e. NASTRAN `PSHELL` $Z_1 = -t/2$, $Z_2 = +t/2$):**
   Because Kirchhoff/Mindlin shell bending strain varies linearly across $\zeta \in [-1, +1]$ and the Gauss planes lie at $\zeta = \pm 1/\sqrt{3}$, the exact outer-fiber scaling factor is $\sqrt{3} \approx 1.7320508076$:
   $$\sigma_{\text{centroid}}(0, 0, Z_2 = +t/2) = \sigma_{\text{mem}} + \sqrt{3}\,\sigma_{\text{bend,IP}}$$
   $$\sigma_{\text{centroid}}(0, 0, Z_1 = -t/2) = \sigma_{\text{mem}} - \sqrt{3}\,\sigma_{\text{bend,IP}}$$
4. **Why Raw Comparison Fails by `37.747%` (and up to `42.265%` in pure bending):**
   - For pure bending ($\sigma_{\text{mem}} = 0$), the raw Gauss-IP stress equals $\sigma_{\text{outer}} / \sqrt{3} \approx 0.577350\,\sigma_{\text{outer}}$, an immediate **`42.265%` unconservative under-prediction** of outer-fiber stress!
   - For a combined bending-dominated skin bay on `pCRM9` (`~89.31%` bending + `~10.69%` membrane, or combined bending + steep in-plane chordwise/spanwise gradient between centroid and $(\pm 1/\sqrt{3}, \pm 1/\sqrt{3})$), raw `*EL PRINT` Gauss-IP stress differs from MYSTRAN centroidal `Z1`/`Z2` stress by **`37.747%`**.
   - Applying `extrapolate_gauss_ip_to_shell_centroid_decimal(...)` recovers the exact centroid outer-fiber tensor (`Z1`/`Z2`) in pure 34-digit `Decimal`, collapsing the artificial sampling artifact so genuine solver parity (`< 5%`) can be verified cleanly.

---

## 5. Pre-Registered `B5-FEM-v2` Acceptance Gates & Blocking Error Codes

All gates are enforced deterministically in `src/evidence_benchmarks/suites/b5_fem_v2_parity.py`:

| Gate / Diagnostic Code | Severity | Physical Threshold (`Decimal`) | Trigger Condition |
| :--- | :---: | :---: | :--- |
| `DualSolverLicenseBoundaryError` | `FATAL` | `gpl_runtime_linked == False` | Attempted GPL/AGPL in-process linking or non-isolated copyleft invocation mode. |
| `FEM_SOLVER_FATAL_OR_OVERFLOW` | `CRITICAL` | `0` fatals / `0` `****` | `USER FATAL MESSAGE`, `*ERROR`, or Fortran `****` numeric overflow in `.f06`/`.dat`. |
| `FEM_CALCULIX_BUCKLE_MISSING_INSTEP_LOAD` | `CRITICAL` | Required | CalculiX `*BUCKLE` step lacks in-step `*CLOAD`/`*DLOAD` preload (spurious `BLF ~ 1e12` trap). |
| `FEM_NEGATIVE_OR_MISSING_BUCKLING_MODE` | `CRITICAL` | `BLF_1 > 0` | No positive buckling load factor extracted from buckling solver output. |
| `FEM_BUCKLING_PARITY_EXCEEDED` | `CRITICAL` | `rel_diff <= 0.05` (`5.0%`) | `|BLF1_MYSTRAN - BLF1_CCX| / max(|BLF1_MYSTRAN|, |BLF1_CCX|) > 0.05`. |
| `FEM_SOL105_SHELL_KG_DIVERGENCE` | `CRITICAL` | `rel_diff <= 0.20` (`20.0%`) | Severe shell buckling divergence (`> 20%`, e.g. S37 `64.059%`) indicating $K_g$/`*KNOT`/mode-switch mismatch. |
| `FEM_S4R_ELEMENT_FORBIDDEN_FOR_PARITY` | `CRITICAL` | `uses_s4r == False` | CalculiX `.inp` declares `*ELEMENT, TYPE=S4R` (1-pt `C3D8R` brick). |
| `FEM_S4R_HOURGLASS_LOCKING` | `CRITICAL` | `ratio in [0.85, 1.15]` | CalculiX `S4R` displacement ratio $u_{\text{CCX}}/u_{\text{MYSTRAN}} < 0.85$ (locking, e.g. `0.3332`) or $> 1.15$ (hourglass softening). |
| `FEM_UNRIBBED_TIP_POINT_LOAD_SINGULARITY` | `CRITICAL` | `rel_diff <= 0.05` on unribbed tip | Concentrated tip `FORCE`/`*CLOAD` on unribbed box without `RBE3`/`*DISTRIBUTING` causing `> 5%` deflection divergence (e.g. S37 `45.314%`). |
| `FEM_DISPLACEMENT_PARITY_EXCEEDED` | `CRITICAL` | `rel_diff <= 0.05` (`5.0%`) | Static peak displacement relative difference exceeds `5.0%`. |
| `FEM_STRESS_SAMPLING_LOCATION_MISMATCH` | `CRITICAL` | Exact location match | Comparing incompatible stress sampling locations (e.g., `CENTROID_FIBER` vs raw `GAUSS_IP` or `NODAL_EXTRAPOLATED`). |
| `FEM_STRESS_PARITY_EXCEEDED` | `CRITICAL` | `rel_diff <= 0.05` (`5.0%`) | Peak von Mises stress relative difference exceeds `5.0%`. |

### Reproducible Offline Mini-Deck Suite (`7` Cases, `<= 500` Nodes Each)

1. `wingbox_ribbed_buckling_s37_divergence_trap` (`MUST_BLOCK_OR_FAIL`): Reproduces exact S37 `3.1430` vs `8.7450` (`64.059%`) ribbed wingbox buckling divergence.
2. `wingbox_s4r_hourglass_locking_trap` (`MUST_BLOCK_OR_FAIL`): Reproduces exact S37 `2.952 mm` vs `8.859 mm` (`66.678%`, ratio `0.3332`) CalculiX `S4R` hourglass locking.
3. `wingbox_unribbed_tip_load_trap` (`MUST_BLOCK_OR_FAIL`): Reproduces exact S37 `18.14 mm` vs `9.92 mm` (`45.314%`) unribbed wingbox tip point-load divergence.
4. `pcrm9_centroid_vs_gauss_ip_trap` (`MUST_BLOCK_OR_FAIL`): Reproduces exact S37 `37.747%` `pCRM9` stress gap from un-normalized `CENTROID_FIBER` vs raw `GAUSS_IP` comparison.
5. `wingbox_ribbed_buckling_s8r_clean_control` (`VALID_PASS`): Clean ribbed wingbox with `CQUAD4` vs `S8R` (`C3D20R`), refined bay mesh, and `< 2%` buckling/displacement/stress parity (anti-paranoia control).
6. `pcrm9_extrapolated_centroid_clean_control` (`VALID_PASS`): Same `pCRM9` 8-IP Gauss stress tensor mapped through `extrapolate_gauss_ip_to_shell_centroid_decimal` to outer fibers `Z1`/`Z2`, resolving the `37.747%` gap to `< 1%` parity.
7. `ssss_plate_navier_buckling_clean_control` (`VALID_PASS`): Independent analytical Navier thin-plate buckling oracle (`compute_plate_uniaxial_buckling_decimal`, `200×200×2.0 mm` Al 7075-T6, $k_c = 4.0$) verifying both MYSTRAN `CQUAD4` and CalculiX `S8R` within `< 2%` of closed-form theory (zero circularity).

---

## 6. Evidence Separation & Industrial Validation Boundaries

1. **Deterministic Python & Reported `S37-LOC-DUAL-SOAK` Evidence:**
   - All divergence percentages (`64.059%`, `66.678%`, `45.314%`, `37.747%`), stiffening ratios (`2.7824×`, `3.0010×`, `1.8286×`), exact Gauss-to-outer-fiber scaling ($\sqrt{3} \approx 1.732051$, pure-bending deficit `42.265%`), and analytical Navier buckling targets are computed deterministically in pure `Decimal` inside `src/evidence_benchmarks/suites/b5_fem_v2_parity.py` and verified offline in `tests/test_b5_fem_v2_parity.py`.
2. **Verified Public Solver Documentation & Structural Standards:**
   - MYSTRAN open-source repository (MIT license; `CQUAD4` `MIN4`/`MIN4T`/`QUAD4K`, `CTRIA3` `MIN3`, `SOL 105` linear buckling, Issue #196 `LOAD`+`PLOAD4` advisory).
   - CalculiX CrunchiX User's Manuals v2.20–2.24 (GPL-2.0-only; Sections 6.2.2–6.2.5 `C3D8R`/`C3D8I`/`C3D20R` 3D solid shell expansion, automatic `*KNOT` generation, `*EL PRINT` integration points vs `*EL FILE` extrapolated nodal `.frd` output).
   - Public aerospace thin-walled structures & buckling references: NASA SP-8007 (1968), NAFEMS TNSB Rev. 3, Bruhn (*Analysis and Design of Flight Vehicle Structures*), Megson (*Aircraft Structures for Engineering Students*), and Niu (*Airframe Stress Analysis and Sizing*).
3. **Engineering Recommendations Requiring Industrial Qualification (Human CVE Scope):**
   - **Live External Dual-Solver Soak Outside CI:** Execute the emitted `.bdf` (MYSTRAN 19.0.0 MIT) and `.inp` (CalculiX 2.24 GPLv2 CLI) mini-decks on target Linux/Windows workstations with mesh-refinement studies (`h`-refinement and `S8R` vs `CQUAD4` MAC mode correlation) before qualifying any automated buckling gate on production airframe models.
   - **Nonlinear Post-Buckling & Imperfections:** Linear eigenvalue buckling (`SOL 105` / `*BUCKLE`) ignores geometric imperfections, plasticity, and fastener slip; industrial primary-structure certification requires nonlinear Riks/arc-length analysis and coupon/subcomponent test correlation signed off by a qualified human CVE/DER.

---

> **Mandatory Compliance Notice:** This tool assists a human reviewer. It does not determine compliance.
