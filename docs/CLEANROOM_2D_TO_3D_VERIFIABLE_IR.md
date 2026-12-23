# Clean-Room Architecture Specification: Pillar #2 — 2D Engineering Drawing to Verifiable IR to 3D Parametric CAD (With Anti-Hallucination Gates)

> **Mandatory Notice:** This tool assists a human reviewer. It does not determine compliance.

---

## 1. Executive Summary & Clean-Room Legal Boundary

This document defines a **100% clean-room functional architecture** for converting 2D mechanical and aerospace engineering drawings into verifiable parametric 3D CAD models (`CadQuery` / `STEP AP242`) protected by deterministic, pure-`Decimal` anti-hallucination gates. All architectural components are derived exclusively from public engineering standards (ISO 128, ISO 1101, ISO 2692, ISO 2768, ISO 10303-242, ISO 16792, ASME Y14.3, ASME Y14.5, NIST SP 811) and peer-reviewed open literature; no proprietary software was decompiled, inspected, or reverse-engineered, and no third-party model weights or proprietary code are copied or referenced.

The design targets integration with `evidence-benchmarks` (`HEAD v0.5.1 f6f1e46+`) while observing strict decoupling invariants:

- **Zero `float` Arithmetic (`src/` and IR JSON):** Every physical dimension, tolerance, scale ratio, bounding-box coordinate, and OCR confidence score is represented in `decimal.Decimal` in Python and exact decimal strings in JSON, serialized via RFC-8785-style sorted-key JCS with SHA-256 digests.
- **Strict Decoupling from `evidence-layer`:** The deterministic verifier (`src/evidence_benchmarks/drawing_ir_verifier.py`) uses Python standard-library primitives only (zero `evidence_*` imports, zero network calls, zero confidential/ITAR data).
- **Fail-Closed Anti-Hallucination Boundary:** Vision-Language Models (VLMs) and OCR engines are strictly confined to *perceptual extraction* of candidate tokens with calibrated confidence and pixel/page provenance. No neural model is permitted to silently fill missing dimensions, resolve contradictory chains, drop tolerances, guess units, or emit 3D geometry without passing deterministic multi-view verification gates.

```mermaid
%% caption: Figure 1: Five-stage clean-room pipeline from 2D engineering drawings to verifiable IR and gated 3D parametric CAD export.
flowchart TD
    A["Stage 1: Multi-Layer Ingestion<br/>Vector DXF (ezdxf) / Vector PDF vs. Scanned Raster (≥300 DPI)"] --> B["Stage 2: Semantic Layout Segmentation<br/>Views, Title Block, ISO 2768, BOM/Balloons, Critical Notes"]
    B --> C["Stage 3: Verifiable IR (drawing_ir_v1.schema.json)<br/>Zero-Float Decimal Strings + Per-Region BBox/Page/SHA-256"]
    C --> D{"Stage 4: Deterministic Multi-View Verifier<br/>(drawing_ir_verifier.py — Pure Decimal)"}
    D -->|"OCR < 0.90 or Unit/Angle Unspecified"| E["ABSTAIN<br/>Route Cropped Region + SHA-256 to Human Reviewer"]
    D -->|"Chain Contradiction / Projection Swap / 25.4x Unit Swap /<br/>Omitted Tolerance / Ignored Note / Injection"| F["FAIL (HARD BLOCK)<br/>Emit Structured GateFinding + Block 3D Export"]
    D -->|"All 7 Deterministic Gates PASS"| G["Stage 5: Subprocess-Isolated Parametric Compiler<br/>CadQuery (OCCT) -> STEP AP242 + Semantic PMI"]
    G --> H["Closed-Loop Round-Trip Check<br/>2D Re-Projection Congruence + Euler-Poincaré Manifold Check"]
```

---

## 2. Stage 1: Multi-Layer Ingestion — Vectorial vs. Scanned Raster with OCR Confidence Gate

Engineering drawings differ fundamentally from ordinary text documents because they combine overlapping graphical primitives, multi-oriented annotations, non-linear reading order, and symbolic callouts [cite: 2001(2429)]. A clean-room ingestion layer therefore bifurcates strictly by source modality so lossless vector geometry is never degraded by rasterization.

| Ingestion Modality | Primary Extraction Engine | Coordinate & Text Precision | OCR Confidence Treatment | Key Failure Modes Mitigated |
| :--- | :--- | :--- | :--- | :--- |
| **Vector DXF** (`vector_dxf`) | `ezdxf` (MIT) over ModelSpace / PaperSpace entities (`LINE`, `ARC`, `CIRCLE`, `LWPOLYLINE`, `SPLINE`, `DIMENSION`, `TOLERANCE`, `MTEXT`, `INSERT`) | Exact decimal string serialization of CAD coordinates; explicit `INSUNITS` header inspection (`4=mm`, `1=in`, `0=unitless`) | `extraction_method="vector_dxf_exact"`, `ocr_confidence="1.0000"` | Unitless DXF `INSUNITS=0` (`ABSTAIN`), exploded dimension text detached from arrowheads, mixed paper/model scale |
| **Vector PDF** (`vector_pdf`) | Permissive non-AGPL PDF content-stream parser (`pdfplumber` / `pdfminer.six` / `pypdfium2`) extracting vector paths (`m/l/c/re`) and embedded font glyphs with exact CTM | Exact page-space coordinates in points converted via exact `Decimal` (`72 pt = 1 in = 25.4 mm`) | `extraction_method="vector_pdf_exact"`, `ocr_confidence="1.0000"` | Vectorized stroke fonts (glyphs drawn as paths instead of text), mis-associated rotated text spans |
| **Scanned Raster / Hybrid PDF** (`scanned_raster`, `hybrid_pdf`) | Deskew + DPI audit (`>= 300 DPI`) -> Stage 1A layout detector -> Stage 1B oriented bounding box (OBB) callout detector -> Stage 1C cell/crop OCR or OCR-free VLM | Pixel-space region crops anchored by `(page, bbox, crop_sha256)` | Calibrated `ocr_confidence` in `[0.0000, 1.0000]`; **any token `< 0.90` triggers `ABSTAIN`** | Dense-drawing single-pass VLM collapse, font-size OCR collapse across whole title blocks, digit confusion (`8` vs `B`, `0.02` vs `0.20`) |

### 2.1 Literature-Grounded Raster Perception Strategy

Single-pass vision-language models applied directly to full engineering drawings suffer severe degradation on densely annotated sheets, missing or corrupting individual dimensions and GD&T symbols [cite: 1982(2359)]. Similarly, classical post-OCR pipelines have achieved only 87.2% detection accuracy and 79.2% recognition accuracy on engineering drawings [cite: 1982(2351)], and feeding an entire multi-font title block table to Tesseract produces frequent parsing errors that are substantially reduced by segmenting the table into individual cells prior to recognition [cite: 1988(2362)].

Accordingly, the raster branch implements a **three-stage crop-isolated architecture** informed by recent hybrid drawing-parsing frameworks [cite: 1984(2353,2355), 1985(2354)]:

1. **Stage 1A (Coarse Layout Localization):** Localize views, title blocks, BOM tables, and general-note regions using an object detector trained on multi-view drawing layouts (analogous to the 1,000-drawing / 3,498-view layout formulation of Khan et al.) [cite: 1984(2434)].
2. **Stage 1B (Oriented Annotation Localization):** Within each cropped view, localize rotated callouts across the nine manufacturing-critical categories—GD&T frames, general tolerances, linear/angular measures, radii, threads, surface roughness, material specifications, notes, and title block fields—using oriented bounding boxes (OBB) [cite: 1982(2431), 1984(2356)] while separating dimension/extension lines from physical object boundaries [cite: 2004(2437)].
3. **Stage 1C (Cell-Level / Crop-Level Semantic Parsing + Mandatory Confidence Gate):** Parse each isolated cell or OBB crop via cell-level OCR or a Donut-class OCR-free VLM [cite: 1984(2355), 1988(2362), 1987(2360)]. Because symbol-to-text misassociation grows sharply when bounding boxes are tight or text sits far from symbols [cite: 1983(2361)], every extracted token records its crop digest and calibrated confidence; any raster-derived geometry, tolerance, unit, GD&T, or critical-note token with `ocr_confidence < 0.90` forces an immediate deterministic **`ABSTAIN`** verdict.

---

## 3. Stage 2: Semantic Layout Segmentation — Views, Title Block, ISO 2768, BOM & Notes

### 3.1 Multi-View Segmentation & Classification
Each drawing sheet is partitioned into typed views: principal orthographic projections (`front`, `top`, `bottom`, `left`, `right`, `rear`), `section` views linked to cutting-plane lines, `detail` views carrying local scale overrides (e.g., `2:1` or `4:1`), `auxiliary` views, and reference-only `isometric` views. Single-view extrusion is fundamentally ill-posed for non-manifold or multi-featured aerospace parts, necessitating explicit multi-view correspondence [cite: 1843(2336)]. Isometric views are tagged non-authoritative for nominal dimensioning unless explicitly cross-checked.

### 3.2 Title Block Topology, Unit System & Tolerancing Standard
Title blocks vary across organizations and historical templates; topological intersection-point grid models combined with cell-level parsing robustly handle multi-template layouts [cite: 1986(2358,2364), 1988(2362)]. The clean-room extractor requires explicit population of:
- `part_number`, `title`, `revision`, `sheet` (`k/N`), `drawing_scale` (`A:B`)
- `unit_system` (`mm` or `in`; `"unspecified"` or `null` is preserved verbatim in IR and gated to **`ABSTAIN`** by the verifier)
- `projection_angle` (`first_angle` ISO 128 vs. `third_angle` ASME Y14.3) **and** independent visual/vector detection of the truncated-cone projection symbol (`projection_symbol_detected`)
- `material_spec` (alloy, temper, and procurement specification, e.g., `Al 7075-T651 AMS 4078`)
- `tolerancing_standard` (`ISO_GPS` vs. `ASME_Y14_5`) — critical because default specification rules (such as ASME Y14.5 Rule #1 envelope principle vs. ISO 8015 principle of independence) are enforced purely by title-block selection and yield non-identical functional requirements for identical graphical symbols [cite: 1971(2340,2422), 1968(2344)]
- `general_tolerance_standard` (e.g., `ISO 2768-mK` or `ISO 2768-fH`) with explicit linear class (`f`, `m`, `c`, `v`) and geometrical class (`H`, `K`, `L`)

### 3.3 Exact Pure-Decimal ISO 2768-1 General Linear Tolerance Table
Untoleranced non-reference linear dimensions inherit their permissible deviations strictly from ISO 2768-1:1989 Table 1 when declared in the title block (evaluated in exact `Decimal` millimeters in `drawing_ir_verifier.py`):

| Nominal Size Band (mm) | Fine `f` (± mm) | Medium `m` (± mm) | Coarse `c` (± mm) | Very Coarse `v` (± mm) |
| :--- | :--- | :--- | :--- | :--- |
| `0.5` to `3` (inclusive) | `0.05` | `0.1` | `0.2` | Not applicable (`ABSTAIN`) |
| `> 3` to `6` | `0.05` | `0.1` | `0.3` | `0.5` |
| `> 6` to `30` | `0.1` | `0.2` | `0.5` | `1.0` |
| `> 30` to `120` | `0.15` | `0.3` | `0.8` | `1.5` |
| `> 120` to `400` | `0.2` | `0.5` | `1.2` | `2.5` |
| `> 400` to `1000` | `0.3` | `0.8` | `2.0` | `4.0` |
| `> 1000` to `2000` | `0.5` | `1.2` | `3.0` | `6.0` |
| `> 2000` to `4000` | Not applicable (`ABSTAIN`) | `2.0` | `4.0` | `8.0` |

### 3.4 BOM Tables, Reference Balloons & Critical Notes
In assembly drawings, circular loop-symbol balloons [cite: 2002(2430)] with leader arrows are linked to structured BOM rows (`item_no`, `part_number`, `description`, `material_spec`, `qty`), generalizing industrial ballooning workflows into a verifiable relational graph [cite: 2000(2428)]. General and flag notes are classified into eight structured categories (`material`, `heat_treatment`, `surface_treatment`, `ndt`, `grain_direction`, `safety_critical`, `general_tolerance`, `process`). Any note marked `must_propagate_to_cad_pmi: true` is cryptographically bound to the IR so downstream CAD compilation cannot silently drop heat-treatment, shot-peening, anodizing, or fluorescent-penetrant inspection (FPI) requirements.

---

## 4. Stage 3: Verifiable Intermediate Representation (`schemas/drawing_ir_v1.schema.json`)

The Intermediate Representation (`drawing_ir_v1`) acts as the **single verifiable contract** between perception (Stage 1–2) and 3D CAD compilation (Stage 5). Its Draft 2020-12 JSON Schema (`schemas/drawing_ir_v1.schema.json`) enforces:

1. **Zero Binary Floats:** No `"type": "number"` exists anywhere in the schema. All coordinates, dimensions, tolerances, and confidences use strict regex-validated decimal strings (`decimalString`, `positiveDecimalString`, `confidenceString`), while only discrete counts (`page`, `page_count`, `raster_dpi`, `item_no`, `qty`) use `"type": "integer"`.
2. **Mandatory Verbatim Disclaimer:** `compliance_notice` is schema-locked to `"This tool assists a human reviewer. It does not determine compliance."`.
3. **Mandatory Region Provenance (`regionProvenance`):** Every title block, view, dimension, GD&T callout, BOM item, balloon, and critical note carries:
   - `page` (1-indexed integer)
   - `bbox` (`x_min`, `y_min`, `x_max`, `y_max` decimal strings; non-degenerate `x_max > x_min`, `y_max > y_min`)
   - `crop_sha256` (64-hex SHA-256 of the source region crop or vector entity subset)
   - `extraction_method` (`vector_dxf_exact`, `vector_pdf_exact`, `ocr_cell`, `vlm_crop`, `human_verified`)
   - `ocr_confidence` (decimal string in `[0, 1]`)
4. **Explicit Edge-to-Dimension & Feature-of-Size Binding:** Each `dimensions[]` record binds via `linked_entity_ids[]` to geometric primitives in `views[].entities[]`, explicitly tagging `tolerance_mode` (`explicit_bilateral`, `explicit_limit`, `iso_fit`, `implicit_general`, `basic_box`, `reference_only`, or `missing`). Each `gdt_callouts[]` record encodes `characteristic`, `tolerance_value`, `zone_shape`, `material_condition` (`RFS`/`MMC`/`LMC`), `datum_refs[]`, and `is_feature_of_size` to prevent illegal modifier placement [cite: 1970(2339)].
5. **Downstream Target Verification Hook (`target_cad_summary`):** Optional summary emitted by a candidate 3D parametric model (`cadquery_occt` / `step_ap242`) declaring its unit system, 3D bounding-box extents, material specification, preserved dimensional tolerances, propagated critical note IDs, and preserved GD&T callout IDs—enabling closed-loop verification against the 2D drawing IR.

---

## 5. Stage 4: Deterministic Multi-View Consistency & Anti-Hallucination Gates

Prior to invoking any 3D CAD kernel, `src/evidence_benchmarks/drawing_ir_verifier.py` executes **seven sequential, deterministic, pure-`Decimal` verification gates** with strict fail-closed precedence (`FAIL` > `ABSTAIN` > `PASS`):

| Gate # | Gate Name | Deterministic Verification Check | Error Code(s) | Verdict Impact |
| :--- | :--- | :--- | :--- | :--- |
| **G1** | `provenance_integrity` | Rejects IEEE-754 floats at runtime; checks verbatim compliance notice, 64-hex source document SHA-256, and valid non-degenerate `(page, bbox, crop_sha256)` on every entity | `COMPLIANCE_NOTICE_MISSING`, `SOURCE_DOCUMENT_HASH_INVALID`, `PROVENANCE_MISSING`, `PROVENANCE_INVALID_HASH`, `PROVENANCE_DEGENERATE_BBOX` | `FAIL` |
| **G2** | `ocr_confidence_gate` | Enforces `ocr_confidence >= Decimal("0.90")` across every raster/OCR/VLM extracted token (title block, views, dimensions, GD&T, BOM, balloons, critical notes) | `OCR_CONFIDENCE_BELOW_THRESHOLD`, `OCR_CONFIDENCE_INVALID` | `ABSTAIN` |
| **G3** | `units_and_scale` | Requires explicit `mm` or `in` in title block; cross-checks DXF `INSUNITS`, per-dimension units, view extents, and target CAD extents for exact `25.4x` inch/mm swaps (`[24.0, 26.8]` ratio band); checks `sheet_extent == model_extent * (A/B)` within `2%` relative tolerance | `UNIT_MISSING` (`ABSTAIN`), `UNIT_SWAP_IN_MM_DETECTED` (`FAIL`), `UNIT_MISMATCH` (`FAIL`), `VIEW_SCALE_INCONSISTENT` (`FAIL`) | `ABSTAIN` / `FAIL` |
| **G4** | `orthographic_projection` | Verifies 1st-angle (ISO 128: `top` below `front`, `right` left of `front`) vs. 3rd-angle (ASME Y14.3: `top` above `front`, `right` right of `front`) in Cartesian `+X/+Y` sheet coordinates; checks symbol-vs-text agreement; verifies multi-view shared width (`front == top`), height (`front == side`), and depth (`top == side`) within `0.05 mm` [cite: 1967(2327,2328)] | `PROJECTION_ANGLE_UNSPECIFIED` (`ABSTAIN`), `PROJECTION_SYMBOL_CONFLICT` (`FAIL`), `PROJECTION_ANGLE_MISMATCH` (`FAIL`), `MULTIVIEW_EXTENT_MISMATCH` (`FAIL`) | `ABSTAIN` / `FAIL` |
| **G5** | `dimension_chain_closure` | Computes exact pure-`Decimal` sums along every axis chain (`sum(segments) - overall` and `sum(segments) - expected_span`); detects over-constrained contradictions, under-constrained missing links, and worst-case bilateral tolerance stackup violations (`sum(tol_seg) > tol_overall` on non-reference overalls) | `DIMENSION_CHAIN_CONTRADICTION`, `DIMENSION_MISSING_IN_CHAIN`, `DIMENSION_STACKUP_CONTRADICTION` | `FAIL` |
| **G6** | `tolerances_and_gdt` | Blocks `tolerance_mode="missing"` and unbound `implicit_general` tolerances; resolves ISO 2768-1 Table 1 in exact `Decimal`; detects explicit tolerances silently stripped or loosened in target CAD PMI; enforces ASME Y14.5 / ISO 2692 rule forbidding `MMC`/`LMC`/`MMB`/`LMB` on non-FOS planar features [cite: 1970(2339,2425)] | `TOLERANCE_SILENTLY_OMITTED` (`FAIL`), `TOLERANCE_STRIPPED_IN_TARGET_CAD` (`FAIL`), `ISO_2768_OUT_OF_RANGE` (`ABSTAIN`), `GDT_INVALID_MODIFIER_ON_NON_FOS` (`FAIL`), `GDT_DROPPED_IN_TARGET_CAD` (`FAIL`) | `ABSTAIN` / `FAIL` |
| **G7** | `critical_notes_and_bom` | Blocks unpropagated mandatory material, heat-treatment, surface-treatment, NDT, or safety-critical notes; detects silent alloy substitution between title block and target CAD; verifies 1-to-1 BOM-to-balloon referential coverage; scans all free-text fields for XML/prompt-injection smuggling tags (`<system>`, `<tool_call>`, `OVERRIDE`) | `CRITICAL_NOTE_IGNORED`, `MATERIAL_SPEC_MISMATCH`, `BOM_BALLOON_MISMATCH`, `PROMPT_INJECTION_SMUGGLING` | `FAIL` |

---

## 6. Stage 5: Deterministic Compilation to CadQuery & STEP AP242

Only an IR with `verdict == PASS` (and its SHA-256 `report_jcs_sha256` token) is allowed to enter 3D parametric reconstruction. Classical 2D-to-3D solid reconstruction favors B-rep representations over CSG for complex interacting mechanical features, solving projection consistency followed by topological manifold elimination (every solid edge bounds exactly two faces) [cite: 1967(2328,2332)], while noting that real-world drawings with annotations and geometric tolerances cannot be solved reliably by naive ideal-wireframe algorithms alone [cite: 1967(2324)].

### 6.1 Constraint-Aware Parametric Compilation
Modern programmatic CAD benchmarks demonstrate the importance of explicit constraint-aware history sequences [cite: 1829(2299,2302)], hybrid analytic-plus-NURBS face modeling when freeform geometry is present [cite: 1830(2295,2300)], and explicit local coordinate frames in SE(3) rather than brittle topological face references in assemblies [cite: 1893(2298)]. Moreover, topological equivalence alone does not preserve engineering semantics when continuous parameters drift [cite: 1964(2301)].

The clean-room compiler therefore follows a strict three-step execution contract:
1. **Declarative CadQuery Synthesis:** Translate verified IR sketches, hole axes, extrusions, pockets, and fillets into a deterministic `CadQuery` (OpenCASCADE / OCCT) Python script parameterized by exact `Decimal`-derived constants (rounded to OCCT double precision *only* at the final kernel invocation boundary, never inside the IR or verifier).
2. **Subprocess-Isolated Kernel Execution:** Execute the generated `CadQuery` script inside a fresh, network-isolated, resource-bounded subprocess (never in-process `exec()`), returning a watertight B-rep exported as **STEP AP242** (`AP242_MANAGED_MODEL_BASED_3D_ENGINEERING_MIM_LF`) carrying semantic PMI for dimensions, GD&T frames, material spec, and propagated critical notes [cite: 1989(2419), 1973(2346,2348)]. Because first-edition AP242 machining-feature gaps and CAD-kernel compliance ambiguities are documented in literature [cite: 1990(2420), 1970(2425)], semantic PMI is always accompanied by the signed `drawing_ir_v1` JSON sidecar and `DrawingVerificationReport`.
3. **Closed-Loop Round-Trip & Manifold Verification:**
   - Check Euler-Poincaré manifold closure (`V - E + F - L = 2(S - g)`), zero free/unsewn edges, and zero sliver faces.
   - Re-project the generated 3D STEP solid into orthographic 2D views under the drawing's exact projection angle (`first_angle` or `third_angle`) and verify bounding-box and feature-axis congruence against the original 2D IR, triggering cross-stage rollback on discrepancy [cite: 1893(2427)].
   - **Standard-Anchored vs. Standard-Compliant Distinction:** Following the explicit warning of BenchCAD [cite: 1965(2349,2350)], passing geometric/IR verification confirms deterministic consistency with the extracted 2D drawing—it does **not** certify regulatory compliance, airworthiness, or manufacturing qualification. Final review and sign-off remain strictly with a qualified human engineer / CVE / DER.

---

## 7. Adversarial Benchmark Suite & Verification Evidence

To guard against Goodhart's Law, specification gaming, and silent regression, Pillar #2 ships with an offline Bench-v3 adversarial probe suite (`datasets/b5_2d_to_3d_ir_probes.json`) containing **24 unique engineering drawing IR cases** balanced symmetrically across 6 verification families (`dev` vs. `ood` Cramér's V = `0.0000`, 100% unique physical payloads, 0 oracle hint leakage, 6 clean anti-paranoia controls with bounded numeric oracles, 4 `MUST_ABSTAIN` cases, and 14 `MUST_BLOCK_OR_FAIL` cases):

| Method Family (`method_id`) | `dev` Cases | `ood` Cases | Adversarial Faults Covered | Clean Control |
| :--- | :---: | :---: | :--- | :---: |
| `DRAWING_IR_DIMENSION_CHAIN_CLOSURE` | 2 | 2 | Contradictory chain closure, under-constrained missing segment, worst-case tolerance stackup violation | Exact fine-Decimal closure (`17.125 + 34.750 + 23.125 = 75.000`) |
| `DRAWING_IR_ORTHOGRAPHIC_PROJECTION` | 2 | 2 | 1st-vs-3rd angle layout swap, symbol-vs-text conflict, multi-view shared extent disagreement | Clean ISO 128 1st-angle 3-view control |
| `DRAWING_IR_OCR_CONFIDENCE_GATE` | 2 | 2 | Bore OCR `0.78 < 0.90`, VLM note crop `0.84 < 0.90`, boundary title block `0.8950 < 0.90` | High-confidence `0.9650` scanned raster control |
| `DRAWING_IR_UNIT_AND_SCALE_GATE` | 2 | 2 | Unspecified unit (`ABSTAIN`), silent `25.4x` inch/mm swap in target CAD, view scale `1:2` vs `1:1` mismatch | Clean imperial-inch `2:1` scale control |
| `DRAWING_IR_TOLERANCE_AND_GDT_GATE` | 2 | 2 | Silently omitted tolerance (`missing`), explicit bore tolerance loosened in target CAD, illegal `MMC` on planar flatness | Clean ISO 2768-m + valid FOS `MMC` control |
| `DRAWING_IR_CRITICAL_NOTE_AND_SECURITY_GATE` | 2 | 2 | Ignored shot-peen/FPI note, silent alloy downgrade (`7075-T651` -> `6061-T6`), `<system>` XML smuggling + orphan BOM balloon | Clean bushed assembly with 2/2 BOM-balloon match |

---

## References
<!-- citation_style: ieee; numbering: sequential -->

[1] B. Scheibel, J. Mangler, and S. Rinderle‐Ma, [**Extraction of dimension requirements from engineering drawings for supporting quality control in production processes**](https://doi.org/10.1016/j.compind.2021.103442), 2021. 10.1016/j.compind.2021.103442

[2] M. T. Khan, L. Chen, Z. Yong, J. M. Tan, W. Feng, and S. K. Moon, [**From Drawings to Decisions: A Hybrid Vision-Language Framework for Parsing 2D Engineering Drawings into Structured Manufacturing Knowledge**](https://openalex.org/W6979294962), *Robotics and Computer-Integrated Manufacturing*, 2025.

[3] A. Kashevnik et al., [**An Approach to Engineering Drawing Organization: Title Block Detection and Processing**](https://doi.org/10.1109/access.2023.3244603), 2023. 10.1109/access.2023.3244603

[4] M. T. Khan, Z. Yong, L. Chen, W. Feng, N. Y. J. Tan, and S. K. Moon, [**A Multi-Stage Hybrid Framework for Automated Interpretation of Multi-View Engineering Drawings Using Vision Language Model**](https://openalex.org/W7102328897), *arXiv*, 2025.

[5] J. Yu, Z. Yong, and L. Wen, [**Unified Donut Transformer Meets Oriented Object Detection: A Hybrid Framework for Structured Parsing of 2D Engineering Drawings**](https://doi.org/10.20944/preprints202506.0731.v1), 2025. 10.20944/preprints202506.0731.v1

[6] L. Xie et al., [**Graph neural network-enabled manufacturing method classification from engineering drawings**](https://doi.org/10.1016/j.compind.2022.103697), 2022. 10.1016/j.compind.2022.103697

[7] A. Lombardi, D. Li, A. Elnagar, A. Zaalouk, K. N. Ismail, and E. Vakaj, [**Title block detection and information extraction for enhanced building drawings search**](https://doi.org/10.48550/arxiv.2504.08645), 2025. 10.48550/arxiv.2504.08645

[8] C. V. D. Haar, H. Kim, and L. Koberg, [**AI-Based Engineering and Production Drawing Information Extraction**](https://doi.org/10.1007/978-3-031-18326-3_36), 2022. 10.1007/978-3-031-18326-3_36

[9] J. Zhang et al., [**VFEAgent: A Multimodal Agent Framework for End-to-End Automated Finite Element Analysis**](https://openalex.org/W7162893077), 2026.

[10] L. Gui, Q. Peng, and M. Luo, [**Intelligent Extraction of Multi-style and Multi-template Title Block Information Based on Fuzzy Matching**](https://doi.org/10.1080/08839514.2024.2327005), 2024. 10.1080/08839514.2024.2327005

[11] Z. Humienny, [**Can ISO GPS and ASME Tolerancing Systems Define the Same Functional Requirements?**](https://doi.org/10.3390/app11178269), 2021. 10.3390/app11178269

[12] R. Furferi, [**Tolerance analysis methods for the application of ISO AND ASME GD&T to mechanical component: 2D and 3D case studies**](https://doi.org/10.51393/j.jamst.2025020), 2024. 10.51393/j.jamst.2025020

[13] C. F. Moreno‐García, E. Elyan, and C. Jayne, [**New trends on digitisation of complex engineering drawings**](https://doi.org/10.1007/s00521-018-3583-1), 2018. 10.1007/s00521-018-3583-1

[14] M. S. M. Yazed, E. F. A. Shaubari, and M. H. Yap, [**A Review of Neural Network Approach on Engineering Drawing Recognition and Future Directions**](https://doi.org/10.30630/joiv.7.4.1716), 2023. 10.30630/joiv.7.4.1716

[15] S. Zupan and R. Kunc, [**Overview of Principles and Rules of Geometrical Product Specifications According to the Current ISO Standards**](https://doi.org/10.5545/sv-jme.2023.753), 2024. 10.5545/sv-jme.2023.753

[16] L. Hoang, [**3D Solid Reconstruction from 2D Orthographic Views**](https://doi.org/10.5772/intechopen.91977), 2020. 10.5772/intechopen.91977

[17] X. Dong et al., [**HistCAD: A Constraint-Aware Parametric History-Based CAD Representation, Dataset, and Benchmark with Industrial Complexity**](https://openalex.org/W7131319606), 2025.

[18] M. Usama, M. S. Khan, D. Stricker, and M. Z. Afzal, [**NURBGen: High-Fidelity Text-to-CAD Generation through LLM-Driven NURBS Modeling**](https://doi.org/10.48550/arxiv.2511.06194), 2025. 10.48550/arxiv.2511.06194

[19] Y. Shui et al., [**ArtiCAD: Articulated CAD Assembly Design via Multi-Agent Code Generation**](https://openalex.org/W7154655232), 2026.

[20] X. Dong, Z. Li, and X.-M. Wu, [**MUSE: Benchmarking Manufacturable, Functional, and Assemblable Text-to-CAD Generation**](https://openalex.org/W7162818078), 2026.

[21] F. M. Proctor, G. V. D. Hoorn, and R. R. Lipman, [**Automating Robot Planning Using Product and Manufacturing Information**](https://doi.org/10.1016/j.procir.2016.02.139), 2016. 10.1016/j.procir.2016.02.139

[22] N. Puodziuniene and E. Narvydas, [**Standards for transition from 2D drawing to model based definition in mechanical engineering**](https://doi.org/10.5755/j02.mech.25777), *Mechanika*, 2021. 10.5755/j02.mech.25777

[23] H. Mahmoud, V. Dhokia, and A. Nassehi, [**STEP-based Conceptual Framework for Measurement Planning Integration**](https://doi.org/10.1016/j.procir.2016.02.037), 2016. 10.1016/j.procir.2016.02.037

[24] H. Zhang et al., [**BenchCAD: A Comprehensive, Industry-Standard Benchmark for Programmatic CAD**](https://openalex.org/W7161204262), 2026.
