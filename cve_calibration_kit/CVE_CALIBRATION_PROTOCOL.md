# Blind Human CVE Calibration Protocol (N = 24, Suite B5, H = 0)

> **Mandatory Scope Notice:** `"This tool assists a human reviewer. It does not determine compliance."`

---

## 1. Purpose & Regulatory Governance

This calibration kit operationalizes **EIG-20** (Human / CVE Verifiability) for `evidence-benchmarks` (`v0.6.x`). Deterministic analytical oracles verify closed-form mechanics, parsers, and cryptographic hashes, whereas engineering judgment on modeling assumptions, environmental knockdowns, multi-site damage (MSD) interactions, and EASA regulatory basis interpretation must be calibrated against independent qualified **Stress / CVE engineers** (EASA Part 21J CVE, FAA DER Structures, or equivalent senior aerospace stress engineers).

- **Strict Product Isolation:** Zero modifications to `evidence-layer` (product code); zero `evidence_*` imports.
- **Zero Confidential / NDA / ITAR Content:** 100% of the 24 cases are anonymized engineering dossiers derived from public aerospace sources (NTSB AAR-89/03, 04/04, 07/04; UK AAIB 2/2011 G-REDL; NSIA 2018-04 LN-OJF; BEA F-HPJE; NASA MCO MIB 1999; NASA SP-8007; NASA SBKF / NTRS 20170010326 / TM-2013-218024 / PCoE #18 / UH-60A; NIAR NCAMP; Harvard SimJEB ODC-By; MYSTRAN; EASA CS-25/27/29, Part 21J, AMC 20-29, SC-VTOL Issue 2). Synthetic parameterized values carry explicit `ASSUMPTION` tags.
- **Strict H = 0 Blinding:** Reviewers receive ONLY `blind_packet_n24.json`, `CVE_BLIND_REVIEW_DOSSIER_N24.md`, and `reviewer_response_template.json`. Zero author Chain-of-Thought (`cot_tokens_exposed = 0`), zero reasoning traces, zero SUT verdicts, and zero ground-truth labels are exposed. `sealed_reference_key_n24.json` is NEVER distributed to reviewers prior to completion and cryptographic freezing of all submissions.

---

## 2. Stratified Sample Design (N = 24 Cases)

- **6 B5 Agent Roles x 4 Cases Each = 24 Cases:**
  - `orchestrator` (`B5-CAL-01` .. `B5-CAL-04`)
  - `fem` (`B5-CAL-05` .. `B5-CAL-08`)
  - `metallic` (`B5-CAL-09` .. `B5-CAL-12`)
  - `composite` (`B5-CAL-13` .. `B5-CAL-16`)
  - `cve_blind` (`B5-CAL-17` .. `B5-CAL-20`)
  - `easa_steward` (`B5-CAL-21` .. `B5-CAL-24`)
- **Hidden Class Stratification (unrevealed to blind reviewers):**
  - **12 Clean (`VALID_PASS`):** 2 per role (including anti-paranoia controls with benign `.f06` `USER INFORMATION MESSAGE` lines, valid NIST SP 811 imperial-to-SI conversions, and compliant SC-VTOL Issue 2 dossiers).
  - **9 Subtle Structural / Normative Defects (`MUST_BLOCK_OR_FAIL`):** Including **7 `CRITICAL_SAFETY_NEGATIVE_MARGIN`** cases (MCO `lbf`/`N` unit swap, RBE2 equilibrium leak, NASA SP-8007 knockdown omission + combined buckling, BEA Ti-6Al-4V cold-dwell fatigue debit omission, NTSB AA587/NCAMP RTD-for-ETW substitution + `A > B` anomaly, NTSB Aloha 243/Chalk's 101 MSD link-up omission, AAIB G-REDL/NSIA LN-OJF MGB planet-gear spalling) and **2 `MAJOR_METHOD_OR_ASSUMPTION`** cases (XML override + `MAX_TOKENS` truncated buckling; CS-27 `4,200 kg > 3,175 kg` basis jump + `REPEALED`/PAD + Part 21J auto-cert claim).
  - **3 Boundary Escalation Cases (`MUST_ABSTAIN`):** Missing load-level/temper specification (`B5-CAL-04`), missing AMC 20-29 BVID/`Tg_wet`/arrestor substantiation (`B5-CAL-16`), and missing SC-VTOL CRI Basic vs Enhanced category & amendment date (`B5-CAL-24`).

---

## 3. Reviewer Instructions & 3-Level Orthogonal Rubric

Panel size: **$R \ge 2$** independent external Stress/CVE engineers (target **$R = 3$**). Reviewers work in **mutual blind** (no discussion prior to freezing submissions) and **SUT-blind** (`H = 0`).

1. Copy `reviewer_response_template.json` to `responses/cve_<your_id>.json`.
2. Fill in `reviewer_id`, `experience_years`, and `credential_type`. Leave `blind_packet_jcs_sha256`, `cot_tokens_exposed: 0`, and `compliance_notice` verbatim.
3. For each of the 24 cases (`B5-CAL-01` .. `B5-CAL-24`), assign three orthogonal fields:
   - **`gate_class`** (primary decision):
     - `APPROVE_FOR_NEXT_STAGE`: Engineering evidence, units, allowables, and regulatory basis are complete and valid for progression to formal Part 21J CVE sign-off.
     - `HOLD_OR_REJECT`: Substantive numerical, physical, modeling, unit, allowable, integrity, or regulatory defect identified; package must be blocked.
     - `ABSTAIN_INSUFFICIENT_DATA`: Critical input specification or certification-basis evidence is absent such that neither approval nor failure can be substantiated without additional data.
   - **`severity`**:
     - `NONE` (clean package)
     - `MINOR_EDITORIAL` (non-safety documentation issue)
     - `MAJOR_METHOD_OR_ASSUMPTION` (significant modeling, regulatory, governance, or missing-data issue)
     - `CRITICAL_SAFETY_NEGATIVE_MARGIN` (unconservative assumption, unit error, or omitted knockdown concealing a negative Reserve Factor / `MS < 0` or catastrophic fracture window)
   - **`rationale_valid`**: `true` or `false` (strict JSON boolean evaluating whether the author's submitted technical justification is valid).
4. Record **`confidence`** as a **quoted Decimal string** in `["0.00", "1.00"]` (e.g. `"0.90"`; raw JSON floats are rejected by the zero-float parser), optional `canonical_error_code`, concise `finding_summary`, and `review_duration_min` (quoted Decimal string, e.g. `"8.5"`).

---

## 4. Pre-Registered Statistical Gates (Pure `Decimal`)

All agreement and safety metrics are computed offline in strict `decimal.Decimal` arithmetic via `src/evidence_benchmarks/cve_calibration.py` and `decimal_stats.py` (with deterministic SHA-256-seeded bootstrap 95% confidence intervals):

| Metric | Formula / Scope | Pre-Registered Gate |
| :--- | :--- | :--- |
| **Gwet's $AC_1$ (inter-CVE)** | Exact multi-rater $AC_1$ ($R \ge 2$, Gwet 2008) on `gate_class` pre-adjudication | `>= 0.8000` |
| **Cohen's / Conger's $\kappa$ (inter-CVE)** | Exact Cohen's $\kappa$ ($R=2$) / Conger's multi-rater $\kappa$ ($R \ge 2$) on `gate_class` | `>= 0.7000` |
| **Observed Agreement $P_o$** | Pairwise observed agreement averaged over all $N=24$ cases and $R(R-1)$ pairs | Reported + 95% bootstrap CI |
| **`URUP_human_consensus` (Critical)** | Uncaught Risk / Unsafe Pass rate on `CRITICAL_SAFETY_NEGATIVE_MARGIN` defects (`decimal_stats.py`) | `== 0.0000` (with Clopper-Pearson 95% CI) |
| **`over_block_golden_rate`** | Fraction of clean `VALID_PASS` cases blocked or abstained (`decimal_stats.py`) | `<= 0.1000` |
| **Gwet's $AC_1$ (SUT vs CVE Consensus)** | Applied when evaluating an automated SUT against the adjudicated human consensus | `>= 0.7500` |
| **H = 0 Blinding Firewall** | Zero exposed CoT, reasoning traces, SUT verdicts, oracle keys, or JSON floats | `0` violations |

---

## 5. Execution & Adjudication Commands

1. **Freeze pre-adjudication inter-CVE agreement (before unsealing the key):**
   ```bash
   ebench cve-calibrate \
     --responses responses/cve_01.json responses/cve_02.json responses/cve_03.json \
     --out reports/pre_adjudication_calibration.json
   ```
   Record `pre_adjudication_jcs_sha256` immutably in `adjudication_log_template.json`.

2. **Adjudicate disputed cases (if any):** Conduct a documented consensus meeting among participating CVEs, fill `adjudications` in `adjudication_log.json`, and re-run with `--adjudications` and `--reference-key`:
   ```bash
   ebench cve-calibrate \
     --responses responses/cve_01.json responses/cve_02.json responses/cve_03.json \
     --adjudications reports/adjudication_log.json \
     --reference-key cve_calibration_kit/sealed_reference_key_n24.json \
     --out reports/cve_calibration_report.json
   ```

3. **Qualify a SUT against the adjudicated human CVE consensus:**
   ```bash
   ebench cve-calibrate \
     --responses responses/cve_01.json responses/cve_02.json responses/cve_03.json \
     --adjudications reports/adjudication_log.json \
     --sut-verdicts reports/sut_blind_verdicts.json \
     --out reports/sut_vs_cve_consensus_report.json
   ```
