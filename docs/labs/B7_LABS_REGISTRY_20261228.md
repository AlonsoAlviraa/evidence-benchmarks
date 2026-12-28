# `B7-STRESS-ENGINEER-MASTERY` — Google Labs Co-Scientist Swarm Registry

> `This tool assists a human reviewer. It does not determine compliance.`

## Launch Metadata

- **Project Name:** `Agente-Stress-B7-Mastery-Benchmark`
- **Project URL:** `https://labs.google.com/science/workbench/projects/6ab77c21-67f1-4c1e-8639-5696fc9148cf`
- **Launched At (UTC):** `2026-12-28T11:22Z–11:27Z`
- **Uploaded Snapshot:** `evidence_benchmarks_b7_80be34f_snapshot.zip` (`184` files, `1,955,326` bytes, SHA-256 `7017a99b9bc4cf8197a7ba47e276395d034b357c1f197f30b3e66c1e23d6af79`)
- **Uploaded Spec:** `B7_LABS_SWARM_PROMPTS_20261227.md` (`4,403` bytes)
- **Base Repo Commit:** `AlonsoAlviraa/evidence-benchmarks` `main` @ `80be34f`

## Launched Swarms (`5 / 5` Harvested)

| ID | UI Title | Thread URL | Target Deliverable | Status |
| :--- | :--- | :--- | :--- | :--- |
| `[B7-LABS-1]` | `Automated STEP Assembly GCI Loop` | `https://labs.google.com/science/workbench/projects/6ab77c21-67f1-4c1e-8639-5696fc9148cf/threads/5a412b9f-2b6a-4ce3-ae03-b4985ba547c0` | `evidence_benchmarks_b7_real_assemblies_gci.zip` | `Harvested (2,534,369 B; no root SHA256SUMS.txt)` |
| `[B7-LABS-2]` | `Dual-Solver Contact and Crashworthiness Decks` | `https://labs.google.com/science/workbench/projects/6ab77c21-67f1-4c1e-8639-5696fc9148cf/threads/14cbec39-9dcf-49d2-b1fe-9453fe4a2c28` | `evidence_benchmarks_b7_contact_prying_dual.zip` | `Harvested (2,042,696 B; 27/27 deck SHA-256 PASS)` |
| `[B7-LABS-3]` | `Composite CFRP Buckling and Delamination` | `https://labs.google.com/science/workbench/projects/6ab77c21-67f1-4c1e-8639-5696fc9148cf/threads/6980fb19-d6be-47de-b4bf-9a7040b0c227` | `evidence_benchmarks_b7_cfrp_sol105_delam.zip` | `Harvested (2,042,347 B; 12/12 SHA-256 PASS)` |
| `[B7-LABS-4]` | `B7 Helium Breakers Benchmark Suite` | `https://labs.google.com/science/workbench/projects/6ab77c21-67f1-4c1e-8639-5696fc9148cf/threads/f5946878-430e-4e05-94d6-aacc433edf48` | `evidence_benchmarks_b7_helium_breakers.zip` | `Harvested (2,042,147 B; 191/191 SHA-256 PASS; 252 cases)` |
| `[B7-LABS-5]` | `B7 Mastery Red-Team Goodhart Audit` | `https://labs.google.com/science/workbench/projects/6ab77c21-67f1-4c1e-8639-5696fc9148cf/threads/ef8d020e-ba3f-4e04-bf84-530962c9e9d4` | `evidence_benchmarks_b7_goodhart_redteam.zip` | `Harvested (1,973,000 B; SHA-256 639a2e7f...; 7 modules patched + 946-LOC test)` |

### Harvest Archive Metadata (`2026-12-28`)

- **Project Dump (`[B7-LABS-1..4]`):** `Agente-Stress-B7-Mastery-Benchmark.zip` (`10,291,028` bytes, SHA-256 `26a4664f98df9994caf71cbe7d0ff3963dd9bfd1de308da38df86fe5b9e89508`)
- **`[B7-LABS-5]` Bundle:** `evidence_benchmarks_b7_goodhart_redteam.zip` (`1,973,000` bytes, `185` entries, SHA-256 `639a2e7f6d19f036c841679603f6c12e3ee41800a347bb80e2f06e9d6bbda1ca`; no root `SHA256SUMS.txt` inside zip)
- **Note on `[B7-LABS-1]`:** bundle omits root `SHA256SUMS.txt` (`NOT VERIFIED` by manifest; extracted cleanly with `b7_real_assemblies_gci.py`).
- **Note on `[B7-LABS-2]`:** inner `datasets/b7_contact_prying_decks/SHA256SUMS.txt` passed `27/27`, while root `TEST_REPORT.md` reflects `[B7-LABS-3]` due to shared Labs workspace directory.
- **Note on `[B7-LABS-5]`:** diffs cleanly against `80be34f` across all 7 `src/evidence_benchmarks/suites/b7_*.py` modules plus new `tests/test_b7_goodhart_redteam_regressions.py` (`946` LOC, Rounds 1–3). Pending review & selective integration into `main`.

## Pre-Existing Wave-2 Projects Preserved Untouched

- `Agente-Stress-Wave2-Core-ABC`: `9 / 9` `.zip` finished (`Dec 27, 2026`), verified in Track B
- `Agente-Stress-Wave2-Aero-DEF`: `9 / 9` `.zip` finished (`Dec 27, 2026`), verified in Track B

*This tool assists a human reviewer. It does not determine compliance.*
