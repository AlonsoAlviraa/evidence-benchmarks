"""Generate SHA-256-sealed public multi-body STEP AP242 & parametric FEA deck corpus.

Produces deterministic, 100% synthetic/public (``ASSUMPTION_SYNTHETIC_NON_PROPRIETARY``)
STEP AP242 multi-body CAD files (``ASM01..ASM06``), real ``>= 10k``-node parametric MYSTRAN
(``.bdf``, MIT) and CalculiX (``.inp``, GPL-2.0-only external CLI) decks, and a zero-float
RFC-8785 JCS manifest in ``datasets/b7_real_assemblies/``.

Zero Python ``float``, zero ``math``/``numpy``, zero ``evidence_*`` SUT imports.

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parent.parent
_SRC_DIR = _REPO_ROOT / "src"
if str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from evidence_benchmarks import COMPLIANCE_NOTICE  # noqa: E402
from evidence_benchmarks.provenance import sha256_jcs  # noqa: E402
from evidence_benchmarks.suites.b6_real_corpus_auditor import (  # noqa: E402
    audit_real_calculix_inp_stream,
    audit_real_nastran_bdf_stream,
    audit_real_step_ap242_stream,
)
from evidence_benchmarks.suites.b7_real_assemblies_gci import (  # noqa: E402
    B7_REAL_ASSEMBLIES_SUITE_ID,
    B7_REAL_ASSEMBLIES_VERSION,
    POLICY_EXCLUDED_MODELS,
    PROVENANCE_TAG_SYNTHETIC,
    REAL_MULTIBODY_ASSEMBLIES,
    SOLVER_SPDX_GOVERNANCE,
    generate_parametric_calculix_inp_lines,
    generate_parametric_mystran_bdf_lines,
    generate_step_ap242_lines,
    run_b7_real_assemblies_suite,
)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def generate_corpus(out_dir: Path) -> dict[str, Any]:
    """Write all 6 STEP AP242 multi-body files, >=10k-node decks, and sealed manifest."""
    step_dir = out_dir / "step_ap242"
    deck_dir = out_dir / "parametric_decks"
    step_dir.mkdir(parents=True, exist_ok=True)
    deck_dir.mkdir(parents=True, exist_ok=True)

    step_records: list[dict[str, Any]] = []
    deck_records: list[dict[str, Any]] = []

    for spec in REAL_MULTIBODY_ASSEMBLIES:
        stp_path = step_dir / f"{spec.assembly_id}.stp"
        stp_lines = list(generate_step_ap242_lines(spec))
        stp_path.write_text("\n".join(stp_lines) + "\n", encoding="utf-8")
        stp_audit = audit_real_step_ap242_stream(
            stp_lines,
            label=spec.assembly_id,
            measure_tracemalloc=False,
        )
        if not stp_audit.passed:
            raise RuntimeError(f"STEP AP242 audit failed on {spec.assembly_id}: {stp_audit}")
        step_records.append(
            {
                "assembly_id": spec.assembly_id,
                "relpath": f"step_ap242/{spec.assembly_id}.stp",
                "sha256": _sha256_file(stp_path),
                "bytes": stp_path.stat().st_size,
                "step_schema": stp_audit.step_schema,
                "declared_length_unit": stp_audit.declared_length_unit,
                "manifold_solid_breps": stp_audit.manifold_solid_breps,
                "geometric_tolerances": stp_audit.geometric_tolerances,
                "passed": stp_audit.passed,
            }
        )

    # Materialize real >=10k-node parametric MYSTRAN (.bdf) & CalculiX (.inp) decks on disk
    deck_targets = (
        ("ASM01_NAFEMS_LE10_ELLIPTIC_PLATE", "CALCULIX", "C3D20R", 12_672),
        ("ASM02_SIMJEB_BRACKET_CLEVIS_BOLT", "CALCULIX", "C3D10", 14_820),
        ("ASM04_NAFEMS_ZSECTION_WING_RIB", "MYSTRAN", "CQUAD4", 11_520),
        ("ASM05_NIST_CTC03_SHEET_FRAME_SPLICE", "MYSTRAN", "CQUAD4", 10_449),
    )
    by_id = {s.assembly_id: s for s in REAL_MULTIBODY_ASSEMBLIES}
    for asm_id, solver, elem, target_nodes in deck_targets:
        spec = by_id[asm_id]
        if solver == "MYSTRAN":
            fname = f"{asm_id}_{elem}_mystran.bdf"
            fpath = deck_dir / fname
            lines = list(
                generate_parametric_mystran_bdf_lines(
                    spec,
                    target_nodes=target_nodes,
                    element_type=elem,
                )
            )
            fpath.write_text("\n".join(lines) + "\n", encoding="utf-8")
            aud = audit_real_nastran_bdf_stream(
                lines,
                label=fname,
                measure_tracemalloc=False,
            )
            if not aud.passed or aud.node_count < 10_000:
                raise RuntimeError(f"MYSTRAN deck audit failed on {fname}: {aud}")
            node_cnt = aud.node_count
            elem_counts = dict(aud.element_counts)
        else:
            fname = f"{asm_id}_{elem}_calculix.inp"
            fpath = deck_dir / fname
            lines = list(
                generate_parametric_calculix_inp_lines(
                    spec,
                    target_nodes=target_nodes,
                    element_type=elem,
                )
            )
            fpath.write_text("\n".join(lines) + "\n", encoding="utf-8")
            aud = audit_real_calculix_inp_stream(
                lines,
                label=fname,
                measure_tracemalloc=False,
            )
            if not aud.passed or aud.node_count < 10_000:
                raise RuntimeError(f"CalculiX deck audit failed on {fname}: {aud}")
            node_cnt = aud.node_count
            elem_counts = dict(aud.element_counts)

        deck_records.append(
            {
                "assembly_id": asm_id,
                "solver": solver,
                "spdx_license": SOLVER_SPDX_GOVERNANCE[solver]["spdx_license"],
                "execution_mode": "external_cli_only",
                "gpl_runtime_linked": False,
                "element_type": elem,
                "relpath": f"parametric_decks/{fname}",
                "sha256": _sha256_file(fpath),
                "bytes": fpath.stat().st_size,
                "node_count": node_cnt,
                "element_counts": elem_counts,
                "passed": True,
            }
        )

    summary, _audit = run_b7_real_assemblies_suite()
    manifest_body = {
        "compliance_notice": COMPLIANCE_NOTICE,
        "suite_id": B7_REAL_ASSEMBLIES_SUITE_ID,
        "version": B7_REAL_ASSEMBLIES_VERSION,
        "provenance_tag": PROVENANCE_TAG_SYNTHETIC,
        "policy_excluded_models": list(POLICY_EXCLUDED_MODELS),
        "step_ap242_files": step_records,
        "parametric_decks": deck_records,
        "suite_summary": summary.to_dict(),
    }
    manifest_body["manifest_jcs_sha256"] = sha256_jcs(manifest_body)
    manifest_path = out_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest_body, indent=2) + "\n", encoding="utf-8")
    return manifest_body


def main() -> int:
    out_dir = _REPO_ROOT / "datasets" / "b7_real_assemblies"
    manifest = generate_corpus(out_dir)
    print(
        f"OK: generated {len(manifest['step_ap242_files'])} STEP AP242 assemblies and "
        f"{len(manifest['parametric_decks'])} >=10k-node parametric decks -> {out_dir}"
    )
    print(f"manifest_jcs_sha256={manifest['manifest_jcs_sha256']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
