"""Standalone CLI tool for RFC-8785 JCS SHA-256 sealing & verification of shadow_holdout vaults.

Closes ORACLE-002 permanently by sealing out-of-tree private ``shadow_holdout`` JSON files
into a plaintext-free public pointer manifest committed in ``evidence-benchmarks``.

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from evidence_benchmarks.cve_calibration import load_json_file_no_floats
from evidence_benchmarks.shadow_manifest import (
    Oracle002ContaminationError,
    seal_shadow_holdout,
    verify_sealed_shadow_manifest,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="seal_shadow_holdout",
        description="Seal or verify physically decoupled shadow_holdout vaults (RFC-8785 JCS).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_seal = sub.add_parser("seal", help="Seal an isolated external shadow_holdout vault.")
    p_seal.add_argument("--holdout-dir", type=Path, required=True)
    p_seal.add_argument("--public-repo", type=Path, required=True)
    p_seal.add_argument("--sut-repo", type=Path, default=None)
    p_seal.add_argument("--suite-id", default="B5")
    p_seal.add_argument("--manifest-id", default="b5-shadow-holdout-v0.6")
    p_seal.add_argument(
        "--vault-ref",
        default="private://evidence-benchmarks-private-vault/b5_shadow_holdout",
    )
    p_seal.add_argument("--out", type=Path, required=True)

    p_verify = sub.add_parser("verify", help="Verify a sealed public shadow manifest.")
    p_verify.add_argument("--manifest", type=Path, required=True)
    p_verify.add_argument("--holdout-dir", type=Path, default=None)
    p_verify.add_argument("--public-repo", type=Path, default=None)
    p_verify.add_argument("--sut-repo", type=Path, default=None)

    args = parser.parse_args(argv)
    try:
        if args.command == "seal":
            manifest = seal_shadow_holdout(
                args.holdout_dir,
                public_repo_dir=args.public_repo,
                sut_repo_dir=args.sut_repo,
                suite_id=args.suite_id,
                manifest_id=args.manifest_id,
                external_vault_ref=args.vault_ref,
                out_manifest_path=args.out,
            )
            print(
                json.dumps(
                    {
                        "compliance_notice": manifest["compliance_notice"],
                        "manifest_id": manifest["manifest_id"],
                        "total_files": manifest["total_files"],
                        "total_cases": manifest["total_cases"],
                        "manifest_jcs_sha256": manifest["manifest_jcs_sha256"],
                        "written_to": str(args.out),
                    },
                    indent=2,
                )
            )
            return 0
        if args.command == "verify":
            manifest = load_json_file_no_floats(args.manifest)
            res = verify_sealed_shadow_manifest(
                manifest,
                holdout_dir=args.holdout_dir,
                public_repo_dir=args.public_repo,
                sut_repo_dir=args.sut_repo,
            )
            print(json.dumps(res.to_dict(), indent=2))
            return 0 if res.passed else 2
    except (Oracle002ContaminationError, FileNotFoundError, TypeError, ValueError) as exc:
        print(json.dumps({"passed": False, "error": str(exc)}, indent=2), file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    sys.exit(main())
