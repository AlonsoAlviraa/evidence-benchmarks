"""Offline deterministic runner & JCS-sealed exporter for B7-HELIUM-BREAKERS.

Pure ``decimal.Decimal`` (zero Python/JSON floats, zero ``math``/``numpy``, zero network).
Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import argparse
import json
import sys
from decimal import Decimal
from pathlib import Path

_SRC_DIR = Path(__file__).resolve().parent.parent / "src"
if str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from evidence_benchmarks import COMPLIANCE_NOTICE  # noqa: E402
from evidence_benchmarks.suites.b7_helium_breakers import (  # noqa: E402
    DEFAULT_HB_SEED,
    HB_TRAP_FAMILIES,
    build_helium_breakers_manifest,
    run_b7_helium_breakers_suite,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run B7-HELIUM-BREAKERS offline verification and optionally export manifest."
    )
    parser.add_argument("--seed", default=DEFAULT_HB_SEED, help="Deterministic SHA-256 seed.")
    parser.add_argument(
        "--export-json",
        type=Path,
        default=None,
        help="Optional path to write the RFC-8785 JCS-sealed dataset manifest JSON.",
    )
    parser.add_argument(
        "--export-summary-json",
        type=Path,
        default=None,
        help="Optional path to write the compact summary JSON.",
    )
    args = parser.parse_args(argv)

    summary, audit = run_b7_helium_breakers_suite(seed=args.seed)
    manifest = build_helium_breakers_manifest(seed=args.seed)

    if args.export_json is not None:
        args.export_json.parent.mkdir(parents=True, exist_ok=True)
        args.export_json.write_text(
            json.dumps(manifest, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
    if args.export_summary_json is not None:
        args.export_summary_json.parent.mkdir(parents=True, exist_ok=True)
        args.export_summary_json.write_text(
            json.dumps(summary.to_dict(), indent=2, sort_keys=True, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )

    print(f"Compliance Notice: {COMPLIANCE_NOTICE}")
    print(f"Suite: {summary.suite_id} v{summary.suite_version} (schema {summary.schema_version})")
    print(
        f"Cases: {summary.total_cases} total ({summary.trap_cases} traps + "
        f"{summary.clean_controls} clean controls; {summary.cases_per_family}/family)"
    )
    print(
        f"Hardened Oracle: URUP={summary.urup_total}, CP95_hi(all)={summary.urup_cp95_hi}, "
        f"CP95_hi(max_family)={summary.per_family_max_cp95_hi}, "
        f"over_block={summary.over_block_golden_rate}, clean_cov={summary.clean_coverage}, "
        f"F1_adj={summary.f1_adj}, exact_code={summary.canonical_error_code_exact_match}"
    )
    print(
        f"Baselines: naive_URUP={summary.naive_baseline_urup} "
        f"(over_block={summary.naive_baseline_over_block}), "
        f"paranoid_over_block={summary.paranoid_baseline_over_block}"
    )
    print(
        f"Anti-Goodhart Audit: passed={audit.passed} "
        f"(CRIT={audit.critical_count}, HIGH={audit.high_count}, MED={audit.medium_count}), "
        f"Cramer_V(cat)={summary.cramers_v_category}, Cramer_V(method)={summary.cramers_v_method}"
    )
    for fam in HB_TRAP_FAMILIES:
        print(
            f"  - {fam.value}: n=36, CP95_hi={summary.per_family_cp95_hi[fam.value]}, "
            f"naive_missed={summary.naive_missed_by_family[fam.value]}/36"
        )
    print(f"Dataset JCS SHA-256: {summary.dataset_jcs_sha256}")
    print(f"Summary JCS SHA-256: {summary.summary_jcs_sha256}")

    ok = (
        summary.audit_passed
        and summary.gate_passed
        and summary.audit_critical_count == 0
        and summary.audit_high_count == 0
        and summary.urup_total == Decimal("0.0000")
        and summary.over_block_golden_rate == Decimal("0.0000")
        and summary.per_family_max_cp95_hi <= Decimal("0.1000")
        and summary.naive_baseline_urup > Decimal("0.75")
    )
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
