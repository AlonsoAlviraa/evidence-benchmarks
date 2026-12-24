"""Static integrity checker for `evidence-benchmarks`.

Verifies two hard architectural invariants across ``src/``, ``scripts/``, and ``tools/``:
  1. Zero Python ``float`` literals or ``float()`` calls.
  2. Strict decoupling: zero imports from ``evidence_layer``, ``evidence_calc``,
     ``evidence_eval``, ``evidence_kernel``, ``evidence_coverage``, or ``evidence_domain``.
"""

from __future__ import annotations

import sys
from pathlib import Path

_SRC_DIR = Path(__file__).resolve().parent.parent / "src"
if str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from evidence_benchmarks.oracle_contract import (  # noqa: E402
    FORBIDDEN_SUT_ROOTS,
    scan_source_integrity,
)

FORBIDDEN_SUT_IMPORTS: frozenset[str] = FORBIDDEN_SUT_ROOTS


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    scan_roots = [
        p for p in (repo_root / "src", repo_root / "scripts", repo_root / "tools") if p.is_dir()
    ]
    violations: list[str] = []

    for scan_root in scan_roots:
        for py_file in sorted(scan_root.rglob("*.py")):
            violations.extend(
                scan_source_integrity(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            )

    if violations:
        for v in violations:
            print(f"VIOLATION: {v}", file=sys.stderr)
        return 1
    print("OK: zero-float and strict SUT-decoupling verified across src/, scripts/, and tools/.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
