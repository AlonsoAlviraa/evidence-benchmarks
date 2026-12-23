"""Static integrity checker for `evidence-benchmarks`.

Verifies two hard architectural invariants across ``src/``:
  1. Zero Python ``float`` literals or ``float()`` calls.
  2. Strict decoupling: zero imports from ``evidence_layer``, ``evidence_calc``,
     ``evidence_eval``, ``evidence_kernel``, ``evidence_coverage``, or ``evidence_domain``.
"""

from __future__ import annotations

import ast
import sys
from pathlib import Path

FORBIDDEN_SUT_IMPORTS: frozenset[str] = frozenset(
    {
        "evidence_layer",
        "evidence_calc",
        "evidence_eval",
        "evidence_kernel",
        "evidence_coverage",
        "evidence_domain",
        "evidence_ingest",
        "evidence_api",
    }
)


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    scan_roots = [p for p in (repo_root / "src", repo_root / "scripts") if p.is_dir()]
    violations: list[str] = []

    for scan_root in scan_roots:
        for py_file in sorted(scan_root.rglob("*.py")):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Constant) and isinstance(node.value, float):
                    violations.append(f"{py_file}:{node.lineno}: float literal {node.value!r}")
                elif isinstance(node, ast.Call):
                    if isinstance(node.func, ast.Name) and node.func.id == "float":
                        violations.append(f"{py_file}:{node.lineno}: float() call forbidden")
                elif isinstance(node, ast.Import):
                    for alias in node.names:
                        root = alias.name.split(".")[0]
                        if root in FORBIDDEN_SUT_IMPORTS:
                            violations.append(
                                f"{py_file}:{node.lineno}: forbidden SUT import '{alias.name}'"
                            )
                elif isinstance(node, ast.ImportFrom):
                    root = (node.module or "").split(".")[0]
                    if root in FORBIDDEN_SUT_IMPORTS:
                        violations.append(
                            f"{py_file}:{node.lineno}: forbidden SUT import from '{node.module}'"
                        )

    if violations:
        for v in violations:
            print(f"VIOLATION: {v}", file=sys.stderr)
        return 1
    print("OK: zero-float and strict SUT-decoupling verified across src/ and scripts/.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
