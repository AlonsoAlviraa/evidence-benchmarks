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


def scan_source_integrity(source: str, filename: str = "<memory>") -> list[str]:
    """Scan Python source code for zero-float and strict SUT-decoupling violations."""
    violations: list[str] = []
    tree = ast.parse(source, filename=filename)
    float_aliases: set[str] = set()

    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Assign)
            and isinstance(node.value, ast.Name)
            and (node.value.id == "float" or node.value.id in float_aliases)
        ):
            for tgt in node.targets:
                if isinstance(tgt, ast.Name):
                    float_aliases.add(tgt.id)

    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, (float, complex)):
            violations.append(f"{filename}:{node.lineno}: float/complex literal {node.value!r}")
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and (
                node.func.id == "float" or node.func.id in float_aliases
            ):
                violations.append(f"{filename}:{node.lineno}: float() call forbidden")
            elif isinstance(node.func, ast.Attribute) and node.func.attr in ("float", "__float__"):
                violations.append(
                    f"{filename}:{node.lineno}: attribute float '.{node.func.attr}()' forbidden"
                )
            elif (
                isinstance(node.func, ast.Attribute)
                and node.func.attr == "import_module"
                and node.args
                and isinstance(node.args[0], ast.Constant)
                and isinstance(node.args[0].value, str)
                and node.args[0].value.split(".")[0] in FORBIDDEN_SUT_IMPORTS
            ):
                violations.append(
                    f"{filename}:{node.lineno}: dynamic forbidden SUT import '{node.args[0].value}'"
                )
        elif isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                if root in FORBIDDEN_SUT_IMPORTS:
                    violations.append(
                        f"{filename}:{node.lineno}: forbidden SUT import '{alias.name}'"
                    )
        elif isinstance(node, ast.ImportFrom):
            root = (node.module or "").split(".")[0]
            if root in FORBIDDEN_SUT_IMPORTS:
                violations.append(
                    f"{filename}:{node.lineno}: forbidden SUT import from '{node.module}'"
                )
    return violations


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    scan_roots = [p for p in (repo_root / "src", repo_root / "scripts") if p.is_dir()]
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
    print("OK: zero-float and strict SUT-decoupling verified across src/ and scripts/.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
