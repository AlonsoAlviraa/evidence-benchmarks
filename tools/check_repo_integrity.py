"""Static integrity checker for `evidence-benchmarks`.

Verifies two hard architectural invariants across ``src/``, ``scripts/``, and ``tools/``:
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


def _fold_str_expr(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _fold_str_expr(node.left)
        right = _fold_str_expr(node.right)
        if left is not None and right is not None:
            return left + right
    return None


def _is_forbidden_module_name(mod_name: str) -> bool:
    root = mod_name.split(".")[0]
    if root in FORBIDDEN_SUT_IMPORTS:
        return True
    return root.startswith("evidence_") and root != "evidence_benchmarks"


def scan_source_integrity(source: str, filename: str = "<memory>") -> list[str]:
    """Scan Python source code for zero-float and strict SUT-decoupling violations."""
    violations: list[str] = []
    tree = ast.parse(source, filename=filename)
    float_aliases: set[str] = set()
    builtins_aliases: set[str] = {"builtins"}

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "builtins":
                    builtins_aliases.add(alias.asname or alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module == "builtins":
            for alias in node.names:
                if alias.name == "float":
                    float_aliases.add(alias.asname or alias.name)

    # Fixed-point alias collection across Assign and AnnAssign (order-independent)
    changed = True
    while changed:
        changed = False
        for node in ast.walk(tree):
            val: ast.AST | None = None
            targets: list[ast.AST] = []
            if isinstance(node, ast.Assign):
                val = node.value
                targets = list(node.targets)
            elif isinstance(node, ast.AnnAssign) and node.value is not None:
                val = node.value
                targets = [node.target]
            if val is None:
                continue
            is_float_ref = (
                isinstance(val, ast.Name) and (val.id == "float" or val.id in float_aliases)
            ) or (
                isinstance(val, ast.Attribute)
                and isinstance(val.value, ast.Name)
                and val.value.id in builtins_aliases
                and val.attr == "float"
            )
            if is_float_ref:
                for tgt in targets:
                    if isinstance(tgt, ast.Name) and tgt.id not in float_aliases:
                        float_aliases.add(tgt.id)
                        changed = True

    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, (float, complex)):
            violations.append(f"{filename}:{node.lineno}: float/complex literal {node.value!r}")
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and (
                node.func.id == "float" or node.func.id in float_aliases
            ):
                violations.append(f"{filename}:{node.lineno}: float() call forbidden")
            elif isinstance(node.func, ast.Name) and node.func.id == "__import__":
                arg = node.args[0] if node.args else None
                for kw in node.keywords:
                    if kw.arg == "name":
                        arg = kw.value
                mod = _fold_str_expr(arg) if arg is not None else None
                if mod is not None and _is_forbidden_module_name(mod):
                    violations.append(
                        f"{filename}:{node.lineno}: dynamic forbidden SUT import '{mod}'"
                    )
            elif isinstance(node.func, ast.Attribute) and node.func.attr in ("float", "__float__"):
                violations.append(
                    f"{filename}:{node.lineno}: attribute float '.{node.func.attr}()' forbidden"
                )
            elif isinstance(node.func, ast.Attribute) and node.func.attr == "import_module":
                arg = node.args[0] if node.args else None
                for kw in node.keywords:
                    if kw.arg == "name":
                        arg = kw.value
                mod = _fold_str_expr(arg) if arg is not None else None
                if mod is not None and _is_forbidden_module_name(mod):
                    violations.append(
                        f"{filename}:{node.lineno}: dynamic forbidden SUT import '{mod}'"
                    )
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if _is_forbidden_module_name(alias.name):
                    violations.append(
                        f"{filename}:{node.lineno}: forbidden SUT import '{alias.name}'"
                    )
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            if mod and _is_forbidden_module_name(mod):
                violations.append(
                    f"{filename}:{node.lineno}: forbidden SUT import from '{node.module}'"
                )
    return violations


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
