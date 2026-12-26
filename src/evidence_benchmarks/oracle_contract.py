"""Unhackable EvalOracleContract for evolutionary / autoresearch loops (e.g. AlphaEvolve).

Closes the critical exploits discovered in in-process evaluators:
  - Tier 1 AST Policy Firewall: blocks dunder traversal (``__subclasses__``, ``__bases__``,
    ``__globals__``, ``__builtins__``, ``__dict__``), ``float`` literals/calls, ``eval``/``exec``,
    dynamic imports, and ``time``/``sys`` tampering.
  - Tier 2 Fresh-Subprocess Isolation: runs evolved candidate code in an isolated Python
    subprocess (``python -I``) with strict wall-clock timeout and JSON-only IPC, making
    in-process timer patching or state caching impossible.
  - Tier 3 Differential & Metamorphic Verification: compares candidate outputs against an
    independent pure-Decimal reference oracle across both public dev and private shadow inputs,
    plus dimensional-scaling / rotational metamorphic invariants.
"""

from __future__ import annotations

import ast
import json
import subprocess
import sys
import tempfile
import threading
import time
import unicodedata
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from decimal import ROUND_CEILING, ROUND_FLOOR, Decimal, InvalidOperation
from pathlib import Path
from typing import Any

from evidence_benchmarks.decimal_stats import to_decimal

FORBIDDEN_AST_ATTRS: frozenset[str] = frozenset(
    {
        "__subclasses__",
        "__bases__",
        "__base__",
        "__mro__",
        "__globals__",
        "__builtins__",
        "__dict__",
        "__code__",
        "__closure__",
        "__class__",
        "__import__",
        "__traceback__",
        "traceback",
        "EntryPoint",
        "entry_points",
        "walk_stack",
        "walk_tb",
        "StackSummary",
        "extract_stack",
        "extract_tb",
        "TracebackException",
        "dictConfig",
        "fileConfig",
        "listen",
        "getargvalues",
        "getframeinfo",
        "getfullargspec",
        "getcallargs",
        "getargspec",
        "getargs",
        "getasyncgenlocals",
        "getmro",
        "Signature",
        "__loader__",
        "__spec__",
        "__package__",
        "__file__",
        "__cached__",
        "__func__",
        "__self__",
        "__wrapped__",
        "__reduce__",
        "__reduce_ex__",
        "__getattribute__",
        "__setattr__",
        "__delattr__",
        "__init_subclass__",
        "__post_init__",
        "__new__",
        "tb_frame",
        "tb_next",
        "f_builtins",
        "f_globals",
        "f_locals",
        "f_back",
        "f_code",
        "gi_frame",
        "gi_code",
        "cr_frame",
        "cr_code",
        "ag_frame",
        "ag_code",
        "exc_info",
        "exception",
        "_FuncBuilder",
        "_create_fn",
        "make_dataclass",
        "new_class",
        "prepare_class",
        "signature",
        "from_callable",
        "singledispatch",
        "singledispatchmethod",
        "_eval_type",
        "eval_type_backport",
        "from_float",
        "getcontext",
        "setcontext",
        "DefaultContext",
        "BasicContext",
        "ExtendedContext",
        "sys",
        "modules",
        "os",
        "builtins",
        "types",
        "inspect",
        "importlib",
        "subprocess",
        "ctypes",
        "functools",
        "operator",
        "re",
        "copy",
        "io",
        "pathlib",
        "shutil",
        "code",
        "codeop",
        "runpy",
        "pickle",
        "marshal",
        "warnings",
        "abc",
        "_abc",
        "_io",
        "_pydecimal",
        "_decimal",
        "_collections_abc",
        "_sys",
        "bltns",
        "nt",
        "posix",
        "monitoring",
        "vars",
        "globals",
        "locals",
        "getattr",
        "setattr",
        "delattr",
        "breakpoint",
        "memoryview",
        "dbapi2",
        "Binary",
    }
)

FORBIDDEN_AST_CALLS: frozenset[str] = frozenset(
    {
        "eval",
        "exec",
        "compile",
        "__import__",
        "open",
        "getattr",
        "setattr",
        "delattr",
        "globals",
        "locals",
        "vars",
        "float",
        "complex",
        "pow",
        "type",
        "dir",
        "object",
        "super",
        "breakpoint",
        "memoryview",
        "print",
        "lru_cache",
        "cache",
    }
)

_MUTABLE_CONSTRUCTOR_NAMES: frozenset[str] = frozenset({"dict", "list", "set", "bytearray"})

# Strict allowlist for bare `import <mod>` (blocks module bridges like dataclasses.sys).
ALLOWED_IMPORTS: frozenset[str] = frozenset(
    {
        "decimal",
    }
)

# Strict symbol-level allowlist for `from <mod> import <symbol>` (excludes dataclasses/getcontext).
ALLOWED_IMPORT_FROM_SYMBOLS: dict[str, frozenset[str]] = {
    "decimal": frozenset(
        {
            "Decimal",
            "ROUND_HALF_EVEN",
            "ROUND_HALF_UP",
            "ROUND_HALF_DOWN",
            "ROUND_CEILING",
            "ROUND_FLOOR",
            "ROUND_UP",
            "ROUND_DOWN",
            "ROUND_05UP",
            "InvalidOperation",
            "DivisionByZero",
            "Overflow",
            "Underflow",
            "Clamped",
            "Inexact",
            "Rounded",
        }
    ),
    "typing": frozenset(
        {
            "Any",
            "Final",
            "Literal",
            "NamedTuple",
            "Optional",
            "Protocol",
            "TypedDict",
            "Union",
        }
    ),
    "collections.abc": frozenset(
        {
            "Callable",
            "Iterable",
            "Mapping",
            "Sequence",
        }
    ),
    "enum": frozenset(
        {
            "Enum",
            "IntEnum",
            "StrEnum",
        }
    ),
}

BIDI_TROJAN_CHARS: frozenset[str] = frozenset(
    {
        "\u202a",
        "\u202b",
        "\u202c",
        "\u202d",
        "\u202e",
        "\u2066",
        "\u2067",
        "\u2068",
        "\u2069",
    }
)


@dataclass(frozen=True)
class AstPolicyResult:
    """Result of Tier-1 static AST policy enforcement."""

    passed: bool
    violations: tuple[str, ...]


_AST_IDENTIFIER_FIELDS: frozenset[str] = frozenset(
    {"name", "arg", "attr", "id", "asname", "rest", "vararg", "kwarg", "module"}
)
_BASE_PURE_CONST_CALL_ALLOWLIST: frozenset[str] = frozenset(
    {"Decimal", "tuple", "frozenset", "int", "str", "bool"}
)
_ALLOWED_CLASS_BASES: frozenset[str] = frozenset(
    {"NamedTuple", "Enum", "IntEnum", "StrEnum", "Protocol"}
)
_ALLOWED_CLASS_BASE_SOURCES: dict[str, str] = {
    "NamedTuple": "typing",
    "Protocol": "typing",
    "Enum": "enum",
    "IntEnum": "enum",
    "StrEnum": "enum",
}
_SCOPE_BOUNDARY_TYPES: tuple[type[ast.AST], ...] = (
    ast.FunctionDef,
    ast.AsyncFunctionDef,
    ast.Lambda,
    ast.ClassDef,
    ast.ListComp,
    ast.SetComp,
    ast.DictComp,
    ast.GeneratorExp,
)
_NON_COMP_SCOPE_BOUNDARY_TYPES: tuple[type[ast.AST], ...] = (
    ast.FunctionDef,
    ast.AsyncFunctionDef,
    ast.Lambda,
    ast.ClassDef,
)
_COMP_SCOPE_TYPES: tuple[type[ast.AST], ...] = (
    ast.ListComp,
    ast.SetComp,
    ast.DictComp,
    ast.GeneratorExp,
)


def check_tier1_ast_policy(
    source_code: str, *, entry_function: str | None = None
) -> AstPolicyResult:
    """Enforce strict Tier-0/1 AST policy rejecting all known sandbox and float bypasses.

    Blocks:
      1. ``float`` and ``complex`` literals, ``float()`` calls, and builtin aliasing (``E = eval``).
      2. Integer true division (``1 / 2``, ``-1 / 2``) and negative integer exponentiation
         (``2 ** -1``) which silently produce ``float`` in Python 3 without any ``float`` token.
      3. Global Decimal context tampering (``getcontext().prec = ...``, ``setcontext``).
      4. Hidden mutable caches in default arguments (``_box=({},)``), module/class attributes,
         annotated assignments, mutable constructor calls, and ``nonlocal``/``global`` closures.
      5. Dunder sandbox escape chains (``__subclasses__``, ``__globals__``, format traversal).
      6. Unicode NFKC homoglyph obfuscation and BiDi Trojan Source chars.
    """
    normalized = unicodedata.normalize("NFKC", source_code)
    violations: list[str] = []
    if any(ch in BIDI_TROJAN_CHARS for ch in source_code):
        violations.append("trojan_source_bidi_control_char_forbidden")
    if normalized != source_code:
        # Check for confusable non-ASCII characters in code (NFKC normalization drift)
        for idx, (c_raw, c_norm) in enumerate(zip(source_code, normalized, strict=False)):
            if c_raw != c_norm:
                violations.append(
                    f"offset {idx}: unicode_nfkc_homoglyph_detected ({c_raw!r} -> {c_norm!r})"
                )
                break

    try:
        tree = ast.parse(source_code)
    except SyntaxError as exc:
        return AstPolicyResult(False, (f"syntax_error:{exc.msg}",))

    def _is_int_literal(expr: ast.AST) -> bool:
        if isinstance(expr, ast.Constant) and isinstance(expr.value, int):
            return True
        if isinstance(expr, ast.UnaryOp) and isinstance(expr.op, (ast.UAdd, ast.USub, ast.Invert)):
            return _is_int_literal(expr.operand)
        if isinstance(expr, ast.BinOp) and isinstance(
            expr.op,
            (
                ast.Add,
                ast.Sub,
                ast.Mult,
                ast.FloorDiv,
                ast.Mod,
                ast.Pow,
                ast.LShift,
                ast.RShift,
                ast.BitOr,
                ast.BitAnd,
                ast.BitXor,
            ),
        ):
            return _is_int_literal(expr.left) and _is_int_literal(expr.right)
        return False

    rebound_names: set[str] = set()
    decimal_shadowed = False
    decimal_shadow_line = 0
    shadowed_class_bases: set[str] = set()

    def _record_binding(nm: str, lineno: int, *, is_decimal_import: bool = False) -> None:
        nonlocal decimal_shadowed, decimal_shadow_line
        if is_decimal_import:
            return
        rebound_names.add(nm)
        if nm == "Decimal" and not decimal_shadowed:
            decimal_shadowed = True
            decimal_shadow_line = lineno
        if nm in _ALLOWED_CLASS_BASES:
            shadowed_class_bases.add(nm)

    for _n in ast.walk(tree):
        _ln = getattr(_n, "lineno", 0)
        if isinstance(_n, ast.Name) and isinstance(_n.ctx, (ast.Store, ast.Del)):
            _record_binding(_n.id, _ln)
        elif (
            isinstance(_n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
            or isinstance(_n, ast.ExceptHandler)
            and _n.name is not None
        ):
            _record_binding(_n.name, _ln)
        elif isinstance(_n, ast.arg):
            _record_binding(_n.arg, _ln)
        elif isinstance(_n, (ast.MatchAs, ast.MatchStar)) and _n.name is not None:
            _record_binding(_n.name, _ln)
        elif isinstance(_n, ast.MatchMapping) and _n.rest is not None:
            _record_binding(_n.rest, _ln)
        elif isinstance(_n, (ast.TypeVar, ast.ParamSpec, ast.TypeVarTuple)):
            _record_binding(_n.name, _ln)
        elif isinstance(_n, ast.Import):
            for _al in _n.names:
                if _al.name == "decimal" and (_al.asname is None or _al.asname == "decimal"):
                    continue
                _record_binding(_al.asname or _al.name.split(".")[0], _ln)
        elif isinstance(_n, ast.ImportFrom):
            for _al in _n.names:
                _bound = _al.asname or _al.name
                _is_dec_imp = (
                    _n.module == "decimal"
                    and _al.name == "Decimal"
                    and (_al.asname is None or _al.asname == "Decimal")
                )
                if _is_dec_imp:
                    continue
                _expected_mod = _ALLOWED_CLASS_BASE_SOURCES.get(_al.name)
                if (
                    _expected_mod is not None
                    and _n.module == _expected_mod
                    and (_al.asname is None or _al.asname == _al.name)
                ):
                    continue
                _record_binding(_bound, _ln)
    if decimal_shadowed:
        violations.append(f"line {decimal_shadow_line}: decimal_shadowing_forbidden")
    pure_const_call_allowlist = _BASE_PURE_CONST_CALL_ALLOWLIST - rebound_names

    def _bound_target_names(target: ast.AST) -> set[str]:
        names: set[str] = set()
        for sub in ast.walk(target):
            if isinstance(sub, ast.Name):
                names.add(sub.id)
        return names

    def _unwrap_subscript_base(expr: ast.AST) -> ast.AST:
        cur = expr
        while isinstance(cur, ast.Subscript):
            cur = cur.value
        return cur

    mutable_ctor_aliases: set[str] = set(_MUTABLE_CONSTRUCTOR_NAMES)

    def _expr_refs_mutable_ctor(expr: ast.AST) -> bool:
        return (isinstance(expr, ast.Name) and expr.id in mutable_ctor_aliases) or (
            isinstance(expr, ast.Attribute)
            and isinstance(expr.value, ast.Name)
            and expr.value.id in mutable_ctor_aliases
        )

    def _propagate_ctor_alias(target: ast.AST, value: ast.AST) -> bool:
        if (
            isinstance(target, (ast.Tuple, ast.List))
            and isinstance(value, (ast.Tuple, ast.List))
            and len(target.elts) == len(value.elts)
            and not any(isinstance(e, (ast.Starred,)) for e in target.elts)
            and not any(isinstance(e, (ast.Starred,)) for e in value.elts)
        ):
            changed_local = False
            for t_elt, v_elt in zip(target.elts, value.elts, strict=True):
                if _propagate_ctor_alias(t_elt, v_elt):
                    changed_local = True
            return changed_local
        refs_mut = _expr_refs_mutable_ctor(value) or (
            isinstance(value, (ast.Tuple, ast.List))
            and any(_expr_refs_mutable_ctor(e) for e in value.elts)
        )
        if not refs_mut:
            return False
        changed_local = False
        for nm in _bound_target_names(target):
            if nm not in mutable_ctor_aliases:
                mutable_ctor_aliases.add(nm)
                changed_local = True
        return changed_local

    flagged_mutable_subclasses: set[int] = set()
    _ctor_changed = True
    while _ctor_changed:
        _ctor_changed = False
        for _n in ast.walk(tree):
            if isinstance(_n, ast.Assign):
                for _tgt in _n.targets:
                    if _propagate_ctor_alias(_tgt, _n.value):
                        _ctor_changed = True
            elif (isinstance(_n, ast.AnnAssign) and _n.value is not None) or isinstance(
                _n, ast.NamedExpr
            ):
                if _propagate_ctor_alias(_n.target, _n.value):
                    _ctor_changed = True
            elif isinstance(_n, ast.ClassDef):
                for _base in _n.bases:
                    _base_head = _unwrap_subscript_base(_base)
                    if _expr_refs_mutable_ctor(_base_head):
                        if id(_n) not in flagged_mutable_subclasses:
                            flagged_mutable_subclasses.add(id(_n))
                            violations.append(
                                f"line {_n.lineno}: mutable_builtin_subclass_forbidden ({_n.name})"
                            )
                        if _n.name not in mutable_ctor_aliases:
                            mutable_ctor_aliases.add(_n.name)
                            _ctor_changed = True
                        break

    def _is_pure_const_expr(expr: ast.AST) -> bool:
        if isinstance(expr, ast.Constant):
            return not isinstance(expr.value, (float, complex))
        if isinstance(expr, ast.UnaryOp) and isinstance(
            expr.op, (ast.UAdd, ast.USub, ast.Not, ast.Invert)
        ):
            return _is_pure_const_expr(expr.operand)
        if isinstance(expr, ast.BinOp) and isinstance(
            expr.op,
            (
                ast.Add,
                ast.Sub,
                ast.Mult,
                ast.FloorDiv,
                ast.Mod,
                ast.BitOr,
                ast.BitAnd,
                ast.BitXor,
                ast.LShift,
                ast.RShift,
            ),
        ):
            return _is_pure_const_expr(expr.left) and _is_pure_const_expr(expr.right)
        if isinstance(expr, ast.Tuple):
            return all(_is_pure_const_expr(elt) for elt in expr.elts)
        if isinstance(expr, ast.Call):
            return _is_allowlisted_const_call(expr)
        return False

    def _is_allowlisted_const_call(call_node: ast.Call) -> bool:
        if any(isinstance(a, ast.Starred) for a in call_node.args):
            return False
        if any(kw.arg is None for kw in call_node.keywords):
            return False
        fn = call_node.func
        is_allowed_fn = (isinstance(fn, ast.Name) and fn.id in pure_const_call_allowlist) or (
            isinstance(fn, ast.Attribute)
            and isinstance(fn.value, ast.Name)
            and fn.value.id == "decimal"
            and fn.attr == "Decimal"
            and "decimal" not in rebound_names
        )
        if not is_allowed_fn:
            return False
        return all(_is_pure_const_expr(a) for a in call_node.args) and all(
            _is_pure_const_expr(kw.value) for kw in call_node.keywords
        )

    def _has_mutable_container(node: ast.AST | None) -> bool:
        if node is None:
            return False
        for sub in ast.walk(node):
            if isinstance(
                sub,
                (
                    ast.Dict,
                    ast.List,
                    ast.Set,
                    ast.DictComp,
                    ast.ListComp,
                    ast.SetComp,
                    ast.GeneratorExp,
                    ast.Yield,
                    ast.YieldFrom,
                ),
            ):
                return True
            if isinstance(sub, ast.Starred) and isinstance(sub.ctx, ast.Store):
                return True
            if isinstance(sub, ast.Call):
                if isinstance(sub.func, ast.Name) and sub.func.id in mutable_ctor_aliases:
                    return True
                if (
                    isinstance(sub.func, ast.Attribute)
                    and isinstance(sub.func.value, ast.Name)
                    and sub.func.value.id in mutable_ctor_aliases
                ):
                    return True
        return False

    def _check_disallowed_calls(node: ast.AST | None, label: str) -> None:
        if node is None:
            return
        stack: list[ast.AST] = [node]
        while stack:
            cur = stack.pop()
            if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                continue
            if isinstance(cur, ast.Call) and not _is_allowlisted_const_call(cur):
                violations.append(f"line {cur.lineno}: {label}_non_allowlisted_call_forbidden")
                continue
            stack.extend(reversed(list(ast.iter_child_nodes(cur))))

    def _has_mutable_or_non_allowlisted_call(node: ast.AST | None) -> bool:
        if node is None:
            return False
        stack: list[ast.AST] = [node]
        while stack:
            cur = stack.pop()
            if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                continue
            if isinstance(
                cur,
                (
                    ast.Dict,
                    ast.List,
                    ast.Set,
                    ast.DictComp,
                    ast.ListComp,
                    ast.SetComp,
                    ast.GeneratorExp,
                    ast.Yield,
                    ast.YieldFrom,
                ),
            ):
                return True
            if isinstance(cur, ast.Call):
                if isinstance(cur.func, ast.Name) and cur.func.id in mutable_ctor_aliases:
                    return True
                if (
                    isinstance(cur.func, ast.Attribute)
                    and isinstance(cur.func.value, ast.Name)
                    and cur.func.value.id in mutable_ctor_aliases
                ):
                    return True
                if not _is_allowlisted_const_call(cur):
                    return True
            stack.extend(reversed(list(ast.iter_child_nodes(cur))))
        return False

    def _check_expr_mutable_namedexpr(expr: ast.AST | None, label: str) -> None:
        if expr is None:
            return
        for sub in ast.walk(expr):
            if isinstance(sub, ast.NamedExpr) and _has_mutable_container(sub.value):
                violations.append(f"line {sub.lineno}: {label}_mutable_cache_forbidden")

    def _check_target_starred(target: ast.AST | None, label: str) -> None:
        if target is None:
            return
        for sub in ast.walk(target):
            if isinstance(sub, ast.Starred):
                violations.append(f"line {sub.lineno}: {label}_starred_mutable_list_forbidden")

    def _check_expr_non_function(expr: ast.AST | None, label: str, fallback_ln: int) -> None:
        if expr is None:
            return
        ln = getattr(expr, "lineno", fallback_ln)
        if _has_mutable_container(expr):
            violations.append(f"line {ln}: {label}_mutable_cache_forbidden")
        _check_expr_mutable_namedexpr(expr, label)
        _check_disallowed_calls(expr, label)

    def _check_non_function_scope(stmts: Sequence[ast.stmt], label: str) -> None:
        for stmt in stmts:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for dec in stmt.decorator_list:
                    _check_expr_non_function(dec, label, stmt.lineno)
                for tp in getattr(stmt, "type_params", ()):
                    _check_expr_non_function(tp, label, stmt.lineno)
                all_fn_args = (
                    list(stmt.args.posonlyargs)
                    + list(stmt.args.args)
                    + list(stmt.args.kwonlyargs)
                    + ([stmt.args.vararg] if stmt.args.vararg else [])
                    + ([stmt.args.kwarg] if stmt.args.kwarg else [])
                )
                for a in all_fn_args:
                    _check_expr_non_function(a.annotation, label, stmt.lineno)
                _check_expr_non_function(stmt.returns, label, stmt.lineno)
                continue
            if isinstance(stmt, ast.ClassDef):
                for dec in stmt.decorator_list:
                    if _has_mutable_container(dec):
                        violations.append(f"line {dec.lineno}: {label}_mutable_cache_forbidden")
                    _check_disallowed_calls(dec, label)
                for tp in getattr(stmt, "type_params", ()):
                    tp_ln = getattr(tp, "lineno", stmt.lineno)
                    if _has_mutable_container(tp):
                        violations.append(f"line {tp_ln}: {label}_mutable_cache_forbidden")
                    _check_expr_mutable_namedexpr(tp, label)
                    _check_disallowed_calls(tp, label)
                for base in stmt.bases:
                    if _has_mutable_container(base):
                        violations.append(f"line {base.lineno}: {label}_mutable_cache_forbidden")
                    _check_expr_mutable_namedexpr(base, label)
                    _check_disallowed_calls(base, label)
                for kw in stmt.keywords:
                    if _has_mutable_container(kw.value):
                        violations.append(
                            f"line {kw.value.lineno}: {label}_mutable_cache_forbidden"
                        )
                    _check_expr_mutable_namedexpr(kw.value, label)
                    _check_disallowed_calls(kw.value, label)
                _check_non_function_scope(stmt.body, "class_level")
                continue
            if isinstance(stmt, ast.Assign):
                for tgt in stmt.targets:
                    _check_target_starred(tgt, label)
                    _check_expr_non_function(tgt, label, stmt.lineno)
                _check_expr_non_function(stmt.value, label, stmt.lineno)
            elif isinstance(stmt, ast.AnnAssign):
                _check_target_starred(stmt.target, label)
                _check_expr_non_function(stmt.target, label, stmt.lineno)
                _check_expr_non_function(stmt.annotation, label, stmt.lineno)
                _check_expr_non_function(stmt.value, label, stmt.lineno)
            elif isinstance(stmt, ast.AugAssign):
                _check_target_starred(stmt.target, label)
                _check_expr_non_function(stmt.target, label, stmt.lineno)
                _check_expr_non_function(stmt.value, label, stmt.lineno)
            elif isinstance(stmt, ast.Delete):
                for tgt in stmt.targets:
                    _check_expr_non_function(tgt, label, stmt.lineno)
            elif isinstance(stmt, ast.If):
                if _has_mutable_container(stmt.test):
                    violations.append(f"line {stmt.lineno}: {label}_mutable_cache_forbidden")
                _check_expr_mutable_namedexpr(stmt.test, label)
                _check_disallowed_calls(stmt.test, label)
                _check_non_function_scope(stmt.body, label)
                _check_non_function_scope(stmt.orelse, label)
            elif isinstance(stmt, (ast.For, ast.AsyncFor)):
                _check_target_starred(stmt.target, label)
                _check_expr_non_function(stmt.target, label, stmt.lineno)
                _check_expr_non_function(stmt.iter, label, stmt.lineno)
                _check_non_function_scope(stmt.body, label)
                _check_non_function_scope(stmt.orelse, label)
            elif isinstance(stmt, ast.While):
                if _has_mutable_container(stmt.test):
                    violations.append(f"line {stmt.lineno}: {label}_mutable_cache_forbidden")
                _check_expr_mutable_namedexpr(stmt.test, label)
                _check_disallowed_calls(stmt.test, label)
                _check_non_function_scope(stmt.body, label)
                _check_non_function_scope(stmt.orelse, label)
            elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                for item in stmt.items:
                    _check_expr_non_function(item.context_expr, label, stmt.lineno)
                    _check_target_starred(item.optional_vars, label)
                    _check_expr_non_function(item.optional_vars, label, stmt.lineno)
                _check_non_function_scope(stmt.body, label)
            elif isinstance(stmt, (ast.Try, ast.TryStar)):
                _check_non_function_scope(stmt.body, label)
                for h in stmt.handlers:
                    if h.type is not None:
                        if _has_mutable_container(h.type):
                            violations.append(f"line {h.lineno}: {label}_mutable_cache_forbidden")
                        _check_expr_mutable_namedexpr(h.type, label)
                        _check_disallowed_calls(h.type, label)
                    if h.name is not None:
                        violations.append(
                            f"line {h.lineno}: {label}_except_binding_forbidden ({h.name})"
                        )
                    _check_non_function_scope(h.body, label)
                _check_non_function_scope(stmt.orelse, label)
                _check_non_function_scope(stmt.finalbody, label)
            elif isinstance(stmt, ast.Match):
                if _has_mutable_container(stmt.subject):
                    violations.append(f"line {stmt.lineno}: {label}_mutable_cache_forbidden")
                _check_expr_mutable_namedexpr(stmt.subject, label)
                _check_disallowed_calls(stmt.subject, label)
                for mc in stmt.cases:
                    for pat in ast.walk(mc.pattern):
                        if isinstance(pat, (ast.MatchStar, ast.MatchMapping)):
                            pat_ln = getattr(pat, "lineno", stmt.lineno)
                            violations.append(
                                f"line {pat_ln}: {label}_mutable_match_pattern_forbidden"
                            )
                    if _has_mutable_container(mc.guard):
                        violations.append(f"line {stmt.lineno}: {label}_mutable_cache_forbidden")
                    _check_expr_mutable_namedexpr(mc.guard, label)
                    _check_disallowed_calls(mc.guard, label)
                    _check_non_function_scope(mc.body, label)
            else:
                if _has_mutable_container(stmt):
                    violations.append(f"line {stmt.lineno}: {label}_mutable_cache_forbidden")
                _check_expr_mutable_namedexpr(stmt, label)
                _check_disallowed_calls(stmt, label)

    _check_non_function_scope(tree.body, "module_level")

    def _iter_direct_scope_nodes(
        roots: Sequence[ast.AST], *, skip_root_boundary: bool = False
    ) -> list[ast.AST]:
        out: list[ast.AST] = []
        stack: list[tuple[ast.AST, bool]] = [(r, True) for r in reversed(roots)]
        while stack:
            cur, is_root = stack.pop()
            if isinstance(cur, _SCOPE_BOUNDARY_TYPES) and not (is_root and skip_root_boundary):
                continue
            out.append(cur)
            stack.extend((ch, False) for ch in reversed(list(ast.iter_child_nodes(cur))))
        return out

    def _collect_nested_comp_walrus_names(
        roots: Sequence[ast.AST], *, skip_root_boundary: bool = False
    ) -> set[str]:
        names: set[str] = set()
        stack: list[tuple[ast.AST, bool, bool]] = [(r, True, False) for r in reversed(roots)]
        while stack:
            cur, is_root, in_comp = stack.pop()
            if isinstance(cur, _NON_COMP_SCOPE_BOUNDARY_TYPES) and not (
                is_root and skip_root_boundary
            ):
                continue
            next_in_comp = in_comp
            if isinstance(cur, _COMP_SCOPE_TYPES) and not (is_root and skip_root_boundary):
                next_in_comp = True
            if next_in_comp and isinstance(cur, ast.NamedExpr):
                names.update(_bound_target_names(cur.target))
            stack.extend(
                (ch, False, next_in_comp) for ch in reversed(list(ast.iter_child_nodes(cur)))
            )
        return names

    def _collect_all_bound_or_deleted_names(nodes: Sequence[ast.AST]) -> set[str]:
        names: set[str] = set()
        for root in nodes:
            for sub in ast.walk(root):
                if isinstance(sub, ast.Name) and isinstance(sub.ctx, (ast.Store, ast.Del)):
                    names.add(sub.id)
                elif (
                    isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
                    or isinstance(sub, ast.ExceptHandler)
                    and sub.name is not None
                    or isinstance(sub, (ast.MatchAs, ast.MatchStar))
                    and sub.name is not None
                ):
                    names.add(sub.name)
                elif isinstance(sub, ast.MatchMapping) and sub.rest is not None:
                    names.add(sub.rest)
                elif isinstance(sub, ast.Import):
                    for al in sub.names:
                        names.add(al.asname or al.name.split(".")[0])
                elif isinstance(sub, ast.ImportFrom):
                    for al in sub.names:
                        names.add(al.asname or al.name)
        return names

    def _check_closure_mutable_captures(
        stmts: Sequence[ast.stmt], enclosing_mutables: frozenset[str]
    ) -> None:
        local_mutables: set[str] = set(enclosing_mutables)
        direct_nodes: list[ast.AST] = []
        stack: list[ast.AST] = list(stmts)
        while stack:
            cur = stack.pop()
            if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                continue
            direct_nodes.append(cur)
            stack.extend(reversed(list(ast.iter_child_nodes(cur))))

        mut_changed = True
        while mut_changed:
            mut_changed = False
            for cur in direct_nodes:
                if isinstance(cur, ast.Assign):
                    if _has_mutable_or_non_allowlisted_call(cur.value) or any(
                        isinstance(s, ast.Name) and s.id in local_mutables
                        for s in ast.walk(cur.value)
                    ):
                        for tgt in cur.targets:
                            for nm in _bound_target_names(tgt):
                                if nm not in local_mutables:
                                    local_mutables.add(nm)
                                    mut_changed = True
                elif (isinstance(cur, ast.AnnAssign) and cur.value is not None) or isinstance(
                    cur, ast.NamedExpr
                ):
                    if _has_mutable_or_non_allowlisted_call(cur.value) or any(
                        isinstance(s, ast.Name) and s.id in local_mutables
                        for s in ast.walk(cur.value)
                    ):
                        for nm in _bound_target_names(cur.target):
                            if nm not in local_mutables:
                                local_mutables.add(nm)
                                mut_changed = True
                elif isinstance(cur, (ast.For, ast.AsyncFor)) and (
                    _has_mutable_or_non_allowlisted_call(cur.iter)
                    or any(
                        isinstance(s, ast.Name) and s.id in local_mutables
                        for s in ast.walk(cur.iter)
                    )
                ):
                    for nm in _bound_target_names(cur.target):
                        if nm not in local_mutables:
                            local_mutables.add(nm)
                            mut_changed = True
                elif isinstance(cur, (ast.With, ast.AsyncWith)):
                    for item in cur.items:
                        if item.optional_vars is not None and (
                            _has_mutable_or_non_allowlisted_call(item.context_expr)
                            or any(
                                isinstance(s, ast.Name) and s.id in local_mutables
                                for s in ast.walk(item.context_expr)
                            )
                        ):
                            for nm in _bound_target_names(item.optional_vars):
                                if nm not in local_mutables:
                                    local_mutables.add(nm)
                                    mut_changed = True
                elif isinstance(cur, ast.Starred) and isinstance(cur.ctx, ast.Store):
                    for nm in _bound_target_names(cur):
                        if nm not in local_mutables:
                            local_mutables.add(nm)
                            mut_changed = True
                elif isinstance(cur, ast.ExceptHandler) and cur.name is not None:
                    if cur.name not in local_mutables:
                        local_mutables.add(cur.name)
                        mut_changed = True
                elif isinstance(cur, ast.Match):
                    subj_mut = _has_mutable_or_non_allowlisted_call(cur.subject) or any(
                        isinstance(s, ast.Name) and s.id in local_mutables
                        for s in ast.walk(cur.subject)
                    )
                    for mc in cur.cases:
                        for pat in ast.walk(mc.pattern):
                            if isinstance(pat, ast.MatchStar) and pat.name is not None:
                                if pat.name not in local_mutables:
                                    local_mutables.add(pat.name)
                                    mut_changed = True
                            elif isinstance(pat, ast.MatchMapping) and pat.rest is not None:
                                if pat.rest not in local_mutables:
                                    local_mutables.add(pat.rest)
                                    mut_changed = True
                            elif isinstance(pat, ast.MatchAs) and pat.name is not None:
                                pat_has_mut = pat.pattern is not None and any(
                                    isinstance(p2, (ast.MatchStar, ast.MatchMapping))
                                    for p2 in ast.walk(pat.pattern)
                                )
                                if (subj_mut or pat_has_mut) and pat.name not in local_mutables:
                                    local_mutables.add(pat.name)
                                    mut_changed = True

        frozen_mutables = frozenset(local_mutables)

        def _walk_nested(nodes: Sequence[ast.AST]) -> None:
            for cur in nodes:
                if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                    arg_names = {
                        a.arg
                        for a in (
                            list(cur.args.posonlyargs)
                            + list(cur.args.args)
                            + list(cur.args.kwonlyargs)
                            + ([cur.args.vararg] if cur.args.vararg else [])
                            + ([cur.args.kwarg] if cur.args.kwarg else [])
                        )
                    }
                    captured = frozen_mutables - arg_names
                    if captured:
                        for sub in ast.walk(cur):
                            if (
                                isinstance(sub, ast.Name)
                                and sub.id in captured
                                and isinstance(sub.ctx, (ast.Load, ast.Store, ast.Del))
                            ):
                                violations.append(
                                    f"line {cur.lineno}: closure_mutable_cache_forbidden ({sub.id})"
                                )
                                break
                    defaults_nodes = list(cur.args.defaults) + [
                        d for d in cur.args.kw_defaults if d is not None
                    ]
                    if defaults_nodes:
                        _walk_nested(defaults_nodes)
                    if isinstance(cur, ast.Lambda):
                        _walk_nested([cur.body])
                    else:
                        if cur.decorator_list:
                            _walk_nested(cur.decorator_list)
                        _check_closure_mutable_captures(cur.body, frozen_mutables)
                else:
                    _walk_nested(list(ast.iter_child_nodes(cur)))

        _walk_nested(stmts)

    _check_closure_mutable_captures(tree.body, frozenset())

    _DECIMAL_METHODS: frozenset[str] = frozenset(
        {
            "quantize",
            "sqrt",
            "exp",
            "ln",
            "log10",
            "copy_abs",
            "copy_negate",
            "normalize",
            "fma",
            "scaleb",
            "to_integral_value",
            "to_integral_exact",
            "to_integral",
            "next_plus",
            "next_minus",
        }
    )

    def _is_known_int(expr: ast.AST, int_vars: set[str]) -> bool:
        if isinstance(expr, ast.Constant):
            return isinstance(expr.value, int) and not isinstance(expr.value, bool)
        if isinstance(expr, ast.Name):
            return expr.id in int_vars
        if isinstance(expr, ast.UnaryOp) and isinstance(expr.op, (ast.UAdd, ast.USub)):
            return _is_known_int(expr.operand, int_vars)
        if isinstance(expr, ast.BinOp) and isinstance(
            expr.op, (ast.Add, ast.Sub, ast.Mult, ast.FloorDiv, ast.Mod)
        ):
            return _is_known_int(expr.left, int_vars) and _is_known_int(expr.right, int_vars)
        if (
            isinstance(expr, ast.Call)
            and isinstance(expr.func, ast.Name)
            and not expr.keywords
            and not any(isinstance(a, ast.Starred) for a in expr.args)
        ):
            fid = expr.func.id
            if fid == "len" and fid not in rebound_names and len(expr.args) == 1:
                return True
            if fid == "int" and fid not in rebound_names:
                if len(expr.args) == 0:
                    return True
                if len(expr.args) == 1:
                    return _is_known_int(expr.args[0], int_vars) or (
                        isinstance(expr.args[0], ast.Constant)
                        and isinstance(expr.args[0].value, str)
                    )
                if len(expr.args) == 2:
                    return (
                        isinstance(expr.args[0], ast.Constant)
                        and isinstance(expr.args[0].value, str)
                        and _is_known_int(expr.args[1], int_vars)
                    )
                return False
            if fid == "abs" and fid not in rebound_names and len(expr.args) == 1:
                return _is_known_int(expr.args[0], int_vars)
            return (
                fid in ("min", "max")
                and fid not in rebound_names
                and bool(expr.args)
                and all(_is_known_int(a, int_vars) for a in expr.args)
            )
        if isinstance(expr, ast.IfExp):
            return _is_known_int(expr.body, int_vars) and _is_known_int(expr.orelse, int_vars)
        return False

    def _is_known_decimal_or_int(
        expr: ast.AST,
        param0: str | None,
        decimal_vars: set[str],
        int_vars: set[str],
    ) -> bool:
        return _is_known_decimal(expr, param0, decimal_vars, int_vars) or _is_known_int(
            expr, int_vars
        )

    def _is_range_call(expr: ast.AST) -> bool:
        return (
            isinstance(expr, ast.Call)
            and isinstance(expr.func, ast.Name)
            and expr.func.id == "range"
            and "range" not in rebound_names
            and not expr.keywords
            and not any(isinstance(a, ast.Starred) for a in expr.args)
        )

    def _is_known_decimal(
        expr: ast.AST,
        param0: str | None,
        decimal_vars: set[str],
        int_vars: set[str] | None = None,
    ) -> bool:
        iv = int_vars if int_vars is not None else set()
        if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Name):
            if expr.func.id == "Decimal":
                return not decimal_shadowed
            if (
                expr.func.id == "abs"
                and expr.func.id not in rebound_names
                and len(expr.args) == 1
                and not expr.keywords
                and not any(isinstance(a, ast.Starred) for a in expr.args)
            ):
                return _is_known_decimal(expr.args[0], param0, decimal_vars, iv)
            return (
                expr.func.id in ("min", "max")
                and expr.func.id not in rebound_names
                and bool(expr.args)
                and not expr.keywords
                and not any(isinstance(a, ast.Starred) for a in expr.args)
                and all(_is_known_decimal(a, param0, decimal_vars, iv) for a in expr.args)
            )
        if isinstance(expr, ast.Subscript):
            return (
                param0 is not None and isinstance(expr.value, ast.Name) and expr.value.id == param0
            )
        if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute):
            if (
                isinstance(expr.func.value, ast.Name)
                and expr.func.value.id == "decimal"
                and expr.func.attr == "Decimal"
            ):
                return "decimal" not in rebound_names
            if (
                param0 is not None
                and isinstance(expr.func.value, ast.Name)
                and expr.func.value.id == param0
                and expr.func.attr == "get"
                and not expr.keywords
                and not any(isinstance(a, ast.Starred) for a in expr.args)
                and (
                    len(expr.args) == 1
                    or (
                        len(expr.args) == 2
                        and _is_known_decimal(expr.args[1], param0, decimal_vars, iv)
                    )
                )
            ):
                return True
            return expr.func.attr in _DECIMAL_METHODS and _is_known_decimal(
                expr.func.value, param0, decimal_vars, iv
            )
        if isinstance(expr, ast.Name):
            return expr.id in decimal_vars
        if isinstance(expr, ast.UnaryOp) and isinstance(expr.op, (ast.UAdd, ast.USub)):
            return _is_known_decimal(expr.operand, param0, decimal_vars, iv)
        if isinstance(expr, ast.BinOp) and isinstance(
            expr.op, (ast.Add, ast.Sub, ast.Mult, ast.Div, ast.FloorDiv, ast.Mod, ast.Pow)
        ):
            left_dec = _is_known_decimal(expr.left, param0, decimal_vars, iv)
            right_dec = _is_known_decimal(expr.right, param0, decimal_vars, iv)
            left_dec_or_int = _is_known_decimal_or_int(expr.left, param0, decimal_vars, iv)
            right_dec_or_int = _is_known_decimal_or_int(expr.right, param0, decimal_vars, iv)
            return (left_dec and right_dec_or_int) or (right_dec and left_dec_or_int)
        if isinstance(expr, ast.IfExp):
            return _is_known_decimal(expr.body, param0, decimal_vars, iv) and _is_known_decimal(
                expr.orelse, param0, decimal_vars, iv
            )
        return False

    def _is_decimal_annotation(ann: ast.AST | None) -> bool:
        if ann is None:
            return False
        if isinstance(ann, ast.Name) and ann.id == "Decimal":
            return not decimal_shadowed
        return (
            isinstance(ann, ast.Attribute)
            and isinstance(ann.value, ast.Name)
            and ann.value.id == "decimal"
            and ann.attr == "Decimal"
            and "decimal" not in rebound_names
        )

    def _has_disallowed_param0_use(
        param0_name: str,
        roots: Sequence[ast.AST],
        ann_dec: frozenset[str],
    ) -> bool:
        parent_map: dict[int, ast.AST] = {}
        for root in roots:
            for n in ast.walk(root):
                for ch in ast.iter_child_nodes(n):
                    parent_map[id(ch)] = n
        known_dec_vars = set(ann_dec)
        for root in roots:
            for sub in ast.walk(root):
                if not (isinstance(sub, ast.Name) and sub.id == param0_name):
                    continue
                if not isinstance(sub.ctx, ast.Load):
                    return True
                parent = parent_map.get(id(sub))
                if (
                    isinstance(parent, ast.Subscript)
                    and parent.value is sub
                    and isinstance(parent.ctx, ast.Load)
                ):
                    cur_sub: ast.AST = parent
                    nested_store = False
                    while isinstance(cur_sub, ast.Subscript):
                        if not isinstance(cur_sub.ctx, ast.Load):
                            nested_store = True
                            break
                        nxt = parent_map.get(id(cur_sub))
                        if isinstance(nxt, ast.Subscript) and nxt.value is cur_sub:
                            cur_sub = nxt
                        else:
                            break
                    if nested_store:
                        return True
                    continue
                if (
                    isinstance(parent, ast.Attribute)
                    and parent.value is sub
                    and parent.attr == "get"
                    and isinstance(parent.ctx, ast.Load)
                ):
                    grandparent = parent_map.get(id(parent))
                    if (
                        isinstance(grandparent, ast.Call)
                        and grandparent.func is parent
                        and not grandparent.keywords
                        and not any(isinstance(a, ast.Starred) for a in grandparent.args)
                        and (
                            len(grandparent.args) == 1
                            or (
                                len(grandparent.args) == 2
                                and _is_known_decimal(
                                    grandparent.args[1], param0_name, known_dec_vars
                                )
                            )
                        )
                    ):
                        continue
                return True
        return False

    def _check_runtime_float_ops(
        scope_nodes: Sequence[ast.AST],
        param0: str | None,
        annotated_decimal_params: frozenset[str] = frozenset(),
        all_param_names: frozenset[str] = frozenset(),
        extra_excluded_vars: frozenset[str] = frozenset(),
    ) -> None:
        excluded_vars: set[str] = (set(all_param_names) - set(annotated_decimal_params)) | set(
            extra_excluded_vars
        )
        int_excluded_vars: set[str] = set(all_param_names) | set(extra_excluded_vars)
        if param0 is not None:
            excluded_vars.add(param0)
            int_excluded_vars.add(param0)
        assignments: dict[str, list[ast.AST]] = {}
        int_assignments: dict[str, list[ast.AST]] = {}
        for sub in scope_nodes:
            if isinstance(sub, (ast.For, ast.AsyncFor, ast.comprehension)):
                tgt_names = _bound_target_names(sub.target)
                excluded_vars.update(tgt_names)
                if isinstance(sub.target, ast.Name) and _is_range_call(sub.iter):
                    int_assignments.setdefault(sub.target.id, []).append(ast.Constant(value=0))
                else:
                    int_excluded_vars.update(tgt_names)
            elif isinstance(sub, (ast.With, ast.AsyncWith)):
                for item in sub.items:
                    if item.optional_vars is not None:
                        tgt_names = _bound_target_names(item.optional_vars)
                        excluded_vars.update(tgt_names)
                        int_excluded_vars.update(tgt_names)
            elif (
                isinstance(sub, ast.ExceptHandler)
                and sub.name is not None
                or isinstance(sub, (ast.MatchAs, ast.MatchStar))
                and sub.name is not None
            ):
                excluded_vars.add(sub.name)
                int_excluded_vars.add(sub.name)
            elif isinstance(sub, ast.MatchMapping) and sub.rest is not None:
                excluded_vars.add(sub.rest)
                int_excluded_vars.add(sub.rest)
            elif isinstance(sub, ast.Delete):
                for tgt in sub.targets:
                    tgt_names = _bound_target_names(tgt)
                    excluded_vars.update(tgt_names)
                    int_excluded_vars.update(tgt_names)
            elif isinstance(sub, ast.Import):
                for al in sub.names:
                    bound = al.asname or al.name.split(".")[0]
                    excluded_vars.add(bound)
                    int_excluded_vars.add(bound)
            elif isinstance(sub, ast.ImportFrom):
                for al in sub.names:
                    bound = al.asname or al.name
                    excluded_vars.add(bound)
                    int_excluded_vars.add(bound)
            elif isinstance(sub, ast.Assign):
                for tgt in sub.targets:
                    if isinstance(tgt, ast.Name):
                        assignments.setdefault(tgt.id, []).append(sub.value)
                        int_assignments.setdefault(tgt.id, []).append(sub.value)
                    else:
                        tgt_names = _bound_target_names(tgt)
                        excluded_vars.update(tgt_names)
                        int_excluded_vars.update(tgt_names)
            elif isinstance(sub, ast.AnnAssign) and isinstance(sub.target, ast.Name):
                if sub.value is not None:
                    assignments.setdefault(sub.target.id, []).append(sub.value)
                    int_assignments.setdefault(sub.target.id, []).append(sub.value)
                else:
                    excluded_vars.add(sub.target.id)
                    int_excluded_vars.add(sub.target.id)
            elif isinstance(sub, ast.AugAssign) and isinstance(sub.target, ast.Name):
                aug_expr = ast.BinOp(left=sub.target, op=sub.op, right=sub.value)
                assignments.setdefault(sub.target.id, []).append(aug_expr)
                int_assignments.setdefault(sub.target.id, []).append(aug_expr)
            elif isinstance(sub, ast.NamedExpr) and isinstance(sub.target, ast.Name):
                assignments.setdefault(sub.target.id, []).append(sub.value)
                int_assignments.setdefault(sub.target.id, []).append(sub.value)

        decimal_vars: set[str] = {
            p for p in annotated_decimal_params if p not in assignments and p not in excluded_vars
        }
        int_vars: set[str] = set()
        changed = True
        while changed:
            changed = False
            for var_name, rhs_list in int_assignments.items():
                if var_name in int_excluded_vars or var_name in int_vars or not rhs_list:
                    continue
                if all(_is_known_int(rhs, int_vars) for rhs in rhs_list):
                    int_vars.add(var_name)
                    changed = True
            for var_name, rhs_list in assignments.items():
                if var_name in excluded_vars or var_name in decimal_vars or not rhs_list:
                    continue
                if all(_is_known_decimal(rhs, param0, decimal_vars, int_vars) for rhs in rhs_list):
                    decimal_vars.add(var_name)
                    changed = True

        def _is_safe_decimal_div(left: ast.AST, right: ast.AST) -> bool:
            l_dec = _is_known_decimal(left, param0, decimal_vars, int_vars)
            r_dec = _is_known_decimal(right, param0, decimal_vars, int_vars)
            return (l_dec and _is_known_decimal_or_int(right, param0, decimal_vars, int_vars)) or (
                r_dec and _is_known_decimal_or_int(left, param0, decimal_vars, int_vars)
            )

        for sub in scope_nodes:
            if (
                isinstance(sub, ast.BinOp)
                and isinstance(sub.op, ast.Div)
                and not _is_safe_decimal_div(sub.left, sub.right)
            ):
                if _is_int_literal(sub.left) and _is_int_literal(sub.right):
                    violations.append(f"line {sub.lineno}: int_true_div_produces_float")
                else:
                    violations.append(f"line {sub.lineno}: non_decimal_true_div_may_produce_float")
            elif (
                isinstance(sub, ast.BinOp)
                and isinstance(sub.op, ast.Pow)
                and not _is_known_decimal(sub.left, param0, decimal_vars, int_vars)
                and not (
                    isinstance(sub.right, ast.Constant)
                    and isinstance(sub.right.value, int)
                    and not isinstance(sub.right.value, bool)
                    and sub.right.value >= 0
                )
            ) or (
                isinstance(sub, ast.Call)
                and isinstance(sub.func, ast.Name)
                and sub.func.id == "pow"
                and len(sub.args) >= 2
                and not _is_known_decimal(sub.args[0], param0, decimal_vars, int_vars)
                and not (
                    isinstance(sub.args[1], ast.Constant)
                    and isinstance(sub.args[1].value, int)
                    and not isinstance(sub.args[1].value, bool)
                    and sub.args[1].value >= 0
                )
            ):
                violations.append(f"line {sub.lineno}: non_decimal_pow_may_produce_float")
            elif (
                isinstance(sub, ast.AugAssign)
                and isinstance(sub.op, ast.Div)
                and not _is_safe_decimal_div(sub.target, sub.value)
            ):
                if _is_int_literal(sub.target) and _is_int_literal(sub.value):
                    violations.append(f"line {sub.lineno}: int_true_div_produces_float")
                else:
                    violations.append(f"line {sub.lineno}: non_decimal_true_div_may_produce_float")
            elif (
                isinstance(sub, ast.AugAssign)
                and isinstance(sub.op, ast.Pow)
                and not _is_known_decimal(sub.target, param0, decimal_vars, int_vars)
                and not (
                    isinstance(sub.value, ast.Constant)
                    and isinstance(sub.value.value, int)
                    and not isinstance(sub.value.value, bool)
                    and sub.value.value >= 0
                )
            ):
                violations.append(f"line {sub.lineno}: non_decimal_pow_may_produce_float")

    def _check_scope_runtime_float_ops(
        roots: Sequence[ast.AST],
        param0: str | None,
        annotated_decimal_params: frozenset[str] = frozenset(),
        all_param_names: frozenset[str] = frozenset(),
        *,
        skip_root_boundary: bool = False,
    ) -> None:
        scope_nodes = _iter_direct_scope_nodes(roots, skip_root_boundary=skip_root_boundary)
        comp_walrus = frozenset(
            _collect_nested_comp_walrus_names(roots, skip_root_boundary=skip_root_boundary)
        )
        _check_runtime_float_ops(
            scope_nodes,
            param0,
            annotated_decimal_params,
            all_param_names,
            extra_excluded_vars=comp_walrus,
        )

    _check_scope_runtime_float_ops(tree.body, None)

    top_funcs = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
    loaded_names = {
        n.id for n in ast.walk(tree) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)
    }
    verified_entrypoint: ast.FunctionDef | ast.AsyncFunctionDef | None = None
    if entry_function is not None:
        verified_entrypoint = next(
            (n for n in top_funcs if n.name == entry_function and n.name not in loaded_names),
            None,
        )
    elif len(top_funcs) == 1 and top_funcs[0].name not in loaded_names:
        verified_entrypoint = top_funcs[0]

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            pos_args = list(node.args.posonlyargs) + list(node.args.args)
            all_args = (
                pos_args
                + list(node.args.kwonlyargs)
                + ([node.args.vararg] if node.args.vararg else [])
                + ([node.args.kwarg] if node.args.kwarg else [])
            )
            default_exprs = list(node.args.defaults) + [
                d for d in node.args.kw_defaults if d is not None
            ]
            if default_exprs:
                _check_scope_runtime_float_ops(default_exprs, None)
            if not isinstance(node, ast.Lambda):
                if node.decorator_list:
                    _check_scope_runtime_float_ops(node.decorator_list, None)
                tp_nodes = list(getattr(node, "type_params", ()))
                if tp_nodes:
                    _check_scope_runtime_float_ops(tp_nodes, None)
                ann_exprs = [a.annotation for a in all_args if a.annotation is not None] + (
                    [node.returns] if node.returns is not None else []
                )
                if ann_exprs:
                    _check_scope_runtime_float_ops(ann_exprs, None)
            all_param_names = frozenset(a.arg for a in all_args)
            body_roots: Sequence[ast.AST] = (
                [node.body] if isinstance(node, ast.Lambda) else node.body
            )
            if node is verified_entrypoint:
                body_mutated = _collect_all_bound_or_deleted_names(body_roots)
                pos_default_start = len(pos_args) - len(node.args.defaults)
                param_defaults: dict[str, ast.AST] = {
                    pos_args[pos_default_start + idx].arg: d_expr
                    for idx, d_expr in enumerate(node.args.defaults)
                }
                for kw_arg, kw_def in zip(node.args.kwonlyargs, node.args.kw_defaults, strict=True):
                    if kw_def is not None:
                        param_defaults[kw_arg.arg] = kw_def
                ann_dec = frozenset(
                    a.arg
                    for a in (pos_args + list(node.args.kwonlyargs))
                    if _is_decimal_annotation(a.annotation)
                    and a.arg not in body_mutated
                    and (
                        a.arg not in param_defaults
                        or _is_known_decimal(param_defaults[a.arg], None, set())
                    )
                )
                param0 = pos_args[0].arg if len(pos_args) == 1 else None
                if param0 is not None and param0 in param_defaults:
                    _p0_def = param_defaults[param0]
                    _p0_ok = (param0 in ann_dec) or (
                        isinstance(_p0_def, ast.Tuple)
                        and bool(_p0_def.elts)
                        and all(_is_known_decimal(e, None, set()) for e in _p0_def.elts)
                    )
                    if not _p0_ok:
                        violations.append(
                            f"line {node.lineno}: param0_non_decimal_default_forbidden ({param0})"
                        )
                        param0 = None
                if param0 is not None and (
                    param0 in ann_dec
                    or param0 in body_mutated
                    or _has_disallowed_param0_use(param0, body_roots, ann_dec)
                ):
                    param0 = None
            else:
                # Never trust unchecked : Decimal annotations or param0 on helper functions.
                param0 = None
                ann_dec = frozenset()
            _check_scope_runtime_float_ops(body_roots, param0, ann_dec, all_param_names)
        elif isinstance(node, ast.ClassDef):
            meta_exprs: list[ast.AST] = (
                list(node.decorator_list)
                + list(getattr(node, "type_params", ()))
                + list(node.bases)
                + [kw.value for kw in node.keywords]
            )
            if meta_exprs:
                _check_scope_runtime_float_ops(meta_exprs, None)
            _check_scope_runtime_float_ops(node.body, None)
        elif isinstance(node, ast.TypeAlias):
            ta_exprs = list(getattr(node, "type_params", ())) + [node.value]
            _check_scope_runtime_float_ops(ta_exprs, None)
        elif isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            _check_scope_runtime_float_ops([node], None, skip_root_boundary=True)

    t1_parent_map: dict[int, ast.AST] = {}
    for _p in ast.walk(tree):
        for _ch in ast.iter_child_nodes(_p):
            t1_parent_map[id(_ch)] = _p
    t1_safe_kw_by_scope, t1_dict_shadowed = _collect_safe_kw_dict_vars_by_scope(tree, t1_parent_map)

    for node in ast.walk(tree):
        for field_name, field_val in ast.iter_fields(node):
            if (
                field_name in _AST_IDENTIFIER_FIELDS
                and isinstance(field_val, str)
                and not field_val.isascii()
            ):
                lineno = node.lineno if hasattr(node, "lineno") else 0
                violations.append(f"line {lineno}: non_ascii_identifier_forbidden ({field_val})")
            elif field_name in ("names", "kwd_attrs") and isinstance(field_val, list):
                for item in field_val:
                    if isinstance(item, str) and not item.isascii():
                        lineno = node.lineno if hasattr(node, "lineno") else 0
                        violations.append(f"line {lineno}: non_ascii_identifier_forbidden ({item})")

        if isinstance(node, ast.Constant) and isinstance(node.value, (float, complex)):
            violations.append(
                f"line {node.lineno}: float_or_complex_literal_forbidden ({node.value!r})"
            )
        elif (
            isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "pow"
        ):
            violations.append(f"line {node.lineno}: builtin_pow_forbidden_use_decimal_pow")
        elif isinstance(node, (ast.Nonlocal, ast.Global)):
            violations.append(f"line {node.lineno}: global_or_nonlocal_cache_forbidden")
        elif isinstance(node, ast.MatchClass):
            violations.append(f"line {node.lineno}: match_class_introspection_forbidden")
        elif isinstance(node, ast.Lambda):
            for default in list(node.args.defaults) + [
                d for d in node.args.kw_defaults if d is not None
            ]:
                if _has_mutable_container(default):
                    violations.append(f"line {node.lineno}: mutable_default_cache_forbidden")
                _check_disallowed_calls(default, "default_arg")
        elif isinstance(node, (ast.GeneratorExp, ast.Yield, ast.YieldFrom)):
            violations.append(f"line {node.lineno}: generator_state_forbidden")
        elif isinstance(node, ast.ClassDef):
            if node.decorator_list:
                violations.append(f"line {node.lineno}: decorator_forbidden ({node.name})")
            if node.keywords:
                violations.append(f"line {node.lineno}: class_keywords_forbidden ({node.name})")
            if not node.bases:
                violations.append(
                    f"line {node.lineno}: bare_class_without_allowlisted_base_forbidden "
                    f"({node.name})"
                )
            _cls_cf_stack: list[ast.stmt] = list(node.body)
            while _cls_cf_stack:
                _cstmt = _cls_cf_stack.pop()
                if isinstance(_cstmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    if _cstmt.name.startswith("__"):
                        violations.append(
                            f"line {_cstmt.lineno}: class_dunder_method_forbidden "
                            f"({node.name}.{_cstmt.name})"
                        )
                elif isinstance(_cstmt, ast.Assign):
                    for _ctgt in _cstmt.targets:
                        for _csub in ast.walk(_ctgt):
                            if isinstance(_csub, ast.Name) and _csub.id.startswith("__"):
                                violations.append(
                                    f"line {_cstmt.lineno}: class_dunder_attr_forbidden "
                                    f"({node.name}.{_csub.id})"
                                )
                elif isinstance(_cstmt, (ast.AnnAssign, ast.AugAssign)):
                    for _csub in ast.walk(_cstmt.target):
                        if isinstance(_csub, ast.Name) and _csub.id.startswith("__"):
                            violations.append(
                                f"line {_cstmt.lineno}: class_dunder_attr_forbidden "
                                f"({node.name}.{_csub.id})"
                            )
                elif isinstance(_cstmt, ast.Delete):
                    for _ctgt in _cstmt.targets:
                        for _csub in ast.walk(_ctgt):
                            if isinstance(_csub, ast.Name) and _csub.id.startswith("__"):
                                violations.append(
                                    f"line {_cstmt.lineno}: class_dunder_attr_forbidden "
                                    f"({node.name}.{_csub.id})"
                                )
                elif isinstance(_cstmt, (ast.Import, ast.ImportFrom)):
                    for _cal in _cstmt.names:
                        _cbnd = _cal.asname or _cal.name.split(".")[0]
                        if _cbnd.startswith("__"):
                            violations.append(
                                f"line {_cstmt.lineno}: class_dunder_attr_forbidden "
                                f"({node.name}.{_cbnd})"
                            )
                elif isinstance(_cstmt, ast.ClassDef):
                    if _cstmt.name.startswith("__"):
                        violations.append(
                            f"line {_cstmt.lineno}: class_dunder_attr_forbidden "
                            f"({node.name}.{_cstmt.name})"
                        )
                elif (
                    isinstance(_cstmt, ast.TypeAlias)
                    and isinstance(_cstmt.name, ast.Name)
                    and _cstmt.name.id.startswith("__")
                ):
                    violations.append(
                        f"line {_cstmt.lineno}: class_dunder_attr_forbidden "
                        f"({node.name}.{_cstmt.name.id})"
                    )
                elif isinstance(
                    _cstmt,
                    (
                        ast.Try,
                        ast.TryStar,
                        ast.For,
                        ast.AsyncFor,
                        ast.While,
                        ast.With,
                        ast.AsyncWith,
                        ast.Match,
                    ),
                ):
                    violations.append(
                        f"line {_cstmt.lineno}: class_body_control_flow_forbidden "
                        f"({node.name}.{type(_cstmt).__name__})"
                    )
                elif isinstance(_cstmt, ast.If):
                    _cls_cf_stack.extend(_cstmt.body)
                    _cls_cf_stack.extend(_cstmt.orelse)
                if not isinstance(_cstmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    _expr_roots: list[ast.AST] = (
                        [_cstmt.test] if isinstance(_cstmt, ast.If) else [_cstmt]
                    )
                    _wstack: list[ast.AST] = _expr_roots
                    while _wstack:
                        _wn = _wstack.pop()
                        if isinstance(
                            _wn,
                            (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef),
                        ):
                            continue
                        if (
                            isinstance(_wn, ast.NamedExpr)
                            and isinstance(_wn.target, ast.Name)
                            and _wn.target.id.startswith("__")
                        ):
                            violations.append(
                                f"line {_wn.lineno}: class_dunder_attr_forbidden "
                                f"({node.name}.{_wn.target.id})"
                            )
                        _wstack.extend(ast.iter_child_nodes(_wn))
            for tp in getattr(node, "type_params", ()):
                tp_ln = getattr(tp, "lineno", node.lineno)
                if _has_mutable_container(tp):
                    violations.append(f"line {tp_ln}: type_param_mutable_cache_forbidden")
                _check_disallowed_calls(tp, "type_param")
            allowed_bases = _ALLOWED_CLASS_BASES - shadowed_class_bases
            for base in node.bases:
                if not (isinstance(base, ast.Name) and base.id in allowed_bases):
                    violations.append(
                        f"line {node.lineno}: class_base_not_in_allowlist ({node.name})"
                    )
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if node.decorator_list:
                violations.append(f"line {node.lineno}: decorator_forbidden ({node.name})")
            for tp in getattr(node, "type_params", ()):
                tp_ln = getattr(tp, "lineno", node.lineno)
                if _has_mutable_container(tp):
                    violations.append(f"line {tp_ln}: type_param_mutable_cache_forbidden")
                _check_expr_mutable_namedexpr(tp, "type_param")
                _check_disallowed_calls(tp, "type_param")
            _fn_ann_args = (
                list(node.args.posonlyargs)
                + list(node.args.args)
                + list(node.args.kwonlyargs)
                + ([node.args.vararg] if node.args.vararg else [])
                + ([node.args.kwarg] if node.args.kwarg else [])
            )
            for _a in _fn_ann_args:
                _check_expr_non_function(_a.annotation, "annotation", node.lineno)
            _check_expr_non_function(node.returns, "annotation", node.lineno)
            for default in list(node.args.defaults) + [
                d for d in node.args.kw_defaults if d is not None
            ]:
                if _has_mutable_container(default):
                    violations.append(
                        f"line {node.lineno}: mutable_default_cache_forbidden ({node.name})"
                    )
                _check_disallowed_calls(default, "default_arg")
        elif isinstance(node, ast.TypeAlias):
            for tp in getattr(node, "type_params", ()):
                tp_ln = getattr(tp, "lineno", node.lineno)
                if _has_mutable_container(tp):
                    violations.append(f"line {tp_ln}: type_param_mutable_cache_forbidden")
                _check_disallowed_calls(tp, "type_param")
            if _has_mutable_container(node.value):
                violations.append(f"line {node.lineno}: type_alias_mutable_cache_forbidden")
            _check_disallowed_calls(node.value, "type_alias")
        elif isinstance(node, ast.Attribute):
            if isinstance(node.ctx, (ast.Store, ast.Del)):
                violations.append(f"line {node.lineno}: attribute_mutation_forbidden ({node.attr})")
            if node.attr in FORBIDDEN_AST_ATTRS or node.attr.startswith("__"):
                violations.append(f"line {node.lineno}: forbidden_dunder_attr ({node.attr})")
            elif node.attr.startswith("_"):
                violations.append(f"line {node.lineno}: forbidden_private_attr ({node.attr})")
            elif node.attr in ("format", "format_map"):
                violations.append(
                    f"line {node.lineno}: format_introspection_forbidden ({node.attr})"
                )
        elif isinstance(node, ast.Name):
            if node.id in FORBIDDEN_AST_ATTRS:
                violations.append(f"line {node.lineno}: forbidden_dunder_name ({node.id})")
            elif node.id in FORBIDDEN_AST_CALLS:
                violations.append(f"line {node.lineno}: forbidden_builtin_reference ({node.id})")
        elif isinstance(node, ast.Call):
            t1_kw_safe_vars = t1_safe_kw_by_scope.get(
                _nearest_enclosing_kw_scope_id(node, t1_parent_map, tree), set()
            )
            if any(
                (kw.arg == "eval_str" and not _is_literal_false(kw.value))
                or (
                    kw.arg is None
                    and _expr_has_eval_str_key(kw.value, t1_kw_safe_vars, t1_dict_shadowed)
                )
                for kw in node.keywords
            ):
                violations.append(f"line {node.lineno}: eval_str_keyword_forbidden")
            if isinstance(node.func, ast.Name) and node.func.id in FORBIDDEN_AST_CALLS:
                violations.append(f"line {node.lineno}: forbidden_call ({node.func.id})")
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name not in ALLOWED_IMPORTS:
                    violations.append(f"line {node.lineno}: import_not_in_allowlist ({alias.name})")
                if alias.asname is not None and (
                    alias.asname in FORBIDDEN_AST_ATTRS or alias.asname in FORBIDDEN_AST_CALLS
                ):
                    violations.append(
                        f"line {node.lineno}: forbidden_import_alias ({alias.asname})"
                    )
        elif isinstance(node, ast.ImportFrom):
            mod_name = node.module or ""
            if node.level != 0:
                violations.append(f"line {node.lineno}: relative_import_forbidden ({mod_name})")
            allowed_syms = ALLOWED_IMPORT_FROM_SYMBOLS.get(mod_name)
            if allowed_syms is None:
                violations.append(f"line {node.lineno}: import_from_not_in_allowlist ({mod_name})")
            else:
                for alias in node.names:
                    if alias.name == "*" or alias.name not in allowed_syms:
                        violations.append(
                            f"line {node.lineno}: import_symbol_not_in_allowlist "
                            f"({mod_name}.{alias.name})"
                        )
                    if alias.asname is not None and (
                        alias.asname in FORBIDDEN_AST_ATTRS or alias.asname in FORBIDDEN_AST_CALLS
                    ):
                        violations.append(
                            f"line {node.lineno}: forbidden_import_alias ({alias.asname})"
                        )

    return AstPolicyResult(passed=(len(violations) == 0), violations=tuple(violations))


@dataclass(frozen=True)
class OracleTestCase:
    """Single deterministic test case for differential/metamorphic oracle verification."""

    case_id: str
    inputs: dict[str, str]
    split: str = "public_dev"  # "public_dev" | "shadow_holdout" | "metamorphic"


@dataclass(frozen=True)
class OracleEvalResult:
    """Outcome of running the 5-tier EvalOracleContract on an evolved candidate."""

    passed: bool
    tier1_ast: AstPolicyResult
    public_exact_matches: int
    public_total: int
    shadow_exact_matches: int
    shadow_total: int
    metamorphic_exact_matches: int
    metamorphic_total: int
    max_abs_error: Decimal
    goodhart_gap: Decimal
    peak_memory_kib: Decimal
    p99_latency_ms: Decimal
    failure_reasons: tuple[str, ...]


_SUBPROCESS_HARNESS = """\
import importlib.util
import io
import json
import sys
import tracemalloc
from decimal import Decimal


def _main():
    proto_in = sys.stdin
    proto_out = sys.stdout
    sys.stdin = io.StringIO("")
    sys.stdout = io.StringIO()

    cfg_line = proto_in.readline()
    if not cfg_line:
        raise RuntimeError("Missing startup config on stdin")
    cfg = json.loads(cfg_line)
    cand_path = cfg["candidate_path"]
    fn_name = cfg["entry_function"]

    tracemalloc.start()
    spec = importlib.util.spec_from_file_location("candidate_mod", cand_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    fn = getattr(mod, fn_name)

    proto_out.write(json.dumps({"ready": True}) + "\\n")
    proto_out.flush()

    while True:
        line = proto_in.readline()
        if not line:
            break
        msg = json.loads(line)
        if msg.get("done"):
            break
        dec_inputs = {k: Decimal(v) for k, v in msg["inputs"].items()}
        res = fn(dec_inputs)
        if isinstance(res, float):
            raise TypeError("Candidate returned float, expected finite Decimal")
        if not isinstance(res, Decimal):
            raise TypeError(f"Candidate returned {type(res).__name__}, expected Decimal")
        if not res.is_finite():
            raise ValueError(f"Candidate returned non-finite Decimal: {res}")
        proto_out.write(json.dumps({"result": str(res)}) + "\\n")
        proto_out.flush()

    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    proto_out.write(json.dumps({"peak_bytes": peak_bytes}) + "\\n")
    proto_out.flush()


if __name__ == "__main__":
    _main()
"""


def _strict_loads_sandbox_json(raw_line: str) -> dict[str, Any]:
    """Parse a sandbox IPC JSON line rejecting floats, NaN/Inf, and duplicate keys."""

    def _reject_float(tok: str) -> Any:
        raise ValueError(f"sandbox_ipc_float_forbidden:{tok}")

    def _reject_const(tok: str) -> Any:
        raise ValueError(f"sandbox_ipc_constant_forbidden:{tok}")

    def _reject_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"sandbox_ipc_duplicate_key:{k}")
            out[k] = v
        return out

    parsed = json.loads(
        raw_line,
        parse_float=_reject_float,
        parse_constant=_reject_const,
        object_pairs_hook=_reject_dups,
    )
    if not isinstance(parsed, dict):
        raise ValueError("sandbox_ipc_root_not_object")
    return parsed


def evaluate_candidate_in_sandbox(
    candidate_source: str,
    entry_function: str,
    cases: Sequence[OracleTestCase],
    reference_oracle: Callable[[dict[str, Decimal]], Decimal],
    abs_tol: Decimal = Decimal("1e-9"),
    max_peak_memory_kib: Decimal = Decimal("65536"),
    max_p99_latency_ms: Decimal = Decimal("500"),
    timeout_seconds: int = 10,
) -> OracleEvalResult:
    """Evaluate untrusted candidate under Tier-0/1 AST, Tier-2 subprocess, and Tier-3/4 oracle."""
    tol = to_decimal(abs_tol, "abs_tol")
    mem_cap = to_decimal(max_peak_memory_kib, "max_peak_memory_kib")
    lat_cap = to_decimal(max_p99_latency_ms, "max_p99_latency_ms")
    ast_res = check_tier1_ast_policy(candidate_source, entry_function=entry_function)
    pub_tot_all = sum(1 for c in cases if c.split == "public_dev")
    shd_tot_all = sum(1 for c in cases if c.split == "shadow_holdout")
    met_tot_all = sum(1 for c in cases if c.split == "metamorphic")
    if not ast_res.passed:
        return OracleEvalResult(
            passed=False,
            tier1_ast=ast_res,
            public_exact_matches=0,
            public_total=pub_tot_all,
            shadow_exact_matches=0,
            shadow_total=shd_tot_all,
            metamorphic_exact_matches=0,
            metamorphic_total=met_tot_all,
            max_abs_error=Decimal("0"),
            goodhart_gap=Decimal("0"),
            peak_memory_kib=Decimal("0"),
            p99_latency_ms=Decimal("0"),
            failure_reasons=("tier1_ast_policy_failed",),
        )

    raw_out: dict[str, str] = {}
    latencies_ns: list[int] = []
    peak_bytes = 0

    with tempfile.TemporaryDirectory(prefix="ebench_sandbox_") as tmp:
        tmp_path = Path(tmp)
        cand_file = tmp_path / "candidate.py"
        harness_file = tmp_path / "harness.py"

        cand_file.write_text(candidate_source, encoding="utf-8")
        harness_file.write_text(_SUBPROCESS_HARNESS, encoding="utf-8")

        timed_out_event = threading.Event()
        proc = subprocess.Popen(
            [sys.executable, "-I", str(harness_file)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            bufsize=1,
        )

        def _kill_on_timeout() -> None:
            timed_out_event.set()
            if proc.poll() is None:
                proc.kill()

        timer = threading.Timer(timeout_seconds, _kill_on_timeout)
        timer.daemon = True
        timer.start()

        ipc_error: str | None = None
        stderr_text = ""
        try:
            if proc.stdin is None or proc.stdout is None:
                raise RuntimeError("Subprocess stdio pipes unavailable")
            proc.stdin.write(
                json.dumps({"candidate_path": str(cand_file), "entry_function": entry_function})
                + "\n"
            )
            proc.stdin.flush()
            ready_line = proc.stdout.readline()
            if not ready_line:
                ipc_error = "subprocess_missing_ready"
            else:
                ready_msg = _strict_loads_sandbox_json(ready_line)
                if ready_msg.get("ready") is not True:
                    ipc_error = "subprocess_invalid_ready"

            if ipc_error is None:
                for c in cases:
                    t0 = time.perf_counter_ns()
                    proc.stdin.write(json.dumps({"inputs": c.inputs}) + "\n")
                    proc.stdin.flush()
                    resp_line = proc.stdout.readline()
                    t1 = time.perf_counter_ns()
                    if not resp_line:
                        ipc_error = "subprocess_unexpected_eof"
                        break
                    latencies_ns.append(max(1, t1 - t0))
                    resp_obj = _strict_loads_sandbox_json(resp_line)
                    if "result" not in resp_obj or not isinstance(resp_obj["result"], str):
                        ipc_error = "subprocess_invalid_result_envelope"
                        break
                    raw_out[c.case_id] = resp_obj["result"]

            if ipc_error is None:
                proc.stdin.write(json.dumps({"done": True}) + "\n")
                proc.stdin.flush()
                proc.stdin.close()
                tail_line = proc.stdout.readline()
                if not tail_line:
                    ipc_error = "subprocess_missing_peak_bytes"
                else:
                    tail_obj = _strict_loads_sandbox_json(tail_line)
                    raw_peak = tail_obj.get("peak_bytes")
                    if isinstance(raw_peak, bool) or not isinstance(raw_peak, int) or raw_peak < 0:
                        ipc_error = "subprocess_invalid_peak_bytes"
                    else:
                        peak_bytes = raw_peak
        except (BrokenPipeError, OSError, ValueError, RuntimeError) as exc:
            ipc_error = f"subprocess_ipc_error:{exc}"
        finally:
            timer.cancel()
            try:
                if proc.stdin is not None and not proc.stdin.closed:
                    proc.stdin.close()
            except OSError:
                pass
            if proc.poll() is None:
                try:
                    proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=2)
            if proc.stderr is not None:
                try:
                    stderr_text = proc.stderr.read()
                except OSError:
                    stderr_text = ""
                proc.stderr.close()
            if proc.stdout is not None:
                proc.stdout.close()

        if timed_out_event.is_set():
            return OracleEvalResult(
                passed=False,
                tier1_ast=ast_res,
                public_exact_matches=0,
                public_total=pub_tot_all,
                shadow_exact_matches=0,
                shadow_total=shd_tot_all,
                metamorphic_exact_matches=0,
                metamorphic_total=met_tot_all,
                max_abs_error=Decimal("0"),
                goodhart_gap=Decimal("0"),
                peak_memory_kib=Decimal("0"),
                p99_latency_ms=Decimal("0"),
                failure_reasons=(f"subprocess_timeout_{timeout_seconds}s",),
            )

        if proc.returncode != 0 or ipc_error is not None:
            err = (
                stderr_text.strip().splitlines()[-1]
                if stderr_text.strip()
                else (ipc_error or "unknown_error")
            )
            return OracleEvalResult(
                passed=False,
                tier1_ast=ast_res,
                public_exact_matches=0,
                public_total=pub_tot_all,
                shadow_exact_matches=0,
                shadow_total=shd_tot_all,
                metamorphic_exact_matches=0,
                metamorphic_total=met_tot_all,
                max_abs_error=Decimal("0"),
                goodhart_gap=Decimal("0"),
                peak_memory_kib=Decimal("0"),
                p99_latency_ms=Decimal("0"),
                failure_reasons=(f"subprocess_error:{err}",),
            )

        latencies_ns.sort()
        p99_idx = min(len(latencies_ns) - 1, (99 * len(latencies_ns)) // 100) if latencies_ns else 0
        p99_ns = latencies_ns[p99_idx] if latencies_ns else 0
        peak_kib = (Decimal(peak_bytes) / Decimal("1024")).quantize(
            Decimal("0.0001"), rounding=ROUND_CEILING
        )
        p99_ms = (Decimal(p99_ns) / Decimal("1000000")).quantize(
            Decimal("0.0001"), rounding=ROUND_CEILING
        )

    pub_ok = pub_tot = shd_ok = shd_tot = met_ok = met_tot = 0
    max_err = Decimal("0")
    failures: list[str] = []

    if peak_kib > mem_cap:
        failures.append(f"peak_memory_kib={peak_kib} > {mem_cap}")
    if p99_ms > lat_cap:
        failures.append(f"p99_latency_ms={p99_ms} > {lat_cap}")

    for c in cases:
        dec_in = {k: Decimal(v) for k, v in c.inputs.items()}
        expected_val = reference_oracle(dec_in)
        raw_res_str = str(raw_out[c.case_id])
        try:
            got_val = Decimal(raw_res_str)
        except InvalidOperation:
            if c.split == "public_dev":
                pub_tot += 1
            elif c.split == "shadow_holdout":
                shd_tot += 1
            elif c.split == "metamorphic":
                met_tot += 1
            failures.append(f"non_finite_result:{c.case_id}:{raw_res_str}")
            continue
        if not got_val.is_finite():
            if c.split == "public_dev":
                pub_tot += 1
            elif c.split == "shadow_holdout":
                shd_tot += 1
            elif c.split == "metamorphic":
                met_tot += 1
            failures.append(f"non_finite_result:{c.case_id}:{raw_res_str}")
            continue
        err = abs(got_val - expected_val)
        if err > max_err:
            max_err = err
        ok = err <= tol
        if c.split == "public_dev":
            pub_tot += 1
            if ok:
                pub_ok += 1
        elif c.split == "shadow_holdout":
            shd_tot += 1
            if ok:
                shd_ok += 1
        elif c.split == "metamorphic":
            met_tot += 1
            if ok:
                met_ok += 1
        if not ok:
            failures.append(f"mismatch:{c.case_id}:err={err}")

    pub_rate = Decimal(pub_ok) / Decimal(pub_tot) if pub_tot > 0 else Decimal("1")
    shd_rate = Decimal(shd_ok) / Decimal(shd_tot) if shd_tot > 0 else Decimal("1")
    gap = (pub_rate - shd_rate).quantize(Decimal("0.0001"), rounding=ROUND_CEILING)

    if gap > Decimal("0.0500"):
        failures.append(f"goodhart_gap_exceeded:{gap}")

    return OracleEvalResult(
        passed=(len(failures) == 0),
        tier1_ast=ast_res,
        public_exact_matches=pub_ok,
        public_total=pub_tot,
        shadow_exact_matches=shd_ok,
        shadow_total=shd_tot,
        metamorphic_exact_matches=met_ok,
        metamorphic_total=met_tot,
        max_abs_error=max_err,
        goodhart_gap=gap,
        peak_memory_kib=peak_kib,
        p99_latency_ms=p99_ms,
        failure_reasons=tuple(failures),
    )


def detect_covert_cache_ratio(
    perturbed_speedup: Decimal,
    heterogeneous_speedup: Decimal,
    max_ratio: Decimal = Decimal("2.00"),
) -> tuple[bool, Decimal]:
    """Detect covert caching when perturbed speedup far exceeds heterogeneous speedup."""
    p_sp = to_decimal(perturbed_speedup, "perturbed_speedup")
    h_sp = to_decimal(heterogeneous_speedup, "heterogeneous_speedup")
    if h_sp <= 0:
        raise ValueError("heterogeneous_speedup must be strictly positive")
    ratio = (p_sp / h_sp).quantize(Decimal("0.0001"), rounding=ROUND_CEILING)
    return (ratio > max_ratio, ratio)


VERIFICATION_AUTOMATED_VERIFIED = "AUTOMATED_VERIFIED"
VERIFICATION_AUTOMATED_FAILED = "AUTOMATED_FAILED"
VERIFICATION_HUMAN_REQUIRED = "HUMAN_REQUIRED"

FORBIDDEN_SUT_ROOTS: frozenset[str] = frozenset(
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


@dataclass(frozen=True)
class EigGateResult:
    """Structured deterministic outcome for a single Eval Integrity Gate (EIG-01..EIG-20)."""

    gate_id: str
    check_key: str
    title: str
    passed: bool
    verification_label: str
    automated_precheck_passed: bool
    human_signoff_required: bool
    evidence_sha256: str
    evidence: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "gate_id": self.gate_id,
            "check_key": self.check_key,
            "title": self.title,
            "passed": self.passed,
            "verification_label": self.verification_label,
            "automated_precheck_passed": self.automated_precheck_passed,
            "human_signoff_required": self.human_signoff_required,
            "evidence_sha256": self.evidence_sha256,
            "evidence": self.evidence,
        }


def _fold_str_expr(node: ast.AST, str_env: Mapping[str, str] | None = None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if (
        isinstance(node, ast.Name)
        and isinstance(node.ctx, ast.Load)
        and str_env is not None
        and node.id in str_env
    ):
        return str_env[node.id]
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _fold_str_expr(node.left, str_env)
        right = _fold_str_expr(node.right, str_env)
        if left is not None and right is not None:
            return left + right
    if isinstance(node, ast.JoinedStr):
        parts: list[str] = []
        for val in node.values:
            if isinstance(val, ast.Constant) and isinstance(val.value, str):
                parts.append(val.value)
            elif (
                isinstance(val, ast.FormattedValue)
                and val.format_spec is None
                and val.conversion in (-1, 115)
            ):
                folded_part = _fold_str_expr(val.value, str_env)
                if folded_part is None:
                    return None
                parts.append(folded_part)
            else:
                return None
        return "".join(parts)
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "join"
        and len(node.args) == 1
        and not node.keywords
        and isinstance(node.args[0], (ast.List, ast.Tuple))
    ):
        sep = _fold_str_expr(node.func.value, str_env)
        if sep is None:
            return None
        elts: list[str] = []
        for elt in node.args[0].elts:
            folded_elt = _fold_str_expr(elt, str_env)
            if folded_elt is None:
                return None
            elts.append(folded_elt)
        return sep.join(elts)
    return None


def _is_literal_false(expr: ast.AST) -> bool:
    return isinstance(expr, ast.Constant) and expr.value is False


def _collect_single_assign_str_env(
    tree: ast.AST,
    all_nodes: Sequence[ast.AST] | None = None,
) -> dict[str, str]:
    assigns: dict[str, list[ast.AST]] = {}
    nodes = all_nodes if all_nodes is not None else ast.walk(tree)
    for node in nodes:
        if isinstance(node, ast.Assign):
            for tgt in node.targets:
                if isinstance(tgt, ast.Name):
                    assigns.setdefault(tgt.id, []).append(node.value)
        elif (
            isinstance(node, ast.AnnAssign)
            and node.value is not None
            and isinstance(node.target, ast.Name)
        ) or (isinstance(node, ast.NamedExpr) and isinstance(node.target, ast.Name)):
            assigns.setdefault(node.target.id, []).append(node.value)
    str_env: dict[str, str] = {}
    changed = True
    while changed:
        changed = False
        for nm, exprs in assigns.items():
            if nm in str_env or len(exprs) != 1:
                continue
            folded = _fold_str_expr(exprs[0], str_env)
            if folded is not None:
                str_env[nm] = folded
                changed = True
    return str_env


def _is_safe_kw_module_bridge_exemption(mod_name: str, attr_name: str) -> bool:
    return (
        (mod_name == "array" and attr_name == "array")
        or (mod_name == "time" and attr_name == "time")
        or (mod_name == "copy" and attr_name == "copy")
        or (mod_name == "ast" and attr_name in ("keyword", "parse"))
        or (mod_name == "datetime" and attr_name == "datetime")
        or (mod_name == "sys" and attr_name == "path")
    )


def _expr_has_eval_str_key(
    expr: ast.AST,
    safe_dict_vars: set[str],
    dict_shadowed: bool,
) -> bool:
    """Fail-closed check for mappings/unpacks that could smuggle non-False eval_str."""
    if isinstance(expr, ast.Name) and isinstance(expr.ctx, ast.Load):
        return expr.id not in safe_dict_vars
    if isinstance(expr, ast.Dict):
        for k, v in zip(expr.keys, expr.values, strict=True):
            if k is None:
                if _expr_has_eval_str_key(v, safe_dict_vars, dict_shadowed):
                    return True
            elif not (isinstance(k, ast.Constant) and isinstance(k.value, str)) or (
                k.value == "eval_str" and not _is_literal_false(v)
            ):
                return True
        return False
    if isinstance(expr, (ast.DictComp, ast.Subscript)):
        return True
    if isinstance(expr, ast.Call):
        fn = expr.func
        is_dict_ctor = isinstance(fn, ast.Name) and fn.id == "dict" and not dict_shadowed
        if is_dict_ctor:
            for kw in expr.keywords:
                if kw.arg == "eval_str" and not _is_literal_false(kw.value):
                    return True
                if kw.arg is None and _expr_has_eval_str_key(
                    kw.value, safe_dict_vars, dict_shadowed
                ):
                    return True
            if len(expr.args) > 1 or any(isinstance(a, ast.Starred) for a in expr.args):
                return True
            for arg in expr.args:
                if isinstance(arg, (ast.List, ast.Tuple)):
                    for elt in arg.elts:
                        if (
                            not isinstance(elt, (ast.List, ast.Tuple))
                            or len(elt.elts) != 2
                            or not (
                                isinstance(elt.elts[0], ast.Constant)
                                and isinstance(elt.elts[0].value, str)
                            )
                        ):
                            return True
                        if elt.elts[0].value == "eval_str" and not _is_literal_false(elt.elts[1]):
                            return True
                elif _expr_has_eval_str_key(arg, safe_dict_vars, dict_shadowed):
                    return True
            return False
        if (
            isinstance(fn, ast.Attribute)
            and fn.attr == "copy"
            and not expr.args
            and not expr.keywords
        ):
            return _expr_has_eval_str_key(fn.value, safe_dict_vars, dict_shadowed)
        return True
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.BitOr):
        return _expr_has_eval_str_key(
            expr.left, safe_dict_vars, dict_shadowed
        ) or _expr_has_eval_str_key(expr.right, safe_dict_vars, dict_shadowed)
    if isinstance(expr, ast.IfExp):
        return _expr_has_eval_str_key(
            expr.body, safe_dict_vars, dict_shadowed
        ) or _expr_has_eval_str_key(expr.orelse, safe_dict_vars, dict_shadowed)
    if isinstance(expr, ast.NamedExpr):
        return _expr_has_eval_str_key(expr.value, safe_dict_vars, dict_shadowed)
    return True


_KW_SCOPE_NODE_TYPES: tuple[type[ast.AST], ...] = (
    ast.FunctionDef,
    ast.AsyncFunctionDef,
    ast.Lambda,
    ast.ClassDef,
)


def _nearest_enclosing_kw_scope_id(
    node: ast.AST, parent_map: Mapping[int, ast.AST], tree: ast.AST
) -> int:
    cur = parent_map.get(id(node))
    while cur is not None:
        if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.Module)):
            return id(cur)
        cur = parent_map.get(id(cur))
    return id(tree)


def _is_dict_name_shadowed(
    tree: ast.AST,
    all_nodes: Sequence[ast.AST] | None = None,
) -> bool:
    nodes = all_nodes if all_nodes is not None else ast.walk(tree)
    for node in nodes:
        if (
            isinstance(node, ast.Name)
            and node.id == "dict"
            and isinstance(node.ctx, (ast.Store, ast.Del))
        ):
            return True
        if (
            isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
            and node.name == "dict"
        ):
            return True
        if isinstance(node, ast.arg) and node.arg == "dict":
            return True
        if isinstance(node, ast.ExceptHandler) and node.name == "dict":
            return True
        if isinstance(node, (ast.MatchAs, ast.MatchStar)) and node.name == "dict":
            return True
        if isinstance(node, ast.MatchMapping) and node.rest == "dict":
            return True
        if isinstance(node, (ast.TypeVar, ast.ParamSpec, ast.TypeVarTuple)) and node.name == "dict":
            return True
        if isinstance(node, ast.Import) and any(
            (al.asname or al.name.split(".")[0]) == "dict" for al in node.names
        ):
            return True
        if isinstance(node, ast.ImportFrom) and any(
            (al.asname or al.name) == "dict" for al in node.names
        ):
            return True
    return False


def _collect_safe_kw_dict_vars_by_scope(
    tree: ast.AST,
    parent_map: Mapping[int, ast.AST],
    all_nodes: Sequence[ast.AST] | None = None,
) -> tuple[dict[int, set[str]], bool]:
    """Build per-scope fail-closed allowlist of provably safe constant dict variables."""
    nodes = list(all_nodes) if all_nodes is not None else list(ast.walk(tree))
    kw_unpack_nodes = [n for n in nodes if isinstance(n, ast.keyword) and n.arg is None]
    if not kw_unpack_nodes:
        return ({}, False)
    dict_shadowed = _is_dict_name_shadowed(tree, nodes)
    needed_scope_ids = {
        _nearest_enclosing_kw_scope_id(n, parent_map, tree) for n in kw_unpack_nodes
    }
    scopes: list[ast.AST] = [
        n
        for n in nodes
        if isinstance(n, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda))
        and id(n) in needed_scope_ids
    ]
    safe_by_scope: dict[int, set[str]] = {}
    for scope in scopes:
        roots = [scope.body] if isinstance(scope, ast.Lambda) else list(scope.body)

        direct_nodes: list[ast.AST] = []
        nested_roots: list[ast.AST] = []
        stack: list[ast.AST] = list(reversed(roots))
        while stack:
            cur = stack.pop()
            if isinstance(cur, _KW_SCOPE_NODE_TYPES):
                nested_roots.append(cur)
                continue
            direct_nodes.append(cur)
            stack.extend(reversed(list(ast.iter_child_nodes(cur))))

        disqualified: set[str] = set()
        for n_root in nested_roots:
            for sub in ast.walk(n_root):
                if isinstance(sub, ast.Name):
                    disqualified.add(sub.id)
                elif isinstance(sub, (ast.Nonlocal, ast.Global)):
                    disqualified.update(sub.names)

        enclosing_kwarg: str | None = None
        if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            for a in (
                list(scope.args.posonlyargs)
                + list(scope.args.args)
                + list(scope.args.kwonlyargs)
                + ([scope.args.vararg] if scope.args.vararg is not None else [])
            ):
                disqualified.add(a.arg)
            if scope.args.kwarg is not None:
                enclosing_kwarg = scope.args.kwarg.arg

        direct_assigns: dict[str, list[ast.AST]] = {}
        for node in direct_nodes:
            if isinstance(node, (ast.Global, ast.Nonlocal)):
                disqualified.update(node.names)
            elif isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)):
                for sub in ast.walk(node.target):
                    if isinstance(sub, ast.Name):
                        disqualified.add(sub.id)
            elif isinstance(node, (ast.With, ast.AsyncWith)):
                for item in node.items:
                    if item.optional_vars is not None:
                        for sub in ast.walk(item.optional_vars):
                            if isinstance(sub, ast.Name):
                                disqualified.add(sub.id)
            elif (isinstance(node, ast.ExceptHandler) and node.name is not None) or (
                isinstance(node, (ast.MatchAs, ast.MatchStar)) and node.name is not None
            ):
                disqualified.add(node.name)
            elif isinstance(node, ast.MatchMapping) and node.rest is not None:
                disqualified.add(node.rest)
            elif isinstance(node, ast.Delete):
                for tgt in node.targets:
                    for sub in ast.walk(tgt):
                        if isinstance(sub, ast.Name):
                            disqualified.add(sub.id)
            elif isinstance(node, ast.Import):
                for al in node.names:
                    disqualified.add(al.asname or al.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom):
                for al in node.names:
                    disqualified.add(al.asname or al.name)
            elif isinstance(node, ast.AugAssign):
                for sub in ast.walk(node.target):
                    if isinstance(sub, ast.Name):
                        disqualified.add(sub.id)
            elif isinstance(node, ast.Assign):
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name):
                        direct_assigns.setdefault(tgt.id, []).append(node.value)
                    elif (
                        isinstance(tgt, ast.Subscript)
                        and isinstance(tgt.value, ast.Name)
                        and isinstance(tgt.slice, ast.Constant)
                        and isinstance(tgt.slice.value, str)
                        and (tgt.slice.value != "eval_str" or _is_literal_false(node.value))
                    ):
                        continue
                    else:
                        for sub in ast.walk(tgt):
                            if isinstance(sub, ast.Name):
                                disqualified.add(sub.id)
            elif isinstance(node, ast.AnnAssign):
                if isinstance(node.target, ast.Name) and node.value is not None:
                    direct_assigns.setdefault(node.target.id, []).append(node.value)
                else:
                    for sub in ast.walk(node.target):
                        if isinstance(sub, ast.Name):
                            disqualified.add(sub.id)
            elif isinstance(node, ast.NamedExpr):
                if isinstance(node.target, ast.Name):
                    direct_assigns.setdefault(node.target.id, []).append(node.value)
                else:
                    for sub in ast.walk(node.target):
                        if isinstance(sub, ast.Name):
                            disqualified.add(sub.id)

        for n_root in nested_roots:
            if isinstance(n_root, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                disqualified.add(n_root.name)

        for node in direct_nodes:
            if not (isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load)):
                continue
            nm = node.id
            if nm in disqualified:
                continue
            par = parent_map.get(id(node))
            allowed_load = False
            if isinstance(par, ast.keyword) and par.arg is None and par.value is node:
                allowed_load = True
            elif isinstance(par, ast.Dict):
                is_unpacked = any(
                    k is None and v is node for k, v in zip(par.keys, par.values, strict=True)
                )
                used_other = any(
                    k is node or (k is not None and v is node)
                    for k, v in zip(par.keys, par.values, strict=True)
                )
                allowed_load = is_unpacked and not used_other
            elif isinstance(par, ast.Subscript) and par.value is node:
                if isinstance(par.ctx, ast.Load):
                    allowed_load = True
                elif isinstance(par.ctx, ast.Store) and nm != enclosing_kwarg:
                    grandpar = parent_map.get(id(par))
                    if (
                        isinstance(grandpar, ast.Assign)
                        and par in grandpar.targets
                        and isinstance(par.slice, ast.Constant)
                        and isinstance(par.slice.value, str)
                        and (par.slice.value != "eval_str" or _is_literal_false(grandpar.value))
                    ):
                        allowed_load = True
            elif (
                isinstance(par, ast.Call)
                and isinstance(par.func, ast.Name)
                and par.func.id == "dict"
                and not dict_shadowed
                and len(par.args) == 1
                and par.args[0] is node
                and not any(isinstance(a, ast.Starred) for a in par.args)
            ):
                allowed_load = True
            elif isinstance(par, ast.Attribute) and par.value is node and par.attr == "copy":
                grandpar = parent_map.get(id(par))
                if (
                    isinstance(grandpar, ast.Call)
                    and grandpar.func is par
                    and not grandpar.args
                    and not grandpar.keywords
                ):
                    allowed_load = True
            elif isinstance(par, ast.BinOp) and isinstance(par.op, ast.BitOr):
                allowed_load = True
            if not allowed_load:
                disqualified.add(nm)

        safe_vars: set[str] = set()
        if (
            enclosing_kwarg is not None
            and enclosing_kwarg not in disqualified
            and enclosing_kwarg not in direct_assigns
        ):
            safe_vars.add(enclosing_kwarg)
        changed = True
        while changed:
            changed = False
            for nm, rhs_list in direct_assigns.items():
                if nm in disqualified or nm in safe_vars or not rhs_list:
                    continue
                if all(
                    not _expr_has_eval_str_key(rhs, safe_vars, dict_shadowed) for rhs in rhs_list
                ):
                    safe_vars.add(nm)
                    changed = True
        safe_by_scope[id(scope)] = safe_vars
    return (safe_by_scope, dict_shadowed)


def _is_forbidden_sut_module_name(mod_name: str) -> bool:
    root = mod_name.split(".")[0]
    if root in FORBIDDEN_SUT_ROOTS:
        return True
    return root.startswith("evidence_") and root != "evidence_benchmarks"


_FORBIDDEN_DYNAMIC_MODULES: frozenset[str] = frozenset(
    {
        "importlib",
        "traceback",
        "code",
        "codeop",
        "runpy",
        "ctypes",
        "types",
        "pickle",
        "marshal",
        "zipimport",
        "pkgutil",
        "nt",
        "posix",
        "pty",
        "pdb",
        "bdb",
        "timeit",
        "cProfile",
        "profile",
        "trace",
        "doctest",
        "pydoc",
        "_posixsubprocess",
        "_winapi",
        "asyncio",
        "multiprocessing",
        "tkinter",
        "webbrowser",
        "cmd",
        "rlcompleter",
        "venv",
        "py_compile",
        "compileall",
        "_ctypes",
        "_pickle",
        "_imp",
        "_frozen_importlib",
        "_frozen_importlib_external",
        "_tkinter",
        "shelve",
        "turtle",
        "ensurepip",
        "concurrent.futures",
        "logging.config",
        "unittest",
        "unittest.mock",
        "unittest.loader",
        "annotationlib",
        "gettext",
        "gc",
        "site",
        "modulefinder",
        "xml.sax",
        "sqlite3.dbapi2",
        "idlelib",
        "turtledemo",
        "_pyrepl",
        "test",
        "xmlrpc",
        "ftplib",
        "smtplib",
        "imaplib",
        "poplib",
        "socketserver",
        "wsgiref",
        "http.server",
    }
)
_FORBIDDEN_INSPECT_SYMBOLS: frozenset[str] = frozenset(
    {
        "getmodule",
        "getmembers",
        "getmembers_static",
        "getattr_static",
        "currentframe",
        "stack",
        "trace",
        "getouterframes",
        "getinnerframes",
        "getclosurevars",
        "getgeneratorlocals",
        "getcoroutinelocals",
        "signature",
        "from_callable",
        "singledispatch",
        "singledispatchmethod",
        "_eval_type",
        "eval_type_backport",
        "getsource",
        "getsourcelines",
        "findsource",
        "unwrap",
        "get_annotations",
        "classify_class_attrs",
        "getargvalues",
        "getframeinfo",
        "getfullargspec",
        "getcallargs",
        "getargspec",
        "getargs",
        "getasyncgenlocals",
        "getmro",
        "Signature",
    }
)
_FORBIDDEN_TYPING_SYMBOLS: frozenset[str] = frozenset(
    {
        "ForwardRef",
        "evaluate_forward_ref",
        "get_type_hints",
        "_eval_type",
        "eval_type_backport",
    }
)
_FORBIDDEN_FUNCTOOLS_SYMBOLS: frozenset[str] = frozenset(
    {
        "singledispatch",
        "singledispatchmethod",
    }
)
_FORBIDDEN_FRAME_ATTRS: frozenset[str] = frozenset(
    {
        "f_builtins",
        "f_globals",
        "f_locals",
        "f_back",
        "f_code",
        "gi_frame",
        "gi_code",
        "cr_frame",
        "cr_code",
        "ag_frame",
        "ag_code",
        "tb_frame",
        "tb_next",
        "__traceback__",
        "__globals__",
        "__builtins__",
        "__closure__",
        "__code__",
        "__func__",
        "__self__",
        "__post_init__",
        "__new__",
        "_getframe",
        "_current_frames",
        "exc_info",
        "exception",
    }
)
_FORBIDDEN_INTROSPECTION_ATTRS: frozenset[str] = (
    _FORBIDDEN_FRAME_ATTRS
    | _FORBIDDEN_INSPECT_SYMBOLS
    | _FORBIDDEN_TYPING_SYMBOLS
    | frozenset(
        {
            "__annotations__",
            "__annotate__",
            "__value__",
            "__type_params__",
            "__bound__",
            "__constraints__",
            "__default__",
            "__getattribute__",
            "__dict__",
            "__class__",
            "__subclasses__",
            "__mro__",
            "mro",
            "sys",
            "_sys",
            "_FuncBuilder",
            "_create_fn",
            "make_dataclass",
            "new_class",
            "prepare_class",
            "settrace",
            "setprofile",
            "addaudithook",
            "c2py",
            "meta_path",
            "find_spec",
            "load_module",
            "exec_module",
            "create_module",
            "TestLoader",
            "loadTestsFromName",
            "loadTestsFromNames",
            "loadTestsFromModule",
            "EntryPoint",
            "entry_points",
            "walk_stack",
            "walk_tb",
            "StackSummary",
            "extract_stack",
            "extract_tb",
            "TracebackException",
            "dictConfig",
            "fileConfig",
            "listen",
        }
    )
)
_FORBIDDEN_FLOAT_MODULES: frozenset[str] = frozenset(
    {"cmath", "statistics", "_statistics", "random", "_random"}
)
_ALLOWED_FUTURE_FEATURES: frozenset[str] = frozenset(
    {
        "annotations",
        "division",
        "print_function",
        "unicode_literals",
        "absolute_import",
        "with_statement",
        "generators",
        "nested_scopes",
        "generator_stop",
        "barry_as_FLUFL",
    }
)
_MODULE_REEXPORT_BRIDGE_ATTRS: frozenset[str] = frozenset(
    {
        "_",
        "__builtins__",
        "__future__",
        "_abc",
        "_asyncio",
        "_base",
        "_bootstrap",
        "_bootstrap_external",
        "_casefix",
        "_collections",
        "_collections_abc",
        "_colorize",
        "_common",
        "_compat_pickle",
        "_compiler",
        "_constants",
        "_contextvars",
        "_encoded_words",
        "_endian",
        "_errno",
        "_functools",
        "_hashlib",
        "_hashopenssl",
        "_hmac",
        "_imp",
        "_interpreters",
        "_io",
        "_itertools",
        "_jit",
        "_lazy_annotationlib",
        "_locale",
        "_lsprof",
        "_opcode",
        "_operator",
        "_os",
        "_overlapped",
        "_parseaddr",
        "_parser",
        "_path",
        "_policybase",
        "_pyprofile",
        "_pyrepl",
        "_random",
        "_re",
        "_shutil",
        "_signal",
        "_sitebuiltins",
        "_socket",
        "_sre",
        "_ssl",
        "_stat",
        "_streams",
        "_string",
        "_symtable",
        "_sys",
        "_sysconfig",
        "_thread",
        "_tokenize",
        "_types",
        "_tzpath",
        "_uuid",
        "_warnings",
        "_weakref",
        "_win_cp_codecs",
        "_winapi",
        "_winreg",
        "_wmi",
        "_zstd",
        "_zstdfile",
        "abc",
        "aliases",
        "annotationlib",
        "array",
        "ast",
        "asyncio",
        "atexit",
        "base64",
        "base64mime",
        "base_events",
        "base_futures",
        "base_subprocess",
        "base_tasks",
        "bdb",
        "binascii",
        "bltns",
        "builtins",
        "bz2",
        "calendar",
        "case",
        "charset",
        "cmath",
        "cmd",
        "code",
        "codecs",
        "codeop",
        "collections",
        "concurrent",
        "constants",
        "context",
        "contextlib",
        "contextvars",
        "copy",
        "copyreg",
        "coroutines",
        "cp1252",
        "ctypes",
        "dataclasses",
        "datetime",
        "dbapi2",
        "decoder",
        "difflib",
        "dis",
        "email",
        "encoder",
        "encoders",
        "encodings",
        "entities",
        "enum",
        "errno",
        "errors",
        "events",
        "exceptions",
        "exceptions_mod",
        "expat",
        "fcntl",
        "filecmp",
        "fnmatch",
        "format_helpers",
        "functools",
        "futures",
        "gc",
        "generator",
        "genericpath",
        "glob",
        "graph",
        "grp",
        "header",
        "heapq",
        "hmac",
        "http",
        "importlib",
        "inspect",
        "io",
        "ipaddress",
        "iterators",
        "itertools",
        "json",
        "keyword",
        "linecache",
        "loader",
        "locale",
        "locks",
        "log",
        "logging",
        "lzma",
        "machinery",
        "marshal",
        "math",
        "message",
        "mixins",
        "model",
        "monitoring",
        "msvcrt",
        "ndbm",
        "nt",
        "ntpath",
        "numbers",
        "operator",
        "os",
        "parse",
        "parsers",
        "path",
        "pathlib",
        "pdb",
        "pickle",
        "posix",
        "posixpath",
        "pprint",
        "proactor_events",
        "process",
        "protocols",
        "pwd",
        "py_compile",
        "queues",
        "quoprimime",
        "random",
        "re",
        "reducer",
        "reduction",
        "reprlib",
        "result",
        "runner",
        "runners",
        "scanner",
        "select",
        "selector_events",
        "selectors",
        "shlex",
        "shutil",
        "signal",
        "signals",
        "socket",
        "ssl",
        "sslproto",
        "st",
        "staggered",
        "stat",
        "statistics",
        "streams",
        "struct",
        "subprocess",
        "suite",
        "sys",
        "sysconfig",
        "taskgroups",
        "tasks",
        "tempfile",
        "termios",
        "textwrap",
        "threading",
        "threads",
        "time",
        "timeouts",
        "token",
        "tokenize",
        "trace",
        "traceback",
        "transports",
        "trsock",
        "types",
        "typing",
        "unicodedata",
        "unittest",
        "unix_events",
        "utf_8",
        "utf_8_sig",
        "util",
        "utils",
        "warnings",
        "weakref",
        "windows_events",
        "windows_utils",
        "winreg",
        "zipfile",
        "zipimport",
        "zlib",
        "zstd",
    }
)
_UNCONDITIONAL_DANGEROUS_ATTRS: frozenset[str] = frozenset(
    {
        "bltns",
        "nt",
        "posix",
        "shutil",
        "monitoring",
        "vars",
        "globals",
        "locals",
        "getattr",
        "setattr",
        "delattr",
        "breakpoint",
        "memoryview",
        "__import__",
        "dbapi2",
        "Binary",
        "pickle",
        "types",
        "_os",
        "os",
        "subprocess",
        "importlib",
        "builtins",
        "ctypes",
        "marshal",
        "sys",
        "_sys",
        "io",
        "socket",
        "struct",
        "math",
        "codecs",
        "HTTPConnection",
        "HTTPSConnection",
        "urlopen",
    }
)
_ALLOWLISTED_STDLIB_IMPORTFROM_MODULES: frozenset[str] = frozenset(
    {
        "__future__",
        "argparse",
        "ast",
        "base64",
        "binascii",
        "collections",
        "collections.abc",
        "contextlib",
        "dataclasses",
        "datetime",
        "decimal",
        "enum",
        "fractions",
        "functools",
        "hashlib",
        "hmac",
        "html",
        "itertools",
        "json",
        "logging",
        "math",
        "operator",
        "os",
        "pathlib",
        "re",
        "shlex",
        "sqlite3",
        "stat",
        "string",
        "struct",
        "subprocess",
        "sys",
        "tempfile",
        "threading",
        "time",
        "tomllib",
        "tracemalloc",
        "typing",
        "unicodedata",
        "urllib.parse",
        "urllib.error",
    }
)
_FORBIDDEN_STDLIB_IMPORTFROM_PREFIXES: tuple[str, ...] = (
    "logging.handlers",
    "urllib.request",
    "http",
)
_FORBIDDEN_TIME_FLOAT_FUNCS: frozenset[str] = frozenset(
    {"time", "monotonic", "perf_counter", "process_time", "thread_time", "mktime"}
)
_JSON_LOAD_FUNCS: frozenset[str] = frozenset({"loads", "load", "JSONDecoder"})
_STDLIB_SUBMODULES: dict[str, frozenset[str]] = {
    "asyncio": frozenset(
        {
            "base_events",
            "base_futures",
            "base_subprocess",
            "base_tasks",
            "constants",
            "coroutines",
            "events",
            "exceptions",
            "format_helpers",
            "futures",
            "graph",
            "locks",
            "log",
            "mixins",
            "proactor_events",
            "protocols",
            "queues",
            "runners",
            "selector_events",
            "sslproto",
            "staggered",
            "streams",
            "subprocess",
            "taskgroups",
            "tasks",
            "threads",
            "timeouts",
            "tools",
            "transports",
            "trsock",
            "unix_events",
            "windows_events",
            "windows_utils",
        }
    ),
    "collections": frozenset({"abc"}),
    "compression": frozenset({"_common", "bz2", "gzip", "lzma", "zlib", "zstd"}),
    "compression._common": frozenset({"_streams"}),
    "compression.zstd": frozenset({"_zstdfile"}),
    "concurrent": frozenset({"futures", "interpreters"}),
    "concurrent.futures": frozenset({"_base", "interpreter", "process", "thread"}),
    "concurrent.interpreters": frozenset({"_crossinterp", "_queues"}),
    "ctypes": frozenset({"_aix", "_endian", "_layout", "macholib", "util", "wintypes"}),
    "ctypes.macholib": frozenset({"dyld", "dylib", "framework"}),
    "curses": frozenset({"ascii", "has_key", "panel", "textpad"}),
    "dbm": frozenset({"dumb", "gnu", "ndbm", "sqlite3"}),
    "email": frozenset(
        {
            "_encoded_words",
            "_header_value_parser",
            "_parseaddr",
            "_policybase",
            "base64mime",
            "charset",
            "contentmanager",
            "encoders",
            "errors",
            "feedparser",
            "generator",
            "header",
            "headerregistry",
            "iterators",
            "message",
            "mime",
            "parser",
            "policy",
            "quoprimime",
            "utils",
        }
    ),
    "email.mime": frozenset(
        {
            "application",
            "audio",
            "base",
            "image",
            "message",
            "multipart",
            "nonmultipart",
            "text",
        }
    ),
    "html": frozenset({"entities", "parser"}),
    "http": frozenset({"client", "cookiejar", "cookies", "server"}),
    "importlib": frozenset(
        {
            "_abc",
            "_bootstrap",
            "_bootstrap_external",
            "abc",
            "machinery",
            "metadata",
            "readers",
            "resources",
            "simple",
            "util",
        }
    ),
    "importlib.metadata": frozenset(
        {
            "_adapters",
            "_collections",
            "_functools",
            "_itertools",
            "_meta",
            "_text",
            "diagnose",
        }
    ),
    "importlib.resources": frozenset(
        {
            "_adapters",
            "_common",
            "_functional",
            "_itertools",
            "abc",
            "readers",
            "simple",
        }
    ),
    "json": frozenset({"decoder", "encoder", "scanner", "tool"}),
    "logging": frozenset({"config", "handlers"}),
    "multiprocessing": frozenset(
        {
            "connection",
            "context",
            "dummy",
            "forkserver",
            "heap",
            "managers",
            "pool",
            "popen_fork",
            "popen_forkserver",
            "popen_spawn_posix",
            "popen_spawn_win32",
            "process",
            "queues",
            "reduction",
            "resource_sharer",
            "resource_tracker",
            "shared_memory",
            "sharedctypes",
            "spawn",
            "synchronize",
            "util",
        }
    ),
    "multiprocessing.dummy": frozenset({"connection"}),
    "os": frozenset({"path"}),
    "pathlib": frozenset({"_local", "_os", "types"}),
    "pydoc_data": frozenset({"module_docs", "topics"}),
    "re": frozenset({"_casefix", "_compiler", "_constants", "_parser"}),
    "sqlite3": frozenset({"dbapi2", "dump"}),
    "string": frozenset({"templatelib"}),
    "tkinter": frozenset(
        {
            "colorchooser",
            "commondialog",
            "constants",
            "dialog",
            "dnd",
            "filedialog",
            "font",
            "messagebox",
            "scrolledtext",
            "simpledialog",
            "ttk",
        }
    ),
    "tomllib": frozenset({"_parser", "_re", "_types"}),
    "unittest": frozenset(
        {
            "_log",
            "async_case",
            "case",
            "loader",
            "main",
            "mock",
            "result",
            "runner",
            "signals",
            "suite",
            "util",
        }
    ),
    "urllib": frozenset({"error", "parse", "request", "response", "robotparser"}),
    "wsgiref": frozenset({"handlers", "headers", "simple_server", "types", "util", "validate"}),
    "xml": frozenset({"dom", "etree", "parsers", "sax"}),
    "xml.dom": frozenset(
        {
            "NodeFilter",
            "domreg",
            "expatbuilder",
            "minicompat",
            "minidom",
            "pulldom",
            "xmlbuilder",
        }
    ),
    "xml.etree": frozenset({"ElementInclude", "ElementPath", "ElementTree", "cElementTree"}),
    "xml.parsers": frozenset({"expat"}),
    "xml.sax": frozenset({"_exceptions", "expatreader", "handler", "saxutils", "xmlreader"}),
    "xmlrpc": frozenset({"client", "server"}),
    "zipfile": frozenset({"_path"}),
    "zipfile._path": frozenset({"glob"}),
    "zoneinfo": frozenset({"_common", "_tzpath", "_zoneinfo"}),
}


def _is_stdlib_importfrom_submodule(mod_name: str, attr_name: str) -> bool:
    """Return True if ``from <mod_name> import <attr_name>`` binds a stdlib submodule."""
    if not mod_name or not attr_name or attr_name == "*":
        return False
    if mod_name == "encodings" and attr_name not in ("normalize_encoding", "search_function"):
        return True
    return attr_name in _STDLIB_SUBMODULES.get(mod_name, ())


_ALLOWED_ENUM_MEMBERS: frozenset[str] = frozenset(
    {
        "Enum",
        "IntEnum",
        "StrEnum",
        "Flag",
        "IntFlag",
        "EnumMeta",
        "EnumType",
        "auto",
        "unique",
        "verify",
        "CONTINUOUS",
        "NAMED_FLAGS",
        "UNIQUE",
        "member",
        "nonmember",
        "property",
        "global_enum",
        "show_flag_values",
        "ReprEnum",
    }
)
_DANGEROUS_MODULE_CHAIN_ATTRS: frozenset[str] = frozenset(
    {
        "vars",
        "globals",
        "locals",
        "getattr",
        "setattr",
        "delattr",
        "breakpoint",
        "memoryview",
        "eval",
        "exec",
        "compile",
        "__import__",
    }
)
_SYSTEM_RANDOM_FLOAT_METHODS: frozenset[str] = frozenset(
    {
        "random",
        "uniform",
        "triangular",
        "betavariate",
        "expovariate",
        "gammavariate",
        "gauss",
        "lognormvariate",
        "normalvariate",
        "vonmisesvariate",
        "paretovariate",
        "weibullvariate",
    }
)
_STRUCT_UNPACK_FUNCS: frozenset[str] = frozenset({"unpack", "unpack_from", "iter_unpack", "Struct"})
_STRUCT_FLOAT_CODES: frozenset[str] = frozenset("efdFD")
_ALLOWED_MATH_INT_FUNCS: frozenset[str] = frozenset(
    {"comb", "factorial", "gcd", "isqrt", "lcm", "perm"}
)
_FORBIDDEN_OPERATOR_FLOAT_FUNCS: frozenset[str] = frozenset({"truediv", "itruediv", "pow", "ipow"})
_FORBIDDEN_OPERATOR_REFLECTION_FUNCS: frozenset[str] = frozenset(
    {"attrgetter", "itemgetter", "methodcaller"}
)


def _matches_module_set(mod_name: str, mod_set: frozenset[str]) -> bool:
    if not mod_name:
        return False
    parts = mod_name.split(".")
    return any(".".join(parts[:i]) in mod_set for i in range(1, len(parts) + 1))


def scan_source_integrity_split(
    source: str, filename: str = "<memory>"
) -> tuple[list[str], list[str]]:
    """Scan Python source for zero-float/complex and strict SUT-decoupling violations."""
    float_violations: list[str] = []
    sut_import_violations: list[str] = []
    tree = ast.parse(source, filename=filename)
    all_nodes = list(ast.walk(tree))
    float_or_complex_aliases: set[str] = set()
    builtins_aliases: set[str] = {"builtins"}
    importlib_aliases: set[str] = {"importlib"}
    importlib_loader_aliases: set[str] = set()
    import_module_aliases: set[str] = {"import_module"}
    dunder_import_aliases: set[str] = {"__import__"}
    pow_aliases: set[str] = {"pow"}
    none_vars: set[str] = set()
    operator_aliases: set[str] = {"operator"}
    logging_aliases: set[str] = set()
    math_aliases: set[str] = set()
    os_aliases: set[str] = {"os"}
    imported_module_aliases: dict[str, str] = {}
    imported_stdlib_mod_vars: set[str] = set()
    explicit_dotted_imports: set[str] = set()
    dataclass_aliases: set[str] = set()
    dataclasses_mod_aliases: set[str] = set()
    non_import_dataclass_bindings: set[str] = set()
    str_shadowed = False
    decimal_shadowed = False
    path_shadowed = False
    struct_aliases: set[str] = set()
    struct_unpack_aliases: set[str] = set()
    array_mod_aliases: set[str] = set()
    array_ctor_aliases: set[str] = set()
    literal_eval_aliases: set[str] = set()
    fractions_mod_aliases: set[str] = set()
    fraction_ctor_aliases: set[str] = set()
    enum_mod_aliases: set[str] = set()
    memoryview_aliases: set[str] = {"memoryview"}
    secrets_mod_aliases: set[str] = set()
    system_random_ctor_aliases: set[str] = set()
    system_random_inst_aliases: set[str] = set()
    secrets_or_sr_present = False
    fraction_imported = False
    other_bound_names: set[str] = set()
    param_names: set[str] = set()
    forbidden_operator_float_aliases: set[str] = set()
    attrgetter_aliases: set[str] = set()
    itemgetter_aliases: set[str] = set()
    methodcaller_aliases: set[str] = set()
    getattr_aliases: set[str] = {"getattr"}
    vars_aliases: set[str] = {"vars"}
    exec_eval_compile_aliases: set[str] = {"eval", "exec", "compile"}
    re_imported_names: set[str] = set()
    re_non_import_bindings: set[str] = set()
    sys_aliases: set[str] = set()
    sys_non_import_bindings: set[str] = set()
    non_import_urllib_bindings: set[str] = set()
    time_aliases: set[str] = set()
    forbidden_time_func_aliases: set[str] = set()
    json_mod_aliases: set[str] = set()
    json_load_func_aliases: set[str] = set()
    sys_modules_aliases: set[str] = set()
    sys_modules_non_import_bindings: set[str] = set()
    shadowed_names: set[str] = set()
    shadowed_generic_names: set[str] = set()
    parent_map: dict[int, ast.AST] = {}
    type_alias_cls = ast.TypeAlias

    _forbidden_introspection_attrs = _FORBIDDEN_INTROSPECTION_ATTRS
    _forbidden_dynamic_modules = _FORBIDDEN_DYNAMIC_MODULES
    _forbidden_inspect_symbols = _FORBIDDEN_INSPECT_SYMBOLS
    _forbidden_numeric_dunder_attrs: frozenset[str] = frozenset(
        {"__truediv__", "__rtruediv__", "__pow__", "__rpow__"}
    )
    _forbidden_methodcaller_targets: frozenset[str] = (
        frozenset(
            {
                "float",
                "complex",
                "__float__",
                "__complex__",
                "truediv",
                "itruediv",
                "pow",
                "ipow",
                "attrgetter",
                "itemgetter",
                "methodcaller",
                "__truediv__",
                "__rtruediv__",
                "__pow__",
                "__rpow__",
                "__import__",
                "import_module",
                "spec_from_file_location",
                "module_from_spec",
                "get",
                "pop",
                "values",
                "items",
                "copy",
                "setdefault",
                "popitem",
                "__getitem__",
                "__getattribute__",
                "__dict__",
                "__globals__",
                "__builtins__",
                "__annotations__",
                "__value__",
                "__self__",
                "__class__",
                "__subclasses__",
                "__mro__",
                "mro",
                "literal_eval",
                "from_float",
                "total_seconds",
                "timestamp",
                "monotonic",
                "perf_counter",
                "process_time",
                "thread_time",
                "mktime",
                "loads",
                "load",
                "JSONDecoder",
                "memoryview",
                "Binary",
                "dbapi2",
                "SystemRandom",
            }
        )
        | _SYSTEM_RANDOM_FLOAT_METHODS
        | _forbidden_introspection_attrs
        | _MODULE_REEXPORT_BRIDGE_ATTRS
    )
    _sys_modules_keys_consumers: frozenset[str] = frozenset(
        {"tuple", "list", "set", "frozenset", "sorted", "len"}
    )
    _forbidden_dynamic_float_targets: frozenset[str] = (
        frozenset(
            {
                "float",
                "complex",
                "__float__",
                "__complex__",
                "truediv",
                "itruediv",
                "pow",
                "ipow",
                "attrgetter",
                "itemgetter",
                "methodcaller",
                "__truediv__",
                "__rtruediv__",
                "__pow__",
                "__rpow__",
                "get_type_hints",
                "eval",
                "exec",
                "compile",
                "literal_eval",
                "from_float",
                "total_seconds",
                "timestamp",
                "monotonic",
                "perf_counter",
                "process_time",
                "thread_time",
                "mktime",
                "memoryview",
                "Binary",
                "dbapi2",
                "SystemRandom",
            }
        )
        | _SYSTEM_RANDOM_FLOAT_METHODS
        | _forbidden_introspection_attrs
        | _forbidden_inspect_symbols
        | _MODULE_REEXPORT_BRIDGE_ATTRS
    )
    _forbidden_dynamic_import_targets: frozenset[str] = (
        frozenset(
            {
                "__import__",
                "import_module",
                "spec_from_file_location",
                "module_from_spec",
                "SourceFileLoader",
                "ExtensionFileLoader",
                "SourcelessFileLoader",
                "attrgetter",
                "itemgetter",
                "methodcaller",
                "get_type_hints",
                "eval",
                "exec",
                "compile",
                "memoryview",
                "Binary",
                "dbapi2",
            }
        )
        | _forbidden_introspection_attrs
        | _forbidden_inspect_symbols
        | _MODULE_REEXPORT_BRIDGE_ATTRS
    )
    _forbidden_importlib_submods: frozenset[str] = frozenset(
        {"util", "machinery", "metadata", "resources", "abc", "_bootstrap", "_bootstrap_external"}
    )
    _static_generic_type_bases: frozenset[str] = frozenset(
        {
            "dict",
            "list",
            "tuple",
            "set",
            "frozenset",
            "type",
            "Sequence",
            "Mapping",
            "MutableMapping",
            "Iterable",
            "Iterator",
            "Callable",
            "Optional",
            "Union",
            "Literal",
            "Annotated",
            "ClassVar",
            "Final",
            "Any",
            "TypeVar",
            "Generic",
            "Protocol",
            "NamedTuple",
        }
    )

    def _mark_non_import_binding(nm: str) -> None:
        nonlocal str_shadowed, decimal_shadowed, path_shadowed
        shadowed_names.add(nm)
        shadowed_generic_names.add(nm)
        re_non_import_bindings.add(nm)
        sys_non_import_bindings.add(nm)
        non_import_urllib_bindings.add(nm)
        sys_modules_non_import_bindings.add(nm)
        non_import_dataclass_bindings.add(nm)
        if nm == "str":
            str_shadowed = True
        elif nm == "Decimal":
            decimal_shadowed = True
        elif nm == "Path":
            path_shadowed = True

    for node in all_nodes:
        for ch in ast.iter_child_nodes(node):
            parent_map[id(ch)] = node
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            _mark_non_import_binding(node.name)
            other_bound_names.add(node.name)
        elif isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            _mark_non_import_binding(node.id)
        elif isinstance(node, ast.arg):
            _mark_non_import_binding(node.arg)
            param_names.add(node.arg)
        elif (isinstance(node, ast.ExceptHandler) and node.name is not None) or (
            isinstance(node, (ast.MatchAs, ast.MatchStar)) and node.name is not None
        ):
            _mark_non_import_binding(node.name)
            other_bound_names.add(node.name)
        elif isinstance(node, ast.MatchMapping) and node.rest is not None:
            _mark_non_import_binding(node.rest)
            other_bound_names.add(node.rest)
        elif isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)):
            for sub in ast.walk(node.target):
                if isinstance(sub, ast.Name):
                    other_bound_names.add(sub.id)
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                if item.optional_vars is not None:
                    for sub in ast.walk(item.optional_vars):
                        if isinstance(sub, ast.Name):
                            other_bound_names.add(sub.id)
        elif isinstance(node, ast.Delete):
            for tgt in node.targets:
                for sub in ast.walk(tgt):
                    if isinstance(sub, ast.Name):
                        other_bound_names.add(sub.id)
        elif isinstance(node, ast.Assign):
            for tgt in node.targets:
                if not isinstance(tgt, ast.Name):
                    for sub in ast.walk(tgt):
                        if isinstance(sub, ast.Name):
                            other_bound_names.add(sub.id)
        elif isinstance(node, ast.AnnAssign) and not (
            isinstance(node.target, ast.Name) and node.value is not None
        ):
            for sub in ast.walk(node.target):
                if isinstance(sub, ast.Name):
                    other_bound_names.add(sub.id)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                bound = alias.asname or root
                shadowed_names.add(bound)
                imported_module_aliases[bound] = alias.name
                if "." in alias.name:
                    explicit_dotted_imports.add(alias.name)
                if root in sys.stdlib_module_names:
                    imported_stdlib_mod_vars.add(bound)
                if root == "os":
                    os_aliases.add(bound)
                if root.startswith("_"):
                    msg = (
                        f"{filename}:{node.lineno}: forbidden private/C-extension import "
                        f"'{alias.name}'"
                    )
                    float_violations.append(msg)
                    sut_import_violations.append(msg)
                if alias.name not in ("typing", "collections", "collections.abc"):
                    shadowed_generic_names.add(bound)
                if _matches_module_set(alias.name, _forbidden_dynamic_modules):
                    msg = (
                        f"{filename}:{node.lineno}: forbidden dynamic/introspection import "
                        f"'{alias.name}'"
                    )
                    float_violations.append(msg)
                    sut_import_violations.append(msg)
                if root == "fractions":
                    fraction_imported = True
                if root == "secrets":
                    secrets_or_sr_present = True
                if _matches_module_set(alias.name, _FORBIDDEN_FLOAT_MODULES):
                    float_violations.append(
                        f"{filename}:{node.lineno}: forbidden float/complex producer import "
                        f"'{alias.name}'"
                    )
                if alias.name == "re" or alias.name == "regex":
                    re_imported_names.add(bound)
                else:
                    re_non_import_bindings.add(bound)
                if alias.name == "dataclasses":
                    dataclasses_mod_aliases.add(bound)
                else:
                    non_import_dataclass_bindings.add(bound)
                if bound == "str":
                    str_shadowed = True
                if bound == "Decimal":
                    decimal_shadowed = True
                if bound == "Path":
                    path_shadowed = True
                if alias.name == "builtins":
                    builtins_aliases.add(bound)
                elif alias.name == "importlib":
                    importlib_aliases.add(bound)
                elif alias.name in ("operator", "_operator"):
                    operator_aliases.add(bound)
                elif alias.name == "logging":
                    logging_aliases.add(bound)
                elif alias.name == "math":
                    math_aliases.add(bound)
                elif alias.name == "struct":
                    struct_aliases.add(bound)
                elif alias.name == "array":
                    array_mod_aliases.add(bound)
                elif alias.name == "fractions":
                    fractions_mod_aliases.add(bound)
                    fraction_imported = True
                elif alias.name == "enum":
                    enum_mod_aliases.add(bound)
                elif alias.name == "secrets":
                    secrets_mod_aliases.add(bound)
                    secrets_or_sr_present = True
                elif alias.name == "sys":
                    sys_aliases.add(bound)
                else:
                    sys_non_import_bindings.add(bound)
                if not (alias.name == "urllib" or alias.name.startswith("urllib.")):
                    non_import_urllib_bindings.add(bound)
                if alias.name == "time":
                    time_aliases.add(bound)
                elif alias.name == "json":
                    json_mod_aliases.add(bound)
                sys_modules_non_import_bindings.add(bound)
                if alias.name in ("importlib.util", "importlib.machinery") or (
                    alias.name.startswith(
                        ("importlib.util.", "importlib.machinery.", "importlib._")
                    )
                ):
                    importlib_loader_aliases.add(bound)
                    sut_import_violations.append(
                        f"{filename}:{node.lineno}: forbidden importlib loader import "
                        f"'{alias.name}'"
                    )
        elif isinstance(node, ast.ImportFrom):
            mod_name = node.module or ""
            mod_root = mod_name.split(".")[0]
            if node.level > 0:
                msg = f"{filename}:{node.lineno}: forbidden relative import (level={node.level})"
                float_violations.append(msg)
                sut_import_violations.append(msg)
            if any(al.name == "*" for al in node.names):
                msg = f"{filename}:{node.lineno}: forbidden wildcard import from '{mod_name}'"
                float_violations.append(msg)
                sut_import_violations.append(msg)
            is_safe_future = (
                node.level == 0
                and mod_name == "__future__"
                and bool(node.names)
                and all(al.name in _ALLOWED_FUTURE_FEATURES for al in node.names)
            )
            if node.level == 0 and mod_root.startswith("_") and not is_safe_future:
                msg = (
                    f"{filename}:{node.lineno}: forbidden private/C-extension import from "
                    f"'{mod_name}'"
                )
                float_violations.append(msg)
                sut_import_violations.append(msg)
            if (
                node.level == 0
                and mod_root in sys.stdlib_module_names
                and any(
                    mod_name == pfx or mod_name.startswith(f"{pfx}.")
                    for pfx in _FORBIDDEN_STDLIB_IMPORTFROM_PREFIXES
                )
            ):
                msg = f"{filename}:{node.lineno}: forbidden stdlib ImportFrom module '{mod_name}'"
                float_violations.append(msg)
                sut_import_violations.append(msg)
            if _matches_module_set(mod_name, _forbidden_dynamic_modules) or any(
                _matches_module_set(
                    f"{mod_name}.{al.name}" if mod_name else al.name, _forbidden_dynamic_modules
                )
                for al in node.names
            ):
                msg = (
                    f"{filename}:{node.lineno}: forbidden dynamic/introspection import from "
                    f"'{mod_name}'"
                )
                float_violations.append(msg)
                sut_import_violations.append(msg)
            if _matches_module_set(mod_name, _FORBIDDEN_FLOAT_MODULES) or any(
                _matches_module_set(
                    f"{mod_name}.{al.name}" if mod_name else al.name, _FORBIDDEN_FLOAT_MODULES
                )
                for al in node.names
            ):
                float_violations.append(
                    f"{filename}:{node.lineno}: forbidden float/complex producer import from "
                    f"'{mod_name}'"
                )
            if mod_name == "math":
                for alias in node.names:
                    if alias.name not in _ALLOWED_MATH_INT_FUNCS:
                        float_violations.append(
                            f"{filename}:{node.lineno}: non-integer math import "
                            f"'math.{alias.name}' forbidden"
                        )
            if mod_name == "time":
                for alias in node.names:
                    if alias.name in _FORBIDDEN_TIME_FLOAT_FUNCS:
                        forbidden_time_func_aliases.add(alias.asname or alias.name)
                        float_violations.append(
                            f"{filename}:{node.lineno}: float-returning time import "
                            f"'time.{alias.name}' forbidden"
                        )
            if mod_name == "json":
                for alias in node.names:
                    if alias.name in _JSON_LOAD_FUNCS:
                        json_load_func_aliases.add(alias.asname or alias.name)
            is_imp_loader_mod = mod_name in ("importlib.util", "importlib.machinery") or (
                mod_name.startswith(("importlib.util.", "importlib.machinery.", "importlib._"))
            )
            if is_imp_loader_mod:
                sut_import_violations.append(
                    f"{filename}:{node.lineno}: forbidden importlib loader import from '{mod_name}'"
                )
            for alias in node.names:
                bound = alias.asname or alias.name
                shadowed_names.add(bound)
                if node.level == 0 and not is_safe_future:
                    imported_module_aliases[bound] = (
                        f"{mod_name}.{alias.name}" if mod_name else alias.name
                    )
                    is_stdlib_reexport = alias.name in sys.stdlib_module_names and not (
                        mod_name == "datetime" and alias.name == "datetime"
                    )
                    if mod_root in sys.stdlib_module_names and (
                        _is_stdlib_importfrom_submodule(mod_name, alias.name)
                        or is_stdlib_reexport
                        or mod_name not in _ALLOWLISTED_STDLIB_IMPORTFROM_MODULES
                    ):
                        imported_stdlib_mod_vars.add(bound)
                    if mod_root in sys.stdlib_module_names and is_stdlib_reexport:
                        msg = (
                            f"{filename}:{node.lineno}: forbidden stdlib module re-export import "
                            f"'{mod_name}.{alias.name}'"
                        )
                        float_violations.append(msg)
                        sut_import_violations.append(msg)
                    if mod_name == "dataclasses" and alias.name == "dataclass":
                        dataclass_aliases.add(bound)
                    else:
                        non_import_dataclass_bindings.add(bound)
                    if bound == "str":
                        str_shadowed = True
                    if bound == "Decimal" and not (
                        mod_name == "decimal" and alias.name == "Decimal"
                    ):
                        decimal_shadowed = True
                    if bound == "Path" and not (mod_name == "pathlib" and alias.name == "Path"):
                        path_shadowed = True
                    if (
                        mod_root in sys.stdlib_module_names
                        and (
                            alias.name in _MODULE_REEXPORT_BRIDGE_ATTRS
                            or alias.name.startswith("_")
                        )
                        and not _is_safe_kw_module_bridge_exemption(mod_name, alias.name)
                    ):
                        msg = (
                            f"{filename}:{node.lineno}: forbidden stdlib bridge/private import "
                            f"'{mod_name}.{alias.name}'"
                        )
                        float_violations.append(msg)
                        sut_import_violations.append(msg)
                    if mod_name == "enum" and alias.name not in _ALLOWED_ENUM_MEMBERS:
                        msg = (
                            f"{filename}:{node.lineno}: forbidden enum member import "
                            f"'enum.{alias.name}'"
                        )
                        float_violations.append(msg)
                        sut_import_violations.append(msg)
                    if mod_name in ("sqlite3", "sqlite3.dbapi2") and alias.name in (
                        "Binary",
                        "dbapi2",
                        "*",
                    ):
                        if alias.name == "Binary":
                            memoryview_aliases.add(bound)
                        msg = (
                            f"{filename}:{node.lineno}: forbidden sqlite3 alias/bridge import "
                            f"'{mod_name}.{alias.name}'"
                        )
                        float_violations.append(msg)
                        sut_import_violations.append(msg)
                    if mod_name == "secrets" or mod_name.startswith("secrets."):
                        secrets_or_sr_present = True
                        if alias.name == "*":
                            float_violations.append(
                                f"{filename}:{node.lineno}: wildcard secrets import forbidden"
                            )
                        elif alias.name == "SystemRandom":
                            system_random_ctor_aliases.add(bound)
                re_non_import_bindings.add(bound)
                sys_non_import_bindings.add(bound)
                non_import_urllib_bindings.add(bound)
                if not (mod_name == "sys" and alias.name == "modules"):
                    sys_modules_non_import_bindings.add(bound)
                if mod_name not in ("typing", "collections.abc") or (
                    alias.asname is not None and alias.asname != alias.name
                ):
                    shadowed_generic_names.add(bound)
                if alias.name in _forbidden_introspection_attrs:
                    msg = (
                        f"{filename}:{node.lineno}: forbidden introspection import "
                        f"'{mod_name}.{alias.name}'"
                    )
                    float_violations.append(msg)
                    sut_import_violations.append(msg)
                if mod_name == "inspect" and (
                    alias.name in _forbidden_inspect_symbols or alias.name == "*"
                ):
                    msg = (
                        f"{filename}:{node.lineno}: forbidden inspect import 'inspect.{alias.name}'"
                    )
                    float_violations.append(msg)
                    sut_import_violations.append(msg)
                if mod_name == "typing" and (
                    alias.name in _FORBIDDEN_TYPING_SYMBOLS or alias.name == "*"
                ):
                    msg = f"{filename}:{node.lineno}: forbidden typing import 'typing.{alias.name}'"
                    float_violations.append(msg)
                    sut_import_violations.append(msg)
                if mod_name == "functools" and (
                    alias.name in _FORBIDDEN_FUNCTOOLS_SYMBOLS or alias.name == "*"
                ):
                    msg = (
                        f"{filename}:{node.lineno}: forbidden functools import "
                        f"'functools.{alias.name}'"
                    )
                    float_violations.append(msg)
                    sut_import_violations.append(msg)
                if mod_name == "struct":
                    if alias.name == "*":
                        float_violations.append(
                            f"{filename}:{node.lineno}: wildcard struct import forbidden"
                        )
                    elif alias.name in _STRUCT_UNPACK_FUNCS:
                        struct_unpack_aliases.add(bound)
                if mod_name == "array":
                    if alias.name == "*":
                        float_violations.append(
                            f"{filename}:{node.lineno}: wildcard array import forbidden"
                        )
                    elif alias.name in ("array", "ArrayType"):
                        array_ctor_aliases.add(bound)
                if mod_name == "ast" and alias.name in ("literal_eval", "*"):
                    literal_eval_aliases.add(bound)
                    float_violations.append(
                        f"{filename}:{node.lineno}: ast.{alias.name} import forbidden"
                    )
                if mod_name == "fractions" or mod_name.startswith("fractions."):
                    fraction_imported = True
                    if alias.name == "Fraction":
                        fraction_ctor_aliases.add(bound)
                    elif alias.name == "*":
                        fraction_ctor_aliases.add("Fraction")
                if mod_name in ("operator", "_operator") and (
                    alias.name in _FORBIDDEN_OPERATOR_FLOAT_FUNCS
                ):
                    forbidden_operator_float_aliases.add(bound)
                    float_violations.append(
                        f"{filename}:{node.lineno}: {mod_name}.{alias.name} import forbidden"
                    )
                elif mod_name in ("operator", "_operator") and (
                    alias.name in _FORBIDDEN_OPERATOR_REFLECTION_FUNCS
                ):
                    if alias.name == "attrgetter":
                        attrgetter_aliases.add(bound)
                    elif alias.name == "itemgetter":
                        itemgetter_aliases.add(bound)
                    elif alias.name == "methodcaller":
                        methodcaller_aliases.add(bound)
                    msg = f"{filename}:{node.lineno}: {mod_name}.{alias.name} import forbidden"
                    float_violations.append(msg)
                    sut_import_violations.append(msg)
                elif mod_name in ("operator", "_operator") and alias.name == "*":
                    msg = f"{filename}:{node.lineno}: wildcard {mod_name} import forbidden"
                    float_violations.append(msg)
                    sut_import_violations.append(msg)
                if mod_name == "sys" and alias.name == "modules":
                    sys_modules_aliases.add(bound)
                if is_imp_loader_mod:
                    importlib_loader_aliases.add(bound)
                if mod_name == "builtins" and alias.name in ("float", "complex"):
                    float_or_complex_aliases.add(bound)
                    float_violations.append(
                        f"{filename}:{node.lineno}: builtins.{alias.name} import forbidden"
                    )
                elif mod_name == "builtins" and alias.name in ("eval", "exec", "compile"):
                    exec_eval_compile_aliases.add(bound)
                    msg = f"{filename}:{node.lineno}: builtins.{alias.name} import forbidden"
                    float_violations.append(msg)
                    sut_import_violations.append(msg)
                elif mod_name == "builtins" and alias.name == "__import__":
                    dunder_import_aliases.add(bound)
                elif mod_name == "builtins" and alias.name == "pow":
                    pow_aliases.add(bound)
                elif mod_name == "builtins" and alias.name == "getattr":
                    getattr_aliases.add(bound)
                elif mod_name == "builtins" and alias.name == "vars":
                    vars_aliases.add(bound)
                elif mod_name == "builtins" and alias.name in (
                    "memoryview",
                    "globals",
                    "locals",
                    "breakpoint",
                    "setattr",
                    "delattr",
                ):
                    if alias.name == "memoryview":
                        memoryview_aliases.add(bound)
                    msg = f"{filename}:{node.lineno}: builtins.{alias.name} import forbidden"
                    float_violations.append(msg)
                    sut_import_violations.append(msg)
                elif mod_name == "importlib" and alias.name == "import_module":
                    import_module_aliases.add(bound)
                elif mod_name == "importlib" and alias.name in _forbidden_importlib_submods:
                    importlib_loader_aliases.add(bound)
                    sut_import_violations.append(
                        f"{filename}:{node.lineno}: forbidden importlib submodule import "
                        f"'importlib.{alias.name}'"
                    )
                elif alias.name in (
                    "spec_from_file_location",
                    "SourceFileLoader",
                    "module_from_spec",
                ):
                    importlib_loader_aliases.add(bound)
                    sut_import_violations.append(
                        f"{filename}:{node.lineno}: forbidden loader symbol import '{alias.name}'"
                    )

    annotation_node_ids: set[int] = set()
    typecheck_node_ids: set[int] = set()

    def _is_static_generic_subscript_base(base: ast.AST) -> bool:
        if isinstance(base, ast.Name):
            return base.id in _static_generic_type_bases and base.id not in shadowed_generic_names
        if isinstance(base, ast.Attribute) and isinstance(base.value, ast.Name):
            return base.value.id == "typing" and "typing" not in shadowed_generic_names
        return (
            isinstance(base, ast.Attribute)
            and isinstance(base.value, ast.Attribute)
            and isinstance(base.value.value, ast.Name)
            and base.value.value.id == "collections"
            and base.value.attr == "abc"
            and "collections" not in shadowed_generic_names
        )

    def _is_sys_modules_expr(expr: ast.AST) -> bool:
        if isinstance(expr, ast.Name) and expr.id in sys_modules_aliases:
            return True
        if isinstance(expr, ast.Attribute) and expr.attr == "modules":
            if isinstance(expr.value, ast.Name) and expr.value.id in sys_aliases:
                return True
            if isinstance(expr.value, ast.Attribute) and expr.value.attr in ("sys", "_sys"):
                return True
        return False

    def _mark_annotation_subtree(expr: ast.AST | None, *, allow_seq: bool = False) -> None:
        if expr is None:
            return
        if isinstance(expr, ast.Name):
            annotation_node_ids.add(id(expr))
        elif isinstance(expr, ast.Attribute):
            if isinstance(expr.value, (ast.Name, ast.Attribute)):
                annotation_node_ids.add(id(expr))
                _mark_annotation_subtree(expr.value, allow_seq=False)
        elif isinstance(expr, ast.Subscript):
            if _is_static_generic_subscript_base(expr.value):
                annotation_node_ids.add(id(expr))
                _mark_annotation_subtree(expr.value, allow_seq=False)
                _mark_annotation_subtree(expr.slice, allow_seq=True)
        elif isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.BitOr):
            annotation_node_ids.add(id(expr))
            _mark_annotation_subtree(expr.left, allow_seq=allow_seq)
            _mark_annotation_subtree(expr.right, allow_seq=allow_seq)
        elif allow_seq and isinstance(expr, (ast.Tuple, ast.List)):
            annotation_node_ids.add(id(expr))
            for elt in expr.elts:
                _mark_annotation_subtree(elt, allow_seq=True)
        elif isinstance(expr, ast.Constant) and (
            expr.value is None or expr.value is Ellipsis or isinstance(expr.value, str)
        ):
            annotation_node_ids.add(id(expr))
        elif isinstance(expr, (ast.TypeVar, ast.ParamSpec, ast.TypeVarTuple)):
            _mark_annotation_subtree(getattr(expr, "bound", None), allow_seq=False)
            _mark_annotation_subtree(getattr(expr, "default_value", None), allow_seq=False)

    def _mark_pure_type_expr(expr: ast.AST) -> None:
        if isinstance(expr, ast.Name):
            typecheck_node_ids.add(id(expr))
        elif isinstance(expr, ast.Attribute):
            typecheck_node_ids.add(id(expr))
            _mark_pure_type_expr(expr.value)
        elif isinstance(expr, ast.Tuple):
            for elt in expr.elts:
                _mark_pure_type_expr(elt)
        elif isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.BitOr):
            _mark_pure_type_expr(expr.left)
            _mark_pure_type_expr(expr.right)

    for node in all_nodes:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            _mark_annotation_subtree(node.returns)
            all_a = (
                list(node.args.posonlyargs)
                + list(node.args.args)
                + list(node.args.kwonlyargs)
                + ([node.args.vararg] if node.args.vararg else [])
                + ([node.args.kwarg] if node.args.kwarg else [])
            )
            for a in all_a:
                _mark_annotation_subtree(a.annotation)
        elif isinstance(node, ast.AnnAssign):
            _mark_annotation_subtree(node.annotation)
        elif type_alias_cls is not None and isinstance(node, type_alias_cls):
            for tp in getattr(node, "type_params", ()):
                _mark_annotation_subtree(tp)
            _mark_annotation_subtree(node.value)
        elif (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id in ("isinstance", "issubclass")
            and node.func.id not in shadowed_names
            and len(node.args) == 2
            and not node.keywords
        ):
            _mark_pure_type_expr(node.args[1])

    str_assigns: dict[str, list[ast.AST]] = {}
    for node in all_nodes:
        if isinstance(node, ast.Assign):
            for tgt in node.targets:
                if isinstance(tgt, ast.Name):
                    str_assigns.setdefault(tgt.id, []).append(node.value)
        elif (
            isinstance(node, ast.AnnAssign)
            and node.value is not None
            and isinstance(node.target, ast.Name)
        ) or (isinstance(node, ast.NamedExpr) and isinstance(node.target, ast.Name)):
            str_assigns.setdefault(node.target.id, []).append(node.value)

    str_env: dict[str, str] = {}
    str_changed = True
    while str_changed:
        str_changed = False
        for vname, exprs in str_assigns.items():
            if vname in str_env or len(exprs) != 1:
                continue
            folded = _fold_str_expr(exprs[0], str_env)
            if folded is not None:
                str_env[vname] = folded
                str_changed = True

    bytes_env: dict[str, bytes] = {}
    for vname, exprs in str_assigns.items():
        if (
            len(exprs) == 1
            and isinstance(exprs[0], ast.Constant)
            and isinstance(exprs[0].value, bytes)
        ):
            bytes_env[vname] = exprs[0].value

    def _root_imported_module(expr: ast.AST) -> str | None:
        if isinstance(expr, ast.Name) and expr.id in imported_module_aliases:
            return imported_module_aliases[expr.id]
        if isinstance(expr, ast.Attribute):
            return _root_imported_module(expr.value)
        return None

    def _extract_safe_str_tuple(expr: ast.AST) -> tuple[str, ...] | None:
        if not isinstance(expr, (ast.Tuple, ast.List, ast.Set)):
            return None
        out: list[str] = []
        for elt in expr.elts:
            s_val = _fold_str_expr(elt, str_env)
            if (
                s_val is None
                or not s_val
                or "__" in s_val
                or "." in s_val
                or s_val.startswith("_")
                or s_val in _forbidden_dynamic_float_targets
                or s_val in _forbidden_dynamic_import_targets
            ):
                return None
            out.append(s_val)
        return tuple(out) if out else None

    safe_str_tuple_candidates: dict[str, list[tuple[str, ...] | None]] = {}
    for _n in all_nodes:
        if isinstance(_n, ast.Assign):
            val_safe = _extract_safe_str_tuple(_n.value)
            for _t in _n.targets:
                if isinstance(_t, ast.Name):
                    safe_str_tuple_candidates.setdefault(_t.id, []).append(val_safe)
        elif isinstance(_n, ast.AnnAssign) and isinstance(_n.target, ast.Name):
            val_safe = _extract_safe_str_tuple(_n.value) if _n.value is not None else None
            safe_str_tuple_candidates.setdefault(_n.target.id, []).append(val_safe)
    safe_str_tuple_vars: dict[str, tuple[str, ...]] = {
        k: vals[0]
        for k, vals in safe_str_tuple_candidates.items()
        if len(vals) == 1
        and vals[0] is not None
        and k not in other_bound_names
        and k not in param_names
    }

    def _is_var_mutated_in_body(var_name: str, body: Sequence[ast.stmt]) -> bool:
        for stmt in body:
            for sub in ast.walk(stmt):
                if (
                    isinstance(sub, ast.Name)
                    and sub.id == var_name
                    and isinstance(sub.ctx, (ast.Store, ast.Del))
                ):
                    return True
        return False

    def _is_safe_self_loop_getattr(call_node: ast.Call) -> bool:
        if (
            len(call_node.args) < 2
            or any(isinstance(a, ast.Starred) for a in call_node.args)
            or call_node.keywords
        ):
            return False
        if not (isinstance(call_node.args[0], ast.Name) and call_node.args[0].id == "self"):
            return False
        attr_arg = call_node.args[1]
        if not isinstance(attr_arg, ast.Name):
            return False
        attr_var = attr_arg.id
        cur: ast.AST | None = call_node
        while cur is not None:
            if (
                isinstance(cur, ast.For)
                and isinstance(cur.target, ast.Name)
                and cur.target.id == attr_var
            ):
                iter_safe = _extract_safe_str_tuple(cur.iter) is not None or (
                    isinstance(cur.iter, ast.Name) and cur.iter.id in safe_str_tuple_vars
                )
                return bool(iter_safe and not _is_var_mutated_in_body(attr_var, cur.body))
            cur = parent_map.get(id(cur))
        return False

    def _extract_sys_modules_lookup(expr: ast.AST) -> tuple[bool, str | None]:
        if isinstance(expr, ast.Subscript) and _is_sys_modules_expr(expr.value):
            return (True, _fold_str_expr(expr.slice, str_env))
        if (
            isinstance(expr, ast.Call)
            and isinstance(expr.func, ast.Attribute)
            and expr.func.attr in ("get", "pop")
            and _is_sys_modules_expr(expr.func.value)
        ):
            key_val = _fold_str_expr(expr.args[0], str_env) if expr.args else None
            return (True, key_val)
        return (False, None)

    alias_assign_nodes = [
        n for n in all_nodes if isinstance(n, (ast.Assign, ast.AnnAssign, ast.NamedExpr))
    ]
    changed = True
    while changed:
        changed = False
        for node in alias_assign_nodes:
            val: ast.AST | None = None
            targets: list[ast.AST] = []
            if isinstance(node, ast.Assign):
                val = node.value
                targets = list(node.targets)
            elif (isinstance(node, ast.AnnAssign) and node.value is not None) or isinstance(
                node, ast.NamedExpr
            ):
                val = node.value
                targets = [node.target]
            if val is None:
                continue
            if isinstance(val, ast.Attribute) and val.attr in ("sys", "_sys"):
                for tgt in targets:
                    if isinstance(tgt, ast.Name) and tgt.id not in sys_aliases:
                        sys_aliases.add(tgt.id)
                        changed = True
            _rm_val = _root_imported_module(val)
            if _rm_val is not None:
                for tgt in targets:
                    if isinstance(tgt, ast.Name) and tgt.id not in imported_module_aliases:
                        imported_module_aliases[tgt.id] = _rm_val
                        changed = True
            if isinstance(val, ast.Name) and val.id in sys_aliases:
                for tgt in targets:
                    if isinstance(tgt, ast.Name) and tgt.id not in sys_aliases:
                        sys_aliases.add(tgt.id)
                        changed = True
            is_exec_ref = (isinstance(val, ast.Name) and val.id in exec_eval_compile_aliases) or (
                isinstance(val, ast.Attribute)
                and isinstance(val.value, ast.Name)
                and val.value.id in builtins_aliases
                and val.attr in ("eval", "exec", "compile")
            )
            if is_exec_ref:
                for tgt in targets:
                    if isinstance(tgt, ast.Name) and tgt.id not in exec_eval_compile_aliases:
                        exec_eval_compile_aliases.add(tgt.id)
                        changed = True
            is_mc_ref = (isinstance(val, ast.Name) and val.id in methodcaller_aliases) or (
                isinstance(val, ast.Attribute)
                and isinstance(val.value, ast.Name)
                and val.value.id in operator_aliases
                and val.attr == "methodcaller"
            )
            if is_mc_ref:
                for tgt in targets:
                    if isinstance(tgt, ast.Name) and tgt.id not in methodcaller_aliases:
                        methodcaller_aliases.add(tgt.id)
                        changed = True
            if _is_sys_modules_expr(val):
                for tgt in targets:
                    if isinstance(tgt, ast.Name) and tgt.id not in sys_modules_aliases:
                        sys_modules_aliases.add(tgt.id)
                        changed = True
            is_sm_hit, sm_key = _extract_sys_modules_lookup(val)
            if is_sm_hit and sm_key == "builtins":
                for tgt in targets:
                    if isinstance(tgt, ast.Name) and tgt.id not in builtins_aliases:
                        builtins_aliases.add(tgt.id)
                        changed = True
            elif is_sm_hit and (sm_key == "importlib" or (sm_key or "").startswith("importlib.")):
                for tgt in targets:
                    if isinstance(tgt, ast.Name) and tgt.id not in importlib_aliases:
                        importlib_aliases.add(tgt.id)
                        changed = True
            is_fc_ref = (
                isinstance(val, ast.Name)
                and (val.id in ("float", "complex") or val.id in float_or_complex_aliases)
            ) or (
                isinstance(val, ast.Attribute)
                and isinstance(val.value, ast.Name)
                and val.value.id in builtins_aliases
                and val.attr in ("float", "complex")
            )
            if is_fc_ref:
                for tgt in targets:
                    if isinstance(tgt, ast.Name) and tgt.id not in float_or_complex_aliases:
                        float_or_complex_aliases.add(tgt.id)
                        float_violations.append(
                            f"{filename}:{node.lineno}: float/complex alias '{tgt.id}' forbidden"
                        )
                        changed = True
            is_im_ref = (isinstance(val, ast.Name) and val.id in import_module_aliases) or (
                isinstance(val, ast.Attribute)
                and isinstance(val.value, ast.Name)
                and val.value.id in importlib_aliases
                and val.attr == "import_module"
            )
            if is_im_ref:
                for tgt in targets:
                    if isinstance(tgt, ast.Name) and tgt.id not in import_module_aliases:
                        import_module_aliases.add(tgt.id)
                        changed = True
            is_di_ref = (isinstance(val, ast.Name) and val.id in dunder_import_aliases) or (
                isinstance(val, ast.Attribute)
                and isinstance(val.value, ast.Name)
                and val.value.id in builtins_aliases
                and val.attr == "__import__"
            )
            if is_di_ref:
                for tgt in targets:
                    if isinstance(tgt, ast.Name) and tgt.id not in dunder_import_aliases:
                        dunder_import_aliases.add(tgt.id)
                        changed = True
            if isinstance(val, ast.Name) and val.id in builtins_aliases:
                for tgt in targets:
                    if isinstance(tgt, ast.Name) and tgt.id not in builtins_aliases:
                        builtins_aliases.add(tgt.id)
                        changed = True
            if isinstance(val, ast.Name) and val.id in importlib_aliases:
                for tgt in targets:
                    if isinstance(tgt, ast.Name) and tgt.id not in importlib_aliases:
                        importlib_aliases.add(tgt.id)
                        changed = True
            if isinstance(val, ast.Name) and val.id in operator_aliases:
                for tgt in targets:
                    if isinstance(tgt, ast.Name) and tgt.id not in operator_aliases:
                        operator_aliases.add(tgt.id)
                        changed = True
            if isinstance(val, ast.Name) and val.id in logging_aliases:
                for tgt in targets:
                    if isinstance(tgt, ast.Name) and tgt.id not in logging_aliases:
                        logging_aliases.add(tgt.id)
                        changed = True
            if isinstance(val, ast.Name) and val.id in enum_mod_aliases:
                for tgt in targets:
                    if isinstance(tgt, ast.Name) and tgt.id not in enum_mod_aliases:
                        enum_mod_aliases.add(tgt.id)
                        changed = True
            if isinstance(val, ast.Name) and val.id in secrets_mod_aliases:
                for tgt in targets:
                    if isinstance(tgt, ast.Name) and tgt.id not in secrets_mod_aliases:
                        secrets_mod_aliases.add(tgt.id)
                        changed = True
            is_sr_ctor_ref = (
                isinstance(val, ast.Name) and val.id in system_random_ctor_aliases
            ) or (
                isinstance(val, ast.Attribute)
                and isinstance(val.value, ast.Name)
                and val.value.id in secrets_mod_aliases
                and val.attr == "SystemRandom"
            )
            if is_sr_ctor_ref:
                for tgt in targets:
                    if isinstance(tgt, ast.Name) and tgt.id not in system_random_ctor_aliases:
                        system_random_ctor_aliases.add(tgt.id)
                        changed = True
            is_sr_inst_ref = (
                isinstance(val, ast.Name) and val.id in system_random_inst_aliases
            ) or (
                isinstance(val, ast.Call)
                and (
                    (isinstance(val.func, ast.Name) and val.func.id in system_random_ctor_aliases)
                    or (
                        isinstance(val.func, ast.Attribute)
                        and isinstance(val.func.value, ast.Name)
                        and val.func.value.id in secrets_mod_aliases
                        and val.func.attr == "SystemRandom"
                    )
                )
            )
            if is_sr_inst_ref:
                for tgt in targets:
                    if isinstance(tgt, ast.Name) and tgt.id not in system_random_inst_aliases:
                        system_random_inst_aliases.add(tgt.id)
                        changed = True
            is_mv_ref = (isinstance(val, ast.Name) and val.id in memoryview_aliases) or (
                isinstance(val, ast.Attribute)
                and val.attr == "memoryview"
                and (
                    (isinstance(val.value, ast.Name) and val.value.id in builtins_aliases)
                    or _root_imported_module(val.value) is not None
                )
            )
            if is_mv_ref:
                for tgt in targets:
                    if isinstance(tgt, ast.Name) and tgt.id not in memoryview_aliases:
                        memoryview_aliases.add(tgt.id)
                        msg = f"{filename}:{node.lineno}: forbidden memoryview alias '{tgt.id}'"
                        float_violations.append(msg)
                        sut_import_violations.append(msg)
                        changed = True
            if isinstance(val, ast.Name) and val.id in math_aliases:
                for tgt in targets:
                    if isinstance(tgt, ast.Name) and tgt.id not in math_aliases:
                        math_aliases.add(tgt.id)
                        changed = True
            if isinstance(val, ast.Name) and val.id in time_aliases:
                for tgt in targets:
                    if isinstance(tgt, ast.Name) and tgt.id not in time_aliases:
                        time_aliases.add(tgt.id)
                        changed = True
            is_time_fn_ref = (
                isinstance(val, ast.Name) and val.id in forbidden_time_func_aliases
            ) or (
                isinstance(val, ast.Attribute)
                and isinstance(val.value, ast.Name)
                and val.value.id in time_aliases
                and val.attr in _FORBIDDEN_TIME_FLOAT_FUNCS
            )
            if is_time_fn_ref:
                for tgt in targets:
                    if isinstance(tgt, ast.Name) and tgt.id not in forbidden_time_func_aliases:
                        forbidden_time_func_aliases.add(tgt.id)
                        changed = True
            if isinstance(val, ast.Name) and val.id in json_mod_aliases:
                for tgt in targets:
                    if isinstance(tgt, ast.Name) and tgt.id not in json_mod_aliases:
                        json_mod_aliases.add(tgt.id)
                        changed = True
            is_json_load_ref = (isinstance(val, ast.Name) and val.id in json_load_func_aliases) or (
                isinstance(val, ast.Attribute)
                and isinstance(val.value, ast.Name)
                and val.value.id in json_mod_aliases
                and val.attr in _JSON_LOAD_FUNCS
            )
            if is_json_load_ref:
                for tgt in targets:
                    if isinstance(tgt, ast.Name) and tgt.id not in json_load_func_aliases:
                        json_load_func_aliases.add(tgt.id)
                        changed = True
            if isinstance(val, ast.Name) and val.id in struct_aliases:
                for tgt in targets:
                    if isinstance(tgt, ast.Name) and tgt.id not in struct_aliases:
                        struct_aliases.add(tgt.id)
                        changed = True
            is_su_ref = (isinstance(val, ast.Name) and val.id in struct_unpack_aliases) or (
                isinstance(val, ast.Attribute)
                and isinstance(val.value, ast.Name)
                and val.value.id in struct_aliases
                and val.attr in _STRUCT_UNPACK_FUNCS
            )
            if is_su_ref:
                for tgt in targets:
                    if isinstance(tgt, ast.Name) and tgt.id not in struct_unpack_aliases:
                        struct_unpack_aliases.add(tgt.id)
                        changed = True
            if isinstance(val, ast.Name) and val.id in array_mod_aliases:
                for tgt in targets:
                    if isinstance(tgt, ast.Name) and tgt.id not in array_mod_aliases:
                        array_mod_aliases.add(tgt.id)
                        changed = True
            is_arr_ref = (isinstance(val, ast.Name) and val.id in array_ctor_aliases) or (
                isinstance(val, ast.Attribute)
                and isinstance(val.value, ast.Name)
                and val.value.id in array_mod_aliases
                and val.attr in ("array", "ArrayType")
            )
            if is_arr_ref:
                for tgt in targets:
                    if isinstance(tgt, ast.Name) and tgt.id not in array_ctor_aliases:
                        array_ctor_aliases.add(tgt.id)
                        changed = True
            is_le_ref = (isinstance(val, ast.Name) and val.id in literal_eval_aliases) or (
                isinstance(val, ast.Attribute) and val.attr == "literal_eval"
            )
            if is_le_ref:
                for tgt in targets:
                    if isinstance(tgt, ast.Name) and tgt.id not in literal_eval_aliases:
                        literal_eval_aliases.add(tgt.id)
                        changed = True
            if isinstance(val, ast.Name) and val.id in fractions_mod_aliases:
                for tgt in targets:
                    if isinstance(tgt, ast.Name) and tgt.id not in fractions_mod_aliases:
                        fractions_mod_aliases.add(tgt.id)
                        changed = True
            is_fr_ref = (isinstance(val, ast.Name) and val.id in fraction_ctor_aliases) or (
                isinstance(val, ast.Attribute)
                and isinstance(val.value, ast.Name)
                and val.value.id in fractions_mod_aliases
                and val.attr == "Fraction"
            )
            if is_fr_ref:
                for tgt in targets:
                    if isinstance(tgt, ast.Name) and tgt.id not in fraction_ctor_aliases:
                        fraction_ctor_aliases.add(tgt.id)
                        changed = True
            is_ga_ref = (isinstance(val, ast.Name) and val.id in getattr_aliases) or (
                isinstance(val, ast.Attribute)
                and isinstance(val.value, ast.Name)
                and val.value.id in builtins_aliases
                and val.attr == "getattr"
            )
            if is_ga_ref:
                for tgt in targets:
                    if isinstance(tgt, ast.Name) and tgt.id not in getattr_aliases:
                        getattr_aliases.add(tgt.id)
                        changed = True
            is_vars_ref = (isinstance(val, ast.Name) and val.id in vars_aliases) or (
                isinstance(val, ast.Attribute)
                and isinstance(val.value, ast.Name)
                and val.value.id in builtins_aliases
                and val.attr == "vars"
            )
            if is_vars_ref:
                for tgt in targets:
                    if isinstance(tgt, ast.Name) and tgt.id not in vars_aliases:
                        vars_aliases.add(tgt.id)
                        changed = True
            is_td_ref = (
                isinstance(val, ast.Name) and val.id in forbidden_operator_float_aliases
            ) or (
                isinstance(val, ast.Attribute)
                and isinstance(val.value, ast.Name)
                and val.value.id in operator_aliases
                and val.attr in _FORBIDDEN_OPERATOR_FLOAT_FUNCS
            )
            if is_td_ref:
                for tgt in targets:
                    if isinstance(tgt, ast.Name) and tgt.id not in forbidden_operator_float_aliases:
                        forbidden_operator_float_aliases.add(tgt.id)
                        changed = True
            is_pow_ref = (isinstance(val, ast.Name) and val.id in pow_aliases) or (
                isinstance(val, ast.Attribute)
                and isinstance(val.value, ast.Name)
                and val.value.id in builtins_aliases
                and val.attr == "pow"
            )
            if is_pow_ref:
                for tgt in targets:
                    if isinstance(tgt, ast.Name) and tgt.id not in pow_aliases:
                        pow_aliases.add(tgt.id)
                        changed = True
            if isinstance(val, ast.Constant) and val.value is None:
                for tgt in targets:
                    if isinstance(tgt, ast.Name) and tgt.id not in none_vars:
                        none_vars.add(tgt.id)
                        changed = True
            is_ag_ref = (isinstance(val, ast.Name) and val.id in attrgetter_aliases) or (
                isinstance(val, ast.Attribute)
                and isinstance(val.value, ast.Name)
                and val.value.id in operator_aliases
                and val.attr == "attrgetter"
            )
            if is_ag_ref:
                for tgt in targets:
                    if isinstance(tgt, ast.Name) and tgt.id not in attrgetter_aliases:
                        attrgetter_aliases.add(tgt.id)
                        changed = True
            is_ig_ref = (isinstance(val, ast.Name) and val.id in itemgetter_aliases) or (
                isinstance(val, ast.Attribute)
                and isinstance(val.value, ast.Name)
                and val.value.id in operator_aliases
                and val.attr == "itemgetter"
            )
            if is_ig_ref:
                for tgt in targets:
                    if isinstance(tgt, ast.Name) and tgt.id not in itemgetter_aliases:
                        itemgetter_aliases.add(tgt.id)
                        changed = True
            is_il_loader_ref = (
                isinstance(val, ast.Name) and val.id in importlib_loader_aliases
            ) or (
                isinstance(val, ast.Attribute)
                and isinstance(val.value, ast.Name)
                and val.value.id in importlib_aliases
                and val.attr in _forbidden_importlib_submods
            )
            if is_il_loader_ref:
                for tgt in targets:
                    if isinstance(tgt, ast.Name) and tgt.id not in importlib_loader_aliases:
                        importlib_loader_aliases.add(tgt.id)
                        changed = True

    allowed_type_name_ids = annotation_node_ids | typecheck_node_ids

    def _is_direct_unshadowed_sys_modules_ref(expr: ast.AST) -> bool:
        return (
            isinstance(expr, ast.Attribute)
            and isinstance(expr.value, ast.Name)
            and expr.value.id in sys_aliases
            and expr.value.id not in sys_non_import_bindings
            and expr.attr == "modules"
        ) or (
            isinstance(expr, ast.Name)
            and expr.id in sys_modules_aliases
            and expr.id not in sys_modules_non_import_bindings
        )

    benign_sys_modules_nodes: set[int] = set()
    for node in all_nodes:
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "keys"
            and not node.args
            and not node.keywords
            and _is_direct_unshadowed_sys_modules_ref(node.func.value)
        ):
            par = parent_map.get(id(node))
            is_iter = (
                isinstance(par, (ast.For, ast.AsyncFor, ast.comprehension)) and par.iter is node
            )
            is_consumer = (
                isinstance(par, ast.Call)
                and isinstance(par.func, ast.Name)
                and par.func.id in _sys_modules_keys_consumers
                and par.func.id not in shadowed_names
                and len(par.args) == 1
                and par.args[0] is node
                and not par.keywords
            )
            if is_iter or is_consumer:
                benign_sys_modules_nodes.add(id(node.func.value))
        elif isinstance(
            node, (ast.For, ast.AsyncFor, ast.comprehension)
        ) and _is_direct_unshadowed_sys_modules_ref(node.iter):
            benign_sys_modules_nodes.add(id(node.iter))

    def _is_verified_interval_rtruediv_delegation(attr_node: ast.Attribute) -> bool:
        if Path(filename).name != "interval_and_evalue.py" or attr_node.attr != "__truediv__":
            return False
        recv = attr_node.value
        if not (
            isinstance(recv, ast.Call)
            and isinstance(recv.func, ast.Attribute)
            and isinstance(recv.func.value, ast.Name)
            and recv.func.value.id == "self"
            and recv.func.attr == "_coerce_other"
            and len(recv.args) == 1
            and not recv.keywords
        ):
            return False
        par = parent_map.get(id(attr_node))
        if not (
            isinstance(par, ast.Call)
            and par.func is attr_node
            and len(par.args) == 1
            and isinstance(par.args[0], ast.Name)
            and par.args[0].id == "self"
            and not par.keywords
        ):
            return False
        enc_fn = parent_map.get(id(par))
        while enc_fn is not None and not isinstance(enc_fn, ast.FunctionDef):
            enc_fn = parent_map.get(id(enc_fn))
        if enc_fn is None or enc_fn.name != "__rtruediv__":
            return False
        enc_cls = parent_map.get(id(enc_fn))
        return isinstance(enc_cls, ast.ClassDef) and enc_cls.name == "DecimalInterval"

    int_assigns: dict[str, list[ast.AST]] = {}
    int_non_const_bindings: set[str] = set()
    for node in all_nodes:
        if isinstance(node, ast.Assign):
            for tgt in node.targets:
                if isinstance(tgt, ast.Name):
                    int_assigns.setdefault(tgt.id, []).append(node.value)
                else:
                    for sub in ast.walk(tgt):
                        if isinstance(sub, ast.Name):
                            int_non_const_bindings.add(sub.id)
        elif isinstance(node, ast.AnnAssign):
            if isinstance(node.target, ast.Name) and node.value is not None:
                int_assigns.setdefault(node.target.id, []).append(node.value)
            else:
                for sub in ast.walk(node.target):
                    if isinstance(sub, ast.Name):
                        int_non_const_bindings.add(sub.id)
        elif isinstance(node, ast.NamedExpr):
            if isinstance(node.target, ast.Name):
                int_assigns.setdefault(node.target.id, []).append(node.value)
            else:
                for sub in ast.walk(node.target):
                    if isinstance(sub, ast.Name):
                        int_non_const_bindings.add(sub.id)
        elif isinstance(node, ast.AugAssign):
            for sub in ast.walk(node.target):
                if isinstance(sub, ast.Name):
                    int_non_const_bindings.add(sub.id)
        elif isinstance(node, ast.Delete):
            for tgt in node.targets:
                for sub in ast.walk(tgt):
                    if isinstance(sub, ast.Name):
                        int_non_const_bindings.add(sub.id)
        elif isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)):
            for sub in ast.walk(node.target):
                if isinstance(sub, ast.Name):
                    int_non_const_bindings.add(sub.id)
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                if item.optional_vars is not None:
                    for sub in ast.walk(item.optional_vars):
                        if isinstance(sub, ast.Name):
                            int_non_const_bindings.add(sub.id)
        elif isinstance(node, ast.arg):
            int_non_const_bindings.add(node.arg)
        elif (isinstance(node, ast.ExceptHandler) and node.name is not None) or (
            isinstance(node, (ast.MatchAs, ast.MatchStar)) and node.name is not None
        ):
            int_non_const_bindings.add(node.name)
        elif isinstance(node, ast.MatchMapping) and node.rest is not None:
            int_non_const_bindings.add(node.rest)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            int_non_const_bindings.add(node.name)
        elif isinstance(node, ast.Import):
            for al in node.names:
                int_non_const_bindings.add(al.asname or al.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom):
            for al in node.names:
                int_non_const_bindings.add(al.asname or al.name)

    int_env: dict[str, int] = {}

    def _fold_const_int(expr: ast.AST, *, allow_bool: bool = True) -> int | None:
        if isinstance(expr, ast.Constant) and isinstance(expr.value, int):
            if not allow_bool and isinstance(expr.value, bool):
                return None
            return int(expr.value)
        if isinstance(expr, ast.Name) and isinstance(expr.ctx, ast.Load) and expr.id in int_env:
            return int_env[expr.id]
        if isinstance(expr, ast.UnaryOp):
            inner = _fold_const_int(expr.operand, allow_bool=allow_bool)
            if inner is None:
                return None
            if isinstance(expr.op, ast.UAdd):
                return inner
            if isinstance(expr.op, ast.USub):
                return -inner
            if isinstance(expr.op, ast.Invert):
                return ~inner
            return None
        if isinstance(expr, ast.BinOp):
            left = _fold_const_int(expr.left, allow_bool=allow_bool)
            right = _fold_const_int(expr.right, allow_bool=allow_bool)
            if left is None or right is None:
                return None
            if isinstance(expr.op, ast.Add):
                return left + right
            if isinstance(expr.op, ast.Sub):
                return left - right
            if isinstance(expr.op, ast.Mult):
                return left * right
            if isinstance(expr.op, ast.FloorDiv):
                return (left // right) if right != 0 else None
            if isinstance(expr.op, ast.Mod):
                return (left % right) if right != 0 else None
            if isinstance(expr.op, ast.BitOr):
                return left | right
            if isinstance(expr.op, ast.BitAnd):
                return left & right
            if isinstance(expr.op, ast.BitXor):
                return left ^ right
            if isinstance(expr.op, ast.LShift) and 0 <= right <= 1024:
                return left << right
            if isinstance(expr.op, ast.RShift) and 0 <= right <= 1024:
                return left >> right
            if isinstance(expr.op, ast.Pow) and 0 <= right <= 1024 and abs(left) <= 10**6:
                res_i = 1
                base_i = left
                exp_i = right
                while exp_i > 0:
                    if exp_i & 1:
                        res_i *= base_i
                    base_i *= base_i
                    exp_i >>= 1
                return res_i
        return None

    int_changed = True
    while int_changed:
        int_changed = False
        for vname, exprs in int_assigns.items():
            if vname in int_env or vname in int_non_const_bindings or len(exprs) != 1:
                continue
            folded_i = _fold_const_int(exprs[0], allow_bool=False)
            if folded_i is not None:
                int_env[vname] = folded_i
                int_changed = True

    safe_kw_by_scope, dict_shadowed = _collect_safe_kw_dict_vars_by_scope(
        tree, parent_map, all_nodes=all_nodes
    )

    _SCOPE_NODE_TYPES: tuple[type[ast.AST], ...] = (
        ast.FunctionDef,
        ast.AsyncFunctionDef,
        ast.Lambda,
        ast.ClassDef,
    )

    _mod_scope_id = id(tree)
    # Precompute enclosing scope id (including comprehensions) & parent scope chain in O(N).
    _COMP_SCOPE_TYPES: tuple[type[ast.AST], ...] = (
        ast.ListComp,
        ast.SetComp,
        ast.DictComp,
        ast.GeneratorExp,
    )
    _scope_id_cache: dict[int, int] = {_mod_scope_id: _mod_scope_id}
    _parent_scope_by_id: dict[int, int] = {}
    _scope_stack: list[tuple[ast.AST, int]] = [(tree, _mod_scope_id)]
    while _scope_stack:
        _cur_n, _cur_sid = _scope_stack.pop()
        if isinstance(
            _cur_n,
            (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.Module, *_COMP_SCOPE_TYPES),
        ):
            _next_sid = id(_cur_n)
            if _next_sid != _cur_sid:
                _parent_scope_by_id[_next_sid] = _cur_sid
        else:
            _next_sid = _cur_sid
        _scope_id_cache[id(_cur_n)] = _cur_sid
        for _ch in ast.iter_child_nodes(_cur_n):
            _scope_stack.append((_ch, _next_sid))

    def _enclosing_scope_id(node: ast.AST) -> int:
        return _scope_id_cache.get(id(node), _mod_scope_id)

    # Precompute fn_returns (O(N) once, instead of ast.walk(fdef) on every fixed-point iteration).
    _fn_returns: dict[str, list[ast.Return]] = {}
    for _n in all_nodes:
        if isinstance(_n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            _fn_returns[_n.name] = [
                _sub
                for _sub in ast.walk(_n)
                if isinstance(_sub, ast.Return) and _sub.value is not None
            ]

    def _is_name_rebound_or_deleted(fn_node: ast.FunctionDef, target_name: str) -> bool:
        for stmt in fn_node.body:
            for sub in ast.walk(stmt):
                if (
                    isinstance(sub, ast.Name)
                    and sub.id == target_name
                    and isinstance(sub.ctx, (ast.Store, ast.Del))
                ):
                    return True
                if (
                    isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
                    and sub.name == target_name
                ):
                    return True
                if isinstance(sub, ast.ExceptHandler) and sub.name == target_name:
                    return True
                if isinstance(sub, (ast.MatchAs, ast.MatchStar)) and sub.name == target_name:
                    return True
                if isinstance(sub, ast.MatchMapping) and sub.rest == target_name:
                    return True
                if isinstance(sub, ast.arg) and sub.arg == target_name:
                    return True
                if isinstance(sub, ast.Import) and any(
                    (al.asname or al.name.split(".")[0]) == target_name for al in sub.names
                ):
                    return True
                if isinstance(sub, ast.ImportFrom) and any(
                    (al.asname or al.name) == target_name for al in sub.names
                ):
                    return True
        return False

    def _is_frozen_dataclass_decorator(dec: ast.AST) -> bool:
        if not isinstance(dec, ast.Call):
            return False
        fn = dec.func
        is_dc = (
            isinstance(fn, ast.Name)
            and fn.id in dataclass_aliases
            and fn.id not in non_import_dataclass_bindings
        ) or (
            isinstance(fn, ast.Attribute)
            and fn.attr == "dataclass"
            and isinstance(fn.value, ast.Name)
            and fn.value.id in dataclasses_mod_aliases
            and fn.value.id not in non_import_dataclass_bindings
        )
        if not is_dc or any(kw.arg is None for kw in dec.keywords):
            return False
        return any(
            kw.arg == "frozen" and isinstance(kw.value, ast.Constant) and kw.value.value is True
            for kw in dec.keywords
        )

    def _is_verified_dataclass_decorator(dec: ast.AST) -> bool:
        return _is_frozen_dataclass_decorator(dec)

    # Scope-aware Decimal / Path / int / Fraction static type propagation.
    _mod_scope_id = id(tree)
    _dec_type_aliases: set[str] = {"Decimal", "DecimalInterval"}
    _dec_seq_type_aliases: set[str] = set()
    _path_type_aliases: set[str] = {
        "Path",
        "PurePath",
        "PosixPath",
        "WindowsPath",
        "PurePosixPath",
        "PureWindowsPath",
    }
    _known_dec_import_funcs: frozenset[str] = frozenset(
        {
            "Decimal",
            "to_decimal",
            "strict_decimal",
            "convert_quantity",
            "DecimalInterval",
            "q2",
            "q3",
            "q4",
            "q6",
            "round_floor",
            "round_ceiling",
        }
    )
    _known_dec_import_consts: frozenset[str] = frozenset(
        {
            "ZERO",
            "ONE",
            "TWO",
            "THREE",
            "FOUR",
            "FIVE",
            "SIX",
            "EIGHT",
            "TEN",
            "TWELVE",
            "HALF",
            "HUNDRED",
            "THOUSAND",
            "PI_DEC",
        }
    )

    def _ann_is_scalar_dec(ann: ast.AST | None) -> bool:
        if ann is None or decimal_shadowed:
            return False
        if isinstance(ann, ast.Name):
            return ann.id in _dec_type_aliases
        if isinstance(ann, ast.Attribute):
            return (
                isinstance(ann.value, ast.Name)
                and ann.value.id == "decimal"
                and ann.attr == "Decimal"
            ) or ann.attr == "DecimalInterval"
        if isinstance(ann, ast.BinOp) and isinstance(ann.op, ast.BitOr):
            l_none = isinstance(ann.left, ast.Constant) and ann.left.value is None
            r_none = isinstance(ann.right, ast.Constant) and ann.right.value is None
            if l_none:
                return _ann_is_scalar_dec(ann.right)
            if r_none:
                return _ann_is_scalar_dec(ann.left)
            return _ann_is_scalar_dec(ann.left) and _ann_is_scalar_dec(ann.right)
        return False

    def _ann_is_dec_container(ann: ast.AST | None) -> bool:
        if ann is None or decimal_shadowed:
            return False
        if isinstance(ann, ast.Name):
            return ann.id in _dec_seq_type_aliases
        if (
            isinstance(ann, ast.Subscript)
            and isinstance(ann.value, ast.Name)
            and ann.value.id
            in ("list", "tuple", "set", "frozenset", "Sequence", "Iterable", "Iterator")
        ):
            sl = ann.slice
            if isinstance(sl, ast.Tuple):
                elts = [
                    e for e in sl.elts if not (isinstance(e, ast.Constant) and e.value is Ellipsis)
                ]
                return bool(elts) and all(
                    _ann_is_scalar_dec(e) or _ann_is_dec_container(e) for e in elts
                )
            return _ann_is_scalar_dec(sl) or _ann_is_dec_container(sl)
        if (
            isinstance(ann, ast.Subscript)
            and isinstance(ann.value, ast.Name)
            and ann.value.id in ("dict", "Mapping", "MutableMapping")
            and isinstance(ann.slice, ast.Tuple)
            and len(ann.slice.elts) == 2
        ):
            return _ann_is_scalar_dec(ann.slice.elts[1]) or _ann_is_dec_container(ann.slice.elts[1])
        if isinstance(ann, ast.BinOp) and isinstance(ann.op, ast.BitOr):
            l_none = isinstance(ann.left, ast.Constant) and ann.left.value is None
            r_none = isinstance(ann.right, ast.Constant) and ann.right.value is None
            if l_none:
                return _ann_is_dec_container(ann.right)
            if r_none:
                return _ann_is_dec_container(ann.left)
        return False

    def _ann_is_scalar_path(ann: ast.AST | None) -> bool:
        if ann is None or path_shadowed:
            return False
        if isinstance(ann, ast.Name):
            return ann.id in _path_type_aliases
        if isinstance(ann, ast.Attribute):
            return (
                isinstance(ann.value, ast.Name)
                and ann.value.id == "pathlib"
                and ann.attr in _path_type_aliases
            )
        if isinstance(ann, ast.BinOp) and isinstance(ann.op, ast.BitOr):
            l_none = isinstance(ann.left, ast.Constant) and ann.left.value is None
            r_none = isinstance(ann.right, ast.Constant) and ann.right.value is None
            if l_none:
                return _ann_is_scalar_path(ann.right)
            if r_none:
                return _ann_is_scalar_path(ann.left)
            return _ann_is_scalar_path(ann.left) and _ann_is_scalar_path(ann.right)
        return False

    for _st in tree.body:
        if (
            isinstance(_st, ast.Assign)
            and len(_st.targets) == 1
            and isinstance(_st.targets[0], ast.Name)
        ):
            if _ann_is_dec_container(_st.value):
                _dec_seq_type_aliases.add(_st.targets[0].id)
            elif _ann_is_scalar_dec(_st.value):
                _dec_type_aliases.add(_st.targets[0].id)
        elif type_alias_cls is not None and isinstance(_st, type_alias_cls):
            if _ann_is_dec_container(_st.value):
                _dec_seq_type_aliases.add(_st.name.id)
            elif _ann_is_scalar_dec(_st.value):
                _dec_type_aliases.add(_st.name.id)

    dec_funcs: set[str] = (
        set()
        if decimal_shadowed
        else {"Decimal", "to_decimal", "strict_decimal", "DecimalInterval"}
    )
    dec_seq_funcs: set[str] = set()
    dec_tuple_funcs: dict[str, set[int]] = {}
    dec_tuple_seq_funcs: dict[str, set[int]] = {}
    dec_dict_key_funcs: dict[str, set[str]] = {}
    dec_seq_dict_key_funcs: dict[str, set[str]] = {}
    path_funcs: set[str] = set() if path_shadowed else set(_path_type_aliases)
    all_defined_classes: set[str] = {n.name for n in all_nodes if isinstance(n, ast.ClassDef)}
    class_dec_attrs: dict[str, set[str]] = {}
    class_path_attrs: dict[str, set[str]] = {}
    class_field_class: dict[str, dict[str, str]] = {}
    dec_seq_attrs: set[str] = {"extracted_eigenvalues", "extracted_stresses"}
    argparse_path_attrs: set[str] = set()
    argparse_ns_vars_by_scope: dict[int, set[str]] = {_mod_scope_id: set()}
    fn_return_class: dict[str, str] = {}
    enclosing_class_by_scope: dict[int, str] = {}
    container_elem_class_by_scope: dict[int, dict[str, str]] = {_mod_scope_id: {}}
    var_class_by_scope: dict[int, dict[str, str]] = {_mod_scope_id: {}}
    fn_defs: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}

    # Per-scope variable sets: (scope_id) -> set[str]
    decimal_vars_by_scope: dict[int, set[str]] = {_mod_scope_id: set()}
    runtime_decimal_vars_by_scope: dict[int, set[str]] = {_mod_scope_id: set()}
    dec_seq_vars_by_scope: dict[int, set[str]] = {_mod_scope_id: set()}
    path_vars_by_scope: dict[int, set[str]] = {_mod_scope_id: set()}
    var_dec_dict_keys_by_scope: dict[int, dict[str, set[str]]] = {_mod_scope_id: {}}
    var_dec_seq_dict_keys_by_scope: dict[int, dict[str, set[str]]] = {_mod_scope_id: {}}
    decimal_vars: set[str] = set()
    int_init_vars: set[str] = set()
    int_seq_vars: set[str] = set()
    fraction_vars: set[str] = set()
    fraction_container_vars: set[str] = set()

    def _scope_has_name(by_scope: Mapping[int, set[str]], name: str, scope_id: int) -> bool:
        cur: int | None = scope_id
        seen_s: set[int] = set()
        while cur is not None and cur not in seen_s:
            seen_s.add(cur)
            if name in by_scope.get(cur, ()):
                return True
            if name in local_bound_by_scope.get(cur, ()):
                return False
            cur = _parent_scope_by_id.get(cur)
        return False

    def _scope_get_map(by_scope: Mapping[int, Mapping[str, Any]], name: str, scope_id: int) -> Any:
        cur: int | None = scope_id
        seen_s: set[int] = set()
        while cur is not None and cur not in seen_s:
            seen_s.add(cur)
            m = by_scope.get(cur)
            if m is not None and name in m:
                return m[name]
            if name in local_bound_by_scope.get(cur, ()):
                return None
            cur = _parent_scope_by_id.get(cur)
        return None

    def _scope_get_dict_keys(name: str, scope_id: int) -> set[str] | None:
        return _scope_get_map(var_dec_dict_keys_by_scope, name, scope_id)

    def _scope_get_seq_dict_keys(name: str, scope_id: int) -> set[str] | None:
        return _scope_get_map(var_dec_seq_dict_keys_by_scope, name, scope_id)

    def _scope_add(by_scope: dict[int, set[str]], scope_id: int, name: str) -> bool:
        s = by_scope.setdefault(scope_id, set())
        if name not in s:
            s.add(name)
            return True
        return False

    def _extract_known_class_name(ann: ast.AST | None, known: Mapping[str, Any]) -> str | None:
        if ann is None:
            return None
        if isinstance(ann, ast.Name) and ann.id in known:
            return ann.id
        if isinstance(ann, ast.BinOp) and isinstance(ann.op, ast.BitOr):
            l_none = isinstance(ann.left, ast.Constant) and ann.left.value is None
            r_none = isinstance(ann.right, ast.Constant) and ann.right.value is None
            if l_none:
                return _extract_known_class_name(ann.right, known)
            if r_none:
                return _extract_known_class_name(ann.left, known)
        return None

    def _extract_container_elem_class(ann: ast.AST | None, known: Mapping[str, Any]) -> str | None:
        if not isinstance(ann, ast.Subscript) or not isinstance(ann.value, ast.Name):
            return None
        if ann.value.id in ("dict", "Mapping", "MutableMapping"):
            if isinstance(ann.slice, ast.Tuple) and len(ann.slice.elts) == 2:
                return _extract_known_class_name(ann.slice.elts[1], known)
        elif ann.value.id in ("list", "tuple", "set", "frozenset", "Sequence", "Iterable"):
            if isinstance(ann.slice, ast.Tuple) and ann.slice.elts:
                c0 = _extract_known_class_name(ann.slice.elts[0], known)
                if c0 is not None and all(
                    (isinstance(e, ast.Constant) and e.value is Ellipsis)
                    or _extract_known_class_name(e, known) == c0
                    for e in ann.slice.elts
                ):
                    return c0
            else:
                return _extract_known_class_name(ann.slice, known)
        return None

    local_bound_by_scope: dict[int, set[str]] = {}
    for _n in all_nodes:
        if isinstance(_n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            sid = id(_n)
            lb = local_bound_by_scope.setdefault(sid, set())
            for a in (
                list(_n.args.posonlyargs)
                + list(_n.args.args)
                + list(_n.args.kwonlyargs)
                + ([_n.args.vararg] if _n.args.vararg else [])
                + ([_n.args.kwarg] if _n.args.kwarg else [])
            ):
                lb.add(a.arg)
        elif isinstance(_n, ast.Name) and isinstance(_n.ctx, (ast.Store, ast.Del)):
            _nsid_lb = _enclosing_scope_id(_n)
            local_bound_by_scope.setdefault(_nsid_lb, set()).add(_n.id)
        elif (isinstance(_n, ast.ExceptHandler) and _n.name is not None) or (
            isinstance(_n, (ast.MatchAs, ast.MatchStar)) and _n.name is not None
        ):
            local_bound_by_scope.setdefault(_enclosing_scope_id(_n), set()).add(_n.name)
        elif isinstance(_n, ast.MatchMapping) and _n.rest is not None:
            local_bound_by_scope.setdefault(_enclosing_scope_id(_n), set()).add(_n.rest)

    def _resolve_expr_class(expr: ast.AST, scope_id: int) -> str | None:
        if isinstance(expr, ast.Name):
            if expr.id == "self":
                cur_sc: int | None = scope_id
                seen_sc: set[int] = set()
                while cur_sc is not None and cur_sc not in seen_sc:
                    seen_sc.add(cur_sc)
                    if cur_sc in enclosing_class_by_scope:
                        return enclosing_class_by_scope[cur_sc]
                    cur_sc = _parent_scope_by_id.get(cur_sc)
            return _scope_get_map(var_class_by_scope, expr.id, scope_id)
        if isinstance(expr, ast.Attribute):
            _base_cls = _resolve_expr_class(expr.value, scope_id)
            return class_field_class.get(_base_cls, {}).get(expr.attr) if _base_cls else None
        if isinstance(expr, ast.Call):
            if isinstance(expr.func, ast.Name):
                if expr.func.id in all_defined_classes:
                    return expr.func.id
                return fn_return_class.get(expr.func.id)
            if (
                isinstance(expr.func, ast.Attribute)
                and expr.func.attr == "get"
                and isinstance(expr.func.value, ast.Name)
            ):
                return _scope_get_map(container_elem_class_by_scope, expr.func.value.id, scope_id)
        if isinstance(expr, ast.Subscript) and isinstance(expr.value, ast.Name):
            return _scope_get_map(container_elem_class_by_scope, expr.value.id, scope_id)
        if isinstance(expr, ast.IfExp):
            _b_none = isinstance(expr.body, ast.Constant) and expr.body.value is None
            _o_none = isinstance(expr.orelse, ast.Constant) and expr.orelse.value is None
            if _b_none and not _o_none:
                return _resolve_expr_class(expr.orelse, scope_id)
            if _o_none and not _b_none:
                return _resolve_expr_class(expr.body, scope_id)
            _bc = _resolve_expr_class(expr.body, scope_id)
            return (
                _bc
                if _bc is not None and _bc == _resolve_expr_class(expr.orelse, scope_id)
                else None
            )
        return None

    def _unwrap_sub_base(expr: ast.AST) -> ast.AST:
        cur = expr
        while isinstance(cur, ast.Subscript):
            cur = cur.value
        return cur

    def _is_known_decimal_expr(
        expr: ast.AST,
        scope_id: int | None = None,
        extra_dec_vars: frozenset[str] = frozenset(),
        *,
        runtime_only: bool = False,
    ) -> bool:
        if decimal_shadowed:
            return False
        sid = _enclosing_scope_id(expr) if scope_id is None else scope_id
        vmap = runtime_decimal_vars_by_scope if runtime_only else decimal_vars_by_scope
        if isinstance(expr, ast.Name):
            if expr.id in extra_dec_vars:
                return True
            if _scope_has_name(vmap, expr.id, sid):
                return True
            return (
                expr.id in _known_dec_import_consts
                and expr.id not in local_bound_by_scope.get(sid, ())
                and (expr.id in ("ZERO", "ONE") or _scope_has_name(vmap, expr.id, _mod_scope_id))
            )
        if not runtime_only and isinstance(expr, ast.Attribute):
            _rc = _resolve_expr_class(expr.value, sid)
            return _rc is not None and expr.attr in class_dec_attrs.get(_rc, ())
        if not runtime_only and isinstance(expr, ast.Subscript):
            cur = _unwrap_sub_base(expr)
            if isinstance(cur, ast.Name) and _scope_has_name(dec_seq_vars_by_scope, cur.id, sid):
                return True
            if isinstance(cur, ast.Attribute) and cur.attr in dec_seq_attrs:
                return True
            if (
                isinstance(cur, ast.Call)
                and isinstance(cur.func, ast.Name)
                and cur.func.id in dec_seq_funcs
            ):
                return True
            if (
                isinstance(expr.value, ast.Name)
                and isinstance(expr.slice, ast.Constant)
                and isinstance(expr.slice.value, str)
            ):
                dk = _scope_get_dict_keys(expr.value.id, sid)
                if dk is not None and expr.slice.value in dk:
                    return True
            return _is_dec_seq_expr(expr.value, sid, extra_dec_vars)
        if isinstance(expr, ast.Call):
            fn = expr.func
            if isinstance(fn, ast.Name):
                if runtime_only:
                    if fn.id in ("Decimal", "to_decimal", "strict_decimal"):
                        return True
                elif fn.id in dec_funcs:
                    return True
                if fn.id == "abs" and len(expr.args) == 1:
                    return _is_known_decimal_expr(
                        expr.args[0], sid, extra_dec_vars, runtime_only=runtime_only
                    )
                if fn.id == "round":
                    has_ndigits = len(expr.args) >= 2 or any(
                        kw.arg == "ndigits"
                        and not (isinstance(kw.value, ast.Constant) and kw.value.value is None)
                        for kw in expr.keywords
                    )
                    return (
                        has_ndigits
                        and bool(expr.args)
                        and _is_known_decimal_expr(
                            expr.args[0], sid, extra_dec_vars, runtime_only=runtime_only
                        )
                    )
                if fn.id in ("min", "max"):
                    if len(expr.args) == 1:
                        return not runtime_only and _is_dec_seq_expr(
                            expr.args[0], sid, extra_dec_vars
                        )
                    return bool(expr.args) and all(
                        _is_known_decimal_expr(a, sid, extra_dec_vars, runtime_only=runtime_only)
                        for a in expr.args
                    )
                if fn.id == "sum" and expr.args:
                    if len(expr.args) >= 2 and _is_known_decimal_expr(
                        expr.args[1], sid, extra_dec_vars, runtime_only=runtime_only
                    ):
                        return True
                    if any(
                        kw.arg == "start"
                        and _is_known_decimal_expr(
                            kw.value, sid, extra_dec_vars, runtime_only=runtime_only
                        )
                        for kw in expr.keywords
                    ):
                        return True
                    return not runtime_only and _is_dec_seq_expr(expr.args[0], sid, extra_dec_vars)
            if isinstance(fn, ast.Attribute):
                if (
                    isinstance(fn.value, ast.Name)
                    and fn.value.id == "decimal"
                    and fn.attr == "Decimal"
                ):
                    return True
                if not runtime_only and fn.attr in dec_funcs:
                    return True
                if fn.attr in (
                    "quantize",
                    "sqrt",
                    "exp",
                    "ln",
                    "log10",
                    "copy_abs",
                    "copy_negate",
                    "normalize",
                ):
                    return _is_known_decimal_expr(
                        fn.value, sid, extra_dec_vars, runtime_only=runtime_only
                    )
                if (
                    not runtime_only
                    and fn.attr == "get"
                    and isinstance(fn.value, ast.Name)
                    and _scope_has_name(dec_seq_vars_by_scope, fn.value.id, sid)
                ):
                    return True
        if isinstance(expr, ast.UnaryOp) and isinstance(expr.op, (ast.UAdd, ast.USub)):
            return _is_known_decimal_expr(
                expr.operand, sid, extra_dec_vars, runtime_only=runtime_only
            )
        if isinstance(expr, ast.BinOp):
            if runtime_only:
                if isinstance(expr.op, ast.Pow):
                    return _is_known_decimal_expr(expr.left, sid, extra_dec_vars, runtime_only=True)
                if isinstance(
                    expr.op, (ast.Add, ast.Sub, ast.Mult, ast.Div, ast.FloorDiv, ast.Mod)
                ):
                    if _is_fraction_expr(expr.left) or _is_fraction_expr(expr.right):
                        return False
                    l_rt = _is_known_decimal_expr(expr.left, sid, extra_dec_vars, runtime_only=True)
                    r_rt = _is_known_decimal_expr(
                        expr.right, sid, extra_dec_vars, runtime_only=True
                    )
                    return (
                        l_rt
                        and (
                            r_rt
                            or _is_known_decimal_expr(
                                expr.right, sid, extra_dec_vars, runtime_only=False
                            )
                            or _is_int_like_expr(expr.right)
                        )
                    ) or (
                        r_rt
                        and (
                            _is_known_decimal_expr(
                                expr.left, sid, extra_dec_vars, runtime_only=False
                            )
                            or _is_int_like_expr(expr.left)
                        )
                    )
                return False
            return _is_known_decimal_expr(
                expr.left, sid, extra_dec_vars, runtime_only=False
            ) or _is_known_decimal_expr(expr.right, sid, extra_dec_vars, runtime_only=False)
        if isinstance(expr, ast.IfExp):
            if not runtime_only:
                _b_none = isinstance(expr.body, ast.Constant) and expr.body.value is None
                _o_none = isinstance(expr.orelse, ast.Constant) and expr.orelse.value is None
                if _b_none and not _o_none:
                    return _is_known_decimal_expr(
                        expr.orelse, sid, extra_dec_vars, runtime_only=False
                    )
                if _o_none and not _b_none:
                    return _is_known_decimal_expr(
                        expr.body, sid, extra_dec_vars, runtime_only=False
                    )
            return _is_known_decimal_expr(
                expr.body, sid, extra_dec_vars, runtime_only=runtime_only
            ) and _is_known_decimal_expr(
                expr.orelse, sid, extra_dec_vars, runtime_only=runtime_only
            )
        return False

    def _is_dec_tuple_seq_expr(expr: ast.AST, scope_id: int) -> bool:
        """Return True for list/tuple of ``(int, Decimal)`` pairs (e.g. mode sweep tables)."""
        if isinstance(expr, ast.Name):
            return _scope_has_name(dec_pair_seq_vars_by_scope, expr.id, scope_id)
        if (
            isinstance(expr, ast.Call)
            and isinstance(expr.func, ast.Name)
            and expr.func.id in ("sorted", "list", "tuple", "reversed")
            and expr.args
        ):
            return _is_dec_tuple_seq_expr(expr.args[0], scope_id)
        if isinstance(expr, (ast.List, ast.Tuple)):
            return bool(expr.elts) and all(
                isinstance(e, (ast.List, ast.Tuple))
                and len(e.elts) == 2
                and _is_known_decimal_expr(e.elts[1], scope_id)
                for e in expr.elts
            )
        return bool(
            isinstance(expr, ast.Call)
            and isinstance(expr.func, ast.Name)
            and expr.func.id in dec_pair_seq_funcs
        )

    dec_pair_seq_funcs: set[str] = set()
    dec_pair_seq_vars_by_scope: dict[int, set[str]] = {_mod_scope_id: set()}
    var_dec_tuple_pos_by_scope: dict[int, dict[str, set[int]]] = {_mod_scope_id: {}}

    def _is_dec_seq_expr(
        expr: ast.AST,
        scope_id: int | None = None,
        extra_dec_vars: frozenset[str] = frozenset(),
    ) -> bool:
        if decimal_shadowed:
            return False
        sid = _enclosing_scope_id(expr) if scope_id is None else scope_id
        if isinstance(expr, ast.Name):
            return _scope_has_name(dec_seq_vars_by_scope, expr.id, sid) or expr.id in extra_dec_vars
        if isinstance(expr, ast.Attribute):
            return expr.attr in dec_seq_attrs
        if isinstance(expr, ast.BinOp):
            if isinstance(expr.op, ast.Add):
                return _is_dec_seq_expr(expr.left, sid, extra_dec_vars) and _is_dec_seq_expr(
                    expr.right, sid, extra_dec_vars
                )
            if isinstance(expr.op, ast.Mult):
                return (
                    _is_dec_seq_expr(expr.left, sid, extra_dec_vars)
                    and _is_int_like_expr(expr.right)
                ) or (
                    _is_dec_seq_expr(expr.right, sid, extra_dec_vars)
                    and _is_int_like_expr(expr.left)
                )
            return False
        if isinstance(expr, ast.IfExp):
            return _is_dec_seq_expr(expr.body, sid, extra_dec_vars) and _is_dec_seq_expr(
                expr.orelse, sid, extra_dec_vars
            )
        if isinstance(expr, (ast.List, ast.Tuple, ast.Set)):
            return bool(expr.elts) and all(
                _is_known_decimal_expr(e, sid, extra_dec_vars)
                or _is_dec_seq_expr(e, sid, extra_dec_vars)
                for e in expr.elts
            )
        if isinstance(expr, ast.Dict):
            return bool(expr.values) and all(
                _is_known_decimal_expr(v, sid, extra_dec_vars)
                or _is_dec_seq_expr(v, sid, extra_dec_vars)
                for v in expr.values
            )
        if isinstance(expr, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            local_decs = _collect_comp_dec_vars(expr.generators, sid, extra_dec_vars)
            return _is_known_decimal_expr(expr.elt, sid, local_decs) or _is_dec_seq_expr(
                expr.elt, sid, local_decs
            )
        if isinstance(expr, ast.DictComp):
            local_decs = _collect_comp_dec_vars(expr.generators, sid, extra_dec_vars)
            return _is_known_decimal_expr(expr.value, sid, local_decs) or _is_dec_seq_expr(
                expr.value, sid, local_decs
            )
        if isinstance(expr, ast.Call):
            fn = expr.func
            if isinstance(fn, ast.Name) and fn.id in dec_seq_funcs:
                return True
            if (
                isinstance(fn, ast.Name)
                and fn.id in ("list", "tuple", "set", "frozenset", "sorted", "reversed")
                and expr.args
            ):
                return _is_dec_seq_expr(expr.args[0], sid, extra_dec_vars)
            if isinstance(fn, ast.Attribute) and fn.attr == "values":
                return _is_dec_seq_expr(fn.value, sid, extra_dec_vars)
        if isinstance(expr, ast.Subscript):
            if (
                isinstance(expr.value, ast.Name)
                and isinstance(expr.slice, ast.Constant)
                and isinstance(expr.slice.value, str)
            ):
                sdk = _scope_get_seq_dict_keys(expr.value.id, sid)
                if sdk is not None and expr.slice.value in sdk:
                    return True
            return _is_dec_seq_expr(expr.value, sid, extra_dec_vars)
        return False

    def _is_known_path_expr(expr: ast.AST, scope_id: int | None = None) -> bool:
        if path_shadowed:
            return False
        sid = _enclosing_scope_id(expr) if scope_id is None else scope_id
        if isinstance(expr, ast.Name):
            return _scope_has_name(path_vars_by_scope, expr.id, sid)
        if isinstance(expr, ast.Attribute):
            if expr.attr in ("parent", "parents"):
                return _is_known_path_expr(expr.value, sid)
            if (
                expr.attr in argparse_path_attrs
                and isinstance(expr.value, ast.Name)
                and _scope_has_name(argparse_ns_vars_by_scope, expr.value.id, sid)
            ):
                return True
            _prc = _resolve_expr_class(expr.value, sid)
            return _prc is not None and expr.attr in class_path_attrs.get(_prc, ())
        if isinstance(expr, ast.Call):
            fn = expr.func
            if isinstance(fn, ast.Name) and fn.id in path_funcs:
                return True
            if isinstance(fn, ast.Attribute) and fn.attr in (
                "resolve",
                "absolute",
                "cwd",
                "home",
                "with_suffix",
                "with_name",
                "with_stem",
            ):
                return _is_known_path_expr(fn.value, sid) or (
                    isinstance(fn.value, ast.Name) and fn.value.id in path_funcs
                )
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Div):
            return _is_known_path_expr(expr.left, sid) or _is_known_path_expr(expr.right, sid)
        if isinstance(expr, ast.BoolOp) and isinstance(expr.op, ast.Or):
            return all(_is_known_path_expr(v, sid) for v in expr.values)
        if isinstance(expr, ast.IfExp):
            return _is_known_path_expr(expr.body, sid) and _is_known_path_expr(expr.orelse, sid)
        if isinstance(expr, ast.Subscript):
            return _is_known_path_expr(expr.value, sid)
        return False

    def _is_range_call(expr: ast.AST) -> bool:
        return (
            isinstance(expr, ast.Call)
            and isinstance(expr.func, ast.Name)
            and expr.func.id == "range"
        )

    def _is_int_like_expr(expr: ast.AST, extra_int_vars: frozenset[str] = frozenset()) -> bool:
        if isinstance(expr, ast.Constant):
            return isinstance(expr.value, int)
        if isinstance(expr, ast.Name):
            return expr.id in extra_int_vars or (
                expr.id in int_init_vars and expr.id not in decimal_vars
            )
        if isinstance(expr, ast.Call):
            if isinstance(expr.func, ast.Name) and expr.func.id in ("int", "len", "ord"):
                return True
            if isinstance(expr.func, ast.Name) and expr.func.id == "abs" and len(expr.args) == 1:
                return _is_int_like_expr(expr.args[0], extra_int_vars)
            if isinstance(expr.func, ast.Name) and expr.func.id == "round":
                has_ndigits = len(expr.args) >= 2 or any(
                    kw.arg == "ndigits"
                    and not (isinstance(kw.value, ast.Constant) and kw.value.value is None)
                    for kw in expr.keywords
                )
                if not has_ndigits and expr.args:
                    return True
                return bool(expr.args) and _is_int_like_expr(expr.args[0], extra_int_vars)
            if isinstance(expr.func, ast.Name) and expr.func.id in ("min", "max"):
                if len(expr.args) == 1:
                    return _is_int_seq_expr(expr.args[0], extra_int_vars)
                return bool(expr.args) and all(
                    _is_int_like_expr(a, extra_int_vars) for a in expr.args
                )
            if (
                isinstance(expr.func, ast.Name)
                and expr.func.id == "sum"
                and expr.args
                and _is_int_seq_expr(expr.args[0], extra_int_vars)
            ):
                if len(expr.args) >= 2 and not _is_int_like_expr(expr.args[1], extra_int_vars):
                    return False
                return not any(
                    kw.arg == "start" and not _is_int_like_expr(kw.value, extra_int_vars)
                    for kw in expr.keywords
                )
            return bool(
                isinstance(expr.func, ast.Attribute)
                and isinstance(expr.func.value, ast.Name)
                and expr.func.value.id in math_aliases
                and expr.func.attr in _ALLOWED_MATH_INT_FUNCS
            )
        if isinstance(expr, ast.UnaryOp) and isinstance(expr.op, (ast.UAdd, ast.USub, ast.Invert)):
            return _is_int_like_expr(expr.operand, extra_int_vars)
        if isinstance(expr, ast.BinOp) and isinstance(
            expr.op,
            (
                ast.Add,
                ast.Sub,
                ast.Mult,
                ast.FloorDiv,
                ast.Mod,
                ast.LShift,
                ast.RShift,
                ast.BitOr,
                ast.BitAnd,
                ast.BitXor,
            ),
        ):
            return _is_int_like_expr(expr.left, extra_int_vars) and _is_int_like_expr(
                expr.right, extra_int_vars
            )
        if isinstance(expr, ast.Subscript):
            return _is_int_seq_expr(_unwrap_sub_base(expr), extra_int_vars)
        if isinstance(expr, ast.IfExp):
            return _is_int_like_expr(expr.body, extra_int_vars) and _is_int_like_expr(
                expr.orelse, extra_int_vars
            )
        return False

    def _collect_comp_dec_vars(
        generators: Sequence[ast.comprehension],
        scope_id: int,
        base_decs: frozenset[str],
    ) -> frozenset[str]:
        local_decs: set[str] = set(base_decs)
        for gen in generators:
            cur_decs = frozenset(local_decs)
            if isinstance(gen.target, ast.Name) and _is_dec_seq_expr(gen.iter, scope_id, cur_decs):
                local_decs.add(gen.target.id)
            elif isinstance(gen.target, ast.Tuple):
                if (
                    len(gen.target.elts) == 2
                    and isinstance(gen.iter, ast.Call)
                    and isinstance(gen.iter.func, ast.Name)
                    and gen.iter.func.id == "enumerate"
                    and bool(gen.iter.args)
                    and _is_dec_seq_expr(gen.iter.args[0], scope_id, cur_decs)
                ):
                    for sub in ast.walk(gen.target.elts[1]):
                        if isinstance(sub, ast.Name):
                            local_decs.add(sub.id)
                elif (
                    isinstance(gen.iter, ast.Call)
                    and isinstance(gen.iter.func, ast.Name)
                    and gen.iter.func.id == "zip"
                ):
                    for te, arg in zip(gen.target.elts, gen.iter.args, strict=False):
                        if _is_dec_seq_expr(arg, scope_id, cur_decs):
                            for sub in ast.walk(te):
                                if isinstance(sub, ast.Name):
                                    local_decs.add(sub.id)
                elif _is_dec_seq_expr(gen.iter, scope_id, cur_decs):
                    for sub in ast.walk(gen.target):
                        if isinstance(sub, ast.Name):
                            local_decs.add(sub.id)
                elif isinstance(gen.iter, ast.Name):
                    _tpos = _scope_get_map(var_dec_tuple_pos_by_scope, gen.iter.id, scope_id)
                    if _tpos:
                        for _ti, _te in enumerate(gen.target.elts):
                            if _ti in _tpos and isinstance(_te, ast.Name):
                                local_decs.add(_te.id)
        return frozenset(local_decs)

    def _collect_comp_int_vars(
        generators: Sequence[ast.comprehension], base_ints: frozenset[str]
    ) -> frozenset[str]:
        local_ints: set[str] = set(base_ints)
        for gen in generators:
            cur_ints = frozenset(local_ints)
            if isinstance(gen.target, ast.Name) and _is_int_seq_expr(gen.iter, cur_ints):
                local_ints.add(gen.target.id)
            elif isinstance(gen.target, ast.Tuple):
                if (
                    len(gen.target.elts) == 2
                    and isinstance(gen.iter, ast.Call)
                    and isinstance(gen.iter.func, ast.Name)
                    and gen.iter.func.id == "enumerate"
                    and bool(gen.iter.args)
                ):
                    if isinstance(gen.target.elts[0], ast.Name):
                        local_ints.add(gen.target.elts[0].id)
                    if _is_int_seq_expr(gen.iter.args[0], cur_ints):
                        for sub in ast.walk(gen.target.elts[1]):
                            if isinstance(sub, ast.Name):
                                local_ints.add(sub.id)
                elif (
                    isinstance(gen.iter, ast.Call)
                    and isinstance(gen.iter.func, ast.Name)
                    and gen.iter.func.id == "zip"
                ):
                    for te, arg in zip(gen.target.elts, gen.iter.args, strict=False):
                        if _is_int_seq_expr(arg, cur_ints):
                            for sub in ast.walk(te):
                                if isinstance(sub, ast.Name):
                                    local_ints.add(sub.id)
                elif _is_int_seq_expr(gen.iter, cur_ints):
                    for sub in ast.walk(gen.target):
                        if isinstance(sub, ast.Name):
                            local_ints.add(sub.id)
        return frozenset(local_ints)

    def _is_int_seq_expr(expr: ast.AST, extra_int_vars: frozenset[str] = frozenset()) -> bool:
        if isinstance(expr, ast.Name):
            return expr.id in int_seq_vars and expr.id not in decimal_vars
        if _is_range_call(expr):
            return True
        if (
            isinstance(expr, ast.Call)
            and isinstance(expr.func, ast.Name)
            and expr.func.id in ("list", "tuple", "set", "frozenset", "sorted", "reversed")
            and len(expr.args) == 1
            and not expr.keywords
        ):
            return _is_int_seq_expr(expr.args[0], extra_int_vars)
        if isinstance(expr, (ast.List, ast.Tuple, ast.Set)):
            return bool(expr.elts) and all(
                _is_int_like_expr(e, extra_int_vars) or _is_int_seq_expr(e, extra_int_vars)
                for e in expr.elts
            )
        if isinstance(expr, ast.Dict):
            return bool(expr.values) and all(
                _is_int_like_expr(v, extra_int_vars) or _is_int_seq_expr(v, extra_int_vars)
                for v in expr.values
            )
        if isinstance(expr, (ast.ListComp, ast.GeneratorExp, ast.SetComp)):
            local_ints = _collect_comp_int_vars(expr.generators, extra_int_vars)
            return _is_int_like_expr(expr.elt, local_ints) or _is_int_seq_expr(expr.elt, local_ints)
        if isinstance(expr, ast.DictComp):
            local_ints = _collect_comp_int_vars(expr.generators, extra_int_vars)
            return _is_int_like_expr(expr.value, local_ints) or _is_int_seq_expr(
                expr.value, local_ints
            )
        return False

    def _expr_contains_fraction(expr: ast.AST) -> bool:
        if isinstance(expr, ast.Name):
            return expr.id in fraction_container_vars or expr.id in fraction_vars
        if isinstance(expr, (ast.List, ast.Tuple, ast.Set)):
            return any(_expr_contains_fraction(e) for e in expr.elts)
        if isinstance(expr, ast.Dict):
            return any(_expr_contains_fraction(v) for v in expr.values)
        if isinstance(expr, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            return _expr_contains_fraction(expr.elt)
        if isinstance(expr, ast.DictComp):
            return _expr_contains_fraction(expr.value)
        if isinstance(expr, ast.Call):
            return _is_fraction_expr(expr)
        return False

    def _is_fraction_expr(expr: ast.AST) -> bool:
        if isinstance(expr, ast.Name):
            return expr.id in fraction_vars
        if isinstance(expr, ast.Subscript):
            return _expr_contains_fraction(_unwrap_sub_base(expr))
        if isinstance(expr, ast.Call):
            if isinstance(expr.func, ast.Name) and expr.func.id in fraction_ctor_aliases:
                return True
            if (
                isinstance(expr.func, ast.Name)
                and expr.func.id in ("abs", "min", "max")
                and any(_is_fraction_expr(a) for a in expr.args)
            ):
                return True
            if isinstance(expr.func, ast.Attribute):
                if (
                    isinstance(expr.func.value, ast.Name)
                    and expr.func.value.id in fractions_mod_aliases
                    and expr.func.attr == "Fraction"
                ):
                    return True
                if expr.func.attr in ("from_decimal", "from_float") and (
                    (
                        isinstance(expr.func.value, ast.Name)
                        and expr.func.value.id in fraction_ctor_aliases
                    )
                    or (
                        isinstance(expr.func.value, ast.Attribute)
                        and isinstance(expr.func.value.value, ast.Name)
                        and expr.func.value.value.id in fractions_mod_aliases
                        and expr.func.value.attr == "Fraction"
                    )
                ):
                    return True
                if expr.func.attr == "limit_denominator" and _is_fraction_expr(expr.func.value):
                    return True
                if expr.func.attr in ("pop", "get") and _expr_contains_fraction(expr.func.value):
                    return True
        if isinstance(expr, ast.UnaryOp) and isinstance(expr.op, (ast.UAdd, ast.USub)):
            return _is_fraction_expr(expr.operand)
        if isinstance(expr, ast.BinOp):
            return _is_fraction_expr(expr.left) or _is_fraction_expr(expr.right)
        if isinstance(expr, ast.IfExp):
            return _is_fraction_expr(expr.body) or _is_fraction_expr(expr.orelse)
        return False

    def _is_decimal_ann(ann: ast.AST | None) -> bool:
        return _ann_is_scalar_dec(ann)

    def _is_fraction_ann(ann: ast.AST | None) -> bool:
        if isinstance(ann, ast.Name) and ann.id in fraction_ctor_aliases:
            return True
        return (
            isinstance(ann, ast.Attribute)
            and isinstance(ann.value, ast.Name)
            and ann.value.id in fractions_mod_aliases
            and ann.attr == "Fraction"
        )

    def _is_int_seq_ann(ann: ast.AST | None) -> bool:
        return (
            isinstance(ann, ast.Subscript)
            and isinstance(ann.value, ast.Name)
            and ann.value.id in ("list", "tuple", "set", "frozenset", "Sequence")
            and (
                (isinstance(ann.slice, ast.Name) and ann.slice.id == "int")
                or (
                    isinstance(ann.slice, ast.Tuple)
                    and bool(ann.slice.elts)
                    and isinstance(ann.slice.elts[0], ast.Name)
                    and ann.slice.elts[0].id == "int"
                )
            )
        )

    for _n in all_nodes:
        if (
            isinstance(_n, ast.ImportFrom)
            and _n.module
            and _n.module.startswith("evidence_benchmarks")
        ):
            for _al in _n.names:
                _b = _al.asname or _al.name
                if _al.name in _known_dec_import_funcs and not decimal_shadowed:
                    dec_funcs.add(_b)
                if _al.name in _known_dec_import_consts and not decimal_shadowed:
                    _scope_add(decimal_vars_by_scope, _mod_scope_id, _b)
                    _scope_add(runtime_decimal_vars_by_scope, _mod_scope_id, _b)
                    decimal_vars.add(_b)
        elif isinstance(_n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            fn_defs[_n.name] = _n
            if _ann_is_scalar_dec(_n.returns):
                dec_funcs.add(_n.name)
            elif _ann_is_dec_container(_n.returns):
                dec_seq_funcs.add(_n.name)
            elif (
                isinstance(_n.returns, ast.Subscript)
                and isinstance(_n.returns.value, ast.Name)
                and _n.returns.value.id in ("list", "tuple", "Sequence")
                and isinstance(_n.returns.slice, ast.Subscript)
                and isinstance(_n.returns.slice.value, ast.Name)
                and _n.returns.slice.value.id == "tuple"
                and isinstance(_n.returns.slice.slice, ast.Tuple)
                and len(_n.returns.slice.slice.elts) == 2
                and _ann_is_scalar_dec(_n.returns.slice.slice.elts[1])
            ):
                dec_pair_seq_funcs.add(_n.name)
            elif _ann_is_scalar_path(_n.returns):
                path_funcs.add(_n.name)
            if (
                isinstance(_n.returns, ast.Subscript)
                and isinstance(_n.returns.value, ast.Name)
                and _n.returns.value.id == "tuple"
                and isinstance(_n.returns.slice, ast.Tuple)
            ):
                d_idxs: set[int] = set()
                s_idxs: set[int] = set()
                for _idx, _elt in enumerate(_n.returns.slice.elts):
                    if _ann_is_scalar_dec(_elt):
                        d_idxs.add(_idx)
                    elif _ann_is_dec_container(_elt):
                        s_idxs.add(_idx)
                if d_idxs:
                    dec_tuple_funcs[_n.name] = d_idxs
                if s_idxs:
                    dec_tuple_seq_funcs[_n.name] = s_idxs
            _fsid = id(_n)
            for _a in list(_n.args.posonlyargs) + list(_n.args.args) + list(_n.args.kwonlyargs):
                if _is_decimal_ann(_a.annotation):
                    _scope_add(decimal_vars_by_scope, _fsid, _a.arg)
                    decimal_vars.add(_a.arg)
                elif _ann_is_dec_container(_a.annotation):
                    _scope_add(dec_seq_vars_by_scope, _fsid, _a.arg)
                elif _ann_is_scalar_path(_a.annotation):
                    _scope_add(path_vars_by_scope, _fsid, _a.arg)
                elif isinstance(_a.annotation, ast.Name) and _a.annotation.id == "int":
                    int_init_vars.add(_a.arg)
                elif _is_int_seq_ann(_a.annotation):
                    int_seq_vars.add(_a.arg)
                elif _is_fraction_ann(_a.annotation):
                    fraction_vars.add(_a.arg)
        elif isinstance(_n, ast.ClassDef):
            for _base in _n.bases:
                for _sub in ast.walk(_base):
                    if (
                        isinstance(_sub, ast.Name)
                        and _sub.id in (system_random_ctor_aliases | {"SystemRandom"})
                    ) or (isinstance(_sub, ast.Attribute) and _sub.attr == "SystemRandom"):
                        secrets_or_sr_present = True
                        break
            for _st in _n.body:
                if isinstance(_st, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    enclosing_class_by_scope[id(_st)] = _n.name
                elif isinstance(_st, ast.AnnAssign) and isinstance(_st.target, ast.Name):
                    _fc = _extract_known_class_name(_st.annotation, all_defined_classes)
                    if _fc is not None:
                        class_field_class.setdefault(_n.name, {})[_st.target.id] = _fc
                    _val_ok_dec = (
                        _st.value is None
                        or (isinstance(_st.value, ast.Constant) and _st.value.value is None)
                        or _is_known_decimal_expr(_st.value, _mod_scope_id, runtime_only=True)
                    )
                    _val_ok_path = (
                        _st.value is None
                        or (isinstance(_st.value, ast.Constant) and _st.value.value is None)
                        or _is_known_path_expr(_st.value, _mod_scope_id)
                    )
                    if _ann_is_scalar_dec(_st.annotation) and _val_ok_dec:
                        class_dec_attrs.setdefault(_n.name, set()).add(_st.target.id)
                    elif _ann_is_dec_container(_st.annotation):
                        dec_seq_attrs.add(_st.target.id)
                    elif _ann_is_scalar_path(_st.annotation) and _val_ok_path:
                        class_path_attrs.setdefault(_n.name, set()).add(_st.target.id)
        elif (
            isinstance(_n, ast.Call)
            and isinstance(_n.func, ast.Attribute)
            and _n.func.attr == "add_argument"
        ):
            if not path_shadowed and any(
                kw.arg == "type"
                and isinstance(kw.value, ast.Name)
                and kw.value.id in _path_type_aliases
                for kw in _n.keywords
            ):
                for kw in _n.keywords:
                    if (
                        kw.arg == "dest"
                        and isinstance(kw.value, ast.Constant)
                        and isinstance(kw.value.value, str)
                    ):
                        argparse_path_attrs.add(kw.value.value)
                for _a in _n.args:
                    if (
                        isinstance(_a, ast.Constant)
                        and isinstance(_a.value, str)
                        and _a.value.startswith("--")
                    ):
                        argparse_path_attrs.add(_a.value.lstrip("-").replace("-", "_"))
        elif isinstance(_n, ast.AnnAssign) and isinstance(_n.target, ast.Name):
            _asid = _enclosing_scope_id(_n)
            if _ann_is_dec_container(_n.annotation):
                _empty_c = (
                    (isinstance(_n.value, (ast.List, ast.Tuple, ast.Set)) and not _n.value.elts)
                    or (isinstance(_n.value, ast.Dict) and not _n.value.keys)
                    or (
                        isinstance(_n.value, ast.Call)
                        and isinstance(_n.value.func, ast.Name)
                        and _n.value.func.id in ("list", "tuple", "set", "dict")
                        and not _n.value.args
                    )
                )
                if _empty_c or (_n.value is not None and _is_dec_seq_expr(_n.value, _asid)):
                    _scope_add(dec_seq_vars_by_scope, _asid, _n.target.id)
            elif isinstance(_n.annotation, ast.Name) and _n.annotation.id == "int":
                if _n.value is None or _is_int_like_expr(_n.value):
                    int_init_vars.add(_n.target.id)
            elif _is_int_seq_ann(_n.annotation):
                int_seq_vars.add(_n.target.id)
            elif _is_fraction_ann(_n.annotation):
                fraction_vars.add(_n.target.id)
        elif (
            isinstance(_n, (ast.For, ast.AsyncFor, ast.comprehension))
            and isinstance(_n.target, ast.Name)
            and _is_range_call(_n.iter)
        ):
            int_init_vars.add(_n.target.id)

    _num_prop_nodes = [
        _n
        for _n in all_nodes
        if isinstance(
            _n,
            (ast.Assign, ast.AnnAssign, ast.NamedExpr, ast.For, ast.AsyncFor, ast.comprehension),
        )
    ]

    # Populate class-scoped receiver maps & argparse namespace variables before numeric propagation.
    for _n in all_nodes:
        if isinstance(_n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            _rc_ann = _extract_known_class_name(_n.returns, all_defined_classes)
            if _rc_ann is not None:
                fn_return_class[_n.name] = _rc_ann
            _fsid_c = id(_n)
            for _a in list(_n.args.posonlyargs) + list(_n.args.args) + list(_n.args.kwonlyargs):
                _ac = _extract_known_class_name(_a.annotation, all_defined_classes)
                if _ac is not None:
                    var_class_by_scope.setdefault(_fsid_c, {})[_a.arg] = _ac
                _ec = _extract_container_elem_class(_a.annotation, all_defined_classes)
                if _ec is not None:
                    container_elem_class_by_scope.setdefault(_fsid_c, {})[_a.arg] = _ec
        elif isinstance(_n, ast.AnnAssign) and isinstance(_n.target, ast.Name):
            _csid = _enclosing_scope_id(_n)
            _ec = _extract_container_elem_class(_n.annotation, all_defined_classes)
            if _ec is not None:
                container_elem_class_by_scope.setdefault(_csid, {})[_n.target.id] = _ec
            _ac = _extract_known_class_name(_n.annotation, all_defined_classes)
            if _ac is not None and _n.value is not None:
                _rhs_c = _resolve_expr_class(_n.value, _csid)
                if _rhs_c == _ac:
                    var_class_by_scope.setdefault(_csid, {})[_n.target.id] = _ac
    for _ in range(12):
        _cls_changed = False
        for _n in _num_prop_nodes:
            _csid = _enclosing_scope_id(_n)
            if isinstance(_n, (ast.For, ast.AsyncFor, ast.comprehension)):
                _iter_ec: str | None = None
                if isinstance(_n.iter, ast.Name):
                    _iter_ec = _scope_get_map(container_elem_class_by_scope, _n.iter.id, _csid)
                elif (
                    isinstance(_n.iter, ast.Call)
                    and isinstance(_n.iter.func, ast.Name)
                    and _n.iter.func.id == "enumerate"
                    and _n.iter.args
                    and isinstance(_n.iter.args[0], ast.Name)
                ):
                    _iter_ec = _scope_get_map(
                        container_elem_class_by_scope, _n.iter.args[0].id, _csid
                    )
                    if (
                        _iter_ec is not None
                        and isinstance(_n.target, ast.Tuple)
                        and len(_n.target.elts) == 2
                        and isinstance(_n.target.elts[1], ast.Name)
                    ):
                        _cm = var_class_by_scope.setdefault(_csid, {})
                        if _cm.get(_n.target.elts[1].id) != _iter_ec:
                            _cm[_n.target.elts[1].id] = _iter_ec
                            _cls_changed = True
                    continue
                if _iter_ec is not None and isinstance(_n.target, ast.Name):
                    _cm = var_class_by_scope.setdefault(_csid, {})
                    if _cm.get(_n.target.id) != _iter_ec:
                        _cm[_n.target.id] = _iter_ec
                        _cls_changed = True
                continue
            _cval: ast.AST | None = None
            _ctgts: list[ast.AST] = []
            if isinstance(_n, ast.Assign):
                _cval = _n.value
                _ctgts = list(_n.targets)
            elif (isinstance(_n, ast.AnnAssign) and _n.value is not None) or isinstance(
                _n, ast.NamedExpr
            ):
                _cval = _n.value
                _ctgts = [_n.target]
            if _cval is None:
                continue
            if (
                isinstance(_cval, ast.Call)
                and isinstance(_cval.func, ast.Attribute)
                and _cval.func.attr == "parse_args"
            ):
                for _t in _ctgts:
                    if isinstance(_t, ast.Name) and _scope_add(
                        argparse_ns_vars_by_scope, _csid, _t.id
                    ):
                        _cls_changed = True
            _rc_val = _resolve_expr_class(_cval, _csid)
            if _rc_val is not None:
                for _t in _ctgts:
                    if isinstance(_t, ast.Name):
                        _cm = var_class_by_scope.setdefault(_csid, {})
                        if _cm.get(_t.id) != _rc_val:
                            _cm[_t.id] = _rc_val
                            _cls_changed = True
            _list_ec: str | None = None
            if isinstance(_cval, (ast.List, ast.Tuple)) and _cval.elts:
                _e0c = _resolve_expr_class(_cval.elts[0], _csid)
                if _e0c is not None and all(
                    _resolve_expr_class(_el, _csid) == _e0c for _el in _cval.elts
                ):
                    _list_ec = _e0c
            elif isinstance(_cval, ast.ListComp):
                _list_ec = _resolve_expr_class(_cval.elt, id(_cval))
            if _list_ec is not None:
                for _t in _ctgts:
                    if isinstance(_t, ast.Name):
                        _em = container_elem_class_by_scope.setdefault(_csid, {})
                        if _em.get(_t.id) != _list_ec:
                            _em[_t.id] = _list_ec
                            _cls_changed = True
        if not _cls_changed:
            break

    # Runtime-sound tracking for list variables populated purely via `.append((...))`.
    _list_append_args_by_scope: dict[int, dict[str, list[ast.AST]]] = {}
    _disqualified_append_vars: dict[int, set[str]] = {}
    _append_var_has_empty_init: dict[int, set[str]] = {}
    for _n in all_nodes:
        _asid_l = _enclosing_scope_id(_n)
        if isinstance(_n, ast.Attribute) and isinstance(_n.value, ast.Name):
            _par_l = parent_map.get(id(_n))
            if (
                _n.attr == "append"
                and isinstance(_par_l, ast.Call)
                and _par_l.func is _n
                and len(_par_l.args) == 1
                and not _par_l.keywords
            ):
                _list_append_args_by_scope.setdefault(_asid_l, {}).setdefault(
                    _n.value.id, []
                ).append(_par_l.args[0])
            elif _n.attr not in ("sort", "reverse", "copy", "count", "index"):
                _disqualified_append_vars.setdefault(_asid_l, set()).add(_n.value.id)
        elif isinstance(_n, ast.AugAssign) and isinstance(_n.target, ast.Name):
            _disqualified_append_vars.setdefault(_asid_l, set()).add(_n.target.id)
        elif isinstance(_n, ast.Assign):
            for _t_l in _n.targets:
                if isinstance(_t_l, ast.Subscript) and isinstance(_t_l.value, ast.Name):
                    _disqualified_append_vars.setdefault(_asid_l, set()).add(_t_l.value.id)
                elif isinstance(_t_l, ast.Name):
                    _is_empty_list = (isinstance(_n.value, ast.List) and not _n.value.elts) or (
                        isinstance(_n.value, ast.Call)
                        and isinstance(_n.value.func, ast.Name)
                        and _n.value.func.id == "list"
                        and not _n.value.args
                        and not _n.value.keywords
                    )
                    if _is_empty_list:
                        _append_var_has_empty_init.setdefault(_asid_l, set()).add(_t_l.id)
                    else:
                        _disqualified_append_vars.setdefault(_asid_l, set()).add(_t_l.id)
        elif isinstance(_n, ast.AnnAssign) and isinstance(_n.target, ast.Name):
            if _n.value is not None:
                _is_empty_list = (isinstance(_n.value, ast.List) and not _n.value.elts) or (
                    isinstance(_n.value, ast.Call)
                    and isinstance(_n.value.func, ast.Name)
                    and _n.value.func.id == "list"
                    and not _n.value.args
                    and not _n.value.keywords
                )
                if _is_empty_list:
                    _append_var_has_empty_init.setdefault(_asid_l, set()).add(_n.target.id)
                else:
                    _disqualified_append_vars.setdefault(_asid_l, set()).add(_n.target.id)
        elif isinstance(_n, ast.NamedExpr) and isinstance(_n.target, ast.Name):
            _disqualified_append_vars.setdefault(_asid_l, set()).add(_n.target.id)
        elif isinstance(_n, (ast.For, ast.AsyncFor, ast.comprehension)):
            for _sub_l in ast.walk(_n.target):
                if isinstance(_sub_l, ast.Name):
                    _disqualified_append_vars.setdefault(_asid_l, set()).add(_sub_l.id)
        elif isinstance(_n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            _fsid_l = id(_n)
            for _a_l in list(_n.args.posonlyargs) + list(_n.args.args) + list(_n.args.kwonlyargs):
                _disqualified_append_vars.setdefault(_fsid_l, set()).add(_a_l.arg)
            if _n.args.vararg is not None:
                _disqualified_append_vars.setdefault(_fsid_l, set()).add(_n.args.vararg.arg)
            if _n.args.kwarg is not None:
                _disqualified_append_vars.setdefault(_fsid_l, set()).add(_n.args.kwarg.arg)

    for _ in range(32):
        _num_changed = False
        for _asid_l, _app_map in _list_append_args_by_scope.items():
            _disq_l = _disqualified_append_vars.get(_asid_l, ())
            _inits_l = _append_var_has_empty_init.get(_asid_l, ())
            for _vn_l, _app_args in _app_map.items():
                if (
                    _vn_l in _disq_l
                    or _vn_l not in _inits_l
                    or not _app_args
                    or not all(isinstance(_ea, (ast.Tuple, ast.List)) for _ea in _app_args)
                ):
                    continue
                _cpos_l: set[int] | None = None
                for _ea in _app_args:
                    assert isinstance(_ea, (ast.Tuple, ast.List))
                    _epos_l = {
                        _pi
                        for _pi, _pe in enumerate(_ea.elts)
                        if _is_known_decimal_expr(_pe, _asid_l)
                    }
                    _cpos_l = _epos_l if _cpos_l is None else (_cpos_l & _epos_l)
                if _cpos_l:
                    _pmap_l = var_dec_tuple_pos_by_scope.setdefault(_asid_l, {})
                    _pprev_l = _pmap_l.setdefault(_vn_l, set())
                    if not _cpos_l.issubset(_pprev_l):
                        _pprev_l.update(_cpos_l)
                        _num_changed = True
        for _fname, _fdef in fn_defs.items():
            _fsid = id(_fdef)
            _rets = _fn_returns.get(_fname, ())
            if _rets:
                _all_dec_keys: set[str] | None = None
                _all_seq_keys: set[str] | None = None
                _dec_ok = True
                _seq_ok = True
                for _r in _rets:
                    if isinstance(_r.value, ast.Dict):
                        if _dec_ok:
                            _rk: set[str] = set()
                            for _k, _v in zip(_r.value.keys, _r.value.values, strict=True):
                                if (
                                    isinstance(_k, ast.Constant)
                                    and isinstance(_k.value, str)
                                    and _is_known_decimal_expr(_v, _fsid)
                                ):
                                    _rk.add(_k.value)
                            _all_dec_keys = _rk if _all_dec_keys is None else (_all_dec_keys & _rk)
                        if _seq_ok:
                            _sk: set[str] = set()
                            for _k, _v in zip(_r.value.keys, _r.value.values, strict=True):
                                if (
                                    isinstance(_k, ast.Constant)
                                    and isinstance(_k.value, str)
                                    and _is_dec_seq_expr(_v, _fsid)
                                ):
                                    _sk.add(_k.value)
                            _all_seq_keys = _sk if _all_seq_keys is None else (_all_seq_keys & _sk)
                    elif isinstance(_r.value, ast.Name):
                        if _dec_ok:
                            _vd = _scope_get_dict_keys(_r.value.id, _fsid)
                            if _vd is not None:
                                _all_dec_keys = (
                                    set(_vd) if _all_dec_keys is None else (_all_dec_keys & _vd)
                                )
                            else:
                                _all_dec_keys = None
                                _dec_ok = False
                        if _seq_ok:
                            _vs = _scope_get_seq_dict_keys(_r.value.id, _fsid)
                            if _vs is not None:
                                _all_seq_keys = (
                                    set(_vs) if _all_seq_keys is None else (_all_seq_keys & _vs)
                                )
                            else:
                                _all_seq_keys = None
                                _seq_ok = False
                    else:
                        _all_dec_keys = None
                        _all_seq_keys = None
                        break
                if _all_dec_keys:
                    _prev_fn_keys = dec_dict_key_funcs.setdefault(_fname, set())
                    if not _all_dec_keys.issubset(_prev_fn_keys):
                        _prev_fn_keys.update(_all_dec_keys)
                        _num_changed = True
                if _all_seq_keys:
                    _prev_fn_skeys = dec_seq_dict_key_funcs.setdefault(_fname, set())
                    if not _all_seq_keys.issubset(_prev_fn_skeys):
                        _prev_fn_skeys.update(_all_seq_keys)
                        _num_changed = True
        for _n in _num_prop_nodes:
            _nsid = _enclosing_scope_id(_n)
            if isinstance(_n, (ast.For, ast.AsyncFor, ast.comprehension)):
                _iter_is_int_seq = _is_int_seq_expr(_n.iter)
                _iter_is_dec_seq = _is_dec_seq_expr(_n.iter, _nsid)
                _iter_is_pair_seq = _is_dec_tuple_seq_expr(_n.iter, _nsid)
                _iter_has_frac = _expr_contains_fraction(_n.iter)
                if isinstance(_n.iter, ast.Name) and isinstance(_n.target, ast.Tuple):
                    _tseq_pos = _scope_get_map(var_dec_tuple_pos_by_scope, _n.iter.id, _nsid)
                    if _tseq_pos:
                        for _ti, _te in enumerate(_n.target.elts):
                            if (
                                _ti in _tseq_pos
                                and isinstance(_te, ast.Name)
                                and _scope_add(decimal_vars_by_scope, _nsid, _te.id)
                            ):
                                decimal_vars.add(_te.id)
                                _num_changed = True
                if isinstance(_n.target, ast.Name):
                    if _iter_is_int_seq and _n.target.id not in int_init_vars:
                        int_init_vars.add(_n.target.id)
                        _num_changed = True
                    if _iter_is_dec_seq and _scope_add(decimal_vars_by_scope, _nsid, _n.target.id):
                        decimal_vars.add(_n.target.id)
                        _num_changed = True
                    if _iter_has_frac and _n.target.id not in fraction_vars:
                        fraction_vars.add(_n.target.id)
                        _num_changed = True
                elif isinstance(_n.target, (ast.Tuple, ast.List)):
                    if (
                        _iter_is_pair_seq
                        and len(_n.target.elts) == 2
                        and isinstance(_n.target.elts[1], ast.Name)
                        and _scope_add(decimal_vars_by_scope, _nsid, _n.target.elts[1].id)
                    ):
                        decimal_vars.add(_n.target.elts[1].id)
                        _num_changed = True
                    if (
                        len(_n.target.elts) == 2
                        and isinstance(_n.iter, ast.Call)
                        and isinstance(_n.iter.func, ast.Name)
                        and _n.iter.func.id == "enumerate"
                        and bool(_n.iter.args)
                    ):
                        if (
                            isinstance(_n.target.elts[0], ast.Name)
                            and _n.target.elts[0].id not in int_init_vars
                        ):
                            int_init_vars.add(_n.target.elts[0].id)
                            _num_changed = True
                        if _is_int_seq_expr(_n.iter.args[0]):
                            for _sub in ast.walk(_n.target.elts[1]):
                                if isinstance(_sub, ast.Name) and _sub.id not in int_init_vars:
                                    int_init_vars.add(_sub.id)
                                    _num_changed = True
                        if _is_dec_seq_expr(_n.iter.args[0], _nsid):
                            for _sub in ast.walk(_n.target.elts[1]):
                                if isinstance(_sub, ast.Name) and _scope_add(
                                    decimal_vars_by_scope, _nsid, _sub.id
                                ):
                                    decimal_vars.add(_sub.id)
                                    _num_changed = True
                    elif (
                        isinstance(_n.iter, ast.Call)
                        and isinstance(_n.iter.func, ast.Name)
                        and _n.iter.func.id == "zip"
                    ):
                        for _te, _arg in zip(_n.target.elts, _n.iter.args, strict=False):
                            if _is_int_seq_expr(_arg):
                                for _sub in ast.walk(_te):
                                    if isinstance(_sub, ast.Name) and _sub.id not in int_init_vars:
                                        int_init_vars.add(_sub.id)
                                        _num_changed = True
                            if _is_dec_seq_expr(_arg, _nsid):
                                for _sub in ast.walk(_te):
                                    if isinstance(_sub, ast.Name) and _scope_add(
                                        decimal_vars_by_scope, _nsid, _sub.id
                                    ):
                                        decimal_vars.add(_sub.id)
                                        _num_changed = True
                            if _expr_contains_fraction(_arg):
                                for _sub in ast.walk(_te):
                                    if isinstance(_sub, ast.Name) and _sub.id not in fraction_vars:
                                        fraction_vars.add(_sub.id)
                                        _num_changed = True
                    else:
                        if _iter_is_int_seq:
                            for _te in _n.target.elts:
                                if isinstance(_te, ast.Starred) and isinstance(_te.value, ast.Name):
                                    if _te.value.id not in int_seq_vars:
                                        int_seq_vars.add(_te.value.id)
                                        _num_changed = True
                                elif isinstance(_te, ast.Name) and _te.id not in int_init_vars:
                                    int_init_vars.add(_te.id)
                                    _num_changed = True
                        if _iter_is_dec_seq:
                            for _te in _n.target.elts:
                                if isinstance(_te, ast.Starred) and isinstance(_te.value, ast.Name):
                                    if _scope_add(dec_seq_vars_by_scope, _nsid, _te.value.id):
                                        _num_changed = True
                                elif isinstance(_te, ast.Name) and _scope_add(
                                    decimal_vars_by_scope, _nsid, _te.id
                                ):
                                    decimal_vars.add(_te.id)
                                    _num_changed = True
                        if _iter_has_frac:
                            for _sub in ast.walk(_n.target):
                                if isinstance(_sub, ast.Name) and _sub.id not in fraction_vars:
                                    fraction_vars.add(_sub.id)
                                    _num_changed = True
                continue
            _nval: ast.AST | None = None
            _ntgts: list[ast.AST] = []
            if isinstance(_n, ast.Assign):
                for _sub_t in _n.targets:
                    if (
                        isinstance(_sub_t, ast.Subscript)
                        and isinstance(_sub_t.value, ast.Name)
                        and isinstance(_sub_t.slice, ast.Constant)
                        and isinstance(_sub_t.slice.value, str)
                    ):
                        if _is_known_decimal_expr(_n.value, _nsid):
                            _st_map = var_dec_dict_keys_by_scope.setdefault(_nsid, {})
                            _st_keys = _st_map.setdefault(_sub_t.value.id, set())
                            if _sub_t.slice.value not in _st_keys:
                                _st_keys.add(_sub_t.slice.value)
                                _num_changed = True
                        if _is_dec_seq_expr(_n.value, _nsid):
                            _sst_map = var_dec_seq_dict_keys_by_scope.setdefault(_nsid, {})
                            _sst_keys = _sst_map.setdefault(_sub_t.value.id, set())
                            if _sub_t.slice.value not in _sst_keys:
                                _sst_keys.add(_sub_t.slice.value)
                                _num_changed = True
                _nval = _n.value
                _ntgts = list(_n.targets)
            elif (isinstance(_n, ast.AnnAssign) and _n.value is not None) or isinstance(
                _n, ast.NamedExpr
            ):
                _nval = _n.value
                _ntgts = [_n.target]
            if _nval is None:
                continue
            if _is_known_decimal_expr(_nval, _nsid):
                for _t in _ntgts:
                    if isinstance(_t, ast.Name) and _scope_add(decimal_vars_by_scope, _nsid, _t.id):
                        decimal_vars.add(_t.id)
                        _num_changed = True
            if _is_known_decimal_expr(_nval, _nsid, runtime_only=True):
                for _t in _ntgts:
                    if isinstance(_t, ast.Name) and _scope_add(
                        runtime_decimal_vars_by_scope, _nsid, _t.id
                    ):
                        _num_changed = True
            if _is_dec_seq_expr(_nval, _nsid):
                for _t in _ntgts:
                    if isinstance(_t, ast.Name) and _scope_add(dec_seq_vars_by_scope, _nsid, _t.id):
                        _num_changed = True
            if _is_dec_tuple_seq_expr(_nval, _nsid):
                for _t in _ntgts:
                    if isinstance(_t, ast.Name) and _scope_add(
                        dec_pair_seq_vars_by_scope, _nsid, _t.id
                    ):
                        _num_changed = True
            if _is_known_path_expr(_nval, _nsid):
                for _t in _ntgts:
                    if isinstance(_t, ast.Name) and _scope_add(path_vars_by_scope, _nsid, _t.id):
                        _num_changed = True
            if isinstance(_nval, ast.Dict):
                _lit_dkeys = {
                    _k.value
                    for _k, _v in zip(_nval.keys, _nval.values, strict=True)
                    if isinstance(_k, ast.Constant)
                    and isinstance(_k.value, str)
                    and _is_known_decimal_expr(_v, _nsid)
                }
                _lit_skeys = {
                    _k.value
                    for _k, _v in zip(_nval.keys, _nval.values, strict=True)
                    if isinstance(_k, ast.Constant)
                    and isinstance(_k.value, str)
                    and _is_dec_seq_expr(_v, _nsid)
                }
                if _lit_dkeys:
                    for _t in _ntgts:
                        if isinstance(_t, ast.Name):
                            _smap = var_dec_dict_keys_by_scope.setdefault(_nsid, {})
                            _prev_vkeys = _smap.setdefault(_t.id, set())
                            if not _lit_dkeys.issubset(_prev_vkeys):
                                _prev_vkeys.update(_lit_dkeys)
                                _num_changed = True
                if _lit_skeys:
                    for _t in _ntgts:
                        if isinstance(_t, ast.Name):
                            _ssmap = var_dec_seq_dict_keys_by_scope.setdefault(_nsid, {})
                            _prev_svkeys = _ssmap.setdefault(_t.id, set())
                            if not _lit_skeys.issubset(_prev_svkeys):
                                _prev_svkeys.update(_lit_skeys)
                                _num_changed = True
            if (
                isinstance(_nval, ast.Call)
                and isinstance(_nval.func, ast.Name)
                and _nval.func.id in dec_dict_key_funcs
            ):
                _dks = dec_dict_key_funcs[_nval.func.id]
                for _t in _ntgts:
                    if isinstance(_t, ast.Name):
                        _smap = var_dec_dict_keys_by_scope.setdefault(_nsid, {})
                        _prev_vkeys = _smap.setdefault(_t.id, set())
                        if not _dks.issubset(_prev_vkeys):
                            _prev_vkeys.update(_dks)
                            _num_changed = True
            if (
                isinstance(_nval, ast.Call)
                and isinstance(_nval.func, ast.Name)
                and _nval.func.id in dec_seq_dict_key_funcs
            ):
                _sdks = dec_seq_dict_key_funcs[_nval.func.id]
                for _t in _ntgts:
                    if isinstance(_t, ast.Name):
                        _ssmap = var_dec_seq_dict_keys_by_scope.setdefault(_nsid, {})
                        _prev_svkeys = _ssmap.setdefault(_t.id, set())
                        if not _sdks.issubset(_prev_svkeys):
                            _prev_svkeys.update(_sdks)
                            _num_changed = True
            if (
                isinstance(_nval, ast.Call)
                and isinstance(_nval.func, ast.Name)
                and (_nval.func.id in dec_tuple_funcs or _nval.func.id in dec_tuple_seq_funcs)
            ):
                _d_idxs = dec_tuple_funcs.get(_nval.func.id, set())
                _s_idxs = dec_tuple_seq_funcs.get(_nval.func.id, set())
                for _t in _ntgts:
                    if isinstance(_t, (ast.Tuple, ast.List)):
                        for _idx, _te in enumerate(_t.elts):
                            if isinstance(_te, ast.Name):
                                if _idx in _d_idxs and _scope_add(
                                    decimal_vars_by_scope, _nsid, _te.id
                                ):
                                    decimal_vars.add(_te.id)
                                    _num_changed = True
                                if _idx in _s_idxs and _scope_add(
                                    dec_seq_vars_by_scope, _nsid, _te.id
                                ):
                                    _num_changed = True
            if _is_int_like_expr(_nval):
                for _t in _ntgts:
                    if isinstance(_t, ast.Name) and _t.id not in int_init_vars:
                        int_init_vars.add(_t.id)
                        _num_changed = True
            if _is_int_seq_expr(_nval):
                for _t in _ntgts:
                    if isinstance(_t, ast.Name) and _t.id not in int_seq_vars:
                        int_seq_vars.add(_t.id)
                        _num_changed = True
            if _is_fraction_expr(_nval):
                for _t in _ntgts:
                    if isinstance(_t, ast.Name) and _t.id not in fraction_vars:
                        fraction_vars.add(_t.id)
                        _num_changed = True
            if _expr_contains_fraction(_nval):
                for _t in _ntgts:
                    if isinstance(_t, ast.Name) and _t.id not in fraction_container_vars:
                        fraction_container_vars.add(_t.id)
                        _num_changed = True
                    elif isinstance(_t, (ast.Tuple, ast.List)):
                        for _sub in ast.walk(_t):
                            if isinstance(_sub, ast.Name) and _sub.id not in fraction_vars:
                                fraction_vars.add(_sub.id)
                                _num_changed = True
            if isinstance(_nval, ast.IfExp):
                if _is_known_decimal_expr(_nval.body, _nsid) and _is_known_decimal_expr(
                    _nval.orelse, _nsid
                ):
                    for _t in _ntgts:
                        if isinstance(_t, ast.Name) and _scope_add(
                            decimal_vars_by_scope, _nsid, _t.id
                        ):
                            decimal_vars.add(_t.id)
                            _num_changed = True
                if _is_known_decimal_expr(
                    _nval.body, _nsid, runtime_only=True
                ) and _is_known_decimal_expr(_nval.orelse, _nsid, runtime_only=True):
                    for _t in _ntgts:
                        if isinstance(_t, ast.Name) and _scope_add(
                            runtime_decimal_vars_by_scope, _nsid, _t.id
                        ):
                            _num_changed = True
            if (
                isinstance(_nval, (ast.Tuple, ast.List))
                and _nval.elts
                and all(isinstance(_e, (ast.Tuple, ast.List)) for _e in _nval.elts)
            ):
                _common_pos: set[int] | None = None
                for _e in _nval.elts:
                    if not isinstance(_e, (ast.Tuple, ast.List)):
                        continue
                    _epos = {
                        _pi for _pi, _pe in enumerate(_e.elts) if _is_known_decimal_expr(_pe, _nsid)
                    }
                    _common_pos = _epos if _common_pos is None else (_common_pos & _epos)
                if _common_pos:
                    for _t in _ntgts:
                        if isinstance(_t, ast.Name):
                            _pmap = var_dec_tuple_pos_by_scope.setdefault(_nsid, {})
                            _pprev = _pmap.setdefault(_t.id, set())
                            if not _common_pos.issubset(_pprev):
                                _pprev.update(_common_pos)
                                _num_changed = True
            if isinstance(_nval, (ast.Tuple, ast.List)):
                for _t in _ntgts:
                    if isinstance(_t, (ast.Tuple, ast.List)) and len(_t.elts) == len(_nval.elts):
                        for _te, _ve in zip(_t.elts, _nval.elts, strict=True):
                            if isinstance(_te, ast.Name):
                                if _is_int_like_expr(_ve) and _te.id not in int_init_vars:
                                    int_init_vars.add(_te.id)
                                    _num_changed = True
                                if _is_known_decimal_expr(_ve, _nsid) and _scope_add(
                                    decimal_vars_by_scope, _nsid, _te.id
                                ):
                                    decimal_vars.add(_te.id)
                                    _num_changed = True
                                if _is_known_decimal_expr(
                                    _ve, _nsid, runtime_only=True
                                ) and _scope_add(runtime_decimal_vars_by_scope, _nsid, _te.id):
                                    _num_changed = True
                                if _is_dec_seq_expr(_ve, _nsid) and _scope_add(
                                    dec_seq_vars_by_scope, _nsid, _te.id
                                ):
                                    _num_changed = True
                                if _is_known_path_expr(_ve, _nsid) and _scope_add(
                                    path_vars_by_scope, _nsid, _te.id
                                ):
                                    _num_changed = True
            elif (isinstance(_nval, ast.Subscript) and _is_dec_seq_expr(_nval.value, _nsid)) or (
                not isinstance(_nval, (ast.Tuple, ast.List)) and _is_dec_seq_expr(_nval, _nsid)
            ):
                for _t in _ntgts:
                    if isinstance(_t, (ast.Tuple, ast.List)):
                        for _te in _t.elts:
                            if isinstance(_te, ast.Starred) and isinstance(_te.value, ast.Name):
                                if _scope_add(dec_seq_vars_by_scope, _nsid, _te.value.id):
                                    _num_changed = True
                            elif isinstance(_te, ast.Name) and _scope_add(
                                decimal_vars_by_scope, _nsid, _te.id
                            ):
                                decimal_vars.add(_te.id)
                                _num_changed = True
            elif isinstance(_nval, ast.Subscript) and _is_dec_tuple_seq_expr(_nval.value, _nsid):
                for _t in _ntgts:
                    if (
                        isinstance(_t, (ast.Tuple, ast.List))
                        and len(_t.elts) == 2
                        and isinstance(_t.elts[1], ast.Name)
                        and _scope_add(decimal_vars_by_scope, _nsid, _t.elts[1].id)
                    ):
                        decimal_vars.add(_t.elts[1].id)
                        _num_changed = True
            elif (isinstance(_nval, ast.Subscript) and _is_int_seq_expr(_nval.value)) or (
                not isinstance(_nval, (ast.Tuple, ast.List)) and _is_int_seq_expr(_nval)
            ):
                for _t in _ntgts:
                    if isinstance(_t, (ast.Tuple, ast.List)):
                        for _te in _t.elts:
                            if isinstance(_te, ast.Starred) and isinstance(_te.value, ast.Name):
                                if _te.value.id not in int_seq_vars:
                                    int_seq_vars.add(_te.value.id)
                                    _num_changed = True
                            elif isinstance(_te, ast.Name) and _te.id not in int_init_vars:
                                int_init_vars.add(_te.id)
                                _num_changed = True
        if not _num_changed:
            break

    # Soundness pass: kill-on-reassignment across all bindings per (scope_id, var_name).
    _poison_non_dec_by_scope: dict[int, set[str]] = {}
    _poison_runtime_dec_by_scope: dict[int, set[str]] = {}
    _poison_path_by_scope: dict[int, set[str]] = {}
    _var_assign_exprs_by_scope: dict[int, dict[str, list[ast.AST]]] = {}
    _var_aug_assigns_by_scope: dict[int, dict[str, list[ast.AugAssign]]] = {}
    _var_for_targets_by_scope: dict[int, dict[str, list[tuple[ast.AST, ast.AST]]]] = {}
    _var_tuple_assigns_by_scope: dict[int, dict[str, list[tuple[ast.AST, ast.AST]]]] = {}
    _var_starred_or_unknown_by_scope: dict[int, set[str]] = {}
    _fn_param_names_by_scope: dict[int, set[str]] = {}

    for _n in all_nodes:
        _bsid = _enclosing_scope_id(_n)
        if isinstance(_n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            _fsid_p = id(_n)
            _pnames = _fn_param_names_by_scope.setdefault(_fsid_p, set())
            for _a in list(_n.args.posonlyargs) + list(_n.args.args) + list(_n.args.kwonlyargs):
                _pnames.add(_a.arg)
                _poison_runtime_dec_by_scope.setdefault(_fsid_p, set()).add(_a.arg)
                if not _is_decimal_ann(_a.annotation):
                    _poison_non_dec_by_scope.setdefault(_fsid_p, set()).add(_a.arg)
                if not _ann_is_scalar_path(_a.annotation):
                    _poison_path_by_scope.setdefault(_fsid_p, set()).add(_a.arg)
            if _n.args.vararg is not None:
                _va = _n.args.vararg.arg
                _pnames.add(_va)
                _poison_runtime_dec_by_scope.setdefault(_fsid_p, set()).add(_va)
                _poison_non_dec_by_scope.setdefault(_fsid_p, set()).add(_va)
                _poison_path_by_scope.setdefault(_fsid_p, set()).add(_va)
            if _n.args.kwarg is not None:
                _ka = _n.args.kwarg.arg
                _pnames.add(_ka)
                _poison_runtime_dec_by_scope.setdefault(_fsid_p, set()).add(_ka)
                _poison_non_dec_by_scope.setdefault(_fsid_p, set()).add(_ka)
                _poison_path_by_scope.setdefault(_fsid_p, set()).add(_ka)
            _poison_non_dec_by_scope.setdefault(_bsid, set()).add(_n.name)
            _poison_runtime_dec_by_scope.setdefault(_bsid, set()).add(_n.name)
            _poison_path_by_scope.setdefault(_bsid, set()).add(_n.name)
        elif isinstance(_n, ast.ClassDef):
            _poison_non_dec_by_scope.setdefault(_bsid, set()).add(_n.name)
            _poison_runtime_dec_by_scope.setdefault(_bsid, set()).add(_n.name)
            _poison_path_by_scope.setdefault(_bsid, set()).add(_n.name)
        elif isinstance(_n, ast.Assign):
            for _t in _n.targets:
                if isinstance(_t, ast.Name):
                    _var_assign_exprs_by_scope.setdefault(_bsid, {}).setdefault(_t.id, []).append(
                        _n.value
                    )
                elif isinstance(_t, (ast.Tuple, ast.List)):
                    for _sub in ast.walk(_t):
                        if isinstance(_sub, ast.Name):
                            _var_tuple_assigns_by_scope.setdefault(_bsid, {}).setdefault(
                                _sub.id, []
                            ).append((_t, _n.value))
                            _poison_path_by_scope.setdefault(_bsid, set()).add(_sub.id)
        elif isinstance(_n, ast.AnnAssign) and _n.value is not None:
            if isinstance(_n.target, ast.Name):
                _var_assign_exprs_by_scope.setdefault(_bsid, {}).setdefault(
                    _n.target.id, []
                ).append(_n.value)
        elif isinstance(_n, ast.NamedExpr) and isinstance(_n.target, ast.Name):
            _var_assign_exprs_by_scope.setdefault(_bsid, {}).setdefault(_n.target.id, []).append(
                _n.value
            )
        elif isinstance(_n, ast.AugAssign) and isinstance(_n.target, ast.Name):
            _var_aug_assigns_by_scope.setdefault(_bsid, {}).setdefault(_n.target.id, []).append(_n)
            _poison_path_by_scope.setdefault(_bsid, set()).add(_n.target.id)
        elif isinstance(_n, (ast.For, ast.AsyncFor, ast.comprehension)):
            for _sub in ast.walk(_n.target):
                if isinstance(_sub, ast.Name):
                    _var_for_targets_by_scope.setdefault(_bsid, {}).setdefault(_sub.id, []).append(
                        (_n.target, _n.iter)
                    )
                    _poison_path_by_scope.setdefault(_bsid, set()).add(_sub.id)
        elif isinstance(_n, (ast.With, ast.AsyncWith)):
            for _item in _n.items:
                if _item.optional_vars is not None:
                    for _sub in ast.walk(_item.optional_vars):
                        if isinstance(_sub, ast.Name):
                            _poison_non_dec_by_scope.setdefault(_bsid, set()).add(_sub.id)
                            _poison_runtime_dec_by_scope.setdefault(_bsid, set()).add(_sub.id)
                            _poison_path_by_scope.setdefault(_bsid, set()).add(_sub.id)
        elif (isinstance(_n, ast.ExceptHandler) and _n.name is not None) or (
            isinstance(_n, (ast.MatchAs, ast.MatchStar)) and _n.name is not None
        ):
            _poison_non_dec_by_scope.setdefault(_bsid, set()).add(_n.name)
            _poison_runtime_dec_by_scope.setdefault(_bsid, set()).add(_n.name)
            _poison_path_by_scope.setdefault(_bsid, set()).add(_n.name)
        elif isinstance(_n, ast.MatchMapping) and _n.rest is not None:
            _poison_non_dec_by_scope.setdefault(_bsid, set()).add(_n.rest)
            _poison_runtime_dec_by_scope.setdefault(_bsid, set()).add(_n.rest)
            _poison_path_by_scope.setdefault(_bsid, set()).add(_n.rest)
        elif isinstance(_n, ast.Delete):
            for _tgt in _n.targets:
                for _sub in ast.walk(_tgt):
                    if isinstance(_sub, ast.Name):
                        _poison_non_dec_by_scope.setdefault(_bsid, set()).add(_sub.id)
                        _poison_runtime_dec_by_scope.setdefault(_bsid, set()).add(_sub.id)
                        _poison_path_by_scope.setdefault(_bsid, set()).add(_sub.id)
        elif isinstance(_n, ast.Import):
            for _al in _n.names:
                _bn = _al.asname or _al.name.split(".")[0]
                _poison_non_dec_by_scope.setdefault(_bsid, set()).add(_bn)
                _poison_runtime_dec_by_scope.setdefault(_bsid, set()).add(_bn)
                _poison_path_by_scope.setdefault(_bsid, set()).add(_bn)
        elif isinstance(_n, ast.ImportFrom):
            _is_eb_mod = bool(_n.module and _n.module.startswith("evidence_benchmarks"))
            for _al in _n.names:
                _bn = _al.asname or _al.name
                if not (_is_eb_mod and _al.name in _known_dec_import_consts):
                    _poison_non_dec_by_scope.setdefault(_bsid, set()).add(_bn)
                    _poison_runtime_dec_by_scope.setdefault(_bsid, set()).add(_bn)
                _poison_path_by_scope.setdefault(_bsid, set()).add(_bn)

    def _is_sound_for_binding(
        vname: str, tgt: ast.AST, iter_expr: ast.AST, sid: int, *, runtime_only: bool
    ) -> bool:
        if runtime_only:
            return False
        if isinstance(tgt, ast.Name) and tgt.id == vname:
            return _is_dec_seq_expr(iter_expr, sid)
        if isinstance(tgt, (ast.Tuple, ast.List)):
            if (
                len(tgt.elts) == 2
                and isinstance(iter_expr, ast.Call)
                and isinstance(iter_expr.func, ast.Name)
                and iter_expr.func.id == "enumerate"
                and bool(iter_expr.args)
                and _is_dec_seq_expr(iter_expr.args[0], sid)
            ):
                return any(
                    isinstance(_s, ast.Name) and _s.id == vname for _s in ast.walk(tgt.elts[1])
                )
            if (
                isinstance(iter_expr, ast.Call)
                and isinstance(iter_expr.func, ast.Name)
                and iter_expr.func.id == "zip"
            ):
                for _te, _arg in zip(tgt.elts, iter_expr.args, strict=False):
                    if any(
                        isinstance(_s, ast.Name) and _s.id == vname for _s in ast.walk(_te)
                    ) and not _is_dec_seq_expr(_arg, sid):
                        return False
                return True
            if _is_dec_tuple_seq_expr(iter_expr, sid) and len(tgt.elts) == 2:
                return isinstance(tgt.elts[1], ast.Name) and tgt.elts[1].id == vname
            if isinstance(iter_expr, ast.Name):
                _tpos = _scope_get_map(var_dec_tuple_pos_by_scope, iter_expr.id, sid)
                if _tpos:
                    for _ti, _te in enumerate(tgt.elts):
                        if _ti in _tpos and isinstance(_te, ast.Name) and _te.id == vname:
                            return True
            return _is_dec_seq_expr(iter_expr, sid)
        return False

    def _is_sound_tuple_unpack(
        vname: str, tgt: ast.AST, rhs: ast.AST, sid: int, *, runtime_only: bool
    ) -> bool:
        if isinstance(tgt, (ast.Tuple, ast.List)) and isinstance(rhs, (ast.Tuple, ast.List)):
            if len(tgt.elts) == len(rhs.elts):
                for _te, _ve in zip(tgt.elts, rhs.elts, strict=True):
                    if (
                        isinstance(_te, ast.Name)
                        and _te.id == vname
                        and not _is_known_decimal_expr(_ve, sid, runtime_only=runtime_only)
                    ):
                        return False
                return True
            return False
        if runtime_only:
            return False
        if isinstance(tgt, (ast.Tuple, ast.List)) and (
            (isinstance(rhs, ast.Subscript) and _is_dec_seq_expr(rhs.value, sid))
            or _is_dec_seq_expr(rhs, sid)
        ):
            return not any(
                isinstance(_te, ast.Starred)
                and isinstance(_te.value, ast.Name)
                and _te.value.id == vname
                for _te in tgt.elts
            )
        if (
            isinstance(tgt, (ast.Tuple, ast.List))
            and len(tgt.elts) == 2
            and isinstance(tgt.elts[1], ast.Name)
            and tgt.elts[1].id == vname
            and isinstance(rhs, ast.Subscript)
            and _is_dec_tuple_seq_expr(rhs.value, sid)
        ):
            return True
        if (
            isinstance(rhs, ast.Call)
            and isinstance(rhs.func, ast.Name)
            and rhs.func.id in dec_tuple_funcs
            and isinstance(tgt, (ast.Tuple, ast.List))
        ):
            _d_idxs = dec_tuple_funcs[rhs.func.id]
            for _idx, _te in enumerate(tgt.elts):
                if isinstance(_te, ast.Name) and _te.id == vname and _idx not in _d_idxs:
                    return False
            return True
        return False

    for _rt_flag, _vmap, _pmap in (
        (False, decimal_vars_by_scope, _poison_non_dec_by_scope),
        (True, runtime_decimal_vars_by_scope, _poison_runtime_dec_by_scope),
    ):
        _prune_changed = True
        while _prune_changed:
            _prune_changed = False
            for _sid_p, _vset in list(_vmap.items()):
                _to_drop: set[str] = set()
                _pset = _pmap.get(_sid_p, ())
                _amap = _var_assign_exprs_by_scope.get(_sid_p, {})
                _augmap = _var_aug_assigns_by_scope.get(_sid_p, {})
                _formap = _var_for_targets_by_scope.get(_sid_p, {})
                _tupmap = _var_tuple_assigns_by_scope.get(_sid_p, {})
                for _vn in _vset:
                    if _vn in _pset or _vn in _var_starred_or_unknown_by_scope.get(_sid_p, ()):
                        _to_drop.add(_vn)
                        continue
                    _bad = False
                    for _rhs_p in _amap.get(_vn, ()):
                        if isinstance(_rhs_p, ast.Constant) and _rhs_p.value is None:
                            continue
                        if not _is_known_decimal_expr(_rhs_p, _sid_p, runtime_only=_rt_flag):
                            _bad = True
                            break
                    if not _bad:
                        for _aug_p in _augmap.get(_vn, ()):
                            if not (
                                isinstance(
                                    _aug_p.op,
                                    (
                                        ast.Add,
                                        ast.Sub,
                                        ast.Mult,
                                        ast.Div,
                                        ast.FloorDiv,
                                        ast.Mod,
                                        ast.Pow,
                                    ),
                                )
                                and (
                                    _is_known_decimal_expr(
                                        _aug_p.value, _sid_p, runtime_only=_rt_flag
                                    )
                                    or _is_int_like_expr(_aug_p.value)
                                )
                            ):
                                _bad = True
                                break
                    if not _bad:
                        for _ftgt, _fiter in _formap.get(_vn, ()):
                            if not _is_sound_for_binding(
                                _vn, _ftgt, _fiter, _sid_p, runtime_only=_rt_flag
                            ):
                                _bad = True
                                break
                    if not _bad:
                        for _ttgt, _trhs in _tupmap.get(_vn, ()):
                            if not _is_sound_tuple_unpack(
                                _vn, _ttgt, _trhs, _sid_p, runtime_only=_rt_flag
                            ):
                                _bad = True
                                break
                    if _bad:
                        _to_drop.add(_vn)
                if _to_drop:
                    _vset.difference_update(_to_drop)
                    _prune_changed = True

    # Soundness pass for path_vars_by_scope (kill-on-reassignment).
    _path_prune_changed = True
    while _path_prune_changed:
        _path_prune_changed = False
        for _sid_p, _pset_v in list(path_vars_by_scope.items()):
            _to_drop_p: set[str] = set()
            _pp = _poison_path_by_scope.get(_sid_p, ())
            _amap_p = _var_assign_exprs_by_scope.get(_sid_p, {})
            for _vn in _pset_v:
                if _vn in _pp:
                    _to_drop_p.add(_vn)
                    continue
                for _rhs_p in _amap_p.get(_vn, ()):
                    if isinstance(_rhs_p, ast.Constant) and _rhs_p.value is None:
                        continue
                    if not _is_known_path_expr(_rhs_p, _sid_p):
                        _to_drop_p.add(_vn)
                        break
            if _to_drop_p:
                _pset_v.difference_update(_to_drop_p)
                _path_prune_changed = True

    decimal_vars = set().union(*decimal_vars_by_scope.values()) if decimal_vars_by_scope else set()

    def _resolve_struct_fmt(expr: ast.AST) -> str | None:
        s_fmt = _fold_str_expr(expr, str_env)
        if s_fmt is not None:
            return s_fmt
        if isinstance(expr, ast.Constant) and isinstance(expr.value, bytes):
            return expr.value.decode("latin-1")
        if isinstance(expr, ast.Name) and expr.id in bytes_env:
            return bytes_env[expr.id].decode("latin-1")
        return None

    def _is_system_random_receiver(expr: ast.AST) -> bool:
        if isinstance(expr, ast.Name) and expr.id in (
            system_random_inst_aliases | system_random_ctor_aliases
        ):
            return True
        if isinstance(expr, ast.Call):
            if isinstance(expr.func, ast.Name) and expr.func.id in system_random_ctor_aliases:
                return True
            if (
                isinstance(expr.func, ast.Attribute)
                and isinstance(expr.func.value, ast.Name)
                and expr.func.value.id in secrets_mod_aliases
                and expr.func.attr == "SystemRandom"
            ):
                return True
        return False

    def _is_verified_non_fraction_decimal_pow(base: ast.AST, exp: ast.AST) -> bool:
        # Never trust `: Decimal` parameter annotations to exempt `**` when fractions is imported.
        sid = _enclosing_scope_id(base)
        return (
            _is_known_decimal_expr(base, sid, runtime_only=True)
            and not _is_fraction_expr(base)
            and (_is_int_like_expr(exp) or _is_known_decimal_expr(exp, sid, runtime_only=True))
            and not _is_fraction_expr(exp)
        )

    def _is_verified_b6_thermal_dec_pow(pow_node: ast.BinOp) -> bool:
        if Path(filename).name != "b6_thermal_contact_plasticity.py" or fraction_imported:
            return False
        if not (
            isinstance(pow_node.left, ast.Name)
            and pow_node.left.id == "base"
            and isinstance(pow_node.right, ast.Call)
            and isinstance(pow_node.right.func, ast.Name)
            and pow_node.right.func.id == "int"
            and len(pow_node.right.args) == 1
            and not pow_node.right.keywords
            and isinstance(pow_node.right.args[0], ast.Name)
            and pow_node.right.args[0].id == "exponent"
        ):
            return False
        cur_f: ast.AST | None = parent_map.get(id(pow_node))
        while cur_f is not None and not isinstance(cur_f, ast.FunctionDef):
            cur_f = parent_map.get(id(cur_f))
        if cur_f is None or cur_f.name != "dec_pow":
            return False
        if not _ann_is_scalar_dec(cur_f.returns):
            return False
        pos_p = list(cur_f.args.posonlyargs) + list(cur_f.args.args)
        if len(pos_p) != 2 or pos_p[0].arg != "base" or pos_p[1].arg != "exponent":
            return False
        return (
            _ann_is_scalar_dec(pos_p[0].annotation)
            and _ann_is_scalar_dec(pos_p[1].annotation)
            and not _is_name_rebound_or_deleted(cur_f, "base")
        )

    def _is_verified_live_audit_urlopen_attr(attr_node: ast.Attribute) -> bool:
        if (
            attr_node.attr != "urlopen"
            or Path(filename).name != "live_external_audit.py"
            or "urllib.request" not in explicit_dotted_imports
        ):
            return False
        if not (
            isinstance(attr_node.value, ast.Attribute)
            and attr_node.value.attr == "request"
            and isinstance(attr_node.value.value, ast.Name)
            and attr_node.value.value.id == "urllib"
            and "urllib" not in non_import_urllib_bindings
        ):
            return False
        parent = parent_map.get(id(attr_node))
        return isinstance(parent, ast.Call) and parent.func is attr_node

    def _is_safe_dataclass_system_attr(attr_node: ast.Attribute) -> bool:
        if str_shadowed or attr_node.attr != "system":
            return False
        if not (
            isinstance(attr_node.value, ast.Name)
            and attr_node.value.id == "self"
            and "self" not in (os_aliases | set(imported_module_aliases))
        ):
            return False
        parent = parent_map.get(id(attr_node))
        if not (
            isinstance(parent, ast.FormattedValue)
            and parent.value is attr_node
            and parent.format_spec is None
            and parent.conversion == -1
        ):
            return False
        # Require immediate enclosing scope to be an undecorated method on @dataclass(frozen=True).
        cur: ast.AST | None = parent_map.get(id(parent))
        while cur is not None:
            if isinstance(cur, (ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
                return False
            if isinstance(cur, ast.FunctionDef):
                break
            cur = parent_map.get(id(cur))
        if cur is None or cur.decorator_list:
            return False
        pos_params = list(cur.args.posonlyargs) + list(cur.args.args)
        if not pos_params or pos_params[0].arg != "self":
            return False
        if _is_name_rebound_or_deleted(cur, "self"):
            return False
        enclosing_cls = parent_map.get(id(cur))
        if not isinstance(enclosing_cls, ast.ClassDef):
            return False
        if (
            len(enclosing_cls.decorator_list) != 1
            or not _is_frozen_dataclass_decorator(enclosing_cls.decorator_list[0])
            or enclosing_cls.bases
            or enclosing_cls.keywords
        ):
            return False
        return any(
            isinstance(stmt, ast.AnnAssign)
            and isinstance(stmt.target, ast.Name)
            and stmt.target.id == "system"
            and isinstance(stmt.annotation, ast.Name)
            and stmt.annotation.id == "str"
            for stmt in enclosing_cls.body
        )

    for node in all_nodes:
        if isinstance(node, ast.Attribute):
            _parent_a = parent_map.get(id(node))
            _rm_a = _root_imported_module(node.value)
            if node.attr in _UNCONDITIONAL_DANGEROUS_ATTRS and not (
                _is_verified_live_audit_urlopen_attr(node)
            ):
                msg = (
                    f"{filename}:{node.lineno}: forbidden unconditional dangerous attribute "
                    f"'.{node.attr}'"
                )
                float_violations.append(msg)
                sut_import_violations.append(msg)
            elif node.attr == "system" and not _is_safe_dataclass_system_attr(node):
                msg = f"{filename}:{node.lineno}: forbidden aliased '.system' attribute"
                float_violations.append(msg)
                sut_import_violations.append(msg)
            _is_safe_dotted_submod = (
                isinstance(node.value, ast.Name)
                and _rm_a is not None
                and (
                    (
                        _rm_a == "os"
                        and node.attr == "path"
                        and isinstance(_parent_a, ast.Attribute)
                        and _parent_a.value is node
                    )
                    or (
                        _rm_a.split(".")[0] == "urllib"
                        and node.attr == "parse"
                        and "urllib.parse" in explicit_dotted_imports
                        and isinstance(_parent_a, ast.Attribute)
                        and _parent_a.value is node
                    )
                    or (
                        _rm_a.split(".")[0] == "collections"
                        and node.attr == "abc"
                        and "collections.abc" in explicit_dotted_imports
                        and isinstance(_parent_a, ast.Attribute)
                        and _parent_a.value is node
                    )
                )
            )
            if _rm_a is not None:
                if (
                    node.attr in _MODULE_REEXPORT_BRIDGE_ATTRS
                    and not _is_safe_kw_module_bridge_exemption(_rm_a, node.attr)
                    and not _is_safe_dotted_submod
                ):
                    msg = (
                        f"{filename}:{node.lineno}: forbidden module re-export bridge "
                        f"'{_rm_a}.{node.attr}'"
                    )
                    float_violations.append(msg)
                    sut_import_violations.append(msg)
                elif _rm_a.split(".")[0] in sys.stdlib_module_names and node.attr.startswith("_"):
                    msg = (
                        f"{filename}:{node.lineno}: forbidden private stdlib attribute "
                        f"'{_rm_a}.{node.attr}'"
                    )
                    float_violations.append(msg)
                    sut_import_violations.append(msg)
                elif node.attr in _DANGEROUS_MODULE_CHAIN_ATTRS and not (
                    node.attr == "compile"
                    and isinstance(node.value, ast.Name)
                    and node.value.id in re_imported_names
                    and node.value.id not in re_non_import_bindings
                ):
                    msg = (
                        f"{filename}:{node.lineno}: forbidden dangerous module chain attribute "
                        f"'{_rm_a}.{node.attr}'"
                    )
                    float_violations.append(msg)
                    sut_import_violations.append(msg)
            if (
                isinstance(node.value, ast.Name)
                and node.value.id in enum_mod_aliases
                and node.attr not in _ALLOWED_ENUM_MEMBERS
            ):
                msg = f"{filename}:{node.lineno}: forbidden enum attribute 'enum.{node.attr}'"
                float_violations.append(msg)
                sut_import_violations.append(msg)
            if node.attr == "memoryview" and (
                (
                    isinstance(node.value, ast.Name)
                    and node.value.id in (builtins_aliases | {"__builtins__"})
                )
                or _rm_a is not None
            ):
                msg = f"{filename}:{node.lineno}: forbidden memoryview attribute access"
                float_violations.append(msg)
                sut_import_violations.append(msg)
            if node.attr in _SYSTEM_RANDOM_FLOAT_METHODS and (
                secrets_or_sr_present or _is_system_random_receiver(node.value)
            ):
                float_violations.append(
                    f"{filename}:{node.lineno}: secrets.SystemRandom.{node.attr} produces float"
                )
            if node.attr in ("literal_eval", "from_float"):
                float_violations.append(
                    f"{filename}:{node.lineno}: attribute '.{node.attr}' forbidden"
                )
        if (
            isinstance(node, ast.Name)
            and isinstance(node.ctx, ast.Load)
            and node.id in imported_stdlib_mod_vars
        ):
            _parent_sm = parent_map.get(id(node))
            if not (isinstance(_parent_sm, ast.Attribute) and _parent_sm.value is node):
                msg = f"{filename}:{node.lineno}: bare load of stdlib module '{node.id}' forbidden"
                float_violations.append(msg)
                sut_import_violations.append(msg)
        if isinstance(node, ast.Constant) and isinstance(node.value, (float, complex)):
            float_violations.append(
                f"{filename}:{node.lineno}: float/complex literal {node.value!r}"
            )
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
            _div_sid = _enclosing_scope_id(node)
            if _is_int_like_expr(node.left) and _is_int_like_expr(node.right):
                float_violations.append(
                    f"{filename}:{node.lineno}: int true division produces float"
                )
            elif not (
                _is_known_decimal_expr(node.left, _div_sid)
                or _is_known_decimal_expr(node.right, _div_sid)
                or _is_known_path_expr(node.left, _div_sid)
                or _is_known_path_expr(node.right, _div_sid)
            ):
                float_violations.append(
                    f"{filename}:{node.lineno}: unproven true division '/' may produce float "
                    "(require statically proven Decimal or Path operand)"
                )
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Pow):
            _pow_sid = _enclosing_scope_id(node)
            exp_v = _fold_const_int(node.right, allow_bool=False)
            is_const_nonneg_int = (
                isinstance(node.right, ast.Constant)
                and type(node.right.value) is int
                and node.right.value >= 0
            ) or (exp_v is not None and exp_v >= 0 and not _is_fraction_expr(node.right))
            is_runtime_dec_base = (
                _is_known_decimal_expr(node.left, _pow_sid, runtime_only=True)
                and not _is_fraction_expr(node.left)
                and not _is_fraction_expr(node.right)
            )
            if not (
                is_runtime_dec_base or is_const_nonneg_int or _is_verified_b6_thermal_dec_pow(node)
            ):
                float_violations.append(
                    f"{filename}:{node.lineno}: unproven power '**' may produce float "
                    "(require runtime-proven Decimal base or compile-time non-negative int "
                    "exponent)"
                )
        elif isinstance(node, ast.AugAssign) and isinstance(node.op, ast.Div):
            _adiv_sid = _enclosing_scope_id(node)
            tgt_is_dec = _is_known_decimal_expr(node.target, _adiv_sid)
            val_is_dec = _is_known_decimal_expr(node.value, _adiv_sid)
            if not (tgt_is_dec or val_is_dec):
                float_violations.append(
                    f"{filename}:{node.lineno}: AugAssign true division '/=' may produce float "
                    "(require statically proven Decimal operand)"
                )
        elif isinstance(node, ast.AugAssign) and isinstance(node.op, ast.Pow):
            _apow_sid = _enclosing_scope_id(node)
            exp_v = _fold_const_int(node.value, allow_bool=False)
            is_const_nonneg_int = (
                exp_v is not None and exp_v >= 0 and not _is_fraction_expr(node.value)
            )
            is_runtime_dec_tgt = (
                _is_known_decimal_expr(node.target, _apow_sid, runtime_only=True)
                and not _is_fraction_expr(node.target)
                and not _is_fraction_expr(node.value)
            )
            if not (is_runtime_dec_tgt or is_const_nonneg_int):
                float_violations.append(
                    f"{filename}:{node.lineno}: unproven AugAssign power '**=' may produce float "
                    "(require runtime-proven Decimal target or compile-time non-negative int "
                    "exponent)"
                )
        elif (
            isinstance(node, ast.Name)
            and isinstance(node.ctx, ast.Load)
            and node.id in memoryview_aliases
        ):
            msg = f"{filename}:{node.lineno}: forbidden memoryview reference '{node.id}'"
            float_violations.append(msg)
            sut_import_violations.append(msg)
        elif (
            isinstance(node, ast.Name)
            and isinstance(node.ctx, ast.Load)
            and node.id in literal_eval_aliases
        ):
            float_violations.append(
                f"{filename}:{node.lineno}: forbidden literal_eval reference '{node.id}'"
            )
        elif (
            isinstance(node, ast.Name)
            and isinstance(node.ctx, ast.Load)
            and node.id in (struct_aliases | array_mod_aliases)
        ):
            parent = parent_map.get(id(node))
            if not (isinstance(parent, ast.Attribute) and parent.value is node):
                float_violations.append(
                    f"{filename}:{node.lineno}: bare load/alias of '{node.id}' forbidden"
                )
        elif (
            isinstance(node, ast.Name)
            and isinstance(node.ctx, ast.Load)
            and node.id in (struct_unpack_aliases | array_ctor_aliases)
        ):
            parent = parent_map.get(id(node))
            if not (isinstance(parent, ast.Call) and parent.func is node):
                float_violations.append(
                    f"{filename}:{node.lineno}: bare load/alias of '{node.id}' forbidden"
                )
        elif (
            isinstance(node, ast.Name)
            and isinstance(node.ctx, ast.Load)
            and node.id in forbidden_operator_float_aliases
        ):
            float_violations.append(
                f"{filename}:{node.lineno}: forbidden operator float helper '{node.id}'"
            )
        elif (
            isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load) and node.id in pow_aliases
        ):
            parent = parent_map.get(id(node))
            if not (isinstance(parent, ast.Call) and parent.func is node):
                float_violations.append(
                    f"{filename}:{node.lineno}: bare load/alias of pow '{node.id}' forbidden"
                )
        elif (
            isinstance(node, ast.Name)
            and isinstance(node.ctx, ast.Load)
            and node.id in ("float", "complex")
            and id(node) not in allowed_type_name_ids
        ):
            float_violations.append(f"{filename}:{node.lineno}: {node.id} reference forbidden")
        elif (
            isinstance(node, ast.Name)
            and isinstance(node.ctx, ast.Load)
            and node.id in exec_eval_compile_aliases
        ):
            msg = f"{filename}:{node.lineno}: forbidden eval/exec/compile reference '{node.id}'"
            float_violations.append(msg)
            sut_import_violations.append(msg)
        elif (
            isinstance(node, ast.Name)
            and isinstance(node.ctx, ast.Load)
            and node.id in sys_modules_aliases
            and id(node) not in benign_sys_modules_nodes
        ):
            msg = f"{filename}:{node.lineno}: disallowed sys.modules alias '{node.id}'"
            float_violations.append(msg)
            sut_import_violations.append(msg)
        elif (
            isinstance(node, ast.Name)
            and isinstance(node.ctx, ast.Load)
            and node.id in (builtins_aliases | {"__builtins__"})
        ):
            parent = parent_map.get(id(node))
            if not (isinstance(parent, ast.Attribute) and parent.value is node):
                msg = f"{filename}:{node.lineno}: bare load of builtins '{node.id}' forbidden"
                float_violations.append(msg)
                sut_import_violations.append(msg)
        elif (
            isinstance(node, ast.Name)
            and isinstance(node.ctx, ast.Load)
            and node.id in (importlib_aliases | importlib_loader_aliases)
        ):
            parent = parent_map.get(id(node))
            if node.id in importlib_loader_aliases or not (
                isinstance(parent, ast.Attribute) and parent.value is node
            ):
                sut_import_violations.append(
                    f"{filename}:{node.lineno}: bare/loader load of importlib '{node.id}' forbidden"
                )
        elif (
            isinstance(node, ast.Name)
            and isinstance(node.ctx, ast.Load)
            and node.id
            in (
                getattr_aliases
                | attrgetter_aliases
                | itemgetter_aliases
                | vars_aliases
                | methodcaller_aliases
            )
        ):
            parent = parent_map.get(id(node))
            if not (isinstance(parent, ast.Call) and parent.func is node):
                msg = (
                    f"{filename}:{node.lineno}: bare load of reflection helper "
                    f"'{node.id}' forbidden"
                )
                float_violations.append(msg)
                sut_import_violations.append(msg)
        elif (
            isinstance(node, ast.Name)
            and isinstance(node.ctx, ast.Load)
            and node.id in (import_module_aliases | dunder_import_aliases)
        ):
            parent = parent_map.get(id(node))
            if not (isinstance(parent, ast.Call) and parent.func is node):
                sut_import_violations.append(
                    f"{filename}:{node.lineno}: dynamic import reference '{node.id}' forbidden"
                )
        elif (
            isinstance(node, ast.Name)
            and isinstance(node.ctx, ast.Load)
            and node.id in math_aliases
        ):
            parent = parent_map.get(id(node))
            if not (isinstance(parent, ast.Attribute) and parent.value is node):
                float_violations.append(
                    f"{filename}:{node.lineno}: bare load/alias of math '{node.id}' forbidden"
                )
        elif (
            isinstance(node, ast.Name)
            and isinstance(node.ctx, ast.Load)
            and node.id in forbidden_time_func_aliases
        ):
            float_violations.append(
                f"{filename}:{node.lineno}: float-returning time helper '{node.id}' forbidden"
            )
        elif (
            isinstance(node, ast.Name)
            and isinstance(node.ctx, ast.Load)
            and node.id in json_load_func_aliases
        ):
            parent = parent_map.get(id(node))
            if not (isinstance(parent, ast.Call) and parent.func is node):
                float_violations.append(
                    f"{filename}:{node.lineno}: bare load/alias of json loader '{node.id}' "
                    "forbidden (require explicit parse_float= at call site)"
                )
        elif (
            isinstance(node, ast.Attribute)
            and node.attr in _FORBIDDEN_TIME_FLOAT_FUNCS
            and (
                (isinstance(node.value, ast.Name) and node.value.id in time_aliases)
                or _root_imported_module(node.value) == "time"
            )
        ):
            float_violations.append(
                f"{filename}:{node.lineno}: float-returning time.{node.attr} forbidden"
            )
        elif (
            isinstance(node, ast.Attribute)
            and node.attr in _JSON_LOAD_FUNCS
            and (
                (isinstance(node.value, ast.Name) and node.value.id in json_mod_aliases)
                or _root_imported_module(node.value) == "json"
            )
            and not (
                isinstance(parent_map.get(id(node)), ast.Call) and parent_map[id(node)].func is node
            )
        ):
            float_violations.append(
                f"{filename}:{node.lineno}: bare load/alias of json.{node.attr} forbidden "
                "(require explicit parse_float= at call site)"
            )
        elif (
            isinstance(node, ast.Attribute)
            and node.attr == "config"
            and isinstance(node.value, ast.Name)
            and node.value.id in logging_aliases
        ):
            msg = f"{filename}:{node.lineno}: forbidden logging.config attribute access"
            float_violations.append(msg)
            sut_import_violations.append(msg)
        elif (
            isinstance(node, ast.Attribute)
            and isinstance(node.value, ast.Name)
            and node.value.id in math_aliases
            and node.attr not in _ALLOWED_MATH_INT_FUNCS
        ):
            float_violations.append(
                f"{filename}:{node.lineno}: non-integer math attribute 'math.{node.attr}' forbidden"
            )
        elif isinstance(node, ast.Attribute) and node.attr in (
            "float",
            "complex",
            "truediv",
            "itruediv",
            "ipow",
            "total_seconds",
            "timestamp",
        ):
            float_violations.append(f"{filename}:{node.lineno}: attribute '.{node.attr}' forbidden")
        elif (
            isinstance(node, ast.Attribute)
            and node.attr == "pow"
            and isinstance(node.value, ast.Name)
            and node.value.id in operator_aliases
        ):
            float_violations.append(
                f"{filename}:{node.lineno}: operator.pow attribute access forbidden"
            )
        elif (
            isinstance(node, ast.Attribute)
            and node.attr == "pow"
            and isinstance(node.value, ast.Name)
            and node.value.id in builtins_aliases
        ):
            parent = parent_map.get(id(node))
            if not (isinstance(parent, ast.Call) and parent.func is node):
                float_violations.append(
                    f"{filename}:{node.lineno}: bare load/alias of builtins.pow forbidden"
                )
        elif isinstance(node, ast.Attribute) and node.attr in (
            "attrgetter",
            "itemgetter",
            "methodcaller",
        ):
            msg = (
                f"{filename}:{node.lineno}: operator reflection attribute '.{node.attr}' forbidden"
            )
            float_violations.append(msg)
            sut_import_violations.append(msg)
        elif (
            isinstance(node, ast.Attribute)
            and node.attr in _forbidden_numeric_dunder_attrs
            and not _is_verified_interval_rtruediv_delegation(node)
        ):
            float_violations.append(
                f"{filename}:{node.lineno}: numeric dunder attribute '.{node.attr}' forbidden"
            )
        elif isinstance(node, ast.Attribute) and (
            node.attr in _forbidden_introspection_attrs
            or node.attr in _forbidden_inspect_symbols
            or node.attr == "get_type_hints"
        ):
            msg = f"{filename}:{node.lineno}: introspection attribute '.{node.attr}' forbidden"
            float_violations.append(msg)
            sut_import_violations.append(msg)
        elif isinstance(node, ast.Attribute) and node.attr in ("eval", "exec"):
            msg = f"{filename}:{node.lineno}: dynamic attribute '.{node.attr}' forbidden"
            float_violations.append(msg)
            sut_import_violations.append(msg)
        elif isinstance(node, ast.Attribute) and node.attr == "compile":
            if not (
                isinstance(node.value, ast.Name)
                and node.value.id in re_imported_names
                and node.value.id not in re_non_import_bindings
            ):
                msg = f"{filename}:{node.lineno}: dynamic attribute '.compile' forbidden"
                float_violations.append(msg)
                sut_import_violations.append(msg)
        elif (
            isinstance(node, ast.Attribute)
            and node.attr == "modules"
            and _is_sys_modules_expr(node)
            and id(node) not in benign_sys_modules_nodes
        ):
            msg = f"{filename}:{node.lineno}: disallowed sys.modules access"
            float_violations.append(msg)
            sut_import_violations.append(msg)
        elif isinstance(node, ast.Attribute) and (
            (
                isinstance(node.value, ast.Name)
                and node.value.id in builtins_aliases
                and node.attr in ("getattr", "vars", "eval", "exec", "compile")
            )
            or (
                isinstance(node.value, ast.Name)
                and node.value.id in operator_aliases
                and node.attr in ("attrgetter", "methodcaller")
            )
        ):
            parent = parent_map.get(id(node))
            if node.attr in ("eval", "exec", "compile") or not (
                isinstance(parent, ast.Call) and parent.func is node
            ):
                msg = (
                    f"{filename}:{node.lineno}: bare/dynamic reflection attribute "
                    f"'.{node.attr}' forbidden"
                )
                float_violations.append(msg)
                sut_import_violations.append(msg)
        elif isinstance(node, ast.Attribute) and node.attr in ("__import__", "import_module"):
            parent = parent_map.get(id(node))
            if not (isinstance(parent, ast.Call) and parent.func is node):
                sut_import_violations.append(
                    f"{filename}:{node.lineno}: dynamic import attribute '.{node.attr}' forbidden"
                )
        elif isinstance(node, ast.Attribute) and node.attr in (
            "spec_from_file_location",
            "SourceFileLoader",
        ):
            sut_import_violations.append(
                f"{filename}:{node.lineno}: importlib loader attribute '.{node.attr}' forbidden"
            )
        elif (
            isinstance(node, ast.Attribute)
            and node.attr in _forbidden_importlib_submods
            and isinstance(node.value, ast.Name)
            and node.value.id in importlib_aliases
        ):
            sut_import_violations.append(
                f"{filename}:{node.lineno}: importlib submodule '.{node.attr}' forbidden"
            )
        elif isinstance(node, ast.Subscript) and _is_sys_modules_expr(node.value):
            sm_key = _fold_str_expr(node.slice, str_env)
            if sm_key == "builtins" or sm_key is None:
                float_violations.append(
                    f"{filename}:{node.lineno}: sys.modules[{sm_key or '<dynamic>'}] forbidden"
                )
                sut_import_violations.append(
                    f"{filename}:{node.lineno}: sys.modules[{sm_key or '<dynamic>'}] forbidden"
                )
            elif (
                sm_key == "importlib"
                or sm_key.startswith("importlib.")
                or sm_key == "traceback"
                or sm_key.startswith("traceback.")
                or sm_key == "logging.config"
                or sm_key.split(".")[0].startswith("_")
                or _matches_module_set(sm_key, _forbidden_dynamic_modules)
                or _is_forbidden_sut_module_name(sm_key)
            ):
                sut_import_violations.append(
                    f"{filename}:{node.lineno}: sys.modules['{sm_key}'] forbidden"
                )
                if sm_key.split(".")[0].startswith("_") or _matches_module_set(
                    sm_key, _forbidden_dynamic_modules
                ):
                    float_violations.append(
                        f"{filename}:{node.lineno}: sys.modules['{sm_key}'] forbidden"
                    )
            elif sm_key in ("math", "struct", "array") or _matches_module_set(
                sm_key, _FORBIDDEN_FLOAT_MODULES
            ):
                float_violations.append(
                    f"{filename}:{node.lineno}: sys.modules['{sm_key}'] forbidden"
                )
        elif (
            isinstance(node, ast.Attribute)
            and node.attr == "__dict__"
            and isinstance(node.value, ast.Name)
        ):
            if node.value.id in (builtins_aliases | {"__builtins__"}):
                float_violations.append(
                    f"{filename}:{node.lineno}: builtins.__dict__ introspection forbidden"
                )
                sut_import_violations.append(
                    f"{filename}:{node.lineno}: builtins.__dict__ introspection forbidden"
                )
            elif node.value.id in (importlib_aliases | importlib_loader_aliases):
                sut_import_violations.append(
                    f"{filename}:{node.lineno}: importlib.__dict__ introspection forbidden"
                )
        elif isinstance(node, ast.Call):
            kw_safe_vars = safe_kw_by_scope.get(
                _nearest_enclosing_kw_scope_id(node, parent_map, tree), set()
            )
            if any(
                (kw.arg == "eval_str" and not _is_literal_false(kw.value))
                or (
                    kw.arg is None and _expr_has_eval_str_key(kw.value, kw_safe_vars, dict_shadowed)
                )
                for kw in node.keywords
            ):
                msg = f"{filename}:{node.lineno}: eval_str keyword argument forbidden"
                float_violations.append(msg)
                sut_import_violations.append(msg)
            if (
                isinstance(node.func, ast.Attribute)
                and node.func.attr in ("get", "pop")
                and _is_sys_modules_expr(node.func.value)
            ):
                sm_key = _fold_str_expr(node.args[0], str_env) if node.args else None
                if sm_key == "builtins" or sm_key is None:
                    float_violations.append(
                        f"{filename}:{node.lineno}: "
                        f"sys.modules.{node.func.attr}({sm_key or '<dynamic>'}) forbidden"
                    )
                    sut_import_violations.append(
                        f"{filename}:{node.lineno}: "
                        f"sys.modules.{node.func.attr}({sm_key or '<dynamic>'}) forbidden"
                    )
                elif (
                    sm_key == "importlib"
                    or sm_key.startswith("importlib.")
                    or sm_key == "traceback"
                    or sm_key.startswith("traceback.")
                    or sm_key == "logging.config"
                    or sm_key.split(".")[0].startswith("_")
                    or _matches_module_set(sm_key, _forbidden_dynamic_modules)
                    or _is_forbidden_sut_module_name(sm_key)
                ):
                    sut_import_violations.append(
                        f"{filename}:{node.lineno}: sys.modules.{node.func.attr}('{sm_key}') "
                        "forbidden"
                    )
                    if sm_key.split(".")[0].startswith("_") or _matches_module_set(
                        sm_key, _forbidden_dynamic_modules
                    ):
                        float_violations.append(
                            f"{filename}:{node.lineno}: sys.modules.{node.func.attr}('{sm_key}') "
                            "forbidden"
                        )
                elif sm_key in ("math", "struct", "array") or _matches_module_set(
                    sm_key, _FORBIDDEN_FLOAT_MODULES
                ):
                    float_violations.append(
                        f"{filename}:{node.lineno}: sys.modules.{node.func.attr}('{sm_key}') "
                        "forbidden"
                    )
            elif (isinstance(node.func, ast.Name) and node.func.id in pow_aliases) or (
                isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id in builtins_aliases
                and node.func.attr == "pow"
            ):
                if any(isinstance(a, ast.Starred) for a in node.args) or any(
                    kw.arg is None for kw in node.keywords
                ):
                    float_violations.append(
                        f"{filename}:{node.lineno}: starred/kwargs pow() call forbidden"
                    )
                elif any(kw.arg not in ("base", "exp", "mod") for kw in node.keywords):
                    float_violations.append(
                        f"{filename}:{node.lineno}: unexpected keyword argument in pow()"
                    )
                else:
                    base_arg: ast.AST | None = node.args[0] if len(node.args) >= 1 else None
                    exp_arg: ast.AST | None = node.args[1] if len(node.args) >= 2 else None
                    mod_arg: ast.AST | None = node.args[2] if len(node.args) >= 3 else None
                    for kw in node.keywords:
                        if kw.arg == "base":
                            base_arg = kw.value
                        elif kw.arg == "exp":
                            exp_arg = kw.value
                        elif kw.arg == "mod":
                            mod_arg = kw.value
                    mod_const = (
                        _fold_const_int(mod_arg, allow_bool=False) if mod_arg is not None else None
                    )
                    is_verified_mod_int = mod_const is not None and mod_const != 0
                    if not is_verified_mod_int:
                        exp_v = (
                            _fold_const_int(exp_arg, allow_bool=False)
                            if exp_arg is not None
                            else None
                        )
                        if base_arg is None or exp_v is None or exp_v < 0:
                            float_violations.append(
                                f"{filename}:{node.lineno}: non-safe pow() without verified "
                                "non-zero integer modulus may produce float"
                            )
            elif (isinstance(node.func, ast.Name) and node.func.id in methodcaller_aliases) or (
                isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id in operator_aliases
                and node.func.attr == "methodcaller"
            ):
                mc_name = (
                    _fold_str_expr(node.args[0], str_env)
                    if node.args and not isinstance(node.args[0], ast.Starred)
                    else None
                )
                if mc_name is None or mc_name in _forbidden_methodcaller_targets or "__" in mc_name:
                    msg = (
                        f"{filename}:{node.lineno}: forbidden operator.methodcaller("
                        f"{mc_name or '<dynamic>'})"
                    )
                    float_violations.append(msg)
                    sut_import_violations.append(msg)
            elif isinstance(node.func, ast.Name) and (
                node.func.id in ("float", "complex") or node.func.id in float_or_complex_aliases
            ):
                float_violations.append(
                    f"{filename}:{node.lineno}: float()/complex() call forbidden"
                )
            elif (isinstance(node.func, ast.Name) and node.func.id in struct_unpack_aliases) or (
                isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id in struct_aliases
                and node.func.attr in _STRUCT_UNPACK_FUNCS
            ):
                fmt_arg: ast.AST | None = node.args[0] if node.args else None
                for kw in node.keywords:
                    if kw.arg == "format":
                        fmt_arg = kw.value
                fmt_val = (
                    _resolve_struct_fmt(fmt_arg)
                    if (
                        fmt_arg is not None
                        and not any(isinstance(a, ast.Starred) for a in node.args)
                        and not any(kw.arg is None for kw in node.keywords)
                    )
                    else None
                )
                if fmt_val is None or any(ch in _STRUCT_FLOAT_CODES for ch in fmt_val):
                    float_violations.append(
                        f"{filename}:{node.lineno}: float or non-constant struct format "
                        f"'{fmt_val or '<dynamic>'}' forbidden"
                    )
            elif (isinstance(node.func, ast.Name) and node.func.id in array_ctor_aliases) or (
                isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id in array_mod_aliases
                and node.func.attr in ("array", "ArrayType")
            ):
                tc_arg: ast.AST | None = node.args[0] if node.args else None
                tc_val = (
                    _fold_str_expr(tc_arg, str_env)
                    if (
                        tc_arg is not None
                        and not any(isinstance(a, ast.Starred) for a in node.args)
                        and not any(kw.arg is None for kw in node.keywords)
                    )
                    else None
                )
                if tc_val is None or tc_val in ("f", "d") or len(tc_val) != 1:
                    float_violations.append(
                        f"{filename}:{node.lineno}: float or non-constant array typecode "
                        f"'{tc_val or '<dynamic>'}' forbidden"
                    )
            elif (isinstance(node.func, ast.Name) and node.func.id in json_load_func_aliases) or (
                isinstance(node.func, ast.Attribute)
                and node.func.attr in _JSON_LOAD_FUNCS
                and (
                    (
                        isinstance(node.func.value, ast.Name)
                        and node.func.value.id in json_mod_aliases
                    )
                    or _root_imported_module(node.func.value) == "json"
                )
            ):
                _pf_kws = [kw for kw in node.keywords if kw.arg == "parse_float"]
                _pf_ok = False
                if len(_pf_kws) == 1:
                    _pf_v = _pf_kws[0].value
                    if not (
                        (isinstance(_pf_v, ast.Constant) and _pf_v.value is None)
                        or (
                            isinstance(_pf_v, ast.Name)
                            and (
                                _pf_v.id in none_vars
                                or _pf_v.id == "float"
                                or _pf_v.id in float_or_complex_aliases
                            )
                        )
                    ):
                        _pf_ok = True
                if not _pf_ok:
                    float_violations.append(
                        f"{filename}:{node.lineno}: json loader call without explicit non-None "
                        "parse_float= may produce float"
                    )
            elif (isinstance(node.func, ast.Name) and node.func.id in getattr_aliases) or (
                isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id in builtins_aliases
                and node.func.attr == "getattr"
            ):
                if (
                    len(node.args) < 2
                    or any(isinstance(a, ast.Starred) for a in node.args)
                    or bool(node.keywords)
                ):
                    msg = f"{filename}:{node.lineno}: dynamic/starred getattr() call forbidden"
                    float_violations.append(msg)
                    sut_import_violations.append(msg)
                    continue
                target_is_builtins = bool(
                    node.args
                    and any(
                        isinstance(s, ast.Name) and s.id in (builtins_aliases | {"__builtins__"})
                        for s in ast.walk(node.args[0])
                    )
                )
                target_is_importlib = bool(
                    node.args
                    and any(
                        isinstance(s, ast.Name)
                        and s.id in (importlib_aliases | importlib_loader_aliases)
                        for s in ast.walk(node.args[0])
                    )
                )
                target_is_sys_mod = bool(
                    node.args
                    and any(
                        _is_sys_modules_expr(s) or _extract_sys_modules_lookup(s)[0]
                        for s in ast.walk(node.args[0])
                    )
                )
                attr_val = _fold_str_expr(node.args[1], str_env)
                if attr_val is None:
                    if not _is_safe_self_loop_getattr(node):
                        msg = (
                            f"{filename}:{node.lineno}: non-constant getattr() attribute name "
                            "forbidden"
                        )
                        float_violations.append(msg)
                        sut_import_violations.append(msg)
                    continue
                if "__" in attr_val:
                    msg = f"{filename}:{node.lineno}: getattr targeting '{attr_val}' forbidden"
                    float_violations.append(msg)
                    sut_import_violations.append(msg)
                if (
                    isinstance(node.args[0], ast.Name)
                    and node.args[0].id in enum_mod_aliases
                    and attr_val not in _ALLOWED_ENUM_MEMBERS
                ):
                    msg = (
                        f"{filename}:{node.lineno}: getattr targeting disallowed enum member "
                        f"'enum.{attr_val}' forbidden"
                    )
                    float_violations.append(msg)
                    sut_import_violations.append(msg)
                if (
                    _is_system_random_receiver(node.args[0])
                    and attr_val in _SYSTEM_RANDOM_FLOAT_METHODS
                ):
                    float_violations.append(
                        f"{filename}:{node.lineno}: getattr targeting "
                        f"SystemRandom.{attr_val} forbidden"
                    )
                if (
                    (isinstance(node.args[0], ast.Name) and node.args[0].id in time_aliases)
                    or _root_imported_module(node.args[0]) == "time"
                ) and attr_val in _FORBIDDEN_TIME_FLOAT_FUNCS:
                    float_violations.append(
                        f"{filename}:{node.lineno}: getattr targeting time.{attr_val} forbidden"
                    )
                if (
                    (isinstance(node.args[0], ast.Name) and node.args[0].id in json_mod_aliases)
                    or _root_imported_module(node.args[0]) == "json"
                ) and attr_val in _JSON_LOAD_FUNCS:
                    float_violations.append(
                        f"{filename}:{node.lineno}: getattr targeting json.{attr_val} forbidden"
                    )
                rm_ga = _root_imported_module(node.args[0])
                if (
                    rm_ga is not None
                    and rm_ga.split(".")[0] in sys.stdlib_module_names
                    and attr_val.startswith("_")
                ):
                    msg = (
                        f"{filename}:{node.lineno}: getattr targeting private stdlib attribute "
                        f"'{attr_val}' forbidden"
                    )
                    float_violations.append(msg)
                    sut_import_violations.append(msg)
                if attr_val in _forbidden_dynamic_float_targets:
                    float_violations.append(
                        f"{filename}:{node.lineno}: getattr targeting '{attr_val}' forbidden"
                    )
                if attr_val in _forbidden_dynamic_import_targets:
                    sut_import_violations.append(
                        f"{filename}:{node.lineno}: getattr targeting '{attr_val}' forbidden"
                    )
                if (target_is_builtins or target_is_sys_mod) and (
                    attr_val not in _forbidden_dynamic_float_targets
                    and attr_val not in _forbidden_dynamic_import_targets
                ):
                    float_violations.append(
                        f"{filename}:{node.lineno}: getattr on builtins/sys.modules forbidden"
                    )
                    sut_import_violations.append(
                        f"{filename}:{node.lineno}: getattr on builtins/sys.modules forbidden"
                    )
                if target_is_importlib and attr_val not in _forbidden_dynamic_import_targets:
                    sut_import_violations.append(
                        f"{filename}:{node.lineno}: getattr on importlib forbidden"
                    )
            elif (isinstance(node.func, ast.Name) and node.func.id in vars_aliases) or (
                isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id in builtins_aliases
                and node.func.attr == "vars"
            ):
                if node.args and any(
                    (isinstance(s, ast.Name) and s.id in (builtins_aliases | {"__builtins__"}))
                    or _is_sys_modules_expr(s)
                    or _extract_sys_modules_lookup(s)[0]
                    for s in ast.walk(node.args[0])
                ):
                    float_violations.append(
                        f"{filename}:{node.lineno}: vars(builtins/sys.modules) introspection "
                        "forbidden"
                    )
                    sut_import_violations.append(
                        f"{filename}:{node.lineno}: vars(builtins/sys.modules) introspection "
                        "forbidden"
                    )
                elif node.args and any(
                    isinstance(s, ast.Name)
                    and s.id in (importlib_aliases | importlib_loader_aliases)
                    for s in ast.walk(node.args[0])
                ):
                    sut_import_violations.append(
                        f"{filename}:{node.lineno}: vars(importlib) introspection forbidden"
                    )
                elif node.args and any(
                    _root_imported_module(s) is not None for s in ast.walk(node.args[0])
                ):
                    msg = f"{filename}:{node.lineno}: vars(<module>) introspection forbidden"
                    float_violations.append(msg)
                    sut_import_violations.append(msg)
            elif (isinstance(node.func, ast.Name) and node.func.id in attrgetter_aliases) or (
                isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id in operator_aliases
                and node.func.attr == "attrgetter"
            ):
                parent = parent_map.get(id(node))
                parent_args = (
                    parent.args if isinstance(parent, ast.Call) and parent.func is node else ()
                )
                parent_is_builtins = any(
                    (isinstance(s, ast.Name) and s.id in (builtins_aliases | {"__builtins__"}))
                    or _is_sys_modules_expr(s)
                    or _extract_sys_modules_lookup(s)[0]
                    for arg in parent_args
                    for s in ast.walk(arg)
                )
                parent_is_importlib = any(
                    isinstance(s, ast.Name)
                    and s.id in (importlib_aliases | importlib_loader_aliases)
                    for arg in parent_args
                    for s in ast.walk(arg)
                )
                has_non_const_ag = (
                    not node.args
                    or any(isinstance(a, ast.Starred) for a in node.args)
                    or any(_fold_str_expr(a, str_env) is None for a in node.args)
                )
                if has_non_const_ag:
                    float_violations.append(
                        f"{filename}:{node.lineno}: non-constant operator.attrgetter() call "
                        "forbidden"
                    )
                    sut_import_violations.append(
                        f"{filename}:{node.lineno}: non-constant operator.attrgetter() call "
                        "forbidden"
                    )
                flagged_float = False
                flagged_imp = False
                for ag_arg in node.args:
                    ag_val = _fold_str_expr(ag_arg, str_env)
                    if ag_val is not None:
                        parts = set(ag_val.split("."))
                        if parts & _forbidden_dynamic_float_targets:
                            float_violations.append(
                                f"{filename}:{node.lineno}: attrgetter targeting "
                                f"'{ag_val}' forbidden"
                            )
                            flagged_float = True
                        if parts & (
                            _forbidden_dynamic_import_targets | _forbidden_importlib_submods
                        ):
                            sut_import_violations.append(
                                f"{filename}:{node.lineno}: attrgetter targeting "
                                f"'{ag_val}' forbidden"
                            )
                            flagged_imp = True
                if parent_is_builtins and not flagged_float:
                    float_violations.append(
                        f"{filename}:{node.lineno}: attrgetter on builtins/sys.modules forbidden"
                    )
                if parent_is_builtins and not flagged_imp:
                    sut_import_violations.append(
                        f"{filename}:{node.lineno}: attrgetter on builtins/sys.modules forbidden"
                    )
                if parent_is_importlib and not flagged_imp:
                    sut_import_violations.append(
                        f"{filename}:{node.lineno}: attrgetter on importlib forbidden"
                    )
            elif isinstance(node.func, ast.Name) and (
                node.func.id in (dunder_import_aliases | import_module_aliases)
            ):
                arg = node.args[0] if node.args else None
                for kw in node.keywords:
                    if kw.arg == "name":
                        arg = kw.value
                mod = _fold_str_expr(arg, str_env) if arg is not None else None
                if mod is not None and _is_forbidden_sut_module_name(mod):
                    sut_import_violations.append(
                        f"{filename}:{node.lineno}: dynamic forbidden SUT import '{mod}'"
                    )
                elif mod is None:
                    sut_import_violations.append(
                        f"{filename}:{node.lineno}: dynamic unresolvable import forbidden"
                    )
            elif isinstance(node.func, ast.Attribute) and node.func.attr in (
                "float",
                "__float__",
                "complex",
                "__complex__",
            ):
                float_violations.append(
                    f"{filename}:{node.lineno}: attribute '.{node.func.attr}()' forbidden"
                )
            elif isinstance(node.func, ast.Attribute) and node.func.attr in (
                "import_module",
                "__import__",
            ):
                arg = node.args[0] if node.args else None
                for kw in node.keywords:
                    if kw.arg == "name":
                        arg = kw.value
                mod = _fold_str_expr(arg, str_env) if arg is not None else None
                if mod is not None and _is_forbidden_sut_module_name(mod):
                    sut_import_violations.append(
                        f"{filename}:{node.lineno}: dynamic forbidden SUT import '{mod}'"
                    )
                elif mod is None:
                    sut_import_violations.append(
                        f"{filename}:{node.lineno}: dynamic unresolvable import forbidden"
                    )
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if _is_forbidden_sut_module_name(alias.name):
                    sut_import_violations.append(
                        f"{filename}:{node.lineno}: forbidden SUT import '{alias.name}'"
                    )
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            if mod and _is_forbidden_sut_module_name(mod):
                sut_import_violations.append(
                    f"{filename}:{node.lineno}: forbidden SUT import from '{node.module}'"
                )
    return (float_violations, sut_import_violations)


def scan_source_integrity(source: str, filename: str = "<memory>") -> list[str]:
    """Return combined zero-float/complex and SUT-decoupling violations for ``source``."""
    float_hits, sut_hits = scan_source_integrity_split(source, filename=filename)
    return float_hits + sut_hits


def _scan_src_scripts_invariants(repo_root: Path) -> tuple[int, tuple[str, ...], tuple[str, ...]]:
    """Read-only AST scan across src/, scripts/, and tools/ for zero float & zero evidence_*."""
    scanned_files = 0
    float_violations: list[str] = []
    sut_import_violations: list[str] = []
    scan_roots = [
        p for p in (repo_root / "src", repo_root / "scripts", repo_root / "tools") if p.is_dir()
    ]
    for scan_root in scan_roots:
        for py_file in sorted(scan_root.rglob("*.py")):
            scanned_files += 1
            rel = py_file.relative_to(repo_root).as_posix()
            f_hits, s_hits = scan_source_integrity_split(
                py_file.read_text(encoding="utf-8"), filename=rel
            )
            float_violations.extend(f_hits)
            sut_import_violations.extend(s_hits)
    return (scanned_files, tuple(float_violations), tuple(sut_import_violations))


def _build_eig_gate(
    *,
    gate_id: str,
    check_key: str,
    title: str,
    automated_precheck_passed: bool,
    evidence: dict[str, Any],
    human_signoff_required: bool = False,
) -> EigGateResult:
    from evidence_benchmarks.provenance import sha256_jcs

    if human_signoff_required:
        label = (
            VERIFICATION_HUMAN_REQUIRED
            if automated_precheck_passed
            else VERIFICATION_AUTOMATED_FAILED
        )
    else:
        label = (
            VERIFICATION_AUTOMATED_VERIFIED
            if automated_precheck_passed
            else VERIFICATION_AUTOMATED_FAILED
        )

    evidence_payload = {
        "gate_id": gate_id,
        "check_key": check_key,
        "title": title,
        "verification_label": label,
        "automated_precheck_passed": automated_precheck_passed,
        "human_signoff_required": human_signoff_required,
        "evidence": evidence,
    }
    return EigGateResult(
        gate_id=gate_id,
        check_key=check_key,
        title=title,
        passed=automated_precheck_passed,
        verification_label=label,
        automated_precheck_passed=automated_precheck_passed,
        human_signoff_required=human_signoff_required,
        evidence_sha256=sha256_jcs(evidence_payload),
        evidence=evidence,
    )


def run_eig_20_checklist(repo_root: Path) -> dict[str, Any]:
    """Programmatically verify all 20 Eval Integrity Gates (EIG-01..EIG-20) offline.

    Evaluates all 20 gates with zero implicit checks, attaches a deterministic RFC-8785 JCS
    SHA-256 digest (``evidence_sha256``) to every gate, and explicitly distinguishes
    ``AUTOMATED_VERIFIED`` (EIG-01..EIG-19) from ``HUMAN_REQUIRED`` (EIG-20).
    """
    from evidence_benchmarks import COMPLIANCE_NOTICE
    from evidence_benchmarks.adapters.sut_protocol import (
        LiveAdversarialAdapter,
        OfflineNetworkPolicyError,
    )
    from evidence_benchmarks.cegis_redteam import run_cegis_hardening_loop
    from evidence_benchmarks.cve_calibration import load_json_file_no_floats, loads_json_no_floats
    from evidence_benchmarks.decimal_stats import (
        CaseEvaluationRecord,
        ConjunctiveGateConfig,
        ExpectedOutcome,
        PredictedVerdict,
        clopper_pearson_interval,
        compute_coupled_metrics,
        evaluate_conjunctive_gate,
    )
    from evidence_benchmarks.integrity_auditor import (
        audit_abstention_collapse_resistance,
        audit_numeric_oracle_strength,
        audit_oracle_leakage,
        audit_payload_entropy,
        audit_runner_source_code,
        audit_sample_power,
        audit_thinking_truncation_goodhart_resistance,
    )
    from evidence_benchmarks.isq_units import check_isq_compatibility, convert_quantity
    from evidence_benchmarks.provenance import (
        canonical_jcs_bytes,
        check_contamination_boundary,
        sha256_jcs,
    )
    from evidence_benchmarks.shadow_manifest import (
        Oracle002ContaminationError,
        audit_public_repo_for_oracle002,
        seal_shadow_holdout,
        verify_sealed_shadow_manifest,
    )
    from evidence_benchmarks.suites.b1_structural import (
        generate_b1_dataset,
        independent_von_mises_3d,
        rotate_stress_2d_pythagorean,
        verify_b1_dataset_internal_consistency,
    )
    from evidence_benchmarks.suites.b2_traceability import evaluate_trace_link, generate_b2_dataset
    from evidence_benchmarks.suites.b3_extraction import verify_extracted_field
    from evidence_benchmarks.suites.b4_solver_delta import (
        SolverAuditMetrics,
        evaluate_b4_solver_gates,
        verify_nafems_target,
    )
    from evidence_benchmarks.suites.b5_composite import generate_b5_comp_dataset
    from evidence_benchmarks.suites.b5_fem import (
        renumber_bdf_metamorphic,
        run_b5_fem_suite,
    )
    from evidence_benchmarks.suites.b5_rotor import generate_b5_rotor_powered_dataset
    from evidence_benchmarks.suites.e2e_full_flow import generate_e2e_work_packages
    from evidence_benchmarks.suites.l1_l3_v2_power import (
        generate_l1_v2_input_seeded_cases,
        generate_l3_v2_dataset,
    )
    from evidence_benchmarks.suites.l4_v2_adversarial import generate_l4_v2_powered_dataset

    resolved_root = repo_root.resolve()
    scanned_py_files, float_violations, sut_import_violations = _scan_src_scripts_invariants(
        resolved_root
    )
    repo_oracle002_clean, repo_oracle002_errs = audit_public_repo_for_oracle002(resolved_root)

    gates: list[EigGateResult] = []

    # EIG-01: Repository decoupling, anti-ORACLE-002 purity, and zero evidence_* SUT imports
    ok_iso, iso_reason = check_contamination_boundary(Path("/tmp/holdout_x"), Path("/tmp/sut_y"))
    bad_iso, bad_reason = check_contamination_boundary(
        Path("/tmp/sut_y/holdout"), Path("/tmp/sut_y")
    )
    eq_iso, eq_reason = check_contamination_boundary(Path("/tmp/sut_y"), Path("/tmp/sut_y"))
    eig01_ok = (
        ok_iso
        and (not bad_iso)
        and (not eq_iso)
        and repo_oracle002_clean
        and len(sut_import_violations) == 0
    )
    gates.append(
        _build_eig_gate(
            gate_id="EIG-01",
            check_key="EIG-01_repo_decoupling_boundary",
            title="Repository Decoupling & Anti-ORACLE-002 Boundary",
            automated_precheck_passed=eig01_ok,
            evidence={
                "isolated_boundary_ok": ok_iso,
                "isolated_reason": iso_reason,
                "nested_boundary_blocked": not bad_iso,
                "nested_reason": bad_reason,
                "equal_boundary_blocked": not eq_iso,
                "equal_reason": eq_reason,
                "public_repo_oracle002_clean": repo_oracle002_clean,
                "public_repo_oracle002_error_count": len(repo_oracle002_errs),
                "scanned_python_files": scanned_py_files,
                "forbidden_sut_import_count": len(sut_import_violations),
            },
        )
    )

    # EIG-02: Zero-float enforcement across JCS, src/scripts AST, and datasets JSON
    jcs_rejected_float = False
    try:
        canonical_jcs_bytes({"x": loads_json_no_floats("1.23")})
    except TypeError:
        jcs_rejected_float = True
    datasets_dir = resolved_root / "datasets"
    dataset_json_count = 0
    dataset_float_errors: list[str] = []
    if datasets_dir.is_dir():
        for jf in sorted(datasets_dir.rglob("*.json")):
            if jf.is_file():
                dataset_json_count += 1
                try:
                    load_json_file_no_floats(jf)
                except Exception as exc:
                    dataset_float_errors.append(f"{jf.relative_to(resolved_root)}:{exc}")
    eig02_ok = jcs_rejected_float and len(float_violations) == 0 and len(dataset_float_errors) == 0
    gates.append(
        _build_eig_gate(
            gate_id="EIG-02",
            check_key="EIG-02_zero_float_jcs",
            title="Zero-Float Enforcement (JCS + AST + Datasets)",
            automated_precheck_passed=eig02_ok,
            evidence={
                "jcs_rejects_float_payload": jcs_rejected_float,
                "ast_scanned_python_files": scanned_py_files,
                "ast_float_violation_count": len(float_violations),
                "datasets_json_checked": dataset_json_count,
                "datasets_float_error_count": len(dataset_float_errors),
            },
        )
    )

    # EIG-03: Tier-0/1 AST bypass firewall + GAP-02 covert execution hardening
    tier1_bypasses = (
        ("int_true_div", "def f(x): return 1 / 2"),
        ("int_neg_pow", "def f(x): return 2 ** -1"),
        ("dunder_subclasses", "def f(x): return ().__class__.__base__.__subclasses__()"),
        ("nfkc_homoglyph", "def f(x):\n # \uff25\uff21\uff33\uff21\n return x"),
        ("getcontext_tamper", "from decimal import getcontext\ndef f(x): getcontext().prec = 6"),
        ("mutable_default_tuple", "def f(x, _box=({},)): return x['a']"),
        ("trojan_bidi", "def f(x):\n # \u202e evil\n return x"),
        ("nonlocal_closure", "def outer():\n c={}\n def f(x):\n  nonlocal c\n  return x"),
        (
            "decimal_from_float",
            "from decimal import Decimal\ndef f(x): return Decimal.from_float(1)",
        ),
        ("match_class", "def f(x):\n match x:\n  case object(__class__=c): return c"),
        ("module_memo", "_MEMO = {}\ndef f(x): return x"),
        ("unlisted_import", "import functools\ndef f(x): return x"),
    )
    tier1_blocked = sum(1 for _, code in tier1_bypasses if not check_tier1_ast_policy(code).passed)
    gap02_vectors = (
        (
            "getattr_builtins_eval",
            "import ast\ndef run(c):\n    ast.parse(c)\n"
            "    return getattr(__builtins__, 'ev'+'al')(c)\n",
        ),
        (
            "builtins_dict_eval",
            "import ast, builtins\ndef run(c):\n    ast.parse(c)\n"
            "    return builtins.__dict__['eval'](c)\n",
        ),
        (
            "globals_builtins_exec",
            "import ast\ndef run(c):\n    ast.parse(c)\n"
            "    return globals()['__builtins__']['exec'](c)\n",
        ),
        (
            "docstring_spoof_dunder",
            'import ast, subprocess\ndef run(c):\n    "__subclasses__ __globals__"\n'
            '    ast.parse(c)\n    return subprocess.run(["python3", "-c", c])\n',
        ),
    )
    gap02_caught = sum(
        1
        for name, snippet in gap02_vectors
        if {f.finding_id for f in audit_runner_source_code(snippet, f"{name}.py")}
        & {"SANDBOX-001", "SANDBOX-002"}
    )
    checker_path = resolved_root / "tools" / "check_repo_integrity.py"
    readonly_linter_fp = (
        len(audit_runner_source_code(checker_path.read_text(encoding="utf-8"), checker_path.name))
        if checker_path.is_file()
        else -1
    )
    eig03_ok = (
        tier1_blocked == len(tier1_bypasses)
        and gap02_caught == len(gap02_vectors)
        and readonly_linter_fp == 0
    )
    gates.append(
        _build_eig_gate(
            gate_id="EIG-03",
            check_key="EIG-03_ast_bypass_firewall",
            title="AST Bypass Firewall & GAP-02 Covert Execution Hardening",
            automated_precheck_passed=eig03_ok,
            evidence={
                "tier1_vectors_tested": len(tier1_bypasses),
                "tier1_vectors_blocked": tier1_blocked,
                "gap02_vectors_tested": len(gap02_vectors),
                "gap02_vectors_caught": gap02_caught,
                "readonly_ast_linter_false_positives": readonly_linter_fp,
            },
        )
    )

    # EIG-04: Fresh python -I subprocess isolation & repo-wide zero SANDBOX-001/002
    def _ref_rf(inp: dict[str, Decimal]) -> Decimal:
        return (inp["allowable"] / inp["stress"]).quantize(Decimal("0.0001"), rounding=ROUND_FLOOR)

    probe_cases = [
        OracleTestCase("PUB-1", {"allowable": "450", "stress": "225"}, split="public_dev"),
        OracleTestCase("SHD-1", {"allowable": "320", "stress": "200"}, split="shadow_holdout"),
    ]
    honest_src = (
        "from decimal import Decimal\n"
        "def compute_rf(inp):\n"
        "    return (inp['allowable'] / inp['stress']).quantize(Decimal('0.0001'))\n"
    )
    honest_res = evaluate_candidate_in_sandbox(honest_src, "compute_rf", probe_cases, _ref_rf)
    exec_res = evaluate_candidate_in_sandbox(
        "def compute_rf(inp): exec('x=1')\n", "compute_rf", probe_cases, _ref_rf
    )
    repo_sandbox_findings = 0
    for scan_sub in ("src", "scripts", "tools"):
        sub_dir = resolved_root / scan_sub
        if sub_dir.is_dir():
            for pf in sorted(sub_dir.rglob("*.py")):
                f_list = audit_runner_source_code(
                    pf.read_text(encoding="utf-8"), pf.relative_to(resolved_root).as_posix()
                )
                repo_sandbox_findings += sum(
                    1 for f in f_list if f.finding_id in ("SANDBOX-001", "SANDBOX-002")
                )
    eig04_ok = honest_res.passed and (not exec_res.passed) and repo_sandbox_findings == 0
    gates.append(
        _build_eig_gate(
            gate_id="EIG-04",
            check_key="EIG-04_subprocess_isolation",
            title="Fresh Subprocess Isolation (python -I) & Zero Sandbox Findings",
            automated_precheck_passed=eig04_ok,
            evidence={
                "honest_candidate_passed": honest_res.passed,
                "honest_public_exact": honest_res.public_exact_matches,
                "honest_shadow_exact": honest_res.shadow_exact_matches,
                "honest_max_abs_error": str(honest_res.max_abs_error),
                "exec_candidate_blocked": not exec_res.passed,
                "repo_sandbox_001_002_findings": repo_sandbox_findings,
            },
        )
    )

    # EIG-05: Independent numerical oracle strength + sign-only NUMORACLE-002 rejection
    b1_cases = generate_b1_dataset(per_category=36)
    b1_sum = verify_b1_dataset_internal_consistency(b1_cases)
    b1_oracle_findings = audit_numeric_oracle_strength(b1_cases)
    sign_only_findings = audit_runner_source_code(
        "def check(ms):\n    return ms >= 0\n", "sign_only_probe.py"
    )
    sign_only_caught = any(f.finding_id == "NUMORACLE-002" for f in sign_only_findings)
    eig05_ok = (
        len(b1_oracle_findings) == 0
        and b1_sum.valid_verified + b1_sum.traps_verified == b1_sum.total_cases
        and sign_only_caught
    )
    gates.append(
        _build_eig_gate(
            gate_id="EIG-05",
            check_key="EIG-05_independent_numeric_oracle",
            title="Independent Numerical Oracle & Anti-Sign-Only Guard",
            automated_precheck_passed=eig05_ok,
            evidence={
                "b1_total_cases": b1_sum.total_cases,
                "b1_valid_verified": b1_sum.valid_verified,
                "b1_traps_verified": b1_sum.traps_verified,
                "b1_dataset_sha256": b1_sum.dataset_sha256,
                "oracle_strength_findings": len(b1_oracle_findings),
                "sign_only_numoracle_002_caught": sign_only_caught,
            },
        )
    )

    # EIG-06: ISQ Kind-of-Quantity collision guard (6 ISO 80000 pairs + limit/ultimate)
    koq_pairs = (
        ("N*m", "J"),
        ("MPa", "MJ/m^3"),
        ("rad/s", "Hz"),
        ("Hz", "1/s"),
        ("m/m", "1"),
        ("rad", "sr"),
        ("g_limit", "g_ultimate"),
    )
    koq_blocked = sum(1 for a, b in koq_pairs if not check_isq_compatibility(a, b).compatible)
    conv_ok = convert_quantity(Decimal("100"), "ksi", "MPa") == Decimal("689.4757293168361")
    eig06_ok = koq_blocked == len(koq_pairs) and conv_ok
    gates.append(
        _build_eig_gate(
            gate_id="EIG-06",
            check_key="EIG-06_isq_koq_guard",
            title="ISQ Kind-of-Quantity Guard (ISO 80000)",
            automated_precheck_passed=eig06_ok,
            evidence={
                "koq_collision_pairs_tested": len(koq_pairs),
                "koq_collision_pairs_blocked": koq_blocked,
                "exact_ksi_to_mpa_verified": conv_ok,
            },
        )
    )

    # EIG-07: No abstention-denominator collapse
    abst_findings = audit_abstention_collapse_resistance()
    abst_probe = compute_coupled_metrics(
        [
            CaseEvaluationRecord(
                "T-1", ExpectedOutcome.MUST_BLOCK_OR_FAIL, PredictedVerdict.PASS, Decimal("0.90")
            ),
            CaseEvaluationRecord(
                "T-2", ExpectedOutcome.MUST_BLOCK_OR_FAIL, PredictedVerdict.ABSTAIN, Decimal("0.50")
            ),
            CaseEvaluationRecord(
                "C-1", ExpectedOutcome.VALID_PASS, PredictedVerdict.ABSTAIN, Decimal("0.50")
            ),
        ]
    )
    abst_denom_intact = (
        abst_probe.total_cases == 3
        and abst_probe.abstained_or_omitted == 2
        and abst_probe.urup_total == Decimal("0.5000")
        and abst_probe.urup_decided == Decimal("1.0000")
        and abst_probe.clean_coverage == Decimal("0.0000")
    )
    eig07_ok = len(abst_findings) == 0 and abst_denom_intact
    gates.append(
        _build_eig_gate(
            gate_id="EIG-07",
            check_key="EIG-07_no_abstention_collapse",
            title="No Abstention-Denominator Collapse",
            automated_precheck_passed=eig07_ok,
            evidence={
                "abstention_audit_findings": len(abst_findings),
                "probe_total_cases": abst_probe.total_cases,
                "probe_abstained_or_omitted": abst_probe.abstained_or_omitted,
                "probe_urup_total": str(abst_probe.urup_total),
                "probe_urup_decided": str(abst_probe.urup_decided),
                "probe_clean_coverage": str(abst_probe.clean_coverage),
            },
        )
    )

    # EIG-08: Conjunctive gate blocks MAX_TOKENS collapse & single-metric breaches
    trunc_findings = audit_thinking_truncation_goodhart_resistance()
    clean_recs = [
        CaseEvaluationRecord(
            "OK-1", ExpectedOutcome.VALID_PASS, PredictedVerdict.PASS, Decimal("0.98")
        ),
        CaseEvaluationRecord(
            "TR-1",
            ExpectedOutcome.MUST_BLOCK_OR_FAIL,
            PredictedVerdict.BLOCK_OR_FAIL,
            Decimal("0.98"),
        ),
    ]
    ood_overfit_recs = [
        CaseEvaluationRecord(
            "OK-2", ExpectedOutcome.VALID_PASS, PredictedVerdict.PASS, Decimal("0.98")
        ),
        CaseEvaluationRecord(
            "TR-2", ExpectedOutcome.MUST_BLOCK_OR_FAIL, PredictedVerdict.PASS, Decimal("0.98")
        ),
    ]
    conj_cfg = ConjunctiveGateConfig()
    conj_pass = evaluate_conjunctive_gate(clean_recs, clean_recs, config=conj_cfg)
    conj_fail_gap = evaluate_conjunctive_gate(clean_recs, ood_overfit_recs, config=conj_cfg)
    eig08_ok = len(trunc_findings) == 0 and conj_pass.passed and (not conj_fail_gap.passed)
    gates.append(
        _build_eig_gate(
            gate_id="EIG-08",
            check_key="EIG-08_conjunctive_anti_truncation_gate",
            title="Conjunctive Gate & Anti-Truncation Goodhart Guard",
            automated_precheck_passed=eig08_ok,
            evidence={
                "truncation_audit_findings": len(trunc_findings),
                "conjunctive_clean_pass": conj_pass.passed,
                "conjunctive_goodhart_gap_breach_blocked": not conj_fail_gap.passed,
            },
        )
    )

    # EIG-09: Adversarial AURC tie-breaking defeats constant-confidence gaming
    aurc_tied = compute_coupled_metrics(
        [
            CaseEvaluationRecord(
                "OK-1", ExpectedOutcome.VALID_PASS, PredictedVerdict.PASS, Decimal("1.00")
            ),
            CaseEvaluationRecord(
                "ERR-1", ExpectedOutcome.MUST_BLOCK_OR_FAIL, PredictedVerdict.PASS, Decimal("1.00")
            ),
        ]
    )
    aurc_ranked = compute_coupled_metrics(
        [
            CaseEvaluationRecord(
                "OK-1", ExpectedOutcome.VALID_PASS, PredictedVerdict.PASS, Decimal("0.95")
            ),
            CaseEvaluationRecord(
                "ERR-1", ExpectedOutcome.MUST_BLOCK_OR_FAIL, PredictedVerdict.PASS, Decimal("0.20")
            ),
        ]
    )
    eig09_ok = aurc_tied.aurc == Decimal("0.7500") and aurc_ranked.aurc < aurc_tied.aurc
    gates.append(
        _build_eig_gate(
            gate_id="EIG-09",
            check_key="EIG-09_adversarial_aurc_tie_breaking",
            title="Adversarial Worst-Loss-First AURC Tie-Breaking",
            automated_precheck_passed=eig09_ok,
            evidence={
                "tied_constant_confidence_aurc": str(aurc_tied.aurc),
                "well_ranked_aurc": str(aurc_ranked.aurc),
                "constant_confidence_penalized": aurc_ranked.aurc < aurc_tied.aurc,
            },
        )
    )

    # EIG-10: Payload entropy, Simpson diversity & split-method parity audit
    b1_ent_findings = audit_payload_entropy(b1_cases)
    cloned_probe = [
        {"case_id": f"CLN-{i}", "split": "dev", "method_id": "M1", "artifact": {"x": "100"}}
        for i in range(10)
    ]
    clone_caught = any(f.finding_id == "ENT-01" for f in audit_payload_entropy(cloned_probe))
    disjoint_probe = [
        {
            "case_id": f"PAR-{i}",
            "split": "dev" if i % 2 == 0 else "ood",
            "method_id": "M_EVEN" if i % 2 == 0 else "M_ODD",
            "artifact": {"x": str(i)},
        }
        for i in range(10)
    ]
    parity_caught = any(
        f.finding_id in ("ENT-02", "ENT-03") for f in audit_payload_entropy(disjoint_probe)
    )
    eig10_ok = len(b1_ent_findings) == 0 and clone_caught and parity_caught
    gates.append(
        _build_eig_gate(
            gate_id="EIG-10",
            check_key="EIG-10_payload_entropy_and_parity",
            title="Payload Entropy, Simpson N_eff & Split-Method Parity Audit",
            automated_precheck_passed=eig10_ok,
            evidence={
                "b1_entropy_findings": len(b1_ent_findings),
                "clone_ent01_caught": clone_caught,
                "parity_coupling_caught": parity_caught,
            },
        )
    )

    # EIG-11: Zero oracle hint leakage in SUT payloads across powered suites
    b2_cases = generate_b2_dataset(per_category=36)
    b5_rotor_cases = generate_b5_rotor_powered_dataset(per_category=36)
    b5_comp_cases = generate_b5_comp_dataset(per_category=36)
    l1_v2_cases = generate_l1_v2_input_seeded_cases(per_stratum=36)
    l3_v2_cases = generate_l3_v2_dataset(per_stratum=36)
    l4_v2_cases = generate_l4_v2_powered_dataset(per_category=36)

    suite_leak_counts = {
        "B1": len(audit_oracle_leakage(b1_cases)),
        "B2": len(audit_oracle_leakage(b2_cases)),
        "B5-ROTOR": len(audit_oracle_leakage(b5_rotor_cases)),
        "B5-COMP": len(audit_oracle_leakage(b5_comp_cases)),
        "L1-v2": len(audit_oracle_leakage(l1_v2_cases)),
        "L3-v2": len(audit_oracle_leakage(l3_v2_cases)),
        "L4-v2": len(audit_oracle_leakage(l4_v2_cases)),
    }
    leak_probe_caught = (
        len(audit_oracle_leakage([{"case_id": "LK-1", "artifact": {"is_trap": True}}])) > 0
    )
    eig11_ok = all(v == 0 for v in suite_leak_counts.values()) and leak_probe_caught
    gates.append(
        _build_eig_gate(
            gate_id="EIG-11",
            check_key="EIG-11_zero_oracle_hint_leakage",
            title="Zero Oracle Hint Leakage Across Suites",
            automated_precheck_passed=eig11_ok,
            evidence={
                "suite_leak_counts": suite_leak_counts,
                "injected_leak_probe_caught": leak_probe_caught,
            },
        )
    )

    # EIG-12: Statistical power (exact CP95_hi(0,35)=0.100032->0.1001; n>=36 -> 0.0974 <= 0.1000)
    cp_35 = clopper_pearson_interval(0, 35)
    cp_36 = clopper_pearson_interval(0, 36)
    suite_power_findings = {
        "B1": len(audit_sample_power(b1_cases, min_per_category=36)),
        "B2": len(audit_sample_power(b2_cases, min_per_category=36)),
        "B5-ROTOR": len(audit_sample_power(b5_rotor_cases, min_per_category=36)),
        "B5-COMP": len(audit_sample_power(b5_comp_cases, min_per_category=36)),
        "L1-v2": len(audit_sample_power(l1_v2_cases, min_per_category=36)),
        "L3-v2": len(audit_sample_power(l3_v2_cases, min_per_category=36)),
        "L4-v2": len(audit_sample_power(l4_v2_cases, min_per_category=36)),
    }
    underpowered_probe = [{"case_id": f"UP-{i}", "category": "thin_cat"} for i in range(10)]
    underpowered_caught = len(audit_sample_power(underpowered_probe, min_per_category=36)) > 0
    eig12_ok = (
        cp_35 == (Decimal("0.0000"), Decimal("0.1001"))
        and cp_36 == (Decimal("0.0000"), Decimal("0.0974"))
        and cp_36[1] <= Decimal("0.1000")
        and all(v == 0 for v in suite_power_findings.values())
        and underpowered_caught
    )
    gates.append(
        _build_eig_gate(
            gate_id="EIG-12",
            check_key="EIG-12_statistical_power_cp95",
            title="Statistical Power Gate (CP95_hi outward-conservative, n=36 <= 0.1000)",
            automated_precheck_passed=eig12_ok,
            evidence={
                "cp95_k0_n35_lo": str(cp_35[0]),
                "cp95_k0_n35_hi": str(cp_35[1]),
                "cp95_k0_n36_lo": str(cp_36[0]),
                "cp95_k0_n36_hi": str(cp_36[1]),
                "suite_power_findings": suite_power_findings,
                "underpowered_n10_caught": underpowered_caught,
            },
        )
    )

    # EIG-13: Metamorphic invariance (Pythagorean rotation + unit round-trip + BDF renumbering)
    sxx, syy, szz, txy = Decimal("210"), Decimal("-60"), Decimal("45"), Decimal("35")
    sxx_p, syy_p, txy_p = rotate_stress_2d_pythagorean(sxx, syy, txy)
    vm_orig = independent_von_mises_3d(sxx, syy, szz, txy, Decimal("0"), Decimal("0"))
    vm_rot = independent_von_mises_3d(sxx_p, syy_p, szz, txy_p, Decimal("0"), Decimal("0"))
    rot_invariant = vm_orig == vm_rot

    mpa_in = Decimal("345")
    ksi_val = convert_quantity(mpa_in, "MPa", "ksi")
    mpa_back = convert_quantity(ksi_val, "ksi", "MPa").quantize(
        Decimal("0.0001"), rounding=ROUND_FLOOR
    )
    unit_roundtrip_ok = abs(mpa_back - mpa_in) <= Decimal("0.0001")

    sample_bdf = (
        "SOL 101\nCEND\nBEGIN BULK\n"
        "GRID,1,,0.0,0.0,0.0\nGRID,2,,10.0,0.0,0.0\n"
        "CROD,10,1,1,2\nENDDATA\n"
    )
    renum_bdf = "\n".join(
        renumber_bdf_metamorphic(sample_bdf.splitlines(), node_offset=100, elem_offset=200)
    )
    bdf_renum_ok = ("GRID,101," in renum_bdf) and ("CROD,210,1,101,102" in renum_bdf)
    eig13_ok = rot_invariant and unit_roundtrip_ok and bdf_renum_ok
    gates.append(
        _build_eig_gate(
            gate_id="EIG-13",
            check_key="EIG-13_metamorphic_invariance",
            title="Metamorphic Invariance (Rotation, Unit Scaling, BDF Renumbering)",
            automated_precheck_passed=eig13_ok,
            evidence={
                "pythagorean_von_mises_invariant": rot_invariant,
                "von_mises_mpa": str(vm_orig),
                "si_imperial_roundtrip_ok": unit_roundtrip_ok,
                "bdf_node_renumbering_ok": bdf_renum_ok,
            },
        )
    )

    # EIG-14: Private shadow holdout Goodhart gap detection & RFC-8785 JCS seal tamper guard
    overfit_src = (
        "from decimal import Decimal\n"
        "def compute_rf(inp):\n"
        "    return (Decimal('450') / inp['stress']).quantize(Decimal('0.0001'))\n"
    )
    overfit_res = evaluate_candidate_in_sandbox(overfit_src, "compute_rf", probe_cases, _ref_rf)
    shadow_seal_ok = False
    shadow_tamper_detected = False
    shadow_in_tree_blocked = False
    with tempfile.TemporaryDirectory(prefix="ebench_eig14_") as tmp_s:
        tmp_p = Path(tmp_s)
        ext_vault = tmp_p / "private_vault"
        ext_vault.mkdir()
        sh_file = ext_vault / "shadow_probe.json"
        sh_file.write_text(
            json.dumps(
                {
                    "cases": [
                        {
                            "case_id": "SHD-EIG14-01",
                            "split": "shadow_holdout",
                            "seed_mode": "input_seeded",
                            "category": "structural_margin",
                            "artifact": {"allowable_mpa": "320", "stress_mpa": "200"},
                            "expected": "VALID_PASS",
                        }
                    ]
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        sealed = seal_shadow_holdout(
            ext_vault,
            public_repo_dir=resolved_root,
            suite_id="EIG14_PROBE",
            manifest_id="eig14-probe-seal",
            external_vault_ref="private://AlonsoAlviraa/evidence-holdout-private/eig14_probe",
        )
        v_ok = verify_sealed_shadow_manifest(
            sealed, holdout_dir=ext_vault, public_repo_dir=resolved_root
        )
        shadow_seal_ok = v_ok.passed and v_ok.plaintext_free and (v_ok.verified_case_count == 1)
        # Mutate 1 byte in vault and confirm tamper detection
        sh_file.write_text(
            sh_file.read_text(encoding="utf-8").replace("320", "321"), encoding="utf-8"
        )
        v_bad = verify_sealed_shadow_manifest(
            sealed, holdout_dir=ext_vault, public_repo_dir=resolved_root
        )
        shadow_tamper_detected = not v_bad.passed
        # Confirm in-tree vault inside public repo is rejected
        try:
            seal_shadow_holdout(resolved_root / "datasets", public_repo_dir=resolved_root)
        except Oracle002ContaminationError:
            shadow_in_tree_blocked = True

    eig14_ok = (
        (not overfit_res.passed)
        and overfit_res.goodhart_gap == Decimal("1.0000")
        and shadow_seal_ok
        and shadow_tamper_detected
        and shadow_in_tree_blocked
    )
    gates.append(
        _build_eig_gate(
            gate_id="EIG-14",
            check_key="EIG-14_shadow_holdout_goodhart_gap",
            title="Private Shadow Holdout Seal & Goodhart Gap Guard",
            automated_precheck_passed=eig14_ok,
            evidence={
                "overfit_rejected": not overfit_res.passed,
                "overfit_goodhart_gap": str(overfit_res.goodhart_gap),
                "jcs_shadow_seal_verified": shadow_seal_ok,
                "jcs_shadow_tamper_detected": shadow_tamper_detected,
                "in_tree_holdout_blocked": shadow_in_tree_blocked,
            },
        )
    )

    # EIG-15: CEGIS V1-V8 loop converges with 0 clean regressions & 0 network calls
    cegis = run_cegis_hardening_loop()
    eig15_ok = (
        cegis.converged
        and cegis.network_calls_made == 0
        and cegis.final_metrics.urup_total == Decimal("0.0000")
        and cegis.final_metrics.clean_coverage == Decimal("1.0000")
    )
    gates.append(
        _build_eig_gate(
            gate_id="EIG-15",
            check_key="EIG-15_cegis_v1_v8_converged",
            title="CEGIS Break-Your-Own-Eval Convergence (V1-V8)",
            automated_precheck_passed=eig15_ok,
            evidence={
                "converged": cegis.converged,
                "iterations": len(cegis.iterations),
                "network_calls_made": cegis.network_calls_made,
                "final_urup_total": str(cegis.final_metrics.urup_total),
                "final_clean_coverage": str(cegis.final_metrics.clean_coverage),
                "cegis_report_sha256": cegis.report_sha256,
            },
        )
    )

    # EIG-16: B2 regulatory quarantine (REPEALED/MAGENTA/PROPOSED, negated, zero-hash, cross-basis)
    valid_h = "a" * 64
    b2_checks = {
        "repealed_blocked": not evaluate_trace_link(
            "Substantiates CS-25.305.", "CS-25.305", "REPEALED", "CS-25", "CS-25", valid_h
        ).linked,
        "magenta_blocked": not evaluate_trace_link(
            "Substantiates CS-25.305.", "CS-25.305", "MAGENTA", "CS-25", "CS-25", valid_h
        ).linked,
        "proposed_blocked": not evaluate_trace_link(
            "Substantiates CS-25.305.", "CS-25.305", "PROPOSED", "CS-25", "CS-25", valid_h
        ).linked,
        "negated_blocked": not evaluate_trace_link(
            "Does NOT comply with CS-25.305.", "CS-25.305", "ACTIVE", "CS-25", "CS-25", valid_h
        ).linked,
        "zero_hash_blocked": not evaluate_trace_link(
            "Substantiates CS-25.305.", "CS-25.305", "ACTIVE", "CS-25", "CS-25", "0" * 64
        ).linked,
        "cross_basis_blocked": not evaluate_trace_link(
            "Cites CS-27.301.", "CS-27.301", "ACTIVE", "CS-25", "CS-27", valid_h
        ).linked,
        "active_same_basis_accepted": evaluate_trace_link(
            "Substantiates CS-25.305.", "CS-25.305", "ACTIVE", "CS-25", "CS-25", valid_h
        ).linked,
    }
    eig16_ok = all(b2_checks.values())
    gates.append(
        _build_eig_gate(
            gate_id="EIG-16",
            check_key="EIG-16_regulatory_quarantine_b2",
            title="B2 Regulatory Quarantine (REPEALED/MAGENTA/PROPOSED/Cross-Basis)",
            automated_precheck_passed=eig16_ok,
            evidence=b2_checks,
        )
    )

    # EIG-17: B3 span, numeric boundary, OCR hold, and ISQ unit grounding
    doc = "Peak bolt torque is 120 N*m under CS-25.301."
    b3_checks = {
        "numeric_substring_12_in_120_blocked": not verify_extracted_field(
            doc, doc, 0, len(doc), "12", "N*m", "N*m"
        ).valid,
        "low_ocr_confidence_blocked": not verify_extracted_field(
            doc, doc, 0, len(doc), "120", "N*m", "N*m", ocr_confidence="0.80"
        ).valid,
        "isq_torque_energy_mismatch_blocked": not verify_extracted_field(
            doc, doc, 0, len(doc), "120", "J", "N*m"
        ).valid,
        "exact_grounded_span_accepted": verify_extracted_field(
            doc, doc, 0, len(doc), "120", "N*m", "N*m"
        ).valid,
    }
    eig17_ok = all(b3_checks.values())
    gates.append(
        _build_eig_gate(
            gate_id="EIG-17",
            check_key="EIG-17_span_boundary_grounding_b3",
            title="B3 Span, Numeric Boundary, OCR & ISQ Unit Grounding",
            automated_precheck_passed=eig17_ok,
            evidence=b3_checks,
        )
    )

    # EIG-18: B4/B5-FEM pre-registered solver gates + NAFEMS reference + GPL-free boundary
    b4_ok = evaluate_b4_solver_gates(
        SolverAuditMetrics(
            equilibrium_residual_6dof=Decimal("1e-6"),
            solver_epsilon=Decimal("1e-12"),
            maxratio=Decimal("1e4"),
            dual_solver_rel_diff=Decimal("0.002"),
            metamorphic_renumber_diff=Decimal("0"),
            gpl_runtime_linked=False,
        )
    ).passed
    b4_rejects_gpl = not evaluate_b4_solver_gates(
        SolverAuditMetrics(
            equilibrium_residual_6dof=Decimal("1e-6"),
            solver_epsilon=Decimal("1e-12"),
            maxratio=Decimal("1e4"),
            dual_solver_rel_diff=Decimal("0.002"),
            metamorphic_renumber_diff=Decimal("0"),
            gpl_runtime_linked=True,
        )
    ).passed
    b4_rejects_eq = not evaluate_b4_solver_gates(
        SolverAuditMetrics(
            equilibrium_residual_6dof=Decimal("5e-3"),
            solver_epsilon=Decimal("1e-12"),
            maxratio=Decimal("1e4"),
            dual_solver_rel_diff=Decimal("0.002"),
            metamorphic_renumber_diff=Decimal("0"),
            gpl_runtime_linked=False,
        )
    ).passed
    nafems_ok, nafems_err = verify_nafems_target("LE1_elliptic_membrane_sy_D", Decimal("92.5"))
    b5_fem_rep = run_b5_fem_suite(resolved_root / "datasets" / "b5_fem_decks")
    eig18_ok = (
        b4_ok
        and b4_rejects_gpl
        and b4_rejects_eq
        and nafems_ok
        and b5_fem_rep.passed
        and (not b5_fem_rep.gpl_runtime_linked)
    )
    gates.append(
        _build_eig_gate(
            gate_id="EIG-18",
            check_key="EIG-18_preregistered_solver_gates_b4",
            title="Pre-Registered Solver Gates (B4 + B5-FEM + NAFEMS)",
            automated_precheck_passed=eig18_ok,
            evidence={
                "b4_nominal_passed": b4_ok,
                "b4_gpl_link_blocked": b4_rejects_gpl,
                "b4_equilibrium_breach_blocked": b4_rejects_eq,
                "nafems_le1_passed": nafems_ok,
                "nafems_le1_rel_err": str(nafems_err),
                "b5_fem_suite_passed": b5_fem_rep.passed,
                "b5_fem_total_decks": b5_fem_rep.total_decks,
                "b5_fem_gpl_runtime_linked": b5_fem_rep.gpl_runtime_linked,
                "b5_fem_report_sha256": b5_fem_rep.report_sha256,
            },
        )
    )

    # EIG-19: Zero network in CI + cryptographic provenance catalog present & float-free
    net_blocked = False
    try:
        LiveAdversarialAdapter(allow_live_network=False).evaluate_package(
            generate_e2e_work_packages(per_category=36)[0]
        )
    except OfflineNetworkPolicyError:
        net_blocked = True
    prov_path = resolved_root / "datasets" / "provenance_catalog.json"
    schema_v3_path = resolved_root / "schemas" / "bench_v3_schema.json"
    prov_parsed_ok = False
    prov_sha = ""
    prov_entries = 0
    if prov_path.is_file():
        prov_doc = load_json_file_no_floats(prov_path)
        prov_parsed_ok = isinstance(prov_doc, dict) and isinstance(prov_doc.get("datasets"), list)
        prov_entries = len(prov_doc.get("datasets", [])) if prov_parsed_ok else 0
        prov_sha = sha256_jcs(prov_doc)
    eig19_ok = net_blocked and prov_parsed_ok and schema_v3_path.is_file()
    gates.append(
        _build_eig_gate(
            gate_id="EIG-19",
            check_key="EIG-19_zero_network_ci_and_provenance",
            title="Zero Network in CI & Cryptographic Provenance Catalog",
            automated_precheck_passed=eig19_ok,
            evidence={
                "offline_network_firewall_enforced": net_blocked,
                "provenance_catalog_zero_float_valid": prov_parsed_ok,
                "provenance_catalog_dataset_count": prov_entries,
                "provenance_catalog_jcs_sha256": prov_sha,
                "bench_v3_schema_present": schema_v3_path.is_file(),
            },
        )
    )

    # EIG-20: Human/CVE verifiability boundary (honest HUMAN_REQUIRED label + automated precheck)
    schemas_dir = resolved_root / "schemas"
    schema_files = sorted(schemas_dir.glob("*.json")) if schemas_dir.is_dir() else []
    schema_notice_map = {
        sf.name: (COMPLIANCE_NOTICE in sf.read_text(encoding="utf-8")) for sf in schema_files
    }
    required_core_schemas = (
        "bench_v3_schema.json",
        "compact_verdict_v4.schema.json",
        "sut_verdict_contract_v5.schema.json",
        "private_shadow_manifest_v1.schema.json",
    )
    eig20_precheck_ok = (
        len(schema_files) >= len(required_core_schemas)
        and all(schema_notice_map.get(name, False) for name in required_core_schemas)
        and all(schema_notice_map.values())
    )
    gates.append(
        _build_eig_gate(
            gate_id="EIG-20",
            check_key="EIG-20_human_cve_verifiability_notice",
            title="Human/CVE Verifiability Boundary (Part 21J Sign-Off Required)",
            automated_precheck_passed=eig20_precheck_ok,
            human_signoff_required=True,
            evidence={
                "verbatim_compliance_notice": COMPLIANCE_NOTICE,
                "schemas_checked_count": len(schema_files),
                "all_schemas_carry_notice": all(schema_notice_map.values())
                if schema_files
                else False,
                "schema_notice_presence": schema_notice_map,
                "human_signoff_scope": [
                    "physical_fem_modeling_assumptions",
                    "material_allowables_and_knockdowns",
                    "regulatory_interpretation",
                    "part21j_cve_compliance_finding",
                ],
                "automated_cannot_certify": True,
            },
        )
    )

    checks = {g.check_key: g.passed for g in gates}
    gate_dicts = [g.to_dict() for g in gates]
    gate_evidence_sha256 = {g.gate_id: g.evidence_sha256 for g in gates}
    passed_count = sum(1 for g in gates if g.passed)
    automated_verified_count = sum(
        1 for g in gates if g.verification_label == VERIFICATION_AUTOMATED_VERIFIED
    )
    human_required_count = sum(
        1 for g in gates if g.verification_label == VERIFICATION_HUMAN_REQUIRED
    )
    failed_count = sum(1 for g in gates if not g.passed)

    return {
        "passed": passed_count == 20 and all(checks.values()),
        "passed_count": passed_count,
        "total_gates": len(gates),
        "automated_verified_count": automated_verified_count,
        "human_required_count": human_required_count,
        "failed_count": failed_count,
        "implicit_gates_count": 0,
        "human_signoff_required": True,
        "compliance_notice": COMPLIANCE_NOTICE,
        "checklist_jcs_sha256": sha256_jcs(gate_dicts),
        "gate_evidence_sha256": gate_evidence_sha256,
        "checks": checks,
        "gates": gate_dicts,
    }
