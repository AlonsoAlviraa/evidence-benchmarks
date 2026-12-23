"""RFC-8785-style JCS canonicalization (strict zero-float) and holdout provenance firewall."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any


def _reject_floats(obj: Any, path: str = "$") -> None:
    """Recursively reject any Python float in canonicalized payloads."""
    if isinstance(obj, float):
        raise TypeError(f"JSON float forbidden at {path}: {obj!r}")
    if isinstance(obj, dict):
        for k, v in obj.items():
            if not isinstance(k, str):
                raise TypeError(f"Canonical JSON keys must be str at {path}; got {type(k)}")
            _reject_floats(v, f"{path}.{k}")
    elif isinstance(obj, (list, tuple)):
        for idx, item in enumerate(obj):
            _reject_floats(item, f"{path}[{idx}]")


def _sort_jcs_keys(obj: Any) -> Any:
    """Recursively sort mapping keys by RFC-8785 §3.2.3 UTF-16BE code-unit order."""
    if isinstance(obj, dict):
        return {
            k: _sort_jcs_keys(obj[k])
            for k in sorted(obj.keys(), key=lambda s: str(s).encode("utf-16-be"))
        }
    if isinstance(obj, list):
        return [_sort_jcs_keys(item) for item in obj]
    if isinstance(obj, tuple):
        return [_sort_jcs_keys(item) for item in obj]
    return obj


def canonical_jcs_bytes(payload: Any) -> bytes:
    """Serialize payload into canonical UTF-8 JSON bytes (RFC-8785 UTF-16BE keys, zero floats)."""
    _reject_floats(payload)
    ordered = _sort_jcs_keys(payload)
    text = json.dumps(ordered, sort_keys=False, separators=(",", ":"), ensure_ascii=False)
    return text.encode("utf-8")


def sha256_jcs(payload: Any) -> str:
    """Return 64-hex SHA-256 digest of the canonical JCS representation."""
    return hashlib.sha256(canonical_jcs_bytes(payload)).hexdigest()


def sha256_file(path: Path) -> str:
    """Return 64-hex SHA-256 digest of a file's raw bytes."""
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def hash_directory_tree(root: Path) -> dict[str, Any]:
    """Compute a deterministic freeze digest over all regular files in a directory tree.

    Rejects symlinked roots, symlinked entries, and any path escaping ``root``.
    """
    if root.is_symlink():
        raise ValueError(f"Symlink root rejected by hash_directory_tree: {root}")
    resolved = root.resolve()
    if not resolved.is_dir():
        raise FileNotFoundError(f"Directory does not exist: {resolved}")
    entries: list[dict[str, str]] = []
    for p in sorted(resolved.rglob("*")):
        if p.is_symlink():
            raise ValueError(f"Symlink entry rejected by hash_directory_tree: {p}")
        if p.is_file():
            p_res = p.resolve()
            try:
                rel = p_res.relative_to(resolved).as_posix()
            except ValueError as exc:
                raise ValueError(
                    f"Path escapes root directory in hash_directory_tree: {p}"
                ) from exc
            entries.append({"rel_path": rel, "sha256": sha256_file(p_res)})
    return {
        "file_count": len(entries),
        "tree_sha256": sha256_jcs(entries),
    }


def check_contamination_boundary(holdout_dir: Path, sut_repo_dir: Path) -> tuple[bool, str]:
    """Verify that a blind holdout directory is strictly outside the system-under-test repo."""
    h_res = holdout_dir.resolve()
    s_res = sut_repo_dir.resolve()
    if h_res == s_res:
        return (False, "holdout_equals_sut_repo")
    try:
        h_res.relative_to(s_res)
        return (False, "holdout_inside_sut_repo")
    except ValueError:
        pass
    try:
        s_res.relative_to(h_res)
        return (False, "sut_repo_inside_holdout")
    except ValueError:
        pass
    return (True, "isolated")
