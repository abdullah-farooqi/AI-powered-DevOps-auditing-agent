"""Safe, idempotent auto-remediation (--fix) for local repositories."""

from __future__ import annotations

import ast
import difflib
import os
import re
import tempfile
from pathlib import Path
from typing import Any

import yaml

from .checks import _active_files
from .scanners import is_test_path
from .tools import RepoWorkspace

_WRITE_ALL_RE = re.compile(r"^permissions:\s*write-all\s*$", re.MULTILINE)
_YAML_LOAD_RE = re.compile(r"\byaml\.load\s*\(([^(),\n]+)\)")


def _fix_workflow_text(text: str) -> tuple[str, list[str]]:
    changes: list[str] = []
    updated = text

    if _WRITE_ALL_RE.search(updated):
        updated = _WRITE_ALL_RE.sub("permissions:\n  contents: read", updated)
        changes.append("SEC-005: replaced permissions: write-all with contents: read")

    try:
        data = yaml.safe_load(updated)
    except yaml.YAMLError:
        return text, []

    if isinstance(data, dict) and "permissions" not in data and re.search(r"^jobs:\s*$", updated, re.MULTILINE):
        updated = re.sub(
            r"^(jobs:\s*)$",
            "permissions:\n  contents: read\n\n\\1",
            updated,
            count=1,
            flags=re.MULTILINE,
        )
        changes.append("SEC-012: added top-level permissions: contents: read")

    lines = updated.splitlines(keepends=True)
    out_lines: list[str] = []
    i = 0
    checkout_fixed = False
    while i < len(lines):
        line = lines[i]
        out_lines.append(line)
        match = re.match(r"^(\s*(?:-\s*)?)uses:\s*['\"]?actions/checkout@[^\s'\"]+", line)
        if match:
            base_indent = len(match.group(1))
            prop_indent = " " * base_indent
            j = i + 1
            block_end = len(lines)
            has_persist = False
            with_idx: int | None = None
            while j < len(lines):
                nxt = lines[j]
                if not nxt.strip():
                    j += 1
                    continue
                nxt_indent = len(nxt) - len(nxt.lstrip(" "))
                if nxt_indent < base_indent or (nxt_indent == base_indent and nxt.lstrip().startswith("- ")):
                    block_end = j
                    break
                if re.match(r"^\s*with:\s*$", nxt):
                    with_idx = len(out_lines) + (j - i - 1)
                if re.match(r"^\s*persist-credentials\s*:", nxt):
                    has_persist = True
                j += 1
            if not has_persist:
                if with_idx is not None:
                    # Copy lines through `with:` and insert right after it.
                    while i + 1 < block_end:
                        i += 1
                        out_lines.append(lines[i])
                        if len(out_lines) - 1 == with_idx:
                            out_lines.append(f"{prop_indent}  persist-credentials: false\n")
                    checkout_fixed = True
                else:
                    out_lines.append(f"{prop_indent}with:\n")
                    out_lines.append(f"{prop_indent}  persist-credentials: false\n")
                    checkout_fixed = True
        i += 1

    if checkout_fixed:
        updated = "".join(out_lines)
        changes.append("SEC-026: added persist-credentials: false to actions/checkout")

    if changes:
        try:
            yaml.safe_load(updated)
        except yaml.YAMLError:
            return text, []
    return updated, changes


def _fix_python_text(text: str) -> tuple[str, list[str]]:
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return text, []

    unsafe_lines: set[int] = set()
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "load"
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "yaml"
            and not any(kw.arg == "Loader" for kw in node.keywords)
        ):
            unsafe_lines.add(getattr(node, "lineno", 0))

    if not unsafe_lines:
        return text, []

    count = 0
    out_lines: list[str] = []
    for line_no, line in enumerate(text.splitlines(keepends=True), 1):
        if line_no in unsafe_lines and not line.lstrip().startswith("#"):
            new_line, n = _YAML_LOAD_RE.subn(lambda m: f"yaml.safe_load({m.group(1).strip()})", line, count=1)
            if n:
                count += n
                out_lines.append(new_line)
                continue
        out_lines.append(line)

    updated = "".join(out_lines)
    if not count:
        return text, []
    try:
        ast.parse(updated)
    except SyntaxError:
        return text, []
    return updated, [f"SEC-021: replaced {count} unsafe yaml.load() call(s) with yaml.safe_load()"]


def apply_safe_fixes(
    workspace: RepoWorkspace,
    *,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Apply safe, deterministic fixes inside a local workspace (or preview unified diffs)."""
    paths = _active_files(workspace)
    applied: list[str] = []
    diffs: list[str] = []

    for rel in paths:
        is_workflow = rel.startswith(".github/workflows/") and Path(rel).suffix.lower() in {".yml", ".yaml"}
        is_python = rel.endswith(".py") and not is_test_path(rel)
        if not is_workflow and not is_python:
            continue
        try:
            full = workspace.safe_path(rel)
            if not full.is_file():
                continue
            original = full.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError, ValueError):
            continue

        updated, changes = (
            _fix_workflow_text(original) if is_workflow else _fix_python_text(original)
        )
        if not changes or updated == original:
            continue

        diff = "".join(
            difflib.unified_diff(
                original.splitlines(keepends=True),
                updated.splitlines(keepends=True),
                fromfile=f"a/{rel}",
                tofile=f"b/{rel}",
            )
        )
        diffs.append(diff)
        applied.extend(f"{rel}: {note}" for note in changes)

        if not dry_run:
            tmp: Path | None = None
            try:
                with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=full.parent, delete=False) as handle:
                    tmp = Path(handle.name)
                    handle.write(updated)
                os.replace(tmp, full)
            finally:
                if tmp is not None and tmp.exists():
                    tmp.unlink()

    return {"applied": applied, "diffs": diffs, "dry_run": dry_run}
