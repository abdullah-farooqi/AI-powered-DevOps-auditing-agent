"""Zero-dependency stdio MCP server exposing devops-audit tools to AI hosts."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .checks import _active_files, run_all_stages
from .policy import DEFAULT_POLICY_FILENAME, AuditPolicy, load_policy
from .remediate import apply_safe_fixes
from .report import CATEGORIES, FindingStore, _sanitized_findings, compute_health_score
from .scanners import build_cyclonedx_sbom, write_cyclonedx_sbom
from .tools import RepoWorkspace, redact, resolve_local_label

SUPPORTED_PROTOCOL_VERSIONS = (
    "2025-11-25",
    "2025-06-18",
    "2025-03-26",
    "2024-11-05",
)
SERVER_NAME = "devops-audit-mcp"

MCP_TOOLS: tuple[dict[str, Any], ...] = (
    {
        "name": "audit_repo",
        "description": (
            "Run evidence-verified DevSecOps, CI/CD, cloud, IaC, SAST, and hygiene checks "
            "on a local repository. Defaults to offline mode (no API key or network needed)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Local repository directory path."},
                "online": {"type": "boolean", "description": "Enable OSV.dev & Scorecard API lookups.", "default": False},
                "staged": {"type": "boolean", "description": "Only scan staged git files.", "default": False},
                "changed_since": {"type": "string", "description": "Only scan files changed since this git ref."},
                "policy_file": {"type": "string", "description": "Optional explicit .devops-audit.yml path."},
                "no_policy": {"type": "boolean", "description": "Disable auto-loading .devops-audit.yml.", "default": False},
                "ignore_rules": {"type": "array", "items": {"type": "string"}},
                "categories": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["path"],
        },
    },
    {
        "name": "audit_diff",
        "description": "Audit only changed files against base_ref (or staged files) for fast PR/commit reviews.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Local repository directory path."},
                "base_ref": {"type": "string", "description": "Git ref to diff against (default: main).", "default": "main"},
                "staged": {"type": "boolean", "description": "Scan staged files instead of base_ref.", "default": False},
            },
            "required": ["path"],
        },
    },
    {
        "name": "generate_sbom",
        "description": "Generate a CycloneDX 1.5 JSON SBOM from pinned repository dependencies.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Local repository directory path."},
                "output_path": {"type": "string", "description": "Optional file path to write the SBOM atomically."},
            },
            "required": ["path"],
        },
    },
    {
        "name": "preview_fixes",
        "description": "Read-only preview of safe, idempotent auto-remediations as unified diffs.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Local repository directory path."},
            },
            "required": ["path"],
        },
    },
    {
        "name": "apply_fixes",
        "description": "Apply safe, idempotent auto-remediations to a local repository. Requires confirm=true.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Local repository directory path."},
                "confirm": {"type": "boolean", "description": "Must be true to modify files.", "default": False},
            },
            "required": ["path"],
        },
    },
    {
        "name": "check_policy",
        "description": "Validate .devops-audit.yml (or an explicit policy file) and return resolved rules.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Local repository directory path."},
                "policy_file": {"type": "string", "description": "Optional explicit policy YAML path."},
            },
            "required": ["path"],
        },
    },
)


def _check_within_root(target: Path, allowed_root: Path | None, label: str) -> Path:
    if allowed_root is not None and target != allowed_root and allowed_root not in target.parents:
        raise ValueError(f"{label} is outside the configured --allowed-root boundary.")
    return target


def _resolve_target_dir(raw_path: Any, allowed_root: Path | None) -> Path:
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise ValueError("path must be a non-empty directory path.")
    target = Path(raw_path).expanduser().resolve(strict=True)
    if not target.is_dir():
        raise ValueError(f"path is not a directory: {raw_path}")
    return _check_within_root(target, allowed_root, "path")


def _resolve_file_path(raw_path: str, allowed_root: Path | None, label: str) -> Path:
    resolved = Path(raw_path).expanduser().resolve(strict=False)
    return _check_within_root(resolved, allowed_root, label)


def _load_effective_policy(
    target: Path,
    *,
    policy_file: str | None,
    no_policy: bool,
    allowed_root: Path | None,
) -> AuditPolicy | None:
    if policy_file:
        return load_policy(_resolve_file_path(policy_file, allowed_root, "policy_file"))
    if not no_policy:
        candidate = target / DEFAULT_POLICY_FILENAME
        if candidate.is_file():
            return load_policy(_check_within_root(candidate.resolve(), allowed_root, "policy_file"))
    return None


def _run_audit(
    args: dict[str, Any],
    allowed_root: Path | None,
    *,
    force_diff: bool = False,
) -> dict[str, Any]:
    target = _resolve_target_dir(args.get("path"), allowed_root)
    for flag in ("no_policy", "staged", "online"):
        if flag in args and type(args[flag]) is not bool:
            raise TypeError(f"{flag} must be a boolean.")
    policy_file = args.get("policy_file")
    if policy_file is not None and not isinstance(policy_file, str):
        raise TypeError("policy_file must be a string.")
    no_policy = bool(args.get("no_policy", False))
    policy = _load_effective_policy(
        target,
        policy_file=policy_file,
        no_policy=no_policy,
        allowed_root=allowed_root,
    )

    staged = bool(args.get("staged", False))
    changed_since = args.get("changed_since")
    if force_diff and not staged and not changed_since:
        changed_since = args.get("base_ref") or "main"
    if changed_since is not None and not isinstance(changed_since, str):
        raise TypeError("changed_since must be a string.")
    if staged and changed_since:
        raise ValueError("Specify either staged or changed_since, not both.")

    raw_ignore = args.get("ignore_rules") or []
    if not isinstance(raw_ignore, list) or not all(isinstance(x, str) for x in raw_ignore):
        raise TypeError("ignore_rules must be a list of strings.")
    ignore_rules = {x.strip().upper() for x in raw_ignore if x.strip()}
    if policy is not None:
        ignore_rules |= set(policy.ignore_rules)

    raw_cats = args.get("categories")
    categories: set[str] | None = None
    if raw_cats is not None:
        if not isinstance(raw_cats, list) or not all(isinstance(x, str) for x in raw_cats):
            raise TypeError("categories must be a list of strings.")
        categories = {x.strip().lower() for x in raw_cats if x.strip()} or None
        if categories:
            unknown = categories - CATEGORIES
            if unknown:
                raise ValueError(f"Unsupported categories: {', '.join(sorted(unknown))}.")
    elif policy is not None and policy.categories is not None:
        categories = set(policy.categories)

    workspace = RepoWorkspace(target, ignore_local_caches=True, staged_index=staged)
    store = FindingStore(
        workspace,
        ignore_rules=ignore_rules or None,
        categories=categories,
        severity_overrides=policy.severity_overrides if policy else None,
    )
    repo_label = resolve_local_label(target)
    online = bool(args.get("online", False)) and not force_diff
    _, stages, scorecard = run_all_stages(
        workspace,
        store,
        repo_label,
        online_checks=online,
        scan_history=not (staged or changed_since),
        changed_since=changed_since,
        staged=staged,
        policy=policy,
    )
    score = compute_health_score(store.findings)
    payload: dict[str, Any] = {
        "repository": repo_label,
        "health_score": score,
        "stages": stages,
        "findings": _sanitized_findings(store.findings),
    }
    if scorecard is not None:
        payload["openssf_scorecard"] = scorecard
    return payload


def _call_tool(name: str, args: dict[str, Any], allowed_root: Path | None) -> tuple[str, bool]:
    if not isinstance(args, dict):
        return "Error: tool arguments must be an object.", True

    if name == "audit_repo":
        payload = _run_audit(args, allowed_root, force_diff=False)
        return redact(json.dumps(payload, indent=2, ensure_ascii=False)), False

    if name == "audit_diff":
        payload = _run_audit(args, allowed_root, force_diff=True)
        return redact(json.dumps(payload, indent=2, ensure_ascii=False)), False

    if name == "generate_sbom":
        target = _resolve_target_dir(args.get("path"), allowed_root)
        workspace = RepoWorkspace(target, ignore_local_caches=True)
        repo_label = resolve_local_label(target)
        paths = _active_files(workspace)
        raw_out = args.get("output_path")
        if raw_out:
            if not isinstance(raw_out, str):
                raise TypeError("output_path must be a string.")
            out_path = _resolve_file_path(raw_out, allowed_root, "output_path")
            count = write_cyclonedx_sbom(workspace, repo_label, paths, out_path)
            return redact(json.dumps({"output_path": str(out_path), "component_count": count})), False
        sbom = build_cyclonedx_sbom(workspace, repo_label, paths)
        return redact(json.dumps(sbom, indent=2, ensure_ascii=False)), False

    if name == "preview_fixes":
        target = _resolve_target_dir(args.get("path"), allowed_root)
        workspace = RepoWorkspace(target, ignore_local_caches=True)
        result = apply_safe_fixes(workspace, dry_run=True)
        return redact(json.dumps(result, indent=2, ensure_ascii=False)), False

    if name == "apply_fixes":
        target = _resolve_target_dir(args.get("path"), allowed_root)
        if args.get("confirm") is not True:
            return (
                "Error: apply_fixes modifies files and requires confirm=true. Call preview_fixes first to inspect unified diffs.",
                True,
            )
        workspace = RepoWorkspace(target, ignore_local_caches=True)
        result = apply_safe_fixes(workspace, dry_run=False)
        return redact(json.dumps(result, indent=2, ensure_ascii=False)), False

    if name == "check_policy":
        target = _resolve_target_dir(args.get("path"), allowed_root)
        policy_file = args.get("policy_file")
        if policy_file is not None and not isinstance(policy_file, str):
            raise TypeError("policy_file must be a string.")
        policy = _load_effective_policy(
            target,
            policy_file=policy_file,
            no_policy=False,
            allowed_root=allowed_root,
        )
        if policy is None:
            return json.dumps({"found": False, "policy": None}), False
        resolved = {
            "ignore_rules": sorted(policy.ignore_rules),
            "categories": sorted(policy.categories) if policy.categories is not None else None,
            "fail_on": policy.fail_on,
            "severity_overrides": dict(sorted(policy.severity_overrides.items())),
            "required_files": list(policy.required_files),
            "banned_actions": sorted(policy.banned_actions),
        }
        return redact(json.dumps({"found": True, "policy": resolved}, indent=2)), False

    return f"Error: unknown tool '{redact(name)}'.", True


def _jsonrpc_error(msg_id: Any, code: int, message: str) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "error": {"code": code, "message": redact(message)},
    }


def handle_message(
    message: Any,
    *,
    allowed_root: Path | None = None,
) -> dict[str, Any] | None:
    """Handle one parsed JSON-RPC 2.0 MCP message; return None for notifications."""
    if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
        return _jsonrpc_error(None, -32600, "Invalid JSON-RPC 2.0 request.")

    method = message.get("method")
    has_id = "id" in message
    msg_id = message.get("id")
    params = message.get("params") if isinstance(message.get("params"), dict) else {}

    if not isinstance(method, str) or not method:
        return _jsonrpc_error(msg_id if has_id else None, -32600, "Missing method.")

    # Notifications (no id) never produce responses.
    if not has_id:
        return None

    if method == "initialize":
        requested = str(params.get("protocolVersion", ""))
        version = (
            requested
            if requested in SUPPORTED_PROTOCOL_VERSIONS
            else SUPPORTED_PROTOCOL_VERSIONS[0]
        )
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersion": version,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": SERVER_NAME, "version": __version__},
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": list(MCP_TOOLS)}}

    if method == "tools/call":
        tool_name = params.get("name")
        if not isinstance(tool_name, str) or not tool_name:
            return _jsonrpc_error(msg_id, -32602, "tools/call requires string 'name'.")
        arguments = params.get("arguments", {})
        try:
            text, is_error = _call_tool(tool_name, arguments, allowed_root)
        except (ValueError, TypeError, OSError, FileNotFoundError) as exc:
            text, is_error = redact(f"Error: {exc}"), True
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "content": [{"type": "text", "text": text}],
                "isError": is_error,
            },
        }

    return _jsonrpc_error(msg_id, -32601, f"Method not found: {method}")


def _write_json_line(payload: dict[str, Any]) -> None:
    line = redact(json.dumps(payload, ensure_ascii=False))
    sys.stdout.write(line + "\n")
    sys.stdout.flush()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run the zero-dependency devops-audit stdio MCP server."
    )
    parser.add_argument(
        "--allowed-root",
        default=os.getenv("DEVOPS_AUDIT_MCP_ROOT"),
        help="Optional root directory boundary for all MCP tool paths.",
    )
    args = parser.parse_args(argv)

    allowed_root: Path | None = None
    if args.allowed_root:
        try:
            allowed_root = Path(args.allowed_root).expanduser().resolve(strict=True)
            if not allowed_root.is_dir():
                raise ValueError("--allowed-root must be an existing directory.")
        except (OSError, ValueError) as exc:
            print(redact(f"MCP startup failed: {exc}"), file=sys.stderr)
            return 2

    for raw_line in sys.stdin:
        stripped = raw_line.strip()
        if not stripped:
            continue
        try:
            message = json.loads(stripped)
        except json.JSONDecodeError as exc:
            _write_json_line(_jsonrpc_error(None, -32700, f"Parse error: {exc}"))
            continue
        response = handle_message(message, allowed_root=allowed_root)
        if response is not None:
            _write_json_line(response)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
