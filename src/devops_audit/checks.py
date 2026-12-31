"""Deterministic, evidence-verified static checks and stage orchestration."""

from __future__ import annotations

import os
import re
import subprocess
import time
from pathlib import Path
from typing import Any

import yaml

from .cloud_scanners import scan_cloud_ci_oidc, scan_cloud_iac_deep
from .policy import AuditPolicy
from .report import FindingStore
from .scanners import (
    StageResult,
    fetch_openssf_scorecard,
    is_test_path,
    scan_ci_supply_chain,
    scan_dependencies_osv,
    scan_entropy_secrets,
    scan_git_history_secrets,
    scan_iac_configs,
    scan_multilang_sast,
    scan_python_ast_sast,
)
from .tools import (
    _SECRET_PATTERNS,
    RepoWorkspace,
    redact,
    safe_git_command,
)

_SENSITIVE_ENV_NAMES = {".env", ".env.local", ".env.production", ".env.development", ".env.staging"}
_KEY_FILENAMES = {"id_rsa", "id_ed25519", "id_dsa", "id_ecdsa"}
_KEY_EXTENSIONS = {".pem", ".key", ".p12", ".pfx"}
_PLACEHOLDER_MARKERS = ("example", "dummy", "fake", "placeholder", "your_", "changeme", "1234567890", "abcdefgh")
_CODE_EXTENSIONS = {
    ".c", ".cc", ".cpp", ".cs", ".go", ".java", ".js", ".jsx",
    ".kt", ".php", ".py", ".rb", ".rs", ".sh", ".swift", ".ts", ".tsx",
}
_SHA_REF = re.compile(r"^[0-9a-fA-F]{40}$")
_SAFE_REF = re.compile(r"^[A-Za-z0-9._/^~-]+$")
_UNTRUSTED_EVENT_INTERP = re.compile(
    r"\$\{\{\s*github\.event\.(issue|pull_request|comment|discussion)\.[^}]+\}\}"
)


def _active_files(workspace: RepoWorkspace) -> list[str]:
    """Return non-ignored repository-relative file paths when git metadata is valid."""
    if workspace.staged_index:
        return sorted(workspace._get_staged_paths(), key=str.casefold)
    if (workspace.root / ".git").exists():
        try:
            result = subprocess.run(
                safe_git_command(
                    workspace.root,
                    "ls-files",
                    "--cached",
                    "--others",
                    "--exclude-standard",
                    "-z",
                ),
                cwd=workspace.root,
                capture_output=True,
                timeout=5,
                check=False,
                env={**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1"},
            )
            if result.returncode == 0 and result.stdout:
                paths = [
                    item.decode("utf-8", errors="replace")
                    for item in result.stdout.split(b"\x00")
                    if item
                ]
                return sorted(paths, key=str.casefold)
        except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
            pass
    return [rel for rel, _, _, is_symlink in workspace._walk_files() if not is_symlink]


def get_changed_files(workspace: RepoWorkspace, base_ref: str) -> list[str]:
    """Return repository-relative files changed between base_ref and HEAD."""
    ref = base_ref.strip()
    if not ref or ref.startswith("-") or not _SAFE_REF.fullmatch(ref):
        raise ValueError(f"Invalid git reference for --changed-since: {base_ref!r}")
    res = subprocess.run(
        safe_git_command(workspace.root, "diff", "--name-only", "-z", f"{ref}...HEAD", "--"),
        cwd=workspace.root,
        capture_output=True,
        timeout=10,
        check=False,
        env={**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1"},
    )
    if res.returncode != 0:
        detail = (res.stderr.decode("utf-8", errors="replace") or "git diff failed").strip()
        raise ValueError(f"Could not compute changed files against {ref}: {detail[:200]}")
    return sorted(
        {
            item.decode("utf-8", errors="replace")
            for item in res.stdout.split(b"\x00")
            if item
        },
        key=str.casefold,
    )


def get_staged_files(workspace: RepoWorkspace) -> list[str]:
    """Return repository-relative files staged in the git index."""
    res = subprocess.run(
        safe_git_command(workspace.root, "diff", "--cached", "--name-only", "-z", "--"),
        cwd=workspace.root,
        capture_output=True,
        timeout=10,
        check=False,
        env={**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1"},
    )
    if res.returncode != 0:
        detail = (res.stderr.decode("utf-8", errors="replace") or "git diff --cached failed").strip()
        raise ValueError(f"Could not inspect staged files: {detail[:200]}")
    return sorted(
        {
            item.decode("utf-8", errors="replace")
            for item in res.stdout.split(b"\x00")
            if item
        },
        key=str.casefold,
    )


def _read_lines(workspace: RepoWorkspace, rel_path: str) -> list[str] | None:
    try:
        _, text = workspace._read_text(rel_path)
    except (FileNotFoundError, ValueError, OSError):
        return None
    return text.splitlines()


def _record_file_finding(
    workspace: RepoWorkspace,
    findings: FindingStore,
    *,
    rule_id: str,
    category: str,
    severity: str,
    file_path: str,
    line: int,
    snippet: str,
    description: str,
    evidence: str,
    recommendation: str,
) -> bool:
    """Read the target line window through RepoWorkspace and record via FindingStore."""
    read_out = workspace.read_file(file_path, start_line=max(1, line), end_line=max(1, line))
    if read_out.startswith("Error:"):
        return False
    status = findings.add(
        {
            "rule_id": rule_id,
            "category": category,
            "severity": severity,
            "file": file_path,
            "line": line,
            "description": description,
            "evidence": evidence,
            "recommendation": recommendation,
            "snippet": snippet,
        }
    )
    return status == "Finding recorded."


def _find_line(lines: list[str], needle: str, start: int = 1) -> tuple[int, str] | None:
    for idx in range(max(1, start), len(lines) + 1):
        line_text = lines[idx - 1]
        if needle in line_text:
            return idx, redact(line_text).strip()[:200]
    return None


def _check_sensitive_files_and_secrets(
    workspace: RepoWorkspace,
    findings: FindingStore,
    paths: list[str],
    recorded: list[str],
) -> StageResult:
    started = time.monotonic()
    found = 0
    for rel in paths:
        filename = rel.rsplit("/", 1)[-1]
        lower_name = filename.casefold()
        suffix = Path(lower_name).suffix

        is_env = lower_name in _SENSITIVE_ENV_NAMES
        is_key = lower_name in _KEY_FILENAMES or suffix in _KEY_EXTENSIONS
        if is_env or is_key:
            lines = _read_lines(workspace, rel)
            if lines:
                first_non_empty = next(
                    ((i, l) for i, l in enumerate(lines, 1) if l.strip()),
                    (1, lines[0]),
                )
                line_no, raw_line = first_non_empty
                kind = "environment file" if is_env else "private key or certificate file"
                if _record_file_finding(
                    workspace,
                    findings,
                    rule_id="SEC-001",
                    category="security",
                    severity="high" if is_env else "critical",
                    file_path=rel,
                    line=line_no,
                    snippet=redact(raw_line).strip()[:200] or "[empty]",
                    description=f"Sensitive {kind} '{rel}' is present in the repository.",
                    evidence=f"Tracked or non-ignored file '{rel}' matches sensitive credential pattern.",
                    recommendation=f"Remove '{rel}' from version control, add it to .gitignore, and rotate exposed credentials.",
                ):
                    found += 1
                    recorded.append(f"SEC-001 ({rel}:{line_no})")
            continue

        if is_test_path(rel):
            continue
        lines = _read_lines(workspace, rel)
        if not lines:
            continue
        for line_no, line_text in enumerate(lines, 1):
            lower_line = line_text.casefold()
            if any(marker in lower_line for marker in _PLACEHOLDER_MARKERS):
                continue
            matched = any(pattern.search(line_text) for pattern, _ in _SECRET_PATTERNS)
            if not matched:
                continue
            snippet = redact(line_text).strip()[:200]
            if _record_file_finding(
                workspace,
                findings,
                rule_id="SEC-002",
                category="security",
                severity="critical",
                file_path=rel,
                line=line_no,
                snippet=snippet,
                description="Potential hard-coded credential or private key token detected in source.",
                evidence="Line matches a known credential token or private key format.",
                recommendation="Remove the credential from source, rotate it immediately, and load secrets from environment variables or a secret manager.",
            ):
                found += 1
                recorded.append(f"SEC-002 ({rel}:{line_no})")
            break
    return StageResult("secrets_head", "findings" if found else "passed", int((time.monotonic() - started) * 1000), len(paths), found)


def _check_workflows(
    workspace: RepoWorkspace,
    findings: FindingStore,
    paths: list[str],
    recorded: list[str],
) -> StageResult:
    started = time.monotonic()
    workflows = [
        p
        for p in paths
        if p.startswith(".github/workflows/") and Path(p).suffix.lower() in {".yml", ".yaml"}
    ]
    found = 0
    for rel in workflows:
        try:
            _, raw_text = workspace._read_text(rel)
            data = yaml.safe_load(raw_text)
        except (OSError, UnicodeDecodeError, yaml.YAMLError, ValueError, FileNotFoundError):
            continue
        if not isinstance(data, dict):
            continue

        lines = raw_text.splitlines()
        triggers = data.get("on", data.get(True, {}))
        trigger_names = (
            list(triggers)
            if isinstance(triggers, dict)
            else list(triggers)
            if isinstance(triggers, list)
            else [str(triggers)]
            if triggers
            else []
        )

        if data.get("permissions") == "write-all":
            loc = _find_line(lines, "write-all")
            if loc and _record_file_finding(
                workspace,
                findings,
                rule_id="SEC-005",
                category="security",
                severity="high",
                file_path=rel,
                line=loc[0],
                snippet=loc[1],
                description="GitHub Actions workflow grants broad 'write-all' token permissions.",
                evidence="Top-level permissions are set to write-all instead of least privilege.",
                recommendation="Set top-level permissions to read-only ('contents: read') and grant narrow permissions only to jobs that require them.",
            ):
                found += 1
                recorded.append(f"SEC-005 ({rel}:{loc[0]})")

        jobs = data.get("jobs", {})
        if not isinstance(jobs, dict):
            continue
        for job in jobs.values():
            if not isinstance(job, dict):
                continue
            if job.get("permissions") == "write-all":
                loc = _find_line(lines, "write-all")
                if loc and _record_file_finding(
                    workspace,
                    findings,
                    rule_id="SEC-005",
                    category="security",
                    severity="high",
                    file_path=rel,
                    line=loc[0],
                    snippet=loc[1],
                    description="GitHub Actions job grants broad 'write-all' token permissions.",
                    evidence="Job-level permissions are set to write-all.",
                    recommendation="Restrict job permissions to the minimal scopes required.",
                ):
                    found += 1
                    recorded.append(f"SEC-005 ({rel}:{loc[0]})")

            for step in job.get("steps", []) if isinstance(job.get("steps"), list) else []:
                if not isinstance(step, dict):
                    continue
                uses = step.get("uses")
                run = step.get("run")

                if isinstance(uses, str) and not uses.startswith(("./", "docker://")):
                    ref = uses.rsplit("@", 1)[-1] if "@" in uses else ""
                    if not _SHA_REF.fullmatch(ref):
                        loc = _find_line(lines, uses)
                        if loc and _record_file_finding(
                            workspace,
                            findings,
                            rule_id="SEC-006",
                            category="security",
                            severity="medium",
                            file_path=rel,
                            line=loc[0],
                            snippet=loc[1],
                            description=f"Third-party GitHub Action '{uses}' is not pinned to a full 40-character commit SHA.",
                            evidence="Workflow step references a mutable tag or branch instead of an immutable commit SHA.",
                            recommendation="Pin the action to its full 40-character commit SHA with a version comment.",
                        ):
                            found += 1
                            recorded.append(f"SEC-006 ({rel}:{loc[0]})")

                    if "pull_request_target" in trigger_names and uses.startswith("actions/checkout@"):
                        step_with = step.get("with", {})
                        checkout_ref = str(step_with.get("ref", "")) if isinstance(step_with, dict) else ""
                        if re.search(r"github\.event\.pull_request\.(head\.(sha|ref)|head_sha)", checkout_ref):
                            loc = _find_line(lines, "pull_request.head") or _find_line(lines, uses)
                            if loc and _record_file_finding(
                                workspace,
                                findings,
                                rule_id="SEC-003",
                                category="security",
                                severity="critical",
                                file_path=rel,
                                line=loc[0],
                                snippet=loc[1],
                                description="Privileged 'pull_request_target' workflow checks out untrusted pull request head code.",
                                evidence="pull_request_target runs with base-repo secrets while checking out PR head ref/SHA.",
                                recommendation="Use 'pull_request' for untrusted code or avoid checking out PR head refs inside 'pull_request_target'.",
                            ):
                                found += 1
                                recorded.append(f"SEC-003 ({rel}:{loc[0]})")

                if isinstance(run, str) and _UNTRUSTED_EVENT_INTERP.search(run):
                    match = _UNTRUSTED_EVENT_INTERP.search(run)
                    loc = _find_line(lines, match.group(0)) if match else None
                    if loc and _record_file_finding(
                        workspace,
                        findings,
                        rule_id="SEC-004",
                        category="security",
                        severity="high",
                        file_path=rel,
                        line=loc[0],
                        snippet=loc[1],
                        description="Workflow 'run' script directly interpolates untrusted GitHub event context.",
                        evidence="Direct ${{ github.event.* }} shell interpolation enables command injection.",
                        recommendation="Pass untrusted event values through an explicit 'env:' variable and quote it in the shell script.",
                    ):
                        found += 1
                        recorded.append(f"SEC-004 ({rel}:{loc[0]})")

                if step.get("continue-on-error") is True:
                    loc = _find_line(lines, "continue-on-error")
                    if loc and _record_file_finding(
                        workspace,
                        findings,
                        rule_id="TEST-001",
                        category="testing",
                        severity="medium",
                        file_path=rel,
                        line=loc[0],
                        snippet=loc[1],
                        description="CI workflow step enables 'continue-on-error: true', masking failures.",
                        evidence="Step failures will not fail the CI check.",
                        recommendation="Remove 'continue-on-error: true' from verification steps so failures block merges.",
                    ):
                        found += 1
                        recorded.append(f"TEST-001 ({rel}:{loc[0]})")
                elif isinstance(run, str) and re.search(r"\|\|\s*true\b", run):
                    loc = _find_line(lines, "|| true")
                    if loc and _record_file_finding(
                        workspace,
                        findings,
                        rule_id="TEST-001",
                        category="testing",
                        severity="medium",
                        file_path=rel,
                        line=loc[0],
                        snippet=loc[1],
                        description="CI workflow step uses '|| true' to suppress command failures.",
                        evidence="Exit status is forced to 0 via '|| true'.",
                        recommendation="Remove '|| true' so failing checks fail the CI job.",
                    ):
                        found += 1
                        recorded.append(f"TEST-001 ({rel}:{loc[0]})")

    return StageResult("ci_workflows", "findings" if found else "passed", int((time.monotonic() - started) * 1000), len(workflows), found)


def _check_baseline_hygiene(
    workspace: RepoWorkspace,
    findings: FindingStore,
    paths: list[str],
    recorded: list[str],
    *,
    skip_repo_wide: bool = False,
    required_files: tuple[str, ...] = (),
) -> StageResult:
    started = time.monotonic()
    if skip_repo_wide:
        return StageResult("hygiene", "skipped", 0, 0, 0, "Skipped in --changed-since diff mode.")
    if not paths:
        return StageResult("hygiene", "passed", 0, 0, 0, "No files found.")
    workspace.list_files()
    names = {p.rsplit("/", 1)[-1].casefold() for p in paths}
    found = 0
    has_readme = any(name == "readme" or name.startswith("readme.") for name in names)
    if not has_readme:
        status = findings.add(
            {
                "rule_id": "HYG-001",
                "category": "repository_hygiene",
                "severity": "low",
                "file": None,
                "line": None,
                "description": "Repository does not contain a README file.",
                "evidence": "Root file listing contains no README file.",
                "recommendation": "Add a README.md documenting project purpose, setup, and usage.",
            }
        )
        if status == "Finding recorded.":
            found += 1
            recorded.append("HYG-001 (missing README)")

    if ".gitignore" not in names:
        status = findings.add(
            {
                "rule_id": "HYG-002",
                "category": "repository_hygiene",
                "severity": "low",
                "file": None,
                "line": None,
                "description": "Repository does not contain a .gitignore file.",
                "evidence": "Root file listing contains no .gitignore file.",
                "recommendation": "Add a .gitignore excluding virtualenvs, caches, build output, and .env files.",
            }
        )
        if status == "Finding recorded.":
            found += 1
            recorded.append("HYG-002 (missing .gitignore)")

    has_code = any(Path(p).suffix.casefold() in _CODE_EXTENSIONS and not is_test_path(p) for p in paths)
    has_tests = any(is_test_path(p) for p in paths)
    if has_code and not has_tests:
        status = findings.add(
            {
                "rule_id": "TEST-002",
                "category": "testing",
                "severity": "medium",
                "file": None,
                "line": None,
                "description": "No automated test files were detected in this code repository.",
                "evidence": "Repository file listing contains source code files without any test files or directories.",
                "recommendation": "Add automated unit/integration tests and execute them in CI.",
            }
        )
        if status == "Finding recorded.":
            found += 1
            recorded.append("TEST-002 (no tests)")

    lower_paths = {p.casefold() for p in paths}
    has_manifest = any(
        name in {"requirements.txt", "pyproject.toml", "package.json", "go.mod", "cargo.toml"}
        for name in names
    )
    has_updater = any(
        p in lower_paths
        for p in (
            ".github/dependabot.yml",
            ".github/dependabot.yaml",
            "renovate.json",
            ".github/renovate.json",
        )
    )
    if has_manifest and not has_updater:
        status = findings.add(
            {
                "rule_id": "HYG-003",
                "category": "repository_hygiene",
                "severity": "low",
                "file": None,
                "line": None,
                "description": "Repository has dependency manifests but no automated update config (Dependabot/Renovate).",
                "evidence": "No .github/dependabot.yml or renovate.json found alongside project manifests.",
                "recommendation": "Add .github/dependabot.yml or renovate.json to keep dependencies and actions patched.",
            }
        )
        if status == "Finding recorded.":
            found += 1
            recorded.append("HYG-003 (no dependency updater)")

    has_ci = any(p.startswith(".github/workflows/") for p in paths)
    has_security_md = "security.md" in names or ".github/security.md" in lower_paths
    if has_ci and not has_security_md:
        status = findings.add(
            {
                "rule_id": "COLLAB-001",
                "category": "collaboration",
                "severity": "low",
                "file": None,
                "line": None,
                "description": "Repository has CI workflows but no SECURITY.md vulnerability disclosure policy.",
                "evidence": "Neither SECURITY.md nor .github/SECURITY.md was found.",
                "recommendation": "Add a SECURITY.md describing supported versions and how to report vulnerabilities privately.",
            }
        )
        if status == "Finding recorded.":
            found += 1
            recorded.append("COLLAB-001 (no SECURITY.md)")

    path_set = set(paths)
    for req_file in required_files:
        if req_file not in path_set:
            status = findings.add(
                {
                    "rule_id": "HYG-004",
                    "category": "repository_hygiene",
                    "severity": "low",
                    "file": None,
                    "line": None,
                    "description": f"Policy-required file '{req_file}' is missing from the repository.",
                    "evidence": f"Repository file listing does not contain '{req_file}'.",
                    "recommendation": f"Add '{req_file}' or update required_files in .devops-audit.yml.",
                }
            )
            if status == "Finding recorded.":
                found += 1
                recorded.append(f"HYG-004 (missing {req_file})")

    return StageResult("hygiene", "findings" if found else "passed", int((time.monotonic() - started) * 1000), len(paths), found)


def run_all_stages(
    workspace: RepoWorkspace,
    findings: FindingStore,
    repository_url: str = "",
    *,
    online_checks: bool = False,
    scan_history: bool = True,
    max_history_commits: int = 50,
    changed_since: str | None = None,
    staged: bool = False,
    policy: AuditPolicy | None = None,
) -> tuple[list[str], list[dict[str, Any]], dict[str, Any] | None]:
    """Run all deterministic, cloud, IaC, SAST, supply-chain, and optional network stages."""
    if staged:
        workspace.staged_index = True
    all_paths = _active_files(workspace)
    diff_mode = bool(changed_since or staged)
    if staged:
        changed = set(get_staged_files(workspace))
        target_paths = [p for p in all_paths if p in changed]
    elif changed_since:
        changed = set(get_changed_files(workspace, changed_since))
        target_paths = [p for p in all_paths if p in changed]
    else:
        target_paths = all_paths

    banned_actions = set(policy.banned_actions) if policy else None
    required_files = policy.required_files if policy else ()

    recorded: list[str] = []
    stages: list[StageResult] = [
        _check_sensitive_files_and_secrets(workspace, findings, target_paths, recorded),
        scan_entropy_secrets(workspace, findings, target_paths, recorded),
        (
            scan_git_history_secrets(workspace, findings, recorded, max_commits=max_history_commits)
            if scan_history and not diff_mode
            else StageResult("secrets_history", "skipped", 0, 0, 0, "Disabled (--no-history or diff mode).")
        ),
        _check_workflows(workspace, findings, target_paths, recorded),
        scan_ci_supply_chain(workspace, findings, target_paths, recorded),
        scan_cloud_ci_oidc(workspace, findings, target_paths, recorded, banned_actions=banned_actions),
        scan_iac_configs(workspace, findings, target_paths, recorded),
        scan_cloud_iac_deep(workspace, findings, target_paths, recorded),
        scan_python_ast_sast(workspace, findings, target_paths, recorded),
        scan_multilang_sast(workspace, findings, target_paths, recorded),
        scan_dependencies_osv(workspace, findings, target_paths, recorded, enabled=online_checks),
        _check_baseline_hygiene(
            workspace,
            findings,
            all_paths,
            recorded,
            skip_repo_wide=diff_mode,
            required_files=required_files,
        ),
    ]
    scorecard, sc_stage = fetch_openssf_scorecard(repository_url, enabled=online_checks)
    stages.append(sc_stage)
    return recorded, [st.to_dict() for st in stages], scorecard


def run_deterministic_checks(workspace: RepoWorkspace, findings: FindingStore) -> list[str]:
    """Backward-compatible wrapper running all offline deterministic stages."""
    recorded, _, _ = run_all_stages(workspace, findings, online_checks=False)
    return recorded
