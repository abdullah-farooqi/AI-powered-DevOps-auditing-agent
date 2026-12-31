"""Extended DevSecOps scanners: git-history secrets, entropy, CI supply chain, IaC, AST SAST, OSV SCA, and Scorecard."""

from __future__ import annotations

import ast
import json
import math
import os
import re
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
import uuid
import zlib
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import yaml

try:
    import tomllib  # type: ignore[import-not-found]
except ModuleNotFoundError:  # Python 3.10 compatibility
    tomllib = None  # type: ignore[assignment]

from .report import FindingStore
from .tools import _SECRET_PATTERNS, RepoWorkspace, redact, safe_git_command

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/"
SCORECARD_API_URL = "https://api.scorecard.dev/projects/github.com/"
_MAX_OSV_QUERIES = 200
_MAX_OSV_DETAILS = 15

_PLACEHOLDER_MARKERS = (
    "example",
    "dummy",
    "fake",
    "placeholder",
    "your_",
    "changeme",
    "1234567890",
    "abcdefgh",
    "redacted",
    "localhost",
    "test_",
    "sample",
)
_TEST_DIRS = {"test", "tests", "__tests__", "spec", "specs", "fixtures", "testdata"}
_HEX_40 = re.compile(r"^[0-9a-fA-F]{40}$")
_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_CONTEXT_SECRET = re.compile(
    r"(?i)\b(?:api[_-]?key|client[_-]?secret|access[_-]?token|auth[_-]?token|"
    r"secret[_-]?key|private[_-]?key|passwd|password)\b\s*[:=]\s*['\"]([^'\"\s]{16,128})['\"]"
)
_ENV_FILE_WRITE = re.compile(r">>\s*\$?\{?(?:GITHUB_ENV|GITHUB_OUTPUT|GITHUB_PATH)\}?|\b(?:GITHUB_ENV|GITHUB_OUTPUT)\b.*github\.event\.")
_UNTRUSTED_EVENT = re.compile(r"\$\{\{\s*github\.event\.(issue|pull_request|comment|discussion|head_commit)\.[^}]+\}\}")
_CURL_PIPE_SH = re.compile(r"(?i)\b(?:curl|wget)\b[^|\n]{0,200}\|\s*(?:sudo\s+)?(?:ba|z|a)?sh\b")
_SENSITIVE_PORTS = re.compile(r"\b(?:22|3389|5432|3306|27017|6379)\b")
_PY_REQ_PIN = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]+\])?\s*==\s*([A-Za-z0-9._+-]+)")
_GO_REQ = re.compile(r"^\s*([A-Za-z0-9._/-]+)\s+v([0-9][A-Za-z0-9._+-]*)\s*(?://.*)?$")
_DOCKER_SECRET = re.compile(r"(?i)^\s*(?:ENV|ARG)\s+[A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|PRIVATE_KEY)[A-Z0-9_]*\s*[=\s]+\S+")
_TRUSTED_ACTION_ORGS = (
    "actions",
    "github",
    "docker",
    "aws-actions",
    "azure",
    "google-github-actions",
    "pypa",
    "softprops",
    "hashicorp",
    "aquasecurity",
)
_MULTILANG_RULES: dict[str, tuple[tuple[str, str, str, re.Pattern[str]], ...]] = {
    "js": (
        ("SEC-028", "high", "Dynamic code execution via eval()/new Function() in JS/TS.", re.compile(r"\b(?:eval|new\s+Function)\s*\(")),
        ("SEC-028", "high", "DOM XSS sink (dangerouslySetInnerHTML / innerHTML assignment).", re.compile(r"dangerouslySetInnerHTML|\.innerHTML\s*=")),
        ("SEC-028", "high", "Shell execution via child_process.exec() risks command injection.", re.compile(r"\b(?:child_process\.)?exec(?:Sync)?\s*\(")),
        ("SEC-028", "high", "TLS verification disabled via rejectUnauthorized: false.", re.compile(r"\brejectUnauthorized\s*:\s*false\b")),
    ),
    "go": (
        ("SEC-029", "high", "TLS verification disabled via InsecureSkipVerify: true.", re.compile(r"\bInsecureSkipVerify\s*:\s*true\b")),
        ("SEC-029", "medium", "Weak cryptographic hash (md5/sha1) used in Go code.", re.compile(r"\b(?:md5|sha1)\.New\s*\(")),
        ("SEC-029", "high", "Shell command invocation via exec.Command('sh', '-c', ...).", re.compile(r'exec\.Command\s*\(\s*"(?:ba)?sh"\s*,\s*"-c"')),
    ),
    "java": (
        ("SEC-030", "high", "OS command execution via Runtime.getRuntime().exec().", re.compile(r"Runtime\.getRuntime\s*\(\s*\)\.exec\s*\(")),
        ("SEC-030", "high", "Unsafe Java deserialization via ObjectInputStream.", re.compile(r"\bnew\s+ObjectInputStream\s*\(")),
        ("SEC-030", "high", "TLS hostname verification disabled via ALLOW_ALL_HOSTNAME_VERIFIER.", re.compile(r"\bALLOW_ALL_HOSTNAME_VERIFIER\b")),
    ),
}
_EXT_TO_LANG = {
    ".js": "js", ".jsx": "js", ".ts": "js", ".tsx": "js", ".mjs": "js", ".cjs": "js",
    ".go": "go",
    ".java": "java",
}


@dataclass
class StageResult:
    name: str
    status: str  # "passed" | "findings" | "skipped" | "error"
    duration_ms: int
    items_checked: int
    findings_count: int
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "status": self.status,
            "duration_ms": self.duration_ms,
            "items_checked": self.items_checked,
            "findings_count": self.findings_count,
            "detail": self.detail,
        }


def is_test_path(relative_path: str) -> bool:
    parts = relative_path.casefold().split("/")
    filename = parts[-1]
    return (
        any(part in _TEST_DIRS for part in parts[:-1])
        or filename.startswith("test_")
        or filename.endswith(("_test.py", "_test.go", ".test.js", ".test.ts", ".spec.js", ".spec.ts"))
    )


def shannon_entropy(value: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _compression_ratio(value: str) -> float:
    """Estimate randomness via zlib ratio (low ratio catches repetitive false positives)."""
    raw = value.encode("utf-8")
    if not raw:
        return 0.0
    return len(zlib.compress(raw, level=9)) / len(raw)


def _edit_distance(a: str, b: str) -> int:
    if a == b:
        return 0
    if abs(len(a) - len(b)) > 2:
        return 3
    prev = list(range(len(b) + 1))
    for i, ch_a in enumerate(a, 1):
        curr = [i]
        for j, ch_b in enumerate(b, 1):
            cost = 0 if ch_a == ch_b else 1
            curr.append(min(curr[-1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def _suspected_typosquat_org(uses: str) -> str | None:
    if "/" not in uses:
        return None
    owner = uses.split("/", 1)[0].strip().lower()
    if owner in _TRUSTED_ACTION_ORGS or len(owner) < 5:
        return None
    for trusted in _TRUSTED_ACTION_ORGS:
        if _edit_distance(owner, trusted) == 1:
            return trusted
    return None


def _is_likely_placeholder(value: str) -> bool:
    lower = value.casefold()
    if any(marker in lower for marker in _PLACEHOLDER_MARKERS):
        return True
    if _UUID.fullmatch(value) or _HEX_40.fullmatch(value):
        return True
    if len(value) >= 24 and _compression_ratio(value) < 0.72:
        return True
    return bool(value.startswith(("http://", "https://", "/", "./", "${", "{{")))


def _read_text(workspace: RepoWorkspace, rel_path: str) -> str | None:
    try:
        _, text = workspace._read_text(rel_path)
    except (FileNotFoundError, ValueError, OSError):
        return None
    return text


def _record_file(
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
    read_out = workspace.read_file(file_path, start_line=max(1, line), end_line=max(1, line))
    if read_out.startswith("Error:"):
        return False
    return (
        findings.add(
            {
                "rule_id": rule_id,
                "category": category,
                "severity": severity,
                "file": file_path,
                "line": line,
                "description": description,
                "evidence": evidence,
                "recommendation": recommendation,
                "snippet": redact(snippet).strip()[:200],
            }
        )
        == "Finding recorded."
    )


def _find_line(lines: list[str], needle: str) -> tuple[int, str] | None:
    for idx, text in enumerate(lines, 1):
        if needle in text:
            return idx, redact(text).strip()[:200]
    return None


def scan_entropy_secrets(
    workspace: RepoWorkspace,
    findings: FindingStore,
    paths: list[str],
    recorded: list[str],
) -> StageResult:
    """Catch high-entropy context-bound secret assignments missed by fixed token prefixes."""
    started = time.monotonic()
    checked = 0
    found = 0
    for rel in paths:
        if is_test_path(rel) or rel.endswith((".lock", ".md", ".txt", ".sum")):
            continue
        text = _read_text(workspace, rel)
        if text is None:
            continue
        checked += 1
        for line_no, line_text in enumerate(text.splitlines(), 1):
            match = _CONTEXT_SECRET.search(line_text)
            if not match:
                continue
            secret_value = match.group(1)
            if _is_likely_placeholder(secret_value) or shannon_entropy(secret_value) < 3.8:
                continue
            # Avoid duplicating lines already matched by fixed token patterns.
            if any(p.search(line_text) for p, _ in _SECRET_PATTERNS):
                continue
            if _record_file(
                workspace,
                findings,
                rule_id="SEC-008",
                category="security",
                severity="high",
                file_path=rel,
                line=line_no,
                snippet=line_text,
                description="High-entropy credential assigned directly in source code.",
                evidence="Context-bound secret assignment contains a high-entropy literal value.",
                recommendation="Move the credential to an environment variable or secret manager and rotate it.",
            ):
                found += 1
                recorded.append(f"SEC-008 ({rel}:{line_no})")
            break
    status = "findings" if found else "passed"
    return StageResult("secrets_entropy", status, int((time.monotonic() - started) * 1000), checked, found)


def scan_git_history_secrets(
    workspace: RepoWorkspace,
    findings: FindingStore,
    recorded: list[str],
    *,
    max_commits: int = 50,
    timeout_seconds: int = 15,
) -> StageResult:
    """Scan recent git commit diffs for exposed or later-deleted credentials."""
    started = time.monotonic()
    if not (workspace.root / ".git").exists():
        return StageResult("secrets_history", "skipped", 0, 0, 0, "Not a git repository.")
    try:
        res = subprocess.run(
            safe_git_command(
                workspace.root,
                "log",
                "-n",
                str(max(1, max_commits)),
                "-p",
                "--no-color",
                "--pretty=format:__AUDIT_COMMIT__:%h",
                "--diff-filter=AM",
            ),
            cwd=workspace.root,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout_seconds,
            check=False,
            env={**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1"},
        )
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as exc:
        return StageResult("secrets_history", "error", int((time.monotonic() - started) * 1000), 0, 0, str(exc)[:120])

    if res.returncode != 0:
        detail = (res.stderr or "git log failed").strip()[:120]
        return StageResult("secrets_history", "skipped", int((time.monotonic() - started) * 1000), 0, 0, detail)

    current_commit = ""
    current_file = ""
    commits_seen: set[str] = set()
    found = 0
    seen_pairs: set[tuple[str, str]] = set()
    head_lines_cache: dict[str, str] = {}

    for raw_line in res.stdout.splitlines():
        if raw_line.startswith("__AUDIT_COMMIT__:"):
            current_commit = raw_line.split(":", 1)[1].strip()
            commits_seen.add(current_commit)
            current_file = ""
            continue
        if raw_line.startswith("+++ b/"):
            current_file = raw_line[6:].strip()
            continue
        if not current_commit or not current_file or is_test_path(current_file):
            continue
        if not raw_line.startswith("+") or raw_line.startswith("+++"):
            continue
        added = raw_line[1:]
        lower = added.casefold()
        if any(marker in lower for marker in _PLACEHOLDER_MARKERS):
            continue
        matched_secret = any(pattern.search(added) for pattern, _ in _SECRET_PATTERNS)
        if not matched_secret:
            continue
        if (current_commit, current_file) in seen_pairs:
            continue
        # Skip if the exact redacted/raw line is still present in HEAD (already caught by HEAD scan).
        if current_file not in head_lines_cache:
            head_lines_cache[current_file] = _read_text(workspace, current_file) or ""
        if added.strip() and added.strip() in head_lines_cache[current_file]:
            continue
        seen_pairs.add((current_commit, current_file))
        status = findings.add(
            {
                "rule_id": "SEC-007",
                "category": "security",
                "severity": "critical",
                "file": current_file,
                "line": None,
                "commit": current_commit,
                "description": f"Historical credential pattern found in commit {current_commit} ('{current_file}').",
                "evidence": f"Added line in git commit {current_commit} matches a credential token format.",
                "recommendation": "Rotate the exposed credential immediately; removing it from HEAD does not purge it from git history.",
            }
        )
        if status == "Finding recorded.":
            found += 1
            recorded.append(f"SEC-007 ({current_file}@{current_commit})")

    return StageResult(
        "secrets_history",
        "findings" if found else "passed",
        int((time.monotonic() - started) * 1000),
        len(commits_seen),
        found,
        f"Scanned {len(commits_seen)} commit(s).",
    )


def scan_ci_supply_chain(
    workspace: RepoWorkspace,
    findings: FindingStore,
    paths: list[str],
    recorded: list[str],
) -> StageResult:
    """Deep CI/CD supply-chain checks for GitHub Actions and GitLab CI."""
    started = time.monotonic()
    ci_files = [
        p
        for p in paths
        if (p.startswith(".github/workflows/") and Path(p).suffix.lower() in {".yml", ".yaml"})
        or Path(p).name in {".gitlab-ci.yml", ".gitlab-ci.yaml"}
    ]
    found = 0
    for rel in ci_files:
        text = _read_text(workspace, rel)
        if text is None:
            continue
        try:
            data = yaml.safe_load(text)
        except yaml.YAMLError:
            continue
        if not isinstance(data, dict):
            continue
        lines = text.splitlines()

        if Path(rel).name.startswith(".gitlab-ci"):
            for job_name, job in data.items():
                if not isinstance(job, dict) or job_name in {"stages", "variables", "default", "include", "workflow"}:
                    continue
                image = job.get("image")
                image_name = image.get("name", "") if isinstance(image, dict) else (image if isinstance(image, str) else "")
                if isinstance(image_name, str) and (image_name.endswith(":latest") or (image_name and ":" not in image_name and "@" not in image_name and not image_name.startswith("$"))):
                    loc = _find_line(lines, image_name)
                    if loc and _record_file(
                        workspace, findings, rule_id="SEC-013", category="security", severity="medium",
                        file_path=rel, line=loc[0], snippet=loc[1],
                        description=f"GitLab CI job '{job_name}' uses unpinned container image '{image_name}'.",
                        evidence="Mutable or latest image tags allow supply-chain drift.",
                        recommendation="Pin the CI image to an immutable version tag or SHA256 digest.",
                    ):
                        found += 1
                        recorded.append(f"SEC-013 ({rel}:{loc[0]})")
                scripts = job.get("script", [])
                if isinstance(scripts, list):
                    for cmd in scripts:
                        if isinstance(cmd, str) and _CURL_PIPE_SH.search(cmd):
                            loc = _find_line(lines, cmd[:40])
                            if loc and _record_file(
                                workspace, findings, rule_id="SEC-010", category="security", severity="high",
                                file_path=rel, line=loc[0], snippet=loc[1],
                                description=f"GitLab CI job '{job_name}' pipes a remote script directly into a shell.",
                                evidence="Remote script execution via curl/wget piped to sh without integrity check.",
                                recommendation="Download the artifact, verify its checksum or signature, then execute it.",
                            ):
                                found += 1
                                recorded.append(f"SEC-010 ({rel}:{loc[0]})")
            continue

        # GitHub Actions deeper supply-chain rules
        triggers = data.get("on", data.get(True, {}))
        trigger_names = (
            list(triggers) if isinstance(triggers, dict)
            else list(triggers) if isinstance(triggers, list)
            else [str(triggers)] if triggers else []
        )
        if "permissions" not in data:
            loc = (1, lines[0] if lines else "")
            if _record_file(
                workspace, findings, rule_id="SEC-012", category="security", severity="medium",
                file_path=rel, line=loc[0], snippet=loc[1] or "name:",
                description="GitHub Actions workflow omits an explicit top-level 'permissions:' block.",
                evidence="Without explicit least-privilege permissions, older repositories default GITHUB_TOKEN to read-write.",
                recommendation="Add top-level 'permissions: contents: read' and elevate only specific jobs that require write scopes.",
            ):
                found += 1
                recorded.append(f"SEC-012 ({rel}:{loc[0]})")

        jobs = data.get("jobs", {})
        if not isinstance(jobs, dict):
            continue
        for job in jobs.values():
            if not isinstance(job, dict):
                continue
            for step in job.get("steps", []) if isinstance(job.get("steps"), list) else []:
                if not isinstance(step, dict):
                    continue
                run = step.get("run")
                uses = step.get("uses")
                if isinstance(run, str):
                    if _ENV_FILE_WRITE.search(run) and _UNTRUSTED_EVENT.search(run):
                        match = _UNTRUSTED_EVENT.search(run)
                        loc = _find_line(lines, match.group(0)) if match else None
                        if loc and _record_file(
                            workspace, findings, rule_id="SEC-009", category="security", severity="high",
                            file_path=rel, line=loc[0], snippet=loc[1],
                            description="Workflow writes untrusted GitHub event data into GITHUB_ENV/GITHUB_OUTPUT.",
                            evidence="Injected newlines or delimiters can override runner environment variables.",
                            recommendation="Pass untrusted values via an explicit env variable or heredoc with a randomized delimiter.",
                        ):
                            found += 1
                            recorded.append(f"SEC-009 ({rel}:{loc[0]})")
                    if _CURL_PIPE_SH.search(run):
                        loc = _find_line(lines, "curl") or _find_line(lines, "wget")
                        if loc and _record_file(
                            workspace, findings, rule_id="SEC-010", category="security", severity="high",
                            file_path=rel, line=loc[0], snippet=loc[1],
                            description="Workflow executes a remote script directly via curl/wget piped to a shell.",
                            evidence="Unverified remote script piped directly into shell execution in CI.",
                            recommendation="Download, verify SHA256 checksum/signature, or install from a pinned package manager.",
                        ):
                            found += 1
                            recorded.append(f"SEC-010 ({rel}:{loc[0]})")
                if isinstance(uses, str) and "pull_request_target" in trigger_names and uses.startswith("actions/cache@"):
                    loc = _find_line(lines, uses)
                    if loc and _record_file(
                        workspace, findings, rule_id="SEC-011", category="security", severity="high",
                        file_path=rel, line=loc[0], snippet=loc[1],
                        description="Privileged 'pull_request_target' workflow uses actions/cache, risking cache poisoning.",
                        evidence="Combining pull_request_target with writable cache restoration can poison downstream builds.",
                        recommendation="Avoid actions/cache in pull_request_target workflows or switch trigger to pull_request.",
                    ):
                        found += 1
                        recorded.append(f"SEC-011 ({rel}:{loc[0]})")
                if isinstance(uses, str) and uses.startswith("actions/checkout@"):
                    step_with = step.get("with", {})
                    persisted = step_with.get("persist-credentials") if isinstance(step_with, dict) else None
                    if persisted is not False:
                        loc = _find_line(lines, uses)
                        if loc and _record_file(
                            workspace, findings, rule_id="SEC-026", category="security", severity="medium",
                            file_path=rel, line=loc[0], snippet=loc[1],
                            description="actions/checkout does not set 'persist-credentials: false'.",
                            evidence="Default checkout persists GITHUB_TOKEN inside .git/config (artipacked risk).",
                            recommendation="Add 'with: persist-credentials: false' to actions/checkout steps.",
                        ):
                            found += 1
                            recorded.append(f"SEC-026 ({rel}:{loc[0]})")
                if isinstance(uses, str) and not uses.startswith(("./", "docker://")):
                    lookalike = _suspected_typosquat_org(uses)
                    if lookalike:
                        loc = _find_line(lines, uses)
                        if loc and _record_file(
                            workspace, findings, rule_id="SEC-027", category="security", severity="high",
                            file_path=rel, line=loc[0], snippet=loc[1],
                            description=f"Action '{uses}' uses an owner name very similar to '{lookalike}' (possible typosquat).",
                            evidence="Owner segment is edit-distance 1 from a well-known GitHub Actions organization.",
                            recommendation=f"Verify whether you intended '{lookalike}/...' and pin the authentic action by full commit SHA.",
                        ):
                            found += 1
                            recorded.append(f"SEC-027 ({rel}:{loc[0]})")

    return StageResult("ci_supply_chain", "findings" if found else "passed", int((time.monotonic() - started) * 1000), len(ci_files), found)


def scan_iac_configs(
    workspace: RepoWorkspace,
    findings: FindingStore,
    paths: list[str],
    recorded: list[str],
) -> StageResult:
    """Check Dockerfiles, Compose/Kubernetes manifests, and Terraform configs."""
    started = time.monotonic()
    checked = 0
    found = 0

    for rel in paths:
        name = Path(rel).name
        lower = name.casefold()
        suffix = Path(lower).suffix

        # 1. Dockerfile checks
        if lower == "dockerfile" or lower.startswith("dockerfile.") or lower.endswith(".dockerfile"):
            text = _read_text(workspace, rel)
            if text is None:
                continue
            checked += 1
            lines = text.splitlines()
            has_non_root_user = False
            for line_no, raw in enumerate(lines, 1):
                stripped = raw.strip()
                upper = stripped.upper()
                if upper.startswith("FROM "):
                    image = stripped.split()[1] if len(stripped.split()) > 1 else ""
                    if (
                        image.endswith(":latest")
                        or (image and ":" not in image and "@" not in image and image.lower() != "scratch")
                    ) and _record_file(
                        workspace, findings, rule_id="SEC-014", category="security", severity="medium",
                        file_path=rel, line=line_no, snippet=stripped,
                        description=f"Dockerfile base image '{image}' is unpinned or uses ':latest'.",
                        evidence="Mutable base images reduce reproducibility and can silently pull vulnerable layers.",
                        recommendation="Pin the base image to an explicit version tag or immutable SHA256 digest.",
                    ):
                        found += 1
                        recorded.append(f"SEC-014 ({rel}:{line_no})")
                elif upper.startswith("USER "):
                    user = stripped.split()[1].lower() if len(stripped.split()) > 1 else ""
                    if user and user not in {"root", "0"}:
                        has_non_root_user = True
                elif _DOCKER_SECRET.search(stripped):
                    if _record_file(
                        workspace, findings, rule_id="SEC-015", category="security", severity="high",
                        file_path=rel, line=line_no, snippet=stripped,
                        description="Dockerfile bakes a secret-like variable via ENV or ARG.",
                        evidence="Values passed in ENV/ARG persist in image metadata and layer history.",
                        recommendation="Inject secrets at runtime via secret stores or BuildKit --mount=type=secret.",
                    ):
                        found += 1
                        recorded.append(f"SEC-015 ({rel}:{line_no})")
                elif _CURL_PIPE_SH.search(stripped):
                    if _record_file(
                        workspace, findings, rule_id="SEC-010", category="security", severity="high",
                        file_path=rel, line=line_no, snippet=stripped,
                        description="Dockerfile pipes a remote script directly into a shell.",
                        evidence="Unverified remote script execution during container image build.",
                        recommendation="Download, verify checksum/signature, and then run the installer.",
                    ):
                        found += 1
                        recorded.append(f"SEC-010 ({rel}:{line_no})")
            if lines and not has_non_root_user:
                first_from = _find_line(lines, "FROM ") or (1, lines[0])
                if _record_file(
                    workspace, findings, rule_id="SEC-016", category="security", severity="medium",
                    file_path=rel, line=first_from[0], snippet=first_from[1],
                    description="Dockerfile does not specify a non-root USER instruction.",
                    evidence="Container processes default to root UID 0 when USER is omitted.",
                    recommendation="Create a dedicated non-root user and switch to it with USER before CMD/ENTRYPOINT.",
                ):
                    found += 1
                    recorded.append(f"SEC-016 ({rel}:{first_from[0]})")
            continue

        # 2. Docker Compose / Kubernetes YAML checks
        if suffix in {".yml", ".yaml"} and not rel.startswith(".github/"):
            text = _read_text(workspace, rel)
            if text is None:
                continue
            is_compose = "compose" in lower
            is_k8s = "apiVersion:" in text and "kind:" in text
            if not is_compose and not is_k8s:
                continue
            checked += 1
            lines = text.splitlines()
            for line_no, raw in enumerate(lines, 1):
                stripped = raw.strip()
                if re.search(r"(?i)\bprivileged\s*:\s*true\b", stripped):
                    if _record_file(
                        workspace, findings, rule_id="SEC-017", category="security", severity="high",
                        file_path=rel, line=line_no, snippet=stripped,
                        description="Container runs with 'privileged: true', granting near-host kernel access.",
                        evidence="Privileged containers bypass standard namespace/capability isolation.",
                        recommendation="Remove 'privileged: true' and add only minimal Linux capabilities if needed.",
                    ):
                        found += 1
                        recorded.append(f"SEC-017 ({rel}:{line_no})")
                elif "/var/run/docker.sock" in stripped:
                    if _record_file(
                        workspace, findings, rule_id="SEC-017", category="security", severity="high",
                        file_path=rel, line=line_no, snippet=stripped,
                        description="Container mounts '/var/run/docker.sock', granting root-equivalent host control.",
                        evidence="Docker socket mount allows creating privileged containers on the host.",
                        recommendation="Remove the docker.sock mount or use a restricted read-only socket proxy.",
                    ):
                        found += 1
                        recorded.append(f"SEC-017 ({rel}:{line_no})")
                elif (
                    is_k8s
                    and re.search(r"\b(?:hostNetwork|hostPID|hostIPC)\s*:\s*true\b", stripped)
                    and _record_file(
                        workspace, findings, rule_id="SEC-018", category="security", severity="high",
                        file_path=rel, line=line_no, snippet=stripped,
                        description="Kubernetes manifest enables host namespace sharing (hostNetwork/hostPID/hostIPC).",
                        evidence="Sharing host namespaces weakens pod isolation and enables lateral movement.",
                        recommendation="Set hostNetwork, hostPID, and hostIPC to false unless strictly required.",
                    )
                ):
                    found += 1
                    recorded.append(f"SEC-018 ({rel}:{line_no})")
            continue

        # 3. Terraform checks
        if suffix == ".tf":
            text = _read_text(workspace, rel)
            if text is None:
                continue
            checked += 1
            lines = text.splitlines()
            for line_no, raw in enumerate(lines, 1):
                stripped = raw.strip()
                if "0.0.0.0/0" in stripped:
                    context = "\n".join(lines[max(0, line_no - 6) : min(len(lines), line_no + 2)])
                    if _SENSITIVE_PORTS.search(context) and _record_file(
                        workspace, findings, rule_id="SEC-019", category="security", severity="high",
                        file_path=rel, line=line_no, snippet=stripped,
                        description="Terraform network rule exposes a sensitive admin/database port to 0.0.0.0/0.",
                        evidence="CIDR 0.0.0.0/0 appears in a block referencing port 22, 3389, 5432, 3306, 27017, or 6379.",
                        recommendation="Restrict ingress CIDR blocks to trusted VPN/corporate ranges or use private endpoints.",
                    ):
                        found += 1
                        recorded.append(f"SEC-019 ({rel}:{line_no})")
                elif re.search(r'\bacl\s*=\s*"public-read(?:-write)?"', stripped):
                    if _record_file(
                        workspace, findings, rule_id="SEC-019", category="security", severity="high",
                        file_path=rel, line=line_no, snippet=stripped,
                        description="Terraform storage resource sets a public-read/write ACL.",
                        evidence="Public ACL exposes bucket contents to the internet.",
                        recommendation="Set acl to private and enable public access block controls.",
                    ):
                        found += 1
                        recorded.append(f"SEC-019 ({rel}:{line_no})")
                elif re.search(r"\bencrypted\s*=\s*false\b", stripped):
                    if _record_file(
                        workspace, findings, rule_id="CFG-001", category="configuration", severity="medium",
                        file_path=rel, line=line_no, snippet=stripped,
                        description="Terraform resource explicitly disables encryption at rest.",
                        evidence="Storage or database configuration sets encrypted = false.",
                        recommendation="Enable encryption at rest using a managed KMS key.",
                    ):
                        found += 1
                        recorded.append(f"CFG-001 ({rel}:{line_no})")

    return StageResult("iac_configs", "findings" if found else "passed", int((time.monotonic() - started) * 1000), checked, found)


def _call_name(node: ast.Call) -> str:
    if isinstance(node.func, ast.Name):
        return node.func.id
    if isinstance(node.func, ast.Attribute):
        parts: list[str] = [node.func.attr]
        cur = node.func.value
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            parts.append(cur.id)
        return ".".join(reversed(parts))
    return ""


def _kw_value(node: ast.Call, name: str) -> ast.expr | None:
    for kw in node.keywords:
        if kw.arg == name:
            return kw.value
    return None


def scan_python_ast_sast(
    workspace: RepoWorkspace,
    findings: FindingStore,
    paths: list[str],
    recorded: list[str],
) -> StageResult:
    """AST-based Python SAST rules (zero comment/string false positives)."""
    started = time.monotonic()
    py_files = [p for p in paths if p.endswith(".py") and not is_test_path(p)]
    checked = 0
    found = 0

    for rel in py_files:
        text = _read_text(workspace, rel)
        if text is None:
            continue
        try:
            tree = ast.parse(text, filename=rel)
        except SyntaxError:
            continue
        checked += 1
        lines = text.splitlines()

        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            name = _call_name(node)
            line_no = getattr(node, "lineno", 1)
            snippet = lines[line_no - 1] if 1 <= line_no <= len(lines) else name

            if name in {"eval", "exec"}:
                if _record_file(
                    workspace, findings, rule_id="SEC-020", category="security", severity="high",
                    file_path=rel, line=line_no, snippet=snippet,
                    description=f"Dangerous dynamic code execution via '{name}()'.",
                    evidence=f"AST detected call to built-in {name}().",
                    recommendation="Replace with safe parsing (e.g., ast.literal_eval) or explicit dispatch.",
                ):
                    found += 1
                    recorded.append(f"SEC-020 ({rel}:{line_no})")
            elif name in {"pickle.loads", "pickle.load"}:
                if _record_file(
                    workspace, findings, rule_id="SEC-021", category="security", severity="high",
                    file_path=rel, line=line_no, snippet=snippet,
                    description=f"Unsafe deserialization via '{name}()' can execute arbitrary code.",
                    evidence=f"AST detected call to {name}().",
                    recommendation="Use a safe serialization format such as JSON instead of pickle for untrusted data.",
                ):
                    found += 1
                    recorded.append(f"SEC-021 ({rel}:{line_no})")
            elif name == "yaml.load":
                loader = _kw_value(node, "Loader")
                is_safe = isinstance(loader, (ast.Name, ast.Attribute)) and "Safe" in (
                    loader.id if isinstance(loader, ast.Name) else loader.attr
                )
                if not is_safe and _record_file(
                    workspace, findings, rule_id="SEC-021", category="security", severity="high",
                    file_path=rel, line=line_no, snippet=snippet,
                    description="Unsafe 'yaml.load()' call without SafeLoader.",
                    evidence="yaml.load() without SafeLoader permits arbitrary Python object instantiation.",
                    recommendation="Use yaml.safe_load() or pass Loader=yaml.SafeLoader.",
                ):
                    found += 1
                    recorded.append(f"SEC-021 ({rel}:{line_no})")
            elif name.startswith("subprocess."):
                shell_arg = _kw_value(node, "shell")
                if isinstance(shell_arg, ast.Constant) and shell_arg.value is True and _record_file(
                    workspace, findings, rule_id="SEC-022", category="security", severity="high",
                    file_path=rel, line=line_no, snippet=snippet,
                    description=f"'{name}()' invokes a shell ('shell=True'), risking command injection.",
                    evidence="AST detected shell=True keyword argument on subprocess call.",
                    recommendation="Pass arguments as a list and set shell=False.",
                ):
                    found += 1
                    recorded.append(f"SEC-022 ({rel}:{line_no})")
            elif name.startswith("requests."):
                verify_arg = _kw_value(node, "verify")
                if isinstance(verify_arg, ast.Constant) and verify_arg.value is False and _record_file(
                    workspace, findings, rule_id="SEC-023", category="security", severity="high",
                    file_path=rel, line=line_no, snippet=snippet,
                    description="TLS certificate verification is disabled ('verify=False').",
                    evidence="AST detected verify=False on HTTP request call.",
                    recommendation="Enable TLS verification and configure a valid CA bundle if needed.",
                ):
                    found += 1
                    recorded.append(f"SEC-023 ({rel}:{line_no})")
            elif name in {"hashlib.md5", "hashlib.sha1"}:
                ufs = _kw_value(node, "usedforsecurity")
                if not (isinstance(ufs, ast.Constant) and ufs.value is False) and _record_file(
                    workspace, findings, rule_id="SEC-024", category="security", severity="medium",
                    file_path=rel, line=line_no, snippet=snippet,
                    description=f"Weak cryptographic hash '{name}()' used without usedforsecurity=False.",
                    evidence="MD5 and SHA-1 are collision-prone and unsuitable for security digests.",
                    recommendation="Use SHA-256/SHA-3 (or Argon2/bcrypt for passwords), or mark non-security uses with usedforsecurity=False.",
                ):
                    found += 1
                    recorded.append(f"SEC-024 ({rel}:{line_no})")
            elif name.endswith(".execute") and node.args:
                query = node.args[0]
                is_dynamic = isinstance(query, ast.JoinedStr) or (
                    isinstance(query, ast.BinOp) and isinstance(query.op, (ast.Add, ast.Mod))
                ) or (
                    isinstance(query, ast.Call)
                    and isinstance(query.func, ast.Attribute)
                    and query.func.attr == "format"
                )
                if is_dynamic and _record_file(
                    workspace, findings, rule_id="SEC-025", category="security", severity="high",
                    file_path=rel, line=line_no, snippet=snippet,
                    description="Dynamically formatted query passed to '.execute()', risking SQL injection.",
                    evidence="SQL query argument uses an f-string, string concatenation, %, or .format().",
                    recommendation="Use parameterized queries with placeholders instead of string interpolation.",
                ):
                    found += 1
                    recorded.append(f"SEC-025 ({rel}:{line_no})")
            elif name.endswith(".run"):
                debug_arg = _kw_value(node, "debug")
                if isinstance(debug_arg, ast.Constant) and debug_arg.value is True and _record_file(
                    workspace, findings, rule_id="CFG-002", category="configuration", severity="medium",
                    file_path=rel, line=line_no, snippet=snippet,
                    description="Web server invoked with 'debug=True', which can expose interactive debuggers.",
                    evidence="AST detected debug=True passed to .run().",
                    recommendation="Disable debug mode in production and control it strictly via environment config.",
                ):
                    found += 1
                    recorded.append(f"CFG-002 ({rel}:{line_no})")

    return StageResult("sast_python_ast", "findings" if found else "passed", int((time.monotonic() - started) * 1000), checked, found)


def scan_multilang_sast(
    workspace: RepoWorkspace,
    findings: FindingStore,
    paths: list[str],
    recorded: list[str],
) -> StageResult:
    """Lightweight comment-aware SAST rules for JS/TS, Go, and Java."""
    started = time.monotonic()
    checked = 0
    found = 0
    for rel in paths:
        if is_test_path(rel):
            continue
        lang = _EXT_TO_LANG.get(Path(rel).suffix.casefold())
        if lang is None:
            continue
        text = _read_text(workspace, rel)
        if text is None:
            continue
        checked += 1
        rules = _MULTILANG_RULES[lang]
        for line_no, raw in enumerate(text.splitlines(), 1):
            stripped = raw.strip()
            if not stripped or stripped.startswith(("//", "/*", "*")):
                continue
            for rule_id, severity, description, pattern in rules:
                if pattern.search(stripped) and _record_file(
                    workspace, findings, rule_id=rule_id, category="security", severity=severity,
                    file_path=rel, line=line_no, snippet=stripped,
                    description=description,
                    evidence=f"Matched {lang.upper()} security rule {rule_id}.",
                    recommendation="Replace with a safer API, strict input escaping/parameterization, or verified TLS.",
                ):
                    found += 1
                    recorded.append(f"{rule_id} ({rel}:{line_no})")
                    break
    return StageResult("sast_multilang", "findings" if found else "passed", int((time.monotonic() - started) * 1000), checked, found)


def build_cyclonedx_sbom(
    workspace: RepoWorkspace,
    repository_url: str,
    paths: list[str],
) -> dict[str, Any]:
    """Generate a CycloneDX 1.5 JSON SBOM from pinned repository dependencies."""
    deps = _extract_pinned_dependencies(workspace, paths)
    components = [
        {
            "type": "library",
            "name": dep["name"],
            "version": dep["version"],
            "purl": dep["purl"],
            "bom-ref": dep["purl"],
            "properties": [{"name": "devops-audit:source", "value": dep["file"]}],
        }
        for dep in deps
    ]
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "tools": [{"vendor": "devops-audit-agent", "name": "devops-audit", "version": "1.0.0"}],
            "component": {"type": "application", "name": redact(repository_url)},
        },
        "components": components,
    }


def write_cyclonedx_sbom(
    workspace: RepoWorkspace,
    repository_url: str,
    paths: list[str],
    output_path: str | Path,
) -> int:
    """Write a CycloneDX 1.5 SBOM atomically and return the component count."""
    sbom = build_cyclonedx_sbom(workspace, repository_url, paths)
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp: Path | None = None
    try:
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=out.parent, delete=False) as handle:
            tmp = Path(handle.name)
            json.dump(sbom, handle, indent=2)
            handle.write("\n")
        os.replace(tmp, out)
    finally:
        if tmp is not None and tmp.exists():
            tmp.unlink()
    return len(sbom["components"])


def _extract_pinned_dependencies(workspace: RepoWorkspace, paths: list[str]) -> list[dict[str, Any]]:
    deps: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()

    def add(ecosystem: str, name: str, version: str, file_path: str, line: int, snippet: str) -> None:
        key = (ecosystem, name.lower(), version)
        if key in seen or not name or not version:
            return
        seen.add(key)
        deps.append(
            {
                "ecosystem": ecosystem,
                "name": name,
                "version": version,
                "purl": f"pkg:{ecosystem}/{name}@{version}",
                "file": file_path,
                "line": line,
                "snippet": snippet,
            }
        )

    for rel in paths:
        lower = Path(rel).name.casefold()
        if lower.startswith("requirements") and lower.endswith(".txt"):
            text = _read_text(workspace, rel) or ""
            for idx, line in enumerate(text.splitlines(), 1):
                stripped = line.split("#", 1)[0].strip()
                m = _PY_REQ_PIN.match(stripped)
                if m:
                    add("pypi", m.group(1), m.group(2), rel, idx, stripped)
        elif lower == "pyproject.toml":
            text = _read_text(workspace, rel) or ""
            lines = text.splitlines()
            parsed_deps: list[str] = []
            if tomllib is not None:
                try:
                    data = tomllib.loads(text)
                    parsed_deps = list(data.get("project", {}).get("dependencies", []))
                except Exception:  # noqa: BLE001 - malformed TOML should not abort audit.
                    parsed_deps = []
            else:
                parsed_deps = [m.group(0) for m in re.finditer(r"[A-Za-z0-9._-]+==[A-Za-z0-9._+-]+", text)]
            for spec in parsed_deps:
                m = _PY_REQ_PIN.match(spec)
                if m:
                    loc = _find_line(lines, spec) or (1, spec)
                    add("pypi", m.group(1), m.group(2), rel, loc[0], loc[1])
        elif lower == "package-lock.json":
            text = _read_text(workspace, rel) or ""
            lines = text.splitlines()
            try:
                data = json.loads(text)
            except json.JSONDecodeError:
                continue
            packages = data.get("packages", {})
            if isinstance(packages, dict):
                for pkg_path, info in packages.items():
                    if not pkg_path.startswith("node_modules/") or not isinstance(info, dict):
                        continue
                    version = info.get("version")
                    pkg_name = pkg_path.split("node_modules/")[-1]
                    if isinstance(version, str) and version:
                        loc = _find_line(lines, f'"version": "{version}"') or (1, version)
                        add("npm", pkg_name, version, rel, loc[0], loc[1])
        elif lower == "go.mod":
            text = _read_text(workspace, rel) or ""
            for idx, line in enumerate(text.splitlines(), 1):
                m = _GO_REQ.match(line)
                if m:
                    add("golang", m.group(1), m.group(2), rel, idx, line.strip())
        elif lower == "cargo.lock" and tomllib is not None:
            text = _read_text(workspace, rel) or ""
            lines = text.splitlines()
            try:
                data = tomllib.loads(text)
            except ValueError:
                data = {}
            for pkg in data.get("package", []):
                if isinstance(pkg, dict) and pkg.get("name") and pkg.get("version"):
                    ver = str(pkg["version"])
                    loc = _find_line(lines, f'name = "{pkg["name"]}"') or (1, str(pkg["name"]))
                    add("cargo", str(pkg["name"]), ver, rel, loc[0], loc[1])

    return deps


def _http_json(url: str, *, payload: dict[str, Any] | None = None, timeout: int = 8) -> Any:
    headers = {"Accept": "application/json", "User-Agent": "devops-audit-agent/1.0"}
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method="POST" if data else "GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _osv_severity(detail: dict[str, Any]) -> str:
    db_specific = detail.get("database_specific")
    db_sev = str(db_specific.get("severity", "") if isinstance(db_specific, dict) else "").upper()
    if db_sev in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
        return db_sev.lower()
    if db_sev == "MODERATE":
        return "medium"
    return "high"


def _osv_fixed_version(detail: dict[str, Any]) -> str | None:
    for affected in detail.get("affected", []) if isinstance(detail.get("affected"), list) else []:
        if not isinstance(affected, dict):
            continue
        for rng in affected.get("ranges", []) if isinstance(affected.get("ranges"), list) else []:
            if not isinstance(rng, dict):
                continue
            for event in rng.get("events", []) if isinstance(rng.get("events"), list) else []:
                if isinstance(event, dict) and event.get("fixed"):
                    return str(event["fixed"])
    return None


def scan_dependencies_osv(
    workspace: RepoWorkspace,
    findings: FindingStore,
    paths: list[str],
    recorded: list[str],
    *,
    enabled: bool = True,
    timeout_seconds: int = 10,
) -> StageResult:
    """Query OSV.dev batch API for known vulnerabilities in pinned dependencies."""
    started = time.monotonic()
    if not enabled:
        return StageResult("sca_osv", "skipped", 0, 0, 0, "Disabled (offline or --no-network-checks).")
    deps = _extract_pinned_dependencies(workspace, paths)
    if not deps:
        return StageResult("sca_osv", "skipped", int((time.monotonic() - started) * 1000), 0, 0, "No pinned dependencies found.")

    results: list[dict[str, Any]] = []
    for offset in range(0, len(deps), _MAX_OSV_QUERIES):
        chunk = deps[offset : offset + _MAX_OSV_QUERIES]
        try:
            batch = _http_json(
                OSV_BATCH_URL,
                payload={"queries": [{"package": {"purl": dep["purl"]}} for dep in chunk]},
                timeout=timeout_seconds,
            )
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
            return StageResult("sca_osv", "error", int((time.monotonic() - started) * 1000), offset, 0, f"OSV lookup failed: {exc}"[:140])
        chunk_results = batch.get("results") if isinstance(batch, dict) else None
        if not isinstance(chunk_results, list) or len(chunk_results) != len(chunk):
            return StageResult("sca_osv", "error", int((time.monotonic() - started) * 1000), offset, 0, "OSV returned an incomplete batch response.")
        results.extend(chunk_results)

    found = 0
    details_fetched = 0
    missing_details = 0
    for dep, res in zip(deps, results):
        if not isinstance(res, dict):
            return StageResult("sca_osv", "error", int((time.monotonic() - started) * 1000), len(deps), found, "OSV returned malformed package data.")
        vulns = res.get("vulns")
        if not vulns:
            continue
        if not isinstance(vulns, list) or any(not isinstance(v, dict) for v in vulns):
            return StageResult("sca_osv", "error", int((time.monotonic() - started) * 1000), len(deps), found, "OSV returned malformed advisory data.")
        advisory_ids = [str(v.get("id", "")).strip() for v in vulns if v.get("id")]
        if len(advisory_ids) != len(vulns):
            return StageResult("sca_osv", "error", int((time.monotonic() - started) * 1000), len(deps), found, "OSV returned an advisory without an ID.")
        summary = f"Known vulnerabilities {', '.join(advisory_ids)} affect {dep['name']}=={dep['version']}."
        severity = "high"
        fixed = None
        highest_rank = 0
        dep_missing_details = 0
        for vuln_id in advisory_ids:
            if details_fetched >= _MAX_OSV_DETAILS:
                missing_details += 1
                dep_missing_details += 1
                continue
            details_fetched += 1
            try:
                detail = _http_json(f"{OSV_VULN_URL}{vuln_id}", timeout=5)
                if isinstance(detail, dict):
                    raw_aliases = detail.get("aliases")
                    aliases = ", ".join(str(alias) for alias in raw_aliases[:2]) if isinstance(raw_aliases, list) else ""
                    label = f"{vuln_id} ({aliases})" if aliases else vuln_id
                    raw_summary = str(detail.get("summary") or "").strip()
                    detail_severity = _osv_severity(detail)
                    rank = {"low": 1, "medium": 2, "high": 3, "critical": 4}[detail_severity]
                    if rank > highest_rank:
                        highest_rank = rank
                        severity = detail_severity
                        summary = f"{dep['name']}@{dep['version']} is affected by {label}: {raw_summary}" if raw_summary else f"{dep['name']}@{dep['version']} is affected by {label}."
                        fixed = _osv_fixed_version(detail)
                else:
                    missing_details += 1
                    dep_missing_details += 1
            except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
                missing_details += 1
                dep_missing_details += 1
        if dep_missing_details:
            severity = "critical"
            fixed = None
            summary = f"{dep['name']}@{dep['version']} has {len(advisory_ids)} OSV advisory(s); severity could not be verified for {dep_missing_details}."
        rec = f"Upgrade {dep['name']} to version {fixed} or newer." if fixed else f"Upgrade {dep['name']} to a patched release and review advisories {', '.join(advisory_ids)}."
        if _record_file(
            workspace,
            findings,
            rule_id="DEP-001",
            category="dependency_management",
            severity=severity,
            file_path=dep["file"],
            line=dep["line"],
            snippet=dep["snippet"],
            description=summary[:500],
            evidence=f"OSV.dev advisories {', '.join(advisory_ids)} match {dep['purl']}.",
            recommendation=rec,
        ):
            found += 1
            recorded.append(f"DEP-001 ({dep['name']}@{dep['version']}:{', '.join(advisory_ids)})")

    return StageResult(
        "sca_osv",
        "error" if missing_details else ("findings" if found else "passed"),
        int((time.monotonic() - started) * 1000),
        len(deps),
        found,
        f"Queried {len(deps)} pinned package(s) via OSV.dev; advisory details unavailable={missing_details}.",
    )


def fetch_openssf_scorecard(
    repository_url: str,
    *,
    enabled: bool = True,
    timeout_seconds: int = 8,
) -> tuple[dict[str, Any] | None, StageResult]:
    """Fetch read-only remote posture metrics from api.scorecard.dev for GitHub repos."""
    started = time.monotonic()
    if not enabled:
        return None, StageResult("scorecard_api", "skipped", 0, 0, 0, "Disabled (offline or --no-network-checks).")
    parsed = urlparse(repository_url)
    if parsed.hostname != "github.com":
        return None, StageResult("scorecard_api", "skipped", 0, 0, 0, "Not a GitHub remote.")
    parts = parsed.path.strip("/").split("/")
    if len(parts) != 2:
        return None, StageResult("scorecard_api", "skipped", 0, 0, 0, "Could not determine owner/repo.")
    owner, repo = parts[0], parts[1].removesuffix(".git")
    url = f"{SCORECARD_API_URL}{owner}/{repo}"
    try:
        data = _http_json(url, timeout=timeout_seconds)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return None, StageResult("scorecard_api", "skipped", int((time.monotonic() - started) * 1000), 1, 0, "Repository not indexed by OpenSSF Scorecard.")
        return None, StageResult("scorecard_api", "error", int((time.monotonic() - started) * 1000), 1, 0, f"HTTP {exc.code}")
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
        return None, StageResult("scorecard_api", "error", int((time.monotonic() - started) * 1000), 1, 0, str(exc)[:120])

    if not isinstance(data, dict):
        return None, StageResult("scorecard_api", "error", int((time.monotonic() - started) * 1000), 1, 0, "Unexpected API response.")
    checks_summary = [
        {"name": c.get("name"), "score": c.get("score"), "reason": c.get("reason", "")}
        for c in data.get("checks", [])
        if isinstance(c, dict)
    ]
    payload = {"score": data.get("score"), "date": data.get("date"), "checks": checks_summary}
    return payload, StageResult(
        "scorecard_api",
        "passed",
        int((time.monotonic() - started) * 1000),
        len(checks_summary),
        0,
        f"OpenSSF Scorecard: {data.get('score')}/10",
    )
