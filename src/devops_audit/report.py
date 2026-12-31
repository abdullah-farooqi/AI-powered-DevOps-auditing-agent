"""Finding validation, evidence checks, de-duplication, and JSON output."""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from .tools import RepoWorkspace, redact, safe_git_command

CATEGORIES = {
    "repository_hygiene",
    "dependency_management",
    "code_quality",
    "testing",
    "ci",
    "security",
    "configuration",
    "collaboration",
    "build_release",
}
SEVERITIES = {"critical", "high", "medium", "low"}
SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
_SARIF_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
}
OUTPUT_FORMATS = ("json", "sarif", "markdown")
RULE_PREFIX_CATEGORY = {
    "HYG": "repository_hygiene",
    "DEP": "dependency_management",
    "QUAL": "code_quality",
    "TEST": "testing",
    "CI": "ci",
    "SEC": "security",
    "CFG": "configuration",
    "COLLAB": "collaboration",
    "BUILD": "build_release",
}
_RULE_ID = re.compile(r"^([A-Z]+)-\d{3}$")
_FINDING_FIELDS = (
    "rule_id",
    "category",
    "severity",
    "file",
    "line",
    "description",
    "evidence",
    "recommendation",
)

REPORT_TOOL_SCHEMA: dict[str, Any] = {
    "name": "report_violation",
    "description": (
        "Record one evidence-backed repository finding. Read the cited file first. "
        "For a file finding provide an exact short snippet from the redacted read_file output; "
        "for a repository-wide absence finding use file=null and line=null after list_files."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "rule_id": {"type": "string", "description": "Stable identifier such as SEC-001."},
            "category": {"type": "string", "enum": sorted(CATEGORIES)},
            "severity": {"type": "string", "enum": sorted(SEVERITIES)},
            "file": {"type": "string", "nullable": True, "description": "Repository-relative path, or null for repository-wide absence."},
            "line": {"type": "integer", "nullable": True, "description": "1-based line number, or null."},
            "description": {"type": "string"},
            "evidence": {"type": "string"},
            "recommendation": {"type": "string"},
            "snippet": {"type": "string", "description": "Exact short quote from redacted file content; required when file is not null."},
        },
        "required": list(_FINDING_FIELDS),
    },
}


def _normalize_whitespace(text: str) -> str:
    return " ".join(text.split())


def _clean_snippet(text: str) -> str:
    cleaned = [re.sub(r"^\s*\d+[:\|\-]\s*", "", line) for line in text.splitlines()]
    return "\n".join(cleaned)


class FindingStore:
    """Validate findings against repository content already shown to the model."""

    def __init__(
        self,
        workspace: RepoWorkspace,
        *,
        ignore_rules: set[str] | None = None,
        categories: set[str] | None = None,
    ):
        self.workspace = workspace
        self.findings: list[dict[str, Any]] = []
        self._finding_keys: set[tuple[str, str | None, int | None]] = set()
        self._description_keys: set[tuple[str | None, str]] = set()
        self._ignore_rules = {r.strip().upper() for r in ignore_rules} if ignore_rules else set()
        self._categories = {c.strip().lower() for c in categories} if categories else None

    def add(self, candidate: dict[str, Any]) -> str:
        if not isinstance(candidate, dict):
            return "Error: finding arguments must be an object."
        missing = [field for field in _FINDING_FIELDS if field not in candidate]
        if missing:
            return f"Error: missing required fields: {', '.join(missing)}."

        rule_id = candidate["rule_id"]
        if isinstance(rule_id, str):
            rule_id_clean = rule_id.strip().upper()
            m = re.match(r"^([A-Z]+)[-_](\d+)$", rule_id_clean)
            if m:
                p, n = m.groups()
                rule_id = f"{p}-{int(n):03d}"
            else:
                rule_id = rule_id_clean

        category = candidate["category"]
        if isinstance(category, str):
            category = category.strip().lower()
            if category == "ci/cd":
                category = "ci"

        severity = candidate["severity"]
        if isinstance(severity, str):
            severity = severity.strip().lower()

        file_name = candidate["file"]
        if file_name in ("null", "None", ""):
            file_name = None

        line = candidate["line"]
        if line in ("null", "None", ""):
            line = None
        elif isinstance(line, str) and line.isdigit():
            line = int(line)

        if not isinstance(rule_id, str) or not _RULE_ID.fullmatch(rule_id):
            return "Error: rule_id must use an uppercase prefix and three digits, such as SEC-001."
        prefix = _RULE_ID.fullmatch(rule_id).group(1)
        if prefix not in RULE_PREFIX_CATEGORY:
            return f"Error: unsupported rule_id prefix {prefix}."
        if not isinstance(category, str) or category not in CATEGORIES:
            return f"Error: category must be one of {', '.join(sorted(CATEGORIES))}."
        if RULE_PREFIX_CATEGORY[prefix] != category:
            return f"Error: rule_id prefix {prefix} does not match category {category}."
        if not isinstance(severity, str) or severity not in SEVERITIES:
            return f"Error: severity must be one of {', '.join(sorted(SEVERITIES))}."
        if rule_id in self._ignore_rules:
            return "Finding ignored by rule filter."
        if self._categories is not None and category not in self._categories:
            return "Finding ignored by category filter."
        if file_name is not None and not isinstance(file_name, str):
            return "Error: file must be a repository-relative path or null."
        if line is not None and (type(line) is not int or line < 1):
            return "Error: line must be a positive 1-based integer or null."

        for field in ("description", "evidence", "recommendation"):
            value = candidate[field]
            if not isinstance(value, str) or not value.strip():
                return f"Error: {field} must be a non-empty string."
            if len(value) > 2000:
                return f"Error: {field} must be at most 2000 characters."

        snippet = candidate.get("snippet")
        commit = candidate.get("commit")
        if commit is not None:
            if not isinstance(commit, str) or not re.fullmatch(r"[0-9a-fA-F]{7,40}", commit.strip()):
                return "Error: commit must be a 7-40 character hexadecimal SHA."
            commit = commit.strip().lower()
        normalized_file: str | None = None
        if file_name is None:
            if not self.workspace.root_listing_called:
                return "Error: call list_files without a directory before reporting a repository-wide absence."
            if snippet not in (None, ""):
                return "Error: snippet must be omitted when file is null."
        elif commit is not None:
            try:
                self.workspace.safe_path(file_name)
                normalized_file = self.workspace.normalize_relative_path(file_name)
            except ValueError as exc:
                return f"Error: invalid finding path: {exc}"
            verify = subprocess.run(
                safe_git_command(self.workspace.root, "cat-file", "-e", f"{commit}^{{commit}}"),
                cwd=self.workspace.root,
                capture_output=True,
                timeout=5,
                check=False,
                env={**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1"},
            )
            if verify.returncode != 0:
                return f"Error: commit {commit} was not found in repository history."
        else:
            try:
                full_path = self.workspace.safe_path(file_name)
                normalized_file = self.workspace.normalize_relative_path(file_name)
            except ValueError as exc:
                return f"Error: invalid finding path: {exc}"
            if normalized_file not in self.workspace.files_read:
                return f"Error: read {normalized_file} first before reporting a finding in it."
            if not full_path.is_file():
                return f"Error: finding file does not exist: {normalized_file}"
            if not isinstance(snippet, str) or not snippet.strip():
                return "Error: provide a short exact snippet for file-based findings."
            try:
                raw_text = full_path.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                return "Error: finding file could not be read as UTF-8 text."
            file_lines = raw_text.splitlines()
            if line is not None and line > len(file_lines):
                return f"Error: line {line} is past the end of {normalized_file}."
            safe_text = redact(raw_text)

            cleaned_snippet = _clean_snippet(snippet)
            norm_clean = _normalize_whitespace(cleaned_snippet)
            norm_orig = _normalize_whitespace(snippet)
            safe_norm = _normalize_whitespace(safe_text)
            raw_norm = _normalize_whitespace(raw_text)

            matches_file = (
                norm_clean in safe_norm
                or norm_orig in safe_norm
                or norm_clean in raw_norm
                or norm_orig in raw_norm
                or norm_clean.strip(" ,;.") in safe_norm
                or norm_orig.strip(" ,;.") in safe_norm
            )
            if not matches_file:
                return "Error: snippet was not found in the cited file near the reported line."

            if line is not None:
                snippet_lines = [l for l in cleaned_snippet.splitlines() if l.strip()]
                snip_len = max(1, len(snippet_lines))
                first = max(0, line - 15)
                last = min(len(file_lines), line + snip_len + 15)
                window_safe = _normalize_whitespace(redact("\n".join(file_lines[first:last])))
                window_raw = _normalize_whitespace("\n".join(file_lines[first:last]))
                matches_window = (
                    norm_clean in window_safe
                    or norm_orig in window_safe
                    or norm_clean in window_raw
                    or norm_orig in window_raw
                    or norm_clean.strip(" ,;.") in window_safe
                    or norm_orig.strip(" ,;.") in window_safe
                )
                if not matches_window:
                    for idx, f_line in enumerate(file_lines, 1):
                        f_sub = _normalize_whitespace(redact("\n".join(file_lines[idx - 1 : idx + snip_len + 2])))
                        if norm_clean in f_sub or (snippet_lines and _clean_snippet(snippet_lines[0]).strip() in f_line):
                            line = idx
                            break
            elif file_lines:
                snippet_lines = [l for l in cleaned_snippet.splitlines() if l.strip()]
                snip_len = max(1, len(snippet_lines))
                for idx, f_line in enumerate(file_lines, 1):
                    f_sub = _normalize_whitespace(redact("\n".join(file_lines[idx - 1 : idx + snip_len + 2])))
                    if norm_clean in f_sub or (snippet_lines and _clean_snippet(snippet_lines[0]).strip() in f_line):
                        line = idx
                        break

        clean_finding: dict[str, Any] = {
            "rule_id": rule_id,
            "category": category,
            "severity": severity,
            "file": redact(normalized_file) if normalized_file is not None else None,
            "line": line,
            "description": redact(candidate["description"].strip()),
            "evidence": redact(candidate["evidence"].strip()),
            "recommendation": redact(candidate["recommendation"].strip()),
        }
        if commit is not None:
            clean_finding["commit"] = commit

        finding_key = (rule_id, clean_finding["file"], line)
        description_key = (
            clean_finding["file"],
            _normalize_whitespace(clean_finding["description"]).casefold(),
        )
        if finding_key in self._finding_keys or description_key in self._description_keys:
            return "Duplicate finding ignored."

        self._finding_keys.add(finding_key)
        self._description_keys.add(description_key)
        self.findings.append(clean_finding)
        return "Finding recorded."


def report_tool_schema() -> dict[str, Any]:
    return REPORT_TOOL_SCHEMA


def exceeds_severity_threshold(
    findings: list[dict[str, Any]], threshold: str | None
) -> bool:
    """Return True when any finding meets or exceeds the configured severity threshold."""
    if not threshold:
        return False
    target_rank = SEVERITY_RANK.get(threshold.strip().lower())
    if target_rank is None:
        raise ValueError(f"Unsupported severity threshold: {threshold}")
    return any(
        SEVERITY_RANK.get(str(item.get("severity", "")).lower(), 0) >= target_rank
        for item in findings
    )


def _sanitized_findings(
    findings: list[dict[str, Any]], *, include_source: bool = True
) -> list[dict[str, Any]]:
    sanitized: list[dict[str, Any]] = []
    for finding in findings:
        item = {
            field: redact(value) if isinstance(value, str) else value
            for field, value in finding.items()
            if include_source or field != "source"
        }
        sanitized.append(item)
    return sanitized


_SCORE_DEDUCTIONS = {"critical": 25, "high": 12, "medium": 5, "low": 2}


def finding_fingerprint(finding: dict[str, Any]) -> str:
    """Return a line-number-stable SHA-256 fingerprint for baseline ratcheting."""
    parts = [
        str(finding.get("rule_id", "")).upper(),
        str(finding.get("category", "")).lower(),
        str(finding.get("file") or ""),
        _normalize_whitespace(str(finding.get("description", ""))).casefold(),
    ]
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()[:16]


def load_baseline(path: str | Path) -> set[str]:
    """Load finding fingerprints from a baseline JSON file."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(data, dict) and isinstance(data.get("fingerprints"), list):
        return {str(item) for item in data["fingerprints"]}
    if isinstance(data, dict) and isinstance(data.get("violations"), list):
        return {finding_fingerprint(item) for item in data["violations"] if isinstance(item, dict)}
    raise ValueError(f"Invalid baseline file format: {path}")


def save_baseline(findings: list[dict[str, Any]], path: str | Path) -> None:
    """Persist current finding fingerprints atomically for future ratchet runs."""
    output = Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)
    fps = sorted({finding_fingerprint(item) for item in findings})
    payload = {"version": 1, "fingerprints": fps}
    temporary_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            "w", encoding="utf-8", dir=output.parent, delete=False
        ) as handle:
            temporary_path = Path(handle.name)
            json.dump(payload, handle, indent=2)
            handle.write("\n")
        os.replace(temporary_path, output)
    finally:
        if temporary_path is not None and temporary_path.exists():
            temporary_path.unlink()


def filter_against_baseline(
    findings: list[dict[str, Any]], baseline_fps: set[str]
) -> tuple[list[dict[str, Any]], int]:
    """Drop legacy findings present in the baseline; return (new_findings, suppressed_count)."""
    if not baseline_fps:
        return findings, 0
    kept: list[dict[str, Any]] = []
    suppressed = 0
    for item in findings:
        if finding_fingerprint(item) in baseline_fps:
            suppressed += 1
        else:
            kept.append(item)
    return kept, suppressed


def compute_health_score(findings: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute a deterministic 0-100 DevOps health score and A-F grade."""
    counts = {sev: 0 for sev in ("critical", "high", "medium", "low")}
    deduction = 0
    for item in findings:
        sev = str(item.get("severity", "")).lower()
        if sev in counts:
            counts[sev] += 1
            deduction += _SCORE_DEDUCTIONS[sev]
    score = max(0, 100 - deduction)
    grade = (
        "A" if score >= 90
        else "B" if score >= 80
        else "C" if score >= 70
        else "D" if score >= 60
        else "F"
    )
    return {"score": score, "grade": grade, "counts": counts}


def format_sarif_report(
    repository: str,
    findings: list[dict[str, Any]],
    *,
    score: dict[str, Any] | None = None,
    stages: list[dict[str, Any]] | None = None,
    scorecard: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a redacted SARIF v2.1.0 payload suitable for GitHub Code Scanning."""
    clean_findings = _sanitized_findings(findings)
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for finding in clean_findings:
        rule_id = str(finding["rule_id"])
        severity = str(finding["severity"]).lower()
        level = _SARIF_LEVEL.get(severity, "warning")
        if rule_id not in rules_by_id:
            rules_by_id[rule_id] = {
                "id": rule_id,
                "name": rule_id,
                "shortDescription": {"text": f"{finding['category']} ({rule_id})"},
                "defaultConfiguration": {"level": level},
                "properties": {"category": finding["category"], "severity": severity},
            }

        message_text = (
            f"{finding['description']}\n"
            f"Evidence: {finding['evidence']}\n"
            f"Recommendation: {finding['recommendation']}"
        )
        entry: dict[str, Any] = {
            "ruleId": rule_id,
            "level": level,
            "message": {"text": redact(message_text)},
            "partialFingerprints": {"primaryLocationLineHash": finding_fingerprint(finding)},
        }
        if finding.get("source"):
            entry["properties"] = {"source": str(finding["source"])}
        file_path = finding.get("file")
        if file_path:
            location: dict[str, Any] = {"artifactLocation": {"uri": file_path}}
            if finding.get("line"):
                location["region"] = {"startLine": int(finding["line"])}
            entry["locations"] = [{"physicalLocation": location}]
        results.append(entry)

    props: dict[str, Any] = {"repository": redact(repository)}
    if score is not None:
        props["healthScore"] = score
    if stages is not None:
        props["stages"] = stages
    if scorecard is not None:
        props["openssfScorecard"] = scorecard

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "devops-audit-agent",
                        "semanticVersion": "1.0.0",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
                "properties": props,
            }
        ],
    }


def format_markdown_report(
    repository: str,
    findings: list[dict[str, Any]],
    *,
    completed: bool = True,
    duration_seconds: float | None = None,
    mode: str = "hybrid",
    score: dict[str, Any] | None = None,
    stages: list[dict[str, Any]] | None = None,
    scorecard: dict[str, Any] | None = None,
) -> str:
    """Render a concise, human-readable Markdown audit summary."""
    clean_findings = sorted(
        _sanitized_findings(findings),
        key=lambda item: (
            -SEVERITY_RANK.get(str(item.get("severity", "")).lower(), 0),
            str(item.get("file") or ""),
            int(item.get("line") or 0),
        ),
    )
    computed = score or compute_health_score(clean_findings)
    counts = computed["counts"]

    status_label = "Completed" if completed else "Incomplete (partial results)"
    duration_text = f" | **Duration:** {duration_seconds:.2f}s" if duration_seconds is not None else ""
    lines = [
        "# DevOps Security & Hygiene Audit Report",
        "",
        f"- **Repository:** `{redact(repository)}`",
        f"- **Health Score:** **{computed['score']}/100 ({computed['grade']})**",
        f"- **Mode:** `{mode}` | **Status:** {status_label}{duration_text}",
    ]
    if mode == "rule_fallback":
        lines.append(
            "> **Note:** LLM audit stage was unavailable; this report contains verified rule-based fallback findings."
        )
    if scorecard and scorecard.get("score") is not None:
        lines.append(f"- **OpenSSF Scorecard:** **{scorecard['score']}/10** (remote posture)")
    lines.extend(
        [
            "",
            "## Summary",
            "",
            "| Critical | High | Medium | Low | Total |",
            "|---:|---:|---:|---:|---:|",
            f"| {counts['critical']} | {counts['high']} | {counts['medium']} | {counts['low']} | {len(clean_findings)} |",
            "",
        ]
    )
    if stages:
        lines.extend(
            [
                "## Stage Verification",
                "",
                "| Stage | Status | Checked | Findings | Time (ms) | Detail |",
                "|---|---|---:|---:|---:|---|",
            ]
        )
        for st in stages:
            lines.append(
                f"| `{st['name']}` | **{st['status'].upper()}** | {st['items_checked']} | "
                f"{st['findings_count']} | {st['duration_ms']} | {redact(str(st.get('detail', '')))} |"
            )
        lines.append("")

    if not clean_findings:
        lines.append("No violations detected.")
        return redact("\n".join(lines) + "\n")

    lines.extend(["## Findings", ""])
    for item in clean_findings:
        location = item["file"] or "repository-wide"
        if item.get("file") and item.get("line"):
            location = f"{item['file']}:{item['line']}"
        elif item.get("file") and item.get("commit"):
            location = f"{item['file']}@{item['commit']}"
        source_line = [f"- **Source:** `{item['source']}`"] if item.get("source") else []
        lines.extend(
            [
                f"### [{str(item['severity']).upper()}] {item['rule_id']} — `{location}`",
                f"- **Category:** `{item['category']}`",
                *source_line,
                f"- **Description:** {item['description']}",
                f"- **Evidence:** {item['evidence']}",
                f"- **Recommendation:** {item['recommendation']}",
                "",
            ]
        )
    return redact("\n".join(lines))


def write_report(
    repository: str,
    findings: list[dict[str, Any]],
    output_path: str | Path,
    *,
    output_format: str = "json",
    completed: bool = True,
    duration_seconds: float | None = None,
    mode: str = "hybrid",
    score: dict[str, Any] | None = None,
    stages: list[dict[str, Any]] | None = None,
    scorecard: dict[str, Any] | None = None,
) -> None:
    """Write a sanitized, valid report atomically to the requested path."""
    fmt = output_format.strip().lower()
    if fmt not in OUTPUT_FORMATS:
        raise ValueError(f"Unsupported output format: {output_format}")

    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    if fmt == "json":
        payload: Any = {
            "repository": redact(repository),
            "violations": _sanitized_findings(findings, include_source=False),
        }
        serialized = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    elif fmt == "sarif":
        payload = format_sarif_report(
            repository, findings, score=score, stages=stages, scorecard=scorecard
        )
        serialized = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    else:
        serialized = format_markdown_report(
            repository,
            findings,
            completed=completed,
            duration_seconds=duration_seconds,
            mode=mode,
            score=score,
            stages=stages,
            scorecard=scorecard,
        )

    temporary_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            "w", encoding="utf-8", dir=output.parent, delete=False
        ) as handle:
            temporary_path = Path(handle.name)
            handle.write(serialized)
        os.replace(temporary_path, output)
    finally:
        if temporary_path is not None and temporary_path.exists():
            temporary_path.unlink()
