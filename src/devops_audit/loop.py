"""Dynamic tool-selection loop for repository audits."""

from __future__ import annotations

import json
import os
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from .checks import run_all_stages
from .llm import LLMError, chat, create_client
from .prompts import AUDIT_SYSTEM_PROMPT
from .report import (
    REPORT_TOOL_SCHEMA,
    FindingStore,
    compute_health_score,
    filter_against_baseline,
)
from .tools import INSPECTION_TOOL_SCHEMAS, RepositoryTools, RepoWorkspace, redact

FINISH_TOOL_SCHEMA: dict[str, Any] = {
    "name": "finish_audit",
    "description": "Finish only after considering relevant areas and reading representative README, project, source, test, and workflow files when they exist.",
    "parameters": {"type": "object", "properties": {}, "required": []},
}
MAX_TOOL_RESULT_CHARS = 8_000
MAX_CONTEXT_TOOL_CHARS = 48_000
KEEP_RECENT_TOOL_RESULTS = 8
_SOURCE_EXTENSIONS = {
    ".c",
    ".cc",
    ".cpp",
    ".cs",
    ".go",
    ".h",
    ".java",
    ".js",
    ".jsx",
    ".kt",
    ".php",
    ".py",
    ".rb",
    ".rs",
    ".sh",
    ".swift",
    ".ts",
    ".tsx",
}
_DEPENDENCY_FILES = {
    "cargo.toml",
    "composer.json",
    "go.mod",
    "package.json",
    "pipfile",
    "poetry.lock",
    "pyproject.toml",
    "requirements.txt",
    "setup.cfg",
    "setup.py",
    "uv.lock",
}


@dataclass
class AuditResult:
    findings: list[dict[str, Any]]
    trace: list[dict[str, Any]]
    completed: bool
    steps: int
    error: str | None = None
    duration_seconds: float = 0.0
    input_tokens: int = 0
    output_tokens: int = 0
    mode: str = "llm"
    stages: list[dict[str, Any]] = field(default_factory=list)
    score: dict[str, Any] = field(default_factory=dict)
    scorecard: dict[str, Any] | None = None
    baseline_suppressed: int = 0


def _completion_gaps(workspace: RepoWorkspace) -> list[str]:
    """Require representative file coverage when those files exist."""
    inventory = workspace._walk_files()
    readable_paths = [relative for relative, _, size, _ in inventory if size <= 5 * 1024 * 1024]
    read_paths = {path.casefold() for path in workspace.files_read}
    gaps: list[str] = []

    if not workspace.root_listing_called:
        gaps.append("call list_files without a directory to see the full repository structure")

    def require_read(label: str, candidates: list[str]) -> None:
        if candidates and not any(path.casefold() in read_paths for path in candidates):
            gaps.append(f"read a {label} file, for example {candidates[0]}")

    readmes = [
        path
        for path in readable_paths
        if path.rsplit("/", 1)[-1].casefold().startswith("readme.")
        or path.rsplit("/", 1)[-1].casefold() == "readme"
    ]
    require_read("README", readmes)

    dependency_files = [
        path
        for path in readable_paths
        if path.rsplit("/", 1)[-1].casefold() in _DEPENDENCY_FILES
        or (
            path.rsplit("/", 1)[-1].casefold().startswith("requirements")
            and path.casefold().endswith(".txt")
        )
    ]
    require_read("dependency or project manifest", dependency_files)

    source_files = []
    test_files = []
    workflow_files = []
    for path in readable_paths:
        parts = path.casefold().split("/")
        filename = parts[-1]
        is_test = (
            any(part in {"test", "tests", "__tests__", "spec", "specs"} for part in parts)
            or filename.startswith("test_")
            or filename.endswith(("_test.go", ".spec.js", ".spec.ts"))
        )
        extension = "." + filename.rsplit(".", 1)[-1] if "." in filename else ""
        if is_test:
            test_files.append(path)
        elif (
            extension in _SOURCE_EXTENSIONS
            and filename not in {"setup.py", "conftest.py"}
            and not any(part in {"docs", "examples", "vendor"} for part in parts)
        ):
            source_files.append(path)
        if path.startswith(".github/workflows/") and path.endswith((".yml", ".yaml")):
            workflow_files.append(path)

    require_read("production source", source_files)
    require_read("test", test_files)
    require_read("GitHub Actions workflow", workflow_files)
    return gaps


def _tool_result_for_context(value: str) -> str:
    safe = redact(value)
    if len(safe) > MAX_TOOL_RESULT_CHARS:
        safe = safe[:MAX_TOOL_RESULT_CHARS] + "\n[tool output truncated]"
    return safe


def _compact_messages(messages: list[dict[str, Any]]) -> None:
    tool_indices = [i for i, message in enumerate(messages) if message.get("role") == "tool"]
    total = sum(len(str(messages[i].get("content", ""))) for i in tool_indices)
    for index in tool_indices[:-KEEP_RECENT_TOOL_RESULTS]:
        if total <= MAX_CONTEXT_TOOL_CHARS:
            break
        previous = str(messages[index].get("content", ""))
        messages[index]["content"] = "[Earlier tool output omitted from model context; see the redacted trace.]"
        total -= len(previous) - len(messages[index]["content"])


def run_agent_loop(
    workspace: RepoWorkspace,
    repository_url: str,
    *,
    max_steps: int = 25,
    timeout_seconds: int = 600,
    tool_timeout_seconds: int = 30,
    offline: bool = False,
    orchestrate: bool = False,
    run_static_checks: bool = False,
    online_checks: bool = False,
    scan_history: bool = True,
    max_history_commits: int = 50,
    changed_since: str | None = None,
    staged: bool = False,
    policy: Any = None,
    baseline_fps: set[str] | None = None,
    ignore_rules: set[str] | None = None,
    categories: set[str] | None = None,
    progress_callback: Callable[[str], None] | None = None,
    fallback_offline: bool = False,
) -> AuditResult:
    """Run a bounded audit across static, supply-chain, IaC, SAST, and LLM stages."""
    if staged:
        workspace.staged_index = True
    if orchestrate and not offline:
        from .agents import run_multi_agent_audit

        return run_multi_agent_audit(
            workspace,
            repository_url,
            max_steps=max_steps,
            timeout_seconds=timeout_seconds,
            tool_timeout_seconds=tool_timeout_seconds,
            online_checks=online_checks,
            scan_history=scan_history,
            max_history_commits=max_history_commits,
            changed_since=changed_since,
            staged=staged,
            policy=policy,
            baseline_fps=baseline_fps,
            ignore_rules=ignore_rules,
            categories=categories,
            progress_callback=progress_callback,
            fallback_offline=fallback_offline,
        )
    started_at = time.monotonic()
    repo_tools = RepositoryTools(workspace, timeout_seconds=tool_timeout_seconds)
    overrides = policy.severity_overrides if policy else None
    findings = FindingStore(
        workspace,
        ignore_rules=ignore_rules,
        categories=categories,
        severity_overrides=overrides,
    )
    trace: list[dict[str, Any]] = []
    static_summary: list[str] = []
    stages: list[dict[str, Any]] = []
    scorecard: dict[str, Any] | None = None

    if run_static_checks or offline:
        static_summary, stages, scorecard = run_all_stages(
            workspace,
            findings,
            repository_url,
            online_checks=online_checks and not offline,
            scan_history=scan_history,
            max_history_commits=max_history_commits,
            changed_since=changed_since,
            staged=staged,
            policy=policy,
        )
        for item in findings.findings:
            item.setdefault("source", "rule")
        trace.append(
            {
                "step": 0,
                "type": "static_pre_scan",
                "findings_count": len(findings.findings),
                "findings": static_summary,
                "stages": stages,
            }
        )
        if progress_callback:
            progress_callback(
                f"Static/supply-chain stages recorded {len(findings.findings)} finding(s) across {len(stages)} stage(s)."
            )
        if offline:
            final_findings, suppressed = filter_against_baseline(findings.findings, baseline_fps or set())
            score = compute_health_score(final_findings)
            stages.append(
                {
                    "name": "llm_audit",
                    "status": "skipped",
                    "duration_ms": 0,
                    "items_checked": 0,
                    "findings_count": 0,
                    "detail": "Skipped (--offline).",
                }
            )
            stages.append(
                {
                    "name": "verification",
                    "status": "passed",
                    "duration_ms": 0,
                    "items_checked": len(findings.findings),
                    "findings_count": len(final_findings),
                    "detail": f"Score {score['score']}/100 ({score['grade']}); baseline suppressed={suppressed}.",
                }
            )
            return AuditResult(
                findings=final_findings,
                trace=trace,
                completed=True,
                steps=0,
                duration_seconds=round(time.monotonic() - started_at, 3),
                mode="offline",
                stages=stages,
                score=score,
                scorecard=scorecard,
                baseline_suppressed=suppressed,
            )

    tool_schemas = [*INSPECTION_TOOL_SCHEMAS, REPORT_TOOL_SCHEMA, FINISH_TOOL_SCHEMA]
    initial_prompt = (
        f"The public repository {repository_url} has been cloned into a read-only "
        "workspace. Begin the audit by choosing the inspection tool you consider "
        "most useful."
    )
    if static_summary:
        initial_prompt += (
            " Deterministic pre-checks already recorded: "
            + "; ".join(static_summary[:15])
            + ". Do not duplicate those; focus on deeper code quality, dependency, "
            "configuration, testing, and CI/security risks."
        )
    messages: list[dict[str, Any]] = [{"role": "user", "content": initial_prompt}]
    deadline = time.monotonic() + timeout_seconds
    active_model = os.getenv("LLM_MODEL", "gemini-3.6-flash").strip() or "gemini-3.6-flash"
    completed = False
    error_message: str | None = None
    no_tool_nudge_sent = False
    finish_nudge_count = 0
    steps = 0
    total_input_tokens = 0
    total_output_tokens = 0

    llm_started = time.monotonic()
    findings_before_llm = len(findings.findings)
    try:
        client = create_client()
    except LLMError as exc:
        if not (fallback_offline and run_static_checks):
            raise
        reason = redact(str(exc))
        trace.append({"step": 0, "type": "rule_fallback", "reason": reason[:400]})
        stages.append(
            {
                "name": "llm_audit",
                "status": "skipped",
                "duration_ms": 0,
                "items_checked": 0,
                "findings_count": 0,
                "detail": f"Fallback to rule-based results ({reason[:120]}).",
            }
        )
        final_findings, suppressed = filter_against_baseline(findings.findings, baseline_fps or set())
        score = compute_health_score(final_findings)
        stages.append(
            {
                "name": "verification",
                "status": "passed",
                "duration_ms": 0,
                "items_checked": len(findings.findings),
                "findings_count": len(final_findings),
                "detail": f"Score {score['score']}/100 ({score['grade']}); baseline suppressed={suppressed}.",
            }
        )
        return AuditResult(
            findings=final_findings,
            trace=trace,
            completed=True,
            steps=0,
            duration_seconds=round(time.monotonic() - started_at, 3),
            mode="rule_fallback",
            stages=stages,
            score=score,
            scorecard=scorecard,
            baseline_suppressed=suppressed,
        )
    try:
        for step in range(1, max_steps + 1):
            steps = step
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                error_message = f"Global audit timeout reached after {timeout_seconds} seconds."
                break
            try:
                reply = chat(
                    client,
                    AUDIT_SYSTEM_PROMPT,
                    messages,
                    tool_schemas,
                    model=active_model,
                    request_timeout_ms=max(1_000, int(remaining * 1000)),
                    deadline_monotonic=deadline,
                )
            except LLMError as exc:
                error_message = redact(str(exc))
                trace.append(
                    {
                        "step": step,
                        "type": "llm_error",
                        "output": error_message[:MAX_TOOL_RESULT_CHARS],
                    }
                )
                break

            total_input_tokens += reply.input_tokens
            total_output_tokens += reply.output_tokens
            if reply.model_used and reply.model_used != active_model:
                trace.append(
                    {
                        "step": step,
                        "type": "model_fallback",
                        "from_model": active_model,
                        "to_model": reply.model_used,
                        "context_resumed": True,
                    }
                )
                active_model = reply.model_used

            calls_for_history = [
                {"id": call.provider_id or call.id, "name": call.name, "args": call.args}
                for call in reply.tool_calls
            ]
            messages.append(
                {
                    "role": "assistant",
                    "content": redact(reply.text),
                    "tool_calls": calls_for_history,
                    "raw_content": reply.raw_content,
                }
            )

            if not reply.tool_calls:
                if no_tool_nudge_sent:
                    error_message = "The model stopped without calling finish_audit."
                    break
                messages.append(
                    {
                        "role": "user",
                        "content": (
                            "Continue the audit with an appropriate tool call, or call "
                            "finish_audit if the relevant areas have been covered."
                        ),
                    }
                )
                no_tool_nudge_sent = True
                _compact_messages(messages)
                continue

            should_finish = False
            for call in reply.tool_calls:
                if progress_callback:
                    progress_callback(f"[step {step}/{max_steps}] {call.name}")
                if call.name == "finish_audit":
                    gaps = _completion_gaps(workspace)
                    if gaps and finish_nudge_count < 1 and step < max_steps - 2:
                        finish_nudge_count += 1
                        output = "Before finishing, " + "; ".join(gaps) + "."
                    else:
                        output = "Audit finished."
                        should_finish = True
                elif call.name == "report_violation":
                    output = findings.add(call.args)
                else:
                    output = repo_tools.dispatch(call.name, call.args)
                output = _tool_result_for_context(output)

                try:
                    safe_args = json.loads(redact(json.dumps(call.args, ensure_ascii=False, default=str)))
                except (TypeError, ValueError):
                    safe_args = redact(str(call.args))[:1000]
                trace.append(
                    {
                        "step": step,
                        "tool": redact(call.name),
                        "tool_call_id": call.id,
                        "arguments": safe_args,
                        "output": output[:MAX_TOOL_RESULT_CHARS],
                    }
                )
                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": call.provider_id,
                        "name": call.name,
                        "content": output,
                    }
                )

            _compact_messages(messages)
            if should_finish:
                completed = True
                break
        else:
            error_message = f"Maximum audit step count ({max_steps}) reached; writing partial findings."
    finally:
        client.close()

    for item in findings.findings[findings_before_llm:]:
        item.setdefault("source", "llm:single")
    llm_findings = len(findings.findings) - findings_before_llm
    fallback_used = bool(not completed and error_message and fallback_offline and run_static_checks)
    if fallback_used:
        trace.append({"step": steps, "type": "rule_fallback", "reason": redact(str(error_message))[:400]})
        llm_status = "skipped"
        llm_detail = f"Fallback to rule-based results; discarded {llm_findings} partial LLM finding(s) ({error_message[:120]})."
        result_completed = True
        result_error: str | None = None
        result_mode = "rule_fallback"
    else:
        llm_status = "error" if (not completed and error_message) else ("findings" if llm_findings else "passed")
        llm_detail = error_message or f"Completed in {steps} step(s); tokens={total_input_tokens + total_output_tokens}."
        result_completed = completed
        result_error = error_message
        result_mode = "hybrid" if run_static_checks else "llm"
    stages.append(
        {
            "name": "llm_audit",
            "status": llm_status,
            "duration_ms": int((time.monotonic() - llm_started) * 1000),
            "items_checked": steps,
            "findings_count": llm_findings,
            "detail": llm_detail,
        }
    )
    result_findings = findings.findings[:findings_before_llm] if fallback_used else findings.findings
    final_findings, suppressed = filter_against_baseline(result_findings, baseline_fps or set())
    score = compute_health_score(final_findings)
    stages.append(
        {
            "name": "verification",
            "status": "passed" if result_completed else "error",
            "duration_ms": 0,
            "items_checked": len(findings.findings),
            "findings_count": len(final_findings),
            "detail": f"Score {score['score']}/100 ({score['grade']}); baseline suppressed={suppressed}.",
        }
    )
    return AuditResult(
        findings=final_findings,
        trace=trace,
        completed=result_completed,
        steps=steps,
        error=result_error,
        duration_seconds=round(time.monotonic() - started_at, 3),
        input_tokens=total_input_tokens,
        output_tokens=total_output_tokens,
        mode=result_mode,
        stages=stages,
        score=score,
        scorecard=scorecard,
        baseline_suppressed=suppressed,
    )
