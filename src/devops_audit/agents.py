"""Specialized DevSecOps auditing agents and parallel orchestration."""

from __future__ import annotations

import json
import os
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Any

from . import llm
from .checks import run_all_stages
from .loop import (
    FINISH_TOOL_SCHEMA,
    MAX_TOOL_RESULT_CHARS,
    AuditResult,
    _compact_messages,
    _tool_result_for_context,
)
from .prompts import AUDIT_SYSTEM_PROMPT
from .report import (
    REPORT_TOOL_SCHEMA,
    SEVERITY_RANK,
    FindingStore,
    compute_health_score,
    filter_against_baseline,
)
from .tools import INSPECTION_TOOL_SCHEMAS, RepositoryTools, RepoWorkspace, redact


@dataclass(frozen=True)
class AgentSpec:
    name: str
    role: str
    allowed_categories: frozenset[str]
    allowed_tools: frozenset[str]
    focus_prompt: str


SPECIALIST_SPECS: tuple[AgentSpec, ...] = (
    AgentSpec(
        name="security",
        role="Application Security Specialist",
        allowed_categories=frozenset({"security", "configuration"}),
        allowed_tools=frozenset({"list_files", "read_file", "search_code"}),
        focus_prompt=(
            "You are the SecurityAgent specialist. Focus strictly on application security "
            "and configuration risks: hard-coded credentials, auth/authorization gaps, "
            "input validation, injection, SSRF, insecure deserialization, unsafe TLS/crypto, "
            "exposed local configs, and trust-boundary violations. Report only findings in "
            "categories 'security' or 'configuration'. Do not duplicate pre-scan findings."
        ),
    ),
    AgentSpec(
        name="supply_chain_ci",
        role="CI/CD, IaC & Supply Chain Specialist",
        allowed_categories=frozenset({"ci", "dependency_management", "build_release", "security"}),
        allowed_tools=frozenset({"list_files", "list_workflows", "read_file", "search_code"}),
        focus_prompt=(
            "You are the SupplyChainCIAgent specialist. Focus strictly on CI/CD pipelines "
            "(GitHub Actions, GitLab CI), build/release safety, dependency manifests/lockfiles, "
            "unpinned/conflicting dependencies, Dockerfiles, Compose, Kubernetes, and Terraform "
            "configurations. Report only findings in categories 'ci', 'dependency_management', "
            "'build_release', or 'security'. Do not duplicate pre-scan findings."
        ),
    ),
    AgentSpec(
        name="quality_test",
        role="Code Quality, Testing & Hygiene Specialist",
        allowed_categories=frozenset({"code_quality", "testing", "repository_hygiene", "collaboration"}),
        allowed_tools=frozenset({"list_files", "read_file", "search_code", "git_log"}),
        focus_prompt=(
            "You are the QualityTestAgent specialist. Focus strictly on code quality, "
            "broad/silent exception handling, oversized functions, test coverage/usefulness, "
            "disabled test gates, repository hygiene, README accuracy, and collaboration files. "
            "Report only findings in categories 'code_quality', 'testing', 'repository_hygiene', "
            "or 'collaboration'. Do not duplicate pre-scan findings."
        ),
    ),
)


def _schemas_for_spec(spec: AgentSpec) -> list[dict[str, Any]]:
    selected = [s for s in INSPECTION_TOOL_SCHEMAS if s["name"] in spec.allowed_tools]
    return [*selected, REPORT_TOOL_SCHEMA, FINISH_TOOL_SCHEMA]


def _run_specialist(
    spec: AgentSpec,
    workspace_root: Any,
    ignore_local_caches: bool,
    staged_index: bool,
    repository_url: str,
    shared_brief: str,
    *,
    max_steps: int,
    deadline: float,
    tool_timeout_seconds: int,
    ignore_rules: set[str] | None,
    user_categories: set[str] | None,
    severity_overrides: dict[str, str] | None,
    progress_callback: Callable[[str], None] | None,
) -> dict[str, Any]:
    """Run one isolated specialist agent with its own workspace view and finding store."""
    started = time.monotonic()
    allowed = set(spec.allowed_categories)
    if user_categories is not None:
        allowed &= user_categories
    if not allowed:
        return {
            "name": spec.name,
            "findings": [],
            "trace": [],
            "completed": True,
            "steps": 0,
            "error": None,
            "duration_ms": 0,
            "input_tokens": 0,
            "output_tokens": 0,
            "skipped": True,
            "detail": "Excluded by --categories filter.",
        }

    workspace = RepoWorkspace(
        workspace_root, ignore_local_caches=ignore_local_caches, staged_index=staged_index
    )
    repo_tools = RepositoryTools(workspace, timeout_seconds=tool_timeout_seconds)
    findings = FindingStore(
        workspace,
        ignore_rules=ignore_rules,
        categories=allowed,
        severity_overrides=severity_overrides,
    )
    tool_schemas = _schemas_for_spec(spec)
    system_prompt = f"{AUDIT_SYSTEM_PROMPT}\n\n{spec.focus_prompt}"
    messages: list[dict[str, Any]] = [
        {
            "role": "user",
            "content": (
                f"Repository under audit: {repository_url} (read-only clone).\n"
                f"{shared_brief}\n"
                f"Begin your {spec.role} inspection now."
            ),
        }
    ]
    trace: list[dict[str, Any]] = []
    active_model = os.getenv("LLM_MODEL", "gemini-3.6-flash").strip() or "gemini-3.6-flash"
    completed = False
    error_message: str | None = None
    no_tool_nudge_sent = False
    steps = 0
    input_tokens = 0
    output_tokens = 0

    try:
        client = llm.create_client()
    except llm.LLMError as exc:
        return {
            "name": spec.name,
            "findings": [],
            "trace": [{"agent": spec.name, "step": 0, "type": "llm_error", "output": redact(str(exc))}],
            "completed": False,
            "steps": 0,
            "error": redact(str(exc)),
            "duration_ms": int((time.monotonic() - started) * 1000),
            "input_tokens": 0,
            "output_tokens": 0,
            "skipped": False,
            "detail": redact(str(exc))[:140],
        }

    try:
        for step in range(1, max_steps + 1):
            steps = step
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                error_message = f"{spec.name} hit global audit timeout."
                break
            try:
                reply = llm.chat(
                    client,
                    system_prompt,
                    messages,
                    tool_schemas,
                    model=active_model,
                    request_timeout_ms=max(1_000, int(remaining * 1000)),
                    deadline_monotonic=deadline,
                )
            except llm.LLMError as exc:
                error_message = redact(str(exc))
                trace.append(
                    {
                        "agent": spec.name,
                        "step": step,
                        "type": "llm_error",
                        "output": error_message[:MAX_TOOL_RESULT_CHARS],
                    }
                )
                break

            input_tokens += reply.input_tokens
            output_tokens += reply.output_tokens
            if reply.model_used and reply.model_used != active_model:
                trace.append(
                    {
                        "agent": spec.name,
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
                    error_message = f"{spec.name} stopped without calling finish_audit."
                    break
                messages.append(
                    {
                        "role": "user",
                        "content": "Continue with a tool call or call finish_audit.",
                    }
                )
                no_tool_nudge_sent = True
                _compact_messages(messages)
                continue

            should_finish = False
            for call in reply.tool_calls:
                if progress_callback:
                    progress_callback(f"[{spec.name} {step}/{max_steps}] {call.name}")
                if call.name == "finish_audit":
                    output = "Specialist audit finished."
                    should_finish = True
                elif call.name == "report_violation":
                    output = findings.add(call.args)
                elif call.name in spec.allowed_tools:
                    output = repo_tools.dispatch(call.name, call.args)
                else:
                    output = f"Error: tool '{call.name}' is not assigned to {spec.name}."
                output = _tool_result_for_context(output)
                try:
                    safe_args = json.loads(redact(json.dumps(call.args, ensure_ascii=False, default=str)))
                except (TypeError, ValueError):
                    safe_args = redact(str(call.args))[:1000]
                trace.append(
                    {
                        "agent": spec.name,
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
            error_message = f"{spec.name} reached step limit ({max_steps})."
    finally:
        client.close()

    return {
        "name": spec.name,
        "findings": findings.findings,
        "trace": trace,
        "completed": completed,
        "steps": steps,
        "error": error_message,
        "duration_ms": int((time.monotonic() - started) * 1000),
        "input_tokens": input_tokens,
        "output_tokens": output_tokens,
        "skipped": False,
        "detail": error_message or f"{steps} step(s), tokens={input_tokens + output_tokens}.",
    }


def _critic_synthesize(
    recon_findings: list[dict[str, Any]],
    specialist_results: list[dict[str, Any]],
    baseline_fps: set[str] | None,
) -> tuple[list[dict[str, Any]], int, int, dict[str, Any]]:
    """Deduplicate cross-agent findings, resolve severity conflicts, and apply baseline."""
    merged: list[dict[str, Any]] = []
    by_loc: dict[tuple[str, str | None, int | None, str | None], int] = {}
    duplicates = 0

    candidates: list[dict[str, Any]] = [{**f, "source": f.get("source", "rule")} for f in recon_findings]
    for run in specialist_results:
        source_label = f"llm:{run['name']}"
        candidates.extend({**f, "source": f.get("source", source_label)} for f in run["findings"])

    for item in candidates:
        loc_key = (str(item["rule_id"]), item.get("file"), item.get("line"), item.get("commit"))
        existing_idx = by_loc.get(loc_key)

        if existing_idx is not None:
            duplicates += 1
            existing = merged[existing_idx]
            old_rank = SEVERITY_RANK.get(str(existing.get("severity", "")).lower(), 0)
            new_rank = SEVERITY_RANK.get(str(item.get("severity", "")).lower(), 0)
            if new_rank > old_rank:
                existing["severity"] = item["severity"]
            continue

        idx = len(merged)
        merged.append(dict(item))
        by_loc[loc_key] = idx

    final_findings, suppressed = filter_against_baseline(merged, baseline_fps or set())
    score = compute_health_score(final_findings)
    return final_findings, suppressed, duplicates, score


def run_multi_agent_audit(
    workspace: RepoWorkspace,
    repository_url: str,
    *,
    max_steps: int = 25,
    timeout_seconds: int = 600,
    tool_timeout_seconds: int = 30,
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
    specs: tuple[AgentSpec, ...] = SPECIALIST_SPECS,
) -> AuditResult:
    """Orchestrate Recon -> Parallel Specialist Agents -> Critic Verification."""
    if staged:
        workspace.staged_index = True
    started_at = time.monotonic()
    deadline = started_at + timeout_seconds
    overrides = policy.severity_overrides if policy else None
    recon_store = FindingStore(
        workspace,
        ignore_rules=ignore_rules,
        categories=categories,
        severity_overrides=overrides,
    )

    # Phase 1: ReconAgent (deterministic scanners + optional OSV/Scorecard)
    recon_started = time.monotonic()
    static_summary, stages, scorecard = run_all_stages(
        workspace,
        recon_store,
        repository_url,
        online_checks=online_checks,
        scan_history=scan_history,
        max_history_commits=max_history_commits,
        changed_since=changed_since,
        staged=staged,
        policy=policy,
    )
    recon_ms = int((time.monotonic() - recon_started) * 1000)
    stages.append(
        {
            "name": "agent:recon",
            "status": "findings" if recon_store.findings else "passed",
            "duration_ms": recon_ms,
            "items_checked": len(stages),
            "findings_count": len(recon_store.findings),
            "detail": f"Static/supply-chain recon recorded {len(recon_store.findings)} finding(s).",
        }
    )
    trace: list[dict[str, Any]] = [
        {
            "agent": "recon",
            "step": 0,
            "type": "static_pre_scan",
            "findings_count": len(recon_store.findings),
            "findings": static_summary,
            "stages": list(stages),
        }
    ]
    if progress_callback:
        progress_callback(
            f"[recon] recorded {len(recon_store.findings)} finding(s); dispatching {len(specs)} specialists."
        )

    shared_brief_parts = ["Recon deterministic phase has completed."]
    if static_summary:
        shared_brief_parts.append("Already recorded: " + "; ".join(static_summary[:15]) + ".")
    if scorecard and scorecard.get("score") is not None:
        shared_brief_parts.append(f"OpenSSF Scorecard remote score: {scorecard['score']}/10.")
    shared_brief = " ".join(shared_brief_parts)

    # Phase 2: Parallel specialist agents with isolated workspaces and budgets
    per_agent_steps = max(4, min(max_steps, 12))
    specialist_results: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=max(1, len(specs))) as pool:
        future_map = {
            pool.submit(
                _run_specialist,
                spec,
                workspace.root,
                workspace.ignore_local_caches,
                workspace.staged_index,
                repository_url,
                shared_brief,
                max_steps=per_agent_steps,
                deadline=deadline,
                tool_timeout_seconds=tool_timeout_seconds,
                ignore_rules=ignore_rules,
                user_categories=categories,
                severity_overrides=overrides,
                progress_callback=progress_callback,
            ): spec
            for spec in specs
        }
        for future in as_completed(future_map):
            specialist_results.append(future.result())

    # Deterministic ordering for traces and stage tables
    order = {spec.name: idx for idx, spec in enumerate(specs)}
    specialist_results.sort(key=lambda item: order.get(item["name"], 99))

    total_steps = 0
    total_input_tokens = 0
    total_output_tokens = 0
    errors: list[str] = []
    all_completed = True

    for run in specialist_results:
        total_steps += run["steps"]
        total_input_tokens += run["input_tokens"]
        total_output_tokens += run["output_tokens"]
        trace.extend(run["trace"])
        if run["skipped"]:
            st_status = "skipped"
        elif not run["completed"]:
            st_status = "error"
            all_completed = False
            if run["error"]:
                errors.append(f"{run['name']}: {run['error']}")
        else:
            st_status = "findings" if run["findings"] else "passed"
        stages.append(
            {
                "name": f"agent:{run['name']}",
                "status": st_status,
                "duration_ms": run["duration_ms"],
                "items_checked": run["steps"],
                "findings_count": len(run["findings"]),
                "detail": run["detail"],
            }
        )

    # Phase 3: CriticAgent synthesis, cross-agent dedup, baseline ratchet, health score
    critic_started = time.monotonic()
    fallback_used = not all_completed and fallback_offline
    final_findings, suppressed, duplicates, score = _critic_synthesize(
        recon_store.findings, [] if fallback_used else specialist_results, baseline_fps
    )
    mode = "multi"
    completed = all_completed
    final_error = "; ".join(errors) if errors else None
    critic_status = "passed" if all_completed else "error"
    critic_detail = (
        f"Deduped={duplicates}, baseline_suppressed={suppressed}, "
        f"score={score['score']}/100 ({score['grade']})."
    )
    if fallback_used:
        mode = "rule_fallback"
        completed = True
        final_error = None
        critic_status = "passed"
        reason = "; ".join(errors) if errors else "LLM specialist stage unavailable."
        critic_detail += f" Fallback to rule-based results ({reason[:120]})."
        trace.append(
            {
                "agent": "critic",
                "step": total_steps,
                "type": "rule_fallback",
                "reason": redact(reason)[:400],
            }
        )
        if progress_callback:
            progress_callback(
                "LLM stage unavailable; fell back gracefully to verified rule-based results."
            )

    stages.append(
        {
            "name": "agent:critic",
            "status": critic_status,
            "duration_ms": int((time.monotonic() - critic_started) * 1000),
            "items_checked": len(final_findings) + duplicates + suppressed,
            "findings_count": len(final_findings),
            "detail": critic_detail,
        }
    )

    return AuditResult(
        findings=final_findings,
        trace=trace,
        completed=completed,
        steps=total_steps,
        error=final_error,
        duration_seconds=round(time.monotonic() - started_at, 3),
        input_tokens=total_input_tokens,
        output_tokens=total_output_tokens,
        mode=mode if fallback_used else "multi",
        stages=stages,
        score=score,
        scorecard=scorecard,
        baseline_suppressed=suppressed,
    )
