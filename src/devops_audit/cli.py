"""Command-line entry point for the repository auditing agent."""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import time
from pathlib import Path

from dotenv import load_dotenv

from .checks import _active_files
from .llm import LLMError
from .loop import AuditResult, run_agent_loop
from .policy import DEFAULT_POLICY_FILENAME, AuditPolicy, load_policy
from .remediate import apply_safe_fixes
from .report import (
    CATEGORIES,
    OUTPUT_FORMATS,
    SEVERITIES,
    compute_health_score,
    exceeds_severity_threshold,
    load_baseline,
    save_baseline,
    write_report,
)
from .scanners import write_cyclonedx_sbom
from .tools import (
    CloneError,
    RepoWorkspace,
    clone_public_repo,
    normalize_github_url,
    redact,
    resolve_local_label,
)

load_dotenv()
MAX_GLOBAL_TIMEOUT_SECONDS = 600
EXIT_POLICY_VIOLATION = 3


def _environment_integer(name: str, default: int, minimum: int = 1) -> int:
    value = os.getenv(name)
    if value is None:
        return default
    try:
        parsed = int(value)
    except ValueError as exc:
        raise ValueError(f"{name} must be an integer.") from exc
    if parsed < minimum:
        raise ValueError(f"{name} must be at least {minimum}.")
    return parsed


def _parse_csv(raw: str | None) -> set[str]:
    if not raw:
        return set()
    return {item.strip() for item in raw.split(",") if item.strip()}


def _parser(default_max_steps: int = 25) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Audit a GitHub or local repository for evidence-backed DevOps & security issues."
    )
    target_group = parser.add_mutually_exclusive_group(required=True)
    target_group.add_argument("--repo", help="Public GitHub repository HTTPS URL")
    target_group.add_argument("--path", help="Local repository directory to audit read-only")
    parser.add_argument("--output", required=True, help="Path for the output report")
    parser.add_argument(
        "--format",
        choices=OUTPUT_FORMATS,
        default="json",
        help="Report format: json (default), sarif, or markdown",
    )
    parser.add_argument(
        "--trace-output",
        help="Optional JSONL path for the redacted tool-call trace",
    )
    parser.add_argument(
        "--mode",
        choices=("multi", "single", "offline"),
        default="multi",
        help="Execution mode: multi (specialized parallel agents, default), single (one loop), or offline (no LLM/network)",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Shorthand for --mode offline (deterministic static checks only)",
    )
    parser.add_argument(
        "--fallback-offline",
        action="store_true",
        help="Gracefully fall back to verified rule-based results if the LLM stage is unavailable",
    )
    parser.add_argument(
        "--no-network-checks",
        action="store_true",
        help="Skip OSV.dev SCA and OpenSSF Scorecard API calls while still allowing Gemini",
    )
    parser.add_argument(
        "--no-history",
        action="store_true",
        help="Skip git commit-history secret scanning",
    )
    parser.add_argument(
        "--history-depth",
        type=int,
        default=50,
        help="Maximum commits to inspect for deleted secrets (default: 50)",
    )
    diff_group = parser.add_mutually_exclusive_group()
    diff_group.add_argument(
        "--changed-since",
        help="Only audit files changed since this git ref (PR diff mode)",
    )
    diff_group.add_argument(
        "--staged",
        action="store_true",
        help="Only audit files currently staged in git (pre-commit mode)",
    )
    parser.add_argument(
        "--policy-file",
        help="Path to a .devops-audit.yml policy file (explicitly required for --repo)",
    )
    parser.add_argument(
        "--no-policy",
        action="store_true",
        help="Disable auto-loading .devops-audit.yml on local --path audits",
    )
    parser.add_argument(
        "--baseline",
        help="Path to a baseline JSON file; suppress matching legacy findings (ratchet mode)",
    )
    parser.add_argument(
        "--save-baseline",
        help="Write current finding fingerprints to this baseline JSON file",
    )
    parser.add_argument(
        "--sbom-output",
        help="Optional path to export a CycloneDX 1.5 JSON SBOM from pinned dependencies",
    )
    parser.add_argument(
        "--fix",
        action="store_true",
        help="Apply safe, deterministic auto-remediations to a local --path before auditing",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview unified diffs for --fix without modifying files",
    )
    parser.add_argument(
        "--fail-on",
        choices=sorted(SEVERITIES),
        help="Exit with code 3 when any finding meets or exceeds this severity",
    )
    parser.add_argument(
        "--ignore-rules",
        help="Comma-separated rule IDs to suppress (e.g. HYG-001,SEC-006)",
    )
    parser.add_argument(
        "--categories",
        help="Comma-separated categories to keep (default: all)",
    )
    parser.add_argument(
        "--max-steps",
        type=int,
        default=default_max_steps,
        help="Maximum LLM turns (default: MAX_STEPS or 25)",
    )
    parser.add_argument(
        "--timeout-seconds",
        type=int,
        default=MAX_GLOBAL_TIMEOUT_SECONDS,
        help="Global audit limit, at most 600 seconds",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Suppress live progress lines on stderr",
    )
    return parser


def _write_trace(trace: list[dict], path: str | Path) -> None:
    output = Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("w", encoding="utf-8") as handle:
        for entry in trace:
            safe_line = redact(json.dumps(entry, ensure_ascii=False, default=str))
            handle.write(safe_line + "\n")


def main(argv: list[str] | None = None) -> int:
    try:
        default_max_steps = _environment_integer("MAX_STEPS", 25)
    except ValueError as exc:
        print(redact(f"Audit failed: {exc}"), file=sys.stderr)
        return 1

    parser = _parser(default_max_steps=default_max_steps)
    args = parser.parse_args(argv)
    if args.max_steps < 1:
        parser.error("--max-steps must be a positive integer")
    if not 1 <= args.timeout_seconds <= MAX_GLOBAL_TIMEOUT_SECONDS:
        parser.error("--timeout-seconds must be between 1 and 600")
    if args.history_depth < 1:
        parser.error("--history-depth must be a positive integer")
    if (args.fix or args.dry_run) and not args.path:
        parser.error("--fix and --dry-run are only supported with --path (local repositories)")
    if args.dry_run and not args.fix:
        parser.error("--dry-run requires --fix")

    if args.staged and not args.path:
        parser.error("--staged is only supported with --path (local repositories)")

    policy: AuditPolicy | None = None
    try:
        if args.policy_file:
            policy = load_policy(args.policy_file)
        elif args.path and not args.no_policy:
            candidate_policy = Path(args.path).resolve() / DEFAULT_POLICY_FILENAME
            if candidate_policy.is_file():
                policy = load_policy(candidate_policy)
    except (ValueError, TypeError) as exc:
        parser.error(f"Invalid policy configuration: {exc}")

    baseline_fps: set[str] | None = None
    if args.baseline:
        try:
            baseline_fps = load_baseline(args.baseline)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            parser.error(f"Invalid --baseline file: {exc}")

    ignore_rules = {r.upper() for r in _parse_csv(args.ignore_rules)}
    raw_categories = {c.lower() for c in _parse_csv(args.categories)}
    if raw_categories:
        unknown = sorted(raw_categories - CATEGORIES)
        if unknown:
            parser.error(f"Unsupported categories: {', '.join(unknown)}")
    if policy is not None:
        ignore_rules |= set(policy.ignore_rules)
        if not raw_categories and policy.categories is not None:
            raw_categories = set(policy.categories)
    effective_fail_on = args.fail_on or (policy.fail_on if policy else None)

    try:
        clone_timeout = _environment_integer("CLONE_TIMEOUT_SECONDS", 120)
        tool_timeout = _environment_integer("TOOL_TIMEOUT_SECONDS", 30)
        repository_label = (
            normalize_github_url(args.repo)
            if args.repo
            else resolve_local_label(args.path)
        )
    except ValueError as exc:
        parser.error(str(exc))

    output_path = Path(args.output)
    trace_path = Path(args.trace_output) if args.trace_output else None
    if trace_path is not None and output_path.resolve() == trace_path.resolve():
        parser.error("--output and --trace-output must be different paths")

    def log_progress(message: str) -> None:
        if not args.quiet:
            print(redact(message), file=sys.stderr)

    result: AuditResult
    try:
        effective_mode = "offline" if args.offline else args.mode
        global_deadline = time.monotonic() + args.timeout_seconds
        loop_kwargs = {
            "max_steps": args.max_steps,
            "tool_timeout_seconds": tool_timeout,
            "offline": effective_mode == "offline",
            "orchestrate": effective_mode == "multi",
            "run_static_checks": True,
            "online_checks": effective_mode != "offline" and not args.no_network_checks,
            "scan_history": not args.no_history,
            "max_history_commits": args.history_depth,
            "changed_since": args.changed_since,
            "staged": args.staged,
            "policy": policy,
            "baseline_fps": baseline_fps,
            "ignore_rules": ignore_rules or None,
            "categories": raw_categories or None,
            "progress_callback": log_progress,
            "fallback_offline": args.fallback_offline,
        }
        if args.repo:
            with tempfile.TemporaryDirectory(prefix="devops-audit-") as temporary_root:
                clone_path = Path(temporary_root) / "repository"
                clone_budget = min(
                    clone_timeout,
                    max(1, int(global_deadline - time.monotonic())),
                )
                clone_public_repo(repository_label, clone_path, timeout_seconds=clone_budget)
                remaining = global_deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("Global audit timeout reached while cloning the repository.")
                workspace = RepoWorkspace(clone_path)
                result = run_agent_loop(
                    workspace,
                    repository_label,
                    timeout_seconds=max(1, int(remaining)),
                    **loop_kwargs,
                )
                if args.sbom_output:
                    sbom_count = write_cyclonedx_sbom(
                        workspace, repository_label, _active_files(workspace), args.sbom_output
                    )
                    log_progress(f"CycloneDX SBOM written to {args.sbom_output} ({sbom_count} component(s)).")
        else:
            local_root = Path(args.path).resolve(strict=True)
            if not local_root.is_dir():
                raise ValueError(f"--path must be an existing directory: {args.path}")
            workspace = RepoWorkspace(local_root, ignore_local_caches=True)
            if args.fix:
                fix_result = apply_safe_fixes(workspace, dry_run=args.dry_run)
                mode_word = "Would apply" if args.dry_run else "Applied"
                if fix_result["applied"]:
                    log_progress(f"{mode_word} {len(fix_result['applied'])} safe fix(es):")
                    for note in fix_result["applied"]:
                        log_progress(f"  * {note}")
                    if args.dry_run:
                        for diff in fix_result["diffs"]:
                            print(diff, end="")
                else:
                    log_progress("No safe auto-remediations needed.")
            result = run_agent_loop(
                workspace,
                repository_label,
                timeout_seconds=args.timeout_seconds,
                **loop_kwargs,
            )
            if args.sbom_output:
                sbom_workspace = (
                    RepoWorkspace(local_root, ignore_local_caches=True) if args.staged else workspace
                )
                sbom_count = write_cyclonedx_sbom(
                    sbom_workspace,
                    repository_label,
                    _active_files(sbom_workspace),
                    args.sbom_output,
                )
                log_progress(f"CycloneDX SBOM written to {args.sbom_output} ({sbom_count} component(s)).")

        score = result.score or compute_health_score(result.findings)
        write_report(
            repository_label,
            result.findings,
            output_path,
            output_format=args.format,
            completed=result.completed,
            duration_seconds=result.duration_seconds,
            mode=result.mode,
            score=score,
            stages=result.stages or None,
            scorecard=result.scorecard,
        )
        if args.save_baseline:
            save_baseline(result.findings, args.save_baseline)
        if trace_path is not None:
            _write_trace(result.trace, trace_path)
    except (ValueError, CloneError, LLMError, OSError) as exc:
        print(redact(f"Audit failed: {exc}"), file=sys.stderr)
        return 1

    counts = score["counts"]
    print(
        f"Health Score: {score['score']}/100 ({score['grade']}) | "
        f"Report written to {output_path} ({len(result.findings)} finding(s): "
        f"critical={counts['critical']}, high={counts['high']}, "
        f"medium={counts['medium']}, low={counts['low']})."
    )
    if result.baseline_suppressed:
        print(f"Baseline suppressed {result.baseline_suppressed} legacy finding(s).")
    if result.scorecard and result.scorecard.get("score") is not None:
        print(f"OpenSSF Scorecard: {result.scorecard['score']}/10")
    if result.stages and not args.quiet:
        print("Stage verification:")
        for st in result.stages:
            detail = f" — {st['detail']}" if st.get("detail") else ""
            print(
                f"  - {st['name']:18s} {st['status'].upper():8s} "
                f"(checked={st['items_checked']}, findings={st['findings_count']}, {st['duration_ms']}ms){detail}"
            )
    if trace_path is not None:
        print(f"Redacted trace written to {trace_path}.")
    for event in result.trace:
        if event.get("type") == "model_fallback":
            print(
                "Gemini model changed from "
                f"{event['from_model']} to {event['to_model']}; continuing with the existing audit context."
            )
    if result.mode == "rule_fallback":
        print(
            "Fallback notice: LLM stage unavailable; report uses verified rule-based results.",
            file=sys.stderr,
        )
    if not result.completed:
        detail = f" {result.error}" if result.error else ""
        print(f"Audit incomplete; partial report was written.{detail}", file=sys.stderr)
        return 1
    if exceeds_severity_threshold(result.findings, effective_fail_on):
        print(
            f"Policy threshold failed: findings meet or exceed '{effective_fail_on}'.",
            file=sys.stderr,
        )
        return EXIT_POLICY_VIOLATION
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
