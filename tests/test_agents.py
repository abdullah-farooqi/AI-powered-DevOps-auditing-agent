from __future__ import annotations

import threading
from pathlib import Path

import pytest

from devops_audit import agents, llm
from devops_audit import loop as agent_loop
from devops_audit.llm import LLMError, LLMReply, ToolCall
from devops_audit.tools import RepoWorkspace


class _DummyClient:
    def close(self) -> None:
        return None


def _call(name: str, args: dict | None = None, call_id: str = "c1") -> LLMReply:
    return LLMReply(
        text="",
        tool_calls=[ToolCall(id=call_id, name=name, args=args or {})],
        raw=None,
        raw_content=None,
        model_used="gemini-3.6-flash",
        input_tokens=10,
        output_tokens=5,
    )


def test_multi_agent_parallel_orchestration_dedup_and_tool_scoping(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "repo"
    wf = root / ".github" / "workflows" / "ci.yml"
    wf.parent.mkdir(parents=True)
    (root / "README.md").write_text("# Demo\n", encoding="utf-8")
    (root / "SECURITY.md").write_text("# Security\nReport privately.\n", encoding="utf-8")
    (root / ".gitignore").write_text(".env\n", encoding="utf-8")
    (root / "app.py").write_text("def greet():\n    return 'hi'\n", encoding="utf-8")
    (root / "tests").mkdir()
    (root / "tests" / "test_app.py").write_text("def test_ok(): assert True\n", encoding="utf-8")
    wf.write_text(
        "name: CI\non: [push]\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n",
        encoding="utf-8",
    )

    monkeypatch.setattr(llm, "create_client", lambda: _DummyClient())
    lock = threading.Lock()
    state: dict[str, int] = {}

    def fake_chat(_client, system_prompt, _messages, tool_schemas, **_kwargs):
        names = {s["name"] for s in tool_schemas}
        if "SecurityAgent" in system_prompt:
            agent_name = "security"
            assert "git_log" not in names
            assert "list_workflows" not in names
        elif "SupplyChainCIAgent" in system_prompt:
            agent_name = "supply_chain_ci"
            assert "list_workflows" in names
        else:
            agent_name = "quality_test"
            assert "git_log" in names
            assert "list_workflows" not in names

        with lock:
            turn = state.get(agent_name, 0) + 1
            state[agent_name] = turn

        if turn == 1:
            return _call("read_file", {"path": "app.py"}, f"{agent_name}-1")
        if turn == 2 and agent_name in {"security", "supply_chain_ci"}:
            # Both report the exact same issue with different severities -> Critic merges and keeps 'high'.
            return _call(
                "report_violation",
                {
                    "rule_id": "SEC-099",
                    "category": "security",
                    "severity": "medium" if agent_name == "security" else "high",
                    "file": "app.py",
                    "line": 1,
                    "description": "Shared security observation in app.py.",
                    "evidence": "Observed during specialist review.",
                    "recommendation": "Harden app.py.",
                    "snippet": "def greet():",
                },
                f"{agent_name}-2",
            )
        if turn == 2 and agent_name == "quality_test":
            return _call(
                "report_violation",
                {
                    "rule_id": "QUAL-001",
                    "category": "code_quality",
                    "severity": "low",
                    "file": "app.py",
                    "line": 1,
                    "description": "Missing docstring on greet().",
                    "evidence": "Function definition has no docstring.",
                    "recommendation": "Add a concise docstring.",
                    "snippet": "def greet():",
                },
                "quality-2",
            )
        return _call("finish_audit", {}, f"{agent_name}-done")

    monkeypatch.setattr(llm, "chat", fake_chat)
    result = agent_loop.run_agent_loop(
        RepoWorkspace(root),
        "local:repo",
        orchestrate=True,
        run_static_checks=True,
        max_steps=8,
    )

    assert result.completed is True
    assert result.mode == "multi"
    assert len(result.findings) == 2
    sec = next(f for f in result.findings if f["rule_id"] == "SEC-099")
    assert sec["severity"] == "high"
    stage_names = {s["name"] for s in result.stages}
    assert {
        "agent:recon",
        "agent:security",
        "agent:supply_chain_ci",
        "agent:quality_test",
        "agent:critic",
    }.issubset(stage_names)
    critic = next(s for s in result.stages if s["name"] == "agent:critic")
    assert "Deduped=1" in critic["detail"]


def test_multi_agent_partial_failure_preserves_healthy_findings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "partial"
    root.mkdir()
    (root / "README.md").write_text("# Partial\n", encoding="utf-8")
    (root / ".gitignore").write_text(".env\n", encoding="utf-8")
    (root / "app.py").write_text("x = 1\n", encoding="utf-8")
    (root / "tests").mkdir()
    (root / "tests" / "test_x.py").write_text("def test_x(): assert True\n", encoding="utf-8")

    monkeypatch.setattr(llm, "create_client", lambda: _DummyClient())
    seen: dict[str, int] = {}
    lock = threading.Lock()

    def fake_chat(_client, system_prompt, _messages, _tool_schemas, **_kwargs):
        if "SecurityAgent" in system_prompt:
            raise LLMError("quota exhausted")
        key = "ci" if "SupplyChainCIAgent" in system_prompt else "qual"
        with lock:
            seen[key] = seen.get(key, 0) + 1
            turn = seen[key]
        if key == "qual" and turn == 1:
            return _call("read_file", {"path": "app.py"}, "q1")
        if key == "qual" and turn == 2:
            return _call(
                "report_violation",
                {
                    "rule_id": "QUAL-002",
                    "category": "code_quality",
                    "severity": "low",
                    "file": "app.py",
                    "line": 1,
                    "description": "Top-level magic variable x.",
                    "evidence": "Module defines x = 1.",
                    "recommendation": "Use a descriptive constant name.",
                    "snippet": "x = 1",
                },
                "q2",
            )
        return _call("finish_audit", {}, f"{key}-done")

    monkeypatch.setattr(llm, "chat", fake_chat)
    result = agents.run_multi_agent_audit(RepoWorkspace(root), "local:partial", max_steps=6)
    assert result.completed is False
    assert "security: quota exhausted" in (result.error or "")
    assert any(f["rule_id"] == "QUAL-002" for f in result.findings)
    stage_map = {s["name"]: s for s in result.stages}
    assert stage_map["agent:security"]["status"] == "error"
    assert stage_map["agent:quality_test"]["status"] == "findings"
    assert stage_map["agent:supply_chain_ci"]["status"] == "passed"

    seen.clear()
    fallback = agents.run_multi_agent_audit(
        RepoWorkspace(root), "local:partial", max_steps=6, fallback_offline=True
    )
    assert fallback.mode == "rule_fallback"
    assert fallback.completed is True
    assert all(f.get("source") == "rule" for f in fallback.findings)
    assert not any(f["rule_id"] == "QUAL-002" for f in fallback.findings)


def test_fallback_offline_and_provenance_tags_across_formats(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from devops_audit import cli
    from devops_audit.report import (
        format_markdown_report,
        format_sarif_report,
        write_report,
    )

    root = tmp_path / "fallback"
    root.mkdir()
    (root / "README.md").write_text("# Fallback\n", encoding="utf-8")
    (root / ".gitignore").write_text(".env\n", encoding="utf-8")
    (root / "bad.py").write_text("eval('1')\n", encoding="utf-8")

    # Simulate missing GEMINI_API_KEY in both multi-agent and single-agent modes.
    def fail_client():
        raise LLMError("missing key")

    monkeypatch.setattr(llm, "create_client", fail_client)
    monkeypatch.setattr(agent_loop, "create_client", fail_client)
    result = agents.run_multi_agent_audit(
        RepoWorkspace(root),
        "local:fallback",
        fallback_offline=True,
    )
    assert result.completed is True
    assert result.mode == "rule_fallback"
    assert result.error is None
    assert any(event.get("type") == "rule_fallback" for event in result.trace)
    assert any(f["rule_id"] == "SEC-020" and f["source"] == "rule" for f in result.findings)

    sarif = format_sarif_report("local:fallback", result.findings)
    assert sarif["runs"][0]["results"][0]["properties"]["source"] == "rule"
    md = format_markdown_report("local:fallback", result.findings, mode=result.mode)
    assert "rule-based fallback" in md
    assert "**Source:** `rule`" in md

    json_out = tmp_path / "fallback.json"
    write_report("local:fallback", result.findings, json_out, output_format="json")
    import json

    payload = json.loads(json_out.read_text(encoding="utf-8"))
    assert all("source" not in item for item in payload["violations"])

    # CLI exits 0 (not 1) when --fallback-offline is passed without an API key,
    # and exits 3 when --fail-on threshold is breached by rule-based findings.
    exit_ok = cli.main(
        [
            "--path", str(root),
            "--mode", "single",
            "--fallback-offline",
            "--no-network-checks",
            "--output", str(tmp_path / "single.json"),
            "--quiet",
        ]
    )
    assert exit_ok == 0

    exit_gate = cli.main(
        [
            "--path", str(root),
            "--mode", "multi",
            "--fallback-offline",
            "--no-network-checks",
            "--fail-on", "high",
            "--output", str(tmp_path / "multi.json"),
            "--quiet",
        ]
    )
    assert exit_gate == 3
