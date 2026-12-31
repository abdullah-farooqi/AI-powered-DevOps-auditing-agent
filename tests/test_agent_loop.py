from __future__ import annotations

import json

from devops_audit import loop as agent_loop
from devops_audit.llm import LLMError, LLMReply, ToolCall
from devops_audit.loop import _completion_gaps
from devops_audit.tools import RepoWorkspace


class FakeClient:
    def __init__(self):
        self.closed = False

    def close(self):
        self.closed = True


def _reply(name: str | None = None, args=None, model_used: str | None = None) -> LLMReply:
    calls = [ToolCall(id=f"call-{name}", name=name, args=args or {})] if name else []
    return LLMReply(
        text="", tool_calls=calls, raw=None, raw_content=None, model_used=model_used
    )


def test_tool_sequence_is_dynamic_and_finding_is_validated(
    workspace: RepoWorkspace, monkeypatch
) -> None:
    client = FakeClient()
    monkeypatch.setattr(agent_loop, "create_client", lambda: client)
    call_count = 0

    def fake_chat(_client, _system_prompt, messages, _schemas, **_kwargs):
        nonlocal call_count
        call_count += 1
        if call_count == 1:
            return _reply("list_files")
        tool_outputs = [m.get("content", "") for m in messages if m.get("role") == "tool"]
        if call_count == 2:
            assert "app.py" in tool_outputs[-1]
            return _reply("read_file", {"path": "app.py"})
        if call_count == 3:
            assert 'password = "[REDACTED]"' in tool_outputs[-1]
            return _reply(
                "report_violation",
                {
                    "rule_id": "SEC-001",
                    "category": "security",
                    "severity": "high",
                    "file": "app.py",
                    "line": 1,
                    "description": "A password is hard-coded in source.",
                    "evidence": "The assignment contains a password value.",
                    "recommendation": "Read the credential from a secret store.",
                    "snippet": 'password = "[REDACTED]"',
                },
            )
        if call_count == 4:
            return _reply("finish_audit")
        if call_count == 5:
            assert "Before finishing" in tool_outputs[-1]
            return _reply("read_file", {"path": "README.md"})
        assert call_count == 6
        return _reply("finish_audit")

    monkeypatch.setattr(agent_loop, "chat", fake_chat)
    result = agent_loop.run_agent_loop(
        workspace,
        "https://github.com/example/repo.git",
        max_steps=7,
        timeout_seconds=30,
    )
    assert result.completed
    assert len(result.findings) == 1
    assert [entry.get("tool") for entry in result.trace] == [
        "list_files",
        "read_file",
        "report_violation",
        "finish_audit",
        "read_file",
        "finish_audit",
    ]
    assert "long-secret-value-123" not in json.dumps(result.trace)
    assert client.closed


def test_tool_errors_are_returned_to_the_model(workspace: RepoWorkspace, monkeypatch) -> None:
    client = FakeClient()
    monkeypatch.setattr(agent_loop, "create_client", lambda: client)
    workspace.list_files()
    workspace.read_file("README.md")
    workspace.read_file("app.py")
    saw_error = False

    def fake_chat(_client, _system_prompt, messages, _schemas, **_kwargs):
        nonlocal saw_error
        if not saw_error:
            return _reply("read_file", {"path": "../../outside"})
        tool_outputs = [m.get("content", "") for m in messages if m.get("role") == "tool"]
        assert "Error:" in tool_outputs[-1]
        return _reply("finish_audit")

    def chat_then_mark(*args, **kwargs):
        nonlocal saw_error
        result = fake_chat(*args, **kwargs)
        if result.tool_calls and result.tool_calls[0].name == "read_file":
            saw_error = True
        return result

    monkeypatch.setattr(agent_loop, "chat", chat_then_mark)
    result = agent_loop.run_agent_loop(
        workspace,
        "https://github.com/example/repo.git",
        max_steps=3,
        timeout_seconds=30,
    )
    assert result.completed
    assert result.trace[0]["output"].startswith("Error:")


def test_max_steps_returns_partial_result(workspace: RepoWorkspace, monkeypatch) -> None:
    client = FakeClient()
    monkeypatch.setattr(agent_loop, "create_client", lambda: client)
    monkeypatch.setattr(agent_loop, "chat", lambda *args, **kwargs: _reply("list_files"))
    result = agent_loop.run_agent_loop(
        workspace,
        "https://github.com/example/repo.git",
        max_steps=1,
        timeout_seconds=30,
    )
    assert not result.completed
    assert "Maximum audit step count" in result.error
    assert len(result.trace) == 1
    assert client.closed


def test_no_tool_reply_gets_one_continue_prompt(workspace: RepoWorkspace, monkeypatch) -> None:
    client = FakeClient()
    monkeypatch.setattr(agent_loop, "create_client", lambda: client)
    workspace.list_files()
    workspace.read_file("README.md")
    workspace.read_file("app.py")
    calls = 0

    def fake_chat(_client, _system_prompt, messages, _schemas, **_kwargs):
        nonlocal calls
        calls += 1
        if calls == 1:
            return _reply()
        assert any(
            m.get("role") == "user" and "Continue the audit" in m.get("content", "")
            for m in messages
        )
        return _reply("finish_audit")

    monkeypatch.setattr(agent_loop, "chat", fake_chat)
    result = agent_loop.run_agent_loop(
        workspace,
        "https://github.com/example/repo.git",
        max_steps=3,
        timeout_seconds=30,
    )
    assert result.completed
    assert calls == 2


def test_completion_gate_requires_real_source_file(workspace: RepoWorkspace) -> None:
    (workspace.root / "setup.py").write_text("from setuptools import setup\n", encoding="utf-8")
    workspace.list_files()
    workspace.read_file("README.md")
    workspace.read_file("setup.py")
    gaps = _completion_gaps(workspace)
    assert any("production source" in gap for gap in gaps)
    workspace.read_file("app.py")
    assert not any("production source" in gap for gap in _completion_gaps(workspace))


def test_fallback_model_continues_with_existing_audit_context(
    workspace: RepoWorkspace, monkeypatch
) -> None:
    monkeypatch.setenv("LLM_MODEL", "gemini-3.6-flash")
    client = FakeClient()
    monkeypatch.setattr(agent_loop, "create_client", lambda: client)
    call_count = 0

    def fake_chat(_client, _prompt, messages, _schemas, *, model, **_kwargs):
        nonlocal call_count
        call_count += 1
        tool_outputs = [m.get("content", "") for m in messages if m.get("role") == "tool"]
        if call_count == 1:
            assert model == "gemini-3.6-flash"
            return _reply("list_files", model_used="gemini-3.5-flash-lite")
        assert model == "gemini-3.5-flash-lite"
        if call_count == 2:
            assert "app.py" in tool_outputs[-1]
            return _reply("read_file", {"path": "README.md"})
        if call_count == 3:
            return _reply("read_file", {"path": "app.py"})
        return _reply("finish_audit")

    monkeypatch.setattr(agent_loop, "chat", fake_chat)
    result = agent_loop.run_agent_loop(
        workspace,
        "https://github.com/example/repo.git",
        max_steps=5,
        timeout_seconds=30,
    )

    assert result.completed
    assert any(
        event.get("type") == "model_fallback"
        and event.get("context_resumed") is True
        for event in result.trace
    )
    assert client.closed


def test_offline_loop_skips_llm_client(workspace: RepoWorkspace, monkeypatch) -> None:
    monkeypatch.setattr(
        agent_loop,
        "create_client",
        lambda: (_ for _ in ()).throw(AssertionError("LLM client should not be created offline")),
    )
    result = agent_loop.run_agent_loop(
        workspace,
        "local:repo",
        offline=True,
    )
    assert result.completed
    assert result.mode == "offline"
    assert result.steps == 0
    assert result.trace[0]["type"] == "static_pre_scan"


def test_single_fallback_discards_partial_llm_findings(
    workspace: RepoWorkspace, monkeypatch
) -> None:
    monkeypatch.setattr(agent_loop, "create_client", FakeClient)
    calls = 0

    def fake_chat(_client, _prompt, _messages, _schemas, **_kwargs):
        nonlocal calls
        calls += 1
        if calls == 1:
            return _reply("read_file", {"path": "app.py"})
        if calls == 2:
            return _reply("report_violation", {
                "rule_id": "QUAL-001", "category": "code_quality", "severity": "low",
                "file": "app.py", "line": 1, "description": "Fixture finding",
                "evidence": "Fixture evidence", "recommendation": "Review",
                "snippet": 'password = "[REDACTED]"',
            })
        raise LLMError("fixture failure")

    monkeypatch.setattr(agent_loop, "chat", fake_chat)
    result = agent_loop.run_agent_loop(
        workspace, "local:fixture", max_steps=4, run_static_checks=True, fallback_offline=True
    )
    assert result.mode == "rule_fallback"
    assert result.completed is True
    assert all(f.get("source") == "rule" for f in result.findings)
    assert not any(f["rule_id"] == "QUAL-001" for f in result.findings)
