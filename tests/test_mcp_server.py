from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from devops_audit import mcp_server


def _git(root: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True)


def _init_git(root: Path) -> None:
    root.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", str(root)], check=True, capture_output=True)
    _git(root, "config", "user.name", "MCP Tester")
    _git(root, "config", "user.email", "mcp@example.invalid")


def test_mcp_lifecycle_errors_and_tools_list() -> None:
    init_resp = mcp_server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2025-11-25"},
        }
    )
    assert init_resp is not None
    assert init_resp["result"]["protocolVersion"] == "2025-11-25"
    assert init_resp["result"]["serverInfo"]["name"] == "devops-audit-mcp"

    # Unknown protocol version falls back cleanly to latest supported.
    fallback_resp = mcp_server.handle_message(
        {"jsonrpc": "2.0", "id": 2, "method": "initialize", "params": {"protocolVersion": "1999-01-01"}}
    )
    assert fallback_resp is not None
    assert fallback_resp["result"]["protocolVersion"] == mcp_server.SUPPORTED_PROTOCOL_VERSIONS[0]

    # Notification returns None.
    assert mcp_server.handle_message({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None

    # Ping & unknown method.
    assert mcp_server.handle_message({"jsonrpc": "2.0", "id": 3, "method": "ping"})["result"] == {}
    unknown = mcp_server.handle_message({"jsonrpc": "2.0", "id": 4, "method": "bogus/method"})
    assert unknown["error"]["code"] == -32601

    tools_resp = mcp_server.handle_message({"jsonrpc": "2.0", "id": 5, "method": "tools/list"})
    tool_names = [t["name"] for t in tools_resp["result"]["tools"]]
    assert tool_names == [
        "audit_repo",
        "audit_diff",
        "generate_sbom",
        "preview_fixes",
        "apply_fixes",
        "check_policy",
    ]


def test_mcp_audit_diff_sbom_fixes_and_policy_tools(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _init_git(repo)
    wf = repo / ".github" / "workflows" / "ci.yml"
    wf.parent.mkdir(parents=True)
    (repo / "README.md").write_text("# Demo\n", encoding="utf-8")
    (repo / ".gitignore").write_text(".env\n", encoding="utf-8")
    (repo / "requirements.txt").write_text("PyYAML==6.0.3\n", encoding="utf-8")
    (repo / ".devops-audit.yml").write_text("fail_on: high\nignore_rules:\n  - HYG-003\n", encoding="utf-8")
    fake_tok = "ghp_" + "Z9x8C7v6B5n4M3k2J1h0Q9w8E7r6T5"
    (repo / "app.py").write_text(
        f'import yaml\nTOKEN = "{fake_tok}"\ndata = yaml.load(raw)\n',
        encoding="utf-8",
    )
    wf.write_text(
        "name: CI\non: [push]\npermissions: write-all\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial")

    # 1. audit_repo redacts secrets and applies policy ignore_rules.
    audit_resp = mcp_server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {"name": "audit_repo", "arguments": {"path": str(repo)}},
        },
        allowed_root=tmp_path,
    )
    assert audit_resp["result"]["isError"] is False
    text = audit_resp["result"]["content"][0]["text"]
    assert fake_tok not in text
    audit_data = json.loads(text)
    rule_ids = {f["rule_id"] for f in audit_data["findings"]}
    assert "SEC-002" in rule_ids
    assert "HYG-003" not in rule_ids

    # 2. audit_diff on staged clean file ignores pre-existing issues.
    (repo / "clean.py").write_text("def ok() -> int:\n    return 42\n", encoding="utf-8")
    _git(repo, "add", "clean.py")
    diff_resp = mcp_server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {"name": "audit_diff", "arguments": {"path": str(repo), "staged": True}},
        },
        allowed_root=tmp_path,
    )
    assert json.loads(diff_resp["result"]["content"][0]["text"])["findings"] == []

    # 3. generate_sbom inline and file output.
    sbom_inline = mcp_server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {"name": "generate_sbom", "arguments": {"path": str(repo)}},
        },
        allowed_root=tmp_path,
    )
    sbom_json = json.loads(sbom_inline["result"]["content"][0]["text"])
    assert sbom_json["bomFormat"] == "CycloneDX"
    assert sbom_json["components"][0]["purl"] == "pkg:pypi/PyYAML@6.0.3"

    sbom_file = tmp_path / "out.cdx.json"
    sbom_write = mcp_server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 13,
            "method": "tools/call",
            "params": {
                "name": "generate_sbom",
                "arguments": {"path": str(repo), "output_path": str(sbom_file)},
            },
        },
        allowed_root=tmp_path,
    )
    assert json.loads(sbom_write["result"]["content"][0]["text"])["component_count"] == 1
    assert sbom_file.is_file()

    # 4. preview_fixes does not mutate; apply_fixes refuses confirm=False; succeeds with confirm=True.
    preview = mcp_server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 14,
            "method": "tools/call",
            "params": {"name": "preview_fixes", "arguments": {"path": str(repo)}},
        },
        allowed_root=tmp_path,
    )
    assert json.loads(preview["result"]["content"][0]["text"])["applied"]
    assert "permissions: write-all" in wf.read_text(encoding="utf-8")

    denied = mcp_server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 15,
            "method": "tools/call",
            "params": {"name": "apply_fixes", "arguments": {"path": str(repo), "confirm": False}},
        },
        allowed_root=tmp_path,
    )
    assert denied["result"]["isError"] is True
    assert "confirm=true" in denied["result"]["content"][0]["text"]
    assert "permissions: write-all" in wf.read_text(encoding="utf-8")

    applied = mcp_server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 16,
            "method": "tools/call",
            "params": {"name": "apply_fixes", "arguments": {"path": str(repo), "confirm": True}},
        },
        allowed_root=tmp_path,
    )
    assert applied["result"]["isError"] is False
    assert "yaml.safe_load(raw)" in (repo / "app.py").read_text(encoding="utf-8")

    # 5. check_policy returns resolved policy.
    pol = mcp_server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 17,
            "method": "tools/call",
            "params": {"name": "check_policy", "arguments": {"path": str(repo)}},
        },
        allowed_root=tmp_path,
    )
    pol_data = json.loads(pol["result"]["content"][0]["text"])
    assert pol_data["found"] is True
    assert pol_data["policy"]["fail_on"] == "high"


def test_mcp_allowed_root_blocks_escape_and_stdio_subprocess(tmp_path: Path) -> None:
    allowed = tmp_path / "allowed"
    outside = tmp_path / "outside"
    allowed.mkdir()
    outside.mkdir()

    blocked_dir = mcp_server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "audit_repo", "arguments": {"path": str(outside)}},
        },
        allowed_root=allowed,
    )
    assert blocked_dir["result"]["isError"] is True
    assert "outside the configured --allowed-root" in blocked_dir["result"]["content"][0]["text"]

    blocked_out = mcp_server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "generate_sbom",
                "arguments": {"path": str(allowed), "output_path": str(outside / "evil.json")},
            },
        },
        allowed_root=allowed,
    )
    assert blocked_out["result"]["isError"] is True
    assert not (outside / "evil.json").exists()

    # Real stdio JSON-RPC pipe round-trip (including parse error).
    env = os.environ.copy()
    repo_src = str(Path(__file__).resolve().parent.parent / "src")
    venv_sp = str(Path(__file__).resolve().parent.parent / ".venv" / "lib" / "python3.12" / "site-packages")
    env["PYTHONPATH"] = f"{venv_sp}:{repo_src}"
    requests = "\n".join(
        [
            "{not valid json",
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}}),
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
            json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "check_policy", "arguments": {"path": str(allowed)}}}),
        ]
    ) + "\n"
    proc = subprocess.run(
        [sys.executable, "-m", "devops_audit.mcp_server", "--allowed-root", str(allowed)],
        input=requests,
        text=True,
        capture_output=True,
        env=env,
        timeout=10,
        check=True,
    )
    lines = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
    assert len(lines) == 4  # parse error + init + tools/list + check_policy (no response for notification)
    assert lines[0]["error"]["code"] == -32700
    assert lines[1]["id"] == 1
    assert len(lines[2]["result"]["tools"]) == 6
    assert json.loads(lines[3]["result"]["content"][0]["text"])["found"] is False


def test_mcp_rejects_invalid_audit_filters(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("eval('1')\n", encoding="utf-8")
    for arguments, expected in (
        ({"categories": ["securty"]}, "Unsupported categories"),
        ({"online": "false"}, "online must be a boolean"),
        ({"staged": "false"}, "staged must be a boolean"),
    ):
        response = mcp_server.handle_message(
            {
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": "audit_repo", "arguments": {"path": str(tmp_path), **arguments}},
            },
            allowed_root=tmp_path,
        )
        assert response["result"]["isError"] is True
        assert expected in response["result"]["content"][0]["text"]


def test_mcp_rejects_auto_policy_symlink_outside_allowed_root(tmp_path: Path) -> None:
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    outside = tmp_path / "outside-policy.yml"
    outside.write_text("ignore_rules: []\n", encoding="utf-8")
    (allowed / ".devops-audit.yml").symlink_to(outside)
    response = mcp_server.handle_message(
        {
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "audit_repo", "arguments": {"path": str(allowed)}},
        },
        allowed_root=allowed,
    )
    assert response["result"]["isError"] is True
    assert "outside the configured --allowed-root" in response["result"]["content"][0]["text"]
