from __future__ import annotations

import subprocess
from pathlib import Path

from devops_audit.checks import run_deterministic_checks
from devops_audit.report import FindingStore
from devops_audit.tools import RepoWorkspace


def test_deterministic_checks_catch_env_secrets_workflows_and_hygiene(
    insecure_repo: Path,
) -> None:
    (insecure_repo / ".env").write_text("STRIPE_KEY=sk-live9876543210987654321098\n", encoding="utf-8")
    (insecure_repo / "config.py").write_text(
        'DB_URL = "postgres://admin:supersecretpass@db.internal:5432/prod"\n',
        encoding="utf-8",
    )
    workflow = insecure_repo / ".github" / "workflows" / "ci.yml"
    workflow.write_text(
        workflow.read_text(encoding="utf-8")
        + '      - run: echo "${{ github.event.issue.title }}"\n',
        encoding="utf-8",
    )

    workspace = RepoWorkspace(insecure_repo)
    store = FindingStore(workspace)
    summary = run_deterministic_checks(workspace, store)

    rule_ids = {f["rule_id"] for f in store.findings}
    assert "SEC-001" in rule_ids  # .env committed
    assert "SEC-002" in rule_ids  # DB_URL credential
    assert "SEC-003" in rule_ids  # pull_request_target PR head checkout
    assert "SEC-004" in rule_ids  # untrusted event interpolation
    assert "SEC-005" in rule_ids  # write-all permissions
    assert "SEC-006" in rule_ids  # unpinned action
    assert "TEST-001" in rule_ids  # continue-on-error / || true
    assert "HYG-001" in rule_ids  # missing README
    assert "HYG-002" in rule_ids  # missing .gitignore
    assert "TEST-002" in rule_ids  # no test files
    assert summary


def test_deterministic_checks_respect_gitignore_and_skip_test_tokens(tmp_path: Path) -> None:
    root = tmp_path / "clean-repo"
    root.mkdir()
    subprocess.run(["git", "init", str(root)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(root), "config", "user.name", "Test"], check=True)
    subprocess.run(["git", "-C", str(root), "config", "user.email", "t@example.invalid"], check=True)
    (root / ".gitignore").write_text(".env\n", encoding="utf-8")
    (root / "README.md").write_text("# Clean\n", encoding="utf-8")
    (root / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
    (root / "tests").mkdir()
    (root / "tests" / "test_app.py").write_text(
        'FAKE_TOKEN = "ghp_abcdefghijklmnopqrstuvwxyz123456"\n', encoding="utf-8"
    )
    subprocess.run(["git", "-C", str(root), "add", "."], check=True)
    subprocess.run(["git", "-C", str(root), "commit", "-m", "init"], check=True, capture_output=True)
    # Untracked gitignored .env must not be flagged in local --path mode.
    (root / ".env").write_text("LOCAL_ONLY=secret_value_123456\n", encoding="utf-8")

    workspace = RepoWorkspace(root, ignore_local_caches=True)
    store = FindingStore(workspace)
    run_deterministic_checks(workspace, store)
    assert store.findings == []
