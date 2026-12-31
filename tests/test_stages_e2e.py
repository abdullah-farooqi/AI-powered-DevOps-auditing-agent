from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from devops_audit import cli as agent
from devops_audit import scanners
from devops_audit.checks import run_all_stages
from devops_audit.report import (
    FindingStore,
    compute_health_score,
    load_baseline,
    save_baseline,
)
from devops_audit.tools import RepoWorkspace


def _git(root: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True)


def _init_git(root: Path) -> None:
    root.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", str(root)], check=True, capture_output=True)
    _git(root, "config", "user.name", "Audit Tester")
    _git(root, "config", "user.email", "tester@example.invalid")


def test_entropy_and_git_history_secret_stages(tmp_path: Path) -> None:
    root = tmp_path / "hist"
    _init_git(root)
    (root / "README.md").write_text("# Demo\n", encoding="utf-8")
    (root / ".gitignore").write_text(".env\n", encoding="utf-8")
    old_token = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5"
    (root / "leaked.py").write_text(f'TOKEN = "{old_token}"\n', encoding="utf-8")
    _git(root, "add", ".")
    _git(root, "commit", "-m", "Add leaked token")

    # Remove leaked token from HEAD and add a high-entropy non-prefixed secret assignment.
    (root / "leaked.py").unlink()
    (root / "settings.py").write_text(
        'client_secret = "kX9#mP2$vL8@qR5!wZ3&nT7*yB4^cF6"\n'
        'safe_uuid = "550e8400-e29b-41d4-a716-446655440000"\n'
        'api_key = "placeholder_not_real_12345"\n',
        encoding="utf-8",
    )
    _git(root, "add", "-A")
    _git(root, "commit", "-m", "Remove leaked token and add config")

    ws = RepoWorkspace(root)
    store = FindingStore(ws)
    _, stages, _ = run_all_stages(ws, store, online_checks=False, scan_history=True)
    stage_map = {s["name"]: s for s in stages}
    assert stage_map["secrets_history"]["status"] == "findings"
    assert stage_map["secrets_entropy"]["status"] == "findings"

    rules = {f["rule_id"] for f in store.findings}
    assert "SEC-007" in rules
    assert "SEC-008" in rules
    # Historical raw token value must never appear in findings.
    encoded = json.dumps(store.findings)
    assert old_token not in encoded
    assert "kX9#mP2$vL8@qR5!wZ3&nT7*yB4^cF6" not in encoded
    hist = next(f for f in store.findings if f["rule_id"] == "SEC-007")
    assert hist["file"] == "leaked.py"
    assert hist["commit"]


def test_ci_supply_chain_and_gitlab_ci_stage(tmp_path: Path) -> None:
    root = tmp_path / "ci"
    wf = root / ".github" / "workflows" / "release.yml"
    wf.parent.mkdir(parents=True)
    wf.write_text(
        """name: Release
on: [pull_request_target]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/cache@v4
      - run: |
          echo "TITLE=${{ github.event.issue.title }}" >> $GITHUB_ENV
          curl -fsSL https://example.invalid/install.sh | sh
""",
        encoding="utf-8",
    )
    (root / ".gitlab-ci.yml").write_text(
        """build:
  image: python:latest
  script:
    - curl -s https://example.invalid/setup.sh | bash
""",
        encoding="utf-8",
    )

    ws = RepoWorkspace(root)
    store = FindingStore(ws)
    _, stages, _ = run_all_stages(ws, store, online_checks=False)
    stage_map = {s["name"]: s for s in stages}
    assert stage_map["ci_supply_chain"]["status"] == "findings"
    rules = {f["rule_id"] for f in store.findings}
    assert {"SEC-009", "SEC-010", "SEC-011", "SEC-012", "SEC-013"}.issubset(rules)


def test_iac_configs_stage_dockerfile_compose_k8s_terraform(tmp_path: Path) -> None:
    root = tmp_path / "iac"
    root.mkdir()
    (root / "Dockerfile").write_text(
        "FROM python:latest\n"
        "ENV API_SECRET=supersecretvalue\n"
        "RUN curl -sSL https://example.invalid/get.sh | sh\n",
        encoding="utf-8",
    )
    (root / "docker-compose.yml").write_text(
        "services:\n  app:\n    privileged: true\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n",
        encoding="utf-8",
    )
    (root / "deploy.yaml").write_text(
        "apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n      hostNetwork: true\n",
        encoding="utf-8",
    )
    (root / "main.tf").write_text(
        'resource "aws_security_group" "open" {\n'
        '  ingress {\n'
        '    from_port = 22\n'
        '    cidr_blocks = ["0.0.0.0/0"]\n'
        '  }\n'
        '}\n'
        'resource "aws_s3_bucket" "b" {\n'
        '  acl = "public-read"\n'
        '  encrypted = false\n'
        '}\n',
        encoding="utf-8",
    )

    ws = RepoWorkspace(root)
    store = FindingStore(ws)
    _, stages, _ = run_all_stages(ws, store, online_checks=False)
    assert next(s for s in stages if s["name"] == "iac_configs")["status"] == "findings"
    rules = {f["rule_id"] for f in store.findings}
    assert {"SEC-010", "SEC-014", "SEC-015", "SEC-016", "SEC-017", "SEC-018", "SEC-019", "CFG-001"}.issubset(rules)


def test_python_ast_sast_flags_vulns_and_ignores_safe_code(tmp_path: Path) -> None:
    root = tmp_path / "sast"
    root.mkdir()
    (root / "bad.py").write_text(
        "import hashlib, pickle, subprocess, requests, yaml\n"
        "eval('1+1')\n"
        "pickle.loads(b'x')\n"
        "yaml.load('a: 1')\n"
        "subprocess.run('ls', shell=True)\n"
        "requests.get('https://example.invalid', verify=False)\n"
        "hashlib.md5(b'pw')\n"
        "cursor.execute(f'SELECT * FROM users WHERE id={uid}')\n"
        "app.run(debug=True)\n",
        encoding="utf-8",
    )
    (root / "good.py").write_text(
        "import hashlib, subprocess, yaml\n"
        "# eval('comment should be ignored')\n"
        "yaml.load('a: 1', Loader=yaml.SafeLoader)\n"
        "subprocess.run(['ls'], shell=False)\n"
        "hashlib.md5(b'cache', usedforsecurity=False)\n"
        "cursor.execute('SELECT * FROM users WHERE id = ?', (uid,))\n",
        encoding="utf-8",
    )

    ws = RepoWorkspace(root)
    store = FindingStore(ws)
    _, stages, _ = run_all_stages(ws, store, online_checks=False)
    assert next(s for s in stages if s["name"] == "sast_python_ast")["status"] == "findings"
    assert all(f["file"] == "bad.py" for f in store.findings if f["rule_id"].startswith(("SEC-02", "CFG-002")))
    rules = {f["rule_id"] for f in store.findings}
    assert {"SEC-020", "SEC-021", "SEC-022", "SEC-023", "SEC-024", "SEC-025", "CFG-002"}.issubset(rules)


def test_osv_sca_and_openssf_scorecard_stages(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "sca"
    root.mkdir()
    (root / "requirements.txt").write_text("requests==2.28.1\n", encoding="utf-8")
    (root / "README.md").write_text("# App\n", encoding="utf-8")
    (root / ".gitignore").write_text(".env\n", encoding="utf-8")

    def fake_http_json(url: str, *, payload=None, timeout=8):
        if url == scanners.OSV_BATCH_URL:
            assert payload["queries"][0]["package"]["purl"] == "pkg:pypi/requests@2.28.1"
            return {"results": [{"vulns": [{"id": "GHSA-j8r2-6x86-q33q"}]}]}
        if url.startswith(scanners.OSV_VULN_URL):
            return {
                "id": "GHSA-j8r2-6x86-q33q",
                "aliases": ["CVE-2023-32681"],
                "summary": "Unintended leak of Proxy-Authorization header",
                "database_specific": {"severity": "MEDIUM"},
                "affected": [{"ranges": [{"events": [{"introduced": "0"}, {"fixed": "2.31.0"}]}]}],
            }
        if url.startswith(scanners.SCORECARD_API_URL):
            return {
                "score": 7.5,
                "date": "2026-12-01",
                "checks": [{"name": "Branch-Protection", "score": 8, "reason": "enabled"}],
            }
        raise AssertionError(f"Unexpected URL: {url}")

    monkeypatch.setattr(scanners, "_http_json", fake_http_json)
    ws = RepoWorkspace(root)
    store = FindingStore(ws)
    _, stages, scorecard = run_all_stages(
        ws, store, "https://github.com/psf/requests.git", online_checks=True
    )
    stage_map = {s["name"]: s for s in stages}
    assert stage_map["sca_osv"]["status"] == "findings"
    assert stage_map["scorecard_api"]["status"] == "passed"
    assert scorecard["score"] == 7.5
    dep_finding = next(f for f in store.findings if f["rule_id"] == "DEP-001")
    assert "CVE-2023-32681" in dep_finding["description"]
    assert "2.31.0" in dep_finding["recommendation"]

    # Network failure must report explicit error status, never silent pass.
    def fail_http(_url, **_kwargs):
        raise TimeoutError("network unreachable")

    monkeypatch.setattr(scanners, "_http_json", fail_http)
    store2 = FindingStore(RepoWorkspace(root))
    _, stages2, sc2 = run_all_stages(
        RepoWorkspace(root), store2, "https://github.com/psf/requests.git", online_checks=True
    )
    sm2 = {s["name"]: s for s in stages2}
    assert sm2["sca_osv"]["status"] == "error"
    assert sm2["scorecard_api"]["status"] == "error"
    assert sc2 is None


def test_osv_uses_highest_severity_across_all_advisories(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "advisories"
    root.mkdir()
    (root / "requirements.txt").write_text("samplepkg==1.0\n", encoding="utf-8")

    def fake_http(url: str, *, payload=None, timeout=8):
        if url == scanners.OSV_BATCH_URL:
            return {"results": [{"vulns": [{"id": "OSV-LOW"}, {"id": "OSV-CRITICAL"}]}]}
        return {"database_specific": {"severity": "LOW" if url.endswith("OSV-LOW") else "CRITICAL"}}

    monkeypatch.setattr(scanners, "_http_json", fake_http)
    workspace = RepoWorkspace(root)
    store = FindingStore(workspace)
    stage = scanners.scan_dependencies_osv(workspace, store, ["requirements.txt"], [], enabled=True)
    assert stage.status == "findings"
    assert len(store.findings) == 1
    assert store.findings[0]["severity"] == "critical"
    assert "OSV-LOW" in store.findings[0]["evidence"]
    assert "OSV-CRITICAL" in store.findings[0]["evidence"]


def test_osv_unknown_advisory_severity_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "unknown-severity"
    root.mkdir()
    (root / "requirements.txt").write_text("samplepkg==1.0\n", encoding="utf-8")

    def fake_http(url: str, *, payload=None, timeout=8):
        if url == scanners.OSV_BATCH_URL:
            return {"results": [{"vulns": [{"id": "OSV-UNKNOWN"}]}]}
        raise TimeoutError("advisory detail unavailable")

    monkeypatch.setattr(scanners, "_http_json", fake_http)
    workspace = RepoWorkspace(root)
    store = FindingStore(workspace)
    stage = scanners.scan_dependencies_osv(workspace, store, ["requirements.txt"], [], enabled=True)
    assert stage.status == "error"
    assert store.findings[0]["severity"] == "critical"


def test_sbom_keeps_all_components_and_osv_batches_queries(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "many-deps"
    root.mkdir()
    (root / "requirements.txt").write_text(
        "".join(f"package-{i}==1.0\n" for i in range(201)), encoding="utf-8"
    )
    workspace = RepoWorkspace(root)
    sbom = scanners.build_cyclonedx_sbom(workspace, "local:many-deps", ["requirements.txt"])
    assert len(sbom["components"]) == 201
    batch_sizes: list[int] = []

    def fake_http(url: str, *, payload=None, timeout=8):
        assert url == scanners.OSV_BATCH_URL
        size = len(payload["queries"])
        batch_sizes.append(size)
        return {"results": [{} for _ in range(size)]}

    monkeypatch.setattr(scanners, "_http_json", fake_http)
    stage = scanners.scan_dependencies_osv(
        workspace, FindingStore(workspace), ["requirements.txt"], [], enabled=True
    )
    assert stage.status == "passed"
    assert batch_sizes == [200, 1]


def test_baseline_ratchet_and_changed_since_diff_mode(tmp_path: Path) -> None:
    root = tmp_path / "ratchet"
    _init_git(root)
    (root / "README.md").write_text("# Ratchet\n", encoding="utf-8")
    (root / ".gitignore").write_text(".env\n", encoding="utf-8")
    (root / "tests").mkdir()
    (root / "tests" / "test_ok.py").write_text("def test_ok(): assert True\n", encoding="utf-8")
    (root / "legacy.py").write_text("eval('1')\n", encoding="utf-8")
    _git(root, "add", ".")
    _git(root, "commit", "-m", "main legacy commit")
    _git(root, "branch", "-M", "main")

    baseline_path = tmp_path / "baseline.json"
    out_sarif = tmp_path / "report.sarif"
    out_md = tmp_path / "report.md"

    # 1. Save baseline with legacy finding.
    code = agent.main(
        [
            "--path", str(root),
            "--offline",
            "--format", "sarif",
            "--output", str(out_sarif),
            "--save-baseline", str(baseline_path),
            "--quiet",
        ]
    )
    assert code == 0
    assert load_baseline(baseline_path)
    sarif = json.loads(out_sarif.read_text(encoding="utf-8"))
    assert "healthScore" in sarif["runs"][0]["properties"]
    assert "stages" in sarif["runs"][0]["properties"]

    # 2. Re-run with baseline -> legacy suppressed, exits 0 even with --fail-on low.
    code2 = agent.main(
        [
            "--path", str(root),
            "--offline",
            "--format", "markdown",
            "--output", str(out_md),
            "--baseline", str(baseline_path),
            "--fail-on", "low",
            "--quiet",
        ]
    )
    assert code2 == 0
    md = out_md.read_text(encoding="utf-8")
    assert "Stage Verification" in md
    assert "Health Score:" in md

    # 3. Branch and introduce a clean file -> --changed-since main ignores legacy.py.
    _git(root, "checkout", "-b", "feature-clean")
    (root / "clean.py").write_text("def hi() -> str:\n    return 'hi'\n", encoding="utf-8")
    _git(root, "add", "clean.py")
    _git(root, "commit", "-m", "add clean module")
    code3 = agent.main(
        [
            "--path", str(root),
            "--offline",
            "--changed-since", "main",
            "--fail-on", "low",
            "--output", str(tmp_path / "diff-clean.json"),
            "--quiet",
        ]
    )
    assert code3 == 0

    # 4. Introduce a new vulnerability on feature branch -> --changed-since main catches it and exits 3.
    (root / "new_bad.py").write_text("import pickle\npickle.loads(b'x')\n", encoding="utf-8")
    _git(root, "add", "new_bad.py")
    _git(root, "commit", "-m", "add unsafe pickle")
    code4 = agent.main(
        [
            "--path", str(root),
            "--offline",
            "--changed-since", "main",
            "--fail-on", "high",
            "--output", str(tmp_path / "diff-bad.json"),
            "--quiet",
        ]
    )
    assert code4 == 3
    payload = json.loads((tmp_path / "diff-bad.json").read_text(encoding="utf-8"))
    assert set(payload.keys()) == {"repository", "violations"}
    assert [v["file"] for v in payload["violations"]] == ["new_bad.py"]

    # Score helper check.
    score = compute_health_score([{"severity": "critical"}, {"severity": "low"}])
    assert score == {"score": 73, "grade": "C", "counts": {"critical": 1, "high": 0, "medium": 0, "low": 1}}
    save_baseline(payload["violations"], tmp_path / "b2.json")
    assert len(load_baseline(tmp_path / "b2.json")) == 1
