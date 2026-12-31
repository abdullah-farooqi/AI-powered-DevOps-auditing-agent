from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from devops_audit import cli as agent
from devops_audit.checks import run_all_stages
from devops_audit.remediate import apply_safe_fixes
from devops_audit.report import FindingStore
from devops_audit.scanners import _is_likely_placeholder
from devops_audit.tools import RepoWorkspace


def test_entropy_compressibility_filter_drops_repetitive_values() -> None:
    assert _is_likely_placeholder("ab" * 20)
    assert not _is_likely_placeholder("kX9#mP2$vL8@qR5!wZ3&nT7*yB4^cF6")


def test_ci_artipacked_typosquat_and_governance_checks(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    wf = root / ".github" / "workflows" / "ci.yml"
    wf.parent.mkdir(parents=True)
    (root / "README.md").write_text("# Demo\n", encoding="utf-8")
    (root / ".gitignore").write_text(".env\n", encoding="utf-8")
    (root / "requirements.txt").write_text("requests==2.32.0\n", encoding="utf-8")
    wf.write_text(
        """name: CI
on: [push]
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
      - uses: actons/setup-python@3d3c42e5aac5ba805825da76410c181273ba90b1
""",
        encoding="utf-8",
    )

    ws = RepoWorkspace(root)
    store = FindingStore(ws)
    _, stages, _ = run_all_stages(ws, store, online_checks=False)
    rules = {f["rule_id"] for f in store.findings}
    assert "SEC-026" in rules  # missing persist-credentials: false
    assert "SEC-027" in rules  # actons/ typosquat of actions/
    assert "HYG-003" in rules  # manifest without dependabot/renovate
    assert "COLLAB-001" in rules  # CI without SECURITY.md
    assert any(s["name"] == "ci_supply_chain" and s["status"] == "findings" for s in stages)


def test_multilang_sast_flags_js_go_java_and_skips_comments_and_tests(tmp_path: Path) -> None:
    root = tmp_path / "poly"
    (root / "tests").mkdir(parents=True)
    (root / "app.js").write_text(
        "// eval('ignored comment')\n"
        "const x = eval(userInput);\n",
        encoding="utf-8",
    )
    (root / "main.go").write_text(
        "package main\n"
        "func f() { cfg := tls.Config{InsecureSkipVerify: true} }\n",
        encoding="utf-8",
    )
    (root / "App.java").write_text(
        "class App { void f(String c) { Runtime.getRuntime().exec(c); } }\n",
        encoding="utf-8",
    )
    (root / "tests" / "test_helper.js").write_text("eval('ok in tests');\n", encoding="utf-8")

    ws = RepoWorkspace(root)
    store = FindingStore(ws)
    _, stages, _ = run_all_stages(ws, store, online_checks=False)
    stage = next(s for s in stages if s["name"] == "sast_multilang")
    assert stage["status"] == "findings"
    rules = {f["rule_id"] for f in store.findings}
    assert {"SEC-028", "SEC-029", "SEC-030"}.issubset(rules)
    assert all("tests/" not in (f["file"] or "") for f in store.findings)


def test_safe_fix_dry_run_apply_idempotent_and_sbom_export(tmp_path: Path) -> None:
    root = tmp_path / "fixme"
    wf = root / ".github" / "workflows" / "ci.yml"
    wf.parent.mkdir(parents=True)
    (root / "README.md").write_text("# Fixme\n", encoding="utf-8")
    (root / ".gitignore").write_text(".env\n", encoding="utf-8")
    (root / "requirements.txt").write_text("pyyaml==6.0.2\n", encoding="utf-8")
    (root / "app.py").write_text(
        "import yaml\n"
        "# yaml.load(comment_only)\n"
        "data = yaml.load(raw)\n",
        encoding="utf-8",
    )
    wf.write_text(
        """name: CI
on: [push]
permissions: write-all
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          fetch-depth: 1
""",
        encoding="utf-8",
    )

    ws = RepoWorkspace(root)
    preview = apply_safe_fixes(ws, dry_run=True)
    assert len(preview["applied"]) == 3
    assert "permissions: write-all" in wf.read_text(encoding="utf-8")

    sbom_path = tmp_path / "sbom.cdx.json"
    report_path = tmp_path / "report.json"
    exit_code = agent.main(
        [
            "--path", str(root),
            "--mode", "offline",
            "--fix",
            "--sbom-output", str(sbom_path),
            "--output", str(report_path),
            "--quiet",
        ]
    )
    assert exit_code == 0

    fixed_wf = wf.read_text(encoding="utf-8")
    parsed_wf = yaml.safe_load(fixed_wf)
    assert parsed_wf["permissions"] == {"contents": "read"}
    assert parsed_wf["jobs"]["test"]["steps"][0]["with"]["persist-credentials"] is False
    fixed_py = (root / "app.py").read_text(encoding="utf-8")
    assert "# yaml.load(comment_only)" in fixed_py
    assert "data = yaml.safe_load(raw)" in fixed_py

    # Second run is idempotent.
    second = apply_safe_fixes(ws, dry_run=False)
    assert second["applied"] == []

    # CycloneDX SBOM is valid and contains the pinned dependency purl.
    sbom = json.loads(sbom_path.read_text(encoding="utf-8"))
    assert sbom["bomFormat"] == "CycloneDX"
    assert sbom["specVersion"] == "1.5"
    assert sbom["components"][0]["purl"] == "pkg:pypi/pyyaml@6.0.2"


def test_cli_rejects_fix_on_remote_repo(tmp_path: Path) -> None:
    with pytest.raises(SystemExit) as exc:
        agent.main(
            [
                "--repo", "https://github.com/example/repo",
                "--fix",
                "--output", str(tmp_path / "out.json"),
            ]
        )
    assert exc.value.code == 2
