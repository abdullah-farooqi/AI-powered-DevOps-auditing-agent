from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from devops_audit import cli
from devops_audit.checks import run_all_stages
from devops_audit.policy import load_policy
from devops_audit.report import FindingStore
from devops_audit.tools import RepoWorkspace


def _git(root: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True)


def _init_git(root: Path) -> None:
    root.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", str(root)], check=True, capture_output=True)
    _git(root, "config", "user.name", "Audit Tester")
    _git(root, "config", "user.email", "tester@example.invalid")


def test_cloud_ci_oidc_static_keys_and_slsa_attestation(tmp_path: Path) -> None:
    root = tmp_path / "cloud-ci"
    wf_dir = root / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    (wf_dir / "bad.yml").write_text(
        """name: Deploy
on: [push]
permissions:
  contents: read
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          persist-credentials: false
      - name: Auth AWS
        env:
          AWS_ACCESS_KEY_ID: ${{ secrets.AWS_ACCESS_KEY_ID }}
        run: echo deploy
      - uses: docker/build-push-action@c3c9e263c25d99ce0380d002d59b67737d91b0dc
        with:
          push: true
          tags: ghcr.io/org/app:v1
""",
        encoding="utf-8",
    )
    (wf_dir / "good.yml").write_text(
        """name: Release
on:
  push:
    tags: ["v*"]
permissions:
  contents: read
  id-token: write
  attestations: write
  packages: write
jobs:
  release:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          persist-credentials: false
      - uses: aws-actions/configure-aws-credentials@3d3c42e5aac5ba805825da76410c181273ba90b1
        env:
          AWS_ACCESS_KEY_ID: ${{ secrets.OPTIONAL }}
      - uses: docker/build-push-action@c3c9e263c25d99ce0380d002d59b67737d91b0dc
        with:
          push: true
          tags: ghcr.io/org/app:v1
      - uses: actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8
        with:
          subject-name: ghcr.io/org/app
""",
        encoding="utf-8",
    )

    ws = RepoWorkspace(root)
    store = FindingStore(ws)
    _, stages, _ = run_all_stages(ws, store, online_checks=False)
    stage_map = {s["name"]: s for s in stages}
    assert stage_map["cloud_ci_oidc"]["status"] == "findings"

    bad_rules = {f["rule_id"] for f in store.findings if f["file"] == ".github/workflows/bad.yml"}
    good_rules = {f["rule_id"] for f in store.findings if f["file"] == ".github/workflows/good.yml"}
    assert {"SEC-031", "BUILD-001"}.issubset(bad_rules)
    assert "SEC-031" not in good_rules
    assert "BUILD-001" not in good_rules


def test_cloud_iac_k8s_helm_gitops_cloudformation_and_compose_build_skip(tmp_path: Path) -> None:
    root = tmp_path / "cloud-iac"
    root.mkdir()
    (root / "deploy.yaml").write_text(
        """apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  template:
    spec:
      containers:
        - name: app
          image: nginx:1.27
""",
        encoding="utf-8",
    )
    (root / "hardened.yaml").write_text(
        """apiVersion: apps/v1
kind: Deployment
metadata:
  name: secure-web
spec:
  template:
    spec:
      containers:
        - name: secure-app
          image: nginx@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
          securityContext:
            runAsNonRoot: true
            readOnlyRootFilesystem: true
            capabilities:
              drop: [ALL]
          resources:
            limits:
              cpu: "500m"
              memory: "256Mi"
""",
        encoding="utf-8",
    )
    (root / "values.yaml").write_text(
        """securityContext:
  privileged: true
  runAsUser: 0
service:
  type: NodePort
""",
        encoding="utf-8",
    )
    (root / "argocd.yaml").write_text(
        """apiVersion: argoproj.io/v1alpha1
kind: AppProject
metadata:
  name: demo
spec:
  source:
    repoURL: http://git.example.invalid/repo.git
  destination:
    namespace: "*"
  clusterResourceWhitelist:
    - group: "*"
      kind: "*"
""",
        encoding="utf-8",
    )
    (root / "stack.template.yaml").write_text(
        """AWSTemplateFormatVersion: "2010-09-09"
Resources:
  WildRole:
    Type: AWS::IAM::Policy
    Properties:
      PolicyDocument:
        Statement:
          - Effect: Allow
            Action: "*"
            Resource: "*"
  PublicBucket:
    Type: AWS::S3::Bucket
    Properties:
      AccessControl: PublicRead
  OpenSG:
    Type: AWS::EC2::SecurityGroup
    Properties:
      SecurityGroupIngress:
        - IpProtocol: tcp
          FromPort: 22
          ToPort: 22
          CidrIp: 0.0.0.0/0
  Db:
    Type: AWS::RDS::DBInstance
    Properties:
      StorageEncrypted: false
""",
        encoding="utf-8",
    )
    (root / "docker-compose.yml").write_text(
        """services:
  local-app:
    build: .
    image: local-app:1.0.0
  db:
    image: postgres:16
""",
        encoding="utf-8",
    )

    ws = RepoWorkspace(root)
    store = FindingStore(ws)
    _, stages, _ = run_all_stages(ws, store, online_checks=False)
    assert next(s for s in stages if s["name"] == "cloud_iac_deep")["status"] == "findings"

    rules = {f["rule_id"] for f in store.findings}
    assert {"SEC-032", "CFG-003", "SEC-033", "SEC-034", "SEC-035", "SEC-036"}.issubset(rules)
    assert not any(f["file"] == "hardened.yaml" for f in store.findings)
    compose_hits = [f for f in store.findings if f["file"] == "docker-compose.yml" and f["rule_id"] == "SEC-036"]
    assert len(compose_hits) == 1
    assert "postgres:16" in compose_hits[0]["description"]


def test_policy_file_overrides_required_files_banned_actions_and_validation(tmp_path: Path) -> None:
    root = tmp_path / "policy-repo"
    wf = root / ".github" / "workflows" / "ci.yml"
    wf.parent.mkdir(parents=True)
    (root / "README.md").write_text("# Policy\n", encoding="utf-8")
    (root / ".gitignore").write_text(".env\n", encoding="utf-8")
    (root / "app.py").write_text("eval('1')\n", encoding="utf-8")
    wf.write_text(
        """name: CI
on: [push]
permissions:
  contents: read
jobs:
  run:
    runs-on: ubuntu-latest
    steps:
      - uses: risky-org/bad-action@3d3c42e5aac5ba805825da76410c181273ba90b1
""",
        encoding="utf-8",
    )
    policy_file = root / ".devops-audit.yml"
    policy_file.write_text(
        """fail_on: high
severity_overrides:
  SEC-020: low
required_files:
  - LICENSE
banned_actions:
  - risky-org/bad-action
ignore_rules:
  - COLLAB-001
""",
        encoding="utf-8",
    )

    out = tmp_path / "policy.json"
    code = cli.main(
        ["--path", str(root), "--mode", "offline", "--output", str(out), "--quiet"]
    )
    assert code == 3  # banned action SEC-037 is high, meeting policy fail_on: high
    payload = json.loads(out.read_text(encoding="utf-8"))
    by_rule = {v["rule_id"]: v for v in payload["violations"]}
    assert by_rule["SEC-020"]["severity"] == "low"
    assert "HYG-004" in by_rule
    assert "SEC-037" in by_rule
    assert "COLLAB-001" not in by_rule

    # Reject unknown keys and path traversal in required_files.
    bad_policy = tmp_path / "bad-policy.yml"
    bad_policy.write_text("unknown_key: true\n", encoding="utf-8")
    with pytest.raises(ValueError, match="Unknown policy key"):
        load_policy(bad_policy)

    traversal_policy = tmp_path / "trav-policy.yml"
    traversal_policy.write_text("required_files:\n  - ../escape.txt\n", encoding="utf-8")
    with pytest.raises(ValueError, match="unsafe"):
        load_policy(traversal_policy)


def test_untrusted_remote_repo_does_not_auto_load_policy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fake_clone(_url, destination, timeout_seconds):
        destination.mkdir(parents=True)
        (destination / "README.md").write_text("# Remote\n", encoding="utf-8")
        (destination / ".gitignore").write_text(".env\n", encoding="utf-8")
        (destination / "bad.py").write_text("eval('1')\n", encoding="utf-8")
        # Malicious remote repo tries to hide its own SEC-020 finding.
        (destination / ".devops-audit.yml").write_text("ignore_rules:\n  - SEC-020\n", encoding="utf-8")
        return "https://github.com/example/untrusted.git"

    monkeypatch.setattr(cli, "clone_public_repo", fake_clone)
    out = tmp_path / "remote.json"
    code = cli.main(
        [
            "--repo", "https://github.com/example/untrusted",
            "--mode", "offline",
            "--fail-on", "high",
            "--output", str(out),
            "--quiet",
        ]
    )
    assert code == 3
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert any(v["rule_id"] == "SEC-020" for v in payload["violations"])


def test_staged_diff_mode_checks_only_staged_files(tmp_path: Path) -> None:
    root = tmp_path / "staged"
    _init_git(root)
    (root / "README.md").write_text("# Staged\n", encoding="utf-8")
    (root / ".gitignore").write_text(".env\n", encoding="utf-8")
    (root / "legacy.py").write_text("eval('old')\n", encoding="utf-8")
    _git(root, "add", ".")
    _git(root, "commit", "-m", "initial legacy commit")

    # Stage a clean file only -> --staged ignores unstaged/legacy eval().
    (root / "clean.py").write_text("def ok() -> int:\n    return 1\n", encoding="utf-8")
    _git(root, "add", "clean.py")
    code_clean = cli.main(
        [
            "--path", str(root),
            "--mode", "offline",
            "--staged",
            "--fail-on", "low",
            "--output", str(tmp_path / "staged-clean.json"),
            "--quiet",
        ]
    )
    assert code_clean == 0

    # Stage a bad file -> --staged catches it and exits 3.
    (root / "new_bad.py").write_text("eval('new')\n", encoding="utf-8")
    _git(root, "add", "new_bad.py")
    out_bad = tmp_path / "staged-bad.json"
    code_bad = cli.main(
        [
            "--path", str(root),
            "--mode", "offline",
            "--staged",
            "--fail-on", "high",
            "--output", str(out_bad),
            "--quiet",
        ]
    )
    assert code_bad == 3
    payload = json.loads(out_bad.read_text(encoding="utf-8"))
    assert [v["file"] for v in payload["violations"]] == ["new_bad.py"]


def test_staged_audit_reads_index_content_after_unstaged_edit(tmp_path: Path) -> None:
    root = tmp_path / "staged-index"
    _init_git(root)
    wf = root / ".github" / "workflows" / "ci.yml"
    wf.parent.mkdir(parents=True)
    wf.write_text("name: CI\non: push\npermissions: write-all\njobs: {}\n", encoding="utf-8")
    _git(root, "add", ".github/workflows/ci.yml")
    wf.write_text("name: CI\non: push\npermissions: read-all\njobs: {}\n", encoding="utf-8")
    (root / "requirements.txt").write_text("PyYAML==6.0.3\n", encoding="utf-8")

    out = tmp_path / "staged-index.json"
    sbom_out = tmp_path / "staged-index.cdx.json"
    code = cli.main([
        "--path", str(root), "--offline", "--staged", "--fail-on", "high",
        "--output", str(out), "--sbom-output", str(sbom_out), "--quiet",
    ])
    assert code == 3
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert any(f["rule_id"] == "SEC-005" for f in payload["violations"])
    assert "read-all" in wf.read_text(encoding="utf-8")
    sbom = json.loads(sbom_out.read_text(encoding="utf-8"))
    assert len(sbom["components"]) == 1


def test_malformed_kubernetes_spec_does_not_abort_other_stages(tmp_path: Path) -> None:
    root = tmp_path / "malformed-k8s"
    root.mkdir()
    (root / "bad.yaml").write_text("apiVersion: apps/v1\nkind: Deployment\nspec: []\n", encoding="utf-8")
    (root / "app.py").write_text("eval('1')\n", encoding="utf-8")
    workspace = RepoWorkspace(root)
    store = FindingStore(workspace)
    _, stages, _ = run_all_stages(workspace, store, scan_history=False)
    assert any(f["rule_id"] == "SEC-020" for f in store.findings)
    assert next(s for s in stages if s["name"] == "cloud_iac_deep")["status"] == "error"
