# DevOps Repository Auditing Agent

A plain-Python agent that inspects a public GitHub repository for defensible DevOps and security issues and writes a JSON report. Gemini chooses which read-only inspection tool to call next; later calls can depend on earlier tool results. The project does not use LangChain, LangGraph, or another agent framework.

## What it does

- Audits repository hygiene, dependencies, code quality, tests, CI, security, configuration, collaboration, and build/release practices.
- Supports both **public GitHub URLs** (`--repo`) and **local directories** (`--path`) in strict read-only mode.
- Supports **three execution modes** via `--mode {multi,single,offline}`:
  - `multi` (default): `ReconAgent` → parallel specialists (`SecurityAgent`, `SupplyChainCIAgent`, `QualityTestAgent`) with isolated workspaces & scoped tools → `CriticAgent` (cross-agent deduplication, severity resolution, baseline ratchet, health scoring).
  - `single`: one dynamic Gemini tool-calling loop after deterministic recon.
  - `offline`: deterministic/IaC/SAST/CI/history stages only (zero API key or network required).
  - **HEAD + Entropy + Git History Secrets** (`SEC-001`, `SEC-002`, `SEC-007`, `SEC-008`): scans active files, Shannon-entropy context-bound assignments, and commit diffs (`--history-depth`).
  - **CI/CD Supply Chain** (`SEC-003`..`SEC-006`, `SEC-009`..`SEC-013`, `TEST-001`): GitHub Actions (`pull_request_target`, event interpolation, `GITHUB_ENV`, `curl | sh`, cache poisoning, missing `permissions`, unpinned actions, disabled gates) and GitLab CI.
  - **IaC & Container Security** (`SEC-014`..`SEC-019`, `CFG-001`): Dockerfiles, Docker Compose, Kubernetes manifests, and Terraform.
  - **Python AST SAST** (`SEC-020`..`SEC-025`, `CFG-002`): zero-comment-noise checks via stdlib `ast` (`eval`/`exec`, `pickle`, unsafe `yaml.load`, `shell=True`, `verify=False`, weak `md5`/`sha1`, SQL interpolation, `debug=True`).
  - **Live SCA & Remote Posture** (`DEP-001`): OSV.dev batch vulnerability queries (`requirements*.txt`, `pyproject.toml`, `package-lock.json`, `go.mod`, `Cargo.lock`) and OpenSSF Scorecard API posture checks (skipped cleanly in `--offline` or `--no-network-checks`).
  - **Baseline Ratchet & PR Diff Mode**: `--save-baseline` / `--baseline` suppress legacy debt by line-independent SHA-256 fingerprints; `--changed-since <ref>` scans only changed files.
  - **Health Score & Stage Verification Ledger**: deterministic 0–100 (A–F) score plus explicit `PASSED`/`FINDINGS`/`SKIPPED`/`ERROR` status for every stage in stdout, Markdown, and SARIF `runs[0].properties`.
- Exports **JSON** (`--format json`), **SARIF v2.1.0** (`--format sarif` for GitHub Code Scanning), and **Markdown** (`--format markdown`).
- Supports CI policy gating (`--fail-on critical|high|medium|low`), rule suppression (`--ignore-rules`), and category filtering (`--categories`).
- Verifies file findings against a file already read and a matching short snippet before adding them to the report.
- Redacts common credentials in tool output, traces, and final findings.
- Never executes code from the inspected repository or modifies it.
- Writes partial findings if the model fails or reaches its step/time limit; incomplete runs exit nonzero.

## Requirements

- Python 3.10 or newer
- Git on `PATH`
- A Gemini API key from [Google AI Studio](https://aistudio.google.com/)

## Setup

```bash
python -m venv .venv
source .venv/bin/activate                 # Windows: .venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"         # Or: python -m pip install -r requirements.txt
cp .env.example .env                      # Windows: copy .env.example .env
```

Edit `.env` locally and set `GEMINI_API_KEY`. Never paste the key into source code or commit `.env`; `.gitignore` excludes it. The checked-in `.env.example` contains variable names and defaults only.

| Variable | Default | Purpose |
|---|---:|---|
| `LLM_PROVIDER` | `gemini` | Provider; Gemini is currently implemented |
| `LLM_MODEL` | `gemini-3.6-flash` | Model used for audit turns |
| `LLM_FALLBACK_MODELS` | `gemini-3.5-flash-lite,gemini-3.1-flash-lite` | Comma-separated models tried after transient errors or quota limits |
| `GEMINI_API_KEY` | empty | Gemini credential |
| `MAX_STEPS` | `25` | Maximum model/tool-selection turns |
| `TOOL_TIMEOUT_SECONDS` | `30` | Limit for local Git inspection |
| `CLONE_TIMEOUT_SECONDS` | `120` | Maximum clone duration |
| `LLM_TIMEOUT_MS` | `60000` | Per-request model timeout |
| `LLM_MAX_RETRIES` | `4` | Retries after transient 429, 5xx, timeout, or connection errors |

## Run an audit

Audit a public GitHub repository with Gemini + deterministic pre-checks:

```bash
devops-audit \
  --repo https://github.com/OWNER/REPOSITORY \
  --output report.json \
  --trace-output trace.jsonl
```

Audit a local checkout offline (no API key needed) and fail CI on `high` or `critical` findings:

```bash
devops-audit \
  --path . \
  --offline \
  --format sarif \
  --output audit.sarif \
  --fail-on high
```

Target is required via `--repo` (public GitHub HTTPS URL) or `--path` (local directory), along with `--output`. Optional flags:
- `--format {json,sarif,markdown}` (default: `json`)
- `--offline` (run deterministic checks only without calling Gemini or network APIs)
- `--fallback-offline` (gracefully fall back to verified rule-based results with exit `0` when the LLM stage is unavailable or rate-limited)
- `--no-network-checks` (skip OSV.dev SCA and OpenSSF Scorecard HTTP lookups while still allowing Gemini)
- `--no-history` / `--history-depth N` (toggle or bound git commit-history secret scanning, default `50`)
- `--changed-since REF` (PR diff mode: audit only files changed since `REF`)
- `--staged` (pre-commit mode: audit only files currently staged in git on local `--path`)
- `--policy-file PATH` / `--no-policy` (load `.devops-audit.yml` policy config; auto-loaded on local `--path` only, never from untrusted `--repo` clones)
- `--baseline PATH` / `--save-baseline PATH` (suppress legacy findings via stable fingerprints and fail only on net-new regressions)
- `--sbom-output PATH` (export a CycloneDX 1.5 JSON SBOM from pinned dependencies)
- `--fix` / `--dry-run` (apply or preview safe, idempotent fixes for GitHub Actions `permissions`, `actions/checkout` `persist-credentials: false`, and unsafe `yaml.load()` on local `--path` checkouts)
- `--fail-on {critical,high,medium,low}` (exit with code `3` when findings meet or exceed this severity)
- `--ignore-rules SEC-006,HYG-001` (comma-separated rule IDs to suppress)
- `--categories security,ci` (comma-separated category allowlist)
- `--trace-output` (redacted JSONL trace)
- `--max-steps` (overrides `MAX_STEPS`), `--timeout-seconds` (capped at `600`), `--quiet` (hide stderr progress)

If the active model is rate-limited or returns a transient server/network error, the agent tries each model in `LLM_FALLBACK_MODELS`. It sends the fallback the full current conversation, including prior tool results, and keeps using the model that succeeds for later turns. A fallback cannot help if all configured models are unavailable or their quotas are exhausted.

Exit status is `0` when the audit completes without breaching `--fail-on`, `3` when `--fail-on` is triggered, and `1` (or `2` for CLI argument errors) on incomplete runs, clone/URL errors, or configuration/output failures. Partial reports are still written on LLM timeout or step limit.

## Report format

The report is UTF-8 JSON:

```json
{
  "repository": "https://github.com/OWNER/REPOSITORY.git",
  "violations": [
    {
      "rule_id": "SEC-001",
      "category": "security",
      "severity": "high",
      "file": "config.py",
      "line": 17,
      "fingerprint": "0123456789abcdef",
      "description": "A credential is assigned directly in source.",
      "evidence": "The assignment contains a password value.",
      "recommendation": "Load credentials from an environment variable or secret store."
    }
  ]
}
```

Allowed categories are `repository_hygiene`, `dependency_management`, `code_quality`, `testing`, `ci`, `security`, `configuration`, `collaboration`, and `build_release`. Severity is `critical`, `high`, `medium`, or `low`. `file` and `line` may be `null` for repository-wide absence findings. The evidence snippet used for validation is not included in the final report. `fingerprint` is a stable identifier for baseline comparison; the value above is illustrative. A healthy repository can produce an empty `violations` list. Baselines saved before version 2 must be regenerated with `--save-baseline` so new findings at different locations cannot be suppressed by an old fingerprint.

[`sample_report.json`](sample_report.json) is an authentic completed audit report for the public `abdullah-farooqi/Food_Delivery_App` repository.

## Architecture

| Path | Responsibility |
|---|---|
| `src/devops_audit/cli.py` | CLI (`--repo`/`--path`, `--mode`, `--format`, `--fix`, `--sbom-output`, `--fail-on`) |
| `src/devops_audit/loop.py` | Single-agent loop and dispatcher into multi-agent orchestration |
| `src/devops_audit/agents.py` | Specialized agents (`ReconAgent`, `SecurityAgent`, `SupplyChainCIAgent`, `QualityTestAgent`, `CriticAgent`) and parallel orchestrator |
| `src/devops_audit/checks.py` | Stage orchestration, HEAD secrets, core workflows, hygiene, `--changed-since` diff mode |
| `src/devops_audit/scanners.py` | Entropy/compressibility secrets, git history secrets, deep CI (GHA `artipacked`/typosquat + GitLab), IaC, Python AST + JS/Go/Java SAST, OSV.dev SCA, CycloneDX 1.5 SBOM, OpenSSF Scorecard |
| `src/devops_audit/cloud_scanners.py` | OIDC vs. static cloud credentials, SLSA provenance/signing checks, K8s hardening/limits, Helm, Argo CD/Flux GitOps, AWS CloudFormation, image digest pinning, policy banned actions |
| `src/devops_audit/policy.py` | Data-only `.devops-audit.yml` policy loader (allowlists, severity overrides, required files, banned actions) |
| `src/devops_audit/mcp_server.py` | Zero-dependency stdio MCP server (`devops-audit-mcp`) exposing 6 redacted tools to AI hosts |
| `src/devops_audit/remediate.py` | Safe, idempotent `--fix` / `--dry-run` auto-remediations for local repositories |
| `src/devops_audit/llm.py` | Gemini SDK setup, manual function calling, transient retries and model fallback |
| `src/devops_audit/prompts.py` | Audit scope, evidence rules, precision and severity guidance |
| `src/devops_audit/tools.py` | GitHub URL validation, safe clone, expanded redaction, read-only inspection tools |
| `src/devops_audit/report.py` | Finding schema validation, filtering, JSON/SARIF/Markdown formatting |
| `src/devops_audit/main.py` | Small reusable `generate_text(prompt)` helper for other Python code |
| `action.yml` | Composite GitHub Action with `$GITHUB_STEP_SUMMARY`, SBOM, policy, and fallback support |
| `.pre-commit-hooks.yaml` | Local `pre-commit` (`--staged`) and `pre-push` offline hooks |
| `Dockerfile` / `docker-compose.yml` | Hardened multi-stage non-root container packaging |
| `tests/` | Local tests; they mock provider calls and do not require a key or network |

The agent does not pre-run an inspection checklist. It gives the model a repository-ready message and tool schemas, then executes the selected tool calls itself. Automatic SDK function execution is disabled. Tool output is capped and redacted before it returns to the model.

## Safety and evidence

- The URL validator accepts only `https://github.com/OWNER/REPOSITORY` URLs.
- Git is invoked with an argument list, a timeout, prompts disabled, and credential helpers disabled.
- Repository paths are resolved and checked for traversal and symlinks outside the clone; `.git` internals are not readable through file tools.
- `read_file` numbers lines, caps output, and rejects binary or oversized files. `search_code` limits pattern size, files, bytes, and matches.
- File findings require a prior `read_file`, a valid line if supplied, and a snippet found in the redacted file contents. Missing-file findings require a prior `list_files` call.
- Remote properties such as branch protection are not inferred from local files. Optional files are not defects when an equivalent is present.
- The cloned repository is never executed, installed, or modified.

## MCP Server & AI IDE Hooks

`devops-audit-mcp` exposes the deterministic scanners, diff audits, CycloneDX 1.5 SBOM export, policy checker, and confirmed safe auto-fixes over **zero-dependency stdio JSON-RPC 2.0** — your host AI agent (Claude Code, Antigravity, Cursor, Codex) provides the reasoning with **no extra `GEMINI_API_KEY` required**.

```json
{
  "mcpServers": {
    "devops-audit": {
      "command": "devops-audit-mcp",
      "args": ["--allowed-root", "/path/to/workspace"]
    }
  }
}
```

| Tool | Purpose | Safety Guard |
|---|---|---|
| `audit_repo` | Full deterministic/cloud/IaC/SAST audit (`online=false` by default) | `--allowed-root` + `redact()` |
| `audit_diff` | Fast audit on `staged` or `base_ref` changed files | `--allowed-root` + `redact()` |
| `generate_sbom` | Inline CycloneDX 1.5 JSON or atomic write to `output_path` | `--allowed-root` on `path` & `output_path` |
| `preview_fixes` | Unified-diff preview of safe auto-remediations | Strictly read-only |
| `apply_fixes` | Apply safe idempotent auto-remediations | Requires `confirm: true` |
| `check_policy` | Validate `.devops-audit.yml` (or explicit `policy_file`) | Data-only YAML schema check |

For headless `pre-push` AI review outside an MCP host (while keeping `pre-commit` fast and offline via `.pre-commit-hooks.yaml`), run:

```bash
devops-audit --path . --mode multi --fallback-offline --changed-since @{upstream} --fail-on high
```

## Docker / Container Usage

```bash
docker build -t devops-audit-agent:1.0.0 .

# Offline audit of the current directory (read-only mount)
docker run --rm \
  --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges:true \
  -v "$PWD:/workspace:ro" -v "$PWD/audit-output:/output" \
  devops-audit-agent:1.0.0 \
  --path /workspace --offline --format markdown --output /output/report.md

# Or with Docker Compose
docker compose up --build
```

The image uses a multi-stage build pinned to `python:3.12.8-slim`, runs as non-root `appuser` (UID `10001`), excludes `.env` via `.dockerignore`, and drops all Linux capabilities under Compose.

## Tests and lint

```bash
python -m pytest -q tests
ruff check .
```

Tests cover path traversal, redaction, tool output, workflow parsing, report evidence and de-duplication, dynamic tool dispatch, retries, and CLI behavior. They use local temporary fixtures and mocked Gemini responses.

## GitHub Actions CI/CD

`.github/workflows/ci-cd.yml` runs Ruff and the test suite on pushes to `main`, pull requests, and manual runs, using Python 3.10, 3.11, and 3.12. The workflow needs no Gemini API key. Actions are pinned to full commit SHAs, and the workflow grants read-only repository access to the check jobs.

Pushing a version tag such as `v1.0.0` runs the same checks and, if they pass, publishes a source archive as a GitHub Release. This command publishes the release:

```bash
git tag -a v1.0.0 -m "v1.0.0"
git push origin v1.0.0
```

The release job uses the built-in `GITHUB_TOKEN` with `contents: write`; no long-lived release token or PyPI credential is needed. Since this project is a command-line tool, the release artifact is its deployment package rather than a running web service. The GitHub CLI release command verifies the pushed tag before creating the release.

## Limitations

- Findings depend on the model and the evidence available in a public clone; review results before acting on them.
- Rate limits or temporary model errors can leave a partial report.
- The agent cannot inspect branch protection, repository secrets, or other remote-only settings.
- Private repositories, SSH URLs, and local filesystem paths are intentionally unsupported.
