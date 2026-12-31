# AGENTS.md — Context & Handoff Guide

Complete engineering context for AI coding agents working on **DevOps Repository Auditing Agent** (`devops-audit-agent`).

---

## 1. What This Project Is

A **plain-Python, zero-agent-framework** DevSecOps CLI and composite GitHub Action that audits public GitHub repositories (`--repo`) or local checkouts (`--path`) for evidence-verified security, CI/CD, supply-chain, IaC, SAST, testing, and hygiene issues.

- **Stack:** Python 3.10+ (`src/` layout), `google-genai`, `python-dotenv`, `PyYAML`, `pytest`, `ruff`. No LangChain/LangGraph or heavy dependencies.
- **Branch:** `feat/multi-agent-devsecops-platform` (branched from `main` at `27b6212`).

---

## 2. Core Invariants (Never Break These)

1. **Read-only target inspection:** Never execute code from or modify an audited repository (except explicit opt-in `--fix` on local `--path`, never `--repo`).
2. **Evidence verification:** Every file finding goes through `FindingStore.add()`, requiring prior `read_file`, valid path/line, and matching snippet. Historical findings require a real commit SHA checked via `git cat-file -e`. Absence findings require `list_files()`.
3. **Universal secret redaction:** Pass all tool output, traces, errors, logs, and reports through `tools.redact()`. Never probe external APIs with discovered secrets.
4. **Safe git & paths:** Always use `RepoWorkspace.safe_path()` (blocks traversal, symlinks outside root, and `.git`), `tools.normalize_github_url()` (`https://github.com/OWNER/REPO` only), and `tools.safe_git_command()` (injects `-c safe.directory=<root>` so non-root Docker bind mounts work).
5. **Backward-compatible `--format json`:** Top-level keys must stay strictly `{"repository", "violations"}` and internal `"source"` provenance tags are stripped in JSON output (`include_source=False`). SARIF and Markdown include provenance, health score, and stage verification.
6. **Pinned CI actions:** Every GitHub Actions `uses:` in `.github/workflows/ci-cd.yml` must remain pinned to a full 40-char commit SHA with `persist-credentials: false` on checkout.
7. **Zero silent failures:** Network/API errors (OSV.dev, OpenSSF Scorecard, Gemini) must surface explicit `ERROR` or `SKIPPED` status in the stage ledger — never silently pass.
8. **MCP server invariants:** `mcp_server.py` must write strictly single-line redacted JSON-RPC 2.0 to `stdout` (logs to `stderr` only), enforce `--allowed-root` on all `path`/`output_path`/`policy_file` args, and require `confirm=True` for `apply_fixes`.

---

## 3. Repository Layout

```text
.
├── src/devops_audit/
│   ├── __init__.py       # __version__ = "1.0.0"
│   ├── __main__.py       # `python -m devops_audit` entrypoint
│   ├── cli.py            # argparse CLI, target lifecycle, exit codes, SBOM/fix/baseline wiring
│   ├── loop.py           # Single-agent dynamic LLM/tool loop + dispatcher to multi-agent mode
│   ├── agents.py         # 5-agent orchestrator (Recon -> 3 parallel specialists -> Critic)
│   ├── checks.py         # Stage orchestration, HEAD secrets, core GHA checks, hygiene, --changed-since
│   ├── scanners.py       # Entropy/compressibility, git history, deep CI, IaC, AST/multi-lang SAST,
│   │                     #   OSV.dev SCA, CycloneDX 1.5 SBOM, OpenSSF Scorecard API
│   ├── cloud_scanners.py # OIDC vs static cloud creds, SLSA/Cosign, K8s hardening/limits, Helm,
│   │                     #   Argo CD/Flux GitOps, CloudFormation, image digests, banned actions
│   ├── policy.py         # Data-only .devops-audit.yml loader (auto-loaded on --path only)
│   ├── mcp_server.py     # Zero-dependency stdio MCP server (`devops-audit-mcp`, 6 tools)
│   ├── remediate.py      # Safe, idempotent --fix / --dry-run (local --path only)
│   ├── report.py         # FindingStore, dedup, baseline ratchet, health score, JSON/SARIF/Markdown
│   ├── tools.py          # URL validator, safe clone, safe_git_command, redact, read-only tools
│   ├── llm.py            # Gemini SDK wrapper (manual tool calling, retries, model fallback, tokens)
│   ├── prompts.py        # System prompt, scope, evidence rules, severity guide
│   └── main.py           # Small generate_text() helper
├── tests/
│   ├── conftest.py       # Shared repo_root, workspace, insecure_repo fixtures
│   ├── test_mcp_server.py# JSON-RPC stdio lifecycle, all 6 MCP tools, --allowed-root, confirm guard
│   ├── test_agent_loop.py
│   ├── test_agents.py    # Parallel orchestration, tool scoping, partial failure, --fallback-offline
│   ├── test_checks.py    # Core deterministic checks + .gitignore handling
│   ├── test_cli.py       # CLI args, --path, --offline, --format, --fail-on exit code 3
│   ├── test_extensions.py# Compressibility filter, artipacked, typosquat, multi-lang SAST, --fix, SBOM
│   ├── test_llm.py       # Manual function calling, retries, quota fallback
│   ├── test_report.py    # FindingStore validation, filtering, SARIF/MD/JSON redaction
│   ├── test_stages_e2e.py# End-to-end tests for all stages, OSV/Scorecard, baseline, --changed-since
│   └── test_tools.py     # safe_path, redact (incl. extended tokens/URLs), clone, workflows, caches
├── .github/
│   ├── workflows/ci-cd.yml  # Python 3.10-3.12 matrix, ruff, pytest, self-audit+SBOM, Docker smoke test
│   └── dependabot.yml       # Weekly pip + github-actions updates
├── Dockerfile            # Multi-stage python:3.12.8-slim, non-root appuser (UID 10001)
├── docker-compose.yml    # Hardened read-only rootfs, tmpfs /tmp, cap_drop ALL, no-new-privileges
├── .dockerignore         # Excludes .env, .git, .venv, tests, caches, outputs
├── action.yml            # Composite GitHub Action
├── pyproject.toml        # src/ layout, `devops-audit = "devops_audit.cli:main"`
├── pytest.ini            # pythonpath = src, testpaths = tests
├── requirements.txt      # Pinned runtime + dev deps (google-genai, python-dotenv, PyYAML, pytest, ruff)
├── SECURITY.md           # Private advisory disclosure policy
├── README.md             # User documentation
├── sample_report.json    # Authentic example JSON report
└── AGENTS.md             # This file
```

---

## 4. Multi-Agent Architecture (`--mode multi`, default)

```text
Phase 1: ReconAgent (agent:recon, deterministic, no LLM cost)
   └── runs 11 stages: secrets_head, secrets_entropy, secrets_history,
       ci_workflows, ci_supply_chain, iac_configs, sast_python_ast,
       sast_multilang, sca_osv, hygiene, scorecard_api
         │
         ▼
Phase 2: Parallel Specialists (ThreadPoolExecutor, isolated RepoWorkspace + FindingStore each)
   ├── SecurityAgent       (agent:security)        tools: list_files, read_file, search_code
   │                        categories: security, configuration
   ├── SupplyChainCIAgent  (agent:supply_chain_ci) tools: list_files, list_workflows, read_file, search_code
   │                        categories: ci, dependency_management, build_release, security
   └── QualityTestAgent    (agent:quality_test)    tools: list_files, read_file, search_code, git_log
                            categories: code_quality, testing, repository_hygiene, collaboration
         │
         ▼
Phase 3: CriticAgent (agent:critic, deterministic)
   └── merges + dedups cross-agent findings (keeps highest severity),
       applies --baseline ratchet, computes 0-100 (A-F) health score,
       handles --fallback-offline degradation when any LLM specialist fails
```

Finding provenance is tracked via `finding["source"]` (`"rule"`, `"llm:security"`, `"llm:supply_chain_ci"`, `"llm:quality_test"`, `"llm:single"`).

---

## 5. Rule Coverage

| Area | Rule IDs | Highlights |
|---|---|---|
| Secrets (HEAD / files) | `SEC-001`, `SEC-002` | Committed `.env`, key files, AWS/GitHub/OpenAI/Anthropic/Google/Slack/HF/PyPI/npm tokens, credentialed URIs |
| Secrets (History / Entropy) | `SEC-007`, `SEC-008` | Git commit diff scan (`--history-depth`), Shannon entropy + `zlib` compressibility noise filter (excludes UUIDs, 40-char SHAs, placeholders) |
| CI/CD Supply Chain | `SEC-003`..`SEC-006`, `SEC-009`..`SEC-013`, `SEC-026`, `SEC-027`, `TEST-001` | `pull_request_target` head checkout, event shell interpolation, `write-all`, unpinned actions, `GITHUB_ENV`/`GITHUB_OUTPUT` injection, `curl \| sh`, cache poisoning, missing `permissions:`, GitLab CI unpinned images/`curl \| sh`, missing `persist-credentials: false` (`artipacked`), edit-distance-1 org typosquatting, `continue-on-error`/`\|\| true` |
| IaC & Containers | `SEC-014`..`SEC-019`, `CFG-001` | Dockerfile (`:latest`, missing non-root `USER`, `ENV`/`ARG` secrets, `curl \| sh`), Compose/K8s (`privileged: true`, `docker.sock`, `hostNetwork`/`hostPID`/`hostIPC`), Terraform (`0.0.0.0/0` sensitive ports, `public-read`, `encrypted = false`) |
| SAST | `SEC-020`..`SEC-025`, `SEC-028`..`SEC-030`, `CFG-002` | Python stdlib `ast` (`eval`/`exec`, `pickle`, unsafe `yaml.load`, `shell=True`, `verify=False`, weak `md5`/`sha1`, SQL formatting, `debug=True`) + comment-aware JS/TS, Go, Java |
| SCA / SBOM / Posture | `DEP-001`, Scorecard API | Zero-auth `api.osv.dev/v1/querybatch` (`requirements*.txt`, `pyproject.toml`, `package-lock.json`, `go.mod`, `Cargo.lock`), CycloneDX 1.5 SBOM (`--sbom-output`), `api.scorecard.dev` remote posture |
| Hygiene & Governance | `HYG-001`..`HYG-004`, `TEST-002`, `COLLAB-001` | Missing `README`, `.gitignore`, tests, Dependabot/Renovate, policy `required_files`, `SECURITY.md` |
| Cloud, OIDC & GitOps | `SEC-031`..`SEC-037`, `CFG-003`, `BUILD-001` | Static cloud keys vs. OIDC, release attestation/signing, K8s hardening/limits, Helm defaults, Argo CD/Flux, CloudFormation, image digests (skips Compose `build:` services), policy `banned_actions` |

---

## 6. CLI & Exit Codes

```bash
# Multi-agent hybrid audit with graceful fallback to rule-based results
devops-audit --path . --mode multi --fallback-offline --format sarif --output audit.sarif --fail-on high

# Offline deterministic audit + CycloneDX 1.5 SBOM
devops-audit --path . --offline --sbom-output sbom.cdx.json --format markdown --output report.md

# Preview / apply safe auto-remediations (local --path only)
devops-audit --path . --offline --fix --dry-run --output report.json

# PR diff mode + baseline ratcheting
devops-audit --path . --offline --changed-since main --baseline baseline.json --fail-on medium --output diff.json
```

| Exit Code | Meaning |
|---|---|
| `0` | Audit completed (including `--fallback-offline` degraded runs) and did not breach `--fail-on` |
| `1` | Runtime error, LLM failure (without `--fallback-offline`), clone failure, or incomplete audit |
| `2` | CLI argument validation error (e.g., `--fix` with `--repo`) |
| `3` | Audit completed, but findings met or exceeded `--fail-on` severity |

Key env vars (`.env.example`): `LLM_PROVIDER`, `LLM_MODEL` (`gemini-3.6-flash`), `LLM_FALLBACK_MODELS`, `GEMINI_API_KEY`, `MAX_STEPS`, `TOOL_TIMEOUT_SECONDS`, `CLONE_TIMEOUT_SECONDS`, `LLM_TIMEOUT_MS`, `LLM_MAX_RETRIES`.

---

## 7. History on `feat/multi-agent-devsecops-platform`

| Commit | Summary |
|---|---|
| `e3da90f` | Added specialized multi-agent orchestration (`agents.py`), 12-stage scanners (`scanners.py`), `checks.py`, SARIF/Markdown, health score, baseline ratchet, diff mode, `Dockerfile`, `docker-compose.yml`, `.dockerignore`, `action.yml`, `pyproject.toml`. Added `safe_git_command()` for non-root Docker bind mounts. |
| `cd944a4` | Added Zizmor `artipacked` (`SEC-026`) & typosquat (`SEC-027`), Betterleaks-style `zlib` compressibility filter, JS/Go/Java SAST (`SEC-028`..`SEC-030`), CycloneDX 1.5 SBOM (`--sbom-output`), `HYG-003` & `COLLAB-001`, and safe AST-checked `--fix` / `--dry-run` (`remediate.py`). |
| `5d8230c` | Refactored flat root modules into `src/devops_audit/` (`agent.py` -> `cli.py`, `agent_loop.py` -> `loop.py`), added `__init__.py` & `__main__.py`, switched to relative imports, updated `pyproject.toml`, `pytest.ini`, `Dockerfile`, CI, tests, and README. |
| `417d91f` | Added `--fallback-offline` + finding provenance tags (`rule` / `llm:*`), `.github/dependabot.yml`, `SECURITY.md`, and pinned `requirements.txt` (self-audit reached **100/100 (A)** with 5 SBOM components). |
| `362e83f` | Updated `.github/workflows/ci-cd.yml` to trigger `push` on `["**"]`, install editable package, export SARIF + SBOM in CI, and smoke-test the hardened Docker image on Python 3.12. |

---

## 8. Commands & Known Environment Gotchas

```bash
# On this host, .venv/bin/python points to an unavailable Anaconda binary.
# Use system python3 with .venv site-packages instead:
PYTHONPATH=.venv/lib/python3.12/site-packages python3 -m pytest -q tests
.venv/bin/ruff check .
PYTHONPATH=.venv/lib/python3.12/site-packages:src python3 -m devops_audit \
  --path . --mode offline --sbom-output /tmp/sbom.cdx.json \
  --format sarif --output /tmp/self-audit.sarif --fail-on low
```

- **Local `.env` exists** (gitignored, excluded by `.dockerignore`). In tests that invoke `cli.main()` or `loop.run_agent_loop()`, **always monkeypatch both `llm.create_client` and `loop.create_client`** so tests never touch the live API key or hang waiting for timeouts.
- **Last known verified state:** `77 passed in 1.90s`, `ruff check .` clean, offline self-audit `100/100 (A)` with `0 findings` and `5` CycloneDX SBOM components.

---

## 9. Unverified Items & Recommended Next Steps

- **Unverified in sandbox:**
  - Rebuilding & smoke-testing `Dockerfile` after the `src/devops_audit/` layout refactor (`5d8230c`).
  - Live HTTP calls to `api.osv.dev`, `api.scorecard.dev`, and Gemini API.
  - Remote GitHub Actions Python 3.10/3.11 compatibility with the exact pinned versions in `requirements.txt` (pinned from Python 3.12).
- **Good future extensions (only when needed):**
  - Labeled benchmark corpus to track rule + LLM false-positive/recall rates.
  - Additional language AST SAST or opt-in secondary LLM provider fallback (e.g., Ollama/OpenAI-compatible).
