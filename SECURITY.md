# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `1.0.x` / `main` | Yes |

## Reporting a Vulnerability

Do **not** open a public GitHub issue for security vulnerabilities.

Please report vulnerabilities privately through GitHub Security Advisories (**Security** tab -> **Report a vulnerability**) on this repository. Include:
- Affected file, commit, or CLI flag
- Minimal reproduction steps
- Potential impact

## Security Scope

This tool inspects untrusted repositories strictly read-only without executing target code or modifying clones. Issues involving path traversal, symlink escape, secret redaction bypass, unsafe git invocation, or unsafe `--fix` behavior are high priority.
