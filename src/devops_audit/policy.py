"""Safe, data-only YAML policy configuration (.devops-audit.yml)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

import yaml

from .report import CATEGORIES, RULE_PREFIX_CATEGORY, SEVERITIES

DEFAULT_POLICY_FILENAME = ".devops-audit.yml"
_RULE_ID = re.compile(r"^([A-Z]+)-\d{3}$")
_ALLOWED_KEYS = frozenset(
    {
        "ignore_rules",
        "categories",
        "fail_on",
        "severity_overrides",
        "required_files",
        "banned_actions",
    }
)


@dataclass(frozen=True)
class AuditPolicy:
    ignore_rules: frozenset[str] = frozenset()
    categories: frozenset[str] | None = None
    fail_on: str | None = None
    severity_overrides: dict[str, str] = field(default_factory=dict)
    required_files: tuple[str, ...] = ()
    banned_actions: frozenset[str] = frozenset()


def _validate_rule_id(raw: Any, context: str) -> str:
    if not isinstance(raw, str):
        raise TypeError(f"{context}: rule ID must be a string.")
    rule_id = raw.strip().upper()
    match = _RULE_ID.fullmatch(rule_id)
    if not match or match.group(1) not in RULE_PREFIX_CATEGORY:
        raise ValueError(f"{context}: invalid rule ID {raw!r}.")
    return rule_id


def _validate_string_list(raw: Any, field_name: str) -> list[str]:
    if raw is None:
        return []
    if not isinstance(raw, list) or not all(isinstance(item, str) for item in raw):
        raise ValueError(f"Policy field '{field_name}' must be a list of strings.")
    return [item.strip() for item in raw if item.strip()]


def _validate_relative_file(raw: str) -> str:
    if "\x00" in raw or "\\" in raw or raw.startswith("/"):
        raise ValueError(f"Policy required_files entry must be repository-relative: {raw!r}.")
    parts = [part for part in raw.split("/") if part not in ("", ".")]
    if not parts or ".." in parts or ".git" in parts:
        raise ValueError(f"Policy required_files entry is unsafe: {raw!r}.")
    return PurePosixPath(*parts).as_posix()


def load_policy(path: str | Path) -> AuditPolicy:
    """Load and strictly validate a YAML AuditPolicy file."""
    policy_path = Path(path)
    if not policy_path.is_file():
        raise ValueError(f"Policy file not found: {path}")
    try:
        raw_text = policy_path.read_text(encoding="utf-8")
        data = yaml.safe_load(raw_text)
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        raise ValueError(f"Could not parse policy file {path}: {exc}") from exc

    if data is None:
        return AuditPolicy()
    if not isinstance(data, dict):
        raise TypeError("Policy file root must be a YAML mapping.")

    unknown = sorted(set(data) - _ALLOWED_KEYS)
    if unknown:
        raise ValueError(f"Unknown policy key(s): {', '.join(unknown)}.")

    ignore_rules = frozenset(
        _validate_rule_id(item, "ignore_rules")
        for item in _validate_string_list(data.get("ignore_rules"), "ignore_rules")
    )

    categories: frozenset[str] | None = None
    if "categories" in data and data["categories"] is not None:
        parsed_cats = {c.lower() for c in _validate_string_list(data["categories"], "categories")}
        invalid_cats = sorted(parsed_cats - CATEGORIES)
        if invalid_cats:
            raise ValueError(f"Unsupported policy categories: {', '.join(invalid_cats)}.")
        categories = frozenset(parsed_cats) if parsed_cats else None

    fail_on: str | None = None
    if "fail_on" in data and data["fail_on"] is not None:
        if not isinstance(data["fail_on"], str):
            raise ValueError("Policy field 'fail_on' must be a string severity.")
        fail_on = data["fail_on"].strip().lower()
        if fail_on not in SEVERITIES:
            raise ValueError(f"Policy field 'fail_on' must be one of {', '.join(sorted(SEVERITIES))}.")

    severity_overrides: dict[str, str] = {}
    raw_overrides = data.get("severity_overrides")
    if raw_overrides is not None:
        if not isinstance(raw_overrides, dict):
            raise ValueError("Policy field 'severity_overrides' must be a mapping.")
        for raw_rule, raw_sev in raw_overrides.items():
            rule_id = _validate_rule_id(raw_rule, "severity_overrides")
            if not isinstance(raw_sev, str) or raw_sev.strip().lower() not in SEVERITIES:
                raise ValueError(f"Invalid override severity for {rule_id}: {raw_sev!r}.")
            severity_overrides[rule_id] = raw_sev.strip().lower()

    required_files = tuple(
        _validate_relative_file(item)
        for item in _validate_string_list(data.get("required_files"), "required_files")
    )
    banned_actions = frozenset(
        item.lower() for item in _validate_string_list(data.get("banned_actions"), "banned_actions")
    )

    return AuditPolicy(
        ignore_rules=ignore_rules,
        categories=categories,
        fail_on=fail_on,
        severity_overrides=severity_overrides,
        required_files=required_files,
        banned_actions=banned_actions,
    )
