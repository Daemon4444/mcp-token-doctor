"""Load and validate project-level audit policy files (.mcp-token-doctor.toml / .json / pyproject.toml)."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from mcp_token_doctor.discovery import _strip_jsonc

try:
    import tomllib
except ImportError:  # pragma: no cover - Python 3.10 fallback
    tomllib = None  # type: ignore[assignment]

_ALLOWED_KEYS = frozenset(
    {
        "ignore_rules",
        "server_ignore_rules",
        "clients",
        "servers",
        "exclude_servers",
        "context_window",
        "timeout",
        "top",
        "fail_over",
        "fail_on_increase",
        "fail_on_drift",
        "fail_on_critical",
        "fail_on_warning",
    }
)


@dataclass(frozen=True)
class AuditPolicy:
    """Resolved project-level audit defaults loaded from a policy file."""

    source_path: Path | None = None
    ignore_rules: tuple[str, ...] = ()
    server_ignore_rules: tuple[tuple[str, tuple[str, ...]], ...] = ()
    clients: tuple[str, ...] = ()
    servers: tuple[str, ...] = ()
    exclude_servers: tuple[str, ...] = ()
    context_window: int | None = None
    timeout: float | None = None
    top: int | None = None
    fail_over: int | None = None
    fail_on_increase: int | None = None
    fail_on_drift: bool = False
    fail_on_critical: bool = False
    fail_on_warning: bool = False

    def all_ignore_rules(self) -> tuple[str, ...]:
        """Return global/scoped ``ignore_rules`` plus expanded ``server_ignore_rules``."""
        expanded = list(self.ignore_rules)
        for server, rules in self.server_ignore_rules:
            for rule in rules:
                expanded.append(f"{rule}@{server}")
        return tuple(expanded)


def _parse_str_tuple(raw: Any, key: str, path: Path) -> tuple[str, ...]:
    if not isinstance(raw, list) or not all(isinstance(item, str) for item in raw):
        raise ValueError(f"Policy option '{key}' in {path} must be a list of strings")
    items = tuple(item.strip() for item in raw if item.strip())
    return items


def _parse_server_ignore_rules(
    raw: Any, key: str, path: Path
) -> tuple[tuple[str, tuple[str, ...]], ...]:
    if not isinstance(raw, dict):
        raise ValueError(
            f"Policy option '{key}' in {path} must be a mapping of server name to list of rule codes"
        )
    entries: list[tuple[str, tuple[str, ...]]] = []
    for raw_server, raw_rules in raw.items():
        if not isinstance(raw_server, str) or not raw_server.strip():
            raise ValueError(f"Policy option '{key}' in {path} has an invalid server name")
        server_name = raw_server.strip()
        rules = _parse_str_tuple(raw_rules, f"{key}.{server_name}", path)
        for rule in rules:
            if "@" in rule:
                raise ValueError(
                    f"Policy option '{key}.{server_name}' in {path} must contain bare rule codes "
                    f"(got '{rule}'); use 'ignore_rules' for explicit 'RULE@server' entries"
                )
        if rules:
            entries.append((server_name, rules))
    return tuple(entries)


def _parse_int(raw: Any, key: str, path: Path, *, min_value: int) -> int:
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise ValueError(f"Policy option '{key}' in {path} must be an integer")
    if raw < min_value:
        comparator = "positive" if min_value == 1 else "non-negative"
        raise ValueError(f"Policy option '{key}' in {path} must be a {comparator} integer")
    return raw


def _parse_positive_float(raw: Any, key: str, path: Path) -> float:
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        raise ValueError(f"Policy option '{key}' in {path} must be a number")
    val = float(raw)
    if val <= 0:
        raise ValueError(f"Policy option '{key}' in {path} must be a positive number")
    return val


def _parse_bool(raw: Any, key: str, path: Path) -> bool:
    if not isinstance(raw, bool):
        raise ValueError(f"Policy option '{key}' in {path} must be a boolean")
    return raw


def _build_policy(raw_table: dict[str, Any], path: Path) -> AuditPolicy:
    normalized: dict[str, Any] = {}
    for raw_key, value in raw_table.items():
        if not isinstance(raw_key, str):
            raise ValueError(f"Policy keys in {path} must be strings")
        key = raw_key.strip().replace("-", "_")
        if key in normalized:
            raise ValueError(f"Duplicate policy option '{key}' in {path}")
        normalized[key] = value

    unknown = sorted(set(normalized) - _ALLOWED_KEYS)
    if unknown:
        raise ValueError(f"Unknown policy option(s) in {path}: {', '.join(unknown)}")

    return AuditPolicy(
        source_path=path,
        ignore_rules=_parse_str_tuple(normalized["ignore_rules"], "ignore_rules", path)
        if "ignore_rules" in normalized
        else (),
        server_ignore_rules=_parse_server_ignore_rules(
            normalized["server_ignore_rules"], "server_ignore_rules", path
        )
        if "server_ignore_rules" in normalized
        else (),
        clients=_parse_str_tuple(normalized["clients"], "clients", path)
        if "clients" in normalized
        else (),
        servers=_parse_str_tuple(normalized["servers"], "servers", path)
        if "servers" in normalized
        else (),
        exclude_servers=_parse_str_tuple(normalized["exclude_servers"], "exclude_servers", path)
        if "exclude_servers" in normalized
        else (),
        context_window=_parse_int(normalized["context_window"], "context_window", path, min_value=1)
        if "context_window" in normalized
        else None,
        timeout=_parse_positive_float(normalized["timeout"], "timeout", path)
        if "timeout" in normalized
        else None,
        top=_parse_int(normalized["top"], "top", path, min_value=1)
        if "top" in normalized
        else None,
        fail_over=_parse_int(normalized["fail_over"], "fail_over", path, min_value=0)
        if "fail_over" in normalized
        else None,
        fail_on_increase=_parse_int(
            normalized["fail_on_increase"], "fail_on_increase", path, min_value=0
        )
        if "fail_on_increase" in normalized
        else None,
        fail_on_drift=_parse_bool(normalized["fail_on_drift"], "fail_on_drift", path)
        if "fail_on_drift" in normalized
        else False,
        fail_on_critical=_parse_bool(normalized["fail_on_critical"], "fail_on_critical", path)
        if "fail_on_critical" in normalized
        else False,
        fail_on_warning=_parse_bool(normalized["fail_on_warning"], "fail_on_warning", path)
        if "fail_on_warning" in normalized
        else False,
    )


def _extract_pyproject_section(raw: dict[str, Any]) -> dict[str, Any] | None:
    tool = raw.get("tool")
    if not isinstance(tool, dict):
        return None
    for name in ("mcp-token-doctor", "mcp_token_doctor"):
        section = tool.get(name)
        if section is not None:
            if not isinstance(section, dict):
                raise ValueError(f"[tool.{name}] must be a TOML table")
            return section
    return None


def load_policy_file(path: Path) -> AuditPolicy:
    """Load an ``AuditPolicy`` from an explicit TOML or JSON/JSONC policy file."""
    expanded = path.expanduser()
    if not expanded.is_file():
        raise FileNotFoundError(f"Policy file not found: {expanded}")

    text = expanded.read_text(encoding="utf-8-sig")
    if expanded.suffix.lower() == ".toml":
        if tomllib is None:
            raise ValueError(
                "Parsing TOML policy files requires Python 3.11+ "
                "(use .mcp-token-doctor.json on Python 3.10)"
            )
        raw = tomllib.loads(text)
    else:
        raw = json.loads(_strip_jsonc(text))

    if not isinstance(raw, dict):
        raise ValueError(f"Expected top-level mapping in policy file {expanded}")

    if expanded.name.lower() == "pyproject.toml":
        section = _extract_pyproject_section(raw)
        if section is None:
            raise ValueError(f"No [tool.mcp-token-doctor] section found in {expanded}")
        return _build_policy(section, expanded)

    return _build_policy(raw, expanded)


def discover_policy(cwd: Path | None = None) -> AuditPolicy:
    """Auto-discover a project policy file in ``cwd`` (if present).

    Precedence:
    1. ``.mcp-token-doctor.toml``
    2. ``.mcp-token-doctor.json``
    3. ``pyproject.toml`` (``[tool.mcp-token-doctor]``)
    """
    work_dir = cwd or Path.cwd()

    toml_policy = work_dir / ".mcp-token-doctor.toml"
    if toml_policy.is_file():
        return load_policy_file(toml_policy)

    json_policy = work_dir / ".mcp-token-doctor.json"
    if json_policy.is_file():
        return load_policy_file(json_policy)

    pyproject = work_dir / "pyproject.toml"
    if pyproject.is_file() and tomllib is not None:
        raw = tomllib.loads(pyproject.read_text(encoding="utf-8-sig"))
        if isinstance(raw, dict):
            section = _extract_pyproject_section(raw)
            if section is not None:
                return _build_policy(section, pyproject)

    return AuditPolicy()
