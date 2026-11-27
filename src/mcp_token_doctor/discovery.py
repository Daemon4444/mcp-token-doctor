"""Discover and parse MCP client configuration files and offline schema snapshots."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

from mcp_token_doctor.models import ServerConfig, ToolDefinition


def default_config_candidates(
    cwd: Path | None = None, home: Path | None = None
) -> list[tuple[str, Path]]:
    """Return known MCP configuration locations across major AI clients."""
    home_dir = home or Path.home()
    work_dir = cwd or Path.cwd()

    candidates: list[tuple[str, Path]] = []
    if sys.platform == "darwin":
        candidates.append(
            (
                "Claude Desktop",
                home_dir
                / "Library"
                / "Application Support"
                / "Claude"
                / "claude_desktop_config.json",
            )
        )
    elif sys.platform == "win32":
        appdata = os.environ.get("APPDATA")
        if appdata:
            candidates.append(
                ("Claude Desktop", Path(appdata) / "Claude" / "claude_desktop_config.json")
            )
    else:
        candidates.append(
            ("Claude Desktop", home_dir / ".config" / "Claude" / "claude_desktop_config.json")
        )

    candidates.extend(
        [
            ("Claude Code", home_dir / ".claude.json"),
            ("Claude Code", home_dir / ".claude" / "settings.json"),
            ("Claude Code (Project)", work_dir / ".mcp.json"),
            ("Cursor", home_dir / ".cursor" / "mcp.json"),
            ("Cursor (Project)", work_dir / ".cursor" / "mcp.json"),
            ("Windsurf", home_dir / ".codeium" / "windsurf" / "mcp_config.json"),
            ("VS Code", work_dir / ".vscode" / "mcp.json"),
        ]
    )
    return candidates


def discover_configs(
    explicit_paths: list[Path] | None = None,
    *,
    cwd: Path | None = None,
    home: Path | None = None,
) -> tuple[list[ServerConfig], list[str]]:
    """Load MCP server definitions from explicit paths or auto-discovered configs.

    Returns ``(servers, parse_warnings)``.
    """
    targets: list[tuple[str, Path]] = []
    if explicit_paths:
        for path in explicit_paths:
            targets.append(("Custom", path.expanduser()))
    else:
        seen_resolved: set[Path] = set()
        for client, path in default_config_candidates(cwd=cwd, home=home):
            if path.is_file():
                resolved = path.resolve()
                if resolved not in seen_resolved:
                    seen_resolved.add(resolved)
                    targets.append((client, path))

    servers: list[ServerConfig] = []
    warnings: list[str] = []
    for client, path in targets:
        try:
            loaded = load_config_file(path, client=client)
            servers.extend(loaded)
        except Exception as exc:
            warnings.append(f"Failed to parse {path}: {exc}")

    return servers, warnings


def load_config_file(path: Path, *, client: str = "Custom") -> list[ServerConfig]:
    """Parse an MCP client JSON config file into normalized ``ServerConfig`` items."""
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("Expected top-level JSON object")

    server_maps: list[dict[str, Any]] = []
    for key in ("mcpServers", "servers"):
        section = raw.get(key)
        if isinstance(section, dict):
            server_maps.append(section)

    # Claude Code (~/.claude.json) can also store project-scoped mcpServers under "projects".
    projects = raw.get("projects")
    if isinstance(projects, dict):
        for project_cfg in projects.values():
            if isinstance(project_cfg, dict) and isinstance(project_cfg.get("mcpServers"), dict):
                server_maps.append(project_cfg["mcpServers"])

    configs: list[ServerConfig] = []
    seen_names: set[str] = set()
    for mapping in server_maps:
        for name, entry in mapping.items():
            if not isinstance(entry, dict) or name in seen_names:
                continue
            seen_names.add(name)
            configs.append(_parse_server_entry(name, entry, source_path=str(path), client=client))
    return configs


def _parse_server_entry(
    name: str, entry: dict[str, Any], *, source_path: str, client: str
) -> ServerConfig:
    disabled = bool(entry.get("disabled", False))
    url = entry.get("url") or entry.get("serverUrl")
    command = entry.get("command")
    raw_args = entry.get("args", [])
    args = tuple(str(a) for a in raw_args) if isinstance(raw_args, list) else ()
    raw_env = entry.get("env", {})
    env = {str(k): str(v) for k, v in raw_env.items()} if isinstance(raw_env, dict) else {}
    raw_headers = entry.get("headers", {})
    headers = (
        {str(k): str(v) for k, v in raw_headers.items()} if isinstance(raw_headers, dict) else {}
    )

    if url:
        return ServerConfig(
            name=name,
            source_path=source_path,
            client=client,
            transport="http",
            url=str(url),
            headers=headers,
            env=env,
            disabled=disabled,
        )
    return ServerConfig(
        name=name,
        source_path=source_path,
        client=client,
        transport="stdio",
        command=str(command) if command is not None else None,
        args=args,
        env=env,
        disabled=disabled,
    )


def load_schema_snapshot(path: Path) -> list[tuple[ServerConfig, list[ToolDefinition]]]:
    """Load an offline MCP tools snapshot JSON file.

    Supported shapes:
    - ``{"servers": {"github": {"tools": [...]}}}``
    - ``{"github": [...]}`` (mapping of server name -> tool list)
    - ``{"tools": [...]}`` (single server tools/list response)
    - ``[...]`` (bare list of tool definitions)
    """
    raw = json.loads(path.read_text(encoding="utf-8"))
    results: list[tuple[ServerConfig, list[ToolDefinition]]] = []

    def make_cfg(server_name: str) -> ServerConfig:
        return ServerConfig(
            name=server_name,
            source_path=str(path),
            client="Schema Snapshot",
            transport="schema",
        )

    if isinstance(raw, list):
        results.append((make_cfg(path.stem), _parse_tools(raw)))
        return results

    if not isinstance(raw, dict):
        raise ValueError("Schema snapshot must be a JSON object or array")

    if "tools" in raw and isinstance(raw["tools"], list):
        server_name = str(raw.get("server") or path.stem)
        results.append((make_cfg(server_name), _parse_tools(raw["tools"])))
        return results

    servers_obj = raw.get("servers") if isinstance(raw.get("servers"), dict) else raw
    for server_name, payload in servers_obj.items():
        if isinstance(payload, list):
            tools = _parse_tools(payload)
        elif isinstance(payload, dict) and isinstance(payload.get("tools"), list):
            tools = _parse_tools(payload["tools"])
        else:
            continue
        results.append((make_cfg(str(server_name)), tools))

    if not results:
        raise ValueError("No tool definitions found in schema snapshot")
    return results


def _parse_tools(items: list[Any]) -> list[ToolDefinition]:
    tools: list[ToolDefinition] = []
    for item in items:
        if not isinstance(item, dict) or not item.get("name"):
            continue
        schema = item.get("inputSchema") or item.get("input_schema") or item.get("parameters") or {}
        if not isinstance(schema, dict):
            schema = {}
        tools.append(
            ToolDefinition(
                name=str(item["name"]),
                description=str(item.get("description") or ""),
                input_schema=schema,
            )
        )
    return tools
