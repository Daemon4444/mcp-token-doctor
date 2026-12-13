"""Discover and parse MCP client configuration files and offline schema snapshots."""

from __future__ import annotations

import json
import os
import sys
from collections.abc import Collection
from pathlib import Path
from typing import Any

from mcp_token_doctor.models import ServerConfig, ToolDefinition, hash_tool_definition
from mcp_token_doctor.tokenizer import TokenCounter

try:
    import tomllib
except ImportError:  # pragma: no cover - Python 3.10 fallback
    tomllib = None  # type: ignore[assignment]


def default_config_candidates(
    cwd: Path | None = None, home: Path | None = None
) -> list[tuple[str, Path]]:
    """Return known MCP configuration locations across major AI clients."""
    home_dir = home or Path.home()
    work_dir = cwd or Path.cwd()

    candidates: list[tuple[str, Path]] = []
    if sys.platform == "darwin":
        candidates.extend(
            [
                (
                    "Claude Desktop",
                    home_dir
                    / "Library"
                    / "Application Support"
                    / "Claude"
                    / "claude_desktop_config.json",
                ),
                (
                    "VS Code (User)",
                    home_dir / "Library" / "Application Support" / "Code" / "User" / "mcp.json",
                ),
                (
                    "VS Code Insiders (User)",
                    home_dir
                    / "Library"
                    / "Application Support"
                    / "Code - Insiders"
                    / "User"
                    / "mcp.json",
                ),
                (
                    "Cline",
                    home_dir
                    / "Library"
                    / "Application Support"
                    / "Code"
                    / "User"
                    / "globalStorage"
                    / "saoudrizwan.claude-dev"
                    / "settings"
                    / "cline_mcp_settings.json",
                ),
                (
                    "Roo Code",
                    home_dir
                    / "Library"
                    / "Application Support"
                    / "Code"
                    / "User"
                    / "globalStorage"
                    / "rooveterinaryinc.roo-cline"
                    / "settings"
                    / "mcp_settings.json",
                ),
            ]
        )
    elif sys.platform == "win32":
        appdata = os.environ.get("APPDATA")
        if appdata:
            appdata_dir = Path(appdata)
            candidates.extend(
                [
                    ("Claude Desktop", appdata_dir / "Claude" / "claude_desktop_config.json"),
                    ("VS Code (User)", appdata_dir / "Code" / "User" / "mcp.json"),
                    (
                        "VS Code Insiders (User)",
                        appdata_dir / "Code - Insiders" / "User" / "mcp.json",
                    ),
                    (
                        "Cline",
                        appdata_dir
                        / "Code"
                        / "User"
                        / "globalStorage"
                        / "saoudrizwan.claude-dev"
                        / "settings"
                        / "cline_mcp_settings.json",
                    ),
                    (
                        "Roo Code",
                        appdata_dir
                        / "Code"
                        / "User"
                        / "globalStorage"
                        / "rooveterinaryinc.roo-cline"
                        / "settings"
                        / "mcp_settings.json",
                    ),
                ]
            )
    else:
        candidates.extend(
            [
                ("Claude Desktop", home_dir / ".config" / "Claude" / "claude_desktop_config.json"),
                ("VS Code (User)", home_dir / ".config" / "Code" / "User" / "mcp.json"),
                (
                    "VS Code Insiders (User)",
                    home_dir / ".config" / "Code - Insiders" / "User" / "mcp.json",
                ),
                (
                    "Cline",
                    home_dir
                    / ".config"
                    / "Code"
                    / "User"
                    / "globalStorage"
                    / "saoudrizwan.claude-dev"
                    / "settings"
                    / "cline_mcp_settings.json",
                ),
                (
                    "Roo Code",
                    home_dir
                    / ".config"
                    / "Code"
                    / "User"
                    / "globalStorage"
                    / "rooveterinaryinc.roo-cline"
                    / "settings"
                    / "mcp_settings.json",
                ),
            ]
        )

    candidates.extend(
        [
            ("Claude Code", home_dir / ".claude.json"),
            ("Claude Code", home_dir / ".claude" / "settings.json"),
            ("Cursor", home_dir / ".cursor" / "mcp.json"),
            ("Windsurf", home_dir / ".codeium" / "windsurf" / "mcp_config.json"),
            ("Gemini CLI", home_dir / ".gemini" / "settings.json"),
            ("Antigravity", home_dir / ".gemini" / "antigravity" / "mcp_config.json"),
            ("Codex CLI", home_dir / ".codex" / "config.toml"),
            ("OpenCode", home_dir / ".config" / "opencode" / "opencode.json"),
            ("Zed", home_dir / ".config" / "zed" / "settings.json"),
            ("Kiro", home_dir / ".kiro" / "settings" / "mcp.json"),
            ("Amazon Q CLI", home_dir / ".aws" / "amazonq" / "mcp.json"),
            ("GitHub Copilot CLI", home_dir / ".copilot" / "mcp-config.json"),
            *project_config_candidates(work_dir),
        ]
    )
    return candidates


def project_config_candidates(project_dir: Path) -> list[tuple[str, Path]]:
    """Return known project-scoped MCP configuration locations under ``project_dir``."""
    return [
        ("Claude Code (Project)", project_dir / ".mcp.json"),
        ("Cursor (Project)", project_dir / ".cursor" / "mcp.json"),
        ("VS Code", project_dir / ".vscode" / "mcp.json"),
        ("Gemini CLI (Project)", project_dir / ".gemini" / "settings.json"),
        ("Codex CLI (Project)", project_dir / ".codex" / "config.toml"),
        ("OpenCode (Project)", project_dir / "opencode.json"),
        ("Zed (Project)", project_dir / ".zed" / "settings.json"),
        ("Kiro (Project)", project_dir / ".kiro" / "settings" / "mcp.json"),
        ("Amazon Q CLI (Project)", project_dir / ".amazonq" / "mcp.json"),
    ]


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
        seen_resolved: set[Path] = set()
        for path in explicit_paths:
            expanded = path.expanduser()
            if expanded.is_dir():
                for client, candidate in project_config_candidates(expanded):
                    if candidate.is_file():
                        resolved = candidate.resolve()
                        if resolved not in seen_resolved:
                            seen_resolved.add(resolved)
                            targets.append((client, candidate))
            else:
                targets.append(("Custom", expanded))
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
    """Parse an MCP client JSON or TOML config file into normalized ``ServerConfig`` items."""
    if path.suffix.lower() == ".toml":
        if tomllib is None:
            raise ValueError("Parsing TOML MCP configs requires Python 3.11+")
        raw = tomllib.loads(path.read_text(encoding="utf-8-sig"))
    else:
        raw = json.loads(_strip_jsonc(path.read_text(encoding="utf-8-sig")))

    if not isinstance(raw, dict):
        raise ValueError("Expected top-level config object")

    server_maps: list[tuple[str | None, dict[str, Any]]] = []
    for key in ("mcpServers", "mcp_servers", "servers", "mcp", "context_servers"):
        section = raw.get(key)
        if isinstance(section, dict):
            server_maps.append((None, section))

    # Claude Code (~/.claude.json) can also store project-scoped mcpServers under "projects".
    projects = raw.get("projects")
    if isinstance(projects, dict):
        for project_path, project_cfg in projects.items():
            if isinstance(project_cfg, dict) and isinstance(project_cfg.get("mcpServers"), dict):
                project_label = Path(str(project_path)).name or str(project_path)
                server_maps.append((project_label, project_cfg["mcpServers"]))

    configs: list[ServerConfig] = []
    seen_names: set[str] = set()
    for scope_label, mapping in server_maps:
        for name, entry in mapping.items():
            if not isinstance(entry, dict):
                continue
            resolved_name = str(name)
            if resolved_name in seen_names:
                if scope_label is None:
                    continue
                candidate = f"{resolved_name} ({scope_label})"
                suffix = 2
                while candidate in seen_names:
                    candidate = f"{resolved_name} ({scope_label} #{suffix})"
                    suffix += 1
                resolved_name = candidate
            seen_names.add(resolved_name)
            configs.append(
                _parse_server_entry(resolved_name, entry, source_path=str(path), client=client)
            )
    return configs


def _parse_server_entry(
    name: str, entry: dict[str, Any], *, source_path: str, client: str
) -> ServerConfig:
    disabled = bool(entry.get("disabled", False)) or (entry.get("enabled") is False)
    url = (
        entry.get("url")
        or entry.get("serverUrl")
        or entry.get("httpUrl")
        or entry.get("endpoint")
        or entry.get("baseUrl")
    )
    raw_command = entry.get("command")
    raw_args = entry.get("args", [])
    extra_args: tuple[str, ...] = ()
    nested_env: dict[str, Any] = {}
    command: str | None = None
    if isinstance(raw_command, dict):
        # Zed context_servers format: {"command": {"path": "...", "args": [...], "env": {...}}}
        cmd_path = raw_command.get("path") or raw_command.get("command")
        if cmd_path is not None:
            command = str(cmd_path)
        cmd_args = raw_command.get("args")
        if isinstance(cmd_args, list):
            extra_args = tuple(str(a) for a in cmd_args)
        cmd_env = raw_command.get("env")
        if isinstance(cmd_env, dict):
            nested_env = cmd_env
    elif isinstance(raw_command, list):
        cmd_parts = [str(part) for part in raw_command if str(part)]
        if cmd_parts:
            command = cmd_parts[0]
            extra_args = tuple(cmd_parts[1:])
    elif raw_command is not None:
        command = str(raw_command)
    args = extra_args + (tuple(str(a) for a in raw_args) if isinstance(raw_args, list) else ())
    raw_env = entry.get("env") or entry.get("environment") or {}
    merged_env: dict[str, str] = {str(k): str(v) for k, v in nested_env.items()}
    if isinstance(raw_env, dict):
        merged_env.update({str(k): str(v) for k, v in raw_env.items()})
    env = merged_env
    raw_headers = entry.get("headers") or entry.get("http_headers") or {}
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
        command=command,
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
    raw = json.loads(path.read_text(encoding="utf-8-sig"))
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


def export_schema_snapshot(
    entries: list[tuple[ServerConfig, list[ToolDefinition], float | None, str | None, bool]],
    output_path: Path,
) -> None:
    """Export inspected MCP tool definitions to an offline JSON snapshot."""
    servers_payload: dict[str, dict[str, Any]] = {}
    for cfg, tools, _latency_ms, error, static_only in entries:
        if cfg.disabled or error is not None or static_only:
            continue
        exported_tools: list[dict[str, Any]] = []
        for tool in tools:
            item: dict[str, Any] = {
                "name": tool.name,
                "description": tool.description,
                "inputSchema": tool.input_schema,
            }
            if tool.title:
                item["title"] = tool.title
            if tool.output_schema:
                item["outputSchema"] = tool.output_schema
            if tool.annotations:
                item["annotations"] = tool.annotations
            exported_tools.append(item)
        servers_payload[cfg.name] = {"tools": exported_tools}
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        json.dumps({"servers": servers_payload}, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )


def load_baseline(
    path: Path,
    *,
    counter: TokenCounter | None = None,
    include_clients: Collection[str] = (),
) -> dict[tuple[str, str], tuple[int, str | None]]:
    """Load baseline ``(server, tool) -> (tokens, schema_hash)`` from a JSON report or snapshot."""
    raw = json.loads(path.read_text(encoding="utf-8-sig"))
    client_needles = tuple(name.strip().lower() for name in include_clients if name.strip())
    if isinstance(raw, dict) and isinstance(raw.get("servers"), list) and "summary" in raw:
        baseline: dict[tuple[str, str], tuple[int, str | None]] = {}
        for server in raw["servers"]:
            if not isinstance(server, dict) or not server.get("name"):
                continue
            if client_needles:
                server_client = str(server.get("client") or "").strip().lower()
                if server_client and not any(needle in server_client for needle in client_needles):
                    continue
            server_name = str(server["name"])
            for tool in server.get("tools") or ():
                if isinstance(tool, dict) and tool.get("name") and "tokens" in tool:
                    raw_hash = tool.get("schema_hash")
                    schema_hash = str(raw_hash) if isinstance(raw_hash, str) and raw_hash else None
                    baseline[(server_name, str(tool["name"]))] = (int(tool["tokens"]), schema_hash)
        return baseline

    token_counter = counter or TokenCounter()
    baseline = {}
    for cfg, tools in load_schema_snapshot(path):
        for tool in tools:
            tokens, _ = token_counter.count_tool(tool)
            baseline[(cfg.name, tool.name)] = (tokens, hash_tool_definition(tool))
    return baseline


def load_baseline_tokens(
    path: Path, *, counter: TokenCounter | None = None
) -> dict[tuple[str, str], int]:
    """Load baseline ``(server, tool) -> tokens`` from a JSON report or schema snapshot."""
    return {key: tokens for key, (tokens, _) in load_baseline(path, counter=counter).items()}


def _parse_tools(items: list[Any]) -> list[ToolDefinition]:
    tools: list[ToolDefinition] = []
    for item in items:
        if not isinstance(item, dict) or not item.get("name"):
            continue
        schema = item.get("inputSchema") or item.get("input_schema") or item.get("parameters") or {}
        if not isinstance(schema, dict):
            schema = {}
        raw_output = item.get("outputSchema") or item.get("output_schema") or {}
        output_schema = raw_output if isinstance(raw_output, dict) else {}
        raw_annotations = item.get("annotations") or {}
        annotations = raw_annotations if isinstance(raw_annotations, dict) else {}
        tools.append(
            ToolDefinition(
                name=str(item["name"]),
                description=str(item.get("description") or ""),
                input_schema=schema,
                title=str(item.get("title") or ""),
                output_schema=output_schema,
                annotations=annotations,
            )
        )
    return tools


def _strip_jsonc(text: str) -> str:
    """Strip ``//`` and ``/* ... */`` comments and trailing commas outside JSON strings."""
    no_comments: list[str] = []
    i = 0
    n = len(text)
    in_string = False
    escaped = False

    while i < n:
        ch = text[i]
        if in_string:
            no_comments.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            i += 1
            continue

        if ch == '"':
            in_string = True
            no_comments.append(ch)
            i += 1
        elif ch == "/" and i + 1 < n and text[i + 1] == "/":
            i += 2
            while i < n and text[i] != "\n":
                i += 1
        elif ch == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                if text[i] == "\n":
                    no_comments.append("\n")
                i += 1
            i = min(n, i + 2)
        else:
            no_comments.append(ch)
            i += 1

    cleaned = "".join(no_comments)
    out: list[str] = []
    i = 0
    n = len(cleaned)
    in_string = False
    escaped = False

    while i < n:
        ch = cleaned[i]
        if in_string:
            out.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            i += 1
            continue

        if ch == '"':
            in_string = True
            out.append(ch)
            i += 1
        elif ch == ",":
            j = i + 1
            while j < n and cleaned[j] in " \t\r\n":
                j += 1
            if j < n and cleaned[j] in "}]":
                i += 1
                continue
            out.append(ch)
            i += 1
        else:
            out.append(ch)
            i += 1

    return "".join(out)
