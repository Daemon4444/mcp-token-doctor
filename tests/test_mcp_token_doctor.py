"""Unit and end-to-end tests for mcp-token-doctor."""

from __future__ import annotations

import http.server
import json
import sys
import threading
from pathlib import Path
from typing import Any

from mcp_token_doctor.analyzer import analyze_audit
from mcp_token_doctor.cli import main
from mcp_token_doctor.client import inspect_server
from mcp_token_doctor.discovery import discover_configs, load_config_file, load_schema_snapshot
from mcp_token_doctor.models import ServerConfig, ToolDefinition
from mcp_token_doctor.tokenizer import TokenCounter

_MOCK_STDIO_MCP_SERVER = r"""
import json
import sys

def respond(msg):
    sys.stdout.write(json.dumps(msg) + "\n")
    sys.stdout.flush()

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    req = json.loads(line)
    method = req.get("method")
    req_id = req.get("id")
    if method == "initialize":
        respond({"jsonrpc": "2.0", "id": req_id, "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}}})
    elif method == "tools/list":
        cursor = (req.get("params") or {}).get("cursor")
        if cursor is None:
            respond({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "tools": [
                        {
                            "name": "read_note",
                            "description": "Read a markdown note by path.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {"path": {"type": "string"}},
                                "required": ["path"],
                            },
                        }
                    ],
                    "nextCursor": "page-2",
                },
            })
        else:
            respond({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "tools": [
                        {
                            "name": "write_note",
                            "description": "Write markdown content to a note.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "path": {"type": "string"},
                                    "content": {"type": "string"},
                                },
                                "required": ["path", "content"],
                            },
                        }
                    ]
                },
            })
"""


def test_token_counter_estimates_nonzero_tokens_for_tool():
    counter = TokenCounter()
    tool = ToolDefinition(
        name="search_docs",
        description="Search documentation pages using a keyword query.",
        input_schema={
            "type": "object",
            "properties": {"query": {"type": "string", "description": "Search query"}},
            "required": ["query"],
        },
    )
    tokens, schema_chars = counter.count_tool(tool)
    assert tokens > 20
    assert schema_chars > 20


def test_discover_configs_parses_multiple_clients_and_projects(tmp_path: Path):
    claude_cfg = tmp_path / ".claude.json"
    claude_cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "sqlite": {"command": "uvx", "args": ["mcp-server-sqlite", "--db", "app.db"]}
                },
                "projects": {
                    "/repo": {
                        "mcpServers": {
                            "remote": {
                                "url": "https://mcp.example.com/rpc",
                                "headers": {"Authorization": "Bearer ${MCP_TOKEN}"},
                            }
                        }
                    }
                },
            }
        ),
        encoding="utf-8",
    )

    servers, warnings = discover_configs(home=tmp_path, cwd=tmp_path)
    assert warnings == []
    names = {server.name: server for server in servers}
    assert set(names) == {"sqlite", "remote"}
    assert names["sqlite"].transport == "stdio"
    assert names["sqlite"].args == ("mcp-server-sqlite", "--db", "app.db")
    assert names["remote"].transport == "http"
    assert names["remote"].url == "https://mcp.example.com/rpc"


def test_load_config_file_parses_vscode_servers_key(tmp_path: Path):
    cfg = tmp_path / "mcp.json"
    cfg.write_text(
        json.dumps({"servers": {"fetch": {"command": "uvx", "args": ["mcp-server-fetch"]}}}),
        encoding="utf-8",
    )
    servers = load_config_file(cfg, client="VS Code")
    assert len(servers) == 1
    assert servers[0].name == "fetch"
    assert servers[0].client == "VS Code"


def test_load_schema_snapshot_supports_mapping_format(tmp_path: Path):
    snap = tmp_path / "snapshot.json"
    snap.write_text(
        json.dumps(
            {
                "servers": {
                    "github": {
                        "tools": [
                            {
                                "name": "list_issues",
                                "description": "List repository issues.",
                                "inputSchema": {"type": "object", "properties": {}},
                            }
                        ]
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    loaded = load_schema_snapshot(snap)
    assert len(loaded) == 1
    cfg, tools = loaded[0]
    assert cfg.name == "github"
    assert [t.name for t in tools] == ["list_issues"]


def test_inspect_stdio_server_handles_pagination(tmp_path: Path):
    script = tmp_path / "mock_mcp.py"
    script.write_text(_MOCK_STDIO_MCP_SERVER, encoding="utf-8")

    cfg = ServerConfig(
        name="notes",
        source_path=str(tmp_path / "mcp.json"),
        client="Custom",
        transport="stdio",
        command=sys.executable,
        args=(str(script),),
    )
    result = inspect_server(cfg, timeout_seconds=5.0)
    assert result.error is None
    assert result.latency_ms is not None and result.latency_ms >= 0
    assert [tool.name for tool in result.tools] == ["read_note", "write_note"]


def test_inspect_http_server_handles_jsonrpc():
    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            req: dict[str, Any] = json.loads(self.rfile.read(length).decode("utf-8"))
            if req["method"] == "initialize":
                body = {"jsonrpc": "2.0", "id": req["id"], "result": {"capabilities": {}}}
            else:
                body = {
                    "jsonrpc": "2.0",
                    "id": req["id"],
                    "result": {
                        "tools": [
                            {
                                "name": "ping",
                                "description": "Check server liveness.",
                                "inputSchema": {"type": "object", "properties": {}},
                            }
                        ]
                    },
                }
            encoded = json.dumps(body).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Mcp-Session-Id", "sess-123")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def log_message(self, format: str, *args: Any) -> None:
            return None

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        cfg = ServerConfig(
            name="http-test",
            source_path="mcp.json",
            client="Custom",
            transport="http",
            url=f"http://127.0.0.1:{port}/mcp",
        )
        result = inspect_server(cfg, timeout_seconds=5.0)
        assert result.error is None
        assert [t.name for t in result.tools] == ["ping"]
    finally:
        server.shutdown()
        server.server_close()


def test_analyzer_detects_secrets_duplicates_bloat_and_insecure_http():
    cfg_a = ServerConfig(
        name="alpha",
        source_path=".mcp.json",
        client="Cursor",
        transport="stdio",
        command="node",
        env={"OPENAI_API_KEY": "sk-proj-abc12345678901234567890"},
    )
    cfg_b = ServerConfig(
        name="beta",
        source_path=".mcp.json",
        client="Cursor",
        transport="http",
        url="http://api.remote.example.com/mcp",
    )
    deep_schema = {
        "type": "object",
        "properties": {
            "a": {
                "type": "object",
                "properties": {
                    "b": {
                        "type": "object",
                        "properties": {
                            "c": {
                                "type": "object",
                                "properties": {
                                    "d": {"type": "object", "properties": {"e": {"type": "string"}}}
                                },
                            }
                        },
                    }
                },
            }
        },
    }
    tools_a = [
        ToolDefinition(name="shared_tool", description="word " * 100, input_schema=deep_schema)
    ]
    tools_b = [ToolDefinition(name="shared_tool", description="", input_schema={"type": "object"})]

    report = analyze_audit(
        [
            (cfg_a, tools_a, 3500.0, None, False),
            (cfg_b, tools_b, 120.0, None, False),
        ],
        context_window=100_000,
    )

    codes = {f.code for f in report.findings}
    assert "HARDCODED_SECRET" in codes
    assert "INSECURE_HTTP_URL" in codes
    assert "DUPLICATE_TOOL_NAME" in codes
    assert "BLOAT_DESCRIPTION" in codes
    assert "DEEP_SCHEMA_NESTING" in codes
    assert "MISSING_DESCRIPTION" in codes
    assert "SLOW_STARTUP" in codes


def test_analyzer_ignores_env_placeholder_values():
    cfg = ServerConfig(
        name="safe",
        source_path=".mcp.json",
        client="Cursor",
        transport="stdio",
        command="uvx",
        env={"GITHUB_TOKEN": "${GITHUB_TOKEN}", "API_KEY": "$MY_API_KEY"},
    )
    report = analyze_audit([(cfg, [], 100.0, None, False)])
    assert not any(f.code == "HARDCODED_SECRET" for f in report.findings)


def test_cli_demo_formats_and_ci_exit_codes(capsys):
    assert main(["--demo", "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["total_tools"] > 20
    assert payload["summary"]["total_tokens"] > 1000

    assert main(["--demo", "--format", "markdown"]) == 0
    md = capsys.readouterr().out
    assert "# MCP Token Doctor Report" in md

    assert main(["--demo", "--no-color"]) == 0
    term = capsys.readouterr().out
    assert "TOP" in term and "QUICK WIN" in term

    assert main(["--demo", "--fail-over", "100", "--no-color"]) == 2
    capsys.readouterr()

    assert main(["--demo", "--fail-on-critical", "--no-color"]) == 2
    capsys.readouterr()
