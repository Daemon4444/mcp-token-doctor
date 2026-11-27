"""Core data structures for MCP token and hygiene diagnostics."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

Severity = Literal["critical", "warning", "info"]
Transport = Literal["stdio", "http", "schema"]


@dataclass(frozen=True)
class ServerConfig:
    """Normalized MCP server definition loaded from a client config file."""

    name: str
    source_path: str
    client: str
    transport: Transport
    command: str | None = None
    args: tuple[str, ...] = ()
    env: dict[str, str] = field(default_factory=dict)
    url: str | None = None
    headers: dict[str, str] = field(default_factory=dict)
    disabled: bool = False


@dataclass(frozen=True)
class ToolDefinition:
    """Single MCP tool schema returned by ``tools/list`` or a schema snapshot."""

    name: str
    description: str
    input_schema: dict[str, Any]


@dataclass(frozen=True)
class Finding:
    """Actionable diagnostic finding for a config, server, or tool."""

    code: str
    severity: Severity
    server: str
    message: str
    tool: str | None = None
    suggestion: str | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "code": self.code,
            "severity": self.severity,
            "server": self.server,
            "message": self.message,
        }
        if self.tool is not None:
            payload["tool"] = self.tool
        if self.suggestion is not None:
            payload["suggestion"] = self.suggestion
        return payload


@dataclass(frozen=True)
class ToolReport:
    """Token and schema metrics for one MCP tool."""

    server: str
    name: str
    description_chars: int
    schema_chars: int
    schema_depth: int
    param_count: int
    tokens: int
    percent_of_window: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "server": self.server,
            "name": self.name,
            "description_chars": self.description_chars,
            "schema_chars": self.schema_chars,
            "schema_depth": self.schema_depth,
            "param_count": self.param_count,
            "tokens": self.tokens,
            "percent_of_window": round(self.percent_of_window, 3),
        }


@dataclass(frozen=True)
class ServerReport:
    """Aggregated diagnostics for one MCP server."""

    name: str
    client: str
    source_path: str
    transport: Transport
    status: Literal["ok", "static", "error", "disabled"]
    latency_ms: float | None
    tool_count: int
    total_tokens: int
    percent_of_window: float
    grade: str
    tools: tuple[ToolReport, ...] = ()
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "name": self.name,
            "client": self.client,
            "source_path": self.source_path,
            "transport": self.transport,
            "status": self.status,
            "latency_ms": round(self.latency_ms, 1) if self.latency_ms is not None else None,
            "tool_count": self.tool_count,
            "total_tokens": self.total_tokens,
            "percent_of_window": round(self.percent_of_window, 3),
            "grade": self.grade,
            "tools": [tool.to_dict() for tool in self.tools],
        }
        if self.error is not None:
            payload["error"] = self.error
        return payload


@dataclass(frozen=True)
class AuditReport:
    """Complete MCP audit report across all inspected servers."""

    tokenizer_backend: str
    context_window: int
    servers: tuple[ServerReport, ...]
    findings: tuple[Finding, ...]
    total_tools: int
    total_tokens: int
    percent_of_window: float
    grade: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "tokenizer_backend": self.tokenizer_backend,
            "context_window": self.context_window,
            "summary": {
                "servers_inspected": len(self.servers),
                "total_tools": self.total_tools,
                "total_tokens": self.total_tokens,
                "percent_of_window": round(self.percent_of_window, 3),
                "grade": self.grade,
                "findings_count": {
                    "critical": sum(1 for f in self.findings if f.severity == "critical"),
                    "warning": sum(1 for f in self.findings if f.severity == "warning"),
                    "info": sum(1 for f in self.findings if f.severity == "info"),
                },
            },
            "servers": [server.to_dict() for server in self.servers],
            "findings": [finding.to_dict() for finding in self.findings],
        }
