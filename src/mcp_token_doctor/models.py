"""Core data structures for MCP token and hygiene diagnostics."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

Severity = Literal["critical", "warning", "info"]
Transport = Literal["stdio", "http", "schema"]
DiffStatus = Literal["added", "removed", "changed"]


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
class ToolDiff:
    """Token delta for one added, removed, or modified tool vs a baseline."""

    server: str
    tool: str
    status: DiffStatus
    before_tokens: int
    after_tokens: int
    delta_tokens: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "server": self.server,
            "tool": self.tool,
            "status": self.status,
            "before_tokens": self.before_tokens,
            "after_tokens": self.after_tokens,
            "delta_tokens": self.delta_tokens,
        }


@dataclass(frozen=True)
class AuditDiff:
    """Aggregate token and tool count diff against a baseline snapshot or report."""

    baseline_source: str
    before_total_tokens: int
    after_total_tokens: int
    delta_tokens: int
    percent_change: float | None
    before_total_tools: int
    after_total_tools: int
    delta_tools: int
    changes: tuple[ToolDiff, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "baseline_source": self.baseline_source,
            "before_total_tokens": self.before_total_tokens,
            "after_total_tokens": self.after_total_tokens,
            "delta_tokens": self.delta_tokens,
            "percent_change": (
                round(self.percent_change, 2) if self.percent_change is not None else None
            ),
            "before_total_tools": self.before_total_tools,
            "after_total_tools": self.after_total_tools,
            "delta_tools": self.delta_tools,
            "changes": [change.to_dict() for change in self.changes],
        }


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
    diff: AuditDiff | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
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
        if self.diff is not None:
            payload["diff"] = self.diff.to_dict()
        return payload
