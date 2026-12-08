"""Core data structures for MCP token and hygiene diagnostics."""

from __future__ import annotations

import hashlib
import json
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
    title: str = ""
    output_schema: dict[str, Any] = field(default_factory=dict)
    annotations: dict[str, Any] = field(default_factory=dict)


def hash_tool_definition(tool: ToolDefinition) -> str:
    """Compute a deterministic SHA-256 digest of a tool's canonical definition."""
    payload: dict[str, Any] = {
        "name": tool.name,
        "description": tool.description,
        "inputSchema": tool.input_schema,
    }
    if tool.title:
        payload["title"] = tool.title
    if tool.output_schema:
        payload["outputSchema"] = tool.output_schema
    if tool.annotations:
        payload["annotations"] = tool.annotations
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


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
    schema_hash: str = ""

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "server": self.server,
            "name": self.name,
            "description_chars": self.description_chars,
            "schema_chars": self.schema_chars,
            "schema_depth": self.schema_depth,
            "param_count": self.param_count,
            "tokens": self.tokens,
            "percent_of_window": round(self.percent_of_window, 3),
        }
        if self.schema_hash:
            payload["schema_hash"] = self.schema_hash
        return payload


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
    """Token and schema integrity delta for one added, removed, or modified tool."""

    server: str
    tool: str
    status: DiffStatus
    before_tokens: int
    after_tokens: int
    delta_tokens: int
    schema_changed: bool = False
    before_hash: str | None = None
    after_hash: str | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "server": self.server,
            "tool": self.tool,
            "status": self.status,
            "before_tokens": self.before_tokens,
            "after_tokens": self.after_tokens,
            "delta_tokens": self.delta_tokens,
            "schema_changed": self.schema_changed,
        }
        if self.before_hash is not None:
            payload["before_hash"] = self.before_hash
        if self.after_hash is not None:
            payload["after_hash"] = self.after_hash
        return payload


@dataclass(frozen=True)
class AuditDiff:
    """Aggregate token, tool count, and schema drift diff against a baseline."""

    baseline_source: str
    before_total_tokens: int
    after_total_tokens: int
    delta_tokens: int
    percent_change: float | None
    before_total_tools: int
    after_total_tools: int
    delta_tools: int
    changes: tuple[ToolDiff, ...] = ()
    drifted_tools: int = 0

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
            "drifted_tools": self.drifted_tools,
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
