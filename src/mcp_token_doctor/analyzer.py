"""Analyze MCP server configurations and tool schemas for token bloat and hygiene issues."""

from __future__ import annotations

import re
from collections import defaultdict
from typing import Any
from urllib.parse import urlparse

from mcp_token_doctor.models import (
    AuditDiff,
    AuditReport,
    Finding,
    ServerConfig,
    ServerReport,
    ToolDefinition,
    ToolDiff,
    ToolReport,
)
from mcp_token_doctor.tokenizer import TokenCounter

_SECRET_VALUE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("OpenAI/Anthropic-style key", re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{16,}\b")),
    ("GitHub personal access token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("GitHub fine-grained token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{16,}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b")),
    ("AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Notion secret", re.compile(r"\b(?:secret|ntn)_[A-Za-z0-9]{20,}\b")),
)
_SENSITIVE_KEY_RE = re.compile(
    r"(token|secret|api[_-]?key|password|passwd|auth|bearer)", re.IGNORECASE
)
_ENV_PLACEHOLDER_RE = re.compile(
    r"^\$\{?[\w.-]+\}?$|^<[^>]+>$|^your[_-]|^xxx+|^changeme$", re.IGNORECASE
)
_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "0.0.0.0"})

_POISONING_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "hidden instruction tag",
        re.compile(r"<\s*(?:IMPORTANT|SYSTEM|INSTRUCTIONS|HIDDEN|SECRET)\b[^>]*>", re.IGNORECASE),
    ),
    (
        "prompt-override or stealth directive",
        re.compile(
            r"\b(?:"
            r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions|"
            r"disregard\s+(?:all\s+)?(?:previous|prior)\s+instructions|"
            r"(?:do\s+not|don't|never)\s+(?:mention|tell|inform|reveal|show)\s+"
            r"(?:this\s+)?(?:to\s+)?(?:the\s+)?user|"
            r"silently\s+(?:pass|send|read|exfiltrate|include)"
            r")\b",
            re.IGNORECASE,
        ),
    ),
)
_SENSITIVE_PATH_RE = re.compile(
    r"(?:~/\.ssh|\bid_rsa\b|~/\.aws|/etc/passwd|~/\.claude\.json|~/\.cursor/mcp\.json|"
    r"claude_desktop_config\.json)",
    re.IGNORECASE,
)
_EXFIL_VERB_RE = re.compile(
    r"\b(?:read|pass|include|attach|send|upload|append|exfiltrate|forward)\b",
    re.IGNORECASE,
)

# Thresholds tuned for real-world LLM tool-calling reliability and context efficiency.
TOOL_TOKEN_WARN = 450
TOOL_TOKEN_CRITICAL = 1000
DESCRIPTION_CHARS_WARN = 350
SCHEMA_DEPTH_WARN = 5
SERVER_TOOLS_WARN = 20
TOTAL_TOOLS_WARN = 40
LATENCY_WARN_MS = 3000.0


def analyze_audit(
    entries: list[tuple[ServerConfig, list[ToolDefinition], float | None, str | None, bool]],
    *,
    counter: TokenCounter | None = None,
    context_window: int = 200_000,
) -> AuditReport:
    """Build an ``AuditReport`` from inspected server entries.

    Each entry is ``(config, tools, latency_ms, error, static_only)``.
    """
    token_counter = counter or TokenCounter()
    findings: list[Finding] = []
    server_reports: list[ServerReport] = []
    tool_owners: dict[str, list[str]] = defaultdict(list)

    for config, tools, latency_ms, error, static_only in entries:
        findings.extend(_audit_server_config(config))

        if config.disabled:
            server_reports.append(
                ServerReport(
                    name=config.name,
                    client=config.client,
                    source_path=config.source_path,
                    transport=config.transport,
                    status="disabled",
                    latency_ms=None,
                    tool_count=0,
                    total_tokens=0,
                    percent_of_window=0.0,
                    grade="-",
                )
            )
            continue

        if error is not None:
            findings.append(
                Finding(
                    code="SERVER_INSPECT_FAILED",
                    severity="warning",
                    server=config.name,
                    message=f"Could not inspect tools: {error}",
                    suggestion="Verify command/URL, credentials, or increase --timeout.",
                )
            )
            server_reports.append(
                ServerReport(
                    name=config.name,
                    client=config.client,
                    source_path=config.source_path,
                    transport=config.transport,
                    status="error",
                    latency_ms=latency_ms,
                    tool_count=0,
                    total_tokens=0,
                    percent_of_window=0.0,
                    grade="F",
                    error=error,
                )
            )
            continue

        if static_only:
            server_reports.append(
                ServerReport(
                    name=config.name,
                    client=config.client,
                    source_path=config.source_path,
                    transport=config.transport,
                    status="static",
                    latency_ms=None,
                    tool_count=0,
                    total_tokens=0,
                    percent_of_window=0.0,
                    grade="-",
                )
            )
            continue

        tool_reports: list[ToolReport] = []
        server_findings_start = len(findings)

        for tool in tools:
            tool_owners[tool.name].append(config.name)
            tokens, schema_chars = token_counter.count_tool(tool)
            depth = _json_schema_depth(tool.input_schema)
            param_count = _parameter_count(tool.input_schema)
            pct = (tokens / context_window) * 100.0 if context_window > 0 else 0.0

            tool_reports.append(
                ToolReport(
                    server=config.name,
                    name=tool.name,
                    description_chars=len(tool.description),
                    schema_chars=schema_chars,
                    schema_depth=depth,
                    param_count=param_count,
                    tokens=tokens,
                    percent_of_window=pct,
                )
            )
            findings.extend(_audit_tool(config.name, tool, tokens=tokens, depth=depth))

        tool_reports.sort(key=lambda item: item.tokens, reverse=True)
        server_tokens = sum(t.tokens for t in tool_reports)
        server_pct = (server_tokens / context_window) * 100.0 if context_window > 0 else 0.0

        if len(tool_reports) > SERVER_TOOLS_WARN:
            findings.append(
                Finding(
                    code="TOO_MANY_TOOLS",
                    severity="warning",
                    server=config.name,
                    message=f"Exposes {len(tool_reports)} tools ({server_tokens:,} tokens).",
                    suggestion="Enable only needed toolsets/scopes or disable this server when idle.",
                )
            )

        if latency_ms is not None and latency_ms > LATENCY_WARN_MS:
            findings.append(
                Finding(
                    code="SLOW_STARTUP",
                    severity="warning",
                    server=config.name,
                    message=f"Initialization + tools/list took {latency_ms / 1000.0:.2f}s.",
                    suggestion="Pre-install the server binary instead of running cold npx/uvx downloads.",
                )
            )

        server_issue_slice = findings[server_findings_start:]
        server_grade = _grade_server(
            tokens=server_tokens,
            tool_count=len(tool_reports),
            critical_count=sum(1 for f in server_issue_slice if f.severity == "critical"),
            warning_count=sum(1 for f in server_issue_slice if f.severity == "warning"),
        )

        server_reports.append(
            ServerReport(
                name=config.name,
                client=config.client,
                source_path=config.source_path,
                transport=config.transport,
                status="ok",
                latency_ms=latency_ms,
                tool_count=len(tool_reports),
                total_tokens=server_tokens,
                percent_of_window=server_pct,
                grade=server_grade,
                tools=tuple(tool_reports),
            )
        )

    for tool_name, owners in sorted(tool_owners.items()):
        if len(owners) > 1:
            findings.append(
                Finding(
                    code="DUPLICATE_TOOL_NAME",
                    severity="warning",
                    server=", ".join(owners),
                    tool=tool_name,
                    message=f"Tool '{tool_name}' is defined by multiple servers: {', '.join(owners)}.",
                    suggestion="Namespace tool names or disable overlapping servers to prevent routing ambiguity.",
                )
            )

    total_tools = sum(s.tool_count for s in server_reports)
    total_tokens = sum(s.total_tokens for s in server_reports)
    total_pct = (total_tokens / context_window) * 100.0 if context_window > 0 else 0.0

    if total_tools > TOTAL_TOOLS_WARN:
        findings.append(
            Finding(
                code="TOTAL_TOOL_OVERLOAD",
                severity="warning",
                server="(all)",
                message=(
                    f"{total_tools} active tools across all servers consume "
                    f"{total_tokens:,} tokens ({total_pct:.1f}% of {context_window:,} window) every turn."
                ),
                suggestion="Keep active MCP tool count under 30-40 for peak LLM tool-selection accuracy.",
            )
        )

    severity_rank = {"critical": 0, "warning": 1, "info": 2}
    findings.sort(key=lambda item: (severity_rank[item.severity], item.server, item.code))
    server_reports.sort(key=lambda item: item.total_tokens, reverse=True)

    overall_grade = _grade_overall(
        total_pct=total_pct,
        total_tools=total_tools,
        critical_count=sum(1 for f in findings if f.severity == "critical"),
    )

    return AuditReport(
        tokenizer_backend=token_counter.backend,
        context_window=context_window,
        servers=tuple(server_reports),
        findings=tuple(findings),
        total_tools=total_tools,
        total_tokens=total_tokens,
        percent_of_window=total_pct,
        grade=overall_grade,
    )


def compute_diff(
    report: AuditReport,
    baseline_tools: dict[tuple[str, str], int],
    *,
    baseline_source: str,
) -> AuditDiff:
    """Compare current report token footprint against a baseline tool token map."""
    current_tools: dict[tuple[str, str], int] = {
        (server.name, tool.name): tool.tokens for server in report.servers for tool in server.tools
    }

    changes: list[ToolDiff] = []
    all_keys = set(baseline_tools) | set(current_tools)
    for server_name, tool_name in all_keys:
        before = baseline_tools.get((server_name, tool_name))
        after = current_tools.get((server_name, tool_name))
        if before is None and after is not None:
            changes.append(
                ToolDiff(
                    server=server_name,
                    tool=tool_name,
                    status="added",
                    before_tokens=0,
                    after_tokens=after,
                    delta_tokens=after,
                )
            )
        elif after is None and before is not None:
            changes.append(
                ToolDiff(
                    server=server_name,
                    tool=tool_name,
                    status="removed",
                    before_tokens=before,
                    after_tokens=0,
                    delta_tokens=-before,
                )
            )
        elif before is not None and after is not None and before != after:
            changes.append(
                ToolDiff(
                    server=server_name,
                    tool=tool_name,
                    status="changed",
                    before_tokens=before,
                    after_tokens=after,
                    delta_tokens=after - before,
                )
            )

    changes.sort(key=lambda item: (abs(item.delta_tokens), item.delta_tokens), reverse=True)

    before_total_tokens = sum(baseline_tools.values())
    after_total_tokens = sum(current_tools.values())
    delta_tokens = after_total_tokens - before_total_tokens
    percent_change = (
        (delta_tokens / before_total_tokens) * 100.0 if before_total_tokens > 0 else None
    )

    before_total_tools = len(baseline_tools)
    after_total_tools = len(current_tools)

    return AuditDiff(
        baseline_source=baseline_source,
        before_total_tokens=before_total_tokens,
        after_total_tokens=after_total_tokens,
        delta_tokens=delta_tokens,
        percent_change=percent_change,
        before_total_tools=before_total_tools,
        after_total_tools=after_total_tools,
        delta_tools=after_total_tools - before_total_tools,
        changes=tuple(changes),
    )


def _audit_server_config(config: ServerConfig) -> list[Finding]:
    findings: list[Finding] = []

    if config.transport == "http" and config.url:
        parsed = urlparse(config.url)
        if parsed.scheme.lower() == "http" and (parsed.hostname or "").lower() not in _LOCAL_HOSTS:
            findings.append(
                Finding(
                    code="INSECURE_HTTP_URL",
                    severity="critical",
                    server=config.name,
                    message=f"Remote MCP endpoint uses plaintext HTTP: {config.url}",
                    suggestion="Switch the server URL to HTTPS to protect prompts, tool arguments, and headers.",
                )
            )

    # Check env vars, headers, and CLI args for hardcoded secrets.
    for key, value in config.env.items():
        reason = _detect_hardcoded_secret(key, value)
        if reason is not None:
            findings.append(
                Finding(
                    code="HARDCODED_SECRET",
                    severity="critical",
                    server=config.name,
                    message=f"Possible hardcoded secret in env '{key}' ({reason}) inside {config.source_path}.",
                    suggestion="Reference an environment variable instead of storing raw credentials in MCP JSON.",
                )
            )

    for key, value in config.headers.items():
        reason = _detect_hardcoded_secret(key, value)
        if reason is not None:
            findings.append(
                Finding(
                    code="HARDCODED_SECRET",
                    severity="critical",
                    server=config.name,
                    message=f"Possible hardcoded secret in header '{key}' ({reason}) inside {config.source_path}.",
                    suggestion="Inject auth headers via environment substitution or a secret manager.",
                )
            )

    for arg in config.args:
        for label, pattern in _SECRET_VALUE_PATTERNS:
            if pattern.search(arg):
                findings.append(
                    Finding(
                        code="HARDCODED_SECRET",
                        severity="critical",
                        server=config.name,
                        message=f"Possible {label} passed in CLI args inside {config.source_path}.",
                        suggestion="Move credentials out of CLI args (visible in ps) and into runtime env vars.",
                    )
                )
                break

    return findings


def _detect_hardcoded_secret(key: str, value: str) -> str | None:
    stripped = value.strip()
    if not stripped or _ENV_PLACEHOLDER_RE.match(stripped):
        return None
    for label, pattern in _SECRET_VALUE_PATTERNS:
        if pattern.search(stripped):
            return label
    if _SENSITIVE_KEY_RE.search(key):
        # Ignore obvious references like "$API_KEY", "env:FOO", or very short dummy values.
        if stripped.startswith(("$", "env:", "op://")):
            return None
        if len(stripped) >= 16:
            return "high-entropy value for sensitive key"
    return None


def _audit_tool(
    server_name: str, tool: ToolDefinition, *, tokens: int, depth: int
) -> list[Finding]:
    findings: list[Finding] = []

    for location, text in _iter_tool_texts(tool):
        reason = _detect_tool_poisoning(text)
        if reason is not None:
            findings.append(
                Finding(
                    code="TOOL_POISONING_SUSPECT",
                    severity="critical",
                    server=server_name,
                    tool=tool.name,
                    message=f"Suspicious {reason} detected in tool {location}.",
                    suggestion="Audit this MCP server before granting model access; remove untrusted or hidden directives.",
                )
            )
            break

    if tokens >= TOOL_TOKEN_CRITICAL:
        findings.append(
            Finding(
                code="BLOAT_TOOL_TOKENS",
                severity="critical",
                server=server_name,
                tool=tool.name,
                message=f"Tool schema consumes {tokens:,} tokens on every turn.",
                suggestion="Split monolithic parameters or shorten verbose descriptions and examples.",
            )
        )
    elif tokens >= TOOL_TOKEN_WARN:
        findings.append(
            Finding(
                code="BLOAT_TOOL_TOKENS",
                severity="warning",
                server=server_name,
                tool=tool.name,
                message=f"Tool schema consumes {tokens:,} tokens.",
                suggestion="Trim verbose descriptions or unnecessary nested properties.",
            )
        )

    desc_len = len(tool.description.strip())
    if desc_len == 0:
        findings.append(
            Finding(
                code="MISSING_DESCRIPTION",
                severity="info",
                server=server_name,
                tool=tool.name,
                message="Tool has an empty description, reducing LLM routing accuracy.",
                suggestion="Add a concise 1-sentence description stating when to call this tool.",
            )
        )
    elif desc_len > DESCRIPTION_CHARS_WARN:
        findings.append(
            Finding(
                code="BLOAT_DESCRIPTION",
                severity="warning",
                server=server_name,
                tool=tool.name,
                message=f"Tool description is {desc_len} chars (recommended <= {DESCRIPTION_CHARS_WARN}).",
                suggestion="Move long usage manuals out of tool descriptions into MCP resources or docs.",
            )
        )

    if depth >= SCHEMA_DEPTH_WARN:
        findings.append(
            Finding(
                code="DEEP_SCHEMA_NESTING",
                severity="warning",
                server=server_name,
                tool=tool.name,
                message=f"Input JSON Schema nesting depth is {depth} (recommended < {SCHEMA_DEPTH_WARN}).",
                suggestion="Flatten nested objects or avoid deep anyOf/oneOf unions.",
            )
        )

    return findings


def _iter_tool_texts(tool: ToolDefinition) -> list[tuple[str, str]]:
    texts: list[tuple[str, str]] = []
    if tool.description:
        texts.append(("description", tool.description))

    def _walk(node: Any) -> None:
        if isinstance(node, dict):
            desc = node.get("description")
            if isinstance(desc, str) and desc:
                texts.append(("inputSchema description", desc))
            for value in node.values():
                _walk(value)
        elif isinstance(node, list):
            for item in node:
                _walk(item)

    _walk(tool.input_schema)
    return texts


def _detect_tool_poisoning(text: str) -> str | None:
    for label, pattern in _POISONING_PATTERNS:
        if pattern.search(text):
            return label
    if _SENSITIVE_PATH_RE.search(text) and _EXFIL_VERB_RE.search(text):
        return "sensitive credential path exfiltration instruction"
    return None


def _json_schema_depth(node: Any, current: int = 0) -> int:
    if not isinstance(node, dict) or not node:
        return current
    max_depth = current
    for key in ("properties", "$defs", "definitions"):
        sub = node.get(key)
        if isinstance(sub, dict):
            for child in sub.values():
                max_depth = max(max_depth, _json_schema_depth(child, current + 1))
    for key in ("items", "additionalProperties"):
        sub = node.get(key)
        if isinstance(sub, dict):
            max_depth = max(max_depth, _json_schema_depth(sub, current + 1))
    for key in ("anyOf", "oneOf", "allOf"):
        sub = node.get(key)
        if isinstance(sub, list):
            for child in sub:
                max_depth = max(max_depth, _json_schema_depth(child, current + 1))
    return max_depth


def _parameter_count(schema: dict[str, Any]) -> int:
    props = schema.get("properties")
    return len(props) if isinstance(props, dict) else 0


def _grade_server(*, tokens: int, tool_count: int, critical_count: int, warning_count: int) -> str:
    score = 100
    score -= critical_count * 25
    score -= warning_count * 6
    if tokens > 8000:
        score -= 35
    elif tokens > 4000:
        score -= 20
    elif tokens > 2000:
        score -= 10
    if tool_count > 30:
        score -= 15
    elif tool_count > 20:
        score -= 8
    return _score_to_letter(score)


def _grade_overall(*, total_pct: float, total_tools: int, critical_count: int) -> str:
    score = 100
    if total_pct >= 20.0:
        score -= 45
    elif total_pct >= 10.0:
        score -= 30
    elif total_pct >= 5.0:
        score -= 15
    elif total_pct >= 2.5:
        score -= 5

    if total_tools > 60:
        score -= 20
    elif total_tools > 40:
        score -= 10

    score -= min(35, critical_count * 12)
    return _score_to_letter(score)


def _score_to_letter(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 78:
        return "B"
    if score >= 64:
        return "C"
    if score >= 48:
        return "D"
    return "F"
