"""Format ``AuditReport`` into crisp Terminal, Markdown, JSON, or SARIF 2.1.0 outputs."""

from __future__ import annotations

import hashlib
import json
import os
import sys
from pathlib import Path
from typing import Any

from mcp_token_doctor import __version__
from mcp_token_doctor.models import AuditReport, Finding, ServerReport, Severity, ToolReport

_RESET = "\033[0m"
_BOLD = "\033[1m"
_DIM = "\033[2m"
_RED = "\033[31m"
_GREEN = "\033[32m"
_YELLOW = "\033[33m"
_CYAN = "\033[36m"


def should_use_color(*, no_color: bool = False) -> bool:
    if no_color or os.environ.get("NO_COLOR"):
        return False
    return sys.stdout.isatty()


def render_json(report: AuditReport) -> str:
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False)


_SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_REPO_URL = "https://github.com/Daemon4444/mcp-token-doctor"

_SEVERITY_TO_SARIF_LEVEL: dict[Severity, str] = {
    "critical": "error",
    "warning": "warning",
    "info": "note",
}

RULE_CATALOG: tuple[tuple[str, str, str, tuple[str, ...]], ...] = (
    (
        "TOOL_POISONING_SUSPECT",
        "critical",
        "Tool or parameter description contains suspected prompt-injection or exfiltration directives.",
        ("security", "mcp", "prompt-injection"),
    ),
    (
        "HARDCODED_SECRET",
        "critical",
        "Hardcoded API key or secret token detected in MCP server configuration.",
        ("security", "mcp", "secrets"),
    ),
    (
        "INSECURE_HTTP_URL",
        "critical",
        "Remote MCP server uses unencrypted http:// transport.",
        ("security", "mcp", "transport"),
    ),
    (
        "PRIVILEGED_CONTAINER",
        "critical/warning",
        "Containerized MCP server uses privileged flags, dangerous capabilities, host namespaces, or sensitive host mounts.",
        ("security", "mcp", "container"),
    ),
    (
        "OVERBROAD_PATH_SCOPE",
        "critical/warning",
        "Stdio MCP server passes a filesystem root, system directory, user home directory, or sensitive credential path in CLI arguments.",
        ("security", "mcp", "filesystem"),
    ),
    (
        "INSECURE_RUNTIME_CONFIG",
        "critical/warning",
        "MCP server disables TLS certificate verification, injects dynamic linker preloads (LD_PRELOAD/DYLD_INSERT_LIBRARIES), or exposes a debugger on all interfaces.",
        ("security", "mcp", "runtime", "tls"),
    ),
    (
        "UNSAFE_COMMAND_WRAPPER",
        "critical/warning",
        "Stdio MCP server escalates privileges (sudo/doas/pkexec/runas), pipes remote scripts to a shell, executes encoded/obfuscated shell commands, or runs chained shell/inline-eval wrappers.",
        ("security", "mcp", "execution", "supply-chain"),
    ),
    (
        "UNTRUSTED_PACKAGE_REGISTRY",
        "critical/warning",
        "MCP server overrides package registries/indexes, uses plaintext HTTP or IP-literal registries, or runs packages/scripts from arbitrary remote URLs or unpinned VCS repos.",
        ("security", "mcp", "supply-chain", "registry"),
    ),
    (
        "UNTRUSTED_REMOTE_ENDPOINT",
        "critical/warning",
        "Remote MCP URL or stdio proxy bridge (mcp-remote/supergateway/mcp-proxy) targets cloud metadata/link-local SSRF IPs, OAST/webhook exfil domains, wildcard DNS rebinding domains, IDN/punycode or userinfo-spoofed hosts, non-HTTP(S) schemes, ephemeral public tunnels, or raw non-loopback IP literals.",
        ("security", "mcp", "ssrf", "network"),
    ),
    (
        "MISLEADING_TOOL_ANNOTATION",
        "critical/warning",
        "MCP tool annotations contradict each other or mislabel a mutating/destructive tool as read-only or non-destructive.",
        ("security", "mcp", "annotations"),
    ),
    (
        "BLOAT_TOOL_TOKENS",
        "critical/warning",
        "Single MCP tool schema consumes excessive context-window tokens.",
        ("mcp", "token-efficiency"),
    ),
    (
        "SCHEMA_DRIFT",
        "warning",
        "MCP tool definition was added, removed, or mutated relative to the locked baseline (possible rug-pull).",
        ("security", "mcp", "supply-chain", "rug-pull"),
    ),
    (
        "UNPINNED_PACKAGE",
        "warning",
        "MCP server runs an unpinned npx/uvx/pipx/go/deno package or Docker image vulnerable to silent supply-chain changes.",
        ("security", "mcp", "supply-chain"),
    ),
    (
        "BLOAT_DESCRIPTION",
        "warning",
        "MCP tool description is overly verbose and bloats prompt context.",
        ("mcp", "token-efficiency"),
    ),
    (
        "DEEP_SCHEMA_NESTING",
        "warning",
        "MCP tool input JSON Schema is deeply nested.",
        ("mcp", "schema-quality"),
    ),
    (
        "TOO_MANY_TOOLS",
        "warning",
        "Single MCP server exposes too many tools.",
        ("mcp", "token-efficiency"),
    ),
    (
        "TOTAL_TOOL_OVERLOAD",
        "warning",
        "Workspace exposes too many active MCP tools across servers.",
        ("mcp", "token-efficiency"),
    ),
    (
        "DUPLICATE_TOOL_NAME",
        "warning",
        "Multiple MCP servers advertise the same tool name.",
        ("mcp", "reliability"),
    ),
    (
        "SLOW_STARTUP",
        "warning",
        "MCP server initialization and tools/list exceeded latency threshold.",
        ("mcp", "performance"),
    ),
    (
        "SERVER_INSPECT_FAILED",
        "warning",
        "MCP server could not be initialized or queried for tools/list.",
        ("mcp", "reliability"),
    ),
    (
        "MISSING_DESCRIPTION",
        "info",
        "MCP tool is missing a description.",
        ("mcp", "schema-quality"),
    ),
)

_SARIF_RULE_METADATA: dict[str, tuple[str, tuple[str, ...]]] = {
    code: (description, tags) for code, _severity, description, tags in RULE_CATALOG
}


def render_rules_json() -> str:
    payload = [
        {
            "code": code,
            "severity": severity,
            "description": description,
            "tags": list(tags),
        }
        for code, severity, description, tags in RULE_CATALOG
    ]
    return json.dumps(payload, indent=2, ensure_ascii=False)


def render_rules_table() -> str:
    code_w = max(len(code) for code, *_ in RULE_CATALOG)
    sev_w = max(len(severity) for _code, severity, *_ in RULE_CATALOG)
    lines = [
        f"{'RULE':<{code_w}}  {'SEVERITY':<{sev_w}}  DESCRIPTION",
        f"{'-' * code_w}  {'-' * sev_w}  {'-' * 11}",
    ]
    for code, severity, description, _tags in RULE_CATALOG:
        lines.append(f"{code:<{code_w}}  {severity:<{sev_w}}  {description}")
    return "\n".join(lines)


def _normalize_sarif_uri(raw_path: str | None) -> str:
    """Convert a local config or snapshot path into a relative POSIX URI for SARIF."""
    if not raw_path or raw_path.startswith("<"):
        return "mcp-config.json"
    candidate = Path(raw_path)
    try:
        rel = candidate.resolve().relative_to(Path.cwd().resolve())
        return rel.as_posix()
    except (ValueError, OSError):
        pass
    posix = candidate.as_posix().lstrip("/")
    return posix or "mcp-config.json"


def _sarif_fingerprint(finding: Finding, artifact_uri: str) -> str:
    raw = f"{finding.code}:{finding.server}:{finding.tool or ''}:{artifact_uri}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def render_sarif(report: AuditReport) -> str:
    """Render an ``AuditReport`` as a SARIF 2.1.0 document for GitHub Code Scanning."""
    server_sources = {server.name: server.source_path for server in report.servers}
    default_source = report.servers[0].source_path if report.servers else None

    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for finding in report.findings:
        level = _SEVERITY_TO_SARIF_LEVEL.get(finding.severity, "warning")
        if finding.code not in rules_by_id:
            short_desc, tags = _SARIF_RULE_METADATA.get(
                finding.code,
                (f"MCP diagnostic rule {finding.code}.", ("mcp",)),
            )
            rules_by_id[finding.code] = {
                "id": finding.code,
                "name": finding.code,
                "shortDescription": {"text": short_desc},
                "defaultConfiguration": {"level": level},
                "properties": {"tags": list(tags)},
            }

        artifact_uri = _normalize_sarif_uri(server_sources.get(finding.server, default_source))
        message_text = (
            f"{finding.message} Fix: {finding.suggestion}"
            if finding.suggestion
            else finding.message
        )
        logical_locations: list[dict[str, str]] = [
            {"name": finding.server, "kind": "module"},
        ]
        if finding.tool:
            logical_locations.append(
                {
                    "name": finding.tool,
                    "fullyQualifiedName": f"{finding.server}/{finding.tool}",
                    "kind": "function",
                }
            )

        results.append(
            {
                "ruleId": finding.code,
                "level": level,
                "message": {"text": message_text},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": artifact_uri},
                            "region": {"startLine": 1},
                        },
                        "logicalLocations": logical_locations,
                    }
                ],
                "partialFingerprints": {
                    "primaryLocationLineHash": _sarif_fingerprint(finding, artifact_uri),
                },
            }
        )

    sarif_log = {
        "$schema": _SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "mcp-token-doctor",
                        "version": __version__,
                        "informationUri": _REPO_URL,
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif_log, indent=2, ensure_ascii=False)


def render_markdown(report: AuditReport, *, top_n: int = 10) -> str:
    lines: list[str] = [
        "# MCP Token Doctor Report",
        "",
        (
            f"**Overall Grade:** `{report.grade}` | "
            f"**Total Overhead:** `{report.total_tokens:,}` tokens "
            f"(`{report.percent_of_window:.2f}%` of `{report.context_window:,}` window) | "
            f"**Active Tools:** `{report.total_tools}` | "
            f"**Tokenizer:** `{report.tokenizer_backend}`"
        ),
        "",
        "## Servers",
        "",
        "| Server | Client | Status | Tools | Tokens | % Window | Latency | Grade |",
        "| --- | --- | --- | ---: | ---: | ---: | ---: | :---: |",
    ]
    for server in report.servers:
        latency = f"{server.latency_ms:.0f} ms" if server.latency_ms is not None else "-"
        lines.append(
            f"| `{server.name}` | {server.client} | {server.status} | {server.tool_count} | "
            f"{server.total_tokens:,} | {server.percent_of_window:.2f}% | {latency} | **{server.grade}** |"
        )

    if report.diff is not None:
        diff = report.diff
        pct_suffix = f" ({diff.percent_change:+.1f}%)" if diff.percent_change is not None else ""
        lines.extend(
            [
                "",
                "## Baseline Diff",
                "",
                (
                    f"**Baseline:** `{diff.baseline_source}` | "
                    f"**Token Delta:** `{diff.delta_tokens:+,}` tokens{pct_suffix} "
                    f"(`{diff.before_total_tokens:,}` -> `{diff.after_total_tokens:,}`) | "
                    f"**Tools Delta:** `{diff.delta_tools:+d}` "
                    f"(`{diff.before_total_tools}` -> `{diff.after_total_tools}`)"
                    + (
                        f" | **Schema Drift:** `{diff.drifted_tools}` tool(s)"
                        if diff.drifted_tools > 0
                        else ""
                    )
                ),
            ]
        )
        if diff.changes:
            lines.extend(
                [
                    "",
                    "| Change | Server | Tool | Before | After | Delta |",
                    "| --- | --- | --- | ---: | ---: | ---: |",
                ]
            )
            for change in diff.changes[: max(1, top_n)]:
                status_label = (
                    "changed (schema drift)"
                    if change.status == "changed"
                    and change.schema_changed
                    and change.delta_tokens == 0
                    else change.status
                )
                lines.append(
                    f"| `{status_label}` | `{change.server}` | `{change.tool}` | "
                    f"{change.before_tokens:,} | {change.after_tokens:,} | {change.delta_tokens:+,} |"
                )
        else:
            lines.extend(["", "No token or tool changes compared to baseline."])

    top_tools = _top_tools(report, top_n)
    if top_tools:
        lines.extend(
            [
                "",
                f"## Top {len(top_tools)} Heaviest Tools",
                "",
                "| Tool | Server | Tokens | % Window | Params | Depth |",
                "| --- | --- | ---: | ---: | ---: | ---: |",
            ]
        )
        for tool in top_tools:
            lines.append(
                f"| `{tool.name}` | `{tool.server}` | {tool.tokens:,} | "
                f"{tool.percent_of_window:.2f}% | {tool.param_count} | {tool.schema_depth} |"
            )

    if report.findings:
        lines.extend(["", "## Findings", ""])
        for finding in report.findings:
            target = f"{finding.server}/{finding.tool}" if finding.tool else finding.server
            lines.append(
                f"- **[{finding.severity.upper()}] `{finding.code}`** (`{target}`): {finding.message}"
            )
            if finding.suggestion:
                lines.append(f"  - *Fix:* {finding.suggestion}")

    return "\n".join(lines)


def render_terminal(report: AuditReport, *, top_n: int = 8, color: bool = True) -> str:
    def paint(text: str, code: str) -> str:
        return f"{code}{text}{_RESET}" if color else text

    def grade_color(grade: str) -> str:
        if grade in {"A", "B"}:
            return _GREEN
        if grade == "C":
            return _YELLOW
        if grade in {"D", "F"}:
            return _RED
        return _DIM

    lines: list[str] = []
    title = paint("mcp-token-doctor", _BOLD + _CYAN)
    grade_badge = paint(f"GRADE {report.grade}", _BOLD + grade_color(report.grade))
    lines.append(f"{title}  ·  {grade_badge}")
    lines.append(paint("=" * 72, _DIM))

    bar = _progress_bar(report.percent_of_window, width=28)
    pct_color = (
        _RED
        if report.percent_of_window >= 10
        else (_YELLOW if report.percent_of_window >= 5 else _GREEN)
    )
    lines.append(
        f"Context Overhead : {paint(f'{report.total_tokens:,} tokens', _BOLD)} "
        f"({paint(f'{report.percent_of_window:.2f}%', pct_color)} of {report.context_window:,} window)"
    )
    lines.append(
        f"Window Usage     : [{paint(bar, pct_color)}]  Active Tools: {report.total_tools}"
    )
    lines.append(paint(f"Tokenizer        : {report.tokenizer_backend}", _DIM))
    lines.append("")

    # Server table
    lines.append(paint("SERVERS", _BOLD))
    header = f"{'SERVER':<22} {'STATUS':<8} {'TOOLS':>6} {'TOKENS':>9} {'WINDOW':>8} {'LATENCY':>9} {'GRADE':>6}"
    lines.append(paint(header, _DIM))
    lines.append(paint("-" * 72, _DIM))
    for server in report.servers:
        lines.append(_format_server_row(server, paint=paint, grade_color=grade_color))

    # Baseline diff
    if report.diff is not None:
        diff = report.diff
        delta_col = _RED if diff.delta_tokens > 0 else (_GREEN if diff.delta_tokens < 0 else _DIM)
        pct_suffix = f" ({diff.percent_change:+.1f}%)" if diff.percent_change is not None else ""
        lines.append("")
        lines.append(paint("BASELINE DIFF", _BOLD) + paint(f"  vs {diff.baseline_source}", _DIM))
        drift_suffix = (
            f"  {paint(f'Schema Drift: {diff.drifted_tools}', _BOLD + _YELLOW)}"
            if diff.drifted_tools > 0
            else ""
        )
        lines.append(
            f"  Tokens : {diff.before_total_tokens:,} -> {diff.after_total_tokens:,} "
            f"({paint(f'{diff.delta_tokens:+,} tok{pct_suffix}', _BOLD + delta_col)})  "
            f"Tools: {diff.before_total_tools} -> {diff.after_total_tools} ({diff.delta_tools:+d})"
            f"{drift_suffix}"
        )
        for change in diff.changes[: max(1, top_n)]:
            is_silent_drift = (
                change.status == "changed" and change.schema_changed and change.delta_tokens == 0
            )
            tag_col = (
                _YELLOW
                if is_silent_drift
                else (
                    _RED
                    if change.delta_tokens > 0
                    else (_GREEN if change.delta_tokens < 0 else _DIM)
                )
            )
            label = f"{change.server}:{change.tool}"
            if len(label) > 36:
                label = label[:33] + "..."
            drift_note = paint(" [schema changed]", _YELLOW) if is_silent_drift else ""
            lines.append(
                f"  {paint(f'[{change.status.upper():<7}]', tag_col)} {label:<36} "
                f"{change.before_tokens:>6,} -> {change.after_tokens:>6,} "
                f"({paint(f'{change.delta_tokens:+,}', tag_col)}){drift_note}"
            )
        if not diff.changes:
            lines.append(paint("  No per-tool token or schema changes detected.", _DIM))

    # Top token hogs
    top_tools = _top_tools(report, top_n)
    if top_tools:
        max_tokens = max(t.tokens for t in top_tools) or 1
        lines.append("")
        lines.append(paint(f"TOP {len(top_tools)} TOKEN HOGS", _BOLD))
        for tool in top_tools:
            label = f"{tool.server}:{tool.name}"
            if len(label) > 34:
                label = label[:31] + "..."
            bar_len = max(1, int(round((tool.tokens / max_tokens) * 20)))
            bar_str = "#" * bar_len
            bar_col = _RED if tool.tokens >= 1000 else (_YELLOW if tool.tokens >= 450 else _CYAN)
            lines.append(f"  {label:<34} {paint(bar_str, bar_col):<20} {tool.tokens:>6,} tok")

    # Findings
    if report.findings:
        lines.append("")
        crit = sum(1 for f in report.findings if f.severity == "critical")
        warn = sum(1 for f in report.findings if f.severity == "warning")
        info = sum(1 for f in report.findings if f.severity == "info")
        lines.append(
            paint("DIAGNOSTICS", _BOLD)
            + f"  ({paint(f'{crit} critical', _RED)}, {paint(f'{warn} warning', _YELLOW)}, {info} info)"
        )
        for finding in report.findings[:12]:
            sev_col = (
                _RED
                if finding.severity == "critical"
                else (_YELLOW if finding.severity == "warning" else _CYAN)
            )
            badge = paint(f"[{finding.severity.upper():<8}]", _BOLD + sev_col)
            target = f"{finding.server}/{finding.tool}" if finding.tool else finding.server
            lines.append(f"  {badge} {finding.code} ({target})")
            lines.append(f"             {finding.message}")
            if finding.suggestion:
                lines.append(paint(f"             -> {finding.suggestion}", _DIM))
        if len(report.findings) > 12:
            lines.append(
                paint(
                    f"  ... and {len(report.findings) - 12} more findings (use --format json for full list)",
                    _DIM,
                )
            )
    else:
        lines.append("")
        lines.append(paint("No issues found. Your MCP context budget looks lean!", _GREEN))

    # Actionable savings hint
    ok_servers = [s for s in report.servers if s.status == "ok" and s.total_tokens > 0]
    if len(ok_servers) >= 2 and report.total_tokens >= 2000:
        heaviest = ok_servers[:2]
        savings = sum(s.total_tokens for s in heaviest)
        names = ", ".join(s.name for s in heaviest)
        lines.append("")
        lines.append(
            paint("QUICK WIN: ", _BOLD + _GREEN)
            + f"Disabling or scoping [{names}] when idle reclaims {savings:,} tokens/turn "
            + f"({(savings / report.context_window) * 100.0:.1f}% of context)."
        )

    return "\n".join(lines)


def _format_server_row(server: ServerReport, *, paint, grade_color) -> str:
    name = server.name if len(server.name) <= 22 else server.name[:19] + "..."
    latency = f"{server.latency_ms:.0f}ms" if server.latency_ms is not None else "-"
    grade_str = paint(f"{server.grade:>6}", _BOLD + grade_color(server.grade))
    return (
        f"{name:<22} {server.status:<8} {server.tool_count:>6} "
        f"{server.total_tokens:>9,} {server.percent_of_window:>7.2f}% {latency:>9} {grade_str}"
    )


def _top_tools(report: AuditReport, top_n: int) -> list[ToolReport]:
    all_tools = [tool for server in report.servers for tool in server.tools]
    all_tools.sort(key=lambda t: t.tokens, reverse=True)
    return all_tools[: max(0, top_n)]


def _progress_bar(percent: float, *, width: int = 28) -> str:
    clamped = max(0.0, min(100.0, percent))
    filled = int(round((clamped / 100.0) * width))
    if clamped > 0 and filled == 0:
        filled = 1
    return "#" * filled + "-" * (width - filled)
