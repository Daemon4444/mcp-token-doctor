"""Format ``AuditReport`` into crisp Terminal, Markdown, or JSON outputs."""

from __future__ import annotations

import json
import os
import sys

from mcp_token_doctor.models import AuditReport, ServerReport, ToolReport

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
                lines.append(
                    f"| `{change.status}` | `{change.server}` | `{change.tool}` | "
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
        lines.append(
            f"  Tokens : {diff.before_total_tokens:,} -> {diff.after_total_tokens:,} "
            f"({paint(f'{diff.delta_tokens:+,} tok{pct_suffix}', _BOLD + delta_col)})  "
            f"Tools: {diff.before_total_tools} -> {diff.after_total_tools} ({diff.delta_tools:+d})"
        )
        for change in diff.changes[: max(1, top_n)]:
            tag_col = (
                _RED if change.delta_tokens > 0 else (_GREEN if change.delta_tokens < 0 else _DIM)
            )
            label = f"{change.server}:{change.tool}"
            if len(label) > 36:
                label = label[:33] + "..."
            lines.append(
                f"  {paint(f'[{change.status.upper():<7}]', tag_col)} {label:<36} "
                f"{change.before_tokens:>6,} -> {change.after_tokens:>6,} "
                f"({paint(f'{change.delta_tokens:+,}', tag_col)})"
            )
        if not diff.changes:
            lines.append(paint("  No per-tool token changes detected.", _DIM))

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
