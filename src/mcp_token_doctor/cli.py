"""Command-line entry point for ``mcp-token-doctor``."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Collection, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from typing import TypeVar

from mcp_token_doctor import __version__
from mcp_token_doctor.analyzer import analyze_audit, build_drift_findings, compute_diff
from mcp_token_doctor.client import inspect_server
from mcp_token_doctor.demo import build_demo_entries
from mcp_token_doctor.discovery import (
    discover_configs,
    export_schema_snapshot,
    load_baseline,
    load_schema_snapshot,
)
from mcp_token_doctor.models import ServerConfig, ToolDefinition
from mcp_token_doctor.policy import AuditPolicy, discover_policy, load_policy_file
from mcp_token_doctor.reporter import (
    render_json,
    render_markdown,
    render_rules_json,
    render_rules_table,
    render_sarif,
    render_terminal,
    should_use_color,
)
from mcp_token_doctor.tokenizer import TokenCounter

_T = TypeVar("_T")

DEFAULT_CONTEXT_WINDOW = 200_000
DEFAULT_TIMEOUT = 10.0
DEFAULT_TOP = 8


def _merge_unique(primary: Sequence[str], extra: Sequence[str]) -> tuple[str, ...]:
    merged: list[str] = []
    seen: set[str] = set()
    for raw in (*primary, *extra):
        val = raw.strip()
        key = val.lower()
        if val and key not in seen:
            seen.add(key)
            merged.append(val)
    return tuple(merged)


def _filter_servers(
    items: list[_T],
    *,
    name_of,
    include: Collection[str],
    exclude: Collection[str],
) -> list[_T]:
    include_set = frozenset(name.strip().lower() for name in include if name.strip())
    exclude_set = frozenset(name.strip().lower() for name in exclude if name.strip())
    filtered: list[_T] = []
    for item in items:
        server_name = name_of(item).strip().lower()
        if include_set and server_name not in include_set:
            continue
        if server_name in exclude_set:
            continue
        filtered.append(item)
    return filtered


def _filter_clients(
    items: list[_T],
    *,
    client_of,
    include_clients: Collection[str],
) -> list[_T]:
    client_needles = tuple(name.strip().lower() for name in include_clients if name.strip())
    if not client_needles:
        return items
    filtered: list[_T] = []
    for item in items:
        client_name = client_of(item).strip().lower()
        if any(needle in client_name for needle in client_needles):
            filtered.append(item)
    return filtered


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcp-token-doctor",
        description=(
            "Diagnose MCP server context token bloat, tool poisoning, rug-pull schema drift, "
            "startup latency, and hardcoded config secrets."
        ),
    )
    parser.add_argument(
        "paths",
        nargs="*",
        type=Path,
        help="Optional MCP config file or project directory path(s) (shorthand for --config; compatible with pre-commit).",
    )
    parser.add_argument(
        "-c",
        "--config",
        action="append",
        type=Path,
        help="Path to an MCP config JSON/TOML file or project directory (repeatable). Defaults to auto-discovery.",
    )
    parser.add_argument(
        "--policy",
        type=Path,
        default=None,
        help=(
            "Path to a project policy file (.mcp-token-doctor.toml, .mcp-token-doctor.json, "
            "or pyproject.toml [tool.mcp-token-doctor]). Auto-discovered in cwd by default."
        ),
    )
    parser.add_argument(
        "--no-policy",
        action="store_true",
        help="Ignore auto-discovered project policy files in the current working directory.",
    )
    parser.add_argument(
        "--schema-file",
        type=Path,
        help="Analyze an offline JSON snapshot of MCP tool definitions without spawning servers.",
    )
    parser.add_argument(
        "--export-schema",
        type=Path,
        help="Write inspected tool definitions to a JSON snapshot file for offline CI checks or diffing.",
    )
    parser.add_argument(
        "--diff",
        type=Path,
        help="Compare tokens and canonical tool schema hashes against a baseline snapshot or JSON report.",
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Run against a built-in realistic multi-server dataset to preview the report.",
    )
    parser.add_argument(
        "--static-only",
        action="store_true",
        help="Audit config files for secrets, insecure URLs, and unpinned packages without starting MCP servers.",
    )
    parser.add_argument(
        "--client",
        action="append",
        metavar="NAME",
        help="Audit only matching MCP client name(s) (repeatable, case-insensitive substring, e.g. claude, cursor).",
    )
    parser.add_argument(
        "--server",
        action="append",
        metavar="NAME",
        help="Audit only matching MCP server name(s) (repeatable, case-insensitive).",
    )
    parser.add_argument(
        "--exclude-server",
        action="append",
        metavar="NAME",
        help="Skip matching MCP server name(s) (repeatable, case-insensitive).",
    )
    parser.add_argument(
        "--context-window",
        type=int,
        default=None,
        help=f"Target LLM context window size in tokens (default: policy or {DEFAULT_CONTEXT_WINDOW}).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=None,
        help=f"Per-server inspection timeout in seconds (default: policy or {DEFAULT_TIMEOUT}).",
    )
    parser.add_argument(
        "--top",
        type=int,
        default=None,
        help=f"Number of heaviest tools to display (default: policy or {DEFAULT_TOP}).",
    )
    parser.add_argument(
        "--format",
        choices=("terminal", "markdown", "json", "sarif"),
        default="terminal",
        help="Output format (default: terminal).",
    )
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=None,
        help="Write the formatted report to a file instead of stdout.",
    )
    parser.add_argument(
        "--markdown-summary",
        type=Path,
        default=None,
        help="Also write a Markdown summary report to a file (e.g. for CI job summaries alongside SARIF/JSON).",
    )
    parser.add_argument(
        "--ignore-rule",
        action="append",
        metavar="CODE",
        help="Diagnostic rule suppression (repeatable, case-insensitive; supports CODE, CODE@server, or CODE@server/tool).",
    )
    parser.add_argument(
        "--fail-over",
        type=int,
        default=None,
        help="Exit with code 2 if total MCP tool token overhead exceeds this threshold (for CI).",
    )
    parser.add_argument(
        "--fail-on-increase",
        type=int,
        default=None,
        help="Exit with code 2 if token usage increases by more than this many tokens vs --diff.",
    )
    parser.add_argument(
        "--fail-on-drift",
        action="store_true",
        help="Exit with code 2 if any tool was added, removed, or changed schema/description vs --diff.",
    )
    parser.add_argument(
        "--fail-on-critical",
        action="store_true",
        help="Exit with code 2 if any critical finding is detected (for CI).",
    )
    parser.add_argument(
        "--fail-on-warning",
        action="store_true",
        help="Exit with code 2 if any warning or critical finding is detected (e.g. UNPINNED_PACKAGE).",
    )
    parser.add_argument(
        "--list-rules",
        action="store_true",
        help="Print all diagnostic rule codes, severities, and descriptions (supports --format json) and exit.",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI colors in terminal output.",
    )
    parser.add_argument(
        "-v",
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list_rules:
        print(render_rules_json() if args.format == "json" else render_rules_table())
        return 0

    if args.policy is not None and args.no_policy:
        parser.error("--policy and --no-policy cannot be used together")

    try:
        if args.no_policy:
            policy = AuditPolicy()
        elif args.policy is not None:
            policy = load_policy_file(args.policy)
        else:
            policy = discover_policy()
    except Exception as exc:
        print(f"Error loading policy file: {exc}", file=sys.stderr)
        return 1

    context_window = (
        args.context_window
        if args.context_window is not None
        else (
            policy.context_window if policy.context_window is not None else DEFAULT_CONTEXT_WINDOW
        )
    )
    timeout = (
        args.timeout
        if args.timeout is not None
        else (policy.timeout if policy.timeout is not None else DEFAULT_TIMEOUT)
    )
    top = (
        args.top
        if args.top is not None
        else (policy.top if policy.top is not None else DEFAULT_TOP)
    )

    if context_window <= 0:
        parser.error("--context-window must be a positive integer")
    if timeout <= 0:
        parser.error("--timeout must be a positive number")
    if top <= 0:
        parser.error("--top must be a positive integer")
    if args.fail_on_increase is not None:
        if args.diff is None:
            parser.error("--fail-on-increase requires --diff <baseline.json>")
        if args.fail_on_increase < 0:
            parser.error("--fail-on-increase must be a non-negative integer")
    if args.fail_on_drift and args.diff is None:
        parser.error("--fail-on-drift requires --diff <baseline.json>")

    include_clients: tuple[str, ...] = tuple(args.client) if args.client else policy.clients
    include_servers: tuple[str, ...] = tuple(args.server) if args.server else policy.servers
    exclude_servers = _merge_unique(policy.exclude_servers, args.exclude_server or ())
    ignored_rules = _merge_unique(policy.all_ignore_rules(), args.ignore_rule or ())
    fail_over = args.fail_over if args.fail_over is not None else policy.fail_over
    fail_on_increase = (
        args.fail_on_increase if args.fail_on_increase is not None else policy.fail_on_increase
    )
    fail_on_drift = bool(args.fail_on_drift or policy.fail_on_drift)
    fail_on_critical = bool(args.fail_on_critical or policy.fail_on_critical)
    fail_on_warning = bool(args.fail_on_warning or policy.fail_on_warning)

    entries: list[tuple[ServerConfig, list[ToolDefinition], float | None, str | None, bool]] = []

    if args.demo:
        entries = _filter_clients(
            build_demo_entries(),
            client_of=lambda item: item[0].client,
            include_clients=include_clients,
        )
        entries = _filter_servers(
            entries,
            name_of=lambda item: item[0].name,
            include=include_servers,
            exclude=exclude_servers,
        )
        if not entries:
            print(
                "No MCP servers matched the --client/--server/--exclude-server filter.",
                file=sys.stderr,
            )
            return 1
    elif args.schema_file is not None:
        try:
            snapshots = load_schema_snapshot(args.schema_file.expanduser())
        except Exception as exc:
            print(f"Error loading schema file {args.schema_file}: {exc}", file=sys.stderr)
            return 1
        snapshots = _filter_clients(
            snapshots,
            client_of=lambda item: item[0].client,
            include_clients=include_clients,
        )
        snapshots = _filter_servers(
            snapshots,
            name_of=lambda item: item[0].name,
            include=include_servers,
            exclude=exclude_servers,
        )
        if not snapshots:
            print(
                "No MCP servers matched the --client/--server/--exclude-server filter.",
                file=sys.stderr,
            )
            return 1
        entries = [(cfg, tools, None, None, False) for cfg, tools in snapshots]
    else:
        explicit_configs = [*(args.config or ()), *(args.paths or ())]
        servers, parse_warnings = discover_configs(explicit_configs or None)
        for warning in parse_warnings:
            print(f"Warning: {warning}", file=sys.stderr)
        if not servers:
            print(
                "No MCP servers found in standard client configs. "
                "Pass --config <path>, --schema-file <path>, or try --demo.",
                file=sys.stderr,
            )
            return 1

        servers = _filter_clients(
            servers,
            client_of=lambda cfg: cfg.client,
            include_clients=include_clients,
        )
        servers = _filter_servers(
            servers,
            name_of=lambda cfg: cfg.name,
            include=include_servers,
            exclude=exclude_servers,
        )
        if not servers:
            print(
                "No MCP servers matched the --client/--server/--exclude-server filter.",
                file=sys.stderr,
            )
            return 1

        if args.static_only:
            entries = [(cfg, [], None, None, True) for cfg in servers]
        else:

            def _run_one(cfg: ServerConfig):
                res = inspect_server(cfg, timeout_seconds=timeout)
                return (cfg, res.tools, res.latency_ms, res.error, False)

            max_workers = min(8, max(1, len(servers)))
            with ThreadPoolExecutor(max_workers=max_workers) as pool:
                entries = list(pool.map(_run_one, servers))

    if args.export_schema is not None:
        try:
            export_schema_snapshot(entries, args.export_schema.expanduser())
        except Exception as exc:
            print(
                f"Error exporting schema snapshot to {args.export_schema}: {exc}", file=sys.stderr
            )
            return 1

    counter = TokenCounter()
    report = analyze_audit(
        entries,
        counter=counter,
        context_window=context_window,
        ignored_rules=ignored_rules,
    )

    if args.diff is not None:
        baseline_path = args.diff.expanduser()
        try:
            baseline = load_baseline(
                baseline_path, counter=counter, include_clients=include_clients
            )
        except Exception as exc:
            print(f"Error loading baseline {args.diff}: {exc}", file=sys.stderr)
            return 1
        if include_servers or exclude_servers:
            baseline = dict(
                _filter_servers(
                    list(baseline.items()),
                    name_of=lambda item: item[0][0],
                    include=include_servers,
                    exclude=exclude_servers,
                )
            )
        diff = compute_diff(report, baseline, baseline_source=str(args.diff))
        drift_findings = build_drift_findings(diff, ignored_rules=ignored_rules)
        if drift_findings:
            severity_rank = {"critical": 0, "warning": 1, "info": 2}
            merged_findings = sorted(
                [*report.findings, *drift_findings],
                key=lambda item: (severity_rank[item.severity], item.server, item.code),
            )
            report = replace(report, diff=diff, findings=tuple(merged_findings))
        else:
            report = replace(report, diff=diff)

    if args.format == "json":
        rendered = render_json(report)
    elif args.format == "sarif":
        rendered = render_sarif(report)
    elif args.format == "markdown":
        rendered = render_markdown(report, top_n=top)
    else:
        use_color = False if args.output is not None else should_use_color(no_color=args.no_color)
        rendered = render_terminal(report, top_n=top, color=use_color)

    if args.output is not None:
        output_path = args.output.expanduser()
        try:
            output_path.parent.mkdir(parents=True, exist_ok=True)
            output_path.write_text(rendered + "\n", encoding="utf-8")
        except Exception as exc:
            print(f"Error writing output file {args.output}: {exc}", file=sys.stderr)
            return 1
    else:
        print(rendered)

    if args.markdown_summary is not None:
        summary_path = args.markdown_summary.expanduser()
        try:
            summary_path.parent.mkdir(parents=True, exist_ok=True)
            summary_text = (
                rendered if args.format == "markdown" else render_markdown(report, top_n=top)
            )
            summary_path.write_text(summary_text + "\n", encoding="utf-8")
        except Exception as exc:
            print(
                f"Error writing markdown summary to {args.markdown_summary}: {exc}",
                file=sys.stderr,
            )
            return 1

    if fail_over is not None and report.total_tokens > fail_over:
        return 2
    if (
        fail_on_increase is not None
        and report.diff is not None
        and report.diff.delta_tokens > fail_on_increase
    ):
        return 2
    if fail_on_drift and report.diff is not None and report.diff.drifted_tools > 0:
        return 2
    if fail_on_critical and any(f.severity == "critical" for f in report.findings):
        return 2
    if fail_on_warning and any(f.severity in {"critical", "warning"} for f in report.findings):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
