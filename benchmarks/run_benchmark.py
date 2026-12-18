"""Run the reproducible 20-server MCP token bloat & hygiene benchmark offline.

Uses ``mcp-token-doctor`` directly against ``benchmarks/fixtures/mcp-20-schemas-2026-12.json``
and writes aggregated JSON, CSV, and Markdown outputs to ``benchmarks/results/``.

Run with exact BPE counts (recommended):
    uv run --with tiktoken python benchmarks/run_benchmark.py

Or zero-dependency heuristic-bpe mode:
    python3 benchmarks/run_benchmark.py
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "src"))

from mcp_token_doctor import __version__  # noqa: E402
from mcp_token_doctor.analyzer import analyze_audit  # noqa: E402
from mcp_token_doctor.discovery import load_schema_snapshot  # noqa: E402
from mcp_token_doctor.reporter import render_markdown  # noqa: E402
from mcp_token_doctor.tokenizer import TokenCounter  # noqa: E402

BENCH_DIR = Path(__file__).resolve().parent
DEFAULT_MANIFEST = BENCH_DIR / "manifest.json"
DEFAULT_FIXTURE = BENCH_DIR / "fixtures" / "mcp-20-schemas-2026-12.json"
DEFAULT_OUT_DIR = BENCH_DIR / "results"
CONTEXT_WINDOW = 200_000

STACK_PRESETS: list[dict[str, Any]] = [
    {
        "id": "full_stack_saas",
        "name": "Full-Stack SaaS Engineer (5 servers)",
        "servers": ["sentry", "atlassian", "notion", "supabase", "github"],
    },
    {
        "id": "research_growth",
        "name": "Research & Content Automation (5 servers)",
        "servers": ["firecrawl", "notion", "brave-search", "context7", "memory"],
    },
    {
        "id": "frontend_web",
        "name": "Frontend / Web App Dev (5 servers)",
        "servers": ["linear", "chrome-devtools", "playwright", "github", "filesystem"],
    },
    {
        "id": "minimalist_lean",
        "name": "Minimalist Lean Dev (5 servers)",
        "servers": ["github", "filesystem", "context7", "sequential-thinking", "postgres"],
    },
]


def _make_heuristic_counter() -> TokenCounter:
    counter = TokenCounter("o200k_base")
    counter._encoding = None
    counter.backend = "heuristic-bpe"
    return counter


def main() -> int:
    parser = argparse.ArgumentParser(description="Run offline 20-server MCP benchmark.")
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--fixture", type=Path, default=DEFAULT_FIXTURE)
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)
    parser.add_argument("--context-window", type=int, default=CONTEXT_WINDOW)
    args = parser.parse_args()

    manifest: list[dict[str, Any]] = json.loads(args.manifest.read_text(encoding="utf-8"))
    meta_by_id = {str(item["id"]): item for item in manifest}
    raw_snapshot = json.loads(args.fixture.read_text(encoding="utf-8"))
    captured_at = raw_snapshot.get("captured_at")

    loaded_entries = load_schema_snapshot(args.fixture)
    entry_by_id = {cfg.name: (cfg, tools) for cfg, tools in loaded_entries}

    primary_counter = TokenCounter("o200k_base")
    heuristic_counter = _make_heuristic_counter()
    has_tiktoken = primary_counter.backend.startswith("tiktoken:")

    server_rows: list[dict[str, Any]] = []
    all_audit_entries = []

    for item in manifest:
        sid = str(item["id"])
        cfg, tools = entry_by_id[sid]
        single_entry = [(cfg, tools, None, None, False)]
        all_audit_entries.append((cfg, tools, None, None, False))

        rep_primary = analyze_audit(
            single_entry, context_window=args.context_window, counter=primary_counter
        )
        rep_heur = analyze_audit(
            single_entry, context_window=args.context_window, counter=heuristic_counter
        )

        srv_p = rep_primary.servers[0]
        srv_h = rep_heur.servers[0]
        tool_count = len(srv_p.tools)
        avg_tokens = round(srv_p.total_tokens / tool_count, 1) if tool_count else 0.0
        avg_tokens_h = round(srv_h.total_tokens / tool_count, 1) if tool_count else 0.0
        pct_ctx = round(srv_p.total_tokens / args.context_window * 100, 2)
        pct_ctx_h = round(srv_h.total_tokens / args.context_window * 100, 2)

        finding_counts = Counter(f.code for f in rep_primary.findings)
        critical_count = sum(1 for f in rep_primary.findings if f.severity == "critical")
        warning_count = sum(1 for f in rep_primary.findings if f.severity == "warning")
        info_count = sum(1 for f in rep_primary.findings if f.severity == "info")

        heaviest = max(srv_p.tools, key=lambda t: t.tokens)
        max_depth = max((t.schema_depth for t in srv_p.tools), default=0)
        max_desc_chars = max((t.description_chars for t in srv_p.tools), default=0)
        total_schema_chars = sum(t.schema_chars for t in srv_p.tools)

        row: dict[str, Any] = {
            "id": sid,
            "display_name": item["display_name"],
            "package": f"{item['package']}@{item['version']}"
            if item["registry"] == "npm"
            else f"{item['package']}=={item['version']}",
            "registry": item["registry"],
            "repo": item["repo"],
            "category": item["category"],
            "tool_count": tool_count,
            "tokens_primary": srv_p.total_tokens,
            "avg_tokens_per_tool": avg_tokens,
            "pct_of_200k_context": pct_ctx,
            "tokens_o200k_base": srv_p.total_tokens if has_tiktoken else None,
            "tokens_heuristic_bpe": srv_h.total_tokens,
            "avg_tokens_heuristic_bpe": avg_tokens_h,
            "pct_of_200k_heuristic_bpe": pct_ctx_h,
            "grade": srv_p.grade,
            "critical_findings": critical_count,
            "warning_findings": warning_count,
            "info_findings": info_count,
            "bloat_tool_critical": sum(
                1
                for f in rep_primary.findings
                if f.code == "BLOAT_TOOL_TOKENS" and f.severity == "critical"
            ),
            "bloat_tool_warning": sum(
                1
                for f in rep_primary.findings
                if f.code == "BLOAT_TOOL_TOKENS" and f.severity == "warning"
            ),
            "bloat_description_count": finding_counts.get("BLOAT_DESCRIPTION", 0),
            "deep_schema_nesting_count": finding_counts.get("DEEP_SCHEMA_NESTING", 0),
            "too_many_tools": finding_counts.get("TOO_MANY_TOOLS", 0) > 0,
            "tool_poisoning_suspect": finding_counts.get("TOOL_POISONING_SUSPECT", 0),
            "max_schema_depth": max_depth,
            "max_description_chars": max_desc_chars,
            "total_schema_chars": total_schema_chars,
            "heaviest_tool_name": heaviest.name,
            "heaviest_tool_tokens": heaviest.tokens,
            "finding_codes": sorted(finding_counts.keys()),
        }
        server_rows.append(row)

    server_rows.sort(key=lambda r: r["tokens_primary"], reverse=True)
    for idx, row in enumerate(server_rows, start=1):
        row["rank"] = idx

    # Combined 20-server workspace audit (captures cross-server collisions)
    combined_primary = analyze_audit(
        all_audit_entries, context_window=args.context_window, counter=primary_counter
    )
    combined_heur = analyze_audit(
        all_audit_entries, context_window=args.context_window, counter=heuristic_counter
    )

    duplicate_collisions = [
        {
            "tool": f.tool,
            "servers": f.server,
            "message": f.message,
        }
        for f in combined_primary.findings
        if f.code == "DUPLICATE_TOOL_NAME"
    ]

    all_tools_ranked = sorted(
        (
            {
                "server": srv.name,
                "display_name": meta_by_id[srv.name]["display_name"],
                "tool": tool.name,
                "tokens": tool.tokens,
                "description_chars": tool.description_chars,
                "schema_chars": tool.schema_chars,
                "schema_depth": tool.schema_depth,
            }
            for srv in combined_primary.servers
            for tool in srv.tools
        ),
        key=lambda x: x["tokens"],
        reverse=True,
    )

    # 5-server realistic stack presets
    stacks_summary: list[dict[str, Any]] = []
    for preset in STACK_PRESETS:
        stack_entries = [
            (entry_by_id[sid][0], entry_by_id[sid][1], None, None, False)
            for sid in preset["servers"]
        ]
        s_rep_p = analyze_audit(
            stack_entries, context_window=args.context_window, counter=primary_counter
        )
        s_rep_h = analyze_audit(
            stack_entries, context_window=args.context_window, counter=heuristic_counter
        )
        dups = [f.tool for f in s_rep_p.findings if f.code == "DUPLICATE_TOOL_NAME"]
        stacks_summary.append(
            {
                "id": preset["id"],
                "name": preset["name"],
                "servers": preset["servers"],
                "total_tools": s_rep_p.total_tools,
                "tokens_primary": s_rep_p.total_tokens,
                "pct_of_200k_context": round(s_rep_p.total_tokens / args.context_window * 100, 2),
                "tokens_o200k_base": s_rep_p.total_tokens if has_tiktoken else None,
                "tokens_heuristic_bpe": s_rep_h.total_tokens,
                "pct_of_200k_heuristic_bpe": round(
                    s_rep_h.total_tokens / args.context_window * 100, 2
                ),
                "critical_findings": sum(1 for f in s_rep_p.findings if f.severity == "critical"),
                "warning_findings": sum(1 for f in s_rep_p.findings if f.severity == "warning"),
                "duplicate_tool_names": dups,
            }
        )

    findings_by_code = dict(sorted(Counter(f.code for f in combined_primary.findings).items()))

    dataset = {
        "benchmark": "20-popular-mcp-servers-2026-12",
        "captured_at": captured_at,
        "mcp_token_doctor_version": __version__,
        "primary_tokenizer": primary_counter.backend,
        "secondary_tokenizer": heuristic_counter.backend,
        "context_window": args.context_window,
        "reproduce_command": (
            "uv run --with tiktoken python benchmarks/run_benchmark.py"
            if has_tiktoken
            else "python3 benchmarks/run_benchmark.py"
        ),
        "cli_audit_command": "mcp-token-doctor --schema-file benchmarks/fixtures/mcp-20-schemas-2026-12.json",
        "summary": {
            "servers_audited": len(server_rows),
            "total_tools": combined_primary.total_tools,
            "total_tokens_primary": combined_primary.total_tokens,
            "total_pct_of_200k_context": round(
                combined_primary.total_tokens / args.context_window * 100, 2
            ),
            "total_tokens_o200k_base": combined_primary.total_tokens if has_tiktoken else None,
            "total_tokens_heuristic_bpe": combined_heur.total_tokens,
            "heaviest_server": server_rows[0]["id"],
            "lightest_server": server_rows[-1]["id"],
            "heaviest_to_lightest_ratio": round(
                server_rows[0]["tokens_primary"] / max(1, server_rows[-1]["tokens_primary"]), 1
            ),
            "grade_distribution": dict(sorted(Counter(r["grade"] for r in server_rows).items())),
            "findings_by_code": findings_by_code,
            "duplicate_tool_collisions": duplicate_collisions,
        },
        "five_server_stacks": stacks_summary,
        "top_15_heaviest_tools": all_tools_ranked[:15],
        "servers": server_rows,
    }

    args.out_dir.mkdir(parents=True, exist_ok=True)
    json_path = args.out_dir / "benchmark-20-mcps-2026-12.json"
    csv_path = args.out_dir / "benchmark-20-mcps-2026-12.csv"
    md_path = args.out_dir / "mcp-token-doctor-20-report.md"

    json_path.write_text(json.dumps(dataset, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    csv_fields = [
        "rank",
        "id",
        "display_name",
        "package",
        "category",
        "tool_count",
        "tokens_primary",
        "avg_tokens_per_tool",
        "pct_of_200k_context",
        "tokens_heuristic_bpe",
        "grade",
        "critical_findings",
        "warning_findings",
        "bloat_tool_critical",
        "bloat_tool_warning",
        "bloat_description_count",
        "deep_schema_nesting_count",
        "max_schema_depth",
        "heaviest_tool_name",
        "heaviest_tool_tokens",
        "finding_codes",
        "repo",
    ]
    with csv_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=csv_fields)
        writer.writeheader()
        for row in server_rows:
            flat = {k: row[k] for k in csv_fields}
            flat["finding_codes"] = ";".join(row["finding_codes"])
            writer.writerow(flat)

    md_path.write_text(render_markdown(combined_primary, top_n=15) + "\n", encoding="utf-8")

    print(
        f"Benchmark complete ({primary_counter.backend}): "
        f"{len(server_rows)} servers, {combined_primary.total_tools} tools, "
        f"{combined_primary.total_tokens:,} tokens ({dataset['summary']['total_pct_of_200k_context']}% of 200K)"
    )
    print(f"Wrote: {json_path}")
    print(f"Wrote: {csv_path}")
    print(f"Wrote: {md_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
