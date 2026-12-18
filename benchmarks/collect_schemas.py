"""Capture live ``tools/list`` schemas from the 20 pinned MCP servers in ``manifest.json``.

Requires Node.js (``npx``) and ``uvx`` with network access to npm/PyPI.
Outputs a single offline snapshot compatible with ``mcp-token-doctor --schema-file``.
"""

from __future__ import annotations

import argparse
import json
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "src"))

from mcp_token_doctor.client import inspect_server  # noqa: E402
from mcp_token_doctor.models import ServerConfig  # noqa: E402

BENCH_DIR = Path(__file__).resolve().parent
DEFAULT_MANIFEST = BENCH_DIR / "manifest.json"
DEFAULT_OUTPUT = BENCH_DIR / "fixtures" / "mcp-20-schemas-2026-12.json"


def _inspect_one(
    entry: dict[str, Any], timeout: float
) -> tuple[str, list[dict[str, Any]], str | None]:
    cfg = ServerConfig(
        name=str(entry["id"]),
        source_path=str(DEFAULT_MANIFEST.name),
        client="Benchmark",
        transport="stdio",
        command=str(entry["command"]),
        args=tuple(str(a) for a in entry.get("args", [])),
        env={str(k): str(v) for k, v in (entry.get("env") or {}).items()},
    )
    res = inspect_server(cfg, timeout_seconds=timeout)
    if res.error is not None or not res.tools:
        return cfg.name, [], res.error or "0 tools returned"

    tools_payload: list[dict[str, Any]] = []
    for tool in res.tools:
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
        tools_payload.append(item)
    return cfg.name, tools_payload, None


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Capture real tools/list schemas for benchmark servers."
    )
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--timeout", type=float, default=60.0)
    parser.add_argument("--workers", type=int, default=4)
    args = parser.parse_args()

    manifest: list[dict[str, Any]] = json.loads(args.manifest.read_text(encoding="utf-8"))
    captured: dict[str, list[dict[str, Any]]] = {}
    failures: list[tuple[str, str]] = []

    with ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
        futs = {pool.submit(_inspect_one, entry, args.timeout): entry["id"] for entry in manifest}
        for fut in as_completed(futs):
            sid, tools, err = fut.result()
            if err is not None:
                failures.append((sid, err))
                print(f"[FAIL] {sid}: {err}", file=sys.stderr, flush=True)
            else:
                captured[sid] = tools
                print(f"[ OK ] {sid}: {len(tools)} tools", flush=True)

    if failures:
        print(f"\nFailed to capture {len(failures)} server(s).", file=sys.stderr)
        return 1

    ordered_servers = {entry["id"]: {"tools": captured[entry["id"]]} for entry in manifest}
    snapshot = {
        "captured_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source": "Live MCP JSON-RPC 2.0 initialize + tools/list capture via mcp-token-doctor",
        "servers": ordered_servers,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(snapshot, separators=(",", ":"), ensure_ascii=False) + "\n", encoding="utf-8"
    )
    print(f"\nWrote {len(ordered_servers)} servers to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
