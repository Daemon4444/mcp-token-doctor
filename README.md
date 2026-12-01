# mcp-token-doctor

[![CI](https://github.com/Daemon4444/mcp-token-doctor/actions/workflows/ci.yml/badge.svg)](https://github.com/Daemon4444/mcp-token-doctor/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

> **Find out which MCP servers are silently eating your LLM context window, slowing down startup, or leaking hardcoded secrets — in one zero-dependency CLI command.**

[English](README.md) · [简体中文](README_zh.md)

<p align="center">
  <img src="assets/demo.svg" alt="mcp-token-doctor terminal output demo" width="840" />
</p>

---

## Why?

Connecting 5–10 MCP servers in **Claude Code**, **Cursor**, **Windsurf**, **Claude Desktop**, or **VS Code** feels great — until every single turn secretly burns **10,000–30,000+ input tokens** on bloated JSON tool schemas, degrades tool-calling accuracy, or exposes raw API keys in `.mcp.json`.

`mcp-token-doctor` auto-discovers your local MCP configs, queries each server's `tools/list` (or analyzes an offline schema snapshot), and gives you an actionable token & hygiene report in seconds.

- **Zero runtime dependencies** — pure Python 3.10+ stdlib (automatically uses `tiktoken` if installed, otherwise uses a JSON-calibrated BPE estimator).
- **Auto-discovers client configs** — Claude Desktop, Claude Code (`~/.claude.json`, `.mcp.json`), Cursor, Windsurf, and VS Code.
- **Live & offline modes** — inspect real `stdio` / `http` MCP servers, run `--static-only` without spawning processes, or pass `--schema-file` in CI.
- **CI budget gates** — fail pull requests with `--fail-over <tokens>` or `--fail-on-critical`, and export `--format markdown` or `--format json`.

---

## Quick Start

Run directly with [`uvx`](https://docs.astral.sh/uv/) (no installation required):

```bash
# Instant preview with a realistic multi-server dataset
uvx --from git+https://github.com/Daemon4444/mcp-token-doctor mcp-token-doctor --demo

# Auto-discover and audit your local MCP configs
uvx --from git+https://github.com/Daemon4444/mcp-token-doctor mcp-token-doctor

# Static security & hygiene check only (does not start any MCP server)
uvx --from git+https://github.com/Daemon4444/mcp-token-doctor mcp-token-doctor --static-only
```

Or install locally:

```bash
pip install git+https://github.com/Daemon4444/mcp-token-doctor
# Optional: exact OpenAI/Anthropic BPE counts via tiktoken
pip install "mcp-token-doctor[tiktoken] @ git+https://github.com/Daemon4444/mcp-token-doctor"
```

---

## Diagnostic Rules

| Code | Severity | What it catches |
| --- | --- | --- |
| `HARDCODED_SECRET` | `critical` | Raw API keys / tokens (`sk-`, `ghp_`, `xoxb-`, `AIza`, `AKIA`, etc.) stored in `env`, `headers`, or CLI `args` |
| `INSECURE_HTTP_URL` | `critical` | Non-localhost remote MCP server using plaintext `http://` |
| `BLOAT_TOOL_TOKENS` | `critical` / `warning` | Single tool schema exceeding 450 (`warning`) or 1,000 (`critical`) tokens |
| `BLOAT_DESCRIPTION` | `warning` | Tool description longer than 350 characters |
| `DEEP_SCHEMA_NESTING` | `warning` | Input JSON Schema nested 5+ levels deep |
| `TOO_MANY_TOOLS` | `warning` | Single server exposing > 20 tools |
| `TOTAL_TOOL_OVERLOAD` | `warning` | Workspace exposing > 40 active tools across all servers |
| `DUPLICATE_TOOL_NAME` | `warning` | Same tool name advertised by multiple MCP servers |
| `SLOW_STARTUP` | `warning` | Server `initialize` + `tools/list` taking > 3 seconds |
| `MISSING_DESCRIPTION` | `info` | Tool missing a description (hurts LLM tool selection) |

---

## CI / GitHub Actions Usage

Enforce a token budget and block leaked secrets on every pull request:

```bash
# Check project .mcp.json for leaked secrets without spawning servers
mcp-token-doctor --config .mcp.json --static-only --fail-on-critical

# Gate an MCP server's exported tool schema against a 4,000-token budget
mcp-token-doctor --schema-file tools-snapshot.json --fail-over 4000 --format markdown
```

Exit codes:
- `0` — Audit succeeded within configured budgets
- `1` — Configuration / input error
- `2` — Budget exceeded (`--fail-over`) or critical finding detected (`--fail-on-critical`)

---

## License

MIT © [Daemon4444](https://github.com/Daemon4444)
