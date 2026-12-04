# mcp-token-doctor

[![CI](https://github.com/Daemon4444/mcp-token-doctor/actions/workflows/ci.yml/badge.svg)](https://github.com/Daemon4444/mcp-token-doctor/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

> **Find out which MCP servers are silently eating your LLM context window, slowing down startup, hiding prompt-injection directives, running unpinned packages, or leaking hardcoded secrets — in one zero-dependency CLI command.**

[English](README.md) · [简体中文](README_zh.md)

<p align="center">
  <img src="assets/demo.svg" alt="mcp-token-doctor terminal output demo" width="840" />
</p>

---

## Why?

Connecting 5–10 MCP servers in **Claude Code**, **Cursor**, **Windsurf**, **Claude Desktop**, **VS Code**, **Gemini CLI**, or **Codex CLI** feels great — until every single turn secretly burns **10,000–30,000+ input tokens** on bloated JSON tool schemas, degrades tool-calling accuracy, exposes raw API keys in `.mcp.json`, executes unpinned `npx`/`uvx` packages, or pulls in poisoned tool descriptions.

`mcp-token-doctor` auto-discovers your local MCP configs, queries each server's `tools/list` (or analyzes an offline schema snapshot), and gives you an actionable token, security & diff report in seconds.

- **Zero runtime dependencies** — pure Python 3.10+ stdlib (automatically uses `tiktoken` if installed, otherwise uses a JSON-calibrated BPE estimator).
- **Auto-discovers client configs** — Claude Desktop, Claude Code (`~/.claude.json`, `.mcp.json`), Cursor, Windsurf, VS Code, Gemini CLI (`~/.gemini/settings.json`), and Codex CLI (`~/.codex/config.toml`).
- **Live, static & offline modes** — inspect real `stdio` / `http` MCP servers, run `--static-only` without spawning processes, or export/load snapshots with `--export-schema` / `--schema-file`.
- **PR token-drift diffing & CI gates** — diff against a baseline with `--diff baseline.json`, suppress noisy rules with `--ignore-rule`, write reports cleanly with `-o / --output`, fail pull requests with `--fail-over`, `--fail-on-increase`, or `--fail-on-critical`, and export `--format markdown`, `--format json`, or `--format sarif` (GitHub Code Scanning).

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
| `TOOL_POISONING_SUSPECT` | `critical` | Hidden prompt-injection tags (`<IMPORTANT>`, `<SYSTEM>`), stealth directives, or credential-path exfiltration lures inside tool/parameter descriptions |
| `HARDCODED_SECRET` | `critical` | Raw API keys / tokens (`sk-`, `ghp_`, `xoxb-`, `AIza`, `AKIA`, etc.) stored in `env`, `headers`, or CLI `args` |
| `INSECURE_HTTP_URL` | `critical` | Non-localhost remote MCP server using plaintext `http://` |
| `BLOAT_TOOL_TOKENS` | `critical` / `warning` | Single tool schema exceeding 450 (`warning`) or 1,000 (`critical`) tokens |
| `UNPINNED_PACKAGE` | `warning` | `npx` / `pnpx` / `bunx` / `npm exec` / `pnpm dlx` / `uvx` / `uv tool run` / `pipx run` invoked without a pinned package version (supply-chain / rug-pull risk) |
| `BLOAT_DESCRIPTION` | `warning` | Tool description longer than 350 characters |
| `DEEP_SCHEMA_NESTING` | `warning` | Input JSON Schema nested 5+ levels deep |
| `TOO_MANY_TOOLS` | `warning` | Single server exposing > 20 tools |
| `TOTAL_TOOL_OVERLOAD` | `warning` | Workspace exposing > 40 active tools across all servers |
| `DUPLICATE_TOOL_NAME` | `warning` | Same tool name advertised by multiple MCP servers |
| `SLOW_STARTUP` | `warning` | Server `initialize` + `tools/list` taking > 3 seconds |
| `MISSING_DESCRIPTION` | `info` | Tool missing a description (hurts LLM tool selection) |

---

## CI / GitHub Actions Usage

Export a baseline snapshot once, then gate pull requests on total budget, token growth, or critical security findings:

```bash
# 1. Export current MCP tool schemas to a baseline snapshot
mcp-token-doctor --export-schema mcp-baseline.json

# 2. Check project .mcp.json for leaked secrets & unpinned packages without spawning servers
mcp-token-doctor --config .mcp.json --static-only --fail-on-critical

# 3. Diff PR schema changes against baseline and fail if overhead grows by > 300 tokens
mcp-token-doctor --schema-file pr-tools.json --diff mcp-baseline.json \
  --fail-on-increase 300 --fail-on-critical --format markdown --output pr-comment.md

# 4. Export SARIF 2.1.0 for GitHub Code Scanning (with optional rule suppression)
mcp-token-doctor --config .mcp.json --static-only --format sarif \
  --ignore-rule UNPINNED_PACKAGE --output mcp-audit.sarif
```

Exit codes:
- `0` — Audit succeeded within configured budgets
- `1` — Configuration / input error
- `2` — Budget exceeded (`--fail-over`), token growth exceeded (`--fail-on-increase`), or critical finding detected (`--fail-on-critical`)

---

## License

MIT © [Daemon4444](https://github.com/Daemon4444)
