# mcp-token-doctor

[![CI](https://github.com/Daemon4444/mcp-token-doctor/actions/workflows/ci.yml/badge.svg)](https://github.com/Daemon4444/mcp-token-doctor/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

> **Find out which MCP servers are silently eating your LLM context window, slowing down startup, or leaking hardcoded secrets — in one zero-dependency CLI command.**

[English](README.md) · [简体中文](README_zh.md)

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

## Sample Output

```text
mcp-token-doctor  ·  GRADE C
========================================================================
Context Overhead : 8,310 tokens (4.15% of 200,000 window)
Window Usage     : [#---------------------------]  Active Tools: 27
Tokenizer        : heuristic-bpe

SERVERS
SERVER                 STATUS    TOOLS    TOKENS   WINDOW   LATENCY  GRADE
------------------------------------------------------------------------
github                 ok           22     7,571    3.79%    3850ms      D
playwright             ok            3       576    0.29%    1920ms      B
internal-docs          ok            2       163    0.08%     240ms      A

TOP 8 TOKEN HOGS
  playwright:browser_run_workflow    ####################    433 tok
  github:github_create_pull_reque... ################        349 tok
  github:github_update_pull_reque... ################        349 tok
  github:github_get_pull_request_... ################        348 tok
  github:github_create_or_update_... ################        347 tok
  github:github_get_pull_request_... ################        347 tok
  github:github_search_repositories  ################        345 tok
  github:github_add_issue_comment    ################        345 tok

DIAGNOSTICS  (2 critical, 5 warning, 1 info)
  [CRITICAL] HARDCODED_SECRET (github)
             Possible hardcoded secret in env 'GITHUB_PERSONAL_ACCESS_TOKEN' (GitHub personal access token) inside ~/.cursor/mcp.json.
             -> Reference an environment variable instead of storing raw credentials in MCP JSON.
  [CRITICAL] INSECURE_HTTP_URL (internal-docs)
             Remote MCP endpoint uses plaintext HTTP: http://mcp.internal.example.com/sse
             -> Switch the server URL to HTTPS to protect prompts, tool arguments, and headers.
  [WARNING ] SLOW_STARTUP (github)
             Initialization + tools/list took 3.85s.
             -> Pre-install the server binary instead of running cold npx/uvx downloads.
  [WARNING ] TOO_MANY_TOOLS (github)
             Exposes 22 tools (7,571 tokens).
             -> Enable only needed toolsets/scopes or disable this server when idle.
  [WARNING ] BLOAT_DESCRIPTION (playwright/browser_run_workflow)
             Tool description is 747 chars (recommended <= 350).
             -> Move long usage manuals out of tool descriptions into MCP resources or docs.
  [WARNING ] DEEP_SCHEMA_NESTING (playwright/browser_run_workflow)
             Input JSON Schema nesting depth is 6 (recommended < 5).
             -> Flatten nested objects or avoid deep anyOf/oneOf unions.
  [WARNING ] DUPLICATE_TOOL_NAME (playwright, internal-docs/search_docs)
             Tool 'search_docs' is defined by multiple servers: playwright, internal-docs.
             -> Namespace tool names or disable overlapping servers to prevent routing ambiguity.
  [INFO    ] MISSING_DESCRIPTION (internal-docs/search_docs)
             Tool has an empty description, reducing LLM routing accuracy.
             -> Add a concise 1-sentence description stating when to call this tool.

QUICK WIN: Disabling or scoping [github, playwright] when idle reclaims 8,147 tokens/turn (4.1% of context).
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
