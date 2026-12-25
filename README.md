# mcp-token-doctor

[![CI](https://github.com/Daemon4444/mcp-token-doctor/actions/workflows/ci.yml/badge.svg)](https://github.com/Daemon4444/mcp-token-doctor/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

> **Find out which MCP servers are silently eating your LLM context window, slowing down startup, hiding prompt-injection directives, mutating tool schemas (rug-pulls), running unpinned packages/Docker images, or leaking hardcoded secrets — in one zero-dependency CLI command or GitHub Action.**

[English](README.md) · [简体中文](README_zh.md)

<p align="center">
  <img src="assets/demo.svg" alt="mcp-token-doctor terminal output demo" width="840" />
</p>

---

## Why?

Connecting 5–10 MCP servers in **Claude Code**, **Cursor**, **Windsurf**, **Claude Desktop**, **VS Code**, **Gemini CLI**, **Codex CLI**, or **OpenCode** feels great — until every single turn secretly burns **10,000–30,000+ input tokens** on bloated JSON tool schemas, degrades tool-calling accuracy, exposes raw API keys in `.mcp.json`, executes unpinned `npx`/`uvx`/`docker run` packages, or pulls in silently mutated / poisoned tool descriptions.

`mcp-token-doctor` auto-discovers your local MCP configs, queries each server's `tools/list` (or analyzes an offline schema snapshot), and gives you an actionable token, security & schema-integrity report in seconds.

- **Zero runtime dependencies & cross-platform** — pure Python 3.10+ stdlib on macOS, Linux, and Windows (automatically uses `tiktoken` if installed, otherwise uses a JSON-calibrated BPE estimator).
- **Auto-discovers client configs** — Claude Desktop, Claude Code (`~/.claude.json`, `.mcp.json`), Cursor, Windsurf, VS Code & VS Code Insiders (workspace & user `mcp.json`), Gemini CLI (`~/.gemini/settings.json`, including `httpUrl`), Codex CLI (`~/.codex/config.toml` & `.codex/config.toml`), OpenCode (`opencode.json`, including `{env:VAR}` placeholders), Zed (`context_servers`), Kiro (`~/.kiro/settings/mcp.json`), Amazon Q CLI (`~/.aws/amazonq/mcp.json` & `.amazonq/mcp.json`), Antigravity (`~/.gemini/antigravity/mcp_config.json`), Cline, Roo Code, and GitHub Copilot CLI (`~/.copilot/mcp-config.json`), plus `--config <dir>` project directory scanning.
- **Live, static, filtered & offline modes** — inspect real `stdio` / Streamable `http` (streaming SSE & `MCP-Protocol-Version`) MCP servers, scope runs with `--client`, `--server`, and `--exclude-server`, run `--static-only` without spawning processes, or export/load snapshots with `--export-schema` / `--schema-file`.
- **Rug-pull schema drift detection, project policies & CI gates** — hashes every tool's canonical definition (SHA-256, including MCP 2025 `title` / `annotations` / `outputSchema`) to catch even 0-token-delta mutations as `SCHEMA_DRIFT` findings (exported into SARIF 2.1.0 & gated via `--diff lock.json --fail-on-drift`), supports shared project policy files (`.mcp-token-doctor.toml`, `.mcp-token-doctor.json`, or `pyproject.toml` `[tool.mcp-token-doctor]`), writes reports with `-o / --output` and `--markdown-summary`, and ships a ready-to-use **GitHub Action** with optional `$GITHUB_STEP_SUMMARY`.

---

## Quick Start

Run directly with [`uvx`](https://docs.astral.sh/uv/) (no installation required):

```bash
# Instant preview with a realistic multi-server dataset
uvx --from git+https://github.com/Daemon4444/mcp-token-doctor mcp-token-doctor --demo

# Auto-discover and audit your local MCP configs (or focus on one client/server)
uvx --from git+https://github.com/Daemon4444/mcp-token-doctor mcp-token-doctor
uvx --from git+https://github.com/Daemon4444/mcp-token-doctor mcp-token-doctor --client claude
uvx --from git+https://github.com/Daemon4444/mcp-token-doctor mcp-token-doctor --server github --server postgres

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

## 20 Popular MCP Servers Benchmark (Dec 2026)

We captured live `tools/list` schemas from **20 widely used MCP servers (649 tools)** and audited them with `mcp-token-doctor` (`tiktoken:o200k_base`, 200K context window):

- **705.6x spread**: `@sentry/mcp-server@4.8.0` burns **34,572 tokens** (79 tools, **17.29%** of a 200K window) while `@modelcontextprotocol/server-postgres@0.6.2` takes **49 tokens** (1 tool).
- **5-server opening tax**: A realistic SaaS stack (`sentry` + `atlassian` + `notion` + `supabase` + `github`) consumes **88,698 tokens (44.35% of 200K)** across 264 tools **plus 5 duplicate tool name collisions** (`search_issues`, `update_issue`, `create_project`, `search_docs`, `create_branch`) before you type a single character.
- **Single-tool extremes**: `mongodb/explain` alone costs **2,980 tokens** (nesting depth 11); `firecrawl/firecrawl_search` costs **2,220 tokens**.

See the full 20-server leaderboard, raw fixtures, CSV/JSON datasets, and one-command reproduction instructions in [`benchmarks/README.md`](benchmarks/README.md).

---

## Diagnostic Rules

| Code | Severity | What it catches |
| --- | --- | --- |
| `TOOL_POISONING_SUSPECT` | `critical` | Hidden prompt-injection tags (`<IMPORTANT>`, `<SYSTEM>`), invisible Unicode tag / BiDi / zero-width smuggling, cross-tool hijacking directives, stealth directives, or credential-path exfiltration lures inside tool `name`, `description`, `title`, `annotations.title`, and `inputSchema`/`outputSchema` property names and `description`/`title`/`default`/`const`/`examples`/`enum` |
| `HARDCODED_SECRET` | `critical` | Raw API keys / tokens (`sk-`, `ghp_`, `xoxb-`, `AIza`, `AKIA`, `hf_`, `glpat-`, `sk_live_`, `lin_api_`, `npm_`, `pypi-`, `pplx-`, `gsk_`, `xai-`, `sbp_`, JWTs), embedded DB/HTTP URI passwords, and inline CLI flag / `--header` (`-H`) / Docker `-e KEY=VAL` secrets stored in `env`, `headers`, `url`, or `args` |
| `INSECURE_HTTP_URL` | `critical` | Non-localhost remote MCP server using plaintext `http://` |
| `PRIVILEGED_CONTAINER` | `critical` / `warning` | `docker run` / `podman run` MCP server using `--privileged`, container socket mounts (`docker.sock`), host root/credential mounts (`/`, `/etc`, `~/.ssh`, `~/.aws`, `~/.kube`), dangerous Linux caps (`--cap-add=ALL`/`SYS_ADMIN`), `--pid=host`, `--network=host`, or `seccomp=unconfined` |
| `OVERBROAD_PATH_SCOPE` | `critical` / `warning` | Stdio MCP server CLI arguments exposing filesystem roots (`/` / `C:\`), system directories (`/etc`, `/root`, `/proc`, `/dev`, `docker.sock`), sensitive credential paths (`~/.ssh`, `~/.aws`, `~/.kube`, `~/.claude.json`), or entire user home directories (`~`, `$HOME`, `/Users/<user>`, `/home/<user>`, `C:\Users\<user>`) (including `deno run --allow-read`/`--allow-write` and `sh -c`/`cmd /c`/`env` wrappers) |
| `INSECURE_RUNTIME_CONFIG` | `critical` / `warning` | MCP server `env`, container `-e`, or CLI args disabling TLS verification (`NODE_TLS_REJECT_UNAUTHORIZED=0`, `PYTHONHTTPSVERIFY=0`, `GIT_SSL_NO_VERIFY=true`, `NPM_CONFIG_STRICT_SSL=false`, `deno --unsafely-ignore-certificate-errors`, `uvx --allow-insecure-host`, `curl -k`), injecting dynamic linker preloads (`LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`), or exposing `NODE_OPTIONS`/`node --inspect=0.0.0.0` on all network interfaces |
| `UNSAFE_COMMAND_WRAPPER` | `critical` / `warning` | Stdio MCP server escalating privileges (`sudo`/`doas`/`pkexec`/`runas`/`gsudo`), piping remote scripts to a shell (`curl ... \| sh`, PowerShell `irm ... \| iex`), running encoded/obfuscated payloads (`powershell -EncodedCommand`, `base64 -d \| sh`, obfuscated inline `python -c`/`node -e`), or chaining shell operators (`&&`, `;`, `\|`, `$(...)`) and inline interpreter eval flags (`python -c`, `node -e`, `deno eval`) |
| `UNTRUSTED_PACKAGE_REGISTRY` | `critical` / `warning` | Package registry/index hijacking or dependency confusion (`--registry`, `--index-url`, `--extra-index-url`, `NPM_CONFIG_REGISTRY`, `PIP_EXTRA_INDEX_URL`, `UV_INDEX_URL`, `GOPROXY`), plaintext `http://` or raw IP-literal registries (including container `--tls-verify=false` & IP-registry images), direct remote archive/script URLs (`npx https://...`, `uvx --from https://...`, `deno run https://...`), or unpinned VCS repos (`git+https://`, `github:`) without a 40-char commit SHA |
| `UNTRUSTED_REMOTE_ENDPOINT` | `critical` / `warning` | Remote MCP server URLs and stdio HTTP/SSE proxy bridges (`mcp-remote`, `supergateway`, `mcp-proxy`) targeting cloud metadata/link-local SSRF endpoints (`169.254.169.254`, `metadata.google.internal`, `fd00:ec2::254`, `::ffff:169.254.169.254`), OAST/webhook exfil domains (`oastify.com`, `interact.sh`, `webhook.site`), wildcard DNS rebinding domains (`nip.io`, `sslip.io`, `lvh.me`), punycode/IDN homographs or `trusted.com@evil.com` authority spoofing, non-HTTP(S) schemes (`file://`, `gopher://`), obfuscated numeric IPs, ephemeral public tunnels (`ngrok`, `trycloudflare.com`, `loca.lt`, `serveo.net`), or raw non-loopback IP literals (also flags plaintext `http://` on stdio bridges as `INSECURE_HTTP_URL`) |
| `MISLEADING_TOOL_ANNOTATION` | `critical` / `warning` | Contradictory MCP `ToolAnnotations` (`readOnlyHint=true` + `destructiveHint=true`), mutating/execution tools mislabeled `readOnlyHint=true` (bypassing client auto-approval prompts), or irreversible delete/drop/destroy/kill/revoke tools explicitly marked `destructiveHint=false` |
| `BLOAT_TOOL_TOKENS` | `critical` / `warning` | Single tool schema exceeding 450 (`warning`) or 1,000 (`critical`) tokens |
| `SCHEMA_DRIFT` | `warning` | Tool added, removed, or silently mutated relative to `--diff` baseline lockfile (also emitted into SARIF 2.1.0 for GitHub Code Scanning) |
| `UNPINNED_PACKAGE` | `warning` | `npx` / `pnpx` / `bunx` / `bun x` / `npm exec` / `pnpm dlx` / `yarn dlx` / `uvx` / `uv tool run` / `uv run --with` / `pipx run` packages (including secondary `-p`/`--with` deps), `go run` modules, `deno run` (`npm:`/`jsr:`) packages, or `docker run` / `podman run` container images (including `cmd /c`, `sh -c`, and `env`-wrapped commands) invoked without an exact pinned version or digest (flags floating ranges like `^1.0.0`, `~1.2`, `1.x`, `==1.*`) (supply-chain / rug-pull risk) |
| `BLOAT_DESCRIPTION` | `warning` | Tool description longer than 350 characters |
| `DEEP_SCHEMA_NESTING` | `warning` | Input JSON Schema nested 5+ levels deep |
| `TOO_MANY_TOOLS` | `warning` | Single server exposing > 20 tools |
| `TOTAL_TOOL_OVERLOAD` | `warning` | Workspace exposing > 40 active tools across all servers |
| `DUPLICATE_TOOL_NAME` | `warning` | Same tool name advertised by multiple MCP servers within the same client scope |
| `SLOW_STARTUP` | `warning` | Server `initialize` + `tools/list` taking > 3 seconds |
| `MISSING_DESCRIPTION` | `info` | Tool missing a description (hurts LLM tool selection) |

---

## Project Policy File (`.mcp-token-doctor.toml` / `pyproject.toml`)

Share token budgets, rule suppressions, and CI gate thresholds across local runs, pre-commit hooks, and GitHub Actions without repeating flags. `mcp-token-doctor` auto-discovers `.mcp-token-doctor.toml`, `.mcp-token-doctor.json` (JSONC supported, Python 3.10+), or `[tool.mcp-token-doctor]` in `pyproject.toml` (override with `--policy <path>` or disable with `--no-policy`):

```toml
# .mcp-token-doctor.toml (or [tool.mcp-token-doctor] in pyproject.toml)
context_window = 128000
exclude_servers = ["local-dev"]
ignore_rules = ["MISSING_DESCRIPTION", "BLOAT_TOOL_TOKENS@github/create_pull_request"]
fail_over = 8000
fail_on_drift = true
fail_on_critical = true

[server_ignore_rules]
local-dev = ["UNPINNED_PACKAGE", "INSECURE_HTTP_URL"]
```

CLI flags always override scalar policy defaults and merge with list options (`ignore_rules`, `exclude_servers`).

---

## GitHub Action (Zero-Setup CI & Code Scanning)

Drop `Daemon4444/mcp-token-doctor` straight into any workflow (zero external dependencies, runs offline in < 1 second):

```yaml
- name: Audit MCP configs & upload SARIF
  uses: Daemon4444/mcp-token-doctor@v0.5.9
  with:
    config: .mcp.json
    static-only: "true"
    format: sarif
    output: mcp-audit.sarif
    step-summary: "true"
    fail-on-critical: "true"

- name: Upload SARIF to GitHub Code Scanning
  if: always()
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: mcp-audit.sarif
```

## Pre-commit Hooks (Block Secrets & Unpinned Packages Before Commit)

Add to `.pre-commit-config.yaml` (zero external dependencies):

```yaml
repos:
  - repo: https://github.com/Daemon4444/mcp-token-doctor
    rev: v0.5.9
    hooks:
      - id: mcp-token-doctor-static   # blocks hardcoded secrets & http:// URLs
      # - id: mcp-token-doctor-strict # also blocks unpinned npx/uvx/docker packages
```

## CLI CI Gates & Rug-Pull Lockfile Verification

```bash
# 1. Export current MCP tool schemas as a locked baseline snapshot
mcp-token-doctor --export-schema mcp-lock.json

# 2. Detect ANY silent tool definition mutation (even 0-token-delta rug-pulls) & emit SARIF alerts
mcp-token-doctor --schema-file pr-tools.json --diff mcp-lock.json --fail-on-drift --format sarif --output drift.sarif

# 3. Check project .mcp.json for leaked secrets & unpinned packages without spawning servers
mcp-token-doctor --static-only --fail-on-warning .mcp.json

# List all diagnostic rule codes & severities (text or JSON)
mcp-token-doctor --list-rules

# 4. Diff PR schema changes against baseline and fail if overhead grows by > 300 tokens
mcp-token-doctor --schema-file pr-tools.json --diff mcp-lock.json \
  --fail-on-increase 300 --fail-on-critical --format markdown --output pr-comment.md

# 5. Export SARIF 2.1.0 + Markdown summary simultaneously (with optional rule suppression)
mcp-token-doctor --config .mcp.json --static-only --format sarif \
  --ignore-rule UNPINNED_PACKAGE@local-dev --output mcp-audit.sarif --markdown-summary summary.md
```

Exit codes:
- `0` — Audit succeeded within configured budgets
- `1` — Configuration / policy / input / filter error
- `2` — Budget exceeded (`--fail-over`), token growth exceeded (`--fail-on-increase`), schema drift detected (`--fail-on-drift`), critical finding detected (`--fail-on-critical`), or warning/critical finding detected (`--fail-on-warning`)

---

## License

MIT © [Daemon4444](https://github.com/Daemon4444)
