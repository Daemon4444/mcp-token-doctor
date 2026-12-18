# 20 Popular MCP Servers — Context Token & Hygiene Benchmark (Dec 2026)

Reproducible dataset measuring the exact opening-turn context token tax, schema depth, description bloat, and cross-server tool name collisions across **20 widely used public MCP servers** (649 total tools), captured live via MCP JSON-RPC 2.0 (`initialize` + `tools/list`) on **2026-12-18** using `mcp-token-doctor v0.5.2`.

## Key Numbers (`tiktoken:o200k_base`, 200K Context Window)

- **Spread:** **705.6x** between heaviest (`@sentry/mcp-server@4.8.0`: **34,572 tokens**, 79 tools) and lightest (`@modelcontextprotocol/server-postgres@0.6.2`: **49 tokens**, 1 tool).
- **Combined 20 servers:** **649 tools / 187,662 tokens** (**93.83%** of a 200K context window).
- **5-server Full-Stack SaaS stack** (`sentry`, `atlassian`, `notion`, `supabase`, `github`): **264 tools / 88,698 tokens (44.35% of 200K)** + **5 duplicate tool name collisions** (`search_issues`, `update_issue`, `create_project`, `search_docs`, `create_branch`) before you type a single prompt.
- **Heaviest single tool:** `mongodb/explain` at **2,980 tokens** (12,261-char JSON schema, nesting depth **11**).
- **Tool poisoning false positives:** **0** across all 649 real production tools (`TOOL_POISONING_SUSPECT = 0`).

## Full 20-Server Leaderboard (`tiktoken:o200k_base`)

| Rank | Server | Pinned Package | Tools | Tokens (`o200k_base`) | Avg / Tool | % of 200K | Grade | Critical / Warn | Heaviest Single Tool (tok) |
| ---: | --- | --- | ---: | ---: | ---: | ---: | :---: | :---: | --- |
| 1 | Sentry | `@sentry/mcp-server@4.8.0` | 79 | 34,572 | 437.6 | 17.29% | F | 2 / 50 | `onboarding_status_update` (1,061) |
| 2 | Linear (tacticlaunch) | `@tacticlaunch/mcp-linear@1.4.6` | 198 | 26,658 | 134.6 | 13.33% | F | 1 / 7 | `linear_searchIssues` (1,662) |
| 3 | Atlassian (Jira & Confluence) | `mcp-atlassian==0.24.10` | 98 | 24,094 | 245.9 | 12.05% | F | 0 / 29 | `jira_update_issue` (964) |
| 4 | Firecrawl | `firecrawl-mcp@3.45.0` | 39 | 23,875 | 612.2 | 11.94% | F | 10 / 35 | `firecrawl_search` (2,220) |
| 5 | Notion | `@notionhq/notion-mcp-server@2.6.2` | 24 | 17,862 | 744.2 | 8.93% | F | 2 / 25 | `API-update-page-markdown` (1,296) |
| 6 | MongoDB | `mongodb-mcp-server@3.6.0` | 27 | 15,266 | 565.4 | 7.63% | F | 4 / 5 | `explain` (2,980) |
| 7 | Brave Search | `@brave/brave-search-mcp-server@2.2.0` | 9 | 9,561 | 1,062.3 | 4.78% | F | 4 / 11 | `brave_llm_context` (1,768) |
| 8 | Chrome DevTools | `chrome-devtools-mcp@1.17.0` | 38 | 8,675 | 228.3 | 4.34% | F | 0 / 7 | `emulate` (602) |
| 9 | Supabase | `@supabase/mcp-server-supabase@0.22.0` | 37 | 8,114 | 219.3 | 4.06% | F | 1 / 17 | `create_notebook` (1,298) |
| 10 | Playwright | `@playwright/mcp@0.0.88` | 25 | 4,553 | 182.1 | 2.28% | C | 0 / 1 | `browser_take_screenshot` (393) |
| 11 | GitHub | `@modelcontextprotocol/server-github@2025.4.8` | 26 | 4,056 | 156.0 | 2.03% | C | 0 / 1 | `create_pull_request_review` (379) |
| 12 | Filesystem | `@modelcontextprotocol/server-filesystem@2.5.0` | 18 | 3,783 | 210.2 | 1.89% | F | 0 / 9 | `edit_file` (437) |
| 13 | Memory (Knowledge Graph) | `@modelcontextprotocol/server-memory@2.2.4` | 9 | 2,001 | 222.3 | 1.00% | C | 0 / 4 | `search_nodes` (310) |
| 14 | Context7 | `@upstash/context7-mcp@4.9.14` | 2 | 1,252 | 626.0 | 0.63% | C | 0 / 4 | `query-docs` (648) |
| 15 | Figma (Framelink) | `figma-developer-mcp@0.13.3` | 2 | 946 | 473.0 | 0.47% | B | 0 / 2 | `download_figma_images` (651) |
| 16 | Slack | `@modelcontextprotocol/server-slack@2025.4.25` | 8 | 831 | 103.9 | 0.42% | A | 0 / 0 | `slack_reply_to_thread` (143) |
| 17 | Puppeteer | `@modelcontextprotocol/server-puppeteer@2025.5.12` | 7 | 669 | 95.6 | 0.33% | A | 0 / 0 | `puppeteer_screenshot` (160) |
| 18 | Sequential Thinking | `@modelcontextprotocol/server-sequential-thinking@2.2.2` | 1 | 509 | 509.0 | 0.25% | B | 0 / 2 | `sequentialthinking` (509) |
| 19 | Fetch | `mcp-server-fetch==2026.12.18` | 1 | 336 | 336.0 | 0.17% | A | 0 / 0 | `fetch` (336) |
| 20 | PostgreSQL | `@modelcontextprotocol/server-postgres@0.6.2` | 1 | 49 | 49.0 | 0.02% | A | 0 / 0 | `query` (49) |

> **Tokenizer note:** Primary numbers use exact `tiktoken:o200k_base` (+18 framing tokens/tool for OpenAI/Anthropic tool declaration wrappers, matching `mcp-token-doctor`'s `TokenCounter.count_tool`). Both `o200k_base` and zero-dependency `heuristic-bpe` figures are recorded in `results/benchmark-20-mcps-2026-12.json` and `.csv`.

## 5-Server Opening Context Tax Comparison

| Preset Stack (5 Servers) | Active Tools | Tokens (`o200k_base`) | % of 200K | Duplicate Tool Collisions |
| --- | ---: | ---: | ---: | --- |
| Full-Stack SaaS (`sentry`, `atlassian`, `notion`, `supabase`, `github`) | 264 | 88,698 | 44.35% | 5 (`search_issues`, `update_issue`, `create_project`, `search_docs`, `create_branch`) |
| Research & Content (`firecrawl`, `notion`, `brave-search`, `context7`, `memory`) | 83 | 54,551 | 27.28% | 0 |
| Frontend / Web Dev (`linear`, `chrome-devtools`, `playwright`, `github`, `filesystem`) | 305 | 47,725 | 23.86% | 0 |
| Minimalist Lean (`github`, `filesystem`, `context7`, `sequential-thinking`, `postgres`) | 48 | 9,649 | 4.82% | 0 |

## Reproduce in One Command

### 1. Re-run offline from the committed raw schema snapshot (takes < 1s)

```bash
# Exact BPE token counts (tiktoken o200k_base)
uv run --with tiktoken python benchmarks/run_benchmark.py

# Or inspect directly with the CLI (zero-dependency mode)
mcp-token-doctor --schema-file benchmarks/fixtures/mcp-20-schemas-2026-12.json
```

### 2. Re-capture live schemas from npm & PyPI (requires `npx` and `uvx`)

```bash
python3 benchmarks/collect_schemas.py
uv run --with tiktoken python benchmarks/run_benchmark.py
```

## Files

- `manifest.json` — Pinned versions, repositories, and invocation metadata for all 20 servers (placeholder env values only; no credentials).
- `fixtures/mcp-20-schemas-2026-12.json` — Raw captured `tools/list` snapshot for all 20 servers (649 tools).
- `collect_schemas.py` — Live MCP JSON-RPC 2.0 schema collector.
- `run_benchmark.py` — Offline benchmark & stack aggregator.
- `results/benchmark-20-mcps-2026-12.json` — Complete structured dataset (per-server, 5-server stacks, top 15 heaviest tools, collisions).
- `results/benchmark-20-mcps-2026-12.csv` — Flat CSV table ready for spreadsheets / pandas / charting.
- `results/mcp-token-doctor-20-report.md` — Direct `mcp-token-doctor --format markdown` output.
