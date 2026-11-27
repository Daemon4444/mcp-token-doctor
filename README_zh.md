# mcp-token-doctor

[![CI](https://github.com/Daemon4444/mcp-token-doctor/actions/workflows/ci.yml/badge.svg)](https://github.com/Daemon4444/mcp-token-doctor/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

> **一行零依赖命令，揪出悄悄吃光你上下文窗口、拖慢启动速度、甚至明文泄露 API Key 的 MCP Server。**

[English](README.md) · [简体中文](README_zh.md)

---

## 为什么做这个工具？

现在在 **Claude Code**、**Cursor**、**Windsurf**、**Claude Desktop** 或 **VS Code** 里配五六个 MCP Server 已经是日常，但很少有人意识到：

- 每次对话还没开始，几十个膨胀的 JSON Tool Schema 就可能先吃掉 **10,000–30,000+ 输入 Token**；
- 工具总数超过 40 个或出现同名工具冲突时，模型的工具选择准确率会明显下降；
- 不少人随手把 `GITHUB_TOKEN`、`OPENAI_API_KEY` 明文塞进了 `.mcp.json` / `mcp.json`。

`mcp-token-doctor` 自动扫描本机主流 AI 客户端配置，通过标准 MCP JSON-RPC 协议（`stdio` / `http`）拉取 `tools/list`，几秒内给出 **Token 账单、最耗 Token 工具榜、A–F 健康评分和安全/臃肿诊断建议**。

- **零第三方运行时依赖**：纯 Python 3.10+ 标准库，`uvx` 秒开；若本地装了 `tiktoken` 会自动切换精确 BPE 计数。
- **自动发现本机配置**：支持 Claude Desktop、Claude Code（`~/.claude.json`、`.mcp.json`）、Cursor、Windsurf、VS Code。
- **支持在线检测、静态体检与离线 CI 门禁**：`--static-only` 不启动任何进程即可查密钥泄露；`--schema-file` + `--fail-over` 可直接接入 GitHub Actions。

---

## 快速体验

无需安装，使用 [`uvx`](https://docs.astral.sh/uv/) 一行运行：

```bash
# 1. 用内置真实多服务数据，1 秒预览体检报告
uvx --from git+https://github.com/Daemon4444/mcp-token-doctor mcp-token-doctor --demo

# 2. 自动扫描并体检你本机配置的全部 MCP Server
uvx --from git+https://github.com/Daemon4444/mcp-token-doctor mcp-token-doctor

# 3. 仅做静态配置安全检查（不拉起任何 MCP 进程，专门查明文 Key / 明文 HTTP）
uvx --from git+https://github.com/Daemon4444/mcp-token-doctor mcp-token-doctor --static-only
```

---

## 实测输出效果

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
  ...

DIAGNOSTICS  (2 critical, 5 warning, 1 info)
  [CRITICAL] HARDCODED_SECRET (github)
             Possible hardcoded secret in env 'GITHUB_PERSONAL_ACCESS_TOKEN' inside ~/.cursor/mcp.json.
             -> Reference an environment variable instead of storing raw credentials in MCP JSON.
  [CRITICAL] INSECURE_HTTP_URL (internal-docs)
             Remote MCP endpoint uses plaintext HTTP: http://mcp.internal.example.com/sse
             -> Switch the server URL to HTTPS to protect prompts, tool arguments, and headers.
  [WARNING ] SLOW_STARTUP (github)
             Initialization + tools/list took 3.85s.
  [WARNING ] TOO_MANY_TOOLS (github)
             Exposes 22 tools (7,571 tokens).
  [WARNING ] DUPLICATE_TOOL_NAME (playwright, internal-docs/search_docs)
             Tool 'search_docs' is defined by multiple servers: playwright, internal-docs.

QUICK WIN: Disabling or scoping [github, playwright] when idle reclaims 8,147 tokens/turn (4.1% of context).
```

---

## 核心诊断规则

| 规则代码 | 级别 | 检查内容 |
| --- | --- | --- |
| `HARDCODED_SECRET` | `critical` | `env`、`headers` 或启动参数中疑似硬编码的 API Key / Token |
| `INSECURE_HTTP_URL` | `critical` | 非本机远程 MCP 服务端使用明文 `http://` |
| `BLOAT_TOOL_TOKENS` | `critical` / `warning` | 单个工具 Schema 超过 450 / 1,000 tokens |
| `BLOAT_DESCRIPTION` | `warning` | 工具描述过长（> 350 字符） |
| `DEEP_SCHEMA_NESTING` | `warning` | 参数 JSON Schema 嵌套深度 >= 5 层 |
| `TOO_MANY_TOOLS` | `warning` | 单个 Server 暴露超过 20 个工具 |
| `TOTAL_TOOL_OVERLOAD` | `warning` | 全局激活工具数超过 40 个 |
| `DUPLICATE_TOOL_NAME` | `warning` | 多个 Server 定义了同名工具，易引发路由错乱 |
| `SLOW_STARTUP` | `warning` | 启动并拉取 `tools/list` 耗时超过 3 秒 |
| `MISSING_DESCRIPTION` | `info` | 工具缺少描述，降低模型调用准确度 |

---

## 在 CI 中卡住 Token 膨胀与密钥泄露

```bash
# 仅静态扫描项目 .mcp.json，发现明文密钥返回退出码 2
mcp-token-doctor --config .mcp.json --static-only --fail-on-critical

# 限制离线导出的 MCP 工具 Schema 总消耗不超过 4,000 tokens，并输出 Markdown 报告
mcp-token-doctor --schema-file tools-snapshot.json --fail-over 4000 --format markdown
```

---

## License

MIT © [Daemon4444](https://github.com/Daemon4444)
