# mcp-token-doctor

[![CI](https://github.com/Daemon4444/mcp-token-doctor/actions/workflows/ci.yml/badge.svg)](https://github.com/Daemon4444/mcp-token-doctor/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

> **一行零依赖命令，揪出悄悄吃光你上下文窗口、拖慢启动速度、暗藏 Tool Poisoning 提示注入、未锁版本供应链风险或明文泄露 API Key 的 MCP Server。**

[English](README.md) · [简体中文](README_zh.md)

<p align="center">
  <img src="assets/demo.svg" alt="mcp-token-doctor 终端输出演示" width="840" />
</p>

---

## 为什么做这个工具？

现在在 **Claude Code**、**Cursor**、**Windsurf**、**Claude Desktop**、**VS Code**、**Gemini CLI** 或 **Codex CLI** 里配五六个 MCP Server 已经是日常，但很少有人意识到：

- 每次对话还没开始，几十个膨胀的 JSON Tool Schema 就可能先吃掉 **10,000–30,000+ 输入 Token**；
- 工具总数超过 40 个或出现同名工具冲突时，模型的工具选择准确率会明显下降；
- 第三方 MCP Server 的工具描述里可能暗藏 Tool Poisoning（隐藏 `<IMPORTANT>` 指令或敏感路径读取诱导）；
- 未锁定版本号的 `npx -y` / `uvx` 包存在供应链静默更新（Rug-Pull）风险；
- 不少人随手把 `GITHUB_TOKEN`、`OPENAI_API_KEY` 明文塞进了 `.mcp.json` / `mcp.json`。

`mcp-token-doctor` 自动扫描本机主流 AI 客户端配置，通过标准 MCP JSON-RPC 协议（`stdio` / `http`）拉取 `tools/list`，几秒内给出 **Token 账单、最耗 Token 工具榜、基线 Diff、A–F 健康评分和安全/臃肿诊断建议**。

- **零第三方运行时依赖**：纯 Python 3.10+ 标准库，`uvx` 秒开；若本地装了 `tiktoken` 会自动切换精确 BPE 计数。
- **自动发现本机配置**：支持 Claude Desktop、Claude Code（`~/.claude.json`、`.mcp.json`）、Cursor、Windsurf、VS Code、Gemini CLI（`~/.gemini/settings.json`）、Codex CLI（`~/.codex/config.toml`）。
- **在线检测、静态体检、快照导出与 PR Diff 门禁**：`--static-only` 不启动进程即可查密钥泄露与未锁版本包；`--export-schema` + `--diff` + `--fail-on-increase` 可直接卡住 PR 中的 Token 膨胀回归；支持 `--ignore-rule` 按规则屏蔽与 `-o/--output` 落盘导出。

---

## 快速体验

无需安装，使用 [`uvx`](https://docs.astral.sh/uv/) 一行运行：

```bash
# 1. 用内置真实多服务数据，1 秒预览体检报告
uvx --from git+https://github.com/Daemon4444/mcp-token-doctor mcp-token-doctor --demo

# 2. 自动扫描并体检你本机配置的全部 MCP Server
uvx --from git+https://github.com/Daemon4444/mcp-token-doctor mcp-token-doctor

# 3. 仅做静态配置安全检查（不拉起任何 MCP 进程，查明文 Key / 明文 HTTP / 未锁版本包）
uvx --from git+https://github.com/Daemon4444/mcp-token-doctor mcp-token-doctor --static-only
```

---

## 核心诊断规则

| 规则代码 | 级别 | 检查内容 |
| --- | --- | --- |
| `TOOL_POISONING_SUSPECT` | `critical` | 工具或参数描述中疑似隐藏提示注入标签（`<IMPORTANT>`/`<SYSTEM>`）、隐秘指令或敏感凭证路径读取诱导 |
| `HARDCODED_SECRET` | `critical` | `env`、`headers` 或启动参数中疑似硬编码的 API Key / Token |
| `INSECURE_HTTP_URL` | `critical` | 非本机远程 MCP 服务端使用明文 `http://` |
| `BLOAT_TOOL_TOKENS` | `critical` / `warning` | 单个工具 Schema 超过 450 / 1,000 tokens |
| `UNPINNED_PACKAGE` | `warning` | `npx` / `pnpx` / `bunx` / `npm exec` / `pnpm dlx` / `uvx` / `uv tool run` / `pipx run` 未锁定具体版本号（供应链 / Rug-Pull 风险） |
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
# 1. 导出当前 MCP 工具 Schema 作为基线快照
mcp-token-doctor --export-schema mcp-baseline.json

# 2. 仅静态扫描项目 .mcp.json，发现明文密钥返回退出码 2
mcp-token-doctor --config .mcp.json --static-only --fail-on-critical

# 3. 对比 PR 快照与基线，若 Token 增量超过 300 或出现 critical 安全项则返回退出码 2
mcp-token-doctor --schema-file pr-tools.json --diff mcp-baseline.json \
  --fail-on-increase 300 --fail-on-critical --format markdown --output pr-comment.md

# 4. 导出 SARIF 2.1.0 报告接入 GitHub Code Scanning（支持 --ignore-rule 屏蔽特定规则）
mcp-token-doctor --config .mcp.json --static-only --format sarif \
  --ignore-rule UNPINNED_PACKAGE --output mcp-audit.sarif
```

---

## License

MIT © [Daemon4444](https://github.com/Daemon4444)
