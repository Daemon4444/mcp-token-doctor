# mcp-token-doctor

[![CI](https://github.com/Daemon4444/mcp-token-doctor/actions/workflows/ci.yml/badge.svg)](https://github.com/Daemon4444/mcp-token-doctor/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

> **一行零依赖命令或 GitHub Action，揪出悄悄吃光上下文窗口、拖慢启动、暗藏 Tool Poisoning 提示注入、静默篡改工具定义（Rug-Pull 漂移）、未锁版本包/Docker 镜像供应链风险或明文泄露 API Key 的 MCP Server。**

[English](README.md) · [简体中文](README_zh.md)

<p align="center">
  <img src="assets/demo.svg" alt="mcp-token-doctor 终端输出演示" width="840" />
</p>

---

## 为什么做这个工具？

现在在 **Claude Code**、**Cursor**、**Windsurf**、**Claude Desktop**、**VS Code**、**Gemini CLI**、**Codex CLI** 或 **OpenCode** 里配五六个 MCP Server 已经是日常，但很少有人意识到：

- 每次对话还没开始，几十个膨胀的 JSON Tool Schema 就可能先吃掉 **10,000–30,000+ 输入 Token**；
- 工具总数超过 40 个或同客户端内出现同名工具冲突时，模型的工具选择准确率会明显下降；
- 第三方 MCP Server 的工具描述、标题或参数/输出 Schema 里可能暗藏 Tool Poisoning（隐藏 `<IMPORTANT>` 指令、不可见 Unicode Tag / BiDi 字符走私、跨工具劫持指令或敏感路径读取诱导），或在更新后静默篡改工具定义（Rug-Pull）；
- 未锁定版本号的 `npx -y` / `uvx` 包或 `docker run` 容器镜像存在供应链静默更新风险；
- 不少人随手把 `GITHUB_TOKEN`、`OPENAI_API_KEY` 明文塞进了 `.mcp.json` / `mcp.json` 或 CLI 参数里。

`mcp-token-doctor` 自动扫描本机主流 AI 客户端配置，通过标准 MCP JSON-RPC 协议（`stdio` / Streamable `http` 流式 SSE）拉取 `tools/list`，几秒内给出 **Token 账单、最耗 Token 工具榜、基线 Diff / Schema 漂移校验、A–F 健康评分和安全诊断建议**。

- **零第三方运行时依赖、全平台可用**：纯 Python 3.10+ 标准库，原生支持 macOS、Linux 与 Windows，`uvx` 秒开；若本地装了 `tiktoken` 会自动切换精确 BPE 计数。
- **自动发现与精准过滤**：支持 Claude Desktop、Claude Code（`~/.claude.json`、`.mcp.json`）、Cursor、Windsurf、VS Code / VS Code Insiders（工作区与用户级 `mcp.json`）、Gemini CLI（`~/.gemini/settings.json`，兼容 `httpUrl`）、Codex CLI（`~/.codex/config.toml` 与 `.codex/config.toml`）、OpenCode（`opencode.json`，兼容 `{env:VAR}` 占位符）、Zed（`context_servers`）、Kiro（`~/.kiro/settings/mcp.json`）、Amazon Q CLI（`~/.aws/amazonq/mcp.json` 与 `.amazonq/mcp.json`）、Antigravity（`~/.gemini/antigravity/mcp_config.json`）、Cline、Roo Code 与 GitHub Copilot CLI（`~/.copilot/mcp-config.json`），并支持 `--config <dir>` 目录级批量扫描，支持 `--client`、`--server` / `--exclude-server` 精准聚焦或跳过指定客户端/服务。
- **Rug-Pull Schema 完整性校验、项目级策略文件与 CI 门禁**：为每个工具计算规范化 SHA-256 指纹（含 MCP 2025 `title` / `annotations` / `outputSchema`），`--diff mcp-lock.json --fail-on-drift` 连 **0 Token 变化的静默篡改** 也能精准拦截，并自动产出 `SCHEMA_DRIFT` 告警写入 SARIF 2.1.0；支持 `.mcp-token-doctor.toml` / `.mcp-token-doctor.json` / `pyproject.toml`（`[tool.mcp-token-doctor]`）统一团队审计策略；内置开箱即用的 **GitHub Action（`action.yml`）** 与 `$GITHUB_STEP_SUMMARY` 报告。

---

## 快速体验

无需安装，使用 [`uvx`](https://docs.astral.sh/uv/) 一行运行：

```bash
# 1. 用内置真实多服务数据，1 秒预览体检报告
uvx --from git+https://github.com/Daemon4444/mcp-token-doctor mcp-token-doctor --demo

# 2. 自动扫描并体检你本机配置的全部 MCP Server（或仅检查指定客户端 / Server）
uvx --from git+https://github.com/Daemon4444/mcp-token-doctor mcp-token-doctor
uvx --from git+https://github.com/Daemon4444/mcp-token-doctor mcp-token-doctor --client claude
uvx --from git+https://github.com/Daemon4444/mcp-token-doctor mcp-token-doctor --server github --server postgres

# 3. 仅做静态配置安全检查（不拉起任何 MCP 进程，查明文 Key / 明文 HTTP / 未锁版本包与镜像）
uvx --from git+https://github.com/Daemon4444/mcp-token-doctor mcp-token-doctor --static-only
```

---

## 20 大热门 MCP Server 实测基准（2026-12）

我们使用 `mcp-token-doctor` 实连拉取了 **20 个主流开源 MCP Server（共 649 个工具）** 的真实 `tools/list` Schema 并完成体检（`tiktoken:o200k_base`，按 200K 上下文窗口计）：

- **首尾相差 705.6 倍**：`@sentry/mcp-server@4.8.0` 单个服务就吃掉 **34,572 tokens**（79 个工具，占 200K 窗口 **17.29%**），而 `@modelcontextprotocol/server-postgres@0.6.2` 仅需 **49 tokens**（1 个工具）。
- **5 个常见服务组合的开场上下文税**：全栈 SaaS 典型组合（`sentry` + `atlassian` + `notion` + `supabase` + `github`）在对话还没开始前就先烧掉 **88,698 tokens（占 200K 的 44.35%）**、塞入 264 个工具，并触发 **5 组真实同名工具冲突**（`search_issues`、`update_issue`、`create_project`、`search_docs`、`create_branch`）。
- **单工具极值**：`mongodb/explain` 单个工具独占 **2,980 tokens**（JSON Schema 嵌套深达 11 层）；`firecrawl/firecrawl_search` 达 **2,220 tokens**。

完整 20 服务排行榜、原始 Schema 快照、JSON/CSV 数据集与一键复现脚本见 [`benchmarks/README.md`](benchmarks/README.md)。

---

## 核心诊断规则

| 规则代码 | 级别 | 检查内容 |
| --- | --- | --- |
| `TOOL_POISONING_SUSPECT` | `critical` | 工具 `name`、`description`、`title`、`annotations.title` 或 `inputSchema`/`outputSchema`（含参数键名及 `description`/`title`/`default`/`const`/`examples`/`enum`）中疑似隐藏提示注入标签（`<IMPORTANT>`/`<SYSTEM>`）、不可见 Unicode Tag / BiDi / 零宽字符走私、跨工具劫持指令、隐秘指令或敏感凭证路径读取诱导 |
| `HARDCODED_SECRET` | `critical` | `env`、`headers`、`url` 或启动参数（含 `--api-key`/`--token`、`--header`/`-H` 与 Docker `-e KEY=VAL`）中疑似硬编码的 API Key / Token（含 HF/GitLab/Stripe/Linear/npm/PyPI/Perplexity/Groq/xAI/Supabase/JWT）与数据库/HTTP URI 明文密码 |
| `INSECURE_HTTP_URL` | `critical` | 非本机远程 MCP 服务端使用明文 `http://` |
| `PRIVILEGED_CONTAINER` | `critical` / `warning` | `docker run` / `podman run` 容器型 MCP Server 使用 `--privileged`、挂载 `docker.sock`、挂载宿主机根目录或凭证目录（`/`、`/etc`、`~/.ssh`、`~/.aws`、`~/.kube`）、危险 Linux 权限（`--cap-add=ALL`/`SYS_ADMIN`）、`--pid=host`、`--network=host` 或关闭 `seccomp`/`AppArmor` 沙箱 |
| `OVERBROAD_PATH_SCOPE` | `critical` / `warning` | 本地 Stdio MCP Server 启动参数传入文件系统根目录（`/`、`C:\`）、敏感系统目录（`/etc`、`/root`、`/proc`、`/dev`、`docker.sock`）、凭证路径（`~/.ssh`、`~/.aws`、`~/.kube`、`~/.claude.json`）或整个用户主目录（`~`、`$HOME`、`/Users/<user>`、`/home/<user>`、`C:\Users\<user>`）（兼容 `deno run --allow-read`/`--allow-write` 及 `sh -c`/`cmd /c`/`env` 包装） |
| `INSECURE_RUNTIME_CONFIG` | `critical` / `warning` | MCP Server 的 `env`、容器 `-e` 或启动参数关闭 TLS 证书校验（`NODE_TLS_REJECT_UNAUTHORIZED=0`、`PYTHONHTTPSVERIFY=0`、`GIT_SSL_NO_VERIFY=true`、`NPM_CONFIG_STRICT_SSL=false`、`deno --unsafely-ignore-certificate-errors`、`uvx --allow-insecure-host`、`curl -k`）、注入动态链接库劫持变量（`LD_PRELOAD`/`DYLD_INSERT_LIBRARIES`），或在 `NODE_OPTIONS`/`node` 参数中将调试器暴露到全网卡（`--inspect=0.0.0.0`） |
| `UNSAFE_COMMAND_WRAPPER` | `critical` / `warning` | 本地 Stdio MCP Server 使用提权包装（`sudo`/`doas`/`pkexec`/`runas`/`gsudo`）、远程脚本管道执行（`curl ... \| sh`、PowerShell `irm ... \| iex`）、编码/混淆执行（`powershell -EncodedCommand`、`base64 -d \| sh`、混淆内联 `python -c`/`node -e`），或串联 Shell 运算符（`&&`、`;`、`\|`、`$(...)`）与内联解释器求值（`python -c`、`node -e`、`deno eval`） |
| `UNTRUSTED_PACKAGE_REGISTRY` | `critical` / `warning` | 包源劫持与依赖混淆（`--registry`、`--index-url`、`--extra-index-url`、`NPM_CONFIG_REGISTRY`、`PIP_EXTRA_INDEX_URL`、`UV_INDEX_URL`、`GOPROXY`）、明文 `http://` 或裸 IP 包源（含容器 `--tls-verify=false` 与裸 IP 镜像源）、直接执行远程压缩包/脚本 URL（`npx https://...`、`uvx --from https://...`、`deno run https://...`），或未锁 40 位 Commit SHA 的可变 Git VCS 仓库（`git+https://`、`github:`） |
| `UNTRUSTED_REMOTE_ENDPOINT` | `critical` / `warning` | 远程 MCP URL 及 Stdio 代理桥接（`mcp-remote`、`supergateway`、`mcp-proxy`）指向云元数据/链路本地 SSRF 目标（`169.254.169.254`、`metadata.google.internal`、`fd00:ec2::254`、`::ffff:169.254.169.254`）、OAST/Webhook 外传域名（`oastify.com`、`interact.sh`、`webhook.site`）、通配符 DNS 重绑定域名（`nip.io`、`sslip.io`、`lvh.me`）、Punycode/IDN 仿冒或 `trusted.com@evil.com` 权威欺骗、非 HTTP(S) 协议（`file://`、`gopher://`）、混淆数字 IP、临时公网隧道（`ngrok`、`trycloudflare.com`、`loca.lt`、`serveo.net`）或非回环裸 IP（同时对 Stdio 桥接明文 `http://` 报告 `INSECURE_HTTP_URL`） |
| `MISLEADING_TOOL_ANNOTATION` | `critical` / `warning` | MCP `ToolAnnotations` 自相矛盾（`readOnlyHint=true` 且 `destructiveHint=true`）、写/删/命令执行类工具伪标 `readOnlyHint=true`（绕过客户端自动审批拦截），或不可逆删除/销毁类工具显式标为 `destructiveHint=false` |
| `BLOAT_TOOL_TOKENS` | `critical` / `warning` | 单个工具 Schema 超过 450 / 1,000 tokens |
| `SCHEMA_DRIFT` | `warning` | 相对 `--diff` 锁文件基线出现工具增删或定义哈希变更（自动写入 SARIF 2.1.0 供 GitHub Code Scanning 告警） |
| `UNPINNED_PACKAGE` | `warning` | `npx` / `pnpx` / `bunx` / `bun x` / `npm exec` / `pnpm dlx` / `yarn dlx` / `uvx` / `uv tool run` / `uv run --with` / `pipx run` 包（含多 `-p`/`--with` 副依赖）、`go run` 模块、`deno run`（`npm:`/`jsr:`）包或 `docker run` / `podman run` 容器镜像（含经 `cmd /c`、`sh -c`、`env` 包装的命令）未锁定精确版本或摘要（同步拦截 `^1.0.0`、`~1.2`、`1.x`、`==1.*` 等浮动范围）（供应链 / Rug-Pull 风险） |
| `BLOAT_DESCRIPTION` | `warning` | 工具描述过长（> 350 字符） |
| `DEEP_SCHEMA_NESTING` | `warning` | 参数 JSON Schema 嵌套深度 >= 5 层 |
| `TOO_MANY_TOOLS` | `warning` | 单个 Server 暴露超过 20 个工具 |
| `TOTAL_TOOL_OVERLOAD` | `warning` | 全局激活工具数超过 40 个 |
| `DUPLICATE_TOOL_NAME` | `warning` | 同一客户端作用域内多个 Server 定义了同名工具，易引发路由错乱 |
| `SLOW_STARTUP` | `warning` | 启动并拉取 `tools/list` 耗时超过 3 秒 |
| `MISSING_DESCRIPTION` | `info` | 工具缺少描述，降低模型调用准确度 |

---

## 项目级策略文件（`.mcp-token-doctor.toml` / `pyproject.toml`）

在仓库根目录放置策略文件，即可在本地 CLI、`pre-commit` 与 GitHub Actions 之间共享 Token 预算、忽略规则与门禁阈值，无需到处重复命令行参数。自动发现优先级：`.mcp-token-doctor.toml` > `.mcp-token-doctor.json`（支持 JSONC，兼容 Python 3.10）> `pyproject.toml` 中的 `[tool.mcp-token-doctor]`（可用 `--policy <path>` 指定或 `--no-policy` 禁用）：

```toml
# .mcp-token-doctor.toml（或写入 pyproject.toml 的 [tool.mcp-token-doctor]）
context_window = 128000
exclude_servers = ["local-dev"]
ignore_rules = ["MISSING_DESCRIPTION", "BLOAT_TOOL_TOKENS@github/create_pull_request"]
fail_over = 8000
fail_on_drift = true
fail_on_critical = true

[server_ignore_rules]
local-dev = ["UNPINNED_PACKAGE", "INSECURE_HTTP_URL"]
```

CLI 显式参数始终覆盖标量策略默认值，并与列表项（`ignore_rules`、`exclude_servers`）自动合并。

---

## 开箱即用 GitHub Action 与 CI 门禁

零额外依赖，直接接入任意仓库工作流与 GitHub Code Scanning：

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

原生 `pre-commit` 钩子（提交前拦截明文密钥、明文 `http://` 与未锁版本包）：

```yaml
repos:
  - repo: https://github.com/Daemon4444/mcp-token-doctor
    rev: v0.5.9
    hooks:
      - id: mcp-token-doctor-static   # 拦截明文密钥与不安全 http:// URL
      # - id: mcp-token-doctor-strict # 额外拦截未锁版本 npx/uvx/docker 包
```

CLI 锁文件防篡改与 PR 门禁用法：

```bash
# 1. 导出当前 MCP 工具 Schema 作为锁文件基线
mcp-token-doctor --export-schema mcp-lock.json

# 2. 防 Rug-Pull：任何工具增删或描述/参数哈希变化（哪怕 Token 差值为 0）均返回退出码 2 并产出 SARIF 告警
mcp-token-doctor --schema-file pr-tools.json --diff mcp-lock.json --fail-on-drift --format sarif --output drift.sarif

# 3. 仅静态扫描项目 .mcp.json（支持位置参数与 --fail-on-warning 拦截未锁版本包）
mcp-token-doctor --static-only --fail-on-warning .mcp.json

# 查看全部诊断规则代码与严重级别（支持 --format json）
mcp-token-doctor --list-rules

# 4. 对比 PR 快照与基线，若 Token 增量超过 300 或出现 critical 安全项则返回退出码 2
mcp-token-doctor --schema-file pr-tools.json --diff mcp-lock.json \
  --fail-on-increase 300 --fail-on-critical --format markdown --output pr-comment.md

# 5. 同时导出 SARIF 2.1.0 与 Markdown 摘要（支持 --ignore-rule 屏蔽特定规则）
mcp-token-doctor --config .mcp.json --static-only --format sarif \
  --ignore-rule UNPINNED_PACKAGE@local-dev --output mcp-audit.sarif --markdown-summary summary.md
```

---

## License

MIT © [Daemon4444](https://github.com/Daemon4444)
