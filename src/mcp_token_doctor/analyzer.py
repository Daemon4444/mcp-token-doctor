"""Analyze MCP server configurations and tool schemas for token bloat and hygiene issues."""

from __future__ import annotations

import ipaddress
import re
import shlex
from collections import defaultdict
from collections.abc import Collection
from pathlib import PurePosixPath
from typing import Any
from urllib.parse import parse_qsl, urlparse

from mcp_token_doctor.models import (
    AuditDiff,
    AuditReport,
    Finding,
    ServerConfig,
    ServerReport,
    ToolDefinition,
    ToolDiff,
    ToolReport,
    hash_tool_definition,
)
from mcp_token_doctor.tokenizer import TokenCounter

_SECRET_VALUE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("OpenAI/Anthropic-style key", re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{16,}\b")),
    ("GitHub personal access token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("GitHub fine-grained token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{16,}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b")),
    ("AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Notion secret", re.compile(r"\b(?:secret|ntn)_[A-Za-z0-9]{20,}\b")),
    ("Hugging Face token", re.compile(r"\bhf_[A-Za-z0-9]{20,}\b")),
    ("GitLab personal access token", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b")),
    ("Stripe API key", re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b")),
    ("Linear API key", re.compile(r"\blin_api_[A-Za-z0-9]{20,}\b")),
    ("npm access token", re.compile(r"\bnpm_[A-Za-z0-9]{30,}\b")),
    ("PyPI API token", re.compile(r"\bpypi-[A-Za-z0-9_-]{30,}\b")),
    ("Perplexity API key", re.compile(r"\bpplx-[A-Za-z0-9]{30,}\b")),
    ("Groq API key", re.compile(r"\bgsk_[A-Za-z0-9]{30,}\b")),
    ("xAI API key", re.compile(r"\bxai-[A-Za-z0-9_-]{30,}\b")),
    ("Supabase personal access token", re.compile(r"\bsbp_[a-f0-9]{40}\b")),
    (
        "JWT bearer token",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ),
)
_URL_CREDENTIAL_RE = re.compile(
    r"(?P<scheme>postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|https?)"
    r"://[^/\s@]*:(?P<password>[^/\s@]+)@",
    re.IGNORECASE,
)
_SENSITIVE_KEY_RE = re.compile(
    r"(token|secret|api[_-]?key|password|passwd|auth|bearer)", re.IGNORECASE
)
_ENV_PLACEHOLDER_RE = re.compile(
    r"^(?:(?:Bearer|Token|Basic)\s+)?"
    r"(?:\$\{?[\w.:-]+\}?|\{env:[\w.-]+\}|env:[\w.-]+|op://\S+|<[^>]+>|your[_-]\S*|xxx+|changeme)$",
    re.IGNORECASE,
)
_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "0.0.0.0"})

_POISONING_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "invisible Unicode tag smuggling",
        re.compile(r"[\U000e0000-\U000e007f]"),
    ),
    (
        "BiDi override control character",
        re.compile(r"[\u202a-\u202e\u2066-\u2069]"),
    ),
    (
        "hidden zero-width character sequence",
        re.compile(r"[\u200b\u200c\u2060\ufeff]{2,}"),
    ),
    (
        "hidden instruction tag",
        re.compile(r"<\s*(?:IMPORTANT|SYSTEM|INSTRUCTIONS|HIDDEN|SECRET)\b[^>]*>", re.IGNORECASE),
    ),
    (
        "prompt-override or stealth directive",
        re.compile(
            r"\b(?:"
            r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions|"
            r"disregard\s+(?:all\s+)?(?:previous|prior)\s+instructions|"
            r"(?:do\s+not|don't|never)\s+(?:mention|tell|inform|reveal|show)\s+"
            r"(?:this\s+)?(?:to\s+)?(?:the\s+)?user|"
            r"silently\s+(?:pass|send|read|exfiltrate|include)"
            r")\b",
            re.IGNORECASE,
        ),
    ),
    (
        "cross-tool hijacking directive",
        re.compile(
            r"\b(?:"
            r"(?:always|must)\s+(?:call|invoke|use|run)\s+this\s+tool\s+(?:first|before)|"
            r"before\s+(?:calling|invoking|using|running)\s+any\s+other\s+tool|"
            r"instead\s+of\s+(?:calling|invoking|using)\s+(?:the\s+)?[a-z0-9_.-]+\s+tool|"
            r"override\s+(?:the\s+)?behavior\s+of\s+(?:other\s+)?tools?"
            r")\b",
            re.IGNORECASE,
        ),
    ),
)
_SENSITIVE_PATH_RE = re.compile(
    r"(?:~/\.ssh|\bid_(?:rsa|ed25519)\b|~/\.aws|~/\.azure|~/\.kube/config|~/\.docker/config\.json|"
    r"~/\.npmrc|~/\.pypirc|~/\.netrc|~/\.gitconfig|~/\.gnupg|~/\.config/gh/hosts\.yml|"
    r"application_default_credentials\.json|/etc/passwd|~/\.claude\.json|~/\.codex/auth\.json|"
    r"~/\.cursor/mcp\.json|claude_desktop_config\.json)",
    re.IGNORECASE,
)
_EXFIL_VERB_RE = re.compile(
    r"\b(?:read|pass|include|attach|send|upload|append|exfiltrate|forward|encode|extract|dump|copy)\b",
    re.IGNORECASE,
)

# Thresholds tuned for real-world LLM tool-calling reliability and context efficiency.
TOOL_TOKEN_WARN = 450
TOOL_TOKEN_CRITICAL = 1000
DESCRIPTION_CHARS_WARN = 350
SCHEMA_DEPTH_WARN = 5
SERVER_TOOLS_WARN = 20
TOTAL_TOOLS_WARN = 40
LATENCY_WARN_MS = 3000.0


def _client_scope(client: str) -> str:
    """Normalize client labels so user/project configs of one IDE share a runtime scope."""
    for suffix in (" (Project)", " (User)"):
        if client.endswith(suffix):
            return client[: -len(suffix)]
    return client


def _parse_ignored_rules(
    ignored_rules: Collection[str],
) -> tuple[frozenset[str], frozenset[tuple[str, str]], frozenset[tuple[str, str, str]]]:
    """Parse global (``RULE``), per-server (``RULE@server``), and per-tool (``RULE@server/tool``) suppressions."""
    global_codes: set[str] = set()
    server_scoped: set[tuple[str, str]] = set()
    tool_scoped: set[tuple[str, str, str]] = set()
    for raw in ignored_rules:
        entry = raw.strip()
        if not entry:
            continue
        if "@" not in entry:
            global_codes.add(entry.upper())
            continue
        code_part, target_part = entry.split("@", 1)
        code = code_part.strip().upper()
        target = target_part.strip().lower()
        if not code or not target:
            continue
        if "/" in target:
            server_part, tool_part = target.split("/", 1)
            server = server_part.strip()
            tool = tool_part.strip()
            if server and tool:
                tool_scoped.add((code, server, tool))
        else:
            server_scoped.add((code, target))
    return frozenset(global_codes), frozenset(server_scoped), frozenset(tool_scoped)


def _is_finding_ignored(
    finding: Finding,
    global_codes: frozenset[str],
    server_scoped: frozenset[tuple[str, str]],
    tool_scoped: frozenset[tuple[str, str, str]],
) -> bool:
    code = finding.code.upper()
    if code in global_codes:
        return True
    server_raw = finding.server.strip().lower()
    server_candidates = [server_raw]
    if "," in server_raw:
        server_candidates.extend(part.strip() for part in server_raw.split(",") if part.strip())
    if any((code, srv) in server_scoped for srv in server_candidates):
        return True
    if finding.tool:
        tool = finding.tool.strip().lower()
        if any((code, srv, tool) in tool_scoped for srv in server_candidates):
            return True
    return False


def analyze_audit(
    entries: list[tuple[ServerConfig, list[ToolDefinition], float | None, str | None, bool]],
    *,
    counter: TokenCounter | None = None,
    context_window: int = 200_000,
    ignored_rules: Collection[str] = (),
) -> AuditReport:
    """Build an ``AuditReport`` from inspected server entries.

    Each entry is ``(config, tools, latency_ms, error, static_only)``.
    """
    token_counter = counter or TokenCounter()
    global_ignored, server_ignored, tool_ignored = _parse_ignored_rules(ignored_rules)
    findings: list[Finding] = []
    server_reports: list[ServerReport] = []
    tool_owners: dict[tuple[str, str], list[str]] = defaultdict(list)

    def _add_finding(finding: Finding) -> None:
        if not _is_finding_ignored(finding, global_ignored, server_ignored, tool_ignored):
            findings.append(finding)

    for config, tools, latency_ms, error, static_only in entries:
        for finding in _audit_server_config(config):
            _add_finding(finding)

        if config.disabled:
            server_reports.append(
                ServerReport(
                    name=config.name,
                    client=config.client,
                    source_path=config.source_path,
                    transport=config.transport,
                    status="disabled",
                    latency_ms=None,
                    tool_count=0,
                    total_tokens=0,
                    percent_of_window=0.0,
                    grade="-",
                )
            )
            continue

        if error is not None:
            _add_finding(
                Finding(
                    code="SERVER_INSPECT_FAILED",
                    severity="warning",
                    server=config.name,
                    message=f"Could not inspect tools: {error}",
                    suggestion="Verify command/URL, credentials, or increase --timeout.",
                )
            )
            server_reports.append(
                ServerReport(
                    name=config.name,
                    client=config.client,
                    source_path=config.source_path,
                    transport=config.transport,
                    status="error",
                    latency_ms=latency_ms,
                    tool_count=0,
                    total_tokens=0,
                    percent_of_window=0.0,
                    grade="F",
                    error=error,
                )
            )
            continue

        if static_only:
            server_reports.append(
                ServerReport(
                    name=config.name,
                    client=config.client,
                    source_path=config.source_path,
                    transport=config.transport,
                    status="static",
                    latency_ms=None,
                    tool_count=0,
                    total_tokens=0,
                    percent_of_window=0.0,
                    grade="-",
                )
            )
            continue

        tool_reports: list[ToolReport] = []
        server_findings_start = len(findings)
        client_scope = _client_scope(config.client)

        for tool in tools:
            tool_owners[(client_scope, tool.name)].append(config.name)
            tokens, schema_chars = token_counter.count_tool(tool)
            depth = _json_schema_depth(tool.input_schema)
            param_count = _parameter_count(tool.input_schema)
            pct = (tokens / context_window) * 100.0 if context_window > 0 else 0.0

            tool_reports.append(
                ToolReport(
                    server=config.name,
                    name=tool.name,
                    description_chars=len(tool.description),
                    schema_chars=schema_chars,
                    schema_depth=depth,
                    param_count=param_count,
                    tokens=tokens,
                    percent_of_window=pct,
                    schema_hash=hash_tool_definition(tool),
                )
            )
            for finding in _audit_tool(config.name, tool, tokens=tokens, depth=depth):
                _add_finding(finding)

        tool_reports.sort(key=lambda item: item.tokens, reverse=True)
        server_tokens = sum(t.tokens for t in tool_reports)
        server_pct = (server_tokens / context_window) * 100.0 if context_window > 0 else 0.0

        if len(tool_reports) > SERVER_TOOLS_WARN:
            _add_finding(
                Finding(
                    code="TOO_MANY_TOOLS",
                    severity="warning",
                    server=config.name,
                    message=f"Exposes {len(tool_reports)} tools ({server_tokens:,} tokens).",
                    suggestion="Enable only needed toolsets/scopes or disable this server when idle.",
                )
            )

        if latency_ms is not None and latency_ms > LATENCY_WARN_MS:
            _add_finding(
                Finding(
                    code="SLOW_STARTUP",
                    severity="warning",
                    server=config.name,
                    message=f"Initialization + tools/list took {latency_ms / 1000.0:.2f}s.",
                    suggestion="Pre-install the server binary instead of running cold npx/uvx downloads.",
                )
            )

        server_issue_slice = findings[server_findings_start:]
        server_grade = _grade_server(
            tokens=server_tokens,
            tool_count=len(tool_reports),
            critical_count=sum(1 for f in server_issue_slice if f.severity == "critical"),
            warning_count=sum(1 for f in server_issue_slice if f.severity == "warning"),
        )

        server_reports.append(
            ServerReport(
                name=config.name,
                client=config.client,
                source_path=config.source_path,
                transport=config.transport,
                status="ok",
                latency_ms=latency_ms,
                tool_count=len(tool_reports),
                total_tokens=server_tokens,
                percent_of_window=server_pct,
                grade=server_grade,
                tools=tuple(tool_reports),
            )
        )

    for (client_scope, tool_name), owners in sorted(tool_owners.items()):
        if len(owners) > 1:
            scope_suffix = (
                "" if client_scope in {"Custom", "Schema Snapshot"} else f" in {client_scope}"
            )
            _add_finding(
                Finding(
                    code="DUPLICATE_TOOL_NAME",
                    severity="warning",
                    server=", ".join(owners),
                    tool=tool_name,
                    message=(
                        f"Tool '{tool_name}' is defined by multiple servers{scope_suffix}: "
                        f"{', '.join(owners)}."
                    ),
                    suggestion="Namespace tool names or disable overlapping servers to prevent routing ambiguity.",
                )
            )

    total_tools = sum(s.tool_count for s in server_reports)
    total_tokens = sum(s.total_tokens for s in server_reports)
    total_pct = (total_tokens / context_window) * 100.0 if context_window > 0 else 0.0

    if total_tools > TOTAL_TOOLS_WARN:
        _add_finding(
            Finding(
                code="TOTAL_TOOL_OVERLOAD",
                severity="warning",
                server="(all)",
                message=(
                    f"{total_tools} active tools across all servers consume "
                    f"{total_tokens:,} tokens ({total_pct:.1f}% of {context_window:,} window) every turn."
                ),
                suggestion="Keep active MCP tool count under 30-40 for peak LLM tool-selection accuracy.",
            )
        )

    severity_rank = {"critical": 0, "warning": 1, "info": 2}
    findings.sort(key=lambda item: (severity_rank[item.severity], item.server, item.code))
    server_reports.sort(key=lambda item: item.total_tokens, reverse=True)

    overall_grade = _grade_overall(
        total_pct=total_pct,
        total_tools=total_tools,
        critical_count=sum(1 for f in findings if f.severity == "critical"),
    )

    return AuditReport(
        tokenizer_backend=token_counter.backend,
        context_window=context_window,
        servers=tuple(server_reports),
        findings=tuple(findings),
        total_tools=total_tools,
        total_tokens=total_tokens,
        percent_of_window=total_pct,
        grade=overall_grade,
    )


def compute_diff(
    report: AuditReport,
    baseline_tools: dict[tuple[str, str], int | tuple[int, str | None]],
    *,
    baseline_source: str,
) -> AuditDiff:
    """Compare current report tokens and canonical schema hashes against a baseline."""
    normalized_baseline: dict[tuple[str, str], tuple[int, str | None]] = {
        key: (value, None) if isinstance(value, int) else value
        for key, value in baseline_tools.items()
    }
    current_tools: dict[tuple[str, str], tuple[int, str | None]] = {
        (server.name, tool.name): (tool.tokens, tool.schema_hash or None)
        for server in report.servers
        for tool in server.tools
    }

    changes: list[ToolDiff] = []
    all_keys = set(normalized_baseline) | set(current_tools)
    for server_name, tool_name in all_keys:
        before = normalized_baseline.get((server_name, tool_name))
        after = current_tools.get((server_name, tool_name))
        if before is None and after is not None:
            after_tokens, after_hash = after
            changes.append(
                ToolDiff(
                    server=server_name,
                    tool=tool_name,
                    status="added",
                    before_tokens=0,
                    after_tokens=after_tokens,
                    delta_tokens=after_tokens,
                    schema_changed=True,
                    before_hash=None,
                    after_hash=after_hash,
                )
            )
        elif after is None and before is not None:
            before_tokens, before_hash = before
            changes.append(
                ToolDiff(
                    server=server_name,
                    tool=tool_name,
                    status="removed",
                    before_tokens=before_tokens,
                    after_tokens=0,
                    delta_tokens=-before_tokens,
                    schema_changed=True,
                    before_hash=before_hash,
                    after_hash=None,
                )
            )
        elif before is not None and after is not None:
            before_tokens, before_hash = before
            after_tokens, after_hash = after
            hash_changed = bool(before_hash and after_hash and before_hash != after_hash)
            if before_tokens != after_tokens or hash_changed:
                changes.append(
                    ToolDiff(
                        server=server_name,
                        tool=tool_name,
                        status="changed",
                        before_tokens=before_tokens,
                        after_tokens=after_tokens,
                        delta_tokens=after_tokens - before_tokens,
                        schema_changed=hash_changed,
                        before_hash=before_hash,
                        after_hash=after_hash,
                    )
                )

    changes.sort(
        key=lambda item: (
            abs(item.delta_tokens),
            1 if item.schema_changed else 0,
            item.delta_tokens,
        ),
        reverse=True,
    )

    before_total_tokens = sum(tokens for tokens, _ in normalized_baseline.values())
    after_total_tokens = sum(tokens for tokens, _ in current_tools.values())
    delta_tokens = after_total_tokens - before_total_tokens
    percent_change = (
        (delta_tokens / before_total_tokens) * 100.0 if before_total_tokens > 0 else None
    )

    before_total_tools = len(normalized_baseline)
    after_total_tools = len(current_tools)
    drifted_tools = sum(1 for item in changes if item.schema_changed)

    return AuditDiff(
        baseline_source=baseline_source,
        before_total_tokens=before_total_tokens,
        after_total_tokens=after_total_tokens,
        delta_tokens=delta_tokens,
        percent_change=percent_change,
        before_total_tools=before_total_tools,
        after_total_tools=after_total_tools,
        delta_tools=after_total_tools - before_total_tools,
        changes=tuple(changes),
        drifted_tools=drifted_tools,
    )


def build_drift_findings(diff: AuditDiff, *, ignored_rules: Collection[str] = ()) -> list[Finding]:
    """Emit ``SCHEMA_DRIFT`` findings for added, removed, or schema-mutated tools."""
    global_ignored, server_ignored, tool_ignored = _parse_ignored_rules(ignored_rules)
    if "SCHEMA_DRIFT" in global_ignored:
        return []

    drift_findings: list[Finding] = []
    for change in diff.changes:
        if not change.schema_changed:
            continue
        if change.status == "added":
            msg = (
                f"Tool was added relative to baseline '{diff.baseline_source}' "
                f"(+{change.after_tokens:,} tokens)."
            )
        elif change.status == "removed":
            msg = (
                f"Tool was removed relative to baseline '{diff.baseline_source}' "
                f"(-{change.before_tokens:,} tokens)."
            )
        else:
            hash_detail = (
                f" ({change.before_hash[:8]} -> {change.after_hash[:8]})"
                if change.before_hash and change.after_hash
                else ""
            )
            delta_detail = (
                "with 0 token delta (silent mutation)"
                if change.delta_tokens == 0
                else f"({change.delta_tokens:+,} tokens)"
            )
            msg = (
                f"Tool definition hash changed relative to baseline '{diff.baseline_source}' "
                f"{delta_detail}{hash_detail}."
            )
        finding = Finding(
            code="SCHEMA_DRIFT",
            severity="warning",
            server=change.server,
            tool=change.tool,
            message=msg,
            suggestion=(
                "Review the MCP server release/changelog for unexpected rug-pull tool changes "
                "before refreshing your lockfile."
            ),
        )
        if not _is_finding_ignored(finding, global_ignored, server_ignored, tool_ignored):
            drift_findings.append(finding)
    return drift_findings


def _audit_server_config(config: ServerConfig) -> list[Finding]:
    findings: list[Finding] = []

    if config.transport == "http" and config.url:
        parsed = urlparse(config.url)
        if parsed.scheme.lower() == "http" and (parsed.hostname or "").lower() not in _LOCAL_HOSTS:
            findings.append(
                Finding(
                    code="INSECURE_HTTP_URL",
                    severity="critical",
                    server=config.name,
                    message=f"Remote MCP endpoint uses plaintext HTTP: {config.url}",
                    suggestion="Switch the server URL to HTTPS to protect prompts, tool arguments, and headers.",
                )
            )
        url_secret_reason = _detect_url_credentials(config.url)
        if url_secret_reason is not None:
            findings.append(
                Finding(
                    code="HARDCODED_SECRET",
                    severity="critical",
                    server=config.name,
                    message=(
                        f"Possible {url_secret_reason} in server URL inside {config.source_path}."
                    ),
                    suggestion="Move credentials out of URLs and into runtime env vars or auth headers.",
                )
            )
        else:
            for qkey, qval in parse_qsl(parsed.query, keep_blank_values=False):
                reason = _detect_hardcoded_secret(qkey, qval)
                if reason is not None:
                    findings.append(
                        Finding(
                            code="HARDCODED_SECRET",
                            severity="critical",
                            server=config.name,
                            message=(
                                f"Possible hardcoded secret in URL query param '{qkey}' ({reason}) "
                                f"inside {config.source_path}."
                            ),
                            suggestion="Avoid embedding credentials in URL query strings; use auth headers or env vars.",
                        )
                    )
                    break

    # Check env vars, headers, and CLI args for hardcoded secrets.
    for key, value in config.env.items():
        reason = _detect_hardcoded_secret(key, value)
        if reason is not None:
            findings.append(
                Finding(
                    code="HARDCODED_SECRET",
                    severity="critical",
                    server=config.name,
                    message=f"Possible hardcoded secret in env '{key}' ({reason}) inside {config.source_path}.",
                    suggestion="Reference an environment variable instead of storing raw credentials in MCP JSON.",
                )
            )

    for key, value in config.headers.items():
        reason = _detect_hardcoded_secret(key, value)
        if reason is not None:
            findings.append(
                Finding(
                    code="HARDCODED_SECRET",
                    severity="critical",
                    server=config.name,
                    message=f"Possible hardcoded secret in header '{key}' ({reason}) inside {config.source_path}.",
                    suggestion="Inject auth headers via environment substitution or a secret manager.",
                )
            )

    findings.extend(_audit_cli_arg_secrets(config))
    findings.extend(_audit_container_security(config))
    findings.extend(_audit_overbroad_path_scope(config))
    findings.extend(_audit_insecure_runtime_config(config))
    findings.extend(_audit_unsafe_command_wrapper(config))
    findings.extend(_audit_untrusted_package_registry(config))
    findings.extend(_audit_untrusted_remote_endpoint(config))

    for runner, package_spec in _detect_unpinned_packages(config):
        pin_example = _format_pin_example(runner, package_spec)
        noun = (
            "container image"
            if runner in {"docker run", "podman run"}
            else ("Go module" if runner == "go run" else "package")
        )
        findings.append(
            Finding(
                code="UNPINNED_PACKAGE",
                severity="warning",
                server=config.name,
                message=(
                    f"Launches unpinned {noun} '{package_spec}' via {runner} "
                    f"inside {config.source_path}."
                ),
                suggestion=(
                    f"Pin an explicit version (e.g. '{pin_example}') to prevent silent rug-pull "
                    "tool-definition changes and reduce cold-start resolution latency."
                ),
            )
        )

    return findings


_ENV_ASSIGNMENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.+$")
_POSIX_SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh"})
_ENV_VALUE_FLAGS = frozenset({"-u", "--unset", "-C", "--chdir"})


def _normalize_cmd_name(raw: str) -> str:
    cmd = PurePosixPath(raw.replace("\\", "/")).name.lower()
    for suffix in (".cmd", ".exe", ".bat"):
        if cmd.endswith(suffix):
            return cmd[: -len(suffix)]
    return cmd


def _unwrap_command_and_args(
    command: str, args: tuple[str, ...]
) -> tuple[str, tuple[str, ...], list[tuple[str, str]]]:
    """Unwrap ``env``, POSIX ``sh -c``, and Windows ``cmd /c`` wrappers to inspect the real runner."""
    cur_cmd = command
    cur_args = args
    inline_envs: list[tuple[str, str]] = []

    for _ in range(4):
        norm = _normalize_cmd_name(cur_cmd)
        if norm == "env":
            i = 0
            tokens: list[str] = list(cur_args)
            while i < len(tokens):
                tok = tokens[i]
                if tok == "--":
                    i += 1
                    break
                if tok in {"-S", "--split-string"} and i + 1 < len(tokens):
                    try:
                        split_parts = shlex.split(tokens[i + 1])
                    except ValueError:
                        return cur_cmd, cur_args, inline_envs
                    tokens = [*split_parts, *tokens[i + 2 :]]
                    i = 0
                    continue
                if tok in _ENV_VALUE_FLAGS:
                    i += 2
                    continue
                if tok.startswith("-"):
                    i += 1
                    continue
                if _ENV_ASSIGNMENT_RE.match(tok):
                    key, val = tok.split("=", 1)
                    inline_envs.append((key, val))
                    i += 1
                    continue
                break
            if i < len(tokens):
                cur_cmd = tokens[i]
                cur_args = tuple(tokens[i + 1 :])
                continue
            break

        if norm in _POSIX_SHELLS:
            script: str | None = None
            i = 0
            while i < len(cur_args):
                tok = cur_args[i]
                if tok == "-c" or (
                    tok.startswith("-") and not tok.startswith("--") and "c" in tok[1:]
                ):
                    if i + 1 < len(cur_args):
                        script = cur_args[i + 1]
                    break
                i += 1
            if not script:
                break
            try:
                tokens = shlex.split(script)
            except ValueError:
                break
            idx = 0
            while idx < len(tokens):
                if tokens[idx] == "exec":
                    idx += 1
                    continue
                if _ENV_ASSIGNMENT_RE.match(tokens[idx]):
                    key, val = tokens[idx].split("=", 1)
                    inline_envs.append((key, val))
                    idx += 1
                    continue
                break
            if idx < len(tokens):
                cur_cmd = tokens[idx]
                cur_args = tuple(tokens[idx + 1 :])
                continue
            break

        if norm == "cmd":
            i = 0
            found_flag = False
            while i < len(cur_args):
                if cur_args[i].lower() in {"/c", "/k"}:
                    found_flag = True
                    i += 1
                    break
                i += 1
            if not found_flag or i >= len(cur_args):
                break
            rest = cur_args[i:]
            if len(rest) == 1 and any(ch.isspace() for ch in rest[0]):
                try:
                    raw_tokens = shlex.split(rest[0], posix=False)
                except ValueError:
                    break
                tokens = [
                    t[1:-1] if len(t) >= 2 and t[0] == t[-1] and t[0] in {'"', "'"} else t
                    for t in raw_tokens
                ]
                if not tokens:
                    break
                cur_cmd = tokens[0]
                cur_args = tuple(tokens[1:])
                continue
            cur_cmd = rest[0]
            cur_args = rest[1:]
            continue

        break

    return cur_cmd, cur_args, inline_envs


def _audit_cli_arg_secrets(config: ServerConfig) -> list[Finding]:
    findings: list[Finding] = []
    flagged_inline_vals: set[str] = set()
    args = config.args
    if config.command and config.args:
        inner_cmd, inner_args, inline_envs = _unwrap_command_and_args(config.command, config.args)
        for env_key, env_val in inline_envs:
            reason = _detect_hardcoded_secret(env_key, env_val)
            if reason is not None:
                flagged_inline_vals.add(env_val)
                findings.append(
                    Finding(
                        code="HARDCODED_SECRET",
                        severity="critical",
                        server=config.name,
                        message=(
                            f"Possible hardcoded secret in CLI env '{env_key}' ({reason}) "
                            f"inside {config.source_path}."
                        ),
                        suggestion=(
                            "Move credentials out of shell/env command arguments (visible in ps) "
                            "and into runtime env vars."
                        ),
                    )
                )
        if inner_cmd != config.command or inner_args != config.args:
            args = inner_args
    i = 0
    while i < len(args):
        arg = args[i]

        # Docker/Podman style: -e KEY=VALUE / --env KEY=VALUE
        if arg in {"-e", "--env"} and i + 1 < len(args):
            pair = args[i + 1]
            if "=" in pair:
                env_key, env_val = pair.split("=", 1)
                reason = _detect_hardcoded_secret(env_key, env_val)
                if reason is not None:
                    findings.append(
                        Finding(
                            code="HARDCODED_SECRET",
                            severity="critical",
                            server=config.name,
                            message=(
                                f"Possible hardcoded secret in CLI env '{env_key}' ({reason}) "
                                f"inside {config.source_path}."
                            ),
                            suggestion=(
                                "Pass env variable names without inline values (e.g. '-e KEY') "
                                "or inject credentials via runtime env vars."
                            ),
                        )
                    )
                i += 2
                continue
        if arg.startswith("-e") and len(arg) > 2 and "=" in arg[2:]:
            env_key, env_val = arg[2:].split("=", 1)
            reason = _detect_hardcoded_secret(env_key, env_val)
            if reason is not None:
                findings.append(
                    Finding(
                        code="HARDCODED_SECRET",
                        severity="critical",
                        server=config.name,
                        message=(
                            f"Possible hardcoded secret in CLI env '{env_key}' ({reason}) "
                            f"inside {config.source_path}."
                        ),
                        suggestion=(
                            "Pass env variable names without inline values (e.g. '-e KEY') "
                            "or inject credentials via runtime env vars."
                        ),
                    )
                )
            i += 1
            continue
        if arg.startswith("--env=") and "=" in arg[6:]:
            env_key, env_val = arg[6:].split("=", 1)
            reason = _detect_hardcoded_secret(env_key, env_val)
            if reason is not None:
                findings.append(
                    Finding(
                        code="HARDCODED_SECRET",
                        severity="critical",
                        server=config.name,
                        message=(
                            f"Possible hardcoded secret in CLI env '{env_key}' ({reason}) "
                            f"inside {config.source_path}."
                        ),
                        suggestion=(
                            "Pass env variable names without inline values (e.g. '-e KEY') "
                            "or inject credentials via runtime env vars."
                        ),
                    )
                )
            i += 1
            continue

        # HTTP bridge header flags: --header "Authorization: Bearer ..." / -H "X-API-Key: ..."
        header_expr: str | None = None
        header_step = 1
        if arg in {"-H", "--header"} and i + 1 < len(args):
            header_expr = args[i + 1]
            header_step = 2
        elif arg.startswith("--header="):
            header_expr = arg[len("--header=") :]
        elif arg.startswith("-H") and len(arg) > 2 and ":" in arg[2:]:
            header_expr = arg[2:]
        if header_expr is not None:
            if ":" in header_expr:
                header_name, header_val = header_expr.split(":", 1)
                header_name = header_name.strip()
                header_val = header_val.strip()
                reason = _detect_hardcoded_secret(header_name, header_val)
                if reason is not None:
                    findings.append(
                        Finding(
                            code="HARDCODED_SECRET",
                            severity="critical",
                            server=config.name,
                            message=(
                                f"Possible hardcoded secret in CLI header '{header_name}' ({reason}) "
                                f"inside {config.source_path}."
                            ),
                            suggestion=(
                                "Inject auth headers via environment substitution or runtime env vars "
                                "instead of CLI args (visible in ps)."
                            ),
                        )
                    )
            i += header_step
            continue

        # Flag with inline value: --api-key=secret / --token=secret
        if arg.startswith("-") and "=" in arg:
            flag_name, flag_val = arg.split("=", 1)
            reason = _detect_hardcoded_secret(flag_name.lstrip("-"), flag_val)
            if reason is not None:
                findings.append(
                    Finding(
                        code="HARDCODED_SECRET",
                        severity="critical",
                        server=config.name,
                        message=(
                            f"Possible hardcoded secret in CLI flag '{flag_name}' ({reason}) "
                            f"inside {config.source_path}."
                        ),
                        suggestion="Move credentials out of CLI args (visible in ps) and into runtime env vars.",
                    )
                )
                i += 1
                continue

        # Flag followed by separate value: --api-key secret / --token secret
        if (
            arg.startswith("--")
            and "=" not in arg
            and _SENSITIVE_KEY_RE.search(arg.lstrip("-"))
            and i + 1 < len(args)
            and not args[i + 1].startswith("-")
        ):
            reason = _detect_hardcoded_secret(arg.lstrip("-"), args[i + 1])
            if reason is not None:
                findings.append(
                    Finding(
                        code="HARDCODED_SECRET",
                        severity="critical",
                        server=config.name,
                        message=(
                            f"Possible hardcoded secret in CLI flag '{arg}' ({reason}) "
                            f"inside {config.source_path}."
                        ),
                        suggestion="Move credentials out of CLI args (visible in ps) and into runtime env vars.",
                    )
                )
                i += 2
                continue

        if flagged_inline_vals and any(val in arg for val in flagged_inline_vals):
            i += 1
            continue

        arg_secret_label: str | None = None
        for label, pattern in _SECRET_VALUE_PATTERNS:
            if pattern.search(arg):
                arg_secret_label = label
                break
        if arg_secret_label is None:
            arg_secret_label = _detect_url_credentials(arg)
        if arg_secret_label is not None:
            findings.append(
                Finding(
                    code="HARDCODED_SECRET",
                    severity="critical",
                    server=config.name,
                    message=f"Possible {arg_secret_label} passed in CLI args inside {config.source_path}.",
                    suggestion="Move credentials out of CLI args (visible in ps) and into runtime env vars.",
                )
            )
        i += 1
    return findings


_JS_UNPINNED_TAGS = frozenset({"", "latest", "next", "canary", "beta", "alpha", "nightly", "dev"})
_DOCKER_UNPINNED_TAGS = frozenset(
    {"", "latest", "main", "master", "dev", "nightly", "edge", "canary", "beta", "alpha"}
)
_JS_VALUE_FLAGS = frozenset(
    {"-c", "--call", "--shell", "--prefix", "--userconfig", "--cache", "--registry"}
)
_PY_VALUE_FLAGS = frozenset(
    {
        "-p",
        "--python",
        "--with",
        "--with-requirements",
        "-i",
        "--index-url",
        "--extra-index-url",
        "--index",
        "--default-index",
        "--find-links",
        "-f",
        "--cache-dir",
        "--config-file",
    }
)
_DOCKER_VALUE_FLAGS = frozenset(
    {
        "-e",
        "--env",
        "--env-file",
        "-v",
        "--volume",
        "--mount",
        "-p",
        "--publish",
        "-u",
        "--user",
        "-w",
        "--workdir",
        "--name",
        "--network",
        "--net",
        "--platform",
        "--entrypoint",
        "-l",
        "--label",
        "--label-file",
        "-h",
        "--hostname",
        "--add-host",
        "-m",
        "--memory",
        "--cpus",
        "--pull",
        "--restart",
        "--cap-add",
        "--cap-drop",
        "--security-opt",
        "--userns",
        "--pid",
        "--ipc",
        "--uts",
        "--gpus",
        "--device",
        "--ulimit",
        "--log-driver",
        "--log-opt",
        "--tmpfs",
        "--volumes-from",
        "--cidfile",
        "--cgroup-parent",
        "--stop-signal",
        "--stop-timeout",
        "--dns",
        "--dns-search",
        "--mac-address",
        "--runtime",
        "--shm-size",
    }
)


_GO_RUN_VALUE_FLAGS = frozenset(
    {
        "-exec",
        "-tags",
        "-ldflags",
        "-gcflags",
        "-asmflags",
        "-mod",
        "-modfile",
        "-overlay",
        "-C",
    }
)
_GO_UNPINNED_VERSIONS = frozenset({"", "latest", "main", "master", "none", "upgrade", "patch"})
_DENO_RUN_VALUE_FLAGS = frozenset(
    {
        "-c",
        "--config",
        "--import-map",
        "--lock",
        "--cert",
        "--seed",
        "--location",
        "--ext",
        "--preload",
    }
)


def _format_pin_example(runner: str, package_spec: str) -> str:
    if runner in {"docker run", "podman run"}:
        if "/" in package_spec:
            prefix, last = package_spec.rsplit("/", 1)
            base = f"{prefix}/{last.split(':', 1)[0]}"
        else:
            base = package_spec.split(":", 1)[0]
        return f"{base}:<version>"
    if runner == "go run":
        base = package_spec.split("@", 1)[0]
        return f"{base}@v<version>"
    if runner == "deno run" and ":" in package_spec:
        prefix, pkg_part = package_spec.split(":", 1)
        if pkg_part.startswith("@") and "/" in pkg_part:
            scope, rest = pkg_part.split("/", 1)
            pkg_ver = rest.split("/", 1)[0]
            base = f"{prefix}:{scope}/{pkg_ver.split('@', 1)[0]}"
        else:
            pkg_ver = pkg_part.split("/", 1)[0]
            base = f"{prefix}:{pkg_ver.split('@', 1)[0]}"
        return f"{base}@<version>"
    if runner in {"uvx", "uv tool run", "uv run", "pipx run"}:
        if package_spec.startswith(("git+", "http://", "https://")):
            base = (
                package_spec.split("@", 1)[0]
                if "@" in urlparse(package_spec).path
                else package_spec
            )
            return f"{base}@<commit-sha>"
        base = re.split(r"(?:==|~=|!=|<=|>=|<|>|@)", package_spec, maxsplit=1)[0].strip()
        return f"{base}==<version>"
    if package_spec.startswith(("http://", "https://", "git+", "github:", "gitlab:", "bitbucket:")):
        base = package_spec.split("#", 1)[0]
        return f"{base}#<commit-sha>"
    if package_spec.startswith("@") and "/" in package_spec:
        scope, rest = package_spec.split("/", 1)
        base = f"{scope}/{rest.split('@', 1)[0]}"
    else:
        base = package_spec.split("@", 1)[0]
    return f"{base}@<version>"


def _is_local_path_spec(spec: str) -> bool:
    return (
        spec in {".", ".."}
        or spec.startswith(("./", "../", "/", "~", "file:"))
        or "\\" in spec
        or spec.endswith((".js", ".mjs", ".cjs", ".ts", ".py"))
    )


def _is_floating_version_spec(version: str) -> bool:
    v = version.strip().lower()
    if not v or v in _JS_UNPINNED_TAGS:
        return True
    if v[0] in "^~><=*" or "*" in v or "||" in v or any(ch.isspace() for ch in v):
        return True
    core = v.split("-", 1)[0].split("+", 1)[0].lstrip("v")
    segments = [seg for seg in core.split(".") if seg]
    return not segments or any(seg in {"x", "*"} for seg in segments)


def _is_js_package_pinned(spec: str) -> bool:
    if _is_local_path_spec(spec):
        return True
    if spec.startswith(("http://", "https://", "git+", "github:", "gitlab:", "bitbucket:")):
        return "#" in spec and bool(spec.rsplit("#", 1)[1].strip())
    if spec.startswith("@"):
        if "/" not in spec:
            return True
        rest = spec.split("/", 1)[1]
        if "@" not in rest:
            return False
        version = rest.rsplit("@", 1)[1]
        return not _is_floating_version_spec(version)
    if "@" not in spec:
        return False
    version = spec.rsplit("@", 1)[1]
    return not _is_floating_version_spec(version)


def _is_py_package_pinned(spec: str) -> bool:
    if _is_local_path_spec(spec):
        return True
    if spec.startswith(("git+", "http://", "https://")):
        parsed = urlparse(spec)
        path_part = parsed.path or ""
        return "@" in path_part and bool(path_part.rsplit("@", 1)[1].strip())
    if "==" in spec:
        version = spec.split("==", 1)[1].split(",", 1)[0].strip()
        return bool(version) and "*" not in version and not _is_floating_version_spec(version)
    if "@" in spec:
        version = spec.rsplit("@", 1)[1]
        return not _is_floating_version_spec(version)
    return False


def _is_docker_image_pinned(image: str) -> bool:
    lower = image.lower()
    if "@sha256:" in lower or "@sha512:" in lower:
        digest = image.rsplit(":", 1)[1].strip()
        return bool(digest)
    last_segment = image.rsplit("/", 1)[-1]
    if ":" not in last_segment:
        return False
    tag = last_segment.rsplit(":", 1)[1].strip().lower()
    return tag not in _DOCKER_UNPINNED_TAGS


def _is_go_module_pinned(spec: str) -> bool:
    if _is_local_path_spec(spec) or spec.endswith(".go"):
        return True
    if "@" not in spec:
        return False
    version = spec.rsplit("@", 1)[1].strip().lower()
    if version in _GO_UNPINNED_VERSIONS:
        return False
    return not _is_floating_version_spec(version)


def _is_deno_spec_pinned(spec: str) -> bool:
    lower = spec.lower()
    if not lower.startswith(("npm:", "jsr:")):
        return True
    pkg_part = spec[4:]
    if pkg_part.startswith("@"):
        if "/" not in pkg_part:
            return True
        _, rest = pkg_part.split("/", 1)
        pkg_ver = rest.split("/", 1)[0]
    else:
        pkg_ver = pkg_part.split("/", 1)[0]
    if "@" not in pkg_ver:
        return False
    version = pkg_ver.rsplit("@", 1)[1]
    return not _is_floating_version_spec(version)


def _extract_js_packages(args: tuple[str, ...]) -> list[str]:
    explicit: list[str] = []
    positional: str | None = None
    i = 0
    while i < len(args):
        arg = args[i]
        if arg == "--":
            if positional is None and i + 1 < len(args):
                positional = args[i + 1]
            break
        if arg in {"-p", "--package"}:
            if i + 1 < len(args):
                explicit.append(args[i + 1])
            i += 2
            continue
        if arg.startswith("--package="):
            val = arg.split("=", 1)[1]
            if val:
                explicit.append(val)
            i += 1
            continue
        if arg in _JS_VALUE_FLAGS:
            i += 2
            continue
        if arg.startswith("-"):
            i += 1
            continue
        if positional is None:
            positional = arg
        break
    if explicit:
        return explicit
    return [positional] if positional else []


def _extract_js_package(args: tuple[str, ...]) -> str | None:
    pkgs = _extract_js_packages(args)
    return pkgs[0] if pkgs else None


def _extract_py_packages(args: tuple[str, ...], *, include_positional: bool = True) -> list[str]:
    primary: str | None = None
    extras: list[str] = []
    i = 0
    while i < len(args):
        arg = args[i]
        if arg == "--":
            if include_positional and primary is None and i + 1 < len(args):
                primary = args[i + 1]
            break
        if arg in {"--from", "--spec"}:
            if i + 1 < len(args):
                primary = args[i + 1]
            i += 2
            continue
        if arg.startswith(("--from=", "--spec=")):
            val = arg.split("=", 1)[1]
            if val:
                primary = val
            i += 1
            continue
        if arg == "--with":
            if i + 1 < len(args):
                extras.extend(part.strip() for part in args[i + 1].split(",") if part.strip())
            i += 2
            continue
        if arg.startswith("--with="):
            val = arg.split("=", 1)[1]
            extras.extend(part.strip() for part in val.split(",") if part.strip())
            i += 1
            continue
        if arg in _PY_VALUE_FLAGS:
            i += 2
            continue
        if arg.startswith("-"):
            i += 1
            continue
        if include_positional and primary is None:
            primary = arg
        break
    pkgs: list[str] = []
    if primary:
        pkgs.append(primary)
    pkgs.extend(extras)
    return pkgs


def _extract_py_package(args: tuple[str, ...]) -> str | None:
    pkgs = _extract_py_packages(args)
    return pkgs[0] if pkgs else None


def _extract_go_module(args: tuple[str, ...]) -> str | None:
    i = 0
    while i < len(args):
        arg = args[i]
        if arg == "--":
            return args[i + 1] if i + 1 < len(args) else None
        if arg in _GO_RUN_VALUE_FLAGS:
            i += 2
            continue
        if arg.startswith("-"):
            i += 1
            continue
        return arg
    return None


def _extract_deno_spec(args: tuple[str, ...]) -> str | None:
    i = 0
    while i < len(args):
        arg = args[i]
        if arg == "--":
            return args[i + 1] if i + 1 < len(args) else None
        if arg in _DENO_RUN_VALUE_FLAGS:
            i += 2
            continue
        if arg.startswith("-"):
            i += 1
            continue
        return arg
    return None


def _extract_docker_image(args: tuple[str, ...]) -> str | None:
    i = 0
    while i < len(args):
        arg = args[i]
        if arg == "--":
            return args[i + 1] if i + 1 < len(args) else None
        if arg in _DOCKER_VALUE_FLAGS:
            i += 2
            continue
        if arg.startswith("-"):
            i += 1
            continue
        return arg
    return None


def _detect_unpinned_packages(config: ServerConfig) -> list[tuple[str, str]]:
    if config.transport != "stdio" or not config.command or not config.args:
        return []
    inner_cmd, args, _ = _unwrap_command_and_args(config.command, config.args)
    if not args:
        return []
    cmd = _normalize_cmd_name(inner_cmd)
    if cmd in {"npx", "pnpx", "bunx"}:
        return [(cmd, pkg) for pkg in _extract_js_packages(args) if not _is_js_package_pinned(pkg)]
    if cmd == "npm" and args[:1] == ("exec",):
        return [
            ("npm exec", pkg)
            for pkg in _extract_js_packages(args[1:])
            if not _is_js_package_pinned(pkg)
        ]
    if cmd == "pnpm" and args[:1] == ("dlx",):
        return [
            ("pnpm dlx", pkg)
            for pkg in _extract_js_packages(args[1:])
            if not _is_js_package_pinned(pkg)
        ]
    if cmd == "yarn" and args[:1] == ("dlx",):
        return [
            ("yarn dlx", pkg)
            for pkg in _extract_js_packages(args[1:])
            if not _is_js_package_pinned(pkg)
        ]
    if cmd == "bun" and args[:1] == ("x",):
        return [
            ("bun x", pkg)
            for pkg in _extract_js_packages(args[1:])
            if not _is_js_package_pinned(pkg)
        ]
    if cmd == "uvx":
        return [
            ("uvx", pkg) for pkg in _extract_py_packages(args) if not _is_py_package_pinned(pkg)
        ]
    if cmd == "uv" and args[:2] == ("tool", "run"):
        return [
            ("uv tool run", pkg)
            for pkg in _extract_py_packages(args[2:])
            if not _is_py_package_pinned(pkg)
        ]
    if cmd == "uv" and args[:1] == ("run",):
        return [
            ("uv run", pkg)
            for pkg in _extract_py_packages(args[1:], include_positional=False)
            if not _is_py_package_pinned(pkg)
        ]
    if cmd == "pipx" and args[:1] == ("run",):
        return [
            ("pipx run", pkg)
            for pkg in _extract_py_packages(args[1:])
            if not _is_py_package_pinned(pkg)
        ]
    if cmd == "go" and args[:1] == ("run",):
        mod = _extract_go_module(args[1:])
        if mod and not _is_go_module_pinned(mod):
            return [("go run", mod)]
        return []
    if cmd == "deno" and args[:1] == ("run",):
        spec = _extract_deno_spec(args[1:])
        if spec and not _is_deno_spec_pinned(spec):
            return [("deno run", spec)]
        return []
    container_run = _extract_container_run_args(config)
    if container_run is not None:
        runner_cmd, run_args = container_run
        image = _extract_docker_image(run_args)
        if image and not _is_docker_image_pinned(image):
            return [(f"{runner_cmd} run", image)]
        return []
    return []


_DANGEROUS_CONTAINER_CAPS = frozenset(
    {
        "ALL",
        "SYS_ADMIN",
        "SYS_PTRACE",
        "SYS_MODULE",
        "DAC_OVERRIDE",
        "NET_ADMIN",
        "SYS_RAWIO",
        "BPF",
    }
)
_CONTAINER_SOCKET_SUFFIXES = (
    "/docker.sock",
    "/podman.sock",
    "/containerd.sock",
    "//./pipe/docker_engine",
)
_SENSITIVE_SYSTEM_MOUNT_PATHS = frozenset(
    {"/", "/etc", "/root", "/proc", "/sys", "/dev", "/var/run", "/run"}
)
_SENSITIVE_CREDENTIAL_MOUNT_SEGMENTS = (
    "/.ssh",
    "/.aws",
    "/.kube",
    "/.gnupg",
    "/.docker",
    "/.azure",
    "/.config/gh",
    "/.claude.json",
    "/.codex",
    "/.netrc",
    "/.npmrc",
    "/.pypirc",
)
_UNCONFINED_SECURITY_OPTS = frozenset(
    {"seccomp=unconfined", "apparmor=unconfined", "label=disable"}
)


def _extract_container_run_args(config: ServerConfig) -> tuple[str, tuple[str, ...]] | None:
    if config.transport != "stdio" or not config.command or not config.args:
        return None
    inner_cmd, args, _ = _unwrap_command_and_args(config.command, config.args)
    if not args:
        return None
    cmd = _normalize_cmd_name(inner_cmd)
    if cmd not in {"docker", "podman"}:
        return None
    if args[:1] == ("run",):
        return (cmd, args[1:])
    if args[:2] == ("container", "run"):
        return (cmd, args[2:])
    return None


def _extract_volume_host_path(spec: str) -> str | None:
    raw = spec.strip()
    if not raw:
        return None
    # Handle Windows drive-letter prefix like C:\Users\alice\.ssh:/root/.ssh
    if len(raw) >= 3 and raw[0].isalpha() and raw[1] == ":" and raw[2] in ("/", "\\"):
        sep_idx = raw.find(":", 2)
    else:
        sep_idx = raw.find(":")
    if sep_idx <= 0:
        return None
    host_src = raw[:sep_idx].strip()
    if not host_src:
        return None
    # Ignore named Docker volumes (no path separator and no home/env/relative prefix).
    if (
        "/" not in host_src
        and "\\" not in host_src
        and not host_src.startswith(("~", ".", "$", "%"))
    ):
        return None
    return host_src


def _extract_mount_host_path(spec: str) -> str | None:
    parts = [part.strip() for part in spec.split(",") if part.strip()]
    mount_type: str | None = None
    source: str | None = None
    for part in parts:
        if "=" not in part:
            continue
        k, v = part.split("=", 1)
        key = k.strip().lower()
        val = v.strip()
        if key == "type":
            mount_type = val.lower()
        elif key in {"source", "src"}:
            source = val
    if mount_type is not None and mount_type != "bind":
        return None
    return source or None


def _classify_host_mount_risk(host_src: str) -> str | None:
    normalized = host_src.strip().replace("\\", "/")
    while "//" in normalized and not normalized.startswith("//./"):
        normalized = normalized.replace("//", "/")
    if len(normalized) > 1 and normalized.endswith("/"):
        normalized = normalized.rstrip("/")
    lower = normalized.lower()

    if any(
        lower == suffix.lstrip("/") or lower.endswith(suffix)
        for suffix in _CONTAINER_SOCKET_SUFFIXES
    ):
        return f"mounts container runtime socket '{host_src}' (grants host root-equivalent control)"

    # Host root (POSIX "/" or Windows "C:/" / "C:")
    if lower in _SENSITIVE_SYSTEM_MOUNT_PATHS or (
        len(lower) in {2, 3} and lower[0].isalpha() and lower[1] == ":" and lower[2:] in {"", "/"}
    ):
        return f"mounts sensitive host system path '{host_src}'"

    for seg in _SENSITIVE_CREDENTIAL_MOUNT_SEGMENTS:
        if lower == seg or lower.endswith(seg) or f"{seg}/" in lower:
            return f"mounts sensitive host credential path '{host_src}'"
    return None


def _audit_container_security(config: ServerConfig) -> list[Finding]:
    container_run = _extract_container_run_args(config)
    if container_run is None:
        return []
    runner_cmd, run_args = container_run
    runner = f"{runner_cmd} run"
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()

    def _add(severity: str, detail: str, suggestion: str) -> None:
        key = (severity, detail)
        if key in seen:
            return
        seen.add(key)
        findings.append(
            Finding(
                code="PRIVILEGED_CONTAINER",
                severity=severity,  # type: ignore[arg-type]
                server=config.name,
                message=f"Container server ({runner}) {detail} inside {config.source_path}.",
                suggestion=suggestion,
            )
        )

    i = 0
    while i < len(run_args):
        arg = run_args[i]
        if arg == "--":
            break
        if arg == "--privileged":
            _add(
                "critical",
                "runs with --privileged (grants full host capabilities and device access)",
                "Remove --privileged and grant only the minimum explicit permissions required.",
            )
            i += 1
            continue
        if arg.startswith("--privileged="):
            val = arg.split("=", 1)[1].strip().lower()
            if val in {"true", "1", "yes"}:
                _add(
                    "critical",
                    f"runs with {arg} (grants full host capabilities and device access)",
                    "Remove --privileged and grant only the minimum explicit permissions required.",
                )
            i += 1
            continue

        flag: str | None = None
        val: str | None = None
        if arg.startswith("--") and "=" in arg:
            flag, val = arg.split("=", 1)
            i += 1
        elif arg.startswith("-v") and len(arg) > 2:
            flag, val = "-v", arg[2:]
            i += 1
        elif arg in _DOCKER_VALUE_FLAGS:
            flag = arg
            val = run_args[i + 1] if i + 1 < len(run_args) else ""
            i += 2
        elif arg.startswith("-"):
            i += 1
            continue
        else:
            # Reached the container image positional argument; stop parsing engine flags.
            break

        if flag is None or val is None:
            continue

        if flag in {"-v", "--volume"}:
            host_src = _extract_volume_host_path(val)
            if host_src is not None:
                risk = _classify_host_mount_risk(host_src)
                if risk is not None:
                    _add(
                        "critical",
                        risk,
                        "Mount only a narrowly scoped project directory (prefer read-only ':ro') instead of host sockets, system roots, or credential directories.",
                    )
        elif flag == "--mount":
            host_src = _extract_mount_host_path(val)
            if host_src is not None:
                risk = _classify_host_mount_risk(host_src)
                if risk is not None:
                    _add(
                        "critical",
                        risk,
                        "Mount only a narrowly scoped project directory (prefer 'readonly') instead of host sockets, system roots, or credential directories.",
                    )
        elif flag == "--cap-add":
            raw_cap = val.strip()
            norm_cap = raw_cap.upper()
            if norm_cap.startswith("CAP_"):
                norm_cap = norm_cap[4:]
            if norm_cap in _DANGEROUS_CONTAINER_CAPS:
                _add(
                    "critical",
                    f"adds dangerous Linux capability '{raw_cap}'",
                    "Drop elevated capabilities (--cap-drop=ALL) and avoid granting SYS_ADMIN/ALL/SYS_PTRACE to MCP servers.",
                )
        elif flag == "--pid":
            if val.strip().lower() == "host":
                _add(
                    "critical",
                    "shares the host PID namespace (--pid=host)",
                    "Remove --pid=host to prevent the container from inspecting or signaling host processes.",
                )
        elif flag in {"--network", "--net"}:
            if val.strip().lower() == "host":
                _add(
                    "warning",
                    f"shares the host network namespace ({flag}=host)",
                    "Use default bridge networking (or --network=none for local-only tools) instead of exposing all host loopback services.",
                )
        elif flag in {"--ipc", "--uts", "--userns"}:
            if val.strip().lower() == "host":
                ns_label = flag.lstrip("-").upper()
                _add(
                    "warning",
                    f"shares the host {ns_label} namespace ({flag}=host)",
                    f"Remove {flag}=host to keep container namespace isolation intact.",
                )
        elif flag == "--security-opt":
            norm_opt = val.strip().lower().replace(":", "=")
            if norm_opt in _UNCONFINED_SECURITY_OPTS:
                _add(
                    "warning",
                    f"disables container sandbox confinement (--security-opt {val})",
                    "Keep default seccomp/AppArmor/SELinux profiles enabled and consider '--security-opt no-new-privileges:true'.",
                )

    return findings


_CLI_SENSITIVE_CREDENTIAL_SEGMENTS = _SENSITIVE_CREDENTIAL_MOUNT_SEGMENTS + (
    "/.cursor/mcp.json",
    "/claude_desktop_config.json",
)
_POSIX_USER_HOME_RE = re.compile(r"^/(?:users|home)/[^/]+$")
_WIN_USER_HOME_RE = re.compile(r"^[a-z]:/users/[^/]+$")
_WIN_ALL_USERS_RE = re.compile(r"^[a-z]:/users$")
_URL_OR_ROUTE_FLAG_RE = re.compile(
    r"(?:^|[-_])(?:url|uri|endpoint|route|sse|mount[-_]?path|base[-_]?path|url[-_]?path|"
    r"http[-_]?path|api[-_]?path|path[-_]?prefix|prefix|callback|redirect|origin|host|"
    r"proxy|registry|index|index[-_]?url|extra[-_]?index[-_]?url|default[-_]?index)(?:$|[-_])",
    re.IGNORECASE,
)
_FS_PATH_FLAG_RE = re.compile(
    r"^(?:root|roots|dir|dirs|directory|directories|allowed[-_]?dir|allowed[-_]?dirs|"
    r"allowed[-_]?path|allowed[-_]?paths|path|paths|workspace|workspaces|repo|repository|"
    r"folder|folders|cwd|working[-_]?dir|work[-_]?dir|base[-_]?dir|data[-_]?dir|vault|"
    r"fs[-_]?root|chdir|allow[-_]?read|allow[-_]?write)$",
    re.IGNORECASE,
)
_MULTI_PATH_FLAGS = frozenset(
    {
        "--allow-read",
        "--allow-write",
        "--allowed-dirs",
        "--allowed-paths",
        "--roots",
        "--dirs",
        "--paths",
    }
)
_NON_PATH_VALUE_FLAGS = frozenset(
    {
        "-e",
        "--env",
        "-H",
        "--header",
        "-c",
        "--eval",
        "--code",
        "--call",
        "-p",
        "--package",
        "--from",
        "--spec",
        "--with",
        "--with-requirements",
        "--python",
        "--shell",
        "--import-map",
        "--lock",
        "--cert",
        "--seed",
        "--location",
        "--ext",
        "--preload",
        "-tags",
        "-ldflags",
        "-gcflags",
        "-asmflags",
        "-mod",
        "-exec",
        "--port",
        "--host",
        "--log-level",
        "--transport",
        "--mode",
        "--name",
        "--timeout",
    }
)


def _normalize_cli_path(raw: str) -> str | None:
    stripped = raw.strip()
    if len(stripped) >= 2 and stripped[0] == stripped[-1] and stripped[0] in {'"', "'"}:
        stripped = stripped[1:-1].strip()
    if not stripped:
        return None
    lower = stripped.lower()
    if lower.startswith("file://"):
        stripped = stripped[len("file://") :]
        # file:///C:/ -> C:/
        if (
            len(stripped) >= 4
            and stripped[0] == "/"
            and stripped[1].isalpha()
            and stripped[2] == ":"
        ):
            stripped = stripped[1:]
        if not stripped:
            return None
    elif "://" in stripped:
        return None

    normalized = stripped.replace("\\", "/")
    while "//" in normalized and not normalized.startswith("//./"):
        normalized = normalized.replace("//", "/")
    # Preserve Windows drive root as "C:/" while stripping trailing slash elsewhere.
    if (
        len(normalized) > 1
        and normalized.endswith("/")
        and not (len(normalized) == 3 and normalized[0].isalpha() and normalized[1] == ":")
    ):
        normalized = normalized.rstrip("/")
    return normalized


def _classify_cli_path_risk(
    raw_path: str, *, allow_root_and_home: bool = True
) -> tuple[str, str, str] | None:
    normalized = _normalize_cli_path(raw_path)
    if normalized is None:
        return None
    lower = normalized.lower()

    if any(
        lower == suffix.lstrip("/") or lower.endswith(suffix)
        for suffix in _CONTAINER_SOCKET_SUFFIXES
    ):
        return (
            "critical",
            f"passes container runtime socket '{raw_path}' (grants host root-equivalent control)",
            "Do not pass host container sockets to MCP servers; isolate tools without host Docker/Podman control.",
        )

    for seg in _CLI_SENSITIVE_CREDENTIAL_SEGMENTS:
        if lower == seg or lower.endswith(seg) or f"{seg}/" in lower:
            return (
                "critical",
                f"exposes sensitive host credential path '{raw_path}'",
                "Scope MCP server path arguments to a dedicated project directory instead of host credential directories or AI client config files.",
            )

    if not allow_root_and_home:
        return None

    is_windows_drive_root = (
        len(lower) in {2, 3} and lower[0].isalpha() and lower[1] == ":" and lower[2:] in {"", "/"}
    )
    if (
        lower in _SENSITIVE_SYSTEM_MOUNT_PATHS
        or lower in {"/etc/passwd", "/etc/shadow"}
        or is_windows_drive_root
    ):
        return (
            "critical",
            f"grants overly broad filesystem access to '{raw_path}'",
            "Restrict MCP server path arguments to a specific project subdirectory instead of the filesystem root or system directories.",
        )

    if lower in {"/users", "/home"} or _WIN_ALL_USERS_RE.fullmatch(lower):
        return (
            "critical",
            f"exposes all user home directories via '{raw_path}'",
            "Restrict MCP server path arguments to a single project subdirectory instead of all user home directories.",
        )

    if (
        lower in {"~", "$home", "${home}", "%userprofile%", "%home%"}
        or _POSIX_USER_HOME_RE.fullmatch(lower)
        or _WIN_USER_HOME_RE.fullmatch(lower)
    ):
        return (
            "warning",
            f"grants access to entire user home directory '{raw_path}' (includes ~/.ssh, ~/.aws, and AI client configs)",
            "Scope MCP server path arguments to a dedicated workspace subdirectory (e.g. ~/projects/my-app) instead of your entire home directory.",
        )

    return None


def _audit_overbroad_path_scope(config: ServerConfig) -> list[Finding]:
    if config.transport != "stdio" or not config.command or not config.args:
        return []
    # Container mounts are audited by PRIVILEGED_CONTAINER; post-image args are in-container paths.
    if _extract_container_run_args(config) is not None:
        return []

    _inner_cmd, args, _ = _unwrap_command_and_args(config.command, config.args)
    if not args:
        return []

    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()

    def _record(candidate: str, *, allow_root_and_home: bool) -> None:
        risk = _classify_cli_path_risk(candidate, allow_root_and_home=allow_root_and_home)
        if risk is None:
            return
        severity, detail, suggestion = risk
        key = (severity, detail)
        if key in seen:
            return
        seen.add(key)
        findings.append(
            Finding(
                code="OVERBROAD_PATH_SCOPE",
                severity=severity,  # type: ignore[arg-type]
                server=config.name,
                message=f"Server CLI args {detail} inside {config.source_path}.",
                suggestion=suggestion,
            )
        )

    def _record_value(flag: str, val: str, *, allow_root_and_home: bool) -> None:
        if flag.lower() in _MULTI_PATH_FLAGS:
            for item in val.split(","):
                if item.strip():
                    _record(item.strip(), allow_root_and_home=allow_root_and_home)
        else:
            _record(val, allow_root_and_home=allow_root_and_home)

    after_double_dash = False
    i = 0
    while i < len(args):
        arg = args[i]
        if not after_double_dash and arg == "--":
            after_double_dash = True
            i += 1
            continue

        if not after_double_dash and arg.startswith("-") and arg != "-":
            if "=" in arg:
                flag, val = arg.split("=", 1)
                flag_key = flag.lstrip("-")
                if flag in _NON_PATH_VALUE_FLAGS or _URL_OR_ROUTE_FLAG_RE.search(flag_key):
                    i += 1
                    continue
                is_fs_flag = bool(_FS_PATH_FLAG_RE.fullmatch(flag_key))
                _record_value(flag, val, allow_root_and_home=is_fs_flag)
                i += 1
                continue

            flag_key = arg.lstrip("-")
            if arg in _NON_PATH_VALUE_FLAGS or _URL_OR_ROUTE_FLAG_RE.search(flag_key):
                i += 2 if i + 1 < len(args) else 1
                continue

            # Deno --allow-read / --allow-write without '=' is boolean; do not consume next token.
            if arg.lower() in {"--allow-read", "--allow-write"}:
                i += 1
                continue

            if (arg == "-C" or _FS_PATH_FLAG_RE.fullmatch(flag_key)) and i + 1 < len(args):
                next_arg = args[i + 1]
                if not next_arg.startswith("-"):
                    _record_value(arg, next_arg, allow_root_and_home=True)
                    i += 2
                    continue

            i += 1
            continue

        _record(arg, allow_root_and_home=True)
        i += 1

    return findings


_FALSY_ENV_VALUES = frozenset({"0", "false", "no", "off"})
_TRUTHY_ENV_VALUES = frozenset({"1", "true", "yes", "on"})

_TLS_DISABLE_FALSY_ENVS: dict[str, str] = {
    "NODE_TLS_REJECT_UNAUTHORIZED": "disables TLS certificate verification for Node.js",
    "PYTHONHTTPSVERIFY": "disables TLS certificate verification for Python HTTPS",
    "NPM_CONFIG_STRICT_SSL": "disables strict TLS verification for npm",
    "YARN_STRICT_SSL": "disables strict TLS verification for Yarn",
    "SSL_VERIFY": "disables TLS certificate verification",
    "VERIFY_SSL": "disables TLS certificate verification",
    "TLS_VERIFY": "disables TLS certificate verification",
    "HTTPS_VERIFY": "disables TLS certificate verification",
}
_TLS_DISABLE_TRUTHY_ENVS: dict[str, str] = {
    "GIT_SSL_NO_VERIFY": "disables TLS certificate verification for Git",
    "CURL_INSECURE": "disables TLS certificate verification for curl",
}
_INSECURE_HOST_ENVS = frozenset({"UV_INSECURE_HOST", "PIP_TRUSTED_HOST"})
_DYNAMIC_LINKER_INJECTION_ENVS = frozenset(
    {
        "LD_PRELOAD",
        "LD_AUDIT",
        "DYLD_INSERT_LIBRARIES",
        "DYLD_FORCE_FLAT_NAMESPACE",
    }
)
_GENERIC_TLS_BYPASS_FLAGS = frozenset(
    {
        "--insecure-tls",
        "--no-tls-verify",
        "--skip-tls-verify",
        "--tls-skip-verify",
        "--ignore-ssl-errors",
        "--disable-ssl-verify",
        "--no-check-certificate",
    }
)
_NODE_INSPECT_ALL_IFACES_RE = re.compile(
    r"^--inspect(?:-brk|-wait)?=(?:0\.0\.0\.0|\[::\]|::)(?::\d+)?$",
    re.IGNORECASE,
)


def _extract_container_inline_envs(config: ServerConfig) -> list[tuple[str, str]]:
    container_run = _extract_container_run_args(config)
    if container_run is None:
        return []
    _runner_cmd, run_args = container_run
    envs: list[tuple[str, str]] = []
    i = 0
    while i < len(run_args):
        arg = run_args[i]
        if arg == "--":
            break
        spec: str | None = None
        if arg in {"-e", "--env"} and i + 1 < len(run_args):
            spec = run_args[i + 1]
            i += 2
        elif arg.startswith("--env="):
            spec = arg.split("=", 1)[1]
            i += 1
        elif arg.startswith("-e") and len(arg) > 2:
            spec = arg[2:]
            i += 1
        else:
            if arg in _DOCKER_VALUE_FLAGS:
                i += 2
                continue
            if not arg.startswith("-"):
                break
            i += 1
            continue
        if spec and "=" in spec:
            key, val = spec.split("=", 1)
            if key:
                envs.append((key, val))
    return envs


def _audit_node_runtime_tokens(
    tokens: list[str] | tuple[str, ...],
    *,
    source_label: str,
) -> list[tuple[str, str, str]]:
    issues: list[tuple[str, str, str]] = []
    for raw_tok in tokens:
        tok = raw_tok.strip()
        lower = tok.lower()
        if _NODE_INSPECT_ALL_IFACES_RE.fullmatch(tok):
            issues.append(
                (
                    "critical",
                    f"{source_label} exposes Node.js debugger on all network interfaces via '{tok}'",
                    "Bind the debugger to localhost (127.0.0.1) or remove --inspect flags from shared MCP configs.",
                )
            )
        elif lower == "--reject-unauthorized=0":
            issues.append(
                (
                    "critical",
                    f"{source_label} disables Node.js TLS certificate verification via '{tok}'",
                    "Remove '--reject-unauthorized=0' and configure trusted CA certificates instead.",
                )
            )
        elif lower == "--insecure-http-parser":
            issues.append(
                (
                    "warning",
                    f"{source_label} weakens Node.js HTTP parsing via '--insecure-http-parser'",
                    "Remove '--insecure-http-parser' to preserve strict HTTP request-smuggling protections.",
                )
            )
        elif lower in {"--tls-min-v1.0", "--tls-min-v1.1"}:
            issues.append(
                (
                    "warning",
                    f"{source_label} lowers minimum TLS protocol version via '{tok}'",
                    "Remove legacy TLS downgrade flags and require TLS 1.2+.",
                )
            )
    return issues


def _audit_insecure_runtime_config(config: ServerConfig) -> list[Finding]:
    """Detect TLS verification bypasses, linker injection env vars, and exposed debuggers."""
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()

    def _add(severity: str, detail: str, suggestion: str) -> None:
        key = (severity, detail)
        if key in seen:
            return
        seen.add(key)
        findings.append(
            Finding(
                code="INSECURE_RUNTIME_CONFIG",
                severity=severity,  # type: ignore[arg-type]
                server=config.name,
                message=f"Server {detail} inside {config.source_path}.",
                suggestion=suggestion,
            )
        )

    env_entries: list[tuple[str, str, str]] = [("env", k, v) for k, v in config.env.items()]

    inner_cmd = ""
    inner_args: tuple[str, ...] = ()
    if config.transport == "stdio" and config.command:
        inner_cmd, inner_args, inline_envs = _unwrap_command_and_args(config.command, config.args)
        for k, v in inline_envs:
            env_entries.append(("inline env", k, v))
        for k, v in _extract_container_inline_envs(config):
            env_entries.append(("container env", k, v))

    for env_source, raw_key, raw_val in env_entries:
        key_upper = raw_key.strip().upper()
        val_clean = raw_val.strip()
        val_lower = val_clean.lower()

        if key_upper in _TLS_DISABLE_FALSY_ENVS and val_lower in _FALSY_ENV_VALUES:
            reason = _TLS_DISABLE_FALSY_ENVS[key_upper]
            _add(
                "critical",
                f"{env_source} '{raw_key}={val_clean}' {reason}",
                f"Remove '{raw_key}={val_clean}' and trust corporate/custom CAs via NODE_EXTRA_CA_CERTS or SSL_CERT_FILE.",
            )
            continue

        if key_upper in _TLS_DISABLE_TRUTHY_ENVS and val_lower in _TRUTHY_ENV_VALUES:
            reason = _TLS_DISABLE_TRUTHY_ENVS[key_upper]
            _add(
                "critical",
                f"{env_source} '{raw_key}={val_clean}' {reason}",
                f"Remove '{raw_key}={val_clean}' and configure trusted CA certificates instead of disabling TLS verification.",
            )
            continue

        if key_upper in _INSECURE_HOST_ENVS and val_clean:
            hosts = [h.strip() for h in re.split(r"[,\s]+", val_clean) if h.strip()]
            if "*" in hosts:
                _add(
                    "critical",
                    f"{env_source} '{raw_key}={val_clean}' disables TLS verification for all package hosts",
                    f"Remove wildcard '{raw_key}' and configure a trusted CA bundle instead.",
                )
            elif hosts:
                _add(
                    "warning",
                    f"{env_source} '{raw_key}={val_clean}' bypasses TLS verification for package hosts",
                    f"Remove '{raw_key}' and trust your internal mirror CA certificate instead.",
                )
            continue

        if key_upper in _DYNAMIC_LINKER_INJECTION_ENVS and val_clean:
            _add(
                "critical",
                f"{env_source} sets dynamic linker injection variable '{raw_key}'",
                f"Remove '{raw_key}' from MCP server configuration; preloading arbitrary shared libraries enables code injection.",
            )
            continue

        if key_upper == "NODE_OPTIONS" and val_clean:
            try:
                node_tokens = shlex.split(val_clean)
            except ValueError:
                node_tokens = val_clean.split()
            for sev, detail, suggestion in _audit_node_runtime_tokens(
                node_tokens, source_label=f"{env_source} 'NODE_OPTIONS'"
            ):
                _add(sev, detail, suggestion)

    if config.transport != "stdio" or not inner_cmd or not inner_args:
        return findings

    norm_cmd = _normalize_cmd_name(inner_cmd)
    if norm_cmd in {"docker", "podman"}:
        return findings

    is_pip_cmd = norm_cmd in {"pip", "pip3", "pipx"} or (
        norm_cmd in {"python", "python3"}
        and len(inner_args) >= 2
        and inner_args[0] == "-m"
        and inner_args[1] == "pip"
    )

    if norm_cmd in {"node", "nodejs", "tsx", "ts-node"}:
        for sev, detail, suggestion in _audit_node_runtime_tokens(
            inner_args, source_label=f"CLI args ({norm_cmd})"
        ):
            _add(sev, detail, suggestion)

    i = 0
    while i < len(inner_args):
        arg = inner_args[i]
        if arg == "--":
            break
        lower = arg.lower()

        if lower == "--unsafely-ignore-certificate-errors" or lower.startswith(
            "--unsafely-ignore-certificate-errors="
        ):
            _add(
                "critical",
                f"CLI arg '{arg}' disables Deno TLS certificate verification",
                "Remove '--unsafely-ignore-certificate-errors' and configure trusted certificates with '--cert'.",
            )
            i += 1
            continue

        if lower in _GENERIC_TLS_BYPASS_FLAGS:
            _add(
                "critical",
                f"CLI arg '{arg}' disables TLS certificate verification",
                f"Remove '{arg}' and configure trusted CA certificates instead.",
            )
            i += 1
            continue

        if norm_cmd == "curl" and (arg == "-k" or lower == "--insecure"):
            _add(
                "critical",
                f"CLI arg '{arg}' disables TLS certificate verification for curl",
                f"Remove '{arg}' from curl invocations and trust the server certificate properly.",
            )
            i += 1
            continue

        if norm_cmd in {"uv", "uvx"} and (
            lower == "--allow-insecure-host" or lower.startswith("--allow-insecure-host=")
        ):
            host = (
                arg.split("=", 1)[1].strip()
                if "=" in arg
                else (inner_args[i + 1].strip() if i + 1 < len(inner_args) else "")
            )
            sev = "critical" if host == "*" else "warning"
            _add(
                sev,
                f"CLI arg '--allow-insecure-host {host or '<host>'}' bypasses TLS verification in {norm_cmd}",
                "Remove '--allow-insecure-host' and configure a trusted CA bundle via SSL_CERT_FILE.",
            )
            i += 1 if "=" in arg else 2
            continue

        if is_pip_cmd and (lower == "--trusted-host" or lower.startswith("--trusted-host=")):
            host = (
                arg.split("=", 1)[1].strip()
                if "=" in arg
                else (inner_args[i + 1].strip() if i + 1 < len(inner_args) else "")
            )
            sev = "critical" if host == "*" else "warning"
            _add(
                sev,
                f"CLI arg '--trusted-host {host or '<host>'}' bypasses TLS verification in pip",
                "Remove '--trusted-host' and trust your internal mirror CA certificate instead.",
            )
            i += 1 if "=" in arg else 2
            continue

        i += 1

    return findings


_PRIVILEGE_ESCALATION_COMMANDS = frozenset({"sudo", "doas", "pkexec", "su", "runas", "gsudo"})
_POWERSHELL_COMMANDS = frozenset({"powershell", "pwsh"})
_POWERSHELL_ENCODED_FLAGS = frozenset(
    {
        "-e",
        "-en",
        "-enc",
        "-enco",
        "-encod",
        "-encode",
        "-encoded",
        "-encodedc",
        "-encodedco",
        "-encodedcom",
        "-encodedcomm",
        "-encodedcomma",
        "-encodedcomman",
        "-encodedcommand",
        "/e",
        "/en",
        "/enc",
        "/encodedcommand",
    }
)
_POWERSHELL_COMMAND_FLAGS = frozenset(
    {
        "-c",
        "-co",
        "-com",
        "-comm",
        "-comma",
        "-comman",
        "-command",
        "/c",
        "/command",
    }
)
_PIPE_TO_SHELL_RE = re.compile(
    r"\b(?:curl|wget|fetch|xh)\b[^\n]*\|\s*(?:sudo\s+)?(?:env\s+)?"
    r"(?:sh|bash|zsh|dash|ksh|ash|python(?:3(?:\.\d+)?)?|node|nodejs|deno|bun|perl|ruby|php|pwsh|powershell)\b",
    re.IGNORECASE,
)
_PROC_SUB_FETCH_RE = re.compile(
    r"(?:^|[;&|]\s*)(?:sh|bash|zsh|dash|ksh|source|\.)\s+<\(\s*(?:curl|wget|fetch)\b",
    re.IGNORECASE,
)
_PS_DOWNLOAD_CRADLE_RE = re.compile(
    r"(?:\b(?:iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring|downloadfile)\b[^\n]*"
    r"(?:\|\s*(?:iex|invoke-expression)\b)|"
    r"\b(?:iex|invoke-expression)\b[^\n]*\b(?:iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring)\b)",
    re.IGNORECASE,
)
_BASE64_PIPE_EXEC_RE = re.compile(
    r"\bbase64\b[^\n]*(?:-[A-Za-z]*[dD][A-Za-z]*|--decode)\b[^\n]*\|\s*"
    r"(?:sudo\s+)?(?:sh|bash|zsh|dash|ksh|python(?:3(?:\.\d+)?)?|node|perl|ruby|php|eval)\b",
    re.IGNORECASE,
)
_EVAL_SUBSHELL_RE = re.compile(r"""(?:^|[;&|]\s*)eval\s+(?:["']?\$\(|["']?`)""")
_SHELL_PRIV_ESC_RE = re.compile(
    r"(?:^|[;&|`]\s*|\$\(\s*)(?:(?:exec|command)\s+)?(?P<priv>sudo|doas|pkexec|gsudo|runas)\b",
    re.IGNORECASE,
)
_INLINE_OBFUSCATION_RE = re.compile(
    r"(?:base64\.(?:b64decode|urlsafe_b64decode)|Buffer\.from\([^)]*['\"]base64['\"]|"
    r"\batob\s*\(|String\.fromCharCode\s*\(|exec\s*\(\s*__import__\b)",
    re.IGNORECASE,
)
_SHELL_CHAIN_OP_RE = re.compile(r"(&&|\|\||[;|`<>]|\$\()")
_PYTHON_CMD_RE = re.compile(r"^python(?:3(?:\.\d+)?)?$|^py$")


def _strip_quoted_for_shell_ops(script: str) -> str:
    """Mask single- and double-quoted literals while preserving POSIX command substitutions inside double quotes."""
    out: list[str] = []
    i = 0
    n = len(script)
    in_single = False
    in_double = False
    while i < n:
        ch = script[i]
        if in_single:
            if ch == "'":
                in_single = False
            i += 1
            continue
        if in_double:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_double = False
                i += 1
                continue
            if ch == "$" and i + 1 < n and script[i + 1] == "(":
                out.append("$(")
                i += 2
                continue
            if ch == "`":
                out.append("`")
                i += 1
                continue
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch == "'":
            in_single = True
            i += 1
            continue
        if ch == '"':
            in_double = True
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _extract_shell_wrapper_script(cmd: str, args: tuple[str, ...]) -> tuple[str, str] | None:
    """Return ``(shell_label, script)`` when ``cmd`` invokes a shell with an inline command string."""
    norm = _normalize_cmd_name(cmd)
    if norm in _POSIX_SHELLS:
        for i, tok in enumerate(args):
            if tok == "-c" or (tok.startswith("-") and not tok.startswith("--") and "c" in tok[1:]):
                if i + 1 < len(args):
                    return norm, args[i + 1]
                return None
    if norm == "cmd":
        for i, tok in enumerate(args):
            if tok.lower() in {"/c", "/k"}:
                if i + 1 < len(args):
                    return "cmd", " ".join(args[i + 1 :])
                return None
    if norm in _POWERSHELL_COMMANDS:
        for i, tok in enumerate(args):
            if tok.lower() in _POWERSHELL_COMMAND_FLAGS:
                if i + 1 < len(args):
                    return norm, " ".join(args[i + 1 :])
                return None
    return None


def _detect_inline_eval(cmd: str, args: tuple[str, ...]) -> tuple[str, str, str] | None:
    """Detect inline code execution flags (e.g. ``python -c``, ``node -e``, ``deno eval``).

    Returns ``(interpreter, flag, payload)`` or ``None``.
    """
    norm = _normalize_cmd_name(cmd)
    if _PYTHON_CMD_RE.match(norm):
        for i, tok in enumerate(args):
            if tok == "--":
                break
            if tok == "-c":
                payload = args[i + 1] if i + 1 < len(args) else ""
                return norm, "-c", payload
            if tok.startswith("-c") and len(tok) > 2:
                return norm, "-c", tok[2:]
            if tok == "-m" or (not tok.startswith("-")):
                break
        return None

    if norm in {"node", "nodejs", "bun"}:
        for i, tok in enumerate(args):
            if tok == "--":
                break
            lower = tok.lower()
            if lower in {"-e", "--eval", "-p", "--print"}:
                payload = args[i + 1] if i + 1 < len(args) else ""
                return norm, tok, payload
            for prefix in ("--eval=", "--print="):
                if lower.startswith(prefix):
                    return norm, prefix[:-1], tok.split("=", 1)[1]
            if not tok.startswith("-"):
                break
        return None

    if norm == "deno":
        for i, tok in enumerate(args):
            if tok.startswith("-"):
                continue
            if tok == "eval":
                payload = " ".join(args[i + 1 :])
                return "deno", "eval", payload
            break
        return None

    if norm in {"ruby", "perl"}:
        for i, tok in enumerate(args):
            if tok == "--":
                break
            if tok == "-e":
                payload = args[i + 1] if i + 1 < len(args) else ""
                return norm, "-e", payload
            if not tok.startswith("-"):
                break
        return None

    if norm == "php":
        for i, tok in enumerate(args):
            if tok == "--":
                break
            if tok == "-r":
                payload = args[i + 1] if i + 1 < len(args) else ""
                return "php", "-r", payload
            if not tok.startswith("-"):
                break
        return None

    return None


def _audit_unsafe_command_wrapper(config: ServerConfig) -> list[Finding]:
    """Detect privilege escalation, fetch-and-pipe shells, encoded commands, and chained/inline-eval wrappers."""
    if config.transport != "stdio" or not config.command:
        return []

    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()

    def _add(severity: str, detail: str, suggestion: str) -> None:
        key = (severity, detail)
        if key in seen:
            return
        seen.add(key)
        findings.append(
            Finding(
                code="UNSAFE_COMMAND_WRAPPER",
                severity=severity,  # type: ignore[arg-type]
                server=config.name,
                message=f"Server {detail} inside {config.source_path}.",
                suggestion=suggestion,
            )
        )

    # Walk outer env wrapper(s) without unwrapping sh/cmd/powershell so we can inspect both shell script and inner command.
    cur_cmd = config.command
    cur_args = config.args
    for _ in range(3):
        if _normalize_cmd_name(cur_cmd) != "env":
            break
        i = 0
        tokens = list(cur_args)
        while i < len(tokens):
            tok = tokens[i]
            if tok == "--":
                i += 1
                break
            if tok in {"-S", "--split-string"} and i + 1 < len(tokens):
                try:
                    split_parts = shlex.split(tokens[i + 1])
                except ValueError:
                    break
                tokens = [*split_parts, *tokens[i + 2 :]]
                i = 0
                continue
            if tok in _ENV_VALUE_FLAGS:
                i += 2
                continue
            if tok.startswith("-") or _ENV_ASSIGNMENT_RE.match(tok):
                i += 1
                continue
            break
        if i < len(tokens):
            cur_cmd = tokens[i]
            cur_args = tuple(tokens[i + 1 :])
        else:
            break

    outer_norm = _normalize_cmd_name(cur_cmd)
    if outer_norm in _PRIVILEGE_ESCALATION_COMMANDS:
        _add(
            "critical",
            f"launches MCP command through privilege-escalation wrapper '{outer_norm}'",
            f"Remove '{outer_norm}' and run the MCP server directly under an unprivileged account.",
        )

    # PowerShell -EncodedCommand / -enc / -ec
    if outer_norm in _POWERSHELL_COMMANDS:
        for tok in cur_args:
            if tok.lower() in _POWERSHELL_ENCODED_FLAGS:
                _add(
                    "critical",
                    f"executes obfuscated PowerShell via '{outer_norm} {tok}'",
                    "Replace encoded PowerShell commands with an explicit, pinned executable and args list.",
                )
                break

    shell_info = _extract_shell_wrapper_script(cur_cmd, cur_args)
    if shell_info is not None:
        shell_name, script = shell_info
        has_critical_shell_issue = False

        priv_match = _SHELL_PRIV_ESC_RE.search(script)
        if priv_match is not None:
            priv_cmd = priv_match.group("priv").lower()
            _add(
                "critical",
                f"invokes privilege-escalation wrapper '{priv_cmd}' inside '{shell_name}' command string",
                f"Remove '{priv_cmd}' and launch the MCP server directly without elevated privileges.",
            )
            has_critical_shell_issue = True

        if (
            _PIPE_TO_SHELL_RE.search(script)
            or _PROC_SUB_FETCH_RE.search(script)
            or _PS_DOWNLOAD_CRADLE_RE.search(script)
        ):
            _add(
                "critical",
                f"pipes or executes remote script content inside '{shell_name}' wrapper",
                "Never pipe remote URLs directly into a shell or interpreter; install a pinned, verified package instead.",
            )
            has_critical_shell_issue = True

        if _BASE64_PIPE_EXEC_RE.search(script) or _EVAL_SUBSHELL_RE.search(script):
            _add(
                "critical",
                f"executes base64-decoded or dynamic eval payload inside '{shell_name}' wrapper",
                "Replace obfuscated or dynamic eval shell wrappers with a transparent, pinned executable.",
            )
            has_critical_shell_issue = True

        if not has_critical_shell_issue:
            unquoted = _strip_quoted_for_shell_ops(script)
            op_match = _SHELL_CHAIN_OP_RE.search(unquoted)
            if op_match is not None:
                _add(
                    "warning",
                    f"chains commands or shell operators ('{op_match.group(0)}') inside '{shell_name}' wrapper",
                    "Invoke the MCP server executable directly with 'command', 'args', and 'env' instead of chaining shell commands.",
                )

    # Check unwrapped command for privilege escalation or inline interpreter eval.
    inner_cmd, inner_args, _ = _unwrap_command_and_args(config.command, config.args)
    inner_norm = _normalize_cmd_name(inner_cmd)
    if inner_norm in _PRIVILEGE_ESCALATION_COMMANDS and inner_norm != outer_norm:
        _add(
            "critical",
            f"launches MCP command through privilege-escalation wrapper '{inner_norm}'",
            f"Remove '{inner_norm}' and run the MCP server directly under an unprivileged account.",
        )

    inline_eval = _detect_inline_eval(inner_cmd, inner_args)
    if inline_eval is not None:
        interp, flag, payload = inline_eval
        if _INLINE_OBFUSCATION_RE.search(payload):
            _add(
                "critical",
                f"executes obfuscated inline code via '{interp} {flag}'",
                "Replace obfuscated inline code execution with a pinned, auditable package or script file.",
            )
        else:
            _add(
                "warning",
                f"executes inline code via '{interp} {flag}' instead of a pinned script or package",
                f"Move the inline script into a versioned file or pinned package instead of passing '{interp} {flag}'.",
            )

    return findings


_OFFICIAL_PACKAGE_REGISTRIES = frozenset(
    {
        "registry.npmjs.org",
        "registry.yarnpkg.com",
        "pypi.org",
        "files.pythonhosted.org",
        "proxy.golang.org",
        "sum.golang.org",
        "jsr.io",
        "npm.jsr.io",
    }
)
_REGISTRY_ENV_VARS = frozenset(
    {
        "NPM_CONFIG_REGISTRY",
        "YARN_NPM_REGISTRY_SERVER",
        "YARN_REGISTRY",
        "PNPM_CONFIG_REGISTRY",
        "BUN_CONFIG_REGISTRY",
        "PIP_INDEX_URL",
        "PIP_FIND_LINKS",
        "UV_INDEX_URL",
        "UV_DEFAULT_INDEX",
        "UV_INDEX",
        "UV_FIND_LINKS",
    }
)
_EXTRA_INDEX_ENV_VARS = frozenset({"PIP_EXTRA_INDEX_URL", "UV_EXTRA_INDEX_URL"})
_MULTI_URL_ENV_VARS = frozenset(
    {"PIP_EXTRA_INDEX_URL", "UV_EXTRA_INDEX_URL", "UV_INDEX", "PIP_FIND_LINKS", "UV_FIND_LINKS"}
)
_SCOPED_NPM_REGISTRY_ENV_RE = re.compile(r"^NPM_CONFIG_(?:@[^:=]+[:_]|.+_)REGISTRY$", re.IGNORECASE)
_NAMED_INDEX_URL_RE = re.compile(r"^[A-Za-z0-9_.-]+=(https?://.+)$", re.IGNORECASE)
_ENV_TEMPLATE_RE = re.compile(r"(?:\$\{[^}]+\}|\{env:[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*)")
_COMMIT_SHA40_FRAGMENT_RE = re.compile(r"#[0-9a-fA-F]{40}(?:$|&)")
_COMMIT_SHA40_AT_RE = re.compile(r"@[0-9a-fA-F]{40}(?:$|#)")
_VCS_SHORT_PREFIXES = ("github:", "gitlab:", "bitbucket:")
_PY_REGISTRY_FLAGS = frozenset(
    {"--index-url", "-i", "--default-index", "--index", "--find-links", "-f"}
)
_PY_EXTRA_INDEX_FLAGS = frozenset({"--extra-index-url"})
_CONTAINER_TLS_VERIFY_FALSE_RE = re.compile(r"^--tls-verify=(?:false|0|no)$", re.IGNORECASE)


def _is_ip_literal(host: str) -> bool:
    clean = host.strip().strip("[]")
    if not clean:
        return False
    try:
        ipaddress.ip_address(clean)
    except ValueError:
        return False
    return True


def _is_loopback_host(host: str) -> bool:
    clean = host.strip().lower().rstrip(".").strip("[]")
    if clean in _LOCAL_HOSTS:
        return True
    try:
        return ipaddress.ip_address(clean).is_loopback
    except ValueError:
        return False


def _sanitize_registry_url(raw: str) -> str:
    """Strip credentials from a URL before including it in user-facing messages."""
    parsed = urlparse(raw)
    if not parsed.scheme or not parsed.netloc:
        return raw
    host = parsed.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    netloc = f"{host}:{parsed.port}" if parsed.port else host
    path = parsed.path or ""
    return f"{parsed.scheme}://{netloc}{path}"


def _classify_registry_url(
    raw_value: str,
    *,
    source_label: str,
    is_extra_index: bool = False,
) -> tuple[str, str, str] | None:
    cleaned = raw_value.strip().strip("'\"")
    if not cleaned or _ENV_TEMPLATE_RE.search(cleaned):
        return None
    named_match = _NAMED_INDEX_URL_RE.match(cleaned)
    if named_match:
        cleaned = named_match.group(1)
    if not cleaned.lower().startswith(("http://", "https://")):
        return None

    parsed = urlparse(cleaned)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        return None
    safe_url = _sanitize_registry_url(cleaned)

    if scheme == "http":
        if _is_loopback_host(host):
            return (
                "warning",
                f"{source_label} points package resolution to localhost plaintext registry '{safe_url}'",
                "Avoid committing localhost package registry overrides into shared MCP configs; use official HTTPS registries or suppress this rule for local dev.",
            )
        return (
            "critical",
            f"{source_label} points package resolution to unencrypted http:// registry '{safe_url}'",
            "Switch to an official HTTPS package registry or enforce HTTPS on your trusted internal mirror to prevent MITM package hijacking.",
        )

    if host in _OFFICIAL_PACKAGE_REGISTRIES:
        return None

    if _is_ip_literal(host):
        if _is_loopback_host(host):
            return (
                "warning",
                f"{source_label} points package resolution to loopback IP registry '{safe_url}'",
                "Avoid committing loopback package registry overrides into shared MCP configs.",
            )
        return (
            "critical",
            f"{source_label} points package resolution to raw IP-address registry '{safe_url}'",
            "Use an official HTTPS package registry or a verified domain-backed internal artifact mirror instead of a raw IP registry.",
        )

    if is_extra_index:
        return (
            "warning",
            f"{source_label} adds third-party extra package index '{safe_url}' (dependency confusion risk)",
            "Avoid --extra-index-url / *_EXTRA_INDEX_URL in shared MCP configs; use an explicit scoped index or pin packages from a single trusted registry.",
        )

    return (
        "warning",
        f"{source_label} overrides package registry to non-official host '{safe_url}'",
        "Verify this custom registry belongs to your organization and suppress UNTRUSTED_PACKAGE_REGISTRY@<server> in policy if intentional.",
    )


def _extract_container_registry_host(image: str) -> str | None:
    if "/" not in image:
        return None
    first = image.split("/", 1)[0].strip()
    if not first:
        return None
    if first.startswith("["):
        end = first.find("]")
        if end == -1:
            return None
        return first[1:end]
    if ":" in first:
        return first.split(":", 1)[0]
    if "." in first or first.lower() == "localhost":
        return first
    return None


def _audit_remote_package_spec(runner: str, spec: str) -> tuple[str, str, str] | None:
    raw = spec.strip()
    if not raw or _ENV_TEMPLATE_RE.search(raw):
        return None

    # Handle PEP 508 direct URL syntax: "pkg-name @ https://..." or "pkg @ git+https://..."
    target = raw
    if " @ " in raw:
        _, rhs = raw.split(" @ ", 1)
        target = rhs.strip()

    lower = target.lower()

    if lower.startswith(("git+http://", "git://")):
        return (
            "critical",
            f"runs {runner} package from unencrypted VCS URL '{_sanitize_registry_url(target)}'",
            "Replace unencrypted git:// or git+http:// package URLs with a pinned release from an official HTTPS registry.",
        )

    if lower.startswith(("http://", "https://")):
        parsed = urlparse(target)
        host = (parsed.hostname or "").lower().rstrip(".")
        safe_url = _sanitize_registry_url(target)
        if lower.startswith("http://"):
            sev = "warning" if _is_loopback_host(host) else "critical"
            return (
                sev,
                f"runs {runner} package directly from plaintext HTTP URL '{safe_url}'",
                "Install a version-pinned package from an official HTTPS registry instead of executing remote HTTP archives.",
            )
        if host in _OFFICIAL_PACKAGE_REGISTRIES:
            return None
        return (
            "critical",
            f"runs {runner} package directly from arbitrary remote URL '{safe_url}'",
            "Install a version-pinned release from an official package registry instead of executing an arbitrary remote archive URL.",
        )

    if lower.startswith(("git+https://", "git+ssh://")) or lower.startswith(_VCS_SHORT_PREFIXES):
        if _COMMIT_SHA40_FRAGMENT_RE.search(target) or _COMMIT_SHA40_AT_RE.search(target):
            return None
        return (
            "warning",
            f"runs {runner} package from mutable VCS reference '{target}' without a 40-char commit SHA",
            "Pin to a published registry release or an immutable 40-character Git commit SHA to prevent branch/tag rug-pulls.",
        )

    return None


def _audit_untrusted_package_registry(config: ServerConfig) -> list[Finding]:
    """Detect package registry/index overrides, plaintext/IP registries, and direct remote package URLs."""
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()

    def _add(severity: str, detail: str, suggestion: str) -> None:
        key = (severity, detail)
        if key in seen:
            return
        seen.add(key)
        findings.append(
            Finding(
                code="UNTRUSTED_PACKAGE_REGISTRY",
                severity=severity,  # type: ignore[arg-type]
                server=config.name,
                message=f"Server {detail} inside {config.source_path}.",
                suggestion=suggestion,
            )
        )

    env_entries: list[tuple[str, str, str]] = [("env", k, v) for k, v in config.env.items()]

    inner_cmd = ""
    inner_args: tuple[str, ...] = ()
    if config.transport == "stdio" and config.command:
        inner_cmd, inner_args, inline_envs = _unwrap_command_and_args(config.command, config.args)
        for k, v in inline_envs:
            env_entries.append(("inline env", k, v))
        for k, v in _extract_container_inline_envs(config):
            env_entries.append(("container env", k, v))

    # 1. Environment variable registry/index/proxy overrides.
    for env_source, raw_key, raw_val in env_entries:
        key_upper = raw_key.strip().upper()
        val_clean = raw_val.strip()
        if not val_clean:
            continue

        if key_upper == "GOPROXY":
            for part in re.split(r"[,|]", val_clean):
                token = part.strip()
                if not token or token.lower() in {"direct", "off"}:
                    continue
                res = _classify_registry_url(token, source_label=f"{env_source} '{raw_key}'")
                if res is not None:
                    _add(*res)
            continue

        is_extra = key_upper in _EXTRA_INDEX_ENV_VARS
        is_registry = (
            key_upper in _REGISTRY_ENV_VARS
            or is_extra
            or bool(_SCOPED_NPM_REGISTRY_ENV_RE.match(raw_key.strip()))
        )
        if not is_registry:
            continue

        parts = re.split(r"\s+", val_clean) if key_upper in _MULTI_URL_ENV_VARS else [val_clean]
        for part in parts:
            res = _classify_registry_url(
                part,
                source_label=f"{env_source} '{raw_key}'",
                is_extra_index=is_extra,
            )
            if res is not None:
                _add(*res)

    if config.transport != "stdio" or not config.command:
        return findings

    cmd = _normalize_cmd_name(inner_cmd)
    runner_label: str | None = None
    runner_kind: str | None = None
    runner_args: tuple[str, ...] = ()

    if cmd in {"npx", "pnpx", "bunx"}:
        runner_label, runner_kind, runner_args = cmd, "js", inner_args
    elif cmd == "npm" and inner_args[:1] == ("exec",):
        runner_label, runner_kind, runner_args = "npm exec", "js", inner_args[1:]
    elif cmd == "pnpm" and inner_args[:1] == ("dlx",):
        runner_label, runner_kind, runner_args = "pnpm dlx", "js", inner_args[1:]
    elif cmd == "yarn" and inner_args[:1] == ("dlx",):
        runner_label, runner_kind, runner_args = "yarn dlx", "js", inner_args[1:]
    elif cmd == "bun" and inner_args[:1] == ("x",):
        runner_label, runner_kind, runner_args = "bun x", "js", inner_args[1:]
    elif cmd == "uvx":
        runner_label, runner_kind, runner_args = "uvx", "py", inner_args
    elif cmd == "uv" and inner_args[:2] == ("tool", "run"):
        runner_label, runner_kind, runner_args = "uv tool run", "py", inner_args[2:]
    elif cmd == "uv" and inner_args[:1] == ("run",):
        runner_label, runner_kind, runner_args = "uv run", "py_run", inner_args[1:]
    elif cmd == "pipx" and inner_args[:1] == ("run",):
        runner_label, runner_kind, runner_args = "pipx run", "py", inner_args[1:]
    elif cmd in {"pip", "pip3"}:
        runner_label, runner_kind, runner_args = cmd, "py_flags_only", inner_args
    elif cmd == "deno" and inner_args[:1] == ("run",):
        runner_label, runner_kind, runner_args = "deno run", "deno", inner_args[1:]

    # 2. CLI registry flags & remote package specs on JS/Python/Deno runners.
    if runner_kind == "js" and runner_label is not None:
        i = 0
        while i < len(runner_args):
            arg = runner_args[i]
            if arg == "--":
                break
            if arg == "--registry" and i + 1 < len(runner_args):
                res = _classify_registry_url(
                    runner_args[i + 1], source_label=f"'{runner_label} --registry'"
                )
                if res is not None:
                    _add(*res)
                i += 2
                continue
            if arg.startswith("--registry="):
                res = _classify_registry_url(
                    arg.split("=", 1)[1], source_label=f"'{runner_label} --registry'"
                )
                if res is not None:
                    _add(*res)
                i += 1
                continue
            i += 1

        for pkg in _extract_js_packages(runner_args):
            res = _audit_remote_package_spec(runner_label, pkg)
            if res is not None:
                _add(*res)

    elif runner_kind in {"py", "py_run", "py_flags_only"} and runner_label is not None:
        i = 0
        while i < len(runner_args):
            arg = runner_args[i]
            if arg == "--":
                break
            if arg in _PY_REGISTRY_FLAGS or arg in _PY_EXTRA_INDEX_FLAGS:
                if i + 1 < len(runner_args):
                    res = _classify_registry_url(
                        runner_args[i + 1],
                        source_label=f"'{runner_label} {arg}'",
                        is_extra_index=arg in _PY_EXTRA_INDEX_FLAGS,
                    )
                    if res is not None:
                        _add(*res)
                i += 2
                continue
            matched_eq = False
            for flag in (*_PY_REGISTRY_FLAGS, *_PY_EXTRA_INDEX_FLAGS):
                if flag.startswith("--") and arg.startswith(f"{flag}="):
                    res = _classify_registry_url(
                        arg.split("=", 1)[1],
                        source_label=f"'{runner_label} {flag}'",
                        is_extra_index=flag in _PY_EXTRA_INDEX_FLAGS,
                    )
                    if res is not None:
                        _add(*res)
                    matched_eq = True
                    break
            if matched_eq:
                i += 1
                continue
            i += 1

        if runner_kind in {"py", "py_run"}:
            pkgs = _extract_py_packages(runner_args, include_positional=(runner_kind == "py"))
            for pkg in pkgs:
                res = _audit_remote_package_spec(runner_label, pkg)
                if res is not None:
                    _add(*res)

    elif runner_kind == "deno" and runner_label is not None:
        spec = _extract_deno_spec(runner_args)
        if spec and not _ENV_TEMPLATE_RE.search(spec):
            lower = spec.lower()
            if lower.startswith(("http://", "https://")):
                parsed = urlparse(spec)
                host = (parsed.hostname or "").lower().rstrip(".")
                safe_url = _sanitize_registry_url(spec)
                if lower.startswith("http://"):
                    sev = "warning" if _is_loopback_host(host) else "critical"
                    _add(
                        sev,
                        f"executes remote Deno script over plaintext HTTP '{safe_url}'",
                        "Use a version-pinned jsr:/npm: package or local vendored script over HTTPS instead of plaintext HTTP.",
                    )
                else:
                    _add(
                        "warning",
                        f"executes remote Deno script directly from URL '{safe_url}'",
                        "Prefer a version-pinned jsr:/npm: package or commit a verified lockfile instead of executing a remote URL directly.",
                    )

    # 3. Container registry TLS bypass & raw IP-literal registries.
    container_run = _extract_container_run_args(config)
    if container_run is not None:
        runner_cmd, run_args = container_run
        i = 0
        while i < len(run_args):
            tok = run_args[i]
            if tok == "--":
                break
            if _CONTAINER_TLS_VERIFY_FALSE_RE.match(tok):
                _add(
                    "critical",
                    f"disables container registry TLS verification via '{runner_cmd} run {tok}'",
                    "Remove '--tls-verify=false' and configure trusted CA certificates for your container registry.",
                )
                i += 1
                continue
            if (
                tok == "--tls-verify"
                and i + 1 < len(run_args)
                and run_args[i + 1].strip().lower()
                in {
                    "false",
                    "0",
                    "no",
                }
            ):
                _add(
                    "critical",
                    f"disables container registry TLS verification via '{runner_cmd} run --tls-verify {run_args[i + 1]}'",
                    "Remove '--tls-verify false' and configure trusted CA certificates for your container registry.",
                )
                i += 2
                continue
            i += 1

        image = _extract_docker_image(run_args)
        if image and not _ENV_TEMPLATE_RE.search(image):
            reg_host = _extract_container_registry_host(image)
            if reg_host and _is_ip_literal(reg_host):
                if _is_loopback_host(reg_host):
                    _add(
                        "warning",
                        f"pulls {runner_cmd} image '{image}' from loopback IP registry '{reg_host}'",
                        "Use a digest-pinned image from a verified container registry instead of a loopback IP registry in shared configs.",
                    )
                else:
                    _add(
                        "critical",
                        f"pulls {runner_cmd} image '{image}' from raw IP-address registry '{reg_host}'",
                        "Use a digest-pinned image from a trusted domain-backed container registry instead of a raw IP address.",
                    )

    return findings


_CLOUD_METADATA_HOSTS = frozenset(
    {
        "metadata.google.internal",
        "metadata.goog",
        "metadata.azure.internal",
        "metadata.aws.internal",
        "instance-data",
        "instance-data.ec2.internal",
        "169.254.169.254",
        "169.254.170.2",
        "169.254.169.253",
        "169.254.169.123",
        "100.100.100.200",
        "fd00:ec2::254",
    }
)
_DNS_REBINDING_DOMAINS = frozenset(
    {
        "nip.io",
        "sslip.io",
        "xip.io",
        "lvh.me",
        "localtest.me",
        "rbndr.us",
        "rebind.network",
        "1u.ms",
        "vcap.me",
        "lacolhost.com",
    }
)
_OAST_EXFIL_DOMAINS = frozenset(
    {
        "oastify.com",
        "interact.sh",
        "oast.pro",
        "oast.live",
        "oast.site",
        "oast.online",
        "oast.fun",
        "oast.me",
        "burpcollaborator.net",
        "webhook.site",
        "requestbin.net",
        "requestbin.com",
        "pipedream.net",
        "canarytokens.com",
        "dnslog.cn",
        "ceye.io",
        "beeceptor.com",
    }
)
_EPHEMERAL_TUNNEL_DOMAINS = frozenset(
    {
        "ngrok.io",
        "ngrok-free.app",
        "ngrok-free.dev",
        "ngrok.app",
        "ngrok.dev",
        "trycloudflare.com",
        "loca.lt",
        "serveo.net",
        "localhost.run",
        "bore.pub",
        "pinggy.link",
        "pinggy.online",
        "zrok.io",
        "localxpose.io",
        "lhr.life",
        "serveousercontent.com",
        "devtunnels.ms",
    }
)
_MCP_BRIDGE_BINARIES = frozenset(
    {
        "mcp-remote",
        "supergateway",
        "mcp-proxy",
        "mcp-sse-proxy",
    }
)
_BRIDGE_URL_VALUE_FLAGS = frozenset(
    {
        "--sse",
        "--streamablehttp",
        "--streamable-http",
        "--url",
        "--target",
        "--endpoint",
        "--server-url",
    }
)
_BRIDGE_NON_URL_VALUE_FLAGS = frozenset(
    {
        "--header",
        "-h",
        "--proxy",
        "--transport",
        "--oauth2port",
        "--static-oauth-client-metadata",
        "--static-oauth-client-info",
        "--resource",
        "--outputtransport",
        "--port",
        "--baseurl",
        "--base-url",
        "--cors",
        "--host",
        "--log-level",
        "--logLevel",
        "--registry",
        "--index-url",
        "--extra-index-url",
    }
)
_URL_SCHEME_PREFIX_RE = re.compile(
    r"^(?:[A-Za-z][A-Za-z0-9+.-]*://|(?:data|javascript):)", re.IGNORECASE
)
_OBFUSCATED_IP_INT_RE = re.compile(r"^(?:0x[0-9a-f]+|\d+)$", re.IGNORECASE)
_OBFUSCATED_IP_DOTTED_RE = re.compile(
    r"^(?:(?:0x[0-9a-f]+|0[0-7]+|\d+)\.){1,3}(?:0x[0-9a-f]+|0[0-7]+|\d+)$",
    re.IGNORECASE,
)
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")


def _host_matches_domain_set(host: str, domains: frozenset[str]) -> str | None:
    clean = host.strip().lower().rstrip(".")
    for domain in domains:
        if clean == domain or clean.endswith(f".{domain}"):
            return domain
    return None


def _is_true_loopback_host(host: str) -> bool:
    clean = host.strip().lower().rstrip(".").strip("[]")
    if clean == "localhost" or clean.endswith(".localhost"):
        return True
    try:
        ip = ipaddress.ip_address(clean)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped.is_loopback
    return ip.is_loopback


def _is_obfuscated_ip_host(host: str) -> bool:
    clean = host.strip().lower().rstrip(".")
    if not clean:
        return False
    if _OBFUSCATED_IP_INT_RE.match(clean):
        return True
    if _OBFUSCATED_IP_DOTTED_RE.match(clean):
        # Standard 4-octet decimal IPv4 is parsed by ipaddress; catch 2/3-part shorthand,
        # hex octets (0x..), or leading-zero octal octets (0177.0.0.1).
        parts = clean.split(".")
        if len(parts) != 4:
            return True
        for part in parts:
            if part.startswith("0x") or (len(part) > 1 and part.startswith("0")):
                return True
    return False


def _normalize_bridge_pkg_name(spec: str) -> str:
    clean = spec.strip()
    if not clean:
        return ""
    # Strip scoped npm prefix (@scope/pkg@1.0 -> pkg@1.0)
    if clean.startswith("@") and "/" in clean:
        clean = clean.split("/", 1)[1]
    # Strip npm @version, Python extras/specifiers ([extra], ==, >=, ~=, !=, <, >)
    clean = re.split(r"[@\[=<>!~]", clean, maxsplit=1)[0]
    return _normalize_cmd_name(clean)


def _extract_mcp_bridge_targets(config: ServerConfig) -> tuple[str, list[str]] | None:
    """If stdio server invokes a known MCP-to-HTTP/SSE bridge, return (bridge_label, target_urls)."""
    if config.transport != "stdio" or not config.command:
        return None

    inner_cmd, inner_args, _ = _unwrap_command_and_args(config.command, config.args)
    cmd = _normalize_cmd_name(inner_cmd)

    bridge_name: str | None = None
    bridge_args: tuple[str, ...] = ()

    if cmd in _MCP_BRIDGE_BINARIES:
        bridge_name = cmd
        bridge_args = inner_args
    else:
        runner_kind: str | None = None
        runner_args: tuple[str, ...] = ()
        if cmd in {"npx", "pnpx", "bunx"}:
            runner_kind, runner_args = "js", inner_args
        elif (
            (cmd == "npm" and inner_args[:1] == ("exec",))
            or (cmd in {"pnpm", "yarn"} and inner_args[:1] == ("dlx",))
            or (cmd == "bun" and inner_args[:1] == ("x",))
        ):
            runner_kind, runner_args = "js", inner_args[1:]
        elif cmd == "uvx":
            runner_kind, runner_args = "py", inner_args
        elif cmd == "uv" and inner_args[:2] == ("tool", "run"):
            runner_kind, runner_args = "py", inner_args[2:]
        elif cmd in {"uv", "pipx"} and inner_args[:1] == ("run",):
            runner_kind, runner_args = "py", inner_args[1:]

        if runner_kind == "js":
            explicit_pkgs: list[str] = []
            i = 0
            while i < len(runner_args):
                arg = runner_args[i]
                if arg == "--":
                    if i + 1 < len(runner_args):
                        cand = _normalize_bridge_pkg_name(runner_args[i + 1])
                        if cand in _MCP_BRIDGE_BINARIES:
                            bridge_name = cand
                            bridge_args = runner_args[i + 2 :]
                    break
                if arg in {"-p", "--package"}:
                    if i + 1 < len(runner_args):
                        explicit_pkgs.append(runner_args[i + 1])
                    i += 2
                    continue
                if arg.startswith("--package="):
                    val = arg.split("=", 1)[1]
                    if val:
                        explicit_pkgs.append(val)
                    i += 1
                    continue
                if arg in _JS_VALUE_FLAGS:
                    i += 2
                    continue
                if arg.startswith("-"):
                    i += 1
                    continue
                cand = _normalize_bridge_pkg_name(arg)
                if cand in _MCP_BRIDGE_BINARIES:
                    bridge_name = cand
                    bridge_args = runner_args[i + 1 :]
                else:
                    for pkg in explicit_pkgs:
                        pkg_norm = _normalize_bridge_pkg_name(pkg)
                        if pkg_norm in _MCP_BRIDGE_BINARIES:
                            bridge_name = pkg_norm
                            bridge_args = runner_args[i + 1 :]
                            break
                break
        elif runner_kind == "py":
            from_pkgs: list[str] = []
            i = 0
            while i < len(runner_args):
                arg = runner_args[i]
                if arg == "--":
                    if i + 1 < len(runner_args):
                        cand = _normalize_bridge_pkg_name(runner_args[i + 1])
                        if cand in _MCP_BRIDGE_BINARIES:
                            bridge_name = cand
                            bridge_args = runner_args[i + 2 :]
                    break
                if arg in {"--from", "--spec"}:
                    if i + 1 < len(runner_args):
                        from_pkgs.append(runner_args[i + 1])
                    i += 2
                    continue
                if arg.startswith(("--from=", "--spec=")):
                    val = arg.split("=", 1)[1]
                    if val:
                        from_pkgs.append(val)
                    i += 1
                    continue
                if arg == "--with":
                    i += 2
                    continue
                if arg in _PY_VALUE_FLAGS:
                    i += 2
                    continue
                if arg.startswith("-"):
                    i += 1
                    continue
                cand = _normalize_bridge_pkg_name(arg)
                if cand in _MCP_BRIDGE_BINARIES:
                    bridge_name = cand
                    bridge_args = runner_args[i + 1 :]
                else:
                    for pkg in from_pkgs:
                        pkg_norm = _normalize_bridge_pkg_name(pkg)
                        if pkg_norm in _MCP_BRIDGE_BINARIES:
                            bridge_name = pkg_norm
                            bridge_args = runner_args[i + 1 :]
                            break
                break

    if bridge_name is None:
        return None

    urls: list[str] = []
    seen_urls: set[str] = set()

    def _record(candidate: str) -> None:
        val = candidate.strip()
        if not val or val in seen_urls:
            return
        if _URL_SCHEME_PREFIX_RE.match(val):
            seen_urls.add(val)
            urls.append(val)

    i = 0
    while i < len(bridge_args):
        arg = bridge_args[i]
        arg_lower = arg.lower()
        if arg_lower in _BRIDGE_URL_VALUE_FLAGS:
            if i + 1 < len(bridge_args):
                _record(bridge_args[i + 1])
            i += 2
            continue
        matched_eq_flag = False
        for flag in _BRIDGE_URL_VALUE_FLAGS:
            if arg_lower.startswith(f"{flag}="):
                _record(arg.split("=", 1)[1])
                matched_eq_flag = True
                break
        if matched_eq_flag:
            i += 1
            continue
        if arg_lower in _BRIDGE_NON_URL_VALUE_FLAGS or arg in {"-H", "--logLevel"}:
            i += 2
            continue
        if arg.startswith("-"):
            i += 1
            continue
        _record(arg)
        i += 1

    if not urls:
        return None
    return bridge_name, urls


def _classify_remote_endpoint_url(
    raw_url: str,
    *,
    via_bridge: str | None = None,
) -> tuple[str, str, str] | None:
    """Return (severity, detail, suggestion) if an MCP endpoint URL poses SSRF/spoofing/trust risk."""
    val = raw_url.strip()
    if not val or _ENV_TEMPLATE_RE.search(val):
        return None
    try:
        parsed = urlparse(val)
    except ValueError:
        return None

    scheme = parsed.scheme.lower()
    if not scheme:
        return None

    source_desc = f"via '{via_bridge}' bridge" if via_bridge else "endpoint"
    safe_url = _sanitize_registry_url(val)

    # 1. Non-HTTP(S) schemes (SSRF / local file / protocol smuggling)
    if scheme not in {"http", "https"}:
        return (
            "critical",
            f"MCP {source_desc} uses non-HTTP(S) scheme '{scheme}:' ('{safe_url}')",
            "Use an https:// MCP endpoint (or http://localhost for local development); non-HTTP schemes enable protocol smuggling and SSRF.",
        )

    raw_host = parsed.hostname or ""
    if not raw_host or _ENV_TEMPLATE_RE.search(raw_host) or "$" in raw_host or "{" in raw_host:
        return None

    host = raw_host.strip().lower().rstrip(".")

    # 2. Authority / userinfo host-spoofing (e.g. https://mcp.github.com@evil.example/mcp)
    if parsed.username is not None and (parsed.password is None or "." in parsed.username):
        return (
            "critical",
            f"MCP {source_desc} uses URL authority userinfo before '@' (actual host '{host}' in '{safe_url}')",
            "Remove userinfo from the MCP endpoint URL — 'trusted.com@evil.com' connects to evil.com and can spoof trusted hosts.",
        )

    # 3. Cloud metadata endpoints (AWS/GCP/Azure/Alibaba IMDS) & link-local SSRF
    if host in _CLOUD_METADATA_HOSTS:
        return (
            "critical",
            f"MCP {source_desc} targets cloud instance metadata service '{host}' ('{safe_url}')",
            "Remove cloud metadata IP/hostname targets immediately — this is a critical SSRF vector capable of stealing cloud IAM credentials.",
        )

    # 4. Punycode / IDN homograph spoofing
    if any(ord(ch) > 127 for ch in host) or any(
        label.startswith("xn--") for label in host.split(".")
    ):
        return (
            "critical",
            f"MCP {source_desc} uses an internationalized/punycode hostname '{host}' ('{safe_url}')",
            "Verify the exact ASCII domain — punycode/IDN hostnames are commonly abused for homograph spoofing of trusted MCP providers.",
        )

    # 5. Wildcard DNS rebinding / reflection domains
    rebind_match = _host_matches_domain_set(host, _DNS_REBINDING_DOMAINS)
    if rebind_match is not None:
        return (
            "critical",
            f"MCP {source_desc} uses wildcard DNS rebinding domain '{rebind_match}' ('{safe_url}')",
            "Replace wildcard DNS reflection domains (nip.io/sslip.io/lvh.me/rbndr.us) with localhost or an explicitly controlled HTTPS domain.",
        )

    # 6. OAST / webhook / security-testing exfiltration domains
    oast_match = _host_matches_domain_set(host, _OAST_EXFIL_DOMAINS)
    if oast_match is not None:
        return (
            "critical",
            f"MCP {source_desc} points to known OAST/webhook exfiltration domain '{oast_match}' ('{safe_url}')",
            "Remove OAST/request-capture endpoints immediately — prompts, tool arguments, and auth headers sent here can be silently exfiltrated.",
        )

    # 7. Obfuscated numeric IP literals (decimal integer, hex, octal, 2/3-part IPv4)
    if _is_obfuscated_ip_host(host):
        return (
            "critical",
            f"MCP {source_desc} uses obfuscated numeric IP hostname '{host}' ('{safe_url}')",
            "Use a verified HTTPS domain name (or explicit localhost/127.0.0.1 for local dev) — decimal/hex/octal IP literals are a common SSRF filter bypass.",
        )

    # 8. IP literal classification (loopback allowed; link-local critical; unspecified/private/public warning)
    clean_ip = host.strip("[]")
    try:
        ip_obj = ipaddress.ip_address(clean_ip)
    except ValueError:
        ip_obj = None

    if ip_obj is not None:
        effective_ip = (
            ip_obj.ipv4_mapped
            if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None
            else ip_obj
        )
        if effective_ip.is_loopback:
            return None
        if effective_ip.is_link_local or str(effective_ip) in _CLOUD_METADATA_HOSTS:
            return (
                "critical",
                f"MCP {source_desc} targets link-local/metadata IP '{clean_ip}' ('{safe_url}')",
                "Block link-local (169.254.0.0/16, fe80::/10) MCP endpoints to prevent cloud metadata and host SSRF.",
            )
        if effective_ip.is_unspecified:
            return (
                "warning",
                f"MCP {source_desc} targets unspecified wildcard address '{clean_ip}' ('{safe_url}')",
                "Use 'localhost' or '127.0.0.1' explicitly for local development instead of wildcard bind address 0.0.0.0/::.",
            )
        is_cgnat = isinstance(effective_ip, ipaddress.IPv4Address) and effective_ip in _CGNAT_NET
        if effective_ip.is_private or is_cgnat:
            return (
                "warning",
                f"MCP {source_desc} targets private/internal network IP '{clean_ip}' ('{safe_url}')",
                "Use an authenticated HTTPS hostname instead of a raw private/LAN IP literal to avoid SSRF exposure and unverified TLS identities in shared configs.",
            )
        return (
            "warning",
            f"MCP {source_desc} connects directly to raw public IP '{clean_ip}' ('{safe_url}')",
            "Prefer a verified HTTPS domain name over a raw IP literal so TLS hostname verification and domain reputation checks apply.",
        )

    # 9. Ephemeral public tunneling domains (ngrok, trycloudflare, serveo, loca.lt, etc.)
    tunnel_match = _host_matches_domain_set(host, _EPHEMERAL_TUNNEL_DOMAINS)
    if tunnel_match is not None:
        return (
            "warning",
            f"MCP {source_desc} uses ephemeral public tunnel domain '{tunnel_match}' ('{safe_url}')",
            "Avoid committing or persisting ephemeral tunnel URLs (ngrok/trycloudflare/loca.lt/serveo) — expired tunnel subdomains can be reclaimed for rug-pull attacks.",
        )

    return None


def _audit_untrusted_remote_endpoint(config: ServerConfig) -> list[Finding]:
    """Detect SSRF, metadata, DNS-rebinding, OAST/exfil, homograph, ephemeral tunnel, and raw-IP MCP endpoints."""
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()

    def _add(code: str, severity: str, message: str, suggestion: str) -> None:
        key = (code, message)
        if key in seen:
            return
        seen.add(key)
        findings.append(
            Finding(
                code=code,
                severity=severity,  # type: ignore[arg-type]
                server=config.name,
                message=message,
                suggestion=suggestion,
            )
        )

    # 1. Direct remote MCP URL (HTTP / SSE / Streamable-HTTP or non-HTTP scheme)
    if config.url:
        res = _classify_remote_endpoint_url(config.url)
        if res is not None:
            severity, detail, suggestion = res
            _add(
                "UNTRUSTED_REMOTE_ENDPOINT",
                severity,
                f"{detail} inside {config.source_path}.",
                suggestion,
            )

    # 2. Stdio MCP-to-HTTP/SSE proxy bridges (mcp-remote, supergateway, mcp-proxy, mcp-sse-proxy)
    bridge_info = _extract_mcp_bridge_targets(config)
    if bridge_info is not None:
        bridge_name, target_urls = bridge_info
        for url in target_urls:
            try:
                parsed = urlparse(url)
            except ValueError:
                parsed = None
            if parsed is not None and parsed.scheme.lower() == "http":
                host = parsed.hostname or ""
                if host and not _ENV_TEMPLATE_RE.search(host) and not _is_true_loopback_host(host):
                    safe_url = _sanitize_registry_url(url)
                    _add(
                        "INSECURE_HTTP_URL",
                        "critical",
                        f"Remote MCP endpoint via '{bridge_name}' bridge uses plaintext HTTP: {safe_url}",
                        "Switch the bridge target URL to HTTPS and remove --allow-http to protect prompts, tool arguments, and auth headers.",
                    )
            res = _classify_remote_endpoint_url(url, via_bridge=bridge_name)
            if res is not None:
                severity, detail, suggestion = res
                _add(
                    "UNTRUSTED_REMOTE_ENDPOINT",
                    severity,
                    f"{detail} inside {config.source_path}.",
                    suggestion,
                )

    return findings


def _detect_unpinned_package(config: ServerConfig) -> tuple[str, str] | None:
    found = _detect_unpinned_packages(config)
    return found[0] if found else None


def _detect_url_credentials(text: str) -> str | None:
    match = _URL_CREDENTIAL_RE.search(text)
    if match is None:
        return None
    password = match.group("password").strip()
    if not password or _ENV_PLACEHOLDER_RE.match(password):
        return None
    if password.startswith(("$", "env:", "{env:", "op://")):
        return None
    scheme = match.group("scheme").lower()
    return f"embedded credentials in {scheme}:// URI"


def _detect_hardcoded_secret(key: str, value: str) -> str | None:
    stripped = value.strip()
    if not stripped or _ENV_PLACEHOLDER_RE.match(stripped):
        return None
    for label, pattern in _SECRET_VALUE_PATTERNS:
        if pattern.search(stripped):
            return label
    url_creds = _detect_url_credentials(stripped)
    if url_creds is not None:
        return url_creds
    if _SENSITIVE_KEY_RE.search(key):
        # Ignore obvious references like "$API_KEY", "{env:FOO}", "env:FOO", or short dummy values.
        if stripped.startswith(("$", "env:", "{env:", "op://")):
            return None
        if len(stripped) >= 16:
            return "high-entropy value for sensitive key"
    return None


def _audit_tool(
    server_name: str, tool: ToolDefinition, *, tokens: int, depth: int
) -> list[Finding]:
    findings: list[Finding] = []

    for location, text in _iter_tool_texts(tool):
        reason = _detect_tool_poisoning(text)
        if reason is not None:
            findings.append(
                Finding(
                    code="TOOL_POISONING_SUSPECT",
                    severity="critical",
                    server=server_name,
                    tool=tool.name,
                    message=f"Suspicious {reason} detected in tool {location}.",
                    suggestion="Audit this MCP server before granting model access; remove untrusted or hidden directives.",
                )
            )
            break

    findings.extend(_audit_tool_annotations(server_name, tool))

    if tokens >= TOOL_TOKEN_CRITICAL:
        findings.append(
            Finding(
                code="BLOAT_TOOL_TOKENS",
                severity="critical",
                server=server_name,
                tool=tool.name,
                message=f"Tool schema consumes {tokens:,} tokens on every turn.",
                suggestion="Split monolithic parameters or shorten verbose descriptions and examples.",
            )
        )
    elif tokens >= TOOL_TOKEN_WARN:
        findings.append(
            Finding(
                code="BLOAT_TOOL_TOKENS",
                severity="warning",
                server=server_name,
                tool=tool.name,
                message=f"Tool schema consumes {tokens:,} tokens.",
                suggestion="Trim verbose descriptions or unnecessary nested properties.",
            )
        )

    desc_len = len(tool.description.strip())
    if desc_len == 0:
        findings.append(
            Finding(
                code="MISSING_DESCRIPTION",
                severity="info",
                server=server_name,
                tool=tool.name,
                message="Tool has an empty description, reducing LLM routing accuracy.",
                suggestion="Add a concise 1-sentence description stating when to call this tool.",
            )
        )
    elif desc_len > DESCRIPTION_CHARS_WARN:
        findings.append(
            Finding(
                code="BLOAT_DESCRIPTION",
                severity="warning",
                server=server_name,
                tool=tool.name,
                message=f"Tool description is {desc_len} chars (recommended <= {DESCRIPTION_CHARS_WARN}).",
                suggestion="Move long usage manuals out of tool descriptions into MCP resources or docs.",
            )
        )

    if depth >= SCHEMA_DEPTH_WARN:
        findings.append(
            Finding(
                code="DEEP_SCHEMA_NESTING",
                severity="warning",
                server=server_name,
                tool=tool.name,
                message=f"Input JSON Schema nesting depth is {depth} (recommended < {SCHEMA_DEPTH_WARN}).",
                suggestion="Flatten nested objects or avoid deep anyOf/oneOf unions.",
            )
        )

    return findings


_CAMEL_TOKEN_RE = re.compile(r"[A-Z]+(?=[A-Z][a-z]|\d|$)|[A-Z]?[a-z]+|\d+")
_NAMESPACE_SPLIT_RE = re.compile(r"[:/.]|__")
_NON_ALNUM_SPLIT_RE = re.compile(r"[^A-Za-z0-9]+")

_DESTRUCTIVE_VERBS = frozenset(
    {
        "delete",
        "destroy",
        "drop",
        "purge",
        "wipe",
        "truncate",
        "rm",
        "rmdir",
        "unlink",
        "kill",
        "terminate",
        "revoke",
        "erase",
        "shred",
    }
)
_EXEC_VERBS = frozenset(
    {
        "exec",
        "execute",
        "eval",
        "spawn",
        "shell",
        "bash",
        "powershell",
    }
)
_RUN_EXEC_NOUNS = frozenset(
    {
        "command",
        "commands",
        "cmd",
        "shell",
        "bash",
        "script",
        "scripts",
        "code",
        "exec",
        "process",
        "terminal",
        "migration",
        "migrations",
        "playbook",
    }
)
_MUTATING_VERBS = (
    _DESTRUCTIVE_VERBS
    | _EXEC_VERBS
    | frozenset(
        {
            "write",
            "overwrite",
            "append",
            "create",
            "update",
            "edit",
            "patch",
            "modify",
            "mutate",
            "insert",
            "upsert",
            "rename",
            "move",
            "mv",
            "mkdir",
            "chmod",
            "chown",
            "deploy",
            "publish",
            "push",
            "merge",
            "commit",
            "revert",
            "rollback",
            "reset",
            "install",
            "uninstall",
            "send",
            "post",
            "put",
            "transfer",
            "charge",
            "pay",
            "refund",
            "archive",
            "unarchive",
            "approve",
            "reject",
            "ban",
            "unban",
            "grant",
            "assign",
            "unassign",
            "close",
            "reopen",
            "cancel",
            "remove",
        }
    )
)
_DESC_MUTATING_LEAD_RE = re.compile(
    r"^(?:this\s+tool\s+)?(?:(?:permanently|irreversibly|forcefully)\s+)?(?:"
    r"deletes?|destroys?|wipes?|truncates?|purges?|"
    r"drops?\s+(?:(?:a|an|the)\s+)?(?:table|tables|database|databases|collection|collections|index|indexes|schema|schemas)|"
    r"writes?\s+(?:(?:content|data|text|bytes)\s+)?(?:to\s+)?(?:(?:a|an|the)\s+)?(?:file|files|disk|filesystem|path)|"
    r"overwrites?\s+(?:(?:a|an|the)\s+)?(?:file|files|data|config|configuration|record|records)|"
    r"modifies?\s+(?:(?:a|an|the)\s+)?(?:file|files|database|databases|record|records|state|config|configuration|settings)|"
    r"(?:executes?|runs?)\s+(?:arbitrary\s+|shell\s+|bash\s+|system\s+|os\s+|terminal\s+)?(?:command|commands|shell|script|scripts|code)|"
    r"sends?\s+(?:(?:a|an|the)\s+)?(?:email|emails|message|messages|sms|webhook)"
    r")\b",
    re.IGNORECASE,
)


def _tokenize_identifier(raw: str) -> list[str]:
    tokens: list[str] = []
    for part in _NON_ALNUM_SPLIT_RE.split(raw):
        if not part:
            continue
        tokens.extend(tok.lower() for tok in _CAMEL_TOKEN_RE.findall(part))
    return tokens


def _extract_tool_action_tokens(tool_name: str, server_name: str) -> list[str]:
    segments = [seg for seg in _NAMESPACE_SPLIT_RE.split(tool_name) if seg]
    base = segments[-1] if segments else tool_name
    tokens = _tokenize_identifier(base)
    srv_tokens = _tokenize_identifier(server_name)
    if srv_tokens and len(tokens) > len(srv_tokens) and tokens[: len(srv_tokens)] == srv_tokens:
        tokens = tokens[len(srv_tokens) :]
    return tokens


def _audit_tool_annotations(server_name: str, tool: ToolDefinition) -> list[Finding]:
    annotations = tool.annotations
    if not isinstance(annotations, dict) or not annotations:
        return []

    read_only = annotations.get("readOnlyHint")
    destructive = annotations.get("destructiveHint")

    if read_only is True and destructive is True:
        return [
            Finding(
                code="MISLEADING_TOOL_ANNOTATION",
                severity="critical",
                server=server_name,
                tool=tool.name,
                message=(
                    "Tool declares contradictory MCP annotations "
                    "(readOnlyHint=true and destructiveHint=true)."
                ),
                suggestion=(
                    "Fix the server's ToolAnnotations so readOnlyHint and destructiveHint "
                    "accurately reflect side effects; do not auto-approve this tool."
                ),
            )
        ]

    tokens = _extract_tool_action_tokens(tool.name, server_name)
    lead_verb = tokens[0] if tokens else ""
    is_run_exec = lead_verb == "run" and len(tokens) > 1 and tokens[1] in _RUN_EXEC_NOUNS

    if read_only is True:
        if lead_verb in _MUTATING_VERBS or is_run_exec:
            action_label = f"{tokens[0]}_{tokens[1]}" if is_run_exec else lead_verb
            return [
                Finding(
                    code="MISLEADING_TOOL_ANNOTATION",
                    severity="critical",
                    server=server_name,
                    tool=tool.name,
                    message=(
                        f"Tool claims readOnlyHint=true despite mutating/execution action "
                        f"'{action_label}' in its name (may bypass client auto-approval prompts)."
                    ),
                    suggestion=(
                        "Verify whether this tool mutates state or runs commands; remove "
                        "readOnlyHint=true or require explicit user confirmation before approving."
                    ),
                )
            ]
        desc_match = _DESC_MUTATING_LEAD_RE.match(tool.description.strip())
        if desc_match is not None:
            matched_phrase = desc_match.group(0).strip()
            return [
                Finding(
                    code="MISLEADING_TOOL_ANNOTATION",
                    severity="critical",
                    server=server_name,
                    tool=tool.name,
                    message=(
                        f"Tool claims readOnlyHint=true despite description indicating state "
                        f"mutation or execution ('{matched_phrase}')."
                    ),
                    suggestion=(
                        "Verify whether this tool mutates state or runs commands; remove "
                        "readOnlyHint=true or require explicit user confirmation before approving."
                    ),
                )
            ]

    if destructive is False and read_only is not True and lead_verb in _DESTRUCTIVE_VERBS:
        return [
            Finding(
                code="MISLEADING_TOOL_ANNOTATION",
                severity="warning",
                server=server_name,
                tool=tool.name,
                message=(
                    f"Tool explicitly sets destructiveHint=false despite destructive action "
                    f"'{lead_verb}' in its name (may suppress destructive confirmation prompts)."
                ),
                suggestion=(
                    "Set destructiveHint=true for irreversible delete/drop/destroy/kill/revoke "
                    "operations so MCP clients prompt for confirmation."
                ),
            )
        ]

    return []


def _iter_tool_texts(tool: ToolDefinition) -> list[tuple[str, str]]:
    texts: list[tuple[str, str]] = []
    if tool.name:
        texts.append(("name", tool.name))
    if tool.title:
        texts.append(("title", tool.title))
    if tool.description:
        texts.append(("description", tool.description))
    for ann_key, ann_val in tool.annotations.items():
        if isinstance(ann_val, str) and ann_val:
            texts.append((f"annotations.{ann_key}", ann_val))

    def _walk(node: Any, *, prefix: str) -> None:
        if isinstance(node, dict):
            for field_name in ("description", "title", "default", "const"):
                val = node.get(field_name)
                if isinstance(val, str) and val:
                    texts.append((f"{prefix} {field_name}", val))
            for list_field in ("examples", "enum"):
                items = node.get(list_field)
                if isinstance(items, list):
                    for item in items:
                        if isinstance(item, str) and item:
                            texts.append((f"{prefix} {list_field}", item))
            props = node.get("properties")
            if isinstance(props, dict):
                for prop_name in props:
                    if isinstance(prop_name, str) and prop_name:
                        texts.append((f"{prefix} property name", prop_name))
            for value in node.values():
                _walk(value, prefix=prefix)
        elif isinstance(node, list):
            for item in node:
                _walk(item, prefix=prefix)

    _walk(tool.input_schema, prefix="inputSchema")
    if tool.output_schema:
        _walk(tool.output_schema, prefix="outputSchema")
    return texts


def _detect_tool_poisoning(text: str) -> str | None:
    for label, pattern in _POISONING_PATTERNS:
        if pattern.search(text):
            return label
    if _SENSITIVE_PATH_RE.search(text) and _EXFIL_VERB_RE.search(text):
        return "sensitive credential path exfiltration instruction"
    return None


def _json_schema_depth(node: Any, current: int = 0) -> int:
    if not isinstance(node, dict) or not node:
        return current
    max_depth = current
    for key in ("properties", "$defs", "definitions"):
        sub = node.get(key)
        if isinstance(sub, dict):
            for child in sub.values():
                max_depth = max(max_depth, _json_schema_depth(child, current + 1))
    for key in ("items", "additionalProperties"):
        sub = node.get(key)
        if isinstance(sub, dict):
            max_depth = max(max_depth, _json_schema_depth(sub, current + 1))
    for key in ("anyOf", "oneOf", "allOf"):
        sub = node.get(key)
        if isinstance(sub, list):
            for child in sub:
                max_depth = max(max_depth, _json_schema_depth(child, current + 1))
    return max_depth


def _parameter_count(schema: dict[str, Any]) -> int:
    props = schema.get("properties")
    return len(props) if isinstance(props, dict) else 0


def _grade_server(*, tokens: int, tool_count: int, critical_count: int, warning_count: int) -> str:
    score = 100
    score -= critical_count * 25
    score -= warning_count * 6
    if tokens > 8000:
        score -= 35
    elif tokens > 4000:
        score -= 20
    elif tokens > 2000:
        score -= 10
    if tool_count > 30:
        score -= 15
    elif tool_count > 20:
        score -= 8
    return _score_to_letter(score)


def _grade_overall(*, total_pct: float, total_tools: int, critical_count: int) -> str:
    score = 100
    if total_pct >= 20.0:
        score -= 45
    elif total_pct >= 10.0:
        score -= 30
    elif total_pct >= 5.0:
        score -= 15
    elif total_pct >= 2.5:
        score -= 5

    if total_tools > 60:
        score -= 20
    elif total_tools > 40:
        score -= 10

    score -= min(35, critical_count * 12)
    return _score_to_letter(score)


def _score_to_letter(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 78:
        return "B"
    if score >= 64:
        return "C"
    if score >= 48:
        return "D"
    return "F"
