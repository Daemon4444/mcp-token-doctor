"""Unit tests for OVERBROAD_PATH_SCOPE stdio CLI path-scope diagnostics."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from mcp_token_doctor.analyzer import analyze_audit
from mcp_token_doctor.cli import main
from mcp_token_doctor.models import ServerConfig
from mcp_token_doctor.reporter import render_sarif
from mcp_token_doctor.tokenizer import TokenCounter


def _make_stdio_server(
    args: tuple[str, ...],
    *,
    command: str = "npx",
    name: str = "filesystem",
) -> ServerConfig:
    return ServerConfig(
        name=name,
        client="Claude Code",
        source_path=".mcp.json",
        transport="stdio",
        command=command,
        args=args,
    )


def _path_findings(cfg: ServerConfig, *, ignored_rules: tuple[str, ...] = ()):
    report = analyze_audit(
        [(cfg, [], None, None, True)],
        counter=TokenCounter(),
        ignored_rules=ignored_rules,
    )
    return [f for f in report.findings if f.code == "OVERBROAD_PATH_SCOPE"]


class TestOverbroadPathScope:
    @pytest.mark.parametrize(
        "root_path",
        [
            "/",
            "//",
            r"C:\\",
            "C:/",
            "D:",
            "file:///",
            "file:///C:/",
        ],
    )
    def test_flags_filesystem_roots_as_critical(self, root_path: str) -> None:
        cfg = _make_stdio_server(
            ("-y", "@modelcontextprotocol/server-filesystem@2025.3.28", root_path)
        )
        findings = _path_findings(cfg)
        assert len(findings) == 1
        assert findings[0].severity == "critical"
        assert "overly broad filesystem access" in findings[0].message

    @pytest.mark.parametrize(
        "sys_path",
        [
            "/etc",
            "/etc/",
            "/root",
            "/proc",
            "/sys",
            "/dev",
            "/var/run",
            "/run",
            "/etc/passwd",
            "/etc/shadow",
        ],
    )
    def test_flags_sensitive_system_directories_as_critical(self, sys_path: str) -> None:
        cfg = _make_stdio_server(
            ("-y", "@modelcontextprotocol/server-filesystem@2025.3.28", sys_path)
        )
        findings = _path_findings(cfg)
        assert len(findings) == 1
        assert findings[0].severity == "critical"

    @pytest.mark.parametrize(
        "all_users_path",
        [
            "/Users",
            "/Users/",
            "/home",
            r"C:\\Users",
            "C:/Users/",
        ],
    )
    def test_flags_all_users_root_as_critical(self, all_users_path: str) -> None:
        cfg = _make_stdio_server(
            ("-y", "@modelcontextprotocol/server-filesystem@2025.3.28", all_users_path)
        )
        findings = _path_findings(cfg)
        assert len(findings) == 1
        assert findings[0].severity == "critical"
        assert "all user home directories" in findings[0].message

    @pytest.mark.parametrize(
        "sock_path",
        [
            "/var/run/docker.sock",
            "/run/podman/podman.sock",
            "/run/containerd/containerd.sock",
            "//./pipe/docker_engine",
        ],
    )
    def test_flags_container_runtime_sockets_as_critical(self, sock_path: str) -> None:
        cfg = _make_stdio_server(("--socket", sock_path), command="mcp-docker")
        findings = _path_findings(cfg)
        assert len(findings) == 1
        assert findings[0].severity == "critical"
        assert "container runtime socket" in findings[0].message

    @pytest.mark.parametrize(
        "cred_path",
        [
            "~/.ssh",
            "/Users/alice/.ssh/id_ed25519",
            "$HOME/.aws",
            "${HOME}/.kube/config",
            r"C:\\Users\\alice\\.gnupg",
            "~/.docker/config.json",
            "~/.config/gh/hosts.yml",
            "~/.claude.json",
            "~/.codex/auth.json",
            "~/.cursor/mcp.json",
            "/Users/alice/Library/Application Support/Claude/claude_desktop_config.json",
            "~/.netrc",
            "~/.npmrc",
            "~/.pypirc",
        ],
    )
    def test_flags_sensitive_credential_paths_as_critical(self, cred_path: str) -> None:
        cfg = _make_stdio_server(
            ("-y", "@modelcontextprotocol/server-filesystem@2025.3.28", cred_path)
        )
        findings = _path_findings(cfg)
        assert len(findings) == 1
        assert findings[0].severity == "critical"
        assert "sensitive host credential path" in findings[0].message

    @pytest.mark.parametrize(
        "home_path",
        [
            "~",
            "~/",
            "$HOME",
            "${HOME}",
            "%USERPROFILE%",
            "%HOME%",
            "/Users/alice",
            "/Users/alice/",
            "/home/ubuntu",
            r"C:\\Users\\alice",
            "C:/Users/alice/",
        ],
    )
    def test_flags_entire_user_home_directory_as_warning(self, home_path: str) -> None:
        cfg = _make_stdio_server(
            ("-y", "@modelcontextprotocol/server-filesystem@2025.3.28", home_path)
        )
        findings = _path_findings(cfg)
        assert len(findings) == 1
        assert findings[0].severity == "warning"
        assert "entire user home directory" in findings[0].message

    def test_audits_filesystem_flags_and_multi_path_lists(self) -> None:
        cfg = _make_stdio_server(
            ("run", "--allow-read=/,~/.ssh", "--allow-write=~", "npm:@org/mcp@1.0.0"),
            command="deno",
        )
        findings = _path_findings(cfg)
        severities = sorted(f.severity for f in findings)
        assert severities == ["critical", "critical", "warning"]

    def test_audits_separate_fs_path_flags_and_repo_flag(self) -> None:
        cfg = _make_stdio_server(
            ("mcp-server-git==0.6.2", "--repository", "/", "--allowed-dirs", "/etc,/Users/alice"),
            command="uvx",
        )
        findings = _path_findings(cfg)
        severities = sorted(f.severity for f in findings)
        assert severities == ["critical", "critical", "warning"]

    def test_unwraps_shell_and_env_wrappers(self) -> None:
        cfg = _make_stdio_server(
            ("-c", "npx -y @modelcontextprotocol/server-filesystem@2025.3.28 /"),
            command="sh",
        )
        findings = _path_findings(cfg)
        assert len(findings) == 1
        assert findings[0].severity == "critical"

        env_cfg = _make_stdio_server(
            (
                "NODE_ENV=production",
                "npx",
                "-y",
                "@modelcontextprotocol/server-filesystem@2025.3.28",
                "~",
            ),
            command="env",
        )
        env_findings = _path_findings(env_cfg)
        assert len(env_findings) == 1
        assert env_findings[0].severity == "warning"

    @pytest.mark.parametrize(
        ("command", "args"),
        [
            (
                "npx",
                (
                    "-y",
                    "@modelcontextprotocol/server-filesystem@2025.3.28",
                    "/Users/alice/projects/demo",
                ),
            ),
            (
                "npx",
                ("-y", "@modelcontextprotocol/server-filesystem@2025.3.28", "/home/dev/work/repo"),
            ),
            (
                "npx",
                (
                    "-y",
                    "@modelcontextprotocol/server-filesystem@2025.3.28",
                    r"C:\\Users\\alice\\repo",
                ),
            ),
            (
                "npx",
                (
                    "-y",
                    "@modelcontextprotocol/server-filesystem@2025.3.28",
                    "~/projects/demo",
                    "./src",
                ),
            ),
            ("node", ("/Users/alice/mcp/dist/index.js", "--port", "3000")),
            (
                "mcp-proxy",
                (
                    "--sse-path",
                    "/",
                    "--base-path=/",
                    "--mount-path=/",
                    "--prefix=/",
                    "https://example.com/",
                ),
            ),
            ("my-mcp", ("--delimiter=/", "--endpoint", "/", "--route", "/", "/dev/null")),
            ("deno", ("run", "--allow-read", "npm:@org/mcp@1.0.0")),
            ("uv", ("--directory", "/Users/alice/projects/app", "run", "server.py")),
            ("docker", ("run", "-i", "--rm", "-v", "/:/host", "ghcr.io/org/mcp:1.0.0", "/")),
            (
                "podman",
                (
                    "run",
                    "-i",
                    "--rm",
                    "-v",
                    "/Users/alice/proj:/workspace:ro",
                    "ghcr.io/org/mcp:1.0.0",
                    "/workspace",
                ),
            ),
        ],
    )
    def test_no_false_positives_on_safe_or_non_host_paths(
        self, command: str, args: tuple[str, ...]
    ) -> None:
        cfg = _make_stdio_server(args, command=command)
        assert _path_findings(cfg) == []

    def test_unknown_flag_still_catches_explicit_credential_path(self) -> None:
        cfg = _make_stdio_server(("--keyfile=~/.ssh/id_rsa",), command="custom-mcp")
        findings = _path_findings(cfg)
        assert len(findings) == 1
        assert findings[0].severity == "critical"

    def test_scoped_rule_suppression_works(self) -> None:
        cfg = _make_stdio_server(
            ("-y", "@modelcontextprotocol/server-filesystem@2025.3.28", "~"),
            name="local-fs",
        )
        assert len(_path_findings(cfg)) == 1
        assert _path_findings(cfg, ignored_rules=("OVERBROAD_PATH_SCOPE@local-fs",)) == []
        assert len(_path_findings(cfg, ignored_rules=("OVERBROAD_PATH_SCOPE@other",))) == 1

    def test_sarif_and_cli_list_rules_include_overbroad_path_scope(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        cfg = _make_stdio_server(
            ("-y", "@modelcontextprotocol/server-filesystem@2025.3.28", "/"),
            name="fs-root",
        )
        report = analyze_audit([(cfg, [], None, None, True)], counter=TokenCounter())
        sarif = json.loads(render_sarif(report))
        rules = {r["id"]: r for r in sarif["runs"][0]["tool"]["driver"]["rules"]}
        assert "OVERBROAD_PATH_SCOPE" in rules
        assert "filesystem" in rules["OVERBROAD_PATH_SCOPE"]["properties"]["tags"]

        assert main(["--list-rules", "--format", "json"]) == 0
        catalog = json.loads(capsys.readouterr().out)
        assert any(item["code"] == "OVERBROAD_PATH_SCOPE" for item in catalog)

        mcp_json = tmp_path / ".mcp.json"
        mcp_json.write_text(
            json.dumps(
                {
                    "mcpServers": {
                        "fs": {
                            "command": "npx",
                            "args": [
                                "-y",
                                "@modelcontextprotocol/server-filesystem@2025.3.28",
                                "/",
                            ],
                        }
                    }
                }
            ),
            encoding="utf-8",
        )
        exit_code = main(
            ["--config", str(mcp_json), "--static-only", "--fail-on-critical", "--no-policy"]
        )
        assert exit_code == 2
