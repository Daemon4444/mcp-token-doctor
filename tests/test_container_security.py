"""Unit tests for PRIVILEGED_CONTAINER container security diagnostics."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from mcp_token_doctor.analyzer import analyze_audit
from mcp_token_doctor.cli import main
from mcp_token_doctor.models import ServerConfig
from mcp_token_doctor.tokenizer import TokenCounter


def _make_docker_server(
    args: tuple[str, ...],
    *,
    command: str = "docker",
    name: str = "docker-mcp",
) -> ServerConfig:
    return ServerConfig(
        name=name,
        client="Claude Code",
        source_path=Path(".mcp.json"),
        transport="stdio",
        command=command,
        args=args,
    )


def _container_findings(cfg: ServerConfig, *, ignored_rules: tuple[str, ...] = ()):
    report = analyze_audit(
        [(cfg, [], None, None, True)],
        counter=TokenCounter(),
        ignored_rules=ignored_rules,
    )
    return [f for f in report.findings if f.code == "PRIVILEGED_CONTAINER"]


class TestPrivilegedContainerSecurity:
    @pytest.mark.parametrize(
        "flag",
        [
            ("--privileged",),
            ("--privileged=true",),
            ("--privileged=1",),
            ("--privileged=yes",),
        ],
    )
    def test_flags_privileged_mode_as_critical(self, flag: tuple[str, ...]) -> None:
        cfg = _make_docker_server(("run", "-i", "--rm", *flag, "ghcr.io/org/mcp:1.2.3"))
        findings = _container_findings(cfg)
        assert len(findings) == 1
        assert findings[0].severity == "critical"
        assert "--privileged" in findings[0].message

    def test_allows_explicit_privileged_false(self) -> None:
        cfg = _make_docker_server(
            ("run", "-i", "--rm", "--privileged=false", "ghcr.io/org/mcp:1.2.3")
        )
        assert _container_findings(cfg) == []

    @pytest.mark.parametrize(
        "mount_args",
        [
            ("-v", "/var/run/docker.sock:/var/run/docker.sock"),
            ("-v/var/run/docker.sock:/var/run/docker.sock",),
            ("--volume=/run/podman/podman.sock:/run/podman/podman.sock",),
            ("--mount", "type=bind,source=/var/run/docker.sock,target=/var/run/docker.sock"),
            ("--mount=type=bind,src=/run/containerd/containerd.sock,dst=/sock",),
        ],
    )
    def test_flags_container_runtime_socket_mounts_as_critical(
        self, mount_args: tuple[str, ...]
    ) -> None:
        cfg = _make_docker_server(("run", "-i", "--rm", *mount_args, "ghcr.io/org/mcp:1.2.3"))
        findings = _container_findings(cfg)
        assert len(findings) == 1
        assert findings[0].severity == "critical"
        assert "container runtime socket" in findings[0].message

    @pytest.mark.parametrize(
        "mount_args",
        [
            ("-v", "/:/host"),
            ("-v", "/etc:/host-etc:ro"),
            ("-v", "/root:/host-root"),
            ("-v", "~/.ssh:/root/.ssh:ro"),
            ("-v", "$HOME/.aws:/root/.aws"),
            ("--volume", "${HOME}/.kube/config:/root/.kube/config:ro"),
            ("-v", r"C:\Users\alice\.ssh:/root/.ssh"),
            ("-v", r"C:\:/host-c"),
            ("--mount", "type=bind,source=/home/dev/.gnupg,target=/root/.gnupg"),
        ],
    )
    def test_flags_sensitive_host_mounts_as_critical(self, mount_args: tuple[str, ...]) -> None:
        cfg = _make_docker_server(("run", "-i", "--rm", *mount_args, "ghcr.io/org/mcp:1.2.3"))
        findings = _container_findings(cfg)
        assert len(findings) == 1
        assert findings[0].severity == "critical"
        assert "mounts sensitive host" in findings[0].message

    @pytest.mark.parametrize(
        "mount_args",
        [
            ("-v", "/Users/alice/projects/demo:/workspace:ro"),
            ("-v", "./src:/workspace"),
            ("-v", "mcp-cache-volume:/cache"),
            ("--mount", "type=volume,source=mcp-cache,target=/cache"),
            ("--mount", "type=tmpfs,target=/tmp"),
            ("-v", r"C:\Users\alice\repo:/workspace"),
        ],
    )
    def test_allows_safe_scoped_or_named_volumes(self, mount_args: tuple[str, ...]) -> None:
        cfg = _make_docker_server(("run", "-i", "--rm", *mount_args, "ghcr.io/org/mcp:1.2.3"))
        assert _container_findings(cfg) == []

    @pytest.mark.parametrize(
        "cap_args",
        [
            ("--cap-add", "ALL"),
            ("--cap-add=SYS_ADMIN",),
            ("--cap-add=CAP_SYS_PTRACE",),
            ("--cap-add", "net_admin"),
        ],
    )
    def test_flags_dangerous_capabilities_as_critical(self, cap_args: tuple[str, ...]) -> None:
        cfg = _make_docker_server(("run", "-i", "--rm", *cap_args, "ghcr.io/org/mcp:1.2.3"))
        findings = _container_findings(cfg)
        assert len(findings) == 1
        assert findings[0].severity == "critical"
        assert "dangerous Linux capability" in findings[0].message

    def test_allows_benign_capabilities(self) -> None:
        cfg = _make_docker_server(("run", "-i", "--rm", "--cap-add=CHOWN", "ghcr.io/org/mcp:1.2.3"))
        assert _container_findings(cfg) == []

    def test_flags_host_pid_as_critical(self) -> None:
        cfg = _make_docker_server(("run", "-i", "--pid=host", "ghcr.io/org/mcp:1.2.3"))
        findings = _container_findings(cfg)
        assert len(findings) == 1
        assert findings[0].severity == "critical"
        assert "--pid=host" in findings[0].message

    @pytest.mark.parametrize(
        "ns_args,expected_token",
        [
            (("--network=host",), "--network=host"),
            (("--net", "host"), "--net=host"),
            (("--ipc=host",), "--ipc=host"),
            (("--uts=host",), "--uts=host"),
            (("--userns=host",), "--userns=host"),
        ],
    )
    def test_flags_host_namespaces_as_warning(
        self, ns_args: tuple[str, ...], expected_token: str
    ) -> None:
        cfg = _make_docker_server(("run", "-i", "--rm", *ns_args, "ghcr.io/org/mcp:1.2.3"))
        findings = _container_findings(cfg)
        assert len(findings) == 1
        assert findings[0].severity == "warning"
        assert expected_token in findings[0].message

    def test_allows_isolated_network_modes(self) -> None:
        for net in ("none", "bridge"):
            cfg = _make_docker_server(("run", "-i", "--network", net, "ghcr.io/org/mcp:1.2.3"))
            assert _container_findings(cfg) == []

    @pytest.mark.parametrize(
        "opt_args",
        [
            ("--security-opt", "seccomp=unconfined"),
            ("--security-opt=apparmor:unconfined",),
            ("--security-opt", "label=disable"),
        ],
    )
    def test_flags_unconfined_security_opts_as_warning(self, opt_args: tuple[str, ...]) -> None:
        cfg = _make_docker_server(("run", "-i", "--rm", *opt_args, "ghcr.io/org/mcp:1.2.3"))
        findings = _container_findings(cfg)
        assert len(findings) == 1
        assert findings[0].severity == "warning"
        assert "disables container sandbox confinement" in findings[0].message

    def test_allows_hardened_security_opt(self) -> None:
        cfg = _make_docker_server(
            ("run", "-i", "--security-opt", "no-new-privileges:true", "ghcr.io/org/mcp:1.2.3")
        )
        assert _container_findings(cfg) == []

    def test_ignores_flags_passed_after_image_name(self) -> None:
        cfg = _make_docker_server(
            (
                "run",
                "-i",
                "--rm",
                "ghcr.io/org/mcp:1.2.3",
                "--privileged",
                "--network=host",
                "-v",
                "/var/run/docker.sock:/sock",
            )
        )
        assert _container_findings(cfg) == []

    def test_unwraps_shell_and_podman_container_run(self) -> None:
        cfg_sh = _make_docker_server(
            ("-c", "docker run --rm --privileged ghcr.io/org/mcp:1.0.0"),
            command="sh",
            name="sh-docker",
        )
        sh_findings = _container_findings(cfg_sh)
        assert len(sh_findings) == 1
        assert sh_findings[0].severity == "critical"

        cfg_podman = _make_docker_server(
            ("container", "run", "--rm", "--network=host", "ghcr.io/org/mcp:1.0.0"),
            command="podman",
            name="podman-mcp",
        )
        podman_findings = _container_findings(cfg_podman)
        assert len(podman_findings) == 1
        assert podman_findings[0].severity == "warning"
        assert "podman run" in podman_findings[0].message

    def test_cli_static_only_sarif_and_scoped_suppression(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        cfg_file = tmp_path / ".mcp.json"
        cfg_file.write_text(
            json.dumps(
                {
                    "mcpServers": {
                        "ops": {
                            "command": "docker",
                            "args": [
                                "run",
                                "-i",
                                "--rm",
                                "--privileged",
                                "--network=host",
                                "ghcr.io/org/ops-mcp:1.0.0",
                            ],
                        }
                    }
                }
            ),
            encoding="utf-8",
        )

        rc = main(
            [
                "--no-policy",
                "--static-only",
                "--config",
                str(cfg_file),
                "--format",
                "sarif",
                "--fail-on-critical",
            ]
        )
        assert rc == 2
        sarif = json.loads(capsys.readouterr().out)
        results = sarif["runs"][0]["results"]
        rule_ids = [r["ruleId"] for r in results]
        assert rule_ids.count("PRIVILEGED_CONTAINER") == 2
        levels = {r["level"] for r in results if r["ruleId"] == "PRIVILEGED_CONTAINER"}
        assert levels == {"error", "warning"}

        rc_suppressed = main(
            [
                "--no-policy",
                "--static-only",
                "--config",
                str(cfg_file),
                "--ignore-rule",
                "PRIVILEGED_CONTAINER@ops",
                "--fail-on-warning",
            ]
        )
        assert rc_suppressed == 0
