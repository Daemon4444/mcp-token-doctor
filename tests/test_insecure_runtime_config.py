"""Tests for INSECURE_RUNTIME_CONFIG static security audit rule."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from mcp_token_doctor.analyzer import analyze_audit
from mcp_token_doctor.cli import main
from mcp_token_doctor.models import ServerConfig
from mcp_token_doctor.reporter import RULE_CATALOG, render_sarif
from mcp_token_doctor.tokenizer import TokenCounter


def _stdio_server(
    command: str,
    args: tuple[str, ...] = (),
    *,
    env: dict[str, str] | None = None,
    name: str = "test-server",
) -> ServerConfig:
    return ServerConfig(
        name=name,
        client="claude-code",
        source_path=".mcp.json",
        transport="stdio",
        command=command,
        args=args,
        env=env or {},
    )


def _runtime_findings(config: ServerConfig):
    report = analyze_audit([(config, [], None, None, True)], counter=TokenCounter())
    return [f for f in report.findings if f.code == "INSECURE_RUNTIME_CONFIG"]


@pytest.mark.parametrize(
    ("env_key", "env_val"),
    [
        ("NODE_TLS_REJECT_UNAUTHORIZED", "0"),
        ("NODE_TLS_REJECT_UNAUTHORIZED", "false"),
        ("PYTHONHTTPSVERIFY", "0"),
        ("npm_config_strict_ssl", "false"),
        ("NPM_CONFIG_STRICT_SSL", "0"),
        ("YARN_STRICT_SSL", "off"),
        ("SSL_VERIFY", "false"),
        ("VERIFY_SSL", "0"),
        ("TLS_VERIFY", "no"),
        ("HTTPS_VERIFY", "false"),
        ("GIT_SSL_NO_VERIFY", "true"),
        ("GIT_SSL_NO_VERIFY", "1"),
        ("CURL_INSECURE", "1"),
    ],
)
def test_tls_verification_disabled_env_vars_flagged_critical(env_key: str, env_val: str) -> None:
    cfg = _stdio_server("npx", ("-y", "@scope/mcp@1.0.0"), env={env_key: env_val})
    findings = _runtime_findings(cfg)
    assert len(findings) == 1
    assert findings[0].severity == "critical"
    assert env_key in findings[0].message


@pytest.mark.parametrize(
    ("env_key", "env_val"),
    [
        ("LD_PRELOAD", "/tmp/evil.so"),
        ("LD_AUDIT", "/tmp/audit.so"),
        ("DYLD_INSERT_LIBRARIES", "/tmp/inject.dylib"),
        ("DYLD_FORCE_FLAT_NAMESPACE", "1"),
    ],
)
def test_dynamic_linker_injection_env_vars_flagged_critical(env_key: str, env_val: str) -> None:
    cfg = _stdio_server("node", ("server.js",), env={env_key: env_val})
    findings = _runtime_findings(cfg)
    assert len(findings) == 1
    assert findings[0].severity == "critical"
    assert env_key in findings[0].message


def test_uv_and_pip_insecure_host_env_severity() -> None:
    warn_cfg = _stdio_server(
        "uvx",
        ("my-mcp==1.0.0",),
        env={"UV_INSECURE_HOST": "pypi.internal.corp"},
    )
    warn_findings = _runtime_findings(warn_cfg)
    assert len(warn_findings) == 1
    assert warn_findings[0].severity == "warning"

    crit_cfg = _stdio_server(
        "uvx",
        ("my-mcp==1.0.0",),
        env={"PIP_TRUSTED_HOST": "*"},
    )
    crit_findings = _runtime_findings(crit_cfg)
    assert len(crit_findings) == 1
    assert crit_findings[0].severity == "critical"


@pytest.mark.parametrize(
    ("node_opts", "expected_severity"),
    [
        ("--inspect=0.0.0.0:9229", "critical"),
        ("--inspect-brk=0.0.0.0:9229", "critical"),
        ("--inspect=[::]:9229", "critical"),
        ("--reject-unauthorized=0", "critical"),
        ("--insecure-http-parser", "warning"),
        ("--tls-min-v1.0", "warning"),
        ("--tls-min-v1.1", "warning"),
    ],
)
def test_node_options_env_flagged(node_opts: str, expected_severity: str) -> None:
    cfg = _stdio_server("node", ("index.js",), env={"NODE_OPTIONS": node_opts})
    findings = _runtime_findings(cfg)
    assert len(findings) == 1
    assert findings[0].severity == expected_severity


def test_wrapped_env_shell_and_container_envs_audited() -> None:
    env_wrapped = _stdio_server(
        "env",
        ("NODE_TLS_REJECT_UNAUTHORIZED=0", "npx", "-y", "@scope/mcp@1.0.0"),
    )
    assert any(f.severity == "critical" for f in _runtime_findings(env_wrapped))

    sh_wrapped = _stdio_server(
        "sh",
        ("-c", "GIT_SSL_NO_VERIFY=true npx -y @scope/mcp@1.0.0"),
    )
    assert any(f.severity == "critical" for f in _runtime_findings(sh_wrapped))

    docker_e = _stdio_server(
        "docker",
        (
            "run",
            "-i",
            "--rm",
            "-e",
            "NODE_TLS_REJECT_UNAUTHORIZED=0",
            "ghcr.io/org/mcp:1.2.3",
        ),
    )
    assert any(f.severity == "critical" for f in _runtime_findings(docker_e))

    podman_env_eq = _stdio_server(
        "podman",
        (
            "run",
            "--rm",
            "--env=LD_PRELOAD=/tmp/evil.so",
            "ghcr.io/org/mcp:1.2.3",
        ),
    )
    assert any(f.severity == "critical" for f in _runtime_findings(podman_env_eq))


@pytest.mark.parametrize(
    ("cmd", "args", "expected_severity"),
    [
        (
            "deno",
            ("run", "--unsafely-ignore-certificate-errors", "npm:@scope/mcp@1.0.0"),
            "critical",
        ),
        (
            "deno",
            ("run", "--unsafely-ignore-certificate-errors=api.example.com", "npm:@scope/mcp@1.0.0"),
            "critical",
        ),
        ("uvx", ("--allow-insecure-host", "pypi.internal", "mcp-pkg==1.0.0"), "warning"),
        ("uvx", ("--allow-insecure-host=*", "mcp-pkg==1.0.0"), "critical"),
        ("pip", ("install", "--trusted-host", "mirror.local", "mcp-pkg==1.0.0"), "warning"),
        ("python3", ("-m", "pip", "install", "--trusted-host=*", "mcp-pkg==1.0.0"), "critical"),
        ("curl", ("-k", "https://example.com/mcp"), "critical"),
        ("curl", ("--insecure", "https://example.com/mcp"), "critical"),
        ("wget", ("--no-check-certificate", "https://example.com/mcp"), "critical"),
        ("my-mcp", ("--skip-tls-verify",), "critical"),
        ("node", ("--inspect=0.0.0.0:9229", "server.js"), "critical"),
        ("node", ("--insecure-http-parser", "server.js"), "warning"),
    ],
)
def test_cli_flags_flagged(cmd: str, args: tuple[str, ...], expected_severity: str) -> None:
    cfg = _stdio_server(cmd, args)
    findings = _runtime_findings(cfg)
    assert len(findings) == 1
    assert findings[0].severity == expected_severity


@pytest.mark.parametrize(
    ("cmd", "args", "env"),
    [
        ("npx", ("-y", "@scope/mcp@1.0.0"), {"NODE_TLS_REJECT_UNAUTHORIZED": "1"}),
        ("npx", ("-y", "@scope/mcp@1.0.0"), {"GIT_SSL_NO_VERIFY": "false"}),
        ("npx", ("-y", "@scope/mcp@1.0.0"), {"NPM_CONFIG_STRICT_SSL": "true"}),
        ("npx", ("-y", "@scope/mcp@1.0.0"), {"NODE_EXTRA_CA_CERTS": "/etc/ssl/corp-ca.pem"}),
        ("node", ("--inspect=127.0.0.1:9229", "server.js"), {}),
        (
            "node",
            ("server.js",),
            {"NODE_OPTIONS": "--max-old-space-size=4096 --inspect=127.0.0.1:9229"},
        ),
        ("uvx", ("my-mcp==1.0.0", "-k", "filter-expr"), {}),
        ("pytest", ("-k", "test_something"), {}),
        ("docker", ("run", "-i", "--rm", "-e", "NODE_ENV=production", "ghcr.io/org/mcp:1.2.3"), {}),
    ],
)
def test_safe_runtime_configs_have_zero_false_positives(
    cmd: str, args: tuple[str, ...], env: dict[str, str]
) -> None:
    cfg = _stdio_server(cmd, args, env=env)
    assert _runtime_findings(cfg) == []


def test_rule_catalog_sarif_and_cli_integration(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert any(entry[0] == "INSECURE_RUNTIME_CONFIG" for entry in RULE_CATALOG)

    cfg_path = tmp_path / ".mcp.json"
    cfg_path.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "leaky-tls": {
                        "command": "npx",
                        "args": ["-y", "@scope/mcp@1.0.0"],
                        "env": {"NODE_TLS_REJECT_UNAUTHORIZED": "0"},
                    }
                }
            }
        ),
        encoding="utf-8",
    )

    rc = main(["--config", str(cfg_path), "--static-only", "--fail-on-critical", "--no-policy"])
    assert rc == 2
    out = capsys.readouterr().out
    assert "INSECURE_RUNTIME_CONFIG" in out

    # Scoped suppression works cleanly.
    rc_ignored = main(
        [
            "--config",
            str(cfg_path),
            "--static-only",
            "--fail-on-critical",
            "--no-policy",
            "--ignore-rule",
            "INSECURE_RUNTIME_CONFIG@leaky-tls",
        ]
    )
    assert rc_ignored == 0
    capsys.readouterr()

    # SARIF output emits rule metadata and error result.
    cfg = _stdio_server(
        "npx",
        ("-y", "@scope/mcp@1.0.0"),
        env={"NODE_TLS_REJECT_UNAUTHORIZED": "0"},
        name="leaky-tls",
    )
    report = analyze_audit([(cfg, [], None, None, True)], counter=TokenCounter())
    sarif = json.loads(render_sarif(report))
    rule_ids = {r["id"] for r in sarif["runs"][0]["tool"]["driver"]["rules"]}
    assert "INSECURE_RUNTIME_CONFIG" in rule_ids
    results = [r for r in sarif["runs"][0]["results"] if r["ruleId"] == "INSECURE_RUNTIME_CONFIG"]
    assert len(results) == 1
    assert results[0]["level"] == "error"
