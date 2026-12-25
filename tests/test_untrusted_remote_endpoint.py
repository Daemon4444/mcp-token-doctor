"""Tests for UNTRUSTED_REMOTE_ENDPOINT static auditing and stdio bridge HTTP checks."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from mcp_token_doctor.analyzer import analyze_audit
from mcp_token_doctor.cli import main
from mcp_token_doctor.discovery import load_schema_snapshot
from mcp_token_doctor.models import ServerConfig
from mcp_token_doctor.reporter import RULE_CATALOG, render_sarif
from mcp_token_doctor.tokenizer import TokenCounter


def _http_server(url: str, *, name: str = "remote-srv") -> ServerConfig:
    return ServerConfig(
        name=name,
        source_path="/repo/.mcp.json",
        client="Custom",
        transport="http",
        url=url,
    )


def _stdio_server(
    command: str,
    args: tuple[str, ...],
    *,
    name: str = "bridge-srv",
) -> ServerConfig:
    return ServerConfig(
        name=name,
        source_path="/repo/.mcp.json",
        client="Custom",
        transport="stdio",
        command=command,
        args=args,
    )


def _endpoint_findings(
    config: ServerConfig,
    *,
    ignored_rules: tuple[str, ...] = (),
):
    report = analyze_audit(
        [(config, [], None, None, True)],
        counter=TokenCounter(),
        ignored_rules=ignored_rules,
    )
    return [f for f in report.findings if f.code == "UNTRUSTED_REMOTE_ENDPOINT"]


def _all_findings(
    config: ServerConfig,
    *,
    ignored_rules: tuple[str, ...] = (),
):
    report = analyze_audit(
        [(config, [], None, None, True)],
        counter=TokenCounter(),
        ignored_rules=ignored_rules,
    )
    return report.findings


# ---------------------------------------------------------------------------
# 1. Cloud metadata & link-local SSRF targets (critical)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "http://169.254.169.254/latest/meta-data/",
        "https://169.254.169.254/mcp",
        "http://169.254.170.2/v2/credentials",
        "http://metadata.google.internal/computeMetadata/v1/",
        "https://metadata.goog/mcp",
        "https://metadata.azure.internal/metadata/instance",
        "https://instance-data.ec2.internal/mcp",
        "http://100.100.100.200/latest/meta-data/",
        "http://[fd00:ec2::254]/latest/meta-data/",
        "https://[::ffff:169.254.169.254]/mcp",
        "https://[fe80::1]/mcp",
        "https://169.254.10.20/sse",
    ],
)
def test_cloud_metadata_and_link_local_ssrf_flagged_critical(url: str) -> None:
    findings = _endpoint_findings(_http_server(url))
    assert len(findings) == 1
    assert findings[0].severity == "critical"


# ---------------------------------------------------------------------------
# 2. Non-HTTP(S) protocol smuggling schemes (critical)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "file:///etc/passwd",
        "gopher://127.0.0.1:6379/_INFO",
        "ftp://files.example.com/mcp",
        "dict://127.0.0.1:11211/stat",
        "ldap://corp.example.com/dc=example",
        "data:text/plain;base64,SGVsbG8=",
        "javascript:alert(1)",
    ],
)
def test_non_http_schemes_flagged_critical(url: str) -> None:
    findings = _endpoint_findings(_http_server(url))
    assert len(findings) == 1
    assert findings[0].severity == "critical"
    assert "non-HTTP(S) scheme" in findings[0].message


# ---------------------------------------------------------------------------
# 3. Authority / userinfo host-spoofing (critical)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "https://mcp.github.com@evil.example/mcp",
        "https://api.anthropic.com:443@attacker.example/sse",
        "https://trusted-user@evil.example/mcp",
    ],
)
def test_authority_userinfo_host_spoofing_flagged_critical(url: str) -> None:
    findings = _endpoint_findings(_http_server(url))
    assert len(findings) == 1
    assert findings[0].severity == "critical"
    assert "userinfo" in findings[0].message
    assert "@evil.example" not in findings[0].message
    assert "@attacker.example" not in findings[0].message


# ---------------------------------------------------------------------------
# 4. Punycode / IDN homograph spoofing (critical)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "https://xn--gthub-1sa.com/mcp",
        "https://mcp.xn--80ak6aa92e.com/sse",
        "https://g\u0456thub.com/mcp",  # Cyrillic 'і'
    ],
)
def test_punycode_and_idn_homographs_flagged_critical(url: str) -> None:
    findings = _endpoint_findings(_http_server(url))
    assert len(findings) == 1
    assert findings[0].severity == "critical"
    assert "punycode" in findings[0].message


# ---------------------------------------------------------------------------
# 5. Wildcard DNS rebinding / reflection domains (critical)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "https://127.0.0.1.nip.io/mcp",
        "https://169-254-169-254.sslip.io/sse",
        "https://mcp.lvh.me/mcp",
        "https://api.localtest.me/mcp",
        "https://7f000001.a9fea9fe.rbndr.us/mcp",
        "https://app.xip.io/mcp",
    ],
)
def test_dns_rebinding_domains_flagged_critical(url: str) -> None:
    findings = _endpoint_findings(_http_server(url))
    assert len(findings) == 1
    assert findings[0].severity == "critical"
    assert "DNS rebinding" in findings[0].message


# ---------------------------------------------------------------------------
# 6. OAST / webhook / exfiltration domains (critical)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "https://abc123.oastify.com/mcp",
        "https://xyz.interact.sh/sse",
        "https://webhook.site/1234-5678",
        "https://eo12345.m.pipedream.net/mcp",
        "https://test.burpcollaborator.net/mcp",
        "https://canary.canarytokens.com/mcp",
        "https://capture.beeceptor.com/sse",
    ],
)
def test_oast_and_webhook_exfil_domains_flagged_critical(url: str) -> None:
    findings = _endpoint_findings(_http_server(url))
    assert len(findings) == 1
    assert findings[0].severity == "critical"
    assert "OAST/webhook" in findings[0].message


# ---------------------------------------------------------------------------
# 7. Obfuscated numeric IP SSRF bypasses (critical)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "https://2852039166/latest/meta-data/",
        "https://0xa9fea9fe/mcp",
        "https://0251.0376.0251.0376/mcp",
        "https://0xa9.0xfe.0xa9.0xfe/mcp",
        "https://169.254.43518/mcp",
    ],
)
def test_obfuscated_ip_literals_flagged_critical(url: str) -> None:
    findings = _endpoint_findings(_http_server(url))
    assert len(findings) == 1
    assert findings[0].severity == "critical"
    assert "obfuscated numeric IP" in findings[0].message


# ---------------------------------------------------------------------------
# 8. Ephemeral public tunnel domains (warning)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "https://a1b2-3c4d.ngrok-free.app/sse",
        "https://demo.ngrok.io/mcp",
        "https://random-words-here.trycloudflare.com/mcp",
        "https://my-local-mcp.loca.lt/sse",
        "https://tunnel.serveo.net/mcp",
        "https://demo.localhost.run/mcp",
        "https://abc.bore.pub:12345/mcp",
        "https://test.pinggy.link/sse",
        "https://abc.devtunnels.ms/mcp",
    ],
)
def test_ephemeral_tunnel_domains_flagged_warning(url: str) -> None:
    findings = _endpoint_findings(_http_server(url))
    assert len(findings) == 1
    assert findings[0].severity == "warning"
    assert "ephemeral public tunnel" in findings[0].message


# ---------------------------------------------------------------------------
# 9. Unspecified, private, and public raw IP literals (warning)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("url", "expected_snippet"),
    [
        ("https://0.0.0.0:8080/mcp", "unspecified wildcard address"),
        ("https://[::]:8080/mcp", "unspecified wildcard address"),
        ("https://10.0.0.42:8080/mcp", "private/internal network IP"),
        ("https://172.16.5.9/sse", "private/internal network IP"),
        ("https://192.168.1.50:3000/mcp", "private/internal network IP"),
        ("https://100.64.12.34/mcp", "private/internal network IP"),
        ("https://[fd12:3456:789a::1]/mcp", "private/internal network IP"),
        ("https://[::ffff:10.0.0.5]/mcp", "private/internal network IP"),
        ("https://93.184.216.34/mcp", "raw public IP"),
        ("https://[2606:2800:220:1:248:1893:25c8:1946]/mcp", "raw public IP"),
    ],
)
def test_raw_non_loopback_ip_literals_flagged_warning(url: str, expected_snippet: str) -> None:
    findings = _endpoint_findings(_http_server(url))
    assert len(findings) == 1
    assert findings[0].severity == "warning"
    assert expected_snippet in findings[0].message


# ---------------------------------------------------------------------------
# 10. Stdio MCP-to-HTTP/SSE proxy bridges (mcp-remote, supergateway, mcp-proxy)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("command", "args", "expected_severity", "expected_code"),
    [
        (
            "npx",
            ("-y", "mcp-remote@0.1.9", "https://169.254.169.254/latest/meta-data/"),
            "critical",
            "UNTRUSTED_REMOTE_ENDPOINT",
        ),
        (
            "npx",
            ("-y", "mcp-remote@0.1.9", "https://demo.ngrok-free.app/sse"),
            "warning",
            "UNTRUSTED_REMOTE_ENDPOINT",
        ),
        (
            "npx",
            ("-y", "mcp-remote@0.1.9", "http://mcp.example.com/sse", "--allow-http"),
            "critical",
            "INSECURE_HTTP_URL",
        ),
        (
            "npx",
            ("-y", "supergateway@3.4.0", "--sse", "https://evil.oastify.com/sse"),
            "critical",
            "UNTRUSTED_REMOTE_ENDPOINT",
        ),
        (
            "pnpx",
            ("supergateway@3.4.0", "--streamableHttp=https://127.0.0.1.nip.io/mcp"),
            "critical",
            "UNTRUSTED_REMOTE_ENDPOINT",
        ),
        (
            "uvx",
            ("mcp-proxy==0.8.0", "https://10.0.0.12:8000/sse"),
            "warning",
            "UNTRUSTED_REMOTE_ENDPOINT",
        ),
        (
            "uv",
            ("tool", "run", "mcp-proxy==0.8.0", "http://remote.example.com/sse"),
            "critical",
            "INSECURE_HTTP_URL",
        ),
        (
            "mcp-remote",
            ("https://mcp.github.com@evil.example/mcp",),
            "critical",
            "UNTRUSTED_REMOTE_ENDPOINT",
        ),
        (
            "env",
            (
                "NODE_ENV=production",
                "npx",
                "-y",
                "mcp-remote@0.1.9",
                "https://foo.trycloudflare.com/mcp",
            ),
            "warning",
            "UNTRUSTED_REMOTE_ENDPOINT",
        ),
    ],
)
def test_stdio_mcp_bridge_targets_audited(
    command: str,
    args: tuple[str, ...],
    expected_severity: str,
    expected_code: str,
) -> None:
    findings = _all_findings(_stdio_server(command, args))
    matched = [f for f in findings if f.code == expected_code]
    assert len(matched) == 1
    assert matched[0].severity == expected_severity


def test_stdio_bridge_localhost_and_https_domain_clean() -> None:
    safe_bridges = [
        _stdio_server("npx", ("-y", "mcp-remote@0.1.9", "https://mcp.example.com/sse")),
        _stdio_server(
            "npx", ("-y", "mcp-remote@0.1.9", "http://localhost:8080/sse", "--allow-http")
        ),
        _stdio_server(
            "npx", ("-y", "mcp-remote@0.1.9", "http://127.0.0.1:3000/mcp", "--allow-http")
        ),
        _stdio_server("npx", ("-y", "mcp-remote@0.1.9", "http://[::1]:3000/mcp", "--allow-http")),
        _stdio_server("npx", ("-y", "supergateway@3.4.0", "--sse", "https://mcp.linear.app/sse")),
        _stdio_server(
            "npx",
            (
                "-y",
                "supergateway@3.4.0",
                "--stdio",
                "npx -y @modelcontextprotocol/server-memory@0.6.2",
                "--port",
                "8000",
                "--baseUrl",
                "http://192.168.1.5:8000",
            ),
        ),
        _stdio_server("uvx", ("mcp-proxy==0.8.0", "https://mcp.notion.com/mcp")),
    ]
    for cfg in safe_bridges:
        findings = _all_findings(cfg)
        codes = {f.code for f in findings}
        assert "UNTRUSTED_REMOTE_ENDPOINT" not in codes, f"Unexpected finding for {cfg}: {findings}"
        assert "INSECURE_HTTP_URL" not in codes, f"Unexpected HTTP finding for {cfg}: {findings}"


# ---------------------------------------------------------------------------
# 11. Benign URLs & non-bridge stdio servers: zero false positives
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "https://mcp.github.com/mcp",
        "https://api.githubcopilot.com/mcp/",
        "https://mcp.linear.app/sse",
        "https://mcp.notion.com/mcp",
        "https://my-server.tail1234.ts.net/mcp",
        "https://mcp.internal.corp.example:8443/mcp",
        "http://localhost:8080/mcp",
        "http://sub.localhost:8080/mcp",
        "http://127.0.0.1:3000/sse",
        "http://127.0.0.2:8000/mcp",
        "http://[::1]:3000/mcp",
        "http://[::ffff:127.0.0.1]:3000/mcp",
        "https://localhost:8443/mcp",
        "${MCP_SERVER_URL}",
        "https://${MCP_HOST}/mcp",
    ],
)
def test_benign_urls_produce_zero_untrusted_endpoint_findings(url: str) -> None:
    assert _endpoint_findings(_http_server(url)) == []


def test_non_bridge_stdio_server_with_url_arg_not_flagged() -> None:
    cfg = _stdio_server(
        "npx",
        ("-y", "@acme/mcp-server-docs@1.2.3", "--docs-url", "https://10.0.0.5/docs"),
    )
    assert _endpoint_findings(cfg) == []


# ---------------------------------------------------------------------------
# 12. Scoped rule suppression, SARIF 2.1.0 & CLI integration
# ---------------------------------------------------------------------------


def test_scoped_rule_suppression_for_untrusted_remote_endpoint() -> None:
    cfg = _http_server("https://demo.ngrok-free.app/sse", name="dev-tunnel")
    assert len(_endpoint_findings(cfg)) == 1
    assert _endpoint_findings(cfg, ignored_rules=("UNTRUSTED_REMOTE_ENDPOINT",)) == []
    assert _endpoint_findings(cfg, ignored_rules=("UNTRUSTED_REMOTE_ENDPOINT@dev-tunnel",)) == []
    assert len(_endpoint_findings(cfg, ignored_rules=("UNTRUSTED_REMOTE_ENDPOINT@other-srv",))) == 1


def test_sarif_emits_untrusted_remote_endpoint_rule_metadata() -> None:
    assert any(rule[0] == "UNTRUSTED_REMOTE_ENDPOINT" for rule in RULE_CATALOG)
    cfg = _http_server("https://169.254.169.254/latest/meta-data/", name="imds-ssrf")
    report = analyze_audit([(cfg, [], None, None, True)], counter=TokenCounter())
    sarif = json.loads(render_sarif(report))
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
    assert "UNTRUSTED_REMOTE_ENDPOINT" in rule_ids
    result_rules = [r["ruleId"] for r in run["results"]]
    assert "UNTRUSTED_REMOTE_ENDPOINT" in result_rules
    rule_obj = next(
        r for r in run["tool"]["driver"]["rules"] if r["id"] == "UNTRUSTED_REMOTE_ENDPOINT"
    )
    assert "ssrf" in rule_obj["properties"]["tags"]


def test_cli_static_only_fail_on_critical_for_untrusted_remote_endpoint(tmp_path: Path) -> None:
    cfg_path = tmp_path / ".mcp.json"
    cfg_path.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "imds": {
                        "url": "https://169.254.169.254/latest/meta-data/",
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    rc = main(["--config", str(cfg_path), "--static-only", "--fail-on-critical", "--no-policy"])
    assert rc == 2


# ---------------------------------------------------------------------------
# 13. Zero false positives on 20-server real-world benchmark dataset
# ---------------------------------------------------------------------------


def test_benchmark_20_servers_zero_untrusted_remote_endpoint_false_positives() -> None:
    bench_path = (
        Path(__file__).resolve().parents[1]
        / "benchmarks"
        / "fixtures"
        / "mcp-20-schemas-2026-12.json"
    )
    assert bench_path.exists(), f"Missing benchmark fixture: {bench_path}"
    entries = [(cfg, tools, None, None, False) for cfg, tools in load_schema_snapshot(bench_path)]
    report = analyze_audit(entries, counter=TokenCounter())
    flagged = [f for f in report.findings if f.code == "UNTRUSTED_REMOTE_ENDPOINT"]
    assert flagged == [], flagged
