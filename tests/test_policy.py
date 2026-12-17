"""Tests for project policy file discovery, validation, scoped suppressions, and CLI precedence."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from mcp_token_doctor.analyzer import analyze_audit, build_drift_findings, compute_diff
from mcp_token_doctor.cli import main
from mcp_token_doctor.models import ServerConfig, ToolDefinition
from mcp_token_doctor.policy import AuditPolicy, discover_policy, load_policy_file


def test_discover_policy_prefers_dotfile_toml_over_json_and_pyproject(tmp_path: Path) -> None:
    if sys.version_info < (3, 11):
        pytest.skip("tomllib requires Python 3.11+")

    (tmp_path / "pyproject.toml").write_text(
        "[tool.mcp-token-doctor]\ncontext_window = 64000\nfail_over = 1000\n",
        encoding="utf-8",
    )
    (tmp_path / ".mcp-token-doctor.json").write_text(
        '{"context-window": 100000, "ignore-rules": ["MISSING_DESCRIPTION"]}\n',
        encoding="utf-8",
    )
    (tmp_path / ".mcp-token-doctor.toml").write_text(
        (
            'context_window = 128000\nignore_rules = ["UNPINNED_PACKAGE"]\n'
            "fail_on_critical = true\n\n[server_ignore_rules]\n"
            'local-dev = ["INSECURE_HTTP_URL"]\n'
        ),
        encoding="utf-8",
    )

    policy = discover_policy(cwd=tmp_path)
    assert policy.source_path == tmp_path / ".mcp-token-doctor.toml"
    assert policy.context_window == 128_000
    assert policy.ignore_rules == ("UNPINNED_PACKAGE",)
    assert policy.server_ignore_rules == (("local-dev", ("INSECURE_HTTP_URL",)),)
    assert policy.all_ignore_rules() == ("UNPINNED_PACKAGE", "INSECURE_HTTP_URL@local-dev")
    assert policy.fail_on_critical is True


def test_discover_policy_jsonc_and_kebab_case(tmp_path: Path) -> None:
    (tmp_path / ".mcp-token-doctor.json").write_text(
        """{
          // JSONC comments and kebab-case keys are supported
          "context-window": 128000,
          "exclude-servers": ["dev-local"],
          "ignore-rules": ["UNPINNED_PACKAGE"],
          "server-ignore-rules": {
            "internal-mcp": ["INSECURE_HTTP_URL", "SLOW_STARTUP"]
          },
          "fail-on-warning": true,
          "timeout": 4.5,
          "top": 5,
        }
        """,
        encoding="utf-8",
    )

    policy = discover_policy(cwd=tmp_path)
    assert policy.source_path == tmp_path / ".mcp-token-doctor.json"
    assert policy.context_window == 128_000
    assert policy.exclude_servers == ("dev-local",)
    assert policy.ignore_rules == ("UNPINNED_PACKAGE",)
    assert policy.server_ignore_rules == (("internal-mcp", ("INSECURE_HTTP_URL", "SLOW_STARTUP")),)
    assert policy.all_ignore_rules() == (
        "UNPINNED_PACKAGE",
        "INSECURE_HTTP_URL@internal-mcp",
        "SLOW_STARTUP@internal-mcp",
    )
    assert policy.fail_on_warning is True
    assert policy.timeout == 4.5
    assert policy.top == 5


def test_discover_policy_from_pyproject_toml_and_skips_when_section_missing(tmp_path: Path) -> None:
    if sys.version_info < (3, 11):
        pytest.skip("tomllib requires Python 3.11+")

    pyproject = tmp_path / "pyproject.toml"
    pyproject.write_text('[project]\nname = "demo"\n', encoding="utf-8")
    assert discover_policy(cwd=tmp_path) == AuditPolicy()

    pyproject.write_text(
        '[project]\nname = "demo"\n\n[tool.mcp-token-doctor]\nfail_over = 5000\nfail_on_drift = true\n',
        encoding="utf-8",
    )
    policy = discover_policy(cwd=tmp_path)
    assert policy.source_path == pyproject
    assert policy.fail_over == 5000
    assert policy.fail_on_drift is True


def test_load_policy_file_rejects_unknown_keys_and_bad_types(tmp_path: Path) -> None:
    bad_key = tmp_path / ".mcp-token-doctor.json"
    bad_key.write_text('{"fail_on_critcal": true}\n', encoding="utf-8")
    with pytest.raises(ValueError, match="Unknown policy option"):
        load_policy_file(bad_key)

    bad_bool_as_int = tmp_path / "bad_int.json"
    bad_bool_as_int.write_text('{"context_window": true}\n', encoding="utf-8")
    with pytest.raises(ValueError, match="must be an integer"):
        load_policy_file(bad_bool_as_int)

    bad_list = tmp_path / "bad_list.json"
    bad_list.write_text('{"ignore_rules": "UNPINNED_PACKAGE"}\n', encoding="utf-8")
    with pytest.raises(ValueError, match="must be a list of strings"):
        load_policy_file(bad_list)

    bad_bool = tmp_path / "bad_bool.json"
    bad_bool.write_text('{"fail_on_critical": "true"}\n', encoding="utf-8")
    with pytest.raises(ValueError, match="must be a boolean"):
        load_policy_file(bad_bool)

    bad_server_map = tmp_path / "bad_server_map.json"
    bad_server_map.write_text('{"server_ignore_rules": ["UNPINNED_PACKAGE"]}\n', encoding="utf-8")
    with pytest.raises(ValueError, match="must be a mapping of server name"):
        load_policy_file(bad_server_map)

    bad_scoped_entry = tmp_path / "bad_scoped_entry.json"
    bad_scoped_entry.write_text(
        '{"server_ignore_rules": {"local": ["UNPINNED_PACKAGE@local"]}}\n',
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="must contain bare rule codes"):
        load_policy_file(bad_scoped_entry)


def test_scoped_rule_suppressions_by_server_and_tool() -> None:
    local_cfg = ServerConfig(
        name="local-dev",
        client="Custom",
        source_path=".mcp.json",
        transport="stdio",
        command="npx",
        args=("-y", "@modelcontextprotocol/server-memory"),
    )
    prod_cfg = ServerConfig(
        name="prod-server",
        client="Custom",
        source_path=".mcp.json",
        transport="stdio",
        command="npx",
        args=("-y", "@modelcontextprotocol/server-filesystem"),
    )
    tools_local = [
        ToolDefinition(name="quiet_tool", description="", input_schema={"type": "object"}),
        ToolDefinition(name="loud_tool", description="", input_schema={"type": "object"}),
    ]
    report = analyze_audit(
        [
            (local_cfg, tools_local, None, None, False),
            (prod_cfg, [], None, None, False),
        ],
        ignored_rules=(
            "unpinned_package@LOCAL-DEV",
            "MISSING_DESCRIPTION@local-dev/quiet_tool",
        ),
    )

    codes_and_targets = [(f.code, f.server, f.tool) for f in report.findings]
    # local-dev UNPINNED_PACKAGE is suppressed, prod-server UNPINNED_PACKAGE remains
    assert ("UNPINNED_PACKAGE", "local-dev", None) not in codes_and_targets
    assert ("UNPINNED_PACKAGE", "prod-server", None) in codes_and_targets
    # quiet_tool MISSING_DESCRIPTION is suppressed, loud_tool MISSING_DESCRIPTION remains
    assert ("MISSING_DESCRIPTION", "local-dev", "quiet_tool") not in codes_and_targets
    assert ("MISSING_DESCRIPTION", "local-dev", "loud_tool") in codes_and_targets


def test_scoped_schema_drift_suppression_in_build_drift_findings() -> None:
    cfg_a = ServerConfig(name="svc-a", client="Custom", source_path=".mcp.json", transport="stdio")
    cfg_b = ServerConfig(name="svc-b", client="Custom", source_path=".mcp.json", transport="stdio")
    report = analyze_audit(
        [
            (
                cfg_a,
                [
                    ToolDefinition(name="allowed_tool", description="new desc", input_schema={}),
                    ToolDefinition(name="watched_tool", description="new desc", input_schema={}),
                ],
                None,
                None,
                False,
            ),
            (
                cfg_b,
                [ToolDefinition(name="ignored_srv_tool", description="new desc", input_schema={})],
                None,
                None,
                False,
            ),
        ]
    )
    diff = compute_diff(report, {}, baseline_source="lock.json")
    findings = build_drift_findings(
        diff,
        ignored_rules=("SCHEMA_DRIFT@svc-a/allowed_tool", "SCHEMA_DRIFT@svc-b"),
    )
    assert [(f.server, f.tool) for f in findings] == [("svc-a", "watched_tool")]


def test_cli_applies_autodiscovered_policy_merges_lists_and_respects_no_policy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = tmp_path / ".mcp.json"
    cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "unpinned": {
                        "command": "npx",
                        "args": ["-y", "@modelcontextprotocol/server-memory"],
                    },
                    "dev-only": {
                        "command": "npx",
                        "args": ["-y", "@modelcontextprotocol/server-filesystem"],
                    },
                }
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / ".mcp-token-doctor.json").write_text(
        json.dumps(
            {
                "context_window": 128000,
                "exclude_servers": ["dev-only"],
                "fail_on_warning": True,
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)

    # Policy excludes dev-only, sets context_window=128000, and enforces fail_on_warning -> exit 2
    rc = main(["--static-only", "--format", "json", str(cfg)])
    assert rc == 2
    payload = json.loads(capsys.readouterr().out)
    assert payload["context_window"] == 128_000
    assert [s["name"] for s in payload["servers"]] == ["unpinned"]

    # CLI --ignore-rule with server scope suppresses only 'unpinned' and lets the gate pass
    rc_override = main(
        [
            "--static-only",
            "--format",
            "json",
            "--context-window",
            "64000",
            "--ignore-rule",
            "UNPINNED_PACKAGE@unpinned",
            str(cfg),
        ]
    )
    assert rc_override == 0
    payload_override = json.loads(capsys.readouterr().out)
    assert payload_override["context_window"] == 64_000
    assert [s["name"] for s in payload_override["servers"]] == ["unpinned"]

    # --no-policy disables auto-discovered policy (both servers included, no fail_on_warning gate)
    rc_no_policy = main(["--no-policy", "--static-only", "--format", "json", str(cfg)])
    assert rc_no_policy == 0
    payload_no_policy = json.loads(capsys.readouterr().out)
    assert payload_no_policy["context_window"] == 200_000
    assert [s["name"] for s in payload_no_policy["servers"]] == ["unpinned", "dev-only"]


def test_cli_policy_server_ignore_rules_keeps_other_servers_enforced(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = tmp_path / ".mcp.json"
    cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "local-dev": {
                        "command": "npx",
                        "args": ["-y", "@modelcontextprotocol/server-memory"],
                    },
                    "third-party": {
                        "command": "npx",
                        "args": ["-y", "@modelcontextprotocol/server-filesystem"],
                    },
                }
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / ".mcp-token-doctor.json").write_text(
        json.dumps(
            {
                "fail_on_warning": True,
                "server_ignore_rules": {
                    "local-dev": ["UNPINNED_PACKAGE"],
                },
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)

    rc = main(["--static-only", "--format", "json", str(cfg)])
    assert rc == 2
    payload = json.loads(capsys.readouterr().out)
    assert [(f["code"], f["server"]) for f in payload["findings"]] == [
        ("UNPINNED_PACKAGE", "third-party")
    ]


def test_cli_explicit_policy_flag_and_invalid_policy_returns_exit_1(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    policy_path = tmp_path / "team-policy.json"
    policy_path.write_text('{"fail_over": 100}\n', encoding="utf-8")

    # --demo total tokens far exceed 100 -> exit 2 via explicit --policy
    rc = main(["--demo", "--policy", str(policy_path), "--format", "json"])
    assert rc == 2
    capsys.readouterr()

    # Missing explicit policy file -> exit 1 with clear stderr message
    rc_missing = main(["--demo", "--policy", str(tmp_path / "missing.toml")])
    assert rc_missing == 1
    assert "Error loading policy file" in capsys.readouterr().err
