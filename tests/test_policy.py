"""Tests for project policy file discovery, validation, and CLI precedence."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from mcp_token_doctor.cli import main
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
        'context_window = 128000\nignore_rules = ["UNPINNED_PACKAGE"]\nfail_on_critical = true\n',
        encoding="utf-8",
    )

    policy = discover_policy(cwd=tmp_path)
    assert policy.source_path == tmp_path / ".mcp-token-doctor.toml"
    assert policy.context_window == 128_000
    assert policy.ignore_rules == ("UNPINNED_PACKAGE",)
    assert policy.fail_on_critical is True


def test_discover_policy_jsonc_and_kebab_case(tmp_path: Path) -> None:
    (tmp_path / ".mcp-token-doctor.json").write_text(
        """{
          // JSONC comments and kebab-case keys are supported
          "context-window": 128000,
          "exclude-servers": ["dev-local"],
          "ignore-rules": ["UNPINNED_PACKAGE"],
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

    # CLI --ignore-rule merges with policy and lets the gate pass; CLI --context-window overrides policy
    rc_override = main(
        [
            "--static-only",
            "--format",
            "json",
            "--context-window",
            "64000",
            "--ignore-rule",
            "UNPINNED_PACKAGE",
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
