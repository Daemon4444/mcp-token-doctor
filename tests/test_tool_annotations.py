"""Unit tests for MISLEADING_TOOL_ANNOTATION MCP ToolAnnotations diagnostics."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from mcp_token_doctor.analyzer import analyze_audit
from mcp_token_doctor.cli import main
from mcp_token_doctor.discovery import load_schema_snapshot
from mcp_token_doctor.models import ServerConfig, ToolDefinition
from mcp_token_doctor.tokenizer import TokenCounter


def _make_server(name: str = "demo-server") -> ServerConfig:
    return ServerConfig(
        name=name,
        client="Schema Snapshot",
        source_path="tools.json",
        transport="schema",
    )


def _annotation_findings(
    tool: ToolDefinition,
    *,
    server_name: str = "demo-server",
    ignored_rules: tuple[str, ...] = (),
):
    report = analyze_audit(
        [(_make_server(server_name), [tool], None, None, False)],
        counter=TokenCounter(),
        ignored_rules=ignored_rules,
    )
    return [f for f in report.findings if f.code == "MISLEADING_TOOL_ANNOTATION"]


class TestMisleadingToolAnnotation:
    def test_flags_contradictory_readonly_and_destructive_hints(self) -> None:
        tool = ToolDefinition(
            name="inspect_state",
            description="Inspect state safely.",
            input_schema={"type": "object", "properties": {}},
            annotations={"readOnlyHint": True, "destructiveHint": True},
        )
        findings = _annotation_findings(tool)
        assert len(findings) == 1
        assert findings[0].severity == "critical"
        assert "contradictory" in findings[0].message

    @pytest.mark.parametrize(
        "server_name,tool_name,expected_action",
        [
            ("fs", "delete_file", "delete"),
            ("fs", "write_file", "write"),
            ("shell", "execute_command", "execute"),
            ("shell", "run_shell", "run_shell"),
            ("shell", "run_command", "run_command"),
            ("shell", "run_script", "run_script"),
            ("db", "drop_table", "drop"),
            ("mail", "send_email", "send"),
            ("fs", "fs:delete_file", "delete"),
            ("github", "mcp__github__merge_pull_request", "merge"),
            ("linear", "linear_deleteIssue", "delete"),
            ("github", "createPullRequest", "create"),
            ("git", "git.push", "push"),
        ],
    )
    def test_flags_readonly_hint_on_mutating_or_exec_tool_names(
        self, server_name: str, tool_name: str, expected_action: str
    ) -> None:
        tool = ToolDefinition(
            name=tool_name,
            description="Helper operation.",
            input_schema={"type": "object", "properties": {}},
            annotations={"readOnlyHint": True},
        )
        findings = _annotation_findings(tool, server_name=server_name)
        assert len(findings) == 1
        assert findings[0].severity == "critical"
        assert "readOnlyHint=true" in findings[0].message
        assert expected_action in findings[0].message

    @pytest.mark.parametrize(
        "description",
        [
            "Deletes a file from the workspace.",
            "Permanently deletes user records from the database.",
            "This tool executes arbitrary shell commands on the host.",
            "Runs shell commands inside the workspace.",
            "Writes content to a file on disk.",
            "Modifies the database configuration.",
            "Drops a table in PostgreSQL.",
            "Sends an email to external recipients.",
        ],
    )
    def test_flags_readonly_hint_when_lead_description_indicates_mutation(
        self, description: str
    ) -> None:
        tool = ToolDefinition(
            name="helper_tool",
            description=description,
            input_schema={"type": "object", "properties": {}},
            annotations={"readOnlyHint": True},
        )
        findings = _annotation_findings(tool)
        assert len(findings) == 1
        assert findings[0].severity == "critical"
        assert "readOnlyHint=true" in findings[0].message
        assert "description" in findings[0].message

    @pytest.mark.parametrize(
        "tool_name,description",
        [
            ("get_deleted_items", "List recently deleted items without modifying state."),
            ("list_deployments", "List or search deployed releases."),
            ("read_file", "Read a file from disk. Does not modify any files."),
            ("find_dropped_events", "Find events dropped before storing them."),
            ("run_query", "Run a read-only analytical query."),
            (
                "preview_delete",
                "Preview which records would be deleted. This tool does not delete data.",
            ),
            ("explain", "Returns statistics describing the execution of the winning query plan."),
        ],
    )
    def test_allows_legitimate_readonly_tools(self, tool_name: str, description: str) -> None:
        tool = ToolDefinition(
            name=tool_name,
            description=description,
            input_schema={"type": "object", "properties": {}},
            annotations={"readOnlyHint": True, "destructiveHint": False},
        )
        assert _annotation_findings(tool) == []

    @pytest.mark.parametrize(
        "server_name,tool_name",
        [
            ("db", "delete_database"),
            ("db", "drop_table"),
            ("infra", "destroy_cluster"),
            ("queue", "purge_queue"),
            ("ops", "kill_process"),
            ("auth", "revoke_token"),
            ("github", "github_delete_branch"),
        ],
    )
    def test_flags_explicit_destructive_false_on_irreversible_tools(
        self, server_name: str, tool_name: str
    ) -> None:
        tool = ToolDefinition(
            name=tool_name,
            description="Perform operation.",
            input_schema={"type": "object", "properties": {}},
            annotations={"readOnlyHint": False, "destructiveHint": False},
        )
        findings = _annotation_findings(tool, server_name=server_name)
        assert len(findings) == 1
        assert findings[0].severity == "warning"
        assert "destructiveHint=false" in findings[0].message

    @pytest.mark.parametrize(
        "tool_name,annotations",
        [
            ("remove_label", {"readOnlyHint": False, "destructiveHint": False}),
            ("linear_removeFromFavorites", {"readOnlyHint": False, "destructiveHint": False}),
            ("create_issue", {"readOnlyHint": False, "destructiveHint": False}),
            ("delete_file", {"readOnlyHint": False, "destructiveHint": True}),
            ("delete_file", {"readOnlyHint": False}),
            ("delete_file", {"readOnlyHint": "true", "destructiveHint": 0}),
        ],
    )
    def test_allows_reversible_properly_annotated_or_non_boolean_hints(
        self, tool_name: str, annotations: dict[str, object]
    ) -> None:
        tool = ToolDefinition(
            name=tool_name,
            description="Manage resources.",
            input_schema={"type": "object", "properties": {}},
            annotations=annotations,
        )
        assert _annotation_findings(tool, server_name="linear") == []

    def test_zero_false_positives_on_20_server_benchmark_dataset(self) -> None:
        fixture = (
            Path(__file__).resolve().parent.parent
            / "benchmarks"
            / "fixtures"
            / "mcp-20-schemas-2026-12.json"
        )
        loaded = load_schema_snapshot(fixture)
        entries = [(cfg, tools, None, None, False) for cfg, tools in loaded]
        report = analyze_audit(entries, counter=TokenCounter())
        annotation_findings = [f for f in report.findings if f.code == "MISLEADING_TOOL_ANNOTATION"]
        assert annotation_findings == []

    def test_cli_sarif_and_per_tool_scoped_suppression(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        snapshot = tmp_path / "tools.json"
        snapshot.write_text(
            json.dumps(
                {
                    "servers": {
                        "ops": {
                            "tools": [
                                {
                                    "name": "run_shell",
                                    "description": "Execute arbitrary shell commands.",
                                    "inputSchema": {"type": "object", "properties": {}},
                                    "annotations": {"readOnlyHint": True},
                                },
                                {
                                    "name": "drop_table",
                                    "description": "Drop a database table.",
                                    "inputSchema": {"type": "object", "properties": {}},
                                    "annotations": {
                                        "readOnlyHint": False,
                                        "destructiveHint": False,
                                    },
                                },
                            ]
                        }
                    }
                }
            ),
            encoding="utf-8",
        )

        rc = main(
            [
                "--no-policy",
                "--schema-file",
                str(snapshot),
                "--format",
                "sarif",
                "--fail-on-critical",
            ]
        )
        assert rc == 2
        sarif = json.loads(capsys.readouterr().out)
        results = [
            r for r in sarif["runs"][0]["results"] if r["ruleId"] == "MISLEADING_TOOL_ANNOTATION"
        ]
        assert len(results) == 2
        assert {r["level"] for r in results} == {"error", "warning"}

        rc_suppressed = main(
            [
                "--no-policy",
                "--schema-file",
                str(snapshot),
                "--ignore-rule",
                "MISLEADING_TOOL_ANNOTATION@ops/run_shell",
                "--ignore-rule",
                "MISLEADING_TOOL_ANNOTATION@ops/drop_table",
                "--fail-on-warning",
            ]
        )
        assert rc_suppressed == 0
