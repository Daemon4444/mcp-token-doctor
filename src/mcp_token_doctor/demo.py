"""Built-in realistic demo dataset for ``mcp-token-doctor --demo``."""

from __future__ import annotations

from mcp_token_doctor.models import ServerConfig, ToolDefinition


def build_demo_entries() -> list[
    tuple[ServerConfig, list[ToolDefinition], float | None, str | None, bool]
]:
    """Return a realistic multi-server MCP workspace snapshot for instant preview."""
    github_cfg = ServerConfig(
        name="github",
        source_path="~/.cursor/mcp.json",
        client="Cursor",
        transport="stdio",
        command="npx",
        args=("-y", "@modelcontextprotocol/server-github"),
        env={"GITHUB_PERSONAL_ACCESS_TOKEN": "ghp_demoHardcodedTokenExample1234567890"},
    )
    github_tools = [
        ToolDefinition(
            name=f"github_{action}",
            description=(
                f"Perform {action.replace('_', ' ')} against the GitHub REST and GraphQL APIs. "
                "Supports pagination, filtering, branch protection checks, reviewer assignment, "
                "and rich metadata extraction across repositories and organizations. "
                "Always verify repository owner, branch name, and rate limits before retrying."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "owner": {
                        "type": "string",
                        "description": "Repository owner or organization login.",
                    },
                    "repo": {
                        "type": "string",
                        "description": "Repository name without .git suffix.",
                    },
                    "query": {
                        "type": "string",
                        "description": "Optional filter or search expression.",
                    },
                    "options": {
                        "type": "object",
                        "properties": {
                            "pagination": {
                                "type": "object",
                                "properties": {
                                    "page": {"type": "integer"},
                                    "per_page": {"type": "integer"},
                                    "cursor": {"type": "string"},
                                },
                            },
                            "filters": {
                                "type": "object",
                                "properties": {
                                    "labels": {"type": "array", "items": {"type": "string"}},
                                    "state": {"type": "string", "enum": ["open", "closed", "all"]},
                                },
                            },
                        },
                    },
                },
                "required": ["owner", "repo"],
            },
        )
        for action in (
            "search_repositories",
            "get_file_contents",
            "create_or_update_file",
            "push_files",
            "create_issue",
            "list_issues",
            "update_issue",
            "add_issue_comment",
            "create_pull_request",
            "get_pull_request",
            "list_pull_requests",
            "create_pull_request_review",
            "merge_pull_request",
            "get_pull_request_files",
            "get_pull_request_status",
            "update_pull_request_branch",
            "list_commits",
            "search_code",
            "search_issues",
            "search_users",
            "create_branch",
            "fork_repository",
        )
    ]

    playwright_cfg = ServerConfig(
        name="playwright",
        source_path="~/.cursor/mcp.json",
        client="Cursor",
        transport="stdio",
        command="npx",
        args=("-y", "@playwright/mcp@latest"),
    )
    playwright_tools = [
        ToolDefinition(
            name="browser_run_workflow",
            description=(
                "Execute a multi-step browser automation sequence with custom selectors, network "
                "interception, viewport emulation, accessibility tree capture, cookie injection, "
                "and screenshot assertions. " * 4
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "steps": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "action": {
                                    "type": "string",
                                    "enum": [
                                        "goto",
                                        "click",
                                        "fill",
                                        "wait",
                                        "assert",
                                        "screenshot",
                                    ],
                                },
                                "target": {
                                    "type": "object",
                                    "properties": {
                                        "selector": {"type": "string"},
                                        "frame": {
                                            "type": "object",
                                            "properties": {
                                                "name": {"type": "string"},
                                                "nested": {
                                                    "type": "object",
                                                    "properties": {"selector": {"type": "string"}},
                                                },
                                            },
                                        },
                                    },
                                },
                            },
                        },
                    },
                    "viewport": {
                        "type": "object",
                        "properties": {"width": {"type": "integer"}, "height": {"type": "integer"}},
                    },
                    "trace": {"type": "boolean"},
                },
                "required": ["steps"],
            },
        ),
        ToolDefinition(
            name="browser_snapshot",
            description="Capture accessibility tree snapshot of the current page.",
            input_schema={"type": "object", "properties": {}},
        ),
        ToolDefinition(
            name="search_docs",
            description="Search documentation pages open in browser tabs.",
            input_schema={"type": "object", "properties": {"query": {"type": "string"}}},
        ),
    ]

    docs_cfg = ServerConfig(
        name="internal-docs",
        source_path="./.cursor/mcp.json",
        client="Cursor (Project)",
        transport="http",
        url="http://mcp.internal.example.com/sse",
    )
    docs_tools = [
        ToolDefinition(
            name="search_docs",
            description="",
            input_schema={
                "type": "object",
                "properties": {
                    "query": {"type": "string"},
                    "limit": {"type": "integer"},
                },
                "required": ["query"],
            },
        ),
        ToolDefinition(
            name="get_page",
            description="Fetch a wiki page by ID.",
            input_schema={
                "type": "object",
                "properties": {"page_id": {"type": "string"}},
                "required": ["page_id"],
            },
        ),
    ]

    return [
        (github_cfg, github_tools, 3850.0, None, False),
        (playwright_cfg, playwright_tools, 1920.0, None, False),
        (docs_cfg, docs_tools, 240.0, None, False),
    ]
