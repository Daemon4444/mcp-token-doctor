"""Token estimation for MCP tool definitions.

Uses ``tiktoken`` (``o200k_base``) when installed; otherwise falls back to a
zero-dependency BPE-calibrated estimator tailored for JSON tool schemas.
"""

from __future__ import annotations

import json
import math
import re
from typing import Any

from mcp_token_doctor.models import ToolDefinition

# Approximate wrapper overhead per tool declaration in OpenAI / Anthropic tool payloads.
_TOOL_FRAMING_OVERHEAD_TOKENS = 18

_WORD_OR_SYMBOL_RE = re.compile(
    r"[\u4e00-\u9fff\u3040-\u30ff\uac00-\ud7af]"
    r"|[A-Za-z0-9_]+"
    r"|[^\sA-Za-z0-9_\u4e00-\u9fff\u3040-\u30ff\uac00-\ud7af]"
)
_CJK_RE = re.compile(r"[\u4e00-\u9fff\u3040-\u30ff\uac00-\ud7af]")


class TokenCounter:
    """Count tokens for text and serialized MCP tool definitions."""

    def __init__(self, encoding_name: str = "o200k_base") -> None:
        self._encoding: Any = None
        self.backend = "heuristic-bpe"
        try:
            import tiktoken  # type: ignore[import-not-found]

            self._encoding = tiktoken.get_encoding(encoding_name)
            self.backend = f"tiktoken:{encoding_name}"
        except Exception:
            self._encoding = None

    def count_text(self, text: str) -> int:
        if not text:
            return 0
        if self._encoding is not None:
            return len(self._encoding.encode(text))
        return _estimate_tokens_heuristic(text)

    def count_tool(self, tool: ToolDefinition) -> tuple[int, int]:
        """Return ``(total_tokens, serialized_schema_chars)`` for one tool."""
        schema_json = json.dumps(tool.input_schema or {}, separators=(",", ":"), sort_keys=True)
        payload = json.dumps(
            {
                "name": tool.name,
                "description": tool.description,
                "input_schema": tool.input_schema or {},
            },
            separators=(",", ":"),
            sort_keys=True,
        )
        tokens = self.count_text(payload) + _TOOL_FRAMING_OVERHEAD_TOKENS
        return tokens, len(schema_json)


def _estimate_tokens_heuristic(text: str) -> int:
    """Estimate BPE token count for English prose + compact JSON schemas.

    Calibrated against ``o200k_base`` / ``cl100k_base`` on typical MCP JSON
    schemas: short ASCII words are ~1 token, snake_case/long identifiers split
    roughly every 4-5 chars, JSON punctuation clusters (~0.65 tokens/symbol),
    and CJK characters average ~1.4 tokens each.
    """
    tokens = 0.0
    for match in _WORD_OR_SYMBOL_RE.finditer(text):
        piece = match.group(0)
        if _CJK_RE.match(piece):
            tokens += 1.4
        elif piece[0].isalnum() or piece[0] == "_":
            if len(piece) <= 4:
                tokens += 1.0
            else:
                # Split snake_case / camelCase style tokens approximately.
                subparts = [p for p in piece.split("_") if p]
                if len(subparts) > 1:
                    tokens += sum(max(1.0, math.ceil(len(p) / 4.5)) for p in subparts)
                    tokens += 0.35 * (len(subparts) - 1)
                else:
                    tokens += max(1.0, len(piece) / 4.2)
        else:
            tokens += 0.65
    return max(1, int(round(tokens)))
