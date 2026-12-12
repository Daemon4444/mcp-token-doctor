"""Minimal zero-dependency MCP JSON-RPC 2.0 client for ``tools/list`` inspection."""

from __future__ import annotations

import contextlib
import json
import os
import queue
import subprocess
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from mcp_token_doctor import __version__
from mcp_token_doctor.models import ServerConfig, ToolDefinition

_PROTOCOL_VERSION = "2024-11-05"
_MAX_TOOL_PAGES = 1000


@dataclass(frozen=True)
class InspectionResult:
    """Outcome of querying a live MCP server for its tool list."""

    tools: list[ToolDefinition]
    latency_ms: float | None
    error: str | None = None


def inspect_server(config: ServerConfig, *, timeout_seconds: float = 10.0) -> InspectionResult:
    """Connect to an MCP server and fetch its advertised ``tools/list``."""
    if config.disabled:
        return InspectionResult(tools=[], latency_ms=None, error=None)
    if config.transport == "stdio":
        return _inspect_stdio(config, timeout_seconds=timeout_seconds)
    if config.transport == "http":
        return _inspect_http(config, timeout_seconds=timeout_seconds)
    return InspectionResult(
        tools=[], latency_ms=None, error=f"Unsupported transport: {config.transport}"
    )


def _inspect_stdio(config: ServerConfig, *, timeout_seconds: float) -> InspectionResult:
    if not config.command:
        return InspectionResult(
            tools=[], latency_ms=None, error="Missing 'command' for stdio MCP server"
        )

    env = os.environ.copy()
    env.update(config.env)
    started = time.perf_counter()

    try:
        proc = subprocess.Popen(
            [config.command, *config.args],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )
    except OSError as exc:
        return InspectionResult(tools=[], latency_ms=None, error=f"Failed to start process: {exc}")

    try:
        deadline = time.monotonic() + timeout_seconds
        reader = _StdioReader(proc)
        init_req = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": _PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "mcp-token-doctor", "version": __version__},
            },
        }
        _write_stdio_json(proc, init_req)
        init_resp = reader.read_response(expected_id=1, deadline=deadline)
        if "error" in init_resp:
            return InspectionResult(
                tools=[],
                latency_ms=(time.perf_counter() - started) * 1000.0,
                error=f"Initialize failed: {init_resp['error']}",
            )

        _write_stdio_json(proc, {"jsonrpc": "2.0", "method": "notifications/initialized"})

        tools: list[ToolDefinition] = []
        cursor: str | None = None
        seen_cursors: set[str] = set()
        req_id = 2
        while req_id < _MAX_TOOL_PAGES + 2:
            params: dict[str, Any] = {}
            if cursor is not None:
                params["cursor"] = cursor
            _write_stdio_json(
                proc, {"jsonrpc": "2.0", "id": req_id, "method": "tools/list", "params": params}
            )
            list_resp = reader.read_response(expected_id=req_id, deadline=deadline)
            if "error" in list_resp:
                return InspectionResult(
                    tools=[],
                    latency_ms=(time.perf_counter() - started) * 1000.0,
                    error=f"tools/list failed: {list_resp['error']}",
                )
            result = list_resp.get("result") or {}
            tools.extend(_extract_tools(result))
            next_cursor = result.get("nextCursor")
            if not next_cursor:
                break
            next_cursor_str = str(next_cursor)
            if next_cursor_str == cursor or next_cursor_str in seen_cursors:
                break
            if cursor is not None:
                seen_cursors.add(cursor)
            cursor = next_cursor_str
            req_id += 1

        latency_ms = (time.perf_counter() - started) * 1000.0
        return InspectionResult(tools=tools, latency_ms=latency_ms)
    except TimeoutError:
        return InspectionResult(
            tools=[],
            latency_ms=(time.perf_counter() - started) * 1000.0,
            error=f"Timed out after {timeout_seconds:.1f}s waiting for MCP response",
        )
    except Exception as exc:
        stderr_hint = ""
        if proc.poll() is not None and proc.stderr is not None:
            raw_err = proc.stderr.read().decode("utf-8", errors="replace").strip()
            if raw_err:
                stderr_hint = f" (stderr: {raw_err.splitlines()[-1][:140]})"
        return InspectionResult(
            tools=[],
            latency_ms=(time.perf_counter() - started) * 1000.0,
            error=f"{exc}{stderr_hint}",
        )
    finally:
        _terminate_process(proc)


def _write_stdio_json(proc: subprocess.Popen[bytes], payload: dict[str, Any]) -> None:
    if proc.stdin is None:
        raise RuntimeError("Process stdin is unavailable")
    encoded = (json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8")
    proc.stdin.write(encoded)
    proc.stdin.flush()


class _StdioReader:
    """Cross-platform buffered reader for stdio JSON-RPC responses (POSIX and Windows)."""

    def __init__(self, proc: subprocess.Popen[bytes]) -> None:
        if proc.stdout is None:
            raise RuntimeError("Process stdout is unavailable")
        self._proc = proc
        self._stdout = proc.stdout
        self._queue: queue.Queue[bytes | None] = queue.Queue()
        self._buf = bytearray()
        self._pending: list[dict[str, Any]] = []
        self._eof = False
        self._thread = threading.Thread(target=self._pump, daemon=True)
        self._thread.start()

    def _pump(self) -> None:
        try:
            read_chunk = getattr(self._stdout, "read1", self._stdout.read)
            while True:
                chunk = read_chunk(65536)
                if not chunk:
                    break
                self._queue.put(chunk)
        except (OSError, ValueError):
            pass
        finally:
            self._queue.put(None)

    def read_response(self, *, expected_id: int, deadline: float) -> dict[str, Any]:
        """Read newline-delimited or Content-Length framed JSON-RPC until ``expected_id``."""
        while True:
            for idx, message in enumerate(self._pending):
                if message.get("id") == expected_id:
                    return self._pending.pop(idx)

            if self._eof:
                if self._proc.poll() is not None:
                    raise RuntimeError(f"Server exited early with code {self._proc.returncode}")
                raise RuntimeError("Server closed stdout before responding")

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Timed out reading MCP server stdout")

            try:
                chunk = self._queue.get(timeout=min(remaining, 0.25))
            except queue.Empty:
                if self._proc.poll() is not None and self._queue.empty():
                    try:
                        chunk = self._queue.get(timeout=0.05)
                    except queue.Empty:
                        raise RuntimeError(
                            f"Server exited early with code {self._proc.returncode}"
                        ) from None
                else:
                    continue

            if chunk is None:
                self._eof = True
                continue

            self._buf.extend(chunk)
            self._pending.extend(_drain_messages(self._buf))


def _drain_messages(buf: bytearray) -> list[dict[str, Any]]:
    messages: list[dict[str, Any]] = []
    while buf:
        # Discard leading blank lines so Content-Length headers remain aligned.
        leading = 0
        while leading < len(buf) and buf[leading] in (10, 13):
            leading += 1
        if leading:
            del buf[:leading]
            if not buf:
                break

        # Handle LSP-style Content-Length framing if emitted by a server.
        lower_prefix = bytes(buf[:32]).lower()
        if lower_prefix.startswith(b"content-length:"):
            header_end = buf.find(b"\r\n\r\n")
            sep_len = 4
            if header_end == -1:
                header_end = buf.find(b"\n\n")
                sep_len = 2
            if header_end == -1:
                break
            header_text = buf[:header_end].decode("ascii", errors="ignore")
            content_length = None
            for line in header_text.splitlines():
                if line.lower().startswith("content-length:"):
                    content_length = int(line.split(":", 1)[1].strip())
                    break
            if content_length is None:
                del buf[: header_end + sep_len]
                continue
            body_start = header_end + sep_len
            body_end = body_start + content_length
            if len(buf) < body_end:
                break
            body = bytes(buf[body_start:body_end])
            del buf[:body_end]
            parsed = _safe_json_object(body)
            if parsed is not None:
                messages.append(parsed)
            continue

        newline_idx = buf.find(b"\n")
        if newline_idx == -1:
            break
        line_bytes = bytes(buf[:newline_idx]).strip()
        del buf[: newline_idx + 1]
        if not line_bytes:
            continue
        parsed = _safe_json_object(line_bytes)
        if parsed is not None:
            messages.append(parsed)
    return messages


def _safe_json_object(raw: bytes) -> dict[str, Any] | None:
    try:
        parsed = json.loads(raw.decode("utf-8"))
        return parsed if isinstance(parsed, dict) else None
    except Exception:
        return None


def _terminate_process(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=1.5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=1.5)
    for stream in (proc.stdin, proc.stdout, proc.stderr):
        if stream is not None:
            with contextlib.suppress(OSError):
                stream.close()


def _inspect_http(config: ServerConfig, *, timeout_seconds: float) -> InspectionResult:
    if not config.url:
        return InspectionResult(
            tools=[], latency_ms=None, error="Missing 'url' for HTTP MCP server"
        )

    started = time.perf_counter()
    deadline = time.monotonic() + timeout_seconds
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        **config.headers,
    }

    def _remaining_timeout() -> float:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError(f"Timed out after {timeout_seconds:.1f}s waiting for MCP response")
        return remaining

    try:
        session_id, init_resp = _post_jsonrpc(
            config.url,
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": _PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "mcp-token-doctor", "version": __version__},
                },
            },
            headers=headers,
            timeout_seconds=_remaining_timeout(),
            expected_id=1,
        )
        if "error" in init_resp:
            return InspectionResult(
                tools=[],
                latency_ms=(time.perf_counter() - started) * 1000.0,
                error=f"Initialize failed: {init_resp['error']}",
            )
        if session_id:
            headers["Mcp-Session-Id"] = session_id
        init_result = init_resp.get("result")
        if isinstance(init_result, dict):
            negotiated = init_result.get("protocolVersion")
            if isinstance(negotiated, str) and negotiated.strip():
                headers.setdefault("MCP-Protocol-Version", negotiated.strip())

        _post_notification(
            config.url,
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            headers=headers,
            timeout_seconds=_remaining_timeout(),
        )

        tools: list[ToolDefinition] = []
        cursor: str | None = None
        seen_cursors: set[str] = set()
        req_id = 2
        while req_id < _MAX_TOOL_PAGES + 2:
            params: dict[str, Any] = {}
            if cursor is not None:
                params["cursor"] = cursor
            _, list_resp = _post_jsonrpc(
                config.url,
                {"jsonrpc": "2.0", "id": req_id, "method": "tools/list", "params": params},
                headers=headers,
                timeout_seconds=_remaining_timeout(),
                expected_id=req_id,
            )
            if "error" in list_resp:
                return InspectionResult(
                    tools=[],
                    latency_ms=(time.perf_counter() - started) * 1000.0,
                    error=f"tools/list failed: {list_resp['error']}",
                )
            result = list_resp.get("result") or {}
            tools.extend(_extract_tools(result))
            next_cursor = result.get("nextCursor")
            if not next_cursor:
                break
            next_cursor_str = str(next_cursor)
            if next_cursor_str == cursor or next_cursor_str in seen_cursors:
                break
            if cursor is not None:
                seen_cursors.add(cursor)
            cursor = next_cursor_str
            req_id += 1
        return InspectionResult(tools=tools, latency_ms=(time.perf_counter() - started) * 1000.0)
    except urllib.error.HTTPError as exc:
        return InspectionResult(
            tools=[],
            latency_ms=(time.perf_counter() - started) * 1000.0,
            error=f"HTTP {exc.code}: {exc.reason}",
        )
    except Exception as exc:
        return InspectionResult(
            tools=[],
            latency_ms=(time.perf_counter() - started) * 1000.0,
            error=str(exc),
        )


def _read_sse_jsonrpc_lines(
    lines: Iterable[str], *, expected_id: int | None = None
) -> dict[str, Any]:
    """Stream SSE lines and return the first matching JSON-RPC response object."""
    data_lines: list[str] = []

    def _try_flush() -> dict[str, Any] | None:
        if not data_lines:
            return None
        candidate = "\n".join(data_lines).strip()
        data_lines.clear()
        if not candidate:
            return None
        try:
            parsed = json.loads(candidate)
        except json.JSONDecodeError:
            return None
        if (
            isinstance(parsed, dict)
            and ("result" in parsed or "error" in parsed)
            and (expected_id is None or parsed.get("id") == expected_id)
        ):
            return parsed
        return None

    for line in lines:
        if not line.strip():
            found = _try_flush()
            if found is not None:
                return found
            continue
        if line.startswith(":"):
            continue
        if line.startswith("data:"):
            payload = line[5:]
            if payload.startswith(" "):
                payload = payload[1:]
            data_lines.append(payload)

    found = _try_flush()
    if found is not None:
        return found
    raise ValueError("No JSON-RPC response found in SSE stream")


def _parse_sse_jsonrpc(raw: str, *, expected_id: int | None = None) -> dict[str, Any]:
    """Extract the first JSON-RPC response object from a Streamable HTTP SSE body."""
    return _read_sse_jsonrpc_lines(raw.splitlines(), expected_id=expected_id)


def _post_jsonrpc(
    url: str,
    payload: dict[str, Any],
    *,
    headers: dict[str, str],
    timeout_seconds: float,
    expected_id: int | None = None,
) -> tuple[str | None, dict[str, Any]]:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=timeout_seconds) as resp:
        session_id = resp.headers.get("Mcp-Session-Id")
        content_type = (resp.headers.get("Content-Type") or "").lower()
        if "text/event-stream" in content_type:
            line_iter = (
                raw_line.decode("utf-8", errors="replace").rstrip("\r\n") for raw_line in resp
            )
            return session_id, _read_sse_jsonrpc_lines(line_iter, expected_id=expected_id)
        raw = resp.read().decode("utf-8", errors="replace")
        parsed = json.loads(raw)
        if isinstance(parsed, list):
            for item in parsed:
                if (
                    isinstance(item, dict)
                    and ("result" in item or "error" in item)
                    and (expected_id is None or item.get("id") == expected_id)
                ):
                    return session_id, item
            raise ValueError("No matching JSON-RPC response found in batch response")
        if not isinstance(parsed, dict):
            raise ValueError("Expected JSON-RPC object response")
        return session_id, parsed


def _post_notification(
    url: str,
    payload: dict[str, Any],
    *,
    headers: dict[str, str],
    timeout_seconds: float,
) -> None:
    """Send a best-effort JSON-RPC notification over Streamable HTTP."""
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    with (
        contextlib.suppress(urllib.error.URLError, OSError),
        urllib.request.urlopen(req, timeout=timeout_seconds) as resp,
    ):
        resp.read()


def _extract_tools(result: dict[str, Any]) -> list[ToolDefinition]:
    items = result.get("tools")
    if not isinstance(items, list):
        return []
    tools: list[ToolDefinition] = []
    for item in items:
        if not isinstance(item, dict) or not item.get("name"):
            continue
        schema = item.get("inputSchema") or item.get("input_schema") or {}
        if not isinstance(schema, dict):
            schema = {}
        raw_output = item.get("outputSchema") or item.get("output_schema") or {}
        output_schema = raw_output if isinstance(raw_output, dict) else {}
        raw_annotations = item.get("annotations") or {}
        annotations = raw_annotations if isinstance(raw_annotations, dict) else {}
        tools.append(
            ToolDefinition(
                name=str(item["name"]),
                description=str(item.get("description") or ""),
                input_schema=schema,
                title=str(item.get("title") or ""),
                output_schema=output_schema,
                annotations=annotations,
            )
        )
    return tools
