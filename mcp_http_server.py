#!/usr/bin/env python3
"""Stateless Streamable HTTP transport for the Nullink MCP adapter.

Environment:
    NULLINK_MCP_HOST       Bind address (default: 127.0.0.1)
    NULLINK_MCP_PORT       Bind port (default: 8767)
    NULLINK_MCP_PATH       MCP endpoint (default: /mcp)
    NULLINK_MCP_MAX_BODY   Maximum request bytes (default: 2097152)
    NULLINK_TOKEN          Scoped nlk_ token (also used by mcp_server.py)
    NULLINK_TOKEN_FILE     Token file fallback used by mcp_server.py
    FINANCE_*              Finance tools for Jinx/Morc only; see finance_client.py
    AUTOMATION_BACKUP_*    Owner ChatGPT automation backups; see automation_backup.py
"""

from __future__ import annotations

import hmac
import json
import os
import threading
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import automation_backup
import finance_client
import mcp_server as adapter
import nullaxis_client


HOST = os.environ.get("NULLINK_MCP_HOST", "127.0.0.1")
PORT = int(os.environ.get("NULLINK_MCP_PORT", "8767"))
MCP_PATH = os.environ.get("NULLINK_MCP_PATH", "/mcp")
MAX_BODY = int(os.environ.get("NULLINK_MCP_MAX_BODY", str(2 * 1024 * 1024)))
SUPPORTED_PROTOCOLS = ("2025-03-26", "2024-11-05")
_caller = threading.local()


def bind_sessions(sessions) -> None:
    """Bind the Nullink sessions for the MCP call on this thread. Empty for every token except chatgpt."""
    if isinstance(sessions, (list, tuple)) and all(isinstance(item, str) for item in sessions):
        _caller.sessions = tuple(sessions)
    else:
        _caller.sessions = ()


def caller_sessions() -> tuple[str, ...]:
    return tuple(getattr(_caller, "sessions", ()) or ())


def bind_finance(principal, finance_only: bool = False) -> None:
    """Bind the finance principal (jinx or morc) for this thread; finance_only hides every other tool."""
    _caller.finance = principal if principal in finance_client.ALLOWED_PRINCIPALS else None
    _caller.finance_only = bool(finance_only and _caller.finance)


def caller_finance() -> str | None:
    return getattr(_caller, "finance", None)


def caller_finance_only() -> bool:
    return bool(getattr(_caller, "finance_only", False))


def _with_schemes(tools: list, extra: list) -> list:
    schemes = next((tool.get("securitySchemes") for tool in tools if isinstance(tool, dict) and tool.get("securitySchemes")), None)
    if schemes:
        extra = [{**spec, "securitySchemes": list(schemes)} for spec in extra]
    return tools + extra


def visible_tools() -> list:
    finance = finance_client.tool_specs(caller_finance())
    if caller_finance_only():
        return finance
    tools = list(adapter.TOOLS) + finance
    if automation_backup.session_allowed(caller_sessions()):
        tools = _with_schemes(tools, automation_backup.tool_specs())
    if not nullaxis_client.session_allowed(caller_sessions()):
        return tools
    extra = nullaxis_client.tools_if_configured()
    if not extra:
        return tools
    return _with_schemes(tools, extra)


def call_tool(name: str, arguments: dict):
    if finance_client.is_finance_tool(name):
        if not caller_finance():
            raise ValueError(f"Unknown tool: {name}")
        return finance_client.call_tool(name, arguments, caller_finance())
    if caller_finance_only():
        raise ValueError(f"Unknown tool: {name}")
    if automation_backup.is_backup_tool(name):
        if not automation_backup.session_allowed(caller_sessions()):
            raise ValueError(f"Unknown tool: {name}")
        return automation_backup.call_tool(name, arguments, caller="chatgpt")
    if nullaxis_client.is_nullaxis_tool(name):
        if not nullaxis_client.session_allowed(caller_sessions()):
            raise ValueError(f"Unknown tool: {name}")
        return nullaxis_client.call_tool(name, arguments)
    return adapter.tool_call(name, arguments)


def jsonrpc_error(request_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}


def handle_message(message: Any) -> dict[str, Any] | None:
    if not isinstance(message, dict):
        return jsonrpc_error(None, -32600, "Invalid Request")

    request_id = message.get("id")
    is_notification = "id" not in message
    method = message.get("method")
    params = message.get("params", {})
    if not isinstance(params, dict):
        return None if is_notification else jsonrpc_error(request_id, -32602, "Invalid params")

    if message.get("jsonrpc") != "2.0" or not isinstance(method, str):
        return None if is_notification else jsonrpc_error(request_id, -32600, "Invalid Request")
    if method == "notifications/initialized":
        return None

    if method == "initialize":
        requested = params.get("protocolVersion")
        protocol = requested if requested in SUPPORTED_PROTOCOLS else SUPPORTED_PROTOCOLS[0]
        result = {
            "protocolVersion": protocol,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "nullink", "version": "1.1.0"},
        }
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {"tools": visible_tools()}
    elif method == "tools/call":
        name = params.get("name")
        arguments = params.get("arguments") or {}
        if not isinstance(name, str) or not isinstance(arguments, dict):
            return jsonrpc_error(request_id, -32602, "Invalid params")
        try:
            value = call_tool(name, arguments)
            result = {
                "content": [{"type": "text", "text": json.dumps(value, ensure_ascii=False, indent=2)}],
                "isError": False,
            }
        except Exception as exc:
            result = {"content": [{"type": "text", "text": str(exc)}], "isError": True}
    else:
        return None if is_notification else jsonrpc_error(request_id, -32601, f"Method not found: {method}")

    if is_notification:
        return None
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def handle_payload(payload: Any) -> dict[str, Any] | list[dict[str, Any]] | None:
    if isinstance(payload, list):
        if not payload:
            return jsonrpc_error(None, -32600, "Invalid Request")
        responses = [response for item in payload if (response := handle_message(item)) is not None]
        return responses or None
    return handle_message(payload)


class MCPHandler(BaseHTTPRequestHandler):
    server_version = "NullinkMCP/1.1"

    def tool_sessions(self) -> list[str]:
        """Session-scoped tools are off on this static bearer gateway.

        The OAuth gateway overrides this for the chatgpt.com connector only.
        """
        return []

    # Only the static bearer gateway accepts separate finance caller tokens (finance tools only).
    static_finance_callers = True

    def _bearer(self) -> str:
        supplied = self.headers.get("Authorization", "")
        return supplied[7:].strip() if supplied.startswith("Bearer ") else ""

    def finance_principal(self) -> tuple[str | None, bool]:
        """(principal, finance_only). jinx = the OAuth chatgpt.com client; morc = a listed finance caller bearer."""
        if tuple(self.tool_sessions() or ()) == ("chatgpt",):
            return "jinx", False
        if self.static_finance_callers:
            name = finance_client.caller_for_bearer(self._bearer())
            if name:
                return name, True
        return None, False

    def _send_empty(self, status: HTTPStatus, **headers: str) -> None:
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name.replace("_", "-"), value)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _authorized(self) -> bool:
        expected = adapter.TOKEN
        supplied = self.headers.get("Authorization", "")
        if bool(expected and supplied.startswith("Bearer ") and hmac.compare_digest(supplied[7:].strip(), expected)):
            return True
        return bool(self.static_finance_callers and finance_client.caller_for_bearer(self._bearer()))

    def _send_json(self, status: HTTPStatus, value: Any) -> None:
        data = json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _send_sse(self, value: Any) -> None:
        encoded = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
        data = f"event: message\ndata: {encoded}\n\n".encode("utf-8")
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        if self.path == "/healthz":
            self._send_json(HTTPStatus.OK, {"ok": True, "service": "nullink-mcp"})
            return
        if self.path != MCP_PATH:
            self._send_empty(HTTPStatus.NOT_FOUND)
            return
        if not self._authorized():
            self._send_empty(HTTPStatus.UNAUTHORIZED, WWW_Authenticate='Bearer realm="nullink-mcp"')
            return
        self._send_empty(HTTPStatus.METHOD_NOT_ALLOWED, Allow="POST")

    def do_DELETE(self) -> None:
        if self.path != MCP_PATH:
            self._send_empty(HTTPStatus.NOT_FOUND)
            return
        if not self._authorized():
            self._send_empty(HTTPStatus.UNAUTHORIZED, WWW_Authenticate='Bearer realm="nullink-mcp"')
            return
        self._send_empty(HTTPStatus.METHOD_NOT_ALLOWED, Allow="POST")

    def do_POST(self) -> None:
        if self.path != MCP_PATH:
            self._send_empty(HTTPStatus.NOT_FOUND)
            return
        if not self._authorized():
            self._send_empty(HTTPStatus.UNAUTHORIZED, WWW_Authenticate='Bearer realm="nullink-mcp"')
            return
        if "application/json" not in self.headers.get("Content-Type", "").lower():
            self._send_json(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, jsonrpc_error(None, -32600, "Content-Type must be application/json"))
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_empty(HTTPStatus.BAD_REQUEST)
            return
        if length <= 0 or length > MAX_BODY:
            status = HTTPStatus.REQUEST_ENTITY_TOO_LARGE if length > MAX_BODY else HTTPStatus.BAD_REQUEST
            self._send_empty(status)
            return
        try:
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(HTTPStatus.BAD_REQUEST, jsonrpc_error(None, -32700, "Parse error"))
            return

        bind_sessions(self.tool_sessions())
        bind_finance(*self.finance_principal())
        try:
            response = handle_payload(payload)
        finally:
            bind_sessions(())
            bind_finance(None)
        if response is None:
            self._send_empty(HTTPStatus.ACCEPTED)
            return
        accept = self.headers.get("Accept", "application/json").lower()
        if "text/event-stream" in accept and "application/json" not in accept:
            self._send_sse(response)
        else:
            self._send_json(HTTPStatus.OK, response)


def main() -> None:
    if not adapter.TOKEN:
        raise SystemExit("NULLINK_TOKEN or NULLINK_TOKEN_FILE is required")
    server = ThreadingHTTPServer((HOST, PORT), MCPHandler)
    print(f"Nullink MCP listening on http://{HOST}:{PORT}{MCP_PATH}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()

