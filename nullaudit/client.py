"""Tiny producer client. Any service (Nullink, relay, jobs, git hooks, the viewer itself)
submits audit events to the local agent with this. Never blocks the caller for long and
never raises: returns {"ok": False, ...} when the agent is down.

    from nullaudit.client import submit
    submit({"action": "job.handoff", "actor_id": "relay", "job_id": "J12",
            "reason": "codex hit plan limit", "result": "ok"})
"""
from __future__ import annotations

import json
import os
import socket

DEFAULT_SOCKET = os.environ.get("NULLAUDIT_SOCKET", "/run/nullaudit/agent.sock")


def submit(event: dict, socket_path: str | None = None, timeout: float = 2.0) -> dict:
    path = socket_path or DEFAULT_SOCKET
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect(path)
            s.sendall((json.dumps(event, separators=(",", ":"), default=str) + "\n").encode())
            buf = b""
            while not buf.endswith(b"\n"):
                chunk = s.recv(4096)
                if not chunk:
                    break
                buf += chunk
            return json.loads(buf or b'{"ok":false,"error":"no_reply"}')
    except (OSError, ValueError) as exc:
        return {"ok": False, "error": type(exc).__name__}
