"""Nullink gate for the live job progress view (/progress/<project>, /api/progress/<project>).

Data comes from the nullink-job-progress sidecar over its unix socket (root:nullink 0660), which
only ever returns sanitized summaries (see job_progress.public_view). This gate adds Nullink auth:

  * John's owner browser session          -> any project the sidecar exports
  * a Nullink Bearer token with the scope  "progress:read:<project>" -> that project only, GET only
  * guests, unscoped tokens, the public portal hosts -> refused (portal hosts never route here)

If the sidecar is not installed the API answers 503 feed_unavailable and the page says so.
No new credentials: it reuses Nullink sessions and the existing token scopes mechanism.
"""
from __future__ import annotations

import http.client
import json
import os
import re
import socket

PAGE = re.compile(r"^/progress/([a-z0-9][a-z0-9-]{0,31})/?$")
API = re.compile(r"^/api/progress/([a-z0-9][a-z0-9-]{0,31})$")
ASSETS = {"/job-progress.js": ("job-progress.js", "application/javascript; charset=utf-8"),
          "/job-switch.js": ("job-switch.js", "application/javascript; charset=utf-8"),
          "/job-progress.css": ("job-progress.css", "text/css; charset=utf-8")}
SCOPE_PREFIX = "progress:read:"


def socket_path() -> str:
    return os.environ.get("JOB_PROGRESS_SOCKET", "/run/nullink-job-progress/progress.sock")


class _UnixConn(http.client.HTTPConnection):
    def __init__(self, path: str, timeout: float = 5.0):
        super().__init__("localhost", timeout=timeout)
        self._path = path

    def connect(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        try:
            s.connect(self._path)
        except OSError:
            s.close()
            raise
        self.sock = s


def fetch(project: str) -> tuple[int, dict]:
    conn = _UnixConn(socket_path())
    try:
        conn.request("GET", "/v1/projects/" + project + "/jobs")
        r = conn.getresponse()
        data = r.read(2 * 1024 * 1024)
        return r.status, json.loads(data or b"{}")
    finally:
        conn.close()


def handles(method: str, path: str) -> bool:
    return method == "GET" and (bool(PAGE.match(path)) or bool(API.match(path)) or path in ASSETS)


def _authorize(h, project: str):
    """Returns a viewer dict or None after replying."""
    auth = h._resolve_auth()
    if not auth:
        h._json(401, {"error": "unauthorized"})
        return None
    if auth.get("type") == "session":
        rec = auth.get("session_record") or {}
        if rec.get("method") == "guest":
            h._json(403, {"error": "guest_forbidden"})
            return None
        return {"kind": "owner"}
    if auth.get("type") == "bearer":
        scopes = auth.get("scopes") or []
        if SCOPE_PREFIX + project in scopes:
            return {"kind": "token", "token_id": auth.get("token_id")}
        h._json(403, {"error": "forbidden", "missing_scopes": [SCOPE_PREFIX + project]})
        return None
    h._json(401, {"error": "unauthorized"})
    return None


def handle(h, method: str, path: str) -> None:
    if getattr(h, "portal_host", False):
        return h._json(404, {"error": "not_found"})
    if path in ASSETS:
        name, ctype = ASSETS[path]
        return h._serve_static(name, ctype)
    m = PAGE.match(path)
    if m:
        auth = h._resolve_auth()
        if not auth:
            return h._send(302, b"", "text/plain", [("Location", "/")])
        if auth.get("type") != "session" or (auth.get("session_record") or {}).get("method") == "guest":
            return h._json(403, {"error": "forbidden", "message": "owner session required"})
        return h._serve_static("job-progress.html", "text/html; charset=utf-8")
    m = API.match(path)
    if not m:
        return h._json(404, {"error": "not_found"})
    project = m.group(1)
    if _authorize(h, project) is None:
        return
    try:
        status, body = fetch(project)
    except (OSError, ValueError, http.client.HTTPException):
        return h._json(503, {"error": "feed_unavailable", "project": project})
    if status == 404:
        return h._json(404, {"error": "unknown_project"})
    if status != 200 or not isinstance(body, dict):
        return h._json(502, {"error": "feed_error"})
    return h._json(200, body)
