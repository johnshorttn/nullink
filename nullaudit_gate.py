"""Nullink gate for the NullAudit read API (feature-flagged OFF).

Enabled only when NULLAUDIT_UPSTREAM is set (e.g. http://127.0.0.1:8791) AND the gate secret
file exists. Otherwise every /audit path is a plain 404, exactly as today.

  /audit/                 optional viewer (not deployed)
  /audit/api/v1/...       read API (search, tag filter, sectioned cards, SSE stream)

Who gets through:
  * John's owner browser session  -> X-Nullaudit-User: john, Kind: admin
  * a Nullink Bearer token with scope "audit:read" (bots) -> User: <token name>, Kind: editor
    (read-only; bots can never POST/DELETE tags)
Guests and the public portal hosts never reach it. The upstream listens on loopback only.
"""
from __future__ import annotations

import os
import re
import urllib.error
import urllib.request
from pathlib import Path

PREFIX = "/audit"
SCOPE = "audit:read"
_SLUG = re.compile(r"[^a-z0-9._:@-]+")
# The one write a bot may make: ask John for ONE full entry (he alone approves it).
_BOT_POST = re.compile(r"^/audit/api/v1/events/[0-9a-f-]{36}/full-access$")


def upstream() -> str | None:
    return os.environ.get("NULLAUDIT_UPSTREAM") or None


def _secret() -> str | None:
    p = os.environ.get("NULLAUDIT_GATE_SECRET_FILE", "/etc/nullink/nullaudit-gate.secret")
    try:
        v = Path(p).read_text().strip()
        return v or None
    except OSError:
        return None


def handles(path: str) -> bool:
    return path == PREFIX or path.startswith(PREFIX + "/")


def handle(h, method: str, path: str) -> None:
    up, secret = upstream(), _secret()
    if not up or not secret or getattr(h, "portal_host", False):
        return h._json(404, {"error": "not_found"})
    if path == PREFIX:
        return h._send(302, b"", "text/plain", [("Location", PREFIX + "/")])
    auth = h._resolve_auth()
    if not auth:
        return h._json(401, {"error": "unauthorized"})
    if auth.get("type") == "session":
        rec = auth.get("session_record") or {}
        if rec.get("method") == "guest":
            return h._json(403, {"error": "guest_forbidden"})
        user, kind, ref = "john", "admin", "session"
    elif auth.get("type") == "bearer" and SCOPE in (auth.get("scopes") or []):
        if method != "GET" and not (method == "POST" and _BOT_POST.match(path)):
            return h._json(403, {"error": "forbidden", "message": "Bots have read-only access to the audit."})
        user = _SLUG.sub("-", str(auth.get("name") or "").lower()).strip("-")[:63] or f"token-{auth.get('token_id')}"
        kind, ref = "editor", f"token:{auth.get('token_id')}"
    else:
        return h._json(403, {"error": "forbidden", "missing_scopes": [SCOPE]})
    if method != "GET" and auth.get("type") == "session":  # browser CSRF check; bots use Bearer tokens
        import server
        if h.headers.get("Origin") not in server.SSH_ALLOWED_ORIGINS:
            return h._json(403, {"error": "bad_origin"})
    sub = h.path[len(PREFIX):] or "/"
    body = None
    if method in ("POST", "DELETE"):
        n = int(h.headers.get("Content-Length") or 0)
        if n > 4096:
            return h._json(413, {"error": "too_large"})
        body = h.rfile.read(n) if n else None
    headers = {"X-Nullaudit-Gate": secret, "X-Nullaudit-User": user, "X-Nullaudit-Kind": kind,
               "X-Nullaudit-Ref": ref, "Accept": h.headers.get("Accept") or "*/*"}
    if h.headers.get("Last-Event-ID"):
        headers["Last-Event-ID"] = h.headers["Last-Event-ID"][:20]
    if body is not None:
        headers["Content-Type"] = "application/json"
    rq = urllib.request.Request(up.rstrip("/") + sub, data=body, method=method, headers=headers)
    try:
        resp = urllib.request.urlopen(rq, timeout=3600 if sub.startswith("/api/v1/stream") else 15)
    except urllib.error.HTTPError as e:
        resp = e
    except (urllib.error.URLError, OSError):
        return h._json(502, {"error": "audit_api_unavailable"})
    ctype = resp.headers.get("Content-Type", "application/octet-stream")
    if ctype.startswith("text/event-stream"):
        h.send_response(200)
        h.send_header("Content-Type", ctype)
        h.send_header("Cache-Control", "no-store")
        h.send_header("X-Accel-Buffering", "no")
        h.end_headers()
        h.close_connection = True
        try:
            while True:
                line = resp.readline()
                if not line:
                    break
                h.wfile.write(line)
                if line == b"\n":
                    h.wfile.flush()
        except OSError:
            pass
        finally:
            resp.close()
        return
    data = resp.read()
    extra = [(k, v) for k, v in resp.headers.items() if k.lower() == "content-disposition"]
    return h._send(getattr(resp, "status", None) or resp.code, data, ctype, extra)
