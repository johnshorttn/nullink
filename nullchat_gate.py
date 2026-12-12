"""Nullink gate for the Nullchat hub (feature-flagged OFF).

Enabled only when NULLCHAT_UPSTREAM is set (e.g. http://127.0.0.1:8792) AND the gate secret
file exists. Otherwise every /nullchat path is a plain 404.

  /nullchat/api/v1/...    hub API (rooms, messages, SSE, cost)
  /nullchat/health        proxied health (the hub's own loopback /health needs no secret)

Who gets through:
  * John's owner browser session            -> X-Nullchat-User: john, Kind: admin
  * a paired phone's Nullink session        -> the same owner session
  * a Nullink Bearer token with nullchat:use -> User: <token name>, Kind: owner
    (mint this only for John's own devices; it is not a default agent scope)
Guests and the public portal hosts never reach it. The hub listens on loopback only
and rejects any request that does not carry the gate secret.
"""
from __future__ import annotations

import os
import re
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

PREFIX = "/nullchat"
SCOPE = "nullchat:use"
_SLUG = re.compile(r"[^a-z0-9._:@-]+")
_MAX_BODY = 64 * 1024


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, "redirect_refused", headers, fp)


_OPENER = urllib.request.build_opener(_NoRedirect)


def upstream() -> str | None:
    return os.environ.get("NULLCHAT_UPSTREAM") or None


def _secret() -> str | None:
    path = os.environ.get("NULLCHAT_GATE_SECRET_FILE", "/etc/nullink/nullchat-gate.secret")
    try:
        value = Path(path).read_text(encoding="utf-8").strip()
        return value or None
    except OSError:
        return None


def handles(path: str) -> bool:
    return path == PREFIX or path.startswith(PREFIX + "/")


def handle(h, method: str, path: str) -> None:
    up, secret = upstream(), _secret()
    if not up or not secret or getattr(h, "portal_host", False):
        return h._json(404, {"error": "not_found"})
    if path == PREFIX:
        return h._send(302, b"", "text/plain", [("Location", PREFIX + "/api/v1/rooms")])
    auth = h._resolve_auth()
    if not auth:
        return h._json(401, {"error": "unauthorized"})
    if auth.get("type") == "session":
        rec = auth.get("session_record") or {}
        if rec.get("method") == "guest":
            return h._json(403, {"error": "guest_forbidden"})
        user, kind, ref = "john", "admin", "session"
    elif auth.get("type") == "bearer" and SCOPE in (auth.get("scopes") or []):
        user = _SLUG.sub("-", str(auth.get("name") or "").lower()).strip("-")[:63] or f"token-{auth.get('token_id')}"
        kind, ref = "owner", f"token:{auth.get('token_id')}"
    else:
        return h._json(403, {"error": "forbidden", "missing_scopes": [SCOPE]})
    if method != "GET" and auth.get("type") == "session":
        import server
        if h.headers.get("Origin") not in server.SSH_ALLOWED_ORIGINS:
            return h._json(403, {"error": "bad_origin"})
    sub = h.path[len(PREFIX):] or "/"
    body = None
    if method in ("POST", "PATCH", "DELETE", "PUT"):
        try:
            n = int(h.headers.get("Content-Length") or 0)
        except ValueError:
            return h._json(400, {"error": "bad_request"})
        if n > _MAX_BODY:
            return h._json(413, {"error": "too_large"})
        body = h.rfile.read(n) if n else None
    headers = {
        "X-Nullchat-Gate": secret,
        "X-Nullchat-User": user,
        "X-Nullchat-Kind": kind,
        "X-Nullchat-Ref": ref,
        "Accept": h.headers.get("Accept") or "*/*",
    }
    if h.headers.get("Last-Event-ID"):
        headers["Last-Event-ID"] = h.headers["Last-Event-ID"][:40]
    if h.headers.get("Idempotency-Key"):
        headers["Idempotency-Key"] = h.headers["Idempotency-Key"][:80]
    if body is not None:
        headers["Content-Type"] = "application/json"
    parsed = urllib.parse.urlsplit(sub)
    streaming = parsed.path.endswith("/stream")
    rq = urllib.request.Request(up.rstrip("/") + sub, data=body, method=method, headers=headers)
    try:
        resp = _OPENER.open(rq, timeout=3600 if streaming else 60)
    except urllib.error.HTTPError as exc:
        resp = exc
    except (urllib.error.URLError, OSError):
        return h._json(502, {"error": "nullchat_unavailable"})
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
    return h._send(getattr(resp, "status", None) or resp.code, data, ctype)
