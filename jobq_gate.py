"""Nullink gate for John's job queue approvals (/jobs/approvals, /api/jobq/*).

  GET  /jobs/approvals          page (owner browser session only; sign in with the PIN first)
  GET  /api/jobq/admin          jobs waiting for John (awaiting approval / awaiting review), recent jobs
  POST /api/jobq/approve        {"job_id", "revision"}               -> signed job.approve as "john"
  POST /api/jobq/review         {"job_id", "revision", "verdict"}    -> signed review.submit as "john"

Only John's owner cookie session can reach these: no Bearer tokens, no guests, no portal hosts, and the
POSTs also need a same-site Origin. The approval is signed here with John's own Ed25519 key for the
queue, which only nullink.service can read (systemd LoadCredential jobq-john-key). The queue records
it as channel "nullink_ui". Bots cannot use this path: they have no owner session and no such key.
"""
from __future__ import annotations

import json
import os
import re
import socket
import time
import uuid

PAGE = "/jobs/approvals"
ADMIN_API = "/api/jobq/admin"
POSTS = ("/api/jobq/approve", "/api/jobq/review")
ASSETS = {"/jobq-approvals.js": ("jobq-approvals.js", "application/javascript; charset=utf-8")}
JOB_ID = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
ALLOWED_ORIGINS = ("https://nullink.nullverse.cloud", "https://nullink.216.158.238.236.sslip.io")
APPROVER_ID = "john"


def socket_path() -> str:
    return os.environ.get("JOBQ_SOCKET", "/run/nullink-jobq/jobq.sock")


def key_path() -> str:
    if os.environ.get("JOBQ_APPROVER_KEY"):
        return os.environ["JOBQ_APPROVER_KEY"]
    return os.path.join(os.environ.get("CREDENTIALS_DIRECTORY", "/nonexistent"), "jobq-john-key")


def call(obj: dict, timeout: float = 10.0) -> dict:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        s.connect(socket_path())
        s.sendall((json.dumps(obj) + "\n").encode())
        line = s.makefile("rb").readline(4 * 1024 * 1024)
    return json.loads(line or b"{}")


def signed_event(type_: str, payload: dict) -> dict:
    from nullink_jobq.identity import make_envelope
    from nullink_jobq.keys import load_private
    key = load_private(key_path())
    env = make_envelope(key, APPROVER_ID, type_, payload, uuid.uuid4().hex, time.time(), uuid.uuid4().hex)
    return call({"op": "event", "envelope": env})


def handles(method: str, path: str) -> bool:
    if method == "GET":
        return path in (PAGE, PAGE + "/", ADMIN_API) or path in ASSETS
    return method == "POST" and path in POSTS


def _owner_session(h):
    """Owner cookie session or None (after replying)."""
    if h.headers.get("Authorization") is not None:
        h._json(403, {"error": "forbidden", "message": "owner browser session only"})
        return None
    auth = h._resolve_auth()
    if not auth or auth.get("type") != "session":
        h._json(401, {"error": "unauthorized"})
        return None
    rec = auth.get("session_record") or {}
    if rec.get("method") == "guest" or rec.get("guest"):
        h._json(403, {"error": "guest_forbidden"})
        return None
    return rec


def handle(h, method: str, path: str) -> None:
    if getattr(h, "portal_host", False):
        return h._json(404, {"error": "not_found"})
    if path in ASSETS:
        name, ctype = ASSETS[path]
        return h._serve_static(name, ctype)
    if method == "GET" and path in (PAGE, PAGE + "/"):
        auth = h._resolve_auth()
        if not auth:
            return h._send(302, b"", "text/plain", [("Location", "/")])
        if auth.get("type") != "session" or (auth.get("session_record") or {}).get("method") == "guest":
            return h._json(403, {"error": "forbidden", "message": "owner session required"})
        return h._serve_static("jobq-approvals.html", "text/html; charset=utf-8")
    if _owner_session(h) is None:
        return
    if method == "GET":
        try:
            r = call({"op": "admin_view"})
        except (OSError, ValueError):
            return h._json(503, {"error": "queue_unavailable"})
        if not r.get("ok"):
            return h._json(502, {"error": r.get("error") or "queue_error"})
        return h._json(200, r["result"])
    if h.headers.get("Origin") not in ALLOWED_ORIGINS:
        return h._json(403, {"error": "bad_origin"})
    body = h._read_json() or {}
    job_id, rev = str(body.get("job_id") or ""), body.get("revision")
    if not JOB_ID.match(job_id) or isinstance(rev, bool) or not isinstance(rev, int):
        return h._json(400, {"error": "job_id_and_revision_required"})
    try:
        if path == "/api/jobq/approve":
            r = signed_event("job.approve", {"job_id": job_id, "expected_revision": rev})
        else:
            verdict = body.get("verdict")
            if verdict not in ("approve", "changes_requested"):
                return h._json(400, {"error": "bad_verdict"})
            r = signed_event("review.submit", {"job_id": job_id, "expected_revision": rev, "verdict": verdict})
    except FileNotFoundError:
        return h._json(503, {"error": "approver_key_missing"})
    except (OSError, ValueError):
        return h._json(503, {"error": "queue_unavailable"})
    if not r.get("ok"):
        return h._json(409 if r.get("error") in ("conflict", "invalid_transition") else 400,
                       {"error": r.get("error"), "message": str(r.get("message") or "")[:200]})
    return h._json(200, {"ok": True, "result": r.get("result")})
