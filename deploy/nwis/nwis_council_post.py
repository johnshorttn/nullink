"""Council relay for the NWIS NBiS Codex runner (dispatcher side only).

2026-12-15: John approved (9:00 PM ET) "Have the dispatcher post to Council on the runner's behalf".
nwis-codex-job (root, outside the sandbox) tees the job's output and, after the job ends, calls
nwis-council-post. The helper posts ONE status/result message to the Nullink council room through the
A2A gateway (127.0.0.1:8775) with the codex-runner pilot token, so the post is stored as
role=agent "[codex-runner] ...". The sandboxed runner never gets the token or Council network access.

Only the runner's own final message (Codex JSON event item.completed / agent_message) plus job
status is relayed: never the prompt, command output, or reasoning. The text is sanitized (control
characters, secret-like strings, @-mentions) and capped. Tokens are never printed or logged.
Standard library only.
"""
from __future__ import annotations

import json
import os
import re
import stat
import time
import urllib.error
import urllib.request
import uuid

CONFIG = "/etc/nwis/council-post.json"
AGENT = "codex-runner"
# Per-runner Council identities (2026-12-15: Cursor worker posts as cursor-runner with its own token).
RUNNERS = {
    "codex-runner": "/etc/nullink/a2a/tokens/codex-runner.token",
    "cursor-runner": "/etc/nullink/a2a/tokens/cursor-runner.token",
}
DEFAULTS = {
    "enabled": True,
    "url": "http://127.0.0.1:8775/a2a",
    "token_file": "/etc/nullink/a2a/tokens/codex-runner.token",
    "projects": ["nbis"],
    "max_chars": 1800,
    "timeout_s": 10,
}
HARD_MAX_CHARS = 4000  # A2A gateway itself truncates at 8000

_SECRET_PATTERNS = [
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)"), "[redacted private key]"),
    (re.compile(r"\ba2a_[A-Za-z0-9_\-]{16,}"), "[redacted]"),
    (re.compile(r"\b(?:sk|pk|rk)-[A-Za-z0-9_\-]{16,}"), "[redacted]"),
    (re.compile(r"\b(?:gh[pousr]|github_pat)_[A-Za-z0-9_]{16,}"), "[redacted]"),
    (re.compile(r"\bxox[abprs]-[A-Za-z0-9\-]{10,}"), "[redacted]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[redacted]"),
    (re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}"), "[redacted jwt]"),
    (re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9._~+/=\-]{8,}"), r"\1 [redacted]"),
    (re.compile(r"(?i)\b([A-Z0-9_\-]*(?:password|passwd|secret|token|api[_\-]?key|private[_\-]?key|credential)[A-Z0-9_\-]*)(\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|\S+)"), r"\1\2[redacted]"),
    (re.compile(r"(?i)\b([a-z][a-z0-9+.\-]*://)[^\s/@:]+:[^\s/@]+@"), r"\1[redacted]@"),
]
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u200b-\u200f\u2028-\u202e\u2066-\u2069]")
_MENTION = re.compile(r"(?<![\w.@])@(?=[A-Za-z])")


def load_config(path: str = CONFIG) -> dict:
    cfg = dict(DEFAULTS)
    try:
        st = os.stat(path)
        if st.st_uid != os.geteuid() or st.st_mode & 0o022:
            cfg["enabled"] = False
            cfg["_error"] = "config must be owned by the caller and not group/world writable"
            return cfg
        with open(path, encoding="utf-8") as f:
            user = json.load(f)
        if isinstance(user, dict):
            cfg.update({k: v for k, v in user.items() if k in DEFAULTS})
    except FileNotFoundError:
        cfg["enabled"] = False
        cfg["_error"] = "config missing"
    except (OSError, ValueError):
        cfg["enabled"] = False
        cfg["_error"] = "config unreadable"
    try:
        cfg["max_chars"] = max(200, min(HARD_MAX_CHARS, int(cfg["max_chars"])))
    except (TypeError, ValueError):
        cfg["max_chars"] = DEFAULTS["max_chars"]
    return cfg


def extract_final_message(raw: bytes) -> tuple[str, str | None]:
    """Return (last agent_message text, failure text or None) from Codex --json output."""
    last, failure = "", None
    for line in raw.decode("utf-8", "replace").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        if not isinstance(ev, dict):
            continue
        t = ev.get("type")
        if t == "item.completed":
            it = ev.get("item") or {}
            if isinstance(it, dict) and it.get("type") == "agent_message" and isinstance(it.get("text"), str):
                last = it["text"]
        elif t in ("turn.failed", "error"):
            err = ev.get("error")
            msg = err.get("message") if isinstance(err, dict) else (err if isinstance(err, str) else ev.get("message"))
            if isinstance(msg, str) and msg.strip():
                failure = msg
    return last, failure


def extract_cursor_message(raw: bytes) -> tuple[str, str | None]:
    """Cursor --output-format stream-json: final text is the last assistant message, or the result event."""
    last, failure = "", None
    texts = []
    for line in raw.decode("utf-8", "replace").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        if not isinstance(ev, dict):
            continue
        if ev.get("type") == "assistant":
            msg = ev.get("message") or {}
            parts = msg.get("content") if isinstance(msg, dict) else None
            if isinstance(parts, list):
                t = "".join(p.get("text", "") for p in parts if isinstance(p, dict) and p.get("type") == "text")
                if t.strip():
                    texts.append(t)
        elif ev.get("type") == "result":
            if isinstance(ev.get("result"), str) and ev["result"].strip():
                last = ev["result"]
            if ev.get("is_error"):
                failure = str(ev.get("result") or ev.get("subtype") or "error")
    if not last and texts:
        last = texts[-1]
    return last, failure


def sanitize(text: str, secrets: tuple[str, ...] = ()) -> str:
    for s in secrets:
        if s and len(s) >= 8:
            text = text.replace(s, "[redacted]")
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = _CONTROL.sub("", text)
    for rx, rep in _SECRET_PATTERNS:
        text = rx.sub(rep, text)
    # Runner output must not be able to @mention seats (the relay answers mentions when enabled).
    text = _MENTION.sub("@\u2060", text)  # word joiner: still readable, no longer an @mention
    return text.strip()


def cap(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    note = "\n[... truncated by the Council dispatcher: %d chars total]" % len(text)
    return text[:max(0, limit - len(note))].rstrip() + note


def status_word(rc: int | None, killed_by_dispatcher: bool) -> str:
    if killed_by_dispatcher:
        return "stopped (cancelled, timed out, or worker stopped)"
    if rc == 0:
        return "succeeded"
    if rc == 124:
        return "timed out (sandbox time limit)"
    return "failed"


def build_post(job_id: str, rc: int | None, killed: bool, seconds: float, raw: bytes, max_chars: int,
               secrets: tuple[str, ...] = (), runner: str = AGENT) -> str:
    final, failure = extract_cursor_message(raw) if runner == "cursor-runner" else extract_final_message(raw)
    mins, secs = divmod(int(max(0, seconds)), 60)
    dur = ("%dm%02ds" % (mins, secs)) if mins else "%ds" % secs
    head = "NBiS job %s %s (exit %s, %s)." % (job_id[:8], status_word(rc, killed), "?" if rc is None else rc, dur)
    if final.strip():
        body = "Runner result:\n" + sanitize(final, secrets)
    elif failure:
        body = "No final runner message. The runner reported: " + sanitize(failure, secrets)
    else:
        body = "No final runner message was produced."
    text = head + " " + body if not final.strip() else head + "\n" + body
    text = cap(text, max_chars)
    # keep secrets check after capping too
    for s in secrets:
        if s and len(s) >= 8 and s in text:
            text = text.replace(s, "[redacted]")
    return text


def read_token(path: str) -> str:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
            raise PermissionError("token file must be a regular file owned by the caller, mode 0600 or stricter")
        tok = os.read(fd, 4096).decode("utf-8").strip()
    finally:
        os.close(fd)
    if not tok or len(tok) > 512 or any(c.isspace() for c in tok):
        raise ValueError("token file format")
    return tok


def post_a2a(url: str, token: str, text: str, timeout: float) -> str | None:
    body = {"jsonrpc": "2.0", "id": uuid.uuid4().hex,
            "method": "message/send",
            "params": {"message": {"kind": "message", "role": "user", "messageId": uuid.uuid4().hex,
                                   "parts": [{"kind": "text", "text": text}]}}}
    req = urllib.request.Request(url, method="POST", data=json.dumps(body).encode("utf-8"),
                                 headers={"Content-Type": "application/json", "Authorization": "Bearer " + token})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # never via a proxy
    with opener.open(req, timeout=timeout) as r:
        resp = json.loads(r.read(1 << 20) or b"{}")
    return receipt_message_id(resp)


_RECEIPT = re.compile(r"as message (\d+)")


def receipt_message_id(resp) -> str | None:
    found = []

    def walk(x):
        if isinstance(x, dict):
            for v in x.values():
                walk(v)
        elif isinstance(x, list):
            for v in x:
                walk(v)
        elif isinstance(x, str):
            m = _RECEIPT.search(x)
            if m:
                found.append(m.group(1))
    walk(resp)
    if isinstance(resp, dict) and resp.get("error"):
        raise RuntimeError("A2A error: %s" % str(resp["error"].get("message", ""))[:120])
    return found[0] if found else None


def relay(job_id: str, project: str, rc: int | None, killed: bool, seconds: float, capture_path: str,
          config_path: str = CONFIG, runner: str = AGENT) -> str:
    """Post the job result. Returns a short status string for the journal (never contains the token)."""
    cfg = load_config(config_path)
    if not cfg.get("enabled"):
        return "skipped: disabled (%s)" % cfg.get("_error", "enabled=false")
    if project not in (cfg.get("projects") or []):
        return "skipped: project %s not enabled" % project
    try:
        with open(capture_path, "rb") as f:
            raw = f.read(4 << 20)
    except OSError:
        raw = b""
    token = None
    try:
        if runner not in RUNNERS:
            return "skipped: unknown runner"
        token_file = cfg["token_file"] if runner == AGENT else RUNNERS[runner]
        token = read_token(token_file)
        text = build_post(job_id, rc, killed, seconds, raw, cfg["max_chars"], (token,), runner)
        mid = post_a2a(cfg["url"], token, text, float(cfg.get("timeout_s", 10)))
        return "posted Council message %s (%d chars)" % (mid or "?", len(text))
    except urllib.error.HTTPError as e:
        return "failed: A2A HTTP %s" % e.code
    except Exception as e:  # never fail the job because Council posting failed
        msg = "%s: %s" % (type(e).__name__, e)
        if token:
            msg = msg.replace(token, "[redacted]")
        return "failed: " + msg[:200]
    finally:
        token = None
