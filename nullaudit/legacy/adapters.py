"""One adapter per existing (or planned) audit trail. Each turns a native record into a
producer event; the same adapter feeds both the one-time legacy import ("not chained (legacy)")
and the agent's live tailing after cutover (chained). Full details are kept (John, 7:05 PM ET);
the redactor removes only secrets. Inventory numbers refer to RA-2 section 1.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone

from nullaudit.redact import sanitize_url

ADAPTER_VERSION = "1"

_OK = {"ok", "success", "succeeded", "allowed", "allow", "approved", "granted", "accepted", "done", "true",
       "complete", "completed", "sent", "created", "started", "opened", "unlocked", "pass", "valid"}
_FAIL = {"fail", "failed", "failure", "error", "err", "timeout", "timed_out", "crash", "invalid"}
_DENY = {"denied", "deny", "rejected", "reject", "refused", "blocked", "unauthorized", "forbidden", "expired",
         "locked", "login_failed"}


def map_result(rec: dict, keys=("result", "outcome", "decision", "status", "rc", "unlocked", "ok")) -> str | None:
    for k in keys:
        if k not in rec or rec[k] is None:
            continue
        v = rec[k]
        if k == "rc" and isinstance(v, int):
            return "ok" if v == 0 else "failed"
        if isinstance(v, bool):
            return "ok" if v else "failed"
        if isinstance(v, int) and k in ("status", "http_status"):
            return "ok" if v < 400 else ("denied" if v in (401, 403) else "failed")
        s = str(v).strip().lower()
        if s in _OK:
            return "ok"
        if s in _DENY:
            return "denied"
        if s in _FAIL:
            return "failed"
        if s in ("cancelled", "canceled"):
            return "cancelled"
        if s in ("pending", "waiting", "awaiting_admin", "proposed"):
            return "pending"
    return None


def _event_name(rec: dict, keys=("event", "action", "op", "verb", "type")) -> str:
    for k in keys:
        if rec.get(k):
            return re.sub(r"[^a-z0-9_.-]+", "_", str(rec[k]).lower())[:60]
    return "record"


def _first(rec: dict, keys) -> str | None:
    for k in keys:
        v = rec.get(k)
        if v not in (None, ""):
            return str(v)
    return None


# name: stream, action prefix, category, actor keys, identity, target keys, pii, inventory number
SPECS: dict[str, dict] = {
    "nullink.a2a":          dict(prefix="a2a", category="bot", actor=("agent",), ident="a2a_token", target=("task", "method", "message_id"), inv="1"),
    "nullink.ai_rooms":     dict(prefix="ai_rooms", category="ai", actor=("by",), ident="a2a_token", ref=("token_id",), target=("name", "target"), inv="2"),
    "nullink.github_drive": dict(prefix="github_drive", category="git", actor=(), ident="ui_session", ref=("session",), target=("repo", "path"), inv="3"),
    "nullink.guest":        dict(prefix="guest", category="guest", actor=("by", "name"), ident="unverified", ref=("request_id", "session_id"), target=("path", "scope"), pii=True, kind="external", inv="4"),
    "nullink.server_drive": dict(prefix="server_drive", category="file", actor=(), ident="ui_session", ref=("session",), target=("path", "target"), inv="5"),
    "nullink.share":        dict(prefix="share", category="share", actor=("by",), ident="unverified", ref=("link_id",), target=("file_id", "link_id"), pii=True, kind="external", inv="6"),
    "nullink.ssh":          dict(prefix="ssh_web", category="ssh", actor=("user",), ident="ui_session", ref=("nullink_session",), target=("host", "host_id"), inv="7"),
    "nullink.vault":        dict(prefix="vault", category="vault", actor=("source", "device"), ident="unverified", ref=("device",), target=("id", "repo"), inv="8"),
    "nullvault.actions":    dict(prefix="vault_action", category="vault", actor=("device_id",), ident="tailnet_node", ref=("device_id",), target=("verb", "action"), native=True, inv="9"),
    "nullvault.approvals":  dict(prefix="vault_approval", category="approval", actor=("source", "device_id"), ident="tailnet_node", ref=("device_id",), target=("repo", "number"), native=True, inv="10"),
    "council.messages":     dict(prefix="council", category="council", actor=(), ident="unverified", target=("session_id",), inv="11"),
    "master.jobs":          dict(prefix="job", category="job", actor=(), ident="os_user", target=("job",), actor_default="system:master-worker", kind="system", inv="12"),
    "mcpgw.approvals":      dict(prefix="mcp_approval", category="approval", actor=("actor",), ident="ui_session", ref=("request_id",), target=("request_id",), native=True, inv="13"),
    "mcpgw.upstreams":      dict(prefix="mcp_upstream", category="ai", actor=(), ident="unverified", target=("tool", "upstream"), actor_default="system:mcp-gateway", kind="system", inv="14"),
    "interserver.broker":   dict(prefix="interserver", category="bot", actor=("caller",), ident="os_user", ref=("uid",), target=("op", "unit"), inv="16"),
    "recovery.broker":      dict(prefix="recovery", category="config", actor=(), ident="os_user", target=("event",), actor_default="system:recovery", kind="system", inv="17"),
    "nvoob":                dict(prefix="nvoob", category="ssh", actor=("peer",), ident="tailnet_node", ref=("peer",), target=("cmd", "action"), inv="18"),
    "nulldo":               dict(prefix="nulldo", category="sudo", actor=("caller",), ident="os_user", ref=("uid",), target=("action",), inv="19"),
    "council.relay":        dict(prefix="relay", category="ai", actor=("participant",), ident="relay_internal", target=("provider", "model"), actor_default="relay", kind="relay", inv="planned"),
    "council.jobs":         dict(prefix="job", category="job", actor=("actor",), ident="a2a_token", target=("target", "job_id"), inv="planned (v4 s.12)"),
    "nullaxis.ledger":      dict(prefix="nullaxis", category="bot", actor=("actor",), ident="unverified", target=("tool", "target"), native=True, inv="1e"),
    "caddy.access":         dict(prefix="web", category="access", actor=(), ident="unverified", target=(), actor_default="web-client", kind="external", pii=True, inv="22"),
    "win.workspace_launcher": dict(prefix="workspace_launcher", category="bot", actor=("user",), ident="os_user", target=("app", "path"), inv="1d"),
}

_NAME_PREFIX = re.compile(r"^\s*\[([A-Za-z][A-Za-z0-9 _-]{0,30})\]\s*")


def adapt(spec_name: str, rec: dict, server_id: str | None = None) -> dict:
    spec = SPECS[spec_name]
    name = _event_name(rec)
    if spec_name == "master.jobs":
        name = str(rec.get("action") or "record").lower()
    ev = {"stream": spec_name, "category": spec["category"], "action": f"{spec['prefix']}.{name}",
          "ts_utc": rec.get("ts") or rec.get("t") or rec.get("at") or rec.get("created") or rec.get("iso")
          or rec.get("timestamp") or rec.get("time"),
          "identity_source": spec["ident"], "result": map_result(rec), "details": dict(rec)}
    actor = _first(rec, spec.get("actor", ()))
    ev["actor_id"] = (actor or spec.get("actor_default") or "unknown").lower()[:63]
    if spec.get("kind"):
        ev["actor_kind"] = spec["kind"]
    ref = _first(rec, spec.get("ref", ()))
    if ref:
        ev["identity_ref"] = ref
    tgt = _first(rec, spec.get("target", ()))
    if tgt:
        ev["target"] = tgt
    ip = _first(rec, ("ip", "src", "src_ip"))
    if ip:
        ev["src_ip"] = ip
    sess = _first(rec, ("session_id", "session", "nullink_session"))
    if sess:
        ev["session_id"] = sess
    if rec.get("reason"):
        ev["reason"] = str(rec["reason"])
    if rec.get("job") or rec.get("job_id"):
        ev["job_id"] = str(rec.get("job") or rec.get("job_id"))
    if spec.get("pii"):
        ev["pii"] = True
    if spec.get("native"):
        ev["native"] = {k2: rec.get(k1) for k1, k2 in (("seq", "seq"), ("prev", "prev"), ("prev_hash", "prev"),
                                                       ("hash", "hash")) if rec.get(k1) is not None}
    if spec_name == "council.messages":
        ev.update(_council(rec))
    if spec_name == "caddy.access":
        ev.update(_caddy(rec))
    if spec_name == "nullvault.approvals" and rec.get("decision"):
        ev["approval_state"] = {"approve": "approved", "approved": "approved", "reject": "rejected",
                                "rejected": "rejected", "deny": "rejected"}.get(str(rec["decision"]).lower())
    if spec_name == "mcpgw.approvals" and isinstance(rec.get("details"), str):
        try:
            ev["details"]["details"] = json.loads(rec["details"])
        except ValueError:
            pass
    ev["summary"] = summarize(ev)
    return ev


def _council(rec: dict) -> dict:
    """Council messages are stored IN FULL (John 7:05 PM ET), secrets redacted at the source.
    Identity: '[Name]' prefix -> that bot (unverified until A2A tokens); bare role=user ->
    'unknown-human-or-bot' + identity-unverified (it may be Jinx or Morc, not John)."""
    text = str(rec.get("text") or rec.get("content") or "")
    role = str(rec.get("role") or "").lower()
    out = {"action": f"council.message.{role or 'unknown'}", "target_type": "room",
           "target": str(rec.get("session_id") or "council")}
    m = _NAME_PREFIX.match(text)
    if m:
        out["actor_id"] = m.group(1).strip().lower().replace(" ", "-")
        out["identity_source"] = "unverified"
    elif role in ("assistant", "bot"):
        out["actor_id"] = str(rec.get("agent") or rec.get("bot") or "assistant").lower()
    else:
        out["actor_id"] = "unknown-human-or-bot"
        out["identity_source"] = "unverified"
    out["details"] = dict(rec)  # includes the full text; the redactor strips secrets only
    return out


def _hdr(headers: dict, name: str) -> str | None:
    for k, v in (headers or {}).items():
        if str(k).lower() == name:
            return str(v[0] if isinstance(v, list) and v else v)
    return None


def _caddy(rec: dict) -> dict:
    """Caddy JSON access log (RA-2 #22). The WHOLE request URI (path + full query string) is kept;
    tokens and other secrets are replaced (John, 2026-12-09 8:41 PM ET): values of parameters named
    like token/key/password/secret/code/sig/auth (also URL-encoded names), anything that matches a
    secret pattern, secret-looking path segments and fragments. Request/response headers are NOT
    copied except User-Agent, Referer (sanitised the same way), X-Forwarded-For and Content-Type, so
    Authorization/Cookie never reach the log. Floats (ts, duration) become ISO text / integer ms."""
    if not isinstance(rec.get("request"), dict):
        return {"action": "web.unparsed"}  # keeps the (generically redacted) line as-is
    rq = rec["request"]
    uri = str(rq.get("uri") or "")
    clean = sanitize_url(uri)
    path, _, query = clean.partition("?")
    ts = rec.get("ts")
    ts_iso = None
    if isinstance(ts, (int, float)):
        ts_iso = datetime.fromtimestamp(float(ts), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    hdrs = rq.get("headers") or {}
    ref = _hdr(hdrs, "referer")
    d = {"method": rq.get("method"), "host": rq.get("host"), "uri": clean, "path": path,
         "query": query.split("#", 1)[0] if query else "", "proto": rq.get("proto"),
         "status": rec.get("status"), "size": rec.get("size"), "bytes_read": rec.get("bytes_read"),
         "user_agent": _hdr(hdrs, "user-agent"), "referer": sanitize_url(ref) if ref else None,
         "x_forwarded_for": _hdr(hdrs, "x-forwarded-for"), "content_type": _hdr(hdrs, "content-type"),
         "logger": rec.get("logger")}
    if isinstance(rec.get("duration"), (int, float)):
        d["duration_ms"] = int(round(float(rec["duration"]) * 1000))
    d = {k: v for k, v in d.items() if v not in (None, "")}
    if clean != uri:
        d["query_redacted"] = True
    out = {"action": "web.request", "details": d, "target": f"{rq.get('method') or '?'} {rq.get('host') or ''}{path}"[:300],
           "src_ip": rq.get("client_ip") or rq.get("remote_ip")}
    if ts_iso:
        out["ts_utc"] = ts_iso
    if isinstance(rec.get("status"), int):
        st = rec["status"]
        out["result"] = "ok" if st < 400 else ("denied" if st in (401, 403) else "failed")
    if rec.get("user_id"):
        out["actor_id"] = str(rec["user_id"]).lower()[:63]
    if clean != uri:
        # John 8:45 PM ET: keep the exact text for him. Everyone else sees the redacted copy above.
        out["restricted"] = {"uri": uri}
    return {k: v for k, v in out.items() if v is not None}


_VERBS = {"ok": "", "failed": " (failed)", "denied": " (denied)", "cancelled": " (cancelled)", "pending": " (pending)"}


def summarize(ev: dict) -> str:
    who = ev.get("actor_id") or "someone"
    act = ev.get("action", "").replace("_", " ").replace(".", " ")
    tgt = f" on {ev['target']}" if ev.get("target") else ""
    res = _VERBS.get(ev.get("result") or "", "")
    if ev.get("stream") == "council.messages":
        text = str((ev.get("details") or {}).get("text") or "")
        snippet = " ".join(text.split())[:120]
        return f"{who} posted in {ev.get('target', 'Council')}: {snippet}"
    return f"{who}: {act}{tgt}{res}"[:300]


def parse_sqlite_row(spec_name: str, row: dict) -> dict:
    return adapt(spec_name, row)
