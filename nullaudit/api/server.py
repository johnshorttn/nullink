"""Read-only audit API (+ optional minimal viewer). Listens on 127.0.0.1 only.

Who can call it:
  * through the Nullink gate (owner session -> John, admin; Nullink Bearer token with scope
    audit:read -> that bot, editor). The gate adds X-Nullaudit-Gate (shared secret) and
    X-Nullaudit-User / X-Nullaudit-Kind. Direct calls without the secret get 401.
  * bots on the box/tailnet with a per-bot reader token (Authorization: Bearer ...), whose
    SHA-256 is listed in the config with the bot's name. Tokens never appear in logs.
Everyone is read-only (DB role audit_reader). Only John (admin) may add/remove manual tags, which
uses the separate audit_viewer role and is itself audited. Every read is recorded as an
'audit.read' event through the local agent; for bots a read that cannot be recorded is refused.

Endpoints (GET unless noted, prefix /api/v1):
  /events  ?include_reads=1&q=&tag=&tag=&actor=&server=&action=&action_prefix=&result=&job_id=&project=&source=
           &actor_kind=&integrity=&destructive=1&from=&to=&day=YYYY-MM-DD&limit=&cursor=&dir=&view=cards|rows
  /events/{event_id}      full card (sections + full details + raw canonical + integrity check)
  /jobs/{job_id}/timeline   /actors/{actor}/events   /days/{YYYY-MM-DD}
  /servers  /tags  /integrity  /export?format=ndjson|csv (+same filters, &cursor= continues a truncated export)
  /stream   SSE; id = ingest_seq; resumes with Last-Event-ID or ?since=
  POST /events/{event_id}/tags {"tag": "..."}     DELETE /events/{event_id}/tags/{tag}   (John only)
  GET  /events/{id}?full=1   the FULL entry (intact Caddy query): John always; a bot only with an approved,
                             time-limited grant for that one entry. Everyone else gets the redacted copy.
  POST /events/{id}/full-access {"reason": "..."}   a bot with read access asks for one full entry
  GET  /full-access          bot: its own requests; John: all requests
  POST /admin/full-access/{request_id}/approve {"minutes": 60} | /deny          (John only, audited first)
  GET  /admin/readers      list bots with a read-access checkbox state          (John only)
  POST /admin/readers {"bot": "forge", "allowed": true}   tick / untick a bot    (John only, audited first)
Bots get NO read access until John ticks them; the list is enforced on every bot path (docs/NULLAUDIT.md).
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import hmac
import io
import json
import logging
import re
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from nullaudit import chain
from nullaudit.api.cards import card, et_day_range, integrity_of, public_canonical, restricted_of
from nullaudit.api.fullaccess import DEFAULT_MINUTES, FullAccessRegistry
from nullaudit.api.readers import NAME_RE as BOT_RE, ReaderRegistry
from nullaudit.collector.store import TAG_RE, StoreUnavailable, decode_cursor, is_connection_error, is_query_failure
from nullaudit.redact import Redactor

log = logging.getLogger("nullaudit.api")
STATIC = Path(__file__).resolve().parent / "static"
FILTER_KEYS = ("q", "actor", "server", "action", "action_prefix", "result", "job_id", "project", "source",
               "actor_kind", "integrity", "session_id")
EXPORT_MAX_ROWS = 20000


class Api:
    def __init__(self, store, gate_secret: str | None = None, reader_tokens: dict | None = None,
                 audit_submit=None, tag_store=None, roles=None, require_read_audit_kinds=("editor",),
                 stream_max_sec: int = 1800, keepalive_sec: float = 25.0, readers: ReaderRegistry | None = None,
                 full_access: FullAccessRegistry | None = None):
        self.store = store
        self.full_access = full_access or FullAccessRegistry(None)
        self._last_sweep = 0.0
        self._reason_redactor = Redactor()
        self.readers = readers or ReaderRegistry(None)  # default: no bot may read
        self.tag_store = tag_store
        self.gate_secret = gate_secret
        self.reader_tokens = {k.lower(): v for k, v in (reader_tokens or {}).items()}  # sha256(token) -> actor
        self.audit_submit = audit_submit  # callable(event) -> {"ok": bool}
        self.roles = roles
        self.require_read_audit_kinds = set(require_read_audit_kinds)
        self.stream_max_sec = stream_max_sec
        self.keepalive_sec = keepalive_sec
        self._recent: dict = {}
        self._rlock = threading.Lock()

    # ---- identity ----
    def identify(self, headers) -> dict | None:
        gate = headers.get("X-Nullaudit-Gate")
        if gate and self.gate_secret and hmac.compare_digest(gate, self.gate_secret):
            user = (headers.get("X-Nullaudit-User") or "").strip().lower()
            kind = (headers.get("X-Nullaudit-Kind") or "").strip().lower()
            if not re.match(r"^[a-z0-9][a-z0-9._:@-]{0,62}$", user):
                return None
            if kind not in ("admin", "editor"):
                return None
            ref = (headers.get("X-Nullaudit-Ref") or "")[:80] or None
            return {"actor": user, "kind": kind, "via": "nullink-gate", "token_ref": ref}
        auth = headers.get("Authorization") or ""
        if auth.lower().startswith("bearer "):
            digest = hashlib.sha256(auth[7:].strip().encode()).hexdigest()
            actor = self.reader_tokens.get(digest)
            if actor:
                return {"actor": actor, "kind": "editor", "via": "reader-token", "token_ref": digest[:12]}
        return None

    def record_read(self, who: dict, what: str, params: dict) -> bool:
        """Log a read as an audit event. Identical reads within 60 s are logged once; only a read that
        was really recorded counts, so a refused read stays refused when it is retried."""
        key = (who["actor"], what, json.dumps(params, sort_keys=True))
        now = time.time()
        with self._rlock:
            if now - self._recent.get(key, 0) < 60:
                return True
        if not self.audit_submit:
            return who["kind"] not in self.require_read_audit_kinds
        res = self.audit_submit({
            "action": f"audit.read.{what}", "actor_id": who["actor"],
            "identity_source": "ui_session" if who["kind"] == "admin" else "a2a_token",
            "identity_ref": who.get("token_ref") or who["via"], "category": "audit_meta", "result": "ok",
            "target_type": "audit", "target": what,
            "summary": f"{who['actor']} read the audit log ({what})",
            "details": {"filter": params, "via": who["via"]}, "tags": ["audit-read"]})
        ok = bool(res and res.get("ok"))
        if ok:
            with self._rlock:
                self._recent[key] = now
                if len(self._recent) > 5000:
                    self._recent = {k: v for k, v in self._recent.items() if now - v < 60}
        return ok or who["kind"] not in self.require_read_audit_kinds

    def record_write(self, who: dict, action: str, seq: int, tag: str) -> bool:
        if not self.audit_submit:
            return False
        res = self.audit_submit({"action": action, "actor_id": who["actor"], "identity_source": "ui_session",
                                 "identity_ref": who["via"], "category": "audit_meta", "result": "ok",
                                 "target_type": "event", "target": str(seq),
                                 "summary": f"{who['actor']} {'added' if action == 'tag.add' else 'removed'} tag {tag} on entry {seq}",
                                 "details": {"tag": tag, "id": seq}})
        return bool(res and res.get("ok"))

    def audit_event(self, actor: str, action: str, summary: str, target_type: str, target: str, details: dict,
                    *, source: str = "ui_session", ref: str | None = None, result: str = "ok",
                    tags: list | None = None) -> bool:
        """Write an audit-meta event through the local agent. Returns True only if it was recorded.
        NEVER put restricted (intact-secret) text in `details` or `summary`."""
        if not self.audit_submit:
            return False
        res = self.audit_submit({"action": action, "actor_id": actor, "identity_source": source, "identity_ref": ref or source,
                                 "category": "audit_meta", "result": result, "target_type": target_type,
                                 "target": target[:120], "summary": summary[:280], "details": details,
                                 "tags": ["audit-access", "full-entry"] + list(tags or [])})
        return bool(res and res.get("ok"))

    @staticmethod
    def _src(who: dict) -> str:
        return "ui_session" if who["kind"] == "admin" else "a2a_token"

    def sweep(self, force: bool = False) -> None:
        """Audit expiries of full-entry requests/grants (at most every 15 s; best effort, retried next time)."""
        now = time.time()
        if not force and now - self._last_sweep < 15:
            return
        self._last_sweep = now
        for r in self.full_access.due_expiries():
            if self.audit_event("audit-api", "audit.full.expire",
                                f"Full-entry {'grant' if r.get('decided_at') else 'request'} {r['id']} for {r['bot']} expired",
                                "full_access", r["id"], {"request_id": r["id"], "bot": r["bot"], "event_id": r["event_id"],
                                                         "was": "approved" if r.get("decided_at") else "pending",
                                                         "expired_at": r["expires_at"]},
                                source="agent", tags=["expired"]):
                self.full_access.mark_expiry_logged(r["id"])

    # ---- full entries ----
    def _card(self, e: dict, *, full: bool = True, integrity: dict | None = None, reveal: bool = False) -> dict:
        """Build a card. Without `reveal`, the intact block is stripped from every text the card can carry."""
        canon = e.get("canonical")
        restricted = restricted_of(canon)
        integ = integrity or integrity_of(e)  # hashes the REAL text, server-side
        shown = e if (reveal or restricted is None) else {**e, "canonical": public_canonical(canon)}
        return card(shown, full=full, integrity=integ, restricted=restricted if reveal else None,
                    has_restricted=restricted is not None)

    def get_entry(self, who: dict, event_id: str, full_param: str) -> tuple[int, dict]:
        e = self.store.get_event(event_id=event_id)
        if not e:
            return 404, {"error": "not_found"}
        prev = None
        if e.get("integrity") == "chained":
            if e["server_seq"] == 1:
                prev = chain.server_genesis(e["server_id"])
            else:
                prev = self.store.entry_hashes(e["server_id"], e["server_seq"] - 1, e["server_seq"] - 1).get(e["server_seq"] - 1)
        integ = integrity_of(e, prev)
        has = restricted_of(e.get("canonical")) is not None
        admin = who["kind"] == "admin"
        want_full = (full_param != "0") if admin else (full_param == "1")
        if not (has and want_full):
            return 200, self._card(e, integrity=integ)
        if admin:
            ok = self.audit_event(who["actor"], "audit.full.view", f"{who['actor']} viewed the full entry {event_id[:8]}",
                                  "event", event_id, {"event_id": event_id, "ingest_seq": e["ingest_seq"], "by": "administrator"},
                                  ref=who.get("token_ref"))
            if not ok:
                return 503, {"error": "full_view_not_recorded", "message": "Full-entry views must be audited first."}
            return 200, self._card(e, integrity=integ, reveal=True)
        grant = self.full_access.valid_grant(who["actor"], event_id)
        if not grant:
            st = self.full_access.latest_status(who["actor"], event_id)
            self.record_denied(who, f"full entry {event_id[:8]} without an approved grant ({st})")
            return 403, {"error": "full_access_required", "request_status": st,
                         "message": "The full entry needs John's approval. Ask with POST /api/v1/events/" + event_id + "/full-access."}
        ok = self.audit_event(who["actor"], "audit.full.view", f"{who['actor']} viewed the full entry {event_id[:8]} (approved request {grant['id']})",
                              "event", event_id, {"event_id": event_id, "ingest_seq": e["ingest_seq"], "request_id": grant["id"],
                                                  "approved_by": grant.get("decided_by"), "grant_expires_at": grant["expires_at"]},
                              source=self._src(who), ref=who.get("token_ref"))
        if not ok:
            return 503, {"error": "full_view_not_recorded", "message": "Full-entry views must be audited first."}
        return 200, self._card(e, integrity=integ, reveal=True)

    def request_full(self, who: dict, event_id: str, reason: str) -> tuple[int, dict]:
        if who["kind"] == "admin":
            return 400, {"error": "admin_sees_full", "message": "John already sees full entries."}
        e = self.store.get_event(event_id=event_id)
        if not e:
            return 404, {"error": "not_found"}
        if restricted_of(e.get("canonical")) is None:
            return 404, {"error": "nothing_restricted", "message": "This entry has no restricted full copy."}
        # redact the free-text reason like any other text before it is stored anywhere
        reason = self._reason_redactor.clean_text(reason or "", 300)[0]
        try:
            rec, created = self.full_access.request(who["actor"], event_id, reason)
        except ValueError:
            return 429, {"error": "too_many_pending"}
        if created and not self.audit_event(
                who["actor"], "audit.full.request", f"{who['actor']} asked for the full entry {event_id[:8]}", "event", event_id,
                {"request_id": rec["id"], "bot": who["actor"], "event_id": event_id, "reason": reason},
                source=self._src(who), ref=who.get("token_ref"), result="pending"):
            self.full_access.decide(rec["id"], False, "audit-unavailable")  # never leave an unaudited request alive
            return 503, {"error": "audit_unavailable", "message": "Requests must be audited first."}
        return 200, {"ok": True, "created": created, "request": rec}

    def decide_full(self, who: dict, rid: str, approve: bool, minutes) -> tuple[int, dict]:
        cur = self.full_access.get(rid)
        if not cur:
            return 404, {"error": "unknown_request"}
        if cur["status"] != "pending":
            return 409, {"error": "not_pending", "status": cur["status"]}
        try:
            mins = int(minutes) if minutes not in (None, "") else DEFAULT_MINUTES
        except (TypeError, ValueError):
            return 400, {"error": "bad_minutes"}
        mins = max(5, min(mins, 1440))
        if not self.audit_event(
                who["actor"], "audit.full.approve" if approve else "audit.full.deny",
                f"{who['actor']} {'approved' if approve else 'denied'} {cur['bot']}'s request for full entry {cur['event_id'][:8]}",
                "full_access", rid, {"request_id": rid, "bot": cur["bot"], "event_id": cur["event_id"], "decided_by": who["actor"],
                                     **({"minutes": mins, "scope": "this one entry"} if approve else {})},
                ref=who.get("token_ref")):
            return 503, {"error": "audit_unavailable", "message": "Decisions must be audited first."}
        rec = self.full_access.decide(rid, approve, who["actor"], mins)
        if not rec:
            return 409, {"error": "not_pending"}
        return 200, {"ok": True, "request": rec}

    def record_denied(self, who: dict, what: str) -> None:
        """A refused bot (or a bot hitting an admin-only screen) is itself an audit event. Best effort,
        throttled to once a minute per bot and target."""
        key = (who["actor"], "denied", what)
        now = time.time()
        with self._rlock:
            if now - self._recent.get(key, 0) < 60:
                return
            self._recent[key] = now
        if self.audit_submit:
            self.audit_submit({"action": "audit.access.denied", "actor_id": who["actor"],
                               "identity_source": "a2a_token" if who["via"] == "reader-token" or who["kind"] != "admin" else "ui_session",
                               "identity_ref": who.get("token_ref") or who["via"], "category": "audit_meta",
                               "result": "denied", "target_type": "audit", "target": what[:120],
                               "summary": f"{who['actor']} was refused audit access ({what[:60]})",
                               "details": {"reason": what[:120], "via": who["via"]}, "tags": ["audit-access"]})

    def record_reader_change(self, who: dict, bot: str, old: bool, new: bool) -> bool:
        """User-management change: who, which bot, old and new state, when. Written BEFORE it is applied."""
        if not self.audit_submit:
            return False
        state = lambda v: "allowed" if v else "no access"
        when = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        res = self.audit_submit({
            "action": "audit.readers.grant" if new else "audit.readers.revoke", "actor_id": who["actor"],
            "identity_source": "ui_session", "identity_ref": who.get("token_ref") or who["via"],
            "category": "audit_meta", "result": "ok", "target_type": "bot", "target": bot,
            "summary": f"{who['actor']} changed audit read access for {bot}: {state(old)} -> {state(new)}",
            "details": {"bot": bot, "old": state(old), "new": state(new), "changed_by": who["actor"], "changed_at": when},
            "tags": ["audit-access", "user-management"]})
        return bool(res and res.get("ok"))

    # ---- queries ----
    @staticmethod
    def filters(qs: dict) -> dict:
        f = {}
        for k in FILTER_KEYS:
            v = [x for x in qs.get(k, []) if x]
            if v:
                f[k] = v[0] if k in ("q", "action_prefix") else v
        tags = [t.lower() for t in qs.get("tag", []) if t]
        if tags:
            f["tag"] = tags[:10]
        if (qs.get("destructive") or [""])[0] in ("1", "true", "yes"):
            f["destructive"] = True
        day = (qs.get("day") or [""])[0]
        if day and re.match(r"^\d{4}-\d{2}-\d{2}$", day):
            f["from"], f["to"] = et_day_range(day)
        for k in ("from", "to"):
            v = (qs.get(k) or [""])[0]
            if v:
                if re.match(r"^\d{4}-\d{2}-\d{2}$", v):  # ET calendar day, "to" is inclusive
                    v = et_day_range(v)[0] if k == "from" else et_day_range(v)[1]
                f[k] = v
        return f

    def list_events(self, f: dict, qs: dict) -> dict:
        asks_reads = (qs.get("include_reads") or ["0"])[0] == "1" or str(f.get("action_prefix") or "").startswith("audit.read") \
            or any(str(a).startswith("audit.read") for a in (f.get("action") or []))
        if not asks_reads:
            f = {**f, "exclude_action_prefix": "audit.read."}  # read-audit rows are hidden unless asked for
        res = self.store.query(f, limit=int((qs.get("limit") or ["50"])[0] or 50),
                               cursor=(qs.get("cursor") or [None])[0], direction=(qs.get("dir") or ["desc"])[0])
        view = (qs.get("view") or ["cards"])[0]
        if view == "rows":
            items = [{**{k: v for k, v in r.items() if k not in ("canonical", "central_meta") and not isinstance(v, bytes)},
                      "integrity_ok": integrity_of(r)["ok"]} for r in res["items"]]
        else:  # lists never reveal the intact block, not even to John (he opens one entry to see it)
            items = [self._card(r, full=(qs.get("full") or ["1"])[0] == "1") for r in res["items"]]
        return {"items": items, "next_cursor": res["next_cursor"], "head": res["head"]}

    def one_event(self, event_id: str) -> dict | None:
        e = self.store.get_event(event_id=event_id)
        if not e:
            return None
        prev = None
        if e.get("integrity") == "chained":
            if e["server_seq"] == 1:
                prev = chain.server_genesis(e["server_id"])
            else:
                prev = self.store.entry_hashes(e["server_id"], e["server_seq"] - 1, e["server_seq"] - 1).get(e["server_seq"] - 1)
        return self._card(e, full=True, integrity=integrity_of(e, prev))

    def integrity(self, recent: int = 2000) -> dict:
        head, h = self.store.central_head()
        rows = self.store.chain_rows(max(1, head - recent + 1), head)
        start_prev = rows[0]["central_prev_hash"] if rows else None
        res = chain.verify_central_chain(rows, start_prev=start_prev, start_seq=rows[0]["ingest_seq"] if rows else 1)
        if res["ok"] and rows:
            cols = self.store.check_columns(rows[0]["ingest_seq"], rows[-1]["ingest_seq"])
            if not cols["ok"]:
                res = {"ok": False, "checked": cols["checked"], "broken_at": cols["broken_at"], "reason": cols["reason"]}
        cp = self.store.latest_checkpoint()
        if cp:
            cp = {"checkpoint_id": cp["checkpoint_id"], "created_at": cp["created_at"], "central_seq": cp["central_seq"],
                  "central_hash": bytes(cp["central_hash"]).hex(), "key_id": cp["key_id"], "witnesses": cp["witnesses"]}
        return {"central_seq": head, "central_head": h.hex(), "recent_check": res, "latest_checkpoint": cp,
                "servers": self.store.servers_overview()}

    def _verify_export(self, rows: list[dict], start: int, whole_log: bool, complete: bool, head: tuple[int, bytes]) -> str:
        """Filtered rows can only be checked one by one. "chain ok" is kept for an unfiltered range whose
        central links were verified (and, when complete, that reaches the head seen before reading)."""
        bad = next((r["ingest_seq"] for r in rows if not integrity_of(r)["ok"]), None)
        if bad is not None:
            return f"{'chain' if whole_log else 'entry'} broken at seq {bad}"
        if not whole_log:
            return "entry hashes ok"
        prev = None
        if start > 1:
            before = self.store.chain_rows(start - 1, start - 1)
            if not before:
                return f"chain broken at seq {start - 1}"
            prev = before[0]["central_hash"]
        res = chain.verify_central_chain(rows, start_prev=prev, start_seq=start)
        if not res["ok"]:
            return f"chain broken at seq {res['broken_at']}"
        head_seq, head_hash = head
        if complete and head_seq >= start:
            at_head = next((r for r in reversed(rows) if r["ingest_seq"] == head_seq), None)
            if at_head is None or bytes(at_head["central_hash"]) != bytes(head_hash):
                return f"chain broken at seq {head_seq}"
        return "chain ok"

    def export(self, f: dict, fmt: str, full: bool = False, cursor: str | None = None) -> tuple[bytes, str]:
        after = decode_cursor(cursor)
        if cursor and (after is None or after < 0):
            raise ValueError("bad cursor")
        head = self.store.central_head()
        rows, cur = [], cursor or None
        while True:
            res = self.store.query(f, limit=min(200, EXPORT_MAX_ROWS - len(rows)), cursor=cur, direction="asc")
            rows.extend(res["items"])
            cur = res["next_cursor"]
            if not cur or len(rows) >= EXPORT_MAX_ROWS:
                break
        verify = self._verify_export(rows, (after or 0) + 1, not f, not cur, head)
        trailer = {"verification": verify, "count": len(rows), "truncated": bool(cur), "next_cursor": cur}
        if fmt == "csv":
            buf = io.StringIO()
            w = csv.writer(buf)
            cols = ["ingest_seq", "ts_utc", "server_id", "actor_id", "actor_kind", "action", "target", "result",
                    "job_id", "summary", "integrity", "event_id"]
            w.writerow(cols)
            for r in rows:
                w.writerow([r.get(c) for c in cols])
            w.writerow([f"# {verify}"])
            w.writerow([f"# truncated: {'true' if cur else 'false'}" + (f"; next_cursor: {cur}" if cur else "")])
            return buf.getvalue().encode(), "text/csv; charset=utf-8"
        lines = [(r["canonical"] if full else public_canonical(r["canonical"])) for r in rows] + [json.dumps(trailer)]
        return ("\n".join(lines) + "\n").encode(), "application/x-ndjson"


def make_handler(api: Api):
    class H(BaseHTTPRequestHandler):
        server_version = "nullaudit-api"
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            pass

        def handle_one_request(self):
            try:
                super().handle_one_request()
            except Exception as exc:
                if is_query_failure(exc):  # e.g. statement_timeout: only this request failed
                    timeout = exc.sqlstate == "57014"
                    self.close_connection = True
                    try:
                        self._json(504 if timeout else 503, {"error": "query_timeout" if timeout else "store_busy"})
                    except Exception:
                        pass
                    return
                # read()/write() reconnect. This only keeps the HTTP socket open with a 503.
                if not (isinstance(exc, StoreUnavailable) or is_connection_error(exc)):
                    raise
                try:
                    self._json(503, {"error": "store_unavailable"})
                except Exception:
                    self.close_connection = True

        def _send(self, status: int, body: bytes, ctype: str, extra=()):
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            for k, v in extra:
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _json(self, status: int, obj) -> None:
            self._send(status, json.dumps(obj, default=str, ensure_ascii=False).encode(), "application/json; charset=utf-8")

        def _who(self):
            who = api.identify(self.headers)
            if not who:
                self._json(401, {"error": "unauthorized"})
                return None
            # Bot allowlist: enforced here, which every read path (API, stream, export, viewer files) goes through.
            if who["kind"] != "admin" and not api.readers.is_allowed(who["actor"]):
                api.readers.note_denied(who["actor"])
                api.record_denied(who, "bot not on the audit read list")
                self._json(403, {"error": "bot_not_allowed",
                                 "message": "This bot has no audit read access. John can tick it on the Bot access screen."})
                return None
            api.sweep()
            return who

        def _admin(self):
            """John's administrator session only; any bot/other credential is refused (and audited)."""
            who = self._who()
            if not who:
                return None
            if who["kind"] != "admin" or who["via"] != "nullink-gate":
                api.record_denied(who, "admin-only screen")
                self._json(403, {"error": "admin_only", "message": "Only John (administrator) can manage bot access."})
                return None
            return who

        def _readers_view(self):
            return {"bots": api.readers.listing(), "default": "no access until ticked"}

        def do_GET(self):
            u = urllib.parse.urlsplit(self.path)
            path, qs = u.path, urllib.parse.parse_qs(u.query)
            if path in ("/admin/readers", "/admin/readers.js"):
                if not self._admin():
                    return
                name = "readers.html" if path == "/admin/readers" else "readers.js"
                ctype = "text/html; charset=utf-8" if name.endswith("html") else "application/javascript; charset=utf-8"
                return self._send(200, (STATIC / name).read_bytes(), ctype)
            if path in ("/", "/index.html", "/app.js", "/app.css"):
                if not self._who():
                    return
                name = "index.html" if path in ("/", "/index.html") else path[1:]
                ctype = {"html": "text/html; charset=utf-8", "js": "application/javascript; charset=utf-8",
                         "css": "text/css; charset=utf-8"}[name.rsplit(".", 1)[1]]
                return self._send(200, (STATIC / name).read_bytes(), ctype)
            if path == "/healthz":
                return self._json(200, {"ok": True})
            if not path.startswith("/api/v1/"):
                return self._json(404, {"error": "not_found"})
            who = self._who()
            if not who:
                return
            route = path[len("/api/v1"):]
            if route == "/admin/readers":
                if not self._admin():
                    return
                api.record_read(who, "admin", {"path": route})
                return self._json(200, self._readers_view())
            f = api.filters(qs)
            what, params = route.strip("/").split("/")[0] or "root", {k: v for k, v in f.items()}
            if route != "/stream" and not api.record_read(who, what, {**params, "path": route[:120]}):
                return self._json(503, {"error": "read_not_recorded",
                                        "message": "Bot reads must be recorded in the audit; the agent is unavailable."})
            try:
                if route == "/events":
                    return self._json(200, api.list_events(f, qs))
                m = re.match(r"^/events/([0-9a-f-]{36})$", route)
                if m:
                    st, body = api.get_entry(who, m.group(1), (qs.get("full") or [""])[0])
                    return self._json(st, body)
                if route == "/full-access":
                    api.sweep(force=True)
                    mine = None if who["kind"] == "admin" else who["actor"]
                    return self._json(200, {"requests": api.full_access.listing(mine)})
                m = re.match(r"^/jobs/([^/]{1,80})/timeline$", route)
                if m:
                    return self._json(200, api.list_events({**f, "job_id": [urllib.parse.unquote(m.group(1))]},
                                                           {**qs, "dir": ["asc"]}))
                m = re.match(r"^/actors/([^/]{1,64})/events$", route)
                if m:
                    return self._json(200, api.list_events({**f, "actor": [urllib.parse.unquote(m.group(1)).lower()]}, qs))
                m = re.match(r"^/days/(\d{4}-\d{2}-\d{2})$", route)
                if m:
                    fr, to = et_day_range(m.group(1))
                    return self._json(200, api.list_events({**f, "from": fr, "to": to}, qs))
                if route == "/servers":
                    return self._json(200, {"servers": api.store.servers_overview()})
                if route == "/tags":
                    return self._json(200, {"tags": api.store.tag_counts()})
                if route == "/integrity":
                    return self._json(200, api.integrity())
                if route == "/export":
                    fmt = (qs.get("format") or ["ndjson"])[0]
                    want_full = (qs.get("full") or ["0"])[0] == "1"
                    if want_full:
                        if who["kind"] != "admin":
                            return self._json(403, {"error": "admin_only", "message": "Only John can export full entries."})
                        if not api.audit_event(who["actor"], "audit.full.export", f"{who['actor']} exported entries with full copies",
                                               "export", fmt, {"format": fmt, "filter": {k: v for k, v in f.items()}},
                                               ref=who.get("token_ref")):
                            return self._json(503, {"error": "full_view_not_recorded"})
                    body, ctype = api.export(f, "csv" if fmt == "csv" else "ndjson", full=want_full,
                                             cursor=(qs.get("cursor") or [None])[0])
                    return self._send(200, body, ctype, [("Content-Disposition",
                                                          f'attachment; filename="nullaudit-export.{"csv" if fmt == "csv" else "ndjson"}"')])
                if route == "/stream":
                    return self._stream(who, qs)
            except ValueError as exc:
                return self._json(400, {"error": "bad_request", "message": str(exc)[:100]})
            return self._json(404, {"error": "not_found"})

        def _stream(self, who, qs):
            since = self.headers.get("Last-Event-ID") or (qs.get("since") or [""])[0]
            try:
                last = int(since) if since else api.store.central_head()[0]
            except ValueError:
                last = api.store.central_head()[0]
            include_reads = (qs.get("include_reads") or ["0"])[0] == "1"
            if not api.record_read(who, "stream", {"since": last}):
                return self._json(503, {"error": "read_not_recorded",
                                        "message": "Bot reads must be recorded in the audit; the agent is unavailable."})
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Accel-Buffering", "no")
            self.send_header("Connection", "close")
            self.end_headers()
            self.close_connection = True
            start = ka = time.time()
            try:
                self.wfile.write(b"retry: 5000\n\n")
                self.wfile.flush()
                while time.time() - start < api.stream_max_sec:
                    rows = api.store.events_after(last, 200)
                    # After the fetch and before any write: a bot unticked meanwhile gets nothing more.
                    if who["kind"] != "admin" and not api.readers.is_allowed(who["actor"]):
                        return
                    for r in rows:
                        last = r["ingest_seq"]
                        if not include_reads and str(r["action"]).startswith("audit.read."):
                            continue  # prevents read->event->read loops
                        payload = json.dumps({"ingest_seq": r["ingest_seq"], "event_id": r["event_id"],
                                              "server": r["server_id"], "actor": r["actor_id"], "action": r["action"],
                                              "summary": r["summary"], "ts_utc": r["ts_utc"], "result": r["result"],
                                              "integrity_ok": integrity_of(r)["ok"]},
                                             ensure_ascii=False, default=str)
                        self.wfile.write(f"id: {r['ingest_seq']}\nevent: entry\ndata: {payload}\n\n".encode())
                    if rows:
                        self.wfile.flush()
                        if len(rows) == 200:
                            continue
                    if time.time() - ka >= api.keepalive_sec:
                        self.wfile.write(b": keep-alive\n\n")
                        self.wfile.flush()
                        ka = time.time()
                    api.store.wait_for_new(last, min(api.keepalive_sec, 5.0))
            except (BrokenPipeError, ConnectionResetError, OSError):
                return
            except Exception as exc:
                if isinstance(exc, StoreUnavailable) or is_connection_error(exc) or is_query_failure(exc):
                    return
                raise

        def _tag_common(self):
            who = self._who()
            if not who:
                return None
            if who["kind"] != "admin":
                self._json(403, {"error": "forbidden", "message": "Only John (administrator) can change tags. Bots are read-only."})
                return None
            if not api.tag_store:
                self._json(501, {"error": "tags_disabled"})
                return None
            return who

        def _post_readers(self):
            who = self._admin()
            if not who:
                return
            n = int(self.headers.get("Content-Length") or 0)
            try:
                body = json.loads(self.rfile.read(min(n, 4096)) or b"{}")
                bot = str(body.get("bot") or "").strip().lower()
                allowed = body.get("allowed")
            except (ValueError, AttributeError):
                return self._json(400, {"error": "bad_json"})
            if not BOT_RE.match(bot) or not isinstance(allowed, bool):
                return self._json(400, {"error": "bad_request", "message": 'Send {"bot": "name", "allowed": true|false}.'})
            if bot == who["actor"] or bot == "john":
                return self._json(400, {"error": "not_a_bot"})
            if not api.readers.is_known(bot):
                return self._json(404, {"error": "unknown_bot"})
            old = api.readers.is_allowed(bot)
            if old == allowed:
                return self._json(200, {"ok": True, "changed": False, **self._readers_view()})
            if not api.record_reader_change(who, bot, old, allowed):
                return self._json(503, {"error": "audit_unavailable", "message": "Access changes must be audited first."})
            try:
                res = api.readers.set_allowed(bot, allowed, who["actor"])
            except OSError as exc:
                return self._json(500, {"error": "save_failed", "message": str(exc)[:80]})
            return self._json(200, {"ok": True, "changed": res["changed"], **self._readers_view()})

        def _body(self) -> dict | None:
            n = int(self.headers.get("Content-Length") or 0)
            try:
                b = json.loads(self.rfile.read(min(n, 4096)) or b"{}")
                return b if isinstance(b, dict) else None
            except ValueError:
                return None

        def do_POST(self):
            path = urllib.parse.urlsplit(self.path).path
            if path == "/api/v1/admin/readers":
                return self._post_readers()
            m = re.match(r"^/api/v1/events/([0-9a-f-]{36})/full-access$", path)
            if m:  # a bot with read access asks for ONE full entry
                who = self._who()
                if not who:
                    return
                body = self._body()
                if body is None:
                    return self._json(400, {"error": "bad_json"})
                st, out = api.request_full(who, m.group(1), str(body.get("reason") or ""))
                return self._json(st, out)
            m = re.match(r"^/api/v1/admin/full-access/(fr-[0-9a-f]{12})/(approve|deny)$", path)
            if m:  # only John decides
                who = self._admin()
                if not who:
                    return
                body = self._body()
                if body is None:
                    return self._json(400, {"error": "bad_json"})
                st, out = api.decide_full(who, m.group(1), m.group(2) == "approve", body.get("minutes"))
                if st == 200:
                    out["requests"] = api.full_access.listing()
                return self._json(st, out)
            m = re.match(r"^/api/v1/events/([0-9a-f-]{36})/tags$", urllib.parse.urlsplit(self.path).path)
            if not m:
                return self._json(404, {"error": "not_found"})
            who = self._tag_common()
            if not who:
                return
            n = int(self.headers.get("Content-Length") or 0)
            try:
                tag = str(json.loads(self.rfile.read(min(n, 4096)) or b"{}").get("tag") or "").lower()
            except ValueError:
                return self._json(400, {"error": "bad_json"})
            if not TAG_RE.match(tag):
                return self._json(400, {"error": "bad_tag"})
            e = api.store.get_event(event_id=m.group(1))
            if not e:
                return self._json(404, {"error": "not_found"})
            if not api.record_write(who, "tag.add", e["ingest_seq"], tag):
                return self._json(503, {"error": "audit_unavailable", "message": "Tag changes must be audited first."})
            try:
                added = api.tag_store.add_manual_tag(e["ingest_seq"], tag, who["actor"])
            except ValueError as exc:
                return self._json(409, {"error": str(exc)[:80]})
            return self._json(200, {"ok": True, "added": added})

        def do_DELETE(self):
            m = re.match(r"^/api/v1/events/([0-9a-f-]{36})/tags/([^/]{1,64})$", urllib.parse.urlsplit(self.path).path)
            if not m:
                return self._json(404, {"error": "not_found"})
            who = self._tag_common()
            if not who:
                return
            tag = urllib.parse.unquote(m.group(2)).lower()
            e = api.store.get_event(event_id=m.group(1))
            if not e:
                return self._json(404, {"error": "not_found"})
            if not api.record_write(who, "tag.remove", e["ingest_seq"], tag):
                return self._json(503, {"error": "audit_unavailable"})
            return self._json(200, {"ok": True, "removed": api.tag_store.remove_manual_tag(e["ingest_seq"], tag, who["actor"])})

        def do_PUT(self):
            return self._json(405, {"error": "read_only"})

        def do_PATCH(self):
            return self._json(405, {"error": "read_only"})
    return H


def serve(api: Api, host: str = "127.0.0.1", port: int = 8791) -> ThreadingHTTPServer:
    srv = ThreadingHTTPServer((host, port), make_handler(api))
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def check_audit(cfg: dict) -> int:
    """Deployment check: can this OS user write to the audit agent's socket?"""
    from nullaudit.client import submit
    res = submit({"action": "audit.api.selfcheck", "actor_id": "system:audit-api", "actor_kind": "system",
                  "identity_source": "agent", "category": "audit_meta", "result": "ok",
                  "summary": "The audit API can record events."}, cfg.get("agent_socket"))
    if res.get("ok"):
        log.info("audit self-check recorded")
        return 0
    log.error("audit self-check FAILED (%s): bot reads and audited changes will be refused", res.get("error"))
    return 1


def main(argv=None) -> None:  # pragma: no cover - process wiring
    from nullaudit.client import submit
    from nullaudit.collector.store import PostgresStore, SQLiteStore
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", required=True)
    ap.add_argument("--check-audit", action="store_true",
                    help="submit one audit event as this OS user, then exit (0 = recorded)")
    a = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO)
    cfg = json.loads(Path(a.config).read_text())
    if a.check_audit:
        raise SystemExit(check_audit(cfg))
    st = cfg["store"]
    store = PostgresStore(Path(st["reader_dsn_file"]).read_text().strip()) if st["type"] == "postgres" else SQLiteStore(st["path"])
    tag_store = None
    if st.get("viewer_dsn_file"):
        tag_store = PostgresStore(Path(st["viewer_dsn_file"]).read_text().strip())
    gate = Path(cfg["gate_secret_file"]).read_text().strip() if cfg.get("gate_secret_file") else None
    tokens = json.loads(Path(cfg["reader_tokens_file"]).read_text()) if cfg.get("reader_tokens_file") else {}
    from nullaudit.event import Roles
    roles = Roles(json.loads(Path(cfg["roles_file"]).read_text())) if cfg.get("roles_file") else Roles()
    known = {a for a, r in roles.actors.items() if r.get("kind") == "editor"} | set(cfg.get("known_bots") or []) | set(tokens.values())
    readers = ReaderRegistry(cfg.get("readers_file", "/var/lib/nullaudit/api/bot-readers.json"), known)
    api = Api(store, gate, tokens, audit_submit=lambda ev: submit(ev, cfg.get("agent_socket")), tag_store=tag_store,
              roles=roles, readers=readers,
              full_access=FullAccessRegistry(cfg.get("full_access_file", "/var/lib/nullaudit/api/full-access.json")))
    host, port = cfg.get("listen", "127.0.0.1:8791").rsplit(":", 1)
    if host not in ("127.0.0.1", "::1", "localhost"):
        raise SystemExit("the audit API listens on loopback only; expose it through the Nullink gate")
    srv = ThreadingHTTPServer((host, int(port)), make_handler(api))
    srv.serve_forever()


if __name__ == "__main__":  # pragma: no cover
    main()
