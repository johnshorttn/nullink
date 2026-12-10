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
  /servers  /tags  /integrity  /export?format=ndjson|csv (+same filters)
  /stream   SSE; id = ingest_seq; resumes with Last-Event-ID or ?since=
  POST /events/{event_id}/tags {"tag": "..."}     DELETE /events/{event_id}/tags/{tag}   (John only)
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
from nullaudit.api.cards import card, et_day_range, integrity_of
from nullaudit.collector.store import TAG_RE

log = logging.getLogger("nullaudit.api")
STATIC = Path(__file__).resolve().parent / "static"
FILTER_KEYS = ("q", "actor", "server", "action", "action_prefix", "result", "job_id", "project", "source",
               "actor_kind", "integrity", "session_id")


class Api:
    def __init__(self, store, gate_secret: str | None = None, reader_tokens: dict | None = None,
                 audit_submit=None, tag_store=None, roles=None, require_read_audit_kinds=("editor",),
                 stream_max_sec: int = 1800, keepalive_sec: float = 25.0):
        self.store = store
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
        """Log a read as an audit event. Identical reads within 60 s are logged once."""
        key = (who["actor"], what, json.dumps(params, sort_keys=True))
        now = time.time()
        with self._rlock:
            if now - self._recent.get(key, 0) < 60:
                return True
            self._recent[key] = now
            if len(self._recent) > 5000:
                self._recent = {k: v for k, v in self._recent.items() if now - v < 60}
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
            f = {**f, "exclude_action_prefix": "audit.read"}  # read-audit rows are hidden unless asked for
        res = self.store.query(f, limit=int((qs.get("limit") or ["50"])[0] or 50),
                               cursor=(qs.get("cursor") or [None])[0], direction=(qs.get("dir") or ["desc"])[0])
        view = (qs.get("view") or ["cards"])[0]
        if view == "rows":
            items = [{k: v for k, v in r.items() if k not in ("canonical", "central_meta") and not isinstance(v, bytes)}
                     for r in res["items"]]
        else:
            items = [card(r, full=(qs.get("full") or ["1"])[0] == "1") for r in res["items"]]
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
        c = card(e, full=True, integrity=integrity_of(e, prev))
        return c

    def integrity(self, recent: int = 2000) -> dict:
        head, h = self.store.central_head()
        rows = self.store.chain_rows(max(1, head - recent + 1), head)
        start_prev = rows[0]["central_prev_hash"] if rows else None
        res = chain.verify_central_chain(rows, start_prev=start_prev, start_seq=rows[0]["ingest_seq"] if rows else 1)
        cp = self.store.latest_checkpoint()
        if cp:
            cp = {"checkpoint_id": cp["checkpoint_id"], "created_at": cp["created_at"], "central_seq": cp["central_seq"],
                  "central_hash": bytes(cp["central_hash"]).hex(), "key_id": cp["key_id"], "witnesses": cp["witnesses"]}
        return {"central_seq": head, "central_head": h.hex(), "recent_check": res, "latest_checkpoint": cp,
                "servers": self.store.servers_overview()}

    def export(self, f: dict, fmt: str) -> tuple[bytes, str]:
        rows, cur = [], None
        while len(rows) < 20000:
            res = self.store.query(f, limit=200, cursor=cur, direction="asc")
            rows.extend(res["items"])
            cur = res["next_cursor"]
            if not cur:
                break
        bad = [r["ingest_seq"] for r in rows if chain.entry_hash(r["canonical"]) != bytes(r["entry_hash"])]
        verify = "chain ok" if not bad else f"chain broken at seq {bad[0]}"
        if fmt == "csv":
            buf = io.StringIO()
            w = csv.writer(buf)
            cols = ["ingest_seq", "ts_utc", "server_id", "actor_id", "actor_kind", "action", "target", "result",
                    "job_id", "summary", "integrity", "event_id"]
            w.writerow(cols)
            for r in rows:
                w.writerow([r.get(c) for c in cols])
            w.writerow([f"# {verify}"])
            return buf.getvalue().encode(), "text/csv; charset=utf-8"
        lines = [r["canonical"] for r in rows] + [json.dumps({"verification": verify, "count": len(rows)})]
        return ("\n".join(lines) + "\n").encode(), "application/x-ndjson"


def make_handler(api: Api):
    class H(BaseHTTPRequestHandler):
        server_version = "nullaudit-api"
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            pass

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
            return who

        def do_GET(self):
            u = urllib.parse.urlsplit(self.path)
            path, qs = u.path, urllib.parse.parse_qs(u.query)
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
                    c = api.one_event(m.group(1))
                    return self._json(200, c) if c else self._json(404, {"error": "not_found"})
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
                    body, ctype = api.export(f, "csv" if fmt == "csv" else "ndjson")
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
            api.record_read(who, "stream", {"since": last})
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
                    for r in rows:
                        last = r["ingest_seq"]
                        if not include_reads and str(r["action"]).startswith("audit.read"):
                            continue  # prevents read->event->read loops
                        payload = json.dumps({"ingest_seq": r["ingest_seq"], "event_id": r["event_id"],
                                              "server": r["server_id"], "actor": r["actor_id"], "action": r["action"],
                                              "summary": r["summary"], "ts_utc": r["ts_utc"], "result": r["result"]},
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

        def do_POST(self):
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


def main(argv=None) -> None:  # pragma: no cover - process wiring
    from nullaudit.client import submit
    from nullaudit.collector.store import PostgresStore, SQLiteStore
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", required=True)
    a = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO)
    cfg = json.loads(Path(a.config).read_text())
    st = cfg["store"]
    store = PostgresStore(Path(st["reader_dsn_file"]).read_text().strip()) if st["type"] == "postgres" else SQLiteStore(st["path"])
    tag_store = None
    if st.get("viewer_dsn_file"):
        tag_store = PostgresStore(Path(st["viewer_dsn_file"]).read_text().strip())
    gate = Path(cfg["gate_secret_file"]).read_text().strip() if cfg.get("gate_secret_file") else None
    tokens = json.loads(Path(cfg["reader_tokens_file"]).read_text()) if cfg.get("reader_tokens_file") else {}
    api = Api(store, gate, tokens, audit_submit=lambda ev: submit(ev, cfg.get("agent_socket")), tag_store=tag_store)
    host, port = cfg.get("listen", "127.0.0.1:8791").rsplit(":", 1)
    if host not in ("127.0.0.1", "::1", "localhost"):
        raise SystemExit("the audit API listens on loopback only; expose it through the Nullink gate")
    srv = ThreadingHTTPServer((host, int(port)), make_handler(api))
    srv.serve_forever()


if __name__ == "__main__":  # pragma: no cover
    main()
