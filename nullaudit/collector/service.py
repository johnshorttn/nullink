"""Collector HTTP service (main VPS, Tailscale interface only).

  GET /v1/servers/{id}/state                 -> {expected_next_seq, head_hash, ...}
  PUT /v1/servers/{id}/batches/{first_seq}   -> 200 {acked_through_seq, ...} | 409 gap/fork
  GET /healthz

Run: python3 -m nullaudit.collector.service --config /etc/nullaudit/collector.json
Not started by any deploy; see docs/NULLAUDIT.md.
"""
from __future__ import annotations

import argparse
import gzip
import json
import logging
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from nullaudit.collector.ingest import Collector, IngestError

MAX_BODY = 8 * 1024 * 1024
log = logging.getLogger("nullaudit.collector")
_STATE = re.compile(r"^/v1/servers/([a-z0-9][a-z0-9._-]{0,62})/state$")
_BATCH = re.compile(r"^/v1/servers/([a-z0-9][a-z0-9._-]{0,62})/batches/(\d{1,15})$")


def make_handler(collector: Collector):
    class H(BaseHTTPRequestHandler):
        server_version = "nullaudit-collector"

        def log_message(self, fmt, *args):  # no request lines with paths in journald
            pass

        def _json(self, status: int, obj: dict) -> None:
            data = json.dumps(obj).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            if self.path == "/healthz":
                return self._json(200, {"ok": True})
            m = _STATE.match(self.path)
            if not m:
                return self._json(404, {"error": "not_found"})
            try:
                collector.authenticate(m.group(1), self.client_address[0], self.headers.get("X-Nullaudit-Signature", ""),
                                       self.headers.get("X-Nullaudit-Sent-At", ""), 0, b"")
                return self._json(200, collector.state(m.group(1)))
            except IngestError as e:
                return self._json(e.status, e.body)

        def do_PUT(self):
            m = _BATCH.match(self.path)
            if not m:
                return self._json(404, {"error": "not_found"})
            n = int(self.headers.get("Content-Length") or 0)
            if n <= 0 or n > MAX_BODY:
                return self._json(413, {"error": "bad_length"})
            body = self.rfile.read(n)
            server_id, first_seq = m.group(1), int(m.group(2))
            try:
                srv = collector.authenticate(server_id, self.client_address[0],
                                             self.headers.get("X-Nullaudit-Signature", ""),
                                             self.headers.get("X-Nullaudit-Sent-At", ""), first_seq, body)
                raw = gzip.decompress(body) if self.headers.get("Content-Encoding") == "gzip" else body
                if len(raw) > MAX_BODY * 4:
                    raise IngestError(413, "too_large")
                entries = json.loads(raw).get("entries")
                res = collector.ingest_batch(srv, first_seq, entries, self.headers.get("X-Nullaudit-Sent-At"))
                return self._json(200, res)
            except IngestError as e:
                return self._json(e.status, e.body)
            except (ValueError, OSError):
                return self._json(400, {"error": "bad_body"})
            except Exception as exc:  # never leak internals
                log.error("ingest failed: %s", type(exc).__name__)
                return self._json(500, {"error": "internal"})
    return H


def serve(collector: Collector, host: str, port: int) -> ThreadingHTTPServer:
    srv = ThreadingHTTPServer((host, port), make_handler(collector))
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def build_from_config(cfg: dict):
    from nullaudit.agent.core import Agent
    from nullaudit.agent.spool import Spool
    from nullaudit.collector.ingest import LocalTransport
    from nullaudit.collector.store import PostgresStore, SQLiteStore
    from nullaudit.event import Roles
    from nullaudit.keys import SigningKey

    st = cfg["store"]
    if st["type"] == "postgres":
        dsn = Path(st["dsn_file"]).read_text().strip()
        store = PostgresStore(dsn)
    else:
        store = SQLiteStore(st["path"])
    roles = Roles(json.loads(Path(cfg["roles_file"]).read_text())) if cfg.get("roles_file") else Roles()
    collector = Collector(store, roles)
    icfg = cfg["internal"]
    ikey = SigningKey.load(icfg["key_file"])
    agent = Agent({"server_id": icfg["server_id"], **(cfg.get("host") or {})}, ikey,
                  spool=Spool(icfg["spool_path"], icfg["server_id"], ikey),
                  transport=LocalTransport(collector, icfg["server_id"]), roles=roles)
    collector.internal = agent
    return store, collector, agent


def main(argv=None) -> None:  # pragma: no cover - process wiring
    import hashlib
    import time

    from nullaudit.collector import checkpoint as cpm
    from nullaudit.keys import SigningKey

    ap = argparse.ArgumentParser()
    ap.add_argument("--config", required=True)
    a = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s %(message)s")
    cfg = json.loads(Path(a.config).read_text())
    store, collector, agent = build_from_config(cfg)
    if cfg.get("roles_file"):
        digest = hashlib.sha256(Path(cfg["roles_file"]).read_bytes()).hexdigest()
        agent.submit({"action": "config.roles_loaded", "actor_id": "system:collector", "actor_kind": "system",
                      "identity_source": "agent", "category": "config", "result": "info",
                      "summary": "Collector started and loaded the role registry (John = administrator, bots = editors).",
                      "details": {"sha": digest}})
    host, port = cfg.get("listen", "127.0.0.1:8790").rsplit(":", 1)
    serve(collector, host, int(port))
    cp_cfg = cfg.get("checkpoint") or {}
    cp_key = SigningKey.load(cp_cfg["key_file"]) if cp_cfg.get("key_file") else None
    sinks = cpm.build_sinks(cp_cfg.get("sinks") or [{"type": "local", "path": "/var/lib/nullaudit/checkpoints"}])
    last_cp = last_hb = 0.0
    while True:
        try:
            agent.ship_once()
            collector.check_silence(int(cfg.get("silence_sec", 900)))
            if time.time() - last_hb > 300:
                agent.heartbeat()
                last_hb = time.time()
            if cp_key and time.time() - last_cp > int(cp_cfg.get("interval_sec", 900)):
                last_cp = time.time()
                cp = cpm.make_checkpoint(store, cp_key, cp_cfg.get("key_id", "checkpoint-1"))
                if cp:
                    res = cpm.publish(store, cp, sinks, on_error=lambda w, err: agent.submit({
                        "action": "integrity.witness_failed", "actor_id": "system:collector",
                        "actor_kind": "system", "identity_source": "agent", "result": "failed",
                        "category": "audit_meta", "target": w, "summary": f"Checkpoint copy to {w} failed.",
                        "details": {"err": err}}))
                    agent.submit({"action": "integrity.checkpoint", "actor_id": "system:collector",
                                  "actor_kind": "system", "identity_source": "agent", "result": "ok",
                                  "category": "audit_meta",
                                  "summary": f"Signed checkpoint at central seq {cp['central_seq']}.",
                                  "details": {"checkpoint": cp["central_hash"], "witness": res,
                                              "server_heads": cp["server_heads"]}})
        except Exception as exc:
            log.error("collector loop: %s", type(exc).__name__)
        time.sleep(2)


if __name__ == "__main__":  # pragma: no cover
    main()
