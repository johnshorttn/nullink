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
import io
import json
import logging
import re
import threading
import time
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from nullaudit.collector.ingest import Collector, IngestError
from nullaudit.collector.store import StoreUnavailable, is_connection_error, is_query_failure

LOOP_INTERVAL = 2.0

MAX_BODY = 8 * 1024 * 1024
log = logging.getLogger("nullaudit.collector")
_STATE = re.compile(r"^/v1/servers/([a-z0-9][a-z0-9._-]{0,62})/state$")
_BATCH = re.compile(r"^/v1/servers/([a-z0-9][a-z0-9._-]{0,62})/batches/(\d{1,15})$")


def _gunzip(body: bytes, limit: int) -> bytes:
    """Expand at most limit bytes: a small body can otherwise unpack to gigabytes."""
    with gzip.GzipFile(fileobj=io.BytesIO(body)) as f:
        raw = f.read(limit + 1)
    if len(raw) > limit:
        raise IngestError(413, "too_large")
    return raw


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
            except Exception as exc:
                if _db_down(exc):
                    return self._unavailable(exc)
                if is_query_failure(exc):
                    return self._json(503, {"error": "store_busy"})
                raise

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
                raw = _gunzip(body, MAX_BODY * 4) if self.headers.get("Content-Encoding") == "gzip" else body
                entries = json.loads(raw).get("entries")
                res = collector.ingest_batch(srv, first_seq, entries, self.headers.get("X-Nullaudit-Sent-At"))
                return self._json(200, res)
            except IngestError as e:
                return self._json(e.status, e.body)
            except (ValueError, OSError, EOFError, zlib.error):
                return self._json(400, {"error": "bad_body"})
            except Exception as exc:  # never leak internals
                if _db_down(exc):
                    return self._unavailable(exc)
                log.error("ingest failed: %s", type(exc).__name__)
                if is_query_failure(exc):
                    return self._json(503, {"error": "store_busy"})
                return self._json(500, {"error": "internal"})

        def _unavailable(self, exc: BaseException):
            """Reconnect with backoff (no-op while waiting) and answer 503 instead of dropping the socket."""
            reconnect = getattr(collector.store, "reconnect", None)
            if reconnect is not None:
                try:
                    # StoreUnavailable means read()/write() already recorded this outage.
                    reconnect(None if isinstance(exc, StoreUnavailable) else exc)
                except Exception:
                    pass
            return self._json(503, {"error": "store_unavailable"})
    return H


def _db_down(exc: BaseException) -> bool:
    return isinstance(exc, StoreUnavailable) or is_connection_error(exc)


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
    agent.allow_reserved = True  # only the collector's own chain may write integrity.chain_break
    collector.internal = agent
    from nullaudit.collector.breaks import DEFAULT_AUTH_DIR
    collector.break_auth_dir = cfg.get("chain_break_auth_dir", DEFAULT_AUTH_DIR)
    return store, collector, agent


def run_collector_loop(store, collector, agent, cfg, cp_key, sinks, *, sleep=None, now=None, iterations=None) -> None:
    """One ship / silence / heartbeat / checkpoint pass, repeated.

    A dead Postgres connection is logged once by the store. This loop sleeps the backoff
    instead of writing the same error every two seconds, then resumes when the session is back.
    """
    from nullaudit.collector import checkpoint as cpm

    sleep = sleep or time.sleep
    now = now or time.time
    last_cp = last_hb = 0.0
    done = 0
    cp_cfg = cfg.get("checkpoint") or {}
    while iterations is None or done < iterations:
        done += 1
        delay = LOOP_INTERVAL
        try:
            agent.ship_once()
            collector.check_silence(int(cfg.get("silence_sec", 900)))
            if now() - last_hb > 300:
                agent.heartbeat()
                last_hb = now()
            if cp_key and now() - last_cp > int(cp_cfg.get("interval_sec", 900)):
                last_cp = now()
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
        except StoreUnavailable as exc:
            delay = max(float(exc.retry_after), 1.0)
        except Exception as exc:
            if _db_down(exc):
                delay = 1.0
                reconnect = getattr(store, "reconnect", None)
                if reconnect is not None:
                    try:
                        delay = max(float(reconnect(exc)), 1.0)
                    except Exception:
                        delay = 1.0
            else:
                log.error("collector loop: %s", type(exc).__name__)
        sleep(delay)


def main(argv=None) -> None:  # pragma: no cover - process wiring
    import hashlib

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
    run_collector_loop(store, collector, agent, cfg, cp_key, sinks)


if __name__ == "__main__":  # pragma: no cover
    main()
