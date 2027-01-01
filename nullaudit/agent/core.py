"""The per-server agent: submit -> normalize/redact -> spool -> ship to the collector."""
from __future__ import annotations

import gzip
import json
import logging
import random
import ssl
import threading
import time
import urllib.error
import urllib.request

from nullaudit import chain
from nullaudit.agent.spool import Spool
from nullaudit.event import Roles, normalize, now_utc
from nullaudit.hostinfo import host_envelope
from nullaudit.keys import SigningKey
from nullaudit.redact import Redactor

log = logging.getLogger("nullaudit.agent")
# A failed ship used to set last_error and stay silent. Warn, but not on every retry.
_SHIP_WARN_SEC = 60.0
# A broken source (for example a directory the agent cannot traverse) is polled every cycle.
_SOURCE_WARN_SEC = 600.0


class TransportError(Exception):
    def __init__(self, status: int, body: dict | None = None):
        super().__init__(f"collector answered {status}")
        self.status = status
        self.body = body or {}


class ReservedActionError(ValueError):
    """integrity.chain_break is written only by the collector's own chain."""


RESERVED_ACTIONS = frozenset({"integrity.chain_break"})


class HttpTransport:
    """PUT batches to the collector over the tailnet. Each batch is Ed25519-signed."""

    def __init__(self, base_url: str, server_id: str, key: SigningKey, timeout: float = 15,
                 cafile: str | None = None):
        self.base = base_url.rstrip("/")
        self.server_id = server_id
        self.key = key
        self.timeout = timeout
        self.ctx = ssl.create_default_context(cafile=cafile) if base_url.startswith("https") else None

    def _req(self, method: str, path: str, body: bytes | None = None, headers: dict | None = None):
        rq = urllib.request.Request(self.base + path, data=body, method=method, headers=headers or {})
        try:
            with urllib.request.urlopen(rq, timeout=self.timeout, context=self.ctx) as r:
                return r.status, json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            try:
                data = json.loads(e.read() or b"{}")
            except ValueError:
                data = {}
            return e.code, data

    def _signed_headers(self, first_seq: int, body: bytes) -> dict:
        sent = now_utc()
        sig = self.key.sign(chain.batch_message(self.server_id, first_seq, body, sent))
        return {"Content-Type": "application/json", "Content-Encoding": "gzip",
                "X-Nullaudit-Sent-At": sent, "X-Nullaudit-Signature": sig.hex()}

    def state(self) -> dict:
        body = b""
        st, data = self._req("GET", f"/v1/servers/{self.server_id}/state", None,
                             {k: v for k, v in self._signed_headers(0, body).items() if k.startswith("X-")})
        if st != 200:
            raise TransportError(st, data)
        return data

    def put_batch(self, first_seq: int, entries: list[dict]) -> dict:
        raw = json.dumps({"entries": entries}, separators=(",", ":")).encode()
        body = gzip.compress(raw)
        st, data = self._req("PUT", f"/v1/servers/{self.server_id}/batches/{first_seq}", body,
                             self._signed_headers(first_seq, body))
        if st != 200:
            raise TransportError(st, data)
        return data


class Agent:
    def __init__(self, cfg: dict, key: SigningKey, spool: Spool | None = None, transport=None,
                 roles: Roles | None = None, redactor: Redactor | None = None):
        self.cfg = cfg
        self.server_id = cfg["server_id"]
        self.key = key
        self.spool = spool or Spool(cfg.get("spool_path", "/var/lib/nullaudit-agent/spool.sqlite3"),
                                    self.server_id, key, int(cfg.get("spool_max_bytes", 256 * 1024 * 1024)))
        self.transport = transport
        self.roles = roles or Roles(cfg.get("roles"))
        hk = cfg.get("_hmac_key")
        self.redactor = redactor or Redactor(hmac_key=hk)
        self._stop = threading.Event()
        self.state = "ok"
        self.last_error: str | None = None
        self._now = time.monotonic
        self._warn_at: dict[str, float] = {}
        self._ship_down = False
        self.allow_reserved = False  # True only for the collector's internal chain (service.py)

    def _warn_limited(self, key: str, interval: float, message: str, *args) -> None:
        now = self._now()
        prev = self._warn_at.get(key)
        if prev is not None and now - prev < interval:
            return
        self._warn_at[key] = now
        log.warning(message, *args)

    def _ship_error(self, exc: BaseException) -> str:
        if isinstance(exc, TransportError):
            return f"HTTP {exc.status}"
        return type(exc).__name__

    def host(self) -> dict:
        return host_envelope(self.cfg)

    # ---- intake ----
    def submit(self, ev: dict, submitter_uid: int | None = None) -> dict | None:
        ev = dict(ev)
        if submitter_uid is not None:
            ev.setdefault("details", {})
            ev["details"] = dict(ev["details"] or {}, uid=submitter_uid)
            if not ev.get("identity_source"):
                ev["identity_source"] = "os_user"
                ev["identity_ref"] = str(submitter_uid)
        core = normalize(ev, self.redactor, self.roles)
        # Check what will be spooled, not the raw input: normalize() can turn "integrity.chain break" into a
        # reserved action, and the collector would then refuse that immutable entry (and all after it) forever.
        if not self.allow_reserved and core["action"] in RESERVED_ACTIONS:
            raise ReservedActionError(f"{core['action']} is reserved for the collector")
        return self.spool.append(core, self.host())

    def heartbeat(self) -> dict | None:
        st = self.spool.state()
        return self.submit({"action": "agent.heartbeat", "actor_id": "system:agent", "actor_kind": "system",
                            "identity_source": "agent", "category": "health", "result": "info",
                            "summary": f"Agent on {self.server_id} is alive; {st['pending']} entries waiting to ship.",
                            "details": {"spool_depth": st["pending"], "acked_through": st["last_acked_seq"],
                                        "central_head": st.get("last_ack_central_head") or "",
                                        "agent_version": self.host().get("agent_version")}})

    # ---- shipping ----
    def ship_once(self, max_batches: int = 20) -> dict:
        """Push pending entries. Idempotent: safe to call after any crash or lost ack."""
        if not self.transport:
            return {"shipped": 0, "state": "no-transport"}
        shipped = 0
        state = self.transport.state()
        expected = int(state.get("expected_next_seq", 1))
        local_last, _ = self.spool.head()
        acked = self.spool.last_acked()
        if expected - 1 > local_last:
            self.state = "fork"
            self.last_error = f"collector has seq {expected - 1} but this spool only reached {local_last}"
            return {"shipped": 0, "state": "fork"}
        if expected - 1 < acked:
            # The collector forgot entries it once acknowledged (restore from an old backup).
            self.state = "rollback"
            self.last_error = f"collector expects {expected} but acked through {acked}"
            self.submit({"action": "integrity.rollback_detected", "actor_id": "system:agent",
                         "actor_kind": "system", "identity_source": "agent", "result": "failed",
                         "category": "audit_meta",
                         "summary": "The collector asked for entries it had already acknowledged (possible restore or tamper).",
                         "details": {"seq_from": expected, "seq_to": acked}, "tags": ["tamper-suspected"]})
        elif expected - 1 > acked:
            self.spool.mark_acked(expected - 1, None, state.get("head_hash"))
        for _ in range(max_batches):
            batch = self.spool.pending(expected)
            if not batch:
                break
            try:
                res = self.transport.put_batch(expected, batch)
            except TransportError as e:
                if e.status == 409:
                    self.state = e.body.get("error", "conflict")
                    self.last_error = json.dumps(e.body)[:300]
                    if e.body.get("expected_next_seq"):
                        expected = int(e.body["expected_next_seq"])
                        if e.body.get("error") == "gap":
                            continue
                    break
                raise
            through = int(res["acked_through_seq"])
            self.spool.mark_acked(through, res.get("central_seq_to"), res.get("central_head"))
            shipped += through - expected + 1
            expected = through + 1
            self.state = "ok"
        return {"shipped": shipped, "state": self.state}

    def run_forever(self, sources: list | None = None, ship_interval: float = 2.0,
                    heartbeat_sec: float = 300.0) -> None:
        sources = sources or []
        last_hb = 0.0
        backoff = ship_interval
        while not self._stop.is_set():
            for src in sources:
                name = getattr(src, "name", src)
                try:
                    for ev in src.poll():
                        self.submit(ev)
                except Exception as exc:  # a broken source must never stop the others
                    self._warn_limited(f"source:{name}", _SOURCE_WARN_SEC,
                                       "source %s failed: %s", name, type(exc).__name__)
            if time.time() - last_hb >= heartbeat_sec:
                self.heartbeat()
                last_hb = time.time()
            try:
                self.ship_once()
                if self._ship_down:
                    log.info("ship recovered")
                    self._ship_down = False
                    self.last_error = None
                    self._warn_at.pop("ship", None)
                backoff = ship_interval
            except Exception as exc:
                detail = self._ship_error(exc)
                self.last_error = detail
                self._ship_down = True
                self._warn_limited("ship", _SHIP_WARN_SEC, "ship failed: %s", detail)
                backoff = min(backoff * 2, 300.0)
            self.spool.prune_acked()
            self._stop.wait(backoff + random.uniform(0, 0.5))

    def stop(self) -> None:
        self._stop.set()
