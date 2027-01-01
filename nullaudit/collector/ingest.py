"""Collector core: verify a batch from one server and append it to the central chain.

Checks, in order (RA-1 2.3): server enrolled -> peer IP bound to that server -> batch signature
-> each entry: canonical JCS, hash, server fields, contiguity, prev_hash link, entry signature
-> duplicates (idempotent) / forks / gaps -> collector-side secret scan (tag, never rewrite)
-> one INSERT transaction under the chain lock.
"""
from __future__ import annotations

import json
import logging
import threading
import time
from datetime import datetime, timezone

from nullaudit import chain, keys
from nullaudit.canon import is_canonical
from nullaudit.collector import breaks
from nullaudit.collector.store import project
from nullaudit.collector.tags import auto_tags
from nullaudit.event import Roles
from nullaudit.redact import Redactor

log = logging.getLogger("nullaudit.collector")
# The agent retries a refused batch forever; record the same broken chain once per hour, not per retry.
_MISMATCH_EVENT_SEC = 3600.0


class IngestError(Exception):
    def __init__(self, status: int, error: str, **extra):
        super().__init__(error)
        self.status = status
        self.body = {"error": error, **extra}


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _parse_ts(s: str):
    try:
        return datetime.strptime(s, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


class Collector:
    def __init__(self, store, roles: Roles | None = None, max_batch: int = 500, alert=None):
        self.store = store
        self.roles = roles or Roles()
        self.max_batch = max_batch
        self.scanner = Redactor()
        self.alert = alert or (lambda kind, info: None)
        # Re-entrant: recording an acknowledged chain break ships the collector's own chain
        # (LocalTransport -> ingest_batch) while a server's batch is being checked.
        self._lock = threading.RLock()
        self._mismatch_at: dict[str, float] = {}
        self.internal = None  # an Agent for the collector's own chain (set by service.py)
        self.break_auth_dir: str | None = None  # root-owned chain-break authorizations (service.py)
        self.break_auth_owner_uid = 0
        self.break_auth_trusted_from = "/"

    @property
    def collector_id(self) -> str:
        return getattr(self.internal, "server_id", None) or breaks.DEFAULT_COLLECTOR_ID

    # ---- auth ----
    def authenticate(self, server_id: str, peer_ip: str, sig_hex: str, sent_at: str, first_seq: int,
                     body: bytes) -> dict:
        srv = self.store.get_server(server_id)
        if not srv:
            raise IngestError(403, "unknown_server")
        allowed = srv.get("allowed_ips") or []
        if allowed and peer_ip not in allowed:
            raise IngestError(403, "peer_not_bound", peer=peer_ip)
        try:
            sig = bytes.fromhex(sig_hex or "")
        except ValueError:
            raise IngestError(401, "bad_signature")
        if not keys.verify(srv["agent_pubkey"], sig, chain.batch_message(server_id, first_seq, body, sent_at or "")):
            raise IngestError(401, "bad_signature")
        sent = _parse_ts(sent_at)
        if sent is None or abs((datetime.now(timezone.utc) - sent).total_seconds()) > 900:
            raise IngestError(401, "stale_or_bad_sent_at")
        return srv

    def state(self, server_id: str) -> dict:
        seq, h = self.store.server_head(server_id)
        cseq, ch = self.store.central_head()
        return {"server_id": server_id, "expected_next_seq": seq + 1, "head_hash": h.hex(),
                "last_central_seq": cseq, "central_head": ch.hex()}

    # ---- batch ----
    def ingest_batch(self, srv: dict, first_seq: int, entries: list[dict], sent_at: str | None = None) -> dict:
        server_id = srv["server_id"]
        if not isinstance(entries, list) or not entries:
            raise IngestError(400, "empty_batch")
        if len(entries) > self.max_batch:
            raise IngestError(413, "batch_too_large")
        parsed = []
        expect_seq = first_seq
        for e in entries:
            canonical = e.get("canonical")
            if not isinstance(canonical, str) or not is_canonical(canonical):
                raise IngestError(400, "not_canonical", seq=expect_seq)
            core = json.loads(canonical)
            h = chain.entry_hash(canonical)
            if h.hex() != e.get("entry_hash"):
                raise IngestError(400, "hash_mismatch", seq=expect_seq)
            if core.get("server_id") != server_id or core.get("server_seq") != expect_seq:
                raise IngestError(400, "server_fields_mismatch", seq=expect_seq)
            if core.get("prev_hash") != e.get("prev_hash"):
                raise IngestError(400, "prev_field_mismatch", seq=expect_seq)
            try:
                sig = bytes.fromhex(e.get("source_sig") or "")
            except ValueError:
                sig = b""
            if not keys.verify(srv["agent_pubkey"], sig, h):
                raise IngestError(401, "bad_entry_signature", seq=expect_seq)
            if core.get("action") == breaks.BREAK_ACTION and server_id != breaks.DEFAULT_COLLECTOR_ID:
                raise IngestError(400, "reserved_action", seq=expect_seq)
            if (core.get("host") or {}).get("server_id") not in (None, server_id):
                raise IngestError(400, "host_mismatch", seq=expect_seq)
            parsed.append((expect_seq, canonical, core, h, bytes.fromhex(core["prev_hash"]), sig))
            expect_seq += 1
        last_seq = expect_seq - 1
        with self._lock:
            head_seq, head_hash = self.store.server_head(server_id)
            if first_seq > head_seq + 1:
                raise IngestError(409, "gap", expected_next_seq=head_seq + 1)
            # Overlap with stored rows: exact duplicates are fine (idempotent PUT); a different hash is a fork.
            if first_seq <= head_seq:
                stored = self.store.entry_hashes(server_id, first_seq, min(last_seq, head_seq))
                for seq, _c, _core, h, _p, _s in parsed:
                    if seq <= head_seq and stored.get(seq) != h:
                        self._internal_event("integrity.fork_detected", server_id,
                                             f"Server {server_id} sent a different entry for seq {seq} than the one stored.",
                                             {"seq_from": seq}, ["tamper-suspected", "fork"])
                        self.store.update_status(server_id, state="fork", note=f"fork at {seq}")
                        self.alert("fork", {"server_id": server_id, "seq": seq})
                        raise IngestError(409, "fork", seq=seq, expected_next_seq=head_seq + 1)
            new = [p for p in parsed if p[0] > head_seq]
            if new and new[0][4] != head_hash:
                if not self._acknowledged_break(server_id, new[0][0], head_hash, new[0][4], new[0][3]):
                    self._report_prev_mismatch(server_id, new[0][0], head_hash, new[0][4])
                    raise IngestError(409, "prev_hash_mismatch", expected_next_seq=head_seq + 1)
            for i in range(1, len(new)):
                if new[i][4] != new[i - 1][3]:
                    if not self._acknowledged_break(server_id, new[i][0], new[i - 1][3], new[i][4], new[i][3]):
                        raise IngestError(400, "broken_link_in_batch", seq=new[i][0])
            ts_received = _now()
            rows = []
            skew = None
            sent = _parse_ts(sent_at) if sent_at else None
            if sent:
                skew = int((datetime.now(timezone.utc) - sent).total_seconds() * 1000)
            for seq, canonical, core, h, prev, sig in new:
                row = project(core, integrity="chained", ts_received=ts_received)
                row.update(canonical=canonical, entry_hash=h, prev_hash=prev, source_sig=sig, clock_skew_ms=skew)
                rows.append(row)
            res = {"central_seq_from": None, "central_seq_to": None,
                   "central_head": self.store.central_head()[1].hex()}
            if rows:
                res = self.store.append(rows, ts_received, tagger=self._tagger)
                self._after_insert(server_id, rows, last_seq)
        return {"acked_through_seq": last_seq, **res, "duplicates": len(parsed) - len(new)}

    # ---- acknowledged chain breaks (explicit, one-shot; see collector/breaks.py) ----
    def _acknowledged_break(self, server_id: str, seq: int, expected: bytes, actual: bytes, entry: bytes) -> bool:
        """True only when this exact break is (or, with a valid root authorization, has just been)
        recorded as a signed, chained integrity.chain_break event in the collector's own chain.

        Only the primary collector chain ("collector") records acknowledgments; the DB guard trusts
        no other. Crash-safe: an acknowledgment that is already in the internal spool (written
        but not yet shipped) is shipped, never written twice. Concurrent batches serialize on
        self._lock; a second collector process is stopped by the DB guard (one ack per server/seq)."""
        cid = self.collector_id
        if cid != breaks.DEFAULT_COLLECTOR_ID or server_id == cid or self.internal is None:
            return False
        pub = self.internal.key.public_bytes

        def recorded():
            return breaks.recorded_breaks(self.store.chain_break_rows(cid), cid, pub)
        recs = recorded()
        for b in recs:
            if b["server_id"] == server_id and b["seq"] == int(seq):
                return breaks.matches(b, server_id, seq, expected, actual, entry)
        auth = breaks.load_authorization(self.break_auth_dir, server_id, seq, owner_uid=self.break_auth_owner_uid,
                                         trusted_from=self.break_auth_trusted_from)
        if auth is None:
            return False
        if not breaks.matches(auth, server_id, seq, expected, actual, entry):
            log.warning("chain-break authorization for %s #%s does not match the break; refused", server_id, seq)
            return False
        if any(b.get("auth_id") == auth["auth_id"] for b in recs):
            log.warning("chain-break authorization %s was already used; refused", auth["auth_id"])
            return False
        queued = self._queued_ack(server_id, seq)
        if queued is not None and queued.get("auth_id") != auth["auth_id"]:
            log.warning("a different acknowledgment for %s #%s is already queued; refused", server_id, seq)
            return False
        if queued is None:
            details = breaks.break_details(auth)
            self.internal.submit({
                "action": breaks.BREAK_ACTION, "actor_id": breaks.BREAK_ACTOR, "actor_kind": "system",
                "identity_source": "agent", "category": "audit_meta", "result": "ok",
                "target_type": "server", "target": server_id,
                "summary": (f"Acknowledged chain break on {server_id} at seq {seq} (authorized by "
                            f"{details.get('authorized_by')}): {details['reason']}"),
                "details": details, "tags": ["chain-break", "acknowledged"]})
        try:
            self.internal.ship_once()
        except Exception as exc:
            log.error("could not record chain break for %s #%s: %s", server_id, seq, type(exc).__name__)
            return False
        return any(b.get("auth_id") == auth["auth_id"] and breaks.matches(b, server_id, seq, expected, actual, entry)
                   for b in recorded())

    def _queued_ack(self, server_id: str, seq: int) -> dict | None:
        """An integrity.chain_break for server_id/seq still pending in the collector's own spool."""
        for e in self.internal.spool.pending(1, limit=100000, max_bytes=1 << 30):
            if breaks.BREAK_ACTION not in e["canonical"]:
                continue
            core = json.loads(e["canonical"])
            d = core.get("details") or {}
            if core.get("action") == breaks.BREAK_ACTION and d.get("server_id") == server_id and d.get("seq") == int(seq):
                return d
        return None

    def _tagger(self, row: dict) -> list[str]:
        extra = []
        for text in (row.get("summary"), row.get("reason"), row.get("target"),
                     json.dumps(row.get("details") or {}, ensure_ascii=False)):
            if text and self.scanner.scan_text(str(text))[1]:
                extra.append("secret-suspected")
                break
        # Re-check the role claim against the collector's own registry (cannot rewrite; tag it).
        actor = row.get("actor_id")
        known = self.roles.actors.get(actor)
        if known and known.get("kind") != row.get("actor_kind") and row.get("actor_kind") != "unknown":
            extra.append("role-mismatch")
        if row.get("clock_skew_ms") is not None and abs(row["clock_skew_ms"]) > 60000:
            extra.append("clock-skew")
        return auto_tags(row, extra)

    def _after_insert(self, server_id: str, rows: list[dict], last_seq: int) -> None:
        fields = {"last_seen": rows[-1]["ts_received"], "last_server_seq": last_seq,
                  "last_entry_hash": rows[-1]["entry_hash"]}
        hb = [r for r in rows if r["action"] == "agent.heartbeat"]
        if hb:
            fields["last_heartbeat"] = hb[-1]["ts_received"]
            fields["state"] = "ok"
        self.store.update_status(server_id, **fields)
        host = rows[-1].get("host") or {}
        if host and host != self.store.last_server_fact(server_id):
            self.store.add_server_fact(server_id, host)
        if any("secret-suspected" in self._tagger(r) for r in rows):
            self.alert("secret-suspected", {"server_id": server_id})

    # ---- collector's own chained events ----
    def _report_prev_mismatch(self, server_id: str, seq: int, expected: bytes, actual: bytes) -> None:
        now = time.monotonic()
        last = self._mismatch_at.get(server_id)
        if last is not None and now - last < _MISMATCH_EVENT_SEC:
            return
        log.error("prev_hash_mismatch on %s at seq %s: nothing from this server is accepted until it is resolved",
                  server_id, seq)
        if server_id != getattr(self.internal, "server_id", None):  # its own broken chain cannot carry the report
            self._internal_event("integrity.prev_hash_mismatch", server_id,
                                 f"Server {server_id} sent seq {seq} that does not link to the stored entry before it.",
                                 {"seq_from": seq, "expected_prev_hash": expected.hex(), "actual_prev_hash": actual.hex()},
                                 ["tamper-suspected", "chain-mismatch"])
        self.alert("prev_hash_mismatch", {"server_id": server_id, "seq": seq})
        self._mismatch_at[server_id] = now

    def _internal_event(self, action: str, server_id: str, summary: str, details: dict, tags: list[str]) -> None:
        if self.internal is None:
            log.warning("%s on %s (no internal chain configured)", action, server_id)
            return
        self.internal.submit({"action": action, "actor_id": "system:collector", "actor_kind": "system",
                              "identity_source": "agent", "category": "audit_meta", "result": "failed",
                              "target_type": "server", "target": server_id, "summary": summary,
                              "details": details, "tags": tags})

    def check_silence(self, max_quiet_sec: int = 900) -> list[str]:
        """Flip servers with no heartbeat for max_quiet_sec to 'silent' and record it once."""
        flipped = []
        now = datetime.now(timezone.utc)
        for s in self.store.servers_overview():
            if s["server_id"] == getattr(self.internal, "server_id", None):
                continue
            hb = _parse_ts(s.get("last_heartbeat") or "") if s.get("last_heartbeat") else None
            quiet = hb is None or (now - hb).total_seconds() > max_quiet_sec
            if quiet and s.get("state") == "ok" and hb is not None:
                self.store.update_status(s["server_id"], state="silent", note="missed heartbeats")
                self._internal_event("server.silent", s["server_id"],
                                     f"No heartbeat from {s['server_id']} for over {max_quiet_sec // 60} minutes.",
                                     {"seconds": int((now - hb).total_seconds())}, ["silent"])
                self.alert("silent", {"server_id": s["server_id"]})
                flipped.append(s["server_id"])
        return flipped


class LocalTransport:
    """Lets an in-process Agent (the collector's own chain, tests) ship straight into a Collector."""

    def __init__(self, collector: Collector, server_id: str):
        self.collector = collector
        self.server_id = server_id

    def state(self) -> dict:
        return self.collector.state(self.server_id)

    def put_batch(self, first_seq: int, entries: list[dict]) -> dict:
        from nullaudit.agent.core import TransportError
        srv = self.collector.store.get_server(self.server_id)
        try:
            return self.collector.ingest_batch(srv, first_seq, entries, _now())
        except IngestError as e:
            raise TransportError(e.status, e.body)
