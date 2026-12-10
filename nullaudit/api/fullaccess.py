"""Requests to see a FULL entry (John, 2026-12-09 8:45 PM ET: "a bot can request access to the full
entry. I'd approve the request").

Some entries (Caddy access-log requests whose query held a token/secret) carry an intact copy in a
restricted block. John sees it; bots only ever get the redacted copy. A bot with read access may ask
for one entry; only John (administrator session) approves or denies.

Scope and lifetime (decided here, stated in docs/NULLAUDIT.md):
  * a grant covers exactly ONE entry (bot + event id), never a search or a range;
  * default 60 minutes from approval (John may pick 5..1440); after that it expires on its own;
  * a pending request that nobody answers expires after 7 days;
  * pending, denied and expired requests reveal nothing.
State is a small 0600 JSON file (or memory in tests); the history of every request, approval,
denial, expiry and view is in the hash-chained audit log, written BEFORE the state changes.
"""
from __future__ import annotations

import json
import os
import secrets
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_MINUTES = 60
MIN_MINUTES, MAX_MINUTES = 5, 1440
PENDING_TTL = 7 * 86400
MAX_PENDING_PER_BOT = 20
MAX_RECORDS = 2000


def _iso(t: float) -> str:
    return datetime.fromtimestamp(t, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class FullAccessRegistry:
    def __init__(self, path: str | os.PathLike | None = None, clock=time.time):
        self.path = Path(path) if path else None
        self.clock = clock
        self._lock = threading.Lock()
        self._mem: dict = {}

    # ---- storage ----
    def _load(self) -> dict:
        if self.path is None:
            return self._mem
        try:
            recs = json.loads(self.path.read_text()).get("requests")
            return recs if isinstance(recs, dict) else {}
        except (OSError, ValueError):
            return {}  # fail closed: no grants

    def _save(self, recs: dict) -> None:
        if len(recs) > MAX_RECORDS:  # drop the oldest finished records, never a live one
            done = sorted((r["requested_at_ts"], k) for k, r in recs.items() if self._status(r) in ("denied", "expired"))
            for _, k in done[: len(recs) - MAX_RECORDS]:
                recs.pop(k, None)
        if self.path is None:
            self._mem = recs
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=str(self.path.parent), prefix=".fullaccess-")
        try:
            with os.fdopen(fd, "w") as f:
                json.dump({"version": 1, "requests": recs}, f, sort_keys=True, indent=1)
                f.flush()
                os.fsync(f.fileno())
            os.chmod(tmp, 0o600)
            os.replace(tmp, self.path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    def _status(self, r: dict) -> str:
        st = r.get("status")
        if st in ("pending", "approved") and self.clock() >= r.get("expires_at_ts", 0):
            return "expired"
        return st

    def _view(self, r: dict) -> dict:
        out = {k: v for k, v in r.items() if not k.endswith("_ts") and k != "expiry_logged"}
        out["status"] = self._status(r)
        return out

    # ---- bot side ----
    def request(self, bot: str, event_id: str, reason: str) -> tuple[dict, bool]:
        """Returns (record, created). Re-asking while a request is pending/approved returns that request."""
        now = self.clock()
        with self._lock:
            recs = self._load()
            for r in recs.values():
                if r["bot"] == bot and r["event_id"] == event_id and self._status(r) in ("pending", "approved"):
                    return self._view(r), False
            if sum(1 for r in recs.values() if r["bot"] == bot and self._status(r) == "pending") >= MAX_PENDING_PER_BOT:
                raise ValueError("too_many_pending")
            rid = "fr-" + secrets.token_hex(6)
            recs[rid] = {"id": rid, "bot": bot, "event_id": event_id, "reason": reason[:300], "status": "pending",
                         "requested_at": _iso(now), "requested_at_ts": now, "expires_at_ts": now + PENDING_TTL,
                         "expires_at": _iso(now + PENDING_TTL)}
            self._save(recs)
            return self._view(recs[rid]), True

    def valid_grant(self, bot: str, event_id: str) -> dict | None:
        with self._lock:
            for r in self._load().values():
                if r["bot"] == bot and r["event_id"] == event_id and r.get("status") == "approved" \
                        and self.clock() < r["expires_at_ts"]:
                    return self._view(r)
        return None

    def latest_status(self, bot: str, event_id: str) -> str:
        with self._lock:
            mine = [r for r in self._load().values() if r["bot"] == bot and r["event_id"] == event_id]
        if not mine:
            return "none"
        return self._status(max(mine, key=lambda r: r["requested_at_ts"]))

    def listing(self, bot: str | None = None) -> list[dict]:
        with self._lock:
            recs = list(self._load().values())
        if bot:
            recs = [r for r in recs if r["bot"] == bot]
        order = {"pending": 0, "approved": 1, "denied": 2, "expired": 3}
        out = [self._view(r) for r in recs]
        return sorted(out, key=lambda v: (order.get(v["status"], 9), v["requested_at"]), reverse=False)

    def get(self, rid: str) -> dict | None:
        with self._lock:
            r = self._load().get(rid)
            return self._view(r) if r else None

    # ---- John's side ----
    def decide(self, rid: str, approve: bool, by: str, minutes: int | None = None) -> dict | None:
        """Only a still-pending request can be decided. Returns the new record, or None."""
        now = self.clock()
        with self._lock:
            recs = self._load()
            r = recs.get(rid)
            if not r or self._status(r) != "pending":
                return None
            r["decided_by"], r["decided_at"] = by, _iso(now)
            if approve:
                m = max(MIN_MINUTES, min(int(minutes or DEFAULT_MINUTES), MAX_MINUTES))
                r.update(status="approved", minutes=m, expires_at_ts=now + m * 60, expires_at=_iso(now + m * 60))
            else:
                r["status"] = "denied"
            self._save(recs)
            return self._view(r)

    # ---- expiry bookkeeping (audit events are written by the API) ----
    def due_expiries(self) -> list[dict]:
        with self._lock:
            return [self._view(r) for r in self._load().values()
                    if self._status(r) == "expired" and not r.get("expiry_logged")]

    def mark_expiry_logged(self, rid: str) -> None:
        with self._lock:
            recs = self._load()
            if rid in recs:
                recs[rid]["expiry_logged"] = True
                recs[rid]["status"] = "expired" if recs[rid].get("status") in ("pending", "approved") else recs[rid]["status"]
                self._save(recs)
