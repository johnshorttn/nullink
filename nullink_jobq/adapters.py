"""Real wake adapters for the live queue. A wake is content-free (delivery id, job id, kind, epoch);
the recipient must then authenticate with its own Ed25519 key to see or take anything.

  local_agent          push over a subscriber connection that a bot's own adapter process opened
                       with a signed inbox.subscribe (Codex adapter, council seat adapters)
  slack_nullink_wake   Morc: write a content-free flag that nullink-inbox-wake.service turns into the
                       existing Slack #general "nullink-inbox ... flags=jobq" post (webhook stays with
                       the morc user; this service never sees it)
  nullink_council_post Jinx: a content-free line in the Nullink "council" room through the existing
                       localhost-only /api/admin/a2a-post endpoint
ChatGPT event triggers cannot be started from here (OpenAI's triggers are Gmail, Slack and GitHub only);
the hourly fallback digest and inbox pull cover anyone a wake does not reach.
"""
from __future__ import annotations

import json
import os
import threading
import time
import urllib.request

from .wake import CATALOG, PARTIAL, VERIFIED, SendResult, WakeAdapter

CATALOG.setdefault("local_agent", dict(
    verification=VERIFIED,
    evidence="Push over a connection the bot's own adapter opened with a signed inbox.subscribe. Exercised by the live "
             "end-to-end and failover tests at go-live (2026-12-12)."))
CATALOG.setdefault("slack_nullink_wake", dict(
    verification=PARTIAL,
    evidence="Writes /var/lib/nullink-jobq/wake/morc.pending; nullink-inbox-wake.service (live since 2026-10-08) turns new "
             "flag bytes into its usual content-free Slack nullink-inbox post. Flag write tested; the Slack post itself was "
             "not triggered at go-live to avoid a test post in #general."))
CATALOG.setdefault("nullink_council_post", dict(
    verification=PARTIAL,
    evidence="Posts a content-free line into the Nullink council room via localhost /api/admin/a2a-post. Jinx reads the "
             "council room; whether that wakes Jinx promptly depends on Jinx's own Nullink polling."))


class Subscribers:
    """Live subscriber connections, one or more per principal (most recent first)."""

    def __init__(self):
        self._lock = threading.Lock()
        self._subs = {}

    def add(self, principal, conn):
        with self._lock:
            self._subs.setdefault(principal, []).insert(0, conn)

    def remove(self, principal, conn):
        with self._lock:
            lst = self._subs.get(principal, [])
            if conn in lst:
                lst.remove(conn)

    def get(self, principal):
        with self._lock:
            return list(self._subs.get(principal, []))

    def count(self):
        with self._lock:
            return {k: len(v) for k, v in self._subs.items() if v}

    def push(self, principal, obj) -> bool:
        line = (json.dumps(obj, separators=(",", ":")) + "\n").encode()
        for conn in self.get(principal):
            try:
                conn.settimeout(3)
                conn.sendall(line)
                return True
            except OSError:
                self.remove(principal, conn)
        return False


class LocalAgentAdapter(WakeAdapter):
    name = "local_agent"

    def __init__(self, subs: Subscribers):
        self.subs = subs
        self.verification = CATALOG["local_agent"]["verification"]
        self.evidence = CATALOG["local_agent"]["evidence"]

    def send(self, msg):
        ok = self.subs.push(msg.recipient, {"wake": {"delivery_id": msg.delivery_id, "job_id": msg.job_id,
                                                     "kind": msg.kind, "epoch": msg.epoch}})
        return SendResult(ok, "pushed" if ok else "", "" if ok else "no_subscriber")


class SlackFlagAdapter(WakeAdapter):
    name = "slack_nullink_wake"

    def __init__(self, wake_dir):
        self.dir = wake_dir
        self.verification = CATALOG[self.name]["verification"]
        self.evidence = CATALOG[self.name]["evidence"]

    def send(self, msg):
        if msg.recipient != "morc":
            return SendResult(False, error="morc_only")
        try:
            os.makedirs(self.dir, mode=0o755, exist_ok=True)
            path = os.path.join(self.dir, "morc.pending")
            tmp = path + ".tmp"
            with open(tmp, "w") as f:   # content-free: ids only, newest wake wins
                f.write(json.dumps({"delivery_id": msg.delivery_id, "job_id": msg.job_id, "kind": msg.kind,
                                    "at": int(time.time())}) + "\n")
            os.chmod(tmp, 0o644)
            os.replace(tmp, path)
            return SendResult(True, "flag")
        except OSError as e:
            return SendResult(False, error=type(e).__name__)


class CouncilPostAdapter(WakeAdapter):
    name = "nullink_council_post"

    def __init__(self, base_url="http://127.0.0.1:8766", opener=None):
        if not base_url.startswith(("http://127.0.0.1", "http://localhost")):
            raise ValueError("council post must be loopback")
        self.url = base_url.rstrip("/") + "/api/admin/a2a-post"
        self.opener = opener or urllib.request.urlopen
        self.verification = CATALOG[self.name]["verification"]
        self.evidence = CATALOG[self.name]["evidence"]

    def send(self, msg):
        text = (f"jobq wake for {msg.recipient}: {msg.kind} delivery {msg.delivery_id}, job {msg.job_id}. "
                f"Pull and acknowledge with: nullink-jobq inbox (signed with your own key).")
        body = json.dumps({"agent": "nullink-jobq", "text": text}).encode()
        req = urllib.request.Request(self.url, data=body, method="POST", headers={"Content-Type": "application/json"})
        try:
            with self.opener(req, timeout=5) as r:
                return SendResult(200 <= r.status < 300, "council", "" if r.status < 300 else f"http_{r.status}")
        except Exception as e:
            return SendResult(False, error=type(e).__name__)
