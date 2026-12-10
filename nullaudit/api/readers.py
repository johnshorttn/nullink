"""Bot read-access allowlist (John, 2026-12-09 8:41 PM ET: "B, with user management in the audit
system. Bots can be simple check boxes").

Default: NO bot may read the audit. John ticks a box per bot on the "Bot access" screen
(/admin/readers, administrator session only); the API enforces the list on EVERY bot read path
(events, cards, timelines, export, SSE stream, viewer files). Every change is written to the audit
log FIRST (who, which bot, old state, new state, when) and applied only if that write succeeded.

State lives in a small JSON file owned by the API's OS user (0600, atomic replace). It is only a
cache of the latest decision: the full history is in the hash-chained audit log
(`audit.readers.grant` / `audit.readers.revoke`). A missing or unreadable file means "nobody".
"""
from __future__ import annotations

import json
import os
import re
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._:@-]{0,62}$")
MAX_BOTS = 200


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class ReaderRegistry:
    def __init__(self, path: str | os.PathLike | None, known_bots=(), clock=_now):
        self.path = Path(path) if path else None
        self.known = {str(b).lower() for b in known_bots if NAME_RE.match(str(b).lower())}
        self.clock = clock
        self._lock = threading.Lock()
        self._mem: dict = {}  # used when path is None (tests / ephemeral)
        self._seen_write: dict = {}

    # ---- storage ----
    def _load(self) -> dict:
        if self.path is None:
            return self._mem
        try:
            data = json.loads(self.path.read_text())
            bots = data.get("bots")
            return bots if isinstance(bots, dict) else {}
        except (OSError, ValueError):
            return {}  # fail closed: nobody has access

    def _save(self, bots: dict) -> None:
        if self.path is None:
            self._mem = bots
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=str(self.path.parent), prefix=".readers-")
        try:
            with os.fdopen(fd, "w") as f:
                json.dump({"version": 1, "bots": bots}, f, sort_keys=True, indent=1)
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

    # ---- reads ----
    def is_allowed(self, bot: str) -> bool:
        with self._lock:
            rec = self._load().get((bot or "").lower())
        return bool(rec and rec.get("allowed") is True)

    def listing(self) -> list[dict]:
        with self._lock:
            bots = self._load()
        names = sorted(self.known | set(bots))
        out = []
        for n in names:
            r = bots.get(n) or {}
            out.append({"bot": n, "allowed": r.get("allowed") is True, "changed_by": r.get("changed_by"),
                        "changed_at": r.get("changed_at"), "last_denied_at": r.get("last_denied_at")})
        return out

    def is_known(self, bot: str) -> bool:
        with self._lock:
            return bot in self.known or bot in self._load()

    # ---- writes ----
    def note_denied(self, bot: str) -> None:
        """A bot that was refused shows up on the screen (unchecked) so John can tick it.
        Writes at most once a minute per bot; never grants anything."""
        bot = (bot or "").lower()
        if not NAME_RE.match(bot):
            return
        now = time.time()
        with self._lock:
            if now - self._seen_write.get(bot, 0) < 60:
                return
            self._seen_write[bot] = now
            bots = self._load()
            if bot not in bots and len(bots) >= MAX_BOTS:
                return
            rec = dict(bots.get(bot) or {"allowed": False})
            rec["last_denied_at"] = self.clock()
            bots[bot] = rec
            try:
                self._save(bots)
            except OSError:
                pass

    def set_allowed(self, bot: str, allowed: bool, by: str) -> dict:
        """Apply a decision. Returns {"old": bool, "new": bool, "changed": bool}."""
        bot = (bot or "").lower()
        with self._lock:
            bots = self._load()
            old = (bots.get(bot) or {}).get("allowed") is True
            if old == allowed:
                return {"old": old, "new": allowed, "changed": False}
            rec = dict(bots.get(bot) or {})
            rec.update({"allowed": allowed, "changed_by": by, "changed_at": self.clock()})
            bots[bot] = rec
            self._save(bots)
            return {"old": old, "new": allowed, "changed": True}
