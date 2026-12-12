import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from nullink_jobq import *                      # noqa
from nullink_jobq.util import sha               # noqa

P = "nbis"


def H(x="x"):
    return sha(x)


PG_DSN = os.environ.get("JOBQ_TEST_PG_DSN", "")   # set to run the same suite on Postgres
_n = [0]


def fresh_target():
    """A new empty database for one World: SQLite memory, or a fresh Postgres schema."""
    if not PG_DSN:
        return ":memory:", None
    import psycopg
    _n[0] += 1
    name = f"t{os.getpid()}_{_n[0]}"
    here = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "nullink_jobq", "schema_pg.sql")
    with psycopg.connect(PG_DSN, autocommit=True) as c:
        c.execute(f"DROP SCHEMA IF EXISTS {name} CASCADE")
        c.execute(f"CREATE SCHEMA {name}")
        c.execute(f"SET search_path TO {name}")
        c.execute(open(here).read())
    return PG_DSN, name


def drop_trigger(conn, name):
    """What an attacker with database-owner access would run to switch the append-only guard off."""
    return f"DROP TRIGGER {name}" if conn.kind == "sqlite" else f"DROP TRIGGER {name} ON audit"


def sqlite_only(fn):
    return unittest.skipIf(bool(PG_DSN), "SQLite-specific mechanics (a Postgres equivalent lives in test_pg.py)")(fn)


class World(System):
    """john = administrator; jinx = project lead; morc = supervisor; codex = worker; claude = backup;
    cursor = reviewer; sentinel = security; gemini = spare bot with no roles."""

    def __init__(self, path=None, cfg=None, bind=True, search_path=None):
        if path is None:
            path, search_path = fresh_target()
        super().__init__(path, cfg=cfg, search_path=search_path)
        self.a = {}
        self.target = (path, search_path)
        if path != ":memory:" and self.store.one("SELECT 1 FROM principals LIMIT 1"):
            for r in self.store.all("SELECT id, kind FROM principals"):      # attach to an existing database
                self.a[r["id"]] = Actor(r["id"], r["kind"], "internal")
            return
        self.a["john"] = self.add("john", "admin")
        for n in ("jinx", "morc", "codex", "claude", "cursor", "sentinel", "gemini"):
            self.a[n] = self.add(n, "bot", may_record_approval=(n == "morc"))
        if bind:
            j = self.a["john"]
            for role, who in (("project_lead", "jinx"), ("supervisor", "morc"), ("worker", "codex"),
                              ("backup", "claude"), ("reviewer", "cursor"), ("security", "sentinel")):
                self.roles.bind(j, P, "project", "", role, who, 0, "setup")

    def job(self, jid, actor="jinx", deps=(), **kw):
        kw.setdefault("title", f"job {jid}")
        kw.setdefault("prompt_hash", H(jid))
        return self.queue.enqueue(self.a[actor], jid, P, deps=deps, **kw)

    def rev(self, jid):
        return self.store.one("SELECT revision FROM jobs WHERE id=?", (jid,))["revision"]

    def state(self, jid):
        return self.store.one("SELECT state FROM jobs WHERE id=?", (jid,))["state"]

    def row(self, jid):
        return self.store.one("SELECT * FROM jobs WHERE id=?", (jid,))

    def take(self, jid):
        """Ack the current dispatch for jid as its recipient. Returns (actor_name, ack_response)."""
        d = self.store.one("SELECT * FROM deliveries WHERE job_id=? AND kind='dispatch' ORDER BY id DESC LIMIT 1", (jid,))
        who = self.a[d["recipient"]]
        return d["recipient"], self.queue.ack(who, d["id"])

    def finish(self, jid, status="ok", key=None, **kw):
        who, ack = self.take(jid)
        return who, self.queue.complete(self.a[who], jid, ack["epoch"], ack["lease_token"], key or f"k-{jid}-{ack['epoch']}",
                                        status, H("r" + jid), **kw)

    def run_to_running(self, jid):
        self.queue.dispatch()
        return self.take(jid)

    def audit_actions(self, jid=None):
        q = "SELECT action FROM audit" + (" WHERE job_id=?" if jid else "") + " ORDER BY seq"
        return [r["action"] for r in self.store.all(q, (jid,) if jid else ())]
