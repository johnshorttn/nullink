"""Recovery paths: lost Postgres connection, timer errors, master worker errors, redispatched master jobs."""
import threading
import time
import types
from unittest.mock import patch

from nullink_jobq import agents, db
from nullink_jobq import service as S
from nullink_jobq.agents import BotAgent
from nullink_jobq.store import Store
from tests.jobq.helpers import *   # noqa


class PgError(Exception):
    sqlstate = None


class PgDown(PgError):
    pass


class FakeServer:
    """Hands out psycopg-like connections; drop() kills the open ones the way a restart does."""

    def __init__(self):
        self.conns, self.up = [], True
        rows = types.ModuleType("psycopg.rows")
        rows.dict_row = None
        self.mod = types.ModuleType("psycopg")
        self.mod.IntegrityError, self.mod.DatabaseError, self.mod.OperationalError = type("I", (PgError,), {}), PgError, PgDown
        self.mod.rows, self.mod.connect = rows, self.connect
        self.modules = {"psycopg": self.mod, "psycopg.rows": rows}

    def connect(self, dsn, **kw):
        if not self.up:
            raise PgDown("connection refused")
        self.conns.append(FakeRaw())
        return self.conns[-1]

    def drop(self):
        for c in self.conns:
            c.dead = True


class FakeRaw:
    def __init__(self):
        self.log, self.dead, self.closed, self.fail_on = [], False, False, None

    def execute(self, sql, args=()):
        if self.dead or self.closed:
            self.closed = True
            raise PgDown("server closed the connection unexpectedly")
        self.log.append(sql)
        if self.fail_on and sql.startswith(self.fail_on):
            self.closed = True
            raise PgDown("server closed the connection unexpectedly")
        return types.SimpleNamespace(rowcount=0, description=True, fetchone=lambda: None, fetchall=lambda: [])

    def close(self):
        self.closed = True


class PgReconnectTests(unittest.TestCase):
    def setUp(self):
        self.pg = FakeServer()
        p = patch.dict(sys.modules, self.pg.modules)
        p.start()
        self.addCleanup(p.stop)

    def test_dropped_connection_is_replaced_with_its_session_settings(self):
        st = Store("dbname=x", search_path="t1")
        self.pg.drop()
        with st.tx() as c:
            c.execute("UPDATE jobs SET title='x'")
        self.assertEqual(self.pg.conns[-1].log, ["SET search_path TO t1", "BEGIN", "SELECT pg_advisory_xact_lock(%s)",
                                                 "UPDATE jobs SET title='x'", "COMMIT"])
        self.pg.drop()
        st.all("SELECT 1")
        self.assertEqual(len(self.pg.conns), 3)

    def test_reader_is_confined_again_or_not_used(self):
        q = S.make_reader("dbname=x")
        confine = ["SET ROLE jobq_reader", "SET default_transaction_read_only = on"]
        self.assertEqual(self.pg.conns[0].log, confine)
        self.pg.drop()
        q("SELECT * FROM v_progress_jobs")
        self.assertEqual(self.pg.conns[-1].log, confine + ["SELECT * FROM v_progress_jobs"])
        self.pg.conns[-1].close()
        with patch.object(FakeRaw, "execute", side_effect=PgDown("no role")), self.assertRaises(PgDown):
            q("SELECT * FROM v_progress_jobs")
        self.assertTrue(self.pg.conns[-1].closed)

    def test_open_transaction_is_never_replayed(self):
        for stmt in ("UPDATE", "COMMIT"):
            st = Store("dbname=x")
            self.pg.conns[-1].fail_on = stmt
            n = len(self.pg.conns)
            with self.assertRaisesRegex(PgDown, "unexpectedly"):
                with st.tx() as c:
                    c.execute("UPDATE jobs SET title='x'")
            self.assertEqual(len(self.pg.conns), n)
            self.assertFalse(st.conn.in_transaction)
            with st.tx():
                pass
            self.assertNotIn("UPDATE jobs SET title='x'", self.pg.conns[-1].log)

    def test_connection_attempts_back_off_while_postgres_is_down(self):
        st = Store("dbname=x")
        self.pg.drop()
        self.pg.up = False
        clock = [100.0]
        with patch.object(db.time, "monotonic", lambda: clock[0]), \
                patch.object(self.pg, "connect", wraps=self.pg.connect) as tries:
            st.conn._connect = lambda: tries("dbname=x")
            for _ in range(5):
                with self.assertRaises(PgDown):
                    st.all("SELECT 1")
            self.assertEqual(tries.call_count, 1)
            clock[0] += 1.1
            with self.assertRaises(PgDown):
                st.all("SELECT 1")
            self.assertEqual(tries.call_count, 2)
            self.pg.up = True
            clock[0] += 2.1
            self.assertEqual(st.all("SELECT 1"), [])


@unittest.skipIf(bool(PG_DSN), "runs on SQLite")
class TimerTests(unittest.TestCase):
    def test_timer_survives_a_database_error_and_health_reports_it(self):
        svc = S.Service({"dsn": ":memory:", "lease_secret": b"x" * 40, "wake_dir": "/nonexistent"})
        self.addCleanup(svc.store.close)
        svc.last_digest = time.time()
        self.assertFalse(svc.health()["result"]["timer"]["alive"])
        failed, real_wait = threading.Event(), svc.stop.wait
        calls = []

        def deadline():
            calls.append(1)
            if len(calls) == 1:
                raise RuntimeError("database is gone")
            return None

        def wait(t):
            failed.set()
            return real_wait(0.01)
        with patch.object(svc.queue, "next_deadline", deadline), patch.object(svc.stop, "wait", wait):
            t = threading.Thread(target=svc.timer_loop, daemon=True)
            t.start()
            self.assertTrue(failed.wait(5))
            end = time.time() + 5
            while svc.timer_ok_at is None and time.time() < end:
                time.sleep(0.01)
            h = svc.health()["result"]["timer"]
            self.assertEqual((h["alive"], h["errors"]), (True, 0))
            self.assertIsNotNone(h["last_ok"])
            svc.stop.set(); svc.tick.set()
            t.join(5)
        self.assertFalse(svc.health()["result"]["timer"]["alive"])


class StubQueue:
    def __init__(self, error=None):
        self.sent, self.error = [], error

    def send(self, type_, payload):
        self.sent.append((type_, payload))
        if type_ == "job.heartbeat" and self.error:
            raise self.error
        return {"state": "x"}

    def types(self):
        return [t for t, _ in self.sent]


class StubMaster:
    """Plays back a list of replies: an exception is raised, a dict is returned."""

    def __init__(self, *replies):
        self.replies, self.calls = list(replies), []

    def call(self, name, args):
        self.calls.append(name)
        r = self.replies.pop(0)
        if isinstance(r, Exception):
            raise r
        return r


class AdapterTests(unittest.TestCase):
    JOB = {"id": "J", "master_job_id": "m", "result_hash": None}

    def setUp(self):
        p = patch.object(agents, "MASTER_RETRY_MAX", 0.002)
        p.start()
        self.addCleanup(p.stop)

    def run_job(self, *replies, epoch=1, resume=False, job=None, error=None):
        a = BotAgent("codex", None, "/unused", "master", StubMaster(*replies), heartbeat_s=0.0, check_s=0.001)
        a.c = StubQueue(error)
        a.run_master_job(job or self.JOB, {"job_id": "J", "epoch": epoch, "lease_token": "t" * 32}, resume)
        return a

    def test_transient_master_errors_keep_the_lease_and_the_job(self):
        run, done = {"state": "running"}, {"state": "succeeded", "output": "done", "exit_code": 0}
        a = self.run_job(ConnectionRefusedError(), {"state": "queued"}, run, OSError("x"), ValueError("bad reply"),
                         RuntimeError("database is locked"), run, done)
        self.assertEqual(a.master.calls[:3], ["queue_release", "queue_release", "agent_task_status"])
        self.assertEqual(a.c.types(), ["job.heartbeat"] * 7 + ["job.complete"])
        self.assertEqual((a.c.sent[-1][1]["status"], a.c.sent[-1][1]["result_hash"]), ("ok", H("done")))

    def test_definite_master_error_is_reported(self):
        a = self.run_job({"state": "queued"}, RuntimeError("Unknown job"))
        self.assertEqual((a.c.sent[-1][0], a.c.sent[-1][1]["status"]), ("job.complete", "failed"))
        self.assertIn("Unknown job", a.c.sent[-1][1]["summary"])

    def test_lost_lease_cancels_the_master_job_despite_a_transient_error(self):
        from nullink_jobq.client import JobqError
        a = self.run_job({"state": "queued"}, OSError("x"), {"state": "cancelling"},
                         error=JobqError({"error": "stale_epoch"}))
        self.assertEqual(a.master.calls, ["queue_release", "agent_cancel_task", "agent_cancel_task"])

    def test_old_master_outcome_is_not_reported_as_a_new_attempt(self):
        again = dict(self.JOB, result_hash=H("done"))
        for job, row in ((again, {"state": "succeeded", "output": "done"}),                 # changes requested
                         (self.JOB, {"state": "cancelled", "output": ""}),                  # paused, then resumed
                         (self.JOB, {"state": "failed", "output": "usage limit reached"})):  # plan limit
            a = self.run_job(row, epoch=2, job=job)
            self.assertEqual(a.c.types(), ["job.complete"])
            self.assertEqual(a.c.sent[0][1]["status"], "failed")
            self.assertIn("not run again", a.c.sent[0][1]["summary"])

    def test_outcome_the_queue_never_heard_of_still_counts(self):
        row = {"state": "succeeded", "output": "done", "exit_code": 0}
        self.assertEqual(self.run_job(row, row, epoch=2).c.sent[-1][1]["status"], "ok")       # adapter was down
        row = {"state": "failed", "output": "boom", "exit_code": 1}
        for kw in ({"epoch": 1}, {"epoch": 2, "resume": True}):
            self.assertIn("exit 1", self.run_job(row, row, **kw).c.sent[-1][1]["summary"])

    def test_changes_requested_does_not_return_the_same_result_to_review(self):
        w = World()
        w.queue.intake_master("m", P, "t", H("p"), "queue")
        w.store.conn.execute("UPDATE jobs SET requires_review=1 WHERE id='m'")
        row = {"state": "succeeded", "output": "done", "exit_code": 0}
        a = BotAgent("codex", None, "/unused", "master", StubMaster(row, row, row), check_s=0.001)
        a.c = types.SimpleNamespace(send=lambda t, p: self.reply(w.send("codex", t, p)))
        for state in ("awaiting_review", "failed"):
            w.queue.dispatch()
            d = w.store.one("SELECT id FROM deliveries WHERE job_id='m' AND kind='dispatch' ORDER BY id DESC LIMIT 1")
            a.on_dispatch({"job_id": "m", "delivery_id": d["id"]})
            self.assertEqual(w.state("m"), state)
            if state == "awaiting_review":
                w.queue.submit_review(w.a["cursor"], "m", w.rev("m"), "changes_requested")
        self.assertIn("submit a new job", w.row("m")["last_activity"])

    def reply(self, r):
        self.assertTrue(r["ok"], r)
        return r["result"]


if __name__ == "__main__":
    unittest.main()
