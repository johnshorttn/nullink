"""NullAudit regressions: forged journal records, compound secret keys, source positions, NUL and surrogates,
chain conflicts, gzip expansion, slow queries, Windows actor/RDP fields."""
import gzip
import http.client
import json
import sqlite3
import sys
import types
import unittest
from unittest import mock

from nullaudit import chain
from nullaudit.agent.core import TransportError
from nullaudit.agent.sources import (Journald, JsonlTail, SqlitePoll, WinEventLog, parse_journal, parse_win_event_xml)
from nullaudit.canon import canonicalize
from nullaudit.collector import service
from nullaudit.collector.ingest import _now
from nullaudit.collector.store import PostgresStore, StoreUnavailable, is_connection_error, is_query_failure
from nullaudit.event import Roles, normalize
from nullaudit.redact import Redactor
from tests.nullaudit_helpers import Env

SSH_MSG = "Accepted password for john from 203.0.113.7 port 50122 ssh2"
SUDO_MSG = "    morc : TTY=pts/0 ; PWD=/home/morc ; USER=root ; COMMAND=/usr/bin/id"
HEX64 = "0123456789abcdef" * 4


class EnvCase(unittest.TestCase):
    def setUp(self):
        self.env = Env()
        self.a = self.env.agent("main-vps")

    def tearDown(self):
        self.env.close()

    def spooled(self):
        return [json.loads(e["canonical"]) for e in self.a.spool.pending(1)]


class JournalTrustTests(unittest.TestCase):
    def setUp(self):
        names = {"1000": "morc", "1001": "mallory"}
        p = mock.patch("nullaudit.agent.sources._uid_name", names.get)
        p.start()
        self.addCleanup(p.stop)

    def sudo(self, **f):
        return parse_journal({"SYSLOG_IDENTIFIER": "sudo", "_TRANSPORT": "syslog", "MESSAGE": SUDO_MSG, **f})

    def ssh(self, **f):
        return parse_journal({"SYSLOG_IDENTIFIER": "sshd", "_TRANSPORT": "syslog", "MESSAGE": SSH_MSG, **f})

    def test_genuine_records(self):
        for exe in ("/usr/sbin/sshd", "/usr/lib/openssh/sshd-session", "/usr/libexec/openssh/sshd-session"):
            self.assertEqual(self.ssh(_UID="0", _EXE=exe)["actor_id"], "john")
        # journald records the caller's uid for setuid sudo, not 0
        for exe in ("/usr/bin/sudo", "/usr/lib/cargo/bin/sudo", "/usr/bin/sudo.ws"):
            self.assertEqual(self.sudo(_UID="1000", _EXE=exe)["actor_id"], "morc")
        self.assertEqual(self.sudo(_UID="0", _EXE="/usr/bin/sudo")["actor_id"], "morc")
        self.assertEqual(self.sudo(_UID="1000")["tags"], ["journal-exe-missing"])  # sudo exited before journald looked

    def test_forged_records_are_ignored(self):
        for f in ({}, {"_UID": "1001", "_EXE": "/usr/bin/logger", "_COMM": "logger"}, {"_UID": "1001"},
                  {"_UID": "1001", "_EXE": "/usr/sbin/sshd", "_COMM": "sshd"}, {"_UID": ["0", "1001"]},
                  {"_UID": "0", "_EXE": "/usr/bin/logger"}, {"_UID": "0", "_COMM": "su"}):
            with self.subTest(f=f):
                self.assertIsNone(self.ssh(**f))
        for f in ({}, {"_UID": "1001", "_EXE": "/usr/bin/sudo"},          # speaks for someone else
                  {"_UID": "1000", "_EXE": "/usr/bin/logger"}, {"_UID": "1000", "_EXE": "/home/morc/sudo"},
                  {"_UID": "1000", "_COMM": "logger"}, {"_UID": "4242", "_EXE": "/usr/bin/sudo"},
                  {"_UID": "0", "_EXE": "/usr/bin/sudo", "_TRANSPORT": "stdout"}):
            with self.subTest(f=f):
                self.assertIsNone(self.sudo(**f))
        unit = {"SYSLOG_IDENTIFIER": "systemd", "UNIT": "nullink.service", "JOB_RESULT": "done", "JOB_TYPE": "stop",
                "MESSAGE": "Stopped"}
        self.assertIsNone(parse_journal({**unit, "_PID": "77", "_UID": "1001"}))
        self.assertEqual(parse_journal({**unit, "_PID": "1", "_UID": "0"})["action"], "service.stop")
        login = {"SYSLOG_IDENTIFIER": "systemd-logind", "MESSAGE": "New session 4 of user john."}
        self.assertIsNone(parse_journal({**login, "_UID": "1001", "_EXE": "/usr/bin/logger"}))
        self.assertEqual(parse_journal({**login, "_UID": "0", "_EXE": "/usr/lib/systemd/systemd-logind"})["action"],
                         "login.session_open")
        self.assertIsNone(parse_journal({**login, "SYSLOG_IDENTIFIER": ["sshd", "sudo"]}))


class CompoundKeyTests(unittest.TestCase):
    def test_secret_names_dropped_and_safe_names_kept(self):
        secret = {k: HEX64 for k in ("share_token", "bot_token", "botToken", "APIToken", "x-relay-token", "token_value",
                                     "token_b64", "token2", "authtoken", "aws_credentials", "device_credential")}
        secret.update(passphrase="correct horse", key_passphrase="correct horse", tokens=[HEX64], share_tokens=HEX64)
        safe = {"tokens_in": 12, "tokens_out": "34", "token_id": HEX64, "token_count": 3, "max_tokens": 4096,
                "total_tokens": "1,234", "tokens": {"in": 1, "out": 2}, "has_token": True, "cost_per_token": 7,
                "ElevatedToken": "%%1842", "TokenElevationType": "%%1936", "tokenizer": "cl100k", "sha": HEX64}
        out, _ = Redactor().redact_details({"a": secret, "b": safe}, None)
        for k, v in out["a"].items():
            self.assertEqual(v, "«redacted:dropped-key»", k)
        self.assertEqual(out["b"], safe)


class NulAndSurrogateTests(EnvCase):
    def test_every_producer_field_is_clean(self):
        # main path of every field a producer controls
        self.a.submit({"action": "job.x", "actor_id": "f\x00", "result": "odd\x00", "tags": ["t\x00", "s\ud800"],
                       "target": "t\x00\ud800", "source": "s\x00\udfff", "native": {"hash": "h\x00\ud800", "seq": 2 ** 60},
                       "details": {"k\x00": "v\x00", "s\ud800": "\udfff", "n": {"in\x00ner": 1}, "pw\x00 password": "x"}})
        self.a.submit({"action": "web.request", "stream": "caddy.access", "restricted": {"uri": "/a\x00b"},
                       "source": {"na\x00me": "x"}})
        for e in self.a.spool.pending(1):
            self.assertNotIn("\\u0000", e["canonical"])
            e["canonical"].encode("utf-8")
        d = self.spooled()[0]["details"]
        self.assertEqual(d["k "], "v ")
        self.assertEqual(d["pw  password"], "«redacted:dropped-key»")
        self.assertEqual(self.a.ship_once()["shipped"], 2)

    def test_colliding_keys_keep_both_values_and_secret_keys_are_redacted(self):
        gh = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
        out, rep = Redactor().redact_details({"a\x00": 1, "a\x01": 2, "a ": 3, "x" * 64 + "1": 4, "x" * 64 + "2": 5,
                                              gh: 6}, None)
        self.assertEqual(sorted(out.values()), [1, 2, 3, 4, 5, 6])
        self.assertTrue(all(len(k) <= 64 for k in out))
        self.assertNotIn(gh, json.dumps([out, rep]))

    def test_spool_refuses_a_remaining_nul_but_not_the_literal_text(self):
        with self.assertRaises(ValueError):
            self.a.spool.append({"action": "x", "details": {"a": "\x00"}}, {})
        with self.assertRaises(ValueError):
            self.a.spool.append({"action": "x", "details": {"a": "\\\x00"}}, {})
        self.assertIsNotNone(self.a.spool.append({"action": "x", "details": {"a": "\\u0000"}}, {}))


class SourcePositionTests(EnvCase):
    def jsonl(self, *lines):
        p = self.env.dir / "a.jsonl"
        p.write_text("".join(x + "\n" for x in lines))
        return JsonlTail("a2a", str(p), "nullink.a2a", self.a.spool, start_at_end=False)

    def test_bad_record_does_not_lose_the_ones_behind_it(self):
        src = self.jsonl('{"event": "one"}', '{"event": "two", "text": "\\ud800"}', "[" * 200000, '{"event": "four"}')
        self.a.drain(src)
        self.assertEqual([c["action"] for c in self.spooled()],
                         ["legacy.cutover", "a2a.one", "a2a.two", "agent.source_record_failed", "a2a.four"])
        self.a.drain(src)
        self.assertEqual(len(self.spooled()), 5)

    def test_unstorable_record_leaves_a_visible_entry(self):
        src = self.jsonl('{"event": "one"}', '{"event": "two"}', '{"event": "three"}')
        real = self.a.spool.append

        def append(core, host, state=None):
            if core["action"] == "a2a.two":
                raise UnicodeEncodeError("utf-8", "x", 0, 1, "surrogates not allowed")
            return real(core, host, state)
        with mock.patch.object(self.a.spool, "append", append), self.assertLogs("nullaudit.agent", "WARNING"):
            self.a.drain(src)
        self.assertEqual([c["action"] for c in self.spooled()],
                         ["legacy.cutover", "a2a.one", "agent.source_record_failed", "a2a.three"])

    def assert_resumes(self, make, actions):
        """The spool fails on the 2nd record; after a restart nothing is lost or repeated."""
        real, n = self.a.spool.append, []

        def append(core, host, state=None):
            n.append(1)
            if len(n) == 2:
                raise sqlite3.OperationalError("database or disk is full")
            return real(core, host, state)
        with mock.patch.object(self.a.spool, "append", append), self.assertRaises(sqlite3.OperationalError):
            self.a.drain(make())
        self.a.drain(make())
        self.assertEqual([c["action"] for c in self.spooled()], actions)

    def test_jsonl_resumes(self):
        lines = ['{"event": "one"}', '{"event": "two"}']
        self.assert_resumes(lambda: self.jsonl(*lines), ["legacy.cutover", "a2a.one", "a2a.two"])

    def test_sqlite_resumes(self):
        db = self.env.dir / "x.db"
        con = sqlite3.connect(db)
        con.execute("CREATE TABLE audit(id INTEGER PRIMARY KEY, actor TEXT, event TEXT)")
        con.executemany("INSERT INTO audit(actor, event) VALUES('john', ?)", [("one",), ("two",), ("three",)])
        con.commit()
        con.close()
        self.assert_resumes(lambda: SqlitePoll("gw", str(db), "audit", "mcpgw.approvals", self.a.spool),
                            ["mcp_approval.one", "mcp_approval.two", "mcp_approval.three"])

    def test_journald_resumes(self):
        recs = [{"__CURSOR": str(i), "_PID": "1", "_UID": "0", "SYSLOG_IDENTIFIER": "systemd", "UNIT": "x.service",
                 "JOB_TYPE": f"t{i}", "JOB_RESULT": "done", "MESSAGE": "a\u2028b"} for i in range(1, 4)]

        def runner(argv):
            cur = next((a.split("=")[1] for a in argv if a.startswith("--after-cursor")), "0")
            return "\n".join(json.dumps(r, ensure_ascii=False) for r in recs if r["__CURSOR"] > cur)
        self.assert_resumes(lambda: Journald(self.a.spool, runner=runner, key_bots_file=None),
                            ["service.t1", "service.t2", "service.t3"])

    def test_winevt_resumes_and_reports_unreadable_events(self):
        evs = [win(4726, rid=1), win(4720, rid=2), win(4725, rid=3).replace("<EventData>", "<EventData>\x01")]

        def runner(argv):
            last = int(argv[3].split(">")[1].split("]")[0])
            return "".join(evs[last:])
        self.assert_resumes(lambda: WinEventLog(self.a.spool, ["Security"], runner=runner),
                            ["account.deleted", "account.created", "agent.source_record_failed"])


class ShipConflictTests(EnvCase):
    def broken_chain(self):
        """One stored entry, then a correctly signed entry that links to something else."""
        self.a.submit({"action": "job.one", "actor_id": "forge"})
        self.a.ship_once()
        sp, prev = self.a.spool, "11" * 32
        canonical = canonicalize({"v": 1, "action": "job.two", "actor_id": "forge", "server_id": "main-vps",
                                  "server_seq": 2, "prev_hash": prev, "event_id": "00000000-0000-7000-8000-000000000002"})
        h = chain.entry_hash(canonical)
        sp.db.execute("INSERT INTO outbox(server_seq,event_id,canonical,prev_hash,entry_hash,source_sig,created_at)"
                      " VALUES(2,'e2',?,?,?,?,?)", (canonical, bytes.fromhex(prev), h, sp.key.sign(h), _now()))
        sp.set_state({"last_seq": 2, "last_hash": h.hex()})

    def run_cycles(self, n):
        waits = []

        def wait(timeout=None):
            waits.append(timeout)
            if len(waits) >= n:
                self.a._stop.set()
        self.a._stop.wait = wait
        with self.assertLogs("nullaudit.agent", "INFO") as cm:
            self.a.run_forever([], ship_interval=2.0, heartbeat_sec=10 ** 12)
        return waits, cm.output

    def test_conflict_is_a_failure_and_the_collector_records_it_once(self):
        self.env.collector.internal = self.env.agent("collector")
        alerts = []
        self.env.collector.alert = lambda kind, info: alerts.append((kind, info["server_id"]))
        self.broken_chain()
        with self.assertLogs("nullaudit.collector", "ERROR") as col:
            waits, out = self.run_cycles(4)
        self.assertEqual(out, ["WARNING:nullaudit.agent:ship failed: prev_hash_mismatch"])
        self.assertIn("prev_hash_mismatch", self.a.last_error)
        self.assertEqual([int(w) // 4 * 4 for w in waits], [4, 8, 16, 32])
        self.assertEqual(len(col.output), 1)
        self.assertEqual(alerts, [("prev_hash_mismatch", "main-vps")])
        own = [json.loads(e["canonical"]) for e in self.env.collector.internal.spool.pending(1)]
        self.assertEqual([(c["action"], c["target"], c["details"]["seq_from"]) for c in own],
                         [("integrity.prev_hash_mismatch", "main-vps", 2)])

    def test_recovery_is_logged_only_when_entries_can_ship_again(self):
        self.a.submit({"action": "job.one", "actor_id": "forge"})
        real = self.a.transport

        class T:
            n = 0

            def state(self):
                return real.state()

            def put_batch(self, first, entries):
                T.n += 1
                if T.n < 3:
                    raise TransportError(409, {"error": "fork"})
                return real.put_batch(first, entries)
        self.a.transport = T()
        _, out = self.run_cycles(4)
        self.assertEqual(out, ["WARNING:nullaudit.agent:ship failed: fork", "INFO:nullaudit.agent:ship recovered"])
        self.assertIsNone(self.a.last_error)


class GzipLimitTests(EnvCase):
    def put(self, body):
        srv = service.serve(self.env.collector, "127.0.0.1", 0)
        try:
            hdrs = self.a_headers(body)
            c = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=10)
            c.request("PUT", "/v1/servers/main-vps/batches/1", body, hdrs)
            r = c.getresponse()
            out = r.status, json.loads(r.read())
            c.close()
            return out
        finally:
            srv.shutdown()
            srv.server_close()

    def a_headers(self, body):
        sent = _now()
        sig = self.a.key.sign(chain.batch_message("main-vps", 1, body, sent))
        return {"Content-Encoding": "gzip", "X-Nullaudit-Sent-At": sent, "X-Nullaudit-Signature": sig.hex()}

    def test_expansion_is_bounded(self):
        body = gzip.compress(b"\0" * (64 * 1024 * 1024))
        with mock.patch.object(service.gzip, "decompress", side_effect=AssertionError("unbounded")):
            self.assertEqual(self.put(body), (413, {"error": "too_large"}))
        self.assertEqual(service._gunzip(gzip.compress(b"x" * 10), 10), b"x" * 10)
        with self.assertRaises(service.IngestError):
            service._gunzip(gzip.compress(b"x" * 11), 10)

    def test_valid_and_truncated_bodies(self):
        self.a.submit({"action": "job.one", "actor_id": "forge"})
        body = gzip.compress(json.dumps({"entries": self.a.spool.pending(1)}).encode())
        self.assertEqual(self.put(body[:-12])[0], 400)
        self.assertEqual(self.put(body)[0], 200)


def _pg_error(name, sqlstate, base="OperationalError"):
    """Same shape as psycopg's classes (name, module, sqlstate), so this also runs without psycopg."""
    root = type("Error", (Exception,), {"__module__": "psycopg", "sqlstate": None})
    mid = type(base, (root,), {"__module__": "psycopg"})
    return type(name, (mid,), {"__module__": "psycopg.errors", "sqlstate": sqlstate})("x")


class SlowQueryTests(unittest.TestCase):
    def store(self):
        self.conns = []

        def connect():
            conn = mock.MagicMock(closed=False, broken=False)
            conn.cursor.return_value.__exit__.return_value = False
            self.conns.append(conn)
            return conn
        with mock.patch.dict(sys.modules, {"psycopg": types.ModuleType("psycopg")}):
            return PostgresStore("postgresql://unused", connect=connect)

    def test_classification(self):
        for state in ("57014", "55P03", "40P01", "40001"):
            e = _pg_error("X", state)
            self.assertEqual((is_connection_error(e), is_query_failure(e)), (False, True), state)
        for state in (None, "08006", "57P01", "57P02", "57P03", "57P05"):
            e = _pg_error("X", state)
            self.assertEqual((is_connection_error(e), is_query_failure(e)), (True, False), state)
        self.assertFalse(is_query_failure(sqlite3.OperationalError("x")))

    def test_timeout_keeps_the_session_and_rolls_back(self):
        for ctx in ("read", "write"):
            store = self.store()
            err = _pg_error("QueryCanceled", "57014")
            with self.assertRaises(type(err)):
                with getattr(store, ctx)():
                    raise err
            self.assertIs(store.conn, self.conns[0])
            self.conns[0].rollback.assert_called()
            self.conns[0].commit.assert_not_called()
            self.assertEqual(store.retry_after(), 0.0)

    def test_lost_sessions_still_reconnect(self):
        store = self.store()
        with self.assertLogs("nullaudit.store"), self.assertRaises(StoreUnavailable):
            with store.read():
                raise _pg_error("AdminShutdown", "57P01")
        store = self.store()  # a per-query error code on a connection that is in fact gone
        with self.assertLogs("nullaudit.store"), self.assertRaises(StoreUnavailable):
            with store.read():
                self.conns[-1].closed = True
                raise _pg_error("QueryCanceled", "57014")

    def test_api_answers_only_the_slow_request_with_an_error(self):
        from nullaudit.api.server import Api, make_handler
        env = Env()
        self.addCleanup(env.close)
        h = make_handler(Api(env.store))
        for state, want in (("57014", (504, {"error": "query_timeout"})), ("40P01", (503, {"error": "store_busy"}))):
            req = h.__new__(h)
            req._json = mock.Mock()
            with mock.patch("http.server.BaseHTTPRequestHandler.handle_one_request", side_effect=_pg_error("X", state)):
                req.handle_one_request()
            req._json.assert_called_once_with(*want)


def win(eid, rid=5, user_data=None, **data):
    body = user_data or "<EventData>" + "".join(f'<Data Name="{k}">{v}</Data>' for k, v in data.items()) + "</EventData>"
    return ('<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>'
            f'<EventID>{eid}</EventID><EventRecordID>{rid}</EventRecordID>'
            '<TimeCreated SystemTime="2026-12-09T23:00:00.0000000Z"/></System>' + body + "</Event>")


class WindowsEventTests(unittest.TestCase):
    TS = '<UserData><EventXML xmlns="Event_NS">{}</EventXML></UserData>'
    BOTH = dict(TargetUserName="victim", TargetUserSid="S-1-5-21-9", SubjectUserName="Attacker", SubjectUserSid="S-1-5-21-1")

    def parse(self, *a, **k):
        return parse_win_event_xml(win(*a, **k), "Security")

    def test_account_and_group_changes_name_the_person_acting(self):
        for eid, kind in ((4720, "account"), (4722, "account"), (4724, "account"), (4725, "account"), (4726, "account"),
                          (4732, "group"), (4733, "group")):
            with self.subTest(eid=eid):
                ev = self.parse(eid, **self.BOTH)
                self.assertEqual((ev["actor_id"], ev["identity_ref"], ev["target"], ev["target_type"]),
                                 ("attacker", "S-1-5-21-1", "victim", kind))
        ev = self.parse(4726, TargetUserName="victim", TargetSid="S-1-5-21-9")
        self.assertEqual((ev["actor_id"], ev["identity_ref"], ev["target"]), ("unknown", None, "victim"))

    def test_service_process_and_policy_events_use_the_subject(self):
        for eid in (4688, 4697, 4719, 4672):
            with self.subTest(eid=eid):
                ev = self.parse(eid, **{**self.BOTH, "TargetUserName": "-"})
                self.assertEqual((ev["actor_id"], ev["identity_ref"], ev["target"]), ("attacker", "S-1-5-21-1", "Security"))

    def test_logon_events_use_the_account_that_logged_on(self):
        for eid in (4624, 4625, 4634, 4647):
            with self.subTest(eid=eid):
                ev = self.parse(eid, **self.BOTH, IpAddress="198.51.100.9")
                self.assertEqual((ev["actor_id"], ev["identity_ref"], ev["target"], ev["src_ip"]),
                                 ("victim", "S-1-5-21-9", "Security", "198.51.100.9"))
        ev = self.parse(4648, **self.BOTH)  # attacker logged on elsewhere with victim's credentials
        self.assertEqual((ev["actor_id"], ev["target"]), ("attacker", "victim"))

    def test_rdp_session_events_keep_user_and_address(self):
        for eid in (21, 24, 25):
            ev = self.parse(eid, user_data=self.TS.format("<User>NULLWIN1\\Morc</User><SessionID>3</SessionID>"
                                                          "<Address>203.0.113.7</Address>"))
            self.assertEqual((ev["actor_id"], ev["src_ip"], ev["details"]["User"], ev["details"]["SessionID"]),
                             ("morc", "203.0.113.7", "NULLWIN1\\Morc", "3"))
        ev = self.parse(21, user_data=self.TS.format("<User>NULLWIN1\\morc</User><Address>LOCAL</Address>"))
        self.assertEqual((ev["actor_id"], ev["src_ip"], ev["details"]["Address"]), ("morc", None, "LOCAL"))
        ev = self.parse(1149, user_data=self.TS.format("<Param1>morc</Param1><Param2/><Param3>203.0.113.8</Param3>"))
        self.assertEqual((ev["action"], ev["actor_id"], ev["src_ip"]), ("rdp.auth_ok", "morc", "203.0.113.8"))
        ev = self.parse(4778, AccountName="morc", ClientAddress="203.0.113.9")
        self.assertEqual((ev["actor_id"], ev["src_ip"]), ("morc", "203.0.113.9"))

    def test_cleared_security_log_names_who_cleared_it(self):
        ev = self.parse(1102, user_data='<UserData><LogFileCleared xmlns="http://manifests.microsoft.com/win/2004/08/windows/'
                                        'eventlog"><SubjectUserSid>S-1-5-21-1</SubjectUserSid><SubjectUserName>Attacker'
                                        '</SubjectUserName></LogFileCleared></UserData>')
        self.assertEqual((ev["actor_id"], ev["identity_ref"], ev["tags"]), ("attacker", "S-1-5-21-1", ["tamper-suspected"]))
        self.assertEqual(normalize(ev, Redactor(), Roles())["actor_id"], "attacker")


if __name__ == "__main__":
    unittest.main()
