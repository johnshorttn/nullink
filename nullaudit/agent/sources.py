"""Live sources the agent tails (read-only). Each has read() -> (producer event or None, position) pairs.
The agent saves a position in the spool's agent_state in the same transaction as its event, so a restart
neither repeats nor skips records. poll() is the one-shot form: it saves every position and returns a list.

  JsonlTail       Nullink/NullVault/broker JSONL audit files (after the legacy import cutover)
  SqlitePoll      one audit table, opened mode=ro (master worker, recovery, MCP approval.db)
  Journald        `journalctl -o json --after-cursor` for sshd, sudo, systemd, logind, tailscaled
  WinEventLog     `wevtutil qe <channel>` on nullwin1 (Security/System/RDP/OpenSSH/Defender)
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import shutil
import sqlite3
import subprocess
import xml.etree.ElementTree as ET

from nullaudit.legacy.adapters import adapt


def bad_record_event(name: str, exc: BaseException, position: dict | None) -> dict:
    """Stands in for a record that cannot be parsed or stored, so the loss is visible in the chain."""
    return {"action": "agent.source_record_failed", "actor_id": "system:agent", "actor_kind": "system",
            "identity_source": "agent", "category": "audit_meta", "result": "failed", "target": name,
            "summary": f"A record from {name} could not be recorded ({type(exc).__name__}).",
            "details": {"err": type(exc).__name__,
                        "position": {k.split(":", 2)[-1]: v for k, v in (position or {}).items()}},
            "source": {"name": name}, "tags": ["gap"]}


class _StateMixin:
    def _pos(self, **kv) -> dict:
        return {f"src:{self.name}:{k}": v for k, v in kv.items()}

    def poll(self) -> list[dict]:
        out = []
        for ev, position in self.read():
            if ev is not None:
                out.append(ev)
            self.spool.set_state(position)
        return out

    def _get(self, k, default=None):
        return self.spool._get(f"src:{self.name}:{k}", default)

    def _set(self, k, v):
        self.spool._set(f"src:{self.name}:{k}", v)


class JsonlTail(_StateMixin):
    def __init__(self, name: str, path: str, adapter: str, spool, start_at_end: bool = True, max_lines: int = 2000):
        self.name, self.path, self.adapter, self.spool = name, path, adapter, spool
        self.max_lines = max_lines
        if self._get("offset") is None:
            try:
                size = os.stat(path).st_size if start_at_end else 0
            except FileNotFoundError:
                size = 0
            self._set("offset", size)
            self._set("cutover_offset", size)  # chain coverage starts here (recorded on first poll)

    def read(self):
        try:
            fd = os.open(self.path, os.O_RDONLY)
        except FileNotFoundError:
            return
        try:
            st = os.fstat(fd)
            off = int(self._get("offset", 0))
            ino = self._get("inode")
            if ino not in (None, st.st_ino) or st.st_size < off:
                yield ({"action": "legacy.source_changed", "actor_id": "system:agent", "actor_kind": "system",
                            "identity_source": "agent", "category": "audit_meta", "result": "info",
                            "target": self.path, "tags": ["tamper-suspected" if st.st_size < off and ino == st.st_ino else "rotated"],
                            "summary": f"{os.path.basename(self.path)} was rotated or shrank; tailing restarts at 0.",
                            "details": {"seq_from": off, "bytes": st.st_size}}, self._pos(offset=0, inode=st.st_ino))
                off = 0
            if self._get("cutover_logged") is None:
                yield ({"action": "legacy.cutover", "actor_id": "system:agent", "actor_kind": "system",
                            "identity_source": "agent", "category": "audit_meta", "result": "info",
                            "target": self.path, "summary": f"Chained coverage of {os.path.basename(self.path)} starts at byte {off}.",
                            "details": {"seq_from": off}}, self._pos(cutover_logged=True))
            with os.fdopen(fd, "rb", closefd=False) as f:
                f.seek(off)
                for _ in range(self.max_lines):
                    line = f.readline()
                    if not line or not line.endswith(b"\n"):
                        break
                    start = off
                    off += len(line)
                    raw = line.strip()
                    if not raw:
                        continue
                    position = self._pos(offset=off, inode=st.st_ino)
                    try:
                        try:
                            rec = json.loads(raw)
                            if not isinstance(rec, dict):
                                raise ValueError
                        except ValueError:
                            rec = {"event": "unparsed_line", "line": raw.decode("utf-8", "replace")}
                        ev = adapt(self.adapter, rec)
                        ev["source"] = {"name": self.name, "file": self.path, "offset": start,
                                        "line_sha256": hashlib.sha256(raw).hexdigest()}
                    except Exception as exc:
                        ev = bad_record_event(self.name, exc, position)
                    yield ev, position
            yield None, self._pos(offset=off, inode=st.st_ino)
        finally:
            os.close(fd)


class SqlitePoll(_StateMixin):
    def __init__(self, name: str, path: str, table: str, adapter: str, spool, id_col: str = "id"):
        if not table.isidentifier() or not id_col.isidentifier():
            raise ValueError("bad identifier")
        self.name, self.path, self.table, self.adapter, self.spool, self.id_col = name, path, table, adapter, spool, id_col

    def read(self):
        if not os.path.exists(self.path):
            return
        last = int(self._get("last_id", 0))
        con = sqlite3.connect(f"file:{self.path}?mode=ro", uri=True, timeout=2)
        try:
            con.row_factory = sqlite3.Row
            rows = con.execute(f"SELECT * FROM {self.table} WHERE {self.id_col} > ? ORDER BY {self.id_col} LIMIT 1000",
                               (last,)).fetchall()
        finally:
            con.close()
        for r in rows:
            rec = dict(r)
            last = max(last, int(rec[self.id_col]))
            position = self._pos(last_id=last)
            try:
                ev = adapt(self.adapter, rec)
                ev["source"] = {"name": self.name, "table": self.table, "rowid": rec[self.id_col]}
            except Exception as exc:
                ev = bad_record_event(self.name, exc, position)
            yield ev, position


SSH_KEY_BOTS_FILE = "/etc/nullaudit/ssh-key-bots.json"


class SshKeyMap:
    """Maps an SSH public-key fingerprint to who owns it (NullAudit decision 7: one key per bot).

    File (JSON, root-owned, world-readable, no secrets):
      {"keys":        {"SHA256:<fp>": "<bot>"},        one key per bot -> the ssh.login is attributed to that bot
       "shared_keys": {"SHA256:<fp>": "<label>"},      a key several bots use -> tagged ssh-shared-key, NOT attributed
       "service_keys":{"SHA256:<fp>": "<label>"}}      a machine/service key (relay, OOB, terminal ...)
    Re-read when the file changes. A missing/bad file means "no map": logins are reported exactly as before."""

    def __init__(self, path: str | None = SSH_KEY_BOTS_FILE):
        self.path, self._mtime, self._maps = path, None, {}

    def _load(self) -> dict:
        if not self.path:
            return {}
        try:
            mt = os.stat(self.path).st_mtime
        except OSError:
            self._mtime, self._maps = None, {}
            return {}
        if mt != self._mtime:
            try:
                with open(self.path, encoding="utf-8") as f:
                    raw = json.load(f)
                self._maps = {k: {str(a): str(b) for a, b in (raw.get(k) or {}).items()}
                              for k in ("keys", "shared_keys", "service_keys")}
            except (OSError, ValueError, AttributeError):
                self._maps = {}
            self._mtime = mt
        return self._maps

    def lookup(self, fp: str | None) -> tuple[str, str | None] | None:
        """None = no map loaded. Else (kind, label): kind in bot|shared|service|unmapped."""
        maps = self._load()
        if not maps or not any(maps.values()):
            return None
        for kind, k in (("bot", "keys"), ("shared", "shared_keys"), ("service", "service_keys")):
            if fp and fp in maps.get(k, {}):
                return kind, maps[k][fp]
        return "unmapped", None


# The username is chosen by the remote client and may contain spaces or whole fake log lines. Both patterns
# must match the entire message, and the greedy user group makes the LAST " from <ip> port <n>" the real one.
_SSH_OK = re.compile(r"Accepted (\S+) for (\S+) from (\S+) port (\d+)(?: ssh2(?:: (?:(\S+) (\S+))?.*)?)?")
_SSH_FAIL = re.compile(r"(?:Failed (?P<auth>\S+) for (?:invalid user )?(?P<user>.*)|Invalid user (?P<unknown>.*))"
                       r" from (?P<ip>\S+) port \d+(?: ssh2(?:: \S+ \S+(?P<extra> .*)?)?)?(?: \[preauth\])?", re.S)
_SSH_FROM = re.compile(r" from \S+ port \d+")
_SUDO = re.compile(r"^\s*(\S+) : (?:(.*?) ; )?TTY=(\S+) ; PWD=(\S+) ; USER=(\S+) ; (?:.*?; )?COMMAND=(.*)$")


# SYSLOG_IDENTIFIER and MESSAGE are whatever the sender wrote (`logger -t sudo ...`). Fields starting with "_"
# are set by journald from the kernel and cannot be forged.
_SUDO_EXES = {"/usr/bin/sudo", "/bin/sudo", "/usr/local/bin/sudo", "/usr/bin/sudo.ws",
              "/usr/lib/cargo/bin/sudo", "/usr/bin/sudo-rs"}  # the last ones: Ubuntu 25.10+ ships sudo-rs
_ROOT_EXES = {"sshd": {"sshd", "sshd-session", "sshd-auth"}, "sudo": {"sudo", "sudo.ws", "sudo-rs"},
              "systemd-logind": {"systemd-logind"}}


def _uid_name(uid: str) -> str | None:
    try:
        import pwd
        return pwd.getpwuid(int(uid)).pw_name
    except (ImportError, KeyError, ValueError, OverflowError):
        return None


def _journal_trust(rec: dict, program: str, actor: str | None = None) -> list[str] | None:
    """None = the record was not written by program. Otherwise extra tags for the event.

    sshd and logind log as root. sudo is setuid, and journald records the CALLER's uid for it, so a non-root
    sudo record must come from the account it names: a local user cannot speak for anyone else, even by racing
    journald's read of _EXE. _EXE/_COMM are missing when the process exits before journald looks (a refused
    sudo can); such a record is kept and tagged instead of losing it. _SYSTEMD_UNIT is not checked: sshd moves
    itself from ssh.service to session-N.scope, so the unit of a real login varies."""
    uid, exe, comm = rec.get("_UID"), rec.get("_EXE"), rec.get("_COMM")
    if not isinstance(uid, str):
        return None
    if program == "sudo" and rec.get("_TRANSPORT") == "stdout":
        return None  # `systemd-cat -t sudo sudo ...`: sudo's terminal output under a chosen identifier
    if uid != "0" and not (program == "sudo" and actor and _uid_name(uid) == actor):
        return None
    if exe:
        ok = os.path.basename(str(exe)) in _ROOT_EXES[program] if uid == "0" else exe in _SUDO_EXES
        return [] if ok else None
    if comm and comm not in _ROOT_EXES[program]:
        return None
    return ["journal-exe-missing"]


def parse_journal(rec: dict, key_map: "SshKeyMap | None" = None) -> dict | None:
    """One journald JSON record -> producer event (or None to skip).
    Records whose trusted journald fields do not fit the program are skipped (see _journal_trust).
    With a key_map, a publickey login is attributed by the key fingerprint (see SshKeyMap)."""
    msg = rec.get("MESSAGE")
    if isinstance(msg, list):  # binary message
        return None
    msg = str(msg or "")
    ident = rec.get("SYSLOG_IDENTIFIER") or rec.get("_COMM") or ""
    if not isinstance(ident, str):  # a sender may repeat its own fields; real programs do not
        return None
    ts = None
    if rec.get("__REALTIME_TIMESTAMP"):
        ts = int(rec["__REALTIME_TIMESTAMP"]) / 1_000_000
    base = {"ts_utc": ts, "source": {"name": "journald", "unit": rec.get("_SYSTEMD_UNIT"), "cursor": rec.get("__CURSOR")}}
    if ident.startswith("sshd"):
        trust = _journal_trust(rec, "sshd")
        if trust is None:
            return None
        m = _SSH_OK.fullmatch(msg)
        if m:
            ev = {**base, "action": "ssh.login", "category": "ssh", "actor_id": m.group(2), "identity_source": "os_user",
                  "identity_ref": m.group(2), "src_ip": m.group(3), "result": "ok", "target": "sshd",
                  "summary": f"{m.group(2)} logged in over SSH ({m.group(1)}) from {m.group(3)}",
                  "details": {"auth": m.group(1), "port": int(m.group(4)), "key_type": m.group(5), "fp": m.group(6),
                              "line": msg}}
            if key_map is not None and m.group(1) == "publickey" and m.group(6):
                found = key_map.lookup(m.group(6))
                if found:
                    kind, label = found
                    d = ev["details"]
                    # "<type> SHA256:<fp>" keeps the fingerprint readable (the redactor only spares it with that prefix)
                    d["key_id"] = f"{m.group(5) or 'KEY'} {m.group(6)}"
                    if kind == "bot":
                        d["user"], d["bot"] = m.group(2), label
                        ev["actor_id"] = label
                        ev["tags"] = ["ssh-bot-key", f"bot:{label}"]
                        ev["summary"] = f"bot {label} logged in over SSH as {m.group(2)} (own key) from {m.group(3)}"
                    elif kind == "shared":
                        d["key_label"] = label
                        ev["tags"] = ["ssh-shared-key"]
                        ev["summary"] = (f"{m.group(2)} logged in over SSH with a shared key ({label}); "
                                         f"bot not identifiable, from {m.group(3)}")
                    elif kind == "service":
                        d["key_label"] = label
                        ev["tags"] = ["ssh-service-key"]
                    else:
                        ev["tags"] = ["ssh-unmapped-key"]
            if trust:
                ev["tags"] = ev.get("tags", []) + trust
            return ev
        m = _SSH_FAIL.fullmatch(msg)
        if m:
            user = m["user"] if m["user"] is not None else m["unknown"]
            ip = m["ip"]
            if m["extra"] and _SSH_FROM.search(user):
                ip = None  # certificate key IDs are client-chosen too: the real address is ambiguous, see details.line
            return {**base, "tags": trust, "action": "ssh.login_failed", "category": "ssh", "actor_id": "external",
                    "actor_kind": "external", "identity_source": "unverified", "src_ip": ip, "result": "denied",
                    "target": f"user:{user}", "summary": f"Failed SSH login for {user} from {ip or 'an ambiguous address'}",
                    "details": {"user": user, "auth": m["auth"], "line": msg}}
        return None
    if ident == "sudo":
        m = _SUDO.search(msg)
        trust = _journal_trust(rec, "sudo", m.group(1)) if m else None
        if trust is not None:
            denied = bool(m.group(2)) and "not allowed" in (m.group(2) or "") or "incorrect password" in (m.group(2) or "")
            return {**base, "tags": trust, "action": "sudo.command", "category": "sudo", "actor_id": m.group(1),
                    "identity_source": "os_user", "identity_ref": m.group(1), "result": "denied" if denied else "ok",
                    "target": f"runas:{m.group(5)}", "summary": f"{m.group(1)} ran as {m.group(5)}: {m.group(6)[:150]}",
                    "details": {"runas": m.group(5), "cwd": m.group(4), "command": m.group(6), "tty": m.group(3)}}
        return None
    if ident == "systemd" and rec.get("_PID") == "1" and rec.get("UNIT") and rec.get("JOB_RESULT"):
        return {**base, "action": f"service.{rec.get('JOB_TYPE', 'job')}", "category": "service",
                "actor_id": "system:systemd", "actor_kind": "system", "identity_source": "os_user",
                "target": rec["UNIT"], "result": "ok" if rec["JOB_RESULT"] == "done" else "failed",
                "summary": msg[:200], "details": {"unit": rec["UNIT"], "result_detail": rec["JOB_RESULT"]}}
    if ident == "systemd-logind" and ("New session" in msg or "Removed session" in msg):
        trust = _journal_trust(rec, "systemd-logind")
        if trust is None:
            return None
        return {**base, "tags": trust, "action": "login.session_" + ("open" if "New" in msg else "close"), "category": "login",
                "actor_id": "system:logind", "actor_kind": "system", "identity_source": "os_user", "result": "info",
                "summary": msg[:200], "details": {"line": msg}}
    return None


class Journald(_StateMixin):
    MATCHES = ["SYSLOG_IDENTIFIER=sshd", "SYSLOG_IDENTIFIER=sshd-session", "SYSLOG_IDENTIFIER=sudo",
               "SYSLOG_IDENTIFIER=systemd-logind", "_PID=1"]

    def __init__(self, spool, name: str = "journald", runner=None, key_bots_file: str | None = SSH_KEY_BOTS_FILE):
        self.spool, self.name = spool, name
        self.key_map = SshKeyMap(key_bots_file)
        self.runner = runner or (lambda argv: subprocess.run(argv, capture_output=True, text=True, timeout=30).stdout)

    def read(self):
        if not shutil.which("journalctl") and self.runner is None:
            return
        cur = self._get("cursor")
        argv = ["journalctl", "-o", "json", "--no-pager", "-n", "2000"]
        argv += [f"--after-cursor={cur}"] if cur else ["--since=-5min"]
        for i, m in enumerate(self.MATCHES):
            if i:
                argv.append("+")
            argv.append(m)
        for line in (self.runner(argv) or "").split("\n"):  # splitlines() also cuts at U+2028/U+0085 inside a message
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            cur = rec.get("__CURSOR") or cur
            position = self._pos(cursor=cur) if cur else {}
            try:
                ev = parse_journal(rec, self.key_map)
            except Exception as exc:
                ev = bad_record_event(self.name, exc, position)
            if ev:
                yield ev, position
        if cur:
            yield None, self._pos(cursor=cur)


WIN_EVENTS = {
    4624: ("login.logon", "ok"), 4625: ("login.logon_failed", "denied"), 4634: ("login.logoff", "info"),
    4647: ("login.logoff", "info"), 4648: ("login.explicit_credentials", "info"), 4672: ("login.admin_logon", "info"),
    4778: ("rdp.reconnect", "info"), 4779: ("rdp.disconnect", "info"), 1149: ("rdp.auth_ok", "ok"),
    21: ("rdp.session_logon", "ok"), 23: ("rdp.session_logoff", "info"), 24: ("rdp.session_disconnect", "info"),
    25: ("rdp.session_reconnect", "info"), 4720: ("account.created", "ok"), 4722: ("account.enabled", "ok"),
    4725: ("account.disabled", "ok"), 4726: ("account.deleted", "ok"), 4724: ("account.password_reset", "ok"),
    4732: ("account.group_add", "ok"), 4733: ("account.group_remove", "ok"), 4719: ("config.audit_policy_changed", "info"),
    1102: ("integrity.security_log_cleared", "info"), 7045: ("service.installed", "ok"), 7040: ("service.start_type_changed", "ok"),
    4697: ("service.installed", "ok"), 4688: ("process.created", "info"), 4104: ("process.powershell_script", "info"),
}
# The Target* fields name the person acting only in these events. Everywhere else Subject* acted ON Target*.
_WIN_TARGET_IS_ACTOR = {4624, 4625, 4634, 4647}
# Account and group changes: with no subject the actor is unknown, never the affected account.
_WIN_ACCOUNT_CHANGE = {4720, 4722, 4723, 4724, 4725, 4726, 4727, 4728, 4729, 4730, 4731, 4732, 4733, 4734, 4735, 4737,
                       4738, 4740, 4754, 4755, 4756, 4757, 4758, 4764, 4767, 4781}
_WIN_GROUP_CHANGE = {4727, 4728, 4729, 4730, 4731, 4732, 4733, 4734, 4735, 4737, 4754, 4755, 4756, 4757, 4758, 4764}
_NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}


def _win_ip(value: str | None) -> str | None:
    """Terminal Services also writes LOCAL (console) or nothing here."""
    try:
        return str(ipaddress.ip_address((value or "").strip().split("%")[0]))
    except ValueError:
        return None


def _win_actor(eid: int, data: dict) -> tuple[str | None, str | None, str | None]:
    """(actor name, its SID, affected account or group) for one event."""
    def val(key):
        v = (data.get(key) or "").strip()
        return None if v in ("", "-") else v
    target = (val("TargetUserName"), val("TargetUserSid") or val("TargetSid"))
    subject = (val("SubjectUserName"), val("SubjectUserSid"))
    if eid in _WIN_TARGET_IS_ACTOR:
        return (*(target if target[0] else subject), None)
    if eid in _WIN_ACCOUNT_CHANGE:
        return (*subject, target[0])
    if subject[0]:
        return (*subject, target[0] if eid == 4648 else None)  # 4648: subject used target's credentials
    if target[0]:
        return (*target, None)
    session = val("Param1") if eid == 1149 else (val("User") or (val("AccountName") if eid in (4778, 4779) else None))
    return (session.rsplit("\\", 1)[-1] if session else None), None, None


def parse_win_event_xml(xml_text: str, channel: str) -> dict | None:
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return None
    sysn = root.find("e:System", _NS)
    if sysn is None:
        return None
    eid = int((sysn.findtext("e:EventID", default="0", namespaces=_NS) or "0").strip())
    rid = int(sysn.findtext("e:EventRecordID", default="0", namespaces=_NS) or 0)
    tc = sysn.find("e:TimeCreated", _NS)
    ts = tc.get("SystemTime") if tc is not None else None
    data = {}
    for d in root.iterfind(".//e:EventData/e:Data", _NS):
        if d.get("Name"):
            data[d.get("Name")] = d.text or ""
    for d in root.iterfind("e:UserData//*", _NS):  # Terminal Services, 1102: named elements, provider namespace
        if len(d) == 0:
            data.setdefault(d.tag.rsplit("}", 1)[-1], d.text or "")
    action, result = WIN_EVENTS.get(eid, (f"win.event_{eid}", "info"))
    user, sid, affected = _win_actor(eid, data)
    user = user or "unknown"
    ip = _win_ip(data.get("IpAddress") or data.get("ClientAddress") or data.get("Address")
                 or (data.get("Param3") if eid == 1149 else None))
    tags = ["tamper-suspected"] if eid in (1102, 4719) else []
    return {"ts_utc": ts, "action": action, "category": action.split(".")[0] if action.split(".")[0] in
            ("login", "rdp", "service", "config", "integrity") else "other", "actor_id": user.lower()[:63],
            "identity_source": "os_user", "identity_ref": sid,
            "src_ip": ip, "result": result, "target": affected or channel, "tags": tags,
            "target_type": ("group" if eid in _WIN_GROUP_CHANGE else "account") if affected else None,
            "summary": f"Windows event {eid} on {channel}: {action.replace('.', ' ')} "
                       f"({user}{' -> ' + affected if affected else ''})",
            "details": {"event_id_win": eid, "record_id": rid, "channel": channel, "logon_type": data.get("LogonType"),
                        **{k: v for k, v in data.items() if k not in ("LogonType",)}},
            "source": {"name": f"win.{channel}", "record_id": rid}}


class WinEventLog(_StateMixin):
    CHANNELS = ["Security", "System", "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational",
                "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational", "OpenSSH/Operational",
                "Microsoft-Windows-Windows Defender/Operational"]

    def __init__(self, spool, channels: list[str] | None = None, runner=None):
        self.spool, self.name = spool, "winevt"
        self.channels = channels or self.CHANNELS
        self.runner = runner or (lambda argv: subprocess.run(argv, capture_output=True, text=True, timeout=30).stdout)

    def read(self):
        for ch in self.channels:
            last = int(self._get(f"rid:{ch}", 0))
            q = f"*[System[EventRecordID>{last}]]"
            xml = self.runner(["wevtutil", "qe", ch, f"/q:{q}", "/f:xml", "/c:500", "/rd:false"]) or ""
            for chunk in re.findall(r"<Event [\s\S]*?</Event>", xml):
                rid = re.search(r"<EventRecordID>\s*(\d+)", chunk)
                if not rid:
                    continue
                last = max(last, int(rid[1]))
                position = self._pos(**{f"rid:{ch}": last})
                try:
                    ev = parse_win_event_xml(chunk, ch)
                    if ev is None:
                        raise ValueError("unreadable event XML")
                except Exception as exc:
                    ev = bad_record_event(self.name, exc, position)
                yield ev, position


def build_sources(cfg_list: list[dict], spool) -> list:
    out = []
    for c in cfg_list or []:
        t = c["type"]
        if t == "jsonl":
            out.append(JsonlTail(c["name"], c["path"], c["adapter"], spool, c.get("start_at_end", True)))
        elif t == "sqlite":
            out.append(SqlitePoll(c["name"], c["path"], c["table"], c["adapter"], spool, c.get("id_col", "id")))
        elif t == "journald":
            out.append(Journald(spool, key_bots_file=c.get("ssh_key_bots_file", SSH_KEY_BOTS_FILE)))
        elif t == "winevt":
            out.append(WinEventLog(spool, c.get("channels")))
    return out
