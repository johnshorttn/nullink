"""Live sources the agent tails (read-only). Each has poll() -> list[producer events] and keeps
its position in the spool's agent_state so restarts resume without duplicates.

  JsonlTail       Nullink/NullVault/broker JSONL audit files (after the legacy import cutover)
  SqlitePoll      one audit table, opened mode=ro (master worker, recovery, MCP approval.db)
  Journald        `journalctl -o json --after-cursor` for sshd, sudo, systemd, logind, tailscaled
  WinEventLog     `wevtutil qe <channel>` on nullwin1 (Security/System/RDP/OpenSSH/Defender)
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import sqlite3
import subprocess
import xml.etree.ElementTree as ET

from nullaudit.legacy.adapters import adapt


class _StateMixin:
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

    def poll(self) -> list[dict]:
        out = []
        try:
            fd = os.open(self.path, os.O_RDONLY)
        except FileNotFoundError:
            return out
        try:
            st = os.fstat(fd)
            off = int(self._get("offset", 0))
            ino = self._get("inode")
            if ino not in (None, st.st_ino) or st.st_size < off:
                out.append({"action": "legacy.source_changed", "actor_id": "system:agent", "actor_kind": "system",
                            "identity_source": "agent", "category": "audit_meta", "result": "info",
                            "target": self.path, "tags": ["tamper-suspected" if st.st_size < off and ino == st.st_ino else "rotated"],
                            "summary": f"{os.path.basename(self.path)} was rotated or shrank; tailing restarts at 0.",
                            "details": {"seq_from": off, "bytes": st.st_size}})
                off = 0
            if self._get("cutover_logged") is None:
                self._set("cutover_logged", True)
                out.append({"action": "legacy.cutover", "actor_id": "system:agent", "actor_kind": "system",
                            "identity_source": "agent", "category": "audit_meta", "result": "info",
                            "target": self.path, "summary": f"Chained coverage of {os.path.basename(self.path)} starts at byte {off}.",
                            "details": {"seq_from": off}})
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
                    try:
                        rec = json.loads(raw)
                        if not isinstance(rec, dict):
                            raise ValueError
                    except ValueError:
                        rec = {"event": "unparsed_line", "line": raw.decode("utf-8", "replace")}
                    ev = adapt(self.adapter, rec)
                    ev["source"] = {"name": self.name, "file": self.path, "offset": start,
                                    "line_sha256": hashlib.sha256(raw).hexdigest()}
                    out.append(ev)
            self._set("offset", off)
            self._set("inode", st.st_ino)
        finally:
            os.close(fd)
        return out


class SqlitePoll(_StateMixin):
    def __init__(self, name: str, path: str, table: str, adapter: str, spool, id_col: str = "id"):
        if not table.isidentifier() or not id_col.isidentifier():
            raise ValueError("bad identifier")
        self.name, self.path, self.table, self.adapter, self.spool, self.id_col = name, path, table, adapter, spool, id_col

    def poll(self) -> list[dict]:
        if not os.path.exists(self.path):
            return []
        last = int(self._get("last_id", 0))
        con = sqlite3.connect(f"file:{self.path}?mode=ro", uri=True, timeout=2)
        try:
            con.row_factory = sqlite3.Row
            rows = con.execute(f"SELECT * FROM {self.table} WHERE {self.id_col} > ? ORDER BY {self.id_col} LIMIT 1000",
                               (last,)).fetchall()
        finally:
            con.close()
        out = []
        for r in rows:
            rec = dict(r)
            ev = adapt(self.adapter, rec)
            ev["source"] = {"name": self.name, "table": self.table, "rowid": rec[self.id_col]}
            out.append(ev)
            last = max(last, int(rec[self.id_col]))
        self._set("last_id", last)
        return out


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


def parse_journal(rec: dict, key_map: "SshKeyMap | None" = None) -> dict | None:
    """One journald JSON record -> producer event (or None to skip).
    With a key_map, a publickey login is attributed by the key fingerprint (see SshKeyMap)."""
    msg = rec.get("MESSAGE")
    if isinstance(msg, list):  # binary message
        return None
    msg = str(msg or "")
    ident = rec.get("SYSLOG_IDENTIFIER") or rec.get("_COMM") or ""
    ts = None
    if rec.get("__REALTIME_TIMESTAMP"):
        ts = int(rec["__REALTIME_TIMESTAMP"]) / 1_000_000
    base = {"ts_utc": ts, "source": {"name": "journald", "unit": rec.get("_SYSTEMD_UNIT"), "cursor": rec.get("__CURSOR")}}
    if ident.startswith("sshd"):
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
            return ev
        m = _SSH_FAIL.fullmatch(msg)
        if m:
            user = m["user"] if m["user"] is not None else m["unknown"]
            ip = m["ip"]
            if m["extra"] and _SSH_FROM.search(user):
                ip = None  # certificate key IDs are client-chosen too: the real address is ambiguous, see details.line
            return {**base, "action": "ssh.login_failed", "category": "ssh", "actor_id": "external",
                    "actor_kind": "external", "identity_source": "unverified", "src_ip": ip, "result": "denied",
                    "target": f"user:{user}", "summary": f"Failed SSH login for {user} from {ip or 'an ambiguous address'}",
                    "details": {"user": user, "auth": m["auth"], "line": msg}}
        return None
    if ident == "sudo":
        m = _SUDO.search(msg)
        if m:
            denied = bool(m.group(2)) and "not allowed" in (m.group(2) or "") or "incorrect password" in (m.group(2) or "")
            return {**base, "action": "sudo.command", "category": "sudo", "actor_id": m.group(1),
                    "identity_source": "os_user", "identity_ref": m.group(1), "result": "denied" if denied else "ok",
                    "target": f"runas:{m.group(5)}", "summary": f"{m.group(1)} ran as {m.group(5)}: {m.group(6)[:150]}",
                    "details": {"runas": m.group(5), "cwd": m.group(4), "command": m.group(6), "tty": m.group(3)}}
        return None
    if ident == "systemd" and rec.get("UNIT") and rec.get("JOB_RESULT"):
        return {**base, "action": f"service.{rec.get('JOB_TYPE', 'job')}", "category": "service",
                "actor_id": "system:systemd", "actor_kind": "system", "identity_source": "os_user",
                "target": rec["UNIT"], "result": "ok" if rec["JOB_RESULT"] == "done" else "failed",
                "summary": msg[:200], "details": {"unit": rec["UNIT"], "result_detail": rec["JOB_RESULT"]}}
    if ident == "systemd-logind" and ("New session" in msg or "Removed session" in msg):
        return {**base, "action": "login.session_" + ("open" if "New" in msg else "close"), "category": "login",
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

    def poll(self) -> list[dict]:
        if not shutil.which("journalctl") and self.runner is None:
            return []
        cur = self._get("cursor")
        argv = ["journalctl", "-o", "json", "--no-pager", "-n", "2000"]
        argv += [f"--after-cursor={cur}"] if cur else ["--since=-5min"]
        for i, m in enumerate(self.MATCHES):
            if i:
                argv.append("+")
            argv.append(m)
        out = []
        for line in (self.runner(argv) or "").splitlines():
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            cur = rec.get("__CURSOR") or cur
            ev = parse_journal(rec, self.key_map)
            if ev:
                out.append(ev)
        if cur:
            self._set("cursor", cur)
        return out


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
_NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}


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
    for d in root.iterfind(".//e:UserData//*", _NS):
        pass
    action, result = WIN_EVENTS.get(eid, (f"win.event_{eid}", "info"))
    user = data.get("TargetUserName") or data.get("SubjectUserName") or "unknown"
    ip = data.get("IpAddress") if data.get("IpAddress") not in (None, "-", "") else None
    tags = ["tamper-suspected"] if eid in (1102, 4719) else []
    return {"ts_utc": ts, "action": action, "category": action.split(".")[0] if action.split(".")[0] in
            ("login", "rdp", "service", "config", "integrity") else "other", "actor_id": user.lower()[:63],
            "identity_source": "os_user", "identity_ref": data.get("TargetUserSid") or data.get("SubjectUserSid"),
            "src_ip": ip, "result": result, "target": channel, "tags": tags,
            "summary": f"Windows event {eid} on {channel}: {action.replace('.', ' ')} ({user})",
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

    def poll(self) -> list[dict]:
        out = []
        for ch in self.channels:
            last = int(self._get(f"rid:{ch}", 0))
            q = f"*[System[EventRecordID>{last}]]"
            xml = self.runner(["wevtutil", "qe", ch, f"/q:{q}", "/f:xml", "/c:500", "/rd:false"]) or ""
            for chunk in re.findall(r"<Event [\s\S]*?</Event>", xml):
                ev = parse_win_event_xml(chunk, ch)
                if ev:
                    out.append(ev)
                    last = max(last, ev["details"]["record_id"])
            self._set(f"rid:{ch}", last)
        return out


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
