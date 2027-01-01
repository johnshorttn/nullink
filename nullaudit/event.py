"""The common entry shape, shared by agents, the collector, importers and the viewer.

A producer hands the agent a plain dict. normalize() turns it into the redacted,
validated core that gets canonicalised and hashed. Actor kind/role come from the
role registry (John = admin, bots = editors), never from the producer's say-so.
"""
from __future__ import annotations

import os
import re
import time
import uuid
try:
    import pwd
except ImportError:  # Windows agents have no producer socket
    pwd = None
from datetime import datetime, timezone

from nullaudit.canon import MAX_SAFE_INT
from nullaudit.redact import Redactor, clean_chars, merge_reports

CANON_VERSION = 1

ACTOR_KINDS = ("admin", "editor", "relay", "system", "external", "unknown")
IDENTITY_SOURCES = ("ui_session", "a2a_token", "tailnet_node", "relay_internal", "os_user",
                    "unverified", "legacy_inferred", "agent")
RESULTS = ("ok", "failed", "denied", "blocked_limit", "cancelled", "awaiting_admin", "timeout",
           "error", "pending", "info", "unknown")
APPROVAL_STATES = ("not_required", "proposed", "awaiting_admin", "approved", "rejected")
CATEGORIES = ("login", "ssh", "rdp", "sudo", "service", "file", "git", "bot", "ai", "network",
              "health", "audit_meta", "vault", "job", "council", "approval", "config", "access",
              "share", "guest", "mail", "other")

# Restricted block (John, 2026-12-09 8:45 PM ET): the Caddy access-log request URI is stored INTACT so the exact
# text of an attack (SQL injection ...) can be read. It is NOT redacted, NOT indexed/searchable, never shown in
# lists, tags, streams, exports or to bots; only John's admin session (or a bot with an approved, time-limited
# grant for that one entry) can read it. Only these streams may carry it, and only these keys.
RESTRICTED_STREAMS = ("caddy.access",)
RESTRICTED_KEYS = ("uri",)
RESTRICTED_MAX = 8192

SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9._:@-]{0,62}$")
ACTION_RE = re.compile(r"^[a-z0-9][a-z0-9_.:-]{0,95}$")

# Short text limits (log-injection defence: structured JSON only, bounded free text).
LIMITS = {"summary": 300, "reason": 500, "target": 300, "project": 80, "job_id": 80,
          "session_id": 128, "identity_ref": 128, "target_type": 40, "stream": 64,
          "on_behalf_of": 64, "actor_role": 40, "src_ip": 64}

# Allowlist of `details` keys. Keys not listed for the action's family are dropped
# (their names are kept in details._dropped). "*" applies to every action.
DETAIL_ALLOW: dict[str, set[str]] = {
    "*": {"count", "bytes", "len", "hmac", "preview", "preview_redacted", "rc", "exit_code",
          "status", "http_status", "duration_ms", "duration_sec", "secs", "ms", "method", "path",
          "repo", "ref", "branch", "sha", "old_sha", "new_sha", "commit", "commits", "files",
          "added", "modified", "deleted", "event", "op", "verb", "unit", "pid", "uid", "gid",
          "user", "runas", "cwd", "command", "args", "host", "port", "fp", "key_type", "auth",
          "outcome", "decision", "review", "number", "purpose", "source", "device", "device_id",
          "request_id", "approval_id", "token_id", "model", "provider", "participant", "tokens_in",
          "tokens_out", "cost", "estimated_cost", "tier", "tool", "upstream", "scope", "ttl",
          "expires", "limited", "chars", "role", "room", "rooms", "message_id", "task", "native",
          "legacy", "spool_depth", "pending", "acked_through", "central_head", "agent_version",
          "clock", "sync", "uptime_sec", "dropped", "classes", "seq_from", "seq_to", "file_id",
          "link_id", "fmt", "opens", "max_opens", "report", "target_host", "gen", "peer", "cmd",
          "err", "unlocked", "reused", "pin_ttl_sec", "session_minutes", "via", "unit_state",
          "container", "image", "package", "version", "channel", "event_id_win", "record_id",
          "logon_type", "workstation", "process", "parent", "hashes", "tag", "tags", "filter",
          "export_format", "verify", "checkpoint", "server_heads", "witness", "payload_sha256",
          "output_sha256", "head_sha", "result_detail", "name", "title_len", "body_len", "kind",
          "label", "labels", "id", "items", "allow_rooms", "command_name", "target_id",
          "summary_counts", "line", "matches", "seconds", "reason_code", "cost_note", "caller",
          "sudo_uid", "state", "from_state", "to_state", "handoff", "from", "to", "worker",
          "seat", "plan", "flags", "flag", "proposal", "approved_by", "files_changed", "bot", "key_id", "key_label"},
}

DESTRUCTIVE_RE = re.compile(
    r"(?i)(^|[._:-])(delete|deleted|remove|removed|rm|purge|drop|truncate|wipe|destroy|revoke|"
    r"reset[-_]?hard|force[-_]?push|history[-_]?rewrite|clean|retire|disable|uninstall|"
    r"reboot|poweroff|shutdown|kill|overwrite|rotate)($|[._:-])"
)
HIGH_PRIORITY_RE = re.compile(r"(?i)^(approval|identity|config|integrity|server|audit|agent\.spool|"
                              r"retention|tag|key|enrol|sudo|ssh|login|vault)")


def now_utc() -> str:
    t = time.time()
    return datetime.fromtimestamp(t, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def to_utc_string(value) -> str | None:
    """Accept epoch seconds/millis, ISO strings with offsets or Z; return RFC 3339 UTC µs Z."""
    if value is None or value == "":
        return None
    try:
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            v = float(value)
            if v > 1e12:
                v /= 1000.0
            dt = datetime.fromtimestamp(v, tz=timezone.utc)
        else:
            s = str(value).strip()
            if re.fullmatch(r"\d{9,13}(\.\d+)?", s):
                return to_utc_string(float(s))
            s = s.replace("Z", "+00:00").replace("z", "+00:00")
            if " " in s and "T" not in s:
                s = s.replace(" ", "T", 1)
            dt = datetime.fromisoformat(s)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)  # legacy logs are UTC (section 12, gap 5)
            dt = dt.astimezone(timezone.utc)
        return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    except (ValueError, OverflowError, OSError):
        return None


def uuid7() -> str:
    """UUIDv7: 48-bit ms timestamp + random; sortable by creation time."""
    ms = int(time.time() * 1000)
    rand = int.from_bytes(os.urandom(10), "big")
    value = (ms & ((1 << 48) - 1)) << 80
    value |= 0x7 << 76
    value |= ((rand >> 62) & 0xFFF) << 64
    value |= 0b10 << 62
    value |= rand & ((1 << 62) - 1)
    return str(uuid.UUID(int=value))


def classify_destructive(action: str, details: dict | None = None) -> bool:
    if DESTRUCTIVE_RE.search(action or ""):
        return True
    d = details or {}
    for k in ("command", "cmd", "args"):
        v = d.get(k)
        if isinstance(v, list):
            v = " ".join(map(str, v))
        if isinstance(v, str) and re.search(
                r"(?i)\b(rm\s+-[a-z]*r|git\s+(push\s+.*--force|push\s+-f|reset\s+--hard|clean\s+-[a-z]*f)|"
                r"drop\s+(table|database)|truncate\s+table|mkfs|dd\s+if=|shred|userdel|deluser)", v):
            return True
    return False


def is_high_priority(core: dict) -> bool:
    return bool(core.get("destructive") or core.get("approval_state")
                or HIGH_PRIORITY_RE.search(core.get("action") or "")
                or core.get("result") in ("denied", "failed"))

# Identity claims only a configured trusted producer may make over the agent socket.
TRUSTED_ONLY_SOURCES = ("ui_session", "a2a_token", "legacy_inferred")


def _os_account(uid: int) -> str | None:
    try:
        return pwd.getpwuid(uid).pw_name.lower() if pwd else None
    except (KeyError, OverflowError):
        return None


class Roles:
    """Role registry. John is the administrator; bots are editors.

    {"actors": {"john": {"kind": "admin", "role": "administrator"},
                "morc": {"kind": "editor", "role": "editor"}, ...},
     "tokens": {"<a2a token_id>": "jinx"},  "uids": {"1001": "morc"}}
    """

    def __init__(self, data: dict | None = None):
        data = data or {}
        self.actors = {"john": {"kind": "admin", "role": "administrator"}}
        self.actors.update(data.get("actors") or {})
        self.tokens = dict(data.get("tokens") or {})
        self.uids = {str(k): v for k, v in (data.get("uids") or {}).items()}

    def resolve(self, ev: dict, peer_uid: int | None = None,
                trusted: bool = False) -> tuple[str, str, str, str, list[str]]:
        """Returns (actor_id, actor_kind, actor_role, identity_source, tags).

        peer_uid is the kernel-provided UID of a socket producer (None = the agent's own sources).
        For a peer, an OS identity comes from that UID, and session/token claims count only when the
        producer is `trusted`; otherwise they are recorded as unverified and tagged."""
        tags: list[str] = []
        src = ev.get("identity_source") or "unverified"
        actor = (ev.get("actor_id") or "").strip().lower() or "unknown"
        ref = ev.get("identity_ref")
        if peer_uid is not None:
            if src == "os_user":
                ref = str(peer_uid)
                mapped = self.uids.get(ref)
                owner = mapped or _os_account(peer_uid)
                if owner and actor in ("unknown", owner):
                    actor = owner
                elif actor != "unknown":
                    tags.append("identity-mismatch")
                    if mapped:
                        actor = mapped
                    else:  # keep the claimed name readable, but not as a verified identity
                        src = "unverified"
            elif src in TRUSTED_ONLY_SOURCES and not trusted:
                tags.append("identity-untrusted-producer")
                src = "unverified"
        if src == "a2a_token" and ref and str(ref) in self.tokens:
            mapped = self.tokens[str(ref)]
            if actor not in ("unknown", mapped):
                tags.append("identity-mismatch")
            actor = mapped
        if src == "os_user" and ref and str(ref) in self.uids and actor == "unknown":
            actor = self.uids[str(ref)]
        entry = self.actors.get(actor)
        if entry:
            kind, role = entry.get("kind", "unknown"), entry.get("role", entry.get("kind", "unknown"))
        else:
            kind = ev.get("actor_kind") if ev.get("actor_kind") in ("relay", "system", "external") else "unknown"
            role = kind
        # Only a verified UI session (or John's own OS account) can carry administrator rights.
        if kind == "admin" and src not in ("ui_session", "os_user", "legacy_inferred"):
            tags.append("identity-unverified-admin")
            kind, role = "unknown", "unverified-claim"
        if src in ("unverified",):
            tags.append("identity-unverified")
        return actor, kind, role, src, tags


def normalize(ev: dict, redactor: Redactor, roles: Roles | None = None,
              allow: dict[str, set[str]] | None = None, use_allowlist: bool = False,
              peer_uid: int | None = None, trusted_producer: bool = False) -> dict:
    """Producer dict -> redacted core fields (without chain fields). Fails closed."""
    roles = roles or Roles()
    allow = allow if allow is not None else DETAIL_ALLOW
    tags: list[str] = [clean_chars(str(t))[:64].lower() for t in (ev.get("tags") or []) if t][:20]
    action = str(ev.get("action") or "unknown").strip().lower()
    action = re.sub(r"[^a-z0-9_.:-]+", "_", action)[:96] or "unknown"
    core: dict = {"v": CANON_VERSION, "action": action}
    reports = []
    try:
        actor, kind, role, src, rtags = roles.resolve(ev, peer_uid, trusted_producer)
        tags.extend(rtags)
        core.update(actor_id=actor if SLUG_RE.match(actor) else re.sub(r"[^a-z0-9._:@-]", "_", actor)[:63] or "unknown",
                    actor_kind=kind, actor_role=role, identity_source=src if src in IDENTITY_SOURCES else "unverified")
        for f in ("identity_ref", "on_behalf_of", "target_type", "target", "project", "job_id",
                  "session_id", "reason", "summary", "stream", "src_ip"):
            v = ev.get(f)
            if v is None or v == "":
                continue
            s, found = redactor.clean_text(v, LIMITS.get(f, 300))
            if found:
                reports.append({"fields": [f], "types": found})
            core[f] = s
        res = str(ev.get("result") or "").lower() or None
        if res:
            core["result"] = res if res in RESULTS else "unknown"
            if res not in RESULTS:
                core.setdefault("details_extra_result", clean_chars(res[:40]))
        cat = ev.get("category")
        if cat:
            core["category"] = cat if cat in CATEGORIES else "other"
        # Full details by default (John). The allowlist is kept as an opt-in for noisy sources.
        details_allow = (allow.get(action.split(".")[0], set()) | allow.get("*", set())) if use_allowlist else None
        details, rep = redactor.redact_details(ev.get("details") or {}, details_allow)
        if "details_extra_result" in core:
            details["result_detail"] = core.pop("details_extra_result")
        reports.append(rep)
        core["details"] = details
        core["destructive"] = bool(ev.get("destructive_hint")) or classify_destructive(action, ev.get("details"))
        ap = ev.get("approval_state")
        if ap in APPROVAL_STATES:
            core["approval_state"] = ap
        for f in ("approval_ref", "caused_by"):
            v = ev.get(f)
            if v:
                try:
                    core[f] = str(uuid.UUID(str(v)))
                except ValueError:
                    pass
        if ev.get("pii"):
            core["pii"] = True
            tags.append("pii")
        src_info = ev.get("source")
        if isinstance(src_info, dict):
            s2, rep2 = redactor.redact_details(src_info, None)
            reports.append(rep2)
            core["source"] = s2
        elif src_info:
            core["source"] = {"name": clean_chars(str(src_info))[:80]}
        native = ev.get("native")
        if isinstance(native, dict):
            core["native"] = {k: (clean_chars(str(v))[:128] if not isinstance(v, int) or abs(v) > MAX_SAFE_INT else v)
                              for k, v in native.items() if k in ("seq", "prev", "hash", "rowid", "offset")}
        rs = ev.get("restricted")
        if isinstance(rs, dict) and str(ev.get("stream") or "") in RESTRICTED_STREAMS:
            blk = {}
            for k in RESTRICTED_KEYS:
                v = rs.get(k)
                if isinstance(v, str) and v:
                    v = v.encode("utf-8", "replace").decode("utf-8").replace("\x00", "\ufffd")  # jsonb refuses NUL
                    if len(v) > RESTRICTED_MAX:
                        v, blk["truncated"] = v[:RESTRICTED_MAX], True
                    blk[k] = v
            if blk:
                core["restricted"] = blk
                tags.append("restricted-full")
        ts = to_utc_string(ev.get("ts_utc") or ev.get("ts")) or now_utc()
        core["ts_utc"] = ts
    except Exception as exc:  # fail closed: never pass the raw payload through
        core = {"v": CANON_VERSION, "action": action, "actor_id": "unknown", "actor_kind": "unknown",
                "actor_role": "unknown", "identity_source": "unverified", "details": {},
                "destructive": False, "ts_utc": now_utc(),
                "redaction": {"failed": True, "error": type(exc).__name__}}
        tags.append("redaction-failed")
        core["tags"] = sorted(set(tags))
        return core
    red = merge_reports(*reports)
    if red:
        core["redaction"] = red
        tags.append("redacted")
    if core.get("destructive"):
        tags.append("destructive")
    if tags:
        core["tags"] = sorted(set(tags))
    return core
