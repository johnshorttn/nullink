"""Acknowledged per-server chain breaks (explicit, one-shot, root-authorized, signed).

A link break in a server chain (entry N's prev_hash is not entry N-1's hash) is normally
refused forever. When the cause is known (for example the 2026-12-12 spool race that linked
main-vps seq 84547 to the genesis hash), root can let ingest continue past exactly that link:

1. As root on the collector host:
     python3 -m nullaudit.cli authorize-chain-break --server-id main-vps --seq 84547 \\
         --expected-prev HEX --actual-prev HEX --entry-hash HEX --reason "..." --spool PATH
   This writes one root-owned authorization file under /etc/nullaudit/chain-breaks/ (O_EXCL,
   O_NOFOLLOW, short expiry) and records the same authority row in
   audit.chain_break_authorizations as the postgres superuser (no login role can write it).
2. The next time that exact break arrives, the collector records a chained, Ed25519-signed
   `integrity.chain_break` event in its own chain, then accepts the entry.
3. Postgres (003_chain_break_authority.sql) accepts the acknowledgment row only with a matching
   authority row, refuses integrity.chain_break from any other server, and accepts the broken
   link only when both exist. The DB cannot check Ed25519; signatures are checked by the
   collector and by `verify`, which requires a trusted collector public key and fails closed.

Single use: an auth_id may appear in one file and one acknowledgment only; a recorded break for
a server/seq cannot be replaced; a different seq or hash is refused.
"""
from __future__ import annotations

import json
import os
import re
import stat
import subprocess
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from nullaudit import chain, keys

BREAK_ACTION = "integrity.chain_break"
BREAK_ACTOR = "system:collector"
DEFAULT_AUTH_DIR = "/etc/nullaudit/chain-breaks"
DEFAULT_COLLECTOR_ID = "collector"   # the DB guard (003) trusts acknowledgments only from this chain
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_SID = re.compile(r"^[a-z0-9][a-z0-9._-]{0,62}$")
_BY = re.compile(r"^[A-Za-z0-9._@:+-]{1,64}$")
FIELDS = ("server_id", "seq", "expected_prev_hash", "actual_prev_hash", "entry_hash")
MAX_TTL = timedelta(hours=24)
CLOCK_SKEW = timedelta(minutes=5)
MAX_FILE = 8192


class AuthorizationError(Exception):
    pass


def _ts(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _parse(s) -> datetime | None:
    try:
        return datetime.strptime(s, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


def _check_values(server_id, seq, expected, actual, entry) -> None:
    if not isinstance(server_id, str) or not _SID.match(server_id):
        raise AuthorizationError("bad server id")
    if server_id == DEFAULT_COLLECTOR_ID:
        raise AuthorizationError("the collector's own chain cannot be acknowledged")
    if not isinstance(seq, int) or isinstance(seq, bool) or seq < 2:
        raise AuthorizationError("seq must be an integer >= 2")
    for name, v in (("expected_prev_hash", expected), ("actual_prev_hash", actual), ("entry_hash", entry)):
        if not isinstance(v, str) or not _HEX64.match(v):
            raise AuthorizationError(f"{name} must be 64 lowercase hex characters")
    if expected == actual:
        raise AuthorizationError("expected and actual prev_hash are equal: there is no break")


def _check_reason(reason) -> str:
    if not isinstance(reason, str):
        raise AuthorizationError("reason must be text")
    reason = reason.strip()
    if not 10 <= len(reason) <= 500 or any(ord(ch) < 32 or ord(ch) == 127 for ch in reason):
        raise AuthorizationError("reason must be 10-500 printable characters")
    return reason


def validate_document(doc, *, now: datetime | None = None, check_expiry: bool = True) -> dict:
    """Schema, issued/expiry window and reason. Raises AuthorizationError."""
    if not isinstance(doc, dict) or doc.get("v") != 1:
        raise AuthorizationError("not a v1 authorization")
    _check_values(doc.get("server_id"), doc.get("seq"), doc.get("expected_prev_hash"), doc.get("actual_prev_hash"),
                  doc.get("entry_hash"))
    try:
        if str(uuid.UUID(doc.get("auth_id"))) != doc.get("auth_id"):
            raise ValueError
    except (TypeError, ValueError, AttributeError):
        raise AuthorizationError("bad auth_id")
    _check_reason(doc.get("reason"))
    if not isinstance(doc.get("authorized_by"), str) or not _BY.match(doc["authorized_by"]):
        raise AuthorizationError("bad authorized_by")
    issued, exp = _parse(doc.get("authorized_at")), _parse(doc.get("expires_at"))
    if issued is None or exp is None or not issued < exp <= issued + MAX_TTL:
        raise AuthorizationError("bad issued/expiry window")
    now = now or datetime.now(timezone.utc)
    if issued > now + CLOCK_SKEW:
        raise AuthorizationError("issued in the future")
    if check_expiry and now > exp:
        raise AuthorizationError("expired")
    return doc


def auth_path(auth_dir: str | Path, server_id: str, seq: int) -> Path:
    return Path(auth_dir) / f"{server_id}-{int(seq)}.json"


def _bad_mode(st, owner_uid: int) -> bool:
    return st.st_uid not in (owner_uid, 0) or bool(st.st_mode & (stat.S_IWGRP | stat.S_IWOTH))


def trusted_dir(path: str | Path, owner_uid: int = 0, trusted_from: str | Path = "/") -> bool:
    """Every component from trusted_from down to path: a real directory (no symlink), owned by
    owner_uid or root, not group/world writable."""
    p, base = Path(os.path.abspath(path)), Path(os.path.abspath(trusted_from))
    if p != base and base not in p.parents:
        return False
    chain_ = [p] + [q for q in p.parents if q == base or base in q.parents]
    for comp in chain_:
        try:
            st = os.lstat(comp)
        except OSError:
            return False
        if not stat.S_ISDIR(st.st_mode) or _bad_mode(st, owner_uid):
            return False
    return True


def _read_trusted(p: Path, owner_uid: int) -> dict | None:
    """open(O_NOFOLLOW) then fstat the same descriptor before reading it."""
    try:
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or _bad_mode(st, owner_uid) or st.st_size > MAX_FILE or st.st_nlink != 1:
            return None
        data = os.read(fd, MAX_FILE + 1)
    finally:
        os.close(fd)
    try:
        doc = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None
    return doc if isinstance(doc, dict) else None


def write_authorization(auth_dir: str | Path, server_id: str, seq: int, expected: str, actual: str, entry: str,
                        reason: str, *, ttl_minutes: int = 60, authorized_by: str | None = None,
                        require_root: bool = True, now: datetime | None = None, owner_uid: int = 0,
                        trusted_from: str | Path = "/") -> dict:
    """Root-only. Creates exactly one authorization file in a trusted directory; never overwrites."""
    if require_root and os.geteuid() != 0:
        raise AuthorizationError("authorize-chain-break must run as root")
    if not 1 <= int(ttl_minutes) <= int(MAX_TTL.total_seconds() // 60):
        raise AuthorizationError("ttl must be 1..1440 minutes")
    now = now or datetime.now(timezone.utc)
    by = authorized_by or os.environ.get("SUDO_USER") or "root"
    doc = {"v": 1, "auth_id": str(uuid.uuid4()), "server_id": server_id, "seq": seq,
           "expected_prev_hash": expected, "actual_prev_hash": actual, "entry_hash": entry,
           "reason": _check_reason(reason), "authorized_by": by,
           "authorized_at": _ts(now), "expires_at": _ts(now + timedelta(minutes=int(ttl_minutes)))}
    validate_document(doc, now=now, check_expiry=False)
    d = Path(auth_dir)
    if not d.exists():
        d.mkdir(mode=0o755)
    if not trusted_dir(d, owner_uid, trusted_from):
        raise AuthorizationError(f"{d} is not a trusted directory")
    for other in _documents(d, owner_uid):
        if other.get("server_id") == server_id and other.get("seq") == seq:
            raise FileExistsError(f"an authorization for {server_id} #{seq} already exists")
    p = auth_path(d, server_id, seq)
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
    with os.fdopen(fd, "w") as f:
        f.write(json.dumps(doc, indent=1, sort_keys=True) + "\n")
        os.fchmod(f.fileno(), 0o644)
    return doc


def _documents(d: Path, owner_uid: int) -> list[dict]:
    out = []
    try:
        names = sorted(n for n in os.listdir(d) if n.endswith(".json"))
    except OSError:
        return out
    for n in names:
        doc = _read_trusted(d / n, owner_uid)
        if doc is not None:
            out.append(doc)
    return out


def load_authorization(auth_dir: str | Path | None, server_id: str, seq: int, *, owner_uid: int = 0,
                       trusted_from: str | Path = "/", now: datetime | None = None) -> dict | None:
    """A valid, unexpired authorization for exactly (server_id, seq), or None. Refused when the
    directory is not trusted, the file is a symlink/hard link/not root-owned, or its auth_id
    appears in any other authorization file."""
    if not auth_dir or not trusted_dir(auth_dir, owner_uid, trusted_from):
        return None
    d = Path(auth_dir)
    doc = _read_trusted(auth_path(d, server_id, seq), owner_uid)
    if doc is None:
        return None
    try:
        validate_document(doc, now=now)
    except AuthorizationError:
        return None
    if doc["server_id"] != server_id or doc["seq"] != int(seq):
        return None
    same = [o for o in _documents(d, owner_uid) if o.get("auth_id") == doc["auth_id"]]
    if len(same) != 1:
        return None
    return doc


def break_details(auth: dict) -> dict:
    return {"server_id": auth["server_id"], "seq": int(auth["seq"]),
            "expected_prev_hash": auth["expected_prev_hash"], "actual_prev_hash": auth["actual_prev_hash"],
            "entry_hash": auth["entry_hash"], "reason": auth["reason"], "auth_id": auth["auth_id"],
            "authorized_by": auth.get("authorized_by"), "authorized_at": auth.get("authorized_at")}


def recorded_breaks(rows: list[dict], collector_id: str, collector_pubkey: bytes | None) -> list[dict]:
    """Chained integrity.chain_break events from the collector's own chain whose canonical text
    hashes to entry_hash and whose source_sig verifies under the TRUSTED collector public key.
    Without a trusted key nothing is returned (fail closed)."""
    if not collector_pubkey:
        return []
    out = []
    for r in rows:
        if r.get("server_id") != collector_id or r.get("integrity") != "chained" or r.get("ingest_seq") is None:
            continue
        try:
            core = json.loads(r["canonical"])
            eh = chain.entry_hash(r["canonical"])
        except (TypeError, ValueError, KeyError):
            continue
        if core.get("action") != BREAK_ACTION or core.get("actor_id") != BREAK_ACTOR:
            continue
        if r.get("entry_hash") is None or bytes(r["entry_hash"]) != eh or r.get("source_sig") is None \
                or not keys.verify(collector_pubkey, bytes(r["source_sig"]), eh):
            continue
        d = core.get("details") or {}
        try:
            _check_values(d.get("server_id"), d.get("seq"), d.get("expected_prev_hash"), d.get("actual_prev_hash"),
                          d.get("entry_hash"))
        except AuthorizationError:
            continue
        out.append({**{k: d[k] for k in FIELDS}, "reason": d.get("reason"), "auth_id": d.get("auth_id"),
                    "ack_ingest_seq": int(r["ingest_seq"]), "signature": "valid"})
    out.sort(key=lambda b: b["ack_ingest_seq"])
    first: dict = {}
    seen_auth: set = set()
    for b in out:  # first acknowledgment per server/seq wins; a reused auth_id is ignored
        if (b["server_id"], b["seq"]) in first or b.get("auth_id") in seen_auth:
            continue
        first[(b["server_id"], b["seq"])] = b
        seen_auth.add(b.get("auth_id"))
    return list(first.values())


def ack_shaped_count(rows: list[dict], collector_id: str) -> int:
    n = 0
    for r in rows:
        if r.get("server_id") == collector_id and BREAK_ACTION in (r.get("canonical") or ""):
            try:
                if json.loads(r["canonical"]).get("action") == BREAK_ACTION:
                    n += 1
            except ValueError:
                pass
    return n


def matches(b: dict, server_id: str, seq: int, expected: bytes, actual: bytes, entry: bytes) -> bool:
    return (b["server_id"] == server_id and b["seq"] == int(seq) and b["expected_prev_hash"] == bytes(expected).hex()
            and b["actual_prev_hash"] == bytes(actual).hex() and b["entry_hash"] == bytes(entry).hex())


AUTHORITY_SQL = ("INSERT INTO audit.chain_break_authorizations(auth_id, server_id, server_seq, expected_prev_hash,"
                 " actual_prev_hash, entry_hash, reason, authorized_by, authorized_at)")


def record_authority(doc: dict, *, owner_dsn: str | None = None, database: str = "nullaudit", runner=None) -> None:
    """Root: write the authority row as audit_owner. With owner_dsn (tests, or a superuser DSN)
    via psycopg; otherwise via 'runuser -u postgres -- psql' over the local socket."""
    validate_document(doc, check_expiry=False)
    vals = (doc["auth_id"], doc["server_id"], int(doc["seq"]), doc["expected_prev_hash"], doc["actual_prev_hash"],
            doc["entry_hash"], doc["reason"], doc["authorized_by"], doc["authorized_at"])
    if owner_dsn:
        import psycopg
        with psycopg.connect(owner_dsn) as con:
            with con.cursor() as cur:
                cur.execute("SET LOCAL ROLE audit_owner")
                cur.execute(AUTHORITY_SQL + " VALUES (%s::uuid, %s, %s, decode(%s,'hex'), decode(%s,'hex'),"
                            " decode(%s,'hex'), %s, %s, %s::timestamptz)", vals)
        return
    names = ("auth_id", "server_id", "seq", "exp", "act", "ent", "reason", "by", "at")
    sql = ("BEGIN;\nSET LOCAL ROLE audit_owner;\n" + AUTHORITY_SQL +
           " VALUES (:'auth_id'::uuid, :'server_id', :'seq'::bigint, decode(:'exp','hex'), decode(:'act','hex'),"
           " decode(:'ent','hex'), :'reason', :'by', :'at'::timestamptz);\nCOMMIT;\n")
    cmd = ["runuser", "-u", "postgres", "--", "psql", "-X", "-q", "-d", database, "-v", "ON_ERROR_STOP=1"]
    for n, v in zip(names, vals):
        cmd += ["-v", f"{n}={v}"]
    (runner or subprocess.run)(cmd + ["-f", "-"], input=sql, text=True, check=True, capture_output=True)
