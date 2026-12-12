"""Acknowledged per-server chain breaks (explicit, one-shot, root-authorized).

A link break in a server chain (entry N's prev_hash is not entry N-1's hash) is normally
refused forever. When the cause is known and harmless (for example the 2026-12-12 spool race
that linked main-vps seq 84547 to the genesis hash), an administrator can let ingest continue:

1. As root on the collector host:
     python3 -m nullaudit.cli authorize-chain-break --server-id main-vps --seq 84547 \
         --expected-prev HEX --actual-prev HEX --entry-hash HEX --reason "..." [--spool PATH]
   This writes one root-owned authorization file (O_EXCL, short expiry) under
   /etc/nullaudit/chain-breaks/. It changes nothing by itself.
2. The next time that exact break arrives (same server, seq, expected prev, actual prev and
   entry hash), the collector records a signed, chained `integrity.chain_break` event in its
   own chain, then accepts the entry. The Postgres chain guard (002_chain_break_ack.sql) only
   lets the mismatched link in when that collector event exists, and `verify` reports it as
   an acknowledged break. Any other break still fails ingest and verification.

The authorization is single-use: its auth_id is written into the chained event, an auth_id
that is already recorded is refused, and a recorded break for a server/seq cannot be replaced.
"""
from __future__ import annotations

import json
import os
import re
import stat
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

BREAK_ACTION = "integrity.chain_break"
BREAK_ACTOR = "system:collector"
DEFAULT_AUTH_DIR = "/etc/nullaudit/chain-breaks"
DEFAULT_COLLECTOR_ID = "collector"
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_SID = re.compile(r"^[a-z0-9][a-z0-9._-]{0,62}$")
FIELDS = ("server_id", "seq", "expected_prev_hash", "actual_prev_hash", "entry_hash")


class AuthorizationError(Exception):
    pass


def _ts(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _parse(s: str) -> datetime | None:
    try:
        return datetime.strptime(s, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


def _check_values(server_id: str, seq: int, expected: str, actual: str, entry: str) -> None:
    if not _SID.match(server_id or ""):
        raise AuthorizationError("bad server id")
    if not isinstance(seq, int) or isinstance(seq, bool) or seq < 2:
        raise AuthorizationError("seq must be an integer >= 2")
    for name, v in (("expected_prev_hash", expected), ("actual_prev_hash", actual), ("entry_hash", entry)):
        if not _HEX64.match(v or ""):
            raise AuthorizationError(f"{name} must be 64 lowercase hex characters")
    if expected == actual:
        raise AuthorizationError("expected and actual prev_hash are equal: there is no break")


def auth_path(auth_dir: str | Path, server_id: str, seq: int) -> Path:
    return Path(auth_dir) / f"{server_id}-{int(seq)}.json"


def write_authorization(auth_dir: str | Path, server_id: str, seq: int, expected: str, actual: str, entry: str,
                        reason: str, *, ttl_minutes: int = 60, authorized_by: str | None = None,
                        require_root: bool = True, now: datetime | None = None) -> dict:
    """Root-only. Creates exactly one authorization file; refuses to overwrite."""
    if require_root and os.geteuid() != 0:
        raise AuthorizationError("authorize-chain-break must run as root")
    _check_values(server_id, seq, expected, actual, entry)
    reason = (reason or "").strip()
    if len(reason) < 10 or len(reason) > 500:
        raise AuthorizationError("reason must be 10-500 characters")
    if not 1 <= int(ttl_minutes) <= 24 * 60:
        raise AuthorizationError("ttl must be 1..1440 minutes")
    now = now or datetime.now(timezone.utc)
    d = Path(auth_dir)
    d.mkdir(mode=0o755, parents=True, exist_ok=True)
    os.chmod(d, 0o755)
    doc = {"v": 1, "auth_id": str(uuid.uuid4()), "server_id": server_id, "seq": int(seq),
           "expected_prev_hash": expected, "actual_prev_hash": actual, "entry_hash": entry,
           "reason": reason, "authorized_by": authorized_by or os.environ.get("SUDO_USER") or "root",
           "authorized_at": _ts(now), "expires_at": _ts(now + timedelta(minutes=int(ttl_minutes)))}
    p = auth_path(d, server_id, seq)
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    with os.fdopen(fd, "w") as f:
        f.write(json.dumps(doc, indent=1, sort_keys=True) + "\n")
    os.chmod(p, 0o644)
    return doc


def load_authorization(auth_dir: str | Path | None, server_id: str, seq: int, *, owner_uid: int = 0,
                       now: datetime | None = None) -> dict | None:
    """Return a valid, unexpired authorization for exactly (server_id, seq), or None."""
    if not auth_dir:
        return None
    d = Path(auth_dir)
    p = auth_path(d, server_id, seq)
    try:
        dst = os.stat(d)
        fst = os.lstat(p)
    except OSError:
        return None
    for st in (dst, fst):
        if st.st_uid != owner_uid or st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            return None
    if not stat.S_ISREG(fst.st_mode):
        return None
    try:
        doc = json.loads(p.read_text())
        _check_values(doc["server_id"], doc["seq"], doc["expected_prev_hash"], doc["actual_prev_hash"],
                      doc["entry_hash"])
        uuid.UUID(doc["auth_id"])
    except (OSError, ValueError, KeyError, TypeError, AuthorizationError):
        return None
    if doc["server_id"] != server_id or doc["seq"] != int(seq):
        return None
    exp = _parse(doc.get("expires_at"))
    if exp is None or (now or datetime.now(timezone.utc)) > exp:
        return None
    return doc


def break_details(auth: dict) -> dict:
    return {"server_id": auth["server_id"], "seq": int(auth["seq"]),
            "expected_prev_hash": auth["expected_prev_hash"], "actual_prev_hash": auth["actual_prev_hash"],
            "entry_hash": auth["entry_hash"], "reason": auth["reason"], "auth_id": auth["auth_id"],
            "authorized_by": auth.get("authorized_by"), "authorized_at": auth.get("authorized_at")}


def recorded_breaks(rows: list[dict], collector_id: str = DEFAULT_COLLECTOR_ID) -> list[dict]:
    """Chained integrity.chain_break events from the collector's own chain.

    rows: dicts with ingest_seq, server_id, integrity, canonical. Returns the details plus
    ack_ingest_seq for each recorded break, oldest first."""
    out = []
    for r in rows:
        if r.get("server_id") != collector_id or r.get("integrity") != "chained":
            continue
        try:
            core = json.loads(r["canonical"])
        except (TypeError, ValueError):
            continue
        if core.get("action") != BREAK_ACTION or core.get("actor_id") != BREAK_ACTOR:
            continue
        d = core.get("details") or {}
        try:
            _check_values(d.get("server_id"), d.get("seq"), d.get("expected_prev_hash"), d.get("actual_prev_hash"),
                          d.get("entry_hash"))
        except AuthorizationError:
            continue
        out.append({**{k: d[k] for k in FIELDS}, "reason": d.get("reason"), "auth_id": d.get("auth_id"),
                    "ack_ingest_seq": r.get("ingest_seq")})
    return sorted(out, key=lambda b: b["ack_ingest_seq"] or 0)


def matches(b: dict, server_id: str, seq: int, expected: bytes, actual: bytes, entry: bytes) -> bool:
    return (b["server_id"] == server_id and b["seq"] == int(seq) and b["expected_prev_hash"] == bytes(expected).hex()
            and b["actual_prev_hash"] == bytes(actual).hex() and b["entry_hash"] == bytes(entry).hex())
