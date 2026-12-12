"""Hashes for the per-server chains and the central (ingest-order) chain.

entry_hash   = SHA-256("nullaudit/v1\\0" || JCS(core))
server genesis (prev_hash of server_seq 1)
             = SHA-256("nullaudit/server-genesis/v1\\0" || server_id)
central_hash = SHA-256("nullaudit/central/v1\\0" || central_prev_hash || entry_hash || central_meta)
central_meta = JCS({"ingest_seq", "server_id", "server_seq", "ts_received"})
central genesis = SHA-256("nullaudit/central-genesis/v1")

The same formulas are re-checked inside Postgres by audit.check_chain().
"""
from __future__ import annotations

import hashlib

from nullaudit.canon import canonicalize

ENTRY_PREFIX = b"nullaudit/v1\x00"
CENTRAL_PREFIX = b"nullaudit/central/v1\x00"
SERVER_GENESIS_PREFIX = b"nullaudit/server-genesis/v1\x00"
CENTRAL_GENESIS = hashlib.sha256(b"nullaudit/central-genesis/v1").digest()
BATCH_PREFIX = b"nullaudit/batch/v1\x00"
CHECKPOINT_PREFIX = b"nullaudit/checkpoint/v1\x00"


def server_genesis(server_id: str) -> bytes:
    return hashlib.sha256(SERVER_GENESIS_PREFIX + server_id.encode("utf-8")).digest()


def entry_hash(canonical: str) -> bytes:
    return hashlib.sha256(ENTRY_PREFIX + canonical.encode("utf-8")).digest()


def central_meta(ingest_seq: int, server_id: str, server_seq, ts_received: str) -> str:
    return canonicalize({"ingest_seq": int(ingest_seq), "server_id": server_id,
                         "server_seq": server_seq, "ts_received": ts_received})


def central_hash(prev: bytes, ehash: bytes, meta: str) -> bytes:
    if len(prev) != 32 or len(ehash) != 32:
        raise ValueError("hashes must be 32 bytes")
    return hashlib.sha256(CENTRAL_PREFIX + prev + ehash + meta.encode("utf-8")).digest()


def batch_message(server_id: str, first_seq: int, body: bytes, sent_at: str) -> bytes:
    return (BATCH_PREFIX + server_id.encode() + b"\x00" + str(int(first_seq)).encode() + b"\x00"
            + sent_at.encode() + b"\x00" + hashlib.sha256(body).digest())


def verify_server_chain(server_id: str, rows: list[dict], start_prev: bytes | None = None,
                        start_seq: int = 1, acknowledged: dict | None = None) -> dict:
    """rows: dicts with server_seq, canonical, entry_hash, prev_hash (bytes), ordered by seq.
    acknowledged: {seq: break} from the collector's recorded integrity.chain_break events. A
    prev_hash mismatch is allowed only where a recorded break names exactly this seq, the
    expected prev (hash of seq-1), the actual prev and this entry's hash, and was recorded
    before the entry was stored (both ingest_seqs must be known; ack first).
    Returns {"ok": bool, "checked": n, "broken_at": seq|None, "reason": str|None,
    "acknowledged_breaks": [...]}."""
    prev = start_prev if start_prev is not None else server_genesis(server_id)
    expect = start_seq
    acked: list[dict] = []
    for i, r in enumerate(rows):
        seq = r["server_seq"]
        if seq != expect:
            return {"ok": False, "checked": i, "broken_at": expect, "reason": "gap", "acknowledged_breaks": acked}
        h = entry_hash(r["canonical"])
        if bytes(r["prev_hash"]) != prev:
            b = (acknowledged or {}).get(seq)
            ok = (b is not None and b["server_id"] == server_id and b["seq"] == seq
                  and b["expected_prev_hash"] == prev.hex() and b["actual_prev_hash"] == bytes(r["prev_hash"]).hex()
                  and b["entry_hash"] == h.hex() and h == bytes(r["entry_hash"])
                  and isinstance(r.get("ingest_seq"), int) and isinstance(b.get("ack_ingest_seq"), int)
                  and b["ack_ingest_seq"] < r["ingest_seq"])
            if not ok:
                return {"ok": False, "checked": i, "broken_at": seq, "reason": "prev_hash mismatch",
                        "acknowledged_breaks": acked}
            acked.append({"seq": seq, "expected_prev_hash": b["expected_prev_hash"],
                          "actual_prev_hash": b["actual_prev_hash"], "entry_hash": b["entry_hash"],
                          "reason": b.get("reason"), "auth_id": b.get("auth_id"),
                          "ack_ingest_seq": b.get("ack_ingest_seq"), "target_ingest_seq": r.get("ingest_seq"),
                          "signature": b.get("signature"), "status": "degraded but accounted for"})
        if h != bytes(r["entry_hash"]):
            return {"ok": False, "checked": i, "broken_at": seq, "reason": "entry_hash mismatch (edited)",
                    "acknowledged_breaks": acked}
        prev = h
        expect += 1
    return {"ok": True, "checked": len(rows), "broken_at": None, "reason": None, "head": prev.hex(),
            "acknowledged_breaks": acked}


def verify_central_chain(rows: list[dict], start_prev: bytes | None = None, start_seq: int = 1) -> dict:
    """rows ordered by ingest_seq with ingest_seq, canonical, entry_hash, central_prev_hash,
    central_hash, central_meta."""
    prev = start_prev if start_prev is not None else CENTRAL_GENESIS
    expect = start_seq
    for i, r in enumerate(rows):
        seq = r["ingest_seq"]
        if seq != expect:
            return {"ok": False, "checked": i, "broken_at": expect, "reason": "gap (deleted row?)"}
        if bytes(r["central_prev_hash"]) != prev:
            return {"ok": False, "checked": i, "broken_at": seq, "reason": "central_prev_hash mismatch"}
        eh = entry_hash(r["canonical"])
        if eh != bytes(r["entry_hash"]):
            return {"ok": False, "checked": i, "broken_at": seq, "reason": "entry_hash mismatch (edited)"}
        import json as _j
        meta = _j.loads(r["central_meta"])
        if meta.get("ingest_seq") != seq:
            return {"ok": False, "checked": i, "broken_at": seq, "reason": "central_meta seq mismatch"}
        ch = central_hash(prev, eh, r["central_meta"])
        if ch != bytes(r["central_hash"]):
            return {"ok": False, "checked": i, "broken_at": seq, "reason": "central_hash mismatch"}
        prev = ch
        expect += 1
    return {"ok": True, "checked": len(rows), "broken_at": None, "reason": None, "head": prev.hex()}
