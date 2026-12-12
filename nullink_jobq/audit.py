import json

from .util import canon, sha

GENESIS = "0" * 64


class AuditLog:
    """Append-only, hash-chained audit trail.

    hash = sha256(prev_hash + canonical(entry)). UPDATE/DELETE are blocked by SQL triggers;
    if someone with file access drops the triggers and edits rows, verify() finds the first
    broken link, and a saved checkpoint (seq, hash) also exposes tail truncation.
    Entries never contain prompts, logs, tokens or keys: only ids, hashes and short reasons.
    """

    def __init__(self, store):
        self.store = store

    def add(self, actor, action, target="", job_id=None, reason="", result="ok", detail=None,
            actor_kind="system", identity_source="internal"):
        c = self.store.conn
        assert c.in_transaction, "audit rows must be written inside the same transaction as the change"
        prev = c.execute("SELECT hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
        prev_hash = prev["hash"] if prev else GENESIS
        entry = {
            "ts": self.store.now(), "actor": actor, "actor_kind": actor_kind,
            "identity_source": identity_source, "action": action, "target": target,
            "job_id": job_id, "reason": reason[:200], "result": result,
            "detail": canon(detail or {}),
        }
        h = sha(prev_hash + canon(entry))
        self.store._pending_audit.append(dict(entry, hash=h))
        c.execute(
            "INSERT INTO audit(ts,actor,actor_kind,identity_source,action,target,job_id,reason,result,detail,prev_hash,hash)"
            " VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            (entry["ts"], actor, actor_kind, identity_source, action, target, job_id, entry["reason"],
             result, entry["detail"], prev_hash, h))

    def head(self):
        r = self.store.one("SELECT seq, hash FROM audit ORDER BY seq DESC LIMIT 1")
        return (r["seq"], r["hash"]) if r else (0, GENESIS)

    def checkpoint(self):
        """Store this (seq, hash) somewhere the queue's writers cannot reach (e.g. NullVault)."""
        return self.head()

    def verify(self, checkpoint=None):
        """Returns (ok, first_bad_seq_or_None, reason)."""
        prev = GENESIS
        last_seq = 0
        for r in self.store.all("SELECT * FROM audit ORDER BY seq"):
            entry = {
                "ts": r["ts"], "actor": r["actor"], "actor_kind": r["actor_kind"],
                "identity_source": r["identity_source"], "action": r["action"], "target": r["target"],
                "job_id": r["job_id"], "reason": r["reason"], "result": r["result"], "detail": r["detail"],
            }
            if r["prev_hash"] != prev:
                return False, r["seq"], "prev_hash mismatch"
            if sha(prev + canon(entry)) != r["hash"]:
                return False, r["seq"], "hash mismatch"
            prev = r["hash"]
            last_seq = r["seq"]
        if checkpoint is not None:
            cseq, chash = checkpoint
            if last_seq < cseq:
                return False, last_seq + 1, "tail truncated (older than checkpoint)"
            if cseq:
                row = self.store.one("SELECT hash FROM audit WHERE seq=?", (cseq,))
                if row is None or row["hash"] != chash:
                    return False, cseq, "checkpoint hash does not match"
        return True, None, "chain ok"

    def trail(self, job_id=None, actor=None, limit=200):
        q, a = "SELECT * FROM audit", []
        cond = []
        if job_id:
            cond.append("job_id=?"); a.append(job_id)
        if actor:
            cond.append("actor=?"); a.append(actor)
        if cond:
            q += " WHERE " + " AND ".join(cond)
        q += " ORDER BY seq DESC LIMIT ?"
        a.append(limit)
        rows = self.store.all(q, a)
        return [dict(r) for r in reversed(rows)]
