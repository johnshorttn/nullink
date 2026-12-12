"""Read-only snapshot for the live NBiS job progress view.

Opens the database with mode=ro and reads ONLY the v_progress_* views (no events, leases, lease
tokens, deliveries or audit detail), so a bug or compromise in the view cannot write to the queue
or leak what the queue holds. 'stale' means a running job missed heartbeats.
"""
import sqlite3
import time

STAGE_ORDER = ["pending", "awaiting_approval", "ready", "dispatched", "running", "awaiting_review",
               "blocked", "paused", "quarantined", "succeeded", "failed", "cancelled", "stopped"]


def _sqlite_reader(db_path):
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5)
    conn.row_factory = sqlite3.Row

    def q(sql, args=()):
        return conn.execute(sql, args).fetchall()
    return q, conn.close


def snapshot(db_path, now=None, stale_after=300.0, project=None, limit=200):
    """db_path: a SQLite file (opened read-only) or a callable query(sql, args) -> rows that the
    caller has already confined to the read-only reader role (Postgres: jobq_reader, views only)."""
    now = time.time() if now is None else now
    if callable(db_path):
        query, close = db_path, (lambda: None)
    else:
        query, close = _sqlite_reader(db_path)
    try:
        q, a = "SELECT * FROM v_progress_jobs", ()
        if project:
            q += " WHERE project=?"; a = (project,)
        jobs = list(query(q + " ORDER BY created_at DESC, id DESC LIMIT ?", a + (int(limit),)))[::-1]
        deps = {}
        for d in query("SELECT * FROM v_progress_deps"):
            deps.setdefault(d["job_id"], []).append(d["depends_on"])
        ctl = [dict(r) for r in query("SELECT * FROM v_progress_controls")]
    finally:
        close()
    stages = {s: 0 for s in STAGE_ORDER}
    rows = []
    for j in jobs:
        stages[j["state"]] = stages.get(j["state"], 0) + 1
        started = j["started_at"]
        end = j["finished_at"] or now
        stale = bool(j["state"] == "running" and j["last_heartbeat"] and now - j["last_heartbeat"] > stale_after)
        rows.append({
            "id": j["id"], "project": j["project"], "module": j["module"], "title": j["title"], "state": j["state"],
            "reason": j["block_reason"], "worker": j["last_worker"] or j["assigned_worker"],
            "attempt": f"{j['attempts']}/{j['max_attempts']}", "handoffs": j["handoffs"],
            "elapsed_s": int(end - started) if started else 0,
            "activity": j["last_activity"] if j["state"] in ("running", "dispatched") else "",
            "since_heartbeat_s": int(now - j["last_heartbeat"]) if j["last_heartbeat"] and j["state"] == "running" else None,
            "stale": stale, "depends_on": deps.get(j["id"], []), "revision": j["revision"],
            "master_job_id": j["master_job_id"], "mode": j["dispatch_mode"],
            "needs_approval": j["state"] == "awaiting_approval", "needs_review": j["state"] == "awaiting_review",
        })
    paused = [c for c in ctl if c["state"] != "running"]
    return {"as_of": now, "stages": stages, "jobs": rows, "controls": paused,
            "any_stale": any(r["stale"] for r in rows)}
