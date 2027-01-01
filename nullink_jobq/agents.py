"""Bot-side adapters: each holds ONE bot's private signing key and acts for that bot only.

  nullink-jobq-codex.service   (user nullink-codex) -> principal codex, executor "master":
      ack the wake, release the held master-worker job (queue_release on the worker's socket, which
      only the worker's own uid may call), supervise it (heartbeat with a short activity line),
      then complete it (result = sha256 of the job output; the output itself never enters the queue).
      A Codex usage/plan limit in the output is reported as job.limit, so the queue hands the job to
      the bound backup automatically. Execution stays on the existing NWIS path:
      master worker -> codex-dispatch -> nwis-codex-job -> nwis-wrap.sh (bwrap) as nullink-nbis.
  nullink-jobq-council.service (user nullink-council) -> principals claude, cursor, gemini,
      executor "test_only": these seats run on nullwin1 through council-remote and cannot reach
      /opt/nbis, so for real NBiS jobs they do NOT acknowledge (the queue fails over and escalates
      after the ack window). They do complete the harmless built-in test jobs and give an automated
      review of test jobs, which is how the failover path is proven live.

Wakes arrive on a subscriber connection (event driven). While a job runs, the Codex adapter checks
the worker every few seconds and heartbeats every 60 s; nothing runs when there is no work.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import socket
import sys
import threading
import time

from .client import Client, JobqError
from .keys import load_private

LIMIT_RE = re.compile(r"usage limit|hit your (usage )?limit|rate limit(ed)?|quota (exceeded|reached)|plan limit", re.I)
TERMINAL = {"succeeded", "failed", "cancelled", "timed_out", "interrupted"}
# Master worker replies that asking again cannot change. Anything else that goes wrong is retried.
DEFINITE = ("Unknown job", "Unknown tool", "queue_release is only for")
MASTER_RETRY_MAX = 30.0


def log(who, msg):
    print(time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()) + f" [{who}] {msg}", file=sys.stderr, flush=True)


def test_result_hash(job_id):
    return hashlib.sha256(("nullink-jobq-test:" + job_id).encode()).hexdigest()


class Master:
    """Tiny client for the master worker socket (same uid as the worker)."""

    def __init__(self, path):
        self.path = path

    def call(self, name, args):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(20)
        try:
            s.connect(self.path)
            s.sendall((json.dumps({"name": name, "arguments": args}) + "\n").encode())
            line = s.makefile("rb").readline(4 * 1024 * 1024)
        finally:
            s.close()
        resp = json.loads(line or b"{}")
        if "error" in resp:
            raise RuntimeError(resp["error"])
        if not isinstance(resp.get("result"), dict):
            raise ValueError("bad reply from the master worker")
        return resp["result"]


class BotAgent:
    def __init__(self, principal, key, socket_path, executor, master=None, heartbeat_s=60.0, check_s=5.0):
        self.id = principal
        self.c = Client(socket_path, principal, key)
        self.executor = executor
        self.master = master
        self.heartbeat_s = heartbeat_s
        self.check_s = check_s
        self.busy = set()
        self.lock = threading.Lock()

    # -------------------------------------------------- loop
    def run(self, stop):
        backoff = 2.0
        while not stop.is_set():
            try:
                log(self.id, "subscribing")
                self.c.subscribe(self.on_message, stop)
                backoff = 2.0
                log(self.id, "subscription closed")
            except (OSError, JobqError, ValueError) as e:
                log(self.id, f"subscribe failed: {type(e).__name__} {str(e)[:120]}")
            stop.wait(backoff)          # reconnect backoff, not a work poll
            backoff = min(60.0, backoff * 2)

    def on_message(self, msg):
        item = msg.get("wake") or msg.get("resume")
        if not isinstance(item, dict):
            return
        key = (item.get("job_id"), item.get("delivery_id"))
        with self.lock:
            if key in self.busy:
                return
            self.busy.add(key)

        def go():
            try:
                if "resume" in msg:
                    self.on_dispatch(item, resume=True)
                elif item.get("kind") == "dispatch":
                    self.on_dispatch(item)
                elif item.get("kind") == "review":
                    self.on_review(item)
            except Exception as e:
                log(self.id, f"job {item.get('job_id')}: {type(e).__name__} {str(e)[:160]}")
            finally:
                with self.lock:
                    self.busy.discard(key)
        threading.Thread(target=go, daemon=True).start()

    # -------------------------------------------------- dispatch
    def on_dispatch(self, w, resume=False):
        job = self.c.send("job.get", {"job_id": w["job_id"]})
        test = job.get("test_kind") or ""
        if self.executor == "test_only" and not test:
            log(self.id, f"job {w['job_id']}: real NBiS job, this seat cannot execute it here; not acknowledging (queue fails over)")
            return
        ack = self.c.send("delivery.ack", {"delivery_id": int(w["delivery_id"])})
        epoch, token = ack["epoch"], ack["lease_token"]
        lease = {"job_id": w["job_id"], "epoch": epoch, "lease_token": token}
        log(self.id, f"job {w['job_id']}: {'resumed' if resume else 'acknowledged'} epoch {epoch}")
        if test == "simulate_limit" and self.executor == "master":
            self.c.send("job.heartbeat", dict(lease, activity="simulated plan limit (test job)"))
            res = self.c.send("job.limit", dict(lease, retry_at=time.time() + 30))
            log(self.id, f"job {w['job_id']}: reported simulated plan limit -> {res}")
            return
        if self.executor == "test_only" or (test and self.executor != "master"):
            self.c.send("job.heartbeat", dict(lease, activity=f"{self.id}: running built-in test job (no model call)"))
            res = self.c.send("job.complete", dict(lease, completion_key=f"{self.id}-{w['job_id']}-{epoch}", status="ok",
                                                   result_hash=test_result_hash(w["job_id"]),
                                                   summary=f"{self.id} completed the built-in test job"))
            log(self.id, f"job {w['job_id']}: completed test job -> {res.get('state')}")
            return
        self.run_master_job(job, lease, resume)

    def run_master_job(self, job, lease, resume=False):
        mid = job.get("master_job_id")
        if not mid or not self.master:
            self._fail(job, lease, b"no-master-link", "no master job linked")
            return
        released, retried, last_hb = False, 0, 0.0
        while True:
            pause = self.check_s
            try:
                if released:
                    row = self.master.call("agent_task_status", {"job_id": mid})
                else:
                    row = self.master.call("queue_release", {"job_id": mid, "epoch": lease["epoch"]})
                    log(self.id, f"job {job['id']}: master job released (state {row.get('state')})")
                    released = True
                    why = self._already_over(job, lease, row, resume or retried)
                    if why:
                        log(self.id, f"job {job['id']}: {why}")
                        self._fail(job, lease, (row.get("output") or "").encode("utf-8", "replace"), why)
                        return
                st, retried = row.get("state"), 0
            except (OSError, ValueError, RuntimeError) as e:
                if isinstance(e, RuntimeError) and str(e).startswith(DEFINITE):
                    log(self.id, f"job {job['id']}: master worker refused: {str(e)[:120]}")
                    self._fail(job, lease, b"master-refused", f"master worker: {str(e)[:60]}")
                    return
                # The master job may still be running: keep the lease (heartbeat below) and ask again.
                st, retried = "no answer from it", retried + 1
                pause = min(MASTER_RETRY_MAX, self.check_s * 2 ** min(retried, 10))
                log(self.id, f"job {job['id']}: master worker call failed ({type(e).__name__} {str(e)[:120]}); will retry")
            if st in TERMINAL:
                break
            now = time.time()
            if now - last_hb >= self.heartbeat_s:
                act = f"{self.id} running in the NBiS sandbox" if st == "running" else f"waiting for the worker ({st})"
                try:
                    hb = self.c.send("job.heartbeat", dict(lease, activity=act))
                except OSError as e:          # service restarting: keep the job, try again next beat
                    log(self.id, f"job {job['id']}: heartbeat not delivered ({type(e).__name__}); will retry")
                    last_hb = now
                    time.sleep(pause)
                    continue
                except JobqError as e:
                    if e.code in ("rate_limited", "internal"):
                        last_hb = now
                        time.sleep(pause)
                        continue
                    log(self.id, f"job {job['id']}: heartbeat refused ({e.code}); lease lost, cancelling the master job")
                    self._cancel_master(job, mid)
                    return
                last_hb = now
            time.sleep(pause)
        out = row.get("output") or ""
        rh = hashlib.sha256(out.encode("utf-8", "replace")).hexdigest()
        if st != "succeeded" and LIMIT_RE.search(out[-4000:]):
            res = self.c.send("job.limit", dict(lease, note_hash=rh))
            log(self.id, f"job {job['id']}: the worker hit a usage/plan limit -> handed off: {res}")
            return
        status = "ok" if st == "succeeded" else "failed"
        res = self.c.send("job.complete", dict(lease, completion_key=f"{self.id}-{job['id']}-{lease['epoch']}", status=status,
                                               result_hash=rh, artifact_ref=f"master:{mid}",
                                               summary=f"{self.id} {st} exit {row.get('exit_code')}", retryable=False))
        log(self.id, f"job {job['id']}: master {st} -> queue {res.get('state')}")

    def _fail(self, job, lease, result, summary):
        self.c.send("job.complete", dict(lease, completion_key=f"{self.id}-{job['id']}-{lease['epoch']}", status="failed",
                                         result_hash=hashlib.sha256(result).hexdigest(), summary=summary, retryable=False))

    @staticmethod
    def _already_over(job, lease, row, maybe_ours):
        """Why this attempt cannot use its master job, or "". A master job runs once, so on a later
        attempt (review changes, requeue, pause, plan limit) it may already be over, and its old outcome
        is not this attempt's. A success the queue never heard of (the adapter was down) still counts.
        maybe_ours: the master job may have ended under this same lease (resumed, or a lost reply)."""
        st = row.get("state")
        if st not in TERMINAL or lease["epoch"] <= 1:
            return ""
        rh = hashlib.sha256((row.get("output") or "").encode("utf-8", "replace")).hexdigest()
        if rh == job.get("result_hash") or (st != "succeeded" and not maybe_ours):
            return f"not run again: its master job already ended ({st}); submit a new job"
        return ""

    def _cancel_master(self, job, mid):
        for n in range(5):
            try:
                self.master.call("agent_cancel_task", {"job_id": mid})
                return
            except (OSError, ValueError, RuntimeError) as e:
                log(self.id, f"job {job['id']}: master job not cancelled ({type(e).__name__} {str(e)[:120]})")
                if isinstance(e, RuntimeError) and str(e).startswith(DEFINITE):
                    return
            time.sleep(min(MASTER_RETRY_MAX, self.check_s * 2 ** n))

    # -------------------------------------------------- review
    def on_review(self, w):
        job = self.c.send("job.get", {"job_id": w["job_id"]})
        if job.get("state") != "awaiting_review":
            return
        if not job.get("test_kind"):
            log(self.id, f"job {w['job_id']}: review wake for a real job; automated review is only for test jobs (left for John/Cursor)")
            return
        ok = job.get("result_status") == "ok" and bool(job.get("result_hash"))
        verdict = "approve" if ok else "changes_requested"
        res = self.c.send("review.submit", {"job_id": w["job_id"], "expected_revision": job["revision"], "verdict": verdict,
                                            "note_hash": hashlib.sha256(b"automated test-job review").hexdigest()})
        log(self.id, f"job {w['job_id']}: automated test review {verdict} -> {res.get('state')}")


def main(argv=None):
    p = argparse.ArgumentParser(description="Nullink job queue bot adapters")
    p.add_argument("--config", required=True)
    a = p.parse_args(argv)
    cfg = json.load(open(a.config))
    cred = os.environ.get("CREDENTIALS_DIRECTORY", "")
    stop = threading.Event()
    master = cfg.get("master_socket")
    threads = []
    for pid, pc in cfg["principals"].items():
        key = load_private(pc["key"].replace("$CREDENTIALS_DIRECTORY", cred))
        agent = BotAgent(pid, key, cfg.get("socket", "/run/nullink-jobq/jobq.sock"), pc["executor"],
                         Master(master) if (master and pc["executor"] == "master") else None)
        t = threading.Thread(target=agent.run, args=(stop,), daemon=True, name=pid)
        t.start()
        threads.append(t)
    import signal
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    while not stop.is_set():
        stop.wait(3600)


if __name__ == "__main__":
    main()
