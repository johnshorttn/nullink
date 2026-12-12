#!/usr/bin/env python3
"""nullink-job-progress: read-only, sanitizing sidecar for the live NBiS job progress view.

Why a sidecar: the job status feed lives behind the master worker's local socket
(/run/nullink-master/worker.sock, group nullink-master). nullink.service is NOT in that group and
must not be (that socket can also start and cancel jobs). This process runs with the worker's
existing identity, calls only the worker's READ tools, folds the output into sanitized summaries
(job_progress.public_view: labels, counts, timestamps; no logs, prompts, commands or secrets) and
serves those summaries on its own socket, which systemd creates as root:nullink 0660. Nobody gains
access to the worker socket, the jobs database or the raw output.

Endpoints (HTTP/1.0 over the unix socket, GET only):
  /v1/health                    -> {"ok": true, ...}
  /v1/projects                  -> {"projects": [...exported...]}
  /v1/projects/<project>/jobs   -> {"project", "generated_at", "feed", "active", "recent"}
Unknown or non-exported projects are 404. Standard library only.
"""
from __future__ import annotations

import json
import os
import re
import socket
import socketserver
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import job_progress  # noqa: E402

READ_TOOLS = frozenset({"agent_task_status", "master_audit"})  # never start/cancel/reply
TERMINAL_ACTIONS = {"succeeded", "failed", "cancelled", "timed_out", "interrupted"}
_PROJECT = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")
_JOB = re.compile(r"^[0-9a-f]{32}$")


def jobq_call(obj: dict, socket_path: str, timeout: float = 5.0) -> dict:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        s.connect(socket_path)
        s.sendall((json.dumps(obj) + "\n").encode())
        buf = s.makefile("rb").readline(2 * 1024 * 1024)
    return json.loads(buf or b"{}")


def worker_call(name: str, arguments: dict, socket_path: str, timeout: float = 15.0):
    """The one data-access function. Swap this to read a future job queue instead."""
    if name not in READ_TOOLS:
        raise ValueError("read-only feed: tool not allowed")
    with socket.socket(socket.AF_UNIX) as c:
        c.settimeout(timeout)
        c.connect(socket_path)
        c.sendall(json.dumps({"name": name, "arguments": arguments}).encode() + b"\n")
        with c.makefile("rb") as f:
            data = f.readline(8 * 1024 * 1024)
    if not data.endswith(b"\n"):
        raise ValueError("invalid worker response")
    out = json.loads(data)
    if "error" in out:
        raise ValueError(str(out["error"])[:200])
    return out["result"]


class Feed:
    def __init__(self, projects, worker_socket, state_file=None, stale_after=job_progress.DEFAULT_STALE_AFTER,
                 call=None, keep=30, clock=time.time, jobq_socket=None):
        self.projects = [p for p in projects if _PROJECT.match(p)]
        self.jobq_socket = jobq_socket
        self.queue_error = None
        self.worker_socket = worker_socket
        self.state_file = Path(state_file) if state_file else None
        self.stale_after = stale_after
        self.keep = keep
        self.clock = clock
        self._call = call or (lambda n, a: worker_call(n, a, self.worker_socket))
        self.lock = threading.Lock()
        self.records: dict[str, dict] = {}   # job id -> sanitized record (exported projects only)
        self.project_of: dict[str, str] = {}  # job id -> project (all jobs, so we never re-ask)
        self.last_ok = None
        self.last_error = None
        self.polls = 0
        self._load()

    # -- persistence of derived (already sanitized) state, so a restart mid-job keeps its evidence --
    def _load(self):
        if not self.state_file:
            return
        try:
            d = json.loads(self.state_file.read_text())
            self.records = {k: v for k, v in (d.get("records") or {}).items() if v.get("project") in self.projects}
            self.project_of = dict(d.get("project_of") or {})
        except (OSError, ValueError):
            pass

    def _save(self):
        if not self.state_file:
            return
        tmp = self.state_file.with_suffix(".tmp")
        try:
            tmp.write_text(json.dumps({"records": self.records, "project_of": dict(list(self.project_of.items())[-500:])}))
            os.replace(tmp, self.state_file)
        except OSError:
            pass

    def active(self) -> bool:
        return any(r.get("state") in (None, "queued", "held", "running", "cancelling") for r in self.records.values())

    def queue_overlay(self) -> None:
        """Attach the Nullink job queue's view (state, worker, attempt, handoffs) to each job, read
        from nullink-jobq's read-only progress op. Missing queue = no overlay (view keeps working)."""
        path = self.jobq_socket
        if not path:
            return
        by_id = {}
        for project in self.projects:
            try:
                r = jobq_call({"op": "progress", "project": project}, path)
            except (OSError, ValueError):
                self.queue_error = "unreachable"
                return
            if not r.get("ok"):
                self.queue_error = str(r.get("error"))[:40]
                return
            for j in (r.get("result") or {}).get("jobs") or []:
                if j.get("master_job_id"):
                    by_id[j["master_job_id"]] = j
        self.queue_error = None
        with self.lock:
            for job, rec in self.records.items():
                q = by_id.get(job)
                rec["queue"] = None if q is None else {
                    "state": q.get("state"), "worker": q.get("worker"), "reason": q.get("reason"),
                    "attempt": q.get("attempt"), "handoffs": q.get("handoffs"), "mode": q.get("mode"),
                    "needs_approval": q.get("needs_approval"), "needs_review": q.get("needs_review")}

    def poll(self) -> None:
        now = self.clock()
        try:
            audit = self._call("master_audit", {})
            times: dict[str, dict] = {}
            for e in reversed(audit if isinstance(audit, list) else []):
                job, action, at = str(e.get("job") or ""), e.get("action"), e.get("at")
                if not _JOB.match(job):
                    continue
                t = times.setdefault(job, {})
                if action == "submit":
                    t.setdefault("submit", at)
                elif action == "start":
                    t["start"] = at
                elif action in TERMINAL_ACTIONS:
                    t["end"] = at
            for job, t in times.items():
                proj = self.project_of.get(job)
                rec = self.records.get(job)
                if proj is not None and proj not in self.projects:
                    continue
                if rec and rec.get("state") in job_progress.TERMINAL and rec.get("finished_at"):
                    continue  # final summary already folded
                status = self._call("agent_task_status", {"job_id": job})
                proj = str(status.get("project") or "")
                self.project_of[job] = proj
                if proj not in self.projects:
                    continue
                rec = rec or job_progress.new_record(job, proj)
                job_progress.ingest(rec, status, now=now, audit=t)
                status = None  # drop raw output now
                with self.lock:
                    self.records[job] = rec
            # running jobs that fell out of the audit window (or were interrupted without an audit row)
            for job, rec in list(self.records.items()):
                if job not in times and rec.get("state") not in job_progress.TERMINAL:
                    status = self._call("agent_task_status", {"job_id": job})
                    job_progress.ingest(rec, status, now=now)
                    status = None
            with self.lock:
                order = sorted(self.records.values(), key=lambda r: r.get("created_at") or 0, reverse=True)
                self.records = {r["id"]: r for r in order[: self.keep]}
            self.queue_overlay()
            self.last_ok, self.last_error = now, None
            self._save()
        except Exception as exc:  # keep serving the last good summaries, flagged stale
            self.last_error = type(exc).__name__
        self.polls += 1

    def view(self, project: str) -> dict | None:
        if project not in self.projects:
            return None
        now = self.clock()
        with self.lock:
            recs = [r for r in self.records.values() if r.get("project") == project]
        recs.sort(key=lambda r: r.get("created_at") or 0, reverse=True)
        views = [job_progress.public_view(r, now=now, stale_after=self.stale_after) for r in recs]
        return {
            "project": project, "generated_at": now, "refresh_s": 30,
            "stale_after_s": self.stale_after,
            "queue": {"connected": bool(self.jobq_socket) and self.queue_error is None, "error": self.queue_error},
            "feed": {"ok": self.last_error is None and self.last_ok is not None,
                     "last_poll_at": self.last_ok, "error": self.last_error,
                     "stale": self.last_ok is None or now - self.last_ok > 120},
            "active": [v for v in views if not v["terminal"]],
            "recent": [v for v in views if v["terminal"]][:10],
        }

    def run(self, stop: threading.Event, busy_every=5.0, idle_every=15.0):
        while not stop.is_set():
            self.poll()
            stop.wait(busy_every if self.active() else idle_every)


class Handler(BaseHTTPRequestHandler):
    server_version = "nullink-job-progress"

    def log_message(self, *a):
        pass

    def address_string(self):
        return "unix"

    def _json(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        feed: Feed = self.server.feed
        path = self.path.split("?", 1)[0]
        if path == "/v1/health":
            return self._json(200, {"ok": True, "service": "nullink-job-progress", "polls": feed.polls,
                                    "feed_ok": feed.last_error is None and feed.last_ok is not None})
        if path == "/v1/projects":
            return self._json(200, {"projects": feed.projects})
        m = re.match(r"^/v1/projects/([a-z0-9-]{1,32})/jobs$", path)
        if m:
            v = feed.view(m.group(1))
            return self._json(200, v) if v is not None else self._json(404, {"error": "unknown_project"})
        return self._json(404, {"error": "not_found"})

    def _no(self):
        self._json(405, {"error": "read_only"})

    do_POST = do_PUT = do_DELETE = do_PATCH = _no


class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True

    def get_request(self):
        req, _ = self.socket.accept()
        return req, ("unix", 0)


def make_server(feed: Feed, path: str | None = None) -> Server:
    """Use the systemd-provided listening socket (fd 3) when socket-activated, else bind `path`."""
    if os.environ.get("LISTEN_FDS") == "1" and os.environ.get("LISTEN_PID") == str(os.getpid()):
        srv = Server("unused", Handler, bind_and_activate=False)
        srv.socket.close()
        srv.socket = socket.socket(fileno=3)
    else:
        if not path:
            raise SystemExit("no listening socket")
        Path(path).unlink(missing_ok=True)
        srv = Server(path, Handler)
    srv.feed = feed
    return srv


def main():
    projects = [p.strip() for p in os.environ.get("JOB_PROGRESS_PROJECTS", "nbis").split(",") if p.strip()]
    state_dir = os.environ.get("STATE_DIRECTORY", "")
    feed = Feed(projects, os.environ.get("MASTER_SOCKET", "/run/nullink-master/worker.sock"),
                state_file=(Path(state_dir.split(":")[0]) / "progress.json") if state_dir else None,
                stale_after=int(os.environ.get("JOB_PROGRESS_STALE_AFTER", job_progress.DEFAULT_STALE_AFTER)),
                jobq_socket=os.environ.get("JOBQ_SOCKET") or None)
    stop = threading.Event()
    threading.Thread(target=feed.run, args=(stop,), daemon=True).start()
    srv = make_server(feed, os.environ.get("JOB_PROGRESS_SOCKET"))
    import signal
    signal.signal(signal.SIGTERM, lambda *a: (stop.set(), threading.Thread(target=srv.shutdown, daemon=True).start()))
    try:
        srv.serve_forever()
    finally:
        stop.set()


if __name__ == "__main__":
    main()
