"""nullink-jobq.service: the live Nullink job queue.

One process, one Postgres connection (database nullink_jobq, OS-peer role "nullink-jobq"), one unix
socket (/run/nullink-jobq/jobq.sock, systemd socket activation, group nullink-jobq-clients, 0660).
Every request is one JSON line:

  {"op":"event","envelope":{...}}        signed by the sender's own Ed25519 key (any client)
  {"op":"subscribe","envelope":{...}}    signed inbox.subscribe; the connection then receives wakes
  {"op":"intake", ...}                   master worker only (peer uid nullink-codex): a new NBiS job
  {"op":"master_event", ...}             master worker only: shadow-mode started/finished
  {"op":"progress","project":"nbis"}     progress feed / Nullink only: read-only views (jobq_reader)
  {"op":"admin_view"}                    Nullink only: jobs waiting for John (approve/review buttons)
  {"op":"digest"} / {"op":"health"}      operators

Event driven: after every accepted event the queue dispatches and flushes wakes; one timer is armed
for queue.next_deadline() (ack windows, lease expiry, backoff, limit windows). No polling loop.
Every audit row (hash chained, same transaction) is mirrored to NullAudit after commit.
"""
from __future__ import annotations

import argparse
import json
import os
import pwd
import queue as pyqueue
import socket
import socketserver
import struct
import sys
import threading
import time

from . import Actor, SYSTEM
from .adapters import CouncilPostAdapter, LocalAgentAdapter, SlackFlagAdapter, Subscribers
from .events import Router
from .identity import Authenticator, Keyring, Principals
from .progress import snapshot
from .queue import Config, Queue, TERMINAL
from .roles import Roles, LEAD_ROLES
from .errors import AuthError, ConflictError, OrchError, PermissionDenied, ValidationError
from .store import Store
from .wake import AdapterRegistry, WakeService

MAX_LINE = 65536
MODES = ("direct", "shadow", "queue")


def log(msg):
    print(time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()) + " " + msg, file=sys.stderr, flush=True)


def read_mode(path):
    try:
        with open(path) as f:
            m = f.read().strip()
        return m if m in MODES else "direct"
    except OSError:
        return "direct"


def peer_uid(sock):
    try:
        cred = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        return struct.unpack("3i", cred)[1]
    except OSError:
        return None


def _uids(names):
    out = set()
    for n in names or ():
        try:
            out.add(pwd.getpwnam(n).pw_uid)
        except KeyError:
            pass
    return out


class NullAuditMirror:
    """Ships queue audit rows to the local NullAudit agent (best effort, off the commit path)."""

    def __init__(self, socket_path):
        self.path = socket_path
        self.q = pyqueue.Queue(maxsize=5000)
        self.sent = 0
        self.failed = 0
        if socket_path:
            threading.Thread(target=self._run, daemon=True, name="nullaudit-mirror").start()

    def __call__(self, rows):
        if not self.path:
            return
        for r in rows:
            try:
                self.q.put_nowait(r)
            except pyqueue.Full:
                self.failed += 1

    @staticmethod
    def event(r):
        try:
            detail = json.loads(r.get("detail") or "{}")
        except ValueError:
            detail = {}
        action = r["action"]
        ev = {"action": "jobq." + action, "actor_id": r["actor"],
              "actor_kind": "system" if r["actor_kind"] == "system" else "relay",
              "identity_source": "relay_internal", "target": r.get("target") or "", "job_id": r.get("job_id") or "",
              "project": "nbis" if (r.get("target") or "").startswith("nbis") or r.get("job_id") else "",
              "reason": (r.get("reason") or "")[:200], "result": r.get("result") if r.get("result") in ("ok", "failed") else "info",
              "category": "approval" if "approve" in action else ("access" if action.startswith(("auth.", "principal.")) else "job"),
              "summary": f"nullink-jobq {action} by {r['actor']}",
              "details": {"queue_identity_source": r["identity_source"], "queue_actor_kind": r["actor_kind"],
                          "audit_hash": r["hash"][:16], "detail": detail}}
        if action == "job.approve_recorded":
            ev["on_behalf_of"] = str(detail.get("approver") or "")
        return ev

    def _run(self):
        from nullaudit.client import submit
        while True:
            r = self.q.get()
            res = submit(self.event(r), socket_path=self.path, timeout=2.0)
            if res.get("ok"):
                self.sent += 1
            else:
                self.failed += 1


class Service:
    def __init__(self, cfg, store=None, clock=None, reader=None):
        self.cfg = cfg
        self.qcfg = Config.from_dict(cfg.get("queue") or {})
        self.store = store or Store(cfg["dsn"], clock)
        self.keyring = Keyring()
        self.principals = Principals(self.store, self.keyring)
        self.roles = Roles(self.store, self.principals)
        secret = cfg.get("lease_secret") or self._read_secret(cfg.get("lease_secret_file"))
        self.queue = Queue(self.store, self.roles, self.principals, self.qcfg, lease_secret=secret)
        self.auth = Authenticator(self.store, self.keyring)
        self.router = Router(self.store, self.auth, self.queue, self.roles, self.principals)
        self.subs = Subscribers()
        self.registry = AdapterRegistry()
        self.registry.register(LocalAgentAdapter(self.subs))
        self.registry.register(SlackFlagAdapter(cfg.get("wake_dir", "/var/lib/nullink-jobq/wake")))
        if cfg.get("nullink_url"):
            self.registry.register(CouncilPostAdapter(cfg["nullink_url"]))
        self.wake = WakeService(self.store, self.registry)
        self.router.after_commit = [self.after_change]
        self.core = threading.RLock()
        self.submitting = {}        # (sender, event_id) -> nonce of lead submissions waiting on the master worker
        self.tick = threading.Event()
        self.stop = threading.Event()
        self.mirror = NullAuditMirror(cfg.get("nullaudit_socket"))
        self.store.on_commit.append(self.mirror)
        self.reader = reader
        self.intake_uids = _uids(cfg.get("intake_users", ["nullink-codex"]))
        self.progress_uids = _uids(cfg.get("progress_users", ["nullink-codex", "nullink"])) | {0}
        self.admin_view_uids = _uids(cfg.get("admin_view_users", ["nullink"])) | {0}
        self.digest_uids = _uids(cfg.get("digest_users", ["morc", "jinx"])) | {0}
        self.last_digest = 0.0
        self.timer_thread = None
        self.timer_ok_at = None     # last timer pass that finished without an error
        self.timer_errors = 0       # failed passes in a row

    @staticmethod
    def _read_secret(path):
        if not path:
            raise SystemExit("lease_secret_file is required")
        path = os.path.expandvars(path)
        with open(path, "rb") as f:
            data = f.read().strip()
        if len(data) < 32:
            raise SystemExit("lease secret too short")
        return data

    # ------------------------------------------------------------ core
    def after_change(self):
        self.queue.dispatch()
        self.wake.flush()
        self.tick.set()

    def handle_event(self, env):
        with self.core:
            return self.router.handle(env)

    def subscribe(self, env, conn):
        with self.core:
            if not isinstance(env, dict) or env.get("type") != "inbox.subscribe":
                return {"ok": False, "error": "validation", "message": "subscribe needs a signed inbox.subscribe"}, None
            resp = self.router.handle(env)
            if not resp.get("ok"):
                return resp, None
            who = env["sender"]
            self.subs.add(who, conn)
            replay = self._pending_for(who)
        return resp, (who, replay)

    def _pending_for(self, who):
        out = []
        for d in self.store.all("SELECT * FROM deliveries WHERE recipient=? AND state IN ('pending','sent','failed') ORDER BY id", (who,)):
            if d["kind"] == "dispatch" and self.store.one(
                    "SELECT 1 FROM leases WHERE job_id=? AND epoch=? AND status='active'", (d["job_id"], d["epoch"])) is None:
                continue
            out.append({"wake": {"delivery_id": d["id"], "job_id": d["job_id"], "kind": d["kind"], "epoch": d["epoch"]}})
        for l in self.store.all("SELECT l.job_id, l.epoch, d.id did FROM leases l JOIN deliveries d ON d.lease_id=l.id "
                                "WHERE l.holder=? AND l.status='active' AND l.acked_at IS NOT NULL", (who,)):
            out.append({"resume": {"job_id": l["job_id"], "epoch": l["epoch"], "delivery_id": l["did"]}})
        return out

    def intake(self, req):
        mode_file = self.cfg.get("mode_file", "/etc/nullink-jobq/nbis-mode")
        mode = read_mode(mode_file)
        if req.get("mode") != mode or mode == "direct":
            return {"ok": False, "error": "mode_mismatch", "mode": mode}
        with self.core:
            res = self.queue.intake_master(str(req.get("master_job_id") or ""), str(req.get("project") or ""),
                                           str(req.get("title") or ""), str(req.get("prompt_hash") or ""), mode,
                                           str(req.get("test_kind") or ""), str(req.get("via") or "master"),
                                           str(req.get("submitted_by") or ""), str(req.get("runner") or ""))
            self.after_change()
        return {"ok": True, "result": res}

    def master_event(self, req):
        with self.core:
            res = self.queue.master_event(str(req.get("master_job_id") or ""), str(req.get("event") or ""),
                                          str(req.get("master_state") or ""))
        return {"ok": True, "result": res}

    def progress(self, project):
        q = self.reader or (self.store.path if self.store.kind == "sqlite" else None)
        if q is None:
            return {"ok": False, "error": "no_reader"}
        snap = snapshot(q, now=time.time(), stale_after=self.qcfg.stale_after, project=project or None)
        snap["mode"] = read_mode(self.cfg.get("mode_file", "/etc/nullink-jobq/nbis-mode"))
        return {"ok": True, "result": snap}

    def admin_view(self):
        rows = self.store.all("SELECT id, project, title, state, revision, last_worker, assigned_worker, master_job_id, "
                              "requires_approval, requires_review, result_status, updated_at, test_kind FROM jobs "
                              "WHERE state IN ('awaiting_approval','awaiting_review') ORDER BY updated_at DESC LIMIT 50")
        recent = self.store.all("SELECT id, project, title, state, revision, last_worker, updated_at, block_reason FROM jobs "
                                "ORDER BY updated_at DESC LIMIT 15")
        appr = self.store.all("SELECT job_id, approved_by, recorded_by, channel, approved_at FROM approvals ORDER BY id DESC LIMIT 15")
        return {"ok": True, "result": {"waiting": [dict(r) for r in rows], "recent": [dict(r) for r in recent],
                                       "approvals": [dict(r) for r in appr],
                                       "mode": read_mode(self.cfg.get("mode_file", "/etc/nullink-jobq/nbis-mode"))}}

    def health(self):
        seq, h = self.store.audit.head()
        counts = {r["state"]: r["n"] for r in self.store.all("SELECT state, COUNT(*) n FROM jobs GROUP BY state")}
        timer = {"alive": self.timer_thread is not None and self.timer_thread.is_alive(),
                 "errors": self.timer_errors, "last_ok": self.timer_ok_at}
        return {"ok": True, "result": {"mode": read_mode(self.cfg.get("mode_file", "/etc/nullink-jobq/nbis-mode")),
                                       "timer": timer, "subscribers": self.subs.count(), "jobs": counts, "audit_seq": seq,
                                       "audit_head": h[:16], "nullaudit_sent": self.mirror.sent,
                                       "nullaudit_failed": self.mirror.failed, "backend": self.store.kind}}

    def write_digest(self):
        d = self.queue.fallback_digest()
        path = os.path.join(self.cfg.get("wake_dir", "/var/lib/nullink-jobq/wake"), "digest.json")
        try:
            os.makedirs(os.path.dirname(path), mode=0o755, exist_ok=True)
            tmp = path + ".tmp"
            with open(tmp, "w") as f:
                json.dump({"at": int(time.time()), "waiting": d}, f)
            os.chmod(tmp, 0o644)
            os.replace(tmp, path)
        except OSError as e:
            log(f"digest write failed {type(e).__name__}")
        self.last_digest = time.time()
        return d

    # ------------------------------------------------------------ timer (one armed deadline, no polling)
    def timer_loop(self):
        self.timer_thread = threading.current_thread()
        while not self.stop.is_set():
            try:
                if self.timer_errors:       # a pass failed: run it again soon, whatever the next deadline is
                    self.stop.wait(min(30.0, 2.0 ** min(self.timer_errors, 5)))
                else:
                    with self.core:
                        nd = self.queue.next_deadline()
                    now = time.time()
                    wait = 3600.0 if nd is None else max(0.2, min(3600.0, nd - now + 0.05))
                    wait = min(wait, max(1.0, self.last_digest + 3600.0 - now))
                    self.tick.wait(wait)
                    self.tick.clear()
                if self.stop.is_set():
                    break
                with self.core:
                    r = self.queue.sweep()
                    self.queue.dispatch()
                    self.wake.flush()
                    if any(r.values()):
                        log("sweep " + json.dumps(r))
                    if time.time() - self.last_digest >= 3600.0:
                        self.write_digest()
                self.timer_errors, self.timer_ok_at = 0, time.time()
            except Exception as e:      # keep the timer alive; the error is in the journal
                self.timer_errors += 1
                log(f"timer error {type(e).__name__}: {e}")

    # ------------------------------------------------------------------ lead job submission (2026-12-15)
    # John 11:00 PM ET "I do want you to be able to post to codex"; 11:03 PM ET Cursor works the same way;
    # 11:04 PM ET "You two are the project leads currently." Only project leads (project_lead / co_lead)
    # may submit. The request carries a signed job.submit envelope whose payload holds the sha256 of the
    # prompt, plus the prompt itself; the queue verifies the signature, checks the lead role, then asks the
    # master worker (the only process that can create master jobs) to create the job. The master worker
    # relays the intake back with submitted_by, and intake_master re-checks the lead role.
    SUBMIT_WORKERS = ("codex", "cursor", "perplexity")  # perplexity added 2026-12-24 (disabled in submit.json until signed in)

    def _submit_cfg(self):
        path = self.cfg.get("submit_config", "/etc/nullink-jobq/submit.json")
        try:
            with open(path) as f:
                c = json.load(f)
        except (OSError, ValueError):
            c = {}
        return {"enabled": bool(c.get("enabled", False)),
                "master_socket": c.get("master_socket", "/run/nullink-master/worker.sock"),
                "workers": {w: bool((c.get("workers") or {}).get(w, w == "codex")) for w in self.SUBMIT_WORKERS}}

    def _master_call(self, name, args, timeout=20.0):
        """Never call this while holding self.core: the master worker calls back into this service
        (op intake), which needs self.core on another thread."""
        import socket as _s
        s = _s.socket(_s.AF_UNIX, _s.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            s.connect(self._submit_cfg()["master_socket"])
            s.sendall((json.dumps({"name": name, "arguments": args}) + "\n").encode())
            line = s.makefile("rb").readline(4 * 1024 * 1024)
        finally:
            s.close()
        resp = json.loads(line or b"{}")
        if "error" in resp:
            raise ValidationError(str(resp["error"])[:200], "master_refused")
        return resp.get("result")

    def _verify_lead_request(self, env, want_type):
        """Authenticate a signed envelope of type want_type, dedupe it, and require a project lead."""
        from .errors import AuthError
        from .identity import validate_payload
        from .util import canon, sha
        actor = self.auth.authenticate(env)
        if env.get("type") != want_type:
            raise ValidationError(f"expected a signed {want_type}", "bad_type")
        payload = validate_payload(want_type, env["payload"])
        body_hash = sha(canon({"type": want_type, "payload": env["payload"]}))
        with self.store.tx() as c:
            prior = c.execute("SELECT * FROM events WHERE sender=? AND event_id=?", (actor.id, env["event_id"])).fetchone()
            if prior is not None:
                if prior["body_hash"] != body_hash:
                    raise AuthError("event_id reused with a different body", "event_id_reuse")
                return actor, payload, json.loads(prior["response"] or "{}")
            if c.execute("SELECT 1 FROM events WHERE sender=? AND nonce=?", (actor.id, env["nonce"])).fetchone():
                raise AuthError("nonce already used", "replay")
        # job.status names no project: leading any fronted project gets past here, and lead_status
        # then checks the project the job really belongs to.
        projects = (payload["project"],) if "project" in payload else self.qcfg.intake_projects
        if not any(self.queue._has(actor, x, LEAD_ROLES) for x in projects):
            project = ", ".join(projects)
            with self.store.tx() as c:
                self.store.audit.add(actor.id, "job.submit_denied", target=project, result="not_lead",
                                     reason=f"{actor.id} is not a project lead of {project}",
                                     actor_kind=actor.kind, identity_source=actor.identity_source)
            raise PermissionDenied(f"{actor.id} is not a project lead of {project}; only project leads may submit jobs", "not_lead")
        return actor, payload, None

    def _record_event(self, actor, env, resp, status="accepted"):
        from .util import canon, sha
        with self.store.tx() as c:
            c.execute("INSERT OR IGNORE INTO events(sender,event_id,type,body_hash,nonce,ts,received_at,status,response) "
                      "VALUES(?,?,?,?,?,?,?,?,?)",
                      (actor.id, env["event_id"], env["type"], sha(canon({"type": env["type"], "payload": env["payload"]})),
                       env["nonce"], float(env["ts"]), self.store.now(), status, json.dumps(resp)))

    def lead_submit(self, req):
        env = req.get("envelope")
        with self.core:
            actor, p, dup = self._verify_lead_request(env, "job.submit")
            if dup is not None:
                dup["duplicate"] = True
                return dup
            # The event row is written only after the master answers, so this guard covers the gap.
            claim = (actor.id, env["event_id"])
            if claim in self.submitting:
                raise ConflictError("this submission is already in progress; retry for its result", "in_progress")
            if any(s == actor.id and n == env["nonce"] for (s, _), n in self.submitting.items()):
                raise AuthError("nonce already used", "replay")
            args = self._check_lead_submit(actor, p, req.get("prompt"))
            self.submitting[claim] = env["nonce"]
        try:
            row = self._master_call("jobq_lead_submit", args)
            with self.core:
                return self._record_lead_submit(actor, env, args["runner"], row)
        finally:
            with self.core:
                del self.submitting[claim]

    def _check_lead_submit(self, actor, p, prompt):
        """Policy checks for a verified lead submission. Returns the master worker's arguments."""
        import hashlib
        cfg = self._submit_cfg()
        if not cfg["enabled"]:
            raise PermissionDenied("lead job submission is disabled", "submit_disabled")
        worker = p["worker"]
        if worker not in self.SUBMIT_WORKERS:
            raise ValidationError("worker must be codex, cursor or perplexity")
        if not isinstance(prompt, str) or not prompt.strip() or len(prompt) > 24000:
            raise ValidationError("prompt must contain 1-24000 characters")
        if hashlib.sha256(prompt.encode()).hexdigest() != p["prompt_hash"]:
            raise ValidationError("prompt does not match the signed prompt_hash", "prompt_mismatch")
        if p["project"] not in self.qcfg.intake_projects:
            raise PermissionDenied(f"project {p['project']} is not fronted by the queue")
        if not cfg["workers"].get(worker):
            with self.store.tx() as c:
                self.store.audit.add(actor.id, "job.submit_refused", target=p["project"], result="worker_disabled",
                                     detail={"worker": worker}, actor_kind=actor.kind, identity_source=actor.identity_source)
            raise PermissionDenied(f"the {worker} worker is wired but disabled", "worker_disabled")
        mode = read_mode(self.cfg.get("mode_file", "/etc/nullink-jobq/nbis-mode"))
        if mode != "queue":
            raise ConflictError(f"NBiS queue mode is {mode}; lead submission needs queue mode", "mode")
        key = f"lead-{actor.id}-{p['request_key']}"
        return {"project": p["project"], "prompt": prompt, "request_key": key, "submitted_by": actor.id, "runner": worker}

    def _record_lead_submit(self, actor, env, worker, row):
        jid = row.get("id")
        q = self.store.one("SELECT state, requested_by, module, assigned_worker FROM jobs WHERE id=?", (jid,)) if jid else None
        with self.store.tx() as c:
            self.store.audit.add(actor.id, "job.submit", target=jid or "", job_id=jid,
                                 detail={"worker": worker, "master_state": row.get("state"), "queued": bool(q)},
                                 actor_kind=actor.kind, identity_source=actor.identity_source)
        resp = {"ok": True, "duplicate": False, "result": {
            "job_id": jid, "worker": worker, "submitted_by": actor.id, "master_state": row.get("state"),
            "queue_state": q["state"] if q else None, "requested_by": q["requested_by"] if q else None}}
        self._record_event(actor, env, resp)
        self.after_change()
        return resp

    def _require_status_lead(self, actor, jid, project):
        """Caller holds self.core. The job's own project must be fronted here and led by actor."""
        if project in self.qcfg.intake_projects and self.queue._has(actor, project, LEAD_ROLES):
            return
        with self.store.tx():
            self.store.audit.add(actor.id, "job.status_denied", target=jid, result="not_lead",
                                 reason=f"{actor.id} may not read a job of this project",
                                 actor_kind=actor.kind, identity_source=actor.identity_source)
        raise PermissionDenied(f"{actor.id} is not a project lead of this job's project", "not_lead")

    def lead_status(self, req):
        env = req.get("envelope")
        with self.core:
            actor, p, _ = self._verify_lead_request(env, "job.status")
            jid = p["job_id"]
            job = self.store.one("SELECT * FROM jobs WHERE id=?", (jid,))
            if job is not None:
                self._require_status_lead(actor, jid, job["project"])
        out = {"job_id": jid, "queue": None, "master": None}
        if job is not None:
            keys = ("id", "project", "module", "title", "state", "block_reason", "revision", "requested_by",
                    "assigned_worker", "last_worker", "result_status", "result_hash", "last_activity",
                    "created_at", "started_at", "finished_at", "master_job_id")
            out["queue"] = {k: job[k] for k in keys}
        mid = (job["master_job_id"] if job is not None else None) or jid
        try:
            row = self._master_call("agent_task_status", {"job_id": mid})
            with self.core:
                self._require_status_lead(actor, jid, row.get("project"))
            out["master"] = {k: row.get(k) for k in ("id", "project", "state", "exit_code", "created", "updated",
                                                    "runner", "submitted_by")}
            if row.get("state") in ("succeeded", "failed", "cancelled", "timed_out", "interrupted"):
                out["master"]["output_tail"] = (row.get("output") or "")[-6000:]
        except ValidationError:
            pass
        return {"ok": True, "result": out}


class Handler(socketserver.StreamRequestHandler):

    def handle(self):
        svc: Service = self.server.svc
        uid = peer_uid(self.request)
        self.request.settimeout(30)
        try:
            raw = self.rfile.readline(MAX_LINE + 1)
            if not raw or len(raw) > MAX_LINE:
                return self._reply({"ok": False, "error": "bad_request"})
            req = json.loads(raw)
            op = req.get("op") if isinstance(req, dict) else None
            if op == "event":
                return self._reply(svc.handle_event(req.get("envelope")))
            if op == "subscribe":
                resp, sub = svc.subscribe(req.get("envelope"), self.request)
                self._reply(resp)
                if not sub:
                    return
                who, replay = sub
                for item in replay:
                    svc.subs.push(who, item)
                self.request.settimeout(None)
                try:
                    while self.rfile.readline(1024):   # client may send keepalive lines; EOF ends it
                        pass
                except OSError:
                    pass
                finally:
                    svc.subs.remove(who, self.request)
                return
            if op in ("submit", "job_status"):
                try:
                    # Both take svc.core themselves and release it while they wait on the master worker.
                    return self._reply(svc.lead_submit(req) if op == "submit" else svc.lead_status(req))
                except AuthError as e:
                    with svc.core:
                        svc.router._audit_auth_failure(req.get("envelope"), e)
                    return self._reply({"ok": False, "error": e.code, "message": str(e)})
                except OrchError as e:
                    return self._reply({"ok": False, "error": e.code, "message": str(e)})
                except OSError as e:
                    return self._reply({"ok": False, "error": "master_unreachable", "message": type(e).__name__})
            if op in ("intake", "master_event"):
                if uid not in svc.intake_uids:
                    return self._reply({"ok": False, "error": "forbidden"})
                return self._reply(svc.intake(req) if op == "intake" else svc.master_event(req))
            if op == "progress":
                if uid not in svc.progress_uids:
                    return self._reply({"ok": False, "error": "forbidden"})
                return self._reply(svc.progress(str(req.get("project") or "")))
            if op == "admin_view":
                if uid not in svc.admin_view_uids:
                    return self._reply({"ok": False, "error": "forbidden"})
                with svc.core:
                    return self._reply(svc.admin_view())
            if op == "digest":
                if uid not in svc.digest_uids:
                    return self._reply({"ok": False, "error": "forbidden"})
                with svc.core:
                    return self._reply({"ok": True, "result": svc.queue.fallback_digest()})
            if op == "health":
                with svc.core:
                    return self._reply(svc.health())
            return self._reply({"ok": False, "error": "unknown_op"})
        except Exception as e:
            log(f"request error {type(e).__name__}: {str(e)[:200]}")
            try:
                self._reply({"ok": False, "error": "internal", "type": type(e).__name__})
            except OSError:
                pass

    def _reply(self, obj):
        self.wfile.write((json.dumps(obj, default=str, separators=(",", ":")) + "\n").encode())
        self.wfile.flush()


class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    allow_reuse_address = True


def make_reader(dsn):
    """Second connection confined to the read-only role jobq_reader (SELECT on v_progress_* only)."""
    from .db import PgConn
    c = PgConn(dsn, setup=("SET ROLE jobq_reader", "SET default_transaction_read_only = on"))
    lock = threading.Lock()

    def q(sql, args=()):
        with lock:
            return c.execute(sql, args).fetchall()
    return q


def serve(cfg):
    svc = Service(cfg)
    if svc.store.kind == "postgres":
        svc.reader = make_reader(cfg["dsn"])
    if os.environ.get("LISTEN_PID") == str(os.getpid()) and os.environ.get("LISTEN_FDS") == "1":
        srv = Server(cfg.get("socket", "/run/nullink-jobq/jobq.sock"), Handler, bind_and_activate=False)
        srv.socket = socket.socket(fileno=3)
    else:
        path = cfg.get("socket", "/run/nullink-jobq/jobq.sock")
        if os.path.exists(path):
            os.unlink(path)
        srv = Server(path, Handler)
        os.chmod(path, 0o660)
    srv.svc = svc
    t = threading.Thread(target=svc.timer_loop, daemon=True, name="timer")
    t.start()
    with svc.core:
        svc.queue.sweep()
        svc.after_change()
        svc.write_digest()
    log(f"nullink-jobq up backend={svc.store.kind} mode={svc.health()['result']['mode']}")
    import signal

    def stop(*_):
        svc.stop.set()
        svc.tick.set()
        threading.Thread(target=srv.shutdown, daemon=True).start()
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    srv.serve_forever()
    log("nullink-jobq stopped")


def load_config(path):
    with open(path) as f:
        cfg = json.load(f)
    if os.environ.get("CREDENTIALS_DIRECTORY") and not cfg.get("lease_secret_file"):
        cfg["lease_secret_file"] = os.path.join(os.environ["CREDENTIALS_DIRECTORY"], "lease-secret")
    return cfg


def main(argv=None):
    p = argparse.ArgumentParser(description="Nullink job queue service")
    p.add_argument("--config", default="/etc/nullink-jobq/config.json")
    a = p.parse_args(argv)
    serve(load_config(a.config))


if __name__ == "__main__":
    main()
