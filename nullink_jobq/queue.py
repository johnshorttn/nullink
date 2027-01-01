import hmac
import hashlib
import json
from collections import defaultdict
from dataclasses import dataclass

from .errors import (ConflictError, InvalidTransition, LeaseError, PermissionDenied, ValidationError)
from .identity import Actor, SYSTEM
from .roles import LEAD_ROLES
from .util import canon, clean_text, sha

TERMINAL = {"succeeded", "failed", "cancelled", "stopped"}
PRE_START = {"pending", "awaiting_approval", "ready", "blocked", "paused"}


@dataclass
class Config:
    ack_timeout: float = 120.0           # time a woken worker has to acknowledge
    lease_ttl: float = 600.0             # heartbeat must arrive within this
    max_attempts: int = 3
    max_failovers: int = 2               # unacknowledged wakes before escalation
    max_handoffs: int = 3
    max_review_rounds: int = 3
    max_requeues: int = 3                # non-admin requeues per job
    backoff_base: float = 30.0
    backoff_cap: float = 900.0
    project_max_running: int = 1
    max_open_per_requester: int = 20
    stale_after: float = 300.0
    no_worker_escalate_after: float = 300.0
    escalation_interval: float = 3600.0
    limit_default_backoff: float = 3600.0
    # master-worker intake (NBiS): projects whose jobs the queue fronts, and per-project policy
    intake_projects: tuple = ("nbis",)
    intake_requires_approval: bool = False
    intake_requires_review: bool = False

    @classmethod
    def from_dict(cls, d):
        """Build from the service's config file. Unknown keys are refused so a typo cannot silently
        fall back to a default."""
        c = cls()
        for k, v in (d or {}).items():
            if not hasattr(c, k):
                raise ValueError(f"unknown queue config key {k}")
            cur = getattr(c, k)
            if isinstance(cur, tuple):
                v = tuple(v)
            elif isinstance(cur, bool):
                if not isinstance(v, bool):
                    raise ValueError(f"{k} must be true/false")
            elif isinstance(cur, (int, float)) and (isinstance(v, bool) or not isinstance(v, (int, float)) or v <= 0):
                raise ValueError(f"{k} must be a positive number")
            setattr(c, k, type(cur)(v) if not isinstance(cur, tuple) else v)
        return c


INTAKE = Actor("system:master-intake", "system", "peercred")
CURSOR_MODULE = "cursor"   # jobs for the Cursor worker: module scope where cursor holds the worker role
APPROVAL_CHANNELS = ("nullink_ui", "morc_chat")


class Queue:
    """Persistent dependency-aware job queue.

    Rules enforced here (not in the callers):
      * every mutation is one BEGIN IMMEDIATE transaction that also writes its audit row;
      * external mutations carry expected_revision (optimistic concurrency);
      * a job is auto-dispatched only when state=ready AND every dependency succeeded AND
        approval (if required) is valid for the current spec AND the queue/project is not
        paused or stopped AND the project/lock concurrency allows it AND a recipient resolves
        at dispatch time AND a lease can be created (one active lease per job, by index);
      * a worker's events are accepted only while it holds the current lease (holder, epoch,
        derived token), so a stale or impersonated completion cannot change anything.
    """

    def __init__(self, store, roles, principals, cfg=None, lease_secret=b"dev-only-lease-secret"):
        self.s = store
        self.roles = roles
        self.principals = principals
        self.cfg = cfg or Config()
        self._secret = lease_secret
        self._swept_at = 0.0        # time of the last committed sweep(), see next_deadline()
        roles.on_change = self._on_binding_change
        principals.on_revoke = self._on_principal_revoked

    # ------------------------------------------------------------------ helpers
    def _job(self, c, job_id, must=True):
        r = c.execute("SELECT * FROM jobs WHERE id=?", (job_id,)).fetchone()
        if r is None and must:
            raise ValidationError(f"unknown job {job_id}", "unknown_job")
        return r

    def _set(self, c, job, **fields):
        fields["revision"] = job["revision"] + 1
        fields["updated_at"] = self.s.now()
        sets = ",".join(f"{k}=?" for k in fields)
        cur = c.execute(f"UPDATE jobs SET {sets} WHERE id=? AND revision=?",
                        (*fields.values(), job["id"], job["revision"]))
        if cur.rowcount != 1:
            raise ConflictError(f"job {job['id']} changed concurrently")
        return self._job(c, job["id"])

    def _check_rev(self, job, expected):
        if job["revision"] != expected:
            raise ConflictError(f"job {job['id']} is at revision {job['revision']}, caller expected {expected}")

    def _log(self, actor, action, job=None, reason="", detail=None, result="ok", target=""):
        self.s.audit.add(actor.id, action, target=target or (job["id"] if job else ""),
                         job_id=job["id"] if job else None, reason=reason, result=result, detail=detail,
                         actor_kind=actor.kind, identity_source=actor.identity_source)

    def _has(self, actor, project, roles, module="", worker=None):
        if actor.kind == "admin":
            return True
        if actor.kind != "bot":
            return False
        return any(self.roles.is_bound(actor.id, r, project, module, worker) for r in roles if r != "owner")

    def _require(self, actor, job_or_project, roles, what):
        if isinstance(job_or_project, str):
            project, module, worker = job_or_project, "", None
        else:
            project, module, worker = job_or_project["project"], job_or_project["module"], job_or_project["last_worker"] or job_or_project["assigned_worker"]
        if not self._has(actor, project, roles, module, worker):
            raise PermissionDenied(f"{actor.id} may not {what} in {project}")

    def _token(self, job_id, epoch, holder):
        return hmac.new(self._secret, f"{job_id}:{epoch}:{holder}".encode(), hashlib.sha256).hexdigest()[:32]

    def _backoff(self, n):
        return min(self.cfg.backoff_cap, self.cfg.backoff_base * (2 ** max(0, n - 1)))

    def _scope_state(self, c, project):
        for kind, val in (("global", ""), ("project", project)):
            r = c.execute("SELECT state FROM controls WHERE scope_kind=? AND scope_value=?", (kind, val)).fetchone()
            if r and r["state"] != "running":
                return r["state"]
        return "running"

    def _active_lease(self, c, job_id):
        return c.execute("SELECT * FROM leases WHERE job_id=? AND status='active'", (job_id,)).fetchone()

    def _end_lease(self, c, job_id, status, reason, delivery_state="superseded"):
        lease = self._active_lease(c, job_id)
        if lease is None:
            return None
        now = self.s.now()
        c.execute("UPDATE leases SET status=?, ended_at=?, end_reason=? WHERE id=?", (status, now, reason, lease["id"]))
        c.execute("UPDATE deliveries SET state=? WHERE lease_id=? AND state IN ('pending','sent','failed')",
                  (delivery_state, lease["id"]))
        return lease

    def _dependents(self, c, job_id):
        return [r["job_id"] for r in c.execute("SELECT job_id FROM job_deps WHERE depends_on=?", (job_id,))]

    def _valid_approval(self, c, job):
        return c.execute("SELECT 1 FROM approvals WHERE job_id=? AND spec_hash=?", (job["id"], job["spec_hash"])).fetchone() is not None

    def _reeval_x(self, c, job_id):
        """Move a not-yet-started job among pending / awaiting_approval / ready / blocked(dep_failed)."""
        job = self._job(c, job_id)
        if job["state"] not in ("pending", "awaiting_approval", "ready", "blocked"):
            return job
        if job["state"] == "blocked" and not job["block_reason"].startswith("dep_failed:"):
            return job
        deps = c.execute("SELECT j.id, j.state, j.block_reason FROM job_deps d JOIN jobs j ON j.id=d.depends_on WHERE d.job_id=?", (job_id,)).fetchall()
        bad = [d["id"] for d in deps if d["state"] in ("failed", "cancelled", "stopped")
               or (d["state"] == "blocked" and d["block_reason"].startswith("dep_failed:"))]
        if bad:
            new = ("blocked", f"dep_failed:{bad[0]}")
        elif any(d["state"] != "succeeded" for d in deps):
            new = ("pending", "")
        elif job["requires_approval"] and not self._valid_approval(c, job):
            new = ("awaiting_approval", "")
        else:
            new = ("ready", "")
        if new != (job["state"], job["block_reason"]):
            job = self._set(c, job, state=new[0], block_reason=new[1], blocked_since=self.s.now() if new[0] == "blocked" else None)
        return job

    def _cascade_block_x(self, c, job_id, actor):
        seen, queue = set(), [job_id]
        while queue:
            cur = queue.pop()
            for dep in self._dependents(c, cur):
                if dep in seen:
                    continue
                seen.add(dep)
                before = self._job(c, dep)["state"]
                after = self._reeval_x(c, dep)
                if after["state"] != before:
                    self._log(actor, "job.dep_blocked", after, reason=f"dependency {cur} not satisfiable")
                queue.append(dep)

    def _unblock_dependents_x(self, c, job_id, actor):
        seen, queue = set(), [job_id]
        while queue:
            cur = queue.pop()
            for dep in self._dependents(c, cur):
                if dep in seen:
                    continue
                seen.add(dep)
                before = self._job(c, dep)
                after = self._reeval_x(c, dep)
                if after["state"] != before["state"]:
                    self._log(actor, "job.dep_unblocked", after, reason=f"dependency {cur} recovered")
                queue.append(dep)

    def _finish_dependents_x(self, c, job_id, actor):
        for dep in self._dependents(c, job_id):
            before = self._job(c, dep)
            after = self._reeval_x(c, dep)
            if after["state"] != before["state"]:
                self._log(actor, "job.promoted", after, reason=f"dependency {job_id} succeeded")

    # ------------------------------------------------------------------ enqueue / edit
    def enqueue(self, actor, job_id, project, title, prompt_hash, module="", spec_ref="", deps=(),
                requires_approval=False, requires_review=False, assigned_worker=None, priority=0,
                lock_key=None, max_attempts=None):
        clean_text(job_id, "job_id", 64); clean_text(project, "project", 64); clean_text(title, "title", 200)
        clean_text(module or "", "module", 64); clean_text(spec_ref or "", "spec_ref", 200)
        if len(prompt_hash) != 64:
            raise ValidationError("prompt_hash must be a sha256 hex digest (prompts are not stored here)")
        with self.s.tx() as c:
            self._require(actor, project, LEAD_ROLES, "enqueue")
            spec_hash = sha(canon({"p": project, "m": module or "", "t": title, "h": prompt_hash}))
            existing = self._job(c, job_id, must=False)
            if existing is not None:
                if existing["requested_by"] == actor.id and existing["spec_hash"] == spec_hash:
                    return {"job_id": job_id, "revision": existing["revision"], "state": existing["state"], "created": False}
                raise ConflictError(f"job {job_id} already exists with a different spec or requester")
            if assigned_worker and self.principals.get(assigned_worker) is None:
                raise ValidationError("unknown assigned_worker")
            opened = c.execute("SELECT COUNT(*) n FROM jobs WHERE requested_by=? AND state NOT IN ('succeeded','failed','cancelled','stopped')",
                               (actor.id,)).fetchone()["n"]
            if opened >= self.cfg.max_open_per_requester:
                raise PermissionDenied("too many open jobs for this requester", "quota")
            for d in deps:
                if self._job(c, d, must=False) is None:
                    raise ValidationError(f"unknown dependency {d}")
            now = self.s.now()
            c.execute(
                "INSERT INTO jobs(id,project,module,title,prompt_hash,spec_ref,spec_hash,state,priority,requires_approval,"
                "requires_review,requested_by,assigned_worker,lock_key,max_attempts,created_at,updated_at) "
                "VALUES(?,?,?,?,?,?,?, 'pending',?,?,?,?,?,?,?,?,?)",
                (job_id, project, module or "", title, prompt_hash, spec_ref or "", spec_hash, priority,
                 int(requires_approval), int(requires_review), actor.id, assigned_worker, lock_key,
                 max_attempts or self.cfg.max_attempts, now, now))
            for d in deps:
                c.execute("INSERT INTO job_deps(job_id, depends_on) VALUES(?,?)", (job_id, d))
            job = self._reeval_x(c, job_id)
            self._log(actor, "job.enqueue", job, detail={"deps": list(deps), "approval": bool(requires_approval),
                                                          "review": bool(requires_review), "state": job["state"]})
            return {"job_id": job_id, "revision": job["revision"], "state": job["state"], "created": True}

    def add_dep(self, actor, job_id, depends_on, expected_revision):
        with self.s.tx() as c:
            job = self._job(c, job_id)
            self._require(actor, job, LEAD_ROLES, "add dependency")
            self._check_rev(job, expected_revision)
            if job["state"] not in PRE_START:
                raise InvalidTransition("dependencies can only change before the job starts")
            if self._job(c, depends_on, must=False) is None:
                raise ValidationError("unknown dependency")
            if self._reaches(c, depends_on, job_id):
                raise ValidationError("dependency would create a cycle", "cycle")
            c.execute("INSERT OR IGNORE INTO job_deps(job_id, depends_on) VALUES(?,?)", (job_id, depends_on))
            job = self._set(c, job)
            job = self._reeval_x(c, job_id)
            self._log(actor, "job.add_dep", job, detail={"depends_on": depends_on})
            return {"revision": job["revision"], "state": job["state"]}

    def _reaches(self, c, start, target):
        seen, stack = set(), [start]
        while stack:
            cur = stack.pop()
            if cur == target:
                return True
            if cur in seen:
                continue
            seen.add(cur)
            stack.extend(r["depends_on"] for r in c.execute("SELECT depends_on FROM job_deps WHERE job_id=?", (cur,)))
        return False

    def update(self, actor, job_id, expected_revision, title=None, prompt_hash=None, priority=None, assigned_worker=None):
        with self.s.tx() as c:
            job = self._job(c, job_id)
            self._require(actor, job, LEAD_ROLES, "update job")
            self._check_rev(job, expected_revision)
            if job["state"] not in PRE_START:
                raise InvalidTransition("a started job cannot be edited; hand it off or cancel it")
            f = {}
            if title is not None:
                f["title"] = clean_text(title, "title", 200)
            if prompt_hash is not None:
                if len(prompt_hash) != 64:
                    raise ValidationError("prompt_hash must be sha256 hex")
                f["prompt_hash"] = prompt_hash
            if priority is not None:
                f["priority"] = priority
            if assigned_worker is not None:
                if self.principals.get(assigned_worker) is None:
                    raise ValidationError("unknown assigned_worker")
                f["assigned_worker"] = assigned_worker
            if "title" in f or "prompt_hash" in f:
                f["spec_hash"] = sha(canon({"p": job["project"], "m": job["module"], "t": f.get("title", job["title"]),
                                            "h": f.get("prompt_hash", job["prompt_hash"])}))
                if job["state"] == "paused":
                    f["paused_from"] = None   # a finished result does not answer the new spec: resume runs it again
            job = self._set(c, job, **f)
            job = self._reeval_x(c, job_id)   # a changed spec invalidates the approval -> back to awaiting_approval
            self._log(actor, "job.update", job, detail={"fields": sorted(set(f) - {"paused_from"}), "state": job["state"]})
            return {"revision": job["revision"], "state": job["state"]}

    def approve(self, actor, job_id, expected_revision):
        """Administrator only. The approval is bound to the job's spec hash."""
        with self.s.tx() as c:
            job = self._job(c, job_id)
            if actor.kind != "admin":
                raise PermissionDenied("only the administrator can approve")
            self._check_rev(job, expected_revision)
            if job["state"] in TERMINAL:
                raise InvalidTransition("job is finished")
            p = self.principals.get(actor.id)
            channel = "nullink_ui" if p is not None and (p["key_label"] or "").startswith("nullink-ui") else "admin_key"
            c.execute("INSERT INTO approvals(job_id, spec_hash, approved_by, approved_at, recorded_by, channel) VALUES(?,?,?,?,?,?)",
                      (job_id, job["spec_hash"], actor.id, self.s.now(), actor.id, channel))
            job = self._set(c, job)
            job = self._reeval_x(c, job_id)
            self._log(actor, "job.approve", job, detail={"spec_hash": job["spec_hash"][:12], "channel": channel})
            return {"revision": job["revision"], "state": job["state"], "channel": channel}

    def record_owner_approval(self, actor, job_id, expected_revision, approver, channel, evidence_hash):
        """John's approval given in Morc's chat, carried in by Morc.

        Only a principal flagged may_record_approval (Morc; set at bootstrap by the administrator)
        may call this, only for the morc_chat channel, and the approver must be an active
        administrator principal. The approval row names John as approver and Morc as recorder, and
        stores only a hash of the chat evidence. Relays by any other agent can never create one."""
        if channel != "morc_chat":
            raise ValidationError("approvals carried by a bot are only accepted for channel morc_chat")
        if len(evidence_hash or "") != 64:
            raise ValidationError("evidence_hash must be a sha256 hex digest")
        with self.s.tx() as c:
            job = self._job(c, job_id)
            me = self.principals.get(actor.id)
            if actor.kind != "bot" or me is None or not me["may_record_approval"] or me["status"] != "active":
                raise PermissionDenied("only Morc may record John's chat approvals", "not_approval_recorder")
            who = self.principals.get(approver)
            if who is None or who["kind"] != "admin" or who["status"] != "active":
                raise PermissionDenied("approver must be the administrator", "approver_not_admin")
            self._check_rev(job, expected_revision)
            if job["state"] in TERMINAL:
                raise InvalidTransition("job is finished")
            c.execute("INSERT INTO approvals(job_id, spec_hash, approved_by, approved_at, recorded_by, channel, evidence_hash) "
                      "VALUES(?,?,?,?,?,?,?)", (job_id, job["spec_hash"], approver, self.s.now(), actor.id, channel, evidence_hash))
            job = self._set(c, job)
            job = self._reeval_x(c, job_id)
            self._log(actor, "job.approve_recorded", job, detail={"approver": approver, "channel": channel,
                                                                   "spec_hash": job["spec_hash"][:12], "evidence": evidence_hash[:12]})
            return {"revision": job["revision"], "state": job["state"], "channel": channel, "approver": approver}

    # ------------------------------------------------------------------ master-worker intake (NBiS)
    def intake_master(self, master_job_id, project, title, prompt_hash, mode, test_kind="", requested_via="",
                      submitted_by="", runner=""):
        """A job submitted to the master worker for a fronted project. Called only from the service's
        peer-credential-checked intake path (the master worker's own uid). mode: queue | shadow.
        In shadow mode the job is recorded but never dispatched (the old direct path runs it)."""
        if project not in self.cfg.intake_projects:
            raise PermissionDenied(f"project {project} is not fronted by the queue")
        if mode not in ("queue", "shadow"):
            raise ValidationError("mode must be queue or shadow")
        if test_kind not in ("", "e2e", "simulate_limit"):
            raise ValidationError("bad test_kind")
        clean_text(master_job_id, "master_job_id", 64); clean_text(requested_via or "", "requested_via", 64)
        title = clean_text(title, "title", 200)
        if len(prompt_hash or "") != 64:
            raise ValidationError("prompt_hash must be a sha256 hex digest")
        with self.s.tx() as c:
            existing = self._job(c, master_job_id, must=False)
            spec_hash = sha(canon({"p": project, "m": "", "t": title, "h": prompt_hash}))
            if existing is not None:
                if existing["master_job_id"] == master_job_id and existing["spec_hash"] == spec_hash:
                    return {"job_id": master_job_id, "state": existing["state"], "created": False}
                raise ConflictError("job id already used for a different job")
            now = self.s.now()
            review = 1 if (test_kind == "e2e" or self.cfg.intake_requires_review) else 0
            approval = 1 if (test_kind == "e2e" or self.cfg.intake_requires_approval) else 0
            if mode == "shadow":
                review = approval = 0
            requested_by, module, assigned = INTAKE.id, "", None
            if submitted_by:
                # lead submission through the queue's own submit path (master worker relays it, peer-checked)
                sub = self.principals.get(submitted_by)
                if sub is None or sub["status"] != "active":
                    raise PermissionDenied("submitter is not an active principal")
                if not self._has(Actor(sub["id"], sub["kind"], "signed_event"), project, LEAD_ROLES):
                    raise PermissionDenied(f"{submitted_by} is not a project lead of {project}", "not_lead")
                requested_by = submitted_by
            if runner == "cursor":
                module, assigned = CURSOR_MODULE, "cursor"
            elif runner == "perplexity":
                pass  # 2026-12-24: Perplexity jobs stay on the project worker scope; the Codex adapter releases the held master job, which runs runner=perplexity
            elif runner not in ("", "codex"):
                raise ValidationError("runner must be codex, cursor or perplexity")
            c.execute(
                "INSERT INTO jobs(id,project,module,title,prompt_hash,spec_ref,spec_hash,state,requires_approval,requires_review,"
                "requested_by,assigned_worker,max_attempts,created_at,updated_at,master_job_id,dispatch_mode,test_kind,lock_key) "
                "VALUES(?,?,?,?,?,?,?, 'pending',?,?,?,?,?,?,?,?,?,?,?)",
                (master_job_id, project, module, title, prompt_hash, "master:" + master_job_id, spec_hash, approval, review,
                 requested_by, assigned, self.cfg.max_attempts, now, now, master_job_id, mode, test_kind, "workspace:" + project))
            job = self._reeval_x(c, master_job_id)
            if mode == "shadow":
                job = self._set(c, job, block_reason="shadow_mode")
            self._log(INTAKE, "job.intake", job, detail={"mode": mode, "via": requested_via or "", "approval": bool(approval),
                                                          "review": bool(review), "test": test_kind, "state": job["state"],
                                                          "submitted_by": submitted_by or "", "runner": runner or "codex"})
            return {"job_id": master_job_id, "state": job["state"], "created": True, "mode": mode}

    def master_event(self, master_job_id, event, master_state=""):
        """Shadow mode bookkeeping from the master worker: started / finished(state)."""
        with self.s.tx() as c:
            job = self._job(c, master_job_id, must=False)
            if job is None or job["dispatch_mode"] != "shadow" or job["state"] in TERMINAL:
                return {"job_id": master_job_id, "ignored": True}
            now = self.s.now()
            if event == "started":
                job = self._set(c, job, state="running", started_at=now, last_heartbeat=now, last_worker="codex",
                                last_activity="running on the direct path (shadow)")
            elif event == "finished":
                st = {"succeeded": "succeeded", "cancelled": "cancelled"}.get(master_state, "failed")
                job = self._set(c, job, state=st, finished_at=now, result_status=master_state[:20],
                                last_activity=f"direct path finished: {master_state[:20]}")
            else:
                raise ValidationError("bad master event")
            self._log(INTAKE, "job.shadow_" + event, job, detail={"master_state": master_state[:20]})
            return {"job_id": master_job_id, "state": job["state"]}

    def job_view(self, actor, job_id):
        """Non-secret job fields for a principal that has a role in the job's project (or admin)."""
        job = self.s.one("SELECT * FROM jobs WHERE id=?", (job_id,))
        if job is None:
            raise ValidationError(f"unknown job {job_id}", "unknown_job")
        roles = LEAD_ROLES + ("supervisor", "worker", "backup", "reviewer", "security")
        if actor.kind != "admin" and not any(self.roles.is_bound(actor.id, r, job["project"], job["module"], job["last_worker"]) for r in roles):
            raise PermissionDenied("no role in this project")
        lease = self.s.one("SELECT holder, epoch, status, acked_at FROM leases WHERE job_id=? AND status='active'", (job_id,))
        keys = ("id", "project", "module", "title", "state", "block_reason", "revision", "attempts", "max_attempts", "handoffs",
                "last_worker", "assigned_worker", "requires_approval", "requires_review", "result_status", "result_hash",
                "master_job_id", "dispatch_mode", "test_kind", "lease_epoch", "last_activity")
        out = {k: job[k] for k in keys}
        out["lease"] = dict(lease) if lease else None
        return out

    # ------------------------------------------------------------------ dispatch
    def explain(self, job_id):
        """Why a job is or is not dispatchable right now (read-only; also feeds the progress view)."""
        with self.s.tx() as c:
            job = self._job(c, job_id)
            return self._block_reasons(c, job)

    def _block_reasons(self, c, job):
        now = self.s.now()
        r = []
        if job["state"] != "ready":
            r.append(f"state:{job['state']}")
        if job["dispatch_mode"] == "shadow":
            r.append("shadow_mode")
        st = self._scope_state(c, job["project"])
        if st != "running":
            r.append(f"queue_{st}")
        if job["not_before"] > now:
            r.append("backoff")
        for d in c.execute("SELECT j.id, j.state FROM job_deps d JOIN jobs j ON j.id=d.depends_on WHERE d.job_id=?", (job["id"],)):
            if d["state"] != "succeeded":
                r.append(f"dep:{d['id']}:{d['state']}")
        if job["requires_approval"] and not self._valid_approval(c, job):
            r.append("approval_missing")
        if job["attempts"] >= job["max_attempts"]:
            r.append("attempts_exhausted")
        if job["lock_key"]:
            busy = c.execute("SELECT COUNT(*) n FROM jobs WHERE lock_key=? AND state IN ('dispatched','running') AND id<>?",
                             (job["lock_key"], job["id"])).fetchone()["n"]
            if busy:
                r.append("lock_busy")
        active = c.execute("SELECT COUNT(*) n FROM jobs WHERE project=? AND state IN ('dispatched','running') AND id<>?",
                           (job["project"], job["id"])).fetchone()["n"]
        if active >= self.cfg.project_max_running:
            r.append("project_busy")
        if self._active_lease(c, job["id"]) is not None:
            r.append("lease_held")
        return r

    def dispatch(self):
        """Auto-dispatch everything that is eligible. Call after any state change and on timer
        wakeups (see next_deadline); it does not poll."""
        out = []
        with self.s.tx() as c:
            ids = [r["id"] for r in c.execute("SELECT id FROM jobs WHERE state='ready' ORDER BY priority DESC, created_at, id")]
            for jid in ids:
                res = self._try_dispatch_x(c, jid)
                if res:
                    out.append(res)
        return out

    def _try_dispatch_x(self, c, job_id):
        job = self._job(c, job_id)
        if self._block_reasons(c, job):
            return None
        now = self.s.now()
        excluded = set(json.loads(job["excluded"]))
        cands = self.roles.candidates(job["project"], job["module"], job["assigned_worker"], now, excluded)
        if not cands:
            # Nobody is left because they missed a wake, and nobody else is due back at a known time:
            # 'ready' would never end, so block it (visible, escalated, and requeue() clears 'excluded').
            if (excluded and self.roles.candidates(job["project"], job["module"], job["assigned_worker"], now)
                    and not self.roles.candidates(job["project"], job["module"], job["assigned_worker"], float("inf"), excluded)):
                job = self._set(c, job, state="blocked", block_reason="no_worker", blocked_since=now)
                self._log(SYSTEM, "job.blocked", job, reason="every available worker is excluded after a missed wake", detail={"tried": sorted(excluded)})
                self._escalate_x(c, job, "no_worker")
                return None
            if job["block_reason"] != "no_available_worker":
                self._set(c, job, block_reason="no_available_worker", blocked_since=now)
            return None
        holder, binding_ref = cands[0]
        epoch = job["lease_epoch"] + 1
        lease_id = c.execute(
            "INSERT INTO leases(job_id,holder,epoch,status,issued_at,ack_deadline,expires_at,binding_ref) VALUES(?,?,?, 'active',?,?,?,?)",
            (job["id"], holder, epoch, now, now + self.cfg.ack_timeout, now + self.cfg.ack_timeout, binding_ref)).lastrowid
        d_id = c.execute(
            "INSERT INTO deliveries(job_id,lease_id,epoch,recipient,kind,binding_ref,dedupe_key,state,created_at,ack_deadline) "
            "VALUES(?,?,?,?, 'dispatch',?,?, 'pending',?,?)",
            (job["id"], lease_id, epoch, holder, binding_ref, f"dispatch:{job['id']}:{epoch}:{holder}", now,
             now + self.cfg.ack_timeout)).lastrowid
        job = self._set(c, job, state="dispatched", lease_epoch=epoch, block_reason="", blocked_since=None)
        self._log(SYSTEM, "job.dispatch", job, detail={"to": holder, "binding": binding_ref, "epoch": epoch, "delivery": d_id})
        return {"job_id": job["id"], "recipient": holder, "delivery_id": d_id, "epoch": epoch, "binding": binding_ref}

    # ------------------------------------------------------------------ worker side
    def inbox(self, actor):
        """Content-free list of what is waiting for this actor (used by the hourly fallback)."""
        rows = self.s.all(
            "SELECT d.id delivery_id, d.job_id, d.kind, d.state, d.epoch, d.ack_deadline FROM deliveries d "
            "WHERE d.recipient=? AND d.state IN ('pending','sent','failed') ORDER BY d.id", (actor.id,))
        out = []
        for r in rows:
            if r["kind"] == "dispatch":
                lease = self.s.one("SELECT 1 FROM leases WHERE job_id=? AND epoch=? AND status='active'", (r["job_id"], r["epoch"]))
                if lease is None:
                    continue
            out.append(dict(r))
        return out

    def ack(self, actor, delivery_id):
        with self.s.tx() as c:
            d = c.execute("SELECT * FROM deliveries WHERE id=?", (delivery_id,)).fetchone()
            if d is None:
                raise ValidationError("unknown delivery")
            if d["recipient"] != actor.id:
                raise PermissionDenied("this delivery was addressed to someone else", "impersonation")
            now = self.s.now()
            if d["kind"] in ("escalation", "review"):
                if d["state"] in ("pending", "sent", "failed"):
                    c.execute("UPDATE deliveries SET state='acked', acked_at=? WHERE id=?", (now, delivery_id))
                    self._log(actor, "delivery.ack_escalation", target=f"delivery:{delivery_id}")
                return {"job_id": d["job_id"], "kind": d["kind"]}
            job = self._job(c, d["job_id"])
            lease = c.execute("SELECT * FROM leases WHERE id=?", (d["lease_id"],)).fetchone()
            if d["state"] == "acked" and lease["status"] == "active":   # idempotent re-ack, same holder
                return self._ack_response(job, lease)
            if lease["status"] != "active" or job["lease_epoch"] != lease["epoch"]:
                raise LeaseError("lease no longer valid", "stale_lease")
            if now > lease["ack_deadline"]:
                raise LeaseError("ack window elapsed", "ack_timeout")
            p = self.principals.get(actor.id)
            if p is None or p["status"] != "active":
                raise PermissionDenied("principal not active")
            if not (self.roles.is_bound(actor.id, "worker", job["project"], job["module"])
                    or self.roles.is_bound(actor.id, "backup", job["project"], job["module"])):
                raise PermissionDenied("no longer bound as worker or backup for this scope", "binding_changed")
            attempt = job["attempts"] + 1
            c.execute("UPDATE leases SET acked_at=?, expires_at=?, attempt=? WHERE id=?",
                      (now, now + self.cfg.lease_ttl, attempt, lease["id"]))
            c.execute("UPDATE deliveries SET state='acked', acked_at=? WHERE id=?", (now, delivery_id))
            job = self._set(c, job, state="running", attempts=attempt, failovers=0, excluded="[]",
                            started_at=job["started_at"] or now, last_heartbeat=now, last_worker=actor.id,
                            last_activity="acknowledged")
            self._log(actor, "job.ack", job, detail={"attempt": attempt, "epoch": lease["epoch"]})
            lease = c.execute("SELECT * FROM leases WHERE id=?", (lease["id"],)).fetchone()
            return self._ack_response(job, lease)

    def _ack_response(self, job, lease):
        return {"job_id": job["id"], "epoch": lease["epoch"], "attempt": lease["attempt"],
                "lease_token": self._token(job["id"], lease["epoch"], lease["holder"]),
                "lease_expires_at": lease["expires_at"], "revision": job["revision"]}

    def _verify_lease(self, c, actor, job, epoch, token):
        lease = self._active_lease(c, job["id"])
        if lease is None:
            raise LeaseError("no active lease", "no_active_lease")
        if lease["epoch"] != epoch or job["lease_epoch"] != epoch:
            raise LeaseError("stale lease epoch", "stale_epoch")
        if lease["holder"] != actor.id:
            raise PermissionDenied("lease is held by someone else", "impersonation")
        if not hmac.compare_digest(self._token(job["id"], epoch, actor.id), token):
            raise LeaseError("bad lease token", "bad_token")
        if lease["acked_at"] is None:
            raise LeaseError("lease not acknowledged yet", "not_acked")
        if self.s.now() > lease["expires_at"]:
            raise LeaseError("lease expired", "lease_expired")
        return lease

    def heartbeat(self, actor, job_id, epoch, lease_token, activity=""):
        with self.s.tx() as c:
            job = self._job(c, job_id)
            lease = self._verify_lease(c, actor, job, epoch, lease_token)
            now = self.s.now()
            c.execute("UPDATE leases SET expires_at=? WHERE id=?", (now + self.cfg.lease_ttl, lease["id"]))
            act = clean_text(activity or "", "activity", 120)
            c.execute("UPDATE jobs SET last_heartbeat=?, last_activity=? WHERE id=?", (now, act or job["last_activity"], job_id))
            return {"lease_expires_at": now + self.cfg.lease_ttl, "control": "continue"}

    def complete(self, actor, job_id, epoch, lease_token, completion_key, status, result_hash,
                 artifact_ref="", summary="", retryable=False):
        """Idempotent completion. Same (job, completion_key) with the same result returns the
        recorded outcome without changing anything; a different result for it is a conflict."""
        if status not in ("ok", "failed"):
            raise ValidationError("status must be ok or failed")
        clean_text(artifact_ref or "", "artifact_ref", 200); clean_text(summary or "", "summary", 400)
        with self.s.tx() as c:
            job = self._job(c, job_id)
            prior = c.execute("SELECT * FROM completions WHERE job_id=? AND completion_key=?", (job_id, completion_key)).fetchone()
            if prior is not None:
                if prior["actor"] != actor.id:
                    raise PermissionDenied("completion was recorded by someone else", "impersonation")
                if prior["result_hash"] == result_hash and prior["result_status"] == status:
                    return {"job_id": job_id, "state": job["state"], "revision": job["revision"], "duplicate": True}
                raise ConflictError("a different result was already recorded for this completion_key", "conflicting_completion")
            lease = self._verify_lease(c, actor, job, epoch, lease_token)
            other = c.execute("SELECT 1 FROM completions WHERE job_id=? AND epoch=?", (job_id, lease["epoch"])).fetchone()
            if other:
                raise ConflictError("this lease already has a recorded completion", "conflicting_completion")
            now = self.s.now()
            c.execute("INSERT INTO completions(job_id,epoch,completion_key,result_status,result_hash,actor,created_at) VALUES(?,?,?,?,?,?,?)",
                      (job_id, lease["epoch"], completion_key, status, result_hash, actor.id, now))
            self._end_lease(c, job_id, "released", f"completed:{status}")
            common = dict(last_worker=actor.id, result_status=status, result_hash=result_hash,
                          artifact_ref=artifact_ref or None, last_heartbeat=now, last_activity=(summary or "")[:120])
            if status == "ok":
                new_state = "awaiting_review" if job["requires_review"] else "succeeded"
                job = self._set(c, job, state=new_state, finished_at=now if new_state == "succeeded" else None, **common)
                self._log(actor, "job.complete", job, detail={"result": result_hash[:12], "state": new_state})
                if new_state == "succeeded":
                    self._finish_dependents_x(c, job_id, SYSTEM)
                else:
                    self._review_notice_x(c, job)
            else:
                if retryable and job["attempts"] < job["max_attempts"]:
                    job = self._set(c, job, state="ready", not_before=now + self._backoff(job["attempts"]), **common)
                    self._log(actor, "job.retry_scheduled", job, reason="worker reported retryable failure",
                              detail={"attempt": job["attempts"], "not_before": job["not_before"]})
                else:
                    job = self._set(c, job, state="failed", finished_at=now,
                                    block_reason="attempts_exhausted" if retryable else "", **common)
                    self._log(actor, "job.failed", job, detail={"attempts": job["attempts"]})
                    self._cascade_block_x(c, job_id, SYSTEM)
            return {"job_id": job_id, "state": job["state"], "revision": job["revision"], "duplicate": False}

    def report_limit(self, actor, job_id, epoch, lease_token, retry_at=None, note_hash=None):
        """Worker hit its plan/usage limit: attempt is refunded, worker marked limited, and the job
        is handed to a pre-bound backup automatically (hybrid policy), else it is blocked."""
        with self.s.tx() as c:
            job = self._job(c, job_id)
            self._verify_lease(c, actor, job, epoch, lease_token)
            now = self.s.now()
            until = retry_at if retry_at and retry_at > now else now + self.cfg.limit_default_backoff
            c.execute("UPDATE principals SET availability='limited', avail_until=? WHERE id=?", (until, actor.id))
            self._end_lease(c, job_id, "released", "plan_limit")
            job = self._set(c, job, attempts=max(0, job["attempts"] - 1), last_activity="worker hit limit")
            self._log(actor, "job.limit", job, detail={"until": until, "note": (note_hash or "")[:12]})
            return self._after_limit_x(c, job, actor.id)

    def _after_limit_x(self, c, job, holder):
        now = self.s.now()
        cands = self.roles.candidates(job["project"], job["module"], None, now, exclude={holder})
        if cands and job["handoffs"] < self.cfg.max_handoffs:
            to, ref = cands[0]
            job = self._set(c, job, state="ready", assigned_worker=to, handoffs=job["handoffs"] + 1,
                            block_reason="", blocked_since=None)
            self._log(SYSTEM, "job.auto_handoff", job, reason="plan limit",
                      detail={"from": holder, "to": to, "binding": ref})
            return {"job_id": job["id"], "state": "ready", "handed_to": to}
        job = self._set(c, job, state="blocked", block_reason="limit", blocked_since=now)
        self._log(SYSTEM, "job.blocked", job, reason="limit and no backup available")
        return {"job_id": job["id"], "state": "blocked", "handed_to": None}

    # ------------------------------------------------------------------ manual handoff, review
    def handoff(self, actor, job_id, expected_revision, to, reason="", note_hash=None):
        """Atomic: lease revoked (epoch moves on), open wake superseded, job re-targeted and ready,
        counters and audit updated in one transaction. The old holder's later events are refused."""
        clean_text(reason or "", "reason", 200)
        with self.s.tx() as c:
            job = self._job(c, job_id)
            lease = self._active_lease(c, job_id)
            is_holder = lease is not None and lease["holder"] == actor.id
            if not (is_holder or self._has(actor, job["project"], (LEAD_ROLES + ("supervisor",)))):
                raise PermissionDenied("only the holder, lead, supervisor or administrator can hand off")
            self._check_rev(job, expected_revision)
            if job["state"] in TERMINAL or job["state"] in ("awaiting_approval", "awaiting_review", "quarantined"):
                raise InvalidTransition(f"cannot hand off a job in state {job['state']}")
            if job["handoffs"] >= self.cfg.max_handoffs and actor.kind != "admin":
                raise PermissionDenied("handoff limit reached; the administrator must decide", "handoff_limit")
            tp = self.principals.get(to)
            if tp is None or tp["status"] != "active":
                raise ValidationError("target principal missing or inactive")
            if not (self.roles.is_bound(to, "worker", job["project"], job["module"])
                    or self.roles.is_bound(to, "backup", job["project"], job["module"])):
                raise PermissionDenied("target is not bound as worker or backup here", "target_not_bound")
            refund = 1 if job["state"] == "running" else 0
            self._end_lease(c, job_id, "revoked", "handoff")
            job = self._set(c, job, state="ready", assigned_worker=to, handoffs=job["handoffs"] + 1,
                            attempts=max(0, job["attempts"] - refund), excluded="[]", failovers=0,
                            block_reason="", blocked_since=None, paused_from=None)
            self._log(actor, "job.handoff", job, reason=reason,
                      detail={"from": lease["holder"] if lease else job["last_worker"], "to": to, "note": (note_hash or "")[:12]})
            return {"revision": job["revision"], "state": job["state"]}

    def submit_review(self, actor, job_id, expected_revision, verdict, note_hash=None):
        if verdict not in ("approve", "changes_requested"):
            raise ValidationError("verdict must be approve or changes_requested")
        with self.s.tx() as c:
            job = self._job(c, job_id)
            worker = job["last_worker"]
            if actor.kind != "bot" and actor.kind != "admin":
                raise PermissionDenied("not a reviewer")
            is_rev = actor.kind == "admin" or self.roles.is_bound(actor.id, "reviewer", job["project"], job["module"], worker)
            if not is_rev:
                raise PermissionDenied("not the reviewer for this work")
            if actor.id == worker:
                raise PermissionDenied("a worker cannot review their own work", "self_review")
            self._check_rev(job, expected_revision)
            if job["state"] != "awaiting_review":
                raise InvalidTransition("job is not awaiting review")
            now = self.s.now()
            if verdict == "approve":
                job = self._set(c, job, state="succeeded", finished_at=now)
                self._log(actor, "review.approve", job, detail={"note": (note_hash or "")[:12]})
                self._finish_dependents_x(c, job_id, SYSTEM)
            else:
                rounds = job["review_rounds"] + 1
                if rounds > self.cfg.max_review_rounds:
                    job = self._set(c, job, state="blocked", block_reason="review_rounds_exhausted", review_rounds=rounds, blocked_since=now)
                    self._log(actor, "review.changes_requested", job, reason="round limit reached")
                else:
                    job = self._set(c, job, state="ready", review_rounds=rounds, assigned_worker=worker,
                                    attempts=max(0, job["attempts"] - 1))
                    self._log(actor, "review.changes_requested", job, detail={"round": rounds})
            return {"revision": job["revision"], "state": job["state"]}

    # ------------------------------------------------------------------ pause / stop / cancel / quarantine / requeue
    def _halt_job_x(self, c, job, new_state, actor, action, reason, block_reason=""):
        self._end_lease(c, job["id"], "revoked", action)
        paused_from = job["paused_from"]
        if new_state == "paused":
            paused_from = job["state"]
        elif new_state == "quarantined":     # a paused job goes back to paused, and still knows what it was before
            paused_from = f"paused:{paused_from or ''}" if job["state"] == "paused" else job["state"]
        fields = dict(state=new_state, paused_from=paused_from, block_reason=block_reason)
        if new_state in TERMINAL:
            fields["finished_at"] = self.s.now()
        job = self._set(c, job, **fields)
        self._log(actor, action, job, reason=reason)
        return job

    def _restore_x(self, c, job):
        """Undo a pause or quarantine. Finished work goes back to its reviewer; the rest is re-evaluated."""
        was = job["paused_from"] or ""
        if was.startswith("paused:"):
            return self._set(c, job, state="paused", block_reason="", paused_from=was[len("paused:"):] or None)
        if was == "awaiting_review":
            return self._set(c, job, state="awaiting_review", block_reason="", paused_from=None)
        self._set(c, job, state="pending", block_reason="", paused_from=None)
        return self._reeval_x(c, job["id"])

    def pause_job(self, actor, job_id, expected_revision, reason=""):
        with self.s.tx() as c:
            job = self._job(c, job_id)
            self._require(actor, job, (LEAD_ROLES + ("supervisor",)), "pause job")
            self._check_rev(job, expected_revision)
            if job["state"] in TERMINAL or job["state"] in ("paused", "quarantined"):
                raise InvalidTransition(f"cannot pause a job in state {job['state']}")
            job = self._halt_job_x(c, job, "paused", actor, "job.pause", reason)
            return {"revision": job["revision"], "state": job["state"]}

    def resume_job(self, actor, job_id, expected_revision):
        with self.s.tx() as c:
            job = self._job(c, job_id)
            self._require(actor, job, (LEAD_ROLES + ("supervisor",)), "resume job")
            self._check_rev(job, expected_revision)
            if job["state"] != "paused":
                raise InvalidTransition("job is not paused")
            job = self._restore_x(c, job)
            self._log(actor, "job.resume", job, detail={"state": job["state"]})
            return {"revision": job["revision"], "state": job["state"]}

    def cancel(self, actor, job_id, expected_revision, reason=""):
        with self.s.tx() as c:
            job = self._job(c, job_id)
            self._require(actor, job, (LEAD_ROLES + ("supervisor",)), "cancel job")
            self._check_rev(job, expected_revision)
            if job["state"] in TERMINAL:
                raise InvalidTransition("job already finished")
            job = self._halt_job_x(c, job, "cancelled", actor, "job.cancel", reason)
            self._cascade_block_x(c, job_id, SYSTEM)
            return {"revision": job["revision"], "state": job["state"]}

    def quarantine(self, actor, job_id, expected_revision, reason=""):
        with self.s.tx() as c:
            job = self._job(c, job_id)
            self._require(actor, job, ("security",), "quarantine job")
            self._check_rev(job, expected_revision)
            if job["state"] in TERMINAL or job["state"] == "quarantined":
                raise InvalidTransition(f"cannot quarantine a job in state {job['state']}")
            job = self._halt_job_x(c, job, "quarantined", actor, "job.quarantine", reason, block_reason="quarantine")
            return {"revision": job["revision"], "state": job["state"]}

    def release_quarantine(self, actor, job_id, expected_revision, reason=""):
        with self.s.tx() as c:
            job = self._job(c, job_id)
            if actor.kind != "admin":
                raise PermissionDenied("only the administrator can release a quarantine")
            self._check_rev(job, expected_revision)
            if job["state"] != "quarantined":
                raise InvalidTransition("job is not quarantined")
            job = self._restore_x(c, job)
            self._log(actor, "job.release_quarantine", job, reason=reason)
            return {"revision": job["revision"], "state": job["state"]}

    def requeue(self, actor, job_id, expected_revision, reason=""):
        """Bounded revival of failed / cancelled / stopped / blocked work. Non-admins get max_requeues."""
        with self.s.tx() as c:
            job = self._job(c, job_id)
            self._require(actor, job, (LEAD_ROLES + ("supervisor",)), "requeue job")
            self._check_rev(job, expected_revision)
            if job["state"] not in ("failed", "cancelled", "stopped", "blocked"):
                raise InvalidTransition(f"cannot requeue a job in state {job['state']}")
            if actor.kind != "admin" and job["requeues"] >= self.cfg.max_requeues:
                raise PermissionDenied("requeue limit reached; the administrator must decide", "requeue_limit")
            job = self._set(c, job, state="pending", block_reason="", blocked_since=None, attempts=0, failovers=0,
                            excluded="[]", not_before=0, requeues=job["requeues"] + 1, finished_at=None)
            job = self._reeval_x(c, job_id)
            self._unblock_dependents_x(c, job_id, SYSTEM)
            self._log(actor, "job.requeue", job, reason=reason, detail={"state": job["state"]})
            return {"revision": job["revision"], "state": job["state"]}

    # queue-level controls
    def _control(self, c, kind, value):
        r = c.execute("SELECT * FROM controls WHERE scope_kind=? AND scope_value=?", (kind, value)).fetchone()
        return r

    def _set_control(self, actor, scope, value, expected_version, new_state, action, reason=""):
        value = value or ""
        if scope not in ("global", "project") or (scope == "global") != (value == ""):
            raise ValidationError("scope must be global (no value) or project (with a value)")
        with self.s.tx() as c:
            cur = self._control(c, scope, value)
            have = cur["version"] if cur else 0
            state = cur["state"] if cur else "running"
            if expected_version != have:
                raise ConflictError(f"control is at version {have}, caller expected {expected_version}")
            if new_state == "stopped":
                if actor.kind != "admin":
                    raise PermissionDenied("only the administrator can stop")
            elif new_state == "running" and state == "stopped":
                if actor.kind != "admin":
                    raise PermissionDenied("only the administrator can resume after a stop")
            elif scope == "global":
                if actor.kind != "admin":
                    raise PermissionDenied("only the administrator can pause or resume globally")
            else:
                self._require(actor, value, (LEAD_ROLES + ("supervisor",)), action)
            if new_state == state:
                raise InvalidTransition(f"already {state}")
            c.execute("INSERT INTO controls(scope_kind,scope_value,state,version,updated_by,updated_at) VALUES(?,?,?,?,?,?) "
                      "ON CONFLICT(scope_kind,scope_value) DO UPDATE SET state=excluded.state, version=excluded.version, "
                      "updated_by=excluded.updated_by, updated_at=excluded.updated_at",
                      (scope, value, new_state, have + 1, actor.id, self.s.now()))
            stopped = 0
            if new_state == "stopped":
                q = "SELECT * FROM jobs WHERE state NOT IN ('succeeded','failed','cancelled','stopped')"
                a = ()
                if scope == "project":
                    q += " AND project=?"; a = (value,)
                for j in c.execute(q, a).fetchall():
                    self._halt_job_x(c, j, "stopped", actor, "job.stop", reason)
                    stopped += 1
            self.s.audit.add(actor.id, action, target=f"{scope}:{value}", reason=reason,
                             detail={"version": have + 1, "stopped_jobs": stopped},
                             actor_kind=actor.kind, identity_source=actor.identity_source)
            return {"version": have + 1, "state": new_state, "stopped_jobs": stopped}

    def pause_queue(self, actor, scope, value, expected_version, reason=""):
        return self._set_control(actor, scope, value, expected_version, "paused", "queue.pause", reason)

    def resume_queue(self, actor, scope, value, expected_version, reason=""):
        return self._set_control(actor, scope, value, expected_version, "running", "queue.resume", reason)

    def stop_queue(self, actor, scope, value, expected_version, reason=""):
        return self._set_control(actor, scope, value, expected_version, "stopped", "queue.stop", reason)

    # ------------------------------------------------------------------ hooks
    def _on_binding_change(self, c, project, role, old, new):
        """Role slot moved: undelivered dispatches to the old holder are re-resolved (atomic with the
        binding swap). Work the old holder already acknowledged keeps running."""
        if role not in ("worker", "backup"):
            return
        rows = c.execute("SELECT j.id FROM jobs j JOIN leases l ON l.job_id=j.id AND l.status='active' "
                         "WHERE j.project=? AND j.state='dispatched' AND l.holder=?", (project, old)).fetchall()
        for r in rows:
            job = self._job(c, r["id"])
            self._end_lease(c, job["id"], "revoked", "binding_change")
            job = self._set(c, job, state="ready")
            self._log(SYSTEM, "job.redispatch", job, reason="role binding changed",
                      detail={"role": role, "from": old, "to": new})

    def _on_principal_revoked(self, c, pid, reason):
        rows = c.execute("SELECT j.id FROM jobs j JOIN leases l ON l.job_id=j.id AND l.status='active' WHERE l.holder=?", (pid,)).fetchall()
        for r in rows:
            job = self._job(c, r["id"])
            self._end_lease(c, job["id"], "revoked", reason)
            refund = 1 if job["state"] == "running" else 0
            job = self._set(c, job, state="ready", attempts=max(0, job["attempts"] - refund),
                            excluded=json.dumps(sorted(set(json.loads(job["excluded"])) | {pid})))
            self._log(SYSTEM, "job.lease_revoked", job, reason=reason, detail={"holder": pid})

    # ------------------------------------------------------------------ timers, failover, fallback
    def next_deadline(self):
        """Earliest time something needs attention. A runtime arms ONE timer for this and calls
        sweep()+dispatch() when it fires (no polling loop)."""
        now = self.s.now()
        cands = []
        for r in self.s.all("SELECT l.ack_deadline a, l.expires_at e, l.acked_at k FROM leases l WHERE l.status='active'"):
            cands.append(r["e"] if r["k"] else r["a"])
        for r in self.s.all("SELECT not_before FROM jobs WHERE state='ready' AND not_before>?", (now,)):
            cands.append(r["not_before"])
        for r in self.s.all("SELECT avail_until FROM principals WHERE availability<>'available' AND avail_until IS NOT NULL"):
            cands.append(r["avail_until"])
        for r in self.s.all("SELECT blocked_since FROM jobs WHERE state='ready' AND block_reason='no_available_worker' AND blocked_since IS NOT NULL"):
            due = r["blocked_since"] + self.cfg.no_worker_escalate_after
            if due <= self._swept_at:       # already escalated: next is the following interval (see _escalate_x)
                due = (self._swept_at // self.cfg.escalation_interval + 1) * self.cfg.escalation_interval
            cands.append(due)
        return min(cands) if cands else None

    def sweep(self):
        now = self.s.now()
        res = {"ack_timeouts": 0, "lease_expiries": 0, "unblocked": 0, "escalations": 0}
        with self.s.tx() as c:
            for p in c.execute("SELECT id FROM principals WHERE availability<>'available' AND avail_until<=?", (now,)).fetchall():
                c.execute("UPDATE principals SET availability='available', avail_until=NULL WHERE id=?", (p["id"],))
                self._log(SYSTEM, "principal.availability", target=p["id"], reason="limit window over",
                          detail={"availability": "available", "until": None})
            rows = c.execute("SELECT j.id FROM jobs j JOIN leases l ON l.job_id=j.id AND l.status='active' "
                             "WHERE j.state='dispatched' AND l.ack_deadline<=?", (now,)).fetchall()
            for r in rows:
                job = self._job(c, r["id"])
                lease = self._end_lease(c, job["id"], "expired", "ack_timeout", delivery_state="timeout")
                excl = sorted(set(json.loads(job["excluded"])) | {lease["holder"]})
                fo = job["failovers"] + 1
                res["ack_timeouts"] += 1
                if fo > self.cfg.max_failovers:
                    job = self._set(c, job, state="blocked", block_reason="no_worker", failovers=fo, excluded=json.dumps(excl), blocked_since=now)
                    self._log(SYSTEM, "job.blocked", job, reason="no worker acknowledged; failover exhausted", detail={"tried": excl})
                    res["escalations"] += self._escalate_x(c, job, "no_worker")
                else:
                    job = self._set(c, job, state="ready", failovers=fo, excluded=json.dumps(excl))
                    self._log(SYSTEM, "job.failover", job, reason="wake not acknowledged in time",
                              detail={"timed_out": lease["holder"], "failover": fo})
            rows = c.execute("SELECT j.id FROM jobs j JOIN leases l ON l.job_id=j.id AND l.status='active' "
                             "WHERE j.state='running' AND l.expires_at<=?", (now,)).fetchall()
            for r in rows:
                job = self._job(c, r["id"])
                lease = self._end_lease(c, job["id"], "expired", "heartbeat_timeout", delivery_state="superseded")
                res["lease_expiries"] += 1
                if job["attempts"] >= job["max_attempts"]:
                    job = self._set(c, job, state="failed", finished_at=now, block_reason="heartbeat_timeout")
                    self._log(SYSTEM, "job.failed", job, reason="lease expired, attempts exhausted")
                    self._cascade_block_x(c, job["id"], SYSTEM)
                else:
                    job = self._set(c, job, state="ready", not_before=now + self._backoff(job["attempts"]))
                    self._log(SYSTEM, "job.retry_scheduled", job, reason="lease expired (no heartbeat)",
                              detail={"attempt": job["attempts"], "not_before": job["not_before"]})
            for j in c.execute("SELECT * FROM jobs WHERE state='blocked' AND block_reason='limit'").fetchall():
                if self.roles.candidates(j["project"], j["module"], j["last_worker"], now):
                    j2 = self._set(c, j, state="ready", block_reason="", blocked_since=None)
                    self._log(SYSTEM, "job.unblocked", j2, reason="limited worker available again")
                    res["unblocked"] += 1
            for j in c.execute("SELECT * FROM jobs WHERE state='ready' AND block_reason='no_available_worker' AND blocked_since<=?",
                               (now - self.cfg.no_worker_escalate_after,)).fetchall():
                res["escalations"] += self._escalate_x(c, j, "no_available_worker")
        self._swept_at = now
        return res

    def _review_notice_x(self, c, job):
        """Content-free review wake to the bound reviewer of this work (never the worker itself)."""
        b = self.roles.resolve("reviewer", job["project"], job["module"], job["last_worker"])
        if not b or b["principal_id"] == job["last_worker"]:
            return 0
        key = f"review:{job['id']}:{job['lease_epoch']}:{job['review_rounds']}:{b['principal_id']}"
        cur = c.execute("INSERT OR IGNORE INTO deliveries(job_id,epoch,recipient,kind,binding_ref,dedupe_key,state,created_at,detail) "
                        "VALUES(?,?,?, 'review',?,?, 'pending',?,?)",
                        (job["id"], job["lease_epoch"], b["principal_id"], f"{b['id']}@v{b['version']}", key, self.s.now(), "needs_review"))
        return cur.rowcount

    def _escalate_x(self, c, job, reason):
        """Wake-only notices to lead, supervisor and administrators. Authority is not transferred."""
        now = self.s.now()
        targets = []
        for role in (LEAD_ROLES + ("supervisor",)):
            b = self.roles.resolve(role, job["project"], job["module"])
            if b:
                targets.append(b["principal_id"])
        targets += [r["id"] for r in c.execute("SELECT id FROM principals WHERE kind='admin' AND status='active'")]
        bucket = int(now // self.cfg.escalation_interval)
        n = 0
        for t in dict.fromkeys(targets):
            key = f"esc:{job['id']}:{reason}:{t}:{bucket}"
            cur = c.execute("INSERT OR IGNORE INTO deliveries(job_id,epoch,recipient,kind,dedupe_key,state,created_at,detail) "
                            "VALUES(?,?,?, 'escalation',?, 'pending',?,?)", (job["id"], job["lease_epoch"], t, key, now, reason))
            if cur.rowcount:
                n += 1
        if n:
            self._log(SYSTEM, "job.escalate", job, reason=reason, detail={"notified": n})
        return n

    def fallback_digest(self):
        """Content-free list of everything that is waiting on someone, per principal. The hourly
        fallback (email / inbox routine) sends exactly this, so a lost wake never strands work."""
        now = self.s.now()
        out = defaultdict(list)
        for r in self.s.all("SELECT d.id, d.job_id, d.recipient, d.state, d.ack_deadline, d.kind FROM deliveries d "
                            "WHERE d.state IN ('pending','sent','failed')"):
            if r["kind"] == "dispatch":
                lease = self.s.one("SELECT 1 FROM leases WHERE job_id=? AND epoch=? AND status='active'", (r["job_id"], self.s.one("SELECT epoch FROM deliveries WHERE id=?", (r["id"],))["epoch"]))
                if lease is None:
                    continue
            out[r["recipient"]].append({"kind": "waiting_for_ack" if r["kind"] == "dispatch" else "escalation",
                                        "job_id": r["job_id"], "delivery_id": r["id"], "delivery_state": r["state"]})
        for j in self.s.all("SELECT * FROM jobs WHERE state IN ('blocked','awaiting_approval','awaiting_review','ready','running','quarantined')"):
            item = None
            if j["state"] == "blocked":
                item = {"kind": "blocked", "reason": j["block_reason"]}
                who = self._attention_targets(j, (LEAD_ROLES + ("supervisor",)))
            elif j["state"] == "awaiting_approval":
                item = {"kind": "needs_approval"}
                who = self._admins()
            elif j["state"] == "quarantined":
                item = {"kind": "quarantined"}
                who = self._admins()
            elif j["state"] == "awaiting_review":
                item = {"kind": "needs_review"}
                b = self.roles.resolve("reviewer", j["project"], j["module"], j["last_worker"])
                who = [b["principal_id"]] if b else self._attention_targets(j, (LEAD_ROLES + ("supervisor",)))
            elif j["state"] == "ready" and j["block_reason"] == "no_available_worker":
                item = {"kind": "no_available_worker"}
                who = self._attention_targets(j, (LEAD_ROLES + ("supervisor",)))
            elif j["state"] == "running" and j["last_heartbeat"] and now - j["last_heartbeat"] > self.cfg.stale_after:
                item = {"kind": "stale_heartbeat", "seconds": int(now - j["last_heartbeat"])}
                who = self._attention_targets(j, (LEAD_ROLES + ("supervisor",)))
            if item:
                for w in who:
                    out[w].append({**item, "job_id": j["id"], "project": j["project"]})
        return dict(out)

    def _admins(self):
        return [r["id"] for r in self.s.all("SELECT id FROM principals WHERE kind='admin' AND status='active'")]

    def _attention_targets(self, job, roles):
        t = []
        for role in roles:
            b = self.roles.resolve(role, job["project"], job["module"])
            if b:
                t.append(b["principal_id"])
        return list(dict.fromkeys(t + self._admins()))
