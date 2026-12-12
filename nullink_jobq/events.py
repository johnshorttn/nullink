import json

from .errors import (AuthError, ConflictError, InvalidTransition, LeaseError, OrchError, PermissionDenied,
                     ValidationError)
from .identity import validate_payload
from .util import canon, sha


class Router:
    """Authenticated event routing.

    handle(envelope):
      1. authenticate (known active sender, HMAC over the whole envelope, timestamp window);
      2. strict payload allow-list (unknown fields, secrets, oversize are refused);
      3. dedupe on (sender, event_id): same body -> the stored response is returned and nothing
         is applied twice; different body under the same id -> refused;
         replayed nonce -> refused; per-sender rate limit;
      4. run the handler in ONE transaction together with the event record;
      5. refusals are audited after rollback (who, what, why) without storing the payload.
    The sender identity is only ever taken from the verified envelope. No payload field can name
    an actor, so one bot cannot act "as" another.
    """

    RATE_LIMIT = 120      # events per sender per minute
    AUTH_AUDIT_PER_MIN = 60

    def __init__(self, store, auth, queue, roles, principals):
        self.s, self.auth, self.q, self.roles, self.principals = store, auth, queue, roles, principals
        self.after_commit = []          # e.g. queue.dispatch then wake.flush (event driven, no polling)
        self.dropped_auth_audits = 0
        self.handlers = self._handlers()

    def _handlers(self):
        q, r, p = self.q, self.roles, self.principals
        return {
            "inbox.list": lambda a, x: {"items": q.inbox(a)},
            "delivery.ack": lambda a, x: q.ack(a, x["delivery_id"]),
            "job.heartbeat": lambda a, x: q.heartbeat(a, x["job_id"], x["epoch"], x["lease_token"], x.get("activity", "")),
            "job.complete": lambda a, x: q.complete(a, x["job_id"], x["epoch"], x["lease_token"], x["completion_key"], x["status"],
                                                    x["result_hash"], x.get("artifact_ref", ""), x.get("summary", ""),
                                                    x.get("retryable", False)),
            "job.limit": lambda a, x: q.report_limit(a, x["job_id"], x["epoch"], x["lease_token"], x.get("retry_at"), x.get("note_hash")),
            "job.enqueue": lambda a, x: q.enqueue(a, x["job_id"], x["project"], x["title"], x["prompt_hash"], x.get("module", ""),
                                                  x.get("spec_ref", ""), tuple(x.get("deps", [])), x.get("requires_approval", False),
                                                  x.get("requires_review", False), x.get("assigned_worker"), x.get("priority", 0),
                                                  x.get("lock_key"), x.get("max_attempts")),
            "job.add_dep": lambda a, x: q.add_dep(a, x["job_id"], x["depends_on"], x["expected_revision"]),
            "job.update": lambda a, x: q.update(a, x["job_id"], x["expected_revision"], x.get("title"), x.get("prompt_hash"),
                                                x.get("priority"), x.get("assigned_worker")),
            "job.approve": lambda a, x: q.approve(a, x["job_id"], x["expected_revision"]),
            "job.cancel": lambda a, x: q.cancel(a, x["job_id"], x["expected_revision"], x["reason"]),
            "job.pause": lambda a, x: q.pause_job(a, x["job_id"], x["expected_revision"], x["reason"]),
            "job.resume": lambda a, x: q.resume_job(a, x["job_id"], x["expected_revision"]),
            "job.requeue": lambda a, x: q.requeue(a, x["job_id"], x["expected_revision"], x["reason"]),
            "job.handoff": lambda a, x: q.handoff(a, x["job_id"], x["expected_revision"], x["to"], x["reason"], x.get("note_hash")),
            "job.quarantine": lambda a, x: q.quarantine(a, x["job_id"], x["expected_revision"], x["reason"]),
            "job.release_quarantine": lambda a, x: q.release_quarantine(a, x["job_id"], x["expected_revision"], x["reason"]),
            "review.submit": lambda a, x: q.submit_review(a, x["job_id"], x["expected_revision"], x["verdict"], x.get("note_hash")),
            "queue.pause": lambda a, x: q.pause_queue(a, x["scope"], x.get("value", ""), x["expected_version"]),
            "queue.resume": lambda a, x: q.resume_queue(a, x["scope"], x.get("value", ""), x["expected_version"]),
            "queue.stop": lambda a, x: q.stop_queue(a, x["scope"], x.get("value", ""), x["expected_version"], x["reason"]),
            "role.bind": lambda a, x: r.bind(a, x["project"], x["scope_kind"], x.get("scope_value", ""), x["role"], x["principal"],
                                             x["expected_version"], x["reason"]),
            "role.revoke": lambda a, x: r.revoke(a, x["project"], x["scope_kind"], x.get("scope_value", ""), x["role"],
                                                 x["expected_version"], x["reason"]),
            "role.handoff": lambda a, x: r.handoff(a, x["project"], x["scope_kind"], x.get("scope_value", ""), x["role"],
                                                   x["from"], x["to"], x["expected_version"], x["reason"]),
            "principal.availability": lambda a, x: self._avail(a, x),
            "approval.record": lambda a, x: q.record_owner_approval(a, x["job_id"], x["expected_revision"], x["approver"],
                                                                    x["channel"], x["evidence_hash"]),
            "job.get": lambda a, x: q.job_view(a, x["job_id"]),
            "inbox.subscribe": lambda a, x: {"subscribed": a.id},
        }

    def _avail(self, a, x):
        self.principals.set_availability(a, x["principal"], x["availability"], x.get("until"))
        return {"principal": x["principal"], "availability": x["availability"]}

    # ------------------------------------------------------------------
    def handle(self, env):
        try:
            actor = self.auth.authenticate(env)
        except AuthError as e:
            self._audit_auth_failure(env, e)
            return {"ok": False, "error": e.code, "message": str(e)}
        sender, event_id, type_ = actor.id, env["event_id"], env["type"]
        job_id = env["payload"].get("job_id") if isinstance(env.get("payload"), dict) and isinstance(env["payload"].get("job_id"), str) else None
        try:
            payload = validate_payload(type_, env["payload"])
        except ValidationError as e:
            return self._reject(env, actor, e, job_id, store=True)
        body_hash = sha(canon({"type": type_, "payload": env["payload"]}))
        try:
            with self.s.tx() as c:
                prior = c.execute("SELECT * FROM events WHERE sender=? AND event_id=?", (sender, event_id)).fetchone()
                if prior is not None:
                    if prior["body_hash"] != body_hash:
                        raise AuthError("event_id reused with a different body", "event_id_reuse")
                    resp = json.loads(prior["response"] or "{}")
                    resp["duplicate"] = True
                    return resp
                if c.execute("SELECT 1 FROM events WHERE sender=? AND nonce=?", (sender, env["nonce"])).fetchone():
                    raise AuthError("nonce already used", "replay")
                recent = c.execute("SELECT COUNT(*) n FROM events WHERE sender=? AND received_at>?", (sender, self.s.now() - 60)).fetchone()["n"]
                if recent >= self.RATE_LIMIT:
                    raise OrchError("rate limit exceeded", "rate_limited")
                result = self.handlers[type_](actor, payload)
                resp = {"ok": True, "result": result, "duplicate": False}
                c.execute("INSERT INTO events(sender,event_id,type,body_hash,nonce,ts,received_at,status,response) VALUES(?,?,?,?,?,?,?, 'accepted',?)",
                          (sender, event_id, type_, body_hash, env["nonce"], float(env["ts"]), self.s.now(), json.dumps(resp)))
        except AuthError as e:
            self._audit_auth_failure(env, e, sender=sender)
            return {"ok": False, "error": e.code, "message": str(e)}
        except OrchError as e:
            if e.code == "rate_limited":
                return {"ok": False, "error": e.code, "message": str(e)}   # flood: no writes
            return self._reject(env, actor, e, job_id, store=True)
        for fn in self.after_commit:
            fn()
        return resp

    def _reject(self, env, actor, e, job_id, store):
        resp = {"ok": False, "error": e.code, "message": str(e)}
        with self.s.tx() as c:
            c.execute("INSERT OR IGNORE INTO events(sender,event_id,type,body_hash,nonce,ts,received_at,status,reject_reason,response) "
                      "VALUES(?,?,?,?,?,?,?, 'rejected',?,?)",
                      (actor.id, env["event_id"], env["type"], sha(canon({"type": env["type"], "payload": env["payload"]})),
                       env["nonce"], float(env["ts"]), self.s.now(), e.code, json.dumps(resp)))
            self.s.audit.add(actor.id, "event.rejected", target=env["type"], job_id=job_id, result=e.code,
                             reason=str(e)[:160], detail={"event_id": env["event_id"]},
                             actor_kind=actor.kind, identity_source=actor.identity_source)
        return resp

    def _audit_auth_failure(self, env, e, sender=None):
        claimed = str(env.get("sender", "?"))[:64] if isinstance(env, dict) else "?"
        with self.s.tx() as c:
            n = c.execute("SELECT COUNT(*) n FROM audit WHERE action='auth.rejected' AND ts>?", (self.s.now() - 60,)).fetchone()["n"]
            if n >= self.AUTH_AUDIT_PER_MIN:
                self.dropped_auth_audits += 1      # flood guard: counted, not written
                return
            self.s.audit.add(sender or "unauthenticated", "auth.rejected", target=claimed, result=e.code, reason=str(e)[:100],
                             actor_kind="unknown", identity_source="none")
