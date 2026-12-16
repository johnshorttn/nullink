import json

from .errors import ConflictError, PermissionDenied, ValidationError
from .identity import Actor
from .util import clean_text

ROLES = ("owner", "project_lead", "supervisor", "co_lead", "backup", "worker", "reviewer", "security")
# co_lead (2026-12-15, John 11:04 PM ET: "You two are the project leads currently"): a second project
# lead slot with exactly the project_lead powers. Morc holds it for NBiS alongside Jinx.
LEAD_ROLES = ("project_lead", "co_lead")
SCOPES = ("project", "module", "worker")
# roles only the administrator may hand out
ADMIN_ONLY_ROLES = {"owner", "project_lead", "co_lead", "supervisor", "security"}
# roles a project lead may hand out inside their own project
LEAD_BINDABLE = {"worker", "backup", "reviewer"}
PRECEDENCE = ("worker", "module", "project")   # most specific wins


class Roles:
    """Versioned role bindings.

    A binding is (project, scope_kind, scope_value, role) -> principal at some version. Changing
    it never edits a row: the old row becomes 'superseded' and a new row with version+1 becomes
    'active', in one transaction. expected_version gives optimistic concurrency.
    Roles are scopes of responsibility; they never widen what an actor kind may do
    (see queue.ACTION_RULES) and a bot can never hold owner.
    """

    def __init__(self, store, principals):
        self.store = store
        self.principals = principals
        self.on_change = None   # hook(c, project, role, old_principal, new_principal) set by Queue

    # ---------- reads ----------
    def current(self, project, scope_kind, scope_value, role):
        return self.store.one(
            "SELECT * FROM role_bindings WHERE project=? AND scope_kind=? AND scope_value=? AND role=? AND status='active'",
            (project, scope_kind, scope_value, role))

    def resolve(self, role, project, module="", worker=None):
        """Most specific active binding for a role: worker scope, then module, then project."""
        for kind, val in (("worker", worker or ""), ("module", module or ""), ("project", "")):
            if kind != "project" and not val:
                continue
            row = self.current(project, kind, val, role)
            if row:
                return row
        return None

    def is_bound(self, principal_id, role, project, module="", worker=None):
        """True if the principal holds this role at any scope that applies to the work."""
        rows = self.store.all(
            "SELECT * FROM role_bindings WHERE project=? AND role=? AND principal_id=? AND status='active'",
            (project, role, principal_id))
        for r in rows:
            if (r["scope_kind"] == "project" or (r["scope_kind"] == "module" and r["scope_value"] == (module or ""))
                    or (r["scope_kind"] == "worker" and worker and r["scope_value"] == worker)):
                return True
        return False

    def candidates(self, project, module, preferred, now, exclude=()):
        """Ordered wake candidates resolved at dispatch time: preferred worker (if still bound),
        then the resolved worker, then the resolved backup. Unavailable/excluded principals skipped."""
        out, seen = [], set()

        def add(pid, ref):
            if pid in seen or pid in exclude:
                return
            seen.add(pid)
            p = self.principals.get(pid)
            if p is None or self.principals.effective_availability(p, now) != "available":
                return
            out.append((pid, ref))

        if preferred and (self.is_bound(preferred, "worker", project, module)
                          or self.is_bound(preferred, "backup", project, module)):
            add(preferred, f"preferred:{preferred}")
        w = self.resolve("worker", project, module)
        if w:
            add(w["principal_id"], f"{w['id']}@v{w['version']}")
        b = self.resolve("backup", project, module, worker=preferred)
        if b:
            add(b["principal_id"], f"{b['id']}@v{b['version']}")
        return out

    def list_active(self, project=None):
        q = "SELECT * FROM role_bindings WHERE status='active'"
        a = ()
        if project:
            q += " AND project=?"; a = (project,)
        return self.store.all(q + " ORDER BY project, role, scope_kind, scope_value", a)

    # ---------- authorization of binding changes ----------
    def _check_bind_allowed(self, c, actor, project, role, principal_id, scope_kind):
        if role not in ROLES or scope_kind not in SCOPES:
            raise ValidationError("bad role or scope")
        if role == "worker" and scope_kind == "worker":
            raise ValidationError("the worker role cannot be scoped to a worker")
        target = self.principals.get(principal_id)
        if target is None or target["status"] != "active":
            raise ValidationError("target principal missing or not active")
        if target["kind"] == "system":
            raise ValidationError("system principals cannot hold roles")
        if role == "owner" and target["kind"] != "admin":
            raise PermissionDenied("owner can only be held by an administrator principal")
        if actor.kind == "admin":
            return
        if actor.kind != "bot":
            raise PermissionDenied("only the administrator or a project lead can bind roles")
        if role in ADMIN_ONLY_ROLES:
            raise PermissionDenied(f"role {role} can only be bound by the administrator")
        if not any(self.is_bound(actor.id, r, project) for r in LEAD_ROLES):
            raise PermissionDenied("only a project lead of this project can bind this role")
        if role == "reviewer" and principal_id == actor.id:
            raise PermissionDenied("a lead cannot bind themselves as reviewer")

    # ---------- writes ----------
    def bind(self, actor, project, scope_kind, scope_value, role, principal_id, expected_version, reason=""):
        clean_text(project, "project", 64); clean_text(scope_value or "", "scope_value", 64)
        scope_value = scope_value or ""
        with self.store.tx() as c:
            self._check_bind_allowed(c, actor, project, role, principal_id, scope_kind)
            cur = self.current(project, scope_kind, scope_value, role)
            have = cur["version"] if cur else self._max_version(project, scope_kind, scope_value, role)
            if expected_version != have:
                raise ConflictError(f"binding is at version {have}, caller expected {expected_version}")
            old = cur["principal_id"] if cur else None
            if cur:
                c.execute("UPDATE role_bindings SET status='superseded' WHERE id=?", (cur["id"],))
            new_id = self._insert(c, actor, project, scope_kind, scope_value, role, principal_id, have + 1, reason)
            self._audit(actor, "role.bind", project, scope_kind, scope_value, role, old, principal_id, have + 1, reason)
            if self.on_change and old and old != principal_id:
                self.on_change(c, project, role, old, principal_id)
            return {"binding_id": new_id, "version": have + 1}

    def revoke(self, actor, project, scope_kind, scope_value, role, expected_version, reason=""):
        scope_value = scope_value or ""
        with self.store.tx() as c:
            cur = self.current(project, scope_kind, scope_value, role)
            if cur is None:
                raise ValidationError("no active binding")
            self._check_bind_allowed(c, actor, project, role, cur["principal_id"], scope_kind)
            if expected_version != cur["version"]:
                raise ConflictError(f"binding is at version {cur['version']}, caller expected {expected_version}")
            c.execute("UPDATE role_bindings SET status='revoked' WHERE id=?", (cur["id"],))
            self._audit(actor, "role.revoke", project, scope_kind, scope_value, role, cur["principal_id"], None,
                        cur["version"], reason)
            if self.on_change:
                self.on_change(c, project, role, cur["principal_id"], None)
            return {"revoked_version": cur["version"]}

    def handoff(self, actor, project, scope_kind, scope_value, role, from_principal, to_principal,
                expected_version, reason=""):
        """Atomic handoff of a role slot: old holder superseded, new holder active, in-flight
        undelivered work re-resolved, one audit row. Either all of it happens or none."""
        scope_value = scope_value or ""
        with self.store.tx() as c:
            cur = self.current(project, scope_kind, scope_value, role)
            if cur is None:
                raise ValidationError("no active binding to hand off")
            if cur["principal_id"] != from_principal:
                raise ConflictError("current holder is not the stated 'from' principal")
            if expected_version != cur["version"]:
                raise ConflictError(f"binding is at version {cur['version']}, caller expected {expected_version}")
            if from_principal == to_principal:
                raise ValidationError("handoff to the same principal")
            self._check_bind_allowed(c, actor, project, role, to_principal, scope_kind)
            c.execute("UPDATE role_bindings SET status='superseded' WHERE id=?", (cur["id"],))
            new_id = self._insert(c, actor, project, scope_kind, scope_value, role, to_principal, cur["version"] + 1, reason)
            self._audit(actor, "role.handoff", project, scope_kind, scope_value, role, from_principal, to_principal,
                        cur["version"] + 1, reason)
            if self.on_change:
                self.on_change(c, project, role, from_principal, to_principal)
            return {"binding_id": new_id, "version": cur["version"] + 1}

    # ---------- internals ----------
    def _max_version(self, project, scope_kind, scope_value, role):
        r = self.store.one("SELECT MAX(version) v FROM role_bindings WHERE project=? AND scope_kind=? AND scope_value=? AND role=?",
                           (project, scope_kind, scope_value, role))
        return r["v"] or 0

    def _insert(self, c, actor, project, scope_kind, scope_value, role, principal_id, version, reason):
        cur = c.execute(
            "INSERT INTO role_bindings(project,scope_kind,scope_value,role,principal_id,version,status,created_by,created_at,reason)"
            " VALUES(?,?,?,?,?,?, 'active',?,?,?)",
            (project, scope_kind, scope_value, role, principal_id, version, actor.id, self.store.now(),
             clean_text(reason or "", "reason", 200)))
        return cur.lastrowid

    def _audit(self, actor, action, project, scope_kind, scope_value, role, old, new, version, reason):
        self.store.audit.add(actor.id, action, target=f"{project}/{scope_kind}:{scope_value}/{role}", reason=reason,
                             detail={"from": old, "to": new, "version": version},
                             actor_kind=actor.kind, identity_source=actor.identity_source)
