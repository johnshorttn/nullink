"""Mutation check: break one safety rule at a time in a scratch copy and confirm the test suite notices."""
import os, shutil, subprocess, sys, tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # nullink repo root
COPY = ("nullink_jobq", os.path.join("tests", "jobq"))                    # only the queue and its tests
MUTATIONS = [
    ("approval gate removed", "nullink_jobq/queue.py",
     'if job["requires_approval"] and not self._valid_approval(c, job):\n            r.append("approval_missing")', 'pass'),
    ("idempotent completion removed", "nullink_jobq/queue.py",
     'if prior is not None:\n                if prior["actor"]', 'if False:\n                if prior["actor"]'),
    ("lease token not checked", "nullink_jobq/queue.py",
     'if not hmac.compare_digest(self._token(job["id"], epoch, actor.id), token):', 'if False:'),
    ("lease epoch not checked", "nullink_jobq/queue.py",
     'if lease["epoch"] != epoch or job["lease_epoch"] != epoch:', 'if False:'),
    ("ack recipient not checked", "nullink_jobq/queue.py",
     'if d["recipient"] != actor.id:', 'if False:'),
    ("dependencies ignored at dispatch", "nullink_jobq/queue.py",
     'if d["state"] != "succeeded":\n                r.append(f"dep:', 'if False:\n                r.append(f"dep:'),
    ("revision check disabled", "nullink_jobq/queue.py",
     'if job["revision"] != expected:', 'if False:'),
    ("signature not verified", "nullink_jobq/identity.py",
     'if not verify_envelope(p["pubkey"], env):', 'if False:'),
    ("replay window disabled", "nullink_jobq/identity.py",
     'if abs(self.store.now() - float(env["ts"])) > self.window:', 'if False:'),
    ("event dedupe disabled", "nullink_jobq/events.py",
     'if prior is not None:\n                    if prior["body_hash"]', 'if False:\n                    if prior["body_hash"]'),
    ("audit append-only trigger removed", "nullink_jobq/schema.sql",
     'CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit\nBEGIN SELECT RAISE(ABORT, \'audit is append-only\'); END;', ''),
    ("one-active-binding index removed", "nullink_jobq/schema.sql",
     'CREATE UNIQUE INDEX IF NOT EXISTS one_active_binding\n  ON role_bindings(project, scope_kind, scope_value, role) WHERE status = \'active\';', ''),
    ("one-active-lease index removed", "nullink_jobq/schema.sql",
     'CREATE UNIQUE INDEX IF NOT EXISTS one_active_lease ON leases(job_id) WHERE status = \'active\';', ''),
    ("admin-only approve opened to bots", "nullink_jobq/queue.py",
     'if actor.kind != "admin":\n                raise PermissionDenied("only the administrator can approve")', 'if False:\n                raise PermissionDenied("only the administrator can approve")'),
    ("stop opened to bots", "nullink_jobq/queue.py",
     'if new_state == "stopped":\n                if actor.kind != "admin":', 'if new_state == "stopped":\n                if False:'),
    ("self-review allowed", "nullink_jobq/queue.py", 'if actor.id == worker:', 'if False:'),
    ("unverified adapters always usable", "nullink_jobq/wake.py",
     'if v == UNSUPPORTED or (v not in USABLE_BY_DEFAULT and not r["allow_unverified"]):', 'if False:'),
    ("owner role open to bots", "nullink_jobq/roles.py",
     'if role == "owner" and target["kind"] != "admin":', 'if False:'),
    ("handoff not transactional", "nullink_jobq/roles.py",
     'with self.store.tx() as c:\n            cur = self.current(project, scope_kind, scope_value, role)\n            if cur is None:\n                raise ValidationError("no active binding to hand off")',
     'c = self.store.conn\n        if True:\n            cur = self.current(project, scope_kind, scope_value, role)\n            if cur is None:\n                raise ValidationError("no active binding to hand off")'),
    ("chat-approval recorder not checked", "nullink_jobq/queue.py",
     'if actor.kind != "bot" or me is None or not me["may_record_approval"] or me["status"] != "active":', 'if False:'),
    ("chat-approval approver not checked", "nullink_jobq/queue.py",
     'if who is None or who["kind"] != "admin" or who["status"] != "active":', 'if False:'),
    ("chat-approval channel not checked", "nullink_jobq/queue.py", 'if channel != "morc_chat":', 'if False:'),
    ("shadow jobs dispatched", "nullink_jobq/queue.py",
     'if job["dispatch_mode"] == "shadow":\n            r.append("shadow_mode")', 'pass'),
    ("Ed25519 verify always true", "nullink_jobq/identity.py", 'pub.verify(sig, _body(env))', 'pass'),
]
survived = []
for name, path, old, new in MUTATIONS:
    tmp = tempfile.mkdtemp()
    dst = os.path.join(tmp, "p")
    os.makedirs(os.path.join(dst, "tests"))
    open(os.path.join(dst, "tests", "__init__.py"), "w").close()
    for part in COPY:
        shutil.copytree(os.path.join(ROOT, part), os.path.join(dst, part), ignore=shutil.ignore_patterns("__pycache__"))
    f = os.path.join(dst, path)
    s = open(f).read()
    if old not in s:
        print("MUTATION NOT APPLICABLE:", name); survived.append(name + " (not applicable)"); continue
    open(f, "w").write(s.replace(old, new, 1))
    r = subprocess.run([sys.executable, "-W", "ignore", "-m", "unittest", "discover", "-s", os.path.join("tests", "jobq"), "-t", "."],
                       cwd=dst, capture_output=True, text=True, timeout=300)
    out = r.stderr
    last = [l for l in out.splitlines() if l.startswith(("FAILED", "OK", "Ran"))]
    killed = r.returncode != 0
    print(("KILLED   " if killed else "SURVIVED ") + name + "  ->  " + " ".join(last))
    if not killed:
        survived.append(name)
    shutil.rmtree(tmp, ignore_errors=True)
print("\nmutations:", len(MUTATIONS), "killed:", len(MUTATIONS) - len(survived), "survived:", survived)
