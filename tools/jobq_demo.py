"""End-to-end walk-through on a throwaway database. No network, no live Nullink."""
import os, tempfile, json
from nullink_jobq import *
from nullink_jobq.util import sha
from nullink_jobq import progress

d = tempfile.mkdtemp(); path = os.path.join(d, "demo.sqlite3")
w = System(path, cfg=Config(project_max_running=1))
J = w.add("john", "admin")
for n in ("jinx", "morc", "codex", "claude", "cursor", "sentinel"):
    w.add(n, "bot")
for role, who in (("project_lead", "jinx"), ("supervisor", "morc"), ("worker", "codex"), ("backup", "claude"), ("reviewer", "cursor"), ("security", "sentinel")):
    w.roles.bind(J, "nbis", "project", "", role, who, 0, "setup")

woken = []
w.registry.register(CallbackAdapter("slack_marker", VERIFIED, "demo", lambda m: woken.append((m.recipient, m.job_id, m.kind)) or "ok"))
for p in ("codex", "claude", "jinx", "morc", "john", "cursor"):
    w.wake.set_route(J, p, "slack_marker", 1)

def say(s): print(s)
def ev(sender, typ, payload): 
    r = w.send(sender, typ, payload); return r
H = lambda x: sha(x)

say("1. Jinx queues a 3-step chain: build -> test (needs review) -> release-prep (needs John's approval)")
for jid, deps, extra in (("nbis-build", [], {}), ("nbis-test", ["nbis-build"], {"requires_review": True}), ("nbis-release", ["nbis-test"], {"requires_approval": True})):
    r = ev("jinx", "job.enqueue", {"job_id": jid, "project": "nbis", "title": jid, "prompt_hash": H(jid), "deps": deps, **extra})
    say(f"   {jid}: {r['result']['state']}")
say(f"   wakes sent so far: {woken}")

say("2. Codex acknowledges, works, then hits its plan limit mid-job")
dlv = w.queue.inbox(w.queue.principals and __import__('nullink_jobq').Actor('codex','bot','internal'))[0]["delivery_id"]
ack = ev("codex", "delivery.ack", {"delivery_id": dlv})["result"]
ev("codex", "job.heartbeat", {"job_id": "nbis-build", "epoch": ack["epoch"], "lease_token": ack["lease_token"], "activity": "compiling"})
r = ev("codex", "job.limit", {"job_id": "nbis-build", "epoch": ack["epoch"], "lease_token": ack["lease_token"], "retry_at": w.clock.now() + 6 * 3600})
say(f"   limit reported -> {r['result']}")
say(f"   wakes: {woken[-1]}  (resolved at dispatch time from the backup binding)")
say("   codex tries to keep going with its old lease: " + str(ev("codex", "job.complete", {"job_id": "nbis-build", "epoch": ack["epoch"], "lease_token": ack["lease_token"], "completion_key": "late", "status": "ok", "result_hash": H("x")})["error"]))

say("3. Claude takes over, finishes; a retry of the same completion is idempotent")
dlv = [i for i in w.queue.inbox(__import__('nullink_jobq').Actor('claude','bot','internal'))][0]["delivery_id"]
ack2 = ev("claude", "delivery.ack", {"delivery_id": dlv})["result"]
body = {"job_id": "nbis-build", "epoch": ack2["epoch"], "lease_token": ack2["lease_token"], "completion_key": "c1", "status": "ok", "result_hash": H("build-ok"), "artifact_ref": "branch:job/nbis-build"}
say("   complete -> " + str(ev("claude", "job.complete", body)["result"]))
say("   retry    -> " + str(ev("claude", "job.complete", body)["result"]))
say(f"   next wake: {woken[-1]}")

say("4. Progress view (read-only snapshot, no tokens/leases/prompts)")
snap = progress.snapshot(path, now=w.clock.now())
for j in snap["jobs"]:
    say(f"   {j['id']:<13} {j['state']:<16} worker={j['worker']} attempt={j['attempt']} handoffs={j['handoffs']} deps={j['depends_on']}")

say("5. Claude never acknowledges the test job and Codex is still limited: timeout -> failover -> escalation")
w.clock.advance(125); res1 = w.queue.sweep(); w.queue.dispatch(); w.wake.flush()
say(f"   after 125s: {res1}; job state now: {w.store.one('SELECT state, block_reason FROM jobs WHERE id=?', ('nbis-test',))['state']} (no other bot is available)")
w.clock.advance(305); res2 = w.queue.sweep(); w.wake.flush()
say(f"   after 305s more: {res2}")
say(f"   escalation wakes (notice only, no authority): {[x for x in woken if x[2]=='escalation']}")

say("6. John stops the whole queue. A bot tries the same and is refused.")
say("   morc stop -> " + str(ev("morc", "queue.stop", {"scope": "global", "expected_version": 0, "reason": "x"})["error"]))
say("   john stop -> " + str(ev("john", "queue.stop", {"scope": "global", "expected_version": 0, "reason": "John said stop"})["result"]))

ok, bad, why = w.store.audit.verify()
say(f"7. Audit chain: {why}; {w.store.one('SELECT COUNT(*) n FROM audit')['n']} entries")
for r in w.store.audit.trail("nbis-build"):
    say(f"   #{r['seq']:<3} {r['actor']:<20} {r['action']:<20} {r['reason'][:40]}")
