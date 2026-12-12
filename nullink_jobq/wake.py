"""Adapter-based wake transport.

A wake is content-free: it names a delivery/job id and nothing else. The recipient must then
authenticate (signed event) to read or ack anything, so a forged, replayed or intercepted wake
can at most make a bot look; it cannot grant work, a lease or any permission.

Adapters declare how well their ability to wake a given recipient has been VERIFIED. Unverified
transports are never used unless a route explicitly opts in, and UNSUPPORTED ones never are.
"""
from dataclasses import dataclass

VERIFIED = "verified"        # observed working / documented live for this purpose
PARTIAL = "partial"          # parts exist and run; end-to-end wake from this queue not exercised
UNVERIFIED = "unverified"    # plausible but nothing confirms it works for John's setup
UNSUPPORTED = "unsupported"  # documented as not possible

USABLE_BY_DEFAULT = {VERIFIED, PARTIAL}


@dataclass(frozen=True)
class WakeMessage:
    delivery_id: int
    job_id: str
    recipient: str
    kind: str       # dispatch | escalation
    epoch: int


@dataclass
class SendResult:
    ok: bool
    ref: str = ""
    error: str = ""


class WakeAdapter:
    name = "base"
    verification = UNVERIFIED
    evidence = ""

    def send(self, msg: WakeMessage) -> SendResult:   # pragma: no cover - interface
        raise NotImplementedError


class CallbackAdapter(WakeAdapter):
    """Wraps a callable so real transports (Slack marker post, Chrome bridge spool, ...) can be
    plugged in later without touching the queue. The prototype never opens a network socket."""

    def __init__(self, name, verification, evidence, fn):
        self.name, self.verification, self.evidence, self._fn = name, verification, evidence, fn

    def send(self, msg):
        try:
            r = self._fn(msg)
            return r if isinstance(r, SendResult) else SendResult(True, str(r or ""))
        except Exception as e:  # adapters must never break the queue
            return SendResult(False, error=type(e).__name__)


# What is known about each transport as of 2026-12-12. Sources are in docs/DESIGN.md section 8.
CATALOG = {
    "slack_marker": dict(
        verification=VERIFIED,
        evidence="Runbook: nullink-inbox-wake.service (live since 2026-10-08) posts a content-free marker to Slack #general; the Slack "
                 "listener routine wakes Morc. Service seen active read-only 2026-12-12. Not exercised by this prototype."),
    "slack_router_chatgpt_bridge": dict(
        verification=PARTIAL,
        evidence="nullink-slack-events.service routes @mentions/DMs to a chatgpt_bridge job spool, and nullink-chatgpt-bridge.service "
                 "(Jinx, browser automation of chatgpt.com) is active. A wake from this queue through it was NOT tested; browser "
                 "automation is the fragile part."),
    "nullink_room": dict(
        verification=PARTIAL,
        evidence="Posting to a Nullink room works, but server.py documents that nobody is woken by a room post; it is pull-only. "
                 "Useful as the place a woken bot reads, not as a wake."),
    "council_relay_seat": dict(
        verification=UNVERIFIED,
        evidence="council_relay is deployed to /opt/nullink but OFF and not installed (runbook 2026-12-09)."),
    "chatgpt_event_task_direct": dict(
        verification=UNSUPPORTED,
        evidence="OpenAI docs list event triggers for Gmail, Slack and GitHub activity only. Nullink or a custom MCP server is not a "
                 "trigger source, so this queue cannot directly trigger a ChatGPT run."),
    "chatgpt_event_task_via_slack": dict(
        verification=UNVERIFIED,
        evidence="Documented possible: an event-triggered task on Slack activity (needs @ChatGPT added to the channel, Work, and a "
                 "Plus/Pro/Business plan). Not verified for John's account, nor that a bot-posted message triggers it."),
    "chatgpt_mcp_connector_pull": dict(
        verification=UNVERIFIED,
        evidence="A chatgpt-scoped MCP/OpenAPI adapter exists in the Nullink repo (pull only: ChatGPT calls tools during a chat). It "
                 "cannot start a chat. Whether it is connected in John's ChatGPT now is unverified."),
    "github_codex_mention": dict(
        verification=UNVERIFIED,
        evidence="Documented: '@codex review' in a PR comment starts a Codex review. That needs a GitHub comment (an externally visible "
                 "post) and only covers PR review. Not used by this design."),
    "hourly_fallback": dict(
        verification=VERIFIED,
        evidence="Existing hourly backup routine / email path (reported by John's setup; not re-tested). In this design it consumes "
                 "Queue.fallback_digest() and each bot's inbox.list pull."),
}


class AdapterRegistry:
    def __init__(self):
        self._a = {}

    def register(self, adapter: WakeAdapter):
        self._a[adapter.name] = adapter

    def get(self, name):
        return self._a.get(name)

    def describe(self):
        known = {n: dict(c, registered=n in self._a) for n, c in CATALOG.items()}
        for n, a in self._a.items():
            if n not in known:
                known[n] = dict(verification=a.verification, evidence=a.evidence, registered=True)
        return known


class WakeService:
    """Outbox sender: turns pending deliveries into wakes through the recipient's routes, in
    priority order, falling through on failure. No route succeeding is recorded as 'failed'
    (the hourly fallback and inbox pull still reach the worker before the ack deadline)."""

    def __init__(self, store, registry):
        self.s = store
        self.registry = registry

    def set_route(self, actor, principal_id, adapter, priority, allow_unverified=False):
        if actor.kind not in ("admin",):
            from .errors import PermissionDenied
            raise PermissionDenied("only the administrator can change wake routes")
        if allow_unverified and CATALOG.get(adapter, {}).get("verification") == UNSUPPORTED:
            from .errors import ValidationError
            raise ValidationError("an unsupported transport can never be enabled")
        with self.s.tx() as c:
            c.execute("INSERT INTO wake_routes(principal_id,adapter,priority,allow_unverified) VALUES(?,?,?,?) "
                      "ON CONFLICT(principal_id,adapter) DO UPDATE SET priority=excluded.priority, allow_unverified=excluded.allow_unverified",
                      (principal_id, adapter, priority, int(allow_unverified)))
            self.s.audit.add(actor.id, "wake.route", target=f"{principal_id}:{adapter}",
                             detail={"priority": priority, "allow_unverified": bool(allow_unverified)},
                             actor_kind=actor.kind, identity_source=actor.identity_source)

    def flush(self):
        sent = []
        rows = self.s.all("SELECT * FROM deliveries WHERE state='pending' ORDER BY id")
        for d in rows:
            msg = WakeMessage(d["id"], d["job_id"], d["recipient"], d["kind"], d["epoch"])
            routes = self.s.all("SELECT * FROM wake_routes WHERE principal_id=? ORDER BY priority", (d["recipient"],))
            tried, ok_adapter, ref = [], None, ""
            for r in routes:
                a = self.registry.get(r["adapter"])
                if a is None:
                    tried.append(f"{r['adapter']}:not_registered"); continue
                v = a.verification
                if v == UNSUPPORTED or (v not in USABLE_BY_DEFAULT and not r["allow_unverified"]):
                    tried.append(f"{r['adapter']}:skipped_{v}"); continue
                res = a.send(msg)
                if res.ok:
                    ok_adapter, ref = r["adapter"], res.ref
                    break
                tried.append(f"{r['adapter']}:failed:{res.error[:30]}")
            with self.s.tx() as c:
                cur = c.execute("SELECT state FROM deliveries WHERE id=?", (d["id"],)).fetchone()
                if cur["state"] != "pending":
                    continue   # acked/superseded while we were sending
                if ok_adapter:
                    c.execute("UPDATE deliveries SET state='sent', adapter=?, sent_at=?, send_attempts=send_attempts+1, detail=? WHERE id=?",
                              (ok_adapter, self.s.now(), ";".join(tried)[:200], d["id"]))
                    self.s.audit.add("system:wake", "wake.sent", target=f"delivery:{d['id']}", job_id=d["job_id"],
                                     detail={"adapter": ok_adapter, "tried": tried}, actor_kind="system")
                    sent.append((d["id"], ok_adapter))
                else:
                    c.execute("UPDATE deliveries SET state='failed', send_attempts=send_attempts+1, detail=? WHERE id=?",
                              (";".join(tried)[:200] or "no_route", d["id"]))
                    self.s.audit.add("system:wake", "wake.failed", target=f"delivery:{d['id']}", job_id=d["job_id"],
                                     result="failed", detail={"tried": tried}, actor_kind="system")
        return sent
