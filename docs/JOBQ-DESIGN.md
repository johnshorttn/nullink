# Nullink job queue, role bindings and wake routing: design and prototype

Written 2026-12-12 (ET) by Morc. Status: LOCAL DESIGN AND PROTOTYPE ONLY. Nothing here is deployed, pushed, or wired to a live Nullink service, no server was changed, and no credentials, network calls or paid actions were used. Approval: John, 2026-12-12 about 1:43 PM ET, "start the local design and tests for the Nullink job queue and wake roles".

Code: `/workspace/nullink-orchestration/` (Python 3.13, standard library only, SQLite). Tests: `python3 -m unittest discover -s tests -t .`.

## 0. How this fits John's model

John is the administrator. Bots are editors: they may do non-destructive work and hand work to each other, never destructive work. When a bot hits its plan limit another takes over. This design turns that into rules a database and a router enforce, instead of habits:

- the administrator is the only one who approves, stops or releases a quarantine;
- every other power comes from a role binding that is scoped (project, module or worker), versioned and audited, and roles never add powers beyond the matrix in section 5;
- every action by anyone (John, Jinx, Morc, each worker, the system itself) leaves a hash-chained audit row written in the same transaction as the change.

Sources I read (read-only): the box copies of Nullink at `/workspace/forge/audit/nullink` (including council_relay and docs/COUNCIL-RELAY.md), `/workspace/server/NULLINK-SERVER.md`, the Council jobs design v1 to v4 (`/workspace/project-notes/winvps/`), the Nullink Slack events router header on the VPS (read-only SSH, nothing changed), and OpenAI's public help pages on scheduled and event-triggered tasks. I did not re-inspect the NWIS lock/fence code; section 10 uses what the earlier NWIS work established.

## 1. Pieces

```
  signed event (HMAC)                     content-free wake (ids only)
 bots / John ───────────────► Router ──► Queue ──► deliveries (outbox) ──► WakeService ──► adapters
                               │  auth, schema allow-list,   │ state machine, leases,             (Slack marker, Jinx
                               │  dedupe, rate limit         │ retries, failover, escalation       bridge, ... ; hourly
                               ▼                             ▼                                     fallback digest)
                            events table             Roles (versioned bindings)
                               └──────────── Audit (hash chain, same transaction) ◄─────────────┘
 progress view ◄── read-only snapshot of v_progress_* views only
```

| Module | Job |
|---|---|
| `store.py` | SQLite connection, `BEGIN IMMEDIATE` transactions (re-entrant), schema load |
| `schema.sql` | tables, CHECKs, the unique indexes that make illegal states impossible, audit triggers, progress views |
| `identity.py` | principals, HMAC envelope signing/verifying, strict per-event payload schemas, `Actor` |
| `roles.py` | versioned bindings, precedence resolution, candidate list, atomic handoff, who may bind what |
| `queue.py` | jobs, deps, approvals, dispatch, leases, completion, retries, limits, handoff, review, pause/stop, sweep, fallback digest |
| `events.py` | the authenticated router: one transaction per event, idempotent replies, refusal audit |
| `wake.py` | adapter interface, verification catalog, outbox sender with route fall-through |
| `audit.py` | hash chain, verify, checkpoint |
| `progress.py` | read-only snapshot for the live NBiS progress view |

## 2. Schema summary (SQLite, `schema.sql`)

| Table | Purpose and key constraints |
|---|---|
| `principals` | id, kind (admin, bot, system), status (active, suspended, revoked), key fingerprint only, availability (available, limited, offline) with `avail_until` |
| `role_bindings` | (project, scope_kind project/module/worker, scope_value, role, principal, version, status active/superseded/revoked). **Partial unique index: one active holder per slot.** History is kept; rows are never edited except status |
| `jobs` | id, project, module, title, `prompt_hash` (never the prompt), opaque `spec_ref`, `spec_hash`, `revision` (optimistic concurrency), state (13, CHECK-constrained), attempts/max, failovers, handoffs, review_rounds, requeues, not_before, excluded workers, lease_epoch, heartbeat, short activity text, result hash, artifact ref |
| `job_deps` | edges; cycle check in code |
| `approvals` | (job, spec_hash, approver, time). An approval is valid only for the exact spec hash it was given for |
| `leases` | (job, holder, epoch, status, ack_deadline, acked_at, expires_at, binding_ref). **Partial unique index: one active lease per job.** `binding_ref` records which binding id and version chose the holder |
| `deliveries` | outbox of wakes: kind dispatch or escalation, `dedupe_key` UNIQUE, state pending/sent/acked/timeout/failed/superseded |
| `wake_routes` | per principal ordered adapters, with an explicit `allow_unverified` flag |
| `events` | every received event: UNIQUE(sender, event_id), UNIQUE(sender, nonce), body hash, stored response (this is what makes retries idempotent) |
| `completions` | UNIQUE(job, lease epoch) and UNIQUE(job, completion_key): idempotent completion |
| `controls` | versioned pause/stop per scope (global or project) |
| `audit` | seq, ts, actor, actor_kind, identity_source, action, target, job, reason, result, small detail JSON, prev_hash, hash. UPDATE and DELETE are refused by triggers |
| `v_progress_*` views | the only surface the progress view may read |

## 3. Job state machine

```
 pending ──deps ok──► awaiting_approval ──admin approves──► ready ──dispatch (all gates)──► dispatched ──worker ack──► running
    │  ▲                     ▲ spec edited (approval void)     ▲  ▲                            │ ack timeout           │ ok
    │  └── dep failed ──► blocked(dep_failed:X)                │  └─ failover / retry ◄────────┘ (to next candidate)   ├─► awaiting_review ─► succeeded
    │                                                          │     backoff ◄── failed, retryable ◄───────────────────┤      (reviewer ≠ worker; changes ─► ready)
    └─ any non-terminal ─► paused | quarantined | cancelled | stopped (leases revoked)                                   ├─► failed (bounded attempts)
                         blocked(limit | no_worker | review_rounds_exhausted)  ◄── worker limit, failover exhausted      └─► ready (plan limit: auto handoff to bound backup)
```

Terminal states: succeeded, failed, cancelled, stopped. Only the dependency rule moves a job from pending/awaiting_approval/ready (and dep-blocked) automatically; every other transition is an explicit event or a timer sweep.

**Auto-dispatch happens only when all of these hold at the moment of dispatch** (re-checked inside the dispatch transaction, so a bug or hand-edited row cannot start work, tested):
1. state is ready and attempts are below the bound;
2. every dependency succeeded;
3. approval, if required, exists for the current spec hash;
4. neither the global nor the project control is paused or stopped;
5. project concurrency (default 1) and the optional `lock_key` (one writer per branch) allow it;
6. retry backoff (`not_before`) has passed;
7. a recipient resolves at that moment from the live role bindings (preferred worker if still bound, then the worker, then the backup), is active, available, and not excluded by an earlier failover;
8. a lease can be created (database allows only one active lease per job).

Dispatch writes the lease, the delivery (wake outbox row) and the audit row together. It records the binding id and version that picked the recipient.

**Worker protocol** (all as signed events, section 6): `inbox.list` (pull), `delivery.ack` (returns epoch and a lease token), `job.heartbeat`, `job.complete`, `job.limit`. Lease token = HMAC(server secret, job:epoch:holder), never stored; it is checked together with holder identity and epoch (the epoch is the fencing token: after any handoff, pause, stop, expiry or revoke, the old epoch is dead).

**Bounded everything:** attempts (default 3, exponential backoff 30 s doubling to 900 s), failovers per dispatch cycle (2), handoffs per job (3, admin can override), non-admin requeues (3), review rounds (3), open jobs per requester (20), events per sender per minute (120). Each limit ends in a visible state plus an escalation, never a silent retry loop.

**Limit handoff (hybrid policy from the v4 design):** a worker that reports a plan limit gets its attempt refunded and is marked limited until the stated time. If a different available worker or backup is bound for that scope, the job goes to them automatically (audited as a system action naming from, to and binding). If not, the job is blocked(limit) and returns to ready by itself when the limited worker's window ends.

**Pause, stop, cancel, quarantine:**
- pause queue (project: lead, supervisor, admin; global: admin) stops new dispatch only; running work finishes;
- pause job revokes the lease; the worker learns at its next heartbeat;
- stop (admin only, global or project) stops everything non-terminal and revokes leases; resuming the queue does not revive stopped jobs (a bounded requeue does, same rule as the Council design);
- quarantine is for the security role, release is admin only.

## 4. Roles and bindings

Roles: owner, project_lead, supervisor, backup, worker, reviewer, security. A binding is (project, scope, role) -> principal, scope = project, module, or worker (for roles other than worker, worker scope means "for work done by that worker", e.g. reviewer of Codex's work is Cursor). Resolution precedence is worker, then module, then project.

- **Versioned:** a change supersedes the old row and inserts version+1. `expected_version` makes concurrent changes a conflict, not a silent overwrite.
- **Resolved at dispatch time:** the wake recipient is not stored on the job at enqueue; it is computed from live bindings and availability when the job is dispatched, and the binding id and version are recorded on the lease.
- **Atomic handoff of a role slot:** old holder superseded, new holder active, undelivered dispatches to the old holder re-resolved, audit row written, all in one transaction; if any step fails everything rolls back (tested with an injected failure; the database index also forbids two active holders). Work the old holder already acknowledged is not yanked.
- **Atomic handoff of a job:** lease revoked (epoch moves on), open wake superseded, job retargeted and ready, counters and audit in one transaction. The old holder's later events fail as stale epoch.
- **Who may bind:** the administrator any role; a project lead only worker, backup and reviewer inside their own project and never themselves as reviewer; owner only to an administrator principal; system principals hold no roles; revoked principals cannot be bound or reactivated.

## 5. Permission matrix (enforced in code, tested)

| Action | Admin (John) | Project lead | Supervisor | Security | Reviewer | Worker/backup |
|---|---|---|---|---|---|---|
| enqueue, edit pre-start, add dependency | yes | yes (own project) | no | no | no | no |
| approve a job | **yes** | no | no | no | no | no |
| cancel, pause/resume job, requeue (bounded) | yes | yes | yes | no | no | no |
| hand a job off | yes | yes | yes | no | no | only a job they hold |
| pause/resume a project queue | yes | yes | yes | no | no | no |
| pause/resume globally, **stop**, resume after stop | **yes** | no | no | no | no | no |
| quarantine a job | yes | no | no | yes | no | no |
| release a quarantine | **yes** | no | no | no | no | no |
| submit a review | yes | no | no | no | yes, and never for their own work | no |
| ack, heartbeat, complete, report limit | no | no | no | no | no | only the current lease holder with epoch and token |
| bind/revoke roles | all | worker, backup, reviewer in own project | no | no | no | no |
| change wake routes, register/suspend principals | yes (API only, not an event) | no | no | no | no | no |
| set own availability | yes | yes | yes | yes | yes | yes (others' only by admin) |

## 6. Authenticated event routing

Envelope: `{event_id, sender, type, ts, nonce, payload, sig}` with sig = HMAC-SHA256 over everything but sig, using the sender's own key. Router steps, in order:

1. **Authenticate:** sender exists and is active, signature valid (constant-time compare), timestamp within 5 minutes of the server clock. Failures are audited (capped per minute so a flood cannot fill the log) and nothing else is touched.
2. **Validate:** strict per-type allow-list (unknown fields, wrong types, oversize payloads, anything that looks like a secret in free text are refused; hashes must be sha256 hex). There is **no field that names an actor**, so a payload cannot say "act as Jinx". The actor is only ever the verified sender.
3. **Dedupe in the same transaction as the handler:** same (sender, event_id) with the same body returns the stored response unchanged and applies nothing twice; same id with a different body is refused; a reused nonce is refused as replay; per-sender rate limit.
4. **Handle:** one transaction for the effect, the event record, and the audit row. Refusals (permission, conflict, stale lease) roll the effect back and are then audited with who, what and why (no payload).
5. **After commit:** dispatch what became eligible, then flush wakes. This is event driven; there is no polling loop.

**Acknowledgment:** a wake only means "look". The recipient must send a signed `delivery.ack` itself (an ack for someone else's delivery is refused as impersonation). The ack window (default 120 s) is part of the lease.

**Timeout and failover:** `next_deadline()` returns the single earliest time anything needs attention (ack deadlines, lease expiries, backoff ends, availability windows, no-worker escalation); a runtime arms one timer for it and calls `sweep()` then `dispatch()` when it fires. Unacknowledged wake: lease expired, recipient excluded for this cycle, job back to ready, next candidate gets the wake. After the failover bound, or when nobody is available for 5 minutes, the job becomes blocked and escalation wakes go to the lead, supervisor and administrator. An escalation is a notice only: acking it grants nothing. Running jobs whose heartbeat stops lose the lease and retry with backoff, bounded by attempts.

**Hourly fallback (kept):** `fallback_digest()` lists, per person, everything waiting on them (undelivered or failed wakes, approvals, reviews, blocked jobs, no-worker jobs, stale heartbeats) as ids and reasons only. Any bot can also pull `inbox.list` and ack before the deadline, so a total wake failure still delivers the work (tested). The existing hourly routine/email becomes the consumer of this digest.

## 7. Security boundaries and threat notes

Trust boundaries: (a) bots and John talk to the queue only through signed events; (b) the database file belongs to one service user; no bot or progress process gets write access to it; (c) wake channels carry no content; (d) the progress view opens the file read-only and reads views only.

| Threat | Control | Test evidence | Residual risk |
|---|---|---|---|
| A bot claims to be another bot or John | per-principal HMAC key; name inside the signature; actor taken only from the verified sender; no actor field in any payload | forged name with another bot's key fails; payload with "requested_by"/"approved_by" refused | HMAC is symmetric, so the server holds every key. Phase 2: asymmetric signatures or the A2A gateway's per-agent tokens |
| John's approval faked by a bot (today Council cannot tell Jinx from John) | approve, stop, release are admin-kind only; admin events need John's own key, which must live where no bot can read it (see open question 1) | approve/stop/release/bind attempts by every bot role are denied and audited | until open question 1 is decided, how John's key signs is unspecified |
| Privilege escalation through roles | roles are scopes, not powers; matrix fixed in code; lead cannot bind privileged roles or itself as reviewer; owner admin-only | role tests, event escalation test | an admin mistake is still an admin mistake |
| Replay, duplicate, reordering | timestamp window, nonce, event id, stored responses, revisions | replay, reuse, duplicate and stale-revision tests | clock skew beyond 5 min rejects honest events (fail closed) |
| Two workers on one job / stale worker writes after handoff | one active lease index, epoch fencing, token+holder check, atomic handoff | concurrency race tests (8 threads), stale-epoch tests | the queue cannot stop a stale worker's external side effects (git push, files). The epoch must be passed into the sandbox and checked by the lock holder (section 10) |
| Lost or spoofed wake | wakes are content-free ids; ack needs a signed event; pull and hourly digest still work | wake content test, all-routes-fail test | a spoofed wake only makes a bot look; flooding wakes costs a bot tokens (rate-limit at the adapter in phase 2) |
| Retry or handoff storms, bot-to-bot loops | every loop is bounded; no event type lets a bot choose a wake recipient; quotas; rate limits | limit tests, schema check | the bounds are config defaults John should confirm |
| Audit tampering | triggers block edits; hash chain finds edits and deletions; checkpoint finds tail truncation; audit row shares the transaction with the change | tamper, delete and truncate tests | root or the db owner can rewrite everything. Phase 2: checkpoint to a second location (NullVault, another host) on a schedule |
| Secrets in the queue | queue stores hashes and opaque refs, never prompts or logs; free text is screened (best effort); tokens are derived, not stored; keys live outside the database | secret-screen and audit-content tests | the screen is a guard rail, not a guarantee |
| Prompt injection through job text | queue never interprets text; approval binds to a spec hash; destructive actions are not a queue permission at all (they need John) | spec-change-voids-approval test | what a worker does with its prompt is governed by its sandbox (NWIS), not the queue |
| Progress view leaking or writing | read-only connection, views only, no lease/delivery/event/hash columns | progress tests (write refused, no private fields) | titles are shown, so they must stay non-sensitive |
| Denial of service by a compromised bot | rate limit, payload cap, open-job quota, auth-failure audit cap | rate and quota tests | a compromised lead key can still fill its quota; admin can suspend a principal, which revokes its leases at once (tested) |

Principle kept from John's rules: nothing destructive, no deploys, no server or credential changes flow through the queue. The queue can only dispatch, hold, hand over or stop non-destructive jobs; anything destructive is a job that is created `requires_approval` so only John can release it.

## 8. Wake transport adapters: what is and is not verified

Interface: `WakeAdapter.send(WakeMessage(delivery_id, job_id, recipient, kind, epoch)) -> SendResult`. The prototype never opens a network socket; adapters are callables. The sender uses a recipient's routes in priority order, falls through on failure, skips anything not verified or partial unless that route has `allow_unverified`, and never uses an adapter marked unsupported. If nothing works the delivery is marked failed and the digest and pull path cover it.

| Transport | Status | Evidence (as of 2026-12-12) |
|---|---|---|
| Slack content-free marker to #general (`nullink-inbox-wake.service`, then the Slack listener routine wakes Morc) | **verified (documented live)** | Runbook: live since 2026-10-08. Service seen active by read-only `systemctl`. Not exercised by this prototype |
| Slack events router to the Jinx ChatGPT web bridge (`chatgpt_bridge` job spool, `nullink-chatgpt-bridge.service` driving chatgpt.com in a real Chrome) | **partial** | Router header documents the route and the bridge service is active. A wake from this queue through it was **not tested**, and browser automation is the fragile link |
| Nullink room post | **partial** | Posting works but server.py states nobody is woken by a room post. It is where a woken bot reads |
| Council relay seat | unverified | Deployed code, but relay is OFF and not installed (runbook 2026-12-09) |
| **ChatGPT event trigger, direct** (queue event starts a ChatGPT run) | **unsupported** | OpenAI help (`help.openai.com/en/articles/10291617`) and the ChatGPT Learn page on scheduled tasks list event triggers for Gmail, Slack and GitHub activity only (GitHub: pull request activity). Nullink or a custom MCP server is not a trigger source |
| ChatGPT event task via Slack message | **unverified** | Documented as possible: needs ChatGPT Work, an eligible plan (Plus, Pro, Business, Enterprise, Edu), the task created in Work on web or mobile, and @ChatGPT added to each watched channel. Not verified for John's account, and not verified that a bot-posted message triggers it. Several events close together may be merged into one run |
| ChatGPT using the Nullink MCP/OpenAPI adapter | **unverified** (and pull-only) | The adapter exists in the repo with a chatgpt-scoped token. It lets a ChatGPT chat call tools; it cannot start a chat. Whether it is connected in John's ChatGPT today is not verified |
| GitHub `@codex review` PR comment | unverified, not used | Documented, but it needs a GitHub comment (an externally visible post) and only covers PR review |
| Hourly fallback routine/email | **verified (existing)** | Existing hourly backup routine per the runbook and John's setup; not re-tested. Fed by `fallback_digest()` |

Catalog with evidence strings: `wake.py CATALOG`. A test pins the ChatGPT entries as unsupported/unverified so they cannot be quietly upgraded.

## 9. Progress view contract (for the NBiS view being built in parallel)

`progress.snapshot(db_path, now, stale_after, project)` returns stage counts, and per job: id, project, module, title, state, reason, worker, attempt n/max, handoffs, elapsed seconds, current activity (only while dispatched or running), seconds since heartbeat, a stale flag (running and no heartbeat for 5 minutes), dependencies and revision, plus any paused/stopped controls. It opens the file with `mode=ro` and selects only from the three views. Refreshing every 30 seconds is cheap (one read), and the future live NBiS view can read this instead of scraping job output. Tests and logs stay out; "tests" progress would be a short activity string the worker sets on heartbeat (`running tests 12/40`, max 120 chars, secret-screened).

## 10. Where this attaches to what exists (integration notes, nothing changed)

- **Identity:** Council today stores Jinx's and some Morc posts as role=user, so John cannot be told apart (design v4 section 8). This queue does not use message text for identity. Phase 2 must give each bot a key or reuse the A2A gateway's per-agent tokens.
- **NBiS execution:** keep the NWIS path (codex-dispatch, then nwis-codex-job, then nwis-wrap.sh as the sandbox user) as the thing a lease start would call. The NWIS workspace lock and its fence token map onto `lock_key` and the lease epoch; the epoch should be handed into the job so the lock holder can refuse a stale writer.
- **Existing queues:** the master worker's job table (single worker, 20-job cap, request_key idempotency) and the Council relay's in-memory MachineQueue are the two things this would replace or front. Its sqlite pattern (request_key, interrupted-on-restart) is reused and extended (leases, revisions).
- **Audit:** reuses the idea of the Council relay audit (no prompts, no secrets) and the v4 plan (hash chain, checkpoint, ET display, read-only view). Times are stored as UTC epoch seconds and should be shown in ET.
- **Hourly routine and Slack wake:** keep as they are; the digest replaces "scan everything" with "list what is waiting".

## 11. Test results

See `results/`: `test-run-verbose.txt` (every test by name), `mutation-check.txt` (19 deliberate safety-rule breaks; the suite caught all 19), `demo-output.txt`. Summary: 113 tests, 113 passed, 0 failed; mutation check 19 of 19 caught (`results/SUMMARY.md`).

## 12. Not verified / limits of the prototype

- It is a single-process library over SQLite; no HTTP server, no systemd unit, no deployment.
- Key handling is test-only (keys derived from names in tests). Real key issuance, rotation and storage are phase 2.
- Wake adapters are test doubles; no real Slack, ChatGPT, Chrome or email call was made.
- ChatGPT event-trigger and connector behaviour for John's account is unverified (section 8).
- `quarantine` and `pause job` revoke the lease; a worker finds out only at its next heartbeat or completion.
- Clock is the server clock; a skewed clock fails closed.
- The secret screen is pattern based and incomplete by nature.
- No load testing beyond 8-thread race tests; SQLite single-writer is plenty for tens of jobs, not for thousands per second.
