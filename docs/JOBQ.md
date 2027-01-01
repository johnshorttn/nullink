# Nullink job queue (nullink-jobq)

Live service that fronts NBiS jobs on the VPS (John approved going live 2026-12-12, 4:00 PM ET).
Design background: [JOBQ-DESIGN.md](JOBQ-DESIGN.md).

## Pieces

| Piece | Runs as | Where |
|---|---|---|
| Queue service (`nullink-jobq.socket` + `.service`) | `nullink-jobq` (system user, no shell) | socket `/run/nullink-jobq/jobq.sock` (group `nullink-jobq-clients`, 0660); config `/etc/nullink-jobq/config.json`; state `/var/lib/nullink-jobq` |
| Database | Postgres 18 database `nullink_jobq` | roles `jobq_owner` (NOLOGIN, owns schema), `jobq_reader` (NOLOGIN, progress views only), `nullink-jobq` (peer auth, SELECT/INSERT/UPDATE; audit INSERT-only) |
| Codex adapter (`nullink-jobq-codex.service`) | `nullink-codex`, PrivateNetwork | releases held master jobs, heartbeats, completes |
| Council adapter (`nullink-jobq-council.service`) | `nullink-council` | Claude / Cursor / Gemini seats: test jobs only (see gaps) |
| Master gate | `master_worker.py` `queue_gate` | mode file `/etc/nullink-jobq/nbis-mode` |
| Approvals UI | `nullink.service` via `jobq_gate.py` | `https://nullink.nullverse.cloud/jobs/approvals` (or the sslip.io host), owner PIN/TOTP session only |

## Modes (one switch)

```
sudo /opt/nullink/scripts/nullink-jobq-mode direct   # old direct path; releases any held NBiS jobs
sudo /opt/nullink/scripts/nullink-jobq-mode shadow   # queue records, old path dispatches
sudo /opt/nullink/scripts/nullink-jobq-mode queue    # queue decides who runs NBiS jobs
```
A missing or unreadable mode file means `direct`. If the queue is unreachable when a job is submitted in
`queue` mode, the master runs the job directly and audits `queue_intake_failed_direct`.

## Approvals

* **Nullink UI**: John signs in (PIN/TOTP owner session), opens `/jobs/approvals`, presses Approve or Review.
  The server signs as `john` with the key it gets from systemd (`LoadCredential=jobq-john-key`). Guests,
  bearer tokens, the portal host and cross-site posts are refused.
* **John's replies to Morc**: Morc runs
  `nullink-jobq record-approval --job ID --evidence-file FILE`; only the SHA-256 of the quoted message is sent.
  Only the `morc` principal has `may_record_approval`; the row records approver `john`, recorder `morc`,
  channel `morc_chat`.
* Approvals relayed by any other agent are refused (`not_approval_recorder`).

## Defaults (configurable in `config.json` → `queue`)

ack 120 s, 3 attempts, 2 failovers, 3 handoffs. A usage/plan-limit report hands the job to the backup
(Claude) automatically.

## Recovery behaviour

* **Missed wakes.** When every available worker has missed a wake and no other is due back at a known time,
  the job becomes `blocked` / `no_worker` and is escalated. Requeue it once a worker is back.
* **Master jobs run once.** If a later attempt (review changes, requeue, resume after a pause, plan limit) finds
  its master job already over, the queue job fails with `not run again: ...` instead of repeating the old
  result. Submit a new job to run the work again.
* **Pause and quarantine.** Work that was awaiting review returns to its reviewer; a job quarantined while
  paused returns to paused.
* **Postgres restarts.** The service reconnects by itself (1 s to 30 s backoff). A request that was under way
  fails and is not replayed.
* **Timer.** `nullink-jobq health` reports `timer`: `alive`, `errors` (failed passes in a row), `last_ok`.
* **Master worker.** The adapter keeps its lease and retries while the master worker is unreachable. The
  master worker retries a database error 4 times, then exits 1 so systemd restarts it.

## Keys

Each bot has its own Ed25519 key. Private keys: owner-only files (0400) under `/etc/nullink-jobq/keys/`
(service bots, via LoadCredential) or `~/.config/nullink-jobq/` (morc, jinx). Public keys and SHA256
fingerprints are in the `principals` table and `/etc/nullink-jobq/pubkeys/`. Locations and fingerprints are
recorded in NullVault. Never print key contents.

## Audit

The queue's own audit table is append-only (grants + trigger) and hash-chained
(`nullink-jobq verify-audit`). Every committed audit row is mirrored to NullAudit as `jobq.*`.

## Tests

```
python3 -m unittest discover -s tests/jobq -t .                    # SQLite
JOBQ_TEST_PG_DSN="host=... dbname=..." python3 -m unittest discover -s tests/jobq -t .   # Postgres
python3 tools/jobq_mutation.py                                     # 24 mutations, all must be killed
python3 -m unittest tests.test_jobq_integration
```

## Rollback

1. `nullink-jobq-mode direct` (NBiS back on the old path, held jobs released).
2. `systemctl disable --now nullink-jobq-codex nullink-jobq-council nullink-jobq.socket nullink-jobq`.
3. Restore files from `/opt/nullink-deployment-backups/job-queue-<UTC>/` (see its RESTORE.txt).
4. Optional: `sql/rollback.sql` as postgres drops the database and roles.

## Known gaps

* Claude, Cursor and Gemini have no CLI on the VPS (council relay host nullwin1 is offline), so their
  seats complete test jobs only; a real job handed to them escalates to Morc/John.
* ChatGPT (Jinx) cannot be woken directly; Jinx gets a council-room post and the hourly digest.

## Lead job submission: Codex and Cursor workers (2026-12-15)

John, 11:00 PM ET: "I do want you to be able to post to codex"; 11:03 PM ET: "Cursor will work the same
way as codex. Either you or jinx can send jobs to it."; 11:04 PM ET: "You two are the project leads currently."

* **Roles.** New role `co_lead`: a second project-lead slot with exactly the `project_lead` powers (enqueue,
  edit pre-start, add dependency, pause/resume/cancel/requeue, bind worker/backup/reviewer). NBiS: Jinx
  `project_lead`, Morc `co_lead` (replaces Morc's `supervisor` binding). Council posts never create jobs.
* **Submit.** `nullink-jobq submit --worker codex|cursor --prompt-stdin` sends `{"op":"submit"}` with a signed
  `job.submit` envelope (project, worker, prompt_hash, request_key) plus the prompt. The queue verifies the
  signature, requires project_lead/co_lead (others get `not_lead`, audited `job.submit_denied`), checks the
  prompt hash, then relays to the master worker (`jobq_lead_submit`, accepted only from the nullink-jobq uid).
  The master worker creates the job held, and the intake records `requested_by` = the submitting lead.
  If the intake fails, the master worker refuses the lead job; it never falls back to direct execution.
  A repeat of a submission that is still waiting on the master worker gets `in_progress`.
  Config `/etc/nullink-jobq/submit.json`: `enabled`, `workers.codex`, `workers.cursor`.
* **Cursor worker.** Cursor jobs use module `cursor`, where `cursor` holds the worker role, so they are
  dispatched to `cursor`; `nullink-jobq-cursor.service` (user nullink-codex, executor master) releases them.
  The master worker runs `cursor-dispatch` -> `nwis-cursor-job`: same NWIS sandbox, same exclusive NBiS
  workspace lock/lease, Council post as `cursor-runner`. Cursor is wired but **disabled** until John provides
  a working Cursor CLI sign-in/API key (the installed login reports OK in `status` but `-p` says
  "Authentication required").
* **Status.** `nullink-jobq status <job>` (leads only) returns queue state plus master state and, once
  finished, the last 6000 chars of output. The caller must lead the job's own project, and that project must
  be in `intake_projects` (otherwise `not_lead`, audited `job.status_denied`).
* From the box: `/workspace/server/morc-codex-job.sh submit codex|cursor <prompt-file>` and `... status <job>`.
