# NullAudit — one audit trail for every server, person and bot

**Status: pull request for John's review. Nothing here is merged, deployed, installed or running.**
The Nullink gate route is feature-flagged off (`/audit` returns 404 unless `NULLAUDIT_UPSTREAM` is set).
No database, role, user, file permission, Caddy, DNS, sudoers, firewall or sshd change has been made.

Built from: RA-1 design (`athenaeum/audit-system-brief/RA1-audit-system-design.md`), RA-2 collection inventory
(`athenaeum/audit-system/RA2-collection-side.md`), Council design §12–13, and John's decisions of 2026-12-09
(7:05 PM and 7:06 PM ET): full messages and details, bots may read, phone/web viewer later, checkpoints to
nullwin1 + a private GitHub repo.

## John's requirements → what was built

| Requirement | Where |
|---|---|
| Audit logs in a SQL database, reachable later from the phone | Postgres schema `nullaudit/sql/001_nullaudit_schema.sql` (separate `nullaudit` database on the existing Postgres 18, 127.0.0.1 only); read API `nullaudit/api/server.py` behind the Nullink gate (sslip.io + Tailscale) |
| All servers report; server details in every log | Agent per server (`nullaudit/agent/`), Ed25519-signed batches over Tailscale to one collector (`nullaudit/collector/`). Every entry carries a hashed host envelope: server id, hostname, machine id, OS + version, kernel, Tailscale IP, public IP, provider + VM id, role tags, agent version (`nullaudit/hostinfo.py`) |
| Every trail we have or plan | 22 adapters (`nullaudit/legacy/adapters.py`) + journald + Windows Event Log sources; coverage table below |
| Human-readable sections; searchable and filterable by tags | Every entry is returned as a card with sections Summary, Who, What, When (ET + UTC), Where, Why, Result, Job, Changes, Flags, Integrity, Details (full), Raw (`nullaudit/api/cards.py`). Full-text search (Postgres `websearch_to_tsquery`; SQLite FTS5 fallback), auto tags + John's manual tags, AND tag filters |
| Audit trail for everything and everyone; John administrator, bots editors | Role registry (`roles.example.json`): john = administrator, every bot = editor. Admin rights only with a verified Nullink session. Bots get read-only access; their reads are audited. Reads, tag changes, verifications, checkpoints, enrolment SQL, spool overflows, forks, silences are all audit events |

## Repo choice

A self-contained `nullaudit/` package **inside johnshorttn/nullink**, on branch `feat/nullaudit`, rather than a new repo:
- the read API sits behind the Nullink gate (owner session / Bearer scopes), so the gate hook (`nullaudit_gate.py`, 3 lines in `server.py`) belongs here;
- almost every legacy trail is a Nullink file, and the existing deploy hook already runs `unittest discover -s tests`;
- a new repo would have needed an unreviewed initial push to `main`.
The package has no imports from Nullink and runs as separate processes and OS users, so it can be split out later with `git subtree split` if John prefers.

## Architecture

```
 every server (main VPS, nullwin1, later NullAxis)            main VPS
┌───────────────────────────────────────┐  Tailscale  ┌──────────────────────────────────────────┐
│ producers ─unix socket─▶ nullaudit-agent│  signed PUT │ nullaudit-collector (INSERT-only role)   │
│ JSONL/SQLite tails, journald, wevtutil │ ──────────▶ │  verify sig, JCS, hash, links, seq       │
│ redact → seq → SHA-256 chain → Ed25519 │ ◀── ack ─── │  central chain + auto tags + NOTIFY      │
│ → SQLite spool (WAL, FULL)            │             │  checkpoints → local / nullwin1 / GitHub  │
└───────────────────────────────────────┘             │ Postgres 18 db "nullaudit" (127.0.0.1)    │
                                                      │ nullaudit-api (SELECT-only, 127.0.0.1)    │
                                                      │   ◀── Nullink gate /audit (flag off)      │
                                                      └──────────────────────────────────────────┘
```

- **Entry hash** `SHA-256("nullaudit/v1\0" || JCS(entry))`, RFC 8785 canonical JSON, integers and strings only.
- **Per-server chain**: `prev_hash` links, gapless `server_seq`; each entry Ed25519-signed by the server's key.
- **Central chain** in ingest order: `SHA-256("nullaudit/central/v1\0" || prev || entry_hash || JCS({ingest_seq, server_id, server_seq, ts_received}))`.
- **Postgres re-checks every hash in a trigger** (`audit.check_chain`, SECURITY DEFINER) before a row is accepted; the ingest role cannot move the chain head except by inserting a valid row.
- **Append-only**: no login role has UPDATE/DELETE/TRUNCATE on evidence tables; BEFORE UPDATE/DELETE/TRUNCATE triggers on top; reader role is `default_transaction_read_only`.
- **Idempotent ingest**: `PUT /v1/servers/{id}/batches/{first_seq}`; duplicates return the same 200, gaps 409 `gap`, different content for a stored seq 409 `fork` (+ a chained `integrity.fork_detected` event).
- **Offline**: the agent keeps entries in its spool until acked; never drops silently (pressure/overflow become chained events; approvals, identity, config, sudo, ssh, vault, destructive are always kept).
- **Heartbeats** every 5 min; 15 min of silence flips the server to `silent` and records `server.silent`.
- **Legacy import** is read-only (O_RDONLY, SQLite `mode=ro`), idempotent, snapshots each file's SHA-256 first, flags shrink/rotation as `tamper-suspected`, and marks rows **"not chained (legacy)"**. Live tailing after cutover produces chained entries.

## Content policy (John, 7:05 PM ET)

- **Full messages and full details are stored**, including Council message text, prompts, command lines and output.
- **Secrets are removed at the source** before hashing: values of secret-only keys (password, token, api_key, key, cookie, authorization, env, signature, payload_b64, otp, pin, …) and anything in free text that looks like a GitHub/AWS/Slack/OpenAI/Anthropic/xAI/Google/Stripe key, JWT, PEM private key, Bearer/Basic credential, URL password, sensitive query value, `KEY=secret` assignment, `--password x` flag, `mysql -pX`, or a high-entropy token. Each becomes `«redacted:<type>»`; the rest of the text stays. Hashes, commit ids, UUIDs and paths are kept.
- The collector scans again on arrival; a hit is tagged `secret-suspected` (never rewritten, which would break the chain).
- Redaction failure fails closed (details dropped, `redaction-failed` tag).
- Guest names/IPs are kept and tagged `pii`.

## Read access

| Who | How | Can |
|---|---|---|
| John (administrator) | Nullink owner session → `/audit/api/v1/...` | read, search, export, add/remove manual tags (each tag change is audited first) |
| Bots (editors) | Nullink Bearer token with scope `audit:read` through the gate, or a per-bot reader token (SHA-256 listed in `reader-tokens.json`) | read-only; POST/PUT/DELETE refused; **every read is recorded as `audit.read.*`, and a bot read that cannot be recorded is refused (503)** |
| Anyone else | — | 401/403/404 |

`audit.read` rows are hidden from normal listings and from the live stream (avoids read→event→read loops); add `include_reads=1` to see them.

## API (`/api/v1`, GET unless noted)

`/events` (filters: `q`, `tag` (repeat = AND), `actor`, `server`, `action`, `action_prefix`, `result`, `job_id`, `project`,
`source`, `actor_kind`, `integrity`, `destructive=1`, `day` / `from` / `to` (ET days or UTC), `limit` ≤ 200, keyset `cursor`, `dir`),
`/events/{event_id}` (full card + live integrity check), `/jobs/{id}/timeline`, `/actors/{id}/events`, `/days/{YYYY-MM-DD}`,
`/servers`, `/tags`, `/integrity`, `/export?format=ndjson|csv` (with "chain ok"/"chain broken at seq N"),
`/stream` (SSE, `id:` = ingest_seq, resume with `Last-Event-ID`; Postgres LISTEN/NOTIFY server-side, no polling),
POST `/events/{id}/tags`, DELETE `/events/{id}/tags/{tag}` (John only).

## Viewer

A minimal phone-friendly viewer ships with the API (`nullaudit/api/static/`): single-column cards, collapsible filters,
clickable tag chips, visible grabbable horizontal scrollbars, SSE only while the page is visible.
**Not deployed and not required now** (John: "For now, I do not need access"). It becomes reachable only when the
gate flag is turned on.

## Checkpoints (signed) and where copies go

Every 15 minutes (if there is new data) the collector signs `{central_seq, central_hash, every server head, previous checkpoint}`
with a dedicated Ed25519 key (not the DB credential). Sinks are pluggable (`nullaudit/collector/checkpoint.py`):

| Sink | Default config | State |
|---|---|---|
| `local` directory on the VPS | `/var/lib/nullaudit/checkpoints` | on; works with no off-server copy |
| `ssh` to **nullwin1** over Tailscale **100.113.198.24** (no MagicDNS name) | user `nullaudit-witness`, `C:/ProgramData/nullaudit-witness`, pinned known_hosts, BatchMode | configured, `enabled:false` until John's OK |
| `git` push to a **private GitHub repo** (suggested `johnshorttn/nullaudit-anchors`, deploy key, never force-push) | `/var/lib/nullaudit/anchors` clone | configured, `enabled:false`; repo **not created** |
| `command` | any program reading the checkpoint on stdin (object storage, email…) | optional |

Each successful copy is recorded in `audit.checkpoint_witnesses`; a failed copy becomes an `integrity.witness_failed` event and never blocks the log.
`python3 -m nullaudit.cli verify` re-checks the central chain, every server chain, every entry signature and the latest checkpoint (detects edits, deletions and tail truncation).

## Trail coverage (RA-2 inventory)

| # | Trail | Covered by |
|---|---|---|
| 1–8 | Nullink a2a, ai_rooms, github_drive, guest, server_drive, share, ssh, vault | JSONL adapters (legacy import + live tail) |
| 9–10 | NullVault actions / approvals | adapters; native `prev`/hash kept; approvals drop `payload_b64`/`signature` |
| 11 | Council messages | adapter, **full text**, `[Name]` prefix → bot, bare `role=user` → `unknown-human-or-bot` + `identity-unverified` |
| 12 | Master worker `jobs.sqlite3` `audit` table only | SQLite `mode=ro` (prompts/outputs never read) |
| 13 | MCP gateway `approval.db` | SQLite `mode=ro`, native seq/prev/hash kept |
| 14 | MCP upstream calls (both files) | adapter |
| 16–19 | InterServer broker, recovery broker, nvoob, nulldo | adapters |
| 20–21, 24 | SSH accept/fail, sudo, logind sessions, systemd unit jobs | journald source |
| nullwin1 | Security/System/RDP/OpenSSH/Defender (4624/4625/4672/4688/4720…/1102/7045/1149/21–25…) | `wevtutil` source; WorkspaceLauncher adapter |
| planned | Council relay `audit.jsonl`, Council jobs audit (v4 §12), NullAxis ledger | adapters ready; jobs/relay/hook producers submit via `nullaudit.client.submit()` |
| audit of the audit | reads, tag changes, verify, checkpoints, witness failures, forks, gaps, rollback, silence, spool overflow, roles loaded | collector's own chain (`server_id=collector`) |

**Not covered yet:** #15 ContextForge native tables (schema not inspected), #22 Caddy access log (high volume; needs a query-string-stripping summariser — open decision), #23 ufw/mail/xrdp, #25 git hooks/GitHub webhooks (client exists; hooks not written), auditd/LAUREL file-change auditing, Docker lifecycle events, nullwin1 audit policy/Sysmon (OS config changes), NullAxis VPS transport (not on the tailnet). Native-chain **re-verification** of approval.db / NullVault / NullAxis hashes is stored but not recomputed (their formulas were not inspected).

## Deploy steps — every one needs John's OK first

1. Install the Postgres driver: `apt install python3-psycopg` (main VPS).
2. Create DB + roles: `sudo -u postgres psql -f nullaudit/sql/000_create_database_and_roles.sql`, then set passwords with `\password` into root-owned 0600 files under `/etc/nullaudit/secrets/`.
3. Apply schema: `sudo -u postgres psql -d nullaudit -f nullaudit/sql/001_nullaudit_schema.sql`.
4. Create OS users `nullaudit-agent`, `nullaudit-collector`, `nullaudit-ro`; grant read-only ACLs on the audit files/DBs listed in `deploy/agent.main-vps.example.json` and `systemd-journal` membership for the agent (permission changes).
5. Keys: `python3 -m nullaudit.cli keygen --out …` for each agent, the collector chain and the checkpoint key; run `enroll-sql` output for each server (main-vps, collector, nullwin1).
6. Install and start `nullaudit-collector.service` (listens on 100.93.224.4:8790 only), `nullaudit-agent.service`, `nullaudit-api.service` (127.0.0.1:8791).
7. One-time legacy import: `python3 -m nullaudit.legacy.importer --config /etc/nullaudit/legacy.json`.
8. nullwin1: create local service account in Event Log Readers, install Python + agent as a service, enrol.
9. Checkpoint copies: (a) nullwin1 — create `nullaudit-witness` account with an SSH key restricted to SFTP/scp into `C:\ProgramData\nullaudit-witness`, pin its host key, set `enabled:true`; (b) GitHub — create private repo `johnshorttn/nullaudit-anchors`, add a write deploy key held only on the VPS, protect `main` against force-push, clone to `/var/lib/nullaudit/anchors`, set `enabled:true`.
10. Later, when John wants phone/web access: set `NULLAUDIT_UPSTREAM=http://127.0.0.1:8791` and the gate secret file for Nullink (restart Nullink), issue bots Bearer tokens with `audit:read`. Tailscale access to the Nullink host name may need a host-allowlist or Caddy change (separate OK).

## Rollback

- Stop/disable the three units; unset `NULLAUDIT_UPSTREAM` (gate returns 404 again). No original log file is modified at any point, so nothing else needs restoring.
- Optional and destructive (explicit OK only): `pg_dump -Fc nullaudit` then `nullaudit/sql/rollback.sql`; remove the OS users and ACLs.
- Code rollback: revert the merge commit; the only change outside `nullaudit/` is the gate import + 3 route lines in `server.py`.

## Tests

`python3 -m unittest tests.test_nullaudit tests.test_nullaudit_api tests.test_nullaudit_gate tests.test_nullaudit_pg`
(runs with the stdlib + `cryptography`; the live Postgres role test runs only with `NULLAUDIT_TEST_PG_DSN_{OWNER,INGEST,READER}` pointing at a throwaway database).

## Honest limits

- Root on a source server can alter entries before they ship or forge that server's future entries; root on the VPS can rewrite the DB, which the off-server checkpoint copies make detectable (only up to the last copy).
- Bots sharing the `morc` SSH login cannot be told apart in OS logs; per-bot A2A tokens / SSH keys fix that (see RA-2 §4).
- The Postgres path was not run against a live database in this build (no throwaway Postgres on the build box and no installs allowed); the SQLite path exercises the same Python code and the migration is checked statically.
