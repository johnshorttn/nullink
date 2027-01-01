# NullAudit — one audit trail for every server, person and bot

**Status: pull request for John's review. Nothing here is merged, deployed, installed or running.**
The Nullink gate route is feature-flagged off (`/audit` returns 404 unless `NULLAUDIT_UPSTREAM` is set).
No database, role, user, file permission, Caddy, DNS, sudoers, firewall or sshd change has been made.

Built from: RA-1 design (`athenaeum/audit-system-brief/RA1-audit-system-design.md`), RA-2 collection inventory
(`athenaeum/audit-system/RA2-collection-side.md`), Council design §12–13, and John's decisions of 2026-12-09
(7:05 PM and 7:06 PM ET): full messages and details, bots may read, phone/web viewer later, checkpoints to
nullwin1 + a private GitHub repo.

## Decisions recorded (John)

| # | Question | Decision |
|---|---|---|
| 1 | Separate Postgres database (`nullaudit` on the existing Postgres 18)? | **Yes.** Created only at deploy, after his OK on that step. |
| 2 | Install `python3-psycopg` on the main VPS? | **Yes, at deploy.** Nothing installed before then. |
| 3 | Turn on the nullwin1 and private-GitHub checkpoint copies? | **Yes, at deploy.** The GitHub repo is **not** created and nothing is set up on nullwin1 until deploy. |
| 4 | Which bots may read? | **Only bots John ticks** ("B, with user management in the audit system. Bots can be simple check boxes"). Built: a Bot access screen, default no access (see "Read access"). |
| 5 | How the phone reaches it | **Decide later.** Nothing about Nullink's host list, Caddy or Tailscale is changed. |
| 6 | NullAxis VPS on Tailscale? | **Yes.** Nothing is installed there until John OKs that step. |
| 7 | Each bot its own SSH key? | **Yes.** It is a server change and waits for John's OK. |
| 8 | Caddy access log | **Stored whole and intact; only John sees the full text.** Everyone else, bots included, gets a redacted copy. A bot may ask for one full entry and John approves or denies it (see "Caddy access log: full query"). |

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
- **Displayed columns are checked against the hashed text**: a second trigger (`audit.check_columns`, migration 004) refuses a row whose summary, details, result, actor, … differ from its canonical text, and cards, rows, the stream, exports and `verify` report a later edit as broken. `clock_skew_ms` and tags have no signed copy and are not covered.
- **Who a socket producer may speak for**: the agent trusts `ui_session` and `a2a_token` claims only from the OS users in `trusted_producers` (agent config; names or UIDs). Anyone else's claim is stored as `unverified`, never administrator, and tagged `identity-untrusted-producer`. `os_user` identities come from the kernel-provided UID (role registry `uids`, else the OS account name); a different claimed name is tagged `identity-mismatch`. With no `trusted_producers`, nobody is trusted.
- **Append-only**: no login role has UPDATE/DELETE/TRUNCATE on evidence tables; BEFORE UPDATE/DELETE/TRUNCATE triggers on top; reader role is `default_transaction_read_only`.
- **Idempotent ingest**: `PUT /v1/servers/{id}/batches/{first_seq}`; duplicates return the same 200, gaps 409 `gap`, different content for a stored seq 409 `fork` (+ a chained `integrity.fork_detected` event), a first new entry that does not link to the stored one 409 `prev_hash_mismatch` (+ a chained `integrity.prev_hash_mismatch` event, at most one per server per hour). The agent logs any such state as `ship failed: <state>` and backs off up to 5 minutes.
- **Offline**: the agent keeps entries in its spool until acked; never drops silently (pressure/overflow become chained events; approvals, identity, config, sudo, ssh, vault, destructive are always kept).
- **Heartbeats** every 5 min; 15 min of silence flips the server to `silent` and records `server.silent`.
- **Legacy import** is read-only (O_RDONLY, SQLite `mode=ro`), idempotent, snapshots each file's SHA-256 first, flags shrink/rotation as `tamper-suspected`, and marks rows **"not chained (legacy)"**. Live tailing after cutover produces chained entries.

## Content policy (John, 7:05 PM ET)

- **Full messages and full details are stored**, including Council message text, prompts, command lines and output.
- **Secrets are removed at the source** before hashing: values of secret-only keys (password, token, api_key, key, cookie, authorization, env, signature, payload_b64, otp, pin, …, and compound names ending in token, passphrase or credential such as `share_token`; `token_id`, `tokens_in`, `tokens_out` stay readable) and anything in free text that looks like a GitHub/AWS/Slack/OpenAI/Anthropic/xAI/Google/Stripe key, JWT, PEM private key, Bearer/Basic credential, URL password, sensitive query value, `KEY=secret` assignment, `--password x` flag, `mysql -pX`, or a high-entropy token. Each becomes `«redacted:<type>»`; the rest of the text stays. Hashes, commit ids, UUIDs and paths are kept.
- The collector scans again on arrival; a hit is tagged `secret-suspected` (never rewritten, which would break the chain).
- Redaction failure fails closed (details dropped, `redaction-failed` tag).
- Guest names/IPs are kept and tagged `pii`.
- **One exception, by John's decision (8:45 PM ET):** the Caddy access-log request URI is also kept **intact** in a separate restricted block, so the exact text of an attack (SQL injection …) can be read. See "Caddy access log: full query" below.

## Read access

| Who | How | Can |
|---|---|---|
| John (administrator) | Nullink owner session → `/audit/api/v1/...` | read, search, export, add/remove manual tags, manage bot access, approve/deny full-entry requests, see full entries |
| Bots (editors) **that John has ticked** | Nullink Bearer token with scope `audit:read` through the gate, or a per-bot reader token (SHA-256 listed in `reader-tokens.json`) | read-only (redacted copies); may ask for one full entry; **every read is recorded as `audit.read.*`, and a bot read that cannot be recorded is refused (503)** |
| Bots **not ticked** | same credentials | refused with 403 `bot_not_allowed` on every path (events, one entry, timelines, export, SSE stream, viewer files). The refusal is itself an `audit.access.denied` event |
| Anyone else | — | 401/403/404 |

`audit.read.*` rows are hidden from normal listings and from the live stream (avoids read→event→read loops); add `include_reads=1` to see them. Changes to bot access (`audit.readers.*`) are always shown.
The stream follows the same rules as other reads: it is refused (503) when it cannot be recorded, and it closes within about 5 seconds of the bot being unticked.

### Bot access screen (user management)

`/audit/admin/readers` (served by the audit package, behind the same route flag as the viewer; reachable only through John's admin Nullink session).
One checkbox per bot, **default: nobody**. Bots known from the role registry, `known_bots` in the API config and reader tokens are listed; a bot that gets refused also appears (unticked, with "tried to read at …") so John can tick it.
- Ticking/unticking `POST /api/v1/admin/readers {"bot": "forge", "allowed": true}` is **admin only**; bots and every other credential get 403 `admin_only` (and an audit event).
- Every change is written to the audit log **first** (`audit.readers.grant` / `audit.readers.revoke`: who, which bot, old state, new state, when) and applied only if that write succeeded. A no-op click writes nothing.
- The allowlist is a small 0600 JSON file (`readers_file`) used only as the live cache of the latest decision; the full history is in the hash-chained log. A missing or unreadable file means nobody has access.
- The check sits in the one place every request passes through, so no read path can skip it.

## API (`/api/v1`, GET unless noted)

`/events` (filters: `q`, `tag` (repeat = AND), `actor`, `server`, `action`, `action_prefix`, `result`, `job_id`, `project`,
`source`, `actor_kind`, `integrity`, `destructive=1`, `day` / `from` / `to` (ET days or UTC), `limit` ≤ 200, keyset `cursor`, `dir`),
`/events/{event_id}` (full card + live integrity check), `/jobs/{id}/timeline`, `/actors/{id}/events`, `/days/{YYYY-MM-DD}`,
`/servers`, `/tags`, `/integrity`, `/export?format=ndjson|csv` (at most 20,000 rows; the last lines give `truncated` and the `next_cursor` to pass as `cursor=`; an unfiltered export says "chain ok" after checking the central chain over its range, a filtered one only "entry hashes ok"),
`/stream` (SSE, `id:` = ingest_seq, resume with `Last-Event-ID`; Postgres LISTEN/NOTIFY server-side, no polling),
POST `/events/{id}/tags`, DELETE `/events/{id}/tags/{tag}` (John only).
Bot access: `GET/POST /admin/readers` (John only). Full entries: `GET /events/{id}?full=1`, `POST /events/{id}/full-access`, `GET /full-access`, `POST /admin/full-access/{request_id}/approve|deny`, `GET /export?full=1` (John only).

## Caddy access log: full query (John, 8:45 PM ET)

**What is stored.** Every web request from Caddy's JSON access log becomes a `web.request` entry. Headers are never copied except User-Agent, Referer (cleaned like the URL), X-Forwarded-For and Content-Type, so Authorization and Cookie never reach the log.
The request URI is stored **twice** when it contains something that looks secret:

| Copy | Where | Who sees it |
|---|---|---|
| **Redacted copy** — `details.uri`, `details.path`, `details.query`, `target`, summary | normal entry fields; searched, tagged, streamed, exported | everyone with read access, bots included |
| **Intact copy** — `restricted.uri` (exact text, byte for byte, up to 8,192 characters) | a separate `restricted` block inside the signed entry | John's administrator session; a bot only through an approved grant for that one entry |

If nothing in the URI needed redacting there is only one copy. Entries with an intact copy carry the tag `restricted-full` and the flag "full query restricted".

**Redacted copy rules.** The whole query string is kept. Only these are replaced: the values of parameters whose **name** looks like token, key, password (`passw…`/`pwd`), secret, auth, credential, bearer, jwt, cookie, signature or session, or is the word code, sig, sid, otp, pin or hmac (case-insensitive, URL-decoded, so `access_token`, `api_key`, `apikey`, `API-KEY`, `%74oken` all match; `author` does not); and any value, path segment, matrix parameter, fragment, `user:password@` or nested URL that matches the secret patterns (GitHub/AWS/Slack/AI keys, JWTs, bearer strings, high-entropy tokens …) or follows `/token/`, `/reset/`, `/invite/` … in the path. Example: `/audit/api/v1/events?q=donna&tag=login&token=«redacted»`. Queries split on `&` only, so a `;` inside a secret value cannot let the rest of that value through; the cost is that old-style `;`-separated queries are over-redacted, never under-redacted. Names containing "key" also hide harmless values (`keyword=…`); that is deliberate.

**Where the intact copy can and cannot go.**
- *Never* in: lists, search results, the SSE stream, tags, exports (unless John adds `full=1`), cards other than a single full view, audit events about requests/approvals/views (they carry entry ids, never the text), logs (the services log exception type names only), checkpoints (they sign hashes and heads, not entries), or any message the audit sends.
- Bot **search cannot see inside redacted values**: the search index is built from the redacted fields only, so searching for a token's value, or for attack text that sat inside a redacted value, returns nothing for bots and for John's list search. (John reads the intact text by opening the entry.)
- *Does* exist in: the signed entry itself, i.e. the server's local spool (0600), the Tailscale link to the collector (WireGuard-encrypted), the Postgres `canonical` column, and backups of it. Anyone holding the audit database credentials, or `root` on the VPS, can read it. That is the price of keeping the exact attack text.
- Tradeoff, plainly: secrets that appear in URLs now sit in plaintext inside the audit database. The old rule ("secrets never reach the database") still holds for everything else. If John would rather not keep them, delete the `restricted` handling (`nullaudit/event.py`, `RESTRICTED_STREAMS`) and the redacted copy is all that remains.
- Do **not** add the Caddy log, the `canonical` column or full-entry views to Slack alerts, dashboards or exports.

**Asking for a full entry.** A bot with read access sees `has_full_entry: true` on such an entry and can `POST /api/v1/events/{id}/full-access {"reason": "..."}` (the one write a bot may make through the gate). The request is `pending` and reveals nothing. John sees it at the bottom of the Bot access screen and approves or denies it; **only John's admin session can decide**. A bot, another bot, an unticked bot or any other credential gets 403.

What I chose for scope and time: **an approved grant opens exactly one entry for exactly that bot, for 60 minutes** (John can pick 5 minutes to 24 hours when he approves); then it closes by itself. A pending request nobody answers expires after 7 days. Pending, denied and expired requests never reveal anything; a denied or expired request can be asked again. A bot may hold at most 20 pending requests.

**Everything is audited, and fails closed.** `audit.full.request`, `audit.full.approve`, `audit.full.deny`, `audit.full.expire` (written once when a grant or request lapses), `audit.full.view` (John's view or an approved bot's view, each time, naming the entry and, for bots, the request and who approved it) and `audit.full.export`. Requests, decisions and every full view are written to the audit log **before** anything is changed or shown; if the audit agent is down they are refused (503), including John's own full view. John's list views and exports never show the intact text; opening one entry (or `export?full=1`) does, and is logged.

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
Pass `--checkpoint-pubkey`; without it, or with no checkpoint stored, the result is "checkpoint unverified" and the exit code is 3 (0 = verified, 2 = broken) unless `--allow-unverified-checkpoint` is given.
A database owner could remove the newest entries *and* their checkpoints, so also pass `--witness-checkpoint checkpoint-….json`, a copy fetched from nullwin1 or GitHub: that is the only check that catches it.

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
| 20–21, 24 | SSH accept/fail, sudo, logind sessions, systemd unit jobs | journald source; only records whose kernel-supplied fields (`_UID`, `_EXE`) fit the program are trusted, so `logger -t sudo` is ignored. Tag `journal-exe-missing`: the program exited before journald could read its path |
| nullwin1 | Security/System/RDP/OpenSSH/Defender (4624/4625/4672/4688/4720…/1102/7045/1149/21–25…) | `wevtutil` source; WorkspaceLauncher adapter |
| planned | Council relay `audit.jsonl`, Council jobs audit (v4 §12), NullAxis ledger | adapters ready; jobs/relay/hook producers submit via `nullaudit.client.submit()` |
| audit of the audit | reads, tag changes, verify, checkpoints, witness failures, forks, gaps, rollback, silence, spool overflow, roles loaded | collector's own chain (`server_id=collector`) |
| 22 | Caddy access log | `caddy.access` adapter: whole query kept, tokens redacted, exact text restricted (John's decision 8). High volume: needs an agent read ACL on the log file; if Caddy is not already writing a JSON access log to a file, turning that on is a Caddy change that waits for John's OK |

**Not covered yet:** #15 ContextForge native tables (schema not inspected), #23 ufw/mail/xrdp, #25 git hooks/GitHub webhooks (client exists; hooks not written), auditd/LAUREL file-change auditing, Docker lifecycle events, nullwin1 audit policy/Sysmon (OS config changes), NullAxis VPS transport (not on the tailnet). Native-chain **re-verification** of approval.db / NullVault / NullAxis hashes is stored but not recomputed (their formulas were not inspected).

## Deploy steps — each still needs John's OK at the time (decisions above say yes in principle)

Nothing below has been done. John said yes to steps 1, 2 and 9 in principle (decisions 1–3); he still gets to OK the actual moment.

1. Install the Postgres driver: `apt install python3-psycopg` (main VPS). *(decision 2: yes, at deploy)*
2. Create DB + roles: `sudo -u postgres psql -f nullaudit/sql/000_create_database_and_roles.sql`, then set passwords with `\password` into root-owned 0600 files under `/etc/nullaudit/secrets/`. *(decision 1: separate database, yes)*
3. Apply schema: `sudo -u postgres psql -d nullaudit -f nullaudit/sql/001_nullaudit_schema.sql`, then `002_…`, `003_…` and `004_projected_columns_guard.sql` in order.
4. Create OS users `nullaudit-agent`, `nullaudit-collector`, `nullaudit-ro`; grant read-only ACLs on the audit files/DBs listed in `deploy/agent.main-vps.example.json` (including the Caddy access log) and `systemd-journal` membership for the agent (permission changes).
5. Keys: `python3 -m nullaudit.cli keygen --out …` for each agent, the collector chain and the checkpoint key; run `enroll-sql` output for each server (main-vps, collector, nullwin1).
6. Install and start `nullaudit-collector.service` (listens on 100.93.224.4:8790 only), `nullaudit-agent.service`, `nullaudit-api.service` (127.0.0.1:8791). Create `/var/lib/nullaudit/api/` (0700, owned by the API user) for `bot-readers.json` and `full-access.json`. The API unit needs its `SupplementaryGroups=nullaudit-agent` and its user in the agent's `trusted_producers`. Each start runs `--check-audit` as the API user; check `journalctl -u nullaudit-api` for "audit self-check recorded".
7. One-time legacy import: `python3 -m nullaudit.legacy.importer --config /etc/nullaudit/legacy.json`.
8. nullwin1: create local service account in Event Log Readers, install Python + agent as a service, enrol.
9. Checkpoint copies *(decision 3: both on, at deploy)*: (a) nullwin1 — create `nullaudit-witness` account with an SSH key restricted to SFTP/scp into `C:\ProgramData\nullaudit-witness`, pin its host key, set `enabled:true`; (b) GitHub — create private repo `johnshorttn/nullaudit-anchors`, add a write deploy key held only on the VPS, protect `main` against force-push, clone to `/var/lib/nullaudit/anchors`, set `enabled:true`.
10. Per-bot SSH identities *(decision 7: yes, server change)*: one key per bot in `authorized_keys` so server logins show who did what. Needs John's OK; touches the SSH account setup.
11. NullAxis VPS *(decision 6: yes)*: join it to Tailscale and install an agent there. Nothing is installed until John OKs that step.
12. Caddy access log: if Caddy is not already writing JSON access logs to `/var/log/caddy/access.log`, add that `log` block (Caddy change, separate OK); then the agent tails it.
13. Phone/web access *(decision 5: decide later)*: set `NULLAUDIT_UPSTREAM=http://127.0.0.1:8791` and the gate secret file for Nullink (restart Nullink), issue each bot a Bearer token with `audit:read`, then John ticks the bots he wants on the Bot access screen (nobody has access until ticked). Tailscale access to the Nullink host name may need a host-allowlist or Caddy change (separate OK).

## Rollback

- Stop/disable the three units; unset `NULLAUDIT_UPSTREAM` (gate returns 404 again). No original log file is modified at any point, so nothing else needs restoring.
- Optional and destructive (explicit OK only): `pg_dump -Fc nullaudit` then `nullaudit/sql/rollback.sql`; remove the OS users and ACLs.
- Code rollback: revert the merge commit; the only change outside `nullaudit/` is the gate import + 3 route lines in `server.py`.

## Tests

`python3 -m unittest tests.test_nullaudit tests.test_nullaudit_api tests.test_nullaudit_full tests.test_nullaudit_gate tests.test_nullaudit_pg`
(runs with the stdlib + `cryptography`; the live Postgres role test runs only with `NULLAUDIT_TEST_PG_DSN_{OWNER,INGEST,READER}` pointing at a throwaway database).

## Honest limits

- Root on a source server can alter entries before they ship or forge that server's future entries; root on the VPS can rewrite the DB, which the off-server checkpoint copies make detectable (only up to the last copy).
- Bots sharing the `morc` SSH login cannot be told apart in OS logs; per-bot A2A tokens / SSH keys fix that (see RA-2 §4).
- The Postgres path was not run against a live database in this build (no throwaway Postgres on the build box and no installs allowed); the SQLite path exercises the same Python code and the migration is checked statically.
- Secrets can sit intact in stored Caddy URIs (decision 8). Whoever can read the audit database or `root` on the VPS can read them; the API only hides them from bots, lists and search.
- Free text a bot types as a request reason is scanned like any other text, but a secret with no recognisable shape can still slip through; the reason field is not a place for secrets.

## SSH logins attributed by key (decision 7)
Each bot has its own ed25519 key (comment `nullaudit-bot:<bot>`) in the `morc` account's `authorized_keys`. sshd (LogLevel INFO) logs
`Accepted publickey for morc ... ED25519 SHA256:<fp>`. The agent's journald source maps the fingerprint with `/etc/nullaudit/ssh-key-bots.json`
(example: `nullaudit/deploy/ssh-key-bots.example.json`; no sshd change needed):
- `keys` (one bot per key): the `ssh.login` event gets `actor_id = <bot>`, `details.bot`, `details.user` (the OS account), `details.key_id`
  (`ED25519 SHA256:...`, kept readable), tags `ssh-bot-key` and `bot:<bot>`.
- `shared_keys`: the OS user stays the actor; tag `ssh-shared-key` (a login nobody can attribute to one bot).
- `service_keys`: tag `ssh-service-key` and `details.key_label` (relay, OOB, terminal keys).
- any other key: tag `ssh-unmapped-key`. Password logins and failures are not touched. No map file = behaviour unchanged.

## Acknowledged chain breaks (2026-12-12 incident)

**What happened.** At 21:48:55Z on 2026-12-12 the main-vps agent wrote seq 84547 with the server
*genesis* hash as its `prev_hash`. The agent's single SQLite connection was shared by the main loop
(ship, sources, prune) and the producer socket thread. Only appends held the spool lock, so a
ship-side read ran on that connection at the same moment as a producer append. The ship read failed
(`InterfaceError`), and the append's read of `last_hash` came back empty. `head()` treated
"no last_hash" as "new chain" and linked to genesis. The collector then refused every batch from
84547 on (`broken_link_in_batch`), and the entries waited safely in the spool.

**Fix (agent).** Every spool statement now runs under the spool lock. The head used for linking is
read from the newest outbox row inside the append's `BEGIN IMMEDIATE` transaction and has to match
`agent_state`. A missing or different value raises `SpoolStateError` (fail closed: the event is
refused and retried), never a genesis link. Genesis is used only for a spool that never held an
entry.

**Recovery (explicit, one-shot, signed).** Spool rows and central rows are never edited. To let a
*known* break through:

1. As root: `python3 -m nullaudit.cli authorize-chain-break --server-id main-vps --seq 84547
   --expected-prev HEX --actual-prev HEX --entry-hash HEX --reason "..." --spool <agent spool>`.
   `--spool` cross-checks the three hashes read-only. This does two things:
   - writes one root-owned file under `/etc/nullaudit/chain-breaks/` (O_EXCL|O_NOFOLLOW, mode 0644,
     at most 24 h, default 60 min). Every parent directory must be root-owned and not group- or
     world-writable; the file is read with O_NOFOLLOW and checked with fstat on the same descriptor
     (regular file, root, not writable by others, one link, <= 8 KB). issued/expiry/reason/auth_id
     are validated; an auth_id found in more than one file, or already used, is refused.
   - records the same authorization in `audit.chain_break_authorizations` (migration 003) as the
     database owner (via `runuser -u postgres psql`, or `--owner-dsn-file`). If that fails, the file
     is removed again. `record-chain-break-authority --file F` records an existing file (used once
     to backfill the 84547 authorization).
2. The next time that exact break arrives, the collector writes a chained `integrity.chain_break`
   event in its own chain ("collector"), signed with the collector key, then accepts the entry.
   Only the collector may emit that action: agents refuse it (`ReservedActionError`) and ingest
   refuses it from any other server (400 `reserved_action`). Crash-safe: an ack already recorded is
   reused, and an ack still queued in the collector spool is shipped, never duplicated. One ack per
   break.
3. Postgres (`003_chain_break_authority.sql`, replaces the 002 guard): an `integrity.chain_break`
   row is accepted only from the collector chain and only if a matching authority row exists that
   has not been acknowledged yet; a per-server link mismatch is accepted only if that authority row
   and its collector ack exist. The authority table has no grants for any login role and is
   append-only. No grants change: the ingest role stays INSERT-only. Roll back with
   `003_chain_break_authority_rollback.sql` (restores the 002 function, keeps the table).
   Limitation: Postgres can't check Ed25519, so after root records an authority row the ingest
   role could still insert an ack with a bad signature. The collector and `verify` ignore it.
4. `verify --collector-pubkey /etc/nullaudit/collector.pub` honours an ack only if the collector
   chain is intact, the ack's signature verifies under that trusted key, and the ack was stored
   before the entry (known ack_ingest_seq < entry ingest_seq). Such a break is reported as
   "degraded but accounted for" ("chain ok, degraded but accounted for (1 acknowledged break)").
   An ack whose entry isn't stored yet is listed as "acknowledged but not yet ingested". Without
   the trusted key, acks are not honoured and verify fails (fail closed). Any other break still
   fails as tampering.

**Spool state decision.** An empty outbox with a non-empty `agent_state` head raises
`SpoolStateError`: prune always keeps the newest row, so this only happens if rows were removed
outside the agent.
