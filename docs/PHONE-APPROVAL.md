# NullVault: phone approval for every bot/agent vault use (DESIGN, draft)

John, 2026-11-30 8:48 PM ET: *"Can you set it to ping my pixel for a passkey even if I ask you to edit or use a key"*.

**Rule.** No bot or agent reads, adds, changes or deletes a vault entry until John approves that exact operation on his
Pixel with a fingerprint, which signs with the phone's hardware key. This sits **on top of** the current rules. The per-read TOTP code and
the add-only rule do not change. Flag `NULLVAULT_PHONE_APPROVAL=1` turns it on. It is off by default. Draft PRs: nullink (server) and
nullvault (app). Nothing is deployed.

## What is gated
| Path | Who | Today | With the flag on |
|---|---|---|---|
| `POST /api/vault/bot-read` | bot token `nlvb_` | needs John's TOTP code each time | phone approval **and** the TOTP code. The phone is checked first, so a pending request never uses up a code |
| `POST /api/vault/deposit` | bot token | add-only, new id only | phone approval bound to the SHA-256 of the body and the tags, and still add-only |
| `/api/vault/import/*` | Forge import token | sealed to the phone. Nothing lands until the phone **decides** with fingerprint + K_dev (purpose `import`) | already a phone approval. Unchanged, documented as such |
| Owner web `/api/vault/<id>` (decrypt, update, delete) | John's browser session + TOTP step-up | unchanged | unchanged (open decision 1) |
| `/api/vault/device/write`, sync | the phone itself | n/a | the phone is the approver, so it is not gated |
Admin/API bearer tokens, owner cookies, the Forge token, chat text and an agent's say-so cannot create or satisfy an
approval. The only way to approve is `POST /api/vault/phone-approvals/decide` with a device signature (tested).

## Payload (server → phone)
`{id: pa_<96-bit hex>, action: read|deposit|update|delete|import, item_id, item_label, requester: "bot:<name>",
reason (≤200 chars, cleaned), nonce (192-bit), created_at, expires_at (created + 120 s), op_hash, body_sha256?, extra?}`.
`op_hash = SHA-256(canonical JSON of {v, action, requester, item_id, item_label, body_sha256?, extra?})` (sorted keys,
no spaces, ASCII-escaped). It never contains a secret value. A write carries only the hash of the new value.

## How the phone signs
- The phone reuses the existing **K_dev**: the hardware-backed device key (StrongBox or TEE) behind a fingerprint, enrolled with key
  attestation and recorded in `devices.jsonl`. Each request gets a fresh one-time challenge with purpose `op_approve` and a 60 s TTL. The phone
  signs `{purpose, nonce, ts, device_id, attestation_chain, apk, state, op_approval: {id, op_hash, nonce, decision}}`.
- The server runs the same `_verify_device_request` checks as for writes: the registered pubkey, a fresh attestation chain bound to
  the nonce, the APK pin, tamper checks and the boot key. `op_approve` is **not** a window-session purpose, so every
  approval needs its own fingerprint.
- **Before** it signs, the phone recomputes `op_hash` from the fields it shows. If they do not match, it refuses
  ("what John sees is what is approved"). A server that showed one label and hashed another cannot get an approval.
- No new key is needed. This is the same proof of possession as the passkey idea, with no WebAuthn stack.

## One use, bound to the operation
The bot repeats the **same** call with `phone_approval_id`. The server rebuilds the op from that call (item, action, body
hash, requester) and requires `approved`, a matching `op_hash` and the same requester, then marks it `used` (one use only,
usable until expiry + 60 s). The server refuses a different item, value or bot (`approval_mismatch`, audited), a second use
(`approval_used`), and a request whose signed nonce or op_hash is not the server's. The first decision is final.

## Deny, timeout, rate limits (fail closed)
- **Deny:** `403 phone_denied`. **No answer within 2 min:** `403 phone_approval_expired`. **Still waiting:** `409
  phone_approval_pending` (with `retry_after_s: 3`). In every case nothing is read or written.
- No retry storm: the same pending operation reuses its request and does not ping again. Each bot can have at most 3 pending
  requests and 20 per hour. 3 denials in 15 min lock that bot for 15 min (`429 locked`). Status polls are limited to 60 per 5 min.
- With the flag on and NullVault off, or no active enrolled phone, the server answers `503 phone_approval_unavailable`.

## How it reaches the phone (realistic over Tailscale)
- **The ping is a Slack DM**, sent through the existing `nullvault.alert()` path. The Slack app on the Pixel already pushes it: "*morc* asks to
  *read* "Bank". Approve on your Pixel within 2 min."
- **The app** polls `GET /api/vault/phone-approvals` every 3 s while the Approvals tab is open, over its normal route
  (system or embedded Tailscale).
- No FCM: the server cannot push through Google without new keys and dependencies, and a WorkManager background poll runs
  at most every 15 min, which is too slow for a 2-minute expiry. FCM, or an Android notification from a foreground long-poll, is a later step.

## Audit
`data/nullvault/phone_approvals.jsonl` is append-only and hash-chained through the existing `ext.chained_append`. It records
events `request | approve | deny | expire | use | mismatch` with id, action, item, requester, op_hash, device_id, IP and time.
Decisions also keep the signed payload and signature, so they can be verified again later. Each bot gate result also goes to `vault_audit.jsonl`.
No secret values are stored.

## Slack
One DM for each request, and one for each outcome: approved/denied (with the device), expired, used. The DM carries the bot name, the action and the entry
label/id, plus a reason when given. It never includes a value. Bot reason text is cleaned of control characters and markdown.

## Failure modes
- **Phone offline, or Tailscale down:** the request expires after 2 min and the bot gets a clean error.
  There is no fallback approver.
- **Lost phone:** revoke it with the existing TOTP device revoke. From then on it cannot sign, and if no device is left everything fails closed (503).
- **Two enrolled phones:** either one can decide. The first decision wins. The audit records which device decided.
- **Server restart:** pending requests survive (`phone_approvals.json`). The rate limiters reset.
- **Clock skew:** the phone shows the server's time to expiry. The existing ±300 s skew check applies to the signature.

## Out of scope
Owner web vault actions (decision 1). E2E items: the server, and so the bot, cannot read them anyway. FCM/Android push.
WebAuthn passkeys. Batch approval ("approve the next N reads"). nulldo/OOB/power actions, which keep their own gates.
Changing TOTP, the add-only rule, `devices.jsonl` or anything under `secrets/`.

## Rollout (after John's OK)
Merge both PRs → build and pin the APK → set `NULLVAULT_PHONE_APPROVAL=1` in the env → restart Nullink once → test
with a bot deposit of a dummy entry. Rollback: unset the flag and restart. The bot routes then behave exactly as today.
