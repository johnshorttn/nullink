# NullVault: phone approval for every bot/agent vault use (DESIGN, draft)

John, 2026-11-30 8:48 PM ET: *"Can you set it to ping my pixel for a passkey even if I ask you to edit or use a key"*.

**Rule.** No bot or agent reads/uses an entry, or changes an existing one, until John approves that exact operation on
his Pixel with a fingerprint, which signs with the phone's hardware key. Flag `NULLVAULT_PHONE_APPROVAL=1` turns it on. It is off by
default. Draft PRs: nullink #58 (server) and nullvault #23 (app). Nothing is deployed.

John's decisions (2026-11-30, ET):
- 9:52 PM, *"No, drop TOTP when the phone approves"*: for a **bot** read, a consumed phone approval **replaces** the
  TOTP code. John's own reads (web) keep TOTP.
- 9:52 PM, *"Add a real Android push notification with Firebase"*: FCM data push (doorbell only), below.
- 9:53 PM, *"Bot adds do not need authorization"*: add-only deposits are **not** gated. They are audited and get a Slack FYI.
- Web edits question skipped, so the default stands: John's own browser vault actions don't need phone approval.

## What is gated
| Path | Who | Today | With the flag on |
|---|---|---|---|
| `POST /api/vault/bot-read` | bot token `nlvb_` | needs John's TOTP code each time | phone approval **instead of** the TOTP code. A TOTP code alone no longer works while the flag is on |
| `POST /api/vault/deposit` | bot token | add-only, new id only, never overwrites | **not gated** (still add-only; a client id is ignored, so it can never overwrite). Audit + Slack FYI |
| bot update/delete of an existing entry | — | no bot route exists, so refused | stays refused. If one is ever added, it must call the gate (action `update` / `delete`) |
| `/api/vault/import/*` | Forge import token | sealed to the phone. Nothing lands until the phone **decides** with fingerprint + K_dev (purpose `import`) | unchanged. Imports are adds, but the phone still has to decide because only it can open the sealed blob (E2E). Not a conflict, but it is the one "add" that still needs the phone |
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

## How it reaches the phone
- **FCM push (doorbell only).** The server sends an FCM HTTP v1 **data** message `{"type": "vault_approval", "id": "pa_…"}`
  with Android priority HIGH and a TTL of 120 s, to each active device's registered token. It never contains a label, bot or value.
  OAuth2 uses a minimal RS256 JWT from the service account (the `cryptography` library, already a dependency; no google-auth), exchanged for a
  `firebase.messaging` access token that is cached until 5 min before it expires. Config comes from env/file paths only:
  `NULLVAULT_FCM_PROJECT_ID`, `NULLVAULT_FCM_SA_FILE`. Stale tokens (404/UNREGISTERED) are dropped.
- **Phone:** `ApprovalPushService` shows one generic high-priority notification, *"Vault approval requested / Open NullVault
  to review it."* (channel "Vault approvals", auto-cancels after 2 min). Tapping it opens the Approvals tab (after unlock),
  which fetches the request over the authenticated channel and verifies `op_hash` before it can sign. The push is never trusted.
- **Token registration and refresh:** `onNewToken` stores the token locally. When the Approvals tab opens, the app posts it to
  `POST /api/vault/phone-approvals/push-token`, device-signed with purpose `push_token` (silent inside the unlock window,
  fingerprint otherwise), and does so again whenever the token changes. Stored per device in `data/nullvault/push_tokens.json` (0600). The audit only records a
  12-character token hash.
- **Android 13+:** POST_NOTIFICATIONS (already declared). The Approvals tab shows an "Allow" button while it is not granted.
  Without it, no notification appears, and Slack and polling still work.
- **Builds without `google-services.json`** (the repo default; the file is gitignored): the Google Services plugin is not applied,
  `BuildConfig.FCM_ENABLED=false`, and Firebase is never initialised. Manifest auto-init and analytics are off.
- **Fallback, always on:** the Slack DM through `nullvault.alert()`, and the app polls every 3 s while the Approvals tab is open. If FCM is
  not configured, has no token, or the send fails, `push_failed` is audited with a reason (`not_configured`, `no_device_token`,
  `oauth_<status>`, `http_<status>`), and it never blocks or delays the request.

## Audit
`data/nullvault/phone_approvals.jsonl` is append-only and hash-chained through the existing `ext.chained_append`. It records
events `request | approve | deny | expire | use | mismatch | deposit_fyi | push_sent | push_failed | push_token_set` with id, action, item, requester, op_hash, device_id, IP and time.
Decisions also keep the signed payload and signature, so they can be verified again later. Each bot gate result also goes to `vault_audit.jsonl`.
No secret values are stored.

## Slack
One DM for each request, and one for each outcome: approved/denied (with the device), expired, used. Bot deposits get an FYI:
"*morc* added a new entry "X" (id). Add-only; no approval needed." The DM carries the bot name, the action and the entry
label/id, plus a reason when given. It never includes a value. Bot reason text is cleaned of control characters and markdown.

## Failure modes
- **Phone offline, or Tailscale down:** the request expires after 2 min and the bot gets a clean error.
  There is no fallback approver.
- **Lost phone:** revoke it with the existing TOTP device revoke. From then on it cannot sign, and if no device is left everything fails closed (503).
- **Two enrolled phones:** either one can decide. The first decision wins. The audit records which device decided.
- **Server restart:** pending requests survive (`phone_approvals.json`). The rate limiters reset.
- **Clock skew:** the phone shows the server's time to expiry. The existing ±300 s skew check applies to the signature.

## Out of scope
Owner web vault actions (John kept the default: no phone approval). E2E items: the server, and so the bot, cannot read them anyway. iOS push.
WebAuthn passkeys. Batch approval ("approve the next N reads"). nulldo/OOB/power actions, which keep their own gates.
Changing John's own TOTP rules, the add-only rule, `devices.jsonl` or anything under `secrets/`.

## Rollout (after John's OK)
See the ship checklist in the PR descriptions: Firebase setup (John) → place the SA file → merge → APK built with
`google-services.json` → pin → env + restart once → test a bot read of a dummy entry. Rollback: unset `NULLVAULT_PHONE_APPROVAL`
(and the FCM vars), then restart. Bot reads go back to TOTP, exactly as today.

## Firebase setup (John does these himself; about 10 min on a PC)
1. Go to https://console.firebase.google.com, choose **Create a project**, and name it e.g. `nullvault-push`. Turn **off** Google Analytics (not needed).
2. In the project, open **Project settings › General › Your apps › Add app › Android**.
   - **Android package name:** `cloud.nullverse.nullvault` (exactly; this is the app's applicationId).
   - App nickname: `NullVault`.
   - **Debug signing certificate SHA-1:** leave empty. FCM does not need it.
   - Then (optional, for completeness) under **Project settings › Your apps › NullVault › Add fingerprint**, add the release
     signing cert SHA-256 `69a9ba1d…6dcf` (the full value is in the release pins on the server).
3. Click **Register app**, then **Download google-services.json**. Skip the "add SDK" steps; that is my part.
4. Under **Project settings › Cloud Messaging**, make sure **Firebase Cloud Messaging API (V1)** shows **Enabled**. If it
   does not, click the ⋮ menu › **Manage API in Google Cloud Console** › **Enable**. Leave the legacy API disabled.
5. Create a dedicated sender account. Don't use the default firebase-adminsdk one, which has far more rights.
   Go to https://console.cloud.google.com/iam-admin/serviceaccounts and select the same project, then
   **Create service account**, named `nullvault-fcm-sender`.
   - **Role:** **Firebase Cloud Messaging API Admin** (`roles/firebasecloudmessaging.admin`). It only allows sending
     messages and reading delivery data. Add **no other role**.
   - Skip "grant users access". Click **Done**.
6. Open that service account › **Keys › Add key › Create new key › JSON**. A file like `nullvault-push-xxxx.json` downloads.
   **This is a secret.**
7. Send the two files:
   - **google-services.json** (not a secret, but keep it out of chat): upload it to **Files › chatgpt-playground**, or paste it
     into a secret card. I only put it into the app build; it never goes into git.
   - **Service-account JSON** (secret): use a **secret card** addressed to the server only, or a NullVault import. **Never paste it in
     chat, Slack or email.** Then delete the downloaded copy from the PC.
8. Tell me the **Project ID** (shown in Project settings › General, e.g. `nullvault-push-1a2b3`). It is not secret.

## What I do with them (only after John's OK at ship time)
1. Service account: `sudo install -d -o root -g nullink -m 0750 /etc/nullvault-fcm`, then
   `sudo install -o root -g nullink -m 0640 <sa.json> /etc/nullvault-fcm/sa.json`. Nothing goes in `/opt/nullink/secrets`, the repo or a log.
2. Env, through the same Nullink env mechanism as the other `NULLVAULT_*` flags (drop-in / env file):
   `NULLVAULT_PHONE_APPROVAL=1`, `NULLVAULT_FCM_PROJECT_ID=<id>`, `NULLVAULT_FCM_SA_FILE=/etc/nullvault-fcm/sa.json`.
3. Check outbound HTTPS from Nullink to `oauth2.googleapis.com` and `fcm.googleapis.com` (Slack egress already works the same way).
4. App: place `google-services.json` at `app/google-services.json` in my build clone (gitignored), bump to the next free
   versionCode after vc24, run the tests, build the signed release, confirm `BuildConfig.FCM_ENABLED=true`, upload, pin.

## Ship checklist (each step needs John's OK; none are done)
1. John: Firebase steps 1–8 above.
2. Merge nullink #58 and nullvault #23 (ff-only), then fast-forward `/opt/nullink` as morc. No hard reset, no git clean.
3. Build the signed APK with `google-services.json` and pin it on the release channel (back up `release_pins.json` first).
4. Install the SA file (root:nullink 0640) and add the 3 env vars. Back up the old env/drop-in.
5. Restart Nullink once with `nulldo restart`. Check that /health returns 200 and the unit is active.
6. John updates the app, unlocks it, opens **More › Approvals**, taps **Allow** for notifications, and the token registers.
7. Test: a bot reads a **dummy** entry. Expect the notification, approve it, and the bot receives the dummy value without a TOTP code.
   Then deny a second read and let a third one expire. Check `phone_approvals.jsonl` (chain OK) and the Slack DMs.
8. **Rollback:** remove `NULLVAULT_PHONE_APPROVAL` (and the FCM vars) from the env and restart once. Bot reads go back to
   TOTP and deposits are unchanged. With the flag off the code does nothing, so no code rollback is needed. If one is wanted,
   use a revert PR (never a hard reset on prod). The previous APK pin can stay; vc24 keeps working. Remove `/etc/nullvault-fcm/`
   and delete the key in Google Cloud (**IAM › Service accounts › Keys › Delete**) to revoke it.
