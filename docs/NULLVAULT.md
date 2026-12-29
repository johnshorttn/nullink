# NullVault device endpoints (server side)

Design: NullVault DESIGN.md v0.3 (approved by John, 2026-11-12, vault room). Contract: [NULLVAULT-API.md](NULLVAULT-API.md).
Code: `nullvault.py` (+ 4 lines of routing in `server.py`), tests `tests/test_nullvault.py`.

**Off by default.** Every NullVault route answers `404` unless the service runs with `NULLVAULT_ENABLED=1`.
Merging this PR changes nothing in production until that flag is set.

## What it adds
- `POST /api/vault/device/register-challenge` — John's TOTP (consumed, same per-IP lockout as login/step-up) -> 120 s nonce.
- `POST /api/vault/device/register` — attestation chain to a pinned Google root, nonce as challenge, TEE/StrongBox,
  APK pins, device-key signature, 2-device cap -> device token (hash stored only) + Ed25519-signed 30-day lease.
- `POST /api/vault/sync-challenge`, `POST /api/vault/sync`, `POST /api/vault/device/write` — device token + K_dev
  signature + fresh attestation from the same hardware + APK report each time. No TOTP (John's decision 1).
- `GET /api/vault/devices`, `POST /api/vault/devices/<id>/revoke` — owner cookie only; revoke also needs Origin + TOTP.
- Registry `data/nullvault/devices.jsonl`: append-only, hash-chained, 0600 in a 0700 dir.
- Alerts: Slack DM to John (existing `slack_call` path) on register / refuse / flag / revoke; off while the flag is off.

v0.3 rules: root, unlocked bootloader, SelfSigned/Unverified boot, Developer options and ADB are **accepted and recorded**
(`assurance: reduced`). Refused: Failed boot, software-only attestation, imported keys, an unpinned or revoked
versionCode, wrong signing cert or APK hash (reported or attested), `debuggable`, and tamper findings
(debugger/tracer/Frida/Xposed in the app's process).

## Config
| Env | Default | Meaning |
| --- | --- | --- |
| `NULLVAULT_ENABLED` | `0` | `1` turns the routes on |
| `NULLVAULT_LINKS` | `0` | `1` adds links + projects (sync, signed writes, discovered-site and repo suggestions) |
| `NULLVAULT_FILES` | `0` | `1` adds device Files access (fingerprint files session, Range downloads, signed uploads/deletes) |
| `NULLVAULT_STATUS` | `0` | `1` adds the device server-status card (`GET /api/vault/status`, status-only `nvs_` tokens) and the down-alert monitor |
| `NULLVAULT_STATUS_SERVICES` | built-in list | comma list of systemd units to show (or `data/nullvault/status_services.json`) |
| `NULLVAULT_STATUS_PRIV` | `0` | `1` adds `GET /api/vault/status/privileged` (journal errors, containers, disks/SMART, users/processes, failed logins) through the root nulldo-bridge; needs the health-* nulldo verbs (docs/HEALTH-PRIVILEGED-INSTALL-PLAN.md) |
| `NULLVAULT_STATUS_MONITOR` | `1` | `0` turns off the 60 s Slack down-alert monitor (status card still works) |
| `NULLVAULT_NOTES` | `0` | `1` adds encrypted project notes (needs `NULLVAULT_LINKS=1`) |
| `NULLVAULT_CHAT` | `0` | `1` adds Nullink rooms on the phone (10-min fingerprint chat session, polling) |
| `NULLVAULT_APPROVALS` | `0` | `1` adds the approvals queue (GitHub PRs via `secrets/github_token.txt`; NullAxis placeholder) |
| `NULLVAULT_APPROVALS_GITHUB_REVIEW` | `1` | `0` records decisions only, never submits a GitHub APPROVE review |
| `NULLVAULT_APPROVALS_GITHUB_OWNER` | `johnshorttn` | account whose open PRs are listed |
| `NULLVAULT_ACTIONS` | `0` | `1` turns on quick actions (still nothing runs until the allowlist names an action) |
| `NULLVAULT_ACTIONS_ALLOW` | empty | comma list of `nullvault_actions.CATALOG` names; set only with John's OK |
| `NULLVAULT_SERVER_LABEL` | hostname | default server label for new links and discovered sites |
| `NULLVAULT_DISCOVERY_CADDY` | `1` | `0` skips the Caddy admin API probe (then Caddyfile, then seed file) |
| `NULLVAULT_DEVICE_CAP` | `2` | active (non-revoked) devices |
| `NULLVAULT_PATCH_FLOOR` | `202401` | minimum attested OS patch (YYYYMM) |
| `NULLVAULT_DEBUG_CERTS` | empty | **off.** Comma-separated debug signing certs. See below. Leave unset on the server John uses day to day |
| `NULLVAULT_GRANTS` | `0` | `1` turns on the NVT-02 one-time grant relay (pair targets, sealed request/grant queue) |
| `NULLVAULT_GRANT_NTFY_URL` | empty | optional https ntfy base URL for a content-free grant wake (NVT-03) |
| `NULLVAULT_GRANT_NTFY_TOPIC` | empty | ntfy topic; wake body is only the opaque `request_id` |
| `NULLVAULT_GRANT_NTFY_TOKEN` | empty | optional Bearer token for the ntfy publish |
| `NULLVAULT_ALERTS` | `1` | `0` silences Slack alerts |
| `NULLVAULT_STATUS_FETCH` | `1` | fetch Google's attestation revocation list (24 h cache in `data/nullvault/attestation_status.json`) |
| credential `nullvault_lease_key` | — | Ed25519 seed (base64, 32 bytes) via systemd `LoadCredential`; `NULLVAULT_LEASE_KEY_FILE` for tests |

Release pins: `data/nullvault/release_pins.json` (example: `deploy/nullvault/release_pins.example.json`), managed with
`python3 nullvault.py pin-add --version-code N --cert-sha256 HEX --apk-sha256 HEX [--channel test]`.

### Debug builds (`NULLVAULT_DEBUG_CERTS`, off by default)

A debug APK is not a pinned release. Registration answers `apk_mismatch` for one of these, in order: the package is not the pinned package (`cloud.nullverse.nullvault` today; Nullchat is `cloud.nullverse.nullchat`), the versionCode is not in `release_pins.json`, the signing cert or APK hash does not match that pin, or `debuggable` is true. A hardware attestation whose app id disagrees is `apk_mismatch:attested_*`. TOTP, the Google attestation chain, and the device-key signature are still required either way.

John's own test installs (Pixel 9, Galaxy Tab A) need the debug keystore's signing-cert SHA-256 on the allowlist, bound to the app's package, and only while he is installing debug builds:

```
NULLVAULT_DEBUG_CERTS=cloud.nullverse.nullchat:<64 hex sha256 of the debug signing cert>
```

A bare `<64 hex>` (no package) applies only to the package in `release_pins.json`. While that variable is set, a build whose reported cert is on the list is accepted only if the attestation's `signature_digests` are that same cert and the attested package matches. The APK hash pin and the `debuggable` refusal are skipped for that cert, because a debug APK changes every compile. An explicitly revoked versionCode is still refused. Frida, a debugger in the process, and every other tamper finding are still refused. Unset the variable to restore the release rules. Do not put a release cert in this list: that would skip the hash pin for anything signed with it.
Pinned Google roots: `nullvault_roots/google_roots.crt` (RSA root f92009e853b6b045 and "Key Attestation CA1"; matched by public key).

Library note: X.509 parsing, ECDSA and Ed25519 use `cryptography`, already a server dependency (vault AES-GCM).
The Android KeyDescription extension is parsed with a small stdlib DER reader in `nullvault.py`. No new dependency.

## Deploy (only after John's OK; not done by this PR)
1. Merge; let the normal deploy hook update `/opt/nullink`. Flag still off -> routes 404 (verify with `curl`).
2. Lease key (root): `install -d -m 700 /etc/nullink/nullvault && python3 /opt/nullink/nullvault.py gen-lease-key --out /etc/nullink/nullvault/lease.key`
   (prints nothing secret), then add to the nullink unit drop-in:
   `LoadCredential=nullvault_lease_key:/etc/nullink/nullvault/lease.key`.
3. Pins (as nullink): `python3 nullvault.py pin-add --version-code 1 --version-name 0.1.0-test --channel test --cert-sha256 <cert> --apk-sha256 <apk>`
   using the values in the app PR / `deploy/nullvault/release_pins.example.json`.
4. Turn on: `Environment=NULLVAULT_ENABLED=1` in the drop-in, `systemctl daemon-reload && systemctl restart nullink`.
   Check health, login and Files still work; `curl -s -o /dev/null -w '%{http_code}' -X POST https://…/api/vault/sync-challenge` -> 401.
5. **Append-only (John's decision 6, do at this step, not before):** after the first registration creates the file,
   `chattr +a /opt/nullink/data/nullvault/devices.jsonl` (root). The code only ever opens it with `O_APPEND`, so this
   is compatible. To rotate or repair it later, root must `chattr -a` first.

## Stage 1 deploy (Links, Projects, Files; app 0.2.0-test, versionCode 2)
1. Fast-forward `/opt/nullink` to the merge; restart Nullink. Sub-flags off -> the new routes 404, v1 app keeps working.
2. Pins (as nullink), **keep v1**: `python3 nullvault.py pin-add --version-code 2 --version-name 0.2.0-test --channel test --cert-sha256 69a9ba1d…6dcf --apk-sha256 3049cbb4…2c9d`.
   Without it the live server refuses 0.2.0-test with `apk_mismatch:version_not_pinned` (refused, not flagged or wiped).
3. Add `NULLVAULT_LINKS=1` and `NULLVAULT_FILES=1` next to `NULLVAULT_ENABLED=1`; daemon-reload; restart Nullink.
4. Optional seeds (only if neither the Caddy admin API nor the Caddyfile is readable by nullink):
   `data/nullvault/discovered_sites.json`, `data/nullvault/repo_catalog.json` (examples in `deploy/nullvault/`).
5. Rollback: drop the two sub-flags (routes 404, phones keep their local links) or revert the merge.

## Stage 2 deploy (Status, Notes; app 0.3.0-test, versionCode 3)
1. Fast-forward `/opt/nullink`; restart Nullink. New flags off -> `/api/vault/status*` 404, notes not in sync, v1/v2 apps unaffected.
2. Pins (as nullink), **keep v1 and v2**: `python3 nullvault.py pin-add --version-code 3 --version-name 0.3.0-test --channel test --cert-sha256 69a9ba1d…6dcf --apk-sha256 69e368c0…b053`.
3. Add `NULLVAULT_STATUS=1` and `NULLVAULT_NOTES=1` to the drop-in; daemon-reload; restart Nullink.
4. Optional: `data/nullvault/token_expiry.json` (example `deploy/nullvault/token_expiry.example.json`): names, kinds and expiry dates only, never values.
5. Rollback: drop the two flags (routes 404, monitor stops; phones keep local notes until next sync) or revert the merge.

Status reads only what the `nullink` user can already read: `/proc` (uptime, load, memory), `statvfs` of `/` and
the Nullink dir, unprivileged `systemctl show` (ActiveState/SubState only), the public TLS certificates served on
127.0.0.1:443, and the admin seed above. **Left out (would need extra privileges):** journal errors of other units
(adm/systemd-journal group), docker container state (docker socket), SMART/disk hardware health (root), other
users' processes and failed-login counts (root). They are listed in the response's `omitted` field.

Down alerts are **not true push**: no Firebase/FCM. The server sends a Slack DM through the existing alert path on a
down/up transition (watched unit not active, or disk >= 95%), at most one per unit and direction per 30 min, no alert
for the state found at start-up. The phone can opt in to a WorkManager check every 15 min (Android minimum, Doze may
delay it) that raises a local notification.

## Stage 3 deploy (Chat, Approvals, Quick-actions framework; app 0.4.0-test, versionCode 4)
1. Fast-forward `/opt/nullink`; restart Nullink. New flags off -> `/api/vault/chat/*`, `/api/vault/approvals*`, `/api/vault/actions*` 404.
2. Pins (as nullink), **keep v1-v3**: `python3 nullvault.py pin-add --version-code 4 --version-name 0.4.0-test --channel test --cert-sha256 69a9ba1d…6dcf --apk-sha256 4719348d…c6f6`.
3. Add `NULLVAULT_CHAT=1` and `NULLVAULT_APPROVALS=1` to the drop-in; daemon-reload; restart Nullink. Do **not** add `NULLVAULT_ACTIONS` or an allowlist without John's OK.
4. New append-only logs (created on first use): `data/nullvault/approvals.jsonl`, `data/nullvault/actions.jsonl`. Optional (root): `chattr +a` on them after they exist.
5. Rollback: drop the two flags (routes 404) or revert the merge. The logs can stay.

Chat: the existing `/api/messages` API only takes an owner cookie or `nl_` token, so device access is a separate,
flag-gated route over the same message store with the same send side effects. One fingerprint + device signature
opens a 10-minute `nvc_` session (memory only); the app asks for a tap-to-confirm on every send; polling only.

Approvals: GitHub access is whatever `secrets/github_token.txt` already allows (checked read-only 2026-11-12: it
exists, nullink can read it, it is a fine-grained token for johnshorttn). No token -> "unavailable", none listed.
A decision is fingerprint + device signed, bound to repo/number/head SHA, and appended with its signature to
`approvals.jsonl`. `approve` then submits a GitHub `APPROVE` review only if the token allows it; GitHub refuses
reviews on your own PRs, so those are recorded but not reviewed (`own_pr`). Nothing ever merges.
NullAxis: placeholder only (work on hold; no local endpoint exists on this server; nothing is contacted).

### Quick actions: proposed allowlist (needs John's OK; shipped empty, flag off)
Permission check (read-only, 2026-11-12): `sudo -l` as nullink allows `NOPASSWD: /usr/local/sbin/nulldo` (from a
login shell). But `nullink.service` runs with `NoNewPrivileges=yes` and an empty `CapabilityBoundingSet`, and sudo
refuses under no-new-privileges (verified with `setpriv --no-new-privs sudo -n -l` as nullink: "The 'no new
privileges' flag is set, which prevents sudo from running as root"). So nothing that goes through sudo can run
from inside the Nullink process today.

| Action (CATALOG name) | argv | Works with current permissions? |
| --- | --- | --- |
| `nullink-health` | `curl -sS -m 5 http://127.0.0.1:8766/health` | **Yes** (no privilege; same data as public `/health`) |
| `nullink-status` | `systemctl show nullink.service --property=…` | **Yes** (unprivileged `systemctl show`; same as the Status card) |
| `nulldo-status` | `sudo -n /usr/local/sbin/nulldo status` | **No**: sudoers allows it, but NoNewPrivileges blocks sudo from the service |
| `nulldo-health` | `sudo -n /usr/local/sbin/nulldo health` | **No** (same); `nullink-health` gives the same answer without sudo |
| `nulldo-journal` (lines 1-200) | `sudo -n /usr/local/sbin/nulldo journal N` | **No** (same). Without nulldo, nullink cannot read its unit's journal either (not in adm/systemd-journal) |
| `nulldo-restart` | `sudo -n /usr/local/sbin/nulldo restart` | **No** (same). Also note: it restarts the process serving the request, so the phone gets no answer; check health after |
| token renewal (chatgpt-mcp / mcpgw-upstream-readonly) | — | **Left out**: no renewal script exists on the server (only `mcpgw-approvals` / `mcpgw-tenants`, which require root) |

Ways to make the nulldo rows work (each is a permission change, so John's OK first; none done):
(a) drop `NoNewPrivileges=yes` from nullink.service (weakens the whole service's sandbox; not recommended), or
(b) a small root-owned helper unit (e.g. socket-activated `nulldo` bridge on a unix socket only nullink can open)
that accepts the same fixed action names, or (c) a systemd path/timer unit that runs one fixed nulldo action.
Recommended first allowlist if John agrees: `NULLVAULT_ACTIONS=1`, `NULLVAULT_ACTIONS_ALLOW=nullink-health,nullink-status`.

## Rollback
- Fast: remove `NULLVAULT_ENABLED=1` (or set `0`) and restart. All routes 404 again; devices wipe at their lease end.
- Full: revert the merge commit and redeploy. `data/nullvault/` can stay (inert) or be archived by root
  (`chattr -a` first if it was set).
- Revoke a single phone any time: Nullink owner session -> `POST /api/vault/devices/<id>/revoke` with a TOTP code.
  Web: Vault tab -> Devices -> Revoke (one device) or Revoke all / Revoke selected (`POST /api/vault/devices/revoke-batch`, one code for the set).

## Honest limits
- Not end-to-end: the server decrypts entries for sync, same exposure as today's vault.
- On rooted phones the attested app id comes from the OS, which root controls; the reduced-assurance badge,
  revoke, 2-device cap and alerts are the backstop (DESIGN §7).
- Nonces live in memory; a restart invalidates outstanding ones (clients just ask again).
- Play Integrity skipped (decision 5).

## 0.7.0: server-driven commands and layout sync (2026-11-14)

**Commands.** `GET /api/vault/actions` (device bearer) is the only source of the phone's command list. Each allowlisted
command is sent as `{id, name, label, description, group, confirm, privilege, params, args}`, where `params` is a
JSON-Schema subset (`{"type":"object","properties":{...},"required":[...],"additionalProperties":false}`; properties are
`integer` with `minimum`/`maximum`/`default`, or `string` with `enum`/`default`). `args` is the 0.6.0 form, kept for
older phones. `version` is a hash of the list, so it changes when a command is added, removed or edited. The argv,
timeouts and limits never leave the server. `POST /api/vault/actions/run` is unchanged (fresh K_dev signature with
purpose `action`, allowlist check, rate limits, `actions.jsonl` run/result, `device_action` audit, alert), and the
arguments are validated against the same `params` schema. The allowlist is still only the systemd drop-in.

**Layout sync (optional, off by default on the phone).** `GET /api/vault/layout` and `POST /api/vault/layout`
(device bearer; not a security setting, so no fingerprint) hold one non-secret document per owner in
`data/nullvault/layout.json` (nullink 600): `{"layout": {v, buttons[], groups[], start}, "updated_at_ms", "device_id"}`.
The shape is checked strictly (≤10 buttons, ≤5 per row, 2 rows, short labels and icons, page names, no unknown keys,
8 KB cap). The most recent change wins (the phone's change time, clamped to server time + 5 min). Audit event:
`device_layout_set`. Delete the file to clear it.

**Signed config bundle.** `GET /api/vault/config` (device bearer) returns `{"bundle": {"payload", "sig"}, "version"}`.
`payload` is canonical JSON `{kind:"nullvault-config", v:1, version, issued_at, config}` signed with Ed25519 by a
dedicated key at `secrets/nullvault_config_signing.key` (nullink 600; not the device or E2E keys; created with
`nullvault.py gen-config-key`, which prints only the public key). The public key is pinned in the APK; the phone rejects
unsigned, badly signed, schema-invalid and rollback bundles (older version, or same version with different bytes) and
keeps its last good cache. Sections: `status_checks` (services, interval, down_after), `alerts` (server_down,
approval_waiting, quick_action_run, quiet hours), `approvals` (kinds, confirm text, whether the phone may decide),
`chat` (bots/sessions), `files` (suggested-tag rules), `links` (auto-category rules), `password_health` (min length,
stale days, reuse check, weak bits; evaluated on the phone). Defaults are built from the live services/bots; overrides go
in `data/nullvault/config.json`; `data/nullvault/config_state.json` holds the monotonic version (bumped when content
changes). Security policy is hardcoded in the APK (fingerprint window, tamper checks, E2E crypto, wipe/lock, cert pin,
device cap) and forbidden or unknown keys are ignored by the phone and refused by the server. `nullvault.py config-show`
prints the public key and version. If the key is lost, generate a new one and ship an APK pinning the new public key.

## 0.8.0: bot-to-vault import queue (2026-11-14)

John (11:21 PM ET): "Build an import tool that bots can access to add an entry. Have it submitted like an approval
import. It would show up as an alert saying import needed. Then I sync and process it." Code: `nullvault_import.py`.

- **Phone import key.** After unlock + Sync (E2E on), the phone makes an X25519 key pair. The private half stays in the
  phone's SQLCipher database, sealed with the vault key; the public half is published with a K_dev-signed request
  (fingerprint, purpose `import_key`) to `POST /api/vault/import/key`. The server keeps the signed envelope, and hands
  out keys only for active devices, so revoking a phone removes its key. "New key" in Settings › Bot imports rotates it.
- **Submitters.** Import-only tokens (`nlvi_…`, SHA-256 in `data/nullvault/import_tokens.json`, minted with
  `nullvault.py import-token-add --name … --label … --out <new 0600 file>`; never printed). Scope `vault:import`:
  `GET /api/vault/import/keys`, `POST /api/vault/import/submit`, `GET /api/vault/import/status` (own submissions only).
  Every other route rejects the token. Limits: 20 submissions/hour and 20 pending per token, 48 KB sealed per device,
  256 KB request, title 1–120 chars, type `login|note|secret|key`, no unknown fields (no target id, so no overwrite).
- **Sealing (client side).** Verify the key's device signature against `device_pubkey_spki` (`verify_publication`),
  then X25519(ephemeral, phone) → HKDF-SHA256(salt = epk‖phone pub, info `nullvault-import-v1`) → AES-256-GCM with
  AAD `nullvault-import-v1|import_id|submitter|device_id|kid`. Body `{v:1, type, title, fields}`.
  **The title and type are metadata the server (and the Slack alert) can see: keep secrets out of titles.**
- **Server storage.** `data/nullvault/imports.json` (metadata) and `data/nullvault/imports/<id>.json` (sealed blob
  only). The server has no key that opens a blob.
- **Alert.** Each submission sends the Slack DM "Import needed. <bot> sent "<title>" (<type>)…"; the phone shows the
  count on the Approvals badge and lists them at the top of Approvals after open/Sync.
- **Approve / reject.** `GET /api/vault/import/pending` (device token) → review decrypted in memory → Approve = K_dev
  fingerprint `POST /api/vault/import/decide` with a new E2E entry (ver 1, phone-chosen new id; an existing id is
  refused) → the server stores it with `add_only: true` and returns it as read from disk → the phone decrypts and
  compares → `POST /api/vault/import/ack` (K_dev or the window session key, read-back SHA-256) → the sealed blob is
  deleted. Reject (fingerprint) deletes the blob. For the config-signing key the phone also checks that the key's
  public key equals the one pinned in the APK before Approve is enabled.
- **Imported entries.** Approve still stores `add_only: true` plus `imported_from` as provenance. The phone owner's
  device-signed update/delete may change or remove that entry (the flag is kept on update). Bots stay add-only on the
  import queue: the import token can only submit sealed imports. Owner web PATCH/DELETE, `save_vault_snippet`,
  default `delete_vault_snippet` and label rename still refuse imported entries.
- **Expiry.** Pending imports expire after 7 days (a week covers a phone left at home over a weekend; an unopened secret
  shouldn't sit on the server longer). Expired blobs are purged on every import call and hourly; decided/expired
  metadata is dropped after 30 days. `nullvault.py import-purge` runs it by hand.
- **Audit.** `import_submit`, `import_approve`, `import_ack`, `import_reject`, `import_expire`, `import_purged`,
  `import_key_published`, `import_token_added/revoked`, `import_auth_failed`: ids, sizes and device ids only.
- **Submit CLI.** `nullvault.py import-submit --file-ref config-signing-key` (as nullink) seals the config-signing key
  file, read in memory only, and submits it as "NullVault settings-signing key (v12)" with the Forge token
  (`secrets/nullvault_import_forge.token`). Only named references exist; no paths. It prints ids only.

## 0.9.0: item types in the import queue (app 0.9.0-test, versionCode 14)

- **Types.** `type` can be a legacy id (`login`, `note`, `secret`, `key`), a built-in template id (`nv.<name>`) or a custom template id (`c.<name>`), matching `^(nv|c)\.[a-z0-9_]{1,40}$`. `validate_doc` checks the structure and never echoes values.
- **Doc v2.** `{"v":2,"type":"nv.server","title":"…","fields":{"host":"…","password":"…"},"extra":[{"label":"…","kind":"text","value":"…"}],"notes":"multi-line…","tags":["…"],"template":{…optional custom def…}}`. It is sealed exactly like v1 (X25519-HKDF-SHA256-A256GCM). The server only stores ciphertext.
- **Submit CLI.** `nullvault.py import-submit-doc --doc-file -` (as nullink) reads the JSON doc on stdin, seals it to the approved device and prints only the import id, type and status. It returns exit 2 for an invalid doc. Use `--check` to validate only.
- **No server schema change.** Typed records travel inside the E2E entry blob, so sync and backups are unchanged. Existing legacy and E2E entries need no migration. A 0.8.0 phone shows v2 imports as "unsupported import version" until it's updated.
- **Pinning.** Prod still pins versionCodes ≤13, so a vc14 build syncs only after John OKs adding the pin.

## 0.10: Reports (app 0.10.0-test, versionCode 15)

- **What:** one Reports list in NullVault and in the Nullink web Vault tab. It covers portal reports (`/srv/nullverse-reports/*.html`), bot work reports and Page snapshots (`data/reports/items`). Reports are not vault secrets and are not end-to-end encrypted, same as the portal reports today. Nothing here touches entries, keys or E2E blobs.
- **Delete:** a confirmation that names the report, then (on the phone) one fingerprint. The request carries the confirmed title, and the server refuses (`409 title_mismatch`) if it doesn't match. The report moves to `data/reports/trash/<trash_id>/`, so it 404s at `/reports/` at once. **Restore** moves it back and refuses to overwrite (`409 name_taken`). Nothing is purged.
- **Routes:** phone `GET /api/vault/reports`, `GET /api/vault/reports/content?id=` (device token), `POST /api/vault/reports/act` (K_dev, purpose `report`, payload `report:{op,id,title|trash_id}`). Web (owner cookie, not guest; POSTs need an allowed Origin and no Authorization header): `GET /api/reports`, `GET /api/reports/view?id=` (served with a `sandbox` CSP), `POST /api/reports/delete|restore|upload`. `/api/portal/reports` and `/reports/<name>` are unchanged.
- **Add path:** `nullvault.py report-add --kind bot|page --file PATH|- [--filename --title --source --by]` (as nullink; .md/.html/.txt, ≤2 MB), `report-list`, and `report-restore --trash-id`. Owner web upload: `POST /api/reports/upload`.
- **0.14 tags + batch delete** (John 1:45/1:46 PM ET: "add tags for view only … batch delete where I can tick a checkbox and delete with 1 auth"; "View only means to only show those reports from tags, such as bots or server"). Tags are view filters only, never permissions. Built-in auto tags `bots` (bot/work reports) and `server` (watchdog/health/ops/status words), plus `portal`/`page`, `bot:<name>`, `guild:<name>`; derived per listing, never stored. User tags (≤10, `[a-z0-9 ._-]`, ≤24 chars, no `:`) live in the sidecar `DATA/reports/tags.json`; report files are never rewritten; a delete carries them into the trash meta, a restore puts them back. Set/clear: phone `POST /api/vault/reports/tags {id,tags}` (device token, like layout sync), web `POST /api/reports/tags`; `report-add --tag X`. Filter: `GET …/reports?tag=a&tag=b` (any of). Batch delete: phone `report:{op:"delete_batch",items:[{id,title}]}` in the same K_dev-signed purpose `report` envelope (one fingerprint, one nonce), web `POST /api/reports/delete-batch {items}`; ≤50 items; each item goes through the same named delete to the trash; returns `{ok,deleted,failed,results:[{id,ok,trash_id|error}]}`.
- **Pages:** the server can't reach private Pages. A bot exports one only when asked: it reads the Page, writes a static HTML snapshot (no scripts) and adds it with `report-add --kind page --source <page url>`.
- **Prod prerequisites** (not applied): see `docs/REPORTS-PROD-PLAN.md`. Until the folder ACL is in place, deleting a portal report answers `503 portal_read_only` and nothing moves.


## 0.11.0 reboot quick actions (Low / Medium / Hard)

Server-side catalog entries `power-low`, `power-medium`, `power-hard` (group "Reboot"), **off by default** (not in the
prod allowlist; without the root helper socket every run returns `needs_privilege`). The list carries per-action flags
(`destructive`, `danger`, `requires_confirm`, `requires_biometric`, `expected_downtime_s`, `reboot_window_s`,
`cooldown_s`), and the app renders from those alone. A run is the usual fingerprint-signed device request (purpose `action`);
the server sends a fixed op to `/run/nulldo-bridge/bridge.sock` (root socket-activated bridge in `deploy/nulldo-bridge/`),
which runs the shared `nulldo reboot-low|medium|hard` verbs (also used by the direct-SSH fallback). Cooldowns
(Low 2 min, Medium 10 min, Hard 30 min) are persisted, so a Nullink restart does not reset them; a refusal is 429
`cooldown` with `retry_after_s`. Everything is audited. Rollout, the exact Medium unit list and rollback:
`docs/REBOOT-ACTIONS-PROD-PLAN.md`.

## 0.18.0: Universal One-Time Grants (NVT-02) and ntfy wake (NVT-03)

Phone client: johnshorttn/nullvault `0.18.0` (`main` `11521c7`). Server code: `nullvault_grants.py`. Tests: `tests/test_nullvault_grants.py`.
Contract: [NULLVAULT-API.md](NULLVAULT-API.md) v18.

**Off by default.** `NULLVAULT_GRANTS=1` (and `NULLVAULT_ENABLED=1`) turns the routes on. Merging this change does nothing in production until that flag is set.

- Pair / put / deny / revoke: K_dev signed envelopes, purpose-bound single-use nonces, never the window session key.
- Targets claim a scoped `nvgt_` token after pair; the server stores only SHA-256 in `data/nullvault/grant_targets.json`.
- Cap 15 active targets per phone. Revoking a target or the owning phone deletes its queue and kills the token.
- Context blobs (`nullvault-grant-ctx-v1`, up to 3 MB ciphertext) and grant blobs (`nullvault-grant-v1`) are burn-after-read or TTL-swept (120–180 s).
- Optional ntfy publish carries only the opaque `request_id`.
- Audit logs ids only. Do not enable the flag or ntfy on the live server without John's OK.
