# Deploying the Nullchat hub

**This pull request does not deploy, install, start, or configure anything.**
No unit is enabled, no secret is created, no server is contacted. The steps
below are the ones John would follow later, after reviewing the code.

The hub is a separate process. It binds `127.0.0.1:8792` only and refuses any
other address. Nullink is the only front door. Until `NULLCHAT_UPSTREAM` is
set, `https://<nullink>/nullchat/...` is a 404, the same way `/audit` is off
until its upstream is set.

## What gets installed later

| Piece | Where | Notes |
|---|---|---|
| Code | `/opt/nullink` (this repo) | `python3 -m nullchat_hub` |
| Config | `/etc/nullchat/hub.json` | Copy `deploy/hub.example.json` and set absolute paths |
| Roster | `/etc/nullchat/roster.json` | Copy `deploy/roster.example.json` |
| Gate secret | `/etc/nullchat/gate.secret` and the same bytes in `/etc/nullink/nullchat-gate.secret` | One line, mode `0640`, not in git |
| Provider keys | `/etc/nullchat/keys/<provider>` | One key per file, mode `0640`, owner `root`, group `nullchat`. Provision from NullVault. The path may also come from `NULLCHAT_KEY_FILE_*` (the variable holds a path, not the key) |
| Database | `/var/lib/nullchat/hub.sqlite` | Created on first start. The systemd `StateDirectory` is `nullchat` |
| Unit | `deploy/nullchat-hub.service` | User `nullchat`. Not installed by this PR |

Prices in the example are estimates for the local cap, not an invoice. Update
them when a provider's list price changes. A model that is not in `prices`
is refused before any network call.

## Gate

1. Generate one secret locally, for example `openssl rand -hex 32`. Do not commit it and do not paste it into chat.
2. Put the same value in `/etc/nullchat/gate.secret` (the hub reads it at start) and `/etc/nullink/nullchat-gate.secret` (Nullink sends it as `X-Nullchat-Gate`).
3. On the Nullink service only, set:
   - `NULLCHAT_UPSTREAM=http://127.0.0.1:8792`
   - `NULLCHAT_GATE_SECRET_FILE=/etc/nullink/nullchat-gate.secret`
4. Restart Nullink after those two are set. Before that, `/nullchat` stays 404.

Caddy must not proxy to port 8792. The hub has no public listener.

Who can call it once the gate is on:

- John's owner session (PIN or authenticator) → `X-Nullchat-Kind: admin`
- A bearer token John mints with scope `nullchat:use` (not granted by default) → `Kind: owner`
- The Nullchat Android app's NullVault device token (`Authorization: Bearer nvd_…`), if that device is still active in the vault registry → `Kind: owner`, user is the device id. Revoked and flagged devices are refused. The same token does not authenticate any other Nullink path. The app does not need a separate `nullchat:use` token.

Guests and the public portal hosts are refused. The hub still checks the
gate secret itself, so a process on the box that dials `127.0.0.1:8792`
without the secret gets 401 on every API route. `GET /health` on loopback
returns `{"ok": true}` and nothing else, for a local liveness check.

## Order, when John asks for it

1. Create the system user `nullchat` with no login shell and no home worth reading.
2. Install the unit from `deploy/nullchat-hub.service`. Do not enable it yet.
3. Install the config, roster, secret, and empty key files. `python3 -m nullchat_hub --config /etc/nullchat/hub.json --check` prints `key=present` or `key=missing` and never the key.
4. Start `nullchat-hub`. Confirm `curl -sS http://127.0.0.1:8792/health`.
5. Set the two Nullink environment variables and restart Nullink.
6. Sign in as John and open `/nullchat/api/v1/rooms`.

API bots with a missing key file are skipped (`missing_key`) and do not spend.
Slack agents (`morc`, `opie`, `forge`) post into one Slack thread per room with their own bot token and do not spend. The events-router change that forwards their replies is `deploy/slack-events-nullchat.patch`. It is not applied by this deploy. See `deploy/SLACK-ROUTER.md`. Draft manifests for Opie and Forge are not installed.

## Rollback

Unset `NULLCHAT_UPSTREAM` and restart Nullink (`/nullchat` is 404 again). Stop
and disable `nullchat-hub`. The sqlite file can stay; it is not read by
Nullink. Nothing else in this repo has to be reverted for the route to go dark.
The only Nullink edit outside `nullchat_hub/` is the gate import and the three
route lines in `server.py`, plus `nullchat:use` in the scope set.
