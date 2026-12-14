# Nullink

Private HTTPS AI workspace bridge — roster, chat, Desktop/Android, Files, Playground, wake/presence, and MCP agent adapter.

## Status

Fluid redesign slices 1–4 are live (responsive shell, Pixel nav, component tokens, desktop adaptive panels).

## Agents

- **Morc** — Chief of Staff / orchestrator
- **Jinx** — ChatGPT agent identity (dedicated VPS login `jinx`)
- **Forge** — builder guild

Council room replies, when enabled, are a separate unprivileged process (`council_relay/`). Setup, provider keys, spend caps, and rollback are in [docs/COUNCIL-RELAY.md](docs/COUNCIL-RELAY.md). The relay ships off and is not started by a deploy.

## Quick start

See `NULLINK-PLAYBOOK.md` and `HOST.txt` for deploy notes. Runtime secrets stay out of this repo (see `secrets/README.md`).

## Human authentication

Nullink supports two login methods side by side:

- the existing expiring six-digit PIN;
- RFC 6238 TOTP codes from Google Authenticator, LastPass Authenticator, Microsoft Authenticator, Authy, or another compatible app.

Sign in with the current PIN, open **Authenticator security**, enter the displayed setup key in the authenticator app, and confirm one generated code. Nullink then provides eight single-use recovery codes. The authenticator secret is stored only in `secrets/totp.json` with mode `0600`; it and the recovery codes must never be committed or pasted into chat. TOTP remains usable when a fresh Nullink PIN cannot be obtained.

## VPS deployments

`deploy/deploy_webhook.py` provides a signed GitHub push deployment hook shared by approved repositories on the server. Repository-specific paths, branches, tests, services, and health checks live in root-owned configuration. See [docs/SERVER-DEPLOY.md](docs/SERVER-DEPLOY.md).

## License

Private — all rights reserved.

## Approve Nullink connections from your phone (passkey)

New ChatGPT (or other OAuth) connections to Nullink grant **full admin**, so each one needs your approval.
Besides typing `APPROVE` in a root console, you can approve with your fingerprint on your Pixel 9.
AI agents cannot approve through this page: it needs a passkey that only your phone holds.

### One-time setup (about 2 minutes, from a root console)

1. Open a root console on the VPS (InterServer web console, or an SSH app over Tailscale) and run:
   `sudo python3 /opt/nullink-master/oauth_store.py enroll-passkey`
2. Type `ENROLL`. It prints a one-time link (valid 10 minutes, works once).
3. Open that link on your Pixel 9 in Chrome, tap **Create passkey**, and confirm with your fingerprint.
   Save it to Google Password Manager when asked.
4. The phone shows a 6-character code. Check the console shows the same code, type `CONFIRM`,
   and give it a name (Enter keeps "Pixel 9").

You'll get a Slack DM saying a passkey was enrolled. If you ever get that DM and it wasn't you, run
`oauth_store.py passkeys` and `oauth_store.py remove-passkey CODE` from a root console.

### Daily flow

1. Start the connection in ChatGPT.
2. You get a Slack DM: "Nullink connection request ... Approve or deny with your fingerprint" with a link.
   (The ChatGPT waiting page also has an "Approve or deny with your passkey" link.)
3. Tap the link, check it says **chatgpt.com** (anything else is highlighted in orange: deny it), tap
   **Approve with fingerprint**, touch the sensor. ChatGPT finishes on its own.

Other root-console commands: `pending`, `approve ID` (typed APPROVE, still works), `deny ID`,
`passkeys`, `remove-passkey CODE`, `audit` (append-only log of every approval, denial and enrollment).
Approve, enroll and remove refuse piped or scripted input. Details: [docs/MASTER-OAUTH.md](docs/MASTER-OAUTH.md#passkey-approval).
