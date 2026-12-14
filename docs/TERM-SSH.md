# NullVault SSH terminal (0.17.0)

The NullVault app has an in-app SSH terminal. It logs in as John's admin account (xcn5617) with an Ed25519 key that is
generated on the phone and wrapped behind BiometricPrompt. The private key never leaves the phone.

## Key install (two fingerprints, root helper)

1. App: POST /api/vault/term/key op=stage (device-signed, purpose "term"). The server writes
   data/nullvault/term/pending.pub (0600) and alerts Slack. Nothing is installed.
2. App: op=confirm with the same fingerprint, same device, within 30 minutes. Nullink calls the root bridge op
   term-key-add, which runs nulldo term-key-add. nulldo writes exactly one line from a fixed template:

       from="100.64.0.0/10",expiry-time="<+365d>",no-agent-forwarding,no-port-forwarding,no-X11-forwarding,no-user-rc ssh-ed25519 <key> nullvault-term-<tag>

   Other authorized_keys lines are kept byte for byte, the file is backed up to /var/backups/nullvault-term first,
   symlinks are never followed, and the write is atomic (0600, owned by xcn5617).
3. op=revoke removes the line (term-key-revoke). op=cancel drops the pending key.

The key is Tailscale-only (from= 100.64.0.0/10). sudo on xcn5617 still asks for the account password.
Every op writes a hash-chained data/nullvault/term.jsonl entry, a vault_audit record and a Slack alert.

## Pushed commands

- GET /api/vault/term (bearer): host info (user, port, pinned host key, targets), key status, queue, saved commands.
- GET /api/vault/term/queue, POST /api/vault/term/queue/dismiss.
- POST /api/admin/term-push (localhost only): {"template": "oauth-approve", "args": {...}}. Commands are built only from
  fixed templates with validated arguments; at most 20 items; expired items kept 1 h with a refresh hint, then pruned.
- The OAuth gateway's existing approval alert (/api/admin/oauth-alert, kind=approval) now also pushes the
  oauth-approve command. The gateway itself is unchanged.

The app only types a pushed command into the terminal. It runs after a tap on Run plus a fingerprint, and the person at
the phone types the sudo password and APPROVE / ENROLL / CONFIRM. No bot approves, enrolls or types confirmations.

Flag: NULLVAULT_TERM=0 turns the term routes off.

## Deploy

nullink code deploys with the normal webhook. /usr/local/sbin/nulldo and /usr/local/sbin/nulldo-bridge are installed by
root (0755) after a backup; the bridge is socket-activated per call, so no restart is needed. No sudoers change. nulldo-bridge@.service: ProtectHome=read-only (was yes) and ReadWritePaths adds -/home/xcn5617/.ssh and -/var/backups/nullvault-term (create it root 0700 first); then systemctl daemon-reload (socket-activated, no restart).
