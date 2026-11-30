# NullVault direct-SSH fallback (c): install and rollback (APPROVED by John 2026-11-30 11:29 AM ET)

From `PROPOSAL-WATCHDOG-OOB-REBOOT.md` §(c). John's choices (2026-11-30 10:27 AM ET):
* **One Ed25519 key per action** (Low, Medium, Hard), each forced to its own action.
* Each private key is wrapped by an Android Keystore AES-256-GCM key that needs a strong fingerprint.
* `from="100.64.0.0/10"`: the whole tailnet.
* **No sshd login-setting changes.**
* The nulldo `reboot-*` verbs are **shared** with the quick actions (`REBOOT-ACTIONS-PROD-PLAN.md`), and so are the Medium
  list and the cooldowns. Medium covers the bot services plus `nullmail.service`, then Redroid and ws-scrcpy with
  `docker restart`, keeping the 0.8 CPU / 256-share cap, then Nullink last. The DeepSeek bridge is excluded.
* The new host pieces are not touched. nullink-watchdog keeps calling the unchanged `nulldo restart`. softdog is left
  to PID 1. Hard is a plain `systemctl reboot`, and sysrq is never used.

No sshd_config, firewall, Caddy, DNS or Nullink-unit changes.

## Pieces (all in the repo)

| File | Installed as | What |
|---|---|---|
| `deploy/nvoob/setup-nvoob.sh` | (run once) | Creates the user and dirs and installs everything below. Dry-run unless `--apply`. Backs up nulldo first. |
| `deploy/nvoob/nvoob-action` | `/usr/local/sbin/nvoob-action` root 0755 | Forced command (dispatcher). |
| `deploy/nvoob/nullvault-oob.sudoers` | `/etc/sudoers.d/nullvault-oob` root 0440 | `nvoob` → exactly three nulldo verbs, no args. |
| `deploy/nulldo/nulldo` (+ `nulldo.diff`) | `/usr/local/sbin/nulldo` root 0755 | Shared `reboot-*`, the `nvoob` caller rule, `oob-key-*`. |
| `deploy/nvoob/authorized_keys.template` | (documentation) | The line shape. Lines are only ever built by `nulldo oob-key-add`. |
| `deploy/nulldo-bridge/*` | from the quick-actions PR | Lets sandboxed Nullink reach `nulldo oob-key-*` (rotation). |
| `nullvault_oob.py` | Nullink code | `GET /api/vault/oob-keys` and `POST /api/vault/oob-keys/act` (flag `NULLVAULT_OOB`, off by default). |

User `nvoob`: system user with its own group, password locked, shell `/bin/sh` (forced commands need a shell), home
`/var/lib/nvoob`, `.ssh` root:nvoob 0750, `authorized_keys` **root:root 0644** (nvoob can't edit its own keys;
`StrictModes yes` accepts root ownership), state `/var/lib/nvoob/state` nvoob 0700 (nonces, audit).

## sudoers: `/etc/sudoers.d/nullvault-oob` (`visudo -c -f` passes locally)

```
Defaults:nvoob env_reset, !lecture
nvoob ALL=(root) NOPASSWD: /usr/local/sbin/nulldo reboot-low "", /usr/local/sbin/nulldo reboot-medium "", /usr/local/sbin/nulldo reboot-hard ""
```
`""` means no arguments are allowed. `/etc/sudoers.d/nullink-nulldo` is unchanged.

## nulldo diff (shared with the quick actions)

See `deploy/nulldo/nulldo.diff` against prod sha256 `b245923d…7216`. For this feature it adds:
`ALLOWED_CALLERS += nvoob`, `CALLER_ACTIONS = {"nvoob": {reboot-low, reboot-medium, reboot-hard}}`, and `oob-key-*` for
root or nullink only. The key ops are:
* `oob-key-add`: reads `pending-ACTION.pub` with O_NOFOLLOW (a small regular file owned by nullink) and strict-regex
  validates it as an ed25519 key of exactly 68 base64 chars. It builds the line from its fixed template with
  generation = max(current, present, revoked) + 1. At most two lines per action.
* `oob-key-retire`, `oob-key-rollback`, `oob-key-revoke`, `oob-key-status`.

## authorized_keys lines (built by nulldo; never pasted by hand)

```
restrict,no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding,no-user-rc,from="100.64.0.0/10",expiry-time="<add+120d>",command="/usr/local/sbin/nvoob-action low <N>" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI<43> nullvault-oob-low-g<N>
restrict,no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding,no-user-rc,from="100.64.0.0/10",expiry-time="<add+120d>",command="/usr/local/sbin/nvoob-action medium <N>" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI<43> nullvault-oob-medium-g<N>
restrict,no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding,no-user-rc,from="100.64.0.0/10",expiry-time="<add+120d>",command="/usr/local/sbin/nvoob-action hard <N>" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI<43> nullvault-oob-hard-g<N>
```
`from=100.64.0.0/10` can't be spoofed from the internet: the `ts-input` chain drops 100.64/10 unless it arrives on
tailscale0. The test suite runs these exact lines through a real OpenSSH sshd. Results: the probe and run work, a replay
gets 65, a client-chosen command gets 64, a pty is refused, `-L` forwarding is refused, and a connection from outside `from=` is refused.

## Exit codes (dispatcher) and what the app does

| rc | code | app |
|---|---|---|
| 0 | OK | Action started. The app runs the health poll (same reboot-window card). |
| 10 | PROBE_OK | Rotation step only. |
| 64 | BAD_REQUEST | Show the error, no retry. |
| 65 | EXPIRED (outside ±120 s, or nonce reused; prints `server_time=`) | **Refresh and retry once**: fresh nonce, timestamp corrected by the server_time skew, no second fingerprint (the key was unwrapped once for this operation). |
| 69 | BUSY (the shared nulldo cooldown, `retry_after=`) | "Ran recently; it can run again in N min." No retry. |
| 70 | ACTION_FAILED | Show it, and offer the next tier or the InterServer panel. |
| 75 | STALE_KEY_REFRESHABLE (older generation during a rotation overlap) | **Retry once**: use a newer local key if there is one, else `accept-stale` (an emergency is never blocked by a rotation). |
| 77 | REFUSED (revoked or unknown generation, or an SSH auth failure) | Never retry. "Key refused: re-enroll while the server is healthy." |
| — | transport / host-key mismatch | No retry. A host key that doesn't match `SHA256:AidnqzUjcLmU714r+UOhGdcRbhGJXF5qBGmFUsa27MY` is never connected to. |

Replay guard: the nonce is burned before anything runs (kept for 2 × window), and the timestamp must be within ±120 s.
Audit: one JSON line per attempt in `/var/lib/nvoob/state/audit.jsonl` (with the peer tailnet IP), plus nulldo's
`/var/log/nulldo.log` (caller nvoob). sudo also logs to the auth log.

## Rotation (two-phase, the server is the source of truth)

The source of truth is `/etc/nullvault-oob/generations.json` plus the authorized_keys lines. Per action:
1. stage (phone, fingerprint-signed, purpose `oob`): pubkey → `pending-ACTION.pub` → bridge → `nulldo oob-key-add`.
   Now both the old line and the new one work; the old one returns 75.
2. probe with the new key: `PROBE_OK gen=N+1`.
3. confirm `{gen}`. Nullink checks that gen == the server's current generation (409 otherwise), then `oob-key-retire`.
   The app deletes the old Keystore alias only after this step.
4. If the probe failed: rollback (the new line is removed, and current goes back to N). The old key is never removed before a successful probe.
Revoke one action: `oob-key-revoke ACTION`. The other actions keep working. First enrolment is the same flow from gen 0.

## Install (after John's OK; as root, from the merged repo)

```sh
cd /opt/nullink/deploy
bash nvoob/setup-nvoob.sh            # dry run: read the plan
sudo bash nvoob/setup-nvoob.sh --apply
sudo -u nvoob test -w /var/lib/nvoob/.ssh/authorized_keys && echo BAD || echo "ok: nvoob can't edit its keys"
# Nullink routes (also needs nulldo-bridge from the quick-actions plan):
sudo sed -i '$a Environment=NULLVAULT_OOB=1' /etc/systemd/system/nullink.service.d/nullvault.conf
sudo systemctl daemon-reload && sudo -n -u nullink sudo -n /usr/local/sbin/nulldo restart
```
Then, on the phone, open Quick actions › "SSH fallback keys" and tap Enroll for each tier. Each tier asks for four
fingerprints: wrap, stage, probe and confirm (confirm only on a rotation). Then tap Test (probe) for each tier.

## Tests on prod (with John)

1. `sudo -u nvoob sudo -n /usr/local/sbin/nulldo restart` fails (126 / not allowed). `sudo -u nvoob sudo -n /usr/local/sbin/nulldo reboot-low check` is refused by sudo (no args allowed).
2. From the Pixel (on the tailnet): probe → PROBE_OK. From a non-tailnet IP, auth is refused.
3. Low via SSH: only when John says so (it really restarts Nullink). **Never test Medium or Hard without John.**

## Rollback

```sh
sudo rm -f /etc/sudoers.d/nullvault-oob && sudo visudo -c
sudo install -o root -g root -m 0755 /var/backups/nullvault-oob/<TS>/nulldo /usr/local/sbin/nulldo   # or keep the shared one if the quick actions stay
sudo rm -f /usr/local/sbin/nvoob-action
sudo userdel -r nvoob; sudo rm -rf /etc/nullvault-oob /opt/nullink/data/nullvault/oob
sudo sed -i '/NULLVAULT_OOB=1/d' /etc/systemd/system/nullink.service.d/nullvault.conf
sudo systemctl daemon-reload && sudo -n -u nullink sudo -n /usr/local/sbin/nulldo restart
```
To revoke one action instantly, delete its line in `/var/lib/nvoob/.ssh/authorized_keys` (sshd reads it on every login, so no restart is needed).
On the app side: Quick actions › "SSH fallback keys" › Remove keys from this phone (deletes the Keystore aliases and wrapped keys).

## 2026-11-30 fix: first-enrolment rollback (PR, not deployed)

Phone test of vc18 (1:27–1:37 PM ET): every probe failed before it reached sshd, and the rollbacks for first enrolments
returned rc 2 ("no rotation in progress"). nulldo only rolled back when two lines existed, so a failed FIRST enrolment
left its key on the server while the phone dropped it (prod after the test: low g3, medium g1, hard g1, all with no key
on the phone).

Fix: `oob-key-add` records the new generation in `/etc/nullvault-oob/staged.json`; `oob-key-rollback` removes only a
staged generation (current falls back to the previous one, or 0); `oob-key-retire` (confirm) also confirms a first
enrolment; `oob-key-revoke` clears it. Confirmed keys are never rolled back. Diff against the installed nulldo
(7e79376d…): `deploy/nulldo/nulldo.oob-staged.diff`.

Deploy (needs approval): back up `/usr/local/sbin/nulldo`, install the new one 0755 root, no restart needed (nulldo is
run per call). Existing orphan keys are not staged, so clean them with `oob-key-revoke` (see the PR).
