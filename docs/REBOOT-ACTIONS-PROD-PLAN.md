# NullVault reboot quick actions: production plan (PROPOSAL, needs John's OK)

Request: John 2026-11-30 10:06 AM ET ("Low reboot, Medium reboot, Hard reboot"), 10:07 AM ET (server-side
allowlisted, flags from the server, nothing hardcoded in the app). Code: nullink PR (server + helper, DO NOT MERGE),
nullvault PR (app 0.11.0 / vc16). **Nothing below has been applied.** All commands run as root on the main VPS.

## What ships switched off

* `nullvault_actions.CATALOG` gains `power-low`, `power-medium`, `power-hard` (privilege `power`). They are **not** in
  the prod allowlist, so `GET /api/vault/actions` does not list them and any run is refused with 403 `action_not_allowed`.
* Even when allowlisted, without the helper socket every run answers `needs_privilege` (nothing happens).
* Per-action flags sent to the app: `destructive`, `danger` (`medium` / `high` for Hard), `requires_confirm`,
  `requires_biometric`, `expected_downtime_s`, `reboot_window_s`, `cooldown_s`, plus the confirm text.
* Cooldowns (persisted in `data/nullvault/power_state.json`, and enforced again by the root helper):
  Low 2 min, Medium 10 min, **Hard 30 min**. Plus the existing per-device limit (10/hour).
* Audit: every request, refusal (allowlist, cooldown, rate limit) and result is in the hash-chained
  `data/nullvault/actions.jsonl` and the vault audit log, and triggers the usual Slack alert. The helper logs every request and step
  to `/var/log/nullink-power/power.log` and the journal.

## Why a socket helper, not sudo / nulldo

`nullink.service` runs with `NoNewPrivileges=yes` and an empty `CapabilityBoundingSet`, so `sudo nulldo …` cannot
work from inside Nullink (that is why `nulldo-restart` already reports `needs_privilege`). Making it work would mean
weakening Nullink's sandbox. Instead, a root-owned, socket-activated helper (`nullink-power`) accepts exactly three verbs
over `/run/nullink-power/power.sock` (root:nullink 0660, peer uid re-checked with SO_PEERCRED). Nullink only sends
`{"verb": "low"|"medium"|"hard"}`; no caller data reaches any command line. The work runs in the helper's own unit,
so restarting Nullink does not kill it. Same pattern as the existing root `nullink-recovery-broker` socket.

**sudoers diff: none. nulldo diff: none.** `AF_UNIX` is already in Nullink's `RestrictAddressFamilies`, and
connecting to a socket works under `ProtectSystem=strict`.

## Exactly what each tier runs (fixed in /usr/local/sbin/nullink-power)

* **Low**: `systemctl restart nullink.service`
* **Medium**, in this order, after a 2 s delay so the phone gets its reply:
  `systemctl restart` nullink-slack-events, nullink-chatgpt-bridge, chatgpt-end-watch, chatgpt-end-watch-control,
  nullink-inbox-wake, nullink-a2a, nullink-mcp, nullink-replit, nullink-rt; then
  `docker restart -t 30 nullink-redroid`, `docker restart -t 30 nullink-ws-scrcpy`; then **nullink.service last**.
* **Hard**: `systemctl reboot` (after 5 s).

Left out of Medium on purpose:
* **nullink-deepseek-bridge**: John said to leave DeepSeek alone.
* The admin and recovery plane, so a Medium never cuts off the ways back in: nullink-master-gateway, nullink-master-worker
  (root Codex jobs in flight), nullink-oauth-gateway, nullink-interserver-broker, nullink-recovery-broker,
  nullink-recovery-web, nullink-ssh, nullink-deploy-hook.
* Everything else: nullmail*, opendkim, postfix, storycast-* (+ kokoro/piper containers), linguasheet, mcp-gateway and
  mcpgw-*, sentinel, postgresql, guacamole containers, caddy, tailscaled.

## Rollout (after John's OK)

```sh
TS=$(date -u +%Y%m%dT%H%M%SZ); B=/home/morc/nullink-backups/reboot-actions-$TS; mkdir -p $B
cp -a /etc/systemd/system/nullink.service.d $B/
# 1. helper + units (from the merged repo)
install -o root -g root -m 0755 /opt/nullink/deploy/nullink-power/nullink-power /usr/local/sbin/nullink-power
install -o root -g root -m 0644 /opt/nullink/deploy/nullink-power/nullink-power.socket /etc/systemd/system/
install -o root -g root -m 0644 /opt/nullink/deploy/nullink-power/nullink-power@.service /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now nullink-power.socket
# 2. allowlist (root-owned drop-in), then restart Nullink via nulldo
```

Allowlist diff, `/etc/systemd/system/nullink.service.d/nullvault.conf` line 15:

```diff
-Environment=NULLVAULT_ACTIONS_ALLOW=nullink-health,nullink-status
+Environment=NULLVAULT_ACTIONS_ALLOW=nullink-health,nullink-status,power-low,power-medium,power-hard
```

```sh
systemctl daemon-reload
sudo -n -u nullink sudo -n /usr/local/sbin/nulldo restart
```

(John can enable only Low first by adding just `power-low`.)

## Tests on prod (in order, with John watching)

1. `curl -s 127.0.0.1:8766/health` = 200. `ls -l /run/nullink-power/power.sock` shows `srw-rw---- root nullink`.
2. Refusals (no action taken): as `morc`, `printf '{"verb":"low"}\n' | socat - UNIX:/run/nullink-power/power.sock`
   fails with permission denied. As `nullink` with an unknown verb, the reply is `{"accepted": false, "error": "unknown_verb"}`.
3. Phone: Quick actions › Refresh list shows the Reboot group. Tap Low, confirm, then fingerprint. The app shows
   "Restarting… waiting for Nullink", then "Nullink is back". Check `actions.jsonl` (run + result accepted),
   `power.log` (request + one step rc 0) and `systemctl show nullink -p ExecMainStartTimestamp`.
4. Tap Low again at once: "Ran recently; it can run again in 2 min." (429 cooldown, logged).
5. Medium (when convenient): every listed unit has a new start time; DeepSeek bridge and master/recovery units do not.
6. Hard: only when John wants a real reboot; the app shows "Rebooting… waiting for server" until /health is 200.

## Rollback

```sh
# turn the actions off (the app hides them on the next list refresh)
sed -i 's/,power-low,power-medium,power-hard//' /etc/systemd/system/nullink.service.d/nullvault.conf
systemctl daemon-reload && sudo -n -u nullink sudo -n /usr/local/sbin/nulldo restart
# remove the helper
systemctl disable --now nullink-power.socket
rm -f /etc/systemd/system/nullink-power.socket /etc/systemd/system/nullink-power@.service /usr/local/sbin/nullink-power
systemctl daemon-reload
# (or restore the drop-in dir from $B)
```

State and logs (`/var/lib/nullink-power`, `/var/log/nullink-power`) can stay for the audit trail.

## VPS load note (read-only, 2026-11-30 ~10:15 AM ET)

Load 5.35 / 5.10 / 4.57 on 3 vCPU; RAM 6.9 of 11.4 GB used, only 152 MB free; swap 1023/1023 MB (full). In
Redroid, `lmkd` and `logd` are hot, and the Android `system_server` had been up only about a minute, so Android is
restarting its framework under memory pressure. `nullmail` (python3) was at about 36 % CPU. This probably explains slow or
timed-out /health replies (and the morning's false "down"). A Medium reboot (restarts Redroid) is the likely fix to try first.
