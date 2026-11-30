# NullVault reboot quick actions: production plan (PROPOSAL, needs John's OK)

Request: John 2026-11-30 at 10:06 AM ET ("Low reboot, Medium reboot, Hard reboot") and 10:07 AM ET (actions are
allowlisted on the server, flags come from the server, nothing is hardcoded in the app).

Code:
* nullink PR #51 (server, nulldo verbs, bridge). DO NOT MERGE.
* nullvault PR #16 (app 0.11.0 / vc16).
* The direct-SSH fallback (nullink #52 / nullvault #17) reuses the **same** nulldo `reboot-*` verbs; see
  `docs/OOB-SSH-INSTALL.md`.

**Nothing below has been applied.** All commands run as root on the main VPS.

## What ships switched off

* `nullvault_actions.CATALOG` gains `power-low`, `power-medium` and `power-hard` (privilege `power`). They are **not** in
  the prod allowlist, so `GET /api/vault/actions` does not list them, and any run is refused with 403
  `action_not_allowed`.
* Even when they are allowlisted, every run answers `needs_privilege` until the bridge socket exists. Nothing happens.
* Per-action flags sent to the app:
  * `destructive`, `danger` (`medium`, or `high` for Hard), `requires_confirm`, `requires_biometric`
  * `expected_downtime_s`, `reboot_window_s`, `cooldown_s`, `oob`
  * the confirm text
* Cooldowns: Low 2 min, Medium 10 min, **Hard 30 min**.
  * Nullink checks them (`data/nullvault/power_state.json`).
  * nulldo enforces them again, **shared by every caller** (quick actions and direct SSH), in
    `/var/lib/nulldo/reboot.json`.
  * The existing per-device rate limit also applies.
* Audit: every request, refusal (allowlist, cooldown, rate limit) and result goes to the hash-chained
  `data/nullvault/actions.jsonl` and the vault audit log, and triggers the usual Slack alert. The bridge logs every
  request to the journal (`nulldo-bridge@*`), and nulldo logs every step to `/var/log/nulldo.log`.

## Shape

```
phone --signed POST /api/vault/actions/run--> Nullink (NoNewPrivileges; cannot sudo)
   --one JSON line {"op":"reboot-low|medium|hard"}--> /run/nulldo-bridge/bridge.sock (root:nullink 0660, peer=nullink via SO_PEERCRED)
   --> nulldo-bridge@.service (root, socket-activated) --> /usr/local/sbin/nulldo reboot-X check, then nulldo reboot-X
```

The bridge replies "accepted" first and runs the step in its own unit, so restarting Nullink does not kill it. The
pattern is the same as the existing root `nullink-recovery-broker` socket. No caller text reaches any argv.

## Exactly what each tier runs (the only copy is in `/usr/local/sbin/nulldo`)

* **Low** (`nulldo reboot-low`): `systemctl restart nullink.service`. This is the same code path as `nulldo restart`.
* **Medium** (`nulldo reboot-medium`) runs these steps in order:
  1. `systemctl restart` on nullink-slack-events, nullink-chatgpt-bridge, chatgpt-end-watch,
     chatgpt-end-watch-control, nullink-inbox-wake, nullink-a2a, nullink-mcp, nullink-replit, nullink-rt and
     **nullmail** (the web mailbox, `nullmail.service`).
  2. `docker restart -t 30 nullink-redroid`, then `docker restart -t 30 nullink-ws-scrcpy`. This is **`docker restart`
     only, never compose**, so the live Redroid cap (`NanoCpus=800000000` = 0.8 CPU, `CpuShares=256`) is kept.
     nulldo reads the cap before the restart and checks it after. If it ever changed, nulldo re-applies the same
     values with `docker update` and reports the run as failed (`…:cap_reapplied`).
  3. **nullink.service last.**
  4. Wait up to 60 s for /health.
* **Hard** (`nulldo reboot-hard`): `systemd-run --on-active=5 --unit=nulldo-hard-reboot-<ts> systemctl reboot`. This is
  a normal systemd reboot: no sysrq, and no write to the watchdog device.

Left out of Medium on purpose:
* **nullink-deepseek-bridge**: John said to leave DeepSeek alone. It is also in `NEVER_RESTART`.
* The admin and recovery plane, so a Medium never cuts off the ways back in: nullink-master-gateway,
  nullink-master-worker (root Codex jobs in flight), nullink-oauth-gateway, nullink-interserver-broker,
  nullink-recovery-broker, nullink-recovery-web, nullink-recovery-mail, nullink-ssh and nullink-deploy-hook.
* The mail delivery plane: nullmail-control (root Postfix alias controller), nullmail-submission,
  nullmail-google-proxy, nullmail-review-relay, opendkim and postfix. Restarting `nullmail.service` does not restart
  the units it `Requires=`.
* The host safety pieces added today: nullink-watchdog.timer/.service, softdog and sysrq-lock.timer/.service.
* Everything else: storycast-* (plus the kokoro/piper containers), linguasheet, mcp-gateway and mcpgw-*, sentinel,
  postgresql, the guacamole containers, caddy and tailscaled.

## Living with nullink-watchdog, softdog and sysrq-lock (installed 2026-11-30)

* **nullink-watchdog** runs as root without sudo and calls `nulldo restart`. That verb is unchanged in the new nulldo.
  It is not subject to the reboot-tier cooldown. A test covers both points.
* The watchdog acts only after 3 failed /health checks 60 s apart. A Low or Medium run takes Nullink down for
  seconds, at the end, so it does not trigger the watchdog. After a Hard reboot the watchdog's boot grace (1200 s)
  applies.
* **softdog** (`RuntimeWatchdogSec=3min`, `RebootWatchdogSec=10min`) is driven by PID 1. Hard uses `systemctl reboot`,
  so a hung shutdown is still caught by `RebootWatchdogSec`. Nothing here opens `/dev/watchdog`.
* **sysrq-lock** keeps `/proc/sysrq-trigger` root-only. Nothing here uses sysrq.

## sudoers diff

**None.** The bridge is root and runs nulldo directly. (The direct-SSH fallback adds `/etc/sudoers.d/nullvault-oob`;
see the OOB doc.)

## nulldo diff

`deploy/nulldo/nulldo.diff` is `diff -u` against the exact prod copy `deploy/nulldo/nulldo.prod-b245923d` (sha256
`b245923d…7216`, re-checked on the VPS on 2026-11-30 at 11:20 AM ET).

Every existing verb is unchanged. The diff adds:
* the `reboot-low`, `reboot-medium` and `reboot-hard` verbs (each takes an optional `check`);
* the shared cooldown;
* the Medium list and the Redroid cap guard;
* the `nvoob` caller, limited to `reboot-*`;
* the `oob-key-*` verbs (root/nullink only), used by the SSH fallback.

## Rollout (after John's OK)

```sh
TS=$(date -u +%Y%m%dT%H%M%SZ); B=/home/morc/nullink-backups/reboot-actions-$TS; mkdir -p $B
cp -a /usr/local/sbin/nulldo /etc/systemd/system/nullink.service.d $B/
sha256sum /usr/local/sbin/nulldo   # must be b245923dd7614327c73e1eb34b19dbaf5f54895d088fbad122ce2a9923e87216
D=/opt/nullink/deploy               # from the merged repo
# 1. nulldo (new verbs; existing verbs unchanged)
install -o root -g root -m 0755 $D/nulldo/nulldo /usr/local/sbin/nulldo
install -d -o root -g root -m 0700 /var/lib/nulldo
/usr/local/sbin/nulldo actions >/dev/null && sudo -n -u nullink sudo -n /usr/local/sbin/nulldo health
# 2. the bridge
install -o root -g root -m 0755 $D/nulldo-bridge/nulldo-bridge /usr/local/sbin/nulldo-bridge
install -o root -g root -m 0644 $D/nulldo-bridge/nulldo-bridge.socket $D/nulldo-bridge/nulldo-bridge@.service /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now nulldo-bridge.socket
# 3. allowlist (root-owned drop-in), then restart Nullink via nulldo
```

Allowlist diff for `/etc/systemd/system/nullink.service.d/nullvault.conf`, line 15:

```diff
-Environment=NULLVAULT_ACTIONS_ALLOW=nullink-health,nullink-status
+Environment=NULLVAULT_ACTIONS_ALLOW=nullink-health,nullink-status,power-low,power-medium,power-hard
```

```sh
systemctl daemon-reload
sudo -n -u nullink sudo -n /usr/local/sbin/nulldo restart
```

(John can turn on Low alone first by adding just `power-low`.)

## Tests on prod (in order, with John watching)

1. `curl -s 127.0.0.1:8766/health` returns 200. `ls -l /run/nulldo-bridge/bridge.sock` shows `srw-rw---- root nullink`.
2. Refusals (no action is taken):
   * As `morc`, `printf '{"op":"reboot-low"}\n' | socat - UNIX:/run/nulldo-bridge/bridge.sock` fails with
     permission denied.
   * As `nullink` with `{"op":"x"}`, the reply is `{"accepted": false, "error": "unknown_op"}`.
   * `nulldo reboot-low check` prints `ready`.
3. On the phone:
   * Quick actions › Refresh list shows the Reboot group.
   * Tap Low, confirm, then fingerprint. The app shows "Restarting… waiting for Nullink", then "Nullink is back".
   * Check `actions.jsonl` (run and result accepted), `/var/log/nulldo.log` (`reboot-low` rc 0) and
     `systemctl show nullink -p ExecMainStartTimestamp`.
4. Tap Low again straight away. The app says "Ran recently; it can run again in 2 min." (429 cooldown, logged.)
5. Medium, when convenient:
   * Every listed unit has a new start time. The DeepSeek bridge, the master/recovery units, the mail plane and the
     watchdog do not.
   * `docker inspect -f '{{.HostConfig.NanoCpus}} {{.HostConfig.CpuShares}}' nullink-redroid` still prints
     `800000000 256`.
6. Hard: only when John wants a real reboot. The app shows "Rebooting… waiting for server" until /health returns 200.

## Rollback

```sh
# turn the actions off (the app hides them on the next list refresh)
sed -i 's/,power-low,power-medium,power-hard//' /etc/systemd/system/nullink.service.d/nullvault.conf
systemctl daemon-reload && sudo -n -u nullink sudo -n /usr/local/sbin/nulldo restart
# remove the bridge
systemctl disable --now nulldo-bridge.socket
rm -f /etc/systemd/system/nulldo-bridge.socket /etc/systemd/system/nulldo-bridge@.service /usr/local/sbin/nulldo-bridge
systemctl daemon-reload
# restore the old nulldo (the watchdog keeps working: `restart` is the same)
install -o root -g root -m 0755 $B/nulldo /usr/local/sbin/nulldo && sha256sum /usr/local/sbin/nulldo
```

`/var/lib/nulldo` and `/var/log/nulldo.log` can stay for the audit trail.

## VPS load note (read-only, 2026-11-30 at about 10:15 AM ET)

* Load was 5.35 / 5.10 / 4.57 on 3 vCPU.
* RAM: 6.9 of 11.4 GB used, only 152 MB free. Swap was full (1023/1023 MB).
* In Redroid, `lmkd` and `logd` were hot, and the Android `system_server` had been up for only about a minute, so
  Android was restarting its framework under memory pressure.
* `nullmail` (python3) was at about 36 % CPU. That is why it is now in Medium.

This probably explains the slow or timed-out /health replies, and the morning's false "down". A Medium reboot is the
likely first fix to try.
