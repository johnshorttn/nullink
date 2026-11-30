# Privileged server health: install plan (PROPOSAL, nothing installed)

Request: John, 2026-11-30 1:48 PM ET (via Morc): "Add them", meaning the four NullVault **Server health** items that showed
"Not shown (needs privileges)":

1. Journal errors from other units
2. Docker container state
3. SMART and disk hardware health
4. Other users' process details and failed-login counts

Status: **code in a PR only**. Nothing has been installed, merged, restarted or changed on the VPS. The read-only probe
below ran the new summary builders once as root from stdin (no file was written on the server).

## Design (read-only, least privilege)

- **No group changes.** `nullink` is NOT added to `adm`, `systemd-journal` or `docker` (docker group = root-equivalent).
- **No sudoers change. No quick-action allowlist change** (`NULLVAULT_ACTIONS_ALLOW` is untouched; these are not actions).
- **No new unit and no unit change.** Five new **argument-free** verbs in the existing `/usr/local/sbin/nulldo`, reached
  through the existing socket-activated root bridge `/run/nulldo-bridge/bridge.sock` (root:nullink 0660, SO_PEERCRED
  peer must be `nullink`). The bridge maps five fixed op names to fixed argv `[nulldo, health-X]`; no caller text reaches
  any argv. `nvoob` (direct-SSH user) may NOT run them (nulldo: health-* is root/nullink only).
- **Sanitized JSON only.** No env, labels, mounts, command lines, attempted usernames, serial numbers, tokens or emails.
  Free-text log messages pass through `scrub()` (tokens, `key=value` secrets, Bearer, private/public keys, emails,
  IPs, URL credentials, long blobs) and are cut to 160 chars. Process names are the 15-char kernel `comm`, never
  `/proc/*/cmdline`.
- **Hammer-proof.** Whole verb deadline 40 s (SIGALRM, child killed), each command has its own timeout, output capped at
  12000 bytes (lists shrink until it fits; the bridge refuses anything over 16 KB instead of cutting JSON), root-side
  cache per verb (`/var/lib/nulldo/health/<verb>.json`, root 0600, one rebuild at a time under flock), Nullink cache
  60 s per section, and 30 requests per 10 min per device (then 429).
- **Auth.** `GET /api/vault/status/privileged` takes the full device token (`nvd_`) only. The background status-only
  token (`nvs_`) cannot read it. Every read is written to the vault audit (`device_status_privileged`).
- **Off by default.** Flag `NULLVAULT_STATUS_PRIV=1` in the Nullink drop-in. Flag off: the app shows the old
  "Not shown (needs privileges)" line. Flag on but verbs not installed yet: each section says
  "Not installed on the server yet".
- The bridge's own journal line for a health op records the op and rc only, never the data (source IPs etc.).

## Every privileged command, verbatim

All run as root inside `nulldo-bridge@.service` (User=root, NoNewPrivileges, ProtectSystem=strict, ProtectHome=yes,
PrivateTmp), env `PATH=/usr/sbin:/usr/bin:/sbin:/bin LANG=C.UTF-8 SYSTEMD_PAGER= SYSTEMD_COLORS=0`, stdin /dev/null.

| Verb (bridge op) | Root-side reads | Cache |
|---|---|---|
| `health-journal` | `/usr/bin/journalctl --no-pager -q -o json -p err --since -1h -n 5000 --output-fields=_SYSTEMD_UNIT,SYSLOG_IDENTIFIER,MESSAGE,PRIORITY` (timeout 20 s) | 60 s |
| `health-docker` | Docker Engine API over the unix socket `/run/docker.sock`, GET only: `GET /containers/json?all=1` and, per container, `GET /containers/<64-hex id>/json` (5 s each, max 60 containers). Only Names, State, Status, RestartCount, State.Health.Status, State.StartedAt, State.ExitCode, State.OOMKilled are kept. No docker CLI. | 30 s |
| `health-smart` | `/usr/sbin/smartctl -H -A -j /dev/<dev>` for each `/sys/block` entry matching `^(sd[a-z]{1,2}|vd[a-z]{1,2}|xvd[a-z]{1,2}|nvme[0-9]{1,2}n[0-9]{1,2})$` (max 16; **only if smartctl exists, today it does not**; timeout 20 s); file reads `/sys/block/<dev>/{size,queue/rotational,device/vendor,device/model,device/ioerr_cnt,device/iotmo_cnt,device/iodone_cnt}`, `/sys/fs/ext4/<fs>/{errors_count,warning_count}`; `/usr/bin/journalctl --no-pager -q -o json -k -p warning --since -24h -n 20000 --output-fields=MESSAGE` (counted for I/O-error patterns only, timeout 20 s) | 600 s |
| `health-users` | reads `/proc/<pid>/stat` and `stat("/proc/<pid>")` for every pid, twice, 1.0 s apart (CPU from the tick delta); `getpwuid()` for names. No `/proc/<pid>/cmdline`, `environ` or `fd`. | 60 s |
| `health-logins` | `/usr/bin/journalctl --no-pager -q -o json --since -24h -n 200000 SYSLOG_FACILITY=4 SYSLOG_FACILITY=10 --output-fields=SYSLOG_IDENTIFIER,MESSAGE` (timeout 30 s); `stat("/var/log/btmp")` (size only). `lastb` is not installed on this host and btmp is 0 bytes, so the auth journal is the source. | 300 s |

Root-side writes (all inside the existing `ReadWritePaths=-/var/lib/nulldo` of nulldo-bridge@.service, plus the
existing log): `/var/lib/nulldo/health/` (0700), `/var/lib/nulldo/health/<verb>.json` and `.json.lock` (0600),
one line per call appended to `/var/log/nulldo.log` (existing, root 0600).

## What needs John's OK (each one)

1. Replace `/usr/local/sbin/nulldo`: prod `6575053c3f9e049a395685878fa6f11d8a87febbe41dc29cd7d3f599c61488a4` (= main after #54) ->
   `3e9fea6a23cc05b773f69daaece69663aec65450ecc86f8c37768dc58b1dfe58` (this PR). Adds the five health-* verbs only; the
   reboot-* and oob-key-* code paths are byte-identical.
2. Replace `/usr/local/sbin/nulldo-bridge`: prod `cdf9ae0fe171372a8e7c6a395097094de7cc6dc5e467a091b3292bd116a09802`
   (= main) -> `0ffe32142e4a7dc6b8895718acf25ef3489671f6e9d5a86aca59b39d26d952e8` (this PR). Adds the five fixed ops.
   Socket-activated per connection, so no restart is needed.
3. Add one line to the root drop-in `/etc/systemd/system/nullink.service.d/nullvault.conf`:
   `Environment=NULLVAULT_STATUS_PRIV=1`, then `systemctl daemon-reload` and a Nullink restart (`nulldo restart`).
4. Merge the nullink PR (the deploy hook ships the Nullink code; with the flag off it is inert).

Not needed: sudoers, allowlist, groups, new units, sshd, firewall, Caddy, DNS, reboot.

Optional, NOT recommended: `apt install smartmontools`. The disk is `QEMU HARDDISK` (InterServer KVM virtual disk);
QEMU does not pass SMART through, so smartctl would only report "unsupported". The section already handles both
"not installed" and "unsupported" and shows the kernel I/O counters instead.

## Read-only probe on the VPS (2026-11-30 ~1:58 PM ET)

Ran the five builders once as root from stdin (`sudo python3 -I -`, nothing written to disk). Output sizes 564-5407 bytes.

- Journal (1 h, err): 82 errors in 3 units. `cron.service` 60 ("fatal: open /etc/postfix/main.cf: Permission denied"),
  `init` 21 (the Redroid container's Android init), `networkd-dispatcher.service` 1.
- Docker: 7 containers, 6 running; `nullink-redroid` "Exited (137)" at that moment, during the separately approved
  Redroid recreate job (not this work). Others up ~18 d, 0 restarts; guacamole-db and guacd healthy.
- SMART: `smartctl` not installed; `sda` = QEMU HARDDISK 240 GiB, virtual, so no SMART. Kernel counters since boot
  (Nov 11): ioerr_cnt 13, iotmo_cnt 517 (of 25.5 M I/Os); ext4 `sda2`/`sda4` 0 errors, 0 warnings; 0 kernel I/O-error
  lines in 24 h.
- Users: 256 processes, 116 kernel threads, 3 CPUs; root busiest at that moment (zstd/tar, the Redroid backup).
- Failed logins (24 h): 2994 failed SSH attempts (2138 failed password, 855 invalid user) from 199 source IPs; top
  source 341 attempts. Accepted: morc (publickey) 283.

## Install steps (only after John's OK)

```bash
# 0. on the VPS as morc, in a checkout of the merged johnshorttn/nullink commit (cd there; /opt/nullink is the deploy copy)
TS=$(date -u +%Y%m%dT%H%M%SZ); B=/home/morc/nullink-backups/health-priv-$TS; mkdir -p $B
sudo cp -a /usr/local/sbin/nulldo /usr/local/sbin/nulldo-bridge $B/
sudo cp -a /etc/systemd/system/nullink.service.d/nullvault.conf $B/nullvault.conf.before   # root 0600 copy
sha256sum $B/nulldo $B/nulldo-bridge > $B/SHA256SUMS
# 1. verify the files to install
sha256sum deploy/nulldo/nulldo deploy/nulldo-bridge/nulldo-bridge
#    expect 3e9fea6a...fe58 and 0ffe3214...52e8
# 2. install (root:root 0755, same as today)
sudo install -o root -g root -m 0755 deploy/nulldo/nulldo        /usr/local/sbin/nulldo
sudo install -o root -g root -m 0755 deploy/nulldo-bridge/nulldo-bridge /usr/local/sbin/nulldo-bridge
# 3. read-only checks as root (each prints one JSON line, rc 0)
for v in health-journal health-docker health-smart health-users health-logins; do
  sudo /usr/local/sbin/nulldo $v | python3 -c 'import sys,json; d=json.load(sys.stdin); print(d["verb"], d["ok"], len(json.dumps(d)))'
done
# 4. the existing verbs are unchanged (check only, no power action)
sudo /usr/local/sbin/nulldo reboot-low check
sudo /usr/local/sbin/nulldo oob-key-status
# 5. through the bridge as nullink (the real path)
sudo -u nullink python3 -c 'import socket,json; s=socket.socket(socket.AF_UNIX); s.connect("/run/nulldo-bridge/bridge.sock"); s.sendall(b"{\"op\":\"health-docker\"}\n"); r=json.loads(s.makefile().readline()); print(r["accepted"], r["result"]["count"])'
# 6. flag on (drop-in), reload, restart Nullink, health
echo 'Environment=NULLVAULT_STATUS_PRIV=1' | sudo tee -a /etc/systemd/system/nullink.service.d/nullvault.conf   # file already starts with [Service]
sudo systemctl daemon-reload
sudo -n -u nullink sudo -n /usr/local/sbin/nulldo restart     # waits for /health 200
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8766/health
```

Then on the phone (NullVault 0.15.0, vc20): Server status › Refresh. The "Not shown (needs privileges)" line is gone and
five cards appear: Journal errors, Containers, Disks and SMART, Users and processes, Failed logins. Tap a card for details.

## Rollback

```bash
# a. flag off only (fast, keeps the verbs): app goes back to the "Not shown" line
sudo sed -i '/^Environment=NULLVAULT_STATUS_PRIV=1$/d' /etc/systemd/system/nullink.service.d/nullvault.conf
sudo systemctl daemon-reload && sudo -n -u nullink sudo -n /usr/local/sbin/nulldo restart
# b. full: restore the helpers and drop the cache
sudo install -o root -g root -m 0755 $B/nulldo        /usr/local/sbin/nulldo
sudo install -o root -g root -m 0755 $B/nulldo-bridge /usr/local/sbin/nulldo-bridge
sha256sum /usr/local/sbin/nulldo /usr/local/sbin/nulldo-bridge   # 6575053c...88a4 and cdf9ae0f...9802
sudo rm -rf /var/lib/nulldo/health
```

The phone app needs no rollback: with the endpoint off it shows the old line; an old app ignores `privileged`.

## Appendix: the nulldo and nulldo-bridge diff (main after #54 -> this PR)

```diff
diff --git a/deploy/nulldo-bridge/nulldo-bridge b/deploy/nulldo-bridge/nulldo-bridge
index f7a0243..cb25144 100755
--- a/deploy/nulldo-bridge/nulldo-bridge
+++ b/deploy/nulldo-bridge/nulldo-bridge
@@ -10,6 +10,8 @@ re-checked with SO_PEERCRED) accepts one JSON line {"op": OP, "request_id": ...,
 Reboot ops: `nulldo reboot-X check` first (shared cooldown) -> one JSON reply -> then the real `nulldo reboot-X`
 runs in THIS unit (outside Nullink's cgroup, so restarting Nullink does not kill it).
 Key ops (direct-SSH rotation, owner-signed in Nullink): run synchronously, reply with nulldo's JSON output.
+Health ops (read-only, PROPOSAL docs/HEALTH-PRIVILEGED-INSTALL-PLAN.md): `nulldo health-*` with no arguments, synchronous,
+reply with nulldo's sanitized JSON (size-capped, cached root-side).
 Design: docs/REBOOT-ACTIONS-PROD-PLAN.md, docs/OOB-SSH-INSTALL.md.
 """
 import json
@@ -27,6 +29,10 @@ ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8", "SYSTEMD_PAGE
 REBOOT = {"reboot-low": "reboot-low", "reboot-medium": "reboot-medium", "reboot-hard": "reboot-hard"}
 KEYS = {f"oob-key-{v}-{a}": ["oob-key-" + v, a] for v in ("add", "retire", "rollback", "revoke") for a in ("low", "medium", "hard")}
 KEYS["oob-key-status"] = ["oob-key-status"]
+# 2026-11-30 PROPOSAL (docs/HEALTH-PRIVILEGED-INSTALL-PLAN.md): read-only health summaries, no arguments, synchronous.
+HEALTH = {op: [op] for op in ("health-journal", "health-docker", "health-smart", "health-users", "health-logins")}
+HEALTH_TIMEOUT_S = 45
+HEALTH_MAX = 16384   # nulldo caps its JSON at 12000 bytes; anything bigger is refused, never truncated mid-JSON
 DELAY_S = {"reboot-low": 2, "reboot-medium": 2, "reboot-hard": 0}   # nulldo reboot-hard already waits 5 s
 STEP_TIMEOUT_S = 600
 
@@ -43,10 +49,10 @@ def peer_user(sock):
         return None
 
 
-def nulldo(argv, runner=subprocess.run, timeout=STEP_TIMEOUT_S):
+def nulldo(argv, runner=subprocess.run, timeout=STEP_TIMEOUT_S, keep=2000):
     try:
         p = runner([NULLDO, *argv], env=ENV, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout, check=False)
-        return p.returncode, (p.stdout or "").strip()[-2000:]
+        return p.returncode, (p.stdout or "").strip()[-keep:]
     except subprocess.TimeoutExpired:
         return 124, "timeout"
 
@@ -62,7 +68,7 @@ def parse(raw, user):
     if not isinstance(req, dict) or set(req) - {"op", "request_id", "device"}:
         return None, "bad_request"
     op = req.get("op")
-    if op not in REBOOT and op not in KEYS:
+    if op not in REBOOT and op not in KEYS and op not in HEALTH:
         return None, "unknown_op"
     return op, str(req.get("request_id", ""))[:64]
 
@@ -72,6 +78,17 @@ def handle(raw, user, runner=subprocess.run):
     op, rid = parse(raw, user)
     if op is None:
         return {"accepted": False, "error": rid}, None
+    if op in HEALTH:
+        rc, out = nulldo(HEALTH[op], runner, HEALTH_TIMEOUT_S, HEALTH_MAX + 1)
+        if rc == 124:
+            return {"accepted": False, "rc": rc, "error": "timeout"}, None
+        try:
+            data = json.loads(out) if len(out) <= HEALTH_MAX and out.startswith("{") else None
+        except ValueError:
+            data = None
+        if not isinstance(data, dict):
+            return {"accepted": False, "rc": rc, "error": "bad_output"}, None
+        return {"accepted": rc == 0, "rc": rc, **({"error": "failed"} if rc else {}), "result": data}, None
     if op in KEYS:
         rc, out = nulldo(KEYS[op], runner, 60)
         try:
@@ -101,7 +118,9 @@ def main():
         raw = b""
     reply, follow = handle(raw, user)
     op, rid = parse(raw, user)
-    log({"event": "request", "peer": user, "op": op or "", "request_id": rid if op else "", "reply": reply})
+    # health replies carry host data (source IPs, process names): the journal gets their shape only, never the data
+    logged = {k: v for k, v in reply.items() if k != "result"} if op in HEALTH else reply
+    log({"event": "request", "peer": user, "op": op or "", "request_id": rid if op else "", "reply": logged})
     try:
         sock.sendall((json.dumps(reply) + "\n").encode())
         sock.shutdown(socket.SHUT_RDWR)
diff --git a/deploy/nulldo/nulldo b/deploy/nulldo/nulldo
index d203c2a..75843c6 100755
--- a/deploy/nulldo/nulldo
+++ b/deploy/nulldo/nulldo
@@ -38,6 +38,14 @@ docs/OOB-SSH-INSTALL.md). ONE implementation shared by both callers:
   oob-key-revoke ACTION  remove every line of ACTION, mark them revoked, current 0
                          ACTION in low|medium|hard. Lines are built from OOB_TEMPLATE here, never from caller text.
   Callers: nvoob may run reboot-* only; oob-key-* is root or nullink only.
+
+2026-11-30 PROPOSAL (John 1:48 PM ET "Add them"; docs/HEALTH-PRIVILEGED-INSTALL-PLAN.md). Read-only, no arguments,
+sanitized JSON summaries only, cached root-side (/var/lib/nulldo/health/), root or nullink callers only:
+  health-journal         per-unit counts of `journalctl -p err --since -1h` + one short scrubbed message each
+  health-docker          container name/state/health/uptime/restart count (Engine API GETs; no env/labels/mounts/cmd)
+  health-smart           smartctl -H -A per disk when installed/supported, plus kernel I/O error counters, ext4 errors
+  health-users           per-user process count, CPU %, RSS, top process names (/proc; never command lines)
+  health-logins          24 h failed-login counts (auth journal) and the top source IPs; no attempted usernames
 """
 import base64, fcntl, hashlib, json, os, pwd, re, stat, subprocess, sys, time, urllib.request
 
@@ -46,7 +54,8 @@ UNIT = "nullink.service"
 ALLOWED_CALLERS = {"nullink", "root", "nvoob"}
 # nvoob (NullVault direct SSH, forced command /usr/local/sbin/nvoob-action) may only run these
 CALLER_ACTIONS = {"nvoob": {"reboot-low", "reboot-medium", "reboot-hard"}}
-ROOT_OR_NULLINK = {"oob-key-status", "oob-key-add", "oob-key-retire", "oob-key-rollback", "oob-key-revoke"}
+ROOT_OR_NULLINK = {"oob-key-status", "oob-key-add", "oob-key-retire", "oob-key-rollback", "oob-key-revoke",
+                   "health-journal", "health-docker", "health-smart", "health-users", "health-logins"}
 
 # ---- reboot tiers: the ONLY copy of the Medium list (quick actions and direct SSH both land here).
 # Excluded on purpose: nullink-deepseek-bridge (John: leave DeepSeek alone); the admin/recovery plane
@@ -193,7 +202,7 @@ def a_actions(args):
         raise ValueError("actions takes no arguments")
     print("status | restart | health | journal [1-200] | cred-check " + "|".join(sorted(CRED_FILES)) + " | actions"
           " | reboot-low|reboot-medium|reboot-hard [check] | oob-key-status | oob-key-add|oob-key-retire|oob-key-rollback|"
-          "oob-key-revoke low|medium|hard")
+          "oob-key-revoke low|medium|hard | health-journal|health-docker|health-smart|health-users|health-logins")
     return 0, "ok"
 
 
@@ -451,11 +460,436 @@ def a_oob_revoke(args):
     return 0, f"revoked_{action}_{len(gone)}"
 
 
+# ---------------------------------------------------------------- read-only health verbs (2026-11-30, PROPOSAL)
+# John 2026-11-30 1:48 PM ET "Add them": the four NullVault Server health items nullink cannot read itself.
+# Plan: docs/HEALTH-PRIVILEGED-INSTALL-PLAN.md. Rules: no arguments, fixed argv/paths only, read-only, every output is
+# a sanitized JSON summary (no env, labels, mounts, command lines, usernames typed by attackers, tokens, keys, emails),
+# hard timeouts, an output cap (HEALTH_MAX_BYTES) and a root-side cache so a busy phone cannot hammer the host.
+# Callers: root or nullink only (nvoob may not run them); Nullink reaches them through nulldo-bridge.
+HEALTH_DIR = "/var/lib/nulldo/health"                 # root 0700, one cache file per verb
+HEALTH_TTL = {"health-journal": 60, "health-docker": 30, "health-smart": 600, "health-users": 60, "health-logins": 300}
+HEALTH_MAX_BYTES = 12000
+HEALTH_DEADLINE_S = 40                                 # whole verb (SIGALRM), below the bridge's 45 s
+JOURNALCTL = "/usr/bin/journalctl"
+SMARTCTL = "/usr/sbin/smartctl"
+DOCKER_SOCK = "/run/docker.sock"
+BLOCK_RE = re.compile(r"^(sd[a-z]{1,2}|vd[a-z]{1,2}|xvd[a-z]{1,2}|nvme[0-9]{1,2}n[0-9]{1,2})$")
+UNIT_RE = re.compile(r"^[A-Za-z0-9@_.:\-]{1,80}$")
+_SCRUB = [
+    (re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}"), r"\1 [redacted]"),
+    (re.compile(r"(?i)\b([A-Za-z_]*(?:token|secret|passw(?:or)?d|passwd|pwd|api[_-]?key|authorization|cookie|signature)[A-Za-z_]*)"
+                r"(\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|\S+)"), r"\1\2[redacted]"),
+    (re.compile(r"\b(?:gh[pousr]_|github_pat_|xox[abprs]-|sk-|nv[a-z]_|glpat-|AKIA)[A-Za-z0-9_\-]{6,}"), "[token]"),
+    (re.compile(r"-----BEGIN [A-Z ]+-----.*", re.S), "[key]"),
+    (re.compile(r"\bssh-(?:ed25519|rsa|dss)\s+\S+|\becdsa-sha2-\S+\s+\S+"), "[pubkey]"),
+    (re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}"), "[email]"),
+    (re.compile(r"\b[a-z][a-z0-9+.\-]*://[^\s/@]+@"), "[url-creds]@"),
+    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), "[ip]"),
+    (re.compile(r"\b(?:[0-9a-fA-F]{1,4}:){3,7}[0-9a-fA-F]{1,4}\b"), "[ip6]"),
+    (re.compile(r"\b[A-Za-z0-9+/_\-]{32,}={0,2}"), "[blob]"),
+]
+
+
+def scrub(text, n=160):
+    """Short, single-line, secret-free version of a log message (best effort; truncation is the backstop)."""
+    s = "".join(c if c.isprintable() else " " for c in str(text or ""))[:2000]
+    for rx, rep in _SCRUB:
+        s = rx.sub(rep, s)
+    s = re.sub(r"\s+", " ", s).strip()
+    return s if len(s) <= n else s[:n - 1] + "\u2026"
+
+
+def _fit(data, lists):
+    """Drop entries from the named lists (longest first) until the JSON fits HEALTH_MAX_BYTES."""
+    text = json.dumps(data, sort_keys=True, separators=(",", ":"))
+    while len(text) > HEALTH_MAX_BYTES:
+        cands = [k for k in lists if isinstance(data.get(k), list) and data[k]]
+        if not cands:
+            return json.dumps({"ok": False, "error": "too_large"})
+        k = max(cands, key=lambda x: len(data[x]))
+        data[k] = data[k][:max(0, len(data[k]) * 3 // 4)] if len(data[k]) > 1 else []
+        data["truncated"] = True
+        text = json.dumps(data, sort_keys=True, separators=(",", ":"))
+    return text
+
+
+def _cached(verb, build, lists, now=None):
+    """Serve verb from HEALTH_DIR while fresh; else rebuild under a lock (one rebuild at a time) and store."""
+    now = time.time() if now is None else now
+    os.makedirs(HEALTH_DIR, mode=0o700, exist_ok=True)
+    path = os.path.join(HEALTH_DIR, verb + ".json")
+    with open(path + ".lock", "a+") as lk:
+        fcntl.flock(lk, fcntl.LOCK_EX)
+        old = _jload(path, {})
+        if old.get("generated_at_epoch") and 0 <= now - old["generated_at_epoch"] < HEALTH_TTL[verb]:
+            old["cached"] = True
+            return json.dumps(old, sort_keys=True, separators=(",", ":"))
+        data = build()
+        data.update(ok=data.get("ok", True), verb=verb, generated_at_epoch=int(now), ttl_s=HEALTH_TTL[verb], cached=False,
+                    generated_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)))
+        text = _fit(data, lists)
+        _atomic_write(path, text, 0o600)
+        return text
+
+
+def _deadline(fn):
+    import signal
+
+    def on_alarm(_s, _f):
+        raise TimeoutError("health deadline")
+    old = signal.signal(signal.SIGALRM, on_alarm)
+    signal.alarm(HEALTH_DEADLINE_S)
+    try:
+        return fn()
+    finally:
+        signal.alarm(0)
+        signal.signal(signal.SIGALRM, old)
+
+
+def _health_verb(verb, build, lists, args):
+    if args:
+        raise ValueError(verb + " takes no arguments")
+    try:
+        text = _deadline(lambda: _cached(verb, build, lists))
+    except TimeoutError:
+        text = json.dumps({"ok": False, "verb": verb, "error": "timeout"})
+    print(text)
+    return 0, verb + "_" + ("ok" if '"ok":true' in text else "partial")
+
+
+def _journal_json(argv, timeout=20, max_lines=20000):
+    """journalctl -o json lines -> dicts (fixed argv; binary MESSAGE fields are dropped)."""
+    try:
+        rc, out, _err = run([JOURNALCTL, "--no-pager", "-q", "-o", "json", *argv], timeout=timeout)
+    except subprocess.TimeoutExpired:
+        return None
+    rows = []
+    for line in out.splitlines()[:max_lines]:
+        try:
+            d = json.loads(line)
+        except ValueError:
+            continue
+        if isinstance(d, dict):
+            if not isinstance(d.get("MESSAGE"), str):
+                d["MESSAGE"] = ""
+            rows.append(d)
+    return rows
+
+
+# -- 1. journal errors of every unit, last hour
+def build_journal():
+    rows = _journal_json(["-p", "err", "--since", "-1h", "-n", "5000",
+                          "--output-fields=_SYSTEMD_UNIT,SYSLOG_IDENTIFIER,MESSAGE,PRIORITY"])
+    if rows is None:
+        return {"ok": False, "error": "journalctl_timeout", "units": []}
+    per = {}
+    for d in rows:
+        u = d.get("_SYSTEMD_UNIT") or d.get("SYSLOG_IDENTIFIER") or "kernel"
+        u = u if isinstance(u, str) and UNIT_RE.match(u) else "other"
+        e = per.setdefault(u, {"unit": u, "count": 0, "last_ts": None, "last_message": ""})
+        e["count"] += 1
+        ts = d.get("__REALTIME_TIMESTAMP")
+        if isinstance(ts, str) and ts.isdigit():
+            e["last_ts"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(ts) / 1e6))
+        e["last_message"] = scrub(d["MESSAGE"])
+    units = sorted(per.values(), key=lambda e: (-e["count"], e["unit"]))[:25]
+    return {"window": "1h", "priority": "err", "total": len(rows), "unit_count": len(per),
+            "capped": len(rows) >= 5000, "units": units}
+
+
+# -- 2. docker container state, Engine API read-only GETs only (never env, labels, mounts or command)
+def _docker_get(path, timeout=5):
+    import http.client
+    import socket as _socket
+
+    class Conn(http.client.HTTPConnection):
+        def connect(self):
+            self.sock = _socket.socket(_socket.AF_UNIX, _socket.SOCK_STREAM)
+            self.sock.settimeout(timeout)
+            self.sock.connect(DOCKER_SOCK)
+    c = Conn("localhost", timeout=timeout)
+    try:
+        c.request("GET", path, headers={"Host": "docker"})
+        r = c.getresponse()
+        body = r.read(2_000_000)
+        if r.status != 200:
+            raise OSError(f"docker api {r.status}")
+        return json.loads(body)
+    finally:
+        c.close()
+
+
+def _iso_age(ts, now):
+    m = re.match(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)", str(ts or ""))
+    if not m or m.group(1).startswith("0001"):
+        return None
+    import calendar
+    return max(0, int(now - calendar.timegm(time.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S"))))
+
+
+def build_docker(now=None):
+    now = time.time() if now is None else now
+    if not os.path.exists(DOCKER_SOCK):
+        return {"ok": True, "available": False, "reason": "docker_not_running", "containers": []}
+    try:
+        lst = _docker_get("/containers/json?all=1")
+    except (OSError, ValueError) as e:
+        return {"ok": False, "available": False, "reason": "docker_api_" + type(e).__name__, "containers": []}
+    out = []
+    for c in (lst if isinstance(lst, list) else [])[:60]:
+        cid = str(c.get("Id", ""))
+        if not re.fullmatch(r"[0-9a-f]{64}", cid):
+            continue
+        name = scrub(((c.get("Names") or ["?"])[0] or "?").lstrip("/"), 64)
+        row = {"name": name, "state": str(c.get("State") or "unknown")[:20], "status": scrub(c.get("Status"), 60),
+               "health": None, "restart_count": None, "uptime_s": None, "exit_code": None, "oom_killed": None}
+        try:
+            ins = _docker_get("/containers/" + cid + "/json")
+            st = ins.get("State") or {}
+            row.update(health=((st.get("Health") or {}).get("Status") or None), restart_count=ins.get("RestartCount"),
+                       exit_code=st.get("ExitCode"), oom_killed=bool(st.get("OOMKilled")),
+                       uptime_s=_iso_age(st.get("StartedAt"), now) if st.get("Running") else None)
+        except (OSError, ValueError):
+            row["inspect"] = "failed"
+        out.append(row)
+    out.sort(key=lambda r: r["name"])
+    bad = [r["name"] for r in out if r["state"] != "running" or r["health"] == "unhealthy"]
+    return {"available": True, "count": len(out), "running": sum(r["state"] == "running" for r in out),
+            "attention": bad, "containers": out}
+
+
+# -- 3. disks: smartctl -H -A when installed and supported, plus kernel counters that work on any (virtual) disk
+def _sys(path, n=64):
+    try:
+        with open(path) as f:
+            return f.read(n).strip()
+    except OSError:
+        return None
+
+
+def _int(v):
+    try:
+        return int(v, 0)
+    except (TypeError, ValueError):
+        return None
+
+
+ATA_KEEP = {5: "reallocated_sectors", 9: "power_on_hours", 187: "reported_uncorrect", 188: "command_timeout",
+            194: "temperature_c", 197: "pending_sectors", 198: "offline_uncorrectable", 199: "udma_crc_errors"}
+
+
+def _smart(dev):
+    if not os.path.exists(SMARTCTL):
+        return {"status": "not_installed", "note": "smartmontools is not installed"}
+    try:
+        rc, out, _err = run([SMARTCTL, "-H", "-A", "-j", "/dev/" + dev], timeout=20)
+    except subprocess.TimeoutExpired:
+        return {"status": "timeout"}
+    try:
+        j = json.loads(out)
+    except ValueError:
+        return {"status": "error", "exit_status": rc}
+    msgs = [scrub(m.get("string"), 120) for m in (j.get("smartctl", {}).get("messages") or []) if isinstance(m, dict)][:3]
+    sup = j.get("smart_support") or {}
+    passed = (j.get("smart_status") or {}).get("passed")
+    res = {"exit_status": rc, "messages": msgs}
+    if passed is None or sup.get("available") is False or rc & 0b11:
+        res["status"] = "unsupported"
+        return res
+    res["status"] = "passed" if passed else "failed"
+    attrs = {}
+    for a in ((j.get("ata_smart_attributes") or {}).get("table") or [])[:60]:
+        if isinstance(a, dict) and a.get("id") in ATA_KEEP:
+            attrs[ATA_KEEP[a["id"]]] = (a.get("raw") or {}).get("value")
+    nv_ = j.get("nvme_smart_health_information_log") or {}
+    for k in ("critical_warning", "percentage_used", "media_errors", "available_spare", "unsafe_shutdowns"):
+        if k in nv_:
+            attrs[k] = nv_[k]
+    if (j.get("temperature") or {}).get("current") is not None:
+        attrs["temperature_c"] = j["temperature"]["current"]
+    if (j.get("power_on_time") or {}).get("hours") is not None:
+        attrs["power_on_hours"] = j["power_on_time"]["hours"]
+    res["attributes"] = attrs
+    return res
+
+
+def build_smart():
+    disks = []
+    try:
+        names = sorted(n for n in os.listdir("/sys/block") if BLOCK_RE.match(n))[:16]
+    except OSError:
+        names = []
+    for n in names:
+        base = "/sys/block/" + n
+        vendor = scrub(_sys(base + "/device/vendor") or "", 24)
+        model = scrub(_sys(base + "/device/model") or _sys(base + "/device/../model") or "", 40)
+        size = _int(_sys(base + "/size"))
+        virt = n.startswith(("vd", "xvd")) or any(v in (vendor + " " + model).upper() for v in ("QEMU", "VIRTIO", "VBOX", "VMWARE", "XEN"))
+        d = {"device": n, "vendor": vendor, "model": model, "size_bytes": size * 512 if size is not None else None,
+             "rotational": _sys(base + "/queue/rotational") == "1", "virtual": virt,
+             "io_errors": _int(_sys(base + "/device/ioerr_cnt")), "io_timeouts": _int(_sys(base + "/device/iotmo_cnt")),
+             "io_done": _int(_sys(base + "/device/iodone_cnt")), "smart": _smart(n)}
+        if virt and d["smart"].get("status") in ("not_installed", "unsupported"):
+            d["smart"]["note"] = ("virtual disk: the hypervisor does not pass SMART through; the provider monitors the "
+                                  "physical drives. I/O error/timeout counters and filesystem errors below still apply.")
+        disks.append(d)
+    fs = []
+    try:
+        for n in sorted(os.listdir("/sys/fs/ext4"))[:16]:
+            if re.fullmatch(r"[a-z0-9]{2,20}", n) and n != "features":
+                fs.append({"fs": n, "type": "ext4", "errors": _int(_sys(f"/sys/fs/ext4/{n}/errors_count")),
+                           "warnings": _int(_sys(f"/sys/fs/ext4/{n}/warning_count"))})
+    except OSError:
+        pass
+    rows = _journal_json(["-k", "-p", "warning", "--since", "-24h", "-n", "20000", "--output-fields=MESSAGE"])
+    kio = None if rows is None else sum(1 for d in rows if re.search(
+        r"I/O error|Buffer I/O error|critical medium error|EXT4-fs error|XFS .*(corruption|error)|nvme.*(timeout|reset)",
+        d["MESSAGE"]))
+    return {"smartctl_installed": os.path.exists(SMARTCTL), "disks": disks, "filesystems": fs,
+            "kernel_io_errors_24h": kio}
+
+
+# -- 4a. per-user processes from /proc (names only, never command lines)
+def _proc_sample():
+    out = {}
+    for p in os.listdir("/proc"):
+        if not p.isdigit():
+            continue
+        try:
+            with open(f"/proc/{p}/stat") as f:
+                raw = f.read(1024)
+            comm = raw[raw.index("(") + 1:raw.rindex(")")]
+            f2 = raw[raw.rindex(")") + 2:].split()
+            uid = os.stat(f"/proc/{p}").st_uid
+        except (OSError, ValueError):
+            continue
+        flags, ticks, rss = int(f2[6]), int(f2[11]) + int(f2[12]), int(f2[21])
+        out[p] = (uid, comm, ticks, rss, bool(flags & 0x00200000))
+    return out
+
+
+def build_users(sample_s=1.0):
+    hz, page = os.sysconf("SC_CLK_TCK"), os.sysconf("SC_PAGE_SIZE")
+    a = _proc_sample()
+    time.sleep(sample_s)
+    b = _proc_sample()
+    users, kthreads = {}, 0
+    for pid, (uid, comm, ticks, rss, kt) in b.items():
+        if kt:
+            kthreads += 1
+            continue
+        cpu = max(0, ticks - a[pid][2]) * 100.0 / hz / sample_s if pid in a and a[pid][0] == uid else 0.0
+        try:
+            name = pwd.getpwuid(uid).pw_name
+        except KeyError:
+            name = f"uid {uid}"
+        u = users.setdefault(name, {"user": name, "uid": uid, "procs": 0, "cpu_pct": 0.0, "rss_bytes": 0, "_by": {}})
+        u["procs"] += 1
+        u["cpu_pct"] += cpu
+        u["rss_bytes"] += rss * page
+        nm = scrub(comm, 16) or "?"
+        t = u["_by"].setdefault(nm, [0, 0.0, 0])
+        t[0] += 1
+        t[1] += cpu
+        t[2] += rss * page
+    rows = []
+    for u in users.values():
+        by = u.pop("_by")
+        u["cpu_pct"] = round(u["cpu_pct"], 1)
+        u["top"] = [{"name": k, "procs": v[0], "cpu_pct": round(v[1], 1), "rss_bytes": v[2]}
+                    for k, v in sorted(by.items(), key=lambda kv: (-kv[1][1], -kv[1][2]))[:5]]
+        rows.append(u)
+    rows.sort(key=lambda u: (-u["cpu_pct"], -u["rss_bytes"]))
+    return {"sample_s": sample_s, "cpus": os.cpu_count(), "kernel_threads": kthreads,
+            "processes": sum(u["procs"] for u in rows), "users": rows[:25],
+            "note": "cpu_pct is per core over the sample (100 = one full core); names are the 15-char kernel comm, never command lines"}
+
+
+# -- 4b. failed logins over 24 h (auth/authpriv journal; lastb is not installed and btmp is unused on this host)
+_IP = r"(?P<ip>[0-9a-fA-F.:]{3,45})"
+LOGIN_PATTERNS = [
+    ("failed_password", re.compile(r"^Failed password for (?:invalid user )?\S* from " + _IP + " port")),
+    ("failed_publickey", re.compile(r"^Failed publickey for (?:invalid user )?\S* from " + _IP + " port")),
+    ("failed_other", re.compile(r"^Failed (?:keyboard-interactive/pam|none|hostbased) for (?:invalid user )?\S* from " + _IP)),
+    ("invalid_user", re.compile(r"^Invalid user .{0,64}? from " + _IP + "(?: port|$)")),
+    ("max_auth_tries", re.compile(r"^(?:error: )?maximum authentication attempts exceeded for .{0,80}? from " + _IP)),
+    ("preauth_closed", re.compile(r"^Connection (?:closed|reset) by (?:authenticating|invalid) user \S* " + _IP + r" port \d+ \[preauth\]")),
+]
+ACCEPT_RE = re.compile(r"^Accepted (publickey|password|keyboard-interactive/pam) for ([a-z_][a-z0-9_-]{0,31}) from ")
+
+
+def _ip_ok(s):
+    import ipaddress
+    try:
+        return str(ipaddress.ip_address(s))
+    except ValueError:
+        return None
+
+
+def build_logins():
+    rows = _journal_json(["--since", "-24h", "-n", "200000", "SYSLOG_FACILITY=4", "SYSLOG_FACILITY=10",
+                          "--output-fields=SYSLOG_IDENTIFIER,MESSAGE"], timeout=30, max_lines=200000)
+    if rows is None:
+        return {"ok": False, "error": "journalctl_timeout", "top_sources": []}
+    counts = {k: 0 for k, _ in LOGIN_PATTERNS}
+    srcs, accepted, other = {}, {}, {}
+    for d in rows:
+        msg, ident = d["MESSAGE"], str(d.get("SYSLOG_IDENTIFIER") or "")
+        if ident.startswith("sshd"):
+            for k, rx in LOGIN_PATTERNS:
+                m = rx.match(msg)
+                if m:
+                    counts[k] += 1
+                    ip = _ip_ok(m.group("ip"))
+                    if ip and k != "preauth_closed":
+                        srcs[ip] = srcs.get(ip, 0) + 1
+                    break
+            else:
+                m = ACCEPT_RE.match(msg)
+                if m:
+                    key = m.group(2) + " (" + m.group(1).split("/")[0] + ")"
+                    accepted[key] = accepted.get(key, 0) + 1
+        elif "authentication failure" in msg and re.fullmatch(r"[a-z0-9_.-]{1,32}", ident):
+            other[ident] = other.get(ident, 0) + 1
+    top = [{"ip": ip, "count": n} for ip, n in sorted(srcs.items(), key=lambda kv: (-kv[1], kv[0]))[:10]]
+    return {"window": "24h", "source": "journal (auth, authpriv)", "ssh": counts,
+            "ssh_failed_total": counts["failed_password"] + counts["failed_publickey"] + counts["failed_other"] + counts["invalid_user"],
+            "unique_sources": len(srcs), "top_sources": top,
+            "accepted": [{"who": k, "count": v} for k, v in sorted(accepted.items(), key=lambda kv: -kv[1])[:10]],
+            "other_auth_failures": [{"service": k, "count": v} for k, v in sorted(other.items(), key=lambda kv: -kv[1])[:10]],
+            "btmp_bytes": (os.stat("/var/log/btmp").st_size if os.path.exists("/var/log/btmp") else None),
+            "note": "usernames tried by failed logins are never returned (people sometimes type a password there)"}
+
+
+def a_health_journal(args):
+    return _health_verb("health-journal", build_journal, ["units"], args)
+
+
+def a_health_docker(args):
+    return _health_verb("health-docker", build_docker, ["containers"], args)
+
+
+def a_health_smart(args):
+    return _health_verb("health-smart", build_smart, ["disks", "filesystems"], args)
+
+
+def a_health_users(args):
+    return _health_verb("health-users", build_users, ["users"], args)
+
+
+def a_health_logins(args):
+    return _health_verb("health-logins", build_logins, ["top_sources", "accepted", "other_auth_failures"], args)
+
+
+HEALTH_VERBS = {"health-journal": a_health_journal, "health-docker": a_health_docker, "health-smart": a_health_smart,
+                "health-users": a_health_users, "health-logins": a_health_logins}
+
+
 ACTIONS = {"status": a_status, "restart": a_restart, "health": a_health, "journal": a_journal,
            "cred-check": a_cred_check, "actions": a_actions,
            "reboot-low": a_reboot_low, "reboot-medium": a_reboot_medium, "reboot-hard": a_reboot_hard,
            "oob-key-status": a_oob_status, "oob-key-add": a_oob_add, "oob-key-retire": a_oob_retire,
-           "oob-key-rollback": a_oob_rollback, "oob-key-revoke": a_oob_revoke}
+           "oob-key-rollback": a_oob_rollback, "oob-key-revoke": a_oob_revoke, **HEALTH_VERBS}
 
 
 def main() -> int:
```

## 2026-11-30 fix: "Containers: Unavailable (bridge_error_ConnectionResetError)" (vc23 phone test)

Cause (read-only on prod): `nulldo-bridge.socket` has `MaxConnections=4` and `MaxConnectionsPerSource=2`, and for a unix
socket the "source" is the peer, so all of Nullink shares 2 slots. `privileged()` opened five bridge connections at once
(ThreadPoolExecutor, one per section). systemd accepted and immediately closed the extras with the request unread, which
Nullink sees as ECONNRESET. `systemctl show nulldo-bridge.socket` showed NRefused=10; the dropped `health-docker`
requests (about 6:29 and 6:33 PM ET) never reached the bridge log, while the ones that did ran in 0.2–0.6 s with
1.2 KB of output. nulldo health-docker itself is fine: fast, small and rc 0.

Fix (Nullink only, `nullvault_status.py`):
- one bridge call at a time (`PRIV_CONCURRENCY = 1`), keeping the second per-peer slot for power and OOB ops;
- a 40 s budget for the whole fetch, with each call's timeout set to what's left;
- a dropped connection is retried once, then reported as `bridge_busy`;
- failures are cached for 5 s, not 60;
- a good result up to 10 min old is shown with `stale: true`.

No nulldo, bridge, socket-unit or sudoers change is needed. It takes effect when Nullink restarts, which needs John's OK.
Optional and not required: raise `MaxConnectionsPerSource` in the socket unit (a privileged install; not proposed).
