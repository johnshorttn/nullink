# NullVault 0.10 Reports: prod change plan (NOT applied; needs John's OK)

Code PRs: johnshorttn/nullink (feat/v15-reports) + johnshorttn/nullvault (feat/v15-reports, 0.10.0-test vc15).
Facts checked read-only on the VPS (2026-11-30): `/srv/nullverse-reports` is `root:caddy 755` with no ACL, 6 reports;
`nullink` (uid 982, only group `nullink`) cannot write it; `/opt/nullink/data/reports` does not exist; `/srv` and
`/opt` are the same ext4 filesystem (`/dev/sda4`), so delete/restore are plain renames. Caddy only forward_auths
`/reports/*` and proxies to Nullink (share_links._owner_report reads the folder), so no Caddy change is needed.

## Steps (in order, as morc; nothing else changes)
1. Backup: `B=/home/morc/nullink-backups/reports-v15-$(date -u +%Y%m%dT%H%M%SZ); umask 077; mkdir -p $B; cd /opt/nullink;
   git rev-parse HEAD > $B/HEAD.txt; git bundle create $B/prod.bundle --all; sudo tar czf $B/srv-reports.tgz -C /srv nullverse-reports;
   getfacl -p /srv/nullverse-reports > $B/acl-before.txt; sudo -n -u nullink cat data/nullvault/release_pins.json > $B/release_pins.json.before;
   systemctl show nullink -p MainPID -p NRestarts > $B/service-before.txt` (+ health and route codes as usual).
2. Let Nullink rename files in the reports folder (directory ACL only; files keep root:caddy 644; needs root):
   `sudo setfacl -m u:nullink:rwx /srv/nullverse-reports`
3. Store for bot work reports, Page snapshots and the trash (Nullink-owned, private):
   `sudo -n -u nullink install -d -m 700 /opt/nullink/data/reports /opt/nullink/data/reports/items /opt/nullink/data/reports/trash`
4. Code: merge both PRs (fast-forward), then `cd /opt/nullink && git merge --ff-only origin/main`.
5. Restart Nullink only: `sudo -n -u nullink sudo -n /usr/local/sbin/nulldo restart` (nullink-slack-events is not touched).
6. Pin vc15 for the phone: `sudo -n -u nullink python3 /opt/nullink/nullvault.py pin-add --version-code 15 --version-name 0.10.0-test
   --channel test --cert-sha256 69a9ba1dc648af702dc3fdc33e1a836fa7231ac3ec983cd82fc9c4e535fc6dcf --apk-sha256 53f2e0555070b90b0263bf63419f45ced044f4851d2bf94252ce2c56f44f4373` (nullvault-test-arm64-0.10.0-1354bcd.apk, Files id ed6048098d77).
7. Checks: health 200; unauthenticated codes unchanged plus `GET /api/reports` 401, `GET /api/vault/reports` 401;
   `report-list` shows the 6 portal reports; `/api/portal/reports` and `/reports/<name>` unchanged.
8. Optional: file the existing bot work reports (each one is a separate add, so nothing goes up unasked):
   `ssh … 'sudo -n -u nullink python3 /opt/nullink/nullvault.py report-add --kind bot --file - --filename ANVIL-REPORT-x.md --source box:/workspace/forge/...' < file`

No sudoers, nulldo allowlist, Caddy or DNS change; no reboot.

## Rollback
- Pin: `sudo -n -u nullink python3 /opt/nullink/nullvault.py pin-revoke --version-code 15` (a vc15 phone locks out at sync, no wipe).
- Put back any portal report that is in the trash FIRST: `sudo -n -u nullink python3 /opt/nullink/nullvault.py report-list`
  then `report-restore --trash-id <id>` for each TRASH line of kind portal (or `sudo tar xzf $B/srv-reports.tgz -C /srv`).
- Code: `cd /opt/nullink && git revert --no-edit <merge sha> && sudo -n -u nullink sudo -n /usr/local/sbin/nulldo restart`.
- ACL: `sudo setfacl -x u:nullink /srv/nullverse-reports` (compare with `$B/acl-before.txt`; `getfacl` then shows no `user:nullink`).
- Store: `/opt/nullink/data/reports` can stay (unused by the old code) or be removed after checking it holds nothing John wants.

## Found while applying (2026-11-30 1:10 AM ET)
The nullink unit runs with `ProtectSystem=strict` and `ReadWritePaths=/opt/nullink/data /opt/nullink/uploads /opt/nullink/scratch
/opt/nullink/playground /opt/nullink/secrets`. Inside the service `/srv/nullverse-reports` stays read-only even with the ACL,
so deleting a PORTAL report answers `503 portal_read_only` and nothing moves. Bot and Page reports (under data/) delete and
restore normally. Enabling portal deletes needs one more change that is NOT in this plan (a unit drop-in, John's OK):
`/etc/systemd/system/nullink.service.d/reports-rw.conf` with `[Service]` + `ReadWritePaths=/srv/nullverse-reports`, then
`systemctl daemon-reload` + nulldo restart. Rollback: remove that file, daemon-reload, restart. The ACL stays harmless without it.
