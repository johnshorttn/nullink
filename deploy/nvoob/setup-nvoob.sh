#!/bin/bash
# setup-nvoob.sh [--apply]  -  NullVault direct-SSH fallback: server side (PROPOSAL; docs/OOB-SSH-INSTALL.md).
# Without --apply it only prints what it would do. Run as root from the merged repo (/opt/nullink/deploy).
# Idempotent. Never touches sshd_config, the firewall, Nullink or any other user.
set -euo pipefail
R="$(cd "$(dirname "$0")/.." && pwd)"
APPLY=0; [ "${1:-}" = "--apply" ] && APPLY=1
TS=$(date -u +%Y%m%dT%H%M%SZ); B=/var/backups/nullvault-oob/$TS
do_() { echo "+ $*"; if [ $APPLY = 1 ]; then "$@"; fi; }   # errors stop the script (set -e)

if [ $APPLY = 1 ] && [ "$(id -u)" != 0 ]; then echo "run as root" >&2; exit 1; fi
/usr/sbin/visudo -c -f "$R/nvoob/nullvault-oob.sudoers"          # refuse to go on with a bad sudoers file

do_ mkdir -p "$B"
do_ cp -a /usr/local/sbin/nulldo "$B/nulldo"
if [ -e /etc/sudoers.d/nullvault-oob ]; then do_ cp -a /etc/sudoers.d/nullvault-oob "$B/"; fi

# 1. user: system, no groups, password locked, shell /bin/sh (a forced command needs a shell), home /var/lib/nvoob
if ! id nvoob >/dev/null 2>&1; then
  do_ useradd --system --home-dir /var/lib/nvoob --create-home --shell /bin/sh --user-group nvoob
fi
do_ usermod -L nvoob
do_ install -d -o root -g nvoob -m 0750 /var/lib/nvoob/.ssh
do_ install -d -o nvoob -g nvoob -m 0700 /var/lib/nvoob/state
if [ ! -e /var/lib/nvoob/.ssh/authorized_keys ]; then do_ install -o root -g root -m 0644 /dev/null /var/lib/nvoob/.ssh/authorized_keys; fi

# 2. server source of truth for key generations (written only by nulldo oob-key-*)
do_ install -d -o root -g root -m 0755 /etc/nullvault-oob
write_once() { echo "+ write $1"; if [ $APPLY = 1 ] && [ ! -e "$1" ]; then printf '%s\n' "$2" > "$1"; fi; }
write_once /etc/nullvault-oob/generations.json '{"hard": 0, "low": 0, "medium": 0}'
write_once /etc/nullvault-oob/revoked.json '{"hard": [], "low": [], "medium": []}'
do_ chmod 0644 /etc/nullvault-oob/generations.json /etc/nullvault-oob/revoked.json
# staging dir Nullink writes pending-<action>.pub into
do_ install -d -o nullink -g nullink -m 0700 /opt/nullink/data/nullvault/oob

# 3. dispatcher + shared nulldo (same file as the quick-actions PR) + sudoers
do_ install -o root -g root -m 0755 "$R/nvoob/nvoob-action" /usr/local/sbin/nvoob-action
do_ install -o root -g root -m 0755 "$R/nulldo/nulldo" /usr/local/sbin/nulldo
do_ install -d -o root -g root -m 0700 /var/lib/nulldo
do_ install -o root -g root -m 0440 "$R/nvoob/nullvault-oob.sudoers" /etc/sudoers.d/nullvault-oob
do_ /usr/sbin/visudo -c
echo "backup: $B"
