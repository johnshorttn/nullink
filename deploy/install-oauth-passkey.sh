#!/bin/sh
# Install/upgrade the Nullink OAuth passkey approval files into /opt/nullink-master (root only).
# Usage: sudo sh deploy/install-oauth-passkey.sh [/opt/nullink]
# Backs up /opt/nullink-master first, installs py_webauthn (pinned, sha256-verified wheels) into a root-owned
# vendor dir, copies the OAuth files, restarts ONLY nullink-oauth-gateway, health-checks it and rolls
# back automatically on failure. Never prints secrets. Does not enroll passkeys or touch requests.
set -eu
SRC="${1:-/opt/nullink}"
DST=/opt/nullink-master
BACKUPS=/opt/nullink-deployment-backups
TS=$(date -u +%Y%m%dT%H%M%SZ)
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
[ -f "$SRC/oauth_passkey.py" ] || { echo "no oauth_passkey.py in $SRC" >&2; exit 1; }
mkdir -p "$BACKUPS"
BACKUP="$BACKUPS/nullink-master-pre-passkey-$TS.tgz"
tar -C /opt -czf "$BACKUP" nullink-master
echo "backup: $BACKUP"

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
fetch() { # url sha256
  f="$WORK/$(basename "$1")"
  curl -fsSL --proto '=https' -o "$f" "$1"
  echo "$2  $f" | sha256sum -c --quiet - || { echo "checksum mismatch: $1" >&2; exit 1; }
}
fetch https://files.pythonhosted.org/packages/90/5b/f73513367a9d34b199de916b44306acfa4027b57f7e22200421212b1f763/webauthn-2.7.1-py3-none-any.whl d57e9613c65e0c6a4db7ee715fb49ebdf3c4a6eb3979729eeb497c99105e8181
fetch https://files.pythonhosted.org/packages/42/ff/b83492b096fbef26e9cb62c1a4bf2d3cef579ea7b33138c6c37c4ae66f67/cbor2-5.9.0-py3-none-any.whl 27695cbd70c90b8de5c4a284642c2836449b14e2c2e07e3ffe0744cb7669a01b
mkdir "$WORK/vendor"
for w in "$WORK"/*.whl; do python3 -m zipfile -e "$w" "$WORK/vendor"; done
chown -R root:root "$WORK/vendor"; chmod -R u=rwX,go=rX "$WORK/vendor"
python3 -c 'import sys; sys.path.append(sys.argv[1]); import webauthn, cbor2' "$WORK/vendor"

rollback() {
  echo "ROLLING BACK from $BACKUP" >&2
  rm -rf "$DST.failed"; mv "$DST" "$DST.failed" 2>/dev/null || true
  tar -C /opt -xzf "$BACKUP"
  systemctl restart nullink-oauth-gateway || true
  exit 1
}

rm -rf "$DST/vendor.new"; cp -a "$WORK/vendor" "$DST/vendor.new"
rm -rf "$DST/vendor"; mv "$DST/vendor.new" "$DST/vendor"
for f in oauth_store.py oauth_gateway.py oauth_passkey.py; do install -o root -g root -m 0644 "$SRC/$f" "$DST/$f"; done
install -d -o root -g root -m 0755 "$DST/oauth_passkey_static"
for f in app.js app.css; do install -o root -g root -m 0644 "$SRC/oauth_passkey_static/$f" "$DST/oauth_passkey_static/$f"; done
(cd "$DST" && python3 -m py_compile oauth_store.py oauth_gateway.py oauth_passkey.py) || rollback
find "$DST" -name __pycache__ -prune -exec rm -rf {} +

systemctl restart nullink-oauth-gateway
ok=0
for i in 1 2 3 4 5 6 7 8 9 10; do
  sleep 1
  code=$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8770/.well-known/oauth-authorization-server/connect/oauth || true)
  if [ "$code" = 200 ] && systemctl is-active --quiet nullink-oauth-gateway; then ok=1; break; fi
done
[ "$ok" = 1 ] || rollback
code=$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8770/connect/oauth/passkey/approve?request=00000000000000000000000000000000 || true)
[ "$code" = 200 ] || rollback
echo "nullink-oauth-gateway healthy with passkey approval; backup at $BACKUP"
