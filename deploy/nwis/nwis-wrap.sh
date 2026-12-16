#!/usr/bin/env bash
# nwis-wrap v0.2 (NBiS). Fail-closed bwrap launcher. Root only.
# v0.1 pilot installed 2026-12-11 (John approved pilot, t1516u).
# v0.2 2026-12-11: John approved NBiS migration (6:39 PM ET): adds cgroup limits (systemd scope),
#   seccomp denylist, OpenAI-only egress via unix-socket proxy, Codex/Chrome/PostgreSQL runtime,
#   read-only .git/config and .git/hooks.
# 2026-12-12 (John approved NBiS workspace lock, 8:12 PM ET Dec 11): if the launcher passes a lease
#   (NWIS_LEASE_FILE/NWIS_JOB_ID/NWIS_LEASE_TOKEN), validate it and bind it READ-ONLY at /nwis/lease.json.
# usage (as root): [NWIS_UNIT=name] nwis-wrap.sh /etc/nwis/nbis.json -- <argv...>
set -euo pipefail
fail(){ echo "NWIS FAIL-CLOSED: $*" >&2; exit 97; }
[ "$(id -u)" = 0 ] || fail "must run as root"
MANIFEST=${1:?manifest}; shift; [ "${1:-}" = "--" ] && shift; [ $# -gt 0 ] || fail "no argv"
for b in bwrap jq setpriv timeout systemd-run; do command -v $b >/dev/null || fail "$b missing"; done
[ "$(stat -c %u:%a "$MANIFEST")" = "0:644" ] || fail "manifest must be root-owned 0644"
jq -e '.nwis_version=="0.2" and (.owner_approval.approved_by|length>0) and (.owner_approval.expires|length>0)' "$MANIFEST" >/dev/null || fail "manifest/approval invalid"
EXP=$(jq -r .owner_approval.expires "$MANIFEST"); [ "$(date -u +%F)" \< "$EXP" ] || [ "$(date -u +%F)" = "$EXP" ] || fail "approval expired"
PROJ=$(jq -r .project_id "$MANIFEST"); [[ "$PROJ" =~ ^[a-z0-9-]+$ ]] || fail "bad project id"
MEM=$(jq -r .limits.memory_max "$MANIFEST"); SWAP=$(jq -r .limits.swap_max "$MANIFEST"); TASKS=$(jq -r .limits.tasks_max "$MANIFEST"); CPU=$(jq -r .limits.cpu_quota "$MANIFEST")
for v in "$MEM" "$SWAP" "$TASKS" "$CPU"; do [[ "$v" =~ ^[0-9]+[KMG%]?$ ]] || fail "bad limit $v"; done
# 1) enter a transient cgroup scope with memory / task / CPU limits (re-exec once).
if [ -z "${NWIS_IN_SCOPE:-}" ]; then
  UNIT=${NWIS_UNIT:-nwis-$PROJ-$(date -u +%Y%m%dT%H%M%S)-$$}; [[ "$UNIT" =~ ^nwis-[A-Za-z0-9_.-]+$ ]] || fail "bad unit"
  export NWIS_IN_SCOPE=1
  exec systemd-run --scope --quiet --collect --unit="$UNIT" --slice=nwis.slice \
    -p MemoryMax="$MEM" -p MemorySwapMax="$SWAP" -p TasksMax="$TASKS" -p CPUQuota="$CPU" \
    -- "$0" "$MANIFEST" -- "$@"
fi
unset NWIS_IN_SCOPE
ROOT=$(jq -r .root "$MANIFEST"); [ "$(realpath -e "$ROOT")" = "$ROOT" ] || fail "root not canonical"
USER_=$(jq -r .identity.user "$MANIFEST"); UID_=$(id -u "$USER_") || fail "no identity"; GID_=$(id -g "$USER_")
[ "$UID_" -ne 0 ] || fail "uid 0"; [ "$UID_" -ne "$(id -u nullink-codex)" ] || fail "uid == dispatcher"
[ "$(id -G "$USER_")" = "$GID_" ] || fail "identity has supplementary groups"
SCR=$(jq -r .filesystem.scratch "$MANIFEST"); [ "$(stat -c %U "$SCR")" = "$USER_" ] || fail "scratch owner"
POL=$(jq -r .policy_version "$MANIFEST"); TMO=$(jq -r .limits.timeout_s "$MANIFEST"); [[ "$TMO" =~ ^[0-9]+$ ]] || fail "bad timeout"
ETC=$(jq -r .filesystem.synthetic_etc "$MANIFEST")
SECC=$(jq -r .seccomp.bpf "$MANIFEST"); [ "$(stat -c %u:%a "$SECC")" = "0:644" ] || fail "seccomp filter must be root-owned 0644"
RO=(); while read -r p; do [ -n "$p" ] || continue; [ -e "$p" ] || fail "runtime_ro missing $p"; case "$p" in /usr) continue;; /opt/codex|/opt/google/chrome|/etc/ssl|/etc/ca-certificates|/etc/fonts|/etc/ld.so.cache|/etc/localtime) RO+=(--ro-bind "$p" "$p");; *) fail "runtime_ro not allowed: $p";; esac; done < <(jq -r '.filesystem.runtime_ro[]?' "$MANIFEST")
OVR=(); while IFS=$'\t' read -r src dst; do [ -n "$src" ] || continue; case "$src" in /usr/local/lib/nwis/*) ;; *) fail "overlay src";; esac; [ "$(stat -c %u "$src")" = 0 ] || fail "overlay src owner"; OVR+=(--ro-bind "$src" "$dst"); done < <(jq -r '.filesystem.synthetic_files // {} | to_entries[] | "\(.value)\t\(.key)"' "$MANIFEST")
GITRO=(); while read -r p; do [ -n "$p" ] && [ -e "$p" ] && GITRO+=(--ro-bind "$p" "$p"); done < <(jq -r '.filesystem.workspace_ro[]?' "$MANIFEST")
OVER=(); while read -r p; do [ -n "$p" ] && OVER+=(--bind "$SCR/overlay/$(basename "$p")" "$p"); done < <(jq -r '.filesystem.hide_with_scratch[]?' "$MANIFEST")
NET=(); EMODE=$(jq -r .egress.mode "$MANIFEST")
case "$EMODE" in
  none) ;;
  proxy-allowlist)
    SOCK=$(jq -r .egress.socket "$MANIFEST"); [ -S "$SOCK" ] || fail "egress socket missing"
    NET=(--ro-bind "$SOCK" /nwis/egress.sock --setenv NWIS_EGRESS_SOCK /nwis/egress.sock \
         --setenv HTTPS_PROXY http://127.0.0.1:3128 --setenv https_proxy http://127.0.0.1:3128 \
         --setenv HTTP_PROXY http://127.0.0.1:3128 --setenv http_proxy http://127.0.0.1:3128 \
         --setenv NO_PROXY 127.0.0.1,localhost,::1 --setenv no_proxy 127.0.0.1,localhost,::1);;
  *) fail "unsupported egress mode";;
esac
LEASE=()
if [ -n "${NWIS_LEASE_FILE:-}" ]; then
  [ "$NWIS_LEASE_FILE" = "/run/nwis/leases/$PROJ.json" ] || fail "lease path not allowed"
  { [ -f "$NWIS_LEASE_FILE" ] && [ ! -L "$NWIS_LEASE_FILE" ]; } || fail "lease missing"
  [ "$(stat -c %u:%a "$NWIS_LEASE_FILE")" = "0:644" ] || fail "lease must be root-owned 0644"
  [[ "${NWIS_JOB_ID:-}" =~ ^[A-Za-z0-9_.-]{1,80}$ ]] || fail "bad lease job id"
  [[ "${NWIS_LEASE_TOKEN:-}" =~ ^[0-9]{1,18}$ ]] || fail "bad lease token"
  jq -e --arg j "$NWIS_JOB_ID" --argjson t "$NWIS_LEASE_TOKEN" --arg p "$PROJ" '.job_id==$j and .fencing_token==$t and .project==$p' "$NWIS_LEASE_FILE" >/dev/null || fail "lease does not match job"
  LEASE=(--ro-bind "$NWIS_LEASE_FILE" /nwis/lease.json --setenv NWIS_LEASE /nwis/lease.json --setenv NWIS_JOB_ID "$NWIS_JOB_ID" --setenv NWIS_LEASE_TOKEN "$NWIS_LEASE_TOKEN")
fi
ENVARGS=(); while read -r k; do [ -n "$k" ] && [ -n "${!k+x}" ] && ENVARGS+=(--setenv "$k" "${!k}"); done < <(jq -r '.env_allowlist[]?' "$MANIFEST")
EXTRAENV=(); while IFS=$'\t' read -r k v; do [ -n "$k" ] && EXTRAENV+=(--setenv "$k" "$v"); done < <(jq -r '.env_fixed // {} | to_entries[] | "\(.key)\t\(.value)"' "$MANIFEST")
for fd in $(ls /proc/$$/fd); do [ "$fd" -gt 2 ] && eval "exec $fd>&-" 2>/dev/null; done; true  # close inherited FDs
exec 9<"$SECC"
exec setpriv --reuid="$UID_" --regid="$GID_" --clear-groups --no-new-privs --inh-caps=-all --bounding-set=-all -- \
 timeout --foreground --kill-after=10 "$TMO" \
 bwrap --die-with-parent --new-session --unshare-all --unshare-user --disable-userns --hostname "nwis-$PROJ" --cap-drop ALL --clearenv \
  --seccomp 9 \
  --ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/sbin /sbin --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
  "${RO[@]}" \
  --ro-bind "$ETC/passwd" /etc/passwd --ro-bind "$ETC/group" /etc/group --ro-bind "$ETC/hosts" /etc/hosts \
  "${OVR[@]}" \
  --proc /proc --dev /dev --tmpfs /tmp --tmpfs /dev/shm \
  --bind "$ROOT" "$ROOT" "${OVER[@]}" "${GITRO[@]}" --bind "$SCR" "$SCR" \
  --setenv PATH /usr/bin:/bin --setenv HOME "$SCR/home" --setenv LANG C.UTF-8 --setenv TMPDIR /tmp \
  --setenv GIT_CONFIG_NOSYSTEM 1 --setenv GIT_CONFIG_GLOBAL /dev/null \
  --setenv GIT_CONFIG_COUNT 1 --setenv GIT_CONFIG_KEY_0 safe.directory --setenv GIT_CONFIG_VALUE_0 "$ROOT" \
  --setenv PYTHONDONTWRITEBYTECODE 1 --setenv PYTHONPYCACHEPREFIX "$SCR/cache/pycache" \
  --setenv NWIS_PROJECT "$PROJ" --setenv NWIS_POLICY "$POL" "${NET[@]}" "${LEASE[@]}" "${EXTRAENV[@]}" "${ENVARGS[@]}" \
  --remount-ro / --chdir "$ROOT" -- /usr/local/lib/nwis/nwis-sandbox-init "$@"
