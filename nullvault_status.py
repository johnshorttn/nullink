"""NullVault server status (Stage 2, 2026-11-12). Flag NULLVAULT_STATUS=1 (default OFF), under NULLVAULT_ENABLED.

A per-server card for the phone: health, uptime, load, memory, disk, key services (systemd ActiveState through an
unprivileged `systemctl show`, the same thing any local user can read), and expiry DATES for TLS certificates and
admin-listed tokens. Never token values: TLS expiry comes from the public certificate; the admin seed file
data/nullvault/token_expiry.json is reduced to name/kind/expires_at before anything leaves this module.

Auth: Bearer device token (nvd_) or a status-only token (nvs_) issued for a fingerprint-signed request, so the
phone's opt-in background check can read status without unlocking the vault. Both die with a revoke/flag.

Down alerts: no push service (no Firebase/FCM). A server thread checks every 60 s and sends a Slack DM through the
existing NullVault alert path on active -> not-active transitions (and recovery), rate-limited per item.
Monitor fix (2026-11-23): a failed `systemctl show` (timeout/OSError/empty output) is "check_failed" (ok=None), never
DOWN; a DOWN alert needs DOWN_CONFIRM consecutive real failed readings, and "is back" only follows an alerted DOWN.
Left out because they need privileges nullink does not have: other units' journal errors, docker container state
(docker socket), SMART/disk health, other users' process details, failed-login counts.

Privileged health (PROPOSAL 2026-11-30, John 1:48 PM ET "Add them"; docs/HEALTH-PRIVILEGED-INSTALL-PLAN.md). Flag
NULLVAULT_STATUS_PRIV=1 (default OFF). GET /api/vault/status/privileged (device Bearer nvd_ only; the background
status-only token cannot read it) asks the root nulldo-bridge for five fixed, argument-free, read-only ops
(health-journal|docker|smart|users|logins). Nullink is NOT added to adm, systemd-journal or docker. Each op returns
a sanitized, size-capped JSON summary that nulldo caches root-side; this module caches again (PRIV_TTL) and
rate-limits per device, so the phone cannot hammer the host. With the flag off, or the bridge op missing, the old
"omitted" list / a per-section "unavailable" reason is shown instead.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

nv = None
server = None

DEFAULT_SERVICES = ["nullink", "caddy", "nullmail", "nullink-mcp", "mcp-gateway", "linguasheet", "storycast-app",
                    "postfix", "docker", "ssh", "tailscaled", "nullink-deploy-hook"]
STATUS_TOKEN_TTL = 90 * 86400
CACHE_TTL = 30
TLS_CACHE_TTL = 6 * 3600
ALERT_GAP = 1800
SYSTEMCTL_TIMEOUT = 15
SYSTEMCTL_RETRY_SLEEP = 1.0
DOWN_CONFIRM = 2  # consecutive real (not check_failed) failed readings before a DOWN alert
DISK_ALERT_PCT = 95
OMITTED = ["journal errors of other units (needs adm/systemd-journal group)",
           "docker container state (needs the docker socket)",
           "SMART / disk hardware health (needs root)",
           "other users' process details and failed-login counts (needs root)"]
PRIV_SECTIONS = {"journal": "health-journal", "docker": "health-docker", "disks": "health-smart",
                 "users": "health-users", "logins": "health-logins"}
PRIV_TTL = 60
PRIV_TIMEOUT = 45
# vc23 phone test 2026-11-30: "Containers: Unavailable (bridge_error_ConnectionResetError)". nulldo-bridge.socket has
# MaxConnections=4 and MaxConnectionsPerSource=2 (per peer: all of Nullink), and the five sections were fetched in
# parallel, so systemd accepted then dropped the extra connections with the request unread -> ECONNRESET in Nullink
# (NRefused=10 on prod; the dropped op never reached the bridge log). One health call at a time keeps the second
# per-peer slot free for power/OOB ops; the whole fetch is bounded; a dropped connection is retried once.
PRIV_CONCURRENCY = 1
PRIV_BUDGET_S = 40          # all five sections, end to end
PRIV_FAIL_TTL = 5           # failures are not cached for the full TTL
PRIV_STALE_MAX = 600        # on failure, a good result up to 10 min old is shown, marked stale
PRIV_RETRY_DELAY_S = 0.3
_priv_sem = threading.BoundedSemaphore(PRIV_CONCURRENCY)
_priv_good: dict = {}
PRIV_MAX = 16384
PRIV_DEVICE_LIMIT = (30, 600)
_priv_cache: dict = {}
_priv_limits = None
_UNIT = re.compile(r"^[A-Za-z0-9@_.:-]{1,80}$")
_lock = threading.RLock()
_cache: dict = {"t": 0.0, "data": None}
_tls_cache: dict = {"t": 0.0, "certs": []}
_mon: dict = {"state": {}, "last_alert": {}, "fails": {}, "alerted": set(), "thread": None}


def _log(msg: str) -> None:
    print(f"nullvault-status: {msg}", file=sys.stderr, flush=True)


def bind(nv_mod, srv):
    global nv, server
    nv, server = nv_mod, srv


def enabled() -> bool:
    return os.environ.get("NULLVAULT_STATUS", "0") == "1"


def _now_iso(t=None) -> str:
    return datetime.fromtimestamp(t if t is not None else time.time(), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def services() -> list[str]:
    raw = os.environ.get("NULLVAULT_STATUS_SERVICES")
    names = [s.strip() for s in raw.split(",")] if raw else list(DEFAULT_SERVICES)
    try:
        d = json.loads((nv.nv_dir() / "status_services.json").read_text(encoding="utf-8"))
        names = [str(s) for s in d.get("services", [])] or names
    except (OSError, ValueError, AttributeError):
        pass
    return [n for n in names if _UNIT.match(n)][:40]


# ---------------------------------------------------------------- metrics (read-only, unprivileged)

def run_systemctl_show(units: list[str]) -> str:  # tests patch this
    """`systemctl show` with a 15 s timeout, retried once after 1 s; the last error is re-raised."""
    if not units:
        return ""
    cmd = ["systemctl", "show", "--no-pager", "-p", "Id", "-p", "ActiveState", "-p", "SubState",
           "-p", "ActiveEnterTimestamp", "-p", "LoadState", *[u if "." in u else u + ".service" for u in units]]
    last = None
    for attempt in range(2):
        if attempt:
            time.sleep(SYSTEMCTL_RETRY_SLEEP)
        try:
            return subprocess.run(cmd, capture_output=True, text=True, timeout=SYSTEMCTL_TIMEOUT, check=False).stdout
        except (OSError, subprocess.SubprocessError) as e:
            last = e
    raise last


def parse_show(text: str) -> list[dict]:
    out, cur = [], {}
    for line in (text or "").splitlines() + [""]:
        if not line.strip():
            if cur:
                out.append(cur)
            cur = {}
            continue
        k, _, v = line.partition("=")
        cur[k] = v
    res = []
    for c in out:
        name = c.get("Id", "").removesuffix(".service")
        if not name:
            continue
        state = c.get("ActiveState") or "unknown"
        if c.get("LoadState") == "not-found":
            state = "not-found"
        res.append({"name": name, "active": state, "sub": c.get("SubState") or "", "since": c.get("ActiveEnterTimestamp") or None,
                    "ok": state == "active"})
    return res


def service_states() -> list[dict]:
    """Unit rows. If the check itself fails, every row is active="unknown", sub="check_failed", ok=None (not DOWN)."""
    names = services()
    try:
        rows = parse_show(run_systemctl_show(names))
        if names and not rows:
            raise subprocess.SubprocessError("empty systemctl show output")
        return rows
    except (OSError, subprocess.SubprocessError) as e:
        _log(f"WARNING service check failed ({type(e).__name__}: {str(e)[:200]}); reporting check_failed, not DOWN")
        return [{"name": n, "active": "unknown", "sub": "check_failed", "since": None, "ok": None} for n in names]


def _read(p: str) -> str:
    try:
        return Path(p).read_text(encoding="ascii")
    except OSError:
        return ""


def host_metrics() -> dict:
    up = _read("/proc/uptime").split()
    la = _read("/proc/loadavg").split()
    mem = {}
    for line in _read("/proc/meminfo").splitlines():
        k, _, v = line.partition(":")
        if k in ("MemTotal", "MemAvailable"):
            mem[k] = int(v.split()[0]) * 1024
    disks = []
    seen = set()
    for mount in ("/", str(server.BASE) if server else "/opt/nullink"):
        try:
            st = os.stat(mount)
            if st.st_dev in seen:
                continue
            seen.add(st.st_dev)
            du = shutil.disk_usage(mount)
            disks.append({"mount": mount, "total": du.total, "used": du.used, "free": du.free,
                          "pct": round(du.used * 100 / du.total, 1) if du.total else 0.0})
        except OSError:
            continue
    return {"uptime_s": int(float(up[0])) if up else None,
            "load": [float(x) for x in la[:3]] if len(la) >= 3 else None,
            "mem": {"total": mem.get("MemTotal"), "available": mem.get("MemAvailable")} if mem else None,
            "disk": disks}


def cert_expiry(host: str, port: int = 443, connect: str = "127.0.0.1") -> str | None:  # tests patch this
    ctx = ssl.create_default_context()
    with socket.create_connection((connect, port), timeout=3) as s:
        with ctx.wrap_socket(s, server_hostname=host) as t:
            na = t.getpeercert().get("notAfter")
    return _now_iso(ssl.cert_time_to_seconds(na)) if na else None


def tls_hosts() -> list[str]:
    try:
        import nullvault_ext as ext
        return [s["host"] for s in ext.discover()["sites"]][:20]
    except Exception:  # noqa: BLE001
        return []


def tls_certs() -> list[dict]:
    now = time.time()
    with _lock:
        if now - _tls_cache["t"] < TLS_CACHE_TTL and _tls_cache["t"]:
            return _tls_cache["certs"]
    out = []
    for h in tls_hosts():
        try:
            exp = cert_expiry(h)
        except (OSError, ssl.SSLError, ValueError):
            exp = None
        out.append({"name": h, "kind": "tls_certificate", "expires_at": exp})
    with _lock:
        _tls_cache.update(t=now, certs=out)
    return out


def seeded_tokens() -> list[dict]:
    """Admin seed: {"tokens": [{"name", "kind", "expires_at"}]}. Only those three keys are ever read."""
    try:
        d = json.loads((nv.nv_dir() / "token_expiry.json").read_text(encoding="utf-8"))
    except (OSError, ValueError, AttributeError):
        return []
    out = []
    for t in (d.get("tokens") or [])[:100]:
        if not isinstance(t, dict):
            continue
        exp = str(t.get("expires_at") or "")
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}([T ][0-9:]{5,8}(Z|[+-]\d{2}:?\d{2})?)?", exp):
            exp = None
        out.append({"name": str(t.get("name") or "")[:80], "kind": str(t.get("kind") or "token")[:40], "expires_at": exp})
    return out


def _days_left(exp: str | None, now: float) -> int | None:
    if not exp:
        return None
    try:
        s = exp.replace("Z", "+00:00")
        dt = datetime.fromisoformat(s if ("T" in s or " " in s) else s + "T00:00:00+00:00")
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return int((dt.timestamp() - now) // 86400)
    except ValueError:
        return None


def collect(force: bool = False) -> dict:
    now = time.time()
    with _lock:
        if not force and _cache["data"] and now - _cache["t"] < CACHE_TTL:
            return _cache["data"]
    raw = service_states()
    failed = [s["name"] for s in raw if s["ok"] is None]
    # Wire shape stays backward compatible: the app's ServiceState.ok is a non-null Boolean, so a check_failed row is
    # sent as ok=false plus check_failed=true, and it is NOT listed in health.down.
    svcs = [dict(s, ok=False, check_failed=True) if s["ok"] is None else s for s in raw]
    tokens = [dict(t, days_left=_days_left(t["expires_at"], now)) for t in tls_certs() + seeded_tokens()]
    import nullvault_ext as ext
    hm = host_metrics()
    data = {"server_label": ext.server_label(), "time": _now_iso(now),
            "health": {"ok": True, "services_ok": (all(s["ok"] for s in raw) if not failed else None) if raw else None,
                       "down": [s["name"] for s in raw if s["ok"] is False], "check_failed": failed},
            **hm, "services": svcs, "tokens": tokens, "omitted": [] if priv_enabled() else OMITTED,
            "privileged": priv_enabled()}
    with _lock:
        _cache.update(t=now, data=data)
    return data


# ---------------------------------------------------------------- status tokens (nvs_)

def _tok_file() -> Path:
    return nv.nv_dir() / "status_tokens.json"


def _load_toks() -> dict:
    try:
        d = json.loads(_tok_file().read_text(encoding="utf-8"))
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def issue_token(device_id: str) -> tuple[str, int]:
    tok = "nvs_" + nv.b64url(secrets.token_bytes(32))
    now = int(time.time())
    with _lock:
        d = _load_toks()
        d[device_id] = {"hash": hashlib.sha256(tok.encode()).hexdigest(), "issued_at": now, "expires_at": now + STATUS_TOKEN_TTL}
        server._atomic_write_json(_tok_file(), d)
    return tok, STATUS_TOKEN_TTL


def device_for_status(h):
    """nvd_ device token or nvs_ status token -> active device, else None (response sent)."""
    tok = h._bearer_token() or ""
    if tok.startswith("nvs_"):
        hsh = hashlib.sha256(tok.encode()).hexdigest()
        now = time.time()
        did = next((k for k, v in _load_toks().items()
                    if isinstance(v, dict) and secrets.compare_digest(v.get("hash", ""), hsh) and v.get("expires_at", 0) > now), None)
        d = nv.devices().get(did) if did else None
        if not d:
            h._json(401, {"error": "unauthorized"})
            return None
        if d["status"] != "active":
            h._json(403, {"error": d["status"], "wipe": True})
            return None
        return d
    return nv._device_from_bearer(h)


# ---------------------------------------------------------------- down monitor -> existing Slack alert path

def _send(key: str, text: str, now: float) -> bool:
    last = _mon["last_alert"].get(key)
    if last is not None and now - last < ALERT_GAP:
        return False
    _mon["last_alert"][key] = now
    nv.alert(text)
    return True


def monitor_tick(now: float | None = None) -> list[str]:
    """One check. Alerts on active -> not-active (and back), and disk crossing DISK_ALERT_PCT. Returns texts sent.

    ok=None (check_failed) leaves the stored state alone and never alerts. DOWN needs DOWN_CONFIRM consecutive real
    failed readings after a known-ok state; "is back" is sent only after a DOWN alert actually went out."""
    now = now or time.time()
    sent = []
    import nullvault_ext as ext
    label = ext.server_label()
    items = {("svc:" + s["name"]): (s["ok"], s["active"]) for s in service_states() if s["active"] != "not-found"}
    for dk in host_metrics()["disk"]:
        items["disk:" + dk["mount"]] = (dk["pct"] < DISK_ALERT_PCT, f"{dk['pct']}% used")
    with _lock:
        fails, alerted = _mon.setdefault("fails", {}), _mon.setdefault("alerted", set())
        for key, (ok, detail) in items.items():
            if ok is None:
                continue  # the check failed, not the unit: no state change, no alert
            what = key.split(":", 1)[1]
            prev = _mon["state"].get(key)
            if ok:
                fails[key] = 0
                _mon["state"][key] = True
                if key in alerted:
                    alerted.discard(key)
                    text = f":large_green_circle: NullVault status: *{what}* on {label} is back ({detail})"
                    if _send(key + ":up", text, now):
                        sent.append(text)
                continue
            fails[key] = fails.get(key, 0) + 1
            if prev is None:
                _mon["state"][key] = False  # first sighting is the baseline; only transitions alert
                continue
            if prev is False or fails[key] < DOWN_CONFIRM:
                continue  # already down, or not confirmed yet (state stays ok until confirmed)
            _mon["state"][key] = False
            text = f":red_circle: NullVault status: *{what}* on {label} is DOWN ({detail})"
            if _send(key + ":down", text, now):
                alerted.add(key)
                sent.append(text)
    return sent


def start_monitor() -> bool:
    if _mon["thread"] or os.environ.get("NULLVAULT_STATUS_MONITOR", "1") == "0":
        return False

    def loop():
        while True:
            time.sleep(60)
            try:
                if nv and nv.enabled() and enabled():
                    if nv.server is None:  # alerts need the live server module (Slack); bind once
                        for m in (sys.modules.get("__main__"), sys.modules.get("server")):
                            if m is not None and hasattr(m, "_slack_dm_channel"):
                                nv.server = m
                                globals()["server"] = m
                                break
                    if nv.server is not None:
                        import nullvault_ext as ext
                        ext.bind(nv, nv.server)
                        globals()["server"] = nv.server
                        monitor_tick()
            except Exception as e:  # noqa: BLE001 - never take the server down
                _log(f"ERROR monitor tick failed ({type(e).__name__}: {str(e)[:200]})")
    t = threading.Thread(target=loop, name="nullvault-status", daemon=True)
    _mon["thread"] = t
    t.start()
    return True


# ---------------------------------------------------------------- privileged health (root bridge, read-only)

def priv_enabled() -> bool:
    return os.environ.get("NULLVAULT_STATUS_PRIV", "0") == "1"


def priv_bridge(op: str, device: str, timeout: float = PRIV_TIMEOUT) -> dict:  # tests patch this
    import uuid
    import nullvault_actions as act
    return act.bridge_call(op, uuid.uuid4().hex, device, max(1.0, min(PRIV_TIMEOUT, timeout)))


def _priv_call(op: str, device: str, deadline: float) -> dict:
    """One bridge call under the concurrency limit, bounded by [deadline]; a dropped connection is retried once."""
    for attempt in (0, 1):
        left = deadline - time.monotonic()
        if left <= 1:
            raise TimeoutError("budget")
        if not _priv_sem.acquire(timeout=left):
            raise TimeoutError("busy")
        try:
            return priv_bridge(op, device, min(PRIV_TIMEOUT, deadline - time.monotonic()))
        except (ConnectionResetError, BrokenPipeError, ConnectionAbortedError):
            if attempt:
                raise
        finally:
            _priv_sem.release()
        time.sleep(PRIV_RETRY_DELAY_S)
    raise TimeoutError("unreachable")


def _priv_one(section: str, device: str, now: float, deadline: float | None = None) -> dict:
    op = PRIV_SECTIONS[section]
    deadline = time.monotonic() + PRIV_BUDGET_S if deadline is None else deadline
    with _lock:
        hit = _priv_cache.get(section)
        if hit and 0 <= now - hit[0] < (PRIV_TTL if hit[1].get("available") else PRIV_FAIL_TTL):
            return hit[1]
    try:
        rep = _priv_call(op, device, deadline)
    except (FileNotFoundError, ConnectionRefusedError, PermissionError):
        res = {"available": False, "reason": "bridge_not_installed"}
    except (TimeoutError, socket.timeout):
        res = {"available": False, "reason": "timeout"}
    except (ConnectionResetError, BrokenPipeError, ConnectionAbortedError):
        res = {"available": False, "reason": "bridge_busy"}
    except (OSError, ValueError) as e:
        res = {"available": False, "reason": "bridge_error_" + type(e).__name__}
    else:
        data = rep.get("result") if isinstance(rep, dict) else None
        if rep.get("error") == "unknown_op":
            res = {"available": False, "reason": "not_installed"}   # bridge present, health ops not installed yet
        elif not rep.get("accepted") or not isinstance(data, dict):
            res = {"available": False, "reason": str(rep.get("error") or "failed")[:40]}
        elif len(json.dumps(data)) > PRIV_MAX:
            res = {"available": False, "reason": "too_large"}
        else:
            ok = data.get("available", True) is not False and data.get("ok", True) is not False
            res = {**data, "available": ok, **({} if ok else {"reason": str(data.get("reason") or data.get("error") or "failed")[:40]})}
    with _lock:
        if res.get("available"):
            _priv_good[section] = (now, res)
        else:
            good = _priv_good.get(section)
            if good and 0 <= now - good[0] < PRIV_STALE_MAX:
                res = {**good[1], "stale": True, "stale_age_s": int(now - good[0]), "stale_reason": res.get("reason")}
        _priv_cache[section] = (now, res)
    return res


def privileged(device: str, now: float | None = None) -> dict:
    now = time.time() if now is None else now
    deadline = time.monotonic() + PRIV_BUDGET_S
    # sequential on purpose (see PRIV_CONCURRENCY): each call is cached root-side and normally takes < 1 s
    sections = {k: _priv_one(k, device, now, deadline) for k in PRIV_SECTIONS}
    import nullvault_ext as ext
    return {"server_label": ext.server_label(), "time": _now_iso(now), "ttl_s": PRIV_TTL, **sections}


# ---------------------------------------------------------------- HTTP

def route(h, method: str, path: str):
    if not enabled():
        return h._json(404, {"error": "not_found"})
    if path == "/api/vault/status" and method == "GET":
        d = device_for_status(h)
        if not d:
            return
        return h._json(200, collect())
    if path == "/api/vault/status/privileged" and method == "GET":
        if not priv_enabled():
            return h._json(404, {"error": "not_found"})
        d = nv._device_from_bearer(h)  # full device token only: the background status token (nvs_) is refused
        if not d:
            return
        global _priv_limits
        if _priv_limits is None:
            import nullvault_ext as ext
            _priv_limits = ext.RateLimit()
        if not _priv_limits.hit("dev:" + d["device_id"], *PRIV_DEVICE_LIMIT):
            return h._json(429, {"error": "rate_limited"})
        server.vault_audit("device_status_privileged", device=d["device_id"], ip=nv._ctx(h)[0])
        return h._json(200, privileged(d["device_id"]))
    if path == "/api/vault/status/token" and method == "POST":
        r = nv._verify_device_request(h, "status")
        if not r:
            return
        tok, ttl = issue_token(r[0]["device_id"])
        server.vault_audit("device_status_token", device=r[0]["device_id"], ip=nv._ctx(h)[0])
        return h._json(200, {"status_token": tok, "expires_in": ttl})
    return h._json(405, {"error": "method_not_allowed"})
