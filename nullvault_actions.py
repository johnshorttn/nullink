"""NullVault Stage 3: quick actions framework (flag NULLVAULT_ACTIONS, default 0; allowlist EMPTY by default).

Shipped switched off with an empty allowlist: turning any action on needs John's own OK, by adding
  Environment=NULLVAULT_ACTIONS=1
  Environment=NULLVAULT_ACTIONS_ALLOW=<comma list of CATALOG names>
to the root-owned systemd drop-in (the Nullink process cannot change its own allowlist).

Rules: every action is a fixed name mapped to a fixed argv in CATALOG below. No shell, no user-supplied
commands or paths; the only caller input is validated arguments (enums or bounded ints) substituted into
fixed argv slots. Each run needs a fingerprint + fresh device signature (sync-challenge purpose "action"),
is rate-limited (per action and per device), and is written to data/nullvault/actions.jsonl (O_APPEND,
hash-chained) before and after it runs. Output is returned to the phone (truncated) but only its hash is logged.

Permission note (checked read-only 2026-11-12): `sudo -l` as nullink allows /usr/local/sbin/nulldo, but the
nullink.service unit sets NoNewPrivileges=yes (and an empty CapabilityBoundingSet), so sudo cannot run from
inside the Nullink process. nulldo-* entries therefore fail with "needs_privilege" until John approves a
change (see docs/NULLVAULT.md, "Quick actions: proposed allowlist").
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import socket
import subprocess
import time
import uuid

import nullvault_ext as ext

nv = None
server = None

LOG = "actions.jsonl"
OUT_MAX = 4000
DEVICE_LIMIT = (10, 3600)
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8", "SYSTEMD_PAGER": "", "SYSTEMD_COLORS": "0"}
SUDO = "/usr/bin/sudo"
NULLDO = "/usr/local/sbin/nulldo"

# name -> label, description, group, confirm text, argv template ("{param}" slots only), params (schema), per-action
#         limit (n, window s), timeout s, privilege: "none" (runs as nullink today) | "nulldo" (needs sudo from the
#         service; blocked by NoNewPrivileges).
# 0.7.0 (John 2026-11-14 9:37 PM ET): the phone renders ONLY what listing() sends (label, description, group, confirm,
# params schema); nothing about a command is coded into the APK. The server stays the authority: allowlist, signed run
# with purpose "action", parameter validation against the same schema, rate limits and audit are all server side.
# Param schema (JSON-Schema subset): {"type": "integer", "minimum", "maximum", "default", "title"} or
# {"type": "string", "enum": [...], "default", "title"}. Anything else is refused.
CATALOG: dict[str, dict] = {
    "nullink-health": {"label": "Nullink health", "group": "Nullink",
                       "description": "Calls Nullink's local /health endpoint and shows the reply and HTTP code.",
                       "confirm": "Check Nullink's local health endpoint?",
                       "privilege": "none", "timeout": 10, "limit": (12, 60),
                       "argv": ["/usr/bin/curl", "-sS", "-m", "5", "-o", "-", "-w", "\\nHTTP %{http_code}\\n",
                                "http://127.0.0.1:8766/health"], "params": {}},
    "nullink-status": {"label": "Nullink service state", "group": "Nullink",
                       "description": "Reads the nullink.service state (active, PID, start time, restarts) with systemctl show.",
                       "confirm": "Read the Nullink service state?",
                       "privilege": "none", "timeout": 15, "limit": (12, 60),
                       "argv": ["/usr/bin/systemctl", "show", "nullink.service", "--no-pager",
                                "--property=Id,ActiveState,SubState,MainPID,ExecMainStartTimestamp,NRestarts,Result"], "params": {}},
    "nulldo-status": {"label": "nulldo status", "group": "nulldo", "description": "Service status through nulldo.",
                      "confirm": "Run nulldo status?", "privilege": "nulldo", "timeout": 30, "limit": (6, 60),
                      "argv": [SUDO, "-n", NULLDO, "status"], "params": {}},
    "nulldo-health": {"label": "nulldo health", "group": "nulldo", "description": "Health check through nulldo.",
                      "confirm": "Run nulldo health?", "privilege": "nulldo", "timeout": 30, "limit": (6, 60),
                      "argv": [SUDO, "-n", NULLDO, "health"], "params": {}},
    "nulldo-journal": {"label": "nulldo journal", "group": "nulldo", "description": "The last N lines of the Nullink journal.",
                       "confirm": "Read the last {lines} journal lines?", "privilege": "nulldo", "timeout": 30, "limit": (6, 60),
                       "argv": [SUDO, "-n", NULLDO, "journal", "{lines}"],
                       "params": {"lines": {"type": "integer", "minimum": 1, "maximum": 200, "default": 50, "title": "Lines"}}},
    "nulldo-restart": {"label": "Restart Nullink", "group": "nulldo", "description": "Restarts the Nullink service (nulldo restart).",
                       "confirm": "Restart Nullink now? Open sessions keep working; requests in flight may fail.",
                       "privilege": "nulldo", "timeout": 100, "limit": (1, 600),
                       "argv": [SUDO, "-n", NULLDO, "restart"], "params": {}},
}

# 0.11.0 (John 2026-11-30 10:06 AM ET: "Low reboot, Medium reboot, Hard reboot"; 10:07 AM: server-side allowlisted, flags
# from the server, nothing hardcoded in the app). privilege "power": NOT run as a command line. The request goes to the
# root-owned, socket-activated nulldo-bridge (deploy/nulldo-bridge/, proposal docs/REBOOT-ACTIONS-PROD-PLAN.md) over a
# unix socket as a fixed op; the bridge runs `nulldo reboot-low|medium|hard` (the ONE implementation, shared with the
# nvoob direct-SSH fallback) outside Nullink's own unit, so Nullink gets no sudo and no new privileges. Off by default: not in any allowlist, and without the helper socket every
# run answers "needs_privilege". Each has a cooldown persisted in data/ (a Low/Medium run restarts Nullink, so an
# in-memory limit alone would reset) and the helper enforces its own cooldown again as root.
BRIDGE_SOCKET_DEFAULT = "/run/nulldo-bridge/bridge.sock"
POWER_STATE = "power_state.json"
CATALOG.update({
    "power-low": {"label": "Low reboot", "group": "Reboot",
                  "description": "Restarts the Nullink service only. Back in about a minute.",
                  "confirm": "Low reboot: restart Nullink now? The app and web vault drop for about a minute; requests in flight fail.",
                  "privilege": "power", "verb": "low", "oob": "low", "timeout": 15, "limit": (1, 120), "params": {},
                  "destructive": True, "danger": "medium", "expected_downtime_s": 60, "reboot_window_s": 180, "cooldown_s": 120},
    "power-medium": {"label": "Medium reboot", "group": "Reboot",
                     "description": "Restarts Nullink, Redroid, Nullmail and the bot services (not the DeepSeek bridge). Back in a few minutes.",
                     "confirm": "Medium reboot: restart Nullink, Redroid, Nullmail and the bot services now? Bots stop mid-task and Redroid "
                                "restarts; expect a few minutes of downtime. The DeepSeek bridge is left alone.",
                     "privilege": "power", "verb": "medium", "oob": "medium", "timeout": 15, "limit": (1, 600), "params": {},
                     "destructive": True, "danger": "medium", "expected_downtime_s": 240, "reboot_window_s": 600, "cooldown_s": 600},
    "power-hard": {"label": "Hard reboot", "group": "Reboot",
                   "description": "Reboots the whole VPS. Everything on it goes down until it boots again.",
                   "confirm": "HARD REBOOT: reboot the entire VPS now? EVERY service on it goes down (Nullink, mail, bots, Redroid, "
                              "the sites) for several minutes, and if it does not come back only the host's console can fix it. "
                              "Only do this when a Low or Medium reboot did not help.",
                   "privilege": "power", "verb": "hard", "oob": "hard", "timeout": 15, "limit": (1, 1800), "params": {},
                   "destructive": True, "danger": "high", "expected_downtime_s": 300, "reboot_window_s": 900, "cooldown_s": 1800},
})
limits = ext.RateLimit()


def bind(nv_mod, srv):
    global nv, server
    nv, server = nv_mod, srv
    ext.bind(nv_mod, srv)


def enabled() -> bool:
    return nv.enabled() and os.environ.get("NULLVAULT_ACTIONS", "0") == "1"


def allowlist() -> list[str]:
    raw = os.environ.get("NULLVAULT_ACTIONS_ALLOW", "")
    return [n for n in (x.strip() for x in raw.split(",")) if n in CATALOG]


PARAM_NAME = re.compile(r"^[a-z_]{1,32}$")


def schema_ok(params: dict) -> bool:
    """CATALOG self-check (tests): every param uses the supported schema subset."""
    for k, s in params.items():
        if not PARAM_NAME.match(k) or not isinstance(s, dict):
            return False
        if s.get("type") == "integer":
            if not (isinstance(s.get("minimum"), int) and isinstance(s.get("maximum"), int) and s["minimum"] <= s["maximum"]):
                return False
            if "default" in s and not s["minimum"] <= s["default"] <= s["maximum"]:
                return False
        elif s.get("type") == "string":
            if not (isinstance(s.get("enum"), list) and s["enum"] and all(isinstance(x, str) for x in s["enum"])):
                return False
            if "default" in s and s["default"] not in s["enum"]:
                return False
        else:
            return False
    return True


def validate_args(spec: dict, given) -> dict | None:
    """Validate against the param schema: only declared params; integers (not bools/floats/strings) within
    [minimum, maximum]; strings from the declared enum; a missing param takes its default or is refused."""
    if given is None:
        given = {}
    if not isinstance(given, dict) or set(given) - set(spec):
        return None
    out = {}
    for k, s in spec.items():
        if k in given:
            v = given[k]
        elif "default" in s:
            v = s["default"]
        else:
            return None
        t = s.get("type")
        if t in ("integer", "int"):
            lo, hi = s.get("minimum", s.get("min")), s.get("maximum", s.get("max"))
            if isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi:
                return None
            out[k] = str(v)
        elif t in ("string", "enum"):
            if not isinstance(v, str) or v not in s.get("enum", s.get("values", [])):
                return None
            out[k] = v
        else:
            return None
    return out


def legacy_args(params: dict) -> dict:
    """0.6.0 apps read {"type": "int", "min", "max", "default"}; integer params only."""
    return {k: {"type": "int", "min": s["minimum"], "max": s["maximum"], "default": s.get("default")}
            for k, s in params.items() if s.get("type") == "integer"}


def build_argv(name: str, args: dict) -> list[str]:
    argv = []
    for part in CATALOG[name]["argv"]:
        m = re.fullmatch(r"\{([a-z_]+)\}", part)
        argv.append(args[m.group(1)] if m else part)
    return argv


def run_argv(argv: list[str], timeout: int) -> tuple[int, str]:  # tests patch this
    try:
        p = subprocess.run(argv, shell=False, env=ENV, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                           timeout=timeout, check=False, cwd="/")
        return p.returncode, (p.stdout + ("\n" + p.stderr if p.stderr else ""))
    except subprocess.TimeoutExpired:
        return 124, "timeout"
    except OSError as e:
        return 127, type(e).__name__


def _needs_privilege(rc: int, out: str) -> bool:
    return rc != 0 and ("no new privileges" in out.lower() or "a password is required" in out.lower())


def command(n: str) -> dict:
    c = CATALOG[n]
    params = c["params"]
    return {"id": n, "name": n, "label": c["label"], "description": c.get("description", ""), "group": c.get("group", ""),
            "confirm": c.get("confirm", ""), "privilege": c["privilege"],
            "params": {"type": "object", "properties": params,
                       "required": [k for k, s in params.items() if "default" not in s], "additionalProperties": False},
            "args": legacy_args(params),
            # 0.11.0 flags (older apps ignore unknown keys). Every run is fingerprint + device signed already, so
            # requires_biometric is always true; the app shows a confirm for every run, stronger for danger "high".
            "destructive": bool(c.get("destructive", False)), "danger": c.get("danger", "none"),
            "requires_confirm": True, "requires_biometric": True,
            "expected_downtime_s": int(c.get("expected_downtime_s", 0)), "reboot_window_s": int(c.get("reboot_window_s", 0)),
            "cooldown_s": int(c.get("cooldown_s", 0)),
            # 0.12.0: the direct-SSH key tier for this action ("" = no SSH fallback); the app maps it to its local key.
            "oob": c.get("oob", "")}


def listing() -> dict:
    """Only allowlisted commands, in allowlist order. `version` changes whenever the list or any command changes."""
    cmds = [command(n) for n in allowlist()]
    ver = hashlib.sha256(json.dumps(cmds, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:16]
    return {"enabled": enabled(), "version": ver, "actions": cmds}


def _power_state_path():
    return nv.nv_dir() / POWER_STATE


def power_state() -> dict:
    try:
        d = json.loads(_power_state_path().read_text())
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def cooldown_left(name: str, now: float | None = None) -> int:
    spec = CATALOG[name]
    last = power_state().get(name)
    if not isinstance(last, (int, float)):
        return 0
    return max(0, int(last + spec.get("cooldown_s", 0) - (time.time() if now is None else now)))


def _mark_power(name: str):
    st = power_state()
    st[name] = time.time()
    p = _power_state_path()
    tmp = p.with_name(p.name + ".tmp")
    tmp.write_text(json.dumps(st))
    os.replace(tmp, p)


def bridge_call(op: str, request_id: str, device: str, timeout: float = 10) -> dict:  # tests patch this
    """One JSON line to the root nulldo-bridge, one JSON line back. Raises OSError when the bridge is absent."""
    path = os.environ.get("NULLVAULT_BRIDGE_SOCKET", BRIDGE_SOCKET_DEFAULT)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sk:
        sk.settimeout(timeout)
        sk.connect(path)
        sk.sendall((json.dumps({"op": op, "request_id": request_id, "device": device[:64]}) + "\n").encode())
        buf = b""
        while not buf.endswith(b"\n") and len(buf) < 65536:
            chunk = sk.recv(4096)
            if not chunk:
                break
            buf += chunk
    rep = json.loads(buf.decode() or "{}")
    if not isinstance(rep, dict):
        raise ValueError("bad reply")
    return rep


def power_request(verb: str, request_id: str, device: str, timeout: float = 10) -> tuple[int, str]:  # tests patch this
    """reboot-<verb> through the bridge. rc 0 = accepted (the bridge acts after replying); 75 = cooldown."""
    try:
        rep = bridge_call("reboot-" + verb, request_id, device, timeout)
    except (FileNotFoundError, ConnectionRefusedError, PermissionError) as e:
        return 126, f"no new privileges: nulldo bridge not installed ({type(e).__name__})"
    except (OSError, ValueError) as e:
        return 1, f"nulldo bridge error: {type(e).__name__}"
    if rep.get("accepted") is True:
        return 0, str(rep.get("message") or f"{verb} accepted")
    return (75 if rep.get("error") == "cooldown" else 1), str(rep.get("error") or "refused")


def _run_power(h, d, name, spec, ip):
    left = cooldown_left(name)
    if left > 0:
        ext.chained_append(LOG, {"event": "refused", "action": name, "reason": "cooldown", "retry_after_s": left, "device_id": d["device_id"]})
        server.vault_audit("device_action", device=d["device_id"], action=name, rc=-1, result="cooldown", ip=ip)
        return h._json(429, {"error": "cooldown", "retry_after_s": left})
    if not limits.hit("dev:" + d["device_id"], *DEVICE_LIMIT) or not limits.hit("act:" + name, *spec["limit"]):
        ext.chained_append(LOG, {"event": "refused", "action": name, "reason": "rate_limited", "device_id": d["device_id"]})
        return h._json(429, {"error": "rate_limited"})
    rid = uuid.uuid4().hex
    ext.chained_append(LOG, {"event": "run", "action": name, "verb": spec["verb"], "request_id": rid, "device_id": d["device_id"], "ip": ip})
    t0 = time.time()
    rc, out = power_request(spec["verb"], rid, d["device_id"], spec["timeout"])
    out = out[-OUT_MAX:]
    result = "accepted" if rc == 0 else ("needs_privilege" if _needs_privilege(rc, out) else ("cooldown" if rc == 75 else "failed"))
    if rc == 0:
        _mark_power(name)
    ext.chained_append(LOG, {"event": "result", "action": name, "request_id": rid, "rc": rc, "result": result,
                             "secs": round(time.time() - t0, 2), "output_sha256": hashlib.sha256(out.encode()).hexdigest(),
                             "device_id": d["device_id"]})
    server.vault_audit("device_action", device=d["device_id"], action=name, rc=rc, result=result, ip=ip)
    nv.alert(f"NullVault quick action `{name}` from device {d['device_id'][:12]}: {result} (rc {rc}).")
    return h._json(200, {"ok": rc == 0, "action": name, "rc": rc, "result": result, "output": out, "request_id": rid,
                         "expected_downtime_s": spec["expected_downtime_s"] if rc == 0 else 0,
                         "reboot_window_s": spec["reboot_window_s"] if rc == 0 else 0})


def _run(h):
    r = nv._verify_device_request(h, "action")
    if not r:
        return
    d, p, _att, _pin = r
    a = p.get("action") if isinstance(p.get("action"), dict) else {}
    name = str(a.get("name") or "")
    if name not in allowlist():
        return h._json(403, {"error": "action_not_allowed"})
    spec = CATALOG[name]
    args = validate_args(spec["params"], a.get("args"))
    if args is None:
        return h._json(400, {"error": "bad_args"})
    if spec["privilege"] == "power":
        return _run_power(h, d, name, spec, nv._ctx(h)[0])
    if not limits.hit("dev:" + d["device_id"], *DEVICE_LIMIT) or not limits.hit("act:" + name, *spec["limit"]):
        ext.chained_append(LOG, {"event": "refused", "action": name, "reason": "rate_limited", "device_id": d["device_id"]})
        return h._json(429, {"error": "rate_limited"})
    ip, _ua = nv._ctx(h)
    ext.chained_append(LOG, {"event": "run", "action": name, "args": args, "device_id": d["device_id"], "ip": ip})
    t0 = time.time()
    rc, out = run_argv(build_argv(name, args), spec["timeout"])
    out = out[-OUT_MAX:]
    result = "ok" if rc == 0 else ("needs_privilege" if _needs_privilege(rc, out) else "failed")
    ext.chained_append(LOG, {"event": "result", "action": name, "rc": rc, "result": result, "secs": round(time.time() - t0, 2),
                             "output_sha256": hashlib.sha256(out.encode()).hexdigest(), "device_id": d["device_id"]})
    server.vault_audit("device_action", device=d["device_id"], action=name, rc=rc, result=result, ip=ip)
    nv.alert(f"NullVault quick action `{name}` from device {d['device_id'][:12]}: {result} (rc {rc}).")
    return h._json(200, {"ok": rc == 0, "action": name, "rc": rc, "result": result, "output": out})


def route(h, method: str, path: str):
    if not enabled():
        return h._json(404, {"error": "not_found"})
    if path == "/api/vault/actions" and method == "GET":
        d = nv._device_from_bearer(h)
        if not d:
            return
        return h._json(200, listing())
    if path == "/api/vault/actions/run" and method == "POST":
        return _run(h)
    return h._json(404, {"error": "not_found"})
