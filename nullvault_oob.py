"""NullVault 0.12.0 direct-SSH fallback: key enrolment and rotation routes (flag NULLVAULT_OOB, default 0; PROPOSAL).

John 2026-11-30 10:27 AM ET: one Ed25519 key per action (Low, Medium, Hard), each forced to its own action; the private
keys live only on the phone (wrapped by a strong-biometric Keystore AES-GCM key); SSH allowed from the whole tailnet.

The server is the source of truth for which key generation is current: root-owned /etc/nullvault-oob/generations.json
and the nvoob authorized_keys lines, changed only by `nulldo oob-key-*` (reached through the root nulldo-bridge socket;
Nullink itself has NoNewPrivileges). Two-phase rotation, per action:
  1. stage   {action, pubkey}  -> Nullink writes data/nullvault/oob/pending-<action>.pub, bridge `oob-key-add <action>`:
                                  nulldo appends the line (generation current+1) from its own template. Old + new both work.
  2. (phone) ssh with the NEW key, command `probe` -> PROBE_OK gen=N+1
  3. confirm {action, gen}     -> bridge `oob-key-retire <action>`: older generations removed and marked revoked; also
                                  sent for a FIRST enrolment (nothing older) so the key stops being "staged".
  (probe failed) rollback {action} -> `oob-key-rollback <action>`: the staged line is removed, current back to N (or 0
                                  for a first enrolment). Confirmed keys are never rolled back; use revoke.
  revoke {action}              -> `oob-key-revoke <action>`: every line of that action removed; the others keep working.
Rotation only runs while Nullink is reachable and healthy (by construction: it needs these routes); the SSH path itself
never needs Nullink. Every change is a fingerprint + fresh device signature (sync-challenge purpose "oob"), written to
data/nullvault/oob.jsonl (hash-chained) and the vault audit log, and alerted.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import uuid

import nullvault_ext as ext

nv = None
server = None
act = None

LOG = "oob.jsonl"
ACTIONS = ("low", "medium", "hard")
OPS = ("stage", "confirm", "rollback", "revoke")
PUBKEY_RE = re.compile(r"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI[A-Za-z0-9+/]{43}")
# what the phone pins (public): VPS tailnet address, sshd port, user and the ed25519 host key fingerprint
HOST_DEFAULT = {"ip": "100.93.224.4", "port": 22, "user": "nvoob",
                "host_key": "SHA256:AidnqzUjcLmU714r+UOhGdcRbhGJXF5qBGmFUsa27MY"}
LIMIT = (12, 3600)
limits = ext.RateLimit()


def bind(nv_mod, srv):
    global nv, server, act
    nv, server = nv_mod, srv
    ext.bind(nv_mod, srv)
    import nullvault_actions as a
    a.bind(nv_mod, srv)
    act = a


def enabled() -> bool:
    return nv.enabled() and os.environ.get("NULLVAULT_OOB", "0") == "1"


def host() -> dict:
    h = dict(HOST_DEFAULT)
    if os.environ.get("NULLVAULT_OOB_HOST_IP"):
        h["ip"] = os.environ["NULLVAULT_OOB_HOST_IP"]
    return h


def pending_dir():
    p = nv.nv_dir() / "oob"
    p.mkdir(mode=0o700, exist_ok=True)
    return p


def fingerprint(pubkey: str) -> str:
    return "SHA256:" + base64.b64encode(hashlib.sha256(base64.b64decode(pubkey.split()[1])).digest()).decode().rstrip("=")


def bridge(op: str, device: str = "") -> dict:  # tests patch this
    return act.bridge_call(op, uuid.uuid4().hex, device, 60)


def status() -> dict:
    try:
        rep = bridge("oob-key-status")
    except (OSError, ValueError):
        return {"available": False}
    res = rep.get("result") if rep.get("accepted") else None
    if not isinstance(res, dict):
        return {"available": False}
    return {"available": True, "generations": res.get("generations", {}), "keys": res.get("keys", []), "from": res.get("from", ""),
            "staged": res.get("staged", {})}


def _act(h):
    r = nv._verify_device_request(h, "oob")
    if not r:
        return
    d, p, _att, _pin = r
    o = p.get("oob") if isinstance(p.get("oob"), dict) else {}
    op, action = o.get("op"), o.get("action")
    if op not in OPS or action not in ACTIONS or set(o) - {"op", "action", "pubkey", "gen"}:
        return h._json(400, {"error": "bad_request"})
    if not limits.hit("oob:" + d["device_id"], *LIMIT):
        return h._json(429, {"error": "rate_limited"})
    ip, _ua = nv._ctx(h)
    entry = {"event": op, "action": action, "device_id": d["device_id"], "ip": ip}
    if op == "stage":
        pub = str(o.get("pubkey") or "").strip()
        if not PUBKEY_RE.fullmatch(pub) or len(base64.b64decode(pub.split()[1])) != 51:
            return h._json(400, {"error": "bad_pubkey"})
        entry["fingerprint"] = fingerprint(pub)
        path = pending_dir() / f"pending-{action}.pub"
        tmp = path.with_name(path.name + ".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(pub + "\n")
        os.replace(tmp, path)
        bop = f"oob-key-add-{action}"
    elif op == "confirm":
        gen = o.get("gen")
        st = status()
        if not st.get("available"):
            return h._json(503, {"error": "oob_unavailable"})
        if not isinstance(gen, int) or isinstance(gen, bool) or st["generations"].get(action) != gen:
            return h._json(409, {"error": "not_current", "current": st["generations"].get(action)})
        entry["gen"] = gen
        bop = f"oob-key-retire-{action}"
    else:
        bop = f"oob-key-{op}-{action}"
    try:
        rep = bridge(bop, d["device_id"])
    except (OSError, ValueError) as e:
        ext.chained_append(LOG, {**entry, "result": "unavailable", "why": type(e).__name__})
        return h._json(503, {"error": "oob_unavailable"})
    ok = rep.get("accepted") is True
    res = rep.get("result") if isinstance(rep.get("result"), dict) else {}
    ext.chained_append(LOG, {**entry, "result": "ok" if ok else "failed", "rc": rep.get("rc"),
                             **({"gen": res["gen"]} if "gen" in res else {})})
    server.vault_audit("oob_key", device=d["device_id"], op=op, action=action, result="ok" if ok else "failed", ip=ip)
    nv.alert(f"NullVault direct-SSH key `{op}` for {action} from device {d['device_id'][:12]}: {'ok' if ok else 'failed'}.")
    if not ok:
        return h._json(409, {"error": "refused", "detail": str(res.get("output", ""))[:200]})
    return h._json(200, {"ok": True, "op": op, "action": action, "result": res, "status": status()})


def route(h, method: str, path: str):
    if not enabled():
        return h._json(404, {"error": "not_found"})
    if path == "/api/vault/oob-keys" and method == "GET":
        d = nv._device_from_bearer(h)
        if not d:
            return
        return h._json(200, {"enabled": True, "host": host(), **status()})
    if path == "/api/vault/oob-keys/act" and method == "POST":
        return _act(h)
    return h._json(404, {"error": "not_found"})
