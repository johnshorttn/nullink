"""NullVault 0.17 SSH console: phone key enrolment + server-pushed command suggestions (John 2026-12-14 1:45 PM ET:
"Add ssh connection to nullvault app and push the code to it"; also his 2026-11-30 ask that critical actions still
work when Nullink is hung, through a streamlined SSH command push where an expired command refreshes).

The phone opens a real interactive SSH session (PTY) to John's own VPS account, so confirmations such as the typed
APPROVE / ENROLL / CONFIRM of oauth_store.py stay human, typed on the phone. Nullink is NOT in that path: once the key is
installed the console works with Nullink down.

1. Key enrolment (public keys only; the private key never leaves the phone, wrapped by a strong-biometric Keystore key):
     stage   {pubkey}       K_dev-signed (fingerprint), purpose "term": the pubkey becomes PENDING (data/nullvault/term/
                            pending.pub + state.json). Nothing is installed.
     confirm {fingerprint}  a second K_dev-signed request (fingerprint) after John compares the fingerprint on screen:
                            must match the pending key, same device, within PENDING_TTL. Only then the root nulldo-bridge
                            runs "nulldo term-key-add", which builds the authorized_keys line for TERM_USER from its own
                            fixed template (from= the tailnet, expiry, no forwarding). Slack alert on every change.
     cancel                 drop the pending key.     revoke  remove the console key line(s) on the server.
2. Command push: trusted server components queue SUGGESTED commands, built here from a fixed template registry (never
   caller text): title, explanation, exact command, expiry. The app lists them, pre-types one into the terminal and runs
   it only after John's tap + fingerprint; prompts stay interactive. First producer: the OAuth gateway's approval alert
   (server._admin_oauth_alert) queues "sudo python3 /opt/nullink-master/oauth_store.py approve <id>".
   Expired items stay listed (greyed, with a refresh hint) for EXPIRED_KEEP_S, then drop.
Flag: NULLVAULT_TERM (default on when NullVault is enabled; "0" turns the routes off).
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import secrets
import time
import uuid

import nullvault_ext as ext

nv = None
server = None
act = None

LOG = "term.jsonl"
TERM_USER = "xcn5617"   # John's own sudo-group login on the VPS (never morc/jinx/root)
HOST = {"user": TERM_USER, "port": 22,
        "host_key": "SHA256:AidnqzUjcLmU714r+UOhGdcRbhGJXF5qBGmFUsa27MY",   # ED25519 host key (pinned in the app too)
        "targets": [{"label": "Tailscale", "ip": "100.93.224.4"}, {"label": "Public", "ip": "216.158.238.236"}],
        "key_from": "100.64.0.0/10"}
PUBKEY_RE = re.compile(r"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI[A-Za-z0-9+/]{43}")
FP_RE = re.compile(r"SHA256:[A-Za-z0-9+/]{43}")
KEY_OPS = ("stage", "confirm", "cancel", "revoke")
PENDING_TTL = 1800
KEY_LIMIT = (12, 3600)
QUEUE_MAX = 20
EXPIRED_KEEP_S = 3600
ID_RE = re.compile(r"[0-9a-f]{16}")
limits = ext.RateLimit()

# ---- fixed templates. Arguments are strict-regex checked; the command text is built only here.
HEX32 = re.compile(r"[0-9a-f]{32}")
HOSTNAME = re.compile(r"[A-Za-z0-9.-]{1,253}")
TEMPLATES = {
    "oauth-approve": {
        "args": {"request": HEX32, "redirect_host": HOSTNAME},
        "ttl": 600,
        "title": "Approve Nullink connection ({redirect_host})",
        "command": "sudo python3 /opt/nullink-master/oauth_store.py approve {request}",
        "explanation": ("A new Nullink OAuth connection (full server admin) is waiting and returns to {redirect_host}{warn}. "
                        "Approve only a connection you just started yourself. The script shows the request and asks you to "
                        "type APPROVE; sudo may ask for your password. It expires 10 minutes after it was created: if it "
                        "has expired, reconnect from ChatGPT and a fresh one appears here."),
        "refresh": "Expired. Start the connection again from ChatGPT, then pull to refresh: the new request appears here.",
    },
}
# Always-available suggestions (cached by the app, so they work while Nullink is down). Fixed text, no arguments.
SAVED = [
    {"id": "oauth-pending", "title": "List pending Nullink connections",
     "command": "sudo python3 /opt/nullink-master/oauth_store.py pending",
     "explanation": "Shows the OAuth connection requests that are still waiting, with their IDs and return hosts."},
    {"id": "oauth-enroll-passkey", "title": "Enroll your approval passkey (one time)",
     "command": "sudo python3 /opt/nullink-master/oauth_store.py enroll-passkey",
     "explanation": "Starts the one-time phone passkey enrolment. You type ENROLL, open the link on this phone, then match the code and type CONFIRM."},
    {"id": "nullink-status", "title": "Nullink service status",
     "command": "systemctl status nullink --no-pager -n 20",
     "explanation": "Read-only: is Nullink running, and its last 20 log lines."},
    {"id": "nullink-restart", "title": "Restart Nullink",
     "command": "sudo systemctl restart nullink && systemctl is-active nullink",
     "explanation": "Restarts the Nullink web app only (like Low reboot). Use when Nullink is hung."},
]


def bind(nv_mod, srv):
    global nv, server, act
    nv, server = nv_mod, srv
    ext.bind(nv_mod, srv)
    import nullvault_actions as a
    a.bind(nv_mod, srv)
    act = a


def enabled() -> bool:
    return nv.enabled() and os.environ.get("NULLVAULT_TERM", "1") != "0"


def term_dir():
    p = nv.nv_dir() / "term"
    p.mkdir(mode=0o700, exist_ok=True)
    return p


def fingerprint(pubkey: str) -> str:
    return "SHA256:" + base64.b64encode(hashlib.sha256(base64.b64decode(pubkey.split()[1])).digest()).decode().rstrip("=")


def _jread(name: str, default):
    try:
        v = json.loads((term_dir() / name).read_text())
        return v if isinstance(v, type(default)) else default
    except (OSError, ValueError):
        return default


def _jwrite(name: str, data) -> None:
    path = term_dir() / name
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(data, f, sort_keys=True)
    os.replace(tmp, path)


def bridge(op: str, device: str = "") -> dict:  # tests patch this
    return act.bridge_call(op, uuid.uuid4().hex, device, 60)


def _pending(st: dict, now: float | None = None):
    pend = st.get("pending") if isinstance(st.get("pending"), dict) else None
    now = time.time() if now is None else now
    if pend and now - float(pend.get("staged_at", 0)) > PENDING_TTL:
        return None
    return pend


def key_status() -> dict:
    pend = _pending(_jread("state.json", {}))
    out = {"pending": ({"fingerprint": pend["fingerprint"], "device_id": pend["device_id"][:12],
                        "expires_in": int(PENDING_TTL - (time.time() - float(pend["staged_at"])))} if pend else None)}
    try:
        rep = bridge("term-key-status")
    except (OSError, ValueError):
        return {**out, "available": False, "installed": []}
    res = rep.get("result") if rep.get("accepted") else None
    if not isinstance(res, dict):
        return {**out, "available": False, "installed": []}
    keys = [k for k in res.get("keys", []) if isinstance(k, dict)]
    return {**out, "available": True, "user": str(res.get("user", TERM_USER)),
            "installed": [{"fingerprint": str(k.get("fingerprint", "")), "expires": str(k.get("expires", "")),
                           "tag": str(k.get("tag", ""))} for k in keys][:4]}


def _key_act(h):
    r = nv._verify_device_request(h, "term")
    if not r:
        return
    d, p, _att, _pin = r
    o = p.get("term") if isinstance(p.get("term"), dict) else {}
    op = o.get("op")
    if op not in KEY_OPS or set(o) - {"op", "pubkey", "fingerprint"}:
        return h._json(400, {"error": "bad_request"})
    if not limits.hit("term:" + d["device_id"], *KEY_LIMIT):
        return h._json(429, {"error": "rate_limited"})
    ip, _ua = nv._ctx(h)
    did = d["device_id"]
    entry = {"event": op, "device_id": did, "ip": ip}
    pend_path = term_dir() / "pending.pub"
    if op == "stage":
        pub = str(o.get("pubkey") or "").strip()
        if not PUBKEY_RE.fullmatch(pub) or len(base64.b64decode(pub.split()[1])) != 51:
            return h._json(400, {"error": "bad_pubkey"})
        fp = fingerprint(pub)
        tmp = pend_path.with_name("pending.pub.tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(pub + "\n")
        os.replace(tmp, pend_path)
        _jwrite("state.json", {"pending": {"fingerprint": fp, "device_id": did, "staged_at": time.time()}})
        ext.chained_append(LOG, {**entry, "fingerprint": fp, "result": "pending"})
        server.vault_audit("term_key", device=did, op=op, result="pending", ip=ip)
        nv.alert(f"NullVault SSH console key *staged* (pending, not installed) from device {did[:12]}: `{fp}`. "
                 "It is installed only after you confirm it in the app with your fingerprint.")
        return h._json(200, {"ok": True, "op": op, "fingerprint": fp, "status": key_status()})
    if op == "cancel":
        try:
            pend_path.unlink()
        except FileNotFoundError:
            pass
        _jwrite("state.json", {})
        ext.chained_append(LOG, {**entry, "result": "ok"})
        return h._json(200, {"ok": True, "op": op, "status": key_status()})
    if op == "confirm":
        fp = str(o.get("fingerprint") or "")
        st = _jread("state.json", {})
        raw = st.get("pending") if isinstance(st.get("pending"), dict) else None
        pend = _pending(st)
        if not FP_RE.fullmatch(fp) or not raw:
            return h._json(409, {"error": "nothing_pending"})
        if not pend:
            return h._json(409, {"error": "pending_expired"})
        if pend.get("device_id") != did or pend.get("fingerprint") != fp:
            return h._json(409, {"error": "fingerprint_mismatch"})
        try:
            on_disk = pend_path.read_text().strip()
        except OSError:
            return h._json(409, {"error": "nothing_pending"})
        if not PUBKEY_RE.fullmatch(on_disk) or fingerprint(on_disk) != fp:
            return h._json(409, {"error": "fingerprint_mismatch"})
        entry["fingerprint"] = fp
        bop = "term-key-add"
    else:
        bop = "term-key-revoke"
    try:
        rep = bridge(bop, did)
    except (OSError, ValueError) as e:
        ext.chained_append(LOG, {**entry, "result": "unavailable", "why": type(e).__name__})
        return h._json(503, {"error": "term_unavailable"})
    ok = rep.get("accepted") is True
    res = rep.get("result") if isinstance(rep.get("result"), dict) else {}
    if ok and op == "confirm":
        _jwrite("state.json", {})
        try:
            pend_path.unlink()   # nulldo removes it after a successful add; this is belt and braces
        except FileNotFoundError:
            pass
    ext.chained_append(LOG, {**entry, "result": "ok" if ok else "failed", "rc": rep.get("rc")})
    server.vault_audit("term_key", device=did, op=op, result="ok" if ok else "failed", ip=ip)
    what = "installed for " + TERM_USER if op == "confirm" else "revoked"
    nv.alert(f"NullVault SSH console key {what} from device {did[:12]}: {'ok' if ok else 'failed'}"
             + (f" (`{entry.get('fingerprint')}`)" if op == "confirm" else "") + ".")
    if not ok:
        return h._json(409, {"error": "refused", "detail": str(res.get("output", ""))[:200]})
    return h._json(200, {"ok": True, "op": op, "result": res, "status": key_status()})


# ---------------------------------------------------------------- command queue
def _load_queue() -> list:
    q = _jread("queue.json", {}).get("items", [])
    return [i for i in q if isinstance(i, dict)] if isinstance(q, list) else []


def _prune(items: list, now: float) -> list:
    return [i for i in items if float(i.get("expires", 0)) + EXPIRED_KEEP_S > now][-QUEUE_MAX:]


def push(template: str, args: dict, source: str, now: float | None = None) -> dict | None:
    """Queue one suggestion from a fixed template. Returns the item, or None when the template/args are invalid."""
    t = TEMPLATES.get(template)
    if not t or not isinstance(args, dict) or set(args) != set(t["args"]):
        return None
    clean = {}
    for k, rx in t["args"].items():
        v = str(args.get(k) or "")
        if not rx.fullmatch(v):
            return None
        clean[k] = v
    now = time.time() if now is None else now
    warn = "" if clean.get("redirect_host", "chatgpt.com") == "chatgpt.com" else " (WARNING: not chatgpt.com)"
    fmt = {**clean, "warn": warn}
    key = template + ":" + json.dumps(clean, sort_keys=True)
    item = {"id": secrets.token_hex(8), "template": template, "key": key,
            "title": t["title"].format(**fmt), "explanation": t["explanation"].format(**fmt),
            "command": t["command"].format(**fmt), "refresh": t["refresh"], "source": str(source)[:40],
            "warning": bool(warn), "created": now, "expires": now + t["ttl"]}
    with server._lock:
        items = [i for i in _prune(_load_queue(), now) if i.get("key") != key]
        items.append(item)
        _jwrite("queue.json", {"items": items[-QUEUE_MAX:]})
    ext.chained_append(LOG, {"event": "push", "template": template, "id": item["id"], "source": item["source"]})
    return item


def queue_view(now: float | None = None) -> list:
    now = time.time() if now is None else now
    out = []
    for i in _prune(_load_queue(), now):
        left = int(float(i["expires"]) - now)
        out.append({"id": i["id"], "title": i["title"], "explanation": i["explanation"], "command": i["command"],
                    "source": i.get("source", ""), "warning": bool(i.get("warning")), "created": int(i["created"]),
                    "expires": int(i["expires"]), "expires_in": max(left, 0), "expired": left <= 0,
                    "refresh": i.get("refresh", "")})
    return sorted(out, key=lambda x: -x["created"])


def _dismiss(h, d):
    body = h._read_json() or {}
    qid = str(body.get("id") or "")
    if not ID_RE.fullmatch(qid):
        return h._json(400, {"error": "bad_request"})
    with server._lock:
        items = _load_queue()
        keep = [i for i in items if i.get("id") != qid]
        if len(keep) != len(items):
            _jwrite("queue.json", {"items": keep})
    ext.chained_append(LOG, {"event": "dismiss", "id": qid, "device_id": d["device_id"]})
    return h._json(200, {"ok": True, "queue": queue_view()})


def admin_push(h):
    """Localhost-only producer endpoint (/api/admin/term-push): {"template": NAME, "args": {...}}; fixed templates only."""
    if not server.is_localhost(h):
        return h._json(403, {"error": "localhost_only"})
    if not enabled():
        return h._json(404, {"error": "not_found"})
    body = h._read_json() or {}
    item = push(str(body.get("template") or ""), body.get("args") if isinstance(body.get("args"), dict) else {},
                source="local:" + re.sub(r"[^a-z0-9_-]", "", str(body.get("source") or "admin").lower())[:24])
    if not item:
        return h._json(400, {"error": "invalid"})
    return h._json(201, {"ok": True, "id": item["id"], "expires": int(item["expires"])})


def route(h, method: str, path: str):
    if not enabled():
        return h._json(404, {"error": "not_found"})
    if path == "/api/vault/term/key" and method == "POST":
        return _key_act(h)
    d = nv._device_from_bearer(h)
    if not d:
        return
    if path == "/api/vault/term" and method == "GET":
        return h._json(200, {"enabled": True, "host": HOST, "key": key_status(), "queue": queue_view(), "saved": SAVED})
    if path == "/api/vault/term/queue" and method == "GET":
        return h._json(200, {"queue": queue_view(), "saved": SAVED, "server_time": int(time.time())})
    if path == "/api/vault/term/queue/dismiss" and method == "POST":
        return _dismiss(h, d)
    return h._json(404, {"error": "not_found"})
