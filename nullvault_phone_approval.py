"""Phone approval for every bot/agent vault edit or use (DRAFT; flag NULLVAULT_PHONE_APPROVAL, default off).

John 2026-11-30 8:48 PM ET: "Can you set it to ping my pixel for a passkey even if I ask you to edit or use a key".
Design: /workspace/forge/nullvault/DESIGN-PHONE-APPROVAL.md (docs/PHONE-APPROVAL.md in this repo).

John 2026-11-30 9:52 PM ET: "No, drop TOTP when the phone approves" -> for a BOT read a consumed phone approval
replaces the per-read TOTP code (John's own web reads keep TOTP). 9:53 PM ET: "Bot adds do not need authorization"
-> add-only deposits (new entries, server-chosen id, never overwrite) are not gated; they are audited here and get a
Slack FYI. Gated: bot reads/uses and anything that changes an existing entry (update/delete; no bot route does that
today, so those stay refused as before). The add-only rule is unchanged.
  1. A gated bot route (vault_bot bot-read) calls check(). With no approval id the server records a request and
     answers 202 phone_approval_required {approval_id, expires_at}. Nothing is read or written.
  2. The phone lists pending requests (device token) and decides with a fingerprint + hardware device-key signature
     over a fresh sync-challenge of purpose "op_approve" (never a window session): the signed payload names the
     request id, its op_hash and its nonce, so a decision cannot be moved to another item, action or bot.
  3. The bot repeats the SAME call with approval_id. The server recomputes op_hash from that call; only an
     approved, unexpired, unused request with the same op_hash and requester passes, and it is consumed (one use).
No other credential satisfies the gate: owner cookies, admin/API tokens, the Forge import token, chat text or an
agent's say-so never create an approval; only POST /api/vault/phone-approvals/decide with a device signature does.
Fails closed: flag on but NullVault off or no enrolled device -> 503, nothing released.
Audit: data/nullvault/phone_approvals.jsonl (append-only, hash-chained via nullvault_ext.chained_append).
Slack: the existing NullVault DM alert on every request and outcome; never a secret value.
Push: FCM data message with only the request id (nullvault_fcm.py, NULLVAULT_FCM_*); not configured / failed ->
audited "push_failed", and the Slack DM + in-app polling are the fallback.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import secrets
import threading
import time

import nullvault_ext as ext
import nullvault_fcm as fcm

nv = None
server = None

LOG = "phone_approvals.jsonl"
STORE = "phone_approvals.json"
PURPOSE = "op_approve"
TTL_S = 120
KEEP_S = 24 * 3600
ACTIONS = ("read", "deposit", "update", "delete", "import")
MAX_PENDING_PER_REQUESTER = 3
CREATE_LIMIT = (20, 3600)        # per requester
STATUS_LIMIT = (60, 300)         # per requester (bots should poll every ~3 s at most)
DECIDE_LIMIT = (60, 3600)        # per device
DENY_LOCK = (3, 900)             # 3 denials in 15 min -> requester locked for 15 min
ID_RE = re.compile(r"^pa_[0-9a-f]{24}$")
_lock = threading.RLock()
limits = ext.RateLimit()


def bind(nv_mod, srv):
    global nv, server
    nv, server = nv_mod, srv
    ext.bind(nv_mod, srv)
    fcm.bind(nv_mod, srv)


def spawn(fn, *a):   # tests replace with a direct call
    threading.Thread(target=fn, args=a, daemon=True).start()


def _push(rid: str) -> None:
    """FCM doorbell (request id only). Every outcome is audited; failures leave Slack + polling as the path."""
    try:
        results = fcm.send_approval_ping(rid)
    except Exception as e:  # noqa: BLE001
        results = [{"device": None, "ok": False, "reason": "error_" + type(e).__name__}]
    for r in results:
        ext.chained_append(LOG, {"event": "push_sent" if r["ok"] else "push_failed", "id": rid,
                                 "device_id": r.get("device"), "reason": r["reason"], "token_id": r.get("token_id")})


def deposit_fyi(name: str, entry_id: str, title: str, ip: str = "") -> None:
    """9:53 PM ET: bot adds need no authorization. Audit + Slack FYI only; never blocks."""
    ext.chained_append(LOG, {"event": "deposit_fyi", "requester": "bot:" + name, "item_id": entry_id,
                             "item_label": str(title)[:120], "ip": ip})
    nv.alert(f"NullVault FYI: *{name}* added a new entry \u201c{str(title)[:120]}\u201d ({entry_id}). Add-only; no approval needed.")


def enabled() -> bool:
    return os.environ.get("NULLVAULT_PHONE_APPROVAL", "0") == "1"


def _now() -> float:
    return time.time()


def _iso(t: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))


# ---------------------------------------------------------------- operation binding

def op_canonical(op: dict) -> bytes:
    return json.dumps(op, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def op_hash(op: dict) -> str:
    return hashlib.sha256(op_canonical(op)).hexdigest()


def make_op(action: str, requester: str, item_id: str, item_label: str = "", body: str | None = None,
            extra: dict | None = None) -> dict:
    """The exact operation an approval is for. Writes include the SHA-256 of the new body, so an approval for
    one value cannot be used to store another. Labels are part of the hash (what John saw is what is approved)."""
    if action not in ACTIONS:
        raise ValueError("bad action")
    op = {"v": 1, "action": action, "requester": str(requester)[:64], "item_id": str(item_id)[:80],
          "item_label": str(item_label)[:120]}
    if body is not None:
        op["body_sha256"] = hashlib.sha256(body.encode("utf-8")).hexdigest()
    if extra:
        op["extra"] = {str(k)[:32]: str(v)[:120] for k, v in sorted(extra.items())}
    return op


# ---------------------------------------------------------------- store

def _path():
    return nv.nv_dir() / STORE


def _load() -> dict:
    try:
        d = json.loads(_path().read_text(encoding="utf-8"))
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _save(d: dict) -> None:
    server._atomic_write_json(_path(), d)


def _sweep(d: dict, now: float) -> None:
    """Pending past expiry -> expired (audited, alerted once); old records dropped."""
    for rid, r in list(d.items()):
        if r.get("status") == "pending" and now > r["expires_at"]:
            r["status"] = "expired"; r["decided_at"] = now
            ext.chained_append(LOG, {"event": "expire", "id": rid, "action": r["op"]["action"],
                                     "item_id": r["op"]["item_id"], "requester": r["op"]["requester"]})
            nv.alert(f"NullVault: request {rid[-6:]} from *{r['op']['requester']}* to {r['op']['action']} "
                     f"\u201c{r['op']['item_label'] or r['op']['item_id']}\u201d expired (not approved on the phone).")
        if now - r.get("created_at", now) > KEEP_S:
            d.pop(rid, None)


def devices_available() -> bool:
    """At least one active enrolled phone; otherwise nothing could ever approve -> fail closed."""
    return any(x.get("status") == "active" for x in nv.devices().values())


def _public(r: dict) -> dict:
    o = r["op"]
    return {"id": r["id"], "status": r["status"], "action": o["action"], "item_id": o["item_id"],
            "item_label": o["item_label"], "requester": o["requester"], "reason": r.get("reason", ""),
            "op_hash": r["op_hash"], "nonce": r["nonce"], "created_at": _iso(r["created_at"]),
            "expires_at": _iso(r["expires_at"]), "expires_in_s": max(0, int(r["expires_at"] - _now())),
            **({"extra": o["extra"]} if o.get("extra") else {}), **({"body_sha256": o["body_sha256"]} if o.get("body_sha256") else {})}


def _clean_reason(s) -> str:
    s = re.sub(r"[\x00-\x1f`*_~<>]", " ", str(s or ""))
    return re.sub(r"\s+", " ", s).strip()[:200]


# ---------------------------------------------------------------- gate (bot side)

class Pending(Exception):
    """Raised by check(): carries (http_status, payload) for the bot."""
    def __init__(self, status: int, payload: dict):
        super().__init__(payload.get("error"))
        self.status, self.payload = status, payload


def check(op: dict, approval_id: str | None, reason: str = "", ip: str = "") -> str:
    """-> approval id that is approved and matches [op] (call consume() once the operation is allowed to run).
    Raises Pending(status, payload) otherwise. Never returns for a mismatched, denied, expired or used approval."""
    now = _now()
    h = op_hash(op)
    who = op["requester"]
    with _lock:
        d = _load()
        _sweep(d, now)
        if approval_id:
            r = d.get(str(approval_id)) if ID_RE.match(str(approval_id)) else None
            if not r:
                _save(d); raise Pending(403, {"error": "approval_unknown"})
            if r["op_hash"] != h or r["op"]["requester"] != who:
                ext.chained_append(LOG, {"event": "mismatch", "id": r["id"], "requester": who, "op_hash": h,
                                         "approved_op_hash": r["op_hash"], "ip": ip})
                _save(d); raise Pending(403, {"error": "approval_mismatch",
                                              "message": "That approval was for a different item, action, value or bot."})
            st = r["status"]
            _save(d)
            if st == "approved":
                return r["id"]
            if st == "pending":
                raise Pending(409, {"error": "phone_approval_pending", "approval_id": r["id"],
                                    "expires_in_s": max(0, int(r["expires_at"] - now)), "retry_after_s": 3})
            if st == "denied":
                raise Pending(403, {"error": "phone_denied", "message": "John denied this on his phone."})
            if st == "expired":
                raise Pending(403, {"error": "phone_approval_expired", "message": "Not approved within 2 minutes."})
            raise Pending(403, {"error": "approval_used", "message": "Each approval works once; ask again."})
        # new request
        if not nv.enabled():
            raise Pending(503, {"error": "phone_approval_unavailable", "message": "NullVault is off; nothing can be approved."})
        if not devices_available():
            raise Pending(503, {"error": "phone_approval_unavailable", "message": "No enrolled phone can approve this."})
        denies = [x for x in d.values() if x["op"]["requester"] == who and x["status"] == "denied"
                  and now - x.get("decided_at", 0) < DENY_LOCK[1]]
        if len(denies) >= DENY_LOCK[0]:
            raise Pending(429, {"error": "locked", "message": "Too many denied requests; wait 15 minutes."})
        mine = [x for x in d.values() if x["op"]["requester"] == who and x["status"] == "pending"]
        same = [x for x in mine if x["op_hash"] == h]
        if same:   # no retry storm: the same operation reuses its pending request
            raise Pending(202, {"error": "phone_approval_required", **_bot_view(same[0])})
        if len(mine) >= MAX_PENDING_PER_REQUESTER or not limits.hit("create:" + who, *CREATE_LIMIT, now=now):
            raise Pending(429, {"error": "rate_limited", "message": "Too many approval requests; wait."})
        rid = "pa_" + secrets.token_hex(12)
        r = {"id": rid, "op": op, "op_hash": h, "nonce": base64.urlsafe_b64encode(secrets.token_bytes(24)).decode().rstrip("="),
             "reason": _clean_reason(reason), "status": "pending", "created_at": now, "expires_at": now + TTL_S}
        d[rid] = r
        _save(d)
        ext.chained_append(LOG, {"event": "request", "id": rid, "action": op["action"], "item_id": op["item_id"],
                                 "item_label": op["item_label"], "requester": who, "reason": r["reason"],
                                 "op_hash": h, "expires_at": _iso(r["expires_at"]), "ip": ip})
    nv.alert(f"NullVault: *{who}* asks to *{op['action']}* \u201c{op['item_label'] or op['item_id']}\u201d. "
             f"Approve or deny on your Pixel within 2 min (request {rid[-6:]})."
             + (f" Reason: {r['reason']}" if r["reason"] else ""))
    spawn(_push, rid)
    raise Pending(202, {"error": "phone_approval_required", **_bot_view(r)})


def _bot_view(r: dict) -> dict:
    return {"approval_id": r["id"], "expires_at": _iso(r["expires_at"]), "expires_in_s": max(0, int(r["expires_at"] - _now())),
            "status_path": "/api/vault/phone-approvals/status", "message": "Waiting for John to approve on his phone."}


def consume(approval_id: str, ip: str = "") -> bool:
    """Mark an approved request used (exactly once). False if it was not approved any more."""
    with _lock:
        d = _load()
        r = d.get(approval_id)
        if not r or r["status"] != "approved" or _now() > r.get("use_by", 0):
            return False
        r["status"] = "used"; r["used_at"] = _now()
        _save(d)
        ext.chained_append(LOG, {"event": "use", "id": approval_id, "action": r["op"]["action"],
                                 "item_id": r["op"]["item_id"], "requester": r["op"]["requester"], "ip": ip})
    nv.alert(f"NullVault: approved {r['op']['action']} of \u201c{r['op']['item_label'] or r['op']['item_id']}\u201d "
             f"by *{r['op']['requester']}* was used (request {approval_id[-6:]}).")
    return True


def status_for(approval_id: str, requester: str) -> tuple[int, dict]:
    now = _now()
    if not limits.hit("status:" + requester, *STATUS_LIMIT, now=now):
        return 429, {"error": "rate_limited", "retry_after_s": 5}
    with _lock:
        d = _load(); _sweep(d, now); _save(d)
        r = d.get(str(approval_id)) if ID_RE.match(str(approval_id or "")) else None
    if not r or r["op"]["requester"] != requester:
        return 404, {"error": "not_found"}
    return 200, {"approval_id": r["id"], "status": r["status"], "expires_in_s": max(0, int(r["expires_at"] - now))}


# ---------------------------------------------------------------- phone side

def _list(h):
    d0 = nv._device_from_bearer(h)
    if not d0:
        return
    now = _now()
    with _lock:
        d = _load(); _sweep(d, now); _save(d)
        items = sorted((_public(r) for r in d.values() if r["status"] == "pending"), key=lambda x: x["created_at"])
        recent = [_public(r) for r in sorted(d.values(), key=lambda x: -x["created_at"]) if r["status"] != "pending"][:20]
    return h._json(200, {"pending": items, "recent": recent, "ttl_s": TTL_S, "log_ok": ext.chain_verify(LOG)[0],
                         "push": {"fcm_configured": fcm.configured(), "registered": d0["device_id"] in fcm._load()}})


def _decide(h):
    body = ext.capture_body(h)
    r0 = nv._verify_device_request(h, PURPOSE)   # fingerprint + hardware device key + attestation, every time
    if not r0:
        return
    dev, p, _att, _pin = r0
    a = p.get("op_approval") if isinstance(p.get("op_approval"), dict) else {}
    rid, dec = str(a.get("id") or ""), a.get("decision")
    if not ID_RE.match(rid) or dec not in ("approve", "deny"):
        return h._json(400, {"error": "bad_request"})
    if not limits.hit("decide:" + dev["device_id"], *DECIDE_LIMIT):
        return h._json(429, {"error": "rate_limited"})
    ip, _ua = nv._ctx(h)
    raw = base64.b64decode(str(body.get("payload") or ""))
    now = _now()
    with _lock:
        d = _load(); _sweep(d, now)
        r = d.get(rid)
        if not r:
            _save(d); return h._json(404, {"error": "not_found"})
        if r["status"] != "pending":
            _save(d); return h._json(409, {"error": "not_pending", "status": r["status"]})
        if str(a.get("op_hash") or "") != r["op_hash"] or str(a.get("nonce") or "") != r["nonce"]:
            _save(d); return h._json(409, {"error": "approval_mismatch"})
        r["status"] = "approved" if dec == "approve" else "denied"
        r["decided_at"] = now; r["device_id"] = dev["device_id"]
        r["use_by"] = r["expires_at"] + 60 if dec == "approve" else 0   # the bot has the rest of the window + 60 s
        _save(d)
        ext.chained_append(LOG, {"event": dec, "id": rid, "action": r["op"]["action"], "item_id": r["op"]["item_id"],
                                 "requester": r["op"]["requester"], "op_hash": r["op_hash"], "device_id": dev["device_id"],
                                 "payload_sha256": hashlib.sha256(raw).hexdigest(), "payload_b64": base64.b64encode(raw).decode(),
                                 "signature": str(body.get("signature") or ""), "ip": ip})
    server.vault_audit("phone_approval_" + dec, device=dev["device_id"], id=rid, action=r["op"]["action"],
                       item=r["op"]["item_id"], requester=r["op"]["requester"], ip=ip)
    nv.alert(f"NullVault: you {'approved' if dec == 'approve' else 'denied'} *{r['op']['requester']}* "
             f"{r['op']['action']} of \u201c{r['op']['item_label'] or r['op']['item_id']}\u201d on device {dev['device_id'][:12]}.")
    return h._json(200, {"ok": True, "decision": dec, "id": rid})


def _push_token(h):
    """Device-signed (purpose push_token; window session allowed): register, refresh or clear this phone's FCM token."""
    r0 = nv._verify_device_request(h, "push_token")
    if not r0:
        return
    dev, p, _att, _pin = r0
    tok = p.get("push_token")
    tok = tok.get("token") if isinstance(tok, dict) else None
    if tok is not None and not (isinstance(tok, str) and fcm.TOKEN_RE.match(tok)):
        return h._json(400, {"error": "bad_request"})
    if not limits.hit("push_token:" + dev["device_id"], 20, 3600):
        return h._json(429, {"error": "rate_limited"})
    fcm.set_token(dev["device_id"], tok or None)
    ext.chained_append(LOG, {"event": "push_token_set" if tok else "push_token_cleared", "device_id": dev["device_id"],
                             "token_id": fcm.token_id(tok) if tok else None, "ip": nv._ctx(h)[0]})
    return h._json(200, {"ok": True, "registered": bool(tok), "fcm_configured": fcm.configured()})


def route(h, method: str, path: str):
    if not (nv.enabled() and enabled()):
        return h._json(404, {"error": "not_found"})
    if path == "/api/vault/phone-approvals/push-token" and method == "POST":
        return _push_token(h)
    if path == "/api/vault/phone-approvals" and method == "GET":
        return _list(h)
    if path == "/api/vault/phone-approvals/decide" and method == "POST":
        return _decide(h)
    return h._json(404, {"error": "not_found"})
