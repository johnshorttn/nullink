"""NullVault 0.18.0 NVT-02 Universal One-Time Grants relay.

The phone client (johnshorttn/nullvault main 11521c7, core/Grant.kt + NullinkApi) talks to these
routes. The relay stores only sealed blobs, ids and public keys. It never holds a phone or target
private key and cannot open a context snapshot or a grant.

Trust model
* Pairing, grant put, deny and target revoke are K_dev + fingerprint (purpose-bound single-use
  nonces). They are not in SESSION_PURPOSES.
* A paired browser/desktop target authenticates with a scoped `nvgt_` token. The server stores
  only its SHA-256 in data/nullvault/grant_targets.json.
* Context snapshots are sealed to the phone import key (`nullvault-grant-ctx-v1`). Grants are
  sealed to the target X25519 key (`nullvault-grant-v1`). Burn-after-read, max_uses 1, TTL 120 s
  default / 180 s max.
* Flag NULLVAULT_GRANTS (default OFF). Off -> every grant route answers 404.
* Optional ntfy wake (NVT-03): when NULLVAULT_GRANT_NTFY_URL + TOPIC are set, a new request
  publishes only the opaque request_id. Off by default.
* Audit: ids, sizes and device/target ids only. Never tokens, snapshots, sealed blobs or plaintext.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import nullvault_ext as ext
import nullvault_import as imp

nv = None
server = None

TOKEN_PREFIX = "nvgt_"
ALG = "X25519-HKDF-SHA256-A256GCM"
CTX_INFO = b"nullvault-grant-ctx-v1"
GRANT_INFO = b"nullvault-grant-v1"
DEFAULT_TTL = 120
MAX_TTL = 180
MAX_USES = 1
TARGET_CAP = 15
MAX_CTX_CT = 3 * 1024 * 1024          # ~3 MB ciphertext covers a 2 MB raw snapshot
MAX_GRANT_CT = 64 * 1024
MAX_RESULT_CT = 3 * 1024 * 1024
MAX_BODY = 5 * 1024 * 1024            # JSON + base64 overhead around a 3 MB blob
MAX_LABEL = 64
MAX_HOST = 128
MAX_PENDING_PER_TARGET = 16
MAX_RESULTS_PER_TARGET = 32
RESULT_LIMIT = (60, 600)
SWEEP_SEC = 15
CLAIM_TTL = 600
HISTORY_SEC = 3600

TARGET_ID_RE = re.compile(r"^nvt-[0-9a-f]{16}$")
REQUEST_ID_RE = re.compile(r"^r_[0-9a-f]{16}$")
GRANT_ID_RE = re.compile(r"^g_[0-9a-f]{16}$")
RESULT_ID_RE = re.compile(r"^res_[0-9a-f]{16}$")
KID_RE = re.compile(r"^[0-9a-f]{16}$")
HASH_RE = re.compile(r"^[0-9a-f]{64}$")
TASK_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,96}$")
TAG_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
KINDS = ("credential", "confirmation")
TARGET_KINDS = ("browser", "desktop")
POLICIES = ("always_ask", "approve_always")
OUTCOMES = ("filled", "typed", "denied", "expired", "failed", "mismatch", "approved", "canceled", "auto_allowed")

PHONE_GET = {
    "/api/vault/grant/target/list",
    "/api/vault/grant/requests",
    "/api/vault/grant/results",
    "/api/vault/grant/policies",
}
PHONE_POST = {
    "/api/vault/grant/target/pair",
    "/api/vault/grant/put",
    "/api/vault/grant/auto-put",
    "/api/vault/grant/deny",
    "/api/vault/grant/policy",
}
TARGET_POST = {
    "/api/vault/grant/target/claim",
    "/api/vault/grant/request",
    "/api/vault/grant/result",
}
TARGET_GET = {
    "/api/vault/grant/policies",
}
REVOKE_RE = re.compile(r"^/api/vault/grant/target/(nvt-[0-9a-f]{16})/revoke$")
REQUEST_RE = re.compile(r"^/api/vault/grant/request/(r_[0-9a-f]{16})$")
CANCEL_RE = re.compile(r"^/api/vault/grant/request/(r_[0-9a-f]{16})/cancel$")
POLL_RE = re.compile(r"^/api/vault/grant/poll/(r_[0-9a-f]{16})$")
ACK_RE = re.compile(r"^/api/vault/grant/results/(res_[0-9a-f]{16})/ack$")
POLICY_RE = re.compile(r"^/api/vault/grant/policy/([A-Za-z0-9._:-]{1,96})$")

_lock = threading.RLock()
_sweeper = {"started": False}
limits = ext.RateLimit()


def bind(nv_mod, srv):
    global nv, server
    nv, server = nv_mod, srv
    ext.bind(nv_mod, srv)
    imp.bind(nv_mod, srv)
    _start_sweeper()


def enabled() -> bool:
    return bool(nv and nv.enabled() and os.environ.get("NULLVAULT_GRANTS", "0") == "1")


def handles(path: str) -> bool:
    if path in PHONE_GET or path in PHONE_POST or path in TARGET_POST or path in TARGET_GET:
        return True
    return bool(REVOKE_RE.match(path) or REQUEST_RE.match(path) or CANCEL_RE.match(path)
                or POLL_RE.match(path) or ACK_RE.match(path) or POLICY_RE.match(path))


def _start_sweeper():
    if _sweeper["started"] or os.environ.get("NULLVAULT_GRANT_SWEEP", "1") == "0":
        return
    _sweeper["started"] = True

    def run():
        while True:
            time.sleep(SWEEP_SEC)
            try:
                if enabled():
                    purge()
            except Exception:  # noqa: BLE001
                pass
    threading.Thread(target=run, name="nullvault-grant-sweep", daemon=True).start()


# ---------------------------------------------------------------- files

def _dir() -> Path:
    return nv.nv_dir()


def targets_file() -> Path:
    return _dir() / "grant_targets.json"


def index_file() -> Path:
    return _dir() / "grants.json"


def policies_file() -> Path:
    return _dir() / "grant_policies.json"


def blob_dir() -> Path:
    d = _dir() / "grants"
    d.mkdir(mode=0o700, exist_ok=True)
    return d


def _blob_path(bid: str) -> Path:
    return blob_dir() / f"{bid}.json"


def _load(p: Path, default):
    try:
        d = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default
    return d if isinstance(d, type(default)) else default


def _targets() -> dict:
    d = _load(targets_file(), {"targets": {}})
    t = d.get("targets")
    return t if isinstance(t, dict) else {}


def _save_targets(targets: dict) -> None:
    server._atomic_write_json(targets_file(), {"targets": targets})


def _index() -> dict:
    d = _load(index_file(), {"requests": {}, "grants": {}, "results": {}})
    for k in ("requests", "grants", "results"):
        if not isinstance(d.get(k), dict):
            d[k] = {}
    return d


def _save_index(ix: dict) -> None:
    server._atomic_write_json(index_file(), ix)


def _policies() -> dict:
    d = _load(policies_file(), {"policies": {}})
    p = d.get("policies")
    return p if isinstance(p, dict) else {}


def _save_policies(policies: dict) -> None:
    server._atomic_write_json(policies_file(), {"policies": policies})


def _policy_key(device_id: str, task_id: str) -> str:
    return f"{device_id}:{task_id}"


def _audit(event: str, **kw) -> None:
    server.vault_audit(event, **{k: v for k, v in kw.items() if v is not None})


def _https_ok(h) -> bool:
    """Production is HTTPS-only. Loopback HTTP is allowed so the local test server can run."""
    if h._is_https():
        return True
    host = (h.headers.get("Host") or "").split(":")[0].strip("[]").lower()
    ip = ""
    try:
        ip = nv._ctx(h)[0]
    except Exception:  # noqa: BLE001
        pass
    return host in ("127.0.0.1", "localhost", "::1") or ip in ("127.0.0.1", "::1")


# ---------------------------------------------------------------- crypto helpers (shared with tests)

def kid_of(pub: bytes) -> str:
    return hashlib.sha256(pub).hexdigest()[:16]


def ctx_aad(request_id: str, target_id: str, device_id: str, kid: str) -> bytes:
    return f"nullvault-grant-ctx-v1|{request_id}|{target_id}|{device_id}|{kid}".encode()


def grant_aad(grant_id: str, target_id: str, device_id: str, kid: str, request_id: str | None,
              context_hash: str) -> bytes:
    return (f"nullvault-grant-v1|{grant_id}|{target_id}|{device_id}|{kid}|"
            f"{request_id or '-'}|{context_hash}").encode()


def _hkdf(shared: bytes, salt: bytes, info: bytes) -> bytes:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(shared)


def seal_to(pub: bytes, plaintext: bytes, info: bytes, aad: bytes,
            esk: bytes | None = None, nonce: bytes | None = None) -> dict:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    sk = X25519PrivateKey.from_private_bytes(esk) if esk else X25519PrivateKey.generate()
    epk = sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    key = _hkdf(sk.exchange(X25519PublicKey.from_public_bytes(pub)), epk + pub, info)
    n = nonce or secrets.token_bytes(12)
    c = AESGCM(key).encrypt(n, plaintext, aad)
    b = lambda x: base64.b64encode(x).decode()  # noqa: E731
    return {"v": 1, "alg": ALG, "kid": kid_of(pub), "epk": b(epk), "n": b(n), "c": b(c)}


def open_from(sk_raw: bytes, blob: dict, info: bytes, aad: bytes) -> bytes:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    sk = X25519PrivateKey.from_private_bytes(sk_raw)
    pub = sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    epk = base64.b64decode(blob["epk"])
    key = _hkdf(sk.exchange(X25519PublicKey.from_public_bytes(epk)), epk + pub, info)
    return AESGCM(key).decrypt(base64.b64decode(blob["n"]), base64.b64decode(blob["c"]), aad)


def _b64(s, lo: int, hi: int) -> bytes | None:
    if not isinstance(s, str) or len(s) > hi * 4 // 3 + 8:
        return None
    try:
        b = base64.b64decode(s, validate=True)
    except (binascii.Error, ValueError):
        return None
    return b if lo <= len(b) <= hi else None


def valid_blob(b, kid: str | None, max_ct: int) -> bool:
    if not (isinstance(b, dict) and set(b) == {"v", "alg", "kid", "epk", "n", "c"}
            and b["v"] == 1 and b["alg"] == ALG and KID_RE.match(str(b.get("kid") or ""))):
        return False
    if kid is not None and b["kid"] != kid:
        return False
    return (_b64(b["epk"], 32, 32) is not None and _b64(b["n"], 12, 12) is not None
            and _b64(b["c"], 17, max_ct) is not None)


def verify_target_sig(pub_b64: str, payload: bytes, sig_b64: str) -> bool:
    """Match Grant.verifyTargetSig: raw 32-byte Ed25519, or SPKI ECDSA P-256."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    try:
        sig = base64.b64decode(sig_b64, validate=True)
        raw = base64.b64decode(pub_b64, validate=True)
    except (binascii.Error, ValueError, TypeError):
        return False
    try:
        if len(raw) == 32:
            Ed25519PublicKey.from_public_bytes(raw).verify(sig, payload)
            return True
        pub = serialization.load_der_public_key(raw)
        return nv.verify_sig(pub, payload, sig)
    except (InvalidSignature, ValueError, TypeError):
        return False


def _clean(v, n=200) -> str:
    return "".join(ch for ch in str(v or "") if ch.isprintable())[:n]


def _new_id(prefix: str) -> str:
    return prefix + secrets.token_hex(8)


# ---------------------------------------------------------------- device / target lifecycle

def on_device_gone(device_id: str) -> None:
    """Revoke or flag of the owning phone: drop its targets, tokens, requests and grants."""
    if not device_id:
        return
    with _lock:
        targets = _targets()
        gone = [tid for tid, t in targets.items() if t.get("device_id") == device_id]
        for tid in gone:
            _drop_target_locked(targets, tid, reason="device_gone")
        if gone:
            _save_targets(targets)
            _audit("grant_device_cleared", device=device_id, targets=len(gone))
        policies = _policies()
        pdrop = [k for k, v in policies.items() if v.get("device_id") == device_id]
        if pdrop:
            for k in pdrop:
                del policies[k]
            _save_policies(policies)


def _drop_target_locked(targets: dict, target_id: str, reason: str) -> None:
    t = targets.get(target_id)
    if not t:
        return
    t["status"] = "revoked"
    t["token_sha256"] = None
    t["revoked_at"] = int(time.time())
    _purge_target_queue_locked(target_id, reason=reason)
    policies = _policies()
    pdrop = [k for k, v in policies.items() if v.get("target_id") == target_id]
    if pdrop:
        for k in pdrop:
            del policies[k]
        _save_policies(policies)


def _purge_target_queue_locked(target_id: str, reason: str) -> None:
    ix = _index()
    changed = False
    for rid, req in list(ix["requests"].items()):
        if req.get("target_id") == target_id:
            _blob_path(rid).unlink(missing_ok=True)
            del ix["requests"][rid]
            changed = True
            _audit("grant_purged", request_id=rid, target_id=target_id, reason=reason)
    for gid, g in list(ix["grants"].items()):
        if g.get("target_id") == target_id:
            _blob_path(gid).unlink(missing_ok=True)
            del ix["grants"][gid]
            changed = True
            _audit("grant_purged", grant_id=gid, target_id=target_id, reason=reason)
    for resid, res in list(ix["results"].items()):
        if res.get("target_id") == target_id:
            _blob_path(resid).unlink(missing_ok=True)
            del ix["results"][resid]
            changed = True
    if changed:
        _save_index(ix)


def _active_targets_for(device_id: str) -> list[dict]:
    return [t for t in _targets().values()
            if t.get("device_id") == device_id and t.get("status") == "active"]


def _target_public(t: dict) -> dict:
    return {"target_id": t["target_id"], "kind": t["kind"], "label": t.get("label") or "",
            "host": t.get("host") or "", "kid": t.get("kid") or "",
            "target_pub_x": t.get("target_pub_x") or "", "target_pub_sig": t.get("target_pub_sig") or "",
            "status": t.get("status") or "active", "created_at": int(t.get("created_at") or 0),
            "last_used_at": int(t.get("last_used_at") or 0)}


def _phone_import_key(device_id: str) -> dict | None:
    return imp.key_for(device_id)


# ---------------------------------------------------------------- expiry

def purge(now: float | None = None) -> int:
    now = time.time() if now is None else now
    n = 0
    with _lock:
        ix = _index()
        changed = False
        for rid, req in list(ix["requests"].items()):
            exp_at = float(req.get("expires_at") or 0)
            if req.get("status") == "pending" and not req.get("hold") and exp_at > 0 and now >= exp_at:
                _blob_path(rid).unlink(missing_ok=True)
                req["status"] = "expired"
                req["decided_at"] = int(now)
                changed = True
                n += 1
                _audit("grant_expire", request_id=rid, target_id=req.get("target_id"))
        for gid, g in list(ix["grants"].items()):
            if now >= float(g.get("expires_at") or 0) and g.get("status") == "ready":
                _blob_path(gid).unlink(missing_ok=True)
                g["status"] = "expired"
                changed = True
                n += 1
                _audit("grant_expire", grant_id=gid, target_id=g.get("target_id"))
        for rid, req in list(ix["requests"].items()):
            if req.get("status") != "pending" and now - float(req.get("decided_at") or now) > HISTORY_SEC:
                del ix["requests"][rid]
                changed = True
        for gid, g in list(ix["grants"].items()):
            if g.get("status") != "ready" and now - float(g.get("fetched_at") or g.get("expires_at") or now) > HISTORY_SEC:
                del ix["grants"][gid]
                changed = True
        for resid, res in list(ix["results"].items()):
            if now - float(res.get("created_at") or now) > MAX_TTL + HISTORY_SEC:
                _blob_path(resid).unlink(missing_ok=True)
                del ix["results"][resid]
                changed = True
        live = set(ix["requests"]) | set(ix["grants"]) | set(ix["results"])
        for f in blob_dir().glob("*.json"):
            if f.stem not in live:
                f.unlink(missing_ok=True)
                n += 1
        if changed:
            _save_index(ix)
        targets = _targets()
        tchanged = False
        for tid, t in list(targets.items()):
            if t.get("status") == "revoked" and now - float(t.get("revoked_at") or now) > HISTORY_SEC:
                del targets[tid]
                tchanged = True
            elif t.get("status") == "active" and not t.get("claimed") \
                    and now - float(t.get("created_at") or now) > CLAIM_TTL:
                # Unclaimed pairing expires: drop the slot so a stolen QR cannot sit forever.
                _drop_target_locked(targets, tid, reason="claim_expired")
                tchanged = True
                n += 1
        if tchanged:
            _save_targets(targets)
    return n


# ---------------------------------------------------------------- ntfy (NVT-03, optional)

def _ntfy_config() -> tuple[str, str, str] | None:
    url = (os.environ.get("NULLVAULT_GRANT_NTFY_URL") or "").strip().rstrip("/")
    topic = (os.environ.get("NULLVAULT_GRANT_NTFY_TOPIC") or "").strip()
    token = (os.environ.get("NULLVAULT_GRANT_NTFY_TOKEN") or "").strip()
    if not url or not topic:
        return None
    if not url.startswith("https://") or any(c.isspace() for c in url) or "@" in url.split("://", 1)[-1].split("/")[0]:
        return None
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", topic):
        return None
    return url, topic, token


def _ntfy_wake(request_id: str) -> None:
    cfg = _ntfy_config()
    if not cfg or not REQUEST_ID_RE.match(request_id):
        return
    url, topic, token = cfg

    def run():
        try:
            body = request_id.encode("ascii")
            req = urllib.request.Request(f"{url}/{topic}", data=body, method="POST")
            req.add_header("Content-Type", "text/plain")
            req.add_header("Title", "wake")
            if token:
                req.add_header("Authorization", "Bearer " + token)
            with urllib.request.urlopen(req, timeout=5) as resp:
                resp.read(64)
            _audit("grant_ntfy_wake", request_id=request_id)
        except (urllib.error.URLError, TimeoutError, OSError, ValueError):
            _audit("grant_ntfy_failed", request_id=request_id)
    threading.Thread(target=run, name="nullvault-grant-ntfy", daemon=True).start()


# ---------------------------------------------------------------- auth helpers

def _device(h):
    return nv._device_from_bearer(h)


def _target_from_bearer(h):
    token = h._bearer_token()
    if not token or not token.startswith(TOKEN_PREFIX):
        _audit("grant_auth_failed", ip=nv._ctx(h)[0])
        h._json(401, {"error": "unauthorized"})
        return None
    digest = hashlib.sha256(token.encode()).hexdigest()
    found = None
    for t in _targets().values():
        stored = t.get("token_sha256")
        if stored and hmac.compare_digest(stored, digest):
            found = t
            break
    if not found or found.get("status") != "active" or not found.get("claimed"):
        _audit("grant_auth_failed", ip=nv._ctx(h)[0])
        h._json(401, {"error": "unauthorized"})
        return None
    d = nv.devices().get(found.get("device_id") or "")
    if not d or d.get("status") != "active":
        h._json(403, {"error": "revoked" if d and d.get("status") == "revoked" else "flagged"})
        return None
    return found


def _touch_target(target_id: str) -> None:
    with _lock:
        targets = _targets()
        t = targets.get(target_id)
        if t:
            t["last_used_at"] = int(time.time())
            _save_targets(targets)


# ---------------------------------------------------------------- phone routes

def _pair(h):
    body = ext.capture_body(h)
    r = nv._verify_device_request(h, "target_pair")
    if not r:
        return
    d, p, _att, _pin = r
    did = d["device_id"]
    gt = p.get("grant_target") if isinstance(p.get("grant_target"), dict) else {}
    kind = str(gt.get("target_kind") or "")
    pub_x = _b64(gt.get("target_pub_x"), 32, 32)
    kid = str(gt.get("kid") or "")
    label = _clean(gt.get("label"), MAX_LABEL)
    host = _clean(gt.get("host"), MAX_HOST)
    sig_pub = str(gt.get("target_pub_sig") or "")
    if kind not in TARGET_KINDS or pub_x is None or kid != kid_of(pub_x) or not sig_pub:
        return h._json(400, {"error": "bad_target"})
    if _b64(sig_pub, 32, 32) is None and _b64(sig_pub, 64, 200) is None:
        return h._json(400, {"error": "bad_target"})
    ik = gt.get("import_key") if isinstance(gt.get("import_key"), dict) else None
    if ik and not imp.valid_import_key(ik):
        return h._json(400, {"error": "bad_import_key"})
    if not ik and not _phone_import_key(did):
        return h._json(409, {"error": "no_import_key",
                             "message": "Publish the phone import key before pairing a grant target."})
    with _lock:
        purge()
        targets = _targets()
        if len(_active_targets_for(did)) >= TARGET_CAP:
            return h._json(409, {"error": "target_cap", "cap": TARGET_CAP})
        if any(t.get("kid") == kid and t.get("status") == "active" for t in targets.values()):
            return h._json(409, {"error": "already_paired"})
        if ik and (_phone_import_key(did) or {}).get("kid") != ik["kid"]:
            imp.store_key(h, did, ik, body)
        tid = "nvt-" + secrets.token_hex(8)
        now = int(time.time())
        targets[tid] = {
            "target_id": tid, "kind": kind, "device_id": did,
            "target_pub_x": gt["target_pub_x"], "target_pub_sig": sig_pub, "kid": kid,
            "label": label, "host": host,
            "os_user": _clean(gt.get("os_user"), 64),
            "app_or_ext_id": _clean(gt.get("app_or_ext_id"), 128),
            "created_at": now, "last_used_at": 0, "status": "active",
            "token_sha256": None, "claimed": False,
        }
        _save_targets(targets)
    ip, ua = nv._ctx(h)
    _audit("grant_target_pair", target_id=tid, device=did, kind=kind, kid=kid, ip=ip, ua=ua)
    return h._json(200, {"ok": True, "target_id": tid})


def _list_targets(h, d: dict):
    purge()
    rows = [_target_public(t) for t in sorted(_active_targets_for(d["device_id"]),
                                              key=lambda x: x.get("created_at") or 0)]
    return h._json(200, {"targets": rows, "cap": TARGET_CAP})


def _revoke_target(h, target_id: str):
    r = nv._verify_device_request(h, "target_revoke")
    if not r:
        return
    d, p, _att, _pin = r
    rev = p.get("grant_revoke") if isinstance(p.get("grant_revoke"), dict) else {}
    if str(rev.get("target_id") or "") != target_id:
        return h._json(400, {"error": "bad_request"})
    with _lock:
        targets = _targets()
        t = targets.get(target_id)
        if not t or t.get("device_id") != d["device_id"]:
            return h._json(404, {"error": "not_found"})
        if t.get("status") == "revoked":
            return h._json(200, {"ok": True, "target_id": target_id})
        _drop_target_locked(targets, target_id, reason="target_revoke")
        _save_targets(targets)
    ip, ua = nv._ctx(h)
    _audit("grant_target_revoke", target_id=target_id, device=d["device_id"], ip=ip, ua=ua)
    return h._json(200, {"ok": True, "target_id": target_id})


def _request_item(rid: str, req: dict, blob: dict | None) -> dict:
    t = _targets().get(req.get("target_id") or "") or {}
    item = {"request_id": rid, "target_id": req["target_id"], "target_kind": req["target_kind"],
            "kind": req["kind"], "context_hash": req["context_hash"],
            "ctx_sealed": blob or {}, "payload": req.get("payload") or "",
            "signature": req.get("signature") or "",
            "expires_at": int(req.get("expires_at") or 0),
            "created_at": int(req.get("created_at") or 0),
            "target_label": t.get("label") or "",
            "hold": bool(req.get("hold"))}
    if req.get("tag"):
        item["tag"] = req["tag"]
    if req.get("task_id"):
        item["task_id"] = req["task_id"]
    if req.get("task_name"):
        item["task_name"] = req["task_name"]
    if req.get("actor"):
        item["actor"] = req["actor"]
    if req.get("bind_task"):
        item["bind_task"] = True
    return item


def _list_requests(h, d: dict):
    purge()
    did = d["device_id"]
    items = []
    ix = _index()
    for rid, req in sorted(ix["requests"].items(), key=lambda x: x[1].get("created_at") or 0):
        if req.get("device_id") != did or req.get("status") != "pending":
            continue
        blob = _load(_blob_path(rid), {}).get("ctx_sealed")
        if not blob:
            continue
        items.append(_request_item(rid, req, blob))
    return h._json(200, {"requests": items})


def _get_request(h, d: dict, request_id: str):
    """Return the sealed context. TTL-swept; blob stays until approve/deny/expiry so the phone can retry."""
    purge()
    ix = _index()
    req = ix["requests"].get(request_id)
    if not req or req.get("device_id") != d["device_id"] or req.get("status") != "pending":
        return h._json(404, {"error": "not_found"})
    blob = _load(_blob_path(request_id), {}).get("ctx_sealed")
    if not blob:
        return h._json(404, {"error": "not_found"})
    return h._json(200, _request_item(request_id, req, blob))


def _put_impl(h, *, auto: bool = False):
    purpose = "grant_auto" if auto else "grant"
    r = nv._verify_device_request(h, purpose)
    if not r:
        return
    d, p, _att, _pin = r
    did = d["device_id"]
    op = p.get("grant") if isinstance(p.get("grant"), dict) else {}
    gid = str(op.get("grant_id") or "")
    tid = str(op.get("target_id") or "")
    rid = op.get("request_id")
    rid = str(rid) if rid else None
    kind = str(op.get("kind") or "")
    ch = str(op.get("context_hash") or "")
    sealed = op.get("sealed")
    task_id = str(op.get("task_id") or "").strip() or None
    try:
        exp = int(op.get("expires_at"))
    except (TypeError, ValueError):
        exp = 0
    now = int(time.time())
    if not GRANT_ID_RE.match(gid) or not TARGET_ID_RE.match(tid) or kind not in KINDS \
            or not HASH_RE.match(ch) or (rid is not None and not REQUEST_ID_RE.match(rid)):
        return h._json(400, {"error": "bad_request"})
    if exp <= now or exp - now > MAX_TTL:
        return h._json(400, {"error": "bad_ttl"})
    if auto and (not rid or not task_id or not TASK_ID_RE.match(task_id)):
        return h._json(400, {"error": "bad_request"})
    with _lock:
        purge()
        t = _targets().get(tid)
        if not t or t.get("device_id") != did or t.get("status") != "active":
            return h._json(404, {"error": "not_found"})
        if not valid_blob(sealed, t.get("kid"), MAX_GRANT_CT):
            return h._json(400, {"error": "bad_blob"})
        if auto:
            pol = _policies().get(_policy_key(did, task_id))
            if not pol or pol.get("policy") != "approve_always" or (pol.get("target_id") and pol.get("target_id") != tid):
                return h._json(403, {"error": "policy_not_approve_always"})
        ix = _index()
        if gid in ix["grants"]:
            return h._json(409, {"error": "grant_id_used"})
        if rid:
            req = ix["requests"].get(rid)
            if not req or req.get("device_id") != did or req.get("target_id") != tid:
                return h._json(404, {"error": "not_found"})
            if req.get("status") != "pending":
                return h._json(409, {"error": "already_" + str(req.get("status"))})
            if req.get("context_hash") != ch or req.get("kind") != kind:
                return h._json(409, {"error": "context_mismatch"})
            if auto and req.get("task_id") != task_id:
                return h._json(409, {"error": "task_mismatch"})
            if auto and any(pol.get(k) and pol[k] != req.get(k) for k in ("tag", "actor")):
                return h._json(409, {"error": "policy_mismatch"})
            req_exp = int(req.get("expires_at") or 0)
            if not req.get("hold") and req_exp > 0:
                exp = min(exp, req_exp)
            _blob_path(rid).unlink(missing_ok=True)
            req.update(status="granted", decided_at=now, grant_id=gid)
            if auto:
                req["auto_allowed"] = True
        server._atomic_write_json(_blob_path(gid), {"grant_id": gid, "sealed": sealed})
        ix["grants"][gid] = {"grant_id": gid, "request_id": rid, "target_id": tid, "device_id": did,
                             "kind": kind, "context_hash": ch, "created_at": now, "expires_at": exp,
                             "max_uses": MAX_USES, "status": "ready", "auto_allowed": bool(auto)}
        _save_index(ix)
        targets = _targets()
        if tid in targets:
            targets[tid]["last_used_at"] = now
            _save_targets(targets)
    ip, ua = nv._ctx(h)
    _audit("grant_auto_put" if auto else "grant_put", grant_id=gid, request_id=rid,
           target_id=tid, device=did, ip=ip, ua=ua)
    return h._json(200, {"ok": True, "grant_id": gid, "auto_allowed": bool(auto)})


def _put(h):
    return _put_impl(h, auto=False)


def _auto_put(h):
    return _put_impl(h, auto=True)


def _deny(h):
    r = nv._verify_device_request(h, "grant_deny")
    if not r:
        return
    d, p, _att, _pin = r
    deny = p.get("grant_deny") if isinstance(p.get("grant_deny"), dict) else {}
    rid = str(deny.get("request_id") or "")
    if not REQUEST_ID_RE.match(rid):
        return h._json(400, {"error": "bad_request"})
    with _lock:
        purge()
        ix = _index()
        req = ix["requests"].get(rid)
        if not req or req.get("device_id") != d["device_id"]:
            return h._json(404, {"error": "not_found"})
        if req.get("status") != "pending":
            return h._json(409, {"error": "already_" + str(req.get("status"))})
        _blob_path(rid).unlink(missing_ok=True)
        req.update(status="denied", decided_at=int(time.time()))
        _save_index(ix)
    ip, ua = nv._ctx(h)
    _audit("grant_deny", request_id=rid, target_id=req.get("target_id"), device=d["device_id"], ip=ip, ua=ua)
    return h._json(200, {"ok": True, "request_id": rid})


def _list_results(h, d: dict):
    purge()
    items = []
    for resid, res in sorted(_index()["results"].items(), key=lambda x: x[1].get("created_at") or 0):
        if res.get("device_id") != d["device_id"]:
            continue
        blob = _load(_blob_path(resid), {}).get("sealed") if res.get("has_blob") else None
        items.append({"result_id": resid, "request_id": res.get("request_id"),
                      "grant_id": res.get("grant_id"), "target_id": res["target_id"],
                      "outcome": res.get("outcome"), "sealed": blob,
                      "created_at": int(res.get("created_at") or 0)})
    return h._json(200, {"results": items})


def _ack_result(h, d: dict, result_id: str):
    with _lock:
        ix = _index()
        res = ix["results"].get(result_id)
        if not res or res.get("device_id") != d["device_id"]:
            return h._json(404, {"error": "not_found"})
        _blob_path(result_id).unlink(missing_ok=True)
        del ix["results"][result_id]
        _save_index(ix)
    _audit("grant_result_ack", result_id=result_id, device=d["device_id"], ip=nv._ctx(h)[0])
    return h._json(200, {"ok": True})


def _policy_public(pol: dict) -> dict:
    return {
        "task_id": pol["task_id"],
        "task_name": pol.get("task_name") or "",
        "entry_id": pol.get("entry_id") or "",
        "tag": pol.get("tag") or "",
        "actor": pol.get("actor") or "",
        "target_id": pol.get("target_id") or "",
        "policy": pol.get("policy") or "always_ask",
        "updated_at": int(pol.get("updated_at") or 0),
    }


def _set_policy(h):
    r = nv._verify_device_request(h, "grant_policy")
    if not r:
        return
    d, p, _att, _pin = r
    did = d["device_id"]
    gp = p.get("grant_policy") if isinstance(p.get("grant_policy"), dict) else {}
    task_id = str(gp.get("task_id") or "").strip()
    op = str(gp.get("op") or "set").strip()
    if not TASK_ID_RE.match(task_id) or op not in ("set", "delete"):
        return h._json(400, {"error": "bad_request"})
    now = int(time.time())
    with _lock:
        policies = _policies()
        key = _policy_key(did, task_id)
        if op == "delete":
            existed = policies.pop(key, None) is not None
            if existed:
                _save_policies(policies)
            _audit("grant_policy_delete", task_id=task_id, device=did, ip=nv._ctx(h)[0])
            return h._json(200, {"ok": True, "task_id": task_id, "deleted": existed})
        policy = str(gp.get("policy") or "")
        if policy not in POLICIES:
            return h._json(400, {"error": "bad_policy"})
        tid = str(gp.get("target_id") or "").strip()
        if tid:
            t = _targets().get(tid)
            if not t or t.get("device_id") != did or t.get("status") != "active":
                return h._json(404, {"error": "not_found"})
        tag = str(gp.get("tag") or "").strip()
        if tag and not TAG_RE.match(tag):
            return h._json(400, {"error": "bad_tag"})
        entry_id = _clean(gp.get("entry_id"), 96)
        task_name = _clean(gp.get("task_name"), 128)
        actor = _clean(gp.get("actor"), 64)
        rec = {
            "device_id": did,
            "task_id": task_id,
            "task_name": task_name,
            "entry_id": entry_id,
            "tag": tag,
            "actor": actor,
            "target_id": tid,
            "policy": policy,
            "updated_at": now,
        }
        policies[key] = rec
        _save_policies(policies)
    _audit("grant_policy_set", task_id=task_id, target_id=tid or None, device=did,
           policy=policy, ip=nv._ctx(h)[0])
    return h._json(200, {"ok": True, "policy": _policy_public(rec)})


def _list_policies_phone(h, d: dict):
    did = d["device_id"]
    rows = [_policy_public(v) for v in _policies().values() if v.get("device_id") == did]
    rows.sort(key=lambda x: x["task_id"])
    return h._json(200, {"policies": rows})


def _get_policy_target(h, t: dict, task_id: str):
    pol = _policies().get(_policy_key(t["device_id"], task_id))
    if not pol:
        return h._json(404, {"error": "not_found"})
    if pol.get("target_id") and pol.get("target_id") != t["target_id"]:
        return h._json(404, {"error": "not_found"})
    return h._json(200, _policy_public(pol))


def _list_policies_target(h, t: dict):
    did = t["device_id"]
    tid = t["target_id"]
    rows = [_policy_public(v) for v in _policies().values()
            if v.get("device_id") == did and (not v.get("target_id") or v.get("target_id") == tid)]
    rows.sort(key=lambda x: x["task_id"])
    return h._json(200, {"policies": rows})


# ---------------------------------------------------------------- target routes

def _claim(h):
    b = h._read_json() or {}
    kid = str(b.get("kid") or "")
    payload_b64, sig_b64 = str(b.get("payload") or ""), str(b.get("signature") or "")
    if not KID_RE.match(kid) or not payload_b64 or not sig_b64:
        return h._json(400, {"error": "bad_request"})
    try:
        raw = base64.b64decode(payload_b64, validate=True)
        payload = json.loads(raw.decode("utf-8"))
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return h._json(400, {"error": "bad_request"})
    if not isinstance(payload, dict) or payload.get("purpose") != "target_claim" or payload.get("kid") != kid:
        return h._json(400, {"error": "bad_request"})
    if not nv._ts_ok(payload):
        return h._json(403, {"error": "clock_skew"})
    with _lock:
        purge()
        targets = _targets()
        match = next((t for t in targets.values()
                      if t.get("kid") == kid and t.get("status") == "active"), None)
        if not match:
            return h._json(404, {"error": "not_found"})
        if not verify_target_sig(match.get("target_pub_sig") or "", raw, sig_b64):
            _audit("grant_auth_failed", target_id=match["target_id"], ip=nv._ctx(h)[0])
            return h._json(403, {"error": "bad_signature"})
        d = nv.devices().get(match.get("device_id") or "")
        if not d or d.get("status") != "active":
            return h._json(403, {"error": "revoked"})
        if match.get("claimed"):
            return h._json(409, {"error": "already_claimed"})
        token = TOKEN_PREFIX + nv.b64url(secrets.token_bytes(32))
        match["token_sha256"] = hashlib.sha256(token.encode()).hexdigest()
        match["claimed"] = True
        match["claimed_at"] = int(time.time())
        _save_targets(targets)
        ik = _phone_import_key(match["device_id"]) or {}
    _audit("grant_target_claim", target_id=match["target_id"], device=match["device_id"], kid=kid,
           ip=nv._ctx(h)[0])
    return h._json(200, {"ok": True, "target_id": match["target_id"], "target_token": token,
                         "device_id": match["device_id"], "kind": match["kind"],
                         "import_key": {"v": 1, "alg": "X25519", "pub": ik.get("pub"), "kid": ik.get("kid")}})


def _post_request(h, t: dict):
    if int(h.headers.get("Content-Length") or 0) > MAX_BODY:
        return h._json(413, {"error": "too_large"})
    if not limits.hit("greq:" + t["target_id"], 30, 600):
        return h._json(429, {"error": "rate_limited"})
    b = h._read_json() or {}
    allowed_keys = {"request_id", "kind", "context_hash", "ctx_sealed", "payload", "signature", "ttl",
                    "hold", "tag", "task_id", "task_name", "actor", "bind_task"}
    if set(b) - allowed_keys:
        return h._json(400, {"error": "bad_request", "message": "unknown fields"})
    rid = str(b.get("request_id") or "") or _new_id("r_")
    kind = str(b.get("kind") or "")
    ch = str(b.get("context_hash") or "")
    sealed = b.get("ctx_sealed")
    payload_b64, sig_b64 = str(b.get("payload") or ""), str(b.get("signature") or "")
    raw_hold = b.get("hold", False)
    if not isinstance(raw_hold, bool):
        return h._json(400, {"error": "bad_request"})
    hold = raw_hold
    raw_bind = b.get("bind_task", False)
    if not isinstance(raw_bind, bool):
        return h._json(400, {"error": "bad_request"})
    bind_task = raw_bind
    tag = str(b.get("tag") or "").strip()
    if tag and not TAG_RE.match(tag):
        return h._json(400, {"error": "bad_request"})
    task_id = str(b.get("task_id") or "").strip()
    if task_id and not TASK_ID_RE.match(task_id):
        return h._json(400, {"error": "bad_request"})
    task_name = _clean(b.get("task_name"), 128)
    actor = _clean(b.get("actor"), 64)
    if hold:
        ttl = 0
        if b.get("ttl") not in (None, 0):
            try:
                t_val = int(b.get("ttl"))
                if not 0 <= t_val <= MAX_TTL:
                    return h._json(400, {"error": "bad_request"})
            except (TypeError, ValueError):
                return h._json(400, {"error": "bad_request"})
    else:
        try:
            ttl = int(b.get("ttl") or DEFAULT_TTL)
        except (TypeError, ValueError):
            ttl = 0
        if not 1 <= ttl <= MAX_TTL:
            return h._json(400, {"error": "bad_request"})
    if not REQUEST_ID_RE.match(rid) or kind not in KINDS or not HASH_RE.match(ch) \
            or not payload_b64 or not sig_b64:
        return h._json(400, {"error": "bad_request"})
    ik = _phone_import_key(t["device_id"])
    if not ik:
        return h._json(409, {"error": "no_import_key"})
    if not valid_blob(sealed, ik.get("kid"), MAX_CTX_CT):
        return h._json(400, {"error": "bad_blob"})
    try:
        raw = base64.b64decode(payload_b64, validate=True)
    except (binascii.Error, ValueError):
        return h._json(400, {"error": "bad_request"})
    if not verify_target_sig(t.get("target_pub_sig") or "", raw, sig_b64):
        _audit("grant_auth_failed", target_id=t["target_id"], ip=nv._ctx(h)[0])
        return h._json(403, {"error": "bad_signature"})
    now = int(time.time())
    with _lock:
        purge()
        ix = _index()
        if rid in ix["requests"]:
            return h._json(409, {"error": "request_id_used"})
        pending = sum(1 for r in ix["requests"].values()
                      if r.get("target_id") == t["target_id"] and r.get("status") == "pending")
        if pending >= MAX_PENDING_PER_TARGET:
            return h._json(429, {"error": "too_many_pending"})
        server._atomic_write_json(_blob_path(rid), {"request_id": rid, "ctx_sealed": sealed})
        exp_at = 0 if hold else now + ttl
        rec = {"request_id": rid, "target_id": t["target_id"],
               "target_kind": t["kind"], "device_id": t["device_id"],
               "kind": kind, "context_hash": ch, "payload": payload_b64,
               "signature": sig_b64, "created_at": now, "expires_at": exp_at,
               "hold": hold, "status": "pending"}
        if tag:
            rec["tag"] = tag
        if task_id:
            rec["task_id"] = task_id
        if task_name:
            rec["task_name"] = task_name
        if actor:
            rec["actor"] = actor
        if bind_task:
            rec["bind_task"] = True
        ix["requests"][rid] = rec
        _save_index(ix)
    _touch_target(t["target_id"])
    size = len(sealed.get("c") or "")
    _audit("grant_request", request_id=rid, target_id=t["target_id"], device=t["device_id"],
           kind=kind, size=size, hold=hold, ip=nv._ctx(h)[0])
    _ntfy_wake(rid)
    return h._json(201, {"ok": True, "request_id": rid, "expires_at": exp_at, "hold": hold, "status": "pending"})


def _cancel_request(h, t: dict, request_id: str):
    """Target cancels its own pending (typically held-in-queue) request."""
    purge()
    with _lock:
        ix = _index()
        req = ix["requests"].get(request_id)
        if not req or req.get("target_id") != t["target_id"]:
            return h._json(404, {"error": "not_found"})
        if req.get("status") != "pending":
            return h._json(409, {"error": "already_" + str(req.get("status"))})
        _blob_path(request_id).unlink(missing_ok=True)
        req.update(status="canceled", decided_at=int(time.time()))
        _save_index(ix)
    _audit("grant_cancel", request_id=request_id, target_id=t["target_id"], ip=nv._ctx(h)[0])
    return h._json(200, {"ok": True, "request_id": request_id, "status": "canceled"})


def _poll(h, t: dict, request_id: str):
    """Burn-after-read fetch of the matching sealed grant (max_uses: 1)."""
    purge()
    with _lock:
        ix = _index()
        req = ix["requests"].get(request_id)
        if req and req.get("target_id") != t["target_id"]:
            return h._json(404, {"error": "not_found"})
        if req and req.get("status") == "denied":
            return h._json(200, {"status": "denied", "request_id": request_id})
        if req and req.get("status") == "canceled":
            return h._json(200, {"status": "canceled", "request_id": request_id})
        if req and req.get("status") == "expired":
            return h._json(404, {"error": "expired"})
        gid = (req or {}).get("grant_id")
        g = ix["grants"].get(gid) if gid else None
        if not g:
            # Push-mode grant with no request: look up by request_id field.
            g = next((x for x in ix["grants"].values()
                      if x.get("request_id") == request_id and x.get("target_id") == t["target_id"]), None)
        if not g or g.get("target_id") != t["target_id"]:
            if req and req.get("status") == "pending":
                return h._json(200, {"status": "pending", "request_id": request_id,
                                     "expires_at": int(req.get("expires_at") or 0),
                                     "hold": bool(req.get("hold"))})
            return h._json(404, {"error": "not_found"})
        if g.get("status") != "ready":
            return h._json(404, {"error": "gone"})
        blob = _load(_blob_path(g["grant_id"]), {}).get("sealed")
        if not blob:
            return h._json(404, {"error": "gone"})
        _blob_path(g["grant_id"]).unlink(missing_ok=True)
        g["status"] = "fetched"
        g["fetched_at"] = int(time.time())
        if req:
            req["status"] = "fetched"
            req["decided_at"] = g["fetched_at"]
        _save_index(ix)
    _touch_target(t["target_id"])
    _audit("grant_fetch", grant_id=g["grant_id"], request_id=request_id, target_id=t["target_id"],
           ip=nv._ctx(h)[0])
    return h._json(200, {"status": "granted", "request_id": request_id, "grant_id": g["grant_id"],
                         "kind": g.get("kind"), "context_hash": g.get("context_hash"),
                         "expires_at": int(g.get("expires_at") or 0), "max_uses": MAX_USES,
                         "auto_allowed": bool(g.get("auto_allowed")),
                         "sealed": blob})


def _post_result(h, t: dict):
    if not limits.hit("gres:" + t["target_id"], *RESULT_LIMIT):
        return h._json(429, {"error": "rate_limited"})
    b = h._read_json() or {}
    if set(b) - {"request_id", "grant_id", "outcome", "sealed"}:
        return h._json(400, {"error": "bad_request", "message": "unknown fields"})
    rid = str(b.get("request_id") or "") or None
    gid = str(b.get("grant_id") or "") or None
    outcome = str(b.get("outcome") or "")
    sealed = b.get("sealed")
    if outcome not in OUTCOMES:
        return h._json(400, {"error": "bad_request"})
    if rid and not REQUEST_ID_RE.match(rid):
        return h._json(400, {"error": "bad_request"})
    if gid and not GRANT_ID_RE.match(gid):
        return h._json(400, {"error": "bad_request"})
    ik = _phone_import_key(t["device_id"])
    if sealed is not None:
        if not ik or not valid_blob(sealed, ik.get("kid"), MAX_RESULT_CT):
            return h._json(400, {"error": "bad_blob"})
    resid = _new_id("res_")
    now = int(time.time())
    with _lock:
        purge()
        ix = _index()
        req = ix["requests"].get(rid) if rid else None
        if rid and (not req or req.get("target_id") != t["target_id"]):
            return h._json(404, {"error": "not_found"})
        grant_id = gid or (req or {}).get("grant_id")
        g = ix["grants"].get(grant_id) if grant_id else None
        if gid and (not g or g.get("target_id") != t["target_id"] or (rid and g.get("request_id") != rid)):
            return h._json(404, {"error": "not_found"})
        if g and g.get("result_id"):
            return h._json(409, {"error": "result_exists"})
        if sum(1 for r in ix["results"].values() if r.get("target_id") == t["target_id"]) >= MAX_RESULTS_PER_TARGET:
            return h._json(429, {"error": "too_many_results"})
        if g:
            g["result_id"] = resid
        if sealed is not None:
            server._atomic_write_json(_blob_path(resid), {"result_id": resid, "sealed": sealed})
        ix["results"][resid] = {"result_id": resid, "request_id": rid, "grant_id": gid,
                                "target_id": t["target_id"], "device_id": t["device_id"],
                                "outcome": outcome, "created_at": now, "has_blob": sealed is not None}
        _save_index(ix)
    _audit("grant_result", result_id=resid, request_id=rid, grant_id=gid, target_id=t["target_id"],
           outcome=outcome, ip=nv._ctx(h)[0])
    return h._json(201, {"ok": True, "result_id": resid})


# ---------------------------------------------------------------- dispatch

def route(h, method: str, path: str):
    if not _https_ok(h):
        return h._json(403, {"error": "https_required"})
    # Target-only routes + /api/vault/grant/policies (disambiguated by bearer prefix nvgt_)
    is_target_bearer = (h._bearer_token() or "").startswith(TOKEN_PREFIX)
    if path in TARGET_POST or POLL_RE.match(path) or CANCEL_RE.match(path) or POLICY_RE.match(path) \
            or (path in TARGET_GET and is_target_bearer):
        if path == "/api/vault/grant/target/claim" and method == "POST":
            return _claim(h)
        t = _target_from_bearer(h)
        if not t:
            return
        if path == "/api/vault/grant/request" and method == "POST":
            return _post_request(h, t)
        if path == "/api/vault/grant/result" and method == "POST":
            return _post_result(h, t)
        m = CANCEL_RE.match(path)
        if m and method == "POST":
            return _cancel_request(h, t, m.group(1))
        m = POLL_RE.match(path)
        if m and method == "GET":
            return _poll(h, t, m.group(1))
        m = POLICY_RE.match(path)
        if m and method == "GET":
            return _get_policy_target(h, t, m.group(1))
        if path == "/api/vault/grant/policies" and method == "GET":
            return _list_policies_target(h, t)
        return h._json(405, {"error": "method_not_allowed"})

    if path == "/api/vault/grant/target/pair" and method == "POST":
        return _pair(h)
    if path == "/api/vault/grant/put" and method == "POST":
        return _put(h)
    if path == "/api/vault/grant/auto-put" and method == "POST":
        return _auto_put(h)
    if path == "/api/vault/grant/deny" and method == "POST":
        return _deny(h)
    if path == "/api/vault/grant/policy" and method == "POST":
        return _set_policy(h)
    m = REVOKE_RE.match(path)
    if m and method == "POST":
        return _revoke_target(h, m.group(1))

    d = _device(h)
    if not d:
        return
    if path == "/api/vault/grant/target/list" and method == "GET":
        return _list_targets(h, d)
    if path == "/api/vault/grant/requests" and method == "GET":
        return _list_requests(h, d)
    if path == "/api/vault/grant/results" and method == "GET":
        return _list_results(h, d)
    if path == "/api/vault/grant/policies" and method == "GET":
        return _list_policies_phone(h, d)
    m = REQUEST_RE.match(path)
    if m and method == "GET":
        return _get_request(h, d, m.group(1))
    m = ACK_RE.match(path)
    if m and method == "POST":
        return _ack_result(h, d, m.group(1))
    return h._json(405, {"error": "method_not_allowed"})
