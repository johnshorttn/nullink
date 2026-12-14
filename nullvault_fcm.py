"""FCM HTTP v1 push for phone approvals (DRAFT; only used when NULLVAULT_PHONE_APPROVAL=1 and FCM is configured).

Config (env / file paths only, nothing in the repo):
  NULLVAULT_FCM_PROJECT_ID   Firebase project id
  NULLVAULT_FCM_SA_FILE      service-account JSON (root:nullink 0640), role "Firebase Cloud Messaging API Admin"
The message is a DATA message carrying ONLY {"type": "vault_approval", "id": "pa_..."}: no label, bot or value.
The phone shows a generic "Vault approval requested" notification, then fetches the request itself over its
authenticated channel and verifies op_hash/signature as before. FCM is a doorbell, never a trust path.

OAuth2: a minimal RS256 JWT (cryptography, already a dependency) exchanged at oauth2.googleapis.com for an access
token with scope firebase.messaging, cached until 5 min before expiry. No google-auth dependency.
Device tokens: data/nullvault/push_tokens.json (0600), one per device, set by a device-signed request.
Any failure (not configured, no token, HTTP error) is returned as a reason; the caller audits it and the Slack DM
plus in-app polling remain the fallback.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import threading
import time
import urllib.error
import urllib.request

nv = None
server = None

SCOPE = "https://www.googleapis.com/auth/firebase.messaging"
TOKEN_URL = "https://oauth2.googleapis.com/token"
SEND_URL = "https://fcm.googleapis.com/v1/projects/{pid}/messages:send"
STORE = "push_tokens.json"
TOKEN_RE = re.compile(r"^[A-Za-z0-9_:\-]{20,4096}$")
_lock = threading.Lock()
_access: dict = {"token": None, "exp": 0.0, "key": None}


def bind(nv_mod, srv):
    global nv, server
    nv, server = nv_mod, srv


def project_id() -> str:
    p = os.environ.get("NULLVAULT_FCM_PROJECT_ID", "").strip()
    return p if re.fullmatch(r"[a-z][a-z0-9-]{4,62}", p) else ""


def sa_file() -> str:
    return os.environ.get("NULLVAULT_FCM_SA_FILE", "").strip()


def configured() -> bool:
    return bool(project_id() and sa_file() and os.path.isfile(sa_file()))


def _b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


# ---------------------------------------------------------------- device tokens

def _path():
    return nv.nv_dir() / STORE


def _load() -> dict:
    try:
        d = json.loads(_path().read_text(encoding="utf-8"))
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def token_id(tok: str) -> str:
    return hashlib.sha256(tok.encode()).hexdigest()[:12]   # logs/audit only ever see this


def set_token(device_id: str, tok: str | None) -> None:
    with _lock:
        d = _load()
        if tok:
            d[device_id] = {"token": tok, "updated_at": int(time.time())}
        else:
            d.pop(device_id, None)
        server._atomic_write_json(_path(), d)
        try:
            os.chmod(_path(), 0o600)
        except OSError:
            pass


def tokens_for_active_devices() -> dict[str, str]:
    act = {k for k, v in nv.devices().items() if v.get("status") == "active"}
    return {k: v["token"] for k, v in _load().items() if k in act and isinstance(v, dict) and v.get("token")}


# ---------------------------------------------------------------- OAuth2 + send

def http(method: str, url: str, body: bytes, headers: dict, timeout: float = 10.0) -> tuple[int, dict]:  # tests patch
    req = urllib.request.Request(url, data=body, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read() or b"{}")
        except ValueError:
            return e.code, {}
    except (urllib.error.URLError, OSError, ValueError) as e:
        return 0, {"error": type(e).__name__}


def _jwt(sa: dict, now: int) -> str:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding
    head = _b64u(json.dumps({"alg": "RS256", "typ": "JWT", "kid": sa.get("private_key_id", "")}).encode())
    claims = _b64u(json.dumps({"iss": sa["client_email"], "scope": SCOPE, "aud": sa.get("token_uri") or TOKEN_URL,
                               "iat": now, "exp": now + 3600}).encode())
    key = serialization.load_pem_private_key(sa["private_key"].encode(), password=None)
    sig = key.sign(f"{head}.{claims}".encode(), padding.PKCS1v15(), hashes.SHA256())
    return f"{head}.{claims}.{_b64u(sig)}"


def access_token() -> tuple[str | None, str]:
    now = time.time()
    with _lock:
        if _access["token"] and now < _access["exp"] - 300 and _access["key"] == sa_file():
            return _access["token"], "cached"
    try:
        with open(sa_file(), encoding="utf-8") as f:
            sa = json.loads(f.read())
        assertion = _jwt(sa, int(now))
    except (OSError, ValueError, KeyError, TypeError):
        return None, "sa_unreadable"      # never echo file contents
    body = ("grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion=" + assertion).encode()
    st, js = http("POST", sa.get("token_uri") or TOKEN_URL, body, {"Content-Type": "application/x-www-form-urlencoded"})
    tok = js.get("access_token") if st == 200 else None
    if not tok:
        return None, f"oauth_{st}"
    with _lock:
        _access.update(token=tok, exp=now + float(js.get("expires_in") or 3600), key=sa_file())
    return tok, "ok"


def send_approval_ping(rid: str) -> list[dict]:
    """-> one result per attempt: {"device", "ok", "reason"}; [{"device": None, ...}] when nothing was sent."""
    if not configured():
        return [{"device": None, "ok": False, "reason": "not_configured"}]
    toks = tokens_for_active_devices()
    if not toks:
        return [{"device": None, "ok": False, "reason": "no_device_token"}]
    at, why = access_token()
    if not at:
        return [{"device": None, "ok": False, "reason": why}]
    out = []
    for did, tok in toks.items():
        msg = {"message": {"token": tok, "data": {"type": "vault_approval", "id": rid},
                           "android": {"priority": "HIGH", "ttl": "120s"}}}
        st, js = http("POST", SEND_URL.format(pid=project_id()), json.dumps(msg).encode(),
                      {"Authorization": "Bearer " + at, "Content-Type": "application/json"})
        if st == 200:
            out.append({"device": did, "ok": True, "reason": "sent", "token_id": token_id(tok)})
            continue
        status = str(((js.get("error") or {}) if isinstance(js.get("error"), dict) else {}).get("status") or "")
        if st == 404 or status in ("NOT_FOUND", "UNREGISTERED"):
            set_token(did, None)        # stale token: the app re-registers on next open
        if st == 401:
            with _lock:
                _access.update(token=None, exp=0.0)
        out.append({"device": did, "ok": False, "reason": f"http_{st}" + (f"_{status}" if status else ""), "token_id": token_id(tok)})
    return out
