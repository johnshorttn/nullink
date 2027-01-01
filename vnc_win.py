"""nullwin1 noVNC: encrypted VNC password + RFB proxy.

The browser speaks RFB to this process over a Nullink-authenticated WebSocket.
This process speaks RFB 003.008 to UltraVNC and answers security type 2
(VNC password) itself. The browser is only offered security type 1 (None),
so the VNC password never leaves the server.

The password is AES-256-GCM under an HKDF subkey of the existing vault data
key, with an AAD that is not the vault-snippet AAD. No new systemd credential.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import secrets
import select
import socket
import threading
import time
from pathlib import Path

RFB_VERSION = b"RFB 003.008\n"
DEFAULT_TARGET = "100.113.198.24:5900"
VNC_ID = "nullwin1"
VNC_AAD = b"nullink-vnc-v1:nullwin1"
VNC_HKDF_SALT = b"nullink-vnc-hkdf-salt-v1"
VNC_HKDF_INFO = b"nullink-vnc-cred-v1"
PUBLIC_ORIGINS = (
    "https://nullink.nullverse.cloud",
    "https://nullink.216.158.238.236.sslip.io",
)
_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
_MAX_FRAME = 8 * 1024 * 1024
WAKE_MODES = ("ctrl_alt_del", "space", "none")
DEFAULT_WAKE = "ctrl_alt_del"
WAKE_PAUSE = {"ctrl_alt_del": 0.8, "space": 0.6, "none": 0.0}
KEY_PAUSE = 0.05
# Extra settle after the wake chord. Windows 11 can take longer than the
# chord pause before the password box has focus.
WAKE_SETTLE = {"ctrl_alt_del": 1.5, "space": 1.0, "none": 0.0}
SIGNIN_ATTEMPT_LIMIT = 3
SIGNIN_ATTEMPT_WINDOW = 15 * 60
XK_SHIFT_L = 0xffe1
XK_CONTROL_L = 0xffe3
XK_ALT_L = 0xffe9
XK_DELETE = 0xffff
XK_RETURN = 0xff0d
XK_TAB = 0xff09
XK_SPACE = 0x0020
MAX_WINDOWS_ACCOUNTS = 12
_live_guard = threading.Lock()
_live: dict[str, "LiveVnc"] = {}  # by browser connection id, for Windows sign-in
_open: set["LiveVnc"] = set()  # every proxied connection, with or without an id
SESSION_CHECK_SEC = 5.0
_signin_guard = threading.Lock()
_signin_inflight: set[str] = set()


class VncError(Exception):
    pass


class PasswordMissing(VncError):
    pass


class NoAccount(LookupError):
    """The requested Windows account id is not saved."""


class ChooseAccount(Exception):
    """Several accounts are saved and none is the default. The caller must pick one."""

    def __init__(self, accounts: list[dict]):
        super().__init__("choose_account")
        self.accounts = accounts


class SignInRefused(Exception):
    """The console user could not be confirmed. No password was typed."""

    def __init__(self, message: str):
        super().__init__(message)
        self.message = message


class CryptoError(VncError):
    pass


class VncProtocolError(VncError):
    pass


class VncAuthFailed(VncError):
    pass


def nullwin1_target() -> tuple[str, int]:
    """Host and port of UltraVNC. NULLINK_VNC_NULLWIN1 overrides the default."""
    raw = os.environ.get("NULLINK_VNC_NULLWIN1", DEFAULT_TARGET).strip()
    if raw.count(":") != 1:
        raise VncError("bad_target")
    host, port_s = raw.split(":")
    if not host or not re.fullmatch(r"[A-Za-z0-9._-]{1,253}", host):
        raise VncError("bad_target")
    try:
        port = int(port_s)
    except ValueError as exc:
        raise VncError("bad_target") from exc
    if port < 1 or port > 65535:
        raise VncError("bad_target")
    return host, port


def origin_allowed(origin: str | None, host: str | None, https: bool) -> bool:
    """True for the public Nullink origins or the request's own scheme+host."""
    if not origin:
        return False
    origin = str(origin).strip()
    if not origin or any(c in origin for c in "\r\n "):
        return False
    if origin in PUBLIC_ORIGINS:
        return True
    if not host:
        return False
    host = str(host).split(",")[0].strip()
    if not host or any(c in host for c in "\r\n "):
        return False
    scheme = "https" if https else "http"
    allowed = {f"{scheme}://{host}"}
    if scheme == "https" and host.endswith(":443"):
        allowed.add("https://" + host[:-4])
    if scheme == "http" and host.endswith(":80"):
        allowed.add("http://" + host[:-3])
    return origin in allowed


def _server():
    import server
    return server


def cred_path() -> Path:
    return _server().DATA / "vnc" / "nullwin1.json"


def _audit_path() -> Path:
    return _server().DATA / "vnc_audit.jsonl"


def audit(event: str, **fields) -> None:
    rec = {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "event": event,
        "id": VNC_ID,
    }
    banned = {
        "password", "secret", "challenge", "response", "n", "c",
        "vnc_password", "windows_password",
    }
    for key, value in fields.items():
        if key.lower() in banned:
            continue
        if isinstance(value, (int, float, bool)) or value is None:
            rec[key] = value
        else:
            rec[key] = "".join(ch for ch in str(value) if ch.isprintable())[:200]
    try:
        path = _audit_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, separators=(",", ":")) + "\n")
    except OSError:
        pass


def vnc_subkey() -> bytes:
    """HKDF-SHA256 subkey of the server vault key. Distinct info and salt."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=VNC_HKDF_SALT,
        info=VNC_HKDF_INFO,
    ).derive(_server()._vault_key())


def normalize_password(password) -> str:
    if not isinstance(password, str) or not (1 <= len(password) <= 8):
        raise ValueError("invalid_password")
    try:
        raw = password.encode("latin-1")
    except UnicodeEncodeError as exc:
        raise ValueError("invalid_password") from exc
    if any(b < 0x20 or b == 0x7F for b in raw):
        raise ValueError("invalid_password")
    return password


def _rev_bits(byte: int) -> int:
    return int(f"{byte:08b}"[::-1], 2)


def vnc_des_response(password: bytes, challenge: bytes) -> bytes:
    """RFB security type 2: bit-reversed 8-byte key, DES-ECB over 16 bytes.

    cryptography's TripleDES accepts an 8-byte key and encrypts as single DES.
    """
    if not isinstance(password, (bytes, bytearray)) or not isinstance(challenge, (bytes, bytearray)):
        raise VncProtocolError("bad auth input")
    if len(challenge) != 16:
        raise VncProtocolError("bad challenge")
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    key = bytes(password[:8]).ljust(8, b"\x00")
    key = bytes(_rev_bits(b) for b in key)
    encryptor = Cipher(algorithms.TripleDES(key), modes.ECB()).encryptor()
    return encryptor.update(bytes(challenge)) + encryptor.finalize()


def pick_security_type(types: list[int]) -> int | None:
    """UltraVNC offers 17, 117, and 2. Always take standard VNC auth (2) when listed."""
    for item in types:
        if item == 2:
            return 2
    return None


def normalize_windows_password(password) -> str:
    if not isinstance(password, str) or not (1 <= len(password) <= 127):
        raise ValueError("invalid_windows_password")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in password):
        raise ValueError("invalid_windows_password")
    return password


def normalize_wake(wake) -> str:
    wake = str(wake or "").strip()
    if wake not in WAKE_MODES:
        raise ValueError("invalid_wake")
    return wake


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _empty_secrets() -> dict:
    return {
        "vnc_password": "",
        "windows_password": "",
        "windows_wake": DEFAULT_WAKE,
        "windows_accounts": [],
        "default_account_id": "",
    }


def normalize_username(username) -> str:
    if not isinstance(username, str):
        raise ValueError("invalid_username")
    username = username.strip()
    if len(username) > 64 or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in username):
        raise ValueError("invalid_username")
    return username


def _sync_default_password(secrets_doc: dict) -> None:
    """Keep windows_password equal to the default account so older readers still work.

    A cleared default stays cleared. Sign-in asks which account to use.
    """
    accounts = secrets_doc.get("windows_accounts") or []
    default_id = secrets_doc.get("default_account_id") or ""
    if default_id and default_id not in {a.get("id") for a in accounts}:
        default_id = ""
        secrets_doc["default_account_id"] = ""
    password = ""
    for acc in accounts:
        if acc.get("id") == default_id:
            password = acc.get("password") or ""
            break
    secrets_doc["windows_password"] = password


def _encrypt_secrets(secrets_doc: dict) -> dict:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    _sync_default_password(secrets_doc)
    accounts = []
    for acc in secrets_doc.get("windows_accounts") or []:
        accounts.append({
            "id": acc["id"],
            "username": acc.get("username") or "",
            "password": acc.get("password") or "",
            "type_username": bool(acc.get("type_username")),
            "updated_at": acc.get("updated_at"),
        })
    payload = {
        "vnc_password": secrets_doc.get("vnc_password") or "",
        "windows_password": secrets_doc.get("windows_password") or "",
        "windows_wake": secrets_doc.get("windows_wake") or DEFAULT_WAKE,
        "windows_accounts": accounts,
        "default_account_id": secrets_doc.get("default_account_id") or "",
    }
    nonce = secrets.token_bytes(12)
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    ct = AESGCM(vnc_subkey()).encrypt(nonce, body, VNC_AAD)
    return {
        "v": 2,
        "id": VNC_ID,
        "alg": "AES-256-GCM",
        "kdf": "hkdf-sha256",
        "n": base64.b64encode(nonce).decode("ascii"),
        "c": base64.b64encode(ct).decode("ascii"),
        "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }


def _decrypt_raw(blob: dict) -> bytes:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    try:
        nonce = base64.b64decode(blob["n"], validate=True)
        ct = base64.b64decode(blob["c"], validate=True)
        if blob.get("alg") != "AES-256-GCM" or len(nonce) != 12 or blob.get("v") not in (1, 2):
            raise ValueError("bad envelope")
        return AESGCM(vnc_subkey()).decrypt(nonce, ct, VNC_AAD)
    except (InvalidTag, KeyError, TypeError, ValueError) as exc:
        raise CryptoError("vnc credential failed authentication") from exc


def _clean_account(item: dict, stamp: str | None) -> dict | None:
    if not isinstance(item, dict):
        return None
    acc_id = str(item.get("id") or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,40}", acc_id):
        return None
    username = str(item.get("username") or "")
    try:
        username = normalize_username(username)
    except ValueError:
        return None
    password = str(item.get("password") or "")
    if password:
        try:
            password = normalize_windows_password(password)
        except ValueError:
            return None
    updated = item.get("updated_at")
    if not isinstance(updated, str):
        updated = stamp
    return {
        "id": acc_id,
        "username": username,
        "password": password,
        "type_username": bool(item.get("type_username")),
        "updated_at": updated,
    }


def decrypt_secrets(blob: dict) -> dict:
    """v1 plaintext is the VNC password alone. v2 is a JSON document.

    A v2 file that only has windows_password (no accounts list) becomes one
    password-only account so older saves keep working.
    """
    try:
        text = _decrypt_raw(blob).decode("utf-8")
        if blob.get("v") == 1:
            doc = _empty_secrets()
            doc["vnc_password"] = normalize_password(text)
            return doc
        data = json.loads(text)
        if not isinstance(data, dict):
            raise ValueError("bad payload")
        vnc_pw = str(data.get("vnc_password") or "")
        win_pw = str(data.get("windows_password") or "")
        wake = str(data.get("windows_wake") or DEFAULT_WAKE)
        if wake not in WAKE_MODES:
            wake = DEFAULT_WAKE
        if vnc_pw:
            vnc_pw = normalize_password(vnc_pw)
        if win_pw:
            win_pw = normalize_windows_password(win_pw)
        stamp = blob.get("updated_at") if isinstance(blob.get("updated_at"), str) else None
        accounts = []
        raw_accounts = data.get("windows_accounts")
        if isinstance(raw_accounts, list):
            for item in raw_accounts:
                cleaned = _clean_account(item, stamp)
                if cleaned:
                    accounts.append(cleaned)
        if not accounts and win_pw:
            accounts.append({
                "id": "legacy",
                "username": "",
                "password": win_pw,
                "type_username": False,
                "updated_at": stamp,
            })
        default_id = str(data.get("default_account_id") or "")
        if default_id not in {a["id"] for a in accounts}:
            # Older single-password files had no account list. Keep that one account as the default.
            if accounts and not isinstance(raw_accounts, list):
                default_id = accounts[0]["id"]
            else:
                default_id = ""
        doc = {
            "vnc_password": vnc_pw,
            "windows_password": "",
            "windows_wake": wake,
            "windows_accounts": accounts,
            "default_account_id": default_id,
        }
        _sync_default_password(doc)
        return doc
    except (CryptoError, ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        if isinstance(exc, CryptoError):
            raise
        raise CryptoError("vnc credential failed authentication") from exc


def encrypt_password(password: str) -> dict:
    return _encrypt_secrets({
        "vnc_password": normalize_password(password),
        "windows_password": "",
        "windows_wake": DEFAULT_WAKE,
    })


def decrypt_password(blob: dict) -> str:
    return decrypt_secrets(blob)["vnc_password"]


def _atomic_write(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        path.parent.chmod(0o700)
    except OSError:
        pass
    tmp = path.with_name(path.name + ".tmp." + secrets.token_hex(4))
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2)
            fh.write("\n")
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _read_blob() -> dict | None:
    path = cred_path()
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None


def _public_account(acc: dict, default_id: str) -> dict:
    return {
        "id": acc.get("id"),
        "username": acc.get("username") or "",
        "password_configured": bool(acc.get("password")),
        "type_username": bool(acc.get("type_username")),
        "is_default": acc.get("id") == default_id,
        "updated_at": acc.get("updated_at") if isinstance(acc.get("updated_at"), str) else None,
    }


def _public_status(secrets_doc: dict | None, updated_at) -> dict:
    doc = secrets_doc or _empty_secrets()
    vnc_on = bool(doc.get("vnc_password"))
    wake = doc.get("windows_wake") if doc.get("windows_wake") in WAKE_MODES else DEFAULT_WAKE
    accounts = [_public_account(a, doc.get("default_account_id") or "")
                for a in (doc.get("windows_accounts") or [])]
    win_on = any(a["password_configured"] for a in accounts)
    return {
        "id": VNC_ID,
        "title": "nullwin1 VNC",
        # `configured` stays "VNC password is saved" so older clients keep working.
        "configured": vnc_on,
        "vnc_password_configured": vnc_on,
        "windows_password_configured": win_on,
        "windows_wake": wake,
        "default_account_id": doc.get("default_account_id") or "",
        "windows_accounts": accounts,
        "updated_at": updated_at if isinstance(updated_at, str) else None,
    }


def _load_secrets() -> tuple[dict, str | None]:
    blob = _read_blob()
    if not blob or blob.get("v") not in (1, 2) or not blob.get("n") or not blob.get("c"):
        return _empty_secrets(), None
    updated = blob.get("updated_at")
    return decrypt_secrets(blob), updated if isinstance(updated, str) else None


def status() -> dict:
    """Booleans and wake mode only. Never a password or the ciphertext."""
    secrets_doc, updated = _load_secrets()
    return _public_status(secrets_doc, updated)


def _write_secrets(secrets_doc: dict) -> dict:
    _sync_default_password(secrets_doc)
    accounts = secrets_doc.get("windows_accounts") or []
    if not secrets_doc.get("vnc_password") and not accounts:
        try:
            cred_path().unlink()
        except FileNotFoundError:
            pass
        audit("credentials_cleared")
        return _public_status(None, None)
    blob = _encrypt_secrets(secrets_doc)
    _atomic_write(cred_path(), blob)
    audit("credentials_saved", wake=secrets_doc.get("windows_wake") or DEFAULT_WAKE,
          vnc=bool(secrets_doc.get("vnc_password")), windows=len(accounts))
    return _public_status(secrets_doc, blob["updated_at"])


def _upsert_default_password(secrets_doc: dict, password: str) -> None:
    """Older clients send windows_password. Update the default account, or create one."""
    password = normalize_windows_password(password)
    accounts = secrets_doc.setdefault("windows_accounts", [])
    default_id = secrets_doc.get("default_account_id") or ""
    target = next((a for a in accounts if a.get("id") == default_id), None)
    if target is None and accounts:
        target = accounts[0]
    if target is None:
        target = {
            "id": "legacy",
            "username": "",
            "password": password,
            "type_username": False,
            "updated_at": _now(),
        }
        accounts.append(target)
        secrets_doc["default_account_id"] = target["id"]
    else:
        target["password"] = password
        target["updated_at"] = _now()
        secrets_doc["default_account_id"] = target["id"]


def _present(body: dict, key: str) -> str | None:
    if key not in body:
        return None
    value = body.get(key)
    if value is None or value == "":
        return None
    if not isinstance(value, str):
        raise ValueError("invalid_password" if "windows" not in key else "invalid_windows_password")
    return value


def apply_update(body: dict) -> dict:
    """Blank password fields keep the saved value. Clear flags remove just that field."""
    if not isinstance(body, dict):
        raise ValueError("invalid_password")
    current, _updated = _load_secrets()
    clear_vnc = bool(body.get("clear_vnc_password"))
    clear_win = bool(body.get("clear_windows_password"))
    vnc_in = _present(body, "vnc_password")
    if vnc_in is None:
        vnc_in = _present(body, "password")
    win_in = _present(body, "windows_password")
    if vnc_in is not None:
        current["vnc_password"] = normalize_password(vnc_in)
    if isinstance(body.get("remove_account_id"), str) and body.get("remove_account_id"):
        rid = body["remove_account_id"]
        current["windows_accounts"] = [a for a in current["windows_accounts"] if a["id"] != rid]
    if body.get("clear_default_account"):
        current["default_account_id"] = ""
    elif isinstance(body.get("default_account_id"), str) and body.get("default_account_id"):
        want = body["default_account_id"]
        if any(a["id"] == want for a in current["windows_accounts"]):
            current["default_account_id"] = want
        else:
            raise ValueError("no_account")
    if isinstance(body.get("account"), dict):
        _apply_account(current, body["account"])
    if win_in is not None:
        _upsert_default_password(current, win_in)
    if clear_vnc:
        current["vnc_password"] = ""
    if clear_win:
        current["windows_accounts"] = []
        current["default_account_id"] = ""
    if body.get("windows_wake") not in (None, ""):
        current["windows_wake"] = normalize_wake(body.get("windows_wake"))
    _sync_default_password(current)
    return _write_secrets(current)


def _apply_account(secrets_doc: dict, spec: dict) -> None:
    accounts = secrets_doc.setdefault("windows_accounts", [])
    acc_id = str(spec.get("id") or "").strip()
    existing = next((a for a in accounts if a["id"] == acc_id), None) if acc_id else None
    if existing:
        if "username" in spec:
            existing["username"] = normalize_username(spec.get("username") if isinstance(spec.get("username"), str) else "")
        if "type_username" in spec:
            existing["type_username"] = bool(spec.get("type_username"))
        if existing["type_username"] and not existing["username"]:
            raise ValueError("invalid_username")
        password = spec.get("password")
        if isinstance(password, str) and password != "":
            existing["password"] = normalize_windows_password(password)
        existing["updated_at"] = _now()
        if spec.get("make_default"):
            secrets_doc["default_account_id"] = existing["id"]
        return
    username = normalize_username(spec.get("username") if isinstance(spec.get("username"), str) else "")
    type_username = bool(spec.get("type_username"))
    if type_username and not username:
        raise ValueError("invalid_username")
    password = spec.get("password")
    if not isinstance(password, str) or password == "":
        raise ValueError("invalid_windows_password")
    if len(accounts) >= MAX_WINDOWS_ACCOUNTS:
        raise ValueError("too_many_accounts")
    new_id = secrets.token_hex(8)
    accounts.append({
        "id": new_id,
        "username": username,
        "password": normalize_windows_password(password),
        "type_username": type_username,
        "updated_at": _now(),
    })
    if spec.get("make_default") or (len(accounts) == 1 and not secrets_doc.get("default_account_id")):
        secrets_doc["default_account_id"] = new_id


def save_password(password: str) -> dict:
    return apply_update({"vnc_password": password})


def clear_password() -> dict:
    try:
        cred_path().unlink()
    except FileNotFoundError:
        pass
    audit("password_cleared")
    return _public_status(None, None)


def load_password() -> bytes:
    secrets_doc, _updated = _load_secrets()
    if not secrets_doc.get("vnc_password"):
        raise PasswordMissing()
    return secrets_doc["vnc_password"].encode("latin-1")


def resolve_windows_account(secrets_doc: dict, account_id: str = "") -> dict:
    accounts = secrets_doc.get("windows_accounts") or []
    chosen = None
    if account_id:
        chosen = next((a for a in accounts if a.get("id") == account_id), None)
        if chosen is None:
            raise NoAccount("no_account")
    else:
        default_id = secrets_doc.get("default_account_id") or ""
        chosen = next((a for a in accounts if a.get("id") == default_id), None)
        if chosen is None and len(accounts) == 1:
            chosen = accounts[0]
        elif chosen is None and len(accounts) > 1:
            raise ChooseAccount([
                {"id": a.get("id"), "username": a.get("username") or ""}
                for a in accounts
            ])
    if chosen is None or not chosen.get("password"):
        raise PasswordMissing()
    return chosen


def load_windows_login(account_id: str = "") -> dict:
    secrets_doc, _updated = _load_secrets()
    account = resolve_windows_account(secrets_doc, account_id)
    return {
        "password": account["password"],
        "wake": secrets_doc.get("windows_wake") or DEFAULT_WAKE,
        "username": account.get("username") or "",
        "type_username": bool(account.get("type_username")),
        "id": account.get("id") or "",
    }


def key_event(down: bool, keysym: int) -> bytes:
    """RFB KeyEvent, message type 4. Eight bytes, never split."""
    return bytes((4, 1 if down else 0, 0, 0)) + int(keysym).to_bytes(4, "big")


def _pause_last(frames: list[bytes], pause: float) -> list[tuple[bytes, float]]:
    if not frames:
        return []
    out = [(frame, 0.0) for frame in frames[:-1]]
    out.append((frames[-1], pause))
    return out


def _char_frames(ch: str) -> list[bytes]:
    """One printable character as its own keysym. No manual Shift.

    UltraVNC passes the keysym to VkKeyScan and presses Shift itself when the
    character needs it. If Shift is already down and the keysym is the
    unshifted key, UltraVNC releases Shift and types the unshifted character.
    """
    code = ord(ch)
    if code <= 0xFF:
        keysym = code
    else:
        keysym = 0x01000000 | code
    return [key_event(True, keysym), key_event(False, keysym)]


def _type_text(text: str) -> list[tuple[bytes, float]]:
    planned: list[tuple[bytes, float]] = []
    for ch in text:
        planned.extend(_pause_last(_char_frames(ch), KEY_PAUSE))
    return planned


def plan_windows_login(password: str, wake: str, username: str = "",
                       type_username: bool = False) -> list[tuple[bytes, float]]:
    """KeyEvent frames and the pause after each one. Password is not logged."""
    wake = normalize_wake(wake)
    password = normalize_windows_password(password)
    planned: list[tuple[bytes, float]] = []
    if wake == "ctrl_alt_del":
        chord = [
            key_event(True, XK_CONTROL_L),
            key_event(True, XK_ALT_L),
            key_event(True, XK_DELETE),
            key_event(False, XK_DELETE),
            key_event(False, XK_ALT_L),
            key_event(False, XK_CONTROL_L),
        ]
        planned.extend(_pause_last(chord, WAKE_PAUSE["ctrl_alt_del"]))
    elif wake == "space":
        planned.extend(_pause_last(
            [key_event(True, XK_SPACE), key_event(False, XK_SPACE)],
            WAKE_PAUSE["space"],
        ))
    if type_username:
        typed_name = normalize_username(username)
        if not typed_name:
            raise ValueError("invalid_username")
        planned.extend(_type_text(typed_name))
        planned.extend(_pause_last(
            [key_event(True, XK_TAB), key_event(False, XK_TAB)],
            KEY_PAUSE,
        ))
    planned.extend(_type_text(password))
    planned.extend(_pause_last(
        [key_event(True, XK_RETURN), key_event(False, XK_RETURN)],
        0.0,
    ))
    return planned


class LiveVnc:
    def __init__(self, conn_id: str, owner_id: str, upstream: socket.socket, lock: threading.Lock,
                 client: socket.socket | None = None):
        self.conn_id = conn_id
        self.owner_id = owner_id
        self.upstream = upstream
        self.lock = lock
        self.client = client
        self.closed = False

    def shutdown(self) -> None:
        """End both sides now. Takes no send lock, so a stalled peer cannot delay it."""
        self.closed = True
        for sock in (self.upstream, self.client):
            if sock is not None:
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass


def register_live(conn_id: str, owner_id: str, upstream: socket.socket, lock: threading.Lock,
                  client: socket.socket | None = None) -> LiveVnc | None:
    if not owner_id:
        return None
    live = LiveVnc(conn_id, owner_id, upstream, lock, client)
    with _live_guard:
        _open.add(live)
        if conn_id:
            _live[conn_id] = live
    return live


def close_live(owner_id: str | None = None) -> int:
    """Close the open connections of one owner session, or all of them."""
    with _live_guard:
        targets = [live for live in _open if owner_id is None or live.owner_id == owner_id]
    for live in targets:
        live.shutdown()
    return len(targets)


def unregister_live(conn_id: str, live: LiveVnc | None) -> None:
    if live is None:
        return
    live.closed = True
    with _live_guard:
        _open.discard(live)
        if _live.get(conn_id) is live:
            _live.pop(conn_id, None)


def normalize_windows_user(name: str) -> str:
    """DOMAIN\\user, .\\user, user@domain, and user compare as the same account."""
    name = str(name or "").strip()
    if not name:
        return ""
    if "\\" in name:
        name = name.rsplit("\\", 1)[-1]
    if "@" in name:
        name = name.split("@", 1)[0]
    return name.casefold()


_detector = None


def set_detector(fn) -> None:
    """Test hook. Production uses SSH when the key and user are configured."""
    global _detector
    _detector = fn


# Read the physical console session with WTS. A standard user can call these
# APIs, but Windows returns access denied for another user's session unless
# that account has Query Information on the Console connection. Any failure
# is printed as status=error. An empty username is reported only after the
# console session was queried successfully and had no user.
# Sent on SSH stdin. The remote command line stays short: Windows rejects a
# long `powershell -EncodedCommand` with "The command line is too long."
# `-Command -` reads stdin one line at a time, so a multiline script never
# runs. This launcher reads the whole script, including when SSH allocates
# no TTY. No `$` in the command, so a PowerShell default shell will not expand it.
DETECT_REMOTE_COMMAND = (
    'powershell -NoProfile -NonInteractive -Command '
    '"Invoke-Expression ([Console]::In.ReadToEnd())"'
)

_DETECT_PS = r"""
$ErrorActionPreference = 'Stop'
function Fail([string]$reason) {
  Write-Output 'status=error'
  Write-Output ('reason=' + $reason)
  exit 2
}
try {
  Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class NullinkWts {
  [DllImport("kernel32.dll")]
  public static extern uint WTSGetActiveConsoleSessionId();
  [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
  public static extern bool WTSQuerySessionInformation(IntPtr server, uint sessionId, int infoClass, out IntPtr buffer, out uint bytes);
  [DllImport("wtsapi32.dll")]
  public static extern void WTSFreeMemory(IntPtr buffer);
  static IntPtr Query(uint sessionId, int infoClass, out uint bytes) {
    IntPtr buffer;
    if (!WTSQuerySessionInformation(IntPtr.Zero, sessionId, infoClass, out buffer, out bytes)) {
      throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
    }
    return buffer;
  }
  public static string QueryString(uint sessionId, int infoClass) {
    uint bytes;
    IntPtr buffer = Query(sessionId, infoClass, out bytes);
    try {
      if (buffer == IntPtr.Zero || bytes <= 2) return "";
      return Marshal.PtrToStringUni(buffer) ?? "";
    } finally { WTSFreeMemory(buffer); }
  }
  public static int QueryInt(uint sessionId, int infoClass) {
    uint bytes;
    IntPtr buffer = Query(sessionId, infoClass, out bytes);
    try { return Marshal.ReadInt32(buffer); }
    finally { WTSFreeMemory(buffer); }
  }
  public static int QuerySessionFlags(uint sessionId) {
    uint bytes;
    IntPtr buffer = Query(sessionId, 25, out bytes);
    try {
      if (Marshal.ReadInt32(buffer) != 1) throw new InvalidOperationException("session flags");
      // WTSINFOEXW: Level at 0, LEVEL1 union at 8, SessionFlags at 16.
      return Marshal.ReadInt32(buffer, 16);
    } finally { WTSFreeMemory(buffer); }
  }
}
"@
} catch {
  Fail 'wts_unavailable'
}
$sid = [NullinkWts]::WTSGetActiveConsoleSessionId()
if ($sid -eq [uint32]::MaxValue) { Fail 'no_console_session' }
try {
  $user = [NullinkWts]::QueryString($sid, 5)
  $domain = [NullinkWts]::QueryString($sid, 7)
  $state = [NullinkWts]::QueryInt($sid, 8)
  $flags = [NullinkWts]::QuerySessionFlags($sid)
} catch {
  Fail 'console_query_denied'
}
if ($state -ne 0 -and $state -ne 1) { Fail 'console_not_active' }
$last = ''
$hide = 0
try {
  $lu = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\LogonUI'
  $last = [string]$lu.LastLoggedOnUser
} catch {
  Fail 'last_user_unreadable'
}
try {
  $pol = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
  if ($null -ne $pol.dontdisplaylastusername) { $hide = [int]$pol.dontdisplaylastusername }
} catch {
  Fail 'policy_unreadable'
}
$console = ''
if ($user) {
  if ($domain) { $console = $domain + '\' + $user } else { $console = $user }
}
if (-not $user) {
  Write-Output 'status=ok'
  Write-Output 'signed_out=1'
  Write-Output 'session_lock=signed_out'
  Write-Output 'console_user='
  Write-Output ('connect_state=' + $state)
  Write-Output ('last_user=' + $last)
  Write-Output ('hide_last=' + $hide)
  exit 0
}
$lock = 'unknown'
if ($flags -eq 0) { $lock = 'locked' }
elseif ($flags -eq 1) { $lock = 'unlocked' }
if ($lock -eq 'unknown') { Fail 'lock_state_unknown' }
Write-Output 'status=ok'
Write-Output 'signed_out=0'
Write-Output ('session_lock=' + $lock)
Write-Output ('console_user=' + $console)
Write-Output ('connect_state=' + $state)
Write-Output ('last_user=' + $last)
Write-Output ('hide_last=' + $hide)
"""

# `powershell -Command -` can continue after an error and still exit 0.
# Wrap the query so a crash still prints status=error and a non-zero exit.
_DETECT_PS = (
    "try {\n"
    + _DETECT_PS
    + "\n} catch {\n"
    + "  Write-Output 'status=error'\n"
    + "  Write-Output 'reason=detect_script_failed'\n"
    + "  exit 2\n"
    + "}\n"
)


def parse_detect_output(text: str) -> dict:
    """Accept only a complete successful console query. Anything else is not ok."""
    fields = {}
    for line in str(text or "").splitlines():
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        fields[key.strip()] = value.strip()
    if fields.get("status") == "error":
        reason = fields.get("reason") or "unreadable"
        return {"ok": False, "reason": reason}
    if fields.get("status") != "ok":
        return {"ok": False, "reason": "unreadable"}
    lock = fields.get("session_lock") or ""
    signed_out = fields.get("signed_out") == "1"
    console = fields.get("console_user") or ""
    if lock not in ("locked", "unlocked", "signed_out"):
        return {"ok": False, "reason": "unreadable"}
    if signed_out:
        if lock != "signed_out" or console:
            return {"ok": False, "reason": "unreadable"}
    elif lock == "signed_out" or not console:
        return {"ok": False, "reason": "console_user_unknown"}
    if "last_user" not in fields or "hide_last" not in fields:
        return {"ok": False, "reason": "unreadable"}
    return {
        "ok": True,
        "console_user": console,
        "signed_out": signed_out,
        "session_lock": lock,
        "last_user": fields.get("last_user") or "",
        "hide_last": fields.get("hide_last") == "1",
    }


def ssh_detect() -> dict:
    """Ask nullwin1 who owns the console. Fail closed when SSH is not configured."""
    import subprocess
    user = os.environ.get("NULLINK_VNC_NULLWIN1_SSH_USER", "").strip()
    key = os.environ.get("NULLINK_VNC_NULLWIN1_SSH_KEY", "").strip()
    if not user or not key or not os.path.isfile(key):
        return {"ok": False, "reason": "unconfigured"}
    host = nullwin1_target()[0]
    port = os.environ.get("NULLINK_VNC_NULLWIN1_SSH_PORT", "22").strip() or "22"
    if not port.isdigit():
        return {"ok": False, "reason": "unconfigured"}
    cmd = detect_ssh_argv(user, host, port, key)
    try:
        # Script goes on stdin. The launcher needs no TTY (PermitTTY no).
        proc = subprocess.run(
            cmd, input=_DETECT_PS, capture_output=True, text=True, timeout=20, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return {"ok": False, "reason": "unreachable"}
    parsed = parse_detect_output(proc.stdout)
    if parsed.get("ok") and proc.returncode == 0:
        return parsed
    if not parsed.get("ok") and parsed.get("reason") not in (None, "unreadable"):
        return parsed
    return {"ok": False, "reason": classify_detect_failure(proc.returncode, proc.stdout, proc.stderr)}


def detect_ssh_argv(user: str, host: str, port: str, key: str) -> list[str]:
    """SSH argv. The remote command is only the short PowerShell launcher."""
    return [
        "ssh", "-i", key, "-p", port,
        "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=8",
        "-o", "StrictHostKeyChecking=yes",
        "-T",
        f"{user}@{host}",
        DETECT_REMOTE_COMMAND,
    ]


def classify_detect_failure(returncode: int, stdout: str, stderr: str) -> str:
    """Separate a broken remote launcher from an SSH transport failure."""
    blob = f"{stdout or ''}\n{stderr or ''}".lower()
    launch_failed = (
        "command line is too long",
        "is not recognized as an internal or external command",
        "is not recognized as the name of a cmdlet",
        "powershell : the term",
        "cannot find the file",
    )
    if any(marker in blob for marker in launch_failed):
        return "detect_script_failed"
    # OpenSSH uses 255 for its own connection and authentication failures.
    if returncode == 255:
        return "unreachable"
    if returncode != 0 or (stderr or "").strip():
        return "detect_script_failed"
    return "unreadable"


def detect_console() -> dict:
    if _detector is not None:
        snap = _detector()
        return snap if isinstance(snap, dict) else {"ok": False, "reason": "unreadable"}
    return ssh_detect()


def decide_signin(account_username: str, snap: dict) -> dict:
    """Return action password|select, or refuse. Never includes a password."""
    want = normalize_windows_user(account_username)
    if not want:
        return {"action": "refuse", "message": "Account has no username — not sending password"}
    if not snap or not snap.get("ok"):
        reason = (snap or {}).get("reason") or ""
        if reason == "unconfigured":
            return {"action": "refuse",
                    "message": "Windows user check is not configured — not sending password"}
        if reason == "console_query_denied":
            return {"action": "refuse",
                    "message": "Couldn't read the console session — not sending password"}
        if reason == "lock_state_unknown":
            return {"action": "refuse",
                    "message": "Couldn't confirm whether the session is locked — not sending password"}
        if reason == "detect_script_failed":
            return {"action": "refuse",
                    "message": "Windows user check could not run — not sending password"}
        return {"action": "refuse", "message": "Couldn't confirm user — not sending password"}
    console = normalize_windows_user(snap.get("console_user") or "")
    last = normalize_windows_user(snap.get("last_user") or "")
    hide_last = bool(snap.get("hide_last"))
    lock = snap.get("session_lock") or ""
    signed_out = bool(snap.get("signed_out"))
    # An empty username is signed-out only when the console query said so.
    # LogonUI running is not proof of a lock screen.
    if signed_out:
        if lock != "signed_out" or console:
            return {"action": "refuse", "message": "Couldn't confirm user — not sending password"}
        if hide_last or not last:
            return {"action": "select"}
        if last == want:
            return {"action": "password"}
        shown = last
        return {"action": "refuse",
                "message": f"Sign-in screen is {shown}, not {want} — not sending password"}
    if lock not in ("locked", "unlocked") or not console:
        return {"action": "refuse", "message": "Couldn't confirm user — not sending password"}
    if console != want:
        return {"action": "refuse",
                "message": f"Signed-in user is {console}, not {want} — not sending password"}
    if lock == "unlocked":
        return {"action": "refuse",
                "message": f"{want} is signed in and the desktop is unlocked — not sending password"}
    return {"action": "password"}


def plan_wake(wake: str) -> list[tuple[bytes, float]]:
    wake = normalize_wake(wake)
    if wake == "ctrl_alt_del":
        chord = [
            key_event(True, XK_CONTROL_L), key_event(True, XK_ALT_L), key_event(True, XK_DELETE),
            key_event(False, XK_DELETE), key_event(False, XK_ALT_L), key_event(False, XK_CONTROL_L),
        ]
        return _pause_last(chord, WAKE_PAUSE["ctrl_alt_del"])
    if wake == "space":
        return _pause_last([key_event(True, XK_SPACE), key_event(False, XK_SPACE)], WAKE_PAUSE["space"])
    return []


def plan_password_entry(password: str, username: str = "", select_user: bool = False) -> list[tuple[bytes, float]]:
    password = normalize_windows_password(password)
    planned: list[tuple[bytes, float]] = []
    if select_user:
        typed = normalize_username(username)
        if not typed:
            raise ValueError("invalid_username")
        planned.extend(_type_text(typed))
        planned.extend(_pause_last([key_event(True, XK_TAB), key_event(False, XK_TAB)], KEY_PAUSE))
    planned.extend(_type_text(password))
    planned.extend(_pause_last([key_event(True, XK_RETURN), key_event(False, XK_RETURN)], 0.0))
    return planned


def _send_plan(live: LiveVnc, planned: list[tuple[bytes, float]], sleeper) -> None:
    try:
        with live.lock:
            if live.closed:
                raise LookupError("no_connection")
            for frame, pause in planned:
                live.upstream.sendall(frame)
                if pause:
                    sleeper(pause)
    except OSError as exc:
        raise ConnectionError("vnc closed") from exc


def _attempt_path() -> Path:
    return _server().DATA / "vnc" / "nullwin1-attempts.json"


def reset_signin_attempts() -> None:
    """Test helper. Production only expires attempts by time."""
    path = _attempt_path()
    try:
        path.unlink()
    except FileNotFoundError:
        pass
    with _signin_guard:
        _signin_inflight.clear()


def _load_attempts() -> dict:
    path = _attempt_path()
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def _recent_attempts(account_id: str, now: float) -> list[float]:
    raw = _load_attempts().get(account_id) or []
    recent = []
    if isinstance(raw, list):
        for item in raw:
            try:
                stamp = float(item)
            except (TypeError, ValueError):
                continue
            if now - stamp < SIGNIN_ATTEMPT_WINDOW:
                recent.append(stamp)
    return recent


def reserve_signin_attempt(account_id: str, now: float | None = None) -> None:
    """Record one password attempt. A fourth try inside 15 minutes is refused."""
    now = time.time() if now is None else now
    with _signin_guard:
        recent = _recent_attempts(account_id, now)
        if len(recent) >= SIGNIN_ATTEMPT_LIMIT:
            raise SignInRefused(
                "Too many sign-in attempts — wait 15 minutes before trying again")
        data = _load_attempts()
        data[account_id] = recent + [now]
        path = _attempt_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_text(json.dumps(data), encoding="utf-8")
        os.replace(tmp, path)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


def windows_login(conn_id: str, owner_id: str, account_id: str = "", sleeper=time.sleep) -> None:
    """Wake, confirm the console user, then type only what that screen should receive.

    One call types at most once. There is no automatic retry.
    """
    login = load_windows_login(account_id)
    with _live_guard:
        live = _live.get(conn_id)
        if not live or live.closed or live.owner_id != owner_id:
            raise LookupError("no_connection")
    account_key = login["id"] or login["username"]
    with _signin_guard:
        if account_key in _signin_inflight:
            raise SignInRefused("Sign-in already in progress — not sending password")
        if len(_recent_attempts(account_key, time.time())) >= SIGNIN_ATTEMPT_LIMIT:
            raise SignInRefused(
                "Too many sign-in attempts — wait 15 minutes before trying again")
        _signin_inflight.add(account_key)
    try:
        decision = decide_signin(login["username"], detect_console())
        if decision["action"] == "refuse":
            audit("windows_login_refused", account=login["id"], user=login["username"])
            raise SignInRefused(decision["message"])
        _send_plan(live, plan_wake(login["wake"]), sleeper)
        settle = WAKE_SETTLE.get(login["wake"], 0.0)
        if settle:
            sleeper(settle)
        again = decide_signin(login["username"], detect_console())
        if again["action"] != decision["action"]:
            audit("windows_login_refused", account=login["id"], user=login["username"])
            raise SignInRefused(again.get("message") or "Couldn't confirm user — not sending password")
        reserve_signin_attempt(account_key)
        select_user = again["action"] == "select"
        _send_plan(live, plan_password_entry(login["password"], login["username"], select_user), sleeper)
        audit("windows_login_sent", wake=login["wake"], account=login["id"], user=login["username"],
              mode=again["action"])
    finally:
        with _signin_guard:
            _signin_inflight.discard(account_key)


def ws_accept(key: str) -> str:
    digest = hashlib.sha1((key.strip() + _WS_GUID).encode("ascii")).digest()
    return base64.b64encode(digest).decode("ascii")


def _read_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("eof")
        buf += chunk
    return bytes(buf)


def upstream_vnc_auth(sock: socket.socket, password: bytes) -> None:
    """Negotiate RFB 003.008 with UltraVNC and complete security type 2."""
    version = _read_exact(sock, 12)
    if version != RFB_VERSION:
        raise VncProtocolError("unexpected rfb version")
    sock.sendall(RFB_VERSION)
    count = _read_exact(sock, 1)[0]
    if count == 0:
        raise VncProtocolError("no security types")
    if count > 32:
        raise VncProtocolError("too many security types")
    types = list(_read_exact(sock, count))
    chosen = pick_security_type(types)
    if chosen is None:
        raise VncProtocolError("security type 2 not offered")
    sock.sendall(bytes((chosen,)))
    challenge = _read_exact(sock, 16)
    sock.sendall(vnc_des_response(password, challenge))
    result = _read_exact(sock, 4)
    if result != b"\x00\x00\x00\x00":
        raise VncAuthFailed("vnc auth failed")


def _drain_rfile(rfile, sock: socket.socket) -> bytes:
    """Bytes the HTTP stack already pulled off the socket, without blocking."""
    sock.settimeout(0)
    chunks: list[bytes] = []
    try:
        while True:
            try:
                chunk = rfile.read1(65536)
            except (BlockingIOError, TimeoutError, OSError):
                break
            if not chunk:
                break
            chunks.append(chunk)
    finally:
        sock.settimeout(None)
    return b"".join(chunks)


class WebSocket:
    def __init__(self, sock: socket.socket, initial: bytes = b""):
        self.sock = sock
        self._buf = bytearray(initial)  # raw frame bytes still on the socket
        self._app = bytearray()  # decoded payload not yet consumed
        self._lock = threading.Lock()
        self.closed = False

    def _fill(self, n: int) -> None:
        while len(self._buf) < n:
            data = self.sock.recv(max(4096, n - len(self._buf)))
            if not data:
                raise ConnectionError("websocket closed")
            self._buf += data

    def _take(self, n: int) -> bytes:
        self._fill(n)
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def read_data(self) -> bytes | None:
        """Next binary/text payload. Answers ping. None means the peer closed."""
        fragments = bytearray()
        started = False
        while True:
            hdr = self._take(2)
            b0, b1 = hdr[0], hdr[1]
            opcode = b0 & 0x0F
            fin = (b0 & 0x80) != 0
            length = b1 & 0x7F
            if length == 126:
                length = int.from_bytes(self._take(2), "big")
            elif length == 127:
                length = int.from_bytes(self._take(8), "big")
            if length > _MAX_FRAME or len(fragments) + length > _MAX_FRAME:
                raise VncProtocolError("frame too large")
            # Browser frames are masked. Unmasked client data is not a valid session.
            if not (b1 & 0x80):
                raise VncProtocolError("unmasked client frame")
            mask = self._take(4)
            payload = self._take(length) if length else b""
            if mask:
                payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
            if opcode == 0x8:
                self.close()
                return None
            if opcode == 0x9:
                self._send(0xA, payload)
                continue
            if opcode == 0xA:
                continue
            if opcode in (0x1, 0x2):
                fragments = bytearray(payload)
                started = True
            elif opcode == 0x0 and started:
                fragments += payload
            else:
                continue
            if fin and started:
                return bytes(fragments)

    def _send(self, opcode: int, payload: bytes) -> None:
        b0 = 0x80 | (opcode & 0x0F)
        n = len(payload)
        if n < 126:
            frame = bytes((b0, n)) + payload
        elif n < 65536:
            frame = bytes((b0, 126)) + n.to_bytes(2, "big") + payload
        else:
            frame = bytes((b0, 127)) + n.to_bytes(8, "big") + payload
        with self._lock:
            self.sock.sendall(frame)

    def send_binary(self, payload: bytes) -> None:
        self._send(0x2, payload)

    def send_ping(self) -> None:
        self._send(0x9, b"")

    def recv_exact(self, n: int) -> bytes:
        while len(self._app) < n:
            chunk = self.read_data()
            if chunk is None:
                raise ConnectionError("websocket closed")
            if chunk:
                self._app += chunk
        out = bytes(self._app[:n])
        del self._app[:n]
        return out

    def take_pending(self) -> bytes:
        """Decoded bytes already pulled off the socket but not yet consumed."""
        if not self._app:
            return b""
        out = bytes(self._app)
        self._app.clear()
        return out

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        try:
            self._send(0x8, b"")
        except OSError:
            pass
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass


def _fail_result(ws: WebSocket, reason: str) -> None:
    msg = reason.encode("utf-8")[:180]
    ws.send_binary(b"\x00\x00\x00\x01" + len(msg).to_bytes(4, "big") + msg)


def _public_reason(exc: Exception) -> str:
    if isinstance(exc, VncAuthFailed):
        return "VNC authentication failed"
    if isinstance(exc, VncProtocolError):
        return "VNC handshake failed"
    if isinstance(exc, OSError):
        return "VNC host unreachable"
    return "VNC sign-in failed"


def _bridge(ws: WebSocket, upstream: socket.socket, lock: threading.Lock) -> None:
    stop = threading.Event()
    pending = ws.take_pending()
    if pending:
        with lock:
            upstream.sendall(pending)

    def client_to_server() -> None:
        try:
            while not stop.is_set():
                data = ws.read_data()
                if data is None:
                    break
                if data:
                    # Whole browser RFB messages only; KeyEvent injection uses the same lock.
                    with lock:
                        upstream.sendall(data)
        except Exception:
            pass
        finally:
            stop.set()
            try:
                upstream.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    thread = threading.Thread(target=client_to_server, name="vnc-c2s", daemon=True)
    thread.start()
    try:
        while not stop.is_set():
            readable, _, _ = select.select([upstream], [], [], 30)
            if stop.is_set():
                break
            if not readable:
                try:
                    ws.send_ping()
                except OSError:
                    break
                continue
            try:
                data = upstream.recv(65536)
            except OSError:
                break
            if not data:
                break
            ws.send_binary(data)
    finally:
        stop.set()
        try:
            upstream.close()
        except OSError:
            pass
        thread.join(timeout=2)


def _session_ok(session_valid) -> bool:
    try:
        return bool(session_valid())
    except Exception:
        return False


def _watch_session(live: LiveVnc, session_valid, done: threading.Event) -> None:
    """Close the connection once its session is gone, however busy the relay is."""
    while not done.wait(SESSION_CHECK_SEC):
        if not _session_ok(session_valid):
            audit("session_ended")
            live.shutdown()
            return


def proxy_session(sock: socket.socket, rfile, password: bytes,
                  conn_id: str = "", owner_id: str = "", *, session_valid) -> None:
    """After the HTTP 101, offer None to the browser and type 2 to UltraVNC.

    session_valid() is polled while the connection is open and must not extend the session."""
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except OSError:
        pass
    initial = _drain_rfile(rfile, sock)
    ws = WebSocket(sock, initial)
    upstream: socket.socket | None = None
    live: LiveVnc | None = None
    lock = threading.Lock()
    done = threading.Event()
    try:
        sock.settimeout(20)
        ws.send_binary(RFB_VERSION)
        client_version = ws.recv_exact(12)
        if not client_version.startswith(b"RFB ") or not client_version.endswith(b"\n"):
            raise VncProtocolError("bad client version")
        # One security type: None. The browser never sees type 2 or the password.
        ws.send_binary(bytes((1, 1)))
        chosen = ws.recv_exact(1)
        if chosen != b"\x01":
            raise VncProtocolError("client rejected none")
        host, port = nullwin1_target()
        upstream = socket.create_connection((host, port), timeout=8)
        upstream.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        upstream.settimeout(8)
        try:
            upstream_vnc_auth(upstream, password)
        except Exception as exc:
            audit("auth_fail", reason=type(exc).__name__)
            try:
                _fail_result(ws, _public_reason(exc))
            except Exception:
                pass
            return
        live = register_live(conn_id, owner_id, upstream, lock, sock)
        # Checked after registering: a revoke during the handshake is caught here or by close_live.
        if live is None or not _session_ok(session_valid):
            audit("session_ended")
            return
        sock.settimeout(None)
        upstream.settimeout(None)
        threading.Thread(target=_watch_session, args=(live, session_valid, done),
                         name="vnc-session", daemon=True).start()
        ws.send_binary(b"\x00\x00\x00\x00")
        audit("connect_ok")
        _bridge(ws, upstream, lock)
        upstream = None
    except Exception as exc:
        audit("proxy_end", reason=type(exc).__name__)
    finally:
        done.set()
        unregister_live(conn_id, live)
        if upstream is not None:
            try:
                upstream.close()
            except OSError:
                pass
        ws.close()
