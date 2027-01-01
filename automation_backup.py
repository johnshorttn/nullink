"""Owner-scoped ChatGPT automation backup tools.

Only the OAuth gateway's chatgpt.com client (Nullink session ``chatgpt``) may
list or call these tools. Static messaging bearers, finance callers, other
OAuth clients, and the master admin token do not see them.

Backups are immutable AES-256-GCM files. The key lives in a 0600 file owned by
the service user. A missing or unusable key fails these tools closed and does
not affect the rest of the gateway. Audit records never include payload text.

Environment:
    AUTOMATION_BACKUP_DIR       Storage root (default /opt/nullink/data/automation_backups)
    AUTOMATION_BACKUP_KEY_FILE  AES-256 key file (default /etc/nullink-backup/aes256.key)
    AUTOMATION_BACKUP_AUDIT     Append-only audit log (default <DIR>/audit.jsonl)
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import stat
import threading
import time
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

CHATGPT_SESSION = "chatgpt"
DEFAULT_DIR = "/opt/nullink/data/automation_backups"
DEFAULT_KEY_FILE = "/etc/nullink-backup/aes256.key"
MAX_SET_NAME = 64
MAX_NOTE = 256
MAX_PAYLOAD_BYTES = 512 * 1024
MAX_AUTOMATIONS = 500
WRITE_LIMIT_PER_DAY = 20
AAD_PREFIX = b"nullink-automation-backup-v1\0"
SET_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
VERSION_RE = re.compile(r"^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{16}$")
SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")

NOT_CONFIGURED = "automation backup is not configured"
UNKNOWN = "Unknown tool"
INVALID_SET = "invalid set_name"
INVALID_VERSION = "invalid version_id"
NOT_FOUND = "backup version not found"
CHECKSUM_MISMATCH = "sha256 does not match payload"
SCHEMA_FAILED = "payload failed schema validation"
CREDENTIALS = "payload contains a credential"
RATE_LIMIT = "automation backup write rate limit exceeded"
INTEGRITY = "backup version failed authentication"
TOO_LARGE = "payload_json exceeds 512KB"

_lock = threading.Lock()

SECRET_KEYS = frozenset({
    "token", "secret", "password", "passwd", "api_key", "apikey", "api-key",
    "bearer", "authorization", "private_key", "private-key", "client_secret",
    "client-secret", "webhook_secret", "webhook-secret", "access_token",
    "refresh_token", "access_key", "secret_key", "auth_token", "credentials",
    "credential",
})
SECRET_KEY_SUFFIXES = (
    "_token", "_secret", "_password", "_passwd", "_api_key", "_apikey",
    "_private_key", "_credentials",
)

_SECRET_VALUE_RES = (
    re.compile(r"-----BEGIN(?: [A-Z0-9]+)? PRIVATE KEY-----"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    re.compile(r"\bBearer\s+[A-Za-z0-9._\-+/=]{16,}", re.I),
    re.compile(r"\bsk-(?:proj-|live-|ant-)?[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bxox[baprs]-[-A-Za-z0-9]{10,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"),
    re.compile(r"\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}\b"),
    re.compile(r"\bnlk_[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bglpat-[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bnpm_[A-Za-z0-9]{20,}\b"),
    re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9/_+-]{10,}", re.I),
    re.compile(r"https://(?:discord|discordapp)\.com/api/webhooks/\d+/[A-Za-z0-9_-]{10,}", re.I),
)
_URL_RE = re.compile(r"https?://[^\s\"']+", re.I)
_URL_SECRET_PARAMS = frozenset({
    "token", "secret", "password", "passwd", "api_key", "apikey", "access_token",
    "refresh_token", "webhook_secret", "client_secret", "private_key",
})
_URL_WEAK_PARAMS = frozenset({"key", "auth", "sig", "signature"})


class BackupError(ValueError):
    """Safe to show to a caller. Never includes payload text or secrets."""


def _tool(name, description, properties, required, write=False):
    return {
        "name": name,
        "description": description,
        "inputSchema": {
            "type": "object",
            "properties": properties,
            "required": required,
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": not write,
            "destructiveHint": False,
            "idempotentHint": not write,
            "openWorldHint": False,
        },
    }


SET_NAME = {"type": "string", "minLength": 1, "maxLength": MAX_SET_NAME,
            "pattern": r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$"}
VERSION_ID = {"type": "string", "minLength": 1, "maxLength": 40,
              "pattern": r"^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{16}$"}
SHA256 = {"type": "string", "pattern": r"^[0-9a-fA-F]{64}$"}

TOOLS = [
    _tool(
        "automation_backup_put",
        "Store a new immutable encrypted backup of ChatGPT automation definitions. "
        "Rejects checksum mismatches, schema failures, and credentials. Never overwrites.",
        {
            "set_name": SET_NAME,
            "payload_json": {"type": "string", "minLength": 2, "maxLength": MAX_PAYLOAD_BYTES},
            "sha256": SHA256,
            "note": {"type": "string", "maxLength": MAX_NOTE},
        },
        ["set_name", "payload_json", "sha256"],
        True,
    ),
    _tool(
        "automation_backup_list",
        "List version metadata for one automation backup set. Does not return payload content.",
        {"set_name": SET_NAME},
        ["set_name"],
    ),
    _tool(
        "automation_backup_get",
        "Decrypt and return one stored automation backup payload and its sha256.",
        {"set_name": SET_NAME, "version_id": VERSION_ID},
        ["set_name", "version_id"],
    ),
    _tool(
        "automation_backup_verify",
        "Read-only restore check: decrypt a version, recompute sha256, and re-validate the schema.",
        {"set_name": SET_NAME, "version_id": VERSION_ID},
        ["set_name", "version_id"],
    ),
]
TOOL_NAMES = frozenset(spec["name"] for spec in TOOLS)


def session_allowed(sessions) -> bool:
    return tuple(sessions or ()) == (CHATGPT_SESSION,)


def is_backup_tool(name: str) -> bool:
    return name in TOOL_NAMES


def tool_specs() -> list[dict]:
    return [json.loads(json.dumps(spec)) for spec in TOOLS]


def backup_dir() -> Path:
    return Path(os.environ.get("AUTOMATION_BACKUP_DIR", DEFAULT_DIR))


def key_file() -> Path:
    return Path(os.environ.get("AUTOMATION_BACKUP_KEY_FILE", DEFAULT_KEY_FILE))


def audit_path() -> Path:
    override = os.environ.get("AUTOMATION_BACKUP_AUDIT")
    return Path(override) if override else backup_dir() / "audit.jsonl"


def _utc_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _utc_day() -> str:
    return time.strftime("%Y-%m-%d", time.gmtime())


def _ensure_dir(path: Path) -> None:
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass
    st = path.stat()
    if not stat.S_ISDIR(st.st_mode):
        raise BackupError(NOT_CONFIGURED)


def _load_key() -> bytes:
    path = key_file()
    try:
        if path.is_symlink():
            raise BackupError(NOT_CONFIGURED)
        st = path.stat()
    except BackupError:
        raise
    except OSError:
        raise BackupError(NOT_CONFIGURED) from None
    if not stat.S_ISREG(st.st_mode) or stat.S_IMODE(st.st_mode) & 0o077 or st.st_uid != os.geteuid():
        raise BackupError(NOT_CONFIGURED)
    try:
        raw = path.read_bytes()
    except OSError:
        raise BackupError(NOT_CONFIGURED) from None
    if len(raw) > 256:
        raise BackupError(NOT_CONFIGURED)
    key = None
    if len(raw) == 32:
        key = raw
    else:
        text = raw.strip()
        if len(text) == 32:
            key = text
        else:
            try:
                decoded = text.decode("ascii")
            except UnicodeDecodeError:
                decoded = ""
            if re.fullmatch(r"[0-9a-fA-F]{64}", decoded or ""):
                key = bytes.fromhex(decoded)
            else:
                try:
                    blob = base64.b64decode(decoded, validate=True)
                except (ValueError, TypeError):
                    blob = b""
                if len(blob) == 32:
                    key = blob
    if not key or len(key) != 32:
        raise BackupError(NOT_CONFIGURED)
    return key


def _aad(set_name: str, version_id: str) -> bytes:
    return AAD_PREFIX + set_name.encode("utf-8") + b"\0" + version_id.encode("utf-8")


def _encrypt(key: bytes, set_name: str, version_id: str, plaintext: bytes) -> bytes:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    nonce = secrets.token_bytes(12)
    ct = AESGCM(key).encrypt(nonce, plaintext, _aad(set_name, version_id))
    envelope = {
        "v": 1,
        "alg": "AES-256-GCM",
        "n": base64.b64encode(nonce).decode("ascii"),
        "c": base64.b64encode(ct).decode("ascii"),
    }
    return json.dumps(envelope, separators=(",", ":")).encode("utf-8")


def _decrypt(key: bytes, set_name: str, version_id: str, blob: bytes) -> bytes:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    try:
        envelope = json.loads(blob.decode("utf-8"))
        nonce = base64.b64decode(envelope["n"], validate=True)
        ct = base64.b64decode(envelope["c"], validate=True)
        if envelope.get("v") != 1 or envelope.get("alg") != "AES-256-GCM" or len(nonce) != 12:
            raise ValueError("bad envelope")
        return AESGCM(key).decrypt(nonce, ct, _aad(set_name, version_id))
    except (InvalidTag, KeyError, TypeError, ValueError, UnicodeDecodeError, json.JSONDecodeError):
        raise BackupError(INTEGRITY) from None


def _safe_set_dir(set_name: str) -> Path:
    if not isinstance(set_name, str) or not SET_RE.fullmatch(set_name) or set_name in {".", ".."}:
        raise BackupError(INVALID_SET)
    root = backup_dir().resolve()
    target = (root / set_name).resolve()
    if target != root / set_name or root not in target.parents:
        raise BackupError(INVALID_SET)
    return target


def _safe_version_path(set_name: str, version_id: str) -> Path:
    if not isinstance(version_id, str) or not VERSION_RE.fullmatch(version_id):
        raise BackupError(INVALID_VERSION)
    set_dir = _safe_set_dir(set_name)
    path = (set_dir / f"{version_id}.json.enc").resolve()
    if path.parent != set_dir.resolve() or path.name != f"{version_id}.json.enc":
        raise BackupError(INVALID_VERSION)
    return path


def _is_secret_key(key: str) -> bool:
    lowered = key.strip().lower().replace("-", "_")
    if lowered in SECRET_KEYS:
        return True
    return any(lowered.endswith(suffix) for suffix in SECRET_KEY_SUFFIXES)


def _url_has_secret(url: str) -> bool:
    try:
        parts = urlsplit(url)
    except ValueError:
        return False
    host = (parts.hostname or "").lower()
    path = parts.path or ""
    if host == "hooks.slack.com" and path.startswith("/services/") and len(path) > 20:
        return True
    if host in {"discord.com", "discordapp.com"} and "/api/webhooks/" in path:
        segs = [seg for seg in path.split("/") if seg]
        if len(segs) >= 4 and len(segs[-1]) >= 10:
            return True
    for name, value in parse_qsl(parts.query, keep_blank_values=False):
        if _query_param_looks_secret(name, value):
            return True
    if parts.password:
        return True
    return False


def _query_value_looks_secret(value: str) -> bool:
    """True when a query value looks like a credential rather than ordinary text."""
    if not isinstance(value, str):
        return False
    text = value.strip()
    if len(text) < 8 or any(ch.isspace() for ch in text):
        return False
    if _SECRET_VALUE_RES and any(pattern.search(text) for pattern in _SECRET_VALUE_RES):
        return True
    if re.fullmatch(r"[0-9a-fA-F]{16,}", text):
        return True
    if len(text) >= 16 and re.fullmatch(r"[A-Za-z0-9_\-+/=.]+", text):
        classes = sum((
            any(ch.islower() for ch in text),
            any(ch.isupper() for ch in text),
            any(ch.isdigit() for ch in text),
            any(ch in "_-+/=." for ch in text),
        ))
        if classes >= 2 or len(text) >= 24:
            return True
        # Opaque lowercase tokens such as supersecretvalue.
        if text.isalpha() and text.islower() and len(text) >= 16:
            return True
    return False


def _query_param_looks_secret(name: str, value: str) -> bool:
    lowered = name.strip().lower()
    if lowered in _URL_SECRET_PARAMS:
        return _query_value_looks_secret(value) or (
            isinstance(value, str) and len(value.strip()) >= 8 and not any(ch.isspace() for ch in value)
        )
    if lowered in _URL_WEAK_PARAMS:
        return _query_value_looks_secret(value)
    return False


def _value_looks_like_secret(value: str) -> bool:
    if not value:
        return False
    for pattern in _SECRET_VALUE_RES:
        if pattern.search(value):
            return True
    for match in _URL_RE.finditer(value):
        if _url_has_secret(match.group(0)):
            return True
    return False


def _holds_value(value) -> bool:
    if value is None:
        return False
    if isinstance(value, str):
        return bool(value.strip())
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return True
    if isinstance(value, (list, dict)):
        return bool(value)
    return False


def reject_credentials(node) -> None:
    if isinstance(node, dict):
        for key, value in node.items():
            if isinstance(key, str) and _is_secret_key(key) and _holds_value(value):
                raise BackupError(CREDENTIALS)
            reject_credentials(value)
        return
    if isinstance(node, list):
        for item in node:
            reject_credentials(item)
        return
    if isinstance(node, str) and _value_looks_like_secret(node):
        raise BackupError(CREDENTIALS)


def _optional_str(item: dict, field: str, missing: list[str], prefix: str) -> None:
    if field not in item or item[field] is None:
        return
    if not isinstance(item[field], str):
        missing.append(f"{prefix}.{field}")


def _optional_bool(item: dict, field: str, missing: list[str], prefix: str) -> None:
    if field not in item or item[field] is None:
        return
    if not isinstance(item[field], bool):
        missing.append(f"{prefix}.{field}")


def validate_payload(payload) -> tuple[list[dict], list[str]]:
    missing: list[str] = []
    if isinstance(payload, list):
        automations = payload
    elif isinstance(payload, dict):
        if "automations" not in payload:
            return [], ["automations"]
        automations = payload.get("automations")
        if "exported_at" in payload and payload["exported_at"] is not None and not isinstance(payload["exported_at"], str):
            missing.append("exported_at")
    else:
        return [], ["automations"]
    if not isinstance(automations, list):
        return [], ["automations"]
    if len(automations) > MAX_AUTOMATIONS:
        missing.append("automations")
        return [], missing
    cleaned = []
    for index, item in enumerate(automations):
        prefix = f"automations[{index}]"
        if not isinstance(item, dict):
            missing.append(prefix)
            continue
        for field in ("id", "title", "prompt"):
            value = item.get(field)
            if not isinstance(value, str) or not value.strip():
                missing.append(f"{prefix}.{field}")
        for field in ("schedule", "timezone", "trigger_type", "library_ref", "exported_at"):
            _optional_str(item, field, missing, prefix)
        for field in ("enabled", "is_subscription", "event_triggered"):
            _optional_bool(item, field, missing, prefix)
        if "trigger_metadata" in item and item["trigger_metadata"] is not None:
            if not isinstance(item["trigger_metadata"], (dict, str)):
                missing.append(f"{prefix}.trigger_metadata")
        cleaned.append(item)
    return cleaned, missing


def parse_and_validate(payload_json: str) -> tuple[str, list[dict]]:
    if not isinstance(payload_json, str):
        raise BackupError(SCHEMA_FAILED)
    raw = payload_json.encode("utf-8")
    if len(raw) > MAX_PAYLOAD_BYTES:
        raise BackupError(TOO_LARGE)
    try:
        payload = json.loads(payload_json)
    except json.JSONDecodeError:
        raise BackupError(SCHEMA_FAILED) from None
    reject_credentials(payload)
    automations, missing = validate_payload(payload)
    if missing:
        raise BackupError(SCHEMA_FAILED)
    return payload_json, automations


def _audit(caller: str, action: str, *, set_name=None, version_id=None, sha256=None, ok: bool, error: str | None = None) -> None:
    rec = {
        "ts": _utc_now(),
        "caller": caller,
        "action": action,
        "set_name": set_name,
        "version_id": version_id,
        "sha256": sha256,
        "ok": ok,
    }
    if error:
        rec["error"] = error
    line = json.dumps(rec, separators=(",", ":"), ensure_ascii=True) + "\n"
    path = audit_path()
    try:
        _ensure_dir(path.parent)
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        try:
            os.write(fd, line.encode("utf-8"))
        finally:
            os.close(fd)
        os.chmod(path, 0o600)
    except OSError:
        pass


def _rate_path() -> Path:
    return backup_dir() / "writes.jsonl"


def _writes_today() -> int:
    path = _rate_path()
    if not path.exists():
        return 0
    day = _utc_day()
    count = 0
    try:
        with path.open(encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if rec.get("day") == day:
                    count += 1
    except OSError:
        raise BackupError(NOT_CONFIGURED) from None
    return count


def _record_write() -> None:
    path = _rate_path()
    _ensure_dir(path.parent)
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    try:
        os.write(fd, (json.dumps({"day": _utc_day(), "ts": _utc_now()}, separators=(",", ":")) + "\n").encode())
    finally:
        os.close(fd)
    os.chmod(path, 0o600)


def _read_record(set_name: str, version_id: str) -> dict:
    key = _load_key()
    path = _safe_version_path(set_name, version_id)
    try:
        blob = path.read_bytes()
    except OSError:
        raise BackupError(NOT_FOUND) from None
    plain = _decrypt(key, set_name, version_id, blob)
    try:
        record = json.loads(plain.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise BackupError(INTEGRITY) from None
    if not isinstance(record, dict) or record.get("set_name") != set_name or record.get("version_id") != version_id:
        raise BackupError(INTEGRITY)
    return record


def _new_version_id() -> str:
    return time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()) + "-" + secrets.token_hex(8)


def _fsync_dir(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _write_new(path: Path, blob: bytes) -> None:
    """Publish a complete, synced file at `path`. Raises FileExistsError rather than overwriting."""
    tmp = path.with_name(f".{path.name}.{secrets.token_hex(4)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(blob)
            handle.flush()
            os.fsync(handle.fileno())
        os.link(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)
    _fsync_dir(path.parent)
    _fsync_dir(path.parent.parent)


def put_backup(set_name: str, payload_json: str, sha256: str, note: str | None = None) -> dict:
    set_dir = _safe_set_dir(set_name)
    if not isinstance(sha256, str) or not SHA256_RE.fullmatch(sha256):
        raise BackupError(CHECKSUM_MISMATCH)
    digest = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()
    if not hmac.compare_digest(digest, sha256.lower()):
        raise BackupError(CHECKSUM_MISMATCH)
    if note is not None:
        if not isinstance(note, str) or len(note) > MAX_NOTE:
            raise BackupError("invalid note")
        reject_credentials(note)
    _, automations = parse_and_validate(payload_json)
    key = _load_key()
    with _lock:
        if _writes_today() >= WRITE_LIMIT_PER_DAY:
            raise BackupError(RATE_LIMIT)
        _ensure_dir(backup_dir())
        _ensure_dir(set_dir)
        for _ in range(8):
            version_id = _new_version_id()
            path = _safe_version_path(set_name, version_id)
            if path.exists():
                continue
            stored_at = _utc_now()
            record = {
                "version_id": version_id,
                "set_name": set_name,
                "sha256": digest,
                "item_count": len(automations),
                "stored_at": stored_at,
                "note": note,
                "payload_json": payload_json,
            }
            blob = _encrypt(key, set_name, version_id, json.dumps(record, separators=(",", ":")).encode("utf-8"))
            try:
                _write_new(path, blob)
            except FileExistsError:
                continue
            except OSError:
                raise BackupError("could not store the backup") from None
            _record_write()
            return {
                "version_id": version_id,
                "sha256": digest,
                "stored_at": stored_at,
                "item_count": len(automations),
            }
    raise BackupError("could not allocate a version id")


def list_backups(set_name: str) -> dict:
    set_dir = _safe_set_dir(set_name)
    _load_key()
    versions = []
    if set_dir.is_dir():
        for path in sorted(set_dir.glob("*.json.enc")):
            version_id = path.name[: -len(".json.enc")]
            if not VERSION_RE.fullmatch(version_id):
                continue
            try:
                record = _read_record(set_name, version_id)
            except BackupError:
                continue
            versions.append({
                "version_id": record["version_id"],
                "sha256": record["sha256"],
                "item_count": record["item_count"],
                "stored_at": record["stored_at"],
                "note": record.get("note"),
            })
    versions.sort(key=lambda item: item["stored_at"])
    return {"set_name": set_name, "versions": versions}


def get_backup(set_name: str, version_id: str) -> dict:
    record = _read_record(set_name, version_id)
    return {"payload_json": record["payload_json"], "sha256": record["sha256"]}


def verify_backup(set_name: str, version_id: str) -> dict:
    record = _read_record(set_name, version_id)
    payload_json = record.get("payload_json")
    missing: list[str] = []
    item_count = 0
    digest = ""
    ok = False
    if isinstance(payload_json, str):
        digest = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()
        try:
            payload = json.loads(payload_json)
            reject_credentials(payload)
            automations, missing = validate_payload(payload)
            item_count = len(automations)
            ok = (not missing) and hmac.compare_digest(digest, str(record.get("sha256", "")).lower())
        except (json.JSONDecodeError, BackupError):
            missing = missing or ["payload"]
            ok = False
    else:
        missing = ["payload_json"]
    return {"ok": ok, "sha256": digest, "item_count": item_count, "missing_fields": missing}


def _require_args(arguments: dict, required: tuple[str, ...], allowed: tuple[str, ...]) -> None:
    if not isinstance(arguments, dict):
        raise BackupError("Invalid arguments")
    extra = set(arguments) - set(allowed)
    if extra:
        raise BackupError("Invalid arguments")
    missing = [name for name in required if name not in arguments]
    if missing:
        raise BackupError("Missing required arguments")


def call_tool(name: str, arguments: dict, caller: str = CHATGPT_SESSION):
    if not is_backup_tool(name):
        raise BackupError(UNKNOWN)
    arguments = arguments or {}
    set_name = arguments.get("set_name") if isinstance(arguments, dict) else None
    version_id = arguments.get("version_id") if isinstance(arguments, dict) else None
    sha256 = arguments.get("sha256") if isinstance(arguments, dict) else None
    try:
        if name == "automation_backup_put":
            _require_args(arguments, ("set_name", "payload_json", "sha256"),
                          ("set_name", "payload_json", "sha256", "note"))
            result = put_backup(arguments["set_name"], arguments["payload_json"], arguments["sha256"],
                                arguments.get("note"))
        elif name == "automation_backup_list":
            _require_args(arguments, ("set_name",), ("set_name",))
            result = list_backups(arguments["set_name"])
        elif name == "automation_backup_get":
            _require_args(arguments, ("set_name", "version_id"), ("set_name", "version_id"))
            result = get_backup(arguments["set_name"], arguments["version_id"])
        else:
            _require_args(arguments, ("set_name", "version_id"), ("set_name", "version_id"))
            result = verify_backup(arguments["set_name"], arguments["version_id"])
        _audit(caller, name, set_name=set_name if isinstance(set_name, str) else None,
               version_id=result.get("version_id", version_id if isinstance(version_id, str) else None),
               sha256=result.get("sha256", sha256 if isinstance(sha256, str) else None), ok=True)
        return result
    except BackupError as exc:
        _audit(caller, name, set_name=set_name if isinstance(set_name, str) else None,
               version_id=version_id if isinstance(version_id, str) else None,
               sha256=sha256.lower() if isinstance(sha256, str) and SHA256_RE.fullmatch(sha256) else None,
               ok=False, error=str(exc))
        raise
