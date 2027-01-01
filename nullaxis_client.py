#!/usr/bin/env python3
"""NullAxis (OpenProject API v3) client for the Jinx ChatGPT session.

Connection settings come from a config file (default ``/etc/nullink/nullaxis.json``).
The API key is read from the ``key_file`` named there. Nothing in this module is a
credential. If the config file is missing, no tools are registered and callers
get a fixed "not configured" error. Importing this module does not read the
config and does not open a connection.

TLS is configured on a context used only by this client. The system default is
left alone. TCP connects to the host in ``base_url`` (the IP). SNI and the
hostname check use ``host_header``. When ``ca_file`` is set, that PEM is the
only trust anchor (``create_default_context(cafile=...)``); the system roots
are not loaded. ``pin_sha256`` remains an optional extra check of the leaf.
Without either, the system trust store is used.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import http.client
import json
import os
import re
import socket
import ssl
import stat
import sys
import threading
import urllib.parse
from dataclasses import dataclass
from pathlib import Path

CHATGPT_SESSION = "chatgpt"
DEFAULT_CONFIG_PATH = "/etc/nullink/nullaxis.json"
DEFAULT_TIMEOUT = 20.0
DEFAULT_MAX_BYTES = 1024 * 1024
MAX_CONFIG_BYTES = 8192
MAX_KEY_BYTES = 512
MAX_PAGE_SIZE = 100
MAX_TEXT = 8000
MAX_WRITE_TEXT = 20000
_HOST_RE = re.compile(
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*"
)
_PROJECT_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")
_DATE_RE = re.compile(r"\d{4}-\d{2}-\d{2}")
_USER_RE = re.compile(r"[A-Za-z0-9._-]{1,64}")
_FORBIDDEN_CONFIG_KEYS = frozenset({"api_key", "apikey", "token", "password", "key", "authorization"})

NOT_CONFIGURED = "NullAxis is not configured"
CONFIG_INVALID = "NullAxis config is invalid"
CONFIG_NOT_READABLE = "NullAxis config is not readable"
CONFIG_MODE = "NullAxis config file must be mode 0600 and owned by the service user"
KEY_MODE = "NullAxis API key file must be mode 0600 and owned by the service user"
KEY_UNUSABLE = "NullAxis API key file is missing or not readable"
KEY_EMPTY = "NullAxis API key file is empty or not a single token"
KEY_INLINE = "NullAxis config must not contain an API key; use key_file"
CA_MODE = "NullAxis CA file must be mode 0600 and owned by the service user"
CA_UNUSABLE = "NullAxis CA file is missing or not readable"
CA_INVALID = "NullAxis CA file is not a PEM certificate"


class NullAxisError(Exception):
    """Safe to show to a caller. Never includes the API key."""


class ConfigError(NullAxisError):
    pass


@dataclass(frozen=True)
class Config:
    base_url: str
    host_header: str
    user: str
    api_key: str
    tcp_host: str
    port: int
    prefix: str
    timeout: float
    max_response_bytes: int
    pin_sha256: str | None = None
    ca_file: str | None = None

    def __repr__(self) -> str:
        return "NullAxisConfig(redacted)"


def config_path() -> str:
    return os.environ.get("NULLAXIS_CONFIG", DEFAULT_CONFIG_PATH)


def session_allowed(sessions) -> bool:
    """NullAxis tools exist only for the chatgpt session, not a broader token."""
    return tuple(sessions or ()) == (CHATGPT_SESSION,)


def pin_matches(der: bytes, pin: str) -> bool:
    digest = hashlib.sha256(der).hexdigest()
    try:
        return hmac.compare_digest(digest, pin.lower())
    except (TypeError, ValueError):
        return False


def make_ssl_context(pin: str | None, ca_file: str | None = None) -> ssl.SSLContext:
    """A context for this upstream only. Does not replace the process default.

    ``ca_file`` is the only trust anchor when set: the system root store is not
    loaded. Hostname checking stays on. ``pin`` alone skips CA verification and
    checks the leaf digest after the handshake.
    """
    if ca_file:
        return ssl.create_default_context(cafile=ca_file)
    if pin:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    return ssl.create_default_context()


def _with_class(message: str, exc: BaseException) -> NullAxisError:
    """Attach the exception class only. The message text can contain secrets or paths."""
    return NullAxisError(message + " (" + type(exc).__name__ + ")")


def handshake(raw, context, server_hostname: str, pin: str | None):
    tls = context.wrap_socket(raw, server_hostname=server_hostname)
    if not pin:
        return tls
    try:
        der = tls.getpeercert(binary_form=True)
        if not isinstance(der, (bytes, bytearray)) or not pin_matches(der, pin):
            raise NullAxisError("NullAxis TLS verification failed: certificate pin mismatch")
        return tls
    except Exception:
        try:
            tls.close()
        except Exception:
            pass
        raise


class _NullAxisHTTPSConnection(http.client.HTTPSConnection):
    """TLS to the IP in the config, with SNI and the Host header set to ``host_header``."""

    def __init__(self, config: Config, context: ssl.SSLContext):
        super().__init__(config.tcp_host, config.port, timeout=config.timeout, context=context)
        self._na = config

    def connect(self) -> None:
        raw = socket.create_connection((self.host, self.port), self.timeout)
        try:
            self.sock = handshake(raw, self._context, self._na.host_header, self._na.pin_sha256)
        except Exception:
            try:
                raw.close()
            except Exception:
                pass
            raise


def _read_limited(read, limit: int) -> bytes:
    chunks = []
    total = 0
    while total <= limit:
        block = read(min(65536, limit - total + 1))
        if not block:
            break
        total += len(block)
        if total > limit:
            raise NullAxisError("NullAxis response exceeded the size limit")
        chunks.append(block)
    return b"".join(chunks)


def _private_file(path: Path, kind: str) -> os.stat_result:
    mode_error = {"config": CONFIG_MODE, "key": KEY_MODE, "ca": CA_MODE}[kind]
    unreadable = {"config": CONFIG_NOT_READABLE, "key": KEY_UNUSABLE, "ca": CA_UNUSABLE}[kind]
    try:
        if path.is_symlink():
            raise ConfigError(mode_error)
        st = path.stat()
    except ConfigError:
        raise
    except OSError:
        raise ConfigError(unreadable)
    if not stat.S_ISREG(st.st_mode) or stat.S_IMODE(st.st_mode) & 0o077 or st.st_uid != os.geteuid():
        raise ConfigError(mode_error)
    return st


def _read_capped(path: Path, limit: int, kind: str) -> bytes:
    unreadable = {"config": CONFIG_NOT_READABLE, "key": KEY_UNUSABLE, "ca": CA_UNUSABLE}[kind]
    try:
        with path.open("rb") as handle:
            data = handle.read(limit + 1)
    except OSError:
        raise ConfigError(unreadable)
    if len(data) > limit:
        raise ConfigError({"config": CONFIG_INVALID, "key": KEY_EMPTY, "ca": CA_INVALID}[kind])
    return data


def _parse_base_url(value) -> tuple[str, int, str]:
    if not isinstance(value, str) or not value or len(value) > 300:
        raise ConfigError(CONFIG_INVALID)
    parts = urllib.parse.urlsplit(value.strip())
    if parts.scheme != "https" or not parts.hostname or parts.username or parts.password or parts.query or parts.fragment:
        raise ConfigError(CONFIG_INVALID)
    port = parts.port or 443
    if not 1 <= port <= 65535:
        raise ConfigError(CONFIG_INVALID)
    prefix = parts.path.rstrip("/")
    if not prefix.startswith("/") or any(part in {".", ".."} for part in prefix.split("/")):
        raise ConfigError(CONFIG_INVALID)
    return parts.hostname, port, prefix


def _load_key(path: Path) -> str:
    if not path.is_absolute():
        raise ConfigError(CONFIG_INVALID)
    try:
        if not path.exists():
            raise ConfigError(KEY_UNUSABLE)
    except ConfigError:
        raise
    except OSError:
        raise ConfigError(KEY_UNUSABLE)
    _private_file(path, "key")
    raw = _read_capped(path, MAX_KEY_BYTES, "key")
    try:
        text = raw.decode("utf-8")
    except UnicodeError:
        raise ConfigError(KEY_EMPTY) from None
    if text.endswith("\n"):
        text = text[:-1]
    if text.endswith("\r"):
        text = text[:-1]
    if not text or any(ch.isspace() for ch in text):
        raise ConfigError(KEY_EMPTY)
    return text


def load_config(path: str | None = None) -> Config | None:
    """Return a config, or None when the file is absent. Raises ConfigError when present but unusable."""
    file = Path(path or config_path())
    try:
        if not file.exists():
            return None
    except OSError:
        raise ConfigError(CONFIG_NOT_READABLE)
    _private_file(file, "config")
    try:
        data = json.loads(_read_capped(file, MAX_CONFIG_BYTES, "config").decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError):
        raise ConfigError(CONFIG_INVALID) from None
    if not isinstance(data, dict):
        raise ConfigError(CONFIG_INVALID)
    if _FORBIDDEN_CONFIG_KEYS & set(data):
        raise ConfigError(KEY_INLINE)
    allowed = {"base_url", "host_header", "user", "key_file", "pin_sha256", "ca_file",
               "timeout_seconds", "max_response_bytes"}
    if set(data) - allowed or "base_url" not in data or "host_header" not in data or "key_file" not in data:
        raise ConfigError(CONFIG_INVALID)
    host = data["host_header"]
    if not isinstance(host, str) or not _HOST_RE.fullmatch(host) or len(host) > 253:
        raise ConfigError(CONFIG_INVALID)
    user = data.get("user", "apikey")
    if not isinstance(user, str) or not _USER_RE.fullmatch(user):
        raise ConfigError(CONFIG_INVALID)
    tcp_host, port, prefix = _parse_base_url(data["base_url"])
    key_file = data["key_file"]
    if not isinstance(key_file, str):
        raise ConfigError(CONFIG_INVALID)
    timeout = data.get("timeout_seconds", DEFAULT_TIMEOUT)
    limit = data.get("max_response_bytes", DEFAULT_MAX_BYTES)
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 1 <= float(timeout) <= 60:
        raise ConfigError(CONFIG_INVALID)
    if isinstance(limit, bool) or not isinstance(limit, int) or not 4096 <= limit <= 4 * 1024 * 1024:
        raise ConfigError(CONFIG_INVALID)
    pin = data.get("pin_sha256")
    if pin is not None:
        if not isinstance(pin, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", pin):
            raise ConfigError(CONFIG_INVALID)
        pin = pin.lower()
    ca_file = _load_ca(data.get("ca_file"))
    return Config(
        base_url=data["base_url"].strip(),
        host_header=host,
        user=user,
        api_key=_load_key(Path(key_file)),
        tcp_host=tcp_host,
        port=port,
        prefix=prefix,
        timeout=float(timeout),
        max_response_bytes=limit,
        pin_sha256=pin,
        ca_file=ca_file,
    )


def _load_ca(value) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value:
        raise ConfigError(CONFIG_INVALID)
    path = Path(value)
    if not path.is_absolute():
        raise ConfigError(CONFIG_INVALID)
    try:
        if not path.exists():
            raise ConfigError(CA_UNUSABLE)
    except ConfigError:
        raise
    except OSError:
        raise ConfigError(CA_UNUSABLE)
    _private_file(path, "ca")
    raw = _read_capped(path, 65536, "ca")
    if b"-----BEGIN" not in raw:
        raise ConfigError(CA_INVALID)
    return str(path)


_INT = {"type": "integer", "minimum": 1, "maximum": 2_000_000_000}
_PAGE = {"type": "integer", "minimum": 1, "maximum": MAX_PAGE_SIZE, "default": 20}
_OFFSET = {"type": "integer", "minimum": 1, "maximum": 100_000, "default": 1}
_PROJECT = {"type": "string", "minLength": 1, "maxLength": 64,
            "description": "OpenProject project id or identifier, for example nullaxis-sandbox."}
_DATE = {"type": "string", "description": "Date as YYYY-MM-DD, or null to clear it on update."}


def _spec(name: str, description: str, properties: dict, required: list, write: bool = False) -> dict:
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
            "openWorldHint": True,
        },
    }


_ACTOR = (
    "Runs as the NullAxis OpenProject user configured for Jinx (bot-jinx), "
    "so the OpenProject audit trail shows that user. "
    "Look up ids with nullaxis_list_statuses_types_priorities and nullaxis_list_project_members. "
)
_SPECS = (
    _spec(
        "nullaxis_list_projects",
        _ACTOR + "List projects visible to bot-jinx.",
        {"offset": _OFFSET, "page_size": _PAGE},
        [],
    ),
    _spec(
        "nullaxis_list_work_packages",
        _ACTOR + "List work packages. Filter by project, status id, assignee id, or text. "
        "Closed items are included unless status is given. "
        "status and assignee are numeric ids, not names. offset is 1-based.",
        {
            "project": _PROJECT,
            "status": _INT,
            "assignee": _INT,
            "text": {"type": "string", "minLength": 1, "maxLength": 200},
            "offset": _OFFSET,
            "page_size": _PAGE,
        },
        [],
    ),
    _spec(
        "nullaxis_get_work_package",
        _ACTOR + "Read one work package, including its lockVersion and activities (comments).",
        {"id": _INT},
        ["id"],
    ),
    _spec(
        "nullaxis_create_work_package",
        _ACTOR + "Create a work package. project, type (numeric id), and subject are required. "
        "Optional: description, assignee id, status id, priority id, start_date, due_date, parent id.",
        {
            "project": _PROJECT,
            "type": _INT,
            "subject": {"type": "string", "minLength": 1, "maxLength": 255},
            "description": {"type": "string", "maxLength": MAX_WRITE_TEXT},
            "assignee": _INT,
            "status": _INT,
            "priority": _INT,
            "start_date": {"type": "string", "minLength": 10, "maxLength": 10},
            "due_date": {"type": "string", "minLength": 10, "maxLength": 10},
            "parent": _INT,
        },
        ["project", "type", "subject"],
        write=True,
    ),
    _spec(
        "nullaxis_update_work_package",
        _ACTOR + "Patch a work package. Only fields you pass are sent. "
        "Pass lock_version from a prior read. If you omit it, the tool reads the current "
        "lockVersion and sends that value. A stale lockVersion is rejected and nothing else is written.",
        {
            "id": _INT,
            "lock_version": {"type": "integer", "minimum": 0, "maximum": 2_000_000_000},
            "subject": {"type": "string", "minLength": 1, "maxLength": 255},
            "description": {"type": "string", "maxLength": MAX_WRITE_TEXT},
            "assignee": {"type": ["integer", "null"]},
            "status": _INT,
            "priority": _INT,
            "type": _INT,
            "start_date": {"type": ["string", "null"]},
            "due_date": {"type": ["string", "null"]},
            "parent": {"type": ["integer", "null"]},
        },
        ["id"],
        write=True,
    ),
    _spec(
        "nullaxis_add_comment",
        _ACTOR + "Add a comment on a work package. Does not change other fields.",
        {
            "id": _INT,
            "comment": {"type": "string", "minLength": 1, "maxLength": MAX_WRITE_TEXT},
        },
        ["id", "comment"],
        write=True,
    ),
    _spec(
        "nullaxis_list_statuses_types_priorities",
        _ACTOR + "List status, type, and priority ids for create and update.",
        {},
        [],
    ),
    _spec(
        "nullaxis_list_project_members",
        _ACTOR + "List members of a project so assignee ids can be looked up.",
        {"project": _PROJECT},
        ["project"],
    ),
)
TOOL_NAMES = frozenset(spec["name"] for spec in _SPECS)


def tool_specs() -> list[dict]:
    return [json.loads(json.dumps(spec)) for spec in _SPECS]


def is_nullaxis_tool(name: str) -> bool:
    return name in TOOL_NAMES


_state = {"loaded": False, "client": None, "reason": NOT_CONFIGURED}
_lock = threading.Lock()


def reset_state() -> None:
    with _lock:
        _state["loaded"] = False
        _state["client"] = None
        _state["reason"] = NOT_CONFIGURED


def install_client(client: "Client | None", reason: str = NOT_CONFIGURED) -> None:
    with _lock:
        _state["loaded"] = True
        _state["client"] = client
        _state["reason"] = "" if client is not None else reason


def ensure_loaded() -> None:
    if _state["loaded"]:
        return
    with _lock:
        if _state["loaded"]:
            return
        path = config_path()
        try:
            client = Client.from_path(path)
        except ConfigError as exc:
            _state["client"] = None
            _state["reason"] = str(exc)
            _state["loaded"] = True
            print("NullAxis tools disabled: " + str(exc), file=sys.stderr, flush=True)
            return
        except Exception:
            _state["client"] = None
            _state["reason"] = CONFIG_INVALID
            _state["loaded"] = True
            print("NullAxis tools disabled: " + CONFIG_INVALID, file=sys.stderr, flush=True)
            return
        if client is None:
            # A missing file is not cached, so installing it takes effect on the next call.
            _state["client"] = None
            _state["reason"] = NOT_CONFIGURED
            return
        _state["client"] = client
        _state["reason"] = ""
        _state["loaded"] = True


def tools_if_configured() -> list[dict]:
    ensure_loaded()
    if _state["client"] is None:
        return []
    return tool_specs()


def configured_reason() -> str:
    ensure_loaded()
    return _state["reason"] or NOT_CONFIGURED


def _seg(value: str) -> str:
    return urllib.parse.quote(value, safe="")


def _positive_int(value, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 2_000_000_000:
        raise NullAxisError(f"{field} must be a positive integer id")
    return value


def _optional_int(value, field: str) -> int | None:
    if value is None:
        return None
    return _positive_int(value, field)


def _project(value) -> str:
    if not isinstance(value, str) or not _PROJECT_RE.fullmatch(value):
        raise NullAxisError("project must be an id or identifier")
    return value


def _subject(value) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > 255:
        raise NullAxisError("subject must be 1 to 255 characters")
    return value


def _body_text(value, field: str, limit: int, allow_empty: bool = False) -> str:
    if not isinstance(value, str) or (not allow_empty and not value.strip()) or len(value) > limit:
        raise NullAxisError(f"{field} must be text up to {limit} characters")
    return value


def _date(value, field: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not _DATE_RE.fullmatch(value):
        raise NullAxisError(f"{field} must be YYYY-MM-DD or null")
    return value


def _page(args: dict) -> tuple[int, int]:
    offset = args.get("offset", 1)
    page_size = args.get("page_size", 20)
    if isinstance(offset, bool) or not isinstance(offset, int) or not 1 <= offset <= 100_000:
        raise NullAxisError("offset must be a 1-based integer")
    if isinstance(page_size, bool) or not isinstance(page_size, int) or not 1 <= page_size <= MAX_PAGE_SIZE:
        raise NullAxisError(f"page_size must be from 1 to {MAX_PAGE_SIZE}")
    return offset, page_size


def _reject_unknown(args: dict, allowed: set[str]) -> None:
    if not isinstance(args, dict):
        raise NullAxisError("arguments must be an object")
    extra = set(args) - allowed
    if extra:
        raise NullAxisError("unknown fields: " + ", ".join(sorted(extra)))


def _href_id(link) -> dict | None:
    if not isinstance(link, dict):
        return None
    href = link.get("href")
    if not href or not isinstance(href, str):
        return None
    tail = href.rstrip("/").rsplit("/", 1)[-1]
    out = {}
    if tail.isdigit():
        out["id"] = int(tail)
    elif tail:
        out["identifier"] = tail
    title = link.get("title")
    if isinstance(title, str) and title:
        out["name"] = title[:300]
    return out or None


def _clip(text: str, limit: int = MAX_TEXT) -> tuple[str, bool]:
    if len(text) <= limit:
        return text, False
    return text[:limit], True


def _raw(value) -> str:
    if isinstance(value, dict):
        raw = value.get("raw")
        return raw if isinstance(raw, str) else ""
    if isinstance(value, str):
        return value
    return ""


def _elements(payload) -> tuple[list, int | None]:
    if not isinstance(payload, dict):
        return [], None
    embedded = payload.get("_embedded") if isinstance(payload.get("_embedded"), dict) else {}
    elements = embedded.get("elements") if isinstance(embedded, dict) else None
    if not isinstance(elements, list):
        elements = []
    total = payload.get("total")
    return elements[:MAX_PAGE_SIZE], total if isinstance(total, int) else None


def _work_package(payload, with_description: bool = True) -> dict:
    if not isinstance(payload, dict) or not isinstance(payload.get("id"), int):
        raise NullAxisError("NullAxis returned an unexpected work package")
    links = payload.get("_links") if isinstance(payload.get("_links"), dict) else {}
    out = {
        "id": payload["id"],
        "lockVersion": payload.get("lockVersion") if isinstance(payload.get("lockVersion"), int) else None,
        "subject": str(payload.get("subject") or "")[:255],
        "project": _href_id(links.get("project")),
        "type": _href_id(links.get("type")),
        "status": _href_id(links.get("status")),
        "priority": _href_id(links.get("priority")),
        "assignee": _href_id(links.get("assignee")),
        "parent": _href_id(links.get("parent")),
        "start_date": payload.get("startDate") if isinstance(payload.get("startDate"), str) else None,
        "due_date": payload.get("dueDate") if isinstance(payload.get("dueDate"), str) else None,
    }
    if with_description:
        text, truncated = _clip(_raw(payload.get("description")))
        out["description"] = text
        if truncated:
            out["description_truncated"] = True
    return out


def _activity(payload) -> dict:
    if not isinstance(payload, dict):
        return {}
    text, truncated = _clip(_raw(payload.get("comment")))
    links = payload.get("_links") if isinstance(payload.get("_links"), dict) else {}
    details = payload.get("details") if isinstance(payload.get("details"), list) else []
    short = []
    for item in details[:20]:
        raw = item.get("raw") if isinstance(item, dict) else item
        if isinstance(raw, str) and raw:
            short.append(raw[:200])
    out = {
        "id": payload.get("id") if isinstance(payload.get("id"), int) else None,
        "comment": text,
        "created_at": payload.get("createdAt") if isinstance(payload.get("createdAt"), str) else None,
        "user": _href_id(links.get("user")),
        "details": short,
    }
    if truncated:
        out["comment_truncated"] = True
    return out


def _named(payload) -> dict:
    if not isinstance(payload, dict) or not isinstance(payload.get("id"), int):
        return {}
    out = {"id": payload["id"], "name": str(payload.get("name") or "")[:300]}
    if isinstance(payload.get("isDefault"), bool):
        out["is_default"] = payload["isDefault"]
    if isinstance(payload.get("isClosed"), bool):
        out["is_closed"] = payload["isClosed"]
    return out


def _error_text(status: int, payload, scrub) -> str:
    if status == 409:
        return ("NullAxis rejected the update because lockVersion is stale. "
                "Read the work package again and retry with the new lockVersion.")
    if status == 401:
        return "NullAxis authentication failed (HTTP 401). The API key was rejected."
    if status == 403:
        return "NullAxis refused this action (HTTP 403). bot-jinx may lack permission on that project."
    if status == 404:
        return "NullAxis could not find that resource (HTTP 404)."
    if status in (301, 302, 303, 307, 308):
        return "NullAxis returned a redirect, which was not followed."
    if status in (400, 422):
        messages = []
        if isinstance(payload, dict):
            embedded = payload.get("_embedded") if isinstance(payload.get("_embedded"), dict) else {}
            errors = embedded.get("errors") if isinstance(embedded, dict) else None
            if isinstance(errors, list):
                for item in errors[:5]:
                    if isinstance(item, dict) and isinstance(item.get("message"), str):
                        messages.append(item["message"][:300])
            if not messages and isinstance(payload.get("message"), str):
                messages.append(payload["message"][:300])
        detail = scrub("; ".join(messages))[:500]
        if detail:
            return f"NullAxis rejected the request (HTTP {status}): {detail}"
    return f"NullAxis request failed (HTTP {status})."


def _link(kind: str, value: int | None) -> dict:
    if value is None:
        return {"href": None}
    return {"href": f"/api/v3/{kind}/{value}"}


class Client:
    def __init__(self, config: Config, transport=None):
        self.config = config
        self._transport = transport

    @classmethod
    def from_path(cls, path: str | None = None) -> "Client | None":
        config = load_config(path)
        if config is None:
            return None
        return cls(config)

    def scrub(self, text: str) -> str:
        redacted = text
        secrets = [self.config.api_key, self._authorization()]
        for secret in secrets:
            if secret and len(secret) >= 8 and secret in redacted:
                redacted = redacted.replace(secret, "[redacted]")
        return redacted

    def _authorization(self) -> str:
        token = base64.b64encode(f"{self.config.user}:{self.config.api_key}".encode("utf-8")).decode("ascii")
        return "Basic " + token

    def request_headers(self, has_body: bool) -> dict:
        headers = {
            "Host": self.config.host_header,
            "Authorization": self._authorization(),
            "Accept": "application/json",
            "User-Agent": "nullink-nullaxis/1.0",
            "Connection": "close",
        }
        if has_body:
            headers["Content-Type"] = "application/json"
        return headers

    def ssl_context(self) -> ssl.SSLContext:
        return make_ssl_context(self.config.pin_sha256, self.config.ca_file)

    def _https(self, method: str, path: str, query: dict, body) -> tuple[int, object]:
        target = self.config.prefix + path
        if query:
            target += "?" + urllib.parse.urlencode(query)
        payload = None
        if body is not None:
            payload = json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        headers = self.request_headers(payload is not None)
        if payload is not None:
            headers["Content-Length"] = str(len(payload))
        conn = _NullAxisHTTPSConnection(self.config, self.ssl_context())
        try:
            try:
                conn.connect()
                conn.putrequest(method, target, skip_host=True)
                for key, value in headers.items():
                    conn.putheader(key, value)
                conn.endheaders(payload)
                response = conn.getresponse()
                status = response.status
                raw = _read_limited(response.read, self.config.max_response_bytes)
            except NullAxisError:
                raise
            except socket.timeout as exc:
                raise _with_class("NullAxis request timed out", exc) from None
            except ssl.SSLError as exc:
                raise _with_class("NullAxis TLS verification failed for this upstream", exc) from None
            except OSError as exc:
                raise _with_class("NullAxis connection failed", exc) from None
        finally:
            conn.close()
        if status in (301, 302, 303, 307, 308):
            raise NullAxisError("NullAxis returned a redirect, which was not followed.")
        parsed: object = None
        if raw:
            try:
                parsed = json.loads(raw.decode("utf-8"))
            except (UnicodeError, json.JSONDecodeError):
                if 200 <= status < 300:
                    raise NullAxisError("NullAxis returned a non-JSON response")
                parsed = None
        if not 200 <= status < 300:
            raise NullAxisError(_error_text(status, parsed, self.scrub))
        return status, parsed

    def request(self, method: str, path: str, query: dict | None = None, body=None):
        transport = self._transport or self._https
        try:
            status, payload = transport(method, path, query or {}, body)
        except NullAxisError:
            raise
        except Exception as exc:
            raise _with_class("NullAxis connection failed", exc) from None
        if not isinstance(status, int):
            raise NullAxisError("NullAxis connection failed")
        if status in (301, 302, 303, 307, 308):
            raise NullAxisError("NullAxis returned a redirect, which was not followed.")
        if not 200 <= status < 300:
            raise NullAxisError(_error_text(status, payload, self.scrub))
        return payload

    def _collection(self, path: str, offset: int, page_size: int, filters: list | None = None):
        query = {"offset": str(offset), "pageSize": str(page_size)}
        if filters is not None:  # [] means no filter; omitting it makes OpenProject return open items only
            query["filters"] = json.dumps(filters, separators=(",", ":"), ensure_ascii=False)
        return self.request("GET", path, query)

    def list_projects(self, args: dict) -> dict:
        _reject_unknown(args, {"offset", "page_size"})
        offset, page_size = _page(args)
        payload = self._collection("/projects", offset, page_size)
        elements, total = _elements(payload)
        projects = []
        for item in elements:
            if not isinstance(item, dict) or not isinstance(item.get("id"), int):
                continue
            projects.append({
                "id": item["id"],
                "identifier": str(item.get("identifier") or "")[:64],
                "name": str(item.get("name") or "")[:300],
                "active": bool(item.get("active", True)),
            })
        return {"total": total if total is not None else len(projects), "offset": offset,
                "page_size": page_size, "projects": projects}

    def list_work_packages(self, args: dict) -> dict:
        _reject_unknown(args, {"project", "status", "assignee", "text", "offset", "page_size"})
        offset, page_size = _page(args)
        filters = []
        path = "/work_packages"
        if "project" in args:
            path = f"/projects/{_seg(_project(args['project']))}/work_packages"
        if "status" in args:
            filters.append({"status": {"operator": "=", "values": [str(_positive_int(args["status"], "status"))]}})
        if "assignee" in args:
            filters.append({"assignee": {"operator": "=", "values": [str(_positive_int(args["assignee"], "assignee"))]}})
        if "text" in args:
            filters.append({"subjectOrId": {"operator": "**", "values": [_body_text(args["text"], "text", 200)]}})
        payload = self._collection(path, offset, page_size, filters)
        elements, total = _elements(payload)
        items = []
        for item in elements:
            if isinstance(item, dict) and isinstance(item.get("id"), int):
                items.append(_work_package(item, with_description=False))
        return {"total": total if total is not None else len(items), "offset": offset,
                "page_size": page_size, "work_packages": items}

    def get_work_package(self, args: dict) -> dict:
        _reject_unknown(args, {"id"})
        wp_id = _positive_int(args.get("id"), "id")
        payload = self.request("GET", f"/work_packages/{wp_id}")
        out = _work_package(payload)
        activities = self.request("GET", f"/work_packages/{wp_id}/activities", {"offset": "1", "pageSize": str(MAX_PAGE_SIZE)})
        elements, _total = _elements(activities)
        out["activities"] = [_activity(item) for item in elements if isinstance(item, dict)]
        return self._scrubbed(out)

    def create_work_package(self, args: dict) -> dict:
        _reject_unknown(args, {"project", "type", "subject", "description", "assignee", "status",
                               "priority", "start_date", "due_date", "parent"})
        for field in ("project", "type", "subject"):
            if field not in args:
                raise NullAxisError(f"{field} is required")
        links = {
            "project": {"href": f"/api/v3/projects/{_seg(_project(args['project']))}"},
            "type": _link("types", _positive_int(args["type"], "type")),
        }
        body = {"subject": _subject(args["subject"]), "_links": links}
        if "description" in args:
            body["description"] = {"raw": _body_text(args["description"], "description", MAX_WRITE_TEXT, allow_empty=True)}
        if "start_date" in args:
            body["startDate"] = _date(args["start_date"], "start_date")
        if "due_date" in args:
            body["dueDate"] = _date(args["due_date"], "due_date")
        if "status" in args:
            links["status"] = _link("statuses", _positive_int(args["status"], "status"))
        if "priority" in args:
            links["priority"] = _link("priorities", _positive_int(args["priority"], "priority"))
        if "assignee" in args:
            links["assignee"] = _link("users", _positive_int(args["assignee"], "assignee"))
        if "parent" in args:
            links["parent"] = _link("work_packages", _positive_int(args["parent"], "parent"))
        payload = self.request("POST", "/work_packages", None, body)
        return self._scrubbed(_work_package(payload))

    def update_work_package(self, args: dict) -> dict:
        allowed = {"id", "lock_version", "subject", "description", "assignee", "status", "priority",
                   "type", "start_date", "due_date", "parent"}
        _reject_unknown(args, allowed)
        wp_id = _positive_int(args.get("id"), "id")
        fields = set(args) - {"id", "lock_version"}
        if not fields:
            raise NullAxisError("update needs at least one field to change")
        if "lock_version" in args:
            lock = args["lock_version"]
            if isinstance(lock, bool) or not isinstance(lock, int) or not 0 <= lock <= 2_000_000_000:
                raise NullAxisError("lock_version must be the integer lockVersion of this work package")
        else:
            current = self.request("GET", f"/work_packages/{wp_id}")
            if not isinstance(current, dict) or not isinstance(current.get("lockVersion"), int):
                raise NullAxisError("NullAxis did not return a lockVersion for this work package")
            lock = current["lockVersion"]
        body: dict = {"lockVersion": lock}
        links = {}
        if "subject" in args:
            body["subject"] = _subject(args["subject"])
        if "description" in args:
            body["description"] = {"raw": _body_text(args["description"], "description", MAX_WRITE_TEXT, allow_empty=True)}
        if "start_date" in args:
            body["startDate"] = _date(args["start_date"], "start_date")
        if "due_date" in args:
            body["dueDate"] = _date(args["due_date"], "due_date")
        if "status" in args:
            links["status"] = _link("statuses", _positive_int(args["status"], "status"))
        if "priority" in args:
            links["priority"] = _link("priorities", _positive_int(args["priority"], "priority"))
        if "type" in args:
            links["type"] = _link("types", _positive_int(args["type"], "type"))
        if "assignee" in args:
            links["assignee"] = _link("users", _optional_int(args["assignee"], "assignee"))
        if "parent" in args:
            links["parent"] = _link("work_packages", _optional_int(args["parent"], "parent"))
        if links:
            body["_links"] = links
        payload = self.request("PATCH", f"/work_packages/{wp_id}", None, body)
        return self._scrubbed(_work_package(payload))

    def add_comment(self, args: dict) -> dict:
        _reject_unknown(args, {"id", "comment"})
        wp_id = _positive_int(args.get("id"), "id")
        comment = _body_text(args.get("comment"), "comment", MAX_WRITE_TEXT)
        payload = self.request("POST", f"/work_packages/{wp_id}/activities", None, {"comment": {"raw": comment}})
        return self._scrubbed({"work_package_id": wp_id, "activity": _activity(payload)})

    def list_statuses_types_priorities(self, args: dict) -> dict:
        _reject_unknown(args, set())
        out = {}
        for key, path in (("statuses", "/statuses"), ("types", "/types"), ("priorities", "/priorities")):
            elements, _total = _elements(self._collection(path, 1, MAX_PAGE_SIZE))
            out[key] = [item for item in (_named(element) for element in elements) if item]
        return out

    def list_project_members(self, args: dict) -> dict:
        _reject_unknown(args, {"project"})
        project = _project(args.get("project"))
        project_payload = self.request("GET", f"/projects/{_seg(project)}")
        if not isinstance(project_payload, dict) or not isinstance(project_payload.get("id"), int):
            raise NullAxisError("NullAxis could not find that project")
        filters = [{"project": {"operator": "=", "values": [str(project_payload["id"])]}}]
        payload = self._collection("/memberships", 1, MAX_PAGE_SIZE, filters)
        elements, total = _elements(payload)
        members = []
        for item in elements:
            if not isinstance(item, dict):
                continue
            links = item.get("_links") if isinstance(item.get("_links"), dict) else {}
            principal = _href_id(links.get("principal")) or {}
            roles = links.get("roles") if isinstance(links.get("roles"), list) else []
            members.append({
                "membership_id": item.get("id") if isinstance(item.get("id"), int) else None,
                "user_id": principal.get("id"),
                "name": principal.get("name"),
                "roles": [role for role in (_href_id(link) for link in roles) if role],
            })
        return {"project": {"id": project_payload["id"], "identifier": str(project_payload.get("identifier") or project)[:64]},
                "total": total if total is not None else len(members), "members": members}

    def _scrubbed(self, value):
        text = json.dumps(value, ensure_ascii=False)
        cleaned = self.scrub(text)
        if cleaned == text:
            return value
        return json.loads(cleaned)

    def call(self, name: str, arguments: dict):
        methods = {
            "nullaxis_list_projects": self.list_projects,
            "nullaxis_list_work_packages": self.list_work_packages,
            "nullaxis_get_work_package": self.get_work_package,
            "nullaxis_create_work_package": self.create_work_package,
            "nullaxis_update_work_package": self.update_work_package,
            "nullaxis_add_comment": self.add_comment,
            "nullaxis_list_statuses_types_priorities": self.list_statuses_types_priorities,
            "nullaxis_list_project_members": self.list_project_members,
        }
        handler = methods.get(name)
        if handler is None:
            raise NullAxisError(f"Unknown tool: {name}")
        return handler(arguments or {})


def call_tool(name: str, arguments: dict):
    ensure_loaded()
    client = _state["client"]
    if client is None:
        raise NullAxisError(configured_reason())
    try:
        return client.call(name, arguments)
    except NullAxisError as exc:
        raise NullAxisError(client.scrub(str(exc)))
