"""Load provider keys and scrub them from errors. Never log a key."""
from __future__ import annotations

import os
import re
from pathlib import Path

# Common key shapes plus a bearer token. Real values also get an exact-string scrub.
_SECRET_RE = re.compile(
    r"(?i)(?:sk-[a-z0-9_\-]{8,}|sk-ant-[a-z0-9_\-]{8,}|xai-[a-z0-9_\-]{8,}|"
    r"AIza[0-9A-Za-z_\-]{10,}|key-[a-z0-9_\-]{8,}|"
    r"bearer\s+[a-z0-9._\-]{8,})"
)


def load_secret(env_name: str = "", file_path: str = "") -> str | None:
    """Return a key from the environment or a root-owned file. Empty means unset."""
    if env_name:
        value = os.environ.get(env_name, "").strip()
        if value:
            return value
    if file_path:
        try:
            value = Path(file_path).read_text(encoding="utf-8").strip()
        except OSError:
            return None
        if value:
            return value
    return None


def secret_present(env_name: str = "", file_path: str = "") -> bool:
    return load_secret(env_name, file_path) is not None


def header_secrets(headers: dict | None) -> list[str]:
    found: list[str] = []
    for key, value in (headers or {}).items():
        if str(key).lower() in ("authorization", "x-api-key", "x-goog-api-key"):
            text = str(value).strip()
            if text:
                found.append(text)
            parts = text.split(None, 1)
            if len(parts) == 2 and parts[0].lower() == "bearer" and parts[1]:
                found.append(parts[1])
    return found


def redact_known(text: str, values: tuple | list) -> str:
    """Scrub exact secret values only. For room text, where the key-shape patterns would eat normal words."""
    out = str(text)
    for value in values:
        if value and len(value) >= 6:
            out = out.replace(value, "[redacted]")
    return out


def redact(text: str, extras: tuple | list = ()) -> str:
    out = _SECRET_RE.sub("[redacted]", str(text))
    for extra in extras:
        extra = str(extra or "")
        if len(extra) >= 6:
            out = out.replace(extra, "[redacted]")
    return out
