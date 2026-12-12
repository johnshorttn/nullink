"""Load provider keys from files and scrub them from errors. Never log a key.

The file path comes from config, optionally overridden by an environment
variable that names the path (not the key). The key value is read once at
process start and kept in memory. It is never written to a log line, a
repr, or an exception message.
"""
from __future__ import annotations

import logging
import os
import re
from pathlib import Path

# Shapes we always scrub, plus the exact key strings loaded at start.
_SECRET_RE = re.compile(
    r"(?i)(?:sk-[a-z0-9_\-]{8,}|sk-ant-[a-z0-9_\-]{8,}|xai-[a-z0-9_\-]{8,}|"
    r"AIza[0-9A-Za-z_\-]{10,}|bearer\s+[a-z0-9._\-]{8,})"
)


class SecretValue:
    """A key that does not reveal itself through str or repr."""

    __slots__ = ("_value",)

    def __init__(self, value: str):
        self._value = value

    def reveal(self) -> str:
        return self._value

    def __repr__(self) -> str:
        return "SecretValue(redacted)"

    def __str__(self) -> str:
        return "SecretValue(redacted)"

    def __bool__(self) -> bool:
        return bool(self._value)


def header_secrets(headers: dict | None) -> list[str]:
    found: list[str] = []
    for key, value in (headers or {}).items():
        if str(key).lower() in ("authorization", "x-api-key"):
            text = str(value).strip()
            if text:
                found.append(text)
            parts = text.split(None, 1)
            if len(parts) == 2 and parts[0].lower() == "bearer" and parts[1]:
                found.append(parts[1])
    return found


def redact(text: str, extras: tuple | list = ()) -> str:
    out = _SECRET_RE.sub("[redacted]", str(text))
    for extra in extras:
        extra = str(extra or "")
        if len(extra) >= 6:
            out = out.replace(extra, "[redacted]")
    return out


def read_key_file(path: str) -> SecretValue | None:
    """Read one key file. Missing, unreadable, or empty means unset. Does not log the path contents."""
    if not path:
        return None
    try:
        raw = Path(path).read_text(encoding="utf-8")
    except OSError:
        return None
    value = raw.strip()
    if not value:
        return None
    return SecretValue(value)


def resolve_key_path(key_file: str, key_file_env: str, environ: dict | None = None) -> str:
    """Path from the environment variable, when set, otherwise the config path.

    The environment variable holds a filesystem path, never the key itself.
    """
    env = os.environ if environ is None else environ
    if key_file_env:
        override = str(env.get(key_file_env) or "").strip()
        if override:
            return override
    return (key_file or "").strip()


class KeyStore:
    """Keys loaded once. `present` is safe to log; `reveal` is not."""

    def __init__(self, values: dict[str, SecretValue | None]):
        self._values = dict(values)

    def present(self, bot_id: str) -> bool:
        return bool(self._values.get(bot_id))

    def reveal(self, bot_id: str) -> str | None:
        secret = self._values.get(bot_id)
        if not secret:
            return None
        return secret.reveal()

    def secrets(self) -> list[str]:
        out = []
        for secret in self._values.values():
            if secret:
                out.append(secret.reveal())
        return out

    def redact(self, text: str, extras: tuple | list = ()) -> str:
        return redact(text, tuple(self.secrets()) + tuple(extras))

    def logging_filter(self) -> logging.Filter:
        store = self

        class _Filter(logging.Filter):
            def filter(self, record: logging.LogRecord) -> bool:
                record.msg = store.redact(record.getMessage())
                record.args = ()
                return True

        return _Filter()

    def __repr__(self) -> str:
        present = sorted(bot for bot, secret in self._values.items() if secret)
        return f"KeyStore(present={present})"


def load_keys(bots, environ: dict | None = None) -> KeyStore:
    values: dict[str, SecretValue | None] = {}
    for bot in bots:
        if bot.kind != "api":
            values[bot.id] = None
            continue
        path = resolve_key_path(bot.key_file, bot.key_file_env, environ)
        values[bot.id] = read_key_file(path)
    return KeyStore(values)
