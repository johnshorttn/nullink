"""Append-only audit of relay calls. Tokens and cost only; never a secret or prompt."""
from __future__ import annotations

import json
import os
import time
from pathlib import Path

from council_relay.secrets import redact


def write(path: Path, event: dict, extras: tuple | list = ()) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    row = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    for key, value in event.items():
        if key in ("text", "prompt", "transcript", "authorization", "api_key", "key"):
            continue
        if isinstance(value, str):
            value = redact(value, extras)[:500]
        row[key] = value
    line = json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        os.write(fd, line.encode("utf-8"))
    finally:
        os.close(fd)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
