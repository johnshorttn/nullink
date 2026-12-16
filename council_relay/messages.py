"""Read council lines from data/messages.jsonl. Ids are file line numbers, as in server.py."""
from __future__ import annotations

import json
from pathlib import Path

from council_relay.policy import RoomMessage


def read_new(path: Path, offset: int, lineno: int) -> tuple[list[RoomMessage], int, int]:
    try:
        data = path.read_bytes()
    except OSError:
        return [], offset, lineno
    if offset > len(data) or offset < 0:
        offset, lineno = 0, 0
    chunk = data[offset:]
    end = chunk.rfind(b"\n") + 1
    if end <= 0:
        return [], offset, lineno
    messages: list[RoomMessage] = []
    for raw in chunk[:end].split(b"\n")[:-1]:
        lineno += 1
        if not raw.strip():
            continue
        try:
            obj = json.loads(raw)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict):
            continue
        messages.append(RoomMessage(
            id=lineno,
            role=str(obj.get("role") or ""),
            text=str(obj.get("text") or ""),
            session_id=str(obj.get("session_id") or "morc"),
            ts=str(obj.get("ts") or ""),
            sender=str(obj.get("sender") or ""),
        ))
    return messages, offset + end, lineno
