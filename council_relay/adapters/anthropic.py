"""Anthropic Messages API."""
from __future__ import annotations

from council_relay.adapters.base import Reply
from council_relay.config import Participant
from council_relay.http_json import request_json
from council_relay.secrets import load_secret


class AnthropicAdapter:
    kind = "sync"

    def __init__(self, seat: Participant, opener=None):
        self.seat = seat
        self.opener = opener

    def complete(self, system: str, transcript: str, participant: Participant) -> Reply:
        key = load_secret(participant.key_env, participant.key_file)
        if not key:
            raise RuntimeError("missing_key")
        payload = {
            "model": participant.model or "claude-haiku-4-5",
            "max_tokens": participant.max_output_tokens,
            "system": system,
            "messages": [{"role": "user", "content": transcript}],
        }
        headers = {"x-api-key": key, "anthropic-version": "2023-06-01"}
        data = request_json(
            "POST", participant.base_url, payload, headers,
            participant.timeout_seconds, opener=self.opener,
        )
        parts = data.get("content") or []
        text = "".join(str(p.get("text") or "") for p in parts if isinstance(p, dict))
        usage = data.get("usage") or {}
        return Reply(
            text=text.strip(),
            prompt_tokens=int(usage.get("input_tokens") or 0),
            completion_tokens=int(usage.get("output_tokens") or 0),
            model=str(data.get("model") or payload["model"]),
            provider="anthropic",
        )
