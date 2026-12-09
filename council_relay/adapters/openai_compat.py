"""OpenAI-compatible chat completions: OpenAI, xAI, DeepSeek, and a local endpoint."""
from __future__ import annotations

from council_relay.adapters.base import Reply
from council_relay.config import Participant
from council_relay.http_json import request_json
from council_relay.secrets import load_secret


class OpenAICompatAdapter:
    kind = "sync"

    def __init__(self, seat: Participant, opener=None):
        self.seat = seat
        self.opener = opener

    def complete(self, system: str, transcript: str, participant: Participant) -> Reply:
        key = load_secret(participant.key_env, participant.key_file)
        if not key and participant.key_required:
            raise RuntimeError("missing_key")
        payload = {
            "model": participant.model or "gpt-4o-mini",
            "max_tokens": participant.max_output_tokens,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": transcript},
            ],
        }
        headers = {}
        if key:
            headers["Authorization"] = f"Bearer {key}"
        data = request_json(
            "POST", participant.base_url, payload, headers,
            participant.timeout_seconds, opener=self.opener,
        )
        choices = data.get("choices") or []
        text = ""
        if choices and isinstance(choices[0], dict):
            message = choices[0].get("message") or {}
            text = str(message.get("content") or "")
        usage = data.get("usage") or {}
        return Reply(
            text=text.strip(),
            prompt_tokens=int(usage.get("prompt_tokens") or 0),
            completion_tokens=int(usage.get("completion_tokens") or 0),
            model=str(data.get("model") or payload["model"]),
            provider=participant.provider,
        )
