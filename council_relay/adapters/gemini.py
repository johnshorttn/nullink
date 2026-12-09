"""Google Gemini generateContent. The key is a header, never a query parameter."""
from __future__ import annotations

from council_relay.config import Participant
from council_relay.http_json import request_json
from council_relay.secrets import load_secret
from council_relay.adapters.base import Reply


class GeminiAdapter:
    kind = "sync"

    def __init__(self, seat: Participant, opener=None):
        self.seat = seat
        self.opener = opener

    def complete(self, system: str, transcript: str, participant: Participant) -> Reply:
        key = load_secret(participant.key_env, participant.key_file)
        if not key:
            raise RuntimeError("missing_key")
        model = participant.model or "gemini-2.5-flash"
        url = participant.base_url.rstrip("/") + f"/models/{model}:generateContent"
        payload = {
            "systemInstruction": {"parts": [{"text": system}]},
            "contents": [{"role": "user", "parts": [{"text": transcript}]}],
            "generationConfig": {"maxOutputTokens": participant.max_output_tokens},
        }
        data = request_json(
            "POST", url, payload, {"x-goog-api-key": key},
            participant.timeout_seconds, opener=self.opener,
        )
        text = ""
        candidates = data.get("candidates") or []
        if candidates and isinstance(candidates[0], dict):
            parts = ((candidates[0].get("content") or {}).get("parts")) or []
            text = "".join(str(p.get("text") or "") for p in parts if isinstance(p, dict))
        usage = data.get("usageMetadata") or {}
        return Reply(
            text=text.strip(),
            prompt_tokens=int(usage.get("promptTokenCount") or 0),
            completion_tokens=int(usage.get("candidatesTokenCount") or 0),
            model=model,
            provider="gemini",
        )
