"""Anthropic Messages API. https://api.anthropic.com/v1/messages"""
from __future__ import annotations

import json

from nullchat_hub.adapters.base import Reply, parse_usage
from nullchat_hub.context import TurnContext
from nullchat_hub.http_json import request_json

API_VERSION = "2023-06-01"


class AnthropicAdapter:
    def __init__(self, *, model: str, base_url: str, api_key: str, timeout: float = 60.0,
                 opener=None, redact_with=None):
        self.model = model
        self.base_url = base_url
        self.api_key = api_key
        self.timeout = timeout
        self.opener = opener
        self.redact_with = redact_with

    def payload(self, ctx: TurnContext) -> dict:
        return {
            "model": ctx.model or self.model,
            "max_tokens": ctx.max_output_tokens,
            "system": ctx.system,
            "messages": [{"role": "user", "content": ctx.transcript}],
        }

    def send(self, ctx: TurnContext) -> Reply:
        payload = self.payload(ctx)
        headers = {"x-api-key": self.api_key, "anthropic-version": API_VERSION}
        data = request_json(
            "POST", self.base_url, payload, headers, self.timeout,
            opener=self.opener, redact_with=self.redact_with,
        )
        parts = data.get("content") or []
        text = "".join(str(part.get("text") or "") for part in parts if isinstance(part, dict))
        return Reply(text=text.strip(), usage=parse_usage(data.get("usage")), model=str(data.get("model") or payload["model"]))

    def payload_json(self, ctx: TurnContext) -> str:
        return json.dumps(self.payload(ctx), ensure_ascii=False)
