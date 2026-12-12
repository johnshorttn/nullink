"""OpenAI-compatible chat completions, plus the OpenAI Responses API.

Used for OpenAI (chat or responses), xAI (api.x.ai/v1, chat), and DeepSeek (chat).
"""
from __future__ import annotations

import json

from nullchat_hub.adapters.base import Reply, parse_usage
from nullchat_hub.context import TurnContext
from nullchat_hub.http_json import request_json


class OpenAICompatAdapter:
    def __init__(self, *, model: str, base_url: str, api_key: str, style: str = "chat",
                 timeout: float = 60.0, opener=None, redact_with=None):
        if style not in ("chat", "responses"):
            raise ValueError("style must be chat or responses")
        self.model = model
        self.base_url = base_url
        self.api_key = api_key
        self.style = style
        self.timeout = timeout
        self.opener = opener
        self.redact_with = redact_with

    def payload(self, ctx: TurnContext) -> dict:
        model = ctx.model or self.model
        if self.style == "responses":
            return {
                "model": model,
                "max_output_tokens": ctx.max_output_tokens,
                "instructions": ctx.system,
                "input": [{"role": "user", "content": ctx.transcript}],
            }
        return {
            "model": model,
            "max_tokens": ctx.max_output_tokens,
            "messages": [
                {"role": "system", "content": ctx.system},
                {"role": "user", "content": ctx.transcript},
            ],
        }

    def send(self, ctx: TurnContext) -> Reply:
        payload = self.payload(ctx)
        headers = {"Authorization": f"Bearer {self.api_key}"}
        data = request_json(
            "POST", self.base_url, payload, headers, self.timeout,
            opener=self.opener, redact_with=self.redact_with,
        )
        if self.style == "responses":
            text = _responses_text(data)
        else:
            text = _chat_text(data)
        return Reply(text=text.strip(), usage=parse_usage(data.get("usage")), model=str(data.get("model") or payload["model"]))

    def payload_json(self, ctx: TurnContext) -> str:
        return json.dumps(self.payload(ctx), ensure_ascii=False)


def _chat_text(data: dict) -> str:
    choices = data.get("choices") or []
    if choices and isinstance(choices[0], dict):
        message = choices[0].get("message") or {}
        return str(message.get("content") or "")
    return ""


def _responses_text(data: dict) -> str:
    if isinstance(data.get("output_text"), str) and data["output_text"]:
        return data["output_text"]
    chunks: list[str] = []
    for item in data.get("output") or []:
        if not isinstance(item, dict):
            continue
        content = item.get("content")
        if isinstance(content, str):
            chunks.append(content)
            continue
        for part in content or []:
            if isinstance(part, dict) and part.get("text"):
                chunks.append(str(part["text"]))
    return "".join(chunks)
