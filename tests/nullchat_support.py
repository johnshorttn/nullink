"""Shared fixtures for Nullchat tests. No network."""
from __future__ import annotations

import json
from pathlib import Path

from nullchat_hub.adapters.base import Reply, Usage
from nullchat_hub.adapters.slack import SlackAgentAdapter
from nullchat_hub.config import from_dict
from nullchat_hub.secrets import KeyStore, SecretValue


def bot(bot_id, name, provider="anthropic", model="m", kind="api", **extra):
    raw = {
        "id": bot_id,
        "name": name,
        "kind": kind,
        "provider": provider if kind == "api" else "slack",
        "model": model if kind == "api" else "",
        "persona": extra.get("persona", f"{name} is in the room."),
        "aliases": extra.get("aliases", [name]),
        "api_style": extra.get("api_style", "messages" if provider == "anthropic" else "chat"),
        "max_output_tokens": extra.get("max_output_tokens", 600),
        "turns_per_hour": extra.get("turns_per_hour", 3 if kind == "slack" else 10),
        "key_file": extra.get("key_file", ""),
        "key_file_env": extra.get("key_file_env", ""),
        "base_url": extra.get("base_url", ""),
    }
    if kind == "slack":
        raw.pop("model")
    return raw


def make_settings(tmp: Path, bots, prices, **overrides):
    data = {
        "listen": "127.0.0.1:8792",
        "db": str(tmp / "hub.sqlite"),
        "monthly_cap_usd": "25.00",
        "room_daily_cap_usd": "0.50",
        "prices": prices,
        "roster": {"bots": bots},
    }
    data.update(overrides)
    return from_dict(data)


def keys_for(cfg, value="test-key-not-real"):
    values = {}
    for item in cfg.bots:
        values[item.id] = SecretValue(value) if item.kind == "api" and value else None
    return KeyStore(values)


class FakeAdapter:
    def __init__(self, text="ok", usage=(1, 1), on_send=None):
        self.text = text
        self.usage = usage
        self.on_send = on_send
        self.calls = []

    def payload(self, ctx):
        return {
            "model": ctx.model,
            "max_tokens": ctx.max_output_tokens,
            "system": ctx.system,
            "transcript": ctx.transcript,
        }

    def payload_json(self, ctx):
        return json.dumps(self.payload(ctx), ensure_ascii=False)

    def send(self, ctx):
        self.calls.append(ctx)
        if self.on_send:
            self.on_send(ctx)
        text = self.text.pop(0) if isinstance(self.text, list) else self.text
        usage = None if self.usage is None else Usage(int(self.usage[0]), int(self.usage[1]))
        return Reply(text=text, usage=usage, model=ctx.model)


def adapter_map(cfg, factory=None):
    """factory(bot) -> adapter. Slack bots get the real stub."""
    out = {}
    for item in cfg.bots:
        if item.kind == "slack":
            out[item.id] = SlackAgentAdapter(item.id)
        elif factory:
            out[item.id] = factory(item)
        else:
            out[item.id] = FakeAdapter()
    return out
