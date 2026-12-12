"""Provider adapters behind one send(context) interface."""
from __future__ import annotations

from nullchat_hub.adapters.anthropic import AnthropicAdapter
from nullchat_hub.adapters.base import Reply, SlackNotReady, Usage
from nullchat_hub.adapters.openai_compat import OpenAICompatAdapter
from nullchat_hub.adapters.slack import SlackAgentAdapter
from nullchat_hub.secrets import KeyStore

__all__ = [
    "AnthropicAdapter",
    "OpenAICompatAdapter",
    "Reply",
    "SlackAgentAdapter",
    "SlackNotReady",
    "Usage",
    "build_adapters",
]


def build_adapters(settings, keys: KeyStore, opener=None) -> dict:
    """One adapter per roster bot. API bots without a key still get an adapter; send will fail closed."""
    built = {}
    known = keys.secrets()
    for bot in settings.bots:
        if bot.kind == "slack":
            built[bot.id] = SlackAgentAdapter(bot.id)
            continue
        api_key = keys.reveal(bot.id) or ""
        if bot.provider == "anthropic" or bot.api_style == "messages":
            built[bot.id] = AnthropicAdapter(
                model=bot.model, base_url=bot.base_url, api_key=api_key,
                timeout=bot.timeout_seconds, opener=opener, redact_with=known,
            )
        else:
            style = "responses" if bot.api_style == "responses" else "chat"
            built[bot.id] = OpenAICompatAdapter(
                model=bot.model, base_url=bot.base_url, api_key=api_key, style=style,
                timeout=bot.timeout_seconds, opener=opener, redact_with=known,
            )
    return built
