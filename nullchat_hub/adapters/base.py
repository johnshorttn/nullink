"""One adapter interface: send(context) -> reply + usage."""
from __future__ import annotations

from dataclasses import dataclass

from nullchat_hub.context import TurnContext


@dataclass(frozen=True)
class Usage:
    """Provider-reported tokens. A missing field is None, which means the usage is incomplete."""

    input_tokens: int | None
    output_tokens: int | None

    def complete(self) -> bool:
        return (self.input_tokens is not None and self.output_tokens is not None
                and self.input_tokens >= 0 and self.output_tokens >= 0)


@dataclass(frozen=True)
class Reply:
    text: str
    usage: Usage | None
    model: str


class SlackNotReady(Exception):
    """The slack-agent adapter is a stub until milestone 2."""

    def __init__(self, bot_id: str):
        self.bot_id = bot_id
        super().__init__(
            f"slack agent {bot_id} is not connected (milestone 2: post the @mention into the "
            "room's Slack thread; the reply arrives as a signed Slack event)"
        )


def parse_usage(usage) -> Usage | None:
    """Return Usage when both token counts are present, else None (charge the full reservation)."""
    if not isinstance(usage, dict):
        return None
    incoming = usage.get("input_tokens", usage.get("prompt_tokens"))
    outgoing = usage.get("output_tokens", usage.get("completion_tokens"))
    if incoming is None or outgoing is None:
        return None
    try:
        incoming_i, outgoing_i = int(incoming), int(outgoing)
    except (TypeError, ValueError):
        return None
    if incoming_i < 0 or outgoing_i < 0:
        return None
    return Usage(incoming_i, outgoing_i)
