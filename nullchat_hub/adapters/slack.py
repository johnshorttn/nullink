"""Slack-agent adapter. Milestone 1 is the interface only.

Milestone 2 will post the triggering @mention into a per-room Slack thread
through the existing Nullink Slack router. The agent's reply comes back later
as a signed Slack event, and the hub inserts it as that bot's message under
the same turn guards and the same budget ledger.

`send` does not open a socket and does not spend money. The turn runner treats
`SlackNotReady` as a skip, not as a provider call.
"""
from __future__ import annotations

from nullchat_hub.adapters.base import SlackNotReady
from nullchat_hub.context import TurnContext


class SlackAgentAdapter:
    """Slack-agent stub for milestone 1.

    Milestone 2 will post the triggering @mention into a per-room Slack thread
    through the existing Nullink Slack router. The agent's reply comes back
    later as a signed Slack event, and the hub inserts it as that bot's
    message under the same turn guards and the same budget ledger.

    send() does not open a socket and does not spend money.
    """

    kind = "slack"

    def __init__(self, bot_id: str):
        self.bot_id = bot_id

    def payload(self, ctx: TurnContext) -> dict:
        """The M2 handoff, documented here so the interface is stable. Not sent anywhere."""
        return {
            "adapter": "slack",
            "milestone": 2,
            "bot_id": self.bot_id,
            "delivery": "post @mention into the per-room Slack thread via the existing router",
            "reply": "arrives later as a signed Slack event",
            "note": ctx.transcript[:200],
        }

    def send(self, ctx: TurnContext):
        raise SlackNotReady(self.bot_id)
