"""Slack-agent adapter.

Grok Bot agents have no model API. The hub posts an @mention as that agent's
Slack bot (chat.postMessage) into one thread per room. The agent's reply
comes back later as a signed Slack event, forwarded by the existing events
router to POST /api/v1/slack/reply. The post does not reserve budget.
"""
from __future__ import annotations

from nullchat_hub.context import TurnContext


class SlackAgentAdapter:
    """Per-room Slack thread. The reply arrives later as a signed Slack event, not from send()."""

    kind = "slack"

    def __init__(self, bot_id: str):
        self.bot_id = bot_id

    def payload(self, ctx: TurnContext) -> dict:
        return {
            "adapter": "slack",
            "bot_id": self.bot_id,
            "delivery": "chat.postMessage into the per-room Slack thread",
            "reply": "signed Slack event forwarded by the events router",
            "note": ctx.transcript[:200],
        }

    def send(self, ctx: TurnContext):
        raise RuntimeError("slack replies arrive on /api/v1/slack/reply, not from send()")
