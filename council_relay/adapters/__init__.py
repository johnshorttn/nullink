"""Pluggable provider adapters. Each seat is enabled on its own and holds its own key."""
from __future__ import annotations

from council_relay.adapters.anthropic import AnthropicAdapter
from council_relay.adapters.base import Reply
from council_relay.adapters.codex import CodexAdapter
from council_relay.adapters.cursor import CursorAdapter
from council_relay.adapters.gemini import GeminiAdapter
from council_relay.adapters.openai_compat import OpenAICompatAdapter
from council_relay.config import Config, Participant

_OPENAI = {"openai", "xai", "deepseek", "local"}


def build(cfg: Config, opener=None, runner=None) -> dict:
    """Build adapters for enabled seats. Disabled seats are not constructed."""
    out = {}
    for seat in cfg.enabled_participants():
        out[seat.id] = build_one(seat, opener=opener, runner=runner)
    return out


class SshSeat:
    """Marker. The relay queues an SSH job; this object does not call a provider."""

    kind = "ssh"


def build_one(seat: Participant, opener=None, runner=None):
    if seat.via == "ssh":
        return SshSeat()
    if seat.provider == "anthropic":
        return AnthropicAdapter(seat, opener=opener)
    if seat.provider in _OPENAI:
        return OpenAICompatAdapter(seat, opener=opener)
    if seat.provider == "gemini":
        return GeminiAdapter(seat, opener=opener)
    if seat.provider == "codex":
        return CodexAdapter(seat, runner=runner)
    if seat.provider == "cursor":
        return CursorAdapter(seat, opener=opener)
    raise ValueError(f"unknown provider {seat.provider}")
