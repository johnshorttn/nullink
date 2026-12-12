"""@mention parsing for mention-only rooms.

A mention is `@Name` at the start of the text or after whitespace, so an
email address does not count. Matching is case-insensitive against the bot
id, display name, and aliases. `@everyone`, `@all`, and `@room` mean every
member of the room except the speaker.
"""
from __future__ import annotations

import re

_MENTION = re.compile(r"(?:^|(?<=\s))@([A-Za-z0-9_.-]+)")
_EVERYONE = frozenset({"everyone", "all", "room"})


def parse_mentions(text: str, bots: list, member_ids: list[str], speaker_id: str | None = None) -> list[str]:
    """Bot ids to invite, in mention order. Unknown names are ignored.

    `bots` are roster entries with id, name, aliases, and a match_names set.
    Only bots who are members of the room are returned. The speaker is never
    selected, so a bot cannot be asked to reply to itself.
    """
    by_token: dict[str, str] = {}
    members = set(member_ids)
    for bot in bots:
        if bot.id not in members:
            continue
        for token in bot.match_names:
            by_token.setdefault(token, bot.id)
    found = _MENTION.findall(text or "")
    if any(token.casefold() in _EVERYONE for token in found):
        return [bot_id for bot_id in member_ids if bot_id != speaker_id and bot_id in by_token.values()]
    chosen: list[str] = []
    for token in found:
        bot_id = by_token.get(token.casefold())
        if bot_id and bot_id != speaker_id and bot_id not in chosen:
            chosen.append(bot_id)
    return chosen
