"""System prompt and recent-history transcript sent to a provider."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class TurnContext:
    bot_id: str
    model: str
    system: str
    transcript: str
    max_output_tokens: int

    @property
    def prompt_text(self) -> str:
        return self.system + "\n" + self.transcript


def system_prompt(*, name: str, persona: str, room_name: str, goal: str, members: list[str],
                  max_output_tokens: int) -> str:
    """Persona, the room's goal, who is here, and the rules for this room."""
    roster = ", ".join(members) if members else "(none)"
    persona = persona.strip() or "A participant in this room."
    goal = goal.strip() or "(no goal set)"
    return (
        f"You are {name}. {persona}\n"
        f"\n"
        f"Room: {room_name}\n"
        f"Goal: {goal}\n"
        f"\n"
        f"Members: {roster}\n"
        f"\n"
        f"Rules:\n"
        f"- Speak only as {name}. The room owner is John.\n"
        f"- A chain of replies starts only when John sends a message.\n"
        f"- Mention someone with @Name only to ask them something. @everyone asks every member.\n"
        f"- Stay on the room goal.\n"
        f"- Do not repeat a reply you or another member just gave.\n"
        f"- Keep this reply within {max_output_tokens} tokens.\n"
    )


def transcript(lines: list[tuple[str, str]], *, max_messages: int, max_chars: int) -> str:
    """Recent history as `Speaker: text` lines, oldest first, newest kept.

    `lines` is (speaker display name, text) in chronological order.
    """
    rendered = [f"{name}: {text}" for name, text in lines]
    if max_messages > 0:
        rendered = rendered[-max_messages:]
    while len(rendered) > 1 and sum(len(line) + 1 for line in rendered) > max_chars:
        rendered.pop(0)
    return "\n".join(rendered)


def normalize_reply(text: str) -> str:
    folded = (text or "").casefold()
    cleaned = []
    prev_space = False
    for ch in folded:
        if ch.isalnum() or ch == "@":
            cleaned.append(ch)
            prev_space = False
        elif not prev_space:
            cleaned.append(" ")
            prev_space = True
    return "".join(cleaned).strip()


def near_identical(a: str, b: str, ratio: float = 0.9) -> bool:
    """True when two replies are the same after light normalization, or almost the same."""
    import difflib
    na, nb = normalize_reply(a), normalize_reply(b)
    if na == nb:
        return True
    if not na or not nb:
        return False
    na, nb = na[:4000], nb[:4000]
    return difflib.SequenceMatcher(None, na, nb).ratio() >= ratio


def repeat_detected(texts: list[str], ratio: float = 0.9) -> bool:
    """The last three bot replies are pairwise near-identical."""
    if len(texts) < 3:
        return False
    last = texts[-3:]
    return (near_identical(last[0], last[1], ratio)
            and near_identical(last[1], last[2], ratio)
            and near_identical(last[0], last[2], ratio))
