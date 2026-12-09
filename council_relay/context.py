"""Trim recent council lines to a token budget. 4 characters ≈ 1 token."""
from __future__ import annotations


def estimate_tokens(text: str) -> int:
    return max(1, (len(text) + 3) // 4) if text else 0


def trim(lines: list[str], budget: int, trigger: str) -> str:
    """Keep the newest lines that fit, and always keep a (possibly cut) trigger."""
    budget = max(1, int(budget))
    kept: list[str] = []
    used = 0
    trigger_cost = estimate_tokens(trigger)
    if trigger_cost > budget:
        chars = max(1, budget * 4)
        trigger = trigger[:chars]
        trigger_cost = estimate_tokens(trigger)
    for line in reversed(lines):
        if line == trigger and not kept:
            continue
        cost = estimate_tokens(line)
        if used + cost + trigger_cost > budget and kept:
            break
        if used + cost + trigger_cost > budget and not kept:
            continue
        kept.append(line)
        used += cost
    kept.reverse()
    if trigger not in kept:
        kept.append(trigger)
    return "\n".join(kept)
