"""Who speaks next, and when the relay must stay quiet.

Modes
  mentions     — reply only to @Name, or to @all / @council / @everyone
  round_robin  — one seated participant per triggering message
  moderator    — the moderator answers unless a message @mentions someone else

A human /stop halts the room until that same human sends /resume.
Bot messages cannot stop or resume the room. After max_turns bot replies
since the last human message, or after the same pair trades loop_pair_limit
replies, the relay waits for a human.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from council_relay.config import NAME_RE, Config, Participant

_PREFIX = re.compile(r"^\[([A-Za-z0-9_.-]{1,64})\]\s?")
_MENTION = re.compile(r"@([A-Za-z0-9_.-]+)")
_ALL = {"all", "council", "everyone"}


@dataclass
class RoomMessage:
    id: int
    role: str
    text: str
    session_id: str = "council"
    ts: str = ""
    sender: str = ""

    @property
    def prefix(self) -> str | None:
        match = _PREFIX.match(self.text or "")
        return match.group(1) if match else None

    @property
    def body(self) -> str:
        match = _PREFIX.match(self.text or "")
        return (self.text[match.end():] if match else (self.text or "")).strip()


@dataclass
class Kind:
    kind: str  # human, bot, external, control, ignore
    participant_id: str | None = None
    speaker: str = ""


@dataclass
class Spend:
    day: str = ""
    month: str = ""
    room_day_usd: float = 0.0
    month_usd: float = 0.0
    provider_day_usd: dict = field(default_factory=dict)
    rate_hits: list = field(default_factory=list)
    turns_since_human: int = 0
    rr_index: int = 0
    recent_speakers: list = field(default_factory=list)
    halted: bool = False
    posted_ids: list = field(default_factory=list)
    handled_ids: list = field(default_factory=list)
    cap_notices: dict = field(default_factory=dict)
    async_agents: dict = field(default_factory=dict)
    async_runs: dict = field(default_factory=dict)
    bootstrapped: bool = False
    offset: int = 0
    lineno: int = 0
    sub_day_turns: int = 0
    sub_month_turns: int = 0
    sub_seat_day: dict = field(default_factory=dict)
    sub_blocked: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "version": 1,
            "day": self.day,
            "month": self.month,
            "room_day_usd": self.room_day_usd,
            "month_usd": self.month_usd,
            "provider_day_usd": self.provider_day_usd,
            "rate_hits": self.rate_hits[-200:],
            "turns_since_human": self.turns_since_human,
            "rr_index": self.rr_index,
            "recent_speakers": self.recent_speakers[-50:],
            "halted": self.halted,
            "posted_ids": self.posted_ids[-5000:],
            "handled_ids": self.handled_ids[-5000:],
            "cap_notices": self.cap_notices,
            "async_agents": self.async_agents,
            "async_runs": self.async_runs,
            "bootstrapped": self.bootstrapped,
            "offset": self.offset,
            "lineno": self.lineno,
            "sub_day_turns": self.sub_day_turns,
            "sub_month_turns": self.sub_month_turns,
            "sub_seat_day": self.sub_seat_day,
            "sub_blocked": self.sub_blocked,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Spend":
        data = data if isinstance(data, dict) else {}
        spend = cls()
        for key in ("day", "month"):
            setattr(spend, key, str(data.get(key) or ""))
        for key in ("room_day_usd", "month_usd"):
            try:
                setattr(spend, key, float(data.get(key) or 0))
            except (TypeError, ValueError):
                setattr(spend, key, 0.0)
        spend.provider_day_usd = dict(data.get("provider_day_usd") or {})
        spend.rate_hits = [float(x) for x in (data.get("rate_hits") or [])]
        spend.turns_since_human = int(data.get("turns_since_human") or 0)
        spend.rr_index = int(data.get("rr_index") or 0)
        spend.recent_speakers = [str(x) for x in (data.get("recent_speakers") or [])]
        spend.halted = bool(data.get("halted"))
        spend.posted_ids = [int(x) for x in (data.get("posted_ids") or [])]
        spend.handled_ids = [int(x) for x in (data.get("handled_ids") or [])]
        spend.cap_notices = dict(data.get("cap_notices") or {})
        spend.async_agents = dict(data.get("async_agents") or {})
        spend.async_runs = dict(data.get("async_runs") or {})
        spend.bootstrapped = bool(data.get("bootstrapped"))
        spend.offset = int(data.get("offset") or 0)
        spend.lineno = int(data.get("lineno") or 0)
        spend.sub_day_turns = int(data.get("sub_day_turns") or 0)
        spend.sub_month_turns = int(data.get("sub_month_turns") or 0)
        spend.sub_seat_day = {str(k): int(v) for k, v in (data.get("sub_seat_day") or {}).items()}
        spend.sub_blocked = {str(k): str(v) for k, v in (data.get("sub_blocked") or {}).items()}
        return spend


def command_of(body: str) -> str | None:
    token = (body or "").strip().split(None, 1)[0].lower() if body else ""
    if token in ("/stop", "/resume"):
        return token[1:]
    return None


def classify(msg: RoomMessage, participants: list[Participant]) -> Kind:
    prefix = msg.prefix
    if prefix:
        if prefix.lower() == "council":
            return Kind("control", speaker="Council")
        for seat in participants:
            if prefix.lower() in seat.match_names:
                return Kind("bot", seat.id, prefix)
        return Kind("external", speaker=prefix)
    if msg.role == "user":
        return Kind("human", speaker="human")
    if msg.role == "agent" and msg.sender:
        # Bot bearer-token post (no "[name]" prefix): a bot speaking, never the human.
        who = msg.sender
        for seat in participants:
            if who.lower() in seat.match_names:
                return Kind("bot", seat.id, who)
        return Kind("external", speaker=who)
    return Kind("ignore", speaker=msg.role or "")


def mentions_of(body: str, participants: list[Participant]) -> list[str] | None:
    found = _MENTION.findall(body or "")
    if not found:
        return None
    if any(token.lower() in _ALL for token in found):
        return ["*"]
    ids: list[str] = []
    for token in found:
        low = token.lower()
        for seat in participants:
            if low in seat.match_names and seat.id not in ids:
                ids.append(seat.id)
    return ids


def select_responders(cfg: Config, spend: Spend, speaker_id: str | None,
                      mentions: list[str] | None) -> list[str]:
    seated = cfg.enabled_participants()
    seated_ids = [p.id for p in seated]

    def drop_speaker(ids: list[str]) -> list[str]:
        return [i for i in ids if i != speaker_id and i in seated_ids]

    if cfg.mode == "round_robin" and mentions is None:
        return _next_round(seated, spend, speaker_id)

    if mentions is None and cfg.mode == "moderator":
        mod = cfg.moderator
        if mod and mod != speaker_id and mod in seated_ids:
            return [mod]
        return []

    if not mentions:
        return []
    if mentions == ["*"]:
        chosen = drop_speaker(seated_ids)
    else:
        chosen = drop_speaker(mentions)
    remaining = cfg.max_turns - spend.turns_since_human
    if remaining < 1:
        return []
    return chosen[:remaining]


def _next_round(seated: list[Participant], spend: Spend, speaker_id: str | None) -> list[str]:
    if not seated:
        return []
    count = len(seated)
    for step in range(count):
        idx = (spend.rr_index + step) % count
        if seated[idx].id != speaker_id:
            spend.rr_index = (idx + 1) % count
            return [seated[idx].id]
    return []


def pair_blocked(recent: list[str], limit: int) -> bool:
    if limit < 2 or len(recent) < limit:
        return False
    window = recent[-limit:]
    return len(set(window)) <= 2


def cost_usd(cfg: Config, provider: str, prompt_tokens: int, completion_tokens: int,
             fallback_if_empty: bool = False) -> float:
    if prompt_tokens <= 0 and completion_tokens <= 0:
        return cfg.fallback(provider) if fallback_if_empty else 0.0
    price = cfg.price(provider)
    return (prompt_tokens * price["in"] + completion_tokens * price["out"]) / 1_000_000


def would_exceed(cfg: Config, spend: Spend, provider: str, estimate: float) -> str | None:
    if spend.room_day_usd + estimate > cfg.room_daily_usd + 1e-12:
        return "cap_room_daily"
    if spend.provider_day_usd.get(provider, 0.0) + estimate > cfg.provider_cap(provider) + 1e-12:
        return "cap_provider_daily"
    if spend.month_usd + estimate > cfg.monthly_usd + 1e-12:
        return "cap_monthly"
    return None


def add_spend(spend: Spend, provider: str, amount: float) -> None:
    spend.room_day_usd = max(0.0, spend.room_day_usd + amount)
    spend.month_usd = max(0.0, spend.month_usd + amount)
    current = float(spend.provider_day_usd.get(provider, 0.0))
    spend.provider_day_usd[provider] = max(0.0, current + amount)


def rollover(spend: Spend, day: str, month: str) -> None:
    if spend.day != day:
        spend.day = day
        spend.room_day_usd = 0.0
        spend.provider_day_usd = {}
        spend.cap_notices = {}
        spend.sub_day_turns = 0
        spend.sub_seat_day = {}
        spend.sub_blocked = {}
    if spend.month != month:
        spend.month = month
        spend.month_usd = 0.0
        spend.sub_month_turns = 0


def would_exceed_turns(cfg, spend: Spend, seat_id: str) -> str | None:
    """Subscription seats spend turns, not dollars."""
    if spend.sub_day_turns + 1 > cfg.subscription_daily_turns:
        return "cap_sub_daily"
    if int(spend.sub_seat_day.get(seat_id, 0)) + 1 > cfg.subscription_seat_daily_turns:
        return "cap_sub_seat_daily"
    if spend.sub_month_turns + 1 > cfg.subscription_monthly_turns:
        return "cap_sub_monthly"
    return None


def add_turn(spend: Spend, seat_id: str) -> None:
    spend.sub_day_turns += 1
    spend.sub_month_turns += 1
    spend.sub_seat_day[seat_id] = int(spend.sub_seat_day.get(seat_id, 0)) + 1


def allow_rate(spend: Spend, now: float, limit: int, window: float) -> bool:
    spend.rate_hits = [t for t in spend.rate_hits if now - t < window]
    if len(spend.rate_hits) >= limit:
        return False
    spend.rate_hits.append(now)
    return True


def valid_agent_name(name: str) -> bool:
    return bool(NAME_RE.match(name or ""))
