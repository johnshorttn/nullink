"""Hub configuration. Keys are file paths, never key values.

Guard numbers and the monthly cap have hard ceilings. A config file may
lower them. It cannot raise the monthly cap above $25.00, the reply cap
above 600 tokens, the per-chain bot limit above 6, the bot-to-bot limit
above 3, or the chain lifetime above 30 minutes.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from nullchat_hub.money import (
    DEFAULT_MONTHLY_MICROS,
    DEFAULT_ROOM_DAILY_MICROS,
    HARD_MONTHLY_MICROS,
    parse_usd_micros,
)

NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_FORBIDDEN = frozenset({
    "api_key", "apikey", "key", "secret", "token", "password", "authorization",
})

MAX_BOT_TURNS = 6
MAX_CONSECUTIVE_B2B = 3
REPLY_MAX_TOKENS = 600
API_TURNS_PER_HOUR = 10
SLACK_TURNS_PER_HOUR = 3
CHAIN_LIMIT_SECONDS = 30 * 60
HISTORY_MESSAGES = 40
HISTORY_CHARS = 12_000

DEFAULT_URLS = {
    "anthropic": "https://api.anthropic.com/v1/messages",
    "openai": "https://api.openai.com/v1/chat/completions",
    "xai": "https://api.x.ai/v1/chat/completions",
    "deepseek": "https://api.deepseek.com/chat/completions",
}


@dataclass(frozen=True)
class Price:
    model: str
    in_per_million: int  # micro-USD per 1,000,000 input tokens
    out_per_million: int


@dataclass(frozen=True)
class Bot:
    id: str
    name: str
    kind: str  # api | slack
    provider: str
    model: str
    persona: str
    aliases: tuple[str, ...]
    key_file: str
    key_file_env: str
    base_url: str
    api_style: str  # chat | responses | messages
    max_output_tokens: int
    turns_per_hour: int
    timeout_seconds: float

    @property
    def match_names(self) -> set[str]:
        names = {self.id.casefold(), self.name.casefold()}
        names.update(alias.casefold() for alias in self.aliases)
        return names


@dataclass(frozen=True)
class Settings:
    listen_host: str
    listen_port: int
    db_path: str
    gate_secret_file: str
    monthly_cap_micros: int
    room_daily_cap_micros: int
    max_bot_turns: int
    max_consecutive_b2b: int
    reply_max_tokens: int
    chain_limit_seconds: int
    api_turns_per_hour: int
    slack_turns_per_hour: int
    history_messages: int
    history_chars: int
    repeat_ratio: float
    bots: tuple[Bot, ...]
    prices: dict[str, Price] = field(default_factory=dict)
    human_name: str = "John"
    human_id: str = "john"
    timezone: str = "America/New_York"
    slack_channel: str = ""
    slack_api_base: str = "https://slack.com/api"
    slack_hook_secret_file: str = ""
    slack_tokens: dict = field(default_factory=dict)

    def slack_user_id(self, bot_id: str) -> str:
        item = self.slack_tokens.get(bot_id) or {}
        return str(item.get("user_id") or "")

    def bot(self, bot_id: str) -> Bot | None:
        for item in self.bots:
            if item.id == bot_id:
                return item
        return None

    def price_for(self, model: str) -> Price | None:
        return self.prices.get(model)


def _reject_secret_fields(raw: dict, where: str) -> None:
    if not isinstance(raw, dict):
        return
    for key in raw:
        if str(key).casefold().replace("-", "_") in _FORBIDDEN:
            raise ValueError(f"{where} must not contain {key}; put keys in files")


def _clamp_int(raw: dict, key: str, default: int, ceiling: int) -> int:
    value = raw.get(key, default)
    try:
        value = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{key} must be an integer") from exc
    if value < 1:
        raise ValueError(f"{key} must be >= 1")
    return min(value, ceiling)


def _bot(raw: dict, *, api_ceiling: int, slack_ceiling: int, reply_ceiling: int) -> Bot:
    if not isinstance(raw, dict):
        raise ValueError("roster bot must be an object")
    _reject_secret_fields(raw, "roster bot")
    bot_id = str(raw.get("id") or "").strip()
    name = str(raw.get("name") or "").strip()
    if not NAME_RE.match(bot_id):
        raise ValueError(f"bad bot id {bot_id!r}")
    if not name or len(name) > 64:
        raise ValueError(f"bot {bot_id} needs a name")
    kind = str(raw.get("kind") or "").strip().lower()
    if kind not in ("api", "slack"):
        raise ValueError(f"bot {bot_id} kind must be api or slack")
    provider = str(raw.get("provider") or ("slack" if kind == "slack" else "")).strip().lower()
    if kind == "api" and provider not in DEFAULT_URLS:
        raise ValueError(f"bot {bot_id} has unknown provider {provider!r}")
    model = str(raw.get("model") or "").strip()
    if kind == "api" and not model:
        raise ValueError(f"bot {bot_id} needs a model")
    aliases = []
    for alias in raw.get("aliases") or []:
        alias = str(alias).strip()
        if not alias or len(alias) > 64:
            raise ValueError(f"bot {bot_id} has a bad alias")
        aliases.append(alias)
    if name not in aliases:
        aliases.append(name)
    style = str(raw.get("api_style") or ("messages" if provider == "anthropic" else "chat")).strip().lower()
    if kind == "api" and style not in ("chat", "responses", "messages"):
        raise ValueError(f"bot {bot_id} api_style must be chat, responses, or messages")
    if kind == "slack":
        style = "slack"
        provider = "slack"
    rate_ceiling = slack_ceiling if kind == "slack" else api_ceiling
    rate_default = rate_ceiling
    turns = raw.get("turns_per_hour", rate_default)
    try:
        turns = int(turns)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"bot {bot_id} turns_per_hour must be an integer") from exc
    if turns < 1:
        raise ValueError(f"bot {bot_id} turns_per_hour must be >= 1")
    turns = min(turns, rate_ceiling)
    max_out = raw.get("max_output_tokens", reply_ceiling)
    try:
        max_out = int(max_out)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"bot {bot_id} max_output_tokens must be an integer") from exc
    if max_out < 1:
        raise ValueError(f"bot {bot_id} max_output_tokens must be >= 1")
    max_out = min(max_out, reply_ceiling)
    base_url = str(raw.get("base_url") or DEFAULT_URLS.get(provider) or "").strip()
    timeout = raw.get("timeout_seconds", 60)
    try:
        timeout = float(timeout)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"bot {bot_id} timeout_seconds must be a number") from exc
    if timeout < 1:
        raise ValueError(f"bot {bot_id} timeout_seconds must be >= 1")
    return Bot(
        id=bot_id,
        name=name,
        kind=kind,
        provider=provider,
        model=model,
        persona=str(raw.get("persona") or "").strip(),
        aliases=tuple(aliases),
        key_file=str(raw.get("key_file") or "").strip(),
        key_file_env=str(raw.get("key_file_env") or "").strip(),
        base_url=base_url,
        api_style=style,
        max_output_tokens=max_out,
        turns_per_hour=turns,
        timeout_seconds=timeout,
    )


def _prices(raw) -> dict[str, Price]:
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise ValueError("prices must be an object of model -> {in, out}")
    prices = {}
    for model, item in raw.items():
        model = str(model).strip()
        if not model or len(model) > 128:
            raise ValueError("price model name is empty or too long")
        if not isinstance(item, dict):
            raise ValueError(f"prices.{model} must be an object with in and out")
        prices[model] = Price(
            model=model,
            in_per_million=parse_usd_micros(item.get("in", 0), name=f"prices.{model}.in"),
            out_per_million=parse_usd_micros(item.get("out", 0), name=f"prices.{model}.out"),
        )
    return prices


def _slack_settings(data: dict) -> dict:
    raw = data.get("slack") or {}
    if not isinstance(raw, dict):
        raise ValueError("slack must be an object")
    _reject_secret_fields(raw, "slack")
    tokens = {}
    for bot_id, item in (raw.get("tokens") or {}).items():
        bot_id = str(bot_id).strip()
        if not NAME_RE.match(bot_id):
            raise ValueError(f"bad slack bot id {bot_id!r}")
        if not isinstance(item, dict):
            raise ValueError(f"slack.tokens.{bot_id} must be an object")
        _reject_secret_fields(item, f"slack.tokens.{bot_id}")
        user_id = str(item.get("user_id") or "").strip()
        if user_id and not re.fullmatch(r"[A-Z0-9]{1,32}", user_id):
            raise ValueError(f"slack.tokens.{bot_id}.user_id must be a Slack user id")
        tokens[bot_id] = {
            "token_file": str(item.get("token_file") or "").strip(),
            "token_file_env": str(item.get("token_file_env") or "").strip(),
            "user_id": user_id,
        }
    api_base = str(raw.get("api_base") or "https://slack.com/api").strip().rstrip("/")
    if api_base and not api_base.startswith("https://") and not api_base.startswith("http://127.0.0.1"):
        raise ValueError("slack.api_base must be https or a loopback test server")
    return {
        "slack_channel": str(raw.get("channel") or "").strip(),
        "slack_api_base": api_base or "https://slack.com/api",
        "slack_hook_secret_file": str(raw.get("hook_secret_file") or "").strip(),
        "slack_tokens": tokens,
    }


def from_dict(data: dict, *, base_dir: Path | None = None) -> Settings:
    if not isinstance(data, dict):
        raise ValueError("config must be an object")
    _reject_secret_fields(data, "config")
    monthly = parse_usd_micros(data.get("monthly_cap_usd", "25.00"), name="monthly_cap_usd")
    if monthly < 1:
        raise ValueError("monthly_cap_usd must be > 0")
    if monthly > HARD_MONTHLY_MICROS:
        raise ValueError("monthly_cap_usd cannot exceed 25.00")
    daily = parse_usd_micros(data.get("room_daily_cap_usd", "0.50"), name="room_daily_cap_usd")
    if daily < 1:
        raise ValueError("room_daily_cap_usd must be > 0")
    if daily > monthly:
        raise ValueError("room_daily_cap_usd cannot exceed the monthly cap")
    listen = str(data.get("listen") or "127.0.0.1:8792").strip()
    host, sep, port_s = listen.rpartition(":")
    if not sep:
        raise ValueError("listen must be host:port")
    if host not in ("127.0.0.1", "::1", "localhost"):
        raise ValueError("listen must be a loopback address; expose the hub through the Nullink gate")
    try:
        port = int(port_s)
    except ValueError as exc:
        raise ValueError("listen port must be an integer") from exc
    if not 1 <= port <= 65535:
        raise ValueError("listen port is out of range")
    roster_raw = data.get("roster")
    roster_file = str(data.get("roster_file") or "").strip()
    if roster_raw is None:
        if not roster_file:
            raise ValueError("config needs roster or roster_file")
        path = Path(roster_file)
        if not path.is_absolute() and base_dir is not None:
            path = base_dir / path
        roster_raw = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(roster_raw, dict):
        roster_list = roster_raw.get("bots")
    else:
        roster_list = roster_raw
    if not isinstance(roster_list, list) or not roster_list:
        raise ValueError("roster bots must be a non-empty list")
    reply_cap = _clamp_int(data, "reply_max_tokens", REPLY_MAX_TOKENS, REPLY_MAX_TOKENS)
    api_rate = _clamp_int(data, "api_turns_per_hour", API_TURNS_PER_HOUR, API_TURNS_PER_HOUR)
    slack_rate = _clamp_int(data, "slack_turns_per_hour", SLACK_TURNS_PER_HOUR, SLACK_TURNS_PER_HOUR)
    bots = []
    seen = set()
    for raw in roster_list:
        bot = _bot(raw, api_ceiling=api_rate, slack_ceiling=slack_rate, reply_ceiling=reply_cap)
        if bot.id in seen:
            raise ValueError(f"duplicate bot {bot.id}")
        seen.add(bot.id)
        bots.append(bot)
    ratio = data.get("repeat_ratio", 0.9)
    try:
        ratio = float(ratio)
    except (TypeError, ValueError) as exc:
        raise ValueError("repeat_ratio must be a number") from exc
    if not 0.5 <= ratio <= 1:
        raise ValueError("repeat_ratio must be between 0.5 and 1")
    tz = str(data.get("timezone") or "America/New_York").strip()
    if tz != "America/New_York":
        raise ValueError("timezone must be America/New_York")
    return Settings(
        listen_host=host,
        listen_port=port,
        db_path=str(data.get("db") or "/var/lib/nullchat/hub.sqlite").strip(),
        gate_secret_file=str(data.get("gate_secret_file") or "").strip(),
        monthly_cap_micros=monthly if "monthly_cap_usd" in data else DEFAULT_MONTHLY_MICROS,
        room_daily_cap_micros=daily if "room_daily_cap_usd" in data else DEFAULT_ROOM_DAILY_MICROS,
        max_bot_turns=_clamp_int(data, "max_bot_turns", MAX_BOT_TURNS, MAX_BOT_TURNS),
        max_consecutive_b2b=_clamp_int(data, "max_consecutive_b2b", MAX_CONSECUTIVE_B2B, MAX_CONSECUTIVE_B2B),
        reply_max_tokens=reply_cap,
        chain_limit_seconds=_clamp_int(
            data, "chain_limit_minutes", CHAIN_LIMIT_SECONDS // 60, CHAIN_LIMIT_SECONDS // 60
        ) * 60,
        api_turns_per_hour=api_rate,
        slack_turns_per_hour=slack_rate,
        history_messages=_clamp_int(data, "history_messages", HISTORY_MESSAGES, HISTORY_MESSAGES),
        history_chars=_clamp_int(data, "history_chars", HISTORY_CHARS, 24_000),
        repeat_ratio=ratio,
        bots=tuple(bots),
        prices=_prices(data.get("prices")),
        human_name=str(data.get("human_name") or "John").strip() or "John",
        human_id=str(data.get("human_id") or "john").strip() or "john",
        **_slack_settings(data),
    )


def load(path: str | Path) -> Settings:
    path = Path(path)
    data = json.loads(path.read_text(encoding="utf-8"))
    return from_dict(data, base_dir=path.parent)
