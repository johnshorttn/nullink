"""Council relay configuration. Keys are named, never stored in this file."""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
MODES = ("mentions", "round_robin", "moderator")
PROVIDERS = ("anthropic", "openai", "xai", "deepseek", "gemini", "local", "codex", "cursor")

# USD per 1,000,000 tokens. Estimates for the local cap, not an invoice.
DEFAULT_PRICES = {
    "anthropic": {"in": 1.00, "out": 5.00},
    "openai": {"in": 0.15, "out": 0.60},
    "xai": {"in": 0.20, "out": 0.50},
    "deepseek": {"in": 0.27, "out": 1.10},
    "gemini": {"in": 0.30, "out": 2.50},
    "local": {"in": 0.0, "out": 0.0},
    "codex": {"in": 1.50, "out": 6.00},
    "cursor": {"in": 3.00, "out": 15.00},
}

DEFAULT_URLS = {
    "anthropic": "https://api.anthropic.com/v1/messages",
    "openai": "https://api.openai.com/v1/chat/completions",
    "xai": "https://api.x.ai/v1/chat/completions",
    "deepseek": "https://api.deepseek.com/chat/completions",
    "gemini": "https://generativelanguage.googleapis.com/v1beta",
    "local": "",
}

KEY_OPTIONAL = {"local", "codex"}
# Subscription CLIs on the remote machine. API keys stay optional for these seats.
SSH_PROVIDERS = frozenset({"anthropic", "codex", "gemini", "cursor"})
SSH_TOOL = {"anthropic": "claude", "codex": "codex", "gemini": "gemini", "cursor": "cursor"}
_HOST_RE = re.compile(r"^[A-Za-z0-9._-]{1,253}$")
_USER_RE = re.compile(r"^[A-Za-z0-9._-]{1,32}$")


@dataclass
class Participant:
    id: str
    name: str
    provider: str
    enabled: bool
    persona: str
    model: str
    key_env: str
    key_file: str
    aliases: list[str] = field(default_factory=list)
    max_output_tokens: int = 500
    base_url: str = ""
    timeout_seconds: float = 60.0
    via: str = "api"
    machine: str = ""
    options: dict = field(default_factory=dict)

    @property
    def key_required(self) -> bool:
        if self.via == "ssh":
            return False
        return self.provider not in KEY_OPTIONAL

    @property
    def subscription(self) -> bool:
        return self.via == "ssh"

    @property
    def match_names(self) -> set[str]:
        names = {self.id.lower(), self.name.lower()}
        names.update(a.lower() for a in self.aliases)
        return names


@dataclass
class Config:
    enabled: bool = False
    room: str = "council"
    mode: str = "mentions"
    moderator: str = ""
    max_turns: int = 4
    loop_pair_limit: int = 4
    room_daily_usd: float = 0.50
    provider_daily_usd: float = 0.50
    monthly_usd: float = 25.0
    provider_daily_overrides: dict = field(default_factory=dict)
    rate_limit: int = 6
    rate_window_sec: float = 60.0
    context_token_budget: int = 3000
    context_messages: int = 40
    human_name: str = "John"
    nullink_url: str = "http://127.0.0.1:8766"
    state_dir: str = "/var/lib/nullink-council"
    messages_file: str = "/opt/nullink/data/messages.jsonl"
    poll_seconds: float = 45.0
    pricing: dict = field(default_factory=dict)
    fallback_usd: dict = field(default_factory=dict)
    subscription_daily_turns: int = 40
    subscription_monthly_turns: int = 400
    subscription_seat_daily_turns: int = 20
    machines: dict = field(default_factory=dict)
    participants: list[Participant] = field(default_factory=list)

    def participant(self, pid: str) -> Participant | None:
        for item in self.participants:
            if item.id == pid:
                return item
        return None

    def enabled_participants(self) -> list[Participant]:
        return [p for p in self.participants if p.enabled]

    def price(self, provider: str) -> dict:
        base = dict(DEFAULT_PRICES.get(provider) or {"in": 0.0, "out": 0.0})
        base.update(self.pricing.get(provider) or {})
        return {"in": float(base.get("in", 0.0)), "out": float(base.get("out", 0.0))}

    def provider_cap(self, provider: str) -> float:
        if provider in self.provider_daily_overrides:
            return float(self.provider_daily_overrides[provider])
        return float(self.provider_daily_usd)

    def fallback(self, provider: str) -> float:
        return float(self.fallback_usd.get(provider, 0.0))

    def machine_for(self, name: str):
        return self.machines.get(name)


def _num(data: dict, key: str, default, kind=float, low=0):
    value = data.get(key, default)
    try:
        value = kind(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{key} must be a number") from exc
    if value < low:
        raise ValueError(f"{key} must be >= {low}")
    return value


def _participant(raw: dict) -> Participant:
    if not isinstance(raw, dict):
        raise ValueError("participant must be an object")
    pid = str(raw.get("id") or "").strip()
    name = str(raw.get("name") or "").strip()
    provider = str(raw.get("provider") or "").strip().lower()
    if not NAME_RE.match(pid):
        raise ValueError(f"bad participant id {pid!r}")
    if not NAME_RE.match(name):
        raise ValueError(f"participant {pid} name must match [A-Za-z0-9_.-]{{1,64}}")
    if provider not in PROVIDERS:
        raise ValueError(f"participant {pid} has unknown provider {provider!r}")
    aliases = []
    for alias in raw.get("aliases") or []:
        alias = str(alias).strip()
        if not NAME_RE.match(alias):
            raise ValueError(f"participant {pid} has bad alias {alias!r}")
        aliases.append(alias)
    options = raw.get("options") if isinstance(raw.get("options"), dict) else {}
    # Known provider knobs live beside the seat so the example stays flat.
    for key in ("repository", "starting_ref", "auto_create_pr", "cursor_mode",
                "codex_bin", "codex_profile", "poll_seconds"):
        if key in raw:
            options[key] = raw[key]
    base_url = str(raw.get("base_url") or DEFAULT_URLS.get(provider) or "").strip()
    if provider == "local" and raw.get("enabled") and not base_url:
        raise ValueError(f"participant {pid} needs base_url")
    return Participant(
        id=pid,
        name=name,
        provider=provider,
        enabled=bool(raw.get("enabled", False)),
        persona=str(raw.get("persona") or "").strip(),
        model=str(raw.get("model") or "").strip(),
        key_env=str(raw.get("key_env") or "").strip(),
        key_file=str(raw.get("key_file") or "").strip(),
        aliases=aliases,
        max_output_tokens=int(_num(raw, "max_output_tokens", 500, int, 1)),
        base_url=base_url,
        timeout_seconds=float(_num(raw, "timeout_seconds", 120 if provider in ("codex", "cursor") else 60)),
        via=_via(raw, pid, provider),
        machine=str(raw.get("machine") or "").strip(),
        options=options,
    )


def _via(raw: dict, pid: str, provider: str) -> str:
    via = str(raw.get("via") or "api").strip().lower()
    if via not in ("api", "ssh"):
        raise ValueError(f"participant {pid} via must be api or ssh")
    if via == "ssh" and provider not in SSH_PROVIDERS:
        raise ValueError(f"participant {pid} cannot use ssh; provider {provider} has no subscription CLI")
    return via


@dataclass
class Machine:
    id: str
    enabled: bool
    host: str
    user: str
    port: int
    identity_file: str
    known_hosts: str
    concurrency: int
    queue_max: int
    timeout_seconds: float
    connect_timeout: float
    ssh_bin: str


def _machine(name: str, raw: dict) -> Machine:
    if not isinstance(raw, dict):
        raise ValueError(f"machine {name} must be an object")
    if not NAME_RE.match(name):
        raise ValueError(f"bad machine id {name!r}")
    host = str(raw.get("host") or "").strip()
    user = str(raw.get("user") or "").strip()
    if not _HOST_RE.match(host):
        raise ValueError(f"machine {name} host must be a hostname")
    if not _USER_RE.match(user):
        raise ValueError(f"machine {name} user must be a plain account name")
    identity = str(raw.get("identity_file") or "").strip()
    known = str(raw.get("known_hosts") or "").strip()
    for label, path in (("identity_file", identity), ("known_hosts", known)):
        if not path or "\n" in path or "\r" in path:
            raise ValueError(f"machine {name} {label} is required")
    port = int(_num(raw, "port", 22, int, 1))
    if port > 65535:
        raise ValueError(f"machine {name} port is out of range")
    ssh_bin = str(raw.get("ssh_bin") or "ssh").strip() or "ssh"
    if ssh_bin.startswith("-") or any(ch in ssh_bin for ch in "\n\r\x00"):
        raise ValueError(f"machine {name} ssh_bin is not a command name")
    concurrency = int(_num(raw, "concurrency", 1, int, 1))
    queue_max = int(_num(raw, "queue_max", 4, int, 1))
    # nullwin1 is a 4-slice VM. One job at a time is the default; two is the cap.
    if concurrency > 2:
        concurrency = 2
    if queue_max > 8:
        queue_max = 8
    return Machine(
        id=name,
        enabled=bool(raw.get("enabled", False)),
        host=host,
        user=user,
        port=port,
        identity_file=identity,
        known_hosts=known,
        concurrency=concurrency,
        queue_max=queue_max,
        timeout_seconds=float(_num(raw, "timeout_seconds", 180, float, 1)),
        connect_timeout=float(_num(raw, "connect_timeout", 15, float, 1)),
        ssh_bin=ssh_bin,
    )


def from_dict(data: dict) -> Config:
    if not isinstance(data, dict):
        raise ValueError("config must be an object")
    mode = str(data.get("mode") or "mentions").strip()
    if mode not in MODES:
        raise ValueError(f"mode must be one of {MODES}")
    seats = []
    seen = set()
    for raw in data.get("participants") or []:
        seat = _participant(raw)
        if seat.id in seen:
            raise ValueError(f"duplicate participant {seat.id}")
        seen.add(seat.id)
        seats.append(seat)
    moderator = str(data.get("moderator") or "").strip()
    if mode == "moderator" and moderator and moderator not in seen:
        raise ValueError("moderator must be a participant id")
    pricing = {}
    for provider, raw in (data.get("pricing") or {}).items():
        if not isinstance(raw, dict):
            raise ValueError(f"pricing.{provider} must be an object")
        pricing[str(provider)] = {"in": float(raw.get("in", 0)), "out": float(raw.get("out", 0))}
    overrides = {}
    for provider, raw in (data.get("provider_daily_overrides") or {}).items():
        overrides[str(provider)] = float(raw)
    fallback = {"cursor": 0.25, "codex": 0.05}
    for provider, raw in (data.get("fallback_usd") or {}).items():
        fallback[str(provider)] = float(raw)
    poll = float(_num(data, "poll_seconds", 45))
    # Cloud-agent checks happen only while a run is in flight, and never in a tight loop.
    if poll < 15:
        poll = 15.0
    cfg = Config(
        enabled=bool(data.get("enabled", False)),
        room=str(data.get("room") or "council").strip() or "council",
        mode=mode,
        moderator=moderator,
        max_turns=int(_num(data, "max_turns", 4, int, 1)),
        loop_pair_limit=int(_num(data, "loop_pair_limit", 4, int, 2)),
        room_daily_usd=float(_num(data, "room_daily_usd", 0.50)),
        provider_daily_usd=float(_num(data, "provider_daily_usd", 0.50)),
        monthly_usd=float(_num(data, "monthly_usd", 25.0)),
        provider_daily_overrides=overrides,
        rate_limit=int(_num(data, "rate_limit", 6, int, 1)),
        rate_window_sec=float(_num(data, "rate_window_sec", 60, float, 1)),
        context_token_budget=int(_num(data, "context_token_budget", 3000, int, 32)),
        context_messages=int(_num(data, "context_messages", 40, int, 1)),
        human_name=str(data.get("human_name") or "John").strip() or "John",
        nullink_url=str(data.get("nullink_url") or "http://127.0.0.1:8766").strip(),
        state_dir=str(data.get("state_dir") or "/var/lib/nullink-council").strip(),
        messages_file=str(data.get("messages_file") or "/opt/nullink/data/messages.jsonl").strip(),
        poll_seconds=poll,
        pricing=pricing,
        fallback_usd=fallback,
        subscription_daily_turns=int(_num(data, "subscription_daily_turns", 40, int, 1)),
        subscription_monthly_turns=int(_num(data, "subscription_monthly_turns", 400, int, 1)),
        subscription_seat_daily_turns=int(_num(data, "subscription_seat_daily_turns", 20, int, 1)),
        machines={name: _machine(str(name), raw) for name, raw in (data.get("machines") or {}).items()},
        participants=seats,
    )
    for seat in seats:
        if seat.via == "ssh" and seat.machine not in cfg.machines:
            raise ValueError(f"participant {seat.id} machine {seat.machine!r} is not defined")
    cfg.nullink_url = os.environ.get("NULLINK_URL", cfg.nullink_url)
    cfg.messages_file = os.environ.get("NULLINK_MESSAGES", cfg.messages_file)
    cfg.state_dir = os.environ.get("COUNCIL_STATE_DIR", cfg.state_dir)
    return cfg


def load(path: str | Path) -> Config:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return from_dict(data)
