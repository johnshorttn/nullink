"""Nullchat hub process.

  python3 -m nullchat_hub --config /etc/nullchat/hub.json
  python3 -m nullchat_hub --config /etc/nullchat/hub.json --check

--check prints seats and whether key files are present. It never prints a key.
The server refuses to listen without a gate secret, and only on loopback.
"""
from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

from nullchat_hub.adapters import build_adapters
from nullchat_hub.config import load
from nullchat_hub.money import format_dollars
from nullchat_hub.secrets import load_keys
from nullchat_hub.server import serve_forever
from nullchat_hub.slack_api import load_slack_tokens


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Nullchat hub")
    parser.add_argument("--config", required=True, help="JSON config. Paths to key files, never key values.")
    parser.add_argument("--check", action="store_true", help="validate config and key files, then exit")
    return parser


def report(cfg, keys, gate_secret_present: bool, slack_tokens=None) -> str:
    lines = [
        f"listen={cfg.listen_host}:{cfg.listen_port}",
        f"monthly_cap={format_dollars(cfg.monthly_cap_micros)}",
        f"room_daily_default={format_dollars(cfg.room_daily_cap_micros)}",
        (
            f"guards max_bot_turns={cfg.max_bot_turns} max_bot_to_bot={cfg.max_consecutive_b2b} "
            f"reply_tokens={cfg.reply_max_tokens} chain_minutes={cfg.chain_limit_seconds // 60} "
            f"api_turns_per_hour={cfg.api_turns_per_hour} slack_turns_per_hour={cfg.slack_turns_per_hour}"
        ),
        f"gate_secret={'present' if gate_secret_present else 'missing'}",
    ]
    for bot in cfg.bots:
        if bot.kind == "slack":
            key = "present" if slack_tokens is not None and slack_tokens.present(bot.id) else "missing"
            priced = "n/a"
        else:
            key = "present" if keys.present(bot.id) else "missing"
            priced = "priced" if cfg.price_for(bot.model) else "UNKNOWN"
        lines.append(
            f"{bot.id} kind={bot.kind} provider={bot.provider} key={key} "
            f"model_price={priced} turns_per_hour={bot.turns_per_hour}"
        )
    return "\n".join(lines)


def _gate_secret(path: str) -> str:
    if not path:
        return ""
    try:
        return Path(path).read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def main(argv=None) -> int:
    args = _parser().parse_args(argv)
    cfg = load(args.config)
    keys = load_keys(cfg.bots)
    slack_tokens = load_slack_tokens(cfg)
    secret = _gate_secret(cfg.gate_secret_file)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s %(message)s")
    logging.getLogger("nullchat").addFilter(keys.logging_filter())
    logging.getLogger("nullchat").addFilter(slack_tokens.logging_filter())
    if args.check:
        print(report(cfg, keys, bool(secret), slack_tokens))
        return 0
    if not secret:
        raise SystemExit("gate secret file is missing or empty; refusing to listen")
    from nullchat_hub.hub import Hub
    hub = Hub(cfg, keys, build_adapters(cfg, keys), autostart=True, gate_secret=secret, slack_tokens=slack_tokens)
    try:
        serve_forever(hub, cfg.listen_host, cfg.listen_port)
    except KeyboardInterrupt:
        hub.shutdown()
    return 0


if __name__ == "__main__":
    sys.exit(main())
