"""Council relay daemon.

  python3 -m council_relay                 # block on inotify
  python3 -m council_relay --check         # show seats and whether keys exist
  python3 -m council_relay --once          # consume new lines, then exit

Keys are never printed. The process posts only to the loopback A2A endpoint.
"""
from __future__ import annotations

import argparse
import logging
import signal
import sys
from pathlib import Path

from council_relay.adapters import build
from council_relay.config import load
from council_relay.poster import Poster
from council_relay.relay import Relay, StateError
from council_relay.secrets import redact, secret_present
from council_relay.watch import serve

log = logging.getLogger("council-relay")


class _Redact(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = redact(record.getMessage())
        record.args = ()
        return True


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Nullink council relay")
    parser.add_argument("--config", default="", help="JSON config (or COUNCIL_RELAY_CONFIG)")
    parser.add_argument("--check", action="store_true", help="validate config and key presence")
    parser.add_argument("--once", action="store_true", help="drain new council lines and exit")
    return parser


def _config_path(args) -> Path:
    raw = args.config or __import__("os").environ.get("COUNCIL_RELAY_CONFIG", "")
    if not raw:
        raise SystemExit("set --config or COUNCIL_RELAY_CONFIG")
    path = Path(raw)
    if not path.is_file():
        raise SystemExit(f"config not found: {path}")
    return path


def _relay(cfg) -> Relay:
    state = Path(cfg.state_dir)
    state.mkdir(parents=True, exist_ok=True)
    return Relay(
        cfg, build(cfg), Poster(cfg.nullink_url),
        state / "audit.jsonl", state / "state.json",
    )


def check(cfg) -> int:
    print(f"enabled={str(cfg.enabled).lower()} mode={cfg.mode} room={cfg.room}")
    print(
        f"caps room_daily=${cfg.room_daily_usd:.2f} "
        f"provider_daily=${cfg.provider_daily_usd:.2f} month=${cfg.monthly_usd:.2f}"
    )
    missing = False
    for seat in cfg.participants:
        if not seat.enabled:
            presence = "unused"
        elif secret_present(seat.key_env, seat.key_file):
            presence = "present"
        elif seat.key_required:
            presence = "missing"
            missing = True
        else:
            presence = "optional"
        via = f" via={seat.via}" if seat.via == "ssh" else ""
        print(f"{seat.id} provider={seat.provider} enabled={str(seat.enabled).lower()} key={presence}{via}")
    if cfg.enabled and missing:
        print("an enabled seat has no key")
        return 2
    return 0


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    logging.getLogger().addFilter(_Redact())
    args = _parser().parse_args(argv)
    cfg = load(_config_path(args))
    if args.check:
        return check(cfg)
    try:
        relay = _relay(cfg)
    except StateError as exc:
        raise SystemExit(str(exc)) from None
    messages = Path(cfg.messages_file)
    if args.once:
        relay.bootstrap(messages)
        count = relay.drain(messages)
        relay.poll_async()
        log.info("once room=%s handled=%s", cfg.room, count)
        return 0

    def stop(_signum, _frame):
        relay.stop = True

    def hup(_signum, _frame):
        relay.reload_requested = True

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    try:
        signal.signal(signal.SIGHUP, hup)
    except (AttributeError, ValueError):
        pass

    def on_reload(current: Relay) -> None:
        try:
            fresh = load(_config_path(args))
            current.reload(fresh, build(fresh))
            current.poster = Poster(fresh.nullink_url)
            log.info("reloaded enabled=%s mode=%s", fresh.enabled, fresh.mode)
        except Exception as exc:
            log.error("reload failed: %s", redact(str(exc)))

    log.info("council relay room=%s enabled=%s mode=%s", cfg.room, cfg.enabled, cfg.mode)
    serve(relay, messages, on_reload=on_reload)
    return 0


if __name__ == "__main__":
    sys.exit(main())
