"""Integer USD math for the hard cap.

Amounts are micro-USD (1 USD = 1_000_000). Prices in config are USD per
1,000,000 tokens and are converted once, at load, so the ledger never uses
binary floats. Token cost is rounded up so a reservation cannot under-count
the worst case.
"""
from __future__ import annotations

from datetime import datetime
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from zoneinfo import ZoneInfo

ET = ZoneInfo("America/New_York")

HARD_MONTHLY_MICROS = 25_000_000  # $25.00, the ceiling the config cannot raise
DEFAULT_MONTHLY_MICROS = HARD_MONTHLY_MICROS
DEFAULT_ROOM_DAILY_MICROS = 500_000  # $0.50


def parse_usd_micros(value, *, name: str) -> int:
    """Parse a config USD amount into micro-USD. Rejects negatives and non-numbers."""
    if isinstance(value, bool) or value is None:
        raise ValueError(f"{name} must be a USD amount")
    try:
        dec = Decimal(str(value).strip())
    except (InvalidOperation, AttributeError) as exc:
        raise ValueError(f"{name} must be a USD amount") from exc
    if not dec.is_finite():
        raise ValueError(f"{name} must be a USD amount")
    micros = int((dec * Decimal(1_000_000)).quantize(Decimal("1"), rounding=ROUND_HALF_UP))
    if micros < 0:
        raise ValueError(f"{name} must be >= 0")
    return micros


def format_micros(micros: int) -> str:
    """Fixed 6-decimal USD string. Exact for every micro-USD amount."""
    micros = int(micros)
    sign = "-" if micros < 0 else ""
    whole, frac = divmod(abs(micros), 1_000_000)
    return f"{sign}{whole}.{frac:06d}"


def format_dollars(micros: int) -> str:
    """Short USD for system messages: $25.00 when the amount is whole cents."""
    micros = int(micros)
    sign = "-" if micros < 0 else ""
    whole, frac = divmod(abs(micros), 1_000_000)
    cents, rest = divmod(frac, 10_000)
    if rest == 0:
        return f"${sign}{whole}.{cents:02d}"
    return f"${sign}{whole}.{frac:06d}"


def token_cost_micros(tokens: int, per_million: int) -> int:
    """Ceil(tokens * price_per_million / 1_000_000) in micro-USD."""
    tokens = int(tokens)
    per_million = int(per_million)
    if tokens < 0 or per_million < 0:
        raise ValueError("token cost inputs must be >= 0")
    if tokens == 0 or per_million == 0:
        return 0
    return (tokens * per_million + 1_000_000 - 1) // 1_000_000


def worst_case_micros(input_tokens: int, max_output_tokens: int, in_per_million: int,
                      out_per_million: int) -> int:
    """Worst case held before a provider call: input actually sent + output cap."""
    return (token_cost_micros(input_tokens, in_per_million)
            + token_cost_micros(max_output_tokens, out_per_million))


def estimate_input_tokens(payload_json: str) -> int:
    """Upper-leaning count of the JSON body about to be sent.

    One token per two characters. Typical BPE English is closer to four
    characters per token, so this over-reserves. Settlement then releases the
    difference, and never charges more than this hold.
    """
    chars = len(payload_json)
    return max(1, (chars + 1) // 2)


def et_keys(when: datetime) -> tuple[str, str]:
    """Calendar month and day in America/New_York. `when` must be aware."""
    if when.tzinfo is None:
        raise ValueError("timestamp must be timezone-aware")
    local = when.astimezone(ET)
    return local.strftime("%Y-%m"), local.strftime("%Y-%m-%d")
